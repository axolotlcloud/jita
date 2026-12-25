package upgrade

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"sync"

	cosiapi "github.com/cosi-project/runtime/api/v1alpha1"
	configpb "github.com/siderolabs/talos/pkg/machinery/api/resource/config"
	taloscfg "github.com/siderolabs/talos/pkg/machinery/resources/config"
	"google.golang.org/grpc"
	"google.golang.org/grpc/connectivity"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/peer"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"

	"github.com/axolotlcloud/jita/pkg/provider/talos"
)

// ConfigPatchEvidence is what a ConfigPatch preview reads from one node, all
// on one TLS session to its pinned endpoint.
type ConfigPatchEvidence struct {
	TalosVersion string
	// Before and After are the node's identity and boot proof read before
	// and after the config.
	Before, After NodeBootProof
	// Config is the raw active machine config, including every secret. The
	// caller owns it and must clear it.
	Config []byte
}

// configPatchSessionLabel is the TLS exporter label that identifies one TLS
// session (RFC 8446 section 7.5).
const configPatchSessionLabel = "EXPORTER-jita-configpatch-session"

// sessionBinding records the peer of every RPC made with its context and
// fails unless they all ran on one TLS session to the pinned endpoint. Two
// reads that succeed on different backends (after a DNS change, a load
// balancer handoff, or a reconnect) have different exported keying material.
type sessionBinding struct {
	want netip.AddrPort

	mu      sync.Mutex
	calls   int
	session []byte
	leaf    [sha256.Size]byte
	// local is the client side of the connection the first read used.
	local string
	err   error
}

type sessionBindingKey struct{}

func withSessionBinding(ctx context.Context, b *sessionBinding) context.Context {
	return context.WithValue(ctx, sessionBindingKey{}, b)
}

func sessionBindingFrom(ctx context.Context) *sessionBinding {
	b, _ := ctx.Value(sessionBindingKey{}).(*sessionBinding)
	return b
}

var errSessionChanged = errors.New("the Talos API connection changed between reads")

func (b *sessionBinding) observe(p *peer.Peer) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.err != nil {
		return
	}
	if p == nil || p.Addr == nil {
		b.err = errors.New("a read has no peer address")
		return
	}
	got, err := netip.ParseAddrPort(p.Addr.String())
	if err != nil || got.Addr().Unmap() != b.want.Addr() || got.Port() != b.want.Port() {
		b.err = errors.New("a read was answered by an address other than the pinned endpoint")
		return
	}
	info, ok := p.AuthInfo.(credentials.TLSInfo)
	if !ok || len(info.State.PeerCertificates) == 0 {
		b.err = errors.New("a read did not run over a verified TLS session")
		return
	}
	session, err := info.State.ExportKeyingMaterial(configPatchSessionLabel, nil, 32)
	if err != nil {
		b.err = errors.New("a read's TLS session can't be identified")
		return
	}
	leaf := sha256.Sum256(info.State.PeerCertificates[0].Raw)
	local := ""
	if p.LocalAddr != nil {
		local = p.LocalAddr.String()
	}
	if b.calls == 0 {
		b.session, b.leaf, b.local = session, leaf, local
	} else if !bytes.Equal(session, b.session) || leaf != b.leaf || local != b.local {
		b.err = errSessionChanged
		return
	}
	b.calls++
}

// localAddr returns the client side of the connection the first read used.
func (b *sessionBinding) localAddr() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.local
}

// observed reports whether at least one read reached the node and was
// recorded, and the error recorded so far, if any.
func (b *sessionBinding) observed() (bool, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.calls > 0, b.err
}

func (b *sessionBinding) check() error {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.err != nil {
		return b.err
	}
	if b.calls == 0 {
		return errors.New("no read was observed")
	}
	return nil
}

// errTransportLost means the preview client's one connection closed, or
// gRPC tried to open another, before the reads were done. The client never
// reconnects, so no later read was sent on a new connection.
var errTransportLost = errors.New("the Talos API connection closed between reads; the preview does not reconnect")

// singleTransport is the dialer of a ConfigPatch preview client. It hands
// out exactly one TCP connection, to the pinned endpoint, and fails every
// later dial, so gRPC can't reconnect or transparently retry onto a new
// transport (and TLS session) after the connection is lost.
type singleTransport struct {
	want netip.AddrPort
	// dialContext opens the TCP connection; nil means net.Dialer. Tests
	// replace it.
	dialContext func(ctx context.Context, network, addr string) (net.Conn, error)

	mu     sync.Mutex
	dials  int
	conn   net.Conn
	closed bool
}

// dial claims the one dial under the lock, then connects without holding
// it, so lost and current don't block behind a slow or blackholed connect
// (gRPC bounds that with its own connect timeout, not the read's context).
// A concurrent second dial is still refused, because the claim comes first.
func (s *singleTransport) dial(ctx context.Context, addr string) (net.Conn, error) {
	s.mu.Lock()
	s.dials++
	first := s.dials == 1
	s.mu.Unlock()
	if !first {
		return nil, errTransportLost
	}
	got, err := netip.ParseAddrPort(addr)
	if err != nil || got.Addr().Unmap() != s.want.Addr() || got.Port() != s.want.Port() {
		return nil, errors.New("the preview client may only dial its pinned endpoint")
	}
	dialContext := s.dialContext
	if dialContext == nil {
		var d net.Dialer
		dialContext = d.DialContext
	}
	c, err := dialContext(ctx, "tcp", addr)
	if err != nil {
		return nil, err
	}
	conn := &singleTransportConn{Conn: c, owner: s}
	s.mu.Lock()
	s.conn = conn
	s.mu.Unlock()
	return conn, nil
}

// singleTransportConn records when gRPC closes the preview's connection.
type singleTransportConn struct {
	net.Conn
	owner *singleTransport
}

func (c *singleTransportConn) Close() error {
	c.owner.mu.Lock()
	c.owner.closed = true
	c.owner.mu.Unlock()
	return c.Conn.Close()
}

// lost reports whether the one connection was opened and then closed, or a
// second one was attempted.
func (s *singleTransport) lost() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.conn != nil && (s.closed || s.dials > 1)
}

// current checks that the earlier reads' connection, the one with client
// address local, is still the client's only connection, is open, and is
// ready to carry the next RPC.
func (s *singleTransport) current(cc *grpc.ClientConn, local string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.conn == nil || s.closed || s.dials != 1 || local == "" || s.conn.LocalAddr().String() != local {
		return errTransportLost
	}
	if cc == nil || cc.GetState() != connectivity.Ready {
		return errTransportLost
	}
	return nil
}

type configReadGateKey struct{}

func withConfigReadGate(ctx context.Context, gate func(context.Context) error) context.Context {
	return context.WithValue(ctx, configReadGateKey{}, gate)
}

func configReadGateFrom(ctx context.Context) func(context.Context) error {
	gate, _ := ctx.Value(configReadGateKey{}).(func(context.Context) error)
	return gate
}

func isMachineConfigGet(method string, req any) bool {
	get, ok := req.(*cosiapi.GetRequest)
	return ok && method == "/cosi.resource.State/Get" &&
		get.GetNamespace() == taloscfg.NamespaceName && get.GetType() == taloscfg.MachineConfigType
}

// configPatchStepError keeps only the failed step and the gRPC code. Remote
// error messages can carry anything, including config contents.
func configPatchStepError(step string, err error) error {
	return fmt.Errorf("%s failed: %s", step, status.Code(err))
}

// ReadConfigPatchEvidence reads the version, identity, boot proof, and
// active machine config of the node at endpoint, then the identity and boot
// proof again, on this os:admin preview client's one connection. The client
// must come from ForConfigPatchPreview: its dialer never opens a second
// connection, so if the first one is lost the remaining reads fail instead
// of reaching another machine. The config Get is gated at send time by the
// session check, the caller's gate, and a check that the connection is still
// the one the earlier reads used. No read carries node routing metadata, so
// apid on the pinned endpoint serves them itself rather than forwarding
// them. The guard allows only those read-only unary RPCs, and every reply
// must come from the same TLS session to the pinned address. On any failure
// the config bytes are cleared and the error names only the step and gRPC
// code.
func (c *liveClient) ReadConfigPatchEvidence(ctx context.Context, endpoint string, gate func(context.Context) error) (ConfigPatchEvidence, error) {
	if c.role != talos.RoleAdmin || c.guard == nil || c.transport == nil || gate == nil {
		return ConfigPatchEvidence{}, errors.New("a ConfigPatch preview requires a guarded single-connection os:admin client and an authorization gate")
	}
	pinned, err := talos.ConfigPatchEndpoint(endpoint)
	if err != nil || pinned != c.transport.want {
		return ConfigPatchEvidence{}, errors.New("the endpoint is not the preview client's pinned node address")
	}
	defer c.guard.withOperation(rpcOpConfigPatchPreview, nil)()
	binding := &sessionBinding{want: pinned}
	ctx = withLocalTalosRead(withSessionBinding(ctx, binding))

	var ev ConfigPatchEvidence
	fail := func(step string, err error) (ConfigPatchEvidence, error) {
		clear(ev.Config)
		read, bErr := binding.observed()
		// A read that fails because the one connection is gone has no peer;
		// report the lost connection rather than the missing peer. Before
		// any read reached the node, a closed connection is just a failed
		// dial or TLS handshake, which the gRPC code reports.
		if read && c.transport.lost() {
			return ConfigPatchEvidence{}, fmt.Errorf("%s failed: %w", step, errTransportLost)
		}
		if bErr != nil {
			return ConfigPatchEvidence{}, fmt.Errorf("%s failed: %w", step, bErr)
		}
		return ConfigPatchEvidence{}, configPatchStepError(step, err)
	}
	if ev.TalosVersion, err = c.nodeVersion(ctx, endpoint); err != nil {
		return fail("reading the Talos version", err)
	}
	if ev.Before, err = c.nodeBootProof(ctx, endpoint); err != nil {
		return fail("reading the node identity", err)
	}
	// The guard runs this gate immediately before sending the Get: first the
	// session check for the earlier reads, then the caller's live
	// authorization, then a check that the connection the earlier reads used
	// is still the client's only one and is ready. The authorization can take
	// seconds, so the connection is checked after it. Any failure means the
	// Get is never sent. If the connection is lost after the last check, the
	// Get fails, because the dialer refuses to open another.
	var gateErr error
	readCtx := withConfigReadGate(ctx, func(gctx context.Context) error {
		if err := binding.check(); err != nil {
			gateErr = err
			return err
		}
		if err := gate(gctx); err != nil {
			gateErr = err
			return err
		}
		if err := c.transport.current(c.raw.Conn(), binding.localAddr()); err != nil {
			gateErr = err
			return err
		}
		return nil
	})
	if ev.Config, err = c.readActiveMachineConfig(readCtx); err != nil {
		if gateErr != nil {
			return ConfigPatchEvidence{}, gateErr
		}
		return fail("reading the active machine config", err)
	}
	if ev.After, err = c.nodeBootProof(ctx, endpoint); err != nil {
		return fail("reading the node identity again", err)
	}
	if err := binding.check(); err != nil {
		clear(ev.Config)
		return ConfigPatchEvidence{}, err
	}
	return ev, nil
}

// readActiveMachineConfig issues one guarded COSI Get for
// MachineConfigs.config.talos.dev/v1alpha1 and returns the YamlMarshalled
// bytes from the reply, without decoding them with Talos machinery, so they
// are exactly what the node serves. It is only for the preview, so it never
// sends node routing metadata: the dialed endpoint serves the read itself.
func (c *liveClient) readActiveMachineConfig(ctx context.Context) ([]byte, error) {
	resp, err := cosiapi.NewStateClient(c.raw.Conn()).Get(ctx, &cosiapi.GetRequest{
		Namespace: taloscfg.NamespaceName,
		Type:      taloscfg.MachineConfigType,
		Id:        taloscfg.ActiveID,
	})
	if err != nil {
		return nil, err
	}
	res := resp.GetResource()
	md := res.GetMetadata()
	if md.GetNamespace() != taloscfg.NamespaceName || md.GetType() != taloscfg.MachineConfigType || md.GetId() != taloscfg.ActiveID {
		return nil, errors.New("the node returned a different resource")
	}
	protoSpec := res.GetSpec().GetProtoSpec()
	defer clear(protoSpec)
	var spec configpb.MachineConfigSpec
	if err := proto.Unmarshal(protoSpec, &spec); err != nil {
		return nil, errors.New("the reply is not a MachineConfig spec")
	}
	raw := spec.GetYamlMarshalled()
	if len(raw) == 0 {
		return nil, errors.New("the reply is empty")
	}
	return raw, nil
}
