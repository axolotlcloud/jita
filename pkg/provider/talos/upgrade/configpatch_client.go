package upgrade

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"net/netip"
	"sync"

	cosiapi "github.com/cosi-project/runtime/api/v1alpha1"
	configpb "github.com/siderolabs/talos/pkg/machinery/api/resource/config"
	taloscfg "github.com/siderolabs/talos/pkg/machinery/resources/config"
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
	err     error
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
	if b.calls == 0 {
		b.session, b.leaf = session, leaf
	} else if !bytes.Equal(session, b.session) || leaf != b.leaf {
		b.err = errSessionChanged
		return
	}
	b.calls++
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
// proof again, on this os:admin client's one connection. The config Get is
// gated at send time by the session check and gate. No read carries node
// routing metadata, so apid on the pinned endpoint serves them itself rather
// than forwarding them. The guard allows only those read-only unary RPCs,
// and every reply must come from the same TLS session to the pinned address.
// On any failure the config bytes are cleared and the error names only the
// step and gRPC code.
func (c *liveClient) ReadConfigPatchEvidence(ctx context.Context, endpoint string, gate func(context.Context) error) (ConfigPatchEvidence, error) {
	if c.role != talos.RoleAdmin || c.guard == nil || gate == nil {
		return ConfigPatchEvidence{}, errors.New("a ConfigPatch preview requires a guarded os:admin client and an authorization gate")
	}
	pinned, err := talos.ConfigPatchEndpoint(endpoint)
	if err != nil {
		return ConfigPatchEvidence{}, errors.New("the endpoint is not a pinned node address")
	}
	defer c.guard.withOperation(rpcOpConfigPatchPreview, nil)()
	binding := &sessionBinding{want: pinned}
	ctx = withLocalTalosRead(withSessionBinding(ctx, binding))

	var ev ConfigPatchEvidence
	fail := func(step string, err error) (ConfigPatchEvidence, error) {
		clear(ev.Config)
		if bErr := binding.check(); bErr != nil {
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
	// authorization. Either failure means the Get is never sent.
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
