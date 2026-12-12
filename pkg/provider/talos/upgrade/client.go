package upgrade

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/cosi-project/runtime/pkg/safe"
	cosistate "github.com/cosi-project/runtime/pkg/state"
	gok8s "github.com/siderolabs/go-kubernetes/kubernetes"
	"github.com/siderolabs/go-kubernetes/kubernetes/manifests"
	k8supgrade "github.com/siderolabs/go-kubernetes/kubernetes/upgrade"
	talosk8s "github.com/siderolabs/talos/pkg/cluster/kubernetes"
	talosk8sclient "github.com/siderolabs/talos/pkg/kubernetes"
	machineapi "github.com/siderolabs/talos/pkg/machinery/api/machine"
	talosclient "github.com/siderolabs/talos/pkg/machinery/client"
	"github.com/siderolabs/talos/pkg/machinery/constants"
	talosruntime "github.com/siderolabs/talos/pkg/machinery/resources/runtime"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/types/known/emptypb"
	authzv1 "k8s.io/api/authorization/v1"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/rest"
	k8sclient "sigs.k8s.io/controller-runtime/pkg/client"

	"github.com/axolotlcloud/jita/api/v1alpha1"
	"github.com/axolotlcloud/jita/pkg/provider/talos"
)

const (
	// MaxEphemeralCertLifetime caps every in-memory controller certificate to
	// 5 minutes (or the grant's remaining lifetime, whichever is shorter).
	MaxEphemeralCertLifetime = 5 * time.Minute

	maxStatusSummaryBytes = 512
)

// EtcdHealth summarizes etcd cluster voting membership and healthy voter count.
type EtcdHealth struct {
	Members        int
	HealthyMembers int
	Errors         []string
}

// UpgradeK8sRequest parameterizes a bounded cluster-wide Kubernetes upgrade.
type UpgradeK8sRequest struct {
	ControlPlaneEndpoint string
	AllowedEndpoints     map[string]string
	ToVersion            string
	DryRun               bool
	MaxMinorStep         int
	MaxVersion           *talos.Semver
	// AuthorizeMutation is invoked at every mutating Talos RPC boundary during
	// live UpgradeK8s to re-verify live authorization, grant deadline, and
	// cluster health before sending the mutation.
	AuthorizeMutation func(ctx context.Context) error
}

// NodeBootProof proves both node identity and boot epoch so post-operation
// verification cannot be fooled by either an un-rebooted node or an endpoint
// remapped to a different machine's boot ID.
type NodeBootProof struct {
	// BootID is "boot-id:<uuid>" on Talos >= 1.14 (COSI runtime.BootID) or
	// "boot-time:<unix-sec>" on Talos < 1.14 (MachineService.SystemStat).
	BootID string
	// Identity is the node's reported hostname from Talos os:reader RPCs.
	Identity string
}

// Client is the strictly bounded Talos API surface available to the Tier 2
// upgrade controller. Destructive and exfiltration RPCs (Reset,
// BlockDeviceWipe, Kubeconfig, Read, Copy, GenerateClientConfiguration,
// EtcdRemoveMemberByID, EtcdLeaveCluster, MetaWrite, MetaDelete) are
// intentionally absent and additionally rejected by the gRPC client guardrail
// interceptor.
type Client interface {
	NodeVersion(ctx context.Context, endpoint string) (string, error)
	NodeBootProof(ctx context.Context, endpoint string) (NodeBootProof, error)
	EtcdHealth(ctx context.Context, endpoints []string) (EtcdHealth, error)
	ServicesHealthy(ctx context.Context, endpoint string) error
	UpgradeOS(ctx context.Context, endpoint, image string, rebootMode v1alpha1.TalosRebootMode) error
	UpgradeK8s(ctx context.Context, req UpgradeK8sRequest) (fromVersion string, summary string, err error)
	Reboot(ctx context.Context, endpoint string, mode v1alpha1.TalosRebootMode) error
	EtcdSnapshot(ctx context.Context, endpoint string, dst io.Writer, maxBytes int64) (int64, error)
	Close() error
}

// ClientFactory mints a short-lived in-memory Talos client for a single
// least-privilege role and returns a cleanup function that closes connections
// and clears ephemeral key material.
type ClientFactory interface {
	ForRole(ctx context.Context, role, commonName string, expiresAt time.Time, endpoints []string, serverCAPEM []byte) (Client, func(), error)
}

// LiveClientFactory creates real Talos gRPC clients backed by ephemeral
// in-memory Ed25519 certificates signed by the pinned jita-system/jita-talos-ca
// Secret. Certificates are never persisted to Kubernetes or disk, and
// Kubernetes API operations during UpgradeK8s use KubeConfig (the controller's
// own bound ServiceAccount credentials) instead of Talos's Kubeconfig RPC.
type LiveClientFactory struct {
	APIReader   k8sclient.Reader
	CASecret    types.NamespacedName
	KubeConfig  *rest.Config
	Clock       func() time.Time
	DialOptions []grpc.DialOption
}

func (f *LiveClientFactory) now() time.Time {
	if f.Clock != nil {
		return f.Clock().UTC()
	}
	return time.Now().UTC()
}

func isAllowedInternalRole(role string) bool {
	switch role {
	case talos.RoleReader, talos.RoleOperator, talos.RoleEtcdBackup, talos.RoleAdmin:
		return true
	default:
		return false
	}
}

// ForRole mints an in-memory Ed25519 client certificate for one internal
// least-privilege role with NotAfter = min(now + MaxEphemeralCertLifetime,
// expiresAt), builds a TLS 1.3 *tls.Config directly so the controller owns and
// zeroes the parsed ed25519.PrivateKey on cleanup, attaches a gRPC guardrail
// interceptor enforcing approved endpoints and non-destructive RPC boundaries,
// and returns a cleanup closure.
func (f *LiveClientFactory) ForRole(
	ctx context.Context,
	role string,
	commonName string,
	expiresAt time.Time,
	endpoints []string,
	serverCAPEM []byte,
) (Client, func(), error) {
	if !isAllowedInternalRole(role) {
		return nil, nil, fmt.Errorf("unsupported internal Talos role %q", role)
	}
	if len(endpoints) == 0 {
		return nil, nil, errors.New("at least one Talos endpoint is required")
	}

	ca, err := talos.LoadCASigner(ctx, f.APIReader, f.CASecret)
	if err != nil {
		return nil, nil, err
	}

	now := f.now()
	notAfter := now.Add(MaxEphemeralCertLifetime)
	if !expiresAt.IsZero() && expiresAt.Before(notAfter) {
		notAfter = expiresAt
	}
	cert, err := ca.MintClientCert(talos.MintOptions{
		Roles:      []string{role},
		CommonName: commonName,
		NotBefore:  now.Add(-time.Minute),
		NotAfter:   notAfter,
		Now:        now,
	})
	if err != nil {
		return nil, nil, fmt.Errorf("mint ephemeral %s certificate: %w", role, err)
	}
	defer clear(cert.KeyPEM)

	caBundle := ca.ServerCAPEM
	if len(serverCAPEM) > 0 {
		caBundle = serverCAPEM
	}

	tlsCfg, privKey, err := buildEphemeralTLSConfig(cert.CertPEM, cert.KeyPEM, caBundle)
	if err != nil {
		return nil, nil, fmt.Errorf("build ephemeral TLS config: %w", err)
	}

	allowedHosts := make(map[string]struct{}, len(endpoints))
	for _, ep := range endpoints {
		allowedHosts[endpointHost(ep)] = struct{}{}
	}
	guard := newRPCGuard(role, allowedHosts)

	dialOpts := make([]grpc.DialOption, 0, len(f.DialOptions)+2)
	dialOpts = append(dialOpts, f.DialOptions...)
	dialOpts = append(dialOpts,
		grpc.WithChainUnaryInterceptor(guard.unaryInterceptor),
		grpc.WithChainStreamInterceptor(guard.streamInterceptor),
	)

	rawClient, err := talosclient.New(
		ctx,
		talosclient.WithTLSConfig(tlsCfg),
		talosclient.WithEndpoints(endpoints...),
		talosclient.WithGRPCDialOptions(dialOpts...),
	)
	if err != nil {
		clear(privKey)
		tlsCfg.Certificates = nil
		return nil, nil, fmt.Errorf("connect to Talos API: %w", err)
	}

	lc := &liveClient{
		raw:          rawClient,
		tlsCfg:       tlsCfg,
		privKey:      privKey,
		role:         role,
		allowedHosts: allowedHosts,
		guard:        guard,
		kubeConfig:   f.KubeConfig,
	}
	cleanup := func() {
		_ = lc.Close()
		clear(lc.privKey)
		if lc.tlsCfg != nil {
			lc.tlsCfg.Certificates = nil
		}
	}
	return lc, cleanup, nil
}

func buildEphemeralTLSConfig(certPEM, keyPEM, serverCAPEM []byte) (*tls.Config, ed25519.PrivateKey, error) {
	certBlock, _ := pem.Decode(certPEM)
	if certBlock == nil || certBlock.Type != "CERTIFICATE" {
		return nil, nil, errors.New("invalid leaf certificate PEM")
	}
	leaf, err := x509.ParseCertificate(certBlock.Bytes)
	if err != nil {
		return nil, nil, fmt.Errorf("parse leaf certificate: %w", err)
	}
	keyBlock, _ := pem.Decode(keyPEM)
	if keyBlock == nil {
		return nil, nil, errors.New("invalid private key PEM")
	}
	defer clear(keyBlock.Bytes)
	parsedKey, err := x509.ParsePKCS8PrivateKey(keyBlock.Bytes)
	if err != nil {
		return nil, nil, fmt.Errorf("parse PKCS#8 private key: %w", err)
	}
	privKey, ok := parsedKey.(ed25519.PrivateKey)
	if !ok {
		return nil, nil, fmt.Errorf("expected ed25519 private key, got %T", parsedKey)
	}

	rootPool := x509.NewCertPool()
	if !rootPool.AppendCertsFromPEM(serverCAPEM) {
		clear(privKey)
		return nil, nil, errors.New("invalid server CA PEM bundle")
	}
	tlsCfg := &tls.Config{
		MinVersion: tls.VersionTLS13,
		RootCAs:    rootPool,
		Certificates: []tls.Certificate{{
			Certificate: [][]byte{certBlock.Bytes},
			PrivateKey:  privKey,
			Leaf:        leaf,
		}},
	}
	return tlsCfg, privKey, nil
}

// rpcGuard enforces non-destructive RPC boundaries, approved target node hosts,
// read-only mode, and mutation-boundary authorization callbacks on every gRPC
// call made by liveClient.
type rpcGuard struct {
	role         string
	allowedHosts map[string]struct{}

	mu               sync.Mutex
	allowApplyConfig bool
	readOnly         bool
	onMutate         func(context.Context) error
}

func newRPCGuard(role string, allowedHosts map[string]struct{}) *rpcGuard {
	return &rpcGuard{
		role:         role,
		allowedHosts: allowedHosts,
		readOnly:     role == talos.RoleReader,
	}
}

func (g *rpcGuard) setUpgradeK8sMutation(allowApply bool, onMutate func(context.Context) error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.allowApplyConfig = allowApply
	g.onMutate = onMutate
}

func (g *rpcGuard) setReadOnly(ro bool) {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.readOnly = ro || g.role == talos.RoleReader
}

var alwaysBlockedMethods = map[string]struct{}{
	"/machine.MachineService/Reset":                       {},
	"/machine.MachineService/Kubeconfig":                  {},
	"/machine.MachineService/Read":                        {},
	"/machine.MachineService/Copy":                        {},
	"/machine.MachineService/GenerateClientConfiguration": {},
	"/machine.MachineService/EtcdRemoveMemberByID":        {},
	"/machine.MachineService/EtcdLeaveCluster":            {},
	"/machine.MachineService/EtcdForfeitLeadership":       {},
	"/machine.MachineService/Bootstrap":                   {},
	"/machine.MachineService/Shutdown":                    {},
	"/machine.MachineService/WipeDisk":                    {},
	"/machine.MachineService/MetaWrite":                   {},
	"/machine.MachineService/MetaDelete":                  {},
	"/storage.StorageService/BlockDeviceWipe":             {},
}

func isMutatingTalosMethod(method string) bool {
	switch method {
	case "/machine.MachineService/Upgrade",
		"/machine.MachineService/Reboot",
		"/machine.MachineService/ApplyConfiguration",
		"/machine.MachineService/ImagePull",
		"/machine.MachineService/EtcdSnapshot",
		"/cosi.resource.State/Create",
		"/cosi.resource.State/Update",
		"/cosi.resource.State/Destroy",
		"/cosi.resource.State/Teardown":
		return true
	default:
		return strings.Contains(method, "/Apply") ||
			strings.Contains(method, "/Upgrade") ||
			strings.Contains(method, "/Reboot") ||
			strings.Contains(method, "/Pull")
	}
}

func (g *rpcGuard) check(ctx context.Context, method string) error {
	if _, blocked := alwaysBlockedMethods[method]; blocked {
		return fmt.Errorf("talos RPC %s is forbidden by controller guardrails", method)
	}

	g.mu.Lock()
	allowApply := g.allowApplyConfig
	readOnly := g.readOnly
	onMutate := g.onMutate
	g.mu.Unlock()

	if method == "/machine.MachineService/ApplyConfiguration" && !allowApply {
		return fmt.Errorf("talos RPC %s is forbidden outside live UpgradeK8s", method)
	}

	mutating := isMutatingTalosMethod(method)
	if mutating && readOnly {
		return fmt.Errorf("talos RPC %s is forbidden in read-only / dry-run mode", method)
	}

	if md, ok := metadata.FromOutgoingContext(ctx); ok {
		for _, key := range []string{"nodes", "node"} {
			for _, raw := range md.Get(key) {
				for _, target := range strings.Split(raw, ",") {
					target = strings.TrimSpace(target)
					if target == "" {
						continue
					}
					host := endpointHost(target)
					if _, allowed := g.allowedHosts[host]; !allowed {
						return fmt.Errorf("talos RPC %s targets unapproved node %q (outside grant endpoints)", method, target)
					}
				}
			}
		}
	}

	if mutating && onMutate != nil {
		if err := onMutate(ctx); err != nil {
			return fmt.Errorf("mutation-boundary check failed before %s: %w", method, err)
		}
	}
	return nil
}

func (g *rpcGuard) unaryInterceptor(
	ctx context.Context,
	method string,
	req, reply any,
	cc *grpc.ClientConn,
	invoker grpc.UnaryInvoker,
	opts ...grpc.CallOption,
) error {
	if err := g.check(ctx, method); err != nil {
		return err
	}
	return invoker(ctx, method, req, reply, cc, opts...)
}

func (g *rpcGuard) streamInterceptor(
	ctx context.Context,
	desc *grpc.StreamDesc,
	cc *grpc.ClientConn,
	method string,
	streamer grpc.Streamer,
	opts ...grpc.CallOption,
) (grpc.ClientStream, error) {
	if err := g.check(ctx, method); err != nil {
		return nil, err
	}
	return streamer(ctx, desc, cc, method, opts...)
}

type liveClient struct {
	raw          *talosclient.Client
	tlsCfg       *tls.Config
	privKey      ed25519.PrivateKey
	role         string
	allowedHosts map[string]struct{}
	guard        *rpcGuard
	kubeConfig   *rest.Config
}

func (c *liveClient) Close() error {
	if c == nil || c.raw == nil {
		return nil
	}
	return c.raw.Close()
}

func (c *liveClient) NodeVersion(ctx context.Context, endpoint string) (string, error) {
	nodeCtx := talosclient.WithNode(ctx, endpointHost(endpoint))
	resp, err := c.raw.Version(nodeCtx)
	if err != nil {
		return "", fmt.Errorf("query Talos version on %s: %w", endpoint, err)
	}
	for _, msg := range resp.GetMessages() {
		if v := msg.GetVersion(); v != nil && v.GetTag() != "" {
			return v.GetTag(), nil
		}
	}
	return "", fmt.Errorf("no Talos version reported by %s", endpoint)
}

// NodeBootProof reads both stable node identity (hostname) and a boot-epoch
// token using only os:reader RPCs. On Talos >= 1.14 it prefers COSI
// runtime.BootID ("boot-id:<uuid>"); when that resource is absent or
// unimplemented on Talos < 1.14 (for example 1.10.9–1.13.x), it falls back to
// MachineService.SystemStat BootTime ("boot-time:<unix-sec>").
func (c *liveClient) NodeBootProof(ctx context.Context, endpoint string) (NodeBootProof, error) {
	nodeCtx := talosclient.WithNode(ctx, endpointHost(endpoint))

	var identity string
	if hostResp, err := c.raw.MachineClient.Hostname(nodeCtx, &emptypb.Empty{}); err == nil {
		for _, msg := range hostResp.GetMessages() {
			if h := strings.TrimSpace(msg.GetHostname()); h != "" {
				identity = h
				break
			}
		}
	} else {
		code := status.Code(err)
		if code != codes.Unimplemented && code != codes.NotFound {
			return NodeBootProof{}, fmt.Errorf("query hostname on %s: %w", endpoint, err)
		}
	}

	res, err := safe.StateGet[*talosruntime.BootID](nodeCtx, c.raw.COSI, talosruntime.NewBootID().Metadata())
	if err == nil {
		bootID := strings.TrimSpace(res.TypedSpec().BootID)
		if bootID == "" {
			return NodeBootProof{}, fmt.Errorf("empty boot ID reported by %s", endpoint)
		}
		if identity == "" {
			// Fall back to SystemStat metadata hostname if Hostname RPC was unavailable.
			if statResp, sErr := c.raw.MachineClient.SystemStat(nodeCtx, &emptypb.Empty{}); sErr == nil {
				for _, msg := range statResp.GetMessages() {
					//nolint:staticcheck // Metadata.Hostname is used only as a fallback when Hostname RPC is unavailable on legacy Talos.
					if h := strings.TrimSpace(msg.GetMetadata().GetHostname()); h != "" {
						identity = h
						break
					}
				}
			}
		}
		if identity == "" {
			return NodeBootProof{}, fmt.Errorf("empty node identity reported by %s", endpoint)
		}
		return NodeBootProof{
			BootID:   "boot-id:" + bootID,
			Identity: identity,
		}, nil
	}

	code := status.Code(err)
	if !cosistate.IsNotFoundError(err) && code != codes.NotFound && code != codes.Unimplemented {
		return NodeBootProof{}, fmt.Errorf("query boot ID on %s: %w", endpoint, err)
	}

	// Legacy Talos (< 1.14) fallback: MachineService.SystemStat is readable
	// with os:reader and reports kernel boot timestamp in seconds since epoch.
	statResp, sErr := c.raw.MachineClient.SystemStat(nodeCtx, &emptypb.Empty{})
	if sErr != nil {
		return NodeBootProof{}, fmt.Errorf("query legacy boot time via SystemStat on %s (COSI runtime.BootID %v): %w", endpoint, code, sErr)
	}
	var bootTime uint64
	for _, msg := range statResp.GetMessages() {
		if identity == "" {
			//nolint:staticcheck // Metadata.Hostname is used only as a fallback when Hostname RPC is unavailable on legacy Talos.
			if h := strings.TrimSpace(msg.GetMetadata().GetHostname()); h != "" {
				identity = h
			}
		}
		if msg.GetBootTime() > 0 {
			bootTime = msg.GetBootTime()
			break
		}
	}
	if bootTime == 0 {
		return NodeBootProof{}, fmt.Errorf("empty boot time reported by SystemStat on %s", endpoint)
	}
	if identity == "" {
		return NodeBootProof{}, fmt.Errorf("empty node identity reported by %s", endpoint)
	}
	return NodeBootProof{
		BootID:   fmt.Sprintf("boot-time:%d", bootTime),
		Identity: identity,
	}, nil
}

// EtcdHealth queries etcd membership across all configured etcd endpoints,
// fails closed on membership or leader disagreement, and counts distinct
// healthy voting member IDs so aliased endpoints cannot mask an unhealthy
// member.
func (c *liveClient) EtcdHealth(ctx context.Context, endpoints []string) (EtcdHealth, error) {
	if len(endpoints) == 0 {
		return EtcdHealth{}, errors.New("no endpoints configured for etcd health check")
	}

	var expectedVoters map[uint64]struct{}
	var memberErrs []string
	for _, ep := range endpoints {
		nodeCtx := talosclient.WithNode(ctx, endpointHost(ep))
		membersResp, err := c.raw.EtcdMemberList(nodeCtx, &machineapi.EtcdMemberListRequest{QueryLocal: true})
		if err != nil {
			memberErrs = append(memberErrs, fmt.Sprintf("%s: %v", ep, err))
			continue
		}
		voters := make(map[uint64]struct{})
		for _, msg := range membersResp.GetMessages() {
			for _, m := range msg.GetMembers() {
				if m.GetId() != 0 && !m.GetIsLearner() {
					voters[m.GetId()] = struct{}{}
				}
			}
		}
		if len(voters) == 0 {
			memberErrs = append(memberErrs, fmt.Sprintf("%s: reported 0 voting etcd members", ep))
			continue
		}
		if expectedVoters == nil {
			expectedVoters = voters
		} else if !uint64SetsEqual(expectedVoters, voters) {
			return EtcdHealth{}, fmt.Errorf("etcd voting membership disagreement detected at %s", ep)
		}
	}
	if len(expectedVoters) == 0 {
		return EtcdHealth{}, fmt.Errorf("unable to query etcd voting membership from any endpoint: %s", strings.Join(memberErrs, "; "))
	}

	health := EtcdHealth{
		Members: len(expectedVoters),
		Errors:  memberErrs,
	}
	healthyVoterIDs := make(map[uint64]struct{}, len(expectedVoters))
	var agreedLeader uint64

	for _, ep := range endpoints {
		nodeCtx := talosclient.WithNode(ctx, endpointHost(ep))
		statusResp, sErr := c.raw.EtcdStatus(nodeCtx)
		if sErr != nil {
			health.Errors = append(health.Errors, fmt.Sprintf("%s: %v", ep, sErr))
			continue
		}
		matched := false
		for _, msg := range statusResp.GetMessages() {
			ms := msg.GetMemberStatus()
			if ms == nil {
				continue
			}
			if len(ms.GetErrors()) > 0 {
				health.Errors = append(health.Errors, fmt.Sprintf("%s: %s", ep, strings.Join(ms.GetErrors(), "; ")))
				continue
			}
			if ms.GetMemberId() == 0 || ms.GetLeader() == 0 || ms.GetIsLearner() {
				health.Errors = append(health.Errors, fmt.Sprintf("%s: non-voting or leaderless etcd member (id=%d leader=%d learner=%v)",
					ep, ms.GetMemberId(), ms.GetLeader(), ms.GetIsLearner()))
				continue
			}
			if _, known := expectedVoters[ms.GetMemberId()]; !known {
				health.Errors = append(health.Errors, fmt.Sprintf("%s: unexpected etcd member ID %d not in cluster member list", ep, ms.GetMemberId()))
				continue
			}
			if agreedLeader == 0 {
				agreedLeader = ms.GetLeader()
			} else if agreedLeader != ms.GetLeader() {
				return EtcdHealth{}, fmt.Errorf("etcd leader disagreement: %d vs %d at %s", agreedLeader, ms.GetLeader(), ep)
			}
			healthyVoterIDs[ms.GetMemberId()] = struct{}{}
			matched = true
		}
		if !matched && len(statusResp.GetMessages()) == 0 {
			health.Errors = append(health.Errors, fmt.Sprintf("%s: empty EtcdStatus response", ep))
		}
	}

	health.HealthyMembers = len(healthyVoterIDs)
	return health, nil
}

func uint64SetsEqual(a, b map[uint64]struct{}) bool {
	if len(a) != len(b) {
		return false
	}
	for k := range a {
		if _, ok := b[k]; !ok {
			return false
		}
	}
	return true
}

func (c *liveClient) ServicesHealthy(ctx context.Context, endpoint string) error {
	nodeCtx := talosclient.WithNode(ctx, endpointHost(endpoint))
	resp, err := c.raw.ServiceList(nodeCtx)
	if err != nil {
		return fmt.Errorf("list services on %s: %w", endpoint, err)
	}
	var unhealthy []string
	for _, msg := range resp.GetMessages() {
		for _, svc := range msg.GetServices() {
			if svc.GetHealth() != nil && !svc.GetHealth().GetHealthy() {
				unhealthy = append(unhealthy, fmt.Sprintf("%s (%s)", svc.GetId(), svc.GetState()))
			}
		}
	}
	if len(unhealthy) > 0 {
		return fmt.Errorf("unhealthy services on %s: %s", endpoint, strings.Join(unhealthy, ", "))
	}
	return nil
}

// UpgradeOS invokes Talos MachineClient.Upgrade on a single node with hardcoded
// Preserve=true, Stage=false, Force=false.
func (c *liveClient) UpgradeOS(ctx context.Context, endpoint, image string, rebootMode v1alpha1.TalosRebootMode) error {
	nodeCtx := talosclient.WithNode(ctx, endpointHost(endpoint))
	mode := machineapi.UpgradeRequest_DEFAULT
	if rebootMode == v1alpha1.TalosRebootModePowercycle {
		mode = machineapi.UpgradeRequest_POWERCYCLE
	}
	//nolint:staticcheck // MachineClient.Upgrade is required for compatibility with Talos < 1.14 nodes.
	resp, err := c.raw.MachineClient.Upgrade(nodeCtx, &machineapi.UpgradeRequest{
		Image:      image,
		Preserve:   true,
		Stage:      false,
		Force:      false,
		RebootMode: mode,
	})
	_, err = talosclient.FilterMessages(resp, err)
	if err != nil {
		return fmt.Errorf("upgrade Talos OS on %s: %w", endpoint, err)
	}
	return nil
}

// k8sMutationTarget identifies a specific Kubernetes API object (or collection
// when Name is empty) allowed during live UpgradeK8s manifest sync.
type k8sMutationTarget struct {
	Group     string
	Resource  string
	Namespace string
	Name      string
}

// k8sMutationGuard wraps the controller's Kubernetes HTTP transport for
// UpgradeK8s so:
//   - dry-run/read-only runs reject every non-GET/HEAD/OPTIONS request,
//   - live runs reject forbidden resources (jita CRDs, Secrets, admission
//     policies, token requests) and any write outside the preflight-verified
//     Talos bootstrap manifest allowlist,
//   - every live Kubernetes mutation invokes onMutate (re-verifying live
//     AccessRequest authorization, approved plan digest, grant expiry, and
//     cluster health), and
//   - GET /api/v1/nodes verifies every returned node's SDK IP is in
//     verifiedNodeIPs and Ready so independent SDK rediscovery cannot target an
//     unapproved node added after preflight.
type k8sMutationGuard struct {
	base            http.RoundTripper
	readOnly        bool
	onMutate        func(context.Context) error
	allowedTargets  map[k8sMutationTarget]struct{}
	verifiedNodeIPs map[string]struct{}
}

func (g *k8sMutationGuard) RoundTrip(req *http.Request) (*http.Response, error) {
	method := strings.ToUpper(req.Method)
	isRead := method == http.MethodGet || method == http.MethodHead || method == http.MethodOptions

	if !isRead {
		if g.readOnly {
			return nil, fmt.Errorf("kubernetes %s %s is forbidden in read-only / dry-run mode", method, req.URL.Path)
		}

		group, resource, ns, name, subresource, ok := parseK8sRequestPath(req.URL.Path)
		if !ok {
			return nil, fmt.Errorf("kubernetes %s %s is outside the allowed UpgradeK8s API surface", method, req.URL.Path)
		}
		if isForbiddenK8sMutation(group, resource, subresource) {
			return nil, fmt.Errorf("kubernetes %s %s is forbidden by controller guardrails", method, req.URL.Path)
		}

		// For collection POST (Create), inspect metadata.name/namespace from
		// the request body without consuming it so the allowlist still binds to
		// exact manifest object identities.
		checkNS, checkName := ns, name
		if method == http.MethodPost && checkName == "" && req.Body != nil {
			bodyBytes, err := io.ReadAll(req.Body)
			_ = req.Body.Close()
			if err != nil {
				return nil, fmt.Errorf("read Kubernetes %s %s request body for guardrail check: %w", method, req.URL.Path, err)
			}
			req.Body = io.NopCloser(bytes.NewReader(bodyBytes))
			req.GetBody = func() (io.ReadCloser, error) {
				return io.NopCloser(bytes.NewReader(bodyBytes)), nil
			}
			var metaObj struct {
				Metadata struct {
					Name      string `json:"name"`
					Namespace string `json:"namespace"`
				} `json:"metadata"`
			}
			if err := json.Unmarshal(bodyBytes, &metaObj); err == nil {
				checkName = metaObj.Metadata.Name
				if checkNS == "" {
					checkNS = metaObj.Metadata.Namespace
				}
			}
		}

		if g.allowedTargets != nil {
			target := k8sMutationTarget{
				Group:     group,
				Resource:  resource,
				Namespace: checkNS,
				Name:      checkName,
			}
			if _, allowed := g.allowedTargets[target]; !allowed {
				return nil, fmt.Errorf("kubernetes %s %s (%s/%s %s/%s) is outside preflight-verified Talos bootstrap manifests",
					method, req.URL.Path, group, resource, checkNS, checkName)
			}
		}

		if g.onMutate != nil {
			if err := g.onMutate(req.Context()); err != nil {
				return nil, fmt.Errorf("kubernetes mutation-boundary check failed before %s %s: %w", method, req.URL.Path, err)
			}
		}
	}

	resp, err := g.base.RoundTrip(req)
	if err != nil {
		return nil, err
	}

	// Guard against TOCTOU cluster-node drift between preflight and the Talos
	// SDK's own NodeIPs(ctx, ...) calls.
	if method == http.MethodGet &&
		req.URL.Path == "/api/v1/nodes" &&
		req.URL.Query().Get("watch") == "" &&
		g.verifiedNodeIPs != nil &&
		resp.StatusCode == http.StatusOK &&
		resp.Body != nil {
		bodyBytes, readErr := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		if readErr != nil {
			return nil, fmt.Errorf("read Kubernetes node list for scope verification: %w", readErr)
		}
		var list corev1.NodeList
		if uErr := json.Unmarshal(bodyBytes, &list); uErr != nil {
			return nil, fmt.Errorf("decode Kubernetes node list for scope verification: %w", uErr)
		}
		for i := range list.Items {
			n := &list.Items[i]
			ip := nodeSDKAddress(n)
			if ip == "" {
				return nil, fmt.Errorf("SDK discovered cluster node %q with no usable IP address", n.Name)
			}
			if _, ok := g.verifiedNodeIPs[ip]; !ok {
				return nil, fmt.Errorf("SDK discovered unapproved cluster node %q (ip=%s) outside verified UpgradeK8s node set", n.Name, ip)
			}
		}
		resp.Body = io.NopCloser(bytes.NewReader(bodyBytes))
	}

	return resp, nil
}

func parseK8sRequestPath(urlPath string) (group, resource, namespace, name, subresource string, ok bool) {
	trimmed := strings.Trim(urlPath, "/")
	parts := strings.Split(trimmed, "/")
	var restParts []string
	switch {
	case len(parts) >= 3 && parts[0] == "api" && parts[1] == "v1":
		group = ""
		restParts = parts[2:]
	case len(parts) >= 4 && parts[0] == "apis":
		group = parts[1]
		restParts = parts[3:]
	default:
		return "", "", "", "", "", false
	}

	if len(restParts) == 0 {
		return "", "", "", "", "", false
	}
	if restParts[0] == "namespaces" {
		if len(restParts) < 3 {
			resource = "namespaces"
			if len(restParts) >= 2 {
				name = restParts[1]
			}
			return group, resource, "", name, "", true
		}
		namespace = restParts[1]
		resource = restParts[2]
		if len(restParts) >= 4 {
			name = restParts[3]
		}
		if len(restParts) >= 5 {
			subresource = restParts[4]
		}
		return group, resource, namespace, name, subresource, true
	}

	resource = restParts[0]
	if len(restParts) >= 2 {
		name = restParts[1]
	}
	if len(restParts) >= 3 {
		subresource = restParts[2]
	}
	return group, resource, "", name, subresource, true
}

func isForbiddenK8sMutation(group, resource, subresource string) bool {
	switch group {
	case v1alpha1.GroupVersion.Group,
		"admissionregistration.k8s.io",
		"authentication.k8s.io":
		return true
	}
	if group == "" && resource == "secrets" {
		return true
	}
	if subresource == "token" {
		return true
	}
	return false
}

// scopedK8sProvider implements talosk8s.UpgradeProvider using the controller's
// own bound ServiceAccount *rest.Config wrapped in k8sMutationGuard instead of
// Talos's Kubeconfig RPC (which would otherwise mint a 1-year system:masters
// credential).
type scopedK8sProvider struct {
	raw             *talosclient.Client
	allowedHosts    map[string]struct{}
	kubeConfig      *rest.Config
	readOnly        bool
	onMutate        func(context.Context) error
	allowedTargets  map[k8sMutationTarget]struct{}
	verifiedNodeIPs map[string]struct{}

	mu     sync.Mutex
	helper *talosk8sclient.Client
}

func (p *scopedK8sProvider) Client(endpoints ...string) (*talosclient.Client, error) {
	for _, ep := range endpoints {
		host := endpointHost(ep)
		if _, ok := p.allowedHosts[host]; !ok {
			return nil, fmt.Errorf("refusing Talos client for unapproved endpoint %q", ep)
		}
	}
	return p.raw, nil
}

func (p *scopedK8sProvider) Close() error { return nil }

func (p *scopedK8sProvider) Kubeconfig(context.Context) ([]byte, error) {
	return nil, errors.New("talos Kubeconfig RPC is disabled; UpgradeK8s uses the controller's scoped ServiceAccount credentials")
}

func (p *scopedK8sProvider) K8sRestConfig(context.Context) (*rest.Config, error) {
	if p.kubeConfig == nil {
		return nil, errors.New("controller Kubernetes rest.Config is not configured")
	}
	cfg := rest.CopyConfig(p.kubeConfig)
	cfg.Wrap(func(rt http.RoundTripper) http.RoundTripper {
		return &k8sMutationGuard{
			base:            rt,
			readOnly:        p.readOnly,
			onMutate:        p.onMutate,
			allowedTargets:  p.allowedTargets,
			verifiedNodeIPs: p.verifiedNodeIPs,
		}
	})
	return cfg, nil
}

func (p *scopedK8sProvider) K8sClient(ctx context.Context) (*kubernetes.Clientset, error) {
	cfg, err := p.K8sRestConfig(ctx)
	if err != nil {
		return nil, err
	}
	return kubernetes.NewForConfig(cfg)
}

func (p *scopedK8sProvider) K8sHelper(ctx context.Context) (*talosk8sclient.Client, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.helper != nil {
		return p.helper, nil
	}
	cfg, err := p.K8sRestConfig(ctx)
	if err != nil {
		return nil, err
	}
	// Use go-kubernetes/kubernetes.NewForConfig directly instead of
	// talos/pkg/kubernetes.NewForConfig because the latter requires client TLS
	// certs (CertData/KeyData) and rejects in-cluster projected ServiceAccount
	// bearer tokens, while gok8s.NewForConfig uses rest.HTTPClientFor and
	// preserves our k8sMutationGuard transport wrapper.
	inner, err := gok8s.NewForConfig(cfg)
	if err != nil {
		return nil, err
	}
	h := &talosk8sclient.Client{Client: inner}
	p.helper = h
	return h, nil
}

func (p *scopedK8sProvider) K8sClose() error {
	p.mu.Lock()
	h := p.helper
	p.helper = nil
	p.mu.Unlock()
	if h != nil {
		return h.Close()
	}
	return nil
}

// UpgradeK8s validates the entire cluster's discovered Kubernetes nodes (by
// exact IP, matching taloskubernetes.Client.NodeIPs), per-node control-plane
// pod readiness and running container images, kubelet versions, and required
// Kubernetes RBAC via SelfSubjectAccessReview before executing either a
// strictly read-only dry run or a live Talos-managed Kubernetes rollout guarded
// at every Talos AND Kubernetes mutation boundary, followed by strict
// post-rollout convergence verification.
func (c *liveClient) UpgradeK8s(ctx context.Context, req UpgradeK8sRequest) (string, string, error) {
	targetVer, err := talos.ParseSemver(req.ToVersion)
	if err != nil {
		return "", "", err
	}
	if len(req.AllowedEndpoints) == 0 {
		return "", "", errors.New("UpgradeK8s requires approved grant endpoints")
	}
	if c.kubeConfig == nil {
		return "", "", errors.New("UpgradeK8s requires controller Kubernetes rest.Config (scoped ServiceAccount identity)")
	}

	// Unwrapped client used strictly for read-only inspection and
	// SelfSubjectAccessReview preflight checks.
	inspectCS, err := kubernetes.NewForConfig(rest.CopyConfig(c.kubeConfig))
	if err != nil {
		return "", "", fmt.Errorf("create scoped Kubernetes inspection client: %w", err)
	}

	// 1. Verify cluster-wide node scope (strict IP match mirroring Talos SDK
	// NodeIPs, never name-only) and Ready state against approved endpoints.
	cpNodeNames, cpNodeIPs, workerNodeIPs, verifiedNodeIPs, kubeletVersions, err := inspectClusterNodesForUpgradeK8s(ctx, inspectCS, req.AllowedEndpoints)
	if err != nil {
		return "", "", err
	}
	cpHost := endpointHost(req.ControlPlaneEndpoint)
	if !slices.Contains(cpNodeIPs, cpHost) {
		return "", "", fmt.Errorf("selected control-plane endpoint %q is not among Ready control-plane Kubernetes nodes %v", req.ControlPlaneEndpoint, cpNodeIPs)
	}

	// 2. Inspect EVERY control-plane node's required Running+Ready pods
	// (kube-apiserver, kube-controller-manager, kube-scheduler, plus kube-proxy
	// if present) and ALL node kubelets, validating every version against
	// no-downgrade, maxMinorStep, and maxVersion.
	componentVersions, err := inspectControlPlaneVersions(ctx, inspectCS, cpNodeNames)
	if err != nil {
		return "", "", err
	}
	allVersions := make([]talos.Semver, 0, len(componentVersions)+len(kubeletVersions))
	allVersions = append(allVersions, componentVersions...)
	allVersions = append(allVersions, kubeletVersions...)

	minVer := allVersions[0]
	allAtTarget := true
	for _, v := range allVersions {
		if err := talos.ValidateVersionStep(v, targetVer, req.MaxMinorStep, req.MaxVersion); err != nil {
			return minVer.String(), "", fmt.Errorf("cluster component/kubelet at %s cannot upgrade to %s: %w", v, targetVer, err)
		}
		if v.Compare(minVer) < 0 {
			minVer = v
		}
		if v.Compare(targetVer) != 0 {
			allAtTarget = false
		}
	}
	if allAtTarget {
		return minVer.String(), fmt.Sprintf("all control-plane components and kubelets are already at Kubernetes %s", targetVer), nil
	}

	path, err := k8supgrade.NewPath(strings.TrimPrefix(minVer.String(), "v"), strings.TrimPrefix(targetVer.String(), "v"))
	if err != nil {
		return minVer.String(), "", fmt.Errorf("construct Kubernetes upgrade path %s -> %s: %w", minVer, targetVer, err)
	}

	var logBuf bytes.Buffer
	logWriter := &boundedBuffer{buf: &logBuf, limit: maxStatusSummaryBytes * 4}

	// 3. Dry-run is strictly read-only on BOTH Talos and Kubernetes transports.
	if req.DryRun {
		c.guard.setReadOnly(true)
		defer c.guard.setReadOnly(c.role == talos.RoleReader)

		provider := &scopedK8sProvider{
			raw:             c.raw,
			allowedHosts:    c.allowedHosts,
			kubeConfig:      c.kubeConfig,
			readOnly:        true,
			verifiedNodeIPs: verifiedNodeIPs,
		}
		defer func() { _ = provider.K8sClose() }()

		restCfg, err := provider.K8sRestConfig(ctx)
		if err != nil {
			return minVer.String(), "", err
		}
		checks, err := k8supgrade.NewChecks(path, c.raw.COSI, restCfg, cpNodeIPs, workerNodeIPs, func(format string, args ...any) {
			_, _ = fmt.Fprintf(logWriter, format+"\n", args...)
		})
		if err != nil {
			return minVer.String(), "", fmt.Errorf("initialize Kubernetes upgrade compatibility checks: %w", err)
		}
		if err := checks.Run(ctx); err != nil {
			return minVer.String(), "", fmt.Errorf("dry-run Kubernetes compatibility checks %s -> %s failed: %w", minVer, targetVer, err)
		}
		return minVer.String(), fmt.Sprintf("dry-run verified cluster-wide Kubernetes %s -> %s (%d control-plane, %d worker nodes)",
			minVer, targetVer, len(cpNodeIPs), len(workerNodeIPs)), nil
	}

	// 4. Preflight Kubernetes RBAC and bootstrap manifest scope BEFORE the
	// first Talos mutation so missing watch or manifest-sync permissions fail
	// cleanly instead of leaving a half-upgraded cluster.
	allowedTargets, err := preflightUpgradeK8sRBAC(ctx, inspectCS, c.raw.COSI, cpHost)
	if err != nil {
		return minVer.String(), "", fmt.Errorf("UpgradeK8s RBAC preflight failed before any mutation: %w", err)
	}

	// 5. Live rollout: arm ApplyConfiguration and mutation-boundary callbacks
	// on BOTH the Talos gRPC interceptor and the Kubernetes HTTP transport.
	provider := &scopedK8sProvider{
		raw:             c.raw,
		allowedHosts:    c.allowedHosts,
		kubeConfig:      c.kubeConfig,
		readOnly:        false,
		onMutate:        req.AuthorizeMutation,
		allowedTargets:  allowedTargets,
		verifiedNodeIPs: verifiedNodeIPs,
	}
	defer func() { _ = provider.K8sClose() }()

	c.guard.setUpgradeK8sMutation(true, req.AuthorizeMutation)
	defer c.guard.setUpgradeK8sMutation(false, nil)

	opts := talosk8s.UpgradeOptions{
		DryRun:                 false,
		ControlPlaneEndpoint:   cpHost,
		LogOutput:              logWriter,
		PrePullImages:          true,
		UpgradeKubelet:         true,
		KubeletImage:           constants.KubeletImage,
		APIServerImage:         constants.KubernetesAPIServerImage,
		ControllerManagerImage: constants.KubernetesControllerManagerImage,
		SchedulerImage:         constants.KubernetesSchedulerImage,
		ProxyImage:             constants.KubeProxyImage,
		Path:                   path,
	}

	if err := talosk8s.Upgrade(ctx, provider, opts); err != nil {
		return minVer.String(), "", fmt.Errorf("upgrade Kubernetes %s -> %s: %w", minVer, targetVer, err)
	}

	// 6. Post-rollout convergence verification: require every node Ready,
	// every kubelet at targetVer, and every control-plane component pod on
	// every control-plane node Running+Ready at targetVer.
	if err := verifyK8sConverged(ctx, inspectCS, req.AllowedEndpoints, targetVer); err != nil {
		return minVer.String(), "", fmt.Errorf("post-rollout Kubernetes convergence check failed: %w", err)
	}

	return minVer.String(), fmt.Sprintf("upgraded cluster-wide Kubernetes %s -> %s (%d control-plane, %d worker nodes)",
		minVer, targetVer, len(cpNodeIPs), len(workerNodeIPs)), nil
}

func preflightUpgradeK8sRBAC(
	ctx context.Context,
	cs kubernetes.Interface,
	cosiState cosistate.State,
	controlPlaneIP string,
) (map[k8sMutationTarget]struct{}, error) {
	// Verify Pod watch/list/get in kube-system (required by Talos SDK static
	// pod rollout watcher) and Node list/get before any mutation.
	baseChecks := []authzv1.ResourceAttributes{
		{Group: "", Resource: "nodes", Verb: "get"},
		{Group: "", Resource: "nodes", Verb: "list"},
		{Group: "", Namespace: "kube-system", Resource: "pods", Verb: "get"},
		{Group: "", Namespace: "kube-system", Resource: "pods", Verb: "list"},
		{Group: "", Namespace: "kube-system", Resource: "pods", Verb: "watch"},
	}
	for _, ra := range baseChecks {
		if err := requireSSAR(ctx, cs, ra); err != nil {
			return nil, err
		}
	}

	// Inspect the exact Talos bootstrap manifests that PerformManifestsSync
	// will apply and verify both guardrail safety and RBAC before mutating.
	nodeCtx := talosclient.WithNode(ctx, controlPlaneIP)
	objects, err := manifests.GetBootstrapManifests(nodeCtx, cosiState, nil)
	if err != nil {
		return nil, fmt.Errorf("read Talos bootstrap manifests from %s: %w", controlPlaneIP, err)
	}

	allowed := make(map[k8sMutationTarget]struct{}, len(objects)+1)
	// Talos >= 1.13 SSA manifest sync manages its inventory ConfigMap in kube-system.
	invTarget := k8sMutationTarget{
		Group:     "",
		Resource:  "configmaps",
		Namespace: constants.KubernetesInventoryNamespace,
		Name:      constants.KubernetesBootstrapManifestsInventoryName,
	}
	allowed[invTarget] = struct{}{}

	for _, obj := range objects {
		gvk := obj.GroupVersionKind()
		resource, namespaced, err := resolveGVKResource(cs, gvk)
		if err != nil {
			return nil, fmt.Errorf("resolve bootstrap manifest %s %s/%s: %w", gvk, obj.GetNamespace(), obj.GetName(), err)
		}
		if isForbiddenK8sMutation(gvk.Group, resource, "") {
			return nil, fmt.Errorf("bootstrap manifest %s %s/%s targets a forbidden Kubernetes resource", gvk, obj.GetNamespace(), obj.GetName())
		}
		ns := obj.GetNamespace()
		if !namespaced {
			ns = ""
		} else if ns == "" {
			ns = metav1.NamespaceDefault
		}
		allowed[k8sMutationTarget{
			Group:     gvk.Group,
			Resource:  resource,
			Namespace: ns,
			Name:      obj.GetName(),
		}] = struct{}{}
	}

	// Deduplicate SSAR checks by (group, resource, namespace, name, verb).
	type ssarKey struct {
		group, resource, namespace, name, verb string
	}
	checked := make(map[ssarKey]struct{})
	for target := range allowed {
		for _, verb := range []string{"get", "create", "patch", "update"} {
			k := ssarKey{target.Group, target.Resource, target.Namespace, target.Name, verb}
			if _, done := checked[k]; done {
				continue
			}
			checked[k] = struct{}{}
			if err := requireSSAR(ctx, cs, authzv1.ResourceAttributes{
				Group:     target.Group,
				Resource:  target.Resource,
				Namespace: target.Namespace,
				Name:      target.Name,
				Verb:      verb,
			}); err != nil {
				return nil, err
			}
		}
	}

	return allowed, nil
}

func requireSSAR(ctx context.Context, cs kubernetes.Interface, attrs authzv1.ResourceAttributes) error {
	resp, err := cs.AuthorizationV1().SelfSubjectAccessReviews().Create(ctx, &authzv1.SelfSubjectAccessReview{
		Spec: authzv1.SelfSubjectAccessReviewSpec{
			ResourceAttributes: &attrs,
		},
	}, metav1.CreateOptions{})
	if err != nil {
		return fmt.Errorf("SelfSubjectAccessReview for %s %s/%s (ns=%q name=%q): %w",
			attrs.Verb, attrs.Group, attrs.Resource, attrs.Namespace, attrs.Name, err)
	}
	if !resp.Status.Allowed {
		reason := resp.Status.Reason
		if reason == "" {
			reason = "forbidden by RBAC"
		}
		return fmt.Errorf("controller ServiceAccount lacks required permission %s on %s/%s (namespace=%q name=%q): %s",
			attrs.Verb, attrs.Group, attrs.Resource, attrs.Namespace, attrs.Name, reason)
	}
	return nil
}

func resolveGVKResource(cs kubernetes.Interface, gvk schema.GroupVersionKind) (resource string, namespaced bool, err error) {
	if cs != nil && cs.Discovery() != nil {
		list, dErr := cs.Discovery().ServerResourcesForGroupVersion(gvk.GroupVersion().String())
		if dErr == nil && list != nil {
			for _, r := range list.APIResources {
				if !strings.Contains(r.Name, "/") && r.Kind == gvk.Kind {
					return r.Name, r.Namespaced, nil
				}
			}
		}
	}
	// Fallback table for standard Kubernetes bootstrap manifest kinds.
	switch gvk.GroupKind() {
	case schema.GroupKind{Group: "", Kind: "ConfigMap"}:
		return "configmaps", true, nil
	case schema.GroupKind{Group: "", Kind: "Service"}:
		return "services", true, nil
	case schema.GroupKind{Group: "", Kind: "ServiceAccount"}:
		return "serviceaccounts", true, nil
	case schema.GroupKind{Group: "", Kind: "Secret"}:
		return "secrets", true, nil
	case schema.GroupKind{Group: "", Kind: "Namespace"}:
		return "namespaces", false, nil
	case schema.GroupKind{Group: "apps", Kind: "Deployment"}:
		return "deployments", true, nil
	case schema.GroupKind{Group: "apps", Kind: "DaemonSet"}:
		return "daemonsets", true, nil
	case schema.GroupKind{Group: "rbac.authorization.k8s.io", Kind: "ClusterRole"}:
		return "clusterroles", false, nil
	case schema.GroupKind{Group: "rbac.authorization.k8s.io", Kind: "ClusterRoleBinding"}:
		return "clusterrolebindings", false, nil
	case schema.GroupKind{Group: "rbac.authorization.k8s.io", Kind: "Role"}:
		return "roles", true, nil
	case schema.GroupKind{Group: "rbac.authorization.k8s.io", Kind: "RoleBinding"}:
		return "rolebindings", true, nil
	case schema.GroupKind{Group: "policy", Kind: "PodDisruptionBudget"}:
		return "poddisruptionbudgets", true, nil
	case schema.GroupKind{Group: "scheduling.k8s.io", Kind: "PriorityClass"}:
		return "priorityclasses", false, nil
	case schema.GroupKind{Group: "apiextensions.k8s.io", Kind: "CustomResourceDefinition"}:
		return "customresourcedefinitions", false, nil
	default:
		return "", false, fmt.Errorf("unknown Kubernetes resource mapping for %s", gvk)
	}
}

// nodeSDKAddress mirrors talos/pkg/kubernetes.Client.NodeIPs: first InternalIP,
// falling back to first ExternalIP, or empty string if neither exists.
func nodeSDKAddress(n *corev1.Node) string {
	for _, addr := range n.Status.Addresses {
		if addr.Type == corev1.NodeInternalIP && addr.Address != "" {
			return addr.Address
		}
	}
	for _, addr := range n.Status.Addresses {
		if addr.Type == corev1.NodeExternalIP && addr.Address != "" {
			return addr.Address
		}
	}
	return ""
}

func inspectClusterNodesForUpgradeK8s(
	ctx context.Context,
	cs kubernetes.Interface,
	allowedEndpoints map[string]string,
) (cpNames []string, cpIPs []string, workerIPs []string, verifiedIPs map[string]struct{}, kubeletVersions []talos.Semver, err error) {
	nodes, err := cs.CoreV1().Nodes().List(ctx, metav1.ListOptions{})
	if err != nil {
		return nil, nil, nil, nil, nil, fmt.Errorf("list Kubernetes nodes for UpgradeK8s scope verification: %w", err)
	}
	if len(nodes.Items) == 0 {
		return nil, nil, nil, nil, nil, errors.New("no Kubernetes nodes found in cluster")
	}

	allowedHosts := make(map[string]struct{}, len(allowedEndpoints))
	for _, ep := range allowedEndpoints {
		allowedHosts[endpointHost(ep)] = struct{}{}
	}
	verifiedIPs = make(map[string]struct{}, len(nodes.Items))

	for i := range nodes.Items {
		n := &nodes.Items[i]
		if !isK8sNodeReady(n) {
			return nil, nil, nil, nil, nil, fmt.Errorf("kubernetes node %q is not Ready", n.Name)
		}

		// Strict IP scope match mirroring talos/pkg/kubernetes.Client.NodeIPs:
		// never fall back to logical node names when the node's SDK IP is absent
		// or unapproved.
		nodeIP := nodeSDKAddress(n)
		if nodeIP == "" {
			return nil, nil, nil, nil, nil, fmt.Errorf("cluster node %q has no usable InternalIP or ExternalIP", n.Name)
		}
		if _, approved := allowedHosts[nodeIP]; !approved {
			return nil, nil, nil, nil, nil, fmt.Errorf("cluster node %q (ip=%q) is outside approved UpgradeK8s grant endpoints; UpgradeK8s is cluster-wide and requires all node IPs in grant config.endpoints",
				n.Name, nodeIP)
		}
		verifiedIPs[nodeIP] = struct{}{}

		kv, vErr := talos.ParseSemver(n.Status.NodeInfo.KubeletVersion)
		if vErr != nil {
			return nil, nil, nil, nil, nil, fmt.Errorf("parse kubelet version %q on node %q: %w", n.Status.NodeInfo.KubeletVersion, n.Name, vErr)
		}
		kubeletVersions = append(kubeletVersions, kv)

		if _, isCP := n.Labels["node-role.kubernetes.io/control-plane"]; isCP {
			cpNames = append(cpNames, n.Name)
			cpIPs = append(cpIPs, nodeIP)
		} else {
			workerIPs = append(workerIPs, nodeIP)
		}
	}

	if len(cpIPs) == 0 {
		return nil, nil, nil, nil, nil, errors.New("no control-plane Kubernetes nodes found in cluster")
	}
	slices.Sort(cpNames)
	slices.Sort(cpIPs)
	slices.Sort(workerIPs)
	return cpNames, cpIPs, workerIPs, verifiedIPs, kubeletVersions, nil
}

var requiredControlPlaneComponents = []string{
	"kube-apiserver",
	"kube-controller-manager",
	"kube-scheduler",
}

func isPodReady(pod *corev1.Pod) bool {
	if pod.Status.Phase != corev1.PodRunning {
		return false
	}
	for _, cond := range pod.Status.Conditions {
		if cond.Type == corev1.PodReady {
			return cond.Status == corev1.ConditionTrue
		}
	}
	return false
}

func runningContainerVersion(pod *corev1.Pod, container corev1.Container) (talos.Semver, error) {
	specVer, err := talos.ExtractImageVersion(container.Image)
	if err != nil {
		return talos.Semver{}, fmt.Errorf("parse spec image %q on kube-system pod %s container %s: %w",
			container.Image, pod.Name, container.Name, err)
	}
	if !isPodReady(pod) {
		return talos.Semver{}, fmt.Errorf("kube-system pod %s (%s) is not Running and Ready (phase=%s)",
			pod.Name, container.Name, pod.Status.Phase)
	}
	for _, cs := range pod.Status.ContainerStatuses {
		if cs.Name != container.Name {
			continue
		}
		if !cs.Ready || cs.State.Running == nil {
			return talos.Semver{}, fmt.Errorf("kube-system pod %s container %s is not Running and Ready",
				pod.Name, container.Name)
		}
		runningImg := cs.Image
		if runningImg == "" {
			runningImg = container.Image
		}
		runVer, err := talos.ExtractImageVersion(runningImg)
		if err != nil {
			return talos.Semver{}, fmt.Errorf("parse running container image %q on kube-system pod %s container %s: %w",
				runningImg, pod.Name, container.Name, err)
		}
		if runVer.Compare(specVer) != 0 {
			return talos.Semver{}, fmt.Errorf("kube-system pod %s container %s spec version %s differs from running version %s",
				pod.Name, container.Name, specVer, runVer)
		}
		return runVer, nil
	}
	return talos.Semver{}, fmt.Errorf("kube-system pod %s container %s has no running ContainerStatus",
		pod.Name, container.Name)
}

func inspectControlPlaneVersions(ctx context.Context, cs kubernetes.Interface, cpNodeNames []string) ([]talos.Semver, error) {
	pods, err := cs.CoreV1().Pods("kube-system").List(ctx, metav1.ListOptions{})
	if err != nil {
		return nil, fmt.Errorf("list kube-system pods for version detection: %w", err)
	}

	// Track required control-plane components per control-plane node so a
	// missing or unready static pod on any control-plane node fails closed.
	seen := make(map[string]map[string]bool, len(cpNodeNames))
	for _, n := range cpNodeNames {
		seen[n] = make(map[string]bool, len(requiredControlPlaneComponents))
	}

	var versions []talos.Semver
	for i := range pods.Items {
		pod := &pods.Items[i]
		for _, c := range pod.Spec.Containers {
			isRequired := slices.Contains(requiredControlPlaneComponents, c.Name)
			isProxy := c.Name == "kube-proxy"
			if !isRequired && !isProxy {
				continue
			}
			v, vErr := runningContainerVersion(pod, c)
			if vErr != nil {
				return nil, vErr
			}
			versions = append(versions, v)
			if isRequired {
				if comps, ok := seen[pod.Spec.NodeName]; ok {
					comps[c.Name] = true
				}
			}
		}
	}

	for _, nodeName := range cpNodeNames {
		for _, comp := range requiredControlPlaneComponents {
			if !seen[nodeName][comp] {
				return nil, fmt.Errorf("missing Running+Ready %s pod on control-plane node %q in kube-system", comp, nodeName)
			}
		}
	}
	if len(versions) == 0 {
		return nil, errors.New("no Kubernetes control-plane component pods found in kube-system")
	}
	return versions, nil
}

func verifyK8sConverged(
	ctx context.Context,
	cs kubernetes.Interface,
	allowedEndpoints map[string]string,
	targetVer talos.Semver,
) error {
	cpNames, _, _, _, kubeletVersions, err := inspectClusterNodesForUpgradeK8s(ctx, cs, allowedEndpoints)
	if err != nil {
		return err
	}
	componentVersions, err := inspectControlPlaneVersions(ctx, cs, cpNames)
	if err != nil {
		return err
	}
	for _, v := range kubeletVersions {
		if v.Compare(targetVer) != 0 {
			return fmt.Errorf("kubelet version %s has not converged to target %s", v, targetVer)
		}
	}
	for _, v := range componentVersions {
		if v.Compare(targetVer) != 0 {
			return fmt.Errorf("control-plane component version %s has not converged to target %s", v, targetVer)
		}
	}
	return nil
}

func isK8sNodeReady(n *corev1.Node) bool {
	for _, cond := range n.Status.Conditions {
		if cond.Type == corev1.NodeReady {
			return cond.Status == corev1.ConditionTrue
		}
	}
	return false
}

// Reboot triggers a bounded single-node reboot in default or powercycle mode.
func (c *liveClient) Reboot(ctx context.Context, endpoint string, mode v1alpha1.TalosRebootMode) error {
	nodeCtx := talosclient.WithNode(ctx, endpointHost(endpoint))
	var opts []talosclient.RebootMode
	if mode == v1alpha1.TalosRebootModePowercycle {
		opts = append(opts, talosclient.WithPowerCycle)
	} else {
		opts = append(opts, talosclient.WithRebootMode(machineapi.RebootRequest_DEFAULT))
	}
	if err := c.raw.Reboot(nodeCtx, opts...); err != nil {
		return fmt.Errorf("reboot %s: %w", endpoint, err)
	}
	return nil
}

// EtcdSnapshot streams an etcd snapshot from a single node into dst, enforcing
// maxBytes on the stream reader.
func (c *liveClient) EtcdSnapshot(ctx context.Context, endpoint string, dst io.Writer, maxBytes int64) (int64, error) {
	nodeCtx := talosclient.WithNode(ctx, endpointHost(endpoint))
	stream, err := c.raw.EtcdSnapshot(nodeCtx, &machineapi.EtcdSnapshotRequest{})
	if err != nil {
		return 0, fmt.Errorf("start etcd snapshot on %s: %w", endpoint, err)
	}
	defer func() { _ = stream.Close() }()

	n, err := io.Copy(dst, io.LimitReader(stream, maxBytes+1))
	if err != nil {
		return n, fmt.Errorf("read etcd snapshot from %s: %w", endpoint, err)
	}
	if n > maxBytes {
		return n, fmt.Errorf("etcd snapshot from %s exceeded maximum size %d bytes", endpoint, maxBytes)
	}
	return n, nil
}

type boundedBuffer struct {
	buf   *bytes.Buffer
	limit int
}

func (b *boundedBuffer) Write(p []byte) (int, error) {
	rem := b.limit - b.buf.Len()
	if rem > 0 {
		if len(p) > rem {
			b.buf.Write(p[:rem])
		} else {
			b.buf.Write(p)
		}
	}
	return len(p), nil
}

func endpointHost(ep string) string {
	if h, _, err := net.SplitHostPort(ep); err == nil {
		return h
	}
	return ep
}
