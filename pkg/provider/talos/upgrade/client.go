package upgrade

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/cosi-project/runtime/pkg/safe"
	k8supgrade "github.com/siderolabs/go-kubernetes/kubernetes/upgrade"
	talosk8s "github.com/siderolabs/talos/pkg/cluster/kubernetes"
	talosk8sclient "github.com/siderolabs/talos/pkg/kubernetes"
	machineapi "github.com/siderolabs/talos/pkg/machinery/api/machine"
	talosclient "github.com/siderolabs/talos/pkg/machinery/client"
	"github.com/siderolabs/talos/pkg/machinery/constants"
	talosruntime "github.com/siderolabs/talos/pkg/machinery/resources/runtime"
	"google.golang.org/grpc"
	"google.golang.org/grpc/metadata"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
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

// Client is the strictly bounded Talos API surface available to the Tier 2
// upgrade controller. Destructive and exfiltration RPCs (Reset,
// BlockDeviceWipe, Kubeconfig, Read, Copy, GenerateClientConfiguration,
// EtcdRemoveMemberByID, EtcdLeaveCluster, MetaWrite, MetaDelete) are
// intentionally absent and additionally rejected by the gRPC client guardrail
// interceptor.
type Client interface {
	NodeVersion(ctx context.Context, endpoint string) (string, error)
	NodeBootID(ctx context.Context, endpoint string) (string, error)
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

// NodeBootID reads the target node's kernel boot ID via COSI runtime.BootID
// (readable with os:reader) so the controller can prove a reboot actually
// happened before advancing to the next node.
func (c *liveClient) NodeBootID(ctx context.Context, endpoint string) (string, error) {
	nodeCtx := talosclient.WithNode(ctx, endpointHost(endpoint))
	res, err := safe.StateGet[*talosruntime.BootID](nodeCtx, c.raw.COSI, talosruntime.NewBootID().Metadata())
	if err != nil {
		return "", fmt.Errorf("query boot ID on %s: %w", endpoint, err)
	}
	bootID := strings.TrimSpace(res.TypedSpec().BootID)
	if bootID == "" {
		return "", fmt.Errorf("empty boot ID reported by %s", endpoint)
	}
	return bootID, nil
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

// scopedK8sProvider implements talosk8s.UpgradeProvider using the controller's
// own bound ServiceAccount *rest.Config instead of Talos's Kubeconfig RPC
// (which would otherwise mint a 1-year system:masters credential).
type scopedK8sProvider struct {
	raw          *talosclient.Client
	allowedHosts map[string]struct{}
	kubeConfig   *rest.Config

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
	return rest.CopyConfig(p.kubeConfig), nil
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
	h, err := talosk8sclient.NewForConfig(cfg)
	if err != nil {
		return nil, err
	}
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

// UpgradeK8s validates the entire cluster's discovered Kubernetes nodes and
// every control-plane component + kubelet version against the approved grant
// scope and version bounds before executing either a strictly read-only dry
// run (no ImagePull, no ApplyConfiguration) or a live Talos-managed cluster
// Kubernetes rollout guarded at every mutating RPC boundary.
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

	provider := &scopedK8sProvider{
		raw:          c.raw,
		allowedHosts: c.allowedHosts,
		kubeConfig:   c.kubeConfig,
	}
	defer func() { _ = provider.K8sClose() }()

	k8sCS, err := provider.K8sClient(ctx)
	if err != nil {
		return "", "", fmt.Errorf("create scoped Kubernetes client: %w", err)
	}

	// 1. Verify cluster-wide node scope and Ready state against approved grant
	// endpoints so Talos's cluster-wide rollout can never touch an unapproved node.
	cpNodeIPs, workerNodeIPs, kubeletVersions, err := inspectClusterNodesForUpgradeK8s(ctx, k8sCS, req.AllowedEndpoints)
	if err != nil {
		return "", "", err
	}

	// 2. Inspect ALL control-plane component pods in kube-system plus ALL node
	// kubelets and validate EVERY affected version against no-downgrade,
	// maxMinorStep, and maxVersion.
	componentVersions, err := inspectControlPlaneVersions(ctx, k8sCS)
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

	// 3. Dry-run is strictly read-only: NEVER calls ImagePull or
	// ApplyConfiguration; runs version/scope validation plus upstream
	// compatibility checks with os:reader and the controller's scoped K8s token.
	if req.DryRun {
		c.guard.setReadOnly(true)
		defer c.guard.setReadOnly(c.role == talos.RoleReader)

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

	// 4. Live rollout: arm ApplyConfiguration and mutation-boundary callback on
	// the gRPC interceptor so every mutating RPC re-verifies live authorization,
	// grant expiry, and approved node targets.
	c.guard.setUpgradeK8sMutation(true, req.AuthorizeMutation)
	defer c.guard.setUpgradeK8sMutation(false, nil)

	opts := talosk8s.UpgradeOptions{
		DryRun:                 false,
		ControlPlaneEndpoint:   endpointHost(req.ControlPlaneEndpoint),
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
	return minVer.String(), fmt.Sprintf("upgraded cluster-wide Kubernetes %s -> %s (%d control-plane, %d worker nodes)",
		minVer, targetVer, len(cpNodeIPs), len(workerNodeIPs)), nil
}

func inspectClusterNodesForUpgradeK8s(
	ctx context.Context,
	cs kubernetes.Interface,
	allowedEndpoints map[string]string,
) (cpIPs, workerIPs []string, kubeletVersions []talos.Semver, err error) {
	nodes, err := cs.CoreV1().Nodes().List(ctx, metav1.ListOptions{})
	if err != nil {
		return nil, nil, nil, fmt.Errorf("list Kubernetes nodes for UpgradeK8s scope verification: %w", err)
	}
	if len(nodes.Items) == 0 {
		return nil, nil, nil, errors.New("no Kubernetes nodes found in cluster")
	}

	allowedHosts := make(map[string]struct{}, len(allowedEndpoints))
	for _, ep := range allowedEndpoints {
		allowedHosts[endpointHost(ep)] = struct{}{}
	}

	for i := range nodes.Items {
		n := &nodes.Items[i]
		if !isK8sNodeReady(n) {
			return nil, nil, nil, fmt.Errorf("kubernetes node %q is not Ready", n.Name)
		}

		// Match node against approved grant endpoints by InternalIP/ExternalIP
		// or logical node name, and record the node's primary IP for checks.
		var nodeIP string
		var approved bool
		if ep, ok := allowedEndpoints[n.Name]; ok {
			approved = true
			nodeIP = endpointHost(ep)
		}
		for _, addr := range n.Status.Addresses {
			if addr.Type == corev1.NodeInternalIP && addr.Address != "" {
				if _, ok := allowedHosts[addr.Address]; ok {
					approved = true
					nodeIP = addr.Address
					break
				}
				if nodeIP == "" {
					nodeIP = addr.Address
				}
			}
		}
		if !approved {
			return nil, nil, nil, fmt.Errorf("cluster node %q (ip=%q) is outside approved UpgradeK8s grant endpoints; UpgradeK8s is cluster-wide and requires all nodes in grant config.endpoints",
				n.Name, nodeIP)
		}
		if nodeIP == "" {
			return nil, nil, nil, fmt.Errorf("cluster node %q has no usable IP address", n.Name)
		}

		kv, vErr := talos.ParseSemver(n.Status.NodeInfo.KubeletVersion)
		if vErr != nil {
			return nil, nil, nil, fmt.Errorf("parse kubelet version %q on node %q: %w", n.Status.NodeInfo.KubeletVersion, n.Name, vErr)
		}
		kubeletVersions = append(kubeletVersions, kv)

		if _, isCP := n.Labels["node-role.kubernetes.io/control-plane"]; isCP {
			cpIPs = append(cpIPs, nodeIP)
		} else {
			workerIPs = append(workerIPs, nodeIP)
		}
	}

	if len(cpIPs) == 0 {
		return nil, nil, nil, errors.New("no control-plane Kubernetes nodes found in cluster")
	}
	slices.Sort(cpIPs)
	slices.Sort(workerIPs)
	return cpIPs, workerIPs, kubeletVersions, nil
}

var controlPlanePodComponents = []string{
	"kube-apiserver",
	"kube-controller-manager",
	"kube-scheduler",
	"kube-proxy",
}

func inspectControlPlaneVersions(ctx context.Context, cs kubernetes.Interface) ([]talos.Semver, error) {
	pods, err := cs.CoreV1().Pods("kube-system").List(ctx, metav1.ListOptions{})
	if err != nil {
		return nil, fmt.Errorf("list kube-system pods for version detection: %w", err)
	}
	var versions []talos.Semver
	for i := range pods.Items {
		pod := &pods.Items[i]
		for _, c := range pod.Spec.Containers {
			if !slices.Contains(controlPlanePodComponents, c.Name) {
				continue
			}
			v, vErr := talos.ExtractImageVersion(c.Image)
			if vErr != nil {
				return nil, fmt.Errorf("parse Kubernetes version from kube-system pod %s container %s image %q: %w",
					pod.Name, c.Name, c.Image, vErr)
			}
			versions = append(versions, v)
		}
	}
	if len(versions) == 0 {
		return nil, errors.New("no Kubernetes control-plane component pods found in kube-system")
	}
	return versions, nil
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
