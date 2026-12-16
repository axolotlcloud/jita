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
	"mime"
	"net/http"
	"path"
	"slices"
	"strings"
	"sync"
	"time"

	cosiapi "github.com/cosi-project/runtime/api/v1alpha1"
	"github.com/cosi-project/runtime/pkg/safe"
	cosistate "github.com/cosi-project/runtime/pkg/state"
	gok8s "github.com/siderolabs/go-kubernetes/kubernetes"
	"github.com/siderolabs/go-kubernetes/kubernetes/manifests"
	"github.com/siderolabs/go-kubernetes/kubernetes/ssa"
	k8supgrade "github.com/siderolabs/go-kubernetes/kubernetes/upgrade"
	talosk8s "github.com/siderolabs/talos/pkg/cluster/kubernetes"
	talosk8sclient "github.com/siderolabs/talos/pkg/kubernetes"
	machineapi "github.com/siderolabs/talos/pkg/machinery/api/machine"
	talosclient "github.com/siderolabs/talos/pkg/machinery/client"
	"github.com/siderolabs/talos/pkg/machinery/config/encoder"
	"github.com/siderolabs/talos/pkg/machinery/constants"
	taloscfg "github.com/siderolabs/talos/pkg/machinery/resources/config"
	talosk8sres "github.com/siderolabs/talos/pkg/machinery/resources/k8s"
	talosruntime "github.com/siderolabs/talos/pkg/machinery/resources/runtime"
	talosv1alpha1 "github.com/siderolabs/talos/pkg/machinery/resources/v1alpha1"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/types/known/emptypb"
	appsv1 "k8s.io/api/apps/v1"
	authzv1 "k8s.io/api/authorization/v1"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	k8smeta "k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/labels"
	k8sruntime "k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/kubernetes"
	k8sscheme "k8s.io/client-go/kubernetes/scheme"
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

	defaultConvergencePollInterval = 2 * time.Second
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
	// AuthorizeCertRefresh is invoked by tls.Config.GetClientCertificate before
	// minting or re-minting an ephemeral client certificate on TLS handshakes
	// and reconnects during UpgradeK8s. When nil during a live UpgradeK8s,
	// AuthorizeMutation is used so certificate refresh is always gated.
	AuthorizeCertRefresh func(ctx context.Context) error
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
	APIReader               k8sclient.Reader
	CASecret                types.NamespacedName
	KubeConfig              *rest.Config
	Clock                   func() time.Time
	DialOptions             []grpc.DialOption
	ConvergencePollInterval time.Duration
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
		allowedHosts[talos.EndpointHost(ep)] = struct{}{}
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
		raw:                     rawClient,
		tlsCfg:                  tlsCfg,
		privKey:                 privKey,
		factory:                 f,
		role:                    role,
		commonName:              commonName,
		expiresAt:               expiresAt,
		serverCAPEM:             append([]byte(nil), caBundle...),
		allowedHosts:            allowedHosts,
		guard:                   guard,
		dialOpts:                dialOpts,
		kubeConfig:              f.KubeConfig,
		convergencePollInterval: f.ConvergencePollInterval,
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

func parseEphemeralClientCert(certPEM, keyPEM []byte) (tls.Certificate, ed25519.PrivateKey, error) {
	certBlock, _ := pem.Decode(certPEM)
	if certBlock == nil || certBlock.Type != "CERTIFICATE" {
		return tls.Certificate{}, nil, errors.New("invalid leaf certificate PEM")
	}
	leaf, err := x509.ParseCertificate(certBlock.Bytes)
	if err != nil {
		return tls.Certificate{}, nil, fmt.Errorf("parse leaf certificate: %w", err)
	}
	keyBlock, _ := pem.Decode(keyPEM)
	if keyBlock == nil {
		return tls.Certificate{}, nil, errors.New("invalid private key PEM")
	}
	defer clear(keyBlock.Bytes)
	parsedKey, err := x509.ParsePKCS8PrivateKey(keyBlock.Bytes)
	if err != nil {
		return tls.Certificate{}, nil, fmt.Errorf("parse PKCS#8 private key: %w", err)
	}
	privKey, ok := parsedKey.(ed25519.PrivateKey)
	if !ok {
		return tls.Certificate{}, nil, fmt.Errorf("expected ed25519 private key, got %T", parsedKey)
	}
	return tls.Certificate{
		Certificate: [][]byte{certBlock.Bytes},
		PrivateKey:  privKey,
		Leaf:        leaf,
	}, privKey, nil
}

func buildEphemeralTLSConfig(certPEM, keyPEM, serverCAPEM []byte) (*tls.Config, ed25519.PrivateKey, error) {
	tlsCert, privKey, err := parseEphemeralClientCert(certPEM, keyPEM)
	if err != nil {
		return nil, nil, err
	}

	rootPool := x509.NewCertPool()
	if !rootPool.AppendCertsFromPEM(serverCAPEM) {
		clear(privKey)
		return nil, nil, errors.New("invalid server CA PEM bundle")
	}
	tlsCfg := &tls.Config{
		MinVersion:   tls.VersionTLS13,
		RootCAs:      rootPool,
		Certificates: []tls.Certificate{tlsCert},
	}
	return tlsCfg, privKey, nil
}

// ephemeralCertSource dynamically mints <= MaxEphemeralCertLifetime client
// certificates on TLS handshakes/reconnects via tls.Config.GetClientCertificate,
// gated by live authorization and the grant's expiry, and zeroes every minted
// private key when Close is called after the connection shuts down.
type ephemeralCertSource struct {
	parentCtx   context.Context
	factory     *LiveClientFactory
	role        string
	commonName  string
	expiresAt   time.Time
	serverCAPEM []byte
	authorize   func(context.Context) error

	mu         sync.Mutex
	closed     bool
	mintedKeys []ed25519.PrivateKey
}

func (s *ephemeralCertSource) tlsConfig() (*tls.Config, error) {
	if s.factory == nil {
		return nil, errors.New("ephemeral certificate source requires LiveClientFactory")
	}
	if s.authorize == nil {
		return nil, errors.New("ephemeral certificate refresh requires live authorization callback")
	}
	rootPool := x509.NewCertPool()
	if !rootPool.AppendCertsFromPEM(s.serverCAPEM) {
		return nil, errors.New("invalid server CA PEM bundle")
	}
	return &tls.Config{
		MinVersion:           tls.VersionTLS13,
		RootCAs:              rootPool,
		GetClientCertificate: s.GetClientCertificate,
	}, nil
}

func (s *ephemeralCertSource) GetClientCertificate(cri *tls.CertificateRequestInfo) (*tls.Certificate, error) {
	if err := s.parentCtx.Err(); err != nil {
		return nil, err
	}
	s.mu.Lock()
	closed := s.closed
	s.mu.Unlock()
	if closed {
		return nil, errors.New("ephemeral TLS certificate source closed")
	}
	now := s.factory.now()
	if !s.expiresAt.IsZero() && !now.Before(s.expiresAt) {
		return nil, fmt.Errorf("grant expired at %s; refusing to mint %s client certificate",
			s.expiresAt.UTC().Format(time.RFC3339), s.role)
	}
	if s.authorize == nil {
		return nil, errors.New("ephemeral certificate refresh requires live authorization callback")
	}

	authCtx, cancel := context.WithCancel(s.parentCtx)
	defer cancel()
	if cri != nil && cri.Context() != nil {
		stop := context.AfterFunc(cri.Context(), cancel)
		defer stop()
	}
	if err := s.authorize(authCtx); err != nil {
		return nil, fmt.Errorf("client certificate refresh denied: %w", err)
	}

	now = s.factory.now()
	if !s.expiresAt.IsZero() && !now.Before(s.expiresAt) {
		return nil, fmt.Errorf("grant expired at %s; refusing to mint %s client certificate",
			s.expiresAt.UTC().Format(time.RFC3339), s.role)
	}

	ca, err := talos.LoadCASigner(authCtx, s.factory.APIReader, s.factory.CASecret)
	if err != nil {
		return nil, err
	}

	// Recheck context, closed state, expiry, and live authorization after
	// CA I/O completes, as close to signing as possible.
	if err := authCtx.Err(); err != nil {
		return nil, err
	}
	s.mu.Lock()
	closed = s.closed
	s.mu.Unlock()
	if closed {
		return nil, errors.New("ephemeral TLS certificate source closed")
	}
	now = s.factory.now()
	if !s.expiresAt.IsZero() && !now.Before(s.expiresAt) {
		return nil, fmt.Errorf("grant expired at %s; refusing to mint %s client certificate",
			s.expiresAt.UTC().Format(time.RFC3339), s.role)
	}
	if err := s.authorize(authCtx); err != nil {
		return nil, fmt.Errorf("client certificate refresh denied: %w", err)
	}
	if err := authCtx.Err(); err != nil {
		return nil, err
	}
	s.mu.Lock()
	closed = s.closed
	s.mu.Unlock()
	if closed {
		return nil, errors.New("ephemeral TLS certificate source closed")
	}
	now = s.factory.now()
	if !s.expiresAt.IsZero() && !now.Before(s.expiresAt) {
		return nil, fmt.Errorf("grant expired at %s; refusing to mint %s client certificate",
			s.expiresAt.UTC().Format(time.RFC3339), s.role)
	}
	notAfter := now.Add(MaxEphemeralCertLifetime)
	if !s.expiresAt.IsZero() && s.expiresAt.Before(notAfter) {
		notAfter = s.expiresAt
	}

	cert, err := ca.MintClientCert(talos.MintOptions{
		Roles:      []string{s.role},
		CommonName: s.commonName,
		NotBefore:  now.Add(-time.Minute),
		NotAfter:   notAfter,
		Now:        now,
	})
	if err != nil {
		return nil, fmt.Errorf("mint ephemeral %s certificate: %w", s.role, err)
	}
	defer clear(cert.KeyPEM)

	tlsCert, privKey, err := parseEphemeralClientCert(cert.CertPEM, cert.KeyPEM)
	if err != nil {
		return nil, err
	}
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		clear(privKey)
		return nil, errors.New("ephemeral TLS certificate source closed")
	}
	s.mintedKeys = append(s.mintedKeys, privKey)
	s.mu.Unlock()
	return &tlsCert, nil
}

func (s *ephemeralCertSource) Close() {
	s.mu.Lock()
	s.closed = true
	keys := s.mintedKeys
	s.mintedKeys = nil
	s.mu.Unlock()
	for _, k := range keys {
		clear(k)
	}
}

type rpcOperation string

const (
	rpcOpNone             rpcOperation = "none"
	rpcOpRead             rpcOperation = "read"
	rpcOpUpgradeOS        rpcOperation = "UpgradeOS"
	rpcOpReboot           rpcOperation = "Reboot"
	rpcOpEtcdSnapshot     rpcOperation = "EtcdSnapshot"
	rpcOpUpgradeK8sDryRun rpcOperation = "UpgradeK8s(dry-run)"
	rpcOpUpgradeK8s       rpcOperation = "UpgradeK8s"
)

// allowedMethodsByOperation defines the exact per-operation gRPC method
// allowlist enforced by rpcGuard. Any method not explicitly listed for the
// active operation is refused fail-closed.
//
// The UpgradeK8s set is the exact set invoked by liveClient.UpgradeK8s and
// github.com/siderolabs/talos@v1.14.8/pkg/cluster/kubernetes.Upgrade:
//   - /machine.MachineService/Version (VerifyVersionCompatibility)
//   - /machine.MachineService/ImagePull (prePullImages)
//   - /machine.MachineService/ApplyConfiguration (patchNodeConfig)
//   - /cosi.resource.State/Get (checks, KubeletSpec, MachineConfig)
//   - /cosi.resource.State/List (GetBootstrapManifests)
//   - /cosi.resource.State/Watch (control-plane config & kubelet service watch)
var allowedMethodsByOperation = map[rpcOperation]map[string]struct{}{
	rpcOpRead: {
		"/machine.MachineService/Version":        {},
		"/machine.MachineService/Hostname":       {},
		"/machine.MachineService/SystemStat":     {},
		"/machine.MachineService/EtcdMemberList": {},
		"/machine.MachineService/EtcdStatus":     {},
		"/machine.MachineService/ServiceList":    {},
		"/cosi.resource.State/Get":               {},
	},
	rpcOpUpgradeOS: {
		"/machine.MachineService/Upgrade": {},
	},
	rpcOpReboot: {
		"/machine.MachineService/Reboot": {},
	},
	rpcOpEtcdSnapshot: {
		"/machine.MachineService/EtcdSnapshot": {},
	},
	rpcOpUpgradeK8sDryRun: {
		"/machine.MachineService/Version": {},
		"/cosi.resource.State/Get":        {},
		"/cosi.resource.State/List":       {},
	},
	rpcOpUpgradeK8s: {
		"/machine.MachineService/Version":            {},
		"/machine.MachineService/ImagePull":          {},
		"/machine.MachineService/ApplyConfiguration": {},
		"/cosi.resource.State/Get":                   {},
		"/cosi.resource.State/List":                  {},
		"/cosi.resource.State/Watch":                 {},
	},
}

var mutatingAllowedMethods = map[string]struct{}{
	"/machine.MachineService/Upgrade":            {},
	"/machine.MachineService/Reboot":             {},
	"/machine.MachineService/EtcdSnapshot":       {},
	"/machine.MachineService/ImagePull":          {},
	"/machine.MachineService/ApplyConfiguration": {},
}

type cosiResourceKey struct {
	namespace    string
	resourceType string
}

// allowedCOSIResources scopes COSI Get/List/Watch calls per operation to the
// exact resource (namespace, type) pairs read by liveClient and the pinned
// talos@v1.14.8 / go-kubernetes@v0.2.46 UpgradeK8s call graph.
var allowedCOSIResources = map[rpcOperation]map[string]map[cosiResourceKey]struct{}{
	rpcOpRead: {
		"/cosi.resource.State/Get": {
			{talosruntime.NamespaceName, talosruntime.BootIDType}: {},
		},
	},
	rpcOpUpgradeK8sDryRun: {
		"/cosi.resource.State/Get": {
			{talosk8sres.NamespaceName, talosk8sres.KubeletSpecType}: {},
			{talosk8sres.NamespaceName, talosk8sres.StaticPodType}:   {},
		},
		"/cosi.resource.State/List": {
			{talosk8sres.ControlPlaneNamespaceName, talosk8sres.ManifestType}: {},
		},
	},
	rpcOpUpgradeK8s: {
		"/cosi.resource.State/Get": {
			{taloscfg.NamespaceName, taloscfg.MachineConfigType}:     {},
			{talosk8sres.NamespaceName, talosk8sres.KubeletSpecType}: {},
			{talosk8sres.NamespaceName, talosk8sres.StaticPodType}:   {},
		},
		"/cosi.resource.State/List": {
			{talosk8sres.ControlPlaneNamespaceName, talosk8sres.ManifestType}: {},
		},
		"/cosi.resource.State/Watch": {
			{talosv1alpha1.NamespaceName, talosv1alpha1.ServiceType}:                         {},
			{talosk8sres.ControlPlaneNamespaceName, talosk8sres.APIServerConfigType}:         {},
			{talosk8sres.ControlPlaneNamespaceName, talosk8sres.ControllerManagerConfigType}: {},
			{talosk8sres.ControlPlaneNamespaceName, talosk8sres.SchedulerConfigType}:         {},
		},
	},
}

func checkRPCPayload(op rpcOperation, method string, req any) error {
	switch method {
	case "/machine.MachineService/ApplyConfiguration":
		applyReq, ok := req.(*machineapi.ApplyConfigurationRequest)
		if !ok || applyReq == nil {
			return fmt.Errorf("talos RPC %s requires *machine.ApplyConfigurationRequest", method)
		}
		if applyReq.GetMode() != machineapi.ApplyConfigurationRequest_NO_REBOOT {
			return fmt.Errorf("talos RPC %s mode %s is forbidden by controller guardrails (only NO_REBOOT is allowed)",
				method, applyReq.GetMode().String())
		}
	case "/cosi.resource.State/Get":
		getReq, ok := req.(*cosiapi.GetRequest)
		if !ok || getReq == nil {
			return fmt.Errorf("talos RPC %s requires *cosi.GetRequest", method)
		}
		key := cosiResourceKey{namespace: getReq.GetNamespace(), resourceType: getReq.GetType()}
		if _, allowed := allowedCOSIResources[op][method][key]; !allowed {
			return fmt.Errorf("talos RPC %s resource %s/%s is forbidden by controller guardrails (not in allowlist for operation %s)",
				method, key.namespace, key.resourceType, op)
		}
	case "/cosi.resource.State/List":
		listReq, ok := req.(*cosiapi.ListRequest)
		if !ok || listReq == nil {
			return fmt.Errorf("talos RPC %s requires *cosi.ListRequest", method)
		}
		key := cosiResourceKey{namespace: listReq.GetNamespace(), resourceType: listReq.GetType()}
		if _, allowed := allowedCOSIResources[op][method][key]; !allowed {
			return fmt.Errorf("talos RPC %s resource %s/%s is forbidden by controller guardrails (not in allowlist for operation %s)",
				method, key.namespace, key.resourceType, op)
		}
	case "/cosi.resource.State/Watch":
		watchReq, ok := req.(*cosiapi.WatchRequest)
		if !ok || watchReq == nil {
			return fmt.Errorf("talos RPC %s requires *cosi.WatchRequest", method)
		}
		key := cosiResourceKey{namespace: watchReq.GetNamespace(), resourceType: watchReq.GetType()}
		if _, allowed := allowedCOSIResources[op][method][key]; !allowed {
			return fmt.Errorf("talos RPC %s resource %s/%s is forbidden by controller guardrails (not in allowlist for operation %s)",
				method, key.namespace, key.resourceType, op)
		}
	}
	return nil
}

func defaultOperationForRole(role string) rpcOperation {
	switch role {
	case talos.RoleReader:
		return rpcOpRead
	case talos.RoleOperator:
		return rpcOpReboot
	case talos.RoleEtcdBackup:
		return rpcOpEtcdSnapshot
	default:
		// RoleAdmin starts closed (rpcOpNone) and must scope each call explicitly.
		return rpcOpNone
	}
}

func roleAllowsOperation(role string, op rpcOperation) bool {
	switch role {
	case talos.RoleReader:
		return op == rpcOpRead || op == rpcOpUpgradeK8sDryRun
	case talos.RoleOperator:
		return op == rpcOpRead || op == rpcOpReboot
	case talos.RoleEtcdBackup:
		return op == rpcOpRead || op == rpcOpEtcdSnapshot
	case talos.RoleAdmin:
		return op == rpcOpRead || op == rpcOpUpgradeOS || op == rpcOpUpgradeK8sDryRun || op == rpcOpUpgradeK8s
	default:
		return false
	}
}

// rpcGuard enforces per-operation gRPC method allowlists, approved target node
// hosts, read-only mode, and mutation-boundary authorization callbacks on every
// gRPC call made by liveClient.
type rpcGuard struct {
	role         string
	allowedHosts map[string]struct{}

	mu       sync.Mutex
	op       rpcOperation
	readOnly bool
	onMutate func(context.Context) error
}

func newRPCGuard(role string, allowedHosts map[string]struct{}) *rpcGuard {
	return &rpcGuard{
		role:         role,
		allowedHosts: allowedHosts,
		op:           defaultOperationForRole(role),
		readOnly:     role == talos.RoleReader,
	}
}

func (g *rpcGuard) withOperation(op rpcOperation, onMutate func(context.Context) error) func() {
	g.mu.Lock()
	prevOp := g.op
	prevOnMutate := g.onMutate
	g.op = op
	g.onMutate = onMutate
	g.mu.Unlock()
	return func() {
		g.mu.Lock()
		g.op = prevOp
		g.onMutate = prevOnMutate
		g.mu.Unlock()
	}
}

func (g *rpcGuard) setUpgradeK8sMutation(allowApply bool, onMutate func(context.Context) error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if allowApply {
		g.op = rpcOpUpgradeK8s
		g.onMutate = onMutate
	} else {
		g.op = defaultOperationForRole(g.role)
		g.onMutate = nil
	}
}

func (g *rpcGuard) setReadOnly(ro bool) {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.readOnly = ro || g.role == talos.RoleReader
}

func isMutatingTalosMethod(method string) bool {
	_, ok := mutatingAllowedMethods[method]
	return ok
}

func (g *rpcGuard) check(ctx context.Context, method string) error {
	_, err := g.checkAccess(ctx, method, nil, false)
	return err
}

func (g *rpcGuard) checkAccess(ctx context.Context, method string, req any, verifyPayload bool) (rpcOperation, error) {
	if md, ok := metadata.FromOutgoingContext(ctx); ok {
		for _, key := range []string{"nodes", "node"} {
			for _, raw := range md.Get(key) {
				for _, target := range strings.Split(raw, ",") {
					target = strings.TrimSpace(target)
					if target == "" {
						continue
					}
					host := talos.EndpointHost(target)
					if _, allowed := g.allowedHosts[host]; !allowed {
						return rpcOpNone, fmt.Errorf("talos RPC %s targets unapproved node %q (outside grant endpoints)", method, target)
					}
				}
			}
		}
	}

	g.mu.Lock()
	op := g.op
	readOnly := g.readOnly
	onMutate := g.onMutate
	g.mu.Unlock()

	mutating := isMutatingTalosMethod(method)
	if mutating && readOnly {
		return rpcOpNone, fmt.Errorf("talos RPC %s is forbidden in read-only / dry-run mode", method)
	}

	if !roleAllowsOperation(g.role, op) {
		return rpcOpNone, fmt.Errorf("talos RPC %s is forbidden by controller guardrails (role %s cannot run operation %s)", method, g.role, op)
	}
	allowed := allowedMethodsByOperation[op]
	if _, ok := allowed[method]; !ok {
		return rpcOpNone, fmt.Errorf("talos RPC %s is forbidden by controller guardrails (not in allowlist for operation %s)", method, op)
	}

	if verifyPayload {
		if err := checkRPCPayload(op, method, req); err != nil {
			return rpcOpNone, err
		}
	}

	if mutating && onMutate != nil {
		if err := onMutate(ctx); err != nil {
			return rpcOpNone, fmt.Errorf("mutation-boundary check failed before %s: %w", method, err)
		}
	}
	return op, nil
}

func (g *rpcGuard) unaryInterceptor(
	ctx context.Context,
	method string,
	req, reply any,
	cc *grpc.ClientConn,
	invoker grpc.UnaryInvoker,
	opts ...grpc.CallOption,
) error {
	if _, err := g.checkAccess(ctx, method, req, true); err != nil {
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
	op, err := g.checkAccess(ctx, method, nil, false)
	if err != nil {
		return nil, err
	}
	if method == "/cosi.resource.State/List" || method == "/cosi.resource.State/Watch" {
		streamCtx, cancel := context.WithCancel(ctx)
		cs, err := streamer(streamCtx, desc, cc, method, opts...)
		if err != nil {
			cancel()
			return nil, err
		}
		return &guardedClientStream{
			ClientStream: cs,
			op:           op,
			method:       method,
			cancel:       cancel,
		}, nil
	}
	return streamer(ctx, desc, cc, method, opts...)
}

type guardedClientStream struct {
	grpc.ClientStream
	op     rpcOperation
	method string
	cancel context.CancelFunc
}

func (s *guardedClientStream) SendMsg(m any) error {
	if err := checkRPCPayload(s.op, s.method, m); err != nil {
		s.cancel()
		return err
	}
	if err := s.ClientStream.SendMsg(m); err != nil {
		s.cancel()
		return err
	}
	return nil
}

func (s *guardedClientStream) RecvMsg(m any) error {
	err := s.ClientStream.RecvMsg(m)
	if err != nil {
		s.cancel()
	}
	return err
}

type liveClient struct {
	raw                     *talosclient.Client
	tlsCfg                  *tls.Config
	privKey                 ed25519.PrivateKey
	factory                 *LiveClientFactory
	role                    string
	commonName              string
	expiresAt               time.Time
	serverCAPEM             []byte
	allowedHosts            map[string]struct{}
	guard                   *rpcGuard
	dialOpts                []grpc.DialOption
	kubeConfig              *rest.Config
	convergencePollInterval time.Duration
}

func (c *liveClient) Close() error {
	if c == nil || c.raw == nil {
		return nil
	}
	return c.raw.Close()
}

func (c *liveClient) NodeVersion(ctx context.Context, endpoint string) (string, error) {
	if c.guard != nil {
		defer c.guard.withOperation(rpcOpRead, nil)()
	}
	nodeCtx := talosclient.WithNode(ctx, talos.EndpointHost(endpoint))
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
	if c.guard != nil {
		defer c.guard.withOperation(rpcOpRead, nil)()
	}
	nodeCtx := talosclient.WithNode(ctx, talos.EndpointHost(endpoint))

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
		var bootTime uint64
		// Also query SystemStat (best-effort) so cross-version upgrades
		// (for example Talos 1.13 -> 1.14) have a shared boot-time proof and
		// legacy hostnames remain available if Hostname RPC was absent.
		if statResp, sErr := c.raw.MachineClient.SystemStat(nodeCtx, &emptypb.Empty{}); sErr == nil {
			for _, msg := range statResp.GetMessages() {
				if identity == "" {
					//nolint:staticcheck // Metadata.Hostname is used only as a fallback when Hostname RPC is unavailable on legacy Talos.
					if h := strings.TrimSpace(msg.GetMetadata().GetHostname()); h != "" {
						identity = h
					}
				}
				if bootTime == 0 && msg.GetBootTime() > 0 {
					bootTime = msg.GetBootTime()
				}
			}
		}
		if identity == "" {
			return NodeBootProof{}, fmt.Errorf("empty node identity reported by %s", endpoint)
		}
		proof := "boot-id:" + bootID
		if bootTime > 0 {
			proof = fmt.Sprintf("boot-id:%s;boot-time:%d", bootID, bootTime)
		}
		return NodeBootProof{
			BootID:   proof,
			Identity: identity,
		}, nil
	}

	if !isUnsupportedCOSIResourceError(err) {
		return NodeBootProof{}, fmt.Errorf("query boot ID on %s: %w", endpoint, err)
	}

	// Legacy Talos (< 1.14) fallback: MachineService.SystemStat is readable
	// with os:reader and reports kernel boot timestamp in seconds since epoch.
	statResp, sErr := c.raw.MachineClient.SystemStat(nodeCtx, &emptypb.Empty{})
	if sErr != nil {
		return NodeBootProof{}, fmt.Errorf("query legacy boot time via SystemStat on %s (COSI runtime.BootID %v): %w", endpoint, status.Code(err), sErr)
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

// isUnsupportedCOSIResourceError recognizes the exact responses Talos returns
// when COSI runtime.BootID (added in Talos 1.14) is absent: NotFound,
// Unimplemented, and the Talos 1.10-1.13 COSI access-filter PermissionDenied
// message `resource type "<type>" is not supported`. Generic RBAC or
// authorization PermissionDenied errors return false and fail closed.
func isUnsupportedCOSIResourceError(err error) bool {
	if err == nil {
		return false
	}
	if cosistate.IsNotFoundError(err) {
		return true
	}
	st, ok := status.FromError(err)
	if !ok {
		return false
	}
	switch st.Code() {
	case codes.NotFound, codes.Unimplemented:
		return true
	case codes.PermissionDenied:
		return st.Message() == fmt.Sprintf("resource type %q is not supported", talosruntime.BootIDType)
	default:
		return false
	}
}

// EtcdHealth queries etcd membership across all configured etcd endpoints,
// fails closed on membership or leader disagreement, and counts distinct
// healthy voting member IDs so aliased endpoints cannot mask an unhealthy
// member.
func (c *liveClient) EtcdHealth(ctx context.Context, endpoints []string) (EtcdHealth, error) {
	if c.guard != nil {
		defer c.guard.withOperation(rpcOpRead, nil)()
	}
	if len(endpoints) == 0 {
		return EtcdHealth{}, errors.New("no endpoints configured for etcd health check")
	}

	var expectedVoters map[uint64]struct{}
	var memberErrs []string
	for _, ep := range endpoints {
		nodeCtx := talosclient.WithNode(ctx, talos.EndpointHost(ep))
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
		nodeCtx := talosclient.WithNode(ctx, talos.EndpointHost(ep))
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
	if c.guard != nil {
		defer c.guard.withOperation(rpcOpRead, nil)()
	}
	nodeCtx := talosclient.WithNode(ctx, talos.EndpointHost(endpoint))
	resp, err := c.raw.ServiceList(nodeCtx)
	if err != nil {
		return fmt.Errorf("list services on %s: %w", endpoint, err)
	}
	if len(resp.GetMessages()) == 0 {
		return fmt.Errorf("empty service list from %s", endpoint)
	}
	totalServices := 0
	var unhealthy []string
	for _, msg := range resp.GetMessages() {
		for _, svc := range msg.GetServices() {
			totalServices++
			state := svc.GetState()
			if state != "Running" && state != "Finished" {
				unhealthy = append(unhealthy, fmt.Sprintf("%s (%s)", svc.GetId(), state))
				continue
			}
			if svc.GetHealth() != nil && !svc.GetHealth().GetHealthy() {
				unhealthy = append(unhealthy, fmt.Sprintf("%s (%s)", svc.GetId(), state))
			}
		}
	}
	if totalServices == 0 {
		return fmt.Errorf("no services reported by %s", endpoint)
	}
	if len(unhealthy) > 0 {
		return fmt.Errorf("unhealthy services on %s: %s", endpoint, strings.Join(unhealthy, ", "))
	}
	return nil
}

// UpgradeOS invokes Talos MachineClient.Upgrade on a single node with hardcoded
// Preserve=true, Stage=false, Force=false.
func (c *liveClient) UpgradeOS(ctx context.Context, endpoint, image string, rebootMode v1alpha1.TalosRebootMode) error {
	if c.guard != nil {
		defer c.guard.withOperation(rpcOpUpgradeOS, nil)()
	}
	nodeCtx := talosclient.WithNode(ctx, talos.EndpointHost(endpoint))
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

// pinnedNode records the preflight-verified identity, SDK IP, and role of one
// Kubernetes node participating in an UpgradeK8s rollout.
type pinnedNode struct {
	Name           string
	IP             string
	IsControlPlane bool
}

// pinnedClusterNodes pins the exact cluster node set (names, SDK IPs, roles,
// and control-plane discovery order) from preflight through Talos SDK
// rediscovery and post-rollout convergence verification.
type pinnedClusterNodes struct {
	byName      map[string]pinnedNode
	byIP        map[string]pinnedNode
	cpNodes     map[string]pinnedNode
	workerNodes map[string]pinnedNode
	cpNames     []string // discovery order preserved; cpIPs[0] matches Talos SDK controlPlaneNodes[0]
	cpIPs       []string
	workerIPs   []string
}

func (p *pinnedClusterNodes) verifyNodeList(list *corev1.NodeList, labelSelector string) error {
	if p == nil {
		return nil
	}
	var expected map[string]pinnedNode
	requireFirstCP := false
	switch {
	case strings.Contains(labelSelector, "!node-role.kubernetes.io/control-plane"):
		expected = p.workerNodes
	case strings.Contains(labelSelector, "node-role.kubernetes.io/control-plane"):
		expected = p.cpNodes
		requireFirstCP = true
	default:
		expected = p.byName
		// Talos SDK NodeIPs lists nodes with an empty ListOptions selector and
		// derives controlPlaneNodes[0] from the first control-plane node in
		// the unfiltered list, so enforce first-CP parity here too.
		requireFirstCP = true
	}

	seenNames := make(map[string]struct{}, len(list.Items))
	seenIPs := make(map[string]struct{}, len(list.Items))
	firstCPIP := ""
	for i := range list.Items {
		n := &list.Items[i]
		if !isK8sNodeReady(n) {
			return fmt.Errorf("SDK discovered Kubernetes node %q that is not Ready", n.Name)
		}
		ip := nodeSDKAddress(n)
		if ip == "" {
			return fmt.Errorf("SDK discovered cluster node %q with no usable IP address", n.Name)
		}
		if _, dup := seenNames[n.Name]; dup {
			return fmt.Errorf("SDK discovered duplicate cluster node name %q", n.Name)
		}
		if _, dup := seenIPs[ip]; dup {
			return fmt.Errorf("SDK discovered duplicate cluster node IP %s (node %q)", ip, n.Name)
		}
		seenNames[n.Name] = struct{}{}
		seenIPs[ip] = struct{}{}

		pinned, ok := expected[n.Name]
		if !ok {
			return fmt.Errorf("SDK discovered unapproved cluster node %q (ip=%s) outside verified UpgradeK8s node set", n.Name, ip)
		}
		if pinned.IP != ip {
			return fmt.Errorf("SDK discovered cluster node %q with remapped IP %s (pinned %s)", n.Name, ip, pinned.IP)
		}
		_, isCP := n.Labels["node-role.kubernetes.io/control-plane"]
		if isCP != pinned.IsControlPlane {
			return fmt.Errorf("SDK discovered cluster node %q with changed control-plane role (got %v, pinned %v)", n.Name, isCP, pinned.IsControlPlane)
		}
		if isCP && firstCPIP == "" {
			firstCPIP = ip
		}
	}
	if len(seenNames) != len(expected) {
		return fmt.Errorf("SDK discovered %d cluster nodes for selector %q (expected %d pinned nodes)", len(seenNames), labelSelector, len(expected))
	}
	if requireFirstCP && len(p.cpIPs) > 0 {
		if firstCPIP != p.cpIPs[0] {
			return fmt.Errorf("SDK control-plane node discovery order changed (first IP %s != preflight manifest source %s)", firstCPIP, p.cpIPs[0])
		}
	}
	return nil
}

func (p *pinnedClusterNodes) equalTo(other *pinnedClusterNodes) error {
	if p == nil || other == nil {
		return errors.New("missing pinned cluster node set")
	}
	if len(p.byName) != len(other.byName) {
		return fmt.Errorf("post-rollout cluster node count %d differs from preflight pinned count %d", len(other.byName), len(p.byName))
	}
	for name, want := range p.byName {
		got, ok := other.byName[name]
		if !ok {
			return fmt.Errorf("preflight pinned cluster node %q is missing after rollout", name)
		}
		if got != want {
			return fmt.Errorf("cluster node %q changed during rollout (got ip=%s cp=%v, pinned ip=%s cp=%v)",
				name, got.IP, got.IsControlPlane, want.IP, want.IsControlPlane)
		}
	}
	return nil
}

// k8sMutationGuard wraps the controller's Kubernetes HTTP transport for
// UpgradeK8s so:
//   - dry-run/read-only runs reject every non-GET/HEAD/OPTIONS request,
//   - live runs reject forbidden resources (jita CRDs, Secrets, admission
//     policies, token requests) and any write outside the preflight-verified
//     Talos bootstrap manifest allowlist (supporting both JSON and protobuf
//     client-go encodings),
//   - every live Kubernetes mutation invokes onMutate (re-verifying live
//     AccessRequest authorization, approved plan digest, grant expiry, and
//     cluster health), and
//   - GET /api/v1/nodes verifies the exact pinned node set (count, Ready,
//     no duplicates, unchanged IPs/roles, and control-plane manifest source
//     order) for both JSON and protobuf responses.
type k8sMutationGuard struct {
	base           http.RoundTripper
	readOnly       bool
	onMutate       func(context.Context) error
	allowedTargets map[k8sMutationTarget]struct{}
	pinnedNodes    *pinnedClusterNodes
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
		if subresource != "" {
			return nil, fmt.Errorf("kubernetes %s %s subresource %q is forbidden by controller guardrails", method, req.URL.Path, subresource)
		}
		if isForbiddenK8sMutation(group, resource, subresource) {
			return nil, fmt.Errorf("kubernetes %s %s is forbidden by controller guardrails", method, req.URL.Path)
		}

		// For collection POST (Create), inspect metadata.name/namespace from
		// the request body (JSON or protobuf) without consuming it so the
		// allowlist still binds to exact manifest object identities.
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
			objName, objNS, err := extractK8sObjectMeta(req.Header.Get("Content-Type"), bodyBytes)
			if err != nil {
				return nil, fmt.Errorf("decode Kubernetes %s %s request body for guardrail check: %w", method, req.URL.Path, err)
			}
			checkName = objName
			if checkNS == "" {
				checkNS = objNS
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
	// SDK's own NodeIPs(ctx, ...) calls, supporting both stock client-go
	// protobuf and JSON responses.
	watchParam := strings.ToLower(req.URL.Query().Get("watch"))
	isNonWatchNodeList := path.Clean(req.URL.Path) == "/api/v1/nodes" &&
		(watchParam == "" || watchParam == "false" || watchParam == "0")
	if method == http.MethodGet &&
		isNonWatchNodeList &&
		g.pinnedNodes != nil &&
		resp.StatusCode == http.StatusOK &&
		resp.Body != nil {
		bodyBytes, readErr := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		if readErr != nil {
			return nil, fmt.Errorf("read Kubernetes node list for scope verification: %w", readErr)
		}
		list, decErr := decodeK8sNodeList(resp.Header.Get("Content-Type"), bodyBytes)
		if decErr != nil {
			return nil, fmt.Errorf("decode Kubernetes node list for scope verification: %w", decErr)
		}
		if vErr := g.pinnedNodes.verifyNodeList(list, req.URL.Query().Get("labelSelector")); vErr != nil {
			return nil, vErr
		}
		resp.Body = io.NopCloser(bytes.NewReader(bodyBytes))
	}

	return resp, nil
}

func decodeK8sNodeList(contentType string, body []byte) (*corev1.NodeList, error) {
	mediaType := "application/json"
	if strings.TrimSpace(contentType) != "" {
		if mt, _, err := mime.ParseMediaType(contentType); err == nil && mt != "" {
			mediaType = mt
		}
	}
	info, ok := k8sruntime.SerializerInfoForMediaType(k8sscheme.Codecs.SupportedMediaTypes(), mediaType)
	if !ok {
		return nil, fmt.Errorf("unsupported Kubernetes NodeList Content-Type %q", contentType)
	}
	decoder := k8sscheme.Codecs.DecoderToVersion(info.Serializer, corev1.SchemeGroupVersion)
	var list corev1.NodeList
	if _, _, err := decoder.Decode(body, &schema.GroupVersionKind{Group: "", Version: "v1", Kind: "NodeList"}, &list); err != nil {
		return nil, err
	}
	return &list, nil
}

func extractK8sObjectMeta(contentType string, body []byte) (name, namespace string, err error) {
	mediaType := "application/json"
	if strings.TrimSpace(contentType) != "" {
		if mt, _, pErr := mime.ParseMediaType(contentType); pErr == nil && mt != "" {
			mediaType = mt
		}
	}
	if mediaType == "application/vnd.kubernetes.protobuf" {
		info, ok := k8sruntime.SerializerInfoForMediaType(k8sscheme.Codecs.SupportedMediaTypes(), mediaType)
		if !ok {
			return "", "", fmt.Errorf("unsupported Kubernetes protobuf Content-Type %q", contentType)
		}
		obj, _, dErr := info.Serializer.Decode(body, nil, nil)
		if dErr != nil {
			return "", "", dErr
		}
		acc, aErr := k8smeta.Accessor(obj)
		if aErr != nil {
			return "", "", aErr
		}
		return acc.GetName(), acc.GetNamespace(), nil
	}
	var metaObj struct {
		Metadata struct {
			Name      string `json:"name"`
			Namespace string `json:"namespace"`
		} `json:"metadata"`
	}
	if uErr := json.Unmarshal(body, &metaObj); uErr != nil {
		return "", "", uErr
	}
	return metaObj.Metadata.Name, metaObj.Metadata.Namespace, nil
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
	raw            *talosclient.Client
	allowedHosts   map[string]struct{}
	kubeConfig     *rest.Config
	readOnly       bool
	onMutate       func(context.Context) error
	allowedTargets map[k8sMutationTarget]struct{}
	pinnedNodes    *pinnedClusterNodes

	mu     sync.Mutex
	helper *talosk8sclient.Client
}

func (p *scopedK8sProvider) Client(endpoints ...string) (*talosclient.Client, error) {
	for _, ep := range endpoints {
		host := talos.EndpointHost(ep)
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
			base:           rt,
			readOnly:       p.readOnly,
			onMutate:       p.onMutate,
			allowedTargets: p.allowedTargets,
			pinnedNodes:    p.pinnedNodes,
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

// errNotDispatched marks an error returned by UpgradeK8s before any mutating
// Talos or Kubernetes RPC was attempted (strictly during read-only preflight).
var errNotDispatched = errors.New("operation not dispatched")

type notDispatchedError struct {
	err error
}

func (e notDispatchedError) Error() string { return e.err.Error() }
func (e notDispatchedError) Unwrap() error { return e.err }
func (e notDispatchedError) Is(target error) bool {
	return target == errNotDispatched
}

func markNotDispatched(err error) error {
	if err == nil {
		return nil
	}
	return notDispatchedError{err: err}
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
		return "", "", markNotDispatched(err)
	}
	if len(req.AllowedEndpoints) == 0 {
		return "", "", markNotDispatched(errors.New("UpgradeK8s requires approved grant endpoints"))
	}
	if c.kubeConfig == nil {
		return "", "", markNotDispatched(errors.New("UpgradeK8s requires controller Kubernetes rest.Config (scoped ServiceAccount identity)"))
	}

	// Unwrapped client used strictly for read-only inspection and
	// SelfSubjectAccessReview preflight checks.
	inspectCS, err := kubernetes.NewForConfig(rest.CopyConfig(c.kubeConfig))
	if err != nil {
		return "", "", markNotDispatched(fmt.Errorf("create scoped Kubernetes inspection client: %w", err))
	}

	// 1. Verify cluster-wide node scope (strict IP match mirroring Talos SDK
	// NodeIPs, never name-only) and Ready state against approved endpoints,
	// pinning the exact cluster node set and control-plane discovery order.
	pinned, kubeletVersions, err := inspectClusterNodesForUpgradeK8s(ctx, inspectCS, req.AllowedEndpoints)
	if err != nil {
		return "", "", markNotDispatched(err)
	}
	cpHost := talos.EndpointHost(req.ControlPlaneEndpoint)
	if _, ok := c.allowedHosts[cpHost]; !ok {
		return "", "", markNotDispatched(fmt.Errorf("selected control-plane endpoint %q is outside approved grant endpoints", req.ControlPlaneEndpoint))
	}
	if !slices.Contains(pinned.cpIPs, cpHost) {
		return "", "", markNotDispatched(fmt.Errorf("selected control-plane endpoint %q is not among Ready control-plane Kubernetes nodes %v", req.ControlPlaneEndpoint, pinned.cpIPs))
	}
	// Dial ONLY the pinned control-plane Talos API endpoint for UpgradeK8s so
	// worker nodes are reached exclusively via apid node-routing metadata while
	// c.guard continues enforcing c.allowedHosts on every outgoing RPC.
	// Use a dynamic GetClientCertificate source when backed by LiveClientFactory
	// so long-running multi-node UpgradeK8s rollouts survive TLS reconnects
	// past MaxEphemeralCertLifetime (5m) while gating every re-mint on live
	// authorization and grant expiry.
	cpTLSCfg := c.tlsCfg
	if c.factory != nil {
		refreshAuth := req.AuthorizeCertRefresh
		if refreshAuth == nil {
			refreshAuth = req.AuthorizeMutation
		}
		// Only attach dynamic GetClientCertificate re-minting when a live
		// authorization callback is supplied; otherwise keep the initial
		// <= 5m static certificate so refresh is never ungated.
		if refreshAuth != nil {
			certSource := &ephemeralCertSource{
				parentCtx:   ctx,
				factory:     c.factory,
				role:        c.role,
				commonName:  c.commonName,
				expiresAt:   c.expiresAt,
				serverCAPEM: c.serverCAPEM,
				authorize:   refreshAuth,
			}
			var tErr error
			cpTLSCfg, tErr = certSource.tlsConfig()
			if tErr != nil {
				return "", "", markNotDispatched(fmt.Errorf("configure refreshing TLS credentials for UpgradeK8s: %w", tErr))
			}
			// Registered before cpRaw.Close so cpRaw closes first (LIFO) before
			// minted private keys are zeroed.
			defer certSource.Close()
		}
	}
	cpRaw, err := talosclient.New(
		ctx,
		talosclient.WithTLSConfig(cpTLSCfg),
		talosclient.WithEndpoints(req.ControlPlaneEndpoint),
		talosclient.WithGRPCDialOptions(c.dialOpts...),
	)
	if err != nil {
		return "", "", markNotDispatched(fmt.Errorf("connect to pinned control-plane Talos endpoint %s: %w", req.ControlPlaneEndpoint, err))
	}
	defer func() { _ = cpRaw.Close() }()
	// Scope rpcGuard to read-only UpgradeK8s inspection/preflight before
	// reading bootstrap manifests; live rollout explicitly widens to
	// rpcOpUpgradeK8s only after RBAC preflight passes.
	if c.guard != nil {
		defer c.guard.withOperation(rpcOpUpgradeK8sDryRun, nil)()
	}
	// 2. Inspect EVERY control-plane node's required Running+Ready pods
	// (kube-apiserver, kube-controller-manager, kube-scheduler), authoritative
	// kube-proxy DaemonSet + per-node pods, authoritative coredns Deployment +
	// pods, and ALL node kubelets, validating every version against
	// no-downgrade, maxMinorStep, and maxVersion before making any Talos RPC.
	componentVersions, observedAddons, componentsConverged, err := inspectEnabledComponents(ctx, inspectCS, pinned, pinnedAddons{}, false)
	if err != nil {
		return "", "", markNotDispatched(err)
	}
	allVersions := make([]talos.Semver, 0, len(componentVersions)+len(kubeletVersions))
	allVersions = append(allVersions, componentVersions...)
	allVersions = append(allVersions, kubeletVersions...)

	minVer := allVersions[0]
	allVersionsAtTarget := true
	for _, v := range allVersions {
		if err := talos.ValidateVersionStep(v, targetVer, req.MaxMinorStep, req.MaxVersion); err != nil {
			return minVer.String(), "", markNotDispatched(fmt.Errorf("cluster component/kubelet at %s cannot upgrade to %s: %w", v, targetVer, err))
		}
		if v.Compare(minVer) < 0 {
			minVer = v
		}
		if v.Compare(targetVer) != 0 {
			allVersionsAtTarget = false
		}
	}

	// Talos SDK PerformManifestsSync reads bootstrap manifests from its first
	// discovered control-plane IP (options.controlPlaneNodes[0]). Preflight
	// MUST inspect that exact source node so the allowlist and expected
	// add-on workloads match execution.
	manifestSourceIP := pinned.cpIPs[0]

	addons := observedAddons
	var bootstrapObjects []*unstructured.Unstructured
	if !req.DryRun {
		bootstrapObjects, err = manifests.GetBootstrapManifests(talosclient.WithNode(ctx, manifestSourceIP), cpRaw.COSI, nil)
		if err != nil {
			return minVer.String(), "", markNotDispatched(fmt.Errorf("read Talos bootstrap manifests from %s: %w", manifestSourceIP, err))
		}
		addons.merge(extractAddonsFromManifests(bootstrapObjects))
	} else if objs, bErr := manifests.GetBootstrapManifests(talosclient.WithNode(ctx, manifestSourceIP), cpRaw.COSI, nil); bErr == nil {
		addons.merge(extractAddonsFromManifests(objs))
	}

	if allVersionsAtTarget && componentsConverged {
		addonsConverged := true
		if addons.expectKubeProxy || addons.expectCoreDNS || addons.expectedCoreDNSImage != "" {
			if _, _, converged, cErr := inspectEnabledComponents(ctx, inspectCS, pinned, addons, false); cErr != nil {
				return minVer.String(), "", markNotDispatched(cErr)
			} else {
				addonsConverged = converged
			}
		}
		if addonsConverged {
			return minVer.String(), fmt.Sprintf("all control-plane components, kubelets, and enabled cluster add-ons are already at Kubernetes %s", targetVer), nil
		}
	}

	path, err := k8supgrade.NewPath(strings.TrimPrefix(minVer.String(), "v"), strings.TrimPrefix(targetVer.String(), "v"))
	if err != nil {
		return minVer.String(), "", markNotDispatched(fmt.Errorf("construct Kubernetes upgrade path %s -> %s: %w", minVer, targetVer, err))
	}

	var logBuf bytes.Buffer
	logWriter := &boundedBuffer{buf: &logBuf, limit: maxStatusSummaryBytes * 4}

	// 3. Dry-run is strictly read-only on BOTH Talos and Kubernetes transports.
	if req.DryRun {
		c.guard.setReadOnly(true)
		defer c.guard.setReadOnly(c.role == talos.RoleReader)

		provider := &scopedK8sProvider{
			raw:          cpRaw,
			allowedHosts: c.allowedHosts,
			kubeConfig:   c.kubeConfig,
			readOnly:     true,
			pinnedNodes:  pinned,
		}
		defer func() { _ = provider.K8sClose() }()

		restCfg, err := provider.K8sRestConfig(ctx)
		if err != nil {
			return minVer.String(), "", markNotDispatched(err)
		}
		checks, err := k8supgrade.NewChecks(path, cpRaw.COSI, restCfg, pinned.cpIPs, pinned.workerIPs, func(format string, args ...any) {
			_, _ = fmt.Fprintf(logWriter, format+"\n", args...)
		})
		if err != nil {
			return minVer.String(), "", markNotDispatched(fmt.Errorf("initialize Kubernetes upgrade compatibility checks: %w", err))
		}
		if err := checks.Run(ctx); err != nil {
			return minVer.String(), "", markNotDispatched(fmt.Errorf("dry-run Kubernetes compatibility checks %s -> %s failed: %w", minVer, targetVer, err))
		}
		return minVer.String(), fmt.Sprintf("dry-run verified cluster-wide Kubernetes %s -> %s (%d control-plane, %d worker nodes)",
			minVer, targetVer, len(pinned.cpIPs), len(pinned.workerIPs)), nil
	}

	// 4. Preflight Kubernetes RBAC and bootstrap manifest scope BEFORE the
	// first Talos mutation so missing watch, namespace, workload-inspect, or
	// manifest-sync permissions fail cleanly instead of leaving a
	// half-upgraded cluster.
	allowedTargets, err := preflightUpgradeK8sRBAC(ctx, inspectCS, bootstrapObjects)
	if err != nil {
		return minVer.String(), "", markNotDispatched(fmt.Errorf("UpgradeK8s RBAC preflight failed before any mutation: %w", err))
	}

	// 5. Live rollout: arm ApplyConfiguration and mutation-boundary callbacks
	// on BOTH the Talos gRPC interceptor and the Kubernetes HTTP transport.
	// Explicitly set NoPrune=true so SSA never deletes obsolete resources
	// outside the preflight-verified allowlist.
	provider := &scopedK8sProvider{
		raw:            cpRaw,
		allowedHosts:   c.allowedHosts,
		kubeConfig:     c.kubeConfig,
		readOnly:       false,
		onMutate:       req.AuthorizeMutation,
		allowedTargets: allowedTargets,
		pinnedNodes:    pinned,
	}
	defer func() { _ = provider.K8sClose() }()

	defer c.guard.withOperation(rpcOpUpgradeK8s, req.AuthorizeMutation)()

	opts := talosk8s.UpgradeOptions{
		DryRun:                 false,
		NoPrune:                true,
		ControlPlaneEndpoint:   cpHost,
		LogOutput:              logWriter,
		PrePullImages:          true,
		UpgradeKubelet:         true,
		EncoderOpt:             encoder.WithComments(encoder.CommentsDisabled),
		InventoryPolicy:        ssa.InventoryPolicyAdoptIfNoInventory,
		ReconcileTimeout:       5 * time.Minute,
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

	// 6. Post-rollout convergence verification: poll under the grant deadline
	// until the controller's stricter checks converge (exact pinned node set
	// Ready with every kubelet at targetVer, every control-plane component pod
	// on every control-plane node Running+Ready at targetVer, and all pinned
	// kube-proxy/coredns workloads converged with controller-owned
	// Running+Ready pods).
	if err := waitForK8sConverged(ctx, inspectCS, req.AllowedEndpoints, pinned, targetVer, addons, c.convergencePollInterval); err != nil {
		return minVer.String(), "", fmt.Errorf("post-rollout Kubernetes convergence check failed: %w", err)
	}

	return minVer.String(), fmt.Sprintf("upgraded cluster-wide Kubernetes %s -> %s (%d control-plane, %d worker nodes)",
		minVer, targetVer, len(pinned.cpIPs), len(pinned.workerIPs)), nil
}

func preflightUpgradeK8sRBAC(
	ctx context.Context,
	cs kubernetes.Interface,
	objects []*unstructured.Unstructured,
) (map[k8sMutationTarget]struct{}, error) {
	// Verify all read permissions required by Talos SDK rollout watcher,
	// SSA inventory namespace check, and pre/post workload convergence checks
	// before any mutation.
	baseChecks := []authzv1.ResourceAttributes{
		{Group: "", Resource: "nodes", Verb: "get"},
		{Group: "", Resource: "nodes", Verb: "list"},
		{Group: "", Resource: "namespaces", Name: constants.KubernetesInventoryNamespace, Verb: "get"},
		{Group: "", Namespace: "kube-system", Resource: "pods", Verb: "get"},
		{Group: "", Namespace: "kube-system", Resource: "pods", Verb: "list"},
		{Group: "", Namespace: "kube-system", Resource: "pods", Verb: "watch"},
		{Group: "apps", Namespace: "kube-system", Resource: "daemonsets", Name: "kube-proxy", Verb: "get"},
		{Group: "apps", Namespace: "kube-system", Resource: "deployments", Name: "coredns", Verb: "get"},
		{Group: "apps", Namespace: "kube-system", Resource: "replicasets", Verb: "list"},
	}
	for _, ra := range baseChecks {
		if err := requireSSAR(ctx, cs, ra); err != nil {
			return nil, err
		}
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
	// Kubernetes authorizes collection POST (create) against an empty resource
	// Name (not the object's name), while get/patch/update authorize by name.
	type ssarKey struct {
		group, resource, namespace, name, verb string
	}
	checked := make(map[ssarKey]struct{})
	for target := range allowed {
		for _, verb := range []string{"get", "create", "patch", "update"} {
			checkName := target.Name
			if verb == "create" {
				checkName = ""
			}
			k := ssarKey{target.Group, target.Resource, target.Namespace, checkName, verb}
			if _, done := checked[k]; done {
				continue
			}
			checked[k] = struct{}{}
			if err := requireSSAR(ctx, cs, authzv1.ResourceAttributes{
				Group:     target.Group,
				Resource:  target.Resource,
				Namespace: target.Namespace,
				Name:      checkName,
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

type k8sConvergenceReader interface {
	ListNodes(ctx context.Context) (*corev1.NodeList, error)
	GetDaemonSet(ctx context.Context, namespace, name string) (*appsv1.DaemonSet, error)
	GetDeployment(ctx context.Context, namespace, name string) (*appsv1.Deployment, error)
	ListReplicaSets(ctx context.Context, namespace string, selector labels.Selector) (*appsv1.ReplicaSetList, error)
	ListPods(ctx context.Context, namespace string) (*corev1.PodList, error)
}

type clientsetConvergenceReader struct {
	cs kubernetes.Interface
}

func (r clientsetConvergenceReader) ListNodes(ctx context.Context) (*corev1.NodeList, error) {
	return r.cs.CoreV1().Nodes().List(ctx, metav1.ListOptions{})
}

func (r clientsetConvergenceReader) GetDaemonSet(ctx context.Context, namespace, name string) (*appsv1.DaemonSet, error) {
	return r.cs.AppsV1().DaemonSets(namespace).Get(ctx, name, metav1.GetOptions{})
}

func (r clientsetConvergenceReader) GetDeployment(ctx context.Context, namespace, name string) (*appsv1.Deployment, error) {
	return r.cs.AppsV1().Deployments(namespace).Get(ctx, name, metav1.GetOptions{})
}

func (r clientsetConvergenceReader) ListReplicaSets(ctx context.Context, namespace string, selector labels.Selector) (*appsv1.ReplicaSetList, error) {
	return r.cs.AppsV1().ReplicaSets(namespace).List(ctx, metav1.ListOptions{LabelSelector: selector.String()})
}

func (r clientsetConvergenceReader) ListPods(ctx context.Context, namespace string) (*corev1.PodList, error) {
	return r.cs.CoreV1().Pods(namespace).List(ctx, metav1.ListOptions{})
}

type controllerReaderConvergenceAdapter struct {
	reader k8sclient.Reader
}

func (r controllerReaderConvergenceAdapter) ListNodes(ctx context.Context) (*corev1.NodeList, error) {
	var list corev1.NodeList
	if err := r.reader.List(ctx, &list); err != nil {
		return nil, err
	}
	return &list, nil
}

func (r controllerReaderConvergenceAdapter) GetDaemonSet(ctx context.Context, namespace, name string) (*appsv1.DaemonSet, error) {
	var ds appsv1.DaemonSet
	if err := r.reader.Get(ctx, types.NamespacedName{Namespace: namespace, Name: name}, &ds); err != nil {
		return nil, err
	}
	return &ds, nil
}

func (r controllerReaderConvergenceAdapter) GetDeployment(ctx context.Context, namespace, name string) (*appsv1.Deployment, error) {
	var deploy appsv1.Deployment
	if err := r.reader.Get(ctx, types.NamespacedName{Namespace: namespace, Name: name}, &deploy); err != nil {
		return nil, err
	}
	return &deploy, nil
}

func (r controllerReaderConvergenceAdapter) ListReplicaSets(ctx context.Context, namespace string, selector labels.Selector) (*appsv1.ReplicaSetList, error) {
	var list appsv1.ReplicaSetList
	if err := r.reader.List(ctx, &list, k8sclient.InNamespace(namespace), k8sclient.MatchingLabelsSelector{Selector: selector}); err != nil {
		return nil, err
	}
	return &list, nil
}

func (r controllerReaderConvergenceAdapter) ListPods(ctx context.Context, namespace string) (*corev1.PodList, error) {
	var list corev1.PodList
	if err := r.reader.List(ctx, &list, k8sclient.InNamespace(namespace)); err != nil {
		return nil, err
	}
	return &list, nil
}

func inspectClusterNodesForUpgradeK8s(
	ctx context.Context,
	cs kubernetes.Interface,
	allowedEndpoints map[string]string,
) (pinned *pinnedClusterNodes, kubeletVersions []talos.Semver, err error) {
	return inspectClusterNodesWithReader(ctx, clientsetConvergenceReader{cs: cs}, allowedEndpoints)
}

func inspectClusterNodesWithReader(
	ctx context.Context,
	reader k8sConvergenceReader,
	allowedEndpoints map[string]string,
) (pinned *pinnedClusterNodes, kubeletVersions []talos.Semver, err error) {
	nodes, err := reader.ListNodes(ctx)
	if err != nil {
		return nil, nil, fmt.Errorf("list Kubernetes nodes for UpgradeK8s scope verification: %w", err)
	}
	if len(nodes.Items) == 0 {
		return nil, nil, errors.New("no Kubernetes nodes found in cluster")
	}

	allowedHosts := make(map[string]struct{}, len(allowedEndpoints))
	for _, ep := range allowedEndpoints {
		allowedHosts[talos.EndpointHost(ep)] = struct{}{}
	}
	pinned = &pinnedClusterNodes{
		byName:      make(map[string]pinnedNode, len(nodes.Items)),
		byIP:        make(map[string]pinnedNode, len(nodes.Items)),
		cpNodes:     make(map[string]pinnedNode),
		workerNodes: make(map[string]pinnedNode),
	}

	for i := range nodes.Items {
		n := &nodes.Items[i]
		if !isK8sNodeReady(n) {
			return nil, nil, fmt.Errorf("kubernetes node %q is not Ready", n.Name)
		}

		// Strict IP scope match mirroring talos/pkg/kubernetes.Client.NodeIPs:
		// never fall back to logical node names when the node's SDK IP is absent
		// or unapproved.
		nodeIP := nodeSDKAddress(n)
		if nodeIP == "" {
			return nil, nil, fmt.Errorf("cluster node %q has no usable InternalIP or ExternalIP", n.Name)
		}
		if _, approved := allowedHosts[nodeIP]; !approved {
			return nil, nil, fmt.Errorf("cluster node %q (ip=%q) is outside approved UpgradeK8s grant endpoints; UpgradeK8s is cluster-wide and requires all node IPs in grant config.endpoints",
				n.Name, nodeIP)
		}
		if prev, dup := pinned.byName[n.Name]; dup {
			return nil, nil, fmt.Errorf("duplicate cluster node name %q (ips %s and %s)", n.Name, prev.IP, nodeIP)
		}
		if prev, dup := pinned.byIP[nodeIP]; dup {
			return nil, nil, fmt.Errorf("duplicate cluster node IP %s shared by nodes %q and %q", nodeIP, prev.Name, n.Name)
		}

		kv, vErr := talos.ParseSemver(n.Status.NodeInfo.KubeletVersion)
		if vErr != nil {
			return nil, nil, fmt.Errorf("parse kubelet version %q on node %q: %w", n.Status.NodeInfo.KubeletVersion, n.Name, vErr)
		}
		kubeletVersions = append(kubeletVersions, kv)

		_, isCP := n.Labels["node-role.kubernetes.io/control-plane"]
		pn := pinnedNode{Name: n.Name, IP: nodeIP, IsControlPlane: isCP}
		pinned.byName[n.Name] = pn
		pinned.byIP[nodeIP] = pn
		if isCP {
			pinned.cpNodes[n.Name] = pn
			pinned.cpNames = append(pinned.cpNames, n.Name)
			pinned.cpIPs = append(pinned.cpIPs, nodeIP)
		} else {
			pinned.workerNodes[n.Name] = pn
			pinned.workerIPs = append(pinned.workerIPs, nodeIP)
		}
	}

	if len(pinned.cpIPs) == 0 {
		return nil, nil, errors.New("no control-plane Kubernetes nodes found in cluster")
	}
	return pinned, kubeletVersions, nil
}

// pinnedAddons records which cluster add-on workloads are enabled (observed at
// preflight and/or declared in Talos bootstrap manifests) so a missing enabled
// workload cannot be silently treated as disabled during allAtTarget or
// post-rollout convergence checks.
type pinnedAddons struct {
	expectKubeProxy      bool
	expectCoreDNS        bool
	expectedCoreDNSImage string
}

func (a *pinnedAddons) merge(other pinnedAddons) {
	a.expectKubeProxy = a.expectKubeProxy || other.expectKubeProxy
	a.expectCoreDNS = a.expectCoreDNS || other.expectCoreDNS
	if other.expectedCoreDNSImage != "" {
		a.expectedCoreDNSImage = other.expectedCoreDNSImage
	}
}

func extractAddonsFromManifests(objects []*unstructured.Unstructured) pinnedAddons {
	var out pinnedAddons
	for _, obj := range objects {
		gvk := obj.GroupVersionKind()
		ns := obj.GetNamespace()
		if ns != "" && ns != "kube-system" {
			continue
		}
		if gvk.Group == "apps" && gvk.Kind == "DaemonSet" && obj.GetName() == "kube-proxy" {
			out.expectKubeProxy = true
			continue
		}
		if gvk.Group != "apps" || gvk.Kind != "Deployment" || obj.GetName() != "coredns" {
			continue
		}
		out.expectCoreDNS = true
		containers, found, err := unstructured.NestedSlice(obj.Object, "spec", "template", "spec", "containers")
		if err != nil || !found {
			continue
		}
		var firstImg string
		for _, item := range containers {
			m, ok := item.(map[string]any)
			if !ok {
				continue
			}
			img, _ := m["image"].(string)
			name, _ := m["name"].(string)
			if firstImg == "" && img != "" {
				firstImg = img
			}
			if name == "coredns" && img != "" {
				out.expectedCoreDNSImage = img
				firstImg = ""
				break
			}
		}
		if out.expectedCoreDNSImage == "" && firstImg != "" {
			out.expectedCoreDNSImage = firstImg
		}
	}
	return out
}

func podOwnedByDaemonSet(pod *corev1.Pod, ds *appsv1.DaemonSet, sel labels.Selector) bool {
	if ds == nil || ds.UID == "" || sel == nil || !sel.Matches(labels.Set(pod.Labels)) {
		return false
	}
	controllerRef := metav1.GetControllerOf(pod)
	return controllerRef != nil &&
		controllerRef.Kind == "DaemonSet" &&
		controllerRef.Name == ds.Name &&
		controllerRef.UID == ds.UID
}

func podOwnedByDeployment(pod *corev1.Pod, ownedRSUIDs map[types.UID]struct{}, sel labels.Selector) bool {
	if len(ownedRSUIDs) == 0 || sel == nil || !sel.Matches(labels.Set(pod.Labels)) {
		return false
	}
	controllerRef := metav1.GetControllerOf(pod)
	if controllerRef == nil || controllerRef.Kind != "ReplicaSet" {
		return false
	}
	_, ok := ownedRSUIDs[controllerRef.UID]
	return ok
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

func runningContainerImage(pod *corev1.Pod, container corev1.Container) (string, error) {
	if !isPodReady(pod) {
		return "", fmt.Errorf("kube-system pod %s (%s) is not Running and Ready (phase=%s)",
			pod.Name, container.Name, pod.Status.Phase)
	}
	for _, cs := range pod.Status.ContainerStatuses {
		if cs.Name != container.Name {
			continue
		}
		if !cs.Ready || cs.State.Running == nil {
			return "", fmt.Errorf("kube-system pod %s container %s is not Running and Ready",
				pod.Name, container.Name)
		}
		runningImg := cs.Image
		if runningImg == "" {
			runningImg = container.Image
		}
		return runningImg, nil
	}
	return "", fmt.Errorf("kube-system pod %s container %s has no running ContainerStatus",
		pod.Name, container.Name)
}

func runningContainerVersion(pod *corev1.Pod, container corev1.Container) (talos.Semver, bool, error) {
	specVer, err := talos.ExtractImageVersion(container.Image)
	if err != nil {
		return talos.Semver{}, false, fmt.Errorf("parse spec image %q on kube-system pod %s container %s: %w",
			container.Image, pod.Name, container.Name, err)
	}
	runningImg, err := runningContainerImage(pod, container)
	if err != nil {
		return talos.Semver{}, false, err
	}
	runVer, err := talos.ExtractImageVersion(runningImg)
	if err != nil {
		return talos.Semver{}, false, fmt.Errorf("parse running container image %q on kube-system pod %s container %s: %w",
			runningImg, pod.Name, container.Name, err)
	}
	if runVer.Compare(specVer) != 0 {
		return talos.Semver{}, false, fmt.Errorf("kube-system pod %s container %s spec version %s differs from running version %s",
			pod.Name, container.Name, specVer, runVer)
	}
	digestPinned := strings.Contains(container.Image, "@") || strings.Contains(runningImg, "@")
	return runVer, digestPinned, nil
}

// inspectEnabledComponents verifies:
//   - all required control-plane static pods (kube-apiserver,
//     kube-controller-manager, kube-scheduler) on every pinned control-plane node,
//   - authoritative kube-proxy DaemonSet rollout status and per-node pod
//     coverage/version for pods matching its selector and DaemonSet owner, and
//   - authoritative coredns Deployment rollout status, pod readiness, and
//     image convergence (including against expectedCoreDNSImage from Talos
//     bootstrap manifests when available) for pods matching its selector and
//     ReplicaSet owner.
//
// If expected marks kube-proxy or coredns as enabled, NotFound fails closed
// instead of treating the workload as disabled.
func inspectEnabledComponents(
	ctx context.Context,
	cs kubernetes.Interface,
	pinned *pinnedClusterNodes,
	expected pinnedAddons,
	requireConverged bool,
) ([]talos.Semver, pinnedAddons, bool, error) {
	return inspectEnabledComponentsWithReader(ctx, clientsetConvergenceReader{cs: cs}, pinned, expected, requireConverged)
}

func inspectEnabledComponentsWithReader(
	ctx context.Context,
	reader k8sConvergenceReader,
	pinned *pinnedClusterNodes,
	expected pinnedAddons,
	requireConverged bool,
) ([]talos.Semver, pinnedAddons, bool, error) {
	observed := expected

	var (
		proxyDS  *appsv1.DaemonSet
		proxySel labels.Selector
	)
	ds, err := reader.GetDaemonSet(ctx, "kube-system", "kube-proxy")
	if err != nil {
		if !apierrors.IsNotFound(err) {
			return nil, observed, false, fmt.Errorf("inspect kube-system/kube-proxy DaemonSet: %w", err)
		}
		if expected.expectKubeProxy {
			return nil, observed, false, errors.New("expected enabled kube-system/kube-proxy DaemonSet not found")
		}
	} else {
		observed.expectKubeProxy = true
		if ds.UID == "" {
			return nil, observed, false, errors.New("kube-system/kube-proxy DaemonSet has empty UID")
		}
		if ds.Spec.Selector == nil {
			return nil, observed, false, errors.New("kube-system/kube-proxy DaemonSet has nil selector")
		}
		proxySel, err = metav1.LabelSelectorAsSelector(ds.Spec.Selector)
		if err != nil {
			return nil, observed, false, fmt.Errorf("parse kube-system/kube-proxy DaemonSet selector: %w", err)
		}
		proxyDS = ds
	}

	var (
		coreDNSDeploy      *appsv1.Deployment
		coreDNSSel         labels.Selector
		ownedCoreDNSRSUIDs map[types.UID]struct{}
	)
	deploy, err := reader.GetDeployment(ctx, "kube-system", "coredns")
	if err != nil {
		if !apierrors.IsNotFound(err) {
			return nil, observed, false, fmt.Errorf("inspect kube-system/coredns Deployment: %w", err)
		}
		if expected.expectCoreDNS {
			return nil, observed, false, errors.New("expected enabled kube-system/coredns Deployment not found")
		}
	} else {
		observed.expectCoreDNS = true
		if deploy.UID == "" {
			return nil, observed, false, errors.New("kube-system/coredns Deployment has empty UID")
		}
		if deploy.Spec.Selector == nil {
			return nil, observed, false, errors.New("kube-system/coredns Deployment has nil selector")
		}
		coreDNSSel, err = metav1.LabelSelectorAsSelector(deploy.Spec.Selector)
		if err != nil {
			return nil, observed, false, fmt.Errorf("parse kube-system/coredns Deployment selector: %w", err)
		}
		coreDNSDeploy = deploy
		rsList, rsErr := reader.ListReplicaSets(ctx, "kube-system", coreDNSSel)
		if rsErr != nil {
			return nil, observed, false, fmt.Errorf("list kube-system ReplicaSets for coredns ownership: %w", rsErr)
		}
		ownedCoreDNSRSUIDs = make(map[types.UID]struct{}, len(rsList.Items))
		for i := range rsList.Items {
			rs := &rsList.Items[i]
			if rs.UID == "" {
				continue
			}
			ref := metav1.GetControllerOf(rs)
			if ref != nil && ref.Kind == "Deployment" && ref.Name == coreDNSDeploy.Name && ref.UID == coreDNSDeploy.UID {
				ownedCoreDNSRSUIDs[rs.UID] = struct{}{}
			}
		}
	}

	pods, err := reader.ListPods(ctx, "kube-system")
	if err != nil {
		return nil, observed, false, fmt.Errorf("list kube-system pods for component inspection: %w", err)
	}

	seenCP := make(map[string]map[string]bool, len(pinned.cpNames))
	for _, n := range pinned.cpNames {
		seenCP[n] = make(map[string]bool, len(requiredControlPlaneComponents))
	}

	proxyByNode := make(map[string]talos.Semver)
	var coreDNSPodImages []string
	var versions []talos.Semver
	converged := true

	for i := range pods.Items {
		pod := &pods.Items[i]
		isProxyPod := podOwnedByDaemonSet(pod, proxyDS, proxySel)
		isCoreDNSPod := podOwnedByDeployment(pod, ownedCoreDNSRSUIDs, coreDNSSel)

		for _, c := range pod.Spec.Containers {
			switch {
			case slices.Contains(requiredControlPlaneComponents, c.Name):
				if pod.Spec.NodeName == "" || pod.Name != c.Name+"-"+pod.Spec.NodeName {
					continue
				}
				comps, onPinnedCP := seenCP[pod.Spec.NodeName]
				if !onPinnedCP {
					continue
				}
				v, digestPinned, vErr := runningContainerVersion(pod, c)
				if vErr != nil {
					return nil, observed, false, vErr
				}
				if digestPinned {
					converged = false
					if requireConverged {
						return nil, observed, false, fmt.Errorf("kube-system pod %s container %s uses digest-pinned image %q; target version convergence is not proven",
							pod.Name, c.Name, c.Image)
					}
				}
				versions = append(versions, v)
				comps[c.Name] = true
			case c.Name == "kube-proxy" && isProxyPod:
				v, digestPinned, vErr := runningContainerVersion(pod, c)
				if vErr != nil {
					return nil, observed, false, vErr
				}
				if digestPinned {
					converged = false
					if requireConverged {
						return nil, observed, false, fmt.Errorf("kube-system pod %s container %s uses digest-pinned image %q; target version convergence is not proven",
							pod.Name, c.Name, c.Image)
					}
				}
				versions = append(versions, v)
				if pod.Spec.NodeName != "" {
					proxyByNode[pod.Spec.NodeName] = v
				}
			case c.Name == "coredns" && isCoreDNSPod:
				img, iErr := runningContainerImage(pod, c)
				if iErr != nil {
					return nil, observed, false, iErr
				}
				if img != c.Image {
					return nil, observed, false, fmt.Errorf("kube-system pod %s container coredns spec image %q differs from running image %q",
						pod.Name, c.Image, img)
				}
				coreDNSPodImages = append(coreDNSPodImages, img)
			}
		}
	}

	for _, nodeName := range pinned.cpNames {
		for _, comp := range requiredControlPlaneComponents {
			if !seenCP[nodeName][comp] {
				return nil, observed, false, fmt.Errorf("missing Running+Ready %s pod on control-plane node %q in kube-system", comp, nodeName)
			}
		}
	}
	if len(versions) == 0 {
		return nil, observed, false, errors.New("no Kubernetes control-plane component pods found in kube-system")
	}

	// Authoritative kube-proxy DaemonSet check.
	if proxyDS != nil {
		if proxyDS.Status.ObservedGeneration < proxyDS.Generation {
			return nil, observed, false, fmt.Errorf("kube-system/kube-proxy DaemonSet status is stale (observedGeneration=%d < generation=%d)",
				proxyDS.Status.ObservedGeneration, proxyDS.Generation)
		}
		if int(proxyDS.Status.DesiredNumberScheduled) != len(pinned.byName) {
			return nil, observed, false, fmt.Errorf("kube-system/kube-proxy DaemonSet desired=%d does not cover all %d pinned nodes",
				proxyDS.Status.DesiredNumberScheduled, len(pinned.byName))
		}
		if proxyDS.Status.NumberReady != proxyDS.Status.DesiredNumberScheduled ||
			proxyDS.Status.UpdatedNumberScheduled != proxyDS.Status.DesiredNumberScheduled {
			return nil, observed, false, fmt.Errorf("kube-system/kube-proxy DaemonSet not converged (ready=%d updated=%d desired=%d)",
				proxyDS.Status.NumberReady, proxyDS.Status.UpdatedNumberScheduled, proxyDS.Status.DesiredNumberScheduled)
		}
		var dsSpecVer *talos.Semver
		for _, c := range proxyDS.Spec.Template.Spec.Containers {
			if c.Name == "kube-proxy" {
				v, vErr := talos.ExtractImageVersion(c.Image)
				if vErr != nil {
					return nil, observed, false, fmt.Errorf("parse kube-proxy DaemonSet image %q: %w", c.Image, vErr)
				}
				if strings.Contains(c.Image, "@") {
					converged = false
					if requireConverged {
						return nil, observed, false, fmt.Errorf("kube-system/kube-proxy DaemonSet uses digest-pinned image %q; target version convergence is not proven", c.Image)
					}
				}
				dsSpecVer = &v
				versions = append(versions, v)
				break
			}
		}
		if dsSpecVer == nil {
			return nil, observed, false, errors.New("kube-system/kube-proxy DaemonSet has no kube-proxy container")
		}
		for nodeName := range pinned.byName {
			podVer, ok := proxyByNode[nodeName]
			if !ok {
				return nil, observed, false, fmt.Errorf("missing Running+Ready workload-owned kube-proxy pod on pinned node %q", nodeName)
			}
			if podVer.Compare(*dsSpecVer) != 0 {
				return nil, observed, false, fmt.Errorf("kube-proxy pod on node %q runs %s (DaemonSet spec is %s)", nodeName, podVer, *dsSpecVer)
			}
		}
	}

	// Authoritative CoreDNS Deployment check.
	if coreDNSDeploy != nil {
		expectedReplicas := int32(1)
		if coreDNSDeploy.Spec.Replicas != nil {
			expectedReplicas = *coreDNSDeploy.Spec.Replicas
		}
		if expectedReplicas <= 0 {
			return nil, observed, false, fmt.Errorf("kube-system/coredns Deployment has non-positive replicas=%d", expectedReplicas)
		}
		if coreDNSDeploy.Status.ObservedGeneration < coreDNSDeploy.Generation {
			return nil, observed, false, fmt.Errorf("kube-system/coredns Deployment status is stale (observedGeneration=%d < generation=%d)",
				coreDNSDeploy.Status.ObservedGeneration, coreDNSDeploy.Generation)
		}
		if coreDNSDeploy.Status.UpdatedReplicas != expectedReplicas ||
			coreDNSDeploy.Status.ReadyReplicas != expectedReplicas ||
			coreDNSDeploy.Status.AvailableReplicas != expectedReplicas {
			return nil, observed, false, fmt.Errorf("kube-system/coredns Deployment not converged (ready=%d available=%d updated=%d desired=%d)",
				coreDNSDeploy.Status.ReadyReplicas, coreDNSDeploy.Status.AvailableReplicas,
				coreDNSDeploy.Status.UpdatedReplicas, expectedReplicas)
		}
		var deployImg string
		for _, c := range coreDNSDeploy.Spec.Template.Spec.Containers {
			if deployImg == "" {
				deployImg = c.Image
			}
			if c.Name == "coredns" {
				deployImg = c.Image
				break
			}
		}
		if len(coreDNSPodImages) < int(expectedReplicas) {
			return nil, observed, false, fmt.Errorf("kube-system/coredns has %d Running+Ready workload-owned pods (expected %d)",
				len(coreDNSPodImages), expectedReplicas)
		}
		for _, podImg := range coreDNSPodImages {
			if deployImg != "" && podImg != deployImg {
				return nil, observed, false, fmt.Errorf("kube-system/coredns pod runs image %q (Deployment spec is %q)", podImg, deployImg)
			}
		}
		if expected.expectedCoreDNSImage != "" && deployImg != expected.expectedCoreDNSImage {
			converged = false
			if requireConverged {
				return nil, observed, false, fmt.Errorf("kube-system/coredns runs image %q (expected bootstrap manifest image %q)", deployImg, expected.expectedCoreDNSImage)
			}
		}
	}

	return versions, observed, converged, nil
}

func waitForK8sConverged(
	ctx context.Context,
	cs kubernetes.Interface,
	allowedEndpoints map[string]string,
	pinned *pinnedClusterNodes,
	targetVer talos.Semver,
	expected pinnedAddons,
	interval time.Duration,
) error {
	if interval <= 0 {
		interval = defaultConvergencePollInterval
	}
	lastErr := verifyK8sConverged(ctx, cs, allowedEndpoints, pinned, targetVer, expected)
	if lastErr == nil {
		return nil
	}
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return fmt.Errorf("%w (last convergence error: %w)", ctx.Err(), lastErr)
		case <-ticker.C:
			lastErr = verifyK8sConverged(ctx, cs, allowedEndpoints, pinned, targetVer, expected)
			if lastErr == nil {
				return nil
			}
		}
	}
}

func verifyK8sConverged(
	ctx context.Context,
	cs kubernetes.Interface,
	allowedEndpoints map[string]string,
	pinned *pinnedClusterNodes,
	targetVer talos.Semver,
	expected pinnedAddons,
) error {
	return verifyK8sConvergedWithReader(ctx, clientsetConvergenceReader{cs: cs}, allowedEndpoints, pinned, targetVer, expected)
}

func verifyK8sConvergedWithReader(
	ctx context.Context,
	reader k8sConvergenceReader,
	allowedEndpoints map[string]string,
	pinned *pinnedClusterNodes,
	targetVer talos.Semver,
	expected pinnedAddons,
) error {
	postPinned, kubeletVersions, err := inspectClusterNodesWithReader(ctx, reader, allowedEndpoints)
	if err != nil {
		return err
	}
	if pinned != nil {
		if err := pinned.equalTo(postPinned); err != nil {
			return err
		}
	}
	componentVersions, _, _, err := inspectEnabledComponentsWithReader(ctx, reader, postPinned, expected, true)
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
			return fmt.Errorf("control-plane/kube-proxy component version %s has not converged to target %s", v, targetVer)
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
	if c.guard != nil {
		defer c.guard.withOperation(rpcOpReboot, nil)()
	}
	nodeCtx := talosclient.WithNode(ctx, talos.EndpointHost(endpoint))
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
	if c.guard != nil {
		defer c.guard.withOperation(rpcOpEtcdSnapshot, nil)()
	}
	nodeCtx := talosclient.WithNode(ctx, talos.EndpointHost(endpoint))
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
