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
	"mime"
	"net/http"
	"path"
	"slices"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	cosiapi "github.com/cosi-project/runtime/api/v1alpha1"
	"github.com/cosi-project/runtime/pkg/safe"
	cosistate "github.com/cosi-project/runtime/pkg/state"
	cosiclient "github.com/cosi-project/runtime/pkg/state/protobuf/client"
	gok8s "github.com/siderolabs/go-kubernetes/kubernetes"
	k8supgrade "github.com/siderolabs/go-kubernetes/kubernetes/upgrade"
	talosk8s "github.com/siderolabs/talos/pkg/cluster/kubernetes"
	talosk8sclient "github.com/siderolabs/talos/pkg/kubernetes"
	"github.com/siderolabs/talos/pkg/machinery/api/common"
	machineapi "github.com/siderolabs/talos/pkg/machinery/api/machine"
	talosclient "github.com/siderolabs/talos/pkg/machinery/client"
	machinetype "github.com/siderolabs/talos/pkg/machinery/config/machine"
	taloscfg "github.com/siderolabs/talos/pkg/machinery/resources/config"
	taloshw "github.com/siderolabs/talos/pkg/machinery/resources/hardware"
	talosk8sres "github.com/siderolabs/talos/pkg/machinery/resources/k8s"
	talosruntime "github.com/siderolabs/talos/pkg/machinery/resources/runtime"
	talosv1alpha1 "github.com/siderolabs/talos/pkg/machinery/resources/v1alpha1"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/peer"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/types/known/emptypb"
	authzv1 "k8s.io/api/authorization/v1"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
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
	Members             int
	HealthyMembers      int
	MemberDetails       []string
	EndpointStatus      map[string]string
	Errors              []string
	VoterHostnames      map[string]struct{}
	HealthyHostnames    map[string]struct{}
	AgreedLeader        uint64
	VoterHostnamesByID  map[uint64]string
	EndpointMemberID    map[string]uint64
	EndpointLeaderID    map[string]uint64
	MemberListSucceeded map[string]bool
	MemberListErrors    map[string]string
	StatusErrors        map[string]string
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
	// MintManifestSyncConfig is invoked strictly during the live UpgradeK8s
	// bootstrap manifest-sync step (after all control-plane static pods and
	// kubelets have converged) to re-verify live authorization and mint a
	// short-lived (<= 10m, never past grant expiry) TokenRequest *rest.Config
	// for the dedicated jita-system/jita-talos-manifest-sync ServiceAccount.
	MintManifestSyncConfig func(ctx context.Context) (*rest.Config, error)
}

// NodeBootProof proves both node identity (hardware UUID and hostname) and
// boot epoch so post-operation verification and boot lineage cannot be fooled
// by an un-rebooted node, a hostname change, or an endpoint remapped to a
// different machine.
type NodeBootProof struct {
	// BootID is "boot-id:<uuid>" on Talos >= 1.14 (COSI runtime.BootID) or
	// "boot-time:<unix-sec>" on Talos < 1.14 (MachineService.SystemStat).
	BootID string
	// Identity is the node's reported hostname from Talos os:reader RPCs.
	Identity string
	// HardwareUUID is the node's stable SMBIOS system UUID read from COSI
	// hardware.SystemInformation via os:reader.
	HardwareUUID string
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
	// EtcdAlarms lists active etcd alarms reported by each endpoint, as
	// "<endpoint>: member <id> <alarm>" strings. Read-only (os:reader).
	EtcdAlarms(ctx context.Context, endpoints []string) ([]string, error)
	ServicesHealthy(ctx context.Context, endpoint string) error
	UpgradeOS(ctx context.Context, endpoint, image string, rebootMode v1alpha1.TalosRebootMode) error
	Rollback(ctx context.Context, endpoint string) error
	UpgradeK8s(ctx context.Context, req UpgradeK8sRequest) (fromVersion string, summary string, err error)
	Reboot(ctx context.Context, endpoint string, mode v1alpha1.TalosRebootMode) error
	EtcdSnapshot(ctx context.Context, endpoint string, dst io.Writer, maxBytes int64) (int64, error)
	// ReadConfigPatchEvidence reads the node's Talos version, its identity
	// and boot proof before and after, and the raw bytes of its active machine
	// config, all on one TLS session to the pinned endpoint. Only a client
	// from ForConfigPatchPreview, which never reconnects, can do it. The config bytes
	// contain every machine secret: keep them in memory only and clear them.
	// gate runs on the same connection immediately before the config Get,
	// after the earlier reads' session check; if it returns an error, the Get
	// is never sent and that error is returned as is. Other errors carry only
	// the failed step and a gRPC code.
	ReadConfigPatchEvidence(ctx context.Context, endpoint string, gate func(context.Context) error) (ConfigPatchEvidence, error)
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
	APIReader                    k8sclient.Reader
	CASecret                     types.NamespacedName
	KubeConfig                   *rest.Config
	Clock                        func() time.Time
	DialOptions                  []grpc.DialOption
	ConvergencePollInterval      time.Duration
	ManifestSyncReadinessTimeout time.Duration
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
	return f.forRole(ctx, role, commonName, expiresAt, endpoints, serverCAPEM, nil)
}

// ConfigPatchPreviewClientFactory creates the os:admin client for a
// ConfigPatch preview. Only such a client can read machine config evidence.
type ConfigPatchPreviewClientFactory interface {
	ForConfigPatchPreview(ctx context.Context, commonName string, expiresAt time.Time, endpoint string, serverCAPEM []byte) (Client, func(), error)
}

// ForConfigPatchPreview is ForRole for os:admin and the one pinned endpoint,
// on a client that never reconnects: its dialer hands out exactly one
// connection, to that endpoint, and fails every redial, and gRPC retries
// are disabled. If the connection closes, later RPCs fail instead of moving
// to a new transport, so a read can't land on a different machine behind
// the same address.
func (f *LiveClientFactory) ForConfigPatchPreview(
	ctx context.Context,
	commonName string,
	expiresAt time.Time,
	endpoint string,
	serverCAPEM []byte,
) (Client, func(), error) {
	pinned, err := talos.ConfigPatchEndpoint(endpoint)
	if err != nil {
		return nil, nil, errors.New("the endpoint is not a pinned node address")
	}
	return f.forRole(ctx, talos.RoleAdmin, commonName, expiresAt, []string{endpoint}, serverCAPEM, &singleTransport{want: pinned})
}

func (f *LiveClientFactory) forRole(
	ctx context.Context,
	role string,
	commonName string,
	expiresAt time.Time,
	endpoints []string,
	serverCAPEM []byte,
	transport *singleTransport,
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
	if transport != nil {
		// A preview client is read-only and preview-only for its whole life.
		guard = newConfigPatchPreviewGuard(allowedHosts)
	}

	dialOpts := make([]grpc.DialOption, 0, len(f.DialOptions)+5)
	dialOpts = append(dialOpts, f.DialOptions...)
	dialOpts = append(dialOpts,
		grpc.WithChainUnaryInterceptor(guard.unaryInterceptor),
		grpc.WithChainStreamInterceptor(guard.streamInterceptor),
	)
	if transport != nil {
		// Last, so no factory option can replace the dialer or turn retries
		// back on. A resolver-provided service config could enable retries.
		dialOpts = append(dialOpts,
			grpc.WithContextDialer(transport.dial),
			grpc.WithDisableRetry(),
			grpc.WithDisableServiceConfig(),
		)
	}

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
		raw:                          rawClient,
		tlsCfg:                       tlsCfg,
		privKey:                      privKey,
		factory:                      f,
		role:                         role,
		commonName:                   commonName,
		expiresAt:                    expiresAt,
		serverCAPEM:                  append([]byte(nil), caBundle...),
		allowedHosts:                 allowedHosts,
		guard:                        guard,
		transport:                    transport,
		dialOpts:                     dialOpts,
		kubeConfig:                   f.KubeConfig,
		convergencePollInterval:      f.ConvergencePollInterval,
		manifestSyncReadinessTimeout: f.ManifestSyncReadinessTimeout,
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
	rpcOpNone                   rpcOperation = "none"
	rpcOpRead                   rpcOperation = "read"
	rpcOpUpgradeOS              rpcOperation = "UpgradeOS"
	rpcOpRollback               rpcOperation = "Rollback"
	rpcOpReboot                 rpcOperation = "Reboot"
	rpcOpEtcdSnapshot           rpcOperation = "EtcdSnapshot"
	rpcOpUpgradeK8sDryRun       rpcOperation = "UpgradeK8s(dry-run)"
	rpcOpUpgradeK8s             rpcOperation = "UpgradeK8s"
	rpcOpUpgradeK8sManifestSync rpcOperation = "UpgradeK8s(manifest-sync)"
	// rpcOpConfigPatchPreview reads one node's version, identity, boot proof,
	// and active machine config, and nothing else. No call may carry node or
	// nodes routing metadata, so apid on the pinned endpoint serves each read
	// itself instead of forwarding it over a connection jita doesn't see.
	// Every call is unary and each COSI Get names one exact resource. It
	// never allows ApplyConfiguration, including dry runs: on Talos v1.10
	// through v1.11.6 even a dry-run ApplyConfiguration cancels a pending
	// TRY-mode rollback before it checks dry_run.
	rpcOpConfigPatchPreview rpcOperation = "ConfigPatch(preview)"
)

// allowedMethodsByOperation defines the exact per-operation gRPC method
// allowlist enforced by rpcGuard. Any method not explicitly listed for the
// active operation is refused fail-closed.
//
// The UpgradeK8s static-pod/kubelet phase allowlist contains only the exact
// methods needed to upgrade control-plane static pods and kubelets:
//   - /machine.MachineService/Version (VerifyVersionCompatibility)
//   - /machine.MachineService/ImagePull (prePullUpgradeK8sImages)
//   - /machine.MachineService/ApplyConfiguration (patchTalosNodeConfig)
//   - /cosi.resource.State/Get (checks, KubeletSpec, MachineConfig)
//   - /cosi.resource.State/Watch (control-plane config & kubelet service watch)
//
// Listing rendered bootstrap manifests (/cosi.resource.State/List on
// controlplane/Manifests.kubernetes.talos.dev) is permitted ONLY during
// rpcOpUpgradeK8sManifestSync (never in dry-run or static-pod/kubelet steps).
var allowedMethodsByOperation = map[rpcOperation]map[string]struct{}{
	rpcOpRead: {
		"/machine.MachineService/Version":        {},
		"/machine.MachineService/Hostname":       {},
		"/machine.MachineService/SystemStat":     {},
		"/machine.MachineService/EtcdMemberList": {},
		"/machine.MachineService/EtcdStatus":     {},
		"/machine.MachineService/EtcdAlarmList":  {},
		"/machine.MachineService/ServiceList":    {},
		"/cosi.resource.State/Get":               {},
	},
	rpcOpUpgradeOS: {
		"/machine.MachineService/Upgrade": {},
	},
	rpcOpRollback: {
		"/machine.MachineService/Rollback": {},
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
	},
	rpcOpUpgradeK8s: {
		"/machine.MachineService/Version":            {},
		"/machine.MachineService/ImagePull":          {},
		"/machine.MachineService/ApplyConfiguration": {},
		"/cosi.resource.State/Get":                   {},
		"/cosi.resource.State/Watch":                 {},
	},
	rpcOpUpgradeK8sManifestSync: {
		"/cosi.resource.State/List": {},
	},
	rpcOpConfigPatchPreview: {
		"/machine.MachineService/Version":    {},
		"/machine.MachineService/Hostname":   {},
		"/machine.MachineService/SystemStat": {},
		"/cosi.resource.State/Get":           {},
	},
}

var mutatingAllowedMethods = map[string]struct{}{
	"/machine.MachineService/Upgrade":            {},
	"/machine.MachineService/Rollback":           {},
	"/machine.MachineService/Reboot":             {},
	"/machine.MachineService/EtcdSnapshot":       {},
	"/machine.MachineService/ImagePull":          {},
	"/machine.MachineService/ApplyConfiguration": {},
}

type cosiResourceKey struct {
	namespace    string
	resourceType string
}

// allowedCOSIResources scopes COSI Get/Watch calls per operation to the exact
// resource (namespace, type) pairs read by liveClient and the static-pod and
// kubelet UpgradeK8s flow.
var allowedCOSIResources = map[rpcOperation]map[string]map[cosiResourceKey]struct{}{
	rpcOpRead: {
		"/cosi.resource.State/Get": {
			{talosruntime.NamespaceName, talosruntime.BootIDType}:  {},
			{taloshw.NamespaceName, taloshw.SystemInformationType}: {},
		},
	},
	rpcOpUpgradeK8sDryRun: {
		"/cosi.resource.State/Get": {
			{talosv1alpha1.NamespaceName, talosv1alpha1.ServiceType}: {},
			{talosk8sres.NamespaceName, talosk8sres.StaticPodType}:   {},
		},
	},
	rpcOpUpgradeK8s: {
		"/cosi.resource.State/Get": {
			{taloscfg.NamespaceName, taloscfg.MachineConfigType}:                             {},
			{talosv1alpha1.NamespaceName, talosv1alpha1.ServiceType}:                         {},
			{talosk8sres.NamespaceName, talosk8sres.KubeletSpecType}:                         {},
			{talosk8sres.NamespaceName, talosk8sres.StaticPodType}:                           {},
			{talosk8sres.ControlPlaneNamespaceName, talosk8sres.APIServerConfigType}:         {},
			{talosk8sres.ControlPlaneNamespaceName, talosk8sres.ControllerManagerConfigType}: {},
			{talosk8sres.ControlPlaneNamespaceName, talosk8sres.SchedulerConfigType}:         {},
		},
		"/cosi.resource.State/Watch": {
			{talosv1alpha1.NamespaceName, talosv1alpha1.ServiceType}:                         {},
			{talosk8sres.ControlPlaneNamespaceName, talosk8sres.APIServerConfigType}:         {},
			{talosk8sres.ControlPlaneNamespaceName, talosk8sres.ControllerManagerConfigType}: {},
			{talosk8sres.ControlPlaneNamespaceName, talosk8sres.SchedulerConfigType}:         {},
		},
	},
	rpcOpUpgradeK8sManifestSync: {
		"/cosi.resource.State/List": {
			{talosk8sres.ControlPlaneNamespaceName, talosk8sres.ManifestType}: {},
		},
	},
	rpcOpConfigPatchPreview: {
		"/cosi.resource.State/Get": {
			{taloscfg.NamespaceName, taloscfg.MachineConfigType}:   {},
			{talosruntime.NamespaceName, talosruntime.BootIDType}:  {},
			{taloshw.NamespaceName, taloshw.SystemInformationType}: {},
		},
	},
}

func extractTargetNodeHosts(ctx context.Context) []string {
	md, ok := metadata.FromOutgoingContext(ctx)
	if !ok {
		return nil
	}
	var hosts []string
	seen := map[string]struct{}{}
	for _, key := range []string{"nodes", "node"} {
		for _, raw := range md.Get(key) {
			for _, target := range strings.Split(raw, ",") {
				target = strings.TrimSpace(target)
				if target == "" {
					continue
				}
				host := talos.EndpointHost(target)
				if _, dup := seen[host]; dup {
					continue
				}
				seen[host] = struct{}{}
				hosts = append(hosts, host)
			}
		}
	}
	return hosts
}

// hasNodeRoutingMetadata reports whether ctx carries Talos node or nodes
// routing metadata, even with empty values.
func hasNodeRoutingMetadata(ctx context.Context) bool {
	md, ok := metadata.FromOutgoingContext(ctx)
	return ok && (len(md.Get("node")) > 0 || len(md.Get("nodes")) > 0)
}

// configPatchPreviewCOSIIDs is the one resource ID a preview may Get for
// each allowed COSI type.
var configPatchPreviewCOSIIDs = map[cosiResourceKey]string{
	{taloscfg.NamespaceName, taloscfg.MachineConfigType}:   taloscfg.ActiveID,
	{talosruntime.NamespaceName, talosruntime.BootIDType}:  talosruntime.BootIDID,
	{taloshw.NamespaceName, taloshw.SystemInformationType}: taloshw.SystemInformationID,
}

func singleTargetNodeHost(ctx context.Context, method string) (string, error) {
	hosts := extractTargetNodeHosts(ctx)
	if len(hosts) != 1 {
		return "", fmt.Errorf("talos RPC %s requires exactly 1 target node in gRPC metadata (got %d: %v), blocked by controller guardrails",
			method, len(hosts), hosts)
	}
	return hosts[0], nil
}

type upgradeK8sImagePullKey struct{}
type upgradeK8sImagePull struct {
	host      string
	namespace common.ContainerdNamespace
	image     string
}

type upgradeK8sApplyKey struct{}
type upgradeK8sApply struct {
	host       string
	component  string
	exactImage string
	baseline   *taloscfg.MachineConfig
}

func checkRPCPayload(ctx context.Context, op rpcOperation, method string, req any, upgradeK8sPolicy *upgradeK8sPayloadPolicy) error {
	switch method {
	case "/machine.MachineService/ImagePull":
		pullReq, ok := req.(*machineapi.ImagePullRequest)
		if !ok || pullReq == nil {
			return fmt.Errorf("talos RPC %s requires *machine.ImagePullRequest", method)
		}
		targetHost, err := singleTargetNodeHost(ctx, method)
		if err != nil {
			return err
		}
		want, ok := ctx.Value(upgradeK8sImagePullKey{}).(upgradeK8sImagePull)
		if !ok || want.host != targetHost || want.namespace != pullReq.GetNamespace() || want.image != pullReq.GetReference() {
			return fmt.Errorf("talos RPC %s on node %q does not match the per-call image pull expectation (blocked by controller guardrails)", method, targetHost)
		}
		if err := upgradeK8sPolicy.checkImagePull(targetHost, pullReq); err != nil {
			return fmt.Errorf("talos RPC %s on node %q rejected by controller guardrails: %w", method, targetHost, err)
		}
	case "/machine.MachineService/ApplyConfiguration":
		applyReq, ok := req.(*machineapi.ApplyConfigurationRequest)
		if !ok || applyReq == nil {
			return fmt.Errorf("talos RPC %s requires *machine.ApplyConfigurationRequest", method)
		}
		if applyReq.GetMode() != machineapi.ApplyConfigurationRequest_NO_REBOOT {
			return fmt.Errorf("talos RPC %s mode %s is forbidden by controller guardrails (only NO_REBOOT is allowed)",
				method, applyReq.GetMode().String())
		}
		targetHost, err := singleTargetNodeHost(ctx, method)
		if err != nil {
			return err
		}
		want, ok := ctx.Value(upgradeK8sApplyKey{}).(upgradeK8sApply)
		if !ok || want.host != targetHost || want.baseline == nil {
			return fmt.Errorf("talos RPC %s on node %q is forbidden by controller guardrails (requires an active MachineConfig baseline and a single-component expectation for this node)",
				method, targetHost)
		}
		componentPolicy, err := upgradeK8sPolicy.forComponent(targetHost, want.component, want.exactImage)
		if err != nil {
			return fmt.Errorf("talos RPC %s on node %q rejected by controller guardrails: %w", method, targetHost, err)
		}
		if err := verifyUpgradeK8sMachineConfigDiff(want.baseline.Container(), applyReq.GetData(), componentPolicy, targetHost); err != nil {
			return fmt.Errorf("talos RPC %s on node %q rejected: %w", method, targetHost, err)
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
		if op == rpcOpConfigPatchPreview {
			if want := configPatchPreviewCOSIIDs[key]; getReq.GetId() != want {
				return fmt.Errorf("talos RPC %s %s id %q is forbidden by controller guardrails (only %q is allowed for operation %s)",
					method, key.resourceType, getReq.GetId(), want, op)
			}
		} else if key.namespace == taloscfg.NamespaceName && key.resourceType == taloscfg.MachineConfigType {
			if getReq.GetId() != taloscfg.ActiveID {
				return fmt.Errorf("talos RPC %s MachineConfig id %q is forbidden by controller guardrails (only %q is allowed)",
					method, getReq.GetId(), taloscfg.ActiveID)
			}
			if _, err := singleTargetNodeHost(ctx, method); err != nil {
				return err
			}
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
		targetHost, err := singleTargetNodeHost(ctx, method)
		if err != nil {
			return err
		}
		if upgradeK8sPolicy == nil || !upgradeK8sPolicy.allowsControlPlaneHost(targetHost) {
			return fmt.Errorf("talos RPC %s targets non-control-plane node %q (blocked by controller guardrails)", method, targetHost)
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
		return op == rpcOpRead || op == rpcOpUpgradeOS || op == rpcOpRollback || op == rpcOpUpgradeK8sDryRun || op == rpcOpUpgradeK8s || op == rpcOpUpgradeK8sManifestSync ||
			op == rpcOpConfigPatchPreview
	default:
		return false
	}
}

// rpcGuard enforces per-operation gRPC method allowlists, approved target node
// hosts, read-only mode, payload guardrails (including UpgradeK8s ImagePull and
// MachineConfig diff verification), and mutation-boundary authorization
// callbacks on every gRPC call made by liveClient.
type rpcGuard struct {
	role         string
	allowedHosts map[string]struct{}
	// previewOnly is set once, at construction, for the guard of a
	// ConfigPatch preview client. Such a guard is read-only for good and
	// refuses every operation but rpcOpConfigPatchPreview, and only such a
	// guard allows that operation, so an unapproved os:admin preview
	// certificate can't be used for anything else.
	previewOnly bool

	mu               sync.Mutex
	op               rpcOperation
	readOnly         bool
	onMutate         func(context.Context) error
	upgradeK8sPolicy *upgradeK8sPayloadPolicy
}

func newRPCGuard(role string, allowedHosts map[string]struct{}) *rpcGuard {
	return &rpcGuard{
		role:         role,
		allowedHosts: allowedHosts,
		op:           defaultOperationForRole(role),
		readOnly:     role == talos.RoleReader,
	}
}

// newConfigPatchPreviewGuard is the guard of a ConfigPatch preview's
// os:admin client: permanently read-only, and closed until the preview
// operation is selected.
func newConfigPatchPreviewGuard(allowedHosts map[string]struct{}) *rpcGuard {
	return &rpcGuard{
		role:         talos.RoleAdmin,
		allowedHosts: allowedHosts,
		previewOnly:  true,
		op:           rpcOpNone,
		readOnly:     true,
	}
}

func (g *rpcGuard) withOperation(op rpcOperation, onMutate func(context.Context) error) func() {
	return g.withOperationPolicy(op, nil, onMutate)
}

func (g *rpcGuard) withUpgradeK8sOperation(policy *upgradeK8sPayloadPolicy, onMutate func(context.Context) error) func() {
	return g.withOperationPolicy(rpcOpUpgradeK8s, policy, onMutate)
}

func (g *rpcGuard) withOperationPolicy(op rpcOperation, policy *upgradeK8sPayloadPolicy, onMutate func(context.Context) error) func() {
	g.mu.Lock()
	prevOp := g.op
	prevOnMutate := g.onMutate
	prevPolicy := g.upgradeK8sPolicy
	g.op = op
	g.onMutate = onMutate
	g.upgradeK8sPolicy = policy
	g.mu.Unlock()
	return func() {
		g.mu.Lock()
		g.op = prevOp
		g.onMutate = prevOnMutate
		g.upgradeK8sPolicy = prevPolicy
		g.mu.Unlock()
	}
}

func (g *rpcGuard) setReadOnly(ro bool) {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.readOnly = ro || g.role == talos.RoleReader || g.previewOnly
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
	upgradeK8sPolicy := g.upgradeK8sPolicy
	g.mu.Unlock()

	if g.previewOnly != (op == rpcOpConfigPatchPreview) {
		if g.previewOnly {
			return rpcOpNone, fmt.Errorf("talos RPC %s is forbidden by controller guardrails (a ConfigPatch preview client can't run operation %s)", method, op)
		}
		return rpcOpNone, fmt.Errorf("talos RPC %s is forbidden by controller guardrails (only a ConfigPatch preview client can run operation %s)", method, op)
	}
	mutating := isMutatingTalosMethod(method)
	if mutating && (readOnly || op == rpcOpConfigPatchPreview) {
		return rpcOpNone, fmt.Errorf("talos RPC %s is forbidden in read-only / dry-run mode", method)
	}
	if op == rpcOpConfigPatchPreview && hasNodeRoutingMetadata(ctx) {
		// apid would forward a routed read to whatever the bare host resolves
		// to on its own port, outside the TLS session jita checks.
		return rpcOpNone, fmt.Errorf("talos RPC %s carries node routing metadata, which the ConfigPatch preview forbids (blocked by controller guardrails)", method)
	}

	if !roleAllowsOperation(g.role, op) {
		return rpcOpNone, fmt.Errorf("talos RPC %s is forbidden by controller guardrails (role %s cannot run operation %s)", method, g.role, op)
	}
	allowed := allowedMethodsByOperation[op]
	if _, ok := allowed[method]; !ok {
		return rpcOpNone, fmt.Errorf("talos RPC %s is forbidden by controller guardrails (not in allowlist for operation %s)", method, op)
	}

	if verifyPayload {
		if err := checkRPCPayload(ctx, op, method, req, upgradeK8sPolicy); err != nil {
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
	op, err := g.checkAccess(ctx, method, req, true)
	if err != nil {
		return err
	}
	binding := sessionBindingFrom(ctx)
	if op == rpcOpConfigPatchPreview && binding == nil {
		// Every preview read must be pinned to the one TLS session.
		return fmt.Errorf("talos RPC %s under the ConfigPatch preview requires a TLS session binding", method)
	}
	if op == rpcOpConfigPatchPreview && isMachineConfigGet(method, req) {
		// The secret read is authorized at send time, on this connection.
		gate := configReadGateFrom(ctx)
		if gate == nil {
			return errors.New("the machine config Get requires a send-time authorization gate")
		}
		if err := gate(ctx); err != nil {
			return err
		}
	}
	if method == "/machine.MachineService/ApplyConfiguration" {
		want, ok := ctx.Value(upgradeK8sApplyKey{}).(upgradeK8sApply)
		if !ok {
			return errors.New("ApplyConfiguration requires an UpgradeK8s call expectation")
		}
		if err := want.recheckMachineConfig(ctx, cc); err != nil {
			return err
		}
		if err := invoker(ctx, method, req, reply, cc, opts...); err != nil {
			// Talos can include the unredacted config diff in this error.
			return status.Errorf(status.Code(err), "ApplyConfiguration on %q failed", want.host)
		}
		response, ok := reply.(*machineapi.ApplyConfigurationResponse)
		if !ok {
			return status.Errorf(codes.Internal, "unexpected ApplyConfiguration response on %q", want.host)
		}
		for _, message := range response.GetMessages() {
			//nolint:staticcheck // Legacy Talos proxies put upstream errors in response metadata.
			md := message.GetMetadata()
			//nolint:staticcheck // Inspect the legacy fields before the SDK builds an error containing them.
			upstreamCode, upstreamError := md.GetStatus().GetCode(), md.GetError()
			if upstreamCode == 0 && upstreamError == "" {
				continue
			}
			code := codes.Unknown
			if upstreamCode > 0 && upstreamCode <= int32(codes.Unauthenticated) {
				code = codes.Code(upstreamCode)
			}
			return status.Errorf(code, "ApplyConfiguration on %q failed", want.host)
		}
		return nil
	}
	if binding != nil {
		var p peer.Peer
		err := invoker(ctx, method, req, reply, cc, append(opts, grpc.Peer(&p))...)
		if err == nil || p.Addr != nil {
			// A call that failed before reaching any connection (for
			// example the initial dial or TLS handshake) has no peer to
			// bind, and its gRPC code is the useful error.
			binding.observe(&p)
		}
		return err
	}
	return invoker(ctx, method, req, reply, cc, opts...)
}

func (want upgradeK8sApply) recheckMachineConfig(ctx context.Context, cc *grpc.ClientConn) error {
	baselineBytes, err := want.baseline.Provider().Bytes()
	if err != nil {
		return fmt.Errorf("encode MachineConfig baseline on node %q: %w", want.host, err)
	}

	// Talos does not support conditional ApplyConfiguration. Read through the
	// same guarded connection after authorization and just before dispatch.
	st := cosistate.WrapCore(cosiclient.NewAdapter(cosiapi.NewStateClient(cc)))
	current, err := safe.StateGetByID[*taloscfg.MachineConfig](ctx, st, taloscfg.ActiveID)
	if err != nil {
		return fmt.Errorf("re-read active MachineConfig on node %q before ApplyConfiguration: %w", want.host, err)
	}
	currentBytes, err := current.Provider().Bytes()
	if err != nil {
		return fmt.Errorf("encode current MachineConfig on node %q: %w", want.host, err)
	}
	if !current.Metadata().Version().Equal(want.baseline.Metadata().Version()) || !bytes.Equal(currentBytes, baselineBytes) {
		return fmt.Errorf("active MachineConfig on node %q changed since the patch was built; refusing ApplyConfiguration", want.host)
	}
	return nil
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
	if op == rpcOpConfigPatchPreview || sessionBindingFrom(ctx) != nil {
		return nil, fmt.Errorf("talos RPC %s is a stream, which a ConfigPatch preview or session-bound read can't verify", method)
	}
	if method == "/cosi.resource.State/Watch" || method == "/cosi.resource.State/List" {
		g.mu.Lock()
		policy := g.upgradeK8sPolicy
		g.mu.Unlock()
		streamCtx, cancel := context.WithCancel(ctx)
		cs, err := streamer(streamCtx, desc, cc, method, opts...)
		if err != nil {
			cancel()
			return nil, err
		}
		return &guardedClientStream{
			ClientStream: cs,
			ctx:          ctx,
			op:           op,
			method:       method,
			policy:       policy,
			cancel:       cancel,
		}, nil
	}
	return streamer(ctx, desc, cc, method, opts...)
}

type guardedClientStream struct {
	grpc.ClientStream
	ctx    context.Context
	op     rpcOperation
	method string
	policy *upgradeK8sPayloadPolicy
	cancel context.CancelFunc
}

func (s *guardedClientStream) SendMsg(m any) error {
	if err := checkRPCPayload(s.ctx, s.op, s.method, m, s.policy); err != nil {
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
	raw          *talosclient.Client
	tlsCfg       *tls.Config
	privKey      ed25519.PrivateKey
	factory      *LiveClientFactory
	role         string
	commonName   string
	expiresAt    time.Time
	serverCAPEM  []byte
	allowedHosts map[string]struct{}
	guard        *rpcGuard
	// transport is set only on a ConfigPatch preview client.
	transport                    *singleTransport
	dialOpts                     []grpc.DialOption
	kubeConfig                   *rest.Config
	convergencePollInterval      time.Duration
	manifestSyncReadinessTimeout time.Duration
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
	return c.nodeVersion(ctx, endpoint)
}

type localTalosReadKey struct{}

// withLocalTalosRead marks reads made with ctx as served by the dialed
// endpoint itself: they carry no node routing metadata.
func withLocalTalosRead(ctx context.Context) context.Context {
	return context.WithValue(ctx, localTalosReadKey{}, true)
}

// targetNode routes a read to endpoint's node, unless ctx is marked local.
func targetNode(ctx context.Context, endpoint string) context.Context {
	if local, _ := ctx.Value(localTalosReadKey{}).(bool); local {
		return ctx
	}
	return talosclient.WithNode(ctx, talos.EndpointHost(endpoint))
}

func (c *liveClient) nodeVersion(ctx context.Context, endpoint string) (string, error) {
	nodeCtx := targetNode(ctx, endpoint)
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

// NodeBootProof reads stable hardware identity (SMBIOS system UUID from COSI
// hardware.SystemInformation), hostname (for display), and a boot-epoch token
// using only os:reader RPCs. It fails closed if the hardware UUID cannot be
// read or is empty. On Talos >= 1.14 it prefers COSI runtime.BootID
// ("boot-id:<uuid>"); when that resource is absent or unimplemented on Talos
// < 1.14 (for example 1.10.9–1.13.x), it falls back to
// MachineService.SystemStat BootTime ("boot-time:<unix-sec>").
func (c *liveClient) NodeBootProof(ctx context.Context, endpoint string) (NodeBootProof, error) {
	if c.guard != nil {
		defer c.guard.withOperation(rpcOpRead, nil)()
	}
	return c.nodeBootProof(ctx, endpoint)
}

func (c *liveClient) nodeBootProof(ctx context.Context, endpoint string) (NodeBootProof, error) {
	nodeCtx := targetNode(ctx, endpoint)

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

	sysInfo, err := safe.StateGet[*taloshw.SystemInformation](
		nodeCtx,
		c.raw.COSI,
		taloshw.NewSystemInformation(taloshw.SystemInformationID).Metadata(),
	)
	if err != nil {
		return NodeBootProof{}, fmt.Errorf("query hardware system UUID on %s: %w", endpoint, err)
	}
	hwUUID := strings.TrimSpace(sysInfo.TypedSpec().UUID)
	if hwUUID == "" {
		return NodeBootProof{}, fmt.Errorf("empty hardware system UUID reported by %s", endpoint)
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
			BootID:       proof,
			Identity:     identity,
			HardwareUUID: hwUUID,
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
		BootID:       fmt.Sprintf("boot-time:%d", bootTime),
		Identity:     identity,
		HardwareUUID: hwUUID,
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
	var expectedVoterHostnamesByID map[uint64]string
	var memberDetails []string
	var memberErrs []string
	memberListSucceeded := make(map[string]bool, len(endpoints))
	memberListErrors := make(map[string]string)
	for _, ep := range endpoints {
		nodeCtx := talosclient.WithNode(ctx, talos.EndpointHost(ep))
		membersResp, err := c.raw.EtcdMemberList(nodeCtx, &machineapi.EtcdMemberListRequest{QueryLocal: true})
		if err != nil {
			memberListErrors[ep] = err.Error()
			memberErrs = append(memberErrs, fmt.Sprintf("%s: %v", ep, err))
			continue
		}
		voters := make(map[uint64]struct{})
		hostnamesByID := make(map[uint64]string)
		var details []string
		for _, msg := range membersResp.GetMessages() {
			for _, m := range msg.GetMembers() {
				if m.GetId() != 0 && !m.GetIsLearner() {
					voters[m.GetId()] = struct{}{}
					label := fmt.Sprintf("id=%x", m.GetId())
					h := strings.TrimSpace(m.GetHostname())
					if prev, exists := hostnamesByID[m.GetId()]; exists && prev != h {
						return EtcdHealth{}, fmt.Errorf("etcd member %x hostname disagreement within %s: %q vs %q", m.GetId(), ep, prev, h)
					}
					hostnamesByID[m.GetId()] = h
					if h != "" {
						label = fmt.Sprintf("%s(id=%x)", h, m.GetId())
					}
					details = append(details, label)
				}
			}
		}
		if len(voters) == 0 {
			memberListErrors[ep] = "reported 0 voting etcd members"
			memberErrs = append(memberErrs, fmt.Sprintf("%s: reported 0 voting etcd members", ep))
			continue
		}
		memberListSucceeded[ep] = true
		if expectedVoters == nil {
			expectedVoters = voters
			expectedVoterHostnamesByID = hostnamesByID
			slices.Sort(details)
			memberDetails = details
		} else {
			if !uint64SetsEqual(expectedVoters, voters) {
				return EtcdHealth{}, fmt.Errorf("etcd voting membership disagreement detected at %s", ep)
			}
			for id := range expectedVoters {
				prev := expectedVoterHostnamesByID[id]
				h := hostnamesByID[id]
				if prev != h {
					return EtcdHealth{}, fmt.Errorf("etcd member %x hostname disagreement detected at %s: %q vs %q", id, ep, prev, h)
				}
			}
		}
	}
	if len(expectedVoters) == 0 {
		return EtcdHealth{}, fmt.Errorf("unable to query etcd voting membership from any endpoint: %s", strings.Join(memberErrs, "; "))
	}

	voterHostnames := make(map[string]struct{}, len(expectedVoterHostnamesByID))
	for _, h := range expectedVoterHostnamesByID {
		if h != "" {
			voterHostnames[h] = struct{}{}
		}
	}
	health := EtcdHealth{
		Members:             len(expectedVoters),
		MemberDetails:       memberDetails,
		EndpointStatus:      make(map[string]string, len(endpoints)),
		Errors:              memberErrs,
		VoterHostnames:      voterHostnames,
		HealthyHostnames:    make(map[string]struct{}, len(expectedVoters)),
		VoterHostnamesByID:  expectedVoterHostnamesByID,
		EndpointMemberID:    make(map[string]uint64, len(endpoints)),
		EndpointLeaderID:    make(map[string]uint64, len(endpoints)),
		MemberListSucceeded: memberListSucceeded,
		MemberListErrors:    memberListErrors,
		StatusErrors:        make(map[string]string),
	}
	healthyVoterIDs := make(map[uint64]struct{}, len(expectedVoters))
	var agreedLeader uint64

	for _, ep := range endpoints {
		nodeCtx := talosclient.WithNode(ctx, talos.EndpointHost(ep))
		statusResp, sErr := c.raw.EtcdStatus(nodeCtx)
		if sErr != nil {
			health.StatusErrors[ep] = sErr.Error()
			health.EndpointStatus[ep] = fmt.Sprintf("unhealthy: %v", sErr)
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
				errText := strings.Join(ms.GetErrors(), "; ")
				health.StatusErrors[ep] = errText
				health.EndpointStatus[ep] = fmt.Sprintf("unhealthy: %s", errText)
				health.Errors = append(health.Errors, fmt.Sprintf("%s: %s", ep, errText))
				continue
			}
			if ms.GetMemberId() == 0 || ms.GetLeader() == 0 || ms.GetIsLearner() {
				errText := fmt.Sprintf("non-voting or leaderless etcd member (id=%d leader=%d learner=%v)",
					ms.GetMemberId(), ms.GetLeader(), ms.GetIsLearner())
				health.StatusErrors[ep] = errText
				health.EndpointStatus[ep] = "unhealthy: " + errText
				health.Errors = append(health.Errors, fmt.Sprintf("%s: %s", ep, errText))
				continue
			}
			if _, known := expectedVoters[ms.GetMemberId()]; !known {
				errText := fmt.Sprintf("unexpected etcd member ID %d not in cluster member list", ms.GetMemberId())
				health.StatusErrors[ep] = errText
				health.EndpointStatus[ep] = "unhealthy: " + errText
				health.Errors = append(health.Errors, fmt.Sprintf("%s: %s", ep, errText))
				continue
			}
			if agreedLeader == 0 {
				agreedLeader = ms.GetLeader()
			} else if agreedLeader != ms.GetLeader() {
				return EtcdHealth{}, fmt.Errorf("etcd leader disagreement: %d vs %d at %s", agreedLeader, ms.GetLeader(), ep)
			}
			if prevID := health.EndpointMemberID[ep]; prevID != 0 && prevID != ms.GetMemberId() {
				return EtcdHealth{}, fmt.Errorf("etcd status returned multiple member IDs (%x vs %x) at %s", prevID, ms.GetMemberId(), ep)
			}
			healthyVoterIDs[ms.GetMemberId()] = struct{}{}
			health.EndpointMemberID[ep] = ms.GetMemberId()
			health.EndpointLeaderID[ep] = ms.GetLeader()
			if h := expectedVoterHostnamesByID[ms.GetMemberId()]; h != "" {
				health.HealthyHostnames[h] = struct{}{}
			}
			role := "follower"
			if ms.GetMemberId() == ms.GetLeader() {
				role = "leader"
			}
			health.EndpointStatus[ep] = fmt.Sprintf("healthy (%s, id=%x)", role, ms.GetMemberId())
			matched = true
		}
		if !matched && health.StatusErrors[ep] == "" {
			health.StatusErrors[ep] = "empty EtcdStatus response"
			health.EndpointStatus[ep] = "unhealthy: empty EtcdStatus response"
			health.Errors = append(health.Errors, fmt.Sprintf("%s: empty EtcdStatus response", ep))
		}
	}

	health.AgreedLeader = agreedLeader
	health.HealthyMembers = len(healthyVoterIDs)
	return health, nil
}

// EtcdAlarms queries EtcdAlarmList on every endpoint and returns each active
// alarm. Any endpoint that cannot be queried makes the whole call fail so a
// missing answer is never reported as "no alarms".
func (c *liveClient) EtcdAlarms(ctx context.Context, endpoints []string) ([]string, error) {
	if c.guard != nil {
		defer c.guard.withOperation(rpcOpRead, nil)()
	}
	if len(endpoints) == 0 {
		return nil, errors.New("no endpoints configured for etcd alarm check")
	}
	var alarms []string
	for _, ep := range endpoints {
		nodeCtx := talosclient.WithNode(ctx, talos.EndpointHost(ep))
		resp, err := c.raw.EtcdAlarmList(nodeCtx)
		if err != nil {
			return nil, fmt.Errorf("list etcd alarms on %s: %w", ep, err)
		}
		if len(resp.GetMessages()) == 0 {
			return nil, fmt.Errorf("empty etcd alarm response from %s", ep)
		}
		for _, msg := range resp.GetMessages() {
			for _, a := range msg.GetMemberAlarms() {
				if a.GetAlarm() == machineapi.EtcdMemberAlarm_NONE {
					continue
				}
				alarms = append(alarms, fmt.Sprintf("%s: member %x %s", ep, a.GetMemberId(), a.GetAlarm()))
			}
		}
	}
	slices.Sort(alarms)
	return slices.Compact(alarms), nil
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
			if problem := serviceHealthProblem(svc); problem != "" {
				unhealthy = append(unhealthy, fmt.Sprintf("%s (%s)", svc.GetId(), problem))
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

// maxServiceHealthMessageBytes bounds the Talos health message quoted per
// service so a long check error cannot bloat status messages.
const maxServiceHealthMessageBytes = 128

// truncateServiceHealthMessage truncates msg to at most maxServiceHealthMessageBytes
// bytes without splitting a UTF-8 rune, then appends "...".
func truncateServiceHealthMessage(msg string) string {
	if len(msg) <= maxServiceHealthMessageBytes {
		return msg
	}
	cut := maxServiceHealthMessageBytes - len("...")
	for cut > 0 && !utf8.RuneStart(msg[cut]) {
		cut--
	}
	return msg[:cut] + "..."
}

// serviceHealthProblem returns why a Talos service counts as unhealthy, or ""
// when it is healthy.
//
// Talos reports health as Unknown whenever its health state holds no result
// (machined's health.Status.AsProto sets Unknown to Healthy == nil, and
// Healthy to false). That covers two cases:
//   - The known checkless dashboard service never initializes its health
//     state, so a Running dashboard reports Unknown with a valid zero
//     LastChange (Go's zero time, year 1). `talosctl services` shows it as
//     HEALTH "?". Only that exact verified tuple is exempt; checked or
//     unclassified services reporting the same tuple before State.Init() runs
//     still count as pending.
//   - Services with a health check initialize their state with
//     LastChange = now and LastMessage "Unknown" until the first check runs.
//     These are not healthy yet.
func serviceHealthProblem(svc *machineapi.ServiceInfo) string {
	if svc == nil {
		return "missing service record"
	}
	state := svc.GetState()
	if state == "" {
		return "missing state"
	}
	if state != "Running" && state != "Finished" {
		return state
	}
	health := svc.GetHealth()
	if health == nil || health.GetHealthy() {
		return ""
	}
	if health.GetUnknown() {
		if lc := health.GetLastChange(); state == "Running" && svc.GetId() == "dashboard" && lc != nil && lc.CheckValid() == nil && lc.AsTime().IsZero() {
			return ""
		}
		return state + ", health check pending"
	}
	if msg := health.GetLastMessage(); msg != "" {
		return state + ", unhealthy: " + truncateServiceHealthMessage(msg)
	}
	return state + ", unhealthy"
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

// Rollback invokes Talos MachineClient.Rollback on a single node, reverting
// the bootloader default to the previous Talos OS UKI/entry and triggering a
// node reboot.
func (c *liveClient) Rollback(ctx context.Context, endpoint string) error {
	if c.guard != nil {
		defer c.guard.withOperation(rpcOpRollback, nil)()
	}
	nodeCtx := talosclient.WithNode(ctx, talos.EndpointHost(endpoint))
	resp, err := c.raw.MachineClient.Rollback(nodeCtx, &machineapi.RollbackRequest{})
	_, err = talosclient.FilterMessages(resp, err)
	if err != nil {
		return fmt.Errorf("rollback Talos OS on %s: %w", endpoint, err)
	}
	return nil
}

// pinnedNode records the preflight-verified identity, SDK IP, and role of one
// Kubernetes node participating in an UpgradeK8s rollout.
type pinnedNode struct {
	Name           string
	IP             string
	IsControlPlane bool
}

// pinnedClusterNodes pins the exact cluster node set (names, SDK IPs, and
// roles) from preflight through node rediscovery and post-rollout convergence
// verification.
type pinnedClusterNodes struct {
	byName      map[string]pinnedNode
	byIP        map[string]pinnedNode
	cpNodes     map[string]pinnedNode
	workerNodes map[string]pinnedNode
	cpNames     []string
	cpIPs       []string
	workerIPs   []string
}

func (p *pinnedClusterNodes) verifyNodeList(list *corev1.NodeList, labelSelector string) error {
	if p == nil {
		return nil
	}
	var expected map[string]pinnedNode
	switch {
	case strings.Contains(labelSelector, "!node-role.kubernetes.io/control-plane"):
		expected = p.workerNodes
	case strings.Contains(labelSelector, "node-role.kubernetes.io/control-plane"):
		expected = p.cpNodes
	default:
		expected = p.byName
	}

	seenNames := make(map[string]struct{}, len(list.Items))
	seenIPs := make(map[string]struct{}, len(list.Items))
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
	}
	if len(seenNames) != len(expected) {
		return fmt.Errorf("SDK discovered %d cluster nodes for selector %q (expected %d pinned nodes)", len(seenNames), labelSelector, len(expected))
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

// k8sReadOnlyGuard wraps the controller's Kubernetes HTTP transport for
// UpgradeK8s (both dry-run and live) so:
//   - every non-GET/HEAD/OPTIONS request is refused (UpgradeK8s never writes
//     to the Kubernetes API and never syncs bootstrap manifests), and
//   - GET /api/v1/nodes verifies the exact pinned node set (count, Ready,
//     no duplicates, unchanged IPs/roles) for both JSON and protobuf responses.
type k8sReadOnlyGuard struct {
	base        http.RoundTripper
	pinnedNodes *pinnedClusterNodes
}

func (g *k8sReadOnlyGuard) RoundTrip(req *http.Request) (*http.Response, error) {
	method := strings.ToUpper(req.Method)
	isRead := method == http.MethodGet || method == http.MethodHead || method == http.MethodOptions
	if !isRead {
		return nil, fmt.Errorf("kubernetes %s %s is forbidden: UpgradeK8s is read-only on the Kubernetes API", method, req.URL.Path)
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

// scopedK8sProvider implements talosk8s.UpgradeProvider using the controller's
// own bound ServiceAccount *rest.Config wrapped in k8sReadOnlyGuard instead of
// Talos's Kubeconfig RPC (which would otherwise mint a 1-year system:masters
// credential).
type scopedK8sProvider struct {
	raw          *talosclient.Client
	allowedHosts map[string]struct{}
	kubeConfig   *rest.Config
	pinnedNodes  *pinnedClusterNodes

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
		return &k8sReadOnlyGuard{
			base:        rt,
			pinnedNodes: p.pinnedNodes,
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
	// preserves our k8sReadOnlyGuard transport wrapper.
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
// Talos RPC was attempted (strictly during read-only preflight).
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
// static pod readiness and running container images, kubelet versions,
// read-only Kubernetes RBAC, and Talos/Kubernetes version compatibility before
// executing either a strictly read-only dry run or a live rollout of
// control-plane static pods (kube-apiserver, kube-controller-manager,
// kube-scheduler), kubelets, and Talos-rendered bootstrap manifests (using a
// short-lived TokenRequest token minted for the dedicated
// jita-system/jita-talos-manifest-sync ServiceAccount bounded by narrow RBAC
// and the jita-talos-provider-manifest-sync ValidatingAdmissionPolicy, never
// writing Secrets or kubeconfig-in-cluster), followed by strict post-rollout
// convergence verification.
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
	// pinning the exact cluster node set.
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

	// Start with the shared os:reader allowlist. Only live runs switch to the
	// allowlist for privileged preflight and per-call guarded mutations.
	if c.guard != nil {
		defer c.guard.withOperation(rpcOpUpgradeK8sDryRun, nil)()
		if req.DryRun {
			c.guard.setReadOnly(true)
			defer c.guard.setReadOnly(c.role == talos.RoleReader)
		}
	}

	// 2. Inspect EVERY control-plane node's required Running+Ready static pods
	// (kube-apiserver, kube-controller-manager, kube-scheduler), ALL node
	// kubelets, and any deployed kube-proxy pods, validating every version
	// against no-downgrade, maxMinorStep, maxVersion, and kube-proxy skew
	// before making any Talos RPC.
	componentVersions, kubeProxyVersions, componentsConverged, err := inspectControlPlaneComponents(ctx, inspectCS, pinned, false)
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

	// Since UpgradeK8s does not upgrade kube-proxy, refuse when deployed
	// kube-proxy pods would be left outside supported Kubernetes version skew
	// or an unsupported follow-up upgrade path.
	for _, pv := range kubeProxyVersions {
		if err := validateKubeProxySkew(pv, targetVer, req.MaxVersion); err != nil {
			return minVer.String(), "", markNotDispatched(fmt.Errorf(
				"deployed kube-proxy at %s would be left outside supported Kubernetes version skew for target %s (%w); sync manifests first (run `talosctl upgrade-k8s` to upgrade kube-proxy and other bootstrap manifests) before upgrading to %s",
				pv, targetVer, err, targetVer,
			))
		}
	}

	upgradePath, err := k8supgrade.NewPath(strings.TrimPrefix(minVer.String(), "v"), strings.TrimPrefix(targetVer.String(), "v"))
	if err != nil {
		return minVer.String(), "", markNotDispatched(fmt.Errorf("construct Kubernetes upgrade path %s -> %s: %w", minVer, targetVer, err))
	}
	if !upgradePath.IsSupported() {
		return minVer.String(), "", markNotDispatched(fmt.Errorf("unsupported Kubernetes upgrade path %s (from %s to %s)", upgradePath, minVer, targetVer))
	}

	// 3. Preflight read-only Kubernetes RBAC (nodes get/list, kube-system pods
	// get/list/watch) via SelfSubjectAccessReview BEFORE any Talos mutation.
	// Both dry-run and live run this check so dry-run matches live execution.
	if err := preflightUpgradeK8sReadRBAC(ctx, inspectCS); err != nil {
		return minVer.String(), "", markNotDispatched(fmt.Errorf("UpgradeK8s RBAC preflight failed before any mutation: %w", err))
	}

	var logBuf bytes.Buffer
	logWriter := &boundedBuffer{buf: &logBuf, limit: maxStatusSummaryBytes * 4}
	logf := summaryLogf(func(line string) { _, _ = logWriter.Write([]byte(line)) })

	// 4. Shared read-only node rediscovery, Talos version compatibility,
	// and readiness checks using only resources accessible to os:reader.
	provider := &scopedK8sProvider{
		raw:          cpRaw,
		allowedHosts: c.allowedHosts,
		kubeConfig:   c.kubeConfig,
		pinnedNodes:  pinned,
	}
	defer func() { _ = provider.K8sClose() }()

	k8sClient, err := provider.K8sHelper(ctx)
	if err != nil {
		return minVer.String(), "", markNotDispatched(fmt.Errorf("create read-only Kubernetes helper: %w", err))
	}
	controlPlaneNodes, err := k8sClient.NodeIPs(ctx, machinetype.TypeControlPlane)
	if err != nil {
		return minVer.String(), "", markNotDispatched(fmt.Errorf("discover control-plane nodes: %w", err))
	}
	if len(controlPlaneNodes) == 0 {
		return minVer.String(), "", markNotDispatched(errors.New("no control-plane nodes discovered"))
	}
	workerNodes, err := k8sClient.NodeIPs(ctx, machinetype.TypeWorker)
	if err != nil {
		return minVer.String(), "", markNotDispatched(fmt.Errorf("discover worker nodes: %w", err))
	}

	allNodeIPs := slices.Concat(controlPlaneNodes, workerNodes)
	minTalosVersion, err := talosk8s.VerifyVersionCompatibility(ctx, cpRaw, allNodeIPs, upgradePath.ToVersion(), logf)
	if err != nil {
		return minVer.String(), "", markNotDispatched(fmt.Errorf("verify Talos compatibility for Kubernetes %s: %w", targetVer, err))
	}

	if err := preflightUpgradeK8sReadiness(ctx, cpRaw, controlPlaneNodes, workerNodes, logf); err != nil {
		return minVer.String(), "", markNotDispatched(fmt.Errorf("upgrade readiness preflight failed before any mutation: %w", err))
	}

	if req.DryRun {
		if allVersionsAtTarget && componentsConverged {
			return minVer.String(), fmt.Sprintf(
				"dry-run verified control-plane static pods and kubelets are already at Kubernetes %s (%d control-plane, %d worker nodes); bootstrap manifest sync is checked and run live only",
				targetVer, len(pinned.cpIPs), len(pinned.workerIPs),
			), nil
		}
		return minVer.String(), fmt.Sprintf(
			"dry-run verified control-plane static pods and kubelets %s -> %s (%d control-plane, %d worker nodes); bootstrap manifest sync is checked and run live only",
			minVer, targetVer, len(pinned.cpIPs), len(pinned.workerIPs),
		), nil
	}

	// 5. Live rollout: validate rendered Talos bootstrap manifests against the
	// supported allowlist, live cluster discovery, object existence, and
	// differing-foreign-field-ownership BEFORE any control-plane or kubelet
	// mutation is dispatched, then upgrade control-plane static pods and
	// kubelets (skipped when already at targetVer, allowing a live
	// same-version run to sync bootstrap manifests after a Talos OS upgrade).
	useSSA := minTalosVersion != nil && minTalosVersion.SupportsSSAManifestSync()
	payloadPolicy, err := newUpgradeK8sPayloadPolicy(upgradePath.ToVersion(), controlPlaneNodes)
	if err != nil {
		return minVer.String(), "", markNotDispatched(err)
	}
	if err := c.preflightManifestSyncBeforeDispatch(ctx, inspectCS, cpRaw, payloadPolicy, controlPlaneNodes[0], useSSA); err != nil {
		return minVer.String(), "", markNotDispatched(fmt.Errorf("bootstrap manifest preflight failed before any mutation: %w", err))
	}
	priorMutated := false
	if !allVersionsAtTarget || !componentsConverged {
		if err := func() error {
			if c.guard != nil {
				defer c.guard.withUpgradeK8sOperation(payloadPolicy, req.AuthorizeMutation)()
			}
			if err := preflightUpgradeK8sRolloutConfigs(ctx, cpRaw, controlPlaneNodes, workerNodes); err != nil {
				return markNotDispatched(fmt.Errorf("upgrade rollout config preflight failed before any mutation: %w", err))
			}
			restCfg, err := provider.K8sRestConfig(ctx)
			if err != nil {
				return markNotDispatched(err)
			}
			checks, err := k8supgrade.NewChecks(upgradePath, cpRaw.COSI, restCfg, controlPlaneNodes, workerNodes, logf)
			if err != nil {
				return markNotDispatched(fmt.Errorf("initialize Kubernetes upgrade compatibility checks: %w", err))
			}
			if err := checks.Run(ctx); err != nil {
				return markNotDispatched(fmt.Errorf("kubernetes compatibility checks %s -> %s failed: %w", minVer, targetVer, err))
			}

			priorMutated = true
			if err := prePullUpgradeK8sImages(ctx, cpRaw, controlPlaneNodes, workerNodes, upgradePath.ToVersion(), logf); err != nil {
				return fmt.Errorf("upgrade Kubernetes %s -> %s: failed pre-pulling images: %w", minVer, targetVer, err)
			}

			for _, service := range requiredControlPlaneComponents {
				if err := upgradeControlPlaneStaticPod(ctx, k8sClient, cpRaw, service, controlPlaneNodes, upgradePath.FromVersion(), payloadPolicy, logf); err != nil {
					return fmt.Errorf("upgrade Kubernetes %s -> %s: failed updating service %q: %w", minVer, targetVer, service, err)
				}
			}

			if err := upgradeKubelets(ctx, k8sClient, cpRaw, allNodeIPs, upgradePath.FromVersion(), payloadPolicy, c.convergencePollInterval, logf); err != nil {
				return fmt.Errorf("upgrade Kubernetes %s -> %s: failed upgrading kubelet: %w", minVer, targetVer, err)
			}
			return nil
		}(); err != nil {
			return minVer.String(), "", err
		}
	}

	// 6. Bootstrap manifest sync: runs strictly after all control-plane static
	// pods and kubelets succeed, re-verifying live authorization and the
	// manifest-sync ValidatingAdmissionPolicy before minting a 600s
	// TokenRequest token for jita-system/jita-talos-manifest-sync.
	if err := c.syncBootstrapManifests(ctx, req, cpRaw, payloadPolicy, controlPlaneNodes[0], useSSA, priorMutated, logf); err != nil {
		return minVer.String(), "", err
	}

	// 7. Post-rollout convergence verification: poll under the grant deadline
	// until the controller's checks converge (exact pinned node set Ready with
	// every kubelet at targetVer and every control-plane static pod on every
	// control-plane node Running+Ready at targetVer).
	if err := waitForK8sConverged(ctx, inspectCS, req.AllowedEndpoints, pinned, targetVer, c.convergencePollInterval); err != nil {
		return minVer.String(), "", fmt.Errorf("post-rollout Kubernetes convergence check failed: %w", err)
	}

	syncMode := "legacy"
	if useSSA {
		syncMode = "SSA"
	}
	if allVersionsAtTarget && componentsConverged {
		return minVer.String(), fmt.Sprintf(
			"control-plane static pods and kubelets already at Kubernetes %s; synced Talos bootstrap manifests (%s) across %d control-plane and %d worker nodes",
			targetVer, syncMode, len(pinned.cpIPs), len(pinned.workerIPs),
		), nil
	}
	return minVer.String(), fmt.Sprintf(
		"upgraded control-plane static pods, kubelets, and Talos bootstrap manifests (%s) %s -> %s (%d control-plane, %d worker nodes)",
		syncMode, minVer, targetVer, len(pinned.cpIPs), len(pinned.workerIPs),
	), nil
}

// preflightUpgradeK8sReadRBAC verifies the strictly read-only Kubernetes RBAC
// permissions required by static-pod and kubelet upgrades (no write verbs).
func preflightUpgradeK8sReadRBAC(ctx context.Context, cs kubernetes.Interface) error {
	baseChecks := []authzv1.ResourceAttributes{
		{Group: "", Resource: "nodes", Verb: "get"},
		{Group: "", Resource: "nodes", Verb: "list"},
		{Group: "", Namespace: kubeSystemNamespace, Resource: "pods", Verb: "get"},
		{Group: "", Namespace: kubeSystemNamespace, Resource: "pods", Verb: "list"},
		{Group: "", Namespace: kubeSystemNamespace, Resource: "pods", Verb: "watch"},
	}
	for _, ra := range baseChecks {
		if err := requireSSAR(ctx, cs, ra); err != nil {
			return err
		}
	}
	return nil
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
	if resp.Status.EvaluationError != "" {
		return fmt.Errorf("SelfSubjectAccessReview for %s %s/%s (ns=%q name=%q) returned evaluation error: %s",
			attrs.Verb, attrs.Group, attrs.Resource, attrs.Namespace, attrs.Name, resp.Status.EvaluationError)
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
) (pinned *pinnedClusterNodes, kubeletVersions []talos.Semver, err error) {
	nodes, err := cs.CoreV1().Nodes().List(ctx, metav1.ListOptions{})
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

var requiredControlPlaneComponents = []string{
	kubeAPIServer,
	kubeControllerManager,
	kubeScheduler,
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

const kubeProxyComponent = "kube-proxy"

func isKubeProxyPod(pod *corev1.Pod) bool {
	if pod.Labels["k8s-app"] == kubeProxyComponent {
		return true
	}
	if ctrl := metav1.GetControllerOf(pod); ctrl != nil && ctrl.Kind == "DaemonSet" && ctrl.Name == kubeProxyComponent {
		return true
	}
	return false
}

func validateKubeProxySkew(proxyVer, targetVer talos.Semver, maxVersion *talos.Semver) error {
	// ValidateVersionStep with maxMinorStep=1 guarantees kube-proxy is never
	// newer than kube-apiserver, stays on the same major version, remains well
	// within Kubernetes' supported minor skew (<= 3 minors), and keeps the
	// follow-up `talosctl upgrade-k8s --to <target>` upgrade path supported
	// (Talos only allows <= 1 minor step from its lowest detected component).
	if err := talos.ValidateVersionStep(proxyVer, targetVer, 1, maxVersion); err != nil {
		return err
	}
	proxyPath, err := k8supgrade.NewPath(strings.TrimPrefix(proxyVer.String(), "v"), strings.TrimPrefix(targetVer.String(), "v"))
	if err != nil {
		return fmt.Errorf("construct kube-proxy upgrade path %s -> %s: %w", proxyVer, targetVer, err)
	}
	if !proxyPath.IsSupported() {
		return fmt.Errorf("unsupported kube-proxy upgrade path %s (from %s to %s)", proxyPath, proxyVer, targetVer)
	}
	return nil
}

// inspectControlPlaneComponents verifies all required control-plane static
// pods (kube-apiserver, kube-controller-manager, kube-scheduler) on every
// pinned control-plane node and also collects the versions of any deployed
// kube-proxy pods in kube-system for version-skew preflight. Clusters without
// kube-proxy (for example Cilium kube-proxy replacement) yield an empty
// kubeProxyVersions slice.
func inspectControlPlaneComponents(
	ctx context.Context,
	cs kubernetes.Interface,
	pinned *pinnedClusterNodes,
	requireConverged bool,
) ([]talos.Semver, []talos.Semver, bool, error) {
	pods, err := cs.CoreV1().Pods(kubeSystemNamespace).List(ctx, metav1.ListOptions{})
	if err != nil {
		return nil, nil, false, fmt.Errorf("list kube-system pods for component inspection: %w", err)
	}

	seenCP := make(map[string]map[string]bool, len(pinned.cpNames))
	for _, n := range pinned.cpNames {
		seenCP[n] = make(map[string]bool, len(requiredControlPlaneComponents))
	}

	var versions []talos.Semver
	var kubeProxyVersions []talos.Semver
	converged := true

	for i := range pods.Items {
		pod := &pods.Items[i]
		isProxy := isKubeProxyPod(pod)
		for _, c := range pod.Spec.Containers {
			if isProxy && c.Name == kubeProxyComponent {
				specVer, vErr := talos.ExtractImageVersion(c.Image)
				if vErr != nil {
					return nil, nil, false, fmt.Errorf("parse spec image %q on kube-system pod %s container %s: %w",
						c.Image, pod.Name, c.Name, vErr)
				}
				kubeProxyVersions = append(kubeProxyVersions, specVer)
				for _, cs := range pod.Status.ContainerStatuses {
					if cs.Name == c.Name && cs.Image != "" && cs.Image != c.Image {
						runVer, rErr := talos.ExtractImageVersion(cs.Image)
						if rErr != nil {
							return nil, nil, false, fmt.Errorf("parse running container image %q on kube-system pod %s container %s: %w",
								cs.Image, pod.Name, c.Name, rErr)
						}
						kubeProxyVersions = append(kubeProxyVersions, runVer)
					}
				}
				continue
			}
			if !slices.Contains(requiredControlPlaneComponents, c.Name) {
				continue
			}
			if pod.Spec.NodeName == "" || pod.Name != c.Name+"-"+pod.Spec.NodeName {
				continue
			}
			comps, onPinnedCP := seenCP[pod.Spec.NodeName]
			if !onPinnedCP {
				continue
			}
			v, digestPinned, vErr := runningContainerVersion(pod, c)
			if vErr != nil {
				return nil, nil, false, vErr
			}
			if digestPinned {
				converged = false
				if requireConverged {
					return nil, nil, false, fmt.Errorf("kube-system pod %s container %s uses digest-pinned image %q; target version convergence is not proven",
						pod.Name, c.Name, c.Image)
				}
			}
			versions = append(versions, v)
			comps[c.Name] = true
		}
	}

	for _, nodeName := range pinned.cpNames {
		for _, comp := range requiredControlPlaneComponents {
			if !seenCP[nodeName][comp] {
				return nil, nil, false, fmt.Errorf("missing Running+Ready %s pod on control-plane node %q in kube-system", comp, nodeName)
			}
		}
	}
	if len(versions) == 0 {
		return nil, nil, false, errors.New("no Kubernetes control-plane component pods found in kube-system")
	}

	return versions, kubeProxyVersions, converged, nil
}

func waitForK8sConverged(
	ctx context.Context,
	cs kubernetes.Interface,
	allowedEndpoints map[string]string,
	pinned *pinnedClusterNodes,
	targetVer talos.Semver,
	interval time.Duration,
) error {
	if interval <= 0 {
		interval = defaultConvergencePollInterval
	}
	lastErr := verifyK8sConverged(ctx, cs, allowedEndpoints, pinned, targetVer)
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
			lastErr = verifyK8sConverged(ctx, cs, allowedEndpoints, pinned, targetVer)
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
) error {
	postPinned, kubeletVersions, err := inspectClusterNodesForUpgradeK8s(ctx, cs, allowedEndpoints)
	if err != nil {
		return err
	}
	if pinned != nil {
		if err := pinned.equalTo(postPinned); err != nil {
			return err
		}
	}
	componentVersions, _, _, err := inspectControlPlaneComponents(ctx, cs, postPinned, true)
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
			return fmt.Errorf("control-plane static pod version %s has not converged to target %s", v, targetVer)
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
