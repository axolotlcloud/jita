package upgrade

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"strings"
	"time"

	k8supgrade "github.com/siderolabs/go-kubernetes/kubernetes/upgrade"
	"github.com/siderolabs/talos/pkg/cluster"
	talosk8s "github.com/siderolabs/talos/pkg/cluster/kubernetes"
	machineapi "github.com/siderolabs/talos/pkg/machinery/api/machine"
	talosclient "github.com/siderolabs/talos/pkg/machinery/client"
	clientconfig "github.com/siderolabs/talos/pkg/machinery/client/config"
	"github.com/siderolabs/talos/pkg/machinery/constants"
	"k8s.io/apimachinery/pkg/types"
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

// EtcdHealth summarizes etcd cluster membership and member status.
type EtcdHealth struct {
	Members        int
	HealthyMembers int
	Errors         []string
}

// Client is the strictly bounded Talos API surface available to the Tier 2
// upgrade controller. Destructive and exfiltration RPCs (Reset,
// BlockDeviceWipe, ApplyConfiguration, Read, Copy, GenerateClientConfiguration,
// EtcdRemoveMemberByID, EtcdLeaveCluster, MetaWrite, MetaDelete) are
// intentionally absent.
type Client interface {
	NodeVersion(ctx context.Context, endpoint string) (string, error)
	EtcdHealth(ctx context.Context, endpoints []string) (EtcdHealth, error)
	ServicesHealthy(ctx context.Context, endpoint string) error
	UpgradeOS(ctx context.Context, endpoint, image string, rebootMode v1alpha1.TalosRebootMode) error
	UpgradeK8s(ctx context.Context, controlPlaneEndpoint string, toVersion string, dryRun bool, maxMinorStep int, maxVersion *talos.Semver) (fromVersion string, summary string, err error)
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
// Secret. Certificates are never persisted to Kubernetes or disk.
type LiveClientFactory struct {
	APIReader k8sclient.Reader
	CASecret  types.NamespacedName
	Clock     func() time.Time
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
// expiresAt), builds a Talos gRPC client, and zeroes the private key PEM once
// loaded.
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

	nodes := make([]string, 0, len(endpoints))
	for _, ep := range endpoints {
		nodes = append(nodes, endpointHost(ep))
	}
	rawCfg, err := talos.RenderTalosConfig("jita-controller", endpoints, nodes, caBundle, cert.CertPEM, cert.KeyPEM)
	if err != nil {
		return nil, nil, fmt.Errorf("render in-memory talosconfig: %w", err)
	}
	defer clear(rawCfg)

	cfg, err := clientconfig.FromBytes(rawCfg)
	if err != nil {
		return nil, nil, fmt.Errorf("parse in-memory talosconfig: %w", err)
	}
	rawClient, err := talosclient.New(ctx, talosclient.WithConfig(cfg), talosclient.WithEndpoints(endpoints...))
	if err != nil {
		return nil, nil, fmt.Errorf("connect to Talos API: %w", err)
	}

	lc := &liveClient{
		raw: rawClient,
		cfg: cfg,
	}
	cleanup := func() {
		_ = lc.Close()
		if cfg != nil {
			for _, ctxCfg := range cfg.Contexts {
				if ctxCfg != nil {
					ctxCfg.Key = ""
					ctxCfg.Crt = ""
				}
			}
		}
	}
	return lc, cleanup, nil
}

type liveClient struct {
	raw *talosclient.Client
	cfg *clientconfig.Config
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

func (c *liveClient) EtcdHealth(ctx context.Context, endpoints []string) (EtcdHealth, error) {
	if len(endpoints) == 0 {
		return EtcdHealth{}, errors.New("no endpoints configured for etcd health check")
	}
	firstCtx := talosclient.WithNode(ctx, endpointHost(endpoints[0]))
	membersResp, err := c.raw.EtcdMemberList(firstCtx, &machineapi.EtcdMemberListRequest{QueryLocal: true})
	if err != nil {
		return EtcdHealth{}, fmt.Errorf("query etcd members via %s: %w", endpoints[0], err)
	}
	var memberCount int
	for _, msg := range membersResp.GetMessages() {
		memberCount = len(msg.GetMembers())
		break
	}

	health := EtcdHealth{Members: memberCount}
	for _, ep := range endpoints {
		nodeCtx := talosclient.WithNode(ctx, endpointHost(ep))
		statusResp, sErr := c.raw.EtcdStatus(nodeCtx)
		if sErr != nil {
			health.Errors = append(health.Errors, fmt.Sprintf("%s: %v", ep, sErr))
			continue
		}
		ok := false
		for _, msg := range statusResp.GetMessages() {
			ms := msg.GetMemberStatus()
			if ms != nil && ms.GetLeader() != 0 && !ms.GetIsLearner() && len(ms.GetErrors()) == 0 {
				ok = true
			} else if ms != nil && len(ms.GetErrors()) > 0 {
				health.Errors = append(health.Errors, fmt.Sprintf("%s: %s", ep, strings.Join(ms.GetErrors(), "; ")))
			}
		}
		if ok {
			health.HealthyMembers++
		}
	}
	return health, nil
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

// UpgradeK8s runs Talos's official Kubernetes control-plane and kubelet
// upgrade with hardcoded upstream registries and strict version-step checks.
func (c *liveClient) UpgradeK8s(
	ctx context.Context,
	controlPlaneEndpoint string,
	toVersion string,
	dryRun bool,
	maxMinorStep int,
	maxVersion *talos.Semver,
) (string, string, error) {
	targetVer, err := talos.ParseSemver(toVersion)
	if err != nil {
		return "", "", err
	}

	clientProvider := &cluster.ConfigClientProvider{
		DefaultClient: c.raw,
		TalosConfig:   c.cfg,
	}
	k8sCluster := &cluster.KubernetesClient{
		ClientProvider: clientProvider,
	}
	defer func() { _ = k8sCluster.K8sClose() }()

	var logBuf bytes.Buffer
	opts := talosk8s.UpgradeOptions{
		DryRun:                 dryRun,
		ControlPlaneEndpoint:   endpointHost(controlPlaneEndpoint),
		LogOutput:              &boundedBuffer{buf: &logBuf, limit: maxStatusSummaryBytes * 4},
		PrePullImages:          true,
		UpgradeKubelet:         true,
		KubeletImage:           constants.KubeletImage,
		APIServerImage:         constants.KubernetesAPIServerImage,
		ControllerManagerImage: constants.KubernetesControllerManagerImage,
		SchedulerImage:         constants.KubernetesSchedulerImage,
		ProxyImage:             constants.KubeProxyImage,
	}

	fromRaw, err := talosk8s.DetectLowestVersion(ctx, k8sCluster, opts)
	if err != nil {
		return "", "", fmt.Errorf("detect current Kubernetes version: %w", err)
	}
	fromVer, err := talos.ParseSemver(fromRaw)
	if err != nil {
		return "", "", fmt.Errorf("parse detected Kubernetes version %q: %w", fromRaw, err)
	}
	if err := talos.ValidateVersionStep(fromVer, targetVer, maxMinorStep, maxVersion); err != nil {
		return fromVer.String(), "", err
	}
	if fromVer.Compare(targetVer) == 0 {
		return fromVer.String(), fmt.Sprintf("cluster is already at Kubernetes %s", targetVer), nil
	}

	path, err := k8supgrade.NewPath(strings.TrimPrefix(fromVer.String(), "v"), strings.TrimPrefix(targetVer.String(), "v"))
	if err != nil {
		return fromVer.String(), "", fmt.Errorf("construct Kubernetes upgrade path %s -> %s: %w", fromVer, targetVer, err)
	}
	opts.Path = path

	if err := talosk8s.Upgrade(ctx, k8sCluster, opts); err != nil {
		return fromVer.String(), "", fmt.Errorf("upgrade Kubernetes %s -> %s: %w", fromVer, targetVer, err)
	}

	action := "upgraded"
	if dryRun {
		action = "dry-run verified"
	}
	return fromVer.String(), fmt.Sprintf("%s Kubernetes %s -> %s", action, fromVer, targetVer), nil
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
