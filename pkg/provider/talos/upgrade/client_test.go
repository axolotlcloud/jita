package upgrade

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
	"unicode/utf8"

	cosiapi "github.com/cosi-project/runtime/api/v1alpha1"
	"github.com/cosi-project/runtime/pkg/resource/meta"
	"github.com/cosi-project/runtime/pkg/safe"
	cosistate "github.com/cosi-project/runtime/pkg/state"
	"github.com/cosi-project/runtime/pkg/state/impl/inmem"
	cosipbserver "github.com/cosi-project/runtime/pkg/state/protobuf/server"
	"github.com/siderolabs/talos/pkg/machinery/api/common"
	"github.com/siderolabs/talos/pkg/machinery/api/machine"
	talosclient "github.com/siderolabs/talos/pkg/machinery/client"
	"github.com/siderolabs/talos/pkg/machinery/config/configloader"
	taloscfg "github.com/siderolabs/talos/pkg/machinery/resources/config"
	taloshw "github.com/siderolabs/talos/pkg/machinery/resources/hardware"
	talosk8sres "github.com/siderolabs/talos/pkg/machinery/resources/k8s"
	talosruntime "github.com/siderolabs/talos/pkg/machinery/resources/runtime"
	talosv1alpha1 "github.com/siderolabs/talos/pkg/machinery/resources/v1alpha1"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/peer"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/types/known/emptypb"
	"google.golang.org/protobuf/types/known/timestamppb"
	authzv1 "k8s.io/api/authorization/v1"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	k8sruntime "k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/kubernetes"
	k8sfake "k8s.io/client-go/kubernetes/fake"
	k8sscheme "k8s.io/client-go/kubernetes/scheme"
	"k8s.io/client-go/rest"
	k8stesting "k8s.io/client-go/testing"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"

	"github.com/axolotlcloud/jita/api/v1alpha1"
	"github.com/axolotlcloud/jita/internal/redact"
	"github.com/axolotlcloud/jita/pkg/provider/talos"
)

type testPKI struct {
	caCert    *x509.Certificate
	caCertPEM []byte
	caKeyPEM  []byte
	srvTLS    *tls.Config
}

func newTestPKI(t *testing.T) testPKI {
	t.Helper()
	caPub, caPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	caTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "test-jita-talos-ca"},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, caPub, caPriv)
	if err != nil {
		t.Fatal(err)
	}
	caCert, err := x509.ParseCertificate(caDER)
	if err != nil {
		t.Fatal(err)
	}
	caCertPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER})
	caPKCS8, err := x509.MarshalPKCS8PrivateKey(caPriv)
	if err != nil {
		t.Fatal(err)
	}
	caKeyPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: caPKCS8})

	srvPub, srvPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	srvTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(2),
		Subject:      pkix.Name{CommonName: "127.0.0.1"},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1"), net.ParseIP("127.0.0.2"), net.ParseIP("127.0.0.3")},
		DNSNames:     []string{"localhost"},
		NotBefore:    now.Add(-time.Hour),
		NotAfter:     now.Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	srvDER, err := x509.CreateCertificate(rand.Reader, srvTmpl, caCert, srvPub, caPriv)
	if err != nil {
		t.Fatal(err)
	}
	clientPool := x509.NewCertPool()
	clientPool.AddCert(caCert)
	srvTLS := &tls.Config{
		MinVersion:   tls.VersionTLS13,
		ClientAuth:   tls.RequireAndVerifyClientCert,
		ClientCAs:    clientPool,
		Certificates: []tls.Certificate{{Certificate: [][]byte{srvDER}, PrivateKey: srvPriv}},
	}
	return testPKI{
		caCert:    caCert,
		caCertPEM: caCertPEM,
		caKeyPEM:  caKeyPEM,
		srvTLS:    srvTLS,
	}
}

type fakeNodeEtcd struct {
	members     []*machine.EtcdMember
	member      uint64
	leader      uint64
	learner     bool
	emptyStatus bool
	alarms      []*machine.EtcdMemberAlarm
	alarmsErr   error
	emptyAlarms bool
}

type fakeMachineServer struct {
	machine.UnimplementedMachineServiceServer

	mu              sync.Mutex
	version         string
	hostname        string
	hostnameErr     error
	bootTime        uint64
	statHostname    string
	perNode         map[string]fakeNodeEtcd
	peers           map[string]*fakeMachineServer
	members         []*machine.EtcdMember
	statusMember    uint64
	statusLeader    uint64
	statusLearner   bool
	serviceListResp *machine.ServiceListResponse
	calledMethods   []string
	lastClientOrg   []string
	lastUpgrade     *machine.UpgradeRequest
	lastReboot      *machine.RebootRequest
	onApplyConfig   func(context.Context, *machine.ApplyConfigurationRequest) (*machine.ApplyConfigurationResponse, error)
	onRollback      func(context.Context) error
	onUpgrade       func(context.Context, *machine.UpgradeRequest) error
	onReboot        func(context.Context, *machine.RebootRequest) error
}

func (s *fakeMachineServer) etcdFor(ctx context.Context) fakeNodeEtcd {
	if md, ok := metadata.FromIncomingContext(ctx); ok {
		for _, key := range []string{"node", "nodes"} {
			if nodes := md.Get(key); len(nodes) > 0 {
				if cfg, found := s.perNode[nodes[0]]; found {
					return cfg
				}
			}
		}
	}
	return fakeNodeEtcd{
		members: s.members,
		member:  s.statusMember,
		leader:  s.statusLeader,
		learner: s.statusLearner,
	}
}

func (s *fakeMachineServer) record(ctx context.Context, method string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.calledMethods = append(s.calledMethods, method)
	if p, ok := peer.FromContext(ctx); ok {
		if ti, ok := p.AuthInfo.(credentials.TLSInfo); ok && len(ti.State.VerifiedChains) > 0 && len(ti.State.VerifiedChains[0]) > 0 {
			s.lastClientOrg = append([]string(nil), ti.State.VerifiedChains[0][0].Subject.Organization...)
		}
	}
}

func (s *fakeMachineServer) route(ctx context.Context) *fakeMachineServer {
	if len(s.peers) == 0 {
		return s
	}
	if md, ok := metadata.FromIncomingContext(ctx); ok {
		for _, key := range []string{"node", "nodes"} {
			if nodes := md.Get(key); len(nodes) > 0 {
				if target, found := s.peers[nodes[0]]; found && target != nil {
					return target
				}
			}
		}
	}
	return s
}

func (s *fakeMachineServer) Version(ctx context.Context, req *emptypb.Empty) (*machine.VersionResponse, error) {
	if target := s.route(ctx); target != s {
		return target.Version(ctx, req)
	}
	s.record(ctx, "Version")
	s.mu.Lock()
	ver := s.version
	s.mu.Unlock()
	return &machine.VersionResponse{
		Messages: []*machine.Version{{
			Version: &machine.VersionInfo{Tag: ver},
		}},
	}, nil
}

func (s *fakeMachineServer) ServiceList(ctx context.Context, req *emptypb.Empty) (*machine.ServiceListResponse, error) {
	if target := s.route(ctx); target != s {
		return target.ServiceList(ctx, req)
	}
	s.record(ctx, "ServiceList")
	s.mu.Lock()
	resp := s.serviceListResp
	s.mu.Unlock()
	if resp == nil {
		return &machine.ServiceListResponse{}, nil
	}
	return resp, nil
}

func (s *fakeMachineServer) EtcdMemberList(ctx context.Context, req *machine.EtcdMemberListRequest) (*machine.EtcdMemberListResponse, error) {
	if target := s.route(ctx); target != s {
		return target.EtcdMemberList(ctx, req)
	}
	s.record(ctx, "EtcdMemberList")
	cfg := s.etcdFor(ctx)
	return &machine.EtcdMemberListResponse{
		Messages: []*machine.EtcdMembers{{Members: cfg.members}},
	}, nil
}

func (s *fakeMachineServer) EtcdStatus(ctx context.Context, req *emptypb.Empty) (*machine.EtcdStatusResponse, error) {
	if target := s.route(ctx); target != s {
		return target.EtcdStatus(ctx, req)
	}
	s.record(ctx, "EtcdStatus")
	cfg := s.etcdFor(ctx)
	if cfg.emptyStatus {
		return &machine.EtcdStatusResponse{}, nil
	}
	return &machine.EtcdStatusResponse{
		Messages: []*machine.EtcdStatus{{
			MemberStatus: &machine.EtcdMemberStatus{
				MemberId:  cfg.member,
				Leader:    cfg.leader,
				IsLearner: cfg.learner,
			},
		}},
	}, nil
}

func (s *fakeMachineServer) EtcdAlarmList(ctx context.Context, _ *emptypb.Empty) (*machine.EtcdAlarmListResponse, error) {
	if target := s.route(ctx); target != s {
		return target.EtcdAlarmList(ctx, &emptypb.Empty{})
	}
	s.record(ctx, "EtcdAlarmList")
	cfg := s.etcdFor(ctx)
	if cfg.alarmsErr != nil {
		return nil, cfg.alarmsErr
	}
	if cfg.emptyAlarms {
		return &machine.EtcdAlarmListResponse{}, nil
	}
	return &machine.EtcdAlarmListResponse{
		Messages: []*machine.EtcdAlarm{{MemberAlarms: cfg.alarms}},
	}, nil
}

func (s *fakeMachineServer) EtcdAlarmDisarm(ctx context.Context, _ *emptypb.Empty) (*machine.EtcdAlarmDisarmResponse, error) {
	if target := s.route(ctx); target != s {
		return target.EtcdAlarmDisarm(ctx, &emptypb.Empty{})
	}
	s.record(ctx, "EtcdAlarmDisarm")
	return &machine.EtcdAlarmDisarmResponse{}, nil
}

func (s *fakeMachineServer) Reset(ctx context.Context, _ *machine.ResetRequest) (*machine.ResetResponse, error) {
	s.record(ctx, "Reset")
	return &machine.ResetResponse{}, nil
}

func (s *fakeMachineServer) Rollback(ctx context.Context, req *machine.RollbackRequest) (*machine.RollbackResponse, error) {
	if target := s.route(ctx); target != s {
		return target.Rollback(ctx, req)
	}
	s.record(ctx, "Rollback")
	if s.onRollback != nil {
		if err := s.onRollback(ctx); err != nil {
			return nil, err
		}
	}
	return &machine.RollbackResponse{}, nil
}

func (s *fakeMachineServer) Upgrade(ctx context.Context, req *machine.UpgradeRequest) (*machine.UpgradeResponse, error) {
	if target := s.route(ctx); target != s {
		return target.Upgrade(ctx, req)
	}
	s.record(ctx, "Upgrade")
	s.mu.Lock()
	s.lastUpgrade = req
	hook := s.onUpgrade
	s.mu.Unlock()
	if hook != nil {
		if err := hook(ctx, req); err != nil {
			return nil, err
		}
	}
	return &machine.UpgradeResponse{}, nil
}

func (s *fakeMachineServer) Reboot(ctx context.Context, req *machine.RebootRequest) (*machine.RebootResponse, error) {
	if target := s.route(ctx); target != s {
		return target.Reboot(ctx, req)
	}
	s.record(ctx, "Reboot")
	s.mu.Lock()
	s.lastReboot = req
	hook := s.onReboot
	s.mu.Unlock()
	if hook != nil {
		if err := hook(ctx, req); err != nil {
			return nil, err
		}
	}
	return &machine.RebootResponse{}, nil
}

func (s *fakeMachineServer) Shutdown(ctx context.Context, _ *machine.ShutdownRequest) (*machine.ShutdownResponse, error) {
	s.record(ctx, "Shutdown")
	return &machine.ShutdownResponse{}, nil
}

func (s *fakeMachineServer) Bootstrap(ctx context.Context, _ *machine.BootstrapRequest) (*machine.BootstrapResponse, error) {
	s.record(ctx, "Bootstrap")
	return &machine.BootstrapResponse{}, nil
}

func (s *fakeMachineServer) EtcdLeaveCluster(ctx context.Context, _ *machine.EtcdLeaveClusterRequest) (*machine.EtcdLeaveClusterResponse, error) {
	s.record(ctx, "EtcdLeaveCluster")
	return &machine.EtcdLeaveClusterResponse{}, nil
}

func (s *fakeMachineServer) EtcdForfeitLeadership(ctx context.Context, _ *machine.EtcdForfeitLeadershipRequest) (*machine.EtcdForfeitLeadershipResponse, error) {
	s.record(ctx, "EtcdForfeitLeadership")
	return &machine.EtcdForfeitLeadershipResponse{}, nil
}

func (s *fakeMachineServer) EtcdRemoveMemberByID(ctx context.Context, _ *machine.EtcdRemoveMemberByIDRequest) (*machine.EtcdRemoveMemberByIDResponse, error) {
	s.record(ctx, "EtcdRemoveMemberByID")
	return &machine.EtcdRemoveMemberByIDResponse{}, nil
}

func (s *fakeMachineServer) ApplyConfiguration(ctx context.Context, req *machine.ApplyConfigurationRequest) (*machine.ApplyConfigurationResponse, error) {
	s.record(ctx, "ApplyConfiguration")
	if s.onApplyConfig != nil {
		return s.onApplyConfig(ctx, req)
	}
	return &machine.ApplyConfigurationResponse{}, nil
}

func (s *fakeMachineServer) ImagePull(ctx context.Context, _ *machine.ImagePullRequest) (*machine.ImagePullResponse, error) {
	s.record(ctx, "ImagePull")
	return &machine.ImagePullResponse{}, nil
}

func (s *fakeMachineServer) Hostname(ctx context.Context, req *emptypb.Empty) (*machine.HostnameResponse, error) {
	if target := s.route(ctx); target != s {
		return target.Hostname(ctx, req)
	}
	s.record(ctx, "Hostname")
	if s.hostnameErr != nil {
		return nil, s.hostnameErr
	}
	return &machine.HostnameResponse{
		Messages: []*machine.Hostname{{
			Hostname: s.hostname,
		}},
	}, nil
}

func (s *fakeMachineServer) SystemStat(ctx context.Context, req *emptypb.Empty) (*machine.SystemStatResponse, error) {
	if target := s.route(ctx); target != s {
		return target.SystemStat(ctx, req)
	}
	s.record(ctx, "SystemStat")
	s.mu.Lock()
	bootTime := s.bootTime
	statHostname := s.statHostname
	s.mu.Unlock()
	//nolint:staticcheck // Tests legacy Talos Metadata.Hostname fallback.
	var md *common.Metadata
	if statHostname != "" {
		//nolint:staticcheck // Tests legacy Talos Metadata.Hostname fallback.
		md = &common.Metadata{Hostname: statHostname}
	}
	return &machine.SystemStatResponse{
		Messages: []*machine.SystemStat{{
			Metadata: md,
			BootTime: bootTime,
		}},
	}, nil
}

func (s *fakeMachineServer) Kubeconfig(_ *emptypb.Empty, _ grpc.ServerStreamingServer[common.Data]) error {
	s.mu.Lock()
	s.calledMethods = append(s.calledMethods, "Kubeconfig")
	s.mu.Unlock()
	return nil
}

// noForwardingMachineServer models a Talos worker apid: it answers requests
// addressed to itself, but rejects any request addressed to a remote node with
// PermissionDenied "no request forwarding".
type noForwardingMachineServer struct {
	*fakeMachineServer
	localHost string

	mu       sync.Mutex
	rejected int
}

func (s *noForwardingMachineServer) rejectForwarding(ctx context.Context) error {
	md, ok := metadata.FromIncomingContext(ctx)
	if !ok {
		return nil
	}
	for _, key := range []string{"node", "nodes"} {
		for _, raw := range md.Get(key) {
			for _, target := range strings.Split(raw, ",") {
				target = strings.TrimSpace(target)
				if target == "" {
					continue
				}
				if talos.EndpointHost(target) != s.localHost {
					s.mu.Lock()
					s.rejected++
					s.mu.Unlock()
					return status.Error(codes.PermissionDenied, "no request forwarding")
				}
			}
		}
	}
	return nil
}

func (s *noForwardingMachineServer) rejectedCount() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.rejected
}

func (s *noForwardingMachineServer) Version(ctx context.Context, req *emptypb.Empty) (*machine.VersionResponse, error) {
	if err := s.rejectForwarding(ctx); err != nil {
		return nil, err
	}
	return s.fakeMachineServer.Version(ctx, req)
}

func (s *noForwardingMachineServer) ServiceList(ctx context.Context, req *emptypb.Empty) (*machine.ServiceListResponse, error) {
	if err := s.rejectForwarding(ctx); err != nil {
		return nil, err
	}
	return s.fakeMachineServer.ServiceList(ctx, req)
}

func (s *noForwardingMachineServer) EtcdMemberList(ctx context.Context, req *machine.EtcdMemberListRequest) (*machine.EtcdMemberListResponse, error) {
	if err := s.rejectForwarding(ctx); err != nil {
		return nil, err
	}
	return s.fakeMachineServer.EtcdMemberList(ctx, req)
}

func (s *noForwardingMachineServer) EtcdStatus(ctx context.Context, req *emptypb.Empty) (*machine.EtcdStatusResponse, error) {
	if err := s.rejectForwarding(ctx); err != nil {
		return nil, err
	}
	return s.fakeMachineServer.EtcdStatus(ctx, req)
}

func (s *noForwardingMachineServer) Hostname(ctx context.Context, req *emptypb.Empty) (*machine.HostnameResponse, error) {
	if err := s.rejectForwarding(ctx); err != nil {
		return nil, err
	}
	return s.fakeMachineServer.Hostname(ctx, req)
}

func (s *noForwardingMachineServer) SystemStat(ctx context.Context, req *emptypb.Empty) (*machine.SystemStatResponse, error) {
	if err := s.rejectForwarding(ctx); err != nil {
		return nil, err
	}
	return s.fakeMachineServer.SystemStat(ctx, req)
}

func startFakeTalosServer(t *testing.T, pki testPKI, svc *fakeMachineServer) string {
	return startFakeTalosServerWithCOSI(t, pki, svc, nil)
}

func startFakeTalosServerWithCOSI(t *testing.T, pki testPKI, svc *fakeMachineServer, cosi cosiapi.StateServer) string {
	return startFakeTalosServerOnAddr(t, "127.0.0.1:0", pki, svc, cosi)
}

func startFakeTalosServerOnAddr(t *testing.T, listenAddr string, pki testPKI, svc *fakeMachineServer, cosi cosiapi.StateServer) string {
	t.Helper()
	lis, err := net.Listen("tcp", listenAddr)
	if err != nil {
		t.Fatal(err)
	}
	srv := grpc.NewServer(grpc.Creds(credentials.NewTLS(pki.srvTLS)))
	machine.RegisterMachineServiceServer(srv, svc)
	if cosi != nil {
		cosiapi.RegisterStateServer(srv, sensitiveCOSIState{cosi})
	}
	go func() { _ = srv.Serve(lis) }()
	t.Cleanup(func() {
		srv.Stop()
		_ = lis.Close()
	})
	return lis.Addr().String()
}

type sensitiveCOSIState struct {
	cosiapi.StateServer
}

var upgradeCOSIResourceDefinitions = map[string]meta.ResourceDefinitionSpec{
	taloscfg.MachineConfigType:      (&taloscfg.MachineConfig{}).ResourceDefinition(),
	talosk8sres.KubeletSpecType:     (talosk8sres.KubeletSpecExtension{}).ResourceDefinition(),
	talosk8sres.APIServerConfigType: (talosk8sres.APIServerConfigExtension{}).ResourceDefinition(),
}

func checkSensitiveCOSIResource(ctx context.Context, resourceType string) error {
	if upgradeCOSIResourceDefinitions[resourceType].Sensitivity != meta.Sensitive {
		return nil
	}
	if p, ok := peer.FromContext(ctx); ok {
		if tlsInfo, ok := p.AuthInfo.(credentials.TLSInfo); ok {
			for _, chain := range tlsInfo.State.VerifiedChains {
				if slices.Contains(chain[0].Subject.Organization, talos.RoleAdmin) {
					return nil
				}
			}
		}
	}
	return status.Error(codes.PermissionDenied, "sensitive Talos resource requires os:admin")
}

func (s sensitiveCOSIState) Get(ctx context.Context, req *cosiapi.GetRequest) (*cosiapi.GetResponse, error) {
	if err := checkSensitiveCOSIResource(ctx, req.GetType()); err != nil {
		return nil, err
	}
	return s.StateServer.Get(ctx, req)
}

func (s sensitiveCOSIState) List(req *cosiapi.ListRequest, stream cosiapi.State_ListServer) error {
	if err := checkSensitiveCOSIResource(stream.Context(), req.GetType()); err != nil {
		return err
	}
	return s.StateServer.List(req, stream)
}

func (s sensitiveCOSIState) Watch(req *cosiapi.WatchRequest, stream cosiapi.State_WatchServer) error {
	if err := checkSensitiveCOSIResource(stream.Context(), req.GetType()); err != nil {
		return err
	}
	return s.StateServer.Watch(req, stream)
}

func newLiveFactory(t *testing.T, pki testPKI, kubeCfg *rest.Config) *LiveClientFactory {
	t.Helper()
	scheme := newTestScheme(t)
	caSec := &corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{Name: "jita-talos-ca", Namespace: "jita-system"},
		Type:       corev1.SecretTypeTLS,
		Data: map[string][]byte{
			corev1.TLSCertKey:       pki.caCertPEM,
			corev1.TLSPrivateKeyKey: pki.caKeyPEM,
		},
	}
	fc := fake.NewClientBuilder().WithScheme(scheme).WithObjects(caSec).Build()
	return &LiveClientFactory{
		APIReader:  fc,
		CASecret:   types.NamespacedName{Namespace: "jita-system", Name: "jita-talos-ca"},
		KubeConfig: kubeCfg,
	}
}

func TestLiveClientFactoryKeyZeroingAndRPCGuard(t *testing.T) {
	pki := newTestPKI(t)
	svc := &fakeMachineServer{version: "v1.11.5"}
	addr := startFakeTalosServer(t, pki, svc)

	factory := newLiveFactory(t, pki, nil)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	cli, cleanup, err := factory.ForRole(ctx, talos.RoleAdmin, "jita-controller:test", time.Now().Add(20*time.Minute), []string{addr}, pki.caCertPEM)
	if err != nil {
		t.Fatalf("ForRole: %v", err)
	}
	lc := cli.(*liveClient)

	ver, err := lc.NodeVersion(ctx, addr)
	if err != nil {
		t.Fatalf("NodeVersion: %v", err)
	}
	if ver != "v1.11.5" {
		t.Fatalf("expected v1.11.5, got %q", ver)
	}
	svc.mu.Lock()
	gotOrg := append([]string(nil), svc.lastClientOrg...)
	svc.mu.Unlock()
	if len(gotOrg) != 1 || gotOrg[0] != talos.RoleAdmin {
		t.Fatalf("expected client cert Organization [%s], got %v", talos.RoleAdmin, gotOrg)
	}

	// Hardcoded rpcGuard MUST block Reset, ApplyConfiguration (outside UpgradeK8s),
	// Kubeconfig, and unapproved target nodes BEFORE reaching the server.
	nodeCtx := talosclient.WithNode(ctx, talos.EndpointHost(addr))
	if err := lc.raw.Reset(nodeCtx, true, false); err == nil || !strings.Contains(err.Error(), "forbidden") {
		t.Fatalf("expected Reset blocked by rpcGuard, got %v", err)
	}
	if _, err := lc.raw.ApplyConfiguration(nodeCtx, &machine.ApplyConfigurationRequest{}); err == nil || !strings.Contains(err.Error(), "forbidden") {
		t.Fatalf("expected ApplyConfiguration blocked outside UpgradeK8s, got %v", err)
	}
	if _, err := lc.raw.Kubeconfig(nodeCtx); err == nil || !strings.Contains(err.Error(), "forbidden") {
		t.Fatalf("expected Kubeconfig RPC blocked by rpcGuard, got %v", err)
	}
	unapprovedCtx := talosclient.WithNode(ctx, "10.99.99.99")
	if _, err := lc.raw.Version(unapprovedCtx); err == nil || !strings.Contains(err.Error(), "targets unapproved node") {
		t.Fatalf("expected unapproved node blocked by rpcGuard, got %v", err)
	}

	svc.mu.Lock()
	for _, m := range svc.calledMethods {
		if m == "Reset" || m == "ApplyConfiguration" || m == "Kubeconfig" {
			t.Fatalf("blocked method %s reached server!", m)
		}
	}
	svc.mu.Unlock()

	// Verify cleanup zeroes the owned ed25519.PrivateKey backing slice.
	keySlice := lc.privKey
	if len(keySlice) == 0 {
		t.Fatal("expected non-empty owned privKey before cleanup")
	}
	cleanup()
	for i, b := range keySlice {
		if b != 0 {
			t.Fatalf("privKey byte %d was not zeroed after cleanup: %#x", i, b)
		}
	}
}

func TestLiveClientRollbackRPCAllowlist(t *testing.T) {
	pki := newTestPKI(t)
	svc := &fakeMachineServer{version: "v1.11.0"}
	addr := startFakeTalosServer(t, pki, svc)

	factory := newLiveFactory(t, pki, nil)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	// Non-admin roles MUST NOT be permitted to invoke Rollback.
	for _, badRole := range []string{talos.RoleReader, talos.RoleOperator, talos.RoleEtcdBackup} {
		badCli, badCleanup, err := factory.ForRole(ctx, badRole, "jita-controller:rb-bad", time.Now().Add(time.Minute), []string{addr}, pki.caCertPEM)
		if err != nil {
			t.Fatalf("ForRole(%s): %v", badRole, err)
		}
		err = badCli.Rollback(ctx, addr)
		badCleanup()
		if err == nil || !strings.Contains(err.Error(), "forbidden") {
			t.Fatalf("expected role %s rejected for Rollback, got %v", badRole, err)
		}
	}

	cli, cleanup, err := factory.ForRole(ctx, talos.RoleAdmin, "jita-controller:rb-test", time.Now().Add(5*time.Minute), []string{addr}, pki.caCertPEM)
	if err != nil {
		t.Fatalf("ForRole(RoleAdmin): %v", err)
	}
	lc := cli.(*liveClient)

	// MachineService/Rollback is allowed on the approved endpoint and uses os:admin.
	if err := lc.Rollback(ctx, addr); err != nil {
		t.Fatalf("Rollback: %v", err)
	}
	svc.mu.Lock()
	gotOrg := append([]string(nil), svc.lastClientOrg...)
	svc.mu.Unlock()
	if len(gotOrg) != 1 || gotOrg[0] != talos.RoleAdmin {
		t.Fatalf("expected client cert Organization [%s], got %v", talos.RoleAdmin, gotOrg)
	}

	// Targeting any unapproved node MUST fail closed before reaching the server.
	if err := lc.Rollback(ctx, "10.99.99.99:50000"); err == nil || !strings.Contains(err.Error(), "targets unapproved node") {
		t.Fatalf("expected Rollback to unapproved node blocked, got %v", err)
	}

	// While scoped to rpcOpRollback, EVERY other mutating RPC (and even
	// read-only RPCs on this admin client) MUST be rejected by rpcGuard before
	// reaching the server.
	endOp := lc.guard.withOperation(rpcOpRollback, nil)
	nodeCtx := talosclient.WithNode(ctx, talos.EndpointHost(addr))
	blocked := []struct {
		name string
		call func() error
	}{
		{"Upgrade", func() error {
			//nolint:staticcheck // Deliberately invokes MachineService/Upgrade to assert rpcGuard blocks it under rpcOpRollback.
			_, err := lc.raw.MachineClient.Upgrade(nodeCtx, &machine.UpgradeRequest{
				Image: "factory.talos.dev/installer/abc:v1.12.0",
			})
			return err
		}},
		{"Reboot", func() error { return lc.raw.Reboot(nodeCtx) }},
		{"Reset", func() error { return lc.raw.Reset(nodeCtx, true, false) }},
		{"ApplyConfiguration", func() error {
			_, err := lc.raw.ApplyConfiguration(nodeCtx, &machine.ApplyConfigurationRequest{})
			return err
		}},
		{"Shutdown", func() error { return lc.raw.Shutdown(nodeCtx) }},
		{"Bootstrap", func() error { return lc.raw.Bootstrap(nodeCtx, &machine.BootstrapRequest{}) }},
		{"EtcdSnapshot", func() error {
			rc, err := lc.raw.EtcdSnapshot(nodeCtx, &machine.EtcdSnapshotRequest{})
			if err != nil {
				return err
			}
			_ = rc.Close()
			return nil
		}},
		{"Kubeconfig", func() error {
			_, err := lc.raw.Kubeconfig(nodeCtx)
			return err
		}},
		{"EtcdLeaveCluster", func() error { return lc.raw.EtcdLeaveCluster(nodeCtx, &machine.EtcdLeaveClusterRequest{}) }},
		{"EtcdForfeitLeadership", func() error {
			_, err := lc.raw.EtcdForfeitLeadership(nodeCtx, &machine.EtcdForfeitLeadershipRequest{})
			return err
		}},
		{"EtcdRemoveMemberByID", func() error { return lc.raw.EtcdRemoveMemberByID(nodeCtx, &machine.EtcdRemoveMemberByIDRequest{}) }},
		{"Version", func() error {
			_, err := lc.raw.Version(nodeCtx)
			return err
		}},
		{"ServiceList", func() error {
			_, err := lc.raw.ServiceList(nodeCtx)
			return err
		}},
	}
	for _, tc := range blocked {
		if err := tc.call(); err == nil || !strings.Contains(err.Error(), "forbidden") {
			t.Fatalf("expected %s blocked on rpcOpRollback client, got %v", tc.name, err)
		}
	}
	endOp()

	svc.mu.Lock()
	called := append([]string(nil), svc.calledMethods...)
	svc.mu.Unlock()
	if !slices.Equal(called, []string{"Rollback"}) {
		t.Fatalf("expected ONLY Rollback to reach server, got %v", called)
	}

	keySlice := lc.privKey
	cleanup()
	for i, b := range keySlice {
		if b != 0 {
			t.Fatalf("privKey byte %d was not zeroed after cleanup: %#x", i, b)
		}
	}
}

func TestLiveClientUpgradeOSAndRebootRequests(t *testing.T) {
	pki := newTestPKI(t)
	svc := &fakeMachineServer{version: "v1.14.8"}
	addr := startFakeTalosServer(t, pki, svc)
	factory := newLiveFactory(t, pki, nil)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	admin, adminCleanup, err := factory.ForRole(ctx, talos.RoleAdmin, "jita:upgrade-os", time.Now().Add(time.Minute), []string{addr}, pki.caCertPEM)
	if err != nil {
		t.Fatalf("ForRole(RoleAdmin): %v", err)
	}
	defer adminCleanup()
	operator, operatorCleanup, err := factory.ForRole(ctx, talos.RoleOperator, "jita:reboot", time.Now().Add(time.Minute), []string{addr}, pki.caCertPEM)
	if err != nil {
		t.Fatalf("ForRole(RoleOperator): %v", err)
	}
	defer operatorCleanup()

	const image = "factory.talos.dev/installer/abc:v1.12.0"
	for _, tc := range []struct {
		name string
		mode v1alpha1.TalosRebootMode
		want machine.UpgradeRequest_RebootMode
	}{
		{"default", v1alpha1.TalosRebootModeDefault, machine.UpgradeRequest_DEFAULT},
		{"powercycle", v1alpha1.TalosRebootModePowercycle, machine.UpgradeRequest_POWERCYCLE},
	} {
		t.Run("UpgradeOS/"+tc.name, func(t *testing.T) {
			if err := admin.UpgradeOS(ctx, addr, image, tc.mode); err != nil {
				t.Fatalf("UpgradeOS: %v", err)
			}
			svc.mu.Lock()
			got := svc.lastUpgrade
			svc.mu.Unlock()
			if got == nil {
				t.Fatal("fake Talos server did not receive UpgradeRequest")
			}
			if got.Image != image || !got.Preserve || got.Stage || got.Force || got.RebootMode != tc.want {
				t.Fatalf("UpgradeRequest = %+v, want image=%q preserve=true stage=false force=false rebootMode=%v",
					got, image, tc.want)
			}
		})
	}
	for _, tc := range []struct {
		name string
		mode v1alpha1.TalosRebootMode
		want machine.RebootRequest_Mode
	}{
		{"default", v1alpha1.TalosRebootModeDefault, machine.RebootRequest_DEFAULT},
		{"powercycle", v1alpha1.TalosRebootModePowercycle, machine.RebootRequest_POWERCYCLE},
	} {
		t.Run("Reboot/"+tc.name, func(t *testing.T) {
			if err := operator.Reboot(ctx, addr, tc.mode); err != nil {
				t.Fatalf("Reboot: %v", err)
			}
			svc.mu.Lock()
			got := svc.lastReboot
			svc.mu.Unlock()
			if got == nil {
				t.Fatal("fake Talos server did not receive RebootRequest")
			}
			if got.Mode != tc.want {
				t.Fatalf("RebootRequest.Mode = %v, want %v", got.Mode, tc.want)
			}
		})
	}

	// Unapproved endpoints are refused by the RPC guard before any request reaches the server.
	if err := admin.UpgradeOS(ctx, "10.99.99.99:50000", image, v1alpha1.TalosRebootModeDefault); err == nil || !strings.Contains(err.Error(), "unapproved node") {
		t.Fatalf("UpgradeOS to unapproved endpoint = %v, want unapproved node rejection", err)
	}
	if err := operator.Reboot(ctx, "10.99.99.99:50000", v1alpha1.TalosRebootModeDefault); err == nil || !strings.Contains(err.Error(), "unapproved node") {
		t.Fatalf("Reboot to unapproved endpoint = %v, want unapproved node rejection", err)
	}

	// Wrong roles are refused even on an approved endpoint.
	if err := operator.UpgradeOS(ctx, addr, image, v1alpha1.TalosRebootModeDefault); err == nil || !strings.Contains(err.Error(), "cannot run operation UpgradeOS") {
		t.Fatalf("operator UpgradeOS = %v, want wrong-role rejection", err)
	}
	if err := admin.Reboot(ctx, addr, v1alpha1.TalosRebootModeDefault); err == nil || !strings.Contains(err.Error(), "cannot run operation Reboot") {
		t.Fatalf("admin Reboot = %v, want wrong-role rejection", err)
	}

	svc.mu.Lock()
	called := append([]string(nil), svc.calledMethods...)
	svc.mu.Unlock()
	if !slices.Equal(called, []string{"Upgrade", "Upgrade", "Reboot", "Reboot"}) {
		t.Fatalf("unexpected Talos RPCs reaching server: %v", called)
	}
}

func TestLiveClientEtcdHealthDistinctVoters(t *testing.T) {
	pki := newTestPKI(t)
	factory := newLiveFactory(t, pki, nil)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	twoVoters := []*machine.EtcdMember{
		{Id: 1, Hostname: "cp-1", IsLearner: false},
		{Id: 2, Hostname: "cp-2", IsLearner: false},
	}

	t.Run("aliased endpoints returning the same member ID are counted once", func(t *testing.T) {
		srv := &fakeMachineServer{perNode: map[string]fakeNodeEtcd{
			"127.0.0.1": {members: twoVoters, member: 1, leader: 1},
			"127.0.0.2": {members: twoVoters, member: 1, leader: 1},
		}}
		a := startFakeTalosServer(t, pki, srv)
		// Single apid endpoint proxying two target node hosts (127.0.0.1 and 127.0.0.2).
		cli, cleanup, err := factory.ForRole(ctx, talos.RoleReader, "jita:etcd", time.Now().Add(time.Minute), []string{a, "127.0.0.2:50000"}, pki.caCertPEM)
		if err != nil {
			t.Fatal(err)
		}
		defer cleanup()

		health, err := cli.EtcdHealth(ctx, []string{"127.0.0.1:50000", "127.0.0.2:50000"})
		if err != nil {
			t.Fatalf("EtcdHealth: %v", err)
		}
		if health.Members != 2 || health.HealthyMembers != 1 {
			t.Fatalf("expected 1/2 distinct healthy voters for aliased endpoints, got %+v", health)
		}
		if _, ok := health.VoterHostnames["cp-1"]; !ok {
			t.Fatalf("expected cp-1 in VoterHostnames, got %+v", health.VoterHostnames)
		}
		if _, ok := health.VoterHostnames["cp-2"]; !ok {
			t.Fatalf("expected cp-2 in VoterHostnames, got %+v", health.VoterHostnames)
		}
		if _, ok := health.HealthyHostnames["cp-1"]; !ok || len(health.HealthyHostnames) != 1 {
			t.Fatalf("expected only cp-1 in HealthyHostnames, got %+v", health.HealthyHostnames)
		}
	})

	t.Run("leader disagreement fails closed", func(t *testing.T) {
		srv := &fakeMachineServer{perNode: map[string]fakeNodeEtcd{
			"127.0.0.1": {members: twoVoters, member: 1, leader: 1},
			"127.0.0.2": {members: twoVoters, member: 2, leader: 2},
		}}
		a := startFakeTalosServer(t, pki, srv)

		cli, cleanup, err := factory.ForRole(ctx, talos.RoleReader, "jita:etcd", time.Now().Add(time.Minute), []string{a, "127.0.0.2:50000"}, pki.caCertPEM)
		if err != nil {
			t.Fatal(err)
		}
		defer cleanup()

		if _, err := cli.EtcdHealth(ctx, []string{"127.0.0.1:50000", "127.0.0.2:50000"}); err == nil || !strings.Contains(err.Error(), "leader disagreement") {
			t.Fatalf("expected leader disagreement error, got %v", err)
		}
	})

	t.Run("membership disagreement fails closed", func(t *testing.T) {
		srv := &fakeMachineServer{perNode: map[string]fakeNodeEtcd{
			"127.0.0.1": {members: twoVoters, member: 1, leader: 1},
			"127.0.0.2": {members: []*machine.EtcdMember{{Id: 1, Hostname: "cp-1"}, {Id: 3, Hostname: "cp-3"}}, member: 3, leader: 1},
		}}
		a := startFakeTalosServer(t, pki, srv)

		cli, cleanup, err := factory.ForRole(ctx, talos.RoleReader, "jita:etcd", time.Now().Add(time.Minute), []string{a, "127.0.0.2:50000"}, pki.caCertPEM)
		if err != nil {
			t.Fatal(err)
		}
		defer cleanup()

		if _, err := cli.EtcdHealth(ctx, []string{"127.0.0.1:50000", "127.0.0.2:50000"}); err == nil || !strings.Contains(err.Error(), "voting membership disagreement") {
			t.Fatalf("expected membership disagreement error, got %v", err)
		}
	})

	t.Run("distinct healthy voters report full quorum", func(t *testing.T) {
		srv := &fakeMachineServer{perNode: map[string]fakeNodeEtcd{
			"127.0.0.1": {members: twoVoters, member: 1, leader: 1},
			"127.0.0.2": {members: twoVoters, member: 2, leader: 1},
		}}
		a := startFakeTalosServer(t, pki, srv)

		cli, cleanup, err := factory.ForRole(ctx, talos.RoleReader, "jita:etcd", time.Now().Add(time.Minute), []string{a, "127.0.0.2:50000"}, pki.caCertPEM)
		if err != nil {
			t.Fatal(err)
		}
		defer cleanup()

		health, err := cli.EtcdHealth(ctx, []string{"127.0.0.1:50000", "127.0.0.2:50000"})
		if err != nil {
			t.Fatalf("EtcdHealth: %v", err)
		}
		if health.Members != 2 || health.HealthyMembers != 2 {
			t.Fatalf("expected 2/2 distinct healthy voters, got %+v", health)
		}
	})

	for _, tc := range []struct {
		name       string
		bad        fakeNodeEtcd
		wantStatus string
	}{
		{
			name:       "member id zero is not healthy",
			bad:        fakeNodeEtcd{members: twoVoters, member: 0, leader: 1},
			wantStatus: "non-voting or leaderless etcd member",
		},
		{
			name:       "leaderless member is not healthy",
			bad:        fakeNodeEtcd{members: twoVoters, member: 2, leader: 0},
			wantStatus: "non-voting or leaderless etcd member",
		},
		{
			name:       "learner member is not healthy",
			bad:        fakeNodeEtcd{members: twoVoters, member: 2, leader: 1, learner: true},
			wantStatus: "non-voting or leaderless etcd member",
		},
		{
			name:       "unknown member ID is not healthy",
			bad:        fakeNodeEtcd{members: twoVoters, member: 3, leader: 1},
			wantStatus: "unexpected etcd member ID 3 not in cluster member list",
		},
		{
			name:       "empty EtcdStatus response is not healthy",
			bad:        fakeNodeEtcd{members: twoVoters, emptyStatus: true},
			wantStatus: "empty EtcdStatus response",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			srv := &fakeMachineServer{perNode: map[string]fakeNodeEtcd{
				"127.0.0.1": {members: twoVoters, member: 1, leader: 1},
				"127.0.0.2": tc.bad,
			}}
			a := startFakeTalosServer(t, pki, srv)

			cli, cleanup, err := factory.ForRole(ctx, talos.RoleReader, "jita:etcd", time.Now().Add(time.Minute), []string{a, "127.0.0.2:50000"}, pki.caCertPEM)
			if err != nil {
				t.Fatal(err)
			}
			defer cleanup()

			health, err := cli.EtcdHealth(ctx, []string{"127.0.0.1:50000", "127.0.0.2:50000"})
			if err != nil {
				t.Fatalf("EtcdHealth: %v", err)
			}
			if health.Members != 2 || health.HealthyMembers != 1 {
				t.Fatalf("expected 1/2 distinct healthy voters, got %+v", health)
			}
			if status := health.EndpointStatus["127.0.0.2:50000"]; !strings.Contains(status, tc.wantStatus) {
				t.Fatalf("endpoint status = %q, want containing %q", status, tc.wantStatus)
			}
			if !slices.ContainsFunc(health.Errors, func(e string) bool { return strings.Contains(e, tc.wantStatus) }) {
				t.Fatalf("EtcdHealth errors = %v, want containing %q", health.Errors, tc.wantStatus)
			}
		})

		t.Run(tc.name+"/upgrade health preflight fails closed", func(t *testing.T) {
			srv := &fakeMachineServer{perNode: map[string]fakeNodeEtcd{
				"127.0.0.1": {members: twoVoters, member: 1, leader: 1},
				"127.0.0.2": tc.bad,
			}}
			a := startFakeTalosServer(t, pki, srv)
			checkK8sNodes := false
			rec := &Reconciler{ClientFactory: factory, CheckK8sNodes: &checkK8sNodes}
			u := &v1alpha1.TalosUpgrade{ObjectMeta: metav1.ObjectMeta{Name: "op-1"}}
			auth := &authorizedContext{
				request:       &v1alpha1.AccessRequest{ObjectMeta: metav1.ObjectMeta{UID: "ar-uid-1"}},
				cfg:           talos.GrantConfig{},
				expiresAt:     time.Now().Add(time.Minute),
				etcdEndpoints: []string{a, "127.0.0.2:50000"},
			}
			if err := rec.checkClusterHealth(ctx, u, auth); err == nil || !strings.Contains(err.Error(), "etcd quorum degraded") {
				t.Fatalf("checkClusterHealth = %v, want etcd quorum degraded rejection", err)
			}
		})
	}
}

func TestInspectClusterNodesForUpgradeK8sFailsClosed(t *testing.T) {
	goodCP := k8sNodeWithIP("cp-1", "127.0.0.1", "v1.34.0", true)
	noAddress := k8sNodeWithIP("cp-1", "127.0.0.1", "v1.34.0", true)
	noAddress.Status.Addresses = nil
	dupNameA := k8sNodeWithIP("cp-1", "127.0.0.1", "v1.34.0", true)
	dupNameB := k8sNodeWithIP("cp-1", "10.0.0.2", "v1.34.0", false)
	dupIPA := k8sNodeWithIP("cp-1", "127.0.0.1", "v1.34.0", true)
	dupIPB := k8sNodeWithIP("worker-1", "127.0.0.1", "v1.34.0", false)
	workerOnly := k8sNodeWithIP("worker-1", "10.0.0.2", "v1.34.0", false)

	for _, tc := range []struct {
		name    string
		nodes   []corev1.Node
		allowed map[string]string
		wantErr string
	}{
		{
			name:    "single control-plane node is accepted",
			nodes:   []corev1.Node{goodCP},
			allowed: map[string]string{"cp-1": "127.0.0.1:50000"},
		},
		{
			name:    "node with no address",
			nodes:   []corev1.Node{noAddress},
			allowed: map[string]string{"cp-1": "127.0.0.1:50000"},
			wantErr: "has no usable InternalIP or ExternalIP",
		},
		{
			name:    "duplicate node name",
			nodes:   []corev1.Node{dupNameA, dupNameB},
			allowed: map[string]string{"cp-1": "127.0.0.1:50000", "cp-2": "10.0.0.2:50000"},
			wantErr: `duplicate cluster node name "cp-1"`,
		},
		{
			name:    "duplicate node IP",
			nodes:   []corev1.Node{dupIPA, dupIPB},
			allowed: map[string]string{"cp-1": "127.0.0.1:50000"},
			wantErr: "duplicate cluster node IP 127.0.0.1",
		},
		{
			name:    "no control-plane node",
			nodes:   []corev1.Node{workerOnly},
			allowed: map[string]string{"worker-1": "10.0.0.2:50000"},
			wantErr: "no control-plane Kubernetes nodes found",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cs := k8sfake.NewClientset()
			cs.PrependReactor("list", "nodes", func(_ k8stesting.Action) (bool, k8sruntime.Object, error) {
				return true, &corev1.NodeList{Items: tc.nodes}, nil
			})
			pinned, versions, err := inspectClusterNodesForUpgradeK8s(context.Background(), cs, tc.allowed)
			if tc.wantErr == "" {
				if err != nil {
					t.Fatalf("inspectClusterNodesForUpgradeK8s: %v", err)
				}
				if pinned == nil || len(versions) != 1 {
					t.Fatalf("got pinned=%+v versions=%v, want accepted cluster with 1 kubelet version", pinned, versions)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("inspectClusterNodesForUpgradeK8s error = %v, want containing %q", err, tc.wantErr)
			}
		})
	}
}

func startFakeK8sAPIServer(t *testing.T, nodes []corev1.Node, pods []corev1.Pod) *rest.Config {
	t.Helper()
	mux := http.NewServeMux()
	mux.HandleFunc("/api/v1/nodes", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(corev1.NodeList{
			TypeMeta: metav1.TypeMeta{APIVersion: "v1", Kind: "NodeList"},
			Items:    nodes,
		})
	})
	mux.HandleFunc("/api/v1/namespaces/kube-system/pods", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(corev1.PodList{
			TypeMeta: metav1.TypeMeta{APIVersion: "v1", Kind: "PodList"},
			Items:    pods,
		})
	})
	mux.HandleFunc("/apis/apps/v1/namespaces/kube-system/daemonsets/kube-proxy", func(w http.ResponseWriter, _ *http.Request) {
		writeK8sNotFound(w, "kube-proxy")
	})
	mux.HandleFunc("/apis/apps/v1/namespaces/kube-system/deployments/coredns", func(w http.ResponseWriter, _ *http.Request) {
		writeK8sNotFound(w, "coredns")
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return &rest.Config{Host: srv.URL}
}

func podOnNode(podName, nodeName, containerName, image string) corev1.Pod {
	p := cpPod(podName, containerName, image)
	p.Spec.NodeName = nodeName
	return p
}

func k8sNodeWithIP(name, ip, kubeletVer string, controlPlane bool) corev1.Node {
	labels := map[string]string{}
	if controlPlane {
		labels["node-role.kubernetes.io/control-plane"] = ""
	}
	return corev1.Node{
		ObjectMeta: metav1.ObjectMeta{Name: name, Labels: labels},
		Status: corev1.NodeStatus{
			Addresses: []corev1.NodeAddress{{Type: corev1.NodeInternalIP, Address: ip}},
			NodeInfo:  corev1.NodeSystemInfo{KubeletVersion: kubeletVer},
			Conditions: []corev1.NodeCondition{
				{Type: corev1.NodeReady, Status: corev1.ConditionTrue},
			},
		},
	}
}

func cpPod(podName, containerName, image string) corev1.Pod {
	return corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{Name: podName, Namespace: "kube-system"},
		Spec: corev1.PodSpec{
			NodeName:   "cp-1",
			Containers: []corev1.Container{{Name: containerName, Image: image}},
		},
		Status: corev1.PodStatus{
			Phase: corev1.PodRunning,
			Conditions: []corev1.PodCondition{
				{Type: corev1.PodReady, Status: corev1.ConditionTrue},
			},
			ContainerStatuses: []corev1.ContainerStatus{
				{
					Name:  containerName,
					Image: image,
					Ready: true,
					State: corev1.ContainerState{
						Running: &corev1.ContainerStateRunning{},
					},
				},
			},
		},
	}
}

func TestLiveClientUpgradeK8sScopeVersionsAndMutationGuard(t *testing.T) {
	pki := newTestPKI(t)
	svc := &fakeMachineServer{version: "v1.11.5"}
	addr := startFakeTalosServer(t, pki, svc)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	t.Run("unapproved cluster node fails closed before any Talos RPC", func(t *testing.T) {
		kubeCfg := startFakeK8sAPIServer(t,
			[]corev1.Node{
				k8sNodeWithIP("cp-1", "127.0.0.1", "v1.33.1", true),
				k8sNodeWithIP("worker-rogue", "10.0.0.99", "v1.33.1", false),
			},
			[]corev1.Pod{
				cpPod("kube-apiserver-cp-1", "kube-apiserver", "registry.k8s.io/kube-apiserver:v1.33.1"),
			},
		)
		factory := newLiveFactory(t, pki, kubeCfg)
		cli, cleanup, err := factory.ForRole(ctx, talos.RoleAdmin, "jita:k8s", time.Now().Add(time.Minute), []string{addr}, pki.caCertPEM)
		if err != nil {
			t.Fatal(err)
		}
		defer cleanup()

		_, _, err = cli.UpgradeK8s(ctx, UpgradeK8sRequest{
			ControlPlaneEndpoint: addr,
			AllowedEndpoints:     map[string]string{"cp-1": addr},
			ToVersion:            "v1.34.0",
			DryRun:               false,
			MaxMinorStep:         1,
		})
		if err == nil || !strings.Contains(err.Error(), "outside approved UpgradeK8s grant endpoints") {
			t.Fatalf("expected unapproved cluster node rejection, got %v", err)
		}
	})

	t.Run("newer kubelet version blocks downgrade even when control-plane is older", func(t *testing.T) {
		kubeCfg := startFakeK8sAPIServer(t,
			[]corev1.Node{
				k8sNodeWithIP("cp-1", "127.0.0.1", "v1.33.1", true),
				k8sNodeWithIP("worker-1", "10.0.0.10", "v1.34.2", false),
			},
			[]corev1.Pod{
				cpPod("kube-apiserver-cp-1", "kube-apiserver", "registry.k8s.io/kube-apiserver:v1.33.1"),
				cpPod("kube-controller-manager-cp-1", "kube-controller-manager", "registry.k8s.io/kube-controller-manager:v1.33.1"),
				cpPod("kube-scheduler-cp-1", "kube-scheduler", "registry.k8s.io/kube-scheduler:v1.33.1"),
			},
		)
		factory := newLiveFactory(t, pki, kubeCfg)
		cli, cleanup, err := factory.ForRole(ctx, talos.RoleAdmin, "jita:k8s", time.Now().Add(time.Minute), []string{addr, "10.0.0.10:50000"}, pki.caCertPEM)
		if err != nil {
			t.Fatal(err)
		}
		defer cleanup()

		_, _, err = cli.UpgradeK8s(ctx, UpgradeK8sRequest{
			ControlPlaneEndpoint: addr,
			AllowedEndpoints:     map[string]string{"cp-1": addr, "worker-1": "10.0.0.10:50000"},
			ToVersion:            "v1.34.0",
			DryRun:               false,
			MaxMinorStep:         1,
		})
		if err == nil || !strings.Contains(err.Error(), "downgrade") {
			t.Fatalf("expected downgrade rejection for newer kubelet, got %v", err)
		}
	})

	t.Run("rpcGuard dry-run blocks ImagePull and mutation hook runs on live ApplyConfiguration", func(t *testing.T) {
		factory := newLiveFactory(t, pki, nil)
		cli, cleanup, err := factory.ForRole(ctx, talos.RoleAdmin, "jita:k8s-guard", time.Now().Add(time.Minute), []string{addr}, pki.caCertPEM)
		if err != nil {
			t.Fatal(err)
		}
		defer cleanup()
		lc := cli.(*liveClient)
		nodeCtx := talosclient.WithNode(ctx, talos.EndpointHost(addr))

		// Enable read-only / dryRun guard -> ImagePull and ApplyConfiguration MUST be blocked.
		lc.guard.setReadOnly(true)
		//nolint:staticcheck // Intentionally tests blocking the deprecated MachineService/ImagePull RPC called by Talos UpgradeK8s.
		if _, err := lc.raw.MachineClient.ImagePull(nodeCtx, &machine.ImagePullRequest{}); err == nil || !strings.Contains(err.Error(), "read-only") {
			t.Fatalf("expected ImagePull blocked during dry-run, got %v", err)
		}
		if _, err := lc.raw.ApplyConfiguration(nodeCtx, &machine.ApplyConfigurationRequest{}); err == nil || !strings.Contains(err.Error(), "forbidden") {
			t.Fatalf("expected ApplyConfiguration blocked during dry-run, got %v", err)
		}
		lc.guard.setReadOnly(false)

		// Enable live UpgradeK8s guard with failing AuthorizeMutation -> blocks valid ApplyConfiguration before RPC reaches server.
		const baseCfgYAML = `version: v1alpha1
machine:
  type: controlplane
cluster:
  controlPlane:
    endpoint: https://10.0.0.1:6443
  apiServer:
    image: registry.k8s.io/kube-apiserver:v1.33.1
`
		const patchedCfgYAML = `version: v1alpha1
machine:
  type: controlplane
cluster:
  controlPlane:
    endpoint: https://10.0.0.1:6443
  apiServer:
    image: registry.k8s.io/kube-apiserver:v1.34.0
`
		baseProvider, pErr := configloader.NewFromBytes([]byte(baseCfgYAML))
		if pErr != nil {
			t.Fatal(pErr)
		}
		policy, pErr := newUpgradeK8sPayloadPolicy("1.34.0", []string{talos.EndpointHost(addr)})
		if pErr != nil {
			t.Fatal(pErr)
		}
		hookCalled := false
		defer lc.guard.withUpgradeK8sOperation(policy, func(context.Context) error {
			hookCalled = true
			return errors.New("revoked before mutation")
		})()
		applyCtx := context.WithValue(nodeCtx, upgradeK8sApplyKey{}, upgradeK8sApply{
			host: talos.EndpointHost(addr), component: kubeAPIServer, exactImage: policy.apiServerImage, baseline: taloscfg.NewMachineConfig(baseProvider),
		})
		if _, err := lc.raw.ApplyConfiguration(applyCtx, &machine.ApplyConfigurationRequest{
			Mode: machine.ApplyConfigurationRequest_NO_REBOOT,
			Data: []byte(patchedCfgYAML),
		}); err == nil || !strings.Contains(err.Error(), "revoked before mutation") {
			t.Fatalf("expected AuthorizeMutation denial, got %v", err)
		}
		if !hookCalled {
			t.Fatal("expected AuthorizeMutation hook to be invoked on ApplyConfiguration")
		}

		// Scoped K8s provider refuses Talos Kubeconfig RPC.
		sp := &scopedK8sProvider{kubeConfig: &rest.Config{Host: "http://127.0.0.1:1"}}
		if _, err := sp.Kubeconfig(ctx); err == nil || !strings.Contains(err.Error(), "disabled") {
			t.Fatalf("expected scopedK8sProvider.Kubeconfig to be disabled, got %v", err)
		}
	})
}

func seedSystemInfoState(t *testing.T, ctx context.Context, uuid string) *inmem.State {
	t.Helper()
	coreState := inmem.NewState()
	st := cosistate.WrapCore(coreState)
	sysInfo := taloshw.NewSystemInformation(taloshw.SystemInformationID)
	sysInfo.TypedSpec().UUID = uuid
	if err := st.Create(ctx, sysInfo); err != nil {
		t.Fatalf("seed COSI SystemInformation: %v", err)
	}
	return coreState
}

func TestLiveClientNodeBootProofCOSIAndLegacyFallback(t *testing.T) {
	pki := newTestPKI(t)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	t.Run("Talos >= 1.14 uses COSI SystemInformation UUID, runtime.BootID, and Hostname identity", func(t *testing.T) {
		coreState := seedSystemInfoState(t, ctx, "550e8400-e29b-41d4-a716-446655440001")
		st := cosistate.WrapCore(coreState)
		bootRes := talosruntime.NewBootID()
		bootRes.TypedSpec().BootID = "8f9b7c6d-1111-2222-3333-444455556666"
		if err := st.Create(ctx, bootRes); err != nil {
			t.Fatalf("seed COSI BootID: %v", err)
		}
		svc := &fakeMachineServer{
			version:  "v1.14.8",
			hostname: "cp-1.internal",
			bootTime: 1700000001,
		}
		addr := startFakeTalosServerWithCOSI(t, pki, svc, cosipbserver.NewState(coreState))
		factory := newLiveFactory(t, pki, nil)
		cli, cleanup, err := factory.ForRole(ctx, talos.RoleReader, "jita:boot-cosi", time.Now().Add(time.Minute), []string{addr}, pki.caCertPEM)
		if err != nil {
			t.Fatal(err)
		}
		defer cleanup()

		proof, err := cli.NodeBootProof(ctx, addr)
		if err != nil {
			t.Fatalf("NodeBootProof: %v", err)
		}
		if proof.BootID != "boot-id:8f9b7c6d-1111-2222-3333-444455556666;boot-time:1700000001" {
			t.Fatalf("expected COSI boot-id + boot-time, got %+v", proof)
		}
		if proof.Identity != "cp-1.internal" {
			t.Fatalf("expected Hostname identity cp-1.internal, got %+v", proof)
		}
		if proof.HardwareUUID != "550e8400-e29b-41d4-a716-446655440001" {
			t.Fatalf("expected SMBIOS hardware UUID, got %+v", proof)
		}
	})

	t.Run("Talos 1.10-1.13 COSI access-filter PermissionDenied unsupported-type falls back to SystemStat", func(t *testing.T) {
		coreState := seedSystemInfoState(t, ctx, "550e8400-e29b-41d4-a716-446655441109")
		svc := &fakeMachineServer{
			version:  "v1.10.9",
			hostname: "cp-1109",
			bootTime: 1712345699,
		}
		// Reproduce the exact gRPC error returned by Talos 1.10.9-1.13.9
		// internal/app/resources/access.go for an unregistered COSI BootID type
		// while still serving hardware.SystemInformation.
		cosiSrv := &errCOSIStateServer{
			onlyType: talosruntime.BootIDType,
			getErr:   status.Error(codes.PermissionDenied, `resource type "BootIDs.runtime.talos.dev" is not supported`),
			fallback: cosipbserver.NewState(coreState),
		}
		addr := startFakeTalosServerWithCOSI(t, pki, svc, cosiSrv)
		factory := newLiveFactory(t, pki, nil)
		cli, cleanup, err := factory.ForRole(ctx, talos.RoleReader, "jita:boot-legacy-permdenied", time.Now().Add(time.Minute), []string{addr}, pki.caCertPEM)
		if err != nil {
			t.Fatal(err)
		}
		defer cleanup()

		proof, err := cli.NodeBootProof(ctx, addr)
		if err != nil {
			t.Fatalf("NodeBootProof legacy PermissionDenied unsupported-type fallback: %v", err)
		}
		if proof.BootID != "boot-time:1712345699" || proof.Identity != "cp-1109" || proof.HardwareUUID != "550e8400-e29b-41d4-a716-446655441109" {
			t.Fatalf("unexpected legacy boot proof: %+v", proof)
		}
	})

	t.Run("generic COSI PermissionDenied (RBAC failure) fails closed without falling back", func(t *testing.T) {
		svc := &fakeMachineServer{
			version:  "v1.14.8",
			hostname: "cp-rbac",
			bootTime: 1712345700,
		}
		cosiSrv := &errCOSIStateServer{
			getErr: status.Error(codes.PermissionDenied, "not authorized"),
		}
		addr := startFakeTalosServerWithCOSI(t, pki, svc, cosiSrv)
		factory := newLiveFactory(t, pki, nil)
		cli, cleanup, err := factory.ForRole(ctx, talos.RoleReader, "jita:boot-rbac-denied", time.Now().Add(time.Minute), []string{addr}, pki.caCertPEM)
		if err != nil {
			t.Fatal(err)
		}
		defer cleanup()

		if _, err := cli.NodeBootProof(ctx, addr); err == nil || !strings.Contains(err.Error(), "not authorized") {
			t.Fatalf("expected generic PermissionDenied to fail closed, got %v", err)
		}
	})

	t.Run("near-match COSI PermissionDenied messages fail closed without falling back", func(t *testing.T) {
		nearMatches := []string{
			`resource type "Other.runtime.talos.dev" is not supported`,
			`resource type "BootIDs.runtime.talos.dev" is not supported: forbidden by policy`,
			`Resource Type "BootIDs.runtime.talos.dev" is not supported`,
		}
		for _, msg := range nearMatches {
			coreState := seedSystemInfoState(t, ctx, "550e8400-e29b-41d4-a716-446655441110")
			svc := &fakeMachineServer{
				version:  "v1.14.8",
				hostname: "cp-near-match",
				bootTime: 1712345701,
			}
			cosiSrv := &errCOSIStateServer{
				onlyType: talosruntime.BootIDType,
				getErr:   status.Error(codes.PermissionDenied, msg),
				fallback: cosipbserver.NewState(coreState),
			}
			addr := startFakeTalosServerWithCOSI(t, pki, svc, cosiSrv)
			factory := newLiveFactory(t, pki, nil)
			cli, cleanup, err := factory.ForRole(ctx, talos.RoleReader, "jita:boot-near-match", time.Now().Add(time.Minute), []string{addr}, pki.caCertPEM)
			if err != nil {
				t.Fatal(err)
			}
			_, err = cli.NodeBootProof(ctx, addr)
			cleanup()
			if err == nil || !strings.Contains(err.Error(), msg) {
				t.Fatalf("expected near-match PermissionDenied %q to fail closed, got %v", msg, err)
			}
		}
	})

	t.Run("Talos 1.10-1.13 legacy fallback when COSI runtime.BootID is NotFound", func(t *testing.T) {
		// COSI state has SystemInformation but no runtime.BootID -> NotFound fallback to SystemStat.
		coreState := seedSystemInfoState(t, ctx, "550e8400-e29b-41d4-a716-446655441111")
		svc := &fakeMachineServer{
			version:  "v1.10.9",
			hostname: "cp-legacy-1",
			bootTime: 1712345678,
		}
		addr := startFakeTalosServerWithCOSI(t, pki, svc, cosipbserver.NewState(coreState))
		factory := newLiveFactory(t, pki, nil)
		cli, cleanup, err := factory.ForRole(ctx, talos.RoleReader, "jita:boot-legacy-notfound", time.Now().Add(time.Minute), []string{addr}, pki.caCertPEM)
		if err != nil {
			t.Fatal(err)
		}
		defer cleanup()

		proof, err := cli.NodeBootProof(ctx, addr)
		if err != nil {
			t.Fatalf("NodeBootProof legacy NotFound fallback: %v", err)
		}
		if proof.BootID != "boot-time:1712345678" || proof.Identity != "cp-legacy-1" || proof.HardwareUUID != "550e8400-e29b-41d4-a716-446655441111" {
			t.Fatalf("unexpected legacy boot proof: %+v", proof)
		}
	})

	t.Run("legacy fallback when COSI runtime.BootID is Unimplemented", func(t *testing.T) {
		coreState := seedSystemInfoState(t, ctx, "550e8400-e29b-41d4-a716-446655441112")
		svc := &fakeMachineServer{
			version:      "v1.10.9",
			statHostname: "cp-legacy-unimpl",
			bootTime:     1712349999,
		}
		cosiSrv := &errCOSIStateServer{
			onlyType: talosruntime.BootIDType,
			getErr:   status.Error(codes.Unimplemented, "BootID not implemented"),
			fallback: cosipbserver.NewState(coreState),
		}
		addr := startFakeTalosServerWithCOSI(t, pki, svc, cosiSrv)
		factory := newLiveFactory(t, pki, nil)
		cli, cleanup, err := factory.ForRole(ctx, talos.RoleReader, "jita:boot-legacy-unimpl", time.Now().Add(time.Minute), []string{addr}, pki.caCertPEM)
		if err != nil {
			t.Fatal(err)
		}
		defer cleanup()

		proof, err := cli.NodeBootProof(ctx, addr)
		if err != nil {
			t.Fatalf("NodeBootProof legacy Unimplemented fallback: %v", err)
		}
		if proof.BootID != "boot-time:1712349999" || proof.Identity != "cp-legacy-unimpl" || proof.HardwareUUID != "550e8400-e29b-41d4-a716-446655441112" {
			t.Fatalf("unexpected legacy unimpl boot proof: %+v", proof)
		}
	})

	t.Run("unreadable or missing hardware SystemInformation fails closed", func(t *testing.T) {
		// No COSI StateService registered -> Unimplemented must fail closed.
		svc := &fakeMachineServer{
			version:  "v1.10.9",
			hostname: "cp-no-cosi",
			bootTime: 1712345001,
		}
		addr := startFakeTalosServer(t, pki, svc)
		factory := newLiveFactory(t, pki, nil)
		cli, cleanup, err := factory.ForRole(ctx, talos.RoleReader, "jita:boot-no-cosi", time.Now().Add(time.Minute), []string{addr}, pki.caCertPEM)
		if err != nil {
			t.Fatal(err)
		}
		defer cleanup()
		if _, err := cli.NodeBootProof(ctx, addr); err == nil || !strings.Contains(err.Error(), "hardware system UUID") {
			t.Fatalf("expected missing COSI SystemInformation to fail closed, got %v", err)
		}

		// Empty COSI state -> NotFound on SystemInformation must fail closed.
		addrEmpty := startFakeTalosServerWithCOSI(t, pki, svc, cosipbserver.NewState(inmem.NewState()))
		cli2, cleanup2, err := factory.ForRole(ctx, talos.RoleReader, "jita:boot-missing-sysinfo", time.Now().Add(time.Minute), []string{addrEmpty}, pki.caCertPEM)
		if err != nil {
			t.Fatal(err)
		}
		defer cleanup2()
		if _, err := cli2.NodeBootProof(ctx, addrEmpty); err == nil || !strings.Contains(err.Error(), "hardware system UUID") {
			t.Fatalf("expected NotFound SystemInformation to fail closed, got %v", err)
		}
	})

	t.Run("empty hardware UUID in SystemInformation fails closed", func(t *testing.T) {
		coreState := seedSystemInfoState(t, ctx, "   ")
		svc := &fakeMachineServer{
			version:  "v1.14.8",
			hostname: "cp-empty-uuid",
			bootTime: 1712345002,
		}
		addr := startFakeTalosServerWithCOSI(t, pki, svc, cosipbserver.NewState(coreState))
		factory := newLiveFactory(t, pki, nil)
		cli, cleanup, err := factory.ForRole(ctx, talos.RoleReader, "jita:boot-empty-uuid", time.Now().Add(time.Minute), []string{addr}, pki.caCertPEM)
		if err != nil {
			t.Fatal(err)
		}
		defer cleanup()

		if _, err := cli.NodeBootProof(ctx, addr); err == nil || !strings.Contains(err.Error(), "empty hardware system UUID") {
			t.Fatalf("expected empty hardware system UUID error, got %v", err)
		}
	})

	t.Run("missing node identity fails closed", func(t *testing.T) {
		coreState := seedSystemInfoState(t, ctx, "550e8400-e29b-41d4-a716-446655441113")
		svc := &fakeMachineServer{
			version:  "v1.10.9",
			bootTime: 1712345000,
		}
		addr := startFakeTalosServerWithCOSI(t, pki, svc, cosipbserver.NewState(coreState))
		factory := newLiveFactory(t, pki, nil)
		cli, cleanup, err := factory.ForRole(ctx, talos.RoleReader, "jita:boot-no-id", time.Now().Add(time.Minute), []string{addr}, pki.caCertPEM)
		if err != nil {
			t.Fatal(err)
		}
		defer cleanup()

		if _, err := cli.NodeBootProof(ctx, addr); err == nil || !strings.Contains(err.Error(), "empty node identity") {
			t.Fatalf("expected empty node identity error, got %v", err)
		}
	})
}

func writeK8sNotFound(w http.ResponseWriter, name string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusNotFound)
	_ = json.NewEncoder(w).Encode(metav1.Status{
		TypeMeta: metav1.TypeMeta{APIVersion: "v1", Kind: "Status"},
		Status:   metav1.StatusFailure,
		Message:  fmt.Sprintf("%q not found", name),
		Reason:   metav1.StatusReasonNotFound,
		Code:     http.StatusNotFound,
	})
}

type routingCOSIStateServer struct {
	cosiapi.UnimplementedStateServer
	local cosiapi.StateServer
	peers map[string]cosiapi.StateServer
}

func (r *routingCOSIStateServer) Get(ctx context.Context, req *cosiapi.GetRequest) (*cosiapi.GetResponse, error) {
	if md, ok := metadata.FromIncomingContext(ctx); ok {
		for _, key := range []string{"nodes", "node"} {
			for _, raw := range md.Get(key) {
				if peer, exists := r.peers[talos.EndpointHost(strings.TrimSpace(raw))]; exists {
					return peer.Get(ctx, req)
				}
			}
		}
	}
	return r.local.Get(ctx, req)
}

type errCOSIStateServer struct {
	cosiapi.UnimplementedStateServer
	onlyType string
	getErr   error
	fallback cosiapi.StateServer
}

func (e *errCOSIStateServer) Get(ctx context.Context, req *cosiapi.GetRequest) (*cosiapi.GetResponse, error) {
	if e.onlyType != "" && req.GetType() != e.onlyType && e.fallback != nil {
		return e.fallback.Get(ctx, req)
	}
	return nil, e.getErr
}

func startFakeK8sAPIServerWithSSAR(
	t *testing.T,
	nodes []corev1.Node,
	pods []corev1.Pod,
	ssarAllow func(attrs *authzv1.ResourceAttributes) (bool, string),
) (*rest.Config, *[]string) {
	t.Helper()
	var mu sync.Mutex
	var mutatingReqs []string
	mux := http.NewServeMux()
	mux.HandleFunc("/api/v1/nodes", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			mu.Lock()
			mutatingReqs = append(mutatingReqs, r.Method+" "+r.URL.Path)
			mu.Unlock()
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(corev1.NodeList{
			TypeMeta: metav1.TypeMeta{APIVersion: "v1", Kind: "NodeList"},
			Items:    nodes,
		})
	})
	mux.HandleFunc("/api/v1/namespaces/kube-system/pods", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			mu.Lock()
			mutatingReqs = append(mutatingReqs, r.Method+" "+r.URL.Path)
			mu.Unlock()
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(corev1.PodList{
			TypeMeta: metav1.TypeMeta{APIVersion: "v1", Kind: "PodList"},
			Items:    pods,
		})
	})
	mux.HandleFunc("/apis/apps/v1/namespaces/kube-system/daemonsets/kube-proxy", func(w http.ResponseWriter, _ *http.Request) {
		writeK8sNotFound(w, "kube-proxy")
	})
	mux.HandleFunc("/apis/apps/v1/namespaces/kube-system/deployments/coredns", func(w http.ResponseWriter, _ *http.Request) {
		writeK8sNotFound(w, "coredns")
	})
	mux.HandleFunc("/apis/authorization.k8s.io/v1/selfsubjectaccessreviews", func(w http.ResponseWriter, r *http.Request) {
		var review authzv1.SelfSubjectAccessReview
		if err := json.NewDecoder(r.Body).Decode(&review); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		allowed, reason := true, ""
		if ssarAllow != nil {
			allowed, reason = ssarAllow(review.Spec.ResourceAttributes)
		}
		review.Status.Allowed = allowed
		review.Status.Reason = reason
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(review)
	})
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet && r.Method != http.MethodHead && r.Method != http.MethodOptions {
			mu.Lock()
			mutatingReqs = append(mutatingReqs, r.Method+" "+r.URL.Path)
			mu.Unlock()
		}
		w.Header().Set("Content-Type", "application/json")
		if strings.HasPrefix(r.URL.Path, "/api") && !strings.Contains(r.URL.Path, "namespaces") {
			_ = json.NewEncoder(w).Encode(metav1.APIResourceList{APIResources: []metav1.APIResource{}})
			return
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{}`))
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return &rest.Config{Host: srv.URL, ContentType: "application/json"}, &mutatingReqs
}

func TestLiveClientUpgradeK8sRBACGuardDryRunAndConvergence(t *testing.T) {
	pki := newTestPKI(t)
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	t.Run("preflightUpgradeK8sRBAC blocks before any Talos mutation when pod watch is denied", func(t *testing.T) {
		coreState := inmem.NewState()
		svc := &fakeMachineServer{version: "v1.11.5"}
		addr := startFakeTalosServerWithCOSI(t, pki, svc, cosipbserver.NewState(coreState))

		kubeCfg, mutatingReqs := startFakeK8sAPIServerWithSSAR(t,
			[]corev1.Node{k8sNodeWithIP("cp-1", "127.0.0.1", "v1.33.1", true)},
			[]corev1.Pod{
				cpPod("kube-apiserver-cp-1", "kube-apiserver", "registry.k8s.io/kube-apiserver:v1.33.1"),
				cpPod("kube-controller-manager-cp-1", "kube-controller-manager", "registry.k8s.io/kube-controller-manager:v1.33.1"),
				cpPod("kube-scheduler-cp-1", "kube-scheduler", "registry.k8s.io/kube-scheduler:v1.33.1"),
			},
			func(attrs *authzv1.ResourceAttributes) (bool, string) {
				if attrs != nil && attrs.Resource == "pods" && attrs.Verb == "watch" {
					return false, "pod watch denied"
				}
				return true, ""
			},
		)

		factory := newLiveFactory(t, pki, kubeCfg)
		cli, cleanup, err := factory.ForRole(ctx, talos.RoleAdmin, "jita:k8s-ssar-watch", time.Now().Add(time.Minute), []string{addr}, pki.caCertPEM)
		if err != nil {
			t.Fatal(err)
		}
		defer cleanup()

		_, _, err = cli.UpgradeK8s(ctx, UpgradeK8sRequest{
			ControlPlaneEndpoint: addr,
			AllowedEndpoints:     map[string]string{"cp-1": addr},
			ToVersion:            "v1.34.0",
			DryRun:               false,
			MaxMinorStep:         1,
		})
		if err == nil || !strings.Contains(err.Error(), "lacks required permission watch") {
			t.Fatalf("expected SSAR pod watch denial, got %v", err)
		}
		if slices.Contains(svc.calledMethods, "ApplyConfiguration") || slices.Contains(svc.calledMethods, "ImagePull") {
			t.Fatalf("must NOT dispatch Talos mutations when RBAC preflight fails, got %v", svc.calledMethods)
		}
		if len(*mutatingReqs) != 0 {
			t.Fatalf("must NOT send mutating K8s requests when RBAC preflight fails, got %v", *mutatingReqs)
		}
	})

	t.Run("bootstrap-token Secret in COSI manifests does not block preflight and manifest sync is never called", func(t *testing.T) {
		coreState := inmem.NewState()
		seedHealthyCOSIRolloutResources(t, ctx, coreState, "v1.33.1")
		st := cosistate.WrapCore(coreState)
		// Seed Talos's unconditional 00-kubelet-bootstrapping-token Secret and a
		// CoreDNS manifest in COSI; neither may block preflight or be listed.
		tokenManifest := talosk8sres.NewManifest(talosk8sres.ControlPlaneNamespaceName, "00-kubelet-bootstrapping-token")
		tokenManifest.TypedSpec().Items = []talosk8sres.SingleManifest{{
			Object: map[string]any{
				"apiVersion": "v1",
				"kind":       "Secret",
				"type":       "bootstrap.kubernetes.io/token",
				"metadata":   map[string]any{"name": "bootstrap-token-abcdef", "namespace": "kube-system"},
			},
		}}
		if err := st.Create(ctx, tokenManifest); err != nil {
			t.Fatalf("seed bootstrap-token manifest: %v", err)
		}
		cmManifest := talosk8sres.NewManifest(talosk8sres.ControlPlaneNamespaceName, "01-coredns-cm.yaml")
		cmManifest.TypedSpec().Items = []talosk8sres.SingleManifest{{
			Object: map[string]any{
				"apiVersion": "v1",
				"kind":       "ConfigMap",
				"metadata":   map[string]any{"name": "coredns", "namespace": "kube-system"},
			},
		}}
		if err := st.Create(ctx, cmManifest); err != nil {
			t.Fatalf("seed coredns manifest: %v", err)
		}
		var listCalls int
		cosiProxy := &nodeCaptureCOSIServer{
			inner: cosipbserver.NewState(coreState),
			onList: func(context.Context) {
				listCalls++
			},
		}
		svc := &fakeMachineServer{version: "v1.11.5"}
		addr := startFakeTalosServerWithCOSI(t, pki, svc, cosiProxy)

		// Allow ONLY read-only nodes get/list and kube-system pods get/list/watch;
		// deny every write verb and every manifest resource.
		kubeCfg, mutatingReqs := startFakeK8sAPIServerWithSSAR(t,
			[]corev1.Node{k8sNodeWithIP("cp-1", "127.0.0.1", "v1.33.1", true)},
			[]corev1.Pod{
				cpPod("kube-apiserver-cp-1", "kube-apiserver", "registry.k8s.io/kube-apiserver:v1.33.1"),
				cpPod("kube-controller-manager-cp-1", "kube-controller-manager", "registry.k8s.io/kube-controller-manager:v1.33.1"),
				cpPod("kube-scheduler-cp-1", "kube-scheduler", "registry.k8s.io/kube-scheduler:v1.33.1"),
			},
			func(attrs *authzv1.ResourceAttributes) (bool, string) {
				if attrs == nil {
					return false, "nil attrs"
				}
				if attrs.Group == "" && attrs.Resource == "nodes" && (attrs.Verb == "get" || attrs.Verb == "list") {
					return true, ""
				}
				if attrs.Group == "" && attrs.Namespace == "kube-system" && attrs.Resource == "pods" &&
					(attrs.Verb == "get" || attrs.Verb == "list" || attrs.Verb == "watch") {
					return true, ""
				}
				return false, fmt.Sprintf("write/extra RBAC denied: %s %s/%s", attrs.Verb, attrs.Group, attrs.Resource)
			},
		)
		factory := newLiveFactory(t, pki, kubeCfg)
		cli, cleanup, err := factory.ForRole(ctx, talos.RoleReader, "jita:k8s-ro-preflight", time.Now().Add(time.Minute), []string{addr}, pki.caCertPEM)
		if err != nil {
			t.Fatal(err)
		}
		defer cleanup()

		fromVer, summary, err := cli.UpgradeK8s(ctx, UpgradeK8sRequest{
			ControlPlaneEndpoint: addr,
			AllowedEndpoints:     map[string]string{"cp-1": addr},
			ToVersion:            "v1.34.0",
			DryRun:               true,
			MaxMinorStep:         1,
		})
		if err != nil {
			t.Fatalf("expected dry-run preflight to pass with read-only RBAC and bootstrap-token Secret in COSI, got %v", err)
		}
		if fromVer != "v1.33.1" {
			t.Fatalf("fromVer = %q, want v1.33.1", fromVer)
		}
		for _, want := range []string{"dry-run verified", "bootstrap manifest sync is checked and run live only"} {
			if !strings.Contains(summary, want) {
				t.Fatalf("summary %q missing %q", summary, want)
			}
		}
		if listCalls != 0 {
			t.Fatalf("expected zero COSI List calls (bootstrap manifests must never be read), got %d", listCalls)
		}
		if len(*mutatingReqs) != 0 {
			t.Fatalf("expected zero mutating K8s HTTP requests, got %v", *mutatingReqs)
		}
	})

	t.Run("k8sReadOnlyGuard blocks every K8s write and enforces TOCTOU node list", func(t *testing.T) {
		var upstreamHits []string
		upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			upstreamHits = append(upstreamHits, r.Method+" "+r.URL.Path)
			w.Header().Set("Content-Type", "application/json")
			if strings.TrimSuffix(r.URL.Path, "/") == "/api/v1/nodes" {
				_ = json.NewEncoder(w).Encode(corev1.NodeList{
					Items: []corev1.Node{
						k8sNodeWithIP("cp-1", "10.0.0.1", "v1.33.1", true),
						k8sNodeWithIP("rogue-node", "10.0.0.99", "v1.33.1", false),
					},
				})
				return
			}
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{}`))
		}))
		defer upstream.Close()

		assertBlocked := func(rt http.RoundTripper, req *http.Request, wantSubstr string) {
			t.Helper()
			resp, err := rt.RoundTrip(req)
			if resp != nil && resp.Body != nil {
				_ = resp.Body.Close()
			}
			if err == nil || !strings.Contains(err.Error(), wantSubstr) {
				t.Fatalf("expected error containing %q, got resp=%v err=%v", wantSubstr, resp, err)
			}
		}

		pinned := &pinnedClusterNodes{
			byName: map[string]pinnedNode{
				"cp-1": {Name: "cp-1", IP: "10.0.0.1", IsControlPlane: true},
			},
			byIP: map[string]pinnedNode{
				"10.0.0.1": {Name: "cp-1", IP: "10.0.0.1", IsControlPlane: true},
			},
			cpNodes: map[string]pinnedNode{
				"cp-1": {Name: "cp-1", IP: "10.0.0.1", IsControlPlane: true},
			},
			workerNodes: map[string]pinnedNode{},
			cpNames:     []string{"cp-1"},
			cpIPs:       []string{"10.0.0.1"},
		}
		roGuard := &k8sReadOnlyGuard{base: http.DefaultTransport, pinnedNodes: pinned}

		// Every non-GET/HEAD/OPTIONS Kubernetes request is rejected before hitting upstream.
		for _, tc := range []struct {
			method string
			path   string
		}{
			{http.MethodPatch, "/api/v1/namespaces/kube-system/configmaps/coredns"},
			{http.MethodPost, "/api/v1/namespaces/kube-system/configmaps"},
			{http.MethodPut, "/apis/apps/v1/namespaces/kube-system/deployments/coredns"},
			{http.MethodPost, "/api/v1/namespaces/kube-system/secrets"},
			{http.MethodPost, "/apis/rbac.authorization.k8s.io/v1/clusterrolebindings"},
			{http.MethodDelete, "/api/v1/namespaces/kube-system/configmaps/coredns"},
		} {
			req, _ := http.NewRequestWithContext(ctx, tc.method, upstream.URL+tc.path, strings.NewReader(`{}`))
			assertBlocked(roGuard, req, "read-only")
		}
		if len(upstreamHits) != 0 {
			t.Fatalf("read-only K8s write reached upstream: %v", upstreamHits)
		}

		// TOCTOU GET /api/v1/nodes rejects unapproved newly-discovered node IP,
		// including with ?watch=false, ?watch=0, and trailing slash.
		for _, nodeListPath := range []string{
			"/api/v1/nodes",
			"/api/v1/nodes/",
			"/api/v1/nodes?watch=false",
			"/api/v1/nodes?watch=0",
			"/api/v1/nodes/?watch=FALSE",
		} {
			reqNodes, _ := http.NewRequestWithContext(ctx, http.MethodGet, upstream.URL+nodeListPath, nil)
			assertBlocked(roGuard, reqNodes, "outside verified UpgradeK8s node set")
		}

		// Protobuf GET /api/v1/nodes decodes stock client-go protobuf and
		// enforces exact node set (Ready, no missing/duplicate nodes, role match).
		pbInfo, ok := k8sruntime.SerializerInfoForMediaType(k8sscheme.Codecs.SupportedMediaTypes(), "application/vnd.kubernetes.protobuf")
		if !ok {
			t.Fatal("protobuf serializer not registered in client-go scheme")
		}
		pbEncoder := k8sscheme.Codecs.EncoderForVersion(pbInfo.Serializer, corev1.SchemeGroupVersion)

		var pbResponseNodes []corev1.Node
		pbSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", "application/vnd.kubernetes.protobuf")
			var buf bytes.Buffer
			if err := pbEncoder.Encode(&corev1.NodeList{Items: pbResponseNodes}, &buf); err != nil {
				http.Error(w, err.Error(), http.StatusInternalServerError)
				return
			}
			_, _ = w.Write(buf.Bytes())
		}))
		defer pbSrv.Close()

		twoCPPin := &pinnedClusterNodes{
			byName: map[string]pinnedNode{
				"cp-1":     {Name: "cp-1", IP: "10.0.0.1", IsControlPlane: true},
				"cp-2":     {Name: "cp-2", IP: "10.0.0.2", IsControlPlane: true},
				"worker-1": {Name: "worker-1", IP: "10.0.0.3", IsControlPlane: false},
			},
			byIP: map[string]pinnedNode{
				"10.0.0.1": {Name: "cp-1", IP: "10.0.0.1", IsControlPlane: true},
				"10.0.0.2": {Name: "cp-2", IP: "10.0.0.2", IsControlPlane: true},
				"10.0.0.3": {Name: "worker-1", IP: "10.0.0.3", IsControlPlane: false},
			},
			cpNodes: map[string]pinnedNode{
				"cp-1": {Name: "cp-1", IP: "10.0.0.1", IsControlPlane: true},
				"cp-2": {Name: "cp-2", IP: "10.0.0.2", IsControlPlane: true},
			},
			workerNodes: map[string]pinnedNode{
				"worker-1": {Name: "worker-1", IP: "10.0.0.3", IsControlPlane: false},
			},
			cpNames:   []string{"cp-1", "cp-2"},
			cpIPs:     []string{"10.0.0.1", "10.0.0.2"},
			workerIPs: []string{"10.0.0.3"},
		}
		pbGuard := &k8sReadOnlyGuard{base: http.DefaultTransport, pinnedNodes: twoCPPin}

		// Valid protobuf control-plane list passes.
		pbResponseNodes = []corev1.Node{
			k8sNodeWithIP("cp-1", "10.0.0.1", "v1.33.1", true),
			k8sNodeWithIP("cp-2", "10.0.0.2", "v1.33.1", true),
		}
		reqCPPB, _ := http.NewRequestWithContext(ctx, http.MethodGet, pbSrv.URL+"/api/v1/nodes?labelSelector=node-role.kubernetes.io/control-plane", nil)
		respCP, err := pbGuard.RoundTrip(reqCPPB)
		if err != nil {
			t.Fatalf("expected valid protobuf CP NodeList to pass, got %v", err)
		}
		_ = respCP.Body.Close()

		// Missing control-plane node is rejected.
		pbResponseNodes = []corev1.Node{
			k8sNodeWithIP("cp-1", "10.0.0.1", "v1.33.1", true),
		}
		assertBlocked(pbGuard, reqCPPB, "expected 2 pinned nodes")

		// NotReady node in protobuf NodeList is rejected.
		nr := k8sNodeWithIP("cp-2", "10.0.0.2", "v1.33.1", true)
		nr.Status.Conditions = []corev1.NodeCondition{{Type: corev1.NodeReady, Status: corev1.ConditionFalse}}
		pbResponseNodes = []corev1.Node{
			k8sNodeWithIP("cp-1", "10.0.0.1", "v1.33.1", true),
			nr,
		}
		assertBlocked(pbGuard, reqCPPB, "not Ready")

		// Duplicate IP in protobuf NodeList is rejected.
		pbResponseNodes = []corev1.Node{
			k8sNodeWithIP("cp-1", "10.0.0.1", "v1.33.1", true),
			k8sNodeWithIP("cp-2", "10.0.0.1", "v1.33.1", true),
		}
		assertBlocked(pbGuard, reqCPPB, "duplicate cluster node IP")

		// Role change in protobuf NodeList is rejected.
		pbResponseNodes = []corev1.Node{
			k8sNodeWithIP("cp-1", "10.0.0.1", "v1.33.1", true),
			k8sNodeWithIP("cp-2", "10.0.0.2", "v1.33.1", false),
		}
		assertBlocked(pbGuard, reqCPPB, "changed control-plane role")
	})

	t.Run("preflightUpgradeK8sReadRBAC checks only read-only nodes and kube-system pods verbs", func(t *testing.T) {
		var observed []authzv1.ResourceAttributes
		kubeCfg, _ := startFakeK8sAPIServerWithSSAR(t,
			[]corev1.Node{k8sNodeWithIP("cp-1", "127.0.0.1", "v1.33.1", true)},
			[]corev1.Pod{
				cpPod("kube-apiserver-cp-1", "kube-apiserver", "registry.k8s.io/kube-apiserver:v1.33.1"),
				cpPod("kube-controller-manager-cp-1", "kube-controller-manager", "registry.k8s.io/kube-controller-manager:v1.33.1"),
				cpPod("kube-scheduler-cp-1", "kube-scheduler", "registry.k8s.io/kube-scheduler:v1.33.1"),
			},
			func(attrs *authzv1.ResourceAttributes) (bool, string) {
				if attrs != nil {
					observed = append(observed, *attrs)
				}
				return true, ""
			},
		)
		cs, err := kubernetes.NewForConfig(kubeCfg)
		if err != nil {
			t.Fatal(err)
		}
		if err := preflightUpgradeK8sReadRBAC(ctx, cs); err != nil {
			t.Fatalf("preflightUpgradeK8sReadRBAC: %v", err)
		}
		hasCheck := func(group, res, ns, name, verb string) bool {
			for _, a := range observed {
				if a.Group == group && a.Resource == res && a.Namespace == ns && a.Name == name && a.Verb == verb {
					return true
				}
			}
			return false
		}
		if len(observed) != 5 {
			t.Fatalf("expected exactly 5 read-only SSAR checks, got %d: %+v", len(observed), observed)
		}
		for _, want := range []struct{ res, ns, verb string }{
			{"nodes", "", "get"},
			{"nodes", "", "list"},
			{"pods", "kube-system", "get"},
			{"pods", "kube-system", "list"},
			{"pods", "kube-system", "watch"},
		} {
			if !hasCheck("", want.res, want.ns, "", want.verb) {
				t.Fatalf("missing read-only SSAR %s %s/%s; observed=%+v", want.verb, want.ns, want.res, observed)
			}
		}
		for _, a := range observed {
			if a.Verb == "create" || a.Verb == "update" || a.Verb == "patch" || a.Verb == "delete" {
				t.Fatalf("preflight must never require write verb %+v", a)
			}
		}
	})

	t.Run("verifyK8sConverged checks pinned nodes, kubelets, and CP static pods", func(t *testing.T) {
		targetVer, err := talos.ParseSemver("v1.34.0")
		if err != nil {
			t.Fatal(err)
		}
		allowed := map[string]string{
			"cp-1":     "10.0.0.1:50000",
			"worker-1": "10.0.0.2:50000",
		}
		goodNodes := []corev1.Node{
			k8sNodeWithIP("cp-1", "10.0.0.1", "v1.34.0", true),
			k8sNodeWithIP("worker-1", "10.0.0.2", "v1.34.0", false),
		}
		pinned := &pinnedClusterNodes{
			byName: map[string]pinnedNode{
				"cp-1":     {Name: "cp-1", IP: "10.0.0.1", IsControlPlane: true},
				"worker-1": {Name: "worker-1", IP: "10.0.0.2", IsControlPlane: false},
			},
			byIP: map[string]pinnedNode{
				"10.0.0.1": {Name: "cp-1", IP: "10.0.0.1", IsControlPlane: true},
				"10.0.0.2": {Name: "worker-1", IP: "10.0.0.2", IsControlPlane: false},
			},
			cpNodes:     map[string]pinnedNode{"cp-1": {Name: "cp-1", IP: "10.0.0.1", IsControlPlane: true}},
			workerNodes: map[string]pinnedNode{"worker-1": {Name: "worker-1", IP: "10.0.0.2", IsControlPlane: false}},
			cpNames:     []string{"cp-1"},
			cpIPs:       []string{"10.0.0.1"},
			workerIPs:   []string{"10.0.0.2"},
		}
		goodPods := []corev1.Pod{
			cpPod("kube-apiserver-cp-1", "kube-apiserver", "registry.k8s.io/kube-apiserver:v1.34.0"),
			cpPod("kube-controller-manager-cp-1", "kube-controller-manager", "registry.k8s.io/kube-controller-manager:v1.34.0"),
			cpPod("kube-scheduler-cp-1", "kube-scheduler", "registry.k8s.io/kube-scheduler:v1.34.0"),
		}
		if err := verifyK8sConverged(ctx, k8sfake.NewClientset(&goodNodes[0], &goodNodes[1], &goodPods[0], &goodPods[1], &goodPods[2]), allowed, pinned, targetVer); err != nil {
			t.Fatalf("expected converged cluster to pass, got %v", err)
		}

		// Stale bootstrap-manifest pods (CoreDNS, kube-proxy) do not block convergence.
		staleCoreDNSPod := podOnNode("coredns-1", "cp-1", "coredns", "registry.k8s.io/coredns/coredns:v1.11.3")
		staleProxyPod := podOnNode("kube-proxy-cp-1", "cp-1", "kube-proxy", "registry.k8s.io/kube-proxy:v1.33.1")
		if err := verifyK8sConverged(ctx, k8sfake.NewClientset(&goodNodes[0], &goodNodes[1], &goodPods[0], &goodPods[1], &goodPods[2], &staleCoreDNSPod, &staleProxyPod), allowed, pinned, targetVer); err != nil {
			t.Fatalf("expected stale CoreDNS/kube-proxy pods not to block convergence, got %v", err)
		}

		// Missing pinned worker node after rollout fails convergence.
		if err := verifyK8sConverged(ctx, k8sfake.NewClientset(&goodNodes[0], &goodPods[0], &goodPods[1], &goodPods[2]), allowed, pinned, targetVer); err == nil || !strings.Contains(err.Error(), "differs from preflight pinned count") {
			t.Fatalf("expected missing pinned node failure, got %v", err)
		}

		// Stale worker kubelet fails convergence.
		staleWorker := k8sNodeWithIP("worker-1", "10.0.0.2", "v1.33.1", false)
		if err := verifyK8sConverged(ctx, k8sfake.NewClientset(&goodNodes[0], &staleWorker, &goodPods[0], &goodPods[1], &goodPods[2]), allowed, pinned, targetVer); err == nil || !strings.Contains(err.Error(), "v1.33.1") {
			t.Fatalf("expected stale worker kubelet failure, got %v", err)
		}

		// NotReady node fails convergence.
		notReadyWorker := k8sNodeWithIP("worker-1", "10.0.0.2", "v1.34.0", false)
		notReadyWorker.Status.Conditions = []corev1.NodeCondition{{Type: corev1.NodeReady, Status: corev1.ConditionFalse}}
		if err := verifyK8sConverged(ctx, k8sfake.NewClientset(&goodNodes[0], &notReadyWorker, &goodPods[0], &goodPods[1], &goodPods[2]), allowed, pinned, targetVer); err == nil || !strings.Contains(err.Error(), "not Ready") {
			t.Fatalf("expected NotReady node failure, got %v", err)
		}

		// Missing kube-scheduler pod fails convergence.
		if err := verifyK8sConverged(ctx, k8sfake.NewClientset(&goodNodes[0], &goodNodes[1], &goodPods[0], &goodPods[1]), allowed, pinned, targetVer); err == nil || !strings.Contains(err.Error(), "kube-scheduler") {
			t.Fatalf("expected missing kube-scheduler failure, got %v", err)
		}

		// Unready control-plane pod fails convergence.
		unreadySched := cpPod("kube-scheduler-cp-1", "kube-scheduler", "registry.k8s.io/kube-scheduler:v1.34.0")
		unreadySched.Status.Conditions = []corev1.PodCondition{{Type: corev1.PodReady, Status: corev1.ConditionFalse}}
		if err := verifyK8sConverged(ctx, k8sfake.NewClientset(&goodNodes[0], &goodNodes[1], &goodPods[0], &goodPods[1], &unreadySched), allowed, pinned, targetVer); err == nil || !strings.Contains(err.Error(), "not Running and Ready") {
			t.Fatalf("expected unready CP pod failure, got %v", err)
		}

		// Stale control-plane container image fails convergence.
		staleSched := cpPod("kube-scheduler-cp-1", "kube-scheduler", "registry.k8s.io/kube-scheduler:v1.33.1")
		if err := verifyK8sConverged(ctx, k8sfake.NewClientset(&goodNodes[0], &goodNodes[1], &goodPods[0], &goodPods[1], &staleSched), allowed, pinned, targetVer); err == nil || !strings.Contains(err.Error(), "v1.33.1") {
			t.Fatalf("expected stale CP pod version failure, got %v", err)
		}

		// waitForK8sConverged polls delayed convergence until static pods converge
		// within the grant deadline, and fails on deadline expiry.
		delayedCS := k8sfake.NewClientset(&goodNodes[0], &goodNodes[1], &goodPods[0], &goodPods[1])
		go func() {
			time.Sleep(25 * time.Millisecond)
			_, _ = delayedCS.CoreV1().Pods("kube-system").Create(context.Background(), goodPods[2].DeepCopy(), metav1.CreateOptions{})
		}()
		pollCtx, pollCancel := context.WithTimeout(ctx, 2*time.Second)
		defer pollCancel()
		if err := waitForK8sConverged(pollCtx, delayedCS, allowed, pinned, targetVer, 5*time.Millisecond); err != nil {
			t.Fatalf("expected waitForK8sConverged to succeed after delayed pod convergence, got %v", err)
		}

		stuckCS := k8sfake.NewClientset(&goodNodes[0], &goodNodes[1], &goodPods[0], &goodPods[1])
		expCtx, expCancel := context.WithTimeout(ctx, 30*time.Millisecond)
		defer expCancel()
		if err := waitForK8sConverged(expCtx, stuckCS, allowed, pinned, targetVer, 5*time.Millisecond); !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("expected waitForK8sConverged to fail with DeadlineExceeded when rollout never converges, got %v", err)
		}
	})

	t.Run("real UpgradeK8s dry-run executes strictly read-only", func(t *testing.T) {
		coreState := inmem.NewState()
		seedHealthyCOSIRolloutResources(t, ctx, coreState, "v1.33.1")
		svc := &fakeMachineServer{version: "v1.11.5"}
		addr := startFakeTalosServerWithCOSI(t, pki, svc, cosipbserver.NewState(coreState))

		kubeCfg, mutatingReqs := startFakeK8sAPIServerWithSSAR(t,
			[]corev1.Node{k8sNodeWithIP("cp-1", "127.0.0.1", "v1.33.1", true)},
			[]corev1.Pod{
				cpPod("kube-apiserver-cp-1", "kube-apiserver", "registry.k8s.io/kube-apiserver:v1.33.1"),
				cpPod("kube-controller-manager-cp-1", "kube-controller-manager", "registry.k8s.io/kube-controller-manager:v1.33.1"),
				cpPod("kube-scheduler-cp-1", "kube-scheduler", "registry.k8s.io/kube-scheduler:v1.33.1"),
			},
			nil,
		)
		factory := newLiveFactory(t, pki, kubeCfg)
		cli, cleanup, err := factory.ForRole(ctx, talos.RoleReader, "jita:k8s-dryrun", time.Now().Add(time.Minute), []string{addr}, pki.caCertPEM)
		if err != nil {
			t.Fatal(err)
		}
		defer cleanup()

		fromVer, summary, err := cli.UpgradeK8s(ctx, UpgradeK8sRequest{
			ControlPlaneEndpoint: addr,
			AllowedEndpoints:     map[string]string{"cp-1": addr},
			ToVersion:            "v1.34.0",
			DryRun:               true,
			MaxMinorStep:         1,
		})
		if err != nil {
			t.Fatalf("dry-run failed: %v", err)
		}
		if fromVer != "v1.33.1" || !strings.Contains(summary, "bootstrap manifest sync is checked and run live only") {
			t.Fatalf("unexpected dry-run result: fromVer=%q summary=%q", fromVer, summary)
		}
		for _, forbidden := range []string{"ImagePull", "ApplyConfiguration", "Kubeconfig", "Reset", "Upgrade", "Reboot"} {
			if slices.Contains(svc.calledMethods, forbidden) {
				t.Fatalf("dry-run invoked forbidden Talos RPC %q (called: %v)", forbidden, svc.calledMethods)
			}
		}
		if len(*mutatingReqs) != 0 {
			t.Fatalf("dry-run sent mutating K8s HTTP requests: %v", *mutatingReqs)
		}

		// Talos v1.10.9 is incompatible with Kubernetes v1.34.0: dry-run must fail
		// the same VerifyVersionCompatibility check that live runs enforce.
		svc.mu.Lock()
		svc.version = "v1.10.9"
		svc.mu.Unlock()
		_, _, err = cli.UpgradeK8s(ctx, UpgradeK8sRequest{
			ControlPlaneEndpoint: addr,
			AllowedEndpoints:     map[string]string{"cp-1": addr},
			ToVersion:            "v1.34.0",
			DryRun:               true,
			MaxMinorStep:         1,
		})
		if err == nil || !strings.Contains(err.Error(), "verify Talos compatibility") {
			t.Fatalf("expected dry-run to reject incompatible Talos v1.10.9 -> K8s v1.34.0, got %v", err)
		}
		_ = io.Discard
	})

	t.Run("real live UpgradeK8s passes read-only SSAR preflight, enforces TOCTOU node guard, and never calls Kubeconfig", func(t *testing.T) {
		coreState := inmem.NewState()
		svc := &fakeMachineServer{version: "v1.11.5"}
		addr := startFakeTalosServerWithCOSI(t, pki, svc, cosipbserver.NewState(coreState))

		// Inject a second unapproved node ONLY on the second GET /api/v1/nodes
		// (when NodeIPs runs inside scopedK8sProvider) to prove live UpgradeK8s
		// runs through k8sReadOnlyGuard's TOCTOU check!
		var nodeGets int
		var mu sync.Mutex
		mux := http.NewServeMux()
		mux.HandleFunc("/api/v1/nodes", func(w http.ResponseWriter, _ *http.Request) {
			mu.Lock()
			nodeGets++
			call := nodeGets
			mu.Unlock()
			nodes := []corev1.Node{k8sNodeWithIP("cp-1", "127.0.0.1", "v1.33.1", true)}
			if call >= 2 {
				nodes = append(nodes, k8sNodeWithIP("rogue-after-preflight", "10.0.0.99", "v1.33.1", false))
			}
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(corev1.NodeList{
				TypeMeta: metav1.TypeMeta{APIVersion: "v1", Kind: "NodeList"},
				Items:    nodes,
			})
		})
		mux.HandleFunc("/api/v1/namespaces/kube-system/pods", func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(corev1.PodList{
				TypeMeta: metav1.TypeMeta{APIVersion: "v1", Kind: "PodList"},
				Items: []corev1.Pod{
					cpPod("kube-apiserver-cp-1", "kube-apiserver", "registry.k8s.io/kube-apiserver:v1.33.1"),
					cpPod("kube-controller-manager-cp-1", "kube-controller-manager", "registry.k8s.io/kube-controller-manager:v1.33.1"),
					cpPod("kube-scheduler-cp-1", "kube-scheduler", "registry.k8s.io/kube-scheduler:v1.33.1"),
				},
			})
		})
		mux.HandleFunc("/apis/authorization.k8s.io/v1/selfsubjectaccessreviews", func(w http.ResponseWriter, r *http.Request) {
			var review authzv1.SelfSubjectAccessReview
			_ = json.NewDecoder(r.Body).Decode(&review)
			ra := review.Spec.ResourceAttributes
			review.Status.Allowed = ra != nil && (ra.Verb == "get" || ra.Verb == "list" || ra.Verb == "watch")
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(review)
		})
		srv := httptest.NewUnstartedServer(mux)
		srv.TLS = &tls.Config{
			MinVersion:   tls.VersionTLS13,
			Certificates: pki.srvTLS.Certificates,
		}
		srv.StartTLS()
		defer srv.Close()

		factory := newLiveFactory(t, pki, &rest.Config{
			Host:            srv.URL,
			ContentType:     "application/json",
			TLSClientConfig: rest.TLSClientConfig{CAData: pki.caCertPEM},
		})
		cli, cleanup, err := factory.ForRole(ctx, talos.RoleAdmin, "jita:k8s-live-sdk", time.Now().Add(time.Minute), []string{addr}, pki.caCertPEM)
		if err != nil {
			t.Fatal(err)
		}
		defer cleanup()

		_, _, err = cli.UpgradeK8s(ctx, UpgradeK8sRequest{
			ControlPlaneEndpoint: addr,
			AllowedEndpoints:     map[string]string{"cp-1": addr},
			ToVersion:            "v1.34.0",
			DryRun:               false,
			MaxMinorStep:         1,
		})
		if err == nil || !strings.Contains(err.Error(), "outside verified UpgradeK8s node set") {
			t.Fatalf("expected live UpgradeK8s TOCTOU node discovery rejection via k8sReadOnlyGuard, got %v", err)
		}
		if !errors.Is(err, errNotDispatched) {
			t.Fatalf("expected pre-mutation TOCTOU node discovery error to match errNotDispatched, got %v", err)
		}
		if slices.Contains(svc.calledMethods, "Kubeconfig") {
			t.Fatalf("live UpgradeK8s must NEVER call Talos Kubeconfig RPC, got %v", svc.calledMethods)
		}
		if slices.Contains(svc.calledMethods, "ApplyConfiguration") {
			t.Fatalf("live UpgradeK8s must abort before ApplyConfiguration on TOCTOU node drift, got %v", svc.calledMethods)
		}
	})

	t.Run("allAtTarget dry-run succeeds without reading bootstrap manifests and reports live-only sync", func(t *testing.T) {
		coreState := inmem.NewState()
		seedHealthyCOSIRolloutResources(t, ctx, coreState, "1.34.0")
		// Seed a bootstrap-token Secret in COSI; dry-run must never list it.
		tokenMF := talosk8sres.NewManifest(talosk8sres.ControlPlaneNamespaceName, "00-kubelet-bootstrapping-token")
		tokenMF.TypedSpec().Items = []talosk8sres.SingleManifest{{
			Object: map[string]any{
				"apiVersion": "v1",
				"kind":       "Secret",
				"type":       "bootstrap.kubernetes.io/token",
				"metadata":   map[string]any{"name": "bootstrap-token-abcdef", "namespace": "kube-system"},
			},
		}}
		if err := coreState.Create(ctx, tokenMF); err != nil {
			t.Fatal(err)
		}
		var listCalls int
		cosiProxy := &nodeCaptureCOSIServer{
			inner: cosipbserver.NewState(coreState),
			onList: func(context.Context) {
				listCalls++
			},
		}
		svc := &fakeMachineServer{version: "v1.13.5"}
		addr := startFakeTalosServerWithCOSI(t, pki, svc, cosiProxy)

		kubeCfg, mutatingReqs := startFakeK8sAPIServerWithSSAR(t,
			[]corev1.Node{k8sNodeWithIP("cp-1", "127.0.0.1", "v1.34.0", true)},
			[]corev1.Pod{
				cpPod("kube-apiserver-cp-1", "kube-apiserver", "registry.k8s.io/kube-apiserver:v1.34.0"),
				cpPod("kube-controller-manager-cp-1", "kube-controller-manager", "registry.k8s.io/kube-controller-manager:v1.34.0"),
				cpPod("kube-scheduler-cp-1", "kube-scheduler", "registry.k8s.io/kube-scheduler:v1.34.0"),
			},
			nil,
		)
		factory := newLiveFactory(t, pki, kubeCfg)
		cli, cleanup, err := factory.ForRole(ctx, talos.RoleReader, "jita:k8s-all-at-target", time.Now().Add(time.Minute), []string{addr}, pki.caCertPEM)
		if err != nil {
			t.Fatal(err)
		}
		defer cleanup()

		fromVer, summary, err := cli.UpgradeK8s(ctx, UpgradeK8sRequest{
			ControlPlaneEndpoint: addr,
			AllowedEndpoints:     map[string]string{"cp-1": addr},
			ToVersion:            "v1.34.0",
			DryRun:               true,
			MaxMinorStep:         1,
		})
		if err != nil {
			t.Fatalf("expected allAtTarget dry-run to succeed, got %v", err)
		}
		if fromVer != "v1.34.0" {
			t.Fatalf("fromVer = %q, want v1.34.0", fromVer)
		}
		for _, want := range []string{"already at Kubernetes v1.34.0", "bootstrap manifest sync is checked and run live only"} {
			if !strings.Contains(summary, want) {
				t.Fatalf("summary %q missing %q", summary, want)
			}
		}
		if listCalls != 0 {
			t.Fatalf("expected zero COSI List calls on allAtTarget dry-run, got %d", listCalls)
		}
		if len(*mutatingReqs) != 0 {
			t.Fatalf("expected zero mutating K8s HTTP requests, got %v", *mutatingReqs)
		}
	})
}

type nodeCaptureCOSIServer struct {
	cosiapi.StateServer
	inner  cosiapi.StateServer
	onList func(context.Context)
}

func (n *nodeCaptureCOSIServer) Get(ctx context.Context, req *cosiapi.GetRequest) (*cosiapi.GetResponse, error) {
	return n.inner.Get(ctx, req)
}

func (n *nodeCaptureCOSIServer) List(req *cosiapi.ListRequest, stream cosiapi.State_ListServer) error {
	if n.onList != nil {
		n.onList(stream.Context())
	}
	return n.inner.List(req, stream)
}

func (n *nodeCaptureCOSIServer) Watch(req *cosiapi.WatchRequest, stream cosiapi.State_WatchServer) error {
	return n.inner.Watch(req, stream)
}

func TestEphemeralCertSourceRefreshOnReconnect(t *testing.T) {
	pki := newTestPKI(t)
	scheme := k8sruntime.NewScheme()
	if err := corev1.AddToScheme(scheme); err != nil {
		t.Fatal(err)
	}
	caSecret := &corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{Name: "jita-talos-ca", Namespace: "jita-system"},
		Type:       corev1.SecretTypeTLS,
		Data: map[string][]byte{
			corev1.TLSCertKey:       pki.caCertPEM,
			corev1.TLSPrivateKeyKey: pki.caKeyPEM,
		},
	}
	reader := fake.NewClientBuilder().WithScheme(scheme).WithObjects(caSecret).Build()

	var mu sync.Mutex
	curTime := time.Now().UTC().Truncate(time.Second)
	grantExpires := curTime.Add(20 * time.Minute)
	var authErr error
	var authCalls int

	factory := &LiveClientFactory{
		APIReader: reader,
		CASecret:  types.NamespacedName{Namespace: "jita-system", Name: "jita-talos-ca"},
		Clock: func() time.Time {
			mu.Lock()
			defer mu.Unlock()
			return curTime
		},
	}

	src := &ephemeralCertSource{
		parentCtx:   context.Background(),
		factory:     factory,
		role:        talos.RoleAdmin,
		commonName:  "jita-controller:upgrade-k8s:op:uid",
		expiresAt:   grantExpires,
		serverCAPEM: pki.caCertPEM,
		authorize: func(context.Context) error {
			mu.Lock()
			defer mu.Unlock()
			authCalls++
			return authErr
		},
	}

	tlsCfg, err := src.tlsConfig()
	if err != nil {
		t.Fatalf("tlsConfig: %v", err)
	}

	// Start a real TLS 1.3 mTLS listener whose clock tracks curTime so
	// handshakes after +6m genuinely reject expired certs and verify re-minted
	// certs on reconnect.
	srvTLS := pki.srvTLS.Clone()
	srvTLS.Time = func() time.Time {
		mu.Lock()
		defer mu.Unlock()
		return curTime
	}
	ln, err := tls.Listen("tcp", "127.0.0.1:0", srvTLS)
	if err != nil {
		t.Fatalf("tls.Listen: %v", err)
	}
	defer func() { _ = ln.Close() }()

	peerCertCh := make(chan *x509.Certificate, 4)
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer func() { _ = c.Close() }()
				tc := c.(*tls.Conn)
				if err := tc.Handshake(); err == nil && len(tc.ConnectionState().PeerCertificates) > 0 {
					peerCertCh <- tc.ConnectionState().PeerCertificates[0]
				}
			}(conn)
		}
	}()

	dialOnce := func() (*x509.Certificate, error) {
		cliTLS := tlsCfg.Clone()
		cliTLS.ServerName = "127.0.0.1"
		cliTLS.Time = func() time.Time {
			mu.Lock()
			defer mu.Unlock()
			return curTime
		}
		conn, err := tls.Dial("tcp", ln.Addr().String(), cliTLS)
		if err != nil {
			return nil, err
		}
		_ = conn.Close()
		return <-peerCertCh, nil
	}

	// 1. Initial handshake at t0: NotAfter == t0 + 5m.
	cert1, err := dialOnce()
	if err != nil {
		t.Fatalf("initial handshake at t0 failed: %v", err)
	}
	if !cert1.NotAfter.Equal(curTime.Add(MaxEphemeralCertLifetime)) {
		t.Fatalf("cert1 NotAfter = %v, want %v", cert1.NotAfter, curTime.Add(MaxEphemeralCertLifetime))
	}
	if !slices.Equal(cert1.Subject.Organization, []string{talos.RoleAdmin}) {
		t.Fatalf("cert1 orgs = %v, want [%s]", cert1.Subject.Organization, talos.RoleAdmin)
	}

	// 2. Reconnect at t0 + 6m (past initial 5m cert expiry): must re-mint a
	// fresh os:admin cert valid through t0 + 11m and complete mTLS handshake.
	mu.Lock()
	curTime = curTime.Add(6 * time.Minute)
	wantNotAfter2 := curTime.Add(MaxEphemeralCertLifetime)
	mu.Unlock()

	cert2, err := dialOnce()
	if err != nil {
		t.Fatalf("reconnect handshake at +6m failed: %v", err)
	}
	if cert2.SerialNumber.Cmp(cert1.SerialNumber) == 0 {
		t.Fatalf("expected fresh cert serial on reconnect, got identical %v", cert2.SerialNumber)
	}
	if !cert2.NotAfter.Equal(wantNotAfter2) {
		t.Fatalf("cert2 NotAfter = %v, want %v", cert2.NotAfter, wantNotAfter2)
	}

	// 3. Reconnect at t0 + 18m (2m before grant expiry): NotAfter must clamp to grantExpires.
	mu.Lock()
	curTime = curTime.Add(12 * time.Minute)
	mu.Unlock()
	cert3, err := dialOnce()
	if err != nil {
		t.Fatalf("reconnect handshake at +18m failed: %v", err)
	}
	if !cert3.NotAfter.Equal(grantExpires) {
		t.Fatalf("cert3 NotAfter = %v, want clamped grant expiry %v", cert3.NotAfter, grantExpires)
	}

	// 4. Live authorization failure denies reconnect cert minting.
	mu.Lock()
	authErr = errors.New("AccessRequest revoked")
	mu.Unlock()
	if _, err := dialOnce(); err == nil {
		t.Fatalf("expected handshake to fail when live authorization fails")
	}

	// 5. Grant expiry denies reconnect cert minting even if authorize would pass.
	mu.Lock()
	authErr = nil
	curTime = grantExpires
	mu.Unlock()
	if _, err := dialOnce(); err == nil {
		t.Fatalf("expected handshake to fail once grant has expired")
	}

	// 6. Close() zeroes all minted private keys.
	src.mu.Lock()
	keysSnapshot := append([]ed25519.PrivateKey(nil), src.mintedKeys...)
	src.mu.Unlock()
	if len(keysSnapshot) != 3 {
		t.Fatalf("expected 3 minted keys tracked, got %d", len(keysSnapshot))
	}
	src.Close()
	for i, k := range keysSnapshot {
		for j, b := range k {
			if b != 0 {
				t.Fatalf("minted key %d byte %d was not zeroed after Close()", i, j)
			}
		}
	}
}

func TestRPCGuardPerOperationAllowlist(t *testing.T) {
	ctx := talosclient.WithNode(context.Background(), "10.0.0.1")
	allowedHosts := map[string]struct{}{"10.0.0.1": {}}

	unlistedMethods := []string{
		"/machine.DebugService/ContainerRun",
		"/machine.LifecycleService/Install",
		"/machine.LifecycleService/Upgrade",
		"/machine.LVMService/LogicalVolumeRemove",
		"/machine.MDService/Destroy",
		"/machine.MachineService/Rollback",
		"/machine.MachineService/ServiceStop",
		"/machine.MachineService/EtcdRecover",
		"/machine.ImageService/Remove",
		"/cosi.resource.State/List",
		"/cosi.resource.State/Create",
		"/cosi.resource.State/Update",
		"/cosi.resource.State/Destroy",
		"/cosi.resource.State/Teardown",
		"/machine.MachineService/Reset",
		"/machine.MachineService/Kubeconfig",
		"/custom.UnknownService/Arbitrary",
	}

	t.Run("unlisted methods are refused across all operations", func(t *testing.T) {
		ops := []struct {
			role string
			op   rpcOperation
		}{
			{talos.RoleAdmin, rpcOpNone},
			{talos.RoleReader, rpcOpRead},
			{talos.RoleReader, rpcOpUpgradeK8sDryRun},
			{talos.RoleOperator, rpcOpReboot},
			{talos.RoleEtcdBackup, rpcOpEtcdSnapshot},
			{talos.RoleAdmin, rpcOpUpgradeOS},
			{talos.RoleAdmin, rpcOpUpgradeK8s},
		}
		for _, tc := range ops {
			g := newRPCGuard(tc.role, allowedHosts)
			g.withOperation(tc.op, nil)
			for _, method := range unlistedMethods {
				if err := g.check(ctx, method); err == nil || !strings.Contains(err.Error(), "forbidden") {
					t.Fatalf("role=%s op=%s: expected unlisted method %s to be refused, got %v", tc.role, tc.op, method, err)
				}
			}
		}
	})

	t.Run("default RoleAdmin guard fails closed until an operation is scoped", func(t *testing.T) {
		g := newRPCGuard(talos.RoleAdmin, allowedHosts)
		for _, m := range []string{
			"/machine.MachineService/Version",
			"/machine.MachineService/Upgrade",
			"/machine.MachineService/ApplyConfiguration",
			"/cosi.resource.State/Get",
		} {
			if err := g.check(ctx, m); err == nil || !strings.Contains(err.Error(), "forbidden") {
				t.Fatalf("expected default RoleAdmin guard to refuse %s, got %v", m, err)
			}
		}
	})

	t.Run("cross-operation methods are refused", func(t *testing.T) {
		g := newRPCGuard(talos.RoleAdmin, allowedHosts)
		restore := g.withOperation(rpcOpUpgradeOS, nil)
		if err := g.check(ctx, "/machine.MachineService/Upgrade"); err != nil {
			t.Fatalf("UpgradeOS should allow MachineService/Upgrade: %v", err)
		}
		for _, disallowed := range []string{
			"/machine.MachineService/ApplyConfiguration",
			"/machine.MachineService/ImagePull",
			"/machine.MachineService/Reboot",
			"/cosi.resource.State/Watch",
		} {
			if err := g.check(ctx, disallowed); err == nil {
				t.Fatalf("UpgradeOS must refuse %s", disallowed)
			}
		}
		restore()

		var mutated []string
		restore = g.withOperation(rpcOpUpgradeK8s, func(context.Context) error {
			mutated = append(mutated, "checked")
			return nil
		})
		for _, allowed := range []string{
			"/machine.MachineService/Version",
			"/machine.MachineService/ImagePull",
			"/machine.MachineService/ApplyConfiguration",
			"/cosi.resource.State/Get",
			"/cosi.resource.State/Watch",
		} {
			if err := g.check(ctx, allowed); err != nil {
				t.Fatalf("UpgradeK8s should allow %s: %v", allowed, err)
			}
		}
		if len(mutated) != 2 {
			t.Fatalf("expected onMutate called for ImagePull and ApplyConfiguration only (2 times), got %d", len(mutated))
		}
		for _, disallowed := range []string{
			"/machine.MachineService/Upgrade",
			"/machine.MachineService/Reboot",
			"/machine.MachineService/EtcdSnapshot",
			"/cosi.resource.State/List",
		} {
			if err := g.check(ctx, disallowed); err == nil {
				t.Fatalf("UpgradeK8s must refuse %s", disallowed)
			}
		}
		restore()
	})

	t.Run("role least-privilege rejects elevated operations", func(t *testing.T) {
		reader := newRPCGuard(talos.RoleReader, allowedHosts)
		reader.withOperation(rpcOpUpgradeK8s, nil)
		if err := reader.check(ctx, "/machine.MachineService/Version"); err == nil {
			t.Fatalf("expected RoleReader to reject rpcOpUpgradeK8s")
		}
		op := newRPCGuard(talos.RoleOperator, allowedHosts)
		op.withOperation(rpcOpUpgradeOS, nil)
		if err := op.check(ctx, "/machine.MachineService/Upgrade"); err == nil {
			t.Fatalf("expected RoleOperator to reject rpcOpUpgradeOS")
		}
	})

	t.Run("bracketed IPv6 targets normalize identically to talos.EndpointHost", func(t *testing.T) {
		v6Guard := newRPCGuard(talos.RoleReader, map[string]struct{}{
			talos.EndpointHost("[fd00::1]:50000"): {},
		})
		for _, target := range []string{"fd00::1", "[fd00::1]", "[fd00::1]:50000"} {
			v6Ctx := talosclient.WithNode(context.Background(), target)
			if err := v6Guard.check(v6Ctx, "/machine.MachineService/Version"); err != nil {
				t.Fatalf("expected bracketed/bare IPv6 target %q to match allowed host, got %v", target, err)
			}
		}
		badCtx := talosclient.WithNode(context.Background(), "[fd00::2]")
		if err := v6Guard.check(badCtx, "/machine.MachineService/Version"); err == nil || !strings.Contains(err.Error(), "unapproved node") {
			t.Fatalf("expected unapproved IPv6 target [fd00::2] to be refused, got %v", err)
		}
	})
}

func TestLiveClientServicesHealthy(t *testing.T) {
	pki := newTestPKI(t)
	srv := &fakeMachineServer{version: "v1.14.8"}
	ep := startFakeTalosServer(t, pki, srv)

	factory := newLiveFactory(t, pki, nil)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	cli, cleanup, err := factory.ForRole(ctx, talos.RoleReader, "jita-controller:test", time.Now().Add(20*time.Minute), []string{ep}, pki.caCertPEM)
	if err != nil {
		t.Fatalf("ForRole: %v", err)
	}
	defer cleanup()

	cases := []struct {
		name    string
		resp    *machine.ServiceListResponse
		wantErr string
	}{
		{
			name:    "empty messages fails closed",
			resp:    &machine.ServiceListResponse{},
			wantErr: "empty service list",
		},
		{
			name: "zero services fails closed",
			resp: &machine.ServiceListResponse{
				Messages: []*machine.ServiceList{{Services: nil}},
			},
			wantErr: "no services reported",
		},
		{
			name: "non-Running service with nil health fails closed",
			resp: &machine.ServiceListResponse{
				Messages: []*machine.ServiceList{{
					Services: []*machine.ServiceInfo{
						{Id: "apid", State: "Running", Health: &machine.ServiceHealth{Healthy: true}},
						{Id: "kubelet", State: "Starting", Health: nil},
					},
				}},
			},
			wantErr: "kubelet (Starting)",
		},
		{
			name: "Failed service with nil health fails closed",
			resp: &machine.ServiceListResponse{
				Messages: []*machine.ServiceList{{
					Services: []*machine.ServiceInfo{
						{Id: "machined", State: "Failed"},
					},
				}},
			},
			wantErr: "machined (Failed)",
		},
		{
			name: "Running service with a health check that has not run yet fails closed",
			resp: &machine.ServiceListResponse{
				Messages: []*machine.ServiceList{{
					Services: []*machine.ServiceInfo{
						{Id: "etcd", State: "Running", Health: pendingHealth()},
					},
				}},
			},
			wantErr: "etcd (Running, health check pending)",
		},
		{
			name: "Running service with unknown health and no last change fails closed",
			resp: &machine.ServiceListResponse{
				Messages: []*machine.ServiceList{{
					Services: []*machine.ServiceInfo{
						{Id: "etcd", State: "Running", Health: &machine.ServiceHealth{Unknown: true}},
					},
				}},
			},
			wantErr: "etcd (Running, health check pending)",
		},
		{
			name: "Running service without a health check passes (dashboard)",
			resp: &machine.ServiceListResponse{
				Messages: []*machine.ServiceList{{
					Services: []*machine.ServiceInfo{
						{Id: "apid", State: "Running", Health: checkedHealth(true, "")},
						{Id: "dashboard", State: "Running", Health: noCheckHealth()},
					},
				}},
			},
		},
		{
			name: "Running unclassified service with dashboard zero-time tuple fails closed",
			resp: &machine.ServiceListResponse{
				Messages: []*machine.ServiceList{{
					Services: []*machine.ServiceInfo{
						{Id: "ext-iscsid", State: "Running", Health: noCheckHealth()},
					},
				}},
			},
			wantErr: "ext-iscsid (Running, health check pending)",
		},
		{
			name: "checked service reporting dashboard zero-time tuple fails closed",
			resp: &machine.ServiceListResponse{
				Messages: []*machine.ServiceList{{
					Services: []*machine.ServiceInfo{
						{Id: "auditd", State: "Running", Health: noCheckHealth()},
						{Id: "dashboard", State: "Running", Health: noCheckHealth()},
					},
				}},
			},
			wantErr: "auditd (Running, health check pending)",
		},
		{
			name: "dashboard with invalid LastChange timestamp fails closed",
			resp: &machine.ServiceListResponse{
				Messages: []*machine.ServiceList{{
					Services: []*machine.ServiceInfo{
						{Id: "dashboard", State: "Running", Health: &machine.ServiceHealth{
							Unknown:    true,
							LastChange: &timestamppb.Timestamp{Seconds: 1, Nanos: 1_000_000_000},
						}},
					},
				}},
			},
			wantErr: "dashboard (Running, health check pending)",
		},
		{
			name: "empty ServiceInfo fails closed",
			resp: &machine.ServiceListResponse{
				Messages: []*machine.ServiceList{{
					Services: []*machine.ServiceInfo{
						{Id: "apid", State: "Running", Health: checkedHealth(true, "")},
						{},
					},
				}},
			},
			wantErr: "missing state",
		},
		{
			name: "Finished service with pending health fails closed",
			resp: &machine.ServiceListResponse{
				Messages: []*machine.ServiceList{{
					Services: []*machine.ServiceInfo{
						{Id: "bootstrap", State: "Finished", Health: pendingHealth()},
					},
				}},
			},
			wantErr: "bootstrap (Finished, health check pending)",
		},
		{
			name: "Finished service with unhealthy health fails closed",
			resp: &machine.ServiceListResponse{
				Messages: []*machine.ServiceList{{
					Services: []*machine.ServiceInfo{
						{Id: "bootstrap", State: "Finished", Health: checkedHealth(false, "failed")},
					},
				}},
			},
			wantErr: "bootstrap (Finished, unhealthy: failed)",
		},
		{
			name: "Failed service with dashboard zero-time tuple fails closed",
			resp: &machine.ServiceListResponse{
				Messages: []*machine.ServiceList{{
					Services: []*machine.ServiceInfo{
						{Id: "dashboard", State: "Failed", Health: noCheckHealth()},
					},
				}},
			},
			wantErr: "dashboard (Failed)",
		},
		{
			name: "Running service whose health check fails is unhealthy (apid)",
			resp: &machine.ServiceListResponse{
				Messages: []*machine.ServiceList{{
					Services: []*machine.ServiceInfo{
						{Id: "apid", State: "Running", Health: checkedHealth(false, "dial tcp 127.0.0.1:50000: connect: connection refused")},
					},
				}},
			},
			wantErr: "apid (Running, unhealthy: dial tcp 127.0.0.1:50000: connect: connection refused)",
		},
		{
			name: "unhealthy apid fails even when dashboard has no health check",
			resp: &machine.ServiceListResponse{
				Messages: []*machine.ServiceList{{
					Services: []*machine.ServiceInfo{
						{Id: "apid", State: "Running", Health: checkedHealth(false, "")},
						{Id: "dashboard", State: "Running", Health: noCheckHealth()},
					},
				}},
			},
			wantErr: "unhealthy services on " + ep + ": apid (Running, unhealthy)",
		},
		{
			name: "not Running service without a health check fails closed",
			resp: &machine.ServiceListResponse{
				Messages: []*machine.ServiceList{{
					Services: []*machine.ServiceInfo{
						{Id: "dashboard", State: "Failed", Health: noCheckHealth()},
					},
				}},
			},
			wantErr: "dashboard (Failed)",
		},
		{
			name: "long health message is truncated",
			resp: &machine.ServiceListResponse{
				Messages: []*machine.ServiceList{{
					Services: []*machine.ServiceInfo{
						{Id: "etcd", State: "Running", Health: checkedHealth(false, strings.Repeat("x", 4096))},
					},
				}},
			},
			wantErr: "etcd (Running, unhealthy: " + strings.Repeat("x", maxServiceHealthMessageBytes-3) + "...)",
		},
		{
			name: "multibyte health message truncates on a rune boundary",
			resp: &machine.ServiceListResponse{
				Messages: []*machine.ServiceList{{
					Services: []*machine.ServiceInfo{
						{Id: "etcd", State: "Running", Health: checkedHealth(false, strings.Repeat("x", 124)+"é-tail")},
					},
				}},
			},
			wantErr: "etcd (Running, unhealthy: " + strings.Repeat("x", 124) + "...)",
		},
		{
			name: "Running healthy and Finished services pass",
			resp: &machine.ServiceListResponse{
				Messages: []*machine.ServiceList{{
					Services: []*machine.ServiceInfo{
						{Id: "apid", State: "Running", Health: &machine.ServiceHealth{Healthy: true}},
						{Id: "udevd", State: "Running", Health: nil},
						{Id: "bootstrap", State: "Finished", Health: nil},
					},
				}},
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			srv.mu.Lock()
			srv.serviceListResp = tc.resp
			srv.mu.Unlock()

			err := cli.ServicesHealthy(ctx, ep)
			if err != nil && !utf8.ValidString(err.Error()) {
				t.Fatalf("error message is not valid UTF-8: %q", err.Error())
			}
			if tc.wantErr == "" {
				if err != nil {
					t.Fatalf("unexpected error: %v", err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("expected error containing %q, got %v", tc.wantErr, err)
			}
			if tc.name == "multibyte health message truncates on a rune boundary" && strings.Contains(err.Error(), "é") {
				t.Fatalf("expected multibyte rune to be excluded at boundary, got %q", err.Error())
			}
		})
	}
}

// noCheckHealth is what Talos reports for a Running service without a health
// check, such as dashboard: its health state is never initialized, so it is
// Unknown with a zero LastChange (`talosctl services` shows HEALTH "?").
func noCheckHealth() *machine.ServiceHealth {
	return &machine.ServiceHealth{Unknown: true, LastChange: timestamppb.New(time.Time{})}
}

// pendingHealth is what Talos reports for a service with a health check
// before its first check has run.
func pendingHealth() *machine.ServiceHealth {
	return &machine.ServiceHealth{Unknown: true, LastMessage: "Unknown", LastChange: timestamppb.Now()}
}

// checkedHealth is what Talos reports for a service whose health check has run.
func checkedHealth(healthy bool, msg string) *machine.ServiceHealth {
	return &machine.ServiceHealth{Healthy: healthy, LastMessage: msg, LastChange: timestamppb.Now()}
}

func TestUpgradeK8sDigestPinnedComponentsNotConverged(t *testing.T) {
	ctx := context.Background()
	digest := "@sha256:" + strings.Repeat("a", 64)
	cpNode := k8sNodeWithIP("cp-1", "127.0.0.1", "v1.34.0", true)
	cpPods := []corev1.Pod{
		cpPod("kube-apiserver-cp-1", "kube-apiserver", "registry.k8s.io/kube-apiserver:v1.34.0"+digest),
		cpPod("kube-controller-manager-cp-1", "kube-controller-manager", "registry.k8s.io/kube-controller-manager:v1.34.0"+digest),
		cpPod("kube-scheduler-cp-1", "kube-scheduler", "registry.k8s.io/kube-scheduler:v1.34.0"+digest),
	}

	allowed := map[string]string{"cp-1": "127.0.0.1:50000"}
	targetVer, err := talos.ParseSemver("v1.34.0")
	if err != nil {
		t.Fatal(err)
	}

	// 1. Preflight inspection (requireConverged=false) still parses digest-pinned
	// versions so existing clusters can be upgraded, but marks converged=false.
	csDigestAll := k8sfake.NewClientset(&cpNode, &cpPods[0], &cpPods[1], &cpPods[2])
	pinned, _, err := inspectClusterNodesForUpgradeK8s(ctx, csDigestAll, allowed)
	if err != nil {
		t.Fatalf("inspectClusterNodes: %v", err)
	}
	versions, _, converged, err := inspectControlPlaneComponents(ctx, csDigestAll, pinned, false)
	if err != nil {
		t.Fatalf("preflight inspectControlPlaneComponents rejected digest-pinned images: %v", err)
	}
	if len(versions) == 0 {
		t.Fatal("expected parsed versions during preflight")
	}
	if converged {
		t.Fatal("expected converged=false for digest-pinned component images")
	}

	// 2. Post-rollout verifyK8sConverged rejects digest-pinned control-plane
	// static pods even when their tag matches targetVer.
	if err := verifyK8sConverged(ctx, k8sfake.NewClientset(&cpNode, &cpPods[0], &cpPods[1], &cpPods[2]), allowed, nil, targetVer); err == nil || !strings.Contains(err.Error(), "digest-pinned") {
		t.Fatalf("expected verifyK8sConverged to reject digest-pinned control-plane pod, got %v", err)
	}

	// 3. End-to-end UpgradeK8s dry-run with digest-pinned component images at
	// v1.34.0@sha256:... targeting v1.34.0 must NOT take the no-op early-return
	// skip ("already at Kubernetes").
	pki := newTestPKI(t)
	coreState := inmem.NewState()
	svc := &fakeMachineServer{version: "v1.14.8"}
	addr := startFakeTalosServerWithCOSI(t, pki, svc, cosipbserver.NewState(coreState))
	kubeCfg, _ := startFakeK8sAPIServerWithSSAR(t, []corev1.Node{cpNode}, cpPods, nil)

	factory := newLiveFactory(t, pki, kubeCfg)
	cli, cleanup, err := factory.ForRole(ctx, talos.RoleReader, "jita:k8s-digest-dryrun", time.Now().Add(time.Minute), []string{addr}, pki.caCertPEM)
	if err != nil {
		t.Fatal(err)
	}
	defer cleanup()

	fromVer, summary, err := cli.UpgradeK8s(ctx, UpgradeK8sRequest{
		ControlPlaneEndpoint: addr,
		AllowedEndpoints:     map[string]string{"cp-1": addr},
		ToVersion:            "v1.34.0",
		DryRun:               true,
		MaxMinorStep:         1,
	})
	if strings.Contains(summary, "already at Kubernetes") {
		t.Fatalf("UpgradeK8s must not take the already-at-target no-op skip for digest-pinned images (fromVer=%q summary=%q err=%v)", fromVer, summary, err)
	}
	if fromVer != "v1.34.0" {
		t.Fatalf("fromVer = %q, want v1.34.0 (err=%v)", fromVer, err)
	}
}

type hookReader struct {
	client.Reader
	onGet func()
}

func (h *hookReader) Get(ctx context.Context, key client.ObjectKey, obj client.Object, opts ...client.GetOption) error {
	err := h.Reader.Get(ctx, key, obj, opts...)
	if err == nil && h.onGet != nil {
		h.onGet()
	}
	return err
}

func TestEphemeralCertSourceRechecksAfterCALoad(t *testing.T) {
	pki := newTestPKI(t)
	scheme := k8sruntime.NewScheme()
	if err := corev1.AddToScheme(scheme); err != nil {
		t.Fatal(err)
	}
	caSecret := &corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{Name: "jita-talos-ca", Namespace: "jita-system"},
		Type:       corev1.SecretTypeTLS,
		Data: map[string][]byte{
			corev1.TLSCertKey:       pki.caCertPEM,
			corev1.TLSPrivateKeyKey: pki.caKeyPEM,
		},
	}

	t.Run("revocation during CA load refuses signing", func(t *testing.T) {
		baseReader := fake.NewClientBuilder().WithScheme(scheme).WithObjects(caSecret.DeepCopy()).Build()
		now := time.Now().UTC().Truncate(time.Second)
		var authErr error
		var authCalls int
		reader := &hookReader{
			Reader: baseReader,
			onGet: func() {
				authErr = errors.New("grant released during CA load")
			},
		}
		src := &ephemeralCertSource{
			parentCtx:   context.Background(),
			factory:     &LiveClientFactory{APIReader: reader, CASecret: types.NamespacedName{Namespace: "jita-system", Name: "jita-talos-ca"}, Clock: func() time.Time { return now }},
			role:        talos.RoleAdmin,
			commonName:  "jita-controller:test",
			expiresAt:   now.Add(10 * time.Minute),
			serverCAPEM: pki.caCertPEM,
			authorize: func(context.Context) error {
				authCalls++
				return authErr
			},
		}
		if _, err := src.GetClientCertificate(nil); err == nil || !strings.Contains(err.Error(), "grant released during CA load") {
			t.Fatalf("expected post-CA-load auth denial, got %v", err)
		}
		if authCalls != 2 {
			t.Fatalf("expected authorize called before and after CA load (2 times), got %d", authCalls)
		}
	})

	t.Run("expiry during CA load refuses signing", func(t *testing.T) {
		baseReader := fake.NewClientBuilder().WithScheme(scheme).WithObjects(caSecret.DeepCopy()).Build()
		cur := time.Now().UTC().Truncate(time.Second)
		expires := cur.Add(10 * time.Minute)
		reader := &hookReader{
			Reader: baseReader,
			onGet: func() {
				cur = expires
			},
		}
		src := &ephemeralCertSource{
			parentCtx:   context.Background(),
			factory:     &LiveClientFactory{APIReader: reader, CASecret: types.NamespacedName{Namespace: "jita-system", Name: "jita-talos-ca"}, Clock: func() time.Time { return cur }},
			role:        talos.RoleAdmin,
			commonName:  "jita-controller:test",
			expiresAt:   expires,
			serverCAPEM: pki.caCertPEM,
			authorize:   func(context.Context) error { return nil },
		}
		if _, err := src.GetClientCertificate(nil); err == nil || !strings.Contains(err.Error(), "grant expired") {
			t.Fatalf("expected post-CA-load expiry denial, got %v", err)
		}
	})

	t.Run("context cancellation during CA load refuses signing", func(t *testing.T) {
		baseReader := fake.NewClientBuilder().WithScheme(scheme).WithObjects(caSecret.DeepCopy()).Build()
		now := time.Now().UTC().Truncate(time.Second)
		parentCtx, cancel := context.WithCancel(context.Background())
		reader := &hookReader{
			Reader: baseReader,
			onGet:  cancel,
		}
		src := &ephemeralCertSource{
			parentCtx:   parentCtx,
			factory:     &LiveClientFactory{APIReader: reader, CASecret: types.NamespacedName{Namespace: "jita-system", Name: "jita-talos-ca"}, Clock: func() time.Time { return now }},
			role:        talos.RoleAdmin,
			commonName:  "jita-controller:test",
			expiresAt:   now.Add(10 * time.Minute),
			serverCAPEM: pki.caCertPEM,
			authorize:   func(context.Context) error { return nil },
		}
		if _, err := src.GetClientCertificate(nil); !errors.Is(err, context.Canceled) {
			t.Fatalf("expected context.Canceled after CA load, got %v", err)
		}
	})
}

func seedHealthyCOSIRolloutResources(t *testing.T, ctx context.Context, coreState cosistate.CoreState, k8sVer string) {
	t.Helper()
	ver := strings.TrimPrefix(k8sVer, "v")
	kubeletSvc := talosv1alpha1.NewService("kubelet")
	kubeletSvc.TypedSpec().Running = true
	kubeletSvc.TypedSpec().Healthy = true
	if err := coreState.Create(ctx, kubeletSvc); err != nil {
		t.Fatalf("seed kubelet service: %v", err)
	}
	kubeletSpec := talosk8sres.NewKubeletSpec(talosk8sres.NamespaceName, "kubelet")
	kubeletSpec.TypedSpec().Image = "ghcr.io/siderolabs/kubelet:v" + ver
	if err := coreState.Create(ctx, kubeletSpec); err != nil {
		t.Fatalf("seed KubeletSpec: %v", err)
	}
	apiCfg := talosk8sres.NewAPIServerConfig(talosk8sres.FinalPrefix + "kube-apiserver")
	apiCfg.TypedSpec().Image = "registry.k8s.io/kube-apiserver:v" + ver
	if err := coreState.Create(ctx, apiCfg); err != nil {
		t.Fatalf("seed APIServerConfig: %v", err)
	}
	cmCfg := talosk8sres.NewControllerManagerConfig(talosk8sres.FinalPrefix + "kube-controller-manager")
	cmCfg.TypedSpec().Image = "registry.k8s.io/kube-controller-manager:v" + ver
	if err := coreState.Create(ctx, cmCfg); err != nil {
		t.Fatalf("seed ControllerManagerConfig: %v", err)
	}
	schedCfg := talosk8sres.NewSchedulerConfig(talosk8sres.FinalPrefix + "kube-scheduler")
	schedCfg.TypedSpec().Image = "registry.k8s.io/kube-scheduler:v" + ver
	if err := coreState.Create(ctx, schedCfg); err != nil {
		t.Fatalf("seed SchedulerConfig: %v", err)
	}
	seedCOSIStaticPods(t, ctx, coreState)
}

func seedCOSIStaticPods(t *testing.T, ctx context.Context, coreState cosistate.CoreState) {
	t.Helper()
	for _, service := range requiredControlPlaneComponents {
		pod := talosk8sres.NewStaticPod(talosk8sres.NamespaceName, service)
		pod.TypedSpec().Pod = map[string]any{
			"spec": map[string]any{
				"containers": []any{map[string]any{"name": service}},
			},
		}
		if err := coreState.Create(ctx, pod); err != nil {
			t.Fatalf("seed static pod %s: %v", service, err)
		}
	}
}

func TestRPCGuardApplyConfigurationNoRebootAndCOSIAllowlist(t *testing.T) {
	pki := newTestPKI(t)
	const (
		applyOK int32 = iota
		applyRPCError
		applyStatusError
		applyLegacyError
	)
	var rejectConfig atomic.Int32
	const configDiffCanary = "unredacted-private-config-diff"
	srv := &fakeMachineServer{
		version: "v1.11.0",
		onApplyConfig: func(context.Context, *machine.ApplyConfigurationRequest) (*machine.ApplyConfigurationResponse, error) {
			switch failure := rejectConfig.Load(); failure {
			case applyRPCError:
				return nil, status.Error(codes.FailedPrecondition, configDiffCanary)
			case applyStatusError, applyLegacyError:
				//nolint:staticcheck // Exercise the upstream error envelope returned by legacy Talos proxies.
				md := &common.Metadata{Error: configDiffCanary}
				if failure == applyStatusError {
					//nolint:staticcheck // Legacy proxy response status.
					md.Status = status.New(codes.FailedPrecondition, configDiffCanary).Proto()
				}
				return &machine.ApplyConfigurationResponse{Messages: []*machine.ApplyConfiguration{{Metadata: md}}}, nil
			}
			return &machine.ApplyConfigurationResponse{}, nil
		},
	}
	coreState := inmem.NewState()
	const baseMachineYAML = `version: v1alpha1
machine:
  type: controlplane
  kubelet:
    image: ghcr.io/siderolabs/kubelet:v1.33.1
cluster:
  controlPlane:
    endpoint: https://10.0.0.1:6443
  apiServer:
    image: registry.k8s.io/kube-apiserver:v1.33.1
  controllerManager:
    image: registry.k8s.io/kube-controller-manager:v1.33.1
  scheduler:
    image: registry.k8s.io/kube-scheduler:v1.33.1
`
	const validPatchedYAML = `version: v1alpha1
machine:
  type: controlplane
  kubelet:
    image: ghcr.io/siderolabs/kubelet:v1.33.1
cluster:
  controlPlane:
    endpoint: https://10.0.0.1:6443
  apiServer:
    image: registry.k8s.io/kube-apiserver:v1.34.0
  controllerManager:
    image: registry.k8s.io/kube-controller-manager:v1.33.1
  scheduler:
    image: registry.k8s.io/kube-scheduler:v1.33.1
`
	const extraFieldYAML = `version: v1alpha1
machine:
  type: controlplane
  kubelet:
    image: ghcr.io/siderolabs/kubelet:v1.33.1
cluster:
  controlPlane:
    endpoint: https://10.0.0.1:6443
  apiServer:
    image: registry.k8s.io/kube-apiserver:v1.34.0
  controllerManager:
    image: registry.k8s.io/kube-controller-manager:v1.33.1
  scheduler:
    image: registry.k8s.io/kube-scheduler:v1.33.1
  inlineManifests:
    - name: rogue
      contents: |
        apiVersion: v1
        kind: ConfigMap
        metadata:
          name: rogue
          namespace: kube-system
`
	ctx := context.Background()
	mcProvider, err := configloader.NewFromBytes([]byte(baseMachineYAML))
	if err != nil {
		t.Fatalf("parse base machine config: %v", err)
	}
	if err := coreState.Create(ctx, taloscfg.NewMachineConfig(mcProvider)); err != nil {
		t.Fatalf("seed MachineConfig: %v", err)
	}
	addr := startFakeTalosServerWithCOSI(t, pki, srv, cosipbserver.NewState(coreState))

	factory := newLiveFactory(t, pki, nil)
	const workerHost = "127.0.0.2"
	cli, cleanup, err := factory.ForRole(ctx, talos.RoleAdmin, "jita:rr5-admin", time.Now().Add(time.Minute), []string{addr, workerHost + ":50000"}, pki.caCertPEM)
	if err != nil {
		t.Fatal(err)
	}
	defer cleanup()
	lc := cli.(*liveClient)
	host := talos.EndpointHost(addr)
	nodeCtx := talosclient.WithNode(ctx, host)
	policy, err := newUpgradeK8sPayloadPolicy("1.34.0", []string{host})
	if err != nil {
		t.Fatal(err)
	}

	t.Run("ApplyConfiguration enforces NO_REBOOT mode and machine config diff", func(t *testing.T) {
		var mutateCalls int
		defer lc.guard.withUpgradeK8sOperation(policy, func(context.Context) error {
			mutateCalls++
			return nil
		})()

		disallowedModes := []machine.ApplyConfigurationRequest_Mode{
			machine.ApplyConfigurationRequest_REBOOT, //nolint:staticcheck // explicitly verify deprecated REBOOT mode is rejected
			machine.ApplyConfigurationRequest_AUTO,
			machine.ApplyConfigurationRequest_STAGED,
			machine.ApplyConfigurationRequest_TRY,
		}
		for _, mode := range disallowedModes {
			_, err := lc.raw.ApplyConfiguration(nodeCtx, &machine.ApplyConfigurationRequest{Mode: mode, Data: []byte(validPatchedYAML)})
			if err == nil || !strings.Contains(err.Error(), "NO_REBOOT") {
				t.Fatalf("expected mode %s to be rejected, got %v", mode, err)
			}
		}

		// Calling ApplyConfiguration before fetching the node's current active MachineConfig must fail closed.
		if _, err := lc.raw.ApplyConfiguration(nodeCtx, &machine.ApplyConfigurationRequest{
			Mode: machine.ApplyConfigurationRequest_NO_REBOOT,
			Data: []byte(validPatchedYAML),
		}); err == nil || !strings.Contains(err.Error(), "active MachineConfig") {
			t.Fatalf("expected ApplyConfiguration without prior MachineConfig fetch to be rejected, got %v", err)
		}

		baseline, err := safe.StateGetByID[*taloscfg.MachineConfig](nodeCtx, lc.raw.COSI, taloscfg.ActiveID)
		if err != nil {
			t.Fatalf("COSI Get MachineConfig: %v", err)
		}
		apiStep := upgradeK8sApply{host: host, component: kubeAPIServer, exactImage: policy.apiServerImage, baseline: baseline}
		applyCtx := context.WithValue(nodeCtx, upgradeK8sApplyKey{}, apiStep)

		// Extra field (inlineManifests) must be rejected at the gRPC interceptor boundary before onMutate.
		if _, err := lc.raw.ApplyConfiguration(applyCtx, &machine.ApplyConfigurationRequest{
			Mode: machine.ApplyConfigurationRequest_NO_REBOOT,
			Data: []byte(extraFieldYAML),
		}); err == nil || !strings.Contains(err.Error(), "cluster.inlineManifests") {
			t.Fatalf("expected extra inlineManifests field to be rejected at interceptor, got %v", err)
		}

		multiComponent := strings.Replace(validPatchedYAML, "kube-scheduler:v1.33.1", "kube-scheduler:v1.34.0", 1)
		if _, err := lc.raw.ApplyConfiguration(applyCtx, &machine.ApplyConfigurationRequest{
			Mode: machine.ApplyConfigurationRequest_NO_REBOOT,
			Data: []byte(multiComponent),
		}); err == nil || !strings.Contains(err.Error(), "cluster.scheduler.image") {
			t.Fatalf("expected second component to be rejected at interceptor, got %v", err)
		}

		for _, tc := range []struct {
			name  string
			host  string
			image string
			err   string
		}{
			{"wrong version", host, "registry.k8s.io/kube-apiserver:v1.35.0", "unexpected kube-apiserver target image"},
			{"noncanonical image", host, "example.invalid/kube-apiserver:v1.34.0", "unexpected kube-apiserver target image"},
			{"control-plane image on worker", workerHost, policy.apiServerImage, "targets non-control-plane node"},
		} {
			t.Run(tc.name, func(t *testing.T) {
				step := upgradeK8sApply{host: tc.host, component: kubeAPIServer, exactImage: tc.image, baseline: baseline}
				stepCtx := context.WithValue(talosclient.WithNode(ctx, tc.host), upgradeK8sApplyKey{}, step)
				candidate := strings.Replace(validPatchedYAML, policy.apiServerImage, tc.image, 1)
				if _, err := lc.raw.ApplyConfiguration(stepCtx, &machine.ApplyConfigurationRequest{
					Mode: machine.ApplyConfigurationRequest_NO_REBOOT,
					Data: []byte(candidate),
				}); err == nil || !strings.Contains(err.Error(), tc.err) {
					t.Fatalf("expected upgrade policy rejection despite matching expectation, got %v", err)
				}
			})
		}

		t.Run("empty control-plane set", func(t *testing.T) {
			emptyPolicy, err := newUpgradeK8sPayloadPolicy("1.34.0", nil)
			if err != nil {
				t.Fatal(err)
			}
			defer lc.guard.withUpgradeK8sOperation(emptyPolicy, nil)()
			if _, err := lc.raw.ApplyConfiguration(applyCtx, &machine.ApplyConfigurationRequest{
				Mode: machine.ApplyConfigurationRequest_NO_REBOOT,
				Data: []byte(validPatchedYAML),
			}); err == nil || !strings.Contains(err.Error(), "targets non-control-plane node") {
				t.Fatalf("expected empty control-plane set to fail closed, got %v", err)
			}
		})

		t.Run("two kubelet flavors", func(t *testing.T) {
			const kubeletDoc = `---
apiVersion: v1alpha1
kind: KubeletConfig
image: ghcr.io/siderolabs/kubelet:v1.33.1
`
			provider, err := configloader.NewFromBytes([]byte(baseMachineYAML + kubeletDoc))
			if err != nil {
				t.Fatal(err)
			}
			const fatImage = "ghcr.io/siderolabs/kubelet:v1.34.0-fat"
			const slimImage = "ghcr.io/siderolabs/kubelet:v1.34.0-slim"
			step := upgradeK8sApply{host: host, component: kubeletServiceID, exactImage: fatImage, baseline: taloscfg.NewMachineConfig(provider)}
			kubeletCtx := context.WithValue(nodeCtx, upgradeK8sApplyKey{}, step)
			candidate := strings.Replace(baseMachineYAML, "ghcr.io/siderolabs/kubelet:v1.33.1", fatImage, 1) +
				strings.Replace(kubeletDoc, "ghcr.io/siderolabs/kubelet:v1.33.1", slimImage, 1)
			if _, err := lc.raw.ApplyConfiguration(kubeletCtx, &machine.ApplyConfigurationRequest{
				Mode: machine.ApplyConfigurationRequest_NO_REBOOT,
				Data: []byte(candidate),
			}); err == nil || !strings.Contains(err.Error(), fmt.Sprintf("kubelet image %q is not an approved target image", slimImage)) {
				t.Fatalf("expected the second kubelet flavor to be rejected at interceptor, got %v", err)
			}
		})
		if mutateCalls != 0 {
			t.Fatalf("expected onMutate not to run for forbidden ApplyConfiguration payloads, got %d calls", mutateCalls)
		}

		_, err = lc.raw.ApplyConfiguration(applyCtx, &machine.ApplyConfigurationRequest{
			Mode: machine.ApplyConfigurationRequest_NO_REBOOT,
			Data: []byte(validPatchedYAML),
		})
		if err != nil {
			t.Fatalf("expected valid image-only NO_REBOOT ApplyConfiguration to pass rpcGuard, got %v", err)
		}
		if mutateCalls != 1 {
			t.Fatalf("expected onMutate to run once for valid NO_REBOOT ApplyConfiguration, got %d calls", mutateCalls)
		}
	})

	t.Run("ApplyConfiguration keeps the gRPC code without the server config diff", func(t *testing.T) {
		defer lc.guard.withUpgradeK8sOperation(policy, nil)()
		baseline, err := safe.StateGetByID[*taloscfg.MachineConfig](nodeCtx, lc.raw.COSI, taloscfg.ActiveID)
		if err != nil {
			t.Fatal(err)
		}
		applyCtx := context.WithValue(nodeCtx, upgradeK8sApplyKey{}, upgradeK8sApply{
			host: host, component: kubeAPIServer, exactImage: policy.apiServerImage, baseline: baseline,
		})
		for _, tc := range []struct {
			name string
			mode int32
			code codes.Code
		}{
			{"RPC error", applyRPCError, codes.FailedPrecondition},
			{"upstream status", applyStatusError, codes.FailedPrecondition},
			{"upstream error without status", applyLegacyError, codes.Unknown},
		} {
			t.Run(tc.name, func(t *testing.T) {
				rejectConfig.Store(tc.mode)
				defer rejectConfig.Store(applyOK)
				_, err := lc.raw.ApplyConfiguration(applyCtx, &machine.ApplyConfigurationRequest{
					Mode: machine.ApplyConfigurationRequest_NO_REBOOT, Data: []byte(validPatchedYAML),
				})
				if status.Code(err) != tc.code || strings.Contains(err.Error(), configDiffCanary) ||
					!strings.Contains(err.Error(), "ApplyConfiguration on") || !strings.Contains(err.Error(), host) {
					t.Fatalf("expected sanitized operation, target and gRPC code, got %v", err)
				}
			})
		}
	})

	t.Run("ApplyConfiguration rejects a config changed during authorization", func(t *testing.T) {
		newProvider, err := configloader.NewFromBytes([]byte(strings.Replace(baseMachineYAML, "10.0.0.1:6443", "10.0.0.2:6443", 1)))
		if err != nil {
			t.Fatal(err)
		}
		defer lc.guard.withUpgradeK8sOperation(policy, func(ctx context.Context) error {
			current, err := coreState.Get(ctx, taloscfg.NewMachineConfig(nil).Metadata())
			if err != nil {
				return err
			}
			updated := taloscfg.NewMachineConfig(newProvider)
			*updated.Metadata() = *current.Metadata()
			return coreState.Update(ctx, updated)
		})()
		baseline, err := safe.StateGetByID[*taloscfg.MachineConfig](nodeCtx, lc.raw.COSI, taloscfg.ActiveID)
		if err != nil {
			t.Fatal(err)
		}
		applyCtx := context.WithValue(nodeCtx, upgradeK8sApplyKey{}, upgradeK8sApply{host: host, component: kubeAPIServer, exactImage: policy.apiServerImage, baseline: baseline})
		srv.mu.Lock()
		before := len(srv.calledMethods)
		srv.mu.Unlock()
		if _, err := lc.raw.ApplyConfiguration(applyCtx, &machine.ApplyConfigurationRequest{
			Mode: machine.ApplyConfigurationRequest_NO_REBOOT,
			Data: []byte(validPatchedYAML),
		}); err == nil || !strings.Contains(err.Error(), "changed since the patch was built") {
			t.Fatalf("expected stale config rejection after mutation authorization, got %v", err)
		}
		srv.mu.Lock()
		defer srv.mu.Unlock()
		if len(srv.calledMethods) != before {
			t.Fatalf("stale config reached the mutation RPC: %v", srv.calledMethods[before:])
		}
	})

	t.Run("admin UpgradeK8s COSI Get/List/Watch allowlist rejects unapproved resources", func(t *testing.T) {
		defer lc.guard.withUpgradeK8sOperation(policy, nil)()

		cosiClient := cosiapi.NewStateClient(lc.raw.Conn())

		// Forbidden COSI Get resources (secrets, cluster members) must be blocked before reaching the server.
		for _, tc := range []cosiResourceKey{
			{"secrets", "OSRoot.secrets.talos.dev"},
			{"secrets", "KubernetesRoot.secrets.talos.dev"},
			{"cluster", "Members.cluster.talos.dev"},
			{talosruntime.NamespaceName, talosruntime.BootIDType},
		} {
			_, err := cosiClient.Get(nodeCtx, &cosiapi.GetRequest{
				Namespace: tc.namespace,
				Type:      tc.resourceType,
				Id:        "id",
			})
			if err == nil || !strings.Contains(err.Error(), "guardrails") {
				t.Fatalf("expected COSI Get %s/%s to be rejected by guardrails, got %v", tc.namespace, tc.resourceType, err)
			}
		}

		// Allowed COSI Get resources pass the guard (returning NotFound from the empty fake COSI server).
		for _, tc := range []cosiResourceKey{
			{taloscfg.NamespaceName, taloscfg.MachineConfigType},
			{talosk8sres.NamespaceName, talosk8sres.KubeletSpecType},
			{talosk8sres.NamespaceName, talosk8sres.StaticPodType},
		} {
			_, err := cosiClient.Get(nodeCtx, &cosiapi.GetRequest{
				Namespace: tc.namespace,
				Type:      tc.resourceType,
				Id:        "v1alpha1",
			})
			if err != nil && strings.Contains(err.Error(), "guardrails") {
				t.Fatalf("expected COSI Get %s/%s to pass guardrails, got %v", tc.namespace, tc.resourceType, err)
			}
		}

		// COSI List is completely forbidden (including bootstrap manifests) in UpgradeK8s.
		for _, tc := range []cosiResourceKey{
			{"secrets", "OSRoot.secrets.talos.dev"},
			{taloscfg.NamespaceName, taloscfg.MachineConfigType},
			{talosk8sres.ControlPlaneNamespaceName, talosk8sres.ManifestType},
		} {
			_, err := cosiClient.List(nodeCtx, &cosiapi.ListRequest{
				Namespace: tc.namespace,
				Type:      tc.resourceType,
			})
			if err == nil || !strings.Contains(err.Error(), "guardrails") {
				t.Fatalf("expected COSI List %s/%s to be rejected by guardrails, got %v", tc.namespace, tc.resourceType, err)
			}
		}

		// Forbidden COSI Watch resources must be rejected by guardedClientStream.SendMsg.
		watchID := "id"
		for _, tc := range []cosiResourceKey{
			{"secrets", "OSRoot.secrets.talos.dev"},
			{taloscfg.NamespaceName, taloscfg.MachineConfigType},
		} {
			_, err := cosiClient.Watch(nodeCtx, &cosiapi.WatchRequest{
				Namespace: tc.namespace,
				Type:      tc.resourceType,
				Id:        &watchID,
			})
			if err == nil || !strings.Contains(err.Error(), "guardrails") {
				t.Fatalf("expected COSI Watch %s/%s to be rejected by guardrails, got %v", tc.namespace, tc.resourceType, err)
			}
		}

		// Allowed COSI Watch resources pass the guard.
		for _, tc := range []cosiResourceKey{
			{talosv1alpha1.NamespaceName, talosv1alpha1.ServiceType},
			{talosk8sres.ControlPlaneNamespaceName, talosk8sres.APIServerConfigType},
			{talosk8sres.ControlPlaneNamespaceName, talosk8sres.ControllerManagerConfigType},
			{talosk8sres.ControlPlaneNamespaceName, talosk8sres.SchedulerConfigType},
		} {
			watchCtx, watchCancel := context.WithCancel(nodeCtx)
			_, err := cosiClient.Watch(watchCtx, &cosiapi.WatchRequest{
				Namespace: tc.namespace,
				Type:      tc.resourceType,
				Id:        &watchID,
			})
			watchCancel()
			if err != nil && strings.Contains(err.Error(), "guardrails") {
				t.Fatalf("expected COSI Watch %s/%s to pass guardrails, got %v", tc.namespace, tc.resourceType, err)
			}
		}
	})

	t.Run("dry-run UpgradeK8s and reader COSI allowlists are narrower than live admin", func(t *testing.T) {
		defer lc.guard.withOperation(rpcOpUpgradeK8sDryRun, nil)()
		lc.guard.setReadOnly(true)
		defer lc.guard.setReadOnly(false)
		cosiClient := cosiapi.NewStateClient(lc.raw.Conn())

		// Dry-run cannot read MachineConfig.
		if _, err := cosiClient.Get(nodeCtx, &cosiapi.GetRequest{
			Namespace: taloscfg.NamespaceName,
			Type:      taloscfg.MachineConfigType,
			Id:        "v1alpha1",
		}); err == nil || !strings.Contains(err.Error(), "guardrails") {
			t.Fatalf("expected dry-run COSI Get MachineConfig to be rejected, got %v", err)
		}

		// Reader cannot read MachineConfig or StaticPods, only BootID.
		readerCli, readerCleanup, err := factory.ForRole(ctx, talos.RoleReader, "jita:rr5-reader", time.Now().Add(time.Minute), []string{addr}, pki.caCertPEM)
		if err != nil {
			t.Fatal(err)
		}
		defer readerCleanup()
		readerCOSI := cosiapi.NewStateClient(readerCli.(*liveClient).raw.Conn())

		if _, err := readerCOSI.Get(nodeCtx, &cosiapi.GetRequest{
			Namespace: taloscfg.NamespaceName,
			Type:      taloscfg.MachineConfigType,
			Id:        "v1alpha1",
		}); err == nil || !strings.Contains(err.Error(), "guardrails") {
			t.Fatalf("expected reader COSI Get MachineConfig to be rejected, got %v", err)
		}
		if _, err := readerCOSI.Get(nodeCtx, &cosiapi.GetRequest{
			Namespace: talosruntime.NamespaceName,
			Type:      talosruntime.BootIDType,
			Id:        talosruntime.NewBootID().Metadata().ID(),
		}); err != nil && strings.Contains(err.Error(), "guardrails") {
			t.Fatalf("expected reader COSI Get BootID to pass guardrails, got %v", err)
		}
	})
}

func TestUpgradeK8sReadOnlyPreflightMarkedNotDispatched(t *testing.T) {
	ctx := context.Background()
	pki := newTestPKI(t)
	coreState := inmem.NewState()
	svc := &fakeMachineServer{version: "v1.14.8"}
	addr := startFakeTalosServerWithCOSI(t, pki, svc, cosipbserver.NewState(coreState))

	cpNode := k8sNodeWithIP("cp-1", "127.0.0.1", "v1.33.1", true)
	cpPods := []corev1.Pod{
		cpPod("kube-apiserver-cp-1", "kube-apiserver", "registry.k8s.io/kube-apiserver:v1.33.1"),
		cpPod("kube-controller-manager-cp-1", "kube-controller-manager", "registry.k8s.io/kube-controller-manager:v1.33.1"),
		cpPod("kube-scheduler-cp-1", "kube-scheduler", "registry.k8s.io/kube-scheduler:v1.33.1"),
	}

	// Deny every SelfSubjectAccessReview so RBAC preflight fails before talosk8s.Upgrade.
	kubeCfg, _ := startFakeK8sAPIServerWithSSAR(t, []corev1.Node{cpNode}, cpPods, func(*authzv1.ResourceAttributes) (bool, string) {
		return false, "denied in test"
	})

	factory := newLiveFactory(t, pki, kubeCfg)
	cli, cleanup, err := factory.ForRole(ctx, talos.RoleAdmin, "jita:r2-4-preflight", time.Now().Add(time.Minute), []string{addr}, pki.caCertPEM)
	if err != nil {
		t.Fatal(err)
	}
	defer cleanup()

	// 1. Version-step preflight failure (downgrade / >1 minor) must carry errNotDispatched.
	_, _, err = cli.UpgradeK8s(ctx, UpgradeK8sRequest{
		ControlPlaneEndpoint: addr,
		AllowedEndpoints:     map[string]string{"cp-1": addr},
		ToVersion:            "v1.35.0",
		DryRun:               false,
		MaxMinorStep:         1,
	})
	if err == nil || !errors.Is(err, errNotDispatched) {
		t.Fatalf("expected version-step preflight failure to match errNotDispatched, got %v", err)
	}

	// 2. RBAC preflight failure must also carry errNotDispatched.
	_, _, err = cli.UpgradeK8s(ctx, UpgradeK8sRequest{
		ControlPlaneEndpoint: addr,
		AllowedEndpoints:     map[string]string{"cp-1": addr},
		ToVersion:            "v1.34.0",
		DryRun:               false,
		MaxMinorStep:         1,
	})
	if err == nil || !errors.Is(err, errNotDispatched) {
		t.Fatalf("expected RBAC preflight failure to match errNotDispatched, got %v", err)
	}
}

func TestLiveClientEtcdAlarmList(t *testing.T) {
	ctx := context.Background()
	pki := newTestPKI(t)
	factory := newLiveFactory(t, pki, nil)

	t.Run("reader and pinned endpoint allowed", func(t *testing.T) {
		srv := &fakeMachineServer{perNode: map[string]fakeNodeEtcd{
			"127.0.0.1": {
				alarms: []*machine.EtcdMemberAlarm{
					{MemberId: 0x1, Alarm: machine.EtcdMemberAlarm_NONE},
					{MemberId: 0x2, Alarm: machine.EtcdMemberAlarm_NOSPACE},
				},
			},
			"127.0.0.2": {alarms: nil},
		}}
		addr := startFakeTalosServer(t, pki, srv)

		cli, cleanup, err := factory.ForRole(ctx, talos.RoleReader, "jita:etcd-alarms", time.Now().Add(time.Minute), []string{addr, "127.0.0.2:50000"}, pki.caCertPEM)
		if err != nil {
			t.Fatal(err)
		}
		defer cleanup()

		alarms, err := cli.EtcdAlarms(ctx, []string{addr, "127.0.0.2:50000"})
		if err != nil {
			t.Fatalf("EtcdAlarms: %v", err)
		}
		if len(alarms) != 1 || alarms[0] != addr+": member 2 NOSPACE" {
			t.Fatalf("alarms = %v, want [%s: member 2 NOSPACE]", alarms, addr)
		}

		// Clean empty-alarm response (with a valid message) succeeds with 0 alarms.
		clean, err := cli.EtcdAlarms(ctx, []string{"127.0.0.2:50000"})
		if err != nil {
			t.Fatalf("EtcdAlarms clean node: %v", err)
		}
		if len(clean) != 0 {
			t.Fatalf("expected 0 alarms on clean node, got %v", clean)
		}
	})

	t.Run("unpinned target rejected", func(t *testing.T) {
		srv := &fakeMachineServer{perNode: map[string]fakeNodeEtcd{
			"127.0.0.1": {},
		}}
		addr := startFakeTalosServer(t, pki, srv)

		cli, cleanup, err := factory.ForRole(ctx, talos.RoleReader, "jita:etcd-alarms-pin", time.Now().Add(time.Minute), []string{addr}, pki.caCertPEM)
		if err != nil {
			t.Fatal(err)
		}
		defer cleanup()

		if _, err := cli.EtcdAlarms(ctx, []string{"127.0.0.3:50000"}); err == nil {
			t.Fatal("expected unpinned endpoint to be rejected by RPC guard")
		}
		srv.mu.Lock()
		called := len(srv.calledMethods)
		srv.mu.Unlock()
		if called != 0 {
			t.Fatalf("unpinned EtcdAlarms reached server: %v", srv.calledMethods)
		}
	})

	t.Run("RPC error rejected", func(t *testing.T) {
		srv := &fakeMachineServer{perNode: map[string]fakeNodeEtcd{
			"127.0.0.1": {alarmsErr: errors.New("etcd unavailable")},
		}}
		addr := startFakeTalosServer(t, pki, srv)

		cli, cleanup, err := factory.ForRole(ctx, talos.RoleReader, "jita:etcd-alarms-err", time.Now().Add(time.Minute), []string{addr}, pki.caCertPEM)
		if err != nil {
			t.Fatal(err)
		}
		defer cleanup()

		if _, err := cli.EtcdAlarms(ctx, []string{addr}); err == nil || !strings.Contains(err.Error(), "etcd unavailable") {
			t.Fatalf("expected RPC error, got %v", err)
		}
	})

	t.Run("empty response messages rejected", func(t *testing.T) {
		srv := &fakeMachineServer{perNode: map[string]fakeNodeEtcd{
			"127.0.0.1": {emptyAlarms: true},
		}}
		addr := startFakeTalosServer(t, pki, srv)

		cli, cleanup, err := factory.ForRole(ctx, talos.RoleReader, "jita:etcd-alarms-empty", time.Now().Add(time.Minute), []string{addr}, pki.caCertPEM)
		if err != nil {
			t.Fatal(err)
		}
		defer cleanup()

		if _, err := cli.EtcdAlarms(ctx, []string{addr}); err == nil || !strings.Contains(err.Error(), "empty etcd alarm response") {
			t.Fatalf("expected empty response rejection, got %v", err)
		}
		if _, err := cli.EtcdAlarms(ctx, nil); err == nil {
			t.Fatal("expected empty endpoint list rejected")
		}
	})

	t.Run("mutating EtcdAlarmDisarm rejected on os:reader", func(t *testing.T) {
		srv := &fakeMachineServer{}
		addr := startFakeTalosServer(t, pki, srv)

		cli, cleanup, err := factory.ForRole(ctx, talos.RoleReader, "jita:etcd-alarms-mut", time.Now().Add(time.Minute), []string{addr}, pki.caCertPEM)
		if err != nil {
			t.Fatal(err)
		}
		defer cleanup()

		lc := cli.(*liveClient)
		nodeCtx := talosclient.WithNode(ctx, talos.EndpointHost(addr))
		if _, err := lc.raw.EtcdAlarmDisarm(nodeCtx); err == nil || !strings.Contains(err.Error(), "guardrails") {
			t.Fatalf("expected mutating EtcdAlarmDisarm blocked by guardrails on os:reader, got %v", err)
		}
		srv.mu.Lock()
		called := len(srv.calledMethods)
		srv.mu.Unlock()
		if called != 0 {
			t.Fatalf("mutating EtcdAlarmDisarm reached server: %v", srv.calledMethods)
		}
	})
}

func TestCheckNodePostOpWorkerTargetOutsideEtcdDialSet(t *testing.T) {
	pki := newTestPKI(t)
	healthyServices := &machine.ServiceListResponse{
		Messages: []*machine.ServiceList{{
			Services: []*machine.ServiceInfo{
				{Id: "dashboard", State: "Running", Health: noCheckHealth()},
				{Id: "kubelet", State: "Running", Health: checkedHealth(true, "")},
			},
		}},
	}

	etcdSrv := &fakeMachineServer{
		version:         "v1.14.8",
		hostname:        "cp-1",
		bootTime:        1700000100,
		members:         []*machine.EtcdMember{{Id: 1, Hostname: "cp-1"}},
		statusMember:    1,
		statusLeader:    1,
		serviceListResp: healthyServices,
	}
	etcdAddr := startFakeTalosServer(t, pki, etcdSrv)

	workerBase := &fakeMachineServer{
		version:         "v1.14.8",
		hostname:        "worker-1",
		bootTime:        1700000200,
		serviceListResp: healthyServices,
	}
	workerHost := "127.0.0.2"
	lis, err := net.Listen("tcp", workerHost+":0")
	if err != nil {
		t.Fatal(err)
	}
	grpcSrv := grpc.NewServer(grpc.Creds(credentials.NewTLS(pki.srvTLS)))
	workerSrv := &noForwardingMachineServer{fakeMachineServer: workerBase, localHost: workerHost}
	machine.RegisterMachineServiceServer(grpcSrv, workerSrv)
	go func() { _ = grpcSrv.Serve(lis) }()
	t.Cleanup(func() {
		grpcSrv.Stop()
		_ = lis.Close()
	})
	workerAddr := lis.Addr().String()

	factory := newLiveFactory(t, pki, nil)
	checkK8sNodes := false
	rec := &Reconciler{
		ClientFactory: factory,
		CheckK8sNodes: &checkK8sNodes,
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	u := &v1alpha1.TalosUpgrade{ObjectMeta: metav1.ObjectMeta{Name: "op-worker", UID: "tu-uid-1"}}
	auth := &authorizedContext{
		request:       &v1alpha1.AccessRequest{ObjectMeta: metav1.ObjectMeta{UID: "ar-uid-1"}},
		expiresAt:     time.Now().Add(time.Minute),
		etcdEndpoints: []string{etcdAddr},
	}
	for range 3 {
		if err := rec.checkNodePostOp(ctx, u, auth, "worker-1", workerAddr, "", "", "", nil); err != nil {
			t.Fatalf("checkNodePostOp on out-of-etcd worker target: %v", err)
		}
	}
	if got := workerSrv.rejectedCount(); got != 0 {
		t.Fatalf("worker received %d forwarded RPCs; etcd probes must dial only etcd endpoints", got)
	}
	workerBase.mu.Lock()
	workerMethods := slices.Clone(workerBase.calledMethods)
	workerBase.mu.Unlock()
	if !slices.Contains(workerMethods, "ServiceList") {
		t.Fatalf("expected worker ServiceList to be answered locally, got %v", workerMethods)
	}
	for _, m := range workerMethods {
		if m == "EtcdMemberList" || m == "EtcdStatus" {
			t.Fatalf("worker must never receive etcd RPC %s, got %v", m, workerMethods)
		}
	}
	etcdSrv.mu.Lock()
	etcdMethods := slices.Clone(etcdSrv.calledMethods)
	etcdSrv.mu.Unlock()
	if !slices.Contains(etcdMethods, "EtcdMemberList") || !slices.Contains(etcdMethods, "EtcdStatus") {
		t.Fatalf("expected etcd server to receive quorum probes, got %v", etcdMethods)
	}
}

func TestClearFenceEvidenceRealClientServiceClassification(t *testing.T) {
	pki := newTestPKI(t)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	cases := []struct {
		name       string
		services   *machine.ServiceListResponse
		wantHealth string
		wantErrSub string
		notInError string
	}{
		{
			name: "dashboard no-check service is not reported unhealthy",
			services: &machine.ServiceListResponse{
				Messages: []*machine.ServiceList{{
					Services: []*machine.ServiceInfo{
						{Id: "dashboard", State: "Running", Health: noCheckHealth()},
						{Id: "kubelet", State: "Running", Health: checkedHealth(true, "")},
					},
				}},
			},
			wantHealth: "healthy",
		},
		{
			name: "failed service still reported unhealthy without blaming dashboard",
			services: &machine.ServiceListResponse{
				Messages: []*machine.ServiceList{{
					Services: []*machine.ServiceInfo{
						{Id: "dashboard", State: "Running", Health: noCheckHealth()},
						{Id: "kubelet", State: "Running", Health: checkedHealth(false, "crashlooping")},
					},
				}},
			},
			wantErrSub: "unhealthy",
			notInError: "dashboard",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			srv := &fakeMachineServer{
				version:         "v1.14.8",
				hostname:        "cp-1",
				bootTime:        1700000100,
				members:         []*machine.EtcdMember{{Id: 1, Hostname: "cp-1"}},
				statusMember:    1,
				statusLeader:    1,
				serviceListResp: tc.services,
			}
			addr := startFakeTalosServer(t, pki, srv)
			factory := newLiveFactory(t, pki, nil)
			fc := fake.NewClientBuilder().WithScheme(newTestScheme(t)).Build()
			rec := &Reconciler{Client: fc, APIReader: fc, ClientFactory: factory}
			cfg := talos.GrantConfig{
				Endpoints:     map[string]string{"cp-1": addr},
				EtcdEndpoints: map[string]string{"cp-1": addr},
			}
			dispatchedAt := metav1.NewTime(time.Now().Add(-time.Minute))
			target := &v1alpha1.TalosUpgrade{
				ObjectMeta: metav1.ObjectMeta{Name: "upg-os", UID: "tu-uid-1"},
				Spec: v1alpha1.TalosUpgradeSpec{
					Operation: v1alpha1.TalosOperationUpgradeOS,
					Nodes:     []string{"cp-1"},
				},
				Status: v1alpha1.TalosUpgradeStatus{
					Phase: v1alpha1.TalosUpgradePhaseFailed,
					Nodes: []v1alpha1.TalosUpgradeNodeStatus{{
						Name:         "cp-1",
						Endpoint:     addr,
						Phase:        v1alpha1.TalosNodePhaseFailed,
						DispatchedAt: &dispatchedAt,
					}},
				},
			}
			u := &v1alpha1.TalosUpgrade{ObjectMeta: metav1.ObjectMeta{Name: "clear-fence", UID: "cf-uid-1"}}
			ar := &v1alpha1.AccessRequest{ObjectMeta: metav1.ObjectMeta{Name: "ar-1", UID: "ar-uid-1"}}
			ev, err := rec.gatherClearFenceEvidence(ctx, u, ar, cfg, target)
			if err != nil {
				t.Fatalf("gatherClearFenceEvidence: %v", err)
			}
			if len(ev.Nodes) != 1 {
				t.Fatalf("expected one fenced node, got %+v", ev.Nodes)
			}
			health := ev.Nodes[0].ServiceHealth
			if tc.wantHealth != "" && health != tc.wantHealth {
				t.Fatalf("ServiceHealth = %q, want %q", health, tc.wantHealth)
			}
			if tc.wantErrSub != "" && !strings.Contains(health, tc.wantErrSub) {
				t.Fatalf("ServiceHealth = %q, want containing %q", health, tc.wantErrSub)
			}
			// Service health evidence quotes Talos service state and health
			// text, so it is published as a reason only.
			if tc.wantErrSub != "" && health != "unhealthy: "+redact.Withheld {
				t.Fatalf("ServiceHealth = %q, want the redacted unhealthy form", health)
			}
			if tc.notInError != "" && strings.Contains(health, tc.notInError) {
				t.Fatalf("ServiceHealth = %q, must not blame %q", health, tc.notInError)
			}
		})
	}
}
