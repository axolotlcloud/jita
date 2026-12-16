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
	"testing"
	"time"

	cosiapi "github.com/cosi-project/runtime/api/v1alpha1"
	cosistate "github.com/cosi-project/runtime/pkg/state"
	"github.com/cosi-project/runtime/pkg/state/impl/inmem"
	cosipbserver "github.com/cosi-project/runtime/pkg/state/protobuf/server"
	"github.com/siderolabs/talos/pkg/machinery/api/common"
	"github.com/siderolabs/talos/pkg/machinery/api/machine"
	talosclient "github.com/siderolabs/talos/pkg/machinery/client"
	"github.com/siderolabs/talos/pkg/machinery/constants"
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
	appsv1 "k8s.io/api/apps/v1"
	authzv1 "k8s.io/api/authorization/v1"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	k8sruntime "k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/kubernetes"
	k8sfake "k8s.io/client-go/kubernetes/fake"
	k8sscheme "k8s.io/client-go/kubernetes/scheme"
	"k8s.io/client-go/rest"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"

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
	members []*machine.EtcdMember
	member  uint64
	leader  uint64
	learner bool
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
	onApplyConfig   func(context.Context, *machine.ApplyConfigurationRequest) (*machine.ApplyConfigurationResponse, error)
	onRollback      func(context.Context) error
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

func (s *fakeMachineServer) Upgrade(ctx context.Context, _ *machine.UpgradeRequest) (*machine.UpgradeResponse, error) {
	s.record(ctx, "Upgrade")
	return &machine.UpgradeResponse{}, nil
}

func (s *fakeMachineServer) Reboot(ctx context.Context, _ *machine.RebootRequest) (*machine.RebootResponse, error) {
	s.record(ctx, "Reboot")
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
		cosiapi.RegisterStateServer(srv, cosi)
	}
	go func() { _ = srv.Serve(lis) }()
	t.Cleanup(func() {
		srv.Stop()
		_ = lis.Close()
	})
	return lis.Addr().String()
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

		// Enable live UpgradeK8s guard with failing AuthorizeMutation -> blocks ApplyConfiguration before RPC reaches server.
		hookCalled := false
		lc.guard.setUpgradeK8sMutation(true, func(context.Context) error {
			hookCalled = true
			return errors.New("revoked before mutation")
		})
		if _, err := lc.raw.ApplyConfiguration(nodeCtx, &machine.ApplyConfigurationRequest{
			Mode: machine.ApplyConfigurationRequest_NO_REBOOT,
		}); err == nil || !strings.Contains(err.Error(), "revoked before mutation") {
			t.Fatalf("expected AuthorizeMutation denial, got %v", err)
		}
		if !hookCalled {
			t.Fatal("expected AuthorizeMutation hook to be invoked on ApplyConfiguration")
		}
		lc.guard.setUpgradeK8sMutation(false, nil)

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

	t.Run("preflightUpgradeK8sRBAC blocks forbidden bootstrap manifest kinds and denied manifest RBAC", func(t *testing.T) {
		coreState := inmem.NewState()
		st := cosistate.WrapCore(coreState)
		// Seed a bootstrap manifest targeting a Secret (forbidden by controller guardrails).
		manifest := talosk8sres.NewManifest(talosk8sres.ControlPlaneNamespaceName, "00-bad-secret.yaml")
		manifest.TypedSpec().Items = []talosk8sres.SingleManifest{{
			Object: map[string]any{
				"apiVersion": "v1",
				"kind":       "Secret",
				"metadata":   map[string]any{"name": "rogue-secret", "namespace": "kube-system"},
			},
		}}
		if err := st.Create(ctx, manifest); err != nil {
			t.Fatalf("seed manifest: %v", err)
		}
		svc := &fakeMachineServer{version: "v1.11.5"}
		addr := startFakeTalosServerWithCOSI(t, pki, svc, cosipbserver.NewState(coreState))

		kubeCfg, _ := startFakeK8sAPIServerWithSSAR(t,
			[]corev1.Node{k8sNodeWithIP("cp-1", "127.0.0.1", "v1.33.1", true)},
			[]corev1.Pod{
				cpPod("kube-apiserver-cp-1", "kube-apiserver", "registry.k8s.io/kube-apiserver:v1.33.1"),
				cpPod("kube-controller-manager-cp-1", "kube-controller-manager", "registry.k8s.io/kube-controller-manager:v1.33.1"),
				cpPod("kube-scheduler-cp-1", "kube-scheduler", "registry.k8s.io/kube-scheduler:v1.33.1"),
			},
			nil,
		)
		factory := newLiveFactory(t, pki, kubeCfg)
		cli, cleanup, err := factory.ForRole(ctx, talos.RoleAdmin, "jita:k8s-forbid", time.Now().Add(time.Minute), []string{addr}, pki.caCertPEM)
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
		if err == nil || !strings.Contains(err.Error(), "forbidden Kubernetes resource") {
			t.Fatalf("expected forbidden bootstrap manifest rejection, got %v", err)
		}

		// Now replace with a legitimate kube-system ConfigMap manifest, but deny patch in SSAR.
		if err := st.Destroy(ctx, manifest.Metadata()); err != nil {
			t.Fatal(err)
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
			t.Fatal(err)
		}
		kubeCfgDenyPatch, _ := startFakeK8sAPIServerWithSSAR(t,
			[]corev1.Node{k8sNodeWithIP("cp-1", "127.0.0.1", "v1.33.1", true)},
			[]corev1.Pod{
				cpPod("kube-apiserver-cp-1", "kube-apiserver", "registry.k8s.io/kube-apiserver:v1.33.1"),
				cpPod("kube-controller-manager-cp-1", "kube-controller-manager", "registry.k8s.io/kube-controller-manager:v1.33.1"),
				cpPod("kube-scheduler-cp-1", "kube-scheduler", "registry.k8s.io/kube-scheduler:v1.33.1"),
			},
			func(attrs *authzv1.ResourceAttributes) (bool, string) {
				if attrs != nil && attrs.Resource == "configmaps" && attrs.Name == "coredns" && attrs.Verb == "patch" {
					return false, "coredns patch denied"
				}
				return true, ""
			},
		)
		factory2 := newLiveFactory(t, pki, kubeCfgDenyPatch)
		cli2, cleanup2, err := factory2.ForRole(ctx, talos.RoleAdmin, "jita:k8s-ssar-cm", time.Now().Add(time.Minute), []string{addr}, pki.caCertPEM)
		if err != nil {
			t.Fatal(err)
		}
		defer cleanup2()
		_, _, err = cli2.UpgradeK8s(ctx, UpgradeK8sRequest{
			ControlPlaneEndpoint: addr,
			AllowedEndpoints:     map[string]string{"cp-1": addr},
			ToVersion:            "v1.34.0",
			DryRun:               false,
			MaxMinorStep:         1,
		})
		if err == nil || !strings.Contains(err.Error(), "lacks required permission patch") {
			t.Fatalf("expected SSAR configmap patch denial, got %v", err)
		}
	})

	t.Run("k8sMutationGuard enforces readOnly, allowedTargets, forbidden kinds, onMutate, and TOCTOU node list", func(t *testing.T) {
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

		// 1. Read-only mode blocks PATCH before reaching upstream.
		roGuard := &k8sMutationGuard{base: http.DefaultTransport, readOnly: true}
		req, _ := http.NewRequestWithContext(ctx, http.MethodPatch, upstream.URL+"/api/v1/namespaces/kube-system/configmaps/coredns", strings.NewReader(`{}`))
		assertBlocked(roGuard, req, "read-only")
		if len(upstreamHits) != 0 {
			t.Fatalf("read-only mutation reached upstream: %v", upstreamHits)
		}

		// 2. Live mode enforces allowedTargets, forbidden kinds, onMutate, and
		// exact pinnedClusterNodes verification (JSON and protobuf).
		mutateChecks := 0
		var mutateErr error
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
		liveGuard := &k8sMutationGuard{
			base: http.DefaultTransport,
			allowedTargets: map[k8sMutationTarget]struct{}{
				{Group: "", Resource: "configmaps", Namespace: "kube-system", Name: "coredns"}:      {},
				{Group: "apps", Resource: "deployments", Namespace: "kube-system", Name: "coredns"}: {},
			},
			pinnedNodes: pinned,
			onMutate: func(context.Context) error {
				mutateChecks++
				return mutateErr
			},
		}

		// Allowed target succeeds and invokes onMutate.
		reqOK, _ := http.NewRequestWithContext(ctx, http.MethodPatch, upstream.URL+"/api/v1/namespaces/kube-system/configmaps/coredns", strings.NewReader(`{}`))
		resp, err := liveGuard.RoundTrip(reqOK)
		if err != nil {
			t.Fatalf("expected allowed ConfigMap PATCH to succeed, got %v", err)
		}
		_ = resp.Body.Close()
		if mutateChecks != 1 {
			t.Fatalf("expected onMutate called once, got %d", mutateChecks)
		}

		// Protobuf POST Create decodes metadata.name/namespace for allowlist check.
		pbInfo, ok := k8sruntime.SerializerInfoForMediaType(k8sscheme.Codecs.SupportedMediaTypes(), "application/vnd.kubernetes.protobuf")
		if !ok {
			t.Fatal("protobuf serializer not registered in client-go scheme")
		}
		var pbCM bytes.Buffer
		cmObj := &corev1.ConfigMap{
			ObjectMeta: metav1.ObjectMeta{Name: "coredns", Namespace: "kube-system"},
		}
		pbEncoder := k8sscheme.Codecs.EncoderForVersion(pbInfo.Serializer, corev1.SchemeGroupVersion)
		if err := pbEncoder.Encode(cmObj, &pbCM); err != nil {
			t.Fatalf("encode protobuf ConfigMap: %v", err)
		}
		reqPBCreate, _ := http.NewRequestWithContext(ctx, http.MethodPost, upstream.URL+"/api/v1/namespaces/kube-system/configmaps", bytes.NewReader(pbCM.Bytes()))
		reqPBCreate.Header.Set("Content-Type", "application/vnd.kubernetes.protobuf")
		respPB, err := liveGuard.RoundTrip(reqPBCreate)
		if err != nil {
			t.Fatalf("expected allowed protobuf ConfigMap POST to succeed, got %v", err)
		}
		_ = respPB.Body.Close()
		if mutateChecks != 2 {
			t.Fatalf("expected onMutate called twice, got %d", mutateChecks)
		}

		// Unapproved target is blocked before hitting upstream.
		reqUnapproved, _ := http.NewRequestWithContext(ctx, http.MethodPatch, upstream.URL+"/api/v1/namespaces/kube-system/configmaps/other-cm", strings.NewReader(`{}`))
		assertBlocked(liveGuard, reqUnapproved, "outside preflight-verified")

		// Subresource mutations on an otherwise-allowed target are blocked.
		reqScaleSub, _ := http.NewRequestWithContext(ctx, http.MethodPut, upstream.URL+"/apis/apps/v1/namespaces/kube-system/deployments/coredns/scale", strings.NewReader(`{}`))
		assertBlocked(liveGuard, reqScaleSub, `subresource "scale" is forbidden`)
		reqStatusSub, _ := http.NewRequestWithContext(ctx, http.MethodPatch, upstream.URL+"/apis/apps/v1/namespaces/kube-system/deployments/coredns/status", strings.NewReader(`{}`))
		assertBlocked(liveGuard, reqStatusSub, `subresource "status" is forbidden`)

		// Forbidden kind (Secret) is blocked by hardcoded guardrails even via POST.
		reqForbidden, _ := http.NewRequestWithContext(ctx, http.MethodPost, upstream.URL+"/api/v1/namespaces/kube-system/secrets", bytes.NewReader([]byte(`{"metadata":{"name":"x"}}`)))
		assertBlocked(liveGuard, reqForbidden, "forbidden")

		// Unapproved ClusterRoleBinding is blocked outside preflight-verified bootstrap manifests.
		reqCRB, _ := http.NewRequestWithContext(ctx, http.MethodPost, upstream.URL+"/apis/rbac.authorization.k8s.io/v1/clusterrolebindings", bytes.NewReader([]byte(`{"metadata":{"name":"x"}}`)))
		assertBlocked(liveGuard, reqCRB, "outside preflight-verified")

		// Failing onMutate aborts before forwarding allowed PATCH to upstream.
		mutateErr = errors.New("grant expired before K8s manifest write")
		hitsBefore := len(upstreamHits)
		reqAborted, _ := http.NewRequestWithContext(ctx, http.MethodPatch, upstream.URL+"/api/v1/namespaces/kube-system/configmaps/coredns", strings.NewReader(`{}`))
		assertBlocked(liveGuard, reqAborted, "grant expired")
		if len(upstreamHits) != hitsBefore {
			t.Fatalf("aborted K8s mutation still hit upstream: %v", upstreamHits)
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
			assertBlocked(liveGuard, reqNodes, "outside verified UpgradeK8s node set")
		}

		// Protobuf GET /api/v1/nodes decodes stock client-go protobuf and
		// enforces exact node set (Ready, no missing/duplicate nodes, role match,
		// and cpIPs[0] order).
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
		pbGuard := &k8sMutationGuard{base: http.DefaultTransport, pinnedNodes: twoCPPin}

		// Valid protobuf control-plane list in pinned order succeeds.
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

		// Reordered control-plane list (first IP changed -> manifest source drift) is rejected.
		pbResponseNodes = []corev1.Node{
			k8sNodeWithIP("cp-2", "10.0.0.2", "v1.33.1", true),
			k8sNodeWithIP("cp-1", "10.0.0.1", "v1.33.1", true),
		}
		assertBlocked(pbGuard, reqCPPB, "discovery order changed")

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
	})

	t.Run("preflightUpgradeK8sRBAC checks namespaces/kube-system, workload gets, and empty-name create SSAR", func(t *testing.T) {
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
		if _, err := preflightUpgradeK8sRBAC(ctx, cs, nil); err != nil {
			t.Fatalf("preflightUpgradeK8sRBAC: %v", err)
		}
		hasCheck := func(group, res, ns, name, verb string) bool {
			for _, a := range observed {
				if a.Group == group && a.Resource == res && a.Namespace == ns && a.Name == name && a.Verb == verb {
					return true
				}
			}
			return false
		}
		if !hasCheck("", "namespaces", "", "kube-system", "get") {
			t.Fatalf("missing namespaces/kube-system get SSAR; observed=%+v", observed)
		}
		if !hasCheck("apps", "daemonsets", "kube-system", "kube-proxy", "get") {
			t.Fatalf("missing daemonsets/kube-proxy get SSAR; observed=%+v", observed)
		}
		if !hasCheck("apps", "deployments", "kube-system", "coredns", "get") {
			t.Fatalf("missing deployments/coredns get SSAR; observed=%+v", observed)
		}
		if !hasCheck("apps", "replicasets", "kube-system", "", "list") {
			t.Fatalf("missing replicasets list SSAR; observed=%+v", observed)
		}
		if !hasCheck("", "configmaps", "kube-system", "", "create") {
			t.Fatalf("expected empty-name collection create SSAR for configmaps; observed=%+v", observed)
		}
		if hasCheck("", "configmaps", "kube-system", constants.KubernetesBootstrapManifestsInventoryName, "create") {
			t.Fatalf("collection create SSAR must NOT pass a resource name; observed=%+v", observed)
		}
		if !hasCheck("", "configmaps", "kube-system", constants.KubernetesBootstrapManifestsInventoryName, "patch") {
			t.Fatalf("expected named patch SSAR for inventory configmap; observed=%+v", observed)
		}
	})

	t.Run("verifyK8sConverged checks pinned nodes, kubelets, CP pods, kube-proxy DaemonSet, and CoreDNS Deployment", func(t *testing.T) {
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
		if err := verifyK8sConverged(ctx, k8sfake.NewClientset(&goodNodes[0], &goodNodes[1], &goodPods[0], &goodPods[1], &goodPods[2]), allowed, pinned, targetVer, pinnedAddons{}); err != nil {
			t.Fatalf("expected converged cluster to pass, got %v", err)
		}

		// Missing pinned worker node after rollout fails convergence.
		if err := verifyK8sConverged(ctx, k8sfake.NewClientset(&goodNodes[0], &goodPods[0], &goodPods[1], &goodPods[2]), allowed, pinned, targetVer, pinnedAddons{}); err == nil || !strings.Contains(err.Error(), "differs from preflight pinned count") {
			t.Fatalf("expected missing pinned node failure, got %v", err)
		}

		// Stale worker kubelet fails convergence.
		staleWorker := k8sNodeWithIP("worker-1", "10.0.0.2", "v1.33.1", false)
		if err := verifyK8sConverged(ctx, k8sfake.NewClientset(&goodNodes[0], &staleWorker, &goodPods[0], &goodPods[1], &goodPods[2]), allowed, pinned, targetVer, pinnedAddons{}); err == nil || !strings.Contains(err.Error(), "v1.33.1") {
			t.Fatalf("expected stale worker kubelet failure, got %v", err)
		}

		// NotReady node fails convergence.
		notReadyWorker := k8sNodeWithIP("worker-1", "10.0.0.2", "v1.34.0", false)
		notReadyWorker.Status.Conditions = []corev1.NodeCondition{{Type: corev1.NodeReady, Status: corev1.ConditionFalse}}
		if err := verifyK8sConverged(ctx, k8sfake.NewClientset(&goodNodes[0], &notReadyWorker, &goodPods[0], &goodPods[1], &goodPods[2]), allowed, pinned, targetVer, pinnedAddons{}); err == nil || !strings.Contains(err.Error(), "not Ready") {
			t.Fatalf("expected NotReady node failure, got %v", err)
		}

		// Missing kube-scheduler pod fails convergence.
		if err := verifyK8sConverged(ctx, k8sfake.NewClientset(&goodNodes[0], &goodNodes[1], &goodPods[0], &goodPods[1]), allowed, pinned, targetVer, pinnedAddons{}); err == nil || !strings.Contains(err.Error(), "kube-scheduler") {
			t.Fatalf("expected missing kube-scheduler failure, got %v", err)
		}

		// Unready control-plane pod fails convergence.
		unreadySched := cpPod("kube-scheduler-cp-1", "kube-scheduler", "registry.k8s.io/kube-scheduler:v1.34.0")
		unreadySched.Status.Conditions = []corev1.PodCondition{{Type: corev1.PodReady, Status: corev1.ConditionFalse}}
		if err := verifyK8sConverged(ctx, k8sfake.NewClientset(&goodNodes[0], &goodNodes[1], &goodPods[0], &goodPods[1], &unreadySched), allowed, pinned, targetVer, pinnedAddons{}); err == nil || !strings.Contains(err.Error(), "not Running and Ready") {
			t.Fatalf("expected unready CP pod failure, got %v", err)
		}

		// Stale control-plane container image fails convergence.
		staleSched := cpPod("kube-scheduler-cp-1", "kube-scheduler", "registry.k8s.io/kube-scheduler:v1.33.1")
		if err := verifyK8sConverged(ctx, k8sfake.NewClientset(&goodNodes[0], &goodNodes[1], &goodPods[0], &goodPods[1], &staleSched), allowed, pinned, targetVer, pinnedAddons{}); err == nil || !strings.Contains(err.Error(), "v1.33.1") {
			t.Fatalf("expected stale CP pod version failure, got %v", err)
		}

		// Pinned enabled workloads MUST NOT be silently skipped on NotFound.
		if err := verifyK8sConverged(ctx, k8sfake.NewClientset(&goodNodes[0], &goodNodes[1], &goodPods[0], &goodPods[1], &goodPods[2]), allowed, pinned, targetVer, pinnedAddons{expectKubeProxy: true}); err == nil || !strings.Contains(err.Error(), "kube-system/kube-proxy DaemonSet not found") {
			t.Fatalf("expected pinned missing kube-proxy failure, got %v", err)
		}
		if err := verifyK8sConverged(ctx, k8sfake.NewClientset(&goodNodes[0], &goodNodes[1], &goodPods[0], &goodPods[1], &goodPods[2]), allowed, pinned, targetVer, pinnedAddons{expectCoreDNS: true}); err == nil || !strings.Contains(err.Error(), "kube-system/coredns Deployment not found") {
			t.Fatalf("expected pinned missing coredns failure, got %v", err)
		}

		// Authoritative kube-proxy DaemonSet requires workload-owned per-node Ready coverage and target version.
		proxyDS := &appsv1.DaemonSet{
			ObjectMeta: metav1.ObjectMeta{Name: "kube-proxy", Namespace: "kube-system", UID: "ds-proxy-uid", Generation: 2},
			Spec: appsv1.DaemonSetSpec{
				Selector: &metav1.LabelSelector{MatchLabels: map[string]string{"k8s-app": "kube-proxy"}},
				Template: corev1.PodTemplateSpec{
					ObjectMeta: metav1.ObjectMeta{Labels: map[string]string{"k8s-app": "kube-proxy"}},
					Spec:       corev1.PodSpec{Containers: []corev1.Container{{Name: "kube-proxy", Image: "registry.k8s.io/kube-proxy:v1.34.0"}}},
				},
			},
			Status: appsv1.DaemonSetStatus{
				ObservedGeneration:     2,
				DesiredNumberScheduled: 2,
				NumberReady:            2,
				UpdatedNumberScheduled: 2,
			},
		}
		isCtrl := true
		proxyOwner := []metav1.OwnerReference{{APIVersion: "apps/v1", Kind: "DaemonSet", Name: "kube-proxy", UID: "ds-proxy-uid", Controller: &isCtrl}}
		proxyCP := podOnNode("kube-proxy-cp-1", "cp-1", "kube-proxy", "registry.k8s.io/kube-proxy:v1.34.0")
		proxyCP.Labels = map[string]string{"k8s-app": "kube-proxy"}
		proxyCP.OwnerReferences = proxyOwner
		proxyWorker := podOnNode("kube-proxy-worker-1", "worker-1", "kube-proxy", "registry.k8s.io/kube-proxy:v1.34.0")
		proxyWorker.Labels = map[string]string{"k8s-app": "kube-proxy"}
		proxyWorker.OwnerReferences = proxyOwner

		// Unowned/unrelated pod with container name "kube-proxy" MUST NOT satisfy coverage.
		rogueProxyWorker := podOnNode("rogue-proxy-worker-1", "worker-1", "kube-proxy", "registry.k8s.io/kube-proxy:v1.34.0")
		if err := verifyK8sConverged(ctx, k8sfake.NewClientset(&goodNodes[0], &goodNodes[1], &goodPods[0], &goodPods[1], &goodPods[2], proxyDS, &proxyCP, &rogueProxyWorker), allowed, pinned, targetVer, pinnedAddons{expectKubeProxy: true}); err == nil || !strings.Contains(err.Error(), "missing Running+Ready workload-owned kube-proxy pod on pinned node") {
			t.Fatalf("expected unowned rogue kube-proxy pod rejection, got %v", err)
		}
		// Pod with non-controller or wrong-UID DaemonSet ownerRef MUST NOT satisfy coverage.
		nonCtrlProxyWorker := proxyWorker.DeepCopy()
		nonCtrlProxyWorker.OwnerReferences = []metav1.OwnerReference{{APIVersion: "apps/v1", Kind: "DaemonSet", Name: "kube-proxy", UID: "ds-proxy-uid"}}
		if err := verifyK8sConverged(ctx, k8sfake.NewClientset(&goodNodes[0], &goodNodes[1], &goodPods[0], &goodPods[1], &goodPods[2], proxyDS, &proxyCP, nonCtrlProxyWorker), allowed, pinned, targetVer, pinnedAddons{expectKubeProxy: true}); err == nil || !strings.Contains(err.Error(), "missing Running+Ready workload-owned kube-proxy pod on pinned node") {
			t.Fatalf("expected non-controller DaemonSet ownerRef rejection, got %v", err)
		}
		wrongUIDProxyWorker := proxyWorker.DeepCopy()
		wrongUIDProxyWorker.OwnerReferences = []metav1.OwnerReference{{APIVersion: "apps/v1", Kind: "DaemonSet", Name: "kube-proxy", UID: "ds-other-uid", Controller: &isCtrl}}
		if err := verifyK8sConverged(ctx, k8sfake.NewClientset(&goodNodes[0], &goodNodes[1], &goodPods[0], &goodPods[1], &goodPods[2], proxyDS, &proxyCP, wrongUIDProxyWorker), allowed, pinned, targetVer, pinnedAddons{expectKubeProxy: true}); err == nil || !strings.Contains(err.Error(), "missing Running+Ready workload-owned kube-proxy pod on pinned node") {
			t.Fatalf("expected wrong-UID DaemonSet ownerRef rejection, got %v", err)
		}
		if err := verifyK8sConverged(ctx, k8sfake.NewClientset(&goodNodes[0], &goodNodes[1], &goodPods[0], &goodPods[1], &goodPods[2], proxyDS, &proxyCP), allowed, pinned, targetVer, pinnedAddons{expectKubeProxy: true}); err == nil || !strings.Contains(err.Error(), "missing Running+Ready workload-owned kube-proxy pod on pinned node") {
			t.Fatalf("expected missing worker kube-proxy pod failure, got %v", err)
		}

		// Authoritative CoreDNS Deployment requires true controller ownerRef chain
		// (Pod -> ReplicaSet -> Deployment by UID) and expected bootstrap manifest image.
		replicas := int32(1)
		coreDNSDeploy := &appsv1.Deployment{
			ObjectMeta: metav1.ObjectMeta{Name: "coredns", Namespace: "kube-system", UID: "deploy-coredns-uid", Generation: 2},
			Spec: appsv1.DeploymentSpec{
				Replicas: &replicas,
				Selector: &metav1.LabelSelector{MatchLabels: map[string]string{"k8s-app": "kube-dns"}},
				Template: corev1.PodTemplateSpec{
					ObjectMeta: metav1.ObjectMeta{Labels: map[string]string{"k8s-app": "kube-dns"}},
					Spec:       corev1.PodSpec{Containers: []corev1.Container{{Name: "coredns", Image: "registry.k8s.io/coredns/coredns:v1.11.3"}}},
				},
			},
			Status: appsv1.DeploymentStatus{
				ObservedGeneration: 2,
				UpdatedReplicas:    1,
				ReadyReplicas:      1,
				AvailableReplicas:  1,
			},
		}
		coreDNSRS := &appsv1.ReplicaSet{
			ObjectMeta: metav1.ObjectMeta{
				Name:      "coredns-6f9c7b9d8f",
				Namespace: "kube-system",
				UID:       "rs-coredns-uid",
				Labels:    map[string]string{"k8s-app": "kube-dns"},
				OwnerReferences: []metav1.OwnerReference{{
					APIVersion: "apps/v1",
					Kind:       "Deployment",
					Name:       "coredns",
					UID:        coreDNSDeploy.UID,
					Controller: &isCtrl,
				}},
			},
		}
		coreDNSOwner := []metav1.OwnerReference{{APIVersion: "apps/v1", Kind: "ReplicaSet", Name: coreDNSRS.Name, UID: coreDNSRS.UID, Controller: &isCtrl}}
		coreDNSPod := podOnNode("coredns-1", "cp-1", "coredns", "registry.k8s.io/coredns/coredns:v1.11.3")
		coreDNSPod.Labels = map[string]string{"k8s-app": "kube-dns"}
		coreDNSPod.OwnerReferences = coreDNSOwner
		expectedAddons := pinnedAddons{
			expectKubeProxy:      true,
			expectCoreDNS:        true,
			expectedCoreDNSImage: "registry.k8s.io/coredns/coredns:v1.12.0",
		}
		if err := verifyK8sConverged(ctx, k8sfake.NewClientset(&goodNodes[0], &goodNodes[1], &goodPods[0], &goodPods[1], &goodPods[2], proxyDS, &proxyCP, &proxyWorker, coreDNSDeploy, coreDNSRS, &coreDNSPod), allowed, pinned, targetVer, expectedAddons); err == nil || !strings.Contains(err.Error(), "expected bootstrap manifest image") {
			t.Fatalf("expected stale CoreDNS image failure, got %v", err)
		}

		// Unrelated unowned pod with container name "coredns" MUST NOT satisfy Deployment readiness.
		coreDNSDeploy.Spec.Template.Spec.Containers[0].Image = "registry.k8s.io/coredns/coredns:v1.12.0"
		rogueCoreDNSPod := podOnNode("rogue-coredns", "cp-1", "coredns", "registry.k8s.io/coredns/coredns:v1.12.0")
		if err := verifyK8sConverged(ctx, k8sfake.NewClientset(&goodNodes[0], &goodNodes[1], &goodPods[0], &goodPods[1], &goodPods[2], proxyDS, &proxyCP, &proxyWorker, coreDNSDeploy, coreDNSRS, &rogueCoreDNSPod), allowed, pinned, targetVer, expectedAddons); err == nil || !strings.Contains(err.Error(), "0 Running+Ready workload-owned pods") {
			t.Fatalf("expected unowned rogue coredns pod rejection, got %v", err)
		}

		// Unrelated ReplicaSet with matching labels AND "coredns-" name prefix
		// (controlled by a different Deployment UID) MUST NOT satisfy CoreDNS ownership!
		unrelatedCoreDNSRS := &appsv1.ReplicaSet{
			ObjectMeta: metav1.ObjectMeta{
				Name:      "coredns-rogue-rs",
				Namespace: "kube-system",
				UID:       "rs-unrelated-uid",
				Labels:    map[string]string{"k8s-app": "kube-dns"},
				OwnerReferences: []metav1.OwnerReference{{
					APIVersion: "apps/v1",
					Kind:       "Deployment",
					Name:       "coredns",
					UID:        "deploy-other-uid",
					Controller: &isCtrl,
				}},
			},
		}
		unrelatedCoreDNSPod := podOnNode("coredns-rogue-pod", "cp-1", "coredns", "registry.k8s.io/coredns/coredns:v1.12.0")
		unrelatedCoreDNSPod.Labels = map[string]string{"k8s-app": "kube-dns"}
		unrelatedCoreDNSPod.OwnerReferences = []metav1.OwnerReference{{
			APIVersion: "apps/v1",
			Kind:       "ReplicaSet",
			Name:       unrelatedCoreDNSRS.Name,
			UID:        unrelatedCoreDNSRS.UID,
			Controller: &isCtrl,
		}}
		if err := verifyK8sConverged(ctx, k8sfake.NewClientset(&goodNodes[0], &goodNodes[1], &goodPods[0], &goodPods[1], &goodPods[2], proxyDS, &proxyCP, &proxyWorker, coreDNSDeploy, unrelatedCoreDNSRS, &unrelatedCoreDNSPod), allowed, pinned, targetVer, expectedAddons); err == nil || !strings.Contains(err.Error(), "0 Running+Ready workload-owned pods") {
			t.Fatalf("expected unrelated ReplicaSet (matching labels + coredns- prefix, wrong Deployment UID) pod rejection, got %v", err)
		}

		// When CoreDNS converges to expected bootstrap manifest image with a true
		// Deployment->ReplicaSet->Pod controller UID chain, full check passes.
		coreDNSPod = podOnNode("coredns-1", "cp-1", "coredns", "registry.k8s.io/coredns/coredns:v1.12.0")
		coreDNSPod.Labels = map[string]string{"k8s-app": "kube-dns"}
		coreDNSPod.OwnerReferences = coreDNSOwner
		if err := verifyK8sConverged(ctx, k8sfake.NewClientset(&goodNodes[0], &goodNodes[1], &goodPods[0], &goodPods[1], &goodPods[2], proxyDS, &proxyCP, &proxyWorker, coreDNSDeploy, coreDNSRS, &coreDNSPod), allowed, pinned, targetVer, expectedAddons); err != nil {
			t.Fatalf("expected full converged cluster with kube-proxy + coredns to pass, got %v", err)
		}

		// waitForK8sConverged polls delayed convergence until workloads converge
		// within the grant deadline, and fails on deadline expiry.
		delayedCS := k8sfake.NewClientset(&goodNodes[0], &goodNodes[1], &goodPods[0], &goodPods[1], &goodPods[2], proxyDS, &proxyCP, &proxyWorker, coreDNSDeploy, coreDNSRS)
		go func() {
			time.Sleep(25 * time.Millisecond)
			_, _ = delayedCS.CoreV1().Pods("kube-system").Create(context.Background(), coreDNSPod.DeepCopy(), metav1.CreateOptions{})
		}()
		pollCtx, pollCancel := context.WithTimeout(ctx, 2*time.Second)
		defer pollCancel()
		if err := waitForK8sConverged(pollCtx, delayedCS, allowed, pinned, targetVer, expectedAddons, 5*time.Millisecond); err != nil {
			t.Fatalf("expected waitForK8sConverged to succeed after delayed pod convergence, got %v", err)
		}

		stuckCS := k8sfake.NewClientset(&goodNodes[0], &goodNodes[1], &goodPods[0], &goodPods[1], &goodPods[2], proxyDS, &proxyCP, &proxyWorker, coreDNSDeploy, coreDNSRS)
		expCtx, expCancel := context.WithTimeout(ctx, 30*time.Millisecond)
		defer expCancel()
		if err := waitForK8sConverged(expCtx, stuckCS, allowed, pinned, targetVer, expectedAddons, 5*time.Millisecond); !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("expected waitForK8sConverged to fail with DeadlineExceeded when rollout never converges, got %v", err)
		}
	})

	t.Run("real UpgradeK8s dry-run executes strictly read-only with zero mutations on Talos and K8s", func(t *testing.T) {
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
			nil,
		)
		factory := newLiveFactory(t, pki, kubeCfg)
		cli, cleanup, err := factory.ForRole(ctx, talos.RoleAdmin, "jita:k8s-dryrun", time.Now().Add(time.Minute), []string{addr}, pki.caCertPEM)
		if err != nil {
			t.Fatal(err)
		}
		defer cleanup()

		// Even if compatibility checks fail due to minimal fake COSI state,
		// dry-run MUST NEVER invoke ImagePull, ApplyConfiguration, Kubeconfig,
		// or any mutating K8s HTTP verb.
		_, _, _ = cli.UpgradeK8s(ctx, UpgradeK8sRequest{
			ControlPlaneEndpoint: addr,
			AllowedEndpoints:     map[string]string{"cp-1": addr},
			ToVersion:            "v1.34.0",
			DryRun:               true,
			MaxMinorStep:         1,
		})
		for _, forbidden := range []string{"ImagePull", "ApplyConfiguration", "Kubeconfig", "Reset", "Upgrade", "Reboot"} {
			if slices.Contains(svc.calledMethods, forbidden) {
				t.Fatalf("dry-run invoked forbidden Talos RPC %q (called: %v)", forbidden, svc.calledMethods)
			}
		}
		if len(*mutatingReqs) != 0 {
			t.Fatalf("dry-run sent mutating K8s HTTP requests: %v", *mutatingReqs)
		}
		_ = io.Discard
	})

	t.Run("real live UpgradeK8s passes SSAR preflight, enters talosk8s.Upgrade, and never calls Kubeconfig", func(t *testing.T) {
		coreState := inmem.NewState()
		svc := &fakeMachineServer{version: "v1.11.5"}
		addr := startFakeTalosServerWithCOSI(t, pki, svc, cosipbserver.NewState(coreState))

		// Inject a second unapproved node ONLY on the second GET /api/v1/nodes
		// (when talosk8s.Upgrade runs inside scopedK8sProvider) to prove the
		// real Talos SDK rollout is wired through k8sMutationGuard's TOCTOU check!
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
		mux.HandleFunc("/apis/apps/v1/namespaces/kube-system/daemonsets/kube-proxy", func(w http.ResponseWriter, _ *http.Request) {
			writeK8sNotFound(w, "kube-proxy")
		})
		mux.HandleFunc("/apis/apps/v1/namespaces/kube-system/deployments/coredns", func(w http.ResponseWriter, _ *http.Request) {
			writeK8sNotFound(w, "coredns")
		})
		mux.HandleFunc("/apis/authorization.k8s.io/v1/selfsubjectaccessreviews", func(w http.ResponseWriter, r *http.Request) {
			var review authzv1.SelfSubjectAccessReview
			_ = json.NewDecoder(r.Body).Decode(&review)
			review.Status.Allowed = true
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
			t.Fatalf("expected live talosk8s.Upgrade TOCTOU node discovery rejection via k8sMutationGuard, got %v", err)
		}
		if slices.Contains(svc.calledMethods, "Kubeconfig") {
			t.Fatalf("live UpgradeK8s must NEVER call Talos Kubeconfig RPC, got %v", svc.calledMethods)
		}
		if slices.Contains(svc.calledMethods, "ApplyConfiguration") {
			t.Fatalf("live UpgradeK8s must abort before ApplyConfiguration on TOCTOU node drift, got %v", svc.calledMethods)
		}
	})

	t.Run("real live UpgradeK8s rejects unfiltered two-CP reorder before any mutation", func(t *testing.T) {
		coreState := inmem.NewState()
		svc := &fakeMachineServer{version: "v1.13.5"}
		addr := startFakeTalosServerWithCOSI(t, pki, svc, cosipbserver.NewState(coreState))

		// Preflight sees [cp-1 (127.0.0.1), cp-2 (10.0.0.2)], pinning cp-1 as
		// manifest source. On the real Talos SDK's unfiltered GET /api/v1/nodes
		// (empty labelSelector), return [cp-2, cp-1] — must fail closed before
		// any Talos or Kubernetes mutation!
		var nodeGets int
		var mu sync.Mutex
		mux := http.NewServeMux()
		mux.HandleFunc("/api/v1/nodes", func(w http.ResponseWriter, r *http.Request) {
			mu.Lock()
			nodeGets++
			call := nodeGets
			mu.Unlock()
			nodes := []corev1.Node{
				k8sNodeWithIP("cp-1", "127.0.0.1", "v1.33.1", true),
				k8sNodeWithIP("cp-2", "10.0.0.2", "v1.33.1", true),
			}
			if call >= 2 {
				if r.URL.Query().Get("labelSelector") != "" {
					t.Errorf("expected real Talos SDK NodeIPs to use unfiltered GET /api/v1/nodes, got selector %q", r.URL.Query().Get("labelSelector"))
				}
				nodes = []corev1.Node{nodes[1], nodes[0]}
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
					podOnNode("kube-apiserver-cp-2", "cp-2", "kube-apiserver", "registry.k8s.io/kube-apiserver:v1.33.1"),
					podOnNode("kube-controller-manager-cp-2", "cp-2", "kube-controller-manager", "registry.k8s.io/kube-controller-manager:v1.33.1"),
					podOnNode("kube-scheduler-cp-2", "cp-2", "kube-scheduler", "registry.k8s.io/kube-scheduler:v1.33.1"),
				},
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
			_ = json.NewDecoder(r.Body).Decode(&review)
			review.Status.Allowed = true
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
		cli, cleanup, err := factory.ForRole(ctx, talos.RoleAdmin, "jita:k8s-two-cp-reorder", time.Now().Add(time.Minute), []string{addr, "10.0.0.2:50000"}, pki.caCertPEM)
		if err != nil {
			t.Fatal(err)
		}
		defer cleanup()

		_, _, err = cli.UpgradeK8s(ctx, UpgradeK8sRequest{
			ControlPlaneEndpoint: addr,
			AllowedEndpoints:     map[string]string{"cp-1": addr, "cp-2": "10.0.0.2:50000"},
			ToVersion:            "v1.34.0",
			DryRun:               false,
			MaxMinorStep:         1,
		})
		if err == nil || !strings.Contains(err.Error(), "control-plane node discovery order changed") {
			t.Fatalf("expected unfiltered two-CP reorder rejection, got %v", err)
		}
		if slices.Contains(svc.calledMethods, "ApplyConfiguration") {
			t.Fatalf("must abort before ApplyConfiguration on unfiltered two-CP reorder, got %v", svc.calledMethods)
		}
	})

	t.Run("allAtTarget fast path does not skip when CoreDNS image differs from bootstrap manifest on cpIPs[0]", func(t *testing.T) {
		coreState := inmem.NewState()
		// Add a bootstrap manifest on cpIPs[0] (10.0.0.1) specifying CoreDNS v1.12.0,
		// while the cluster CoreDNS Deployment is still on v1.11.3.
		mf := talosk8sres.NewManifest(talosk8sres.ControlPlaneNamespaceName, "01-coredns")
		mf.TypedSpec().Items = []talosk8sres.SingleManifest{{
			Object: map[string]any{
				"apiVersion": "apps/v1",
				"kind":       "Deployment",
				"metadata":   map[string]any{"name": "coredns", "namespace": "kube-system"},
				"spec": map[string]any{
					"template": map[string]any{
						"spec": map[string]any{
							"containers": []any{
								map[string]any{"name": "coredns", "image": "registry.k8s.io/coredns/coredns:v1.12.0"},
							},
						},
					},
				},
			},
		}}
		if err := coreState.Create(ctx, mf); err != nil {
			t.Fatal(err)
		}
		var manifestTargetNode string
		cosiProxy := &nodeCaptureCOSIServer{
			inner: cosipbserver.NewState(coreState),
			onList: func(ctx context.Context) {
				if md, ok := metadata.FromIncomingContext(ctx); ok {
					if nodes := md.Get("node"); len(nodes) > 0 {
						manifestTargetNode = nodes[0]
					} else if nodes := md.Get("nodes"); len(nodes) > 0 {
						manifestTargetNode = nodes[0]
					}
				}
			},
		}
		svc := &fakeMachineServer{version: "v1.13.5"}
		addr := startFakeTalosServerWithCOSI(t, pki, svc, cosiProxy)

		replicas := int32(1)
		isCtrl := true
		staleCoreDNS := &appsv1.Deployment{
			TypeMeta:   metav1.TypeMeta{APIVersion: "apps/v1", Kind: "Deployment"},
			ObjectMeta: metav1.ObjectMeta{Name: "coredns", Namespace: "kube-system", UID: "deploy-coredns-1", Generation: 1},
			Spec: appsv1.DeploymentSpec{
				Replicas: &replicas,
				Selector: &metav1.LabelSelector{MatchLabels: map[string]string{"k8s-app": "kube-dns"}},
				Template: corev1.PodTemplateSpec{
					ObjectMeta: metav1.ObjectMeta{Labels: map[string]string{"k8s-app": "kube-dns"}},
					Spec:       corev1.PodSpec{Containers: []corev1.Container{{Name: "coredns", Image: "registry.k8s.io/coredns/coredns:v1.11.3"}}},
				},
			},
			Status: appsv1.DeploymentStatus{
				ObservedGeneration: 1,
				UpdatedReplicas:    1,
				ReadyReplicas:      1,
				AvailableReplicas:  1,
			},
		}
		staleCoreDNSRS := appsv1.ReplicaSet{
			TypeMeta: metav1.TypeMeta{APIVersion: "apps/v1", Kind: "ReplicaSet"},
			ObjectMeta: metav1.ObjectMeta{
				Name:      "coredns-6f9c7b9d8f",
				Namespace: "kube-system",
				UID:       "rs-coredns-1",
				Labels:    map[string]string{"k8s-app": "kube-dns"},
				OwnerReferences: []metav1.OwnerReference{{
					APIVersion: "apps/v1",
					Kind:       "Deployment",
					Name:       "coredns",
					UID:        staleCoreDNS.UID,
					Controller: &isCtrl,
				}},
			},
		}
		staleCoreDNSPod := podOnNode("coredns-1", "cp-1", "coredns", "registry.k8s.io/coredns/coredns:v1.11.3")
		staleCoreDNSPod.Labels = map[string]string{"k8s-app": "kube-dns"}
		staleCoreDNSPod.OwnerReferences = []metav1.OwnerReference{{APIVersion: "apps/v1", Kind: "ReplicaSet", Name: staleCoreDNSRS.Name, UID: staleCoreDNSRS.UID, Controller: &isCtrl}}
		mux := http.NewServeMux()
		mux.HandleFunc("/api/v1/nodes", func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(corev1.NodeList{
				TypeMeta: metav1.TypeMeta{APIVersion: "v1", Kind: "NodeList"},
				Items: []corev1.Node{
					k8sNodeWithIP("cp-1", "10.0.0.1", "v1.34.0", true),
					k8sNodeWithIP("cp-2", "127.0.0.1", "v1.34.0", true),
				},
			})
		})
		mux.HandleFunc("/api/v1/namespaces/kube-system/pods", func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(corev1.PodList{
				TypeMeta: metav1.TypeMeta{APIVersion: "v1", Kind: "PodList"},
				Items: []corev1.Pod{
					cpPod("kube-apiserver-cp-1", "kube-apiserver", "registry.k8s.io/kube-apiserver:v1.34.0"),
					cpPod("kube-controller-manager-cp-1", "kube-controller-manager", "registry.k8s.io/kube-controller-manager:v1.34.0"),
					cpPod("kube-scheduler-cp-1", "kube-scheduler", "registry.k8s.io/kube-scheduler:v1.34.0"),
					podOnNode("kube-apiserver-cp-2", "cp-2", "kube-apiserver", "registry.k8s.io/kube-apiserver:v1.34.0"),
					podOnNode("kube-controller-manager-cp-2", "cp-2", "kube-controller-manager", "registry.k8s.io/kube-controller-manager:v1.34.0"),
					podOnNode("kube-scheduler-cp-2", "cp-2", "kube-scheduler", "registry.k8s.io/kube-scheduler:v1.34.0"),
					staleCoreDNSPod,
				},
			})
		})
		mux.HandleFunc("/apis/apps/v1/namespaces/kube-system/daemonsets/kube-proxy", func(w http.ResponseWriter, _ *http.Request) {
			writeK8sNotFound(w, "kube-proxy")
		})
		mux.HandleFunc("/apis/apps/v1/namespaces/kube-system/deployments/coredns", func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(staleCoreDNS)
		})
		mux.HandleFunc("/apis/apps/v1/namespaces/kube-system/replicasets", func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(appsv1.ReplicaSetList{
				TypeMeta: metav1.TypeMeta{APIVersion: "apps/v1", Kind: "ReplicaSetList"},
				Items:    []appsv1.ReplicaSet{staleCoreDNSRS},
			})
		})
		mux.HandleFunc("/apis/authorization.k8s.io/v1/selfsubjectaccessreviews", func(w http.ResponseWriter, r *http.Request) {
			var review authzv1.SelfSubjectAccessReview
			_ = json.NewDecoder(r.Body).Decode(&review)
			// Deny Deployment patch so if allAtTarget did NOT skip, preflight fails cleanly!
			if review.Spec.ResourceAttributes != nil && review.Spec.ResourceAttributes.Resource == "deployments" && review.Spec.ResourceAttributes.Verb == "patch" {
				review.Status.Allowed = false
				review.Status.Reason = "missing coredns patch RBAC"
			} else {
				review.Status.Allowed = true
			}
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(review)
		})
		srv := httptest.NewUnstartedServer(mux)
		srv.TLS = &tls.Config{MinVersion: tls.VersionTLS13, Certificates: pki.srvTLS.Certificates}
		srv.StartTLS()
		defer srv.Close()

		factory := newLiveFactory(t, pki, &rest.Config{
			Host:            srv.URL,
			ContentType:     "application/json",
			TLSClientConfig: rest.TLSClientConfig{CAData: pki.caCertPEM},
		})
		cli, cleanup, err := factory.ForRole(ctx, talos.RoleAdmin, "jita:k8s-coredns-fastpath", time.Now().Add(time.Minute), []string{"10.0.0.1:50000", addr}, pki.caCertPEM)
		if err != nil {
			t.Fatal(err)
		}
		defer cleanup()

		// ControlPlaneEndpoint is cp-2 (127.0.0.1), while cpIPs[0] is cp-1 (10.0.0.1)!
		// Preflight MUST read bootstrap manifests from cpIPs[0] (10.0.0.1), NOT
		// ControlPlaneEndpoint, AND MUST NOT take the allAtTarget fast path because
		// CoreDNS is still at v1.11.3 instead of the bootstrap manifest's v1.12.0.
		_, _, err = cli.UpgradeK8s(ctx, UpgradeK8sRequest{
			ControlPlaneEndpoint: addr,
			AllowedEndpoints:     map[string]string{"cp-1": "10.0.0.1:50000", "cp-2": addr},
			ToVersion:            "v1.34.0",
			DryRun:               false,
			MaxMinorStep:         1,
		})
		if err == nil || !strings.Contains(err.Error(), "missing coredns patch RBAC") {
			t.Fatalf("expected allAtTarget fast path to be blocked by stale CoreDNS and reach SSAR preflight, got %v", err)
		}
		if manifestTargetNode != "10.0.0.1" {
			t.Fatalf("expected bootstrap manifest preflight to target cpIPs[0] (10.0.0.1), got %q", manifestTargetNode)
		}
	})

	t.Run("allAtTarget fails closed when bootstrap manifest declares missing CoreDNS Deployment", func(t *testing.T) {
		coreState := inmem.NewState()
		mf := talosk8sres.NewManifest(talosk8sres.ControlPlaneNamespaceName, "01-coredns")
		mf.TypedSpec().Items = []talosk8sres.SingleManifest{{
			Object: map[string]any{
				"apiVersion": "apps/v1",
				"kind":       "Deployment",
				"metadata":   map[string]any{"name": "coredns", "namespace": "kube-system"},
				"spec": map[string]any{
					"template": map[string]any{
						"spec": map[string]any{
							"containers": []any{
								map[string]any{"name": "coredns", "image": "registry.k8s.io/coredns/coredns:v1.12.0"},
							},
						},
					},
				},
			},
		}}
		if err := coreState.Create(ctx, mf); err != nil {
			t.Fatal(err)
		}
		svc := &fakeMachineServer{version: "v1.13.5"}
		addr := startFakeTalosServerWithCOSI(t, pki, svc, cosipbserver.NewState(coreState))

		kubeCfg, _ := startFakeK8sAPIServerWithSSAR(t,
			[]corev1.Node{k8sNodeWithIP("cp-1", "127.0.0.1", "v1.34.0", true)},
			[]corev1.Pod{
				cpPod("kube-apiserver-cp-1", "kube-apiserver", "registry.k8s.io/kube-apiserver:v1.34.0"),
				cpPod("kube-controller-manager-cp-1", "kube-controller-manager", "registry.k8s.io/kube-controller-manager:v1.34.0"),
				cpPod("kube-scheduler-cp-1", "kube-scheduler", "registry.k8s.io/kube-scheduler:v1.34.0"),
			},
			nil,
		)
		factory := newLiveFactory(t, pki, kubeCfg)
		cli, cleanup, err := factory.ForRole(ctx, talos.RoleAdmin, "jita:k8s-missing-coredns", time.Now().Add(time.Minute), []string{addr}, pki.caCertPEM)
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
		if err == nil || !strings.Contains(err.Error(), "kube-system/coredns Deployment not found") {
			t.Fatalf("expected missing manifest-declared CoreDNS Deployment to fail closed on allAtTarget, got %v", err)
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
			"/cosi.resource.State/List",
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
			name: "Running service with unknown/unhealthy health fails closed",
			resp: &machine.ServiceListResponse{
				Messages: []*machine.ServiceList{{
					Services: []*machine.ServiceInfo{
						{Id: "etcd", State: "Running", Health: &machine.ServiceHealth{Unknown: true, Healthy: false}},
					},
				}},
			},
			wantErr: "etcd (Running)",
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
			if tc.wantErr == "" {
				if err != nil {
					t.Fatalf("unexpected error: %v", err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("expected error containing %q, got %v", tc.wantErr, err)
			}
		})
	}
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
	cleanCPPods := []corev1.Pod{
		cpPod("kube-apiserver-cp-1", "kube-apiserver", "registry.k8s.io/kube-apiserver:v1.34.0"),
		cpPod("kube-controller-manager-cp-1", "kube-controller-manager", "registry.k8s.io/kube-controller-manager:v1.34.0"),
		cpPod("kube-scheduler-cp-1", "kube-scheduler", "registry.k8s.io/kube-scheduler:v1.34.0"),
	}

	dsUID := types.UID("kube-proxy-ds-uid")
	makeProxyDS := func(img string) *appsv1.DaemonSet {
		return &appsv1.DaemonSet{
			ObjectMeta: metav1.ObjectMeta{Name: "kube-proxy", Namespace: "kube-system", UID: dsUID, Generation: 1},
			Spec: appsv1.DaemonSetSpec{
				Selector: &metav1.LabelSelector{MatchLabels: map[string]string{"k8s-app": "kube-proxy"}},
				Template: corev1.PodTemplateSpec{
					ObjectMeta: metav1.ObjectMeta{Labels: map[string]string{"k8s-app": "kube-proxy"}},
					Spec: corev1.PodSpec{
						Containers: []corev1.Container{{Name: "kube-proxy", Image: img}},
					},
				},
			},
			Status: appsv1.DaemonSetStatus{
				ObservedGeneration:     1,
				DesiredNumberScheduled: 1,
				UpdatedNumberScheduled: 1,
				NumberReady:            1,
			},
		}
	}
	makeProxyPod := func(img string) corev1.Pod {
		p := cpPod("kube-proxy-abc", "kube-proxy", img)
		p.Labels = map[string]string{"k8s-app": "kube-proxy"}
		isCtrl := true
		p.OwnerReferences = []metav1.OwnerReference{{
			APIVersion: "apps/v1",
			Kind:       "DaemonSet",
			Name:       "kube-proxy",
			UID:        dsUID,
			Controller: &isCtrl,
		}}
		return p
	}

	proxyDSDigest := makeProxyDS("registry.k8s.io/kube-proxy:v1.34.0" + digest)
	proxyPodDigest := makeProxyPod("registry.k8s.io/kube-proxy:v1.34.0" + digest)
	allowed := map[string]string{"cp-1": "127.0.0.1:50000"}
	targetVer, err := talos.ParseSemver("v1.34.0")
	if err != nil {
		t.Fatal(err)
	}

	// 1. Preflight inspection (requireConverged=false) still parses digest-pinned
	// versions so existing clusters can be upgraded, but marks converged=false.
	csDigestAll := k8sfake.NewClientset(&cpNode, &cpPods[0], &cpPods[1], &cpPods[2], proxyDSDigest, &proxyPodDigest)
	pinned, _, err := inspectClusterNodesForUpgradeK8s(ctx, csDigestAll, allowed)
	if err != nil {
		t.Fatalf("inspectClusterNodes: %v", err)
	}
	versions, _, converged, err := inspectEnabledComponents(ctx, csDigestAll, pinned, pinnedAddons{expectKubeProxy: true}, false)
	if err != nil {
		t.Fatalf("preflight inspectEnabledComponents rejected digest-pinned images: %v", err)
	}
	if len(versions) == 0 {
		t.Fatal("expected parsed versions during preflight")
	}
	if converged {
		t.Fatal("expected converged=false for digest-pinned component images")
	}

	// 2. Post-rollout verifyK8sConverged rejects digest-pinned control-plane
	// static pods even when their tag matches targetVer.
	if err := verifyK8sConverged(ctx, k8sfake.NewClientset(&cpNode, &cpPods[0], &cpPods[1], &cpPods[2]), allowed, nil, targetVer, pinnedAddons{}); err == nil || !strings.Contains(err.Error(), "digest-pinned") {
		t.Fatalf("expected verifyK8sConverged to reject digest-pinned control-plane pod, got %v", err)
	}

	// 3. Post-rollout verifyK8sConverged rejects digest-pinned kube-proxy pod or
	// DaemonSet even when control-plane pods are clean.
	if err := verifyK8sConverged(ctx, k8sfake.NewClientset(&cpNode, &cleanCPPods[0], &cleanCPPods[1], &cleanCPPods[2], proxyDSDigest, &proxyPodDigest), allowed, nil, targetVer, pinnedAddons{expectKubeProxy: true}); err == nil || !strings.Contains(err.Error(), "digest-pinned") {
		t.Fatalf("expected verifyK8sConverged to reject digest-pinned kube-proxy, got %v", err)
	}
	proxyPodClean := makeProxyPod("registry.k8s.io/kube-proxy:v1.34.0")
	if err := verifyK8sConverged(ctx, k8sfake.NewClientset(&cpNode, &cleanCPPods[0], &cleanCPPods[1], &cleanCPPods[2], proxyDSDigest, &proxyPodClean), allowed, nil, targetVer, pinnedAddons{expectKubeProxy: true}); err == nil || !strings.Contains(err.Error(), "digest-pinned") {
		t.Fatalf("expected verifyK8sConverged to reject digest-pinned kube-proxy DaemonSet, got %v", err)
	}

	// 4. End-to-end UpgradeK8s dry-run with digest-pinned component images at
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

func TestRPCGuardApplyConfigurationNoRebootAndCOSIAllowlist(t *testing.T) {
	pki := newTestPKI(t)
	srv := &fakeMachineServer{
		version: "v1.11.0",
	}
	addr := startFakeTalosServerWithCOSI(t, pki, srv, cosipbserver.NewState(inmem.NewState()))
	ctx := context.Background()

	factory := newLiveFactory(t, pki, nil)
	cli, cleanup, err := factory.ForRole(ctx, talos.RoleAdmin, "jita:rr5-admin", time.Now().Add(time.Minute), []string{addr}, pki.caCertPEM)
	if err != nil {
		t.Fatal(err)
	}
	defer cleanup()
	lc := cli.(*liveClient)
	nodeCtx := talosclient.WithNode(ctx, talos.EndpointHost(addr))

	t.Run("ApplyConfiguration enforces NO_REBOOT mode", func(t *testing.T) {
		var mutateCalls int
		lc.guard.setUpgradeK8sMutation(true, func(context.Context) error {
			mutateCalls++
			return nil
		})
		defer lc.guard.setUpgradeK8sMutation(false, nil)

		disallowedModes := []machine.ApplyConfigurationRequest_Mode{
			machine.ApplyConfigurationRequest_REBOOT, //nolint:staticcheck // explicitly verify deprecated REBOOT mode is rejected
			machine.ApplyConfigurationRequest_AUTO,
			machine.ApplyConfigurationRequest_STAGED,
			machine.ApplyConfigurationRequest_TRY,
		}
		for _, mode := range disallowedModes {
			_, err := lc.raw.ApplyConfiguration(nodeCtx, &machine.ApplyConfigurationRequest{Mode: mode})
			if err == nil || !strings.Contains(err.Error(), "NO_REBOOT") {
				t.Fatalf("expected mode %s to be rejected, got %v", mode, err)
			}
		}
		if mutateCalls != 0 {
			t.Fatalf("expected onMutate not to run for forbidden ApplyConfiguration modes, got %d calls", mutateCalls)
		}

		// NO_REBOOT passes the guard (the fake server returns Unimplemented, not a guard error).
		_, err := lc.raw.ApplyConfiguration(nodeCtx, &machine.ApplyConfigurationRequest{
			Mode: machine.ApplyConfigurationRequest_NO_REBOOT,
		})
		if err != nil && strings.Contains(err.Error(), "guardrails") {
			t.Fatalf("expected NO_REBOOT to pass rpcGuard, got %v", err)
		}
		if mutateCalls != 1 {
			t.Fatalf("expected onMutate to run once for NO_REBOOT, got %d calls", mutateCalls)
		}
	})

	t.Run("admin UpgradeK8s COSI Get/List/Watch allowlist rejects unapproved resources", func(t *testing.T) {
		lc.guard.setUpgradeK8sMutation(true, func(context.Context) error { return nil })
		defer lc.guard.setUpgradeK8sMutation(false, nil)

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

		// Forbidden COSI List resources must be rejected by guardedClientStream.SendMsg.
		for _, tc := range []cosiResourceKey{
			{"secrets", "OSRoot.secrets.talos.dev"},
			{taloscfg.NamespaceName, taloscfg.MachineConfigType},
		} {
			_, err := cosiClient.List(nodeCtx, &cosiapi.ListRequest{
				Namespace: tc.namespace,
				Type:      tc.resourceType,
			})
			if err == nil || !strings.Contains(err.Error(), "guardrails") {
				t.Fatalf("expected COSI List %s/%s to be rejected by guardrails, got %v", tc.namespace, tc.resourceType, err)
			}
		}

		// Allowed COSI List resource passes the guard.
		listStream, err := cosiClient.List(nodeCtx, &cosiapi.ListRequest{
			Namespace: talosk8sres.ControlPlaneNamespaceName,
			Type:      talosk8sres.ManifestType,
		})
		if err != nil {
			t.Fatalf("expected COSI List Manifests to pass guardrails, got %v", err)
		}
		_, _ = listStream.Recv()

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
