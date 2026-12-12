package upgrade

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"errors"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/siderolabs/talos/pkg/machinery/api/common"
	"github.com/siderolabs/talos/pkg/machinery/api/machine"
	talosclient "github.com/siderolabs/talos/pkg/machinery/client"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/peer"
	"google.golang.org/protobuf/types/known/emptypb"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/rest"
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
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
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

	mu            sync.Mutex
	version       string
	perNode       map[string]fakeNodeEtcd
	members       []*machine.EtcdMember
	statusMember  uint64
	statusLeader  uint64
	statusLearner bool
	calledMethods []string
	lastClientOrg []string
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

func (s *fakeMachineServer) Version(ctx context.Context, _ *emptypb.Empty) (*machine.VersionResponse, error) {
	s.record(ctx, "Version")
	return &machine.VersionResponse{
		Messages: []*machine.Version{{
			Version: &machine.VersionInfo{Tag: s.version},
		}},
	}, nil
}

func (s *fakeMachineServer) EtcdMemberList(ctx context.Context, _ *machine.EtcdMemberListRequest) (*machine.EtcdMemberListResponse, error) {
	s.record(ctx, "EtcdMemberList")
	cfg := s.etcdFor(ctx)
	return &machine.EtcdMemberListResponse{
		Messages: []*machine.EtcdMembers{{Members: cfg.members}},
	}, nil
}

func (s *fakeMachineServer) EtcdStatus(ctx context.Context, _ *emptypb.Empty) (*machine.EtcdStatusResponse, error) {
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

func (s *fakeMachineServer) ApplyConfiguration(ctx context.Context, _ *machine.ApplyConfigurationRequest) (*machine.ApplyConfigurationResponse, error) {
	s.record(ctx, "ApplyConfiguration")
	return &machine.ApplyConfigurationResponse{}, nil
}

func (s *fakeMachineServer) ImagePull(ctx context.Context, _ *machine.ImagePullRequest) (*machine.ImagePullResponse, error) {
	s.record(ctx, "ImagePull")
	return &machine.ImagePullResponse{}, nil
}

func (s *fakeMachineServer) Kubeconfig(_ *emptypb.Empty, _ grpc.ServerStreamingServer[common.Data]) error {
	s.mu.Lock()
	s.calledMethods = append(s.calledMethods, "Kubeconfig")
	s.mu.Unlock()
	return nil
}

func startFakeTalosServer(t *testing.T, pki testPKI, svc *fakeMachineServer) string {
	t.Helper()
	lis, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	srv := grpc.NewServer(grpc.Creds(credentials.NewTLS(pki.srvTLS)))
	machine.RegisterMachineServiceServer(srv, svc)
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
	nodeCtx := talosclient.WithNode(ctx, endpointHost(addr))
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
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return &rest.Config{Host: srv.URL}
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
		Spec:       corev1.PodSpec{Containers: []corev1.Container{{Name: containerName, Image: image}}},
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
		nodeCtx := talosclient.WithNode(ctx, endpointHost(addr))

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
		if _, err := lc.raw.ApplyConfiguration(nodeCtx, &machine.ApplyConfigurationRequest{}); err == nil || !strings.Contains(err.Error(), "revoked before mutation") {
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
