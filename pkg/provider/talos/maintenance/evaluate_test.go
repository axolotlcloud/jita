package maintenance

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	appsv1 "k8s.io/api/apps/v1"
	certificatesv1 "k8s.io/api/certificates/v1"
	corev1 "k8s.io/api/core/v1"
	discoveryv1 "k8s.io/api/discovery/v1"
	policyv1 "k8s.io/api/policy/v1"
	storagev1 "k8s.io/api/storage/v1"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/apimachinery/pkg/util/intstr"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"

	"github.com/axolotlcloud/jita/api/v1alpha1"
)

var testNow = time.Date(2026, 12, 21, 12, 0, 0, 0, time.UTC)

type fakeProm struct {
	samples map[string][]Sample
	errs    map[string]error
	queries []string
}

func (f *fakeProm) Query(_ context.Context, q string) ([]Sample, error) {
	f.queries = append(f.queries, q)
	if err, ok := f.errs[q]; ok {
		return nil, err
	}
	s, ok := f.samples[q]
	if !ok {
		return nil, fmt.Errorf("unexpected query %q", q)
	}
	return s, nil
}

type fakeTalos struct {
	all, survivors EtcdObservation
	alarms         []string
	alarmsErr      error
	etcdErr        error
	servicesErr    error
}

func (f *fakeTalos) Etcd(_ context.Context, endpoints []string) (EtcdObservation, error) {
	if f.etcdErr != nil {
		return EtcdObservation{}, f.etcdErr
	}
	if len(endpoints) == 2 {
		return f.survivors, nil
	}
	return f.all, nil
}

func (f *fakeTalos) EtcdAlarms(context.Context, []string) ([]string, error) {
	return f.alarms, f.alarmsErr
}

func (f *fakeTalos) NodeVersion(context.Context, string) (string, error) { return "v1.11.5", nil }

func (f *fakeTalos) ServicesHealthy(context.Context, string) error { return f.servicesErr }

type fakeLogs struct{ err error }

func (f *fakeLogs) Probe(context.Context, string, string, string) error { return f.err }

type fakeHTTP struct{ code int }

func (f *fakeHTTP) Get(context.Context, string) (int, error) { return f.code, nil }

var crdKinds = []schema.GroupVersionKind{
	gvkCephCluster, gvkCephBlockPool, gvkCephObjStore, gvkCephFilesystem, gvkCNPGCluster, gvkArgoApp, gvkVMI,
	gvkBGPNodeConfigs[0],
}

func testScheme(t *testing.T) *runtime.Scheme {
	t.Helper()
	s := runtime.NewScheme()
	for _, add := range []func(*runtime.Scheme) error{
		corev1.AddToScheme, appsv1.AddToScheme, policyv1.AddToScheme, certificatesv1.AddToScheme,
		discoveryv1.AddToScheme, storagev1.AddToScheme,
	} {
		if err := add(s); err != nil {
			t.Fatal(err)
		}
	}
	for _, gvk := range crdKinds {
		s.AddKnownTypeWithName(gvk, &unstructured.Unstructured{})
		s.AddKnownTypeWithName(gvk.GroupVersion().WithKind(gvk.Kind+"List"), &unstructured.UnstructuredList{})
	}
	return s
}

func testConfig() Config {
	c := Config{
		Prometheus:         &PrometheusSource{},
		MinMemAvailableGiB: 15,
		Ceph: &CephConfig{
			OSDs:           map[string][]int{"cp-1": {0, 1}, "cp-2": {2, 3}, "cp-3": {4, 5}},
			Mons:           map[string]string{"a": "cp-1", "b": "cp-2", "c": "cp-3"},
			MaxUsedPercent: 70,
		},
		CNPG:            &CNPGConfig{},
		ArgoCD:          &ArgoCDConfig{},
		Mesh:            &MeshConfig{},
		BGP:             &BGPConfig{AdvertisedRoutesPerNode: 5},
		Workloads:       []Workload{{Namespace: "kube-system", Kind: WorkloadDeployment, Name: "coredns", MinAvailableDuringWindow: 1}},
		Webhooks:        []ObjectRef{{Namespace: "cert-manager", Name: "cert-manager-webhook"}},
		NodeAgents:      []ObjectRef{{Namespace: "kube-system", Name: "cilium"}},
		LiveMigrateVMIs: []ObjectRef{{Namespace: "devbox", Name: "devbox"}},
		HTTPProbes:      []HTTPProbe{{Name: "rgw", URL: "http://rgw.rook-ceph.svc/"}},
	}
	if err := c.Validate(); err != nil {
		panic(err)
	}
	return c
}

func healthyProm() *fakeProm {
	osd := func(id int, v float64) Sample {
		return Sample{Labels: map[string]string{"ceph_daemon": fmt.Sprintf("osd.%d", id)}, Value: v}
	}
	hosts := map[int]string{0: "cp-1", 1: "cp-1", 2: "cp-2", 3: "cp-2", 4: "cp-3", 5: "cp-3"}
	var up, in, md []Sample
	for id := 0; id < 6; id++ {
		up = append(up, osd(id, 1))
		in = append(in, osd(id, 1))
		md = append(md, Sample{Labels: map[string]string{"ceph_daemon": fmt.Sprintf("osd.%d", id), "hostname": hosts[id]}, Value: 1})
	}
	mon := func(n string, v float64) Sample {
		return Sample{Labels: map[string]string{"ceph_daemon": "mon." + n}, Value: v}
	}
	mem := func(n string, gib float64) Sample {
		return Sample{Labels: map[string]string{"instance": n}, Value: gib * bytesPerGiB}
	}
	memAge := func(n string) Sample { return Sample{Labels: map[string]string{"instance": n}, Value: 10} }
	return &fakeProm{samples: map[string][]Sample{
		"min(time() - timestamp(ceph_health_status))": {{Value: 12}},
		"max(ceph_health_status)":                     {{Value: 0}},
		"ceph_health_detail == 1":                     nil,
		"ceph_osd_up":                                 up,
		"ceph_osd_in":                                 in,
		"ceph_osd_metadata":                           md,
		"ceph_mon_quorum_status":                      {mon("a", 1), mon("b", 1), mon("c", 1)},
		"sum(ceph_pg_total)":                          {{Value: 129}},
		"sum(ceph_pg_active)":                         {{Value: 129}},
		"sum(ceph_pg_clean)":                          {{Value: 129}},
		"sum(ceph_cluster_total_used_bytes) / sum(ceph_cluster_total_bytes) * 100": {{Value: 41}},
		"node_memory_MemAvailable_bytes":                                           {mem("cp-1", 40), mem("cp-2", 40), mem("cp-3", 40)},
		"time() - timestamp(node_memory_MemAvailable_bytes)":                       {memAge("cp-1"), memAge("cp-2"), memAge("cp-3")},
	}, errs: map[string]error{}}
}

func node(name, ip string) *corev1.Node {
	return &corev1.Node{
		ObjectMeta: metav1.ObjectMeta{Name: name, UID: types.UID("uid-" + name)},
		Status: corev1.NodeStatus{
			Addresses:  []corev1.NodeAddress{{Type: corev1.NodeInternalIP, Address: ip}},
			Conditions: []corev1.NodeCondition{{Type: corev1.NodeReady, Status: corev1.ConditionTrue}},
			NodeInfo:   corev1.NodeSystemInfo{KubeletVersion: "v1.33.2", OSImage: "Talos (v1.11.5)"},
		},
	}
}

func readyPod(ns, name, nodeName string, lbls map[string]string, owner *metav1.OwnerReference) *corev1.Pod {
	p := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{Namespace: ns, Name: name, Labels: lbls,
			CreationTimestamp: metav1.NewTime(testNow.Add(-time.Hour))},
		Spec: corev1.PodSpec{NodeName: nodeName, Containers: []corev1.Container{{Name: "main"}}},
		Status: corev1.PodStatus{
			Phase:      corev1.PodRunning,
			Conditions: []corev1.PodCondition{{Type: corev1.PodReady, Status: corev1.ConditionTrue}},
		},
	}
	if owner != nil {
		p.OwnerReferences = []metav1.OwnerReference{*owner}
	}
	return p
}

func ctrlOwner(kind, name string) *metav1.OwnerReference {
	yes := true
	return &metav1.OwnerReference{APIVersion: "apps/v1", Kind: kind, Name: name, UID: types.UID(name), Controller: &yes}
}

func readyDaemonSet(ns, name string) *appsv1.DaemonSet {
	return &appsv1.DaemonSet{
		ObjectMeta: metav1.ObjectMeta{Namespace: ns, Name: name, Generation: 1},
		Status: appsv1.DaemonSetStatus{ObservedGeneration: 1, DesiredNumberScheduled: 3, NumberReady: 3,
			UpdatedNumberScheduled: 3},
	}
}

func uobj(gvk schema.GroupVersionKind, ns, name string, content map[string]any) *unstructured.Unstructured {
	u := &unstructured.Unstructured{Object: content}
	u.SetGroupVersionKind(gvk)
	u.SetNamespace(ns)
	u.SetName(name)
	return u
}

func cond(t, s string) map[string]any { return map[string]any{"type": t, "status": s} }

func bgpConfig(name string) *unstructured.Unstructured {
	return uobj(gvkBGPNodeConfigs[0], "", name, map[string]any{
		"status": map[string]any{"bgpInstances": []any{map[string]any{"peers": []any{map[string]any{
			"name": "router", "peeringState": "established",
			"families": []any{map[string]any{"advertised": int64(5)}},
		}}}}},
	})
}

func endpointSlice(ns, svc string, ready bool) *discoveryv1.EndpointSlice {
	return &discoveryv1.EndpointSlice{
		ObjectMeta: metav1.ObjectMeta{Namespace: ns, Name: svc + "-abc",
			Labels: map[string]string{discoveryv1.LabelServiceName: svc}},
		AddressType: discoveryv1.AddressTypeIPv4,
		Endpoints:   []discoveryv1.Endpoint{{Addresses: []string{"10.1.0.1"}, Conditions: discoveryv1.EndpointConditions{Ready: &ready}}},
	}
}

func healthyObjects() []client.Object {
	two := int32(2)
	one := intstr.FromInt32(1)
	mirror := func(nodeName string) *corev1.Pod {
		p := readyPod("kube-system", "kube-apiserver-"+nodeName, nodeName, map[string]string{"k8s-app": "kube-apiserver"}, nil)
		p.Annotations = map[string]string{corev1.MirrorPodAnnotationKey: "x"}
		return p
	}
	objs := []client.Object{
		node("cp-1", "10.0.0.1"), node("cp-2", "10.0.0.2"), node("cp-3", "10.0.0.3"),
		&corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "app", Labels: map[string]string{"istio.io/dataplane-mode": "ambient"}}},
		&corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "kube-system"}},
		readyDaemonSet("kube-system", "cilium"),
		readyDaemonSet("istio-system", "istio-cni-node"),
		readyDaemonSet("istio-system", "ztunnel"),
		&appsv1.Deployment{
			ObjectMeta: metav1.ObjectMeta{Namespace: "kube-system", Name: "coredns", Generation: 1},
			Spec:       appsv1.DeploymentSpec{Replicas: &two},
			Status:     appsv1.DeploymentStatus{ObservedGeneration: 1, ReadyReplicas: 2, UpdatedReplicas: 2, AvailableReplicas: 2},
		},
		&policyv1.PodDisruptionBudget{
			ObjectMeta: metav1.ObjectMeta{Namespace: "rook-ceph", Name: "rook-ceph-osd"},
			Status:     policyv1.PodDisruptionBudgetStatus{DisruptionsAllowed: 1},
		},
		&policyv1.PodDisruptionBudget{
			ObjectMeta: metav1.ObjectMeta{Namespace: "app", Name: "web"},
			Spec:       policyv1.PodDisruptionBudgetSpec{MaxUnavailable: &one, Selector: &metav1.LabelSelector{MatchLabels: map[string]string{"app": "web"}}},
			Status:     policyv1.PodDisruptionBudgetStatus{DisruptionsAllowed: 1},
		},
		&certificatesv1.CertificateSigningRequest{
			ObjectMeta: metav1.ObjectMeta{Name: "csr-old"},
			Spec:       certificatesv1.CertificateSigningRequestSpec{Username: "system:node:cp-2", SignerName: "kubernetes.io/kubelet-serving"},
			Status: certificatesv1.CertificateSigningRequestStatus{Conditions: []certificatesv1.CertificateSigningRequestCondition{
				{Type: certificatesv1.CertificateApproved, Status: corev1.ConditionTrue},
			}},
		},
		endpointSlice("cert-manager", "cert-manager-webhook", true),
		endpointSlice("db", "postgres-rw", true),
		uobj(gvkCephCluster, "rook-ceph", "rook-ceph", map[string]any{"status": map[string]any{"ceph": map[string]any{
			"health": "HEALTH_OK", "lastChecked": testNow.Add(-time.Minute).Format(time.RFC3339),
		}}}),
		uobj(gvkCephBlockPool, "rook-ceph", "replicapool", map[string]any{"spec": map[string]any{
			"failureDomain": "host", "replicated": map[string]any{"size": int64(3)},
		}}),
		uobj(gvkCNPGCluster, "db", "postgres", map[string]any{
			"spec": map[string]any{"instances": int64(1)},
			"status": map[string]any{
				"phase": "Cluster in healthy state", "readyInstances": int64(1),
				"lastSuccessfulBackup": testNow.Add(-6 * time.Hour).Format(time.RFC3339),
				"conditions":           []any{cond("ContinuousArchiving", "True")},
			},
		}),
		uobj(gvkArgoApp, "argocd", "core", map[string]any{"status": map[string]any{
			"sync": map[string]any{"status": "Synced"}, "health": map[string]any{"status": "Healthy"},
		}}),
		uobj(gvkVMI, "devbox", "devbox", map[string]any{
			"spec": map[string]any{"evictionStrategy": "LiveMigrate"},
			"status": map[string]any{"phase": "Running", "nodeName": "cp-1", "conditions": []any{
				cond("Ready", "True"), cond("AgentConnected", "True"), cond("LiveMigratable", "True"),
			}},
		}),
		bgpConfig("cp-1"), bgpConfig("cp-2"), bgpConfig("cp-3"),
		// A workload on the target with a PDB that allows a disruption.
		readyPod("app", "web-1", "cp-2", map[string]string{"app": "web"}, ctrlOwner("ReplicaSet", "web-abc")),
		// The singleton CNPG primary lives on cp-1, not the target.
		readyPod("db", "postgres-1", "cp-1", map[string]string{"cnpg.io/cluster": "postgres", "cnpg.io/instanceRole": "primary"},
			&metav1.OwnerReference{APIVersion: "postgresql.cnpg.io/v1", Kind: "Cluster", Name: "postgres", UID: "pg"}),
		readyPod("rook-ceph", "rook-ceph-osd-2-x", "cp-2", map[string]string{"app": "rook-ceph-osd"}, ctrlOwner("ReplicaSet", "osd-2")),
	}
	for _, n := range []string{"cp-1", "cp-2", "cp-3"} {
		objs = append(objs,
			mirror(n),
			readyPod("kube-system", "cilium-"+n, n, nil, ctrlOwner("DaemonSet", "cilium")),
			readyPod("istio-system", "istio-cni-node-"+n, n, nil, ctrlOwner("DaemonSet", "istio-cni-node")),
			readyPod("istio-system", "ztunnel-"+n, n, nil, ctrlOwner("DaemonSet", "ztunnel")),
		)
	}
	for _, o := range objs {
		if p, ok := o.(*corev1.Pod); ok && p.Namespace == "app" {
			p.Annotations = map[string]string{"ambient.istio.io/redirection": "enabled"}
		}
	}
	return objs
}

type fixture struct {
	cfg     Config
	objs    []client.Object
	prom    *fakeProm
	talos   *fakeTalos
	logs    *fakeLogs
	http    *fakeHTTP
	listErr map[string]error // by unstructured list kind
}

func newFixture() *fixture {
	all := []string{"cp-1", "cp-2", "cp-3"}
	return &fixture{
		cfg:  testConfig(),
		objs: healthyObjects(),
		prom: healthyProm(),
		talos: &fakeTalos{
			all:       EtcdObservation{Members: 3, HealthyMembers: 3, VoterHostnames: all, HealthyHostnames: all},
			survivors: EtcdObservation{Members: 3, HealthyMembers: 2, VoterHostnames: all, HealthyHostnames: []string{"cp-1", "cp-3"}},
		},
		logs:    &fakeLogs{},
		http:    &fakeHTTP{code: 200},
		listErr: map[string]error{},
	}
}

func (f *fixture) run(t *testing.T) *v1alpha1.TalosMaintenanceStatus {
	t.Helper()
	kube := fake.NewClientBuilder().WithScheme(testScheme(t)).WithObjects(f.objs...).
		WithInterceptorFuncs(interceptor.Funcs{
			List: func(ctx context.Context, c client.WithWatch, list client.ObjectList, opts ...client.ListOption) error {
				if ul, ok := list.(*unstructured.UnstructuredList); ok {
					if err, ok := f.listErr[ul.GetKind()]; ok {
						return err
					}
				}
				return c.List(ctx, list, opts...)
			},
		}).Build()
	return Evaluate(context.Background(), f.cfg, Sources{
		Kube: kube, Prom: f.prom, Talos: f.talos, Logs: f.logs, HTTP: f.http,
		Now: func() time.Time { return testNow },
	}, Target{
		Name: "cp-2", Endpoint: "10.0.0.2:50000", IP: "10.0.0.2",
		EtcdEndpoints: map[string]string{"cp-1": "10.0.0.1:50000", "cp-2": "10.0.0.2:50000", "cp-3": "10.0.0.3:50000"},
	})
}

func predicate(t *testing.T, st *v1alpha1.TalosMaintenanceStatus, name v1alpha1.TalosMaintenancePredicateName) v1alpha1.TalosMaintenancePredicate {
	t.Helper()
	for _, p := range st.Predicates {
		if p.Name == name {
			return p
		}
	}
	t.Fatalf("predicate %s missing", name)
	return v1alpha1.TalosMaintenancePredicate{}
}

func gateOf(t *testing.T, st *v1alpha1.TalosMaintenanceStatus, pred v1alpha1.TalosMaintenancePredicateName, name string) v1alpha1.TalosMaintenanceGate {
	t.Helper()
	for _, g := range predicate(t, st, pred).Gates {
		if g.Name == name {
			return g
		}
	}
	t.Fatalf("gate %s/%s missing", pred, name)
	return v1alpha1.TalosMaintenanceGate{}
}

func failingGates(p v1alpha1.TalosMaintenancePredicate) []string {
	var out []string
	for _, g := range p.Gates {
		if g.Blocking && g.Result != v1alpha1.TalosGatePass {
			out = append(out, fmt.Sprintf("%s=%s(%s)", g.Name, g.Result, g.Message))
		}
	}
	return out
}

func expectGate(t *testing.T, st *v1alpha1.TalosMaintenanceStatus, pred v1alpha1.TalosMaintenancePredicateName, name string,
	want v1alpha1.TalosMaintenanceGateResult, msgContains string) {
	t.Helper()
	g := gateOf(t, st, pred, name)
	if g.Result != want || !strings.Contains(g.Message, msgContains) {
		t.Fatalf("gate %s/%s = %s %q, want %s containing %q", pred, name, g.Result, g.Message, want, msgContains)
	}
	if want != v1alpha1.TalosGatePass && g.Blocking && predicate(t, st, pred).Passed {
		t.Fatalf("predicate %s passed although blocking gate %s is %s", pred, name, g.Result)
	}
}

const (
	pre     = v1alpha1.TalosMaintenancePreDisruption
	window  = v1alpha1.TalosMaintenanceWindow
	safe    = v1alpha1.TalosMaintenanceSafeToUncordon
	restore = v1alpha1.TalosMaintenanceRestored
)

func TestEvaluateHealthyClusterPassesEveryPredicate(t *testing.T) {
	f := newFixture()
	st := f.run(t)
	for _, p := range st.Predicates {
		if !p.Passed {
			t.Errorf("%s failed: %v", p.Name, failingGates(p))
		}
	}
	if st.KubeNodeName != "cp-2" || st.KubeNodeUID != "uid-cp-2" || st.KubeNodeIP != "10.0.0.2" {
		t.Fatalf("target identity = %s %s %s", st.KubeNodeName, st.KubeNodeUID, st.KubeNodeIP)
	}
	if st.Pods == nil || st.Pods.Workloads != 1 || st.Pods.Rook != 1 || st.Pods.DaemonSets != 3 || st.Pods.Mirror != 1 {
		t.Fatalf("pod summary = %+v", st.Pods)
	}
	// Gates without a read-only source or without a dispatch never pass.
	expectGate(t, st, pre, "ceph-balancer", v1alpha1.TalosGateUnknown, "no read-only source")
	if g := gateOf(t, st, pre, "ceph-balancer"); g.Blocking {
		t.Fatal("ceph-balancer must be advisory in phase 1a")
	}
	expectGate(t, st, safe, "boot-proof", v1alpha1.TalosGateSkipped, "no reboot was dispatched")
	if g := gateOf(t, st, safe, "boot-proof"); g.Blocking {
		t.Fatal("a skipped gate must not be blocking")
	}
	if !strings.HasPrefix(Summary(st), "maintenance check for cp-2: PreDisruption=pass Window=pass SafeToUncordon=pass Restored=pass") {
		t.Fatalf("summary = %q", Summary(st))
	}
}

func TestEvaluatePrometheusFreshnessAndErrorsAreUnknown(t *testing.T) {
	t.Run("stale", func(t *testing.T) {
		f := newFixture()
		f.prom.samples["min(time() - timestamp(ceph_health_status))"] = []Sample{{Value: 300}}
		st := f.run(t)
		for _, g := range []string{"ceph-health", "ceph-osds", "ceph-mons", "ceph-pgs-clean", "ceph-flags"} {
			expectGate(t, st, pre, g, v1alpha1.TalosGateUnknown, "300s old")
		}
		expectGate(t, st, window, "ceph-pgs-active", v1alpha1.TalosGateUnknown, "300s old")
	})
	t.Run("no samples", func(t *testing.T) {
		f := newFixture()
		f.prom.samples["min(time() - timestamp(ceph_health_status))"] = nil
		st := f.run(t)
		expectGate(t, st, pre, "ceph-health", v1alpha1.TalosGateUnknown, "returned 0 samples")
	})
	t.Run("query error", func(t *testing.T) {
		f := newFixture()
		f.prom.errs["ceph_osd_up"] = errors.New("proxy: 503")
		st := f.run(t)
		expectGate(t, st, pre, "ceph-osds", v1alpha1.TalosGateUnknown, "503")
		expectGate(t, st, window, "ceph-osds-window", v1alpha1.TalosGateUnknown, "503")
	})
	t.Run("stale memory", func(t *testing.T) {
		f := newFixture()
		f.prom.samples["time() - timestamp(node_memory_MemAvailable_bytes)"] = []Sample{
			{Labels: map[string]string{"instance": "cp-1"}, Value: 10},
			{Labels: map[string]string{"instance": "cp-3"}, Value: 900},
		}
		expectGate(t, f.run(t), pre, "memory", v1alpha1.TalosGateUnknown, "cp-3 is stale")
	})
}

func TestEvaluateUnservedAPIsAreUnknownNotClear(t *testing.T) {
	f := newFixture()
	noMatch := &meta.NoKindMatchError{GroupKind: schema.GroupKind{Group: "x", Kind: "y"}}
	f.listErr["ClusterList"] = noMatch
	f.listErr["ApplicationList"] = noMatch
	f.listErr["CephClusterList"] = noMatch
	st := f.run(t)
	expectGate(t, st, pre, "cnpg", v1alpha1.TalosGateUnknown, "not served")
	expectGate(t, st, pre, "argocd-health", v1alpha1.TalosGateUnknown, "not served")
	expectGate(t, st, pre, "ceph-cluster-status", v1alpha1.TalosGateUnknown, "not served")
	expectGate(t, st, window, "cnpg-rw-endpoints", v1alpha1.TalosGateUnknown, "not served")
}

func setOSD(f *fixture, id int, up, in float64) {
	set := func(q string, v float64) {
		for i := range f.prom.samples[q] {
			if f.prom.samples[q][i].Labels["ceph_daemon"] == fmt.Sprintf("osd.%d", id) {
				f.prom.samples[q][i].Value = v
			}
		}
	}
	set("ceph_osd_up", up)
	set("ceph_osd_in", in)
}

func TestEvaluateCephWindowUsesIdentities(t *testing.T) {
	t.Run("target host OSDs down", func(t *testing.T) {
		f := newFixture()
		setOSD(f, 2, 0, 1)
		setOSD(f, 3, 0, 1)
		st := f.run(t)
		expectGate(t, st, pre, "ceph-osds", v1alpha1.TalosGateFail, "osd.2 up=0")
		expectGate(t, st, window, "ceph-osds-window", v1alpha1.TalosGatePass, "2 of them down")
	})
	t.Run("survivor OSD down", func(t *testing.T) {
		f := newFixture()
		setOSD(f, 2, 0, 1)
		setOSD(f, 4, 0, 1)
		expectGate(t, f.run(t), window, "ceph-osds-window", v1alpha1.TalosGateFail, "osd.4 up=0")
	})
	t.Run("target OSD marked out", func(t *testing.T) {
		f := newFixture()
		setOSD(f, 2, 0, 0)
		expectGate(t, f.run(t), window, "ceph-osds-window", v1alpha1.TalosGateFail, "osd.2 up=0 in=0")
	})
	t.Run("OSD reports another host", func(t *testing.T) {
		f := newFixture()
		f.prom.samples["ceph_osd_metadata"][4].Labels["hostname"] = "cp-1"
		expectGate(t, f.run(t), pre, "ceph-osds", v1alpha1.TalosGateFail, "osd.4 reports host cp-1")
	})
	t.Run("unexpected OSD", func(t *testing.T) {
		f := newFixture()
		f.prom.samples["ceph_osd_up"] = append(f.prom.samples["ceph_osd_up"],
			Sample{Labels: map[string]string{"ceph_daemon": "osd.9"}, Value: 1})
		expectGate(t, f.run(t), pre, "ceph-osds", v1alpha1.TalosGateFail, "unexpected osd.9")
	})
	t.Run("target mon out", func(t *testing.T) {
		f := newFixture()
		f.prom.samples["ceph_mon_quorum_status"][1].Value = 0
		st := f.run(t)
		expectGate(t, st, pre, "ceph-mons", v1alpha1.TalosGateFail, "mon.b out of quorum")
		expectGate(t, st, window, "ceph-mons-window", v1alpha1.TalosGatePass, "2 of 3")
	})
	t.Run("survivor mon out", func(t *testing.T) {
		f := newFixture()
		f.prom.samples["ceph_mon_quorum_status"][0].Value = 0
		expectGate(t, f.run(t), window, "ceph-mons-window", v1alpha1.TalosGateFail, "mon.a out of quorum")
	})
	t.Run("inactive PGs", func(t *testing.T) {
		f := newFixture()
		f.prom.samples["sum(ceph_pg_active)"] = []Sample{{Value: 120}}
		expectGate(t, f.run(t), window, "ceph-pgs-active", v1alpha1.TalosGateFail, "9 of 129 PGs inactive")
	})
	t.Run("degraded but active is a window pass", func(t *testing.T) {
		f := newFixture()
		f.prom.samples["sum(ceph_pg_clean)"] = []Sample{{Value: 80}}
		f.prom.samples["ceph_health_detail == 1"] = []Sample{
			{Labels: map[string]string{"name": "PG_DEGRADED"}}, {Labels: map[string]string{"name": "OSD_FLAGS"}},
		}
		st := f.run(t)
		expectGate(t, st, pre, "ceph-pgs-clean", v1alpha1.TalosGateFail, "80 clean")
		expectGate(t, st, pre, "ceph-flags", v1alpha1.TalosGateFail, "OSD_FLAGS")
		expectGate(t, st, window, "ceph-pgs-active", v1alpha1.TalosGatePass, "")
		expectGate(t, st, window, "ceph-health-checks", v1alpha1.TalosGatePass, "")
	})
	t.Run("global noout fails the window", func(t *testing.T) {
		f := newFixture()
		f.prom.samples["ceph_health_detail == 1"] = []Sample{{Labels: map[string]string{"name": "OSDMAP_FLAGS"}}}
		expectGate(t, f.run(t), window, "ceph-health-checks", v1alpha1.TalosGateFail, "OSDMAP_FLAGS")
	})
}

func TestEvaluateEtcd(t *testing.T) {
	t.Run("target member unhealthy", func(t *testing.T) {
		f := newFixture()
		f.talos.all.HealthyMembers = 2
		f.talos.all.HealthyHostnames = []string{"cp-1", "cp-3"}
		st := f.run(t)
		expectGate(t, st, pre, "etcd-members", v1alpha1.TalosGateFail, "2/3")
		expectGate(t, st, window, "etcd-survivors", v1alpha1.TalosGatePass, "")
	})
	t.Run("survivor unhealthy", func(t *testing.T) {
		f := newFixture()
		f.talos.survivors.HealthyMembers = 1
		f.talos.survivors.HealthyHostnames = []string{"cp-1"}
		expectGate(t, f.run(t), window, "etcd-survivors", v1alpha1.TalosGateFail, "want [cp-1 cp-3]")
	})
	t.Run("wrong member set", func(t *testing.T) {
		f := newFixture()
		f.talos.all.VoterHostnames = []string{"cp-1", "cp-2", "old-node"}
		f.talos.all.HealthyHostnames = f.talos.all.VoterHostnames
		expectGate(t, f.run(t), pre, "etcd-members", v1alpha1.TalosGateFail, "do not match")
	})
	t.Run("alarms", func(t *testing.T) {
		f := newFixture()
		f.talos.alarms = []string{"10.0.0.1:50000: member 1 NOSPACE"}
		expectGate(t, f.run(t), pre, "etcd-alarms", v1alpha1.TalosGateFail, "NOSPACE")
	})
	t.Run("alarm query error", func(t *testing.T) {
		f := newFixture()
		f.talos.alarmsErr = errors.New("unavailable")
		expectGate(t, f.run(t), pre, "etcd-alarms", v1alpha1.TalosGateUnknown, "unavailable")
	})
	t.Run("talos unreachable", func(t *testing.T) {
		f := newFixture()
		f.talos.etcdErr = errors.New("dial timeout")
		st := f.run(t)
		expectGate(t, st, pre, "etcd-members", v1alpha1.TalosGateUnknown, "dial timeout")
		expectGate(t, st, safe, "etcd-members", v1alpha1.TalosGateUnknown, "dial timeout")
	})
}

func findPod(f *fixture, ns, name string) *corev1.Pod {
	for _, o := range f.objs {
		if p, ok := o.(*corev1.Pod); ok && p.Namespace == ns && p.Name == name {
			return p
		}
	}
	panic("pod not found")
}

func TestEvaluateTargetPods(t *testing.T) {
	t.Run("PDB without slack", func(t *testing.T) {
		f := newFixture()
		for _, o := range f.objs {
			if b, ok := o.(*policyv1.PodDisruptionBudget); ok && b.Name == "web" {
				b.Status.DisruptionsAllowed = 0
			}
		}
		expectGate(t, f.run(t), pre, "target-pods", v1alpha1.TalosGateFail, "app/web-1 blocked by PDB web")
	})
	t.Run("bare pod", func(t *testing.T) {
		f := newFixture()
		f.objs = append(f.objs, readyPod("app", "debug", "cp-2", nil, nil))
		st := f.run(t)
		expectGate(t, st, pre, "target-pods", v1alpha1.TalosGateFail, "app/debug has no controller")
		if len(st.Pods.Bare) != 1 {
			t.Fatalf("bare pods = %v", st.Pods.Bare)
		}
	})
	t.Run("singleton CNPG primary needs a hand-off", func(t *testing.T) {
		f := newFixture()
		findPod(f, "db", "postgres-1").Spec.NodeName = "cp-2"
		st := f.run(t)
		expectGate(t, st, pre, "target-cnpg-handoff", v1alpha1.TalosGateFail, "db/postgres-1")
		if gateOf(t, st, pre, "target-cnpg-handoff").Blocking {
			t.Fatal("the hand-off notice is advisory")
		}
		expectGate(t, st, pre, "target-pods", v1alpha1.TalosGatePass, "")
		if len(st.Pods.SingletonCNPGPrimaries) != 1 {
			t.Fatalf("summary = %+v", st.Pods)
		}
	})
	t.Run("VMI not live-migratable", func(t *testing.T) {
		f := newFixture()
		f.objs = append(f.objs, uobj(gvkVMI, "vms", "pinned", map[string]any{
			"spec":   map[string]any{"evictionStrategy": "None"},
			"status": map[string]any{"nodeName": "cp-2", "conditions": []any{cond("LiveMigratable", "False")}},
		}))
		st := f.run(t)
		expectGate(t, st, pre, "target-vmis", v1alpha1.TalosGateFail, `vms/pinned evictionStrategy "None"`)
		if len(st.Pods.VMIs) != 1 || st.Pods.VMIs[0] != "vms/pinned" {
			t.Fatalf("VMIs = %v", st.Pods.VMIs)
		}
	})
}

func TestEvaluateClusterGates(t *testing.T) {
	t.Run("pending pod after grace", func(t *testing.T) {
		f := newFixture()
		p := readyPod("app", "stuck", "", nil, ctrlOwner("ReplicaSet", "x"))
		p.Status.Phase = corev1.PodPending
		f.objs = append(f.objs, p)
		expectGate(t, f.run(t), restore, "pending-pods", v1alpha1.TalosGateFail, "app/stuck")
	})
	t.Run("new pending pod is within grace", func(t *testing.T) {
		f := newFixture()
		p := readyPod("app", "new", "", nil, ctrlOwner("ReplicaSet", "x"))
		p.Status.Phase = corev1.PodPending
		p.CreationTimestamp = metav1.NewTime(testNow.Add(-time.Minute))
		f.objs = append(f.objs, p)
		expectGate(t, f.run(t), restore, "pending-pods", v1alpha1.TalosGatePass, "")
	})
	t.Run("ambient pod without redirection", func(t *testing.T) {
		f := newFixture()
		findPod(f, "app", "web-1").Annotations = nil
		expectGate(t, f.run(t), pre, "mesh-enrollment", v1alpha1.TalosGateFail, "app/web-1")
	})
	t.Run("opted-out and host-network pods are not enrolled", func(t *testing.T) {
		f := newFixture()
		optOut := readyPod("app", "launcher", "cp-1", map[string]string{"istio.io/dataplane-mode": "none"}, ctrlOwner("ReplicaSet", "y"))
		hostNet := readyPod("app", "agent", "cp-1", nil, ctrlOwner("ReplicaSet", "z"))
		hostNet.Spec.HostNetwork = true
		f.objs = append(f.objs, optOut, hostNet)
		expectGate(t, f.run(t), pre, "mesh-enrollment", v1alpha1.TalosGatePass, "1 ambient Pods")
	})
	t.Run("kubelet log probe fails", func(t *testing.T) {
		f := newFixture()
		f.logs.err = errors.New("x509: certificate signed by unknown authority")
		expectGate(t, f.run(t), safe, "target-kubelet-tls", v1alpha1.TalosGateFail, "x509")
	})
	t.Run("pending CSR from the target", func(t *testing.T) {
		f := newFixture()
		f.objs = append(f.objs, &certificatesv1.CertificateSigningRequest{
			ObjectMeta: metav1.ObjectMeta{Name: "csr-new"},
			Spec:       certificatesv1.CertificateSigningRequestSpec{Username: "system:node:cp-2", SignerName: "kubernetes.io/kubelet-serving"},
		})
		st := f.run(t)
		expectGate(t, st, safe, "target-csrs", v1alpha1.TalosGateFail, "csr-new")
		expectGate(t, st, pre, "csrs", v1alpha1.TalosGateFail, "csr-new")
	})
	t.Run("BGP peer down", func(t *testing.T) {
		f := newFixture()
		for _, o := range f.objs {
			if u, ok := o.(*unstructured.Unstructured); ok && u.GetName() == "cp-3" && u.GroupVersionKind() == gvkBGPNodeConfigs[0] {
				_ = unstructured.SetNestedSlice(u.Object, []any{map[string]any{"peers": []any{map[string]any{
					"name": "router", "peeringState": "idle", "families": []any{map[string]any{"advertised": int64(0)}},
				}}}}, "status", "bgpInstances")
			}
		}
		st := f.run(t)
		expectGate(t, st, pre, "bgp", v1alpha1.TalosGateFail, "cp-3 peer router idle")
		expectGate(t, st, safe, "target-bgp", v1alpha1.TalosGatePass, "")
	})
	t.Run("workload below window minimum", func(t *testing.T) {
		f := newFixture()
		for _, o := range f.objs {
			if d, ok := o.(*appsv1.Deployment); ok {
				d.Status.ReadyReplicas = 0
				d.Status.AvailableReplicas = 0
			}
		}
		st := f.run(t)
		expectGate(t, st, window, "workloads-window", v1alpha1.TalosGateFail, "0 ready, need 1")
		expectGate(t, st, restore, "workloads", v1alpha1.TalosGateFail, "kube-system/coredns 0/2")
	})
	t.Run("webhook without endpoints", func(t *testing.T) {
		f := newFixture()
		for _, o := range f.objs {
			if e, ok := o.(*discoveryv1.EndpointSlice); ok && e.Namespace == "cert-manager" {
				no := false
				e.Endpoints[0].Conditions.Ready = &no
			}
		}
		expectGate(t, f.run(t), window, "webhooks", v1alpha1.TalosGateFail, "cert-manager/cert-manager-webhook")
	})
	t.Run("old backup", func(t *testing.T) {
		f := newFixture()
		for _, o := range f.objs {
			if u, ok := o.(*unstructured.Unstructured); ok && u.GroupVersionKind() == gvkCNPGCluster {
				_ = unstructured.SetNestedField(u.Object, testNow.Add(-48*time.Hour).Format(time.RFC3339), "status", "lastSuccessfulBackup")
			}
		}
		expectGate(t, f.run(t), pre, "cnpg-backups", v1alpha1.TalosGateFail, "db/postgres last backup 48h0m0s ago")
	})
	t.Run("recent OOM kill", func(t *testing.T) {
		f := newFixture()
		p := findPod(f, "kube-system", "cilium-cp-1")
		p.Status.ContainerStatuses = []corev1.ContainerStatus{{Name: "agent", LastTerminationState: corev1.ContainerState{
			Terminated: &corev1.ContainerStateTerminated{Reason: "OOMKilled", FinishedAt: metav1.NewTime(testNow.Add(-10 * time.Minute))},
		}}}
		expectGate(t, f.run(t), restore, "recent-crashes", v1alpha1.TalosGateFail, "cilium-cp-1 agent OOMKilled")
	})
	t.Run("http probe status", func(t *testing.T) {
		f := newFixture()
		f.http.code = 503
		expectGate(t, f.run(t), window, "http-probes", v1alpha1.TalosGateFail, "rgw: HTTP 503")
	})
	t.Run("stale CephCluster status", func(t *testing.T) {
		f := newFixture()
		for _, o := range f.objs {
			if u, ok := o.(*unstructured.Unstructured); ok && u.GroupVersionKind() == gvkCephCluster {
				_ = unstructured.SetNestedField(u.Object, testNow.Add(-time.Hour).Format(time.RFC3339), "status", "ceph", "lastChecked")
			}
		}
		expectGate(t, f.run(t), pre, "ceph-cluster-status", v1alpha1.TalosGateUnknown, "1h0m0s old")
	})
	t.Run("pool size", func(t *testing.T) {
		f := newFixture()
		f.objs = append(f.objs, uobj(gvkCephBlockPool, "rook-ceph", "small", map[string]any{"spec": map[string]any{
			"replicated": map[string]any{"size": int64(2)},
		}}))
		expectGate(t, f.run(t), pre, "ceph-pools", v1alpha1.TalosGateFail, "CephBlockPool small: replicated.size 2, want 3")
	})
	t.Run("rook per-host PDB", func(t *testing.T) {
		f := newFixture()
		f.objs = append(f.objs, &policyv1.PodDisruptionBudget{ObjectMeta: metav1.ObjectMeta{Namespace: "rook-ceph", Name: "rook-ceph-osd-host-cp-1"}})
		expectGate(t, f.run(t), restore, "rook-pdbs", v1alpha1.TalosGateFail, "rook-ceph-osd-host-cp-1")
	})
	t.Run("target node missing", func(t *testing.T) {
		f := newFixture()
		for _, o := range f.objs {
			if n, ok := o.(*corev1.Node); ok && n.Name == "cp-2" {
				n.Status.Addresses[0].Address = "10.0.0.9"
			}
		}
		st := f.run(t)
		expectGate(t, st, pre, "nodes", v1alpha1.TalosGateFail, "no Kubernetes node reports address 10.0.0.2")
		expectGate(t, st, safe, "target-ready", v1alpha1.TalosGateUnknown, "10.0.0.2")
	})
}

func TestEvaluateOnlyReads(t *testing.T) {
	f := newFixture()
	writes := 0
	count := func() { writes++ }
	kube := fake.NewClientBuilder().WithScheme(testScheme(t)).WithObjects(f.objs...).
		WithInterceptorFuncs(interceptor.Funcs{
			Create: func(context.Context, client.WithWatch, client.Object, ...client.CreateOption) error {
				count()
				return nil
			},
			Update: func(context.Context, client.WithWatch, client.Object, ...client.UpdateOption) error {
				count()
				return nil
			},
			Patch: func(context.Context, client.WithWatch, client.Object, client.Patch, ...client.PatchOption) error {
				count()
				return nil
			},
			Delete: func(context.Context, client.WithWatch, client.Object, ...client.DeleteOption) error {
				count()
				return nil
			},
			SubResourceCreate: func(context.Context, client.Client, string, client.Object, client.Object, ...client.SubResourceCreateOption) error {
				count()
				return nil
			},
		}).Build()
	Evaluate(context.Background(), f.cfg, Sources{Kube: kube, Prom: f.prom, Talos: f.talos, Logs: f.logs, HTTP: f.http,
		Now: func() time.Time { return testNow }}, Target{
		Name: "cp-2", Endpoint: "10.0.0.2:50000", IP: "10.0.0.2",
		EtcdEndpoints: map[string]string{"cp-1": "10.0.0.1:50000", "cp-2": "10.0.0.2:50000", "cp-3": "10.0.0.3:50000"},
	})
	if writes != 0 {
		t.Fatalf("Evaluate made %d Kubernetes writes", writes)
	}
	for _, q := range f.prom.queries {
		if strings.ContainsAny(q, "\n;") {
			t.Fatalf("unexpected query %q", q)
		}
	}
}

func TestTruncateKeepsUTF8(t *testing.T) {
	msg := strings.Repeat("é", 400)
	got := truncate(msg)
	if len(got) > maxGateMessageBytes || !strings.HasSuffix(got, "...") {
		t.Fatalf("len %d", len(got))
	}
	if !utf8Valid(got) {
		t.Fatal("truncated message is not valid UTF-8")
	}
}

func utf8Valid(s string) bool { return strings.ToValidUTF8(s, "�") == s }
