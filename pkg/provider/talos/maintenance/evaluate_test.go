package maintenance

import (
	"context"
	"crypto/x509"
	"errors"
	"fmt"
	"hash/fnv"
	"math"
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
	"github.com/axolotlcloud/jita/internal/redact"
	"github.com/axolotlcloud/jita/pkg/cephstatus"
)

var testNow = time.Date(2026, 12, 21, 12, 0, 0, 0, time.UTC)

type fakeProm struct {
	samples    map[string][]Sample
	errs       map[string]error
	queries    []string
	queryTimes []time.Time
	defaultAge time.Duration
}

func (f *fakeProm) Query(ctx context.Context, q string, at time.Time) ([]Sample, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	f.queries = append(f.queries, q)
	f.queryTimes = append(f.queryTimes, at)
	if err, ok := f.errs[q]; ok {
		return nil, err
	}
	if s, ok := f.samples[q]; ok {
		return s, nil
	}
	// Automatic companion timestamp(expr) derivation unless explicitly overridden.
	if strings.HasPrefix(q, "timestamp(") && strings.HasSuffix(q, ")") {
		inner := strings.TrimSuffix(strings.TrimPrefix(q, "timestamp("), ")")
		if err, ok := f.errs[inner]; ok {
			return nil, err
		}
		if base, ok := f.samples[inner]; ok {
			age := f.defaultAge
			if age == 0 {
				age = 10 * time.Second
			}
			ts := float64(at.Add(-age).Unix())
			out := make([]Sample, 0, len(base))
			for _, sm := range base {
				lbls := make(map[string]string, len(sm.Labels))
				for k, v := range sm.Labels {
					lbls[k] = v
				}
				out = append(out, Sample{Labels: lbls, Value: ts})
			}
			return out, nil
		}
	}
	return nil, fmt.Errorf("unexpected query %q", q)
}

type fakeTalos struct {
	all, survivors EtcdObservation
	alarms         []string
	alarmsErr      error
	etcdErr        error
	servicesErr    error
	onEtcd         func(ctx context.Context, endpoints []string) (EtcdObservation, error)
}

func (f *fakeTalos) Etcd(ctx context.Context, endpoints []string) (EtcdObservation, error) {
	if err := ctx.Err(); err != nil {
		return EtcdObservation{}, err
	}
	if f.onEtcd != nil {
		return f.onEtcd(ctx, endpoints)
	}
	if f.etcdErr != nil {
		return EtcdObservation{}, f.etcdErr
	}
	if len(endpoints) == 2 && len(f.survivors.Endpoints) > 0 {
		return f.survivors, nil
	}
	return f.all, nil
}

func (f *fakeTalos) EtcdAlarms(ctx context.Context, _ []string) ([]string, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	return f.alarms, f.alarmsErr
}

func (f *fakeTalos) NodeVersion(ctx context.Context, _ string) (string, error) {
	if err := ctx.Err(); err != nil {
		return "", err
	}
	return "v1.11.5", nil
}

func (f *fakeTalos) ServicesHealthy(ctx context.Context, _ string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	return f.servicesErr
}

type fakeLogs struct{ err error }

func (f *fakeLogs) Probe(ctx context.Context, _, _, _ string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	return f.err
}

type fakeCephStatus struct {
	st      *cephstatus.Status
	err     error
	fetches int
}

func (f *fakeCephStatus) Fetch(ctx context.Context) (*cephstatus.Status, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	f.fetches++
	if f.err != nil {
		return nil, f.err
	}
	return f.st, nil
}

func healthyCephStatus() *cephstatus.Status {
	obs := cephstatus.Observation{StartedAt: testNow.Add(-6 * time.Second), ObservedAt: testNow.Add(-5 * time.Second)}
	served := &cephstatus.ServedBy{MgrEpoch: 9, ActiveGID: 4100}
	return &cephstatus.Status{
		Schema:              cephstatus.Schema,
		FSID:                "98a10143-7de9-4cbb-984d-36974683e515",
		ServedAt:            testNow.Add(-2 * time.Second),
		PollIntervalSeconds: 5,
		MaxAgeSeconds:       30,
		Health:              cephstatus.Health{Observation: obs, Status: "HEALTH_OK", Checks: []cephstatus.HealthCheck{}},
		Monitors:            cephstatus.Monitors{Observation: obs, MonmapEpoch: 3, ElectionEpoch: 4, NumMons: 3, QuorumNames: []string{"a", "b", "c"}, OSDMapEpoch: 40},
		OSDMap: cephstatus.OSDMap{
			Observation:      obs,
			Epoch:            40,
			Flags:            []string{"sortbitwise"},
			CrushNodeFlags:   map[string][]string{},
			DeviceClassFlags: map[string][]string{},
			OSDs: []cephstatus.OSD{
				{ID: 0, Up: true, In: true, State: []string{"exists", "up"}, DeviceClass: "nvme", InTree: true, UpFrom: 30},
				{ID: 1, Up: true, In: true, State: []string{"exists", "up"}, DeviceClass: "nvme", InTree: true, UpFrom: 30},
				{ID: 2, Up: true, In: true, State: []string{"exists", "up"}, DeviceClass: "nvme", InTree: true, UpFrom: 30},
				{ID: 3, Up: true, In: true, State: []string{"exists", "up"}, DeviceClass: "nvme", InTree: true, UpFrom: 30},
				{ID: 4, Up: true, In: true, State: []string{"exists", "up"}, DeviceClass: "nvme", InTree: true, UpFrom: 30},
				{ID: 5, Up: true, In: true, State: []string{"exists", "up"}, DeviceClass: "nvme", InTree: true, UpFrom: 30},
			},
			Buckets: []cephstatus.Bucket{
				{ID: -1, Name: "default", Type: "root", Children: []int64{-4, -3, -2}},
				{ID: -2, Name: "cp-1", Type: "host", Children: []int64{0, 1}},
				{ID: -3, Name: "cp-2", Type: "host", Children: []int64{2, 3}},
				{ID: -4, Name: "cp-3", Type: "host", Children: []int64{4, 5}},
			},
			Pools: []cephstatus.Pool{
				{ID: 1, Name: "replicapool", PGNum: 64, Size: 3, MinSize: 2},
				{ID: 2, Name: "pool2", PGNum: 65, Size: 3, MinSize: 2},
			},
		},
		MgrMap: cephstatus.MgrMap{Observation: obs, Epoch: 9, Available: true, ActiveName: "a", ActiveGID: 4100, Standbys: []cephstatus.MgrDaemon{}},
		PGs: cephstatus.PGs{
			Observation: obs, ServedBy: served, PGMapVersion: 100, PGMapStamp: obs.ObservedAt.Add(-time.Second), MinReportedEpoch: 40,
			Pools: []cephstatus.PoolPGs{
				{PoolID: 1, Total: 64, States: map[string]int64{"active+clean": 64}, Groups: []cephstatus.PGGroup{
					{Acting: []int64{0, 2, 4}, Count: 32, MinReportedEpoch: 40, MaxReportedEpoch: 40},
					{Acting: []int64{1, 3, 5}, Count: 32, MinReportedEpoch: 40, MaxReportedEpoch: 40},
				}},
				{PoolID: 2, Total: 65, States: map[string]int64{"active+clean": 65}, Groups: []cephstatus.PGGroup{
					{Acting: []int64{0, 2, 4}, Count: 33, MinReportedEpoch: 40, MaxReportedEpoch: 40},
					{Acting: []int64{1, 3, 5}, Count: 32, MinReportedEpoch: 40, MaxReportedEpoch: 40},
				}},
			},
		},
		Balancer: cephstatus.Balancer{Observation: obs, ServedBy: served, Mode: "upmap"},
		OKToStop: cephstatus.OKToStop{
			Observation: obs,
			ServedBy:    served,
			Hosts: []cephstatus.HostOKToStop{
				{Observation: obs, Host: "cp-1", OSDs: []int64{0, 1}, OKToStop: true, NumOKPGs: 129, NumNotOKPGs: 0, AffectedPGs: []string{}},
				{Observation: obs, Host: "cp-2", OSDs: []int64{2, 3}, OKToStop: true, NumOKPGs: 129, NumNotOKPGs: 0, AffectedPGs: []string{}},
				{Observation: obs, Host: "cp-3", OSDs: []int64{4, 5}, OKToStop: true, NumOKPGs: 129, NumNotOKPGs: 0, AffectedPGs: []string{}},
			},
		},
	}
}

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
			Pools:          []string{"replicapool", "pool2"},
			MetricSelector: map[string]string{"instance": "10.244.0.9:9283"},
			MaxUsedPercent: 70,
		},
		CNPG:   &CNPGConfig{},
		ArgoCD: &ArgoCDConfig{},
		Mesh:   &MeshConfig{},
		BGP: &BGPConfig{AdvertisedRoutesPerNode: 5, Peers: []BGPPeer{{
			Instance: "axolotl", Name: "router", PeerAddress: "10.0.10.1", PeerASN: 64512,
			Families: []BGPFamily{{AFI: "ipv4", SAFI: "unicast"}},
		}}},
		Workloads:       []Workload{{Namespace: "kube-system", Kind: WorkloadDeployment, Name: "coredns", MinAvailableDuringWindow: 1}},
		Webhooks:        []ObjectRef{{Namespace: "cert-manager", Name: "cert-manager-webhook"}},
		NodeAgents:      []ObjectRef{{Namespace: "kube-system", Name: "cilium"}},
		LiveMigrateVMIs: []ObjectRef{{Namespace: "devbox", Name: "devbox"}},
	}
	if err := c.Validate(); err != nil {
		panic(err)
	}
	return c
}

const defaultCephSel = `{instance="10.244.0.9:9283",namespace="rook-ceph"}`

func cq(metric string) string { return metric + defaultCephSel }

func cephSrcLabels(extra ...string) map[string]string {
	m := map[string]string{"namespace": "rook-ceph", "job": "rook-ceph-mgr", "instance": "10.244.0.9:9283"}
	for i := 0; i+1 < len(extra); i += 2 {
		m[extra[i]] = extra[i+1]
	}
	return m
}

func healthyProm() *fakeProm {
	hosts := map[int]string{0: "cp-1", 1: "cp-1", 2: "cp-2", 3: "cp-2", 4: "cp-3", 5: "cp-3"}
	var up, in, md []Sample
	for id := 0; id < 6; id++ {
		d := fmt.Sprintf("osd.%d", id)
		up = append(up, Sample{Labels: cephSrcLabels("ceph_daemon", d), Value: 1})
		in = append(in, Sample{Labels: cephSrcLabels("ceph_daemon", d), Value: 1})
		md = append(md, Sample{Labels: cephSrcLabels("ceph_daemon", d, "hostname", hosts[id]), Value: 1})
	}
	monHosts := map[string]string{"a": "cp-1", "b": "cp-2", "c": "cp-3"}
	var monQ, monMD []Sample
	for _, n := range []string{"a", "b", "c"} {
		monQ = append(monQ, Sample{Labels: cephSrcLabels("ceph_daemon", "mon."+n), Value: 1})
		monMD = append(monMD, Sample{Labels: cephSrcLabels("ceph_daemon", "mon."+n, "hostname", monHosts[n]), Value: 1})
	}
	mem := func(n string, gib float64) Sample {
		return Sample{Labels: map[string]string{"instance": n}, Value: gib * bytesPerGiB}
	}
	return &fakeProm{
		defaultAge: 10 * time.Second,
		samples: map[string][]Sample{
			cq("ceph_health_status"):     {{Labels: cephSrcLabels(), Value: 0}},
			cq("ceph_health_detail"):     {{Labels: cephSrcLabels("name", "PG_DEGRADED"), Value: 0}},
			cq("ceph_osd_up"):            up,
			cq("ceph_osd_in"):            in,
			cq("ceph_osd_metadata"):      md,
			cq("ceph_mon_quorum_status"): monQ,
			cq("ceph_mon_metadata"):      monMD,
			cq("ceph_pg_total"): {
				{Labels: cephSrcLabels("pool_id", "1"), Value: 64},
				{Labels: cephSrcLabels("pool_id", "2"), Value: 65},
			},
			cq("ceph_pg_active"): {
				{Labels: cephSrcLabels("pool_id", "1"), Value: 64},
				{Labels: cephSrcLabels("pool_id", "2"), Value: 65},
			},
			cq("ceph_pg_clean"): {
				{Labels: cephSrcLabels("pool_id", "1"), Value: 64},
				{Labels: cephSrcLabels("pool_id", "2"), Value: 65},
			},
			cq("ceph_pool_metadata"): {
				{Labels: cephSrcLabels("pool_id", "1", "name", "replicapool", "type", "replicated", "description", "replica:3", "compression_mode", "none"), Value: 1},
				{Labels: cephSrcLabels("pool_id", "2", "name", "pool2", "type", "replicated", "description", "replica:3", "compression_mode", "none"), Value: 1},
			},
			cq("ceph_cluster_total_used_bytes"): {{Labels: cephSrcLabels(), Value: 410}},
			cq("ceph_cluster_total_bytes"):      {{Labels: cephSrcLabels(), Value: 1000}},
			"node_memory_MemAvailable_bytes":    {mem("cp-1", 40), mem("cp-2", 40), mem("cp-3", 40)},
		},
		errs: map[string]error{},
	}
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

func nodeIPFor(nodeName string) string {
	switch nodeName {
	case "cp-1":
		return "10.0.0.1"
	case "cp-2":
		return "10.0.0.2"
	case "cp-3":
		return "10.0.0.3"
	default:
		return ""
	}
}

func readyPod(ns, name, nodeName string, lbls map[string]string, owner *metav1.OwnerReference) *corev1.Pod {
	p := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{
			Namespace:         ns,
			Name:              name,
			UID:               types.UID("pod-uid-" + ns + "-" + name),
			Labels:            lbls,
			CreationTimestamp: metav1.NewTime(testNow.Add(-time.Hour)),
		},
		Spec: corev1.PodSpec{NodeName: nodeName, Containers: []corev1.Container{{Name: "main"}}},
		Status: corev1.PodStatus{
			Phase:      corev1.PodRunning,
			HostIP:     nodeIPFor(nodeName),
			PodIP:      podIPFor(ns, name),
			PodIPs:     []corev1.PodIP{{IP: podIPFor(ns, name)}},
			Conditions: []corev1.PodCondition{{Type: corev1.PodReady, Status: corev1.ConditionTrue}},
		},
	}
	if owner != nil {
		p.OwnerReferences = []metav1.OwnerReference{*owner}
	}
	return p
}

// podIPFor derives a stable Pod IP from the Pod's namespace and name.
func podIPFor(ns, name string) string {
	h := fnv.New32a()
	_, _ = h.Write([]byte(ns + "/" + name))
	v := h.Sum32()
	return fmt.Sprintf("10.244.%d.%d", (v>>8)&0xff, v&0xff|1)
}

func ctrlOwner(kind, name string) *metav1.OwnerReference {
	yes := true
	return &metav1.OwnerReference{APIVersion: "apps/v1", Kind: kind, Name: name, UID: types.UID("uid-" + kind + "-" + name), Controller: &yes}
}

func readyDaemonSet(ns, name string) *appsv1.DaemonSet {
	return &appsv1.DaemonSet{
		ObjectMeta: metav1.ObjectMeta{Namespace: ns, Name: name, UID: types.UID("uid-DaemonSet-" + name), Generation: 1},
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

func bgpPeer(state string, routeCount ...any) map[string]any {
	return map[string]any{
		"name": "router", "peerAddress": "10.0.10.1", "peerASN": int64(64512), "peeringState": state,
		"routeCount": routeCount,
	}
}

func bgpRoutes(afi, safi string, advertised int64) map[string]any {
	return map[string]any{"afi": afi, "safi": safi, "advertised": advertised, "received": int64(0)}
}

func bgpStatus(peers ...any) map[string]any {
	return map[string]any{"bgpInstances": []any{map[string]any{"name": "axolotl", "peers": peers}}}
}

// bgpConfig mirrors the live cilium.io/v2alpha1 status shape: route counts
// are under peers[].routeCount, not "families".
func bgpConfig(name string) *unstructured.Unstructured {
	return uobj(gvkBGPNodeConfigs[0], "", name, map[string]any{
		"status": bgpStatus(bgpPeer("established", bgpRoutes("ipv4", "unicast", 5))),
	})
}

func endpointSliceForPod(ns, svc string, pod *corev1.Pod, ready bool) *discoveryv1.EndpointSlice {
	nodeName := pod.Spec.NodeName
	notTerm := false
	ep := discoveryv1.Endpoint{
		Addresses:  []string{pod.Status.PodIP},
		Conditions: discoveryv1.EndpointConditions{Ready: &ready, Terminating: &notTerm},
		TargetRef: &corev1.ObjectReference{
			Kind:      "Pod",
			Namespace: pod.Namespace,
			Name:      pod.Name,
			UID:       pod.UID,
		},
	}
	if nodeName != "" {
		ep.NodeName = &nodeName
	}
	yes := true
	return &discoveryv1.EndpointSlice{
		ObjectMeta: metav1.ObjectMeta{
			Namespace: ns,
			Name:      svc + "-abc",
			Labels:    map[string]string{discoveryv1.LabelServiceName: svc},
			OwnerReferences: []metav1.OwnerReference{{
				APIVersion: "v1", Kind: "Service", Name: svc, UID: serviceUID(ns, svc), Controller: &yes,
			}},
		},
		AddressType: discoveryv1.AddressTypeIPv4,
		Endpoints:   []discoveryv1.Endpoint{ep},
	}
}

func serviceUID(ns, name string) types.UID { return types.UID("svc-uid-" + ns + "-" + name) }

func service(ns, name string) *corev1.Service {
	return &corev1.Service{ObjectMeta: metav1.ObjectMeta{Namespace: ns, Name: name, UID: serviceUID(ns, name)}}
}

func healthyObjects() []client.Object {
	two := int32(2)
	one := intstr.FromInt32(1)
	controller := true
	mirror := func(nodeName string) *corev1.Pod {
		p := readyPod("kube-system", "kube-apiserver-"+nodeName, nodeName, map[string]string{"k8s-app": "kube-apiserver"}, nil)
		p.Annotations = map[string]string{corev1.MirrorPodAnnotationKey: "x"}
		return p
	}
	webhookPod := readyPod("cert-manager", "cert-manager-webhook-1", "cp-1", map[string]string{"app": "webhook"}, ctrlOwner("ReplicaSet", "cert-manager-webhook-rs"))
	pgPod := readyPod("db", "postgres-1", "cp-1", map[string]string{"cnpg.io/cluster": "postgres", "cnpg.io/instanceRole": "primary"},
		&metav1.OwnerReference{APIVersion: "postgresql.cnpg.io/v1", Kind: "Cluster", Name: "postgres", UID: "pg"})
	corednsRS := &appsv1.ReplicaSet{
		ObjectMeta: metav1.ObjectMeta{
			Namespace:       "kube-system",
			Name:            "coredns-rs",
			UID:             types.UID("uid-ReplicaSet-coredns-rs"),
			OwnerReferences: []metav1.OwnerReference{*ctrlOwner("Deployment", "coredns")},
		},
	}
	objs := []client.Object{
		node("cp-1", "10.0.0.1"), node("cp-2", "10.0.0.2"), node("cp-3", "10.0.0.3"),
		&corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "app", Labels: map[string]string{"istio.io/dataplane-mode": "ambient"}}},
		&corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "kube-system"}},
		readyDaemonSet("kube-system", "cilium"),
		readyDaemonSet("istio-system", "istio-cni-node"),
		readyDaemonSet("istio-system", "ztunnel"),
		&appsv1.Deployment{
			ObjectMeta: metav1.ObjectMeta{Namespace: "kube-system", Name: "coredns", UID: types.UID("uid-Deployment-coredns"), Generation: 1},
			Spec:       appsv1.DeploymentSpec{Replicas: &two},
			Status:     appsv1.DeploymentStatus{ObservedGeneration: 1, ReadyReplicas: 2, UpdatedReplicas: 2, AvailableReplicas: 2},
		},
		corednsRS,
		readyPod("kube-system", "coredns-1", "cp-1", map[string]string{"k8s-app": "kube-dns"}, ctrlOwner("ReplicaSet", "coredns-rs")),
		readyPod("kube-system", "coredns-2", "cp-2", map[string]string{"k8s-app": "kube-dns"}, ctrlOwner("ReplicaSet", "coredns-rs")),
		&policyv1.PodDisruptionBudget{
			ObjectMeta: metav1.ObjectMeta{Namespace: "rook-ceph", Name: "rook-ceph-osd", Generation: 1,
				OwnerReferences: []metav1.OwnerReference{{APIVersion: "ceph.rook.io/v1", Kind: "CephCluster", Name: "rook-ceph", UID: "cephcluster-uid", Controller: &controller}}},
			Spec:   policyv1.PodDisruptionBudgetSpec{Selector: &metav1.LabelSelector{MatchLabels: map[string]string{"app": "rook-ceph-osd"}}},
			Status: policyv1.PodDisruptionBudgetStatus{ObservedGeneration: 1, DisruptionsAllowed: 1},
		},
		&policyv1.PodDisruptionBudget{
			ObjectMeta: metav1.ObjectMeta{Namespace: "app", Name: "web", Generation: 1},
			Spec:       policyv1.PodDisruptionBudgetSpec{MaxUnavailable: &one, Selector: &metav1.LabelSelector{MatchLabels: map[string]string{"app": "web"}}},
			Status:     policyv1.PodDisruptionBudgetStatus{ObservedGeneration: 1, DisruptionsAllowed: 1, CurrentHealthy: 2, DesiredHealthy: 1},
		},
		&certificatesv1.CertificateSigningRequest{
			ObjectMeta: metav1.ObjectMeta{Name: "csr-old"},
			Spec:       certificatesv1.CertificateSigningRequestSpec{Username: "system:node:cp-2", SignerName: "kubernetes.io/kubelet-serving"},
			Status: certificatesv1.CertificateSigningRequestStatus{Conditions: []certificatesv1.CertificateSigningRequestCondition{
				{Type: certificatesv1.CertificateApproved, Status: corev1.ConditionTrue},
			}},
		},
		webhookPod,
		service("cert-manager", "cert-manager-webhook"),
		endpointSliceForPod("cert-manager", "cert-manager-webhook", webhookPod, true),
		pgPod,
		service("db", "postgres-rw"),
		endpointSliceForPod("db", "postgres-rw", pgPod, true),
		func() *unstructured.Unstructured {
			u := uobj(gvkCephCluster, "rook-ceph", "rook-ceph", map[string]any{"status": map[string]any{"ceph": map[string]any{
				"health": "HEALTH_OK", "lastChecked": testNow.Add(-time.Minute).Format(time.RFC3339),
				"fsid": "98a10143-7de9-4cbb-984d-36974683e515",
			}}})
			u.SetUID(types.UID("cephcluster-uid"))
			return u
		}(),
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
		readyPod("rook-ceph", "rook-ceph-osd-0-x", "cp-1", map[string]string{"app": "rook-ceph-osd", "ceph-osd-id": "0"}, ctrlOwner("ReplicaSet", "osd-0")),
		readyPod("rook-ceph", "rook-ceph-osd-1-x", "cp-1", map[string]string{"app": "rook-ceph-osd", "ceph-osd-id": "1"}, ctrlOwner("ReplicaSet", "osd-1")),
		readyPod("rook-ceph", "rook-ceph-osd-2-x", "cp-2", map[string]string{"app": "rook-ceph-osd", "ceph-osd-id": "2"}, ctrlOwner("ReplicaSet", "osd-2")),
		readyPod("rook-ceph", "rook-ceph-osd-3-x", "cp-2", map[string]string{"app": "rook-ceph-osd", "ceph-osd-id": "3"}, ctrlOwner("ReplicaSet", "osd-3")),
		readyPod("rook-ceph", "rook-ceph-osd-4-x", "cp-3", map[string]string{"app": "rook-ceph-osd", "ceph-osd-id": "4"}, ctrlOwner("ReplicaSet", "osd-4")),
		readyPod("rook-ceph", "rook-ceph-osd-5-x", "cp-3", map[string]string{"app": "rook-ceph-osd", "ceph-osd-id": "5"}, ctrlOwner("ReplicaSet", "osd-5")),
		readyPod("rook-ceph", "rook-ceph-mon-a-x", "cp-1", map[string]string{"app": "rook-ceph-mon", "mon": "a"}, ctrlOwner("ReplicaSet", "mon-a")),
		readyPod("rook-ceph", "rook-ceph-mon-b-x", "cp-2", map[string]string{"app": "rook-ceph-mon", "mon": "b"}, ctrlOwner("ReplicaSet", "mon-b")),
		readyPod("rook-ceph", "rook-ceph-mon-c-x", "cp-3", map[string]string{"app": "rook-ceph-mon", "mon": "c"}, ctrlOwner("ReplicaSet", "mon-c")),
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
	// jita-talos-provider runs off the target.
	objs = append(objs, readyPod("jita-system", "jita-talos-provider-0", "cp-1", nil, ctrlOwner("ReplicaSet", "jita-talos-provider-rs")))
	return objs
}

func healthyEtcdAll() EtcdObservation {
	return EtcdObservation{
		Roster: []EtcdMember{
			{ID: 1, Hostname: "cp-1"},
			{ID: 2, Hostname: "cp-2"},
			{ID: 3, Hostname: "cp-3"},
		},
		LeaderID: 1,
		Endpoints: []EtcdEndpointObservation{
			{Endpoint: "10.0.0.1:50000", MemberListOK: true, StatusOK: true, MemberID: 1, LeaderID: 1},
			{Endpoint: "10.0.0.2:50000", MemberListOK: true, StatusOK: true, MemberID: 2, LeaderID: 1},
			{Endpoint: "10.0.0.3:50000", MemberListOK: true, StatusOK: true, MemberID: 3, LeaderID: 1},
		},
	}
}

func healthyEtcdSurvivors() EtcdObservation {
	return EtcdObservation{
		Roster: []EtcdMember{
			{ID: 1, Hostname: "cp-1"},
			{ID: 2, Hostname: "cp-2"},
			{ID: 3, Hostname: "cp-3"},
		},
		LeaderID: 1,
		Endpoints: []EtcdEndpointObservation{
			{Endpoint: "10.0.0.1:50000", MemberListOK: true, StatusOK: true, MemberID: 1, LeaderID: 1},
			{Endpoint: "10.0.0.3:50000", MemberListOK: true, StatusOK: true, MemberID: 3, LeaderID: 1},
		},
	}
}

type fixture struct {
	cfg        Config
	objs       []client.Object
	prom       *fakeProm
	talos      *fakeTalos
	logs       *fakeLogs
	cephStatus *fakeCephStatus
	provider   *PodIdentity
	now        func() time.Time
	target     Target
	listErr    map[string]error // by unstructured list kind
}

func newFixture() *fixture {
	return &fixture{
		cfg:        testConfig(),
		objs:       healthyObjects(),
		provider:   &PodIdentity{Namespace: "jita-system", Name: "jita-talos-provider-0", UID: "pod-uid-jita-system-jita-talos-provider-0"},
		prom:       healthyProm(),
		cephStatus: &fakeCephStatus{st: healthyCephStatus()},
		talos: &fakeTalos{
			all:       healthyEtcdAll(),
			survivors: healthyEtcdSurvivors(),
		},
		logs: &fakeLogs{},
		target: Target{
			Name: "cp-2", Endpoint: "10.0.0.2:50000", IP: "10.0.0.2",
			EtcdEndpoints: map[string]string{"cp-1": "10.0.0.1:50000", "cp-2": "10.0.0.2:50000", "cp-3": "10.0.0.3:50000"},
		},
		listErr: map[string]error{},
	}
}

func (f *fixture) runErr(t *testing.T, ctx context.Context) (*v1alpha1.TalosMaintenanceStatus, error) {
	t.Helper()
	return Evaluate(ctx, f.cfg, f.sources(t), f.target)
}

func (f *fixture) sources(t *testing.T) Sources {
	t.Helper()
	now := f.now
	if now == nil {
		now = func() time.Time { return testNow }
	}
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
	var cephSrc CephStatusFetcher
	if f.cephStatus != nil {
		cephSrc = f.cephStatus
	}
	return Sources{
		Kube: kube, Prom: f.prom, Talos: f.talos, Logs: f.logs, CephStatus: cephSrc, ProviderPod: f.provider, Now: now,
	}
}

func (f *fixture) run(t *testing.T) *v1alpha1.TalosMaintenanceStatus {
	t.Helper()
	st, err := f.runErr(t, context.Background())
	if err != nil {
		t.Fatalf("Evaluate unexpected error: %v", err)
	}
	return st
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

// expectNoCanary fails if any gate message in st contains canary.
func expectNoCanary(t *testing.T, st *v1alpha1.TalosMaintenanceStatus, canary string) {
	t.Helper()
	for _, p := range st.Predicates {
		for _, g := range p.Gates {
			if strings.Contains(g.Message, canary) {
				t.Fatalf("gate %s/%s message %q publishes source error text", p.Name, g.Name, g.Message)
			}
		}
	}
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
	// Every observable gate passes, but each predicate still has required
	// facts without a read-only source, so none reports runbook readiness.
	wantManual := map[v1alpha1.TalosMaintenancePredicateName][]string{
		pre:     {"apiserver-readyz", "ceph-balancer", "mesh-live-traffic", "bgp"},
		window:  {"rgw-data-path"},
		safe:    {"boot-proof", "target-apiserver-readyz", "target-bgp"},
		restore: {"rgw-data-path", "mesh-live-traffic", "bgp"},
	}
	for _, p := range st.Predicates {
		if !p.ObservedSubsetPassed {
			t.Errorf("%s observed subset failed: %v", p.Name, failingGates(p))
		}
		if p.Passed {
			t.Errorf("%s reports runbook readiness although manual gates remain: %v", p.Name, p.ManualVerification)
		}
		if got := strings.Join(p.ManualVerification, ","); got != strings.Join(wantManual[p.Name], ",") {
			t.Errorf("%s manual verification = %q, want %q", p.Name, got, strings.Join(wantManual[p.Name], ","))
		}
		for _, g := range p.Gates {
			if g.Manual && (!g.Blocking || g.Result != v1alpha1.TalosGateUnknown) {
				t.Errorf("manual gate %s/%s must be blocking Unknown, got blocking=%v %s", p.Name, g.Name, g.Blocking, g.Result)
			}
		}
	}
	if st.ValidUntil == nil || !st.ValidUntil.After(testNow) || st.Expired {
		t.Fatalf("validUntil = %v, expired = %v", st.ValidUntil, st.Expired)
	}
	if st.KubeNodeName != "cp-2" || st.KubeNodeUID != "uid-cp-2" || st.KubeNodeIP != "10.0.0.2" {
		t.Fatalf("target identity = %s %s %s", st.KubeNodeName, st.KubeNodeUID, st.KubeNodeIP)
	}
	if st.ObservedAt.IsZero() || st.ObservedFinishedAt == nil || st.ObservedFinishedAt.Time.Before(st.ObservedAt.Time) {
		t.Fatalf("expected valid observation interval [observedAt, observedFinishedAt], got %v .. %v", st.ObservedAt, st.ObservedFinishedAt)
	}
	// All Prometheus queries must use the common evaluation timestamp.
	if len(f.prom.queryTimes) == 0 {
		t.Fatal("expected Prometheus queries")
	}
	for i, qt := range f.prom.queryTimes {
		if !qt.Equal(testNow) {
			t.Fatalf("query %d (%s) used time %v, want common evalTime %v", i, f.prom.queries[i], qt, testNow)
		}
	}
	// Workloads on cp-2: coredns-2 + web-1 = 2; Rook: osd-2 + osd-3 + mon-b = 3; DaemonSets: cilium + istio-cni + ztunnel = 3; Mirror: kube-apiserver = 1.
	if st.Pods == nil || st.Pods.Workloads != 2 || st.Pods.Rook != 3 || st.Pods.DaemonSets != 3 || st.Pods.Mirror != 1 {
		t.Fatalf("pod summary = %+v", st.Pods)
	}
	expectGate(t, st, pre, "ceph-balancer", v1alpha1.TalosGateUnknown, "manual verification required")
	expectGate(t, st, safe, "boot-proof", v1alpha1.TalosGateUnknown, "manual verification required")
	expectGate(t, st, pre, "apiserver-pods-ready", v1alpha1.TalosGatePass, "not a direct /readyz probe")
	expectGate(t, st, pre, "provider-placement", v1alpha1.TalosGatePass, "runs on cp-1, not the target")
	expectGate(t, st, window, "ceph-noout-scope", v1alpha1.TalosGatePass, "no per-host OSD flags")
	if got := Summary(st); !strings.HasPrefix(got, "maintenance check for cp-2: PreDisruption=observed-subset-pass(manual:apiserver-readyz,ceph-balancer,mesh-live-traffic,bgp) Window=observed-subset-pass(manual:rgw-data-path)") {
		t.Fatalf("summary = %q", got)
	}
}

func TestEvaluatePrometheusFreshnessAndErrorsAreUnknown(t *testing.T) {
	t.Run("stale ceph_health_status", func(t *testing.T) {
		f := newFixture()
		f.prom.samples["timestamp("+cq("ceph_health_status")+")"] = []Sample{
			{Labels: cephSrcLabels(), Value: float64(testNow.Add(-300 * time.Second).Unix())},
		}
		st := f.run(t)
		expectGate(t, st, pre, "ceph-health", v1alpha1.TalosGateUnknown, "300s old")
		expectGate(t, st, pre, "ceph-flags", v1alpha1.TalosGateUnknown, "300s old")
	})
	t.Run("mixed age series rejects stale sibling", func(t *testing.T) {
		f := newFixture()
		var ts []Sample
		for id := 0; id < 6; id++ {
			age := 10 * time.Second
			if id == 5 {
				age = 300 * time.Second
			}
			ts = append(ts, Sample{
				Labels: cephSrcLabels("ceph_daemon", fmt.Sprintf("osd.%d", id)),
				Value:  float64(testNow.Add(-age).Unix()),
			})
		}
		f.prom.samples["timestamp("+cq("ceph_osd_up")+")"] = ts
		st := f.run(t)
		expectGate(t, st, pre, "ceph-osds", v1alpha1.TalosGateUnknown, "300s old")
		expectGate(t, st, window, "ceph-osds-window", v1alpha1.TalosGateUnknown, "300s old")
	})
	t.Run("partial timestamp vector", func(t *testing.T) {
		f := newFixture()
		f.prom.samples["timestamp("+cq("ceph_osd_up")+")"] = []Sample{
			{Labels: cephSrcLabels("ceph_daemon", "osd.0"), Value: float64(testNow.Add(-10 * time.Second).Unix())},
		}
		expectGate(t, f.run(t), pre, "ceph-osds", v1alpha1.TalosGateUnknown, "timestamp samples")
	})
	t.Run("partial PG vector", func(t *testing.T) {
		f := newFixture()
		f.prom.samples[cq("ceph_pg_active")] = []Sample{
			{Labels: cephSrcLabels("pool_id", "1"), Value: 64},
		}
		st := f.run(t)
		expectGate(t, st, pre, "ceph-pgs-clean", v1alpha1.TalosGateUnknown, "has no series for pool pool2")
		expectGate(t, st, window, "ceph-pgs-active", v1alpha1.TalosGateUnknown, "has no series for pool pool2")
	})
	t.Run("duplicate series rejected", func(t *testing.T) {
		f := newFixture()
		f.prom.samples[cq("ceph_osd_up")] = append(f.prom.samples[cq("ceph_osd_up")],
			Sample{Labels: cephSrcLabels("ceph_daemon", "osd.0"), Value: 1})
		expectGate(t, f.run(t), pre, "ceph-osds", v1alpha1.TalosGateUnknown, "duplicate")
	})
	t.Run("duplicate PG pool_id across sources rejected", func(t *testing.T) {
		f := newFixture()
		other := cephSrcLabels("pool_id", "1")
		other["instance"] = "10.244.0.10:9283"
		f.prom.samples[cq("ceph_pg_total")] = append(f.prom.samples[cq("ceph_pg_total")], Sample{Labels: other, Value: 64})
		f.prom.samples[cq("ceph_pg_active")] = append(f.prom.samples[cq("ceph_pg_active")], Sample{Labels: other, Value: 64})
		f.prom.samples[cq("ceph_pg_clean")] = append(f.prom.samples[cq("ceph_pg_clean")], Sample{Labels: other, Value: 64})
		expectGate(t, f.run(t), pre, "ceph-pgs-clean", v1alpha1.TalosGateUnknown, "not the ceph_health_status exporter")
	})
	t.Run("NaN and future timestamp rejected", func(t *testing.T) {
		f := newFixture()
		f.prom.samples[cq("ceph_health_status")] = []Sample{{Labels: cephSrcLabels(), Value: math.NaN()}}
		expectGate(t, f.run(t), pre, "ceph-health", v1alpha1.TalosGateUnknown, "non-finite")

		f2 := newFixture()
		f2.prom.samples["timestamp("+cq("ceph_health_status")+")"] = []Sample{
			{Labels: cephSrcLabels(), Value: float64(testNow.Add(30 * time.Second).Unix())},
		}
		expectGate(t, f2.run(t), pre, "ceph-health", v1alpha1.TalosGateUnknown, "future sample timestamp")
	})
	t.Run("out of domain health_status and osd_up rejected", func(t *testing.T) {
		f := newFixture()
		f.prom.samples[cq("ceph_health_status")] = []Sample{{Labels: cephSrcLabels(), Value: 5}}
		expectGate(t, f.run(t), pre, "ceph-health", v1alpha1.TalosGateUnknown, "out of domain")

		f2 := newFixture()
		f2.prom.samples[cq("ceph_osd_up")][0].Value = 2
		expectGate(t, f2.run(t), pre, "ceph-osds", v1alpha1.TalosGateUnknown, "out-of-domain")
	})
	t.Run("absent health detail source without fresh HEALTH_OK CephCluster", func(t *testing.T) {
		f := newFixture()
		f.prom.samples[cq("ceph_health_detail")] = nil
		// Stale CephCluster CR cannot corroborate empty ceph_health_detail.
		for _, o := range f.objs {
			if u, ok := o.(*unstructured.Unstructured); ok && u.GroupVersionKind() == gvkCephCluster {
				_ = unstructured.SetNestedField(u.Object, testNow.Add(-time.Hour).Format(time.RFC3339), "status", "ceph", "lastChecked")
			}
		}
		st := f.run(t)
		expectGate(t, st, pre, "ceph-flags", v1alpha1.TalosGateUnknown, "returned no series")
		expectGate(t, st, window, "ceph-health-checks", v1alpha1.TalosGateUnknown, "returned no series")
	})
	t.Run("empty health detail corroborated by fresh HEALTH_OK CephCluster passes", func(t *testing.T) {
		f := newFixture()
		f.prom.samples[cq("ceph_health_detail")] = nil
		st := f.run(t)
		expectGate(t, st, pre, "ceph-flags", v1alpha1.TalosGatePass, "no global or per-host OSD flags")
		expectGate(t, st, window, "ceph-health-checks", v1alpha1.TalosGatePass, "")
	})
	t.Run("unhealthy ceph_health_status with empty health_detail is Unknown", func(t *testing.T) {
		f := newFixture()
		f.prom.samples[cq("ceph_health_status")] = []Sample{{Labels: cephSrcLabels(), Value: 1}}
		f.prom.samples[cq("ceph_health_detail")] = nil
		expectGate(t, f.run(t), window, "ceph-health-checks", v1alpha1.TalosGateUnknown, "reported 0 active checks")
	})
	t.Run("no samples", func(t *testing.T) {
		f := newFixture()
		f.prom.samples[cq("ceph_health_status")] = nil
		expectGate(t, f.run(t), pre, "ceph-health", v1alpha1.TalosGateUnknown, "returned no samples")
	})
	t.Run("query error", func(t *testing.T) {
		f := newFixture()
		f.prom.errs[cq("ceph_osd_up")] = errors.New("proxy: 503 CANARY-PROM")
		st := f.run(t)
		expectGate(t, st, pre, "ceph-osds", v1alpha1.TalosGateUnknown, redact.Withheld)
		expectGate(t, st, window, "ceph-osds-window", v1alpha1.TalosGateUnknown, redact.Withheld)
		expectNoCanary(t, st, "CANARY-PROM")
	})
	t.Run("stale memory", func(t *testing.T) {
		f := newFixture()
		f.prom.samples["timestamp(node_memory_MemAvailable_bytes)"] = []Sample{
			{Labels: map[string]string{"instance": "cp-1"}, Value: float64(testNow.Add(-10 * time.Second).Unix())},
			{Labels: map[string]string{"instance": "cp-2"}, Value: float64(testNow.Add(-10 * time.Second).Unix())},
			{Labels: map[string]string{"instance": "cp-3"}, Value: float64(testNow.Add(-900 * time.Second).Unix())},
		}
		expectGate(t, f.run(t), pre, "memory", v1alpha1.TalosGateUnknown, "900s old")
	})
	t.Run("metricSelector scopes Ceph queries", func(t *testing.T) {
		f := newFixture()
		f.cfg.Ceph.MetricSelector = map[string]string{"cluster": "prod"}
		sel := `{cluster="prod",namespace="rook-ceph"}`
		rekey := map[string][]Sample{}
		for k, v := range f.prom.samples {
			if strings.Contains(k, "ceph_") {
				for i := range v {
					v[i].Labels["cluster"] = "prod"
				}
			}
			rekey[strings.ReplaceAll(k, defaultCephSel, sel)] = v
		}
		f.prom.samples = rekey
		st := f.run(t)
		expectGate(t, st, pre, "ceph-health", v1alpha1.TalosGatePass, "HEALTH_OK")
		foundScoped := false
		for _, q := range f.prom.queries {
			if q == "ceph_health_status"+sel {
				foundScoped = true
			}
		}
		if !foundScoped {
			t.Fatalf("expected scoped query ceph_health_status%s, got %v", sel, f.prom.queries)
		}
	})
}

func TestEvaluateUnservedAPIsAndAbsentInventory(t *testing.T) {
	t.Run("unserved APIs are Unknown", func(t *testing.T) {
		f := newFixture()
		noMatch := &meta.NoKindMatchError{GroupKind: schema.GroupKind{Group: "x", Kind: "y"}}
		f.listErr["ClusterList"] = noMatch
		f.listErr["ApplicationList"] = noMatch
		f.listErr["CephClusterList"] = noMatch
		f.listErr["VirtualMachineInstanceList"] = noMatch
		st := f.run(t)
		expectGate(t, st, pre, "cnpg", v1alpha1.TalosGateUnknown, "not served")
		expectGate(t, st, pre, "argocd-health", v1alpha1.TalosGateUnknown, "not served")
		expectGate(t, st, pre, "ceph-cluster-status", v1alpha1.TalosGateUnknown, "not served")
		expectGate(t, st, pre, "target-vmis", v1alpha1.TalosGateUnknown, "not served")
		expectGate(t, st, window, "cnpg-rw-endpoints", v1alpha1.TalosGateUnknown, "not served")
	})
	t.Run("unserved KubeVirt passes when no liveMigrateVMIs configured", func(t *testing.T) {
		f := newFixture()
		f.cfg.LiveMigrateVMIs = nil
		f.listErr["VirtualMachineInstanceList"] = &meta.NoKindMatchError{GroupKind: schema.GroupKind{Group: "kubevirt.io", Kind: "VirtualMachineInstance"}}
		expectGate(t, f.run(t), pre, "target-vmis", v1alpha1.TalosGatePass, "not installed")
	})
	t.Run("empty required inventories fail", func(t *testing.T) {
		f := newFixture()
		var filtered []client.Object
		for _, o := range f.objs {
			if u, ok := o.(*unstructured.Unstructured); ok {
				switch u.GroupVersionKind() {
				case gvkCephBlockPool, gvkCNPGCluster, gvkArgoApp:
					continue
				}
			}
			filtered = append(filtered, o)
		}
		f.objs = filtered
		st := f.run(t)
		expectGate(t, st, pre, "ceph-pools", v1alpha1.TalosGateFail, "no Rook Ceph pools found")
		expectGate(t, st, pre, "cnpg", v1alpha1.TalosGateFail, "no CloudNativePG Clusters found")
		expectGate(t, st, pre, "cnpg-backups", v1alpha1.TalosGateFail, "no CloudNativePG Clusters found")
		expectGate(t, st, window, "cnpg-rw-endpoints", v1alpha1.TalosGateFail, "no CloudNativePG Clusters found")
		expectGate(t, st, pre, "argocd-sync", v1alpha1.TalosGateFail, "no Argo CD Applications found")
		expectGate(t, st, pre, "argocd-health", v1alpha1.TalosGateFail, "no Argo CD Applications found")
	})
	t.Run("future timestamps on CephCluster and CNPG backup are Unknown", func(t *testing.T) {
		f := newFixture()
		for _, o := range f.objs {
			if u, ok := o.(*unstructured.Unstructured); ok {
				switch u.GroupVersionKind() {
				case gvkCephCluster:
					_ = unstructured.SetNestedField(u.Object, testNow.Add(10*time.Minute).Format(time.RFC3339), "status", "ceph", "lastChecked")
				case gvkCNPGCluster:
					_ = unstructured.SetNestedField(u.Object, testNow.Add(10*time.Minute).Format(time.RFC3339), "status", "lastSuccessfulBackup")
				}
			}
		}
		st := f.run(t)
		expectGate(t, st, pre, "ceph-cluster-status", v1alpha1.TalosGateUnknown, "in the future")
		expectGate(t, st, pre, "cnpg-backups", v1alpha1.TalosGateUnknown, "in the future")
	})
}

func setOSD(f *fixture, id int, up, in float64) {
	set := func(q string, v float64) {
		for i := range f.prom.samples[q] {
			if f.prom.samples[q][i].Labels["ceph_daemon"] == fmt.Sprintf("osd.%d", id) {
				f.prom.samples[q][i].Value = v
			}
		}
	}
	set(cq("ceph_osd_up"), up)
	set(cq("ceph_osd_in"), in)
}

func TestEvaluateCephTopologyAndPools(t *testing.T) {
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
		f.prom.samples[cq("ceph_osd_metadata")][4].Labels["hostname"] = "cp-1"
		expectGate(t, f.run(t), pre, "ceph-osds", v1alpha1.TalosGateFail, "osd.4 reports host cp-1")
	})
	t.Run("absent OSD metadata is Unknown even for target in Window", func(t *testing.T) {
		f := newFixture()
		// Drop osd.2 (on target cp-2) from ceph_osd_metadata.
		var md []Sample
		for _, s := range f.prom.samples[cq("ceph_osd_metadata")] {
			if s.Labels["ceph_daemon"] != "osd.2" {
				md = append(md, s)
			}
		}
		f.prom.samples[cq("ceph_osd_metadata")] = md
		st := f.run(t)
		expectGate(t, st, pre, "ceph-osds", v1alpha1.TalosGateUnknown, "osd.2 missing from ceph_osd_metadata")
		expectGate(t, st, window, "ceph-osds-window", v1alpha1.TalosGateUnknown, "osd.2 missing from ceph_osd_metadata")
	})
	t.Run("unexpected OSD in metadata or in", func(t *testing.T) {
		f := newFixture()
		f.prom.samples[cq("ceph_osd_in")] = append(f.prom.samples[cq("ceph_osd_in")],
			Sample{Labels: cephSrcLabels("ceph_daemon", "osd.9"), Value: 1})
		expectGate(t, f.run(t), pre, "ceph-osds", v1alpha1.TalosGateFail, "unexpected osd.9")
	})
	t.Run("target mon out", func(t *testing.T) {
		f := newFixture()
		f.prom.samples[cq("ceph_mon_quorum_status")][1].Value = 0
		st := f.run(t)
		expectGate(t, st, pre, "ceph-mons", v1alpha1.TalosGateFail, "mon.b out of quorum")
		expectGate(t, st, window, "ceph-mons-window", v1alpha1.TalosGatePass, "2 of 3")
	})
	t.Run("moved mon fails via metadata or Pod placement", func(t *testing.T) {
		f := newFixture()
		f.prom.samples[cq("ceph_mon_metadata")][0].Labels["hostname"] = "cp-3"
		expectGate(t, f.run(t), pre, "ceph-mons", v1alpha1.TalosGateFail, "mon.a reports host cp-3")

		f2 := newFixture()
		findPod(f2, "rook-ceph", "rook-ceph-mon-a-x").Spec.NodeName = "cp-3"
		expectGate(t, f2.run(t), pre, "ceph-mons", v1alpha1.TalosGateFail, "rook-ceph-mon-a-x for mon.a scheduled on cp-3")
	})
	t.Run("absent mon placement is Unknown even for target in Window", func(t *testing.T) {
		f := newFixture()
		f.prom.samples[cq("ceph_mon_metadata")] = f.prom.samples[cq("ceph_mon_metadata")][:1]
		st := f.run(t)
		expectGate(t, st, pre, "ceph-mons", v1alpha1.TalosGateUnknown, "missing from ceph_mon_metadata")
		expectGate(t, st, window, "ceph-mons-window", v1alpha1.TalosGateUnknown, "missing from ceph_mon_metadata")
	})
	t.Run("duplicate mon ID across series is Unknown", func(t *testing.T) {
		f := newFixture()
		extra := cephSrcLabels("ceph_daemon", "mon.a")
		extra["instance"] = "10.244.0.10:9283"
		f.prom.samples[cq("ceph_mon_quorum_status")] = append(f.prom.samples[cq("ceph_mon_quorum_status")], Sample{Labels: extra, Value: 1})
		expectGate(t, f.run(t), pre, "ceph-mons", v1alpha1.TalosGateUnknown, "not the ceph_health_status exporter")
	})
	t.Run("survivor mon out", func(t *testing.T) {
		f := newFixture()
		f.prom.samples[cq("ceph_mon_quorum_status")][0].Value = 0
		expectGate(t, f.run(t), window, "ceph-mons-window", v1alpha1.TalosGateFail, "mon.a out of quorum")
	})
	t.Run("inactive PGs", func(t *testing.T) {
		f := newFixture()
		f.prom.samples[cq("ceph_pg_active")][0].Value = 55
		f.prom.samples[cq("ceph_pg_clean")][0].Value = 55
		expectGate(t, f.run(t), window, "ceph-pgs-active", v1alpha1.TalosGateFail, "9 of 129 PGs inactive")
	})
	t.Run("inconsistent PG counts clean > active is Unknown", func(t *testing.T) {
		f := newFixture()
		f.prom.samples[cq("ceph_pg_active")][0].Value = 55
		expectGate(t, f.run(t), window, "ceph-pgs-active", v1alpha1.TalosGateUnknown, "inconsistent PG counts")
	})
	t.Run("degraded but active is a window pass", func(t *testing.T) {
		f := newFixture()
		f.prom.samples[cq("ceph_health_status")] = []Sample{{Labels: cephSrcLabels(), Value: 1}}
		f.prom.samples[cq("ceph_pg_clean")][0].Value = 15
		f.prom.samples[cq("ceph_health_detail")] = []Sample{
			{Labels: cephSrcLabels("name", "PG_DEGRADED"), Value: 1},
			{Labels: cephSrcLabels("name", "OSD_FLAGS"), Value: 1},
		}
		setCephClusterHealth(f, "HEALTH_WARN", "PG_DEGRADED", "OSD_FLAGS")
		st := f.run(t)
		expectGate(t, st, pre, "ceph-pgs-clean", v1alpha1.TalosGateFail, "80 clean")
		expectGate(t, st, pre, "ceph-flags", v1alpha1.TalosGateFail, "OSD_FLAGS")
		expectGate(t, st, window, "ceph-pgs-active", v1alpha1.TalosGatePass, "")
		expectGate(t, st, window, "ceph-health-checks", v1alpha1.TalosGatePass, "")
	})
	t.Run("global noout fails the window", func(t *testing.T) {
		f := newFixture()
		f.prom.samples[cq("ceph_health_status")] = []Sample{{Labels: cephSrcLabels(), Value: 1}}
		f.prom.samples[cq("ceph_health_detail")] = []Sample{{Labels: cephSrcLabels("name", "OSDMAP_FLAGS"), Value: 1}}
		setCephClusterHealth(f, "HEALTH_WARN", "OSDMAP_FLAGS")
		expectGate(t, f.run(t), window, "ceph-health-checks", v1alpha1.TalosGateFail, "OSDMAP_FLAGS")
	})
	t.Run("ceph-pools without actuator configured is Unknown", func(t *testing.T) {
		f := newFixture()
		f.cephStatus = nil
		expectGate(t, f.run(t), pre, "ceph-pools", v1alpha1.TalosGateUnknown, "read-only Ceph actuator status is unavailable")
	})
	t.Run("ceph-pools live osd dump drift fails", func(t *testing.T) {
		f := newFixture()
		f.cephStatus.st.OSDMap.Pools[0].Size = 2
		f.cephStatus.st.OSDMap.Pools[0].MinSize = 1
		expectGate(t, f.run(t), pre, "ceph-pools", v1alpha1.TalosGateFail, "live pool replicapool size=2, want 3")
	})
}

func TestEvaluateWindowOffTargetPlacement(t *testing.T) {
	t.Run("healthy target hosting only Deployment backend fails Window", func(t *testing.T) {
		f := newFixture()
		// Move coredns-1 onto the target cp-2 so BOTH Ready replicas live on cp-2!
		p := findPod(f, "kube-system", "coredns-1")
		p.Spec.NodeName = "cp-2"
		p.Status.HostIP = "10.0.0.2"
		st := f.run(t)
		expectGate(t, st, pre, "workloads", v1alpha1.TalosGatePass, "")
		expectGate(t, st, window, "workloads-window", v1alpha1.TalosGateFail, "0 verified off-target Ready, need 1")
	})
	t.Run("unprovable Deployment Pod placement is Unknown in Window", func(t *testing.T) {
		f := newFixture()
		p := findPod(f, "kube-system", "coredns-1")
		p.Spec.NodeName = ""
		p.Status.HostIP = ""
		expectGate(t, f.run(t), window, "workloads-window", v1alpha1.TalosGateUnknown, "unprovable")
	})
	t.Run("terminating off-target Pod does not count as survivor", func(t *testing.T) {
		f := newFixture()
		p := findPod(f, "kube-system", "coredns-1")
		now := metav1.NewTime(testNow)
		p.Finalizers = []string{"test/hold"}
		p.DeletionTimestamp = &now
		expectGate(t, f.run(t), window, "workloads-window", v1alpha1.TalosGateFail, "0 verified off-target Ready, need 1")
	})
	t.Run("healthy target hosting only webhook endpoint fails Window", func(t *testing.T) {
		f := newFixture()
		wp := findPod(f, "cert-manager", "cert-manager-webhook-1")
		wp.Spec.NodeName = "cp-2"
		wp.Status.HostIP = "10.0.0.2"
		for _, o := range f.objs {
			if es, ok := o.(*discoveryv1.EndpointSlice); ok && es.Namespace == "cert-manager" {
				cp2 := "cp-2"
				es.Endpoints[0].NodeName = &cp2
			}
		}
		st := f.run(t)
		expectGate(t, st, pre, "webhooks", v1alpha1.TalosGatePass, "")
		expectGate(t, st, window, "webhooks", v1alpha1.TalosGateFail, "0 verified off-target")
	})
	t.Run("webhook endpoint with unprovable placement is Unknown in Window", func(t *testing.T) {
		f := newFixture()
		for _, o := range f.objs {
			if es, ok := o.(*discoveryv1.EndpointSlice); ok && es.Namespace == "cert-manager" {
				es.Endpoints[0].NodeName = nil
				es.Endpoints[0].TargetRef = nil
			}
		}
		expectGate(t, f.run(t), window, "webhooks", v1alpha1.TalosGateUnknown, "unprovable endpoint placement")
	})
	t.Run("healthy target hosting only CNPG rw endpoint fails PreDisruption and Window", func(t *testing.T) {
		f := newFixture()
		pg := findPod(f, "db", "postgres-1")
		pg.Spec.NodeName = "cp-2"
		pg.Status.HostIP = "10.0.0.2"
		for _, o := range f.objs {
			if es, ok := o.(*discoveryv1.EndpointSlice); ok && es.Namespace == "db" {
				cp2 := "cp-2"
				es.Endpoints[0].NodeName = &cp2
			}
		}
		st := f.run(t)
		expectGate(t, st, pre, "target-cnpg-handoff", v1alpha1.TalosGateFail, "db/postgres-1")
		if !gateOf(t, st, pre, "target-cnpg-handoff").Blocking {
			t.Fatal("target-cnpg-handoff must be blocking in PreDisruption")
		}
		expectGate(t, st, window, "cnpg-rw-endpoints", v1alpha1.TalosGateFail, "singleton primary on target")
	})
}

func TestEvaluateEtcdAndAPIServerIdentity(t *testing.T) {
	t.Run("target member unhealthy", func(t *testing.T) {
		f := newFixture()
		f.talos.all.Endpoints[1].StatusOK = false
		f.talos.all.Endpoints[1].StatusError = "connection refused"
		st := f.run(t)
		expectGate(t, st, pre, "etcd-members", v1alpha1.TalosGateFail, "status failed")
		expectGate(t, st, window, "etcd-survivors", v1alpha1.TalosGatePass, "")
	})
	t.Run("survivor unhealthy", func(t *testing.T) {
		f := newFixture()
		f.talos.survivors.Endpoints[1].StatusOK = false
		f.talos.survivors.Endpoints[1].StatusError = "timeout"
		expectGate(t, f.run(t), window, "etcd-survivors", v1alpha1.TalosGateFail, "status failed")
	})
	t.Run("2-voter cluster fails PreDisruption and Window", func(t *testing.T) {
		f := newFixture()
		f.target.EtcdEndpoints = map[string]string{"cp-1": "10.0.0.1:50000", "cp-2": "10.0.0.2:50000"}
		f.talos.all = EtcdObservation{
			Roster:   []EtcdMember{{ID: 1, Hostname: "cp-1"}, {ID: 2, Hostname: "cp-2"}},
			LeaderID: 1,
			Endpoints: []EtcdEndpointObservation{
				{Endpoint: "10.0.0.1:50000", MemberListOK: true, StatusOK: true, MemberID: 1, LeaderID: 1},
				{Endpoint: "10.0.0.2:50000", MemberListOK: true, StatusOK: true, MemberID: 2, LeaderID: 1},
			},
		}
		f.talos.survivors = EtcdObservation{
			Roster:   []EtcdMember{{ID: 1, Hostname: "cp-1"}, {ID: 2, Hostname: "cp-2"}},
			LeaderID: 1,
			Endpoints: []EtcdEndpointObservation{
				{Endpoint: "10.0.0.1:50000", MemberListOK: true, StatusOK: true, MemberID: 1, LeaderID: 1},
			},
		}
		f.talos.onEtcd = func(_ context.Context, eps []string) (EtcdObservation, error) {
			if len(eps) == 1 {
				return f.talos.survivors, nil
			}
			return f.talos.all, nil
		}
		st := f.run(t)
		expectGate(t, st, pre, "etcd-members", v1alpha1.TalosGateFail, "strict majority")
		expectGate(t, st, window, "etcd-survivors", v1alpha1.TalosGateFail, "strict majority")
	})
	t.Run("missing member hostname fails", func(t *testing.T) {
		f := newFixture()
		f.talos.all.Roster[2].Hostname = ""
		expectGate(t, f.run(t), pre, "etcd-members", v1alpha1.TalosGateFail, "empty hostname")
	})
	t.Run("partial local MemberList error fails", func(t *testing.T) {
		f := newFixture()
		f.talos.all.Endpoints[0].MemberListOK = false
		f.talos.all.Endpoints[0].MemberError = "unavailable"
		expectGate(t, f.run(t), pre, "etcd-members", v1alpha1.TalosGateFail, "member list failed")
	})
	t.Run("single-token member and status errors are withheld", func(t *testing.T) {
		f := newFixture()
		f.talos.all.Endpoints[0].MemberListOK = false
		f.talos.all.Endpoints[0].MemberError = "CANARY_TOKEN_MEMBER"
		f.talos.all.Endpoints[1].StatusOK = false
		f.talos.all.Endpoints[1].StatusError = "CANARY_TOKEN_STATUS"
		st := f.run(t)
		expectGate(t, st, pre, "etcd-members", v1alpha1.TalosGateFail, redact.Withheld)
		expectNoCanary(t, st, "CANARY_TOKEN_MEMBER")
		expectNoCanary(t, st, "CANARY_TOKEN_STATUS")
	})
	t.Run("mismatched endpoint to member identity fails", func(t *testing.T) {
		f := newFixture()
		// Endpoint 10.0.0.1:50000 (approved as cp-1) answers with member ID 3 (cp-3).
		f.talos.all.Endpoints[0].MemberID = 3
		f.talos.all.Endpoints[2].MemberID = 1
		expectGate(t, f.run(t), pre, "etcd-members", v1alpha1.TalosGateFail, `want "cp-1"`)
	})
	t.Run("wrong member set", func(t *testing.T) {
		f := newFixture()
		f.talos.all.Roster[2].Hostname = "old-node"
		expectGate(t, f.run(t), pre, "etcd-members", v1alpha1.TalosGateFail, `want "cp-3"`)
	})
	t.Run("non-mirror or wrong-HostIP kube-apiserver rejected", func(t *testing.T) {
		f := newFixture()
		p := findPod(f, "kube-system", "kube-apiserver-cp-2")
		p.Annotations = nil // no longer a static mirror Pod
		st := f.run(t)
		expectGate(t, st, pre, "apiserver-pods-ready", v1alpha1.TalosGateFail, "cp-2")
		expectGate(t, st, safe, "target-apiserver-pod-ready", v1alpha1.TalosGateFail, "cp-2")

		f2 := newFixture()
		findPod(f2, "kube-system", "kube-apiserver-cp-2").Status.HostIP = "10.0.0.99"
		expectGate(t, f2.run(t), pre, "apiserver-pods-ready", v1alpha1.TalosGateFail, "cp-2")
	})
	t.Run("alarms", func(t *testing.T) {
		f := newFixture()
		f.talos.alarms = []string{"10.0.0.1:50000: member 1 NOSPACE"}
		expectGate(t, f.run(t), pre, "etcd-alarms", v1alpha1.TalosGateFail, "NOSPACE")
	})
	t.Run("alarm query error", func(t *testing.T) {
		f := newFixture()
		f.talos.alarmsErr = errors.New("unavailable CANARY-ALARMS")
		st := f.run(t)
		expectGate(t, st, pre, "etcd-alarms", v1alpha1.TalosGateUnknown, redact.Withheld)
		expectNoCanary(t, st, "CANARY-ALARMS")
	})
	t.Run("talos unreachable", func(t *testing.T) {
		f := newFixture()
		f.talos.etcdErr = errors.New("dial timeout CANARY-ETCD")
		st := f.run(t)
		expectGate(t, st, pre, "etcd-members", v1alpha1.TalosGateUnknown, redact.Withheld)
		expectGate(t, st, safe, "etcd-members", v1alpha1.TalosGateUnknown, redact.Withheld)
		expectNoCanary(t, st, "CANARY-ETCD")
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

func TestEvaluateTargetPodsAndPDBSemantics(t *testing.T) {
	t.Run("PDB without slack", func(t *testing.T) {
		f := newFixture()
		for _, o := range f.objs {
			if b, ok := o.(*policyv1.PodDisruptionBudget); ok && b.Name == "web" {
				b.Status.DisruptionsAllowed = 0
			}
		}
		expectGate(t, f.run(t), pre, "target-pods", v1alpha1.TalosGateFail, "app/web-1 blocked by PDB web")
	})
	t.Run("empty selector {} matches all Pods in namespace while nil selector matches none", func(t *testing.T) {
		f := newFixture()
		one := intstr.FromInt32(1)
		// Replace web PDB with a nil-selector PDB (matches none) -> should Pass.
		for _, o := range f.objs {
			if b, ok := o.(*policyv1.PodDisruptionBudget); ok && b.Name == "web" {
				b.Spec.Selector = nil
				b.Status.DisruptionsAllowed = 0
			}
		}
		expectGate(t, f.run(t), pre, "target-pods", v1alpha1.TalosGatePass, "")

		// Now add an empty selector {} PDB with 0 disruptionsAllowed -> must match app/web-1 and Fail!
		f.objs = append(f.objs, &policyv1.PodDisruptionBudget{
			ObjectMeta: metav1.ObjectMeta{Namespace: "app", Name: "catch-all", Generation: 1},
			Spec:       policyv1.PodDisruptionBudgetSpec{MaxUnavailable: &one, Selector: &metav1.LabelSelector{}},
			Status:     policyv1.PodDisruptionBudgetStatus{ObservedGeneration: 1, DisruptionsAllowed: 0},
		})
		expectGate(t, f.run(t), pre, "target-pods", v1alpha1.TalosGateFail, "app/web-1 blocked by PDB catch-all")
	})
	t.Run("overlapping PDBs reject healthy Pod", func(t *testing.T) {
		f := newFixture()
		one := intstr.FromInt32(1)
		f.objs = append(f.objs, &policyv1.PodDisruptionBudget{
			ObjectMeta: metav1.ObjectMeta{Namespace: "app", Name: "web-overlap", Generation: 1},
			Spec:       policyv1.PodDisruptionBudgetSpec{MaxUnavailable: &one, Selector: &metav1.LabelSelector{MatchLabels: map[string]string{"app": "web"}}},
			Status:     policyv1.PodDisruptionBudgetStatus{ObservedGeneration: 1, DisruptionsAllowed: 2},
		})
		expectGate(t, f.run(t), pre, "target-pods", v1alpha1.TalosGateFail, "multiple PDBs")
	})
	t.Run("stale PDB observedGeneration fails", func(t *testing.T) {
		f := newFixture()
		for _, o := range f.objs {
			if b, ok := o.(*policyv1.PodDisruptionBudget); ok && b.Name == "web" {
				b.Generation = 3
				b.Status.ObservedGeneration = 2
			}
		}
		expectGate(t, f.run(t), pre, "target-pods", v1alpha1.TalosGateFail, "observedGeneration 2 != generation 3")
	})
	t.Run("shared disruptionsAllowed accounted conservatively across target Pods", func(t *testing.T) {
		f := newFixture()
		// Add a second healthy Pod matched by the same "web" PDB (DisruptionsAllowed == 1).
		p2 := readyPod("app", "web-2", "cp-2", map[string]string{"app": "web"}, ctrlOwner("ReplicaSet", "web-abc"))
		p2.Annotations = map[string]string{"ambient.istio.io/redirection": "enabled"}
		f.objs = append(f.objs, p2)
		expectGate(t, f.run(t), pre, "target-pods", v1alpha1.TalosGateFail, "app/web-2 blocked by PDB web")
	})
	t.Run("unready Pod with AlwaysAllow vs IfHealthyBudget", func(t *testing.T) {
		f := newFixture()
		p := findPod(f, "app", "web-1")
		p.Status.Conditions = []corev1.PodCondition{{Type: corev1.PodReady, Status: corev1.ConditionFalse}}
		for _, o := range f.objs {
			if b, ok := o.(*policyv1.PodDisruptionBudget); ok && b.Name == "web" {
				b.Status.DisruptionsAllowed = 0
				b.Status.CurrentHealthy = 1
				b.Status.DesiredHealthy = 2
			}
		}
		// Default IfHealthyBudget with CurrentHealthy < DesiredHealthy -> Fail.
		expectGate(t, f.run(t), pre, "target-pods", v1alpha1.TalosGateFail, "IfHealthyBudget")

		// Switch to AlwaysAllow -> Pass even with DisruptionsAllowed == 0!
		always := policyv1.AlwaysAllow
		for _, o := range f.objs {
			if b, ok := o.(*policyv1.PodDisruptionBudget); ok && b.Name == "web" {
				b.Spec.UnhealthyPodEvictionPolicy = &always
			}
		}
		expectGate(t, f.run(t), pre, "target-pods", v1alpha1.TalosGatePass, "")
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

func TestEvaluatePropagatesContextCancellation(t *testing.T) {
	f := newFixture()
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	st, err := f.runErr(t, ctx)
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("expected context.Canceled from Evaluate, got st=%+v err=%v", st, err)
	}
	if st != nil {
		t.Fatalf("expected nil status on cancelled Evaluate, got %+v", st)
	}
}

func TestEvaluateClusterGates(t *testing.T) {
	t.Run("pending pod after grace", func(t *testing.T) {
		f := newFixture()
		p := readyPod("app", "stuck", "", nil, ctrlOwner("ReplicaSet", "x"))
		p.Status.Phase = corev1.PodPending
		f.objs = append(f.objs, p)
		expectGate(t, f.run(t), restore, "pending-pods", v1alpha1.TalosGateFail, "app/stuck")
	})
	t.Run("new pod creating containers is within grace", func(t *testing.T) {
		f := newFixture()
		p := readyPod("app", "new", "cp-1", nil, ctrlOwner("ReplicaSet", "x"))
		p.Status.Phase = corev1.PodPending
		p.Status.Conditions = []corev1.PodCondition{{Type: corev1.PodScheduled, Status: corev1.ConditionTrue}}
		p.Status.ContainerStatuses = []corev1.ContainerStatus{{Name: "main", State: corev1.ContainerState{
			Waiting: &corev1.ContainerStateWaiting{Reason: "ContainerCreating"}}}}
		p.CreationTimestamp = metav1.NewTime(testNow.Add(-time.Minute))
		f.objs = append(f.objs, p)
		expectGate(t, f.run(t), restore, "pending-pods", v1alpha1.TalosGatePass, "")
	})
	t.Run("recently bound pending pod without statuses is Unknown", func(t *testing.T) {
		f := newFixture()
		p := readyPod("app", "unreported", "cp-1", nil, ctrlOwner("ReplicaSet", "x"))
		p.Status.Phase = corev1.PodPending
		p.Status.Conditions = []corev1.PodCondition{{Type: corev1.PodScheduled, Status: corev1.ConditionTrue}}
		p.Status.ContainerStatuses = nil
		p.Status.InitContainerStatuses = nil
		p.CreationTimestamp = metav1.NewTime(testNow.Add(-time.Minute))
		f.objs = append(f.objs, p)
		expectGate(t, f.run(t), restore, "pending-pods", v1alpha1.TalosGateUnknown, "no container startup status")
	})
	t.Run("grace deadline caps validUntil", func(t *testing.T) {
		f := newFixture()
		p := readyPod("app", "starting", "cp-1", nil, ctrlOwner("ReplicaSet", "x"))
		p.Status.Phase = corev1.PodPending
		p.Status.Conditions = []corev1.PodCondition{{Type: corev1.PodScheduled, Status: corev1.ConditionTrue}}
		p.Status.ContainerStatuses = []corev1.ContainerStatus{{Name: "main", State: corev1.ContainerState{
			Waiting: &corev1.ContainerStateWaiting{Reason: "ContainerCreating"}}}}
		created := testNow.Add(-pendingGracePeriod + 15*time.Second)
		p.CreationTimestamp = metav1.NewTime(created)
		f.objs = append(f.objs, p)
		st := f.run(t)
		expectGate(t, st, restore, "pending-pods", v1alpha1.TalosGatePass, "")
		if want := created.Add(pendingGracePeriod); st.ValidUntil == nil || !st.ValidUntil.Time.Equal(want) {
			t.Fatalf("validUntil = %v, want grace deadline %v", st.ValidUntil, want)
		}
	})
	t.Run("new unscheduled pending pod gets no grace", func(t *testing.T) {
		f := newFixture()
		p := readyPod("app", "unscheduled", "", nil, ctrlOwner("ReplicaSet", "x"))
		p.Status.Phase = corev1.PodPending
		p.Status.Conditions = []corev1.PodCondition{{Type: corev1.PodScheduled, Status: corev1.ConditionFalse}}
		p.CreationTimestamp = metav1.NewTime(testNow.Add(-time.Minute))
		f.objs = append(f.objs, p)
		expectGate(t, f.run(t), restore, "pending-pods", v1alpha1.TalosGateFail, "app/unscheduled")
	})
	t.Run("new pending pod with an image pull error gets no grace", func(t *testing.T) {
		f := newFixture()
		p := readyPod("app", "pull", "cp-1", nil, ctrlOwner("ReplicaSet", "x"))
		p.Status.Phase = corev1.PodPending
		p.Status.Conditions = []corev1.PodCondition{{Type: corev1.PodScheduled, Status: corev1.ConditionTrue}}
		p.Status.ContainerStatuses = []corev1.ContainerStatus{{Name: "main", State: corev1.ContainerState{
			Waiting: &corev1.ContainerStateWaiting{Reason: "ImagePullBackOff"}}}}
		p.CreationTimestamp = metav1.NewTime(testNow.Add(-time.Minute))
		f.objs = append(f.objs, p)
		expectGate(t, f.run(t), restore, "pending-pods", v1alpha1.TalosGateFail, "app/pull")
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
		f.logs.err = errors.New("x509: certificate signed by unknown authority CANARY-LOGS")
		st := f.run(t)
		expectGate(t, st, safe, "target-kubelet-tls", v1alpha1.TalosGateFail, "reading logs of kube-system/")
		expectNoCanary(t, st, "CANARY-LOGS")
	})
	t.Run("kubelet log probe TLS failure keeps its category", func(t *testing.T) {
		f := newFixture()
		f.logs.err = fmt.Errorf("get logs: %w", x509.UnknownAuthorityError{})
		expectGate(t, f.run(t), safe, "target-kubelet-tls", v1alpha1.TalosGateFail, "TLS certificate error")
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
				u.Object["status"] = bgpStatus(bgpPeer("idle", bgpRoutes("ipv4", "unicast", 0)))
			}
		}
		st := f.run(t)
		expectGate(t, st, pre, "bgp", v1alpha1.TalosGateFail, `cp-3 peer axolotl/router is "idle"`)
		expectGate(t, st, safe, "target-bgp", v1alpha1.TalosGateUnknown, "no observation time")
	})
	t.Run("workload below window minimum", func(t *testing.T) {
		f := newFixture()
		for _, o := range f.objs {
			if d, ok := o.(*appsv1.Deployment); ok {
				d.Status.ReadyReplicas = 0
				d.Status.AvailableReplicas = 0
			}
		}
		findPod(f, "kube-system", "coredns-1").Status.Conditions = nil
		findPod(f, "kube-system", "coredns-2").Status.Conditions = nil
		st := f.run(t)
		expectGate(t, st, window, "workloads-window", v1alpha1.TalosGateFail, "0 verified off-target Ready, need 1")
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
		f.objs = append(f.objs, &policyv1.PodDisruptionBudget{ObjectMeta: metav1.ObjectMeta{Namespace: "rook-ceph", Name: "rook-ceph-osd-host-cp-1", Generation: 1}, Status: policyv1.PodDisruptionBudgetStatus{ObservedGeneration: 1}})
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
	if _, err := Evaluate(context.Background(), f.cfg, Sources{Kube: kube, Prom: f.prom, Talos: f.talos, Logs: f.logs,
		Now: func() time.Time { return testNow }}, f.target); err != nil {
		t.Fatalf("Evaluate: %v", err)
	}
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

// setCephClusterHealth sets the CephCluster CR's health and the complete list
// of active checks in status.ceph.details.
func setCephClusterHealth(f *fixture, health string, checks ...string) {
	for _, o := range f.objs {
		u, ok := o.(*unstructured.Unstructured)
		if !ok || u.GroupVersionKind() != gvkCephCluster {
			continue
		}
		details := map[string]any{}
		for _, c := range checks {
			details[c] = map[string]any{"message": c, "severity": health}
		}
		_ = unstructured.SetNestedField(u.Object, health, "status", "ceph", "health")
		_ = unstructured.SetNestedMap(u.Object, details, "status", "ceph", "details")
	}
}
