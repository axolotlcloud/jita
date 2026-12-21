package maintenance

import (
	"errors"
	"fmt"
	"math"
	"slices"
	"strconv"
	"strings"
	"time"

	appsv1 "k8s.io/api/apps/v1"
	certificatesv1 "k8s.io/api/certificates/v1"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/labels"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"sigs.k8s.io/controller-runtime/pkg/client"
)

var (
	gvkCephCluster    = schema.GroupVersionKind{Group: "ceph.rook.io", Version: "v1", Kind: "CephCluster"}
	gvkCephBlockPool  = schema.GroupVersionKind{Group: "ceph.rook.io", Version: "v1", Kind: "CephBlockPool"}
	gvkCephObjStore   = schema.GroupVersionKind{Group: "ceph.rook.io", Version: "v1", Kind: "CephObjectStore"}
	gvkCephFilesystem = schema.GroupVersionKind{Group: "ceph.rook.io", Version: "v1", Kind: "CephFilesystem"}
	gvkCNPGCluster    = schema.GroupVersionKind{Group: "postgresql.cnpg.io", Version: "v1", Kind: "Cluster"}
	gvkArgoApp        = schema.GroupVersionKind{Group: "argoproj.io", Version: "v1alpha1", Kind: "Application"}
	gvkVMI            = schema.GroupVersionKind{Group: "kubevirt.io", Version: "v1", Kind: "VirtualMachineInstance"}
	gvkBGPNodeConfigs = []schema.GroupVersionKind{
		{Group: "cilium.io", Version: "v2", Kind: "CiliumBGPNodeConfig"},
		{Group: "cilium.io", Version: "v2alpha1", Kind: "CiliumBGPNodeConfig"},
	}
)

// cephWindowHealthChecks are the Ceph health checks expected while one host
// is down under Rook's per-host noout. A global noout (OSDMAP_FLAGS) is not
// expected and fails the window predicate.
var cephWindowHealthChecks = map[string]bool{
	"OSD_FLAGS": true, "OSD_DOWN": true, "OSD_HOST_DOWN": true, "PG_DEGRADED": true, "MON_DOWN": true,
}

const (
	recentCrashWindow  = time.Hour
	pendingGracePeriod = 5 * time.Minute
	bytesPerGiB        = 1 << 30
)

func nestedString(obj map[string]any, fields ...string) (string, bool, error) {
	return unstructured.NestedString(obj, fields...)
}

func nestedInt(obj map[string]any, fields ...string) (int64, bool) {
	v, found, err := unstructured.NestedFieldNoCopy(obj, fields...)
	if err != nil || !found {
		return 0, false
	}
	switch n := v.(type) {
	case int64:
		return n, true
	case int:
		return int64(n), true
	case float64:
		return int64(n), true
	}
	return 0, false
}

func conditionStatus(obj map[string]any, condType string) string {
	conds, _, _ := unstructured.NestedSlice(obj, "status", "conditions")
	for _, c := range conds {
		m, ok := c.(map[string]any)
		if !ok {
			continue
		}
		if m["type"] == condType {
			s, _ := m["status"].(string)
			return s
		}
	}
	return ""
}

// --- etcd and Kubernetes control plane ---

func gateEtcdMembers(s *snapshot) outcome {
	obs, err := s.EtcdAll()
	if err != nil {
		return unknown(err)
	}
	want := s.t.etcdNames()
	if obs.Members != len(want) {
		return fail("%d voting etcd members, want %d (%s)", obs.Members, len(want), strings.Join(want, ", "))
	}
	if obs.HealthyMembers != obs.Members {
		return fail("%d/%d voting etcd members healthy; errors: %s", obs.HealthyMembers, obs.Members, summarize(obs.Errors))
	}
	if len(obs.VoterHostnames) > 0 {
		voters := slices.Sorted(slices.Values(obs.VoterHostnames))
		healthy := slices.Sorted(slices.Values(obs.HealthyHostnames))
		if !slices.Equal(voters, want) || !slices.Equal(healthy, want) {
			return fail("etcd voters %v (healthy %v) do not match expected members %v", voters, healthy, want)
		}
	}
	return pass("%d/%d voting members healthy with one agreed leader", obs.HealthyMembers, obs.Members)
}

func gateEtcdSurvivors(s *snapshot) outcome {
	obs, err := s.EtcdSurvivors()
	if err != nil {
		return unknown(err)
	}
	var want []string
	for _, n := range s.t.etcdNames() {
		if n != s.t.Name {
			want = append(want, n)
		}
	}
	healthy := slices.Sorted(slices.Values(obs.HealthyHostnames))
	if len(obs.HealthyHostnames) == 0 {
		if obs.HealthyMembers < len(want) {
			return fail("%d of %d non-target etcd members healthy", obs.HealthyMembers, len(want))
		}
	} else if !slices.Equal(healthy, want) {
		return fail("healthy non-target etcd members %v, want %v", healthy, want)
	}
	if obs.HealthyMembers <= obs.Members/2 {
		return fail("etcd quorum lost: %d/%d healthy", obs.HealthyMembers, obs.Members)
	}
	return pass("non-target members %v healthy and agreeing (%d/%d voters healthy)", want, obs.HealthyMembers, obs.Members)
}

func gateEtcdAlarms(s *snapshot) outcome {
	alarms, err := s.EtcdAlarms()
	if err != nil {
		return unknown(err)
	}
	if len(alarms) > 0 {
		return fail("active etcd alarms: %s", summarize(alarms))
	}
	return pass("no etcd alarms")
}

func gateNodes(s *snapshot) outcome {
	nodes, err := s.Nodes()
	if err != nil {
		return unknown(err)
	}
	if _, err := s.TargetNode(); err != nil {
		return fail("%v", err)
	}
	var bad []string
	kubelets := map[string]bool{}
	images := map[string]bool{}
	for i := range nodes {
		n := &nodes[i]
		if !isNodeReady(n) {
			bad = append(bad, n.Name+" NotReady")
		}
		if n.Spec.Unschedulable {
			bad = append(bad, n.Name+" cordoned")
		}
		kubelets[n.Status.NodeInfo.KubeletVersion] = true
		images[n.Status.NodeInfo.OSImage] = true
	}
	if len(bad) > 0 {
		return fail("%s", summarize(bad))
	}
	if len(kubelets) != 1 || len(images) != 1 {
		return fail("nodes disagree on versions: kubelet %v, OS image %v", keys(kubelets), keys(images))
	}
	return pass("%d nodes Ready and schedulable on %s, %s", len(nodes), keys(kubelets)[0], keys(images)[0])
}

func gateOtherNodesReady(s *snapshot) outcome {
	nodes, err := s.Nodes()
	if err != nil {
		return unknown(err)
	}
	target, err := s.TargetNode()
	if err != nil {
		return unknown(err)
	}
	var bad []string
	for i := range nodes {
		if nodes[i].Name != target.Name && !isNodeReady(&nodes[i]) {
			bad = append(bad, nodes[i].Name)
		}
	}
	if len(bad) > 0 {
		return fail("non-target nodes NotReady: %s", summarize(bad))
	}
	return pass("all %d non-target nodes Ready", len(nodes)-1)
}

func gateTargetReady(s *snapshot) outcome {
	target, err := s.TargetNode()
	if err != nil {
		return unknown(err)
	}
	if !isNodeReady(target) {
		return fail("node %s is not Ready", target.Name)
	}
	return pass("node %s (UID %s) Ready", target.Name, target.UID)
}

func isAPIServerPod(p *corev1.Pod) bool {
	return p.Namespace == metav1.NamespaceSystem &&
		(p.Labels["k8s-app"] == "kube-apiserver" || p.Labels["component"] == "kube-apiserver")
}

func gateAPIServers(s *snapshot) outcome {
	pods, err := s.Pods()
	if err != nil {
		return unknown(err)
	}
	readyByNode := map[string]bool{}
	var notReady []string
	for i := range pods {
		p := &pods[i]
		if !isAPIServerPod(p) || isTerminated(p) {
			continue
		}
		if isPodReady(p) {
			readyByNode[p.Spec.NodeName] = true
		} else {
			notReady = append(notReady, p.Name)
		}
	}
	want := len(s.t.EtcdEndpoints)
	if len(notReady) > 0 || len(readyByNode) != want {
		return fail("%d kube-apiserver Pods Ready, want %d; not Ready: %s", len(readyByNode), want, summarize(notReady))
	}
	return pass("%d kube-apiserver Pods Ready", len(readyByNode))
}

func gateTargetAPIServer(s *snapshot) outcome {
	if _, ok := s.t.EtcdEndpoints[s.t.Name]; !ok {
		return pass("%s is not a control-plane node", s.t.Name)
	}
	target, err := s.TargetNode()
	if err != nil {
		return unknown(err)
	}
	pods, err := s.Pods()
	if err != nil {
		return unknown(err)
	}
	for i := range pods {
		p := &pods[i]
		if isAPIServerPod(p) && p.Spec.NodeName == target.Name && isPodReady(p) {
			return pass("kube-apiserver Ready on %s", target.Name)
		}
	}
	return fail("no Ready kube-apiserver Pod on %s", target.Name)
}

func csrPending(c *certificatesv1.CertificateSigningRequest) bool {
	for _, cond := range c.Status.Conditions {
		switch cond.Type {
		case certificatesv1.CertificateApproved, certificatesv1.CertificateDenied, certificatesv1.CertificateFailed:
			return false
		}
	}
	return true
}

func gateCSRs(targetOnly bool) func(*snapshot) outcome {
	return func(s *snapshot) outcome {
		csrs, err := s.CSRs()
		if err != nil {
			return unknown(err)
		}
		user := ""
		if targetOnly {
			target, err := s.TargetNode()
			if err != nil {
				return unknown(err)
			}
			user = "system:node:" + target.Name
		}
		var pending []string
		for i := range csrs {
			if csrPending(&csrs[i]) && (user == "" || csrs[i].Spec.Username == user) {
				pending = append(pending, csrs[i].Name)
			}
		}
		if len(pending) > 0 {
			return fail("pending CSRs: %s", summarize(pending))
		}
		return pass("no pending CSRs")
	}
}

// --- Ceph (Prometheus via the API server proxy, plus Rook CRs) ---

func cephFresh(s *snapshot) error { return s.Fresh("ceph_health_status") }

func gateCephHealth(s *snapshot) outcome {
	if err := cephFresh(s); err != nil {
		return unknown(err)
	}
	v, err := s.Scalar("max(ceph_health_status)")
	if err != nil {
		return unknown(err)
	}
	if v != 0 {
		checks, _ := activeHealthChecks(s)
		return fail("ceph_health_status=%v (0 is HEALTH_OK); active checks: %s", v, summarize(checks))
	}
	return pass("HEALTH_OK")
}

func activeHealthChecks(s *snapshot) ([]string, error) {
	samples, err := s.Query("ceph_health_detail == 1")
	if err != nil {
		return nil, err
	}
	var names []string
	for _, smp := range samples {
		if n := smp.Labels["name"]; n != "" && !slices.Contains(names, n) {
			names = append(names, n)
		}
	}
	slices.Sort(names)
	return names, nil
}

// osdStates returns up and in values keyed by OSD ID, plus the hostname from
// ceph_osd_metadata.
func osdStates(s *snapshot) (up, in map[int]float64, host map[int]string, err error) {
	if err := cephFresh(s); err != nil {
		return nil, nil, nil, err
	}
	parse := func(q string) (map[int]float64, error) {
		samples, err := s.Query(q)
		if err != nil {
			return nil, err
		}
		out := map[int]float64{}
		for _, smp := range samples {
			id, ok := osdID(smp.Labels["ceph_daemon"])
			if !ok {
				return nil, fmt.Errorf("%s: unexpected ceph_daemon %q", q, smp.Labels["ceph_daemon"])
			}
			out[id] = smp.Value
		}
		return out, nil
	}
	if up, err = parse("ceph_osd_up"); err != nil {
		return nil, nil, nil, err
	}
	if in, err = parse("ceph_osd_in"); err != nil {
		return nil, nil, nil, err
	}
	meta, err := s.Query("ceph_osd_metadata")
	if err != nil {
		return nil, nil, nil, err
	}
	host = map[int]string{}
	for _, smp := range meta {
		if id, ok := osdID(smp.Labels["ceph_daemon"]); ok {
			host[id] = smp.Labels["hostname"]
		}
	}
	return up, in, host, nil
}

func osdID(daemon string) (int, bool) {
	rest, ok := strings.CutPrefix(daemon, "osd.")
	if !ok {
		return 0, false
	}
	id, err := strconv.Atoi(rest)
	return id, err == nil && id >= 0
}

// expectedOSDs maps each configured OSD ID to its host.
func expectedOSDs(cfg *CephConfig) map[int]string {
	out := map[int]string{}
	for host, ids := range cfg.OSDs {
		for _, id := range ids {
			out[id] = host
		}
	}
	return out
}

func checkOSDs(s *snapshot, allowDownHost string) outcome {
	up, in, host, err := osdStates(s)
	if err != nil {
		return unknown(err)
	}
	want := expectedOSDs(s.cfg.Ceph)
	var bad []string
	for id := range up {
		if _, ok := want[id]; !ok {
			bad = append(bad, fmt.Sprintf("unexpected osd.%d", id))
		}
	}
	downOnTarget := 0
	for id, h := range want {
		if mh, ok := host[id]; ok && mh != h {
			bad = append(bad, fmt.Sprintf("osd.%d reports host %s, want %s", id, mh, h))
		}
		u, okU := up[id]
		i, okI := in[id]
		switch {
		case !okU || !okI:
			bad = append(bad, fmt.Sprintf("osd.%d missing from metrics", id))
		case u == 1 && i == 1:
		case allowDownHost != "" && h == allowDownHost && i == 1:
			downOnTarget++
		default:
			bad = append(bad, fmt.Sprintf("osd.%d up=%v in=%v (host %s)", id, u, i, h))
		}
	}
	if len(bad) > 0 {
		return fail("%s", summarize(bad))
	}
	if allowDownHost != "" {
		return pass("only target-host OSDs may be down; %d of them down, all OSDs in", downOnTarget)
	}
	return pass("all %d expected OSDs up and in", len(want))
}

func gateCephOSDsAll(s *snapshot) outcome { return checkOSDs(s, "") }

func gateCephOSDsWindow(s *snapshot) outcome {
	target, err := s.TargetNode()
	if err != nil {
		return unknown(err)
	}
	return checkOSDs(s, target.Name)
}

func monQuorum(s *snapshot) (map[string]float64, error) {
	if err := cephFresh(s); err != nil {
		return nil, err
	}
	samples, err := s.Query("ceph_mon_quorum_status")
	if err != nil {
		return nil, err
	}
	out := map[string]float64{}
	for _, smp := range samples {
		if name, ok := strings.CutPrefix(smp.Labels["ceph_daemon"], "mon."); ok {
			out[name] = smp.Value
		}
	}
	return out, nil
}

func checkMons(s *snapshot, allowOutHost string) outcome {
	q, err := monQuorum(s)
	if err != nil {
		return unknown(err)
	}
	var bad []string
	inQuorum := 0
	for name := range q {
		if _, ok := s.cfg.Ceph.Mons[name]; !ok {
			bad = append(bad, "unexpected mon."+name)
		}
	}
	for name, host := range s.cfg.Ceph.Mons {
		v, ok := q[name]
		switch {
		case ok && v == 1:
			inQuorum++
		case allowOutHost != "" && host == allowOutHost:
		case !ok:
			bad = append(bad, "mon."+name+" missing from metrics")
		default:
			bad = append(bad, "mon."+name+" out of quorum")
		}
	}
	if len(bad) > 0 {
		return fail("%s", summarize(bad))
	}
	if inQuorum <= len(s.cfg.Ceph.Mons)/2 {
		return fail("only %d of %d mons in quorum", inQuorum, len(s.cfg.Ceph.Mons))
	}
	return pass("%d of %d mons in quorum", inQuorum, len(s.cfg.Ceph.Mons))
}

func gateCephMonsAll(s *snapshot) outcome { return checkMons(s, "") }

func gateCephMonsWindow(s *snapshot) outcome {
	target, err := s.TargetNode()
	if err != nil {
		return unknown(err)
	}
	return checkMons(s, target.Name)
}

func pgCounts(s *snapshot) (total, active, clean float64, err error) {
	if err := cephFresh(s); err != nil {
		return 0, 0, 0, err
	}
	if total, err = s.Scalar("sum(ceph_pg_total)"); err != nil {
		return
	}
	if active, err = s.Scalar("sum(ceph_pg_active)"); err != nil {
		return
	}
	clean, err = s.Scalar("sum(ceph_pg_clean)")
	return
}

func gateCephPGsClean(s *snapshot) outcome {
	total, active, clean, err := pgCounts(s)
	if err != nil {
		return unknown(err)
	}
	if total <= 0 || active != total || clean != total {
		return fail("%v of %v PGs active, %v clean", active, total, clean)
	}
	return pass("all %v PGs active+clean", total)
}

func gateCephPGsActive(s *snapshot) outcome {
	total, active, _, err := pgCounts(s)
	if err != nil {
		return unknown(err)
	}
	if total <= 0 || active != total {
		return fail("%v of %v PGs inactive", total-active, total)
	}
	return pass("all %v PGs active", total)
}

func gateCephFlags(s *snapshot) outcome {
	if err := cephFresh(s); err != nil {
		return unknown(err)
	}
	checks, err := activeHealthChecks(s)
	if err != nil {
		return unknown(err)
	}
	var flags []string
	for _, c := range checks {
		if c == "OSDMAP_FLAGS" || c == "OSD_FLAGS" {
			flags = append(flags, c)
		}
	}
	if len(flags) > 0 {
		return fail("OSD flags are set (%s): a global or per-host noout/noin/... flag is active", strings.Join(flags, ", "))
	}
	return pass("no global or per-host OSD flags")
}

func gateCephWindowChecks(s *snapshot) outcome {
	if err := cephFresh(s); err != nil {
		return unknown(err)
	}
	checks, err := activeHealthChecks(s)
	if err != nil {
		return unknown(err)
	}
	var unexpected []string
	for _, c := range checks {
		if !cephWindowHealthChecks[c] {
			unexpected = append(unexpected, c)
		}
	}
	if len(unexpected) > 0 {
		return fail("unexpected Ceph health checks: %s", summarize(unexpected))
	}
	return pass("health checks within the expected set: %s", summarize(checks))
}

func gateCephCapacity(s *snapshot) outcome {
	if err := cephFresh(s); err != nil {
		return unknown(err)
	}
	used, err := s.Scalar("sum(ceph_cluster_total_used_bytes) / sum(ceph_cluster_total_bytes) * 100")
	if err != nil {
		return unknown(err)
	}
	if math.IsNaN(used) || used > float64(s.cfg.Ceph.MaxUsedPercent) {
		return fail("raw capacity %.1f%% used, limit %d%%", used, s.cfg.Ceph.MaxUsedPercent)
	}
	return pass("raw capacity %.1f%% used", used)
}

func gateCephClusterStatus(s *snapshot) outcome {
	items, served, err := s.List(gvkCephCluster, s.cfg.Ceph.Namespace)
	if err != nil {
		return unknown(err)
	}
	if !served {
		return unknown(errors.New("CephCluster API is not served"))
	}
	for _, it := range items {
		if it.GetName() != s.cfg.Ceph.Cluster {
			continue
		}
		health, _, _ := nestedString(it.Object, "status", "ceph", "health")
		checked, _, _ := nestedString(it.Object, "status", "ceph", "lastChecked")
		ts, perr := time.Parse(time.RFC3339, checked)
		if perr != nil {
			return unknown(fmt.Errorf("CephCluster status.ceph.lastChecked %q: %w", checked, perr))
		}
		if age := s.src.now().Sub(ts); age > s.cfg.Ceph.StatusMaxAge.Duration {
			return unknown(fmt.Errorf("CephCluster status is %s old", age.Round(time.Second)))
		}
		if health != "HEALTH_OK" {
			return fail("CephCluster %s reports %s", it.GetName(), health)
		}
		return pass("CephCluster %s HEALTH_OK (checked %s)", it.GetName(), checked)
	}
	return fail("CephCluster %s/%s not found", s.cfg.Ceph.Namespace, s.cfg.Ceph.Cluster)
}

func checkPoolSpec(name string, spec map[string]any, size int, defaultFailureDomain string) []string {
	if spec == nil {
		return []string{name + ": no pool spec"}
	}
	var bad []string
	if ec, ok := nestedInt(spec, "erasureCoded", "dataChunks"); ok && ec > 0 {
		bad = append(bad, name+": erasure coded")
	}
	if got, ok := nestedInt(spec, "replicated", "size"); !ok || int(got) != size {
		bad = append(bad, fmt.Sprintf("%s: replicated.size %d, want %d", name, got, size))
	}
	fd, _, _ := nestedString(spec, "failureDomain")
	if fd == "" {
		fd = defaultFailureDomain
	}
	if fd != "host" {
		bad = append(bad, fmt.Sprintf("%s: failureDomain %q, want host", name, fd))
	}
	return bad
}

func gateCephPools(s *snapshot) outcome {
	ns, size := s.cfg.Ceph.Namespace, s.cfg.Ceph.PoolSize
	var bad []string
	count := 0
	pools, served, err := s.List(gvkCephBlockPool, ns)
	if err != nil {
		return unknown(err)
	}
	if !served {
		return unknown(errors.New("CephBlockPool API is not served"))
	}
	for _, p := range pools {
		spec, _, _ := unstructured.NestedMap(p.Object, "spec")
		bad = append(bad, checkPoolSpec("CephBlockPool "+p.GetName(), spec, size, "host")...)
		count++
	}
	stores, _, err := s.List(gvkCephObjStore, ns)
	if err != nil {
		return unknown(err)
	}
	for _, o := range stores {
		for _, f := range []string{"metadataPool", "dataPool"} {
			spec, _, _ := unstructured.NestedMap(o.Object, "spec", f)
			bad = append(bad, checkPoolSpec(fmt.Sprintf("CephObjectStore %s %s", o.GetName(), f), spec, size, "host")...)
			count++
		}
	}
	filesystems, _, err := s.List(gvkCephFilesystem, ns)
	if err != nil {
		return unknown(err)
	}
	for _, f := range filesystems {
		spec, _, _ := unstructured.NestedMap(f.Object, "spec", "metadataPool")
		bad = append(bad, checkPoolSpec(fmt.Sprintf("CephFilesystem %s metadataPool", f.GetName()), spec, size, "host")...)
		count++
		dataPools, _, _ := unstructured.NestedSlice(f.Object, "spec", "dataPools")
		for i, dp := range dataPools {
			m, _ := dp.(map[string]any)
			bad = append(bad, checkPoolSpec(fmt.Sprintf("CephFilesystem %s dataPools[%d]", f.GetName(), i), m, size, "host")...)
			count++
		}
	}
	if len(bad) > 0 {
		return fail("%s", summarize(bad))
	}
	return pass("%d Rook pools replicated size %d across hosts", count, size)
}

func gateRookPDBs(s *snapshot) outcome {
	pdbs, err := s.PDBs()
	if err != nil {
		return unknown(err)
	}
	var hostPDBs []string
	found := false
	for i := range pdbs {
		p := &pdbs[i]
		if p.Namespace != s.cfg.Ceph.Namespace {
			continue
		}
		if strings.HasPrefix(p.Name, "rook-ceph-osd-host-") {
			hostPDBs = append(hostPDBs, p.Name)
		}
		if p.Name == "rook-ceph-osd" {
			found = true
			if p.Status.DisruptionsAllowed < 1 {
				return fail("PDB rook-ceph-osd allows %d disruptions", p.Status.DisruptionsAllowed)
			}
		}
	}
	if len(hostPDBs) > 0 {
		return fail("Rook per-host OSD PDBs exist (an OSD is down or draining): %s", summarize(hostPDBs))
	}
	if !found {
		return fail("default PDB %s/rook-ceph-osd not found", s.cfg.Ceph.Namespace)
	}
	return pass("default OSD PDB allows a disruption; no per-host OSD PDBs")
}

// --- CloudNativePG ---

func singletonCNPGClusters(s *snapshot) (map[string]bool, error) {
	out := map[string]bool{}
	items, served, err := s.List(gvkCNPGCluster, "")
	if err != nil || !served {
		return out, err
	}
	for _, c := range items {
		if n, ok := nestedInt(c.Object, "spec", "instances"); ok && n == 1 {
			out[c.GetNamespace()+"/"+c.GetName()] = true
		}
	}
	return out, nil
}

func cnpgClusters(s *snapshot) ([]unstructured.Unstructured, error) {
	items, served, err := s.List(gvkCNPGCluster, "")
	if err != nil {
		return nil, err
	}
	if !served {
		return nil, errors.New("CloudNativePG Cluster API is not served")
	}
	return items, nil
}

func gateCNPG(s *snapshot) outcome {
	items, err := cnpgClusters(s)
	if err != nil {
		return unknown(err)
	}
	var bad []string
	for _, c := range items {
		id := c.GetNamespace() + "/" + c.GetName()
		phase, _, _ := nestedString(c.Object, "status", "phase")
		want, _ := nestedInt(c.Object, "spec", "instances")
		ready, _ := nestedInt(c.Object, "status", "readyInstances")
		switch {
		case phase != "Cluster in healthy state":
			bad = append(bad, fmt.Sprintf("%s phase %q", id, phase))
		case ready != want:
			bad = append(bad, fmt.Sprintf("%s %d/%d ready", id, ready, want))
		case conditionStatus(c.Object, "ContinuousArchiving") != "True":
			bad = append(bad, id+" ContinuousArchiving not True")
		}
	}
	if len(bad) > 0 {
		return fail("%s", summarize(bad))
	}
	return pass("%d clusters healthy with continuous archiving", len(items))
}

func gateCNPGBackups(s *snapshot) outcome {
	items, err := cnpgClusters(s)
	if err != nil {
		return unknown(err)
	}
	limit := s.cfg.CNPG.MaxBackupAge.Duration
	var bad []string
	for _, c := range items {
		id := c.GetNamespace() + "/" + c.GetName()
		last, _, _ := nestedString(c.Object, "status", "lastSuccessfulBackup")
		ts, err := time.Parse(time.RFC3339, last)
		if err != nil {
			bad = append(bad, id+" has no successful backup")
			continue
		}
		if age := s.src.now().Sub(ts); age > limit {
			bad = append(bad, fmt.Sprintf("%s last backup %s ago", id, age.Round(time.Minute)))
		}
	}
	if len(bad) > 0 {
		return fail("%s", summarize(bad))
	}
	return pass("every cluster has a successful backup within %s", limit)
}

func gateCNPGRWEndpoints(s *snapshot) outcome {
	items, err := cnpgClusters(s)
	if err != nil {
		return unknown(err)
	}
	var bad []string
	for _, c := range items {
		ref := ObjectRef{Namespace: c.GetNamespace(), Name: c.GetName() + "-rw"}
		n, err := s.ReadyEndpoints(ref)
		if err != nil {
			return unknown(err)
		}
		if n < 1 {
			bad = append(bad, ref.String())
		}
	}
	if len(bad) > 0 {
		return fail("read-write Services without a ready endpoint: %s", summarize(bad))
	}
	return pass("%d read-write Services have a ready endpoint", len(items))
}

func gateCNPGHandOff(s *snapshot) outcome {
	target, err := s.TargetNode()
	if err != nil {
		return unknown(err)
	}
	sum, err := podSummary(s, target.Name)
	if err != nil {
		return unknown(err)
	}
	if len(sum.SingletonCNPGPrimaries) > 0 {
		return fail("single-instance CloudNativePG primaries on %s need a supervised hand-off: %s",
			target.Name, summarize(slices.Clone(sum.SingletonCNPGPrimaries)))
	}
	return pass("no single-instance CloudNativePG primary on %s", target.Name)
}

// --- Argo CD ---

func argoApps(s *snapshot) ([]unstructured.Unstructured, error) {
	items, served, err := s.List(gvkArgoApp, s.cfg.ArgoCD.Namespace)
	if err != nil {
		return nil, err
	}
	if !served {
		return nil, errors.New("the Argo CD Application API is not served")
	}
	return items, nil
}

func gateArgoField(s *snapshot, want string, fields ...string) outcome {
	apps, err := argoApps(s)
	if err != nil {
		return unknown(err)
	}
	var bad []string
	for _, a := range apps {
		if v, _, _ := nestedString(a.Object, fields...); v != want {
			bad = append(bad, fmt.Sprintf("%s=%s", a.GetName(), v))
		}
	}
	if len(bad) > 0 {
		return fail("Applications not %s: %s", want, summarize(bad))
	}
	return pass("%d Applications %s", len(apps), want)
}

func gateArgoSync(s *snapshot) outcome {
	return gateArgoField(s, "Synced", "status", "sync", "status")
}

func gateArgoHealth(s *snapshot) outcome {
	return gateArgoField(s, "Healthy", "status", "health", "status")
}

// --- Istio ambient mesh ---

func getDaemonSet(s *snapshot, ref ObjectRef) (*appsv1.DaemonSet, error) {
	var ds appsv1.DaemonSet
	if err := s.src.Kube.Get(s.ctx, client.ObjectKey{Namespace: ref.Namespace, Name: ref.Name}, &ds); err != nil {
		return nil, fmt.Errorf("get DaemonSet %s: %w", ref, err)
	}
	return &ds, nil
}

func daemonSetFullyReady(ds *appsv1.DaemonSet) bool {
	st := ds.Status
	return st.ObservedGeneration >= ds.Generation && st.DesiredNumberScheduled > 0 &&
		st.NumberReady == st.DesiredNumberScheduled && st.UpdatedNumberScheduled == st.DesiredNumberScheduled &&
		st.NumberUnavailable == 0
}

func gateMeshDaemonSets(s *snapshot) outcome {
	var bad []string
	for _, name := range []string{s.cfg.Mesh.CNIDaemonSet, s.cfg.Mesh.ZtunnelDaemonSet} {
		ds, err := getDaemonSet(s, ObjectRef{Namespace: s.cfg.Mesh.Namespace, Name: name})
		if err != nil {
			return unknown(err)
		}
		if !daemonSetFullyReady(ds) {
			bad = append(bad, fmt.Sprintf("%s %d/%d ready", name, ds.Status.NumberReady, ds.Status.DesiredNumberScheduled))
		}
	}
	if len(bad) > 0 {
		return fail("%s", summarize(bad))
	}
	return pass("istio-cni and ztunnel ready on every node")
}

// gateMeshEnrollment requires every Running, non-host-network Pod in an
// ambient namespace that has not opted out to carry istio-cni's redirection
// annotation, which istio-cni sets only after it set up traffic redirection.
func gateMeshEnrollment(s *snapshot) outcome {
	namespaces, err := s.Namespaces()
	if err != nil {
		return unknown(err)
	}
	ambient := map[string]bool{}
	for _, ns := range namespaces {
		if ns.Labels["istio.io/dataplane-mode"] == "ambient" {
			ambient[ns.Name] = true
		}
	}
	pods, err := s.Pods()
	if err != nil {
		return unknown(err)
	}
	var bad []string
	checked := 0
	for i := range pods {
		p := &pods[i]
		if !ambient[p.Namespace] || p.Status.Phase != corev1.PodRunning || p.Spec.HostNetwork ||
			p.Labels["istio.io/dataplane-mode"] == "none" {
			continue
		}
		checked++
		if p.Annotations["ambient.istio.io/redirection"] != "enabled" {
			bad = append(bad, p.Namespace+"/"+p.Name)
		}
	}
	if len(bad) > 0 {
		return fail("Running ambient Pods without traffic redirection: %s", summarize(bad))
	}
	return pass("%d ambient Pods have traffic redirection enabled", checked)
}

func targetDaemonPodReady(s *snapshot, ref ObjectRef) outcome {
	target, err := s.TargetNode()
	if err != nil {
		return unknown(err)
	}
	pods, err := s.Pods()
	if err != nil {
		return unknown(err)
	}
	for i := range pods {
		p := &pods[i]
		if p.Namespace == ref.Namespace && p.Spec.NodeName == target.Name && ownerOfKind(p, "DaemonSet") == ref.Name && !isTerminated(p) {
			if isPodReady(p) {
				return pass("%s Ready on %s", ref, target.Name)
			}
			return fail("%s Pod %s on %s is not Ready", ref, p.Name, target.Name)
		}
	}
	return fail("no %s Pod on %s", ref, target.Name)
}

func gateTargetAgents(s *snapshot) outcome {
	var msgs []string
	for _, ref := range s.cfg.NodeAgents {
		o := targetDaemonPodReady(s, ref)
		if o.result != "Pass" {
			return o
		}
		msgs = append(msgs, ref.String())
	}
	return pass("node agents Ready on target: %s", summarize(msgs))
}

func gateTargetMeshAgents(s *snapshot) outcome {
	for _, name := range []string{s.cfg.Mesh.CNIDaemonSet, s.cfg.Mesh.ZtunnelDaemonSet} {
		if o := targetDaemonPodReady(s, ObjectRef{Namespace: s.cfg.Mesh.Namespace, Name: name}); o.result != "Pass" {
			return o
		}
	}
	return pass("istio-cni and ztunnel Ready on target")
}

// --- Cilium BGP ---

func bgpNodeConfigs(s *snapshot) ([]unstructured.Unstructured, error) {
	for _, gvk := range gvkBGPNodeConfigs {
		items, served, err := s.List(gvk, "")
		if err != nil {
			return nil, err
		}
		if served {
			return items, nil
		}
	}
	return nil, errors.New("CiliumBGPNodeConfig API is not served")
}

func gateBGP(targetOnly bool) func(*snapshot) outcome {
	return func(s *snapshot) outcome {
		configs, err := bgpNodeConfigs(s)
		if err != nil {
			return unknown(err)
		}
		nodes, err := s.Nodes()
		if err != nil {
			return unknown(err)
		}
		want := map[string]bool{}
		if targetOnly {
			target, err := s.TargetNode()
			if err != nil {
				return unknown(err)
			}
			want[target.Name] = true
		} else {
			for _, n := range nodes {
				want[n.Name] = true
			}
		}
		var bad []string
		seen := map[string]bool{}
		for _, c := range configs {
			if !want[c.GetName()] {
				continue
			}
			seen[c.GetName()] = true
			instances, _, _ := unstructured.NestedSlice(c.Object, "status", "bgpInstances")
			peers, advertised := 0, int64(0)
			for _, inst := range instances {
				im, _ := inst.(map[string]any)
				ps, _, _ := unstructured.NestedSlice(im, "peers")
				for _, p := range ps {
					pm, _ := p.(map[string]any)
					peers++
					if st, _, _ := nestedString(pm, "peeringState"); st != "established" {
						name, _, _ := nestedString(pm, "name")
						bad = append(bad, fmt.Sprintf("%s peer %s %s", c.GetName(), name, st))
					}
					fams, _, _ := unstructured.NestedSlice(pm, "families")
					for _, f := range fams {
						fm, _ := f.(map[string]any)
						if n, ok := nestedInt(fm, "advertised"); ok {
							advertised += n
						}
					}
				}
			}
			if peers == 0 {
				bad = append(bad, c.GetName()+" has no BGP peers")
			}
			if int(advertised) != s.cfg.BGP.AdvertisedRoutesPerNode {
				bad = append(bad, fmt.Sprintf("%s advertises %d routes, want %d", c.GetName(), advertised, s.cfg.BGP.AdvertisedRoutesPerNode))
			}
		}
		for n := range want {
			if !seen[n] {
				bad = append(bad, n+" has no CiliumBGPNodeConfig")
			}
		}
		if len(bad) > 0 {
			return fail("%s", summarize(bad))
		}
		return pass("%d nodes: every peer established with %d routes advertised", len(want), s.cfg.BGP.AdvertisedRoutesPerNode)
	}
}

// --- capacity ---

func gateMemory(s *snapshot) outcome {
	label := s.cfg.Prometheus.NodeLabel
	samples, err := s.Query("node_memory_MemAvailable_bytes")
	if err != nil {
		return unknown(err)
	}
	ages, err := s.Query("time() - timestamp(node_memory_MemAvailable_bytes)")
	if err != nil {
		return unknown(err)
	}
	target, err := s.TargetNode()
	if err != nil {
		return unknown(err)
	}
	nodes, err := s.Nodes()
	if err != nil {
		return unknown(err)
	}
	avail := map[string]float64{}
	for _, smp := range samples {
		avail[smp.Labels[label]] = smp.Value
	}
	age := map[string]float64{}
	for _, smp := range ages {
		age[smp.Labels[label]] = smp.Value
	}
	minBytes := float64(s.cfg.MinMemAvailableGiB) * bytesPerGiB
	var bad []string
	for _, n := range nodes {
		if n.Name == target.Name {
			continue
		}
		v, ok := avail[n.Name]
		if !ok {
			return unknown(fmt.Errorf("no node_memory_MemAvailable_bytes sample with %s=%q", label, n.Name))
		}
		if a, ok := age[n.Name]; !ok || a > s.cfg.MaxSampleAge.Seconds() {
			return unknown(fmt.Errorf("node_memory_MemAvailable_bytes for %s is stale", n.Name))
		}
		if v < minBytes {
			bad = append(bad, fmt.Sprintf("%s %.1f GiB", n.Name, v/bytesPerGiB))
		}
	}
	if len(bad) > 0 {
		return fail("below %d GiB available: %s", s.cfg.MinMemAvailableGiB, summarize(bad))
	}
	return pass("every non-target node has at least %d GiB available", s.cfg.MinMemAvailableGiB)
}

// --- workloads and webhooks ---

// workloadReady returns ready and desired replicas for w.
func workloadReady(s *snapshot, w Workload) (ready, desired int32, full bool, err error) {
	key := client.ObjectKey{Namespace: w.Namespace, Name: w.Name}
	switch w.Kind {
	case WorkloadDeployment:
		var d appsv1.Deployment
		if err := s.src.Kube.Get(s.ctx, key, &d); err != nil {
			return 0, 0, false, err
		}
		desired = 1
		if d.Spec.Replicas != nil {
			desired = *d.Spec.Replicas
		}
		st := d.Status
		full = st.ObservedGeneration >= d.Generation && st.ReadyReplicas == desired &&
			st.UpdatedReplicas == desired && st.AvailableReplicas == desired && st.UnavailableReplicas == 0
		return st.ReadyReplicas, desired, full, nil
	case WorkloadStatefulSet:
		var ss appsv1.StatefulSet
		if err := s.src.Kube.Get(s.ctx, key, &ss); err != nil {
			return 0, 0, false, err
		}
		desired = 1
		if ss.Spec.Replicas != nil {
			desired = *ss.Spec.Replicas
		}
		st := ss.Status
		full = st.ObservedGeneration >= ss.Generation && st.ReadyReplicas == desired && st.UpdatedReplicas == desired
		return st.ReadyReplicas, desired, full, nil
	default:
		ds, err := getDaemonSet(s, ObjectRef{Namespace: w.Namespace, Name: w.Name})
		if err != nil {
			return 0, 0, false, err
		}
		return ds.Status.NumberReady, ds.Status.DesiredNumberScheduled, daemonSetFullyReady(ds), nil
	}
}

func gateWorkloadsFull(advisoryOnly bool) func(*snapshot) outcome {
	return func(s *snapshot) outcome {
		var bad []string
		n := 0
		for _, w := range s.cfg.Workloads {
			if w.Advisory != advisoryOnly {
				continue
			}
			n++
			ready, desired, full, err := workloadReady(s, w)
			if err != nil {
				if apierrors.IsNotFound(err) {
					bad = append(bad, fmt.Sprintf("%s %s/%s not found", w.Kind, w.Namespace, w.Name))
					continue
				}
				return unknown(err)
			}
			if !full {
				bad = append(bad, fmt.Sprintf("%s/%s %d/%d", w.Namespace, w.Name, ready, desired))
			}
		}
		if n == 0 {
			return pass("no workloads in this group")
		}
		if len(bad) > 0 {
			return fail("not fully ready: %s", summarize(bad))
		}
		return pass("%d workloads fully ready", n)
	}
}

func gateWorkloadsWindow(s *snapshot) outcome {
	var bad []string
	for _, w := range s.cfg.Workloads {
		if w.Advisory {
			continue
		}
		ready, desired, _, err := workloadReady(s, w)
		if err != nil {
			if apierrors.IsNotFound(err) {
				bad = append(bad, fmt.Sprintf("%s %s/%s not found", w.Kind, w.Namespace, w.Name))
				continue
			}
			return unknown(err)
		}
		need := w.MinAvailableDuringWindow
		if w.Kind == WorkloadDaemonSet {
			need = max(desired-1, 1)
		}
		if ready < need {
			bad = append(bad, fmt.Sprintf("%s/%s %d ready, need %d", w.Namespace, w.Name, ready, need))
		}
	}
	if len(bad) > 0 {
		return fail("below window minimum: %s", summarize(bad))
	}
	return pass("every workload at or above its window minimum")
}

func gateWebhooks(s *snapshot) outcome {
	var bad []string
	for _, ref := range s.cfg.Webhooks {
		n, err := s.ReadyEndpoints(ref)
		if err != nil {
			return unknown(err)
		}
		if n < 1 {
			bad = append(bad, ref.String())
		}
	}
	if len(bad) > 0 {
		return fail("webhook Services without a ready endpoint: %s", summarize(bad))
	}
	return pass("%d webhook Services have a ready endpoint", len(s.cfg.Webhooks))
}

// --- target node ---

func gateTargetPods(s *snapshot) outcome {
	target, err := s.TargetNode()
	if err != nil {
		return unknown(err)
	}
	pods, err := s.Pods()
	if err != nil {
		return unknown(err)
	}
	pdbs, err := s.PDBs()
	if err != nil {
		return unknown(err)
	}
	singletons, err := singletonCNPGClusters(s)
	if err != nil {
		return unknown(err)
	}
	var bad []string
	checked := 0
	for i := range pods {
		p := &pods[i]
		if p.Spec.NodeName != target.Name || isTerminated(p) {
			continue
		}
		cls := podClassOf(s, p, singletons)
		switch cls {
		case classMirror, classDaemonSet, classCNPGSingleton:
			continue
		case classBare:
			bad = append(bad, fmt.Sprintf("%s/%s has no controller", p.Namespace, p.Name))
			continue
		}
		// Rook hands off its own OSD budget during a drain; every other budget
		// must allow a disruption now.
		if cls == classRook && p.Labels["app"] == "rook-ceph-osd" {
			continue
		}
		checked++
		for j := range pdbs {
			b := &pdbs[j]
			if b.Namespace != p.Namespace || b.Spec.Selector == nil {
				continue
			}
			sel, err := metav1.LabelSelectorAsSelector(b.Spec.Selector)
			if err != nil || sel.Empty() || !sel.Matches(labels.Set(p.Labels)) {
				continue
			}
			if b.Status.DisruptionsAllowed < 1 {
				bad = append(bad, fmt.Sprintf("%s/%s blocked by PDB %s", p.Namespace, p.Name, b.Name))
			}
		}
	}
	if len(bad) > 0 {
		return fail("%s", summarize(bad))
	}
	return pass("%d Pods on %s can be evicted without breaching a PDB", checked, target.Name)
}

func gateTargetVMIs(s *snapshot) outcome {
	target, err := s.TargetNode()
	if err != nil {
		return unknown(err)
	}
	vmis, served, err := s.List(gvkVMI, "")
	if err != nil {
		return unknown(err)
	}
	if !served {
		return pass("KubeVirt is not installed")
	}
	var bad []string
	n := 0
	for _, v := range vmis {
		if node, _, _ := nestedString(v.Object, "status", "nodeName"); node != target.Name {
			continue
		}
		n++
		id := v.GetNamespace() + "/" + v.GetName()
		if es, _, _ := nestedString(v.Object, "spec", "evictionStrategy"); es != "LiveMigrate" {
			bad = append(bad, fmt.Sprintf("%s evictionStrategy %q", id, es))
		}
		if conditionStatus(v.Object, "LiveMigratable") != "True" {
			bad = append(bad, id+" not LiveMigratable")
		}
	}
	if len(bad) > 0 {
		return fail("%s", summarize(bad))
	}
	return pass("%d VMIs on %s are live-migratable", n, target.Name)
}

func gateVMIsFinal(s *snapshot) outcome {
	var bad []string
	for _, ref := range s.cfg.LiveMigrateVMIs {
		var v unstructured.Unstructured
		v.SetGroupVersionKind(gvkVMI)
		if err := s.src.Kube.Get(s.ctx, client.ObjectKey{Namespace: ref.Namespace, Name: ref.Name}, &v); err != nil {
			if apierrors.IsNotFound(err) {
				bad = append(bad, ref.String()+" not found")
				continue
			}
			return unknown(err)
		}
		if phase, _, _ := nestedString(v.Object, "status", "phase"); phase != "Running" {
			bad = append(bad, fmt.Sprintf("%s phase %s", ref, phase))
			continue
		}
		for _, c := range []string{"Ready", "AgentConnected", "LiveMigratable"} {
			if conditionStatus(v.Object, c) != "True" {
				bad = append(bad, fmt.Sprintf("%s %s not True", ref, c))
			}
		}
	}
	if len(bad) > 0 {
		return fail("%s", summarize(bad))
	}
	return pass("%d VMIs Running, Ready, AgentConnected and LiveMigratable", len(s.cfg.LiveMigrateVMIs))
}

func gateTargetKubeletTLS(s *snapshot) outcome {
	if s.src.Logs == nil {
		return unknown(errors.New("no log prober configured"))
	}
	target, err := s.TargetNode()
	if err != nil {
		return unknown(err)
	}
	pods, err := s.Pods()
	if err != nil {
		return unknown(err)
	}
	// Prefer a kube-system DaemonSet Pod: the provider can read its logs.
	for i := range pods {
		p := &pods[i]
		if p.Namespace != metav1.NamespaceSystem || p.Spec.NodeName != target.Name || !isPodReady(p) ||
			ownerOfKind(p, "DaemonSet") == "" || len(p.Spec.Containers) == 0 {
			continue
		}
		if err := s.src.Logs.Probe(s.ctx, p.Namespace, p.Name, p.Spec.Containers[0].Name); err != nil {
			return fail("reading logs of %s/%s on %s failed: %v", p.Namespace, p.Name, target.Name, err)
		}
		return pass("API server read kubelet logs of %s/%s on %s", p.Namespace, p.Name, target.Name)
	}
	return unknown(fmt.Errorf("no Ready kube-system DaemonSet Pod on %s to probe", target.Name))
}

func gateTargetTalos(s *snapshot) outcome {
	if s.src.Talos == nil {
		return unknown(errors.New("no Talos reader configured"))
	}
	ver, err := s.src.Talos.NodeVersion(s.ctx, s.t.Endpoint)
	if err != nil {
		return unknown(err)
	}
	if err := s.src.Talos.ServicesHealthy(s.ctx, s.t.Endpoint); err != nil {
		return fail("Talos %s on %s: %v", ver, s.t.Name, err)
	}
	return pass("Talos %s on %s with healthy services", ver, s.t.Name)
}

// --- cluster-wide recovery ---

func gatePendingPods(s *snapshot) outcome {
	pods, err := s.Pods()
	if err != nil {
		return unknown(err)
	}
	now := s.src.now()
	var bad []string
	for i := range pods {
		p := &pods[i]
		if p.Status.Phase == corev1.PodPending && now.Sub(p.CreationTimestamp.Time) > pendingGracePeriod {
			bad = append(bad, p.Namespace+"/"+p.Name)
		}
	}
	if len(bad) > 0 {
		return fail("Pods Pending for more than %s: %s", pendingGracePeriod, summarize(bad))
	}
	return pass("no Pod Pending for more than %s", pendingGracePeriod)
}

func gateVolumeAttachments(s *snapshot) outcome {
	vas, err := s.VolumeAttachments()
	if err != nil {
		return unknown(err)
	}
	now := s.src.now()
	var bad []string
	for i := range vas {
		va := &vas[i]
		if va.Status.AttachError != nil {
			bad = append(bad, va.Name+" attach error")
			continue
		}
		if !va.Status.Attached && va.DeletionTimestamp.IsZero() && now.Sub(va.CreationTimestamp.Time) > pendingGracePeriod {
			bad = append(bad, va.Name+" not attached")
		}
	}
	if len(bad) > 0 {
		return fail("%s", summarize(bad))
	}
	return pass("no stuck volume attachments")
}

// coreNamespaces are the namespaces of everything the config names.
func coreNamespaces(cfg Config) map[string]bool {
	out := map[string]bool{}
	for _, w := range cfg.Workloads {
		out[w.Namespace] = true
	}
	for _, refs := range [][]ObjectRef{cfg.Webhooks, cfg.NodeAgents} {
		for _, r := range refs {
			out[r.Namespace] = true
		}
	}
	if cfg.Mesh != nil {
		out[cfg.Mesh.Namespace] = true
	}
	if cfg.Ceph != nil {
		out[cfg.Ceph.Namespace] = true
	}
	out[metav1.NamespaceSystem] = true
	return out
}

func gateRecentCrashes(s *snapshot) outcome {
	pods, err := s.Pods()
	if err != nil {
		return unknown(err)
	}
	core := coreNamespaces(s.cfg)
	now := s.src.now()
	var bad []string
	for i := range pods {
		p := &pods[i]
		if !core[p.Namespace] || isTerminated(p) {
			continue
		}
		for _, cs := range slices.Concat(p.Status.InitContainerStatuses, p.Status.ContainerStatuses) {
			if w := cs.State.Waiting; w != nil && w.Reason == "CrashLoopBackOff" {
				bad = append(bad, fmt.Sprintf("%s/%s %s CrashLoopBackOff", p.Namespace, p.Name, cs.Name))
			}
			if t := cs.LastTerminationState.Terminated; t != nil && t.Reason == "OOMKilled" && now.Sub(t.FinishedAt.Time) < recentCrashWindow {
				bad = append(bad, fmt.Sprintf("%s/%s %s OOMKilled", p.Namespace, p.Name, cs.Name))
			}
		}
	}
	if len(bad) > 0 {
		return fail("%s", summarize(bad))
	}
	return pass("no crash loops or recent OOM kills in core namespaces")
}

func gateHTTPProbes(s *snapshot) outcome {
	if s.src.HTTP == nil {
		return unknown(errors.New("no HTTP prober configured"))
	}
	var bad []string
	for _, p := range s.cfg.HTTPProbes {
		code, err := s.src.HTTP.Get(s.ctx, p.URL)
		switch {
		case err != nil:
			bad = append(bad, fmt.Sprintf("%s: %v", p.Name, err))
		case code != p.ExpectStatus:
			bad = append(bad, fmt.Sprintf("%s: HTTP %d, want %d", p.Name, code, p.ExpectStatus))
		}
	}
	if len(bad) > 0 {
		return fail("%s", summarize(bad))
	}
	return pass("%d HTTP probes answered as expected", len(s.cfg.HTTPProbes))
}

func keys(m map[string]bool) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	slices.Sort(out)
	return out
}
