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
	policyv1 "k8s.io/api/policy/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/labels"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"sigs.k8s.io/controller-runtime/pkg/client"

	"github.com/axolotlcloud/jita/api/v1alpha1"
	"github.com/axolotlcloud/jita/internal/redact"
	"github.com/axolotlcloud/jita/pkg/cephstatus"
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
// is down under Rook's per-host noout. A global flag (OSDMAP_FLAGS) fails the
// window predicate unless it is exactly ceph.passFlags.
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

// verifyEtcdObservation verifies that obs has a consistent voting roster with
// non-empty unique hostnames, a single agreed leader in that roster, and that
// every expected (member name, endpoint) pair succeeded on both local
// EtcdMemberList and EtcdStatus, agreed on the leader, and mapped 1-to-1 to a
// distinct voter ID whose hostname matches the approved member name.
func verifyEtcdObservation(obs EtcdObservation, expected map[string]string) (verified map[string]EtcdMember, roster map[uint64]EtcdMember, bad []string) {
	roster = make(map[uint64]EtcdMember, len(obs.Roster))
	seenNames := make(map[string]uint64, len(obs.Roster))
	for _, m := range obs.Roster {
		if m.ID == 0 {
			bad = append(bad, "etcd roster contains member with zero ID")
			continue
		}
		if _, dup := roster[m.ID]; dup {
			bad = append(bad, fmt.Sprintf("duplicate etcd voter ID %x in roster", m.ID))
			continue
		}
		h := strings.TrimSpace(m.Hostname)
		if h == "" {
			bad = append(bad, fmt.Sprintf("etcd voter %x has empty hostname", m.ID))
			continue
		}
		if prevID, dup := seenNames[h]; dup {
			bad = append(bad, fmt.Sprintf("duplicate etcd voter hostname %q (ids %x and %x)", h, prevID, m.ID))
			continue
		}
		seenNames[h] = m.ID
		roster[m.ID] = EtcdMember{ID: m.ID, Hostname: h}
	}
	if len(roster) == 0 {
		bad = append(bad, "etcd observation reported 0 valid voting members")
	}
	if obs.LeaderID == 0 {
		bad = append(bad, "etcd has no agreed leader")
	} else if _, ok := roster[obs.LeaderID]; !ok {
		bad = append(bad, fmt.Sprintf("agreed etcd leader %x is not in voting roster", obs.LeaderID))
	}

	epObs := make(map[string]EtcdEndpointObservation, len(obs.Endpoints))
	for _, e := range obs.Endpoints {
		if _, dup := epObs[e.Endpoint]; dup {
			bad = append(bad, fmt.Sprintf("duplicate etcd observation for endpoint %s", e.Endpoint))
			continue
		}
		epObs[e.Endpoint] = e
	}

	verified = make(map[string]EtcdMember, len(expected))
	usedIDs := make(map[uint64]string, len(expected))
	names := make([]string, 0, len(expected))
	for n := range expected {
		names = append(names, n)
	}
	slices.Sort(names)

	for _, name := range names {
		ep := expected[name]
		e, ok := epObs[ep]
		if !ok {
			bad = append(bad, fmt.Sprintf("%s (%s): missing etcd observation", name, ep))
			continue
		}
		if !e.MemberListOK {
			bad = append(bad, fmt.Sprintf("%s (%s): member list failed (%s)", name, ep, redact.Withheld))
			continue
		}
		if !e.StatusOK {
			bad = append(bad, fmt.Sprintf("%s (%s): status failed (%s)", name, ep, redact.Withheld))
			continue
		}
		if e.LeaderID == 0 || e.LeaderID != obs.LeaderID {
			bad = append(bad, fmt.Sprintf("%s (%s): leader %x disagrees with agreed leader %x", name, ep, e.LeaderID, obs.LeaderID))
			continue
		}
		m, known := roster[e.MemberID]
		if !known {
			bad = append(bad, fmt.Sprintf("%s (%s): member ID %x not in voting roster", name, ep, e.MemberID))
			continue
		}
		if m.Hostname != name {
			bad = append(bad, fmt.Sprintf("%s (%s): endpoint answered as member %q (id=%x), want %q", name, ep, m.Hostname, m.ID, name))
			continue
		}
		if prevName, dup := usedIDs[m.ID]; dup {
			bad = append(bad, fmt.Sprintf("%s (%s): aliases voter ID %x already claimed by %s", name, ep, m.ID, prevName))
			continue
		}
		usedIDs[m.ID] = name
		verified[name] = m
	}
	return verified, roster, bad
}

func gateEtcdMembers(requireQuorumWithoutTarget bool) func(*snapshot) outcome {
	return func(s *snapshot) outcome {
		obs, err := s.EtcdAll()
		if err != nil {
			return unknown(err)
		}
		want := s.t.EtcdEndpoints
		if len(want) == 0 {
			return fail("no etcd endpoints configured")
		}
		verified, roster, bad := verifyEtcdObservation(obs, want)
		if len(obs.Roster) != len(want) {
			bad = append(bad, fmt.Sprintf("%d voting etcd members in roster, want %d (%s)", len(obs.Roster), len(want), strings.Join(s.t.etcdNames(), ", ")))
		}
		if len(bad) > 0 {
			return fail("%s", summarize(bad))
		}
		if requireQuorumWithoutTarget {
			placement, err := s.EtcdPlacement()
			if err != nil {
				return unknown(err)
			}
			remaining := len(roster)
			if placement.targetMember != "" {
				remaining--
			}
			if remaining <= len(roster)/2 {
				return fail("disrupting %s would leave %d/%d voting etcd members (strict majority >%d required)",
					s.t.Name, remaining, len(roster), len(roster)/2)
			}
		}
		return pass("%d/%d approved etcd members verified healthy with one agreed leader (%x)", len(verified), len(roster), obs.LeaderID)
	}
}

func gateEtcdSurvivors(s *snapshot) outcome {
	obs, err := s.EtcdSurvivors()
	if err != nil {
		return unknown(err)
	}
	placement, err := s.EtcdPlacement()
	if err != nil {
		return unknown(err)
	}
	want := placement.survivors
	wantNames := placement.survivorNames()
	if len(want) == 0 {
		return fail("no non-target etcd members configured")
	}
	verified, roster, bad := verifyEtcdObservation(obs, want)
	if len(obs.Roster) != len(s.t.EtcdEndpoints) {
		bad = append(bad, fmt.Sprintf("surviving etcd roster has %d voters, want %d", len(obs.Roster), len(s.t.EtcdEndpoints)))
	}
	// The target's member (found by Node identity) must still be in the
	// roster, and no survivor endpoint may have answered as it.
	if placement.targetMember != "" {
		foundTargetInRoster := false
		for _, m := range roster {
			if m.Hostname == placement.targetMember {
				foundTargetInRoster = true
				break
			}
		}
		if !foundTargetInRoster {
			bad = append(bad, fmt.Sprintf("target etcd member %q missing from surviving roster", placement.targetMember))
		}
		for name, m := range verified {
			if m.Hostname == placement.targetMember {
				bad = append(bad, fmt.Sprintf("survivor endpoint %s answered as the target member %q", name, placement.targetMember))
			}
		}
	}
	if len(bad) > 0 {
		return fail("%s", summarize(bad))
	}
	if len(verified) <= len(roster)/2 {
		return fail("etcd quorum would be lost without %s: %d/%d verified survivors (strict majority >%d required)",
			s.t.Name, len(verified), len(roster), len(roster)/2)
	}
	return pass("non-target etcd members %v verified healthy and agreeing (%d/%d voters, leader %x)",
		wantNames, len(verified), len(roster), obs.LeaderID)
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

// MaintenanceCordonAnnotation marks a Node that node maintenance cordoned.
const MaintenanceCordonAnnotation = "jita.axolotl.cloud/maintenance-cordon"

func gateNodes(s *snapshot) outcome {
	nodes, err := s.Nodes()
	if err != nil {
		return unknown(err)
	}
	target, err := s.TargetNode()
	if err != nil {
		return fail("%v", err)
	}
	allowed := s.t.OSImages
	if len(allowed) == 0 {
		allowed = s.cfg.OSImages
	}
	if err := validateOSImages(allowed); err != nil {
		return unknown(fmt.Errorf("allowed OS images: %w", err))
	}
	var bad []string
	kubelets := map[string]bool{}
	images := map[string]bool{}
	for i := range nodes {
		n := &nodes[i]
		ownCordon := s.t.OwnCordonMarker != "" && n.Name == target.Name &&
			n.Spec.Unschedulable && n.Annotations[MaintenanceCordonAnnotation] == s.t.OwnCordonMarker
		if !isNodeReady(n) {
			bad = append(bad, n.Name+" NotReady")
		}
		if n.Spec.Unschedulable && !ownCordon {
			bad = append(bad, n.Name+" cordoned")
		}
		if _, ok := n.Annotations[MaintenanceCordonAnnotation]; ok && !ownCordon {
			bad = append(bad, n.Name+" carries the "+MaintenanceCordonAnnotation+" marker")
		}
		kubelets[n.Status.NodeInfo.KubeletVersion] = true
		images[n.Status.NodeInfo.OSImage] = true
		if len(allowed) > 0 && !slices.Contains(allowed, n.Status.NodeInfo.OSImage) {
			bad = append(bad, fmt.Sprintf("%s runs OS image %q, not one of the pass's %q", n.Name, n.Status.NodeInfo.OSImage, allowed))
		}
	}
	if len(bad) > 0 {
		return fail("%s", summarize(bad))
	}
	if len(kubelets) != 1 || (len(allowed) == 0 && len(images) != 1) {
		return fail("nodes disagree on versions: kubelet %v, OS image %v", keys(kubelets), keys(images))
	}
	return pass("%d nodes Ready and schedulable on %s, %s", len(nodes), keys(kubelets)[0], strings.Join(keys(images), " and "))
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

// expectedControlPlaneNodes maps each approved etcd member's endpoint IP to
// its unique Kubernetes Node. Returns nodeName -> expectedIP, plus any
// resolution errors.
func expectedControlPlaneNodes(s *snapshot) (map[string]string, []string, error) {
	if _, err := s.Nodes(); err != nil {
		return nil, nil, err
	}
	expected := make(map[string]string, len(s.t.EtcdEndpoints))
	var bad []string
	for _, name := range s.t.etcdNames() {
		ip := endpointHost(s.t.EtcdEndpoints[name])
		n, err := s.NodeByIP(ip)
		if err != nil {
			bad = append(bad, s.sprintf("control-plane %s (%s): %v", name, ip, err))
			continue
		}
		if prevIP, dup := expected[n.Name]; dup && prevIP != ip {
			bad = append(bad, fmt.Sprintf("control-plane node %s matched multiple IPs (%s, %s)", n.Name, prevIP, ip))
			continue
		}
		expected[n.Name] = ip
	}
	return expected, bad, nil
}

func gateAPIServers(s *snapshot) outcome {
	expected, bad, err := expectedControlPlaneNodes(s)
	if err != nil {
		return unknown(err)
	}
	pods, err := s.Pods()
	if err != nil {
		return unknown(err)
	}
	readyByNode := map[string]int{}
	for i := range pods {
		p := &pods[i]
		if !isAPIServerPod(p) || isTerminated(p) {
			continue
		}
		if !isMirror(p) {
			bad = append(bad, fmt.Sprintf("%s is not a static mirror Pod", p.Name))
			continue
		}
		wantIP, ok := expected[p.Spec.NodeName]
		if !ok {
			bad = append(bad, fmt.Sprintf("%s runs on unexpected node %q", p.Name, p.Spec.NodeName))
			continue
		}
		if p.Status.HostIP != "" && p.Status.HostIP != wantIP {
			bad = append(bad, fmt.Sprintf("%s hostIP %s disagrees with node %s IP %s", p.Name, p.Status.HostIP, p.Spec.NodeName, wantIP))
			continue
		}
		if !p.DeletionTimestamp.IsZero() || !isPodReady(p) {
			bad = append(bad, fmt.Sprintf("%s on %s is not Ready", p.Name, p.Spec.NodeName))
			continue
		}
		readyByNode[p.Spec.NodeName]++
		if readyByNode[p.Spec.NodeName] > 1 {
			bad = append(bad, fmt.Sprintf("multiple Ready kube-apiserver mirror Pods on %s", p.Spec.NodeName))
		}
	}
	for nodeName := range expected {
		if readyByNode[nodeName] != 1 {
			bad = append(bad, fmt.Sprintf("no Ready kube-apiserver mirror Pod on %s", nodeName))
		}
	}
	if len(bad) > 0 {
		return fail("%s", summarize(bad))
	}
	return pass("%d/%d expected control-plane static kube-apiserver mirror Pods report the PodReady condition (by node IP mapping; this is the kubelet's Pod status, not a direct /readyz probe)",
		len(readyByNode), len(expected))
}

func gateTargetAPIServer(s *snapshot) outcome {
	placement, err := s.EtcdPlacement()
	if err != nil {
		return unknown(err)
	}
	if placement.targetMember == "" {
		return pass("%s is not a control-plane node (no approved etcd member resolves to its Node UID)", s.t.Name)
	}
	wantIP := endpointHost(s.t.EtcdEndpoints[placement.targetMember])
	target, err := s.TargetNode()
	if err != nil {
		return unknown(err)
	}
	nodeAddrs := map[string]bool{}
	for _, a := range target.Status.Addresses {
		if a.Type == corev1.NodeInternalIP || a.Type == corev1.NodeExternalIP {
			nodeAddrs[a.Address] = true
		}
	}
	pods, err := s.Pods()
	if err != nil {
		return unknown(err)
	}
	ready := 0
	var bad []string
	for i := range pods {
		p := &pods[i]
		if !isAPIServerPod(p) || isTerminated(p) || p.Spec.NodeName != target.Name {
			continue
		}
		if !isMirror(p) {
			bad = append(bad, fmt.Sprintf("%s is not a static mirror Pod", p.Name))
			continue
		}
		if p.Status.HostIP != "" && !nodeAddrs[p.Status.HostIP] {
			bad = append(bad, fmt.Sprintf("%s hostIP %s is not an address of node %s", p.Name, p.Status.HostIP, target.Name))
			continue
		}
		if !p.DeletionTimestamp.IsZero() || !isPodReady(p) {
			bad = append(bad, fmt.Sprintf("%s on %s is not Ready", p.Name, target.Name))
			continue
		}
		ready++
	}
	if len(bad) > 0 {
		return fail("%s", summarize(bad))
	}
	if ready != 1 {
		return fail("expected 1 Ready static kube-apiserver Pod on %s, found %d", target.Name, ready)
	}
	return pass("static kube-apiserver mirror Pod on %s (IP %s) reports the PodReady condition (the kubelet's Pod status, not a direct /readyz probe)", target.Name, wantIP)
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

var errCephClusterNotFound = errors.New("CephCluster not found")

func cephRequireSelector(cfg *CephConfig) error {
	if cfg == nil || len(cfg.MetricSelector) == 0 {
		return errors.New("ceph.metricSelector is required to bind Ceph metrics to one configured cluster/exporter")
	}
	return nil
}

func cephSampleMatchesSelector(smp Sample, cfg *CephConfig) error {
	ns := cfg.Namespace
	if ns == "" {
		ns = DefaultCephNamespace
	}
	if got := smp.Labels["namespace"]; got != ns {
		return fmt.Errorf("namespace label %q disagrees with ceph.namespace %q", got, ns)
	}
	for k, v := range cfg.MetricSelector {
		if got := smp.Labels[k]; got != v {
			return fmt.Errorf("label %s=%q does not match ceph.metricSelector %s=%q", k, got, k, v)
		}
	}
	return nil
}

func cephHealthStatus(s *snapshot) (Sample, int, error) {
	if err := cephRequireSelector(s.cfg.Ceph); err != nil {
		return Sample{}, 0, err
	}
	expr := cephMetricExpr("ceph_health_status", s.cfg.Ceph)
	smp, err := s.FreshSingle(expr)
	if err != nil {
		return Sample{}, 0, err
	}
	if err := cephSampleMatchesSelector(smp, s.cfg.Ceph); err != nil {
		return Sample{}, 0, fmt.Errorf("%s exporter identity: %w", expr, err)
	}
	if smp.Value != 0 && smp.Value != 1 && smp.Value != 2 {
		return Sample{}, 0, fmt.Errorf("%s=%v out of domain {0,1,2}", expr, smp.Value)
	}
	return smp, int(smp.Value), nil
}

// cephFreshVector reads a fresh Ceph metric and requires every sample to come
// from the single exporter that reports ceph_health_status and to match the
// explicitly configured ceph.metricSelector identity, so rows from a second
// scrape job or another cluster can never fill gaps in coverage.
func cephFreshVector(s *snapshot, expr string, allowEmpty bool) ([]Sample, error) {
	ref, _, err := cephHealthStatus(s)
	if err != nil {
		return nil, fmt.Errorf("ceph exporter identity: %w", err)
	}
	want := sourceIdentity(ref.Labels)
	samples, err := s.FreshVector(expr, allowEmpty)
	if err != nil {
		return nil, err
	}
	for _, smp := range samples {
		if got := sourceIdentity(smp.Labels); got != want {
			return nil, fmt.Errorf("%s has a series from exporter %s, not the ceph_health_status exporter %s", expr, got, want)
		}
		if err := cephSampleMatchesSelector(smp, s.cfg.Ceph); err != nil {
			return nil, fmt.Errorf("%s exporter identity: %w", expr, err)
		}
	}
	return samples, nil
}

func cephFreshSingle(s *snapshot, metric string) (Sample, error) {
	expr := cephMetricExpr(metric, s.cfg.Ceph)
	samples, err := cephFreshVector(s, expr, false)
	if err != nil {
		return Sample{}, err
	}
	if len(samples) != 1 {
		return Sample{}, fmt.Errorf("%s returned %d samples, want 1", expr, len(samples))
	}
	return samples[0], nil
}

// cephPoolInventorySamples returns pool_id -> name plus the verified metadata
// samples from ceph_pool_metadata, requiring it to list exactly the configured
// pools from the single bound exporter.
func cephPoolInventorySamples(s *snapshot) (map[string]string, []Sample, error) {
	expr := cephMetricExpr("ceph_pool_metadata", s.cfg.Ceph)
	samples, err := cephFreshVector(s, expr, false)
	if err != nil {
		return nil, nil, err
	}
	byID := make(map[string]string, len(samples))
	names := make(map[string]bool, len(samples))
	for _, smp := range samples {
		id := strings.TrimSpace(smp.Labels["pool_id"])
		name := strings.TrimSpace(smp.Labels["name"])
		if id == "" || name == "" {
			return nil, nil, fmt.Errorf("%s sample missing pool_id or name label", expr)
		}
		if _, dup := byID[id]; dup || names[name] {
			return nil, nil, fmt.Errorf("%s repeats pool %s (%s)", expr, name, id)
		}
		byID[id] = name
		names[name] = true
	}
	var missing, extra []string
	for _, want := range s.cfg.Ceph.Pools {
		if !names[want] {
			missing = append(missing, want)
		}
	}
	for name := range names {
		if !slices.Contains(s.cfg.Ceph.Pools, name) {
			extra = append(extra, name)
		}
	}
	if len(missing) > 0 || len(extra) > 0 {
		return nil, nil, fmt.Errorf("%s does not cover exactly the expected pools: missing %v, unexpected %v", expr, missing, extra)
	}
	return byID, samples, nil
}

// cephPoolInventory returns pool_id -> name from ceph_pool_metadata and
// requires it to list exactly the configured pools.
func cephPoolInventory(s *snapshot) (map[string]string, error) {
	byID, _, err := cephPoolInventorySamples(s)
	return byID, err
}

func liveCephCluster(s *snapshot) (*unstructured.Unstructured, error) {
	items, served, err := s.List(gvkCephCluster, s.cfg.Ceph.Namespace)
	if err != nil {
		return nil, err
	}
	if !served {
		return nil, errors.New("CephCluster API is not served")
	}
	for i := range items {
		if items[i].GetName() == s.cfg.Ceph.Cluster {
			return &items[i], nil
		}
	}
	return nil, fmt.Errorf("%w: %s/%s", errCephClusterNotFound, s.cfg.Ceph.Namespace, s.cfg.Ceph.Cluster)
}

func cephClusterHealthCR(s *snapshot) (health, checked string, details map[string]any, err error) {
	it, err := liveCephCluster(s)
	if err != nil {
		return "", "", nil, err
	}
	health, _, _ = nestedString(it.Object, "status", "ceph", "health")
	checked, _, _ = nestedString(it.Object, "status", "ceph", "lastChecked")
	ts, perr := time.Parse(time.RFC3339, checked)
	if perr != nil {
		return "", "", nil, fmt.Errorf("CephCluster status.ceph.lastChecked %q: %w", checked, perr)
	}
	age := s.evalTime.Sub(ts)
	if age < 0 {
		return "", "", nil, fmt.Errorf("CephCluster status.ceph.lastChecked %q is %s in the future", checked, (-age).Round(time.Second))
	}
	s.noteInput(ts, s.cfg.Ceph.StatusMaxAge.Duration)
	if age > s.cfg.Ceph.StatusMaxAge.Duration {
		return "", "", nil, fmt.Errorf("CephCluster status is %s old", age.Round(time.Second))
	}
	details, _, _ = unstructured.NestedMap(it.Object, "status", "ceph", "details")
	return health, checked, details, nil
}

func gateCephHealth(s *snapshot) outcome {
	_, code, err := cephHealthStatus(s)
	if err != nil {
		return unknown(err)
	}
	if code == 0 {
		return pass("HEALTH_OK")
	}
	checks, err := activeHealthChecks(s)
	if code == 1 && len(s.cfg.Ceph.PassFlags) > 0 {
		if err != nil {
			return unknown(err)
		}
		pf, err := checkPassFlags(s, checks, false)
		if err != nil {
			return unknown(err)
		}
		if pf.accepted && len(pf.rest) == 0 {
			return pass("HEALTH_WARN only for the pass-wide flags %s (ceph.passFlags)", strings.Join(pf.flags, ","))
		}
		return fail("ceph_health_status=%d (0 is HEALTH_OK); active checks: %s%s", code, summarize(checks), pf.suffix())
	}
	if err != nil {
		return fail("ceph_health_status=%d (0 is HEALTH_OK); health-detail telemetry unavailable: %v", code, err)
	}
	return fail("ceph_health_status=%d (0 is HEALTH_OK); active checks: %s", code, summarize(checks))
}

// activeHealthChecks verifies fresh, single-source ceph_health_detail series
// and cross-checks the health and active set against the named CephCluster CR
// even when every detail row is inactive, so absent or stale health-detail
// telemetry is never misread as "no flags active".
func activeHealthChecks(s *snapshot) ([]string, error) {
	statusSmp, healthCode, err := cephHealthStatus(s)
	if err != nil {
		return nil, err
	}
	expr := cephMetricExpr("ceph_health_detail", s.cfg.Ceph)
	samples, err := cephFreshVector(s, expr, true)
	if err != nil {
		return nil, err
	}
	wantSrc := sourceIdentity(statusSmp.Labels)
	seen := make(map[string]struct{}, len(samples))
	var active []string
	for _, smp := range samples {
		if gotSrc := sourceIdentity(smp.Labels); gotSrc != wantSrc {
			return nil, fmt.Errorf("%s source identity %s disagrees with ceph_health_status source %s", expr, gotSrc, wantSrc)
		}
		name := strings.TrimSpace(smp.Labels["name"])
		if name == "" {
			return nil, fmt.Errorf("%s sample missing non-empty name label", expr)
		}
		if _, dup := seen[name]; dup {
			return nil, fmt.Errorf("%s has duplicate health check name %q", expr, name)
		}
		seen[name] = struct{}{}
		if smp.Value != 0 && smp.Value != 1 {
			return nil, fmt.Errorf("%s check %q has out-of-domain value %v (want 0 or 1)", expr, name, smp.Value)
		}
		if smp.Value == 1 {
			active = append(active, name)
		}
	}
	slices.Sort(active)
	if healthCode != 0 && len(active) == 0 {
		return nil, fmt.Errorf("ceph_health_status=%d but %s reported 0 active checks (missing or inconsistent health-detail telemetry)", healthCode, expr)
	}
	if healthCode == 0 && len(active) > 0 {
		return nil, fmt.Errorf("ceph_health_status=0 (HEALTH_OK) contradicts active %s checks: %s", expr, summarize(active))
	}
	// Always corroborate against the named CephCluster CR, including when
	// ceph_health_detail is empty or contains only inactive rows.
	crHealth, _, crDetails, err := cephClusterHealthCR(s)
	if err != nil {
		if len(samples) == 0 {
			return nil, fmt.Errorf("%s returned no series and CephCluster CR cannot corroborate empty details: %w", expr, err)
		}
		return nil, fmt.Errorf("cannot prove %s is complete: %w", expr, err)
	}
	if want := map[int]string{0: "HEALTH_OK", 1: "HEALTH_WARN", 2: "HEALTH_ERR"}[healthCode]; crHealth != want {
		return nil, fmt.Errorf("ceph_health_status=%d but CephCluster reports %s", healthCode, crHealth)
	}
	crChecks := make([]string, 0, len(crDetails))
	for name := range crDetails {
		crChecks = append(crChecks, name)
	}
	slices.Sort(crChecks)
	if !slices.Equal(active, crChecks) {
		return nil, fmt.Errorf("%s active checks %v disagree with CephCluster status.ceph.details %v", expr, active, crChecks)
	}
	return active, nil
}

// osdStates returns fresh, duplicate-free up and in values keyed by OSD ID,
// plus live hostnames from ceph_osd_metadata.
func osdStates(s *snapshot) (up, in map[int]float64, host map[int]string, err error) {
	parseBin := func(metric string) (map[int]float64, error) {
		expr := cephMetricExpr(metric, s.cfg.Ceph)
		samples, err := cephFreshVector(s, expr, false)
		if err != nil {
			return nil, err
		}
		out := make(map[int]float64, len(samples))
		for _, smp := range samples {
			id, ok := osdID(smp.Labels["ceph_daemon"])
			if !ok {
				return nil, fmt.Errorf("%s: unexpected ceph_daemon %q", expr, smp.Labels["ceph_daemon"])
			}
			if _, dup := out[id]; dup {
				return nil, fmt.Errorf("%s: duplicate osd.%d sample", expr, id)
			}
			if smp.Value != 0 && smp.Value != 1 {
				return nil, fmt.Errorf("%s: osd.%d has out-of-domain value %v (want 0 or 1)", expr, id, smp.Value)
			}
			out[id] = smp.Value
		}
		return out, nil
	}
	if up, err = parseBin("ceph_osd_up"); err != nil {
		return nil, nil, nil, err
	}
	if in, err = parseBin("ceph_osd_in"); err != nil {
		return nil, nil, nil, err
	}
	metaExpr := cephMetricExpr("ceph_osd_metadata", s.cfg.Ceph)
	metaSamples, err := cephFreshVector(s, metaExpr, false)
	if err != nil {
		return nil, nil, nil, err
	}
	host = make(map[int]string, len(metaSamples))
	for _, smp := range metaSamples {
		id, ok := osdID(smp.Labels["ceph_daemon"])
		if !ok {
			return nil, nil, nil, fmt.Errorf("%s: unexpected ceph_daemon %q", metaExpr, smp.Labels["ceph_daemon"])
		}
		if _, dup := host[id]; dup {
			return nil, nil, nil, fmt.Errorf("%s: duplicate osd.%d sample", metaExpr, id)
		}
		h := strings.TrimSpace(smp.Labels["hostname"])
		if h == "" {
			return nil, nil, nil, fmt.Errorf("%s: osd.%d missing hostname label", metaExpr, id)
		}
		host[id] = h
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

func monName(daemon string) (string, bool) {
	rest, ok := strings.CutPrefix(daemon, "mon.")
	return rest, ok && strings.TrimSpace(rest) != "" && rest == strings.TrimSpace(rest)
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
	var bad, missing []string
	extraSeen := map[int]bool{}
	for _, src := range []struct {
		name string
		ids  func(func(int))
	}{
		{"ceph_osd_up", func(fn func(int)) {
			for id := range up {
				fn(id)
			}
		}},
		{"ceph_osd_in", func(fn func(int)) {
			for id := range in {
				fn(id)
			}
		}},
		{"ceph_osd_metadata", func(fn func(int)) {
			for id := range host {
				fn(id)
			}
		}},
	} {
		src.ids(func(id int) {
			if _, ok := want[id]; !ok && !extraSeen[id] {
				extraSeen[id] = true
				bad = append(bad, fmt.Sprintf("unexpected osd.%d in %s", id, src.name))
			}
		})
	}
	downOnTarget := 0
	for id, wantHost := range want {
		u, okU := up[id]
		i, okI := in[id]
		liveHost, okH := host[id]
		if !okU || !okI || !okH {
			var absent []string
			if !okU {
				absent = append(absent, "ceph_osd_up")
			}
			if !okI {
				absent = append(absent, "ceph_osd_in")
			}
			if !okH {
				absent = append(absent, "ceph_osd_metadata")
			}
			missing = append(missing, fmt.Sprintf("osd.%d missing from %s", id, strings.Join(absent, "/")))
			continue
		}
		if liveHost != wantHost {
			bad = append(bad, fmt.Sprintf("osd.%d reports host %s, want %s", id, liveHost, wantHost))
			continue
		}
		switch {
		case u == 1 && i == 1:
		case allowDownHost != "" && liveHost == allowDownHost && i == 1:
			downOnTarget++
		default:
			bad = append(bad, fmt.Sprintf("osd.%d up=%v in=%v (host %s)", id, u, i, liveHost))
		}
	}
	if len(bad) > 0 {
		return fail("%s", summarize(bad))
	}
	if len(missing) > 0 {
		return unknown(fmt.Errorf("missing OSD evidence: %s", summarize(missing)))
	}
	if allowDownHost != "" {
		return pass("only target-host OSDs may be down; %d of them down, all %d OSDs placed and in", downOnTarget, len(want))
	}
	return pass("all %d expected OSDs verified placed, up, and in", len(want))
}

func gateCephOSDsAll(s *snapshot) outcome { return checkOSDs(s, "") }

func gateCephOSDsWindow(s *snapshot) outcome {
	target, err := s.TargetNode()
	if err != nil {
		return unknown(err)
	}
	return checkOSDs(s, target.Name)
}

func monStates(s *snapshot) (quorum map[string]float64, host map[string]string, err error) {
	qExpr := cephMetricExpr("ceph_mon_quorum_status", s.cfg.Ceph)
	qSamples, err := cephFreshVector(s, qExpr, false)
	if err != nil {
		return nil, nil, err
	}
	quorum = make(map[string]float64, len(qSamples))
	for _, smp := range qSamples {
		name, ok := monName(smp.Labels["ceph_daemon"])
		if !ok {
			return nil, nil, fmt.Errorf("%s: unexpected ceph_daemon %q", qExpr, smp.Labels["ceph_daemon"])
		}
		if _, dup := quorum[name]; dup {
			return nil, nil, fmt.Errorf("%s: duplicate mon.%s sample", qExpr, name)
		}
		if smp.Value != 0 && smp.Value != 1 {
			return nil, nil, fmt.Errorf("%s: mon.%s has out-of-domain value %v (want 0 or 1)", qExpr, name, smp.Value)
		}
		quorum[name] = smp.Value
	}

	metaExpr := cephMetricExpr("ceph_mon_metadata", s.cfg.Ceph)
	metaSamples, err := cephFreshVector(s, metaExpr, false)
	if err != nil {
		return nil, nil, err
	}
	host = make(map[string]string, len(metaSamples))
	for _, smp := range metaSamples {
		name, ok := monName(smp.Labels["ceph_daemon"])
		if !ok {
			return nil, nil, fmt.Errorf("%s: unexpected ceph_daemon %q", metaExpr, smp.Labels["ceph_daemon"])
		}
		if _, dup := host[name]; dup {
			return nil, nil, fmt.Errorf("%s: duplicate mon.%s sample", metaExpr, name)
		}
		h := strings.TrimSpace(smp.Labels["hostname"])
		if h == "" {
			return nil, nil, fmt.Errorf("%s: mon.%s missing hostname label", metaExpr, name)
		}
		host[name] = h
	}
	return quorum, host, nil
}

func checkMons(s *snapshot, allowOutHost string) outcome {
	q, host, err := monStates(s)
	if err != nil {
		return unknown(err)
	}
	pods, err := s.Pods()
	if err != nil {
		return unknown(err)
	}
	var bad, missing []string
	extraSeen := map[string]bool{}
	for name := range q {
		if _, ok := s.cfg.Ceph.Mons[name]; !ok && !extraSeen[name] {
			extraSeen[name] = true
			bad = append(bad, "unexpected mon."+name+" in ceph_mon_quorum_status")
		}
	}
	for name := range host {
		if _, ok := s.cfg.Ceph.Mons[name]; !ok && !extraSeen[name] {
			extraSeen[name] = true
			bad = append(bad, "unexpected mon."+name+" in ceph_mon_metadata")
		}
	}
	// Cross-check non-terminated rook-ceph-mon Pods if present so moved mons
	// scheduled onto another node are caught even before metadata updates.
	for i := range pods {
		p := &pods[i]
		if p.Namespace != s.cfg.Ceph.Namespace || isTerminated(p) || p.Labels["app"] != "rook-ceph-mon" {
			continue
		}
		mName := p.Labels["mon"]
		if mName == "" {
			mName = p.Labels["ceph_daemon_id"]
		}
		if mName == "" {
			continue
		}
		wantHost, ok := s.cfg.Ceph.Mons[mName]
		if !ok {
			bad = append(bad, fmt.Sprintf("unexpected rook-ceph-mon Pod %s for mon.%s", p.Name, mName))
			continue
		}
		if p.Spec.NodeName != "" && p.Spec.NodeName != wantHost {
			bad = append(bad, fmt.Sprintf("rook-ceph-mon Pod %s for mon.%s scheduled on %s, want %s", p.Name, mName, p.Spec.NodeName, wantHost))
		}
	}

	inQuorum := 0
	for name, wantHost := range s.cfg.Ceph.Mons {
		v, okQ := q[name]
		liveHost, okH := host[name]
		if !okQ || !okH {
			var absent []string
			if !okQ {
				absent = append(absent, "ceph_mon_quorum_status")
			}
			if !okH {
				absent = append(absent, "ceph_mon_metadata")
			}
			missing = append(missing, fmt.Sprintf("mon.%s missing from %s", name, strings.Join(absent, "/")))
			continue
		}
		if liveHost != wantHost {
			bad = append(bad, fmt.Sprintf("mon.%s reports host %s, want %s", name, liveHost, wantHost))
			continue
		}
		switch {
		case v == 1:
			inQuorum++
		case allowOutHost != "" && liveHost == allowOutHost:
		default:
			bad = append(bad, fmt.Sprintf("mon.%s out of quorum on %s", name, liveHost))
		}
	}
	if len(bad) > 0 {
		return fail("%s", summarize(bad))
	}
	if len(missing) > 0 {
		return unknown(fmt.Errorf("missing mon evidence: %s", summarize(missing)))
	}
	if inQuorum <= len(s.cfg.Ceph.Mons)/2 {
		return fail("only %d of %d mons in quorum", inQuorum, len(s.cfg.Ceph.Mons))
	}
	return pass("%d of %d mons verified placed and in quorum", inQuorum, len(s.cfg.Ceph.Mons))
}

func gateCephMonsAll(s *snapshot) outcome { return checkMons(s, "") }

func gateCephMonsWindow(s *snapshot) outcome {
	target, err := s.TargetNode()
	if err != nil {
		return unknown(err)
	}
	return checkMons(s, target.Name)
}

// pgCounts sums PG counts over exactly the inventoried pools. Every pool must
// appear once in each of ceph_pg_total, ceph_pg_active, and ceph_pg_clean, so
// a pool missing from all three vectors cannot drop out of the denominator.
func pgCounts(s *snapshot) (total, active, clean float64, err error) {
	inventory, err := cephPoolInventory(s)
	if err != nil {
		return 0, 0, 0, err
	}
	byPool := func(metric string) (map[string]float64, error) {
		expr := cephMetricExpr(metric, s.cfg.Ceph)
		samples, err := cephFreshVector(s, expr, false)
		if err != nil {
			return nil, err
		}
		out := make(map[string]float64, len(samples))
		for _, smp := range samples {
			id := strings.TrimSpace(smp.Labels["pool_id"])
			if id == "" {
				return nil, fmt.Errorf("%s sample missing pool_id label", expr)
			}
			if _, dup := out[id]; dup {
				return nil, fmt.Errorf("%s has duplicate pool_id %q", expr, id)
			}
			if _, known := inventory[id]; !known {
				return nil, fmt.Errorf("%s reports pool_id %q that ceph_pool_metadata does not list", expr, id)
			}
			v := smp.Value
			if v < 0 || v != math.Trunc(v) {
				return nil, fmt.Errorf("%s pool %s has non-integer or negative count %v", expr, inventory[id], v)
			}
			out[id] = v
		}
		for id, name := range inventory {
			if _, ok := out[id]; !ok {
				return nil, fmt.Errorf("%s has no series for pool %s (pool_id %s)", expr, name, id)
			}
		}
		return out, nil
	}
	tots, err := byPool("ceph_pg_total")
	if err != nil {
		return 0, 0, 0, err
	}
	acts, err := byPool("ceph_pg_active")
	if err != nil {
		return 0, 0, 0, err
	}
	clns, err := byPool("ceph_pg_clean")
	if err != nil {
		return 0, 0, 0, err
	}
	for id, name := range inventory {
		t, a, c := tots[id], acts[id], clns[id]
		if t <= 0 {
			return 0, 0, 0, fmt.Errorf("pool %s reports %v PGs", name, t)
		}
		if c > a || a > t {
			return 0, 0, 0, fmt.Errorf("inconsistent PG counts for pool %s (clean=%v active=%v total=%v)", name, c, a, t)
		}
		total += t
		active += a
		clean += c
	}
	return total, active, clean, nil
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

// gateCephFlags fails on any global or per-host OSD flag, except that the
// global flags may be exactly ceph.passFlags. With requirePass, those flags
// must also be set, so a run starts only once the pass's Ceph prep is done.
func gateCephFlags(requirePass bool) func(*snapshot) outcome {
	return func(s *snapshot) outcome {
		checks, err := activeHealthChecks(s)
		if err != nil {
			return unknown(err)
		}
		pf, err := checkPassFlags(s, checks, requirePass)
		if err != nil {
			return unknown(err)
		}
		var flags []string
		for _, c := range pf.rest {
			if c == "OSDMAP_FLAGS" || c == "OSD_FLAGS" {
				flags = append(flags, c)
			}
		}
		if len(flags) > 0 {
			return fail("OSD flags are set (%s): a global or per-host noout/noin/... flag is active%s", strings.Join(flags, ", "), pf.suffix())
		}
		if pf.missing {
			return fail("%s", pf.note)
		}
		if pf.accepted {
			return pass("only the pass-wide flags %s (ceph.passFlags); no per-host OSD flags", strings.Join(pf.flags, ","))
		}
		return pass("no global or per-host OSD flags")
	}
}

func gateCephWindowChecks(s *snapshot) outcome {
	checks, err := activeHealthChecks(s)
	if err != nil {
		return unknown(err)
	}
	pf, err := checkPassFlags(s, checks, true)
	if err != nil {
		return unknown(err)
	}
	var unexpected []string
	for _, c := range pf.rest {
		if !cephWindowHealthChecks[c] {
			unexpected = append(unexpected, c)
		}
	}
	if len(unexpected) > 0 {
		return fail("unexpected Ceph health checks: %s%s", summarize(unexpected), pf.suffix())
	}
	if pf.missing {
		return fail("%s", pf.note)
	}
	return pass("health checks within the expected set: %s%s", summarize(checks), pf.suffix())
}

// mgrOSDFlags are the cluster flags the Ceph mgr prometheus module exports as
// ceph_osd_flag_<flag> gauges (hyphens become underscores).
var mgrOSDFlags = []string{"noup", "nodown", "noout", "noin", "nobackfill", "norebalance", "norecover", "noscrub", "nodeep-scrub"}

// osdmapFlagsSuffix ends Ceph's OSDMAP_FLAGS summary, as in "noout flag(s) set".
const osdmapFlagsSuffix = " flag(s) set"

// passFlagResult is how the active health checks relate to ceph.passFlags.
type passFlagResult struct {
	// rest is checks without OSDMAP_FLAGS when it was accepted.
	rest []string
	// flags is the exact cluster flag set, when OSDMAP_FLAGS was examined.
	flags []string
	// accepted means OSDMAP_FLAGS is active for exactly ceph.passFlags.
	accepted bool
	// missing means the flags were required but no cluster flag is set.
	missing bool
	note    string
}

func (r passFlagResult) suffix() string {
	if r.note == "" {
		return ""
	}
	return "; " + r.note
}

// checkPassFlags compares an active OSDMAP_FLAGS check with ceph.passFlags.
// With no pass flags configured it changes nothing.
func checkPassFlags(s *snapshot, checks []string, require bool) (passFlagResult, error) {
	want := s.cfg.Ceph.PassFlags
	r := passFlagResult{rest: checks}
	if len(want) == 0 {
		return r, nil
	}
	if !slices.Contains(checks, "OSDMAP_FLAGS") {
		if require {
			r.missing = true
			r.note = fmt.Sprintf("ceph.passFlags expects the pass-wide flags %s, but no cluster flag is set; run the runbook's Ceph prep first", strings.Join(want, ","))
		}
		return r, nil
	}
	flags, err := cephClusterFlags(s)
	if err != nil {
		return r, err
	}
	r.flags = flags
	if !slices.Equal(flags, want) {
		r.note = fmt.Sprintf("cluster flags %s are not exactly ceph.passFlags %s", strings.Join(flags, ","), strings.Join(want, ","))
		return r, nil
	}
	r.accepted = true
	r.note = fmt.Sprintf("OSDMAP_FLAGS accepted for the pass-wide flags %s (ceph.passFlags)", strings.Join(flags, ","))
	r.rest = slices.DeleteFunc(slices.Clone(checks), func(c string) bool { return c == "OSDMAP_FLAGS" })
	return r, nil
}

// cephClusterFlags returns the sorted cluster flags behind OSDMAP_FLAGS. The
// CephCluster's copy of Ceph's summary ("noout flag(s) set") lists every flag;
// each ceph_osd_flag_* gauge must agree with it.
func cephClusterFlags(s *snapshot) ([]string, error) {
	_, _, details, err := cephClusterHealthCR(s)
	if err != nil {
		return nil, err
	}
	msg, _, _ := nestedString(details, "OSDMAP_FLAGS", "message")
	list, ok := strings.CutSuffix(msg, osdmapFlagsSuffix)
	if !ok || list == "" {
		return nil, fmt.Errorf("CephCluster OSDMAP_FLAGS message %q does not list flags as \"<flags>%s\"", msg, osdmapFlagsSuffix)
	}
	var flags []string
	for _, f := range strings.Split(list, ",") {
		if f == "" || strings.TrimSpace(f) != f || slices.Contains(flags, f) {
			return nil, fmt.Errorf("CephCluster OSDMAP_FLAGS message %q has an empty, padded, or repeated flag", msg)
		}
		flags = append(flags, f)
	}
	slices.Sort(flags)
	for _, f := range mgrOSDFlags {
		smp, err := cephFreshSingle(s, "ceph_osd_flag_"+strings.ReplaceAll(f, "-", "_"))
		if err != nil {
			return nil, err
		}
		if smp.Value != 0 && smp.Value != 1 {
			return nil, fmt.Errorf("ceph_osd_flag gauge for %s has out-of-domain value %v (want 0 or 1)", f, smp.Value)
		}
		if set := smp.Value == 1; set != slices.Contains(flags, f) {
			return nil, fmt.Errorf("ceph_osd_flag gauge for %s is %v, but CephCluster OSDMAP_FLAGS reports flags %s", f, smp.Value, strings.Join(flags, ","))
		}
	}
	return flags, nil
}

// gateCephNooutScope accepts a window with no per-host OSD flags. When
// OSD_FLAGS is active, health detail does not say which flag is set on which
// host, so proving it is noout on the target host only needs a person.
func gateCephNooutScope(s *snapshot) outcome {
	checks, err := activeHealthChecks(s)
	if err != nil {
		return unknown(err)
	}
	if slices.Contains(checks, "OSD_FLAGS") {
		return manualOutcome("OSD_FLAGS is active; confirm with `ceph osd dump` that the only flag is noout on the target host")
	}
	return pass("no per-host OSD flags are active")
}

// gateProviderPlacement requires the Pod running this check (jita-talos-provider)
// to run off the target, because phase 1 refuses targets that host it.
func gateProviderPlacement(s *snapshot) outcome {
	id := s.src.ProviderPod
	if id == nil || id.Namespace == "" || id.Name == "" || id.UID == "" {
		return manualOutcome("the provider Pod identity is not configured (POD_NAMESPACE, POD_NAME, POD_UID); confirm jita-talos-provider runs off the target node")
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
		if p.Namespace != id.Namespace || p.Name != id.Name {
			continue
		}
		if string(p.UID) != id.UID {
			return unknown(fmt.Errorf("provider Pod %s/%s has UID %s, want %s", id.Namespace, id.Name, p.UID, id.UID))
		}
		switch p.Spec.NodeName {
		case "":
			return unknown(fmt.Errorf("provider Pod %s/%s has no node", id.Namespace, id.Name))
		case target.Name:
			return fail("jita-talos-provider (%s/%s) runs on the target node %s", id.Namespace, id.Name, target.Name)
		}
		return pass("jita-talos-provider (%s/%s) runs on %s, not the target", id.Namespace, id.Name, p.Spec.NodeName)
	}
	return unknown(fmt.Errorf("provider Pod %s/%s not found", id.Namespace, id.Name))
}

func gateCephCapacity(s *snapshot) outcome {
	usedSmp, err := cephFreshSingle(s, "ceph_cluster_total_used_bytes")
	if err != nil {
		return unknown(err)
	}
	totSmp, err := cephFreshSingle(s, "ceph_cluster_total_bytes")
	if err != nil {
		return unknown(err)
	}
	if sourceIdentity(usedSmp.Labels) != sourceIdentity(totSmp.Labels) {
		return unknown(fmt.Errorf("ceph capacity series source mismatch: %s vs %s",
			sourceIdentity(usedSmp.Labels), sourceIdentity(totSmp.Labels)))
	}
	if totSmp.Value <= 0 || usedSmp.Value < 0 || usedSmp.Value > totSmp.Value {
		return unknown(fmt.Errorf("ceph capacity values out of domain: used=%v total=%v", usedSmp.Value, totSmp.Value))
	}
	used := usedSmp.Value / totSmp.Value * 100
	if used > float64(s.cfg.Ceph.MaxUsedPercent) {
		return fail("raw capacity %.1f%% used, limit %d%%", used, s.cfg.Ceph.MaxUsedPercent)
	}
	return pass("raw capacity %.1f%% used", used)
}

func gateCephClusterStatus(s *snapshot) outcome {
	health, checked, _, err := cephClusterHealthCR(s)
	if err != nil {
		if errors.Is(err, errCephClusterNotFound) {
			return fail("CephCluster %s/%s not found", s.cfg.Ceph.Namespace, s.cfg.Ceph.Cluster)
		}
		return unknown(err)
	}
	if health == "HEALTH_WARN" && len(s.cfg.Ceph.PassFlags) > 0 {
		checks, err := activeHealthChecks(s)
		if err != nil {
			return unknown(err)
		}
		pf, err := checkPassFlags(s, checks, false)
		if err != nil {
			return unknown(err)
		}
		if pf.accepted && len(pf.rest) == 0 {
			return pass("CephCluster %s HEALTH_WARN only for the pass-wide flags %s (checked %s)", s.cfg.Ceph.Cluster, strings.Join(pf.flags, ","), checked)
		}
		return fail("CephCluster %s reports %s with checks %s%s", s.cfg.Ceph.Cluster, health, summarize(checks), pf.suffix())
	}
	if health != "HEALTH_OK" {
		return fail("CephCluster %s reports %s", s.cfg.Ceph.Cluster, health)
	}
	return pass("CephCluster %s HEALTH_OK (checked %s)", s.cfg.Ceph.Cluster, checked)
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
	var blockPoolNames []string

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
		blockPoolNames = append(blockPoolNames, p.GetName())
		count++
	}
	stores, served, err := s.List(gvkCephObjStore, ns)
	if err != nil {
		return unknown(err)
	}
	if !served {
		return unknown(errors.New("CephObjectStore API is not served"))
	}
	for _, o := range stores {
		for _, f := range []string{"metadataPool", "dataPool"} {
			spec, _, _ := unstructured.NestedMap(o.Object, "spec", f)
			bad = append(bad, checkPoolSpec(fmt.Sprintf("CephObjectStore %s %s", o.GetName(), f), spec, size, "host")...)
			count++
		}
	}
	filesystems, served, err := s.List(gvkCephFilesystem, ns)
	if err != nil {
		return unknown(err)
	}
	if !served {
		return unknown(errors.New("CephFilesystem API is not served"))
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
	if count == 0 {
		return fail("no Rook Ceph pools found in %s", ns)
	}

	// Cross-check live pool inventory from Prometheus with the exact same
	// inventory and exporter binding used by the PG gates. Stock Ceph does not
	// emit size, min_size, or failure_domain labels on ceph_pool_metadata, so
	// those live invariants and the target-node ok-to-stop check come from the
	// read-only Ceph actuator below.
	metaExpr := cephMetricExpr("ceph_pool_metadata", s.cfg.Ceph)
	inventory, livePools, err := cephPoolInventorySamples(s)
	if err != nil {
		return unknown(fmt.Errorf("desired specs of %d Rook pools match size %d / host failure domain, but live %s inventory is unavailable: %w",
			count, size, metaExpr, err))
	}
	liveNames := make(map[string]struct{}, len(inventory))
	for _, name := range inventory {
		liveNames[name] = struct{}{}
	}
	for _, smp := range livePools {
		poolName := strings.TrimSpace(smp.Labels["name"])
		if pType := strings.TrimSpace(smp.Labels["type"]); pType != "" && pType != "replicated" {
			bad = append(bad, fmt.Sprintf("live pool %s has type %q, want replicated", poolName, pType))
		}
	}
	for _, bp := range blockPoolNames {
		if _, ok := liveNames[bp]; !ok {
			bad = append(bad, fmt.Sprintf("Rook CephBlockPool %s missing from live ceph_pool_metadata", bp))
		}
	}
	if len(bad) > 0 {
		return fail("%s", summarize(bad))
	}

	// Evaluate live osd dump invariants (size and min_size for every pool,
	// including internal pools like .mgr and default.rgw.* that have no Rook
	// CR) and Ceph's `osd ok-to-stop` verdict for all OSDs on the specific
	// target host, via the read-only Ceph actuator. Fail closed on any error,
	// timeout, missing actuator, unknown host, or zero OSDs on the host.
	target, err := s.TargetNode()
	if err != nil {
		return unknown(err)
	}
	cfgOSDs, ok := s.cfg.Ceph.OSDs[target.Name]
	if !ok || len(cfgOSDs) == 0 {
		return unknown(fmt.Errorf("target node %s has no configured Ceph OSDs in ceph.osds", target.Name))
	}
	st, err := s.CephStatus()
	if err != nil {
		return unknown(fmt.Errorf("desired specs of %d Rook pools match size %d / host failure domain, but read-only Ceph actuator status is unavailable: %w",
			count, size, err))
	}
	if st == nil {
		return unknown(errors.New("read-only Ceph actuator returned no status"))
	}
	cluster, err := liveCephCluster(s)
	if err != nil {
		return unknown(fmt.Errorf("cannot verify CephCluster %s/%s FSID: %w", ns, s.cfg.Ceph.Cluster, err))
	}
	clusterFSID, _, _ := nestedString(cluster.Object, "status", "ceph", "fsid")
	clusterFSID = strings.TrimSpace(clusterFSID)
	if clusterFSID == "" {
		return unknown(fmt.Errorf("CephCluster %s/%s status.ceph.fsid is empty", ns, s.cfg.Ceph.Cluster))
	}
	if st.FSID == "" || st.FSID != clusterFSID {
		return unknown(fmt.Errorf("read-only Ceph actuator FSID %q disagrees with CephCluster %s/%s status.ceph.fsid %q", st.FSID, ns, s.cfg.Ceph.Cluster, clusterFSID))
	}
	cephMaxAge := min(s.cfg.MaxSampleAge.Duration, 30*time.Second)
	if st.MaxAgeSeconds > 0 {
		if d := time.Duration(st.MaxAgeSeconds) * time.Second; d < cephMaxAge {
			cephMaxAge = d
		}
	}
	for _, obs := range []cephstatus.Observation{st.OSDMap.Observation, st.PGs.Observation} {
		if obs.Error == "" && !obs.ObservedAt.IsZero() {
			s.noteInput(obs.ObservedAt, cephMaxAge)
		}
	}
	if st.OKToStop.Error == "" {
		if !st.OKToStop.ObservedAt.IsZero() {
			s.noteInput(st.OKToStop.ObservedAt, cephMaxAge)
		}
		for i := range st.OKToStop.Hosts {
			if h := &st.OKToStop.Hosts[i]; h.Host == target.Name && h.Error == "" && !h.ObservedAt.IsZero() {
				s.noteInput(h.ObservedAt, cephMaxAge)
				break
			}
		}
	}
	if st.OSDMap.Error == "" {
		if len(st.OSDMap.Pools) != len(inventory) {
			return unknown(fmt.Errorf("OSD map reports %d pools, but %s reports %d", len(st.OSDMap.Pools), metaExpr, len(inventory)))
		}
		for _, p := range st.OSDMap.Pools {
			promName, ok := inventory[strconv.FormatInt(p.ID, 10)]
			if !ok || promName != p.Name {
				return unknown(fmt.Errorf("OSD map pool %s (%d) disagrees with %s (%q)", p.Name, p.ID, metaExpr, promName))
			}
		}
	}
	lim := cephstatus.Limits{Now: s.evalTime, MaxAge: cephMaxAge, Skew: 2 * time.Second}
	res := cephstatus.EvaluatePools(st, target.Name, s.cfg.Ceph.Pools, int64(size), lim)
	switch res.Result {
	case cephstatus.Fail:
		return fail("%s", res.Message)
	case cephstatus.Unknown:
		return unknown(errors.New(res.Message))
	}
	liveHostOSDs, err := cephstatus.HostOSDs(&st.OSDMap, target.Name)
	if err != nil {
		return unknown(err)
	}
	wantOSDs := make([]int64, len(cfgOSDs))
	for i, id := range cfgOSDs {
		wantOSDs[i] = int64(id)
	}
	slices.Sort(wantOSDs)
	if !slices.Equal(liveHostOSDs, wantOSDs) {
		return unknown(fmt.Errorf("CRUSH host %s has OSDs %v at epoch %d, but ceph.osds expects %v", target.Name, liveHostOSDs, st.OSDMap.Epoch, wantOSDs))
	}
	pods, err := s.Pods()
	if err != nil {
		return unknown(err)
	}
	var podOSDs []int64
	podOSDSeen := map[int64]bool{}
	for i := range pods {
		p := &pods[i]
		if p.Namespace != ns || p.Spec.NodeName != target.Name || isTerminated(p) || !p.DeletionTimestamp.IsZero() || p.Labels["app"] != "rook-ceph-osd" {
			continue
		}
		rawID, ok := p.Labels["ceph-osd-id"]
		if !ok || strings.TrimSpace(rawID) == "" {
			return unknown(fmt.Errorf("rook-ceph-osd Pod %s/%s on %s is missing ceph-osd-id label", p.Namespace, p.Name, target.Name))
		}
		id, err := strconv.ParseInt(strings.TrimSpace(rawID), 10, 64)
		if err != nil || id < 0 {
			return unknown(fmt.Errorf("rook-ceph-osd Pod %s/%s on %s has invalid ceph-osd-id label %q", p.Namespace, p.Name, target.Name, rawID))
		}
		if podOSDSeen[id] {
			return unknown(fmt.Errorf("duplicate non-terminating rook-ceph-osd Pod for osd.%d on %s", id, target.Name))
		}
		podOSDSeen[id] = true
		podOSDs = append(podOSDs, id)
	}
	slices.Sort(podOSDs)
	if !slices.Equal(liveHostOSDs, podOSDs) {
		return unknown(fmt.Errorf("CRUSH host %s has OSDs %v at epoch %d, but non-terminating rook-ceph-osd Pods on %s report %v", target.Name, liveHostOSDs, st.OSDMap.Epoch, target.Name, podOSDs))
	}
	return pass("%d Rook pools verified replicated size %d / host failure domain; %s", count, size, res.Message)
}

func gateRookPDBs(s *snapshot) outcome {
	pdbs, err := s.PDBs()
	if err != nil {
		return unknown(err)
	}
	var hostPDBs []string
	var defaultPDB *policyv1.PodDisruptionBudget
	for i := range pdbs {
		p := &pdbs[i]
		if p.Namespace != s.cfg.Ceph.Namespace {
			continue
		}
		if strings.HasPrefix(p.Name, "rook-ceph-osd-host-") {
			hostPDBs = append(hostPDBs, p.Name)
		}
		if p.Name == "rook-ceph-osd" {
			defaultPDB = p
		}
	}
	if len(hostPDBs) > 0 {
		return fail("Rook per-host OSD PDBs exist (an OSD is down or draining): %s", summarize(hostPDBs))
	}
	if defaultPDB == nil {
		return fail("default PDB %s/rook-ceph-osd not found", s.cfg.Ceph.Namespace)
	}
	owned, err := rookOSDBudgetOwner(s, defaultPDB)
	if err != nil {
		return unknown(fmt.Errorf("cannot verify default PDB %s/rook-ceph-osd is controlled by live CephCluster %s: %w", s.cfg.Ceph.Namespace, s.cfg.Ceph.Cluster, err))
	}
	if !owned {
		return unknown(fmt.Errorf("default PDB %s/rook-ceph-osd is not controlled by live CephCluster %s", s.cfg.Ceph.Namespace, s.cfg.Ceph.Cluster))
	}
	if defaultPDB.Spec.Selector == nil {
		return unknown(fmt.Errorf("default PDB %s/rook-ceph-osd has no selector; cannot establish coverage of OSD Pods", s.cfg.Ceph.Namespace))
	}
	sel, err := metav1.LabelSelectorAsSelector(defaultPDB.Spec.Selector)
	if err != nil {
		return unknown(fmt.Errorf("default PDB %s/rook-ceph-osd has invalid selector: %w", s.cfg.Ceph.Namespace, err))
	}
	pods, err := s.Pods()
	if err != nil {
		return unknown(err)
	}
	var uncovered []string
	osdPods := 0
	for i := range pods {
		p := &pods[i]
		if p.Namespace != s.cfg.Ceph.Namespace || isTerminated(p) || p.Labels["app"] != "rook-ceph-osd" {
			continue
		}
		osdPods++
		if !sel.Matches(labels.Set(p.Labels)) {
			uncovered = append(uncovered, p.Name)
		}
	}
	if osdPods == 0 {
		return unknown(fmt.Errorf("default PDB %s/rook-ceph-osd selector coverage cannot be established: no OSD Pods observed", s.cfg.Ceph.Namespace))
	}
	if len(uncovered) > 0 {
		return unknown(fmt.Errorf("default PDB %s/rook-ceph-osd selector does not cover OSD Pods: %s", s.cfg.Ceph.Namespace, summarize(uncovered)))
	}
	if defaultPDB.Status.ObservedGeneration != defaultPDB.Generation {
		return fail("PDB rook-ceph-osd status is stale (observedGeneration %d != generation %d)", defaultPDB.Status.ObservedGeneration, defaultPDB.Generation)
	}
	if defaultPDB.Status.DisruptionsAllowed < 1 {
		return fail("PDB rook-ceph-osd allows %d disruptions", defaultPDB.Status.DisruptionsAllowed)
	}
	return pass("default OSD PDB is controlled by live CephCluster %s, covers all %d observed OSD Pods, and allows a disruption; no per-host OSD PDBs", s.cfg.Ceph.Cluster, osdPods)
}

// --- CloudNativePG ---

func singletonCNPGClusters(s *snapshot) (map[string]bool, error) {
	out := map[string]bool{}
	items, served, err := s.List(gvkCNPGCluster, "")
	if err != nil {
		return out, err
	}
	if !served {
		if s.cfg.CNPG != nil {
			return nil, errors.New("CloudNativePG Cluster API is not served")
		}
		return out, nil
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
	if len(items) == 0 {
		return fail("no CloudNativePG Clusters found")
	}
	var bad []string
	for _, c := range items {
		id := c.GetNamespace() + "/" + c.GetName()
		phase, _, _ := nestedString(c.Object, "status", "phase")
		want, okWant := nestedInt(c.Object, "spec", "instances")
		ready, okReady := nestedInt(c.Object, "status", "readyInstances")
		switch {
		case !okWant || want < 1:
			bad = append(bad, fmt.Sprintf("%s has invalid spec.instances=%d", id, want))
		case !okReady:
			bad = append(bad, fmt.Sprintf("%s missing status.readyInstances", id))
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
	if len(items) == 0 {
		return fail("no CloudNativePG Clusters found")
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
		age := s.evalTime.Sub(ts)
		if age < 0 {
			return unknown(fmt.Errorf("%s status.lastSuccessfulBackup %q is %s in the future", id, last, (-age).Round(time.Second)))
		}
		// The result stops being valid when this backup ages past the limit.
		s.noteInput(ts, limit)
		if age > limit {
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
	if len(items) == 0 {
		return fail("no CloudNativePG Clusters found")
	}
	var bad, unprovable []string
	for _, c := range items {
		ref := ObjectRef{Namespace: c.GetNamespace(), Name: c.GetName() + "-rw"}
		sum, err := s.AnalyzeEndpoints(ref)
		if err != nil {
			return unknown(err)
		}
		if sum.VerifiedOffTarget >= 1 {
			continue
		}
		if sum.UnprovablePlacement >= 1 {
			unprovable = append(unprovable, fmt.Sprintf("%s (%s)", ref, summarize(sum.UnprovableReasons)))
			continue
		}
		n, ok := nestedInt(c.Object, "spec", "instances")
		if ok && n == 1 && sum.VerifiedOnTarget >= 1 {
			bad = append(bad, fmt.Sprintf("%s is a singleton primary on target; supervised hand-off or planned outage required", ref))
			continue
		}
		bad = append(bad, fmt.Sprintf("%s (%d Ready on target, 0 verified off-target)", ref, sum.VerifiedOnTarget))
	}
	if len(bad) > 0 {
		return fail("read-write Services without a verified off-target Ready endpoint: %s", summarize(bad))
	}
	if len(unprovable) > 0 {
		return unknown(fmt.Errorf("read-write Services with unprovable endpoint placement: %s", summarize(unprovable)))
	}
	return pass("%d read-write Services have a verified off-target Ready endpoint", len(items))
}

// gateCNPGHandOff checks the single-instance primaries on the target. A drain
// evicts one only when its Cluster sets spec.enablePDB: false and no PDB
// covers the Pod; it then restarts on another node after its full shutdown.
// Any other singleton primary needs a supervised hand-off or planned outage.
func gateCNPGHandOff(s *snapshot) outcome {
	target, err := s.TargetNode()
	if err != nil {
		return unknown(err)
	}
	pods, err := s.Pods()
	if err != nil {
		return unknown(err)
	}
	singletons, err := singletonCNPGClusters(s)
	if err != nil {
		return unknown(err)
	}
	var restarts, blocked []string
	for i := range pods {
		p := &pods[i]
		if p.Spec.NodeName != target.Name || isTerminated(p) || podClassOf(s, p, singletons) != classCNPGSingleton {
			continue
		}
		id := p.Namespace + "/" + p.Name
		disabled, err := cnpgPDBDisabled(s, p.Namespace, p.Labels["cnpg.io/cluster"])
		if err != nil {
			return unknown(err)
		}
		if !disabled {
			blocked = append(blocked, id+" (spec.enablePDB is not false)")
			continue
		}
		covering, err := pdbsCovering(s, p)
		if err != nil {
			return unknown(err)
		}
		if len(covering) > 0 {
			blocked = append(blocked, fmt.Sprintf("%s (covered by PDB %s)", id, strings.Join(covering, ", ")))
			continue
		}
		restarts = append(restarts, id)
	}
	if len(blocked) > 0 {
		return fail("single-instance CloudNativePG primaries on %s require a supervised hand-off or planned outage before draining: %s",
			target.Name, summarize(blocked))
	}
	if len(restarts) > 0 {
		return pass("a drain evicts the single-instance CloudNativePG primaries on %s (spec.enablePDB: false, no PDB); each restarts on another node after a database outage of a few minutes: %s",
			target.Name, summarize(restarts))
	}
	return pass("no single-instance CloudNativePG primary on %s", target.Name)
}

// cnpgPDBDisabled reports whether the named Cluster sets spec.enablePDB: false.
func cnpgPDBDisabled(s *snapshot, namespace, name string) (bool, error) {
	items, err := cnpgClusters(s)
	if err != nil {
		return false, err
	}
	for _, c := range items {
		if c.GetNamespace() != namespace || c.GetName() != name {
			continue
		}
		v, found, err := unstructured.NestedFieldNoCopy(c.Object, "spec", "enablePDB")
		if err != nil || !found {
			return false, err
		}
		b, ok := v.(bool)
		if !ok {
			return false, fmt.Errorf("CloudNativePG Cluster %s/%s spec.enablePDB is %T, not a boolean", namespace, name, v)
		}
		return !b, nil
	}
	return false, fmt.Errorf("CloudNativePG Cluster %s/%s not found", namespace, name)
}

// pdbsCovering returns the sorted names of the PDBs whose selector matches p.
func pdbsCovering(s *snapshot, p *corev1.Pod) ([]string, error) {
	pdbs, err := s.PDBs()
	if err != nil {
		return nil, err
	}
	var out []string
	for i := range pdbs {
		b := &pdbs[i]
		if b.Namespace != p.Namespace || b.Spec.Selector == nil {
			continue
		}
		sel, err := metav1.LabelSelectorAsSelector(b.Spec.Selector)
		if err != nil {
			return nil, fmt.Errorf("PDB %s/%s has an invalid selector: %w", b.Namespace, b.Name, err)
		}
		if sel.Matches(labels.Set(p.Labels)) {
			out = append(out, b.Name)
		}
	}
	slices.Sort(out)
	return out, nil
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
	if len(apps) == 0 {
		return fail("no Argo CD Applications found in %s", s.cfg.ArgoCD.Namespace)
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
	if err := s.ctxErr(); err != nil {
		return nil, err
	}
	var ds appsv1.DaemonSet
	if err := s.src.Kube.Get(s.ctx, client.ObjectKey{Namespace: ref.Namespace, Name: ref.Name}, &ds); err != nil {
		return nil, s.recordErr(fmt.Errorf("get DaemonSet %s: %w", ref, err))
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
	if len(ambient) == 0 {
		return fail("no namespaces labeled istio.io/dataplane-mode=ambient found")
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
		return fail("Running ambient Pods without traffic redirection annotation: %s", summarize(bad))
	}
	return pass("%d ambient Pods across %d namespaces carry the istio-cni redirection annotation (annotation only; live mesh traffic is not verified)", checked, len(ambient))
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
		if o.result != v1alpha1.TalosGatePass {
			return o
		}
		msgs = append(msgs, ref.String())
	}
	return pass("node agents Ready on target: %s", summarize(msgs))
}

func gateTargetMeshAgents(s *snapshot) outcome {
	for _, name := range []string{s.cfg.Mesh.CNIDaemonSet, s.cfg.Mesh.ZtunnelDaemonSet} {
		if o := targetDaemonPodReady(s, ObjectRef{Namespace: s.cfg.Mesh.Namespace, Name: name}); o.result != v1alpha1.TalosGatePass {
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

type bgpPeerKey struct{ instance, name string }

// checkBGPNode compares one node's CiliumBGPNodeConfig status with the
// expected peers. It returns failures and, separately, gaps in coverage that
// make the route total unverifiable.
func checkBGPNode(node string, obj map[string]any, cfg *BGPConfig) (bad, gaps []string) {
	expected := map[bgpPeerKey]BGPPeer{}
	for _, p := range cfg.Peers {
		expected[bgpPeerKey{p.Instance, p.Name}] = p
	}
	seen := map[bgpPeerKey]bool{}
	var advertised int64
	instances, _, _ := unstructured.NestedSlice(obj, "status", "bgpInstances")
	for _, inst := range instances {
		im, _ := inst.(map[string]any)
		instName, _, _ := nestedString(im, "name")
		peers, _, _ := unstructured.NestedSlice(im, "peers")
		for _, p := range peers {
			pm, _ := p.(map[string]any)
			name, _, _ := nestedString(pm, "name")
			key := bgpPeerKey{instName, name}
			id := fmt.Sprintf("%s peer %s/%s", node, instName, name)
			want, ok := expected[key]
			if !ok {
				bad = append(bad, id+" is not an expected peer")
				continue
			}
			if seen[key] {
				bad = append(bad, id+" is reported more than once")
				continue
			}
			seen[key] = true
			if addr, _, _ := nestedString(pm, "peerAddress"); addr != want.PeerAddress {
				bad = append(bad, fmt.Sprintf("%s address %q, want %q", id, addr, want.PeerAddress))
			}
			if asn, ok := nestedInt(pm, "peerASN"); !ok || asn != want.PeerASN {
				bad = append(bad, fmt.Sprintf("%s ASN %d, want %d", id, asn, want.PeerASN))
			}
			if st, _, _ := nestedString(pm, "peeringState"); st != "established" {
				bad = append(bad, fmt.Sprintf("%s is %q", id, st))
			}
			wantFam := map[BGPFamily]bool{}
			for _, f := range want.Families {
				wantFam[f] = true
			}
			seenFam := map[BGPFamily]bool{}
			counts, _, _ := unstructured.NestedSlice(pm, "routeCount")
			for _, c := range counts {
				cm, _ := c.(map[string]any)
				afi, _, _ := nestedString(cm, "afi")
				safi, _, _ := nestedString(cm, "safi")
				fam := BGPFamily{AFI: afi, SAFI: safi}
				switch {
				case !wantFam[fam]:
					bad = append(bad, fmt.Sprintf("%s reports unexpected family %s/%s", id, afi, safi))
					continue
				case seenFam[fam]:
					bad = append(bad, fmt.Sprintf("%s reports family %s/%s more than once", id, afi, safi))
					continue
				}
				seenFam[fam] = true
				n, ok := nestedInt(cm, "advertised")
				if !ok {
					gaps = append(gaps, fmt.Sprintf("%s family %s/%s has no advertised count", id, afi, safi))
					continue
				}
				advertised += n
			}
			for f := range wantFam {
				if !seenFam[f] {
					gaps = append(gaps, fmt.Sprintf("%s does not report family %s/%s", id, f.AFI, f.SAFI))
				}
			}
		}
	}
	for key := range expected {
		if !seen[key] {
			bad = append(bad, fmt.Sprintf("%s is missing peer %s/%s", node, key.instance, key.name))
		}
	}
	if len(bad) == 0 && len(gaps) == 0 && int(advertised) != cfg.AdvertisedRoutesPerNode {
		bad = append(bad, fmt.Sprintf("%s advertises %d routes, want %d", node, advertised, cfg.AdvertisedRoutesPerNode))
	}
	return bad, gaps
}

// gateBGP checks every node (or only the target) against the expected peers.
// Cilium's status carries no observation timestamp, so the result is only as
// fresh as the agent's last status write.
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
		var bad, gaps []string
		seen := map[string]bool{}
		for _, c := range configs {
			if !want[c.GetName()] {
				continue
			}
			if seen[c.GetName()] {
				bad = append(bad, c.GetName()+" has more than one CiliumBGPNodeConfig")
				continue
			}
			seen[c.GetName()] = true
			b, g := checkBGPNode(c.GetName(), c.Object, s.cfg.BGP)
			bad = append(bad, b...)
			gaps = append(gaps, g...)
		}
		for n := range want {
			if !seen[n] {
				bad = append(bad, n+" has no CiliumBGPNodeConfig")
			}
		}
		if len(bad) > 0 {
			return fail("%s", summarize(bad))
		}
		if len(gaps) > 0 {
			return unknown(fmt.Errorf("incomplete BGP route status: %s", summarize(gaps)))
		}
		// Cilium's status carries no observation time, so a re-read cannot
		// make it current. A healthy last-known status is a diagnostic only.
		return manualOutcome(fmt.Sprintf("the last-known CiliumBGPNodeConfig status of %d nodes shows every expected peer established once with %d routes, but it has no observation time; confirm the sessions are current (cilium bgp peers, or cilium_bgp_control_plane_session_state)",
			len(want), s.cfg.BGP.AdvertisedRoutesPerNode))
	}
}

// --- capacity ---

func gateMemory(s *snapshot) outcome {
	label := s.cfg.Prometheus.NodeLabel
	samples, err := s.FreshVector("node_memory_MemAvailable_bytes", false)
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
	avail := make(map[string]float64, len(samples))
	for _, smp := range samples {
		nodeName := strings.TrimSpace(smp.Labels[label])
		if nodeName == "" {
			return unknown(fmt.Errorf("node_memory_MemAvailable_bytes sample missing %s label", label))
		}
		if _, dup := avail[nodeName]; dup {
			return unknown(fmt.Errorf("duplicate node_memory_MemAvailable_bytes sample for %s=%q", label, nodeName))
		}
		if smp.Value < 0 {
			return unknown(fmt.Errorf("negative node_memory_MemAvailable_bytes for %s: %v", nodeName, smp.Value))
		}
		avail[nodeName] = smp.Value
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
	if err := s.ctxErr(); err != nil {
		return 0, 0, false, err
	}
	key := client.ObjectKey{Namespace: w.Namespace, Name: w.Name}
	switch w.Kind {
	case WorkloadDeployment:
		var d appsv1.Deployment
		if err := s.src.Kube.Get(s.ctx, key, &d); err != nil {
			return 0, 0, false, s.recordErr(err)
		}
		desired = 1
		if d.Spec.Replicas != nil {
			desired = *d.Spec.Replicas
		}
		st := d.Status
		full = desired > 0 && st.ObservedGeneration >= d.Generation && st.ReadyReplicas == desired &&
			st.UpdatedReplicas == desired && st.AvailableReplicas == desired && st.UnavailableReplicas == 0
		return st.ReadyReplicas, desired, full, nil
	case WorkloadStatefulSet:
		var ss appsv1.StatefulSet
		if err := s.src.Kube.Get(s.ctx, key, &ss); err != nil {
			return 0, 0, false, s.recordErr(err)
		}
		desired = 1
		if ss.Spec.Replicas != nil {
			desired = *ss.Spec.Replicas
		}
		st := ss.Status
		full = desired > 0 && st.ObservedGeneration >= ss.Generation && st.ReadyReplicas == desired && st.UpdatedReplicas == desired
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

func isControllerOwnedBy(owners []metav1.OwnerReference, kind, name string, uid string) bool {
	for _, o := range owners {
		if o.Kind == kind && o.Name == name && o.Controller != nil && *o.Controller {
			if uid != "" && string(o.UID) != "" && string(o.UID) != uid {
				continue
			}
			return true
		}
	}
	return false
}

// countOffTargetWorkloadPods counts unique Ready, non-terminating Pods owned
// by w on live Ready survivor Nodes (one per node for a DaemonSet), plus Ready
// owned Pods whose placement cannot be proven.
func countOffTargetWorkloadPods(s *snapshot, w Workload, target *corev1.Node, pods []corev1.Pod) (offTarget, unprovable int, desired int32, err error) {
	if err := s.ctxErr(); err != nil {
		return 0, 0, 0, err
	}
	key := client.ObjectKey{Namespace: w.Namespace, Name: w.Name}
	var matchPod func(p *corev1.Pod) bool

	switch w.Kind {
	case WorkloadDeployment:
		var d appsv1.Deployment
		if err := s.src.Kube.Get(s.ctx, key, &d); err != nil {
			return 0, 0, 0, s.recordErr(err)
		}
		desired = 1
		if d.Spec.Replicas != nil {
			desired = *d.Spec.Replicas
		}
		rss, err := s.ReplicaSets(w.Namespace)
		if err != nil {
			return 0, 0, 0, err
		}
		ownedRS := map[string]string{}
		for i := range rss {
			rs := &rss[i]
			if isControllerOwnedBy(rs.OwnerReferences, "Deployment", d.Name, string(d.UID)) {
				ownedRS[rs.Name] = string(rs.UID)
			}
		}
		matchPod = func(p *corev1.Pod) bool {
			for rsName, rsUID := range ownedRS {
				if isControllerOwnedBy(p.OwnerReferences, "ReplicaSet", rsName, rsUID) {
					return true
				}
			}
			return false
		}
	case WorkloadStatefulSet:
		var ss appsv1.StatefulSet
		if err := s.src.Kube.Get(s.ctx, key, &ss); err != nil {
			return 0, 0, 0, s.recordErr(err)
		}
		desired = 1
		if ss.Spec.Replicas != nil {
			desired = *ss.Spec.Replicas
		}
		matchPod = func(p *corev1.Pod) bool {
			return isControllerOwnedBy(p.OwnerReferences, "StatefulSet", ss.Name, string(ss.UID))
		}
	default:
		ds, err := getDaemonSet(s, ObjectRef{Namespace: w.Namespace, Name: w.Name})
		if err != nil {
			return 0, 0, 0, err
		}
		desired = ds.Status.DesiredNumberScheduled
		matchPod = func(p *corev1.Pod) bool {
			return isControllerOwnedBy(p.OwnerReferences, "DaemonSet", ds.Name, string(ds.UID))
		}
	}

	// Count unique verified survivors: one per Pod UID, and for a DaemonSet
	// one per survivor node, so duplicate Pods on one node count once.
	verified := map[string]bool{}
	for i := range pods {
		p := &pods[i]
		if p.Namespace != w.Namespace || !matchPod(p) {
			continue
		}
		if !p.DeletionTimestamp.IsZero() || isTerminated(p) || !isPodReady(p) {
			continue
		}
		switch {
		case p.Spec.NodeName == "":
			unprovable++
			continue
		case p.Spec.NodeName == target.Name:
			// On-target Ready replica will be lost during maintenance.
			continue
		case p.Status.HostIP != "" && s.t.IP != "" && p.Status.HostIP == s.t.IP:
			unprovable++
			continue
		}
		ok, _, err := s.survivorNode(p.Spec.NodeName, target)
		if err != nil {
			return 0, 0, 0, err
		}
		if !ok {
			unprovable++
			continue
		}
		key := p.Namespace + "/" + p.Name
		if p.UID != "" {
			key = string(p.UID)
		}
		if w.Kind == WorkloadDaemonSet {
			key = "node/" + p.Spec.NodeName
		}
		verified[key] = true
	}
	return len(verified), unprovable, desired, nil
}

func gateWorkloadsWindow(s *snapshot) outcome {
	target, err := s.TargetNode()
	if err != nil {
		return unknown(err)
	}
	pods, err := s.Pods()
	if err != nil {
		return unknown(err)
	}
	var bad, unprovable []string
	for _, w := range s.cfg.Workloads {
		if w.Advisory {
			continue
		}
		offTarget, unknownPos, desired, err := countOffTargetWorkloadPods(s, w, target, pods)
		if err != nil {
			if apierrors.IsNotFound(err) {
				bad = append(bad, fmt.Sprintf("%s %s/%s not found", w.Kind, w.Namespace, w.Name))
				continue
			}
			return unknown(err)
		}
		need := int(w.MinAvailableDuringWindow)
		if w.Kind == WorkloadDaemonSet {
			if desired < 1 {
				bad = append(bad, fmt.Sprintf("%s/%s has 0 desired DaemonSet Pods", w.Namespace, w.Name))
				continue
			}
			need = max(int(desired)-1, 1)
		}
		if offTarget >= need {
			continue
		}
		if offTarget+unknownPos >= need {
			unprovable = append(unprovable, fmt.Sprintf("%s/%s %d verified off-target + %d unprovable, need %d",
				w.Namespace, w.Name, offTarget, unknownPos, need))
			continue
		}
		bad = append(bad, fmt.Sprintf("%s/%s %d verified off-target Ready, need %d", w.Namespace, w.Name, offTarget, need))
	}
	if len(bad) > 0 {
		return fail("below window off-target minimum: %s", summarize(bad))
	}
	if len(unprovable) > 0 {
		return unknown(fmt.Errorf("unprovable workload off-target placement: %s", summarize(unprovable)))
	}
	return pass("every workload meets its verified off-target window minimum")
}

func gateWebhooks(offTargetOnly bool) func(*snapshot) outcome {
	return func(s *snapshot) outcome {
		var bad, unprovable []string
		for _, ref := range s.cfg.Webhooks {
			sum, err := s.AnalyzeEndpoints(ref)
			if err != nil {
				return unknown(err)
			}
			if !offTargetOnly {
				switch {
				case sum.VerifiedTotal() >= 1:
				case sum.UnprovablePlacement >= 1:
					unprovable = append(unprovable, fmt.Sprintf("%s (%s)", ref, summarize(sum.UnprovableReasons)))
				default:
					bad = append(bad, ref.String())
				}
				continue
			}
			if sum.VerifiedOffTarget >= 1 {
				continue
			}
			if sum.UnprovablePlacement >= 1 {
				unprovable = append(unprovable, fmt.Sprintf("%s (%s)", ref, summarize(sum.UnprovableReasons)))
				continue
			}
			bad = append(bad, fmt.Sprintf("%s (%d Ready on target, 0 verified off-target)", ref, sum.VerifiedOnTarget))
		}
		if len(bad) > 0 {
			if offTargetOnly {
				return fail("webhook Services without a verified off-target Ready endpoint: %s", summarize(bad))
			}
			return fail("webhook Services without a verified ready endpoint: %s", summarize(bad))
		}
		if len(unprovable) > 0 {
			return unknown(fmt.Errorf("webhook Services with unprovable endpoint placement: %s", summarize(unprovable)))
		}
		if offTargetOnly {
			return pass("%d webhook Services have a verified off-target Ready endpoint", len(s.cfg.Webhooks))
		}
		return pass("%d webhook Services have a verified ready endpoint", len(s.cfg.Webhooks))
	}
}

// --- target node ---

// gateTargetPods checks whether every drainable Pod on the target node can be
// evicted under Kubernetes v1.33 PodDisruptionBudget semantics without calling
// the eviction subresource:
//   - Selector == nil matches no Pods; non-nil empty {} matches every Pod in the namespace.
//   - A Pod matched by more than one PDB is rejected (overlapping PDBs).
//   - A matching PDB with ObservedGeneration != Generation is rejected as stale.
//   - Healthy Pods conservatively consume shared DisruptionsAllowed across target Pods.
//   - Unready Pods obey UnhealthyPodEvictionPolicy (AlwaysAllow vs default IfHealthyBudget).
//
// rookOSDBudgetOwner reports whether b is one of the OSD budgets Rook manages
// (rook-ceph-osd and its per-failure-domain variants), identified by the
// ceph.rook.io/v1 API, a controller owner reference, and the UID of the live
// configured CephCluster.
func rookOSDBudgetOwner(s *snapshot, b *policyv1.PodDisruptionBudget) (bool, error) {
	if s.cfg.Ceph == nil || b.Namespace != s.cfg.Ceph.Namespace {
		return false, nil
	}
	if b.Name != "rook-ceph-osd" && !strings.HasPrefix(b.Name, "rook-ceph-osd-") {
		return false, nil
	}
	cluster, err := liveCephCluster(s)
	if err != nil {
		return false, err
	}
	liveUID := cluster.GetUID()
	if liveUID == "" {
		return false, fmt.Errorf("live CephCluster %s/%s has no UID", s.cfg.Ceph.Namespace, s.cfg.Ceph.Cluster)
	}
	for _, o := range b.OwnerReferences {
		if o.Controller == nil || !*o.Controller {
			continue
		}
		gv, err := schema.ParseGroupVersion(o.APIVersion)
		if err != nil || gv.Group != "ceph.rook.io" || gv.Version != "v1" {
			continue
		}
		if o.Kind == "CephCluster" && o.Name == s.cfg.Ceph.Cluster && o.UID != "" && o.UID == liveUID {
			return true, nil
		}
	}
	return false, nil
}

// isRookOSDBudget reports whether b is one of the OSD budgets Rook manages.
func isRookOSDBudget(s *snapshot, b *policyv1.PodDisruptionBudget) bool {
	ok, err := rookOSDBudgetOwner(s, b)
	return err == nil && ok
}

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

	var targetPods []*corev1.Pod
	for i := range pods {
		p := &pods[i]
		if p.Spec.NodeName == target.Name && !isTerminated(p) {
			targetPods = append(targetPods, p)
		}
	}
	slices.SortFunc(targetPods, func(a, b *corev1.Pod) int {
		if c := strings.Compare(a.Namespace, b.Namespace); c != 0 {
			return c
		}
		return strings.Compare(a.Name, b.Name)
	})

	remaining := make(map[ObjectRef]int32, len(pdbs))
	for i := range pdbs {
		b := &pdbs[i]
		remaining[ObjectRef{Namespace: b.Namespace, Name: b.Name}] = b.Status.DisruptionsAllowed
	}

	var bad []string
	checked := 0
	handoffs := 0
	for _, p := range targetPods {
		cls := podClassOf(s, p, singletons)
		switch cls {
		case classMirror, classDaemonSet:
			continue
		case classBare:
			bad = append(bad, fmt.Sprintf("%s/%s has no controller", p.Namespace, p.Name))
			continue
		}
		// Eviction deletes a Pending Pod without consulting any budget
		// (the Kubernetes eviction fast path).
		if p.Status.Phase == corev1.PodPending {
			continue
		}
		isOSD := cls == classRook && p.Labels["app"] == "rook-ceph-osd"
		checked++

		var matching []*policyv1.PodDisruptionBudget
		invalidSelector := false
		for j := range pdbs {
			b := &pdbs[j]
			if b.Namespace != p.Namespace || b.Spec.Selector == nil {
				continue
			}
			sel, err := metav1.LabelSelectorAsSelector(b.Spec.Selector)
			if err != nil {
				bad = append(bad, s.sprintf("%s/%s: PDB %s has invalid selector: %v", p.Namespace, p.Name, b.Name, err))
				invalidSelector = true
				continue
			}
			if !sel.Matches(labels.Set(p.Labels)) {
				continue
			}
			// Count every matching PDB, including Rook's OSD budget, so an
			// independent budget overlapping it is still detected.
			matching = append(matching, b)
		}
		if invalidSelector || len(matching) == 0 {
			continue
		}
		if len(matching) > 1 {
			names := make([]string, 0, len(matching))
			for _, b := range matching {
				names = append(names, b.Name)
			}
			slices.Sort(names)
			bad = append(bad, fmt.Sprintf("%s/%s matched by overlapping PDBs (%s); eviction subresource rejects pods covered by multiple PDBs",
				p.Namespace, p.Name, strings.Join(names, ", ")))
			continue
		}

		b := matching[0]
		// A sole verified Rook-managed OSD budget is a handoff, not current
		// evictability: during a drain Rook hands its own OSD budget off.
		if isOSD && isRookOSDBudget(s, b) {
			handoffs++
			continue
		}
		if b.Status.ObservedGeneration != b.Generation {
			bad = append(bad, fmt.Sprintf("%s/%s blocked by stale PDB %s (observedGeneration %d != generation %d)",
				p.Namespace, p.Name, b.Name, b.Status.ObservedGeneration, b.Generation))
			continue
		}

		key := ObjectRef{Namespace: b.Namespace, Name: b.Name}
		if !isPodReady(p) {
			if b.Spec.UnhealthyPodEvictionPolicy != nil && *b.Spec.UnhealthyPodEvictionPolicy == policyv1.AlwaysAllow {
				continue
			}
			// Default IfHealthyBudget: unready Pod can be evicted without
			// consuming disruptionsAllowed only when the PDB is healthy.
			if b.Status.CurrentHealthy >= b.Status.DesiredHealthy && b.Status.DesiredHealthy > 0 {
				continue
			}
			bad = append(bad, fmt.Sprintf("%s/%s is unready and blocked by PDB %s (IfHealthyBudget: currentHealthy=%d desiredHealthy=%d)",
				p.Namespace, p.Name, b.Name, b.Status.CurrentHealthy, b.Status.DesiredHealthy))
			continue
		}

		if remaining[key] < 1 {
			bad = append(bad, fmt.Sprintf("%s/%s blocked by PDB %s (disruptionsAllowed exhausted across target Pods; replacement recovery required)",
				p.Namespace, p.Name, b.Name))
			continue
		}
		remaining[key]--
	}
	if len(bad) > 0 {
		return fail("%s", summarize(bad))
	}
	if handoffs > 0 {
		return pass("%d Pods on %s checked; %d OSD Pods rely on a prerequisite Rook OSD budget handoff (not current evictability)", checked, target.Name, handoffs)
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
		if len(s.cfg.LiveMigrateVMIs) > 0 {
			return unknown(errors.New("KubeVirt VirtualMachineInstance API is not served"))
		}
		return pass("KubeVirt is not installed and no liveMigrateVMIs are configured")
	}
	byRef := make(map[ObjectRef]unstructured.Unstructured, len(vmis))
	for _, v := range vmis {
		byRef[ObjectRef{Namespace: v.GetNamespace(), Name: v.GetName()}] = v
	}
	var bad []string
	for _, ref := range s.cfg.LiveMigrateVMIs {
		if _, ok := byRef[ref]; !ok {
			bad = append(bad, ref.String()+" not found")
		}
	}
	n := 0
	for _, v := range vmis {
		if node, _, _ := nestedString(v.Object, "status", "nodeName"); node != target.Name {
			continue
		}
		n++
		id := v.GetNamespace() + "/" + v.GetName()
		if phase, _, _ := nestedString(v.Object, "status", "phase"); phase != "Running" {
			bad = append(bad, fmt.Sprintf("%s phase %q", id, phase))
		}
		if v.GetDeletionTimestamp() != nil {
			bad = append(bad, id+" is terminating")
		}
		if ev, _, _ := nestedString(v.Object, "status", "evacuationNodeName"); ev != "" {
			bad = append(bad, fmt.Sprintf("%s has a pending evacuation from %s", id, ev))
		}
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
		if err := s.ctxErr(); err != nil {
			return unknown(err)
		}
		var v unstructured.Unstructured
		v.SetGroupVersionKind(gvkVMI)
		if err := s.src.Kube.Get(s.ctx, client.ObjectKey{Namespace: ref.Namespace, Name: ref.Name}, &v); err != nil {
			_ = s.recordErr(err)
			if meta.IsNoMatchError(err) {
				return unknown(errors.New("KubeVirt VirtualMachineInstance API is not served"))
			}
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
	return pass("%d VMIs Running, Ready, AgentConnected, and LiveMigratable", len(s.cfg.LiveMigrateVMIs))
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
			_ = s.recordErr(err)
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
		return unknown(s.recordErr(err))
	}
	if err := s.src.Talos.ServicesHealthy(s.ctx, s.t.Endpoint); err != nil {
		_ = s.recordErr(err)
		return fail("Talos %s on %s: %v", ver, s.t.Name, err)
	}
	return pass("Talos %s on %s with healthy services", ver, s.t.Name)
}

// --- cluster-wide recovery ---

// podBoundAndScheduled reports whether a Pending Pod is bound to a node and
// carries the PodScheduled=True condition.
func podBoundAndScheduled(p *corev1.Pod) bool {
	if p.Spec.NodeName == "" {
		return false
	}
	for _, c := range p.Status.Conditions {
		if c.Type == corev1.PodScheduled && c.Status == corev1.ConditionTrue {
			return true
		}
	}
	return false
}

// pendingCreationState reports whether a bound Pending Pod has positive
// evidence of container creation. evidence is false when the kubelet has not
// reported any container startup status yet; creating requires at least one
// Waiting ContainerCreating/PodInitializing state and no other waiting state.
func pendingCreationState(p *corev1.Pod) (creating, evidence bool) {
	statuses := slices.Concat(p.Status.InitContainerStatuses, p.Status.ContainerStatuses)
	if len(statuses) == 0 {
		return false, false
	}
	for _, cs := range statuses {
		if cs.State.Running != nil || cs.State.Terminated != nil {
			continue
		}
		w := cs.State.Waiting
		if w == nil || (w.Reason != "ContainerCreating" && w.Reason != "PodInitializing") {
			return false, true
		}
		creating = true
	}
	return creating, true
}

// gatePendingPods fails on every Pending Pod, except a bound Pod with positive
// evidence of container creation for less than the grace period.
func gatePendingPods(s *snapshot) outcome {
	pods, err := s.Pods()
	if err != nil {
		return unknown(err)
	}
	now := s.evalTime
	var bad, missingEvidence []string
	for i := range pods {
		p := &pods[i]
		if p.Status.Phase != corev1.PodPending {
			continue
		}
		id := p.Namespace + "/" + p.Name
		if !podBoundAndScheduled(p) {
			bad = append(bad, id)
			continue
		}
		created := p.CreationTimestamp.Time
		if created.IsZero() || created.After(now) {
			missingEvidence = append(missingEvidence, fmt.Sprintf("%s (invalid creationTimestamp)", id))
			continue
		}
		deadline := created.Add(pendingGracePeriod)
		if !now.Before(deadline) {
			bad = append(bad, id)
			continue
		}
		creating, evidence := pendingCreationState(p)
		if !evidence {
			missingEvidence = append(missingEvidence, fmt.Sprintf("%s (no container startup status)", id))
			continue
		}
		if !creating {
			bad = append(bad, id)
			continue
		}
		// The result stops being valid when this Pod's grace period ends.
		s.noteInput(created, pendingGracePeriod)
	}
	if len(bad) > 0 {
		return fail("Pending Pods (only containers being created get %s of grace): %s", pendingGracePeriod, summarize(bad))
	}
	if len(missingEvidence) > 0 {
		return unknown(fmt.Errorf("pending Pods without startup evidence: %s", summarize(missingEvidence)))
	}
	return pass("no Pending Pods outside a %s container-creation grace", pendingGracePeriod)
}

func gateVolumeAttachments(s *snapshot) outcome {
	vas, err := s.VolumeAttachments()
	if err != nil {
		return unknown(err)
	}
	now := s.evalTime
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
	now := s.evalTime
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

func keys(m map[string]bool) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	slices.Sort(out)
	return out
}
