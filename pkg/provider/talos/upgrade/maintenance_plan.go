package upgrade

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strings"

	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	policyv1 "k8s.io/api/policy/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/labels"
	"k8s.io/apimachinery/pkg/types"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"

	"github.com/axolotlcloud/jita/api/v1alpha1"
	"github.com/axolotlcloud/jita/pkg/maintenance"
	"github.com/axolotlcloud/jita/pkg/provider/talos"
)

const (
	maxPinnedPods   = 64
	maxRetainedPods = 256
)

// Retained Pod classifications.
const (
	retainDaemonSet       = "daemonset"
	retainMirror          = "mirror"
	retainRook            = "rook"
	retainCNPG            = "cnpg"
	retainVMI             = "vmi"
	retainNoSurvivor      = "no-survivor"
	retainOtherController = "other-controller"
	retainOverlappingPDBs = "overlapping-pdbs"
	retainTooManyReplicas = "too-many-replicas"
)

// errMaintenancePlanRefused marks a target the procedure cannot plan, such as
// a node running a bare Pod.
var errMaintenancePlanRefused = errors.New("maintenance plan refused")

func (r *Reconciler) maintenanceLeaseKey() types.NamespacedName {
	if r.MaintenanceLease.Name != "" {
		return r.MaintenanceLease
	}
	return types.NamespacedName{Namespace: maintenance.DefaultLeaseNamespace, Name: maintenance.DefaultLeaseName}
}

// reconcileMaintenancePlan gathers the read-only plan while the authorizing
// AccessRequest is Pending. It writes only this TalosUpgrade's status.
func (r *Reconciler) reconcileMaintenancePlan(ctx context.Context, u *v1alpha1.TalosUpgrade) (ctrl.Result, error) {
	ar, cfg, err := r.findPendingMaintenanceGrant(ctx, u)
	if err != nil {
		return ctrl.Result{}, err
	}
	if ar == nil {
		if u.Status.Phase == "" {
			u.Status.Phase = v1alpha1.TalosUpgradePhaseWaitingForApproval
			u.Status.Message = "waiting for a pending maintenance AccessRequest to gather the plan"
			return r.persistWaiting(ctx, u)
		}
		return ctrl.Result{}, nil
	}
	plan, err := r.gatherMaintenancePlan(ctx, u, cfg)
	if err != nil {
		if !errors.Is(err, errMaintenancePlanRefused) {
			return ctrl.Result{}, err
		}
		u.Status.Phase = v1alpha1.TalosUpgradePhaseWaitingForApproval
		u.Status.Message = truncateMessage(err.Error())
		r.setPreFlightCondition(u, false, err.Error())
		return r.persistWaiting(ctx, u)
	}
	u.Status.Phase = v1alpha1.TalosUpgradePhaseWaitingForApproval
	u.Status.NodeMaintenance = &v1alpha1.TalosNodeMaintenanceStatus{Plan: plan}
	msg := fmt.Sprintf("maintenance plan gathered for %s: %d Pods pinned, %d retained; waiting for AccessRequest approval",
		plan.KubeNodeName, len(plan.Pinned), len(plan.Retained))
	if len(plan.Blockers) > 0 {
		msg += "; the plan cannot run: " + strings.Join(plan.Blockers, "; ")
	}
	u.Status.Message = truncateMessage(msg)
	r.setPreFlightCondition(u, len(plan.Blockers) == 0, u.Status.Message)
	return r.persistWaiting(ctx, u)
}

func (r *Reconciler) persistWaiting(ctx context.Context, u *v1alpha1.TalosUpgrade) (ctrl.Result, error) {
	if err := r.persistStatus(ctx, u); err != nil {
		if errors.Is(err, errAlreadyTerminal) {
			return ctrl.Result{}, nil
		}
		if errors.Is(err, errStaleStatusWrite) {
			return ctrl.Result{RequeueAfter: staleRequeue}, nil
		}
		return ctrl.Result{}, err
	}
	return ctrl.Result{}, nil
}

func (r *Reconciler) findPendingMaintenanceGrant(ctx context.Context, u *v1alpha1.TalosUpgrade) (*v1alpha1.AccessRequest, talos.GrantConfig, error) {
	var arList v1alpha1.AccessRequestList
	if err := r.reader().List(ctx, &arList, client.InNamespace(u.Namespace)); err != nil {
		return nil, talos.GrantConfig{}, fmt.Errorf("list AccessRequests for the maintenance plan: %w", err)
	}
	wantTarget := talos.FormatControllerTarget(u.Name, u.UID)
	var matched *v1alpha1.AccessRequest
	for i := range arList.Items {
		ar := &arList.Items[i]
		if !ar.DeletionTimestamp.IsZero() || ar.Status.Phase != v1alpha1.PhasePending || ar.Spec.Target != wantTarget {
			continue
		}
		if ar.Spec.Requester != u.Spec.Requester || u.Spec.RequesterUID == "" || ar.Spec.RequesterUID != u.Spec.RequesterUID {
			continue
		}
		if matched == nil || ar.CreationTimestamp.Before(&matched.CreationTimestamp) ||
			(ar.CreationTimestamp.Equal(&matched.CreationTimestamp) && ar.UID < matched.UID) {
			matched = ar
		}
	}
	if matched == nil {
		return nil, talos.GrantConfig{}, nil
	}
	var ac v1alpha1.AccessCatalog
	if err := r.reader().Get(ctx, types.NamespacedName{Name: v1alpha1.DefaultAccessCatalogName}, &ac); err != nil {
		if apierrors.IsNotFound(err) {
			return nil, talos.GrantConfig{}, nil
		}
		return nil, talos.GrantConfig{}, fmt.Errorf("read AccessCatalog for the maintenance plan: %w", err)
	}
	for _, g := range ac.Spec.Grants {
		if g.Name != matched.Spec.Grant || g.Provider != talos.ProviderName {
			continue
		}
		cfg, err := talos.ParseConfig(g)
		if err != nil || cfg.EffectiveMode() != talos.ModeController || cfg.Operation != v1alpha1.TalosOperationNodeMaintenance ||
			cfg.NodeMaintenance == nil {
			return nil, talos.GrantConfig{}, nil
		}
		if err := talos.ValidateUpgradeAgainstConfig(u, cfg, r.EtcdSnapshotDir); err != nil {
			return nil, talos.GrantConfig{}, nil
		}
		return matched, cfg, nil
	}
	return nil, talos.GrantConfig{}, nil
}

// gatherMaintenancePlan builds the plan from uncached Kubernetes reads and
// the storage observer. It never calls Talos: the Node is identified by the
// grant endpoint's address and pinned by UID and kubelet boot ID.
func (r *Reconciler) gatherMaintenancePlan(ctx context.Context, u *v1alpha1.TalosUpgrade, cfg talos.GrantConfig) (*v1alpha1.TalosMaintenancePlan, error) {
	proc, ok := talos.LookupMaintenanceProcedure(u.Spec.NodeMaintenance.Procedure)
	if !ok {
		return nil, fmt.Errorf("%w: procedure %q is not supported", errMaintenancePlanRefused, u.Spec.NodeMaintenance.Procedure)
	}
	nodeName := u.Spec.Nodes[0]
	endpoint := cfg.Endpoints[nodeName]
	node, err := r.findNodeByEndpoint(ctx, endpoint)
	if err != nil {
		return nil, err
	}
	now := r.now()
	plan := &v1alpha1.TalosMaintenancePlan{
		Procedure:    proc.Name,
		Steps:        proc.Steps,
		Allowlist:    proc.Allowlist,
		Checkpoints:  proc.Checkpoints,
		GatheredAt:   metaTime(now),
		ValidUntil:   metaTime(now.Add(proc.PlanValidity)),
		Node:         nodeName,
		Endpoint:     endpoint,
		KubeNodeName: node.Name,
		KubeNodeUID:  node.UID,
		BootID:       node.Status.NodeInfo.BootID,
	}
	for _, a := range node.Status.Addresses {
		if a.Type == corev1.NodeInternalIP || a.Type == corev1.NodeExternalIP {
			plan.KubeNodeAddresses = append(plan.KubeNodeAddresses, a.Address)
		}
	}
	slices.Sort(plan.KubeNodeAddresses)
	if len(plan.KubeNodeAddresses) > 8 {
		plan.KubeNodeAddresses = plan.KubeNodeAddresses[:8]
	}
	if plan.BootID == "" {
		return nil, fmt.Errorf("%w: node %s reports no kubelet boot ID", errMaintenancePlanRefused, node.Name)
	}
	if node.Spec.Unschedulable {
		plan.Blockers = append(plan.Blockers, fmt.Sprintf("node %s is already cordoned", node.Name))
	}

	var ac v1alpha1.AccessCatalog
	if err := r.reader().Get(ctx, types.NamespacedName{Name: v1alpha1.DefaultAccessCatalogName}, &ac); err != nil {
		return nil, fmt.Errorf("read AccessCatalog for the maintenance plan: %w", err)
	}
	plan.Catalog = v1alpha1.TalosMaintenanceCatalogRef{UID: ac.UID, ResourceVersion: ac.ResourceVersion, Generation: ac.Generation}
	plan.ConflictingGrants = slices.Clone(cfg.NodeMaintenance.ConflictingGrants)
	slices.Sort(plan.ConflictingGrants)
	if err := r.checkConflictingGrantsGone(ctx, u.Namespace, &ac, plan.ConflictingGrants); err != nil {
		plan.Blockers = append(plan.Blockers, "catalog not drained: "+err.Error())
	}

	leaseKey := r.maintenanceLeaseKey()
	plan.Lease = v1alpha1.TalosMaintenanceLeaseRef{Namespace: leaseKey.Namespace, Name: leaseKey.Name}
	if l, err := maintenance.Get(ctx, r.reader(), maintenance.LeaseRef{Namespace: leaseKey.Namespace, Name: leaseKey.Name}); err != nil {
		plan.Blockers = append(plan.Blockers, "maintenance Lease unavailable: "+err.Error())
	} else {
		plan.Lease.UID = l.UID
	}

	if err := r.classifyNodePods(ctx, node, plan); err != nil {
		return nil, err
	}

	if s, err := r.observeStorage(ctx); err != nil {
		plan.Blockers = append(plan.Blockers, "storage baseline unavailable: "+err.Error())
	} else if base, err := storageBaseline(s, now); err != nil {
		plan.Blockers = append(plan.Blockers, "storage is not at a healthy baseline: "+err.Error())
	} else {
		plan.StorageBaseline = base
	}
	for i := range plan.Blockers {
		plan.Blockers[i] = truncateString(plan.Blockers[i], 256)
	}
	if len(plan.Blockers) > 16 {
		plan.Blockers = plan.Blockers[:16]
	}
	return plan, nil
}

func truncateString(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n-3] + "..."
}

// findNodeByEndpoint returns the one Node whose internal or external address
// equals the endpoint's host address.
func (r *Reconciler) findNodeByEndpoint(ctx context.Context, endpoint string) (*corev1.Node, error) {
	host := talos.CanonicalEndpointHost(endpoint)
	if _, err := netip.ParseAddr(host); err != nil {
		return nil, fmt.Errorf("%w: endpoint %q is not an IP address, so the Node cannot be pinned without Talos", errMaintenancePlanRefused, endpoint)
	}
	var nodes corev1.NodeList
	if err := r.reader().List(ctx, &nodes); err != nil {
		return nil, fmt.Errorf("list Nodes: %w", err)
	}
	var match *corev1.Node
	for i := range nodes.Items {
		n := &nodes.Items[i]
		for _, a := range n.Status.Addresses {
			if (a.Type != corev1.NodeInternalIP && a.Type != corev1.NodeExternalIP) || talos.CanonicalEndpointHost(a.Address) != host {
				continue
			}
			if match != nil && match.UID != n.UID {
				return nil, fmt.Errorf("%w: more than one Node has address %s", errMaintenancePlanRefused, host)
			}
			match = n
		}
	}
	if match == nil {
		return nil, fmt.Errorf("%w: no Node has address %s", errMaintenancePlanRefused, host)
	}
	return match, nil
}

func isRookPod(p *corev1.Pod) bool {
	return p.Namespace == "rook-ceph" || strings.HasPrefix(p.Labels["app"], "rook-ceph-")
}

func isCNPGPod(p *corev1.Pod) bool {
	_, ok := p.Labels["cnpg.io/cluster"]
	return ok
}

func isVMIPod(p *corev1.Pod) bool {
	return p.Labels["kubevirt.io"] == "virt-launcher"
}

// classifyNodePods splits the Pods on the node into pinned and retained. Only
// Deployment and StatefulSet Pods with a Ready replica on another node and at
// least two desired replicas are pinned. A bare Pod refuses the target.
func (r *Reconciler) classifyNodePods(ctx context.Context, node *corev1.Node, plan *v1alpha1.TalosMaintenancePlan) error {
	pods, err := r.podsOnNode(ctx, node.Name)
	if err != nil {
		return err
	}
	slices.SortFunc(pods, func(a, b corev1.Pod) int {
		if c := strings.Compare(a.Namespace, b.Namespace); c != 0 {
			return c
		}
		return strings.Compare(a.Name, b.Name)
	})
	retain := func(p *corev1.Pod, reason string) {
		plan.Retained = append(plan.Retained, v1alpha1.TalosMaintenanceRetainedPod{
			Namespace: p.Namespace, Name: p.Name, UID: p.UID, Reason: reason,
		})
	}
	for i := range pods {
		p := &pods[i]
		if podTerminal(p) {
			continue
		}
		owner := controllerOf(p)
		switch {
		case isMirrorPod(p):
			retain(p, retainMirror)
		case owner != nil && owner.Kind == "DaemonSet":
			retain(p, retainDaemonSet)
		case isRookPod(p):
			retain(p, retainRook)
		case isCNPGPod(p):
			retain(p, retainCNPG)
		case isVMIPod(p):
			retain(p, retainVMI)
		case owner == nil:
			return fmt.Errorf("%w: bare Pod %s/%s on %s has no controller", errMaintenancePlanRefused, p.Namespace, p.Name, node.Name)
		default:
			pinned, reason, err := r.pinPod(ctx, p, owner)
			if err != nil {
				return err
			}
			if pinned == nil {
				retain(p, reason)
				continue
			}
			plan.Pinned = append(plan.Pinned, *pinned)
		}
	}
	if len(plan.Pinned) > maxPinnedPods {
		return fmt.Errorf("%w: %d Pods would be evicted, more than %d", errMaintenancePlanRefused, len(plan.Pinned), maxPinnedPods)
	}
	if len(plan.Retained) > maxRetainedPods {
		return fmt.Errorf("%w: %d Pods would be retained, more than %d", errMaintenancePlanRefused, len(plan.Retained), maxRetainedPods)
	}
	return nil
}

// workloadOwner resolves a Pod's controller to its Deployment or StatefulSet.
func (r *Reconciler) workloadOwner(ctx context.Context, p *corev1.Pod, owner *metaOwner) (kind, name string, uid types.UID, replicas int32, err error) {
	switch owner.Kind {
	case "ReplicaSet":
		var rs appsv1.ReplicaSet
		if err := r.reader().Get(ctx, types.NamespacedName{Namespace: p.Namespace, Name: owner.Name}, &rs); err != nil {
			return "", "", "", 0, fmt.Errorf("read ReplicaSet %s/%s: %w", p.Namespace, owner.Name, err)
		}
		if rs.UID != owner.UID {
			return "", "", "", 0, nil
		}
		ref := metav1.GetControllerOf(&rs)
		if ref == nil || ref.Kind != "Deployment" {
			return "", "", "", 0, nil
		}
		var d appsv1.Deployment
		if err := r.reader().Get(ctx, types.NamespacedName{Namespace: p.Namespace, Name: ref.Name}, &d); err != nil {
			return "", "", "", 0, fmt.Errorf("read Deployment %s/%s: %w", p.Namespace, ref.Name, err)
		}
		if d.UID != ref.UID {
			return "", "", "", 0, nil
		}
		replicas = 1
		if d.Spec.Replicas != nil {
			replicas = *d.Spec.Replicas
		}
		return "Deployment", d.Name, d.UID, replicas, nil
	case "StatefulSet":
		var s appsv1.StatefulSet
		if err := r.reader().Get(ctx, types.NamespacedName{Namespace: p.Namespace, Name: owner.Name}, &s); err != nil {
			return "", "", "", 0, fmt.Errorf("read StatefulSet %s/%s: %w", p.Namespace, owner.Name, err)
		}
		if s.UID != owner.UID {
			return "", "", "", 0, nil
		}
		replicas = 1
		if s.Spec.Replicas != nil {
			replicas = *s.Spec.Replicas
		}
		return "StatefulSet", s.Name, s.UID, replicas, nil
	}
	return "", "", "", 0, nil
}

// podWorkloadUID returns the Deployment or StatefulSet UID behind a Pod, or
// empty when it has another controller.
func (r *Reconciler) podWorkloadUID(ctx context.Context, p *corev1.Pod) (types.UID, error) {
	owner := controllerOf(p)
	if owner == nil {
		return "", nil
	}
	_, _, uid, _, err := r.workloadOwner(ctx, p, owner)
	return uid, err
}

func podReady(p *corev1.Pod) bool {
	if p.Status.Phase != corev1.PodRunning || !p.DeletionTimestamp.IsZero() {
		return false
	}
	for _, c := range p.Status.Conditions {
		if c.Type == corev1.PodReady {
			return c.Status == corev1.ConditionTrue
		}
	}
	return false
}

// countSurvivors counts Ready, non-deleting Pods of the workload on nodes
// other than the target.
func (r *Reconciler) countSurvivors(ctx context.Context, namespace string, ownerUID types.UID, targetNode string) (int, error) {
	var pods corev1.PodList
	if err := r.reader().List(ctx, &pods, client.InNamespace(namespace)); err != nil {
		return 0, fmt.Errorf("list Pods in %s: %w", namespace, err)
	}
	n := 0
	for i := range pods.Items {
		p := &pods.Items[i]
		if p.Spec.NodeName == "" || p.Spec.NodeName == targetNode || !podReady(p) {
			continue
		}
		uid, err := r.podWorkloadUID(ctx, p)
		if err != nil {
			return 0, err
		}
		if uid == ownerUID {
			n++
		}
	}
	return n, nil
}

// matchingPDBs returns the PodDisruptionBudgets in the Pod's namespace whose
// selector matches it, with the eviction API's semantics: a nil selector
// matches nothing and an empty selector matches every Pod. A selector that
// does not parse fails closed.
func (r *Reconciler) matchingPDBs(ctx context.Context, p *corev1.Pod) ([]v1alpha1.TalosMaintenancePDBRef, []policyv1.PodDisruptionBudget, error) {
	var pdbs policyv1.PodDisruptionBudgetList
	if err := r.reader().List(ctx, &pdbs, client.InNamespace(p.Namespace)); err != nil {
		return nil, nil, fmt.Errorf("list PodDisruptionBudgets in %s: %w", p.Namespace, err)
	}
	var refs []v1alpha1.TalosMaintenancePDBRef
	var live []policyv1.PodDisruptionBudget
	for _, b := range pdbs.Items {
		key, sel, err := pdbSelector(b.Spec.Selector)
		if err != nil {
			return nil, nil, fmt.Errorf("PodDisruptionBudget %s/%s has an invalid selector: %w", b.Namespace, b.Name, err)
		}
		if !sel.Matches(labels.Set(p.Labels)) {
			continue
		}
		refs = append(refs, v1alpha1.TalosMaintenancePDBRef{Name: b.Name, UID: b.UID, Selector: key})
		live = append(live, b)
	}
	slices.SortFunc(refs, func(a, b v1alpha1.TalosMaintenancePDBRef) int { return strings.Compare(a.Name, b.Name) })
	slices.SortFunc(live, func(a, b policyv1.PodDisruptionBudget) int { return strings.Compare(a.Name, b.Name) })
	return refs, live, nil
}

// pdbSelector returns a budget's selector and a key that tells a nil selector
// (matches nothing) from an empty one (matches every Pod in the namespace):
// both print as the empty string.
func pdbSelector(ls *metav1.LabelSelector) (string, labels.Selector, error) {
	if ls == nil {
		return "nil", labels.Nothing(), nil
	}
	sel, err := metav1.LabelSelectorAsSelector(ls)
	if err != nil {
		return "", nil, err
	}
	return "selector:" + sel.String(), sel, nil
}

// maxBaselinePods bounds the Pods of one owner a replacement baseline lists.
const maxBaselinePods = 64

// ownerPods lists every Pod of the pinned Pod's owner, including deleting
// ones.
func (r *Reconciler) ownerPods(ctx context.Context, p v1alpha1.TalosMaintenancePinnedPod) ([]corev1.Pod, error) {
	var pods corev1.PodList
	if err := r.reader().List(ctx, &pods, client.InNamespace(p.Namespace)); err != nil {
		return nil, fmt.Errorf("list Pods in %s: %w", p.Namespace, err)
	}
	var out []corev1.Pod
	for i := range pods.Items {
		uid, err := r.podWorkloadUID(ctx, &pods.Items[i])
		if err != nil {
			return nil, err
		}
		if uid == p.OwnerUID {
			out = append(out, pods.Items[i])
		}
	}
	return out, nil
}

// replacementBaseline lists the owner's Pods before an eviction is sent; the
// eviction's replacement must be a Pod outside it.
func (r *Reconciler) replacementBaseline(ctx context.Context, p v1alpha1.TalosMaintenancePinnedPod) ([]types.UID, error) {
	pods, err := r.ownerPods(ctx, p)
	if err != nil {
		return nil, err
	}
	if len(pods) > maxBaselinePods {
		return nil, fmt.Errorf("%w: %s %s/%s has %d Pods, more than a replacement baseline tracks", errSendStale,
			p.OwnerKind, p.Namespace, p.OwnerName, len(pods))
	}
	out := make([]types.UID, 0, len(pods))
	for i := range pods {
		out = append(out, pods[i].UID)
	}
	slices.Sort(out)
	return out, nil
}

func (r *Reconciler) pinPod(ctx context.Context, p *corev1.Pod, owner *metaOwner) (*v1alpha1.TalosMaintenancePinnedPod, string, error) {
	kind, name, uid, replicas, err := r.workloadOwner(ctx, p, owner)
	if err != nil {
		return nil, "", err
	}
	if kind == "" {
		return nil, retainOtherController, nil
	}
	if replicas < 2 {
		return nil, retainNoSurvivor, nil
	}
	if replicas >= maxBaselinePods {
		return nil, retainTooManyReplicas, nil
	}
	survivors, err := r.countSurvivors(ctx, p.Namespace, uid, p.Spec.NodeName)
	if err != nil {
		return nil, "", err
	}
	if survivors < 1 {
		return nil, retainNoSurvivor, nil
	}
	refs, _, err := r.matchingPDBs(ctx, p)
	if err != nil {
		return nil, "", err
	}
	// The eviction API refuses a Pod under more than one budget.
	if len(refs) > 1 {
		return nil, retainOverlappingPDBs, nil
	}
	return &v1alpha1.TalosMaintenancePinnedPod{
		Namespace: p.Namespace, Name: p.Name, UID: p.UID,
		OwnerKind: kind, OwnerName: name, OwnerUID: uid,
		PDBs: refs,
	}, "", nil
}

// checkReplacements makes replacement readiness a durable progression
// condition. Each observed eviction needs its own replacement: a Ready,
// non-deleting Pod of the same owner on another node, under exactly the
// planned PodDisruptionBudgets, that is not in the eviction's journaled
// baseline. Replacements are matched one to one, so a Pod that existed before
// a later eviction, or one Pod counted for two evictions, never satisfies it.
// A replacement may become Ready while the evicted Pod is still terminating.
func (r *Reconciler) checkReplacements(ctx context.Context, plan *v1alpha1.TalosMaintenancePlan, run *v1alpha1.TalosMaintenanceRun) error {
	pinned := map[types.UID]v1alpha1.TalosMaintenancePinnedPod{}
	for _, p := range plan.Pinned {
		pinned[p.UID] = p
	}
	type need struct {
		seq    int64
		pinned v1alpha1.TalosMaintenancePinnedPod
		base   map[types.UID]bool
	}
	var needs []need
	for _, in := range run.Intents {
		if in.Action != v1alpha1.TalosMaintenanceEvict || in.State != v1alpha1.TalosIntentObserved {
			continue
		}
		p, ok := pinned[in.Target.UID]
		if !ok {
			continue
		}
		if len(in.BaselinePods) == 0 {
			return fmt.Errorf("%w: eviction %d has no replacement baseline", errMaintenanceHalt, in.Seq)
		}
		base := map[types.UID]bool{}
		for _, uid := range in.BaselinePods {
			base[uid] = true
		}
		needs = append(needs, need{seq: in.Seq, pinned: p, base: base})
	}
	byOwner := map[types.UID][]corev1.Pod{}
	cands := make([][]types.UID, len(needs))
	for i, n := range needs {
		pods, ok := byOwner[n.pinned.OwnerUID]
		if !ok {
			var err error
			if pods, err = r.ownerPods(ctx, n.pinned); err != nil {
				return err
			}
			byOwner[n.pinned.OwnerUID] = pods
		}
		for j := range pods {
			q := &pods[j]
			if n.base[q.UID] || q.Spec.NodeName == "" || q.Spec.NodeName == plan.KubeNodeName || !podReady(q) {
				continue
			}
			refs, _, err := r.matchingPDBs(ctx, q)
			if err != nil {
				return err
			}
			if !samePDBs(refs, n.pinned.PDBs) {
				continue
			}
			cands[i] = append(cands[i], q.UID)
		}
	}
	// One-to-one matching of evictions to replacements (augmenting paths).
	owner := map[types.UID]int{}
	var assign func(i int, seen map[types.UID]bool) bool
	assign = func(i int, seen map[types.UID]bool) bool {
		for _, c := range cands[i] {
			if seen[c] {
				continue
			}
			seen[c] = true
			if j, taken := owner[c]; !taken || assign(j, seen) {
				owner[c] = i
				return true
			}
		}
		return false
	}
	for i, n := range needs {
		if !assign(i, map[types.UID]bool{}) {
			return fmt.Errorf("%w: eviction %d of %s/%s has no distinct Ready replacement of %s %s on another node", errSendStale,
				n.seq, n.pinned.Namespace, n.pinned.Name, n.pinned.OwnerKind, n.pinned.OwnerName)
		}
	}
	return nil
}
