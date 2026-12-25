package upgrade

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	corev1 "k8s.io/api/core/v1"
	policyv1 "k8s.io/api/policy/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/labels"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"

	"github.com/axolotlcloud/jita/api/v1alpha1"
	"github.com/axolotlcloud/jita/pkg/provider/talos"
)

const (
	// NodeMaintenanceUIDLabel labels each VirtualMachineInstanceMigration a
	// run creates with that run's TalosUpgrade UID.
	NodeMaintenanceUIDLabel = "jita.axolotl.cloud/talos-upgrade-uid"
	// NodeMaintenanceMigrationPrefix is the generateName of every
	// VirtualMachineInstanceMigration a run creates.
	NodeMaintenanceMigrationPrefix = "jita-maint-migrate-"

	// kubeWriteTimeout bounds each Kubernetes write of a run.
	kubeWriteTimeout = 15 * time.Second
	// migrationUnschedulableLimit is how long a migration target Pod may stay
	// unschedulable before the migration step fails.
	migrationUnschedulableLimit = 2 * time.Minute
	// virtLauncherMigrationLabel marks a migration's target virt-launcher Pod.
	virtLauncherMigrationLabel = "kubevirt.io/migrationJobUID"
)

var (
	gvkVMI  = schema.GroupVersionKind{Group: "kubevirt.io", Version: "v1", Kind: "VirtualMachineInstance"}
	gvkVMIM = schema.GroupVersionKind{Group: "kubevirt.io", Version: "v1", Kind: "VirtualMachineInstanceMigration"}
)

// kubeNodeForEndpoint finds the one Kubernetes Node whose InternalIP or
// ExternalIP is the endpoint's host, as checkK8sNodesReady matches targets.
func (r *Reconciler) kubeNodeForEndpoint(ctx context.Context, endpoint string) (*corev1.Node, []corev1.Node, error) {
	var nodes corev1.NodeList
	if err := r.reader().List(ctx, &nodes); err != nil {
		return nil, nil, fmt.Errorf("list Nodes: %w", err)
	}
	host := talos.EndpointHost(endpoint)
	var found *corev1.Node
	for i := range nodes.Items {
		if nodeSDKAddress(&nodes.Items[i]) != host {
			continue
		}
		if found != nil {
			return nil, nil, fmt.Errorf("two Nodes (%s, %s) report address %s", found.Name, nodes.Items[i].Name, host)
		}
		found = &nodes.Items[i]
	}
	if found == nil {
		return nil, nil, fmt.Errorf("no Kubernetes Node reports address %s", host)
	}
	return found, nodes.Items, nil
}

// getBoundNode reads the run's Node uncached and requires the UID bound at
// preflight.
func (r *Reconciler) getBoundNode(ctx context.Context, st *v1alpha1.TalosNodeMaintenanceNodeStatus) (*corev1.Node, error) {
	var n corev1.Node
	if err := r.reader().Get(ctx, client.ObjectKey{Name: st.KubeNodeName}, &n); err != nil {
		return nil, fmt.Errorf("read Node %s: %w", st.KubeNodeName, err)
	}
	if st.KubeNodeUID == "" || n.UID != st.KubeNodeUID {
		return nil, fmt.Errorf("%w: Node %s has UID %s, but preflight bound %s", errNodeMaintenanceStop, n.Name, n.UID, st.KubeNodeUID)
	}
	return &n, nil
}

func cordonMarker(n *corev1.Node) (string, bool) {
	v, ok := n.Annotations[v1alpha1.TalosMaintenanceCordonAnnotation]
	return v, ok
}

func jsonPointerEscape(s string) string {
	return strings.ReplaceAll(strings.ReplaceAll(s, "~", "~0"), "/", "~1")
}

func jsonPatch(ops []map[string]any) (client.Patch, error) {
	raw, err := json.Marshal(ops)
	if err != nil {
		return nil, err
	}
	return client.RawPatch(types.JSONPatchType, raw), nil
}

var markerPath = "/metadata/annotations/" + jsonPointerEscape(v1alpha1.TalosMaintenanceCordonAnnotation)

// cordonPatch sets spec.unschedulable and the run's marker in one JSON Patch
// that tests the Node UID and the resourceVersion n was read at.
func cordonPatch(n *corev1.Node, marker string) (client.Patch, error) {
	ops := []map[string]any{
		{"op": "test", "path": "/metadata/uid", "value": string(n.UID)},
		{"op": "test", "path": "/metadata/resourceVersion", "value": n.ResourceVersion},
		{"op": "add", "path": "/spec/unschedulable", "value": true},
	}
	if n.Annotations == nil {
		ops = append(ops, map[string]any{"op": "add", "path": "/metadata/annotations", "value": map[string]string{v1alpha1.TalosMaintenanceCordonAnnotation: marker}})
	} else {
		ops = append(ops, map[string]any{"op": "add", "path": markerPath, "value": marker})
	}
	return jsonPatch(ops)
}

// uncordonPatch clears spec.unschedulable and the run's marker, testing the
// Node UID, resourceVersion, and the marker value.
func uncordonPatch(n *corev1.Node, marker string) (client.Patch, error) {
	return jsonPatch([]map[string]any{
		{"op": "test", "path": "/metadata/uid", "value": string(n.UID)},
		{"op": "test", "path": "/metadata/resourceVersion", "value": n.ResourceVersion},
		{"op": "test", "path": markerPath, "value": marker},
		{"op": "replace", "path": "/spec/unschedulable", "value": false},
		{"op": "remove", "path": markerPath},
	})
}

// isPatchPreconditionFailure reports whether a JSON Patch failed on a test
// operation or a resourceVersion conflict: the object changed after the read.
func isPatchPreconditionFailure(err error) bool {
	if apierrors.IsConflict(err) {
		return true
	}
	var se *apierrors.StatusError
	if !errors.As(err, &se) {
		return false
	}
	st := se.Status()
	msg := strings.ToLower(st.Message)
	if strings.Contains(msg, "test operation failed") || strings.Contains(msg, "test failed") {
		return apierrors.IsInvalid(err) || apierrors.IsBadRequest(err)
	}
	// Kubernetes apiserver maps jsonpatch.ErrTestFailed to HTTP 422 Invalid
	// with no field validation causes and this generic message.
	return apierrors.IsInvalid(err) && (st.Details == nil || len(st.Details.Causes) == 0) &&
		strings.Contains(msg, "the server rejected our request due to an error in our request")
}

func isMirrorPod(p *corev1.Pod) bool {
	_, ok := p.Annotations[corev1.MirrorPodAnnotationKey]
	return ok
}

func podController(p *corev1.Pod) *metav1.OwnerReference {
	for i := range p.OwnerReferences {
		if o := p.OwnerReferences[i]; o.Controller != nil && *o.Controller {
			return &p.OwnerReferences[i]
		}
	}
	return nil
}

func podTerminal(p *corev1.Pod) bool {
	return p.Status.Phase == corev1.PodSucceeded || p.Status.Phase == corev1.PodFailed
}

func (r *Reconciler) podsOnNode(ctx context.Context, nodeName string) ([]corev1.Pod, error) {
	var pods corev1.PodList
	if err := r.reader().List(ctx, &pods, client.MatchingFields{"spec.nodeName": nodeName}); err != nil {
		return nil, fmt.Errorf("list Pods on %s: %w", nodeName, err)
	}
	out := pods.Items[:0]
	for _, p := range pods.Items {
		// A field selector is a server-side filter; check it again.
		if p.Spec.NodeName == nodeName {
			out = append(out, p)
		}
	}
	return out, nil
}

// launcherPod is a running virt-launcher Pod and the VMI that owns it.
type launcherPod struct {
	pod    string
	vmi    talos.NamespacedName
	vmiUID types.UID
}

func launcherNames(launchers []launcherPod) []string {
	out := make([]string, len(launchers))
	for i, l := range launchers {
		out[i] = l.pod
	}
	return out
}

// drainPlan is what a kubectl-style drain would do on a node now.
type drainPlan struct {
	// evict lists the Pods to evict.
	evict []corev1.Pod
	// terminating lists evictable Pods already being deleted; the drain
	// waits for them without evicting again.
	terminating []corev1.Pod
	// refused lists Pods a drain must not evict, with the reason.
	refused []string
	// launchers lists running virt-launcher Pods, whose VMIs belong to the
	// migration step.
	launchers []launcherPod
}

func (p drainPlan) pending() int { return len(p.evict) + len(p.terminating) }

// planDrain classifies the Pods on nodeName as `kubectl drain
// --ignore-daemonsets --delete-emptydir-data` would, and refuses what that
// drain refuses without --force, plus Pods on a local PersistentVolume and
// Pods matched by more than one PodDisruptionBudget.
func (r *Reconciler) planDrain(ctx context.Context, nodeName string) (drainPlan, error) {
	pods, err := r.podsOnNode(ctx, nodeName)
	if err != nil {
		return drainPlan{}, err
	}
	slices.SortFunc(pods, func(a, b corev1.Pod) int {
		return strings.Compare(a.Namespace+"/"+a.Name, b.Namespace+"/"+b.Name)
	})
	var plan drainPlan
	pdbs := map[string][]policyv1.PodDisruptionBudget{}
	localPV := map[string]bool{}
	for i := range pods {
		p := &pods[i]
		id := p.Namespace + "/" + p.Name
		if isMirrorPod(p) || podTerminal(p) {
			continue
		}
		ctrl := podController(p)
		if ctrl != nil && ctrl.Kind == "DaemonSet" {
			continue
		}
		if ctrl == nil {
			plan.refused = append(plan.refused, id+" has no controller (a bare Pod)")
			continue
		}
		if ctrl.Kind == "VirtualMachineInstance" && p.DeletionTimestamp == nil {
			plan.launchers = append(plan.launchers, launcherPod{
				pod:    id,
				vmi:    talos.NamespacedName{Namespace: p.Namespace, Name: ctrl.Name},
				vmiUID: ctrl.UID,
			})
			continue
		}
		onLocal, err := r.podUsesLocalPV(ctx, p, localPV)
		if err != nil {
			return drainPlan{}, err
		}
		if onLocal != "" {
			plan.refused = append(plan.refused, fmt.Sprintf("%s uses local PersistentVolume %s", id, onLocal))
			continue
		}
		if _, ok := pdbs[p.Namespace]; !ok {
			var list policyv1.PodDisruptionBudgetList
			if err := r.reader().List(ctx, &list, client.InNamespace(p.Namespace)); err != nil {
				return drainPlan{}, fmt.Errorf("list PodDisruptionBudgets in %s: %w", p.Namespace, err)
			}
			pdbs[p.Namespace] = list.Items
		}
		var matched []string
		for j := range pdbs[p.Namespace] {
			b := &pdbs[p.Namespace][j]
			sel, err := metav1.LabelSelectorAsSelector(b.Spec.Selector)
			if err != nil {
				return drainPlan{}, fmt.Errorf("PodDisruptionBudget %s/%s has an invalid selector: %w", b.Namespace, b.Name, err)
			}
			if b.Spec.Selector != nil && sel.Matches(labels.Set(p.Labels)) {
				matched = append(matched, b.Name)
			}
		}
		if len(matched) > 1 {
			slices.Sort(matched)
			plan.refused = append(plan.refused, fmt.Sprintf("%s is matched by more than one PodDisruptionBudget (%s)", id, strings.Join(matched, ", ")))
			continue
		}
		if p.DeletionTimestamp != nil {
			plan.terminating = append(plan.terminating, *p)
			continue
		}
		plan.evict = append(plan.evict, *p)
	}
	return plan, nil
}

// podUsesLocalPV returns the name of a local PersistentVolume (spec.local)
// one of p's claims (including generic ephemeral volumeClaimTemplate claims)
// is bound to, or "". hostPath and emptyDir volumes don't count.
func (r *Reconciler) podUsesLocalPV(ctx context.Context, p *corev1.Pod, seen map[string]bool) (string, error) {
	for _, v := range p.Spec.Volumes {
		var claimName string
		var ephemeral bool
		switch {
		case v.PersistentVolumeClaim != nil:
			claimName = v.PersistentVolumeClaim.ClaimName
		case v.Ephemeral != nil && v.Ephemeral.VolumeClaimTemplate != nil:
			claimName = p.Name + "-" + v.Name
			ephemeral = true
		default:
			continue
		}
		var pvc corev1.PersistentVolumeClaim
		if err := r.reader().Get(ctx, client.ObjectKey{Namespace: p.Namespace, Name: claimName}, &pvc); err != nil {
			if apierrors.IsNotFound(err) {
				continue
			}
			return "", fmt.Errorf("read PersistentVolumeClaim %s/%s: %w", p.Namespace, claimName, err)
		}
		if ephemeral && !metav1.IsControlledBy(&pvc, p) {
			continue
		}
		pvName := pvc.Spec.VolumeName
		if pvName == "" {
			continue
		}
		local, ok := seen[pvName]
		if !ok {
			var pv corev1.PersistentVolume
			if err := r.reader().Get(ctx, client.ObjectKey{Name: pvName}, &pv); err != nil {
				if !apierrors.IsNotFound(err) {
					return "", fmt.Errorf("read PersistentVolume %s: %w", pvName, err)
				}
			} else {
				local = pv.Spec.Local != nil
			}
			seen[pvName] = local
		}
		if local {
			return pvName, nil
		}
	}
	return "", nil
}

// evictPod sends one eviction with a UID precondition and no grace period
// override, so the Pod keeps its own terminationGracePeriodSeconds.
func evictPod(ctx context.Context, c client.Client, p *corev1.Pod) error {
	uid := p.UID
	ev := &policyv1.Eviction{
		ObjectMeta:    metav1.ObjectMeta{Name: p.Name, Namespace: p.Namespace},
		DeleteOptions: &metav1.DeleteOptions{Preconditions: &metav1.Preconditions{UID: &uid}},
	}
	wctx, cancel := context.WithTimeout(ctx, kubeWriteTimeout)
	defer cancel()
	target := &corev1.Pod{ObjectMeta: metav1.ObjectMeta{Name: p.Name, Namespace: p.Namespace}}
	return c.SubResource("eviction").Create(wctx, target, ev)
}

func listKubeVirt(ctx context.Context, rd client.Reader, gvk schema.GroupVersionKind, opts ...client.ListOption) ([]unstructured.Unstructured, bool, error) {
	var list unstructured.UnstructuredList
	list.SetGroupVersionKind(gvk.GroupVersion().WithKind(gvk.Kind + "List"))
	if err := rd.List(ctx, &list, opts...); err != nil {
		if meta.IsNoMatchError(err) || apierrors.IsNotFound(err) {
			return nil, false, nil
		}
		return nil, false, fmt.Errorf("list %s: %w", gvk.Kind, err)
	}
	return list.Items, true, nil
}

func (r *Reconciler) getVMI(ctx context.Context, namespace, name string) (*unstructured.Unstructured, error) {
	var v unstructured.Unstructured
	v.SetGroupVersionKind(gvkVMI)
	if err := r.reader().Get(ctx, client.ObjectKey{Namespace: namespace, Name: name}, &v); err != nil {
		return nil, err
	}
	return &v, nil
}

// vmisOnNode lists the VMIs KubeVirt places on nodeName that haven't
// finished. ok is false when KubeVirt isn't installed.
func (r *Reconciler) vmisOnNode(ctx context.Context, nodeName string) ([]unstructured.Unstructured, error) {
	all, _, err := listKubeVirt(ctx, r.reader(), gvkVMI)
	if err != nil {
		return nil, err
	}
	var out []unstructured.Unstructured
	for _, v := range all {
		node, _, _ := unstructured.NestedString(v.Object, "status", "nodeName")
		phase, _, _ := unstructured.NestedString(v.Object, "status", "phase")
		if node == nodeName && phase != "Succeeded" && phase != "Failed" {
			out = append(out, v)
		}
	}
	slices.SortFunc(out, func(a, b unstructured.Unstructured) int {
		return strings.Compare(a.GetNamespace()+"/"+a.GetName(), b.GetNamespace()+"/"+b.GetName())
	})
	return out, nil
}

func vmiCondition(v *unstructured.Unstructured, condType string) string {
	conds, _, _ := unstructured.NestedSlice(v.Object, "status", "conditions")
	for _, c := range conds {
		m, ok := c.(map[string]any)
		if ok && m["type"] == condType {
			s, _ := m["status"].(string)
			return s
		}
	}
	return ""
}

func vmimPhase(m *unstructured.Unstructured) string {
	p, _, _ := unstructured.NestedString(m.Object, "status", "phase")
	return p
}

func vmimFinished(m *unstructured.Unstructured) bool {
	switch vmimPhase(m) {
	case "Succeeded", "Failed":
		return true
	}
	return false
}

func vmimVMIName(m *unstructured.Unstructured) string {
	n, _, _ := unstructured.NestedString(m.Object, "spec", "vmiName")
	return n
}

// checkVMIEligible checks one VMI's own state before it migrates: in the
// grant's allowlist, Running, LiveMigratable, not terminating, no pending
// evacuation, and no in-progress migrationState.
func checkVMIEligible(v *unstructured.Unstructured, allowed []talos.NamespacedName) error {
	id := v.GetNamespace() + "/" + v.GetName()
	if !slices.Contains(allowed, talos.NamespacedName{Namespace: v.GetNamespace(), Name: v.GetName()}) {
		return fmt.Errorf("VMI %s runs on the node and is not in the grant's config.nodeMaintenance.allowedVMIs", id)
	}
	if phase, _, _ := unstructured.NestedString(v.Object, "status", "phase"); phase != "Running" {
		return fmt.Errorf("VMI %s is %q, not Running", id, phase)
	}
	if v.GetDeletionTimestamp() != nil {
		return fmt.Errorf("VMI %s is terminating", id)
	}
	if ev, _, _ := unstructured.NestedString(v.Object, "status", "evacuationNodeName"); ev != "" {
		return fmt.Errorf("VMI %s has a pending evacuation from %s", id, ev)
	}
	if vmiCondition(v, "LiveMigratable") != "True" {
		return fmt.Errorf("VMI %s is not LiveMigratable", id)
	}
	if state, found, _ := unstructured.NestedMap(v.Object, "status", "migrationState"); found && len(state) > 0 {
		completed, _, _ := unstructured.NestedBool(state, "completed")
		failed, _, _ := unstructured.NestedBool(state, "failed")
		if !completed && !failed {
			uid, _, _ := unstructured.NestedString(state, "migrationUid")
			return fmt.Errorf("VMI %s already has an in-progress migrationState (uid=%q)", id, uid)
		}
	}
	return nil
}

// checkNoInFlightVMIM checks that no non-terminal VirtualMachineInstanceMigration
// currently targets namespace/name.
func (r *Reconciler) checkNoInFlightVMIM(ctx context.Context, namespace, name string) error {
	migs, _, err := listKubeVirt(ctx, r.reader(), gvkVMIM, client.InNamespace(namespace))
	if err != nil {
		return err
	}
	for i := range migs {
		if vmimVMIName(&migs[i]) == name && !vmimFinished(&migs[i]) {
			return fmt.Errorf("%w: VMI %s/%s already has migration %s in flight", errNodeMaintenanceStop, namespace, name, migs[i].GetName())
		}
	}
	return nil
}

// checkVMIMigratable checks one VMI on the target before it migrates: in the
// grant's allowlist, Running, LiveMigratable, not terminating, no pending
// evacuation, no in-progress migrationState, and no migration in flight.
func (r *Reconciler) checkVMIMigratable(ctx context.Context, v *unstructured.Unstructured, allowed []talos.NamespacedName) error {
	if err := checkVMIEligible(v, allowed); err != nil {
		return err
	}
	return r.checkNoInFlightVMIM(ctx, v.GetNamespace(), v.GetName())
}

// errMigrationPending means a migration hasn't finished yet.
var errMigrationPending = errors.New("migration in progress")

// checkMigrationDone reports whether migration mig of the VMI with UID vmiUID
// finished off node: VMIM Succeeded, and the VMI Running on another node,
// Ready, LiveMigratable, AgentConnected, with no pending evacuation and a
// completed migrationState for this very migration. It returns
// errMigrationPending while the migration runs and errNodeMaintenanceStop
// when it failed. Target Pods are listed only while the migration runs; for a
// finished one the VMI is the last read, so callers get the freshest proof.
func (r *Reconciler) checkMigrationDone(ctx context.Context, mig *v1alpha1.TalosNodeMaintenanceMigration, node string, vmiUID types.UID) error {
	var m unstructured.Unstructured
	m.SetGroupVersionKind(gvkVMIM)
	if err := r.reader().Get(ctx, client.ObjectKey{Namespace: mig.Namespace, Name: mig.Name}, &m); err != nil {
		if apierrors.IsNotFound(err) {
			return fmt.Errorf("%w: VirtualMachineInstanceMigration %s/%s disappeared", errNodeMaintenanceStop, mig.Namespace, mig.Name)
		}
		return err
	}
	if m.GetUID() != mig.UID {
		return fmt.Errorf("%w: VirtualMachineInstanceMigration %s/%s was replaced", errNodeMaintenanceStop, mig.Namespace, mig.Name)
	}
	phase := vmimPhase(&m)
	if phase == "Failed" {
		return fmt.Errorf("%w: VirtualMachineInstanceMigration %s/%s failed", errNodeMaintenanceStop, mig.Namespace, mig.Name)
	}
	if phase != "Succeeded" {
		if _, err := r.migratingVMI(ctx, mig, vmiUID); err != nil {
			return err
		}
		if err := r.checkMigrationTargetScheduling(ctx, mig); err != nil {
			return err
		}
		return fmt.Errorf("%w: migration %s is %q", errMigrationPending, mig.Name, phase)
	}
	v, err := r.migratingVMI(ctx, mig, vmiUID)
	if err != nil {
		return err
	}
	id := mig.Namespace + "/" + mig.VMIName
	state, _, _ := unstructured.NestedMap(v.Object, "status", "migrationState")
	stateUID, _ := state["migrationUid"].(string)
	completed, _ := state["completed"].(bool)
	failed, _ := state["failed"].(bool)
	vmiNode, _, _ := unstructured.NestedString(v.Object, "status", "nodeName")
	nodeLabel := v.GetLabels()["kubevirt.io/nodeName"]
	evac, _, _ := unstructured.NestedString(v.Object, "status", "evacuationNodeName")
	var pending []string
	if stateUID != string(mig.UID) || !completed || failed {
		pending = append(pending, fmt.Sprintf("migrationState is uid=%q completed=%v failed=%v", stateUID, completed, failed))
	}
	if vmiNode == "" || vmiNode == node || nodeLabel != vmiNode {
		pending = append(pending, fmt.Sprintf("VMI node is %q (label %q)", vmiNode, nodeLabel))
	}
	if evac != "" {
		pending = append(pending, "evacuationNodeName is "+evac)
	}
	for _, c := range []string{"Ready", "LiveMigratable", "AgentConnected"} {
		if vmiCondition(v, c) != "True" {
			pending = append(pending, c+" is not True")
		}
	}
	if len(pending) > 0 {
		if failed && stateUID == string(mig.UID) {
			return fmt.Errorf("%w: VMI %s reports migration %s failed", errNodeMaintenanceStop, id, mig.Name)
		}
		return fmt.Errorf("%w: VMI %s: %s", errMigrationPending, id, strings.Join(pending, "; "))
	}
	return nil
}

// migratingVMI reads the VMI of mig uncached and stops if it is gone,
// replaced, stopped, or no longer LiveMigratable.
func (r *Reconciler) migratingVMI(ctx context.Context, mig *v1alpha1.TalosNodeMaintenanceMigration, vmiUID types.UID) (*unstructured.Unstructured, error) {
	id := mig.Namespace + "/" + mig.VMIName
	v, err := r.getVMI(ctx, mig.Namespace, mig.VMIName)
	if err != nil {
		if apierrors.IsNotFound(err) {
			return nil, fmt.Errorf("%w: VMI %s disappeared during its migration", errNodeMaintenanceStop, id)
		}
		return nil, err
	}
	if vmiUID != "" && v.GetUID() != vmiUID {
		return nil, fmt.Errorf("%w: VMI %s was replaced (UID %s, preflight bound %s)", errNodeMaintenanceStop, id, v.GetUID(), vmiUID)
	}
	phase, _, _ := unstructured.NestedString(v.Object, "status", "phase")
	if phase != "Running" || v.GetDeletionTimestamp() != nil {
		return nil, fmt.Errorf("%w: VMI %s stopped during its migration (phase %q)", errNodeMaintenanceStop, id, phase)
	}
	if vmiCondition(v, "LiveMigratable") == "False" {
		return nil, fmt.Errorf("%w: VMI %s stopped being LiveMigratable", errNodeMaintenanceStop, id)
	}
	return v, nil
}

// checkMigrationTargetScheduling fails a migration whose target
// virt-launcher Pod stays unschedulable past migrationUnschedulableLimit.
func (r *Reconciler) checkMigrationTargetScheduling(ctx context.Context, mig *v1alpha1.TalosNodeMaintenanceMigration) error {
	var pods corev1.PodList
	if err := r.reader().List(ctx, &pods, client.InNamespace(mig.Namespace), client.MatchingLabels{virtLauncherMigrationLabel: string(mig.UID)}); err != nil {
		return fmt.Errorf("list migration target Pods: %w", err)
	}
	for _, p := range pods.Items {
		for _, c := range p.Status.Conditions {
			if c.Type == corev1.PodScheduled && c.Status == corev1.ConditionFalse && c.Reason == corev1.PodReasonUnschedulable &&
				r.now().Sub(c.LastTransitionTime.Time) > migrationUnschedulableLimit {
				return fmt.Errorf("%w: migration target Pod %s/%s has been unschedulable since %s: %s",
					errNodeMaintenanceStop, p.Namespace, p.Name, c.LastTransitionTime.UTC().Format(time.RFC3339), c.Message)
			}
		}
	}
	return nil
}

// listRunMigrations returns every VirtualMachineInstanceMigration this run
// created across all namespaces, ordered by namespace and name.
func (r *Reconciler) listRunMigrations(ctx context.Context, u *v1alpha1.TalosUpgrade) ([]unstructured.Unstructured, error) {
	migs, _, err := listKubeVirt(ctx, r.reader(), gvkVMIM, client.MatchingLabels{NodeMaintenanceUIDLabel: string(u.UID)})
	if err != nil {
		return nil, err
	}
	slices.SortFunc(migs, func(a, b unstructured.Unstructured) int {
		return strings.Compare(a.GetNamespace()+"/"+a.GetName(), b.GetNamespace()+"/"+b.GetName())
	})
	return migs, nil
}

func newMigration(u *v1alpha1.TalosUpgrade, namespace, vmi string) *unstructured.Unstructured {
	m := &unstructured.Unstructured{}
	m.SetGroupVersionKind(gvkVMIM)
	m.SetNamespace(namespace)
	m.SetGenerateName(NodeMaintenanceMigrationPrefix)
	m.SetLabels(map[string]string{NodeMaintenanceUIDLabel: string(u.UID)})
	_ = unstructured.SetNestedField(m.Object, vmi, "spec", "vmiName")
	return m
}
