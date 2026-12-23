package upgrade

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"reflect"
	"slices"
	"strings"
	"sync"
	"time"

	admissionregistrationv1 "k8s.io/api/admissionregistration/v1"
	appsv1 "k8s.io/api/apps/v1"
	coordinationv1 "k8s.io/api/coordination/v1"
	corev1 "k8s.io/api/core/v1"
	discoveryv1 "k8s.io/api/discovery/v1"
	policyv1 "k8s.io/api/policy/v1"
	rbacv1 "k8s.io/api/rbac/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/labels"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/selection"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/apimachinery/pkg/util/yaml"
	"sigs.k8s.io/controller-runtime/pkg/client"

	"github.com/axolotlcloud/jita/deploy"

	"github.com/axolotlcloud/jita/api/v1alpha1"
	"github.com/axolotlcloud/jita/pkg/provider/credential"
	k8sprovider "github.com/axolotlcloud/jita/pkg/provider/kubernetes"
)

// errSupervisedEvidenceNotValidated is what every checkpoint returns until a
// validated evidence source exists for its supervised facts. Round 8 of the
// design review requires positive evidence for the catalog drain, sender
// shutdown, and settlement; a human attestation alone does not pass.
// errSendStale means a send-edge precondition does not hold yet or the read
// it was built from is outdated; the step waits and builds a fresh send.
var errSendStale = errors.New("send precondition not met")

var errSupervisedEvidenceNotValidated = errors.New("supervised evidence for this checkpoint is not defined and validated yet")

// CheckpointBinding is what a checkpoint acknowledgement must be bound to.
type CheckpointBinding struct {
	UpgradeUID types.UID
	Epoch      int64
	PlanDigest string
	Checkpoint string
	Facts      []v1alpha1.TalosMaintenanceFact
	Now        time.Time
}

// supervisedGate decides whether a checkpoint's supervised facts are
// acknowledged, fresh, and bound to the run. Production has no
// implementation: a nil gate refuses every checkpoint.
type supervisedGate interface {
	Acknowledge(ctx context.Context, b CheckpointBinding) error
}

func (r *Reconciler) acknowledge(ctx context.Context, b CheckpointBinding) error {
	if r.supervised == nil {
		return fmt.Errorf("checkpoint %s (%s): %w", b.Checkpoint, factNames(b.Facts), errSupervisedEvidenceNotValidated)
	}
	if err := r.supervised.Acknowledge(ctx, b); err != nil {
		return fmt.Errorf("checkpoint %s: %w", b.Checkpoint, err)
	}
	return nil
}

func factNames(facts []v1alpha1.TalosMaintenanceFact) string {
	names := make([]string, len(facts))
	for i, f := range facts {
		names[i] = f.Gate
	}
	return strings.Join(names, ", ")
}

// OSDState is one OSD in a storage snapshot.
type OSDState struct {
	ID int32
	Up bool
	In bool
	// Flags are the per-OSD state bits (noup, nodown, noin, noout). Any
	// per-OSD flag is disruptive, even on an OSD that is up and in.
	Flags []string
}

// StorageSnapshot is authoritative Ceph state from a read-only source such as
// the phase 1b-ceph actuator.
type StorageSnapshot struct {
	FSID        string
	OSDMapEpoch int64
	OSDs        []OSDState
	QuorumNames []string
	// Flags are the cluster-wide OSDMap flags.
	Flags []string
	// CrushNodeFlags and DeviceClassFlags are the per-bucket and per-class
	// flags; any entry there is disruptive.
	CrushNodeFlags   map[string][]string
	DeviceClassFlags map[string][]string
	// PDBStateMapIdle is true when Rook's rook-ceph-pdbstatemap shows no
	// draining failure domain.
	PDBStateMapIdle bool
	ObservedAt      time.Time
}

// StorageObserver returns the current storage snapshot. There is no
// production implementation until the read-only Ceph actuator exists, so no
// maintenance run can arm without one.
type StorageObserver interface {
	Observe(ctx context.Context) (StorageSnapshot, error)
}

const storageMaxAge = 30 * time.Second

// normalOSDMapFlags are cluster-wide flags a healthy Squid cluster carries.
// Every other flag, in any scope, is treated as disruptive.
var normalOSDMapFlags = []string{"sortbitwise", "recovery_deletes", "purged_snapdirs", "pglog_hardlimit"}

func checkStorageHealthy(s StorageSnapshot, now time.Time) error {
	if s.FSID == "" || s.OSDMapEpoch <= 0 {
		return errors.New("storage snapshot has no fsid or OSDMap epoch")
	}
	if err := checkStorageFresh(s, now); err != nil {
		return err
	}
	if len(s.OSDs) == 0 {
		return errors.New("storage snapshot lists no OSDs")
	}
	for _, o := range s.OSDs {
		if !o.Up || !o.In {
			return fmt.Errorf("osd.%d is not up and in", o.ID)
		}
		if len(o.Flags) > 0 {
			return fmt.Errorf("osd.%d has flags %v", o.ID, o.Flags)
		}
	}
	if len(s.QuorumNames) == 0 {
		return errors.New("storage snapshot has no monitor quorum")
	}
	for _, f := range s.Flags {
		if !slices.Contains(normalOSDMapFlags, f) {
			return fmt.Errorf("disruptive OSDMap flag %q is set", f)
		}
	}
	for scope, flags := range s.CrushNodeFlags {
		if len(flags) > 0 {
			return fmt.Errorf("CRUSH node %q has flags %v", scope, flags)
		}
	}
	for scope, flags := range s.DeviceClassFlags {
		if len(flags) > 0 {
			return fmt.Errorf("device class %q has flags %v", scope, flags)
		}
	}
	if !s.PDBStateMapIdle {
		return errors.New("rook-ceph-pdbstatemap is not idle")
	}
	return nil
}

func checkStorageFresh(s StorageSnapshot, now time.Time) error {
	if s.ObservedAt.IsZero() || now.Sub(s.ObservedAt) > storageMaxAge || s.ObservedAt.Sub(now) > maxClockSkew {
		return fmt.Errorf("storage snapshot observed at %s is not fresh", s.ObservedAt.UTC().Format(time.RFC3339))
	}
	return nil
}

func osdIDs(s StorageSnapshot) []int32 {
	ids := make([]int32, 0, len(s.OSDs))
	for _, o := range s.OSDs {
		ids = append(ids, o.ID)
	}
	slices.Sort(ids)
	return slices.Compact(ids)
}

func sortedStrings(in []string) []string {
	out := slices.Clone(in)
	slices.Sort(out)
	return slices.Compact(out)
}

// storageBaseline pins a healthy snapshot as the baseline.
func storageBaseline(s StorageSnapshot, now time.Time) (*v1alpha1.TalosMaintenanceStorageBaseline, error) {
	if err := checkStorageHealthy(s, now); err != nil {
		return nil, err
	}
	return &v1alpha1.TalosMaintenanceStorageBaseline{
		FSID:        s.FSID,
		OSDMapEpoch: s.OSDMapEpoch,
		OSDs:        osdIDs(s),
		QuorumNames: sortedStrings(s.QuorumNames),
		ObservedAt:  metaTime(s.ObservedAt),
	}, nil
}

// checkStorageBaseline compares a fresh snapshot with the pinned baseline:
// same cluster, an OSDMap epoch that has not gone backwards, the same OSD IDs
// all up and in, the same monitor quorum, and no disruptive flag anywhere. The
// epoch may advance; only safety-relevant values must match.
func checkStorageBaseline(base *v1alpha1.TalosMaintenanceStorageBaseline, s StorageSnapshot, now time.Time) error {
	if base == nil {
		return errors.New("plan has no storage baseline")
	}
	if err := checkStorageHealthy(s, now); err != nil {
		return err
	}
	if s.FSID != base.FSID {
		return fmt.Errorf("storage fsid %q differs from baseline %q", s.FSID, base.FSID)
	}
	if s.OSDMapEpoch < base.OSDMapEpoch {
		return fmt.Errorf("OSDMap epoch %d regressed below baseline %d", s.OSDMapEpoch, base.OSDMapEpoch)
	}
	if !slices.Equal(osdIDs(s), base.OSDs) {
		return fmt.Errorf("OSD set %v differs from baseline %v", osdIDs(s), base.OSDs)
	}
	if !slices.Equal(sortedStrings(s.QuorumNames), base.QuorumNames) {
		return fmt.Errorf("monitor quorum %v differs from baseline %v", sortedStrings(s.QuorumNames), base.QuorumNames)
	}
	return nil
}

func (r *Reconciler) observeStorage(ctx context.Context) (StorageSnapshot, error) {
	if r.StorageObserver == nil {
		return StorageSnapshot{}, errors.New("no storage observer is configured")
	}
	return r.StorageObserver.Observe(ctx)
}

// storageFloor is the lowest OSDMap epoch a fresh observation may report:
// the baseline epoch or the highest epoch any earlier send accepted.
func storageFloor(plan *v1alpha1.TalosMaintenancePlan, run *v1alpha1.TalosMaintenanceRun) int64 {
	var floor int64
	if plan.StorageBaseline != nil {
		floor = plan.StorageBaseline.OSDMapEpoch
	}
	if run != nil {
		for _, in := range run.Intents {
			floor = max(floor, in.StorageEpoch)
		}
	}
	return floor
}

// checkStorage observes storage and compares it with the baseline and the
// run's epoch high-water mark. It returns the observed epoch.
func (r *Reconciler) checkStorage(ctx context.Context, plan *v1alpha1.TalosMaintenancePlan, run *v1alpha1.TalosMaintenanceRun) (int64, error) {
	s, err := r.observeStorage(ctx)
	if err != nil {
		return 0, fmt.Errorf("observe storage: %w", err)
	}
	// An unavailable or stale observation blocks sends without halting; a
	// fresh observation that departs from the baseline halts the run.
	if err := checkStorageFresh(s, r.now()); err != nil {
		return 0, err
	}
	if err := checkStorageBaseline(plan.StorageBaseline, s, r.now()); err != nil {
		return 0, fmt.Errorf("%w: storage baseline lost: %w", errMaintenanceHalt, err)
	}
	if floor := storageFloor(plan, run); s.OSDMapEpoch < floor {
		return 0, fmt.Errorf("%w: OSDMap epoch %d is below the run's high-water mark %d", errMaintenanceHalt, s.OSDMapEpoch, floor)
	}
	return s.OSDMapEpoch, nil
}

// maintenanceMarker is the Node annotation the run's cordon carries, so an
// uncordon only ever reverses the run's own cordon.
const maintenanceMarker = "jita.axolotl.cloud/maintenance-cordon"

func markerValue(uid types.UID, epoch int64) string {
	return fmt.Sprintf("%s/%d", uid, epoch)
}

const (
	nodeLeaseNamespace = "kube-node-lease"
	// kubeletHeartbeatMaxAge is how old the kubelet's node Lease renewal may
	// be for the kubelet to count as healthy.
	kubeletHeartbeatMaxAge = 40 * time.Second
	maxClockSkew           = 5 * time.Second
	podCreationGrace       = 2 * time.Minute
)

// getPlannedNode reads the target Node uncached and checks its UID.
func (r *Reconciler) getPlannedNode(ctx context.Context, plan *v1alpha1.TalosMaintenancePlan) (*corev1.Node, error) {
	var n corev1.Node
	if err := r.reader().Get(ctx, types.NamespacedName{Name: plan.KubeNodeName}, &n); err != nil {
		return nil, fmt.Errorf("read Node %s: %w", plan.KubeNodeName, err)
	}
	if n.UID != plan.KubeNodeUID {
		return nil, fmt.Errorf("node %s UID %s differs from planned %s", n.Name, n.UID, plan.KubeNodeUID)
	}
	return &n, nil
}

// checkKubeletHealthy is the Kubernetes-only health check: Node Ready and a
// fresh kubelet Lease renewal. It never calls Talos.
func (r *Reconciler) checkKubeletHealthy(ctx context.Context, n *corev1.Node) error {
	if !isNodeReady(n) {
		return fmt.Errorf("node %s is not Ready", n.Name)
	}
	var l coordinationv1.Lease
	if err := r.reader().Get(ctx, types.NamespacedName{Namespace: nodeLeaseNamespace, Name: n.Name}, &l); err != nil {
		return fmt.Errorf("read kubelet Lease for %s: %w", n.Name, err)
	}
	if l.Spec.HolderIdentity == nil || *l.Spec.HolderIdentity != n.Name || !ownedByNode(&l, n) {
		return fmt.Errorf("kubelet Lease for %s is not held by that Node (UID %s)", n.Name, n.UID)
	}
	if l.Spec.RenewTime == nil {
		return fmt.Errorf("kubelet Lease for %s has never been renewed", n.Name)
	}
	age := r.now().Sub(l.Spec.RenewTime.Time)
	if age > kubeletHeartbeatMaxAge || age < -maxClockSkew {
		return fmt.Errorf("kubelet Lease for %s was renewed %s ago", n.Name, age.Round(time.Second))
	}
	return nil
}

func ownedByNode(l *coordinationv1.Lease, n *corev1.Node) bool {
	for _, o := range l.OwnerReferences {
		if o.Kind == "Node" && o.Name == n.Name && o.UID == n.UID {
			return true
		}
	}
	return false
}

// checkSameBoot is the rehearsal's safe-to-uncordon predicate: the same Node
// UID, a nonempty kubelet-reported boot ID equal to the planned one, and a
// healthy kubelet. A changed boot is a failure in a rehearsal.
func (r *Reconciler) checkSameBoot(ctx context.Context, plan *v1alpha1.TalosMaintenancePlan) (*corev1.Node, error) {
	n, err := r.getPlannedNode(ctx, plan)
	if err != nil {
		return nil, err
	}
	if n.Status.NodeInfo.BootID == "" || n.Status.NodeInfo.BootID != plan.BootID {
		return nil, fmt.Errorf("%w: node %s boot ID changed from %q to %q", errMaintenanceHalt, n.Name, plan.BootID, n.Status.NodeInfo.BootID)
	}
	if err := r.checkKubeletHealthy(ctx, n); err != nil {
		return nil, err
	}
	return n, nil
}

func isMirrorPod(p *corev1.Pod) bool {
	_, ok := p.Annotations[corev1.MirrorPodAnnotationKey]
	return ok
}

func controllerOf(p *corev1.Pod) *metaOwner {
	for _, o := range p.OwnerReferences {
		if o.Controller != nil && *o.Controller {
			return &metaOwner{Kind: o.Kind, Name: o.Name, UID: o.UID, APIVersion: o.APIVersion}
		}
	}
	return nil
}

type metaOwner struct {
	APIVersion string
	Kind       string
	Name       string
	UID        types.UID
}

func podTerminal(p *corev1.Pod) bool {
	return p.Status.Phase == corev1.PodSucceeded || p.Status.Phase == corev1.PodFailed
}

func (r *Reconciler) podsOnNode(ctx context.Context, nodeName string) ([]corev1.Pod, error) {
	var pods corev1.PodList
	if err := r.reader().List(ctx, &pods, client.MatchingFields{"spec.nodeName": nodeName}); err != nil {
		return nil, fmt.Errorf("list Pods on %s: %w", nodeName, err)
	}
	return pods.Items, nil
}

// checkPlacement halts on any Pod on the target the plan does not know,
// except DaemonSet and mirror Pods, which are meant to run on every node.
func (r *Reconciler) checkPlacement(ctx context.Context, plan *v1alpha1.TalosMaintenancePlan) error {
	known := map[types.UID]bool{}
	for _, p := range plan.Pinned {
		known[p.UID] = true
	}
	for _, p := range plan.Retained {
		known[p.UID] = true
	}
	pods, err := r.podsOnNode(ctx, plan.KubeNodeName)
	if err != nil {
		return err
	}
	for i := range pods {
		p := &pods[i]
		if podTerminal(p) || known[p.UID] || isMirrorPod(p) {
			continue
		}
		if o := controllerOf(p); o != nil && o.Kind == "DaemonSet" {
			continue
		}
		return fmt.Errorf("%w: unexpected Pod %s/%s (%s) placed on %s", errMaintenanceHalt, p.Namespace, p.Name, p.UID, plan.KubeNodeName)
	}
	return nil
}

// checkDrainedCatalog compares the live catalog with the plan and checks that
// no conflicting grant, request, or binding remains. Bindings are matched by
// both provider attributions: the kubernetes provider labels its bindings with
// the role label, the credential publisher with the grant label.
func (r *Reconciler) checkDrainedCatalog(ctx context.Context, namespace string, plan *v1alpha1.TalosMaintenancePlan, exact bool) error {
	var ac v1alpha1.AccessCatalog
	if err := r.reader().Get(ctx, types.NamespacedName{Name: v1alpha1.DefaultAccessCatalogName}, &ac); err != nil {
		return fmt.Errorf("read AccessCatalog: %w", err)
	}
	if exact && (ac.UID != plan.Catalog.UID || ac.ResourceVersion != plan.Catalog.ResourceVersion) {
		return fmt.Errorf("AccessCatalog changed since the plan (uid %s rv %s, planned uid %s rv %s)",
			ac.UID, ac.ResourceVersion, plan.Catalog.UID, plan.Catalog.ResourceVersion)
	}
	return r.checkConflictingGrantsGone(ctx, namespace, &ac, plan.ConflictingGrants)
}

func (r *Reconciler) checkConflictingGrantsGone(ctx context.Context, namespace string, ac *v1alpha1.AccessCatalog, conflicting []string) error {
	if len(conflicting) == 0 {
		return errors.New("plan lists no conflicting grants")
	}
	for _, g := range ac.Spec.Grants {
		if slices.Contains(conflicting, g.Name) {
			return fmt.Errorf("conflicting grant %q is still in the AccessCatalog", g.Name)
		}
	}
	var ars v1alpha1.AccessRequestList
	if err := r.reader().List(ctx, &ars, client.InNamespace(namespace)); err != nil {
		return fmt.Errorf("list AccessRequests: %w", err)
	}
	for _, ar := range ars.Items {
		if slices.Contains(conflicting, ar.Spec.Grant) && !ar.Status.Phase.IsTerminal() {
			return fmt.Errorf("AccessRequest %s for conflicting grant %q is %q", ar.Name, ar.Spec.Grant, ar.Status.Phase)
		}
	}
	for _, key := range []string{k8sprovider.LabelRole, credential.LabelGrant} {
		req, err := labels.NewRequirement(key, selection.In, conflicting)
		if err != nil {
			return fmt.Errorf("build binding selector: %w", err)
		}
		sel := client.MatchingLabelsSelector{Selector: labels.NewSelector().Add(*req)}
		var rbs rbacv1.RoleBindingList
		if err := r.reader().List(ctx, &rbs, sel); err != nil {
			return fmt.Errorf("list RoleBindings: %w", err)
		}
		if len(rbs.Items) > 0 {
			b := rbs.Items[0]
			return fmt.Errorf("RoleBinding %s/%s for a conflicting grant still exists", b.Namespace, b.Name)
		}
		var crbs rbacv1.ClusterRoleBindingList
		if err := r.reader().List(ctx, &crbs, sel); err != nil {
			return fmt.Errorf("list ClusterRoleBindings: %w", err)
		}
		if len(crbs.Items) > 0 {
			return fmt.Errorf("ClusterRoleBinding %s for a conflicting grant still exists", crbs.Items[0].Name)
		}
	}
	return nil
}

// checkRestored is the rehearsal's Restored predicate: the Node uncordoned
// without the run's marker and healthy on the same boot; every Deployment and
// StatefulSet in the pinned Pods' namespaces at full availability; every
// planned PodDisruptionBudget live with the same identity and healthy; no Pod
// Pending past the creation grace anywhere; webhook backends serving;
// every CloudNativePG cluster at its instance count; and the storage baseline
// unchanged. A plan without a storage baseline never passes.
func (r *Reconciler) checkRestored(ctx context.Context, plan *v1alpha1.TalosMaintenancePlan, run *v1alpha1.TalosMaintenanceRun) error {
	if plan.StorageBaseline == nil {
		return errors.New("plan has no storage baseline")
	}
	n, err := r.checkSameBoot(ctx, plan)
	if err != nil {
		return err
	}
	if n.Spec.Unschedulable {
		return fmt.Errorf("node %s is still cordoned", n.Name)
	}
	if _, ok := n.Annotations[maintenanceMarker]; ok {
		return fmt.Errorf("node %s still carries the maintenance marker", n.Name)
	}
	namespaces := map[string]bool{}
	for _, p := range plan.Pinned {
		namespaces[p.Namespace] = true
		if err := r.checkOwnerAvailable(ctx, p); err != nil {
			return err
		}
		for _, ref := range p.PDBs {
			if err := r.checkPDBRecovered(ctx, p.Namespace, ref); err != nil {
				return err
			}
		}
	}
	for ns := range namespaces {
		if err := r.checkNamespaceWorkloads(ctx, ns); err != nil {
			return err
		}
	}
	var pods corev1.PodList
	if err := r.reader().List(ctx, &pods); err != nil {
		return fmt.Errorf("list Pods: %w", err)
	}
	for _, p := range pods.Items {
		if p.Status.Phase == corev1.PodPending && r.now().Sub(p.CreationTimestamp.Time) > podCreationGrace {
			return fmt.Errorf("pod %s/%s is Pending", p.Namespace, p.Name)
		}
	}
	if err := r.checkWebhookBackends(ctx); err != nil {
		return err
	}
	if err := r.checkCNPGClusters(ctx); err != nil {
		return err
	}
	_, err = r.checkStorage(ctx, plan, run)
	return err
}

func (r *Reconciler) checkPDBRecovered(ctx context.Context, ns string, ref v1alpha1.TalosMaintenancePDBRef) error {
	var b policyv1.PodDisruptionBudget
	if err := r.reader().Get(ctx, types.NamespacedName{Namespace: ns, Name: ref.Name}, &b); err != nil {
		return fmt.Errorf("read PodDisruptionBudget %s/%s: %w", ns, ref.Name, err)
	}
	key, _, err := pdbSelector(b.Spec.Selector)
	if err != nil || b.UID != ref.UID || key != ref.Selector {
		return fmt.Errorf("%w: PodDisruptionBudget %s/%s changed since the plan", errMaintenanceHalt, ns, ref.Name)
	}
	if b.Status.ObservedGeneration < b.Generation || b.Status.CurrentHealthy < b.Status.DesiredHealthy {
		return fmt.Errorf("PodDisruptionBudget %s/%s has %d of %d healthy", ns, ref.Name, b.Status.CurrentHealthy, b.Status.DesiredHealthy)
	}
	return nil
}

func (r *Reconciler) checkNamespaceWorkloads(ctx context.Context, ns string) error {
	var deps appsv1.DeploymentList
	if err := r.reader().List(ctx, &deps, client.InNamespace(ns)); err != nil {
		return fmt.Errorf("list Deployments in %s: %w", ns, err)
	}
	for _, d := range deps.Items {
		want := ptrOr(d.Spec.Replicas, 1)
		if d.Status.ObservedGeneration < d.Generation || d.Status.UpdatedReplicas != want ||
			d.Status.AvailableReplicas != want || d.Status.UnavailableReplicas != 0 {
			return fmt.Errorf("deployment %s/%s has %d of %d replicas available", ns, d.Name, d.Status.AvailableReplicas, want)
		}
	}
	var sets appsv1.StatefulSetList
	if err := r.reader().List(ctx, &sets, client.InNamespace(ns)); err != nil {
		return fmt.Errorf("list StatefulSets in %s: %w", ns, err)
	}
	for _, st := range sets.Items {
		want := ptrOr(st.Spec.Replicas, 1)
		if st.Status.ObservedGeneration < st.Generation || st.Status.ReadyReplicas != want || st.Status.AvailableReplicas != want {
			return fmt.Errorf("statefulset %s/%s has %d of %d replicas ready", ns, st.Name, st.Status.ReadyReplicas, want)
		}
	}
	return nil
}

func ptrOr(p *int32, def int32) int32 {
	if p == nil {
		return def
	}
	return *p
}

func (r *Reconciler) checkOwnerAvailable(ctx context.Context, p v1alpha1.TalosMaintenancePinnedPod) error {
	key := types.NamespacedName{Namespace: p.Namespace, Name: p.OwnerName}
	switch p.OwnerKind {
	case "Deployment":
		var d appsv1.Deployment
		if err := r.reader().Get(ctx, key, &d); err != nil {
			return fmt.Errorf("read Deployment %s: %w", key, err)
		}
		if d.UID != p.OwnerUID {
			return fmt.Errorf("deployment %s was replaced", key)
		}
		want := int32(1)
		if d.Spec.Replicas != nil {
			want = *d.Spec.Replicas
		}
		if d.Status.ObservedGeneration < d.Generation || d.Status.UpdatedReplicas != want ||
			d.Status.AvailableReplicas != want || d.Status.UnavailableReplicas != 0 {
			return fmt.Errorf("deployment %s has %d of %d replicas available", key, d.Status.AvailableReplicas, want)
		}
	case "StatefulSet":
		var s appsv1.StatefulSet
		if err := r.reader().Get(ctx, key, &s); err != nil {
			return fmt.Errorf("read StatefulSet %s: %w", key, err)
		}
		if s.UID != p.OwnerUID {
			return fmt.Errorf("statefulset %s was replaced", key)
		}
		want := int32(1)
		if s.Spec.Replicas != nil {
			want = *s.Spec.Replicas
		}
		if s.Status.ObservedGeneration < s.Generation || s.Status.ReadyReplicas != want || s.Status.AvailableReplicas != want {
			return fmt.Errorf("statefulset %s has %d of %d replicas ready", key, s.Status.ReadyReplicas, want)
		}
	default:
		return fmt.Errorf("pinned Pod %s/%s has unsupported owner kind %q", p.Namespace, p.Name, p.OwnerKind)
	}
	return nil
}

// checkWebhookBackends requires every admission webhook that calls an
// in-cluster Service to have at least one ready endpoint.
func (r *Reconciler) checkWebhookBackends(ctx context.Context) error {
	var services []admissionregistrationv1.ServiceReference
	var vwcs admissionregistrationv1.ValidatingWebhookConfigurationList
	if err := r.reader().List(ctx, &vwcs); err != nil {
		return fmt.Errorf("list ValidatingWebhookConfigurations: %w", err)
	}
	for _, c := range vwcs.Items {
		for _, w := range c.Webhooks {
			if w.ClientConfig.Service != nil {
				services = append(services, *w.ClientConfig.Service)
			}
		}
	}
	var mwcs admissionregistrationv1.MutatingWebhookConfigurationList
	if err := r.reader().List(ctx, &mwcs); err != nil {
		return fmt.Errorf("list MutatingWebhookConfigurations: %w", err)
	}
	for _, c := range mwcs.Items {
		for _, w := range c.Webhooks {
			if w.ClientConfig.Service != nil {
				services = append(services, *w.ClientConfig.Service)
			}
		}
	}
	for _, s := range services {
		var svc corev1.Service
		if err := r.reader().Get(ctx, types.NamespacedName{Namespace: s.Namespace, Name: s.Name}, &svc); err != nil {
			return fmt.Errorf("read webhook Service %s/%s: %w", s.Namespace, s.Name, err)
		}
		var eps discoveryv1.EndpointSliceList
		if err := r.reader().List(ctx, &eps, client.InNamespace(s.Namespace),
			client.MatchingLabels{discoveryv1.LabelServiceName: s.Name}); err != nil {
			return fmt.Errorf("list EndpointSlices for webhook Service %s/%s: %w", s.Namespace, s.Name, err)
		}
		if !anyReadyEndpoint(ownedSlices(eps.Items, svc.UID)) {
			return fmt.Errorf("webhook Service %s/%s has no ready endpoint", s.Namespace, s.Name)
		}
	}
	return nil
}

// ownedSlices keeps the EndpointSlices the Service owns; a slice that only
// carries the service-name label proves nothing.
func ownedSlices(items []discoveryv1.EndpointSlice, svc types.UID) []discoveryv1.EndpointSlice {
	var out []discoveryv1.EndpointSlice
	for _, s := range items {
		for _, o := range s.OwnerReferences {
			if o.Kind == "Service" && o.UID == svc && o.Controller != nil && *o.Controller {
				out = append(out, s)
				break
			}
		}
	}
	return out
}

func anyReadyEndpoint(items []discoveryv1.EndpointSlice) bool {
	for _, s := range items {
		for _, e := range s.Endpoints {
			if e.Conditions.Ready != nil && *e.Conditions.Ready {
				return true
			}
		}
	}
	return false
}

var cnpgClusterGVK = schema.GroupVersionKind{Group: "postgresql.cnpg.io", Version: "v1", Kind: "ClusterList"}

// checkCNPGClusters requires every CloudNativePG cluster to report all its
// instances ready. Clusters without the CRD installed pass.
func (r *Reconciler) checkCNPGClusters(ctx context.Context) error {
	list := &unstructured.UnstructuredList{}
	list.SetGroupVersionKind(cnpgClusterGVK)
	if err := r.reader().List(ctx, list); err != nil {
		if meta.IsNoMatchError(err) || apierrors.IsNotFound(err) {
			return nil
		}
		return fmt.Errorf("list CloudNativePG clusters: %w", err)
	}
	for _, c := range list.Items {
		want, _, _ := unstructured.NestedInt64(c.Object, "spec", "instances")
		ready, _, _ := unstructured.NestedInt64(c.Object, "status", "readyInstances")
		if want <= 0 || ready != want {
			return fmt.Errorf("CloudNativePG cluster %s/%s has %d of %d instances ready", c.GetNamespace(), c.GetName(), ready, want)
		}
	}
	return nil
}

// verifyMaintenancePolicies requires the shipped maintenance write and Lease
// admission policies and their Deny bindings, unchanged, before any claim,
// fence, send, release, or receipt acknowledgement, and proves the Lease
// policy is enforced on the Lease itself. Without them the write RBAC is not
// bounded.
func (r *Reconciler) verifyMaintenancePolicies(ctx context.Context) error {
	if err := r.verifyMaintenancePolicyObjects(ctx); err != nil {
		return err
	}
	return r.probeLeasePolicy(ctx)
}

// policyDenial reports whether err is the named admission policy denying the
// request for the expected reason, not some other rejection.
func policyDenial(err error, policy, reason string) bool {
	return err != nil && strings.Contains(err.Error(), "ValidatingAdmissionPolicy '"+policy+"'") && strings.Contains(err.Error(), reason)
}

// The runtime probes are samples: each dry-run reaches one serving API
// server and one resource. They catch a missing or unenforced policy on that
// path; they do not prove every API server in an HA control plane enforces
// every policy, which stays a rollout precondition before enabling.

// probeOutcome describes a probe that was not denied by its policy.
func probeOutcome(err error) error {
	if err == nil {
		return errors.New("the dry-run probe was allowed")
	}
	return fmt.Errorf("the dry-run probe was not denied by the policy: %w", err)
}

// probeLeasePolicy sends a dry-run change the Lease policy must deny (an
// ownerReference on the maintenance Lease) and requires that exact denial:
// the policy objects existing is not proof that the API server serving this
// request enforces them for this Lease.
func (r *Reconciler) probeLeasePolicy(ctx context.Context) error {
	key := r.maintenanceLeaseKey()
	l := &coordinationv1.Lease{ObjectMeta: metav1.ObjectMeta{Namespace: key.Namespace, Name: key.Name}}
	patch := []byte(`{"metadata":{"ownerReferences":[{"apiVersion":"v1","kind":"ConfigMap","name":"jita-maintenance-probe","uid":"00000000-0000-0000-0000-000000000000"}]}}`)
	err := r.Patch(ctx, l, client.RawPatch(types.MergePatchType, patch), client.DryRunAll)
	if !policyDenial(err, "jita-talos-maintenance-lease", "ownerReferences or finalizers") {
		return fmt.Errorf("the maintenance Lease admission policy is not enforced on Lease %s: %w", key, probeOutcome(err))
	}
	return nil
}

// probeWritePolicy sends dry-run writes the write policy must deny, a label
// on the planned Node and an eviction in jita-system, and requires those
// exact denials.
func (r *Reconciler) probeWritePolicy(ctx context.Context, node string) error {
	n := &corev1.Node{ObjectMeta: metav1.ObjectMeta{Name: node}}
	patch := []byte(`{"metadata":{"labels":{"jita.axolotl.cloud/maintenance-probe":"denied"}}}`)
	err := r.Patch(ctx, n, client.RawPatch(types.MergePatchType, patch), client.DryRunAll)
	if !policyDenial(err, "jita-talos-maintenance-writes", "may change only spec.unschedulable") {
		return fmt.Errorf("the maintenance write admission policy is not enforced on Node %s: %w", node, probeOutcome(err))
	}
	ev := &policyv1.Eviction{
		ObjectMeta:    metav1.ObjectMeta{Name: "jita-maintenance-probe", Namespace: "jita-system"},
		DeleteOptions: &metav1.DeleteOptions{DryRun: []string{metav1.DryRunAll}},
	}
	pod := &corev1.Pod{ObjectMeta: metav1.ObjectMeta{Name: "jita-maintenance-probe", Namespace: "jita-system"}}
	err = r.SubResource("eviction").Create(ctx, pod, ev, client.DryRunAll)
	if !policyDenial(err, "jita-talos-maintenance-writes", "may not evict Pods in rook-ceph") {
		return fmt.Errorf("the maintenance write admission policy is not enforced on evictions: %w", probeOutcome(err))
	}
	return nil
}

// probeJournalPolicy sends a dry-run status change the jita-talosupgrade
// policy must deny on u's open run (a different Lease epoch), which shows the
// policy guarding run journals and the maintenance finalizer is enforced.
// The CRD's own rules would let it through, so only the policy can deny it.
func (r *Reconciler) probeJournalPolicy(ctx context.Context, u *v1alpha1.TalosUpgrade) error {
	run := maintenanceRun(u)
	if run == nil || run.CompletedAt != nil {
		return errors.New("the jita-talosupgrade probe needs an open maintenance run")
	}
	t := &v1alpha1.TalosUpgrade{ObjectMeta: metav1.ObjectMeta{Namespace: u.Namespace, Name: u.Name}}
	patch := []byte(fmt.Sprintf(`{"status":{"nodeMaintenance":{"run":{"epoch":%d}}}}`, run.Epoch+1))
	err := r.Status().Patch(ctx, t, client.RawPatch(types.MergePatchType, patch), client.DryRunAll)
	if !policyDenial(err, "jita-talosupgrade", "journal, Lease epoch, and plan may not be removed or replaced") {
		return fmt.Errorf("the jita-talosupgrade admission policy is not enforced on TalosUpgrade %s/%s: %w", u.Namespace, u.Name, probeOutcome(err))
	}
	return nil
}

func (r *Reconciler) verifyMaintenancePolicyObjects(ctx context.Context) error {
	policies, bindings, err := loadShippedMaintenancePolicies()
	if err != nil {
		return err
	}
	for name, want := range policies {
		var got admissionregistrationv1.ValidatingAdmissionPolicy
		if err := r.reader().Get(ctx, types.NamespacedName{Name: name}, &got); err != nil {
			return fmt.Errorf("required ValidatingAdmissionPolicy %q is unavailable: %w", name, err)
		}
		if got.DeletionTimestamp != nil || !reflect.DeepEqual(normalizeVAPSpec(got.Spec), normalizeVAPSpec(want.Spec)) {
			return fmt.Errorf("ValidatingAdmissionPolicy %q does not match the shipped maintenance policy", name)
		}
	}
	for name, want := range bindings {
		var got admissionregistrationv1.ValidatingAdmissionPolicyBinding
		if err := r.reader().Get(ctx, types.NamespacedName{Name: name}, &got); err != nil {
			return fmt.Errorf("required ValidatingAdmissionPolicyBinding %q is unavailable: %w", name, err)
		}
		if got.DeletionTimestamp != nil || got.Spec.MatchResources != nil ||
			!reflect.DeepEqual(normalizeVAPBindingSpec(got.Spec), normalizeVAPBindingSpec(want.Spec)) {
			return fmt.Errorf("ValidatingAdmissionPolicyBinding %q does not match the shipped maintenance binding", name)
		}
	}
	return nil
}

var (
	shippedMaintOnce     sync.Once
	shippedMaintPolicies map[string]*admissionregistrationv1.ValidatingAdmissionPolicy
	shippedMaintBindings map[string]*admissionregistrationv1.ValidatingAdmissionPolicyBinding
	shippedMaintErr      error
)

func loadShippedMaintenancePolicies() (map[string]*admissionregistrationv1.ValidatingAdmissionPolicy, map[string]*admissionregistrationv1.ValidatingAdmissionPolicyBinding, error) {
	shippedMaintOnce.Do(func() {
		shippedMaintPolicies = map[string]*admissionregistrationv1.ValidatingAdmissionPolicy{}
		shippedMaintBindings = map[string]*admissionregistrationv1.ValidatingAdmissionPolicyBinding{}
		// The opt-in maintenance policies, and jita-talosupgrade, which guards
		// run journals and the maintenance finalizer.
		dec := yaml.NewYAMLOrJSONDecoder(io.MultiReader(
			bytes.NewReader(deploy.TalosMaintenanceAdmissionPolicyYAML), strings.NewReader("\n---\n"),
			bytes.NewReader(deploy.TalosValidatingAdmissionPolicyYAML)), 4096)
		keep := func(name string) bool {
			return strings.HasPrefix(name, "jita-talos-maintenance-") || name == "jita-talosupgrade"
		}
		for {
			var raw map[string]any
			if err := dec.Decode(&raw); err != nil {
				if errors.Is(err, io.EOF) {
					break
				}
				shippedMaintErr = fmt.Errorf("decode embedded maintenance admission policies: %w", err)
				return
			}
			switch raw["kind"] {
			case "ValidatingAdmissionPolicy":
				var p admissionregistrationv1.ValidatingAdmissionPolicy
				if err := runtime.DefaultUnstructuredConverter.FromUnstructured(raw, &p); err != nil {
					shippedMaintErr = err
					return
				}
				if keep(p.Name) {
					shippedMaintPolicies[p.Name] = &p
				}
			case "ValidatingAdmissionPolicyBinding":
				var b admissionregistrationv1.ValidatingAdmissionPolicyBinding
				if err := runtime.DefaultUnstructuredConverter.FromUnstructured(raw, &b); err != nil {
					shippedMaintErr = err
					return
				}
				if keep(b.Name) {
					shippedMaintBindings[b.Name] = &b
				}
			}
		}
		if len(shippedMaintPolicies) != 3 || len(shippedMaintBindings) != 3 {
			shippedMaintErr = errors.New("embedded maintenance admission policies are incomplete")
		}
	})
	return shippedMaintPolicies, shippedMaintBindings, shippedMaintErr
}
