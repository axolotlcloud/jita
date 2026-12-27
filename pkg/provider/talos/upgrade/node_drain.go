package upgrade

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"sync/atomic"
	"time"

	authenticationv1 "k8s.io/api/authentication/v1"
	corev1 "k8s.io/api/core/v1"
	policyv1 "k8s.io/api/policy/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/dynamic"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/kubernetes/scheme"
	"k8s.io/client-go/rest"
	"sigs.k8s.io/controller-runtime/pkg/client"

	"github.com/axolotlcloud/jita/api/v1alpha1"
	"github.com/axolotlcloud/jita/pkg/provider/talos"
)

const (
	// NodeDrainServiceAccountNamespace and NodeDrainServiceAccountName name
	// the identity of every Kubernetes write a NodeMaintenance run makes.
	NodeDrainServiceAccountNamespace = "jita-system"
	NodeDrainServiceAccountName      = "jita-talos-node-drain"
	// NodeDrainUsername is the username the API server sees, and the drain
	// policy matches, while the provider impersonates the drain identity.
	NodeDrainUsername = "system:serviceaccount:" + NodeDrainServiceAccountNamespace + ":" + NodeDrainServiceAccountName
	// NodeDrainPolicyName names the ValidatingAdmissionPolicy and binding that
	// narrow the drain identity's writes.
	NodeDrainPolicyName = "jita-talos-node-drain"

	// A drain config refuses requests nodeDrainConfigLifetime after it is
	// made, or at grant expiry if that comes first. The floor keeps the rule
	// manifest-sync tokens follow, so Step 7 behaves the same either way.
	nodeDrainConfigLifetime  = 10 * time.Minute
	nodeDrainConfigSkewFloor = 15 * time.Second
	nodeDrainRequestTimeout  = 10 * time.Second

	nodeDrainMigrationPrefix = "jita-maint-migrate-"
	nodeDrainVMILabel        = "kubevirt.io/vmi-name"
	nodeDrainRunLabel        = "jita.axolotl.cloud/talos-upgrade-uid"

	// Extra keys the API server sets for a ServiceAccount token bound to a Pod.
	podNameExtraKey = "authentication.kubernetes.io/pod-name"
	podUIDExtraKey  = "authentication.kubernetes.io/pod-uid"
)

// nodeDrainWriteSteps are the NodeMaintenance steps that write to Kubernetes.
var nodeDrainWriteSteps = []v1alpha1.TalosNodeMaintenanceStep{
	v1alpha1.TalosNodeMaintenanceStepMigrateVMIs,
	v1alpha1.TalosNodeMaintenanceStepCordon,
	v1alpha1.TalosNodeMaintenanceStepDrain,
	v1alpha1.TalosNodeMaintenanceStepUncordon,
}

var (
	errDrainWriterExpired = errors.New("node-drain writer expired")
	errDrainWriterStopped = errors.New("node-drain writer stopped after it could no longer verify admission")
	errDrainPodChanged    = errors.New("pod no longer matches the requested UID and placement")
)

var nodeDrainKubeVirtVersion = schema.GroupVersion{Group: "kubevirt.io", Version: "v1"}

// drainWriter is the step-bound Kubernetes write surface of NodeMaintenance.
// Production always uses *nodeDrainWriter; tests may substitute one via
// Reconciler.drainWriterHook when no real API server is running.
type drainWriter interface {
	cordon() error
	uncordon() error
	evict(key client.ObjectKey, uid types.UID, validUntil time.Time) error
	createMigration(key client.ObjectKey, uid types.UID) (*unstructured.Unstructured, error)
	resumeMigration() (*unstructured.Unstructured, error)
}

func (r *Reconciler) openDrainWriter(
	runCtx context.Context,
	u *v1alpha1.TalosUpgrade,
	node string,
	step v1alpha1.TalosNodeMaintenanceStep,
	grantExpiresAt time.Time,
) (drainWriter, error) {
	if r.drainWriterHook != nil {
		return r.drainWriterHook(runCtx, u, node, step, grantExpiresAt)
	}
	return r.newNodeDrainWriter(runCtx, u, node, step, grantExpiresAt)
}

func drainKubeNodeName(progress *v1alpha1.TalosNodeMaintenanceNodeStatus) string {
	if progress.KubeNodeName != "" {
		return progress.KubeNodeName
	}
	return progress.Name
}

type nodeDrainWriter struct {
	r           *Reconciler
	runCtx      context.Context
	run         client.ObjectKey
	runUID      types.UID
	requestName string
	requestUID  types.UID
	planDigest  string
	node        string
	kubeNode    string
	nodeUID     types.UID
	step        v1alpha1.TalosNodeMaintenanceStep
	cutoff      time.Time

	core       rest.Interface
	migrations rest.Interface
	stopped    atomic.Bool
}

// newNodeDrainWriter captures the executor's cancellable run context and the
// preflight Node identity. It never gives the executor an impersonating client.
func (r *Reconciler) newNodeDrainWriter(
	runCtx context.Context,
	u *v1alpha1.TalosUpgrade,
	node string,
	step v1alpha1.TalosNodeMaintenanceStep,
	grantExpiresAt time.Time,
) (*nodeDrainWriter, error) {
	progress, err := checkNodeDrainRun(u, node, step)
	if err != nil {
		return nil, err
	}
	if !r.NodeMaintenance {
		return nil, errors.New("refusing to act as the node-drain identity: the controller runs with --talos-node-maintenance=false")
	}
	pod := r.ProviderPod
	if pod == nil || pod.Namespace == "" || pod.Name == "" || pod.UID == "" {
		return nil, errors.New("refusing to act as the node-drain identity: the provider Pod identity (POD_NAMESPACE, POD_NAME, POD_UID) is not set")
	}
	providerCfg := r.kubeConfig()
	if providerCfg == nil {
		return nil, errors.New("provider Kubernetes REST config is required to act as the node-drain identity")
	}
	if r.APIReader == nil {
		return nil, errors.New("an uncached Kubernetes reader is required to act as the node-drain identity")
	}
	if u.UID == "" || progress.KubeNodeUID == "" || u.Status.ApprovedPlanDigest == "" {
		return nil, errors.New("the node-drain writer requires a run UID, an approved plan, and a preflight Node UID")
	}
	w := &nodeDrainWriter{
		r: r, runCtx: runCtx, run: client.ObjectKeyFromObject(u), runUID: u.UID,
		requestName: u.Status.AccessRequestName, requestUID: u.Status.AccessRequestUID,
		planDigest: u.Status.ApprovedPlanDigest, node: node, kubeNode: drainKubeNodeName(progress), nodeUID: progress.KubeNodeUID, step: step,
	}
	ctx, cancel := context.WithTimeout(runCtx, nodeDrainRequestTimeout)
	defer cancel()
	live, _, err := w.liveRun(ctx)
	if err != nil {
		return nil, err
	}
	liveAuth, err := r.verifyLiveAuthorizationWithWait(ctx, live, grantExpiresAt)
	if err != nil {
		return nil, err
	}
	if !r.now().Before(liveAuth.expiresAt) {
		return nil, fmt.Errorf("%w: grant expired before acting as the node-drain identity", errRequestCancelled)
	}
	if err := r.verifyNodeDrainPolicies(ctx); err != nil {
		return nil, err
	}
	if err := verifyPodBoundCredential(ctx, providerCfg, pod.Namespace, pod.Name, pod.UID); err != nil {
		return nil, err
	}
	// Sample the clock after the API round trips so their latency counts.
	now := r.now()
	expiresAt := liveAuth.expiresAt
	if !now.Before(expiresAt) {
		return nil, fmt.Errorf("%w: grant expired before acting as the node-drain identity", errRequestCancelled)
	}
	if rem := expiresAt.Sub(now); rem < nodeDrainConfigLifetime+nodeDrainConfigSkewFloor {
		return nil, fmt.Errorf("remaining grant lifetime (%s) is shorter than %s plus %s skew budget; refusing to act as the node-drain identity",
			rem.Truncate(time.Second), nodeDrainConfigLifetime, nodeDrainConfigSkewFloor)
	}
	w.cutoff = now.Add(nodeDrainConfigLifetime)
	cfg := rest.CopyConfig(providerCfg)
	cfg.Impersonate = rest.ImpersonationConfig{UserName: NodeDrainUsername}
	cfg.UserAgent = NodeDrainServiceAccountName
	cfg.Wrap(func(rt http.RoundTripper) http.RoundTripper {
		return drainCutoffRoundTripper{next: rt, cutoff: w.cutoff, now: r.now}
	})
	core, err := kubernetes.NewForConfig(cfg)
	if err != nil {
		return nil, fmt.Errorf("create node-drain core client: %w", err)
	}
	w.core = core.CoreV1().RESTClient()
	migrationCfg := dynamic.ConfigFor(cfg)
	migrationCfg.GroupVersion = &nodeDrainKubeVirtVersion
	migrationCfg.APIPath = "/apis"
	w.migrations, err = rest.RESTClientFor(migrationCfg)
	if err != nil {
		return nil, fmt.Errorf("create node-drain migration client: %w", err)
	}
	if err := w.checkAdmissionReady(ctx); err != nil {
		return nil, err
	}
	return w, nil
}

func (r *Reconciler) verifyNodeDrainPolicies(ctx context.Context) error {
	for _, name := range []string{TalosUpgradePolicyName, NodeDrainPolicyName} {
		if err := verifyShippedAdmissionPolicy(ctx, r.kubeConfig(), name); err != nil {
			return err
		}
	}
	return nil
}

func (w *nodeDrainWriter) checkAdmissionReady(ctx context.Context) error {
	// A dry-run patch that only tests the Node name cannot mutate it, even
	// if the API server has not loaded the exact policy we just read.
	body, err := json.Marshal([]nodeDrainPatchOp{{Op: "test", Path: "/metadata/name", Value: w.kubeNode}})
	if err != nil {
		return err
	}
	err = w.core.Patch(types.JSONPatchType).Resource("nodes").Name(w.kubeNode).MaxRetries(0).
		VersionedParams(&metav1.PatchOptions{DryRun: []string{metav1.DryRunAll}, FieldManager: NodeDrainServiceAccountName}, scheme.ParameterCodec).
		Body(body).Do(ctx).Error()
	if apierrors.IsInvalid(err) || apierrors.IsForbidden(err) {
		if strings.Contains(err.Error(), "ValidatingAdmissionPolicy '"+NodeDrainPolicyName+"'") &&
			strings.Contains(err.Error(), "may only cordon a schedulable, unmarked Node") {
			return nil
		}
	}
	if err == nil {
		return errors.New("node-drain admission is not ready: the dry-run probe was not denied")
	}
	return fmt.Errorf("node-drain admission is not ready: %w", sourceErrorsFrom(ctx).record(err))
}

func (w *nodeDrainWriter) apiReader() client.Reader {
	return recordingReader{inner: w.r.APIReader}
}

func (w *nodeDrainWriter) liveRun(ctx context.Context) (*v1alpha1.TalosUpgrade, *v1alpha1.TalosNodeMaintenanceNodeStatus, error) {
	var live v1alpha1.TalosUpgrade
	if err := w.apiReader().Get(ctx, w.run, &live); err != nil {
		return nil, nil, fmt.Errorf("read live node-drain run %s: %w", w.run, err)
	}
	if live.UID != w.runUID || live.Status.AccessRequestUID != w.requestUID ||
		live.Status.AccessRequestName != w.requestName || live.Status.ApprovedPlanDigest != w.planDigest {
		return nil, nil, fmt.Errorf("node-drain run %s no longer matches the bound run, grant, and plan", w.run)
	}
	progress, err := checkNodeDrainRun(&live, w.node, w.step)
	if err != nil {
		return nil, nil, err
	}
	if progress.KubeNodeUID != w.nodeUID || drainKubeNodeName(progress) != w.kubeNode {
		return nil, nil, fmt.Errorf("node-drain run %s no longer records the preflight UID for Node %s", w.run, w.kubeNode)
	}
	return &live, progress, nil
}

func (w *nodeDrainWriter) writeContext(step v1alpha1.TalosNodeMaintenanceStep) (context.Context, context.CancelFunc, error) {
	return w.writeContextWithCap(step, time.Time{})
}

func (w *nodeDrainWriter) writeContextWithCap(step v1alpha1.TalosNodeMaintenanceStep, capAt time.Time) (context.Context, context.CancelFunc, error) {
	if step != w.step {
		return nil, nil, fmt.Errorf("node-drain writer is bound to %s, not %s", w.step, step)
	}
	if w.stopped.Load() {
		return nil, nil, errDrainWriterStopped
	}
	if err := w.runCtx.Err(); err != nil {
		return nil, nil, err
	}
	now := w.r.now()
	remaining := w.cutoff.Sub(now)
	if remaining <= 0 {
		return nil, nil, errDrainWriterExpired
	}
	timeout := min(remaining, nodeDrainRequestTimeout)
	if !capAt.IsZero() {
		left := capAt.Sub(now)
		if left <= 0 {
			return nil, nil, context.DeadlineExceeded
		}
		timeout = min(timeout, left)
	}
	ctx, cancel := context.WithTimeout(w.runCtx, timeout)
	return ctx, cancel, nil
}

type nodeDrainDispatch struct {
	ctx        context.Context
	cancel     context.CancelFunc
	runVersion string
}

func (w *nodeDrainWriter) authorizeWrite(step v1alpha1.TalosNodeMaintenanceStep, vmi *client.ObjectKey) (*nodeDrainDispatch, error) {
	return w.authorizeWriteWithCap(step, vmi, time.Time{})
}

func (w *nodeDrainWriter) authorizeWriteWithCap(step v1alpha1.TalosNodeMaintenanceStep, vmi *client.ObjectKey, capAt time.Time) (*nodeDrainDispatch, error) {
	ctx, cancel, err := w.writeContextWithCap(step, capAt)
	if err != nil {
		return nil, err
	}
	dispatch := &nodeDrainDispatch{cancel: cancel}
	defer func() {
		if dispatch.ctx == nil {
			cancel()
		}
	}()
	if !w.r.NodeMaintenance {
		return nil, errors.New("node maintenance is disabled")
	}
	if err := w.r.verifyNodeDrainPolicies(ctx); err != nil {
		w.stopped.Store(true)
		return nil, err
	}
	live, progress, err := w.liveRun(ctx)
	if err != nil {
		return nil, err
	}
	auth, err := w.r.verifyLiveAuthorization(ctx, live)
	if err != nil {
		return nil, err
	}
	if vmi != nil {
		if err := checkMigrationIntent(progress, *vmi); err != nil {
			return nil, err
		}
		if auth.cfg.NodeMaintenance == nil || !slices.Contains(auth.cfg.NodeMaintenance.AllowedVMIs, talos.NamespacedName(*vmi)) {
			return nil, fmt.Errorf("VMI %s is not in the approved node-maintenance allowlist", vmi)
		}
	}
	bounded, finish, err := w.r.grantDeadlineContext(ctx, auth.expiresAt)
	if err != nil {
		return nil, err
	}
	dispatch.ctx = bounded
	dispatch.cancel = func() {
		finish()
		cancel()
	}
	dispatch.runVersion = live.ResourceVersion
	return dispatch, nil
}

func (w *nodeDrainWriter) checkDispatch(d *nodeDrainDispatch) error {
	current, _, err := w.liveRun(d.ctx)
	if err != nil {
		return err
	}
	if current.ResourceVersion != d.runVersion {
		return fmt.Errorf("node-drain run %s changed during write authorization", w.run)
	}
	if w.r.isCancelled(w.runUID, w.requestUID) {
		return fmt.Errorf("%w: cancelled on revocation", errRequestCancelled)
	}
	if w.stopped.Load() {
		return errDrainWriterStopped
	}
	return d.ctx.Err()
}

func (w *nodeDrainWriter) readNode(ctx context.Context) (*corev1.Node, error) {
	var node corev1.Node
	if err := w.apiReader().Get(ctx, client.ObjectKey{Name: w.kubeNode}, &node); err != nil {
		return nil, fmt.Errorf("read node-drain Node %s: %w", w.kubeNode, err)
	}
	if node.UID != w.nodeUID || node.ResourceVersion == "" || node.DeletionTimestamp != nil {
		return nil, fmt.Errorf("node %s is no longer the preflight Node", w.kubeNode)
	}
	return &node, nil
}

type nodeDrainPatchOp struct {
	Op    string `json:"op"`
	Path  string `json:"path"`
	Value any    `json:"value,omitempty"`
}

func (w *nodeDrainWriter) cordon() error {
	return w.setCordon(v1alpha1.TalosNodeMaintenanceStepCordon)
}

func (w *nodeDrainWriter) uncordon() error {
	return w.setCordon(v1alpha1.TalosNodeMaintenanceStepUncordon)
}

func (w *nodeDrainWriter) setCordon(step v1alpha1.TalosNodeMaintenanceStep) error {
	d, err := w.authorizeWrite(step, nil)
	if err != nil {
		return err
	}
	defer d.cancel()
	node, err := w.readNode(d.ctx)
	if err != nil {
		return err
	}
	const marker = v1alpha1.TalosMaintenanceCordonAnnotation
	const markerPath = "/metadata/annotations/jita.axolotl.cloud~1maintenance-cordon"
	value, marked := node.Annotations[marker]
	ops := []nodeDrainPatchOp{
		{Op: "test", Path: "/metadata/uid", Value: w.nodeUID},
		{Op: "test", Path: "/metadata/resourceVersion", Value: node.ResourceVersion},
	}
	switch step {
	case v1alpha1.TalosNodeMaintenanceStepCordon:
		if node.Spec.Unschedulable || marked {
			return fmt.Errorf("cannot cordon Node %s: already cordoned or marked", w.kubeNode)
		}
		ops = append(ops, nodeDrainPatchOp{Op: "add", Path: "/spec/unschedulable", Value: true})
		if len(node.Annotations) == 0 {
			ops = append(ops, nodeDrainPatchOp{Op: "add", Path: "/metadata/annotations", Value: map[string]string{marker: string(w.runUID)}})
		} else {
			ops = append(ops, nodeDrainPatchOp{Op: "add", Path: markerPath, Value: w.runUID})
		}
	case v1alpha1.TalosNodeMaintenanceStepUncordon:
		if !node.Spec.Unschedulable || !marked || value != string(w.runUID) {
			return fmt.Errorf("cannot uncordon Node %s: not cordoned by this run", w.kubeNode)
		}
		ops = append(ops,
			nodeDrainPatchOp{Op: "test", Path: "/spec/unschedulable", Value: true},
			nodeDrainPatchOp{Op: "test", Path: markerPath, Value: w.runUID},
			nodeDrainPatchOp{Op: "remove", Path: "/spec/unschedulable"},
			nodeDrainPatchOp{Op: "remove", Path: markerPath},
		)
	default:
		return fmt.Errorf("invalid node-drain cordon step %q", step)
	}
	body, err := json.Marshal(ops)
	if err != nil {
		return err
	}
	if err := w.checkDispatch(d); err != nil {
		return err
	}
	return sourceErrorsFrom(d.ctx).record(w.core.Patch(types.JSONPatchType).Resource("nodes").Name(w.kubeNode).MaxRetries(0).
		VersionedParams(&metav1.PatchOptions{FieldManager: NodeDrainServiceAccountName}, scheme.ParameterCodec).
		Body(body).Do(d.ctx).Error())
}

func (w *nodeDrainWriter) evict(key client.ObjectKey, uid types.UID, validUntil time.Time) error {
	d, err := w.authorizeWriteWithCap(v1alpha1.TalosNodeMaintenanceStepDrain, nil, validUntil)
	if err != nil {
		return err
	}
	defer d.cancel()
	node, err := w.readNode(d.ctx)
	if err != nil {
		return err
	}
	if !node.Spec.Unschedulable || node.Annotations[v1alpha1.TalosMaintenanceCordonAnnotation] != string(w.runUID) {
		return fmt.Errorf("cannot evict from Node %s: not cordoned by this run", w.kubeNode)
	}
	var pod corev1.Pod
	if err := w.apiReader().Get(d.ctx, key, &pod); err != nil {
		return fmt.Errorf("read eviction Pod %s: %w", key, err)
	}
	if uid == "" || pod.UID != uid || pod.Spec.NodeName != w.kubeNode {
		return fmt.Errorf("%w: pod %s does not match requested UID or placement on Node %s", errDrainPodChanged, key, w.kubeNode)
	}
	if err := w.checkDispatch(d); err != nil {
		return err
	}
	if !validUntil.IsZero() && !w.r.now().Before(validUntil) {
		return context.DeadlineExceeded
	}
	return sourceErrorsFrom(d.ctx).record(w.core.Post().Namespace(key.Namespace).Resource("pods").Name(key.Name).SubResource("eviction").MaxRetries(0).
		Body(&policyv1.Eviction{
			TypeMeta:      metav1.TypeMeta{APIVersion: policyv1.SchemeGroupVersion.String(), Kind: "Eviction"},
			ObjectMeta:    metav1.ObjectMeta{Name: key.Name, Namespace: key.Namespace},
			DeleteOptions: &metav1.DeleteOptions{Preconditions: &metav1.Preconditions{UID: &pod.UID}},
		}).Do(d.ctx).Error())
}

func (w *nodeDrainWriter) createMigration(key client.ObjectKey, uid types.UID) (*unstructured.Unstructured, error) {
	d, err := w.authorizeWrite(v1alpha1.TalosNodeMaintenanceStepMigrateVMIs, &key)
	if err != nil {
		return nil, err
	}
	defer d.cancel()
	node, err := w.readNode(d.ctx)
	if err != nil {
		return nil, err
	}
	if _, marked := node.Annotations[v1alpha1.TalosMaintenanceCordonAnnotation]; marked || node.Spec.Unschedulable {
		return nil, fmt.Errorf("cannot migrate VMIs from a cordoned or marked Node %s", w.kubeNode)
	}
	vmi := &unstructured.Unstructured{}
	vmi.SetGroupVersionKind(nodeDrainKubeVirtVersion.WithKind("VirtualMachineInstance"))
	if err := w.apiReader().Get(d.ctx, key, vmi); err != nil {
		return nil, fmt.Errorf("read migration VMI %s: %w", key, err)
	}
	nodeName, _, _ := unstructured.NestedString(vmi.Object, "status", "nodeName")
	phase, _, _ := unstructured.NestedString(vmi.Object, "status", "phase")
	evacuation, _, placementErr := unstructured.NestedString(vmi.Object, "status", "evacuationNodeName")
	conditions, _, _ := unstructured.NestedSlice(vmi.Object, "status", "conditions")
	migratable := slices.ContainsFunc(conditions, func(c any) bool {
		condition, ok := c.(map[string]any)
		return ok && condition["type"] == "LiveMigratable" && condition["status"] == "True"
	})
	if uid == "" || vmi.GetUID() != uid || nodeName != w.kubeNode || phase != "Running" ||
		evacuation != "" || placementErr != nil || !migratable || vmi.GetDeletionTimestamp() != nil {
		return nil, fmt.Errorf("VMI %s no longer matches the requested UID or is not live-migratable on Node %s", key, w.kubeNode)
	}
	obj := &unstructured.Unstructured{Object: map[string]any{"spec": map[string]any{"vmiName": key.Name}}}
	obj.SetGroupVersionKind(nodeDrainKubeVirtVersion.WithKind("VirtualMachineInstanceMigration"))
	obj.SetNamespace(key.Namespace)
	obj.SetGenerateName(nodeDrainMigrationPrefix)
	obj.SetLabels(map[string]string{nodeDrainRunLabel: string(w.runUID), nodeDrainVMILabel: key.Name})
	if err := w.checkDispatch(d); err != nil {
		return nil, err
	}
	var created unstructured.Unstructured
	if err := sourceErrorsFrom(d.ctx).record(w.migrations.Post().Namespace(key.Namespace).Resource("virtualmachineinstancemigrations").MaxRetries(0).
		Body(obj).Do(d.ctx).Into(&created)); err != nil {
		return nil, err
	}
	if err := verifyNodeDrainMigration(&created, key, created.GetName(), created.GetUID(), w.runUID); err != nil {
		return nil, err
	}
	return &created, nil
}

func (w *nodeDrainWriter) resumeMigration() (*unstructured.Unstructured, error) {
	ctx, cancel, err := w.writeContext(v1alpha1.TalosNodeMaintenanceStepMigrateVMIs)
	if err != nil {
		return nil, err
	}
	defer cancel()
	_, progress, err := w.liveRun(ctx)
	if err != nil || progress.Migration == nil {
		return nil, err
	}
	ref := progress.Migration
	obj := &unstructured.Unstructured{}
	obj.SetGroupVersionKind(nodeDrainKubeVirtVersion.WithKind("VirtualMachineInstanceMigration"))
	if err := w.apiReader().Get(ctx, client.ObjectKey{Namespace: ref.Namespace, Name: ref.Name}, obj); err != nil {
		return nil, err
	}
	if err := verifyNodeDrainMigration(obj, client.ObjectKey{Namespace: ref.Namespace, Name: ref.VMIName}, ref.Name, ref.UID, w.runUID); err != nil {
		return nil, err
	}
	return obj, nil
}

// checkMigrationIntent allows a migration create for vmi only when the live
// run records its intent for that VMI and no migration yet. The executor
// persists the intent with a status CAS before the create and never creates
// again once it is set, so this run sends at most one create.
func checkMigrationIntent(progress *v1alpha1.TalosNodeMaintenanceNodeStatus, vmi client.ObjectKey) error {
	if progress.Migration != nil {
		return errors.New("the node-drain run already records a migration; resume it before creating another")
	}
	if !slices.ContainsFunc(progress.MigrateVMIs, func(v v1alpha1.TalosNodeMaintenanceVMI) bool {
		return v.Namespace == vmi.Namespace && v.Name == vmi.Name && v.MigrationStartedAt != nil
	}) {
		return fmt.Errorf("the node-drain run records no migration intent for VMI %s; refusing to create a migration", vmi)
	}
	return nil
}

func verifyNodeDrainMigration(obj *unstructured.Unstructured, vmi client.ObjectKey, name string, uid, runUID types.UID) error {
	vmiName, _, _ := unstructured.NestedString(obj.Object, "spec", "vmiName")
	if uid == "" || vmi.Name == "" || vmi.Namespace == "" || obj.GetUID() != uid || obj.GetNamespace() != vmi.Namespace ||
		obj.GetName() != name || !strings.HasPrefix(name, nodeDrainMigrationPrefix) ||
		vmiName != vmi.Name || obj.GetLabels()[nodeDrainVMILabel] != vmi.Name || obj.GetLabels()[nodeDrainRunLabel] != string(runUID) {
		return fmt.Errorf("migration %s/%s does not match the recorded UID, VMI %s, and run UID %s", obj.GetNamespace(), name, vmi, runUID)
	}
	return nil
}

// checkNodeDrainRun requires u to be a Running NodeMaintenance whose status
// records node at step, and step to be a write step.
func checkNodeDrainRun(u *v1alpha1.TalosUpgrade, node string, step v1alpha1.TalosNodeMaintenanceStep) (*v1alpha1.TalosNodeMaintenanceNodeStatus, error) {
	if u == nil {
		return nil, errors.New("refusing to act as the node-drain identity without a TalosUpgrade")
	}
	if u.Spec.Operation != v1alpha1.TalosOperationNodeMaintenance || u.Spec.NodeMaintenance == nil {
		return nil, fmt.Errorf("refusing to act as the node-drain identity for operation %q", u.Spec.Operation)
	}
	if u.Status.Phase != v1alpha1.TalosUpgradePhaseRunning {
		return nil, fmt.Errorf("refusing to act as the node-drain identity while TalosUpgrade phase is %q", u.Status.Phase)
	}
	if u.DeletionTimestamp != nil {
		return nil, errors.New("refusing to act as the node-drain identity for a deleting TalosUpgrade")
	}
	if !slices.Contains(nodeDrainWriteSteps, step) {
		return nil, fmt.Errorf("refusing to act as the node-drain identity at step %q, which writes nothing to Kubernetes", step)
	}
	if node == "" || !slices.Contains(u.Spec.Nodes, node) {
		return nil, fmt.Errorf("refusing to act as the node-drain identity for node %q, which the request does not name", node)
	}
	if u.Status.NodeMaintenance == nil {
		return nil, errors.New("refusing to act as the node-drain identity before the run records its progress")
	}
	for i := range u.Status.NodeMaintenance.Nodes {
		n := &u.Status.NodeMaintenance.Nodes[i]
		if n.Name != node {
			continue
		}
		if n.Step != step {
			return nil, fmt.Errorf("refusing to act as the node-drain identity at step %q: node %s is at step %q", step, node, n.Step)
		}
		return n, nil
	}
	return nil, fmt.Errorf("refusing to act as the node-drain identity: the run records no progress for node %s", node)
}

// verifyPodBoundCredential asks the API server who the provider config
// authenticates as, and requires a ServiceAccount in namespace whose token is
// bound to the Pod name and uid.
func verifyPodBoundCredential(ctx context.Context, providerCfg *rest.Config, namespace, name, uid string) error {
	if providerCfg.Impersonate.UserName != "" || len(providerCfg.Impersonate.Groups) > 0 || providerCfg.Impersonate.UID != "" || len(providerCfg.Impersonate.Extra) > 0 {
		return errors.New("the provider Kubernetes REST config already impersonates; refusing to act as the node-drain identity")
	}
	cs, err := kubernetes.NewForConfig(providerCfg)
	if err != nil {
		return fmt.Errorf("create provider Kubernetes client for SelfSubjectReview: %w", err)
	}
	review, err := cs.AuthenticationV1().SelfSubjectReviews().Create(ctx, &authenticationv1.SelfSubjectReview{}, metav1.CreateOptions{})
	if err != nil {
		return fmt.Errorf("SelfSubjectReview for the provider credential: %w", sourceErrorsFrom(ctx).record(err))
	}
	info := review.Status.UserInfo
	rec := sourceErrorsFrom(ctx)
	rec.taint(info.Username)
	rec.taint(info.Extra[podNameExtraKey]...)
	rec.taint(info.Extra[podUIDExtraKey]...)
	if !strings.HasPrefix(info.Username, "system:serviceaccount:"+namespace+":") {
		return fmt.Errorf("the provider credential authenticates as %q, not a ServiceAccount in %s; refusing to act as the node-drain identity", info.Username, namespace)
	}
	if got := info.Extra[podNameExtraKey]; len(got) != 1 || got[0] != name {
		return fmt.Errorf("the provider credential is not bound to Pod %s/%s (bound pod-name %q); refusing to act as the node-drain identity", namespace, name, []string(got))
	}
	if got := info.Extra[podUIDExtraKey]; len(got) != 1 || got[0] != uid {
		return fmt.Errorf("the provider credential is not bound to Pod %s/%s uid %s (bound pod-uid %q); refusing to act as the node-drain identity", namespace, name, uid, []string(got))
	}
	return nil
}

type drainCutoffRoundTripper struct {
	next   http.RoundTripper
	cutoff time.Time
	now    func() time.Time
}

func (d drainCutoffRoundTripper) RoundTrip(req *http.Request) (*http.Response, error) {
	if !d.now().Before(d.cutoff) {
		return nil, fmt.Errorf("%w at %s", errDrainWriterExpired, d.cutoff.UTC().Format(time.RFC3339))
	}
	return d.next.RoundTrip(req)
}
