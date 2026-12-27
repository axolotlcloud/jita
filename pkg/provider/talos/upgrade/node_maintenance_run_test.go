package upgrade

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	policyv1 "k8s.io/api/policy/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/apimachinery/pkg/util/intstr"
	"k8s.io/apimachinery/pkg/util/validation/field"
	"k8s.io/client-go/rest"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"

	"github.com/axolotlcloud/jita/api/v1alpha1"
	"github.com/axolotlcloud/jita/internal/redact"
	"github.com/axolotlcloud/jita/pkg/provider/talos"
	"github.com/axolotlcloud/jita/pkg/provider/talos/maintenance"
)

const nmTestImage = "factory.talos.dev/installer/abc:v1.12.0"

func nmRunGrantCfg() map[string]any {
	return map[string]any{
		"mode":                "controller",
		"operation":           "NodeMaintenance",
		"endpoints":           map[string]string{"cp-1": "10.0.0.1:50000", "cp-2": "10.0.0.2:50000"},
		"allowedImagePattern": `^factory\.talos\.dev/installer/abc:v1\.[0-9]+\.[0-9]+$`,
		"maxMinorStep":        1,
		"maxVersion":          "v1.12.9",
		"maintenance":         map[string]any{},
		"nodeMaintenance": map[string]any{
			"allowedActions":    []string{"Reboot", "UpgradeOS"},
			"allowedVMIs":       []map[string]string{{"namespace": "devbox", "name": "devbox"}},
			"minGrantRemaining": "15m",
			"postUncordonHold":  "5m",
		},
	}
}

// fakeDrainMinter stands in for PR 4's drain identity.
type fakeDrainMinter struct {
	mu     sync.Mutex
	mints  int
	err    error
	onMint func(ctx context.Context, now, grantExpiresAt time.Time) error
}

func (m *fakeDrainMinter) MintNodeDrainConfig(ctx context.Context, now, grantExpiresAt time.Time) (*rest.Config, error) {
	m.mu.Lock()
	m.mints++
	err := m.err
	hook := m.onMint
	m.mu.Unlock()
	if hook != nil {
		if hErr := hook(ctx, now, grantExpiresAt); hErr != nil {
			return nil, hErr
		}
	}
	if err != nil {
		return nil, err
	}
	return &rest.Config{Host: "https://drain.invalid"}, nil
}

func (m *fakeDrainMinter) count() int {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.mints
}

// newMigration builds a run-owned VirtualMachineInstanceMigration fixture for tests.
func newMigration(u *v1alpha1.TalosUpgrade, namespace, vmi string) *unstructured.Unstructured {
	m := &unstructured.Unstructured{Object: map[string]any{"spec": map[string]any{"vmiName": vmi}}}
	m.SetGroupVersionKind(gvkVMIM)
	m.SetNamespace(namespace)
	m.SetGenerateName(NodeMaintenanceMigrationPrefix)
	m.SetLabels(map[string]string{NodeMaintenanceUIDLabel: string(u.UID), nodeDrainVMILabel: vmi})
	return m
}

// nmEnv is a NodeMaintenance run against a fake cluster and a fake Talos
// server. Every write the run makes with its drain identity is recorded.
type nmEnv struct {
	t       *testing.T
	fc      client.Client
	tu      *v1alpha1.TalosUpgrade
	cluster *fakeTalosCluster
	rec     *Reconciler
	minter  *fakeDrainMinter

	mu        sync.Mutex
	now       time.Time
	writes    []string
	evictCaps []time.Time
	// evict decides an eviction; nil evicts.
	evict func(p *corev1.Pod) error
	// patch decides a drain-client Patch; nil applies it.
	patch func(obj client.Object) error
	// onCreate runs after the drain identity creates an object.
	onCreate func(obj client.Object)
	// createErr, if set, is returned after a create lands: an unknown outcome.
	createErr func(obj client.Object) error
	// preds overrides a predicate; missing ones pass.
	preds     map[v1alpha1.TalosMaintenancePredicateName]func() *v1alpha1.TalosMaintenancePredicate
	predCalls []v1alpha1.TalosMaintenancePredicateName
}

type nmOpts struct {
	action    v1alpha1.TalosNodeMaintenanceAction
	image     string
	grantCfg  map[string]any
	extraObjs []client.Object
	nodes     []client.Object
}

func nmNodeObj(name, ip string) *corev1.Node {
	n := readyNodeWithIP(name, ip)
	n.UID = types.UID("node-uid-" + name)
	n.Status.NodeInfo.OSImage = "Talos (v1.11.5)"
	return n
}

func newNMEnv(t *testing.T, o nmOpts) *nmEnv {
	t.Helper()
	if o.action == "" {
		o.action = v1alpha1.TalosNodeMaintenanceReboot
	}
	spec := &v1alpha1.TalosNodeMaintenanceSpec{Action: o.action}
	if o.action == v1alpha1.TalosNodeMaintenanceUpgradeOS {
		if o.image == "" {
			o.image = nmTestImage
		}
		spec.UpgradeOS = &v1alpha1.TalosUpgradeOSSpec{Image: o.image}
	}
	if o.grantCfg == nil {
		o.grantCfg = nmRunGrantCfg()
	}
	if o.nodes == nil {
		o.nodes = []client.Object{nmNodeObj("cp-1", "10.0.0.1"), nmNodeObj("cp-2", "10.0.0.2")}
	}
	policy, binding, err := loadShippedPolicy(TalosUpgradePolicyName)
	if err != nil {
		t.Fatal(err)
	}
	policy, binding = policy.DeepCopy(), binding.DeepCopy()
	policy.ResourceVersion, binding.ResourceVersion = "", ""
	provider := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{Namespace: "jita-system", Name: "jita-talos-provider-0", UID: "provider-uid",
			OwnerReferences: []metav1.OwnerReference{{Kind: "ReplicaSet", Name: "jita-talos-provider", Controller: ptrTo(true)}}},
		Spec:   corev1.PodSpec{NodeName: "cp-2"},
		Status: corev1.PodStatus{Phase: corev1.PodRunning},
	}
	extra := append([]client.Object{policy, binding, provider}, o.extraObjs...)
	fc, tu, _, _, _, cluster, rec, base := setupFixture(t, fixtureOpts{
		operation:       v1alpha1.TalosOperationNodeMaintenance,
		nodes:           []string{"cp-1"},
		nodeMaintenance: spec,
		grantCfg:        o.grantCfg,
		k8sNodes:        o.nodes,
		extraObjs:       extra,
	})
	e := &nmEnv{t: t, fc: fc, tu: tu, cluster: cluster, rec: rec, minter: &fakeDrainMinter{}, now: base,
		preds: map[v1alpha1.TalosMaintenancePredicateName]func() *v1alpha1.TalosMaintenancePredicate{}}
	rec.Clock = e.clock
	rec.NodeMaintenance = true
	rec.ProviderPod = &maintenance.PodIdentity{Namespace: "jita-system", Name: "jita-talos-provider-0", UID: "provider-uid"}
	rec.drainWriterHook = e.openFakeDrainWriter
	rec.predicateHook = e.predicate
	return e
}

func ptrTo[T any](v T) *T { return &v }

func (e *nmEnv) clock() time.Time {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.now
}

func (e *nmEnv) advance(d time.Duration) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.now = e.now.Add(d)
}

func (e *nmEnv) record(w string) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.writes = append(e.writes, w)
}

func (e *nmEnv) recorded() []string {
	e.mu.Lock()
	defer e.mu.Unlock()
	return slices.Clone(e.writes)
}

func (e *nmEnv) openFakeDrainWriter(
	runCtx context.Context,
	u *v1alpha1.TalosUpgrade,
	node string,
	step v1alpha1.TalosNodeMaintenanceStep,
	grantExpiresAt time.Time,
) (drainWriter, error) {
	progress, err := checkNodeDrainRun(u, node, step)
	if err != nil {
		return nil, err
	}
	if !e.rec.NodeMaintenance {
		return nil, fmt.Errorf("%w: %s", errNodeMaintenanceStop, msgNodeMaintenanceDisabled)
	}
	liveAuth, err := e.rec.verifyLiveAuthorizationWithWait(runCtx, u, grantExpiresAt)
	if err != nil {
		return nil, err
	}
	now := e.clock()
	if !now.Before(liveAuth.expiresAt) {
		return nil, fmt.Errorf("%w: grant expired before acting as the node-drain identity", errRequestCancelled)
	}
	if rem := liveAuth.expiresAt.Sub(now); rem < nodeDrainConfigLifetime+nodeDrainConfigSkewFloor {
		return nil, fmt.Errorf("%w: remaining grant lifetime (%s) is shorter than %s plus %s skew budget; refusing to act as the node-drain identity",
			errNodeMaintenanceStop, rem.Truncate(time.Second), nodeDrainConfigLifetime, nodeDrainConfigSkewFloor)
	}
	if _, err := e.minter.MintNodeDrainConfig(runCtx, now, liveAuth.expiresAt); err != nil {
		return nil, err
	}
	return &fakeDrainWriter{
		e:        e,
		runCtx:   runCtx,
		u:        u,
		runUID:   u.UID,
		kubeNode: drainKubeNodeName(progress),
		nodeUID:  progress.KubeNodeUID,
		step:     step,
		cutoff:   now.Add(nodeDrainConfigLifetime),
	}, nil
}

type fakeDrainWriter struct {
	e        *nmEnv
	runCtx   context.Context
	u        *v1alpha1.TalosUpgrade
	runUID   types.UID
	kubeNode string
	nodeUID  types.UID
	step     v1alpha1.TalosNodeMaintenanceStep
	cutoff   time.Time
}

func (w *fakeDrainWriter) checkStep(step v1alpha1.TalosNodeMaintenanceStep) error {
	if w.step != step {
		return fmt.Errorf("node-drain writer is bound to %s, not %s", w.step, step)
	}
	if err := w.runCtx.Err(); err != nil {
		return err
	}
	if !w.e.clock().Before(w.cutoff) {
		return errDrainWriterExpired
	}
	return nil
}

func (w *fakeDrainWriter) cordon() error {
	if err := w.checkStep(v1alpha1.TalosNodeMaintenanceStepCordon); err != nil {
		return err
	}
	var n corev1.Node
	if err := w.e.rec.APIReader.Get(w.runCtx, client.ObjectKey{Name: w.kubeNode}, &n); err != nil {
		return err
	}
	if n.UID != w.nodeUID {
		return fmt.Errorf("node %s is no longer the preflight Node", w.kubeNode)
	}
	w.e.record("patch " + n.Name)
	if w.e.patch != nil {
		if err := w.e.patch(&n); err != nil {
			// The real writer records every API outcome.
			return sourceErrorsFrom(w.runCtx).record(err)
		}
	}
	if n.Spec.Unschedulable || n.Annotations[v1alpha1.TalosMaintenanceCordonAnnotation] != "" {
		return fmt.Errorf("cannot cordon Node %s: already cordoned or marked", w.kubeNode)
	}
	n.Spec.Unschedulable = true
	if n.Annotations == nil {
		n.Annotations = map[string]string{}
	}
	n.Annotations[v1alpha1.TalosMaintenanceCordonAnnotation] = string(w.runUID)
	return w.e.fc.Update(w.runCtx, &n)
}

func (w *fakeDrainWriter) uncordon() error {
	if err := w.checkStep(v1alpha1.TalosNodeMaintenanceStepUncordon); err != nil {
		return err
	}
	var n corev1.Node
	if err := w.e.rec.APIReader.Get(w.runCtx, client.ObjectKey{Name: w.kubeNode}, &n); err != nil {
		return err
	}
	if n.UID != w.nodeUID {
		return fmt.Errorf("node %s is no longer the preflight Node", w.kubeNode)
	}
	w.e.record("patch " + n.Name)
	if w.e.patch != nil {
		if err := w.e.patch(&n); err != nil {
			// The real writer records every API outcome.
			return sourceErrorsFrom(w.runCtx).record(err)
		}
	}
	if !n.Spec.Unschedulable || n.Annotations[v1alpha1.TalosMaintenanceCordonAnnotation] != string(w.runUID) {
		return fmt.Errorf("cannot uncordon Node %s: not cordoned by this run", w.kubeNode)
	}
	n.Spec.Unschedulable = false
	delete(n.Annotations, v1alpha1.TalosMaintenanceCordonAnnotation)
	return w.e.fc.Update(w.runCtx, &n)
}

func (w *fakeDrainWriter) evict(key client.ObjectKey, uid types.UID, validUntil time.Time) error {
	if err := w.checkStep(v1alpha1.TalosNodeMaintenanceStepDrain); err != nil {
		return err
	}
	if !validUntil.IsZero() && !w.e.clock().Before(validUntil) {
		return context.DeadlineExceeded
	}
	var n corev1.Node
	if err := w.e.rec.APIReader.Get(w.runCtx, client.ObjectKey{Name: w.kubeNode}, &n); err != nil {
		return err
	}
	if !n.Spec.Unschedulable || n.Annotations[v1alpha1.TalosMaintenanceCordonAnnotation] != string(w.runUID) {
		return fmt.Errorf("cannot evict from Node %s: not cordoned by this run", w.kubeNode)
	}
	var p corev1.Pod
	if err := w.e.rec.APIReader.Get(w.runCtx, key, &p); err != nil {
		return err
	}
	if uid == "" || p.UID != uid || p.Spec.NodeName != w.kubeNode {
		return fmt.Errorf("%w: pod %s on Node %s", errDrainPodChanged, key, w.kubeNode)
	}
	w.e.mu.Lock()
	w.e.evictCaps = append(w.e.evictCaps, validUntil)
	w.e.mu.Unlock()
	w.e.record("evict " + key.Namespace + "/" + key.Name)
	if w.e.evict != nil {
		if err := w.e.evict(&p); err != nil {
			return sourceErrorsFrom(w.runCtx).record(err)
		}
	}
	if !validUntil.IsZero() && !w.e.clock().Before(validUntil) {
		return context.DeadlineExceeded
	}
	return w.e.fc.Delete(w.runCtx, &p)
}

func (w *fakeDrainWriter) createMigration(key client.ObjectKey, uid types.UID) (*unstructured.Unstructured, error) {
	if err := w.checkStep(v1alpha1.TalosNodeMaintenanceStepMigrateVMIs); err != nil {
		return nil, err
	}
	var live v1alpha1.TalosUpgrade
	if err := w.e.fc.Get(w.runCtx, client.ObjectKeyFromObject(w.u), &live); err != nil {
		return nil, err
	}
	progress, err := checkNodeDrainRun(&live, w.u.Spec.Nodes[0], v1alpha1.TalosNodeMaintenanceStepMigrateVMIs)
	if err != nil {
		return nil, err
	}
	if err := checkMigrationIntent(progress, key); err != nil {
		return nil, err
	}
	m := &unstructured.Unstructured{Object: map[string]any{"spec": map[string]any{"vmiName": key.Name}}}
	m.SetGroupVersionKind(gvkVMIM)
	m.SetNamespace(key.Namespace)
	m.SetGenerateName(nodeDrainMigrationPrefix)
	m.SetLabels(map[string]string{nodeDrainRunLabel: string(w.runUID), nodeDrainVMILabel: key.Name})
	m.SetUID(types.UID(fmt.Sprintf("uid-%s-%d", m.GetGenerateName(), len(w.e.recorded()))))
	if err := w.e.fc.Create(w.runCtx, m); err != nil {
		return nil, err
	}
	w.e.record("create " + m.GetObjectKind().GroupVersionKind().Kind + " " + m.GetNamespace() + "/" + m.GetName())
	if w.e.onCreate != nil {
		w.e.onCreate(m)
	}
	if w.e.createErr != nil {
		return nil, sourceErrorsFrom(w.runCtx).record(w.e.createErr(m))
	}
	return m, nil
}

func (w *fakeDrainWriter) resumeMigration() (*unstructured.Unstructured, error) {
	return nil, nil
}

func (e *nmEnv) predicate(_ context.Context, _ *v1alpha1.TalosUpgrade, name v1alpha1.TalosMaintenancePredicateName) (*v1alpha1.TalosMaintenancePredicate, error) {
	e.mu.Lock()
	e.predCalls = append(e.predCalls, name)
	f := e.preds[name]
	e.mu.Unlock()
	if f != nil {
		return f(), nil
	}
	return passingPredicate(name), nil
}

func passingPredicate(name v1alpha1.TalosMaintenancePredicateName) *v1alpha1.TalosMaintenancePredicate {
	p := &v1alpha1.TalosMaintenancePredicate{Name: name, Passed: true, Gates: []v1alpha1.TalosMaintenanceGate{{Name: "nodes", Blocking: true, Result: v1alpha1.TalosGatePass}}}
	if name == v1alpha1.TalosMaintenanceSafeToUncordon {
		p.Passed = false
		p.Gates = append(p.Gates, v1alpha1.TalosMaintenanceGate{Name: gateBootProof, Blocking: true, Result: v1alpha1.TalosGateUnknown, Manual: true})
	}
	return p
}

func failingPredicate(name v1alpha1.TalosMaintenancePredicateName, gate string) *v1alpha1.TalosMaintenancePredicate {
	return &v1alpha1.TalosMaintenancePredicate{Name: name, Gates: []v1alpha1.TalosMaintenanceGate{{Name: gate, Blocking: true, Result: v1alpha1.TalosGateFail, Message: gate + " failed"}}}
}

func (e *nmEnv) reconcile() ctrl.Result {
	e.t.Helper()
	res, err := e.rec.Reconcile(context.Background(), ctrl.Request{NamespacedName: client.ObjectKeyFromObject(e.tu)})
	if err != nil {
		e.t.Fatalf("Reconcile: %v", err)
	}
	return res
}

func (e *nmEnv) get() *v1alpha1.TalosUpgrade {
	e.t.Helper()
	var u v1alpha1.TalosUpgrade
	if err := e.fc.Get(context.Background(), client.ObjectKeyFromObject(e.tu), &u); err != nil {
		e.t.Fatal(err)
	}
	return &u
}

func (e *nmEnv) node(name string) *corev1.Node {
	e.t.Helper()
	var n corev1.Node
	if err := e.fc.Get(context.Background(), client.ObjectKey{Name: name}, &n); err != nil {
		e.t.Fatal(err)
	}
	return &n
}

func (e *nmEnv) podExists(ns, name string) bool {
	e.t.Helper()
	var p corev1.Pod
	err := e.fc.Get(context.Background(), client.ObjectKey{Namespace: ns, Name: name}, &p)
	if err != nil && !apierrors.IsNotFound(err) {
		e.t.Fatal(err)
	}
	return err == nil
}

func nmStep(u *v1alpha1.TalosUpgrade) v1alpha1.TalosNodeMaintenanceStep {
	if u.Status.NodeMaintenance == nil || len(u.Status.NodeMaintenance.Nodes) == 0 {
		return ""
	}
	return u.Status.NodeMaintenance.Nodes[0].Step
}

func ownedPod(ns, name, node, kind string) *corev1.Pod {
	p := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{Namespace: ns, Name: name, UID: types.UID("pod-uid-" + name), Labels: map[string]string{"app": name}},
		Spec:       corev1.PodSpec{NodeName: node},
		Status:     corev1.PodStatus{Phase: corev1.PodRunning},
	}
	if kind != "" {
		p.OwnerReferences = []metav1.OwnerReference{{Kind: kind, Name: name, Controller: ptrTo(true)}}
	}
	return p
}

func pdbFor(ns, name string, sel map[string]string) *policyv1.PodDisruptionBudget {
	one := intstr.FromInt32(1)
	return &policyv1.PodDisruptionBudget{
		ObjectMeta: metav1.ObjectMeta{Namespace: ns, Name: name},
		Spec:       policyv1.PodDisruptionBudgetSpec{MaxUnavailable: &one, Selector: &metav1.LabelSelector{MatchLabels: sel}},
	}
}

func vmiObj(ns, name, node string, mutate func(map[string]any)) *unstructured.Unstructured {
	v := &unstructured.Unstructured{Object: map[string]any{
		"metadata": map[string]any{"namespace": ns, "name": name, "uid": "vmi-uid-" + name, "labels": map[string]any{"kubevirt.io/nodeName": node}},
		"status": map[string]any{
			"phase":    "Running",
			"nodeName": node,
			"conditions": []any{
				map[string]any{"type": "Ready", "status": "True"},
				map[string]any{"type": "LiveMigratable", "status": "True"},
				map[string]any{"type": "AgentConnected", "status": "True"},
			},
			// A finished earlier migration must not count for this one.
			"migrationState": map[string]any{"migrationUid": "earlier-migration", "completed": true},
		},
	}}
	v.SetGroupVersionKind(gvkVMI)
	if mutate != nil {
		mutate(v.Object)
	}
	return v
}

// workloadObjs is a node's worth of Pods: a Deployment Pod behind a PDB, an
// emptyDir Pod, a no-PDB CloudNativePG singleton, a DaemonSet Pod, a mirror
// Pod, and the finished source virt-launcher Pod of an earlier migration.
func workloadObjs() []client.Object {
	web := ownedPod("apps", "web-0", "cp-1", "ReplicaSet")
	scratch := ownedPod("apps", "scratch-0", "cp-1", "ReplicaSet")
	scratch.Spec.Volumes = []corev1.Volume{{Name: "tmp", VolumeSource: corev1.VolumeSource{EmptyDir: &corev1.EmptyDirVolumeSource{}}}}
	pg := ownedPod("db", "pg-1", "cp-1", "Cluster")
	ds := ownedPod("kube-system", "cilium-x", "cp-1", "DaemonSet")
	mirror := ownedPod("kube-system", "kube-apiserver-cp-1", "cp-1", "Node")
	mirror.Annotations = map[string]string{corev1.MirrorPodAnnotationKey: "x"}
	launcher := ownedPod("devbox", "virt-launcher-old", "cp-1", "VirtualMachineInstance")
	launcher.Status.Phase = corev1.PodSucceeded
	return []client.Object{web, scratch, pg, ds, mirror, launcher, pdbFor("apps", "web", map[string]string{"app": "web-0"})}
}

func TestNodeMaintenanceRebootRunsEverySteps(t *testing.T) {
	e := newNMEnv(t, nmOpts{extraObjs: workloadObjs()})
	var cordonedAtDispatch bool
	e.cluster.rebootHook = func(_ context.Context, _ string, _ v1alpha1.TalosRebootMode) error {
		n := e.node("cp-1")
		cordonedAtDispatch = n.Spec.Unschedulable && n.Annotations[v1alpha1.TalosMaintenanceCordonAnnotation] == string(e.tu.UID)
		if e.podExists("apps", "web-0") || e.podExists("db", "pg-1") {
			t.Error("dispatched before the drain finished")
		}
		return nil
	}
	e.reconcile()
	u := e.get()
	if u.Status.Phase != v1alpha1.TalosUpgradePhaseSucceeded || nmStep(u) != v1alpha1.TalosNodeMaintenanceStepDone {
		t.Fatalf("phase=%s step=%s message=%q", u.Status.Phase, nmStep(u), u.Status.Message)
	}
	if !talos.NodeMaintenanceDone(u) || u.Status.Nodes[0].DispatchedAt == nil || u.Status.Nodes[0].Phase != v1alpha1.TalosNodePhaseSucceeded {
		t.Fatalf("status %+v", u.Status)
	}
	if !cordonedAtDispatch {
		t.Fatal("the node was not cordoned with this run's marker at dispatch")
	}
	n := e.node("cp-1")
	if n.Spec.Unschedulable || n.Annotations[v1alpha1.TalosMaintenanceCordonAnnotation] != "" {
		t.Fatalf("node left cordoned: %+v", n)
	}
	for _, kept := range [][2]string{{"kube-system", "cilium-x"}, {"kube-system", "kube-apiserver-cp-1"}, {"devbox", "virt-launcher-old"}, {"jita-system", "jita-talos-provider-0"}} {
		if !e.podExists(kept[0], kept[1]) {
			t.Errorf("%s/%s was evicted", kept[0], kept[1])
		}
	}
	want := []string{"patch cp-1", "evict apps/scratch-0", "evict apps/web-0", "evict db/pg-1", "patch cp-1"}
	if got := e.recorded(); !slices.Equal(got, want) {
		t.Fatalf("drain writes = %v, want %v", got, want)
	}
	if !slices.Equal(e.cluster.events, []string{"reboot:10.0.0.1:50000:" + string(v1alpha1.TalosRebootModeDefault)}) {
		t.Fatalf("talos events = %v", e.cluster.events)
	}
	for _, role := range e.cluster.rolesUsed() {
		if role == talos.RoleAdmin {
			t.Fatal("a Reboot run minted os:admin")
		}
	}
	// Preflight judges Restored too, from the same evaluation; Cordon
	// re-evaluates PreDisruption before the first cordon write.
	wantPreds := []v1alpha1.TalosMaintenancePredicateName{v1alpha1.TalosMaintenancePreDisruption, v1alpha1.TalosMaintenanceRestored, v1alpha1.TalosMaintenancePreDisruption, v1alpha1.TalosMaintenanceWindow, v1alpha1.TalosMaintenanceWindow, v1alpha1.TalosMaintenanceSafeToUncordon, v1alpha1.TalosMaintenanceRestored}
	if !slices.Equal(e.predCalls, wantPreds) {
		t.Fatalf("predicates = %v", e.predCalls)
	}
	st := u.Status.NodeMaintenance.Nodes[0]
	if st.KubeNodeName != "cp-1" || st.KubeNodeUID != "node-uid-cp-1" || st.Marker != string(e.tu.UID) || st.CordonedAt == nil || st.UncordonedAt == nil || st.DoneAt == nil {
		t.Fatalf("node status = %+v", st)
	}
	if !strings.Contains(u.Status.Message, "rebooted") {
		t.Fatalf("message = %q", u.Status.Message)
	}
}

func TestNodeMaintenanceUpgradeOSRecordsLineageForRollback(t *testing.T) {
	e := newNMEnv(t, nmOpts{action: v1alpha1.TalosNodeMaintenanceUpgradeOS, extraObjs: workloadObjs()})
	e.reconcile()
	u := e.get()
	if u.Status.Phase != v1alpha1.TalosUpgradePhaseSucceeded || nmStep(u) != v1alpha1.TalosNodeMaintenanceStepDone {
		t.Fatalf("phase=%s step=%s message=%q", u.Status.Phase, nmStep(u), u.Status.Message)
	}
	if u.Status.TargetVersion != "v1.12.0" || u.Status.Nodes[0].FromVersion != "v1.11.5" || u.Status.Nodes[0].ToVersion != "v1.12.0" {
		t.Fatalf("versions: target=%q nodes=%+v", u.Status.TargetVersion, u.Status.Nodes[0])
	}
	if !slices.Equal(e.cluster.events, []string{"upgrade:10.0.0.1:50000"}) {
		t.Fatalf("talos events = %v", e.cluster.events)
	}
	var cm corev1.ConfigMap
	if err := e.fc.Get(context.Background(), talos.BootLineageKey(), &cm); err != nil {
		t.Fatalf("boot lineage: %v", err)
	}
	entry, ok, err := talos.GetBootLineageEntry(&cm, u.Status.Nodes[0].HardwareUUID)
	if err != nil || !ok || entry.Operation != v1alpha1.TalosOperationNodeMaintenance || entry.TalosUpgradeUID != u.UID {
		t.Fatalf("lineage entry = %+v ok=%v err=%v", entry, ok, err)
	}

	rb := &v1alpha1.TalosUpgrade{
		ObjectMeta: metav1.ObjectMeta{Name: "rb", Namespace: u.Namespace, UID: "uid-rb"},
		Spec: v1alpha1.TalosUpgradeSpec{
			Operation: v1alpha1.TalosOperationRollback,
			Nodes:     []string{"cp-1"},
			Rollback:  &v1alpha1.TalosRollbackSpec{TargetUpgrade: u.Name, ToVersion: "v1.11.5", Reason: "regression"},
		},
	}
	cfg := talos.GrantConfig{Mode: talos.ModeController, Operation: v1alpha1.TalosOperationRollback, Endpoints: map[string]string{"cp-1": "10.0.0.1:50000"}}
	if _, err := talos.ValidateRollbackTarget(rb, u, cfg); err != nil {
		t.Fatalf("Rollback refused the NodeMaintenance target: %v", err)
	}
	if err := talos.ValidateRollbackBootLineage(rb, u, &cm); err != nil {
		t.Fatalf("Rollback lineage check: %v", err)
	}
}

// A crash between the lineage write and the dispatch marker leaves a pending
// NodeMaintenance entry; the next settle drops it if the marker never landed
// and commits it if it did.
func TestNodeMaintenanceUpgradeOSSettlesPendingLineage(t *testing.T) {
	reboot := &v1alpha1.TalosUpgrade{Spec: v1alpha1.TalosUpgradeSpec{Operation: v1alpha1.TalosOperationNodeMaintenance,
		NodeMaintenance: &v1alpha1.TalosNodeMaintenanceSpec{Action: v1alpha1.TalosNodeMaintenanceReboot}}}
	if changesBootLineage(reboot) {
		t.Fatal("NodeMaintenance Reboot changes boot lineage")
	}
	for _, marked := range []bool{false, true} {
		t.Run(fmt.Sprintf("marker=%v", marked), func(t *testing.T) {
			e := newNMEnv(t, nmOpts{action: v1alpha1.TalosNodeMaintenanceUpgradeOS})
			ctx := context.Background()
			u := e.get()
			if !changesBootLineage(u) {
				t.Fatal("NodeMaintenance UpgradeOS does not change boot lineage")
			}
			at := metav1.NewTime(e.clock())
			entry := talos.BootLineageEntry{HardwareUUID: "uuid-10.0.0.1", NodeIdentity: "node-10.0.0.1", TalosUpgradeUID: u.UID,
				Operation: v1alpha1.TalosOperationNodeMaintenance, DispatchedAt: at.UTC()}
			if _, err := e.rec.recordBootLineage(ctx, u, nil, "cp-1", entry); err != nil {
				t.Fatal(err)
			}
			if marked {
				u.Status.Phase = v1alpha1.TalosUpgradePhaseRunning
				u.Status.Nodes = []v1alpha1.TalosUpgradeNodeStatus{{Name: "cp-1", HardwareUUID: entry.HardwareUUID, DispatchedAt: &at}}
				if err := e.fc.Status().Update(ctx, u); err != nil {
					t.Fatal(err)
				}
			}
			if err := e.rec.settleBootLineage(ctx); err != nil {
				t.Fatalf("settle: %v", err)
			}
			var cm corev1.ConfigMap
			if err := e.fc.Get(ctx, talos.BootLineageKey(), &cm); err != nil {
				t.Fatal(err)
			}
			if _, pending := cm.Data[pendingBootLineageKey]; pending {
				t.Fatal("pending entry left")
			}
			got, found, err := talos.GetBootLineageEntry(&cm, entry.HardwareUUID)
			if err != nil || found != marked || (marked && got.Operation != v1alpha1.TalosOperationNodeMaintenance) {
				t.Fatalf("entry = %+v found=%v err=%v", got, found, err)
			}
		})
	}
}

func TestNodeMaintenanceRefusesSameVersionUpgradeOS(t *testing.T) {
	e := newNMEnv(t, nmOpts{action: v1alpha1.TalosNodeMaintenanceUpgradeOS, image: "factory.talos.dev/installer/abc:v1.11.5", extraObjs: workloadObjs()})
	e.reconcile()
	u := e.get()
	if u.Status.Phase != v1alpha1.TalosUpgradePhaseFailed || !strings.Contains(u.Status.Message, "already runs v1.11.5") || nmStep(u) != v1alpha1.TalosNodeMaintenanceStepPreflight {
		t.Fatalf("phase=%s step=%s message=%q", u.Status.Phase, nmStep(u), u.Status.Message)
	}
	if w := e.recorded(); len(w) != 0 || e.minter.count() != 0 || len(e.cluster.events) != 0 {
		t.Fatalf("writes=%v mints=%d events=%v", w, e.minter.count(), e.cluster.events)
	}
}

// Every preflight refusal leaves the cluster untouched: no drain identity,
// no Kubernetes write, no Talos write.
func TestNodeMaintenancePreflightRefusals(t *testing.T) {
	localPV := &corev1.PersistentVolume{ObjectMeta: metav1.ObjectMeta{Name: "pv-local"}, Spec: corev1.PersistentVolumeSpec{
		PersistentVolumeSource: corev1.PersistentVolumeSource{Local: &corev1.LocalVolumeSource{Path: "/var/mnt"}}}}
	hostPV := &corev1.PersistentVolume{ObjectMeta: metav1.ObjectMeta{Name: "pv-host"}, Spec: corev1.PersistentVolumeSpec{
		PersistentVolumeSource: corev1.PersistentVolumeSource{HostPath: &corev1.HostPathVolumeSource{Path: "/var/lib/rook"}}}}
	claim := func(name, pv string) *corev1.PersistentVolumeClaim {
		return &corev1.PersistentVolumeClaim{ObjectMeta: metav1.ObjectMeta{Namespace: "apps", Name: name}, Spec: corev1.PersistentVolumeClaimSpec{VolumeName: pv}}
	}
	withClaim := func(p *corev1.Pod, c string) *corev1.Pod {
		p.Spec.Volumes = append(p.Spec.Volumes, corev1.Volume{Name: "data", VolumeSource: corev1.VolumeSource{PersistentVolumeClaim: &corev1.PersistentVolumeClaimVolumeSource{ClaimName: c}}})
		return p
	}
	cordoned := nmNodeObj("cp-2", "10.0.0.2")
	cordoned.Spec.Unschedulable = true
	marked := nmNodeObj("cp-2", "10.0.0.2")
	marked.Annotations = map[string]string{v1alpha1.TalosMaintenanceCordonAnnotation: "uid-other-run"}
	shortGrant := nmRunGrantCfg()
	shortGrant["nodeMaintenance"].(map[string]any)["minGrantRemaining"] = "45m"

	for name, tc := range map[string]struct {
		opts  nmOpts
		setup func(*nmEnv)
		want  string
	}{
		"bare pod":         {opts: nmOpts{extraObjs: []client.Object{ownedPod("apps", "bare", "cp-1", "")}}, want: "apps/bare has no controller"},
		"local pv":         {opts: nmOpts{extraObjs: []client.Object{localPV, claim("data", "pv-local"), withClaim(ownedPod("apps", "db-0", "cp-1", "StatefulSet"), "data")}}, want: "uses local PersistentVolume pv-local"},
		"overlapping pdbs": {opts: nmOpts{extraObjs: []client.Object{ownedPod("apps", "web-0", "cp-1", "ReplicaSet"), pdbFor("apps", "a", map[string]string{"app": "web-0"}), pdbFor("apps", "b", map[string]string{"app": "web-0"})}}, want: "more than one PodDisruptionBudget (a, b)"},
		"vmi not allowed":  {opts: nmOpts{extraObjs: []client.Object{vmiObj("devbox", "other", "cp-1", nil)}}, want: "devbox/other"},
		"vmi not migratable": {opts: nmOpts{extraObjs: []client.Object{vmiObj("devbox", "devbox", "cp-1", func(o map[string]any) {
			o["status"].(map[string]any)["conditions"] = []any{map[string]any{"type": "LiveMigratable", "status": "False"}}
		})}}, want: "LiveMigratable"},
		"vmi evacuating": {opts: nmOpts{extraObjs: []client.Object{vmiObj("devbox", "devbox", "cp-1", func(o map[string]any) {
			o["status"].(map[string]any)["evacuationNodeName"] = "cp-1"
		})}}, want: "evacuation"},
		"orphan virt-launcher pod": {opts: nmOpts{extraObjs: []client.Object{ownedPod("devbox", "virt-launcher-devbox-abc", "cp-1", "VirtualMachineInstance")}}, want: "virt-launcher Pod devbox/virt-launcher-devbox-abc"},
		"short grant":              {opts: nmOpts{grantCfg: shortGrant}, want: "less than minGrantRemaining 45m"},
		"human cordon":             {opts: nmOpts{nodes: []client.Object{nmNodeObj("cp-1", "10.0.0.1"), cordoned}}, want: "Node cp-2 is cordoned"},
		"provider on target": {setup: func(e *nmEnv) {
			e.rec.ProviderPod = &maintenance.PodIdentity{Namespace: "jita-system", Name: "jita-talos-provider-1", UID: "provider-uid-1"}
			p := ownedPod("jita-system", "jita-talos-provider-1", "cp-1", "ReplicaSet")
			p.UID = "provider-uid-1"
			if err := e.fc.Create(context.Background(), p); err != nil {
				t.Fatal(err)
			}
		}, want: "refuses the provider's own node"},
		"provider identity unset": {setup: func(e *nmEnv) { e.rec.ProviderPod = nil }, want: "provider Pod identity is not configured"},
		"unconfigured gate": {setup: func(e *nmEnv) {
			e.preds[v1alpha1.TalosMaintenancePreDisruption] = func() *v1alpha1.TalosMaintenancePredicate {
				p := passingPredicate(v1alpha1.TalosMaintenancePreDisruption)
				p.Gates = append(p.Gates, v1alpha1.TalosMaintenanceGate{Name: "ceph-unconfigured", Blocking: true, Result: v1alpha1.TalosGateUnknown, Manual: true})
				return p
			}
		}, want: "PreDisruption did not pass: ceph-unconfigured"},
		"unexpected manual fallback": {setup: func(e *nmEnv) {
			e.preds[v1alpha1.TalosMaintenancePreDisruption] = func() *v1alpha1.TalosMaintenancePredicate {
				p := passingPredicate(v1alpha1.TalosMaintenancePreDisruption)
				// Allowed in Window, not in PreDisruption.
				p.Gates = append(p.Gates, v1alpha1.TalosMaintenanceGate{Name: "ceph-noout-scope", Blocking: true, Result: v1alpha1.TalosGateUnknown, Manual: true})
				return p
			}
		}, want: "ceph-noout-scope"},
		"failing gate": {setup: func(e *nmEnv) {
			e.preds[v1alpha1.TalosMaintenancePreDisruption] = func() *v1alpha1.TalosMaintenancePredicate {
				return failingPredicate(v1alpha1.TalosMaintenancePreDisruption, "provider-placement")
			}
		}, want: "provider-placement"},
	} {
		t.Run(name, func(t *testing.T) {
			e := newNMEnv(t, tc.opts)
			if tc.setup != nil {
				tc.setup(e)
			}
			e.reconcile()
			u := e.get()
			if u.Status.Phase != v1alpha1.TalosUpgradePhaseFailed || !strings.Contains(u.Status.Message, tc.want) {
				t.Fatalf("phase=%s message=%q, want %q", u.Status.Phase, u.Status.Message, tc.want)
			}
			if !strings.Contains(u.Status.Message, "nothing was changed") {
				t.Fatalf("message does not say what the stop left: %q", u.Status.Message)
			}
			if w := e.recorded(); len(w) != 0 || e.minter.count() != 0 || len(e.cluster.events) != 0 {
				t.Fatalf("writes=%v mints=%d events=%v", w, e.minter.count(), e.cluster.events)
			}
			if n := e.node("cp-1"); n.Spec.Unschedulable || len(n.Annotations) != 0 {
				t.Fatalf("node changed: %+v", n)
			}
		})
	}

	// Another run's marker fails this run before it starts.
	e := newNMEnv(t, nmOpts{nodes: []client.Object{nmNodeObj("cp-1", "10.0.0.1"), marked}})
	e.reconcile()
	if u := e.get(); u.Status.Phase != v1alpha1.TalosUpgradePhaseFailed || !strings.Contains(u.Status.Message, "uid-other-run") ||
		len(u.Finalizers) != 0 || len(e.recorded()) != 0 || e.minter.count() != 0 {
		t.Fatalf("phase=%s message=%q finalizers=%v writes=%v", u.Status.Phase, u.Status.Message, u.Finalizers, e.recorded())
	}

	// A Rook hostPath PV and a devbox emptyDir don't count as local storage.
	e = newNMEnv(t, nmOpts{extraObjs: []client.Object{hostPV, claim("rook", "pv-host"), withClaim(ownedPod("apps", "osd-0", "cp-1", "ReplicaSet"), "rook")}})
	e.reconcile()
	if u := e.get(); u.Status.Phase != v1alpha1.TalosUpgradePhaseSucceeded {
		t.Fatalf("hostPath PV refused: %q", u.Status.Message)
	}
}

// With no evaluation hook, a gate configuration without sources leaves
// `*-unconfigured` manual gates, and preflight fails closed on them.
func TestNodeMaintenanceUnconfiguredGatesFailPreflight(t *testing.T) {
	e := newNMEnv(t, nmOpts{})
	e.rec.predicateHook = nil
	e.rec.LogProber = maintenanceLogProber{}
	e.reconcile()
	u := e.get()
	if u.Status.Phase != v1alpha1.TalosUpgradePhaseFailed || !strings.Contains(u.Status.Message, "PreDisruption did not pass") {
		t.Fatalf("phase=%s message=%q", u.Status.Phase, u.Status.Message)
	}
	if w := e.recorded(); len(w) != 0 || e.minter.count() != 0 {
		t.Fatalf("writes=%v mints=%d", w, e.minter.count())
	}
}

// kubevirtSim plays KubeVirt for one VMI: a created migration moves it to
// cp-2. stale holds the VMI's earlier migrationState for that many reads.
type kubevirtSim struct {
	e      *nmEnv
	fail   bool
	hang   bool
	stale  int
	reads  int
	vmim   types.UID
	moved  bool
	broken string
}

func (k *kubevirtSim) install() {
	k.e.onCreate = func(obj client.Object) {
		if obj.GetObjectKind().GroupVersionKind().Kind != "VirtualMachineInstanceMigration" {
			return
		}
		k.vmim = obj.GetUID()
		if k.hang {
			return
		}
		phase := "Succeeded"
		if k.fail {
			phase = "Failed"
		}
		m := obj.(*unstructured.Unstructured).DeepCopy()
		_ = unstructured.SetNestedField(m.Object, phase, "status", "phase")
		if err := k.e.fc.Update(context.Background(), m); err != nil {
			k.e.t.Error(err)
		}
		if k.fail {
			return
		}
		k.moveVMI(false)
	}
	reader := k.e.rec.APIReader
	k.e.rec.APIReader = interceptor.NewClient(reader.(client.WithWatch), interceptor.Funcs{
		Get: func(ctx context.Context, c client.WithWatch, key client.ObjectKey, obj client.Object, opts ...client.GetOption) error {
			if u, ok := obj.(*unstructured.Unstructured); ok && u.GetKind() == "VirtualMachineInstanceMigration" && k.hang {
				// Each poll of a stuck migration takes a minute.
				k.e.advance(time.Minute)
			}
			if u, ok := obj.(*unstructured.Unstructured); ok && u.GetKind() == "VirtualMachineInstance" && k.moved {
				k.reads++
				if k.reads == k.stale+1 {
					if n := k.e.node("cp-1"); n.Spec.Unschedulable {
						k.broken = "cordoned before the migration's own migrationState completed"
					}
					k.moveVMI(true)
				}
			}
			return c.Get(ctx, key, obj, opts...)
		},
	})
}

func (k *kubevirtSim) moveVMI(settle bool) {
	var v unstructured.Unstructured
	v.SetGroupVersionKind(gvkVMI)
	if err := k.e.fc.Get(context.Background(), client.ObjectKey{Namespace: "devbox", Name: "devbox"}, &v); err != nil {
		k.e.t.Error(err)
		return
	}
	_ = unstructured.SetNestedField(v.Object, "cp-2", "status", "nodeName")
	v.SetLabels(map[string]string{"kubevirt.io/nodeName": "cp-2"})
	if settle || k.stale == 0 {
		_ = unstructured.SetNestedMap(v.Object, map[string]any{"migrationUid": string(k.vmim), "completed": true}, "status", "migrationState")
	}
	k.moved = true
	if err := k.e.fc.Update(context.Background(), &v); err != nil {
		k.e.t.Error(err)
	}
}

func (e *nmEnv) migrations() []unstructured.Unstructured {
	e.t.Helper()
	var list unstructured.UnstructuredList
	list.SetGroupVersionKind(gvkVMIM.GroupVersion().WithKind("VirtualMachineInstanceMigrationList"))
	if err := e.fc.List(context.Background(), &list, client.InNamespace("devbox")); err != nil {
		e.t.Fatal(err)
	}
	return list.Items
}

func TestNodeMaintenanceMigratesVMIBeforeCordon(t *testing.T) {
	objs := append(workloadObjs(), vmiObj("devbox", "devbox", "cp-1", nil))
	e := newNMEnv(t, nmOpts{extraObjs: objs})
	sim := &kubevirtSim{e: e, stale: 2}
	sim.install()
	e.reconcile()
	u := e.get()
	if u.Status.Phase != v1alpha1.TalosUpgradePhaseSucceeded {
		t.Fatalf("phase=%s message=%q", u.Status.Phase, u.Status.Message)
	}
	if sim.broken != "" {
		t.Fatal(sim.broken)
	}
	w := e.recorded()
	if len(w) < 2 || !strings.HasPrefix(w[0], "create VirtualMachineInstanceMigration devbox/"+NodeMaintenanceMigrationPrefix) || w[1] != "patch cp-1" {
		t.Fatalf("writes = %v: the migration must come before the cordon", w)
	}
	migs := e.migrations()
	if len(migs) != 1 || migs[0].GetLabels()[NodeMaintenanceUIDLabel] != string(e.tu.UID) || vmimVMIName(&migs[0]) != "devbox" {
		t.Fatalf("migrations = %+v", migs)
	}
}

func TestNodeMaintenancePreDisruptionRecheckBeforeCordon(t *testing.T) {
	t.Run("ceph-pools passes at Preflight and fails after MigrateVMIs", func(t *testing.T) {
		objs := append(workloadObjs(), vmiObj("devbox", "devbox", "cp-1", nil))
		e := newNMEnv(t, nmOpts{extraObjs: objs})
		sim := &kubevirtSim{e: e, stale: 1}
		sim.install()
		preCalls := 0
		e.preds[v1alpha1.TalosMaintenancePreDisruption] = func() *v1alpha1.TalosMaintenancePredicate {
			preCalls++
			if preCalls == 1 {
				return &v1alpha1.TalosMaintenancePredicate{
					Name:   v1alpha1.TalosMaintenancePreDisruption,
					Passed: true,
					Gates: []v1alpha1.TalosMaintenanceGate{
						{Name: "ceph-pools", Blocking: true, Result: v1alpha1.TalosGatePass},
						{Name: "ceph-pgs-clean", Blocking: true, Result: v1alpha1.TalosGatePass},
						{Name: "ceph-osds", Blocking: true, Result: v1alpha1.TalosGatePass},
					},
				}
			}
			return failingPredicate(v1alpha1.TalosMaintenancePreDisruption, "ceph-pools")
		}
		e.reconcile()
		u := e.get()
		if preCalls != 2 {
			t.Fatalf("PreDisruption calls = %d, want 2 (Preflight + before Cordon)", preCalls)
		}
		if u.Status.Phase != v1alpha1.TalosUpgradePhaseFailed || nmStep(u) != v1alpha1.TalosNodeMaintenanceStepCordon {
			t.Fatalf("phase=%s step=%s message=%q", u.Status.Phase, nmStep(u), u.Status.Message)
		}
		if !strings.Contains(u.Status.Message, "PreDisruption no longer passes before cordon") ||
			!strings.Contains(u.Status.Message, "ceph-pools") ||
			!strings.Contains(u.Status.Message, "nothing was cordoned or drained") {
			t.Fatalf("message = %q", u.Status.Message)
		}
		if n := e.node("cp-1"); n.Spec.Unschedulable || len(n.Annotations) != 0 {
			t.Fatalf("node was cordoned despite PreDisruption failing after MigrateVMIs: %+v", n)
		}
		for _, w := range e.recorded() {
			if strings.HasPrefix(w, "patch ") || strings.HasPrefix(w, "evict ") {
				t.Fatalf("unexpected disruptive write %q in %v", w, e.recorded())
			}
		}
		if len(e.recorded()) != 1 || !strings.HasPrefix(e.recorded()[0], "create VirtualMachineInstanceMigration ") {
			t.Fatalf("writes = %v, want only VMI migration", e.recorded())
		}
	})

	t.Run("ceph-pools Unknown at pre-cordon recheck stops before cordoning", func(t *testing.T) {
		objs := append(workloadObjs(), vmiObj("devbox", "devbox", "cp-1", nil))
		e := newNMEnv(t, nmOpts{extraObjs: objs})
		sim := &kubevirtSim{e: e, stale: 1}
		sim.install()
		preCalls := 0
		e.preds[v1alpha1.TalosMaintenancePreDisruption] = func() *v1alpha1.TalosMaintenancePredicate {
			preCalls++
			if preCalls == 1 {
				return &v1alpha1.TalosMaintenancePredicate{
					Name:   v1alpha1.TalosMaintenancePreDisruption,
					Passed: true,
					Gates: []v1alpha1.TalosMaintenanceGate{
						{Name: "ceph-pools", Blocking: true, Result: v1alpha1.TalosGatePass},
						{Name: "ceph-pgs-clean", Blocking: true, Result: v1alpha1.TalosGatePass},
						{Name: "ceph-osds", Blocking: true, Result: v1alpha1.TalosGatePass},
					},
				}
			}
			return &v1alpha1.TalosMaintenancePredicate{
				Name: v1alpha1.TalosMaintenancePreDisruption,
				Gates: []v1alpha1.TalosMaintenanceGate{
					{Name: "ceph-pools", Blocking: true, Result: v1alpha1.TalosGateUnknown, Message: "ok-to-stop timed out"},
				},
			}
		}
		e.reconcile()
		u := e.get()
		if preCalls != 2 {
			t.Fatalf("PreDisruption calls = %d, want 2 (Preflight + before Cordon)", preCalls)
		}
		if u.Status.Phase != v1alpha1.TalosUpgradePhaseFailed || nmStep(u) != v1alpha1.TalosNodeMaintenanceStepCordon {
			t.Fatalf("phase=%s step=%s message=%q", u.Status.Phase, nmStep(u), u.Status.Message)
		}
		if !strings.Contains(u.Status.Message, "PreDisruption no longer passes before cordon") ||
			!strings.Contains(u.Status.Message, "ceph-pools=Unknown") ||
			!strings.Contains(u.Status.Message, "nothing was cordoned or drained") {
			t.Fatalf("message = %q", u.Status.Message)
		}
		if n := e.node("cp-1"); n.Spec.Unschedulable || len(n.Annotations) != 0 {
			t.Fatalf("node was cordoned despite Unknown PreDisruption after MigrateVMIs: %+v", n)
		}
		if len(e.recorded()) != 1 || !strings.HasPrefix(e.recorded()[0], "create VirtualMachineInstanceMigration ") {
			t.Fatalf("writes = %v, want only VMI migration", e.recorded())
		}
	})

	t.Run("expired PreDisruption verdict re-evaluates before cordon and succeeds", func(t *testing.T) {
		e := newNMEnv(t, nmOpts{extraObjs: workloadObjs()})
		e.rec.predicateValidFor = 2 * time.Second
		preCalls := 0
		e.preds[v1alpha1.TalosMaintenancePreDisruption] = func() *v1alpha1.TalosMaintenancePredicate {
			preCalls++
			return passingPredicate(v1alpha1.TalosMaintenancePreDisruption)
		}
		mints := 0
		e.minter.onMint = func(context.Context, time.Time, time.Time) error {
			mints++
			if mints == 1 {
				e.advance(3 * time.Second)
			}
			return nil
		}
		e.reconcile()
		u := e.get()
		if u.Status.Phase != v1alpha1.TalosUpgradePhaseSucceeded || nmStep(u) != v1alpha1.TalosNodeMaintenanceStepDone {
			t.Fatalf("phase=%s step=%s message=%q", u.Status.Phase, nmStep(u), u.Status.Message)
		}
		if preCalls != 3 {
			t.Fatalf("PreDisruption calls = %d, want 3 (Preflight + expired Cordon attempt + retry)", preCalls)
		}
	})

	t.Run("expired PreDisruption verdict stops before cordoning", func(t *testing.T) {
		e := newNMEnv(t, nmOpts{extraObjs: workloadObjs()})
		e.rec.predicateValidFor = 2 * time.Second
		preCalls := 0
		e.preds[v1alpha1.TalosMaintenancePreDisruption] = func() *v1alpha1.TalosMaintenancePredicate {
			preCalls++
			return passingPredicate(v1alpha1.TalosMaintenancePreDisruption)
		}
		e.minter.onMint = func(context.Context, time.Time, time.Time) error {
			e.advance(3 * time.Second)
			return nil
		}
		e.reconcile()
		u := e.get()
		if u.Status.Phase != v1alpha1.TalosUpgradePhaseFailed || nmStep(u) != v1alpha1.TalosNodeMaintenanceStepCordon {
			t.Fatalf("phase=%s step=%s message=%q", u.Status.Phase, nmStep(u), u.Status.Message)
		}
		if preCalls != 1+maxNodePatchAttempts {
			t.Fatalf("PreDisruption calls = %d, want %d (1 Preflight + %d Cordon attempts)", preCalls, 1+maxNodePatchAttempts, maxNodePatchAttempts)
		}
		if !strings.Contains(u.Status.Message, "PreDisruption verdict expired") || !strings.Contains(u.Status.Message, "nothing was cordoned or drained") {
			t.Fatalf("message = %q", u.Status.Message)
		}
		if n := e.node("cp-1"); n.Spec.Unschedulable || len(e.recorded()) != 0 {
			t.Fatalf("node=%+v writes=%v", n.Spec, e.recorded())
		}
	})

	t.Run("expired PreDisruption verdict stops when Cordon step deadline elapses", func(t *testing.T) {
		e := newNMEnv(t, nmOpts{extraObjs: workloadObjs()})
		e.rec.predicateValidFor = 2 * time.Second
		preCalls := 0
		e.preds[v1alpha1.TalosMaintenancePreDisruption] = func() *v1alpha1.TalosMaintenancePredicate {
			preCalls++
			return passingPredicate(v1alpha1.TalosMaintenancePreDisruption)
		}
		e.minter.onMint = func(context.Context, time.Time, time.Time) error {
			e.advance(nodePatchStepTimeout + time.Second)
			return nil
		}
		e.reconcile()
		u := e.get()
		if u.Status.Phase != v1alpha1.TalosUpgradePhaseFailed || nmStep(u) != v1alpha1.TalosNodeMaintenanceStepCordon {
			t.Fatalf("phase=%s step=%s message=%q", u.Status.Phase, nmStep(u), u.Status.Message)
		}
		if preCalls != 2 {
			t.Fatalf("PreDisruption calls = %d, want 2 (1 Preflight + 1 Cordon before step deadline)", preCalls)
		}
		if !strings.Contains(u.Status.Message, "cordon did not finish within") || !strings.Contains(u.Status.Message, "nothing was cordoned or drained") {
			t.Fatalf("message = %q", u.Status.Message)
		}
		if n := e.node("cp-1"); n.Spec.Unschedulable || len(e.recorded()) != 0 {
			t.Fatalf("node=%+v writes=%v", n.Spec, e.recorded())
		}
	})

	t.Run("PreDisruption verdict expiring during cordon write stops before draining", func(t *testing.T) {
		e := newNMEnv(t, nmOpts{extraObjs: workloadObjs()})
		e.rec.predicateValidFor = 2 * time.Second
		e.patch = func(client.Object) error {
			e.advance(3 * time.Second)
			return nil
		}
		e.reconcile()
		u := e.get()
		if u.Status.Phase != v1alpha1.TalosUpgradePhaseFailed || nmStep(u) != v1alpha1.TalosNodeMaintenanceStepCordon {
			t.Fatalf("phase=%s step=%s message=%q", u.Status.Phase, nmStep(u), u.Status.Message)
		}
		if !strings.Contains(u.Status.Message, "PreDisruption verdict expired") || !strings.Contains(u.Status.Message, "not drained or rebooted") {
			t.Fatalf("message = %q", u.Status.Message)
		}
		if got := e.recorded(); !slices.Equal(got, []string{"patch cp-1"}) {
			t.Fatalf("writes = %v, want only the cordon patch (no evictions)", got)
		}
	})

	t.Run("resumed Cordon after errStatusPersist re-checks expired PreDisruption before draining", func(t *testing.T) {
		e := newNMEnv(t, nmOpts{extraObjs: workloadObjs()})
		e.rec.predicateValidFor = 2 * time.Second
		cephPoolsFail := false
		e.preds[v1alpha1.TalosMaintenancePreDisruption] = func() *v1alpha1.TalosMaintenancePredicate {
			if cephPoolsFail {
				return failingPredicate(v1alpha1.TalosMaintenancePreDisruption, "ceph-pools")
			}
			return &v1alpha1.TalosMaintenancePredicate{
				Name:   v1alpha1.TalosMaintenancePreDisruption,
				Passed: true,
				Gates: []v1alpha1.TalosMaintenanceGate{
					{Name: "ceph-pools", Blocking: true, Result: v1alpha1.TalosGatePass},
					{Name: "ceph-pgs-clean", Blocking: true, Result: v1alpha1.TalosGatePass},
					{Name: "ceph-osds", Blocking: true, Result: v1alpha1.TalosGatePass},
				},
			}
		}
		failedCordonedWrite := false
		base := e.rec.Client
		wrapped := interceptor.NewClient(base.(client.WithWatch), interceptor.Funcs{
			SubResourceUpdate: func(ctx context.Context, c client.Client, subResourceName string, obj client.Object, opts ...client.SubResourceUpdateOption) error {
				if !failedCordonedWrite {
					if u, ok := obj.(*v1alpha1.TalosUpgrade); ok && nmStep(u) == v1alpha1.TalosNodeMaintenanceStepDrain {
						failedCordonedWrite = true
						return apierrors.NewInternalError(errors.New("transient status write error"))
					}
				}
				return c.Status().Update(ctx, obj, opts...)
			},
		})
		e.rec.Client = wrapped
		e.rec.APIReader = wrapped

		// First reconcile: cordon patch succeeds, status write after it fails with errStatusPersist.
		_, err := e.rec.Reconcile(context.Background(), ctrl.Request{NamespacedName: client.ObjectKeyFromObject(e.tu)})
		if !errors.Is(err, errStatusPersist) {
			t.Fatalf("first Reconcile err = %v, want errStatusPersist", err)
		}
		if !failedCordonedWrite {
			t.Fatal("did not intercept the post-cordon status write")
		}
		if n := e.node("cp-1"); !n.Spec.Unschedulable || n.Annotations[v1alpha1.TalosMaintenanceCordonAnnotation] != string(e.tu.UID) {
			t.Fatalf("expected cordon patch to have landed: %+v", n)
		}
		if u := e.get(); u.Status.Phase != v1alpha1.TalosUpgradePhaseRunning || nmStep(u) != v1alpha1.TalosNodeMaintenanceStepCordon {
			t.Fatalf("after errStatusPersist: phase=%s step=%s", u.Status.Phase, nmStep(u))
		}

		// Clock moves past validUntil with ceph-pools failing; reconcile resumes Cordon.
		e.advance(3 * time.Second)
		cephPoolsFail = true
		e.reconcile()

		u := e.get()
		if u.Status.Phase != v1alpha1.TalosUpgradePhaseFailed || nmStep(u) != v1alpha1.TalosNodeMaintenanceStepCordon {
			t.Fatalf("phase=%s step=%s message=%q", u.Status.Phase, nmStep(u), u.Status.Message)
		}
		if !strings.Contains(u.Status.Message, "PreDisruption no longer passes before drain") ||
			!strings.Contains(u.Status.Message, "ceph-pools") ||
			!strings.Contains(u.Status.Message, "the node was cordoned, not drained or rebooted") {
			t.Fatalf("message = %q", u.Status.Message)
		}
		if got := e.recorded(); !slices.Equal(got, []string{"patch cp-1"}) {
			t.Fatalf("writes = %v, want only the cordon patch (no evictions)", got)
		}
	})

	t.Run("resumed Drain before first eviction re-checks expired PreDisruption", func(t *testing.T) {
		e := newNMEnv(t, nmOpts{extraObjs: workloadObjs()})
		e.rec.predicateValidFor = 2 * time.Second
		e.seed(v1alpha1.TalosNodeMaintenanceStepDrain, true, func(u *v1alpha1.TalosUpgrade) {
			obs := metav1.NewTime(e.clock())
			vu := metav1.NewTime(e.clock().Add(2 * time.Second))
			u.Status.NodeMaintenance.Nodes[0].LastGate = &v1alpha1.TalosNodeMaintenanceGateSummary{
				Predicate:  v1alpha1.TalosMaintenancePreDisruption,
				Passed:     true,
				ObservedAt: obs,
				ValidUntil: &vu,
			}
		})
		e.advance(3 * time.Second)
		e.preds[v1alpha1.TalosMaintenancePreDisruption] = func() *v1alpha1.TalosMaintenancePredicate {
			return failingPredicate(v1alpha1.TalosMaintenancePreDisruption, "ceph-pools")
		}
		e.reconcile()

		u := e.get()
		if u.Status.Phase != v1alpha1.TalosUpgradePhaseFailed || nmStep(u) != v1alpha1.TalosNodeMaintenanceStepDrain {
			t.Fatalf("phase=%s step=%s message=%q", u.Status.Phase, nmStep(u), u.Status.Message)
		}
		if !strings.Contains(u.Status.Message, "PreDisruption no longer passes before drain") ||
			!strings.Contains(u.Status.Message, "ceph-pools") ||
			!strings.Contains(u.Status.Message, "the node was cordoned, maybe partly drained, not rebooted") ||
			strings.Contains(u.Status.Message, "not drained") {
			t.Fatalf("message = %q", u.Status.Message)
		}
		if got := e.recorded(); len(got) != 0 {
			t.Fatalf("writes = %v, want no evictions", got)
		}
	})

	t.Run("first eviction write is capped at PreDisruption validUntil", func(t *testing.T) {
		objs := []client.Object{
			ownedPod("apps", "web-0", "cp-1", "ReplicaSet"),
			ownedPod("apps", "web-1", "cp-1", "ReplicaSet"),
		}
		e := newNMEnv(t, nmOpts{extraObjs: objs})
		e.rec.predicateValidFor = 10 * time.Second
		wantValidUntil := e.clock().Add(10 * time.Second)
		e.seed(v1alpha1.TalosNodeMaintenanceStepDrain, true, func(u *v1alpha1.TalosUpgrade) {
			obs := metav1.NewTime(e.clock())
			vu := metav1.NewTime(wantValidUntil)
			u.Status.NodeMaintenance.Nodes[0].LastGate = &v1alpha1.TalosNodeMaintenanceGateSummary{
				Predicate:  v1alpha1.TalosMaintenancePreDisruption,
				Passed:     true,
				ObservedAt: obs,
				ValidUntil: &vu,
			}
		})
		e.reconcile()
		u := e.get()
		if u.Status.Phase != v1alpha1.TalosUpgradePhaseSucceeded || nmStep(u) != v1alpha1.TalosNodeMaintenanceStepDone {
			t.Fatalf("phase=%s step=%s message=%q", u.Status.Phase, nmStep(u), u.Status.Message)
		}
		e.mu.Lock()
		caps := slices.Clone(e.evictCaps)
		e.mu.Unlock()
		if len(caps) != 2 {
			t.Fatalf("evict caps = %v, want 2 evictions", caps)
		}
		if !caps[0].Equal(wantValidUntil) {
			t.Fatalf("first eviction cap = %v, want %v", caps[0], wantValidUntil)
		}
		if !caps[1].IsZero() {
			t.Fatalf("second eviction cap = %v, want zero (uncapped after first eviction)", caps[1])
		}
	})

	t.Run("retried eviction after errDrainWriterExpired re-checks PreDisruption", func(t *testing.T) {
		e := newNMEnv(t, nmOpts{extraObjs: workloadObjs()})
		e.rec.predicateValidFor = 2 * time.Second
		e.seed(v1alpha1.TalosNodeMaintenanceStepDrain, true, func(u *v1alpha1.TalosUpgrade) {
			obs := metav1.NewTime(e.clock())
			vu := metav1.NewTime(e.clock().Add(2 * time.Second))
			u.Status.NodeMaintenance.Nodes[0].LastGate = &v1alpha1.TalosNodeMaintenanceGateSummary{
				Predicate:  v1alpha1.TalosMaintenancePreDisruption,
				Passed:     true,
				ObservedAt: obs,
				ValidUntil: &vu,
			}
		})
		// Expire the first drain writer immediately so the first evict returns
		// errDrainWriterExpired and triggers a re-mint before retrying.
		opens := 0
		e.rec.drainWriterHook = func(runCtx context.Context, u *v1alpha1.TalosUpgrade, node string, step v1alpha1.TalosNodeMaintenanceStep, grantExpiresAt time.Time) (drainWriter, error) {
			w, err := e.openFakeDrainWriter(runCtx, u, node, step, grantExpiresAt)
			if err != nil {
				return nil, err
			}
			opens++
			if opens == 1 {
				w.(*fakeDrainWriter).cutoff = e.clock()
			}
			return w, nil
		}
		cephPoolsFail := false
		e.preds[v1alpha1.TalosMaintenancePreDisruption] = func() *v1alpha1.TalosMaintenancePredicate {
			if cephPoolsFail {
				return failingPredicate(v1alpha1.TalosMaintenancePreDisruption, "ceph-pools")
			}
			return passingPredicate(v1alpha1.TalosMaintenancePreDisruption)
		}
		mints := 0
		e.minter.onMint = func(context.Context, time.Time, time.Time) error {
			mints++
			if mints == 2 {
				// Re-mint takes longer than validUntil while ceph-pools fails.
				e.advance(3 * time.Second)
				cephPoolsFail = true
			}
			return nil
		}
		e.reconcile()

		u := e.get()
		if mints != 2 {
			t.Fatalf("mints = %d, want 2 (initial + re-mint after errDrainWriterExpired)", mints)
		}
		if u.Status.Phase != v1alpha1.TalosUpgradePhaseFailed || nmStep(u) != v1alpha1.TalosNodeMaintenanceStepDrain {
			t.Fatalf("phase=%s step=%s message=%q", u.Status.Phase, nmStep(u), u.Status.Message)
		}
		if !strings.Contains(u.Status.Message, "PreDisruption no longer passes before drain") ||
			!strings.Contains(u.Status.Message, "ceph-pools") ||
			!strings.Contains(u.Status.Message, "the node was cordoned, maybe partly drained, not rebooted") {
			t.Fatalf("message = %q", u.Status.Message)
		}
		if got := e.recorded(); len(got) != 0 {
			t.Fatalf("writes = %v, want no evictions", got)
		}
	})

	t.Run("post-cordon PreDisruption recheck passes own-cordon marker to real nodes gate", func(t *testing.T) {
		for _, tc := range []struct {
			name        string
			step        v1alpha1.TalosNodeMaintenanceStep
			cordonOther bool
			wantFail    bool
		}{
			{name: "resumed Cordon tolerates target own cordon", step: v1alpha1.TalosNodeMaintenanceStepCordon},
			{name: "resumed Drain tolerates target own cordon", step: v1alpha1.TalosNodeMaintenanceStepDrain},
			{name: "resumed Drain fails real nodes gate when another node is cordoned", step: v1alpha1.TalosNodeMaintenanceStepDrain, cordonOther: true, wantFail: true},
		} {
			t.Run(tc.name, func(t *testing.T) {
				e := newNMEnv(t, nmOpts{extraObjs: workloadObjs()})
				e.rec.predicateHook = nil
				e.rec.LogProber = maintenanceLogProber{}
				e.seed(tc.step, true, func(u *v1alpha1.TalosUpgrade) {
					obs := metav1.NewTime(e.clock().Add(-time.Minute))
					vu := metav1.NewTime(e.clock().Add(-time.Second))
					u.Status.NodeMaintenance.Nodes[0].LastGate = &v1alpha1.TalosNodeMaintenanceGateSummary{
						Predicate:  v1alpha1.TalosMaintenancePreDisruption,
						Passed:     true,
						ObservedAt: obs,
						ValidUntil: &vu,
					}
				})
				if tc.cordonOther {
					other := e.node("cp-2")
					other.Spec.Unschedulable = true
					if err := e.fc.Update(context.Background(), other); err != nil {
						t.Fatal(err)
					}
				}
				e.reconcile()

				u := e.get()
				if u.Status.Phase != v1alpha1.TalosUpgradePhaseFailed || nmStep(u) != tc.step {
					t.Fatalf("phase=%s step=%s message=%q", u.Status.Phase, nmStep(u), u.Status.Message)
				}
				lg := u.Status.NodeMaintenance.Nodes[0].LastGate
				if lg == nil || lg.Predicate != v1alpha1.TalosMaintenancePreDisruption {
					t.Fatalf("LastGate = %+v, want PreDisruption evaluation", lg)
				}
				nodesFailed := slices.Contains(lg.Failing, "nodes")
				if nodesFailed != tc.wantFail {
					t.Fatalf("nodes in LastGate.Failing = %v (want %v); failing=%v message=%q", nodesFailed, tc.wantFail, lg.Failing, u.Status.Message)
				}
			})
		}
	})
}

func TestNodeMaintenanceMigrationFailureLeavesNodeUncordoned(t *testing.T) {
	for name, sim := range map[string]*kubevirtSim{"failed": {fail: true}, "timeout": {hang: true}} {
		t.Run(name, func(t *testing.T) {
			e := newNMEnv(t, nmOpts{extraObjs: []client.Object{vmiObj("devbox", "devbox", "cp-1", nil)}})
			sim.e = e
			sim.install()
			e.reconcile()
			u := e.get()
			if u.Status.Phase != v1alpha1.TalosUpgradePhaseFailed || nmStep(u) != v1alpha1.TalosNodeMaintenanceStepMigrateVMIs ||
				!strings.Contains(u.Status.Message, "the node is still uncordoned") {
				t.Fatalf("phase=%s step=%s message=%q", u.Status.Phase, nmStep(u), u.Status.Message)
			}
			if n := e.node("cp-1"); n.Spec.Unschedulable || len(n.Annotations) != 0 {
				t.Fatalf("node changed: %+v", n)
			}
			var v unstructured.Unstructured
			v.SetGroupVersionKind(gvkVMI)
			if err := e.fc.Get(context.Background(), client.ObjectKey{Namespace: "devbox", Name: "devbox"}, &v); err != nil {
				t.Fatal(err)
			}
			if evac, _, _ := unstructured.NestedString(v.Object, "status", "evacuationNodeName"); evac != "" {
				t.Fatalf("evacuationNodeName = %q", evac)
			}
			if len(e.cluster.events) != 0 {
				t.Fatalf("talos events = %v", e.cluster.events)
			}
		})
	}
}

// seed puts the run at step as a stopped controller would have left it,
// with the cluster to match.
func (e *nmEnv) seed(step v1alpha1.TalosNodeMaintenanceStep, cordoned bool, mutate func(*v1alpha1.TalosUpgrade)) {
	e.t.Helper()
	u := e.get()
	started := metav1.NewTime(e.clock())
	u.Finalizers = []string{MaintenanceFinalizer}
	if err := e.fc.Update(context.Background(), u); err != nil {
		e.t.Fatal(err)
	}
	u.Status.Phase = v1alpha1.TalosUpgradePhaseRunning
	u.Status.StartedAt = &started
	if u.Status.ExpiresAt == nil {
		var ar v1alpha1.AccessRequest
		if err := e.fc.Get(context.Background(), client.ObjectKey{Namespace: u.Namespace, Name: u.Status.AccessRequestName}, &ar); err == nil && ar.Status.ExpiresAt != nil {
			exp := *ar.Status.ExpiresAt
			u.Status.ExpiresAt = &exp
		}
	}
	u.Status.Nodes = []v1alpha1.TalosUpgradeNodeStatus{{
		Name: "cp-1", Endpoint: "10.0.0.1:50000", Phase: v1alpha1.TalosNodePhasePending,
		PreBootID: "boot-1-cp1", NodeIdentity: "node-10.0.0.1", HardwareUUID: "uuid-10.0.0.1",
	}}
	u.Status.NodeMaintenance = &v1alpha1.TalosNodeMaintenanceStatus{Nodes: []v1alpha1.TalosNodeMaintenanceNodeStatus{{
		Name: "cp-1", Step: step, StepStartedAt: &started, KubeNodeName: "cp-1", KubeNodeUID: "node-uid-cp-1", Marker: string(u.UID),
	}}}
	if nm := u.Spec.NodeMaintenance; nm != nil && nm.Action == v1alpha1.TalosNodeMaintenanceUpgradeOS {
		// Preflight bound the version the fake node runs.
		u.Status.CurrentVersion, u.Status.TargetVersion = "v1.11.5", "v1.12.0"
		u.Status.Nodes[0].FromVersion, u.Status.Nodes[0].ToVersion = "v1.11.5", "v1.12.0"
	}
	if step == v1alpha1.TalosNodeMaintenanceStepMigrateVMIs {
		// Preflight recorded the devbox VMI if there is one.
		var v unstructured.Unstructured
		v.SetGroupVersionKind(gvkVMI)
		if err := e.fc.Get(context.Background(), client.ObjectKey{Namespace: "devbox", Name: "devbox"}, &v); err == nil {
			u.Status.NodeMaintenance.Nodes[0].MigrateVMIs = []v1alpha1.TalosNodeMaintenanceVMI{{Namespace: "devbox", Name: "devbox", UID: v.GetUID()}}
		}
	}
	if mutate != nil {
		mutate(u)
	}
	if err := e.fc.Status().Update(context.Background(), u); err != nil {
		e.t.Fatal(err)
	}
	if cordoned {
		n := e.node("cp-1")
		n.Spec.Unschedulable = true
		n.Annotations = map[string]string{v1alpha1.TalosMaintenanceCordonAnnotation: string(u.UID)}
		if err := e.fc.Update(context.Background(), n); err != nil {
			e.t.Fatal(err)
		}
	}
}

// A restarted controller resumes at the persisted step and repeats no write
// a step before it already made.
func TestNodeMaintenanceResumesAtEveryStep(t *testing.T) {
	dispatched := func(u *v1alpha1.TalosUpgrade) {
		at := metav1.NewTime(time.Date(2026, 12, 12, 11, 59, 0, 0, time.UTC))
		wait := metav1.NewTime(at.Add(10 * time.Minute))
		u.Status.Nodes[0].DispatchedAt = &at
		u.Status.Nodes[0].WaitDeadline = &wait
		u.Status.Nodes[0].Phase = v1alpha1.TalosNodePhaseRebooting
	}
	booted := func(u *v1alpha1.TalosUpgrade) {
		dispatched(u)
		u.Status.Nodes[0].Phase = v1alpha1.TalosNodePhaseSucceeded
	}
	for _, tc := range []struct {
		step     v1alpha1.TalosNodeMaintenanceStep
		cordoned bool
		mutate   func(*v1alpha1.TalosUpgrade)
		writes   []string
		events   int
	}{
		{step: v1alpha1.TalosNodeMaintenanceStepPreflight, writes: []string{"patch cp-1", "evict apps/web-0", "patch cp-1"}, events: 1},
		{step: v1alpha1.TalosNodeMaintenanceStepMigrateVMIs, writes: []string{"patch cp-1", "evict apps/web-0", "patch cp-1"}, events: 1},
		{step: v1alpha1.TalosNodeMaintenanceStepCordon, writes: []string{"patch cp-1", "evict apps/web-0", "patch cp-1"}, events: 1},
		// The cordon landed but its step change didn't.
		{step: v1alpha1.TalosNodeMaintenanceStepCordon, cordoned: true, writes: []string{"evict apps/web-0", "patch cp-1"}, events: 1},
		{step: v1alpha1.TalosNodeMaintenanceStepDrain, cordoned: true, writes: []string{"evict apps/web-0", "patch cp-1"}, events: 1},
		{step: v1alpha1.TalosNodeMaintenanceStepWindow, cordoned: true, writes: []string{"evict apps/web-0", "patch cp-1"}, events: 1},
		{step: v1alpha1.TalosNodeMaintenanceStepDispatch, cordoned: true, writes: []string{"evict apps/web-0", "patch cp-1"}, events: 1},
		// Mid-dispatch: the fence is held, so the reboot is never sent again.
		{step: v1alpha1.TalosNodeMaintenanceStepDispatch, cordoned: true, mutate: dispatched, writes: []string{"patch cp-1"}},
		{step: v1alpha1.TalosNodeMaintenanceStepSafeToUncordon, cordoned: true, mutate: booted, writes: []string{"patch cp-1"}},
		{step: v1alpha1.TalosNodeMaintenanceStepUncordon, cordoned: true, mutate: booted, writes: []string{"patch cp-1"}},
		// The uncordon landed but its step change didn't.
		{step: v1alpha1.TalosNodeMaintenanceStepUncordon, mutate: booted},
		{step: v1alpha1.TalosNodeMaintenanceStepRestored, mutate: booted},
	} {
		name := string(tc.step)
		if tc.cordoned {
			name += "/cordoned"
		}
		if tc.mutate != nil {
			name += "/dispatched"
		}
		t.Run(name, func(t *testing.T) {
			e := newNMEnv(t, nmOpts{extraObjs: []client.Object{ownedPod("apps", "web-0", "cp-1", "ReplicaSet")}})
			if tc.mutate != nil {
				// The node already rebooted.
				e.cluster.bootIDs["10.0.0.1:50000"] = "boot-2-cp1"
			}
			e.seed(tc.step, tc.cordoned, tc.mutate)
			if tc.step == v1alpha1.TalosNodeMaintenanceStepDispatch && tc.mutate != nil {
				// The Pod went away with the reboot.
				if err := e.fc.Delete(context.Background(), ownedPod("apps", "web-0", "cp-1", "ReplicaSet")); err != nil {
					t.Fatal(err)
				}
			}
			if tc.step >= v1alpha1.TalosNodeMaintenanceStepSafeToUncordon && tc.mutate != nil {
				_ = e.fc.Delete(context.Background(), ownedPod("apps", "web-0", "cp-1", "ReplicaSet"))
			}
			e.reconcile()
			u := e.get()
			if u.Status.Phase != v1alpha1.TalosUpgradePhaseSucceeded || nmStep(u) != v1alpha1.TalosNodeMaintenanceStepDone {
				t.Fatalf("phase=%s step=%s message=%q", u.Status.Phase, nmStep(u), u.Status.Message)
			}
			if got := e.recorded(); !slices.Equal(got, tc.writes) {
				t.Fatalf("writes = %v, want %v", got, tc.writes)
			}
			if len(e.cluster.events) != tc.events {
				t.Fatalf("talos events = %v", e.cluster.events)
			}
			if n := e.node("cp-1"); n.Spec.Unschedulable || len(n.Annotations) != 0 {
				t.Fatalf("node left cordoned: %+v", n)
			}
		})
	}
}

// A resumed migration step adopts the run's own in-flight migration instead
// of creating a second one.
func TestNodeMaintenanceResumeAdoptsInFlightMigration(t *testing.T) {
	for _, tc := range []struct {
		name     string
		recorded bool
		moved    bool
	}{
		{"recorded", true, true},
		{"unrecorded", false, true},
		// A finished migration of this run with the VMI still on the node:
		// the run waits for its proof and never creates a second migration.
		{"unrecorded, VMI still on node", false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e := newNMEnv(t, nmOpts{extraObjs: []client.Object{vmiObj("devbox", "devbox", "cp-1", nil)}})
			// Each poll of a migration that never proves takes a minute.
			sim := &kubevirtSim{e: e, hang: !tc.moved}
			sim.install()
			m := newMigration(e.tu, "devbox", "devbox")
			m.SetName("jita-maint-migrate-abcde")
			m.SetUID("vmim-uid-1")
			_ = unstructured.SetNestedField(m.Object, "Running", "status", "phase")
			if err := e.fc.Create(context.Background(), m); err != nil {
				t.Fatal(err)
			}
			e.seed(v1alpha1.TalosNodeMaintenanceStepMigrateVMIs, false, func(u *v1alpha1.TalosUpgrade) {
				if tc.recorded {
					u.Status.NodeMaintenance.Nodes[0].Migration = &v1alpha1.TalosNodeMaintenanceMigration{
						Namespace: "devbox", Name: m.GetName(), VMIName: "devbox", UID: m.GetUID(),
					}
				}
			})
			// KubeVirt finishes the migration while the controller is down.
			sim.vmim = m.GetUID()
			_ = unstructured.SetNestedField(m.Object, "Succeeded", "status", "phase")
			if err := e.fc.Update(context.Background(), m); err != nil {
				t.Fatal(err)
			}
			if tc.moved {
				sim.moveVMI(true)
			}
			e.reconcile()
			u := e.get()
			if migs := e.migrations(); len(migs) != 1 {
				t.Fatalf("migrations = %d", len(migs))
			}
			if tc.moved {
				if u.Status.Phase != v1alpha1.TalosUpgradePhaseSucceeded {
					t.Fatalf("phase=%s message=%q", u.Status.Phase, u.Status.Message)
				}
				return
			}
			if u.Status.Phase != v1alpha1.TalosUpgradePhaseFailed || nmStep(u) != v1alpha1.TalosNodeMaintenanceStepMigrateVMIs || e.node("cp-1").Spec.Unschedulable {
				t.Fatalf("phase=%s step=%s message=%q", u.Status.Phase, nmStep(u), u.Status.Message)
			}
		})
	}
}

func TestNodeMaintenanceDrainRetriesBlockedEvictions(t *testing.T) {
	e := newNMEnv(t, nmOpts{extraObjs: workloadObjs()})
	blocked := 3
	e.evict = func(p *corev1.Pod) error {
		if p.Name == "web-0" && blocked > 0 {
			blocked--
			return apierrors.NewTooManyRequests("Cannot evict pod as it would violate the pod's disruption budget.", 0)
		}
		return nil
	}
	e.reconcile()
	u := e.get()
	if u.Status.Phase != v1alpha1.TalosUpgradePhaseSucceeded {
		t.Fatalf("phase=%s message=%q", u.Status.Phase, u.Status.Message)
	}
	n := 0
	for _, w := range e.recorded() {
		if w == "evict apps/web-0" {
			n++
		}
	}
	if n != 4 {
		t.Fatalf("web-0 evictions = %d, want 4 (%v)", n, e.recorded())
	}
}

// A lost eviction response retries with the same UID precondition; once the
// Pod is gone or replaced, nothing more is sent for it.
func TestNodeMaintenanceDrainLostEvictionResponse(t *testing.T) {
	e := newNMEnv(t, nmOpts{extraObjs: []client.Object{ownedPod("apps", "web-0", "cp-1", "ReplicaSet")}})
	lost := true
	e.evict = func(p *corev1.Pod) error {
		if lost {
			lost = false
			// The eviction lands, but the response is lost.
			if err := e.fc.Delete(context.Background(), p); err != nil {
				t.Fatal(err)
			}
			return apierrors.NewTimeoutError("request timed out", 1)
		}
		return nil
	}
	e.reconcile()
	if u := e.get(); u.Status.Phase != v1alpha1.TalosUpgradePhaseSucceeded {
		t.Fatalf("phase=%s message=%q", u.Status.Phase, u.Status.Message)
	}
	if got := e.recorded(); !slices.Equal(got, []string{"patch cp-1", "evict apps/web-0", "patch cp-1"}) {
		t.Fatalf("writes = %v", got)
	}
}

func TestNodeMaintenanceDrainTimeoutLeavesNodeCordoned(t *testing.T) {
	e := newNMEnv(t, nmOpts{extraObjs: workloadObjs()})
	e.evict = func(p *corev1.Pod) error {
		if p.Name == "web-0" {
			e.advance(time.Minute)
			return apierrors.NewTooManyRequests("Cannot evict pod as it would violate the pod's disruption budget.", 0)
		}
		return nil
	}
	e.reconcile()
	u := e.get()
	if u.Status.Phase != v1alpha1.TalosUpgradePhaseFailed || nmStep(u) != v1alpha1.TalosNodeMaintenanceStepDrain ||
		!strings.Contains(u.Status.Message, "drain did not finish within 15m0s") || !strings.Contains(u.Status.Message, "apps/web-0") {
		t.Fatalf("phase=%s step=%s message=%q", u.Status.Phase, nmStep(u), u.Status.Message)
	}
	if n := e.node("cp-1"); !n.Spec.Unschedulable || n.Annotations[v1alpha1.TalosMaintenanceCordonAnnotation] != string(e.tu.UID) {
		t.Fatalf("node = %+v", n)
	}
	if talos.HasActiveFence(u) || len(e.cluster.events) != 0 {
		t.Fatalf("fence=%v events=%v", talos.HasActiveFence(u), e.cluster.events)
	}
	if !strings.Contains(u.Status.Message, "uncordon it by hand") {
		t.Fatalf("message lacks recovery: %q", u.Status.Message)
	}
}

func TestNodeMaintenanceWindowTimeout(t *testing.T) {
	e := newNMEnv(t, nmOpts{})
	e.preds[v1alpha1.TalosMaintenanceWindow] = func() *v1alpha1.TalosMaintenancePredicate {
		e.advance(time.Minute)
		return failingPredicate(v1alpha1.TalosMaintenanceWindow, "ceph-pgs")
	}
	e.reconcile()
	u := e.get()
	if u.Status.Phase != v1alpha1.TalosUpgradePhaseFailed || nmStep(u) != v1alpha1.TalosNodeMaintenanceStepWindow ||
		!strings.Contains(u.Status.Message, "Window did not pass within 10m0s") {
		t.Fatalf("phase=%s step=%s message=%q", u.Status.Phase, nmStep(u), u.Status.Message)
	}
	if n := e.node("cp-1"); !n.Spec.Unschedulable || len(e.cluster.events) != 0 {
		t.Fatalf("unschedulable=%v events=%v", n.Spec.Unschedulable, e.cluster.events)
	}
	if st := u.Status.NodeMaintenance.Nodes[0]; st.LastGate == nil || st.LastGate.Predicate != v1alpha1.TalosMaintenanceWindow || !slices.Contains(st.LastGate.Failing, "ceph-pgs") {
		t.Fatalf("last gate = %+v", st.LastGate)
	}
}

// An evictable Pod that lands on the cordoned node after the drain sends the
// run back to Drain before the dispatch, a bounded number of times.
func TestNodeMaintenanceDispatchBouncesToDrain(t *testing.T) {
	// Pods land at every Window evaluation, the Window step's and Dispatch's,
	// so each Dispatch -> Drain round trip takes two landings.
	for _, landings := range []int{1, 2 * (maxDispatchBounces + 1)} {
		t.Run(fmt.Sprint(landings), func(t *testing.T) {
			e := newNMEnv(t, nmOpts{})
			left := landings
			e.preds[v1alpha1.TalosMaintenanceWindow] = func() *v1alpha1.TalosMaintenancePredicate {
				if left > 0 {
					left--
					p := ownedPod("apps", fmt.Sprintf("late-%d", left), "cp-1", "ReplicaSet")
					if err := e.fc.Create(context.Background(), p); err != nil {
						t.Fatal(err)
					}
				}
				return passingPredicate(v1alpha1.TalosMaintenanceWindow)
			}
			e.reconcile()
			u := e.get()
			if landings <= maxDispatchBounces {
				if u.Status.Phase != v1alpha1.TalosUpgradePhaseSucceeded || len(e.cluster.events) != 1 {
					t.Fatalf("phase=%s message=%q events=%v", u.Status.Phase, u.Status.Message, e.cluster.events)
				}
				return
			}
			if u.Status.Phase != v1alpha1.TalosUpgradePhaseFailed || nmStep(u) != v1alpha1.TalosNodeMaintenanceStepDispatch || len(e.cluster.events) != 0 {
				t.Fatalf("phase=%s step=%s message=%q events=%v", u.Status.Phase, nmStep(u), u.Status.Message, e.cluster.events)
			}
		})
	}
}

// A dispatch whose outcome is unknown holds the fence; only ClearFence
// releases it, and the node stays cordoned.
func TestNodeMaintenanceAmbiguousDispatchHoldsFence(t *testing.T) {
	e := newNMEnv(t, nmOpts{})
	e.cluster.rebootHook = func(context.Context, string, v1alpha1.TalosRebootMode) error {
		return errors.New("connection reset by peer")
	}
	e.cluster.skipBootRotate["10.0.0.1:50000"] = true
	e.reconcile()
	u := e.get()
	if u.Status.Phase != v1alpha1.TalosUpgradePhaseFailed || nmStep(u) != v1alpha1.TalosNodeMaintenanceStepDispatch {
		t.Fatalf("phase=%s step=%s message=%q", u.Status.Phase, nmStep(u), u.Status.Message)
	}
	if !talos.HasActiveFence(u) || !slices.Equal(u.Finalizers, []string{MaintenanceFinalizer}) {
		t.Fatalf("fence=%v finalizers=%v", talos.HasActiveFence(u), u.Finalizers)
	}
	if !talos.IsFenceTargetEligible(u) {
		t.Fatal("the fenced run is not a ClearFence target")
	}
	if n := e.node("cp-1"); !n.Spec.Unschedulable {
		t.Fatal("node uncordoned after an ambiguous dispatch")
	}
	if !strings.Contains(u.Status.Message, "approve a ClearFence first") {
		t.Fatalf("message lacks recovery: %q", u.Status.Message)
	}
}

// The uncordon re-reads the Node when its patch loses a race.
func TestNodeMaintenanceUncordonConflictRereads(t *testing.T) {
	e := newNMEnv(t, nmOpts{})
	raced := false
	e.preds[v1alpha1.TalosMaintenanceSafeToUncordon] = func() *v1alpha1.TalosMaintenancePredicate {
		if !raced {
			raced = true
			// Another writer changes the Node after the run read it.
			n := e.node("cp-1")
			n.Labels = map[string]string{"touched": "yes"}
			defer func() {
				if err := e.fc.Update(context.Background(), n); err != nil {
					t.Error(err)
				}
			}()
		}
		return passingPredicate(v1alpha1.TalosMaintenanceSafeToUncordon)
	}
	e.reconcile()
	if u := e.get(); u.Status.Phase != v1alpha1.TalosUpgradePhaseSucceeded {
		t.Fatalf("phase=%s message=%q", u.Status.Phase, u.Status.Message)
	}
	if n := e.node("cp-1"); n.Spec.Unschedulable || n.Labels["touched"] != "yes" {
		t.Fatalf("node = %+v", n)
	}
}

// At Step 7 with less than 10m15s of grant left, no token is minted and the
// node stays cordoned.
func TestNodeMaintenanceUncordonNeedsTokenLifetime(t *testing.T) {
	e := newNMEnv(t, nmOpts{})
	preCalls := 0
	e.preds[v1alpha1.TalosMaintenancePreDisruption] = func() *v1alpha1.TalosMaintenancePredicate {
		preCalls++
		if preCalls == 1 {
			e.advance(4 * time.Minute)
		}
		return passingPredicate(v1alpha1.TalosMaintenancePreDisruption)
	}
	e.preds[v1alpha1.TalosMaintenanceWindow] = func() *v1alpha1.TalosMaintenancePredicate {
		e.advance(8 * time.Minute)
		return passingPredicate(v1alpha1.TalosMaintenanceWindow)
	}
	e.preds[v1alpha1.TalosMaintenanceSafeToUncordon] = func() *v1alpha1.TalosMaintenancePredicate {
		e.advance(8 * time.Minute)
		return passingPredicate(v1alpha1.TalosMaintenanceSafeToUncordon)
	}
	e.reconcile()
	u := e.get()
	if u.Status.Phase != v1alpha1.TalosUpgradePhaseFailed || nmStep(u) != v1alpha1.TalosNodeMaintenanceStepUncordon {
		t.Fatalf("phase=%s step=%s message=%q", u.Status.Phase, nmStep(u), u.Status.Message)
	}
	// Only the cordon minted: there was nothing to evict.
	if e.minter.count() != 1 {
		t.Fatalf("mints = %d", e.minter.count())
	}
	if n := e.node("cp-1"); !n.Spec.Unschedulable {
		t.Fatal("uncordoned without a token")
	}
	if !strings.Contains(u.Status.Message, "verify its health") || !strings.Contains(u.Status.Message, "uncordon it by hand") {
		t.Fatalf("message = %q", u.Status.Message)
	}
}

// Without a Kubernetes REST config for PR 4's drain writer, a run stops before
// its first Kubernetes write.
func TestNodeMaintenanceWithoutDrainIdentityStops(t *testing.T) {
	e := newNMEnv(t, nmOpts{})
	e.rec.drainWriterHook = nil
	e.reconcile()
	u := e.get()
	if u.Status.Phase != v1alpha1.TalosUpgradePhaseFailed || nmStep(u) != v1alpha1.TalosNodeMaintenanceStepCordon || !strings.Contains(u.Status.Message, "REST config is required") {
		t.Fatalf("phase=%s step=%s message=%q", u.Status.Phase, nmStep(u), u.Status.Message)
	}
	if n := e.node("cp-1"); n.Spec.Unschedulable || len(e.recorded()) != 0 {
		t.Fatalf("node=%+v writes=%v", n.Spec, e.recorded())
	}
}

// Revoking the AccessRequest at any step cancels the run where it is.
func TestNodeMaintenanceRevocationAtEveryStep(t *testing.T) {
	for _, step := range []v1alpha1.TalosMaintenancePredicateName{v1alpha1.TalosMaintenancePreDisruption, v1alpha1.TalosMaintenanceWindow, v1alpha1.TalosMaintenanceSafeToUncordon, v1alpha1.TalosMaintenanceRestored} {
		t.Run(string(step), func(t *testing.T) {
			e := newNMEnv(t, nmOpts{})
			calls := 0
			e.preds[step] = func() *v1alpha1.TalosMaintenancePredicate {
				if calls++; step == v1alpha1.TalosMaintenanceRestored && calls == 1 {
					// Preflight's Restored check, not the Restored step.
					return passingPredicate(step)
				}
				var ar v1alpha1.AccessRequest
				if err := e.fc.Get(context.Background(), client.ObjectKey{Namespace: "jita", Name: "ar-1"}, &ar); err != nil {
					t.Fatal(err)
				}
				ar.Status.Phase = v1alpha1.PhaseRevoked
				if err := e.fc.Status().Update(context.Background(), &ar); err != nil {
					t.Fatal(err)
				}
				if step == v1alpha1.TalosMaintenancePreDisruption {
					// The next step's live check sees the revocation.
					return passingPredicate(step)
				}
				return failingPredicate(step, "waiting")
			}
			e.reconcile()
			u := e.get()
			if u.Status.Phase != v1alpha1.TalosUpgradePhaseCancelled || !strings.Contains(u.Status.Message, "stopped at step") {
				t.Fatalf("phase=%s message=%q", u.Status.Phase, u.Status.Message)
			}
			if step == v1alpha1.TalosMaintenancePreDisruption && (len(e.recorded()) != 0 || e.minter.count() != 0) {
				t.Fatalf("writes=%v", e.recorded())
			}
		})
	}
}

// The provider's Revoke cancels the active run; it ends Cancelled with the
// node as the stop left it.
func TestNodeMaintenanceProviderRevokeCancels(t *testing.T) {
	e := newNMEnv(t, nmOpts{})
	e.preds[v1alpha1.TalosMaintenanceWindow] = func() *v1alpha1.TalosMaintenancePredicate {
		e.rec.Cancel(e.tu.UID, "ar-uid-1")
		return failingPredicate(v1alpha1.TalosMaintenanceWindow, "waiting")
	}
	e.reconcile()
	u := e.get()
	if u.Status.Phase != v1alpha1.TalosUpgradePhaseCancelled || !strings.Contains(u.Status.Message, "stopped at step Window") {
		t.Fatalf("phase=%s message=%q", u.Status.Phase, u.Status.Message)
	}
	if n := e.node("cp-1"); !n.Spec.Unschedulable || len(e.cluster.events) != 0 {
		t.Fatalf("unschedulable=%v events=%v", n.Spec.Unschedulable, e.cluster.events)
	}
}

// Turning the flag off mid-run stops the run with a status-only write at
// its step: the node stays as it is and the fence stays held.
func TestNodeMaintenanceFlagOffMidRun(t *testing.T) {
	e := newNMEnv(t, nmOpts{})
	e.seed(v1alpha1.TalosNodeMaintenanceStepDrain, true, nil)
	e.rec.NodeMaintenance = false
	e.reconcile()
	u := e.get()
	if u.Status.Phase != v1alpha1.TalosUpgradePhaseFailed || !strings.Contains(u.Status.Message, "stopped at step Drain") {
		t.Fatalf("phase=%s message=%q", u.Status.Phase, u.Status.Message)
	}
	if !slices.Equal(u.Finalizers, []string{MaintenanceFinalizer}) || len(e.recorded()) != 0 || e.minter.count() != 0 || len(e.cluster.rolesUsed()) != 0 {
		t.Fatalf("finalizers=%v writes=%v mints=%d roles=%v", u.Finalizers, e.recorded(), e.minter.count(), e.cluster.rolesUsed())
	}
	if n := e.node("cp-1"); !n.Spec.Unschedulable {
		t.Fatal("the stop uncordoned the node")
	}

	// The kill switch is also checked right before the dispatch.
	e = newNMEnv(t, nmOpts{})
	e.preds[v1alpha1.TalosMaintenanceWindow] = func() *v1alpha1.TalosMaintenancePredicate {
		e.rec.NodeMaintenance = false
		return passingPredicate(v1alpha1.TalosMaintenanceWindow)
	}
	e.reconcile()
	if u := e.get(); u.Status.Phase != v1alpha1.TalosUpgradePhaseFailed || len(e.cluster.events) != 0 || !strings.Contains(u.Status.Message, msgNodeMaintenanceDisabled) {
		t.Fatalf("phase=%s message=%q events=%v", u.Status.Phase, u.Status.Message, e.cluster.events)
	}
}

// A verified boot is not success: the run is durable only at Done.
func TestNodeMaintenanceBootAloneIsNotDurable(t *testing.T) {
	e := newNMEnv(t, nmOpts{})
	e.seed(v1alpha1.TalosNodeMaintenanceStepSafeToUncordon, true, func(u *v1alpha1.TalosUpgrade) {
		at := metav1.NewTime(time.Date(2026, 12, 12, 11, 59, 0, 0, time.UTC))
		u.Status.Nodes[0].DispatchedAt = &at
		u.Status.Nodes[0].Phase = v1alpha1.TalosNodePhaseSucceeded
	})
	if talos.HasDurableSuccess(e.get()) {
		t.Fatal("a booted node counts as durable success before Done")
	}
}

// A peer node with unhealthy Talos services fails Restored.
func TestNodeMaintenancePeerUnhealthyFailsRestored(t *testing.T) {
	e := newNMEnv(t, nmOpts{})
	calls := 0
	e.preds[v1alpha1.TalosMaintenanceRestored] = func() *v1alpha1.TalosMaintenancePredicate {
		// The first evaluation is preflight's; the peer fails after the
		// disruption.
		if calls++; calls == 1 {
			return passingPredicate(v1alpha1.TalosMaintenanceRestored)
		}
		e.advance(time.Minute)
		e.cluster.mu.Lock()
		e.cluster.serviceErr["10.0.0.2:50000"] = errors.New("service etcd is not healthy")
		e.cluster.mu.Unlock()
		return passingPredicate(v1alpha1.TalosMaintenanceRestored)
	}
	e.reconcile()
	u := e.get()
	if u.Status.Phase != v1alpha1.TalosUpgradePhaseFailed || nmStep(u) != v1alpha1.TalosNodeMaintenanceStepRestored ||
		!strings.Contains(u.Status.Message, "peer-talos-services") || !strings.Contains(u.Status.Message, "cp-2") {
		t.Fatalf("phase=%s step=%s message=%q", u.Status.Phase, nmStep(u), u.Status.Message)
	}
	if !strings.Contains(u.Status.Message, "recovery is unverified") {
		t.Fatalf("message = %q", u.Status.Message)
	}
}

// Plain disruptions wait while any Node carries a marker, but a
// NodeMaintenance health check accepts its own marker on its own Node only.
func TestNodeMaintenanceOwnMarkerOnlyOnTarget(t *testing.T) {
	own := &v1alpha1.TalosUpgrade{ObjectMeta: metav1.ObjectMeta{UID: "uid-run"}, Spec: v1alpha1.TalosUpgradeSpec{Operation: v1alpha1.TalosOperationNodeMaintenance, Nodes: []string{"cp-1"}}}
	own.Status.NodeMaintenance = &v1alpha1.TalosNodeMaintenanceStatus{Nodes: []v1alpha1.TalosNodeMaintenanceNodeStatus{{Name: "cp-1", KubeNodeName: "cp-1", KubeNodeUID: "node-uid-cp-1"}}}
	mark := func(name, uid string) corev1.Node {
		n := nmNodeObj(name, "10.0.0.9")
		if name != "cp-1" {
			n.UID = "node-uid-other"
		}
		n.Annotations = map[string]string{v1alpha1.TalosMaintenanceCordonAnnotation: uid}
		return *n
	}
	if err := checkCordonMarkers(context.Background(), own, []corev1.Node{mark("cp-1", "uid-run")}); err != nil {
		t.Fatalf("own marker on the target: %v", err)
	}
	if err := checkCordonMarkers(context.Background(), own, []corev1.Node{mark("cp-2", "uid-run")}); err == nil {
		t.Fatal("own marker on another node passed")
	}
	if err := checkCordonMarkers(context.Background(), own, []corev1.Node{mark("cp-1", "uid-other")}); err == nil {
		t.Fatal("a foreign marker on the target passed")
	}
	reboot := &v1alpha1.TalosUpgrade{ObjectMeta: metav1.ObjectMeta{UID: "uid-run"}, Spec: v1alpha1.TalosUpgradeSpec{Operation: v1alpha1.TalosOperationReboot}}
	if err := checkCordonMarkers(context.Background(), reboot, []corev1.Node{mark("cp-1", "uid-run")}); err == nil {
		t.Fatal("a Reboot passed a marker")
	}
}

func TestJudgePredicate(t *testing.T) {
	manual := func(name string) v1alpha1.TalosMaintenanceGate {
		return v1alpha1.TalosMaintenanceGate{Name: name, Blocking: true, Result: v1alpha1.TalosGateUnknown, Manual: true}
	}
	for name, tc := range map[string]struct {
		pred    *v1alpha1.TalosMaintenancePredicate
		expired bool
		boot    bool
		pass    bool
	}{
		"nil":                       {pred: nil},
		"zero gates":                {pred: &v1alpha1.TalosMaintenancePredicate{Name: v1alpha1.TalosMaintenanceWindow}},
		"all pass":                  {pred: passingPredicate(v1alpha1.TalosMaintenanceWindow), pass: true},
		"advisory fail":             {pred: &v1alpha1.TalosMaintenancePredicate{Name: v1alpha1.TalosMaintenanceWindow, Gates: []v1alpha1.TalosMaintenanceGate{{Name: "x", Result: v1alpha1.TalosGateFail}}}, pass: true},
		"allowlisted manual":        {pred: &v1alpha1.TalosMaintenancePredicate{Name: v1alpha1.TalosMaintenanceWindow, Gates: []v1alpha1.TalosMaintenanceGate{manual("rgw-data-path")}}, pass: true},
		"manual in wrong predicate": {pred: &v1alpha1.TalosMaintenancePredicate{Name: v1alpha1.TalosMaintenanceRestored, Gates: []v1alpha1.TalosMaintenanceGate{manual("ceph-noout-scope")}}},
		"unconfigured":              {pred: &v1alpha1.TalosMaintenancePredicate{Name: v1alpha1.TalosMaintenancePreDisruption, Gates: []v1alpha1.TalosMaintenanceGate{manual("prometheus-unconfigured")}}},
		"allowlisted but not manual": {pred: &v1alpha1.TalosMaintenancePredicate{Name: v1alpha1.TalosMaintenanceWindow, Gates: []v1alpha1.TalosMaintenanceGate{
			{Name: "rgw-data-path", Blocking: true, Result: v1alpha1.TalosGateUnknown}}}},
		"boot proof without boot": {pred: passingPredicate(v1alpha1.TalosMaintenanceSafeToUncordon)},
		"boot proof with boot":    {pred: passingPredicate(v1alpha1.TalosMaintenanceSafeToUncordon), boot: true, pass: true},
		"boot proof elsewhere":    {pred: &v1alpha1.TalosMaintenancePredicate{Name: v1alpha1.TalosMaintenanceRestored, Gates: []v1alpha1.TalosMaintenanceGate{manual(gateBootProof)}}, boot: true},
		"expired":                 {pred: passingPredicate(v1alpha1.TalosMaintenanceWindow), expired: true},
		// ObservedSubsetPassed never counts.
		"observed subset": {pred: &v1alpha1.TalosMaintenancePredicate{Name: v1alpha1.TalosMaintenanceWindow, ObservedSubsetPassed: true, Gates: []v1alpha1.TalosMaintenanceGate{manual("ceph-pgs")}}},
	} {
		got := judgePredicate(tc.pred, tc.expired, tc.boot)
		if got.passed != tc.pass {
			t.Errorf("%s: passed=%v (%+v)", name, got.passed, got)
		}
		if name == "zero gates" && !slices.Contains(got.failing, "predicate-empty") {
			t.Errorf("zero gates: failing=%v, want predicate-empty", got.failing)
		}
	}
}

// The drain inner eviction loop enforces drainTimeout and grant expiry between
// Pods, and Restored enforces restoreTimeout on an in-flight peer health RPC.
func TestNodeMaintenanceInFlightDeadlines(t *testing.T) {
	t.Run("drain inner loop stops at drainTimeout", func(t *testing.T) {
		pods := []client.Object{
			ownedPod("apps", "a-0", "cp-1", "ReplicaSet"),
			ownedPod("apps", "b-0", "cp-1", "ReplicaSet"),
			ownedPod("apps", "c-0", "cp-1", "ReplicaSet"),
		}
		e := newNMEnv(t, nmOpts{extraObjs: pods})
		var evicted []string
		e.evict = func(p *corev1.Pod) error {
			evicted = append(evicted, p.Name)
			e.advance(10 * time.Minute)
			return apierrors.NewTooManyRequests("pdb", 0)
		}
		e.reconcile()
		u := e.get()
		if u.Status.Phase != v1alpha1.TalosUpgradePhaseFailed || nmStep(u) != v1alpha1.TalosNodeMaintenanceStepDrain ||
			!strings.Contains(u.Status.Message, "drain did not finish within 15m0s") {
			t.Fatalf("phase=%s step=%s message=%q", u.Status.Phase, nmStep(u), u.Status.Message)
		}
		if slices.Contains(evicted, "c-0") {
			t.Fatalf("inner loop overran drainTimeout and evicted c-0: %v", evicted)
		}
	})

	t.Run("drain inner loop stops at grant expiry", func(t *testing.T) {
		pods := []client.Object{
			ownedPod("apps", "a-0", "cp-1", "ReplicaSet"),
			ownedPod("apps", "b-0", "cp-1", "ReplicaSet"),
		}
		e := newNMEnv(t, nmOpts{extraObjs: pods})
		var evicted []string
		e.evict = func(p *corev1.Pod) error {
			evicted = append(evicted, p.Name)
			e.advance(35 * time.Minute)
			return apierrors.NewTooManyRequests("pdb", 0)
		}
		e.reconcile()
		u := e.get()
		if u.Status.Phase != v1alpha1.TalosUpgradePhaseCancelled {
			t.Fatalf("phase=%s message=%q", u.Status.Phase, u.Status.Message)
		}
		if slices.Contains(evicted, "b-0") {
			t.Fatalf("inner loop overran grant expiry and evicted b-0: %v", evicted)
		}
	})

	t.Run("Restored bounds hanging peer ServicesHealthy to restoreTimeout", func(t *testing.T) {
		cfg := nmRunGrantCfg()
		cfg["nodeMaintenance"].(map[string]any)["restoreTimeout"] = "1m"
		e := newNMEnv(t, nmOpts{grantCfg: cfg})
		// Leave 1s on restoreTimeout while 30m remains on the grant so a
		// blackholed peer RPC must be canceled at restoreTimeout (metav1.Time
		// has 1s precision).
		e.seed(v1alpha1.TalosNodeMaintenanceStepRestored, false, func(u *v1alpha1.TalosUpgrade) {
			at := metav1.NewTime(e.clock().Add(-59 * time.Second))
			u.Status.NodeMaintenance.Nodes[0].StepStartedAt = &at
			u.Status.Nodes[0].Phase = v1alpha1.TalosNodePhaseSucceeded
			u.Status.Nodes[0].DispatchedAt = &at
		})
		e.cluster.servicesHealthyHook = func(ctx context.Context, endpoint string) error {
			<-ctx.Done()
			return ctx.Err()
		}
		start := time.Now()
		e.reconcile()
		if elapsed := time.Since(start); elapsed > 5*time.Second {
			t.Fatalf("peer ServicesHealthy hung for %s past restoreTimeout", elapsed)
		}
		u := e.get()
		if u.Status.Phase != v1alpha1.TalosUpgradePhaseFailed || nmStep(u) != v1alpha1.TalosNodeMaintenanceStepRestored ||
			!strings.Contains(u.Status.Message, "peer-talos-services") {
			t.Fatalf("phase=%s step=%s message=%q", u.Status.Phase, nmStep(u), u.Status.Message)
		}
	})
}

// Provider-on-target is rechecked before Cordon, Drain, and Dispatch.
func TestNodeMaintenanceProviderRecheckedBeforeCordonDrainDispatch(t *testing.T) {
	moveProviderToTarget := func(e *nmEnv) {
		var p corev1.Pod
		if err := e.fc.Get(context.Background(), client.ObjectKey{Namespace: "jita-system", Name: "jita-talos-provider-0"}, &p); err != nil {
			t.Fatal(err)
		}
		p.Spec.NodeName = "cp-1"
		if err := e.fc.Update(context.Background(), &p); err != nil {
			t.Fatal(err)
		}
	}
	for _, tc := range []struct {
		name     string
		step     v1alpha1.TalosNodeMaintenanceStep
		cordoned bool
	}{
		{"Cordon", v1alpha1.TalosNodeMaintenanceStepCordon, false},
		{"Drain", v1alpha1.TalosNodeMaintenanceStepDrain, true},
		{"Dispatch", v1alpha1.TalosNodeMaintenanceStepDispatch, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e := newNMEnv(t, nmOpts{extraObjs: []client.Object{ownedPod("apps", "web-0", "cp-1", "ReplicaSet")}})
			e.seed(tc.step, tc.cordoned, nil)
			moveProviderToTarget(e)
			e.reconcile()
			u := e.get()
			if u.Status.Phase != v1alpha1.TalosUpgradePhaseFailed || nmStep(u) != tc.step ||
				!strings.Contains(u.Status.Message, "refuses the provider's own node") {
				t.Fatalf("phase=%s step=%s message=%q", u.Status.Phase, nmStep(u), u.Status.Message)
			}
			if len(e.recorded()) != 0 {
				t.Fatalf("step %s made writes with provider on target: %v", tc.step, e.recorded())
			}
			if len(e.cluster.events) != 0 {
				t.Fatalf("step %s dispatched Talos RPC with provider on target: %v", tc.step, e.cluster.events)
			}
		})
	}
}

// Resuming MigrateVMIs adopts a run-labeled in-flight VMIM even when KubeVirt
// has already moved vmi.status.nodeName off the target node, and stops if a
// finished run-labeled VMIM failed.
func TestNodeMaintenanceResumeAdoptsInFlightMigrationOffNode(t *testing.T) {
	t.Run("in-flight VMIM adopted after VMI moved off node", func(t *testing.T) {
		vmi := vmiObj("devbox", "devbox", "cp-2", func(o map[string]any) {
			o["metadata"].(map[string]any)["labels"] = map[string]any{"kubevirt.io/nodeName": "cp-2"}
			o["status"].(map[string]any)["conditions"] = []any{
				map[string]any{"type": "Ready", "status": "True"},
				map[string]any{"type": "LiveMigratable", "status": "True"},
				map[string]any{"type": "AgentConnected", "status": "False"},
			}
		})
		e := newNMEnv(t, nmOpts{extraObjs: []client.Object{vmi}})
		e.seed(v1alpha1.TalosNodeMaintenanceStepMigrateVMIs, false, nil)
		mig := newMigration(e.tu, "devbox", "devbox")
		mig.SetName("jita-maint-migrate-offnode")
		mig.SetUID("uid-mig-offnode")
		_ = unstructured.SetNestedField(mig.Object, "Running", "status", "phase")
		if err := e.fc.Create(context.Background(), mig); err != nil {
			t.Fatal(err)
		}
		// Finish the migration and mark AgentConnected=True on the 2nd poll.
		polls := 0
		origClient := e.rec.APIReader
		e.rec.APIReader = &vmiPollReader{Reader: origClient, onGet: func(obj client.Object) {
			if obj.GetObjectKind().GroupVersionKind().Kind != "VirtualMachineInstanceMigration" {
				return
			}
			polls++
			if polls == 2 {
				var m unstructured.Unstructured
				m.SetGroupVersionKind(gvkVMIM)
				_ = e.fc.Get(context.Background(), client.ObjectKey{Namespace: "devbox", Name: "jita-maint-migrate-offnode"}, &m)
				_ = unstructured.SetNestedField(m.Object, "Succeeded", "status", "phase")
				_ = e.fc.Update(context.Background(), &m)
				var v unstructured.Unstructured
				v.SetGroupVersionKind(gvkVMI)
				_ = e.fc.Get(context.Background(), client.ObjectKey{Namespace: "devbox", Name: "devbox"}, &v)
				_ = unstructured.SetNestedField(v.Object, map[string]any{"migrationUid": "uid-mig-offnode", "completed": true, "failed": false}, "status", "migrationState")
				_ = unstructured.SetNestedSlice(v.Object, []any{
					map[string]any{"type": "Ready", "status": "True"},
					map[string]any{"type": "LiveMigratable", "status": "True"},
					map[string]any{"type": "AgentConnected", "status": "True"},
				}, "status", "conditions")
				_ = e.fc.Update(context.Background(), &v)
			}
		}}
		e.reconcile()
		u := e.get()
		if u.Status.Phase != v1alpha1.TalosUpgradePhaseSucceeded {
			t.Fatalf("phase=%s message=%q", u.Status.Phase, u.Status.Message)
		}
		if polls < 2 {
			t.Fatalf("expected MigrateVMIs to adopt and poll the in-flight VMIM, got %d polls", polls)
		}
		for _, w := range e.recorded() {
			if strings.HasPrefix(w, "create VirtualMachineInstanceMigration") {
				t.Fatalf("created a duplicate migration: %v", e.recorded())
			}
		}
	})

	t.Run("finished Failed VMIM stops even when VMI is off node", func(t *testing.T) {
		vmi := vmiObj("devbox", "devbox", "cp-2", nil)
		e := newNMEnv(t, nmOpts{extraObjs: []client.Object{vmi}})
		e.seed(v1alpha1.TalosNodeMaintenanceStepMigrateVMIs, false, nil)
		mig := newMigration(e.tu, "devbox", "devbox")
		mig.SetName("jita-maint-migrate-failed")
		mig.SetUID("uid-mig-failed")
		_ = unstructured.SetNestedField(mig.Object, "Failed", "status", "phase")
		if err := e.fc.Create(context.Background(), mig); err != nil {
			t.Fatal(err)
		}
		e.reconcile()
		u := e.get()
		if u.Status.Phase != v1alpha1.TalosUpgradePhaseFailed || nmStep(u) != v1alpha1.TalosNodeMaintenanceStepMigrateVMIs {
			t.Fatalf("phase=%s step=%s message=%q", u.Status.Phase, nmStep(u), u.Status.Message)
		}
		if e.node("cp-1").Spec.Unschedulable {
			t.Fatal("cordoned node after a failed migration")
		}
	})
}

type vmiPollReader struct {
	client.Reader
	onGet func(client.Object)
}

func (r *vmiPollReader) Get(ctx context.Context, key client.ObjectKey, obj client.Object, opts ...client.GetOption) error {
	if r.onGet != nil {
		r.onGet(obj)
	}
	return r.Reader.Get(ctx, key, obj, opts...)
}

// Stop recovery guidance comes first so a long gate detail cannot push it past
// the 512-byte status.message limit.
func TestNodeMaintenanceStopRecoverySurvivesTruncation(t *testing.T) {
	e := newNMEnv(t, nmOpts{})
	e.preds[v1alpha1.TalosMaintenanceWindow] = func() *v1alpha1.TalosMaintenancePredicate {
		e.advance(11 * time.Minute)
		return &v1alpha1.TalosMaintenancePredicate{
			Name: v1alpha1.TalosMaintenanceWindow,
			Gates: []v1alpha1.TalosMaintenanceGate{{
				Name: "ceph-pgs", Blocking: true, Result: v1alpha1.TalosGateFail,
				Message: strings.Repeat("x", 600),
			}},
		}
	}
	e.reconcile()
	u := e.get()
	if u.Status.Phase != v1alpha1.TalosUpgradePhaseFailed || nmStep(u) != v1alpha1.TalosNodeMaintenanceStepWindow {
		t.Fatalf("phase=%s step=%s message=%q", u.Status.Phase, nmStep(u), u.Status.Message)
	}
	if len(u.Status.Message) > maxStatusSummaryBytes {
		t.Fatalf("status.message length %d > %d", len(u.Status.Message), maxStatusSummaryBytes)
	}
	if !strings.Contains(u.Status.Message, "uncordon it by hand") {
		t.Fatalf("recovery text was truncated from status.message: %q", u.Status.Message)
	}
}

// When Uncordon finds the node already schedulable with the run's marker still
// attached, the recovery text tells the operator to remove the marker rather
// than claiming the node is still cordoned.
func TestNodeMaintenanceUncordonAlreadySchedulableRecovery(t *testing.T) {
	e := newNMEnv(t, nmOpts{})
	e.seed(v1alpha1.TalosNodeMaintenanceStepUncordon, false, func(u *v1alpha1.TalosUpgrade) {
		at := metav1.NewTime(e.clock())
		u.Status.Nodes[0].Phase = v1alpha1.TalosNodePhaseSucceeded
		u.Status.Nodes[0].DispatchedAt = &at
	})
	n := e.node("cp-1")
	n.Spec.Unschedulable = false
	n.Annotations = map[string]string{v1alpha1.TalosMaintenanceCordonAnnotation: string(e.tu.UID)}
	if err := e.fc.Update(context.Background(), n); err != nil {
		t.Fatal(err)
	}
	e.reconcile()
	u := e.get()
	if u.Status.Phase != v1alpha1.TalosUpgradePhaseFailed || nmStep(u) != v1alpha1.TalosNodeMaintenanceStepUncordon {
		t.Fatalf("phase=%s step=%s message=%q", u.Status.Phase, nmStep(u), u.Status.Message)
	}
	if !strings.Contains(u.Status.Message, "already schedulable") || !strings.Contains(u.Status.Message, v1alpha1.TalosMaintenanceCordonAnnotation) {
		t.Fatalf("message lacks accurate recovery: %q", u.Status.Message)
	}
	if strings.Contains(u.Status.Message, "still cordoned") {
		t.Fatalf("message falsely claims node is still cordoned: %q", u.Status.Message)
	}
}

// A parent context cancellation during Restored's checkPeerServices returns
// without writing a spurious failing-gate status update.
func TestNodeMaintenanceRestoredPeerCancelWritesNothing(t *testing.T) {
	e := newNMEnv(t, nmOpts{})
	e.seed(v1alpha1.TalosNodeMaintenanceStepRestored, false, func(u *v1alpha1.TalosUpgrade) {
		at := metav1.NewTime(e.clock())
		u.Status.Nodes[0].Phase = v1alpha1.TalosNodePhaseSucceeded
		u.Status.Nodes[0].DispatchedAt = &at
	})
	beforeMsg := e.get().Status.NodeMaintenance.Nodes[0].Message
	ctx, cancel := context.WithCancel(context.Background())
	e.cluster.servicesHealthyHook = func(_ context.Context, _ string) error {
		cancel()
		return context.Canceled
	}
	_, _ = e.rec.Reconcile(ctx, ctrl.Request{NamespacedName: client.ObjectKeyFromObject(e.tu)})
	u := e.get()
	if u.Status.Phase != v1alpha1.TalosUpgradePhaseRunning {
		t.Fatalf("phase=%s, want Running on shutdown cancel", u.Status.Phase)
	}
	if got := u.Status.NodeMaintenance.Nodes[0].Message; got != beforeMsg {
		t.Fatalf("wrote spurious status message during shutdown cancel: %q (was %q)", got, beforeMsg)
	}
}

// nmCordon and nmUncordon stop immediately on non-precondition patch errors
// and include the underlying error when precondition retries are exhausted.
func TestNodeMaintenancePatchErrorHandling(t *testing.T) {
	t.Run("non-precondition error stops after one attempt", func(t *testing.T) {
		e := newNMEnv(t, nmOpts{})
		e.seed(v1alpha1.TalosNodeMaintenanceStepCordon, false, nil)
		attempts := 0
		e.patch = func(_ client.Object) error {
			attempts++
			return apierrors.NewInternalError(errors.New("apiserver unavailable"))
		}
		e.reconcile()
		u := e.get()
		if u.Status.Phase != v1alpha1.TalosUpgradePhaseFailed || nmStep(u) != v1alpha1.TalosNodeMaintenanceStepCordon {
			t.Fatalf("phase=%s step=%s message=%q", u.Status.Phase, nmStep(u), u.Status.Message)
		}
		if attempts != 1 {
			t.Fatalf("attempts = %d, want 1", attempts)
		}
		// The API server's own text is withheld; its reason and code stay.
		if !strings.Contains(u.Status.Message, "cordon Node cp-1: kubernetes InternalError (500)") || strings.Contains(u.Status.Message, "apiserver unavailable") {
			t.Fatalf("message = %q", u.Status.Message)
		}
	})

	t.Run("repeated conflict retains last error after maxNodePatchAttempts", func(t *testing.T) {
		e := newNMEnv(t, nmOpts{})
		e.seed(v1alpha1.TalosNodeMaintenanceStepUncordon, true, func(u *v1alpha1.TalosUpgrade) {
			at := metav1.NewTime(e.clock())
			u.Status.Nodes[0].Phase = v1alpha1.TalosNodePhaseSucceeded
			u.Status.Nodes[0].DispatchedAt = &at
		})
		attempts := 0
		e.patch = func(_ client.Object) error {
			attempts++
			return apierrors.NewConflict(schema.GroupResource{Resource: "nodes"}, "cp-1", errors.New("rv mismatch"))
		}
		e.reconcile()
		u := e.get()
		if u.Status.Phase != v1alpha1.TalosUpgradePhaseFailed || nmStep(u) != v1alpha1.TalosNodeMaintenanceStepUncordon {
			t.Fatalf("phase=%s step=%s message=%q", u.Status.Phase, nmStep(u), u.Status.Message)
		}
		if attempts != maxNodePatchAttempts {
			t.Fatalf("attempts = %d, want %d", attempts, maxNodePatchAttempts)
		}
		if !strings.Contains(u.Status.Message, "gave up after 5 attempts: kubernetes Conflict (409)") || strings.Contains(u.Status.Message, "rv mismatch") {
			t.Fatalf("message dropped last conflict error or kept its text: %q", u.Status.Message)
		}
	})
}

// A migration target virt-launcher Pod stuck Unschedulable past 2m fast-fails
// MigrateVMIs without waiting for migrationTimeout, leaving the node uncordoned.
func TestNodeMaintenanceMigrationTargetUnschedulableFastFails(t *testing.T) {
	vmi := vmiObj("devbox", "devbox", "cp-1", nil)
	e := newNMEnv(t, nmOpts{extraObjs: []client.Object{vmi}})
	e.onCreate = func(obj client.Object) {
		targetPod := &corev1.Pod{
			ObjectMeta: metav1.ObjectMeta{
				Namespace: "devbox",
				Name:      "virt-launcher-devbox-target",
				Labels:    map[string]string{virtLauncherMigrationLabel: string(obj.GetUID())},
			},
			Status: corev1.PodStatus{
				Conditions: []corev1.PodCondition{{
					Type:               corev1.PodScheduled,
					Status:             corev1.ConditionFalse,
					Reason:             corev1.PodReasonUnschedulable,
					Message:            "0/3 nodes are available: insufficient memory",
					LastTransitionTime: metav1.NewTime(e.clock().Add(-3 * time.Minute)),
				}},
			},
		}
		if err := e.fc.Create(context.Background(), targetPod); err != nil {
			t.Error(err)
		}
	}
	e.reconcile()
	u := e.get()
	if u.Status.Phase != v1alpha1.TalosUpgradePhaseFailed || nmStep(u) != v1alpha1.TalosNodeMaintenanceStepMigrateVMIs {
		t.Fatalf("phase=%s step=%s message=%q", u.Status.Phase, nmStep(u), u.Status.Message)
	}
	// The scheduler's message is remote text: withheld.
	if !strings.Contains(u.Status.Message, "unschedulable") || !strings.Contains(u.Status.Message, redact.Withheld) || strings.Contains(u.Status.Message, "insufficient memory") {
		t.Fatalf("message = %q", u.Status.Message)
	}
	if e.node("cp-1").Spec.Unschedulable {
		t.Fatal("cordoned node after unschedulable migration target")
	}
}

// Round 2 regression tests.

type ctxCapturingMinter struct {
	mu        sync.Mutex
	deadlines []time.Time
	hasDL     []bool
}

func (m *ctxCapturingMinter) MintNodeDrainConfig(ctx context.Context, _, _ time.Time) (*rest.Config, error) {
	dl, ok := ctx.Deadline()
	m.mu.Lock()
	m.deadlines = append(m.deadlines, dl)
	m.hasDL = append(m.hasDL, ok)
	m.mu.Unlock()
	return &rest.Config{Host: "https://fake-drain"}, nil
}

// M1: an empty target VMI list never proves migration; a failed run-owned VMIM
// is never silently retried after restart even when the VMI stays on source.
func TestNodeMaintenanceMigrationProofRequired(t *testing.T) {
	t.Run("VMI disappeared without run-owned VMIM refuses cordon", func(t *testing.T) {
		vmi := vmiObj("devbox", "devbox", "cp-1", nil)
		vmi.SetUID("vmi-uid-1")
		e := newNMEnv(t, nmOpts{extraObjs: []client.Object{vmi}})
		e.seed(v1alpha1.TalosNodeMaintenanceStepMigrateVMIs, false, func(u *v1alpha1.TalosUpgrade) {
			u.Status.NodeMaintenance.Nodes[0].MigrateVMIs = []v1alpha1.TalosNodeMaintenanceVMI{
				{Namespace: "devbox", Name: "devbox", UID: "vmi-uid-1"},
			}
		})
		if err := e.fc.Delete(context.Background(), vmi); err != nil {
			t.Fatal(err)
		}
		e.reconcile()
		u := e.get()
		if u.Status.Phase != v1alpha1.TalosUpgradePhaseFailed || nmStep(u) != v1alpha1.TalosNodeMaintenanceStepMigrateVMIs {
			t.Fatalf("phase=%s step=%s message=%q", u.Status.Phase, nmStep(u), u.Status.Message)
		}
		if !strings.Contains(u.Status.Message, "disappeared") {
			t.Fatalf("message = %q", u.Status.Message)
		}
		if e.node("cp-1").Spec.Unschedulable {
			t.Fatal("cordoned node after VMI disappeared without migration")
		}
	})

	t.Run("VMI moved externally without run-owned VMIM refuses cordon", func(t *testing.T) {
		vmi := vmiObj("devbox", "devbox", "cp-2", nil)
		vmi.SetUID("vmi-uid-1")
		e := newNMEnv(t, nmOpts{extraObjs: []client.Object{vmi}})
		e.seed(v1alpha1.TalosNodeMaintenanceStepMigrateVMIs, false, func(u *v1alpha1.TalosUpgrade) {
			u.Status.NodeMaintenance.Nodes[0].MigrateVMIs = []v1alpha1.TalosNodeMaintenanceVMI{
				{Namespace: "devbox", Name: "devbox", UID: "vmi-uid-1"},
			}
		})
		e.reconcile()
		u := e.get()
		if u.Status.Phase != v1alpha1.TalosUpgradePhaseFailed || nmStep(u) != v1alpha1.TalosNodeMaintenanceStepMigrateVMIs {
			t.Fatalf("phase=%s step=%s message=%q", u.Status.Phase, nmStep(u), u.Status.Message)
		}
		if !strings.Contains(u.Status.Message, "without a migration of this run") {
			t.Fatalf("message = %q", u.Status.Message)
		}
		if e.node("cp-1").Spec.Unschedulable {
			t.Fatal("cordoned node without run-owned VMIM")
		}
	})

	t.Run("failed run-owned VMIM with VMI still on source is not retried", func(t *testing.T) {
		vmi := vmiObj("devbox", "devbox", "cp-1", nil)
		vmi.SetUID("vmi-uid-1")
		e := newNMEnv(t, nmOpts{extraObjs: []client.Object{vmi}})
		m := newMigration(e.tu, "devbox", "devbox")
		m.SetName("jita-maint-migrate-failed")
		m.SetUID("vmim-failed-uid")
		_ = unstructured.SetNestedField(m.Object, "Failed", "status", "phase")
		if err := e.fc.Create(context.Background(), m); err != nil {
			t.Fatal(err)
		}
		e.seed(v1alpha1.TalosNodeMaintenanceStepMigrateVMIs, false, func(u *v1alpha1.TalosUpgrade) {
			u.Status.NodeMaintenance.Nodes[0].MigrateVMIs = []v1alpha1.TalosNodeMaintenanceVMI{
				{Namespace: "devbox", Name: "devbox", UID: "vmi-uid-1"},
			}
		})
		e.reconcile()
		u := e.get()
		if u.Status.Phase != v1alpha1.TalosUpgradePhaseFailed || nmStep(u) != v1alpha1.TalosNodeMaintenanceStepMigrateVMIs {
			t.Fatalf("phase=%s step=%s message=%q", u.Status.Phase, nmStep(u), u.Status.Message)
		}
		if migs := e.migrations(); len(migs) != 1 {
			t.Fatalf("silently retried failed migration: migrations = %d", len(migs))
		}
		if e.node("cp-1").Spec.Unschedulable {
			t.Fatal("cordoned node after failed run-owned VMIM")
		}
	})
}

// A run creates at most one migration; finding two of its own stops it with
// the node uncordoned.
func TestNodeMaintenanceTwoRunMigrationsStop(t *testing.T) {
	vmi := vmiObj("devbox", "devbox", "cp-2", func(o map[string]any) {
		_ = unstructured.SetNestedMap(o, map[string]any{
			"migrationUid": "vmim-uid-new",
			"completed":    true,
			"failed":       false,
		}, "status", "migrationState")
	})
	vmi.SetUID("vmi-uid-1")
	e := newNMEnv(t, nmOpts{extraObjs: []client.Object{vmi}})
	ts := metav1.NewTime(e.clock())
	for _, spec := range []struct {
		name string
		uid  types.UID
	}{
		{"jita-maint-migrate-zzzzz", "vmim-uid-old"},
		{"jita-maint-migrate-aaaaa", "vmim-uid-new"},
	} {
		m := newMigration(e.tu, "devbox", "devbox")
		m.SetName(spec.name)
		m.SetUID(spec.uid)
		m.SetCreationTimestamp(ts)
		_ = unstructured.SetNestedField(m.Object, "Succeeded", "status", "phase")
		if err := e.fc.Create(context.Background(), m); err != nil {
			t.Fatal(err)
		}
	}
	e.seed(v1alpha1.TalosNodeMaintenanceStepMigrateVMIs, false, func(u *v1alpha1.TalosUpgrade) {
		u.Status.NodeMaintenance.Nodes[0].MigrateVMIs = []v1alpha1.TalosNodeMaintenanceVMI{
			{Namespace: "devbox", Name: "devbox", UID: "vmi-uid-1"},
		}
	})
	e.reconcile()
	u := e.get()
	if u.Status.Phase != v1alpha1.TalosUpgradePhaseFailed || nmStep(u) != v1alpha1.TalosNodeMaintenanceStepMigrateVMIs || !strings.Contains(u.Status.Message, "at most one") {
		t.Fatalf("phase=%s step=%s message=%q", u.Status.Phase, nmStep(u), u.Status.Message)
	}
	if e.node("cp-1").Spec.Unschedulable {
		t.Fatal("cordoned with two migrations of this run")
	}
}

// M2: bound Node UID and cordon are rechecked at VMIM create, per eviction,
// and right before Talos RPC send (clearing the unsent fence).
func TestNodeMaintenanceTargetAndCordonBoundaries(t *testing.T) {
	t.Run("MigrateVMIs refuses replaced Node UID before VMIM create", func(t *testing.T) {
		vmi := vmiObj("devbox", "devbox", "cp-1", nil)
		e := newNMEnv(t, nmOpts{extraObjs: []client.Object{vmi}})
		e.seed(v1alpha1.TalosNodeMaintenanceStepMigrateVMIs, false, nil)
		n := e.node("cp-1")
		n.UID = "node-uid-replaced"
		if err := e.fc.Update(context.Background(), n); err != nil {
			t.Fatal(err)
		}
		e.reconcile()
		u := e.get()
		if u.Status.Phase != v1alpha1.TalosUpgradePhaseFailed || nmStep(u) != v1alpha1.TalosNodeMaintenanceStepMigrateVMIs {
			t.Fatalf("phase=%s step=%s message=%q", u.Status.Phase, nmStep(u), u.Status.Message)
		}
		if migs := e.migrations(); len(migs) != 0 {
			t.Fatalf("created VMIM on replaced Node: %d", len(migs))
		}
	})

	t.Run("Drain rechecks cordon between evictions", func(t *testing.T) {
		pods := []client.Object{
			ownedPod("apps", "a-0", "cp-1", "ReplicaSet"),
			ownedPod("apps", "b-0", "cp-1", "ReplicaSet"),
		}
		e := newNMEnv(t, nmOpts{extraObjs: pods})
		e.seed(v1alpha1.TalosNodeMaintenanceStepDrain, true, nil)
		var evicted []string
		e.evict = func(p *corev1.Pod) error {
			evicted = append(evicted, p.Name)
			if p.Name == "a-0" {
				n := e.node("cp-1")
				n.Spec.Unschedulable = false
				if err := e.fc.Update(context.Background(), n); err != nil {
					t.Error(err)
				}
			}
			return nil
		}
		e.reconcile()
		u := e.get()
		if u.Status.Phase != v1alpha1.TalosUpgradePhaseFailed || nmStep(u) != v1alpha1.TalosNodeMaintenanceStepDrain {
			t.Fatalf("phase=%s step=%s message=%q", u.Status.Phase, nmStep(u), u.Status.Message)
		}
		if slices.Contains(evicted, "b-0") {
			t.Fatalf("evicted b-0 after cordon disappeared: %v", evicted)
		}
	})

	for _, action := range []v1alpha1.TalosNodeMaintenanceAction{
		v1alpha1.TalosNodeMaintenanceReboot,
		v1alpha1.TalosNodeMaintenanceUpgradeOS,
	} {
		t.Run("Dispatch refuses "+string(action)+" RPC if cordon disappears before send", func(t *testing.T) {
			e := newNMEnv(t, nmOpts{action: action})
			e.seed(v1alpha1.TalosNodeMaintenanceStepDispatch, true, func(u *v1alpha1.TalosUpgrade) {
				if action == v1alpha1.TalosNodeMaintenanceUpgradeOS {
					u.Status.Nodes[0].FromVersion = "v1.11.6"
					u.Status.Nodes[0].ToVersion = "v1.12.0"
					u.Status.CurrentVersion = "v1.11.6"
					u.Status.TargetVersion = "v1.12.0"
				}
			})
			e.rec.ClientFactory = &hookClientFactory{
				inner: e.rec.ClientFactory,
				onForRole: func(role string) {
					if role == talos.RoleOperator || role == talos.RoleAdmin {
						n := e.node("cp-1")
						n.Spec.Unschedulable = false
						if err := e.fc.Update(context.Background(), n); err != nil {
							t.Error(err)
						}
					}
				},
			}
			e.reconcile()
			u := e.get()
			if u.Status.Phase != v1alpha1.TalosUpgradePhaseFailed || nmStep(u) != v1alpha1.TalosNodeMaintenanceStepDispatch {
				t.Fatalf("phase=%s step=%s message=%q", u.Status.Phase, nmStep(u), u.Status.Message)
			}
			if len(e.cluster.events) != 0 {
				t.Fatalf("dispatched Talos RPC after cordon vanished: %v", e.cluster.events)
			}
			if talos.HasActiveFence(u) {
				t.Fatal("unsent fence was not cleared")
			}
		})
	}
}

// M3 + DeepSeek L2/L4: whole-step deadlines cover reads/mints, reject late
// results, and adopting a VMIM does not reset StepStartedAt.
func TestNodeMaintenanceWholeStepDeadlines(t *testing.T) {
	t.Run("MigrateVMIs adoption keeps persisted StepStartedAt", func(t *testing.T) {
		vmi := vmiObj("devbox", "devbox", "cp-1", nil)
		e := newNMEnv(t, nmOpts{extraObjs: []client.Object{vmi}})
		m := newMigration(e.tu, "devbox", "devbox")
		m.SetName("jita-maint-migrate-inflight")
		m.SetUID("vmim-inflight")
		_ = unstructured.SetNestedField(m.Object, "Running", "status", "phase")
		if err := e.fc.Create(context.Background(), m); err != nil {
			t.Fatal(err)
		}
		origStart := metav1.NewTime(e.clock().Add(-8 * time.Minute))
		e.seed(v1alpha1.TalosNodeMaintenanceStepMigrateVMIs, false, func(u *v1alpha1.TalosUpgrade) {
			u.Status.NodeMaintenance.Nodes[0].StepStartedAt = &origStart
		})
		// Advance 3m (total 11m > 10m migrationTimeout) during polling.
		e.rec.PollInterval = time.Millisecond
		origClock := e.rec.Clock
		calls := 0
		e.rec.Clock = func() time.Time {
			calls++
			if calls > 10 {
				return origClock().Add(3 * time.Minute)
			}
			return origClock()
		}
		e.reconcile()
		u := e.get()
		if u.Status.Phase != v1alpha1.TalosUpgradePhaseFailed || nmStep(u) != v1alpha1.TalosNodeMaintenanceStepMigrateVMIs {
			t.Fatalf("phase=%s step=%s message=%q", u.Status.Phase, nmStep(u), u.Status.Message)
		}
		if !u.Status.NodeMaintenance.Nodes[0].StepStartedAt.Time.Equal(origStart.Time) {
			t.Fatalf("StepStartedAt was reset on adoption: got %v, want %v", u.Status.NodeMaintenance.Nodes[0].StepStartedAt.Time, origStart.Time)
		}
	})

	t.Run("Drain rejects late empty plan after deadline", func(t *testing.T) {
		pod := ownedPod("apps", "web-0", "cp-1", "ReplicaSet")
		e := newNMEnv(t, nmOpts{extraObjs: []client.Object{pod}})
		e.seed(v1alpha1.TalosNodeMaintenanceStepDrain, true, nil)
		e.evict = func(p *corev1.Pod) error {
			e.advance(16 * time.Minute)
			return e.fc.Delete(context.Background(), p)
		}
		e.reconcile()
		u := e.get()
		if u.Status.Phase != v1alpha1.TalosUpgradePhaseFailed || nmStep(u) != v1alpha1.TalosNodeMaintenanceStepDrain {
			t.Fatalf("drain succeeded past deadline: phase=%s step=%s message=%q", u.Status.Phase, nmStep(u), u.Status.Message)
		}
	})

	t.Run("openDrainWriter receives step-bounded context", func(t *testing.T) {
		pod := ownedPod("apps", "web-0", "cp-1", "ReplicaSet")
		e := newNMEnv(t, nmOpts{extraObjs: []client.Object{pod}})
		capMinter := &ctxCapturingMinter{}
		e.minter.onMint = func(ctx context.Context, now, exp time.Time) error {
			_, err := capMinter.MintNodeDrainConfig(ctx, now, exp)
			return err
		}
		started := metav1.NewTime(e.clock().Add(-14*time.Minute - 50*time.Second))
		e.seed(v1alpha1.TalosNodeMaintenanceStepDrain, true, func(u *v1alpha1.TalosUpgrade) {
			u.Status.NodeMaintenance.Nodes[0].StepStartedAt = &started
		})
		e.reconcile()
		capMinter.mu.Lock()
		nMints := len(capMinter.deadlines)
		var hasDL bool
		var dl time.Time
		if nMints > 0 {
			hasDL, dl = capMinter.hasDL[0], capMinter.deadlines[0]
		}
		capMinter.mu.Unlock()
		if nMints == 0 || !hasDL {
			t.Fatalf("MintNodeDrainConfig received context without deadline (calls=%d)", nMints)
		}
		if rem := time.Until(dl); rem > 15*time.Second {
			t.Fatalf("mint context deadline not bounded to remaining 10s step budget: %s", rem)
		}
	})

	t.Run("Window rejects late passing predicate after deadline", func(t *testing.T) {
		e := newNMEnv(t, nmOpts{})
		e.seed(v1alpha1.TalosNodeMaintenanceStepWindow, true, nil)
		e.preds[v1alpha1.TalosMaintenanceWindow] = func() *v1alpha1.TalosMaintenancePredicate {
			e.advance(11 * time.Minute)
			return passingPredicate(v1alpha1.TalosMaintenanceWindow)
		}
		e.reconcile()
		u := e.get()
		if u.Status.Phase != v1alpha1.TalosUpgradePhaseFailed || nmStep(u) != v1alpha1.TalosNodeMaintenanceStepWindow {
			t.Fatalf("Window passed after deadline: phase=%s step=%s message=%q", u.Status.Phase, nmStep(u), u.Status.Message)
		}
	})
}

// M5: live authorization is verified before every eviction in a drain batch.
func TestNodeMaintenanceDrainReauthorizesPerEviction(t *testing.T) {
	pods := []client.Object{
		ownedPod("apps", "a-0", "cp-1", "ReplicaSet"),
		ownedPod("apps", "b-0", "cp-1", "ReplicaSet"),
	}
	e := newNMEnv(t, nmOpts{extraObjs: pods})
	e.seed(v1alpha1.TalosNodeMaintenanceStepDrain, true, nil)
	var evicted []string
	e.evict = func(p *corev1.Pod) error {
		evicted = append(evicted, p.Name)
		if p.Name == "a-0" {
			// Release the AccessRequest without calling r.Cancel or advancing clock.
			var ar v1alpha1.AccessRequest
			if err := e.fc.Get(context.Background(), client.ObjectKey{Namespace: e.tu.Namespace, Name: e.tu.Status.AccessRequestName}, &ar); err != nil {
				t.Error(err)
				return nil
			}
			ar.Status.Phase = v1alpha1.PhaseReleased
			if err := e.fc.Status().Update(context.Background(), &ar); err != nil {
				t.Error(err)
			}
		}
		return nil
	}
	e.reconcile()
	u := e.get()
	if u.Status.Phase != v1alpha1.TalosUpgradePhaseCancelled {
		t.Fatalf("phase=%s message=%q", u.Status.Phase, u.Status.Message)
	}
	if slices.Contains(evicted, "b-0") {
		t.Fatalf("evicted b-0 after AccessRequest was released: %v", evicted)
	}
}

// M6: cold-resume expiry/release, deletion, and foreign-marker terminal paths
// all lead with step recovery guidance.
func TestNodeMaintenanceTerminalPathsIncludeRecovery(t *testing.T) {
	t.Run("cold resume expired grant at Drain", func(t *testing.T) {
		e := newNMEnv(t, nmOpts{})
		e.seed(v1alpha1.TalosNodeMaintenanceStepDrain, true, nil)
		e.advance(2 * time.Hour)
		e.reconcile()
		u := e.get()
		if u.Status.Phase != v1alpha1.TalosUpgradePhaseCancelled {
			t.Fatalf("phase=%s message=%q", u.Status.Phase, u.Status.Message)
		}
		if !strings.HasPrefix(u.Status.Message, "stopped at step Drain:") ||
			!strings.Contains(u.Status.Message, v1alpha1.TalosMaintenanceCordonAnnotation) {
			t.Fatalf("cold-resume Drain message lacks recovery: %q", u.Status.Message)
		}
	})

	t.Run("cold resume released grant at fenced Dispatch", func(t *testing.T) {
		e := newNMEnv(t, nmOpts{})
		e.seed(v1alpha1.TalosNodeMaintenanceStepDispatch, true, func(u *v1alpha1.TalosUpgrade) {
			at := metav1.NewTime(e.clock())
			u.Status.Nodes[0].Phase = v1alpha1.TalosNodePhaseRebooting
			u.Status.Nodes[0].DispatchedAt = &at
		})
		var ar v1alpha1.AccessRequest
		if err := e.fc.Get(context.Background(), client.ObjectKey{Namespace: e.tu.Namespace, Name: e.tu.Status.AccessRequestName}, &ar); err != nil {
			t.Fatal(err)
		}
		ar.Status.Phase = v1alpha1.PhaseReleased
		if err := e.fc.Status().Update(context.Background(), &ar); err != nil {
			t.Fatal(err)
		}
		e.reconcile()
		u := e.get()
		if u.Status.Phase != v1alpha1.TalosUpgradePhaseCancelled {
			t.Fatalf("phase=%s message=%q", u.Status.Phase, u.Status.Message)
		}
		if !strings.HasPrefix(u.Status.Message, "stopped at step Dispatch:") ||
			!strings.Contains(u.Status.Message, "ClearFence") ||
			!strings.Contains(u.Status.Message, "out-of-band") ||
			!strings.Contains(u.Status.Message, v1alpha1.TalosMaintenanceCordonAnnotation) {
			t.Fatalf("cold-resume Dispatch message lacks recovery: %q", u.Status.Message)
		}
	})

	t.Run("deleting fenced run at Dispatch includes cordon and ClearFence", func(t *testing.T) {
		e := newNMEnv(t, nmOpts{})
		e.seed(v1alpha1.TalosNodeMaintenanceStepDispatch, true, func(u *v1alpha1.TalosUpgrade) {
			at := metav1.NewTime(e.clock())
			u.Status.Nodes[0].Phase = v1alpha1.TalosNodePhaseRebooting
			u.Status.Nodes[0].DispatchedAt = &at
		})
		u := e.get()
		if err := e.fc.Delete(context.Background(), u); err != nil {
			t.Fatal(err)
		}
		e.reconcile()
		u = e.get()
		if u.Status.Phase != v1alpha1.TalosUpgradePhaseCancelled {
			t.Fatalf("phase=%s message=%q", u.Status.Phase, u.Status.Message)
		}
		if !strings.HasPrefix(u.Status.Message, "stopped at step Dispatch:") ||
			!strings.Contains(u.Status.Message, "ClearFence") ||
			!strings.Contains(u.Status.Message, v1alpha1.TalosMaintenanceCordonAnnotation) {
			t.Fatalf("deleting Dispatch message lacks recovery: %q", u.Status.Message)
		}
	})

	t.Run("foreign marker on running NodeMaintenance includes step recovery", func(t *testing.T) {
		e := newNMEnv(t, nmOpts{})
		e.seed(v1alpha1.TalosNodeMaintenanceStepDrain, true, nil)
		n2 := e.node("cp-2")
		n2.Annotations = map[string]string{v1alpha1.TalosMaintenanceCordonAnnotation: "foreign-uid"}
		if err := e.fc.Update(context.Background(), n2); err != nil {
			t.Fatal(err)
		}
		e.reconcile()
		u := e.get()
		if u.Status.Phase != v1alpha1.TalosUpgradePhaseFailed {
			t.Fatalf("phase=%s message=%q", u.Status.Phase, u.Status.Message)
		}
		if !strings.HasPrefix(u.Status.Message, "stopped at step Drain:") ||
			!strings.Contains(u.Status.Message, v1alpha1.TalosMaintenanceCordonAnnotation) {
			t.Fatalf("foreign-marker message lacks recovery: %q", u.Status.Message)
		}
	})
}

// L1 + DeepSeek L1: accurate pre-patch recovery text and read-back after
// ambiguous Node patches.
func TestNodeMaintenanceRecoveryAndPatchReadback(t *testing.T) {
	t.Run("Cordon pre-patch refusal says nothing was cordoned", func(t *testing.T) {
		e := newNMEnv(t, nmOpts{})
		e.rec.drainWriterHook = nil
		e.seed(v1alpha1.TalosNodeMaintenanceStepCordon, false, nil)
		e.reconcile()
		u := e.get()
		if u.Status.Phase != v1alpha1.TalosUpgradePhaseFailed || nmStep(u) != v1alpha1.TalosNodeMaintenanceStepCordon {
			t.Fatalf("phase=%s step=%s message=%q", u.Status.Phase, nmStep(u), u.Status.Message)
		}
		if !strings.Contains(u.Status.Message, "nothing was cordoned or drained") ||
			strings.Contains(u.Status.Message, "partly drained") {
			t.Fatalf("inaccurate Cordon pre-patch recovery: %q", u.Status.Message)
		}
	})

	t.Run("Uncordon lost response that committed advances to Restored", func(t *testing.T) {
		e := newNMEnv(t, nmOpts{})
		e.seed(v1alpha1.TalosNodeMaintenanceStepUncordon, true, func(u *v1alpha1.TalosUpgrade) {
			at := metav1.NewTime(e.clock())
			u.Status.Nodes[0].Phase = v1alpha1.TalosNodePhaseSucceeded
			u.Status.Nodes[0].DispatchedAt = &at
		})
		e.patch = func(_ client.Object) error {
			// Commit the uncordon server-side, then simulate a lost response.
			n := e.node("cp-1")
			n.Spec.Unschedulable = false
			delete(n.Annotations, v1alpha1.TalosMaintenanceCordonAnnotation)
			if err := e.fc.Update(context.Background(), n); err != nil {
				t.Error(err)
			}
			return apierrors.NewInternalError(errors.New("connection reset by peer"))
		}
		e.reconcile()
		u := e.get()
		if u.Status.Phase != v1alpha1.TalosUpgradePhaseSucceeded {
			t.Fatalf("committed uncordon did not advance: phase=%s step=%s message=%q", u.Status.Phase, nmStep(u), u.Status.Message)
		}
	})

	t.Run("Uncordon patch error with unreadable node reports unknown outcome", func(t *testing.T) {
		e := newNMEnv(t, nmOpts{})
		e.seed(v1alpha1.TalosNodeMaintenanceStepUncordon, true, func(u *v1alpha1.TalosUpgrade) {
			at := metav1.NewTime(e.clock())
			u.Status.Nodes[0].Phase = v1alpha1.TalosNodePhaseSucceeded
			u.Status.Nodes[0].DispatchedAt = &at
		})
		e.patch = func(_ client.Object) error {
			n := e.node("cp-1")
			if err := e.fc.Delete(context.Background(), n); err != nil {
				t.Error(err)
			}
			return apierrors.NewInternalError(errors.New("connection reset"))
		}
		e.reconcile()
		u := e.get()
		if u.Status.Phase != v1alpha1.TalosUpgradePhaseFailed || nmStep(u) != v1alpha1.TalosNodeMaintenanceStepUncordon {
			t.Fatalf("phase=%s step=%s message=%q", u.Status.Phase, nmStep(u), u.Status.Message)
		}
		if !strings.Contains(u.Status.Message, "uncordon outcome is unknown") ||
			!strings.Contains(u.Status.Message, v1alpha1.TalosMaintenanceCordonAnnotation) {
			t.Fatalf("message = %q", u.Status.Message)
		}
	})
}

// L2 + DeepSeek L3: genuine 422 Invalid and unrelated 400 BadRequest errors
// are not retried as JSON Patch test failures.
func TestNodeMaintenanceInvalidPatchNotRetried(t *testing.T) {
	cases := []struct {
		name string
		err  error
	}{
		{
			name: "genuine 422 Invalid with field causes",
			err: apierrors.NewInvalid(schema.GroupKind{Kind: "Node"}, "cp-1", field.ErrorList{
				field.Invalid(field.NewPath("metadata", "labels"), "bad", "invalid label"),
			}),
		},
		{
			name: "unrelated 400 BadRequest mentioning test",
			err:  apierrors.NewBadRequest("label 'test' is forbidden by policy"),
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			e := newNMEnv(t, nmOpts{})
			e.seed(v1alpha1.TalosNodeMaintenanceStepCordon, false, nil)
			attempts := 0
			e.patch = func(_ client.Object) error {
				attempts++
				return tc.err
			}
			e.reconcile()
			u := e.get()
			if u.Status.Phase != v1alpha1.TalosUpgradePhaseFailed || nmStep(u) != v1alpha1.TalosNodeMaintenanceStepCordon {
				t.Fatalf("phase=%s step=%s message=%q", u.Status.Phase, nmStep(u), u.Status.Message)
			}
			if attempts != 1 {
				t.Fatalf("attempts = %d, want 1", attempts)
			}
			if strings.Contains(u.Status.Message, "kept changing") {
				t.Fatalf("mislabeled invalid patch as kept changing: %q", u.Status.Message)
			}
		})
	}
}

// L3: generic ephemeral PVCs bound to a local PV are refused; unrelated PVCs
// without the Pod controller owner UID are ignored.
func TestNodeMaintenanceGenericEphemeralLocalPVRefused(t *testing.T) {
	t.Run("owned generic ephemeral PVC on local PV is refused", func(t *testing.T) {
		p := ownedPod("apps", "worker-0", "cp-1", "StatefulSet")
		p.UID = "pod-uid-eph"
		p.Spec.Volumes = []corev1.Volume{{
			Name: "scratch",
			VolumeSource: corev1.VolumeSource{
				Ephemeral: &corev1.EphemeralVolumeSource{
					VolumeClaimTemplate: &corev1.PersistentVolumeClaimTemplate{},
				},
			},
		}}
		pvc := &corev1.PersistentVolumeClaim{
			ObjectMeta: metav1.ObjectMeta{
				Namespace: "apps",
				Name:      "worker-0-scratch",
				OwnerReferences: []metav1.OwnerReference{{
					APIVersion: "v1",
					Kind:       "Pod",
					Name:       p.Name,
					UID:        p.UID,
					Controller: ptrTo(true),
				}},
			},
			Spec: corev1.PersistentVolumeClaimSpec{VolumeName: "pv-eph-local"},
		}
		pv := &corev1.PersistentVolume{
			ObjectMeta: metav1.ObjectMeta{Name: "pv-eph-local"},
			Spec: corev1.PersistentVolumeSpec{
				PersistentVolumeSource: corev1.PersistentVolumeSource{Local: &corev1.LocalVolumeSource{Path: "/mnt/local"}},
			},
		}
		e := newNMEnv(t, nmOpts{extraObjs: []client.Object{p, pvc, pv}})
		e.reconcile()
		u := e.get()
		if u.Status.Phase != v1alpha1.TalosUpgradePhaseFailed || nmStep(u) != v1alpha1.TalosNodeMaintenanceStepPreflight {
			t.Fatalf("phase=%s step=%s message=%q", u.Status.Phase, nmStep(u), u.Status.Message)
		}
		if !strings.Contains(u.Status.Message, "local PersistentVolume pv-eph-local") {
			t.Fatalf("message = %q", u.Status.Message)
		}
	})

	t.Run("unrelated PVC with same name is not treated as Pod ephemeral claim", func(t *testing.T) {
		p := ownedPod("apps", "worker-0", "cp-1", "StatefulSet")
		p.UID = "pod-uid-eph"
		p.Spec.Volumes = []corev1.Volume{{
			Name: "scratch",
			VolumeSource: corev1.VolumeSource{
				Ephemeral: &corev1.EphemeralVolumeSource{
					VolumeClaimTemplate: &corev1.PersistentVolumeClaimTemplate{},
				},
			},
		}}
		pvc := &corev1.PersistentVolumeClaim{
			ObjectMeta: metav1.ObjectMeta{
				Namespace: "apps",
				Name:      "worker-0-scratch",
				OwnerReferences: []metav1.OwnerReference{{
					APIVersion: "v1",
					Kind:       "Pod",
					Name:       "other-pod",
					UID:        "other-pod-uid",
					Controller: ptrTo(true),
				}},
			},
			Spec: corev1.PersistentVolumeClaimSpec{VolumeName: "pv-eph-local"},
		}
		pv := &corev1.PersistentVolume{
			ObjectMeta: metav1.ObjectMeta{Name: "pv-eph-local"},
			Spec: corev1.PersistentVolumeSpec{
				PersistentVolumeSource: corev1.PersistentVolumeSource{Local: &corev1.LocalVolumeSource{Path: "/mnt/local"}},
			},
		}
		e := newNMEnv(t, nmOpts{extraObjs: []client.Object{p, pvc, pv}})
		e.reconcile()
		u := e.get()
		if u.Status.Phase != v1alpha1.TalosUpgradePhaseSucceeded {
			t.Fatalf("phase=%s step=%s message=%q", u.Status.Phase, nmStep(u), u.Status.Message)
		}
	})
}

// Round-3 M1: migration create and eviction re-read target state after minting.
func TestNodeMaintenancePostMintTargetValidation(t *testing.T) {
	t.Run("VMI replaced during mint stops without creating VMIM", func(t *testing.T) {
		v := vmiObj("devbox", "devbox", "cp-1", nil)
		v.SetUID("vmi-uid-original")
		e := newNMEnv(t, nmOpts{extraObjs: []client.Object{v}})
		e.seed(v1alpha1.TalosNodeMaintenanceStepMigrateVMIs, false, func(u *v1alpha1.TalosUpgrade) {
			u.Status.NodeMaintenance.Nodes[0].MigrateVMIs = []v1alpha1.TalosNodeMaintenanceVMI{
				{Namespace: "devbox", Name: "devbox", UID: "vmi-uid-original"},
			}
		})
		e.minter.onMint = func(ctx context.Context, _, _ time.Time) error {
			var cur unstructured.Unstructured
			cur.SetGroupVersionKind(gvkVMI)
			if err := e.fc.Get(ctx, client.ObjectKey{Namespace: "devbox", Name: "devbox"}, &cur); err != nil {
				return err
			}
			if err := e.fc.Delete(ctx, &cur); err != nil {
				return err
			}
			repl := vmiObj("devbox", "devbox", "cp-1", nil)
			repl.SetUID("vmi-uid-replaced")
			return e.fc.Create(ctx, repl)
		}
		e.reconcile()
		u := e.get()
		if u.Status.Phase != v1alpha1.TalosUpgradePhaseFailed || nmStep(u) != v1alpha1.TalosNodeMaintenanceStepMigrateVMIs {
			t.Fatalf("phase=%s step=%s message=%q", u.Status.Phase, nmStep(u), u.Status.Message)
		}
		if !strings.Contains(u.Status.Message, "was replaced") {
			t.Fatalf("message = %q", u.Status.Message)
		}
		for _, w := range e.recorded() {
			if strings.Contains(w, "VirtualMachineInstanceMigration") {
				t.Fatalf("created VMIM despite VMI replacement during mint: %v", e.recorded())
			}
		}
	})

	t.Run("VMI moved off source node during mint stops without creating VMIM", func(t *testing.T) {
		v := vmiObj("devbox", "devbox", "cp-1", nil)
		v.SetUID("vmi-uid-move")
		e := newNMEnv(t, nmOpts{extraObjs: []client.Object{v}})
		e.seed(v1alpha1.TalosNodeMaintenanceStepMigrateVMIs, false, func(u *v1alpha1.TalosUpgrade) {
			u.Status.NodeMaintenance.Nodes[0].MigrateVMIs = []v1alpha1.TalosNodeMaintenanceVMI{
				{Namespace: "devbox", Name: "devbox", UID: "vmi-uid-move"},
			}
		})
		e.minter.onMint = func(ctx context.Context, _, _ time.Time) error {
			var cur unstructured.Unstructured
			cur.SetGroupVersionKind(gvkVMI)
			if err := e.fc.Get(ctx, client.ObjectKey{Namespace: "devbox", Name: "devbox"}, &cur); err != nil {
				return err
			}
			_ = unstructured.SetNestedField(cur.Object, "cp-2", "status", "nodeName")
			return e.fc.Update(ctx, &cur)
		}
		e.reconcile()
		u := e.get()
		if u.Status.Phase != v1alpha1.TalosUpgradePhaseFailed || nmStep(u) != v1alpha1.TalosNodeMaintenanceStepMigrateVMIs {
			t.Fatalf("phase=%s step=%s message=%q", u.Status.Phase, nmStep(u), u.Status.Message)
		}
		if !strings.Contains(u.Status.Message, "left node cp-1") {
			t.Fatalf("message = %q", u.Status.Message)
		}
		for _, w := range e.recorded() {
			if strings.Contains(w, "VirtualMachineInstanceMigration") {
				t.Fatalf("created VMIM despite VMI moving during mint: %v", e.recorded())
			}
		}
	})

	t.Run("Node replaced during migration mint stops without creating VMIM", func(t *testing.T) {
		v := vmiObj("devbox", "devbox", "cp-1", nil)
		v.SetUID("vmi-uid-node-repl")
		e := newNMEnv(t, nmOpts{extraObjs: []client.Object{v}})
		e.seed(v1alpha1.TalosNodeMaintenanceStepMigrateVMIs, false, func(u *v1alpha1.TalosUpgrade) {
			u.Status.NodeMaintenance.Nodes[0].MigrateVMIs = []v1alpha1.TalosNodeMaintenanceVMI{
				{Namespace: "devbox", Name: "devbox", UID: "vmi-uid-node-repl"},
			}
		})
		e.minter.onMint = func(ctx context.Context, _, _ time.Time) error {
			n := e.node("cp-1")
			if err := e.fc.Delete(ctx, n); err != nil {
				return err
			}
			repl := nmNodeObj("cp-1", "10.0.0.1")
			repl.UID = "node-uid-cp-1-replaced"
			return e.fc.Create(ctx, repl)
		}
		e.reconcile()
		u := e.get()
		if u.Status.Phase != v1alpha1.TalosUpgradePhaseFailed || nmStep(u) != v1alpha1.TalosNodeMaintenanceStepMigrateVMIs {
			t.Fatalf("phase=%s step=%s message=%q", u.Status.Phase, nmStep(u), u.Status.Message)
		}
		for _, w := range e.recorded() {
			if strings.Contains(w, "VirtualMachineInstanceMigration") {
				t.Fatalf("created VMIM despite Node replacement during mint: %v", e.recorded())
			}
		}
	})

	t.Run("Uncordon during drain mint stops without evicting Pod", func(t *testing.T) {
		p := ownedPod("apps", "web-0", "cp-1", "ReplicaSet")
		e := newNMEnv(t, nmOpts{extraObjs: []client.Object{p}})
		e.seed(v1alpha1.TalosNodeMaintenanceStepDrain, true, nil)
		e.minter.onMint = func(ctx context.Context, _, _ time.Time) error {
			n := e.node("cp-1")
			n.Spec.Unschedulable = false
			return e.fc.Update(ctx, n)
		}
		e.reconcile()
		u := e.get()
		if u.Status.Phase != v1alpha1.TalosUpgradePhaseFailed || nmStep(u) != v1alpha1.TalosNodeMaintenanceStepDrain {
			t.Fatalf("phase=%s step=%s message=%q", u.Status.Phase, nmStep(u), u.Status.Message)
		}
		if !strings.Contains(u.Status.Message, "no longer carries this run's cordon") {
			t.Fatalf("message = %q", u.Status.Message)
		}
		for _, w := range e.recorded() {
			if strings.HasPrefix(w, "evict ") {
				t.Fatalf("evicted Pod despite uncordon during mint: %v", e.recorded())
			}
		}
	})
}

// Round-3 M2: Cordon revalidates the migration proof and active virt-launcher
// Pods on the source node, including after minting.
func TestNodeMaintenanceCordonRevalidatesMigrationProof(t *testing.T) {
	seedMigratedCordon := func(t *testing.T, vmiMutate func(v *unstructured.Unstructured)) *nmEnv {
		t.Helper()
		v := vmiObj("devbox", "devbox", "cp-2", nil)
		v.SetUID("vmi-uid-devbox")
		_ = unstructured.SetNestedMap(v.Object, map[string]any{
			"migrationUid": "vmim-uid-1",
			"completed":    true,
			"failed":       false,
		}, "status", "migrationState")
		if vmiMutate != nil {
			vmiMutate(v)
		}
		e := newNMEnv(t, nmOpts{extraObjs: []client.Object{v}})
		m := newMigration(e.tu, "devbox", "devbox")
		m.SetGenerateName("")
		m.SetName("jita-maint-migrate-1")
		m.SetUID("vmim-uid-1")
		_ = unstructured.SetNestedField(m.Object, "Succeeded", "status", "phase")
		if err := e.fc.Create(context.Background(), m); err != nil {
			t.Fatal(err)
		}
		e.seed(v1alpha1.TalosNodeMaintenanceStepCordon, false, func(u *v1alpha1.TalosUpgrade) {
			u.Status.NodeMaintenance.Nodes[0].MigrateVMIs = []v1alpha1.TalosNodeMaintenanceVMI{
				{Namespace: "devbox", Name: "devbox", UID: "vmi-uid-devbox"},
			}
			u.Status.NodeMaintenance.Nodes[0].Migration = &v1alpha1.TalosNodeMaintenanceMigration{
				Namespace: "devbox", Name: m.GetName(), VMIName: "devbox", UID: m.GetUID(),
			}
		})
		return e
	}

	t.Run("VMI loses AgentConnected before Cordon stops without cordoning", func(t *testing.T) {
		e := seedMigratedCordon(t, func(v *unstructured.Unstructured) {
			_ = unstructured.SetNestedSlice(v.Object, []any{
				map[string]any{"type": "Ready", "status": "True"},
				map[string]any{"type": "LiveMigratable", "status": "True"},
				map[string]any{"type": "AgentConnected", "status": "False"},
			}, "status", "conditions")
		})
		e.reconcile()
		u := e.get()
		if u.Status.Phase != v1alpha1.TalosUpgradePhaseFailed || nmStep(u) != v1alpha1.TalosNodeMaintenanceStepCordon {
			t.Fatalf("phase=%s step=%s message=%q", u.Status.Phase, nmStep(u), u.Status.Message)
		}
		if e.node("cp-1").Spec.Unschedulable || len(e.recorded()) != 0 {
			t.Fatalf("cordoned despite broken migration proof: unschedulable=%v writes=%v", e.node("cp-1").Spec.Unschedulable, e.recorded())
		}
	})

	t.Run("VMI replaced before Cordon stops without cordoning", func(t *testing.T) {
		e := seedMigratedCordon(t, func(v *unstructured.Unstructured) {
			v.SetUID("vmi-uid-replaced")
		})
		e.reconcile()
		u := e.get()
		if u.Status.Phase != v1alpha1.TalosUpgradePhaseFailed || nmStep(u) != v1alpha1.TalosNodeMaintenanceStepCordon {
			t.Fatalf("phase=%s step=%s message=%q", u.Status.Phase, nmStep(u), u.Status.Message)
		}
		if !strings.Contains(u.Status.Message, "was replaced") {
			t.Fatalf("message = %q", u.Status.Message)
		}
		if e.node("cp-1").Spec.Unschedulable || len(e.recorded()) != 0 {
			t.Fatalf("cordoned despite replaced VMI: unschedulable=%v writes=%v", e.node("cp-1").Spec.Unschedulable, e.recorded())
		}
	})

	t.Run("Active virt-launcher appears on source during Cordon mint stops without cordoning", func(t *testing.T) {
		e := seedMigratedCordon(t, nil)
		e.minter.onMint = func(ctx context.Context, _, _ time.Time) error {
			lp := ownedPod("devbox", "virt-launcher-incoming", "cp-1", "VirtualMachineInstance")
			lp.OwnerReferences[0].Name = "devbox"
			lp.OwnerReferences[0].UID = "vmi-uid-devbox"
			return e.fc.Create(ctx, lp)
		}
		e.reconcile()
		u := e.get()
		if u.Status.Phase != v1alpha1.TalosUpgradePhaseFailed || nmStep(u) != v1alpha1.TalosNodeMaintenanceStepCordon {
			t.Fatalf("phase=%s step=%s message=%q", u.Status.Phase, nmStep(u), u.Status.Message)
		}
		if !strings.Contains(u.Status.Message, "virt-launcher") {
			t.Fatalf("message = %q", u.Status.Message)
		}
		if e.node("cp-1").Spec.Unschedulable || len(e.recorded()) != 0 {
			t.Fatalf("cordoned despite incoming virt-launcher during mint: unschedulable=%v writes=%v", e.node("cp-1").Spec.Unschedulable, e.recorded())
		}
	})
}

// Round-3 M3: live authorization reads carry the known grant deadline and
// passing step transitions are bounded by the step deadline.
func TestNodeMaintenanceDeadlinePropagationAndBoundedTransitions(t *testing.T) {
	t.Run("First live auth read in Cordon is bounded by known grant expiry", func(t *testing.T) {
		e := newNMEnv(t, nmOpts{})
		e.seed(v1alpha1.TalosNodeMaintenanceStepCordon, false, nil)
		var arGetDeadlines []time.Time
		base := e.rec.Client
		wrapped := interceptor.NewClient(base.(client.WithWatch), interceptor.Funcs{
			Get: func(ctx context.Context, c client.WithWatch, key client.ObjectKey, obj client.Object, opts ...client.GetOption) error {
				if _, ok := obj.(*v1alpha1.AccessRequest); ok {
					if d, has := ctx.Deadline(); has {
						arGetDeadlines = append(arGetDeadlines, d)
					} else {
						arGetDeadlines = append(arGetDeadlines, time.Time{})
					}
				}
				return c.Get(ctx, key, obj, opts...)
			},
		})
		e.rec.Client = wrapped
		e.rec.APIReader = wrapped
		e.reconcile()
		if len(arGetDeadlines) < 2 {
			t.Fatalf("expected at least 2 AccessRequest reads (outer + Cordon mint), got %d", len(arGetDeadlines))
		}
		// Every AccessRequest read on a resumed Running run — including the
		// initial outer reconcile auth (index 0) — must have a deadline set.
		for i := 0; i < len(arGetDeadlines); i++ {
			if arGetDeadlines[i].IsZero() {
				t.Fatalf("AccessRequest read #%d had no deadline", i)
			}
		}
	})

	t.Run("Passing Window transition status write is bounded by step deadline", func(t *testing.T) {
		e := newNMEnv(t, nmOpts{})
		e.seed(v1alpha1.TalosNodeMaintenanceStepWindow, true, func(u *v1alpha1.TalosUpgrade) {
			// Window timeout defaults to 10m; start 9m59s ago so 1s remains.
			started := metav1.NewTime(e.clock().Add(-9*time.Minute - 59*time.Second))
			u.Status.NodeMaintenance.Nodes[0].StepStartedAt = &started
		})
		var sawBoundedTransition bool
		base := e.rec.Client
		wrapped := interceptor.NewClient(base.(client.WithWatch), interceptor.Funcs{
			SubResourceUpdate: func(ctx context.Context, c client.Client, subResourceName string, obj client.Object, opts ...client.SubResourceUpdateOption) error {
				if subResourceName == "status" {
					if tu, ok := obj.(*v1alpha1.TalosUpgrade); ok && tu.Status.NodeMaintenance != nil &&
						len(tu.Status.NodeMaintenance.Nodes) > 0 &&
						tu.Status.NodeMaintenance.Nodes[0].Step == v1alpha1.TalosNodeMaintenanceStepDispatch {
						d, has := ctx.Deadline()
						if !has || time.Until(d) > 2*time.Second {
							t.Errorf("passing transition status write not bounded by step deadline: has=%v rem=%v", has, time.Until(d))
						}
						sawBoundedTransition = true
						e.advance(2 * time.Second)
						return context.DeadlineExceeded
					}
				}
				return c.Status().Update(ctx, obj, opts...)
			},
		})
		e.rec.Client = wrapped
		e.rec.APIReader = wrapped
		e.reconcile()
		if !sawBoundedTransition {
			t.Fatal("expected Window -> Dispatch transition write to be intercepted")
		}
		u := e.get()
		if u.Status.Phase != v1alpha1.TalosUpgradePhaseFailed || nmStep(u) != v1alpha1.TalosNodeMaintenanceStepWindow {
			t.Fatalf("late transition was not stopped at Window: phase=%s step=%s message=%q", u.Status.Phase, nmStep(u), u.Status.Message)
		}
	})
}

// Round-3 M4: the three-bounce limit is persisted across restarts.
func TestNodeMaintenanceDispatchBounceLimitPersistedAcrossRestart(t *testing.T) {
	p := ownedPod("apps", "late-pod", "cp-1", "ReplicaSet")
	e := newNMEnv(t, nmOpts{extraObjs: []client.Object{p}})
	e.seed(v1alpha1.TalosNodeMaintenanceStepDispatch, true, func(u *v1alpha1.TalosUpgrade) {
		u.Status.NodeMaintenance.Nodes[0].DispatchBounces = 3
	})
	e.reconcile()
	u := e.get()
	if u.Status.Phase != v1alpha1.TalosUpgradePhaseFailed || nmStep(u) != v1alpha1.TalosNodeMaintenanceStepDispatch {
		t.Fatalf("phase=%s step=%s message=%q", u.Status.Phase, nmStep(u), u.Status.Message)
	}
	if !strings.Contains(u.Status.Message, "4 times before dispatch") {
		t.Fatalf("message = %q", u.Status.Message)
	}
	if len(e.cluster.events) != 0 {
		t.Fatalf("dispatched despite exceeding persisted bounce limit: %v", e.cluster.events)
	}
}

// Round-3 M5: a known-unsent dispatch retry preserves the preflight binding.
func TestNodeMaintenanceKnownUnsentDispatchRetryPreservesPreflightBinding(t *testing.T) {
	e := newNMEnv(t, nmOpts{})
	e.seed(v1alpha1.TalosNodeMaintenanceStepDispatch, true, nil)

	// Force verifyLiveAuthorization inside callReboot (after fence persistence)
	// to return errAwaitingValidation once by clearing the AccessProvider's
	// catalog validation condition right when the fence is persisted.
	base := e.rec.Client
	droppedOnce := false
	wrapped := interceptor.NewClient(base.(client.WithWatch), interceptor.Funcs{
		SubResourceUpdate: func(ctx context.Context, c client.Client, subResourceName string, obj client.Object, opts ...client.SubResourceUpdateOption) error {
			err := c.Status().Update(ctx, obj, opts...)
			if err == nil && !droppedOnce && subResourceName == "status" {
				if tu, ok := obj.(*v1alpha1.TalosUpgrade); ok && len(tu.Status.Nodes) > 0 && tu.Status.Nodes[0].DispatchedAt != nil {
					droppedOnce = true
					var ap v1alpha1.AccessProvider
					if gErr := c.Get(ctx, client.ObjectKey{Name: "talos"}, &ap); gErr == nil {
						ap.Status.ObservedCatalogGeneration = 0
						_ = c.Status().Update(ctx, &ap)
					}
				}
			}
			return err
		},
	})
	e.rec.Client = wrapped
	e.rec.APIReader = wrapped

	res, err := e.rec.Reconcile(context.Background(), ctrl.Request{NamespacedName: client.ObjectKeyFromObject(e.tu)})
	if err != nil {
		t.Fatalf("first Reconcile: %v", err)
	}
	if res.RequeueAfter == 0 {
		t.Fatalf("expected requeue on errAwaitingValidation, got %+v", res)
	}
	if len(e.cluster.events) != 0 {
		t.Fatalf("expected zero Talos RPCs on unsent retry, got %v", e.cluster.events)
	}
	mid := e.get()
	if talos.HasActiveFence(mid) {
		t.Fatalf("expected unsent fence cleared, got %+v", mid.Status.Nodes[0])
	}
	if mid.Status.Nodes[0].PreBootID == "" || mid.Status.Nodes[0].NodeIdentity == "" || mid.Status.Nodes[0].HardwareUUID == "" {
		t.Fatalf("known-unsent cleanup erased preflight binding: %+v", mid.Status.Nodes[0])
	}

	// Restore AccessProvider catalog validation and retry Dispatch.
	var ap v1alpha1.AccessProvider
	if err := e.fc.Get(context.Background(), client.ObjectKey{Name: "talos"}, &ap); err != nil {
		t.Fatal(err)
	}
	var ac v1alpha1.AccessCatalog
	if err := e.fc.Get(context.Background(), client.ObjectKey{Name: "default"}, &ac); err != nil {
		t.Fatal(err)
	}
	ap.Status.ObservedCatalogGeneration = ac.Generation
	if err := e.fc.Status().Update(context.Background(), &ap); err != nil {
		t.Fatal(err)
	}

	e.reconcile()
	done := e.get()
	if done.Status.Phase != v1alpha1.TalosUpgradePhaseSucceeded {
		t.Fatalf("retry after known-unsent dispatch failed: phase=%s step=%s message=%q", done.Status.Phase, nmStep(done), done.Status.Message)
	}
}

// Round-3 L1: each VMI gets its own migrationTimeout budget.
// v1 migrates at most one VMI per run: two on the node refuse preflight with
// nothing changed.
func TestNodeMaintenancePreflightRefusesTwoVMIs(t *testing.T) {
	cfg := nmRunGrantCfg()
	cfg["nodeMaintenance"].(map[string]any)["allowedVMIs"] = []map[string]string{
		{"namespace": "devbox", "name": "vm-a"},
		{"namespace": "devbox", "name": "vm-b"},
	}
	e := newNMEnv(t, nmOpts{grantCfg: cfg, extraObjs: []client.Object{vmiObj("devbox", "vm-a", "cp-1", nil), vmiObj("devbox", "vm-b", "cp-1", nil)}})
	e.reconcile()
	u := e.get()
	if u.Status.Phase != v1alpha1.TalosUpgradePhaseFailed || nmStep(u) != v1alpha1.TalosNodeMaintenanceStepPreflight || !strings.Contains(u.Status.Message, "at most one per run") {
		t.Fatalf("phase=%s step=%s message=%q", u.Status.Phase, nmStep(u), u.Status.Message)
	}
	if len(e.recorded()) != 0 || e.minter.count() != 0 || len(e.migrations()) != 0 {
		t.Fatalf("writes=%v mints=%d migrations=%d", e.recorded(), e.minter.count(), len(e.migrations()))
	}
}

// Round-3 L2: ClearFence terminalizing a deleting Running NodeMaintenance
// target records recovery instructions for the remaining cordon and marker.
func TestNodeMaintenanceClearFenceRecoveryInstructions(t *testing.T) {
	endpoints := map[string]string{"cp-1": "10.0.0.1:50000", "cp-2": "10.0.0.2:50000"}
	e := newNMEnv(t, nmOpts{})
	e.seed(v1alpha1.TalosNodeMaintenanceStepDispatch, true, func(u *v1alpha1.TalosUpgrade) {
		now := metav1.NewTime(e.clock())
		u.Status.Nodes[0].Phase = v1alpha1.TalosNodePhaseRebooting
		u.Status.Nodes[0].DispatchedAt = &now
		u.Status.Nodes[0].WaitDeadline = &metav1.Time{Time: now.Add(time.Hour)}
	})
	// Hold a test finalizer so the target remains readable after ClearFence
	// strips MaintenanceFinalizer from the deleting object.
	uDel := e.get()
	uDel.Finalizers = append(uDel.Finalizers, "test.example.com/keep")
	if err := e.fc.Update(context.Background(), uDel); err != nil {
		t.Fatal(err)
	}
	if err := e.fc.Delete(context.Background(), uDel); err != nil {
		t.Fatal(err)
	}

	var ac v1alpha1.AccessCatalog
	if err := e.fc.Get(context.Background(), client.ObjectKey{Name: "default"}, &ac); err != nil {
		t.Fatal(err)
	}
	var sa corev1.ServiceAccount
	if err := e.fc.Get(context.Background(), client.ObjectKey{Namespace: "agents", Name: "upgrader"}, &sa); err != nil {
		t.Fatal(err)
	}
	doneCF := runApprovedClearFence(t, e.fc, &ac, &sa, e.rec, e.clock(), "clear-nm-deleting", "tu-uid-cf-nm", "ar-uid-cf-nm", e.tu.Name, endpoints)
	if doneCF.Status.Phase != v1alpha1.TalosUpgradePhaseSucceeded {
		t.Fatalf("ClearFence phase=%s message=%q", doneCF.Status.Phase, doneCF.Status.Message)
	}
	target := e.get()
	if target.Status.Phase != v1alpha1.TalosUpgradePhaseCancelled || target.Status.FenceCleared == nil {
		t.Fatalf("target phase=%s fenceCleared=%v message=%q", target.Status.Phase, target.Status.FenceCleared, target.Status.Message)
	}
	if !strings.Contains(target.Status.Message, "uncordon") ||
		!strings.Contains(target.Status.Message, v1alpha1.TalosMaintenanceCordonAnnotation) {
		t.Fatalf("ClearFence target message lacks cordon recovery: %q", target.Status.Message)
	}
}

// Round-3 L3: recovery text resolves the cordon before removing the marker and
// never asserts unobserved state.
func TestNodeMaintenanceRecoveryTextAccuracy(t *testing.T) {
	t.Run("Uncordon cold stop and unknown outcome instruct to verify health and uncordon", func(t *testing.T) {
		r := stopRecovery(v1alpha1.TalosNodeMaintenanceStepUncordon, "uid-1")
		if !strings.Contains(r, "verify its health") || !strings.Contains(r, "uncordon") || !strings.Contains(r, v1alpha1.TalosMaintenanceCordonAnnotation) {
			t.Fatalf("stopRecovery(Uncordon) = %q", r)
		}

		e := newNMEnv(t, nmOpts{})
		e.seed(v1alpha1.TalosNodeMaintenanceStepUncordon, true, func(u *v1alpha1.TalosUpgrade) {
			at := metav1.NewTime(e.clock())
			u.Status.Nodes[0].Phase = v1alpha1.TalosNodePhaseSucceeded
			u.Status.Nodes[0].DispatchedAt = &at
		})
		e.patch = func(_ client.Object) error {
			n := e.node("cp-1")
			if err := e.fc.Delete(context.Background(), n); err != nil {
				t.Error(err)
			}
			return apierrors.NewInternalError(errors.New("connection reset"))
		}
		e.reconcile()
		u := e.get()
		if !strings.Contains(u.Status.Message, "verify its health") || !strings.Contains(u.Status.Message, "uncordon it by hand") {
			t.Fatalf("unknown uncordon outcome lacks health/uncordon guidance: %q", u.Status.Message)
		}
	})

	t.Run("Cordon unknown outcome instructs to uncordon if cordoned", func(t *testing.T) {
		e := newNMEnv(t, nmOpts{})
		e.seed(v1alpha1.TalosNodeMaintenanceStepCordon, false, nil)
		e.patch = func(_ client.Object) error {
			n := e.node("cp-1")
			if err := e.fc.Delete(context.Background(), n); err != nil {
				t.Error(err)
			}
			return apierrors.NewInternalError(errors.New("connection reset"))
		}
		e.reconcile()
		u := e.get()
		if !strings.Contains(u.Status.Message, "uncordon it by hand") || !strings.Contains(u.Status.Message, v1alpha1.TalosMaintenanceCordonAnnotation) {
			t.Fatalf("unknown cordon outcome lacks uncordon guidance: %q", u.Status.Message)
		}
	})

	t.Run("Resumed Cordon with own committed marker does not claim nothing was cordoned", func(t *testing.T) {
		e := newNMEnv(t, nmOpts{})
		e.seed(v1alpha1.TalosNodeMaintenanceStepCordon, true, nil)
		// Move the provider Pod onto cp-1 so pre-cordon checks would fail if
		// run before noticing the committed marker.
		var pp corev1.Pod
		if err := e.fc.Get(context.Background(), client.ObjectKey{Namespace: e.rec.ProviderPod.Namespace, Name: e.rec.ProviderPod.Name}, &pp); err != nil {
			t.Fatal(err)
		}
		pp.Spec.NodeName = "cp-1"
		if err := e.fc.Update(context.Background(), &pp); err != nil {
			t.Fatal(err)
		}
		e.reconcile()
		u := e.get()
		if u.Status.Phase != v1alpha1.TalosUpgradePhaseFailed || nmStep(u) != v1alpha1.TalosNodeMaintenanceStepDrain {
			t.Fatalf("expected resumed Cordon to advance to Drain before stopping on provider Pod: phase=%s step=%s message=%q", u.Status.Phase, nmStep(u), u.Status.Message)
		}
		if strings.Contains(u.Status.Message, "nothing was cordoned") {
			t.Fatalf("falsely claimed nothing was cordoned: %q", u.Status.Message)
		}
	})

	t.Run("Window lost cordon does not assert the node is cordoned and drained", func(t *testing.T) {
		e := newNMEnv(t, nmOpts{})
		e.seed(v1alpha1.TalosNodeMaintenanceStepWindow, false, nil)
		e.reconcile()
		u := e.get()
		if u.Status.Phase != v1alpha1.TalosUpgradePhaseFailed || nmStep(u) != v1alpha1.TalosNodeMaintenanceStepWindow {
			t.Fatalf("phase=%s step=%s message=%q", u.Status.Phase, nmStep(u), u.Status.Message)
		}
		if strings.Contains(u.Status.Message, "the node is cordoned and drained") {
			t.Fatalf("asserted unobserved cordon state: %q", u.Status.Message)
		}
		if !strings.Contains(u.Status.Message, "may be cordoned") || !strings.Contains(u.Status.Message, "only if it carries") {
			t.Fatalf("message = %q", u.Status.Message)
		}
	})
}

// Round-4 Blocker 1: a conflicted, expiring Window transition must never
// restore prevStatus onto the newer resourceVersion or overwrite a newer
// worker's DispatchedAt fence with a recovery write.
func TestNodeMaintenanceConflictedExpiringWindowDoesNotOverwriteFence(t *testing.T) {
	e := newNMEnv(t, nmOpts{})
	e.seed(v1alpha1.TalosNodeMaintenanceStepWindow, true, func(u *v1alpha1.TalosUpgrade) {
		started := metav1.NewTime(e.clock().Add(-9*time.Minute - 59*time.Second))
		dl := metav1.NewTime(e.clock().Add(time.Second))
		u.Status.NodeMaintenance.Nodes[0].StepStartedAt = &started
		u.Status.NodeMaintenance.Nodes[0].StepDeadline = &dl
	})

	var statusWrites int
	var fencedAt metav1.Time
	base := e.rec.Client
	wrapped := interceptor.NewClient(base.(client.WithWatch), interceptor.Funcs{
		SubResourceUpdate: func(ctx context.Context, c client.Client, subResourceName string, obj client.Object, opts ...client.SubResourceUpdateOption) error {
			if subResourceName == "status" {
				if tu, ok := obj.(*v1alpha1.TalosUpgrade); ok && tu.UID == e.tu.UID {
					statusWrites++
					if statusWrites == 1 {
						// Simulate a newer leader advancing to Dispatch and
						// persisting a DispatchedAt fence right before this
						// stale Window -> Dispatch write lands, while the
						// Window step clock expires.
						var live v1alpha1.TalosUpgrade
						if err := c.Get(context.Background(), client.ObjectKeyFromObject(tu), &live); err != nil {
							return err
						}
						fencedAt = metav1.NewTime(e.clock())
						live.Status.NodeMaintenance.Nodes[0].Step = v1alpha1.TalosNodeMaintenanceStepDispatch
						live.Status.NodeMaintenance.Nodes[0].StepDeadline = nil
						live.Status.Nodes[0].Phase = v1alpha1.TalosNodePhaseRebooting
						live.Status.Nodes[0].DispatchedAt = &fencedAt
						if err := c.Status().Update(context.Background(), &live); err != nil {
							return err
						}
						e.advance(2 * time.Second)
						return apierrors.NewConflict(v1alpha1.GroupVersion.WithResource("talosupgrades").GroupResource(), tu.Name, errors.New("stale resourceVersion"))
					}
				}
			}
			return c.Status().Update(ctx, obj, opts...)
		},
	})
	e.rec.Client = wrapped
	e.rec.APIReader = wrapped

	res := e.reconcile()
	if res.RequeueAfter <= 0 {
		t.Fatalf("expected requeue on stale status conflict, got %+v", res)
	}
	if statusWrites != 1 {
		t.Fatalf("expected exactly 1 conflicted status write and 0 recovery writes, got %d", statusWrites)
	}
	u := e.get()
	if u.Status.Phase != v1alpha1.TalosUpgradePhaseRunning {
		t.Fatalf("newer fenced run was terminalized: phase=%s message=%q", u.Status.Phase, u.Status.Message)
	}
	if nmStep(u) != v1alpha1.TalosNodeMaintenanceStepDispatch {
		t.Fatalf("newer step overwritten: step=%s", nmStep(u))
	}
	if u.Status.Nodes[0].DispatchedAt == nil || !u.Status.Nodes[0].DispatchedAt.Equal(&fencedAt) {
		t.Fatalf("DispatchedAt fence was erased or mutated: got=%v want=%v", u.Status.Nodes[0].DispatchedAt, fencedAt)
	}
}

// Round-4 Blocker 2: an unsent Dispatch must require a fresh, bounded Window
// verdict before dispatching (for both Reboot and UpgradeOS), while fenced
// recovery stays read-only.
func TestNodeMaintenanceUnsentDispatchRequiresFreshWindow(t *testing.T) {
	for _, action := range []v1alpha1.TalosNodeMaintenanceAction{
		v1alpha1.TalosNodeMaintenanceReboot,
		v1alpha1.TalosNodeMaintenanceUpgradeOS,
	} {
		t.Run(string(action)+" stops when saved Dispatch sees a now-failing Window", func(t *testing.T) {
			e := newNMEnv(t, nmOpts{action: action})
			e.rec.predicateHook = func(_ context.Context, _ *v1alpha1.TalosUpgrade, name v1alpha1.TalosMaintenancePredicateName) (*v1alpha1.TalosMaintenancePredicate, error) {
				if name == v1alpha1.TalosMaintenanceWindow {
					return failingPredicate(name, "ceph-osd-down"), nil
				}
				return passingPredicate(name), nil
			}
			e.seed(v1alpha1.TalosNodeMaintenanceStepDispatch, true, func(u *v1alpha1.TalosUpgrade) {
				passed := metav1.NewTime(e.clock().Add(-30 * time.Minute))
				u.Status.NodeMaintenance.Nodes[0].LastGate = &v1alpha1.TalosNodeMaintenanceGateSummary{
					Predicate:  v1alpha1.TalosMaintenanceWindow,
					Passed:     true,
					ObservedAt: passed,
				}
			})
			e.reconcile()
			u := e.get()
			if u.Status.Phase != v1alpha1.TalosUpgradePhaseFailed || nmStep(u) != v1alpha1.TalosNodeMaintenanceStepDispatch {
				t.Fatalf("phase=%s step=%s message=%q", u.Status.Phase, nmStep(u), u.Status.Message)
			}
			if u.Status.Nodes[0].DispatchedAt != nil {
				t.Fatalf("dispatch fence was written despite failing Window: %v", u.Status.Nodes[0].DispatchedAt)
			}
			if len(e.cluster.events) != 0 {
				t.Fatalf("expected 0 Talos mutating RPCs when Window fails before dispatch, got %v", e.cluster.events)
			}
			if !strings.Contains(u.Status.Message, "Window no longer passes before dispatch") || !strings.Contains(u.Status.Message, "ceph-osd-down") {
				t.Fatalf("message = %q", u.Status.Message)
			}
			if lg := u.Status.NodeMaintenance.Nodes[0].LastGate; lg == nil || lg.Predicate != v1alpha1.TalosMaintenanceWindow || lg.Passed {
				t.Fatalf("LastGate was not updated with failing Window: %+v", lg)
			}
		})
	}

	t.Run("Fenced Dispatch recovery stays read-only and skips Window", func(t *testing.T) {
		var windowCalls int
		e := newNMEnv(t, nmOpts{})
		e.rec.predicateHook = func(_ context.Context, _ *v1alpha1.TalosUpgrade, name v1alpha1.TalosMaintenancePredicateName) (*v1alpha1.TalosMaintenancePredicate, error) {
			if name == v1alpha1.TalosMaintenanceWindow {
				windowCalls++
				return failingPredicate(name, "ceph-osd-down"), nil
			}
			return passingPredicate(name), nil
		}
		e.seed(v1alpha1.TalosNodeMaintenanceStepDispatch, true, func(u *v1alpha1.TalosUpgrade) {
			now := metav1.NewTime(e.clock().Add(-time.Minute))
			dl := metav1.NewTime(e.clock().Add(10 * time.Minute))
			u.Status.Nodes[0].Phase = v1alpha1.TalosNodePhaseWaitingForReady
			u.Status.Nodes[0].DispatchedAt = &now
			u.Status.Nodes[0].WaitDeadline = &dl
		})
		// Simulate the node having already rebooted with a new boot ID.
		e.cluster.bootIDs["10.0.0.1:50000"] = "boot-after-reboot"
		e.reconcile()
		u := e.get()
		if u.Status.Phase != v1alpha1.TalosUpgradePhaseSucceeded {
			t.Fatalf("fenced recovery did not succeed: phase=%s step=%s message=%q", u.Status.Phase, nmStep(u), u.Status.Message)
		}
		if windowCalls != 0 {
			t.Fatalf("fenced recovery evaluated Window %d times; expected 0", windowCalls)
		}
		if len(e.cluster.events) != 0 {
			t.Fatalf("fenced recovery sent mutating RPCs: %v", e.cluster.events)
		}
	})
}

// Round-4 Blocker 3: VMIM create must re-read the VMI AFTER the post-mint VMIM
// list and reject a VMI whose source node changed or gained an in-progress
// migrationState during that list.
func TestNodeMaintenanceVMIMCreateRechecksSourceAfterFinalVMIMList(t *testing.T) {
	t.Run("VMI moves off source during post-mint VMIM list", func(t *testing.T) {
		vmi := vmiObj("devbox", "devbox", "cp-1", nil)
		e := newNMEnv(t, nmOpts{extraObjs: []client.Object{vmi}})
		e.seed(v1alpha1.TalosNodeMaintenanceStepMigrateVMIs, false, func(u *v1alpha1.TalosUpgrade) {
			u.Status.NodeMaintenance.Nodes[0].MigrateVMIs = []v1alpha1.TalosNodeMaintenanceVMI{{
				Namespace: "devbox",
				Name:      "devbox",
				UID:       vmi.GetUID(),
			}}
		})

		var minted, mutatedDuringPostList bool
		e.minter.onMint = func(_ context.Context, _, _ time.Time) error {
			minted = true
			return nil
		}
		base := e.rec.Client
		wrapped := interceptor.NewClient(base.(client.WithWatch), interceptor.Funcs{
			List: func(ctx context.Context, c client.WithWatch, list client.ObjectList, opts ...client.ListOption) error {
				err := c.List(ctx, list, opts...)
				if err == nil && minted && !mutatedDuringPostList {
					if ul, ok := list.(*unstructured.UnstructuredList); ok && ul.GroupVersionKind().Kind == "VirtualMachineInstanceMigrationList" {
						mutatedDuringPostList = true
						var live unstructured.Unstructured
						live.SetGroupVersionKind(gvkVMI)
						if gErr := c.Get(context.Background(), client.ObjectKey{Namespace: "devbox", Name: "devbox"}, &live); gErr == nil {
							_ = unstructured.SetNestedField(live.Object, "cp-2", "status", "nodeName")
							_ = c.Update(context.Background(), &live)
						}
					}
				}
				return err
			},
		})
		e.rec.Client = wrapped
		e.rec.APIReader = wrapped

		e.reconcile()
		if !mutatedDuringPostList {
			t.Fatal("expected post-mint VMIM list to be intercepted")
		}
		for _, w := range e.recorded() {
			if strings.Contains(w, "VirtualMachineInstanceMigration") {
				t.Fatalf("created VMIM after VMI moved during post-mint list: %v", e.recorded())
			}
		}
		u := e.get()
		if u.Status.Phase != v1alpha1.TalosUpgradePhaseFailed || nmStep(u) != v1alpha1.TalosNodeMaintenanceStepMigrateVMIs {
			t.Fatalf("phase=%s step=%s message=%q", u.Status.Phase, nmStep(u), u.Status.Message)
		}
		if !strings.Contains(u.Status.Message, "left node cp-1") {
			t.Fatalf("message = %q", u.Status.Message)
		}
	})

	t.Run("VMI gains in-progress migrationState during post-mint VMIM list", func(t *testing.T) {
		vmi := vmiObj("devbox", "devbox", "cp-1", nil)
		e := newNMEnv(t, nmOpts{extraObjs: []client.Object{vmi}})
		e.seed(v1alpha1.TalosNodeMaintenanceStepMigrateVMIs, false, func(u *v1alpha1.TalosUpgrade) {
			u.Status.NodeMaintenance.Nodes[0].MigrateVMIs = []v1alpha1.TalosNodeMaintenanceVMI{{
				Namespace: "devbox",
				Name:      "devbox",
				UID:       vmi.GetUID(),
			}}
		})

		var minted, mutated bool
		e.minter.onMint = func(_ context.Context, _, _ time.Time) error {
			minted = true
			return nil
		}
		base := e.rec.Client
		wrapped := interceptor.NewClient(base.(client.WithWatch), interceptor.Funcs{
			List: func(ctx context.Context, c client.WithWatch, list client.ObjectList, opts ...client.ListOption) error {
				err := c.List(ctx, list, opts...)
				if err == nil && minted && !mutated {
					if ul, ok := list.(*unstructured.UnstructuredList); ok && ul.GroupVersionKind().Kind == "VirtualMachineInstanceMigrationList" {
						mutated = true
						var live unstructured.Unstructured
						live.SetGroupVersionKind(gvkVMI)
						if gErr := c.Get(context.Background(), client.ObjectKey{Namespace: "devbox", Name: "devbox"}, &live); gErr == nil {
							_ = unstructured.SetNestedMap(live.Object, map[string]any{"migrationUid": "concurrent-mig", "completed": false, "failed": false}, "status", "migrationState")
							_ = c.Update(context.Background(), &live)
						}
					}
				}
				return err
			},
		})
		e.rec.Client = wrapped
		e.rec.APIReader = wrapped

		e.reconcile()
		if !mutated {
			t.Fatal("expected post-mint VMIM list to be intercepted")
		}
		for _, w := range e.recorded() {
			if strings.Contains(w, "VirtualMachineInstanceMigration") {
				t.Fatalf("created VMIM while VMI had in-progress migrationState: %v", e.recorded())
			}
		}
		u := e.get()
		if u.Status.Phase != v1alpha1.TalosUpgradePhaseFailed || !strings.Contains(u.Status.Message, "in-progress migrationState") {
			t.Fatalf("phase=%s message=%q", u.Status.Phase, u.Status.Message)
		}
	})
}

// Round-4 Blocker 4: resumed Running entry reads (first live authorization and
// mutual exclusion) and errAwaitingValidation backoff must honor persisted
// step and grant budgets.
func TestNodeMaintenanceResumedEntryReadsAndValidationBackoffHonorPersistedBudgets(t *testing.T) {
	t.Run("First outer auth and mutual exclusion list carry persisted step deadline", func(t *testing.T) {
		e := newNMEnv(t, nmOpts{})
		e.seed(v1alpha1.TalosNodeMaintenanceStepDrain, true, func(u *v1alpha1.TalosUpgrade) {
			dl := metav1.NewTime(e.clock().Add(30 * time.Second))
			u.Status.NodeMaintenance.Nodes[0].StepDeadline = &dl
		})
		var firstARDeadline, firstExclDeadline time.Time
		base := e.rec.Client
		wrapped := interceptor.NewClient(base.(client.WithWatch), interceptor.Funcs{
			Get: func(ctx context.Context, c client.WithWatch, key client.ObjectKey, obj client.Object, opts ...client.GetOption) error {
				if _, ok := obj.(*v1alpha1.AccessRequest); ok && firstARDeadline.IsZero() {
					if d, has := ctx.Deadline(); has {
						firstARDeadline = d
					}
				}
				return c.Get(ctx, key, obj, opts...)
			},
			List: func(ctx context.Context, c client.WithWatch, list client.ObjectList, opts ...client.ListOption) error {
				if _, ok := list.(*v1alpha1.TalosUpgradeList); ok && firstExclDeadline.IsZero() {
					if d, has := ctx.Deadline(); has {
						firstExclDeadline = d
					}
				}
				return c.List(ctx, list, opts...)
			},
		})
		e.rec.Client = wrapped
		e.rec.APIReader = wrapped
		e.reconcile()
		if firstARDeadline.IsZero() || time.Until(firstARDeadline) > 35*time.Second {
			t.Fatalf("first outer AccessRequest read not bounded by persisted StepDeadline: deadline=%v rem=%v", firstARDeadline, time.Until(firstARDeadline))
		}
		if firstExclDeadline.IsZero() || time.Until(firstExclDeadline) > 35*time.Second {
			t.Fatalf("outer mutual exclusion TalosUpgrade list not bounded by persisted StepDeadline: deadline=%v rem=%v", firstExclDeadline, time.Until(firstExclDeadline))
		}
	})

	t.Run("Stuck outer auth read stops on persisted step deadline", func(t *testing.T) {
		e := newNMEnv(t, nmOpts{})
		e.seed(v1alpha1.TalosNodeMaintenanceStepDrain, true, func(u *v1alpha1.TalosUpgrade) {
			dl := metav1.NewTime(e.clock().Add(2 * time.Second))
			u.Status.NodeMaintenance.Nodes[0].StepDeadline = &dl
		})
		base := e.rec.Client
		wrapped := interceptor.NewClient(base.(client.WithWatch), interceptor.Funcs{
			Get: func(ctx context.Context, c client.WithWatch, key client.ObjectKey, obj client.Object, opts ...client.GetOption) error {
				if _, ok := obj.(*v1alpha1.AccessRequest); ok {
					e.advance(5 * time.Second)
					return context.DeadlineExceeded
				}
				return c.Get(ctx, key, obj, opts...)
			},
		})
		e.rec.Client = wrapped
		e.rec.APIReader = wrapped
		e.reconcile()
		u := e.get()
		if u.Status.Phase != v1alpha1.TalosUpgradePhaseFailed || nmStep(u) != v1alpha1.TalosNodeMaintenanceStepDrain {
			t.Fatalf("phase=%s step=%s message=%q", u.Status.Phase, nmStep(u), u.Status.Message)
		}
		if !strings.Contains(u.Status.Message, "stopped at step Drain") || !strings.Contains(u.Status.Message, "uncordon it by hand") {
			t.Fatalf("message = %q", u.Status.Message)
		}
	})

	t.Run("Repeated errAwaitingValidation stops once persisted step deadline elapses", func(t *testing.T) {
		e := newNMEnv(t, nmOpts{})
		e.seed(v1alpha1.TalosNodeMaintenanceStepDrain, true, func(u *v1alpha1.TalosUpgrade) {
			dl := metav1.NewTime(e.clock().Add(5 * time.Second))
			u.Status.NodeMaintenance.Nodes[0].StepDeadline = &dl
		})
		// Make the AccessCatalog unvalidated so verifyLiveAuthorization returns errAwaitingValidation.
		var ac v1alpha1.AccessCatalog
		if err := e.fc.Get(context.Background(), client.ObjectKey{Name: "default"}, &ac); err != nil {
			t.Fatal(err)
		}
		ac.Generation++
		if err := e.fc.Update(context.Background(), &ac); err != nil {
			t.Fatal(err)
		}

		res := e.reconcile()
		if res.RequeueAfter <= 0 || res.RequeueAfter > 5*time.Second {
			t.Fatalf("expected bounded validation backoff <= 5s, got %v", res.RequeueAfter)
		}
		if u := e.get(); u.Status.Phase != v1alpha1.TalosUpgradePhaseRunning {
			t.Fatalf("should still be Running before deadline: phase=%s", u.Status.Phase)
		}

		e.advance(6 * time.Second)
		e.reconcile()
		u := e.get()
		if u.Status.Phase != v1alpha1.TalosUpgradePhaseFailed || nmStep(u) != v1alpha1.TalosNodeMaintenanceStepDrain {
			t.Fatalf("timed-out Drain did not stop during validation backoff: phase=%s step=%s message=%q", u.Status.Phase, nmStep(u), u.Status.Message)
		}
		if !strings.Contains(u.Status.Message, "stopped at step Drain") {
			t.Fatalf("message = %q", u.Status.Message)
		}
	})
}

// Round-4 nice-to-haves: Restored stop guidance, ClearFence surviving object
// recovery guidance, and untracked completed VMIM not stranding the next VMI's
// migration budget.
func TestNodeMaintenanceRound4NiceToHaves(t *testing.T) {
	t.Run("Restored stop instructs stopping the maintenance pass", func(t *testing.T) {
		e := newNMEnv(t, nmOpts{})
		e.rec.predicateHook = func(_ context.Context, _ *v1alpha1.TalosUpgrade, name v1alpha1.TalosMaintenancePredicateName) (*v1alpha1.TalosMaintenancePredicate, error) {
			if name == v1alpha1.TalosMaintenanceRestored {
				return failingPredicate(name, "ceph-degraded"), nil
			}
			return passingPredicate(name), nil
		}
		e.seed(v1alpha1.TalosNodeMaintenanceStepRestored, false, func(u *v1alpha1.TalosUpgrade) {
			started := metav1.NewTime(e.clock().Add(-20 * time.Minute))
			u.Status.NodeMaintenance.Nodes[0].StepStartedAt = &started
		})
		e.reconcile()
		u := e.get()
		if u.Status.Phase != v1alpha1.TalosUpgradePhaseFailed || nmStep(u) != v1alpha1.TalosNodeMaintenanceStepRestored {
			t.Fatalf("phase=%s step=%s message=%q", u.Status.Phase, nmStep(u), u.Status.Message)
		}
		if !strings.Contains(u.Status.Message, "stop the maintenance pass") || !strings.Contains(u.Status.Message, "do not start another disruption") {
			t.Fatalf("message missing pass-stop instruction: %q", u.Status.Message)
		}
	})

	t.Run("ClearFence status carries node and target-UID marker cleanup instructions", func(t *testing.T) {
		endpoints := map[string]string{"cp-1": "10.0.0.1:50000", "cp-2": "10.0.0.2:50000"}
		e := newNMEnv(t, nmOpts{})
		e.seed(v1alpha1.TalosNodeMaintenanceStepDispatch, true, func(u *v1alpha1.TalosUpgrade) {
			now := metav1.NewTime(e.clock())
			u.Status.Phase = v1alpha1.TalosUpgradePhaseFailed
			u.Status.Nodes[0].Phase = v1alpha1.TalosNodePhaseFailed
			u.Status.Nodes[0].DispatchedAt = &now
			u.Status.Nodes[0].WaitDeadline = &metav1.Time{Time: now.Add(time.Hour)}
		})
		var ac v1alpha1.AccessCatalog
		if err := e.fc.Get(context.Background(), client.ObjectKey{Name: "default"}, &ac); err != nil {
			t.Fatal(err)
		}
		var sa corev1.ServiceAccount
		if err := e.fc.Get(context.Background(), client.ObjectKey{Namespace: "agents", Name: "upgrader"}, &sa); err != nil {
			t.Fatal(err)
		}
		gotCF := runApprovedClearFence(t, e.fc, &ac, &sa, e.rec, e.clock(), "cf-msg", "cf-msg-uid", "ar-cf-msg-uid", e.tu.Name, endpoints)
		if gotCF.Status.Phase != v1alpha1.TalosUpgradePhaseSucceeded {
			t.Fatalf("ClearFence phase=%s message=%q", gotCF.Status.Phase, gotCF.Status.Message)
		}
		for _, want := range []string{"cp-1", "uncordon it by hand", string(v1alpha1.TalosMaintenanceCordonAnnotation), string(e.tu.UID)} {
			if !strings.Contains(gotCF.Status.Message, want) {
				t.Fatalf("ClearFence message missing %q: %q", want, gotCF.Status.Message)
			}
		}
	})
}
