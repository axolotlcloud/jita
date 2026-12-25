package upgrade

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	admissionv1 "k8s.io/api/admissionregistration/v1"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"

	"github.com/axolotlcloud/jita/api/v1alpha1"
	"github.com/axolotlcloud/jita/pkg/provider/talos"
)

func nodeMaintenanceTU(name string) *v1alpha1.TalosUpgrade {
	return &v1alpha1.TalosUpgrade{
		ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: "jita", UID: types.UID("uid-" + name)},
		Spec: v1alpha1.TalosUpgradeSpec{
			Requester:       v1alpha1.ServiceAccountReference{Namespace: "agents", Name: "upgrader"},
			RequesterUID:    "sa-uid-1",
			Operation:       v1alpha1.TalosOperationNodeMaintenance,
			Nodes:           []string{"cp-1"},
			NodeMaintenance: &v1alpha1.TalosNodeMaintenanceSpec{Action: v1alpha1.TalosNodeMaintenanceReboot},
		},
	}
}

func nodeMaintenanceScheme(t *testing.T) *runtime.Scheme {
	t.Helper()
	s := newTestScheme(t)
	if err := admissionv1.AddToScheme(s); err != nil {
		t.Fatal(err)
	}
	return s
}

// reconcileNodeMaintenance runs one reconcile of each object and returns them
// as stored afterward, with every non-status write recorded.
func reconcileNodeMaintenance(t *testing.T, r *Reconciler, spy *writeSpy, objs ...*v1alpha1.TalosUpgrade) map[string]v1alpha1.TalosUpgrade {
	t.Helper()
	return reconcileNodeMaintenanceAllowing(t, r, spy, nil, objs...)
}

// reconcileNodeMaintenanceAllowing reconciles objs and fails on any write
// outside status other than the allowed ones ("patch <name>").
func reconcileNodeMaintenanceAllowing(t *testing.T, r *Reconciler, spy *writeSpy, allowed map[string]bool, objs ...*v1alpha1.TalosUpgrade) map[string]v1alpha1.TalosUpgrade {
	t.Helper()
	out := map[string]v1alpha1.TalosUpgrade{}
	for _, o := range objs {
		if _, err := r.Reconcile(context.Background(), ctrl.Request{NamespacedName: client.ObjectKeyFromObject(o)}); err != nil {
			t.Fatalf("Reconcile %s: %v", o.Name, err)
		}
		var got v1alpha1.TalosUpgrade
		if err := spy.Get(context.Background(), client.ObjectKeyFromObject(o), &got); err != nil {
			t.Fatalf("Get %s: %v", o.Name, err)
		}
		out[o.Name] = got
	}
	for _, w := range spy.writes {
		if !allowed[w] {
			t.Fatalf("NodeMaintenance refusal wrote outside status: %v", spy.writes)
		}
	}
	return out
}

func newRefusalReconciler(t *testing.T, enabled bool, objs ...client.Object) (*Reconciler, *writeSpy, *fakeTalosCluster) {
	t.Helper()
	c := fake.NewClientBuilder().WithScheme(nodeMaintenanceScheme(t)).WithStatusSubresource(&v1alpha1.TalosUpgrade{}).WithObjects(objs...).Build()
	spy := &writeSpy{Client: c}
	cluster := &fakeTalosCluster{}
	return &Reconciler{Client: spy, APIReader: c, ClientFactory: cluster, NodeMaintenance: enabled}, spy, cluster
}

// With the flag off, every NodeMaintenance that hasn't started ends Failed
// with a status-only write: no finalizer change, no Talos client.
func TestNodeMaintenanceRefusedWhileDisabled(t *testing.T) {
	var objs []*v1alpha1.TalosUpgrade
	for _, phase := range []v1alpha1.TalosUpgradePhase{"", v1alpha1.TalosUpgradePhaseWaitingForApproval, v1alpha1.TalosUpgradePhaseAuthorized} {
		u := nodeMaintenanceTU("phase-" + strings.ToLower(string(phase)))
		u.Status.Phase = phase
		objs = append(objs, u)
	}
	withFinalizers := nodeMaintenanceTU("with-finalizers")
	withFinalizers.Finalizers = []string{TalosUpgradeFinalizer, MaintenanceFinalizer}
	withFinalizers.Status.Phase = v1alpha1.TalosUpgradePhaseAuthorized
	objs = append(objs, withFinalizers)
	// An object with the block but another operation is refused too.
	disguised := nodeMaintenanceTU("disguised")
	disguised.Spec.Operation = v1alpha1.TalosOperationReboot
	disguised.Spec.Reboot = &v1alpha1.TalosRebootSpec{}
	objs = append(objs, disguised)

	var cobjs []client.Object
	for _, o := range objs {
		cobjs = append(cobjs, o)
	}
	r, spy, cluster := newRefusalReconciler(t, false, cobjs...)
	got := reconcileNodeMaintenance(t, r, spy, objs...)
	for _, o := range objs {
		g := got[o.Name]
		if g.Status.Phase != v1alpha1.TalosUpgradePhaseFailed || g.Status.Message != msgNodeMaintenanceDisabled || g.Status.CompletedAt == nil {
			t.Errorf("%s: phase=%s message=%q", o.Name, g.Status.Phase, g.Status.Message)
		}
		if !slices.Equal(g.Finalizers, o.Finalizers) {
			t.Errorf("%s: finalizers %v, want %v", o.Name, g.Finalizers, o.Finalizers)
		}
	}
	if roles := cluster.rolesUsed(); len(roles) != 0 {
		t.Fatalf("refusal minted Talos clients: %v", roles)
	}
	if len(cluster.events) != 0 {
		t.Fatalf("refusal sent Talos RPCs: %v", cluster.events)
	}
}

// The refusal leaves alone any object it can't have started: terminal,
// fenced, or started by a newer release. A backout must keep that run's
// fence, finalizers, and status.
func TestNodeMaintenanceRefusalLeavesOtherObjectsAlone(t *testing.T) {
	now := metav1.Now()
	mk := func(name string, phase v1alpha1.TalosUpgradePhase) *v1alpha1.TalosUpgrade {
		u := nodeMaintenanceTU(name)
		u.Finalizers = []string{MaintenanceFinalizer}
		u.Status.Phase = phase
		return u
	}
	fenced := mk("fenced", v1alpha1.TalosUpgradePhaseFailed)
	fenced.Status.Nodes = []v1alpha1.TalosUpgradeNodeStatus{{Name: "cp-1", Phase: v1alpha1.TalosNodePhaseRebooting, DispatchedAt: &now}}
	done := mk("done", v1alpha1.TalosUpgradePhaseSucceeded)
	cancelled := mk("cancelled", v1alpha1.TalosUpgradePhaseCancelled)
	running := mk("running", v1alpha1.TalosUpgradePhaseRunning)
	running.Status.NodeMaintenance = &v1alpha1.TalosNodeMaintenanceStatus{Nodes: []v1alpha1.TalosNodeMaintenanceNodeStatus{{Name: "cp-1", Step: v1alpha1.TalosNodeMaintenanceStepDrain}}}
	dispatched := mk("dispatched", v1alpha1.TalosUpgradePhaseAuthorized)
	dispatched.Status.Nodes = []v1alpha1.TalosUpgradeNodeStatus{{Name: "cp-1", Phase: v1alpha1.TalosNodePhaseRebooting, DispatchedAt: &now}}
	stepped := mk("stepped", v1alpha1.TalosUpgradePhaseAuthorized)
	stepped.Status.NodeMaintenance = &v1alpha1.TalosNodeMaintenanceStatus{}
	// A deleted run keeps a fence for ClearFence. Unfenced, it ends and loses
	// its finalizer (TestNodeMaintenanceEnvtest "deleting run").
	deleting := mk("deleting", v1alpha1.TalosUpgradePhaseRunning)
	deleting.DeletionTimestamp = &now
	deleting.Status.Nodes = []v1alpha1.TalosUpgradeNodeStatus{{Name: "cp-1", Phase: v1alpha1.TalosNodePhaseRebooting, DispatchedAt: &now}}
	// NodeMaintenance never touches the legacy finalizer.
	legacy := mk("legacy", v1alpha1.TalosUpgradePhaseFailed)
	legacy.Finalizers = []string{TalosUpgradeFinalizer}
	objs := []*v1alpha1.TalosUpgrade{fenced, done, cancelled, running, dispatched, stepped, deleting, legacy}
	// A terminal run without a fence keeps nothing: its own finalizer goes,
	// and nothing else about it changes.
	released := map[string]bool{"done": true, "cancelled": true}

	for _, enabled := range []bool{false, true} {
		var cobjs []client.Object
		for _, o := range objs {
			cobjs = append(cobjs, o.DeepCopy())
		}
		r, spy, cluster := newRefusalReconciler(t, enabled, cobjs...)
		before := map[string]string{}
		for _, o := range objs {
			var cur v1alpha1.TalosUpgrade
			if err := spy.Get(context.Background(), client.ObjectKeyFromObject(o), &cur); err != nil {
				t.Fatal(err)
			}
			before[o.Name] = cur.ResourceVersion
		}
		got := reconcileNodeMaintenanceAllowing(t, r, spy, map[string]bool{"patch done": true, "patch cancelled": true}, objs...)
		for _, o := range objs {
			g := got[o.Name]
			if released[o.Name] {
				if len(g.Finalizers) != 0 || g.Status.Phase != o.Status.Phase || g.Status.Message != o.Status.Message {
					t.Errorf("enabled=%v %s: finalizers %v phase %s message %q", enabled, o.Name, g.Finalizers, g.Status.Phase, g.Status.Message)
				}
				continue
			}
			if g.ResourceVersion != before[o.Name] {
				t.Errorf("enabled=%v %s: object was written (phase %s, message %q)", enabled, o.Name, g.Status.Phase, g.Status.Message)
			}
			if !slices.Equal(g.Finalizers, o.Finalizers) {
				t.Errorf("enabled=%v %s: finalizers %v", enabled, o.Name, g.Finalizers)
			}
		}
		if roles := cluster.rolesUsed(); len(roles) != 0 {
			t.Fatalf("refusal minted Talos clients: %v", roles)
		}
	}
}

// With the flag on, this release still refuses, and says why: first that the
// finalizer's admission policy is missing or drifted, then that the executor
// isn't in this release.
func TestNodeMaintenanceRefusedWhileEnabled(t *testing.T) {
	shippedPolicy, shippedBinding, err := loadShippedPolicy(TalosUpgradePolicyName)
	if err != nil {
		t.Fatal(err)
	}
	policy := func(mutate func(*admissionv1.ValidatingAdmissionPolicy)) *admissionv1.ValidatingAdmissionPolicy {
		p := shippedPolicy.DeepCopy()
		p.ResourceVersion = ""
		if mutate != nil {
			mutate(p)
		}
		return p
	}
	binding := shippedBinding.DeepCopy()
	binding.ResourceVersion = ""

	for name, tc := range map[string]struct {
		objs []client.Object
		want string
	}{
		"no policy":  {nil, `node maintenance refused: required ValidatingAdmissionPolicy "jita-talosupgrade" is unavailable`},
		"no binding": {[]client.Object{policy(nil)}, `node maintenance refused: required ValidatingAdmissionPolicyBinding "jita-talosupgrade" is unavailable`},
		"finalizer clause dropped": {[]client.Object{policy(func(p *admissionv1.ValidatingAdmissionPolicy) {
			p.Spec.Validations = slices.DeleteFunc(p.Spec.Validations, func(v admissionv1.Validation) bool {
				return strings.Contains(v.Message, "maintenance finalizer stays")
			})
		}), binding.DeepCopy()}, `does not match the shipped policy`},
		"shipped policy": {[]client.Object{policy(nil), binding.DeepCopy()}, msgNodeMaintenanceNotImplemented},
	} {
		t.Run(name, func(t *testing.T) {
			u := nodeMaintenanceTU("enabled")
			u.Status.Phase = v1alpha1.TalosUpgradePhaseAuthorized
			r, spy, cluster := newRefusalReconciler(t, true, append(tc.objs, u)...)
			g := reconcileNodeMaintenance(t, r, spy, u)["enabled"]
			if g.Status.Phase != v1alpha1.TalosUpgradePhaseFailed || !strings.Contains(g.Status.Message, tc.want) {
				t.Fatalf("phase=%s message=%q, want %q", g.Status.Phase, g.Status.Message, tc.want)
			}
			if len(g.Finalizers) != 0 || len(cluster.rolesUsed()) != 0 {
				t.Fatalf("finalizers=%v roles=%v", g.Finalizers, cluster.rolesUsed())
			}
		})
	}
}

// TestUnknownOperationFailsWithoutWrites models a provider predating
// NodeMaintenance that reads one (possible only with a newer CRD): to such a
// binary the operation is unknown. v0.5.1's write path for an unknown
// operation is the one this tree runs for "FutureOperation". It ends
// terminal before any finalizer or Talos client, and writes only status.
func TestUnknownOperationFailsWithoutWrites(t *testing.T) {
	fc, tu, _, _, _, cluster, rec, _ := setupFixture(t, fixtureOpts{
		operation: v1alpha1.TalosOperationReboot,
		nodes:     []string{"cp-1"},
		reboot:    &v1alpha1.TalosRebootSpec{},
		grantCfg: map[string]any{
			"mode":      "controller",
			"operation": "Reboot",
			"endpoints": map[string]string{"cp-1": "10.0.0.1:50000", "cp-2": "10.0.0.2:50000"},
		},
	})
	var cur v1alpha1.TalosUpgrade
	if err := fc.Get(context.Background(), client.ObjectKeyFromObject(tu), &cur); err != nil {
		t.Fatal(err)
	}
	// The fake client doesn't enforce the CRD enum or spec immutability.
	cur.Spec.Operation = "FutureOperation"
	cur.Spec.Reboot = nil
	if err := fc.Update(context.Background(), &cur); err != nil {
		t.Fatal(err)
	}
	spy := &writeSpy{Client: fc}
	rec.Client = spy
	if _, err := rec.Reconcile(context.Background(), ctrl.Request{NamespacedName: client.ObjectKeyFromObject(tu)}); err != nil {
		t.Fatal(err)
	}
	var got v1alpha1.TalosUpgrade
	if err := fc.Get(context.Background(), client.ObjectKeyFromObject(tu), &got); err != nil {
		t.Fatal(err)
	}
	// The provider rejects the request, so the run ends Cancelled.
	if !got.Status.Phase.IsTerminal() || !strings.Contains(got.Status.Message, `"FutureOperation"`) {
		t.Fatalf("phase=%s message=%q", got.Status.Phase, got.Status.Message)
	}
	if len(spy.writes) != 0 || len(got.Finalizers) != 0 {
		t.Fatalf("writes=%v finalizers=%v", spy.writes, got.Finalizers)
	}
	if roles := cluster.rolesUsed(); len(roles) != 0 {
		t.Fatalf("minted Talos clients: %v", roles)
	}
}

// ClearFence accepts a fenced NodeMaintenance target, clears its fence, and
// then removes its dedicated finalizer.
func TestClearFenceAcceptsNodeMaintenanceTarget(t *testing.T) {
	endpoints := map[string]string{"cp-1": "10.0.0.1:50000", "cp-2": "10.0.0.2:50000"}
	fc, _, _, ac, sa, _, rec, clk := setupFixture(t, fixtureOpts{
		operation: v1alpha1.TalosOperationReboot,
		nodes:     []string{"cp-2"},
		reboot:    &v1alpha1.TalosRebootSpec{},
		grantCfg:  map[string]any{"mode": "controller", "operation": "Reboot", "endpoints": endpoints},
	})
	dispatched := metav1.NewTime(clk.Add(-10 * time.Minute))
	target := nodeMaintenanceTU("nm-fenced")
	target.Finalizers = []string{MaintenanceFinalizer}
	target.CreationTimestamp = metav1.NewTime(clk.Add(-time.Hour))
	if err := fc.Create(context.Background(), target); err != nil {
		t.Fatal(err)
	}
	target.Status = v1alpha1.TalosUpgradeStatus{
		Phase:   v1alpha1.TalosUpgradePhaseFailed,
		Message: "node did not return before its deadline",
		Nodes: []v1alpha1.TalosUpgradeNodeStatus{{
			Name: "cp-1", Endpoint: "10.0.0.1:50000", Phase: v1alpha1.TalosNodePhaseRebooting,
			PreBootID: "boot-0-cp1", DispatchedAt: &dispatched,
		}},
		NodeMaintenance: &v1alpha1.TalosNodeMaintenanceStatus{Nodes: []v1alpha1.TalosNodeMaintenanceNodeStatus{{
			Name: "cp-1", Step: v1alpha1.TalosNodeMaintenanceStepDispatch, Marker: string(target.UID),
		}}},
	}
	if err := fc.Status().Update(context.Background(), target); err != nil {
		t.Fatal(err)
	}
	if !talos.IsFenceTargetEligible(target) {
		t.Fatal("synthetic target is not eligible")
	}

	done := runApprovedClearFence(t, fc, ac, sa, rec, clk, "clear-nm", "uid-clear-nm", "ar-uid-clear-nm", target.Name, endpoints)
	if done.Status.ClearFence == nil || done.Status.ClearFence.TargetOperation != v1alpha1.TalosOperationNodeMaintenance {
		t.Fatalf("evidence = %+v", done.Status.ClearFence)
	}
	var got v1alpha1.TalosUpgrade
	if err := fc.Get(context.Background(), client.ObjectKeyFromObject(target), &got); err != nil {
		t.Fatal(err)
	}
	if got.Status.FenceCleared == nil || got.Status.FenceCleared.ClearedByUID != "uid-clear-nm" || talos.HasActiveFence(&got) {
		t.Fatalf("fence not cleared: %+v", got.Status)
	}
	if len(got.Finalizers) != 0 {
		t.Fatalf("ClearFence left finalizers %v", got.Finalizers)
	}
	if got.Status.NodeMaintenance == nil || got.Status.NodeMaintenance.Nodes[0].Marker != string(target.UID) {
		t.Fatalf("ClearFence dropped the run's record: %+v", got.Status.NodeMaintenance)
	}
}

// While a Node carries a maintenance cordon marker, plain node-disrupting
// operations fail: a NodeMaintenance that stopped without a fence can leave a
// node cordoned and drained. Waiting instead would wedge later snapshots and
// dry runs behind the request and fire it the moment the node is uncordoned.
func TestMaintenanceCordonMarkerBlocksDisruptiveOperations(t *testing.T) {
	endpoints := map[string]string{"cp-1": "10.0.0.1:50000", "cp-2": "10.0.0.2:50000"}
	marked := readyNodeWithIP("cp-1", "10.0.0.1")
	marked.Annotations = map[string]string{v1alpha1.TalosMaintenanceCordonAnnotation: "uid-stopped-run"}
	marked.Spec.Unschedulable = true
	for name, opts := range map[string]fixtureOpts{
		"Reboot": {
			operation: v1alpha1.TalosOperationReboot, nodes: []string{"cp-2"}, reboot: &v1alpha1.TalosRebootSpec{},
			grantCfg: map[string]any{"mode": "controller", "operation": "Reboot", "endpoints": endpoints},
		},
		"UpgradeOS": {
			operation: v1alpha1.TalosOperationUpgradeOS, nodes: []string{"cp-2"},
			upgradeOS: &v1alpha1.TalosUpgradeOSSpec{Image: "factory.talos.dev/installer/abc:v1.12.0"},
			grantCfg: map[string]any{"mode": "controller", "operation": "UpgradeOS", "endpoints": endpoints,
				"allowedImagePattern": `^factory\.talos\.dev/installer/abc:v1\.[0-9]+\.[0-9]+$`},
		},
		"UpgradeK8s": {
			operation: v1alpha1.TalosOperationUpgradeK8s, upgradeK8s: &v1alpha1.TalosUpgradeK8sSpec{ToVersion: "1.34.1"},
			grantCfg: map[string]any{"mode": "controller", "operation": "UpgradeK8s", "endpoints": endpoints},
		},
	} {
		t.Run(name, func(t *testing.T) {
			opts.k8sNodes = []client.Object{marked.DeepCopy(), readyNodeWithIP("cp-2", "10.0.0.2")}
			fc, tu, _, _, _, cluster, rec, _ := setupFixture(t, opts)
			res, err := rec.Reconcile(context.Background(), ctrl.Request{NamespacedName: client.ObjectKeyFromObject(tu)})
			if err != nil {
				t.Fatal(err)
			}
			if res.RequeueAfter != 0 {
				t.Fatalf("requeued (%+v) instead of failing on the marker", res)
			}
			var got v1alpha1.TalosUpgrade
			if err := fc.Get(context.Background(), client.ObjectKeyFromObject(tu), &got); err != nil {
				t.Fatal(err)
			}
			if got.Status.Phase != v1alpha1.TalosUpgradePhaseFailed || got.Status.CompletedAt == nil || len(got.Finalizers) != 0 ||
				!strings.Contains(got.Status.Message, "Node cp-1 carries the maintenance cordon marker") {
				t.Fatalf("phase=%s message=%q finalizers=%v", got.Status.Phase, got.Status.Message, got.Finalizers)
			}
			if roles := cluster.rolesUsed(); len(roles) != 0 || len(cluster.events) != 0 {
				t.Fatalf("roles=%v events=%v", roles, cluster.events)
			}

			// A snapshot filed after it isn't held behind it.
			snap := &v1alpha1.TalosUpgrade{
				ObjectMeta: metav1.ObjectMeta{Name: "snap", Namespace: tu.Namespace, UID: "uid-snap", CreationTimestamp: metav1.NewTime(tu.CreationTimestamp.Add(time.Minute))},
				Spec:       v1alpha1.TalosUpgradeSpec{Operation: v1alpha1.TalosOperationEtcdSnapshot, Nodes: []string{"cp-2"}},
				Status:     v1alpha1.TalosUpgradeStatus{Phase: v1alpha1.TalosUpgradePhaseAuthorized},
			}
			if err := rec.checkMutualExclusion(context.Background(), snap); err != nil {
				t.Fatalf("snapshot held behind the failed request: %v", err)
			}
		})
	}

	// A marker set after the run starts fails it at the dispatch check, before
	// any reboot.
	t.Run("at dispatch", func(t *testing.T) {
		fc, tu, _, _, _, cluster, rec, _ := setupFixture(t, fixtureOpts{
			operation: v1alpha1.TalosOperationReboot, nodes: []string{"cp-2"}, reboot: &v1alpha1.TalosRebootSpec{},
			grantCfg: map[string]any{"mode": "controller", "operation": "Reboot", "endpoints": endpoints},
			k8sNodes: []client.Object{readyNodeWithIP("cp-1", "10.0.0.1"), readyNodeWithIP("cp-2", "10.0.0.2")},
		})
		var marked bool
		rec.ClientFactory = &hookClientFactory{inner: rec.ClientFactory, onForRole: func(string) {
			if marked {
				return
			}
			marked = true
			var n corev1.Node
			if err := fc.Get(context.Background(), client.ObjectKey{Name: "cp-1"}, &n); err != nil {
				t.Error(err)
				return
			}
			n.Annotations = map[string]string{v1alpha1.TalosMaintenanceCordonAnnotation: "uid-stopped-run"}
			if err := fc.Update(context.Background(), &n); err != nil {
				t.Error(err)
			}
		}}
		res, err := rec.Reconcile(context.Background(), ctrl.Request{NamespacedName: client.ObjectKeyFromObject(tu)})
		if err != nil || res.RequeueAfter != 0 {
			t.Fatalf("Reconcile = %+v, %v", res, err)
		}
		var got v1alpha1.TalosUpgrade
		if err := fc.Get(context.Background(), client.ObjectKeyFromObject(tu), &got); err != nil {
			t.Fatal(err)
		}
		if !marked || got.Status.Phase != v1alpha1.TalosUpgradePhaseFailed || !strings.Contains(got.Status.Message, "maintenance cordon marker") {
			t.Fatalf("marked=%v phase=%s message=%q", marked, got.Status.Phase, got.Status.Message)
		}
		if got.Status.Nodes[0].DispatchedAt != nil || slices.ContainsFunc(cluster.events, func(e string) bool { return strings.HasPrefix(e, "reboot:") }) {
			t.Fatalf("dispatched despite the marker: nodes=%+v events=%v", got.Status.Nodes, cluster.events)
		}
		if len(got.Finalizers) != 0 {
			t.Fatalf("finalizers=%v", got.Finalizers)
		}
	})

	// Behind a Running run, a request still waits: the marker check comes
	// after the active-run checks.
	t.Run("behind a running run", func(t *testing.T) {
		running := nodeMaintenanceTU("running")
		running.Status.Phase = v1alpha1.TalosUpgradePhaseRunning
		fc, tu, _, _, _, _, rec, _ := setupFixture(t, fixtureOpts{
			operation: v1alpha1.TalosOperationReboot, nodes: []string{"cp-2"}, reboot: &v1alpha1.TalosRebootSpec{},
			grantCfg: map[string]any{"mode": "controller", "operation": "Reboot", "endpoints": endpoints},
			k8sNodes: []client.Object{marked.DeepCopy(), readyNodeWithIP("cp-2", "10.0.0.2"), running},
		})
		res, err := rec.Reconcile(context.Background(), ctrl.Request{NamespacedName: client.ObjectKeyFromObject(tu)})
		if err != nil || res.RequeueAfter == 0 {
			t.Fatalf("Reconcile = %+v, %v; want a requeue", res, err)
		}
		var got v1alpha1.TalosUpgrade
		if err := fc.Get(context.Background(), client.ObjectKeyFromObject(tu), &got); err != nil {
			t.Fatal(err)
		}
		if got.Status.Phase != v1alpha1.TalosUpgradePhaseAuthorized {
			t.Fatalf("phase=%s message=%q", got.Status.Phase, got.Status.Message)
		}
	})

	// Without the marker the same Reboot proceeds.
	fc, tu, _, _, _, cluster, rec, _ := setupFixture(t, fixtureOpts{
		operation: v1alpha1.TalosOperationReboot, nodes: []string{"cp-2"}, reboot: &v1alpha1.TalosRebootSpec{},
		grantCfg: map[string]any{"mode": "controller", "operation": "Reboot", "endpoints": endpoints},
		k8sNodes: []client.Object{readyNodeWithIP("cp-1", "10.0.0.1"), readyNodeWithIP("cp-2", "10.0.0.2")},
	})
	if _, err := rec.Reconcile(context.Background(), ctrl.Request{NamespacedName: client.ObjectKeyFromObject(tu)}); err != nil {
		t.Fatal(err)
	}
	var started v1alpha1.TalosUpgrade
	if err := fc.Get(context.Background(), client.ObjectKeyFromObject(tu), &started); err != nil {
		t.Fatal(err)
	}
	if started.Status.Phase == v1alpha1.TalosUpgradePhaseAuthorized && len(cluster.rolesUsed()) == 0 {
		t.Fatalf("unmarked control did not start: phase=%s message=%q", started.Status.Phase, started.Status.Message)
	}

	// Only a NodeMaintenance run's own marker on the Node it recorded passes.
	own := &Reconciler{Client: fc, APIReader: fc}
	self := readyNodeWithIP("cp-3", "10.0.0.3")
	self.UID = "node-uid-cp-3"
	self.Annotations = map[string]string{v1alpha1.TalosMaintenanceCordonAnnotation: "uid-nm"}
	if err := fc.Create(context.Background(), self); err != nil {
		t.Fatal(err)
	}
	nm := nodeMaintenanceTU("nm")
	nm.Spec.Nodes = []string{"cp-3"}
	nm.Status.NodeMaintenance = &v1alpha1.TalosNodeMaintenanceStatus{Nodes: []v1alpha1.TalosNodeMaintenanceNodeStatus{
		{Name: "cp-3", Step: v1alpha1.TalosNodeMaintenanceStepDispatch, KubeNodeUID: self.UID, Marker: "uid-nm"},
	}}
	if err := own.checkMaintenanceCordons(context.Background(), nm); err != nil {
		t.Fatalf("own marker on its own target held the run: %v", err)
	}
	for name, mutate := range map[string]func(*v1alpha1.TalosUpgrade){
		"another run": func(u *v1alpha1.TalosUpgrade) { u.UID = "uid-other" },
		"Reboot with its UID": func(u *v1alpha1.TalosUpgrade) {
			u.Spec.Operation = v1alpha1.TalosOperationReboot
			u.Spec.NodeMaintenance = nil
		},
		"nothing recorded": func(u *v1alpha1.TalosUpgrade) { u.Status.NodeMaintenance = nil },
		"another Node":     func(u *v1alpha1.TalosUpgrade) { u.Status.NodeMaintenance.Nodes[0].KubeNodeUID = "node-uid-cp-1" },
		"not its node":     func(u *v1alpha1.TalosUpgrade) { u.Spec.Nodes = []string{"cp-1"} },
	} {
		u := nm.DeepCopy()
		mutate(u)
		if err := own.checkMaintenanceCordons(context.Background(), u); !errors.Is(err, errMaintenanceCordonHeld) {
			t.Errorf("%s: err = %v, want the marker to hold", name, err)
		}
	}
	// An empty UID never matches, not even an empty marker.
	self.Annotations[v1alpha1.TalosMaintenanceCordonAnnotation] = ""
	if err := fc.Update(context.Background(), self); err != nil {
		t.Fatal(err)
	}
	blank := nm.DeepCopy()
	blank.UID = ""
	for _, u := range []*v1alpha1.TalosUpgrade{blank, {Spec: v1alpha1.TalosUpgradeSpec{Operation: v1alpha1.TalosOperationReboot, Nodes: []string{"cp-2"}}}} {
		if err := own.checkMaintenanceCordons(context.Background(), u); !errors.Is(err, errMaintenanceCordonHeld) {
			t.Errorf("%s with an empty UID: err = %v, want the empty marker to hold", u.Spec.Operation, err)
		}
	}

	// A dry-run UpgradeK8s only reads, so a marker doesn't hold it.
	if disruptsNodes(&v1alpha1.TalosUpgrade{Spec: v1alpha1.TalosUpgradeSpec{
		Operation: v1alpha1.TalosOperationUpgradeK8s, UpgradeK8s: &v1alpha1.TalosUpgradeK8sSpec{ToVersion: "1.34.1", DryRun: true},
	}}) {
		t.Fatal("dry-run UpgradeK8s counts as disruptive")
	}
	if disruptsNodes(&v1alpha1.TalosUpgrade{Spec: v1alpha1.TalosUpgradeSpec{
		Operation: v1alpha1.TalosOperationReboot, Reboot: &v1alpha1.TalosRebootSpec{}, Maintenance: &v1alpha1.TalosMaintenanceSpec{DryRun: true},
	}}) {
		t.Fatal("a read-only maintenance check counts as disruptive")
	}
	for _, op := range []v1alpha1.TalosUpgradeOperation{v1alpha1.TalosOperationRollback, v1alpha1.TalosOperationNodeMaintenance} {
		if !disruptsNodes(&v1alpha1.TalosUpgrade{Spec: v1alpha1.TalosUpgradeSpec{Operation: op}}) {
			t.Fatalf("%s does not count as disruptive", op)
		}
	}
	for _, op := range []v1alpha1.TalosUpgradeOperation{v1alpha1.TalosOperationEtcdSnapshot, v1alpha1.TalosOperationClearFence} {
		if disruptsNodes(&v1alpha1.TalosUpgrade{Spec: v1alpha1.TalosUpgradeSpec{Operation: op}}) {
			t.Fatalf("%s counts as disruptive", op)
		}
	}
}

func TestFinalizerFor(t *testing.T) {
	for op, want := range map[v1alpha1.TalosUpgradeOperation]string{
		v1alpha1.TalosOperationNodeMaintenance: MaintenanceFinalizer,
		v1alpha1.TalosOperationReboot:          TalosUpgradeFinalizer,
		v1alpha1.TalosOperationUpgradeOS:       TalosUpgradeFinalizer,
		v1alpha1.TalosOperationUpgradeK8s:      TalosUpgradeFinalizer,
		v1alpha1.TalosOperationRollback:        TalosUpgradeFinalizer,
		v1alpha1.TalosOperationEtcdSnapshot:    TalosUpgradeFinalizer,
	} {
		if got := finalizerFor(&v1alpha1.TalosUpgrade{Spec: v1alpha1.TalosUpgradeSpec{Operation: op}}); got != want {
			t.Errorf("finalizerFor(%s) = %s, want %s", op, got, want)
		}
	}
	// A block without the operation still counts, so legacy paths never see it.
	if got := finalizerFor(&v1alpha1.TalosUpgrade{Spec: v1alpha1.TalosUpgradeSpec{
		Operation: v1alpha1.TalosOperationReboot, NodeMaintenance: &v1alpha1.TalosNodeMaintenanceSpec{},
	}}); got != MaintenanceFinalizer {
		t.Errorf("finalizerFor(Reboot with nodeMaintenance) = %s", got)
	}
}
