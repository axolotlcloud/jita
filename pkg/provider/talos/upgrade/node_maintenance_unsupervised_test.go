package upgrade

import (
	"context"
	"errors"
	"fmt"
	"runtime/debug"
	"strings"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/types"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"

	"github.com/axolotlcloud/jita/api/v1alpha1"
	"github.com/axolotlcloud/jita/pkg/provider/talos"
)

// countCreates returns how many migration creates the drain identity sent.
func (e *nmEnv) countCreates() int {
	n := 0
	for _, w := range e.recorded() {
		if strings.HasPrefix(w, "create VirtualMachineInstanceMigration") {
			n++
		}
	}
	return n
}

// withIntent records the migration intent a stopped controller persisted
// before its create.
func withIntent(at time.Time) func(*v1alpha1.TalosUpgrade) {
	return func(u *v1alpha1.TalosUpgrade) {
		t := metav1.NewTime(at)
		u.Status.NodeMaintenance.Nodes[0].MigrateVMIs[0].MigrationStartedAt = &t
	}
}

// The intent is durable before the create is sent.
func TestNodeMaintenanceMigrationIntentPersistedBeforeCreate(t *testing.T) {
	e := newNMEnv(t, nmOpts{extraObjs: append(workloadObjs(), vmiObj("devbox", "devbox", "cp-1", nil))})
	sim := &kubevirtSim{e: e}
	sim.install()
	created := sim.e.onCreate
	sawIntent := false
	e.onCreate = func(obj client.Object) {
		// The fake writer rereads the live run; check what it saw.
		st := nmNode(e.get())
		sawIntent = len(st.MigrateVMIs) == 1 && st.MigrateVMIs[0].MigrationStartedAt != nil && st.Migration == nil
		created(obj)
	}
	e.reconcile()
	u := e.get()
	if u.Status.Phase != v1alpha1.TalosUpgradePhaseSucceeded || !sawIntent || e.countCreates() != 1 {
		t.Fatalf("phase=%s intent=%v creates=%d message=%q", u.Status.Phase, sawIntent, e.countCreates(), u.Status.Message)
	}
}

// A restart after the intent was persisted never creates again: a visible
// migration of the run is adopted, and without one the run stops with the
// node uncordoned.
func TestNodeMaintenanceMigrationIntentRestart(t *testing.T) {
	for _, visible := range []bool{true, false} {
		name := "migration visible"
		if !visible {
			name = "no migration visible"
		}
		t.Run(name, func(t *testing.T) {
			e := newNMEnv(t, nmOpts{extraObjs: append(workloadObjs(), vmiObj("devbox", "devbox", "cp-1", nil))})
			sim := &kubevirtSim{e: e}
			sim.install()
			if visible {
				// The create landed; its status write didn't.
				m := newMigration(e.tu, "devbox", "devbox")
				m.SetName("jita-maint-migrate-abcde")
				m.SetUID("vmim-uid-1")
				_ = unstructured.SetNestedField(m.Object, "Succeeded", "status", "phase")
				if err := e.fc.Create(context.Background(), m); err != nil {
					t.Fatal(err)
				}
				sim.vmim = m.GetUID()
			}
			e.seed(v1alpha1.TalosNodeMaintenanceStepMigrateVMIs, false, withIntent(e.clock().Add(-time.Minute)))
			if visible {
				sim.moveVMI(true)
			}
			e.reconcile()
			u := e.get()
			if e.countCreates() != 0 {
				t.Fatalf("created a migration after its intent was recorded: %v", e.recorded())
			}
			if visible {
				if u.Status.Phase != v1alpha1.TalosUpgradePhaseSucceeded {
					t.Fatalf("phase=%s message=%q", u.Status.Phase, u.Status.Message)
				}
				return
			}
			if u.Status.Phase != v1alpha1.TalosUpgradePhaseFailed || nmStep(u) != v1alpha1.TalosNodeMaintenanceStepMigrateVMIs ||
				!strings.Contains(u.Status.Message, "the migration may have been created") ||
				!strings.Contains(u.Status.Message, "refusing to create another") {
				t.Fatalf("phase=%s step=%s message=%q", u.Status.Phase, nmStep(u), u.Status.Message)
			}
			if n := e.node("cp-1"); n.Spec.Unschedulable || len(n.Annotations) != 0 {
				t.Fatalf("node changed: %+v", n)
			}
		})
	}
}

// Two leaders racing to record the intent: only one CAS wins, and the loser
// sends nothing. Here the other leader wins and its create never becomes
// visible, so this controller stops instead of creating.
func TestNodeMaintenanceMigrationIntentRaceSendsOnce(t *testing.T) {
	e := newNMEnv(t, nmOpts{extraObjs: append(workloadObjs(), vmiObj("devbox", "devbox", "cp-1", nil))})
	e.seed(v1alpha1.TalosNodeMaintenanceStepMigrateVMIs, false, nil)
	raced := false
	e.rec.Client = interceptor.NewClient(e.fc.(client.WithWatch), interceptor.Funcs{
		SubResourceUpdate: func(ctx context.Context, c client.Client, sub string, obj client.Object, opts ...client.SubResourceUpdateOption) error {
			u, ok := obj.(*v1alpha1.TalosUpgrade)
			if ok && !raced && u.Status.NodeMaintenance != nil && len(u.Status.NodeMaintenance.Nodes[0].MigrateVMIs) == 1 &&
				u.Status.NodeMaintenance.Nodes[0].MigrateVMIs[0].MigrationStartedAt != nil {
				raced = true
				other := e.get()
				withIntent(e.clock())(other)
				if err := c.SubResource(sub).Update(ctx, other); err != nil {
					t.Fatal(err)
				}
			}
			return c.SubResource(sub).Update(ctx, obj, opts...)
		},
	})
	e.reconcile()
	if !raced || e.countCreates() != 0 {
		t.Fatalf("raced=%v creates=%d", raced, e.countCreates())
	}
	e.reconcile()
	u := e.get()
	if e.countCreates() != 0 || u.Status.Phase != v1alpha1.TalosUpgradePhaseFailed || !strings.Contains(u.Status.Message, "refusing to create another") {
		t.Fatalf("creates=%d phase=%s message=%q", e.countCreates(), u.Status.Phase, u.Status.Message)
	}
}

// A cordon patch whose outcome is unknown keeps the marker-specific recovery
// even when the Node reads back unchanged: the patch can still commit.
func TestNodeMaintenanceCordonUnknownOutcomeKeepsMarkerRecovery(t *testing.T) {
	e := newNMEnv(t, nmOpts{})
	e.seed(v1alpha1.TalosNodeMaintenanceStepCordon, false, nil)
	e.patch = func(client.Object) error { return apierrors.NewInternalError(errors.New("response lost")) }
	e.reconcile()
	u := e.get()
	if u.Status.Phase != v1alpha1.TalosUpgradePhaseFailed || nmStep(u) != v1alpha1.TalosNodeMaintenanceStepCordon ||
		!strings.Contains(u.Status.Message, "the cordon outcome is unknown") ||
		!strings.Contains(u.Status.Message, v1alpha1.TalosMaintenanceCordonAnnotation+"="+string(u.UID)) {
		t.Fatalf("phase=%s step=%s message=%q", u.Status.Phase, nmStep(u), u.Status.Message)
	}
}

// clearFencedTarget seeds a NodeMaintenance whose dispatch outcome is unknown:
// fenced, cordoned with its marker, its migration done.
func (e *nmEnv) clearFencedTarget() {
	e.seed(v1alpha1.TalosNodeMaintenanceStepDispatch, true, func(u *v1alpha1.TalosUpgrade) {
		now := metav1.NewTime(e.clock())
		u.Status.Phase = v1alpha1.TalosUpgradePhaseFailed
		u.Status.Nodes[0].Phase = v1alpha1.TalosNodePhaseFailed
		u.Status.Nodes[0].DispatchedAt = &now
		u.Status.Nodes[0].WaitDeadline = &metav1.Time{Time: now.Add(time.Hour)}
		// Every copy of the stop's guidance says to approve a ClearFence.
		stale := "stopped at step Dispatch: if the dispatch fence is held, approve a ClearFence first"
		u.Status.Message = stale
		u.Status.NodeMaintenance.Nodes[0].Message = stale
		u.Status.Nodes[0].Message = "ambiguous dispatch outcome: not verified"
		meta.SetStatusCondition(&u.Status.Conditions, metav1.Condition{
			Type: v1alpha1.ConditionTalosUpgradeComplete, Status: metav1.ConditionFalse, Reason: "Failed", Message: stale,
		})
	})
}

func (e *nmEnv) runClearFence(name string) *v1alpha1.TalosUpgrade {
	e.t.Helper()
	var ac v1alpha1.AccessCatalog
	if err := e.fc.Get(context.Background(), client.ObjectKey{Name: "default"}, &ac); err != nil {
		e.t.Fatal(err)
	}
	var sa corev1.ServiceAccount
	if err := e.fc.Get(context.Background(), client.ObjectKey{Namespace: "agents", Name: "upgrader"}, &sa); err != nil {
		e.t.Fatal(err)
	}
	endpoints := map[string]string{"cp-1": "10.0.0.1:50000", "cp-2": "10.0.0.2:50000"}
	return runApprovedClearFence(e.t, e.fc, &ac, &sa, e.rec, e.clock(), name, types.UID(name+"-uid"), types.UID(name+"-ar-uid"), e.tu.Name, endpoints)
}

// ClearFence leaves one owner, the operator, with one marker-scoped recovery
// on both objects, persisted on the ClearFence before the target's finalizer
// is released. It writes nothing to the node: the node stays cordoned with
// the target's marker, so no other disruption starts.
func TestNodeMaintenanceClearFenceRecoveryOwnership(t *testing.T) {
	e := newNMEnv(t, nmOpts{})
	e.clearFencedTarget()
	var atRelease *v1alpha1.TalosUpgrade
	e.rec.Client = interceptor.NewClient(e.fc.(client.WithWatch), interceptor.Funcs{
		Patch: func(ctx context.Context, c client.WithWatch, obj client.Object, patch client.Patch, opts ...client.PatchOption) error {
			if obj.GetUID() == e.tu.UID && atRelease == nil {
				var cf v1alpha1.TalosUpgrade
				if err := c.Get(ctx, client.ObjectKey{Namespace: "jita", Name: "clear-nm"}, &cf); err != nil {
					t.Fatal(err)
				}
				atRelease = &cf
			}
			return c.Patch(ctx, obj, patch, opts...)
		},
	})
	cf := e.runClearFence("clear-nm")
	target := e.get()
	marker := v1alpha1.TalosMaintenanceCordonAnnotation + "=" + string(e.tu.UID)
	for name, msg := range map[string]string{"target": target.Status.Message, "ClearFence": cf.Status.Message} {
		if !strings.Contains(msg, "Node cp-1 (UID node-uid-cp-1)") || !strings.Contains(msg, "only if it carries "+marker) ||
			!strings.Contains(msg, "leave any other cordon to its owner") {
			t.Fatalf("%s message lacks the marker-scoped recovery: %q", name, msg)
		}
	}
	// No copy repeats the stop's stored text, which says to approve a
	// ClearFence; the Talos node status keeps the reason.
	complete := meta.FindStatusCondition(target.Status.Conditions, v1alpha1.ConditionTalosUpgradeComplete)
	if complete == nil {
		t.Fatal("target lost its Complete condition")
	}
	for name, msg := range map[string]string{"message": target.Status.Message, "node message": nmNode(target).Message, "Complete": complete.Message} {
		if strings.Contains(msg, "approve a ClearFence") || !strings.Contains(msg, "leave any other cordon to its owner") {
			t.Fatalf("target's %s: %q", name, msg)
		}
	}
	if target.Status.Nodes[0].Message != "ambiguous dispatch outcome: not verified" {
		t.Fatalf("target's Talos node message changed: %q", target.Status.Nodes[0].Message)
	}
	if atRelease == nil {
		t.Fatal("the target's finalizer was never released")
	}
	c := meta.FindStatusCondition(atRelease.Status.Conditions, v1alpha1.ConditionTalosTargetFenceCleared)
	if c == nil || c.Status != metav1.ConditionTrue || c.Message != cf.Status.Message {
		t.Fatalf("recovery not persisted before the finalizer was released: %+v", c)
	}
	if n := e.node("cp-1"); !n.Spec.Unschedulable || n.Annotations[v1alpha1.TalosMaintenanceCordonAnnotation] != string(e.tu.UID) {
		t.Fatalf("ClearFence changed the node: %+v", n)
	}
	if len(e.recorded()) != 0 || len(e.cluster.events) != 0 {
		t.Fatalf("ClearFence wrote: %v %v", e.recorded(), e.cluster.events)
	}
}

// A restart after the target's finalizer was released and the target was
// deleted still ends the ClearFence Succeeded with the recovery, not as a
// failure that lost it.
func TestNodeMaintenanceClearFenceRestartAfterTargetDeleted(t *testing.T) {
	e := newNMEnv(t, nmOpts{})
	e.clearFencedTarget()
	cf := e.runClearFence("clear-nm")
	want := cf.Status.Message
	// The terminal write of the ClearFence was lost, and someone deleted
	// the released target.
	cf.Status.Phase = v1alpha1.TalosUpgradePhaseRunning
	cf.Status.CompletedAt = nil
	meta.RemoveStatusCondition(&cf.Status.Conditions, v1alpha1.ConditionTalosUpgradeComplete)
	if err := e.fc.Status().Update(context.Background(), cf); err != nil {
		t.Fatal(err)
	}
	if err := e.fc.Delete(context.Background(), e.get()); err != nil {
		t.Fatal(err)
	}
	if _, err := e.rec.Reconcile(context.Background(), ctrl.Request{NamespacedName: client.ObjectKeyFromObject(cf)}); err != nil {
		t.Fatal(err)
	}
	var got v1alpha1.TalosUpgrade
	if err := e.fc.Get(context.Background(), client.ObjectKeyFromObject(cf), &got); err != nil {
		t.Fatal(err)
	}
	if got.Status.Phase != v1alpha1.TalosUpgradePhaseSucceeded || got.Status.Message != want {
		t.Fatalf("phase=%s message=%q, want Succeeded with %q", got.Status.Phase, got.Status.Message, want)
	}
}

// previousRun adds a terminal NodeMaintenance run that stopped at step on
// cp-2, started an hour ago.
func (e *nmEnv) previousRun(phase v1alpha1.TalosUpgradePhase, step v1alpha1.TalosNodeMaintenanceStep, uncordonedAt *time.Time) {
	e.t.Helper()
	e.previousRunIn(e.tu.Namespace, phase, step, uncordonedAt)
}

func (e *nmEnv) previousRunIn(ns string, phase v1alpha1.TalosUpgradePhase, step v1alpha1.TalosNodeMaintenanceStep, uncordonedAt *time.Time) {
	e.t.Helper()
	prev := &v1alpha1.TalosUpgrade{
		ObjectMeta: metav1.ObjectMeta{Namespace: ns, Name: "previous", UID: "previous-uid"},
		Spec:       *e.tu.Spec.DeepCopy(),
	}
	prev.Spec.Nodes = []string{"cp-2"}
	if err := e.fc.Create(context.Background(), prev); err != nil {
		e.t.Fatal(err)
	}
	started := metav1.NewTime(e.clock().Add(-time.Hour))
	cordoned := metav1.NewTime(started.Add(5 * time.Minute))
	prev.Status.Phase = phase
	prev.Status.StartedAt = &started
	prev.Status.NodeMaintenance = &v1alpha1.TalosNodeMaintenanceStatus{Nodes: []v1alpha1.TalosNodeMaintenanceNodeStatus{{
		Name: "cp-2", Step: step, KubeNodeName: "cp-2", KubeNodeUID: "node-uid-cp-2", Marker: string(prev.UID),
	}}}
	if step != v1alpha1.TalosNodeMaintenanceStepMigrateVMIs {
		prev.Status.NodeMaintenance.Nodes[0].CordonedAt = &cordoned
	}
	if uncordonedAt != nil {
		at := metav1.NewTime(*uncordonedAt)
		prev.Status.NodeMaintenance.Nodes[0].UncordonedAt = &at
	}
	if err := e.fc.Status().Update(context.Background(), prev); err != nil {
		e.t.Fatal(err)
	}
}

// onHoldNote runs hook when preflight records that it is waiting out the
// hold, and records when the run's first Kubernetes write happened. The hook
// moves the clock: the wait polls it.
func (e *nmEnv) onHoldNote(hook func(n int)) (firstWrite *time.Time, notes *int) {
	firstWrite, notes = new(time.Time), new(int)
	e.patch = func(client.Object) error {
		if firstWrite.IsZero() {
			*firstWrite = e.clock()
		}
		return nil
	}
	e.rec.Client = interceptor.NewClient(e.fc.(client.WithWatch), interceptor.Funcs{
		SubResourceUpdate: func(ctx context.Context, c client.Client, sub string, obj client.Object, opts ...client.SubResourceUpdateOption) error {
			err := c.SubResource(sub).Update(ctx, obj, opts...)
			if u, ok := obj.(*v1alpha1.TalosUpgrade); ok && err == nil && u.UID == e.tu.UID &&
				strings.Contains(u.Status.Message, "for the post-uncordon hold") && nmStep(u) == v1alpha1.TalosNodeMaintenanceStepPreflight {
				*notes++
				hook(*notes)
			}
			return err
		},
	})
	return firstWrite, notes
}

// testHold is nmRunGrantCfg's postUncordonHold.
const testHold = 5 * time.Minute

// The next run waits out the hold after the previous run's recorded
// uncordon before preflight reads anything, and starts once it has passed.
func TestNodeMaintenancePostUncordonHoldRecorded(t *testing.T) {
	e := newNMEnv(t, nmOpts{})
	uncordoned := e.clock().Add(-2 * time.Minute)
	e.previousRun(v1alpha1.TalosUpgradePhaseSucceeded, v1alpha1.TalosNodeMaintenanceStepDone, &uncordoned)
	end := uncordoned.Add(testHold)
	var waitedFrom time.Time
	firstWrite, notes := e.onHoldNote(func(int) {
		waitedFrom = e.clock()
		e.advance(end.Sub(e.clock()))
	})
	predsBefore := 0
	e.preds[v1alpha1.TalosMaintenancePreDisruption] = func() *v1alpha1.TalosMaintenancePredicate {
		if e.clock().Before(end) {
			predsBefore++
		}
		return passingPredicate(v1alpha1.TalosMaintenancePreDisruption)
	}
	e.reconcile()
	u := e.get()
	if u.Status.Phase != v1alpha1.TalosUpgradePhaseSucceeded || *notes != 1 || !waitedFrom.Before(end) {
		t.Fatalf("phase=%s notes=%d waitedFrom=%s message=%q", u.Status.Phase, *notes, waitedFrom, u.Status.Message)
	}
	if predsBefore != 0 || firstWrite.Before(end) {
		t.Fatalf("evaluated gates %d times or wrote at %s, before the hold ended at %s", predsBefore, firstWrite, end)
	}
}

// A previous run that stopped with its node cordoned recorded no uncordon:
// an operator uncordoned it by hand. The hold counts from when preflight
// sees every Node schedulable, and a restart counts it again.
func TestNodeMaintenancePostUncordonHoldUnrecorded(t *testing.T) {
	for _, step := range []v1alpha1.TalosNodeMaintenanceStep{v1alpha1.TalosNodeMaintenanceStepDrain, v1alpha1.TalosNodeMaintenanceStepDispatch, v1alpha1.TalosNodeMaintenanceStepUncordon} {
		t.Run(string(step), func(t *testing.T) {
			e := newNMEnv(t, nmOpts{})
			e.previousRun(v1alpha1.TalosUpgradePhaseFailed, step, nil)
			ctx, cancel := context.WithCancel(context.Background())
			var restartedAt time.Time
			firstWrite, _ := e.onHoldNote(func(n int) {
				if n == 1 {
					// Shut down most of the way into the hold.
					e.advance(testHold - time.Minute)
					cancel()
					return
				}
				restartedAt = e.clock()
				e.advance(testHold)
			})
			if _, err := e.rec.Reconcile(ctx, ctrl.Request{NamespacedName: client.ObjectKeyFromObject(e.tu)}); err != nil {
				t.Fatal(err)
			}
			if u := e.get(); u.Status.Phase != v1alpha1.TalosUpgradePhaseRunning || nmStep(u) != v1alpha1.TalosNodeMaintenanceStepPreflight || len(e.recorded()) != 0 {
				t.Fatalf("after shutdown: phase=%s step=%s writes=%v", u.Status.Phase, nmStep(u), e.recorded())
			}
			e.reconcile()
			u := e.get()
			if u.Status.Phase != v1alpha1.TalosUpgradePhaseSucceeded || restartedAt.IsZero() {
				t.Fatalf("phase=%s restartedAt=%s message=%q", u.Status.Phase, restartedAt, u.Status.Message)
			}
			if firstWrite.Before(restartedAt.Add(testHold)) {
				t.Fatalf("wrote at %s, before the restarted hold ended at %s", firstWrite, restartedAt.Add(testHold))
			}
		})
	}
}

// A run that never cordoned holds nothing off, and a hold the grant can't
// outlast by minGrantRemaining stops preflight without waiting.
func TestNodeMaintenancePostUncordonHoldEdges(t *testing.T) {
	t.Run("previous run never cordoned", func(t *testing.T) {
		e := newNMEnv(t, nmOpts{})
		e.previousRun(v1alpha1.TalosUpgradePhaseFailed, v1alpha1.TalosNodeMaintenanceStepMigrateVMIs, nil)
		_, notes := e.onHoldNote(func(int) {})
		e.reconcile()
		if u := e.get(); u.Status.Phase != v1alpha1.TalosUpgradePhaseSucceeded || *notes != 0 {
			t.Fatalf("phase=%s notes=%d message=%q", u.Status.Phase, *notes, u.Status.Message)
		}
	})
	t.Run("grant too short", func(t *testing.T) {
		e := newNMEnv(t, nmOpts{})
		var ar v1alpha1.AccessRequest
		if err := e.fc.Get(context.Background(), client.ObjectKey{Namespace: e.tu.Namespace, Name: e.get().Status.AccessRequestName}, &ar); err != nil {
			t.Fatal(err)
		}
		// The hold ends 14m before the grant does, under minGrantRemaining 15m.
		expires := ar.Status.ExpiresAt.Time
		e.advance(expires.Add(-18 * time.Minute).Sub(e.clock()))
		uncordoned := expires.Add(-14*time.Minute - testHold)
		e.previousRun(v1alpha1.TalosUpgradePhaseSucceeded, v1alpha1.TalosNodeMaintenanceStepDone, &uncordoned)
		e.reconcile()
		u := e.get()
		if u.Status.Phase != v1alpha1.TalosUpgradePhaseFailed || nmStep(u) != v1alpha1.TalosNodeMaintenanceStepPreflight ||
			!strings.Contains(u.Status.Message, "the post-uncordon hold lasts until") || len(e.recorded()) != 0 {
			t.Fatalf("phase=%s step=%s writes=%v message=%q", u.Status.Phase, nmStep(u), e.recorded(), u.Status.Message)
		}
	})
}

// Preflight requires Restored as well as PreDisruption: the cluster must
// have recovered from the last disruption before the next one starts.
func TestNodeMaintenancePreflightRequiresRestored(t *testing.T) {
	for name, setup := range map[string]func(e *nmEnv){
		"predicate": func(e *nmEnv) {
			e.preds[v1alpha1.TalosMaintenanceRestored] = func() *v1alpha1.TalosMaintenancePredicate {
				return failingPredicate(v1alpha1.TalosMaintenanceRestored, "pending-pods")
			}
		},
		// Restored at preflight is step 8's Restored: peers' Talos services
		// must be healthy too.
		"peer services": func(e *nmEnv) {
			e.cluster.servicesHealthyHook = func(_ context.Context, endpoint string) error {
				return errors.New("service kubelet is not healthy")
			}
		},
	} {
		t.Run(name, func(t *testing.T) {
			e := newNMEnv(t, nmOpts{})
			setup(e)
			e.reconcile()
			u := e.get()
			if u.Status.Phase != v1alpha1.TalosUpgradePhaseFailed || nmStep(u) != v1alpha1.TalosNodeMaintenanceStepPreflight ||
				!strings.Contains(u.Status.Message, "Restored did not pass before the disruption") || len(e.recorded()) != 0 {
				t.Fatalf("phase=%s step=%s writes=%v message=%q", u.Status.Phase, nmStep(u), e.recorded(), u.Status.Message)
			}
		})
	}
}

// assertHeldUnreplayed checks the fence is held, the node cordoned, and no
// mutating RPC was sent.
func (e *nmEnv) assertHeldUnreplayed(u *v1alpha1.TalosUpgrade) {
	e.t.Helper()
	if !talos.HasActiveFence(u) || !e.node("cp-1").Spec.Unschedulable {
		e.t.Fatalf("fence=%v unschedulable=%v", talos.HasActiveFence(u), e.node("cp-1").Spec.Unschedulable)
	}
	assertNoMutatingRPC(e.t, e.cluster)
}

// An explicit end recorded on the AccessRequest stays the terminal label
// after a restart lost the in-memory cancellation, whether the next leader
// starts past the wait deadline only or past the grant's expiry as well.
func TestNodeMaintenanceExplicitEndSurvivesRestart(t *testing.T) {
	for _, how := range []string{"release", "release requested", "revoke", "delete"} {
		for _, restart := range []time.Duration{10 * time.Minute, 30 * time.Minute} {
			t.Run(fmt.Sprintf("%s/restart +%s", how, restart+5*time.Minute), func(t *testing.T) {
				// The process that saw the end is gone: nothing latched.
				e, ar, arRec := nmResumeProviderFixture(t, v1alpha1.TalosNodeMaintenanceReboot, func(*Reconciler, types.UID, types.UID) {})
				base := e.clock()
				// Wait deadline +10m, grant expiry +30m.
				seedNMAmbiguousDispatch(e, v1alpha1.TalosNodePhaseRebooting, base, base.Add(10*time.Minute))
				e.advance(5 * time.Minute)
				ctx := context.Background()
				switch how {
				case "release", "release requested":
					ar.Spec.Released = true
					if err := e.fc.Update(ctx, ar); err != nil {
						t.Fatal(err)
					}
					if how == "release" {
						if _, err := arRec.Reconcile(ctx, ctrl.Request{NamespacedName: client.ObjectKeyFromObject(ar)}); err != nil {
							t.Fatal(err)
						}
					}
				case "revoke":
					if err := e.fc.Get(ctx, client.ObjectKeyFromObject(ar), ar); err != nil {
						t.Fatal(err)
					}
					ar.Status.Phase = v1alpha1.PhaseRevoked
					ar.Status.Decision = &v1alpha1.Decision{By: "kubernetes:admin", At: metav1.NewTime(e.clock()), Entry: "admins"}
					if err := e.fc.Status().Update(ctx, ar); err != nil {
						t.Fatal(err)
					}
				case "delete":
					if err := e.fc.Delete(ctx, ar); err != nil {
						t.Fatal(err)
					}
				}
				e.advance(restart)
				e.reconcile()
				u := e.get()
				if u.Status.Phase != v1alpha1.TalosUpgradePhaseCancelled || u.Status.Nodes[0].Phase != v1alpha1.TalosNodePhaseRebooting {
					t.Fatalf("phase=%s node=%s message=%q", u.Status.Phase, u.Status.Nodes[0].Phase, u.Status.Message)
				}
				e.assertHeldUnreplayed(u)
			})
		}
	}
	t.Run("step budget", func(t *testing.T) {
		// Not only a dispatch: a release recorded before an elapsed Drain
		// budget is found also ends the run Cancelled, with the Drain
		// recovery.
		e, ar, _ := nmResumeProviderFixture(t, v1alpha1.TalosNodeMaintenanceReboot, func(*Reconciler, types.UID, types.UID) {})
		e.seed(v1alpha1.TalosNodeMaintenanceStepDrain, true, func(u *v1alpha1.TalosUpgrade) {
			dl := metav1.NewTime(e.clock().Add(time.Minute))
			u.Status.NodeMaintenance.Nodes[0].StepDeadline = &dl
		})
		ar.Spec.Released = true
		if err := e.fc.Update(context.Background(), ar); err != nil {
			t.Fatal(err)
		}
		e.advance(2 * time.Minute)
		e.reconcile()
		u := e.get()
		if u.Status.Phase != v1alpha1.TalosUpgradePhaseCancelled || nmStep(u) != v1alpha1.TalosNodeMaintenanceStepDrain ||
			!strings.Contains(u.Status.Message, "was released") || !strings.Contains(u.Status.Message, "uncordon it by hand") {
			t.Fatalf("phase=%s step=%s message=%q", u.Status.Phase, nmStep(u), u.Status.Message)
		}
		if !e.node("cp-1").Spec.Unschedulable {
			t.Fatal("uncordoned")
		}
	})
}

// A verification failure committed while the run is still Running is final:
// a natural expiry processed before the run's terminal write doesn't relabel
// it, and a restart never polls the node again.
func TestNodeMaintenanceDurableVerificationFailure(t *testing.T) {
	t.Run("expiry between the node and run writes", func(t *testing.T) {
		var cancelCalls int
		e, ar, arRec := nmResumeProviderFixture(t, v1alpha1.TalosNodeMaintenanceReboot, func(rec *Reconciler, upgradeUID, arUID types.UID) {
			cancelCalls++
			rec.Cancel(upgradeUID, arUID)
		})
		base := e.clock()
		e.rec.PollInterval = time.Millisecond
		seedNMAmbiguousDispatch(e, v1alpha1.TalosNodePhaseRebooting, base, base.Add(10*time.Minute))
		expired := false
		// After the node's Failed commits, before the run's terminal write.
		e.rec.Client = interceptor.NewClient(e.fc.(client.WithWatch), interceptor.Funcs{
			SubResourceUpdate: func(ctx context.Context, c client.Client, sub string, obj client.Object, opts ...client.SubResourceUpdateOption) error {
				err := c.SubResource(sub).Update(ctx, obj, opts...)
				u, ok := obj.(*v1alpha1.TalosUpgrade)
				if err != nil || !ok || expired || u.Status.Phase != v1alpha1.TalosUpgradePhaseRunning || u.Status.Nodes[0].Phase != v1alpha1.TalosNodePhaseFailed {
					return err
				}
				expired = true
				e.advance(30 * time.Minute)
				if _, rErr := arRec.Reconcile(context.Background(), ctrl.Request{NamespacedName: client.ObjectKeyFromObject(ar)}); rErr != nil {
					t.Errorf("AccessRequestReconciler.Reconcile: %v", rErr)
				}
				return nil
			},
		})
		e.cluster.bootProofHook = func(context.Context, string) (NodeBootProof, error) {
			e.advance(4 * time.Minute)
			return NodeBootProof{}, errNodeDown
		}
		e.reconcile()
		u := e.get()
		if !expired || cancelCalls != 0 || u.Status.Phase != v1alpha1.TalosUpgradePhaseFailed || u.Status.Nodes[0].Phase != v1alpha1.TalosNodePhaseFailed {
			t.Fatalf("expired=%v cancels=%d phase=%s node=%s message=%q", expired, cancelCalls, u.Status.Phase, u.Status.Nodes[0].Phase, u.Status.Message)
		}
		e.assertHeldUnreplayed(u)
	})
	t.Run("restart before either cutoff never polls again", func(t *testing.T) {
		e, _, _ := nmResumeProviderFixture(t, v1alpha1.TalosNodeMaintenanceReboot, nil)
		base := e.clock()
		seedNMAmbiguousDispatch(e, v1alpha1.TalosNodePhaseRebooting, base, base.Add(10*time.Minute))
		u := e.get()
		u.Status.Nodes[0].Phase = v1alpha1.TalosNodePhaseFailed
		u.Status.Nodes[0].Message = "node cp-1 answered with a different machine identity"
		if err := e.fc.Status().Update(context.Background(), u); err != nil {
			t.Fatal(err)
		}
		// The node is back and healthy: polling it would record Succeeded.
		e.cluster.bootProofHook = func(context.Context, string) (NodeBootProof, error) {
			t.Error("polled a node whose verification already failed")
			e.advance(10 * time.Minute)
			return NodeBootProof{}, errNodeDown
		}
		e.advance(3 * time.Minute)
		e.reconcile()
		u = e.get()
		if u.Status.Phase != v1alpha1.TalosUpgradePhaseFailed || u.Status.Nodes[0].Phase != v1alpha1.TalosNodePhaseFailed ||
			!strings.Contains(u.Status.Message, "verification of dispatched node cp-1 failed") || nmStep(u) != v1alpha1.TalosNodeMaintenanceStepDispatch ||
			strings.Contains(u.Status.Message+nmNode(u).Message, "different machine identity") ||
			u.Status.Nodes[0].Message != "node cp-1 answered with a different machine identity" {
			t.Fatalf("phase=%s node=%s step=%s message=%q", u.Status.Phase, u.Status.Nodes[0].Phase, nmStep(u), u.Status.Message)
		}
		e.assertHeldUnreplayed(u)
	})
	t.Run("restart after the node write", func(t *testing.T) {
		e, ar, arRec := nmResumeProviderFixture(t, v1alpha1.TalosNodeMaintenanceReboot, nil)
		base := e.clock()
		seedNMAmbiguousDispatch(e, v1alpha1.TalosNodePhaseRebooting, base, base.Add(10*time.Minute))
		u := e.get()
		u.Status.Nodes[0].Phase = v1alpha1.TalosNodePhaseFailed
		u.Status.Nodes[0].Message = "ambiguous dispatch outcome on node cp-1: not verified"
		if err := e.fc.Status().Update(context.Background(), u); err != nil {
			t.Fatal(err)
		}
		e.advance(35 * time.Minute)
		if _, err := arRec.Reconcile(context.Background(), ctrl.Request{NamespacedName: client.ObjectKeyFromObject(ar)}); err != nil {
			t.Fatal(err)
		}
		e.reconcile()
		u = e.get()
		// A stored node message isn't republished, in the run's message or
		// the NodeMaintenance node's (which truncates later); the Talos node
		// keeps it.
		if u.Status.Phase != v1alpha1.TalosUpgradePhaseFailed || !strings.Contains(u.Status.Message, "verification of dispatched node cp-1 failed") ||
			!strings.Contains(u.Status.Nodes[0].Message, "not verified") || strings.Contains(u.Status.Message+nmNode(u).Message, "not verified") ||
			!strings.Contains(u.Status.Message, "ClearFence") {
			t.Fatalf("phase=%s message=%q", u.Status.Phase, u.Status.Message)
		}
		e.assertHeldUnreplayed(u)
	})
}

// Review round 2: the hold can't be skipped by an uncordon during preflight,
// a deleted cleared run, or a run in another namespace.
func TestNodeMaintenancePostUncordonHoldRecords(t *testing.T) {
	t.Run("uncordon during preflight", func(t *testing.T) {
		// The operator removed the marker, and uncordons right after the
		// hold's Node read.
		e := newNMEnv(t, nmOpts{})
		e.previousRun(v1alpha1.TalosUpgradePhaseFailed, v1alpha1.TalosNodeMaintenanceStepDispatch, nil)
		n := e.node("cp-2")
		n.Spec.Unschedulable = true
		if err := e.fc.Update(context.Background(), n); err != nil {
			t.Fatal(err)
		}
		_, notes := e.onHoldNote(func(int) { e.advance(testHold) })
		uncordoned := false
		e.rec.APIReader = interceptor.NewClient(e.fc.(client.WithWatch), interceptor.Funcs{
			List: func(ctx context.Context, c client.WithWatch, list client.ObjectList, opts ...client.ListOption) error {
				err := c.List(ctx, list, opts...)
				if _, ok := list.(*corev1.NodeList); ok && err == nil && !uncordoned &&
					strings.Contains(string(debug.Stack()), "nmPostUncordonHold") {
					uncordoned = true
					{
						n := e.node("cp-2")
						n.Spec.Unschedulable = false
						if uErr := e.fc.Update(ctx, n); uErr != nil {
							t.Error(uErr)
						}
					}
				}
				return err
			},
		})
		e.reconcile()
		u := e.get()
		if u.Status.Phase != v1alpha1.TalosUpgradePhaseFailed || nmStep(u) != v1alpha1.TalosNodeMaintenanceStepPreflight ||
			!strings.Contains(u.Status.Message, "Node cp-2 is cordoned") || len(e.recorded()) != 0 || !uncordoned || *notes != 0 {
			t.Fatalf("phase=%s step=%s writes=%v uncordoned=%v notes=%d message=%q", u.Status.Phase, nmStep(u), e.recorded(), uncordoned, *notes, u.Status.Message)
		}
	})
	for _, phase := range []v1alpha1.TalosUpgradePhase{v1alpha1.TalosUpgradePhaseSucceeded, v1alpha1.TalosUpgradePhaseRunning} {
		t.Run("cleared run deleted/ClearFence "+string(phase), func(t *testing.T) {
			testClearedRunDeleted(t, phase)
		})
	}
	t.Run("other namespace", func(t *testing.T) {
		e := newNMEnv(t, nmOpts{})
		// A controller that serves every namespace.
		e.rec.UpgradeNamespace = ""
		uncordoned := e.clock().Add(-2 * time.Minute)
		e.previousRunIn("elsewhere", v1alpha1.TalosUpgradePhaseSucceeded, v1alpha1.TalosNodeMaintenanceStepDone, &uncordoned)
		end := uncordoned.Add(testHold)
		firstWrite, notes := e.onHoldNote(func(int) { e.advance(end.Sub(e.clock())) })
		e.reconcile()
		if u := e.get(); u.Status.Phase != v1alpha1.TalosUpgradePhaseSucceeded || *notes != 1 || firstWrite.Before(end) {
			t.Fatalf("phase=%s notes=%d firstWrite=%s message=%q", u.Status.Phase, *notes, firstWrite, u.Status.Message)
		}
	})
}

// A revocation that lands after the ClearFence cleared its target, before it
// recorded that, leaves the ClearFence to the reconciler: it records the
// clear and the recovery instead of being overwritten with Cancelled.
func TestNodeMaintenanceClearFenceRevokedMidWrite(t *testing.T) {
	e := newNMEnv(t, nmOpts{})
	e.clearFencedTarget()
	tp := &talos.Provider{Client: e.fc, APIReader: e.fc, Clock: e.clock, OnRevokeUpgrade: e.rec.Cancel}
	revoked := false
	e.rec.Client = interceptor.NewClient(e.fc.(client.WithWatch), interceptor.Funcs{
		SubResourceUpdate: func(ctx context.Context, c client.Client, sub string, obj client.Object, opts ...client.SubResourceUpdateOption) error {
			err := c.SubResource(sub).Update(ctx, obj, opts...)
			target, ok := obj.(*v1alpha1.TalosUpgrade)
			if err != nil || !ok || revoked || target.UID != e.tu.UID || target.Status.FenceCleared == nil {
				return err
			}
			revoked = true
			var ar v1alpha1.AccessRequest
			if gErr := e.fc.Get(ctx, client.ObjectKey{Namespace: "jita", Name: "ar-clear-nm"}, &ar); gErr != nil {
				t.Fatal(gErr)
			}
			ar.Status.Phase = v1alpha1.PhaseRevoked
			ar.Status.Decision = &v1alpha1.Decision{By: "kubernetes:admin", At: metav1.NewTime(e.clock()), Entry: "admins"}
			if uErr := e.fc.Status().Update(ctx, &ar); uErr != nil {
				t.Fatal(uErr)
			}
			if rErr := tp.Revoke(ctx, &ar, talos.ControllerGrantRef("jita", "clear-nm", "clear-nm-uid")); rErr != nil {
				t.Fatal(rErr)
			}
			return nil
		},
	})
	cf := e.runClearFence("clear-nm")
	if !revoked {
		t.Fatal("the revocation never ran")
	}
	if c := meta.FindStatusCondition(cf.Status.Conditions, v1alpha1.ConditionTalosTargetFenceCleared); c == nil || c.Status != metav1.ConditionTrue ||
		!strings.Contains(cf.Status.Message, "leave any other cordon to its owner") {
		t.Fatalf("condition=%+v message=%q", c, cf.Status.Message)
	}
}

// A VMIM create that times out (the writer's per-request timeout, or the
// step budget running out mid-request) has an unknown outcome: the stop says
// how to find the migration, not that the migration budget passed.
func TestNodeMaintenanceMigrationCreateTimeoutIsUnknown(t *testing.T) {
	for name, advance := range map[string]time.Duration{"request timeout": 10 * time.Second, "step budget": 11 * time.Minute} {
		t.Run(name, func(t *testing.T) {
			e := newNMEnv(t, nmOpts{extraObjs: []client.Object{vmiObj("devbox", "devbox", "cp-1", nil)}})
			e.createErr = func(obj client.Object) error {
				if obj.GetObjectKind().GroupVersionKind().Kind != "VirtualMachineInstanceMigration" {
					return nil
				}
				e.advance(advance)
				return fmt.Errorf("create: %w", context.DeadlineExceeded)
			}
			e.reconcile()
			u := e.get()
			if u.Status.Phase != v1alpha1.TalosUpgradePhaseFailed || nmStep(u) != v1alpha1.TalosNodeMaintenanceStepMigrateVMIs ||
				!strings.Contains(u.Status.Message, "outcome unknown") || !strings.Contains(u.Status.Message, "get vmim -l") ||
				strings.Contains(u.Status.Message, "did not finish within") {
				t.Fatalf("phase=%s step=%s message=%q", u.Status.Phase, nmStep(u), u.Status.Message)
			}
			if e.node("cp-1").Spec.Unschedulable {
				t.Fatal("cordoned after an unknown migration create")
			}
		})
	}
}

// An uncordon patch that failed without a timeout, with the Node unchanged
// on read-back, has an unknown outcome: the patch may still commit.
func TestNodeMaintenanceUncordonUnknownOutcome(t *testing.T) {
	e := newNMEnv(t, nmOpts{})
	e.seed(v1alpha1.TalosNodeMaintenanceStepUncordon, true, func(u *v1alpha1.TalosUpgrade) {
		at := metav1.NewTime(e.clock())
		u.Status.Nodes[0].Phase = v1alpha1.TalosNodePhaseSucceeded
		u.Status.Nodes[0].DispatchedAt = &at
	})
	e.patch = func(client.Object) error { return errors.New("connection reset by peer") }
	e.reconcile()
	u := e.get()
	if u.Status.Phase != v1alpha1.TalosUpgradePhaseFailed || nmStep(u) != v1alpha1.TalosNodeMaintenanceStepUncordon ||
		!strings.Contains(u.Status.Message, "uncordon outcome is unknown") || strings.Contains(u.Status.Message, "still cordoned") ||
		!strings.Contains(u.Status.Message, "only if it carries "+v1alpha1.TalosMaintenanceCordonAnnotation+"="+string(e.tu.UID)) {
		t.Fatalf("phase=%s step=%s message=%q", u.Status.Phase, nmStep(u), u.Status.Message)
	}
}

// testClearedRunDeleted leaves only the ClearFence of a deleted run, in
// phase: Running when the controller stopped before its terminal write.
func testClearedRunDeleted(t *testing.T, phase v1alpha1.TalosUpgradePhase) {
	e := newNMEnv(t, nmOpts{})
	cf := &v1alpha1.TalosUpgrade{
		ObjectMeta: metav1.ObjectMeta{Namespace: e.tu.Namespace, Name: "clear", UID: "clear-uid"},
		Spec:       v1alpha1.TalosUpgradeSpec{Operation: v1alpha1.TalosOperationClearFence, ClearFence: &v1alpha1.TalosClearFenceSpec{TargetUpgrade: "previous"}},
	}
	if err := e.fc.Create(context.Background(), cf); err != nil {
		t.Fatal(err)
	}
	started := metav1.NewTime(e.clock().Add(-time.Hour))
	cf.Status.Phase = phase
	cf.Status.StartedAt = &started
	cf.Status.ClearFence = &v1alpha1.TalosClearFenceEvidence{
		TargetUpgrade: "previous", TargetUpgradeUID: "previous-uid", TargetOperation: v1alpha1.TalosOperationNodeMaintenance,
		Nodes: []v1alpha1.TalosFenceNodeEvidence{{Name: "cp-2", KubeNodeName: "cp-2"}},
	}
	if err := e.fc.Status().Update(context.Background(), cf); err != nil {
		t.Fatal(err)
	}
	var waitedFrom time.Time
	firstWrite, notes := e.onHoldNote(func(int) {
		waitedFrom = e.clock()
		e.advance(testHold)
	})
	e.reconcile()
	u := e.get()
	if u.Status.Phase != v1alpha1.TalosUpgradePhaseSucceeded || *notes != 1 || firstWrite.Before(waitedFrom.Add(testHold)) {
		t.Fatalf("phase=%s notes=%d waitedFrom=%s firstWrite=%s message=%q", u.Status.Phase, *notes, waitedFrom, firstWrite, u.Status.Message)
	}
}
