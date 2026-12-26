package upgrade

import (
	"context"
	"errors"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"

	"github.com/axolotlcloud/jita/api/v1alpha1"
)

// onFence runs hook once, at the first AccessRequest read after the dispatch
// fence is persisted: the RPC boundary's authorization.
func (e *nmEnv) onFence(hook func()) {
	var fired atomic.Bool
	reader := e.rec.APIReader
	e.rec.APIReader = &vmiPollReader{Reader: reader, onGet: func(obj client.Object) {
		if _, ok := obj.(*v1alpha1.AccessRequest); !ok || fired.Load() {
			return
		}
		if n := e.get().Status.Nodes; len(n) > 0 && n[0].DispatchedAt != nil {
			fired.Store(true)
			hook()
		}
	}}
}

// Round 5 blocker 1: a Pod that lands while Dispatch's Window evaluation
// still passes is drained before the RPC, for both actions.
func TestNodeMaintenanceRound5PodDuringDispatchWindow(t *testing.T) {
	for _, action := range []v1alpha1.TalosNodeMaintenanceAction{v1alpha1.TalosNodeMaintenanceReboot, v1alpha1.TalosNodeMaintenanceUpgradeOS} {
		t.Run(string(action), func(t *testing.T) {
			e := newNMEnv(t, nmOpts{action: action})
			windows := 0
			e.preds[v1alpha1.TalosMaintenanceWindow] = func() *v1alpha1.TalosMaintenancePredicate {
				windows++
				if windows == 2 {
					// Dispatch's own evaluation.
					if err := e.fc.Create(context.Background(), ownedPod("apps", "late", "cp-1", "ReplicaSet")); err != nil {
						t.Fatal(err)
					}
				}
				return passingPredicate(v1alpha1.TalosMaintenanceWindow)
			}
			sent := 0
			atRPC := func() error {
				sent++
				if e.podExists("apps", "late") {
					t.Error("RPC sent with a late Pod on the node")
				}
				return nil
			}
			e.cluster.rebootHook = func(context.Context, string, v1alpha1.TalosRebootMode) error { return atRPC() }
			e.cluster.upgradeOSHook = func(context.Context, string, string, v1alpha1.TalosRebootMode) error { return atRPC() }
			e.reconcile()
			u := e.get()
			if u.Status.Phase != v1alpha1.TalosUpgradePhaseSucceeded || sent != 1 {
				t.Fatalf("phase=%s message=%q sent=%d", u.Status.Phase, u.Status.Message, sent)
			}
			if windows < 3 {
				t.Fatalf("Dispatch did not re-evaluate the Window after draining: %d evaluations", windows)
			}
		})
	}
}

// Round 5 blocker 1: a Pod that lands after the fence is persisted is caught
// by the guard at the RPC boundary; the RPC is not sent and the unsent fence
// is cleared.
func TestNodeMaintenanceRound5PodAtRPCBoundary(t *testing.T) {
	for _, action := range []v1alpha1.TalosNodeMaintenanceAction{v1alpha1.TalosNodeMaintenanceReboot, v1alpha1.TalosNodeMaintenanceUpgradeOS} {
		t.Run(string(action), func(t *testing.T) {
			e := newNMEnv(t, nmOpts{action: action})
			e.onFence(func() {
				if err := e.fc.Create(context.Background(), ownedPod("apps", "late", "cp-1", "ReplicaSet")); err != nil {
					t.Error(err)
				}
			})
			e.reconcile()
			u := e.get()
			if u.Status.Phase != v1alpha1.TalosUpgradePhaseFailed || nmStep(u) != v1alpha1.TalosNodeMaintenanceStepDispatch ||
				!strings.Contains(u.Status.Message, "at the RPC boundary") {
				t.Fatalf("phase=%s step=%s message=%q", u.Status.Phase, nmStep(u), u.Status.Message)
			}
			if len(e.cluster.events) != 0 {
				t.Fatalf("RPC sent: %v", e.cluster.events)
			}
			if u.Status.Nodes[0].DispatchedAt != nil {
				t.Fatal("the unsent fence was kept")
			}
			if !e.node("cp-1").Spec.Unschedulable {
				t.Fatal("the stop uncordoned the node")
			}
		})
	}
}

// Round 5 blocker 1: the Window verdict's validity bounds the send; an
// expired verdict stops before the RPC.
func TestNodeMaintenanceRound5WindowVerdictExpiresBeforeRPC(t *testing.T) {
	e := newNMEnv(t, nmOpts{})
	e.rec.predicateValidFor = time.Minute
	e.onFence(func() { e.advance(2 * time.Minute) })
	e.reconcile()
	u := e.get()
	if u.Status.Phase != v1alpha1.TalosUpgradePhaseFailed || nmStep(u) != v1alpha1.TalosNodeMaintenanceStepDispatch ||
		!strings.Contains(u.Status.Message, "Window verdict expired") {
		t.Fatalf("phase=%s step=%s message=%q", u.Status.Phase, nmStep(u), u.Status.Message)
	}
	if len(e.cluster.events) != 0 || u.Status.Nodes[0].DispatchedAt != nil {
		t.Fatalf("events=%v fence=%v", e.cluster.events, u.Status.Nodes[0].DispatchedAt)
	}
}

// Round 5 blocker 3: the first read of a reconcile is bounded on its own, so
// a hung API server can't hold the single write worker.
func TestNodeMaintenanceRound5LoadIsBounded(t *testing.T) {
	e := newNMEnv(t, nmOpts{})
	e.rec.LoadTimeout = 100 * time.Millisecond
	reader := e.rec.APIReader
	e.rec.APIReader = interceptor.NewClient(reader.(client.WithWatch), interceptor.Funcs{
		Get: func(ctx context.Context, c client.WithWatch, key client.ObjectKey, obj client.Object, opts ...client.GetOption) error {
			if _, ok := obj.(*v1alpha1.TalosUpgrade); ok {
				<-ctx.Done()
				return ctx.Err()
			}
			return c.Get(ctx, key, obj, opts...)
		},
	})
	done := make(chan error, 1)
	go func() {
		_, err := e.rec.Reconcile(context.Background(), ctrl.Request{NamespacedName: client.ObjectKeyFromObject(e.tu)})
		done <- err
	}()
	select {
	case err := <-done:
		if !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("err = %v", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("the first read was not bounded")
	}
}

// Round 5 blocker 4: a resumed, fenced Dispatch is bounded by the persisted
// WaitDeadline, not a fresh wait budget, in both fenced phases. The fence is
// held and no RPC is sent.
func TestNodeMaintenanceRound5FencedResumeUsesPersistedDeadline(t *testing.T) {
	for _, phase := range []v1alpha1.TalosUpgradeNodePhase{v1alpha1.TalosNodePhaseRebooting, v1alpha1.TalosNodePhaseWaitingForReady} {
		for _, past := range []bool{true, false} {
			name := string(phase) + "/deadline in the future"
			if past {
				name = string(phase) + "/deadline passed"
			}
			t.Run(name, func(t *testing.T) {
				e := newNMEnv(t, nmOpts{})
				// A fresh budget would wait an hour.
				e.rec.NodeWaitTimeout = time.Hour
				e.rec.PollInterval = 10 * time.Millisecond
				// Status times have whole seconds.
				wait := time.Second
				if past {
					wait = -time.Minute
				}
				e.seed(v1alpha1.TalosNodeMaintenanceStepDispatch, true, func(u *v1alpha1.TalosUpgrade) {
					at := metav1.NewTime(e.clock().Add(-10 * time.Minute))
					deadline := metav1.NewTime(e.clock().Add(wait))
					u.Status.Nodes[0].Phase = phase
					u.Status.Nodes[0].DispatchedAt = &at
					u.Status.Nodes[0].WaitDeadline = &deadline
				})
				// The node never comes back with a new boot.
				baseClock := e.clock()
				start := time.Now()
				e.rec.Clock = func() time.Time { return baseClock.Add(time.Since(start)) }
				e.reconcile()
				if d := time.Since(start); d > 20*time.Second || (!past && d < 500*time.Millisecond) {
					t.Fatalf("resume took %s", d)
				}
				u := e.get()
				if u.Status.Phase != v1alpha1.TalosUpgradePhaseFailed || nmStep(u) != v1alpha1.TalosNodeMaintenanceStepDispatch ||
					(!strings.Contains(u.Status.Message, "wait deadline") && !strings.Contains(u.Status.Message, "not verified by")) ||
					!strings.Contains(u.Status.Message, "ClearFence") {
					t.Fatalf("phase=%s step=%s message=%q", u.Status.Phase, nmStep(u), u.Status.Message)
				}
				if u.Status.Nodes[0].DispatchedAt == nil {
					t.Fatal("the fence was released")
				}
				if len(e.cluster.events) != 0 {
					t.Fatalf("RPC replayed: %v", e.cluster.events)
				}
				if !e.node("cp-1").Spec.Unschedulable {
					t.Fatal("uncordoned an unverified node")
				}
			})
		}
	}
}

// Cordon and Uncordon each have a persisted step deadline; a resume past it
// stops without a patch.
func TestNodeMaintenanceRound5NodePatchStepDeadlines(t *testing.T) {
	booted := func(u *v1alpha1.TalosUpgrade) {
		at := metav1.NewTime(time.Date(2026, 12, 12, 11, 59, 0, 0, time.UTC))
		u.Status.Nodes[0].DispatchedAt = &at
		u.Status.Nodes[0].Phase = v1alpha1.TalosNodePhaseSucceeded
	}
	for _, tc := range []struct {
		step     v1alpha1.TalosNodeMaintenanceStep
		cordoned bool
		mutate   func(*v1alpha1.TalosUpgrade)
	}{
		{v1alpha1.TalosNodeMaintenanceStepCordon, false, nil},
		{v1alpha1.TalosNodeMaintenanceStepUncordon, true, booted},
	} {
		t.Run(string(tc.step), func(t *testing.T) {
			e := newNMEnv(t, nmOpts{})
			if tc.mutate != nil {
				e.cluster.bootIDs["10.0.0.1:50000"] = "boot-2-cp1"
			}
			e.seed(tc.step, tc.cordoned, func(u *v1alpha1.TalosUpgrade) {
				if tc.mutate != nil {
					tc.mutate(u)
				}
				started := metav1.NewTime(e.clock().Add(-nodePatchStepTimeout - time.Second))
				u.Status.NodeMaintenance.Nodes[0].StepStartedAt = &started
			})
			e.reconcile()
			u := e.get()
			if u.Status.Phase != v1alpha1.TalosUpgradePhaseFailed || nmStep(u) != tc.step {
				t.Fatalf("phase=%s step=%s message=%q", u.Status.Phase, nmStep(u), u.Status.Message)
			}
			if len(e.recorded()) != 0 {
				t.Fatalf("patched past the step deadline: %v", e.recorded())
			}
			if n := e.node("cp-1"); n.Spec.Unschedulable != tc.cordoned {
				t.Fatalf("unschedulable = %v", n.Spec.Unschedulable)
			}
		})
	}
}

// A VMIM create whose outcome is unknown stops with the node uncordoned and
// says how to find the migration; it is never retried.
func TestNodeMaintenanceRound5AmbiguousMigrationCreateStops(t *testing.T) {
	e := newNMEnv(t, nmOpts{extraObjs: []client.Object{vmiObj("devbox", "devbox", "cp-1", nil)}})
	e.createErr = func(obj client.Object) error {
		if obj.GetObjectKind().GroupVersionKind().Kind == "VirtualMachineInstanceMigration" {
			return errors.New("connection reset by peer")
		}
		return nil
	}
	e.reconcile()
	u := e.get()
	if u.Status.Phase != v1alpha1.TalosUpgradePhaseFailed || nmStep(u) != v1alpha1.TalosNodeMaintenanceStepMigrateVMIs ||
		!strings.Contains(u.Status.Message, "may have been created") || !strings.Contains(u.Status.Message, "get vmim -l") {
		t.Fatalf("phase=%s step=%s message=%q", u.Status.Phase, nmStep(u), u.Status.Message)
	}
	if migs := e.migrations(); len(migs) != 1 {
		t.Fatalf("migrations = %d", len(migs))
	}
	if e.node("cp-1").Spec.Unschedulable {
		t.Fatal("cordoned after an ambiguous migration create")
	}
}

// Recovery after a cordon names this run's marker value, so an operator
// never removes another run's cordon.
func TestNodeMaintenanceRound5RecoveryNamesMarker(t *testing.T) {
	for _, step := range []v1alpha1.TalosNodeMaintenanceStep{
		v1alpha1.TalosNodeMaintenanceStepCordon,
		v1alpha1.TalosNodeMaintenanceStepDrain,
		v1alpha1.TalosNodeMaintenanceStepWindow,
		v1alpha1.TalosNodeMaintenanceStepDispatch,
		v1alpha1.TalosNodeMaintenanceStepSafeToUncordon,
		v1alpha1.TalosNodeMaintenanceStepUncordon,
	} {
		if got := stopRecovery(step, "uid-7"); !strings.Contains(got, v1alpha1.TalosMaintenanceCordonAnnotation+"=uid-7") {
			t.Errorf("%s: %q", step, got)
		}
	}
}

// Round 5 blocker 2: the cordon proof's last read follows the mint; a VMI
// that fails it then is not cordoned.
func TestNodeMaintenanceRound5CordonProofReadAfterMint(t *testing.T) {
	v := vmiObj("devbox", "devbox", "cp-2", nil)
	v.SetUID("vmi-uid-devbox")
	_ = unstructured.SetNestedMap(v.Object, map[string]any{"migrationUid": "vmim-uid-1", "completed": true, "failed": false}, "status", "migrationState")
	e := newNMEnv(t, nmOpts{extraObjs: []client.Object{v}})
	m := &unstructured.Unstructured{Object: map[string]any{"spec": map[string]any{"vmiName": "devbox"}}}
	m.SetGroupVersionKind(gvkVMIM)
	m.SetNamespace("devbox")
	m.SetLabels(map[string]string{nodeDrainRunLabel: string(e.tu.UID), nodeDrainVMILabel: "devbox"})
	m.SetName("jita-maint-migrate-1")
	m.SetUID("vmim-uid-1")
	_ = unstructured.SetNestedField(m.Object, "Succeeded", "status", "phase")
	if err := e.fc.Create(context.Background(), m); err != nil {
		t.Fatal(err)
	}
	e.seed(v1alpha1.TalosNodeMaintenanceStepCordon, false, func(u *v1alpha1.TalosUpgrade) {
		u.Status.NodeMaintenance.Nodes[0].MigrateVMIs = []v1alpha1.TalosNodeMaintenanceVMI{{Namespace: "devbox", Name: "devbox", UID: "vmi-uid-devbox"}}
		u.Status.NodeMaintenance.Nodes[0].Migration = &v1alpha1.TalosNodeMaintenanceMigration{Namespace: "devbox", Name: m.GetName(), VMIName: "devbox", UID: m.GetUID()}
	})
	// The guest agent drops between the mint and the cordon's last read.
	reader := e.rec.APIReader
	e.rec.APIReader = &vmiPollReader{Reader: reader, onGet: func(obj client.Object) {
		if obj.GetObjectKind().GroupVersionKind().Kind != "VirtualMachineInstance" || e.minter.count() == 0 {
			return
		}
		var cur unstructured.Unstructured
		cur.SetGroupVersionKind(gvkVMI)
		if err := e.fc.Get(context.Background(), client.ObjectKey{Namespace: "devbox", Name: "devbox"}, &cur); err != nil {
			t.Error(err)
			return
		}
		_ = unstructured.SetNestedSlice(cur.Object, []any{
			map[string]any{"type": "Ready", "status": "True"},
			map[string]any{"type": "LiveMigratable", "status": "True"},
			map[string]any{"type": "AgentConnected", "status": "False"},
		}, "status", "conditions")
		if err := e.fc.Update(context.Background(), &cur); err != nil {
			t.Error(err)
		}
	}}
	e.reconcile()
	u := e.get()
	if u.Status.Phase != v1alpha1.TalosUpgradePhaseFailed || nmStep(u) != v1alpha1.TalosNodeMaintenanceStepCordon ||
		!strings.Contains(u.Status.Message, "nothing was cordoned") {
		t.Fatalf("phase=%s step=%s message=%q", u.Status.Phase, nmStep(u), u.Status.Message)
	}
	if e.minter.count() == 0 {
		t.Fatal("stopped before the mint; the test does not reach the last read")
	}
	if e.node("cp-1").Spec.Unschedulable || len(e.recorded()) != 0 {
		t.Fatalf("cordoned on a stale proof: writes=%v", e.recorded())
	}
}
