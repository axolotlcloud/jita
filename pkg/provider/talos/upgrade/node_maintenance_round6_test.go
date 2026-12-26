package upgrade

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"

	"github.com/axolotlcloud/jita/api/v1alpha1"
	"github.com/axolotlcloud/jita/pkg/provider/talos"
)

var nmActions = []v1alpha1.TalosNodeMaintenanceAction{v1alpha1.TalosNodeMaintenanceReboot, v1alpha1.TalosNodeMaintenanceUpgradeOS}

// onDispatchWindow runs hook during Dispatch's own Window evaluation, which
// still passes.
func (e *nmEnv) onDispatchWindow(hook func()) {
	windows := 0
	e.preds[v1alpha1.TalosMaintenanceWindow] = func() *v1alpha1.TalosMaintenancePredicate {
		if windows++; windows == 2 {
			hook()
		}
		return passingPredicate(v1alpha1.TalosMaintenanceWindow)
	}
}

// assertUnsentStop checks that the run stopped at Dispatch with want in its
// message, nothing sent, the unsent fence cleared, and the node cordoned.
func (e *nmEnv) assertUnsentStop(want string) {
	e.t.Helper()
	u := e.get()
	if u.Status.Phase != v1alpha1.TalosUpgradePhaseFailed || nmStep(u) != v1alpha1.TalosNodeMaintenanceStepDispatch ||
		!strings.Contains(u.Status.Message, want) {
		e.t.Fatalf("phase=%s step=%s message=%q", u.Status.Phase, nmStep(u), u.Status.Message)
	}
	if len(e.cluster.events) != 0 {
		e.t.Fatalf("RPC sent: %v", e.cluster.events)
	}
	if u.Status.Nodes[0].DispatchedAt != nil {
		e.t.Fatal("the unsent fence was kept")
	}
	if !e.node("cp-1").Spec.Unschedulable {
		e.t.Fatal("the stop uncordoned the node")
	}
}

// pastStepDeadline moves the clock just past the persisted Dispatch step
// deadline, well inside the grant and the Window verdict.
func (e *nmEnv) pastStepDeadline(u *v1alpha1.TalosUpgrade) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.now = nmNode(u).StepDeadline.Add(time.Second)
}

// Round 6 blocker 1: the unsent step deadline stays in force through the
// fence write and the final authorization; either running past it leaves the
// RPC unsent, though the Window verdict is still valid.
func TestNodeMaintenanceRound6SendKeepsStepDeadline(t *testing.T) {
	for _, action := range nmActions {
		for _, delay := range []string{"fence write", "final authorization"} {
			t.Run(string(action)+"/"+delay, func(t *testing.T) {
				e := newNMEnv(t, nmOpts{action: action})
				e.rec.predicateValidFor = time.Hour
				if delay == "fence write" {
					e.rec.Client = interceptor.NewClient(e.fc.(client.WithWatch), interceptor.Funcs{
						SubResourceUpdate: func(ctx context.Context, c client.Client, sub string, obj client.Object, opts ...client.SubResourceUpdateOption) error {
							err := c.SubResource(sub).Update(ctx, obj, opts...)
							if u, ok := obj.(*v1alpha1.TalosUpgrade); ok && err == nil &&
								len(u.Status.Nodes) > 0 && u.Status.Nodes[0].DispatchedAt != nil && e.clock().Before(nmNode(u).StepDeadline.Time) {
								e.pastStepDeadline(u)
							}
							return err
						},
					})
				} else {
					e.onFence(func() { e.pastStepDeadline(e.get()) })
				}
				e.reconcile()
				e.assertUnsentStop("the checks before dispatch did not finish")
			})
		}
	}
}

// Round 6 blocker 1: a restart after the boot was verified but before the
// step moved on doesn't fall back to the unsent Dispatch budget.
func TestNodeMaintenanceRound6VerifiedDispatchMovesOn(t *testing.T) {
	e := newNMEnv(t, nmOpts{})
	e.cluster.bootIDs["10.0.0.1:50000"] = "boot-2-cp1"
	e.seed(v1alpha1.TalosNodeMaintenanceStepDispatch, true, func(u *v1alpha1.TalosUpgrade) {
		started := metav1.NewTime(e.clock().Add(-time.Hour))
		u.Status.NodeMaintenance.Nodes[0].StepStartedAt = &started
		u.Status.NodeMaintenance.Nodes[0].StepDeadline = &started
		at := metav1.NewTime(e.clock().Add(-30 * time.Minute))
		u.Status.Nodes[0].DispatchedAt = &at
		u.Status.Nodes[0].Phase = v1alpha1.TalosNodePhaseSucceeded
	})
	e.reconcile()
	u := e.get()
	if strings.Contains(u.Status.Message, "timed out") || nmStep(u) == v1alpha1.TalosNodeMaintenanceStepDispatch {
		t.Fatalf("phase=%s step=%s message=%q", u.Status.Phase, nmStep(u), u.Status.Message)
	}
	if len(e.cluster.events) != 0 {
		t.Fatalf("RPC replayed: %v", e.cluster.events)
	}
}

// Round 6 blocker 2: the machine, boot, and version that receive the RPC are
// rechecked on the sending client after Window, and the approved address
// must still identify the bound Node. A change during a still-passing Window
// sends nothing.
func TestNodeMaintenanceRound6SendTargetRecheckedAfterWindow(t *testing.T) {
	const ep = "10.0.0.1:50000"
	type change struct {
		name, want string
		apply      func(e *nmEnv)
	}
	changes := []change{
		{"reboot", "changed since preflight", func(e *nmEnv) { e.cluster.bootIDs[ep] = "boot-other" }},
		{"other machine", "changed since preflight", func(e *nmEnv) { e.cluster.hardwareUUIDs = map[string]string{ep: "uuid-other"} }},
		{"address moved", "now identifies Node cp-2", func(e *nmEnv) {
			for name, ip := range map[string]string{"cp-1": "10.0.0.9", "cp-2": "10.0.0.1"} {
				n := e.node(name)
				n.Status.Addresses = []corev1.NodeAddress{{Type: corev1.NodeInternalIP, Address: ip}}
				if err := e.fc.Status().Update(context.Background(), n); err != nil {
					e.t.Fatal(err)
				}
			}
		}},
	}
	for _, action := range nmActions {
		cases := changes
		if action == v1alpha1.TalosNodeMaintenanceUpgradeOS {
			cases = append(cases, change{"version", "reports Talos", func(e *nmEnv) { e.cluster.versions[ep] = "v1.11.6" }})
		}
		for _, tc := range cases {
			t.Run(string(action)+"/"+tc.name, func(t *testing.T) {
				e := newNMEnv(t, nmOpts{action: action})
				e.onDispatchWindow(func() {
					e.cluster.mu.Lock()
					defer e.cluster.mu.Unlock()
					tc.apply(e)
				})
				e.reconcile()
				e.assertUnsentStop(tc.want)
			})
		}
	}
}

// Round 6 blocker 3: a fenced UpgradeOS whose lineage ConfigMap can't be read
// still stops on its persisted wait deadline, with the fence held. A failing
// read stops at once past the deadline, and a hung one is cut at it.
func TestNodeMaintenanceRound6LineageSettleBoundedByDeadline(t *testing.T) {
	for _, tc := range []struct {
		name string
		wait time.Duration
		hang bool
	}{
		{"failing read, deadline passed", -time.Minute, false},
		{"hung read, deadline ahead", 2 * time.Second, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e := newNMEnv(t, nmOpts{action: v1alpha1.TalosNodeMaintenanceUpgradeOS})
			e.rec.NodeWaitTimeout = time.Hour
			e.rec.PollInterval = 10 * time.Millisecond
			e.seed(v1alpha1.TalosNodeMaintenanceStepDispatch, true, func(u *v1alpha1.TalosUpgrade) {
				at := metav1.NewTime(e.clock().Add(-10 * time.Minute))
				deadline := metav1.NewTime(e.clock().Add(tc.wait))
				u.Status.Nodes[0].Phase = v1alpha1.TalosNodePhaseWaitingForReady
				u.Status.Nodes[0].DispatchedAt = &at
				u.Status.Nodes[0].WaitDeadline = &deadline
			})
			reader := e.rec.APIReader
			e.rec.APIReader = interceptor.NewClient(reader.(client.WithWatch), interceptor.Funcs{
				Get: func(ctx context.Context, c client.WithWatch, key client.ObjectKey, obj client.Object, opts ...client.GetOption) error {
					if _, ok := obj.(*corev1.ConfigMap); ok && key == talos.BootLineageKey() {
						if tc.hang {
							<-ctx.Done()
							return ctx.Err()
						}
						return errors.New("lineage ConfigMap unavailable")
					}
					return c.Get(ctx, key, obj, opts...)
				},
			})
			start := time.Now()
			if _, err := e.rec.Reconcile(context.Background(), ctrl.Request{NamespacedName: client.ObjectKeyFromObject(e.tu)}); err != nil {
				t.Fatalf("Reconcile: %v", err)
			}
			if d := time.Since(start); d > 8*time.Second {
				t.Fatalf("the settle wasn't cut at the deadline: %s", d)
			}
			u := e.get()
			if u.Status.Phase != v1alpha1.TalosUpgradePhaseFailed || nmStep(u) != v1alpha1.TalosNodeMaintenanceStepDispatch ||
				!strings.Contains(u.Status.Message, "wait deadline") || !strings.Contains(u.Status.Message, "ClearFence") {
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
