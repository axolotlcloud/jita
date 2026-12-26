package upgrade

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"sigs.k8s.io/controller-runtime/pkg/client"

	"github.com/axolotlcloud/jita/api/v1alpha1"
	"github.com/axolotlcloud/jita/internal/redact"
)

// TestNodeMaintenanceSinksWithholdSourceText runs a NodeMaintenance into a
// stop on each path that quotes a Kubernetes, Talos, or KubeVirt source:
// drain, VMI migration, cordon, and the predicate waits. Each source carries
// sinkCanary in its own text; the run's status keeps jita's wording, step,
// and recovery guidance, and never the canary.
func TestNodeMaintenanceSinksWithholdSourceText(t *testing.T) {
	for _, tc := range []struct {
		name  string
		setup func(e *nmEnv)
		opts  nmOpts
		step  v1alpha1.TalosNodeMaintenanceStep
		// want is jita text the published stop must keep.
		want []string
	}{
		{
			name: "drain eviction refused",
			opts: nmOpts{extraObjs: []client.Object{ownedPod("apps", "web-0", "cp-1", "ReplicaSet")}},
			setup: func(e *nmEnv) {
				e.evict = func(*corev1.Pod) error {
					return apierrors.NewForbidden(corev1.Resource("pods"), "web-0", errors.New("admission denied: "+sinkCanary))
				}
			},
			step: v1alpha1.TalosNodeMaintenanceStepDrain,
			want: []string{"evict apps/web-0", "Forbidden"},
		},
		{
			name: "drain eviction blocked until the deadline",
			opts: nmOpts{extraObjs: []client.Object{ownedPod("apps", "web-0", "cp-1", "ReplicaSet")}},
			setup: func(e *nmEnv) {
				e.evict = func(*corev1.Pod) error {
					e.advance(time.Minute)
					return apierrors.NewTooManyRequests("disruption budget "+sinkCanary, 0)
				}
			},
			step: v1alpha1.TalosNodeMaintenanceStepDrain,
			want: []string{"drain did not finish within", "apps/web-0"},
		},
		{
			name: "migration create outcome unknown",
			opts: nmOpts{extraObjs: []client.Object{vmiObj("devbox", "devbox", "cp-1", nil)}},
			setup: func(e *nmEnv) {
				e.createErr = func(client.Object) error {
					return apierrors.NewInternalError(errors.New("etcd says " + sinkCanary))
				}
			},
			step: v1alpha1.TalosNodeMaintenanceStepMigrateVMIs,
			want: []string{"create VirtualMachineInstanceMigration for VMI devbox/devbox", "outcome unknown"},
		},
		{
			name: "migration target unschedulable",
			opts: nmOpts{extraObjs: []client.Object{vmiObj("devbox", "devbox", "cp-1", nil)}},
			setup: func(e *nmEnv) {
				e.onCreate = func(obj client.Object) {
					target := &corev1.Pod{
						ObjectMeta: metav1.ObjectMeta{Namespace: "devbox", Name: "virt-launcher-devbox-target",
							Labels: map[string]string{virtLauncherMigrationLabel: string(obj.GetUID())}},
						Status: corev1.PodStatus{Conditions: []corev1.PodCondition{{
							Type: corev1.PodScheduled, Status: corev1.ConditionFalse, Reason: corev1.PodReasonUnschedulable,
							Message:            "0/3 nodes are available: " + sinkCanary,
							LastTransitionTime: metav1.NewTime(e.clock().Add(-3 * time.Minute)),
						}}},
					}
					if err := e.fc.Create(context.Background(), target); err != nil {
						e.t.Error(err)
					}
				}
			},
			step: v1alpha1.TalosNodeMaintenanceStepMigrateVMIs,
			want: []string{"migration target Pod devbox/virt-launcher-devbox-target has been unschedulable since", redact.Withheld},
		},
		{
			name:  "Preflight VMI with a migration already in flight",
			opts:  nmOpts{extraObjs: []client.Object{vmiObj("devbox", "devbox", "cp-1", nil), foreignMigration("devbox", "manual-mig", "devbox")}},
			setup: func(*nmEnv) {},
			step:  v1alpha1.TalosNodeMaintenanceStepPreflight,
			want:  []string{"VMI devbox/devbox already has migration manual-mig in flight"},
		},
		{
			name: "Preflight VMI phase reported by KubeVirt",
			opts: nmOpts{extraObjs: []client.Object{vmiObj("devbox", "devbox", "cp-1", func(o map[string]any) {
				o["status"].(map[string]any)["phase"] = "Paused by " + sinkCanary
			})}},
			setup: func(*nmEnv) {},
			step:  v1alpha1.TalosNodeMaintenanceStepPreflight,
			want:  []string{`VMI devbox/devbox is "` + redact.Withheld + `", not Running`},
		},
		{
			name: "cordon patch refused",
			setup: func(e *nmEnv) {
				e.seed(v1alpha1.TalosNodeMaintenanceStepCordon, false, nil)
				e.patch = func(client.Object) error {
					return apierrors.NewInternalError(errors.New("apiserver says " + sinkCanary))
				}
			},
			step: v1alpha1.TalosNodeMaintenanceStepCordon,
			want: []string{"cordon Node cp-1", "InternalError"},
		},
		{
			name: "Window evaluation error until the deadline",
			setup: func(e *nmEnv) {
				e.rec.predicateHook = func(_ context.Context, _ *v1alpha1.TalosUpgrade, name v1alpha1.TalosMaintenancePredicateName) (*v1alpha1.TalosMaintenancePredicate, error) {
					if name != v1alpha1.TalosMaintenanceWindow {
						return passingPredicate(name), nil
					}
					e.advance(time.Hour)
					return nil, status.Error(codes.Unavailable, "prometheus said "+sinkCanary)
				}
			},
			step: v1alpha1.TalosNodeMaintenanceStepWindow,
			want: []string{"Window did not pass within", "evaluate Window", "Unavailable"},
		},
		{
			name: "Preflight Restored peer Talos services unhealthy",
			setup: func(e *nmEnv) {
				e.cluster.serviceErr["10.0.0.2:50000"] = status.Error(codes.Internal, "service etcd: "+sinkCanary)
			},
			step: v1alpha1.TalosNodeMaintenanceStepPreflight,
			want: []string{"Restored did not pass before the disruption", "peer-talos-services", "cp-2 (10.0.0.2:50000)", "Internal"},
		},
		{
			name: "Restored peer Talos services unhealthy",
			setup: func(e *nmEnv) {
				calls := 0
				e.preds[v1alpha1.TalosMaintenanceRestored] = func() *v1alpha1.TalosMaintenancePredicate {
					// The first evaluation is preflight's.
					if calls++; calls == 1 {
						return passingPredicate(v1alpha1.TalosMaintenanceRestored)
					}
					e.advance(time.Minute)
					e.cluster.mu.Lock()
					e.cluster.serviceErr["10.0.0.2:50000"] = status.Error(codes.Internal, "service etcd: "+sinkCanary)
					e.cluster.mu.Unlock()
					return passingPredicate(v1alpha1.TalosMaintenanceRestored)
				}
			},
			step: v1alpha1.TalosNodeMaintenanceStepRestored,
			want: []string{"Restored did not pass within", "peer-talos-services", "cp-2 (10.0.0.2:50000)", "Internal"},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e := newNMEnv(t, tc.opts)
			tc.setup(e)
			e.reconcile()
			u := e.get()
			if u.Status.Phase != v1alpha1.TalosUpgradePhaseFailed || nmStep(u) != tc.step {
				t.Fatalf("phase=%s step=%s message=%q", u.Status.Phase, nmStep(u), u.Status.Message)
			}
			if js := statusJSON(t, u); strings.Contains(js, sinkCanary) {
				t.Fatalf("status leaked source text: %s", js)
			}
			if !strings.HasPrefix(u.Status.Message, "stopped at step "+string(tc.step)+": ") {
				t.Fatalf("message lost its step and recovery lead: %q", u.Status.Message)
			}
			for _, w := range tc.want {
				if !strings.Contains(u.Status.Message, w) {
					t.Fatalf("message lacks %q: %q", w, u.Status.Message)
				}
			}
		})
	}
}

// TestNodeMaintenanceStopKeepsClassification: a stop that wraps a retried or
// cancelling error is still only a stop, as before its reason kept the chain.
func TestNodeMaintenanceStopKeepsClassification(t *testing.T) {
	for _, inner := range []error{errStatusPersist, errRequestCancelled, context.Canceled, errNodeMaintenanceBounce} {
		err := stopf("wrapped: %w", inner)
		if !errors.Is(err, errNodeMaintenanceStop) || errors.Is(err, inner) {
			t.Fatalf("stopf(%v): Is(stop)=%v Is(inner)=%v", inner, errors.Is(err, errNodeMaintenanceStop), errors.Is(err, inner))
		}
		if got, want := err.Error(), "node maintenance stopped: wrapped: "+inner.Error(); got != want {
			t.Fatalf("text = %q, want %q", got, want)
		}
	}
	rewrapped := stopWithRecovery("do X", "outer: %w", stopReason(stopf("inner %w", apierrors.NewInternalError(errors.New(sinkCanary)))))
	ctx := (&Reconciler{}).withSourceErrors(context.Background())
	// Any sink renders a stop with its reason, not its sentinel alone.
	if got := failureText(ctx, "UpgradeOS RPC", "cp-1", stopf("the Window verdict expired before the send")); got != "node maintenance stopped: the Window verdict expired before the send" {
		t.Fatalf("failureText(stop) = %q", got)
	}
	// A stop passed to stopf contributes its reason, not a nested stop.
	if got := nmStopText(ctx, "cp-1", stopf("%w", stopf("VMI a/b already has migration m in flight"))); got != "VMI a/b already has migration m in flight" {
		t.Fatalf("nested stop text = %q", got)
	}
	if got := nmStopText(ctx, "cp-1", rewrapped); strings.Contains(got, sinkCanary) || got != "outer: inner kubernetes InternalError (500)" {
		t.Fatalf("rewrapped stop text = %q", got)
	}
}

// foreignMigration is a VirtualMachineInstanceMigration of vmi that another
// actor started; it has no status yet, so it is in flight.
func foreignMigration(ns, name, vmi string) *unstructured.Unstructured {
	m := &unstructured.Unstructured{Object: map[string]any{"spec": map[string]any{"vmiName": vmi}}}
	m.SetGroupVersionKind(gvkVMIM)
	m.SetNamespace(ns)
	m.SetName(name)
	return m
}

// TestNodeMaintenanceCordonMarkerWithheld: a Node's maintenance cordon
// marker is whatever the Node carries. A run that meets a foreign marker
// fails, quoting a UID but never free text, in its reason or its recovery.
func TestNodeMaintenanceCordonMarkerWithheld(t *testing.T) {
	marker := "not a uid " + sinkCanary
	marked := func(name, ip string) *corev1.Node {
		n := nmNodeObj(name, ip)
		n.Annotations = map[string]string{v1alpha1.TalosMaintenanceCordonAnnotation: marker}
		return n
	}
	t.Run("another Node at preflight", func(t *testing.T) {
		e := newNMEnv(t, nmOpts{nodes: []client.Object{nmNodeObj("cp-1", "10.0.0.1"), marked("cp-2", "10.0.0.2")}})
		e.reconcile()
		u := e.get()
		if u.Status.Phase != v1alpha1.TalosUpgradePhaseFailed || !strings.Contains(u.Status.Message, "carries the maintenance cordon marker") {
			t.Fatalf("phase=%s message=%q", u.Status.Phase, u.Status.Message)
		}
		if js := statusJSON(t, u); strings.Contains(js, sinkCanary) {
			t.Fatalf("status leaked the marker: %s", js)
		}
	})
	t.Run("stop recovery that quotes the marker", func(t *testing.T) {
		e := newNMEnv(t, nmOpts{nodes: []client.Object{marked("cp-1", "10.0.0.1"), nmNodeObj("cp-2", "10.0.0.2")}})
		e.seed(v1alpha1.TalosNodeMaintenanceStepCordon, false, nil)
		u := e.get()
		ctx := e.rec.withSourceErrors(context.Background())
		got, _ := cordonMarker(ctx, e.node("cp-1"))
		err := stopWithRecovery(
			fmt.Sprintf("nothing was cordoned by this run; the node carries TalosUpgrade %q's maintenance cordon marker", got),
			"Node cp-1 carries the maintenance cordon marker of TalosUpgrade UID %q", got)
		_ = e.rec.nmStopped(ctx, u, err)
		u = e.get()
		step := nmStep(u)
		if st := u.Status.NodeMaintenance.Nodes[0].Message; strings.Contains(st, sinkCanary) || !strings.Contains(st, "nothing was cordoned by this run") || !strings.Contains(st, redact.Withheld) {
			t.Fatalf("step %s message = %q", step, st)
		}
		if js := statusJSON(t, u); strings.Contains(js, sinkCanary) {
			t.Fatalf("status leaked the marker: %s", js)
		}
	})
}

// TestNodeMaintenanceTransientEvictionNoteWithheld: a transient eviction
// error is retried, and the waiting note it leaves in status names the Pod
// and the error's reason, never the API server's text.
func TestNodeMaintenanceTransientEvictionNoteWithheld(t *testing.T) {
	e := newNMEnv(t, nmOpts{extraObjs: []client.Object{ownedPod("apps", "web-0", "cp-1", "ReplicaSet")}})
	var note string
	calls := 0
	e.evict = func(*corev1.Pod) error {
		calls++
		if calls == 1 {
			return apierrors.NewServiceUnavailable("etcd leader changed: " + sinkCanary)
		}
		note = e.get().Status.NodeMaintenance.Nodes[0].Message
		return nil
	}
	e.reconcile()
	if u := e.get(); u.Status.Phase != v1alpha1.TalosUpgradePhaseSucceeded {
		t.Fatalf("phase=%s message=%q", u.Status.Phase, u.Status.Message)
	}
	if calls < 2 || strings.Contains(note, sinkCanary) || !strings.Contains(note, "apps/web-0 (eviction: kubernetes ServiceUnavailable (503))") {
		t.Fatalf("calls=%d waiting note = %q", calls, note)
	}
}

// TestNodeMaintenanceLongDrainKeepsStopRecovery: a drain blocked by PDBs for
// a long time records an eviction error for every Pod at every poll, all in
// one Reconcile. A later stop with its own recovery guidance must still
// publish that guidance in status.message, and no API text.
func TestNodeMaintenanceLongDrainKeepsStopRecovery(t *testing.T) {
	const pods, polls = 25, 170 // 4250 evictions refused, past maxSourceErrors
	for _, tc := range []struct {
		name string
		// text is the 429 message of the i-th refused eviction.
		text func(i int) string
		// reason is how the stop's reason reads. jita's own text is kept
		// only while the record has not overflowed.
		reason string
	}{
		// Identical texts are recorded once, so the record never overflows.
		{"identical retry errors", func(int) string { return "disruption budget " + sinkCanary }, "reason: uncordon Node cp-1: kubernetes InternalError (500)"},
		// Distinct texts still overflow it, and the reason drops to its
		// fixed form, but the published stop message keeps the guidance.
		{"distinct errors overflow the record", func(i int) string { return fmt.Sprintf("disruption budget %s #%d", sinkCanary, i) }, "reason: node maintenance (node cp-1): kubernetes InternalError (500)"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var objs []client.Object
			for i := range pods {
				objs = append(objs, ownedPod("apps", fmt.Sprintf("web-%d", i), "cp-1", "ReplicaSet"))
			}
			e := newNMEnv(t, nmOpts{extraObjs: objs})
			var mu sync.Mutex
			refused := 0
			e.evict = func(*corev1.Pod) error {
				mu.Lock()
				defer mu.Unlock()
				if refused >= pods*polls {
					return nil
				}
				refused++
				return apierrors.NewTooManyRequests(tc.text(refused), 0)
			}
			e.patch = func(obj client.Object) error {
				if n := obj.(*corev1.Node); n.Spec.Unschedulable {
					return apierrors.NewInternalError(errors.New("etcd says " + sinkCanary))
				}
				return nil
			}
			e.reconcile()
			u := e.get()
			if u.Status.Phase != v1alpha1.TalosUpgradePhaseFailed || nmStep(u) != v1alpha1.TalosNodeMaintenanceStepUncordon {
				t.Fatalf("phase=%s step=%s message=%q", u.Status.Phase, nmStep(u), u.Status.Message)
			}
			if refused < pods*polls {
				t.Fatalf("only %d evictions refused", refused)
			}
			const guidance = "the node rebooted and the uncordon outcome is unknown"
			if !strings.Contains(u.Status.Message, guidance) {
				t.Fatalf("status.message lost the stop's recovery: %q", u.Status.Message)
			}
			if !strings.Contains(u.Status.Message, tc.reason) {
				t.Fatalf("status.message = %q, want %q", u.Status.Message, tc.reason)
			}
			if js := statusJSON(t, u); strings.Contains(js, sinkCanary) {
				t.Fatalf("status leaked source text: %s", js)
			}
		})
	}
}

// overflowTaints fills ctx's tainted values past their bound.
func overflowTaints(ctx context.Context) {
	rec := sourceErrorsFrom(ctx)
	for i := 0; i <= maxSourceErrors; i++ {
		rec.taintAlways(fmt.Sprintf("tainted %d", i))
	}
}

// TestNodeMaintenanceSinksFailClosedOnTaintOverflow: past the bound on
// tainted values the record can no longer scrub jita's text. A step note is
// withheld, and a stop's own recovery guidance, which can quote a Node's
// marker, gives way to the step's guidance, which quotes only the run's UID.
func TestNodeMaintenanceSinksFailClosedOnTaintOverflow(t *testing.T) {
	e := newNMEnv(t, nmOpts{})
	e.seed(v1alpha1.TalosNodeMaintenanceStepCordon, false, nil)
	u := e.get()
	ctx := e.rec.withSourceErrors(context.Background())
	marker := "not a uid " + sinkCanary
	sourceErrorsFrom(ctx).taintAlways(marker)
	overflowTaints(ctx)
	if rec := sourceErrorsFrom(ctx); !rec.taintOverflow || rec.overflow {
		t.Fatalf("taintOverflow=%v overflow=%v", rec.taintOverflow, rec.overflow)
	}
	if got := nmNoteText(ctx, "draining; marker "+marker); got != redact.Withheld {
		t.Fatalf("nmNoteText = %q, want withheld", got)
	}
	err := stopWithRecovery(
		fmt.Sprintf("nothing was cordoned by this run; the node carries TalosUpgrade %q's maintenance cordon marker", marker),
		"Node cp-1 carries the maintenance cordon marker of TalosUpgrade UID %q", marker)
	_ = e.rec.nmStopped(ctx, u, err)
	u = e.get()
	msg := u.Status.NodeMaintenance.Nodes[0].Message
	if strings.Contains(msg, sinkCanary) || strings.Contains(msg, "nothing was cordoned by this run") || !strings.Contains(msg, stopRecovery(v1alpha1.TalosNodeMaintenanceStepCordon, string(u.UID))) {
		t.Fatalf("stop message = %q", msg)
	}
	if js := statusJSON(t, u); strings.Contains(js, sinkCanary) {
		t.Fatalf("status leaked the marker: %s", js)
	}
}

// TestNodeMaintenanceLateTaintAfterErrorOverflow: after the error record
// overflows, a marker read later is still tainted, and a stop that quotes it
// in its recovery keeps that guidance with the marker scrubbed.
func TestNodeMaintenanceLateTaintAfterErrorOverflow(t *testing.T) {
	marker := "not a uid " + sinkCanary
	n := nmNodeObj("cp-1", "10.0.0.1")
	n.Annotations = map[string]string{v1alpha1.TalosMaintenanceCordonAnnotation: marker}
	e := newNMEnv(t, nmOpts{nodes: []client.Object{n, nmNodeObj("cp-2", "10.0.0.2")}})
	e.seed(v1alpha1.TalosNodeMaintenanceStepCordon, false, nil)
	u := e.get()
	ctx := e.rec.withSourceErrors(context.Background())
	rec := sourceErrorsFrom(ctx)
	for i := 0; i <= maxSourceErrors; i++ {
		_ = rec.record(fmt.Errorf("source error %d", i))
	}
	if !rec.overflow {
		t.Fatalf("error record did not overflow")
	}
	got, _ := cordonMarker(ctx, e.node("cp-1"))
	err := stopWithRecovery(
		fmt.Sprintf("nothing was cordoned by this run; the node carries TalosUpgrade %q's maintenance cordon marker", got),
		"Node cp-1 carries the maintenance cordon marker of TalosUpgrade UID %q", got)
	_ = e.rec.nmStopped(ctx, u, err)
	u = e.get()
	msg := u.Status.NodeMaintenance.Nodes[0].Message
	if strings.Contains(msg, sinkCanary) || !strings.Contains(msg, "nothing was cordoned by this run") || !strings.Contains(msg, redact.Withheld) {
		t.Fatalf("stop message = %q", msg)
	}
	if js := statusJSON(t, u); strings.Contains(js, sinkCanary) {
		t.Fatalf("status leaked the marker: %s", js)
	}
}
