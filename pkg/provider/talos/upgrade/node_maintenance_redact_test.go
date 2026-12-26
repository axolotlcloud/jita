package upgrade

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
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
			name: "Restored peer Talos services unhealthy",
			setup: func(e *nmEnv) {
				e.preds[v1alpha1.TalosMaintenanceRestored] = func() *v1alpha1.TalosMaintenancePredicate {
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
	if got := nmStopText(ctx, "cp-1", rewrapped); strings.Contains(got, sinkCanary) || got != "outer: inner kubernetes InternalError (500)" {
		t.Fatalf("rewrapped stop text = %q", got)
	}
}
