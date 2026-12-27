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

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	rbacv1 "k8s.io/api/rbac/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/controller/controllerutil"

	"github.com/axolotlcloud/jita/api/v1alpha1"
	"github.com/axolotlcloud/jita/pkg/controller"
	"github.com/axolotlcloud/jita/pkg/provider"
	"github.com/axolotlcloud/jita/pkg/provider/talos"
)

// steppingClock is a test clock that moves only when a test advances it.
type steppingClock struct {
	mu  sync.Mutex
	now time.Time
}

func (c *steppingClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

func (c *steppingClock) Advance(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.now = c.now.Add(d)
}

type resumeHookClient struct {
	client.Client
	onGet          func(ctx context.Context, obj client.Object)
	onStatusUpdate func(obj client.Object)
}

func (c *resumeHookClient) Get(ctx context.Context, key client.ObjectKey, obj client.Object, opts ...client.GetOption) error {
	if c.onGet != nil {
		c.onGet(ctx, obj)
	}
	return c.Client.Get(ctx, key, obj, opts...)
}

func (c *resumeHookClient) Status() client.SubResourceWriter {
	return &resumeHookStatusWriter{
		SubResourceWriter: c.Client.Status(),
		onUpdate:          c.onStatusUpdate,
	}
}

type resumeHookStatusWriter struct {
	client.SubResourceWriter
	onUpdate func(obj client.Object)
}

func (w *resumeHookStatusWriter) Update(ctx context.Context, obj client.Object, opts ...client.SubResourceUpdateOption) error {
	if w.onUpdate != nil {
		w.onUpdate(obj)
	}
	return w.SubResourceWriter.Update(ctx, obj, opts...)
}

func rebootResumeFixture(t *testing.T) (client.Client, *v1alpha1.TalosUpgrade, *v1alpha1.AccessCatalog, *fakeTalosCluster, *Reconciler, *steppingClock) {
	t.Helper()
	fc, tu, _, ac, _, cluster, rec, baseTime := setupFixture(t, fixtureOpts{
		operation: v1alpha1.TalosOperationReboot,
		nodes:     []string{"cp-1"},
		reboot:    &v1alpha1.TalosRebootSpec{Mode: v1alpha1.TalosRebootModeDefault},
		grantCfg: map[string]any{
			"mode":      "controller",
			"operation": "Reboot",
			"endpoints": map[string]string{"cp-1": "10.0.0.1:50000"},
		},
	})
	clk := &steppingClock{now: baseTime}
	rec.Clock = clk.Now
	return fc, tu, ac, cluster, rec, clk
}

func rebootResumeProviderFixture(
	t *testing.T,
	onRevoke func(rec *Reconciler, upgradeUID, arUID types.UID),
) (client.Client, *v1alpha1.TalosUpgrade, *v1alpha1.AccessRequest, *controller.AccessRequestReconciler, *talos.Provider, *fakeTalosCluster, *Reconciler, *steppingClock) {
	t.Helper()
	fc, tu, ar, _, _, cluster, rec, baseTime := setupFixture(t, fixtureOpts{
		operation: v1alpha1.TalosOperationReboot,
		nodes:     []string{"cp-1"},
		reboot:    &v1alpha1.TalosRebootSpec{Mode: v1alpha1.TalosRebootModeDefault},
		grantCfg: map[string]any{
			"mode":      "controller",
			"operation": "Reboot",
			"endpoints": map[string]string{"cp-1": "10.0.0.1:50000"},
		},
	})
	if err := rbacv1.AddToScheme(fc.Scheme()); err != nil {
		t.Fatal(err)
	}
	clk := &steppingClock{now: baseTime}
	rec.Clock = clk.Now

	revokeHook := rec.Cancel
	if onRevoke != nil {
		revokeHook = func(upgradeUID, arUID types.UID) {
			onRevoke(rec, upgradeUID, arUID)
		}
	}
	tp := &talos.Provider{
		Client:                fc,
		APIReader:             fc,
		Clock:                 clk.Now,
		OnRevokeUpgrade:       revokeHook,
		OnCancelActiveUpgrade: rec.CancelActiveOnly,
	}
	arRec := &controller.AccessRequestReconciler{
		Client:    fc,
		APIReader: fc,
		Providers: []provider.Provider{tp},
		Clock:     clk.Now,
	}
	rec.GrantVerifier = arRec
	rec.TalosProvider = tp
	return fc, tu, ar, arRec, tp, cluster, rec, clk
}

// seedDispatched writes a Running status whose only node was dispatched at
// dispatchedAt and is still in phase, as if the controller restarted between
// the dispatch write and the next status write.
func seedDispatched(t *testing.T, fc client.Client, tu *v1alpha1.TalosUpgrade, phase v1alpha1.TalosUpgradeNodePhase, dispatchedAt time.Time, waitDeadline *time.Time) {
	t.Helper()
	d := metav1.NewTime(dispatchedAt)
	tu.Status.Phase = v1alpha1.TalosUpgradePhaseRunning
	tu.Status.Nodes = []v1alpha1.TalosUpgradeNodeStatus{{
		Name:         "cp-1",
		Endpoint:     "10.0.0.1:50000",
		Phase:        phase,
		PreBootID:    "boot-1-cp1",
		NodeIdentity: "node-10.0.0.1",
		HardwareUUID: "uuid-10.0.0.1",
		DispatchedAt: &d,
	}}
	if waitDeadline != nil {
		w := metav1.NewTime(*waitDeadline)
		tu.Status.Nodes[0].WaitDeadline = &w
	}
	if err := fc.Status().Update(context.Background(), tu); err != nil {
		t.Fatal(err)
	}
}

func reconcileAndGet(t *testing.T, fc client.Client, rec *Reconciler, tu *v1alpha1.TalosUpgrade) v1alpha1.TalosUpgrade {
	t.Helper()
	if _, err := rec.Reconcile(context.Background(), ctrl.Request{NamespacedName: client.ObjectKeyFromObject(tu)}); err != nil {
		t.Fatalf("Reconcile: %v", err)
	}
	var got v1alpha1.TalosUpgrade
	if err := fc.Get(context.Background(), client.ObjectKeyFromObject(tu), &got); err != nil {
		t.Fatal(err)
	}
	return got
}

// assertNoMutatingRPC fails if the controller sent or armed any mutating
// Talos RPC: resume must stay read-only.
func assertNoMutatingRPC(t *testing.T, cluster *fakeTalosCluster) {
	t.Helper()
	if len(cluster.events) != 0 {
		t.Fatalf("resume must never replay a mutating RPC, got events %v", cluster.events)
	}
	for _, role := range cluster.rolesUsed() {
		if role != talos.RoleReader {
			t.Fatalf("resume must mint only os:reader, got roles %v", cluster.rolesUsed())
		}
	}
}

var errNodeDown = errors.New("rpc error: code = Unavailable desc = connection refused")

func TestResumeDispatchedNodeVerifiesUntilDeadline(t *testing.T) {
	t.Run("node still down after restart succeeds once it returns", func(t *testing.T) {
		fc, tu, _, cluster, rec, clk := rebootResumeFixture(t)
		start := clk.Now()
		deadline := start.Add(10 * time.Minute)
		seedDispatched(t, fc, tu, v1alpha1.TalosNodePhaseRebooting, start, &deadline)

		polls := 0
		var waitMsg string
		cluster.bootProofHook = func(ctx context.Context, _ string) (NodeBootProof, error) {
			polls++
			clk.Advance(30 * time.Second)
			if polls == 3 {
				var live v1alpha1.TalosUpgrade
				if err := fc.Get(ctx, client.ObjectKeyFromObject(tu), &live); err != nil {
					return NodeBootProof{}, err
				}
				waitMsg = live.Status.Nodes[0].Message
			}
			if polls < 4 {
				return NodeBootProof{}, errNodeDown
			}
			return NodeBootProof{BootID: "boot-2-cp1", Identity: "node-10.0.0.1", HardwareUUID: "uuid-10.0.0.1"}, nil
		}

		got := reconcileAndGet(t, fc, rec, tu)
		if got.Status.Phase != v1alpha1.TalosUpgradePhaseSucceeded {
			t.Fatalf("expected Succeeded once the node returned, got %s (%s)", got.Status.Phase, got.Status.Message)
		}
		if got.Status.Nodes[0].Phase != v1alpha1.TalosNodePhaseSucceeded ||
			got.Status.Nodes[0].Message != "operation outcome verified after controller restart" {
			t.Fatalf("unexpected node status %+v", got.Status.Nodes[0])
		}
		if polls != 4 {
			t.Fatalf("expected 4 read-only polls, got %d", polls)
		}
		if !strings.Contains(waitMsg, "verifying dispatched outcome read-only until 2026-12-12T12:10:00Z") {
			t.Fatalf("expected the wait to be visible in node status, got %q", waitMsg)
		}
		if talos.HasActiveFence(&got) {
			t.Fatal("verified node must release the fence")
		}
		assertNoMutatingRPC(t, cluster)
	})

	t.Run("deadline passing gives fenced Failed", func(t *testing.T) {
		fc, tu, _, cluster, rec, clk := rebootResumeFixture(t)
		start := clk.Now()
		deadline := start.Add(time.Minute)
		seedDispatched(t, fc, tu, v1alpha1.TalosNodePhaseRebooting, start, &deadline)

		polls := 0
		cluster.bootProofHook = func(_ context.Context, _ string) (NodeBootProof, error) {
			polls++
			if polls > 20 {
				t.Error("polling did not stop at the deadline")
				return NodeBootProof{}, errors.New("stop")
			}
			clk.Advance(15 * time.Second)
			// Same boot: the reboot never happened.
			return NodeBootProof{BootID: "boot-1-cp1", Identity: "node-10.0.0.1", HardwareUUID: "uuid-10.0.0.1"}, nil
		}

		got := reconcileAndGet(t, fc, rec, tu)
		if got.Status.Phase != v1alpha1.TalosUpgradePhaseFailed {
			t.Fatalf("expected Failed after the deadline, got %s (%s)", got.Status.Phase, got.Status.Message)
		}
		for _, want := range []string{"ambiguous dispatch", "refusing to replay", "not verified by 2026-12-12T12:01:00Z", "has not completed reboot"} {
			if !strings.Contains(got.Status.Message, want) {
				t.Fatalf("expected message to contain %q, got %q", want, got.Status.Message)
			}
		}
		if polls != 4 {
			t.Fatalf("expected polls at 0s, 15s, 30s, and 45s before the 60s deadline, got %d", polls)
		}
		if got.Status.Nodes[0].DispatchedAt == nil || !talos.HasActiveFence(&got) {
			t.Fatalf("deadline failure must keep the dispatch fence, got %+v", got.Status.Nodes[0])
		}
		assertNoMutatingRPC(t, cluster)
	})

	t.Run("persisted deadline wins over a changed NodeWaitTimeout and fails before polling", func(t *testing.T) {
		fc, tu, _, cluster, rec, clk := rebootResumeFixture(t)
		start := clk.Now()
		// Persisted at dispatch; a later process runs with a longer timeout.
		deadline := start.Add(-time.Second)
		seedDispatched(t, fc, tu, v1alpha1.TalosNodePhaseRebooting, start.Add(-time.Minute), &deadline)
		rec.NodeWaitTimeout = time.Hour

		polls := 0
		cluster.bootProofHook = func(_ context.Context, _ string) (NodeBootProof, error) {
			polls++
			// Even if the node would now report a new boot, an already-expired
			// deadline must fail closed without polling.
			return NodeBootProof{BootID: "boot-2-cp1", Identity: "node-10.0.0.1", HardwareUUID: "uuid-10.0.0.1"}, nil
		}

		got := reconcileAndGet(t, fc, rec, tu)
		if got.Status.Phase != v1alpha1.TalosUpgradePhaseFailed || !strings.Contains(got.Status.Message, "ambiguous dispatch") {
			t.Fatalf("expected fenced Failed, got %s (%s)", got.Status.Phase, got.Status.Message)
		}
		if polls != 0 {
			t.Fatalf("expected no read-only check past an already-expired deadline, got %d", polls)
		}
		if !talos.HasActiveFence(&got) {
			t.Fatal("expired deadline must keep the dispatch fence")
		}
		assertNoMutatingRPC(t, cluster)
	})

	t.Run("legacy fence without waitDeadline uses DispatchedAt plus NodeWaitTimeout", func(t *testing.T) {
		fc, tu, _, cluster, rec, clk := rebootResumeFixture(t)
		start := clk.Now()
		rec.NodeWaitTimeout = time.Minute
		seedDispatched(t, fc, tu, v1alpha1.TalosNodePhaseRebooting, start.Add(-30*time.Second), nil)

		polls := 0
		cluster.bootProofHook = func(_ context.Context, _ string) (NodeBootProof, error) {
			polls++
			if polls > 20 {
				t.Error("polling did not stop at the fallback deadline")
				return NodeBootProof{}, errors.New("stop")
			}
			clk.Advance(10 * time.Second)
			return NodeBootProof{}, errNodeDown
		}

		got := reconcileAndGet(t, fc, rec, tu)
		if got.Status.Phase != v1alpha1.TalosUpgradePhaseFailed || !strings.Contains(got.Status.Message, "not verified by 2026-12-12T12:00:30Z") {
			t.Fatalf("expected fenced Failed at DispatchedAt+1m, got %s (%s)", got.Status.Phase, got.Status.Message)
		}
		if polls != 3 {
			t.Fatalf("expected polls at 0s, 10s, and 20s before the 30s deadline, got %d", polls)
		}
		assertNoMutatingRPC(t, cluster)
	})

	t.Run("different machine at the endpoint stops polling and fails fenced", func(t *testing.T) {
		fc, tu, _, cluster, rec, clk := rebootResumeFixture(t)
		start := clk.Now()
		deadline := start.Add(10 * time.Minute)
		seedDispatched(t, fc, tu, v1alpha1.TalosNodePhaseRebooting, start, &deadline)

		polls := 0
		cluster.bootProofHook = func(_ context.Context, _ string) (NodeBootProof, error) {
			polls++
			return NodeBootProof{BootID: "boot-x", Identity: "wrong-host", HardwareUUID: "uuid-10.0.0.1"}, nil
		}

		got := reconcileAndGet(t, fc, rec, tu)
		if got.Status.Phase != v1alpha1.TalosUpgradePhaseFailed ||
			!strings.Contains(got.Status.Message, "ambiguous dispatch") ||
			!strings.Contains(got.Status.Message, "now identifies as") {
			t.Fatalf("expected fenced Failed naming the identity mismatch, got %s (%s)", got.Status.Phase, got.Status.Message)
		}
		if polls != 1 {
			t.Fatalf("identity mismatch must not wait for the deadline, got %d polls", polls)
		}
		if !talos.HasActiveFence(&got) {
			t.Fatal("identity mismatch must keep the dispatch fence")
		}
		assertNoMutatingRPC(t, cluster)
	})

	t.Run("revocation while waiting cancels and keeps the fence", func(t *testing.T) {
		fc, tu, ac, cluster, rec, clk := rebootResumeFixture(t)
		start := clk.Now()
		deadline := start.Add(10 * time.Minute)
		seedDispatched(t, fc, tu, v1alpha1.TalosNodePhaseRebooting, start, &deadline)

		polls := 0
		cluster.bootProofHook = func(ctx context.Context, _ string) (NodeBootProof, error) {
			polls++
			if polls == 2 {
				var liveAC v1alpha1.AccessCatalog
				if err := fc.Get(ctx, client.ObjectKeyFromObject(ac), &liveAC); err != nil {
					return NodeBootProof{}, err
				}
				liveAC.Spec.Subjects = nil
				if err := fc.Update(ctx, &liveAC); err != nil {
					return NodeBootProof{}, err
				}
			}
			if polls > 5 {
				t.Error("polling continued after revocation")
			}
			return NodeBootProof{}, errNodeDown
		}

		got := reconcileAndGet(t, fc, rec, tu)
		if got.Status.Phase != v1alpha1.TalosUpgradePhaseCancelled {
			t.Fatalf("expected Cancelled after revocation, got %s (%s)", got.Status.Phase, got.Status.Message)
		}
		if polls != 2 {
			t.Fatalf("expected polling to stop at the next authorization check, got %d polls", polls)
		}
		if !talos.HasActiveFence(&got) {
			t.Fatal("revocation must keep the dispatch fence")
		}
		assertNoMutatingRPC(t, cluster)
	})

	t.Run("shutdown mid-poll leaves the node unjudged and the run Running", func(t *testing.T) {
		fc, tu, _, cluster, rec, clk := rebootResumeFixture(t)
		start := clk.Now()
		deadline := start.Add(10 * time.Minute)
		seedDispatched(t, fc, tu, v1alpha1.TalosNodePhaseRebooting, start, &deadline)

		ctx, stop := context.WithCancel(context.Background())
		polls := 0
		cluster.bootProofHook = func(hctx context.Context, _ string) (NodeBootProof, error) {
			polls++
			if polls == 2 {
				stop()
				<-hctx.Done()
				return NodeBootProof{}, hctx.Err()
			}
			return NodeBootProof{}, errNodeDown
		}

		if _, err := rec.Reconcile(ctx, ctrl.Request{NamespacedName: client.ObjectKeyFromObject(tu)}); err != nil {
			t.Fatalf("shutdown must return quietly, got %v", err)
		}
		var got v1alpha1.TalosUpgrade
		if err := fc.Get(context.Background(), client.ObjectKeyFromObject(tu), &got); err != nil {
			t.Fatal(err)
		}
		if got.Status.Phase != v1alpha1.TalosUpgradePhaseRunning || got.Status.Nodes[0].Phase != v1alpha1.TalosNodePhaseRebooting {
			t.Fatalf("shutdown must leave Running/Rebooting, got %s / %+v", got.Status.Phase, got.Status.Nodes[0])
		}
		if !controllerutil.ContainsFinalizer(&got, TalosUpgradeFinalizer) || !talos.HasActiveFence(&got) {
			t.Fatalf("shutdown must keep the fence and finalizer, got finalizers %v", got.Finalizers)
		}
		assertNoMutatingRPC(t, cluster)
	})

	t.Run("revocation mid-poll cancels without judging the node", func(t *testing.T) {
		fc, tu, _, cluster, rec, clk := rebootResumeFixture(t)
		start := clk.Now()
		deadline := start.Add(10 * time.Minute)
		seedDispatched(t, fc, tu, v1alpha1.TalosNodePhaseRebooting, start, &deadline)
		arUID := tu.Status.AccessRequestUID
		if arUID == "" {
			t.Fatal("fixture has no AccessRequest binding")
		}

		polls := 0
		cluster.bootProofHook = func(hctx context.Context, _ string) (NodeBootProof, error) {
			polls++
			if polls == 2 {
				rec.Cancel(tu.UID, arUID)
				<-hctx.Done()
				return NodeBootProof{}, hctx.Err()
			}
			return NodeBootProof{}, errNodeDown
		}

		got := reconcileAndGet(t, fc, rec, tu)
		if got.Status.Phase != v1alpha1.TalosUpgradePhaseCancelled {
			t.Fatalf("expected Cancelled after revocation, got %s (%s)", got.Status.Phase, got.Status.Message)
		}
		if got.Status.Nodes[0].Phase != v1alpha1.TalosNodePhaseRebooting || !talos.HasActiveFence(&got) {
			t.Fatalf("revocation must keep the fence and leave the node unjudged, got %+v", got.Status.Nodes[0])
		}
		assertNoMutatingRPC(t, cluster)
	})

	t.Run("grant expiry mid-poll cancels and keeps the fence", func(t *testing.T) {
		fc, tu, _, cluster, rec, clk := rebootResumeFixture(t)
		start := clk.Now()
		// The fixture's grant expires 30 minutes after start.
		deadline := start.Add(time.Hour)
		seedDispatched(t, fc, tu, v1alpha1.TalosNodePhaseRebooting, start, &deadline)

		polls := 0
		cluster.bootProofHook = func(_ context.Context, _ string) (NodeBootProof, error) {
			polls++
			if polls > 5 {
				t.Error("polling continued past grant expiry")
			}
			clk.Advance(20 * time.Minute)
			return NodeBootProof{}, errNodeDown
		}

		got := reconcileAndGet(t, fc, rec, tu)
		if got.Status.Phase != v1alpha1.TalosUpgradePhaseCancelled {
			t.Fatalf("expected Cancelled after grant expiry, got %s (%s)", got.Status.Phase, got.Status.Message)
		}
		if !talos.HasActiveFence(&got) {
			t.Fatal("grant expiry must keep the dispatch fence")
		}
		assertNoMutatingRPC(t, cluster)
	})

	t.Run("grant expiry mid-check returning DeadlineExceeded cancels without judging the node", func(t *testing.T) {
		fc, tu, _, cluster, rec, clk := rebootResumeFixture(t)
		start := clk.Now()
		// The fixture's grant expires 30 minutes after start.
		deadline := start.Add(time.Hour)
		seedDispatched(t, fc, tu, v1alpha1.TalosNodePhaseRebooting, start, &deadline)

		cluster.bootProofHook = func(_ context.Context, _ string) (NodeBootProof, error) {
			clk.Advance(31 * time.Minute)
			return NodeBootProof{}, context.DeadlineExceeded
		}

		got := reconcileAndGet(t, fc, rec, tu)
		if got.Status.Phase != v1alpha1.TalosUpgradePhaseCancelled {
			t.Fatalf("expected Cancelled after grant expiry DeadlineExceeded, got %s (%s)", got.Status.Phase, got.Status.Message)
		}
		if got.Status.Nodes[0].Phase != v1alpha1.TalosNodePhaseRebooting || !talos.HasActiveFence(&got) {
			t.Fatalf("grant expiry must keep the fence and leave the node unjudged, got %+v", got.Status.Nodes[0])
		}
		assertNoMutatingRPC(t, cluster)
	})

	t.Run("probe completing after waitDeadline fails closed and keeps the fence", func(t *testing.T) {
		fc, tu, _, cluster, rec, clk := rebootResumeFixture(t)
		start := clk.Now()
		deadline := start.Add(10 * time.Minute)
		seedDispatched(t, fc, tu, v1alpha1.TalosNodePhaseRebooting, start, &deadline)

		var sawWaitBoundedCtx bool
		cluster.bootProofHook = func(ctx context.Context, _ string) (NodeBootProof, error) {
			if ctxDeadline, ok := ctx.Deadline(); ok {
				// Bound must be at most ~10m (waitDeadline), not ~30m (grant expiry).
				if time.Until(ctxDeadline) <= 11*time.Minute {
					sawWaitBoundedCtx = true
				}
			}
			clk.Advance(11 * time.Minute)
			return NodeBootProof{BootID: "boot-2-cp1", Identity: "node-10.0.0.1", HardwareUUID: "uuid-10.0.0.1"}, nil
		}

		got := reconcileAndGet(t, fc, rec, tu)
		if !sawWaitBoundedCtx {
			t.Fatal("expected probe context deadline to be bounded by remaining waitDeadline")
		}
		if got.Status.Phase != v1alpha1.TalosUpgradePhaseFailed {
			t.Fatalf("expected Failed when probe completes after waitDeadline, got %s (%s)", got.Status.Phase, got.Status.Message)
		}
		if got.Status.Nodes[0].Phase != v1alpha1.TalosNodePhaseFailed || !talos.HasActiveFence(&got) {
			t.Fatalf("late probe must fail closed with fence held, got %+v", got.Status.Nodes[0])
		}
		assertNoMutatingRPC(t, cluster)
	})

	t.Run("grant expiry before waitDeadline returning wrapped gRPC DeadlineExceeded cancels after both elapse", func(t *testing.T) {
		fc, tu, _, cluster, rec, clk := rebootResumeFixture(t)
		start := clk.Now()
		// The fixture's grant expires 30 minutes after start; waitDeadline is 5s later.
		deadline := start.Add(30*time.Minute + 5*time.Second)
		seedDispatched(t, fc, tu, v1alpha1.TalosNodePhaseRebooting, start, &deadline)

		cluster.bootProofHook = func(_ context.Context, _ string) (NodeBootProof, error) {
			clk.Advance(31 * time.Minute)
			return NodeBootProof{}, fmt.Errorf("boot proof RPC: %w", status.Error(codes.DeadlineExceeded, "context deadline exceeded"))
		}

		got := reconcileAndGet(t, fc, rec, tu)
		if got.Status.Phase != v1alpha1.TalosUpgradePhaseCancelled {
			t.Fatalf("expected Cancelled when grant expired before waitDeadline, got %s (%s)", got.Status.Phase, got.Status.Message)
		}
		if got.Status.Nodes[0].Phase != v1alpha1.TalosNodePhaseRebooting || !talos.HasActiveFence(&got) {
			t.Fatalf("grant expiry must keep the fence and leave the node unjudged, got %+v", got.Status.Nodes[0])
		}
		assertNoMutatingRPC(t, cluster)
	})

	t.Run("waitDeadline before grant expiry fails closed when both elapse", func(t *testing.T) {
		fc, tu, _, cluster, rec, clk := rebootResumeFixture(t)
		start := clk.Now()
		// waitDeadline is 5s before the 30m grant expiry.
		deadline := start.Add(29*time.Minute + 55*time.Second)
		seedDispatched(t, fc, tu, v1alpha1.TalosNodePhaseRebooting, start, &deadline)

		cluster.bootProofHook = func(_ context.Context, _ string) (NodeBootProof, error) {
			clk.Advance(31 * time.Minute)
			return NodeBootProof{}, fmt.Errorf("boot proof RPC: %w", status.Error(codes.DeadlineExceeded, "context deadline exceeded"))
		}

		got := reconcileAndGet(t, fc, rec, tu)
		if got.Status.Phase != v1alpha1.TalosUpgradePhaseFailed {
			t.Fatalf("expected Failed when waitDeadline expired before grant, got %s (%s)", got.Status.Phase, got.Status.Message)
		}
		if got.Status.Nodes[0].Phase != v1alpha1.TalosNodePhaseFailed || !talos.HasActiveFence(&got) {
			t.Fatalf("waitDeadline expiry must fail closed with fence held, got %+v", got.Status.Nodes[0])
		}
		assertNoMutatingRPC(t, cluster)
	})

	t.Run("healthy probe after grant expiry while waitDeadline is in the future cancels with fence held", func(t *testing.T) {
		fc, tu, _, cluster, rec, clk := rebootResumeFixture(t)
		start := clk.Now()
		// Grant expires at +30m; waitDeadline is still in the future at +40m.
		deadline := start.Add(40 * time.Minute)
		seedDispatched(t, fc, tu, v1alpha1.TalosNodePhaseRebooting, start, &deadline)

		cluster.bootProofHook = func(_ context.Context, _ string) (NodeBootProof, error) {
			clk.Advance(31 * time.Minute)
			return NodeBootProof{BootID: "boot-2-cp1", Identity: "node-10.0.0.1", HardwareUUID: "uuid-10.0.0.1"}, nil
		}

		got := reconcileAndGet(t, fc, rec, tu)
		if got.Status.Phase != v1alpha1.TalosUpgradePhaseCancelled {
			t.Fatalf("expected Cancelled when grant expired before healthy probe returned, got %s (%s)", got.Status.Phase, got.Status.Message)
		}
		if got.Status.Nodes[0].Phase != v1alpha1.TalosNodePhaseRebooting || !talos.HasActiveFence(&got) {
			t.Fatalf("grant expiry on healthy probe must keep the fence and leave the node unjudged, got %+v", got.Status.Nodes[0])
		}
		assertNoMutatingRPC(t, cluster)
	})

	t.Run("healthy probe after opCtx revocation cancels with fence held", func(t *testing.T) {
		fc, tu, _, cluster, rec, clk := rebootResumeFixture(t)
		start := clk.Now()
		deadline := start.Add(40 * time.Minute)
		seedDispatched(t, fc, tu, v1alpha1.TalosNodePhaseRebooting, start, &deadline)

		cluster.bootProofHook = func(_ context.Context, _ string) (NodeBootProof, error) {
			rec.Cancel(tu.UID, tu.Status.AccessRequestUID)
			return NodeBootProof{BootID: "boot-2-cp1", Identity: "node-10.0.0.1", HardwareUUID: "uuid-10.0.0.1"}, nil
		}

		got := reconcileAndGet(t, fc, rec, tu)
		if got.Status.Phase != v1alpha1.TalosUpgradePhaseCancelled {
			t.Fatalf("expected Cancelled when opCtx was revoked before healthy probe returned, got %s (%s)", got.Status.Phase, got.Status.Message)
		}
		if got.Status.Nodes[0].Phase != v1alpha1.TalosNodePhaseRebooting || !talos.HasActiveFence(&got) {
			t.Fatalf("revocation on healthy probe must keep the fence and leave the node unjudged, got %+v", got.Status.Nodes[0])
		}
		assertNoMutatingRPC(t, cluster)
	})

	t.Run("between probes grant expiry before waitDeadline cancels when both elapse before next poll", func(t *testing.T) {
		fc, tu, _, cluster, rec, clk := rebootResumeFixture(t)
		rec.PollInterval = time.Millisecond
		start := clk.Now()
		// Grant expires at +30m; waitDeadline is 5s later.
		deadline := start.Add(30*time.Minute + 5*time.Second)
		seedDispatched(t, fc, tu, v1alpha1.TalosNodePhaseRebooting, start, &deadline)

		hookClient := &resumeHookClient{
			Client: fc,
			onStatusUpdate: func(obj client.Object) {
				if u, ok := obj.(*v1alpha1.TalosUpgrade); ok && len(u.Status.Nodes) > 0 &&
					strings.Contains(u.Status.Nodes[0].Message, "verifying dispatched outcome read-only until") {
					// Simulate the progress status write spanning both cutoffs.
					clk.Advance(20 * time.Second)
				}
			},
		}
		rec.Client = hookClient
		rec.APIReader = hookClient

		cluster.bootProofHook = func(_ context.Context, _ string) (NodeBootProof, error) {
			clk.Advance(29*time.Minute + 50*time.Second)
			return NodeBootProof{}, errNodeDown
		}

		got := reconcileAndGet(t, fc, rec, tu)
		if got.Status.Phase != v1alpha1.TalosUpgradePhaseCancelled {
			t.Fatalf("expected Cancelled when grant expired before waitDeadline between probes, got %s (%s)", got.Status.Phase, got.Status.Message)
		}
		if got.Status.Nodes[0].Phase != v1alpha1.TalosNodePhaseRebooting || !talos.HasActiveFence(&got) {
			t.Fatalf("grant expiry between probes must keep the fence and leave the node unjudged, got %+v", got.Status.Nodes[0])
		}
		assertNoMutatingRPC(t, cluster)
	})

	t.Run("between probes waitDeadline before grant expiry fails closed when reauthorization spans both", func(t *testing.T) {
		fc, tu, _, cluster, rec, clk := rebootResumeFixture(t)
		rec.PollInterval = time.Millisecond
		start := clk.Now()
		// waitDeadline is 5s before the +30m grant expiry.
		deadline := start.Add(29*time.Minute + 55*time.Second)
		seedDispatched(t, fc, tu, v1alpha1.TalosNodePhaseRebooting, start, &deadline)

		var arReads int
		var sawAuthBoundedCtx bool
		hookClient := &resumeHookClient{
			Client: fc,
			onGet: func(ctx context.Context, obj client.Object) {
				if _, ok := obj.(*v1alpha1.AccessRequest); !ok {
					return
				}
				arReads++
				// Read 1: durable-record check. Read 2: top-level Reconcile
				// auth. Read 3: first probe auth. Read 4: second probe
				// reauthorization, spanning both cutoffs.
				if arReads == 4 {
					if d, ok := ctx.Deadline(); ok && time.Until(d) <= 20*time.Second {
						sawAuthBoundedCtx = true
					}
					clk.Advance(20 * time.Second)
				}
			},
		}
		rec.Client = hookClient
		rec.APIReader = hookClient

		cluster.bootProofHook = func(_ context.Context, _ string) (NodeBootProof, error) {
			clk.Advance(29*time.Minute + 50*time.Second)
			return NodeBootProof{}, errNodeDown
		}

		got := reconcileAndGet(t, fc, rec, tu)
		if !sawAuthBoundedCtx {
			t.Fatal("expected reauthorization context deadline to be bounded by remaining cutoff")
		}
		if got.Status.Phase != v1alpha1.TalosUpgradePhaseFailed {
			t.Fatalf("expected Failed when waitDeadline expired before grant during reauthorization, got %s (%s)", got.Status.Phase, got.Status.Message)
		}
		if got.Status.Nodes[0].Phase != v1alpha1.TalosNodePhaseFailed || !talos.HasActiveFence(&got) {
			t.Fatalf("waitDeadline expiry during reauthorization must fail closed with fence held, got %+v", got.Status.Nodes[0])
		}
		assertNoMutatingRPC(t, cluster)
	})

	t.Run("revocation during progress write before waitDeadline cancels without marking node Failed", func(t *testing.T) {
		fc, tu, _, cluster, rec, clk := rebootResumeFixture(t)
		rec.PollInterval = time.Millisecond
		start := clk.Now()
		// waitDeadline is at +10m; grant expires at +30m.
		deadline := start.Add(10 * time.Minute)
		seedDispatched(t, fc, tu, v1alpha1.TalosNodePhaseRebooting, start, &deadline)

		hookClient := &resumeHookClient{
			Client: fc,
			onStatusUpdate: func(obj client.Object) {
				if u, ok := obj.(*v1alpha1.TalosUpgrade); ok && len(u.Status.Nodes) > 0 &&
					strings.Contains(u.Status.Nodes[0].Message, "verifying dispatched outcome read-only until") {
					// Cancel runs before waitDeadline while the progress write is in flight,
					// and the write returns after waitDeadline but before grant expiry.
					rec.Cancel(tu.UID, tu.Status.AccessRequestUID)
					clk.Advance(2 * time.Minute)
				}
			},
		}
		rec.Client = hookClient
		rec.APIReader = hookClient

		cluster.bootProofHook = func(_ context.Context, _ string) (NodeBootProof, error) {
			clk.Advance(9 * time.Minute)
			return NodeBootProof{}, errNodeDown
		}

		got := reconcileAndGet(t, fc, rec, tu)
		if got.Status.Phase != v1alpha1.TalosUpgradePhaseCancelled {
			t.Fatalf("expected Cancelled when revoked during progress write, got %s (%s)", got.Status.Phase, got.Status.Message)
		}
		if got.Status.Nodes[0].Phase != v1alpha1.TalosNodePhaseRebooting || !talos.HasActiveFence(&got) {
			t.Fatalf("revocation during progress write must keep the fence and leave the node unjudged (not Failed), got %+v", got.Status.Nodes[0])
		}
		assertNoMutatingRPC(t, cluster)
	})

	t.Run("provider natural expiry after earlier waitDeadline fails closed when AccessRequestReconciler runs first", func(t *testing.T) {
		fc, tu, ar, arRec, _, cluster, rec, clk := rebootResumeProviderFixture(t, nil)
		baseTime := clk.Now()

		// waitDeadline is at +10m; grant expires at +30m.
		deadline := baseTime.Add(10 * time.Minute)
		seedDispatched(t, fc, tu, v1alpha1.TalosNodePhaseRebooting, baseTime, &deadline)

		// Advance past both cutoffs and let AccessRequestReconciler expire the grant
		// before the TalosUpgrade reconciler runs.
		clk.Advance(35 * time.Minute)
		if _, err := arRec.Reconcile(context.Background(), ctrl.Request{NamespacedName: client.ObjectKeyFromObject(ar)}); err != nil {
			t.Fatalf("AccessRequestReconciler.Reconcile: %v", err)
		}
		var gotAR v1alpha1.AccessRequest
		if err := fc.Get(context.Background(), client.ObjectKeyFromObject(ar), &gotAR); err != nil {
			t.Fatal(err)
		}
		if gotAR.Status.Phase != v1alpha1.PhaseExpired {
			t.Fatalf("expected AccessRequest Expired, got %s", gotAR.Status.Phase)
		}

		// TalosUpgrade reconciler owns the cutoff decision and must report Failed.
		got := reconcileAndGet(t, fc, rec, tu)
		if got.Status.Phase != v1alpha1.TalosUpgradePhaseFailed {
			t.Fatalf("expected Failed when waitDeadline elapsed before natural grant expiry, got %s (%s)", got.Status.Phase, got.Status.Message)
		}
		if got.Status.Nodes[0].Phase != v1alpha1.TalosNodePhaseFailed || !talos.HasActiveFence(&got) {
			t.Fatalf("expected node Failed with fence held, got %+v", got.Status.Nodes[0])
		}
		assertNoMutatingRPC(t, cluster)
	})

	t.Run("provider natural expiry during delayed resume loop after earlier waitDeadline fails closed", func(t *testing.T) {
		fc, tu, ar, arRec, _, cluster, rec, clk := rebootResumeProviderFixture(t, nil)
		baseTime := clk.Now()
		rec.PollInterval = time.Millisecond

		// waitDeadline is at +10m; grant expires at +30m.
		deadline := baseTime.Add(10 * time.Minute)
		seedDispatched(t, fc, tu, v1alpha1.TalosNodePhaseRebooting, baseTime, &deadline)

		// First probe fails at +9m; while the progress write is in flight, time
		// advances past both cutoffs and AccessRequestReconciler expires the grant.
		hookClient := &resumeHookClient{
			Client: fc,
			onStatusUpdate: func(obj client.Object) {
				if u, ok := obj.(*v1alpha1.TalosUpgrade); ok && len(u.Status.Nodes) > 0 &&
					strings.Contains(u.Status.Nodes[0].Message, "verifying dispatched outcome read-only until") {
					clk.Advance(25 * time.Minute)
					if _, err := arRec.Reconcile(context.Background(), ctrl.Request{NamespacedName: client.ObjectKeyFromObject(ar)}); err != nil {
						t.Errorf("AccessRequestReconciler.Reconcile: %v", err)
					}
				}
			},
		}
		rec.Client = hookClient
		rec.APIReader = hookClient

		cluster.bootProofHook = func(_ context.Context, _ string) (NodeBootProof, error) {
			clk.Advance(9 * time.Minute)
			return NodeBootProof{}, errNodeDown
		}

		got := reconcileAndGet(t, fc, rec, tu)
		if got.Status.Phase != v1alpha1.TalosUpgradePhaseFailed {
			t.Fatalf("expected Failed when natural expiry ran after earlier waitDeadline during resume loop, got %s (%s)", got.Status.Phase, got.Status.Message)
		}
		if got.Status.Nodes[0].Phase != v1alpha1.TalosNodePhaseFailed || !talos.HasActiveFence(&got) {
			t.Fatalf("expected node Failed with fence held, got %+v", got.Status.Nodes[0])
		}
		assertNoMutatingRPC(t, cluster)
	})

	t.Run("provider natural expiry before waitDeadline cancels with fence held and node unjudged", func(t *testing.T) {
		fc, tu, ar, arRec, _, cluster, rec, clk := rebootResumeProviderFixture(t, nil)
		baseTime := clk.Now()

		// Grant expires at +30m; waitDeadline is later at +40m.
		deadline := baseTime.Add(40 * time.Minute)
		seedDispatched(t, fc, tu, v1alpha1.TalosNodePhaseRebooting, baseTime, &deadline)

		clk.Advance(35 * time.Minute)
		if _, err := arRec.Reconcile(context.Background(), ctrl.Request{NamespacedName: client.ObjectKeyFromObject(ar)}); err != nil {
			t.Fatalf("AccessRequestReconciler.Reconcile: %v", err)
		}

		got := reconcileAndGet(t, fc, rec, tu)
		if got.Status.Phase != v1alpha1.TalosUpgradePhaseCancelled {
			t.Fatalf("expected Cancelled when natural grant expiry preceded waitDeadline, got %s (%s)", got.Status.Phase, got.Status.Message)
		}
		if got.Status.Nodes[0].Phase != v1alpha1.TalosNodePhaseRebooting || !talos.HasActiveFence(&got) {
			t.Fatalf("expected node unjudged with fence held, got %+v", got.Status.Nodes[0])
		}
		assertNoMutatingRPC(t, cluster)
	})

	t.Run("explicit release still cancels immediately via provider Revoke even with pending resume verification", func(t *testing.T) {
		var cancelCalls int
		fc, tu, ar, arRec, _, cluster, _, clk := rebootResumeProviderFixture(t, func(rec *Reconciler, upgradeUID, arUID types.UID) {
			cancelCalls++
			rec.Cancel(upgradeUID, arUID)
		})
		baseTime := clk.Now()

		deadline := baseTime.Add(10 * time.Minute)
		seedDispatched(t, fc, tu, v1alpha1.TalosNodePhaseRebooting, baseTime, &deadline)

		ar.Spec.Released = true
		if err := fc.Update(context.Background(), ar); err != nil {
			t.Fatal(err)
		}
		if _, err := arRec.Reconcile(context.Background(), ctrl.Request{NamespacedName: client.ObjectKeyFromObject(ar)}); err != nil {
			t.Fatalf("AccessRequestReconciler.Reconcile: %v", err)
		}
		if cancelCalls != 1 {
			t.Fatalf("expected immediate OnRevokeUpgrade on explicit release, got %d calls", cancelCalls)
		}
		var got v1alpha1.TalosUpgrade
		if err := fc.Get(context.Background(), client.ObjectKeyFromObject(tu), &got); err != nil {
			t.Fatal(err)
		}
		if got.Status.Phase != v1alpha1.TalosUpgradePhaseCancelled {
			t.Fatalf("expected Cancelled on explicit release, got %s (%s)", got.Status.Phase, got.Status.Message)
		}
		if got.Status.Nodes[0].Phase != v1alpha1.TalosNodePhaseRebooting || !talos.HasActiveFence(&got) {
			t.Fatalf("expected node unjudged with fence held on explicit release, got %+v", got.Status.Nodes[0])
		}
		assertNoMutatingRPC(t, cluster)
	})

	t.Run("classifyDeadlineErr recognizes wrapped gRPC codes.DeadlineExceeded after grant expiry", func(t *testing.T) {
		now := time.Date(2026, 12, 12, 12, 30, 0, 0, time.UTC)
		rec := &Reconciler{Clock: func() time.Time { return now }}
		u := &v1alpha1.TalosUpgrade{}
		wrapped := fmt.Errorf("boot proof RPC: %w", status.Error(codes.DeadlineExceeded, "context deadline exceeded"))
		if got := rec.classifyDeadlineErr(u, now, wrapped); !errors.Is(got, errRequestCancelled) {
			t.Fatalf("expected errRequestCancelled after grant expiry, got %v", got)
		}
		if got := rec.classifyDeadlineErr(u, now.Add(time.Minute), wrapped); errors.Is(got, errRequestCancelled) {
			t.Fatalf("did not expect errRequestCancelled before grant expiry, got %v", got)
		}
	})

	t.Run("zero WaitDeadline falls back to DispatchedAt plus NodeWaitTimeout", func(t *testing.T) {
		rec := &Reconciler{NodeWaitTimeout: 5 * time.Minute}
		dispatched := metav1.NewTime(time.Date(2026, 12, 12, 12, 0, 0, 0, time.UTC))
		zero := metav1.Time{}
		got := rec.resumeWaitDeadline(&v1alpha1.TalosUpgradeNodeStatus{
			DispatchedAt: &dispatched,
			WaitDeadline: &zero,
		})
		want := dispatched.Add(5 * time.Minute)
		if !got.Equal(want) {
			t.Fatalf("resumeWaitDeadline(zero) = %s, want %s", got.UTC(), want.UTC())
		}
	})

	t.Run("UpgradeOS resume in Upgrading waits for the target version", func(t *testing.T) {
		fc, tu, _, _, _, cluster, rec, baseTime := setupFixture(t, fixtureOpts{
			operation: v1alpha1.TalosOperationUpgradeOS,
			nodes:     []string{"cp-1"},
			upgradeOS: &v1alpha1.TalosUpgradeOSSpec{Image: "factory.talos.dev/installer/abc:v1.12.0"},
			grantCfg: map[string]any{
				"mode":                "controller",
				"operation":           "UpgradeOS",
				"endpoints":           map[string]string{"cp-1": "10.0.0.1:50000"},
				"allowedImagePattern": `^factory\.talos\.dev/installer/abc:v1\.[0-9]+\.[0-9]+$`,
				"maxMinorStep":        1,
			},
		})
		clk := &steppingClock{now: baseTime}
		rec.Clock = clk.Now
		deadline := baseTime.Add(10 * time.Minute)
		seedDispatched(t, fc, tu, v1alpha1.TalosNodePhaseUpgrading, baseTime, &deadline)

		var mu sync.Mutex
		polls := 0
		cluster.bootProofHook = func(_ context.Context, _ string) (NodeBootProof, error) {
			mu.Lock()
			defer mu.Unlock()
			polls++
			clk.Advance(30 * time.Second)
			if polls < 3 {
				return NodeBootProof{}, errNodeDown
			}
			return NodeBootProof{BootID: "boot-2-cp1", Identity: "node-10.0.0.1", HardwareUUID: "uuid-10.0.0.1"}, nil
		}
		versionReads := 0
		cluster.nodeVersionHook = func(_ context.Context, _ string) (string, error) {
			mu.Lock()
			defer mu.Unlock()
			versionReads++
			// Booted, but the first read still reports the old version.
			if versionReads == 1 {
				return "v1.11.5", nil
			}
			return "v1.12.0", nil
		}

		got := reconcileAndGet(t, fc, rec, tu)
		if got.Status.Phase != v1alpha1.TalosUpgradePhaseSucceeded {
			t.Fatalf("expected Succeeded at the target version, got %s (%s)", got.Status.Phase, got.Status.Message)
		}
		if polls != 4 || versionReads != 2 {
			t.Fatalf("expected 4 boot proof polls and 2 version reads, got %d and %d", polls, versionReads)
		}
		assertNoMutatingRPC(t, cluster)
	})
}

func TestDispatchPersistsWaitDeadline(t *testing.T) {
	fc, tu, _, cluster, rec, clk := rebootResumeFixture(t)
	rec.NodeWaitTimeout = 7 * time.Minute

	got := reconcileAndGet(t, fc, rec, tu)
	if got.Status.Phase != v1alpha1.TalosUpgradePhaseSucceeded {
		t.Fatalf("expected Succeeded, got %s (%s)", got.Status.Phase, got.Status.Message)
	}
	n := got.Status.Nodes[0]
	if n.DispatchedAt == nil || n.WaitDeadline == nil {
		t.Fatalf("expected dispatchedAt and waitDeadline, got %+v", n)
	}
	if want := clk.Now().Truncate(time.Second).Add(7 * time.Minute); !n.WaitDeadline.Time.Equal(want) || !n.WaitDeadline.Time.Equal(n.DispatchedAt.Add(7*time.Minute)) {
		t.Fatalf("waitDeadline = %s, want dispatchedAt %s + 7m", n.WaitDeadline.UTC(), n.DispatchedAt.UTC())
	}
	if !slices.Equal(cluster.events, []string{"reboot:10.0.0.1:50000:default"}) {
		t.Fatalf("expected exactly one reboot, got %v", cluster.events)
	}
}

func nmResumeProviderFixture(
	t *testing.T,
	action v1alpha1.TalosNodeMaintenanceAction,
	onRevoke func(rec *Reconciler, upgradeUID, arUID types.UID),
) (*nmEnv, *v1alpha1.AccessRequest, *controller.AccessRequestReconciler) {
	t.Helper()
	e := newNMEnv(t, nmOpts{action: action})
	if err := rbacv1.AddToScheme(e.fc.Scheme()); err != nil {
		t.Fatal(err)
	}
	var ar v1alpha1.AccessRequest
	if err := e.fc.Get(context.Background(), client.ObjectKey{Namespace: e.tu.Namespace, Name: e.tu.Status.AccessRequestName}, &ar); err != nil {
		t.Fatal(err)
	}
	revokeHook := e.rec.Cancel
	if onRevoke != nil {
		revokeHook = func(upgradeUID, arUID types.UID) {
			onRevoke(e.rec, upgradeUID, arUID)
		}
	}
	tp := &talos.Provider{
		Client:                e.fc,
		APIReader:             e.fc,
		Clock:                 e.clock,
		OnRevokeUpgrade:       revokeHook,
		OnCancelActiveUpgrade: e.rec.CancelActiveOnly,
	}
	arRec := &controller.AccessRequestReconciler{
		Client:    e.fc,
		APIReader: e.fc,
		Providers: []provider.Provider{tp},
		Clock:     e.clock,
	}
	e.rec.GrantVerifier = arRec
	e.rec.TalosProvider = tp
	return e, &ar, arRec
}

func seedNMAmbiguousDispatch(e *nmEnv, nodePhase v1alpha1.TalosUpgradeNodePhase, dispatchedAt, waitDeadline time.Time) {
	e.t.Helper()
	e.seed(v1alpha1.TalosNodeMaintenanceStepDispatch, true, func(u *v1alpha1.TalosUpgrade) {
		at := metav1.NewTime(dispatchedAt)
		dl := metav1.NewTime(waitDeadline)
		u.Status.Nodes[0].Phase = nodePhase
		u.Status.Nodes[0].DispatchedAt = &at
		u.Status.Nodes[0].WaitDeadline = &dl
	})
}

func TestNodeMaintenanceResumeCutoff(t *testing.T) {
	t.Run("outage past both cutoffs fails closed when waitDeadline precedes grant expiry", func(t *testing.T) {
		for _, tc := range []struct {
			name      string
			action    v1alpha1.TalosNodeMaintenanceAction
			nodePhase v1alpha1.TalosUpgradeNodePhase
		}{
			{"Reboot", v1alpha1.TalosNodeMaintenanceReboot, v1alpha1.TalosNodePhaseRebooting},
			{"UpgradeOS", v1alpha1.TalosNodeMaintenanceUpgradeOS, v1alpha1.TalosNodePhaseUpgrading},
		} {
			t.Run(tc.name, func(t *testing.T) {
				var cancelCalls int
				e, ar, arRec := nmResumeProviderFixture(t, tc.action, func(rec *Reconciler, upgradeUID, arUID types.UID) {
					cancelCalls++
					rec.Cancel(upgradeUID, arUID)
				})
				baseTime := e.clock()
				// waitDeadline at +10m; grant expires at +30m.
				seedNMAmbiguousDispatch(e, tc.nodePhase, baseTime, baseTime.Add(10*time.Minute))

				// Controller outage past both cutoffs; AccessRequest expires first.
				e.advance(35 * time.Minute)
				if _, err := arRec.Reconcile(context.Background(), ctrl.Request{NamespacedName: client.ObjectKeyFromObject(ar)}); err != nil {
					t.Fatalf("AccessRequestReconciler.Reconcile: %v", err)
				}
				if cancelCalls != 0 {
					t.Fatalf("expected natural expiry to defer to reconciler without OnRevokeUpgrade, got %d calls", cancelCalls)
				}
				var gotAR v1alpha1.AccessRequest
				if err := e.fc.Get(context.Background(), client.ObjectKeyFromObject(ar), &gotAR); err != nil {
					t.Fatal(err)
				}
				if gotAR.Status.Phase != v1alpha1.PhaseExpired {
					t.Fatalf("expected AccessRequest Expired, got %s", gotAR.Status.Phase)
				}

				e.reconcile()
				got := e.get()
				if got.Status.Phase != v1alpha1.TalosUpgradePhaseFailed {
					t.Fatalf("expected Failed when waitDeadline elapsed before grant expiry, got %s (%s)", got.Status.Phase, got.Status.Message)
				}
				if got.Status.Nodes[0].Phase != v1alpha1.TalosNodePhaseFailed || !talos.HasActiveFence(got) {
					t.Fatalf("expected node Failed with fence held, got %+v", got.Status.Nodes[0])
				}
				if !strings.Contains(got.Status.Message, "ClearFence") {
					t.Fatalf("expected recovery guidance in terminal message, got %q", got.Status.Message)
				}
				if !e.node("cp-1").Spec.Unschedulable {
					t.Fatal("uncordoned an unverified node")
				}
				assertNoMutatingRPC(t, e.cluster)
			})
		}
	})

	t.Run("outage past both cutoffs cancels when grant expiry precedes waitDeadline", func(t *testing.T) {
		var cancelCalls int
		e, ar, arRec := nmResumeProviderFixture(t, v1alpha1.TalosNodeMaintenanceReboot, func(rec *Reconciler, upgradeUID, arUID types.UID) {
			cancelCalls++
			rec.Cancel(upgradeUID, arUID)
		})
		baseTime := e.clock()
		// Grant expires at +30m; waitDeadline is later at +40m.
		seedNMAmbiguousDispatch(e, v1alpha1.TalosNodePhaseRebooting, baseTime, baseTime.Add(40*time.Minute))

		e.advance(45 * time.Minute)
		if _, err := arRec.Reconcile(context.Background(), ctrl.Request{NamespacedName: client.ObjectKeyFromObject(ar)}); err != nil {
			t.Fatalf("AccessRequestReconciler.Reconcile: %v", err)
		}
		if cancelCalls != 0 {
			t.Fatalf("expected natural expiry to defer to reconciler without OnRevokeUpgrade, got %d calls", cancelCalls)
		}

		e.reconcile()
		got := e.get()
		if got.Status.Phase != v1alpha1.TalosUpgradePhaseCancelled {
			t.Fatalf("expected Cancelled when grant expiry preceded waitDeadline, got %s (%s)", got.Status.Phase, got.Status.Message)
		}
		if got.Status.Nodes[0].Phase != v1alpha1.TalosNodePhaseRebooting || !talos.HasActiveFence(got) {
			t.Fatalf("expected node unjudged with fence held, got %+v", got.Status.Nodes[0])
		}
		if !e.node("cp-1").Spec.Unschedulable {
			t.Fatal("uncordoned an unverified node")
		}
		assertNoMutatingRPC(t, e.cluster)
	})

	t.Run("natural expiry during delayed resume fails closed when waitDeadline precedes grant expiry", func(t *testing.T) {
		var cancelCalls int
		e, ar, arRec := nmResumeProviderFixture(t, v1alpha1.TalosNodeMaintenanceReboot, func(rec *Reconciler, upgradeUID, arUID types.UID) {
			cancelCalls++
			rec.Cancel(upgradeUID, arUID)
		})
		baseTime := e.clock()
		e.rec.PollInterval = time.Millisecond
		// waitDeadline at +10m; grant expires at +30m.
		seedNMAmbiguousDispatch(e, v1alpha1.TalosNodePhaseRebooting, baseTime, baseTime.Add(10*time.Minute))

		hookClient := &resumeHookClient{
			Client: e.fc,
			onStatusUpdate: func(obj client.Object) {
				if u, ok := obj.(*v1alpha1.TalosUpgrade); ok && len(u.Status.Nodes) > 0 &&
					strings.Contains(u.Status.Nodes[0].Message, "verifying dispatched outcome read-only until") {
					e.advance(25 * time.Minute)
					if _, err := arRec.Reconcile(context.Background(), ctrl.Request{NamespacedName: client.ObjectKeyFromObject(ar)}); err != nil {
						t.Errorf("AccessRequestReconciler.Reconcile: %v", err)
					}
				}
			},
		}
		e.rec.Client = hookClient
		e.rec.APIReader = hookClient

		e.cluster.bootProofHook = func(_ context.Context, _ string) (NodeBootProof, error) {
			e.advance(9 * time.Minute)
			return NodeBootProof{}, errNodeDown
		}

		e.reconcile()
		if cancelCalls != 0 {
			t.Fatalf("expected natural expiry during resume to defer without OnRevokeUpgrade, got %d calls", cancelCalls)
		}
		got := e.get()
		if got.Status.Phase != v1alpha1.TalosUpgradePhaseFailed {
			t.Fatalf("expected Failed when natural expiry ran after earlier waitDeadline during resume, got %s (%s)", got.Status.Phase, got.Status.Message)
		}
		if got.Status.Nodes[0].Phase != v1alpha1.TalosNodePhaseFailed || !talos.HasActiveFence(got) {
			t.Fatalf("expected node Failed with fence held, got %+v", got.Status.Nodes[0])
		}
		if !e.node("cp-1").Spec.Unschedulable {
			t.Fatal("uncordoned an unverified node")
		}
		assertNoMutatingRPC(t, e.cluster)
	})

	t.Run("natural expiry during delayed resume cancels when grant expiry precedes waitDeadline", func(t *testing.T) {
		var cancelCalls int
		e, ar, arRec := nmResumeProviderFixture(t, v1alpha1.TalosNodeMaintenanceReboot, func(rec *Reconciler, upgradeUID, arUID types.UID) {
			cancelCalls++
			rec.Cancel(upgradeUID, arUID)
		})
		baseTime := e.clock()
		e.rec.PollInterval = time.Millisecond
		// Grant expires at +30m; waitDeadline is later at +40m.
		seedNMAmbiguousDispatch(e, v1alpha1.TalosNodePhaseRebooting, baseTime, baseTime.Add(40*time.Minute))

		hookClient := &resumeHookClient{
			Client: e.fc,
			onStatusUpdate: func(obj client.Object) {
				if u, ok := obj.(*v1alpha1.TalosUpgrade); ok && len(u.Status.Nodes) > 0 &&
					strings.Contains(u.Status.Nodes[0].Message, "verifying dispatched outcome read-only until") {
					e.advance(25 * time.Minute)
					if _, err := arRec.Reconcile(context.Background(), ctrl.Request{NamespacedName: client.ObjectKeyFromObject(ar)}); err != nil {
						t.Errorf("AccessRequestReconciler.Reconcile: %v", err)
					}
				}
			},
		}
		e.rec.Client = hookClient
		e.rec.APIReader = hookClient

		e.cluster.bootProofHook = func(_ context.Context, _ string) (NodeBootProof, error) {
			e.advance(9 * time.Minute)
			return NodeBootProof{}, errNodeDown
		}

		e.reconcile()
		if cancelCalls != 0 {
			t.Fatalf("expected natural expiry during resume to defer without OnRevokeUpgrade, got %d calls", cancelCalls)
		}
		got := e.get()
		if got.Status.Phase != v1alpha1.TalosUpgradePhaseCancelled {
			t.Fatalf("expected Cancelled when natural grant expiry preceded waitDeadline during resume, got %s (%s)", got.Status.Phase, got.Status.Message)
		}
		if got.Status.Nodes[0].Phase != v1alpha1.TalosNodePhaseRebooting || !talos.HasActiveFence(got) {
			t.Fatalf("expected node unjudged with fence held, got %+v", got.Status.Nodes[0])
		}
		if !e.node("cp-1").Spec.Unschedulable {
			t.Fatal("uncordoned an unverified node")
		}
		assertNoMutatingRPC(t, e.cluster)
	})

	t.Run("explicit release cancels immediately even with pending ambiguous dispatch", func(t *testing.T) {
		var cancelCalls int
		e, ar, arRec := nmResumeProviderFixture(t, v1alpha1.TalosNodeMaintenanceReboot, func(rec *Reconciler, upgradeUID, arUID types.UID) {
			cancelCalls++
			rec.Cancel(upgradeUID, arUID)
		})
		baseTime := e.clock()
		// waitDeadline at +10m; grant expires at +30m.
		seedNMAmbiguousDispatch(e, v1alpha1.TalosNodePhaseRebooting, baseTime, baseTime.Add(10*time.Minute))

		ar.Spec.Released = true
		if err := e.fc.Update(context.Background(), ar); err != nil {
			t.Fatal(err)
		}
		if _, err := arRec.Reconcile(context.Background(), ctrl.Request{NamespacedName: client.ObjectKeyFromObject(ar)}); err != nil {
			t.Fatalf("AccessRequestReconciler.Reconcile: %v", err)
		}
		if cancelCalls != 1 {
			t.Fatalf("expected immediate OnRevokeUpgrade on explicit release, got %d calls", cancelCalls)
		}

		e.reconcile()
		got := e.get()
		if got.Status.Phase != v1alpha1.TalosUpgradePhaseCancelled {
			t.Fatalf("expected Cancelled on explicit release, got %s (%s)", got.Status.Phase, got.Status.Message)
		}
		if got.Status.Nodes[0].Phase != v1alpha1.TalosNodePhaseRebooting || !talos.HasActiveFence(got) {
			t.Fatalf("expected node unjudged with fence held on explicit release, got %+v", got.Status.Nodes[0])
		}
		if !e.node("cp-1").Spec.Unschedulable {
			t.Fatal("uncordoned an unverified node")
		}
		assertNoMutatingRPC(t, e.cluster)
	})
}
