package upgrade

import (
	"context"
	"errors"
	"slices"
	"testing"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	admissionv1 "k8s.io/api/admissionregistration/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/controller/controllerutil"

	"github.com/axolotlcloud/jita/api/v1alpha1"
	"github.com/axolotlcloud/jita/pkg/provider/talos"
)

func rebootFixture(t *testing.T) (client.Client, *v1alpha1.TalosUpgrade, *v1alpha1.AccessRequest, *fakeTalosCluster, *Reconciler) {
	t.Helper()
	fc, tu, ar, _, _, cluster, rec, _ := setupFixture(t, fixtureOpts{
		operation: v1alpha1.TalosOperationReboot,
		nodes:     []string{"cp-1"},
		reboot:    &v1alpha1.TalosRebootSpec{Mode: v1alpha1.TalosRebootModeDefault},
		grantCfg: map[string]any{
			"mode":      "controller",
			"operation": "Reboot",
			"endpoints": map[string]string{"cp-1": "10.0.0.1:50000"},
		},
	})
	return fc, tu, ar, cluster, rec
}

func getTU(t *testing.T, fc client.Client, tu *v1alpha1.TalosUpgrade) *v1alpha1.TalosUpgrade {
	t.Helper()
	var got v1alpha1.TalosUpgrade
	if err := fc.Get(context.Background(), client.ObjectKeyFromObject(tu), &got); err != nil {
		t.Fatal(err)
	}
	return &got
}

// waitForReadyHook fails boot proof reads while the node is "rebooting" and
// calls onWait on the first such read, which happens only after the Reboot RPC
// was sent and the node reached WaitingForReady.
func waitForReadyHook(cluster *fakeTalosCluster, onWait func()) {
	reads := 0
	cluster.bootProofHook = func(ctx context.Context, _ string) (NodeBootProof, error) {
		reads++
		if reads == 1 {
			// Pre-flight proof before dispatch.
			return NodeBootProof{BootID: "boot-1-cp1", Identity: "node-10.0.0.1", HardwareUUID: "uuid-10.0.0.1"}, nil
		}
		if reads == 2 {
			onWait()
		}
		<-ctx.Done()
		return NodeBootProof{}, ctx.Err()
	}
}

func TestShutdownNeverTerminalizes(t *testing.T) {
	t.Run("parent ctx cancelled while waiting leaves Running, the fence, and the finalizer; next leader resumes", func(t *testing.T) {
		fc, tu, _, cluster, rec := rebootFixture(t)
		ctx, stop := context.WithCancel(context.Background())
		waitForReadyHook(cluster, stop)

		res, err := rec.Reconcile(ctx, ctrl.Request{NamespacedName: client.ObjectKeyFromObject(tu)})
		if err != nil || res.RequeueAfter != 0 {
			t.Fatalf("shutdown must return quietly, got %+v, %v", res, err)
		}
		got := getTU(t, fc, tu)
		if got.Status.Phase != v1alpha1.TalosUpgradePhaseRunning {
			t.Fatalf("shutdown must not terminalize, got %s (%s)", got.Status.Phase, got.Status.Message)
		}
		if got.Status.Nodes[0].Phase != v1alpha1.TalosNodePhaseWaitingForReady || got.Status.Nodes[0].DispatchedAt == nil {
			t.Fatalf("expected the dispatched node to stay WaitingForReady, got %+v", got.Status.Nodes[0])
		}
		if !controllerutil.ContainsFinalizer(got, TalosUpgradeFinalizer) {
			t.Fatal("shutdown must not remove the fence finalizer")
		}

		// The next leader resumes the wait and never replays the RPC.
		cluster.bootProofHook = func(context.Context, string) (NodeBootProof, error) {
			return NodeBootProof{BootID: "boot-2-cp1", Identity: "node-10.0.0.1", HardwareUUID: "uuid-10.0.0.1"}, nil
		}
		if _, err := rec.Reconcile(context.Background(), ctrl.Request{NamespacedName: client.ObjectKeyFromObject(tu)}); err != nil {
			t.Fatalf("resume Reconcile: %v", err)
		}
		got = getTU(t, fc, tu)
		if got.Status.Phase != v1alpha1.TalosUpgradePhaseSucceeded {
			t.Fatalf("expected the next leader to finish the run, got %s (%s)", got.Status.Phase, got.Status.Message)
		}
		if !slices.Equal(cluster.events, []string{"reboot:10.0.0.1:50000:default"}) {
			t.Fatalf("expected exactly one Reboot RPC across both leaders, got %v", cluster.events)
		}
	})

	t.Run("parent ctx cancelled during pre-flight leaves Running and the finalizer", func(t *testing.T) {
		fc, tu, _, cluster, rec := rebootFixture(t)
		ctx, stop := context.WithCancel(context.Background())
		cluster.etcdHealthHook = func(hctx context.Context, _ []string) (EtcdHealth, error) {
			stop()
			<-hctx.Done()
			return EtcdHealth{}, hctx.Err()
		}

		res, err := rec.Reconcile(ctx, ctrl.Request{NamespacedName: client.ObjectKeyFromObject(tu)})
		if err != nil || res.RequeueAfter != 0 {
			t.Fatalf("shutdown must return quietly, got %+v, %v", res, err)
		}
		got := getTU(t, fc, tu)
		if got.Status.Phase != v1alpha1.TalosUpgradePhaseRunning || got.Status.Nodes[0].Phase != v1alpha1.TalosNodePhasePreFlight {
			t.Fatalf("shutdown must not end the run or fail the node, got %s / %+v", got.Status.Phase, got.Status.Nodes[0])
		}
		if !controllerutil.ContainsFinalizer(got, TalosUpgradeFinalizer) {
			t.Fatal("shutdown must not remove the finalizer")
		}
		if len(cluster.events) != 0 {
			t.Fatalf("no RPC may be sent, got %v", cluster.events)
		}
	})

	t.Run("parent ctx cancelled during pre-flight with gRPC codes.Canceled leaves node phase unchanged", func(t *testing.T) {
		fc, tu, _, cluster, rec := rebootFixture(t)
		ctx, stop := context.WithCancel(context.Background())
		cluster.etcdHealthHook = func(hctx context.Context, _ []string) (EtcdHealth, error) {
			stop()
			<-hctx.Done()
			return EtcdHealth{}, status.Error(codes.Canceled, "context canceled")
		}

		res, err := rec.Reconcile(ctx, ctrl.Request{NamespacedName: client.ObjectKeyFromObject(tu)})
		if err != nil || res.RequeueAfter != 0 {
			t.Fatalf("shutdown must return quietly, got %+v, %v", res, err)
		}
		got := getTU(t, fc, tu)
		if got.Status.Phase != v1alpha1.TalosUpgradePhaseRunning || got.Status.Nodes[0].Phase != v1alpha1.TalosNodePhasePreFlight {
			t.Fatalf("shutdown with gRPC codes.Canceled must not fail the node, got %s / %+v", got.Status.Phase, got.Status.Nodes[0])
		}
		if !controllerutil.ContainsFinalizer(got, TalosUpgradeFinalizer) {
			t.Fatal("shutdown must not remove the finalizer")
		}
	})

	t.Run("finishTerminal with an ended ctx writes nothing for Failed, Cancelled, or Succeeded", func(t *testing.T) {
		for _, phase := range []v1alpha1.TalosUpgradePhase{
			v1alpha1.TalosUpgradePhaseFailed,
			v1alpha1.TalosUpgradePhaseCancelled,
			v1alpha1.TalosUpgradePhaseSucceeded,
		} {
			fc, tu, _, _, rec := rebootFixture(t)
			live := getTU(t, fc, tu)
			controllerutil.AddFinalizer(live, TalosUpgradeFinalizer)
			if err := fc.Update(context.Background(), live); err != nil {
				t.Fatal(err)
			}
			live.Status.Phase = v1alpha1.TalosUpgradePhaseRunning
			if err := fc.Status().Update(context.Background(), live); err != nil {
				t.Fatal(err)
			}
			rv := live.ResourceVersion

			ctx, stop := context.WithCancel(context.Background())
			stop()
			if err := rec.finishTerminal(ctx, live.DeepCopy(), phase, "should not be written"); !errors.Is(err, errControllerStopping) {
				t.Fatalf("%s: expected errControllerStopping, got %v", phase, err)
			}
			got := getTU(t, fc, tu)
			if got.ResourceVersion != rv || got.Status.Phase != v1alpha1.TalosUpgradePhaseRunning || !controllerutil.ContainsFinalizer(got, TalosUpgradeFinalizer) {
				t.Fatalf("%s: object changed on shutdown: rv %s->%s, phase %s, finalizers %v", phase, rv, got.ResourceVersion, got.Status.Phase, got.Finalizers)
			}
		}
	})

	t.Run("terminal cleanup and deleting paths do nothing under an ended ctx", func(t *testing.T) {
		// Terminal object with finalizer still attached.
		fc, tu, _, _, rec := rebootFixture(t)
		live := getTU(t, fc, tu)
		controllerutil.AddFinalizer(live, TalosUpgradeFinalizer)
		if err := fc.Update(context.Background(), live); err != nil {
			t.Fatal(err)
		}
		live.Status.Phase = v1alpha1.TalosUpgradePhaseSucceeded
		if err := fc.Status().Update(context.Background(), live); err != nil {
			t.Fatal(err)
		}
		rv := live.ResourceVersion

		ctx, stop := context.WithCancel(context.Background())
		stop()
		if _, err := rec.reconcileWrite(ctx, live.DeepCopy()); !errors.Is(err, errControllerStopping) {
			t.Fatalf("terminal cleanup: expected errControllerStopping, got %v", err)
		}
		got := getTU(t, fc, tu)
		if got.ResourceVersion != rv || !controllerutil.ContainsFinalizer(got, TalosUpgradeFinalizer) {
			t.Fatalf("terminal cleanup changed object on shutdown: rv %s->%s, finalizers %v", rv, got.ResourceVersion, got.Finalizers)
		}

		// Deleting unfenced object with finalizer.
		fc2, tu2, _, _, rec2 := rebootFixture(t)
		live2 := getTU(t, fc2, tu2)
		controllerutil.AddFinalizer(live2, TalosUpgradeFinalizer)
		if err := fc2.Update(context.Background(), live2); err != nil {
			t.Fatal(err)
		}
		if err := fc2.Delete(context.Background(), live2); err != nil {
			t.Fatal(err)
		}
		live2 = getTU(t, fc2, tu2)
		rv2 := live2.ResourceVersion
		if _, err := rec2.reconcileDeleting(ctx, live2.DeepCopy()); !errors.Is(err, errControllerStopping) {
			t.Fatalf("reconcileDeleting: expected errControllerStopping, got %v", err)
		}
		got2 := getTU(t, fc2, tu2)
		if got2.ResourceVersion != rv2 || !controllerutil.ContainsFinalizer(got2, TalosUpgradeFinalizer) {
			t.Fatalf("reconcileDeleting changed object on shutdown: rv %s->%s, finalizers %v", rv2, got2.ResourceVersion, got2.Finalizers)
		}

		// Deleting fenced Running object: markDeletingTerminal must not write Cancelled.
		fc3, tu3, _, _, rec3 := rebootFixture(t)
		live3 := getTU(t, fc3, tu3)
		controllerutil.AddFinalizer(live3, TalosUpgradeFinalizer)
		if err := fc3.Update(context.Background(), live3); err != nil {
			t.Fatal(err)
		}
		dispatched := metav1.NewTime(rec3.now())
		live3.Status.Phase = v1alpha1.TalosUpgradePhaseRunning
		live3.Status.Nodes = []v1alpha1.TalosUpgradeNodeStatus{{
			Name:         "cp-1",
			Endpoint:     "10.0.0.1:50000",
			Phase:        v1alpha1.TalosNodePhaseRebooting,
			DispatchedAt: &dispatched,
		}}
		if err := fc3.Status().Update(context.Background(), live3); err != nil {
			t.Fatal(err)
		}
		if err := fc3.Delete(context.Background(), live3); err != nil {
			t.Fatal(err)
		}
		live3 = getTU(t, fc3, tu3)
		rv3 := live3.ResourceVersion
		if err := rec3.markDeletingTerminal(ctx, live3.DeepCopy(), true); !errors.Is(err, errControllerStopping) {
			t.Fatalf("markDeletingTerminal: expected errControllerStopping, got %v", err)
		}
		got3 := getTU(t, fc3, tu3)
		if got3.ResourceVersion != rv3 || got3.Status.Phase != v1alpha1.TalosUpgradePhaseRunning {
			t.Fatalf("markDeletingTerminal changed object on shutdown: rv %s->%s, phase %s", rv3, got3.ResourceVersion, got3.Status.Phase)
		}
	})
}

func TestRevocationStillCancelsInFlightWork(t *testing.T) {
	fc, tu, ar, cluster, rec := rebootFixture(t)
	waitForReadyHook(cluster, func() { rec.Cancel(tu.UID, ar.UID) })

	if _, err := rec.Reconcile(context.Background(), ctrl.Request{NamespacedName: client.ObjectKeyFromObject(tu)}); err != nil {
		t.Fatalf("Reconcile: %v", err)
	}
	got := getTU(t, fc, tu)
	if got.Status.Phase != v1alpha1.TalosUpgradePhaseCancelled {
		t.Fatalf("revocation must still cancel the run, got %s (%s)", got.Status.Phase, got.Status.Message)
	}
	if got.Status.Nodes[0].DispatchedAt == nil || !talos.HasActiveFence(got) || !controllerutil.ContainsFinalizer(got, TalosUpgradeFinalizer) {
		t.Fatalf("revoking a dispatched node must keep its fence and finalizer, got %+v, finalizers %v", got.Status.Nodes[0], got.Finalizers)
	}
	if !slices.Equal(cluster.events, []string{"reboot:10.0.0.1:50000:default"}) {
		t.Fatalf("expected one Reboot RPC, got %v", cluster.events)
	}
}

// newerLeaderFixture returns a stale Running copy (as a deposed leader holds
// it) after a newer leader persisted a dispatch fence over it.
func newerLeaderFixture(t *testing.T) (client.Client, *v1alpha1.TalosUpgrade, *v1alpha1.TalosUpgrade, *Reconciler) {
	t.Helper()
	fc, tu, _, _, rec := rebootFixture(t)
	live := getTU(t, fc, tu)
	controllerutil.AddFinalizer(live, TalosUpgradeFinalizer)
	if err := fc.Update(context.Background(), live); err != nil {
		t.Fatal(err)
	}
	live.Status.Phase = v1alpha1.TalosUpgradePhaseRunning
	live.Status.Nodes = []v1alpha1.TalosUpgradeNodeStatus{{Name: "cp-1", Endpoint: "10.0.0.1:50000", Phase: v1alpha1.TalosNodePhasePending}}
	if err := fc.Status().Update(context.Background(), live); err != nil {
		t.Fatal(err)
	}
	stale := live.DeepCopy()

	dispatched := metav1.NewTime(rec.now())
	live.Status.Nodes[0].Phase = v1alpha1.TalosNodePhaseRebooting
	live.Status.Nodes[0].PreBootID = "boot-1-cp1"
	live.Status.Nodes[0].NodeIdentity = "node-10.0.0.1"
	live.Status.Nodes[0].HardwareUUID = "uuid-10.0.0.1"
	live.Status.Nodes[0].DispatchedAt = &dispatched
	if err := fc.Status().Update(context.Background(), live); err != nil {
		t.Fatal(err)
	}
	return fc, tu, stale, rec
}

func TestDeposedLeaderTerminalWriteNeverRebasesOverRunning(t *testing.T) {
	for _, phase := range []v1alpha1.TalosUpgradePhase{
		v1alpha1.TalosUpgradePhaseFailed,
		v1alpha1.TalosUpgradePhaseCancelled,
		v1alpha1.TalosUpgradePhaseSucceeded,
	} {
		t.Run(string(phase)+" via finishTerminal", func(t *testing.T) {
			fc, tu, stale, rec := newerLeaderFixture(t)
			if err := rec.finishTerminal(context.Background(), stale, phase, "deposed leader outcome"); !errors.Is(err, errStaleStatusWrite) {
				t.Fatalf("expected errStaleStatusWrite, got %v", err)
			}
			got := getTU(t, fc, tu)
			if got.Status.Phase != v1alpha1.TalosUpgradePhaseRunning ||
				got.Status.Nodes[0].DispatchedAt == nil ||
				got.Status.Nodes[0].Phase != v1alpha1.TalosNodePhaseRebooting {
				t.Fatalf("newer leader's fence was overwritten: %s / %+v", got.Status.Phase, got.Status.Nodes[0])
			}
			if !controllerutil.ContainsFinalizer(got, TalosUpgradeFinalizer) {
				t.Fatal("finalizer was removed")
			}
		})

		t.Run(string(phase)+" via persistStatus without a base", func(t *testing.T) {
			fc, tu, stale, rec := newerLeaderFixture(t)
			stale.Status.Phase = phase
			if err := rec.persistStatus(context.Background(), stale); !errors.Is(err, errStaleStatusWrite) {
				t.Fatalf("expected errStaleStatusWrite, got %v", err)
			}
			if got := getTU(t, fc, tu); got.Status.Phase != v1alpha1.TalosUpgradePhaseRunning || got.Status.Nodes[0].DispatchedAt == nil {
				t.Fatalf("newer leader's fence was overwritten: %s / %+v", got.Status.Phase, got.Status.Nodes[0])
			}
		})
	}

	t.Run("metadata-only conflict still records Failed", func(t *testing.T) {
		fc, tu, _, _, rec := rebootFixture(t)
		live := getTU(t, fc, tu)
		live.Status.Phase = v1alpha1.TalosUpgradePhaseRunning
		live.Status.Nodes = []v1alpha1.TalosUpgradeNodeStatus{{Name: "cp-1", Endpoint: "10.0.0.1:50000", Phase: v1alpha1.TalosNodePhaseFailed, Message: "pre-flight failed"}}
		if err := fc.Status().Update(context.Background(), live); err != nil {
			t.Fatal(err)
		}
		ours := live.DeepCopy()
		// Someone labels the object: its resourceVersion moves, its status doesn't.
		live.Labels = map[string]string{"example": "label"}
		if err := fc.Update(context.Background(), live); err != nil {
			t.Fatal(err)
		}
		if err := rec.finishTerminal(context.Background(), ours, v1alpha1.TalosUpgradePhaseFailed, "pre-flight failed"); err != nil {
			t.Fatalf("expected the Failed outcome to land, got %v", err)
		}
		if got := getTU(t, fc, tu); got.Status.Phase != v1alpha1.TalosUpgradePhaseFailed {
			t.Fatalf("expected Failed, got %s", got.Status.Phase)
		}
	})
}

type hookClient struct {
	client.Client
	onStatusUpdate func(ctx context.Context, obj client.Object, err error)
	onPatch        func(ctx context.Context, obj client.Object)
	onGet          func(ctx context.Context, key client.ObjectKey, obj client.Object) error
	statusUpdates  int
	patches        int
}

func (c *hookClient) Get(ctx context.Context, key client.ObjectKey, obj client.Object, opts ...client.GetOption) error {
	if c.onGet != nil {
		if err := c.onGet(ctx, key, obj); err != nil {
			return err
		}
	}
	return c.Client.Get(ctx, key, obj, opts...)
}

func (c *hookClient) Patch(ctx context.Context, obj client.Object, patch client.Patch, opts ...client.PatchOption) error {
	c.patches++
	if c.onPatch != nil {
		c.onPatch(ctx, obj)
	}
	return c.Client.Patch(ctx, obj, patch, opts...)
}

func (c *hookClient) Status() client.SubResourceWriter {
	return &hookStatusWriter{parent: c, SubResourceWriter: c.Client.Status()}
}

type hookStatusWriter struct {
	parent *hookClient
	client.SubResourceWriter
}

func (w *hookStatusWriter) Update(ctx context.Context, obj client.Object, opts ...client.SubResourceUpdateOption) error {
	w.parent.statusUpdates++
	err := w.SubResourceWriter.Update(ctx, obj, opts...)
	if w.parent.onStatusUpdate != nil {
		w.parent.onStatusUpdate(ctx, obj, err)
	}
	return err
}

func TestShutdownStopsMidWriteSequence(t *testing.T) {
	t.Run("cancel after metadata conflict stops finishTerminal retry", func(t *testing.T) {
		fc, tu, _, _, rec := rebootFixture(t)
		live := getTU(t, fc, tu)
		controllerutil.AddFinalizer(live, TalosUpgradeFinalizer)
		if err := fc.Update(context.Background(), live); err != nil {
			t.Fatal(err)
		}
		live.Status.Phase = v1alpha1.TalosUpgradePhaseRunning
		if err := fc.Status().Update(context.Background(), live); err != nil {
			t.Fatal(err)
		}
		stale := live.DeepCopy()
		// Move only metadata so the first Status().Update conflicts and would
		// normally retry and succeed.
		live.Labels = map[string]string{"example": "label"}
		if err := fc.Update(context.Background(), live); err != nil {
			t.Fatal(err)
		}

		ctx, stop := context.WithCancel(context.Background())
		hc := &hookClient{
			Client: fc,
			onStatusUpdate: func(_ context.Context, _ client.Object, err error) {
				if err != nil {
					stop()
				}
			},
		}
		rec.Client = hc
		rec.APIReader = hc

		err := rec.finishTerminal(ctx, stale, v1alpha1.TalosUpgradePhaseFailed, "mid-retry shutdown")
		if !errors.Is(err, errControllerStopping) {
			t.Fatalf("expected errControllerStopping, got %v", err)
		}
		if hc.statusUpdates != 1 {
			t.Fatalf("expected no retry after cancellation, got %d status updates", hc.statusUpdates)
		}
		if hc.patches != 0 {
			t.Fatalf("expected no finalizer patch after cancellation, got %d", hc.patches)
		}
		got := getTU(t, fc, tu)
		if got.Status.Phase != v1alpha1.TalosUpgradePhaseRunning || !controllerutil.ContainsFinalizer(got, TalosUpgradeFinalizer) {
			t.Fatalf("expected Running with finalizer intact, got %s, finalizers %v", got.Status.Phase, got.Finalizers)
		}
	})

	t.Run("cancel after terminal status update stops finalizer removal in finishTerminal", func(t *testing.T) {
		fc, tu, _, _, rec := rebootFixture(t)
		live := getTU(t, fc, tu)
		controllerutil.AddFinalizer(live, TalosUpgradeFinalizer)
		if err := fc.Update(context.Background(), live); err != nil {
			t.Fatal(err)
		}
		live.Status.Phase = v1alpha1.TalosUpgradePhaseRunning
		if err := fc.Status().Update(context.Background(), live); err != nil {
			t.Fatal(err)
		}

		ctx, stop := context.WithCancel(context.Background())
		hc := &hookClient{
			Client: fc,
			onStatusUpdate: func(_ context.Context, _ client.Object, err error) {
				if err == nil {
					stop()
				}
			},
		}
		rec.Client = hc
		rec.APIReader = hc

		err := rec.finishTerminal(ctx, live.DeepCopy(), v1alpha1.TalosUpgradePhaseFailed, "cancel before finalizer")
		if !errors.Is(err, errControllerStopping) {
			t.Fatalf("expected errControllerStopping, got %v", err)
		}
		if hc.patches != 0 {
			t.Fatalf("expected no finalizer patch after cancellation, got %d", hc.patches)
		}
		got := getTU(t, fc, tu)
		if !controllerutil.ContainsFinalizer(got, TalosUpgradeFinalizer) {
			t.Fatal("finalizer must not be removed after ctx ends")
		}
	})

	t.Run("cancel after markDeletingTerminal stops finalizer removal in reconcileDeleting", func(t *testing.T) {
		fc, tu, _, _, rec := rebootFixture(t)
		live := getTU(t, fc, tu)
		controllerutil.AddFinalizer(live, TalosUpgradeFinalizer)
		if err := fc.Update(context.Background(), live); err != nil {
			t.Fatal(err)
		}
		if err := fc.Delete(context.Background(), live); err != nil {
			t.Fatal(err)
		}
		live = getTU(t, fc, tu)

		ctx, stop := context.WithCancel(context.Background())
		hc := &hookClient{
			Client: fc,
			onStatusUpdate: func(_ context.Context, _ client.Object, err error) {
				if err == nil {
					stop()
				}
			},
		}
		rec.Client = hc
		rec.APIReader = hc

		_, err := rec.reconcileDeleting(ctx, live.DeepCopy())
		if !errors.Is(err, errControllerStopping) {
			t.Fatalf("expected errControllerStopping, got %v", err)
		}
		if hc.patches != 0 {
			t.Fatalf("expected no finalizer patch after cancellation, got %d", hc.patches)
		}
		got := getTU(t, fc, tu)
		if !controllerutil.ContainsFinalizer(got, TalosUpgradeFinalizer) {
			t.Fatal("finalizer must not be removed after ctx ends")
		}
	})

	t.Run("cancel during NodeMaintenance admission read does not record Failed", func(t *testing.T) {
		fc, tu, _, _, rec := rebootFixture(t)
		rec.NodeMaintenance = true
		live := getTU(t, fc, tu)
		live.Spec.Operation = v1alpha1.TalosOperationNodeMaintenance
		if err := fc.Update(context.Background(), live); err != nil {
			t.Fatal(err)
		}
		live = getTU(t, fc, tu)
		origPhase := live.Status.Phase

		ctx, stop := context.WithCancel(context.Background())
		hc := &hookClient{
			Client: fc,
			onGet: func(_ context.Context, _ client.ObjectKey, obj client.Object) error {
				if _, ok := obj.(*admissionv1.ValidatingAdmissionPolicy); ok {
					stop()
					return context.Canceled
				}
				return nil
			},
		}
		rec.Client = hc
		rec.APIReader = hc

		_, err := rec.refuseNodeMaintenance(ctx, live.DeepCopy())
		if !errors.Is(err, errControllerStopping) {
			t.Fatalf("expected errControllerStopping, got %v", err)
		}
		if hc.statusUpdates != 0 {
			t.Fatalf("expected no status writes after cancellation, got %d", hc.statusUpdates)
		}
		got := getTU(t, fc, tu)
		if got.Status.Phase != origPhase {
			t.Fatalf("expected phase unchanged (%s), got %s (%s)", origPhase, got.Status.Phase, got.Status.Message)
		}
	})

	t.Run("revoking opCtx still allows finalizer cleanup while parent ctx is live", func(t *testing.T) {
		fc, tu, ar, _, rec := rebootFixture(t)
		live := getTU(t, fc, tu)
		controllerutil.AddFinalizer(live, TalosUpgradeFinalizer)
		if err := fc.Update(context.Background(), live); err != nil {
			t.Fatal(err)
		}
		live = getTU(t, fc, tu)

		opCtx, cleanup := rec.registerActive(live.UID, ar.UID, context.Background())
		defer cleanup()
		rec.Cancel(live.UID, ar.UID)
		if opCtx.Err() == nil {
			t.Fatal("expected opCtx to be cancelled by revocation")
		}
		if err := rec.removeFinalizer(opCtx, live.DeepCopy()); err != nil {
			t.Fatalf("expected finalizer removal to succeed under live parent ctx, got %v", err)
		}
		got := getTU(t, fc, tu)
		if controllerutil.ContainsFinalizer(got, TalosUpgradeFinalizer) {
			t.Fatal("expected finalizer to be removed after revocation")
		}
	})
}
