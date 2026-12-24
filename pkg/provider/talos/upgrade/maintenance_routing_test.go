package upgrade

import (
	"context"
	"slices"
	"strings"
	"sync"
	"testing"

	"time"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"

	"github.com/axolotlcloud/jita/api/v1alpha1"
)

// firstGetReader returns a different object for the first Get of key, as if
// the object at that name was replaced between two reads.
type firstGetReader struct {
	client.Reader
	key   types.NamespacedName
	first *v1alpha1.TalosUpgrade
	mu    sync.Mutex
	used  bool
}

func (r *firstGetReader) Get(ctx context.Context, key client.ObjectKey, obj client.Object, opts ...client.GetOption) error {
	r.mu.Lock()
	if !r.used && key == r.key {
		if u, ok := obj.(*v1alpha1.TalosUpgrade); ok {
			r.used = true
			r.mu.Unlock()
			r.first.DeepCopyInto(u)
			return nil
		}
	}
	r.mu.Unlock()
	return r.Reader.Get(ctx, key, obj, opts...)
}

// writeSpy records every non-status write.
type writeSpy struct {
	client.Client
	mu     sync.Mutex
	writes []string
}

func (w *writeSpy) record(op string, obj client.Object) {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.writes = append(w.writes, op+" "+obj.GetName())
}

func (w *writeSpy) Create(ctx context.Context, obj client.Object, opts ...client.CreateOption) error {
	w.record("create", obj)
	return w.Client.Create(ctx, obj, opts...)
}

func (w *writeSpy) Update(ctx context.Context, obj client.Object, opts ...client.UpdateOption) error {
	w.record("update", obj)
	return w.Client.Update(ctx, obj, opts...)
}

func (w *writeSpy) Patch(ctx context.Context, obj client.Object, patch client.Patch, opts ...client.PatchOption) error {
	w.record("patch", obj)
	return w.Client.Patch(ctx, obj, patch, opts...)
}

func (w *writeSpy) Delete(ctx context.Context, obj client.Object, opts ...client.DeleteOption) error {
	w.record("delete", obj)
	return w.Client.Delete(ctx, obj, opts...)
}

// An ordinary upgrade replacing a maintenance check at the same name, after
// the observer worker classified it, must never reach the write path: no
// finalizer or metadata write, no Talos client, no RPC.
func TestMaintenanceWorkerNeverEntersWritePathOnReplacement(t *testing.T) {
	fc, stored, _, _, _, cluster, rec, _ := setupFixture(t, fixtureOpts{
		operation: v1alpha1.TalosOperationReboot,
		nodes:     []string{"cp-1"},
		reboot:    &v1alpha1.TalosRebootSpec{},
		grantCfg: map[string]any{
			"mode":      "controller",
			"operation": "Reboot",
			"endpoints": map[string]string{"cp-1": "10.0.0.1:50000"},
		},
	})
	// The stored object is an authorized ordinary Reboot holding the fence
	// finalizer; the worker first sees a maintenance check with another UID.
	var live v1alpha1.TalosUpgrade
	if err := fc.Get(context.Background(), client.ObjectKeyFromObject(stored), &live); err != nil {
		t.Fatal(err)
	}
	live.Finalizers = append(live.Finalizers, TalosUpgradeFinalizer)
	if err := fc.Update(context.Background(), &live); err != nil {
		t.Fatal(err)
	}
	check := live.DeepCopy()
	check.UID = "tu-uid-replaced-check"
	check.ResourceVersion = "1"
	check.Finalizers = nil
	check.Spec.Maintenance = &v1alpha1.TalosMaintenanceSpec{DryRun: true}
	check.Status = v1alpha1.TalosUpgradeStatus{}

	spy := &writeSpy{Client: fc}
	rec.Client = spy
	rec.APIReader = &firstGetReader{Reader: fc, key: client.ObjectKeyFromObject(stored), first: check}
	rec.LogProber = maintenanceLogProber{}

	if _, err := rec.reconcileMaintenanceOnly(context.Background(), ctrl.Request{NamespacedName: client.ObjectKeyFromObject(stored)}); err != nil {
		t.Fatalf("reconcileMaintenanceOnly: %v", err)
	}
	if len(spy.writes) != 0 {
		t.Fatalf("observer worker made non-status writes: %v", spy.writes)
	}
	if len(cluster.mints) != 0 || len(cluster.events) != 0 {
		t.Fatalf("observer worker reached Talos: mints %v, events %v", cluster.mints, cluster.events)
	}
	var after v1alpha1.TalosUpgrade
	if err := fc.Get(context.Background(), client.ObjectKeyFromObject(stored), &after); err != nil {
		t.Fatal(err)
	}
	if !slices.Contains(after.Finalizers, TalosUpgradeFinalizer) || after.Status.Phase != v1alpha1.TalosUpgradePhaseAuthorized {
		t.Fatalf("stored upgrade changed: finalizers %v, phase %s", after.Finalizers, after.Status.Phase)
	}
}

// The inverse race: the write worker classifies an ordinary upgrade, and a
// maintenance check replaces it at the same name. The write worker must not
// evaluate the check or touch its status.
func TestWriteWorkerNeverRunsMaintenanceCheckOnReplacement(t *testing.T) {
	fc, stored, _, _, _, cluster, rec, _ := setupFixture(t, fixtureOpts{
		operation:   v1alpha1.TalosOperationReboot,
		nodes:       []string{"cp-1"},
		reboot:      &v1alpha1.TalosRebootSpec{},
		maintenance: &v1alpha1.TalosMaintenanceSpec{DryRun: true},
		grantCfg:    maintenanceReconcilerGrantConfig(),
	})
	var live v1alpha1.TalosUpgrade
	if err := fc.Get(context.Background(), client.ObjectKeyFromObject(stored), &live); err != nil {
		t.Fatal(err)
	}
	ordinary := live.DeepCopy()
	ordinary.UID = "tu-uid-replaced-reboot"
	ordinary.ResourceVersion = "1"
	ordinary.Spec.Maintenance = nil
	ordinary.Status = v1alpha1.TalosUpgradeStatus{}

	spy := &writeSpy{Client: fc}
	rec.Client = spy
	rec.APIReader = &firstGetReader{Reader: fc, key: client.ObjectKeyFromObject(stored), first: ordinary}
	probes := 0
	rec.LogProber = maintenanceLogProber{fn: func(context.Context, string, string, string) error {
		probes++
		return nil
	}}

	if _, err := rec.reconcileWriteOnly(context.Background(), ctrl.Request{NamespacedName: client.ObjectKeyFromObject(stored)}); err != nil {
		t.Logf("reconcileWriteOnly returned %v", err)
	}
	if len(spy.writes) != 0 {
		t.Fatalf("write worker made non-status writes against the replaced name: %v", spy.writes)
	}
	if len(cluster.mints) != 0 || len(cluster.events) != 0 || probes != 0 {
		t.Fatalf("write worker evaluated or dispatched: mints %v, events %v, log probes %d", cluster.mints, cluster.events, probes)
	}
	var after v1alpha1.TalosUpgrade
	if err := fc.Get(context.Background(), client.ObjectKeyFromObject(stored), &after); err != nil {
		t.Fatal(err)
	}
	if after.Status.Maintenance != nil || after.Status.Phase != v1alpha1.TalosUpgradePhaseAuthorized {
		t.Fatalf("maintenance check status changed by the write worker: phase %s, maintenance %v", after.Status.Phase, after.Status.Maintenance)
	}
}

// A check whose evaluation outlives its oldest input publishes the result as
// expired history and fails; no predicate may report passing.
func TestMaintenanceCheckExpiredResultIsNotPublishedAsCurrent(t *testing.T) {
	fc, tu, _, _, _, cluster, rec, base := setupFixture(t, fixtureOpts{
		operation:   v1alpha1.TalosOperationReboot,
		nodes:       []string{"cp-1"},
		reboot:      &v1alpha1.TalosRebootSpec{},
		maintenance: &v1alpha1.TalosMaintenanceSpec{DryRun: true},
		grantCfg:    maintenanceReconcilerGrantConfig(),
	})
	var mu sync.Mutex
	slow := false
	rec.Clock = func() time.Time {
		mu.Lock()
		defer mu.Unlock()
		if slow {
			return base.Add(5 * time.Minute)
		}
		return base
	}
	// The grant must outlive the slow evaluation so only freshness expires.
	var ar v1alpha1.AccessRequest
	if err := fc.Get(context.Background(), client.ObjectKey{Namespace: "jita", Name: "ar-1"}, &ar); err != nil {
		t.Fatal(err)
	}
	later := metav1.NewTime(base.Add(time.Hour))
	ar.Status.ExpiresAt = &later
	if err := fc.Status().Update(context.Background(), &ar); err != nil {
		t.Fatal(err)
	}
	rec.LogProber = maintenanceLogProber{}
	// The first etcd read happens mid-evaluation; from then on the clock
	// reads five minutes later, past every input's freshness limit.
	cluster.etcdHealthHook = func(context.Context, []string) (EtcdHealth, error) {
		mu.Lock()
		slow = true
		mu.Unlock()
		return EtcdHealth{}, nil
	}

	if _, err := rec.Reconcile(context.Background(), ctrl.Request{NamespacedName: client.ObjectKeyFromObject(tu)}); err != nil {
		t.Fatalf("Reconcile: %v", err)
	}
	var got v1alpha1.TalosUpgrade
	if err := fc.Get(context.Background(), client.ObjectKeyFromObject(tu), &got); err != nil {
		t.Fatal(err)
	}
	if got.Status.Phase == v1alpha1.TalosUpgradePhaseSucceeded {
		t.Fatalf("expired result finished Succeeded: %s", got.Status.Message)
	}
	if got.Status.Maintenance == nil || !got.Status.Maintenance.Expired {
		t.Fatalf("expected an expired maintenance result, got %+v (%s)", got.Status.Maintenance, got.Status.Message)
	}
	for _, p := range got.Status.Maintenance.Predicates {
		if p.Passed || p.ObservedSubsetPassed {
			t.Fatalf("%s reports passing after expiry", p.Name)
		}
	}
}

func reconcileCheckWithPublishHook(t *testing.T, setup func(rec *Reconciler, cluster *fakeTalosCluster, base time.Time), hook func(rec *Reconciler, ctx context.Context) error) v1alpha1.TalosUpgrade {
	t.Helper()
	fc, tu, _, _, _, cluster, rec, base := setupFixture(t, fixtureOpts{
		operation:   v1alpha1.TalosOperationReboot,
		nodes:       []string{"cp-1"},
		reboot:      &v1alpha1.TalosRebootSpec{},
		maintenance: &v1alpha1.TalosMaintenanceSpec{DryRun: true},
		grantCfg:    maintenanceReconcilerGrantConfig(),
	})
	rec.LogProber = maintenanceLogProber{}
	rec.publishHook = func(ctx context.Context) error { return hook(rec, ctx) }
	if setup != nil {
		setup(rec, cluster, base)
	}
	if _, err := rec.Reconcile(context.Background(), ctrl.Request{NamespacedName: client.ObjectKeyFromObject(tu)}); err != nil {
		t.Fatalf("Reconcile: %v", err)
	}
	var got v1alpha1.TalosUpgrade
	if err := fc.Get(context.Background(), client.ObjectKeyFromObject(tu), &got); err != nil {
		t.Fatal(err)
	}
	return got
}

// Release or revocation at the write boundary cancels the bounded publish:
// the check ends Cancelled with the result marked expired.
func TestMaintenanceCheckReleaseAtWriteBoundary(t *testing.T) {
	got := reconcileCheckWithPublishHook(t, nil, func(rec *Reconciler, ctx context.Context) error {
		rec.Cancel("tu-uid-1", "ar-uid-1")
		<-ctx.Done()
		return ctx.Err()
	})
	if got.Status.Phase != v1alpha1.TalosUpgradePhaseCancelled {
		t.Fatalf("phase = %s (%s), want Cancelled", got.Status.Phase, got.Status.Message)
	}
	if got.Status.Maintenance == nil || !got.Status.Maintenance.Expired {
		t.Fatalf("result not marked expired: %+v", got.Status.Maintenance)
	}
}

// A publish still in flight when the evidence deadline passes is cut off:
// the check ends Failed and never Succeeded.
func TestMaintenanceCheckEvidenceExpiryAtWriteBoundary(t *testing.T) {
	// Evaluation starts at base; once the etcd read has run, the clock reads
	// 50ms before the evidence deadline, so the publish has 50ms left.
	var mu sync.Mutex
	late := false
	setup := func(rec *Reconciler, cluster *fakeTalosCluster, base time.Time) {
		rec.Clock = func() time.Time {
			mu.Lock()
			defer mu.Unlock()
			if late {
				return base.Add(60*time.Second - 50*time.Millisecond)
			}
			return base
		}
		cluster.etcdHealthHook = func(context.Context, []string) (EtcdHealth, error) {
			mu.Lock()
			late = true
			mu.Unlock()
			return EtcdHealth{}, nil
		}
	}
	got := reconcileCheckWithPublishHook(t, setup, func(_ *Reconciler, ctx context.Context) error {
		if _, ok := ctx.Deadline(); !ok {
			t.Error("publish context has no deadline")
		}
		<-ctx.Done() // the API server stalls past the evidence deadline
		return ctx.Err()
	})
	if got.Status.Phase != v1alpha1.TalosUpgradePhaseFailed || !strings.Contains(got.Status.Message, "before its evidence expired") {
		t.Fatalf("phase = %s (%s), want Failed for expired evidence", got.Status.Phase, got.Status.Message)
	}
	for _, p := range got.Status.Maintenance.Predicates {
		if p.Passed || p.ObservedSubsetPassed {
			t.Fatalf("%s reports passing after a cut-off publish", p.Name)
		}
	}
}
