package upgrade

import (
	"context"
	"testing"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"

	"github.com/axolotlcloud/jita/api/v1alpha1"
)

func TestMaintenanceIsRefusedWithoutAnyTalosCall(t *testing.T) {
	ctx := context.Background()
	objs := []*v1alpha1.TalosUpgrade{
		{
			ObjectMeta: metav1.ObjectMeta{Name: "rehearse", Namespace: "jita", UID: "tu-1"},
			Spec: v1alpha1.TalosUpgradeSpec{
				Operation:       v1alpha1.TalosOperationNodeMaintenance,
				Nodes:           []string{"w1"},
				NodeMaintenance: &v1alpha1.TalosNodeMaintenanceSpec{Procedure: v1alpha1.TalosMaintenanceRehearsalV1},
			},
			Status: v1alpha1.TalosUpgradeStatus{Phase: v1alpha1.TalosUpgradePhaseAuthorized, AccessRequestName: "ar", AccessRequestUID: "ar-1"},
		},
		{
			ObjectMeta: metav1.ObjectMeta{Name: "clear", Namespace: "jita", UID: "tu-2"},
			Spec: v1alpha1.TalosUpgradeSpec{
				Operation: v1alpha1.TalosOperationClearMaintenanceLease,
				ClearMaintenanceLease: &v1alpha1.TalosClearMaintenanceLeaseSpec{
					TargetUpgrade: "rehearse", LeaseUID: "lease", Epoch: 1,
				},
			},
		},
	}
	b := fake.NewClientBuilder().WithScheme(newTestScheme(t)).WithStatusSubresource(&v1alpha1.TalosUpgrade{})
	for _, o := range objs {
		b = b.WithObjects(o)
	}
	c := b.Build()
	talosCluster := &fakeTalosCluster{}
	r := &Reconciler{Client: c, APIReader: c, ClientFactory: talosCluster}
	for _, o := range objs {
		if _, err := r.Reconcile(ctx, ctrl.Request{NamespacedName: types.NamespacedName{Namespace: o.Namespace, Name: o.Name}}); err != nil {
			t.Fatalf("Reconcile %s: %v", o.Name, err)
		}
		var got v1alpha1.TalosUpgrade
		if err := c.Get(ctx, types.NamespacedName{Namespace: o.Namespace, Name: o.Name}, &got); err != nil {
			t.Fatal(err)
		}
		if got.Status.Phase != v1alpha1.TalosUpgradePhaseFailed || got.Status.Message != errMaintenanceNotImplemented {
			t.Errorf("%s: phase=%s message=%q", o.Name, got.Status.Phase, got.Status.Message)
		}
		if len(got.Finalizers) != 0 {
			t.Errorf("%s: finalizers %v", o.Name, got.Finalizers)
		}
	}
	if roles := talosCluster.rolesUsed(); len(roles) != 0 {
		t.Fatalf("maintenance refusal minted Talos clients: %v", roles)
	}
}

// TestRefusalKeepsAHeldRunAcrossBackout covers a backout from a controller
// that runs maintenance: a held run keeps its finalizer and its Lease record.
func TestRefusalKeepsAHeldRunAcrossBackout(t *testing.T) {
	ctx := context.Background()
	now := metav1.Now()
	held := &v1alpha1.TalosUpgrade{
		ObjectMeta: metav1.ObjectMeta{Name: "held", Namespace: "jita", UID: "tu-3", Finalizers: []string{TalosUpgradeFinalizer, MaintenanceFinalizer}},
		Spec: v1alpha1.TalosUpgradeSpec{
			Operation:       v1alpha1.TalosOperationNodeMaintenance,
			Nodes:           []string{"w1"},
			NodeMaintenance: &v1alpha1.TalosNodeMaintenanceSpec{Procedure: v1alpha1.TalosMaintenanceRehearsalV1},
		},
		Status: v1alpha1.TalosUpgradeStatus{
			Phase: v1alpha1.TalosUpgradePhaseFailed,
			NodeMaintenance: &v1alpha1.TalosNodeMaintenanceStatus{Run: &v1alpha1.TalosMaintenanceRun{
				State: v1alpha1.TalosMaintenanceHeldUnknown, ClaimedAt: &now, Epoch: 1,
				Lease: v1alpha1.TalosMaintenanceLeaseRef{Namespace: "jita-system", Name: "jita-talos-maintenance", UID: "lease"},
			}},
		},
	}
	c := fake.NewClientBuilder().WithScheme(newTestScheme(t)).WithStatusSubresource(&v1alpha1.TalosUpgrade{}).WithObjects(held).Build()
	r := &Reconciler{Client: c, APIReader: c, ClientFactory: &fakeTalosCluster{}}
	if _, err := r.Reconcile(ctx, ctrl.Request{NamespacedName: types.NamespacedName{Namespace: "jita", Name: "held"}}); err != nil {
		t.Fatal(err)
	}
	var got v1alpha1.TalosUpgrade
	if err := c.Get(ctx, types.NamespacedName{Namespace: "jita", Name: "held"}, &got); err != nil {
		t.Fatal(err)
	}
	if len(got.Finalizers) != 2 || got.Status.NodeMaintenance.Run.State != v1alpha1.TalosMaintenanceHeldUnknown {
		t.Fatalf("held run changed: finalizers=%v run=%+v", got.Finalizers, got.Status.NodeMaintenance.Run)
	}
}

// TestRefusalLeavesMaintenanceMetadataAlone: the binding-only controller
// never changes a maintenance object's finalizers, whatever cut an executor
// left it at: released but not complete, complete, a fenced claim, a
// never-journaled finalizer, or a deleting target.
func TestRefusalLeavesMaintenanceMetadataAlone(t *testing.T) {
	ctx := context.Background()
	now := metav1.Now()
	mk := func(name string, run *v1alpha1.TalosMaintenanceRun) *v1alpha1.TalosUpgrade {
		u := &v1alpha1.TalosUpgrade{
			ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: "jita", UID: types.UID(name), Finalizers: []string{MaintenanceFinalizer}},
			Spec: v1alpha1.TalosUpgradeSpec{
				Operation:       v1alpha1.TalosOperationNodeMaintenance,
				Nodes:           []string{"w1"},
				NodeMaintenance: &v1alpha1.TalosNodeMaintenanceSpec{Procedure: v1alpha1.TalosMaintenanceRehearsalV1},
			},
			Status: v1alpha1.TalosUpgradeStatus{Phase: v1alpha1.TalosUpgradePhaseFailed},
		}
		if run != nil {
			u.Status.NodeMaintenance = &v1alpha1.TalosNodeMaintenanceStatus{Run: run}
		}
		return u
	}
	objs := []*v1alpha1.TalosUpgrade{
		mk("released", &v1alpha1.TalosMaintenanceRun{State: v1alpha1.TalosMaintenanceRetiring, ClaimedAt: &now, LeaseReleasedAt: &now, Epoch: 1}),
		mk("done", &v1alpha1.TalosMaintenanceRun{State: v1alpha1.TalosMaintenanceCompleted, ClaimedAt: &now, LeaseReleasedAt: &now, CompletedAt: &now, Epoch: 1}),
		mk("fenced", &v1alpha1.TalosMaintenanceRun{State: v1alpha1.TalosMaintenanceCompleted, CompletedAt: &now, Epoch: 1,
			ClaimAbandoned: &v1alpha1.TalosMaintenanceClaimAbandonment{Outcome: v1alpha1.TalosMaintenanceClaimFenced, At: now}}),
		mk("unjournaled", nil),
	}
	deleting := mk("deleting", &v1alpha1.TalosMaintenanceRun{State: v1alpha1.TalosMaintenanceCompleted, ClaimedAt: &now, LeaseReleasedAt: &now, CompletedAt: &now, Epoch: 1})
	deleting.DeletionTimestamp = &now
	objs = append(objs, deleting)
	b := fake.NewClientBuilder().WithScheme(newTestScheme(t)).WithStatusSubresource(&v1alpha1.TalosUpgrade{})
	for _, o := range objs {
		b = b.WithObjects(o)
	}
	c := b.Build()
	r := &Reconciler{Client: c, APIReader: c, ClientFactory: &fakeTalosCluster{}}
	for _, o := range objs {
		if _, err := r.Reconcile(ctx, ctrl.Request{NamespacedName: types.NamespacedName{Namespace: "jita", Name: o.Name}}); err != nil {
			t.Fatal(err)
		}
		var got v1alpha1.TalosUpgrade
		if err := c.Get(ctx, types.NamespacedName{Namespace: "jita", Name: o.Name}, &got); err != nil {
			t.Fatalf("%s: %v", o.Name, err)
		}
		if len(got.Finalizers) != 1 || got.Finalizers[0] != MaintenanceFinalizer {
			t.Errorf("%s: finalizers %v", o.Name, got.Finalizers)
		}
	}
}

// TestRefusalPreservesACommittedLeaseClear: a ClearMaintenanceLease that
// recorded a release, or whose target names it in a release authorization,
// keeps its status; one that never committed is refused.
func TestRefusalPreservesACommittedLeaseClear(t *testing.T) {
	ctx := context.Background()
	now := metav1.Now()
	clear := func(name, target string) *v1alpha1.TalosUpgrade {
		return &v1alpha1.TalosUpgrade{
			ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: "jita", UID: types.UID(name)},
			Spec: v1alpha1.TalosUpgradeSpec{
				Operation:             v1alpha1.TalosOperationClearMaintenanceLease,
				ClearMaintenanceLease: &v1alpha1.TalosClearMaintenanceLeaseSpec{TargetUpgrade: target, LeaseUID: "lease", Epoch: 1},
			},
			Status: v1alpha1.TalosUpgradeStatus{Phase: v1alpha1.TalosUpgradePhaseRunning},
		}
	}
	recorded := clear("recorded", "gone")
	recorded.Status.NodeMaintenance = &v1alpha1.TalosNodeMaintenanceStatus{LeaseClear: &v1alpha1.TalosMaintenanceLeaseClearRecord{
		TargetUpgrade: "gone", TargetUpgradeUID: "gone-uid", Epoch: 1, AuthorizedAt: now,
	}}
	committed := clear("committed", "target")
	fresh := clear("fresh", "other")
	target := &v1alpha1.TalosUpgrade{
		ObjectMeta: metav1.ObjectMeta{Name: "target", Namespace: "jita", UID: "target-uid", Finalizers: []string{MaintenanceFinalizer}},
		Spec: v1alpha1.TalosUpgradeSpec{
			Operation: v1alpha1.TalosOperationNodeMaintenance, Nodes: []string{"w1"},
			NodeMaintenance: &v1alpha1.TalosNodeMaintenanceSpec{Procedure: v1alpha1.TalosMaintenanceRehearsalV1},
		},
		Status: v1alpha1.TalosUpgradeStatus{Phase: v1alpha1.TalosUpgradePhaseCancelled, NodeMaintenance: &v1alpha1.TalosNodeMaintenanceStatus{
			Run: &v1alpha1.TalosMaintenanceRun{
				State: v1alpha1.TalosMaintenanceCompleted, ClaimedAt: &now, LeaseReleasedAt: &now, CompletedAt: &now, Epoch: 1,
				ReleaseAuthorized: &v1alpha1.TalosMaintenanceReleaseAuthorization{ClearFence: "jita/committed", ClearFenceUID: "committed", Epoch: 1, AuthorizedAt: now},
			},
		}},
	}
	c := fake.NewClientBuilder().WithScheme(newTestScheme(t)).WithStatusSubresource(&v1alpha1.TalosUpgrade{}).
		WithObjects(recorded, committed, fresh, target).Build()
	r := &Reconciler{Client: c, APIReader: c, ClientFactory: &fakeTalosCluster{}}
	for name, want := range map[string]v1alpha1.TalosUpgradePhase{
		"recorded": v1alpha1.TalosUpgradePhaseRunning, "committed": v1alpha1.TalosUpgradePhaseRunning, "fresh": v1alpha1.TalosUpgradePhaseFailed,
	} {
		if _, err := r.Reconcile(ctx, ctrl.Request{NamespacedName: types.NamespacedName{Namespace: "jita", Name: name}}); err != nil {
			t.Fatal(err)
		}
		var got v1alpha1.TalosUpgrade
		if err := c.Get(ctx, types.NamespacedName{Namespace: "jita", Name: name}, &got); err != nil {
			t.Fatal(err)
		}
		if got.Status.Phase != want {
			t.Errorf("%s: phase %s, want %s", name, got.Status.Phase, want)
		}
	}
}
