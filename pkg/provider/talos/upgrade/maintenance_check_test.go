package upgrade

import (
	"context"
	"slices"
	"testing"
	"time"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"

	"github.com/axolotlcloud/jita/api/v1alpha1"
	"github.com/axolotlcloud/jita/pkg/provider/talos"
)

type maintenanceLogProber struct{}

func (maintenanceLogProber) Probe(context.Context, string, string, string) error { return nil }

func maintenanceReconcilerGrantConfig() map[string]any {
	return map[string]any{
		"mode":        "controller",
		"operation":   "Reboot",
		"endpoints":   map[string]string{"cp-1": "10.0.0.1:50000"},
		"maintenance": map[string]any{},
	}
}

func TestReconcilerMaintenanceCheckReadOnly(t *testing.T) {
	fc, tu, _, _, _, cluster, rec, _ := setupFixture(t, fixtureOpts{
		operation:   v1alpha1.TalosOperationReboot,
		nodes:       []string{"cp-1"},
		reboot:      &v1alpha1.TalosRebootSpec{},
		maintenance: &v1alpha1.TalosMaintenanceSpec{DryRun: true},
		grantCfg:    maintenanceReconcilerGrantConfig(),
	})
	rec.LogProber = maintenanceLogProber{}

	res, err := rec.Reconcile(context.Background(), ctrl.Request{NamespacedName: client.ObjectKeyFromObject(tu)})
	if err != nil {
		t.Fatalf("Reconcile: %v", err)
	}
	if res.RequeueAfter != 0 {
		t.Fatalf("expected completed maintenance check without requeue, got %+v", res)
	}

	var got v1alpha1.TalosUpgrade
	if err := fc.Get(context.Background(), client.ObjectKeyFromObject(tu), &got); err != nil {
		t.Fatal(err)
	}
	if got.Status.Phase != v1alpha1.TalosUpgradePhaseSucceeded {
		t.Fatalf("expected Succeeded, got %s (%s)", got.Status.Phase, got.Status.Message)
	}
	if got.Status.Maintenance == nil || len(got.Status.Maintenance.Predicates) != 4 {
		t.Fatalf("expected all four maintenance predicates recorded, got %+v", got.Status.Maintenance)
	}
	if got.Status.Maintenance.Node != "cp-1" {
		t.Fatalf("expected maintenance status for cp-1, got %q", got.Status.Maintenance.Node)
	}
	if len(got.Status.Nodes) != 1 || got.Status.Nodes[0].Phase != v1alpha1.TalosNodePhaseSkipped {
		t.Fatalf("expected skipped node status, got %+v", got.Status.Nodes)
	}
	if slices.Contains(got.Finalizers, TalosUpgradeFinalizer) {
		t.Fatalf("maintenance check must not add the fence finalizer, got %v", got.Finalizers)
	}
	if len(cluster.events) != 0 {
		t.Fatalf("maintenance check must not send any mutating Talos RPC, got events %v", cluster.events)
	}
	roles := cluster.rolesUsed()
	if len(roles) == 0 {
		t.Fatal("expected an os:reader Talos client for the maintenance check")
	}
	for _, role := range roles {
		if role != talos.RoleReader {
			t.Fatalf("maintenance check must only mint os:reader, got roles %v", roles)
		}
	}
}

func TestReconcilerMaintenanceCheckMutualExclusion(t *testing.T) {
	t.Run("runs while another operation is active", func(t *testing.T) {
		fc, tu, _, _, _, cluster, rec, clk := setupFixture(t, fixtureOpts{
			operation:   v1alpha1.TalosOperationReboot,
			nodes:       []string{"cp-1"},
			reboot:      &v1alpha1.TalosRebootSpec{},
			maintenance: &v1alpha1.TalosMaintenanceSpec{DryRun: true},
			grantCfg:    maintenanceReconcilerGrantConfig(),
		})
		rec.LogProber = maintenanceLogProber{}

		active := &v1alpha1.TalosUpgrade{
			ObjectMeta: metav1.ObjectMeta{
				Name:              "op-active",
				Namespace:         "jita",
				UID:               "tu-uid-active",
				CreationTimestamp: metav1.NewTime(clk.Add(-10 * time.Second)),
			},
			Spec: v1alpha1.TalosUpgradeSpec{
				Requester:    v1alpha1.ServiceAccountReference{Namespace: "agents", Name: "upgrader"},
				RequesterUID: "sa-uid-1",
				Operation:    v1alpha1.TalosOperationUpgradeOS,
				Nodes:        []string{"cp-2"},
				UpgradeOS:    &v1alpha1.TalosUpgradeOSSpec{Image: "factory.talos.dev/installer/abc:v1.12.0"},
			},
		}
		if err := fc.Create(context.Background(), active); err != nil {
			t.Fatal(err)
		}
		active.Status.Phase = v1alpha1.TalosUpgradePhaseRunning
		if err := fc.Status().Update(context.Background(), active); err != nil {
			t.Fatal(err)
		}

		res, err := rec.Reconcile(context.Background(), ctrl.Request{NamespacedName: client.ObjectKeyFromObject(tu)})
		if err != nil {
			t.Fatalf("Reconcile: %v", err)
		}
		if res.RequeueAfter != 0 {
			t.Fatalf("maintenance check must not wait for another operation, got %+v", res)
		}
		var got v1alpha1.TalosUpgrade
		if err := fc.Get(context.Background(), client.ObjectKeyFromObject(tu), &got); err != nil {
			t.Fatal(err)
		}
		if got.Status.Phase != v1alpha1.TalosUpgradePhaseSucceeded || got.Status.Maintenance == nil {
			t.Fatalf("expected Succeeded maintenance check alongside an active operation, got %s (%s)", got.Status.Phase, got.Status.Message)
		}
		if len(cluster.events) != 0 {
			t.Fatalf("maintenance check must not send mutating RPCs, got %v", cluster.events)
		}
	})

	t.Run("does not block another operation", func(t *testing.T) {
		fc, tu, _, _, _, cluster, rec, clk := setupFixture(t, fixtureOpts{
			operation: v1alpha1.TalosOperationUpgradeOS,
			nodes:     []string{"cp-1"},
			upgradeOS: &v1alpha1.TalosUpgradeOSSpec{Image: "factory.talos.dev/installer/abc:v1.12.0"},
			grantCfg: map[string]any{
				"mode":                "controller",
				"operation":           "UpgradeOS",
				"endpoints":           map[string]string{"cp-1": "10.0.0.1:50000"},
				"allowedImagePattern": `^factory\.talos\.dev/installer/abc:v1\.[0-9]+\.[0-9]+$`,
				"maxMinorStep":        1,
				"maxVersion":          "v1.12.9",
			},
		})

		maintenance := &v1alpha1.TalosUpgrade{
			ObjectMeta: metav1.ObjectMeta{
				Name:              "maintenance-active",
				Namespace:         "jita",
				UID:               "tu-uid-maintenance-active",
				CreationTimestamp: metav1.NewTime(clk.Add(-10 * time.Second)),
			},
			Spec: v1alpha1.TalosUpgradeSpec{
				Requester:    v1alpha1.ServiceAccountReference{Namespace: "agents", Name: "upgrader"},
				RequesterUID: "sa-uid-1",
				Operation:    v1alpha1.TalosOperationReboot,
				Nodes:        []string{"cp-2"},
				Reboot:       &v1alpha1.TalosRebootSpec{},
				Maintenance:  &v1alpha1.TalosMaintenanceSpec{DryRun: true},
			},
		}
		if err := fc.Create(context.Background(), maintenance); err != nil {
			t.Fatal(err)
		}
		maintenance.Status.Phase = v1alpha1.TalosUpgradePhaseRunning
		if err := fc.Status().Update(context.Background(), maintenance); err != nil {
			t.Fatal(err)
		}

		res, err := rec.Reconcile(context.Background(), ctrl.Request{NamespacedName: client.ObjectKeyFromObject(tu)})
		if err != nil {
			t.Fatalf("Reconcile: %v", err)
		}
		if res.RequeueAfter != 0 {
			t.Fatalf("operation must not be blocked by an active maintenance check, got %+v", res)
		}
		var got v1alpha1.TalosUpgrade
		if err := fc.Get(context.Background(), client.ObjectKeyFromObject(tu), &got); err != nil {
			t.Fatal(err)
		}
		if got.Status.Phase != v1alpha1.TalosUpgradePhaseSucceeded {
			t.Fatalf("expected UpgradeOS Succeeded while maintenance check exists, got %s (%s)", got.Status.Phase, got.Status.Message)
		}
		if !slices.Equal(cluster.events, []string{"upgrade:10.0.0.1:50000"}) {
			t.Fatalf("expected UpgradeOS to dispatch despite maintenance check, got %v", cluster.events)
		}
	})
}
