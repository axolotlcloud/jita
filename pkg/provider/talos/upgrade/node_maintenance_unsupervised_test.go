package upgrade

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"

	"github.com/axolotlcloud/jita/api/v1alpha1"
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
