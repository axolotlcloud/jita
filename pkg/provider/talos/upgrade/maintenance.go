package upgrade

import (
	"context"
	"errors"
	"time"

	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	ctrl "sigs.k8s.io/controller-runtime"

	"github.com/axolotlcloud/jita/api/v1alpha1"
	"github.com/axolotlcloud/jita/pkg/provider/talos"
)

const errMaintenanceNotImplemented = "this controller binds node maintenance procedures but does not run them"

func isMaintenanceLeaseClear(u *v1alpha1.TalosUpgrade) bool {
	return u.Spec.Operation == v1alpha1.TalosOperationClearMaintenanceLease || u.Spec.ClearMaintenanceLease != nil
}

// refuseMaintenance fails a NodeMaintenance or ClearMaintenanceLease
// TalosUpgrade without any write outside its own status. The planner and
// executor land separately; until then nothing can arm. After a backout from
// a controller that runs maintenance, a run that is not complete keeps its
// finalizer and status untouched.
func (r *Reconciler) refuseMaintenance(ctx context.Context, u *v1alpha1.TalosUpgrade) (ctrl.Result, error) {
	if talos.MaintenanceHoldsLease(u) || maintenanceRunOpen(u) {
		return ctrl.Result{}, nil
	}
	if !u.DeletionTimestamp.IsZero() || u.Status.Phase.IsTerminal() {
		r.clearUpgradeState(u.UID, u.Status.AccessRequestUID)
		if err := r.removeFinalizer(ctx, u); err != nil {
			return ctrl.Result{}, err
		}
		return ctrl.Result{}, r.patchMaintenanceFinalizer(ctx, u, false)
	}
	now := metav1.NewTime(r.now())
	u.Status.Phase = v1alpha1.TalosUpgradePhaseFailed
	u.Status.CompletedAt = &now
	u.Status.Message = errMaintenanceNotImplemented
	meta.SetStatusCondition(&u.Status.Conditions, metav1.Condition{
		Type:               v1alpha1.ConditionTalosUpgradeComplete,
		Status:             metav1.ConditionFalse,
		ObservedGeneration: u.Generation,
		Reason:             string(v1alpha1.TalosUpgradePhaseFailed),
		Message:            u.Status.Message,
	})
	if err := r.persistStatus(ctx, u); err != nil {
		if errors.Is(err, errAlreadyTerminal) || errors.Is(err, errUpgradeReplaced) {
			return ctrl.Result{}, nil
		}
		if errors.Is(err, errStaleStatusWrite) {
			return ctrl.Result{RequeueAfter: 100 * time.Millisecond}, nil
		}
		return ctrl.Result{}, err
	}
	return ctrl.Result{}, nil
}
