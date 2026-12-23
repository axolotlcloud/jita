package upgrade

import (
	"context"
	"errors"
	"time"

	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	ctrl "sigs.k8s.io/controller-runtime"

	"github.com/axolotlcloud/jita/api/v1alpha1"
	"github.com/axolotlcloud/jita/pkg/provider/talos"
)

const errMaintenanceNotImplemented = "this controller binds node maintenance procedures but does not run them"

func isMaintenanceLeaseClear(u *v1alpha1.TalosUpgrade) bool {
	return u.Spec.Operation == v1alpha1.TalosOperationClearMaintenanceLease || u.Spec.ClearMaintenanceLease != nil
}

// leaseClearMayHaveCommitted reports whether a ClearMaintenanceLease recorded
// a release or its target names it in an exact release authorization. Such a
// request's outcome belongs to the executor that committed it.
func (r *Reconciler) leaseClearMayHaveCommitted(ctx context.Context, u *v1alpha1.TalosUpgrade) (bool, error) {
	if u.Status.NodeMaintenance != nil && u.Status.NodeMaintenance.LeaseClear != nil {
		return true, nil
	}
	spec := u.Spec.ClearMaintenanceLease
	if spec == nil || spec.TargetUpgrade == "" {
		return false, nil
	}
	var target v1alpha1.TalosUpgrade
	if err := r.reader().Get(ctx, types.NamespacedName{Namespace: u.Namespace, Name: spec.TargetUpgrade}, &target); err != nil {
		if apierrors.IsNotFound(err) {
			return false, nil
		}
		return false, err
	}
	nm := target.Status.NodeMaintenance
	return nm != nil && nm.Run != nil && nm.Run.ReleaseAuthorized != nil && nm.Run.ReleaseAuthorized.ClearFenceUID == u.UID, nil
}

// refuseMaintenance fails a NodeMaintenance or ClearMaintenanceLease
// TalosUpgrade without any write outside its own status. The planner and
// executor land separately; until then nothing can arm. It never changes a
// maintenance object's metadata: finalizer cleanup belongs to an enabled
// executor. After a backout from a controller that runs maintenance, a run
// that is not complete, and a Lease clear that may have committed, keep their
// status untouched.
func (r *Reconciler) refuseMaintenance(ctx context.Context, u *v1alpha1.TalosUpgrade) (ctrl.Result, error) {
	if talos.MaintenanceHoldsLease(u) || maintenanceRunOpen(u) {
		return ctrl.Result{}, nil
	}
	if isMaintenanceLeaseClear(u) {
		committed, err := r.leaseClearMayHaveCommitted(ctx, u)
		if err != nil {
			return ctrl.Result{}, err
		}
		if committed {
			return ctrl.Result{}, nil
		}
	}
	if !u.DeletionTimestamp.IsZero() || u.Status.Phase.IsTerminal() {
		r.clearUpgradeState(u.UID, u.Status.AccessRequestUID)
		return ctrl.Result{}, nil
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
