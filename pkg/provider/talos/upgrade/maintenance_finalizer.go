package upgrade

import (
	"context"
	"fmt"
	"slices"

	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/controller/controllerutil"

	"github.com/axolotlcloud/jita/api/v1alpha1"
)

// MaintenanceFinalizer retains a NodeMaintenance TalosUpgrade until its run
// is complete. It is distinct from TalosUpgradeFinalizer, which controllers
// predating node maintenance remove from any terminal TalosUpgrade, so a
// backout cannot drop the only record of a held Lease epoch. The Talos
// admission policy refuses to remove it while the run is open.
const MaintenanceFinalizer = "jita.axolotl.cloud/talos-maintenance"

// maintenanceRunOpen reports whether u has a maintenance run that has not
// completed: its journal must stay, and so must its finalizer.
func maintenanceRunOpen(u *v1alpha1.TalosUpgrade) bool {
	nm := u.Status.NodeMaintenance
	return nm != nil && nm.Run != nil && nm.Run.CompletedAt == nil
}

// patchMaintenanceFinalizer adds or removes MaintenanceFinalizer with an
// optimistic lock. Removal re-checks the latest object and never removes the
// finalizer of an open run.
func (r *Reconciler) patchMaintenanceFinalizer(ctx context.Context, u *v1alpha1.TalosUpgrade, add bool) error {
	if controllerutil.ContainsFinalizer(u, MaintenanceFinalizer) == add {
		return nil
	}
	writeCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), statusPersistTimeout)
	defer cancel()
	candidate := u.DeepCopy()
	for attempt := 0; attempt < 3; attempt++ {
		if controllerutil.ContainsFinalizer(candidate, MaintenanceFinalizer) == add {
			u.Finalizers = slices.Clone(candidate.Finalizers)
			u.ResourceVersion = candidate.ResourceVersion
			return nil
		}
		if !add && maintenanceRunOpen(candidate) {
			return fmt.Errorf("refusing to remove %s: the maintenance run is not complete", MaintenanceFinalizer)
		}
		base := candidate.DeepCopy()
		if add {
			controllerutil.AddFinalizer(candidate, MaintenanceFinalizer)
		} else {
			controllerutil.RemoveFinalizer(candidate, MaintenanceFinalizer)
		}
		err := r.Patch(writeCtx, candidate, client.MergeFromWithOptions(base, client.MergeFromWithOptimisticLock{}))
		if err == nil {
			u.Finalizers = slices.Clone(candidate.Finalizers)
			u.ResourceVersion = candidate.ResourceVersion
			return nil
		}
		if apierrors.IsNotFound(err) {
			if add {
				return fmt.Errorf("%w: TalosUpgrade %s/%s", errUpgradeReplaced, u.Namespace, u.Name)
			}
			return nil
		}
		if !apierrors.IsConflict(err) {
			return fmt.Errorf("%w: maintenance finalizer: %w", errStatusPersist, err)
		}
		var latest v1alpha1.TalosUpgrade
		if gErr := r.reader().Get(writeCtx, client.ObjectKeyFromObject(u), &latest); gErr != nil {
			if apierrors.IsNotFound(gErr) && !add {
				return nil
			}
			return fmt.Errorf("%w: %w", errStatusPersist, gErr)
		}
		if latest.UID != u.UID {
			return fmt.Errorf("%w: TalosUpgrade %s/%s", errUpgradeReplaced, u.Namespace, u.Name)
		}
		if add && !latest.DeletionTimestamp.IsZero() {
			return fmt.Errorf("%w: TalosUpgrade %s/%s is being deleted", errUpgradeReplaced, u.Namespace, u.Name)
		}
		candidate = latest.DeepCopy()
	}
	return errStaleStatusWrite
}
