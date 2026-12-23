package upgrade

import (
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
