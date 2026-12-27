package v1alpha1

import (
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
)

// TalosMaintenanceCordonAnnotation marks a Node cordoned by a NodeMaintenance
// run. Its value is that TalosUpgrade's UID. While any Node carries it, the
// Talos controller starts no other node-disrupting operation.
const TalosMaintenanceCordonAnnotation = "jita.axolotl.cloud/maintenance-cordon"

// TalosNodeMaintenanceAction is the Talos action a NodeMaintenance run takes
// on its drained node.
//
// +kubebuilder:validation:Enum=Reboot;UpgradeOS
type TalosNodeMaintenanceAction string

const (
	TalosNodeMaintenanceReboot    TalosNodeMaintenanceAction = "Reboot"
	TalosNodeMaintenanceUpgradeOS TalosNodeMaintenanceAction = "UpgradeOS"
)

// TalosNodeMaintenanceSpec configures a NodeMaintenance operation: migrate VMIs
// off one node, cordon and drain it, run Reboot or UpgradeOS on it, prove it booted again, and
// uncordon it after the health gates pass. The action blocks sit here, not in
// spec.reboot or spec.upgradeOS, so code that reads those fields never sees a
// maintenance run.
//
// +kubebuilder:validation:XValidation:rule="(self.action == 'UpgradeOS') == has(self.upgradeOS)",message="upgradeOS is required for and only allowed with action UpgradeOS"
// +kubebuilder:validation:XValidation:rule="!has(self.reboot) || self.action == 'Reboot'",message="reboot is only allowed with action Reboot"
type TalosNodeMaintenanceSpec struct {
	// Action is the Talos action to take once the node is drained.
	Action TalosNodeMaintenanceAction `json:"action"`

	// UpgradeOS configures the OS upgrade when action is UpgradeOS. The grant's
	// allowedImagePattern, maxMinorStep, maxVersion, and allowPowercycle apply
	// as they do to an UpgradeOS operation.
	// +optional
	UpgradeOS *TalosUpgradeOSSpec `json:"upgradeOS,omitempty"`

	// Reboot optionally configures the reboot when action is Reboot. Omitted
	// means mode default.
	// +optional
	Reboot *TalosRebootSpec `json:"reboot,omitempty"`
}

// TalosNodeMaintenanceStep is a NodeMaintenance run's progress on one node.
// A stopped run keeps the step it stopped at. Preflight refuses a node that
// runs jita-talos-provider, and MigrateVMIs moves live-migratable VMIs off the
// node with VirtualMachineInstanceMigrations before the cordon.
//
// +kubebuilder:validation:Enum=Pending;Preflight;MigrateVMIs;Cordon;Drain;Window;Dispatch;SafeToUncordon;Uncordon;Restored;Done
type TalosNodeMaintenanceStep string

const (
	TalosNodeMaintenanceStepPending        TalosNodeMaintenanceStep = "Pending"
	TalosNodeMaintenanceStepPreflight      TalosNodeMaintenanceStep = "Preflight"
	TalosNodeMaintenanceStepMigrateVMIs    TalosNodeMaintenanceStep = "MigrateVMIs"
	TalosNodeMaintenanceStepCordon         TalosNodeMaintenanceStep = "Cordon"
	TalosNodeMaintenanceStepDrain          TalosNodeMaintenanceStep = "Drain"
	TalosNodeMaintenanceStepWindow         TalosNodeMaintenanceStep = "Window"
	TalosNodeMaintenanceStepDispatch       TalosNodeMaintenanceStep = "Dispatch"
	TalosNodeMaintenanceStepSafeToUncordon TalosNodeMaintenanceStep = "SafeToUncordon"
	TalosNodeMaintenanceStepUncordon       TalosNodeMaintenanceStep = "Uncordon"
	TalosNodeMaintenanceStepRestored       TalosNodeMaintenanceStep = "Restored"
	TalosNodeMaintenanceStepDone           TalosNodeMaintenanceStep = "Done"
)

// TalosNodeMaintenanceStatus records the Kubernetes side of a NodeMaintenance
// run. The Talos dispatch, its fence, and its boot proof stay in
// status.nodes, as for Reboot and UpgradeOS.
type TalosNodeMaintenanceStatus struct {
	// +optional
	// +kubebuilder:validation:MaxItems=3
	Nodes []TalosNodeMaintenanceNodeStatus `json:"nodes,omitempty"`
}

// TalosNodeMaintenanceNodeStatus records one node's maintenance progress.
type TalosNodeMaintenanceNodeStatus struct {
	Name string                   `json:"name"`
	Step TalosNodeMaintenanceStep `json:"step"`
	// KubeNodeName is the Kubernetes Node that preflight matched to the
	// node's Talos endpoint.
	// +optional
	// +kubebuilder:validation:MaxLength=253
	KubeNodeName string `json:"kubeNodeName,omitempty"`
	// KubeNodeUID is the Kubernetes Node UID read at preflight. Every Node
	// write tests it.
	// +optional
	KubeNodeUID types.UID `json:"kubeNodeUID,omitempty"`
	// Marker is the cordon marker value this run set on the Node: the
	// TalosUpgrade UID.
	// +optional
	Marker string `json:"marker,omitempty"`
	// MigrateVMIs lists the VMIs observed on the target node that Step 2 must
	// migrate and verify healthy off the node before Cordon.
	// +optional
	// +kubebuilder:validation:MaxItems=16
	MigrateVMIs []TalosNodeMaintenanceVMI `json:"migrateVMIs,omitempty"`
	// Migration names the VirtualMachineInstanceMigration this run created
	// and is waiting on, if any.
	// +optional
	Migration *TalosNodeMaintenanceMigration `json:"migration,omitempty"`
	// StepStartedAt is when the current step began.
	// +optional
	StepStartedAt *metav1.Time `json:"stepStartedAt,omitempty"`
	// StepDeadline is when the current step's budget expires, persisted so
	// resumed reconciles bound their entry reads and validation backoff.
	// +optional
	StepDeadline *metav1.Time `json:"stepDeadline,omitempty"`
	// +optional
	CordonedAt *metav1.Time `json:"cordonedAt,omitempty"`
	// FirstEvictionAt is when Drain first evicted a Pod on the node.
	// +optional
	FirstEvictionAt *metav1.Time `json:"firstEvictionAt,omitempty"`
	// +optional
	UncordonedAt *metav1.Time `json:"uncordonedAt,omitempty"`
	// DoneAt is when the node reached step Done.
	// +optional
	DoneAt *metav1.Time `json:"doneAt,omitempty"`
	// LastGate summarizes the last predicate evaluated for this node.
	// +optional
	LastGate *TalosNodeMaintenanceGateSummary `json:"lastGate,omitempty"`
	// DispatchBounces counts how many times Dispatch returned to Drain because
	// an evictable Pod landed on the cordoned node after the drain.
	// +optional
	// +kubebuilder:validation:Minimum=0
	DispatchBounces int32 `json:"dispatchBounces,omitempty"`
	// +optional
	// +kubebuilder:validation:MaxLength=1024
	Message string `json:"message,omitempty"`
}

// TalosNodeMaintenanceVMI identifies a VirtualMachineInstance that preflight
// saw on the target node and Step 2 must verify migrated off it before Cordon.
type TalosNodeMaintenanceVMI struct {
	// +kubebuilder:validation:MaxLength=63
	Namespace string `json:"namespace"`
	// +kubebuilder:validation:MaxLength=253
	Name string `json:"name"`
	// UID is the VMI UID observed when the obligation was recorded.
	// +optional
	UID types.UID `json:"uid,omitempty"`
	// MigrationStartedAt is the run's intent to migrate this VMI, persisted
	// before it creates the migration. Once it is set the run never creates
	// another migration: a resume adopts the run's visible migration or
	// stops for an operator.
	// +optional
	MigrationStartedAt *metav1.Time `json:"migrationStartedAt,omitempty"`
	// MigratedAt is when this run verified this VMI's migration completed off
	// the target node.
	// +optional
	MigratedAt *metav1.Time `json:"migratedAt,omitempty"`
}

// TalosNodeMaintenanceMigration identifies one VirtualMachineInstanceMigration.
type TalosNodeMaintenanceMigration struct {
	// +kubebuilder:validation:MaxLength=63
	Namespace string `json:"namespace"`
	// +kubebuilder:validation:MaxLength=253
	Name string `json:"name"`
	// +kubebuilder:validation:MaxLength=253
	VMIName string    `json:"vmiName"`
	UID     types.UID `json:"uid"`
}

// TalosNodeMaintenanceGateSummary is a bounded summary of one predicate
// evaluation.
type TalosNodeMaintenanceGateSummary struct {
	Predicate  TalosMaintenancePredicateName `json:"predicate"`
	Passed     bool                          `json:"passed"`
	ObservedAt metav1.Time                   `json:"observedAt"`
	// ValidUntil is when the evaluation's freshest input goes stale.
	// +optional
	ValidUntil *metav1.Time `json:"validUntil,omitempty"`
	// Failing lists the blocking gates that did not pass.
	// +optional
	// +kubebuilder:validation:MaxItems=16
	// +kubebuilder:validation:items:MaxLength=63
	Failing []string `json:"failing,omitempty"`
}
