package v1alpha1

import (
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
)

// TalosUpgradeOperation identifies which bounded action a TalosUpgrade
// requests from the in-cluster Talos controller.
//
// +kubebuilder:validation:Enum=UpgradeOS;UpgradeK8s;Reboot;EtcdSnapshot;ClearFence;Rollback;NodeMaintenance;ConfigPatch
type TalosUpgradeOperation string

const (
	TalosOperationUpgradeOS    TalosUpgradeOperation = "UpgradeOS"
	TalosOperationUpgradeK8s   TalosUpgradeOperation = "UpgradeK8s"
	TalosOperationReboot       TalosUpgradeOperation = "Reboot"
	TalosOperationEtcdSnapshot TalosUpgradeOperation = "EtcdSnapshot"
	TalosOperationClearFence   TalosUpgradeOperation = "ClearFence"
	TalosOperationRollback     TalosUpgradeOperation = "Rollback"
	// TalosOperationNodeMaintenance cordons and drains one node, reboots or
	// upgrades it, and uncordons it. It is a distinct value so that no schema
	// or executor predating it can read a maintenance run as a Reboot.
	TalosOperationNodeMaintenance TalosUpgradeOperation = "NodeMaintenance"
	// TalosOperationConfigPatch previews an allowlisted machine config patch.
	// jita does not apply it.
	TalosOperationConfigPatch TalosUpgradeOperation = "ConfigPatch"
)

// TalosRebootMode selects the reboot behavior for UpgradeOS and Reboot.
//
// +kubebuilder:validation:Enum=default;powercycle
type TalosRebootMode string

const (
	TalosRebootModeDefault    TalosRebootMode = "default"
	TalosRebootModePowercycle TalosRebootMode = "powercycle"
)

// TalosUpgradePhase is the lifecycle state of a TalosUpgrade.
//
// +kubebuilder:validation:Enum=WaitingForApproval;Authorized;Running;Succeeded;Failed;Cancelled
type TalosUpgradePhase string

const (
	TalosUpgradePhaseWaitingForApproval TalosUpgradePhase = "WaitingForApproval"
	TalosUpgradePhaseAuthorized         TalosUpgradePhase = "Authorized"
	TalosUpgradePhaseRunning            TalosUpgradePhase = "Running"
	TalosUpgradePhaseSucceeded          TalosUpgradePhase = "Succeeded"
	TalosUpgradePhaseFailed             TalosUpgradePhase = "Failed"
	TalosUpgradePhaseCancelled          TalosUpgradePhase = "Cancelled"
)

// IsTerminal reports whether the TalosUpgrade has finished and will not run again.
func (p TalosUpgradePhase) IsTerminal() bool {
	switch p {
	case TalosUpgradePhaseSucceeded, TalosUpgradePhaseFailed, TalosUpgradePhaseCancelled:
		return true
	}
	return false
}

// TalosUpgradeNodePhase tracks the state of a single node within a rolling
// TalosUpgrade.
//
// +kubebuilder:validation:Enum=Pending;PreFlight;Upgrading;RollingBack;Rebooting;WaitingForReady;HealthCheck;Snapshotting;Succeeded;Failed;Skipped
type TalosUpgradeNodePhase string

const (
	TalosNodePhasePending         TalosUpgradeNodePhase = "Pending"
	TalosNodePhasePreFlight       TalosUpgradeNodePhase = "PreFlight"
	TalosNodePhaseUpgrading       TalosUpgradeNodePhase = "Upgrading"
	TalosNodePhaseRollingBack     TalosUpgradeNodePhase = "RollingBack"
	TalosNodePhaseRebooting       TalosUpgradeNodePhase = "Rebooting"
	TalosNodePhaseWaitingForReady TalosUpgradeNodePhase = "WaitingForReady"
	TalosNodePhaseHealthCheck     TalosUpgradeNodePhase = "HealthCheck"
	TalosNodePhaseSnapshotting    TalosUpgradeNodePhase = "Snapshotting"
	TalosNodePhaseSucceeded       TalosUpgradeNodePhase = "Succeeded"
	TalosNodePhaseFailed          TalosUpgradeNodePhase = "Failed"
	TalosNodePhaseSkipped         TalosUpgradeNodePhase = "Skipped"
)

const (
	// ConditionTalosUpgradeAuthorized is True once a jita AccessRequest has
	// bound and authorized this TalosUpgrade.
	ConditionTalosUpgradeAuthorized = "Authorized"
	// ConditionTalosUpgradePreFlight is True once cluster pre-flight checks
	// (quorum, node readiness, version guardrails) have passed.
	ConditionTalosUpgradePreFlight = "PreFlight"
	// ConditionTalosUpgradeComplete is True when the operation succeeded and
	// False if it failed or was cancelled.
	ConditionTalosUpgradeComplete = "Complete"
	// ConditionTalosTargetFenceCleared is True on a ClearFence once it has
	// cleared its target's dispatch fence. Its message is the recovery the
	// target's stop left to an operator, kept here because the target may be
	// deleted once its finalizer is released.
	ConditionTalosTargetFenceCleared = "TargetFenceCleared"
)

// TalosUpgradeSpec defines the requested bounded Talos operation. The entire
// spec is immutable after creation so an agent cannot alter the requester,
// operation, target nodes, image, or version after requesting or receiving
// jita approval.
//
// +kubebuilder:validation:XValidation:rule="self == oldSelf",message="spec is immutable"
// +kubebuilder:validation:XValidation:rule="self.operation != 'UpgradeOS' || (has(self.upgradeOS) && !has(self.upgradeK8s) && !has(self.reboot) && !has(self.etcdSnapshot) && !has(self.clearFence) && !has(self.rollback) && !has(self.configPatch) && has(self.nodes) && size(self.nodes) > 0)",message="UpgradeOS requires upgradeOS and at least one node, and forbids other operation blocks"
// +kubebuilder:validation:XValidation:rule="self.operation != 'UpgradeK8s' || (has(self.upgradeK8s) && !has(self.upgradeOS) && !has(self.reboot) && !has(self.etcdSnapshot) && !has(self.clearFence) && !has(self.rollback) && !has(self.configPatch))",message="UpgradeK8s requires upgradeK8s and forbids other operation blocks"
// +kubebuilder:validation:XValidation:rule="self.operation != 'Reboot' || (has(self.reboot) && !has(self.upgradeOS) && !has(self.upgradeK8s) && !has(self.etcdSnapshot) && !has(self.clearFence) && !has(self.rollback) && !has(self.configPatch) && has(self.nodes) && size(self.nodes) > 0)",message="Reboot requires reboot and at least one node, and forbids other operation blocks"
// +kubebuilder:validation:XValidation:rule="self.operation != 'EtcdSnapshot' || (has(self.etcdSnapshot) && !has(self.upgradeOS) && !has(self.upgradeK8s) && !has(self.reboot) && !has(self.clearFence) && !has(self.rollback) && !has(self.configPatch) && has(self.nodes) && size(self.nodes) == 1)",message="EtcdSnapshot requires etcdSnapshot and exactly one node, and forbids other operation blocks"
// +kubebuilder:validation:XValidation:rule="self.operation != 'ClearFence' || (has(self.clearFence) && !has(self.upgradeOS) && !has(self.upgradeK8s) && !has(self.reboot) && !has(self.etcdSnapshot) && !has(self.rollback) && !has(self.configPatch) && (!has(self.nodes) || size(self.nodes) == 0))",message="ClearFence requires clearFence, forbids nodes, and forbids other operation blocks"
// +kubebuilder:validation:XValidation:rule="self.operation != 'Rollback' || (has(self.rollback) && !has(self.upgradeOS) && !has(self.upgradeK8s) && !has(self.reboot) && !has(self.etcdSnapshot) && !has(self.clearFence) && !has(self.configPatch) && has(self.nodes) && size(self.nodes) == 1)",message="Rollback requires rollback and exactly one node, and forbids other operation blocks"
// +kubebuilder:validation:XValidation:rule="self.operation != 'ConfigPatch' || (has(self.configPatch) && !has(self.upgradeOS) && !has(self.upgradeK8s) && !has(self.reboot) && !has(self.etcdSnapshot) && !has(self.clearFence) && !has(self.rollback) && has(self.nodes) && size(self.nodes) == 1)",message="ConfigPatch requires configPatch and exactly one node, and forbids other operation blocks"
// +kubebuilder:validation:XValidation:rule="!has(self.maintenance) || (self.operation == 'Reboot' && has(self.nodes) && size(self.nodes) == 1)",message="maintenance requires operation Reboot and exactly one node"
// +kubebuilder:validation:XValidation:rule="has(self.nodeMaintenance) == (self.operation == 'NodeMaintenance')",message="nodeMaintenance is required for and only allowed with operation NodeMaintenance"
// +kubebuilder:validation:XValidation:rule="self.operation != 'NodeMaintenance' || (!has(self.upgradeOS) && !has(self.upgradeK8s) && !has(self.reboot) && !has(self.etcdSnapshot) && !has(self.clearFence) && !has(self.rollback) && !has(self.configPatch) && has(self.nodes) && size(self.nodes) == 1)",message="NodeMaintenance requires exactly one node and forbids other operation blocks"
type TalosUpgradeSpec struct {
	// Requester is the ServiceAccount creating this TalosUpgrade. Admission
	// enforces that it matches the calling ServiceAccount, and the Talos
	// provider requires the authorizing AccessRequest to belong to the same
	// ServiceAccount.
	Requester ServiceAccountReference `json:"requester"`

	// RequesterUID is the UID of the creating ServiceAccount. Admission
	// enforces that it equals request.userInfo.uid at creation so a deleted
	// and recreated ServiceAccount of the same name cannot hijack this object.
	// +kubebuilder:validation:MinLength=1
	// +kubebuilder:validation:MaxLength=64
	RequesterUID string `json:"requesterUID"`

	// Operation selects the bounded Talos action to run: UpgradeOS,
	// UpgradeK8s, Reboot, EtcdSnapshot, ClearFence, Rollback,
	// NodeMaintenance, or ConfigPatch.
	Operation TalosUpgradeOperation `json:"operation"`

	// Nodes lists the logical node names (matching keys in the grant's
	// config.endpoints) to operate on sequentially, one node at a time.
	// Required for UpgradeOS and Reboot; must contain exactly one node for
	// EtcdSnapshot, Rollback, NodeMaintenance, and ConfigPatch; optional for
	// UpgradeK8s;
	// forbidden for ClearFence.
	// +optional
	// +kubebuilder:validation:MaxItems=64
	// +kubebuilder:validation:items:MinLength=1
	// +kubebuilder:validation:items:MaxLength=63
	// +kubebuilder:validation:items:Pattern=`^[a-zA-Z0-9][a-zA-Z0-9._-]{0,62}$`
	Nodes []string `json:"nodes,omitempty"`

	// UpgradeOS configures a rolling Talos OS upgrade. The controller always
	// enforces preserve=true, stage=false, and force=false.
	// +optional
	UpgradeOS *TalosUpgradeOSSpec `json:"upgradeOS,omitempty"`

	// UpgradeK8s configures a Kubernetes control-plane static pod
	// (kube-apiserver, kube-controller-manager, kube-scheduler) and kubelet
	// upgrade through the Talos API. It never syncs CoreDNS or other Talos
	// bootstrap manifests; a maintainer runs `talosctl upgrade-k8s --to <version>`
	// separately to sync them. The controller pins official upstream image
	// registries and never accepts arbitrary container images or machine config
	// patches.
	// +optional
	UpgradeK8s *TalosUpgradeK8sSpec `json:"upgradeK8s,omitempty"`

	// Reboot configures a rolling node reboot (default or powercycle).
	// +optional
	Reboot *TalosRebootSpec `json:"reboot,omitempty"`

	// EtcdSnapshot requests a single-node etcd snapshot stored exclusively in
	// the controller's configured snapshot directory. Snapshot bytes are never
	// returned to the requester because etcd snapshots contain cluster Secrets
	// including the Talos signing CA.
	// +optional
	EtcdSnapshot *TalosEtcdSnapshotSpec `json:"etcdSnapshot,omitempty"`

	// ClearFence requests clearing a dispatch fence on a terminal or deleting
	// TalosUpgrade in the same namespace after human review of read-only
	// evidence. ClearFence never calls any mutating Talos RPC.
	// +optional
	ClearFence *TalosClearFenceSpec `json:"clearFence,omitempty"`

	// Rollback requests rolling a single node back to the previous Talos OS
	// version recorded by a Succeeded or Failed UpgradeOS TalosUpgrade in the
	// same namespace. Kubernetes rollbacks are not supported.
	// +optional
	Rollback *TalosRollbackSpec `json:"rollback,omitempty"`

	// Maintenance turns the operation into a read-only node maintenance check.
	// The controller evaluates the maintenance predicates (pre-disruption,
	// degraded window, safe to uncordon, restored) for the single target node
	// and records them in status.maintenance. It takes no lock, holds no
	// dispatch fence, writes nothing outside this object's status, and never
	// calls a mutating Talos RPC. Only dryRun: true is supported.
	// +optional
	Maintenance *TalosMaintenanceSpec `json:"maintenance,omitempty"`

	// NodeMaintenance configures a NodeMaintenance operation on exactly one
	// node.
	// +optional
	NodeMaintenance *TalosNodeMaintenanceSpec `json:"nodeMaintenance,omitempty"`

	// ConfigPatch requests a preview of allowlisted machine config edits on
	// exactly one node. The controller reads the node's active machine config,
	// applies the edits in memory, and publishes a redacted leaf-level diff and
	// plan digest in status.configPatch. jita never applies a ConfigPatch.
	// +optional
	ConfigPatch *TalosConfigPatchSpec `json:"configPatch,omitempty"`
}

// TalosMaintenanceSpec configures a node maintenance check.
type TalosMaintenanceSpec struct {
	// DryRun must be true: the check observes the cluster and changes nothing.
	// +kubebuilder:validation:XValidation:rule="self == true",message="only dryRun: true is supported"
	DryRun bool `json:"dryRun"`
}

// TalosConfigPatchOp is the edit operation for one machine config leaf.
//
// +kubebuilder:validation:Enum=add;replace
type TalosConfigPatchOp string

const (
	// TalosConfigPatchAdd sets a leaf that does not exist yet.
	TalosConfigPatchAdd TalosConfigPatchOp = "add"
	// TalosConfigPatchReplace changes an existing scalar leaf.
	TalosConfigPatchReplace TalosConfigPatchOp = "replace"
)

// TalosConfigPatchSpec lists typed machine config edits. Each path must be
// allowlisted by the grant's config.configPatch.allowedEdits.
type TalosConfigPatchSpec struct {
	// Edits are applied in order to the node's active machine config.
	// +kubebuilder:validation:MinItems=1
	// +kubebuilder:validation:MaxItems=8
	// +listType=atomic
	Edits []TalosConfigPatchEdit `json:"edits"`
}

// TalosConfigPatchEdit sets one string leaf of the v1alpha1 machine config.
type TalosConfigPatchEdit struct {
	// Op is add (the leaf must not exist) or replace (the leaf must exist and
	// be a scalar).
	Op TalosConfigPatchOp `json:"op"`

	// Path is an RFC 6901 JSON pointer into the v1alpha1 machine config
	// document, such as /cluster/etcd/image. Escapes, array indexes, and
	// segments other than letters, digits, and dashes are rejected.
	// +kubebuilder:validation:MinLength=2
	// +kubebuilder:validation:MaxLength=256
	// +kubebuilder:validation:Pattern=`^(/[A-Za-z][A-Za-z0-9-]{0,62}){1,8}$`
	Path string `json:"path"`

	// Value is the new string value. It must match the grant's valuePattern
	// for this path.
	// +kubebuilder:validation:MinLength=1
	// +kubebuilder:validation:MaxLength=512
	// +kubebuilder:validation:Pattern=`^[!-~]+$`
	Value string `json:"value"`
}

// TalosConfigPatchOldValueState says what a preview shows of a leaf's
// current value.
// +kubebuilder:validation:Enum=Absent;Shown;Withheld
type TalosConfigPatchOldValueState string

const (
	// TalosConfigPatchOldValueAbsent means the leaf does not exist yet.
	TalosConfigPatchOldValueAbsent TalosConfigPatchOldValueState = "Absent"
	// TalosConfigPatchOldValueShown means the leaf exists and its current
	// value is one of the leaf's vetted public literals, shown in oldValue.
	TalosConfigPatchOldValueShown TalosConfigPatchOldValueState = "Shown"
	// TalosConfigPatchOldValueWithheld means the leaf exists but its current
	// value is not a vetted public literal, so it is not shown.
	TalosConfigPatchOldValueWithheld TalosConfigPatchOldValueState = "Withheld"
)

// TalosConfigPatchChange is one leaf of a ConfigPatch preview. Values are
// shown only when they are vetted public literals for the leaf.
// +kubebuilder:validation:XValidation:rule="self.oldValueState == 'Shown' ? has(self.oldValue) : !has(self.oldValue)",message="oldValue is set exactly when oldValueState is Shown"
type TalosConfigPatchChange struct {
	Path string             `json:"path"`
	Op   TalosConfigPatchOp `json:"op"`
	// OldValueState is Absent when the leaf does not exist, Shown when its
	// current value is in oldValue, and Withheld when the leaf exists but its
	// value is not a vetted public literal.
	OldValueState TalosConfigPatchOldValueState `json:"oldValueState"`
	// OldValue is the current value, set only when oldValueState is Shown.
	// +optional
	OldValue *string `json:"oldValue,omitempty"`
	NewValue string  `json:"newValue"`
}

// TalosConfigPatchPreview is the read-only ConfigPatch plan for one pending
// AccessRequest. It never contains machine config bytes, secret values, or
// free-form strings the node reported: the node is named by its catalog label
// and endpoint, its reported identity and boot proof are committed to by
// nodeEvidenceSHA256, and the baseline and candidate are committed to by
// SHA-256 over their whole raw bytes. Revision, planDigest, gatheredAt, and
// validUntil have the same meaning as AccessRequest plan metadata.
type TalosConfigPatchPreview struct {
	AccessRequestName string    `json:"accessRequestName"`
	AccessRequestUID  types.UID `json:"accessRequestUID"`
	// Node is the node's name in the grant's endpoints, not a name the node
	// reported.
	Node     string `json:"node"`
	Endpoint string `json:"endpoint"`
	// TalosReleaseLine is the supported Talos release line the node's
	// reported version belongs to, as the provider's own literal: v1.10 or
	// v1.11. The full reported version, including its patch number, is never
	// published; nodeEvidenceSHA256 commits to it.
	// +kubebuilder:validation:Enum=v1.10;v1.11
	TalosReleaseLine string `json:"talosReleaseLine"`
	// NodeEvidenceSHA256 is sha256:<hex> over the node's reported hostname,
	// hardware UUID, full Talos version, and boot proof together with the whole raw
	// active machine config. It lets a later step check that it sees the same
	// node, boot, and config without publishing what the node reported.
	// +kubebuilder:validation:Pattern=`^sha256:[0-9a-f]{64}$`
	NodeEvidenceSHA256 string `json:"nodeEvidenceSHA256"`
	// BaselineSHA256 is sha256:<hex> of the active machine config bytes.
	BaselineSHA256 string `json:"baselineSHA256"`
	// CandidateSHA256 is sha256:<hex> of the patched machine config bytes.
	CandidateSHA256 string                   `json:"candidateSHA256"`
	Changes         []TalosConfigPatchChange `json:"changes"`
	Revision        string                   `json:"revision"`
	PlanDigest      string                   `json:"planDigest"`
	GatheredAt      metav1.Time              `json:"gatheredAt"`
	// ValidUntil is gatheredAt plus the preview TTL, or the AccessRequest's
	// pending deadline if that is earlier.
	ValidUntil metav1.Time `json:"validUntil"`
}

// TalosUpgradeOSSpec configures an UpgradeOS operation.
type TalosUpgradeOSSpec struct {
	// Image is the Talos installer image reference (for example a pinned Image
	// Factory SecureBoot schematic image with a semver tag). Digest-pinned
	// references (@...) are rejected.
	// +kubebuilder:validation:MinLength=1
	// +kubebuilder:validation:MaxLength=512
	// +kubebuilder:validation:Pattern=`^[^@\s]+$`
	Image string `json:"image"`

	// RebootMode optionally selects "default" or "powercycle". Defaults to
	// "default". Powercycle requires allowPowercycle: true in the grant config.
	// +optional
	RebootMode TalosRebootMode `json:"rebootMode,omitempty"`
}

// TalosUpgradeK8sSpec configures an UpgradeK8s operation.
type TalosUpgradeK8sSpec struct {
	// ToVersion is the target Kubernetes semver (for example "1.34.1" or
	// "v1.34.1"). Must be a same-minor patch bump or at most +1 minor version.
	// +kubebuilder:validation:MinLength=1
	// +kubebuilder:validation:MaxLength=32
	// +kubebuilder:validation:Pattern=`^v?[0-9]+\.[0-9]+\.[0-9]+$`
	ToVersion string `json:"toVersion"`

	// DryRun runs the shared read-only preflight with os:reader, without
	// modifying nodes. Checks that need os:admin run only during a live upgrade.
	// The dry-run summary is recorded in status.message.
	// +optional
	DryRun bool `json:"dryRun,omitempty"`
}

// TalosRebootSpec configures a rolling Reboot operation.
type TalosRebootSpec struct {
	// Mode optionally selects "default" or "powercycle". Defaults to "default".
	// Powercycle requires allowPowercycle: true in the grant config.
	// +optional
	Mode TalosRebootMode `json:"mode,omitempty"`
}

// TalosEtcdSnapshotSpec requests a controller-managed etcd snapshot. It has no
// user-configurable destination fields so requesters cannot direct snapshot
// writes or exfiltrate etcd contents.
type TalosEtcdSnapshotSpec struct{}

// TalosClearFenceSpec configures a human-approved ClearFence operation that
// releases a dispatch fence on a terminal or deleting TalosUpgrade in the same
// namespace after read-only evidence review.
type TalosClearFenceSpec struct {
	// TargetUpgrade is the name of the fenced TalosUpgrade in the same
	// namespace whose dispatch fence should be cleared.
	// +kubebuilder:validation:MinLength=1
	// +kubebuilder:validation:MaxLength=253
	// +kubebuilder:validation:Pattern=`^[a-z0-9]([-a-z0-9]*[a-z0-9])?(\.[a-z0-9]([-a-z0-9]*[a-z0-9])?)*$`
	TargetUpgrade string `json:"targetUpgrade"`
}

// TalosRollbackSpec configures a human-approved single-node Talos OS rollback
// undoing a Succeeded or Failed UpgradeOS TalosUpgrade in the same namespace.
type TalosRollbackSpec struct {
	// TargetUpgrade is the name of the Succeeded or Failed UpgradeOS
	// TalosUpgrade in the same namespace being undone. Bound by name and UID in
	// the approved plan digest.
	// +kubebuilder:validation:MinLength=1
	// +kubebuilder:validation:MaxLength=253
	// +kubebuilder:validation:Pattern=`^[a-z0-9]([-a-z0-9]*[a-z0-9])?(\.[a-z0-9]([-a-z0-9]*[a-z0-9])?)*$`
	TargetUpgrade string `json:"targetUpgrade"`

	// ToVersion is the Talos version the node must return to. It must equal the
	// target UpgradeOS object's recorded fromVersion for this node.
	// +kubebuilder:validation:MinLength=1
	// +kubebuilder:validation:MaxLength=32
	// +kubebuilder:validation:Pattern=`^v?[0-9]+\.[0-9]+\.[0-9]+$`
	ToVersion string `json:"toVersion"`

	// Reason optionally records why the rollback is requested on the
	// TalosUpgrade object itself (in addition to AccessRequest.spec.reason).
	// +optional
	// +kubebuilder:validation:MaxLength=1024
	Reason string `json:"reason,omitempty"`
}

// TalosRollbackEvidence records the read-only target-node and cluster evidence
// gathered with os:reader and Kubernetes Node reads before human approval of a
// Rollback operation. Every field here is included in the approved plan digest.
type TalosRollbackEvidence struct {
	TargetUpgrade    string                      `json:"targetUpgrade"`
	TargetUpgradeUID types.UID                   `json:"targetUpgradeUID"`
	TargetPhase      TalosUpgradePhase           `json:"targetPhase"`
	Node             string                      `json:"node"`
	Endpoint         string                      `json:"endpoint"`
	CurrentVersion   string                      `json:"currentVersion"`
	RollbackVersion  string                      `json:"rollbackVersion"`
	GatheredAt       metav1.Time                 `json:"gatheredAt"`
	BootID           string                      `json:"bootID,omitempty"`
	NodeIdentity     string                      `json:"nodeIdentity,omitempty"`
	HardwareUUID     string                      `json:"hardwareUUID,omitempty"`
	ServiceHealth    string                      `json:"serviceHealth,omitempty"`
	KubeNodeName     string                      `json:"kubeNodeName,omitempty"`
	KubeNodeReady    string                      `json:"kubeNodeReady,omitempty"`
	EtcdMembership   string                      `json:"etcdMembership,omitempty"`
	EtcdHealth       string                      `json:"etcdHealth,omitempty"`
	OtherNodes       []TalosRollbackPeerEvidence `json:"otherNodes,omitempty"`
}

// TalosRollbackPeerEvidence records read-only health evidence gathered for one
// non-target cluster node prior to a Rollback operation.
type TalosRollbackPeerEvidence struct {
	Name          string `json:"name"`
	Endpoint      string `json:"endpoint"`
	TalosVersion  string `json:"talosVersion,omitempty"`
	ServiceHealth string `json:"serviceHealth,omitempty"`
	EtcdHealth    string `json:"etcdHealth,omitempty"`
	KubeNodeName  string `json:"kubeNodeName,omitempty"`
	KubeNodeReady string `json:"kubeNodeReady,omitempty"`
}

// TalosFenceClearedStatus records the human-approved ClearFence operation that
// released this upgrade's dispatch fence. Per-node DispatchedAt timestamps
// remain preserved as an audit record.
type TalosFenceClearedStatus struct {
	ClearedBy         string      `json:"clearedBy"`
	ClearedByUID      types.UID   `json:"clearedByUID"`
	AccessRequestName string      `json:"accessRequestName"`
	AccessRequestUID  types.UID   `json:"accessRequestUID"`
	ClearedAt         metav1.Time `json:"clearedAt"`
}

// TalosClearFenceEvidence records the read-only cluster and per-node evidence
// gathered with os:reader and Kubernetes Node reads for human review before
// approving a ClearFence operation. Every field here is included in the
// approved plan digest.
type TalosClearFenceEvidence struct {
	TargetUpgrade    string                   `json:"targetUpgrade"`
	TargetUpgradeUID types.UID                `json:"targetUpgradeUID"`
	TargetOperation  TalosUpgradeOperation    `json:"targetOperation"`
	TargetPhase      TalosUpgradePhase        `json:"targetPhase"`
	GatheredAt       metav1.Time              `json:"gatheredAt"`
	EtcdMembership   string                   `json:"etcdMembership,omitempty"`
	EtcdHealth       string                   `json:"etcdHealth,omitempty"`
	Nodes            []TalosFenceNodeEvidence `json:"nodes,omitempty"`
}

// TalosFenceNodeEvidence records read-only evidence gathered for one fenced
// node of a ClearFence target upgrade.
type TalosFenceNodeEvidence struct {
	Name           string       `json:"name"`
	Endpoint       string       `json:"endpoint"`
	DispatchedAt   *metav1.Time `json:"dispatchedAt,omitempty"`
	TalosVersion   string       `json:"talosVersion,omitempty"`
	PreBootID      string       `json:"preBootID,omitempty"`
	PostBootID     string       `json:"postBootID,omitempty"`
	Rebooted       *bool        `json:"rebooted,omitempty"`
	ServiceHealth  string       `json:"serviceHealth,omitempty"`
	EtcdMembership string       `json:"etcdMembership,omitempty"`
	EtcdHealth     string       `json:"etcdHealth,omitempty"`
	KubeNodeName   string       `json:"kubeNodeName,omitempty"`
	KubeNodeReady  string       `json:"kubeNodeReady,omitempty"`
	KubeletVersion string       `json:"kubeletVersion,omitempty"`
}

// TalosMaintenancePredicateName names one maintenance predicate.
//
// +kubebuilder:validation:Enum=PreDisruption;Window;SafeToUncordon;Restored
type TalosMaintenancePredicateName string

const (
	// TalosMaintenancePreDisruption holds when it is safe to start disrupting
	// the target node.
	TalosMaintenancePreDisruption TalosMaintenancePredicateName = "PreDisruption"
	// TalosMaintenanceWindow holds while the target node is down if the
	// surviving nodes still carry the cluster.
	TalosMaintenanceWindow TalosMaintenancePredicateName = "Window"
	// TalosMaintenanceSafeToUncordon holds when the returned target node can
	// take workloads again.
	TalosMaintenanceSafeToUncordon TalosMaintenancePredicateName = "SafeToUncordon"
	// TalosMaintenanceRestored holds when the whole cluster has recovered.
	TalosMaintenanceRestored TalosMaintenancePredicateName = "Restored"
)

// TalosMaintenanceGateResult is the outcome of one gate.
//
// +kubebuilder:validation:Enum=Pass;Fail;Unknown;Skipped
type TalosMaintenanceGateResult string

const (
	TalosGatePass    TalosMaintenanceGateResult = "Pass"
	TalosGateFail    TalosMaintenanceGateResult = "Fail"
	TalosGateUnknown TalosMaintenanceGateResult = "Unknown"
	TalosGateSkipped TalosMaintenanceGateResult = "Skipped"
)

// TalosMaintenanceGate records one evaluated gate.
type TalosMaintenanceGate struct {
	Name string `json:"name"`
	// Blocking gates decide the predicate; advisory gates are informational.
	Blocking bool                       `json:"blocking"`
	Result   TalosMaintenanceGateResult `json:"result"`
	// Message is a bounded summary of what was observed.
	// +optional
	Message string `json:"message,omitempty"`
	// Manual marks a required runbook fact that jita has no read-only source
	// for. A manual gate is always blocking with result Unknown: a person must
	// verify it, so its predicate never reports Passed.
	// +optional
	Manual bool `json:"manual,omitempty"`
}

// TalosMaintenancePredicate records one evaluated predicate.
type TalosMaintenancePredicate struct {
	Name TalosMaintenancePredicateName `json:"name"`
	// Passed means runbook readiness: every blocking gate passed, including
	// every required fact. It is false while any manual gate remains, and
	// Unknown never passes.
	Passed bool `json:"passed"`
	// ObservedSubsetPassed is true when every blocking gate that jita could
	// observe passed. It says nothing about the manual gates and is not
	// runbook readiness.
	ObservedSubsetPassed bool `json:"observedSubsetPassed"`
	// ManualVerification lists the manual gates a person still has to verify.
	// +optional
	ManualVerification []string               `json:"manualVerification,omitempty"`
	Gates              []TalosMaintenanceGate `json:"gates"`
}

// TalosMaintenancePodSummary classifies the Pods on the target node.
type TalosMaintenancePodSummary struct {
	Workloads  int `json:"workloads"`
	DaemonSets int `json:"daemonSets"`
	Mirror     int `json:"mirror"`
	Rook       int `json:"rook"`
	// VMIs lists namespace/name of VirtualMachineInstances on the node.
	// +optional
	VMIs []string `json:"vmis,omitempty"`
	// SingletonCNPGPrimaries lists namespace/pod of single-instance
	// CloudNativePG primaries on the node; each needs a supervised hand-off.
	// +optional
	SingletonCNPGPrimaries []string `json:"singletonCNPGPrimaries,omitempty"`
	// Bare lists namespace/pod of Pods without a controller.
	// +optional
	Bare []string `json:"bare,omitempty"`
}

// TalosMaintenanceStatus records the result of a maintenance check.
type TalosMaintenanceStatus struct {
	Node string `json:"node"`
	// +optional
	KubeNodeName string `json:"kubeNodeName,omitempty"`
	// +optional
	KubeNodeUID types.UID `json:"kubeNodeUID,omitempty"`
	// +optional
	KubeNodeIP string `json:"kubeNodeIP,omitempty"`
	// ObservedAt is when the check's observation interval began and the common
	// evaluation timestamp used for Prometheus instant queries.
	ObservedAt metav1.Time `json:"observedAt"`
	// ObservedFinishedAt is when the last read-only source finished during
	// this check, forming the observation interval [observedAt,
	// observedFinishedAt].
	// +optional
	ObservedFinishedAt *metav1.Time `json:"observedFinishedAt,omitempty"`
	// ValidUntil is when the oldest input behind this result exceeds its
	// freshness limit. The result is a point-in-time observation: after
	// ValidUntil it is history, not current readiness. A check whose result
	// expires before it can be published ends Failed with every predicate
	// reported as not passed.
	// +optional
	ValidUntil *metav1.Time `json:"validUntil,omitempty"`
	// Expired is true when the result expired before publication.
	// +optional
	Expired bool `json:"expired,omitempty"`
	// +optional
	Pods *TalosMaintenancePodSummary `json:"pods,omitempty"`
	// +optional
	Predicates []TalosMaintenancePredicate `json:"predicates,omitempty"`
}

// TalosEtcdSnapshotStatus records safe metadata for a completed etcd snapshot
// stored inside the controller's configured snapshot directory. Raw snapshot
// bytes and full filesystem paths are never exposed here.
type TalosEtcdSnapshotStatus struct {
	Node      string `json:"node"`
	SizeBytes int64  `json:"sizeBytes"`
	SHA256    string `json:"sha256"`
	FileName  string `json:"fileName"`
}

// TalosUpgradeNodeStatus reports the progress of one node during a rolling
// upgrade.
type TalosUpgradeNodeStatus struct {
	Name        string                `json:"name"`
	Endpoint    string                `json:"endpoint,omitempty"`
	Phase       TalosUpgradeNodePhase `json:"phase"`
	FromVersion string                `json:"fromVersion,omitempty"`
	ToVersion   string                `json:"toVersion,omitempty"`
	// PreBootID records the node's kernel boot proof (COSI runtime.BootID on
	// Talos >= 1.14 or SystemStat boot_time on Talos < 1.14) read before
	// dispatching a Reboot or UpgradeOS so the controller proves the node
	// actually rebooted before advancing to the next node.
	PreBootID string `json:"preBootID,omitempty"`
	// NodeIdentity records the target node's reported Talos machine hostname
	// read at the dispatched endpoint before invoking a Reboot, UpgradeOS, or
	// Rollback for display and post-operation verification.
	NodeIdentity string `json:"nodeIdentity,omitempty"`
	// HardwareUUID records the target node's stable SMBIOS system UUID (COSI
	// hardware.SystemInformation) read at the dispatched endpoint before
	// invoking a Reboot, UpgradeOS, or Rollback so boot lineage and
	// post-operation polls stay bound to the same physical/virtual machine
	// across hostname changes.
	HardwareUUID string `json:"hardwareUUID,omitempty"`
	// DispatchedAt is persisted immediately before invoking a mutating Talos
	// RPC (UpgradeOS, UpgradeK8s, Reboot, or EtcdSnapshot) so a controller
	// restart or failed status write never replays the operation.
	DispatchedAt *metav1.Time `json:"dispatchedAt,omitempty"`
	// WaitDeadline is persisted with DispatchedAt for Reboot, UpgradeOS, and
	// Rollback. After a restart with an unknown outcome, the controller
	// verifies the node read-only until this time, never replaying the RPC.
	// +optional
	WaitDeadline *metav1.Time `json:"waitDeadline,omitempty"`
	StartedAt    *metav1.Time `json:"startedAt,omitempty"`
	CompletedAt  *metav1.Time `json:"completedAt,omitempty"`
	Message      string       `json:"message,omitempty"`
}

// TalosUpgradeStatus records authorization binding, per-node progress, and
// final outcome. Only the upgrade controller updates status.
type TalosUpgradeStatus struct {
	// Phase is the overall lifecycle state of this upgrade.
	// +optional
	Phase TalosUpgradePhase `json:"phase,omitempty"`

	// AccessRequestName is the name of the single jita AccessRequest in the
	// same namespace that authorized this upgrade.
	// +optional
	AccessRequestName string `json:"accessRequestName,omitempty"`

	// AccessRequestUID is the UID of the authorizing AccessRequest.
	// +optional
	AccessRequestUID types.UID `json:"accessRequestUID,omitempty"`

	// Grant is the AccessCatalog grant name used to authorize this upgrade.
	// +optional
	Grant string `json:"grant,omitempty"`

	// EvidencePlan pins the evidence on this object to one AccessRequest and admission configuration.
	// +optional
	EvidencePlan *TalosEvidencePlan `json:"evidencePlan,omitempty"`

	// ApprovedPlanDigest is the canonical SHA-256 digest of the resolved
	// execution plan (object UID, operation spec, resolved node endpoints,
	// etcd endpoints, and version bounds) pinned when the upgrade was
	// authorized. Any catalog endpoint remapping or plan drift causes execution
	// to fail closed and require fresh approval.
	// +optional
	ApprovedPlanDigest string `json:"approvedPlanDigest,omitempty"`

	// ApprovedEndpoints pins the logical node -> Talos API endpoint mapping
	// that was authorized for this upgrade so execution never dispatches to a
	// remapped endpoint or polls a different node.
	// +optional
	ApprovedEndpoints map[string]string `json:"approvedEndpoints,omitempty"`

	// ApprovedEtcdEndpoints pins the sorted etcd health-check endpoints
	// authorized for this upgrade.
	// +optional
	ApprovedEtcdEndpoints []string `json:"approvedEtcdEndpoints,omitempty"`

	// AuthorizedAt is when the jita approval bound this upgrade.
	// +optional
	AuthorizedAt *metav1.Time `json:"authorizedAt,omitempty"`

	// ExpiresAt is the expiry of the authorizing AccessRequest.
	// +optional
	ExpiresAt *metav1.Time `json:"expiresAt,omitempty"`

	// StartedAt is when execution began.
	// +optional
	StartedAt *metav1.Time `json:"startedAt,omitempty"`

	// CompletedAt is when execution finished (Succeeded, Failed, or Cancelled).
	// +optional
	CompletedAt *metav1.Time `json:"completedAt,omitempty"`

	// CurrentNode is the node currently undergoing pre-flight, upgrade, or
	// health checks.
	// +optional
	CurrentNode string `json:"currentNode,omitempty"`

	// CurrentVersion is the cluster version detected before execution began.
	// +optional
	CurrentVersion string `json:"currentVersion,omitempty"`

	// TargetVersion is the validated target version for this upgrade.
	// +optional
	TargetVersion string `json:"targetVersion,omitempty"`

	// Nodes tracks sequential one-node-at-a-time operation progress.
	// +optional
	Nodes []TalosUpgradeNodeStatus `json:"nodes,omitempty"`

	// EtcdSnapshot records safe metadata (node, size, SHA-256, basename) after
	// an EtcdSnapshot operation writes to the controller's configured snapshot
	// directory. Raw snapshot bytes are never stored here.
	// +optional
	EtcdSnapshot *TalosEtcdSnapshotStatus `json:"etcdSnapshot,omitempty"`

	// ClearFence records the read-only cluster and per-node evidence gathered
	// for a ClearFence operation before human approval.
	// +optional
	ClearFence *TalosClearFenceEvidence `json:"clearFence,omitempty"`

	// Rollback records the read-only target-node and peer-cluster evidence
	// gathered for a Rollback operation before human approval.
	// +optional
	Rollback *TalosRollbackEvidence `json:"rollback,omitempty"`

	// Maintenance records the predicates evaluated by a maintenance check.
	// +optional
	Maintenance *TalosMaintenanceStatus `json:"maintenance,omitempty"`

	// NodeMaintenance records a NodeMaintenance run's per-node steps.
	// +optional
	NodeMaintenance *TalosNodeMaintenanceStatus `json:"nodeMaintenance,omitempty"`

	// ConfigPatch records the read-only ConfigPatch preview for the pending
	// AccessRequest. It is withdrawn when the preview can't be refreshed.
	// +optional
	ConfigPatch *TalosConfigPatchPreview `json:"configPatch,omitempty"`

	// FenceCleared is set on a fenced TalosUpgrade when a human-approved
	// ClearFence operation releases its dispatch fence.
	// +optional
	FenceCleared *TalosFenceClearedStatus `json:"fenceCleared,omitempty"`

	// Message holds a bounded human-readable summary or error message. It never
	// contains private keys, certificates, kubeconfigs, or machine configs.
	// +optional
	Message string `json:"message,omitempty"`

	// Conditions describe standard status conditions for this upgrade.
	// +optional
	// +listType=map
	// +listMapKey=type
	Conditions []metav1.Condition `json:"conditions,omitempty"`
}

type TalosEvidencePlan struct {
	// +kubebuilder:validation:MinLength=1
	// +kubebuilder:validation:MaxLength=64
	RequestUID string `json:"requestUID"`
	// +kubebuilder:validation:Pattern=`^sha256:[0-9a-f]{64}$`
	AdmissionRevision string            `json:"admissionRevision"`
	Plan              AccessRequestPlan `json:"plan"`
}

// +kubebuilder:object:root=true
// +kubebuilder:subresource:status
// +kubebuilder:resource:shortName=tu
// +kubebuilder:printcolumn:name="Operation",type=string,JSONPath=`.spec.operation`
// +kubebuilder:printcolumn:name="Phase",type=string,JSONPath=`.status.phase`
// +kubebuilder:printcolumn:name="Node",type=string,JSONPath=`.status.currentNode`
// +kubebuilder:printcolumn:name="Target",type=string,JSONPath=`.status.targetVersion`
// +kubebuilder:printcolumn:name="Age",type=date,JSONPath=`.metadata.creationTimestamp`

// TalosUpgrade requests a bounded Talos OS or Kubernetes upgrade executed by
// the in-cluster upgrade controller after a jita AccessRequest approval.
type TalosUpgrade struct {
	metav1.TypeMeta   `json:",inline"`
	metav1.ObjectMeta `json:"metadata,omitempty"`

	Spec   TalosUpgradeSpec   `json:"spec,omitempty"`
	Status TalosUpgradeStatus `json:"status,omitempty"`
}

// +kubebuilder:object:root=true

// TalosUpgradeList contains a list of TalosUpgrade objects.
type TalosUpgradeList struct {
	metav1.TypeMeta `json:",inline"`
	metav1.ListMeta `json:"metadata,omitempty"`
	Items           []TalosUpgrade `json:"items"`
}

func init() {
	SchemeBuilder.Register(&TalosUpgrade{}, &TalosUpgradeList{})
}
