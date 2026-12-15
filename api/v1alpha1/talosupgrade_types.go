package v1alpha1

import (
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
)

// TalosUpgradeOperation identifies which bounded action a TalosUpgrade
// requests from the in-cluster Talos controller.
//
// +kubebuilder:validation:Enum=UpgradeOS;UpgradeK8s;Reboot;EtcdSnapshot
type TalosUpgradeOperation string

const (
	TalosOperationUpgradeOS    TalosUpgradeOperation = "UpgradeOS"
	TalosOperationUpgradeK8s   TalosUpgradeOperation = "UpgradeK8s"
	TalosOperationReboot       TalosUpgradeOperation = "Reboot"
	TalosOperationEtcdSnapshot TalosUpgradeOperation = "EtcdSnapshot"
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
// +kubebuilder:validation:Enum=Pending;PreFlight;Upgrading;Rebooting;WaitingForReady;HealthCheck;Snapshotting;Succeeded;Failed;Skipped
type TalosUpgradeNodePhase string

const (
	TalosNodePhasePending         TalosUpgradeNodePhase = "Pending"
	TalosNodePhasePreFlight       TalosUpgradeNodePhase = "PreFlight"
	TalosNodePhaseUpgrading       TalosUpgradeNodePhase = "Upgrading"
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
)

// TalosUpgradeSpec defines the requested bounded Talos operation. The entire
// spec is immutable after creation so an agent cannot alter the requester,
// operation, target nodes, image, or version after requesting or receiving
// jita approval.
//
// +kubebuilder:validation:XValidation:rule="self == oldSelf",message="spec is immutable"
// +kubebuilder:validation:XValidation:rule="self.operation != 'UpgradeOS' || (has(self.upgradeOS) && !has(self.upgradeK8s) && !has(self.reboot) && !has(self.etcdSnapshot) && has(self.nodes) && size(self.nodes) > 0)",message="UpgradeOS requires upgradeOS and at least one node, and forbids other operation blocks"
// +kubebuilder:validation:XValidation:rule="self.operation != 'UpgradeK8s' || (has(self.upgradeK8s) && !has(self.upgradeOS) && !has(self.reboot) && !has(self.etcdSnapshot))",message="UpgradeK8s requires upgradeK8s and forbids other operation blocks"
// +kubebuilder:validation:XValidation:rule="self.operation != 'Reboot' || (has(self.reboot) && !has(self.upgradeOS) && !has(self.upgradeK8s) && !has(self.etcdSnapshot) && has(self.nodes) && size(self.nodes) > 0)",message="Reboot requires reboot and at least one node, and forbids other operation blocks"
// +kubebuilder:validation:XValidation:rule="self.operation != 'EtcdSnapshot' || (has(self.etcdSnapshot) && !has(self.upgradeOS) && !has(self.upgradeK8s) && !has(self.reboot) && has(self.nodes) && size(self.nodes) == 1)",message="EtcdSnapshot requires etcdSnapshot and exactly one node, and forbids other operation blocks"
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
	// UpgradeK8s, Reboot, or EtcdSnapshot.
	Operation TalosUpgradeOperation `json:"operation"`

	// Nodes lists the logical node names (matching keys in the grant's
	// config.endpoints) to operate on sequentially, one node at a time.
	// Required for UpgradeOS and Reboot; must contain exactly one node for
	// EtcdSnapshot; optional for UpgradeK8s.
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

	// UpgradeK8s configures a Kubernetes control-plane and kubelet upgrade.
	// The controller pins official upstream image registries and never accepts
	// arbitrary container images or machine config patches.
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

	// DryRun runs the Kubernetes upgrade planner without modifying nodes or
	// cluster manifests and records the summary in status.message.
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
	// NodeIdentity records the target node's stable identity (Talos machine
	// hostname) read at the dispatched endpoint before invoking a Reboot or
	// UpgradeOS so post-operation polls verify the same node rebooted.
	NodeIdentity string `json:"nodeIdentity,omitempty"`
	// DispatchedAt is persisted immediately before invoking a mutating Talos
	// RPC (UpgradeOS, UpgradeK8s, Reboot, or EtcdSnapshot) so a controller
	// restart or failed status write never replays the operation.
	DispatchedAt *metav1.Time `json:"dispatchedAt,omitempty"`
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
