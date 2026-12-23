package v1alpha1

import (
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
)

// TalosMaintenanceProcedure names a frozen, versioned node maintenance
// procedure. The procedure fixes the step sequence, the action allowlist, and
// the checkpoints, and it is bound into the grant and the approved plan digest.
// Executors reject procedures they do not implement.
//
// +kubebuilder:validation:Enum=node-maintenance-rehearsal/v1
type TalosMaintenanceProcedure string

const (
	// TalosMaintenanceRehearsalV1 cordons the node, evicts the Pods pinned in
	// the plan, and uncordons it again on the same boot. It never calls Talos
	// and never touches storage daemons.
	TalosMaintenanceRehearsalV1 TalosMaintenanceProcedure = "node-maintenance-rehearsal/v1"
)

// TalosNodeMaintenanceSpec configures a NodeMaintenance TalosUpgrade.
type TalosNodeMaintenanceSpec struct {
	// Procedure selects the frozen procedure. Only
	// node-maintenance-rehearsal/v1 exists.
	Procedure TalosMaintenanceProcedure `json:"procedure"`
}

// TalosMaintenanceAction is one action on a procedure's allowlist.
//
// +kubebuilder:validation:Enum=Cordon;Uncordon;Evict
type TalosMaintenanceAction string

const (
	TalosMaintenanceCordon   TalosMaintenanceAction = "Cordon"
	TalosMaintenanceUncordon TalosMaintenanceAction = "Uncordon"
	TalosMaintenanceEvict    TalosMaintenanceAction = "Evict"
)

// TalosMaintenanceFact is one supervised fact a checkpoint requires, with the
// maximum age it may have when the provider uses it at the send edge.
type TalosMaintenanceFact struct {
	// +kubebuilder:validation:MaxLength=63
	Gate          string `json:"gate"`
	MaxAgeSeconds int64  `json:"maxAgeSeconds"`
}

// TalosMaintenanceCheckpoint lists the supervised facts one checkpoint needs.
type TalosMaintenanceCheckpoint struct {
	// +kubebuilder:validation:MaxLength=63
	Name string `json:"name"`
	// +kubebuilder:validation:MaxItems=16
	Facts []TalosMaintenanceFact `json:"facts"`
}

// TalosMaintenanceCatalogRef pins the AccessCatalog the plan was gathered
// against. Every send compares the live catalog with it.
type TalosMaintenanceCatalogRef struct {
	UID             types.UID `json:"uid"`
	ResourceVersion string    `json:"resourceVersion"`
	Generation      int64     `json:"generation"`
}

// TalosMaintenanceLeaseRef identifies the shared maintenance Lease.
type TalosMaintenanceLeaseRef struct {
	// +kubebuilder:validation:MaxLength=63
	Namespace string `json:"namespace"`
	// +kubebuilder:validation:MaxLength=253
	Name string    `json:"name"`
	UID  types.UID `json:"uid"`
}

// TalosMaintenancePDBRef pins one PodDisruptionBudget matching a pinned Pod.
type TalosMaintenancePDBRef struct {
	Name string    `json:"name"`
	UID  types.UID `json:"uid"`
	// Selector is the canonical label selector string at plan time.
	// +kubebuilder:validation:MaxLength=1024
	Selector string `json:"selector"`
}

// TalosMaintenancePinnedPod is a Pod the plan allows the procedure to evict.
type TalosMaintenancePinnedPod struct {
	Namespace string    `json:"namespace"`
	Name      string    `json:"name"`
	UID       types.UID `json:"uid"`
	// OwnerKind is Deployment or StatefulSet.
	OwnerKind string    `json:"ownerKind"`
	OwnerName string    `json:"ownerName"`
	OwnerUID  types.UID `json:"ownerUID"`
	// +optional
	// +kubebuilder:validation:MaxItems=8
	PDBs []TalosMaintenancePDBRef `json:"pdbs,omitempty"`
}

// TalosMaintenanceRetainedPod is a Pod on the node the procedure leaves alone.
type TalosMaintenanceRetainedPod struct {
	Namespace string    `json:"namespace"`
	Name      string    `json:"name"`
	UID       types.UID `json:"uid"`
	// Reason is the classification, for example daemonset, mirror, rook,
	// cnpg, vmi, no-survivor, or other-controller.
	Reason string `json:"reason"`
}

// TalosMaintenanceStorageBaseline is the healthy Ceph state the run must keep.
type TalosMaintenanceStorageBaseline struct {
	FSID        string `json:"fsid"`
	OSDMapEpoch int64  `json:"osdMapEpoch"`
	// OSDs lists every OSD ID, all up and in at the epoch.
	// +kubebuilder:validation:MaxItems=1024
	OSDs []int32 `json:"osds"`
	// +kubebuilder:validation:MaxItems=16
	QuorumNames []string    `json:"quorumNames"`
	ObservedAt  metav1.Time `json:"observedAt"`
}

// TalosMaintenancePlan is the read-only plan gathered before approval. Every
// field is bound into the approved plan digest; nothing is refreshed after
// approval.
type TalosMaintenancePlan struct {
	Procedure TalosMaintenanceProcedure `json:"procedure"`
	// +kubebuilder:validation:MaxItems=16
	Steps []string `json:"steps"`
	// +kubebuilder:validation:MaxItems=8
	Allowlist []TalosMaintenanceAction `json:"allowlist"`
	// +kubebuilder:validation:MaxItems=8
	Checkpoints []TalosMaintenanceCheckpoint `json:"checkpoints"`

	GatheredAt metav1.Time `json:"gatheredAt"`
	// ValidUntil bounds how long after gathering the first write may start.
	ValidUntil metav1.Time `json:"validUntil"`

	Node     string `json:"node"`
	Endpoint string `json:"endpoint"`
	// KubeNodeName, KubeNodeUID, and BootID pin the Kubernetes Node. BootID is
	// the kubelet-reported boot ID; the rehearsal requires it to be unchanged.
	KubeNodeName string    `json:"kubeNodeName"`
	KubeNodeUID  types.UID `json:"kubeNodeUID"`
	// +kubebuilder:validation:MaxItems=8
	KubeNodeAddresses []string `json:"kubeNodeAddresses,omitempty"`
	BootID            string   `json:"bootID"`

	Catalog TalosMaintenanceCatalogRef `json:"catalog"`
	// ConflictingGrants are the grants the supervised drain removes from the
	// catalog; every send checks they are still gone.
	// +kubebuilder:validation:MaxItems=64
	ConflictingGrants []string                 `json:"conflictingGrants"`
	Lease             TalosMaintenanceLeaseRef `json:"lease"`

	// +optional
	// +kubebuilder:validation:MaxItems=64
	Pinned []TalosMaintenancePinnedPod `json:"pinned,omitempty"`
	// +optional
	// +kubebuilder:validation:MaxItems=256
	Retained []TalosMaintenanceRetainedPod `json:"retained,omitempty"`

	// StorageBaseline is empty when no storage observer is configured; the
	// run then refuses to arm.
	// +optional
	StorageBaseline *TalosMaintenanceStorageBaseline `json:"storageBaseline,omitempty"`

	// Blockers lists reasons this plan cannot run. A plan with blockers can be
	// read but is never armed.
	// +optional
	// +kubebuilder:validation:MaxItems=16
	Blockers []string `json:"blockers,omitempty"`
}

// TalosMaintenanceRunState is the state of an armed maintenance run.
//
// +kubebuilder:validation:Enum=Arming;Running;Aborting;Retiring;Completed;HeldDirty;HeldUnknown;HeldNotReturned
type TalosMaintenanceRunState string

const (
	TalosMaintenanceArming          TalosMaintenanceRunState = "Arming"
	TalosMaintenanceRunning         TalosMaintenanceRunState = "Running"
	TalosMaintenanceAborting        TalosMaintenanceRunState = "Aborting"
	TalosMaintenanceRetiring        TalosMaintenanceRunState = "Retiring"
	TalosMaintenanceCompleted       TalosMaintenanceRunState = "Completed"
	TalosMaintenanceHeldDirty       TalosMaintenanceRunState = "HeldDirty"
	TalosMaintenanceHeldUnknown     TalosMaintenanceRunState = "HeldUnknown"
	TalosMaintenanceHeldNotReturned TalosMaintenanceRunState = "HeldNotReturned"
)

// IsHeld reports whether the run waits for a ClearMaintenanceLease.
func (s TalosMaintenanceRunState) IsHeld() bool {
	switch s {
	case TalosMaintenanceHeldDirty, TalosMaintenanceHeldUnknown, TalosMaintenanceHeldNotReturned:
		return true
	}
	return false
}

// TalosMaintenanceIntentState is the journal state of one send.
//
// +kubebuilder:validation:Enum=Intended;Claimed;NotSent;Sending;Observed;Unknown
type TalosMaintenanceIntentState string

const (
	TalosIntentIntended TalosMaintenanceIntentState = "Intended"
	TalosIntentClaimed  TalosMaintenanceIntentState = "Claimed"
	TalosIntentNotSent  TalosMaintenanceIntentState = "NotSent"
	TalosIntentSending  TalosMaintenanceIntentState = "Sending"
	TalosIntentObserved TalosMaintenanceIntentState = "Observed"
	TalosIntentUnknown  TalosMaintenanceIntentState = "Unknown"
)

// IsTerminal reports whether the intent can no longer change.
func (s TalosMaintenanceIntentState) IsTerminal() bool {
	switch s {
	case TalosIntentNotSent, TalosIntentObserved, TalosIntentUnknown:
		return true
	}
	return false
}

// TalosMaintenanceTarget identifies the object one intent acts on.
type TalosMaintenanceTarget struct {
	// Kind is Node or Pod.
	Kind string `json:"kind"`
	// +optional
	Namespace string    `json:"namespace,omitempty"`
	Name      string    `json:"name"`
	UID       types.UID `json:"uid"`
}

// TalosMaintenanceIntent is one journaled send. Its key and arguments are
// immutable; only state, incarnation, and message change.
type TalosMaintenanceIntent struct {
	Seq    int64                  `json:"seq"`
	Key    string                 `json:"key"`
	Action TalosMaintenanceAction `json:"action"`
	Target TalosMaintenanceTarget `json:"target"`
	// TestedResourceVersion is the Node resourceVersion a cordon or uncordon
	// patch tests for exact equality.
	// +optional
	TestedResourceVersion string                      `json:"testedResourceVersion,omitempty"`
	State                 TalosMaintenanceIntentState `json:"state"`
	// StorageEpoch is the OSDMap epoch the send-edge recheck observed. Later
	// sends require an epoch at least this high.
	// +optional
	StorageEpoch int64 `json:"storageEpoch,omitempty"`
	// BaselinePods lists the live Pods of an evicted Pod's owner, journaled
	// before the eviction is sent. The replacement for this eviction must be
	// a Pod outside this list and distinct from every other eviction's.
	// +optional
	// +kubebuilder:validation:MaxItems=64
	BaselinePods []types.UID `json:"baselinePods,omitempty"`
	// Incarnation is the provider process that last moved the intent.
	Incarnation string      `json:"incarnation"`
	UpdatedAt   metav1.Time `json:"updatedAt"`
	// +optional
	// +kubebuilder:validation:MaxLength=512
	Message string `json:"message,omitempty"`
}

// TalosMaintenanceRun is the provider-owned journal and retirement record of
// an armed maintenance run.
type TalosMaintenanceRun struct {
	State TalosMaintenanceRunState `json:"state"`
	// Step is the procedure step the run is on.
	Step  string                   `json:"step"`
	Lease TalosMaintenanceLeaseRef `json:"lease"`
	// Epoch is the Lease transition count this run claimed.
	Epoch int64 `json:"epoch"`
	// Incarnation is the provider process that armed the run. A different
	// process finding a non-terminal intent holds the run as HeldUnknown.
	Incarnation string `json:"incarnation"`
	// ClaimLeaseResourceVersion is the exact Lease revision the claim was
	// submitted against, journaled before the claim. Until the claim is seen
	// or that revision is fenced, the run keeps its finalizer.
	// +optional
	ClaimLeaseResourceVersion string `json:"claimLeaseResourceVersion,omitempty"`
	// +optional
	ClaimedAt *metav1.Time `json:"claimedAt,omitempty"`
	// ClaimAbandoned records that the journaled claim can never commit, in
	// the same status write that ends the run. A run with this record never
	// claims again.
	// +optional
	ClaimAbandoned *TalosMaintenanceClaimAbandonment `json:"claimAbandoned,omitempty"`
	NextSeq        int64                             `json:"nextSeq"`
	// +optional
	// +kubebuilder:validation:MaxItems=160
	Intents []TalosMaintenanceIntent `json:"intents,omitempty"`
	// Dirty records why the run was held. Entries are never removed.
	// +optional
	// +kubebuilder:validation:MaxItems=32
	Dirty []string `json:"dirty,omitempty"`
	// RetiringAt is set by the sending process once send admission is closed
	// and it has no request outstanding.
	// +optional
	RetiringAt *metav1.Time `json:"retiringAt,omitempty"`
	// +optional
	RetiringIncarnation string `json:"retiringIncarnation,omitempty"`
	// +optional
	EpochRetiredAt *metav1.Time `json:"epochRetiredAt,omitempty"`
	// ReleaseAuthorized is the immutable commit point of a
	// ClearMaintenanceLease of this run's Lease. Once set, only exact-epoch
	// completion from durable Lease proof follows, independent of that
	// request's approval.
	// +optional
	ReleaseAuthorized *TalosMaintenanceReleaseAuthorization `json:"releaseAuthorized,omitempty"`
	// LeaseReleasedAt records that the Lease release for exactly this epoch was
	// proven, either by this run's own release or by a ClearFence.
	// +optional
	LeaseReleasedAt *metav1.Time `json:"leaseReleasedAt,omitempty"`
	// +optional
	CompletedAt *metav1.Time `json:"completedAt,omitempty"`
	// +optional
	// +kubebuilder:validation:MaxLength=1024
	Message string `json:"message,omitempty"`
}

// TalosMaintenanceClaimOutcome says why a journaled claim can never commit.
//
// +kubebuilder:validation:Enum=NotSubmitted;Fenced
type TalosMaintenanceClaimOutcome string

const (
	// TalosMaintenanceClaimNotSubmitted means the arming process knows it
	// never submitted the claim, or the API server refused it.
	TalosMaintenanceClaimNotSubmitted TalosMaintenanceClaimOutcome = "NotSubmitted"
	// TalosMaintenanceClaimFenced means the Lease moved past the journaled
	// revision without naming this run.
	TalosMaintenanceClaimFenced TalosMaintenanceClaimOutcome = "Fenced"
)

// TalosMaintenanceClaimAbandonment is the settled record of a claim that
// never committed.
type TalosMaintenanceClaimAbandonment struct {
	Outcome TalosMaintenanceClaimOutcome `json:"outcome"`
	// LeaseResourceVersion is the Lease revision that proves the claim can no
	// longer commit (the fence write's result or the observed revision).
	// +optional
	LeaseResourceVersion string      `json:"leaseResourceVersion,omitempty"`
	At                   metav1.Time `json:"at"`
	// +kubebuilder:validation:MaxLength=512
	Reason string `json:"reason"`
}

// TalosMaintenanceReleaseAuthorization binds an approved
// ClearMaintenanceLease to the exact held Lease epoch it releases.
type TalosMaintenanceReleaseAuthorization struct {
	ClearFence        string      `json:"clearFence"`
	ClearFenceUID     types.UID   `json:"clearFenceUID"`
	AccessRequestName string      `json:"accessRequestName"`
	AccessRequestUID  types.UID   `json:"accessRequestUID"`
	LeaseUID          types.UID   `json:"leaseUID"`
	Epoch             int64       `json:"epoch"`
	AuthorizedAt      metav1.Time `json:"authorizedAt"`
	// PlanDigest is the approved plan digest of the ClearMaintenanceLease.
	PlanDigest string `json:"planDigest"`
	// EvidenceDigest is the SHA-256 of the settlement evidence that was
	// re-verified against this run's journal in the same write.
	EvidenceDigest string `json:"evidenceDigest"`
	// JournalResourceVersion is the target revision the evidence was
	// re-verified against; the authorization was written on exactly it.
	JournalResourceVersion string `json:"journalResourceVersion"`
}

// TalosMaintenanceLeaseClearRecord is a ClearMaintenanceLease's own record of
// the release it committed. The target keeps its finalizer until this record
// is complete, so the reference outlives the target.
type TalosMaintenanceLeaseClearRecord struct {
	TargetUpgrade    string      `json:"targetUpgrade"`
	TargetUpgradeUID types.UID   `json:"targetUpgradeUID"`
	LeaseUID         types.UID   `json:"leaseUID"`
	Epoch            int64       `json:"epoch"`
	EvidenceDigest   string      `json:"evidenceDigest"`
	// JournalResourceVersion is the target revision the evidence was
	// re-verified against and the authorization was written on.
	JournalResourceVersion string      `json:"journalResourceVersion"`
	AuthorizedAt           metav1.Time `json:"authorizedAt"`
	// +optional
	CompletedAt *metav1.Time `json:"completedAt,omitempty"`
}

// TalosNodeMaintenanceStatus records a node maintenance run's plan and
// journal.
type TalosNodeMaintenanceStatus struct {
	// +optional
	Plan *TalosMaintenancePlan `json:"plan,omitempty"`
	// +optional
	Run *TalosMaintenanceRun `json:"run,omitempty"`
	// LeaseClear is set on a ClearMaintenanceLease once it commits a release.
	// +optional
	LeaseClear *TalosMaintenanceLeaseClearRecord `json:"leaseClear,omitempty"`
}

// TalosClearMaintenanceLeaseSpec configures a ClearMaintenanceLease
// operation: the release of exactly one held maintenance Lease epoch. It is a
// distinct operation, so no executor or schema predating it can read it as a
// dispatch-fence ClearFence.
type TalosClearMaintenanceLeaseSpec struct {
	// TargetUpgrade is the held NodeMaintenance TalosUpgrade in the same
	// namespace.
	// +kubebuilder:validation:MinLength=1
	// +kubebuilder:validation:MaxLength=253
	// +kubebuilder:validation:Pattern=`^[a-z0-9]([-a-z0-9]*[a-z0-9])?(\.[a-z0-9]([-a-z0-9]*[a-z0-9])?)*$`
	TargetUpgrade string `json:"targetUpgrade"`
	// +kubebuilder:validation:MinLength=1
	// +kubebuilder:validation:MaxLength=64
	LeaseUID string `json:"leaseUID"`
	// +kubebuilder:validation:Minimum=1
	Epoch int64 `json:"epoch"`
}

// TalosMaintenanceIntentSettlement is how ClearFence evidence classifies one
// intent of a held run.
type TalosMaintenanceIntentSettlement struct {
	Seq    int64                       `json:"seq"`
	Action TalosMaintenanceAction      `json:"action"`
	State  TalosMaintenanceIntentState `json:"state"`
	// Settled is true when the intent is terminal and known, or when an
	// Unknown cordon or uncordon is fenced by a superseded resourceVersion.
	Settled bool `json:"settled"`
	// +kubebuilder:validation:MaxLength=512
	Reason string `json:"reason"`
}

// TalosMaintenanceClearEvidence is the read-only evidence a
// ClearMaintenanceLease gathers about a held run. Every field is bound into
// its digest.
type TalosMaintenanceClearEvidence struct {
	Lease       TalosMaintenanceLeaseRef `json:"lease"`
	Epoch       int64                    `json:"epoch"`
	Incarnation string                   `json:"incarnation"`
	HolderLive  bool                     `json:"holderLive"`
	RunState    TalosMaintenanceRunState `json:"runState"`
	// +kubebuilder:validation:MaxItems=160
	Intents             []TalosMaintenanceIntentSettlement `json:"intents,omitempty"`
	KubeNodeUID         types.UID                          `json:"kubeNodeUID,omitempty"`
	NodeResourceVersion string                             `json:"nodeResourceVersion,omitempty"`
	OwnedCordon         bool                               `json:"ownedCordon"`
	NodeUnschedulable   bool                               `json:"nodeUnschedulable"`
	// +kubebuilder:validation:MaxItems=32
	Dirty []string `json:"dirty,omitempty"`
	// Blockers lists why the Lease cannot be released yet.
	// +optional
	// +kubebuilder:validation:MaxItems=32
	Blockers []string `json:"blockers,omitempty"`
}
