package v1alpha1

import (
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

// AccessRequestSpec is what the requester asks for. Apart from released, every
// field is immutable once the request exists.
//
// +kubebuilder:validation:XValidation:rule="self.requester == oldSelf.requester && self.requesterUID == oldSelf.requesterUID && self.subject == oldSelf.subject",message="requester, requesterUID, and subject are immutable"
// +kubebuilder:validation:XValidation:rule="self.grant == oldSelf.grant && self.reason == oldSelf.reason && has(self.target) == has(oldSelf.target) && (!has(self.target) || self.target == oldSelf.target) && has(self.duration) == has(oldSelf.duration) && (!has(self.duration) || self.duration == oldSelf.duration)",message="grant, target, duration, and reason are immutable"
// +kubebuilder:validation:XValidation:rule="!has(oldSelf.released) || !oldSelf.released || (has(self.released) && self.released)",message="released can't be set back to false"
type AccessRequestSpec struct {
	// Requester is the ServiceAccount that creates the request and receives the
	// grant. It must be the identity creating the request.
	Requester ServiceAccountReference `json:"requester"`

	// RequesterUID is the UID of the creating ServiceAccount. The admission
	// policy verifies it equals request.userInfo.uid at creation, and the
	// controller checks the live ServiceAccount's UID before provisioning and
	// while the grant is active so a deleted-and-recreated ServiceAccount of
	// the same name cannot inherit a request or active grant.
	// +kubebuilder:validation:MinLength=1
	// +kubebuilder:validation:MaxLength=64
	RequesterUID string `json:"requesterUID"`

	// Subject records the AccessCatalog subject entry and verified claim values
	// that authorized creating this request.
	Subject SubjectDetails `json:"subject"`

	// Grant is the name of a grant in the AccessCatalog.
	// +kubebuilder:validation:MinLength=1
	// +kubebuilder:validation:MaxLength=40
	// +kubebuilder:validation:Pattern=`^[a-z0-9]([-a-z0-9]*[a-z0-9])?$`
	Grant string `json:"grant"`

	// Target scopes the grant (for example, a Kubernetes namespace, repository,
	// or a bound "<name>@<uid>" object reference). It may only contain
	// printable ASCII characters other than space.
	// +optional
	// +kubebuilder:validation:MaxLength=128
	// +kubebuilder:validation:Pattern=`^[!-~]+$`
	Target string `json:"target,omitempty"`

	// Duration is how long the grant lasts after approval. Defaults to the grant's defaultDuration.
	// +optional
	// +kubebuilder:validation:XValidation:rule="duration(self) > duration('0s') && duration(self) <= duration('24h')",message="duration must be positive and at most 24h"
	Duration *metav1.Duration `json:"duration,omitempty"`

	// Reason says why the requester needs the access.
	// +kubebuilder:validation:MinLength=1
	// +kubebuilder:validation:MaxLength=1024
	Reason string `json:"reason"`

	// Released is set to true by the requester to end the request early. Cannot be set back to false.
	// +optional
	Released bool `json:"released,omitempty"`
}

// Phase is the state of an AccessRequest.
// +kubebuilder:validation:Enum=Pending;Approved;Denied;Granted;Released;Revoked;Expired
type Phase string

const (
	PhasePending  Phase = "Pending"
	PhaseApproved Phase = "Approved"
	PhaseDenied   Phase = "Denied"
	PhaseGranted  Phase = "Granted"
	PhaseReleased Phase = "Released"
	PhaseRevoked  Phase = "Revoked"
	PhaseExpired  Phase = "Expired"
)

func (p Phase) IsTerminal() bool {
	switch p {
	case PhaseDenied, PhaseReleased, PhaseRevoked, PhaseExpired:
		return true
	}
	return false
}

// ConditionGranted is the condition type reporting whether the grant is active.
const ConditionGranted = "Granted"

// ConditionCredentialPublished is the condition type reporting whether a
// two-phase credential provider has published requester read access after
// PhaseGranted committed and passed post-publication authorization verification.
//
//nolint:gosec // Condition type name, not a credential.
const ConditionCredentialPublished = "CredentialPublished"

// AccessRequestStatus is written through the status subresource. Approvers
// append approvals or record a deny/revoke decision; the controller owns
// phase Approved and every other field.
type AccessRequestStatus struct {
	// Phase is the state of the request.
	// +optional
	Phase Phase `json:"phase,omitempty"`

	// Approvals records approvals appended by approvers while the request is
	// Pending. jita-controller transitions the request to Approved once the
	// recorded approvals satisfy the requirement.
	// +optional
	// +listType=map
	// +listMapKey=by
	// +kubebuilder:validation:MaxItems=8
	Approvals []Approval `json:"approvals,omitempty"`

	// Plan is the provider-published evidence revision for ClearFence or Rollback.
	// +optional
	Plan *AccessRequestPlan `json:"plan,omitempty"`

	// Decision records an approver's Deny or Revoke decision. Empty when the
	// controller ended the request.
	// +optional
	Decision *Decision `json:"decision,omitempty"`

	// ApprovedAt is when the controller moved the request from Pending to
	// Approved. Only the controller sets it, and it is immutable once set.
	// Provisioning retries rely on this controller-owned timestamp rather than
	// writer-supplied approval times or provider retry markers.
	// +optional
	ApprovedAt *metav1.Time `json:"approvedAt,omitempty"`

	// Provider is the provider that provisions the grant. Only the controller
	// sets it, together with GrantRef, and it routes revocation and expiry by
	// it rather than by the current AccessCatalog.
	// +optional
	// +kubebuilder:validation:MaxLength=63
	Provider string `json:"provider,omitempty"`

	// GrantRef is the provider-assigned reference for the provisioned grant.
	// Only the controller sets it, before calling the provider.
	// +optional
	GrantRef string `json:"grantRef,omitempty"`

	// Credential describes a short-lived credential delivered to the requester
	// for this grant (for example, a Kubernetes Secret in the requester's
	// namespace). Only the provider controller sets it.
	// +optional
	Credential *CredentialRef `json:"credential,omitempty"`

	// GrantedAt is when the controller started provisioning the grant. Only
	// the controller sets it.
	// +optional
	GrantedAt *metav1.Time `json:"grantedAt,omitempty"`

	// ExpiresAt is when the grant ends: GrantedAt plus the request's
	// duration. Only the controller sets it, before provisioning, and it
	// revokes the grant at this time at the latest.
	// +optional
	ExpiresAt *metav1.Time `json:"expiresAt,omitempty"`

	// BreakGlass marks a break-glass request even when its plan is invalid.
	// +optional
	BreakGlass bool `json:"breakGlass,omitempty"`

	// BreakGlassNodes records the configured client endpoints for a
	// break-glass request. The provider controller sets it before approval
	// and retains it even if the catalog grant is removed.
	// +optional
	BreakGlassNodes []string `json:"breakGlassNodes,omitempty"`

	// Conditions describe the latest observations of the request.
	// +optional
	// +listType=map
	// +listMapKey=type
	Conditions []metav1.Condition `json:"conditions,omitempty"`
}

// IsBreakGlass also recognizes requests recorded before the separate marker.
func (s AccessRequestStatus) IsBreakGlass() bool {
	return s.BreakGlass || len(s.BreakGlassNodes) != 0
}

// SecretReference identifies a Kubernetes Secret by namespace and name.
type SecretReference struct {
	// Namespace is the Secret's namespace.
	// +kubebuilder:validation:MinLength=1
	// +kubebuilder:validation:MaxLength=63
	// +kubebuilder:validation:Pattern=`^[a-z0-9]([-a-z0-9]*[a-z0-9])?$`
	Namespace string `json:"namespace"`

	// Name is the Secret's name.
	// +kubebuilder:validation:MinLength=1
	// +kubebuilder:validation:MaxLength=253
	// +kubebuilder:validation:Pattern=`^[a-z0-9]([-a-z0-9.]*[a-z0-9])?$`
	Name string `json:"name"`
}

// CredentialRef describes a short-lived credential delivered to the requester
// in a Kubernetes Secret.
type CredentialRef struct {
	// SecretRef identifies the Secret in the requester's namespace containing
	// the credential data.
	SecretRef SecretReference `json:"secretRef"`

	// Key is the Secret data key holding the credential payload (for example,
	// "talosconfig").
	// +kubebuilder:validation:MinLength=1
	// +kubebuilder:validation:MaxLength=253
	// +kubebuilder:validation:Pattern=`^[-._a-zA-Z0-9]+$`
	Key string `json:"key"`

	// EnvVar is an optional environment variable name that `jita run` sets to
	// the path of a temporary file containing the credential payload (for
	// example, "TALOSCONFIG").
	// +optional
	// +kubebuilder:validation:MinLength=1
	// +kubebuilder:validation:MaxLength=64
	// +kubebuilder:validation:Pattern=`^[A-Z][A-Z0-9_]*$`
	EnvVar string `json:"envVar,omitempty"`
}

// ClaimRecord records the matched value and verified-absent values for one claim.
//
// +kubebuilder:validation:XValidation:rule="has(self.matched) || (has(self.absent) && self.absent.size() > 0)",message="set at least one of matched or absent"
// +kubebuilder:validation:XValidation:rule="!has(self.matched) || !has(self.absent) || !(self.matched in self.absent)",message="a value can't be both matched and absent"
type ClaimRecord struct {
	// Matched is the claim value that satisfied the condition's values set, or
	// the RFC 3339 UTC timestamp string that satisfied a maxAge condition.
	// +optional
	// +kubebuilder:validation:MinLength=1
	// +kubebuilder:validation:MaxLength=256
	Matched string `json:"matched,omitempty"`

	// Absent holds the values verified absent from the claim for notValues
	// conditions.
	// +optional
	// +listType=set
	// +kubebuilder:validation:MaxItems=32
	// +kubebuilder:validation:items:MinLength=1
	// +kubebuilder:validation:items:MaxLength=256
	Absent []string `json:"absent,omitempty"`
}

// SubjectDetails records the AccessCatalog subject entry and verified claim
// values that authorized creating the request.
type SubjectDetails struct {
	// Entry names the AccessCatalog subject entry matched at creation.
	// +kubebuilder:validation:MinLength=1
	// +kubebuilder:validation:MaxLength=40
	// +kubebuilder:validation:Pattern=`^[a-z0-9]([-a-z0-9]*[a-z0-9])?$`
	Entry string `json:"entry"`

	// Claims holds only the matched value and verified-absent values that
	// satisfied the named AccessCatalog subject entry.
	// +kubebuilder:validation:MinProperties=1
	// +kubebuilder:validation:MaxProperties=8
	// +kubebuilder:validation:XValidation:rule="self.all(k, k in ['username', 'uid', 'groups'] || (k.startsWith('extra.') && size(k) > 6 && size(k) <= 128 && k.matches('^[A-Za-z0-9_./:-]+$')))",message="subject claim names must be username, uid, groups, or extra.<key>"
	Claims map[string]ClaimRecord `json:"claims"`
}

const (
	// AutoApproveBy is status.approvals[].by for an automatic approval
	// recorded by the grant's provider controller under the grant's
	// autoApprove opt-in. The system source is reserved: no approver entry or
	// IdentitySource can use it.
	AutoApproveBy = "system:jita:auto"

	// AutoApproveEntry is status.approvals[].entry for an automatic approval.
	// It names the grant's autoApprove block, not an approver entry.
	AutoApproveEntry = "auto-approve"
)

// Approval records one approver's approval of an AccessRequest.
type Approval struct {
	// By identifies the approver as <source>:<identity>, such as
	// kubernetes:<username> for CLI approvals, sso:<subject> for web
	// approvals, or system:jita:auto for automatic approvals.
	// +kubebuilder:validation:MinLength=3
	// +kubebuilder:validation:MaxLength=320
	By string `json:"by"`

	// At is when the request was approved.
	At metav1.Time `json:"at"`

	// Entry names the AccessCatalog approver entry that authorized this
	// approval.
	// +kubebuilder:validation:MinLength=1
	// +kubebuilder:validation:MaxLength=40
	// +kubebuilder:validation:Pattern=`^[a-z0-9]([-a-z0-9]*[a-z0-9])?$`
	Entry string `json:"entry"`

	// RecordedBy is the Kubernetes username of the API client that appended
	// this approval (for external sources, the registered IdentitySource's
	// ServiceAccount username). Verified against request.userInfo.username by
	// the admission policy.
	// +kubebuilder:validation:MinLength=1
	// +kubebuilder:validation:MaxLength=340
	RecordedBy string `json:"recordedBy"`

	// DisplayName is an optional, informational display name for the approver,
	// set only by external identity sources. It is never used for matching or
	// re-checks; UIs fall back to By when it is omitted.
	// +optional
	// +kubebuilder:validation:MaxLength=256
	DisplayName string `json:"displayName,omitempty"`

	// Reason explains an automatic approval (by system:jita:auto). The
	// admission policy refuses it on any other approval.
	// +optional
	// +kubebuilder:validation:MaxLength=256
	Reason string `json:"reason,omitempty"`

	// Automatic binds an automatic decision to one request and the lease and
	// configuration approved for it. Human approvals must not set it.
	// +optional
	Automatic *AutomaticApprovalBinding `json:"automatic,omitempty"`

	// Claims holds only the matched value and verified-absent values that
	// satisfied the named AccessCatalog approver entry.
	// +kubebuilder:validation:MinProperties=1
	// +kubebuilder:validation:MaxProperties=8
	// +kubebuilder:validation:XValidation:rule="self.all(k, size(k) >= 1 && size(k) <= 128 && k.matches('^[A-Za-z0-9_./:-]+$'))",message="claim names must be 1-128 characters matching ^[A-Za-z0-9_./:-]+$"
	Claims map[string]ClaimRecord `json:"claims"`

	// PlanDigest is an optional SHA-256 digest of the resolved execution plan
	// (such as a TalosUpgrade's resolved node endpoints, etcd endpoints, and
	// operation parameters) shown to the approver at confirmation time. When
	// set, providers and controllers reject execution if the resolved plan
	// drifts from what was approved.
	// +optional
	// +kubebuilder:validation:MaxLength=128
	// +kubebuilder:validation:Pattern=`^sha256:[0-9a-f]{64}$`
	PlanDigest string `json:"planDigest,omitempty"`

	// PlanRevision identifies the exact published evidence snapshot confirmed by the approver.
	// +optional
	// +kubebuilder:validation:MaxLength=64
	PlanRevision string `json:"planRevision,omitempty"`
}

type AutomaticApprovalBinding struct {
	// +kubebuilder:validation:MinLength=1
	// +kubebuilder:validation:MaxLength=64
	RequestUID string `json:"requestUID"`
	// +kubebuilder:validation:XValidation:rule="duration(self) > duration('0s') && duration(self) <= duration('1h')",message="automatic approval duration must be positive and at most 1h"
	Duration metav1.Duration `json:"duration"`
	// +kubebuilder:validation:Pattern=`^sha256:[0-9a-f]{64}$`
	GrantDigest string `json:"grantDigest"`
}

// AccessRequestPlan references evidence retained on the provider-owned TalosUpgrade.
// +kubebuilder:validation:XValidation:rule="self.gatheredAt < self.validUntil",message="validUntil must be after gatheredAt"
type AccessRequestPlan struct {
	// +kubebuilder:validation:MinLength=1
	// +kubebuilder:validation:MaxLength=64
	TargetUID string `json:"targetUID"`
	// +kubebuilder:validation:MinLength=1
	// +kubebuilder:validation:MaxLength=64
	Revision string `json:"revision"`
	// +kubebuilder:validation:Pattern=`^sha256:[0-9a-f]{64}$`
	Digest     string      `json:"planDigest"`
	GatheredAt metav1.Time `json:"gatheredAt"`
	ValidUntil metav1.Time `json:"validUntil"`
}

// Decision records an approver's Deny or Revoke decision.
type Decision struct {
	// By identifies who denied or revoked the request as <source>:<identity>.
	// +kubebuilder:validation:MinLength=3
	// +kubebuilder:validation:MaxLength=320
	By string `json:"by"`

	// At is when the request was denied or revoked.
	At metav1.Time `json:"at"`

	// Entry names the AccessCatalog approver entry used to deny or revoke the
	// request.
	// +kubebuilder:validation:MinLength=1
	// +kubebuilder:validation:MaxLength=40
	// +kubebuilder:validation:Pattern=`^[a-z0-9]([-a-z0-9]*[a-z0-9])?$`
	Entry string `json:"entry"`

	// Reason is the optional reason given for denying or revoking.
	// +optional
	// +kubebuilder:validation:MaxLength=1024
	Reason string `json:"reason,omitempty"`
}

// AccessRequest asks for a grant from the AccessCatalog for a limited time.
//
// +kubebuilder:object:root=true
// +kubebuilder:subresource:status
// +kubebuilder:resource:scope=Namespaced,shortName=ar
// +kubebuilder:printcolumn:name="Requester",type=string,JSONPath=`.spec.requester.name`
// +kubebuilder:printcolumn:name="Grant",type=string,JSONPath=`.spec.grant`
// +kubebuilder:printcolumn:name="Target",type=string,JSONPath=`.spec.target`
// +kubebuilder:printcolumn:name="Duration",type=string,JSONPath=`.spec.duration`
// +kubebuilder:printcolumn:name="Phase",type=string,JSONPath=`.status.phase`
// +kubebuilder:printcolumn:name="Approved By",type=string,JSONPath=`.status.approvals[0].by`
// +kubebuilder:printcolumn:name="Expires",type=date,JSONPath=`.status.expiresAt`
// +kubebuilder:printcolumn:name="Age",type=date,JSONPath=`.metadata.creationTimestamp`
// +kubebuilder:validation:XValidation:rule="self.metadata.name.size() <= 63",message="the name must be at most 63 characters, so it fits in a label"
// +kubebuilder:validation:XValidation:rule="!has(oldSelf.status) || !has(oldSelf.status.phase) || !(oldSelf.status.phase in ['Denied', 'Released', 'Revoked', 'Expired']) || (has(self.status) && has(self.status.phase) && self.status.phase == oldSelf.status.phase)",message="a request in a terminal phase can't change phase"
// +kubebuilder:validation:XValidation:rule="!has(oldSelf.status) || !has(oldSelf.status.provider) || size(oldSelf.status.provider) == 0 || (has(self.status) && has(self.status.provider) && self.status.provider == oldSelf.status.provider)",message="status.provider is immutable once set"
// +kubebuilder:validation:XValidation:rule="!has(oldSelf.status) || !has(oldSelf.status.approvedAt) || (has(self.status) && has(self.status.approvedAt) && self.status.approvedAt == oldSelf.status.approvedAt)",message="status.approvedAt is immutable once set"
type AccessRequest struct {
	metav1.TypeMeta   `json:",inline"`
	metav1.ObjectMeta `json:"metadata,omitempty"`

	Spec   AccessRequestSpec   `json:"spec"`
	Status AccessRequestStatus `json:"status,omitempty"`
}

// +kubebuilder:object:root=true
type AccessRequestList struct {
	metav1.TypeMeta `json:",inline"`
	metav1.ListMeta `json:"metadata,omitempty"`
	Items           []AccessRequest `json:"items"`
}

func init() {
	SchemeBuilder.Register(&AccessRequest{}, &AccessRequestList{})
}
