package v1alpha1

import (
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

// AccessRequestSpec is what the requester asks for. Apart from released, every
// field is immutable once the request exists.
//
// +kubebuilder:validation:XValidation:rule="self.requester == oldSelf.requester",message="requester is immutable"
// +kubebuilder:validation:XValidation:rule="self.grant == oldSelf.grant && self.reason == oldSelf.reason && has(self.target) == has(oldSelf.target) && (!has(self.target) || self.target == oldSelf.target) && has(self.duration) == has(oldSelf.duration) && (!has(self.duration) || self.duration == oldSelf.duration)",message="grant, target, duration, and reason are immutable"
// +kubebuilder:validation:XValidation:rule="!has(oldSelf.released) || !oldSelf.released || (has(self.released) && self.released)",message="released can't be set back to false"
type AccessRequestSpec struct {
	// Requester is the ServiceAccount that creates the request and receives the
	// grant. It must be the identity creating the request and one of the
	// AccessCatalog's subjects.
	Requester ServiceAccountReference `json:"requester"`

	// Grant is the name of a grant in the AccessCatalog.
	// +kubebuilder:validation:MinLength=1
	// +kubebuilder:validation:MaxLength=40
	// +kubebuilder:validation:Pattern=`^[a-z0-9]([-a-z0-9]*[a-z0-9])?$`
	Grant string `json:"grant"`

	// Target scopes the grant (for example, a Kubernetes namespace or
	// repository). It may only contain printable ASCII characters other than
	// space.
	// +optional
	// +kubebuilder:validation:MaxLength=63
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

// AccessRequestStatus is written through the status subresource. Approvers
// approve, deny, or revoke, and record who decided; the controller owns
// everything else.
type AccessRequestStatus struct {
	// Phase is the state of the request.
	// +optional
	Phase Phase `json:"phase,omitempty"`

	// ApprovedBy identifies the approver as <source>:<identity>, such as
	// kubernetes:<username> for CLI approvals or sso:<subject> for web
	// approvals.
	// +optional
	ApprovedBy string `json:"approvedBy,omitempty"`

	// Approver describes the approver. DisplayName is optional and
	// informational only; claims record only the matched and verified-absent
	// claim values that satisfied the matched AccessCatalog entry.
	// +optional
	Approver *ApproverDetails `json:"approver,omitempty"`

	// ApprovedAt is when the request was approved.
	// +optional
	ApprovedAt *metav1.Time `json:"approvedAt,omitempty"`

	// DecidedBy identifies who denied or revoked the request as
	// <source>:<identity>. It's empty when the controller ended the request.
	// +optional
	DecidedBy string `json:"decidedBy,omitempty"`

	// DecidedAt is when the request was denied or revoked.
	// +optional
	DecidedAt *metav1.Time `json:"decidedAt,omitempty"`

	// DecisionReason is the optional reason given for denying or revoking.
	// +optional
	// +kubebuilder:validation:MaxLength=1024
	DecisionReason string `json:"decisionReason,omitempty"`

	// DecisionEntry names the AccessCatalog approver entry used to deny or
	// revoke the request. Empty when the controller ended the request.
	// +optional
	// +kubebuilder:validation:MinLength=1
	// +kubebuilder:validation:MaxLength=40
	// +kubebuilder:validation:Pattern=`^[a-z0-9]([-a-z0-9]*[a-z0-9])?$`
	DecisionEntry string `json:"decisionEntry,omitempty"`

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

	// GrantedAt is when the controller started provisioning the grant. Only
	// the controller sets it.
	// +optional
	GrantedAt *metav1.Time `json:"grantedAt,omitempty"`

	// ExpiresAt is when the grant ends: GrantedAt plus the request's
	// duration. Only the controller sets it, before provisioning, and it
	// revokes the grant at this time at the latest.
	// +optional
	ExpiresAt *metav1.Time `json:"expiresAt,omitempty"`

	// Conditions describe the latest observations of the request.
	// +optional
	// +listType=map
	// +listMapKey=type
	Conditions []metav1.Condition `json:"conditions,omitempty"`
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

// ApproverDetails describes the identity behind status.approvedBy.
type ApproverDetails struct {
	// Entry names the AccessCatalog approver entry that authorized this
	// approval.
	// +optional
	// +kubebuilder:validation:MinLength=1
	// +kubebuilder:validation:MaxLength=40
	// +kubebuilder:validation:Pattern=`^[a-z0-9]([-a-z0-9]*[a-z0-9])?$`
	Entry string `json:"entry,omitempty"`

	// DisplayName is an optional, informational display name for the approver,
	// set only by external approval sources. It is never used for matching or
	// re-checks; UIs fall back to status.approvedBy when it is omitted.
	// +optional
	// +kubebuilder:validation:MaxLength=256
	DisplayName string `json:"displayName,omitempty"`

	// Claims holds only the matched value and verified-absent values that
	// satisfied the named AccessCatalog approver entry.
	// +optional
	// +kubebuilder:validation:MaxProperties=8
	// +kubebuilder:validation:XValidation:rule="self.all(k, size(k) >= 1 && size(k) <= 128 && k.matches('^[A-Za-z0-9_./:-]+$'))",message="claim names must be 1-128 characters matching ^[A-Za-z0-9_./:-]+$"
	Claims map[string]ClaimRecord `json:"claims,omitempty"`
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
// +kubebuilder:printcolumn:name="Approved By",type=string,JSONPath=`.status.approvedBy`
// +kubebuilder:printcolumn:name="Expires",type=date,JSONPath=`.status.expiresAt`
// +kubebuilder:printcolumn:name="Age",type=date,JSONPath=`.metadata.creationTimestamp`
// +kubebuilder:validation:XValidation:rule="self.metadata.name.size() <= 63",message="the name must be at most 63 characters, so it fits in a label"
// +kubebuilder:validation:XValidation:rule="!has(oldSelf.status) || !has(oldSelf.status.phase) || !(oldSelf.status.phase in ['Denied', 'Released', 'Revoked', 'Expired']) || (has(self.status) && has(self.status.phase) && self.status.phase == oldSelf.status.phase)",message="a request in a terminal phase can't change phase"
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
