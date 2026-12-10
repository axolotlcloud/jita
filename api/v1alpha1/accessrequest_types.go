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

	// Target scopes the grant (for example, a Kubernetes namespace or repository).
	// +optional
	// +kubebuilder:validation:MaxLength=63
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

// AccessRequestStatus is written through the status subresource, by the
// approver (Approved, Denied, Revoked) and by the controller (everything else).
type AccessRequestStatus struct {
	// Phase is the state of the request.
	// +optional
	Phase Phase `json:"phase,omitempty"`

	// ApprovedBy identifies the approver: a Kubernetes username for CLI
	// approvals, or oidc:<issuer>#<subject> for web approvals.
	// +optional
	ApprovedBy string `json:"approvedBy,omitempty"`

	// Approver describes the approver. Name is for display only; email and
	// group record how the approver matched the AccessCatalog's approvers.
	// +optional
	Approver *ApproverDetails `json:"approver,omitempty"`

	// ApprovedAt is when the request was approved.
	// +optional
	ApprovedAt *metav1.Time `json:"approvedAt,omitempty"`

	// GrantRef is the provider-assigned reference for the provisioned grant.
	// The controller persists it before calling the provider.
	// +optional
	GrantRef string `json:"grantRef,omitempty"`

	// ExpiresAt is when the grant ends. The controller persists it before
	// provisioning and revokes the grant at this time at the latest.
	// +optional
	ExpiresAt *metav1.Time `json:"expiresAt,omitempty"`

	// Conditions describe the latest observations of the request.
	// +optional
	// +listType=map
	// +listMapKey=type
	Conditions []metav1.Condition `json:"conditions,omitempty"`
}

// ApproverDetails describes the identity behind status.approvedBy.
type ApproverDetails struct {
	// Name is the approver's display name.
	// +optional
	// +kubebuilder:validation:MaxLength=256
	Name string `json:"name,omitempty"`

	// Email is the approver's verified email, when the approver matched by email.
	// +optional
	// +kubebuilder:validation:MaxLength=320
	Email string `json:"email,omitempty"`

	// Group is the OIDC or Kubernetes group the approver matched by, when
	// the approver matched by group.
	// +optional
	// +kubebuilder:validation:MaxLength=256
	Group string `json:"group,omitempty"`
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
