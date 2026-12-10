package v1alpha1

import (
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

// AccessRequestSpec is what the agent asks for. Apart from released, every
// field is immutable once the request exists.
//
// +kubebuilder:validation:XValidation:rule="self.role == oldSelf.role && self.reason == oldSelf.reason && has(self.__namespace__) == has(oldSelf.__namespace__) && (!has(self.__namespace__) || self.__namespace__ == oldSelf.__namespace__) && has(self.duration) == has(oldSelf.duration) && (!has(self.duration) || self.duration == oldSelf.duration)",message="role, namespace, duration, and reason are immutable"
// +kubebuilder:validation:XValidation:rule="!has(oldSelf.released) || !oldSelf.released || (has(self.released) && self.released)",message="released can't be set back to false"
type AccessRequestSpec struct {
	// Role is the name of a role in the Catalog.
	// +kubebuilder:validation:MinLength=1
	// +kubebuilder:validation:MaxLength=40
	// +kubebuilder:validation:Pattern=`^[a-z0-9]([-a-z0-9]*[a-z0-9])?$`
	Role string `json:"role"`

	// Namespace is the namespace to grant the role in. It's empty for
	// cluster-scoped roles.
	// +optional
	// +kubebuilder:validation:MaxLength=63
	Namespace string `json:"namespace,omitempty"`

	// Duration is how long the grant lasts after approval. Without it, the
	// role's default duration from the Catalog applies.
	// +optional
	// +kubebuilder:validation:XValidation:rule="duration(self) > duration('0s') && duration(self) <= duration('24h')",message="duration must be positive and at most 24h"
	Duration *metav1.Duration `json:"duration,omitempty"`

	// Reason says why the agent needs the access.
	// +kubebuilder:validation:MinLength=1
	// +kubebuilder:validation:MaxLength=1024
	Reason string `json:"reason"`

	// Released is set to true by the agent to end the request early. It
	// can't be set back to false.
	// +optional
	Released bool `json:"released,omitempty"`
}

// Phase is the state of an AccessRequest.
// +kubebuilder:validation:Enum=Pending;Approved;Denied;Granted;Released;Revoked;Expired
type Phase string

// The phases of an AccessRequest. Denied, Released, Revoked, and Expired are
// terminal.
const (
	// PhasePending waits for a human to approve or deny the request.
	PhasePending Phase = "Pending"
	// PhaseApproved is set by the approver. The controller then creates
	// the binding.
	PhaseApproved Phase = "Approved"
	// PhaseDenied is set by the approver, or by the controller when the
	// request isn't valid against the Catalog.
	PhaseDenied Phase = "Denied"
	// PhaseGranted means the binding exists until status.expiresAt.
	PhaseGranted Phase = "Granted"
	// PhaseReleased means the agent ended the request.
	PhaseReleased Phase = "Released"
	// PhaseRevoked is set by the approver to end the request.
	PhaseRevoked Phase = "Revoked"
	// PhaseExpired means the grant ran out, its binding disappeared, or
	// nobody approved the request in time.
	PhaseExpired Phase = "Expired"
)

// IsTerminal reports whether the phase is final.
func (p Phase) IsTerminal() bool {
	switch p {
	case PhaseDenied, PhaseReleased, PhaseRevoked, PhaseExpired:
		return true
	}
	return false
}

// ConditionGranted is the condition type that says whether the binding
// exists, with a reason and message for the current phase.
const ConditionGranted = "Granted"

// AccessRequestStatus is written through the status subresource, by the
// approver (Approved, Denied, Revoked) and by the controller (everything
// else).
type AccessRequestStatus struct {
	// Phase is the state of the request.
	// +optional
	Phase Phase `json:"phase,omitempty"`

	// ApprovedBy is the username of the approver.
	// +optional
	ApprovedBy string `json:"approvedBy,omitempty"`

	// ApprovedAt is when the request was approved.
	// +optional
	ApprovedAt *metav1.Time `json:"approvedAt,omitempty"`

	// BindingName is the name of the RoleBinding or ClusterRoleBinding.
	// The controller sets it before it creates the binding.
	// +optional
	BindingName string `json:"bindingName,omitempty"`

	// ExpiresAt is when the grant ends. The controller sets it before it
	// creates the binding and deletes the binding at this time at the
	// latest.
	// +optional
	ExpiresAt *metav1.Time `json:"expiresAt,omitempty"`

	// Conditions describe the latest observations of the request.
	// +optional
	// +listType=map
	// +listMapKey=type
	Conditions []metav1.Condition `json:"conditions,omitempty"`
}

// AccessRequest asks for a Catalog role for a limited time.
//
// +kubebuilder:object:root=true
// +kubebuilder:subresource:status
// +kubebuilder:resource:scope=Namespaced,shortName=ar
// +kubebuilder:printcolumn:name="Role",type=string,JSONPath=`.spec.role`
// +kubebuilder:printcolumn:name="Namespace",type=string,JSONPath=`.spec.namespace`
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

// AccessRequestList is a list of AccessRequests.
//
// +kubebuilder:object:root=true
type AccessRequestList struct {
	metav1.TypeMeta `json:",inline"`
	metav1.ListMeta `json:"metadata,omitempty"`
	Items           []AccessRequest `json:"items"`
}

func init() {
	SchemeBuilder.Register(&AccessRequest{}, &AccessRequestList{})
}
