package v1alpha1

import (
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

// IdentitySourceSpec registers an external identity source's ServiceAccount.
type IdentitySourceSpec struct {
	// ServiceAccount is the ServiceAccount authorized to speak for identities
	// from this source when recording approvals, denials, and revocations.
	ServiceAccount ServiceAccountReference `json:"serviceAccount"`
}

// IdentitySource registers an external identity source (such as an OIDC
// identity provider served by jita-web). The built-in kubernetes identity
// source has no IdentitySource object. Only cluster administrators should
// create IdentitySources, since registering one lets its ServiceAccount attest
// approvals, denials, and revocations for identities recorded as
// <source>:<identity>.
//
// +kubebuilder:object:root=true
// +kubebuilder:resource:scope=Cluster,shortName=isrc
// +kubebuilder:printcolumn:name="ServiceAccount",type=string,JSONPath=`.spec.serviceAccount.name`
// +kubebuilder:printcolumn:name="Namespace",type=string,JSONPath=`.spec.serviceAccount.namespace`
// +kubebuilder:printcolumn:name="Age",type=date,JSONPath=`.metadata.creationTimestamp`
// +kubebuilder:validation:XValidation:rule="self.metadata.name != 'kubernetes' && self.metadata.name != 'system'",message="kubernetes and system are reserved source names and cannot be registered as an IdentitySource"
// +kubebuilder:validation:XValidation:rule="size(self.metadata.name) <= 63 && self.metadata.name.matches('^[a-z0-9]([a-z0-9.-]*[a-z0-9])?$')",message="source name must be 1-63 characters matching ^[a-z0-9]([a-z0-9.-]*[a-z0-9])?$"
type IdentitySource struct {
	metav1.TypeMeta   `json:",inline"`
	metav1.ObjectMeta `json:"metadata,omitempty"`

	Spec IdentitySourceSpec `json:"spec"`
}

// +kubebuilder:object:root=true
type IdentitySourceList struct {
	metav1.TypeMeta `json:",inline"`
	metav1.ListMeta `json:"metadata,omitempty"`
	Items           []IdentitySource `json:"items"`
}

func init() {
	SchemeBuilder.Register(&IdentitySource{}, &IdentitySourceList{})
}
