package v1alpha1

import (
	apiextensionsv1 "k8s.io/apiextensions-apiserver/pkg/apis/apiextensions/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

// DefaultAccessPolicyName is the name of the singleton AccessPolicy jita reads.
const DefaultAccessPolicyName = "default"

// TargetMode controls whether spec.target is required, optional, or forbidden.
// +kubebuilder:validation:Enum=Required;Optional;None
type TargetMode string

const (
	TargetModeRequired TargetMode = "Required"
	TargetModeOptional TargetMode = "Optional"
	TargetModeNone     TargetMode = "None"
)

// TargetPolicy constrains spec.target on AccessRequests for a grant.
type TargetPolicy struct {
	// Mode controls whether spec.target is Required, Optional, or None.
	Mode TargetMode `json:"mode"`

	// Allowed restricts non-empty targets to this set when non-empty.
	// +optional
	// +listType=set
	// +kubebuilder:validation:MaxItems=64
	Allowed []string `json:"allowed,omitempty"`

	// Forbidden disallows matching targets.
	// +optional
	// +listType=set
	// +kubebuilder:validation:MaxItems=64
	Forbidden []string `json:"forbidden,omitempty"`
}

// PolicyGrant defines a grantable capability backed by a provider.
//
// +kubebuilder:validation:XValidation:rule="duration(self.defaultDuration) > duration('0s') && duration(self.defaultDuration) <= duration(self.maxDuration)",message="defaultDuration must be positive and at most maxDuration"
// +kubebuilder:validation:XValidation:rule="duration(self.maxDuration) <= duration('24h')",message="maxDuration must be at most 24h"
type PolicyGrant struct {
	// Name is what requesters ask for, for example pod-exec.
	// +kubebuilder:validation:MinLength=1
	// +kubebuilder:validation:MaxLength=40
	// +kubebuilder:validation:Pattern=`^[a-z0-9]([-a-z0-9]*[a-z0-9])?$`
	Name string `json:"name"`

	// Provider names the controller that fulfills this grant, for example kubernetes.
	// +kubebuilder:validation:MinLength=1
	// +kubebuilder:validation:MaxLength=63
	// +kubebuilder:validation:Pattern=`^[a-z0-9]([a-z0-9.-]*[a-z0-9])?$`
	Provider string `json:"provider"`

	// DefaultDuration applies when a request omits duration.
	DefaultDuration metav1.Duration `json:"defaultDuration"`

	// MaxDuration is the longest duration a request can have.
	MaxDuration metav1.Duration `json:"maxDuration"`

	// Target constrains spec.target on requests. Omitted means mode None.
	// +optional
	Target *TargetPolicy `json:"target,omitempty"`

	// Config holds opaque provider-specific configuration validated by the provider.
	// +optional
	// +kubebuilder:pruning:PreserveUnknownFields
	Config *apiextensionsv1.JSON `json:"config,omitempty"`
}

// PolicySubject identifies the ServiceAccount that requests and receives granted access.
type PolicySubject struct {
	// Name is the ServiceAccount name.
	// +kubebuilder:validation:MinLength=1
	// +kubebuilder:validation:MaxLength=253
	// +kubebuilder:validation:Pattern=`^[a-z0-9]([-a-z0-9.]*[a-z0-9])?$`
	Name string `json:"name"`

	// Namespace is the ServiceAccount's namespace.
	// +kubebuilder:validation:MinLength=1
	// +kubebuilder:validation:MaxLength=63
	// +kubebuilder:validation:Pattern=`^[a-z0-9]([-a-z0-9]*[a-z0-9])?$`
	Namespace string `json:"namespace"`
}

// AccessPolicySpec defines the requester subject and grantable capabilities.
type AccessPolicySpec struct {
	// Subject is the ServiceAccount that requests and receives granted access.
	Subject PolicySubject `json:"subject"`

	// Grants are the capabilities requesters can ask for.
	// +listType=map
	// +listMapKey=name
	// +kubebuilder:validation:MaxItems=32
	Grants []PolicyGrant `json:"grants"`
}

// AccessPolicy defines the cluster-wide requester subject and grantable
// capabilities. jita reads only the AccessPolicy named default.
//
// +kubebuilder:object:root=true
// +kubebuilder:resource:scope=Cluster
// +kubebuilder:validation:XValidation:rule="self.metadata.name == 'default'",message="the AccessPolicy must be named default"
type AccessPolicy struct {
	metav1.TypeMeta   `json:",inline"`
	metav1.ObjectMeta `json:"metadata,omitempty"`

	Spec AccessPolicySpec `json:"spec"`
}

// +kubebuilder:object:root=true
type AccessPolicyList struct {
	metav1.TypeMeta `json:",inline"`
	metav1.ListMeta `json:"metadata,omitempty"`
	Items           []AccessPolicy `json:"items"`
}

func init() {
	SchemeBuilder.Register(&AccessPolicy{}, &AccessPolicyList{})
}
