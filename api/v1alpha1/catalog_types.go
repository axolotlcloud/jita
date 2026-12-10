package v1alpha1

import (
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

// CatalogName is the name of the only Catalog jita reads.
const CatalogName = "default"

// Scope says whether a role is granted with a RoleBinding in one namespace or
// with a ClusterRoleBinding.
// +kubebuilder:validation:Enum=Namespace;Cluster
type Scope string

const (
	ScopeNamespace Scope = "Namespace"
	ScopeCluster   Scope = "Cluster"
)

// CatalogRole is a role requesters can ask for.
//
// +kubebuilder:validation:XValidation:rule="duration(self.defaultDuration) > duration('0s') && duration(self.defaultDuration) <= duration(self.maxDuration)",message="defaultDuration must be positive and at most maxDuration"
// +kubebuilder:validation:XValidation:rule="duration(self.maxDuration) <= duration('24h')",message="maxDuration must be at most 24h"
type CatalogRole struct {
	// Name is what requesters ask for, for example pod-exec.
	// +kubebuilder:validation:MinLength=1
	// +kubebuilder:validation:MaxLength=40
	// +kubebuilder:validation:Pattern=`^[a-z0-9]([-a-z0-9]*[a-z0-9])?$`
	Name string `json:"name"`

	// ClusterRole is the ClusterRole the binding refers to.
	// +kubebuilder:validation:MinLength=1
	// +kubebuilder:validation:MaxLength=253
	ClusterRole string `json:"clusterRole"`

	// Scope is Namespace for a RoleBinding or Cluster for a
	// ClusterRoleBinding.
	Scope Scope `json:"scope"`

	// DefaultDuration applies when a request has no duration.
	DefaultDuration metav1.Duration `json:"defaultDuration"`

	// MaxDuration is the longest duration a request can have.
	MaxDuration metav1.Duration `json:"maxDuration"`
}

// CatalogSubject identifies the ServiceAccount that requests and receives
// granted bindings.
type CatalogSubject struct {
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

// CatalogSpec defines the requester subject and grantable roles.
type CatalogSpec struct {
	// Subject is the ServiceAccount that requests and receives granted bindings.
	Subject CatalogSubject `json:"subject"`

	// Roles are the roles requesters can ask for.
	// +listType=map
	// +listMapKey=name
	// +kubebuilder:validation:MaxItems=32
	Roles []CatalogRole `json:"roles"`

	// ForbiddenNamespaces are namespaces in which no role is granted.
	// +optional
	// +listType=set
	// +kubebuilder:validation:MaxItems=64
	ForbiddenNamespaces []string `json:"forbiddenNamespaces,omitempty"`
}

// Catalog is the cluster-wide list of grantable roles. jita reads only the
// Catalog named default.
//
// +kubebuilder:object:root=true
// +kubebuilder:resource:scope=Cluster
// +kubebuilder:validation:XValidation:rule="self.metadata.name == 'default'",message="the Catalog must be named default"
type Catalog struct {
	metav1.TypeMeta   `json:",inline"`
	metav1.ObjectMeta `json:"metadata,omitempty"`

	Spec CatalogSpec `json:"spec"`
}

// +kubebuilder:object:root=true
type CatalogList struct {
	metav1.TypeMeta `json:",inline"`
	metav1.ListMeta `json:"metadata,omitempty"`
	Items           []Catalog `json:"items"`
}

func init() {
	SchemeBuilder.Register(&Catalog{}, &CatalogList{})
}
