package v1alpha1

import (
	apiextensionsv1 "k8s.io/apiextensions-apiserver/pkg/apis/apiextensions/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

// DefaultAccessCatalogName is the name of the singleton AccessCatalog jita reads.
const DefaultAccessCatalogName = "default"

// GrantScope says whether requests for a grant name a target.
// +kubebuilder:validation:Enum=Namespace;Cluster
type GrantScope string

const (
	// GrantScopeNamespace grants require spec.target, which must pass the
	// grant's target rules. The kubernetes provider binds in that namespace.
	GrantScopeNamespace GrantScope = "Namespace"
	// GrantScopeCluster grants forbid spec.target. The kubernetes provider
	// binds cluster-wide.
	GrantScopeCluster GrantScope = "Cluster"
)

// TargetPolicy constrains spec.target on AccessRequests for a Namespace grant.
type TargetPolicy struct {
	// Allowed restricts targets to this set when non-empty.
	// +optional
	// +listType=set
	// +kubebuilder:validation:MaxItems=64
	// +kubebuilder:validation:items:MaxLength=63
	// +kubebuilder:validation:items:Pattern=`^[!-~]+$`
	Allowed []string `json:"allowed,omitempty"`

	// Forbidden disallows matching targets.
	// +optional
	// +listType=set
	// +kubebuilder:validation:MaxItems=64
	// +kubebuilder:validation:items:MaxLength=63
	// +kubebuilder:validation:items:Pattern=`^[!-~]+$`
	Forbidden []string `json:"forbidden,omitempty"`
}

// CatalogGrant defines a grantable capability backed by a provider.
//
// +kubebuilder:validation:XValidation:rule="self.scope == 'Namespace' || !has(self.target)",message="target applies only to grants with scope Namespace"
// +kubebuilder:validation:XValidation:rule="duration(self.defaultDuration) > duration('0s') && duration(self.defaultDuration) <= duration(self.maxDuration)",message="defaultDuration must be positive and at most maxDuration"
// +kubebuilder:validation:XValidation:rule="duration(self.maxDuration) <= duration('24h')",message="maxDuration must be at most 24h"
type CatalogGrant struct {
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

	// Scope is Namespace when each request names a target (a namespace for
	// the kubernetes provider), or Cluster when requests name none and the
	// grant applies cluster-wide.
	Scope GrantScope `json:"scope"`

	// Target constrains spec.target on requests for a Namespace grant.
	// +optional
	Target *TargetPolicy `json:"target,omitempty"`

	// Config holds opaque provider-specific configuration validated by the provider.
	// +optional
	// +kubebuilder:pruning:PreserveUnknownFields
	Config *apiextensionsv1.JSON `json:"config,omitempty"`

	// RequireRecentAuth makes web approvers sign in again before approving
	// this grant unless they signed in within the last few minutes. Requests
	// without a target always require it.
	// +optional
	RequireRecentAuth bool `json:"requireRecentAuth,omitempty"`
}

// ServiceAccountReference identifies a ServiceAccount by namespace and name.
type ServiceAccountReference struct {
	// Namespace is the ServiceAccount's namespace.
	// +kubebuilder:validation:MinLength=1
	// +kubebuilder:validation:MaxLength=63
	// +kubebuilder:validation:Pattern=`^[a-z0-9]([-a-z0-9]*[a-z0-9])?$`
	Namespace string `json:"namespace"`

	// Name is the ServiceAccount's name.
	// +kubebuilder:validation:MinLength=1
	// +kubebuilder:validation:MaxLength=253
	// +kubebuilder:validation:Pattern=`^[a-z0-9]([-a-z0-9.]*[a-z0-9])?$`
	Name string `json:"name"`
}

// Approver identifies who may approve, deny, and revoke requests. Set exactly
// one of oidc or kubernetes.
//
// +kubebuilder:validation:XValidation:rule="has(self.oidc) != has(self.kubernetes)",message="set exactly one of oidc or kubernetes"
type Approver struct {
	// OIDC matches identities that sign in to the web interface.
	// +optional
	OIDC *OIDCApprover `json:"oidc,omitempty"`

	// Kubernetes matches a Kubernetes user or group that approves with the CLI.
	// +optional
	Kubernetes *KubernetesApprover `json:"kubernetes,omitempty"`
}

// OIDCApprover matches web interface identities from one issuer by their
// subject, verified email, or group. Set exactly one of subject, email, or
// group.
//
// +kubebuilder:validation:XValidation:rule="(has(self.subject) ? 1 : 0) + (has(self.email) ? 1 : 0) + (has(self.group) ? 1 : 0) == 1",message="set exactly one of subject, email, or group"
type OIDCApprover struct {
	// Issuer is the identity provider's issuer URL, exactly as it appears in
	// the iss claim.
	// +kubebuilder:validation:MinLength=1
	// +kubebuilder:validation:MaxLength=512
	// +kubebuilder:validation:Pattern=`^https?://[^\s#?]+$`
	Issuer string `json:"issuer"`

	// Subject matches the sub claim.
	// +optional
	// +kubebuilder:validation:MinLength=1
	// +kubebuilder:validation:MaxLength=256
	Subject string `json:"subject,omitempty"`

	// Email matches a verified email claim, ignoring ASCII case.
	// +optional
	// +kubebuilder:validation:MaxLength=320
	// +kubebuilder:validation:Pattern=`^[^@\s]+@[^@\s]+$`
	Email string `json:"email,omitempty"`

	// Group matches one value of the groups claim.
	// +optional
	// +kubebuilder:validation:MinLength=1
	// +kubebuilder:validation:MaxLength=256
	Group string `json:"group,omitempty"`
}

// KubernetesApprover matches a Kubernetes user by username or group. Set
// exactly one. A ServiceAccount is an approver only when listed by username.
//
// +kubebuilder:validation:XValidation:rule="has(self.username) != has(self.group)",message="set exactly one of username or group"
type KubernetesApprover struct {
	// Username is the approver's Kubernetes username.
	// +optional
	// +kubebuilder:validation:MinLength=1
	// +kubebuilder:validation:MaxLength=512
	Username string `json:"username,omitempty"`

	// Group is a Kubernetes group whose members are approvers.
	// +optional
	// +kubebuilder:validation:MinLength=1
	// +kubebuilder:validation:MaxLength=512
	Group string `json:"group,omitempty"`
}

// AccessCatalogSpec defines who may request access and the grants they may request.
type AccessCatalogSpec struct {
	// Subjects are the ServiceAccounts that may create AccessRequests. A grant
	// is bound only to the subject that requested it.
	// +listType=map
	// +listMapKey=namespace
	// +listMapKey=name
	// +kubebuilder:validation:MinItems=1
	// +kubebuilder:validation:MaxItems=64
	Subjects []ServiceAccountReference `json:"subjects"`

	// Approvers may approve, deny, and revoke requests. The admission policy
	// and the controllers refuse approvals from anyone else.
	// +listType=atomic
	// +kubebuilder:validation:MinItems=1
	// +kubebuilder:validation:MaxItems=64
	Approvers []Approver `json:"approvers"`

	// Grants are the capabilities subjects can ask for.
	// +listType=map
	// +listMapKey=name
	// +kubebuilder:validation:MaxItems=32
	Grants []CatalogGrant `json:"grants"`
}

// AccessCatalog lists who may request access and which grants they may
// request, within which limits. It doesn't grant or enforce anything by itself:
// the admission policy and the provider controllers read it to validate
// AccessRequests. jita reads only the AccessCatalog named default.
//
// +kubebuilder:object:root=true
// +kubebuilder:resource:scope=Cluster
// +kubebuilder:validation:XValidation:rule="self.metadata.name == 'default'",message="the AccessCatalog must be named default"
type AccessCatalog struct {
	metav1.TypeMeta   `json:",inline"`
	metav1.ObjectMeta `json:"metadata,omitempty"`

	Spec AccessCatalogSpec `json:"spec"`
}

// +kubebuilder:object:root=true
type AccessCatalogList struct {
	metav1.TypeMeta `json:",inline"`
	metav1.ListMeta `json:"metadata,omitempty"`
	Items           []AccessCatalog `json:"items"`
}

func init() {
	SchemeBuilder.Register(&AccessCatalog{}, &AccessCatalogList{})
}
