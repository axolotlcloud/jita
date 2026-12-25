package v1alpha1

import (
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

// ConditionAccepted is the condition type reporting whether an AccessProvider
// accepts a grant's configuration in the default AccessCatalog.
const ConditionAccepted = "Accepted"

// ConditionAutoApprove is the per-grant condition type reporting whether an
// AccessProvider accepts the grant's autoApprove opt-in. It is present only
// when the grant sets autoApprove, and only True when the provider proved the
// grant read-only.
const ConditionAutoApprove = "AutoApprove"

// AccessProviderTarget describes how an AccessProvider handles spec.target.
type AccessProviderTarget struct {
	// Modes lists the target modes this provider's grants support.
	// +listType=set
	// +kubebuilder:validation:MinItems=1
	// +kubebuilder:validation:MaxItems=2
	Modes []TargetMode `json:"modes"`

	// DisplayName is an optional label used by the CLI and web UI instead of
	// "target" (for example, Namespace).
	// +optional
	// +kubebuilder:validation:MinLength=1
	// +kubebuilder:validation:MaxLength=40
	DisplayName string `json:"displayName,omitempty"`
}

// AccessProviderSpec registers a grant provider's ServiceAccount and target
// capabilities.
type AccessProviderSpec struct {
	// ServiceAccount is the controller ServiceAccount authorized to fulfill
	// grants for this provider and write controller-owned AccessRequest status.
	ServiceAccount ServiceAccountReference `json:"serviceAccount"`

	// Target describes the target modes this provider supports and how UIs
	// label the target field.
	Target AccessProviderTarget `json:"target"`
}

// GrantValidationStatus reports whether an AccessProvider accepts one grant's
// configuration in the default AccessCatalog.
type GrantValidationStatus struct {
	// Name is the grant name in the default AccessCatalog.
	// +kubebuilder:validation:MinLength=1
	// +kubebuilder:validation:MaxLength=40
	// +kubebuilder:validation:Pattern=`^[a-z0-9]([-a-z0-9]*[a-z0-9])?$`
	Name string `json:"name"`

	// ObservedCatalogUID is the UID of the default AccessCatalog validated for
	// this grant entry.
	// +optional
	// +kubebuilder:validation:MaxLength=64
	ObservedCatalogUID string `json:"observedCatalogUID,omitempty"`

	// Conditions report validation state for this grant, including Accepted.
	// +optional
	// +listType=map
	// +listMapKey=type
	Conditions []metav1.Condition `json:"conditions,omitempty"`
}

// AccessProviderStatus holds per-grant validation results written by the
// provider controller.
type AccessProviderStatus struct {
	// ObservedCatalogUID is the UID of the default AccessCatalog most recently
	// validated by this provider. Together with ObservedCatalogGeneration, it
	// prevents stale Accepted status from qualifying if the default
	// AccessCatalog is deleted and recreated with the same generation.
	// +optional
	// +kubebuilder:validation:MaxLength=64
	ObservedCatalogUID string `json:"observedCatalogUID,omitempty"`

	// ObservedCatalogGeneration is the default AccessCatalog generation most
	// recently validated by this provider.
	// +optional
	ObservedCatalogGeneration int64 `json:"observedCatalogGeneration,omitempty"`

	// Grants lists validation status for each catalog grant naming this provider.
	// +optional
	// +listType=map
	// +listMapKey=name
	// +kubebuilder:validation:MaxItems=32
	Grants []GrantValidationStatus `json:"grants,omitempty"`
}

// AccessProvider registers a grant-fulfilling provider controller. Only cluster
// administrators should create AccessProviders, since registering one lets its
// ServiceAccount write controller-owned AccessRequest status.
//
// +kubebuilder:object:root=true
// +kubebuilder:subresource:status
// +kubebuilder:resource:scope=Cluster,shortName=aprov
// +kubebuilder:printcolumn:name="ServiceAccount",type=string,JSONPath=`.spec.serviceAccount.name`
// +kubebuilder:printcolumn:name="Namespace",type=string,JSONPath=`.spec.serviceAccount.namespace`
// +kubebuilder:printcolumn:name="Target Label",type=string,JSONPath=`.spec.target.displayName`
// +kubebuilder:printcolumn:name="Age",type=date,JSONPath=`.metadata.creationTimestamp`
// +kubebuilder:validation:XValidation:rule="size(self.metadata.name) <= 63 && self.metadata.name.matches('^[a-z0-9]([a-z0-9.-]*[a-z0-9])?$')",message="provider name must be 1-63 characters matching ^[a-z0-9]([a-z0-9.-]*[a-z0-9])?$"
type AccessProvider struct {
	metav1.TypeMeta   `json:",inline"`
	metav1.ObjectMeta `json:"metadata,omitempty"`

	Spec   AccessProviderSpec   `json:"spec"`
	Status AccessProviderStatus `json:"status,omitempty"`
}

// +kubebuilder:object:root=true
type AccessProviderList struct {
	metav1.TypeMeta `json:",inline"`
	metav1.ListMeta `json:"metadata,omitempty"`
	Items           []AccessProvider `json:"items"`
}

func init() {
	SchemeBuilder.Register(&AccessProvider{}, &AccessProviderList{})
}
