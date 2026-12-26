package v1alpha1

import (
	apiextensionsv1 "k8s.io/apiextensions-apiserver/pkg/apis/apiextensions/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

// DefaultAccessCatalogName is the name of the singleton AccessCatalog jita reads.
const DefaultAccessCatalogName = "default"

// WildcardAll matches every grant or subject entry when used as the sole item
// in a grants or subjects list.
const WildcardAll = "*"

const (
	// MaxCatalogStatusRegistrations is the maximum number of AccessProvider or
	// IdentitySource entries mirrored in AccessCatalog.status.
	MaxCatalogStatusRegistrations = 64

	// ConditionProvidersSynced reports whether AccessProvider registrations were
	// mirrored into AccessCatalog.status.providers.
	ConditionProvidersSynced = "ProvidersSynced"

	// ConditionSourcesSynced reports whether IdentitySource registrations were
	// mirrored into AccessCatalog.status.sources.
	ConditionSourcesSynced = "SourcesSynced"
)

// TargetMode says whether requests for a grant name a target.
// +kubebuilder:validation:Enum=Required;None
type TargetMode string

const (
	// TargetRequired grants require spec.target. The kubernetes provider binds
	// in that namespace.
	TargetRequired TargetMode = "Required"
	// TargetNone grants forbid spec.target. The kubernetes provider binds
	// cluster-wide.
	TargetNone TargetMode = "None"
)

// AutoApprovePolicy opts a provably read-only catalog grant into automatic
// approval by its provider controller. Off when omitted.
//
// +kubebuilder:validation:XValidation:rule="duration(self.maxDuration) > duration('0s') && duration(self.maxDuration) <= duration('1h')",message="autoApprove.maxDuration must be positive and at most 1h"
type AutoApprovePolicy struct {
	// MaxDuration is the longest effective request duration eligible for
	// automatic approval. Must be positive, at most 1h, and at most the
	// grant's maxDuration. Requests exceeding this duration (up to the grant's
	// maxDuration) remain Pending for human approval.
	MaxDuration metav1.Duration `json:"maxDuration"`

	// Subjects optionally restricts automatic approval to the listed
	// AccessCatalog subject entry names. When omitted or empty, any subject
	// entry authorized to request this grant qualifies. Entries referencing an
	// unknown subject match nothing.
	// +optional
	// +listType=set
	// +kubebuilder:validation:MaxItems=64
	// +kubebuilder:validation:items:MinLength=1
	// +kubebuilder:validation:items:MaxLength=40
	// +kubebuilder:validation:items:Pattern=`^[a-z0-9]([-a-z0-9]*[a-z0-9])?$`
	Subjects []string `json:"subjects,omitempty"`
}

// CatalogGrant defines a grantable capability backed by a provider.
//
// +kubebuilder:validation:XValidation:rule="duration(self.defaultDuration) > duration('0s') && duration(self.defaultDuration) <= duration(self.maxDuration)",message="defaultDuration must be positive and at most maxDuration"
// +kubebuilder:validation:XValidation:rule="duration(self.maxDuration) <= duration('24h')",message="maxDuration must be at most 24h"
// +kubebuilder:validation:XValidation:rule="!has(self.autoApprove) || duration(self.autoApprove.maxDuration) <= duration(self.maxDuration)",message="autoApprove.maxDuration must be at most maxDuration"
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

	// Target is Required when each request must name a spec.target (a
	// namespace for the kubernetes provider), or None when requests must omit
	// spec.target (cluster-wide for the kubernetes provider). When omitted,
	// the grant uses its AccessProvider's single supported target mode; if
	// the provider supports multiple modes, target must be set.
	// +optional
	Target TargetMode `json:"target,omitempty"`

	// AutoApprove optionally opts a provably read-only grant into automatic
	// approval by its provider controller. Off by default; provider validation
	// refuses any grant that is not provably read-only.
	// +optional
	AutoApprove *AutoApprovePolicy `json:"autoApprove,omitempty"`

	// Config holds opaque provider-specific configuration validated by the provider.
	// +optional
	// +kubebuilder:pruning:PreserveUnknownFields
	Config *apiextensionsv1.JSON `json:"config,omitempty"`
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

// ClaimCondition matches when the named claim satisfies Values (when set),
// NotValues (when set), or MaxAge (when set). Matching is exact and
// case-sensitive; MaxAge compares an RFC 3339 UTC timestamp against the
// approval's at timestamp and cannot be combined with Values or NotValues.
//
// +kubebuilder:validation:XValidation:rule="(has(self.values) && self.values.size() > 0) || (has(self.notValues) && self.notValues.size() > 0) || has(self.maxAge)",message="set at least one of values, notValues, or maxAge"
// +kubebuilder:validation:XValidation:rule="!has(self.maxAge) || ((!has(self.values) || self.values.size() == 0) && (!has(self.notValues) || self.notValues.size() == 0))",message="maxAge cannot be combined with values or notValues"
type ClaimCondition struct {
	// Claim names a top-level claim for the entry's source: for kubernetes,
	// username, uid, groups, or extra.<key>; for OIDC sources, any top-level
	// ID token claim (such as sub, email, groups, amr, or auth_time).
	// +kubebuilder:validation:MinLength=1
	// +kubebuilder:validation:MaxLength=128
	// +kubebuilder:validation:Pattern=`^[A-Za-z0-9_./:-]+$`
	Claim string `json:"claim"`

	// Values is a set of accepted values for Claim (any one matches).
	// +optional
	// +listType=set
	// +kubebuilder:validation:MaxItems=256
	// +kubebuilder:validation:items:MinLength=1
	// +kubebuilder:validation:items:MaxLength=256
	Values []string `json:"values,omitempty"`

	// NotValues is a set of disallowed values for Claim (none may be present).
	// +optional
	// +listType=set
	// +kubebuilder:validation:MaxItems=32
	// +kubebuilder:validation:items:MinLength=1
	// +kubebuilder:validation:items:MaxLength=256
	NotValues []string `json:"notValues,omitempty"`

	// MaxAge requires Claim to record an RFC 3339 UTC timestamp no older than
	// this duration at the approval's at timestamp.
	// +optional
	// +kubebuilder:validation:XValidation:rule="duration(self) > duration('0s') && duration(self) <= duration('24h')",message="maxAge must be positive and at most 24h"
	MaxAge *metav1.Duration `json:"maxAge,omitempty"`
}

// Subject identifies who may create AccessRequests. All conditions in When
// must hold. Only the kubernetes identity source is supported.
//
// +kubebuilder:validation:XValidation:rule="self.when.all(w, w.claim in ['username', 'uid', 'groups'] || (w.claim.startsWith('extra.') && size(w.claim) > 6))",message="kubernetes subject claims must be username, uid, groups, or extra.<key>"
// +kubebuilder:validation:XValidation:rule="self.when.all(w, !has(w.maxAge))",message="kubernetes subjects cannot use maxAge"
// +kubebuilder:validation:XValidation:rule="self.when.all(w, !has(w.values) || size(w.values) <= 64)",message="subject claim conditions may list at most 64 values"
type Subject struct {
	// Name uniquely identifies this subject entry in the catalog and in
	// spec.subject.entry.
	// +kubebuilder:validation:MinLength=1
	// +kubebuilder:validation:MaxLength=40
	// +kubebuilder:validation:Pattern=`^[a-z0-9]([-a-z0-9]*[a-z0-9])?$`
	Name string `json:"name"`

	// Source names the subject identity source. Only kubernetes is supported.
	// +optional
	// +kubebuilder:default=kubernetes
	// +kubebuilder:validation:Enum=kubernetes
	Source string `json:"source,omitempty"`

	// When lists the claim conditions that must all hold for this entry to
	// match. Each claim appears at most once.
	// +listType=map
	// +listMapKey=claim
	// +kubebuilder:validation:MinItems=1
	// +kubebuilder:validation:MaxItems=8
	When []ClaimCondition `json:"when"`

	// Grants lists the catalog grants this subject may request, or ["*"] for
	// all grants. When "*" is used, it must be the only item. Entries
	// referencing an unknown grant match nothing.
	// +listType=set
	// +kubebuilder:validation:MinItems=1
	// +kubebuilder:validation:MaxItems=32
	// +kubebuilder:validation:XValidation:rule="!('*' in self) || self.size() == 1",message="\"*\" must be the only item when used"
	// +kubebuilder:validation:items:MinLength=1
	// +kubebuilder:validation:items:MaxLength=40
	// +kubebuilder:validation:items:Pattern=`^(\*|[a-z0-9]([-a-z0-9]*[a-z0-9])?)$`
	Grants []string `json:"grants"`
}

// Approver identifies who may approve, deny, and revoke requests. All
// conditions in When must hold.
//
// +kubebuilder:validation:XValidation:rule="self.source != 'system'",message="system is reserved for automatic controller approvals"
// +kubebuilder:validation:XValidation:rule="self.source != 'kubernetes' || self.when.all(w, w.claim in ['username', 'uid', 'groups'] || (w.claim.startsWith('extra.') && size(w.claim) > 6))",message="kubernetes approver claims must be username, uid, groups, or extra.<key>"
// +kubebuilder:validation:XValidation:rule="self.source != 'kubernetes' || self.when.all(w, !has(w.maxAge))",message="kubernetes approvers cannot use maxAge"
type Approver struct {
	// Name uniquely identifies this approver entry in the catalog and in
	// status.approvals[].entry and status.decision.entry.
	// +kubebuilder:validation:MinLength=1
	// +kubebuilder:validation:MaxLength=40
	// +kubebuilder:validation:Pattern=`^[a-z0-9]([-a-z0-9]*[a-z0-9])?$`
	Name string `json:"name"`

	// Source names the identity source: kubernetes for direct Kubernetes
	// users, or an external IdentitySource name (for example sso or entra).
	// +kubebuilder:validation:MinLength=1
	// +kubebuilder:validation:MaxLength=63
	// +kubebuilder:validation:Pattern=`^[a-z0-9]([a-z0-9.-]*[a-z0-9])?$`
	Source string `json:"source"`

	// When lists the claim conditions that must all hold for this entry to
	// match. Each claim appears at most once.
	// +listType=map
	// +listMapKey=claim
	// +kubebuilder:validation:MinItems=1
	// +kubebuilder:validation:MaxItems=8
	When []ClaimCondition `json:"when"`

	// Grants lists the catalog grants this approver may act on, or ["*"] for
	// all grants. When "*" is used, it must be the only item. Entries
	// referencing an unknown grant match nothing.
	// +listType=set
	// +kubebuilder:validation:MinItems=1
	// +kubebuilder:validation:MaxItems=32
	// +kubebuilder:validation:XValidation:rule="!('*' in self) || self.size() == 1",message="\"*\" must be the only item when used"
	// +kubebuilder:validation:items:MinLength=1
	// +kubebuilder:validation:items:MaxLength=40
	// +kubebuilder:validation:items:Pattern=`^(\*|[a-z0-9]([-a-z0-9]*[a-z0-9])?)$`
	Grants []string `json:"grants"`

	// Subjects lists the subject entries whose requests this approver may
	// approve, deny, or revoke, or ["*"] for all subjects. When "*" is used,
	// it must be the only item. Entries referencing an unknown subject match
	// nothing.
	// +listType=set
	// +kubebuilder:validation:MinItems=1
	// +kubebuilder:validation:MaxItems=64
	// +kubebuilder:validation:XValidation:rule="!('*' in self) || self.size() == 1",message="\"*\" must be the only item when used"
	// +kubebuilder:validation:items:MinLength=1
	// +kubebuilder:validation:items:MaxLength=40
	// +kubebuilder:validation:items:Pattern=`^(\*|[a-z0-9]([-a-z0-9]*[a-z0-9])?)$`
	Subjects []string `json:"subjects"`
}

// AccessProviderBinding is the controller-synced summary of an AccessProvider
// read by the AccessRequest admission policy.
type AccessProviderBinding struct {
	// Username is the provider ServiceAccount's Kubernetes username.
	// +kubebuilder:validation:MinLength=1
	// +kubebuilder:validation:MaxLength=340
	Username string `json:"username"`

	// TargetModes lists the target modes this provider supports.
	// +listType=set
	// +kubebuilder:validation:MinItems=1
	// +kubebuilder:validation:MaxItems=2
	TargetModes []TargetMode `json:"targetModes"`
}

// AccessCatalogStatus holds controller-synced AccessProvider and
// IdentitySource registrations read by the admission policy.
type AccessCatalogStatus struct {
	// Providers maps each registered AccessProvider name to its ServiceAccount
	// username and supported target modes.
	// +optional
	// +kubebuilder:validation:MaxProperties=64
	Providers map[string]AccessProviderBinding `json:"providers,omitempty"`

	// Sources maps each registered IdentitySource name (never kubernetes) to
	// its ServiceAccount username.
	// +optional
	// +kubebuilder:validation:MaxProperties=64
	Sources map[string]string `json:"sources,omitempty"`

	// Conditions describe sync status for the AccessCatalog, including whether
	// AccessProvider or IdentitySource registrations exceeded the status map cap.
	// +optional
	// +listType=map
	// +listMapKey=type
	Conditions []metav1.Condition `json:"conditions,omitempty"`
}

// AccessCatalogSpec defines who may request access and the grants they may request.
type AccessCatalogSpec struct {
	// Subjects define who may create AccessRequests. A grant is bound only to
	// the requester that created it.
	// +listType=map
	// +listMapKey=name
	// +kubebuilder:validation:MinItems=1
	// +kubebuilder:validation:MaxItems=64
	Subjects []Subject `json:"subjects"`

	// Approvers may approve, deny, and revoke requests. The admission policy
	// and the controllers refuse approvals from anyone else.
	// +listType=map
	// +listMapKey=name
	// +kubebuilder:validation:MinItems=1
	// +kubebuilder:validation:MaxItems=256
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
// +kubebuilder:subresource:status
// +kubebuilder:resource:scope=Cluster
// +kubebuilder:validation:XValidation:rule="self.metadata.name == 'default'",message="the AccessCatalog must be named default"
type AccessCatalog struct {
	metav1.TypeMeta   `json:",inline"`
	metav1.ObjectMeta `json:"metadata,omitempty"`

	Spec   AccessCatalogSpec   `json:"spec"`
	Status AccessCatalogStatus `json:"status,omitempty"`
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
