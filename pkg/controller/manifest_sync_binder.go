package controller

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"
	"sync"
	"time"

	admissionregistrationv1 "k8s.io/api/admissionregistration/v1"
	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	rbacv1 "k8s.io/api/rbac/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/resource"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/labels"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/apimachinery/pkg/util/intstr"
	"k8s.io/apimachinery/pkg/util/yaml"
	"k8s.io/client-go/rest"
	"k8s.io/client-go/tools/events"
	"k8s.io/client-go/util/workqueue"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/builder"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/event"
	"sigs.k8s.io/controller-runtime/pkg/handler"
	"sigs.k8s.io/controller-runtime/pkg/log"
	"sigs.k8s.io/controller-runtime/pkg/manager"
	"sigs.k8s.io/controller-runtime/pkg/predicate"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"

	"github.com/axolotlcloud/jita/api/v1alpha1"
	"github.com/axolotlcloud/jita/deploy"
	"github.com/axolotlcloud/jita/internal/catalog"
	"github.com/axolotlcloud/jita/pkg/provider"
	k8sprovider "github.com/axolotlcloud/jita/pkg/provider/kubernetes"
	talosprovider "github.com/axolotlcloud/jita/pkg/provider/talos"
)

const (
	// TalosManifestSyncServiceAccountNamespace is the fixed namespace of the
	// dedicated manifest-sync ServiceAccount. Never read from AccessProvider.
	TalosManifestSyncServiceAccountNamespace = "jita-system"

	// TalosManifestSyncServiceAccountName is the fixed name of the dedicated
	// manifest-sync ServiceAccount holding zero standing RBAC. Both
	// jita-controller and the jita-talos-provider-manifest-sync VAP pin this
	// exact identity.
	TalosManifestSyncServiceAccountName = "jita-talos-manifest-sync"

	// TalosManifestSyncUsername is the exact Kubernetes username matched by the
	// jita-talos-provider-manifest-sync ValidatingAdmissionPolicy.
	TalosManifestSyncUsername = "system:serviceaccount:" + TalosManifestSyncServiceAccountNamespace + ":" + TalosManifestSyncServiceAccountName

	// TalosManifestSyncClusterRoleName is the unbound ClusterRole bound
	// transiently at cluster scope during live UpgradeK8s manifest sync.
	TalosManifestSyncClusterRoleName = "jita-talos-provider-manifest-sync-cluster"

	// TalosManifestSyncKubeSystemRoleName is the unbound ClusterRole bound
	// transiently via a kube-system RoleBinding during live UpgradeK8s
	// manifest sync.
	TalosManifestSyncKubeSystemRoleName = "jita-talos-provider-manifest-sync-kube-system"

	// TalosManifestSyncPolicyName is the required ValidatingAdmissionPolicy
	// and ValidatingAdmissionPolicyBinding name verified by jita-controller
	// before creating transient manifest-sync bindings.
	TalosManifestSyncPolicyName = "jita-talos-provider-manifest-sync"

	// TalosManifestSyncNamespace is the target namespace for the transient
	// kube-system RoleBinding.
	TalosManifestSyncNamespace = "kube-system"

	// LabelTalosManifestSync marks transient bindings created by
	// TalosManifestSyncReconciler.
	LabelTalosManifestSync = "jita.axolotl.cloud/talos-manifest-sync"

	// LabelTalosUpgrade records the owning TalosUpgrade name.
	LabelTalosUpgrade = "jita.axolotl.cloud/talos-upgrade"

	// LabelTalosUpgradeNamespace records the owning TalosUpgrade namespace.
	LabelTalosUpgradeNamespace = "jita.axolotl.cloud/talos-upgrade-namespace"

	// LabelTalosUpgradeUID records the owning TalosUpgrade UID.
	LabelTalosUpgradeUID = "jita.axolotl.cloud/talos-upgrade-uid"

	// AnnotationManifestSyncExpiresAt latches the hard RFC3339 UTC deadline on
	// the transient bindings themselves so deadline cleanup works without
	// relying on provider-written status timestamps.
	AnnotationManifestSyncExpiresAt = "jita.axolotl.cloud/manifest-sync-expires-at"

	// DefaultMaxManifestSyncDuration caps how long transient manifest-sync
	// bindings may remain active even if the authorizing AccessRequest has a
	// longer remaining lifetime or jita-talos-provider crashes permanently.
	DefaultMaxManifestSyncDuration = 15 * time.Minute

	// DefaultManifestSyncRecheckInterval controls how frequently active
	// manifest-sync bindings are re-verified against live admission policy,
	// authorization, and expiry.
	DefaultManifestSyncRecheckInterval = 5 * time.Second

	defaultEnforcementProbeTimeout  = 2 * time.Second
	defaultEnforcementProbeInterval = 50 * time.Millisecond

	manifestSyncStartClockSkew = time.Minute

	ReasonManifestSyncBound                   = "Bound"
	ReasonManifestSyncRevoked                 = "ManifestSyncEnded"
	ReasonManifestSyncExpired                 = "ManifestSyncExpired"
	ReasonManifestSyncPolicyMissing           = "ManifestSyncPolicyMissing"
	ReasonManifestSyncPolicyUnreadable        = "ManifestSyncPolicyUnreadable"
	ReasonManifestSyncPolicyDeleting          = "ManifestSyncPolicyDeleting"
	ReasonManifestSyncPolicyMismatch          = "ManifestSyncPolicyMismatch"
	ReasonManifestSyncPolicyBindingMissing    = "ManifestSyncPolicyBindingMissing"
	ReasonManifestSyncPolicyBindingUnreadable = "ManifestSyncPolicyBindingUnreadable"
	ReasonManifestSyncPolicyBindingDeleting   = "ManifestSyncPolicyBindingDeleting"
	ReasonManifestSyncPolicyBindingInvalid    = "ManifestSyncPolicyBindingInvalid"
	ReasonManifestSyncPolicyNotEnforcing      = "ManifestSyncPolicyNotEnforcing"
	ReasonManifestSyncPolicyChanged           = "ManifestSyncPolicyChanged"
	ReasonManifestSyncBindForbidden           = "ManifestSyncBindForbidden"
	ReasonManifestSyncBindingMismatch         = "ManifestSyncBindingMismatch"
	ReasonManifestSyncProviderInvalid         = "ManifestSyncProviderInvalid"
	ReasonManifestSyncInvalidStart            = "ManifestSyncInvalidStart"
	ReasonManifestSyncMissingFence            = "ManifestSyncMissingFence"
)

var (
	errUpgradeGoneOrReplaced  = errors.New("TalosUpgrade was deleted or replaced")
	errManifestSyncBindingBad = errors.New("existing manifest-sync binding does not match expected role or subject")
)

// TalosManifestSyncServiceAccount returns the fixed ServiceAccount bound
// transiently during live UpgradeK8s bootstrap manifest sync.
func TalosManifestSyncServiceAccount() v1alpha1.ServiceAccountReference {
	return v1alpha1.ServiceAccountReference{
		Namespace: TalosManifestSyncServiceAccountNamespace,
		Name:      TalosManifestSyncServiceAccountName,
	}
}

// ManifestSyncBindingName returns the deterministic ClusterRoleBinding and
// kube-system RoleBinding name for a TalosUpgrade UID.
func ManifestSyncBindingName(uid types.UID) string {
	sum := sha256.Sum256([]byte(uid))
	return fmt.Sprintf("jita-talos-sync-%s", hex.EncodeToString(sum[:4]))
}

var (
	shippedPolicyDigestOnce sync.Once
	shippedPolicyDigest     string
	shippedPolicyDigestErr  error
)

// ShippedManifestSyncPolicyDigest returns the canonical SHA-256 digest of the
// shipped jita-talos-provider-manifest-sync ValidatingAdmissionPolicy spec
// embedded from deploy/providers/talos/validatingadmissionpolicy.yaml.
func ShippedManifestSyncPolicyDigest() (string, error) {
	shippedPolicyDigestOnce.Do(func() {
		vap, err := ParseManifestSyncPolicyYAML(deploy.TalosValidatingAdmissionPolicyYAML)
		if err != nil {
			shippedPolicyDigestErr = err
			return
		}
		shippedPolicyDigest, shippedPolicyDigestErr = CanonicalPolicySpecDigest(&vap.Spec)
	})
	return shippedPolicyDigest, shippedPolicyDigestErr
}

// ParseManifestSyncPolicyYAML decodes a multi-document YAML manifest and
// returns the ValidatingAdmissionPolicy named TalosManifestSyncPolicyName.
func ParseManifestSyncPolicyYAML(raw []byte) (*admissionregistrationv1.ValidatingAdmissionPolicy, error) {
	dec := yaml.NewYAMLOrJSONDecoder(bytes.NewReader(raw), 4096)
	for {
		var doc map[string]any
		err := dec.Decode(&doc)
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, fmt.Errorf("decode ValidatingAdmissionPolicy YAML: %w", err)
		}
		if len(doc) == 0 {
			continue
		}
		kind, _ := doc["kind"].(string)
		if kind != "ValidatingAdmissionPolicy" {
			continue
		}
		metaMap, _ := doc["metadata"].(map[string]any)
		name, _ := metaMap["name"].(string)
		if name != TalosManifestSyncPolicyName {
			continue
		}
		rawJSON, err := json.Marshal(doc)
		if err != nil {
			return nil, fmt.Errorf("marshal policy %q to JSON: %w", name, err)
		}
		var vap admissionregistrationv1.ValidatingAdmissionPolicy
		if err := json.Unmarshal(rawJSON, &vap); err != nil {
			return nil, fmt.Errorf("unmarshal ValidatingAdmissionPolicy %q: %w", name, err)
		}
		return &vap, nil
	}
	return nil, fmt.Errorf("ValidatingAdmissionPolicy %q not found in embedded manifest", TalosManifestSyncPolicyName)
}

type normalizedPolicySpec struct {
	ParamKind        *admissionregistrationv1.ParamKind        `json:"paramKind,omitempty"`
	MatchConstraints *normalizedMatchResources                 `json:"matchConstraints,omitempty"`
	Validations      []normalizedValidation                    `json:"validations,omitempty"`
	FailurePolicy    admissionregistrationv1.FailurePolicyType `json:"failurePolicy"`
	AuditAnnotations []admissionregistrationv1.AuditAnnotation `json:"auditAnnotations,omitempty"`
	MatchConditions  []admissionregistrationv1.MatchCondition  `json:"matchConditions,omitempty"`
	Variables        []admissionregistrationv1.Variable        `json:"variables,omitempty"`
}

type normalizedMatchResources struct {
	NamespaceSelector    *metav1.LabelSelector                   `json:"namespaceSelector,omitempty"`
	ObjectSelector       *metav1.LabelSelector                   `json:"objectSelector,omitempty"`
	ResourceRules        []normalizedNamedRule                   `json:"resourceRules,omitempty"`
	ExcludeResourceRules []normalizedNamedRule                   `json:"excludeResourceRules,omitempty"`
	MatchPolicy          admissionregistrationv1.MatchPolicyType `json:"matchPolicy"`
}

type normalizedNamedRule struct {
	ResourceNames []string                                `json:"resourceNames,omitempty"`
	APIGroups     []string                                `json:"apiGroups,omitempty"`
	APIVersions   []string                                `json:"apiVersions,omitempty"`
	Operations    []admissionregistrationv1.OperationType `json:"operations,omitempty"`
	Resources     []string                                `json:"resources,omitempty"`
	Scope         admissionregistrationv1.ScopeType       `json:"scope"`
}

type normalizedValidation struct {
	Expression        string              `json:"expression"`
	Message           string              `json:"message,omitempty"`
	Reason            metav1.StatusReason `json:"reason,omitempty"`
	MessageExpression string              `json:"messageExpression,omitempty"`
}

func isEmptyLabelSelector(sel *metav1.LabelSelector) bool {
	return sel == nil || (len(sel.MatchLabels) == 0 && len(sel.MatchExpressions) == 0)
}

func normalizeNamedRules(rules []admissionregistrationv1.NamedRuleWithOperations) []normalizedNamedRule {
	if len(rules) == 0 {
		return nil
	}
	out := make([]normalizedNamedRule, len(rules))
	for i, r := range rules {
		scope := admissionregistrationv1.AllScopes
		if r.Scope != nil && *r.Scope != "" {
			scope = *r.Scope
		}
		nr := normalizedNamedRule{
			Scope: scope,
		}
		if len(r.ResourceNames) > 0 {
			nr.ResourceNames = slices.Clone(r.ResourceNames)
		}
		if len(r.APIGroups) > 0 {
			nr.APIGroups = slices.Clone(r.APIGroups)
		}
		if len(r.APIVersions) > 0 {
			nr.APIVersions = slices.Clone(r.APIVersions)
		}
		if len(r.Operations) > 0 {
			nr.Operations = slices.Clone(r.Operations)
		}
		if len(r.Resources) > 0 {
			nr.Resources = slices.Clone(r.Resources)
		}
		out[i] = nr
	}
	return out
}

// CanonicalPolicySpecDigest normalizes kube-apiserver defaulted fields on a
// ValidatingAdmissionPolicySpec (such as FailurePolicy=Fail,
// MatchPolicy=Equivalent, Scope=*, and empty label selectors) and returns a
// deterministic "sha256:<hex>" digest of the enforcement semantics.
func CanonicalPolicySpecDigest(spec *admissionregistrationv1.ValidatingAdmissionPolicySpec) (string, error) {
	if spec == nil {
		return "", errors.New("ValidatingAdmissionPolicy spec is nil")
	}
	failurePolicy := admissionregistrationv1.Fail
	if spec.FailurePolicy != nil && *spec.FailurePolicy != "" {
		failurePolicy = *spec.FailurePolicy
	}
	norm := normalizedPolicySpec{
		ParamKind:     spec.ParamKind.DeepCopy(),
		FailurePolicy: failurePolicy,
	}
	if spec.MatchConstraints != nil {
		mp := admissionregistrationv1.Equivalent
		if spec.MatchConstraints.MatchPolicy != nil && *spec.MatchConstraints.MatchPolicy != "" {
			mp = *spec.MatchConstraints.MatchPolicy
		}
		mc := &normalizedMatchResources{
			ResourceRules:        normalizeNamedRules(spec.MatchConstraints.ResourceRules),
			ExcludeResourceRules: normalizeNamedRules(spec.MatchConstraints.ExcludeResourceRules),
			MatchPolicy:          mp,
		}
		if !isEmptyLabelSelector(spec.MatchConstraints.NamespaceSelector) {
			mc.NamespaceSelector = spec.MatchConstraints.NamespaceSelector.DeepCopy()
		}
		if !isEmptyLabelSelector(spec.MatchConstraints.ObjectSelector) {
			mc.ObjectSelector = spec.MatchConstraints.ObjectSelector.DeepCopy()
		}
		norm.MatchConstraints = mc
	}
	if len(spec.Validations) > 0 {
		norm.Validations = make([]normalizedValidation, len(spec.Validations))
		for i, v := range spec.Validations {
			reason := metav1.StatusReasonInvalid
			if v.Reason != nil && *v.Reason != "" {
				reason = *v.Reason
			}
			norm.Validations[i] = normalizedValidation{
				Expression:        v.Expression,
				Message:           v.Message,
				Reason:            reason,
				MessageExpression: v.MessageExpression,
			}
		}
	}
	if len(spec.AuditAnnotations) > 0 {
		norm.AuditAnnotations = slices.Clone(spec.AuditAnnotations)
	}
	if len(spec.MatchConditions) > 0 {
		norm.MatchConditions = slices.Clone(spec.MatchConditions)
	}
	if len(spec.Variables) > 0 {
		norm.Variables = slices.Clone(spec.Variables)
	}
	raw, err := json.Marshal(norm)
	if err != nil {
		return "", fmt.Errorf("marshal canonical ValidatingAdmissionPolicy spec: %w", err)
	}
	sum := sha256.Sum256(raw)
	return "sha256:" + hex.EncodeToString(sum[:]), nil
}

// TalosManifestSyncReconciler runs inside jita-controller (which already owns
// Kubernetes RBAC binding lifecycle) and creates/removes transient
// least-privilege manifest-sync bindings for the dedicated
// jita-system/jita-talos-manifest-sync ServiceAccount strictly during the
// manifest-sync phase of an approved live UpgradeK8s TalosUpgrade.
//
// Before reporting bindings ready, it verifies the shipped
// jita-talos-provider-manifest-sync ValidatingAdmissionPolicy and its Deny
// binding statically AND proves active kube-apiserver enforcement with
// server-side dryRun probes impersonating jita-talos-manifest-sync. It also
// watches the policy and binding and immediately deletes live bindings on any
// change.
type TalosManifestSyncReconciler struct {
	client.Client

	// APIReader bypasses the informer cache for security-sensitive reads
	// (TalosUpgrade status, ValidatingAdmissionPolicy/Binding verification,
	// ServiceAccount checks, and orphan cleanup).
	APIReader client.Reader

	// RestConfig is jita-controller's Kubernetes REST config used to construct
	// an impersonated client for server-side dryRun enforcement probes against
	// jita-system/jita-talos-manifest-sync.
	RestConfig *rest.Config

	// EnforcementProbeClient optionally overrides the impersonated client used
	// to run server-side dryRun admission enforcement probes (used in tests).
	EnforcementProbeClient client.Client

	// GrantVerifier verifies that the TalosUpgrade's authorizing AccessRequest
	// is currently Granted, valid, and unexpired.
	GrantVerifier *AccessRequestReconciler

	// Recorder emits Warning events on TalosUpgrade when manifest-sync binding
	// provisioning is refused or revoked.
	Recorder events.EventRecorder

	// Namespace is the namespace containing TalosUpgrade and AccessRequest
	// objects (defaults to catalog.DefaultNamespace).
	Namespace string

	// Clock overrides time.Now for tests.
	Clock func() time.Time

	// MaxSyncDuration caps how long transient bindings remain active for one
	// manifest-sync phase (defaults to DefaultMaxManifestSyncDuration).
	MaxSyncDuration time.Duration

	// RecheckInterval controls how frequently active bindings are re-verified
	// (defaults to DefaultManifestSyncRecheckInterval).
	RecheckInterval time.Duration

	// EnforcementProbeTimeout bounds how long dryRun probes retry while RBAC
	// propagates after newly creating the transient bindings.
	EnforcementProbeTimeout time.Duration

	// ExpectedPolicyDigest overrides ShippedManifestSyncPolicyDigest in tests.
	ExpectedPolicyDigest string

	probeClientMu   sync.Mutex
	probeClientOnce client.Client

	keyLocks sync.Map // types.NamespacedName -> *sync.Mutex
	uidLocks sync.Map // types.UID -> *sync.Mutex
}

func (r *TalosManifestSyncReconciler) lockKey(key types.NamespacedName) func() {
	v, _ := r.keyLocks.LoadOrStore(key, &sync.Mutex{})
	mu := v.(*sync.Mutex)
	mu.Lock()
	return mu.Unlock
}

func (r *TalosManifestSyncReconciler) lockUID(uid types.UID) func() {
	if uid == "" {
		return func() {}
	}
	v, _ := r.uidLocks.LoadOrStore(uid, &sync.Mutex{})
	mu := v.(*sync.Mutex)
	mu.Lock()
	return mu.Unlock
}

func (r *TalosManifestSyncReconciler) reader() client.Reader {
	if r.APIReader != nil {
		return r.APIReader
	}
	return r.Client
}

func (r *TalosManifestSyncReconciler) namespace() string {
	if r.Namespace == "" {
		return catalog.DefaultNamespace
	}
	return r.Namespace
}

func (r *TalosManifestSyncReconciler) now() time.Time {
	if r.Clock != nil {
		return r.Clock().UTC()
	}
	return time.Now().UTC()
}

func (r *TalosManifestSyncReconciler) maxSyncDuration() time.Duration {
	if r.MaxSyncDuration > 0 {
		return r.MaxSyncDuration
	}
	return DefaultMaxManifestSyncDuration
}

func (r *TalosManifestSyncReconciler) activeRecheckInterval() time.Duration {
	if r.RecheckInterval > 0 {
		return r.RecheckInterval
	}
	return DefaultManifestSyncRecheckInterval
}

func (r *TalosManifestSyncReconciler) enforcementProbeTimeout() time.Duration {
	if r.EnforcementProbeTimeout > 0 {
		return r.EnforcementProbeTimeout
	}
	return defaultEnforcementProbeTimeout
}

func (r *TalosManifestSyncReconciler) expectedPolicyDigest() (string, error) {
	if r.ExpectedPolicyDigest != "" {
		return r.ExpectedPolicyDigest, nil
	}
	return ShippedManifestSyncPolicyDigest()
}

func (r *TalosManifestSyncReconciler) enforcementProbeClient() (client.Client, error) {
	if r.EnforcementProbeClient != nil {
		return r.EnforcementProbeClient, nil
	}
	r.probeClientMu.Lock()
	defer r.probeClientMu.Unlock()
	if r.probeClientOnce != nil {
		return r.probeClientOnce, nil
	}
	if r.RestConfig == nil {
		return nil, errors.New("TalosManifestSyncReconciler requires RestConfig or EnforcementProbeClient to prove ValidatingAdmissionPolicy enforcement")
	}
	probeCfg := rest.CopyConfig(r.RestConfig)
	// Impersonate ONLY the dedicated manifest-sync ServiceAccount username (no
	// groups) so RBAC only needs namespaced impersonate on that single SA.
	probeCfg.Impersonate = rest.ImpersonationConfig{
		UserName: TalosManifestSyncUsername,
	}
	probeScheme := runtime.NewScheme()
	if err := corev1.AddToScheme(probeScheme); err != nil {
		return nil, err
	}
	if err := appsv1.AddToScheme(probeScheme); err != nil {
		return nil, err
	}
	c, err := client.New(probeCfg, client.Options{Scheme: probeScheme})
	if err != nil {
		return nil, fmt.Errorf("create manifest-sync enforcement probe client: %w", err)
	}
	r.probeClientOnce = c
	return c, nil
}

// SetupWithManager registers the manifest-sync binding controller, watches
// TalosUpgrade, AccessRequest, AccessCatalog, AccessProvider, managed RBAC
// bindings, AND ValidatingAdmissionPolicy / ValidatingAdmissionPolicyBinding
// (revoking live bindings immediately on policy change), and adds a startup
// orphan sweep that never invokes Reconcile outside the work queue.
func (r *TalosManifestSyncReconciler) SetupWithManager(mgr ctrl.Manager) error {
	if r.Recorder == nil {
		r.Recorder = mgr.GetEventRecorder("jita-talos-manifest-sync-binder")
	}
	if r.RestConfig == nil {
		r.RestConfig = mgr.GetConfig()
	}

	isManifestSyncBinding := predicate.NewPredicateFuncs(func(obj client.Object) bool {
		lbls := obj.GetLabels()
		return lbls[k8sprovider.LabelManagedBy] == k8sprovider.ManagedByValue &&
			lbls[LabelTalosManifestSync] == "true"
	})

	mapBinding := func(_ context.Context, obj client.Object) []reconcile.Request {
		lbls := obj.GetLabels()
		ns := lbls[LabelTalosUpgradeNamespace]
		name := lbls[LabelTalosUpgrade]
		if ns == "" || name == "" || ns != r.namespace() {
			return nil
		}
		return []reconcile.Request{{NamespacedName: types.NamespacedName{Namespace: ns, Name: name}}}
	}

	mapAccessRequest := func(_ context.Context, obj client.Object) []reconcile.Request {
		ar, ok := obj.(*v1alpha1.AccessRequest)
		if !ok || ar.Namespace != r.namespace() {
			return nil
		}
		if ar.Status.Provider == talosprovider.ProviderName {
			if ns, name, _, ok := talosprovider.ParseControllerGrantRef(ar.Status.GrantRef); ok {
				return []reconcile.Request{{NamespacedName: types.NamespacedName{Namespace: ns, Name: name}}}
			}
		}
		if name, _, err := talosprovider.ParseControllerTarget(ar.Spec.Target); err == nil {
			return []reconcile.Request{{NamespacedName: types.NamespacedName{Namespace: ar.Namespace, Name: name}}}
		}
		return nil
	}

	enqueueActiveUpgrades := func(ctx context.Context, _ client.Object) []reconcile.Request {
		return r.activeUpgradeRequests(ctx)
	}

	isManifestSyncPolicy := predicate.Funcs{
		CreateFunc: func(e event.CreateEvent) bool {
			return e.Object != nil && e.Object.GetName() == TalosManifestSyncPolicyName
		},
		UpdateFunc: func(e event.UpdateEvent) bool {
			if e.ObjectNew == nil || e.ObjectNew.GetName() != TalosManifestSyncPolicyName {
				return false
			}
			// Ignore pure informer resyncs where ResourceVersion is unchanged.
			if e.ObjectOld != nil && e.ObjectOld.GetResourceVersion() == e.ObjectNew.GetResourceVersion() {
				return false
			}
			return true
		},
		DeleteFunc: func(e event.DeleteEvent) bool {
			return e.Object != nil && e.Object.GetName() == TalosManifestSyncPolicyName
		},
		GenericFunc: func(e event.GenericEvent) bool {
			return false
		},
	}

	// On any update or deletion of the manifest-sync ValidatingAdmissionPolicy
	// or its binding, immediately delete all active transient bindings before
	// enqueuing upgrades for status update. (On Create, only enqueue.)
	policyEventHandler := handler.Funcs{
		CreateFunc: func(ctx context.Context, _ event.CreateEvent, q workqueue.TypedRateLimitingInterface[reconcile.Request]) {
			for _, req := range r.activeUpgradeRequests(ctx) {
				q.Add(req)
			}
		},
		UpdateFunc: func(ctx context.Context, _ event.UpdateEvent, q workqueue.TypedRateLimitingInterface[reconcile.Request]) {
			r.revokeAllBindingsOnPolicyChange(ctx)
			for _, req := range r.activeUpgradeRequests(ctx) {
				q.Add(req)
			}
		},
		DeleteFunc: func(ctx context.Context, _ event.DeleteEvent, q workqueue.TypedRateLimitingInterface[reconcile.Request]) {
			r.revokeAllBindingsOnPolicyChange(ctx)
			for _, req := range r.activeUpgradeRequests(ctx) {
				q.Add(req)
			}
		},
	}

	if err := ctrl.NewControllerManagedBy(mgr).
		Named("talos-manifest-sync-binder").
		For(&v1alpha1.TalosUpgrade{}).
		Watches(&v1alpha1.AccessRequest{}, handler.EnqueueRequestsFromMapFunc(mapAccessRequest)).
		Watches(&v1alpha1.AccessCatalog{}, handler.EnqueueRequestsFromMapFunc(enqueueActiveUpgrades)).
		Watches(&v1alpha1.AccessProvider{}, handler.EnqueueRequestsFromMapFunc(enqueueActiveUpgrades)).
		Watches(&admissionregistrationv1.ValidatingAdmissionPolicy{}, policyEventHandler, builder.WithPredicates(isManifestSyncPolicy)).
		Watches(&admissionregistrationv1.ValidatingAdmissionPolicyBinding{}, policyEventHandler, builder.WithPredicates(isManifestSyncPolicy)).
		Watches(&rbacv1.ClusterRoleBinding{}, handler.EnqueueRequestsFromMapFunc(mapBinding), builder.WithPredicates(isManifestSyncBinding)).
		Watches(&rbacv1.RoleBinding{}, handler.EnqueueRequestsFromMapFunc(mapBinding), builder.WithPredicates(isManifestSyncBinding)).
		Complete(r); err != nil {
		return err
	}

	return mgr.Add(manager.RunnableFunc(func(ctx context.Context) error {
		if !mgr.GetCache().WaitForCacheSync(ctx) {
			return ctx.Err()
		}
		if err := r.SweepOrphanBindings(ctx); err != nil {
			log.FromContext(ctx).Error(err, "startup sweep of Talos manifest-sync bindings failed")
		}
		return nil
	}))
}

func (r *TalosManifestSyncReconciler) activeUpgradeRequests(ctx context.Context) []reconcile.Request {
	var list v1alpha1.TalosUpgradeList
	if err := r.List(ctx, &list, client.InNamespace(r.namespace())); err != nil {
		log.FromContext(ctx).Error(err, "list TalosUpgrades for manifest-sync recheck")
		return nil
	}
	var reqs []reconcile.Request
	for i := range list.Items {
		tu := &list.Items[i]
		if tu.Spec.Operation != v1alpha1.TalosOperationUpgradeK8s {
			continue
		}
		activeSync := tu.Status.ManifestSync != nil && tu.Status.ManifestSync.Phase == v1alpha1.TalosManifestSyncPhaseActive
		bound := tu.Status.ManifestSyncBinding != nil && tu.Status.ManifestSyncBinding.State == v1alpha1.TalosManifestSyncBindingBound
		if activeSync || bound {
			reqs = append(reqs, reconcile.Request{NamespacedName: client.ObjectKeyFromObject(tu)})
		}
	}
	return reqs
}

// revokeAllBindingsOnPolicyChange immediately withdraws all live
// jita-managed manifest-sync bindings when the required
// ValidatingAdmissionPolicy or its binding changes or is deleted. Each
// deletion is serialized under the binding's owning TalosUpgrade UID lock.
func (r *TalosManifestSyncReconciler) revokeAllBindingsOnPolicyChange(ctx context.Context) {
	delCtx, cancel := rollbackContext(ctx)
	defer cancel()

	sel := labels.SelectorFromSet(labels.Set{
		k8sprovider.LabelManagedBy: k8sprovider.ManagedByValue,
		LabelTalosManifestSync:     "true",
	})
	var crbList rbacv1.ClusterRoleBindingList
	if err := r.reader().List(delCtx, &crbList, &client.ListOptions{LabelSelector: sel}); err != nil {
		log.FromContext(ctx).Error(err, "list manifest-sync ClusterRoleBindings for policy-change revocation")
	} else {
		for i := range crbList.Items {
			b := &crbList.Items[i]
			unlock := r.lockUID(types.UID(b.Labels[LabelTalosUpgradeUID]))
			if err := r.deleteBinding(delCtx, b); err != nil {
				log.FromContext(ctx).Error(err, "delete manifest-sync ClusterRoleBinding on policy change", "name", b.Name)
			}
			unlock()
		}
	}

	var rbList rbacv1.RoleBindingList
	if err := r.reader().List(delCtx, &rbList, &client.ListOptions{LabelSelector: sel}); err != nil {
		log.FromContext(ctx).Error(err, "list manifest-sync RoleBindings for policy-change revocation")
	} else {
		for i := range rbList.Items {
			b := &rbList.Items[i]
			unlock := r.lockUID(types.UID(b.Labels[LabelTalosUpgradeUID]))
			if err := r.deleteBinding(delCtx, b); err != nil {
				log.FromContext(ctx).Error(err, "delete manifest-sync RoleBinding on policy change", "namespace", b.Namespace, "name", b.Name)
			}
			unlock()
		}
	}
}

// SweepOrphanBindings scans all jita-managed manifest-sync bindings uncached
// and deletes any binding whose TalosUpgrade is missing, UID-mismatched,
// ineligible, already revoked, or past its latched deadline. It never invokes
// Reconcile directly outside the controller-runtime work queue; eligible active
// upgrades are reconciled serially by the queue's startup watch events.
func (r *TalosManifestSyncReconciler) SweepOrphanBindings(ctx context.Context) error {
	sel := labels.SelectorFromSet(labels.Set{
		k8sprovider.LabelManagedBy: k8sprovider.ManagedByValue,
		LabelTalosManifestSync:     "true",
	})

	var crbList rbacv1.ClusterRoleBindingList
	if err := r.reader().List(ctx, &crbList, &client.ListOptions{LabelSelector: sel}); err != nil {
		return fmt.Errorf("list manifest-sync ClusterRoleBindings: %w", err)
	}
	var rbList rbacv1.RoleBindingList
	if err := r.reader().List(ctx, &rbList, &client.ListOptions{LabelSelector: sel}); err != nil {
		return fmt.Errorf("list manifest-sync RoleBindings: %w", err)
	}

	objs := make([]client.Object, 0, len(crbList.Items)+len(rbList.Items))
	for i := range crbList.Items {
		objs = append(objs, &crbList.Items[i])
	}
	for i := range rbList.Items {
		objs = append(objs, &rbList.Items[i])
	}

	now := r.now()
	var errs []error
	for _, obj := range objs {
		lbls := obj.GetLabels()
		ns := lbls[LabelTalosUpgradeNamespace]
		name := lbls[LabelTalosUpgrade]
		uid := types.UID(lbls[LabelTalosUpgradeUID])
		if ns == "" || name == "" || uid == "" || ns != r.namespace() {
			if err := r.deleteBinding(ctx, obj); err != nil {
				errs = append(errs, err)
			}
			continue
		}
		key := types.NamespacedName{Namespace: ns, Name: name}
		unlockKey := r.lockKey(key)
		unlockUID := r.lockUID(uid)
		err := r.sweepOneBindingLocked(ctx, key, uid, obj, now)
		unlockUID()
		unlockKey()
		if err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

func (r *TalosManifestSyncReconciler) sweepOneBindingLocked(
	ctx context.Context,
	key types.NamespacedName,
	uid types.UID,
	obj client.Object,
	now time.Time,
) error {
	if exp, ok := parseBindingExpiresAt(obj.GetAnnotations()); ok && !now.Before(exp) {
		return r.deleteBinding(ctx, obj)
	}

	var tu v1alpha1.TalosUpgrade
	err := r.reader().Get(ctx, key, &tu)
	if apierrors.IsNotFound(err) {
		return r.deleteBinding(ctx, obj)
	}
	if err != nil {
		return err
	}
	if tu.UID != uid || !wantsManifestSyncBindings(&tu) || isBindingAlreadyRevoked(&tu) {
		return r.deleteBinding(ctx, obj)
	}
	if tu.Status.ManifestSyncBinding != nil && tu.Status.ManifestSyncBinding.ExpiresAt != nil && !now.Before(tu.Status.ManifestSyncBinding.ExpiresAt.Time) {
		return r.deleteBinding(ctx, obj)
	}
	return nil
}

func parseBindingExpiresAt(ann map[string]string) (time.Time, bool) {
	raw := strings.TrimSpace(ann[AnnotationManifestSyncExpiresAt])
	if raw == "" {
		return time.Time{}, false
	}
	t, err := time.Parse(time.RFC3339, raw)
	if err != nil {
		return time.Time{}, false
	}
	return t.UTC(), true
}

func isBindingAlreadyRevoked(tu *v1alpha1.TalosUpgrade) bool {
	return tu.Status.ManifestSyncBinding != nil &&
		tu.Status.ManifestSyncBinding.State == v1alpha1.TalosManifestSyncBindingRevoked
}

func hasDispatchFence(tu *v1alpha1.TalosUpgrade) bool {
	return len(tu.Status.Nodes) > 0 &&
		tu.Status.Nodes[0].DispatchedAt != nil &&
		!tu.Status.Nodes[0].DispatchedAt.IsZero()
}

func wantsManifestSyncBindings(tu *v1alpha1.TalosUpgrade) bool {
	if !tu.DeletionTimestamp.IsZero() {
		return false
	}
	if tu.Spec.Operation != v1alpha1.TalosOperationUpgradeK8s || tu.Spec.UpgradeK8s == nil || tu.Spec.UpgradeK8s.DryRun {
		return false
	}
	if tu.Status.Phase != v1alpha1.TalosUpgradePhaseRunning {
		return false
	}
	if !hasDispatchFence(tu) {
		return false
	}
	return tu.Status.ManifestSync != nil && tu.Status.ManifestSync.Phase == v1alpha1.TalosManifestSyncPhaseActive
}

// Reconcile enforces that transient manifest-sync bindings exist for req if
// and only if it is an actively syncing, dispatched, validly authorized live
// UpgradeK8s within its single latched deadline, with the exact shipped
// ValidatingAdmissionPolicy verified and actively denying dry-run probes.
func (r *TalosManifestSyncReconciler) Reconcile(ctx context.Context, req ctrl.Request) (ctrl.Result, error) {
	if req.Namespace != r.namespace() {
		return ctrl.Result{}, nil
	}

	ctx, cancel := context.WithTimeout(ctx, reconcileTimeout)
	defer cancel()

	unlockKey := r.lockKey(req.NamespacedName)
	defer unlockKey()

	var tu v1alpha1.TalosUpgrade
	if err := r.reader().Get(ctx, req.NamespacedName, &tu); err != nil {
		if apierrors.IsNotFound(err) {
			return ctrl.Result{}, r.cleanupBindingsForName(ctx, req.Namespace, req.Name, "")
		}
		return ctrl.Result{}, err
	}

	unlockUID := r.lockUID(tu.UID)
	defer unlockUID()

	now := r.now()

	// 1. Deadline and terminal/ineligible cleanup BY EXACT DETERMINISTIC NAME
	// FIRST, before any List, catalog read, grant verification, or VAP read so
	// unrelated API errors can never stall revocation.
	latchedDeadline, hasLatchedDeadline := r.readLatchedDeadlineByName(ctx, &tu)

	// If this upgrade already reached Revoked, never reopen bindings (one sync
	// attempt per upgrade).
	if isBindingAlreadyRevoked(&tu) {
		if _, err := r.revokeNamedBindingsForUID(ctx, tu.UID); err != nil {
			return ctrl.Result{}, err
		}
		return ctrl.Result{}, nil
	}

	// If the upgrade is not actively syncing (including missing dispatch fence),
	// immediately revoke by name.
	if !wantsManifestSyncBindings(&tu) {
		// Special case: provider set Active without a dispatch fence.
		if tu.DeletionTimestamp.IsZero() &&
			tu.Spec.Operation == v1alpha1.TalosOperationUpgradeK8s &&
			tu.Spec.UpgradeK8s != nil && !tu.Spec.UpgradeK8s.DryRun &&
			tu.Status.Phase == v1alpha1.TalosUpgradePhaseRunning &&
			tu.Status.ManifestSync != nil && tu.Status.ManifestSync.Phase == v1alpha1.TalosManifestSyncPhaseActive &&
			!hasDispatchFence(&tu) {
			return r.refuseOrRevoke(ctx, &tu, latchedDeadline, hasLatchedDeadline,
				ReasonManifestSyncMissingFence, "TalosUpgrade has no persisted dispatch fence (status.nodes[0].dispatchedAt)")
		}
		deleted, err := r.revokeNamedBindingsForUID(ctx, tu.UID)
		if err != nil {
			return ctrl.Result{}, err
		}
		if deleted || (tu.Status.ManifestSyncBinding != nil && tu.Status.ManifestSyncBinding.State == v1alpha1.TalosManifestSyncBindingBound) {
			desired := &v1alpha1.TalosManifestSyncBindingStatus{
				State:   v1alpha1.TalosManifestSyncBindingRevoked,
				Reason:  ReasonManifestSyncRevoked,
				Message: "transient manifest-sync RBAC bindings removed",
			}
			if hasLatchedDeadline {
				exp := metav1.NewTime(latchedDeadline)
				desired.ExpiresAt = &exp
			}
			if pErr := r.setBindingStatus(ctx, &tu, desired); pErr != nil && !errors.Is(pErr, errUpgradeGoneOrReplaced) {
				return ctrl.Result{}, pErr
			}
		}
		return ctrl.Result{}, nil
	}

	// Enforce latched controller-owned deadline first (never extendable).
	if hasLatchedDeadline && !now.Before(latchedDeadline) {
		return r.refuseOrRevoke(ctx, &tu, latchedDeadline, true, ReasonManifestSyncExpired,
			fmt.Sprintf("manifest-sync phase reached latched binding deadline (%s)", latchedDeadline.UTC().Format(time.RFC3339)))
	}

	// Validate provider-reported startedAt (can only tighten, never extend).
	startedAt := tu.Status.ManifestSync.StartedAt
	if startedAt == nil || startedAt.IsZero() {
		return r.refuseOrRevoke(ctx, &tu, latchedDeadline, hasLatchedDeadline,
			ReasonManifestSyncInvalidStart, "TalosUpgrade.status.manifestSync.startedAt is required")
	}
	if startedAt.After(now.Add(manifestSyncStartClockSkew)) {
		return r.refuseOrRevoke(ctx, &tu, latchedDeadline, hasLatchedDeadline,
			ReasonManifestSyncInvalidStart, "TalosUpgrade.status.manifestSync.startedAt is too far in the future")
	}
	effectiveStart := startedAt.Time
	if effectiveStart.After(now) {
		effectiveStart = now
	}
	syncCapDeadline := effectiveStart.Add(r.maxSyncDuration())
	if !now.Before(syncCapDeadline) {
		return r.refuseOrRevoke(ctx, &tu, latchedDeadline, hasLatchedDeadline, ReasonManifestSyncExpired,
			fmt.Sprintf("manifest-sync phase exceeded maximum binding duration (%s)", r.maxSyncDuration()))
	}

	// Best-effort cleanup of stale bindings from a previously deleted
	// TalosUpgrade that reused the same namespace/name.
	if err := r.cleanupBindingsForName(ctx, tu.Namespace, tu.Name, tu.UID); err != nil {
		_, _ = r.revokeNamedBindingsForUID(ctx, tu.UID)
		return ctrl.Result{}, err
	}

	// 2. Positive verification: withdraw any existing bindings immediately
	// whenever positive verification fails or is pending.
	withdrawAndReturnErr := func(err error) (ctrl.Result, error) {
		if _, revErr := r.revokeNamedBindingsForUID(ctx, tu.UID); revErr != nil {
			return ctrl.Result{}, errors.Join(err, revErr)
		}
		return ctrl.Result{}, err
	}

	if r.GrantVerifier == nil {
		return withdrawAndReturnErr(errors.New("TalosManifestSyncReconciler requires GrantVerifier"))
	}
	if tu.Status.AccessRequestName == "" || tu.Status.AccessRequestUID == "" {
		return r.refuseOrRevoke(ctx, &tu, latchedDeadline, hasLatchedDeadline,
			"AccessRequestMissing", "TalosUpgrade has no bound AccessRequest")
	}

	arKey := types.NamespacedName{Namespace: tu.Namespace, Name: tu.Status.AccessRequestName}
	ver, err := r.GrantVerifier.VerifyLiveGrant(ctx, arKey, tu.Status.AccessRequestUID, &readOnlyTalosValidator{reader: r.reader()})
	if err != nil {
		return withdrawAndReturnErr(err)
	}
	if ver.AwaitingValidation {
		if _, revErr := r.revokeNamedBindingsForUID(ctx, tu.UID); revErr != nil {
			return ctrl.Result{}, revErr
		}
		return ctrl.Result{RequeueAfter: providerValidationRetry}, nil
	}
	if ver.Revoked || ver.Request == nil {
		reason := ver.RevokeReason
		if reason == "" {
			reason = "NotAuthorized"
		}
		msg := ver.RevokeMessage
		if msg == "" {
			msg = "authorizing AccessRequest is no longer active"
		}
		return r.refuseOrRevoke(ctx, &tu, latchedDeadline, hasLatchedDeadline, reason, msg)
	}

	wantTarget := talosprovider.FormatControllerTarget(tu.Name, tu.UID)
	wantGrantRef := talosprovider.ControllerGrantRef(tu.Namespace, tu.Name, tu.UID)
	if ver.Request.Spec.Target != wantTarget || ver.Request.Status.GrantRef != wantGrantRef {
		return r.refuseOrRevoke(ctx, &tu, latchedDeadline, hasLatchedDeadline,
			"TargetMismatch", "authorizing AccessRequest target or grantRef does not match TalosUpgrade UID")
	}
	if ver.Request.Status.ExpiresAt == nil || !now.Before(ver.Request.Status.ExpiresAt.Time) {
		return r.refuseOrRevoke(ctx, &tu, latchedDeadline, hasLatchedDeadline,
			ReasonManifestSyncExpired, "authorizing AccessRequest has expired")
	}

	// Verify the fixed dedicated sync ServiceAccount exists and is not
	// terminating. Never resolve the subject from AccessProvider.
	syncSA := TalosManifestSyncServiceAccount()
	if reason, msg, err := r.verifyFixedManifestSyncSA(ctx, syncSA); err != nil {
		return withdrawAndReturnErr(err)
	} else if reason != "" {
		return r.refuseOrRevoke(ctx, &tu, latchedDeadline, hasLatchedDeadline, reason, msg)
	}

	// Verify ValidatingAdmissionPolicy + Binding statically.
	if reason, msg, err := r.verifyManifestSyncAdmissionPolicy(ctx); err != nil {
		return withdrawAndReturnErr(err)
	} else if reason != "" {
		return r.refuseOrRevoke(ctx, &tu, latchedDeadline, hasLatchedDeadline, reason, msg)
	}

	// 3. Latch deadline once (never extend). The persisted ExpiresAt is
	// immutable once set; if the grant's ExpiresAt is even earlier, cap
	// effectiveDeadline so requeue/revocation fires at the earlier time.
	candidateDeadline := now.Add(r.maxSyncDuration())
	if syncCapDeadline.Before(candidateDeadline) {
		candidateDeadline = syncCapDeadline
	}
	if ver.Request.Status.ExpiresAt.Before(&metav1.Time{Time: candidateDeadline}) {
		candidateDeadline = ver.Request.Status.ExpiresAt.Time
	}
	candidateDeadline = candidateDeadline.UTC().Truncate(time.Second)

	persistedDeadline := candidateDeadline
	if hasLatchedDeadline {
		persistedDeadline = latchedDeadline.UTC().Truncate(time.Second)
	}
	effectiveDeadline := persistedDeadline
	if ver.Request.Status.ExpiresAt.Time.Before(effectiveDeadline) {
		effectiveDeadline = ver.Request.Status.ExpiresAt.Time
	}
	if !r.now().Before(effectiveDeadline) {
		return r.refuseOrRevoke(ctx, &tu, persistedDeadline, true, ReasonManifestSyncExpired,
			"manifest-sync binding deadline has elapsed")
	}

	// 4. Recheck freshness immediately before creating bindings.
	if freshErr := r.recheckFreshEligibility(ctx, &tu, effectiveDeadline); freshErr != nil {
		_, _ = r.revokeNamedBindingsForUID(ctx, tu.UID)
		if errors.Is(freshErr, errUpgradeGoneOrReplaced) {
			return ctrl.Result{}, nil
		}
		return ctrl.Result{RequeueAfter: 100 * time.Millisecond}, nil
	}

	// 5. Ensure both bindings exist (bound ONLY to fixed syncSA, annotated
	// with latched persistedDeadline). Roll back partial publication on error
	// and revoke on any subject/roleRef mismatch.
	bindingName := ManifestSyncBindingName(tu.UID)
	if err := r.ensureManifestSyncBindings(ctx, &tu, ver.Request, syncSA, bindingName, persistedDeadline); err != nil {
		_, _ = r.revokeNamedBindingsForUID(ctx, tu.UID)
		if errors.Is(err, errManifestSyncBindingBad) {
			return r.refuseOrRevoke(ctx, &tu, persistedDeadline, hasLatchedDeadline, ReasonManifestSyncBindingMismatch, err.Error())
		}
		if apierrors.IsForbidden(err) {
			return r.refuseOrRevoke(ctx, &tu, persistedDeadline, hasLatchedDeadline, ReasonManifestSyncBindForbidden,
				fmt.Sprintf("jita-controller lacks bind permission for manifest-sync ClusterRoles: %v", err))
		}
		return ctrl.Result{}, err
	}

	// 6. Prove kube-apiserver is ACTIVELY enforcing jita-talos-provider-manifest-sync
	// via server-side dryRun probes as jita-system/jita-talos-manifest-sync
	// before reporting bindings ready.
	if reason, msg, err := r.probeManifestSyncEnforcement(ctx); err != nil {
		_, _ = r.revokeNamedBindingsForUID(ctx, tu.UID)
		return ctrl.Result{}, err
	} else if reason != "" {
		return r.refuseOrRevoke(ctx, &tu, persistedDeadline, hasLatchedDeadline, reason, msg)
	}

	// 7. Final freshness recheck right before publishing Bound status: confirm
	// the TalosUpgrade is still active/unreplaced, the grant is still valid,
	// and the VAP has not changed since binding creation.
	if freshErr := r.recheckFreshEligibility(ctx, &tu, effectiveDeadline); freshErr != nil {
		_, _ = r.revokeNamedBindingsForUID(ctx, tu.UID)
		if errors.Is(freshErr, errUpgradeGoneOrReplaced) {
			return ctrl.Result{}, nil
		}
		return ctrl.Result{RequeueAfter: 100 * time.Millisecond}, nil
	}
	reVer, err := r.GrantVerifier.VerifyLiveGrant(ctx, arKey, tu.Status.AccessRequestUID, &readOnlyTalosValidator{reader: r.reader()})
	if err != nil {
		_, _ = r.revokeNamedBindingsForUID(ctx, tu.UID)
		return ctrl.Result{}, err
	}
	if reVer.AwaitingValidation {
		_, _ = r.revokeNamedBindingsForUID(ctx, tu.UID)
		return ctrl.Result{RequeueAfter: providerValidationRetry}, nil
	}
	if reVer.Revoked || reVer.Request == nil || reVer.Request.Status.ExpiresAt == nil || !r.now().Before(reVer.Request.Status.ExpiresAt.Time) {
		return r.refuseOrRevoke(ctx, &tu, persistedDeadline, hasLatchedDeadline,
			ReasonManifestSyncRevoked, "authorizing AccessRequest ended before manifest-sync bindings were published")
	}
	if reason, msg, err := r.verifyManifestSyncAdmissionPolicy(ctx); err != nil {
		_, _ = r.revokeNamedBindingsForUID(ctx, tu.UID)
		return ctrl.Result{}, err
	} else if reason != "" {
		return r.refuseOrRevoke(ctx, &tu, persistedDeadline, hasLatchedDeadline, reason, msg)
	}

	exp := metav1.NewTime(persistedDeadline)
	if err := r.setBindingStatus(ctx, &tu, &v1alpha1.TalosManifestSyncBindingStatus{
		State:              v1alpha1.TalosManifestSyncBindingBound,
		Reason:             ReasonManifestSyncBound,
		Message:            fmt.Sprintf("transient manifest-sync RBAC bindings active for %s/%s until %s", syncSA.Namespace, syncSA.Name, exp.UTC().Format(time.RFC3339)),
		ClusterRoleBinding: bindingName,
		RoleBinding:        TalosManifestSyncNamespace + "/" + bindingName,
		ExpiresAt:          &exp,
	}); err != nil {
		// Always roll back published bindings if persisting Bound failed
		// because the upgrade vanished, was replaced, or became ineligible.
		_, _ = r.revokeNamedBindingsForUID(ctx, tu.UID)
		if errors.Is(err, errUpgradeGoneOrReplaced) {
			return ctrl.Result{}, nil
		}
		return ctrl.Result{}, err
	}

	requeue := effectiveDeadline.Sub(r.now())
	if requeue <= 0 {
		requeue = 100 * time.Millisecond
	} else if recheck := r.activeRecheckInterval(); recheck < requeue {
		requeue = recheck
	}
	return ctrl.Result{RequeueAfter: requeue}, nil
}

func (r *TalosManifestSyncReconciler) readLatchedDeadlineByName(
	ctx context.Context,
	tu *v1alpha1.TalosUpgrade,
) (time.Time, bool) {
	var latched time.Time
	var ok bool
	consider := func(t time.Time) {
		if t.IsZero() {
			return
		}
		t = t.UTC().Truncate(time.Second)
		if !ok || t.Before(latched) {
			latched = t
			ok = true
		}
	}
	if tu.Status.ManifestSyncBinding != nil && tu.Status.ManifestSyncBinding.ExpiresAt != nil {
		consider(tu.Status.ManifestSyncBinding.ExpiresAt.Time)
	}
	bindingName := ManifestSyncBindingName(tu.UID)
	var crb rbacv1.ClusterRoleBinding
	if err := r.reader().Get(ctx, types.NamespacedName{Name: bindingName}, &crb); err == nil {
		if manifestSyncBindingOwnedBy(crb.Labels, tu.UID) {
			if t, parsed := parseBindingExpiresAt(crb.Annotations); parsed {
				consider(t)
			}
		}
	}
	var rb rbacv1.RoleBinding
	if err := r.reader().Get(ctx, types.NamespacedName{Namespace: TalosManifestSyncNamespace, Name: bindingName}, &rb); err == nil {
		if manifestSyncBindingOwnedBy(rb.Labels, tu.UID) {
			if t, parsed := parseBindingExpiresAt(rb.Annotations); parsed {
				consider(t)
			}
		}
	}
	return latched, ok
}

func (r *TalosManifestSyncReconciler) recheckFreshEligibility(
	ctx context.Context,
	tu *v1alpha1.TalosUpgrade,
	effectiveDeadline time.Time,
) error {
	if !r.now().Before(effectiveDeadline) {
		return errors.New("manifest-sync deadline reached")
	}
	var latest v1alpha1.TalosUpgrade
	if err := r.reader().Get(ctx, client.ObjectKeyFromObject(tu), &latest); err != nil {
		if apierrors.IsNotFound(err) {
			return errUpgradeGoneOrReplaced
		}
		return err
	}
	if latest.UID != tu.UID {
		return errUpgradeGoneOrReplaced
	}
	if !wantsManifestSyncBindings(&latest) || isBindingAlreadyRevoked(&latest) {
		return errors.New("TalosUpgrade is no longer eligible for manifest-sync bindings")
	}
	return nil
}

func (r *TalosManifestSyncReconciler) refuseOrRevoke(
	ctx context.Context,
	tu *v1alpha1.TalosUpgrade,
	latchedDeadline time.Time,
	hasLatchedDeadline bool,
	reason, msg string,
) (ctrl.Result, error) {
	if _, err := r.revokeNamedBindingsForUID(ctx, tu.UID); err != nil {
		return ctrl.Result{}, err
	}
	state := v1alpha1.TalosManifestSyncBindingRefused
	if (tu.Status.ManifestSyncBinding != nil && tu.Status.ManifestSyncBinding.State == v1alpha1.TalosManifestSyncBindingBound) ||
		reason == ReasonManifestSyncExpired || reason == ReasonManifestSyncRevoked {
		state = v1alpha1.TalosManifestSyncBindingRevoked
	}
	if r.Recorder != nil {
		r.Recorder.Eventf(tu, nil, corev1.EventTypeWarning, reason, "ProvisionManifestSyncBindings", "%s", msg)
	}
	desired := &v1alpha1.TalosManifestSyncBindingStatus{
		State:   state,
		Reason:  reason,
		Message: msg,
	}
	// Preserve any previously latched expiresAt to satisfy immutability in VAP.
	if tu.Status.ManifestSyncBinding != nil && tu.Status.ManifestSyncBinding.ExpiresAt != nil {
		exp := *tu.Status.ManifestSyncBinding.ExpiresAt
		desired.ExpiresAt = &exp
	} else if hasLatchedDeadline && !latchedDeadline.IsZero() && state == v1alpha1.TalosManifestSyncBindingRevoked {
		exp := metav1.NewTime(latchedDeadline.UTC().Truncate(time.Second))
		desired.ExpiresAt = &exp
	}
	if err := r.setBindingStatus(ctx, tu, desired); err != nil && !errors.Is(err, errUpgradeGoneOrReplaced) {
		return ctrl.Result{}, err
	}
	return ctrl.Result{}, nil
}

func (r *TalosManifestSyncReconciler) verifyFixedManifestSyncSA(
	ctx context.Context,
	syncSA v1alpha1.ServiceAccountReference,
) (string, string, error) {
	var sa corev1.ServiceAccount
	if err := r.reader().Get(ctx, types.NamespacedName{Namespace: syncSA.Namespace, Name: syncSA.Name}, &sa); err != nil {
		if apierrors.IsNotFound(err) {
			return ReasonManifestSyncProviderInvalid,
				fmt.Sprintf("dedicated manifest-sync ServiceAccount %s/%s does not exist", syncSA.Namespace, syncSA.Name), nil
		}
		return "", "", err
	}
	if !sa.DeletionTimestamp.IsZero() {
		return ReasonManifestSyncProviderInvalid,
			fmt.Sprintf("dedicated manifest-sync ServiceAccount %s/%s is being deleted", syncSA.Namespace, syncSA.Name), nil
	}
	return "", "", nil
}

// verifyManifestSyncAdmissionPolicy verifies uncached that the exact shipped
// jita-talos-provider-manifest-sync ValidatingAdmissionPolicy and its Deny
// ValidatingAdmissionPolicyBinding exist, are not terminating, and have not
// been weakened or narrowed.
func (r *TalosManifestSyncReconciler) verifyManifestSyncAdmissionPolicy(
	ctx context.Context,
) (reason, msg string, err error) {
	expectedDigest, err := r.expectedPolicyDigest()
	if err != nil {
		return "", "", fmt.Errorf("compute expected manifest-sync policy digest: %w", err)
	}

	var vap admissionregistrationv1.ValidatingAdmissionPolicy
	if err := r.reader().Get(ctx, types.NamespacedName{Name: TalosManifestSyncPolicyName}, &vap); err != nil {
		if apierrors.IsNotFound(err) {
			return ReasonManifestSyncPolicyMissing,
				fmt.Sprintf("required ValidatingAdmissionPolicy %q does not exist", TalosManifestSyncPolicyName), nil
		}
		if apierrors.IsForbidden(err) {
			return ReasonManifestSyncPolicyUnreadable,
				fmt.Sprintf("jita-controller cannot read ValidatingAdmissionPolicy %q: %v", TalosManifestSyncPolicyName, err), nil
		}
		return "", "", fmt.Errorf("get ValidatingAdmissionPolicy %q: %w", TalosManifestSyncPolicyName, err)
	}
	if !vap.DeletionTimestamp.IsZero() {
		return ReasonManifestSyncPolicyDeleting,
			fmt.Sprintf("required ValidatingAdmissionPolicy %q is being deleted", TalosManifestSyncPolicyName), nil
	}
	actualDigest, err := CanonicalPolicySpecDigest(&vap.Spec)
	if err != nil {
		return "", "", fmt.Errorf("hash live ValidatingAdmissionPolicy %q: %w", TalosManifestSyncPolicyName, err)
	}
	if actualDigest != expectedDigest {
		return ReasonManifestSyncPolicyMismatch,
			fmt.Sprintf("ValidatingAdmissionPolicy %q spec digest %s does not match shipped policy digest %s",
				TalosManifestSyncPolicyName, actualDigest, expectedDigest), nil
	}

	var binding admissionregistrationv1.ValidatingAdmissionPolicyBinding
	if err := r.reader().Get(ctx, types.NamespacedName{Name: TalosManifestSyncPolicyName}, &binding); err != nil {
		if apierrors.IsNotFound(err) {
			return ReasonManifestSyncPolicyBindingMissing,
				fmt.Sprintf("required ValidatingAdmissionPolicyBinding %q does not exist", TalosManifestSyncPolicyName), nil
		}
		if apierrors.IsForbidden(err) {
			return ReasonManifestSyncPolicyBindingUnreadable,
				fmt.Sprintf("jita-controller cannot read ValidatingAdmissionPolicyBinding %q: %v", TalosManifestSyncPolicyName, err), nil
		}
		return "", "", fmt.Errorf("get ValidatingAdmissionPolicyBinding %q: %w", TalosManifestSyncPolicyName, err)
	}
	if !binding.DeletionTimestamp.IsZero() {
		return ReasonManifestSyncPolicyBindingDeleting,
			fmt.Sprintf("required ValidatingAdmissionPolicyBinding %q is being deleted", TalosManifestSyncPolicyName), nil
	}
	if binding.Spec.PolicyName != TalosManifestSyncPolicyName {
		return ReasonManifestSyncPolicyBindingInvalid,
			fmt.Sprintf("ValidatingAdmissionPolicyBinding %q references policy %q instead of %q",
				TalosManifestSyncPolicyName, binding.Spec.PolicyName, TalosManifestSyncPolicyName), nil
	}
	if !slices.Contains(binding.Spec.ValidationActions, admissionregistrationv1.Deny) {
		return ReasonManifestSyncPolicyNotEnforcing,
			fmt.Sprintf("ValidatingAdmissionPolicyBinding %q validationActions %v must include Deny",
				TalosManifestSyncPolicyName, binding.Spec.ValidationActions), nil
	}
	if binding.Spec.ParamRef != nil {
		return ReasonManifestSyncPolicyBindingInvalid,
			fmt.Sprintf("ValidatingAdmissionPolicyBinding %q must not set paramRef", TalosManifestSyncPolicyName), nil
	}
	if mr := binding.Spec.MatchResources; mr != nil {
		if !isEmptyLabelSelector(mr.NamespaceSelector) ||
			!isEmptyLabelSelector(mr.ObjectSelector) ||
			len(mr.ResourceRules) > 0 ||
			len(mr.ExcludeResourceRules) > 0 ||
			(mr.MatchPolicy != nil && *mr.MatchPolicy != admissionregistrationv1.Equivalent) {
			return ReasonManifestSyncPolicyBindingInvalid,
				fmt.Sprintf("ValidatingAdmissionPolicyBinding %q must not narrow matchResources", TalosManifestSyncPolicyName), nil
		}
	}
	return "", "", nil
}

func baseProbeCoreDNSDeployment(name string) *appsv1.Deployment {
	replicas := int32(1)
	maxUnavailable := intstr.FromInt(1)
	allowPrivEsc := false
	readOnlyRootFS := true
	defaultMode := int32(420)
	return &appsv1.Deployment{
		ObjectMeta: metav1.ObjectMeta{
			Name:      name,
			Namespace: TalosManifestSyncNamespace,
			Labels:    map[string]string{"k8s-app": "kube-dns"},
		},
		Spec: appsv1.DeploymentSpec{
			Replicas: &replicas,
			Strategy: appsv1.DeploymentStrategy{
				Type:          appsv1.RollingUpdateDeploymentStrategyType,
				RollingUpdate: &appsv1.RollingUpdateDeployment{MaxUnavailable: &maxUnavailable},
			},
			Selector: &metav1.LabelSelector{MatchLabels: map[string]string{"k8s-app": "kube-dns"}},
			Template: corev1.PodTemplateSpec{
				ObjectMeta: metav1.ObjectMeta{Labels: map[string]string{"k8s-app": "kube-dns"}},
				Spec: corev1.PodSpec{
					ServiceAccountName: "coredns",
					DNSPolicy:          corev1.DNSDefault,
					Containers: []corev1.Container{{
						Name:  "coredns",
						Image: "registry.k8s.io/coredns/coredns:v1.12.1",
						Args:  []string{"-conf", "/etc/coredns/Corefile"},
						Resources: corev1.ResourceRequirements{
							Limits:   corev1.ResourceList{corev1.ResourceMemory: resource.MustParse("170Mi")},
							Requests: corev1.ResourceList{corev1.ResourceCPU: resource.MustParse("100m"), corev1.ResourceMemory: resource.MustParse("70Mi")},
						},
						SecurityContext: &corev1.SecurityContext{
							AllowPrivilegeEscalation: &allowPrivEsc,
							ReadOnlyRootFilesystem:   &readOnlyRootFS,
							Capabilities: &corev1.Capabilities{
								Add:  []corev1.Capability{"NET_BIND_SERVICE"},
								Drop: []corev1.Capability{"ALL"},
							},
						},
					}},
					Volumes: []corev1.Volume{{
						Name: "config-volume",
						VolumeSource: corev1.VolumeSource{
							ConfigMap: &corev1.ConfigMapVolumeSource{
								LocalObjectReference: corev1.LocalObjectReference{Name: "coredns"},
								DefaultMode:          &defaultMode,
								Items:                []corev1.KeyToPath{{Key: "Corefile", Path: "Corefile"}},
							},
						},
					}},
				},
			},
		},
	}
}

// probeManifestSyncEnforcement sends two server-side dryRun Deployment CREATE
// requests as jita-system/jita-talos-manifest-sync and requires both to be
// actively denied by ValidatingAdmissionPolicy jita-talos-provider-manifest-sync:
//  1. A privileged Deployment named kube-system/coredns (must hit the
//     privileged container rule).
//  2. A valid Deployment with a different name in kube-system (must hit the
//     exact Deployment name rule).
//
// This proves kube-apiserver's live admission informer has loaded and is
// actively enforcing the policy before jita-controller reports bindings ready.
func (r *TalosManifestSyncReconciler) probeManifestSyncEnforcement(
	ctx context.Context,
) (reason, msg string, err error) {
	probeClient, err := r.enforcementProbeClient()
	if err != nil {
		return ReasonManifestSyncPolicyNotEnforcing, err.Error(), nil
	}

	privDep := baseProbeCoreDNSDeployment("coredns")
	priv := true
	privDep.Spec.Template.Spec.Containers[0].SecurityContext.Privileged = &priv
	// Leave AllowPrivilegeEscalation unset so Kubernetes schema validation
	// accepts the pod spec and kube-apiserver reaches ValidatingAdmissionPolicy.
	privDep.Spec.Template.Spec.Containers[0].SecurityContext.AllowPrivilegeEscalation = nil

	unlistedDep := baseProbeCoreDNSDeployment("jita-vap-enforcement-probe")

	probes := []struct {
		desc        string
		dep         *appsv1.Deployment
		wantSubstr  string
		allowExists bool
	}{
		{
			desc:        "privileged Deployment kube-system/coredns",
			dep:         privDep,
			wantSubstr:  "must not run privileged",
			allowExists: true,
		},
		{
			desc:       "unlisted Deployment kube-system/jita-vap-enforcement-probe",
			dep:        unlistedDep,
			wantSubstr: "Deployment kube-system/coredns",
		},
	}

	deadline := time.Now().Add(r.enforcementProbeTimeout())
	for _, p := range probes {
		for {
			obj := p.dep.DeepCopy()
			probeErr := probeClient.Create(ctx, obj, client.DryRunAll)
			if probeErr == nil {
				return ReasonManifestSyncPolicyNotEnforcing,
					fmt.Sprintf("ValidatingAdmissionPolicy %q is not enforcing: dryRun %s was admitted", TalosManifestSyncPolicyName, p.desc), nil
			}
			// If Deployment/coredns already exists in kube-system, CREATE
			// dryRun may hit AlreadyExists after admission or before; fall back
			// to UPDATE dryRun on the existing object so admission always runs!
			if p.allowExists && apierrors.IsAlreadyExists(probeErr) {
				var existing appsv1.Deployment
				if getErr := r.reader().Get(ctx, types.NamespacedName{Namespace: TalosManifestSyncNamespace, Name: p.dep.Name}, &existing); getErr == nil {
					upd := existing.DeepCopy()
					upd.Spec = p.dep.Spec
					probeErr = probeClient.Update(ctx, upd, client.DryRunAll)
					if probeErr == nil {
						return ReasonManifestSyncPolicyNotEnforcing,
							fmt.Sprintf("ValidatingAdmissionPolicy %q is not enforcing: dryRun update of %s was admitted", TalosManifestSyncPolicyName, p.desc), nil
					}
				}
			}
			if strings.Contains(probeErr.Error(), TalosManifestSyncPolicyName) && strings.Contains(probeErr.Error(), p.wantSubstr) {
				break
			}
			// Retry briefly while RBAC propagates after creating new bindings,
			// or while the apiserver VAP informer catches up on fresh install.
			if time.Now().Before(deadline) && (apierrors.IsForbidden(probeErr) || apierrors.IsInvalid(probeErr)) {
				select {
				case <-ctx.Done():
					return "", "", ctx.Err()
				case <-time.After(defaultEnforcementProbeInterval):
				}
				continue
			}
			return ReasonManifestSyncPolicyNotEnforcing,
				fmt.Sprintf("ValidatingAdmissionPolicy %q enforcement probe (%s) did not return expected policy denial: %v",
					TalosManifestSyncPolicyName, p.desc, probeErr), nil
		}
	}
	return "", "", nil
}

func manifestSyncBindingLabels(tu *v1alpha1.TalosUpgrade, ar *v1alpha1.AccessRequest) map[string]string {
	return map[string]string{
		k8sprovider.LabelManagedBy:        k8sprovider.ManagedByValue,
		k8sprovider.LabelRole:             "talos-manifest-sync",
		k8sprovider.LabelRequest:          ar.Name,
		k8sprovider.LabelRequestNamespace: ar.Namespace,
		k8sprovider.LabelRequestUID:       string(ar.UID),
		LabelTalosManifestSync:            "true",
		LabelTalosUpgrade:                 tu.Name,
		LabelTalosUpgradeNamespace:        tu.Namespace,
		LabelTalosUpgradeUID:              string(tu.UID),
	}
}

func manifestSyncBindingAnnotations(ar *v1alpha1.AccessRequest, expiresAt time.Time) map[string]string {
	return map[string]string{
		k8sprovider.AnnotationReason:    ar.Spec.Reason,
		AnnotationManifestSyncExpiresAt: expiresAt.UTC().Truncate(time.Second).Format(time.RFC3339),
	}
}

func manifestSyncBindingOwnedBy(lbls map[string]string, tuUID types.UID) bool {
	return lbls[k8sprovider.LabelManagedBy] == k8sprovider.ManagedByValue &&
		lbls[LabelTalosManifestSync] == "true" &&
		tuUID != "" &&
		lbls[LabelTalosUpgradeUID] == string(tuUID)
}

func manifestSyncBindingMatches(
	lbls map[string]string,
	roleRef rbacv1.RoleRef,
	subjects []rbacv1.Subject,
	tu *v1alpha1.TalosUpgrade,
	ar *v1alpha1.AccessRequest,
	wantRole string,
	syncSA v1alpha1.ServiceAccountReference,
) bool {
	if !manifestSyncBindingOwnedBy(lbls, tu.UID) ||
		lbls[LabelTalosUpgrade] != tu.Name ||
		lbls[LabelTalosUpgradeNamespace] != tu.Namespace ||
		lbls[k8sprovider.LabelRequestUID] != string(ar.UID) {
		return false
	}
	if roleRef != (rbacv1.RoleRef{
		APIGroup: rbacv1.GroupName,
		Kind:     "ClusterRole",
		Name:     wantRole,
	}) {
		return false
	}
	wantSubj := rbacv1.Subject{
		Kind:      rbacv1.ServiceAccountKind,
		Name:      syncSA.Name,
		Namespace: syncSA.Namespace,
	}
	return len(subjects) == 1 && subjects[0] == wantSubj
}

func (r *TalosManifestSyncReconciler) ensureManifestSyncBindings(
	ctx context.Context,
	tu *v1alpha1.TalosUpgrade,
	ar *v1alpha1.AccessRequest,
	syncSA v1alpha1.ServiceAccountReference,
	bindingName string,
	expiresAt time.Time,
) error {
	if err := r.ensureClusterRoleBinding(ctx, tu, ar, syncSA, bindingName, expiresAt); err != nil {
		return err
	}
	if err := r.ensureKubeSystemRoleBinding(ctx, tu, ar, syncSA, bindingName, expiresAt); err != nil {
		_, _ = r.revokeNamedBindingsForUID(ctx, tu.UID)
		return err
	}
	return nil
}

func (r *TalosManifestSyncReconciler) ensureClusterRoleBinding(
	ctx context.Context,
	tu *v1alpha1.TalosUpgrade,
	ar *v1alpha1.AccessRequest,
	syncSA v1alpha1.ServiceAccountReference,
	bindingName string,
	expiresAt time.Time,
) error {
	var existing rbacv1.ClusterRoleBinding
	key := types.NamespacedName{Name: bindingName}
	err := r.reader().Get(ctx, key, &existing)
	if err == nil {
		if manifestSyncBindingMatches(existing.Labels, existing.RoleRef, existing.Subjects, tu, ar, TalosManifestSyncClusterRoleName, syncSA) {
			return nil
		}
		// Immediately delete mismatched managed bindings so an unexpected
		// subject or roleRef can never remain active.
		if existing.Labels[k8sprovider.LabelManagedBy] == k8sprovider.ManagedByValue &&
			existing.Labels[LabelTalosManifestSync] == "true" {
			_ = r.deleteBinding(ctx, &existing)
		}
		return fmt.Errorf("%w: ClusterRoleBinding %s for TalosUpgrade %s/%s", errManifestSyncBindingBad, bindingName, tu.Namespace, tu.Name)
	}
	if !apierrors.IsNotFound(err) {
		return err
	}

	crb := &rbacv1.ClusterRoleBinding{
		ObjectMeta: metav1.ObjectMeta{
			Name:        bindingName,
			Labels:      manifestSyncBindingLabels(tu, ar),
			Annotations: manifestSyncBindingAnnotations(ar, expiresAt),
		},
		RoleRef: rbacv1.RoleRef{
			APIGroup: rbacv1.GroupName,
			Kind:     "ClusterRole",
			Name:     TalosManifestSyncClusterRoleName,
		},
		Subjects: []rbacv1.Subject{{
			Kind:      rbacv1.ServiceAccountKind,
			Name:      syncSA.Name,
			Namespace: syncSA.Namespace,
		}},
	}
	if err := r.Create(ctx, crb); err != nil {
		if apierrors.IsAlreadyExists(err) {
			if getErr := r.reader().Get(ctx, key, &existing); getErr != nil {
				return getErr
			}
			if manifestSyncBindingMatches(existing.Labels, existing.RoleRef, existing.Subjects, tu, ar, TalosManifestSyncClusterRoleName, syncSA) {
				return nil
			}
			if existing.Labels[k8sprovider.LabelManagedBy] == k8sprovider.ManagedByValue &&
				existing.Labels[LabelTalosManifestSync] == "true" {
				_ = r.deleteBinding(ctx, &existing)
			}
			return fmt.Errorf("%w: ClusterRoleBinding %s for TalosUpgrade %s/%s", errManifestSyncBindingBad, bindingName, tu.Namespace, tu.Name)
		}
		return err
	}
	return nil
}

func (r *TalosManifestSyncReconciler) ensureKubeSystemRoleBinding(
	ctx context.Context,
	tu *v1alpha1.TalosUpgrade,
	ar *v1alpha1.AccessRequest,
	syncSA v1alpha1.ServiceAccountReference,
	bindingName string,
	expiresAt time.Time,
) error {
	var existing rbacv1.RoleBinding
	key := types.NamespacedName{Namespace: TalosManifestSyncNamespace, Name: bindingName}
	err := r.reader().Get(ctx, key, &existing)
	if err == nil {
		if manifestSyncBindingMatches(existing.Labels, existing.RoleRef, existing.Subjects, tu, ar, TalosManifestSyncKubeSystemRoleName, syncSA) {
			return nil
		}
		if existing.Labels[k8sprovider.LabelManagedBy] == k8sprovider.ManagedByValue &&
			existing.Labels[LabelTalosManifestSync] == "true" {
			_ = r.deleteBinding(ctx, &existing)
		}
		return fmt.Errorf("%w: RoleBinding %s/%s for TalosUpgrade %s/%s", errManifestSyncBindingBad, TalosManifestSyncNamespace, bindingName, tu.Namespace, tu.Name)
	}
	if !apierrors.IsNotFound(err) {
		return err
	}

	rb := &rbacv1.RoleBinding{
		ObjectMeta: metav1.ObjectMeta{
			Name:        bindingName,
			Namespace:   TalosManifestSyncNamespace,
			Labels:      manifestSyncBindingLabels(tu, ar),
			Annotations: manifestSyncBindingAnnotations(ar, expiresAt),
		},
		RoleRef: rbacv1.RoleRef{
			APIGroup: rbacv1.GroupName,
			Kind:     "ClusterRole",
			Name:     TalosManifestSyncKubeSystemRoleName,
		},
		Subjects: []rbacv1.Subject{{
			Kind:      rbacv1.ServiceAccountKind,
			Name:      syncSA.Name,
			Namespace: syncSA.Namespace,
		}},
	}
	if err := r.Create(ctx, rb); err != nil {
		if apierrors.IsAlreadyExists(err) {
			if getErr := r.reader().Get(ctx, key, &existing); getErr != nil {
				return getErr
			}
			if manifestSyncBindingMatches(existing.Labels, existing.RoleRef, existing.Subjects, tu, ar, TalosManifestSyncKubeSystemRoleName, syncSA) {
				return nil
			}
			if existing.Labels[k8sprovider.LabelManagedBy] == k8sprovider.ManagedByValue &&
				existing.Labels[LabelTalosManifestSync] == "true" {
				_ = r.deleteBinding(ctx, &existing)
			}
			return fmt.Errorf("%w: RoleBinding %s/%s for TalosUpgrade %s/%s", errManifestSyncBindingBad, TalosManifestSyncNamespace, bindingName, tu.Namespace, tu.Name)
		}
		return err
	}
	return nil
}

// revokeNamedBindingsForUID deletes the exact deterministic ClusterRoleBinding
// and kube-system RoleBinding by name FIRST without requiring any List call.
func (r *TalosManifestSyncReconciler) revokeNamedBindingsForUID(ctx context.Context, uid types.UID) (bool, error) {
	if uid == "" {
		return false, nil
	}
	delCtx, cancel := rollbackContext(ctx)
	defer cancel()

	var deleted bool
	var errs []error
	bindingName := ManifestSyncBindingName(uid)

	var crb rbacv1.ClusterRoleBinding
	if err := r.reader().Get(delCtx, types.NamespacedName{Name: bindingName}, &crb); err == nil {
		if manifestSyncBindingOwnedBy(crb.Labels, uid) {
			if delErr := r.deleteBinding(delCtx, &crb); delErr != nil {
				errs = append(errs, delErr)
			} else {
				deleted = true
			}
		}
	} else if !apierrors.IsNotFound(err) {
		errs = append(errs, err)
	}

	var rb rbacv1.RoleBinding
	if err := r.reader().Get(delCtx, types.NamespacedName{Namespace: TalosManifestSyncNamespace, Name: bindingName}, &rb); err == nil {
		if manifestSyncBindingOwnedBy(rb.Labels, uid) {
			if delErr := r.deleteBinding(delCtx, &rb); delErr != nil {
				errs = append(errs, delErr)
			} else {
				deleted = true
			}
		}
	} else if !apierrors.IsNotFound(err) {
		errs = append(errs, err)
	}

	if len(errs) > 0 {
		return deleted, errors.Join(errs...)
	}
	return deleted, nil
}

func (r *TalosManifestSyncReconciler) cleanupBindingsForName(ctx context.Context, namespace, name string, keepUID types.UID) error {
	sel := labels.SelectorFromSet(labels.Set{
		k8sprovider.LabelManagedBy: k8sprovider.ManagedByValue,
		LabelTalosManifestSync:     "true",
		LabelTalosUpgradeNamespace: namespace,
		LabelTalosUpgrade:          name,
	})
	_, err := r.cleanupBindingsBySelector(ctx, sel, keepUID)
	return err
}

func (r *TalosManifestSyncReconciler) cleanupBindingsBySelector(ctx context.Context, sel labels.Selector, keepUID types.UID) (bool, error) {
	var crbList rbacv1.ClusterRoleBindingList
	if err := r.reader().List(ctx, &crbList, &client.ListOptions{LabelSelector: sel}); err != nil {
		return false, err
	}
	var rbList rbacv1.RoleBindingList
	if err := r.reader().List(ctx, &rbList, &client.ListOptions{LabelSelector: sel}); err != nil {
		return false, err
	}
	deleted := false
	for i := range crbList.Items {
		b := &crbList.Items[i]
		if keepUID != "" && b.Labels[LabelTalosUpgradeUID] == string(keepUID) {
			continue
		}
		if err := r.deleteBinding(ctx, b); err != nil {
			return deleted, err
		}
		deleted = true
	}
	for i := range rbList.Items {
		b := &rbList.Items[i]
		if keepUID != "" && b.Labels[LabelTalosUpgradeUID] == string(keepUID) {
			continue
		}
		if err := r.deleteBinding(ctx, b); err != nil {
			return deleted, err
		}
		deleted = true
	}
	return deleted, nil
}

func (r *TalosManifestSyncReconciler) deleteBinding(ctx context.Context, obj client.Object) error {
	uid := obj.GetUID()
	err := r.Delete(ctx, obj, client.Preconditions{UID: &uid})
	if apierrors.IsNotFound(err) || apierrors.IsConflict(err) {
		return nil
	}
	return err
}

func equalBindingStatus(a, b *v1alpha1.TalosManifestSyncBindingStatus) bool {
	if a == nil || b == nil {
		return a == b
	}
	if a.State != b.State ||
		a.Reason != b.Reason ||
		a.Message != b.Message ||
		a.ClusterRoleBinding != b.ClusterRoleBinding ||
		a.RoleBinding != b.RoleBinding {
		return false
	}
	if a.ExpiresAt == nil || b.ExpiresAt == nil {
		return a.ExpiresAt == b.ExpiresAt
	}
	return a.ExpiresAt.Equal(b.ExpiresAt)
}

// setBindingStatus updates ONLY status.manifestSyncBinding via a merge patch
// against a fresh uncached read so jita-controller never modifies
// provider-owned status fields (enforced by the jita-talosupgrade VAP).
// Returns errUpgradeGoneOrReplaced if the TalosUpgrade disappeared or changed
// UID so callers can roll back published bindings immediately.
func (r *TalosManifestSyncReconciler) setBindingStatus(
	ctx context.Context,
	tu *v1alpha1.TalosUpgrade,
	desired *v1alpha1.TalosManifestSyncBindingStatus,
) error {
	writeCtx, cancel := rollbackContext(ctx)
	defer cancel()

	var latest v1alpha1.TalosUpgrade
	if err := r.reader().Get(writeCtx, client.ObjectKeyFromObject(tu), &latest); err != nil {
		if apierrors.IsNotFound(err) {
			return errUpgradeGoneOrReplaced
		}
		return err
	}
	if latest.UID != tu.UID {
		return errUpgradeGoneOrReplaced
	}
	if equalBindingStatus(latest.Status.ManifestSyncBinding, desired) {
		tu.Status.ManifestSyncBinding = latest.Status.ManifestSyncBinding
		return nil
	}
	base := latest.DeepCopy()
	latest.Status.ManifestSyncBinding = desired.DeepCopy()
	if err := r.Status().Patch(writeCtx, &latest, client.MergeFrom(base)); err != nil {
		if apierrors.IsNotFound(err) {
			return errUpgradeGoneOrReplaced
		}
		return err
	}
	tu.Status.ManifestSyncBinding = latest.Status.ManifestSyncBinding
	return nil
}

// readOnlyTalosValidator adapts talosprovider.Provider's read-only Validate
// and CredentialRef for jita-controller's VerifyLiveGrant calls without
// granting jita-controller any Talos CA or credential-delivery capabilities.
type readOnlyTalosValidator struct {
	reader client.Reader
}

func (v *readOnlyTalosValidator) Name() string {
	return talosprovider.ProviderName
}

func (v *readOnlyTalosValidator) Validate(ctx context.Context, req *v1alpha1.AccessRequest, grant v1alpha1.CatalogGrant) error {
	p := &talosprovider.Provider{APIReader: v.reader}
	return p.Validate(ctx, req, grant)
}

func (v *readOnlyTalosValidator) NewGrantRef(req *v1alpha1.AccessRequest, grant v1alpha1.CatalogGrant) string {
	p := &talosprovider.Provider{APIReader: v.reader}
	return p.NewGrantRef(req, grant)
}

func (v *readOnlyTalosValidator) Grant(context.Context, provider.GrantContext) error {
	return errors.New("readOnlyTalosValidator does not provision grants")
}

func (v *readOnlyTalosValidator) Revoke(context.Context, *v1alpha1.AccessRequest, string) error {
	return errors.New("readOnlyTalosValidator does not revoke grants")
}

func (v *readOnlyTalosValidator) IsActive(context.Context, provider.GrantContext) (bool, error) {
	return false, errors.New("readOnlyTalosValidator does not check active state")
}

func (v *readOnlyTalosValidator) CredentialRef(req *v1alpha1.AccessRequest, grant v1alpha1.CatalogGrant) *v1alpha1.CredentialRef {
	p := &talosprovider.Provider{APIReader: v.reader}
	return p.CredentialRef(req, grant)
}
