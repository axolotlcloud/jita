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
	"sync"
	"time"

	admissionregistrationv1 "k8s.io/api/admissionregistration/v1"
	corev1 "k8s.io/api/core/v1"
	rbacv1 "k8s.io/api/rbac/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/labels"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/apimachinery/pkg/util/yaml"
	"k8s.io/client-go/tools/events"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/builder"
	"sigs.k8s.io/controller-runtime/pkg/client"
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

	// DefaultMaxManifestSyncDuration caps how long transient manifest-sync
	// bindings may remain active even if the authorizing AccessRequest has a
	// longer remaining lifetime or jita-talos-provider crashes permanently.
	DefaultMaxManifestSyncDuration = 15 * time.Minute

	// DefaultManifestSyncRecheckInterval controls how frequently active
	// manifest-sync bindings are re-verified against live admission policy,
	// authorization, and expiry.
	DefaultManifestSyncRecheckInterval = 5 * time.Second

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
	ReasonManifestSyncBindForbidden           = "ManifestSyncBindForbidden"
	ReasonManifestSyncProviderInvalid         = "ManifestSyncProviderInvalid"
	ReasonManifestSyncInvalidStart            = "ManifestSyncInvalidStart"
)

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
			var reason metav1.StatusReason
			if v.Reason != nil {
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
		return "", fmt.Errorf("marshal normalized ValidatingAdmissionPolicySpec: %w", err)
	}
	sum := sha256.Sum256(raw)
	return "sha256:" + hex.EncodeToString(sum[:]), nil
}

// TalosManifestSyncReconciler runs inside jita-controller to provision and
// tear down transient Kubernetes RBAC bindings for jita-talos-provider
// strictly during the manifest-sync phase of an approved live UpgradeK8s.
//
// jita-talos-provider holds zero bind or kube-system/cluster binding RBAC and
// cannot grant itself write access. Before creating bindings, this reconciler
// independently verifies the live TalosUpgrade, AccessRequest, AccessCatalog,
// AccessProvider, approvals/IdentitySources, planDigest, and that the exact
// shipped jita-talos-provider-manifest-sync ValidatingAdmissionPolicy and its
// Deny ValidatingAdmissionPolicyBinding are present and enforcing.
type TalosManifestSyncReconciler struct {
	client.Client

	APIReader client.Reader
	Recorder  events.EventRecorder

	GrantVerifier *AccessRequestReconciler
	Namespace     string
	Clock         func() time.Time

	MaxSyncDuration       time.Duration
	ActiveRecheckInterval time.Duration

	// ExpectedPolicySpecDigest overrides the embedded shipped policy digest
	// when non-empty (for tests).
	ExpectedPolicySpecDigest string
}

func (r *TalosManifestSyncReconciler) namespace() string {
	if r.Namespace == "" {
		return catalog.DefaultNamespace
	}
	return r.Namespace
}

func (r *TalosManifestSyncReconciler) reader() client.Reader {
	if r.APIReader != nil {
		return r.APIReader
	}
	return r.Client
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
	if r.ActiveRecheckInterval > 0 {
		return r.ActiveRecheckInterval
	}
	return DefaultManifestSyncRecheckInterval
}

func (r *TalosManifestSyncReconciler) expectedPolicyDigest() (string, error) {
	if r.ExpectedPolicySpecDigest != "" {
		return r.ExpectedPolicySpecDigest, nil
	}
	return ShippedManifestSyncPolicyDigest()
}

// SetupWithManager registers the transient manifest-sync binder and a startup
// orphan sweep on mgr.
func (r *TalosManifestSyncReconciler) SetupWithManager(mgr ctrl.Manager) error {
	if r.Recorder == nil {
		r.Recorder = mgr.GetEventRecorder("jita-talos-manifest-sync")
	}

	isManifestSyncBinding := predicate.NewPredicateFuncs(func(obj client.Object) bool {
		lbls := obj.GetLabels()
		return lbls[k8sprovider.LabelManagedBy] == k8sprovider.ManagedByValue &&
			lbls[LabelTalosManifestSync] == "true"
	})

	mapBinding := func(_ context.Context, obj client.Object) []reconcile.Request {
		lbls := obj.GetLabels()
		if lbls[k8sprovider.LabelManagedBy] != k8sprovider.ManagedByValue || lbls[LabelTalosManifestSync] != "true" {
			return nil
		}
		ns := lbls[LabelTalosUpgradeNamespace]
		name := lbls[LabelTalosUpgrade]
		if ns == "" || name == "" {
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

	if err := ctrl.NewControllerManagedBy(mgr).
		Named("talos-manifest-sync-binder").
		For(&v1alpha1.TalosUpgrade{}).
		Watches(&v1alpha1.AccessRequest{}, handler.EnqueueRequestsFromMapFunc(mapAccessRequest)).
		Watches(&v1alpha1.AccessCatalog{}, handler.EnqueueRequestsFromMapFunc(enqueueActiveUpgrades)).
		Watches(&v1alpha1.AccessProvider{}, handler.EnqueueRequestsFromMapFunc(enqueueActiveUpgrades)).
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

// SweepOrphanBindings scans all jita-managed manifest-sync bindings uncached
// and reconciles or deletes any binding whose TalosUpgrade is missing,
// UID-mismatched, no longer actively syncing, expired, or unauthorized.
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

	reconcileTargets := map[types.NamespacedName]struct{}{}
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
		var tu v1alpha1.TalosUpgrade
		err := r.reader().Get(ctx, key, &tu)
		if apierrors.IsNotFound(err) {
			if delErr := r.deleteBinding(ctx, obj); delErr != nil {
				errs = append(errs, delErr)
			}
			continue
		}
		if err != nil {
			errs = append(errs, err)
			continue
		}
		if tu.UID != uid {
			if delErr := r.deleteBinding(ctx, obj); delErr != nil {
				errs = append(errs, delErr)
			}
			continue
		}
		reconcileTargets[key] = struct{}{}
	}
	for key := range reconcileTargets {
		if _, err := r.Reconcile(ctx, ctrl.Request{NamespacedName: key}); err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

// Reconcile enforces that transient manifest-sync bindings exist for req if
// and only if it is an actively syncing, validly authorized live UpgradeK8s
// with the exact shipped enforcing ValidatingAdmissionPolicy in place.
func (r *TalosManifestSyncReconciler) Reconcile(ctx context.Context, req ctrl.Request) (ctrl.Result, error) {
	if req.Namespace != r.namespace() {
		return ctrl.Result{}, nil
	}

	ctx, cancel := context.WithTimeout(ctx, reconcileTimeout)
	defer cancel()

	var tu v1alpha1.TalosUpgrade
	if err := r.reader().Get(ctx, req.NamespacedName, &tu); err != nil {
		if apierrors.IsNotFound(err) {
			return ctrl.Result{}, r.cleanupBindingsForName(ctx, req.Namespace, req.Name, "")
		}
		return ctrl.Result{}, err
	}

	// Clean up stale bindings left behind by a previously deleted TalosUpgrade
	// that reused the same namespace/name.
	if err := r.cleanupBindingsForName(ctx, tu.Namespace, tu.Name, tu.UID); err != nil {
		return ctrl.Result{}, err
	}

	if !wantsManifestSyncBindings(&tu) {
		deleted, err := r.revokeBindingsForUpgrade(ctx, tu.UID)
		if err != nil {
			return ctrl.Result{}, err
		}
		if deleted || (tu.Status.ManifestSyncBinding != nil && tu.Status.ManifestSyncBinding.State == v1alpha1.TalosManifestSyncBindingBound) {
			if pErr := r.setBindingStatus(ctx, &tu, &v1alpha1.TalosManifestSyncBindingStatus{
				State:   v1alpha1.TalosManifestSyncBindingRevoked,
				Reason:  ReasonManifestSyncRevoked,
				Message: "transient manifest-sync RBAC bindings removed",
			}); pErr != nil {
				return ctrl.Result{}, pErr
			}
		}
		return ctrl.Result{}, nil
	}

	now := r.now()
	startedAt := tu.Status.ManifestSync.StartedAt
	if startedAt == nil || startedAt.IsZero() {
		return r.refuseOrRevoke(ctx, &tu, ReasonManifestSyncInvalidStart, "TalosUpgrade.status.manifestSync.startedAt is required")
	}
	if startedAt.After(now.Add(manifestSyncStartClockSkew)) {
		return r.refuseOrRevoke(ctx, &tu, ReasonManifestSyncInvalidStart, "TalosUpgrade.status.manifestSync.startedAt is too far in the future")
	}
	effectiveStart := startedAt.Time
	if effectiveStart.After(now) {
		effectiveStart = now
	}
	syncDeadline := effectiveStart.Add(r.maxSyncDuration())
	if !now.Before(syncDeadline) {
		return r.refuseOrRevoke(ctx, &tu, ReasonManifestSyncExpired,
			fmt.Sprintf("manifest-sync phase exceeded maximum binding duration (%s)", r.maxSyncDuration()))
	}

	if r.GrantVerifier == nil {
		return ctrl.Result{}, errors.New("TalosManifestSyncReconciler requires GrantVerifier")
	}
	if tu.Status.AccessRequestName == "" || tu.Status.AccessRequestUID == "" {
		return r.refuseOrRevoke(ctx, &tu, "AccessRequestMissing", "TalosUpgrade has no bound AccessRequest")
	}

	arKey := types.NamespacedName{Namespace: tu.Namespace, Name: tu.Status.AccessRequestName}
	ver, err := r.GrantVerifier.VerifyLiveGrant(ctx, arKey, tu.Status.AccessRequestUID, &readOnlyTalosValidator{reader: r.reader()})
	if err != nil {
		return ctrl.Result{}, err
	}
	if ver.AwaitingValidation {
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
		return r.refuseOrRevoke(ctx, &tu, reason, msg)
	}

	wantTarget := talosprovider.FormatControllerTarget(tu.Name, tu.UID)
	wantGrantRef := talosprovider.ControllerGrantRef(tu.Namespace, tu.Name, tu.UID)
	if ver.Request.Spec.Target != wantTarget || ver.Request.Status.GrantRef != wantGrantRef {
		return r.refuseOrRevoke(ctx, &tu, "TargetMismatch", "authorizing AccessRequest target or grantRef does not match TalosUpgrade UID")
	}
	if ver.Request.Status.ExpiresAt == nil || !now.Before(ver.Request.Status.ExpiresAt.Time) {
		return r.refuseOrRevoke(ctx, &tu, ReasonManifestSyncExpired, "authorizing AccessRequest has expired")
	}

	deadline := ver.Request.Status.ExpiresAt.Time
	if syncDeadline.Before(deadline) {
		deadline = syncDeadline
	}

	providerSA, reason, msg, err := r.resolveTalosProviderSA(ctx)
	if err != nil {
		return ctrl.Result{}, err
	}
	if reason != "" {
		return r.refuseOrRevoke(ctx, &tu, reason, msg)
	}

	if reason, msg, err := r.verifyManifestSyncAdmissionPolicy(ctx); err != nil {
		return ctrl.Result{}, err
	} else if reason != "" {
		return r.refuseOrRevoke(ctx, &tu, reason, msg)
	}

	bindingName := ManifestSyncBindingName(tu.UID)
	if err := r.ensureManifestSyncBindings(ctx, &tu, ver.Request, providerSA, bindingName); err != nil {
		if apierrors.IsForbidden(err) {
			return r.refuseOrRevoke(ctx, &tu, ReasonManifestSyncBindForbidden,
				fmt.Sprintf("jita-controller lacks bind permission for manifest-sync ClusterRoles: %v", err))
		}
		return ctrl.Result{}, err
	}

	exp := metav1.NewTime(deadline.UTC().Truncate(time.Second))
	if err := r.setBindingStatus(ctx, &tu, &v1alpha1.TalosManifestSyncBindingStatus{
		State:              v1alpha1.TalosManifestSyncBindingBound,
		Reason:             ReasonManifestSyncBound,
		Message:            fmt.Sprintf("transient manifest-sync RBAC bindings active until %s", exp.UTC().Format(time.RFC3339)),
		ClusterRoleBinding: bindingName,
		RoleBinding:        TalosManifestSyncNamespace + "/" + bindingName,
		ExpiresAt:          &exp,
	}); err != nil {
		// If persisting Bound status failed because the upgrade vanished or
		// became terminal, clean up immediately so bindings never strand.
		if apierrors.IsNotFound(err) {
			_, _ = r.revokeBindingsForUpgrade(ctx, tu.UID)
			return ctrl.Result{}, nil
		}
		return ctrl.Result{}, err
	}

	requeue := deadline.Sub(r.now())
	if requeue <= 0 {
		requeue = 100 * time.Millisecond
	} else if recheck := r.activeRecheckInterval(); recheck < requeue {
		requeue = recheck
	}
	return ctrl.Result{RequeueAfter: requeue}, nil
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
	return tu.Status.ManifestSync != nil && tu.Status.ManifestSync.Phase == v1alpha1.TalosManifestSyncPhaseActive
}

func (r *TalosManifestSyncReconciler) refuseOrRevoke(
	ctx context.Context,
	tu *v1alpha1.TalosUpgrade,
	reason, msg string,
) (ctrl.Result, error) {
	hadBindings, err := r.revokeBindingsForUpgrade(ctx, tu.UID)
	if err != nil {
		return ctrl.Result{}, err
	}
	state := v1alpha1.TalosManifestSyncBindingRefused
	if hadBindings || (tu.Status.ManifestSyncBinding != nil && tu.Status.ManifestSyncBinding.State == v1alpha1.TalosManifestSyncBindingBound) {
		if reason == ReasonManifestSyncExpired || reason == ReasonManifestSyncRevoked {
			state = v1alpha1.TalosManifestSyncBindingRevoked
		}
	}
	if r.Recorder != nil {
		r.Recorder.Eventf(tu, nil, corev1.EventTypeWarning, reason, "ProvisionManifestSyncBindings", "%s", msg)
	}
	if err := r.setBindingStatus(ctx, tu, &v1alpha1.TalosManifestSyncBindingStatus{
		State:   state,
		Reason:  reason,
		Message: msg,
	}); err != nil {
		return ctrl.Result{}, err
	}
	return ctrl.Result{}, nil
}

func (r *TalosManifestSyncReconciler) resolveTalosProviderSA(
	ctx context.Context,
) (v1alpha1.ServiceAccountReference, string, string, error) {
	var ap v1alpha1.AccessProvider
	if err := r.reader().Get(ctx, types.NamespacedName{Name: talosprovider.ProviderName}, &ap); err != nil {
		if apierrors.IsNotFound(err) {
			return v1alpha1.ServiceAccountReference{}, ReasonManifestSyncProviderInvalid,
				"AccessProvider \"talos\" is not registered", nil
		}
		return v1alpha1.ServiceAccountReference{}, "", "", err
	}
	if !ap.DeletionTimestamp.IsZero() {
		return v1alpha1.ServiceAccountReference{}, ReasonManifestSyncProviderInvalid,
			"AccessProvider \"talos\" is being deleted", nil
	}
	saRef := ap.Spec.ServiceAccount
	if saRef.Namespace == "" || saRef.Name == "" {
		return v1alpha1.ServiceAccountReference{}, ReasonManifestSyncProviderInvalid,
			"AccessProvider \"talos\" has no configured ServiceAccount", nil
	}
	var sa corev1.ServiceAccount
	if err := r.reader().Get(ctx, types.NamespacedName{Namespace: saRef.Namespace, Name: saRef.Name}, &sa); err != nil {
		if apierrors.IsNotFound(err) {
			return v1alpha1.ServiceAccountReference{}, ReasonManifestSyncProviderInvalid,
				fmt.Sprintf("Talos provider ServiceAccount %s/%s does not exist", saRef.Namespace, saRef.Name), nil
		}
		return v1alpha1.ServiceAccountReference{}, "", "", err
	}
	if !sa.DeletionTimestamp.IsZero() {
		return v1alpha1.ServiceAccountReference{}, ReasonManifestSyncProviderInvalid,
			fmt.Sprintf("Talos provider ServiceAccount %s/%s is being deleted", saRef.Namespace, saRef.Name), nil
	}
	return saRef, "", "", nil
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
	providerSA v1alpha1.ServiceAccountReference,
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
		Name:      providerSA.Name,
		Namespace: providerSA.Namespace,
	}
	return len(subjects) == 1 && subjects[0] == wantSubj
}

func (r *TalosManifestSyncReconciler) ensureManifestSyncBindings(
	ctx context.Context,
	tu *v1alpha1.TalosUpgrade,
	ar *v1alpha1.AccessRequest,
	providerSA v1alpha1.ServiceAccountReference,
	bindingName string,
) error {
	if err := r.ensureClusterRoleBinding(ctx, tu, ar, providerSA, bindingName); err != nil {
		return err
	}
	if err := r.ensureKubeSystemRoleBinding(ctx, tu, ar, providerSA, bindingName); err != nil {
		_, _ = r.revokeBindingsForUpgrade(ctx, tu.UID)
		return err
	}
	return nil
}

func (r *TalosManifestSyncReconciler) ensureClusterRoleBinding(
	ctx context.Context,
	tu *v1alpha1.TalosUpgrade,
	ar *v1alpha1.AccessRequest,
	providerSA v1alpha1.ServiceAccountReference,
	bindingName string,
) error {
	var existing rbacv1.ClusterRoleBinding
	key := types.NamespacedName{Name: bindingName}
	err := r.reader().Get(ctx, key, &existing)
	if err == nil {
		if manifestSyncBindingMatches(existing.Labels, existing.RoleRef, existing.Subjects, tu, ar, TalosManifestSyncClusterRoleName, providerSA) {
			return nil
		}
		return fmt.Errorf("existing ClusterRoleBinding %s does not match TalosUpgrade %s/%s", bindingName, tu.Namespace, tu.Name)
	}
	if !apierrors.IsNotFound(err) {
		return err
	}

	crb := &rbacv1.ClusterRoleBinding{
		ObjectMeta: metav1.ObjectMeta{
			Name:   bindingName,
			Labels: manifestSyncBindingLabels(tu, ar),
			Annotations: map[string]string{
				k8sprovider.AnnotationReason: ar.Spec.Reason,
			},
		},
		RoleRef: rbacv1.RoleRef{
			APIGroup: rbacv1.GroupName,
			Kind:     "ClusterRole",
			Name:     TalosManifestSyncClusterRoleName,
		},
		Subjects: []rbacv1.Subject{{
			Kind:      rbacv1.ServiceAccountKind,
			Name:      providerSA.Name,
			Namespace: providerSA.Namespace,
		}},
	}
	if err := r.Create(ctx, crb); err != nil {
		if apierrors.IsAlreadyExists(err) {
			if getErr := r.reader().Get(ctx, key, &existing); getErr != nil {
				return getErr
			}
			if manifestSyncBindingMatches(existing.Labels, existing.RoleRef, existing.Subjects, tu, ar, TalosManifestSyncClusterRoleName, providerSA) {
				return nil
			}
			return fmt.Errorf("existing ClusterRoleBinding %s does not match TalosUpgrade %s/%s", bindingName, tu.Namespace, tu.Name)
		}
		return err
	}
	return nil
}

func (r *TalosManifestSyncReconciler) ensureKubeSystemRoleBinding(
	ctx context.Context,
	tu *v1alpha1.TalosUpgrade,
	ar *v1alpha1.AccessRequest,
	providerSA v1alpha1.ServiceAccountReference,
	bindingName string,
) error {
	var existing rbacv1.RoleBinding
	key := types.NamespacedName{Namespace: TalosManifestSyncNamespace, Name: bindingName}
	err := r.reader().Get(ctx, key, &existing)
	if err == nil {
		if manifestSyncBindingMatches(existing.Labels, existing.RoleRef, existing.Subjects, tu, ar, TalosManifestSyncKubeSystemRoleName, providerSA) {
			return nil
		}
		return fmt.Errorf("existing RoleBinding %s/%s does not match TalosUpgrade %s/%s", TalosManifestSyncNamespace, bindingName, tu.Namespace, tu.Name)
	}
	if !apierrors.IsNotFound(err) {
		return err
	}

	rb := &rbacv1.RoleBinding{
		ObjectMeta: metav1.ObjectMeta{
			Name:      bindingName,
			Namespace: TalosManifestSyncNamespace,
			Labels:    manifestSyncBindingLabels(tu, ar),
			Annotations: map[string]string{
				k8sprovider.AnnotationReason: ar.Spec.Reason,
			},
		},
		RoleRef: rbacv1.RoleRef{
			APIGroup: rbacv1.GroupName,
			Kind:     "ClusterRole",
			Name:     TalosManifestSyncKubeSystemRoleName,
		},
		Subjects: []rbacv1.Subject{{
			Kind:      rbacv1.ServiceAccountKind,
			Name:      providerSA.Name,
			Namespace: providerSA.Namespace,
		}},
	}
	if err := r.Create(ctx, rb); err != nil {
		if apierrors.IsAlreadyExists(err) {
			if getErr := r.reader().Get(ctx, key, &existing); getErr != nil {
				return getErr
			}
			if manifestSyncBindingMatches(existing.Labels, existing.RoleRef, existing.Subjects, tu, ar, TalosManifestSyncKubeSystemRoleName, providerSA) {
				return nil
			}
			return fmt.Errorf("existing RoleBinding %s/%s does not match TalosUpgrade %s/%s", TalosManifestSyncNamespace, bindingName, tu.Namespace, tu.Name)
		}
		return err
	}
	return nil
}

func (r *TalosManifestSyncReconciler) revokeBindingsForUpgrade(ctx context.Context, uid types.UID) (bool, error) {
	if uid == "" {
		return false, nil
	}
	delCtx, cancel := rollbackContext(ctx)
	defer cancel()

	var deleted bool
	bindingName := ManifestSyncBindingName(uid)

	var crb rbacv1.ClusterRoleBinding
	if err := r.reader().Get(delCtx, types.NamespacedName{Name: bindingName}, &crb); err == nil {
		if manifestSyncBindingOwnedBy(crb.Labels, uid) {
			if delErr := r.deleteBinding(delCtx, &crb); delErr != nil {
				return deleted, delErr
			}
			deleted = true
		}
	} else if !apierrors.IsNotFound(err) {
		return deleted, err
	}

	var rb rbacv1.RoleBinding
	if err := r.reader().Get(delCtx, types.NamespacedName{Namespace: TalosManifestSyncNamespace, Name: bindingName}, &rb); err == nil {
		if manifestSyncBindingOwnedBy(rb.Labels, uid) {
			if delErr := r.deleteBinding(delCtx, &rb); delErr != nil {
				return deleted, delErr
			}
			deleted = true
		}
	} else if !apierrors.IsNotFound(err) {
		return deleted, err
	}

	sel := labels.SelectorFromSet(labels.Set{
		k8sprovider.LabelManagedBy: k8sprovider.ManagedByValue,
		LabelTalosManifestSync:     "true",
		LabelTalosUpgradeUID:       string(uid),
	})
	swept, err := r.cleanupBindingsBySelector(delCtx, sel, "")
	if swept {
		deleted = true
	}
	return deleted, err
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
func (r *TalosManifestSyncReconciler) setBindingStatus(
	ctx context.Context,
	tu *v1alpha1.TalosUpgrade,
	desired *v1alpha1.TalosManifestSyncBindingStatus,
) error {
	if equalBindingStatus(tu.Status.ManifestSyncBinding, desired) {
		return nil
	}
	writeCtx, cancel := rollbackContext(ctx)
	defer cancel()

	var latest v1alpha1.TalosUpgrade
	if err := r.reader().Get(writeCtx, client.ObjectKeyFromObject(tu), &latest); err != nil {
		if apierrors.IsNotFound(err) {
			return nil
		}
		return err
	}
	if latest.UID != tu.UID {
		return nil
	}
	if equalBindingStatus(latest.Status.ManifestSyncBinding, desired) {
		return nil
	}
	base := latest.DeepCopy()
	latest.Status.ManifestSyncBinding = desired.DeepCopy()
	if err := r.Status().Patch(writeCtx, &latest, client.MergeFrom(base)); err != nil {
		if apierrors.IsNotFound(err) {
			return nil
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
