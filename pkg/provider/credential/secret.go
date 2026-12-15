// Package credential provides reusable Kubernetes Secret-based delivery for
// short-lived credentials minted by jita grant providers.
//
// Each delivered credential consists of three objects in the requester's
// namespace, all labeled with the owning AccessRequest's UID and provider name:
//   - an immutable Opaque Secret holding the credential payload,
//   - a Role granting get on that exact Secret via resourceNames, and
//   - a RoleBinding binding that Role strictly to the requester ServiceAccount.
package credential

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"time"

	corev1 "k8s.io/api/core/v1"
	rbacv1 "k8s.io/api/rbac/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/labels"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/utils/ptr"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/builder"
	"sigs.k8s.io/controller-runtime/pkg/cache"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/handler"
	"sigs.k8s.io/controller-runtime/pkg/predicate"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"

	"github.com/axolotlcloud/jita/api/v1alpha1"
	"github.com/axolotlcloud/jita/pkg/provider"
)

const (
	LabelManagedBy        = "app.kubernetes.io/managed-by"
	ManagedByValue        = "jita"
	LabelCredential       = "jita.axolotl.cloud/credential" //nolint:gosec // Kubernetes label key, not a secret
	LabelProvider         = "jita.axolotl.cloud/provider"
	LabelGrant            = "jita.axolotl.cloud/grant"
	LabelRequest          = "jita.axolotl.cloud/request"
	LabelRequestNamespace = "jita.axolotl.cloud/request-namespace"
	LabelRequestUID       = "jita.axolotl.cloud/request-uid"

	AnnotationReason            = "jita.axolotl.cloud/reason"
	AnnotationExpiresAt         = "jita.axolotl.cloud/expires-at"
	AnnotationGrantHash         = "jita.axolotl.cloud/grant-hash"
	AnnotationCatalogUID        = "jita.axolotl.cloud/catalog-uid"
	AnnotationCatalogGeneration = "jita.axolotl.cloud/catalog-generation"
	AnnotationRequestGeneration = "jita.axolotl.cloud/request-generation"
	AnnotationRequesterUID      = "jita.axolotl.cloud/requester-uid"
)

// SecretName returns the deterministic DNS-1123 name for a credential Secret
// (and its paired Role and RoleBinding) derived from providerName and the
// request UID.
func SecretName(providerName string, uid types.UID) string {
	sum := sha256.Sum256([]byte(providerName + "\x00" + string(uid)))
	shortID := hex.EncodeToString(sum[:4])
	sanitized := strings.ReplaceAll(providerName, ".", "-")
	sanitized = strings.Trim(sanitized, "-")
	if len(sanitized) > 40 {
		sanitized = strings.TrimRight(sanitized[:40], "-")
	}
	if sanitized == "" {
		return "jita-cred-" + shortID
	}
	return fmt.Sprintf("jita-cred-%s-%s", sanitized, shortID)
}

// OwnedBy reports whether lbls identify a credential object created by
// providerName for req.
func OwnedBy(lbls map[string]string, req *v1alpha1.AccessRequest, providerName string) bool {
	return lbls[LabelManagedBy] == ManagedByValue &&
		lbls[LabelCredential] == "true" &&
		providerName != "" && lbls[LabelProvider] == providerName &&
		lbls[LabelRequest] == req.Name &&
		lbls[LabelRequestNamespace] == req.Namespace &&
		req.UID != "" && lbls[LabelRequestUID] == string(req.UID)
}

// MatchesRequestMetadata verifies that sec is an immutable credential Secret
// owned by providerName for req and that its request-generation, requester-UID,
// and expiry annotations match req. Both SecretStore and the CLI enforce this
// check so a mismatched or stale Secret is never consumed.
func MatchesRequestMetadata(sec *corev1.Secret, req *v1alpha1.AccessRequest, providerName string) error {
	if sec == nil {
		return errors.New("credential Secret is nil")
	}
	if req == nil {
		return errors.New("AccessRequest is nil")
	}
	if !OwnedBy(sec.Labels, req, providerName) {
		return fmt.Errorf("ownership labels do not match AccessRequest %s/%s (uid %s, provider %q)",
			req.Namespace, req.Name, req.UID, providerName)
	}
	if sec.Type != corev1.SecretTypeOpaque || sec.Immutable == nil || !*sec.Immutable {
		return errors.New("credential Secret is not an immutable Opaque Secret")
	}
	wantGen := strconv.FormatInt(req.Generation, 10)
	if gotGen := sec.Annotations[AnnotationRequestGeneration]; gotGen != wantGen {
		return fmt.Errorf("request generation annotation %q does not match AccessRequest generation %q", gotGen, wantGen)
	}
	if req.Spec.RequesterUID != "" {
		if gotUID := sec.Annotations[AnnotationRequesterUID]; gotUID != req.Spec.RequesterUID {
			return fmt.Errorf("requester UID annotation %q does not match AccessRequest spec.requesterUID %q", gotUID, req.Spec.RequesterUID)
		}
	}
	if req.Status.ExpiresAt != nil {
		wantExp := formatExpiresAt(req.Status.ExpiresAt.Time)
		if gotExp := sec.Annotations[AnnotationExpiresAt]; gotExp != wantExp {
			return fmt.Errorf("expires-at annotation %q does not match AccessRequest status.expiresAt %q", gotExp, wantExp)
		}
	}
	return nil
}

// SecretStore manages per-grant credential Secrets, single-secret Roles, and
// RoleBindings in the requester's namespace.
type SecretStore struct {
	ProviderName string
	Client       client.Client
	APIReader    client.Reader

	// RestrictNamespaces enforces namespace-allowlist mode even when both
	// Namespaces and CleanupNamespaces are empty (deny-all delivery, no
	// cluster-wide watch or list). Setting either Namespaces or
	// CleanupNamespaces also enables allowlist mode automatically so retiring
	// the last delivery namespace into CleanupNamespaces never falls back to
	// cluster-wide access.
	RestrictNamespaces bool

	// Namespaces optionally limits new credential delivery to an explicit
	// allowlist of requester namespaces so the provider controller can run
	// with namespaced RBAC instead of cluster-wide Secret permissions.
	Namespaces []string

	// CleanupNamespaces lists retired delivery namespaces that remain in the
	// cache, watch, and CleanupOrphans scope while rejecting new deliveries
	// and flagging active grants as changed. Keep a removed namespace here
	// (with its RBAC intact) until VerifyDrained confirms zero remaining
	// delivery objects, including orphans from requests deleted while offline.
	CleanupNamespaces []string
}

func (s *SecretStore) reader() client.Reader {
	if s.APIReader != nil {
		return s.APIReader
	}
	return s.Client
}

func (s *SecretStore) isRestricted() bool {
	return s.RestrictNamespaces || len(s.Namespaces) > 0 || len(s.CleanupNamespaces) > 0
}

// cacheNamespaces returns the namespaces watched and swept for orphans along
// with whether namespace restriction is active. When restricted is false, the
// store operates cluster-wide (namespaces is nil). When restricted is true,
// namespaces is the deduplicated union of Namespaces and CleanupNamespaces
// (which may be empty for deny-all mode, never falling back to cluster-wide).
func (s *SecretStore) cacheNamespaces() ([]string, bool) {
	if !s.isRestricted() {
		return nil, false
	}
	out := make([]string, 0, len(s.Namespaces)+len(s.CleanupNamespaces))
	for _, ns := range s.Namespaces {
		if ns != "" && !slices.Contains(out, ns) {
			out = append(out, ns)
		}
	}
	for _, ns := range s.CleanupNamespaces {
		if ns != "" && !slices.Contains(out, ns) {
			out = append(out, ns)
		}
	}
	return out, true
}

// ValidateNamespace checks whether ns is permitted for new deliveries.
func (s *SecretStore) ValidateNamespace(ns string) error {
	if ns == "" {
		return errors.New("requester namespace is empty")
	}
	if s.isRestricted() && !slices.Contains(s.Namespaces, ns) {
		return fmt.Errorf("requester namespace %q is not in allowed credential namespaces", ns)
	}
	return nil
}

// CredentialRef returns the deterministic CredentialRef for req.
func (s *SecretStore) CredentialRef(req *v1alpha1.AccessRequest, key, envVar string) *v1alpha1.CredentialRef {
	return &v1alpha1.CredentialRef{
		SecretRef: v1alpha1.SecretReference{
			Namespace: req.Spec.Requester.Namespace,
			Name:      SecretName(s.ProviderName, req.UID),
		},
		Key:    key,
		EnvVar: envVar,
	}
}

// Stage idempotently creates the immutable credential Secret for gctx without
// creating the Role or RoleBinding that grants requester read access. Use
// Stage in Provider.Grant and Publish in CredentialPublisher.Publish so a
// revocation that lands before PhaseGranted is committed never exposes a
// readable credential.
func (s *SecretStore) Stage(ctx context.Context, gctx provider.GrantContext, data map[string][]byte) error {
	if s.ProviderName == "" {
		return fmt.Errorf("%w: credential store provider name is empty", provider.ErrPermanent)
	}
	if len(data) == 0 {
		return fmt.Errorf("%w: credential data is empty", provider.ErrPermanent)
	}
	if gctx.Request == nil || gctx.Request.UID == "" {
		return fmt.Errorf("%w: request UID is empty", provider.ErrPermanent)
	}
	if err := s.ValidateNamespace(gctx.Requester.Namespace); err != nil {
		return fmt.Errorf("%w: %w", provider.ErrPermanent, err)
	}
	if gctx.Requester.Name == "" {
		return fmt.Errorf("%w: requester ServiceAccount name is empty", provider.ErrPermanent)
	}

	ns := gctx.Requester.Namespace
	name := SecretName(s.ProviderName, gctx.Request.UID)

	if err := s.ensureSecret(ctx, gctx, ns, name, data); err != nil {
		if errors.Is(err, provider.ErrPermanent) {
			_ = s.Delete(ctx, gctx.Request)
		}
		return err
	}
	return nil
}

// PreparePublish verifies that the staged immutable Secret for gctx exists and
// matches gctx's expiry, catalog version, and config hash, then ensures the
// single-secret Role exists. It does NOT create the RoleBinding, so all
// preparatory Secret and Role I/O finishes before the controller's final live
// authorization check.
func (s *SecretStore) PreparePublish(ctx context.Context, gctx provider.GrantContext, expectedKeys ...string) error {
	if s.ProviderName == "" {
		return fmt.Errorf("%w: credential store provider name is empty", provider.ErrPermanent)
	}
	if gctx.Request == nil || gctx.Request.UID == "" {
		return fmt.Errorf("%w: request UID is empty", provider.ErrPermanent)
	}
	if err := s.ValidateNamespace(gctx.Requester.Namespace); err != nil {
		return fmt.Errorf("%w: %w", provider.ErrPermanent, err)
	}
	if gctx.Requester.Name == "" {
		return fmt.Errorf("%w: requester ServiceAccount name is empty", provider.ErrPermanent)
	}

	ns := gctx.Requester.Namespace
	name := SecretName(s.ProviderName, gctx.Request.UID)
	var existing corev1.Secret
	if err := s.reader().Get(ctx, types.NamespacedName{Namespace: ns, Name: name}, &existing); err != nil {
		if apierrors.IsNotFound(err) {
			return fmt.Errorf("%w: staged credential Secret %s/%s is missing", provider.ErrPermanent, ns, name)
		}
		return err
	}
	if err := s.verifyExistingSecret(ctx, gctx, &existing, expectedKeys); err != nil {
		if errors.Is(err, provider.ErrPermanent) {
			_ = s.Delete(ctx, gctx.Request)
		}
		return err
	}
	if err := s.ensureRole(ctx, gctx, ns, name); err != nil {
		if errors.Is(err, provider.ErrPermanent) {
			_ = s.Delete(ctx, gctx.Request)
		}
		return err
	}
	return nil
}

// Publish performs ONLY the final RoleBinding creation that enables requester
// read access, with no preceding Secret, Role, or RoleBinding GET I/O, so
// live authorization immediately precedes binding creation. Known pre-binding
// rejections wrap provider.ErrPreBind; any ambiguous transport or server error
// from Create is returned without ErrPreBind so the controller withdraws any
// possibly committed binding before retrying.
func (s *SecretStore) Publish(ctx context.Context, gctx provider.GrantContext) error {
	if s.ProviderName == "" {
		return fmt.Errorf("%w: %w: credential store provider name is empty", provider.ErrPreBind, provider.ErrPermanent)
	}
	if gctx.Request == nil || gctx.Request.UID == "" {
		return fmt.Errorf("%w: %w: request UID is empty", provider.ErrPreBind, provider.ErrPermanent)
	}
	if err := s.ValidateNamespace(gctx.Requester.Namespace); err != nil {
		return fmt.Errorf("%w: %w: %w", provider.ErrPreBind, provider.ErrPermanent, err)
	}
	if gctx.Requester.Name == "" {
		return fmt.Errorf("%w: %w: requester ServiceAccount name is empty", provider.ErrPreBind, provider.ErrPermanent)
	}

	ns := gctx.Requester.Namespace
	name := SecretName(s.ProviderName, gctx.Request.UID)
	if err := s.createRoleBinding(ctx, gctx, ns, name); err != nil {
		if errors.Is(err, provider.ErrPermanent) {
			_ = s.Delete(ctx, gctx.Request)
		}
		return err
	}
	return nil
}

// Unpublish idempotently deletes only the owned RoleBinding for req within the
// store's configured cleanup scope, withdrawing unverified read access while
// leaving the staged Secret and Role intact for safe retry.
func (s *SecretStore) Unpublish(ctx context.Context, req *v1alpha1.AccessRequest) error {
	if req == nil || req.UID == "" || req.Spec.Requester.Namespace == "" {
		return nil
	}
	scopeNS, restricted := s.cacheNamespaces()
	if restricted && len(scopeNS) == 0 {
		return nil
	}
	name := SecretName(s.ProviderName, req.UID)
	targetNS := s.scopedDirectNamespaces(req, scopeNS, restricted)
	var errs []error
	for i, ns := range targetNS {
		stepCtx, cancel := deleteStepContext(ctx, len(targetNS)-i)
		key := types.NamespacedName{Namespace: ns, Name: name}
		var rb rbacv1.RoleBinding
		if err := s.reader().Get(stepCtx, key, &rb); err != nil {
			cancel()
			if apierrors.IsNotFound(err) {
				continue
			}
			errs = append(errs, err)
			continue
		}
		if OwnedBy(rb.Labels, req, s.ProviderName) {
			if err := s.deleteOwned(stepCtx, &rb); err != nil {
				errs = append(errs, err)
			}
		}
		cancel()
	}
	return errors.Join(errs...)
}

// Ensure idempotently stages the immutable credential Secret, prepares its
// single-secret Role, and publishes its RoleBinding for gctx.Requester. Prefer
// splitting Stage (in Provider.Grant), PreparePublish, and Publish (in
// CredentialPublisher) when used with AccessRequestReconciler so read access
// is gated on PhaseGranted and immediate live authorization.
func (s *SecretStore) Ensure(ctx context.Context, gctx provider.GrantContext, data map[string][]byte) error {
	if err := s.Stage(ctx, gctx, data); err != nil {
		return err
	}
	expectedKeys := make([]string, 0, len(data))
	for k := range data {
		expectedKeys = append(expectedKeys, k)
	}
	if err := s.PreparePublish(ctx, gctx, expectedKeys...); err != nil {
		return err
	}
	return s.Publish(ctx, gctx)
}

func (s *SecretStore) scopedDirectNamespaces(req *v1alpha1.AccessRequest, scopeNS []string, restricted bool) []string {
	candidates := []string{req.Spec.Requester.Namespace}
	if req.Status.Credential != nil &&
		req.Status.Credential.SecretRef.Namespace != "" &&
		!slices.Contains(candidates, req.Status.Credential.SecretRef.Namespace) {
		candidates = append(candidates, req.Status.Credential.SecretRef.Namespace)
	}
	if !restricted {
		return candidates
	}
	out := make([]string, 0, len(candidates))
	for _, ns := range candidates {
		if slices.Contains(scopeNS, ns) {
			out = append(out, ns)
		}
	}
	return out
}

// Delete idempotently removes the RoleBinding, Role, and Secret created by this
// store for req within the configured cleanup scope (Namespaces ∪
// CleanupNamespaces when restricted, or cluster-wide when unrestricted). Once a
// retired namespace has been drained via VerifyDrained and removed from both
// Namespaces and CleanupNamespaces, Delete no longer queries that namespace so
// retained terminal requests do not retry Forbidden indefinitely. It revokes
// RBAC before deleting the Secret, still attempts Secret payload deletion if
// RBAC cleanup fails, and surfaces all errors.
func (s *SecretStore) Delete(ctx context.Context, req *v1alpha1.AccessRequest) error {
	if req == nil || req.UID == "" || req.Spec.Requester.Namespace == "" {
		return nil
	}
	scopeNS, restricted := s.cacheNamespaces()
	if restricted && len(scopeNS) == 0 {
		return nil
	}
	name := SecretName(s.ProviderName, req.UID)
	directNS := s.scopedDirectNamespaces(req, scopeNS, restricted)

	var errs []error
	hasSweep := !restricted || len(scopeNS) > 0
	remainingSteps := len(directNS) * 3
	if hasSweep {
		remainingSteps++
	}
	for _, ns := range directNS {
		key := types.NamespacedName{Namespace: ns, Name: name}
		objs := []client.Object{&rbacv1.RoleBinding{}, &rbacv1.Role{}, &corev1.Secret{}}
		for _, obj := range objs {
			stepCtx, cancel := deleteStepContext(ctx, remainingSteps)
			remainingSteps--
			err := s.reader().Get(stepCtx, key, obj)
			if err != nil {
				cancel()
				if apierrors.IsNotFound(err) {
					continue
				}
				errs = append(errs, err)
				continue
			}
			if OwnedBy(obj.GetLabels(), req, s.ProviderName) {
				if err := s.deleteOwned(stepCtx, obj); err != nil {
					errs = append(errs, err)
				}
			}
			cancel()
		}
	}

	sel := requestSelector(s.ProviderName, req.Namespace, req.Name, req.UID)
	if !restricted {
		if err := s.cleanupInNamespaces(ctx, s.reader(), sel, nil, ""); err != nil {
			errs = append(errs, err)
		}
	} else if len(scopeNS) > 0 {
		if err := s.cleanupInNamespaces(ctx, s.reader(), sel, scopeNS, ""); err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

var defaultDeleteStepTimeout = 5 * time.Second

// deleteStepContext bounds one object's Get+Delete step so a stalled RBAC read
// or deletion cannot starve Secret payload deletion. When ctx carries a
// deadline, each step receives an equal share of the remaining budget; when
// ctx has no deadline, each step is still capped at defaultDeleteStepTimeout.
func deleteStepContext(ctx context.Context, remainingSteps int) (context.Context, context.CancelFunc) {
	deadline, ok := ctx.Deadline()
	if !ok {
		return context.WithTimeout(ctx, defaultDeleteStepTimeout)
	}
	if remainingSteps <= 1 {
		return ctx, func() {}
	}
	rem := time.Until(deadline)
	if rem <= 0 {
		return ctx, func() {}
	}
	return context.WithTimeout(ctx, rem/time.Duration(remainingSteps))
}

// IsActive checks uncached state to verify that the credential Secret, Role,
// and RoleBinding all exist, belong to gctx.Request, bind only gctx.Requester,
// remain within s.Namespaces, and match gctx's issuance expiry, effective
// config, request metadata, and expectedKeys. It checks each owned object as
// soon as it is read so a transient RBAC read failure cannot mask known Secret
// drift. It returns (false, nil) when all three are absent, and wraps
// provider.ErrGrantChanged if only a subset remains or any object no longer
// matches so the controller triggers Revoke to clean up cleanly.
func (s *SecretStore) IsActive(ctx context.Context, gctx provider.GrantContext, expectedKeys ...string) (bool, error) {
	if gctx.Request == nil || gctx.Request.UID == "" || gctx.Requester.Namespace == "" {
		return false, nil
	}
	ns := gctx.Requester.Namespace
	if err := s.ValidateNamespace(ns); err != nil {
		return false, fmt.Errorf("%w: %w", provider.ErrGrantChanged, err)
	}
	name := SecretName(s.ProviderName, gctx.Request.UID)
	key := types.NamespacedName{Namespace: ns, Name: name}

	var sec corev1.Secret
	secCtx, secCancel := deleteStepContext(ctx, 3)
	secExists, err := s.getIfOwned(secCtx, key, &sec, gctx.Request)
	secCancel()
	if err != nil {
		return false, err
	}
	if secExists && !matchesSecret(&sec, expectedKeys, gctx, false) {
		return false, fmt.Errorf("%w: credential Secret %s/%s no longer matches expected keys, expiry, or grant config", provider.ErrGrantChanged, ns, name)
	}

	var role rbacv1.Role
	roleCtx, roleCancel := deleteStepContext(ctx, 2)
	roleExists, err := s.getIfOwned(roleCtx, key, &role, gctx.Request)
	roleCancel()
	if err != nil {
		return false, err
	}
	if roleExists && !matchesRole(&role, name) {
		return false, fmt.Errorf("%w: credential Role %s/%s no longer matches single-secret get rule", provider.ErrGrantChanged, ns, name)
	}

	var rb rbacv1.RoleBinding
	rbCtx, rbCancel := deleteStepContext(ctx, 1)
	rbExists, err := s.getIfOwned(rbCtx, key, &rb, gctx.Request)
	rbCancel()
	if err != nil {
		return false, err
	}
	if rbExists && !matchesRoleBinding(&rb, name, gctx.Requester) {
		return false, fmt.Errorf("%w: credential RoleBinding %s/%s no longer matches requester", provider.ErrGrantChanged, ns, name)
	}

	if !secExists && !roleExists && !rbExists {
		return false, nil
	}
	if !secExists || !roleExists || !rbExists {
		return false, fmt.Errorf("%w: credential objects for %s/%s are incomplete", provider.ErrGrantChanged, ns, name)
	}
	return true, nil
}

// CleanupOrphans deletes credential RoleBindings, Roles, and Secrets labeled
// for request whose request UID is not keep across Namespaces and
// CleanupNamespaces (or cluster-wide when unrestricted).
func (s *SecretStore) CleanupOrphans(ctx context.Context, request types.NamespacedName, keep types.UID) error {
	namespaces, restricted := s.cacheNamespaces()
	if restricted && len(namespaces) == 0 {
		return nil
	}
	sel := requestSelector(s.ProviderName, request.Namespace, request.Name, "")
	return s.cleanupInNamespaces(ctx, s.reader(), sel, namespaces, keep)
}

// VerifyDrained checks uncached API state in namespace and returns an error if
// any credential Secret, Role, or RoleBinding owned by this provider (including
// orphans from deleted AccessRequests) remains. Call this before removing a
// retired namespace from CleanupNamespaces and dropping its provider RBAC.
func (s *SecretStore) VerifyDrained(ctx context.Context, namespace string) error {
	if namespace == "" {
		return errors.New("namespace is empty")
	}
	sel := labels.SelectorFromSet(labels.Set{
		LabelManagedBy:  ManagedByValue,
		LabelCredential: "true",
		LabelProvider:   s.ProviderName,
	})
	opts := []client.ListOption{
		client.InNamespace(namespace),
		client.MatchingLabelsSelector{Selector: sel},
	}

	var rbs rbacv1.RoleBindingList
	if err := s.reader().List(ctx, &rbs, opts...); err != nil {
		return err
	}
	var roles rbacv1.RoleList
	if err := s.reader().List(ctx, &roles, opts...); err != nil {
		return err
	}
	var secrets corev1.SecretList
	if err := s.reader().List(ctx, &secrets, opts...); err != nil {
		return err
	}
	if len(rbs.Items) > 0 || len(roles.Items) > 0 || len(secrets.Items) > 0 {
		return fmt.Errorf("namespace %q still has %d credential Secret(s), %d Role(s), and %d RoleBinding(s) for provider %q",
			namespace, len(secrets.Items), len(roles.Items), len(rbs.Items), s.ProviderName)
	}
	return nil
}

// ConfigureCache attaches label-filtered (and optionally namespace-filtered)
// cache selectors for Secrets, Roles, and RoleBindings so the controller cache
// never holds non-jita Secrets. When multiple providers register the same GVK,
// their entries are merged into a single ByObject entry covering the union of
// namespaces (including CleanupNamespaces) so mixed-provider managers remain
// deterministic.
func (s *SecretStore) ConfigureCache(opts *cache.Options) {
	namespaces, restricted := s.cacheNamespaces()
	if restricted && len(namespaces) == 0 {
		// Explicitly restricted with zero delivery or cleanup namespaces:
		// do not register cluster-wide informers.
		return
	}
	if opts.ByObject == nil {
		opts.ByObject = map[client.Object]cache.ByObject{}
	}
	managedSelector := labels.SelectorFromSet(labels.Set{
		LabelManagedBy: ManagedByValue,
	})
	byObj := cache.ByObject{Label: managedSelector}
	if restricted {
		byObj.Namespaces = make(map[string]cache.Config, len(namespaces))
		for _, ns := range namespaces {
			byObj.Namespaces[ns] = cache.Config{}
		}
	}

	mergeByObject(opts.ByObject, &corev1.Secret{}, byObj)
	mergeByObject(opts.ByObject, &rbacv1.Role{}, byObj)
	mergeByObject(opts.ByObject, &rbacv1.RoleBinding{}, byObj)
}

func mergeByObject(m map[client.Object]cache.ByObject, target client.Object, add cache.ByObject) {
	wantType := reflect.TypeOf(target)
	for existingKey, existing := range m {
		if reflect.TypeOf(existingKey) != wantType {
			continue
		}
		merged := existing
		if len(existing.Namespaces) == 0 || len(add.Namespaces) == 0 {
			// Cluster-wide wins over any namespace-restricted selector.
			merged.Namespaces = nil
		} else {
			ns := make(map[string]cache.Config, len(existing.Namespaces)+len(add.Namespaces))
			for k, v := range existing.Namespaces {
				ns[k] = v
			}
			for k, v := range add.Namespaces {
				ns[k] = v
			}
			merged.Namespaces = ns
		}
		if merged.Label == nil {
			merged.Label = add.Label
		}
		m[existingKey] = merged
		return
	}
	m[target] = add
}

// SetupWatch watches credential Secrets, Roles, and RoleBindings owned by this
// provider and enqueues their AccessRequests on change or deletion.
func (s *SecretStore) SetupWatch(b *builder.Builder, mgr ctrl.Manager, enqueue func(request types.NamespacedName) reconcile.Request) error {
	if s.Client == nil {
		s.Client = mgr.GetClient()
	}
	if s.APIReader == nil {
		s.APIReader = mgr.GetAPIReader()
	}
	namespaces, restricted := s.cacheNamespaces()
	if restricted && len(namespaces) == 0 {
		return nil
	}

	mapFn := func(_ context.Context, obj client.Object) []reconcile.Request {
		lbls := obj.GetLabels()
		if !s.matchesProvider(lbls) {
			return nil
		}
		reqName := lbls[LabelRequest]
		if reqName == "" {
			return nil
		}
		return []reconcile.Request{enqueue(types.NamespacedName{
			Namespace: lbls[LabelRequestNamespace],
			Name:      reqName,
		})}
	}
	owned := predicate.NewPredicateFuncs(func(obj client.Object) bool {
		return s.matchesProvider(obj.GetLabels())
	})

	b.Watches(&corev1.Secret{}, handler.EnqueueRequestsFromMapFunc(mapFn), builder.WithPredicates(owned))
	b.Watches(&rbacv1.Role{}, handler.EnqueueRequestsFromMapFunc(mapFn), builder.WithPredicates(owned))
	b.Watches(&rbacv1.RoleBinding{}, handler.EnqueueRequestsFromMapFunc(mapFn), builder.WithPredicates(owned))
	return nil
}

func (s *SecretStore) matchesProvider(lbls map[string]string) bool {
	return lbls[LabelManagedBy] == ManagedByValue &&
		lbls[LabelCredential] == "true" &&
		s.ProviderName != "" && lbls[LabelProvider] == s.ProviderName
}

func (s *SecretStore) objectMeta(gctx provider.GrantContext, ns, name string) metav1.ObjectMeta {
	annotations := map[string]string{
		AnnotationReason:            gctx.Request.Spec.Reason,
		AnnotationGrantHash:         grantFingerprint(gctx),
		AnnotationRequestGeneration: strconv.FormatInt(gctx.Request.Generation, 10),
	}
	if gctx.Request.Spec.RequesterUID != "" {
		annotations[AnnotationRequesterUID] = gctx.Request.Spec.RequesterUID
	}
	if gctx.CatalogUID != "" {
		annotations[AnnotationCatalogUID] = string(gctx.CatalogUID)
	}
	if gctx.CatalogGeneration > 0 {
		annotations[AnnotationCatalogGeneration] = strconv.FormatInt(gctx.CatalogGeneration, 10)
	}
	if !gctx.ExpiresAt.IsZero() {
		annotations[AnnotationExpiresAt] = formatExpiresAt(gctx.ExpiresAt)
	}
	return metav1.ObjectMeta{
		Name:      name,
		Namespace: ns,
		Labels: map[string]string{
			LabelManagedBy:        ManagedByValue,
			LabelCredential:       "true",
			LabelProvider:         s.ProviderName,
			LabelGrant:            gctx.Request.Spec.Grant,
			LabelRequest:          gctx.Request.Name,
			LabelRequestNamespace: gctx.Request.Namespace,
			LabelRequestUID:       string(gctx.Request.UID),
		},
		Annotations: annotations,
	}
}

func (s *SecretStore) ensureSecret(ctx context.Context, gctx provider.GrantContext, ns, name string, data map[string][]byte) error {
	key := types.NamespacedName{Namespace: ns, Name: name}
	expectedKeys := make([]string, 0, len(data))
	for k := range data {
		expectedKeys = append(expectedKeys, k)
	}

	var existing corev1.Secret
	err := s.reader().Get(ctx, key, &existing)
	if err == nil {
		return s.verifyExistingSecret(ctx, gctx, &existing, expectedKeys)
	}
	if !apierrors.IsNotFound(err) {
		return err
	}

	sec := &corev1.Secret{
		ObjectMeta: s.objectMeta(gctx, ns, name),
		Immutable:  ptr.To(true),
		Type:       corev1.SecretTypeOpaque,
		Data:       data,
	}
	if err := s.Client.Create(ctx, sec); err != nil {
		if apierrors.IsNotFound(err) {
			return fmt.Errorf("%w: namespace %q does not exist", provider.ErrPermanent, ns)
		}
		if apierrors.IsForbidden(err) {
			return fmt.Errorf("%w: provider may not create credential Secret in namespace %q: %w", provider.ErrPermanent, ns, err)
		}
		if apierrors.IsAlreadyExists(err) {
			if getErr := s.reader().Get(ctx, key, &existing); getErr != nil {
				return getErr
			}
			return s.verifyExistingSecret(ctx, gctx, &existing, expectedKeys)
		}
		return err
	}
	return nil
}

// verifyExistingSecret permits reusing an already-created immutable Secret only
// when it belongs to gctx.Request AND matches gctx's issuance expiry, effective
// grant config, and expected keys. On drift after partial provisioning, it
// deletes the stale owned Secret and fails closed so an older longer-lived or
// wider-scoped credential is never bound.
func (s *SecretStore) verifyExistingSecret(ctx context.Context, gctx provider.GrantContext, existing *corev1.Secret, expectedKeys []string) error {
	if !OwnedBy(existing.Labels, gctx.Request, s.ProviderName) {
		return fmt.Errorf("%w: existing Secret %s/%s does not belong to AccessRequest %s",
			provider.ErrPermanent, existing.Namespace, existing.Name, gctx.Request.Name)
	}
	if !matchesSecret(existing, expectedKeys, gctx, true) {
		if delErr := s.deleteOwned(ctx, existing); delErr != nil {
			return fmt.Errorf("stale credential Secret %s/%s does not match current grant expiry, catalog generation, or config (cleanup failed: %w)",
				existing.Namespace, existing.Name, delErr)
		}
		return fmt.Errorf("%w: existing credential Secret %s/%s did not match current grant expiry, catalog generation, or config and was removed",
			provider.ErrPermanent, existing.Namespace, existing.Name)
	}
	return nil
}

func (s *SecretStore) ensureRole(ctx context.Context, gctx provider.GrantContext, ns, name string) error {
	key := types.NamespacedName{Namespace: ns, Name: name}

	var existing rbacv1.Role
	err := s.reader().Get(ctx, key, &existing)
	if err == nil {
		if !OwnedBy(existing.Labels, gctx.Request, s.ProviderName) || !matchesRole(&existing, name) {
			return fmt.Errorf("existing Role %s/%s does not match AccessRequest %s", ns, name, gctx.Request.Name)
		}
		return nil
	}
	if !apierrors.IsNotFound(err) {
		return err
	}

	role := &rbacv1.Role{
		ObjectMeta: s.objectMeta(gctx, ns, name),
		Rules:      secretRoleRules(name),
	}
	if err := s.Client.Create(ctx, role); err != nil {
		if apierrors.IsForbidden(err) {
			return fmt.Errorf("%w: provider may not create credential Role in namespace %q: %w", provider.ErrPermanent, ns, err)
		}
		if apierrors.IsAlreadyExists(err) {
			if getErr := s.reader().Get(ctx, key, &existing); getErr != nil {
				return getErr
			}
			if !OwnedBy(existing.Labels, gctx.Request, s.ProviderName) || !matchesRole(&existing, name) {
				return fmt.Errorf("existing Role %s/%s does not match AccessRequest %s", ns, name, gctx.Request.Name)
			}
			return nil
		}
		return err
	}
	return nil
}

func (s *SecretStore) createRoleBinding(ctx context.Context, gctx provider.GrantContext, ns, name string) error {
	key := types.NamespacedName{Namespace: ns, Name: name}
	rb := &rbacv1.RoleBinding{
		ObjectMeta: s.objectMeta(gctx, ns, name),
		RoleRef:    secretRoleRef(name),
		Subjects:   requesterSubjects(gctx.Requester),
	}
	if err := s.Client.Create(ctx, rb); err != nil {
		if apierrors.IsForbidden(err) {
			return fmt.Errorf("%w: %w: provider may not create credential RoleBinding in namespace %q: %w",
				provider.ErrPreBind, provider.ErrPermanent, ns, err)
		}
		if apierrors.IsInvalid(err) || apierrors.IsBadRequest(err) {
			return fmt.Errorf("%w: %w: invalid credential RoleBinding in namespace %q: %w",
				provider.ErrPreBind, provider.ErrPermanent, ns, err)
		}
		if apierrors.IsAlreadyExists(err) {
			var existing rbacv1.RoleBinding
			if getErr := s.reader().Get(ctx, key, &existing); getErr != nil {
				return getErr
			}
			if !OwnedBy(existing.Labels, gctx.Request, s.ProviderName) || !matchesRoleBinding(&existing, name, gctx.Requester) {
				return fmt.Errorf("%w: existing RoleBinding %s/%s does not match AccessRequest %s",
					provider.ErrGrantChanged, ns, name, gctx.Request.Name)
			}
			return nil
		}
		return err
	}
	return nil
}

func secretRoleRules(secretName string) []rbacv1.PolicyRule {
	return []rbacv1.PolicyRule{
		{
			APIGroups:     []string{""},
			Resources:     []string{"secrets"},
			ResourceNames: []string{secretName},
			Verbs:         []string{"get"},
		},
	}
}

func secretRoleRef(roleName string) rbacv1.RoleRef {
	return rbacv1.RoleRef{
		APIGroup: rbacv1.GroupName,
		Kind:     "Role",
		Name:     roleName,
	}
}

func requesterSubjects(requester v1alpha1.ServiceAccountReference) []rbacv1.Subject {
	return []rbacv1.Subject{
		{
			Kind:      rbacv1.ServiceAccountKind,
			Name:      requester.Name,
			Namespace: requester.Namespace,
		},
	}
}

func formatExpiresAt(t time.Time) string {
	return t.UTC().Truncate(time.Second).Format(time.RFC3339)
}

func grantFingerprint(gctx provider.GrantContext) string {
	var canonicalConfig string
	if gctx.Grant.Config != nil && len(bytes.TrimSpace(gctx.Grant.Config.Raw)) > 0 {
		dec := json.NewDecoder(bytes.NewReader(gctx.Grant.Config.Raw))
		dec.UseNumber()
		var v any
		if err := dec.Decode(&v); err == nil {
			if err := dec.Decode(&struct{}{}); errors.Is(err, io.EOF) {
				if b, err := json.Marshal(v); err == nil {
					canonicalConfig = string(b)
				}
			}
		}
		if canonicalConfig == "" {
			canonicalConfig = string(bytes.TrimSpace(gctx.Grant.Config.Raw))
		}
	}
	target := ""
	requesterUID := ""
	if gctx.Request != nil {
		target = gctx.Request.Spec.Target
		requesterUID = gctx.Request.Spec.RequesterUID
	}
	expires := ""
	if !gctx.ExpiresAt.IsZero() {
		expires = formatExpiresAt(gctx.ExpiresAt)
	}
	payload, _ := json.Marshal(struct {
		Grant        string `json:"grant"`
		Provider     string `json:"provider"`
		Mode         string `json:"mode"`
		Target       string `json:"target"`
		Config       string `json:"config"`
		ReqNS        string `json:"reqNS"`
		ReqName      string `json:"reqName"`
		RequesterUID string `json:"requesterUID"`
		ExpiresAt    string `json:"expiresAt"`
	}{
		Grant:        gctx.Grant.Name,
		Provider:     gctx.Grant.Provider,
		Mode:         string(gctx.Grant.Target),
		Target:       target,
		Config:       canonicalConfig,
		ReqNS:        gctx.Requester.Namespace,
		ReqName:      gctx.Requester.Name,
		RequesterUID: requesterUID,
		ExpiresAt:    expires,
	})
	sum := sha256.Sum256(payload)
	return hex.EncodeToString(sum[:])
}

func matchesSecret(sec *corev1.Secret, expectedKeys []string, gctx provider.GrantContext, checkCatalogVersion bool) bool {
	if sec.Type != corev1.SecretTypeOpaque || sec.Immutable == nil || !*sec.Immutable {
		return false
	}
	if sec.Annotations[AnnotationGrantHash] != grantFingerprint(gctx) {
		return false
	}
	if !gctx.ExpiresAt.IsZero() && sec.Annotations[AnnotationExpiresAt] != formatExpiresAt(gctx.ExpiresAt) {
		return false
	}
	if gctx.Request != nil {
		if sec.Annotations[AnnotationRequestGeneration] != strconv.FormatInt(gctx.Request.Generation, 10) {
			return false
		}
		if gctx.Request.Spec.RequesterUID != "" && sec.Annotations[AnnotationRequesterUID] != gctx.Request.Spec.RequesterUID {
			return false
		}
	}
	if checkCatalogVersion {
		if gctx.CatalogUID != "" && sec.Annotations[AnnotationCatalogUID] != string(gctx.CatalogUID) {
			return false
		}
		if gctx.CatalogGeneration > 0 && sec.Annotations[AnnotationCatalogGeneration] != strconv.FormatInt(gctx.CatalogGeneration, 10) {
			return false
		}
	}
	for _, k := range expectedKeys {
		if _, ok := sec.Data[k]; !ok {
			return false
		}
	}
	return true
}

func matchesRole(role *rbacv1.Role, secretName string) bool {
	want := secretRoleRules(secretName)
	if len(role.Rules) != len(want) {
		return false
	}
	r, w := role.Rules[0], want[0]
	return slices.Equal(r.APIGroups, w.APIGroups) &&
		slices.Equal(r.Resources, w.Resources) &&
		slices.Equal(r.ResourceNames, w.ResourceNames) &&
		slices.Equal(r.Verbs, w.Verbs) &&
		len(r.NonResourceURLs) == 0
}

func matchesRoleBinding(rb *rbacv1.RoleBinding, roleName string, requester v1alpha1.ServiceAccountReference) bool {
	if rb.RoleRef != secretRoleRef(roleName) {
		return false
	}
	want := requesterSubjects(requester)
	if len(rb.Subjects) != len(want) {
		return false
	}
	return rb.Subjects[0] == want[0]
}

func requestSelector(providerName, namespace, name string, uid types.UID) labels.Selector {
	set := labels.Set{
		LabelManagedBy:        ManagedByValue,
		LabelCredential:       "true",
		LabelProvider:         providerName,
		LabelRequest:          name,
		LabelRequestNamespace: namespace,
	}
	if uid != "" {
		set[LabelRequestUID] = string(uid)
	}
	return labels.SelectorFromSet(set)
}

func (s *SecretStore) getIfOwned(ctx context.Context, key types.NamespacedName, obj client.Object, req *v1alpha1.AccessRequest) (bool, error) {
	if err := s.reader().Get(ctx, key, obj); err != nil {
		if apierrors.IsNotFound(err) {
			return false, nil
		}
		return false, err
	}
	return OwnedBy(obj.GetLabels(), req, s.ProviderName), nil
}

func (s *SecretStore) deleteOwned(ctx context.Context, obj client.Object) error {
	uid := obj.GetUID()
	err := s.Client.Delete(ctx, obj, client.Preconditions{UID: &uid})
	if apierrors.IsNotFound(err) || apierrors.IsConflict(err) {
		return nil
	}
	return err
}

func (s *SecretStore) cleanupInNamespaces(
	ctx context.Context,
	listReader client.Reader,
	selector labels.Selector,
	namespaces []string,
	keep types.UID,
) error {
	if len(namespaces) == 0 {
		return s.cleanupScope(ctx, listReader, selector, "", keep)
	}
	var errs []error
	for _, ns := range namespaces {
		if err := s.cleanupScope(ctx, listReader, selector, ns, keep); err != nil {
			if apierrors.IsNotFound(err) {
				continue
			}
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

func (s *SecretStore) cleanupScope(
	ctx context.Context,
	listReader client.Reader,
	selector labels.Selector,
	namespace string,
	keep types.UID,
) error {
	opts := &client.ListOptions{LabelSelector: selector, Namespace: namespace}

	var errs []error
	var objs []client.Object

	var rbList rbacv1.RoleBindingList
	rbListCtx, rbListCancel := deleteStepContext(ctx, 4)
	err := listReader.List(rbListCtx, &rbList, opts)
	rbListCancel()
	if err != nil {
		errs = append(errs, err)
	} else {
		for i := range rbList.Items {
			objs = append(objs, &rbList.Items[i])
		}
	}
	var roleList rbacv1.RoleList
	roleListCtx, roleListCancel := deleteStepContext(ctx, 3)
	err = listReader.List(roleListCtx, &roleList, opts)
	roleListCancel()
	if err != nil {
		errs = append(errs, err)
	} else {
		for i := range roleList.Items {
			objs = append(objs, &roleList.Items[i])
		}
	}
	var secList corev1.SecretList
	secListCtx, secListCancel := deleteStepContext(ctx, 2)
	err = listReader.List(secListCtx, &secList, opts)
	secListCancel()
	if err != nil {
		errs = append(errs, err)
	} else {
		for i := range secList.Items {
			objs = append(objs, &secList.Items[i])
		}
	}

	var toDelete []client.Object
	for _, obj := range objs {
		if keep != "" && obj.GetLabels()[LabelRequestUID] == string(keep) {
			continue
		}
		toDelete = append(toDelete, obj)
	}
	for i, obj := range toDelete {
		delCtx, delCancel := deleteStepContext(ctx, len(toDelete)-i)
		err := s.deleteOwned(delCtx, obj)
		delCancel()
		if err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}
