// Package provider defines the interface implemented by in-tree and
// out-of-tree jita grant providers.
package provider

import (
	"context"
	"errors"
	"time"

	"k8s.io/apimachinery/pkg/types"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/builder"
	"sigs.k8s.io/controller-runtime/pkg/cache"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"

	"github.com/axolotlcloud/jita/api/v1alpha1"
)

// ErrRejected is returned by Validate when the request violates provider rules
// (such as bad config, a forbidden target, or a non-matching namespace) and
// should be denied or revoked. Any other error returned by Validate is treated
// as transient and retried with backoff.
var ErrRejected = errors.New("request rejected by provider")

// ErrPermanent indicates a non-retryable failure in Grant that should
// immediately transition the AccessRequest to Denied.
var ErrPermanent = errors.New("permanent grant error")

// ErrGrantChanged is returned by IsActive when the grant exists but no longer
// matches the GrantContext, for example because the catalog grant now names
// a different role. The controller then revokes it.
var ErrGrantChanged = errors.New("grant no longer matches the AccessCatalog")

// ErrPreBind marks a Publish failure that occurred strictly before attempting
// to create requester read access. Any Publish error that does not wrap
// ErrPreBind is treated fail-closed as possibly committed so the controller
// withdraws any unverified read access before retrying.
var ErrPreBind = errors.New("pre-binding publish error")

// GrantContext describes one validated grant to provision.
type GrantContext struct {
	Request *v1alpha1.AccessRequest
	Grant   v1alpha1.CatalogGrant
	// Requester is the identity that created the request and the only one the
	// grant may be bound to. The controller has checked that it is still a
	// subject of the AccessCatalog.
	Requester v1alpha1.ServiceAccountReference
	GrantRef  string
	ExpiresAt time.Time
	Remaining time.Duration
	// CatalogUID and CatalogGeneration identify the exact AccessCatalog object
	// version validated for this grant. Two-phase credential stores bind staged
	// payloads to both so a catalog edit or delete+recreate during staging
	// blocks first publication.
	CatalogUID        types.UID
	CatalogGeneration int64
}

// Provider fulfills AccessRequests whose resolved CatalogGrant.Provider matches Name().
type Provider interface {
	Name() string

	// Validate runs provider-specific checks before and during provisioning.
	// Wrap ErrRejected to deny or revoke the request; any other error is
	// treated as transient and retried with backoff.
	Validate(ctx context.Context, req *v1alpha1.AccessRequest, grant v1alpha1.CatalogGrant) error

	// NewGrantRef returns the deterministic reference persisted to status.grantRef before Grant.
	NewGrantRef(req *v1alpha1.AccessRequest, grant v1alpha1.CatalogGrant) string

	// Grant provisions access idempotently. Wrap ErrPermanent to deny instead of retrying.
	Grant(ctx context.Context, gctx GrantContext) error

	// Revoke removes access idempotently and succeeds when already absent. It
	// must act only on grants this provider created for req (check req.UID),
	// because grantRef comes from status. grantRef may be empty.
	Revoke(ctx context.Context, req *v1alpha1.AccessRequest, grantRef string) error

	// IsActive checks authoritative (uncached) state to report whether the
	// grant gctx.GrantRef still exists and was created by this provider for
	// gctx.Request. If it exists but doesn't match gctx (for example, a
	// different role), return an error wrapping ErrGrantChanged.
	IsActive(ctx context.Context, gctx GrantContext) (bool, error)
}

// revokePhaseKey carries the terminal phase that triggered Provider.Revoke.
type revokePhaseKey struct{}

// WithRevokePhase tags ctx with the terminal phase triggering Provider.Revoke
// (such as PhaseExpired for natural expiry vs PhaseRevoked/PhaseReleased for
// explicit cancellation).
func WithRevokePhase(ctx context.Context, phase v1alpha1.Phase) context.Context {
	return context.WithValue(ctx, revokePhaseKey{}, phase)
}

// RevokePhase returns the terminal phase attached to ctx by WithRevokePhase.
func RevokePhase(ctx context.Context) (v1alpha1.Phase, bool) {
	phase, ok := ctx.Value(revokePhaseKey{}).(v1alpha1.Phase)
	return phase, ok && phase != ""
}

// WatchRegistrar is optionally implemented by providers that watch external
// resources to detect premature deletion or orphaned grants.
type WatchRegistrar interface {
	SetupWatch(b *builder.Builder, mgr ctrl.Manager, enqueue func(request types.NamespacedName) reconcile.Request) error
}

// OrphanCleaner is optionally implemented by providers that clean up grants
// left by a deleted AccessRequest, including one whose name a new request
// reuses.
type OrphanCleaner interface {
	// CleanupOrphans removes grants for the request namespace and name whose
	// request UID isn't keep. keep is empty after the request was deleted.
	CleanupOrphans(ctx context.Context, request types.NamespacedName, keep types.UID) error
}

// CacheConfigurer is optionally implemented by providers that attach filtered
// cache selectors to the controller-runtime manager.
type CacheConfigurer interface {
	ConfigureCache(opts *cache.Options)
}

// GrantConfigValidator is optionally implemented by providers to validate
// catalog grant configuration and report Accepted conditions in their
// AccessProvider status.
type GrantConfigValidator interface {
	ValidateGrantConfig(ctx context.Context, grant v1alpha1.CatalogGrant) error
}

// AutoApproveValidator is optionally implemented by providers that can prove
// a catalog grant grants only read-only access. ValidateAutoApprove returns nil
// only when grant (with its effective target mode) is provably read-only, and
// an error explaining the refusal otherwise; unrecognized configurations must
// be refused. A grant's autoApprove opt-in is refused for providers that do
// not implement it.
type AutoApproveValidator interface {
	ValidateAutoApprove(ctx context.Context, grant v1alpha1.CatalogGrant) error
}

// BreakGlassProvider reports whether a request is break-glass, independently
// of resolving its node endpoints. The grant's effective target is resolved
// by the caller when available.
type BreakGlassProvider interface {
	BreakGlassNodes(req *v1alpha1.AccessRequest, grant v1alpha1.CatalogGrant) (marked bool, nodes []string, err error)
}

// CredentialProvider is optionally implemented by providers that deliver a
// short-lived credential to the requester (for example, via a Kubernetes
// Secret in the requester's namespace).
type CredentialProvider interface {
	// CredentialRef returns the deterministic credential reference that Grant
	// creates for req and grant, or nil if this grant delivers no credential.
	// The controller persists it to status.credential before calling Grant.
	// SecretRef.Namespace must equal req.Spec.Requester.Namespace.
	CredentialRef(req *v1alpha1.AccessRequest, grant v1alpha1.CatalogGrant) *v1alpha1.CredentialRef
}

// CredentialPublisher is optionally implemented by credential providers that
// stage the credential payload during Grant without granting requester read
// access, and publish read access only after PhaseGranted is committed and
// live authorization is rechecked immediately before binding.
type CredentialPublisher interface {
	// PreparePublish runs preparatory I/O (such as verifying the staged payload
	// and creating the single-secret Role) before the final live authorization
	// check, without granting requester read access.
	PreparePublish(ctx context.Context, gctx GrantContext) error

	// Publish performs only the final write that grants requester read access
	// (such as creating the single-secret RoleBinding) immediately after live
	// authorization. Wrap ErrPreBind when the write definitely did not occur;
	// any other error is treated fail-closed as possibly committed.
	Publish(ctx context.Context, gctx GrantContext) error

	// Unpublish idempotently withdraws unverified requester read access (such
	// as deleting the RoleBinding) while leaving the staged payload intact so
	// PendingPublication can retry safely once live authorization succeeds.
	Unpublish(ctx context.Context, req *v1alpha1.AccessRequest) error
}
