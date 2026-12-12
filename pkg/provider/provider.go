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
	// CatalogGeneration is the AccessCatalog metadata.generation validated for
	// this grant. Two-phase credential stores bind staged payloads to this
	// generation so a catalog edit during staging blocks first publication.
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
// access, and only publish read access in Publish after PhaseGranted is
// committed and live AccessRequest authorization is rechecked.
type CredentialPublisher interface {
	Publish(ctx context.Context, gctx GrantContext) error
}
