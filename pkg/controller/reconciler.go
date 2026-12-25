// Package controller reconciles AccessRequests by delegating grant
// provisioning and revocation to registered provider.Provider implementations.
package controller

import (
	"context"
	"errors"
	"fmt"
	"reflect"
	"slices"
	"strings"
	"sync"
	"time"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/fields"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/tools/events"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/cache"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/handler"
	"sigs.k8s.io/controller-runtime/pkg/log"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"

	"github.com/axolotlcloud/jita/api/v1alpha1"
	"github.com/axolotlcloud/jita/internal/catalog"
	"github.com/axolotlcloud/jita/internal/redact"
	"github.com/axolotlcloud/jita/pkg/provider"
)

const (
	// ReasonSubjectRemoved is the condition reason for a grant ended because
	// its requester was removed from the AccessCatalog's subjects.
	ReasonSubjectRemoved = "SubjectRemoved"

	// ReasonMaxDurationExceeded is the condition reason for a grant revoked
	// because it would outlast its grant's maxDuration.
	ReasonMaxDurationExceeded = "MaxDurationExceeded"

	// ReasonCatalogChanged is the condition reason for a grant revoked
	// because the AccessCatalog no longer allows it.
	ReasonCatalogChanged = "CatalogChanged"

	// ReasonCatalogMissing is the condition reason for a request ended
	// because the default AccessCatalog doesn't exist.
	ReasonCatalogMissing = "CatalogMissing"

	// ReasonGrantNotAccepted is the condition reason for a request denied
	// because its grant is not Accepted in its AccessProvider's status.
	ReasonGrantNotAccepted = "GrantNotAccepted"

	// ReasonSubjectApprovalForbidden is the condition reason for a request
	// denied or revoked because an approver matches a subject entry for its grant.
	ReasonSubjectApprovalForbidden = "SubjectApprovalForbidden"

	// ReasonRequesterChanged is the condition reason for a request denied or
	// revoked because the requester ServiceAccount was deleted or replaced
	// (its UID no longer matches spec.requesterUID).
	ReasonRequesterChanged = "RequesterChanged"
)

// ReasonApproverNotListed is the condition reason for an approval denied
// because an entry in status.approvals isn't an approver in the AccessCatalog.
const ReasonApproverNotListed = "ApproverNotListed"

// ReasonApproverRemoved is the condition reason for a grant revoked because
// an approver is no longer an approver in the AccessCatalog.
const ReasonApproverRemoved = "ApproverRemoved"

// ReasonInvalidApproverGrants is the Warning event reason emitted on an
// AccessCatalog when an approver entry references grants not in spec.grants.
const ReasonInvalidApproverGrants = "InvalidApproverGrants"

// ReasonInvalidApproverSubjects is the Warning event reason emitted on an
// AccessCatalog when an approver entry references subjects not in spec.subjects.
const ReasonInvalidApproverSubjects = "InvalidApproverSubjects"

// ReasonInvalidSubjectGrants is the Warning event reason emitted on an
// AccessCatalog when a subject entry references grants not in spec.grants.
const ReasonInvalidSubjectGrants = "InvalidSubjectGrants"

type AccessRequestReconciler struct {
	client.Client

	// APIReader bypasses the informer cache for security-sensitive reads
	// (before granting, before marking Expired, and during orphan cleanup).
	APIReader client.Reader

	// Recorder emits Warning events on the AccessCatalog for invalid entries.
	Recorder events.EventRecorder

	Providers      []provider.Provider
	Namespace      string
	PendingTimeout time.Duration
	Clock          func() time.Time

	providerMap  map[string]provider.Provider
	warnMu       sync.Mutex
	lastWarnedRV string

	// intentMu protects per-UID monotonic expiry/revocation intents so a
	// combined status-write + transient revoke failure followed by a catalog
	// read failure can never fall back to an older persisted expiry.
	intentMu sync.Mutex
	intents  map[types.UID]grantIntent
}

type grantIntent struct {
	earliestExpiry time.Time
	revokePhase    v1alpha1.Phase
	revokeReason   string
	revokeMessage  string
}

func (r *AccessRequestReconciler) recordTighterExpiry(uid types.UID, limit time.Time) {
	if uid == "" || limit.IsZero() {
		return
	}
	r.intentMu.Lock()
	defer r.intentMu.Unlock()
	if r.intents == nil {
		r.intents = make(map[types.UID]grantIntent)
	}
	cur := r.intents[uid]
	if cur.earliestExpiry.IsZero() || limit.Before(cur.earliestExpiry) {
		cur.earliestExpiry = limit
		r.intents[uid] = cur
	}
}

func (r *AccessRequestReconciler) recordForcedRevoke(uid types.UID, phase v1alpha1.Phase, reason, msg string) {
	if uid == "" || phase == "" {
		return
	}
	r.intentMu.Lock()
	defer r.intentMu.Unlock()
	if r.intents == nil {
		r.intents = make(map[types.UID]grantIntent)
	}
	cur := r.intents[uid]
	if cur.revokePhase == "" || phase == v1alpha1.PhaseExpired {
		cur.revokePhase = phase
		cur.revokeReason = reason
		cur.revokeMessage = msg
		r.intents[uid] = cur
	}
}

func (r *AccessRequestReconciler) getGrantIntent(uid types.UID) (grantIntent, bool) {
	if uid == "" {
		return grantIntent{}, false
	}
	r.intentMu.Lock()
	defer r.intentMu.Unlock()
	intent, ok := r.intents[uid]
	return intent, ok
}

func (r *AccessRequestReconciler) clearGrantIntent(uid types.UID) {
	if uid == "" {
		return
	}
	r.intentMu.Lock()
	delete(r.intents, uid)
	r.intentMu.Unlock()
}

// persistRevocationDueFallback makes a best-effort update of status.expiresAt
// to an immediately due timestamp (<= now) on an independent rollback budget
// when provider revocation fails transiently after an irreversible revoke
// decision. Even if the controller restarts before the original deadline and
// the catalog is unreachable, the next reconcile observes an immediately due
// deadline before reading the catalog and retries cleanup right away.
func (r *AccessRequestReconciler) persistRevocationDueFallback(ctx context.Context, ar *v1alpha1.AccessRequest) {
	persistCtx, cancel := rollbackContext(ctx)
	defer cancel()
	var latest v1alpha1.AccessRequest
	if err := r.reader().Get(persistCtx, client.ObjectKeyFromObject(ar), &latest); err != nil {
		return
	}
	if latest.UID != ar.UID || isTerminalPhase(latest.Status.Phase) {
		return
	}
	due := r.now().Truncate(time.Second)
	if latest.Status.ExpiresAt != nil && !latest.Status.ExpiresAt.After(due) {
		return
	}
	expiresAt := metav1.NewTime(due)
	latest.Status.ExpiresAt = &expiresAt
	_ = r.Status().Update(persistCtx, &latest)
}

// revokeAndTerminate latches an irreversible revocation decision in memory
// before attempting provider revocation, runs Revoke on an independent
// rollback budget, and transitions the request to its terminal phase. If
// either provider revocation or the terminal status write fails transiently,
// it persists an immediately due status.expiresAt fallback so neither
// same-reconciler retries nor restarts before the original deadline can drop
// the revocation, resurrect the binding, or wait on catalog I/O.
func (r *AccessRequestReconciler) revokeAndTerminate(
	ctx context.Context,
	ar *v1alpha1.AccessRequest,
	p provider.Provider,
	phase v1alpha1.Phase,
	reason, msg string,
) (ctrl.Result, error) {
	r.recordForcedRevoke(ar.UID, phase, reason, msg)
	if err := r.rollbackRevoke(provider.WithRevokePhase(ctx, phase), p, ar); err != nil {
		r.persistRevocationDueFallback(ctx, ar)
		return ctrl.Result{}, err
	}
	res, err := r.rollbackSetPhase(ctx, ar, phase, metav1.ConditionFalse, reason, msg)
	if err != nil {
		r.persistRevocationDueFallback(ctx, ar)
		return res, err
	}
	return res, nil
}

func isTerminalPhase(p v1alpha1.Phase) bool {
	switch p {
	case v1alpha1.PhaseDenied, v1alpha1.PhaseReleased, v1alpha1.PhaseRevoked, v1alpha1.PhaseExpired:
		return true
	default:
		return false
	}
}

// CacheOptions scopes AccessRequests to namespace, AccessCatalogs to the
// default one, and applies any provider-specific cache filters.
func CacheOptions(namespace string, providers ...provider.Provider) cache.Options {
	if namespace == "" {
		namespace = catalog.DefaultNamespace
	}
	opts := cache.Options{
		ByObject: map[client.Object]cache.ByObject{
			&v1alpha1.AccessRequest{}: {
				Namespaces: map[string]cache.Config{
					namespace: {},
				},
			},
			&v1alpha1.AccessCatalog{}: {
				Field: fields.OneTermEqualSelector("metadata.name", v1alpha1.DefaultAccessCatalogName),
			},
		},
	}
	for _, p := range providers {
		if cc, ok := p.(provider.CacheConfigurer); ok {
			cc.ConfigureCache(&opts)
		}
	}
	return opts
}

func (r *AccessRequestReconciler) namespace() string {
	if r.Namespace == "" {
		return catalog.DefaultNamespace
	}
	return r.Namespace
}

func (r *AccessRequestReconciler) pendingTimeout() time.Duration {
	if r.PendingTimeout <= 0 {
		return catalog.DefaultPendingTimeout
	}
	return r.PendingTimeout
}

func (r *AccessRequestReconciler) now() time.Time {
	if r.Clock != nil {
		return r.Clock()
	}
	return time.Now()
}

func (r *AccessRequestReconciler) reader() client.Reader {
	if r.APIReader != nil {
		return r.APIReader
	}
	return r.Client
}

func (r *AccessRequestReconciler) lookupProvider(name string) (provider.Provider, bool) {
	if r.providerMap != nil {
		p, ok := r.providerMap[name]
		return p, ok
	}
	for _, p := range r.Providers {
		if p.Name() == name {
			return p, true
		}
	}
	return nil, false
}

type orphanSweepKey struct{}

func (r *AccessRequestReconciler) Reconcile(ctx context.Context, req ctrl.Request) (ctrl.Result, error) {
	if req.Namespace != r.namespace() {
		return ctrl.Result{}, nil
	}

	// Bound every Reconcile execution with a finite deadline so no stalled
	// read or steady-state provider check can wedge controller-runtime's
	// per-key queue and block a later release, expiry, or revocation for the
	// same AccessRequest. Revocation/rollback calls derive their own
	// independent budget via rollbackContext(WithoutCancel).
	ctx, cancel := context.WithTimeout(ctx, reconcileTimeout)
	defer cancel()

	var ar v1alpha1.AccessRequest
	if err := r.reader().Get(ctx, req.NamespacedName, &ar); err != nil {
		if apierrors.IsNotFound(err) {
			return ctrl.Result{}, r.cleanupOrphansAll(ctx, req.NamespacedName, "")
		}
		return ctrl.Result{}, err
	}

	// Keep the phase-specific sweep ordering (notably revocation and
	// unpublishing first), but also sweep when routing or reconciliation exits
	// before reaching one of those sweeps.
	var swept bool
	res, err := r.reconcileExisting(context.WithValue(ctx, orphanSweepKey{}, &swept), &ar)
	if swept {
		return res, err
	}

	if p, owned := r.lookupProvider(ar.Status.Provider); owned && err == nil && !isTerminalPhase(ar.Status.Phase) && ar.Status.ExpiresAt != nil {
		if sweepCtx, sweepCancel, active := r.steadyStateContext(ctx, ar.Status.ExpiresAt.Time); active {
			started := r.now()
			sweepErr := r.cleanupOrphansAll(sweepCtx, req.NamespacedName, ar.UID)
			sweepCancel()
			delay := res.RequeueAfter
			if delay > 0 {
				delay = max(time.Millisecond, delay-r.now().Sub(started))
			}
			if sweepErr != nil && (delay == 0 || delay > activeGrantRetryInterval) {
				delay = activeGrantRetryInterval
			}
			return r.retryBeforeExpiry(ctx, &ar, p, sweepErr, delay, "orphan cleanup failed; retrying before expiry")
		}
		res, err = r.revokeAndTerminate(ctx, &ar, p, v1alpha1.PhaseExpired, "Expired", "grant expired")
	}
	sweepCtx, sweepCancel := context.WithTimeout(ctx, steadyStateVerifyTimeout)
	defer sweepCancel()
	return res, errors.Join(err, r.cleanupOrphansAll(sweepCtx, req.NamespacedName, ar.UID))
}

func (r *AccessRequestReconciler) reconcileExisting(ctx context.Context, ar *v1alpha1.AccessRequest) (ctrl.Result, error) {
	// A grant the controller started provisioning belongs to the provider
	// recorded in status, whatever the catalog says now.
	if ar.Status.Provider != "" {
		p, owned := r.lookupProvider(ar.Status.Provider)
		if !owned {
			return ctrl.Result{}, nil
		}
		return r.reconcileProvisioned(ctx, ar, p)
	}
	if ar.Status.Phase == v1alpha1.PhaseGranted {
		if err := r.revokeAll(ctx, ar); err != nil {
			return ctrl.Result{}, err
		}
		return r.setPhase(ctx, ar, v1alpha1.PhaseExpired, metav1.ConditionFalse, "GrantMissing", "status.provider is empty")
	}

	ac, err := r.readCatalog(ctx)
	if err != nil {
		log.FromContext(ctx).Error(err, "read default AccessCatalog")
		return ctrl.Result{RequeueAfter: catalogRetryInterval}, nil
	}
	if ac == nil {
		return r.reconcileWithoutOwner(ctx, ar, nil)
	}

	grant, found := catalog.FindGrant(ac, ar.Spec.Grant)
	if !found {
		return r.reconcileWithoutOwner(ctx, ar, ac)
	}

	p, owned := r.lookupProvider(grant.Provider)
	if !owned {
		return ctrl.Result{}, nil
	}

	if (ar.Status.Phase == "" || ar.Status.Phase == v1alpha1.PhasePending ||
		ar.Status.Phase == v1alpha1.PhaseApproved || ar.Status.Phase == v1alpha1.PhaseDenied) && !ar.Status.IsBreakGlass() {
		if bg, ok := p.(provider.BreakGlassProvider); ok {
			ap, err := r.readAccessProvider(ctx, grant.Provider)
			if err != nil {
				return ctrl.Result{}, err
			}
			effective := grant
			effective.Target, _ = catalog.EffectiveTargetMode(grant, ap, ac)
			if marked, nodes, planErr := bg.BreakGlassNodes(ar, effective); marked {
				ar.Status.BreakGlass = true
				// Do not backfill the snapshot for approvals recorded before the
				// request was classified as break-glass.
				if len(ar.Status.Approvals) == 0 {
					ar.Status.BreakGlassNodes = nodes
				}
				if err := r.Status().Update(ctx, ar); err != nil {
					return ctrl.Result{}, err
				}
				auditBreakGlass(ctx, ar, "request.created")
				if planErr != nil {
					log.FromContext(ctx).Info("could not resolve BREAK-GLASS plan", "request", client.ObjectKeyFromObject(ar), "reason", redact.Reason(planErr))
				}
			}
		}
	}

	switch ar.Status.Phase {
	case "":
		return r.reconcileNew(ctx, ar, ac, grant, p)
	case v1alpha1.PhasePending:
		return r.reconcilePending(ctx, ar, ac, grant, p)
	case v1alpha1.PhaseApproved:
		return r.reconcileApproved(ctx, ar, ac, p)
	default:
		return r.reconcileTerminal(ctx, ar, p)
	}
}

// catalogRetryInterval is how soon to retry after failing to read the
// catalog. Expiry doesn't wait for it, since it's enforced first.
const catalogRetryInterval = 10 * time.Second

// providerValidationRetry is how soon to re-check an AccessProvider whose
// status hasn't yet observed the current AccessCatalog generation.
const providerValidationRetry = 200 * time.Millisecond

// activeGrantRetryInterval caps how long transient errors on an active or
// provisioned grant wait before retrying. Retries are always further capped at
// status.expiresAt so controller-runtime's rate-limiting priority queue can
// never back off past expiry.
var activeGrantRetryInterval = time.Second

// readCatalog reads the default AccessCatalog from the API server, so stale
// cache entries can't authorize a removed grant, removed subject, or
// forbidden target. It returns nil without an error when the catalog doesn't
// exist.
func (r *AccessRequestReconciler) readCatalog(ctx context.Context) (*v1alpha1.AccessCatalog, error) {
	var ac v1alpha1.AccessCatalog
	err := r.reader().Get(ctx, types.NamespacedName{Name: v1alpha1.DefaultAccessCatalogName}, &ac)
	if apierrors.IsNotFound(err) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return &ac, nil
}

func (r *AccessRequestReconciler) readAccessProvider(ctx context.Context, name string) (*v1alpha1.AccessProvider, error) {
	var ap v1alpha1.AccessProvider
	err := r.reader().Get(ctx, types.NamespacedName{Name: name}, &ap)
	if apierrors.IsNotFound(err) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return &ap, nil
}

type grantAcceptance int

const (
	grantAccepted grantAcceptance = iota
	grantRejected
	grantAwaitingValidation
)

// checkGrantAccepted checks whether grant is Accepted by its AccessProvider
// for ac's current UID and generation. When accepted, effectiveGrant has its
// Target set to the resolved effective mode. When the AccessProvider hasn't
// yet validated ac's current UID and generation, it returns
// grantAwaitingValidation so the controller requeues without granting.
func (r *AccessRequestReconciler) checkGrantAccepted(
	ctx context.Context,
	ac *v1alpha1.AccessCatalog,
	grant v1alpha1.CatalogGrant,
) (grantAcceptance, *v1alpha1.AccessProvider, v1alpha1.CatalogGrant, string, error) {
	ap, err := r.readAccessProvider(ctx, grant.Provider)
	if err != nil {
		return grantRejected, nil, grant, "", err
	}
	if ap == nil {
		return grantRejected, nil, grant, fmt.Sprintf("AccessProvider %q is not registered", grant.Provider), nil
	}
	ok, reason, _ := catalog.GrantAccepted(ap, grant, ac)
	if ok {
		effective := grant
		if mode, _, _, resolved := catalog.ResolveTargetMode(grant, ap.Spec.Target.Modes); resolved {
			effective.Target = mode
		}
		return grantAccepted, ap, effective, "", nil
	}
	if reason == "StaleValidation" {
		return grantAwaitingValidation, ap, grant, fmt.Sprintf("AccessProvider %q has not yet validated the current AccessCatalog generation", grant.Provider), nil
	}
	if reason == "NotValidated" {
		return grantRejected, ap, grant, fmt.Sprintf("AccessProvider %q has not validated grant %q yet", grant.Provider, grant.Name), nil
	}
	if reason != "" {
		return grantRejected, ap, grant, fmt.Sprintf("grant %q is not accepted by AccessProvider %q (%s)", grant.Name, grant.Provider, redact.Target(reason)), nil
	}
	return grantRejected, ap, grant, fmt.Sprintf("grant %q is not accepted by AccessProvider %q", grant.Name, grant.Provider), nil
}

// checkRequesterUID verifies that the requester ServiceAccount still exists
// and has the same UID recorded at request creation. Kubernetes RBAC subjects
// cannot pin a ServiceAccount UID, so this check guards against a deleted and
// recreated ServiceAccount inheriting a pending request or active grant.
func (r *AccessRequestReconciler) checkRequesterUID(ctx context.Context, ar *v1alpha1.AccessRequest) (bool, string, error) {
	sa, msg, err := r.requesterServiceAccount(ctx, ar)
	return sa != nil, msg, err
}

// requesterServiceAccount is checkRequesterUID that also returns the
// ServiceAccount it read when the check passes, so a caller can detect a
// later change to it.
func (r *AccessRequestReconciler) requesterServiceAccount(ctx context.Context, ar *v1alpha1.AccessRequest) (*corev1.ServiceAccount, string, error) {
	if ar.Spec.RequesterUID == "" {
		return nil, "spec.requesterUID is empty", nil
	}
	var sa corev1.ServiceAccount
	key := types.NamespacedName{Namespace: ar.Spec.Requester.Namespace, Name: ar.Spec.Requester.Name}
	err := r.reader().Get(ctx, key, &sa)
	if apierrors.IsNotFound(err) {
		return nil, fmt.Sprintf("requester ServiceAccount %s/%s no longer exists", key.Namespace, key.Name), nil
	}
	if err != nil {
		return nil, "", err
	}
	if string(sa.UID) != ar.Spec.RequesterUID {
		return nil, fmt.Sprintf("requester ServiceAccount %s/%s was replaced (UID mismatch)", key.Namespace, key.Name), nil
	}
	return &sa, "", nil
}

// reconcileProvisioned handles a request whose grant p started provisioning.
// Ending the grant needs no catalog, so a missing or unreadable catalog can't
// keep one alive.
func (r *AccessRequestReconciler) reconcileProvisioned(ctx context.Context, ar *v1alpha1.AccessRequest, p provider.Provider) (ctrl.Result, error) {
	switch ar.Status.Phase {
	case v1alpha1.PhaseApproved, v1alpha1.PhaseGranted:
		if !ar.DeletionTimestamp.IsZero() {
			return r.revokeAndTerminate(ctx, ar, p, v1alpha1.PhaseRevoked, "RequestDeleted", "the AccessRequest is being deleted")
		}
	case v1alpha1.PhaseDenied, v1alpha1.PhaseReleased, v1alpha1.PhaseRevoked, v1alpha1.PhaseExpired:
		return r.reconcileTerminal(ctx, ar, p)
	default:
		if err := r.rollbackRevoke(ctx, p, ar); err != nil {
			return ctrl.Result{}, err
		}
		return r.setPhase(ctx, ar, v1alpha1.PhaseExpired, metav1.ConditionFalse, "InvalidStatus",
			fmt.Sprintf("status.provider is set on a request in phase %q", ar.Status.Phase))
	}

	var phase v1alpha1.Phase
	var reason, msg string
	if intent, ok := r.getGrantIntent(ar.UID); ok {
		if !intent.earliestExpiry.IsZero() && (ar.Status.ExpiresAt == nil || ar.Status.ExpiresAt.After(intent.earliestExpiry)) {
			expiresAt := metav1.NewTime(intent.earliestExpiry)
			ar.Status.ExpiresAt = &expiresAt
		}
		if intent.revokePhase != "" {
			phase, reason, msg = intent.revokePhase, intent.revokeReason, intent.revokeMessage
		}
	}
	if phase == "" {
		if ar.Spec.Released {
			phase, reason, msg = v1alpha1.PhaseReleased, "Released", "released by requester"
		} else if (ar.Status.Phase == v1alpha1.PhaseGranted && ar.Status.ExpiresAt == nil) ||
			(ar.Status.ExpiresAt != nil && !r.now().Before(ar.Status.ExpiresAt.Time)) {
			phase, reason, msg = v1alpha1.PhaseExpired, "Expired", "grant expired"
		} else if ar.Status.ExpiresAt != nil {
			if m, ok := r.checkExpiry(ar, catalog.MaxDuration); !ok {
				phase, reason, msg = v1alpha1.PhaseRevoked, ReasonMaxDurationExceeded, m
			}
		}
	}
	if phase != "" {
		return r.revokeAndTerminate(ctx, ar, p, phase, reason, msg)
	}

	// Enforce a single structural invariant once status.expiresAt is known:
	// every non-revocation call (catalog read, live authorization, provider
	// checks, orphan sweep, status writes) runs under workCtx whose deadline is
	// capped at min(outer deadline, expiresAt). Revocation and terminal status
	// transitions always derive their own independent WithoutCancel budget so
	// an expired workCtx never starves cleanup.
	workCtx := ctx
	if ar.Status.ExpiresAt != nil {
		var workCancel context.CancelFunc
		var ok bool
		workCtx, workCancel, ok = r.activeGrantContext(ctx, ar.Status.ExpiresAt.Time)
		if !ok {
			return r.revokeAndTerminate(ctx, ar, p, v1alpha1.PhaseExpired, "Expired", "grant expired")
		}
		defer workCancel()
	}

	// Route two-phase PendingPublication requests directly into
	// publishAndVerifyCredential before readCatalog so even a catalog read
	// failure actively withdraws any unverified RoleBinding left by an
	// ambiguous write or crash/restart.
	if ar.Status.Phase == v1alpha1.PhaseGranted {
		if pub, isPub := credentialPublisherFor(p, ar); isPub && !isCredentialPublished(ar) {
			return r.publishAndVerifyCredential(workCtx, ar, p, pub)
		}
	}

	catCtx := workCtx
	var catCancel context.CancelFunc
	if ar.Status.ExpiresAt != nil {
		var ok bool
		catCtx, catCancel, ok = r.steadyStateContext(workCtx, ar.Status.ExpiresAt.Time)
		if !ok {
			return r.revokeAndTerminate(ctx, ar, p, v1alpha1.PhaseExpired, "Expired", "grant expired")
		}
	}
	ac, err := r.readCatalog(catCtx)
	if catCancel != nil {
		catCancel()
	}
	if err != nil {
		if ar.Status.ExpiresAt != nil || ar.Status.Phase == v1alpha1.PhaseGranted {
			return r.retryBeforeExpiry(ctx, ar, p, err, catalogRetryInterval, "read default AccessCatalog failed; retrying before expiry")
		}
		log.FromContext(workCtx).Error(err, "read default AccessCatalog")
		return ctrl.Result{RequeueAfter: catalogRetryInterval}, nil
	}
	if ac == nil {
		end := v1alpha1.PhaseRevoked
		if ar.Status.Phase == v1alpha1.PhaseApproved {
			end = v1alpha1.PhaseDenied
		}
		return r.revokeAndTerminate(ctx, ar, p, end, ReasonCatalogMissing, "the default AccessCatalog doesn't exist")
	}
	if ar.Status.Phase == v1alpha1.PhaseApproved {
		return r.reconcileApproved(workCtx, ar, ac, p)
	}
	return r.reconcileGranted(workCtx, ar, ac, p)
}

// reconcileWithoutOwner handles a request that no provider has started
// provisioning and that has no provider to route it to, because the catalog
// (ac is nil) or its grant is missing. Every controller handles such
// requests, and fails closed.
func (r *AccessRequestReconciler) reconcileWithoutOwner(ctx context.Context, ar *v1alpha1.AccessRequest, ac *v1alpha1.AccessCatalog) (ctrl.Result, error) {
	reason, msg := ReasonCatalogMissing, "the default AccessCatalog doesn't exist"
	if ac != nil {
		reason, msg = "CatalogValidationFailed", fmt.Sprintf("grant %q is not in the AccessCatalog", ar.Spec.Grant)
	}
	switch ar.Status.Phase {
	case "":
		if len(ar.Status.Approvals) > 0 {
			if err := r.revokeAll(ctx, ar); err != nil {
				return ctrl.Result{}, err
			}
			return r.setPhase(ctx, ar, v1alpha1.PhaseDenied, metav1.ConditionFalse, reason, msg)
		}
		return r.reconcileNewWithoutOwner(ctx, ar, ac, reason, msg)
	case v1alpha1.PhasePending:
		if len(ar.Status.Approvals) > 0 {
			if err := r.revokeAll(ctx, ar); err != nil {
				return ctrl.Result{}, err
			}
			return r.setPhase(ctx, ar, v1alpha1.PhaseDenied, metav1.ConditionFalse, reason, msg)
		}
		return r.reconcilePendingWithoutOwner(ctx, ar)
	case v1alpha1.PhaseApproved:
		if err := r.revokeAll(ctx, ar); err != nil {
			return ctrl.Result{}, err
		}
		return r.setPhase(ctx, ar, v1alpha1.PhaseDenied, metav1.ConditionFalse, reason, msg)
	default:
		if err := r.revokeAll(ctx, ar); err != nil {
			return ctrl.Result{}, err
		}
		if ar.Status.Phase == v1alpha1.PhaseDenied || ar.Status.Phase == v1alpha1.PhaseRevoked {
			return r.ensureDecisionCondition(ctx, ar)
		}
		return ctrl.Result{}, nil
	}
}

func (r *AccessRequestReconciler) reconcileNewWithoutOwner(ctx context.Context, ar *v1alpha1.AccessRequest, ac *v1alpha1.AccessCatalog, reason, msg string) (ctrl.Result, error) {
	if ar.Spec.Released {
		return r.setPhase(ctx, ar, v1alpha1.PhaseReleased, metav1.ConditionFalse, "Released", "request was released before approval")
	}
	now := r.now()
	deadline := r.pendingDeadline(ar)
	if !now.Before(deadline) {
		return r.setApprovalTimedOut(ctx, ar)
	}
	if ac != nil {
		return r.setPhase(ctx, ar, v1alpha1.PhaseDenied, metav1.ConditionFalse, reason, msg)
	}
	return ctrl.Result{RequeueAfter: deadline.Sub(now)}, nil
}

func (r *AccessRequestReconciler) reconcilePendingWithoutOwner(ctx context.Context, ar *v1alpha1.AccessRequest) (ctrl.Result, error) {
	if err := r.cleanupOrphansAll(ctx, client.ObjectKeyFromObject(ar), ar.UID); err != nil {
		return ctrl.Result{}, err
	}
	if ar.Spec.Released {
		return r.setPhase(ctx, ar, v1alpha1.PhaseReleased, metav1.ConditionFalse, "Released", "released by requester")
	}
	now := r.now()
	deadline := r.pendingDeadline(ar)
	if !now.Before(deadline) {
		return r.setApprovalTimedOut(ctx, ar)
	}
	return ctrl.Result{RequeueAfter: deadline.Sub(now)}, nil
}

func (r *AccessRequestReconciler) reconcileNew(ctx context.Context, ar *v1alpha1.AccessRequest, ac *v1alpha1.AccessCatalog, grant v1alpha1.CatalogGrant, p provider.Provider) (ctrl.Result, error) {
	if ar.Spec.Released {
		return r.setPhase(ctx, ar, v1alpha1.PhaseReleased, metav1.ConditionFalse, "Released", "request was released before approval")
	}

	if uidOK, uidMsg, err := r.checkRequesterUID(ctx, ar); err != nil {
		return ctrl.Result{}, err
	} else if !uidOK {
		return r.setPhase(ctx, ar, v1alpha1.PhaseDenied, metav1.ConditionFalse, ReasonRequesterChanged, uidMsg)
	}

	acceptance, _, effectiveGrant, rejectMsg, err := r.checkGrantAccepted(ctx, ac, grant)
	if err != nil {
		return ctrl.Result{}, err
	}
	if acceptance == grantRejected {
		return r.setPhase(ctx, ar, v1alpha1.PhaseDenied, metav1.ConditionFalse, ReasonGrantNotAccepted, rejectMsg)
	}

	now := r.now()
	deadline := r.pendingDeadline(ar)
	if !now.Before(deadline) {
		return r.setApprovalTimedOut(ctx, ar)
	}

	if p != nil && acceptance == grantAccepted {
		if err := p.Validate(ctx, ar, effectiveGrant); err != nil {
			if !errors.Is(err, provider.ErrRejected) {
				return ctrl.Result{}, err
			}
			msg := providerValidationMessage(p.Name(), err)
			log.FromContext(ctx).Info("denying request that failed provider validation", "provider", p.Name(), "reason", msg)
			return r.setPhase(ctx, ar, v1alpha1.PhaseDenied, metav1.ConditionFalse, "ProviderValidationFailed", msg)
		}
	}

	if len(ar.Status.Approvals) > 0 {
		return r.reconcilePending(ctx, ar, ac, grant, p)
	}

	if _, err := r.setPhase(ctx, ar, v1alpha1.PhasePending, metav1.ConditionFalse, "PendingApproval", "waiting for approval"); err != nil {
		return ctrl.Result{}, err
	}
	requeue := deadline.Sub(now)
	if acceptance == grantAwaitingValidation && providerValidationRetry < requeue {
		requeue = providerValidationRetry
	}
	return ctrl.Result{RequeueAfter: requeue}, nil
}

func (r *AccessRequestReconciler) reconcilePending(ctx context.Context, ar *v1alpha1.AccessRequest, ac *v1alpha1.AccessCatalog, grant v1alpha1.CatalogGrant, p provider.Provider) (ctrl.Result, error) {
	// Clean up any stale grant from a deleted request that reused this name.
	if err := r.cleanupOrphansAll(ctx, client.ObjectKeyFromObject(ar), ar.UID); err != nil {
		return ctrl.Result{}, err
	}

	if ar.Spec.Released {
		return r.setPhase(ctx, ar, v1alpha1.PhaseReleased, metav1.ConditionFalse, "Released", "released by requester")
	}

	if uidOK, uidMsg, err := r.checkRequesterUID(ctx, ar); err != nil {
		return ctrl.Result{}, err
	} else if !uidOK {
		return r.setPhase(ctx, ar, v1alpha1.PhaseDenied, metav1.ConditionFalse, ReasonRequesterChanged, uidMsg)
	}

	acceptance, ap, effectiveGrant, rejectMsg, err := r.checkGrantAccepted(ctx, ac, grant)
	if err != nil {
		return ctrl.Result{}, err
	}
	if acceptance == grantRejected {
		return r.setPhase(ctx, ar, v1alpha1.PhaseDenied, metav1.ConditionFalse, ReasonGrantNotAccepted, rejectMsg)
	}

	now := r.now()
	deadline := r.pendingDeadline(ar)
	if !now.Before(deadline) {
		return r.setApprovalTimedOut(ctx, ar)
	}

	requeue := deadline.Sub(now)
	if acceptance == grantAwaitingValidation {
		return ctrl.Result{RequeueAfter: min(providerValidationRetry, requeue)}, nil
	}

	if p != nil {
		if err := p.Validate(ctx, ar, effectiveGrant); err != nil {
			if !errors.Is(err, provider.ErrRejected) {
				return ctrl.Result{}, err
			}
			msg := providerValidationMessage(p.Name(), err)
			log.FromContext(ctx).Info("denying pending request that failed provider validation", "provider", p.Name(), "reason", msg)
			return r.setPhase(ctx, ar, v1alpha1.PhaseDenied, metav1.ConditionFalse, "ProviderValidationFailed", msg)
		}
	}

	if len(ar.Status.Approvals) == 0 {
		auto := r.autoApproval(ctx, ac, ap, grant, ar, p)
		if auto == nil {
			return ctrl.Result{RequeueAfter: requeue}, nil
		}
		// Record the automatic approval on its own, as an approver would, so
		// the admission policy checks it; the checks below then approve.
		ar.Status.Approvals = append(ar.Status.Approvals, *auto)
		if err := r.Status().Update(ctx, ar); err != nil {
			if apierrors.IsForbidden(err) || apierrors.IsInvalid(err) {
				// Fail closed to human approval rather than retrying a write
				// the API server refuses.
				log.FromContext(ctx).Error(err, "the API server refused the automatic approval; waiting for a human approver")
				return ctrl.Result{RequeueAfter: requeue}, nil
			}
			return ctrl.Result{}, err
		}
		log.FromContext(ctx).Info("recorded automatic approval", "grant", ar.Spec.Grant, "subject", ar.Spec.Subject.Entry, "reason", auto.Reason)
	}

	if _, err := catalog.ValidateRequest(ar.Spec, ac, ap); err != nil {
		log.FromContext(ctx).Info("denying pending request that failed AccessCatalog validation", "reason", redact.Policy("AccessCatalog validation", "", err))
		return r.setPhase(ctx, ar, v1alpha1.PhaseDenied, metav1.ConditionFalse, "CatalogValidationFailed", redact.Policy("AccessCatalog validation", "", err))
	}

	validCount, reason, msg, err := r.validateApprovals(ctx, ac, ar, true)
	if err != nil {
		return ctrl.Result{}, err
	}
	if reason != "" {
		log.FromContext(ctx).Info("denying request with invalid approval", "reason", reason, "detail", msg)
		return r.setPhase(ctx, ar, v1alpha1.PhaseDenied, metav1.ConditionFalse, reason, msg)
	}
	if approvalsSatisfied(validCount) {
		// Recheck the pending deadline right before Pending -> Approved so slow
		// validation calls cannot carry an approval past the deadline.
		now = r.now()
		if !now.Before(deadline) {
			return r.setApprovalTimedOut(ctx, ar)
		}
		approvedAt := metav1.NewTime(now.UTC().Truncate(time.Second))
		ar.Status.ApprovedAt = &approvedAt
		return r.setPhase(ctx, ar, v1alpha1.PhaseApproved, metav1.ConditionFalse, "Approved", "approval requirements satisfied")
	}
	return ctrl.Result{RequeueAfter: requeue}, nil
}

// checkLiveIdentitySource verifies directly against the API server that an
// external approval's IdentitySource still exists, is not terminating, and is
// still bound to recordedBy, independent of the AccessCatalog status mirror.
func (r *AccessRequestReconciler) checkLiveIdentitySource(ctx context.Context, source, recordedBy string) (bool, string, error) {
	if source == catalog.KubernetesSource {
		return true, "", nil
	}
	var isrc v1alpha1.IdentitySource
	err := r.reader().Get(ctx, types.NamespacedName{Name: source}, &isrc)
	if apierrors.IsNotFound(err) {
		return false, fmt.Sprintf("IdentitySource %q does not exist", source), nil
	}
	if err != nil {
		return false, "", err
	}
	if !isrc.DeletionTimestamp.IsZero() {
		return false, fmt.Sprintf("IdentitySource %q is terminating", source), nil
	}
	if isrc.Spec.ServiceAccount.Namespace == "" || isrc.Spec.ServiceAccount.Name == "" {
		return false, fmt.Sprintf("IdentitySource %q has no ServiceAccount configured", source), nil
	}
	wantUser := catalog.ServiceAccountUsername(isrc.Spec.ServiceAccount)
	if recordedBy != wantUser {
		return false, fmt.Sprintf("IdentitySource %q is bound to %q, not %q", source, wantUser, recordedBy), nil
	}
	return true, "", nil
}

// validateApprovals checks every recorded approval against ac and the live
// IdentitySource for external approvals. It returns the number of valid
// approvals or the condition reason and message of the first invalid one.
func (r *AccessRequestReconciler) validateApprovals(
	ctx context.Context,
	ac *v1alpha1.AccessCatalog,
	ar *v1alpha1.AccessRequest,
	checkPendingDeadline bool,
) (int, string, string, error) {
	seen := make(map[string]struct{}, len(ar.Status.Approvals))
	deadline := r.pendingDeadline(ar)
	for _, ap := range ar.Status.Approvals {
		if strings.TrimSpace(ap.By) == "" {
			return 0, "MissingApprover", "recorded approval is missing by", nil
		}
		if _, dup := seen[ap.By]; dup {
			return 0, ReasonApproverNotListed, fmt.Sprintf("duplicate approval by %q", ap.By), nil
		}
		seen[ap.By] = struct{}{}
		if checkPendingDeadline && (ap.At.IsZero() || !ap.At.Time.Before(deadline)) {
			return 0, "ApprovalTimedOut", fmt.Sprintf("approval by %q was recorded after the pending deadline", ap.By), nil
		}
		if catalog.IsAutoApproval(ap) {
			autoOK, autoMsg, err := r.checkAutoApproval(ctx, ac, ar, ap)
			if err != nil {
				return 0, "", "", err
			}
			if !autoOK {
				return 0, ReasonAutoApprovalInvalid, autoMsg, nil
			}
			continue
		}
		if ap.Reason != "" || ap.Automatic != nil {
			return 0, ReasonApproverNotListed, fmt.Sprintf("approval by %q sets automatic approval fields", ap.By), nil
		}
		if catalog.IsSubjectApproval(ac, ar.Spec.Grant, ap) {
			return 0, ReasonSubjectApprovalForbidden, "subjects for this grant cannot approve requests", nil
		}
		if !catalog.IsApprover(ac, ar.Spec.Grant, ar.Spec.Subject.Entry, ap) {
			return 0, ReasonApproverNotListed, fmt.Sprintf("approval by %q is not an approver in the AccessCatalog", ap.By), nil
		}
		if source, _, ok := catalog.ParseApprovedBy(ap.By); ok && source != catalog.KubernetesSource {
			liveOK, liveMsg, err := r.checkLiveIdentitySource(ctx, source, ap.RecordedBy)
			if err != nil {
				return 0, "", "", err
			}
			if !liveOK {
				return 0, ReasonApproverNotListed, liveMsg, nil
			}
		}
	}
	return len(seen), "", "", nil
}

// approvalsSatisfied reports whether validCount satisfies the request's
// approval requirement (currently one valid approval).
func approvalsSatisfied(validCount int) bool {
	return validCount >= 1
}

func (r *AccessRequestReconciler) pendingDeadline(ar *v1alpha1.AccessRequest) time.Time {
	return ar.CreationTimestamp.Add(r.pendingTimeout())
}

func (r *AccessRequestReconciler) setApprovalTimedOut(ctx context.Context, ar *v1alpha1.AccessRequest) (ctrl.Result, error) {
	return r.setPhase(ctx, ar, v1alpha1.PhaseExpired, metav1.ConditionFalse, "ApprovalTimedOut",
		fmt.Sprintf("request was not approved within %s", r.pendingTimeout()))
}

func (r *AccessRequestReconciler) reconcileApproved(
	ctx context.Context,
	ar *v1alpha1.AccessRequest,
	ac *v1alpha1.AccessCatalog,
	p provider.Provider,
) (ctrl.Result, error) {
	logger := log.FromContext(ctx)

	if ar.Spec.Released {
		if err := r.rollbackRevoke(ctx, p, ar); err != nil {
			return ctrl.Result{}, err
		}
		return r.rollbackSetPhase(ctx, ar, v1alpha1.PhaseReleased, metav1.ConditionFalse, "Released", "released by requester")
	}

	// The pending deadline is an approval deadline. Trust the controller-owned
	// status.approvedAt recorded on Pending -> Approved so on-time approvals
	// keep retrying provisioning past the deadline. Without status.approvedAt,
	// fall back to checking the current clock so preset retry markers cannot
	// bypass the deadline.
	deadline := r.pendingDeadline(ar)
	approvedOnTime := false
	if ar.Status.ApprovedAt != nil && !ar.Status.ApprovedAt.IsZero() {
		approvedOnTime = ar.Status.ApprovedAt.Time.Before(deadline)
	} else {
		approvedOnTime = r.now().Before(deadline)
	}
	if !approvedOnTime {
		if ar.Status.Provider != "" || ar.Status.GrantRef != "" {
			if err := r.rollbackRevoke(ctx, p, ar); err != nil {
				return ctrl.Result{}, err
			}
		}
		return r.rollbackSetPhase(ctx, ar, v1alpha1.PhaseExpired, metav1.ConditionFalse, "ApprovalTimedOut",
			fmt.Sprintf("request was not approved within %s", r.pendingTimeout()))
	}

	// Enforce any tightened catalog duration limit on an already-prepared
	// request BEFORE live dependency reads (ServiceAccount, IdentitySource,
	// AccessProvider) and BEFORE awaitingValidation requeues, persisting the
	// shorter expiresAt under its own shortened-lifetime deadline so a
	// subsequent failed or stalled catalog read can never fall back to the
	// older expiry. If recording the tighter deadline fails or stalls, fail
	// closed and revoke on the independent rollback budget.
	grant, found := catalog.FindGrant(ac, ar.Spec.Grant)
	if found && ar.Status.Provider == p.Name() && ar.Status.GrantedAt != nil && ar.Status.ExpiresAt != nil {
		if tightenedLimit, ok := r.approvedCatalogDeadline(ar, grant); ok && ar.Status.ExpiresAt.After(tightenedLimit) {
			r.recordTighterExpiry(ar.UID, tightenedLimit)
			expiresAt := metav1.NewTime(tightenedLimit)
			ar.Status.ExpiresAt = &expiresAt
			tightCtx, tightCancel, alive := r.activeGrantContext(ctx, tightenedLimit)
			if !alive {
				return r.revokeAndTerminate(ctx, ar, p, v1alpha1.PhaseExpired, "Expired", "grant expired before activation")
			}
			defer tightCancel()
			if err := r.Status().Update(tightCtx, ar); err != nil {
				endPhase, endReason, endMsg := v1alpha1.PhaseRevoked, ReasonCatalogChanged, "failed to persist shortened grant expiry"
				if !r.now().Before(tightenedLimit) {
					endPhase, endReason, endMsg = v1alpha1.PhaseExpired, "Expired", "grant expired before activation"
				}
				return r.revokeAndTerminate(ctx, ar, p, endPhase, endReason, endMsg)
			}
			ctx = tightCtx
		}
	}

	if uidOK, uidMsg, err := r.checkRequesterUID(ctx, ar); err != nil {
		return r.retryBeforeExpiry(ctx, ar, p, err, activeGrantRetryInterval, "check requester ServiceAccount UID failed; retrying before expiry")
	} else if !uidOK {
		return r.revokeAndTerminate(ctx, ar, p, v1alpha1.PhaseDenied, ReasonRequesterChanged, uidMsg)
	}

	if len(ar.Status.Approvals) == 0 {
		return r.revokeAndTerminate(ctx, ar, p, v1alpha1.PhaseDenied, "MissingApprover", "approved request has no recorded approvals")
	}

	if !found {
		msg := fmt.Sprintf("grant %q is not in the AccessCatalog", ar.Spec.Grant)
		logger.Info("denying approved request that failed AccessCatalog validation", "reason", msg)
		return r.revokeAndTerminate(ctx, ar, p, v1alpha1.PhaseDenied, "CatalogValidationFailed", msg)
	}

	if grant.Provider != p.Name() {
		msg := fmt.Sprintf("grant %q is now fulfilled by provider %q", grant.Name, grant.Provider)
		logger.Info("denying approved request whose grant moved to another provider",
			"recordedProvider", p.Name(), "catalogProvider", grant.Provider)
		return r.revokeAndTerminate(ctx, ar, p, v1alpha1.PhaseDenied, ReasonCatalogChanged, msg)
	}

	acceptance, ap, _, rejectMsg, err := r.checkGrantAccepted(ctx, ac, grant)
	if err != nil {
		return r.retryBeforeExpiry(ctx, ar, p, err, activeGrantRetryInterval, "check AccessProvider acceptance failed; retrying before expiry")
	}
	if acceptance == grantAwaitingValidation {
		if ar.Status.ExpiresAt != nil {
			return r.retryBeforeExpiry(ctx, ar, p, nil, providerValidationRetry, "")
		}
		return ctrl.Result{RequeueAfter: providerValidationRetry}, nil
	}
	if acceptance == grantRejected {
		return r.revokeAndTerminate(ctx, ar, p, v1alpha1.PhaseDenied, ReasonGrantNotAccepted, rejectMsg)
	}

	validated, err := catalog.ValidateRequest(ar.Spec, ac, ap)
	if err != nil {
		logger.Info("denying approved request that failed AccessCatalog validation", "reason", redact.Policy("AccessCatalog validation", "", err))
		return r.revokeAndTerminate(ctx, ar, p, v1alpha1.PhaseDenied, "CatalogValidationFailed", redact.Policy("AccessCatalog validation", "", err))
	}

	validCount, reason, msg, err := r.validateApprovals(ctx, ac, ar, true)
	if err != nil {
		return r.retryBeforeExpiry(ctx, ar, p, err, activeGrantRetryInterval, "validate approvals failed; retrying before expiry")
	}
	if reason != "" {
		logger.Info("denying approved request with invalid approval", "reason", reason, "detail", msg)
		return r.revokeAndTerminate(ctx, ar, p, v1alpha1.PhaseDenied, reason, msg)
	}
	if !approvalsSatisfied(validCount) {
		return r.revokeAndTerminate(ctx, ar, p, v1alpha1.PhaseDenied, "MissingApprover", "approval requirements are not satisfied")
	}

	if err := p.Validate(ctx, ar, validated.Grant); err != nil {
		if !errors.Is(err, provider.ErrRejected) {
			return r.retryBeforeExpiry(ctx, ar, p, err, activeGrantRetryInterval, "provider validation failed; retrying before expiry")
		}
		msg := providerValidationMessage(p.Name(), err)
		logger.Info("denying approved request that failed provider validation", "provider", p.Name(), "reason", msg)
		return r.revokeAndTerminate(ctx, ar, p, v1alpha1.PhaseDenied, "ProviderValidationFailed", msg)
	}

	// Clean up any stale grant from a deleted request that reused this name,
	// even if the controller never saw this request in Pending.
	if err := r.cleanupOrphansAll(ctx, client.ObjectKeyFromObject(ar), ar.UID); err != nil {
		return r.retryBeforeExpiry(ctx, ar, p, err, activeGrantRetryInterval, "pre-grant orphan cleanup failed; retrying before expiry")
	}

	var wantCred *v1alpha1.CredentialRef
	if cp, ok := p.(provider.CredentialProvider); ok {
		wantCred = cp.CredentialRef(ar, validated.Grant)
		if wantCred != nil && wantCred.SecretRef.Namespace != ar.Spec.Requester.Namespace {
			msg := fmt.Sprintf("provider %q returned credential Secret in namespace %q, outside requester namespace %q",
				p.Name(), wantCred.SecretRef.Namespace, ar.Spec.Requester.Namespace)
			logger.Info("denying approved request with cross-namespace credential ref", "provider", p.Name(), "reason", msg)
			return r.revokeAndTerminate(ctx, ar, p, v1alpha1.PhaseDenied, "ProviderValidationFailed", msg)
		}
	}

	// Step 1 of two-step grant: persist grantRef, credential, grantedAt, and
	// expiresAt via optimistic concurrency before provisioning so a crash or
	// concurrent release/revoke always knows which grant to revoke. The
	// controller computes all fields itself; whatever else is in status doesn't
	// count. Derive the grant-lifetime workCtx BEFORE writing status so a
	// shortened expiry caps the status write too and triggers immediate
	// independent revocation if the response stalls past expiry.
	changed := r.prepareGrant(ar, p, validated, wantCred)
	workCtx, workCancel, ok := r.activeGrantContext(ctx, ar.Status.ExpiresAt.Time)
	if !ok {
		return r.revokeAndTerminate(ctx, ar, p, v1alpha1.PhaseExpired, "Expired", "grant expired before activation")
	}
	defer workCancel()

	if changed {
		if err := r.Status().Update(workCtx, ar); err != nil {
			return r.retryBeforeExpiry(ctx, ar, p, err, activeGrantRetryInterval, "persist prepared grant status failed; retrying before expiry")
		}
	}

	if ar.Status.Provider != validated.Grant.Provider {
		msg := fmt.Sprintf("grant %q is now fulfilled by provider %q", validated.Grant.Name, validated.Grant.Provider)
		return r.revokeAndTerminate(ctx, ar, p, v1alpha1.PhaseDenied, ReasonCatalogChanged, msg)
	}

	// Recheck live uncached request state right before provisioning so a
	// concurrent revocation, release, or deletion observed after step 1 does
	// not publish a new binding or credential.
	var live v1alpha1.AccessRequest
	if err := r.reader().Get(workCtx, client.ObjectKeyFromObject(ar), &live); err != nil {
		if apierrors.IsNotFound(err) {
			return ctrl.Result{}, r.rollbackRevoke(ctx, p, ar)
		}
		return r.retryBeforeExpiry(ctx, ar, p, err, activeGrantRetryInterval, "recheck live AccessRequest before grant failed; retrying before expiry")
	}
	if live.UID != ar.UID || !live.DeletionTimestamp.IsZero() || live.Spec.Released || live.Status.Phase != v1alpha1.PhaseApproved {
		if revErr := r.rollbackRevoke(ctx, p, ar); revErr != nil {
			return ctrl.Result{}, revErr
		}
		return ctrl.Result{}, nil
	}
	if live.ResourceVersion != ar.ResourceVersion {
		return r.retryBeforeExpiry(ctx, ar, p, nil, 50*time.Millisecond, "")
	}
	if slices.ContainsFunc(live.Status.Approvals, catalog.IsAutoApproval) {
		currentCatalog, err := r.readCatalog(workCtx)
		if err != nil {
			return r.retryBeforeExpiry(ctx, ar, p, err, activeGrantRetryInterval, "recheck catalog before automatic grant failed")
		}
		currentProvider, err := r.readAccessProvider(workCtx, grant.Provider)
		if err != nil {
			return r.retryBeforeExpiry(ctx, ar, p, err, activeGrantRetryInterval, "recheck provider before automatic grant failed")
		}
		if currentCatalog == nil || currentCatalog.UID != ac.UID || currentCatalog.Generation != ac.Generation ||
			currentProvider == nil || currentProvider.UID != ap.UID || currentProvider.Generation != ap.Generation {
			return r.retryBeforeExpiry(ctx, ar, p, nil, 50*time.Millisecond, "")
		}
	}

	// Step 2 of two-step grant: provision (or stage, for CredentialPublisher)
	// access via the provider.
	gctx := r.grantContext(ar, validated, ac)
	if err := p.Grant(workCtx, gctx); err != nil {
		if errors.Is(err, provider.ErrPermanent) {
			return r.revokeAndTerminate(ctx, ar, p, v1alpha1.PhaseDenied, "GrantFailed", redact.Message("grant", p.Name(), err))
		}
		return r.retryBeforeExpiry(ctx, ar, p, err, activeGrantRetryInterval, "provider grant failed; retrying before expiry")
	}

	pub, isPub := credentialPublisherFor(p, ar)
	ar.Status.Phase = v1alpha1.PhaseGranted
	setGrantedCondition(ar, metav1.ConditionTrue, "Granted", fmt.Sprintf("grant %s active until %s", ar.Status.GrantRef, ar.Status.ExpiresAt.UTC().Format(time.RFC3339)))
	if isPub {
		setCredentialPublishedCondition(ar, metav1.ConditionFalse, "PendingPublication", "credential staged; awaiting live verification and publication")
	}
	if err := r.Status().Update(workCtx, ar); err != nil {
		// Roll back the just-provisioned or staged grant on any lost activation
		// (for example a concurrent revoke/release conflict, deletion, or
		// cancellation) using an independent rollback context so no binding or
		// credential stays live without a Granted status.
		if revErr := r.rollbackRevoke(ctx, p, ar); revErr != nil {
			return ctrl.Result{}, errors.Join(err, revErr)
		}
		if apierrors.IsNotFound(err) {
			return ctrl.Result{}, nil
		}
		return r.retryBeforeExpiry(ctx, ar, p, err, activeGrantRetryInterval, "persist Granted status failed; retrying before expiry")
	}

	// Step 3 (for two-phase credential providers): re-authorize all live
	// uncached inputs, publish read access bound to the validated catalog
	// generation and config hash, immediately re-verify all live inputs
	// (publish-then-verify), and mark CredentialPublished=True.
	if isPub {
		return r.publishAndVerifyCredential(workCtx, ar, p, pub)
	}

	return requeueBefore(ar.Status.ExpiresAt.Time, r.now(), 0), nil
}

// prepareGrant fills in the controller-owned grant fields and reports whether
// it changed status. When step 1 already ran, it keeps grantRef and grantedAt
// and only updates credential or shortens expiresAt to what the validated
// duration allows.
func (r *AccessRequestReconciler) prepareGrant(ar *v1alpha1.AccessRequest, p provider.Provider, validated *catalog.ValidatedRequest, cred *v1alpha1.CredentialRef) bool {
	now := r.now().UTC().Truncate(time.Second)
	st := &ar.Status
	if st.Provider != p.Name() || st.GrantedAt == nil || st.GrantRef == "" || st.ExpiresAt == nil {
		grantedAt := metav1.NewTime(now)
		expiresAt := metav1.NewTime(now.Add(validated.Duration).Truncate(time.Second))
		st.Provider = p.Name()
		st.GrantRef = p.NewGrantRef(ar, validated.Grant)
		st.Credential = cred.DeepCopy()
		st.GrantedAt = &grantedAt
		st.ExpiresAt = &expiresAt
		return true
	}
	changed := false
	if !credentialRefEqual(st.Credential, cred) {
		st.Credential = cred.DeepCopy()
		changed = true
	}
	start := st.GrantedAt.Time
	if start.After(now) {
		start = now
	}
	limit := start.Add(validated.Duration).Truncate(time.Second)
	if st.ExpiresAt.After(limit) {
		expiresAt := metav1.NewTime(limit)
		st.ExpiresAt = &expiresAt
		changed = true
	}
	return changed
}

func credentialRefEqual(a, b *v1alpha1.CredentialRef) bool {
	if a == nil || b == nil {
		return a == b
	}
	return *a == *b
}

// reconcileGranted runs after reconcileProvisioned has checked that the grant
// isn't released and hasn't expired. It revokes the grant if the current
// catalog no longer allows it, or completes pending two-phase credential
// publication after fresh live authorization checks.
func (r *AccessRequestReconciler) reconcileGranted(ctx context.Context, ar *v1alpha1.AccessRequest, ac *v1alpha1.AccessCatalog, p provider.Provider) (ctrl.Result, error) {
	if pub, isPub := credentialPublisherFor(p, ar); isPub && !isCredentialPublished(ar) {
		return r.publishAndVerifyCredential(ctx, ar, p, pub)
	}

	authCtx, authCancel, ok := r.steadyStateContext(ctx, ar.Status.ExpiresAt.Time)
	if !ok {
		return r.revokeAndTerminate(ctx, ar, p, v1alpha1.PhaseExpired, "Expired", "grant expired")
	}
	check := r.evaluateGrantedState(authCtx, ar, ac, p)
	authCancel()
	if check.transientErr != nil {
		return r.retryBeforeExpiry(ctx, ar, p, check.transientErr, catalogRetryInterval, "recheck live grant authorization failed; retrying before expiry")
	}
	if check.revokePhase != "" {
		return r.revokeAndTerminate(ctx, ar, p, check.revokePhase, check.revokeReason, check.revokeMsg)
	}

	// Verify the current grant's live provider state and revoke on config drift
	// BEFORE checking awaitingValidation or sweeping unrelated orphans, so
	// neither a lagging AccessProvider.status write nor an orphan-list error in
	// another namespace can keep a drifted credential readable. Bound the
	// steady-state check independently of the revocation budget so a stalled
	// provider read returns promptly and lets queued release/expiry/revoke
	// reconciles run.
	verifyCtx, verifyCancel, ok := r.steadyStateContext(ctx, ar.Status.ExpiresAt.Time)
	if !ok {
		return r.revokeAndTerminate(ctx, ar, p, v1alpha1.PhaseExpired, "Expired", "grant expired")
	}
	active, err := p.IsActive(verifyCtx, r.grantContext(ar, check.validated, ac))
	verifyCancel()
	if errors.Is(err, provider.ErrGrantChanged) {
		return r.revokeCatalogChanged(ctx, ar, p, err)
	}
	if err != nil {
		return r.retryBeforeExpiry(ctx, ar, p, err, activeGrantRetryInterval, "provider active check failed; retrying before expiry")
	}
	if !active {
		return r.rollbackSetPhase(ctx, ar, v1alpha1.PhaseExpired, metav1.ConditionFalse, "GrantRevokedExternally", "grant is no longer active")
	}

	if check.awaitingValidation {
		return r.retryBeforeExpiry(ctx, ar, p, nil, providerValidationRetry, "")
	}

	sweepCtx, sweepCancel, ok := r.steadyStateContext(ctx, ar.Status.ExpiresAt.Time)
	if !ok {
		return r.revokeAndTerminate(ctx, ar, p, v1alpha1.PhaseExpired, "Expired", "grant expired")
	}
	err = r.cleanupOrphansAll(sweepCtx, client.ObjectKeyFromObject(ar), ar.UID)
	sweepCancel()
	if err != nil {
		return r.retryBeforeExpiry(ctx, ar, p, err, activeGrantRetryInterval, "orphan cleanup failed; retrying before expiry")
	}

	return requeueBefore(ar.Status.ExpiresAt.Time, r.now(), 0), nil
}

type liveGrantCheck struct {
	live               *v1alpha1.AccessRequest
	ac                 *v1alpha1.AccessCatalog
	validated          *catalog.ValidatedRequest
	deleted            bool
	phaseChanged       bool
	awaitingValidation bool
	transientErr       error
	revokePhase        v1alpha1.Phase
	revokeReason       string
	revokeMsg          string
}

func (c liveGrantCheck) ok() bool {
	return !c.deleted && !c.phaseChanged && !c.awaitingValidation && c.transientErr == nil && c.revokePhase == "" && c.live != nil && c.ac != nil && c.validated != nil
}

// LiveGrantVerification is the outcome of a fresh uncached live authorization
// check for an active Granted AccessRequest. Secondary controllers (such as
// controller-mode providers) call VerifyLiveGrant so they enforce the exact
// same live requester UID, subject, approver, IdentitySource, AccessProvider
// acceptance, catalog, provider validation, and expiry checks as
// AccessRequestReconciler before dispatching privileged operations.
type LiveGrantVerification struct {
	Request            *v1alpha1.AccessRequest
	Catalog            *v1alpha1.AccessCatalog
	Grant              v1alpha1.CatalogGrant
	AwaitingValidation bool
	Revoked            bool
	RevokeReason       string
	RevokeMessage      string
}

// VerifyLiveGrant runs a fresh uncached live authorization check for the
// AccessRequest identified by key and uid against p. It returns a non-nil
// error only for transient API failures. Callers must not dispatch privileged
// operations unless error == nil && !Revoked && !AwaitingValidation.
func (r *AccessRequestReconciler) VerifyLiveGrant(
	ctx context.Context,
	key client.ObjectKey,
	uid types.UID,
	p provider.Provider,
) (LiveGrantVerification, error) {
	if uid == "" {
		return LiveGrantVerification{
			Revoked:       true,
			RevokeReason:  "AccessRequestUIDMissing",
			RevokeMessage: "authorizing AccessRequest UID is empty",
		}, nil
	}
	stub := &v1alpha1.AccessRequest{
		ObjectMeta: metav1.ObjectMeta{
			Namespace: key.Namespace,
			Name:      key.Name,
			UID:       uid,
		},
	}
	check := r.evaluateLiveGrant(ctx, stub, p)
	if check.transientErr != nil {
		return LiveGrantVerification{}, check.transientErr
	}
	if check.deleted {
		return LiveGrantVerification{
			Revoked:       true,
			RevokeReason:  "AccessRequestDeleted",
			RevokeMessage: "authorizing AccessRequest no longer exists or was replaced",
		}, nil
	}
	if check.phaseChanged {
		phase := ""
		if check.live != nil {
			phase = string(check.live.Status.Phase)
		}
		return LiveGrantVerification{
			Request:       check.live,
			Revoked:       true,
			RevokeReason:  "NotGranted",
			RevokeMessage: fmt.Sprintf("authorizing AccessRequest is in phase %q", phase),
		}, nil
	}
	if check.revokePhase != "" {
		return LiveGrantVerification{
			Request:       check.live,
			Catalog:       check.ac,
			Revoked:       true,
			RevokeReason:  check.revokeReason,
			RevokeMessage: check.revokeMsg,
		}, nil
	}
	if check.awaitingValidation {
		return LiveGrantVerification{
			Request:            check.live,
			Catalog:            check.ac,
			AwaitingValidation: true,
			RevokeReason:       ReasonGrantNotAccepted,
			RevokeMessage:      "AccessProvider has not yet validated the current AccessCatalog generation",
		}, nil
	}
	if !check.ok() {
		return LiveGrantVerification{
			Revoked:       true,
			RevokeReason:  "NotAuthorized",
			RevokeMessage: "live grant verification did not succeed",
		}, nil
	}
	return LiveGrantVerification{
		Request: check.live,
		Catalog: check.ac,
		Grant:   check.validated.Grant,
	}, nil
}

// evaluateLiveGrant rereads both the AccessRequest and AccessCatalog uncached
// and runs the full live authorization check against requester ServiceAccount
// UID, subjects, approvals/IdentitySources, AccessProvider acceptance, provider
// validation, maxDuration, and credentialRef.
func (r *AccessRequestReconciler) evaluateLiveGrant(ctx context.Context, ar *v1alpha1.AccessRequest, p provider.Provider) liveGrantCheck {
	var live v1alpha1.AccessRequest
	if err := r.reader().Get(ctx, client.ObjectKeyFromObject(ar), &live); err != nil {
		if apierrors.IsNotFound(err) {
			return liveGrantCheck{deleted: true}
		}
		return liveGrantCheck{transientErr: err}
	}
	if live.UID != ar.UID || !live.DeletionTimestamp.IsZero() {
		return liveGrantCheck{deleted: true}
	}
	if live.Status.Phase != v1alpha1.PhaseGranted {
		return liveGrantCheck{live: &live, phaseChanged: true}
	}
	if live.Spec.Released {
		return liveGrantCheck{
			live:         &live,
			revokePhase:  v1alpha1.PhaseReleased,
			revokeReason: "Released",
			revokeMsg:    "released by requester",
		}
	}
	if live.Status.ExpiresAt == nil || !r.now().Before(live.Status.ExpiresAt.Time) {
		return liveGrantCheck{
			live:         &live,
			revokePhase:  v1alpha1.PhaseExpired,
			revokeReason: "Expired",
			revokeMsg:    "grant expired",
		}
	}
	if m, ok := r.checkExpiry(&live, catalog.MaxDuration); !ok {
		return liveGrantCheck{
			live:         &live,
			revokePhase:  v1alpha1.PhaseRevoked,
			revokeReason: ReasonMaxDurationExceeded,
			revokeMsg:    m,
		}
	}
	if live.Status.Provider != p.Name() {
		return liveGrantCheck{
			live:         &live,
			revokePhase:  v1alpha1.PhaseRevoked,
			revokeReason: ReasonCatalogChanged,
			revokeMsg:    fmt.Sprintf("status.provider %q does not match provider %q", live.Status.Provider, p.Name()),
		}
	}

	ac, err := r.readCatalog(ctx)
	if err != nil {
		return liveGrantCheck{live: &live, transientErr: err}
	}
	if ac == nil {
		return liveGrantCheck{
			live:         &live,
			revokePhase:  v1alpha1.PhaseRevoked,
			revokeReason: ReasonCatalogMissing,
			revokeMsg:    "the default AccessCatalog doesn't exist",
		}
	}

	res := r.evaluateGrantedState(ctx, &live, ac, p)
	res.live = &live
	res.ac = ac
	if res.ok() && !r.now().Before(live.Status.ExpiresAt.Time) {
		return liveGrantCheck{
			live:         &live,
			ac:           ac,
			revokePhase:  v1alpha1.PhaseExpired,
			revokeReason: "Expired",
			revokeMsg:    "grant expired",
		}
	}
	return res
}

// approvedCatalogDeadline computes the tightest enforceable expiry for an
// already-prepared Approved request directly from the current AccessCatalog
// grant, before any live ServiceAccount, IdentitySource, or AccessProvider
// reads run.
func (r *AccessRequestReconciler) approvedCatalogDeadline(ar *v1alpha1.AccessRequest, grant v1alpha1.CatalogGrant) (time.Time, bool) {
	if ar.Status.GrantedAt == nil {
		return time.Time{}, false
	}
	effective := grant.DefaultDuration.Duration
	if ar.Spec.Duration != nil {
		effective = ar.Spec.Duration.Duration
	}
	if grant.MaxDuration.Duration > 0 && (effective <= 0 || effective > grant.MaxDuration.Duration) {
		effective = grant.MaxDuration.Duration
	}
	if effective <= 0 || effective > catalog.MaxDuration {
		effective = catalog.MaxDuration
	}
	now := r.now().UTC().Truncate(time.Second)
	start := ar.Status.GrantedAt.Time
	if start.After(now) {
		start = now
	}
	return start.Add(effective).Truncate(time.Second), true
}

// evaluateGrantedState validates a Granted AccessRequest against ac and live
// uncached ServiceAccount, IdentitySource, AccessProvider, and provider rules.
func (r *AccessRequestReconciler) evaluateGrantedState(
	ctx context.Context,
	ar *v1alpha1.AccessRequest,
	ac *v1alpha1.AccessCatalog,
	p provider.Provider,
) liveGrantCheck {
	// Enforce pure in-memory catalog duration/presence checks BEFORE any live
	// dependency reads (ServiceAccount, IdentitySource, AccessProvider) so a
	// tightened maxDuration or removed/moved grant revokes immediately even if
	// a dependency read is slow or AccessProvider acceptance is lagging.
	if ar.Status.GrantRef == "" {
		return liveGrantCheck{
			revokePhase:  v1alpha1.PhaseExpired,
			revokeReason: "GrantMissing",
			revokeMsg:    "grantRef is empty",
		}
	}
	grant, found := catalog.FindGrant(ac, ar.Spec.Grant)
	if !found {
		return liveGrantCheck{
			revokePhase:  v1alpha1.PhaseRevoked,
			revokeReason: ReasonCatalogChanged,
			revokeMsg:    fmt.Sprintf("grant %q is not in the AccessCatalog", ar.Spec.Grant),
		}
	}
	if grant.Provider != p.Name() {
		return liveGrantCheck{
			revokePhase:  v1alpha1.PhaseRevoked,
			revokeReason: ReasonCatalogChanged,
			revokeMsg:    fmt.Sprintf("grant %q is now fulfilled by provider %q", grant.Name, grant.Provider),
		}
	}
	if grant.MaxDuration.Duration > 0 {
		effective := grant.DefaultDuration.Duration
		if ar.Spec.Duration != nil {
			effective = ar.Spec.Duration.Duration
		}
		if effective > grant.MaxDuration.Duration || effective > catalog.MaxDuration {
			return liveGrantCheck{
				revokePhase:  v1alpha1.PhaseRevoked,
				revokeReason: ReasonCatalogChanged,
				revokeMsg:    fmt.Sprintf("duration %s exceeds maxDuration %s for grant %q", effective, grant.MaxDuration.Duration, grant.Name),
			}
		}
		if msg, ok := r.checkExpiry(ar, grant.MaxDuration.Duration); !ok {
			return liveGrantCheck{
				revokePhase:  v1alpha1.PhaseRevoked,
				revokeReason: ReasonMaxDurationExceeded,
				revokeMsg:    msg,
			}
		}
	}

	if uidOK, uidMsg, err := r.checkRequesterUID(ctx, ar); err != nil {
		return liveGrantCheck{transientErr: err}
	} else if !uidOK {
		return liveGrantCheck{
			revokePhase:  v1alpha1.PhaseRevoked,
			revokeReason: ReasonRequesterChanged,
			revokeMsg:    uidMsg,
		}
	}

	if !catalog.IsSubject(ac, ar.Spec.Grant, ar.Spec.Requester, ar.Spec.Subject) {
		return liveGrantCheck{
			revokePhase:  v1alpha1.PhaseRevoked,
			revokeReason: ReasonSubjectRemoved,
			revokeMsg:    fmt.Sprintf("requester %s/%s is no longer a subject of the AccessCatalog", ar.Spec.Requester.Namespace, ar.Spec.Requester.Name),
		}
	}

	if len(ar.Status.Approvals) == 0 {
		return liveGrantCheck{
			revokePhase:  v1alpha1.PhaseRevoked,
			revokeReason: ReasonApproverRemoved,
			revokeMsg:    "granted request has no recorded approvals",
		}
	}

	validCount, reason, msg, err := r.validateApprovals(ctx, ac, ar, false)
	if err != nil {
		return liveGrantCheck{transientErr: err}
	}
	if reason != "" {
		if reason == ReasonApproverNotListed {
			reason = ReasonApproverRemoved
		}
		return liveGrantCheck{
			revokePhase:  v1alpha1.PhaseRevoked,
			revokeReason: reason,
			revokeMsg:    msg,
		}
	}
	if !approvalsSatisfied(validCount) {
		return liveGrantCheck{
			revokePhase:  v1alpha1.PhaseRevoked,
			revokeReason: ReasonApproverRemoved,
			revokeMsg:    "approval requirements are no longer satisfied",
		}
	}

	acceptance, ap, _, rejectMsg, accErr := r.checkGrantAccepted(ctx, ac, grant)
	if accErr != nil {
		return liveGrantCheck{transientErr: accErr}
	}
	if acceptance == grantRejected {
		return liveGrantCheck{
			revokePhase:  v1alpha1.PhaseRevoked,
			revokeReason: ReasonCatalogChanged,
			revokeMsg:    rejectMsg,
		}
	}
	validated, err := catalog.ValidateRequest(ar.Spec, ac, ap)
	if err != nil {
		return liveGrantCheck{
			revokePhase:  v1alpha1.PhaseRevoked,
			revokeReason: ReasonCatalogChanged,
			revokeMsg:    redact.Policy("AccessCatalog validation", "", err),
		}
	}
	if err := p.Validate(ctx, ar, validated.Grant); err != nil {
		if !errors.Is(err, provider.ErrRejected) {
			return liveGrantCheck{transientErr: err}
		}
		return liveGrantCheck{
			revokePhase:  v1alpha1.PhaseRevoked,
			revokeReason: ReasonCatalogChanged,
			revokeMsg:    providerValidationMessage(p.Name(), err),
		}
	}

	if msg, ok := r.checkExpiry(ar, validated.Grant.MaxDuration.Duration); !ok {
		return liveGrantCheck{
			revokePhase:  v1alpha1.PhaseRevoked,
			revokeReason: ReasonMaxDurationExceeded,
			revokeMsg:    msg,
		}
	}

	if cp, ok := p.(provider.CredentialProvider); ok {
		wantCred := cp.CredentialRef(ar, validated.Grant)
		if !credentialRefEqual(ar.Status.Credential, wantCred) {
			return liveGrantCheck{
				revokePhase:  v1alpha1.PhaseRevoked,
				revokeReason: ReasonCatalogChanged,
				revokeMsg:    "grant credential reference changed",
			}
		}
	}

	return liveGrantCheck{
		validated:          validated,
		awaitingValidation: acceptance == grantAwaitingValidation,
	}
}

var (
	reconcileTimeout         = 30 * time.Second
	steadyStateVerifyTimeout = 5 * time.Second
	publishSequenceTimeout   = 10 * time.Second
	publishRollbackTimeout   = 10 * time.Second
)

// activeGrantContext bounds all non-revocation I/O for a grant with a known
// expiresAt to min(remaining lifetime, outer ctx deadline). Any blocked read
// or provider call unblocks right at expiresAt so revocation can run
// immediately on its independent WithoutCancel budget.
func (r *AccessRequestReconciler) activeGrantContext(ctx context.Context, expiresAt time.Time) (context.Context, context.CancelFunc, bool) {
	remaining := expiresAt.Sub(r.now())
	if remaining <= 0 {
		return nil, nil, false
	}
	workCtx, cancel := context.WithTimeout(ctx, remaining)
	return workCtx, cancel, true
}

func (r *AccessRequestReconciler) steadyStateContext(ctx context.Context, expiresAt time.Time) (context.Context, context.CancelFunc, bool) {
	remaining := expiresAt.Sub(r.now())
	if remaining <= 0 {
		return nil, nil, false
	}
	d := steadyStateVerifyTimeout
	if remaining < d {
		d = remaining
	}
	verifyCtx, cancel := context.WithTimeout(ctx, d)
	return verifyCtx, cancel, true
}

func (r *AccessRequestReconciler) publishSequenceContext(ctx context.Context, expiresAt time.Time) (context.Context, context.CancelFunc, bool) {
	remaining := expiresAt.Sub(r.now())
	if remaining <= 0 {
		return nil, nil, false
	}
	d := publishSequenceTimeout
	if remaining < d {
		d = remaining
	}
	pubCtx, cancel := context.WithTimeout(ctx, d)
	return pubCtx, cancel, true
}

func rollbackContext(ctx context.Context) (context.Context, context.CancelFunc) {
	return context.WithTimeout(context.WithoutCancel(ctx), publishRollbackTimeout)
}

func credentialPublisherFor(p provider.Provider, ar *v1alpha1.AccessRequest) (provider.CredentialPublisher, bool) {
	if ar.Status.Credential == nil {
		return nil, false
	}
	pub, ok := p.(provider.CredentialPublisher)
	return pub, ok
}

func (r *AccessRequestReconciler) rollbackUnpublish(ctx context.Context, p provider.Provider, pub provider.CredentialPublisher, ar *v1alpha1.AccessRequest) error {
	rbCtx, cancel := rollbackContext(ctx)
	unpubErr := pub.Unpublish(rbCtx, ar)
	cancel()
	if unpubErr == nil {
		return nil
	}
	// If withdrawing the RoleBinding fails (for example RBAC delete is denied
	// or stalls), fall back to full Revoke on a fresh bounded rollback budget
	// so the staged Secret payload is removed immediately while continuing to
	// surface and retry the RBAC cleanup error.
	revErr := r.rollbackRevoke(ctx, p, ar)
	return errors.Join(unpubErr, revErr)
}

func (r *AccessRequestReconciler) revokeWithRef(ctx context.Context, p provider.Provider, ar *v1alpha1.AccessRequest, grantRef string) error {
	rbCtx, cancel := rollbackContext(ctx)
	defer cancel()
	return p.Revoke(rbCtx, ar, grantRef)
}

func (r *AccessRequestReconciler) rollbackRevoke(ctx context.Context, p provider.Provider, ar *v1alpha1.AccessRequest) error {
	return r.revokeWithRef(ctx, p, ar, ar.Status.GrantRef)
}

func (r *AccessRequestReconciler) rollbackSetPhase(
	ctx context.Context,
	ar *v1alpha1.AccessRequest,
	phase v1alpha1.Phase,
	status metav1.ConditionStatus,
	reason, msg string,
) (ctrl.Result, error) {
	rbCtx, cancel := rollbackContext(ctx)
	defer cancel()
	return r.setPhase(rbCtx, ar, phase, status, reason, msg)
}

func sameGrantAuthorization(a, b liveGrantCheck) bool {
	return a.ac.UID == b.ac.UID &&
		a.ac.Generation == b.ac.Generation &&
		a.live.Generation == b.live.Generation &&
		a.live.Status.ExpiresAt.Equal(b.live.Status.ExpiresAt) &&
		a.validated.Requester == b.validated.Requester &&
		reflect.DeepEqual(a.validated.Grant, b.validated.Grant)
}

// retryBeforeExpiry handles a transient error while an AccessRequest has a
// live expiry deadline (Status.ExpiresAt != nil or PhaseGranted). Instead of
// returning a bare error — which lets controller-runtime's default priority
// queue escalate exponential backoff past expiresAt — it immediately revokes
// on an independent rollback budget if expiresAt has already passed, or logs
// the error and schedules a RequeueAfter capped at expiresAt.
func (r *AccessRequestReconciler) retryBeforeExpiry(
	ctx context.Context,
	ar *v1alpha1.AccessRequest,
	p provider.Provider,
	err error,
	retryDelay time.Duration,
	msg string,
) (ctrl.Result, error) {
	if ar.Status.ExpiresAt == nil {
		if ar.Status.Phase == v1alpha1.PhaseGranted {
			return r.revokeAndTerminate(ctx, ar, p, v1alpha1.PhaseExpired, "Expired", "grant expired")
		}
		return ctrl.Result{}, err
	}
	if !r.now().Before(ar.Status.ExpiresAt.Time) {
		return r.revokeAndTerminate(ctx, ar, p, v1alpha1.PhaseExpired, "Expired", "grant expired")
	}
	if err != nil {
		log.FromContext(ctx).Error(err, msg, "provider", p.Name())
	}
	return requeueBefore(ar.Status.ExpiresAt.Time, r.now(), retryDelay), nil
}

func (r *AccessRequestReconciler) withdrawUnverifiedAndRequeue(
	ctx context.Context,
	ar *v1alpha1.AccessRequest,
	p provider.Provider,
	pub provider.CredentialPublisher,
	causeErr error,
	retryDelay time.Duration,
) (ctrl.Result, error) {
	if unpubErr := r.rollbackUnpublish(ctx, p, pub, ar); unpubErr != nil {
		return ctrl.Result{}, errors.Join(causeErr, unpubErr)
	}
	return r.retryBeforeExpiry(ctx, ar, p, causeErr, retryDelay, "withdrew unverified binding; retrying before expiry")
}

// publishAndVerifyCredential implements protocol invariant I1 around explicit
// minimal steps:
//  1. Before any unrelated work, withdraw any lingering unverified RoleBinding
//     left by an earlier ambiguous write, cancellation, or crash so failed
//     orphan sweeps or catalog outages can never strand readable access while
//     CredentialPublished=False.
//  2. Complete all unrelated and preparatory I/O BEFORE the final live
//     authorization check: sweep stale orphans, validate live inputs, and run
//     pub.PreparePublish (verify staged Secret, create single-secret Role)
//     without creating any RoleBinding.
//  3. Run a fresh uncached live authorization check (AccessRequest, expiry,
//     AccessCatalog UID+generation, AccessProvider acceptance, IdentitySources,
//     requester ServiceAccount UID, effective grant, and provider Validate)
//     immediately before pub.Publish, with zero intervening I/O.
//  4. Call pub.Publish (RoleBinding Create ONLY). Treat any error not wrapping
//     provider.ErrPreBind as possibly committed and immediately withdraw
//     unverified read access via pub.Unpublish using a dedicated bounded
//     rollback context independent of reconcile cancellation.
//  5. Immediately re-run live uncached authorization and confirm catalog UID,
//     catalog generation, request generation, expiry, requester, and effective
//     grant are unchanged; on any drift or error (including cancellation),
//     revoke fail-closed using a dedicated bounded rollback context.
//  6. Record ConditionCredentialPublished=True; on any failure to persist that
//     status, withdraw read access FIRST on its own dedicated rollback context
//     before any follow-up AccessRequest read or additional revocation.
func (r *AccessRequestReconciler) publishAndVerifyCredential(
	ctx context.Context,
	ar *v1alpha1.AccessRequest,
	p provider.Provider,
	pub provider.CredentialPublisher,
) (ctrl.Result, error) {
	// Step 1: while CredentialPublished!=True, no requester should hold read
	// access yet. Withdraw any lingering unverified RoleBinding BEFORE running
	// unrelated orphan sweeps so a failing orphan sweep or restart recovery
	// never leaves a committed binding readable.
	if unpubErr := r.rollbackUnpublish(ctx, p, pub, ar); unpubErr != nil {
		return ctrl.Result{}, unpubErr
	}

	// Step 2: unrelated orphan cleanup runs before live authorization so it
	// never sits between authorization and RoleBinding creation.
	sweepCtx, sweepCancel, stillActive := r.steadyStateContext(ctx, ar.Status.ExpiresAt.Time)
	if !stillActive {
		return r.revokeAndTerminate(ctx, ar, p, v1alpha1.PhaseExpired, "Expired", "grant expired")
	}
	err := r.cleanupOrphansAll(sweepCtx, client.ObjectKeyFromObject(ar), ar.UID)
	sweepCancel()
	if err != nil {
		return r.retryBeforeExpiry(ctx, ar, p, err, activeGrantRetryInterval, "pre-publish orphan cleanup failed; retrying before expiry")
	}

	// Step 3: preparatory authorization check and Secret/Role preparation.
	// If live authorization is unavailable while PendingPublication, withdraw
	// any unverified RoleBinding and retry.
	prep := r.evaluateLiveGrant(ctx, ar, p)
	if prep.deleted || prep.phaseChanged {
		if revErr := r.rollbackRevoke(ctx, p, ar); revErr != nil {
			return ctrl.Result{}, revErr
		}
		return ctrl.Result{}, nil
	}
	if prep.transientErr != nil {
		log.FromContext(ctx).Error(prep.transientErr, "pre-publish live authorization check failed; withdrawing any unverified binding and retrying", "provider", p.Name())
		return r.withdrawUnverifiedAndRequeue(ctx, ar, p, pub, prep.transientErr, catalogRetryInterval)
	}
	if prep.awaitingValidation {
		return r.withdrawUnverifiedAndRequeue(ctx, ar, p, pub, nil, providerValidationRetry)
	}
	if prep.revokePhase != "" {
		return r.revokeAndTerminate(ctx, prep.live, p, prep.revokePhase, prep.revokeReason, prep.revokeMsg)
	}

	if err := pub.PreparePublish(ctx, r.grantContext(prep.live, prep.validated, prep.ac)); err != nil {
		if errors.Is(err, provider.ErrPermanent) || errors.Is(err, provider.ErrGrantChanged) {
			reason := "PublishFailed"
			if errors.Is(err, provider.ErrGrantChanged) {
				reason = ReasonCatalogChanged
			}
			return r.revokeAndTerminate(ctx, prep.live, p, v1alpha1.PhaseRevoked, reason, redact.Message("prepare credential publish", p.Name(), err))
		}
		if unpubErr := r.rollbackUnpublish(ctx, p, pub, prep.live); unpubErr != nil {
			return ctrl.Result{}, errors.Join(err, unpubErr)
		}
		return r.retryBeforeExpiry(ctx, prep.live, p, err, activeGrantRetryInterval, "prepare credential publish failed; retrying before expiry")
	}

	// Step 4: final live uncached authorization check immediately before
	// RoleBinding creation (zero unrelated or preparatory I/O after this).
	pre := r.evaluateLiveGrant(ctx, prep.live, p)
	if pre.deleted || pre.phaseChanged {
		if revErr := r.rollbackRevoke(ctx, p, prep.live); revErr != nil {
			return ctrl.Result{}, revErr
		}
		return ctrl.Result{}, nil
	}
	if pre.transientErr != nil {
		log.FromContext(ctx).Error(pre.transientErr, "final pre-bind live authorization check failed; withdrawing any unverified binding and retrying", "provider", p.Name())
		return r.withdrawUnverifiedAndRequeue(ctx, prep.live, p, pub, pre.transientErr, catalogRetryInterval)
	}
	if pre.awaitingValidation {
		return r.withdrawUnverifiedAndRequeue(ctx, prep.live, p, pub, nil, providerValidationRetry)
	}
	if pre.revokePhase != "" {
		return r.revokeAndTerminate(ctx, pre.live, p, pre.revokePhase, pre.revokeReason, pre.revokeMsg)
	}
	if !sameGrantAuthorization(prep, pre) {
		return r.revokeAndTerminate(ctx, pre.live, p, v1alpha1.PhaseRevoked, ReasonCatalogChanged,
			"grant authorization or AccessCatalog changed before credential publication")
	}

	// Bound the entire create-through-status publication sequence by a short
	// deadline (capped by remaining grant lifetime) so a stalled bind response,
	// post-bind verification read, or status write cannot leave an unverified
	// RoleBinding readable indefinitely before independent rollback runs.
	pubCtx, pubCancel, stillActive := r.publishSequenceContext(ctx, pre.live.Status.ExpiresAt.Time)
	if !stillActive {
		return r.revokeAndTerminate(ctx, pre.live, p, v1alpha1.PhaseExpired, "Expired", "grant expired")
	}
	defer pubCancel()

	// Step 5: publish read access (RoleBinding Create ONLY).
	if err := pub.Publish(pubCtx, r.grantContext(pre.live, pre.validated, pre.ac)); err != nil {
		if errors.Is(err, provider.ErrPermanent) || errors.Is(err, provider.ErrGrantChanged) {
			reason := "PublishFailed"
			if errors.Is(err, provider.ErrGrantChanged) {
				reason = ReasonCatalogChanged
			}
			return r.revokeAndTerminate(ctx, pre.live, p, v1alpha1.PhaseRevoked, reason, redact.Message("publish credential", p.Name(), err))
		}
		if !errors.Is(err, provider.ErrPreBind) {
			// Ambiguous binding write: Create may have committed before the
			// error or cancellation was returned, so withdraw any unverified
			// binding immediately using a dedicated rollback context (falling
			// back to staged Secret deletion if binding withdrawal fails).
			if unpubErr := r.rollbackUnpublish(ctx, p, pub, pre.live); unpubErr != nil {
				return ctrl.Result{}, errors.Join(err, unpubErr)
			}
		}
		return r.retryBeforeExpiry(ctx, pre.live, p, err, activeGrantRetryInterval, "publish credential read access failed; retrying before expiry")
	}

	// Step 6: post-publish verification immediately confirms catalog UID,
	// catalog generation, request generation, expiry, requester, and effective
	// grant did not change while creating the read binding.
	post := r.evaluateLiveGrant(pubCtx, pre.live, p)
	drift := !post.ok() || !sameGrantAuthorization(pre, post)
	if drift {
		if post.deleted || post.phaseChanged {
			if revErr := r.rollbackRevoke(ctx, p, pre.live); revErr != nil {
				return ctrl.Result{}, revErr
			}
			return ctrl.Result{}, nil
		}
		if post.revokePhase != "" {
			return r.revokeAndTerminate(ctx, post.live, p, post.revokePhase, post.revokeReason, post.revokeMsg)
		}
		if post.transientErr != nil {
			if revErr := r.rollbackRevoke(ctx, p, pre.live); revErr != nil {
				return ctrl.Result{}, errors.Join(post.transientErr, revErr)
			}
			return r.retryBeforeExpiry(ctx, pre.live, p, post.transientErr, activeGrantRetryInterval, "post-publish live verification failed after rollback; retrying before expiry")
		}
		target := pre.live
		if post.live != nil {
			target = post.live
		}
		return r.revokeAndTerminate(ctx, target, p, v1alpha1.PhaseRevoked, ReasonCatalogChanged,
			"grant authorization or AccessCatalog changed during credential publication")
	}

	// Step 7: record CredentialPublished=True; on any failure or cancellation,
	// withdraw read access FIRST on its own dedicated rollback context before
	// attempting any follow-up AccessRequest read or full revocation so a
	// stalled read can never starve withdrawal of the committed RoleBinding.
	// Skip or expiry-cap the optional follow-up AccessRequest GET so a stalled
	// read can never delay full Secret and Role cleanup past expiresAt.
	setCredentialPublishedCondition(post.live, metav1.ConditionTrue, "Published", "credential read access published and verified")
	if err := r.Status().Update(pubCtx, post.live); err != nil {
		if unpubErr := r.rollbackUnpublish(ctx, p, pub, post.live); unpubErr != nil {
			return ctrl.Result{}, errors.Join(err, unpubErr)
		}
		if remaining := post.live.Status.ExpiresAt.Sub(r.now()); remaining > 0 {
			checkCtx, checkCancel := context.WithTimeout(context.WithoutCancel(ctx), min(publishRollbackTimeout, remaining))
			var cur v1alpha1.AccessRequest
			getErr := r.reader().Get(checkCtx, client.ObjectKeyFromObject(post.live), &cur)
			checkCancel()
			if apierrors.IsNotFound(getErr) ||
				(getErr == nil && (cur.UID != post.live.UID || !cur.DeletionTimestamp.IsZero() || cur.Spec.Released || cur.Status.Phase != v1alpha1.PhaseGranted)) {
				if revErr := r.rollbackRevoke(ctx, p, post.live); revErr != nil {
					return ctrl.Result{}, errors.Join(err, revErr)
				}
				return ctrl.Result{}, nil
			}
		}
		return r.retryBeforeExpiry(ctx, post.live, p, err, activeGrantRetryInterval, "persist credential published status failed; retrying before expiry")
	}

	auditBreakGlass(ctx, post.live, "request.issued")
	return requeueBefore(post.live.Status.ExpiresAt.Time, r.now(), 0), nil
}

// requeueBefore schedules the next reconcile no later than until (optionally
// capped at capDelay). If until has already passed while reconciling, it
// returns a minimal positive delay so controller-runtime always requeues
// instead of treating a <= 0 duration as no-requeue.
func requeueBefore(until, now time.Time, capDelay time.Duration) ctrl.Result {
	d := until.Sub(now)
	if capDelay > 0 && d > capDelay {
		d = capDelay
	}
	if d <= 0 {
		d = time.Millisecond
	}
	return ctrl.Result{RequeueAfter: d}
}

func (r *AccessRequestReconciler) revokeCatalogChanged(ctx context.Context, ar *v1alpha1.AccessRequest, p provider.Provider, cause error) (ctrl.Result, error) {
	log.FromContext(ctx).Info("revoking grant the AccessCatalog no longer allows", "reason", redact.Policy("live grant check", p.Name(), cause))
	return r.revokeAndTerminate(ctx, ar, p, v1alpha1.PhaseRevoked, ReasonCatalogChanged, redact.Policy("live grant check", p.Name(), cause))
}

func (r *AccessRequestReconciler) grantContext(ar *v1alpha1.AccessRequest, validated *catalog.ValidatedRequest, ac *v1alpha1.AccessCatalog) provider.GrantContext {
	var catalogUID types.UID
	var catalogGen int64
	if ac != nil {
		catalogUID = ac.UID
		catalogGen = ac.Generation
	}
	return provider.GrantContext{
		// A copy, so a provider can't change the status the controller writes.
		Request:           ar.DeepCopy(),
		Grant:             validated.Grant,
		Requester:         validated.Requester,
		GrantRef:          ar.Status.GrantRef,
		ExpiresAt:         ar.Status.ExpiresAt.Time,
		Remaining:         ar.Status.ExpiresAt.Sub(r.now()),
		CatalogUID:        catalogUID,
		CatalogGeneration: catalogGen,
	}
}

// checkExpiry reports whether the grant's window, from grantedAt to
// expiresAt, fits within maxDuration and the hard maximum.
func (r *AccessRequestReconciler) checkExpiry(ar *v1alpha1.AccessRequest, maxDuration time.Duration) (string, bool) {
	if ar.Status.GrantedAt == nil || ar.Status.ExpiresAt == nil {
		return "status.grantedAt or status.expiresAt is missing", false
	}
	if ar.Status.GrantedAt.After(r.now()) {
		return "status.grantedAt is in the future", false
	}
	window := ar.Status.ExpiresAt.Sub(ar.Status.GrantedAt.Time)
	limit := min(maxDuration, catalog.MaxDuration)
	if window > limit {
		return fmt.Sprintf("grant lasts %s, longer than the maximum %s", window, limit), false
	}
	return "", true
}

// ensureDecisionCondition records an approver's Denied or Revoked decision in
// the Granted condition, which only the controller writes. It leaves a
// condition the controller set together with the phase alone.
func (r *AccessRequestReconciler) ensureDecisionCondition(ctx context.Context, ar *v1alpha1.AccessRequest) (ctrl.Result, error) {
	cond := meta.FindStatusCondition(ar.Status.Conditions, v1alpha1.ConditionGranted)
	if cond != nil && cond.Status == metav1.ConditionFalse && !slices.Contains(activeReasons, cond.Reason) {
		return ctrl.Result{}, nil
	}
	reason := string(ar.Status.Phase)
	msg := strings.ToLower(reason)
	if ar.Status.Decision != nil {
		if ar.Status.Decision.By != "" {
			msg += " by " + ar.Status.Decision.By
		}
		if ar.Status.Decision.Reason != "" {
			msg += ": " + ar.Status.Decision.Reason
		}
	}
	return r.setPhase(ctx, ar, ar.Status.Phase, metav1.ConditionFalse, reason, msg)
}

// activeReasons are the Granted condition reasons of non-terminal phases. A
// terminal phase with one of them was set by an approver.
var activeReasons = []string{"PendingApproval", "Approved", "Granted"}

func (r *AccessRequestReconciler) reconcileTerminal(ctx context.Context, ar *v1alpha1.AccessRequest, p provider.Provider) (ctrl.Result, error) {
	grantRef := ""
	if ar.Status.Provider == p.Name() {
		grantRef = ar.Status.GrantRef
	}
	if err := r.revokeWithRef(provider.WithRevokePhase(ctx, ar.Status.Phase), p, ar, grantRef); err != nil {
		return ctrl.Result{}, err
	}
	r.clearGrantIntent(ar.UID)
	if ar.Status.Phase == v1alpha1.PhaseDenied || ar.Status.Phase == v1alpha1.PhaseRevoked {
		return r.ensureDecisionCondition(ctx, ar)
	}
	return ctrl.Result{}, nil
}

// revokeAll revokes ar through every provider in this process without a
// grantRef, since grantRef was minted by one provider and means nothing to
// the others.
func (r *AccessRequestReconciler) revokeAll(ctx context.Context, ar *v1alpha1.AccessRequest) error {
	for _, p := range r.Providers {
		if err := r.revokeWithRef(ctx, p, ar, ""); err != nil {
			return err
		}
	}
	return nil
}

func (r *AccessRequestReconciler) cleanupOrphansAll(ctx context.Context, request types.NamespacedName, keep types.UID) error {
	if swept, ok := ctx.Value(orphanSweepKey{}).(*bool); ok {
		*swept = true
	}
	var errs []error
	for _, p := range r.Providers {
		if oc, ok := p.(provider.OrphanCleaner); ok {
			if err := oc.CleanupOrphans(ctx, request, keep); err != nil {
				errs = append(errs, fmt.Errorf("clean up %s orphans: %w", p.Name(), err))
			}
		}
	}
	return errors.Join(errs...)
}

func (r *AccessRequestReconciler) setPhase(
	ctx context.Context,
	ar *v1alpha1.AccessRequest,
	phase v1alpha1.Phase,
	condStatus metav1.ConditionStatus,
	reason, message string,
) (ctrl.Result, error) {
	ar.Status.Phase = phase
	setGrantedCondition(ar, condStatus, reason, message)
	if err := r.Status().Update(ctx, ar); err != nil {
		return ctrl.Result{}, err
	}
	switch phase {
	case v1alpha1.PhaseApproved:
		auditBreakGlass(ctx, ar, "request.approved")
	case v1alpha1.PhaseDenied:
		auditBreakGlass(ctx, ar, "request.denied")
	case v1alpha1.PhaseReleased:
		auditBreakGlass(ctx, ar, "request.released")
	case v1alpha1.PhaseExpired:
		auditBreakGlass(ctx, ar, "request.expired")
	case v1alpha1.PhaseRevoked:
		auditBreakGlass(ctx, ar, "request.revoked")
	}
	if isTerminalPhase(phase) {
		r.clearGrantIntent(ar.UID)
	}
	return ctrl.Result{}, nil
}

func auditBreakGlass(ctx context.Context, ar *v1alpha1.AccessRequest, event string) {
	if !ar.Status.IsBreakGlass() {
		return
	}
	var approver string
	if n := len(ar.Status.Approvals); n > 0 && event != "request.created" {
		approver = ar.Status.Approvals[n-1].By
	}
	attrs := []any{"breakGlass", true, "event", event,
		"request", client.ObjectKeyFromObject(ar).String(), "grant", ar.Spec.Grant,
		"requester", ar.Spec.Requester.Namespace + "/" + ar.Spec.Requester.Name, "approver", approver,
		"reason", ar.Spec.Reason, "nodes", ar.Status.BreakGlassNodes, "expiresAt", ar.Status.ExpiresAt}
	if event == "request.denied" {
		if ar.Status.Decision != nil {
			attrs = append(attrs, "deniedBy", ar.Status.Decision.By, "denialReason", ar.Status.Decision.Reason)
		} else if c := meta.FindStatusCondition(ar.Status.Conditions, v1alpha1.ConditionGranted); c != nil {
			attrs = append(attrs, "deniedBy", "jita controller", "denialReason", c.Reason, "denialMessage", c.Message)
		}
	}
	log.FromContext(ctx).Info("BREAK-GLASS", attrs...)
}

// providerValidationMessage formats a provider.ErrRejected validation error
// for logs and status conditions. Rollback and boot-lineage diagnostics can
// quote malformed ConfigMap entries, so they use strict redact.Message
// rendering instead of preserving plain Go error leaves.
func providerValidationMessage(providerName string, err error) string {
	if isStrictProviderValidationError(err) {
		return redact.Message("provider validation", providerName, err)
	}
	return redact.Policy("provider validation", providerName, err)
}

func isStrictProviderValidationError(err error) bool {
	if err == nil {
		return false
	}
	msg := err.Error()
	return strings.Contains(msg, "boot lineage") ||
		strings.Contains(msg, "boot-entry dispatch") ||
		strings.Contains(msg, "rollback") ||
		strings.Contains(msg, "Rollback")
}

func setGrantedCondition(ar *v1alpha1.AccessRequest, status metav1.ConditionStatus, reason, message string) {
	meta.SetStatusCondition(&ar.Status.Conditions, metav1.Condition{
		Type:               v1alpha1.ConditionGranted,
		Status:             status,
		ObservedGeneration: ar.Generation,
		Reason:             reason,
		Message:            message,
	})
}

func setCredentialPublishedCondition(ar *v1alpha1.AccessRequest, status metav1.ConditionStatus, reason, message string) {
	meta.SetStatusCondition(&ar.Status.Conditions, metav1.Condition{
		Type:               v1alpha1.ConditionCredentialPublished,
		Status:             status,
		ObservedGeneration: ar.Generation,
		Reason:             reason,
		Message:            message,
	})
}

func isCredentialPublished(ar *v1alpha1.AccessRequest) bool {
	cond := meta.FindStatusCondition(ar.Status.Conditions, v1alpha1.ConditionCredentialPublished)
	return cond != nil && cond.Status == metav1.ConditionTrue
}

func (r *AccessRequestReconciler) warnInvalidCatalogGrants(ac *v1alpha1.AccessCatalog) {
	if ac == nil || r.Recorder == nil {
		return
	}
	r.warnMu.Lock()
	if ac.ResourceVersion != "" && ac.ResourceVersion == r.lastWarnedRV {
		r.warnMu.Unlock()
		return
	}
	r.lastWarnedRV = ac.ResourceVersion
	r.warnMu.Unlock()

	var invalidApproverGrants, invalidApproverSubjects, invalidSubjectGrants []string
	for _, a := range ac.Spec.Approvers {
		if unknown := catalog.UnknownApproverGrants(ac, a); len(unknown) > 0 {
			invalidApproverGrants = append(invalidApproverGrants, fmt.Sprintf("approver %q references unknown grants (%s) and matches nothing", a.Name, strings.Join(unknown, ", ")))
		}
		if unknown := catalog.UnknownApproverSubjects(ac, a); len(unknown) > 0 {
			invalidApproverSubjects = append(invalidApproverSubjects, fmt.Sprintf("approver %q references unknown subjects (%s) and matches nothing", a.Name, strings.Join(unknown, ", ")))
		}
	}
	for _, s := range ac.Spec.Subjects {
		if unknown := catalog.UnknownSubjectGrants(ac, s); len(unknown) > 0 {
			invalidSubjectGrants = append(invalidSubjectGrants, fmt.Sprintf("subject %q references unknown grants (%s) and matches nothing", s.Name, strings.Join(unknown, ", ")))
		}
	}
	if len(invalidApproverGrants) > 0 {
		r.Recorder.Eventf(ac, nil, corev1.EventTypeWarning, ReasonInvalidApproverGrants, "ValidateCatalog",
			"%s", strings.Join(invalidApproverGrants, "; "))
	}
	if len(invalidApproverSubjects) > 0 {
		r.Recorder.Eventf(ac, nil, corev1.EventTypeWarning, ReasonInvalidApproverSubjects, "ValidateCatalog",
			"%s", strings.Join(invalidApproverSubjects, "; "))
	}
	if len(invalidSubjectGrants) > 0 {
		r.Recorder.Eventf(ac, nil, corev1.EventTypeWarning, ReasonInvalidSubjectGrants, "ValidateCatalog",
			"%s", strings.Join(invalidSubjectGrants, "; "))
	}
}

func (r *AccessRequestReconciler) listRequests(ctx context.Context, cause string) []reconcile.Request {
	var list v1alpha1.AccessRequestList
	if err := r.List(ctx, &list, client.InNamespace(r.namespace())); err != nil {
		log.FromContext(ctx).Error(err, "list AccessRequests after "+cause)
		return nil
	}
	reqs := make([]reconcile.Request, 0, len(list.Items))
	for i := range list.Items {
		reqs = append(reqs, reconcile.Request{NamespacedName: client.ObjectKeyFromObject(&list.Items[i])})
	}
	return reqs
}

func (r *AccessRequestReconciler) requestsForCatalog(ctx context.Context, obj client.Object) []reconcile.Request {
	if obj.GetName() != v1alpha1.DefaultAccessCatalogName {
		return nil
	}
	if ac, ok := obj.(*v1alpha1.AccessCatalog); ok {
		r.warnInvalidCatalogGrants(ac)
	}
	return r.listRequests(ctx, "AccessCatalog change")
}

func (r *AccessRequestReconciler) requestsForAccessProvider(ctx context.Context, obj client.Object) []reconcile.Request {
	if _, owned := r.lookupProvider(obj.GetName()); !owned {
		return nil
	}
	return r.listRequests(ctx, "AccessProvider change")
}

func (r *AccessRequestReconciler) requestsForServiceAccount(ctx context.Context, obj client.Object) []reconcile.Request {
	var list v1alpha1.AccessRequestList
	if err := r.List(ctx, &list, client.InNamespace(r.namespace())); err != nil {
		log.FromContext(ctx).Error(err, "list AccessRequests after ServiceAccount change")
		return nil
	}
	ns, name := obj.GetNamespace(), obj.GetName()
	var reqs []reconcile.Request
	for i := range list.Items {
		ar := &list.Items[i]
		if ar.Status.Phase.IsTerminal() {
			continue
		}
		if ar.Spec.Requester.Namespace == ns && ar.Spec.Requester.Name == name {
			reqs = append(reqs, reconcile.Request{NamespacedName: client.ObjectKeyFromObject(ar)})
		}
	}
	return reqs
}

func (r *AccessRequestReconciler) requestsForIdentitySource(ctx context.Context, obj client.Object) []reconcile.Request {
	var list v1alpha1.AccessRequestList
	if err := r.List(ctx, &list, client.InNamespace(r.namespace())); err != nil {
		log.FromContext(ctx).Error(err, "list AccessRequests after IdentitySource change")
		return nil
	}
	srcName := obj.GetName()
	var reqs []reconcile.Request
	for i := range list.Items {
		ar := &list.Items[i]
		if ar.Status.Phase.IsTerminal() {
			continue
		}
		for _, ap := range ar.Status.Approvals {
			if src, _, ok := catalog.ParseApprovedBy(ap.By); ok && src == srcName {
				reqs = append(reqs, reconcile.Request{NamespacedName: client.ObjectKeyFromObject(ar)})
				break
			}
		}
	}
	return reqs
}

func (r *AccessRequestReconciler) SetupWithManager(mgr ctrl.Manager) error {
	if len(r.Providers) == 0 {
		return errors.New("at least one provider must be configured")
	}
	if r.Recorder == nil {
		r.Recorder = mgr.GetEventRecorder("jita-controller")
	}
	r.providerMap = make(map[string]provider.Provider, len(r.Providers))
	names := make([]string, 0, len(r.Providers))
	for _, p := range r.Providers {
		name := p.Name()
		if name == "" {
			return errors.New("provider returned an empty name")
		}
		if _, dup := r.providerMap[name]; dup {
			return fmt.Errorf("duplicate provider %q", name)
		}
		r.providerMap[name] = p
		names = append(names, name)
	}
	slices.Sort(names)

	// Re-reconcile every request when the catalog, an owned AccessProvider, an
	// IdentitySource, or a requester ServiceAccount changes, so narrowing
	// subjects/approvers, rejecting a grant, revoking an IdentitySource, or
	// replacing a ServiceAccount takes effect immediately.
	b := ctrl.NewControllerManagedBy(mgr).
		Named("accessrequest-"+strings.Join(names, "-")).
		For(&v1alpha1.AccessRequest{}).
		Watches(&v1alpha1.AccessCatalog{}, handler.EnqueueRequestsFromMapFunc(r.requestsForCatalog)).
		Watches(&v1alpha1.AccessProvider{}, handler.EnqueueRequestsFromMapFunc(r.requestsForAccessProvider)).
		Watches(&v1alpha1.IdentitySource{}, handler.EnqueueRequestsFromMapFunc(r.requestsForIdentitySource)).
		Watches(&corev1.ServiceAccount{}, handler.EnqueueRequestsFromMapFunc(r.requestsForServiceAccount))
	enqueue := func(request types.NamespacedName) reconcile.Request {
		return reconcile.Request{NamespacedName: request}
	}
	for _, p := range r.Providers {
		if wr, ok := p.(provider.WatchRegistrar); ok {
			if err := wr.SetupWatch(b, mgr, enqueue); err != nil {
				return fmt.Errorf("setup watch for provider %q: %w", p.Name(), err)
			}
		}
		gs := &GrantStatusReconciler{
			Client:    r.Client,
			APIReader: r.APIReader,
			Provider:  p,
		}
		if err := gs.SetupWithManager(mgr); err != nil {
			return fmt.Errorf("setup grant status controller for provider %q: %w", p.Name(), err)
		}
	}
	return b.Complete(r)
}
