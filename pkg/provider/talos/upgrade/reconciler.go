package upgrade

import (
	"context"
	"errors"
	"fmt"
	"io"
	"maps"
	"slices"
	"strings"
	"sync"
	"time"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/rest"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/controller/controllerutil"
	"sigs.k8s.io/controller-runtime/pkg/handler"
	"sigs.k8s.io/controller-runtime/pkg/log"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"

	"github.com/axolotlcloud/jita/api/v1alpha1"
	"github.com/axolotlcloud/jita/pkg/controller"
	"github.com/axolotlcloud/jita/pkg/provider"
	"github.com/axolotlcloud/jita/pkg/provider/talos"
)

// TalosUpgradeFinalizer retains a TalosUpgrade until the operation reaches
// Succeeded, has no active dispatch fence (e.g. unsent RPC), or its fence is
// explicitly cleared by a human-approved ClearFence operation, so deleting a
// cancelled or failed upgrade cannot drop its mutual-exclusion fence.
const TalosUpgradeFinalizer = "jita.axolotl.cloud/talos-upgrade-fence"

const (
	defaultPollInterval               = 5 * time.Second
	defaultNodeWaitTimeout            = 10 * time.Minute
	defaultValidationWaitTimeout      = 15 * time.Second
	defaultManifestSyncBindTimeout    = 30 * time.Second
	defaultManifestSyncReleaseTimeout = 20 * time.Second
	manifestSyncPollInterval          = 200 * time.Millisecond
	statusPersistTimeout              = 10 * time.Second
	clearFenceEvidenceTimeout         = 30 * time.Second
	validationRetryDelay              = 200 * time.Millisecond
	cancelledTombstoneTTL             = 10 * time.Minute
	maxCancelledEntries               = 1024
)

var (
	errWaitingApproval      = errors.New("waiting for AccessRequest approval")
	errAwaitingValidation   = errors.New("waiting for AccessProvider catalog validation")
	errAnotherUpgradeActive = errors.New("another TalosUpgrade is active or holds an uncleared dispatch fence")
	errRequestCancelled     = errors.New("AccessRequest authorization ended")
	errValidationFailed     = errors.New("TalosUpgrade failed live authorization validation")
	errUpgradeReplaced      = errors.New("TalosUpgrade was deleted or replaced")
	errStaleStatusWrite     = errors.New("stale TalosUpgrade status write superseded by newer state")
	errAlreadyTerminal      = fmt.Errorf("%w: live TalosUpgrade is already terminal", errStaleStatusWrite)
	errStatusPersist        = errors.New("persist TalosUpgrade status")
)

type cancelKey struct {
	upgradeUID       types.UID
	accessRequestUID types.UID
}

type pendingCompletion struct {
	operation             v1alpha1.TalosUpgradeOperation
	accessRequestName     string
	accessRequestUID      types.UID
	grant                 string
	approvedPlanDigest    string
	approvedEndpoints     map[string]string
	approvedEtcdEndpoints []string
	nodeCount             int
	dispatchedAt          metav1.Time
	nodeName              string
	endpoint              string
	completedAt           metav1.Time
	nodeMessage           string
	statusMessage         string
	fromVersion           string
	toVersion             string
	etcdSnapshot          *v1alpha1.TalosEtcdSnapshotStatus
	recordedAt            time.Time
}

// LiveGrantVerifier runs the core AccessRequest live authorization check
// (uncached AccessRequest, AccessCatalog, requester ServiceAccount UID,
// subjects, approvers, IdentitySources, AccessProvider acceptance, provider
// validation, and expiry).
type LiveGrantVerifier interface {
	VerifyLiveGrant(ctx context.Context, key client.ObjectKey, uid types.UID, p provider.Provider) (controller.LiveGrantVerification, error)
}

type authorizedContext struct {
	request           *v1alpha1.AccessRequest
	cfg               talos.GrantConfig
	plan              *talos.UpgradePlan
	expiresAt         time.Time
	approvedEndpoints map[string]string
	endpoints         []string
	etcdEndpoints     []string
}

// Reconciler executes approved TalosUpgrade resources in-cluster using
// short-lived, least-privilege ephemeral certificates and hardcoded guardrails.
type Reconciler struct {
	client.Client
	APIReader                  client.Reader
	KubeConfig                 *rest.Config
	UpgradeNamespace           string
	EtcdSnapshotDir            string
	ClientFactory              ClientFactory
	GrantVerifier              LiveGrantVerifier
	TalosProvider              *talos.Provider
	Clock                      func() time.Time
	PollInterval               time.Duration
	NodeWaitTimeout            time.Duration
	ValidationWaitTimeout      time.Duration
	ManifestSyncBindTimeout    time.Duration
	ManifestSyncReleaseTimeout time.Duration
	// CheckK8sNodes controls whether Kubernetes Node Ready checks run during
	// pre-flight and post-node health gates. Defaults to true when nil.
	CheckK8sNodes *bool

	mu                 sync.Mutex
	active             map[cancelKey]context.CancelFunc
	cancelled          map[cancelKey]time.Time
	pendingCompletions map[cancelKey]pendingCompletion
}

func (r *Reconciler) now() time.Time {
	if r.Clock != nil {
		return r.Clock().UTC()
	}
	return time.Now().UTC()
}

func (r *Reconciler) pollInterval() time.Duration {
	if r.PollInterval > 0 {
		return r.PollInterval
	}
	return defaultPollInterval
}

func (r *Reconciler) nodeWaitTimeout() time.Duration {
	if r.NodeWaitTimeout > 0 {
		return r.NodeWaitTimeout
	}
	return defaultNodeWaitTimeout
}

func (r *Reconciler) validationWaitTimeout() time.Duration {
	if r.ValidationWaitTimeout > 0 {
		return r.ValidationWaitTimeout
	}
	return defaultValidationWaitTimeout
}

func (r *Reconciler) manifestSyncBindTimeout() time.Duration {
	if r.ManifestSyncBindTimeout > 0 {
		return r.ManifestSyncBindTimeout
	}
	return defaultManifestSyncBindTimeout
}

func (r *Reconciler) manifestSyncReleaseTimeout() time.Duration {
	if r.ManifestSyncReleaseTimeout > 0 {
		return r.ManifestSyncReleaseTimeout
	}
	return defaultManifestSyncReleaseTimeout
}

func (r *Reconciler) kubeConfig() *rest.Config {
	if r.KubeConfig != nil {
		return r.KubeConfig
	}
	if lf, ok := r.ClientFactory.(*LiveClientFactory); ok && lf != nil {
		return lf.KubeConfig
	}
	return nil
}

// verifyLiveAuthorizationWithWait retries transient errAwaitingValidation for
// up to validationWaitTimeout (bounded by ctx and grantExpiresAt) so an
// unrelated AccessCatalog update during an in-flight rollout does not abort it.
func (r *Reconciler) verifyLiveAuthorizationWithWait(ctx context.Context, u *v1alpha1.TalosUpgrade, grantExpiresAt time.Time) (*authorizedContext, error) {
	maxWait := r.validationWaitTimeout()
	deadline := r.now().Add(maxWait)
	if !grantExpiresAt.IsZero() && grantExpiresAt.Before(deadline) {
		deadline = grantExpiresAt
	}
	wallStart := time.Now()
	for {
		auth, err := r.verifyLiveAuthorization(ctx, u)
		if err == nil {
			return auth, nil
		}
		if !errors.Is(err, errAwaitingValidation) {
			return nil, err
		}
		if ctxErr := ctx.Err(); ctxErr != nil {
			return nil, r.classifyDeadlineErr(u, grantExpiresAt, ctxErr)
		}
		now := r.now()
		if !grantExpiresAt.IsZero() && !now.Before(grantExpiresAt) {
			return nil, fmt.Errorf("%w: AccessRequest grant expired while awaiting catalog validation", errRequestCancelled)
		}
		if !now.Before(deadline) || time.Since(wallStart) >= maxWait {
			return nil, fmt.Errorf("timed out waiting for AccessProvider catalog validation: %s", err.Error())
		}
		waitFor := validationRetryDelay
		if p := r.pollInterval(); p > 0 && p < waitFor {
			waitFor = p
		}
		if rem := deadline.Sub(now); rem < waitFor {
			waitFor = rem
		}
		if wallRem := maxWait - time.Since(wallStart); wallRem < waitFor {
			waitFor = wallRem
		}
		if waitFor <= 0 {
			return nil, fmt.Errorf("timed out waiting for AccessProvider catalog validation: %s", err.Error())
		}
		timer := time.NewTimer(waitFor)
		select {
		case <-ctx.Done():
			timer.Stop()
			return nil, r.classifyDeadlineErr(u, grantExpiresAt, ctx.Err())
		case <-timer.C:
		}
	}
}

func (r *Reconciler) checkK8sNodes() bool {
	if r.CheckK8sNodes == nil {
		return true
	}
	return *r.CheckK8sNodes
}

func (r *Reconciler) reader() client.Reader {
	if r.APIReader != nil {
		return r.APIReader
	}
	return r.Client
}

// Cancel marks a specific (TalosUpgrade UID, AccessRequest UID) binding as
// cancelled and aborts any in-flight Talos RPCs for that exact binding without
// disrupting a competing or replacement AccessRequest. Tombstones are cleared
// when the upgrade reaches a terminal phase and bounded by TTL and capacity.
func (r *Reconciler) Cancel(upgradeUID, accessRequestUID types.UID) {
	if upgradeUID == "" || accessRequestUID == "" {
		return
	}
	key := cancelKey{upgradeUID: upgradeUID, accessRequestUID: accessRequestUID}
	now := r.now()
	r.mu.Lock()
	if r.cancelled == nil {
		r.cancelled = make(map[cancelKey]time.Time)
	}
	r.pruneCancelledLocked(now)
	r.cancelled[key] = now
	cancel := r.active[key]
	r.mu.Unlock()
	if cancel != nil {
		cancel()
	}
}

// CancelActiveOnly aborts any currently in-flight Talos RPC for the exact
// (TalosUpgrade UID, AccessRequest UID) pair without adding a tombstone. Used
// when the target TalosUpgrade is already missing or replaced by another UID.
func (r *Reconciler) CancelActiveOnly(upgradeUID, accessRequestUID types.UID) {
	if upgradeUID == "" || accessRequestUID == "" {
		return
	}
	key := cancelKey{upgradeUID: upgradeUID, accessRequestUID: accessRequestUID}
	r.mu.Lock()
	cancel := r.active[key]
	delete(r.cancelled, key)
	delete(r.pendingCompletions, key)
	r.mu.Unlock()
	if cancel != nil {
		cancel()
	}
}

func (r *Reconciler) clearUpgradeState(upgradeUID, accessRequestUID types.UID) {
	if upgradeUID == "" || accessRequestUID == "" {
		return
	}
	key := cancelKey{upgradeUID: upgradeUID, accessRequestUID: accessRequestUID}
	r.mu.Lock()
	delete(r.cancelled, key)
	delete(r.pendingCompletions, key)
	r.mu.Unlock()
}

func (r *Reconciler) recordPendingCompletion(u *v1alpha1.TalosUpgrade, pc pendingCompletion) {
	if u.UID == "" || u.Status.AccessRequestUID == "" {
		return
	}
	key := cancelKey{upgradeUID: u.UID, accessRequestUID: u.Status.AccessRequestUID}
	pc.accessRequestName = u.Status.AccessRequestName
	pc.accessRequestUID = u.Status.AccessRequestUID
	pc.grant = u.Status.Grant
	pc.approvedPlanDigest = u.Status.ApprovedPlanDigest
	pc.approvedEndpoints = maps.Clone(u.Status.ApprovedEndpoints)
	pc.approvedEtcdEndpoints = slices.Clone(u.Status.ApprovedEtcdEndpoints)
	pc.nodeCount = len(u.Status.Nodes)
	pc.recordedAt = r.now()
	if pc.etcdSnapshot != nil {
		pc.etcdSnapshot = pc.etcdSnapshot.DeepCopy()
	}
	r.mu.Lock()
	if r.pendingCompletions == nil {
		r.pendingCompletions = make(map[cancelKey]pendingCompletion)
	}
	r.prunePendingCompletionsLocked(pc.recordedAt)
	r.pendingCompletions[key] = pc
	r.mu.Unlock()
}

func (r *Reconciler) getPendingCompletion(upgradeUID, accessRequestUID types.UID) (pendingCompletion, bool) {
	if upgradeUID == "" || accessRequestUID == "" {
		return pendingCompletion{}, false
	}
	key := cancelKey{upgradeUID: upgradeUID, accessRequestUID: accessRequestUID}
	now := r.now()
	r.mu.Lock()
	defer r.mu.Unlock()
	pc, ok := r.pendingCompletions[key]
	if !ok {
		return pendingCompletion{}, false
	}
	if now.Sub(pc.recordedAt) > cancelledTombstoneTTL {
		delete(r.pendingCompletions, key)
		return pendingCompletion{}, false
	}
	pc.approvedEndpoints = maps.Clone(pc.approvedEndpoints)
	pc.approvedEtcdEndpoints = slices.Clone(pc.approvedEtcdEndpoints)
	if pc.etcdSnapshot != nil {
		pc.etcdSnapshot = pc.etcdSnapshot.DeepCopy()
	}
	return pc, true
}

func (r *Reconciler) prunePendingCompletionsLocked(now time.Time) {
	for k, pc := range r.pendingCompletions {
		if now.Sub(pc.recordedAt) > cancelledTombstoneTTL {
			delete(r.pendingCompletions, k)
		}
	}
	for len(r.pendingCompletions) >= maxCancelledEntries {
		var oldestKey cancelKey
		var oldestTime time.Time
		first := true
		for k, pc := range r.pendingCompletions {
			if first || pc.recordedAt.Before(oldestTime) {
				oldestKey = k
				oldestTime = pc.recordedAt
				first = false
			}
		}
		if first {
			break
		}
		delete(r.pendingCompletions, oldestKey)
	}
}

func pendingCompletionMatches(u *v1alpha1.TalosUpgrade, pc pendingCompletion) bool {
	if !u.DeletionTimestamp.IsZero() ||
		u.Status.Phase != v1alpha1.TalosUpgradePhaseRunning ||
		u.Spec.Operation != pc.operation ||
		u.Status.AccessRequestName != pc.accessRequestName ||
		u.Status.AccessRequestUID != pc.accessRequestUID ||
		u.Status.Grant != pc.grant ||
		u.Status.ApprovedPlanDigest != pc.approvedPlanDigest ||
		!maps.Equal(u.Status.ApprovedEndpoints, pc.approvedEndpoints) ||
		!slices.Equal(u.Status.ApprovedEtcdEndpoints, pc.approvedEtcdEndpoints) ||
		len(u.Status.Nodes) != pc.nodeCount ||
		len(u.Status.Nodes) == 0 {
		return false
	}
	n := u.Status.Nodes[0]
	if n.Name != pc.nodeName ||
		n.Endpoint != pc.endpoint ||
		!sameMetaTime(n.DispatchedAt, &pc.dispatchedAt) ||
		n.Phase == v1alpha1.TalosNodePhaseFailed {
		return false
	}
	if n.Phase == v1alpha1.TalosNodePhaseSucceeded && !sameMetaTime(n.CompletedAt, &pc.completedAt) {
		return false
	}
	if u.Status.EtcdSnapshot != nil && !sameSnapshotStatus(u.Status.EtcdSnapshot, pc.etcdSnapshot) {
		return false
	}
	return true
}

func (r *Reconciler) matchPendingCompletion(u *v1alpha1.TalosUpgrade) (pendingCompletion, bool) {
	pc, ok := r.getPendingCompletion(u.UID, u.Status.AccessRequestUID)
	if !ok || !pendingCompletionMatches(u, pc) {
		return pendingCompletion{}, false
	}
	return pc, true
}

// finishPendingCompletion persists an in-memory completed outcome (such as a
// completed EtcdSnapshot or UpgradeK8s whose post-op status write timed out)
// using conditional optimistic concurrency. On every 409 conflict it re-verifies
// live UID, grant binding, Running phase, and exact fence so stale completion
// metadata can never overwrite newer Running progress or terminal state. On
// conflict-retry exhaustion, the pending completion is retained so the next
// reconcile can finish once contention clears.
func (r *Reconciler) finishPendingCompletion(ctx context.Context, u *v1alpha1.TalosUpgrade, pc pendingCompletion) error {
	if !u.DeletionTimestamp.IsZero() {
		r.clearUpgradeState(u.UID, pc.accessRequestUID)
		return nil
	}
	writeCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), statusPersistTimeout)
	defer cancel()

	apply := func(target *v1alpha1.TalosUpgrade) {
		done := pc.completedAt
		now := metav1.NewTime(r.now())
		target.Status.Phase = v1alpha1.TalosUpgradePhaseSucceeded
		target.Status.CurrentNode = ""
		target.Status.Message = truncateMessage(pc.statusMessage)
		target.Status.CompletedAt = &now
		target.Status.Nodes[0].Phase = v1alpha1.TalosNodePhaseSucceeded
		target.Status.Nodes[0].CompletedAt = &done
		target.Status.Nodes[0].Message = pc.nodeMessage
		if pc.etcdSnapshot != nil {
			target.Status.EtcdSnapshot = pc.etcdSnapshot.DeepCopy()
		}
		if pc.fromVersion != "" {
			target.Status.CurrentVersion = pc.fromVersion
			target.Status.Nodes[0].FromVersion = pc.fromVersion
		}
		if pc.toVersion != "" {
			target.Status.Nodes[0].ToVersion = pc.toVersion
		}
		meta.SetStatusCondition(&target.Status.Conditions, metav1.Condition{
			Type:               v1alpha1.ConditionTalosUpgradeComplete,
			Status:             metav1.ConditionTrue,
			ObservedGeneration: target.Generation,
			Reason:             string(v1alpha1.TalosUpgradePhaseSucceeded),
			Message:            target.Status.Message,
		})
	}

	candidate := u.DeepCopy()
	apply(candidate)

	for attempt := 0; attempt < 3; attempt++ {
		if candidate.ResourceVersion != "" {
			err := r.Status().Update(writeCtx, candidate)
			if err == nil {
				u.Status = candidate.Status
				u.ResourceVersion = candidate.ResourceVersion
				r.clearUpgradeState(u.UID, pc.accessRequestUID)
				return r.removeFinalizer(ctx, u)
			}
			if !apierrors.IsConflict(err) {
				if apierrors.IsNotFound(err) {
					r.clearUpgradeState(u.UID, pc.accessRequestUID)
					return nil
				}
				return fmt.Errorf("%w: %w", errStatusPersist, err)
			}
		}

		var latest v1alpha1.TalosUpgrade
		if err := r.reader().Get(writeCtx, client.ObjectKeyFromObject(u), &latest); err != nil {
			if apierrors.IsNotFound(err) {
				r.clearUpgradeState(u.UID, pc.accessRequestUID)
				return nil
			}
			return fmt.Errorf("%w: %w", errStatusPersist, err)
		}
		if latest.UID != u.UID || !latest.DeletionTimestamp.IsZero() {
			r.clearUpgradeState(u.UID, pc.accessRequestUID)
			return nil
		}
		if latest.Status.Phase.IsTerminal() {
			u.Status = latest.Status
			u.ResourceVersion = latest.ResourceVersion
			r.clearUpgradeState(u.UID, pc.accessRequestUID)
			return errAlreadyTerminal
		}
		if !pendingCompletionMatches(&latest, pc) {
			u.Status = latest.Status
			u.ResourceVersion = latest.ResourceVersion
			return errStaleStatusWrite
		}

		candidate = latest.DeepCopy()
		apply(candidate)
	}
	if err := r.Status().Update(writeCtx, candidate); err != nil {
		if apierrors.IsConflict(err) {
			return errStaleStatusWrite
		}
		if apierrors.IsNotFound(err) {
			r.clearUpgradeState(u.UID, pc.accessRequestUID)
			return nil
		}
		return fmt.Errorf("%w: %w", errStatusPersist, err)
	}
	u.Status = candidate.Status
	u.ResourceVersion = candidate.ResourceVersion
	r.clearUpgradeState(u.UID, pc.accessRequestUID)
	return nil
}

func (r *Reconciler) pruneCancelledLocked(now time.Time) {
	for k, ts := range r.cancelled {
		if now.Sub(ts) > cancelledTombstoneTTL {
			delete(r.cancelled, k)
		}
	}
	for len(r.cancelled) >= maxCancelledEntries {
		var oldestKey cancelKey
		var oldestTime time.Time
		first := true
		for k, ts := range r.cancelled {
			if first || ts.Before(oldestTime) {
				oldestKey = k
				oldestTime = ts
				first = false
			}
		}
		if first {
			break
		}
		delete(r.cancelled, oldestKey)
	}
}

func (r *Reconciler) isCancelled(upgradeUID, accessRequestUID types.UID) bool {
	if upgradeUID == "" || accessRequestUID == "" {
		return false
	}
	key := cancelKey{upgradeUID: upgradeUID, accessRequestUID: accessRequestUID}
	now := r.now()
	r.mu.Lock()
	defer r.mu.Unlock()
	ts, ok := r.cancelled[key]
	if !ok {
		return false
	}
	if now.Sub(ts) > cancelledTombstoneTTL {
		delete(r.cancelled, key)
		return false
	}
	return true
}

func (r *Reconciler) registerActive(upgradeUID, accessRequestUID types.UID, parent context.Context) (context.Context, func()) {
	opCtx, cancel := context.WithCancel(parent)
	key := cancelKey{upgradeUID: upgradeUID, accessRequestUID: accessRequestUID}
	now := r.now()
	r.mu.Lock()
	if r.active == nil {
		r.active = make(map[cancelKey]context.CancelFunc)
	}
	alreadyCancelled := false
	if ts, ok := r.cancelled[key]; ok {
		if now.Sub(ts) > cancelledTombstoneTTL {
			delete(r.cancelled, key)
		} else {
			alreadyCancelled = true
		}
	}
	if !alreadyCancelled {
		r.active[key] = cancel
	}
	r.mu.Unlock()
	if alreadyCancelled {
		cancel()
	}
	cleanup := func() {
		cancel()
		r.mu.Lock()
		delete(r.active, key)
		r.mu.Unlock()
	}
	return opCtx, cleanup
}

// SetupWithManager registers the TalosUpgrade reconciler and maps AccessRequest
// updates to their bound TalosUpgrade so approvals and revocations trigger
// immediate reconciliation.
func (r *Reconciler) SetupWithManager(mgr ctrl.Manager) error {
	return ctrl.NewControllerManagedBy(mgr).
		For(&v1alpha1.TalosUpgrade{}).
		Watches(&v1alpha1.AccessRequest{}, handler.EnqueueRequestsFromMapFunc(r.mapAccessRequest)).
		Complete(r)
}

func (r *Reconciler) mapAccessRequest(_ context.Context, obj client.Object) []reconcile.Request {
	ar, ok := obj.(*v1alpha1.AccessRequest)
	if !ok {
		return nil
	}
	if r.UpgradeNamespace != "" && ar.Namespace != r.UpgradeNamespace {
		return nil
	}
	if ar.Status.Provider == talos.ProviderName {
		if ns, name, _, ok := talos.ParseControllerGrantRef(ar.Status.GrantRef); ok {
			return []reconcile.Request{{NamespacedName: types.NamespacedName{Namespace: ns, Name: name}}}
		}
	}
	if name, _, err := talos.ParseControllerTarget(ar.Spec.Target); err == nil {
		return []reconcile.Request{{NamespacedName: types.NamespacedName{Namespace: ar.Namespace, Name: name}}}
	}
	return nil
}

// Reconcile drives a TalosUpgrade through authorization verification, health
// gates, bounded execution, and terminal status reporting.
func (r *Reconciler) Reconcile(ctx context.Context, req ctrl.Request) (ctrl.Result, error) {
	logger := log.FromContext(ctx)

	if r.UpgradeNamespace != "" && req.Namespace != r.UpgradeNamespace {
		return ctrl.Result{}, nil
	}

	var u v1alpha1.TalosUpgrade
	if err := r.reader().Get(ctx, req.NamespacedName, &u); err != nil {
		if apierrors.IsNotFound(err) {
			return ctrl.Result{}, nil
		}
		return ctrl.Result{}, err
	}

	if !u.DeletionTimestamp.IsZero() {
		return r.reconcileDeleting(ctx, &u)
	}

	if u.Status.Phase.IsTerminal() {
		r.clearUpgradeState(u.UID, u.Status.AccessRequestUID)
		if controllerutil.ContainsFinalizer(&u, TalosUpgradeFinalizer) && !talos.HasActiveFence(&u) {
			if err := r.removeFinalizer(ctx, &u); err != nil {
				if errors.Is(err, errStaleStatusWrite) {
					return ctrl.Result{RequeueAfter: 100 * time.Millisecond}, nil
				}
				return ctrl.Result{}, err
			}
		}
		return ctrl.Result{}, nil
	}

	// If a non-replayable operation (EtcdSnapshot or UpgradeK8s) already
	// completed in this controller process and only its post-operation status
	// write timed out or conflicted on metadata, persist the known completion
	// directly without replaying any RPC or overwriting a newer terminal state.
	if pc, ok := r.matchPendingCompletion(&u); ok {
		if err := r.finishPendingCompletion(ctx, &u, pc); err != nil {
			if errors.Is(err, errAlreadyTerminal) {
				return ctrl.Result{}, nil
			}
			if errors.Is(err, errStaleStatusWrite) {
				return ctrl.Result{RequeueAfter: 100 * time.Millisecond}, nil
			}
			return ctrl.Result{}, err
		}
		return ctrl.Result{}, nil
	}

	// Durable completion monotonicity: if all child work for this operation
	// already succeeded and only the parent terminal status write failed on a
	// prior reconcile, finalize directly as Succeeded without re-authorizing
	// execution so expiry or revocation cannot misreport completed work as
	// Cancelled.
	if talos.HasDurableSuccess(&u) {
		msg := u.Status.Message
		if msg == "" && len(u.Status.Nodes) > 0 {
			msg = u.Status.Nodes[len(u.Status.Nodes)-1].Message
		}
		if err := r.finishTerminal(ctx, &u, v1alpha1.TalosUpgradePhaseSucceeded, msg); err != nil {
			if errors.Is(err, errStaleStatusWrite) {
				return ctrl.Result{RequeueAfter: 100 * time.Millisecond}, nil
			}
			return ctrl.Result{}, err
		}
		return ctrl.Result{}, nil
	}

	auth, err := r.verifyLiveAuthorization(ctx, &u)
	if err != nil {
		switch {
		case errors.Is(err, errWaitingApproval):
			if u.Spec.Operation == v1alpha1.TalosOperationClearFence && u.Status.ClearFence == nil {
				return r.reconcileClearFenceEvidence(ctx, &u)
			}
			if u.Spec.Operation == v1alpha1.TalosOperationRollback && u.Status.Rollback == nil {
				return r.reconcileRollbackEvidence(ctx, &u)
			}
			if u.Status.Phase == "" {
				u.Status.Phase = v1alpha1.TalosUpgradePhaseWaitingForApproval
				u.Status.Message = err.Error()
				if pErr := r.persistStatus(ctx, &u); pErr != nil {
					if errors.Is(pErr, errAlreadyTerminal) {
						r.clearUpgradeState(u.UID, u.Status.AccessRequestUID)
						return ctrl.Result{}, nil
					}
					if errors.Is(pErr, errStaleStatusWrite) {
						return ctrl.Result{RequeueAfter: 100 * time.Millisecond}, nil
					}
					return ctrl.Result{}, pErr
				}
			}
			return ctrl.Result{}, nil
		case errors.Is(err, errAwaitingValidation):
			return ctrl.Result{RequeueAfter: validationRetryDelay}, nil
		case errors.Is(err, errRequestCancelled):
			logger.Info("cancelling TalosUpgrade", "reason", err.Error())
			if fErr := r.finishTerminal(ctx, &u, v1alpha1.TalosUpgradePhaseCancelled, err.Error()); fErr != nil {
				if errors.Is(fErr, errStaleStatusWrite) {
					return ctrl.Result{RequeueAfter: 100 * time.Millisecond}, nil
				}
				return ctrl.Result{}, fErr
			}
			return ctrl.Result{}, nil
		case errors.Is(err, errValidationFailed):
			logger.Info("failing TalosUpgrade authorization", "reason", err.Error())
			if fErr := r.finishTerminal(ctx, &u, v1alpha1.TalosUpgradePhaseFailed, err.Error()); fErr != nil {
				if errors.Is(fErr, errStaleStatusWrite) {
					return ctrl.Result{RequeueAfter: 100 * time.Millisecond}, nil
				}
				return ctrl.Result{}, fErr
			}
			return ctrl.Result{}, nil
		default:
			return ctrl.Result{}, err
		}
	}

	// Enforce cluster-wide mutual exclusion across TalosUpgrade objects before
	// starting or resuming execution so concurrent approvals, requeues, or
	// cancelled/failed upgrades holding an uncleared dispatch fence cannot
	// overlap. ClearFence is exempt because it never calls mutating Talos RPCs
	// and exists specifically to clear a held fence after human approval.
	if u.Spec.Operation != v1alpha1.TalosOperationClearFence {
		if err := r.checkMutualExclusion(ctx, &u); err != nil {
			if errors.Is(err, errAnotherUpgradeActive) {
				logger.Info("requeueing TalosUpgrade due to mutual exclusion", "reason", err.Error())
				return ctrl.Result{RequeueAfter: r.pollInterval()}, nil
			}
			return ctrl.Result{}, err
		}
	}

	// Attach the controller fence finalizer before transitioning to Running or
	// dispatching any mutating RPC so deleting a cancelled or failed upgrade
	// cannot remove its mutual-exclusion fence before human-approved clearance.
	if talos.OperationRequiresFence(u.Spec.Operation) {
		if err := r.ensureFinalizer(ctx, &u); err != nil {
			if errors.Is(err, errAlreadyTerminal) || errors.Is(err, errUpgradeReplaced) {
				r.clearUpgradeState(u.UID, u.Status.AccessRequestUID)
				return ctrl.Result{}, nil
			}
			if errors.Is(err, errStaleStatusWrite) {
				return ctrl.Result{RequeueAfter: 100 * time.Millisecond}, nil
			}
			return ctrl.Result{}, err
		}
	}

	// Transition Authorized -> Running and persist initial node plan before
	// making any Talos API call, binding endpoints from the approved plan.
	if u.Status.Phase != v1alpha1.TalosUpgradePhaseRunning {
		now := metav1.NewTime(r.now())
		u.Status.Phase = v1alpha1.TalosUpgradePhaseRunning
		u.Status.StartedAt = &now
		u.Status.Message = "authorized; starting operation"
		u.Status.Nodes = initialNodeStatuses(u.Spec.Nodes, auth.approvedEndpoints)
		if err := r.persistStatus(ctx, &u); err != nil {
			if errors.Is(err, errAlreadyTerminal) {
				r.clearUpgradeState(u.UID, u.Status.AccessRequestUID)
				return ctrl.Result{}, nil
			}
			if errors.Is(err, errStaleStatusWrite) {
				return ctrl.Result{RequeueAfter: 100 * time.Millisecond}, nil
			}
			return ctrl.Result{}, err
		}
	} else if len(u.Spec.Nodes) > 0 && len(u.Status.Nodes) != len(u.Spec.Nodes) {
		u.Status.Nodes = initialNodeStatuses(u.Spec.Nodes, auth.approvedEndpoints)
		if err := r.persistStatus(ctx, &u); err != nil {
			if errors.Is(err, errAlreadyTerminal) {
				r.clearUpgradeState(u.UID, u.Status.AccessRequestUID)
				return ctrl.Result{}, nil
			}
			if errors.Is(err, errStaleStatusWrite) {
				return ctrl.Result{RequeueAfter: 100 * time.Millisecond}, nil
			}
			return ctrl.Result{}, err
		}
	}

	if r.ClientFactory == nil {
		if fErr := r.finishTerminal(ctx, &u, v1alpha1.TalosUpgradePhaseFailed, "Talos client factory is not configured"); fErr != nil {
			if errors.Is(fErr, errStaleStatusWrite) {
				return ctrl.Result{RequeueAfter: 100 * time.Millisecond}, nil
			}
			return ctrl.Result{}, fErr
		}
		return ctrl.Result{}, nil
	}

	opCtx, cleanup := r.registerActive(u.UID, auth.request.UID, ctx)
	defer cleanup()

	var execErr error
	switch u.Spec.Operation {
	case v1alpha1.TalosOperationUpgradeOS:
		execErr = r.executeUpgradeOS(opCtx, &u, auth)
	case v1alpha1.TalosOperationUpgradeK8s:
		execErr = r.executeUpgradeK8s(opCtx, &u, auth)
	case v1alpha1.TalosOperationReboot:
		execErr = r.executeReboot(opCtx, &u, auth)
	case v1alpha1.TalosOperationEtcdSnapshot:
		execErr = r.executeEtcdSnapshot(opCtx, &u, auth)
	case v1alpha1.TalosOperationClearFence:
		execErr = r.executeClearFence(opCtx, &u, auth)
	case v1alpha1.TalosOperationRollback:
		execErr = r.executeRollback(opCtx, &u, auth)
	default:
		execErr = fmt.Errorf("%w: unsupported operation %q", errValidationFailed, u.Spec.Operation)
	}

	if execErr != nil {
		if errors.Is(execErr, errAlreadyTerminal) {
			r.clearUpgradeState(u.UID, auth.request.UID)
			return ctrl.Result{}, nil
		}
		if errors.Is(execErr, errStaleStatusWrite) {
			return ctrl.Result{RequeueAfter: 100 * time.Millisecond}, nil
		}
		if errors.Is(execErr, errStatusPersist) {
			return ctrl.Result{}, execErr
		}
		if errors.Is(execErr, errAwaitingValidation) {
			return ctrl.Result{RequeueAfter: validationRetryDelay}, nil
		}
		if errors.Is(execErr, errAnotherUpgradeActive) {
			logger.Info("requeueing TalosUpgrade due to mutual exclusion", "reason", execErr.Error())
			return ctrl.Result{RequeueAfter: r.pollInterval()}, nil
		}
		if errors.Is(execErr, errRequestCancelled) || r.isCancelled(u.UID, auth.request.UID) || errors.Is(execErr, context.Canceled) {
			if err := r.finishTerminal(ctx, &u, v1alpha1.TalosUpgradePhaseCancelled, execErr.Error()); err != nil {
				if errors.Is(err, errStaleStatusWrite) {
					return ctrl.Result{RequeueAfter: 100 * time.Millisecond}, nil
				}
				return ctrl.Result{}, err
			}
			return ctrl.Result{}, nil
		}
		if err := r.finishTerminal(ctx, &u, v1alpha1.TalosUpgradePhaseFailed, execErr.Error()); err != nil {
			if errors.Is(err, errStaleStatusWrite) {
				return ctrl.Result{RequeueAfter: 100 * time.Millisecond}, nil
			}
			return ctrl.Result{}, err
		}
		return ctrl.Result{}, nil
	}

	if err := r.finishTerminal(ctx, &u, v1alpha1.TalosUpgradePhaseSucceeded, u.Status.Message); err != nil {
		if errors.Is(err, errStaleStatusWrite) {
			return ctrl.Result{RequeueAfter: 100 * time.Millisecond}, nil
		}
		return ctrl.Result{}, err
	}
	return ctrl.Result{}, nil
}

func initialNodeStatuses(nodes []string, endpoints map[string]string) []v1alpha1.TalosUpgradeNodeStatus {
	out := make([]v1alpha1.TalosUpgradeNodeStatus, len(nodes))
	for i, n := range nodes {
		out[i] = v1alpha1.TalosUpgradeNodeStatus{
			Name:     n,
			Endpoint: endpoints[n],
			Phase:    v1alpha1.TalosNodePhasePending,
		}
	}
	return out
}

func upgradePrecedes(a, b *v1alpha1.TalosUpgrade) bool {
	aAuth := a.Status.AuthorizedAt
	bAuth := b.Status.AuthorizedAt
	switch {
	case aAuth != nil && bAuth != nil:
		if !aAuth.Time.Equal(bAuth.Time) {
			return aAuth.Time.Before(bAuth.Time)
		}
	case aAuth != nil && bAuth == nil:
		return true
	case aAuth == nil && bAuth != nil:
		return false
	}
	if !a.CreationTimestamp.Time.Equal(b.CreationTimestamp.Time) {
		return a.CreationTimestamp.Time.Before(b.CreationTimestamp.Time)
	}
	return string(a.UID) < string(b.UID)
}

func (r *Reconciler) ensureFinalizer(ctx context.Context, u *v1alpha1.TalosUpgrade) error {
	if controllerutil.ContainsFinalizer(u, TalosUpgradeFinalizer) {
		return nil
	}
	if !u.DeletionTimestamp.IsZero() {
		return fmt.Errorf("%w: %w: TalosUpgrade %s/%s (deleting)", errRequestCancelled, errUpgradeReplaced, u.Namespace, u.Name)
	}
	writeCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), statusPersistTimeout)
	defer cancel()

	candidate := u.DeepCopy()
	base := candidate.DeepCopy()
	controllerutil.AddFinalizer(candidate, TalosUpgradeFinalizer)
	err := r.Patch(writeCtx, candidate, client.MergeFromWithOptions(base, client.MergeFromWithOptimisticLock{}))
	if err == nil {
		u.Finalizers = slices.Clone(candidate.Finalizers)
		u.ResourceVersion = candidate.ResourceVersion
		return nil
	}
	if apierrors.IsNotFound(err) {
		return fmt.Errorf("%w: %w: TalosUpgrade %s/%s", errRequestCancelled, errUpgradeReplaced, u.Namespace, u.Name)
	}
	if !apierrors.IsConflict(err) {
		return fmt.Errorf("%w: add finalizer: %w", errStatusPersist, err)
	}

	var latest v1alpha1.TalosUpgrade
	if gErr := r.reader().Get(writeCtx, client.ObjectKeyFromObject(u), &latest); gErr != nil {
		if apierrors.IsNotFound(gErr) {
			return fmt.Errorf("%w: %w: TalosUpgrade %s/%s", errRequestCancelled, errUpgradeReplaced, u.Namespace, u.Name)
		}
		return fmt.Errorf("%w: %w", errStatusPersist, gErr)
	}
	if latest.UID != u.UID || !latest.DeletionTimestamp.IsZero() {
		return fmt.Errorf("%w: %w: TalosUpgrade %s/%s (UID mismatch or deleting)", errRequestCancelled, errUpgradeReplaced, u.Namespace, u.Name)
	}
	if latest.Status.Phase.IsTerminal() {
		return fmt.Errorf("%w: live TalosUpgrade %s/%s is already terminal (%s)", errAlreadyTerminal, u.Namespace, u.Name, latest.Status.Phase)
	}
	return fmt.Errorf("%w: TalosUpgrade %s/%s changed concurrently while adding finalizer", errStaleStatusWrite, u.Namespace, u.Name)
}

func (r *Reconciler) removeFinalizer(ctx context.Context, u *v1alpha1.TalosUpgrade) error {
	if !controllerutil.ContainsFinalizer(u, TalosUpgradeFinalizer) {
		return nil
	}
	writeCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), statusPersistTimeout)
	defer cancel()

	candidate := u.DeepCopy()
	for attempt := 0; attempt < 3; attempt++ {
		if !controllerutil.ContainsFinalizer(candidate, TalosUpgradeFinalizer) {
			u.Finalizers = slices.Clone(candidate.Finalizers)
			u.ResourceVersion = candidate.ResourceVersion
			return nil
		}
		base := candidate.DeepCopy()
		controllerutil.RemoveFinalizer(candidate, TalosUpgradeFinalizer)
		err := r.Patch(writeCtx, candidate, client.MergeFromWithOptions(base, client.MergeFromWithOptimisticLock{}))
		if err == nil {
			u.Finalizers = slices.Clone(candidate.Finalizers)
			u.ResourceVersion = candidate.ResourceVersion
			return nil
		}
		if apierrors.IsNotFound(err) {
			return nil
		}
		if !apierrors.IsConflict(err) {
			return fmt.Errorf("%w: remove finalizer: %w", errStatusPersist, err)
		}

		var latest v1alpha1.TalosUpgrade
		if gErr := r.reader().Get(writeCtx, client.ObjectKeyFromObject(u), &latest); gErr != nil {
			if apierrors.IsNotFound(gErr) {
				return nil
			}
			return fmt.Errorf("%w: %w", errStatusPersist, gErr)
		}
		if latest.UID != u.UID {
			return nil
		}
		candidate = latest.DeepCopy()
	}
	return fmt.Errorf("%w: conflict exhaustion removing finalizer from TalosUpgrade %s/%s", errStaleStatusWrite, u.Namespace, u.Name)
}

func (r *Reconciler) reconcileDeleting(ctx context.Context, u *v1alpha1.TalosUpgrade) (ctrl.Result, error) {
	logger := log.FromContext(ctx)
	r.CancelActiveOnly(u.UID, u.Status.AccessRequestUID)
	r.clearUpgradeState(u.UID, u.Status.AccessRequestUID)

	if !controllerutil.ContainsFinalizer(u, TalosUpgradeFinalizer) {
		return ctrl.Result{}, nil
	}
	if talos.HasActiveFence(u) {
		if !u.Status.Phase.IsTerminal() {
			if err := r.markDeletingFencedCancelled(ctx, u); err != nil {
				if errors.Is(err, errStaleStatusWrite) {
					return ctrl.Result{RequeueAfter: 100 * time.Millisecond}, nil
				}
				return ctrl.Result{}, err
			}
		}
		logger.Info("retaining TalosUpgrade finalizer until dispatch fence is cleared by an approved ClearFence operation",
			"name", u.Name, "namespace", u.Namespace)
		return ctrl.Result{}, nil
	}

	if err := r.removeFinalizer(ctx, u); err != nil {
		if errors.Is(err, errStaleStatusWrite) {
			return ctrl.Result{RequeueAfter: 100 * time.Millisecond}, nil
		}
		return ctrl.Result{}, err
	}
	return ctrl.Result{}, nil
}

func (r *Reconciler) markDeletingFencedCancelled(ctx context.Context, u *v1alpha1.TalosUpgrade) error {
	writeCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), statusPersistTimeout)
	defer cancel()

	now := metav1.NewTime(r.now())
	candidate := u.DeepCopy()
	candidate.Status.Phase = v1alpha1.TalosUpgradePhaseCancelled
	candidate.Status.CurrentNode = ""
	candidate.Status.CompletedAt = &now
	candidate.Status.Message = "TalosUpgrade deleted while holding an active dispatch fence; clear the fence with an approved ClearFence operation"
	for i := range candidate.Status.Nodes {
		if candidate.Status.Nodes[i].Phase == v1alpha1.TalosNodePhasePending {
			candidate.Status.Nodes[i].Phase = v1alpha1.TalosNodePhaseSkipped
			candidate.Status.Nodes[i].Message = "skipped: TalosUpgrade deleted"
		}
	}
	meta.SetStatusCondition(&candidate.Status.Conditions, metav1.Condition{
		Type:               v1alpha1.ConditionTalosUpgradeComplete,
		Status:             metav1.ConditionFalse,
		ObservedGeneration: candidate.Generation,
		Reason:             string(v1alpha1.TalosUpgradePhaseCancelled),
		Message:            candidate.Status.Message,
	})
	if err := r.Status().Update(writeCtx, candidate); err != nil {
		if apierrors.IsConflict(err) {
			return errStaleStatusWrite
		}
		if apierrors.IsNotFound(err) {
			return nil
		}
		return fmt.Errorf("%w: %w", errStatusPersist, err)
	}
	u.Status = candidate.Status
	u.ResourceVersion = candidate.ResourceVersion
	return nil
}

func (r *Reconciler) checkMutualExclusion(ctx context.Context, u *v1alpha1.TalosUpgrade) error {
	var list v1alpha1.TalosUpgradeList
	var listOpts []client.ListOption
	if r.UpgradeNamespace != "" {
		listOpts = append(listOpts, client.InNamespace(r.UpgradeNamespace))
	}
	if err := r.reader().List(ctx, &list, listOpts...); err != nil {
		return fmt.Errorf("list TalosUpgrades for mutual exclusion: %w", err)
	}

	for i := range list.Items {
		other := &list.Items[i]
		if other.UID == u.UID || other.Spec.Operation == v1alpha1.TalosOperationClearFence {
			continue
		}
		switch other.Status.Phase {
		case v1alpha1.TalosUpgradePhaseRunning:
			return fmt.Errorf("%w: TalosUpgrade %s/%s is Running", errAnotherUpgradeActive, other.Namespace, other.Name)
		case v1alpha1.TalosUpgradePhaseAuthorized:
			if u.Status.Phase != v1alpha1.TalosUpgradePhaseRunning && upgradePrecedes(other, u) {
				return fmt.Errorf("%w: TalosUpgrade %s/%s is Authorized ahead of this upgrade", errAnotherUpgradeActive, other.Namespace, other.Name)
			}
		case v1alpha1.TalosUpgradePhaseCancelled, v1alpha1.TalosUpgradePhaseFailed:
			if talos.HasActiveFence(other) {
				return fmt.Errorf("%w: prior %s TalosUpgrade %s/%s holds an uncleared dispatch fence; approve a ClearFence operation to release it",
					errAnotherUpgradeActive, other.Status.Phase, other.Namespace, other.Name)
			}
		default:
			if talos.HasActiveFence(other) {
				return fmt.Errorf("%w: prior TalosUpgrade %s/%s holds an uncleared dispatch fence; approve a ClearFence operation to release it",
					errAnotherUpgradeActive, other.Namespace, other.Name)
			}
		}
	}
	return nil
}

func (r *Reconciler) talosProvider() *talos.Provider {
	if r.TalosProvider != nil {
		return r.TalosProvider
	}
	return &talos.Provider{
		Client:           r.Client,
		APIReader:        r.reader(),
		UpgradeNamespace: r.UpgradeNamespace,
		EtcdSnapshotDir:  r.EtcdSnapshotDir,
		Clock:            r.Clock,
	}
}

func (r *Reconciler) grantVerifier(namespace string) LiveGrantVerifier {
	if r.GrantVerifier != nil {
		return r.GrantVerifier
	}
	return &controller.AccessRequestReconciler{
		Client:    r.Client,
		APIReader: r.reader(),
		Namespace: namespace,
		Providers: []provider.Provider{r.talosProvider()},
		Clock:     r.Clock,
	}
}

// grantDeadlineContext caps an operation or Talos RPC context to the grant's
// remaining lifetime so expiry aborts open RPCs instead of relying solely on
// TLS handshake certificate validation.
func (r *Reconciler) grantDeadlineContext(parent context.Context, expiresAt time.Time) (context.Context, context.CancelFunc, error) {
	remaining := expiresAt.Sub(r.now())
	if remaining <= 0 {
		return nil, nil, fmt.Errorf("%w: AccessRequest grant expired", errRequestCancelled)
	}
	opCtx, cancel := context.WithTimeout(parent, remaining)
	return opCtx, cancel, nil
}

func (r *Reconciler) classifyDeadlineErr(u *v1alpha1.TalosUpgrade, expiresAt time.Time, err error) error {
	if err == nil {
		return nil
	}
	if errors.Is(err, errRequestCancelled) || r.isCancelled(u.UID, u.Status.AccessRequestUID) || errors.Is(err, context.Canceled) {
		return fmt.Errorf("%w: %w", errRequestCancelled, err)
	}
	if errors.Is(err, context.DeadlineExceeded) && !r.now().Before(expiresAt) {
		return fmt.Errorf("%w: grant expired during Talos operation", errRequestCancelled)
	}
	return err
}

// verifyLiveAuthorization reuses the core AccessRequestReconciler live
// authorization check (uncached AccessRequest, AccessCatalog, requester
// ServiceAccount UID, subjects, approvers, IdentitySources, AccessProvider
// acceptance, provider validation, and expiry) and verifies exact 1-to-1
// "<name>@<uid>" binding plus immutable approved plan/endpoint binding.
func (r *Reconciler) verifyLiveAuthorization(ctx context.Context, u *v1alpha1.TalosUpgrade) (*authorizedContext, error) {
	if u.Status.AccessRequestName == "" || u.Status.AccessRequestUID == "" {
		return nil, errWaitingApproval
	}
	if r.isCancelled(u.UID, u.Status.AccessRequestUID) {
		return nil, fmt.Errorf("%w: cancelled on revocation", errRequestCancelled)
	}

	arKey := types.NamespacedName{Namespace: u.Namespace, Name: u.Status.AccessRequestName}
	ver, err := r.grantVerifier(u.Namespace).VerifyLiveGrant(ctx, arKey, u.Status.AccessRequestUID, r.talosProvider())
	if err != nil {
		return nil, fmt.Errorf("verify live grant for AccessRequest %s: %w", arKey, err)
	}

	if ver.AwaitingValidation {
		return nil, fmt.Errorf("%w: %s", errAwaitingValidation, ver.RevokeMessage)
	}

	if ver.Revoked {
		// talos.Provider.Grant marks TalosUpgrade Authorized right before
		// AccessRequestReconciler persists PhaseGranted; wait for PhaseGranted
		// if execution hasn't started yet.
		if ver.Request != nil && u.Status.Phase != v1alpha1.TalosUpgradePhaseRunning {
			switch ver.Request.Status.Phase {
			case "", v1alpha1.PhasePending, v1alpha1.PhaseApproved:
				return nil, errWaitingApproval
			}
		}
		return nil, fmt.Errorf("%w: %s (%s)", errRequestCancelled, ver.RevokeMessage, ver.RevokeReason)
	}

	ar := ver.Request
	if ar.Status.Provider != talos.ProviderName {
		return nil, fmt.Errorf("%w: AccessRequest %s provider is %q, expected %q", errValidationFailed, arKey, ar.Status.Provider, talos.ProviderName)
	}
	expectedTarget := talos.FormatControllerTarget(u.Name, u.UID)
	expectedRef := talos.ControllerGrantRef(u.Namespace, u.Name, u.UID)
	if ar.Status.GrantRef != expectedRef || ar.Spec.Target != expectedTarget {
		return nil, fmt.Errorf("%w: AccessRequest %s is not bound to TalosUpgrade %s", errValidationFailed, arKey, expectedRef)
	}
	if u.Status.Grant != "" && ar.Spec.Grant != u.Status.Grant {
		return nil, fmt.Errorf("%w: AccessRequest grant %q does not match bound grant %q", errValidationFailed, ar.Spec.Grant, u.Status.Grant)
	}

	cfg, err := talos.ParseConfig(ver.Grant)
	if err != nil {
		return nil, fmt.Errorf("%w: invalid live grant config: %w", errValidationFailed, err)
	}
	if cfg.EffectiveMode() != talos.ModeController {
		return nil, fmt.Errorf("%w: grant %q has mode %q, expected %q", errValidationFailed, ver.Grant.Name, cfg.EffectiveMode(), talos.ModeController)
	}

	// Enforce immutable approved endpoint/plan binding: if the catalog
	// remapped endpoints or etcdEndpoints after approval, fail closed.
	plan, err := talos.ComputeUpgradePlan(u, cfg)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", errValidationFailed, err)
	}
	if u.Status.ApprovedPlanDigest != "" && u.Status.ApprovedPlanDigest != plan.Digest {
		return nil, fmt.Errorf("%w: catalog endpoints or plan drifted after approval (approved %s, live %s)",
			errRequestCancelled, u.Status.ApprovedPlanDigest, plan.Digest)
	}
	if err := talos.ValidateUpgradeBinding(u, ar, cfg, r.EtcdSnapshotDir); err != nil {
		return nil, fmt.Errorf("%w: %w", errValidationFailed, err)
	}

	approvedMap := plan.Endpoints
	if len(u.Status.ApprovedEndpoints) > 0 {
		approvedMap = u.Status.ApprovedEndpoints
	}
	allEndpoints := make([]string, 0, len(approvedMap))
	for _, name := range talos.SortedEndpointNames(approvedMap) {
		allEndpoints = append(allEndpoints, approvedMap[name])
	}
	etcdEndpoints := plan.EtcdEndpoints
	if len(u.Status.ApprovedEtcdEndpoints) > 0 {
		etcdEndpoints = u.Status.ApprovedEtcdEndpoints
	}

	return &authorizedContext{
		request:           ar,
		cfg:               cfg,
		plan:              plan,
		expiresAt:         ar.Status.ExpiresAt.Time,
		approvedEndpoints: approvedMap,
		endpoints:         allEndpoints,
		etcdEndpoints:     etcdEndpoints,
	}, nil
}

// authorizeRPCBoundary re-verifies live authorization and the pinned node
// endpoint immediately before firing a mutating or sensitive Talos RPC (after
// status fence persistence and ephemeral client setup) so catalog drift,
// revocation, or expiry during intervening API calls fails closed before the
// RPC is sent.
func (r *Reconciler) authorizeRPCBoundary(
	ctx context.Context,
	u *v1alpha1.TalosUpgrade,
	idx int,
	nodeName string,
	expectedEndpoint string,
) (*authorizedContext, error) {
	liveAuth, err := r.verifyLiveAuthorization(ctx, u)
	if err != nil {
		return nil, err
	}
	if !r.now().Before(liveAuth.expiresAt) {
		return nil, fmt.Errorf("%w: grant expired before dispatching RPC to %s", errRequestCancelled, nodeName)
	}
	finalEndpoint, err := resolvePinnedNodeEndpoint(u, idx, liveAuth, nodeName)
	if err != nil {
		return nil, err
	}
	if finalEndpoint != expectedEndpoint {
		return nil, fmt.Errorf("%w: endpoint for node %q changed between pre-flight (%s) and RPC dispatch (%s)",
			errRequestCancelled, nodeName, expectedEndpoint, finalEndpoint)
	}
	return liveAuth, nil
}

// resolvePinnedNodeEndpoint returns the approved endpoint for nodeName and
// fails closed if either the live catalog or the already-recorded per-node
// endpoint disagrees with the approved plan.
func resolvePinnedNodeEndpoint(u *v1alpha1.TalosUpgrade, idx int, auth *authorizedContext, nodeName string) (string, error) {
	ep, ok := auth.approvedEndpoints[nodeName]
	if !ok || ep == "" {
		return "", fmt.Errorf("%w: node %q removed from approved endpoints", errRequestCancelled, nodeName)
	}
	if liveEP, liveOK := auth.cfg.Endpoints[nodeName]; !liveOK || liveEP != ep {
		return "", fmt.Errorf("%w: endpoint for node %q drifted from approved %q to %q", errRequestCancelled, nodeName, ep, liveEP)
	}
	if idx >= 0 && idx < len(u.Status.Nodes) && u.Status.Nodes[idx].Endpoint != "" && u.Status.Nodes[idx].Endpoint != ep {
		return "", fmt.Errorf("%w: recorded endpoint %q for node %q disagrees with approved endpoint %q",
			errRequestCancelled, u.Status.Nodes[idx].Endpoint, nodeName, ep)
	}
	return ep, nil
}

func mergeUniqueEndpoints(groups ...[]string) []string {
	seen := make(map[string]struct{})
	var out []string
	for _, g := range groups {
		for _, ep := range g {
			if ep == "" {
				continue
			}
			if _, ok := seen[ep]; ok {
				continue
			}
			seen[ep] = struct{}{}
			out = append(out, ep)
		}
	}
	slices.Sort(out)
	return out
}

func (r *Reconciler) executeUpgradeOS(ctx context.Context, u *v1alpha1.TalosUpgrade, _ *authorizedContext) error {
	if u.Spec.UpgradeOS == nil {
		return fmt.Errorf("%w: upgradeOS spec is missing", errValidationFailed)
	}
	targetVer, err := talos.ExtractInstallerImageVersion(u.Spec.UpgradeOS.Image)
	if err != nil {
		return fmt.Errorf("%w: %w", errValidationFailed, err)
	}
	u.Status.TargetVersion = targetVer.String()

	rebootMode := u.Spec.UpgradeOS.RebootMode
	if rebootMode == "" {
		rebootMode = v1alpha1.TalosRebootModeDefault
	}

	for i, nodeName := range u.Spec.Nodes {
		if u.Status.Nodes[i].Phase == v1alpha1.TalosNodePhaseSucceeded {
			continue
		}

		// Dispatch fence: if UpgradeOS was already dispatched for this node
		// before a controller restart or failed status write, NEVER replay the
		// mutating RPC. Resume waiting if already in WaitingForReady, or run a
		// single read-only verification check and fail closed if ambiguous.
		if u.Status.Nodes[i].DispatchedAt != nil {
			if err := r.resumeOrFailDispatchedNode(ctx, u, i, nodeName, &targetVer); err != nil {
				return err
			}
			continue
		}

		// Re-verify live authorization before every node.
		liveAuth, err := r.verifyLiveAuthorization(ctx, u)
		if err != nil {
			return err
		}
		endpoint, err := resolvePinnedNodeEndpoint(u, i, liveAuth, nodeName)
		if err != nil {
			return err
		}
		u.Status.CurrentNode = nodeName
		u.Status.Nodes[i].Endpoint = endpoint
		u.Status.Nodes[i].Phase = v1alpha1.TalosNodePhasePreFlight
		u.Status.Nodes[i].Message = "running pre-flight health checks"
		if err := r.persistStatus(ctx, u); err != nil {
			return err
		}

		if err := r.checkClusterHealth(ctx, u, liveAuth); err != nil {
			err = r.classifyDeadlineErr(u, liveAuth.expiresAt, err)
			if errors.Is(err, errRequestCancelled) {
				return err
			}
			r.setPreFlightCondition(u, false, err.Error())
			u.Status.Nodes[i].Phase = v1alpha1.TalosNodePhaseFailed
			u.Status.Nodes[i].Message = err.Error()
			return r.persistFailure(ctx, u, err)
		}

		// Query current version and pre-reboot boot proof using os:reader only.
		currentRaw, err := r.readNodeVersion(ctx, u, liveAuth, endpoint)
		if err != nil {
			err = r.classifyDeadlineErr(u, liveAuth.expiresAt, err)
			if errors.Is(err, errRequestCancelled) {
				return err
			}
			r.setPreFlightCondition(u, false, err.Error())
			u.Status.Nodes[i].Phase = v1alpha1.TalosNodePhaseFailed
			u.Status.Nodes[i].Message = err.Error()
			return r.persistFailure(ctx, u, err)
		}
		currentVer, err := talos.ParseSemver(currentRaw)
		if err != nil {
			r.setPreFlightCondition(u, false, err.Error())
			u.Status.Nodes[i].Phase = v1alpha1.TalosNodePhaseFailed
			u.Status.Nodes[i].Message = fmt.Sprintf("parse current version %q: %v", currentRaw, err)
			return r.persistFailure(ctx, u, err)
		}
		if u.Status.CurrentVersion == "" {
			u.Status.CurrentVersion = currentVer.String()
		}
		u.Status.Nodes[i].FromVersion = currentVer.String()
		u.Status.Nodes[i].ToVersion = targetVer.String()

		if err := talos.ValidateVersionStep(currentVer, targetVer, liveAuth.cfg.EffectiveMaxMinorStep(), liveAuth.cfg.EffectiveMaxVersion()); err != nil {
			r.setPreFlightCondition(u, false, err.Error())
			u.Status.Nodes[i].Phase = v1alpha1.TalosNodePhaseFailed
			u.Status.Nodes[i].Message = err.Error()
			return r.persistFailure(ctx, u, err)
		}

		if currentVer.Compare(targetVer) == 0 {
			r.setPreFlightCondition(u, true, fmt.Sprintf("pre-flight healthy on %s (already at %s)", nodeName, targetVer))
			done := metav1.NewTime(r.now())
			u.Status.Nodes[i].Phase = v1alpha1.TalosNodePhaseSucceeded
			u.Status.Nodes[i].CompletedAt = &done
			u.Status.Nodes[i].Message = "already at target version"
			if err := r.persistStatus(ctx, u); err != nil {
				return err
			}
			continue
		}

		preProof, err := r.readNodeBootProof(ctx, u, liveAuth, endpoint)
		if err != nil {
			err = r.classifyDeadlineErr(u, liveAuth.expiresAt, err)
			if errors.Is(err, errRequestCancelled) {
				return err
			}
			r.setPreFlightCondition(u, false, err.Error())
			u.Status.Nodes[i].Phase = v1alpha1.TalosNodePhaseFailed
			u.Status.Nodes[i].Message = err.Error()
			return r.persistFailure(ctx, u, err)
		}
		if preProof.Identity == "" {
			err := fmt.Errorf("empty node identity reported by %s (%s)", nodeName, endpoint)
			r.setPreFlightCondition(u, false, err.Error())
			u.Status.Nodes[i].Phase = v1alpha1.TalosNodePhaseFailed
			u.Status.Nodes[i].Message = err.Error()
			return r.persistFailure(ctx, u, err)
		}
		if preProof.HardwareUUID == "" {
			err := fmt.Errorf("empty hardware UUID reported by %s (%s)", nodeName, endpoint)
			r.setPreFlightCondition(u, false, err.Error())
			u.Status.Nodes[i].Phase = v1alpha1.TalosNodePhaseFailed
			u.Status.Nodes[i].Message = err.Error()
			return r.persistFailure(ctx, u, err)
		}
		r.setPreFlightCondition(u, true, fmt.Sprintf("pre-flight healthy on %s (%s -> %s)", nodeName, currentVer, targetVer))

		// Re-verify live authorization right before persisting the dispatch
		// fence and minting os:admin, failing closed if the approved endpoint
		// drifted after pre-flight checks.
		liveAuth, err = r.verifyLiveAuthorization(ctx, u)
		if err != nil {
			return err
		}
		finalEndpoint, err := resolvePinnedNodeEndpoint(u, i, liveAuth, nodeName)
		if err != nil {
			return err
		}
		if finalEndpoint != endpoint {
			return fmt.Errorf("%w: endpoint for node %q changed between pre-flight (%s) and dispatch (%s)",
				errRequestCancelled, nodeName, endpoint, finalEndpoint)
		}
		if err := r.checkMutualExclusion(ctx, u); err != nil {
			return err
		}

		now := metav1.NewTime(r.now())
		if err := r.recordUpgradeOSBootLineage(ctx, talos.BootLineageEntry{
			HardwareUUID:    preProof.HardwareUUID,
			NodeIdentity:    preProof.Identity,
			TalosUpgradeUID: u.UID,
			Operation:       v1alpha1.TalosOperationUpgradeOS,
			DispatchedAt:    now.UTC(),
		}); err != nil {
			return fmt.Errorf("%w: record boot lineage: %w", errStatusPersist, err)
		}
		u.Status.Nodes[i].Endpoint = endpoint
		u.Status.Nodes[i].PreBootID = preProof.BootID
		u.Status.Nodes[i].NodeIdentity = preProof.Identity
		u.Status.Nodes[i].HardwareUUID = preProof.HardwareUUID
		u.Status.Nodes[i].DispatchedAt = &now
		u.Status.Nodes[i].Phase = v1alpha1.TalosNodePhaseUpgrading
		u.Status.Nodes[i].StartedAt = &now
		u.Status.Nodes[i].Message = fmt.Sprintf("upgrading %s -> %s", currentVer, targetVer)
		u.Status.Message = fmt.Sprintf("upgrading node %s (%d/%d)", nodeName, i+1, len(u.Spec.Nodes))
		if err := r.persistStatus(ctx, u); err != nil {
			return err
		}

		dispatched, err := r.callUpgradeOS(ctx, u, i, nodeName, liveAuth, endpoint, u.Spec.UpgradeOS.Image, rebootMode)
		if err != nil {
			err = r.classifyDeadlineErr(u, liveAuth.expiresAt, err)
			if !dispatched {
				clearMsg := "UpgradeOS RPC was not dispatched"
				if errors.Is(err, errAwaitingValidation) {
					clearMsg = "awaiting catalog validation before UpgradeOS dispatch"
				}
				if pErr := r.clearNotDispatchedFence(ctx, u, i, clearMsg); pErr != nil {
					return pErr
				}
				if errors.Is(err, errAwaitingValidation) {
					return err
				}
			}
			if errors.Is(err, errRequestCancelled) {
				return err
			}
			u.Status.Nodes[i].Phase = v1alpha1.TalosNodePhaseFailed
			u.Status.Nodes[i].Message = err.Error()
			return r.persistFailure(ctx, u, err)
		}

		u.Status.Nodes[i].Phase = v1alpha1.TalosNodePhaseWaitingForReady
		u.Status.Nodes[i].Message = "waiting for reboot completion, target version, services, and cluster health"
		if err := r.persistStatus(ctx, u); err != nil {
			return err
		}

		if err := r.waitForNodeHealthy(ctx, u, i, nodeName, u.Status.Nodes[i].PreBootID, u.Status.Nodes[i].NodeIdentity, u.Status.Nodes[i].HardwareUUID, &targetVer); err != nil {
			if errors.Is(err, errAwaitingValidation) || errors.Is(err, errRequestCancelled) || r.isCancelled(u.UID, u.Status.AccessRequestUID) || errors.Is(err, context.Canceled) {
				return err
			}
			u.Status.Nodes[i].Phase = v1alpha1.TalosNodePhaseFailed
			u.Status.Nodes[i].Message = err.Error()
			return r.persistFailure(ctx, u, err)
		}

		done := metav1.NewTime(r.now())
		u.Status.Nodes[i].Phase = v1alpha1.TalosNodePhaseSucceeded
		u.Status.Nodes[i].CompletedAt = &done
		u.Status.Nodes[i].Message = fmt.Sprintf("upgraded to %s", targetVer)
		if err := r.persistStatus(ctx, u); err != nil {
			return err
		}
	}

	u.Status.CurrentNode = ""
	u.Status.Message = fmt.Sprintf("upgraded %d node(s) to %s", len(u.Spec.Nodes), targetVer)
	return nil
}

// resumeOrFailDispatchedNode handles a node whose DispatchedAt fence is already
// persisted (after a controller restart or failed post-dispatch status write).
// It NEVER replays the mutating RPC.
func (r *Reconciler) resumeOrFailDispatchedNode(
	ctx context.Context,
	u *v1alpha1.TalosUpgrade,
	idx int,
	nodeName string,
	expectedVersion *talos.Semver,
) error {
	if u.Status.Nodes[idx].Phase == v1alpha1.TalosNodePhaseWaitingForReady {
		if err := r.waitForNodeHealthy(ctx, u, idx, nodeName, u.Status.Nodes[idx].PreBootID, u.Status.Nodes[idx].NodeIdentity, u.Status.Nodes[idx].HardwareUUID, expectedVersion); err != nil {
			if errors.Is(err, errAwaitingValidation) || errors.Is(err, errRequestCancelled) || r.isCancelled(u.UID, u.Status.AccessRequestUID) || errors.Is(err, context.Canceled) {
				return err
			}
			u.Status.Nodes[idx].Phase = v1alpha1.TalosNodePhaseFailed
			u.Status.Nodes[idx].Message = err.Error()
			return r.persistFailure(ctx, u, err)
		}
		done := metav1.NewTime(r.now())
		u.Status.Nodes[idx].Phase = v1alpha1.TalosNodePhaseSucceeded
		u.Status.Nodes[idx].CompletedAt = &done
		if expectedVersion != nil {
			if u.Spec.Operation == v1alpha1.TalosOperationRollback {
				u.Status.Nodes[idx].Message = fmt.Sprintf("rolled back to %s", *expectedVersion)
			} else {
				u.Status.Nodes[idx].Message = fmt.Sprintf("upgraded to %s", *expectedVersion)
			}
		} else {
			u.Status.Nodes[idx].Message = "reboot verified after resume"
		}
		return r.persistStatus(ctx, u)
	}

	// Ambiguous outcome (controller restarted or status write failed during
	// Upgrading/Rebooting): perform one read-only verification check against
	// the exact dispatched endpoint and node identity. Only advance if the
	// same node proves a new boot epoch (and target version, for UpgradeOS)
	// and cluster health is confirmed; otherwise fail closed without replay.
	liveAuth, err := r.verifyLiveAuthorization(ctx, u)
	if err != nil {
		return err
	}
	endpoint, err := resolvePinnedNodeEndpoint(u, idx, liveAuth, nodeName)
	if err != nil {
		return err
	}

	if u.Status.Nodes[idx].PreBootID != "" {
		if err := r.checkNodePostOp(ctx, u, liveAuth, nodeName, endpoint, u.Status.Nodes[idx].PreBootID, u.Status.Nodes[idx].NodeIdentity, u.Status.Nodes[idx].HardwareUUID, expectedVersion); err == nil {
			done := metav1.NewTime(r.now())
			u.Status.Nodes[idx].Phase = v1alpha1.TalosNodePhaseSucceeded
			u.Status.Nodes[idx].CompletedAt = &done
			u.Status.Nodes[idx].Message = "operation outcome verified after controller restart"
			return r.persistStatus(ctx, u)
		}
	}

	msg := fmt.Sprintf("ambiguous dispatch outcome on node %s (dispatchedAt %s): refusing to replay operation",
		nodeName, u.Status.Nodes[idx].DispatchedAt.UTC().Format(time.RFC3339))
	u.Status.Nodes[idx].Phase = v1alpha1.TalosNodePhaseFailed
	u.Status.Nodes[idx].Message = msg
	return r.persistFailure(ctx, u, errors.New(msg))
}

func (r *Reconciler) executeReboot(ctx context.Context, u *v1alpha1.TalosUpgrade, _ *authorizedContext) error {
	if u.Spec.Reboot == nil {
		return fmt.Errorf("%w: reboot spec is missing", errValidationFailed)
	}
	mode := u.Spec.Reboot.Mode
	if mode == "" {
		mode = v1alpha1.TalosRebootModeDefault
	}

	for i, nodeName := range u.Spec.Nodes {
		if u.Status.Nodes[i].Phase == v1alpha1.TalosNodePhaseSucceeded {
			continue
		}

		if u.Status.Nodes[i].DispatchedAt != nil {
			if err := r.resumeOrFailDispatchedNode(ctx, u, i, nodeName, nil); err != nil {
				return err
			}
			continue
		}

		liveAuth, err := r.verifyLiveAuthorization(ctx, u)
		if err != nil {
			return err
		}
		endpoint, err := resolvePinnedNodeEndpoint(u, i, liveAuth, nodeName)
		if err != nil {
			return err
		}
		u.Status.CurrentNode = nodeName
		u.Status.Nodes[i].Endpoint = endpoint
		u.Status.Nodes[i].Phase = v1alpha1.TalosNodePhasePreFlight
		u.Status.Nodes[i].Message = "running pre-flight health checks"
		if err := r.persistStatus(ctx, u); err != nil {
			return err
		}

		if err := r.checkClusterHealth(ctx, u, liveAuth); err != nil {
			err = r.classifyDeadlineErr(u, liveAuth.expiresAt, err)
			if errors.Is(err, errRequestCancelled) {
				return err
			}
			r.setPreFlightCondition(u, false, err.Error())
			u.Status.Nodes[i].Phase = v1alpha1.TalosNodePhaseFailed
			u.Status.Nodes[i].Message = err.Error()
			return r.persistFailure(ctx, u, err)
		}

		preProof, err := r.readNodeBootProof(ctx, u, liveAuth, endpoint)
		if err != nil {
			err = r.classifyDeadlineErr(u, liveAuth.expiresAt, err)
			if errors.Is(err, errRequestCancelled) {
				return err
			}
			r.setPreFlightCondition(u, false, err.Error())
			u.Status.Nodes[i].Phase = v1alpha1.TalosNodePhaseFailed
			u.Status.Nodes[i].Message = err.Error()
			return r.persistFailure(ctx, u, err)
		}
		if preProof.HardwareUUID == "" {
			err := fmt.Errorf("empty hardware UUID reported by %s (%s)", nodeName, endpoint)
			r.setPreFlightCondition(u, false, err.Error())
			u.Status.Nodes[i].Phase = v1alpha1.TalosNodePhaseFailed
			u.Status.Nodes[i].Message = err.Error()
			return r.persistFailure(ctx, u, err)
		}
		r.setPreFlightCondition(u, true, fmt.Sprintf("pre-flight healthy before rebooting %s", nodeName))

		// Re-verify live authorization right before persisting the dispatch
		// fence and minting os:operator, failing closed if the approved
		// endpoint drifted after pre-flight checks.
		liveAuth, err = r.verifyLiveAuthorization(ctx, u)
		if err != nil {
			return err
		}
		finalEndpoint, err := resolvePinnedNodeEndpoint(u, i, liveAuth, nodeName)
		if err != nil {
			return err
		}
		if finalEndpoint != endpoint {
			return fmt.Errorf("%w: endpoint for node %q changed between pre-flight (%s) and dispatch (%s)",
				errRequestCancelled, nodeName, endpoint, finalEndpoint)
		}
		if err := r.checkMutualExclusion(ctx, u); err != nil {
			return err
		}

		now := metav1.NewTime(r.now())
		u.Status.Nodes[i].Endpoint = endpoint
		u.Status.Nodes[i].PreBootID = preProof.BootID
		u.Status.Nodes[i].NodeIdentity = preProof.Identity
		u.Status.Nodes[i].HardwareUUID = preProof.HardwareUUID
		u.Status.Nodes[i].DispatchedAt = &now
		u.Status.Nodes[i].Phase = v1alpha1.TalosNodePhaseRebooting
		u.Status.Nodes[i].StartedAt = &now
		u.Status.Nodes[i].Message = fmt.Sprintf("rebooting (%s)", mode)
		u.Status.Message = fmt.Sprintf("rebooting node %s (%d/%d)", nodeName, i+1, len(u.Spec.Nodes))
		if err := r.persistStatus(ctx, u); err != nil {
			return err
		}

		dispatched, err := r.callReboot(ctx, u, i, nodeName, liveAuth, endpoint, mode)
		if err != nil {
			err = r.classifyDeadlineErr(u, liveAuth.expiresAt, err)
			if !dispatched {
				clearMsg := "Reboot RPC was not dispatched"
				if errors.Is(err, errAwaitingValidation) {
					clearMsg = "awaiting catalog validation before Reboot dispatch"
				}
				if pErr := r.clearNotDispatchedFence(ctx, u, i, clearMsg); pErr != nil {
					return pErr
				}
				if errors.Is(err, errAwaitingValidation) {
					return err
				}
			}
			if errors.Is(err, errRequestCancelled) {
				return err
			}
			u.Status.Nodes[i].Phase = v1alpha1.TalosNodePhaseFailed
			u.Status.Nodes[i].Message = err.Error()
			return r.persistFailure(ctx, u, err)
		}

		u.Status.Nodes[i].Phase = v1alpha1.TalosNodePhaseWaitingForReady
		u.Status.Nodes[i].Message = "waiting for reboot completion, services, and cluster health"
		if err := r.persistStatus(ctx, u); err != nil {
			return err
		}

		if err := r.waitForNodeHealthy(ctx, u, i, nodeName, u.Status.Nodes[i].PreBootID, u.Status.Nodes[i].NodeIdentity, u.Status.Nodes[i].HardwareUUID, nil); err != nil {
			if errors.Is(err, errAwaitingValidation) || errors.Is(err, errRequestCancelled) || r.isCancelled(u.UID, u.Status.AccessRequestUID) || errors.Is(err, context.Canceled) {
				return err
			}
			u.Status.Nodes[i].Phase = v1alpha1.TalosNodePhaseFailed
			u.Status.Nodes[i].Message = err.Error()
			return r.persistFailure(ctx, u, err)
		}

		done := metav1.NewTime(r.now())
		u.Status.Nodes[i].Phase = v1alpha1.TalosNodePhaseSucceeded
		u.Status.Nodes[i].CompletedAt = &done
		u.Status.Nodes[i].Message = fmt.Sprintf("rebooted (%s)", mode)
		if err := r.persistStatus(ctx, u); err != nil {
			return err
		}
	}

	u.Status.CurrentNode = ""
	u.Status.Message = fmt.Sprintf("rebooted %d node(s) (%s)", len(u.Spec.Nodes), mode)
	return nil
}

func (r *Reconciler) executeUpgradeK8s(ctx context.Context, u *v1alpha1.TalosUpgrade, _ *authorizedContext) error {
	if u.Spec.UpgradeK8s == nil {
		return fmt.Errorf("%w: upgradeK8s spec is missing", errValidationFailed)
	}
	// If the rollout already succeeded and only the final terminal status write
	// failed on a previous reconcile, finalize directly without re-running.
	if len(u.Status.Nodes) > 0 && u.Status.Nodes[0].Phase == v1alpha1.TalosNodePhaseSucceeded {
		if u.Status.Message == "" {
			u.Status.Message = u.Status.Nodes[0].Message
		}
		return nil
	}
	if !u.Spec.UpgradeK8s.DryRun && len(u.Status.Nodes) > 0 && u.Status.Nodes[0].DispatchedAt != nil {
		msg := fmt.Sprintf("ambiguous dispatch outcome for UpgradeK8s (dispatchedAt %s): refusing to replay operation",
			u.Status.Nodes[0].DispatchedAt.UTC().Format(time.RFC3339))
		u.Status.Nodes[0].Phase = v1alpha1.TalosNodePhaseFailed
		u.Status.Nodes[0].Message = msg
		if u.Status.ManifestSync != nil && u.Status.ManifestSync.Phase == v1alpha1.TalosManifestSyncPhaseActive {
			done := metav1.NewTime(r.now())
			u.Status.ManifestSync.Phase = v1alpha1.TalosManifestSyncPhaseFailed
			u.Status.ManifestSync.CompletedAt = &done
			u.Status.ManifestSync.Message = truncateMessage(msg)
		}
		return r.persistFailure(ctx, u, errors.New(msg))
	}

	liveAuth, err := r.verifyLiveAuthorization(ctx, u)
	if err != nil {
		return err
	}

	if err := r.checkClusterHealth(ctx, u, liveAuth); err != nil {
		err = r.classifyDeadlineErr(u, liveAuth.expiresAt, err)
		if errors.Is(err, errRequestCancelled) {
			return err
		}
		r.setPreFlightCondition(u, false, err.Error())
		return r.persistFailure(ctx, u, err)
	}
	r.setPreFlightCondition(u, true, "cluster pre-flight healthy")

	targetVer, err := talos.ParseSemver(u.Spec.UpgradeK8s.ToVersion)
	if err != nil {
		return fmt.Errorf("%w: %w", errValidationFailed, err)
	}
	u.Status.TargetVersion = targetVer.String()

	// Final live recheck right before persisting the dispatch fence and
	// calling UpgradeK8s, resolving the control-plane endpoint from the
	// approved plan.
	liveAuth, err = r.verifyLiveAuthorization(ctx, u)
	if err != nil {
		return err
	}
	nodeName := liveAuth.plan.ControlPlaneNode
	endpoint, err := resolvePinnedNodeEndpoint(u, 0, liveAuth, nodeName)
	if err != nil {
		return err
	}
	if err := r.checkMutualExclusion(ctx, u); err != nil {
		return err
	}

	u.Status.CurrentNode = nodeName
	u.Status.Message = fmt.Sprintf("upgrading Kubernetes control-plane static pods, kubelets, and bootstrap manifests to %s", targetVer)
	if u.Spec.UpgradeK8s.DryRun {
		u.Status.Message = fmt.Sprintf("dry-run verifying Kubernetes control-plane static pods and kubelets upgrade to %s", targetVer)
	}
	if len(u.Status.Nodes) == 0 {
		u.Status.Nodes = []v1alpha1.TalosUpgradeNodeStatus{{
			Name:     nodeName,
			Endpoint: endpoint,
		}}
	}
	now := metav1.NewTime(r.now())
	u.Status.Nodes[0].Endpoint = endpoint
	u.Status.Nodes[0].Phase = v1alpha1.TalosNodePhaseUpgrading
	u.Status.Nodes[0].ToVersion = targetVer.String()
	u.Status.Nodes[0].StartedAt = &now
	if !u.Spec.UpgradeK8s.DryRun {
		u.Status.Nodes[0].DispatchedAt = &now
	}
	u.Status.Nodes[0].Message = u.Status.Message
	if err := r.persistStatus(ctx, u); err != nil {
		return err
	}

	dispatched, fromVer, summary, err := r.callUpgradeK8s(
		ctx,
		u,
		liveAuth,
		nodeName,
		endpoint,
		targetVer.String(),
		u.Spec.UpgradeK8s.DryRun,
		liveAuth.cfg.EffectiveMaxMinorStep(),
		liveAuth.cfg.EffectiveMaxVersion(),
	)
	if err != nil {
		err = r.classifyDeadlineErr(u, liveAuth.expiresAt, err)
		if !u.Spec.UpgradeK8s.DryRun && !dispatched {
			clearMsg := "UpgradeK8s RPC was not dispatched"
			if errors.Is(err, errAwaitingValidation) {
				clearMsg = "awaiting catalog validation before UpgradeK8s dispatch"
			}
			if pErr := r.clearNotDispatchedFence(ctx, u, 0, clearMsg); pErr != nil {
				return pErr
			}
		}
		if errors.Is(err, errRequestCancelled) {
			return err
		}
		if (u.Spec.UpgradeK8s.DryRun || !dispatched) && errors.Is(err, errAwaitingValidation) {
			return err
		}
		u.Status.CurrentVersion = fromVer
		u.Status.Nodes[0].Phase = v1alpha1.TalosNodePhaseFailed
		u.Status.Nodes[0].FromVersion = fromVer
		u.Status.Nodes[0].Message = err.Error()
		return r.persistFailure(ctx, u, err)
	}

	if !u.Spec.UpgradeK8s.DryRun {
		u.Status.Nodes[0].Phase = v1alpha1.TalosNodePhaseHealthCheck
		u.Status.Nodes[0].Message = "verifying post-upgrade cluster health"
		if err := r.persistStatus(ctx, u); err != nil {
			if !errors.Is(err, errStatusPersist) {
				return err
			}
			log.FromContext(ctx).Error(err, "transient error persisting UpgradeK8s health-check phase; continuing post-upgrade verification")
		}
		postAuth, err := r.verifyLiveAuthorizationWithWait(ctx, u, liveAuth.expiresAt)
		if err != nil {
			err = r.classifyDeadlineErr(u, liveAuth.expiresAt, err)
			if errors.Is(err, errRequestCancelled) {
				return err
			}
			u.Status.Nodes[0].Phase = v1alpha1.TalosNodePhaseFailed
			u.Status.Nodes[0].Message = err.Error()
			return r.persistFailure(ctx, u, err)
		}
		if err := r.checkClusterHealth(ctx, u, postAuth); err != nil {
			err = r.classifyDeadlineErr(u, postAuth.expiresAt, err)
			if errors.Is(err, errRequestCancelled) {
				return err
			}
			u.Status.Nodes[0].Phase = v1alpha1.TalosNodePhaseFailed
			u.Status.Nodes[0].Message = err.Error()
			return r.persistFailure(ctx, u, err)
		}
	}

	done := metav1.NewTime(r.now())
	u.Status.CurrentNode = ""
	u.Status.CurrentVersion = fromVer
	u.Status.Nodes[0].Phase = v1alpha1.TalosNodePhaseSucceeded
	u.Status.Nodes[0].FromVersion = fromVer
	u.Status.Nodes[0].ToVersion = targetVer.String()
	u.Status.Nodes[0].CompletedAt = &done
	u.Status.Nodes[0].Message = summary
	u.Status.Message = summary
	if !u.Spec.UpgradeK8s.DryRun && len(u.Status.Nodes) > 0 && u.Status.Nodes[0].DispatchedAt != nil {
		r.recordPendingCompletion(u, pendingCompletion{
			operation:     u.Spec.Operation,
			dispatchedAt:  *u.Status.Nodes[0].DispatchedAt,
			nodeName:      u.Status.Nodes[0].Name,
			endpoint:      u.Status.Nodes[0].Endpoint,
			completedAt:   done,
			nodeMessage:   summary,
			statusMessage: summary,
			fromVersion:   fromVer,
			toVersion:     targetVer.String(),
		})
	}
	return r.persistStatus(ctx, u)
}

func (r *Reconciler) executeEtcdSnapshot(ctx context.Context, u *v1alpha1.TalosUpgrade, _ *authorizedContext) error {
	if r.EtcdSnapshotDir == "" {
		return errors.New("etcd snapshots are disabled: --talos-etcd-snapshot-dir is not configured")
	}
	// If the snapshot already succeeded and only the final terminal status
	// write failed on a previous reconcile, finalize directly without replay.
	if len(u.Status.Nodes) > 0 && u.Status.Nodes[0].Phase == v1alpha1.TalosNodePhaseSucceeded && u.Status.EtcdSnapshot != nil {
		if u.Status.Message == "" {
			u.Status.Message = u.Status.Nodes[0].Message
		}
		return nil
	}
	if len(u.Status.Nodes) > 0 && u.Status.Nodes[0].DispatchedAt != nil {
		msg := fmt.Sprintf("ambiguous dispatch outcome for EtcdSnapshot on node %s (dispatchedAt %s): refusing to replay operation",
			u.Status.Nodes[0].Name, u.Status.Nodes[0].DispatchedAt.UTC().Format(time.RFC3339))
		u.Status.Nodes[0].Phase = v1alpha1.TalosNodePhaseFailed
		u.Status.Nodes[0].Message = msg
		return r.persistFailure(ctx, u, errors.New(msg))
	}

	liveAuth, err := r.verifyLiveAuthorization(ctx, u)
	if err != nil {
		return err
	}

	nodeName := u.Spec.Nodes[0]
	endpoint, err := resolvePinnedNodeEndpoint(u, 0, liveAuth, nodeName)
	if err != nil {
		return err
	}
	if err := r.checkMutualExclusion(ctx, u); err != nil {
		return err
	}

	now := metav1.NewTime(r.now())
	u.Status.CurrentNode = nodeName
	u.Status.Nodes[0].Endpoint = endpoint
	u.Status.Nodes[0].DispatchedAt = &now
	u.Status.Nodes[0].Phase = v1alpha1.TalosNodePhaseSnapshotting
	u.Status.Nodes[0].StartedAt = &now
	u.Status.Nodes[0].Message = "taking etcd snapshot"
	u.Status.Message = fmt.Sprintf("taking etcd snapshot from %s", nodeName)
	if err := r.persistStatus(ctx, u); err != nil {
		return err
	}

	clearSnapshotFence := func(msg string) error {
		return r.clearNotDispatchedFence(ctx, u, 0, msg)
	}

	opCtx, cancel, err := r.grantDeadlineContext(ctx, liveAuth.expiresAt)
	if err != nil {
		err = r.classifyDeadlineErr(u, liveAuth.expiresAt, err)
		if pErr := clearSnapshotFence("EtcdSnapshot RPC was not dispatched"); pErr != nil {
			return pErr
		}
		return err
	}
	defer cancel()

	maxBytes := liveAuth.cfg.EffectiveMaxSnapshotBytes()
	cn := r.commonName(u, liveAuth.request.UID, "etcd-snapshot")
	cli, cleanup, err := r.ClientFactory.ForRole(opCtx, talos.RoleEtcdBackup, cn, liveAuth.expiresAt, []string{endpoint}, liveAuth.cfg.ServerCAPEM())
	if err != nil {
		err = r.classifyDeadlineErr(u, liveAuth.expiresAt, err)
		if pErr := clearSnapshotFence("EtcdSnapshot RPC was not dispatched"); pErr != nil {
			return pErr
		}
		if errors.Is(err, errRequestCancelled) {
			return err
		}
		u.Status.Nodes[0].Phase = v1alpha1.TalosNodePhaseFailed
		u.Status.Nodes[0].Message = err.Error()
		return r.persistFailure(ctx, u, err)
	}
	defer cleanup()

	var fetchAuthErr error
	dispatched := false
	res, err := WriteEtcdSnapshot(r.EtcdSnapshotDir, nodeName, liveAuth.request.UID, r.now(), maxBytes, func(dst io.Writer) (int64, error) {
		// Re-verify live authorization, pinned endpoint, and bound snapshot
		// policy right at the RPC boundary after filesystem setup.
		rpcAuth, authErr := r.authorizeRPCBoundary(opCtx, u, 0, nodeName, endpoint)
		if authErr != nil {
			fetchAuthErr = authErr
			return 0, authErr
		}
		rpcCtx, rpcCancel, deadlineErr := r.grantDeadlineContext(opCtx, rpcAuth.expiresAt)
		if deadlineErr != nil {
			fetchAuthErr = deadlineErr
			return 0, deadlineErr
		}
		defer rpcCancel()
		dispatched = true
		return cli.EtcdSnapshot(rpcCtx, endpoint, dst, rpcAuth.cfg.EffectiveMaxSnapshotBytes())
	})
	if fetchAuthErr != nil {
		fetchAuthErr = r.classifyDeadlineErr(u, liveAuth.expiresAt, fetchAuthErr)
		clearMsg := "EtcdSnapshot RPC was not dispatched"
		if errors.Is(fetchAuthErr, errAwaitingValidation) {
			clearMsg = "awaiting catalog validation before snapshot dispatch"
		} else if !errors.Is(fetchAuthErr, errRequestCancelled) && !errors.Is(fetchAuthErr, errValidationFailed) {
			clearMsg = "retrying authorization check before snapshot dispatch"
		}
		if pErr := clearSnapshotFence(clearMsg); pErr != nil {
			return pErr
		}
		if errors.Is(fetchAuthErr, errAwaitingValidation) || errors.Is(fetchAuthErr, errRequestCancelled) {
			return fetchAuthErr
		}
		if !errors.Is(fetchAuthErr, errValidationFailed) {
			return fmt.Errorf("%w: %w", errStatusPersist, fetchAuthErr)
		}
		u.Status.Nodes[0].Phase = v1alpha1.TalosNodePhaseFailed
		u.Status.Nodes[0].Message = fetchAuthErr.Error()
		return r.persistFailure(ctx, u, fetchAuthErr)
	}
	if err != nil {
		err = r.classifyDeadlineErr(u, liveAuth.expiresAt, err)
		if !dispatched {
			if pErr := clearSnapshotFence("EtcdSnapshot RPC was not dispatched"); pErr != nil {
				return pErr
			}
		}
		if errors.Is(err, errRequestCancelled) {
			return err
		}
		log.FromContext(ctx).Error(err, "etcd snapshot failed", "node", nodeName)
		safeMsg := SafeSnapshotError(err)
		u.Status.Nodes[0].Phase = v1alpha1.TalosNodePhaseFailed
		u.Status.Nodes[0].Message = safeMsg
		return r.persistFailure(ctx, u, errors.New(safeMsg))
	}

	done := metav1.NewTime(r.now())
	u.Status.CurrentNode = ""
	u.Status.EtcdSnapshot = &v1alpha1.TalosEtcdSnapshotStatus{
		Node:      res.Node,
		SizeBytes: res.SizeBytes,
		SHA256:    res.SHA256,
		FileName:  res.FileName,
	}
	u.Status.Nodes[0].Phase = v1alpha1.TalosNodePhaseSucceeded
	u.Status.Nodes[0].CompletedAt = &done
	u.Status.Nodes[0].Message = fmt.Sprintf("saved %s (%d bytes)", res.FileName, res.SizeBytes)
	u.Status.Message = fmt.Sprintf("saved etcd snapshot %s (%d bytes)", res.FileName, res.SizeBytes)
	if len(u.Status.Nodes) > 0 && u.Status.Nodes[0].DispatchedAt != nil {
		r.recordPendingCompletion(u, pendingCompletion{
			operation:     u.Spec.Operation,
			dispatchedAt:  *u.Status.Nodes[0].DispatchedAt,
			nodeName:      u.Status.Nodes[0].Name,
			endpoint:      u.Status.Nodes[0].Endpoint,
			completedAt:   done,
			nodeMessage:   u.Status.Nodes[0].Message,
			statusMessage: u.Status.Message,
			etcdSnapshot:  u.Status.EtcdSnapshot,
		})
	}
	return r.persistStatus(ctx, u)
}

func (r *Reconciler) reconcileClearFenceEvidence(ctx context.Context, u *v1alpha1.TalosUpgrade) (ctrl.Result, error) {
	ar, cfg, err := r.findPendingClearFenceGrant(ctx, u)
	if err != nil {
		return ctrl.Result{}, err
	}
	if ar == nil {
		if u.Status.Phase == "" {
			u.Status.Phase = v1alpha1.TalosUpgradePhaseWaitingForApproval
			u.Status.Message = "waiting for pending ClearFence AccessRequest to gather read-only evidence"
			if pErr := r.persistStatus(ctx, u); pErr != nil {
				if errors.Is(pErr, errAlreadyTerminal) {
					return ctrl.Result{}, nil
				}
				if errors.Is(pErr, errStaleStatusWrite) {
					return ctrl.Result{RequeueAfter: 100 * time.Millisecond}, nil
				}
				return ctrl.Result{}, pErr
			}
		}
		return ctrl.Result{}, nil
	}

	if u.Spec.ClearFence == nil || u.Spec.ClearFence.TargetUpgrade == "" {
		return ctrl.Result{}, nil
	}
	var target v1alpha1.TalosUpgrade
	targetKey := types.NamespacedName{Namespace: u.Namespace, Name: u.Spec.ClearFence.TargetUpgrade}
	if err := r.reader().Get(ctx, targetKey, &target); err != nil {
		if apierrors.IsNotFound(err) {
			u.Status.Phase = v1alpha1.TalosUpgradePhaseWaitingForApproval
			u.Status.Message = fmt.Sprintf("target TalosUpgrade %s/%s not found", targetKey.Namespace, targetKey.Name)
			if pErr := r.persistStatus(ctx, u); pErr != nil && !errors.Is(pErr, errAlreadyTerminal) {
				if errors.Is(pErr, errStaleStatusWrite) {
					return ctrl.Result{RequeueAfter: 100 * time.Millisecond}, nil
				}
				return ctrl.Result{}, pErr
			}
			return ctrl.Result{}, nil
		}
		return ctrl.Result{}, err
	}
	if !talos.IsFenceTargetEligible(&target) {
		u.Status.Phase = v1alpha1.TalosUpgradePhaseWaitingForApproval
		u.Status.Message = fmt.Sprintf("target TalosUpgrade %s/%s is not eligible for ClearFence (phase=%q, fenced=%v)",
			target.Namespace, target.Name, target.Status.Phase, talos.HasActiveFence(&target))
		if pErr := r.persistStatus(ctx, u); pErr != nil && !errors.Is(pErr, errAlreadyTerminal) {
			if errors.Is(pErr, errStaleStatusWrite) {
				return ctrl.Result{RequeueAfter: 100 * time.Millisecond}, nil
			}
			return ctrl.Result{}, pErr
		}
		return ctrl.Result{}, nil
	}

	ev, err := r.gatherClearFenceEvidence(ctx, u, ar, cfg, &target)
	if err != nil {
		return ctrl.Result{}, err
	}

	u.Status.Phase = v1alpha1.TalosUpgradePhaseWaitingForApproval
	u.Status.ClearFence = ev
	u.Status.Message = fmt.Sprintf("read-only evidence gathered for %s/%s; waiting for AccessRequest approval",
		target.Namespace, target.Name)
	if pErr := r.persistStatus(ctx, u); pErr != nil {
		if errors.Is(pErr, errAlreadyTerminal) {
			return ctrl.Result{}, nil
		}
		if errors.Is(pErr, errStaleStatusWrite) {
			return ctrl.Result{RequeueAfter: 100 * time.Millisecond}, nil
		}
		return ctrl.Result{}, pErr
	}
	return ctrl.Result{}, nil
}

func (r *Reconciler) findPendingClearFenceGrant(ctx context.Context, u *v1alpha1.TalosUpgrade) (*v1alpha1.AccessRequest, talos.GrantConfig, error) {
	var arList v1alpha1.AccessRequestList
	if err := r.reader().List(ctx, &arList, client.InNamespace(u.Namespace)); err != nil {
		return nil, talos.GrantConfig{}, fmt.Errorf("list AccessRequests for ClearFence evidence: %w", err)
	}
	wantTarget := talos.FormatControllerTarget(u.Name, u.UID)
	var matched *v1alpha1.AccessRequest
	for i := range arList.Items {
		ar := &arList.Items[i]
		if !ar.DeletionTimestamp.IsZero() || ar.Status.Phase != v1alpha1.PhasePending {
			continue
		}
		if ar.Spec.Target != wantTarget {
			continue
		}
		if ar.Spec.Requester != u.Spec.Requester || u.Spec.RequesterUID == "" || ar.Spec.RequesterUID != u.Spec.RequesterUID {
			continue
		}
		if matched == nil || ar.CreationTimestamp.Before(&matched.CreationTimestamp) ||
			(ar.CreationTimestamp.Equal(&matched.CreationTimestamp) && ar.UID < matched.UID) {
			matched = ar
		}
	}
	if matched == nil {
		return nil, talos.GrantConfig{}, nil
	}

	var ac v1alpha1.AccessCatalog
	if err := r.reader().Get(ctx, types.NamespacedName{Name: v1alpha1.DefaultAccessCatalogName}, &ac); err != nil {
		if apierrors.IsNotFound(err) {
			return nil, talos.GrantConfig{}, nil
		}
		return nil, talos.GrantConfig{}, fmt.Errorf("read AccessCatalog for ClearFence evidence: %w", err)
	}
	for _, g := range ac.Spec.Grants {
		if g.Name != matched.Spec.Grant || g.Provider != talos.ProviderName {
			continue
		}
		cfg, err := talos.ParseConfig(g)
		if err != nil {
			return nil, talos.GrantConfig{}, nil
		}
		if cfg.EffectiveMode() != talos.ModeController || cfg.Operation != v1alpha1.TalosOperationClearFence {
			return nil, talos.GrantConfig{}, nil
		}
		if err := talos.ValidateUpgradeAgainstConfig(u, cfg, r.EtcdSnapshotDir); err != nil {
			return nil, talos.GrantConfig{}, nil
		}
		return matched, cfg, nil
	}
	return nil, talos.GrantConfig{}, nil
}

type fencedTargetNode struct {
	name         string
	endpoint     string
	dispatchedAt *metav1.Time
	preBootID    string
	nodeIdentity string
	hardwareUUID string
}

func (r *Reconciler) gatherClearFenceEvidence(
	ctx context.Context,
	u *v1alpha1.TalosUpgrade,
	ar *v1alpha1.AccessRequest,
	cfg talos.GrantConfig,
	target *v1alpha1.TalosUpgrade,
) (*v1alpha1.TalosClearFenceEvidence, error) {
	if r.ClientFactory == nil {
		return nil, errors.New("talos client factory is not configured")
	}

	fenced := collectFencedNodes(target, cfg)

	etcdMap := cfg.EffectiveEtcdEndpoints()
	etcdEndpoints := make([]string, 0, len(etcdMap))
	etcdEndpointSet := make(map[string]struct{}, len(etcdMap))
	for _, n := range talos.SortedEndpointNames(etcdMap) {
		ep := etcdMap[n]
		etcdEndpoints = append(etcdEndpoints, ep)
		etcdEndpointSet[ep] = struct{}{}
	}
	slices.Sort(etcdEndpoints)

	var readerEndpoints []string
	allowedByName := cfg.Endpoints
	for _, fn := range fenced {
		if allowedEP, ok := allowedByName[fn.name]; ok && (fn.endpoint == "" || fn.endpoint == allowedEP) {
			readerEndpoints = append(readerEndpoints, allowedEP)
		}
	}
	readerEndpoints = mergeUniqueEndpoints(readerEndpoints, etcdEndpoints)

	now := r.now().UTC().Truncate(time.Second)
	expiresAt := now.Add(clearFenceEvidenceTimeout)
	opCtx, cancel := context.WithTimeout(ctx, clearFenceEvidenceTimeout)
	defer cancel()

	// Strictly read-only os:reader certificate scoped only to grant endpoints.
	cn := r.commonName(u, ar.UID, "clear-fence-evidence")
	cli, cleanup, err := r.ClientFactory.ForRole(opCtx, talos.RoleReader, cn, expiresAt, readerEndpoints, cfg.ServerCAPEM())
	if err != nil {
		return nil, fmt.Errorf("create os:reader client for ClearFence evidence: %w", err)
	}
	defer cleanup()

	ev := &v1alpha1.TalosClearFenceEvidence{
		TargetUpgrade:    target.Name,
		TargetUpgradeUID: target.UID,
		TargetOperation:  target.Spec.Operation,
		TargetPhase:      target.Status.Phase,
		GatheredAt:       metav1.NewTime(now),
	}

	var etcdHealth EtcdHealth
	var etcdErr error
	if len(etcdEndpoints) > 0 {
		etcdHealth, etcdErr = cli.EtcdHealth(opCtx, etcdEndpoints)
		if etcdErr != nil {
			errStr := "error: " + truncateMessage(etcdErr.Error())
			ev.EtcdMembership = errStr
			ev.EtcdHealth = errStr
		} else {
			if len(etcdHealth.MemberDetails) > 0 {
				ev.EtcdMembership = truncateMessage(fmt.Sprintf("%d voting members: %s",
					etcdHealth.Members, strings.Join(etcdHealth.MemberDetails, ", ")))
			} else {
				ev.EtcdMembership = fmt.Sprintf("%d voting members", etcdHealth.Members)
			}
			healthSummary := fmt.Sprintf("%d/%d healthy", etcdHealth.HealthyMembers, etcdHealth.Members)
			if len(etcdHealth.Errors) > 0 {
				healthSummary += "; errors: " + strings.Join(etcdHealth.Errors, "; ")
			}
			ev.EtcdHealth = truncateMessage(healthSummary)
		}
	}

	var kubeNodesByIP map[string]*corev1.Node
	var kubeListErr error
	var nodeList corev1.NodeList
	if err := r.reader().List(opCtx, &nodeList); err != nil {
		kubeListErr = err
	} else {
		kubeNodesByIP = make(map[string]*corev1.Node, len(nodeList.Items))
		for i := range nodeList.Items {
			n := &nodeList.Items[i]
			if ip := nodeSDKAddress(n); ip != "" {
				kubeNodesByIP[ip] = n
			}
		}
	}

	ev.Nodes = make([]v1alpha1.TalosFenceNodeEvidence, 0, len(fenced))
	for _, fn := range fenced {
		ne := v1alpha1.TalosFenceNodeEvidence{
			Name:      fn.name,
			Endpoint:  fn.endpoint,
			PreBootID: fn.preBootID,
		}
		if fn.dispatchedAt != nil && !fn.dispatchedAt.IsZero() {
			t := metav1.NewTime(fn.dispatchedAt.UTC().Truncate(time.Second))
			ne.DispatchedAt = &t
		}

		allowedEP, allowed := allowedByName[fn.name]
		if !allowed {
			ne.TalosVersion = "error: node not in ClearFence grant config.endpoints"
			ne.PostBootID = "error: node not in ClearFence grant config.endpoints"
			ne.ServiceHealth = "error: node not in ClearFence grant config.endpoints"
		} else if fn.endpoint != "" && fn.endpoint != allowedEP {
			ne.TalosVersion = fmt.Sprintf("error: fenced endpoint %s does not match ClearFence grant endpoint %s", fn.endpoint, allowedEP)
			ne.PostBootID = ne.TalosVersion
			ne.ServiceHealth = ne.TalosVersion
		} else {
			ep := allowedEP
			ne.Endpoint = ep
			if ver, vErr := cli.NodeVersion(opCtx, ep); vErr != nil {
				ne.TalosVersion = "error: " + truncateMessage(vErr.Error())
			} else {
				ne.TalosVersion = ver
			}
			if proof, pErr := cli.NodeBootProof(opCtx, ep); pErr != nil {
				ne.PostBootID = "error: " + truncateMessage(pErr.Error())
			} else {
				ne.PostBootID = proof.BootID
				identityMismatch := fn.nodeIdentity != "" && proof.Identity != "" && proof.Identity != fn.nodeIdentity
				uuidMismatch := fn.hardwareUUID != "" && proof.HardwareUUID != "" && proof.HardwareUUID != fn.hardwareUUID
				if uuidMismatch {
					ne.PostBootID = truncateMessage(fmt.Sprintf("%s (hardware UUID mismatch: got %q, expected %q)",
						proof.BootID, proof.HardwareUUID, fn.hardwareUUID))
				} else if identityMismatch {
					ne.PostBootID = truncateMessage(fmt.Sprintf("%s (identity mismatch: got %q, expected %q)",
						proof.BootID, proof.Identity, fn.nodeIdentity))
				}
				if fn.preBootID != "" {
					if identityMismatch || uuidMismatch {
						f := false
						ne.Rebooted = &f
					} else if rb, rbErr := bootProofIndicatesReboot(fn.preBootID, proof.BootID); rbErr == nil {
						ne.Rebooted = &rb
					}
				}
			}
			if sErr := cli.ServicesHealthy(opCtx, ep); sErr != nil {
				ne.ServiceHealth = "unhealthy: " + truncateMessage(sErr.Error())
			} else {
				ne.ServiceHealth = "healthy"
			}
		}

		if _, isEtcd := etcdEndpointSet[ne.Endpoint]; isEtcd {
			ne.EtcdMembership = ev.EtcdMembership
			if etcdErr != nil {
				ne.EtcdHealth = ev.EtcdHealth
			} else if epStatus, ok := etcdHealth.EndpointStatus[ne.Endpoint]; ok && epStatus != "" {
				ne.EtcdHealth = truncateMessage(epStatus)
			} else {
				ne.EtcdHealth = ev.EtcdHealth
			}
		} else {
			ne.EtcdMembership = truncateMessage("not an etcd endpoint; cluster: " + ev.EtcdMembership)
			ne.EtcdHealth = truncateMessage("not an etcd endpoint; cluster: " + ev.EtcdHealth)
		}

		if kubeListErr != nil {
			ne.KubeNodeReady = "error: " + truncateMessage(kubeListErr.Error())
		} else if kn, ok := kubeNodesByIP[talos.EndpointHost(ne.Endpoint)]; ok {
			ne.KubeNodeName = kn.Name
			ne.KubeNodeReady = string(nodeReadyConditionStatus(kn))
			ne.KubeletVersion = kn.Status.NodeInfo.KubeletVersion
		} else {
			ne.KubeNodeReady = "not found"
		}

		ev.Nodes = append(ev.Nodes, ne)
	}

	return ev, nil
}

func collectFencedNodes(target *v1alpha1.TalosUpgrade, cfg talos.GrantConfig) []fencedTargetNode {
	if target.Spec.Operation == v1alpha1.TalosOperationUpgradeK8s {
		var dispatchedAt *metav1.Time
		for i := range target.Status.Nodes {
			if target.Status.Nodes[i].DispatchedAt != nil && target.Status.Nodes[i].Phase != v1alpha1.TalosNodePhaseSucceeded {
				dispatchedAt = target.Status.Nodes[i].DispatchedAt
				break
			}
		}
		epMap := target.Status.ApprovedEndpoints
		if len(epMap) == 0 {
			epMap = cfg.Endpoints
		}
		names := talos.SortedEndpointNames(epMap)
		out := make([]fencedTargetNode, 0, len(names))
		for _, n := range names {
			out = append(out, fencedTargetNode{
				name:         n,
				endpoint:     epMap[n],
				dispatchedAt: dispatchedAt,
			})
		}
		return out
	}

	var out []fencedTargetNode
	for i := range target.Status.Nodes {
		ns := target.Status.Nodes[i]
		if ns.DispatchedAt == nil || ns.Phase == v1alpha1.TalosNodePhaseSucceeded {
			continue
		}
		ep := ns.Endpoint
		if ep == "" {
			ep = target.Status.ApprovedEndpoints[ns.Name]
		}
		out = append(out, fencedTargetNode{
			name:         ns.Name,
			endpoint:     ep,
			dispatchedAt: ns.DispatchedAt,
			preBootID:    ns.PreBootID,
			nodeIdentity: ns.NodeIdentity,
			hardwareUUID: ns.HardwareUUID,
		})
	}
	return out
}

func nodeReadyConditionStatus(node *corev1.Node) corev1.ConditionStatus {
	for _, cond := range node.Status.Conditions {
		if cond.Type == corev1.NodeReady {
			return cond.Status
		}
	}
	return corev1.ConditionUnknown
}

// executeClearFence marks the named fenced TalosUpgrade as FenceCleared and
// releases its controller finalizer after live authorization verification. It
// never creates a Talos client or calls any mutating Talos RPC.
func (r *Reconciler) executeClearFence(ctx context.Context, u *v1alpha1.TalosUpgrade, auth *authorizedContext) error {
	if u.Spec.ClearFence == nil || u.Spec.ClearFence.TargetUpgrade == "" {
		return r.persistFailure(ctx, u, errors.New("ClearFence requires spec.clearFence.targetUpgrade"))
	}
	if u.Status.ClearFence == nil || u.Status.ClearFence.TargetUpgradeUID == "" {
		return r.persistFailure(ctx, u, errors.New("ClearFence cannot execute without gathered read-only evidence"))
	}

	targetKey := types.NamespacedName{Namespace: u.Namespace, Name: u.Spec.ClearFence.TargetUpgrade}

	var clearedTarget *v1alpha1.TalosUpgrade
	const maxAttempts = 4
	for attempt := 0; attempt < maxAttempts; attempt++ {
		readCtx, cancelRead, err := r.boundedClearFenceContext(ctx, auth.expiresAt)
		if err != nil {
			return err
		}
		var target v1alpha1.TalosUpgrade
		getErr := r.reader().Get(readCtx, targetKey, &target)
		cancelRead()
		if getErr != nil {
			if apierrors.IsNotFound(getErr) {
				return r.persistFailure(ctx, u, fmt.Errorf("target TalosUpgrade %s/%s not found", targetKey.Namespace, targetKey.Name))
			}
			getErr = r.classifyDeadlineErr(u, auth.expiresAt, getErr)
			if errors.Is(getErr, errRequestCancelled) {
				return getErr
			}
			return fmt.Errorf("%w: %w", errStatusPersist, getErr)
		}
		if target.UID != u.Status.ClearFence.TargetUpgradeUID {
			return r.persistFailure(ctx, u, fmt.Errorf("target TalosUpgrade %s/%s UID %q does not match approved evidence UID %q",
				target.Namespace, target.Name, target.UID, u.Status.ClearFence.TargetUpgradeUID))
		}
		if target.Status.FenceCleared != nil {
			if target.Status.FenceCleared.ClearedByUID != u.UID {
				return r.persistFailure(ctx, u, fmt.Errorf("target TalosUpgrade %s/%s fence was already cleared by %s",
					target.Namespace, target.Name, target.Status.FenceCleared.ClearedBy))
			}
			if target.Status.Phase.IsTerminal() {
				clearedTarget = &target
				break
			}
		} else if !talos.IsFenceTargetEligible(&target) {
			return r.persistFailure(ctx, u, fmt.Errorf("target TalosUpgrade %s/%s is not eligible to clear fence (phase=%q, fenced=%v)",
				target.Namespace, target.Name, target.Status.Phase, talos.HasActiveFence(&target)))
		}

		// Recheck live authorization (release, revocation, expiry, plan) after
		// reading the target and on every conflict retry, immediately before
		// the fence status write.
		liveAuth, err := r.verifyLiveAuthorizationWithWait(ctx, u, auth.expiresAt)
		if err != nil {
			err = r.classifyDeadlineErr(u, auth.expiresAt, err)
			if errors.Is(err, errRequestCancelled) || errors.Is(err, errAwaitingValidation) {
				return err
			}
			return r.persistFailure(ctx, u, err)
		}

		clearedAt := metav1.NewTime(r.now().UTC().Truncate(time.Second))
		if target.Status.FenceCleared == nil {
			target.Status.FenceCleared = &v1alpha1.TalosFenceClearedStatus{
				ClearedBy:         u.Name,
				ClearedByUID:      u.UID,
				AccessRequestName: liveAuth.request.Name,
				AccessRequestUID:  liveAuth.request.UID,
				ClearedAt:         clearedAt,
			}
		}
		if !target.Status.Phase.IsTerminal() {
			msg := fmt.Sprintf("dispatch fence cleared by ClearFence %s/%s", u.Namespace, u.Name)
			target.Status.Phase = v1alpha1.TalosUpgradePhaseCancelled
			target.Status.CurrentNode = ""
			target.Status.CompletedAt = &clearedAt
			target.Status.Message = truncateMessage(msg)
			for i := range target.Status.Nodes {
				if target.Status.Nodes[i].Phase == v1alpha1.TalosNodePhasePending {
					target.Status.Nodes[i].Phase = v1alpha1.TalosNodePhaseSkipped
					target.Status.Nodes[i].Message = "skipped: dispatch fence cleared"
				}
			}
			meta.SetStatusCondition(&target.Status.Conditions, metav1.Condition{
				Type:               v1alpha1.ConditionTalosUpgradeComplete,
				Status:             metav1.ConditionFalse,
				ObservedGeneration: target.Generation,
				Reason:             string(v1alpha1.TalosUpgradePhaseCancelled),
				Message:            target.Status.Message,
			})
		}

		writeCtx, cancelWrite, err := r.boundedClearFenceContext(ctx, liveAuth.expiresAt)
		if err != nil {
			return err
		}
		updateErr := r.Status().Update(writeCtx, &target)
		cancelWrite()
		if updateErr != nil {
			if apierrors.IsConflict(updateErr) {
				if attempt == maxAttempts-1 {
					return errStaleStatusWrite
				}
				continue
			}
			updateErr = r.classifyDeadlineErr(u, liveAuth.expiresAt, updateErr)
			if errors.Is(updateErr, errRequestCancelled) {
				return updateErr
			}
			return fmt.Errorf("%w: clear fence on target TalosUpgrade %s/%s: %w", errStatusPersist, target.Namespace, target.Name, updateErr)
		}
		clearedTarget = &target
		break
	}

	r.CancelActiveOnly(clearedTarget.UID, clearedTarget.Status.AccessRequestUID)
	r.clearUpgradeState(clearedTarget.UID, clearedTarget.Status.AccessRequestUID)
	if err := r.removeFinalizer(ctx, clearedTarget); err != nil {
		return err
	}

	u.Status.Message = fmt.Sprintf("cleared dispatch fence on TalosUpgrade %s/%s", targetKey.Namespace, targetKey.Name)
	return nil
}

func (r *Reconciler) boundedClearFenceContext(parent context.Context, expiresAt time.Time) (context.Context, context.CancelFunc, error) {
	if err := parent.Err(); err != nil {
		return nil, nil, fmt.Errorf("%w: %w", errRequestCancelled, err)
	}
	remaining := expiresAt.Sub(r.now())
	if remaining <= 0 {
		return nil, nil, fmt.Errorf("%w: AccessRequest grant expired", errRequestCancelled)
	}
	timeout := min(remaining, statusPersistTimeout)
	opCtx, cancel := context.WithTimeout(parent, timeout)
	return opCtx, cancel, nil
}

func (r *Reconciler) reconcileRollbackEvidence(ctx context.Context, u *v1alpha1.TalosUpgrade) (ctrl.Result, error) {
	ar, cfg, err := r.findPendingRollbackGrant(ctx, u)
	if err != nil {
		return ctrl.Result{}, err
	}
	if ar == nil {
		if u.Status.Phase == "" {
			u.Status.Phase = v1alpha1.TalosUpgradePhaseWaitingForApproval
			u.Status.Message = "waiting for pending Rollback AccessRequest to gather read-only evidence"
			if pErr := r.persistStatus(ctx, u); pErr != nil {
				if errors.Is(pErr, errAlreadyTerminal) {
					return ctrl.Result{}, nil
				}
				if errors.Is(pErr, errStaleStatusWrite) {
					return ctrl.Result{RequeueAfter: 100 * time.Millisecond}, nil
				}
				return ctrl.Result{}, pErr
			}
		}
		return ctrl.Result{}, nil
	}

	if u.Spec.Rollback == nil || u.Spec.Rollback.TargetUpgrade == "" || len(u.Spec.Nodes) != 1 {
		return ctrl.Result{}, nil
	}
	var target v1alpha1.TalosUpgrade
	targetKey := types.NamespacedName{Namespace: u.Namespace, Name: u.Spec.Rollback.TargetUpgrade}
	if err := r.reader().Get(ctx, targetKey, &target); err != nil {
		if apierrors.IsNotFound(err) {
			u.Status.Phase = v1alpha1.TalosUpgradePhaseWaitingForApproval
			u.Status.Message = fmt.Sprintf("target UpgradeOS %s/%s not found", targetKey.Namespace, targetKey.Name)
			if pErr := r.persistStatus(ctx, u); pErr != nil && !errors.Is(pErr, errAlreadyTerminal) {
				if errors.Is(pErr, errStaleStatusWrite) {
					return ctrl.Result{RequeueAfter: 100 * time.Millisecond}, nil
				}
				return ctrl.Result{}, pErr
			}
			return ctrl.Result{}, nil
		}
		return ctrl.Result{}, err
	}

	versions, err := talos.ValidateRollbackTarget(u, &target, cfg)
	if err != nil {
		u.Status.Phase = v1alpha1.TalosUpgradePhaseWaitingForApproval
		u.Status.Message = truncateMessage(err.Error())
		r.setPreFlightCondition(u, false, err.Error())
		if pErr := r.persistStatus(ctx, u); pErr != nil && !errors.Is(pErr, errAlreadyTerminal) {
			if errors.Is(pErr, errStaleStatusWrite) {
				return ctrl.Result{RequeueAfter: 100 * time.Millisecond}, nil
			}
			return ctrl.Result{}, pErr
		}
		return ctrl.Result{}, nil
	}

	if lineageErr, apiErr := r.checkRollbackLineage(ctx, u, &target); apiErr != nil {
		return ctrl.Result{}, apiErr
	} else if lineageErr != nil {
		msg := "rollback precondition not met: " + lineageErr.Error()
		u.Status.Phase = v1alpha1.TalosUpgradePhaseWaitingForApproval
		u.Status.CurrentVersion = versions.TargetVersion.String()
		u.Status.TargetVersion = versions.FromVersion.String()
		u.Status.Message = truncateMessage(msg)
		r.setPreFlightCondition(u, false, lineageErr.Error())
		if pErr := r.persistStatus(ctx, u); pErr != nil && !errors.Is(pErr, errAlreadyTerminal) {
			if errors.Is(pErr, errStaleStatusWrite) {
				return ctrl.Result{RequeueAfter: 100 * time.Millisecond}, nil
			}
			return ctrl.Result{}, pErr
		}
		return ctrl.Result{}, nil
	}

	ev, precondErr, err := r.gatherRollbackEvidence(ctx, u, ar, cfg, &target, versions)
	if err != nil {
		return ctrl.Result{}, err
	}
	if precondErr != nil {
		msg := "rollback precondition not met: " + precondErr.Error()
		u.Status.Phase = v1alpha1.TalosUpgradePhaseWaitingForApproval
		u.Status.CurrentVersion = versions.TargetVersion.String()
		u.Status.TargetVersion = versions.FromVersion.String()
		u.Status.Message = truncateMessage(msg)
		r.setPreFlightCondition(u, false, precondErr.Error())
		if pErr := r.persistStatus(ctx, u); pErr != nil && !errors.Is(pErr, errAlreadyTerminal) {
			if errors.Is(pErr, errStaleStatusWrite) {
				return ctrl.Result{RequeueAfter: 100 * time.Millisecond}, nil
			}
			return ctrl.Result{}, pErr
		}
		return ctrl.Result{RequeueAfter: r.pollInterval()}, nil
	}

	u.Status.Phase = v1alpha1.TalosUpgradePhaseWaitingForApproval
	u.Status.CurrentVersion = versions.TargetVersion.String()
	u.Status.TargetVersion = versions.FromVersion.String()
	u.Status.Rollback = ev
	u.Status.Message = fmt.Sprintf("read-only rollback evidence gathered for %s (%s -> %s); waiting for AccessRequest approval",
		u.Spec.Nodes[0], versions.TargetVersion, versions.FromVersion)
	r.setPreFlightCondition(u, true, fmt.Sprintf("preconditions verified for rollback on %s (%s -> %s)",
		u.Spec.Nodes[0], versions.TargetVersion, versions.FromVersion))
	if pErr := r.persistStatus(ctx, u); pErr != nil {
		if errors.Is(pErr, errAlreadyTerminal) {
			return ctrl.Result{}, nil
		}
		if errors.Is(pErr, errStaleStatusWrite) {
			return ctrl.Result{RequeueAfter: 100 * time.Millisecond}, nil
		}
		return ctrl.Result{}, pErr
	}
	return ctrl.Result{}, nil
}

func (r *Reconciler) findPendingRollbackGrant(ctx context.Context, u *v1alpha1.TalosUpgrade) (*v1alpha1.AccessRequest, talos.GrantConfig, error) {
	var arList v1alpha1.AccessRequestList
	if err := r.reader().List(ctx, &arList, client.InNamespace(u.Namespace)); err != nil {
		return nil, talos.GrantConfig{}, fmt.Errorf("list AccessRequests for Rollback evidence: %w", err)
	}
	wantTarget := talos.FormatControllerTarget(u.Name, u.UID)
	var matched *v1alpha1.AccessRequest
	for i := range arList.Items {
		ar := &arList.Items[i]
		if !ar.DeletionTimestamp.IsZero() || ar.Status.Phase != v1alpha1.PhasePending {
			continue
		}
		if ar.Spec.Target != wantTarget {
			continue
		}
		if ar.Spec.Requester != u.Spec.Requester || u.Spec.RequesterUID == "" || ar.Spec.RequesterUID != u.Spec.RequesterUID {
			continue
		}
		if matched == nil || ar.CreationTimestamp.Before(&matched.CreationTimestamp) ||
			(ar.CreationTimestamp.Equal(&matched.CreationTimestamp) && ar.UID < matched.UID) {
			matched = ar
		}
	}
	if matched == nil {
		return nil, talos.GrantConfig{}, nil
	}

	var ac v1alpha1.AccessCatalog
	if err := r.reader().Get(ctx, types.NamespacedName{Name: v1alpha1.DefaultAccessCatalogName}, &ac); err != nil {
		if apierrors.IsNotFound(err) {
			return nil, talos.GrantConfig{}, nil
		}
		return nil, talos.GrantConfig{}, fmt.Errorf("read AccessCatalog for Rollback evidence: %w", err)
	}
	for _, g := range ac.Spec.Grants {
		if g.Name != matched.Spec.Grant || g.Provider != talos.ProviderName {
			continue
		}
		cfg, err := talos.ParseConfig(g)
		if err != nil {
			return nil, talos.GrantConfig{}, nil
		}
		if cfg.EffectiveMode() != talos.ModeController || cfg.Operation != v1alpha1.TalosOperationRollback {
			return nil, talos.GrantConfig{}, nil
		}
		if err := talos.ValidateUpgradeAgainstConfig(u, cfg, r.EtcdSnapshotDir); err != nil {
			return nil, talos.GrantConfig{}, nil
		}
		return matched, cfg, nil
	}
	return nil, talos.GrantConfig{}, nil
}

func (r *Reconciler) checkRollbackLineage(ctx context.Context, u, target *v1alpha1.TalosUpgrade) (lineageErr error, apiErr error) {
	var cm corev1.ConfigMap
	var cmPtr *corev1.ConfigMap
	if err := r.reader().Get(ctx, talos.BootLineageKey(), &cm); err == nil {
		cmPtr = &cm
	} else if !apierrors.IsNotFound(err) {
		return nil, fmt.Errorf("read boot lineage ConfigMap %s: %w", talos.BootLineageKey(), err)
	}
	if err := talos.ValidateRollbackBootLineage(u, target, cmPtr); err != nil {
		return err, nil
	}
	return nil, nil
}

func (r *Reconciler) recordUpgradeOSBootLineage(ctx context.Context, entry talos.BootLineageEntry) error {
	writeCtx, cancel := context.WithTimeout(ctx, statusPersistTimeout)
	defer cancel()

	key := talos.BootLineageKey()
	const maxAttempts = 5
	for attempt := 0; attempt < maxAttempts; attempt++ {
		var cm corev1.ConfigMap
		err := r.reader().Get(writeCtx, key, &cm)
		if apierrors.IsNotFound(err) {
			fresh := corev1.ConfigMap{
				ObjectMeta: metav1.ObjectMeta{
					Namespace: key.Namespace,
					Name:      key.Name,
					Labels:    talos.BootLineageLabels(),
				},
			}
			if err := talos.SetBootLineageEntry(&fresh, entry); err != nil {
				return err
			}
			if err := r.Create(writeCtx, &fresh); err != nil {
				if apierrors.IsAlreadyExists(err) {
					continue
				}
				return err
			}
			return nil
		}
		if err != nil {
			return err
		}
		if cm.Labels == nil {
			cm.Labels = talos.BootLineageLabels()
		} else {
			for k, v := range talos.BootLineageLabels() {
				cm.Labels[k] = v
			}
		}
		if err := talos.SetBootLineageEntry(&cm, entry); err != nil {
			return err
		}
		if err := r.Update(writeCtx, &cm); err != nil {
			if apierrors.IsConflict(err) {
				continue
			}
			return err
		}
		return nil
	}
	return fmt.Errorf("conflict updating boot lineage ConfigMap %s after %d attempts", key, maxAttempts)
}

func targetUpgradeLineageEntry(target *v1alpha1.TalosUpgrade, nodeName, hardwareUUID string) (talos.BootLineageEntry, error) {
	for i := range target.Status.Nodes {
		ns := target.Status.Nodes[i]
		if ns.Name != nodeName {
			continue
		}
		if ns.DispatchedAt == nil || ns.DispatchedAt.IsZero() {
			return talos.BootLineageEntry{}, fmt.Errorf("target UpgradeOS %s/%s has no dispatchedAt for node %q", target.Namespace, target.Name, nodeName)
		}
		if ns.HardwareUUID != hardwareUUID {
			return talos.BootLineageEntry{}, fmt.Errorf("target UpgradeOS %s/%s hardwareUUID %q does not match %q", target.Namespace, target.Name, ns.HardwareUUID, hardwareUUID)
		}
		return talos.BootLineageEntry{
			HardwareUUID:    ns.HardwareUUID,
			NodeIdentity:    ns.NodeIdentity,
			TalosUpgradeUID: target.UID,
			Operation:       v1alpha1.TalosOperationUpgradeOS,
			DispatchedAt:    ns.DispatchedAt.UTC(),
		}, nil
	}
	return talos.BootLineageEntry{}, fmt.Errorf("target UpgradeOS %s/%s has no status entry for node %q", target.Namespace, target.Name, nodeName)
}

func (r *Reconciler) recordRollbackBootLineage(
	ctx context.Context,
	u, target *v1alpha1.TalosUpgrade,
	entry talos.BootLineageEntry,
) (prev talos.BootLineageEntry, lineageErr error, apiErr error) {
	writeCtx, cancel := context.WithTimeout(ctx, statusPersistTimeout)
	defer cancel()

	key := talos.BootLineageKey()
	const maxAttempts = 5
	for attempt := 0; attempt < maxAttempts; attempt++ {
		var cm corev1.ConfigMap
		err := r.reader().Get(writeCtx, key, &cm)
		if apierrors.IsNotFound(err) {
			return talos.BootLineageEntry{}, talos.ValidateRollbackBootLineage(u, target, nil), nil
		}
		if err != nil {
			return talos.BootLineageEntry{}, nil, err
		}
		if lErr := talos.ValidateRollbackBootLineage(u, target, &cm); lErr != nil {
			return talos.BootLineageEntry{}, lErr, nil
		}
		cur, ok, lErr := talos.GetBootLineageEntry(&cm, entry.HardwareUUID)
		if lErr != nil {
			return talos.BootLineageEntry{}, lErr, nil
		}
		if ok && cur.TalosUpgradeUID == u.UID && cur.Operation == v1alpha1.TalosOperationRollback {
			targetEntry, tErr := targetUpgradeLineageEntry(target, u.Spec.Nodes[0], entry.HardwareUUID)
			if tErr != nil {
				return talos.BootLineageEntry{}, tErr, nil
			}
			return targetEntry, nil, nil
		}
		if !ok || cur.TalosUpgradeUID != target.UID || cur.Operation != v1alpha1.TalosOperationUpgradeOS {
			return talos.BootLineageEntry{}, fmt.Errorf("hardware UUID %q boot lineage does not match target UpgradeOS %s/%s UID %q",
				entry.HardwareUUID, target.Namespace, target.Name, target.UID), nil
		}
		prev = cur
		if cm.Labels == nil {
			cm.Labels = talos.BootLineageLabels()
		} else {
			for k, v := range talos.BootLineageLabels() {
				cm.Labels[k] = v
			}
		}
		if err := talos.SetBootLineageEntry(&cm, entry); err != nil {
			return talos.BootLineageEntry{}, nil, err
		}
		if err := r.Update(writeCtx, &cm); err != nil {
			if apierrors.IsConflict(err) {
				continue
			}
			return talos.BootLineageEntry{}, nil, err
		}
		return prev, nil, nil
	}
	return talos.BootLineageEntry{}, nil, fmt.Errorf("conflict updating boot lineage ConfigMap %s after %d attempts", key, maxAttempts)
}

// restoreRollbackBootLineage compare-and-swaps the boot lineage entry for
// prev.HardwareUUID back from rollbackUID to prev (the target UpgradeOS entry)
// after a Rollback ends with its RPC known not sent and its fence released.
// If the entry no longer belongs to rollbackUID or the update fails, it leaves
// the ConfigMap untouched (fail closed) and returns the error.
func (r *Reconciler) restoreRollbackBootLineage(
	ctx context.Context,
	rollbackUID types.UID,
	prev talos.BootLineageEntry,
) error {
	if rollbackUID == "" {
		return errors.New("cannot restore boot lineage without rollback UID")
	}
	if err := talos.ValidateBootLineageEntry(prev); err != nil {
		return fmt.Errorf("invalid target boot lineage entry: %w", err)
	}

	writeCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), statusPersistTimeout)
	defer cancel()

	key := talos.BootLineageKey()
	const maxAttempts = 5
	for attempt := 0; attempt < maxAttempts; attempt++ {
		var cm corev1.ConfigMap
		if err := r.reader().Get(writeCtx, key, &cm); err != nil {
			return fmt.Errorf("read boot lineage ConfigMap %s: %w", key, err)
		}
		cur, ok, err := talos.GetBootLineageEntry(&cm, prev.HardwareUUID)
		if err != nil {
			return err
		}
		if !ok {
			return fmt.Errorf("boot lineage entry for hardware UUID %q is missing", prev.HardwareUUID)
		}
		if cur.TalosUpgradeUID == prev.TalosUpgradeUID && cur.Operation == prev.Operation {
			return nil
		}
		if cur.TalosUpgradeUID != rollbackUID || cur.Operation != v1alpha1.TalosOperationRollback {
			return fmt.Errorf("boot lineage entry for hardware UUID %q changed concurrently to %s UID %q (expected Rollback UID %q)",
				prev.HardwareUUID, cur.Operation, cur.TalosUpgradeUID, rollbackUID)
		}
		if cm.Labels == nil {
			cm.Labels = talos.BootLineageLabels()
		} else {
			for k, v := range talos.BootLineageLabels() {
				cm.Labels[k] = v
			}
		}
		if err := talos.SetBootLineageEntry(&cm, prev); err != nil {
			return err
		}
		if err := r.Update(writeCtx, &cm); err != nil {
			if apierrors.IsConflict(err) {
				continue
			}
			return fmt.Errorf("update boot lineage ConfigMap %s: %w", key, err)
		}
		return nil
	}
	return fmt.Errorf("conflict restoring boot lineage ConfigMap %s after %d attempts", key, maxAttempts)
}

func rollbackPeerAndEtcdTargets(
	targetNode string,
	targetEndpoint string,
	grantEndpoints map[string]string,
	etcdEndpointsMap map[string]string,
) (otherNodes map[string]string, otherEtcdEndpoints []string, targetIsEtcdMember bool, targetEtcdEndpoint string) {
	targetHosts := map[string]struct{}{
		talos.CanonicalEndpointHost(targetEndpoint): {},
	}
	if ep, ok := etcdEndpointsMap[targetNode]; ok && ep != "" {
		targetIsEtcdMember = true
		targetEtcdEndpoint = ep
		targetHosts[talos.CanonicalEndpointHost(ep)] = struct{}{}
	}

	otherNodes = make(map[string]string)
	seenPeerHosts := make(map[string]struct{}, len(grantEndpoints))
	for _, name := range talos.SortedEndpointNames(grantEndpoints) {
		ep := grantEndpoints[name]
		host := talos.CanonicalEndpointHost(ep)
		if name == targetNode {
			continue
		}
		if _, isTarget := targetHosts[host]; isTarget {
			continue
		}
		otherNodes[name] = ep
		seenPeerHosts[host] = struct{}{}
	}

	seenEtcd := make(map[string]struct{}, len(etcdEndpointsMap))
	for _, name := range talos.SortedEndpointNames(etcdEndpointsMap) {
		ep := etcdEndpointsMap[name]
		host := talos.CanonicalEndpointHost(ep)
		if name == targetNode {
			targetIsEtcdMember = true
			if targetEtcdEndpoint == "" {
				targetEtcdEndpoint = ep
			}
			continue
		}
		if _, isTarget := targetHosts[host]; isTarget {
			targetIsEtcdMember = true
			if targetEtcdEndpoint == "" {
				targetEtcdEndpoint = ep
			}
			continue
		}
		if _, dup := seenEtcd[ep]; !dup {
			seenEtcd[ep] = struct{}{}
			otherEtcdEndpoints = append(otherEtcdEndpoints, ep)
		}
		if _, exists := otherNodes[name]; !exists {
			if _, covered := seenPeerHosts[host]; !covered {
				seenPeerHosts[host] = struct{}{}
				otherNodes[name] = ep
			}
		}
	}
	slices.Sort(otherEtcdEndpoints)
	return otherNodes, otherEtcdEndpoints, targetIsEtcdMember, targetEtcdEndpoint
}

func validateOtherEtcdQuorum(
	targetNode string,
	targetIdentity string,
	targetIsEtcdMember bool,
	otherEtcdEndpoints []string,
	etcd EtcdHealth,
	requireFullQuorum bool,
) error {
	if len(otherEtcdEndpoints) == 0 {
		return fmt.Errorf("cannot preserve etcd quorum without %s: no other etcd endpoints configured", targetNode)
	}
	if etcd.Members <= 0 {
		return fmt.Errorf("etcd health check without %s reported 0 voting members", targetNode)
	}
	if targetIdentity != "" {
		if _, ok := etcd.HealthyHostnames[targetIdentity]; ok {
			return fmt.Errorf("peer etcd health check unexpectedly included target node %s (%s)", targetNode, targetIdentity)
		}
		if !targetIsEtcdMember {
			if _, ok := etcd.VoterHostnames[targetIdentity]; ok {
				targetIsEtcdMember = true
			}
		}
	}
	if requireFullQuorum {
		if len(etcd.Errors) > 0 {
			return fmt.Errorf("other etcd members unhealthy: %s", strings.Join(etcd.Errors, "; "))
		}
		if len(etcd.EndpointStatus) > 0 {
			for _, ep := range otherEtcdEndpoints {
				st, ok := etcd.EndpointStatus[ep]
				if !ok || st == "" {
					return fmt.Errorf("missing etcd health status for peer endpoint %s", ep)
				}
				if strings.HasPrefix(st, "unhealthy") {
					return fmt.Errorf("peer etcd endpoint %s is %s", ep, st)
				}
			}
		}
		if etcd.HealthyMembers < len(otherEtcdEndpoints) {
			return fmt.Errorf("etcd health check without %s found only %d distinct healthy voting members across %d peer etcd endpoints",
				targetNode, etcd.HealthyMembers, len(otherEtcdEndpoints))
		}
		if etcd.HealthyMembers <= etcd.Members/2 {
			return fmt.Errorf("etcd would lose quorum without %s: only %d/%d other voting members healthy",
				targetNode, etcd.HealthyMembers, etcd.Members)
		}
		requiredFull := etcd.Members
		if targetIsEtcdMember {
			requiredFull = etcd.Members - 1
		}
		if etcd.HealthyMembers < requiredFull {
			return fmt.Errorf("etcd quorum degraded without %s: only %d/%d other voting members healthy (%d total)",
				targetNode, etcd.HealthyMembers, requiredFull, etcd.Members)
		}
		return nil
	}
	if etcd.HealthyMembers <= etcd.Members/2 {
		return fmt.Errorf("etcd would lose quorum without %s: only %d/%d other voting members healthy",
			targetNode, etcd.HealthyMembers, etcd.Members)
	}
	return nil
}

func nodeHostnameAddress(n *corev1.Node) string {
	for _, addr := range n.Status.Addresses {
		if addr.Type == corev1.NodeHostName && addr.Address != "" {
			return addr.Address
		}
	}
	return ""
}

// matchRollbackTargetKubeNode identifies at most one Kubernetes Node
// corresponding to the verified rollback target: first by canonical IP
// (matching UpgradeOS's checkK8sNodesReady), falling back to the verified
// Talos hostname identity only when no node matches by IP. It never matches by
// grant-local endpoint key.
func matchRollbackTargetKubeNode(
	nodes []corev1.Node,
	targetIdentity string,
	targetEndpoint string,
	targetEtcdEndpoint string,
) *corev1.Node {
	targetHosts := map[string]struct{}{}
	if h := talos.CanonicalEndpointHost(targetEndpoint); h != "" {
		targetHosts[h] = struct{}{}
	}
	if targetEtcdEndpoint != "" {
		if h := talos.CanonicalEndpointHost(targetEtcdEndpoint); h != "" {
			targetHosts[h] = struct{}{}
		}
	}

	var ipMatch *corev1.Node
	for i := range nodes {
		n := &nodes[i]
		ip := nodeSDKAddress(n)
		if ip == "" {
			continue
		}
		if _, ok := targetHosts[talos.CanonicalEndpointHost(ip)]; ok {
			if targetIdentity != "" && (n.Name == targetIdentity || nodeHostnameAddress(n) == targetIdentity) {
				return n
			}
			if ipMatch == nil {
				ipMatch = n
			}
		}
	}
	if ipMatch != nil {
		return ipMatch
	}
	if targetIdentity == "" {
		return nil
	}
	for i := range nodes {
		n := &nodes[i]
		if n.Name == targetIdentity || nodeHostnameAddress(n) == targetIdentity {
			return n
		}
	}
	return nil
}

func (r *Reconciler) checkRollbackK8sNodesReady(
	ctx context.Context,
	targetIdentity string,
	targetEndpoint string,
	targetEtcdEndpoint string,
	otherExpectedTargets map[string]string,
) (map[string]*corev1.Node, *corev1.Node, error) {
	var nodes corev1.NodeList
	if err := r.reader().List(ctx, &nodes); err != nil {
		return nil, nil, fmt.Errorf("list Kubernetes nodes for rollback health check: %w", err)
	}
	if len(nodes.Items) == 0 {
		return nil, nil, errors.New("kubernetes node readiness check failed: 0 nodes returned")
	}

	targetKubeNode := matchRollbackTargetKubeNode(nodes.Items, targetIdentity, targetEndpoint, targetEtcdEndpoint)
	byIP := make(map[string]*corev1.Node, len(nodes.Items))
	readyOtherIPs := make(map[string]struct{}, len(nodes.Items))
	for i := range nodes.Items {
		n := &nodes.Items[i]
		ip := nodeSDKAddress(n)
		canonIP := ""
		if ip != "" {
			canonIP = talos.CanonicalEndpointHost(ip)
			byIP[canonIP] = n
		}
		if targetKubeNode != nil && n == targetKubeNode {
			// Only the verified rollback target node itself may be unhealthy pre-rollback.
			continue
		}
		if !isNodeReady(n) {
			return byIP, targetKubeNode, fmt.Errorf("other kubernetes node %q is not Ready", n.Name)
		}
		if canonIP == "" {
			return byIP, targetKubeNode, fmt.Errorf("other kubernetes node %q has no usable InternalIP or ExternalIP", n.Name)
		}
		readyOtherIPs[canonIP] = struct{}{}
	}
	for peerName, peerEP := range otherExpectedTargets {
		if _, ok := readyOtherIPs[talos.CanonicalEndpointHost(peerEP)]; !ok {
			return byIP, targetKubeNode, fmt.Errorf("other node %q (%s) not found by IP among Ready Kubernetes nodes", peerName, peerEP)
		}
	}
	return byIP, targetKubeNode, nil
}

func (r *Reconciler) gatherRollbackEvidence(
	ctx context.Context,
	u *v1alpha1.TalosUpgrade,
	ar *v1alpha1.AccessRequest,
	cfg talos.GrantConfig,
	target *v1alpha1.TalosUpgrade,
	versions talos.RollbackTargetVersions,
) (*v1alpha1.TalosRollbackEvidence, error, error) {
	if r.ClientFactory == nil {
		return nil, nil, errors.New("talos client factory is not configured")
	}

	targetNode := u.Spec.Nodes[0]
	targetEndpoint := versions.NodeEndpoint

	etcdMap := cfg.EffectiveEtcdEndpoints()
	etcdEndpoints := make([]string, 0, len(etcdMap))
	for _, n := range talos.SortedEndpointNames(etcdMap) {
		etcdEndpoints = append(etcdEndpoints, etcdMap[n])
	}
	slices.Sort(etcdEndpoints)

	otherNodes, otherEtcdEndpoints, targetIsEtcdMember, targetEtcdEndpoint := rollbackPeerAndEtcdTargets(targetNode, targetEndpoint, cfg.Endpoints, etcdMap)
	if len(otherEtcdEndpoints) == 0 {
		return nil, fmt.Errorf("cannot preserve etcd quorum without %s: no other etcd endpoints configured", targetNode), nil
	}

	allGrantEPs := make([]string, 0, len(cfg.Endpoints))
	for _, n := range talos.SortedEndpointNames(cfg.Endpoints) {
		allGrantEPs = append(allGrantEPs, cfg.Endpoints[n])
	}
	readerEndpoints := mergeUniqueEndpoints(allGrantEPs, etcdEndpoints)

	now := r.now().UTC().Truncate(time.Second)
	expiresAt := now.Add(clearFenceEvidenceTimeout)
	opCtx, cancel := context.WithTimeout(ctx, clearFenceEvidenceTimeout)
	defer cancel()

	// Strictly read-only os:reader certificate scoped only to grant endpoints.
	cn := r.commonName(u, ar.UID, "rollback-evidence")
	cli, cleanup, err := r.ClientFactory.ForRole(opCtx, talos.RoleReader, cn, expiresAt, readerEndpoints, cfg.ServerCAPEM())
	if err != nil {
		return nil, nil, fmt.Errorf("create os:reader client for Rollback evidence: %w", err)
	}
	defer cleanup()

	// 1. Verify target node currently runs the UpgradeOS target version.
	liveVerRaw, err := cli.NodeVersion(opCtx, targetEndpoint)
	if err != nil {
		return nil, fmt.Errorf("read Talos version on %s (%s): %w", targetNode, targetEndpoint, err), nil
	}
	liveVer, err := talos.ParseSemver(liveVerRaw)
	if err != nil {
		return nil, fmt.Errorf("parse Talos version %q on %s: %w", liveVerRaw, targetNode, err), nil
	}
	if liveVer.Compare(versions.TargetVersion) != 0 {
		return nil, fmt.Errorf("node %s is running %s, expected UpgradeOS %s target version %s",
			targetNode, liveVer, target.Name, versions.TargetVersion), nil
	}

	// 2. Capture target node boot proof and verify both hostname and stable
	// hardware UUID match the machine that target UpgradeOS upgraded.
	bootProof, err := cli.NodeBootProof(opCtx, targetEndpoint)
	if err != nil {
		return nil, fmt.Errorf("read boot proof on %s (%s): %w", targetNode, targetEndpoint, err), nil
	}
	if bootProof.Identity == "" {
		return nil, fmt.Errorf("empty node identity reported by %s (%s)", targetNode, targetEndpoint), nil
	}
	if bootProof.Identity != versions.NodeIdentity {
		return nil, fmt.Errorf("node %s (%s) identifies as %q, expected UpgradeOS %s recorded nodeIdentity %q",
			targetNode, targetEndpoint, bootProof.Identity, target.Name, versions.NodeIdentity), nil
	}
	if bootProof.HardwareUUID == "" {
		return nil, fmt.Errorf("empty hardware UUID reported by %s (%s)", targetNode, targetEndpoint), nil
	}
	if bootProof.HardwareUUID != versions.HardwareUUID {
		return nil, fmt.Errorf("node %s (%s) reports hardware UUID %q, expected UpgradeOS %s recorded hardwareUUID %q",
			targetNode, targetEndpoint, bootProof.HardwareUUID, target.Name, versions.HardwareUUID), nil
	}

	// 3. Probe target node's own services for read-only evidence (may be unhealthy).
	targetServiceHealth := "healthy"
	if sErr := cli.ServicesHealthy(opCtx, targetEndpoint); sErr != nil {
		targetServiceHealth = "unhealthy: " + truncateMessage(sErr.Error())
	}

	// 4. Verify etcd keeps quorum strictly WITHOUT the target node.
	otherEtcd, err := cli.EtcdHealth(opCtx, otherEtcdEndpoints)
	if err != nil {
		return nil, fmt.Errorf("etcd health check without %s failed: %w", targetNode, err), nil
	}
	if err := validateOtherEtcdQuorum(targetNode, bootProof.Identity, targetIsEtcdMember, otherEtcdEndpoints, otherEtcd, cfg.EffectiveRequireFullQuorum()); err != nil {
		return nil, err, nil
	}

	var etcdMembership string
	if len(otherEtcd.MemberDetails) > 0 {
		etcdMembership = truncateMessage(fmt.Sprintf("%d voting members: %s",
			otherEtcd.Members, strings.Join(otherEtcd.MemberDetails, ", ")))
	} else {
		etcdMembership = fmt.Sprintf("%d voting members", otherEtcd.Members)
	}
	etcdHealthSummary := truncateMessage(fmt.Sprintf("%d/%d other voting members healthy (quorum preserved without %s)",
		otherEtcd.HealthyMembers, otherEtcd.Members, targetNode))

	// 5. Verify other Kubernetes nodes are Ready (target node itself may be unhealthy).
	var kubeNodesByIP map[string]*corev1.Node
	var targetKubeNode *corev1.Node
	if r.checkK8sNodes() {
		var kErr error
		kubeNodesByIP, targetKubeNode, kErr = r.checkRollbackK8sNodesReady(opCtx, bootProof.Identity, targetEndpoint, targetEtcdEndpoint, otherNodes)
		if kErr != nil {
			return nil, kErr, nil
		}
	}

	// 6. Verify all other nodes have healthy Talos services and gather peer evidence.
	otherNames := talos.SortedEndpointNames(otherNodes)
	peerEvidence := make([]v1alpha1.TalosRollbackPeerEvidence, 0, len(otherNames))
	otherEtcdSet := make(map[string]struct{}, len(otherEtcdEndpoints))
	for _, ep := range otherEtcdEndpoints {
		otherEtcdSet[ep] = struct{}{}
	}
	for _, peerName := range otherNames {
		peerEP := otherNodes[peerName]
		if sErr := cli.ServicesHealthy(opCtx, peerEP); sErr != nil {
			return nil, fmt.Errorf("other node %s (%s) services unhealthy: %w", peerName, peerEP, sErr), nil
		}
		pe := v1alpha1.TalosRollbackPeerEvidence{
			Name:          peerName,
			Endpoint:      peerEP,
			ServiceHealth: "healthy",
		}
		if ver, vErr := cli.NodeVersion(opCtx, peerEP); vErr == nil {
			pe.TalosVersion = ver
		}
		if _, isEtcd := otherEtcdSet[peerEP]; isEtcd {
			if st, ok := otherEtcd.EndpointStatus[peerEP]; ok && st != "" {
				pe.EtcdHealth = truncateMessage(st)
			} else {
				pe.EtcdHealth = "healthy"
			}
		}
		if kn, ok := kubeNodesByIP[talos.CanonicalEndpointHost(peerEP)]; ok {
			pe.KubeNodeName = kn.Name
			pe.KubeNodeReady = string(nodeReadyConditionStatus(kn))
		}
		peerEvidence = append(peerEvidence, pe)
	}

	ev := &v1alpha1.TalosRollbackEvidence{
		TargetUpgrade:    target.Name,
		TargetUpgradeUID: target.UID,
		TargetPhase:      target.Status.Phase,
		Node:             targetNode,
		Endpoint:         targetEndpoint,
		CurrentVersion:   liveVer.String(),
		RollbackVersion:  versions.FromVersion.String(),
		GatheredAt:       metav1.NewTime(now),
		BootID:           bootProof.BootID,
		NodeIdentity:     bootProof.Identity,
		HardwareUUID:     bootProof.HardwareUUID,
		ServiceHealth:    targetServiceHealth,
		EtcdMembership:   etcdMembership,
		EtcdHealth:       etcdHealthSummary,
		OtherNodes:       peerEvidence,
	}
	if targetKubeNode != nil {
		ev.KubeNodeName = targetKubeNode.Name
		ev.KubeNodeReady = string(nodeReadyConditionStatus(targetKubeNode))
	} else if r.checkK8sNodes() {
		ev.KubeNodeReady = "not found"
	}

	return ev, nil, nil
}

func (r *Reconciler) checkRollbackClusterHealth(
	ctx context.Context,
	u *v1alpha1.TalosUpgrade,
	auth *authorizedContext,
	targetNode string,
	targetEndpoint string,
	targetIdentity string,
) error {
	opCtx, cancel, err := r.grantDeadlineContext(ctx, auth.expiresAt)
	if err != nil {
		return err
	}
	defer cancel()

	otherNodes, otherEtcdEndpoints, targetIsEtcdMember, targetEtcdEndpoint := rollbackPeerAndEtcdTargets(
		targetNode, targetEndpoint, auth.cfg.Endpoints, auth.cfg.EffectiveEtcdEndpoints(),
	)
	if len(otherEtcdEndpoints) == 0 {
		return fmt.Errorf("cannot preserve etcd quorum without %s: no other etcd endpoints configured", targetNode)
	}

	otherNodeEPs := make([]string, 0, len(otherNodes))
	for _, name := range talos.SortedEndpointNames(otherNodes) {
		otherNodeEPs = append(otherNodeEPs, otherNodes[name])
	}
	readerEndpoints := mergeUniqueEndpoints(otherNodeEPs, otherEtcdEndpoints)

	cn := r.commonName(u, auth.request.UID, "rollback-health")
	cli, cleanup, err := r.ClientFactory.ForRole(opCtx, talos.RoleReader, cn, auth.expiresAt, readerEndpoints, auth.cfg.ServerCAPEM())
	if err != nil {
		return fmt.Errorf("rollback health check client: %w", err)
	}
	defer cleanup()

	etcd, err := cli.EtcdHealth(opCtx, otherEtcdEndpoints)
	if err != nil {
		return fmt.Errorf("etcd health check without %s failed: %w", targetNode, err)
	}
	if err := validateOtherEtcdQuorum(targetNode, targetIdentity, targetIsEtcdMember, otherEtcdEndpoints, etcd, auth.cfg.EffectiveRequireFullQuorum()); err != nil {
		return err
	}

	for _, peerName := range talos.SortedEndpointNames(otherNodes) {
		peerEP := otherNodes[peerName]
		if err := cli.ServicesHealthy(opCtx, peerEP); err != nil {
			return fmt.Errorf("other node %s (%s) services unhealthy: %w", peerName, peerEP, err)
		}
	}

	if r.checkK8sNodes() {
		if _, _, err := r.checkRollbackK8sNodesReady(opCtx, targetIdentity, targetEndpoint, targetEtcdEndpoint, otherNodes); err != nil {
			return err
		}
	}
	return nil
}

func (r *Reconciler) executeRollback(ctx context.Context, u *v1alpha1.TalosUpgrade, _ *authorizedContext) error {
	if u.Spec.Rollback == nil || len(u.Spec.Nodes) != 1 {
		return fmt.Errorf("%w: rollback spec or single target node is missing", errValidationFailed)
	}
	if u.Status.Rollback == nil || u.Status.Rollback.TargetUpgradeUID == "" {
		return fmt.Errorf("%w: Rollback cannot execute without gathered read-only evidence", errValidationFailed)
	}

	nodeName := u.Spec.Nodes[0]
	if u.Status.Nodes[0].Phase == v1alpha1.TalosNodePhaseSucceeded {
		return nil
	}

	liveAuth, err := r.verifyLiveAuthorization(ctx, u)
	if err != nil {
		return err
	}
	var target v1alpha1.TalosUpgrade
	targetKey := types.NamespacedName{Namespace: u.Namespace, Name: u.Spec.Rollback.TargetUpgrade}
	if err := r.reader().Get(ctx, targetKey, &target); err != nil {
		if apierrors.IsNotFound(err) {
			return fmt.Errorf("%w: Rollback target UpgradeOS %s/%s not found", errValidationFailed, targetKey.Namespace, targetKey.Name)
		}
		return err
	}
	versions, err := talos.ValidateRollbackTarget(u, &target, liveAuth.cfg)
	if err != nil {
		return fmt.Errorf("%w: %w", errValidationFailed, err)
	}
	u.Status.CurrentVersion = versions.TargetVersion.String()
	u.Status.TargetVersion = versions.FromVersion.String()

	// Dispatch fence: if Rollback was already dispatched on a previous
	// reconcile (before a controller restart or failed status write), never
	// replay the RPC (replaying sdboot.Revert would toggle back to the newer
	// UKI!). Resume post-op verification or fail closed.
	if u.Status.Nodes[0].DispatchedAt != nil {
		if err := r.resumeOrFailDispatchedNode(ctx, u, 0, nodeName, &versions.FromVersion); err != nil {
			return err
		}
		u.Status.CurrentNode = ""
		u.Status.Message = fmt.Sprintf("rolled back %s to %s", nodeName, versions.FromVersion)
		return nil
	}

	endpoint, err := resolvePinnedNodeEndpoint(u, 0, liveAuth, nodeName)
	if err != nil {
		return err
	}
	u.Status.CurrentNode = nodeName
	u.Status.Nodes[0].Endpoint = endpoint
	u.Status.Nodes[0].Phase = v1alpha1.TalosNodePhasePreFlight
	u.Status.Nodes[0].Message = "running rollback pre-flight checks"
	if err := r.persistStatus(ctx, u); err != nil {
		return err
	}

	if lineageErr, apiErr := r.checkRollbackLineage(ctx, u, &target); apiErr != nil {
		return fmt.Errorf("%w: %w", errStatusPersist, apiErr)
	} else if lineageErr != nil {
		r.setPreFlightCondition(u, false, lineageErr.Error())
		u.Status.Nodes[0].Phase = v1alpha1.TalosNodePhaseFailed
		u.Status.Nodes[0].Message = lineageErr.Error()
		return r.persistFailure(ctx, u, lineageErr)
	}

	// 1. Verify other nodes are healthy and etcd keeps quorum without this node
	// (this node itself may be unhealthy).
	if err := r.checkRollbackClusterHealth(ctx, u, liveAuth, nodeName, endpoint, versions.NodeIdentity); err != nil {
		err = r.classifyDeadlineErr(u, liveAuth.expiresAt, err)
		if errors.Is(err, errRequestCancelled) {
			return err
		}
		r.setPreFlightCondition(u, false, err.Error())
		u.Status.Nodes[0].Phase = v1alpha1.TalosNodePhaseFailed
		u.Status.Nodes[0].Message = err.Error()
		return r.persistFailure(ctx, u, err)
	}

	// 2. Verify target node currently runs the UpgradeOS target version.
	currentRaw, err := r.readNodeVersion(ctx, u, liveAuth, endpoint)
	if err != nil {
		err = r.classifyDeadlineErr(u, liveAuth.expiresAt, err)
		if errors.Is(err, errRequestCancelled) {
			return err
		}
		r.setPreFlightCondition(u, false, err.Error())
		u.Status.Nodes[0].Phase = v1alpha1.TalosNodePhaseFailed
		u.Status.Nodes[0].Message = err.Error()
		return r.persistFailure(ctx, u, err)
	}
	currentVer, err := talos.ParseSemver(currentRaw)
	if err != nil {
		r.setPreFlightCondition(u, false, err.Error())
		u.Status.Nodes[0].Phase = v1alpha1.TalosNodePhaseFailed
		u.Status.Nodes[0].Message = fmt.Sprintf("parse current version %q: %v", currentRaw, err)
		return r.persistFailure(ctx, u, err)
	}
	if currentVer.Compare(versions.TargetVersion) != 0 {
		msg := fmt.Sprintf("node %s is running %s, expected UpgradeOS %s target version %s",
			nodeName, currentVer, target.Name, versions.TargetVersion)
		r.setPreFlightCondition(u, false, msg)
		u.Status.Nodes[0].Phase = v1alpha1.TalosNodePhaseFailed
		u.Status.Nodes[0].Message = msg
		return r.persistFailure(ctx, u, errors.New(msg))
	}
	u.Status.Nodes[0].FromVersion = currentVer.String()
	u.Status.Nodes[0].ToVersion = versions.FromVersion.String()

	// 3. Read pre-rollback boot proof and verify node identity and hardware
	// UUID match both the target UpgradeOS and the rollback evidence.
	preProof, err := r.readNodeBootProof(ctx, u, liveAuth, endpoint)
	if err != nil {
		err = r.classifyDeadlineErr(u, liveAuth.expiresAt, err)
		if errors.Is(err, errRequestCancelled) {
			return err
		}
		r.setPreFlightCondition(u, false, err.Error())
		u.Status.Nodes[0].Phase = v1alpha1.TalosNodePhaseFailed
		u.Status.Nodes[0].Message = err.Error()
		return r.persistFailure(ctx, u, err)
	}
	if preProof.Identity == "" || preProof.Identity != versions.NodeIdentity {
		msg := fmt.Sprintf("node %s (%s) identifies as %q at dispatch, expected UpgradeOS %s recorded nodeIdentity %q",
			nodeName, endpoint, preProof.Identity, target.Name, versions.NodeIdentity)
		r.setPreFlightCondition(u, false, msg)
		u.Status.Nodes[0].Phase = v1alpha1.TalosNodePhaseFailed
		u.Status.Nodes[0].Message = msg
		return r.persistFailure(ctx, u, errors.New(msg))
	}
	if preProof.Identity != u.Status.Rollback.NodeIdentity {
		msg := fmt.Sprintf("node %s identity changed between evidence (%q) and dispatch (%q)",
			nodeName, u.Status.Rollback.NodeIdentity, preProof.Identity)
		r.setPreFlightCondition(u, false, msg)
		u.Status.Nodes[0].Phase = v1alpha1.TalosNodePhaseFailed
		u.Status.Nodes[0].Message = msg
		return r.persistFailure(ctx, u, errors.New(msg))
	}
	if preProof.HardwareUUID == "" || preProof.HardwareUUID != versions.HardwareUUID {
		msg := fmt.Sprintf("node %s (%s) reports hardware UUID %q at dispatch, expected UpgradeOS %s recorded hardwareUUID %q",
			nodeName, endpoint, preProof.HardwareUUID, target.Name, versions.HardwareUUID)
		r.setPreFlightCondition(u, false, msg)
		u.Status.Nodes[0].Phase = v1alpha1.TalosNodePhaseFailed
		u.Status.Nodes[0].Message = msg
		return r.persistFailure(ctx, u, errors.New(msg))
	}
	if preProof.HardwareUUID != u.Status.Rollback.HardwareUUID {
		msg := fmt.Sprintf("node %s hardware UUID changed between evidence (%q) and dispatch (%q)",
			nodeName, u.Status.Rollback.HardwareUUID, preProof.HardwareUUID)
		r.setPreFlightCondition(u, false, msg)
		u.Status.Nodes[0].Phase = v1alpha1.TalosNodePhaseFailed
		u.Status.Nodes[0].Message = msg
		return r.persistFailure(ctx, u, errors.New(msg))
	}
	r.setPreFlightCondition(u, true, fmt.Sprintf("pre-flight healthy for rollback on %s (%s -> %s)",
		nodeName, currentVer, versions.FromVersion))

	// 4. Re-verify live authorization, target UpgradeOS, rollback lineage,
	// endpoint pinning, and mutual exclusion immediately before persisting the
	// dispatch fence.
	liveAuth, err = r.verifyLiveAuthorization(ctx, u)
	if err != nil {
		return err
	}
	var latestTarget v1alpha1.TalosUpgrade
	if err := r.reader().Get(ctx, targetKey, &latestTarget); err != nil {
		if apierrors.IsNotFound(err) {
			return fmt.Errorf("%w: Rollback target UpgradeOS %s/%s disappeared before dispatch", errRequestCancelled, targetKey.Namespace, targetKey.Name)
		}
		return err
	}
	latestVersions, err := talos.ValidateRollbackTarget(u, &latestTarget, liveAuth.cfg)
	if err != nil {
		return fmt.Errorf("%w: %w", errRequestCancelled, err)
	}
	if preProof.Identity != latestVersions.NodeIdentity {
		msg := fmt.Sprintf("node %s (%s) identity %q does not match latest UpgradeOS %s recorded nodeIdentity %q",
			nodeName, endpoint, preProof.Identity, latestTarget.Name, latestVersions.NodeIdentity)
		r.setPreFlightCondition(u, false, msg)
		u.Status.Nodes[0].Phase = v1alpha1.TalosNodePhaseFailed
		u.Status.Nodes[0].Message = msg
		return r.persistFailure(ctx, u, errors.New(msg))
	}
	if preProof.HardwareUUID != latestVersions.HardwareUUID {
		msg := fmt.Sprintf("node %s (%s) hardware UUID %q does not match latest UpgradeOS %s recorded hardwareUUID %q",
			nodeName, endpoint, preProof.HardwareUUID, latestTarget.Name, latestVersions.HardwareUUID)
		r.setPreFlightCondition(u, false, msg)
		u.Status.Nodes[0].Phase = v1alpha1.TalosNodePhaseFailed
		u.Status.Nodes[0].Message = msg
		return r.persistFailure(ctx, u, errors.New(msg))
	}
	finalEndpoint, err := resolvePinnedNodeEndpoint(u, 0, liveAuth, nodeName)
	if err != nil {
		return err
	}
	if finalEndpoint != endpoint {
		return fmt.Errorf("%w: endpoint for node %q changed between pre-flight (%s) and dispatch (%s)",
			errRequestCancelled, nodeName, endpoint, finalEndpoint)
	}
	if err := r.checkMutualExclusion(ctx, u); err != nil {
		return err
	}

	now := metav1.NewTime(r.now())
	prevLineage, lineageErr, apiErr := r.recordRollbackBootLineage(ctx, u, &latestTarget, talos.BootLineageEntry{
		HardwareUUID:    preProof.HardwareUUID,
		NodeIdentity:    preProof.Identity,
		TalosUpgradeUID: u.UID,
		Operation:       v1alpha1.TalosOperationRollback,
		DispatchedAt:    now.UTC(),
	})
	if apiErr != nil {
		return fmt.Errorf("%w: record rollback boot lineage: %w", errStatusPersist, apiErr)
	}
	if lineageErr != nil {
		r.setPreFlightCondition(u, false, lineageErr.Error())
		u.Status.Nodes[0].Phase = v1alpha1.TalosNodePhaseFailed
		u.Status.Nodes[0].Message = lineageErr.Error()
		return r.persistFailure(ctx, u, lineageErr)
	}

	u.Status.Nodes[0].Endpoint = endpoint
	u.Status.Nodes[0].PreBootID = preProof.BootID
	u.Status.Nodes[0].NodeIdentity = preProof.Identity
	u.Status.Nodes[0].HardwareUUID = preProof.HardwareUUID
	u.Status.Nodes[0].DispatchedAt = &now
	u.Status.Nodes[0].Phase = v1alpha1.TalosNodePhaseRollingBack
	u.Status.Nodes[0].StartedAt = &now
	u.Status.Nodes[0].Message = fmt.Sprintf("rolling back %s -> %s", currentVer, versions.FromVersion)
	u.Status.Message = fmt.Sprintf("rolling back node %s (%s -> %s)", nodeName, currentVer, versions.FromVersion)
	if err := r.persistStatus(ctx, u); err != nil {
		if (errors.Is(err, errAlreadyTerminal) && !talos.HasActiveFence(u)) || errors.Is(err, errRequestCancelled) {
			if rErr := r.restoreRollbackBootLineage(ctx, u.UID, prevLineage); rErr != nil {
				restoreNote := fmt.Sprintf("boot lineage restore failed (kept fail-closed): %v", rErr)
				if errors.Is(err, errAlreadyTerminal) {
					r.appendTerminalStatusNote(ctx, u, 0, restoreNote)
				} else {
					err = fmt.Errorf("%w; %s", err, restoreNote)
				}
			}
		}
		return err
	}

	// 5. Mint a short-lived os:admin cert scoped ONLY to this single node and
	// dispatch MachineService/Rollback.
	dispatched, err := r.callRollback(ctx, u, 0, nodeName, liveAuth, endpoint)
	if err != nil {
		err = r.classifyDeadlineErr(u, liveAuth.expiresAt, err)
		if !dispatched {
			clearMsg := "Rollback RPC was not dispatched"
			if errors.Is(err, errAwaitingValidation) {
				clearMsg = "awaiting catalog validation before Rollback dispatch"
			}
			pErr := r.clearNotDispatchedFence(ctx, u, 0, clearMsg)
			if pErr != nil && !errors.Is(pErr, errAlreadyTerminal) {
				return pErr
			}
			// Fence was released with the RPC known not sent: CAS-restore the
			// boot lineage entry back to the target UpgradeOS UID. If restore
			// fails, leave lineage fail-closed and record the failure in status.
			if !talos.HasActiveFence(u) {
				if rErr := r.restoreRollbackBootLineage(ctx, u.UID, prevLineage); rErr != nil {
					restoreNote := fmt.Sprintf("boot lineage restore failed (kept fail-closed): %v", rErr)
					if errors.Is(pErr, errAlreadyTerminal) {
						r.appendTerminalStatusNote(ctx, u, 0, restoreNote)
						return pErr
					}
					if errors.Is(err, errAwaitingValidation) {
						u.Status.Nodes[0].Phase = v1alpha1.TalosNodePhaseFailed
						u.Status.Nodes[0].Message = truncateMessage(restoreNote)
						return r.persistFailure(ctx, u, errors.New(restoreNote))
					}
					err = fmt.Errorf("%w; %s", err, restoreNote)
				}
			}
			if errors.Is(pErr, errAlreadyTerminal) {
				return pErr
			}
			if errors.Is(err, errAwaitingValidation) {
				return err
			}
		}
		if errors.Is(err, errRequestCancelled) {
			return err
		}
		u.Status.Nodes[0].Phase = v1alpha1.TalosNodePhaseFailed
		u.Status.Nodes[0].Message = truncateMessage(err.Error())
		return r.persistFailure(ctx, u, err)
	}

	u.Status.Nodes[0].Phase = v1alpha1.TalosNodePhaseWaitingForReady
	u.Status.Nodes[0].Message = "waiting for reboot completion, rollback version, services, and cluster health"
	if err := r.persistStatus(ctx, u); err != nil {
		return err
	}

	// 6. Post-op proof: new boot ID on same identity and hardware UUID,
	// from-version running, services healthy, etcd quorum healthy, and
	// Kubernetes node Ready.
	if err := r.waitForNodeHealthy(ctx, u, 0, nodeName, u.Status.Nodes[0].PreBootID, u.Status.Nodes[0].NodeIdentity, u.Status.Nodes[0].HardwareUUID, &versions.FromVersion); err != nil {
		if errors.Is(err, errAwaitingValidation) || errors.Is(err, errRequestCancelled) || r.isCancelled(u.UID, u.Status.AccessRequestUID) || errors.Is(err, context.Canceled) {
			return err
		}
		u.Status.Nodes[0].Phase = v1alpha1.TalosNodePhaseFailed
		u.Status.Nodes[0].Message = err.Error()
		return r.persistFailure(ctx, u, err)
	}

	done := metav1.NewTime(r.now())
	u.Status.Nodes[0].Phase = v1alpha1.TalosNodePhaseSucceeded
	u.Status.Nodes[0].CompletedAt = &done
	u.Status.Nodes[0].Message = fmt.Sprintf("rolled back to %s", versions.FromVersion)
	if err := r.persistStatus(ctx, u); err != nil {
		return err
	}

	u.Status.CurrentNode = ""
	u.Status.Message = fmt.Sprintf("rolled back %s to %s", nodeName, versions.FromVersion)
	return nil
}

func (r *Reconciler) callRollback(ctx context.Context, u *v1alpha1.TalosUpgrade, nodeIdx int, nodeName string, auth *authorizedContext, endpoint string) (bool, error) {
	opCtx, cancel, err := r.grantDeadlineContext(ctx, auth.expiresAt)
	if err != nil {
		return false, err
	}
	defer cancel()
	cn := r.commonName(u, auth.request.UID, "rollback")
	cli, cleanup, err := r.ClientFactory.ForRole(opCtx, talos.RoleAdmin, cn, auth.expiresAt, []string{endpoint}, auth.cfg.ServerCAPEM())
	if err != nil {
		return false, err
	}
	defer cleanup()

	// Final live recheck at the RPC boundary after status fence persistence
	// and ephemeral client setup.
	liveAuth, err := r.authorizeRPCBoundary(opCtx, u, nodeIdx, nodeName, endpoint)
	if err != nil {
		return false, err
	}
	rpcCtx, rpcCancel, err := r.grantDeadlineContext(opCtx, liveAuth.expiresAt)
	if err != nil {
		return false, err
	}
	defer rpcCancel()
	return true, cli.Rollback(rpcCtx, endpoint)
}

func (r *Reconciler) commonName(u *v1alpha1.TalosUpgrade, reqUID types.UID, action string) string {
	return fmt.Sprintf("jita-controller:%s:%s:%s", action, u.Name, reqUID)
}

func (r *Reconciler) readNodeVersion(ctx context.Context, u *v1alpha1.TalosUpgrade, auth *authorizedContext, endpoint string) (string, error) {
	opCtx, cancel, err := r.grantDeadlineContext(ctx, auth.expiresAt)
	if err != nil {
		return "", err
	}
	defer cancel()
	cn := r.commonName(u, auth.request.UID, "reader")
	cli, cleanup, err := r.ClientFactory.ForRole(opCtx, talos.RoleReader, cn, auth.expiresAt, []string{endpoint}, auth.cfg.ServerCAPEM())
	if err != nil {
		return "", err
	}
	defer cleanup()
	return cli.NodeVersion(opCtx, endpoint)
}

func (r *Reconciler) readNodeBootProof(ctx context.Context, u *v1alpha1.TalosUpgrade, auth *authorizedContext, endpoint string) (NodeBootProof, error) {
	opCtx, cancel, err := r.grantDeadlineContext(ctx, auth.expiresAt)
	if err != nil {
		return NodeBootProof{}, err
	}
	defer cancel()
	cn := r.commonName(u, auth.request.UID, "boot-proof")
	cli, cleanup, err := r.ClientFactory.ForRole(opCtx, talos.RoleReader, cn, auth.expiresAt, []string{endpoint}, auth.cfg.ServerCAPEM())
	if err != nil {
		return NodeBootProof{}, err
	}
	defer cleanup()
	return cli.NodeBootProof(opCtx, endpoint)
}

func (r *Reconciler) callUpgradeOS(ctx context.Context, u *v1alpha1.TalosUpgrade, nodeIdx int, nodeName string, auth *authorizedContext, endpoint, image string, mode v1alpha1.TalosRebootMode) (bool, error) {
	opCtx, cancel, err := r.grantDeadlineContext(ctx, auth.expiresAt)
	if err != nil {
		return false, err
	}
	defer cancel()
	cn := r.commonName(u, auth.request.UID, "upgrade-os")
	cli, cleanup, err := r.ClientFactory.ForRole(opCtx, talos.RoleAdmin, cn, auth.expiresAt, []string{endpoint}, auth.cfg.ServerCAPEM())
	if err != nil {
		return false, err
	}
	defer cleanup()

	// Final live recheck at the RPC boundary after status fence persistence
	// and ephemeral client setup.
	liveAuth, err := r.authorizeRPCBoundary(opCtx, u, nodeIdx, nodeName, endpoint)
	if err != nil {
		return false, err
	}
	rpcCtx, rpcCancel, err := r.grantDeadlineContext(opCtx, liveAuth.expiresAt)
	if err != nil {
		return false, err
	}
	defer rpcCancel()
	return true, cli.UpgradeOS(rpcCtx, endpoint, image, mode)
}

func (r *Reconciler) callUpgradeK8s(
	ctx context.Context,
	u *v1alpha1.TalosUpgrade,
	auth *authorizedContext,
	nodeName string,
	endpoint string,
	toVersion string,
	dryRun bool,
	maxMinorStep int,
	maxVersion *talos.Semver,
) (bool, string, string, error) {
	opCtx, cancel, err := r.grantDeadlineContext(ctx, auth.expiresAt)
	if err != nil {
		return false, "", "", err
	}
	defer cancel()

	// Dry-run never mints os:admin; it runs strictly read-only with os:reader.
	role := talos.RoleAdmin
	action := "upgrade-k8s"
	if dryRun {
		role = talos.RoleReader
		action = "upgrade-k8s-dryrun"
	}
	cn := r.commonName(u, auth.request.UID, action)
	cli, cleanup, err := r.ClientFactory.ForRole(opCtx, role, cn, auth.expiresAt, auth.endpoints, auth.cfg.ServerCAPEM())
	if err != nil {
		return false, "", "", err
	}
	defer cleanup()

	rpcCtx := opCtx
	if !dryRun {
		liveAuth, err := r.authorizeRPCBoundary(opCtx, u, 0, nodeName, endpoint)
		if err != nil {
			return false, "", "", err
		}
		var rpcCancel context.CancelFunc
		rpcCtx, rpcCancel, err = r.grantDeadlineContext(opCtx, liveAuth.expiresAt)
		if err != nil {
			return false, "", "", err
		}
		defer rpcCancel()
	}

	authorizeCertRefresh := func(refreshCtx context.Context) error {
		liveAuth, vErr := r.verifyLiveAuthorizationWithWait(refreshCtx, u, auth.expiresAt)
		if vErr != nil {
			return vErr
		}
		if !r.now().Before(liveAuth.expiresAt) {
			return fmt.Errorf("%w: grant expired before UpgradeK8s certificate refresh", errRequestCancelled)
		}
		return nil
	}

	var authorizeMutation func(context.Context) error
	var beginManifestSync func(context.Context) (*rest.Config, func(error) error, error)
	if !dryRun {
		authorizeMutation = func(mutCtx context.Context) error {
			liveAuth, vErr := r.verifyLiveAuthorizationWithWait(mutCtx, u, auth.expiresAt)
			if vErr != nil {
				return vErr
			}
			if !r.now().Before(liveAuth.expiresAt) {
				return fmt.Errorf("%w: grant expired before UpgradeK8s mutation", errRequestCancelled)
			}
			return r.checkClusterHealth(mutCtx, u, liveAuth)
		}
		beginManifestSync = func(syncCtx context.Context) (*rest.Config, func(error) error, error) {
			return r.beginManifestSync(syncCtx, u, auth.expiresAt)
		}
	}

	fromVer, summary, err := cli.UpgradeK8s(rpcCtx, UpgradeK8sRequest{
		ControlPlaneEndpoint: endpoint,
		AllowedEndpoints:     auth.approvedEndpoints,
		ToVersion:            toVersion,
		DryRun:               dryRun,
		MaxMinorStep:         maxMinorStep,
		MaxVersion:           maxVersion,
		AuthorizeMutation:    authorizeMutation,
		AuthorizeCertRefresh: authorizeCertRefresh,
		BeginManifestSync:    beginManifestSync,
	})
	if err != nil && errors.Is(err, errNotDispatched) {
		return false, fromVer, summary, err
	}
	return true, fromVer, summary, err
}

func (r *Reconciler) beginManifestSync(
	ctx context.Context,
	u *v1alpha1.TalosUpgrade,
	grantExpiresAt time.Time,
) (*rest.Config, func(error) error, error) {
	liveAuth, err := r.verifyLiveAuthorizationWithWait(ctx, u, grantExpiresAt)
	if err != nil {
		return nil, nil, err
	}
	if !r.now().Before(liveAuth.expiresAt) {
		return nil, nil, fmt.Errorf("%w: grant expired before UpgradeK8s manifest sync", errRequestCancelled)
	}

	// Mint a short-lived TokenRequest token strictly for the dedicated
	// jita-system/jita-talos-manifest-sync ServiceAccount (zero standing RBAC).
	syncCfg, syncCS, err := mintManifestSyncRestConfig(ctx, r.kubeConfig(), r.now(), liveAuth.expiresAt)
	if err != nil {
		return nil, nil, err
	}

	started := metav1.NewTime(r.now().Truncate(time.Second))
	activeStatus := &v1alpha1.TalosManifestSyncStatus{
		Phase:     v1alpha1.TalosManifestSyncPhaseActive,
		StartedAt: &started,
		Message:   "waiting for jita-controller to provision transient manifest-sync RBAC bindings",
	}
	if err := r.patchManifestSyncStatus(ctx, u, activeStatus); err != nil {
		return nil, nil, fmt.Errorf("enter manifest-sync phase: %w", err)
	}

	release := func(syncErr error) error {
		relCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), r.manifestSyncReleaseTimeout())
		defer cancel()

		done := metav1.NewTime(r.now().Truncate(time.Second))
		phase := v1alpha1.TalosManifestSyncPhaseSucceeded
		msg := "bootstrap manifests synced"
		if syncErr != nil {
			phase = v1alpha1.TalosManifestSyncPhaseFailed
			msg = truncateMessage(syncErr.Error())
		}
		if pErr := r.patchManifestSyncStatus(relCtx, u, &v1alpha1.TalosManifestSyncStatus{
			Phase:       phase,
			StartedAt:   &started,
			CompletedAt: &done,
			Message:     msg,
		}); pErr != nil && !errors.Is(pErr, errAlreadyTerminal) && !errors.Is(pErr, errUpgradeReplaced) && !apierrors.IsNotFound(pErr) {
			return pErr
		}

		// Poll actual Kubernetes RBAC authorization via SSAR as the dedicated
		// sync ServiceAccount until ALL transient write probes are denied.
		// Status is read only for diagnostics and ResourceVersion refresh.
		pollEvery := manifestSyncPollInterval
		if p := r.pollInterval(); p > 0 && p < pollEvery {
			pollEvery = p
		}
		for {
			var latest v1alpha1.TalosUpgrade
			if getErr := r.reader().Get(relCtx, client.ObjectKeyFromObject(u), &latest); getErr == nil && latest.UID == u.UID {
				u.ResourceVersion = latest.ResourceVersion
				u.Status.ManifestSyncBinding = latest.Status.ManifestSyncBinding.DeepCopy()
			}
			revoked, ssarErr := checkManifestSyncSSAR(relCtx, syncCS, false)
			if ssarErr == nil && revoked {
				return nil
			}
			timer := time.NewTimer(pollEvery)
			select {
			case <-relCtx.Done():
				timer.Stop()
				if ssarErr != nil {
					return fmt.Errorf("timed out confirming manifest-sync RBAC revocation via SSAR (last error: %w): %w", ssarErr, relCtx.Err())
				}
				return fmt.Errorf("timed out waiting for manifest-sync RBAC revocation to take effect in SSAR: %w", relCtx.Err())
			case <-timer.C:
			}
		}
	}

	waitTimeout := r.manifestSyncBindTimeout()
	if rem := liveAuth.expiresAt.Sub(r.now()); rem < waitTimeout {
		waitTimeout = rem
	}
	if waitTimeout <= 0 {
		cancelErr := fmt.Errorf("%w: grant expired while waiting for manifest-sync RBAC bindings", errRequestCancelled)
		_ = release(cancelErr)
		return nil, nil, cancelErr
	}
	waitCtx, cancel := context.WithTimeout(ctx, waitTimeout)
	defer cancel()

	pollEvery := manifestSyncPollInterval
	if p := r.pollInterval(); p > 0 && p < pollEvery {
		pollEvery = p
	}
	for {
		var latest v1alpha1.TalosUpgrade
		var boundByController bool
		if err := r.reader().Get(waitCtx, client.ObjectKeyFromObject(u), &latest); err != nil {
			if apierrors.IsNotFound(err) {
				_ = release(errUpgradeReplaced)
				return nil, nil, fmt.Errorf("%w: %w", errRequestCancelled, errUpgradeReplaced)
			}
			if waitCtx.Err() != nil {
				waitErr := fmt.Errorf("timed out waiting for jita-controller to provision manifest-sync RBAC bindings: %w", waitCtx.Err())
				_ = release(waitErr)
				return nil, nil, waitErr
			}
		} else {
			if latest.UID != u.UID || !latest.DeletionTimestamp.IsZero() {
				_ = release(errUpgradeReplaced)
				return nil, nil, fmt.Errorf("%w: %w", errRequestCancelled, errUpgradeReplaced)
			}
			u.ResourceVersion = latest.ResourceVersion
			u.Status.ManifestSyncBinding = latest.Status.ManifestSyncBinding.DeepCopy()
			if b := latest.Status.ManifestSyncBinding; b != nil {
				switch b.State {
				case v1alpha1.TalosManifestSyncBindingBound:
					boundByController = true
				case v1alpha1.TalosManifestSyncBindingRefused:
					refuseErr := fmt.Errorf("manifest-sync RBAC bindings refused (%s): %s", b.Reason, b.Message)
					_ = release(refuseErr)
					return nil, nil, refuseErr
				case v1alpha1.TalosManifestSyncBindingRevoked:
					revErr := fmt.Errorf("manifest-sync RBAC bindings revoked (%s): %s", b.Reason, b.Message)
					_ = release(revErr)
					return nil, nil, revErr
				}
			}
		}

		// Require BOTH controller sign-off (Bound, proving policy verification
		// and dryRun enforcement probes passed) AND live SSAR confirmation that
		// kube-apiserver's RBAC authorizer actually permits the sync SA writes.
		if boundByController {
			allowed, ssarErr := checkManifestSyncSSAR(waitCtx, syncCS, true)
			if ssarErr == nil && allowed {
				return syncCfg, release, nil
			}
		}

		timer := time.NewTimer(pollEvery)
		select {
		case <-waitCtx.Done():
			timer.Stop()
			waitErr := fmt.Errorf("timed out waiting for manifest-sync RBAC bindings to become active in SSAR: %w", waitCtx.Err())
			_ = release(waitErr)
			return nil, nil, waitErr
		case <-timer.C:
		}
	}
}

func (r *Reconciler) patchManifestSyncStatus(
	ctx context.Context,
	u *v1alpha1.TalosUpgrade,
	desired *v1alpha1.TalosManifestSyncStatus,
) error {
	writeCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), statusPersistTimeout)
	defer cancel()

	var latest v1alpha1.TalosUpgrade
	if err := r.reader().Get(writeCtx, client.ObjectKeyFromObject(u), &latest); err != nil {
		if apierrors.IsNotFound(err) {
			return errUpgradeReplaced
		}
		return fmt.Errorf("%w: %w", errStatusPersist, err)
	}
	if latest.UID != u.UID || !latest.DeletionTimestamp.IsZero() {
		return fmt.Errorf("%w: %w", errRequestCancelled, errUpgradeReplaced)
	}
	if latest.Status.Phase.IsTerminal() {
		u.Status = latest.Status
		u.ResourceVersion = latest.ResourceVersion
		return errAlreadyTerminal
	}
	base := latest.DeepCopy()
	latest.Status.ManifestSync = desired.DeepCopy()
	if err := r.Status().Patch(writeCtx, &latest, client.MergeFrom(base)); err != nil {
		if apierrors.IsNotFound(err) {
			return errUpgradeReplaced
		}
		return fmt.Errorf("%w: %w", errStatusPersist, err)
	}
	u.Status.ManifestSync = latest.Status.ManifestSync.DeepCopy()
	u.Status.ManifestSyncBinding = latest.Status.ManifestSyncBinding.DeepCopy()
	u.ResourceVersion = latest.ResourceVersion
	return nil
}

func (r *Reconciler) callReboot(ctx context.Context, u *v1alpha1.TalosUpgrade, nodeIdx int, nodeName string, auth *authorizedContext, endpoint string, mode v1alpha1.TalosRebootMode) (bool, error) {
	opCtx, cancel, err := r.grantDeadlineContext(ctx, auth.expiresAt)
	if err != nil {
		return false, err
	}
	defer cancel()
	cn := r.commonName(u, auth.request.UID, "reboot")
	cli, cleanup, err := r.ClientFactory.ForRole(opCtx, talos.RoleOperator, cn, auth.expiresAt, []string{endpoint}, auth.cfg.ServerCAPEM())
	if err != nil {
		return false, err
	}
	defer cleanup()

	// Final live recheck at the RPC boundary after status fence persistence
	// and ephemeral client setup.
	liveAuth, err := r.authorizeRPCBoundary(opCtx, u, nodeIdx, nodeName, endpoint)
	if err != nil {
		return false, err
	}
	rpcCtx, rpcCancel, err := r.grantDeadlineContext(opCtx, liveAuth.expiresAt)
	if err != nil {
		return false, err
	}
	defer rpcCancel()
	return true, cli.Reboot(rpcCtx, endpoint, mode)
}

func (r *Reconciler) checkClusterHealth(ctx context.Context, u *v1alpha1.TalosUpgrade, auth *authorizedContext) error {
	opCtx, cancel, err := r.grantDeadlineContext(ctx, auth.expiresAt)
	if err != nil {
		return err
	}
	defer cancel()

	cn := r.commonName(u, auth.request.UID, "health")
	cli, cleanup, err := r.ClientFactory.ForRole(opCtx, talos.RoleReader, cn, auth.expiresAt, auth.etcdEndpoints, auth.cfg.ServerCAPEM())
	if err != nil {
		return fmt.Errorf("health check client: %w", err)
	}
	defer cleanup()

	etcd, err := cli.EtcdHealth(opCtx, auth.etcdEndpoints)
	if err != nil {
		return fmt.Errorf("etcd health check failed: %w", err)
	}
	if etcd.Members <= 0 {
		return errors.New("etcd health check failed: 0 voting members reported")
	}
	if auth.cfg.EffectiveRequireFullQuorum() {
		if etcd.HealthyMembers < etcd.Members {
			return fmt.Errorf("etcd quorum degraded: %d/%d voting members healthy", etcd.HealthyMembers, etcd.Members)
		}
	} else if etcd.HealthyMembers <= etcd.Members/2 {
		return fmt.Errorf("etcd quorum lost: %d/%d voting members healthy", etcd.HealthyMembers, etcd.Members)
	}

	if r.checkK8sNodes() {
		expected := make(map[string]string, len(u.Spec.Nodes))
		if u.Spec.Operation == v1alpha1.TalosOperationUpgradeK8s && len(u.Spec.Nodes) == 0 {
			for k, v := range auth.approvedEndpoints {
				expected[k] = v
			}
		} else {
			for _, n := range u.Spec.Nodes {
				if ep, ok := auth.approvedEndpoints[n]; ok {
					expected[n] = ep
				}
			}
		}
		if err := r.checkK8sNodesReady(opCtx, expected); err != nil {
			return err
		}
	}
	return nil
}

func (r *Reconciler) checkK8sNodesReady(ctx context.Context, expectedTargets map[string]string) error {
	var nodes corev1.NodeList
	if err := r.reader().List(ctx, &nodes); err != nil {
		return fmt.Errorf("list Kubernetes nodes for health check: %w", err)
	}
	if len(nodes.Items) == 0 {
		return errors.New("kubernetes node readiness check failed: 0 nodes returned")
	}

	readyIPs := make(map[string]struct{}, len(nodes.Items))
	for i := range nodes.Items {
		n := &nodes.Items[i]
		if !isNodeReady(n) {
			return fmt.Errorf("kubernetes node %q is not Ready", n.Name)
		}
		// Match targets strictly by node IP (mirroring Talos SDK NodeIPs) so a
		// renamed or mismatched node cannot satisfy Ready evidence for an
		// approved endpoint IP.
		ip := nodeSDKAddress(n)
		if ip == "" {
			return fmt.Errorf("kubernetes node %q has no usable InternalIP or ExternalIP", n.Name)
		}
		readyIPs[ip] = struct{}{}
	}
	for targetName, targetEP := range expectedTargets {
		if _, ok := readyIPs[talos.EndpointHost(targetEP)]; !ok {
			return fmt.Errorf("target node %q (%s) not found by IP among Ready Kubernetes nodes", targetName, targetEP)
		}
	}
	return nil
}

func isNodeReady(node *corev1.Node) bool {
	for _, cond := range node.Status.Conditions {
		if cond.Type == corev1.NodeReady {
			return cond.Status == corev1.ConditionTrue
		}
	}
	return false
}

func (r *Reconciler) waitForNodeHealthy(
	ctx context.Context,
	u *v1alpha1.TalosUpgrade,
	idx int,
	nodeName string,
	preBootID string,
	preIdentity string,
	preHardwareUUID string,
	expectedVersion *talos.Semver,
) error {
	deadline := r.now().Add(r.nodeWaitTimeout())
	var lastErr error

	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		liveAuth, err := r.verifyLiveAuthorization(ctx, u)
		if err != nil {
			return err
		}
		endpoint, err := resolvePinnedNodeEndpoint(u, idx, liveAuth, nodeName)
		if err != nil {
			return err
		}

		lastErr = r.checkNodePostOp(ctx, u, liveAuth, nodeName, endpoint, preBootID, preIdentity, preHardwareUUID, expectedVersion)
		if lastErr == nil {
			return nil
		}
		lastErr = r.classifyDeadlineErr(u, liveAuth.expiresAt, lastErr)
		if errors.Is(lastErr, errRequestCancelled) {
			return lastErr
		}

		if !r.now().Before(deadline) {
			return fmt.Errorf("timed out waiting for node %s to become healthy: %w", nodeName, lastErr)
		}

		waitFor := r.pollInterval()
		if rem := liveAuth.expiresAt.Sub(r.now()); rem < waitFor {
			waitFor = rem
		}
		if waitFor <= 0 {
			return fmt.Errorf("%w: AccessRequest grant expired while waiting for node %s", errRequestCancelled, nodeName)
		}

		timer := time.NewTimer(waitFor)
		select {
		case <-ctx.Done():
			timer.Stop()
			return ctx.Err()
		case <-timer.C:
		}
	}
}

func (r *Reconciler) checkNodePostOp(
	ctx context.Context,
	u *v1alpha1.TalosUpgrade,
	auth *authorizedContext,
	nodeName string,
	endpoint string,
	preBootID string,
	preIdentity string,
	preHardwareUUID string,
	expectedVersion *talos.Semver,
) error {
	opCtx, cancel, err := r.grantDeadlineContext(ctx, auth.expiresAt)
	if err != nil {
		return err
	}
	defer cancel()

	readerEndpoints := mergeUniqueEndpoints([]string{endpoint}, auth.etcdEndpoints)
	cn := r.commonName(u, auth.request.UID, "verify")
	cli, cleanup, err := r.ClientFactory.ForRole(opCtx, talos.RoleReader, cn, auth.expiresAt, readerEndpoints, auth.cfg.ServerCAPEM())
	if err != nil {
		return err
	}
	defer cleanup()

	if preBootID != "" {
		postProof, err := cli.NodeBootProof(opCtx, endpoint)
		if err != nil {
			return err
		}
		if preIdentity != "" && postProof.Identity != preIdentity {
			return fmt.Errorf("%w: endpoint %s for node %s now identifies as %q (expected %q)",
				errRequestCancelled, endpoint, nodeName, postProof.Identity, preIdentity)
		}
		if preHardwareUUID != "" && postProof.HardwareUUID != preHardwareUUID {
			return fmt.Errorf("%w: endpoint %s for node %s now reports hardware UUID %q (expected %q)",
				errRequestCancelled, endpoint, nodeName, postProof.HardwareUUID, preHardwareUUID)
		}
		rebooted, err := bootProofIndicatesReboot(preBootID, postProof.BootID)
		if err != nil {
			return fmt.Errorf("node %s reboot proof check failed: %w", nodeName, err)
		}
		if !rebooted {
			return fmt.Errorf("node %s has not completed reboot yet (still on boot proof %s)", nodeName, preBootID)
		}
	}

	if expectedVersion != nil {
		verRaw, err := cli.NodeVersion(opCtx, endpoint)
		if err != nil {
			return err
		}
		ver, err := talos.ParseSemver(verRaw)
		if err != nil {
			return err
		}
		if ver.Compare(*expectedVersion) != 0 {
			return fmt.Errorf("node version is %s, waiting for %s", ver, *expectedVersion)
		}
	}

	if err := cli.ServicesHealthy(opCtx, endpoint); err != nil {
		return err
	}

	etcd, err := cli.EtcdHealth(opCtx, auth.etcdEndpoints)
	if err != nil {
		return err
	}
	if etcd.Members <= 0 {
		return errors.New("etcd reported 0 voting members")
	}
	if auth.cfg.EffectiveRequireFullQuorum() {
		if etcd.HealthyMembers < etcd.Members {
			return fmt.Errorf("etcd quorum %d/%d voting members healthy", etcd.HealthyMembers, etcd.Members)
		}
	} else if etcd.HealthyMembers <= etcd.Members/2 {
		return fmt.Errorf("etcd quorum %d/%d voting members healthy", etcd.HealthyMembers, etcd.Members)
	}

	if r.checkK8sNodes() {
		if err := r.checkK8sNodesReady(opCtx, map[string]string{nodeName: endpoint}); err != nil {
			return err
		}
	}
	return nil
}

func (r *Reconciler) setPreFlightCondition(u *v1alpha1.TalosUpgrade, ok bool, msg string) {
	status := metav1.ConditionFalse
	reason := "PreFlightFailed"
	if ok {
		status = metav1.ConditionTrue
		reason = "Healthy"
	}
	meta.SetStatusCondition(&u.Status.Conditions, metav1.Condition{
		Type:               v1alpha1.ConditionTalosUpgradePreFlight,
		Status:             status,
		ObservedGeneration: u.Generation,
		Reason:             reason,
		Message:            truncateMessage(msg),
	})
}

func (r *Reconciler) finishTerminal(ctx context.Context, u *v1alpha1.TalosUpgrade, phase v1alpha1.TalosUpgradePhase, msg string) error {
	if u.Status.Phase.IsTerminal() {
		r.clearUpgradeState(u.UID, u.Status.AccessRequestUID)
		if !talos.HasActiveFence(u) {
			return r.removeFinalizer(ctx, u)
		}
		return nil
	}
	if phase != v1alpha1.TalosUpgradePhaseSucceeded && talos.HasDurableSuccess(u) {
		return errStaleStatusWrite
	}
	now := metav1.NewTime(r.now())
	u.Status.Phase = phase
	u.Status.CurrentNode = ""
	u.Status.Message = truncateMessage(msg)
	u.Status.CompletedAt = &now

	if phase == v1alpha1.TalosUpgradePhaseCancelled {
		for i := range u.Status.Nodes {
			if u.Status.Nodes[i].Phase == v1alpha1.TalosNodePhasePending {
				u.Status.Nodes[i].Phase = v1alpha1.TalosNodePhaseSkipped
				u.Status.Nodes[i].Message = "skipped: authorization ended"
			}
		}
	}

	if u.Status.ManifestSync != nil && u.Status.ManifestSync.Phase == v1alpha1.TalosManifestSyncPhaseActive {
		u.Status.ManifestSync.Phase = v1alpha1.TalosManifestSyncPhaseFailed
		u.Status.ManifestSync.CompletedAt = &now
		u.Status.ManifestSync.Message = truncateMessage(msg)
	}

	condStatus := metav1.ConditionFalse
	reason := string(phase)
	if phase == v1alpha1.TalosUpgradePhaseSucceeded {
		condStatus = metav1.ConditionTrue
	}
	meta.SetStatusCondition(&u.Status.Conditions, metav1.Condition{
		Type:               v1alpha1.ConditionTalosUpgradeComplete,
		Status:             condStatus,
		ObservedGeneration: u.Generation,
		Reason:             reason,
		Message:            u.Status.Message,
	})

	if err := r.persistStatus(ctx, u); err != nil {
		if errors.Is(err, errUpgradeReplaced) || apierrors.IsNotFound(err) || errors.Is(err, errAlreadyTerminal) {
			r.clearUpgradeState(u.UID, u.Status.AccessRequestUID)
			return nil
		}
		return err
	}
	r.clearUpgradeState(u.UID, u.Status.AccessRequestUID)
	if !talos.HasActiveFence(u) {
		return r.removeFinalizer(ctx, u)
	}
	return nil
}

// bootProofIndicatesReboot compares pre- and post-operation boot proofs using
// ONLY a shared proof scheme (boot-id vs boot-id, or boot-time vs boot-time).
// A scheme transition without a shared comparable component (for example
// "boot-id:abc" -> "boot-time:123" when COSI BootID disappeared) fails closed
// instead of falsely inferring a reboot, while a Talos 1.13 -> 1.14 upgrade
// ("boot-time:100" -> "boot-id:xyz;boot-time:200") safely compares boot-time.
func bootProofIndicatesReboot(pre, post string) (bool, error) {
	preID, preTime, preScheme := parseBootProof(pre)
	postID, postTime, postScheme := parseBootProof(post)

	if preID != "" && postID != "" {
		return postID != preID, nil
	}
	if preTime != "" && postTime != "" {
		return postTime != preTime, nil
	}
	if !preScheme && !postScheme {
		return post != pre, nil
	}
	return false, fmt.Errorf("incomparable boot proof schemes (pre=%q, post=%q): refusing to infer reboot", pre, post)
}

func parseBootProof(raw string) (bootID, bootTime string, hasScheme bool) {
	for _, part := range strings.Split(raw, ";") {
		part = strings.TrimSpace(part)
		switch {
		case strings.HasPrefix(part, "boot-id:"):
			bootID = strings.TrimSpace(strings.TrimPrefix(part, "boot-id:"))
			hasScheme = true
		case strings.HasPrefix(part, "boot-time:"):
			bootTime = strings.TrimSpace(strings.TrimPrefix(part, "boot-time:"))
			hasScheme = true
		}
	}
	return bootID, bootTime, hasScheme
}

func upgradePhaseRank(p v1alpha1.TalosUpgradePhase) int {
	switch p {
	case "":
		return 0
	case v1alpha1.TalosUpgradePhaseWaitingForApproval:
		return 1
	case v1alpha1.TalosUpgradePhaseAuthorized:
		return 2
	case v1alpha1.TalosUpgradePhaseRunning:
		return 3
	case v1alpha1.TalosUpgradePhaseSucceeded, v1alpha1.TalosUpgradePhaseFailed, v1alpha1.TalosUpgradePhaseCancelled:
		return 4
	default:
		return 0
	}
}

// clearNotDispatchedFence resets a node's dispatch fence using conditional
// optimistic concurrency when authorization or read-only preflight failed BEFORE
// any mutating/snapshot RPC was invoked. On a 409 conflict, it retries against
// the fresh ResourceVersion if either:
//   - the upgrade is still Running with identical fence/progress status, or
//   - the upgrade was concurrently marked Cancelled or Failed while still
//     holding this exact unsent DispatchedAt on Nodes[idx], in which case it
//     clears only that unsent node fence while preserving the terminal phase
//     and metadata, removes the finalizer if no active fences remain, and
//     returns errAlreadyTerminal.
func (r *Reconciler) clearNotDispatchedFence(ctx context.Context, u *v1alpha1.TalosUpgrade, idx int, msg string) error {
	if !u.DeletionTimestamp.IsZero() && len(u.Finalizers) == 0 {
		return fmt.Errorf("%w: %w: TalosUpgrade %s/%s (deleting)", errRequestCancelled, errUpgradeReplaced, u.Namespace, u.Name)
	}
	writeCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), statusPersistTimeout)
	defer cancel()

	expectedStatus := u.Status.DeepCopy()
	desiredStatus := expectedStatus.DeepCopy()
	desiredStatus.CurrentNode = ""
	if idx >= 0 && idx < len(desiredStatus.Nodes) {
		desiredStatus.Nodes[idx].DispatchedAt = nil
		desiredStatus.Nodes[idx].StartedAt = nil
		desiredStatus.Nodes[idx].PreBootID = ""
		desiredStatus.Nodes[idx].NodeIdentity = ""
		desiredStatus.Nodes[idx].HardwareUUID = ""
		desiredStatus.Nodes[idx].Phase = v1alpha1.TalosNodePhasePending
		desiredStatus.Nodes[idx].Message = msg
	}
	desiredStatus.Message = msg

	candidate := u.DeepCopy()
	candidate.Status = *desiredStatus
	clearingTerminal := false

	const maxAttempts = 5
	for attempt := 0; attempt < maxAttempts; attempt++ {
		if candidate.ResourceVersion != "" {
			err := r.Status().Update(writeCtx, candidate)
			if err == nil {
				u.Status = candidate.Status
				u.ResourceVersion = candidate.ResourceVersion
				u.Finalizers = slices.Clone(candidate.Finalizers)
				if clearingTerminal {
					if !talos.HasActiveFence(candidate) {
						if fErr := r.removeFinalizer(ctx, candidate); fErr != nil {
							return fErr
						}
						u.Finalizers = slices.Clone(candidate.Finalizers)
						u.ResourceVersion = candidate.ResourceVersion
					}
					return errAlreadyTerminal
				}
				return nil
			}
			if !apierrors.IsConflict(err) {
				return fmt.Errorf("%w: %w", errStatusPersist, err)
			}
		}
		if attempt == maxAttempts-1 {
			return errStaleStatusWrite
		}

		var latest v1alpha1.TalosUpgrade
		if err := r.reader().Get(writeCtx, client.ObjectKeyFromObject(u), &latest); err != nil {
			return fmt.Errorf("%w: %w", errStatusPersist, err)
		}
		if latest.UID != u.UID || (!latest.DeletionTimestamp.IsZero() && len(latest.Finalizers) == 0) {
			return fmt.Errorf("%w: %w: TalosUpgrade %s/%s (UID mismatch or deleting)", errRequestCancelled, errUpgradeReplaced, u.Namespace, u.Name)
		}
		if latest.Status.Phase.IsTerminal() {
			if talos.HasActiveFence(&latest) && matchesUnsentTerminalFence(&latest.Status, expectedStatus, idx) {
				clearTerminalNodeFence(&latest.Status, idx, msg)
				candidate = &latest
				clearingTerminal = true
				continue
			}
			if !talos.HasActiveFence(&latest) && controllerutil.ContainsFinalizer(&latest, TalosUpgradeFinalizer) {
				if fErr := r.removeFinalizer(ctx, &latest); fErr != nil {
					return fErr
				}
			}
			u.Status = latest.Status
			u.ResourceVersion = latest.ResourceVersion
			u.Finalizers = slices.Clone(latest.Finalizers)
			return errAlreadyTerminal
		}
		if !sameFenceStatus(&latest.Status, expectedStatus) {
			u.Status = latest.Status
			u.ResourceVersion = latest.ResourceVersion
			return errStaleStatusWrite
		}

		latest.Status = *desiredStatus
		candidate = &latest
		clearingTerminal = false
	}
	return errStaleStatusWrite
}

func matchesUnsentTerminalFence(latest, expected *v1alpha1.TalosUpgradeStatus, idx int) bool {
	if latest == nil || expected == nil {
		return false
	}
	if latest.Phase != v1alpha1.TalosUpgradePhaseCancelled && latest.Phase != v1alpha1.TalosUpgradePhaseFailed {
		return false
	}
	if latest.AccessRequestName != expected.AccessRequestName ||
		latest.AccessRequestUID != expected.AccessRequestUID ||
		latest.Grant != expected.Grant ||
		latest.ApprovedPlanDigest != expected.ApprovedPlanDigest {
		return false
	}
	if idx < 0 || idx >= len(expected.Nodes) || idx >= len(latest.Nodes) {
		return false
	}
	expNode := expected.Nodes[idx]
	latNode := latest.Nodes[idx]
	if expNode.DispatchedAt == nil || latNode.DispatchedAt == nil {
		return false
	}
	if latNode.Name != expNode.Name || latNode.Endpoint != expNode.Endpoint {
		return false
	}
	if latNode.Phase == v1alpha1.TalosNodePhaseSucceeded {
		return false
	}
	return latNode.DispatchedAt.Equal(expNode.DispatchedAt)
}

func clearTerminalNodeFence(status *v1alpha1.TalosUpgradeStatus, idx int, msg string) {
	if status.CurrentNode == status.Nodes[idx].Name {
		status.CurrentNode = ""
	}
	status.Nodes[idx].DispatchedAt = nil
	status.Nodes[idx].StartedAt = nil
	status.Nodes[idx].PreBootID = ""
	status.Nodes[idx].NodeIdentity = ""
	status.Nodes[idx].HardwareUUID = ""
	if status.Phase == v1alpha1.TalosUpgradePhaseCancelled {
		status.Nodes[idx].Phase = v1alpha1.TalosNodePhaseSkipped
	} else {
		status.Nodes[idx].Phase = v1alpha1.TalosNodePhaseFailed
	}
	status.Nodes[idx].Message = msg
}

func sameFenceStatus(latest, expected *v1alpha1.TalosUpgradeStatus) bool {
	if latest == nil || expected == nil {
		return false
	}
	if latest.Phase != v1alpha1.TalosUpgradePhaseRunning || expected.Phase != v1alpha1.TalosUpgradePhaseRunning {
		return false
	}
	if latest.AccessRequestName != expected.AccessRequestName ||
		latest.AccessRequestUID != expected.AccessRequestUID ||
		latest.Grant != expected.Grant ||
		latest.ApprovedPlanDigest != expected.ApprovedPlanDigest ||
		latest.CurrentNode != expected.CurrentNode ||
		latest.CurrentVersion != expected.CurrentVersion ||
		latest.TargetVersion != expected.TargetVersion ||
		latest.Message != expected.Message {
		return false
	}
	if !maps.Equal(latest.ApprovedEndpoints, expected.ApprovedEndpoints) ||
		!slices.Equal(latest.ApprovedEtcdEndpoints, expected.ApprovedEtcdEndpoints) {
		return false
	}
	if !sameMetaTime(latest.AuthorizedAt, expected.AuthorizedAt) ||
		!sameMetaTime(latest.ExpiresAt, expected.ExpiresAt) ||
		!sameMetaTime(latest.StartedAt, expected.StartedAt) ||
		!sameMetaTime(latest.CompletedAt, expected.CompletedAt) {
		return false
	}
	if !sameSnapshotStatus(latest.EtcdSnapshot, expected.EtcdSnapshot) {
		return false
	}
	if len(latest.Nodes) != len(expected.Nodes) {
		return false
	}
	for i := range latest.Nodes {
		a, b := latest.Nodes[i], expected.Nodes[i]
		if a.Name != b.Name ||
			a.Endpoint != b.Endpoint ||
			a.Phase != b.Phase ||
			a.FromVersion != b.FromVersion ||
			a.ToVersion != b.ToVersion ||
			a.PreBootID != b.PreBootID ||
			a.NodeIdentity != b.NodeIdentity ||
			a.HardwareUUID != b.HardwareUUID ||
			a.Message != b.Message ||
			!sameMetaTime(a.DispatchedAt, b.DispatchedAt) ||
			!sameMetaTime(a.StartedAt, b.StartedAt) ||
			!sameMetaTime(a.CompletedAt, b.CompletedAt) {
			return false
		}
	}
	if len(latest.Conditions) != len(expected.Conditions) {
		return false
	}
	for i := range latest.Conditions {
		a, b := latest.Conditions[i], expected.Conditions[i]
		if a.Type != b.Type ||
			a.Status != b.Status ||
			a.ObservedGeneration != b.ObservedGeneration ||
			a.Reason != b.Reason ||
			a.Message != b.Message ||
			!sameMetaTime(&a.LastTransitionTime, &b.LastTransitionTime) {
			return false
		}
	}
	return true
}

func sameMetaTime(a, b *metav1.Time) bool {
	if a == nil || b == nil {
		return a == nil && b == nil
	}
	return a.Time.Equal(b.Time)
}

func sameSnapshotStatus(a, b *v1alpha1.TalosEtcdSnapshotStatus) bool {
	if a == nil || b == nil {
		return a == nil && b == nil
	}
	return *a == *b
}

// appendTerminalStatusNote appends a diagnostic note (such as a failed boot
// lineage restore after an unsent rollback) to an already-terminal
// TalosUpgrade using conditional optimistic concurrency without altering its
// terminal phase or fence state.
func (r *Reconciler) appendTerminalStatusNote(ctx context.Context, u *v1alpha1.TalosUpgrade, idx int, note string) {
	if note == "" {
		return
	}
	writeCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), statusPersistTimeout)
	defer cancel()

	const maxAttempts = 3
	for attempt := 0; attempt < maxAttempts; attempt++ {
		var latest v1alpha1.TalosUpgrade
		if err := r.reader().Get(writeCtx, client.ObjectKeyFromObject(u), &latest); err != nil {
			return
		}
		if latest.UID != u.UID || !latest.Status.Phase.IsTerminal() {
			return
		}
		if !strings.Contains(latest.Status.Message, note) {
			if latest.Status.Message != "" {
				latest.Status.Message = truncateMessage(latest.Status.Message + "; " + note)
			} else {
				latest.Status.Message = truncateMessage(note)
			}
		}
		if idx >= 0 && idx < len(latest.Status.Nodes) && !strings.Contains(latest.Status.Nodes[idx].Message, note) {
			if latest.Status.Nodes[idx].Message != "" {
				latest.Status.Nodes[idx].Message = truncateMessage(latest.Status.Nodes[idx].Message + "; " + note)
			} else {
				latest.Status.Nodes[idx].Message = truncateMessage(note)
			}
		}
		condStatus := metav1.ConditionFalse
		if latest.Status.Phase == v1alpha1.TalosUpgradePhaseSucceeded {
			condStatus = metav1.ConditionTrue
		}
		meta.SetStatusCondition(&latest.Status.Conditions, metav1.Condition{
			Type:               v1alpha1.ConditionTalosUpgradeComplete,
			Status:             condStatus,
			ObservedGeneration: latest.Generation,
			Reason:             string(latest.Status.Phase),
			Message:            latest.Status.Message,
		})
		if err := r.Status().Update(writeCtx, &latest); err != nil {
			if apierrors.IsConflict(err) {
				continue
			}
			return
		}
		u.Status = latest.Status
		u.ResourceVersion = latest.ResourceVersion
		return
	}
}

// persistFailure persists a node/pre-flight failure status before returning
// origErr. Any status persistence error (stale conflict, cancellation, or
// transient API write error wrapped in errStatusPersist) is propagated instead
// of origErr so Reconcile retries cleanly rather than terminalizing on a failed
// status write or overwriting fresher progress with Failed.
func (r *Reconciler) persistFailure(ctx context.Context, u *v1alpha1.TalosUpgrade, origErr error) error {
	if pErr := r.persistStatus(ctx, u); pErr != nil {
		return pErr
	}
	return origErr
}

func equalManifestSyncBindingStatus(a, b *v1alpha1.TalosManifestSyncBindingStatus) bool {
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

func (r *Reconciler) persistStatus(ctx context.Context, u *v1alpha1.TalosUpgrade) error {
	if !u.DeletionTimestamp.IsZero() {
		return fmt.Errorf("%w: %w: TalosUpgrade %s/%s (deleting)", errRequestCancelled, errUpgradeReplaced, u.Namespace, u.Name)
	}
	writeCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), statusPersistTimeout)
	defer cancel()

	// Use optimistic concurrency on u.ResourceVersion first so stale updates
	// can never blindly clobber concurrent phase transitions, terminal states,
	// or fresher Running child progress / dispatch fences.
	desiredStatus := u.Status.DeepCopy()
	candidate := u.DeepCopy()

	for attempt := 0; attempt < 3; attempt++ {
		if candidate.ResourceVersion != "" {
			err := r.Status().Update(writeCtx, candidate)
			if err == nil {
				u.Status = candidate.Status
				u.ResourceVersion = candidate.ResourceVersion
				return nil
			}
			if !apierrors.IsConflict(err) {
				return fmt.Errorf("%w: %w", errStatusPersist, err)
			}
		}

		var latest v1alpha1.TalosUpgrade
		if err := r.reader().Get(writeCtx, client.ObjectKeyFromObject(u), &latest); err != nil {
			return fmt.Errorf("%w: %w", errStatusPersist, err)
		}
		if latest.UID != u.UID || !latest.DeletionTimestamp.IsZero() {
			return fmt.Errorf("%w: %w: TalosUpgrade %s/%s (UID mismatch or deleting)", errRequestCancelled, errUpgradeReplaced, u.Namespace, u.Name)
		}

		// Terminal phases are strictly immutable: never overwrite ANY terminal
		// phase (Succeeded, Failed, Cancelled) with a non-terminal or different
		// terminal phase.
		if latest.Status.Phase.IsTerminal() {
			u.Status = latest.Status
			u.ResourceVersion = latest.ResourceVersion
			return errAlreadyTerminal
		}

		if upgradePhaseRank(latest.Status.Phase) > upgradePhaseRank(desiredStatus.Phase) {
			// Refuse to regress phase (for example stale WaitingForApproval
			// racing with Authorized or Running).
			u.Status = latest.Status
			u.ResourceVersion = latest.ResourceVersion
			return errStaleStatusWrite
		}
		if latest.Status.AccessRequestUID != "" && desiredStatus.AccessRequestUID != latest.Status.AccessRequestUID {
			// Refuse to clear or overwrite an already-recorded AccessRequest binding.
			u.Status = latest.Status
			u.ResourceVersion = latest.ResourceVersion
			return errStaleStatusWrite
		}

		// jita-controller owns status.manifestSyncBinding; always preserve the
		// live value across retries so jita-talos-provider never modifies it.
		bindingChanged := !equalManifestSyncBindingStatus(latest.Status.ManifestSyncBinding, desiredStatus.ManifestSyncBinding)
		desiredStatus.ManifestSyncBinding = latest.Status.ManifestSyncBinding.DeepCopy()

		// On a same-Running conflict, never rebase a stale whole status over
		// potentially fresher child node phases or dispatch fences; requeue
		// from a fresh read instead — unless the only concurrent writer was
		// jita-controller updating status.manifestSyncBinding.
		if latest.Status.Phase == v1alpha1.TalosUpgradePhaseRunning && !desiredStatus.Phase.IsTerminal() {
			if !bindingChanged {
				u.Status = latest.Status
				u.ResourceVersion = latest.ResourceVersion
				return errStaleStatusWrite
			}
			latest.Status = *desiredStatus
			candidate = &latest
			continue
		}

		// Never overwrite durable child completion with Cancelled or Failed.
		if desiredStatus.Phase.IsTerminal() && desiredStatus.Phase != v1alpha1.TalosUpgradePhaseSucceeded && talos.HasDurableSuccess(&latest) {
			u.Status = latest.Status
			u.ResourceVersion = latest.ResourceVersion
			return errStaleStatusWrite
		}

		// When cancelling a Running upgrade after a conflict, preserve fresher
		// child node progress and dispatch fences from latest, marking only
		// Pending nodes as Skipped.
		if desiredStatus.Phase == v1alpha1.TalosUpgradePhaseCancelled && latest.Status.Phase == v1alpha1.TalosUpgradePhaseRunning {
			merged := *desiredStatus
			if len(latest.Status.Nodes) > 0 {
				merged.Nodes = slices.Clone(latest.Status.Nodes)
				for i := range merged.Nodes {
					if merged.Nodes[i].Phase == v1alpha1.TalosNodePhasePending {
						merged.Nodes[i].Phase = v1alpha1.TalosNodePhaseSkipped
						merged.Nodes[i].Message = "skipped: authorization ended"
					}
				}
			}
			if latest.Status.EtcdSnapshot != nil {
				merged.EtcdSnapshot = latest.Status.EtcdSnapshot.DeepCopy()
			}
			if latest.Status.CurrentVersion != "" && merged.CurrentVersion == "" {
				merged.CurrentVersion = latest.Status.CurrentVersion
			}
			if latest.Status.ManifestSync != nil && latest.Status.ManifestSync.Phase == v1alpha1.TalosManifestSyncPhaseActive {
				done := metav1.NewTime(r.now())
				ms := latest.Status.ManifestSync.DeepCopy()
				ms.Phase = v1alpha1.TalosManifestSyncPhaseFailed
				ms.CompletedAt = &done
				ms.Message = "cancelled: authorization ended"
				merged.ManifestSync = ms
			} else if latest.Status.ManifestSync != nil {
				merged.ManifestSync = latest.Status.ManifestSync.DeepCopy()
			}
			latest.Status = merged
			candidate = &latest
			continue
		}

		latest.Status = *desiredStatus
		candidate = &latest
	}
	if err := r.Status().Update(writeCtx, candidate); err != nil {
		if apierrors.IsConflict(err) {
			return errStaleStatusWrite
		}
		return fmt.Errorf("%w: %w", errStatusPersist, err)
	}
	u.Status = candidate.Status
	u.ResourceVersion = candidate.ResourceVersion
	return nil
}

func truncateMessage(msg string) string {
	if len(msg) <= maxStatusSummaryBytes {
		return msg
	}
	return msg[:maxStatusSummaryBytes-3] + "..."
}
