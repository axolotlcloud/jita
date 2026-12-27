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

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/equality"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/rest"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/builder"
	"sigs.k8s.io/controller-runtime/pkg/client"
	ctrlcontroller "sigs.k8s.io/controller-runtime/pkg/controller"
	"sigs.k8s.io/controller-runtime/pkg/controller/controllerutil"
	"sigs.k8s.io/controller-runtime/pkg/event"
	"sigs.k8s.io/controller-runtime/pkg/handler"
	"sigs.k8s.io/controller-runtime/pkg/log"
	"sigs.k8s.io/controller-runtime/pkg/predicate"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"

	"github.com/axolotlcloud/jita/api/v1alpha1"
	"github.com/axolotlcloud/jita/internal/redact"
	"github.com/axolotlcloud/jita/pkg/controller"
	"github.com/axolotlcloud/jita/pkg/provider"
	"github.com/axolotlcloud/jita/pkg/provider/talos"
	"github.com/axolotlcloud/jita/pkg/provider/talos/maintenance"
)

// TalosUpgradeFinalizer retains a TalosUpgrade until the operation reaches
// Succeeded, has no active dispatch fence (e.g. unsent RPC), or its fence is
// explicitly cleared by a human-approved ClearFence operation, so deleting a
// cancelled or failed upgrade cannot drop its mutual-exclusion fence. It also
// retains an EtcdSnapshot while streaming, without a post-dispatch fence.
const TalosUpgradeFinalizer = "jita.axolotl.cloud/talos-upgrade-fence"

const (
	defaultPollInterval          = 5 * time.Second
	defaultNodeWaitTimeout       = 10 * time.Minute
	defaultValidationWaitTimeout = 15 * time.Second
	statusPersistTimeout         = 10 * time.Second
	// defaultLoadTimeout bounds the uncached read of the reconciled object.
	defaultLoadTimeout        = 30 * time.Second
	clearFenceEvidenceTimeout = 30 * time.Second
	validationRetryDelay      = 200 * time.Millisecond
	cancelledTombstoneTTL     = 10 * time.Minute
	maxCancelledEntries       = 1024
)

var (
	errWaitingApproval      = errors.New("waiting for AccessRequest approval")
	errAwaitingValidation   = errors.New("waiting for AccessProvider catalog validation")
	errAnotherUpgradeActive = errors.New("another TalosUpgrade is active or holds an uncleared dispatch fence")
	errRequestCancelled     = errors.New("AccessRequest authorization ended")
	errGrantExpired         = errors.New("AccessRequest grant expired")
	errNodeIdentityMismatch = fmt.Errorf("%w: node identity mismatch", errRequestCancelled)
	errValidationFailed     = errors.New("TalosUpgrade failed live authorization validation")
	errUpgradeReplaced      = errors.New("TalosUpgrade was deleted or replaced")
	errStaleStatusWrite     = errors.New("stale TalosUpgrade status write superseded by newer state")
	errAlreadyTerminal      = fmt.Errorf("%w: live TalosUpgrade is already terminal", errStaleStatusWrite)
	// errControllerStopping means the reconcile context ended (manager
	// shutdown or lost leadership), so this process must not decide a
	// terminal outcome. The next leader resumes from the stored status.
	errControllerStopping = errors.New("controller stopping; leaving TalosUpgrade for the next leader")
	errStatusPersist      = errors.New("persist TalosUpgrade status")
	// errMaintenanceCordonHeld fails a node-disrupting run: a marked Node was
	// left cordoned and drained, and waiting would arm the run to fire the
	// moment a person uncordons it.
	errMaintenanceCordonHeld = errors.New("a Node carries a maintenance cordon marker")
)

type grantExpiredError struct {
	expiresAt time.Time
	msg       string
}

func (e *grantExpiredError) Error() string {
	return fmt.Sprintf("%s: %s", errRequestCancelled, e.msg)
}

func (e *grantExpiredError) Unwrap() []error {
	return []error{errRequestCancelled, errGrantExpired}
}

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
	APIReader             client.Reader
	KubeConfig            *rest.Config
	UpgradeNamespace      string
	EtcdSnapshotDir       string
	ClientFactory         ClientFactory
	GrantVerifier         LiveGrantVerifier
	TalosProvider         *talos.Provider
	Clock                 func() time.Time
	PollInterval          time.Duration
	NodeWaitTimeout       time.Duration
	ValidationWaitTimeout time.Duration
	// LoadTimeout bounds the uncached read of the reconciled object; zero
	// means defaultLoadTimeout.
	LoadTimeout time.Duration
	// CheckK8sNodes controls whether Kubernetes Node Ready checks run during
	// pre-flight and post-node health gates. Defaults to true when nil.
	CheckK8sNodes *bool
	// PromQuerier, LogProber, and CephStatus override or supply the read-only
	// sources of maintenance checks. When PromQuerier or LogProber is nil,
	// those sources go through the API server with KubeConfig; when CephStatus
	// is nil, actuator-backed Ceph checks fail closed as Unknown.
	PromQuerier maintenance.PromQuerier
	LogProber   maintenance.LogProber
	CephStatus  maintenance.CephStatusFetcher
	// ProviderPod is this controller's own Pod (downward API), used by
	// maintenance checks to verify placement off the target node.
	ProviderPod *maintenance.PodIdentity
	// NodeMaintenance is the --talos-node-maintenance kill switch. While it is
	// off, a NodeMaintenance TalosUpgrade ends Failed with a status-only write.
	NodeMaintenance bool
	// publishHook runs before a maintenance result is published (tests).
	publishHook func(context.Context) error
	// sourceErrorHook sees each Talos client error a Reconcile records
	// (tests).
	sourceErrorHook func(error)
	// drainWriterHook substitutes the guarded node-drain writer (tests).
	drainWriterHook func(context.Context, *v1alpha1.TalosUpgrade, string, v1alpha1.TalosNodeMaintenanceStep, time.Time) (drainWriter, error)
	// predicateHook replaces maintenance predicate evaluation (tests).
	predicateHook func(context.Context, *v1alpha1.TalosUpgrade, v1alpha1.TalosMaintenancePredicateName) (*v1alpha1.TalosMaintenancePredicate, error)
	// predicateValidFor gives predicateHook verdicts a validUntil (tests).
	predicateValidFor time.Duration

	mu                 sync.Mutex
	active             map[cancelKey]context.CancelFunc
	cancelled          map[cancelKey]time.Time
	pendingCompletions map[cancelKey]pendingCompletion
	// configPatchReads holds, per endpoint, a ConfigPatch preview read in
	// flight or when the last one finished, to bound requester-triggered
	// os:admin reads per node.
	configPatchReads map[string]configPatchReadSlot
}

func (r *Reconciler) now() time.Time {
	if r.Clock != nil {
		return r.Clock().UTC()
	}
	return time.Now().UTC()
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

func (r *Reconciler) pollInterval() time.Duration {
	if r.PollInterval > 0 {
		return r.PollInterval
	}
	return defaultPollInterval
}

func (r *Reconciler) loadTimeout() time.Duration {
	if r.LoadTimeout > 0 {
		return r.LoadTimeout
	}
	return defaultLoadTimeout
}

func (r *Reconciler) nodeWaitTimeout() time.Duration {
	if r.NodeWaitTimeout > 0 {
		return r.NodeWaitTimeout
	}
	return defaultNodeWaitTimeout
}

// dispatchWaitDeadline is persisted with DispatchedAt so a resumed run keeps
// the original bound for read-only verification.
func (r *Reconciler) dispatchWaitDeadline(dispatchedAt metav1.Time) *metav1.Time {
	d := metav1.NewTime(dispatchedAt.Add(r.nodeWaitTimeout()))
	return &d
}

// resumeWaitDeadline returns the node's persisted wait deadline, or
// DispatchedAt plus nodeWaitTimeout for a fence written before waitDeadline
// existed.
func (r *Reconciler) resumeWaitDeadline(n *v1alpha1.TalosUpgradeNodeStatus) time.Time {
	if n.WaitDeadline != nil && !n.WaitDeadline.IsZero() {
		return n.WaitDeadline.Time
	}
	return n.DispatchedAt.Add(r.nodeWaitTimeout())
}

func (r *Reconciler) validationWaitTimeout() time.Duration {
	if r.ValidationWaitTimeout > 0 {
		return r.ValidationWaitTimeout
	}
	return defaultValidationWaitTimeout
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
	inner := client.Reader(r.Client)
	if r.APIReader != nil {
		inner = r.APIReader
	}
	if inner == nil {
		return nil
	}
	return recordingReader{inner: inner}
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
	parent := reconcileParentCtx(ctx)
	if parent.Err() != nil {
		return errControllerStopping
	}
	if !u.DeletionTimestamp.IsZero() {
		r.clearUpgradeState(u.UID, pc.accessRequestUID)
		return nil
	}
	writeCtx, cancel := context.WithTimeout(parent, statusPersistTimeout)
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
		if parent.Err() != nil {
			return errControllerStopping
		}
		if candidate.ResourceVersion != "" {
			err := r.Status().Update(writeCtx, candidate)
			if err == nil {
				u.Status = candidate.Status
				u.ResourceVersion = candidate.ResourceVersion
				r.clearUpgradeState(u.UID, pc.accessRequestUID)
				return r.removeFinalizer(parent, u)
			}
			if parent.Err() != nil {
				return errControllerStopping
			}
			if !apierrors.IsConflict(err) {
				if apierrors.IsNotFound(err) {
					r.clearUpgradeState(u.UID, pc.accessRequestUID)
					return nil
				}
				return fmt.Errorf("%w: %w", errStatusPersist, err)
			}
		}

		if parent.Err() != nil {
			return errControllerStopping
		}
		var latest v1alpha1.TalosUpgrade
		if err := r.reader().Get(writeCtx, client.ObjectKeyFromObject(u), &latest); err != nil {
			if parent.Err() != nil {
				return errControllerStopping
			}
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
	if parent.Err() != nil {
		return errControllerStopping
	}
	if err := r.Status().Update(writeCtx, candidate); err != nil {
		if parent.Err() != nil {
			return errControllerStopping
		}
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

type reconcileParentCtxKey struct{}

// reconcileParentCtx returns the live parent reconcile context when ctx is a
// child operation context created by registerActive, or ctx itself otherwise.
func reconcileParentCtx(ctx context.Context) context.Context {
	if parent, ok := ctx.Value(reconcileParentCtxKey{}).(context.Context); ok && parent != nil {
		return parent
	}
	return ctx
}

func (r *Reconciler) registerActive(upgradeUID, accessRequestUID types.UID, parent context.Context) (context.Context, func()) {
	opCtx, cancel := context.WithCancel(context.WithValue(parent, reconcileParentCtxKey{}, parent))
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

// SetupWithManager registers three isolated controllers over TalosUpgrade:
//   - "talosupgrade" runs with MaxConcurrentReconciles=1 and reconciles all
//     fenced/mutating operations serially. It also removes stray fence
//     finalizers from terminal or deleting ConfigPatches.
//   - "talosupgrade-maintenance-check" runs read-only maintenance checks on a
//     separate worker pool so a slow or blocked read-only source cannot starve
//     fenced write reconciliations without raising write concurrency.
//   - "talosupgrade-configpatch-preview" runs ConfigPatch previews on their
//     own worker pool. A preview runs before any approval, so a requester
//     whose node is slow or unreachable can't hold the write worker.
//
// AccessRequest events only enqueue the worker owning the bound TalosUpgrade,
// so approvals and revocations trigger immediate reconciliation. The preview
// controller also watches the AccessCatalog, the talos AccessProvider, and
// ServiceAccounts: policy changes enqueue every ConfigPatch TalosUpgrade
// still waiting for approval, and a requester ServiceAccount lifecycle event
// (including the start of deletion) enqueues its waiting previews. A pending
// preview then publishes as soon as the provider accepts the current catalog
// and is withdrawn promptly when a subject, grant, or requester changes; the
// core controller doesn't update an unapproved Pending request for any of
// these.
func (r *Reconciler) SetupWithManager(mgr ctrl.Manager) error {
	if err := mgr.GetFieldIndexer().IndexField(context.Background(), &v1alpha1.TalosUpgrade{}, configPatchRequesterIndex, configPatchRequesterKeys); err != nil {
		return fmt.Errorf("index ConfigPatch requesters: %w", err)
	}

	isMaintObj := predicate.NewPredicateFuncs(func(obj client.Object) bool {
		u, ok := obj.(*v1alpha1.TalosUpgrade)
		return ok && upgradeWorkerFor(u) == workerMaintenance
	})
	isWriteObj := predicate.NewPredicateFuncs(func(obj client.Object) bool {
		u, ok := obj.(*v1alpha1.TalosUpgrade)
		return ok && (upgradeWorkerFor(u) == workerWrite || needsConfigPatchFinalizerCleanup(u))
	})
	isConfigPatchObj := predicate.NewPredicateFuncs(func(obj client.Object) bool {
		u, ok := obj.(*v1alpha1.TalosUpgrade)
		return ok && upgradeWorkerFor(u) == workerConfigPatch
	})

	if err := ctrl.NewControllerManagedBy(mgr).
		Named("talosupgrade").
		WithOptions(ctrlcontroller.Options{MaxConcurrentReconciles: 1}).
		For(&v1alpha1.TalosUpgrade{}, builder.WithPredicates(isWriteObj)).
		Watches(&v1alpha1.AccessRequest{}, handler.EnqueueRequestsFromMapFunc(r.accessRequestMapper(workerWrite))).
		Complete(reconcile.Func(r.reconcileWriteOnly)); err != nil {
		return err
	}
	if err := ctrl.NewControllerManagedBy(mgr).
		Named("talosupgrade-maintenance-check").
		WithOptions(ctrlcontroller.Options{MaxConcurrentReconciles: 2}).
		For(&v1alpha1.TalosUpgrade{}, builder.WithPredicates(isMaintObj)).
		Watches(&v1alpha1.AccessRequest{}, handler.EnqueueRequestsFromMapFunc(r.accessRequestMapper(workerMaintenance))).
		Complete(reconcile.Func(r.reconcileMaintenanceOnly)); err != nil {
		return err
	}
	return ctrl.NewControllerManagedBy(mgr).
		Named("talosupgrade-configpatch-preview").
		WithOptions(ctrlcontroller.Options{MaxConcurrentReconciles: 2}).
		For(&v1alpha1.TalosUpgrade{}, builder.WithPredicates(isConfigPatchObj)).
		Watches(&v1alpha1.AccessRequest{}, handler.EnqueueRequestsFromMapFunc(r.accessRequestMapper(workerConfigPatch))).
		Watches(&v1alpha1.AccessCatalog{}, handler.EnqueueRequestsFromMapFunc(r.mapConfigPatchPolicy)).
		Watches(&v1alpha1.AccessProvider{}, handler.EnqueueRequestsFromMapFunc(r.mapConfigPatchPolicy)).
		Watches(&corev1.ServiceAccount{}, handler.EnqueueRequestsFromMapFunc(r.mapConfigPatchRequester),
			builder.WithPredicates(configPatchRequesterLifecycle())).
		Complete(reconcile.Func(r.reconcileConfigPatchOnly))
}

// upgradeWorker names the controller that owns a TalosUpgrade.
type upgradeWorker int

const (
	workerWrite upgradeWorker = iota
	workerMaintenance
	workerConfigPatch
)

// upgradeWorkerFor classifies u. A ConfigPatch is always a preview, even if
// it also carried spec.maintenance (which the CRD rejects), so it can never
// reach the maintenance check either.
func upgradeWorkerFor(u *v1alpha1.TalosUpgrade) upgradeWorker {
	switch {
	case isConfigPatchPreview(u):
		return workerConfigPatch
	case isMaintenanceCheck(u):
		return workerMaintenance
	default:
		return workerWrite
	}
}

func needsConfigPatchFinalizerCleanup(u *v1alpha1.TalosUpgrade) bool {
	return isConfigPatchPreview(u) && (u.Status.Phase.IsTerminal() || !u.DeletionTimestamp.IsZero()) &&
		controllerutil.ContainsFinalizer(u, TalosUpgradeFinalizer) && !talos.HasActiveFence(u)
}

// loadUpgrade reads the TalosUpgrade once, uncached. Each worker classifies
// that single object and hands it to its own entry point, so a same-name
// replacement between reads can never move an object to the other worker.
func (r *Reconciler) loadUpgrade(ctx context.Context, req ctrl.Request) (*v1alpha1.TalosUpgrade, error) {
	if r.UpgradeNamespace != "" && req.Namespace != r.UpgradeNamespace {
		return nil, nil
	}
	// The persisted step and grant deadlines aren't known until this read
	// returns, so it has its own short bound; an error requeues with backoff.
	getCtx, cancel := context.WithTimeout(ctx, r.loadTimeout())
	defer cancel()
	var u v1alpha1.TalosUpgrade
	if err := r.reader().Get(getCtx, req.NamespacedName, &u); err != nil {
		if apierrors.IsNotFound(err) {
			return nil, nil
		}
		return nil, err
	}
	return &u, nil
}

func (r *Reconciler) reconcileWriteOnly(ctx context.Context, req ctrl.Request) (ctrl.Result, error) {
	ctx = r.withSourceErrors(ctx)
	u, err := r.loadUpgrade(ctx, req)
	if err != nil || u == nil {
		return ctrl.Result{}, err
	}
	if upgradeWorkerFor(u) == workerWrite {
		return stoppingIsQuiet(r.reconcileWrite(ctx, u))
	}
	if needsConfigPatchFinalizerCleanup(u) {
		return stoppingIsQuiet(r.reconcileFinalizerRemoval(ctx, u))
	}
	return ctrl.Result{}, nil
}

// stoppingIsQuiet drops errControllerStopping: shutdown isn't a reconcile
// failure, and the next leader picks the object up from its initial list.
func stoppingIsQuiet(res ctrl.Result, err error) (ctrl.Result, error) {
	if errors.Is(err, errControllerStopping) {
		return ctrl.Result{}, nil
	}
	return res, err
}

func (r *Reconciler) reconcileMaintenanceOnly(ctx context.Context, req ctrl.Request) (ctrl.Result, error) {
	ctx = r.withSourceErrors(ctx)
	u, err := r.loadUpgrade(ctx, req)
	if err != nil || u == nil || upgradeWorkerFor(u) != workerMaintenance {
		return ctrl.Result{}, err
	}
	return r.reconcileMaintenance(ctx, u)
}

func (r *Reconciler) reconcileConfigPatchOnly(ctx context.Context, req ctrl.Request) (ctrl.Result, error) {
	ctx = r.withSourceErrors(ctx)
	u, err := r.loadUpgrade(ctx, req)
	if err != nil || u == nil || upgradeWorkerFor(u) != workerConfigPatch {
		return ctrl.Result{}, err
	}
	return r.reconcileConfigPatch(ctx, u)
}

// mapConfigPatchPolicy maps a change to the default AccessCatalog or the
// talos AccessProvider to the ConfigPatch TalosUpgrades that may preview.
func (r *Reconciler) mapConfigPatchPolicy(ctx context.Context, obj client.Object) []reconcile.Request {
	switch obj.(type) {
	case *v1alpha1.AccessCatalog:
		if obj.GetName() != v1alpha1.DefaultAccessCatalogName {
			return nil
		}
	case *v1alpha1.AccessProvider:
		if obj.GetName() != talos.ProviderName {
			return nil
		}
	default:
		return nil
	}
	return r.waitingConfigPatchPreviews(ctx, "a ConfigPatch policy change")
}

const configPatchRequesterIndex = "configPatchRequester"

func configPatchRequesterKeys(obj client.Object) []string {
	u, ok := obj.(*v1alpha1.TalosUpgrade)
	if !ok || !isConfigPatchPreview(u) {
		return nil
	}
	return []string{types.NamespacedName{Namespace: u.Spec.Requester.Namespace, Name: u.Spec.Requester.Name}.String()}
}

func configPatchRequesterLifecycle() predicate.Funcs {
	return predicate.Funcs{
		// Existing previews are reconciled on the TalosUpgrade initial list.
		CreateFunc: func(e event.CreateEvent) bool { return !e.IsInInitialList },
		UpdateFunc: func(e event.UpdateEvent) bool {
			return e.ObjectOld.GetUID() != e.ObjectNew.GetUID() ||
				(e.ObjectOld.GetDeletionTimestamp().IsZero() && !e.ObjectNew.GetDeletionTimestamp().IsZero())
		},
		GenericFunc: func(event.GenericEvent) bool { return false },
	}
}

// mapConfigPatchRequester wakes waiting previews even when deletion just
// started: the core controller leaves the Pending AccessRequest unchanged.
func (r *Reconciler) mapConfigPatchRequester(ctx context.Context, obj client.Object) []reconcile.Request {
	if _, ok := obj.(*corev1.ServiceAccount); !ok {
		return nil
	}
	return r.waitingConfigPatchPreviews(ctx, "a ServiceAccount change",
		client.MatchingFields{configPatchRequesterIndex: client.ObjectKeyFromObject(obj).String()})
}

func (r *Reconciler) waitingConfigPatchPreviews(ctx context.Context, cause string, opts ...client.ListOption) []reconcile.Request {
	var list v1alpha1.TalosUpgradeList
	if r.UpgradeNamespace != "" {
		opts = append(opts, client.InNamespace(r.UpgradeNamespace))
	}
	if err := r.List(ctx, &list, opts...); err != nil {
		log.FromContext(ctx).Error(err, "list TalosUpgrades for "+cause)
		return nil
	}
	var reqs []reconcile.Request
	for i := range list.Items {
		u := &list.Items[i]
		if !isConfigPatchPreview(u) || !u.DeletionTimestamp.IsZero() ||
			(u.Status.Phase != "" && u.Status.Phase != v1alpha1.TalosUpgradePhaseWaitingForApproval) {
			continue
		}
		reqs = append(reqs, reconcile.Request{NamespacedName: client.ObjectKeyFromObject(u)})
	}
	return reqs
}

func (r *Reconciler) accessRequestMapper(worker upgradeWorker) handler.MapFunc {
	return func(ctx context.Context, obj client.Object) []reconcile.Request {
		ar, ok := obj.(*v1alpha1.AccessRequest)
		if !ok || (r.UpgradeNamespace != "" && ar.Namespace != r.UpgradeNamespace) {
			return nil
		}
		key := types.NamespacedName{Namespace: ar.Namespace}
		var uid types.UID
		if ar.Status.Provider == talos.ProviderName {
			if ns, name, targetUID, ok := talos.ParseControllerGrantRef(ar.Status.GrantRef); ok {
				key, uid = types.NamespacedName{Namespace: ns, Name: name}, targetUID
			}
		}
		if key.Name == "" {
			var err error
			key.Name, uid, err = talos.ParseControllerTarget(ar.Spec.Target)
			if err != nil {
				return nil
			}
		}
		if r.UpgradeNamespace != "" && key.Namespace != r.UpgradeNamespace {
			return nil
		}
		// Route from the cached target. The worker still loads it live and
		// checks its operation again before acting on it.
		var u v1alpha1.TalosUpgrade
		if err := r.Get(ctx, key, &u); err != nil {
			if !apierrors.IsNotFound(err) {
				log.FromContext(ctx).Error(err, "get TalosUpgrade for an AccessRequest event", "target", key)
			}
			return nil
		}
		if u.UID != uid || upgradeWorkerFor(&u) != worker {
			return nil
		}
		return []reconcile.Request{{NamespacedName: key}}
	}
}

// Reconcile drives a TalosUpgrade through authorization verification, health
// gates, bounded execution, and terminal status reporting. It reads the object
// once and routes it by class like the three registered workers do.
func (r *Reconciler) Reconcile(ctx context.Context, req ctrl.Request) (ctrl.Result, error) {
	ctx = r.withSourceErrors(ctx)
	u, err := r.loadUpgrade(ctx, req)
	if err != nil || u == nil {
		return ctrl.Result{}, err
	}
	switch upgradeWorkerFor(u) {
	case workerConfigPatch:
		return r.reconcileConfigPatch(ctx, u)
	case workerMaintenance:
		return r.reconcileMaintenance(ctx, u)
	default:
		return stoppingIsQuiet(r.reconcileWrite(ctx, u))
	}
}

// reconcileWrite is the write path for fenced and mutating operations. It
// works only on the object it was given and refuses maintenance checks.
func (r *Reconciler) reconcileWrite(ctx context.Context, loaded *v1alpha1.TalosUpgrade) (ctrl.Result, error) {
	logger := log.FromContext(ctx)
	if isMaintenanceCheck(loaded) {
		return ctrl.Result{}, nil
	}
	if ctx.Err() != nil {
		return ctrl.Result{}, errControllerStopping
	}
	u := *loaded.DeepCopy()

	// With the kill switch off, a NodeMaintenance stops with a status-only
	// write before any lineage, finalizer, authorization, or Talos step.
	if isNodeMaintenance(&u) && (!r.NodeMaintenance || u.Spec.Operation != v1alpha1.TalosOperationNodeMaintenance) {
		return r.refuseNodeMaintenance(ctx, &u)
	}

	if changesBootLineage(&u) &&
		(controllerutil.ContainsFinalizer(&u, finalizerFor(&u)) ||
			u.Status.Phase == v1alpha1.TalosUpgradePhaseAuthorized || u.Status.Phase == v1alpha1.TalosUpgradePhaseRunning) {
		if err := r.settleOnResume(ctx, &u); err != nil {
			if ctx.Err() != nil {
				return ctrl.Result{}, errControllerStopping
			}
			return ctrl.Result{}, err
		}
	}

	if ctx.Err() != nil {
		return ctrl.Result{}, errControllerStopping
	}

	if !u.DeletionTimestamp.IsZero() {
		return r.reconcileDeleting(ctx, &u)
	}

	// Reconciliation is serialized; any snapshot protection still present
	// here belongs to a stream that has already stopped.
	if u.Spec.Operation == v1alpha1.TalosOperationEtcdSnapshot {
		if err := r.removeFinalizer(ctx, &u); err != nil {
			return ctrl.Result{}, err
		}
	}

	if u.Status.Phase.IsTerminal() {
		r.clearUpgradeState(u.UID, u.Status.AccessRequestUID)
		if controllerutil.ContainsFinalizer(&u, finalizerFor(&u)) && !talos.HasActiveFence(&u) {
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

	if u.Status.Phase == v1alpha1.TalosUpgradePhaseRunning {
		if handled, res, err := r.finishFromDurableRecord(ctx, &u); handled {
			return res, err
		}
	}

	var persistedGrantExp, persistedStepExp time.Time
	var persistedStepTimeoutMsg string
	if u.Status.Phase == v1alpha1.TalosUpgradePhaseRunning {
		if u.Status.ExpiresAt != nil {
			persistedGrantExp = u.Status.ExpiresAt.Time
		}
		persistedStepExp, persistedStepTimeoutMsg = r.persistedStepDeadline(&u)
	}

	var auth *authorizedContext
	var err error
	if u.Status.Phase == v1alpha1.TalosUpgradePhaseRunning {
		authCtx, cancelAuth, budgetErr := r.stepCallContext(ctx, 0, persistedStepExp, persistedGrantExp)
		if budgetErr != nil {
			err = r.classifyStepErr(ctx, nil, persistedStepExp, persistedGrantExp, budgetErr, persistedStepTimeoutMsg)
		} else {
			auth, err = r.verifyLiveAuthorization(authCtx, &u)
			if err != nil {
				err = r.classifyStepErr(ctx, authCtx, persistedStepExp, persistedGrantExp, err, persistedStepTimeoutMsg)
			}
			cancelAuth()
		}
	} else {
		auth, err = r.verifyLiveAuthorization(ctx, &u)
	}
	if err != nil {
		if ctx.Err() != nil {
			return ctrl.Result{}, errControllerStopping
		}
		switch {
		case errors.Is(err, errWaitingApproval):
			if isConfigPatchPreview(&u) {
				// The preview worker owns a pending ConfigPatch. The write
				// worker never reads a node or writes status for one.
				return ctrl.Result{}, nil
			}
			if u.Spec.Operation == v1alpha1.TalosOperationClearFence && u.Status.AccessRequestUID == "" {
				return r.reconcileClearFenceEvidence(ctx, &u)
			}
			if u.Spec.Operation == v1alpha1.TalosOperationRollback && u.Status.AccessRequestUID == "" {
				return r.reconcileRollbackEvidence(ctx, &u)
			}
			if u.Status.Phase == "" {
				u.Status.Phase = v1alpha1.TalosUpgradePhaseWaitingForApproval
				u.Status.Message = policyText(ctx, "authorization", err)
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
			delay := validationRetryDelay
			now := r.now()
			for _, d := range []time.Time{persistedStepExp, persistedGrantExp} {
				if !d.IsZero() {
					if rem := d.Sub(now); rem < delay {
						delay = rem
					}
				}
			}
			if delay < 10*time.Millisecond {
				delay = 10 * time.Millisecond
			}
			return ctrl.Result{RequeueAfter: delay}, nil
		case errors.Is(err, errNodeMaintenanceStop):
			reason := nmStopText(ctx, u.Status.CurrentNode, err)
			if idx, ok := talos.PendingResumeVerificationNode(&u); ok {
				deadline := r.resumeWaitDeadline(&u.Status.Nodes[idx])
				nodeMsg := r.resumeDeadlineFailedMessage(ctx, &u.Status.Nodes[idx], deadline, nil)
				u.Status.Nodes[idx].Phase = v1alpha1.TalosNodePhaseFailed
				u.Status.Nodes[idx].Message = nodeMsg
				reason = nodeMsg
			}
			msg := formatNodeMaintenanceTerminal(&u, reason)
			nmNode(&u).Message = truncateNodeMessage(msg)
			logger.Info("stopping NodeMaintenance on persisted step budget", "reason", msg)
			if fErr := r.finishTerminal(ctx, &u, v1alpha1.TalosUpgradePhaseFailed, msg); fErr != nil {
				if errors.Is(fErr, errStaleStatusWrite) {
					return ctrl.Result{RequeueAfter: 100 * time.Millisecond}, nil
				}
				return ctrl.Result{}, fErr
			}
			return ctrl.Result{}, nil
		case errors.Is(err, errRequestCancelled):
			if handled, res, fErr := r.failIfResumeWaitDeadlinePrecededExpiry(ctx, &u, err); handled {
				return res, fErr
			}
			logger.Info("cancelling TalosUpgrade", "reason", policyText(ctx, "authorization", err))
			if fErr := r.finishTerminal(ctx, &u, v1alpha1.TalosUpgradePhaseCancelled, policyText(ctx, "authorization", err)); fErr != nil {
				if errors.Is(fErr, errStaleStatusWrite) {
					return ctrl.Result{RequeueAfter: 100 * time.Millisecond}, nil
				}
				return ctrl.Result{}, fErr
			}
			return ctrl.Result{}, nil
		case errors.Is(err, errValidationFailed):
			logger.Info("failing TalosUpgrade authorization", "reason", policyText(ctx, "authorization", err))
			if fErr := r.finishTerminal(ctx, &u, v1alpha1.TalosUpgradePhaseFailed, policyText(ctx, "authorization", err)); fErr != nil {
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

	// ConfigPatch has no execution path. The provider refuses to authorize it,
	// and the preview worker, which owns it, fails it if it's ever authorized;
	// this stops it here too, before any status change or Talos client.
	if isConfigPatchPreview(&u) {
		return r.refuseConfigPatchExecution(ctx, &u)
	}

	// Enforce cluster-wide mutual exclusion across TalosUpgrade objects before
	// starting or resuming execution so concurrent approvals, requeues, or
	// cancelled/failed upgrades holding an uncleared dispatch fence cannot
	// overlap. ClearFence is exempt because it never calls mutating Talos RPCs
	// and exists specifically to clear a held fence after human approval.
	if u.Spec.Operation != v1alpha1.TalosOperationClearFence {
		var exclErr error
		if u.Status.Phase == v1alpha1.TalosUpgradePhaseRunning {
			grantExp := auth.expiresAt
			if grantExp.IsZero() {
				grantExp = persistedGrantExp
			}
			stepExp, stepTimeoutMsg := r.nmActiveStepDeadline(&u, auth.cfg.NodeMaintenance)
			exclCtx, cancelExcl, budgetErr := r.stepCallContext(ctx, 0, stepExp, grantExp)
			if budgetErr != nil {
				exclErr = r.classifyStepErr(ctx, nil, stepExp, grantExp, budgetErr, stepTimeoutMsg)
			} else {
				exclErr = r.checkMutualExclusion(exclCtx, &u)
				if exclErr != nil {
					exclErr = r.classifyStepErr(ctx, exclCtx, stepExp, grantExp, exclErr, stepTimeoutMsg)
				}
				cancelExcl()
			}
		} else {
			exclErr = r.checkMutualExclusion(ctx, &u)
		}
		if exclErr != nil {
			if ctx.Err() != nil {
				return ctrl.Result{}, errControllerStopping
			}
			if errors.Is(exclErr, errAnotherUpgradeActive) {
				logger.Info("requeueing TalosUpgrade due to mutual exclusion", "reason", policyText(ctx, "mutual exclusion", exclErr))
				return ctrl.Result{RequeueAfter: r.pollInterval()}, nil
			}
			if errors.Is(exclErr, errRequestCancelled) {
				if handled, res, fErr := r.failIfResumeWaitDeadlinePrecededExpiry(ctx, &u, exclErr); handled {
					return res, fErr
				}
				logger.Info("cancelling TalosUpgrade during mutual exclusion check", "reason", policyText(ctx, "mutual exclusion", exclErr))
				if fErr := r.finishTerminal(ctx, &u, v1alpha1.TalosUpgradePhaseCancelled, policyText(ctx, "mutual exclusion", exclErr)); fErr != nil {
					if errors.Is(fErr, errStaleStatusWrite) {
						return ctrl.Result{RequeueAfter: 100 * time.Millisecond}, nil
					}
					return ctrl.Result{}, fErr
				}
				return ctrl.Result{}, nil
			}
			if errors.Is(exclErr, errNodeMaintenanceStop) {
				reason := nmStopText(ctx, u.Status.CurrentNode, exclErr)
				if idx, ok := talos.PendingResumeVerificationNode(&u); ok {
					deadline := r.resumeWaitDeadline(&u.Status.Nodes[idx])
					nodeMsg := r.resumeDeadlineFailedMessage(ctx, &u.Status.Nodes[idx], deadline, nil)
					u.Status.Nodes[idx].Phase = v1alpha1.TalosNodePhaseFailed
					u.Status.Nodes[idx].Message = nodeMsg
					reason = nodeMsg
				}
				msg := formatNodeMaintenanceTerminal(&u, reason)
				nmNode(&u).Message = truncateNodeMessage(msg)
				logger.Info("stopping NodeMaintenance during mutual exclusion check", "reason", msg)
				if fErr := r.finishTerminal(ctx, &u, v1alpha1.TalosUpgradePhaseFailed, msg); fErr != nil {
					if errors.Is(fErr, errStaleStatusWrite) {
						return ctrl.Result{RequeueAfter: 100 * time.Millisecond}, nil
					}
					return ctrl.Result{}, fErr
				}
				return ctrl.Result{}, nil
			}
			if errors.Is(exclErr, errMaintenanceCordonHeld) {
				logger.Info("failing TalosUpgrade on a maintenance cordon marker", "reason", failureText(ctx, "maintenance cordon check", "", exclErr))
				if fErr := r.finishTerminal(ctx, &u, v1alpha1.TalosUpgradePhaseFailed, failureText(ctx, "maintenance cordon check", "", exclErr)); fErr != nil {
					if errors.Is(fErr, errStaleStatusWrite) {
						return ctrl.Result{RequeueAfter: 100 * time.Millisecond}, nil
					}
					return ctrl.Result{}, fErr
				}
				return ctrl.Result{}, nil
			}
			return ctrl.Result{}, exclErr
		}
	}

	// Attach the controller fence finalizer before transitioning to Running or
	// dispatching any mutating RPC so deleting a cancelled or failed upgrade
	// cannot remove its mutual-exclusion fence before human-approved clearance.
	// A NodeMaintenance starts only while the jita-talosupgrade policy that
	// guards its finalizer matches the shipped one.
	if isNodeMaintenance(&u) && !controllerutil.ContainsFinalizer(&u, MaintenanceFinalizer) {
		if err := r.checkNodeMaintenanceAdmission(ctx); err != nil {
			if ctx.Err() != nil {
				return ctrl.Result{}, errControllerStopping
			}
			if fErr := r.finishTerminal(ctx, &u, v1alpha1.TalosUpgradePhaseFailed, "node maintenance refused: "+policyText(ctx, "admission check", err)); fErr != nil {
				if errors.Is(fErr, errStaleStatusWrite) {
					return ctrl.Result{RequeueAfter: 100 * time.Millisecond}, nil
				}
				return ctrl.Result{}, fErr
			}
			return ctrl.Result{}, nil
		}
	}

	if talos.OperationRequiresFence(u.Spec.Operation) {
		if ctx.Err() != nil {
			return ctrl.Result{}, errControllerStopping
		}
		if err := r.ensureFinalizer(ctx, &u); err != nil {
			if ctx.Err() != nil {
				return ctrl.Result{}, errControllerStopping
			}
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
		if ctx.Err() != nil {
			return ctrl.Result{}, errControllerStopping
		}
		now := metav1.NewTime(r.now())
		u.Status.Phase = v1alpha1.TalosUpgradePhaseRunning
		u.Status.StartedAt = &now
		if u.Status.ExpiresAt == nil && !auth.expiresAt.IsZero() {
			exp := metav1.NewTime(auth.expiresAt)
			u.Status.ExpiresAt = &exp
		}
		u.Status.Message = "authorized; starting operation"
		u.Status.Nodes = initialNodeStatuses(u.Spec.Nodes, auth.approvedEndpoints)
		if err := r.persistStatus(ctx, &u); err != nil {
			if ctx.Err() != nil {
				return ctrl.Result{}, errControllerStopping
			}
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
		if ctx.Err() != nil {
			return ctrl.Result{}, errControllerStopping
		}
		u.Status.Nodes = initialNodeStatuses(u.Spec.Nodes, auth.approvedEndpoints)
		if err := r.persistStatus(ctx, &u); err != nil {
			if ctx.Err() != nil {
				return ctrl.Result{}, errControllerStopping
			}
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
	case v1alpha1.TalosOperationNodeMaintenance:
		execErr = r.executeNodeMaintenance(opCtx, &u, auth)
	default:
		execErr = fmt.Errorf("%w: unsupported operation %q", errValidationFailed, u.Spec.Operation)
	}

	if execErr != nil {
		// opCtx is a child of ctx. If ctx itself ended, the cancellation is a
		// manager shutdown or lost leadership, not a revocation (which cancels
		// only opCtx): write no terminal status and touch no finalizer.
		if ctx.Err() != nil {
			logger.Info("controller stopping; leaving TalosUpgrade for the next leader", "reason", redact.Reason(execErr))
			return ctrl.Result{}, errControllerStopping
		}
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
			logger.Info("requeueing TalosUpgrade due to mutual exclusion", "reason", policyText(ctx, "mutual exclusion", execErr))
			return ctrl.Result{RequeueAfter: r.pollInterval()}, nil
		}
		if errors.Is(execErr, errRequestCancelled) || r.isCancelled(u.UID, auth.request.UID) || errors.Is(execErr, context.Canceled) {
			if err := r.finishTerminal(ctx, &u, v1alpha1.TalosUpgradePhaseCancelled, cancelledText(ctx, &u, execErr)); err != nil {
				if errors.Is(err, errStaleStatusWrite) {
					return ctrl.Result{RequeueAfter: 100 * time.Millisecond}, nil
				}
				return ctrl.Result{}, err
			}
			return ctrl.Result{}, nil
		}
		if err := r.finishTerminal(ctx, &u, v1alpha1.TalosUpgradePhaseFailed, terminalFailureText(ctx, &u, execErr)); err != nil {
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
	finalizer := finalizerFor(u)
	if controllerutil.ContainsFinalizer(u, finalizer) {
		return nil
	}
	if !u.DeletionTimestamp.IsZero() {
		return fmt.Errorf("%w: %w: TalosUpgrade %s/%s (deleting)", errRequestCancelled, errUpgradeReplaced, u.Namespace, u.Name)
	}
	parent := reconcileParentCtx(ctx)
	if parent.Err() != nil {
		return errControllerStopping
	}
	writeCtx, cancel := context.WithTimeout(parent, statusPersistTimeout)
	defer cancel()

	candidate := u.DeepCopy()
	base := candidate.DeepCopy()
	controllerutil.AddFinalizer(candidate, finalizer)
	err := r.Patch(writeCtx, candidate, client.MergeFromWithOptions(base, client.MergeFromWithOptimisticLock{}))
	if err == nil {
		u.Finalizers = slices.Clone(candidate.Finalizers)
		u.ResourceVersion = candidate.ResourceVersion
		return nil
	}
	if parent.Err() != nil {
		return errControllerStopping
	}
	if apierrors.IsNotFound(err) {
		return fmt.Errorf("%w: %w: TalosUpgrade %s/%s", errRequestCancelled, errUpgradeReplaced, u.Namespace, u.Name)
	}
	if !apierrors.IsConflict(err) {
		return fmt.Errorf("%w: add finalizer: %w", errStatusPersist, err)
	}

	if parent.Err() != nil {
		return errControllerStopping
	}
	var latest v1alpha1.TalosUpgrade
	if gErr := r.reader().Get(writeCtx, client.ObjectKeyFromObject(u), &latest); gErr != nil {
		if parent.Err() != nil {
			return errControllerStopping
		}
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
	return r.removeNamedFinalizer(ctx, u, finalizerFor(u))
}

func (r *Reconciler) removeNamedFinalizer(ctx context.Context, u *v1alpha1.TalosUpgrade, finalizer string) error {
	if !controllerutil.ContainsFinalizer(u, finalizer) {
		return nil
	}
	parent := reconcileParentCtx(ctx)
	if parent.Err() != nil {
		return errControllerStopping
	}
	writeCtx, cancel := context.WithTimeout(parent, statusPersistTimeout)
	defer cancel()

	candidate := u.DeepCopy()
	for attempt := 0; attempt < 3; attempt++ {
		if parent.Err() != nil {
			return errControllerStopping
		}
		if !controllerutil.ContainsFinalizer(candidate, finalizer) {
			u.Finalizers = slices.Clone(candidate.Finalizers)
			u.ResourceVersion = candidate.ResourceVersion
			return nil
		}
		base := candidate.DeepCopy()
		controllerutil.RemoveFinalizer(candidate, finalizer)
		err := r.Patch(writeCtx, candidate, client.MergeFromWithOptions(base, client.MergeFromWithOptimisticLock{}))
		if err == nil {
			u.Finalizers = slices.Clone(candidate.Finalizers)
			u.ResourceVersion = candidate.ResourceVersion
			return nil
		}
		if parent.Err() != nil {
			return errControllerStopping
		}
		if apierrors.IsNotFound(err) {
			return nil
		}
		if !apierrors.IsConflict(err) {
			return fmt.Errorf("%w: remove finalizer: %w", errStatusPersist, err)
		}

		if parent.Err() != nil {
			return errControllerStopping
		}
		var latest v1alpha1.TalosUpgrade
		if gErr := r.reader().Get(writeCtx, client.ObjectKeyFromObject(u), &latest); gErr != nil {
			if parent.Err() != nil {
				return errControllerStopping
			}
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
	if ctx.Err() != nil {
		return ctrl.Result{}, errControllerStopping
	}
	logger := log.FromContext(ctx)
	r.CancelActiveOnly(u.UID, u.Status.AccessRequestUID)
	r.clearUpgradeState(u.UID, u.Status.AccessRequestUID)

	if !controllerutil.ContainsFinalizer(u, finalizerFor(u)) {
		return ctrl.Result{}, nil
	}
	fenced := talos.HasActiveFence(u)
	// End the object before touching its finalizer: the jita-talosupgrade
	// policy keeps MaintenanceFinalizer while the object is non-terminal,
	// fenced or not.
	if !u.Status.Phase.IsTerminal() {
		if err := r.markDeletingTerminal(ctx, u, fenced); err != nil {
			if errors.Is(err, errStaleStatusWrite) {
				return ctrl.Result{RequeueAfter: 100 * time.Millisecond}, nil
			}
			return ctrl.Result{}, err
		}
	}
	if fenced {
		logger.Info("retaining TalosUpgrade finalizer until dispatch fence is cleared by an approved ClearFence operation",
			"name", u.Name, "namespace", u.Namespace)
		return ctrl.Result{}, nil
	}

	return r.reconcileFinalizerRemoval(ctx, u)
}

func (r *Reconciler) reconcileFinalizerRemoval(ctx context.Context, u *v1alpha1.TalosUpgrade) (ctrl.Result, error) {
	if err := r.removeFinalizer(ctx, u); err != nil {
		if errors.Is(err, errStaleStatusWrite) {
			return ctrl.Result{RequeueAfter: 100 * time.Millisecond}, nil
		}
		return ctrl.Result{}, err
	}
	return ctrl.Result{}, nil
}

// markDeletingTerminal ends a deleted, non-terminal TalosUpgrade with a direct
// status write: Cancelled, or Succeeded when all its work already succeeded
// and only the terminal write was lost.
func (r *Reconciler) markDeletingTerminal(ctx context.Context, u *v1alpha1.TalosUpgrade, fenced bool) error {
	parent := reconcileParentCtx(ctx)
	if parent.Err() != nil {
		return errControllerStopping
	}
	writeCtx, cancel := context.WithTimeout(parent, statusPersistTimeout)
	defer cancel()

	now := metav1.NewTime(r.now())
	candidate := u.DeepCopy()
	phase := v1alpha1.TalosUpgradePhaseCancelled
	condStatus := metav1.ConditionFalse
	switch {
	case fenced:
		candidate.Status.Message = "TalosUpgrade deleted while holding an active dispatch fence; clear the fence with an approved ClearFence operation"
	case talos.HasDurableSuccess(u):
		phase = v1alpha1.TalosUpgradePhaseSucceeded
		condStatus = metav1.ConditionTrue
	default:
		candidate.Status.Message = "TalosUpgrade deleted before it finished"
	}
	if phase != v1alpha1.TalosUpgradePhaseSucceeded {
		candidate.Status.Message = formatNodeMaintenanceTerminal(u, candidate.Status.Message)
	}
	candidate.Status.Phase = phase
	candidate.Status.CurrentNode = ""
	candidate.Status.CompletedAt = &now
	candidate.Status.Message = truncateMessage(candidate.Status.Message)
	if phase == v1alpha1.TalosUpgradePhaseCancelled {
		for i := range candidate.Status.Nodes {
			if candidate.Status.Nodes[i].Phase == v1alpha1.TalosNodePhasePending {
				candidate.Status.Nodes[i].Phase = v1alpha1.TalosNodePhaseSkipped
				candidate.Status.Nodes[i].Message = "skipped: TalosUpgrade deleted"
			}
		}
	}
	meta.SetStatusCondition(&candidate.Status.Conditions, metav1.Condition{
		Type:               v1alpha1.ConditionTalosUpgradeComplete,
		Status:             condStatus,
		ObservedGeneration: candidate.Generation,
		Reason:             string(phase),
		Message:            candidate.Status.Message,
	})
	if err := r.Status().Update(writeCtx, candidate); err != nil {
		if parent.Err() != nil {
			return errControllerStopping
		}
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

// listUpgrades lists every TalosUpgrade this controller serves: the whole
// cluster, or UpgradeNamespace when it's set.
func (r *Reconciler) listUpgrades(ctx context.Context, list *v1alpha1.TalosUpgradeList) error {
	var listOpts []client.ListOption
	if r.UpgradeNamespace != "" {
		listOpts = append(listOpts, client.InNamespace(r.UpgradeNamespace))
	}
	return r.reader().List(ctx, list, listOpts...)
}

func (r *Reconciler) checkMutualExclusion(ctx context.Context, u *v1alpha1.TalosUpgrade) error {
	var list v1alpha1.TalosUpgradeList
	if err := r.listUpgrades(ctx, &list); err != nil {
		return fmt.Errorf("list TalosUpgrades for mutual exclusion: %w", err)
	}

	for i := range list.Items {
		other := &list.Items[i]
		if other.UID == u.UID || exclusionExempt(other) {
			continue
		}
		if other.Spec.Operation == v1alpha1.TalosOperationEtcdSnapshot && controllerutil.ContainsFinalizer(other, TalosUpgradeFinalizer) {
			return fmt.Errorf("%w: TalosUpgrade %s/%s is holding snapshot protection", errAnotherUpgradeActive, other.Namespace, other.Name)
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
	if disruptsNodes(u) {
		return r.checkMaintenanceCordons(ctx, u)
	}
	return nil
}

// exclusionExempt reports whether mutual exclusion lets other run alongside
// any run, in any phase: a ClearFence never calls a mutating Talos RPC, and a
// maintenance check only reads. The post-uncordon hold reads exactly the runs
// mutual exclusion doesn't wait for (see previousCordon), so a run is always
// seen by one of the two.
func exclusionExempt(other *v1alpha1.TalosUpgrade) bool {
	return other.Spec.Operation == v1alpha1.TalosOperationClearFence || isMaintenanceCheck(other)
}

// disruptsNodes reports whether u reboots, upgrades, or restarts node or
// control-plane components. Read-only checks and dry runs don't.
func disruptsNodes(u *v1alpha1.TalosUpgrade) bool {
	if isMaintenanceCheck(u) {
		return false
	}
	if u.Spec.Operation == v1alpha1.TalosOperationUpgradeK8s && u.Spec.UpgradeK8s != nil && u.Spec.UpgradeK8s.DryRun {
		return false
	}
	return talos.OperationRequiresFence(u.Spec.Operation)
}

// checkMaintenanceCordons fails u while any Node carries a NodeMaintenance
// cordon marker. A run that stopped before or after its dispatch fence can
// leave a node cordoned and drained with no fence; another disruption then
// would take down a second node's Ceph OSDs and mon. It runs after the
// active-run checks, so a run still waits behind a NodeMaintenance that is
// Running. Only a NodeMaintenance run's own marker on its own target passes.
func (r *Reconciler) checkMaintenanceCordons(ctx context.Context, u *v1alpha1.TalosUpgrade) error {
	var nodes corev1.NodeList
	if err := r.reader().List(ctx, &nodes); err != nil {
		return fmt.Errorf("list Nodes for maintenance cordon markers: %w", err)
	}
	for i := range nodes.Items {
		if owner, ok := cordonMarker(ctx, &nodes.Items[i]); ok && !ownsMaintenanceCordon(u, &nodes.Items[i], owner) {
			return fmt.Errorf("%w: Node %s carries the maintenance cordon marker of TalosUpgrade UID %q; uncordon it, remove %s, and file a new request",
				errMaintenanceCordonHeld, nodes.Items[i].Name, owner, v1alpha1.TalosMaintenanceCordonAnnotation)
		}
	}
	return nil
}

// ownsMaintenanceCordon reports whether owner, the marker on n, is u's own
// cordon of its own target: u is a NodeMaintenance run, the marker is its
// non-empty UID, and n is the Node it recorded at preflight for one of its
// nodes. No other operation ever sets a marker.
func ownsMaintenanceCordon(u *v1alpha1.TalosUpgrade, n *corev1.Node, owner string) bool {
	if u.Spec.Operation != v1alpha1.TalosOperationNodeMaintenance || u.UID == "" || owner != string(u.UID) ||
		n.UID == "" || u.Status.NodeMaintenance == nil {
		return false
	}
	for _, s := range u.Status.NodeMaintenance.Nodes {
		if s.KubeNodeUID == n.UID && slices.Contains(u.Spec.Nodes, s.Name) {
			return true
		}
	}
	return false
}

func (r *Reconciler) talosProvider() *talos.Provider {
	if r.TalosProvider != nil {
		return r.TalosProvider
	}
	return &talos.Provider{
		Client:           r.Client,
		APIReader:        r.reader(),
		APIServerConfig:  r.kubeConfig(),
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

func isDeadlineExceeded(err error) bool {
	if errors.Is(err, context.DeadlineExceeded) {
		return true
	}
	var grpcErr interface{ GRPCStatus() *status.Status }
	return errors.As(err, &grpcErr) && grpcErr.GRPCStatus().Code() == codes.DeadlineExceeded
}

func (r *Reconciler) classifyDeadlineErr(u *v1alpha1.TalosUpgrade, expiresAt time.Time, err error) error {
	if err == nil {
		return nil
	}
	if errors.Is(err, errRequestCancelled) || r.isCancelled(u.UID, u.Status.AccessRequestUID) || errors.Is(err, context.Canceled) {
		return fmt.Errorf("%w: %w", errRequestCancelled, err)
	}
	if isDeadlineExceeded(err) && !r.now().Before(expiresAt) {
		return fmt.Errorf("%w: grant expired during Talos operation: %w", errRequestCancelled, err)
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
		if ver.RevokeReason == "Expired" || (ver.Request != nil && ver.Request.Status.Phase == v1alpha1.PhaseExpired) {
			var expiresAt time.Time
			if ver.Request != nil && ver.Request.Status.ExpiresAt != nil {
				expiresAt = ver.Request.Status.ExpiresAt.Time
			}
			return nil, &grantExpiredError{
				expiresAt: expiresAt,
				msg:       fmt.Sprintf("%s (%s)", ver.RevokeMessage, ver.RevokeReason),
			}
		}
		return nil, fmt.Errorf("%w: %s (%s)", errRequestCancelled, ver.RevokeMessage, ver.RevokeReason)
	}

	ar := ver.Request
	if talos.RequiresEvidence(u.Spec.Operation) && (u.Status.ExpiresAt == nil || !ar.Status.ExpiresAt.Equal(u.Status.ExpiresAt)) {
		return nil, fmt.Errorf("%w: AccessRequest expiry differs from the authorized TalosUpgrade", errRequestCancelled)
	}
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

	for i := range u.Spec.Nodes {
		if err := r.upgradeOSNode(ctx, u, i, u.Spec.UpgradeOS.Image, targetVer, rebootMode); err != nil {
			return err
		}
	}

	u.Status.CurrentNode = ""
	u.Status.Message = fmt.Sprintf("upgraded %d node(s) to %s", len(u.Spec.Nodes), targetVer)
	return nil
}

// upgradeOSNode runs UpgradeOS on u.Spec.Nodes[i]: pre-flight checks, the
// fenced dispatch, and the post-boot proof. A node that is already dispatched
// resumes without replay, and a Succeeded node is left alone.
func (r *Reconciler) upgradeOSNode(ctx context.Context, u *v1alpha1.TalosUpgrade, i int, image string, targetVer talos.Semver, rebootMode v1alpha1.TalosRebootMode) error {
	nodeName := u.Spec.Nodes[i]
	if u.Status.Nodes[i].Phase == v1alpha1.TalosNodePhaseSucceeded {
		return nil
	}

	// Dispatch fence: if UpgradeOS was already dispatched for this node
	// before a controller restart or failed status write, NEVER replay the
	// mutating RPC. Resume waiting if already in WaitingForReady, or verify
	// read-only until the persisted deadline and fail closed if ambiguous.
	if u.Status.Nodes[i].DispatchedAt != nil {
		if err := r.resumeOrFailDispatchedNode(ctx, u, i, nodeName, &targetVer); err != nil {
			return err
		}
		return nil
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
		r.setPreFlightCondition(u, false, failureText(ctx, "pre-flight cluster health check", nodeName, err))
		u.Status.Nodes[i].Phase = v1alpha1.TalosNodePhaseFailed
		u.Status.Nodes[i].Message = failureText(ctx, "pre-flight cluster health check", nodeName, err)
		return r.persistFailure(ctx, u, err)
	}

	// Query current version and pre-reboot boot proof using os:reader only.
	currentRaw, err := r.readNodeVersion(ctx, u, liveAuth, endpoint)
	if err != nil {
		err = r.classifyDeadlineErr(u, liveAuth.expiresAt, err)
		if errors.Is(err, errRequestCancelled) {
			return err
		}
		r.setPreFlightCondition(u, false, failureText(ctx, "read Talos version", nodeName, err))
		u.Status.Nodes[i].Phase = v1alpha1.TalosNodePhaseFailed
		u.Status.Nodes[i].Message = failureText(ctx, "read Talos version", nodeName, err)
		return r.persistFailure(ctx, u, err)
	}
	currentVer, err := talos.ParseSemver(currentRaw)
	if err != nil {
		r.setPreFlightCondition(u, false, failureText(ctx, "parse current Talos version", nodeName, err))
		u.Status.Nodes[i].Phase = v1alpha1.TalosNodePhaseFailed
		u.Status.Nodes[i].Message = failureText(ctx, "parse current Talos version", nodeName, err)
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
		return nil
	}

	preProof, err := r.readNodeBootProof(ctx, u, liveAuth, endpoint)
	if err != nil {
		err = r.classifyDeadlineErr(u, liveAuth.expiresAt, err)
		if errors.Is(err, errRequestCancelled) {
			return err
		}
		r.setPreFlightCondition(u, false, failureText(ctx, "read boot proof", nodeName, err))
		u.Status.Nodes[i].Phase = v1alpha1.TalosNodePhaseFailed
		u.Status.Nodes[i].Message = failureText(ctx, "read boot proof", nodeName, err)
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
	return r.sendUpgradeOS(ctx, u, i, image, currentVer, targetVer, rebootMode, endpoint, preProof, liveAuth, metav1.NewTime(r.now()), nil)
}

// sendUpgradeOS records boot lineage, persists the dispatch fence for
// u.Spec.Nodes[i] at now, sends UpgradeOS, and waits for the boot proof and
// target version. The caller has run its pre-flight checks; b, if set, bounds
// the send.
func (r *Reconciler) sendUpgradeOS(ctx context.Context, u *v1alpha1.TalosUpgrade, i int, image string, currentVer, targetVer talos.Semver, rebootMode v1alpha1.TalosRebootMode, endpoint string, preProof NodeBootProof, liveAuth *authorizedContext, now metav1.Time, b *sendBoundary) error {
	nodeName := u.Spec.Nodes[i]
	lctx, cancelLineage, err := r.beforeSend(ctx, b)
	if err != nil {
		return err
	}
	_, err = r.recordBootLineage(lctx, u, nil, nodeName, talos.BootLineageEntry{
		HardwareUUID:    preProof.HardwareUUID,
		NodeIdentity:    preProof.Identity,
		TalosUpgradeUID: u.UID,
		Operation:       u.Spec.Operation,
		DispatchedAt:    now.UTC(),
	})
	cancelLineage()
	if err != nil {
		return r.sendErr(b, fmt.Errorf("%w: record boot lineage: %w", errStatusPersist, err))
	}
	u.Status.Nodes[i].Endpoint = endpoint
	u.Status.Nodes[i].PreBootID = preProof.BootID
	u.Status.Nodes[i].NodeIdentity = preProof.Identity
	u.Status.Nodes[i].HardwareUUID = preProof.HardwareUUID
	u.Status.Nodes[i].DispatchedAt = &now
	u.Status.Nodes[i].WaitDeadline = r.dispatchWaitDeadline(now)
	u.Status.Nodes[i].Phase = v1alpha1.TalosNodePhaseUpgrading
	u.Status.Nodes[i].StartedAt = &now
	u.Status.Nodes[i].Message = fmt.Sprintf("upgrading %s -> %s", currentVer, targetVer)
	u.Status.Message = fmt.Sprintf("upgrading node %s (%d/%d)", nodeName, i+1, len(u.Spec.Nodes))
	if err := r.persistBootDispatch(ctx, u); err != nil {
		return err
	}

	dispatched, err := r.callUpgradeOS(ctx, u, i, nodeName, liveAuth, endpoint, image, rebootMode, b)
	if dispatched {
		if pErr := r.settleBootLineage(ctx); pErr != nil {
			return pErr
		}
	}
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
		u.Status.Nodes[i].Message = failureText(ctx, "UpgradeOS RPC", nodeName, err)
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
		u.Status.Nodes[i].Message = failureText(ctx, "post-upgrade verification", nodeName, err)
		return r.persistFailure(ctx, u, err)
	}

	done := metav1.NewTime(r.now())
	u.Status.Nodes[i].Phase = v1alpha1.TalosNodePhaseSucceeded
	u.Status.Nodes[i].CompletedAt = &done
	u.Status.Nodes[i].Message = fmt.Sprintf("upgraded to %s", targetVer)
	if err := r.persistStatus(ctx, u); err != nil {
		return err
	}
	return nil
}

type resumeCutoff int

const (
	resumeCutoffNone resumeCutoff = iota
	resumeCutoffGrantExpired
	resumeCutoffWaitDeadline
)

// evaluateResumeCutoff returns which cutoff elapsed first at now. When both
// have elapsed, grant expiry wins if grantExpiry <= waitDeadline; otherwise
// waitDeadline wins.
func evaluateResumeCutoff(now, waitDeadline, grantExpiry time.Time) resumeCutoff {
	grantElapsed := !grantExpiry.IsZero() && !now.Before(grantExpiry)
	waitElapsed := !now.Before(waitDeadline)
	if !grantElapsed && !waitElapsed {
		return resumeCutoffNone
	}
	if grantElapsed && (!waitElapsed || !grantExpiry.After(waitDeadline)) {
		return resumeCutoffGrantExpired
	}
	return resumeCutoffWaitDeadline
}

func resumeRemaining(now, waitDeadline, grantExpiry time.Time) time.Duration {
	remaining := waitDeadline.Sub(now)
	if !grantExpiry.IsZero() {
		if grantRemaining := grantExpiry.Sub(now); grantRemaining < remaining {
			remaining = grantRemaining
		}
	}
	return remaining
}

// failIfResumeWaitDeadlinePrecededExpiry decides the terminal label when a
// stored grant expiry is found elapsed while a dispatched node awaits
// verification: Failed if the node's wait deadline came first, otherwise
// Cancelled (not handled here). Durable records were already applied by
// finishFromDurableRecord.
func (r *Reconciler) failIfResumeWaitDeadlinePrecededExpiry(
	ctx context.Context,
	u *v1alpha1.TalosUpgrade,
	err error,
) (bool, ctrl.Result, error) {
	if r.isCancelled(u.UID, u.Status.AccessRequestUID) {
		return false, ctrl.Result{}, nil
	}
	var expiredErr *grantExpiredError
	if !errors.As(err, &expiredErr) {
		return false, ctrl.Result{}, nil
	}
	idx, ok := talos.PendingResumeVerificationNode(u)
	if !ok {
		return false, ctrl.Result{}, nil
	}
	grantExpiry := expiredErr.expiresAt
	if grantExpiry.IsZero() && u.Status.ExpiresAt != nil {
		grantExpiry = u.Status.ExpiresAt.Time
	}
	deadline := r.resumeWaitDeadline(&u.Status.Nodes[idx])
	if evaluateResumeCutoff(r.now(), deadline, grantExpiry) != resumeCutoffWaitDeadline {
		return false, ctrl.Result{}, nil
	}
	msg := r.resumeDeadlineFailedMessage(ctx, &u.Status.Nodes[idx], deadline, nil)
	u.Status.Nodes[idx].Phase = v1alpha1.TalosNodePhaseFailed
	u.Status.Nodes[idx].Message = msg
	if isNodeMaintenance(u) {
		nmNode(u).Message = truncateNodeMessage(formatNodeMaintenanceTerminal(u, msg))
	}
	log.FromContext(ctx).Info("failing TalosUpgrade after verification wait deadline passed before grant expiry",
		"node", u.Status.Nodes[idx].Name,
		"waitDeadline", deadline.UTC().Format(time.RFC3339),
		"grantExpiry", grantExpiry.UTC().Format(time.RFC3339))
	if fErr := r.finishTerminal(ctx, u, v1alpha1.TalosUpgradePhaseFailed, msg); fErr != nil {
		if errors.Is(fErr, errStaleStatusWrite) {
			return true, ctrl.Result{RequeueAfter: 100 * time.Millisecond}, nil
		}
		return true, ctrl.Result{}, fErr
	}
	return true, ctrl.Result{}, nil
}

// finishFromDurableRecord ends a Running run whose outcome is already
// recorded, before any clock decides it, so a restart can't change the
// label. In order:
//   - a dispatched node whose verification durably failed: Failed, with that
//     node's message, and the node is never polled again;
//   - an explicit end recorded on the bound AccessRequest (deleted, revoked,
//     released, or release requested while still Granted): Cancelled.
//
// The fence and the cordon stay either way. Natural expiry and step budgets
// are left to the clocks: they have timestamps, explicit ends mostly don't.
func (r *Reconciler) finishFromDurableRecord(ctx context.Context, u *v1alpha1.TalosUpgrade) (bool, ctrl.Result, error) {
	var phase v1alpha1.TalosUpgradePhase
	var msg string
	if idx, failed := talos.FailedResumeVerificationNode(u); failed {
		// The stored node message stays where it is: a message stored
		// before this Reconcile is never republished (see
		// terminalFailureText).
		phase = v1alpha1.TalosUpgradePhaseFailed
		msg = fmt.Sprintf("verification of dispatched node %s failed before the run's terminal write; status.nodes keeps its reason; refusing to replay the operation", u.Status.Nodes[idx].Name)
	} else if ended, why, err := r.requestEndedExplicitly(ctx, u); err != nil {
		// Unknown: the clocks decide, and every label keeps the fence and
		// the cordon. A stuck read must not hold off a budget stop.
		log.FromContext(ctx).Info("could not read the AccessRequest for a durable end; leaving the outcome to the clocks", "error", err.Error())
	} else if ended {
		phase, msg = v1alpha1.TalosUpgradePhaseCancelled, cancelledText(ctx, u, fmt.Errorf("%w: %s", errRequestCancelled, why))
	}
	if phase == "" {
		return false, ctrl.Result{}, nil
	}
	if isNodeMaintenance(u) {
		nmNode(u).Message = truncateNodeMessage(formatNodeMaintenanceTerminal(u, msg))
	}
	log.FromContext(ctx).Info("finishing TalosUpgrade from its durable record", "phase", phase, "reason", msg)
	if err := r.finishTerminal(ctx, u, phase, msg); err != nil {
		if errors.Is(err, errStaleStatusWrite) {
			return true, ctrl.Result{RequeueAfter: 100 * time.Millisecond}, nil
		}
		return true, ctrl.Result{}, err
	}
	return true, ctrl.Result{}, nil
}

// requestEndedExplicitly reports whether u's bound AccessRequest durably
// records an explicit end, with what it records. After a restart the
// in-memory cancellation is gone, and the request is what records it. No
// code deletes an AccessRequest on its own, so a missing or replaced one was
// deleted. A release requested after the request left Granted doesn't
// count, as the AccessRequest controller doesn't honor it either.
func (r *Reconciler) requestEndedExplicitly(ctx context.Context, u *v1alpha1.TalosUpgrade) (bool, string, error) {
	if u.Status.AccessRequestName == "" {
		return false, "", nil
	}
	ref := u.Namespace + "/" + u.Status.AccessRequestName
	readCtx, cancel := context.WithTimeout(reconcileParentCtx(ctx), statusPersistTimeout)
	defer cancel()
	var ar v1alpha1.AccessRequest
	if err := r.reader().Get(readCtx, types.NamespacedName{Namespace: u.Namespace, Name: u.Status.AccessRequestName}, &ar); err != nil {
		if apierrors.IsNotFound(err) {
			return true, fmt.Sprintf("AccessRequest %s was deleted", ref), nil
		}
		return false, "", fmt.Errorf("read AccessRequest %s: %w", ref, err)
	}
	switch {
	case ar.UID != u.Status.AccessRequestUID || !ar.DeletionTimestamp.IsZero():
		return true, fmt.Sprintf("AccessRequest %s was deleted", ref), nil
	case ar.Status.Phase == v1alpha1.PhaseRevoked:
		return true, fmt.Sprintf("AccessRequest %s was revoked", ref), nil
	case ar.Status.Phase == v1alpha1.PhaseReleased, ar.Status.Phase == v1alpha1.PhaseGranted && ar.Spec.Released:
		return true, fmt.Sprintf("AccessRequest %s was released", ref), nil
	}
	return false, "", nil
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
			u.Status.Nodes[idx].Message = failureText(ctx, "post-operation verification", nodeName, err)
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
	// Upgrading/Rebooting/RollingBack): poll read-only against the exact
	// dispatched endpoint and node identity until the persisted wait
	// deadline. Only advance if the same node proves a new boot epoch (and
	// target version, for UpgradeOS and Rollback) and cluster health is
	// confirmed; otherwise fail closed without replay.
	deadline := r.resumeWaitDeadline(&u.Status.Nodes[idx])
	var lastErr error
	var lastGrantExpiry time.Time
	if u.Status.ExpiresAt != nil && !u.Status.ExpiresAt.IsZero() {
		lastGrantExpiry = u.Status.ExpiresAt.Time
	}
	announced := false
	for u.Status.Nodes[idx].PreBootID != "" {
		if err := ctx.Err(); err != nil {
			return err
		}
		now := r.now()
		if cutoff := evaluateResumeCutoff(now, deadline, lastGrantExpiry); cutoff == resumeCutoffGrantExpired {
			return fmt.Errorf("%w: AccessRequest grant expired while verifying node %s", errRequestCancelled, nodeName)
		} else if cutoff == resumeCutoffWaitDeadline {
			break
		}
		authCtx, authCancel := context.WithTimeout(ctx, resumeRemaining(now, deadline, lastGrantExpiry))
		liveAuth, err := r.verifyLiveAuthorization(authCtx, u)
		authCancel()
		if err != nil {
			if ctxErr := ctx.Err(); ctxErr != nil {
				return ctxErr
			}
			var expiredErr *grantExpiredError
			if errors.As(err, &expiredErr) && !expiredErr.expiresAt.IsZero() {
				lastGrantExpiry = expiredErr.expiresAt
			}
			now = r.now()
			if cutoff := evaluateResumeCutoff(now, deadline, lastGrantExpiry); cutoff == resumeCutoffGrantExpired {
				if errors.Is(err, errRequestCancelled) {
					return err
				}
				return fmt.Errorf("%w: AccessRequest grant expired while verifying node %s: %w", errRequestCancelled, nodeName, err)
			} else if cutoff == resumeCutoffWaitDeadline && (errors.Is(err, errGrantExpired) || isDeadlineExceeded(err)) {
				if lastErr == nil {
					lastErr = fmt.Errorf("verification wait deadline %s passed during authorization: %w", deadline.UTC().Format(time.RFC3339), err)
				}
				break
			}
			return err
		}
		lastGrantExpiry = liveAuth.expiresAt
		endpoint, err := resolvePinnedNodeEndpoint(u, idx, liveAuth, nodeName)
		if err != nil {
			return err
		}

		now = r.now()
		if cutoff := evaluateResumeCutoff(now, deadline, lastGrantExpiry); cutoff == resumeCutoffGrantExpired {
			return fmt.Errorf("%w: AccessRequest grant expired while verifying node %s", errRequestCancelled, nodeName)
		} else if cutoff == resumeCutoffWaitDeadline {
			break
		}
		probeCtx, probeCancel := context.WithTimeout(ctx, resumeRemaining(now, deadline, lastGrantExpiry))
		lastErr = r.checkNodePostOp(probeCtx, u, liveAuth, nodeName, endpoint, u.Status.Nodes[idx].PreBootID, u.Status.Nodes[idx].NodeIdentity, u.Status.Nodes[idx].HardwareUUID, expectedVersion)
		probeCancel()
		if lastErr == nil {
			if err := ctx.Err(); err != nil {
				return err
			}
			now := r.now()
			if cutoff := evaluateResumeCutoff(now, deadline, lastGrantExpiry); cutoff == resumeCutoffGrantExpired {
				return fmt.Errorf("%w: AccessRequest grant expired while verifying node %s", errRequestCancelled, nodeName)
			} else if cutoff == resumeCutoffWaitDeadline {
				lastErr = fmt.Errorf("verification completed after wait deadline %s", deadline.UTC().Format(time.RFC3339))
				break
			}
			done := metav1.NewTime(now)
			u.Status.Nodes[idx].Phase = v1alpha1.TalosNodePhaseSucceeded
			u.Status.Nodes[idx].CompletedAt = &done
			u.Status.Nodes[idx].Message = "operation outcome verified after controller restart"
			return r.persistStatus(ctx, u)
		}
		// Shutdown or revocation: stop without judging the node, so the
		// caller can leave the run for the next leader or cancel it.
		if err := ctx.Err(); err != nil {
			return err
		}
		// A different machine at the endpoint won't resolve by waiting;
		// fail closed with the fence held.
		if errors.Is(lastErr, errNodeIdentityMismatch) {
			break
		}
		now = r.now()
		// If the grant expired before the wait deadline (or while the wait
		// deadline is still in the future), end the run as Cancelled with the
		// fence held and leave the node phase unjudged regardless of the
		// probe's error representation.
		if cutoff := evaluateResumeCutoff(now, deadline, lastGrantExpiry); cutoff == resumeCutoffGrantExpired {
			return fmt.Errorf("%w: grant expired while verifying node %s: %w", errRequestCancelled, nodeName, lastErr)
		} else if cutoff == resumeCutoffWaitDeadline {
			break
		}
		// Grant revocation or cancellation ends the run as Cancelled with the
		// fence held and leaves the node phase unjudged.
		if classified := r.classifyDeadlineErr(u, liveAuth.expiresAt, lastErr); errors.Is(classified, errRequestCancelled) {
			return classified
		}
		if !announced {
			u.Status.Nodes[idx].Message = fmt.Sprintf("verifying dispatched outcome read-only until %s", deadline.UTC().Format(time.RFC3339))
			if err := r.persistStatus(ctx, u); err != nil {
				return err
			}
			announced = true
		}

		if err := ctx.Err(); err != nil {
			return err
		}
		now = r.now()
		if cutoff := evaluateResumeCutoff(now, deadline, lastGrantExpiry); cutoff == resumeCutoffGrantExpired {
			return fmt.Errorf("%w: AccessRequest grant expired while verifying node %s", errRequestCancelled, nodeName)
		} else if cutoff == resumeCutoffWaitDeadline {
			break
		}
		waitFor := min(r.pollInterval(), resumeRemaining(now, deadline, lastGrantExpiry))
		timer := time.NewTimer(waitFor)
		select {
		case <-ctx.Done():
			timer.Stop()
			return ctx.Err()
		case <-timer.C:
		}
	}

	if err := ctx.Err(); err != nil {
		return err
	}
	msg := r.resumeDeadlineFailedMessage(ctx, &u.Status.Nodes[idx], deadline, lastErr)
	u.Status.Nodes[idx].Phase = v1alpha1.TalosNodePhaseFailed
	u.Status.Nodes[idx].Message = msg
	return r.persistFailure(ctx, u, errors.New(msg))
}

func (r *Reconciler) resumeDeadlineFailedMessage(ctx context.Context, n *v1alpha1.TalosUpgradeNodeStatus, deadline time.Time, lastErr error) string {
	msg := fmt.Sprintf("ambiguous dispatch outcome on node %s (dispatchedAt %s): refusing to replay operation",
		n.Name, n.DispatchedAt.UTC().Format(time.RFC3339))
	if lastErr != nil {
		detail := failureText(ctx, "post-operation verification", n.Name, lastErr)
		msg = truncateMessage(fmt.Sprintf("%s; not verified by %s: %s", msg, deadline.UTC().Format(time.RFC3339), detail))
	} else if n.PreBootID != "" && !r.now().Before(deadline) {
		msg = truncateMessage(fmt.Sprintf("%s; wait deadline %s passed", msg, deadline.UTC().Format(time.RFC3339)))
	}
	sourceErrorsFrom(ctx).markPublished(msg)
	return msg
}

func (r *Reconciler) executeReboot(ctx context.Context, u *v1alpha1.TalosUpgrade, _ *authorizedContext) error {
	if u.Spec.Reboot == nil {
		return fmt.Errorf("%w: reboot spec is missing", errValidationFailed)
	}
	mode := u.Spec.Reboot.Mode
	if mode == "" {
		mode = v1alpha1.TalosRebootModeDefault
	}

	for i := range u.Spec.Nodes {
		if err := r.rebootNode(ctx, u, i, mode); err != nil {
			return err
		}
	}

	u.Status.CurrentNode = ""
	u.Status.Message = fmt.Sprintf("rebooted %d node(s) (%s)", len(u.Spec.Nodes), mode)
	return nil
}

// rebootNode runs Reboot on u.Spec.Nodes[i]: pre-flight checks, the fenced
// dispatch, and the post-boot proof. A node that is already dispatched resumes
// without replay, and a Succeeded node is left alone.
func (r *Reconciler) rebootNode(ctx context.Context, u *v1alpha1.TalosUpgrade, i int, mode v1alpha1.TalosRebootMode) error {
	nodeName := u.Spec.Nodes[i]
	if u.Status.Nodes[i].Phase == v1alpha1.TalosNodePhaseSucceeded {
		return nil
	}

	if u.Status.Nodes[i].DispatchedAt != nil {
		if err := r.resumeOrFailDispatchedNode(ctx, u, i, nodeName, nil); err != nil {
			return err
		}
		return nil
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
		r.setPreFlightCondition(u, false, failureText(ctx, "pre-flight cluster health check", nodeName, err))
		u.Status.Nodes[i].Phase = v1alpha1.TalosNodePhaseFailed
		u.Status.Nodes[i].Message = failureText(ctx, "pre-flight cluster health check", nodeName, err)
		return r.persistFailure(ctx, u, err)
	}

	preProof, err := r.readNodeBootProof(ctx, u, liveAuth, endpoint)
	if err != nil {
		err = r.classifyDeadlineErr(u, liveAuth.expiresAt, err)
		if errors.Is(err, errRequestCancelled) {
			return err
		}
		r.setPreFlightCondition(u, false, failureText(ctx, "read boot proof", nodeName, err))
		u.Status.Nodes[i].Phase = v1alpha1.TalosNodePhaseFailed
		u.Status.Nodes[i].Message = failureText(ctx, "read boot proof", nodeName, err)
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
	return r.sendReboot(ctx, u, i, mode, endpoint, preProof, liveAuth, metav1.NewTime(r.now()), nil)
}

// sendBoundary is a caller's bound on a send. Everything up to and including
// the mutating RPC (the lineage and fence writes, client setup, the final
// authorization, check, and the RPC context itself) runs within by; check runs
// last before the RPC, on the sending client. A pre-RPC failure leaves the RPC
// unsent; a timeout after invocation is ambiguous and keeps the fence. The
// read-only wait after a sent RPC is bounded by the caller's context instead.
type sendBoundary struct {
	by         time.Time
	timeoutMsg string
	check      func(ctx context.Context, cli Client) error
}

// callRPCContext builds the mutating RPC context bounded by opCtx (carrying
// the caller's WaitDeadline and initial grant expiry), the final live grant
// expiry, and b.by (the persisted Dispatch StepDeadline capped by Window
// ValidUntil). It also returns the grant-only parent context so callers can
// distinguish a send-boundary timeout from grant or wait expiry.
func (r *Reconciler) callRPCContext(opCtx context.Context, grantExpiresAt time.Time, b *sendBoundary) (context.Context, context.Context, func(), error) {
	grantCtx, grantCancel, err := r.grantDeadlineContext(opCtx, grantExpiresAt)
	if err != nil {
		return nil, nil, nil, err
	}
	rpcCtx, boundaryCancel, err := r.beforeSend(grantCtx, b)
	if err != nil {
		grantCancel()
		return nil, nil, nil, err
	}
	return grantCtx, rpcCtx, func() {
		boundaryCancel()
		grantCancel()
	}, nil
}

// classifyRPCSendErr classifies a post-invocation mutating RPC error that
// timed out at b.by (while the grant and wait deadline were still open) as an
// ambiguous stop so the caller keeps the dispatch fence without blaming the
// wait deadline.
func (r *Reconciler) classifyRPCSendErr(grantCtx, rpcCtx context.Context, grantExpiresAt time.Time, b *sendBoundary, err error) error {
	if err == nil || b == nil || b.by.IsZero() || grantCtx.Err() != nil || (!grantExpiresAt.IsZero() && !r.now().Before(grantExpiresAt)) {
		return err
	}
	if errors.Is(rpcCtx.Err(), context.DeadlineExceeded) || !r.now().Before(b.by) {
		return stopf("%s (dispatch outcome is ambiguous; the dispatch fence is held): %w", b.timeoutMsg, err)
	}
	return err
}

// beforeSend bounds ctx by b.by. A nil b leaves ctx as it is.
func (r *Reconciler) beforeSend(ctx context.Context, b *sendBoundary) (context.Context, context.CancelFunc, error) {
	if b == nil || b.by.IsZero() {
		return ctx, func() {}, nil
	}
	rem := b.by.Sub(r.now())
	if rem <= 0 {
		return nil, nil, stopf("%s", b.timeoutMsg)
	}
	c, cancel := context.WithTimeout(ctx, rem)
	return c, cancel, nil
}

// sendErr reports a pre-send failure past b.by as the send's timeout.
func (r *Reconciler) sendErr(b *sendBoundary, err error) error {
	if b == nil || b.by.IsZero() || err == nil || r.now().Before(b.by) ||
		errors.Is(err, errNodeMaintenanceStop) || errors.Is(err, errRequestCancelled) {
		return err
	}
	return stopf("%s: %w", b.timeoutMsg, err)
}

// atSendBoundary runs b's check on the sending client, then requires b.by
// not to have passed: nothing reads between it and the RPC.
func (r *Reconciler) atSendBoundary(ctx context.Context, b *sendBoundary, cli Client) error {
	if b == nil {
		return nil
	}
	if b.check != nil {
		if err := b.check(ctx, cli); err != nil {
			return err
		}
	}
	if !b.by.IsZero() && !r.now().Before(b.by) {
		return stopf("%s", b.timeoutMsg)
	}
	return nil
}

// sendReboot persists the dispatch fence for u.Spec.Nodes[i] at now, sends
// Reboot, and waits for the boot proof. The caller has run its pre-flight
// checks; b, if set, bounds the send.
func (r *Reconciler) sendReboot(ctx context.Context, u *v1alpha1.TalosUpgrade, i int, mode v1alpha1.TalosRebootMode, endpoint string, preProof NodeBootProof, liveAuth *authorizedContext, now metav1.Time, b *sendBoundary) error {
	nodeName := u.Spec.Nodes[i]
	u.Status.Nodes[i].Endpoint = endpoint
	u.Status.Nodes[i].PreBootID = preProof.BootID
	u.Status.Nodes[i].NodeIdentity = preProof.Identity
	u.Status.Nodes[i].HardwareUUID = preProof.HardwareUUID
	u.Status.Nodes[i].DispatchedAt = &now
	u.Status.Nodes[i].WaitDeadline = r.dispatchWaitDeadline(now)
	u.Status.Nodes[i].Phase = v1alpha1.TalosNodePhaseRebooting
	u.Status.Nodes[i].StartedAt = &now
	u.Status.Nodes[i].Message = fmt.Sprintf("rebooting (%s)", mode)
	u.Status.Message = fmt.Sprintf("rebooting node %s (%d/%d)", nodeName, i+1, len(u.Spec.Nodes))
	if err := r.persistStatus(ctx, u); err != nil {
		return err
	}

	dispatched, err := r.callReboot(ctx, u, i, nodeName, liveAuth, endpoint, mode, b)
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
		u.Status.Nodes[i].Message = failureText(ctx, "Reboot RPC", nodeName, err)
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
		u.Status.Nodes[i].Message = failureText(ctx, "post-reboot verification", nodeName, err)
		return r.persistFailure(ctx, u, err)
	}

	done := metav1.NewTime(r.now())
	u.Status.Nodes[i].Phase = v1alpha1.TalosNodePhaseSucceeded
	u.Status.Nodes[i].CompletedAt = &done
	u.Status.Nodes[i].Message = fmt.Sprintf("rebooted (%s)", mode)
	if err := r.persistStatus(ctx, u); err != nil {
		return err
	}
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
		r.setPreFlightCondition(u, false, failureText(ctx, "pre-flight cluster health check", "", err))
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
	if !u.Spec.UpgradeK8s.DryRun {
		rem := liveAuth.expiresAt.Sub(r.now())
		if rem < minLiveUpgradeK8sDispatchRemaining {
			return r.persistFailure(ctx, u, fmt.Errorf(
				"remaining grant lifetime (%s) is shorter than the %s minimum required before dispatching live UpgradeK8s (control-plane rollout plus manifest sync)",
				rem.Truncate(time.Second), minLiveUpgradeK8sDispatchRemaining))
		}
		if cfg := r.kubeConfig(); cfg != nil {
			if err := verifyManifestSyncAdmissionPolicy(ctx, cfg); err != nil {
				return r.persistFailure(ctx, u, fmt.Errorf("manifest-sync admission policy preflight failed before UpgradeK8s dispatch: %w", err))
			}
		}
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
		u.Status.Nodes[0].Message = failureText(ctx, "UpgradeK8s", nodeName, err)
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
			u.Status.Nodes[0].Message = failureText(ctx, "post-upgrade authorization check", nodeName, err)
			return r.persistFailure(ctx, u, err)
		}
		if err := r.checkClusterHealth(ctx, u, postAuth); err != nil {
			err = r.classifyDeadlineErr(u, postAuth.expiresAt, err)
			if errors.Is(err, errRequestCancelled) {
				return err
			}
			u.Status.Nodes[0].Phase = v1alpha1.TalosNodePhaseFailed
			u.Status.Nodes[0].Message = failureText(ctx, "post-upgrade cluster health check", nodeName, err)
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

func (r *Reconciler) executeEtcdSnapshot(ctx context.Context, u *v1alpha1.TalosUpgrade, _ *authorizedContext) (result error) {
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

	if err := r.ensureFinalizer(ctx, u); err != nil {
		return err
	}
	defer func() {
		if err := r.removeFinalizer(ctx, u); err != nil {
			result = errors.Join(err, result)
		}
	}()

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
	cli, cleanup, err := r.talosClients(opCtx).ForRole(opCtx, talos.RoleEtcdBackup, cn, liveAuth.expiresAt, []string{endpoint}, liveAuth.cfg.ServerCAPEM())
	if err != nil {
		err = r.classifyDeadlineErr(u, liveAuth.expiresAt, err)
		if pErr := clearSnapshotFence("EtcdSnapshot RPC was not dispatched"); pErr != nil {
			return pErr
		}
		if errors.Is(err, errRequestCancelled) {
			return err
		}
		u.Status.Nodes[0].Phase = v1alpha1.TalosNodePhaseFailed
		u.Status.Nodes[0].Message = failureText(ctx, "create etcd snapshot client", nodeName, err)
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
		u.Status.Nodes[0].Message = policyText(ctx, "etcd snapshot authorization", fetchAuthErr)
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
	pending, err := r.pendingEvidence(ctx, u)
	if err != nil {
		return ctrl.Result{}, err
	}
	if pending == nil {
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

	if ready, result, err := r.prepareEvidence(ctx, u, pending); !ready {
		return result, err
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

	ev, err := r.gatherClearFenceEvidence(ctx, u, pending.request, pending.config, &target)
	if err != nil {
		return ctrl.Result{}, err
	}

	u.Status.Phase = v1alpha1.TalosUpgradePhaseWaitingForApproval
	u.Status.ClearFence = ev
	u.Status.Message = fmt.Sprintf("read-only evidence gathered for %s/%s; waiting for AccessRequest approval",
		target.Namespace, target.Name)
	return r.publishEvidence(ctx, u, pending)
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

	allowedByName := cfg.Endpoints

	now := r.now().UTC().Truncate(time.Second)
	expiresAt := now.Add(clearFenceEvidenceTimeout)
	opCtx, cancel := context.WithTimeout(ctx, clearFenceEvidenceTimeout)
	defer cancel()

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
		// Strictly read-only os:reader client dialing only etcd endpoints.
		etcdCN := r.commonName(u, ar.UID, "clear-fence-evidence-etcd")
		etcdCli, etcdCleanup, err := r.talosClients(opCtx).ForRole(opCtx, talos.RoleReader, etcdCN, expiresAt, etcdEndpoints, cfg.ServerCAPEM())
		if err != nil {
			return nil, fmt.Errorf("create os:reader client for ClearFence etcd evidence: %w", err)
		}
		defer etcdCleanup()
		etcdHealth, etcdErr = etcdCli.EtcdHealth(opCtx, etcdEndpoints)
		if etcdErr != nil {
			errStr := evidenceErrorText(etcdErr)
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
				healthSummary += "; errors: " + etcdErrorsText(etcdHealth.Errors)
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
			// Direct target-only os:reader client for this node's probes.
			nodeCN := r.commonName(u, ar.UID, "clear-fence-evidence")
			nodeCli, nodeCleanup, err := r.talosClients(opCtx).ForRole(opCtx, talos.RoleReader, nodeCN, expiresAt, []string{ep}, cfg.ServerCAPEM())
			if err != nil {
				return nil, fmt.Errorf("create os:reader client for ClearFence node %s: %w", fn.name, err)
			}
			if ver, vErr := nodeCli.NodeVersion(opCtx, ep); vErr != nil {
				ne.TalosVersion = evidenceErrorText(vErr)
			} else {
				ne.TalosVersion = ver
			}
			if proof, pErr := nodeCli.NodeBootProof(opCtx, ep); pErr != nil {
				ne.PostBootID = evidenceErrorText(pErr)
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
			if sErr := nodeCli.ServicesHealthy(opCtx, ep); sErr != nil {
				ne.ServiceHealth = "unhealthy: " + redact.Reason(sErr)
			} else {
				ne.ServiceHealth = "healthy"
			}
			nodeCleanup()
		}

		if _, isEtcd := etcdEndpointSet[ne.Endpoint]; isEtcd {
			ne.EtcdMembership = ev.EtcdMembership
			if etcdErr != nil {
				ne.EtcdHealth = ev.EtcdHealth
			} else if epStatus, ok := etcdHealth.EndpointStatus[ne.Endpoint]; ok && epStatus != "" {
				ne.EtcdHealth = etcdEndpointStatusText(epStatus)
			} else {
				ne.EtcdHealth = ev.EtcdHealth
			}
		} else {
			ne.EtcdMembership = truncateMessage("not an etcd endpoint; cluster: " + ev.EtcdMembership)
			ne.EtcdHealth = truncateMessage("not an etcd endpoint; cluster: " + ev.EtcdHealth)
		}

		if kubeListErr != nil {
			ne.KubeNodeReady = evidenceErrorText(kubeListErr)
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
		if target.Status.FenceCleared == nil && !clearFenceScopeMatches(u.Status.ClearFence, &target, liveAuth.cfg) {
			return fmt.Errorf("%w: target dispatch fence changed since evidence was collected", errRequestCancelled)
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
		msg := fmt.Sprintf("dispatch fence cleared by ClearFence %s/%s", u.Namespace, u.Name)
		if isNodeMaintenance(&target) && nodeMaintenanceStarted(&target) {
			// The same recovery as on this ClearFence: the operator owns the
			// node from here, terminal target or not.
			step := v1alpha1.TalosNodeMaintenanceStepPending
			if nm := target.Status.NodeMaintenance; nm != nil && len(nm.Nodes) > 0 {
				step = nm.Nodes[0].Step
			}
			// The stop's own text isn't repeated: it says to approve a
			// ClearFence, and a message stored before this Reconcile is never
			// republished (see terminalFailureText). status.nodes keeps it.
			msg = fmt.Sprintf("stopped at step %s: dispatch fence cleared; %s; reason: %s; status.nodes keeps the stop's reason", step, clearedFenceRecovery(&target), msg)
			// Every copy of the stop's guidance changes, so none still says
			// to approve a ClearFence.
			target.Status.Message = truncateMessage(msg)
			nmNode(&target).Message = truncateNodeMessage(msg)
			if c := meta.FindStatusCondition(target.Status.Conditions, v1alpha1.ConditionTalosUpgradeComplete); c != nil {
				c.Message = target.Status.Message
			}
		}
		if !target.Status.Phase.IsTerminal() {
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

		if err := r.verifyEvidenceDispatch(ctx, u, liveAuth); err != nil {
			return err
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

	msg := fmt.Sprintf("cleared dispatch fence on TalosUpgrade %s/%s", targetKey.Namespace, targetKey.Name)
	if isNodeMaintenance(clearedTarget) {
		msg = truncateMessage(fmt.Sprintf("%s; %s", msg, clearedFenceRecovery(clearedTarget)))
	}
	// The clear is done: record it, with the recovery an operator now owns,
	// before releasing the target's finalizer, since the target and its
	// message may then be deleted. HasDurableSuccess finishes a ClearFence
	// from this record after a restart without reading the target again;
	// the target's own reconcile releases its finalizer if this one can't.
	u.Status.Message = msg
	meta.SetStatusCondition(&u.Status.Conditions, metav1.Condition{
		Type:               v1alpha1.ConditionTalosTargetFenceCleared,
		Status:             metav1.ConditionTrue,
		ObservedGeneration: u.Generation,
		Reason:             "FenceCleared",
		Message:            msg,
	})
	if err := r.persistStatus(ctx, u); err != nil {
		return err
	}
	// For a NodeMaintenance target this is its own finalizer, which the
	// jita-talosupgrade policy lets go only now that the fence is cleared. Its
	// cordon marker, if any, stays until a person uncordons the node.
	if err := r.removeFinalizer(ctx, clearedTarget); err != nil {
		return err
	}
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
	pending, err := r.pendingEvidence(ctx, u)
	if err != nil {
		return ctrl.Result{}, err
	}
	if pending == nil {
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

	if ready, result, err := r.prepareEvidence(ctx, u, pending); !ready {
		return result, err
	}
	ar, cfg := pending.request, pending.config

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
		msg := redact.Message("validate Rollback target", "", err)
		u.Status.Phase = v1alpha1.TalosUpgradePhaseWaitingForApproval
		u.Status.Message = msg
		r.setPreFlightCondition(u, false, msg)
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
		detail := redact.Message("check Rollback boot lineage", "", lineageErr)
		msg := "rollback precondition not met: " + detail
		u.Status.Phase = v1alpha1.TalosUpgradePhaseWaitingForApproval
		u.Status.CurrentVersion = versions.TargetVersion.String()
		u.Status.TargetVersion = versions.FromVersion.String()
		u.Status.Message = truncateMessage(msg)
		r.setPreFlightCondition(u, false, detail)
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
		msg := "rollback precondition not met: " + failureText(ctx, "rollback precondition check", u.Spec.Nodes[0], precondErr)
		u.Status.Phase = v1alpha1.TalosUpgradePhaseWaitingForApproval
		u.Status.CurrentVersion = versions.TargetVersion.String()
		u.Status.TargetVersion = versions.FromVersion.String()
		u.Status.Message = truncateMessage(msg)
		r.setPreFlightCondition(u, false, failureText(ctx, "rollback precondition check", u.Spec.Nodes[0], precondErr))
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
	return r.publishEvidence(ctx, u, pending)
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
	otherNodes, otherEtcdEndpoints, targetIsEtcdMember, targetEtcdEndpoint := rollbackPeerAndEtcdTargets(targetNode, targetEndpoint, cfg.Endpoints, etcdMap)
	if len(otherEtcdEndpoints) == 0 {
		return nil, fmt.Errorf("cannot preserve etcd quorum without %s: no other etcd endpoints configured", targetNode), nil
	}

	now := r.now().UTC().Truncate(time.Second)
	expiresAt := now.Add(clearFenceEvidenceTimeout)
	opCtx, cancel := context.WithTimeout(ctx, clearFenceEvidenceTimeout)
	defer cancel()

	// Strictly read-only os:reader client dialing only the target node.
	targetCN := r.commonName(u, ar.UID, "rollback-evidence")
	targetCli, targetCleanup, err := r.talosClients(opCtx).ForRole(opCtx, talos.RoleReader, targetCN, expiresAt, []string{targetEndpoint}, cfg.ServerCAPEM())
	if err != nil {
		return nil, nil, fmt.Errorf("create os:reader client for Rollback evidence: %w", err)
	}
	defer targetCleanup()

	// 1. Verify target node currently runs the UpgradeOS target version.
	liveVerRaw, err := targetCli.NodeVersion(opCtx, targetEndpoint)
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
	bootProof, err := targetCli.NodeBootProof(opCtx, targetEndpoint)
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
	if sErr := targetCli.ServicesHealthy(opCtx, targetEndpoint); sErr != nil {
		targetServiceHealth = "unhealthy: " + redact.Reason(sErr)
	}

	// 4. Verify etcd keeps quorum strictly WITHOUT the target node using an
	// etcd-only os:reader client so worker peers never receive forwarded etcd RPCs.
	etcdCN := r.commonName(u, ar.UID, "rollback-evidence-etcd")
	etcdCli, etcdCleanup, err := r.talosClients(opCtx).ForRole(opCtx, talos.RoleReader, etcdCN, expiresAt, otherEtcdEndpoints, cfg.ServerCAPEM())
	if err != nil {
		return nil, nil, fmt.Errorf("create os:reader client for Rollback etcd evidence: %w", err)
	}
	defer etcdCleanup()
	otherEtcd, err := etcdCli.EtcdHealth(opCtx, otherEtcdEndpoints)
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
		peerCN := r.commonName(u, ar.UID, "rollback-evidence")
		peerCli, peerCleanup, err := r.talosClients(opCtx).ForRole(opCtx, talos.RoleReader, peerCN, expiresAt, []string{peerEP}, cfg.ServerCAPEM())
		if err != nil {
			return nil, fmt.Errorf("create os:reader client for Rollback peer %s: %w", peerName, err), nil
		}
		if sErr := peerCli.ServicesHealthy(opCtx, peerEP); sErr != nil {
			peerCleanup()
			return nil, fmt.Errorf("other node %s (%s) services unhealthy: %w", peerName, peerEP, sErr), nil
		}
		pe := v1alpha1.TalosRollbackPeerEvidence{
			Name:          peerName,
			Endpoint:      peerEP,
			ServiceHealth: "healthy",
		}
		if ver, vErr := peerCli.NodeVersion(opCtx, peerEP); vErr == nil {
			pe.TalosVersion = ver
		}
		peerCleanup()
		if _, isEtcd := otherEtcdSet[peerEP]; isEtcd {
			if st, ok := otherEtcd.EndpointStatus[peerEP]; ok && st != "" {
				pe.EtcdHealth = etcdEndpointStatusText(st)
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

	etcdCN := r.commonName(u, auth.request.UID, "rollback-health-etcd")
	etcdCli, etcdCleanup, err := r.talosClients(opCtx).ForRole(opCtx, talos.RoleReader, etcdCN, auth.expiresAt, otherEtcdEndpoints, auth.cfg.ServerCAPEM())
	if err != nil {
		return fmt.Errorf("rollback health etcd check client: %w", err)
	}
	defer etcdCleanup()

	etcd, err := etcdCli.EtcdHealth(opCtx, otherEtcdEndpoints)
	if err != nil {
		return fmt.Errorf("etcd health check without %s failed: %w", targetNode, err)
	}
	if err := validateOtherEtcdQuorum(targetNode, targetIdentity, targetIsEtcdMember, otherEtcdEndpoints, etcd, auth.cfg.EffectiveRequireFullQuorum()); err != nil {
		return err
	}

	for _, peerName := range talos.SortedEndpointNames(otherNodes) {
		peerEP := otherNodes[peerName]
		peerCN := r.commonName(u, auth.request.UID, "rollback-health")
		peerCli, peerCleanup, err := r.talosClients(opCtx).ForRole(opCtx, talos.RoleReader, peerCN, auth.expiresAt, []string{peerEP}, auth.cfg.ServerCAPEM())
		if err != nil {
			return fmt.Errorf("rollback health check client for %s: %w", peerName, err)
		}
		if err := peerCli.ServicesHealthy(opCtx, peerEP); err != nil {
			peerCleanup()
			return fmt.Errorf("other node %s (%s) services unhealthy: %w", peerName, peerEP, err)
		}
		peerCleanup()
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
		return fmt.Errorf("%w: %w", errValidationFailed, sourceErrorsFrom(ctx).record(err))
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
	if err := r.checkEvidenceFreshness(liveAuth); err != nil {
		return err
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
		msg := redact.Message("check Rollback boot lineage", "", lineageErr)
		sourceErrorsFrom(ctx).markPublished(msg)
		r.setPreFlightCondition(u, false, msg)
		u.Status.Nodes[0].Phase = v1alpha1.TalosNodePhaseFailed
		u.Status.Nodes[0].Message = msg
		return r.persistFailure(ctx, u, sourceErrorsFrom(ctx).record(lineageErr))
	}

	// 1. Verify other nodes are healthy and etcd keeps quorum without this node
	// (this node itself may be unhealthy).
	if err := r.checkRollbackClusterHealth(ctx, u, liveAuth, nodeName, endpoint, versions.NodeIdentity); err != nil {
		err = r.classifyDeadlineErr(u, liveAuth.expiresAt, err)
		if errors.Is(err, errRequestCancelled) {
			return err
		}
		r.setPreFlightCondition(u, false, failureText(ctx, "pre-flight cluster health check", nodeName, err))
		u.Status.Nodes[0].Phase = v1alpha1.TalosNodePhaseFailed
		u.Status.Nodes[0].Message = failureText(ctx, "pre-flight cluster health check", nodeName, err)
		return r.persistFailure(ctx, u, err)
	}

	// 2. Verify target node currently runs the UpgradeOS target version.
	currentRaw, err := r.readNodeVersion(ctx, u, liveAuth, endpoint)
	if err != nil {
		err = r.classifyDeadlineErr(u, liveAuth.expiresAt, err)
		if errors.Is(err, errRequestCancelled) {
			return err
		}
		r.setPreFlightCondition(u, false, failureText(ctx, "read Talos version", nodeName, err))
		u.Status.Nodes[0].Phase = v1alpha1.TalosNodePhaseFailed
		u.Status.Nodes[0].Message = failureText(ctx, "read Talos version", nodeName, err)
		return r.persistFailure(ctx, u, err)
	}
	currentVer, err := talos.ParseSemver(currentRaw)
	if err != nil {
		r.setPreFlightCondition(u, false, failureText(ctx, "parse current Talos version", nodeName, err))
		u.Status.Nodes[0].Phase = v1alpha1.TalosNodePhaseFailed
		u.Status.Nodes[0].Message = failureText(ctx, "parse current Talos version", nodeName, err)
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
		r.setPreFlightCondition(u, false, failureText(ctx, "read boot proof", nodeName, err))
		u.Status.Nodes[0].Phase = v1alpha1.TalosNodePhaseFailed
		u.Status.Nodes[0].Message = failureText(ctx, "read boot proof", nodeName, err)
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
	if preProof.BootID != u.Status.Rollback.BootID {
		return fmt.Errorf("%w: rollback target rebooted since evidence was collected", errRequestCancelled)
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
		return fmt.Errorf("%w: %w", errRequestCancelled, sourceErrorsFrom(ctx).record(err))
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
	if err := r.checkEvidenceFreshness(liveAuth); err != nil {
		return err
	}

	now := metav1.NewTime(r.now())
	lineageErr, apiErr := r.recordBootLineage(ctx, u, &latestTarget, nodeName, talos.BootLineageEntry{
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
		msg := redact.Message("record Rollback boot lineage", "", lineageErr)
		sourceErrorsFrom(ctx).markPublished(msg)
		r.setPreFlightCondition(u, false, msg)
		u.Status.Nodes[0].Phase = v1alpha1.TalosNodePhaseFailed
		u.Status.Nodes[0].Message = msg
		return r.persistFailure(ctx, u, sourceErrorsFrom(ctx).record(lineageErr))
	}

	u.Status.Nodes[0].Endpoint = endpoint
	u.Status.Nodes[0].PreBootID = preProof.BootID
	u.Status.Nodes[0].NodeIdentity = preProof.Identity
	u.Status.Nodes[0].HardwareUUID = preProof.HardwareUUID
	u.Status.Nodes[0].DispatchedAt = &now
	u.Status.Nodes[0].WaitDeadline = r.dispatchWaitDeadline(now)
	u.Status.Nodes[0].Phase = v1alpha1.TalosNodePhaseRollingBack
	u.Status.Nodes[0].StartedAt = &now
	u.Status.Nodes[0].Message = fmt.Sprintf("rolling back %s -> %s", currentVer, versions.FromVersion)
	u.Status.Message = fmt.Sprintf("rolling back node %s (%s -> %s)", nodeName, currentVer, versions.FromVersion)
	if err := r.persistBootDispatch(ctx, u); err != nil {
		return err
	}

	// 5. Mint a short-lived os:admin cert scoped ONLY to this single node and
	// dispatch MachineService/Rollback.
	dispatched, err := r.callRollback(ctx, u, 0, nodeName, liveAuth, endpoint)
	if dispatched {
		if pErr := r.settleBootLineage(ctx); pErr != nil {
			return pErr
		}
	}
	if err != nil {
		err = r.classifyDeadlineErr(u, liveAuth.expiresAt, err)
		if !dispatched {
			clearMsg := "Rollback RPC was not dispatched"
			if errors.Is(err, errAwaitingValidation) {
				clearMsg = "awaiting catalog validation before Rollback dispatch"
			}
			if pErr := r.clearNotDispatchedFence(ctx, u, 0, clearMsg); pErr != nil {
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
		u.Status.Nodes[0].Message = failureText(ctx, "Rollback RPC", nodeName, err)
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
		u.Status.Nodes[0].Message = failureText(ctx, "post-rollback verification", nodeName, err)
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
	cli, cleanup, err := r.talosClients(opCtx).ForRole(opCtx, talos.RoleAdmin, cn, auth.expiresAt, []string{endpoint}, auth.cfg.ServerCAPEM())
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
	if err := r.verifyEvidenceDispatch(opCtx, u, liveAuth); err != nil {
		return false, err
	}
	return true, cli.Rollback(opCtx, endpoint)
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
	cli, cleanup, err := r.talosClients(opCtx).ForRole(opCtx, talos.RoleReader, cn, auth.expiresAt, []string{endpoint}, auth.cfg.ServerCAPEM())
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
	cli, cleanup, err := r.talosClients(opCtx).ForRole(opCtx, talos.RoleReader, cn, auth.expiresAt, []string{endpoint}, auth.cfg.ServerCAPEM())
	if err != nil {
		return NodeBootProof{}, err
	}
	defer cleanup()
	return cli.NodeBootProof(opCtx, endpoint)
}

func (r *Reconciler) callUpgradeOS(ctx context.Context, u *v1alpha1.TalosUpgrade, nodeIdx int, nodeName string, auth *authorizedContext, endpoint, image string, mode v1alpha1.TalosRebootMode, b *sendBoundary) (bool, error) {
	opCtx, cancel, err := r.grantDeadlineContext(ctx, auth.expiresAt)
	if err != nil {
		return false, err
	}
	defer cancel()
	preCtx, cancelPre, err := r.beforeSend(opCtx, b)
	if err != nil {
		return false, err
	}
	defer cancelPre()
	cn := r.commonName(u, auth.request.UID, "upgrade-os")
	cli, cleanup, err := r.talosClients(preCtx).ForRole(preCtx, talos.RoleAdmin, cn, auth.expiresAt, []string{endpoint}, auth.cfg.ServerCAPEM())
	if err != nil {
		return false, r.sendErr(b, err)
	}
	defer cleanup()

	// Final live recheck at the RPC boundary after status fence persistence
	// and ephemeral client setup.
	liveAuth, err := r.authorizeRPCBoundary(preCtx, u, nodeIdx, nodeName, endpoint)
	if err != nil {
		return false, r.sendErr(b, err)
	}
	if err := r.atSendBoundary(preCtx, b, cli); err != nil {
		return false, r.sendErr(b, err)
	}
	grantCtx, rpcCtx, rpcCancel, err := r.callRPCContext(opCtx, liveAuth.expiresAt, b)
	if err != nil {
		return false, err
	}
	defer rpcCancel()
	err = cli.UpgradeOS(rpcCtx, endpoint, image, mode)
	return true, r.classifyRPCSendErr(grantCtx, rpcCtx, liveAuth.expiresAt, b, err)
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
	cli, cleanup, err := r.talosClients(opCtx).ForRole(opCtx, role, cn, auth.expiresAt, auth.endpoints, auth.cfg.ServerCAPEM())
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
	var mintManifestSyncConfig func(context.Context) (*rest.Config, error)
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
		mintManifestSyncConfig = func(syncCtx context.Context) (*rest.Config, error) {
			return r.mintManifestSyncConfig(syncCtx, u, auth.expiresAt)
		}
	}

	fromVer, summary, err := cli.UpgradeK8s(rpcCtx, UpgradeK8sRequest{
		ControlPlaneEndpoint:   endpoint,
		AllowedEndpoints:       auth.approvedEndpoints,
		ToVersion:              toVersion,
		DryRun:                 dryRun,
		MaxMinorStep:           maxMinorStep,
		MaxVersion:             maxVersion,
		AuthorizeMutation:      authorizeMutation,
		AuthorizeCertRefresh:   authorizeCertRefresh,
		MintManifestSyncConfig: mintManifestSyncConfig,
	})
	if err != nil && errors.Is(err, errNotDispatched) {
		return false, fromVer, summary, err
	}
	return true, fromVer, summary, err
}

// mintManifestSyncConfig verifies that u is an active, live, approved,
// unexpired UpgradeK8s in its dispatched execution phase and mints a
// short-lived (<= 10m, never past the grant expiry) TokenRequest *rest.Config
// for the dedicated jita-system/jita-talos-manifest-sync ServiceAccount.
func (r *Reconciler) mintManifestSyncConfig(ctx context.Context, u *v1alpha1.TalosUpgrade, grantExpiresAt time.Time) (*rest.Config, error) {
	if u == nil {
		return nil, errors.New("refusing to mint manifest-sync token without a TalosUpgrade")
	}
	if u.Spec.Operation != v1alpha1.TalosOperationUpgradeK8s || u.Spec.UpgradeK8s == nil {
		return nil, fmt.Errorf("refusing to mint manifest-sync token for operation %q", u.Spec.Operation)
	}
	if u.Spec.UpgradeK8s.DryRun {
		return nil, errors.New("refusing to mint manifest-sync token for dry-run UpgradeK8s")
	}
	if u.Status.Phase != v1alpha1.TalosUpgradePhaseRunning {
		return nil, fmt.Errorf("refusing to mint manifest-sync token while TalosUpgrade phase is %q", u.Status.Phase)
	}
	if len(u.Status.Nodes) == 0 || u.Status.Nodes[0].DispatchedAt == nil {
		return nil, errors.New("refusing to mint manifest-sync token before UpgradeK8s dispatch")
	}
	liveAuth, err := r.verifyLiveAuthorizationWithWait(ctx, u, grantExpiresAt)
	if err != nil {
		return nil, err
	}
	if err := verifyManifestSyncAdmissionPolicy(ctx, r.kubeConfig()); err != nil {
		return nil, err
	}
	// Sample the clock immediately before issuance (after policy GETs) so
	// admission-policy round-trip latency cannot eat into the skew budget.
	now := r.now()
	if !now.Before(liveAuth.expiresAt) {
		return nil, fmt.Errorf("%w: grant expired before minting manifest-sync token", errRequestCancelled)
	}
	return mintManifestSyncRestConfig(ctx, r.kubeConfig(), now, liveAuth.expiresAt)
}

func (r *Reconciler) callReboot(ctx context.Context, u *v1alpha1.TalosUpgrade, nodeIdx int, nodeName string, auth *authorizedContext, endpoint string, mode v1alpha1.TalosRebootMode, b *sendBoundary) (bool, error) {
	opCtx, cancel, err := r.grantDeadlineContext(ctx, auth.expiresAt)
	if err != nil {
		return false, err
	}
	defer cancel()
	preCtx, cancelPre, err := r.beforeSend(opCtx, b)
	if err != nil {
		return false, err
	}
	defer cancelPre()
	cn := r.commonName(u, auth.request.UID, "reboot")
	cli, cleanup, err := r.talosClients(preCtx).ForRole(preCtx, talos.RoleOperator, cn, auth.expiresAt, []string{endpoint}, auth.cfg.ServerCAPEM())
	if err != nil {
		return false, r.sendErr(b, err)
	}
	defer cleanup()

	// Final live recheck at the RPC boundary after status fence persistence
	// and ephemeral client setup.
	liveAuth, err := r.authorizeRPCBoundary(preCtx, u, nodeIdx, nodeName, endpoint)
	if err != nil {
		return false, r.sendErr(b, err)
	}
	if err := r.atSendBoundary(preCtx, b, cli); err != nil {
		return false, r.sendErr(b, err)
	}
	grantCtx, rpcCtx, rpcCancel, err := r.callRPCContext(opCtx, liveAuth.expiresAt, b)
	if err != nil {
		return false, err
	}
	defer rpcCancel()
	err = cli.Reboot(rpcCtx, endpoint, mode)
	return true, r.classifyRPCSendErr(grantCtx, rpcCtx, liveAuth.expiresAt, b, err)
}

// checkClusterHealth checks etcd quorum and Kubernetes node readiness. The
// reader client dials only etcd endpoints so a targeted worker endpoint never
// receives forwarded etcd RPCs. Target Talos services are verified after a
// Reboot or UpgradeOS dispatch, not as a mandatory pre-flight gate, so a
// Ready-but-service-degraded node can still be repaired and a same-version
// UpgradeOS no-op is not blocked.
func (r *Reconciler) checkClusterHealth(ctx context.Context, u *v1alpha1.TalosUpgrade, auth *authorizedContext) error {
	opCtx, cancel, err := r.grantDeadlineContext(ctx, auth.expiresAt)
	if err != nil {
		return err
	}
	defer cancel()

	cn := r.commonName(u, auth.request.UID, "health")
	cli, cleanup, err := r.talosClients(opCtx).ForRole(opCtx, talos.RoleReader, cn, auth.expiresAt, auth.etcdEndpoints, auth.cfg.ServerCAPEM())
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
		if err := r.checkK8sNodesReady(opCtx, u, expected); err != nil {
			return err
		}
	}
	return nil
}

// checkK8sNodesReady requires every Node Ready and each expected target
// found by IP. For a node-disrupting run it also refuses any maintenance
// cordon marker except a NodeMaintenance run's own marker on its own Node.
func (r *Reconciler) checkK8sNodesReady(ctx context.Context, u *v1alpha1.TalosUpgrade, expectedTargets map[string]string) error {
	var nodes corev1.NodeList
	if err := r.reader().List(ctx, &nodes); err != nil {
		return fmt.Errorf("list Kubernetes nodes for health check: %w", err)
	}
	if len(nodes.Items) == 0 {
		return errors.New("kubernetes node readiness check failed: 0 nodes returned")
	}
	if u != nil && disruptsNodes(u) {
		if err := checkCordonMarkers(ctx, u, nodes.Items); err != nil {
			return err
		}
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

	// Node-local RPCs use a direct target-only os:reader client. Talos's SDK
	// round-robins RPCs over dial endpoints, and a worker's apid rejects
	// forwarding with PermissionDenied, so mixing worker and etcd endpoints in
	// one dial set could miss healthy etcd voters. Keep the etcd probe on its
	// own etcd-only reader client with the same grant deadline and server CA.
	targetCN := r.commonName(u, auth.request.UID, "verify")
	targetCli, targetCleanup, err := r.talosClients(opCtx).ForRole(opCtx, talos.RoleReader, targetCN, auth.expiresAt, []string{endpoint}, auth.cfg.ServerCAPEM())
	if err != nil {
		return err
	}
	defer targetCleanup()

	etcdCN := r.commonName(u, auth.request.UID, "verify-etcd")
	etcdCli, etcdCleanup, err := r.talosClients(opCtx).ForRole(opCtx, talos.RoleReader, etcdCN, auth.expiresAt, auth.etcdEndpoints, auth.cfg.ServerCAPEM())
	if err != nil {
		return err
	}
	defer etcdCleanup()

	if preBootID != "" {
		postProof, err := targetCli.NodeBootProof(opCtx, endpoint)
		if err != nil {
			return err
		}
		if preIdentity != "" && postProof.Identity != preIdentity {
			return fmt.Errorf("%w: endpoint %s for node %s now identifies as %q (expected %q)",
				errNodeIdentityMismatch, endpoint, nodeName, postProof.Identity, preIdentity)
		}
		if preHardwareUUID != "" && postProof.HardwareUUID != preHardwareUUID {
			return fmt.Errorf("%w: endpoint %s for node %s now reports hardware UUID %q (expected %q)",
				errNodeIdentityMismatch, endpoint, nodeName, postProof.HardwareUUID, preHardwareUUID)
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
		verRaw, err := targetCli.NodeVersion(opCtx, endpoint)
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

	if err := targetCli.ServicesHealthy(opCtx, endpoint); err != nil {
		return err
	}

	etcd, err := etcdCli.EtcdHealth(opCtx, auth.etcdEndpoints)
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
		if err := r.checkK8sNodesReady(opCtx, u, map[string]string{nodeName: endpoint}); err != nil {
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
	// Never write terminal status or touch finalizers when the reconcile
	// context has ended (shutdown or lost leadership).
	parent := reconcileParentCtx(ctx)
	if parent.Err() != nil {
		return errControllerStopping
	}
	if u.Status.Phase.IsTerminal() {
		r.clearUpgradeState(u.UID, u.Status.AccessRequestUID)
		if !talos.HasActiveFence(u) {
			return r.removeFinalizer(parent, u)
		}
		return nil
	}
	if phase != v1alpha1.TalosUpgradePhaseSucceeded && talos.HasDurableSuccess(u) {
		return errStaleStatusWrite
	}
	if phase != v1alpha1.TalosUpgradePhaseSucceeded {
		msg = formatNodeMaintenanceTerminal(u, msg)
	}
	base := u.Status.DeepCopy()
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

	if err := r.persistStatusFrom(parent, u, base); err != nil {
		if parent.Err() != nil {
			return errControllerStopping
		}
		if errors.Is(err, errUpgradeReplaced) || apierrors.IsNotFound(err) || errors.Is(err, errAlreadyTerminal) {
			r.clearUpgradeState(u.UID, u.Status.AccessRequestUID)
			return nil
		}
		return err
	}
	r.clearUpgradeState(u.UID, u.Status.AccessRequestUID)
	if !talos.HasActiveFence(u) {
		return r.removeFinalizer(parent, u)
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
func (r *Reconciler) clearNotDispatchedFence(ctx context.Context, u *v1alpha1.TalosUpgrade, idx int, msg string) (result error) {
	// The RPC is known unsent even if the status clear fails. If the lineage
	// write fails instead, still try to clear the marker so recovery can retry.
	restoreErr := r.restoreUnsentBootLineage(ctx, u, idx)
	retryLineage := func() error {
		if restoreErr == nil {
			return nil
		}
		restoreErr = nil
		return r.restoreUnsentBootLineage(ctx, u, idx)
	}
	defer func() {
		if restoreErr != nil && result != nil {
			result = fmt.Errorf("%w; clear unsent dispatch status: %w", restoreErr, result)
		}
	}()

	if !u.DeletionTimestamp.IsZero() && len(u.Finalizers) == 0 {
		return fmt.Errorf("%w: %w: TalosUpgrade %s/%s (deleting)", errRequestCancelled, errUpgradeReplaced, u.Namespace, u.Name)
	}
	parent := reconcileParentCtx(ctx)
	if parent.Err() != nil {
		return errControllerStopping
	}
	writeCtx, cancel := context.WithTimeout(parent, statusPersistTimeout)
	defer cancel()

	expectedStatus := u.Status.DeepCopy()
	desiredStatus := expectedStatus.DeepCopy()
	desiredStatus.CurrentNode = ""
	if idx >= 0 && idx < len(desiredStatus.Nodes) {
		desiredStatus.Nodes[idx].DispatchedAt = nil
		desiredStatus.Nodes[idx].WaitDeadline = nil
		desiredStatus.Nodes[idx].StartedAt = nil
		// NodeMaintenance binds PreBootID, NodeIdentity, and HardwareUUID
		// during Preflight, before Dispatch; preserve them so a known-unsent
		// dispatch retry still validates against the original preflight binding.
		if !isNodeMaintenance(u) {
			desiredStatus.Nodes[idx].PreBootID = ""
			desiredStatus.Nodes[idx].NodeIdentity = ""
			desiredStatus.Nodes[idx].HardwareUUID = ""
		}
		desiredStatus.Nodes[idx].Phase = v1alpha1.TalosNodePhasePending
		desiredStatus.Nodes[idx].Message = msg
	}
	desiredStatus.Message = msg

	candidate := u.DeepCopy()
	candidate.Status = *desiredStatus
	clearingTerminal := false

	const maxAttempts = 5
	for attempt := 0; attempt < maxAttempts; attempt++ {
		if parent.Err() != nil {
			return errControllerStopping
		}
		if candidate.ResourceVersion != "" {
			err := r.Status().Update(writeCtx, candidate)
			if err == nil {
				if err := retryLineage(); err != nil {
					return err
				}
				u.Status = candidate.Status
				u.ResourceVersion = candidate.ResourceVersion
				u.Finalizers = slices.Clone(candidate.Finalizers)
				if clearingTerminal {
					if !talos.HasActiveFence(candidate) {
						if fErr := r.removeFinalizer(parent, candidate); fErr != nil {
							return fErr
						}
						u.Finalizers = slices.Clone(candidate.Finalizers)
						u.ResourceVersion = candidate.ResourceVersion
					}
					return errAlreadyTerminal
				}
				return nil
			}
			if parent.Err() != nil {
				return errControllerStopping
			}
			if !apierrors.IsConflict(err) {
				return fmt.Errorf("%w: %w", errStatusPersist, err)
			}
		}
		if attempt == maxAttempts-1 {
			return errStaleStatusWrite
		}

		if parent.Err() != nil {
			return errControllerStopping
		}
		var latest v1alpha1.TalosUpgrade
		if err := r.reader().Get(writeCtx, client.ObjectKeyFromObject(u), &latest); err != nil {
			if parent.Err() != nil {
				return errControllerStopping
			}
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
			if err := retryLineage(); err != nil {
				return err
			}
			if !talos.HasActiveFence(&latest) && controllerutil.ContainsFinalizer(&latest, finalizerFor(&latest)) {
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
	status.Nodes[idx].WaitDeadline = nil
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
	if !equality.Semantic.DeepEqual(latest.NodeMaintenance, expected.NodeMaintenance) {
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
			!sameMetaTime(a.WaitDeadline, b.WaitDeadline) ||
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

// persistFailure persists a node/pre-flight failure status before returning
// origErr. Any status persistence error (stale conflict, cancellation, or
// transient API write error wrapped in errStatusPersist) is propagated instead
// of origErr so Reconcile retries cleanly rather than terminalizing on a failed
// status write or overwriting fresher progress with Failed.
func (r *Reconciler) persistFailure(ctx context.Context, u *v1alpha1.TalosUpgrade, origErr error) error {
	if ctx.Err() != nil {
		return ctx.Err()
	}
	if pErr := r.persistStatus(ctx, u); pErr != nil {
		return pErr
	}
	return origErr
}

func (r *Reconciler) persistStatus(ctx context.Context, u *v1alpha1.TalosUpgrade) error {
	return r.persistStatusBounded(reconcileParentCtx(ctx), u)
}

// persistStatusBounded is persistStatus without detaching from ctx: every
// attempt and retry stops at ctx's deadline or cancellation.
func (r *Reconciler) persistStatusBounded(ctx context.Context, u *v1alpha1.TalosUpgrade) error {
	return r.persistStatusFrom(ctx, u, nil)
}

// persistStatusFrom is persistStatusBounded for a write built from base, the
// status u held before this change. On a conflict, a terminal write replaces
// a Running status only if that status still equals base (a metadata-only
// conflict). Any other Running status may be a newer leader's progress or
// dispatch fence, so the write is refused with errStaleStatusWrite. A nil
// base refuses every such conflict.
func (r *Reconciler) persistStatusFrom(ctx context.Context, u *v1alpha1.TalosUpgrade, base *v1alpha1.TalosUpgradeStatus) error {
	if !u.DeletionTimestamp.IsZero() {
		return fmt.Errorf("%w: %w: TalosUpgrade %s/%s (deleting)", errRequestCancelled, errUpgradeReplaced, u.Namespace, u.Name)
	}
	if err := ctx.Err(); err != nil {
		return fmt.Errorf("%w: %w", errStatusPersist, err)
	}
	writeCtx, cancel := context.WithTimeout(ctx, statusPersistTimeout)
	defer cancel()

	// Use optimistic concurrency on u.ResourceVersion first so stale updates
	// can never blindly clobber concurrent phase transitions, terminal states,
	// or fresher Running child progress / dispatch fences.
	desiredStatus := u.Status.DeepCopy()
	candidate := u.DeepCopy()

	for attempt := 0; attempt < 3; attempt++ {
		if err := ctx.Err(); err != nil {
			return fmt.Errorf("%w: %w", errStatusPersist, err)
		}
		if candidate.ResourceVersion != "" {
			err := r.Status().Update(writeCtx, candidate)
			if err == nil {
				u.Status = candidate.Status
				u.ResourceVersion = candidate.ResourceVersion
				return nil
			}
			if ctxErr := ctx.Err(); ctxErr != nil {
				return fmt.Errorf("%w: %w", errStatusPersist, ctxErr)
			}
			if !apierrors.IsConflict(err) {
				return fmt.Errorf("%w: %w", errStatusPersist, err)
			}
		}

		if err := ctx.Err(); err != nil {
			return fmt.Errorf("%w: %w", errStatusPersist, err)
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

		// On a same-Running conflict, never rebase a stale whole status over
		// potentially fresher child node phases or dispatch fences; requeue
		// from a fresh read instead.
		if latest.Status.Phase == v1alpha1.TalosUpgradePhaseRunning && !desiredStatus.Phase.IsTerminal() {
			u.Status = latest.Status
			u.ResourceVersion = latest.ResourceVersion
			return errStaleStatusWrite
		}

		// Never overwrite durable child completion with Cancelled or Failed.
		if desiredStatus.Phase.IsTerminal() && desiredStatus.Phase != v1alpha1.TalosUpgradePhaseSucceeded && talos.HasDurableSuccess(&latest) {
			u.Status = latest.Status
			u.ResourceVersion = latest.ResourceVersion
			return errStaleStatusWrite
		}

		// Never rebase a terminal write over a Running status this write
		// wasn't built from: a deposed leader would otherwise end, or erase
		// the dispatch fence of, the new leader's run. Requeue from a fresh
		// read instead.
		if desiredStatus.Phase.IsTerminal() &&
			latest.Status.Phase == v1alpha1.TalosUpgradePhaseRunning &&
			(base == nil || !equality.Semantic.DeepEqual(latest.Status, *base)) {
			u.Status = latest.Status
			u.ResourceVersion = latest.ResourceVersion
			return errStaleStatusWrite
		}

		latest.Status = *desiredStatus
		candidate = &latest
	}
	if err := ctx.Err(); err != nil {
		return fmt.Errorf("%w: %w", errStatusPersist, err)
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
