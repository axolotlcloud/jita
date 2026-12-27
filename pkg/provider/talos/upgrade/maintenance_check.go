package upgrade

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"slices"
	"time"

	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes"
	ctrl "sigs.k8s.io/controller-runtime"

	"github.com/axolotlcloud/jita/api/v1alpha1"
	"github.com/axolotlcloud/jita/pkg/provider/talos"
	"github.com/axolotlcloud/jita/pkg/provider/talos/maintenance"
)

// maintenanceCheckTimeout bounds one read-only maintenance check. It stays
// under the 5-minute cap on the ephemeral os:reader certificate.
const maintenanceCheckTimeout = 3 * time.Minute

// isMaintenanceCheck reports whether u is a read-only maintenance check. Such
// an upgrade never takes part in cluster-wide mutual exclusion: it holds no
// fence, writes nothing outside its own status, and sends no mutating RPC.
func isMaintenanceCheck(u *v1alpha1.TalosUpgrade) bool {
	return u != nil && u.Spec.Maintenance != nil && u.Spec.Maintenance.DryRun
}

// reconcileMaintenance is the status-only entry point for maintenance checks.
// It never touches finalizers, never takes part in mutual exclusion, and never
// reaches the write path's RPC code. Its only write is this object's status,
// which persistStatus pins to the loaded object's UID and resourceVersion.
func (r *Reconciler) reconcileMaintenance(ctx context.Context, loaded *v1alpha1.TalosUpgrade) (ctrl.Result, error) {
	if upgradeWorkerFor(loaded) != workerMaintenance {
		return ctrl.Result{}, nil
	}
	u := loaded.DeepCopy()
	if !u.DeletionTimestamp.IsZero() || u.Status.Phase.IsTerminal() {
		r.clearUpgradeState(u.UID, u.Status.AccessRequestUID)
		return ctrl.Result{}, nil
	}
	auth, err := r.verifyLiveAuthorization(ctx, u)
	if err != nil {
		switch {
		case errors.Is(err, errWaitingApproval):
			if u.Status.Phase == "" {
				u.Status.Phase = v1alpha1.TalosUpgradePhaseWaitingForApproval
				u.Status.Message = policyText(ctx, "authorization", err)
				if pErr := r.persistStatus(ctx, u); pErr != nil {
					return r.statusWriteResult(u, pErr)
				}
			}
			return ctrl.Result{}, nil
		case errors.Is(err, errAwaitingValidation):
			return ctrl.Result{RequeueAfter: validationRetryDelay}, nil
		case errors.Is(err, errRequestCancelled):
			return r.finishReadOnly(ctx, u, v1alpha1.TalosUpgradePhaseCancelled, policyText(ctx, "authorization", err))
		case errors.Is(err, errValidationFailed):
			return r.finishReadOnly(ctx, u, v1alpha1.TalosUpgradePhaseFailed, policyText(ctx, "authorization", err))
		}
		return ctrl.Result{}, err
	}
	return r.reconcileMaintenanceCheck(ctx, u, auth)
}

// reconcileMaintenanceCheck evaluates the maintenance predicates for an
// authorized check and finishes it. It skips mutual exclusion and the fence
// finalizer on purpose: it can run while another operation is active or
// fenced, which is when an observer is most useful.
func (r *Reconciler) reconcileMaintenanceCheck(ctx context.Context, u *v1alpha1.TalosUpgrade, auth *authorizedContext) (ctrl.Result, error) {
	if auth.cfg.Maintenance == nil {
		return r.finishReadOnly(ctx, u, v1alpha1.TalosUpgradePhaseFailed, "grant has no config.maintenance")
	}
	if u.Status.Phase != v1alpha1.TalosUpgradePhaseRunning {
		now := metav1.NewTime(r.now())
		u.Status.Phase = v1alpha1.TalosUpgradePhaseRunning
		u.Status.StartedAt = &now
		u.Status.Message = "authorized; running read-only maintenance check"
		u.Status.Nodes = initialNodeStatuses(u.Spec.Nodes, auth.approvedEndpoints)
		if err := r.persistStatus(ctx, u); err != nil {
			return r.statusWriteResult(u, err)
		}
	}

	opCtx, cleanup := r.registerActive(u.UID, auth.request.UID, ctx)
	defer cleanup()

	st, err := r.evaluateMaintenance(opCtx, u, auth)
	if err != nil {
		return r.finishMaintenanceError(ctx, u, auth, err)
	}

	// Reverify live authorization before publishing successful results so a
	// grant that expired, was released/revoked, or drifted while sources were
	// running never finishes Succeeded.
	if opCtx.Err() != nil {
		return r.finishMaintenanceError(ctx, u, auth, opCtx.Err())
	}
	liveAuth, err := r.verifyLiveAuthorizationWithWait(opCtx, u, auth.expiresAt)
	if err != nil {
		return r.finishMaintenanceError(ctx, u, auth, err)
	}
	if liveAuth.request.UID != auth.request.UID ||
		liveAuth.plan == nil || auth.plan == nil ||
		liveAuth.plan.Digest != auth.plan.Digest ||
		!r.now().Before(liveAuth.expiresAt) {
		return r.finishReadOnly(ctx, u, v1alpha1.TalosUpgradePhaseCancelled,
			fmt.Sprintf("%v: live authorization drifted or expired before publishing maintenance check result", errRequestCancelled))
	}

	// A result whose oldest input aged out while the check ran is history,
	// not current readiness: publish it as expired and fail the check.
	if st.ValidUntil == nil || !r.now().Before(st.ValidUntil.Time) {
		maintenance.Expire(st)
		u.Status.Maintenance = st
		for i := range u.Status.Nodes {
			u.Status.Nodes[i].Phase = v1alpha1.TalosNodePhaseSkipped
			u.Status.Nodes[i].Message = "maintenance check only; no Talos operation was dispatched"
		}
		return r.finishReadOnly(ctx, u, v1alpha1.TalosUpgradePhaseFailed,
			"maintenance check result expired before publication: "+maintenance.Summary(st))
	}

	if r.isCancelled(u.UID, auth.request.UID) {
		return r.finishMaintenanceError(ctx, u, auth, errRequestCancelled)
	}
	return r.publishMaintenanceSuccess(ctx, opCtx, u, st, liveAuth.expiresAt)
}

// publishMaintenanceSuccess writes the Succeeded result with a request bound
// by the earlier of the evidence deadline (validUntil) and the grant expiry,
// and by cancellation. If the write is cut off, the check ends Failed or
// Cancelled with the result marked expired. A cancelled request cannot be
// recalled from the API server, so publication is not atomic with revocation
// of the separate AccessRequest; a Succeeded that did commit stays, because
// terminal phases are never overwritten.
func (r *Reconciler) publishMaintenanceSuccess(ctx, opCtx context.Context, u *v1alpha1.TalosUpgrade, st *v1alpha1.TalosMaintenanceStatus, grantExpiresAt time.Time) (ctrl.Result, error) {
	deadline := grantExpiresAt
	if st.ValidUntil.Time.Before(deadline) {
		deadline = st.ValidUntil.Time
	}
	before := u.DeepCopy()
	published := u.DeepCopy()
	published.Status.Maintenance = st
	markNodesSkipped(published)
	setReadOnlyTerminal(published, v1alpha1.TalosUpgradePhaseSucceeded, maintenance.Summary(st), r.now())

	// Measure the remaining time on the reconciler's clock, then bound the
	// request by it.
	pubCtx, cancel := context.WithTimeout(opCtx, deadline.Sub(r.now()))
	defer cancel()
	err := r.publishStatus(pubCtx, published)
	if err == nil {
		r.clearUpgradeState(published.UID, published.Status.AccessRequestUID)
		return ctrl.Result{}, nil
	}
	if !errors.Is(err, context.DeadlineExceeded) && !errors.Is(err, context.Canceled) && pubCtx.Err() == nil {
		return r.statusWriteResult(published, err)
	}
	expired := st.DeepCopy()
	maintenance.Expire(expired)
	before.Status.Maintenance = expired
	markNodesSkipped(before)
	phase := v1alpha1.TalosUpgradePhaseFailed
	reason := "maintenance check result could not be published before its evidence expired"
	if opCtx.Err() != nil || r.isCancelled(before.UID, before.Status.AccessRequestUID) || !r.now().Before(grantExpiresAt) {
		phase = v1alpha1.TalosUpgradePhaseCancelled
		reason = "maintenance check authorization ended before its result was published"
	}
	return r.finishReadOnly(ctx, before, phase, reason+": "+maintenance.Summary(expired))
}

// publishStatus is the bounded status writer for a successful result. Tests
// replace it to stall at the write boundary.
func (r *Reconciler) publishStatus(ctx context.Context, u *v1alpha1.TalosUpgrade) error {
	if r.publishHook != nil {
		if err := r.publishHook(ctx); err != nil {
			return err
		}
	}
	return r.persistStatusBounded(ctx, u)
}

func markNodesSkipped(u *v1alpha1.TalosUpgrade) {
	for i := range u.Status.Nodes {
		u.Status.Nodes[i].Phase = v1alpha1.TalosNodePhaseSkipped
		u.Status.Nodes[i].Message = "maintenance check only; no Talos operation was dispatched"
	}
}

func (r *Reconciler) finishMaintenanceError(ctx context.Context, u *v1alpha1.TalosUpgrade, auth *authorizedContext, err error) (ctrl.Result, error) {
	err = r.classifyDeadlineErr(u, auth.expiresAt, err)
	phase := v1alpha1.TalosUpgradePhaseFailed
	if errors.Is(err, errRequestCancelled) || r.isCancelled(u.UID, auth.request.UID) || errors.Is(err, context.Canceled) {
		phase = v1alpha1.TalosUpgradePhaseCancelled
	}
	return r.finishReadOnly(ctx, u, phase, failureText(ctx, "maintenance check", "", err))
}

// finishReadOnly records a terminal phase without touching finalizers.
func (r *Reconciler) finishReadOnly(ctx context.Context, u *v1alpha1.TalosUpgrade, phase v1alpha1.TalosUpgradePhase, msg string) (ctrl.Result, error) {
	if u.Status.Phase.IsTerminal() {
		r.clearUpgradeState(u.UID, u.Status.AccessRequestUID)
		return ctrl.Result{}, nil
	}
	setReadOnlyTerminal(u, phase, msg, r.now())
	if err := r.persistStatus(ctx, u); err != nil {
		return r.statusWriteResult(u, err)
	}
	r.clearUpgradeState(u.UID, u.Status.AccessRequestUID)
	return ctrl.Result{}, nil
}

func setReadOnlyTerminal(u *v1alpha1.TalosUpgrade, phase v1alpha1.TalosUpgradePhase, msg string, at time.Time) {
	now := metav1.NewTime(at)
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
	if phase == v1alpha1.TalosUpgradePhaseSucceeded {
		condStatus = metav1.ConditionTrue
	}
	meta.SetStatusCondition(&u.Status.Conditions, metav1.Condition{
		Type:               v1alpha1.ConditionTalosUpgradeComplete,
		Status:             condStatus,
		ObservedGeneration: u.Generation,
		Reason:             string(phase),
		Message:            u.Status.Message,
	})
}

func (r *Reconciler) statusWriteResult(u *v1alpha1.TalosUpgrade, err error) (ctrl.Result, error) {
	switch {
	case errors.Is(err, errAlreadyTerminal), errors.Is(err, errUpgradeReplaced), apierrors.IsNotFound(err):
		r.clearUpgradeState(u.UID, u.Status.AccessRequestUID)
		return ctrl.Result{}, nil
	case errors.Is(err, errStaleStatusWrite):
		return ctrl.Result{RequeueAfter: 100 * time.Millisecond}, nil
	}
	return ctrl.Result{}, err
}

// evaluateMaintenance builds the read-only sources and evaluates every
// predicate. Errors returned here mean the check could not run or was
// cancelled/expired; transient source failures inside the check become Unknown
// gate results instead.
func (r *Reconciler) evaluateMaintenance(ctx context.Context, u *v1alpha1.TalosUpgrade, auth *authorizedContext) (*v1alpha1.TalosMaintenanceStatus, error) {
	return r.evaluateMaintenanceWith(ctx, u, auth, nil)
}

// evaluateMaintenanceWith is evaluateMaintenance with a hook that adjusts the
// target, such as a NodeMaintenance run's OS image pair.
func (r *Reconciler) evaluateMaintenanceWith(ctx context.Context, u *v1alpha1.TalosUpgrade, auth *authorizedContext, adjust func(*maintenance.Target)) (*v1alpha1.TalosMaintenanceStatus, error) {
	if len(u.Spec.Nodes) != 1 {
		return nil, fmt.Errorf("%w: maintenance check requires exactly one node", errValidationFailed)
	}
	node := u.Spec.Nodes[0]
	endpoint, err := resolvePinnedNodeEndpoint(u, 0, auth, node)
	if err != nil {
		return nil, err
	}
	if auth.plan == nil {
		return nil, fmt.Errorf("%w: maintenance check is missing approved plan", errRequestCancelled)
	}
	etcd := auth.cfg.EffectiveEtcdEndpoints()
	if !maps.Equal(auth.plan.EtcdMemberEndpoints, etcd) {
		return nil, fmt.Errorf("%w: effective etcd member endpoints drifted from the approved plan", errRequestCancelled)
	}
	approvedEtcd := make(map[string]string, len(auth.plan.EtcdMemberEndpoints))
	for name, ep := range auth.plan.EtcdMemberEndpoints {
		if !slices.Contains(auth.etcdEndpoints, ep) {
			return nil, fmt.Errorf("%w: etcd endpoint %s for %s is not in the approved plan", errRequestCancelled, ep, name)
		}
		approvedEtcd[name] = ep
	}

	opCtx, cancel, err := r.grantDeadlineContext(ctx, auth.expiresAt)
	if err != nil {
		return nil, err
	}
	defer cancel()
	opCtx, cancelCheck := context.WithTimeout(opCtx, maintenanceCheckTimeout)
	defer cancelCheck()

	// Node-local RPCs use a direct target-only os:reader client, and etcd RPCs
	// use a separate etcd-only os:reader client so worker endpoints never
	// receive forwarded etcd RPCs.
	targetCN := r.commonName(u, auth.request.UID, "maintenance-check")
	targetReader, targetCleanup, err := r.talosClients(opCtx).ForRole(opCtx, talos.RoleReader, targetCN, auth.expiresAt,
		[]string{endpoint}, auth.cfg.ServerCAPEM())
	if err != nil {
		return nil, fmt.Errorf("maintenance check client: %w", err)
	}
	defer targetCleanup()

	var etcdReader Client
	if len(auth.etcdEndpoints) > 0 {
		etcdCN := r.commonName(u, auth.request.UID, "maintenance-check-etcd")
		var etcdCleanup func()
		etcdReader, etcdCleanup, err = r.talosClients(opCtx).ForRole(opCtx, talos.RoleReader, etcdCN, auth.expiresAt,
			auth.etcdEndpoints, auth.cfg.ServerCAPEM())
		if err != nil {
			return nil, fmt.Errorf("maintenance check etcd client: %w", err)
		}
		defer etcdCleanup()
	}

	src, err := r.maintenanceSources(*auth.cfg.Maintenance, targetReader, etcdReader)
	if err != nil {
		return nil, err
	}
	target := maintenance.Target{
		Name:          node,
		Endpoint:      endpoint,
		IP:            talos.EndpointHost(endpoint),
		EtcdEndpoints: approvedEtcd,
	}
	if adjust != nil {
		adjust(&target)
	}
	return maintenance.Evaluate(opCtx, *auth.cfg.Maintenance, src, target)
}

func (r *Reconciler) maintenanceSources(cfg maintenance.Config, targetReader, etcdReader Client) (maintenance.Sources, error) {
	src := maintenance.Sources{
		Kube:       r.reader(),
		Talos:      talosObserver{targetCli: targetReader, etcdCli: etcdReader},
		Prom:       r.PromQuerier,
		Logs:       r.LogProber,
		CephStatus: r.CephStatus,
		Now:        r.now,
	}
	if r.ProviderPod != nil {
		id := *r.ProviderPod
		src.ProviderPod = &id
	}
	needClientset := (src.Prom == nil && cfg.Prometheus != nil) || src.Logs == nil
	if needClientset {
		kc := r.kubeConfig()
		if kc == nil {
			return src, errors.New("maintenance check needs a Kubernetes client configuration")
		}
		cs, err := kubernetes.NewForConfig(kc)
		if err != nil {
			return src, fmt.Errorf("maintenance check Kubernetes client: %w", err)
		}
		if src.Prom == nil && cfg.Prometheus != nil {
			src.Prom = &maintenance.ProxyPromQuerier{
				REST:      cs.CoreV1().RESTClient(),
				Namespace: cfg.Prometheus.Namespace,
				Service:   cfg.Prometheus.Service,
			}
		}
		if src.Logs == nil {
			src.Logs = &maintenance.ClientsetLogProber{Clientset: cs}
		}
	}
	return src, nil
}

// talosObserver adapts the os:reader Talos clients to maintenance.TalosObserver.
type talosObserver struct {
	targetCli Client
	etcdCli   Client
}

func (o talosObserver) Etcd(ctx context.Context, endpoints []string) (maintenance.EtcdObservation, error) {
	if o.etcdCli == nil {
		return maintenance.EtcdObservation{}, errors.New("no etcd reader client configured")
	}
	h, err := o.etcdCli.EtcdHealth(ctx, endpoints)
	if err != nil {
		return maintenance.EtcdObservation{}, err
	}
	obs := maintenance.EtcdObservation{
		LeaderID: h.AgreedLeader,
		Errors:   slices.Clone(h.Errors),
	}
	ids := make([]uint64, 0, len(h.VoterHostnamesByID))
	for id := range h.VoterHostnamesByID {
		ids = append(ids, id)
	}
	slices.Sort(ids)
	for _, id := range ids {
		obs.Roster = append(obs.Roster, maintenance.EtcdMember{
			ID:       id,
			Hostname: h.VoterHostnamesByID[id],
		})
	}
	for _, ep := range endpoints {
		memberID := h.EndpointMemberID[ep]
		epObs := maintenance.EtcdEndpointObservation{
			Endpoint:     ep,
			MemberID:     memberID,
			LeaderID:     h.EndpointLeaderID[ep],
			MemberListOK: h.MemberListSucceeded[ep],
			MemberError:  h.MemberListErrors[ep],
			StatusOK:     memberID != 0 && h.StatusErrors[ep] == "",
			StatusError:  h.StatusErrors[ep],
		}
		obs.Endpoints = append(obs.Endpoints, epObs)
	}
	return obs, nil
}

func (o talosObserver) EtcdAlarms(ctx context.Context, endpoints []string) ([]string, error) {
	if o.etcdCli == nil {
		return nil, errors.New("no etcd reader client configured")
	}
	return o.etcdCli.EtcdAlarms(ctx, endpoints)
}

func (o talosObserver) NodeVersion(ctx context.Context, endpoint string) (string, error) {
	return o.targetCli.NodeVersion(ctx, endpoint)
}

func (o talosObserver) ServicesHealthy(ctx context.Context, endpoint string) error {
	return o.targetCli.ServicesHealthy(ctx, endpoint)
}
