package upgrade

import (
	"context"
	"errors"
	"fmt"
	"io"
	"sync"
	"time"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/handler"
	"sigs.k8s.io/controller-runtime/pkg/log"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"

	"github.com/axolotlcloud/jita/api/v1alpha1"
	"github.com/axolotlcloud/jita/pkg/provider/talos"
)

const (
	defaultPollInterval    = 5 * time.Second
	defaultNodeWaitTimeout = 10 * time.Minute
	statusPersistTimeout   = 10 * time.Second
)

var (
	errWaitingApproval  = errors.New("waiting for AccessRequest approval")
	errRequestCancelled = errors.New("AccessRequest authorization ended")
	errValidationFailed = errors.New("TalosUpgrade failed live authorization validation")
)

type authorizedContext struct {
	request   *v1alpha1.AccessRequest
	cfg       talos.GrantConfig
	expiresAt time.Time
	endpoints []string
}

// Reconciler executes approved TalosUpgrade resources in-cluster using
// short-lived, least-privilege ephemeral certificates and hardcoded guardrails.
type Reconciler struct {
	client.Client
	APIReader        client.Reader
	UpgradeNamespace string
	EtcdSnapshotDir  string
	ClientFactory    ClientFactory
	Clock            func() time.Time
	PollInterval     time.Duration
	NodeWaitTimeout  time.Duration
	// CheckK8sNodes controls whether Kubernetes Node Ready checks run during
	// pre-flight and post-node health gates. Defaults to true when nil.
	CheckK8sNodes *bool

	mu        sync.Mutex
	active    map[types.UID]context.CancelFunc
	cancelled map[types.UID]struct{}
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

// Cancel marks a TalosUpgrade UID as cancelled and aborts any in-flight Talos
// RPCs for that upgrade immediately.
func (r *Reconciler) Cancel(uid types.UID) {
	if uid == "" {
		return
	}
	r.mu.Lock()
	if r.cancelled == nil {
		r.cancelled = make(map[types.UID]struct{})
	}
	r.cancelled[uid] = struct{}{}
	cancel := r.active[uid]
	r.mu.Unlock()
	if cancel != nil {
		cancel()
	}
}

func (r *Reconciler) isCancelled(uid types.UID) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	_, ok := r.cancelled[uid]
	return ok
}

func (r *Reconciler) registerActive(uid types.UID, parent context.Context) (context.Context, func()) {
	opCtx, cancel := context.WithCancel(parent)
	r.mu.Lock()
	if r.active == nil {
		r.active = make(map[types.UID]context.CancelFunc)
	}
	alreadyCancelled := false
	if _, ok := r.cancelled[uid]; ok {
		alreadyCancelled = true
	} else {
		r.active[uid] = cancel
	}
	r.mu.Unlock()
	if alreadyCancelled {
		cancel()
	}
	cleanup := func() {
		cancel()
		r.mu.Lock()
		delete(r.active, uid)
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
		if ns, name, ok := talos.ParseControllerGrantRef(ar.Status.GrantRef); ok {
			return []reconcile.Request{{NamespacedName: types.NamespacedName{Namespace: ns, Name: name}}}
		}
	}
	if ar.Spec.Target != "" {
		return []reconcile.Request{{NamespacedName: types.NamespacedName{Namespace: ar.Namespace, Name: ar.Spec.Target}}}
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

	if u.Status.Phase.IsTerminal() {
		return ctrl.Result{}, nil
	}

	auth, err := r.verifyLiveAuthorization(ctx, &u)
	if err != nil {
		switch {
		case errors.Is(err, errWaitingApproval):
			if u.Status.Phase == "" {
				u.Status.Phase = v1alpha1.TalosUpgradePhaseWaitingForApproval
				u.Status.Message = err.Error()
				if pErr := r.persistStatus(ctx, &u); pErr != nil {
					return ctrl.Result{}, pErr
				}
			}
			return ctrl.Result{}, nil
		case errors.Is(err, errRequestCancelled):
			logger.Info("cancelling TalosUpgrade", "reason", err.Error())
			return ctrl.Result{}, r.finishTerminal(ctx, &u, v1alpha1.TalosUpgradePhaseCancelled, err.Error())
		case errors.Is(err, errValidationFailed):
			logger.Info("failing TalosUpgrade authorization", "reason", err.Error())
			return ctrl.Result{}, r.finishTerminal(ctx, &u, v1alpha1.TalosUpgradePhaseFailed, err.Error())
		default:
			return ctrl.Result{}, err
		}
	}

	// Transition Authorized -> Running and persist initial node plan before
	// making any Talos API call.
	if u.Status.Phase != v1alpha1.TalosUpgradePhaseRunning {
		now := metav1.NewTime(r.now())
		u.Status.Phase = v1alpha1.TalosUpgradePhaseRunning
		u.Status.StartedAt = &now
		u.Status.Message = "authorized; starting operation"
		u.Status.Nodes = initialNodeStatuses(u.Spec.Nodes, auth.cfg.Endpoints)
		if err := r.persistStatus(ctx, &u); err != nil {
			return ctrl.Result{}, err
		}
	} else if len(u.Spec.Nodes) > 0 && len(u.Status.Nodes) != len(u.Spec.Nodes) {
		u.Status.Nodes = initialNodeStatuses(u.Spec.Nodes, auth.cfg.Endpoints)
		if err := r.persistStatus(ctx, &u); err != nil {
			return ctrl.Result{}, err
		}
	}

	if r.ClientFactory == nil {
		return ctrl.Result{}, r.finishTerminal(ctx, &u, v1alpha1.TalosUpgradePhaseFailed, "Talos client factory is not configured")
	}

	opCtx, cleanup := r.registerActive(u.UID, ctx)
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
	default:
		execErr = fmt.Errorf("%w: unsupported operation %q", errValidationFailed, u.Spec.Operation)
	}

	if execErr != nil {
		if errors.Is(execErr, errRequestCancelled) || r.isCancelled(u.UID) || errors.Is(execErr, context.Canceled) {
			return ctrl.Result{}, r.finishTerminal(ctx, &u, v1alpha1.TalosUpgradePhaseCancelled, execErr.Error())
		}
		return ctrl.Result{}, r.finishTerminal(ctx, &u, v1alpha1.TalosUpgradePhaseFailed, execErr.Error())
	}

	return ctrl.Result{}, r.finishTerminal(ctx, &u, v1alpha1.TalosUpgradePhaseSucceeded, u.Status.Message)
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

// verifyLiveAuthorization performs uncached live reads of both the bound
// AccessRequest and the singleton AccessCatalog ("default"), verifying phase,
// expiry, requester + requesterUID, 1-to-1 grantRef binding, anti-swap
// creation order, live catalog grant config (catching any post-approval
// narrowing or removal), and operation guardrails.
func (r *Reconciler) verifyLiveAuthorization(ctx context.Context, u *v1alpha1.TalosUpgrade) (*authorizedContext, error) {
	if r.isCancelled(u.UID) {
		return nil, fmt.Errorf("%w: cancelled on revocation", errRequestCancelled)
	}
	if u.Status.AccessRequestName == "" || u.Status.AccessRequestUID == "" {
		return nil, errWaitingApproval
	}

	var ar v1alpha1.AccessRequest
	arKey := types.NamespacedName{Namespace: u.Namespace, Name: u.Status.AccessRequestName}
	if err := r.reader().Get(ctx, arKey, &ar); err != nil {
		if apierrors.IsNotFound(err) {
			return nil, fmt.Errorf("%w: AccessRequest %s not found", errRequestCancelled, arKey)
		}
		return nil, fmt.Errorf("read AccessRequest %s: %w", arKey, err)
	}

	if !ar.DeletionTimestamp.IsZero() {
		return nil, fmt.Errorf("%w: AccessRequest %s is being deleted", errRequestCancelled, arKey)
	}

	if ar.UID != u.Status.AccessRequestUID {
		return nil, fmt.Errorf("%w: AccessRequest UID changed from %s to %s", errRequestCancelled, u.Status.AccessRequestUID, ar.UID)
	}

	switch ar.Status.Phase {
	case "", v1alpha1.PhasePending, v1alpha1.PhaseApproved:
		// talos.Provider.Grant authorizes the TalosUpgrade right before
		// AccessRequestReconciler commits PhaseGranted; wait for PhaseGranted
		// unless execution already began.
		if u.Status.Phase == v1alpha1.TalosUpgradePhaseRunning {
			return nil, fmt.Errorf("%w: AccessRequest %s is no longer Granted (%s)", errRequestCancelled, arKey, ar.Status.Phase)
		}
		return nil, errWaitingApproval
	case v1alpha1.PhaseGranted:
		// continue verification
	case v1alpha1.PhaseDenied, v1alpha1.PhaseExpired, v1alpha1.PhaseRevoked, v1alpha1.PhaseReleased:
		return nil, fmt.Errorf("%w: AccessRequest %s is %s", errRequestCancelled, arKey, ar.Status.Phase)
	default:
		return nil, fmt.Errorf("%w: unexpected AccessRequest phase %q", errRequestCancelled, ar.Status.Phase)
	}

	if ar.Spec.Released {
		return nil, fmt.Errorf("%w: AccessRequest %s was released", errRequestCancelled, arKey)
	}
	if ar.Status.ExpiresAt == nil || !r.now().Before(ar.Status.ExpiresAt.Time) {
		return nil, fmt.Errorf("%w: AccessRequest %s has expired", errRequestCancelled, arKey)
	}
	if ar.Status.Provider != talos.ProviderName {
		return nil, fmt.Errorf("%w: AccessRequest %s provider is %q, expected %q", errValidationFailed, arKey, ar.Status.Provider, talos.ProviderName)
	}
	expectedRef := talos.ControllerGrantRef(u.Namespace, u.Name)
	if ar.Status.GrantRef != expectedRef || ar.Spec.Target != u.Name {
		return nil, fmt.Errorf("%w: AccessRequest %s is not bound to TalosUpgrade %s", errValidationFailed, arKey, expectedRef)
	}
	if u.Status.Grant != "" && ar.Spec.Grant != u.Status.Grant {
		return nil, fmt.Errorf("%w: AccessRequest grant %q does not match bound grant %q", errValidationFailed, ar.Spec.Grant, u.Status.Grant)
	}

	// Uncached live AccessCatalog read ensures any grant removal or narrowing
	// takes effect immediately before the next operation step.
	var catalog v1alpha1.AccessCatalog
	catKey := types.NamespacedName{Name: v1alpha1.DefaultAccessCatalogName}
	if err := r.reader().Get(ctx, catKey, &catalog); err != nil {
		if apierrors.IsNotFound(err) {
			return nil, fmt.Errorf("%w: AccessCatalog %q not found", errRequestCancelled, catKey.Name)
		}
		return nil, fmt.Errorf("read AccessCatalog %q: %w", catKey.Name, err)
	}
	if !catalog.DeletionTimestamp.IsZero() {
		return nil, fmt.Errorf("%w: AccessCatalog %q is being deleted", errRequestCancelled, catKey.Name)
	}

	var liveGrant *v1alpha1.CatalogGrant
	for i := range catalog.Spec.Grants {
		if catalog.Spec.Grants[i].Name == ar.Spec.Grant {
			liveGrant = &catalog.Spec.Grants[i]
			break
		}
	}
	if liveGrant == nil {
		return nil, fmt.Errorf("%w: grant %q removed from AccessCatalog", errRequestCancelled, ar.Spec.Grant)
	}
	if liveGrant.Provider != talos.ProviderName {
		return nil, fmt.Errorf("%w: grant %q provider changed to %q", errRequestCancelled, liveGrant.Name, liveGrant.Provider)
	}

	cfg, err := talos.ParseConfig(*liveGrant)
	if err != nil {
		return nil, fmt.Errorf("%w: invalid live grant config: %w", errValidationFailed, err)
	}
	if cfg.EffectiveMode() != talos.ModeController {
		return nil, fmt.Errorf("%w: grant %q has mode %q, expected %q", errValidationFailed, liveGrant.Name, cfg.EffectiveMode(), talos.ModeController)
	}
	if err := talos.ValidateUpgradeBinding(u, &ar, cfg, r.EtcdSnapshotDir); err != nil {
		return nil, fmt.Errorf("%w: %w", errValidationFailed, err)
	}

	// Verify the requester ServiceAccount still exists with the exact same UID
	// so a deleted-and-recreated ServiceAccount cannot inherit an approval.
	var sa corev1.ServiceAccount
	saKey := types.NamespacedName{Namespace: ar.Spec.Requester.Namespace, Name: ar.Spec.Requester.Name}
	if err := r.reader().Get(ctx, saKey, &sa); err != nil {
		if apierrors.IsNotFound(err) {
			return nil, fmt.Errorf("%w: requester ServiceAccount %s not found", errRequestCancelled, saKey)
		}
		return nil, fmt.Errorf("read requester ServiceAccount %s: %w", saKey, err)
	}
	if !sa.DeletionTimestamp.IsZero() {
		return nil, fmt.Errorf("%w: requester ServiceAccount %s is being deleted", errRequestCancelled, saKey)
	}
	if string(sa.UID) != ar.Spec.RequesterUID {
		return nil, fmt.Errorf("%w: requester ServiceAccount %s UID changed", errRequestCancelled, saKey)
	}

	allEndpoints := make([]string, 0, len(cfg.Endpoints))
	for _, name := range talos.SortedEndpointNames(cfg.Endpoints) {
		allEndpoints = append(allEndpoints, cfg.Endpoints[name])
	}

	return &authorizedContext{
		request:   &ar,
		cfg:       cfg,
		expiresAt: ar.Status.ExpiresAt.Time,
		endpoints: allEndpoints,
	}, nil
}

func (r *Reconciler) executeUpgradeOS(ctx context.Context, u *v1alpha1.TalosUpgrade, auth *authorizedContext) error {
	if u.Spec.UpgradeOS == nil {
		return fmt.Errorf("%w: upgradeOS spec is missing", errValidationFailed)
	}
	targetVer, err := talos.ExtractImageVersion(u.Spec.UpgradeOS.Image)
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

		// Re-verify live authorization before every node.
		liveAuth, err := r.verifyLiveAuthorization(ctx, u)
		if err != nil {
			return err
		}
		endpoint := liveAuth.cfg.Endpoints[nodeName]
		u.Status.CurrentNode = nodeName
		u.Status.Nodes[i].Endpoint = endpoint
		u.Status.Nodes[i].Phase = v1alpha1.TalosNodePhasePreFlight
		u.Status.Nodes[i].Message = "running pre-flight health checks"
		if err := r.persistStatus(ctx, u); err != nil {
			return err
		}

		if err := r.checkClusterHealth(ctx, u, liveAuth); err != nil {
			r.setPreFlightCondition(u, false, err.Error())
			u.Status.Nodes[i].Phase = v1alpha1.TalosNodePhaseFailed
			u.Status.Nodes[i].Message = err.Error()
			_ = r.persistStatus(ctx, u)
			return err
		}

		// Query current version using os:reader only.
		currentRaw, err := r.readNodeVersion(ctx, u, liveAuth, endpoint)
		if err != nil {
			r.setPreFlightCondition(u, false, err.Error())
			u.Status.Nodes[i].Phase = v1alpha1.TalosNodePhaseFailed
			u.Status.Nodes[i].Message = err.Error()
			_ = r.persistStatus(ctx, u)
			return err
		}
		currentVer, err := talos.ParseSemver(currentRaw)
		if err != nil {
			r.setPreFlightCondition(u, false, err.Error())
			u.Status.Nodes[i].Phase = v1alpha1.TalosNodePhaseFailed
			u.Status.Nodes[i].Message = fmt.Sprintf("parse current version %q: %v", currentRaw, err)
			_ = r.persistStatus(ctx, u)
			return err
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
			_ = r.persistStatus(ctx, u)
			return err
		}
		r.setPreFlightCondition(u, true, fmt.Sprintf("pre-flight healthy on %s (%s -> %s)", nodeName, currentVer, targetVer))

		if currentVer.Compare(targetVer) == 0 {
			done := metav1.NewTime(r.now())
			u.Status.Nodes[i].Phase = v1alpha1.TalosNodePhaseSucceeded
			u.Status.Nodes[i].CompletedAt = &done
			u.Status.Nodes[i].Message = "already at target version"
			if err := r.persistStatus(ctx, u); err != nil {
				return err
			}
			continue
		}

		now := metav1.NewTime(r.now())
		u.Status.Nodes[i].Phase = v1alpha1.TalosNodePhaseUpgrading
		u.Status.Nodes[i].StartedAt = &now
		u.Status.Nodes[i].Message = fmt.Sprintf("upgrading %s -> %s", currentVer, targetVer)
		u.Status.Message = fmt.Sprintf("upgrading node %s (%d/%d)", nodeName, i+1, len(u.Spec.Nodes))
		if err := r.persistStatus(ctx, u); err != nil {
			return err
		}

		// Re-verify live authorization right before minting os:admin.
		liveAuth, err = r.verifyLiveAuthorization(ctx, u)
		if err != nil {
			return err
		}

		if err := r.callUpgradeOS(ctx, u, liveAuth, endpoint, u.Spec.UpgradeOS.Image, rebootMode); err != nil {
			u.Status.Nodes[i].Phase = v1alpha1.TalosNodePhaseFailed
			u.Status.Nodes[i].Message = err.Error()
			_ = r.persistStatus(ctx, u)
			return err
		}

		u.Status.Nodes[i].Phase = v1alpha1.TalosNodePhaseWaitingForReady
		u.Status.Nodes[i].Message = "waiting for node version, services, and cluster health"
		if err := r.persistStatus(ctx, u); err != nil {
			return err
		}

		if err := r.waitForNodeHealthy(ctx, u, nodeName, endpoint, &targetVer); err != nil {
			if errors.Is(err, errRequestCancelled) || r.isCancelled(u.UID) || errors.Is(err, context.Canceled) {
				return err
			}
			u.Status.Nodes[i].Phase = v1alpha1.TalosNodePhaseFailed
			u.Status.Nodes[i].Message = err.Error()
			_ = r.persistStatus(ctx, u)
			return err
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

		liveAuth, err := r.verifyLiveAuthorization(ctx, u)
		if err != nil {
			return err
		}
		endpoint := liveAuth.cfg.Endpoints[nodeName]
		u.Status.CurrentNode = nodeName
		u.Status.Nodes[i].Endpoint = endpoint
		u.Status.Nodes[i].Phase = v1alpha1.TalosNodePhasePreFlight
		u.Status.Nodes[i].Message = "running pre-flight health checks"
		if err := r.persistStatus(ctx, u); err != nil {
			return err
		}

		if err := r.checkClusterHealth(ctx, u, liveAuth); err != nil {
			r.setPreFlightCondition(u, false, err.Error())
			u.Status.Nodes[i].Phase = v1alpha1.TalosNodePhaseFailed
			u.Status.Nodes[i].Message = err.Error()
			_ = r.persistStatus(ctx, u)
			return err
		}
		r.setPreFlightCondition(u, true, fmt.Sprintf("pre-flight healthy before rebooting %s", nodeName))

		now := metav1.NewTime(r.now())
		u.Status.Nodes[i].Phase = v1alpha1.TalosNodePhaseRebooting
		u.Status.Nodes[i].StartedAt = &now
		u.Status.Nodes[i].Message = fmt.Sprintf("rebooting (%s)", mode)
		u.Status.Message = fmt.Sprintf("rebooting node %s (%d/%d)", nodeName, i+1, len(u.Spec.Nodes))
		if err := r.persistStatus(ctx, u); err != nil {
			return err
		}

		liveAuth, err = r.verifyLiveAuthorization(ctx, u)
		if err != nil {
			return err
		}

		if err := r.callReboot(ctx, u, liveAuth, endpoint, mode); err != nil {
			u.Status.Nodes[i].Phase = v1alpha1.TalosNodePhaseFailed
			u.Status.Nodes[i].Message = err.Error()
			_ = r.persistStatus(ctx, u)
			return err
		}

		u.Status.Nodes[i].Phase = v1alpha1.TalosNodePhaseWaitingForReady
		u.Status.Nodes[i].Message = "waiting for node services and cluster health"
		if err := r.persistStatus(ctx, u); err != nil {
			return err
		}

		if err := r.waitForNodeHealthy(ctx, u, nodeName, endpoint, nil); err != nil {
			if errors.Is(err, errRequestCancelled) || r.isCancelled(u.UID) || errors.Is(err, context.Canceled) {
				return err
			}
			u.Status.Nodes[i].Phase = v1alpha1.TalosNodePhaseFailed
			u.Status.Nodes[i].Message = err.Error()
			_ = r.persistStatus(ctx, u)
			return err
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
	liveAuth, err := r.verifyLiveAuthorization(ctx, u)
	if err != nil {
		return err
	}

	if err := r.checkClusterHealth(ctx, u, liveAuth); err != nil {
		r.setPreFlightCondition(u, false, err.Error())
		_ = r.persistStatus(ctx, u)
		return err
	}
	r.setPreFlightCondition(u, true, "cluster pre-flight healthy")

	targetVer, err := talos.ParseSemver(u.Spec.UpgradeK8s.ToVersion)
	if err != nil {
		return fmt.Errorf("%w: %w", errValidationFailed, err)
	}
	u.Status.TargetVersion = targetVer.String()

	var nodeName string
	if len(u.Spec.Nodes) > 0 {
		nodeName = u.Spec.Nodes[0]
	} else {
		sorted := talos.SortedEndpointNames(liveAuth.cfg.Endpoints)
		nodeName = sorted[0]
	}
	endpoint := liveAuth.cfg.Endpoints[nodeName]
	u.Status.CurrentNode = nodeName
	u.Status.Message = fmt.Sprintf("upgrading Kubernetes to %s", targetVer)
	if len(u.Status.Nodes) == 0 {
		u.Status.Nodes = []v1alpha1.TalosUpgradeNodeStatus{{
			Name:     nodeName,
			Endpoint: endpoint,
		}}
	}
	now := metav1.NewTime(r.now())
	u.Status.Nodes[0].Phase = v1alpha1.TalosNodePhaseUpgrading
	u.Status.Nodes[0].ToVersion = targetVer.String()
	u.Status.Nodes[0].StartedAt = &now
	u.Status.Nodes[0].Message = u.Status.Message
	if err := r.persistStatus(ctx, u); err != nil {
		return err
	}

	liveAuth, err = r.verifyLiveAuthorization(ctx, u)
	if err != nil {
		return err
	}

	fromVer, summary, err := r.callUpgradeK8s(
		ctx,
		u,
		liveAuth,
		endpoint,
		targetVer.String(),
		u.Spec.UpgradeK8s.DryRun,
		liveAuth.cfg.EffectiveMaxMinorStep(),
		liveAuth.cfg.EffectiveMaxVersion(),
	)
	if err != nil {
		u.Status.CurrentVersion = fromVer
		u.Status.Nodes[0].Phase = v1alpha1.TalosNodePhaseFailed
		u.Status.Nodes[0].FromVersion = fromVer
		u.Status.Nodes[0].Message = err.Error()
		_ = r.persistStatus(ctx, u)
		return err
	}

	if !u.Spec.UpgradeK8s.DryRun {
		u.Status.Nodes[0].Phase = v1alpha1.TalosNodePhaseHealthCheck
		u.Status.Nodes[0].Message = "verifying post-upgrade cluster health"
		if err := r.persistStatus(ctx, u); err != nil {
			return err
		}
		if err := r.checkClusterHealth(ctx, u, liveAuth); err != nil {
			u.Status.Nodes[0].Phase = v1alpha1.TalosNodePhaseFailed
			u.Status.Nodes[0].Message = err.Error()
			_ = r.persistStatus(ctx, u)
			return err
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
	return r.persistStatus(ctx, u)
}

func (r *Reconciler) executeEtcdSnapshot(ctx context.Context, u *v1alpha1.TalosUpgrade, _ *authorizedContext) error {
	if r.EtcdSnapshotDir == "" {
		return errors.New("etcd snapshots are disabled: --talos-etcd-snapshot-dir is not configured")
	}

	liveAuth, err := r.verifyLiveAuthorization(ctx, u)
	if err != nil {
		return err
	}

	nodeName := u.Spec.Nodes[0]
	endpoint := liveAuth.cfg.Endpoints[nodeName]

	now := metav1.NewTime(r.now())
	u.Status.CurrentNode = nodeName
	u.Status.Nodes[0].Endpoint = endpoint
	u.Status.Nodes[0].Phase = v1alpha1.TalosNodePhaseSnapshotting
	u.Status.Nodes[0].StartedAt = &now
	u.Status.Nodes[0].Message = "taking etcd snapshot"
	u.Status.Message = fmt.Sprintf("taking etcd snapshot from %s", nodeName)
	if err := r.persistStatus(ctx, u); err != nil {
		return err
	}

	liveAuth, err = r.verifyLiveAuthorization(ctx, u)
	if err != nil {
		return err
	}

	maxBytes := liveAuth.cfg.EffectiveMaxSnapshotBytes()
	cn := r.commonName(u, liveAuth.request.UID, "etcd-snapshot")
	cli, cleanup, err := r.ClientFactory.ForRole(ctx, talos.RoleEtcdBackup, cn, liveAuth.expiresAt, []string{endpoint}, liveAuth.cfg.ServerCAPEM())
	if err != nil {
		u.Status.Nodes[0].Phase = v1alpha1.TalosNodePhaseFailed
		u.Status.Nodes[0].Message = err.Error()
		_ = r.persistStatus(ctx, u)
		return err
	}
	defer cleanup()

	res, err := WriteEtcdSnapshot(r.EtcdSnapshotDir, nodeName, liveAuth.request.UID, r.now(), maxBytes, func(dst io.Writer) (int64, error) {
		return cli.EtcdSnapshot(ctx, endpoint, dst, maxBytes)
	})
	if err != nil {
		u.Status.Nodes[0].Phase = v1alpha1.TalosNodePhaseFailed
		u.Status.Nodes[0].Message = err.Error()
		_ = r.persistStatus(ctx, u)
		return err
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
	return r.persistStatus(ctx, u)
}

func (r *Reconciler) commonName(u *v1alpha1.TalosUpgrade, reqUID types.UID, action string) string {
	return fmt.Sprintf("jita-controller:%s:%s:%s", action, u.Name, reqUID)
}

func (r *Reconciler) readNodeVersion(ctx context.Context, u *v1alpha1.TalosUpgrade, auth *authorizedContext, endpoint string) (string, error) {
	cn := r.commonName(u, auth.request.UID, "reader")
	cli, cleanup, err := r.ClientFactory.ForRole(ctx, talos.RoleReader, cn, auth.expiresAt, []string{endpoint}, auth.cfg.ServerCAPEM())
	if err != nil {
		return "", err
	}
	defer cleanup()
	return cli.NodeVersion(ctx, endpoint)
}

func (r *Reconciler) callUpgradeOS(ctx context.Context, u *v1alpha1.TalosUpgrade, auth *authorizedContext, endpoint, image string, mode v1alpha1.TalosRebootMode) error {
	cn := r.commonName(u, auth.request.UID, "upgrade-os")
	cli, cleanup, err := r.ClientFactory.ForRole(ctx, talos.RoleAdmin, cn, auth.expiresAt, []string{endpoint}, auth.cfg.ServerCAPEM())
	if err != nil {
		return err
	}
	defer cleanup()
	return cli.UpgradeOS(ctx, endpoint, image, mode)
}

func (r *Reconciler) callUpgradeK8s(
	ctx context.Context,
	u *v1alpha1.TalosUpgrade,
	auth *authorizedContext,
	endpoint string,
	toVersion string,
	dryRun bool,
	maxMinorStep int,
	maxVersion *talos.Semver,
) (string, string, error) {
	cn := r.commonName(u, auth.request.UID, "upgrade-k8s")
	cli, cleanup, err := r.ClientFactory.ForRole(ctx, talos.RoleAdmin, cn, auth.expiresAt, auth.endpoints, auth.cfg.ServerCAPEM())
	if err != nil {
		return "", "", err
	}
	defer cleanup()
	return cli.UpgradeK8s(ctx, endpoint, toVersion, dryRun, maxMinorStep, maxVersion)
}

func (r *Reconciler) callReboot(ctx context.Context, u *v1alpha1.TalosUpgrade, auth *authorizedContext, endpoint string, mode v1alpha1.TalosRebootMode) error {
	cn := r.commonName(u, auth.request.UID, "reboot")
	cli, cleanup, err := r.ClientFactory.ForRole(ctx, talos.RoleOperator, cn, auth.expiresAt, []string{endpoint}, auth.cfg.ServerCAPEM())
	if err != nil {
		return err
	}
	defer cleanup()
	return cli.Reboot(ctx, endpoint, mode)
}

func (r *Reconciler) checkClusterHealth(ctx context.Context, u *v1alpha1.TalosUpgrade, auth *authorizedContext) error {
	cn := r.commonName(u, auth.request.UID, "health")
	cli, cleanup, err := r.ClientFactory.ForRole(ctx, talos.RoleReader, cn, auth.expiresAt, auth.endpoints, auth.cfg.ServerCAPEM())
	if err != nil {
		return fmt.Errorf("health check client: %w", err)
	}
	defer cleanup()

	etcd, err := cli.EtcdHealth(ctx, auth.endpoints)
	if err != nil {
		return fmt.Errorf("etcd health check failed: %w", err)
	}
	if etcd.Members <= 0 {
		return errors.New("etcd health check failed: 0 members reported")
	}
	if auth.cfg.EffectiveRequireFullQuorum() {
		if etcd.HealthyMembers < etcd.Members {
			return fmt.Errorf("etcd quorum degraded: %d/%d members healthy", etcd.HealthyMembers, etcd.Members)
		}
	} else if etcd.HealthyMembers <= etcd.Members/2 {
		return fmt.Errorf("etcd quorum lost: %d/%d members healthy", etcd.HealthyMembers, etcd.Members)
	}

	if r.checkK8sNodes() {
		if err := r.checkK8sNodesReady(ctx); err != nil {
			return err
		}
	}
	return nil
}

func (r *Reconciler) checkK8sNodesReady(ctx context.Context) error {
	var nodes corev1.NodeList
	if err := r.reader().List(ctx, &nodes); err != nil {
		return fmt.Errorf("list Kubernetes nodes for health check: %w", err)
	}
	for i := range nodes.Items {
		if !isNodeReady(&nodes.Items[i]) {
			return fmt.Errorf("kubernetes node %q is not Ready", nodes.Items[i].Name)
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
	nodeName string,
	endpoint string,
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

		lastErr = r.checkNodePostOp(ctx, u, liveAuth, endpoint, expectedVersion)
		if lastErr == nil {
			return nil
		}

		if !r.now().Before(deadline) {
			return fmt.Errorf("timed out waiting for node %s to become healthy: %w", nodeName, lastErr)
		}

		timer := time.NewTimer(r.pollInterval())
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
	endpoint string,
	expectedVersion *talos.Semver,
) error {
	cn := r.commonName(u, auth.request.UID, "verify")
	cli, cleanup, err := r.ClientFactory.ForRole(ctx, talos.RoleReader, cn, auth.expiresAt, auth.endpoints, auth.cfg.ServerCAPEM())
	if err != nil {
		return err
	}
	defer cleanup()

	if expectedVersion != nil {
		verRaw, err := cli.NodeVersion(ctx, endpoint)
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

	if err := cli.ServicesHealthy(ctx, endpoint); err != nil {
		return err
	}

	etcd, err := cli.EtcdHealth(ctx, auth.endpoints)
	if err != nil {
		return err
	}
	if etcd.Members <= 0 {
		return errors.New("etcd reported 0 members")
	}
	if auth.cfg.EffectiveRequireFullQuorum() {
		if etcd.HealthyMembers < etcd.Members {
			return fmt.Errorf("etcd quorum %d/%d healthy", etcd.HealthyMembers, etcd.Members)
		}
	} else if etcd.HealthyMembers <= etcd.Members/2 {
		return fmt.Errorf("etcd quorum %d/%d healthy", etcd.HealthyMembers, etcd.Members)
	}

	if r.checkK8sNodes() {
		if err := r.checkK8sNodesReady(ctx); err != nil {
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

	if err := r.persistStatus(ctx, u); err != nil {
		return err
	}
	r.mu.Lock()
	delete(r.cancelled, u.UID)
	r.mu.Unlock()
	return nil
}

func (r *Reconciler) persistStatus(ctx context.Context, u *v1alpha1.TalosUpgrade) error {
	writeCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), statusPersistTimeout)
	defer cancel()

	// Re-fetch latest resourceVersion so status updates never fail on stale
	// cache state while preserving our computed status.
	desiredStatus := u.Status.DeepCopy()
	var latest v1alpha1.TalosUpgrade
	if err := r.reader().Get(writeCtx, client.ObjectKeyFromObject(u), &latest); err != nil {
		return err
	}
	if latest.Status.Phase.IsTerminal() {
		if !desiredStatus.Phase.IsTerminal() {
			// Never overwrite a terminal phase (for example Cancelled set by
			// talos.Provider.Revoke) with a non-terminal progress update.
			return errRequestCancelled
		}
		if latest.Status.Phase == v1alpha1.TalosUpgradePhaseCancelled || latest.Status.Phase == desiredStatus.Phase {
			u.Status = latest.Status
			u.ResourceVersion = latest.ResourceVersion
			return nil
		}
	}
	latest.Status = *desiredStatus
	if err := r.Status().Update(writeCtx, &latest); err != nil {
		return err
	}
	u.ResourceVersion = latest.ResourceVersion
	return nil
}

func truncateMessage(msg string) string {
	if len(msg) <= maxStatusSummaryBytes {
		return msg
	}
	return msg[:maxStatusSummaryBytes-3] + "..."
}
