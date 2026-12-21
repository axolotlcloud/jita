package upgrade

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"time"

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

// reconcileMaintenanceCheck evaluates the maintenance predicates for an
// authorized check and finishes it. It skips mutual exclusion and the fence
// finalizer on purpose: it can run while another operation is active or
// fenced, which is when an observer is most useful.
func (r *Reconciler) reconcileMaintenanceCheck(ctx context.Context, u *v1alpha1.TalosUpgrade, auth *authorizedContext) (ctrl.Result, error) {
	if auth.cfg.Maintenance == nil {
		return r.finishOrRequeue(ctx, u, v1alpha1.TalosUpgradePhaseFailed, "grant has no config.maintenance")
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
		err = r.classifyDeadlineErr(u, auth.expiresAt, err)
		phase := v1alpha1.TalosUpgradePhaseFailed
		if errors.Is(err, errRequestCancelled) || r.isCancelled(u.UID, auth.request.UID) || errors.Is(err, context.Canceled) {
			phase = v1alpha1.TalosUpgradePhaseCancelled
		}
		return r.finishOrRequeue(ctx, u, phase, err.Error())
	}

	u.Status.Maintenance = st
	for i := range u.Status.Nodes {
		u.Status.Nodes[i].Phase = v1alpha1.TalosNodePhaseSkipped
		u.Status.Nodes[i].Message = "maintenance check only; no Talos operation was dispatched"
	}
	return r.finishOrRequeue(ctx, u, v1alpha1.TalosUpgradePhaseSucceeded, maintenance.Summary(st))
}

func (r *Reconciler) finishOrRequeue(ctx context.Context, u *v1alpha1.TalosUpgrade, phase v1alpha1.TalosUpgradePhase, msg string) (ctrl.Result, error) {
	if err := r.finishTerminal(ctx, u, phase, msg); err != nil {
		return r.statusWriteResult(u, err)
	}
	return ctrl.Result{}, nil
}

func (r *Reconciler) statusWriteResult(u *v1alpha1.TalosUpgrade, err error) (ctrl.Result, error) {
	switch {
	case errors.Is(err, errAlreadyTerminal):
		r.clearUpgradeState(u.UID, u.Status.AccessRequestUID)
		return ctrl.Result{}, nil
	case errors.Is(err, errStaleStatusWrite):
		return ctrl.Result{RequeueAfter: 100 * time.Millisecond}, nil
	}
	return ctrl.Result{}, err
}

// evaluateMaintenance builds the read-only sources and evaluates every
// predicate. Errors returned here mean the check could not run at all; source
// failures inside the check become Unknown gate results instead.
func (r *Reconciler) evaluateMaintenance(ctx context.Context, u *v1alpha1.TalosUpgrade, auth *authorizedContext) (*v1alpha1.TalosMaintenanceStatus, error) {
	if len(u.Spec.Nodes) != 1 {
		return nil, fmt.Errorf("%w: maintenance check requires exactly one node", errValidationFailed)
	}
	node := u.Spec.Nodes[0]
	endpoint, err := resolvePinnedNodeEndpoint(u, 0, auth, node)
	if err != nil {
		return nil, err
	}
	etcd := auth.cfg.EffectiveEtcdEndpoints()
	approvedEtcd := map[string]string{}
	for name, ep := range etcd {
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

	cn := r.commonName(u, auth.request.UID, "maintenance-check")
	reader, cleanup, err := r.ClientFactory.ForRole(opCtx, talos.RoleReader, cn, auth.expiresAt,
		mergeUniqueEndpoints([]string{endpoint}, auth.etcdEndpoints), auth.cfg.ServerCAPEM())
	if err != nil {
		return nil, fmt.Errorf("maintenance check client: %w", err)
	}
	defer cleanup()

	src, err := r.maintenanceSources(*auth.cfg.Maintenance, reader)
	if err != nil {
		return nil, err
	}
	return maintenance.Evaluate(opCtx, *auth.cfg.Maintenance, src, maintenance.Target{
		Name:          node,
		Endpoint:      endpoint,
		IP:            talos.EndpointHost(endpoint),
		EtcdEndpoints: approvedEtcd,
	}), nil
}

func (r *Reconciler) maintenanceSources(cfg maintenance.Config, reader Client) (maintenance.Sources, error) {
	src := maintenance.Sources{
		Kube:  r.reader(),
		Talos: talosObserver{cli: reader},
		Prom:  r.PromQuerier,
		Logs:  r.LogProber,
		HTTP:  r.HTTPProber,
		Now:   r.now,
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
	if src.HTTP == nil {
		src.HTTP = maintenance.NewHTTPClientProber()
	}
	return src, nil
}

// talosObserver adapts the os:reader Talos client to maintenance.TalosObserver.
type talosObserver struct {
	cli Client
}

func (o talosObserver) Etcd(ctx context.Context, endpoints []string) (maintenance.EtcdObservation, error) {
	h, err := o.cli.EtcdHealth(ctx, endpoints)
	if err != nil {
		return maintenance.EtcdObservation{}, err
	}
	obs := maintenance.EtcdObservation{
		Members:        h.Members,
		HealthyMembers: h.HealthyMembers,
		Errors:         slices.Clone(h.Errors),
	}
	for n := range h.VoterHostnames {
		obs.VoterHostnames = append(obs.VoterHostnames, n)
	}
	for n := range h.HealthyHostnames {
		obs.HealthyHostnames = append(obs.HealthyHostnames, n)
	}
	slices.Sort(obs.VoterHostnames)
	slices.Sort(obs.HealthyHostnames)
	return obs, nil
}

func (o talosObserver) EtcdAlarms(ctx context.Context, endpoints []string) ([]string, error) {
	return o.cli.EtcdAlarms(ctx, endpoints)
}

func (o talosObserver) NodeVersion(ctx context.Context, endpoint string) (string, error) {
	return o.cli.NodeVersion(ctx, endpoint)
}

func (o talosObserver) ServicesHealthy(ctx context.Context, endpoint string) error {
	return o.cli.ServicesHealthy(ctx, endpoint)
}
