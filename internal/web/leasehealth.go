package web

import (
	"context"
	"errors"
	"log/slog"
	"sync"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	coordinationv1 "k8s.io/api/coordination/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	coordinationv1client "k8s.io/client-go/kubernetes/typed/coordination/v1"

	"github.com/axolotlcloud/jita/internal/redact"
)

// defaultLeaseErrorLogInterval is how often a replica repeats the error log
// while it still can't read, create, or update the notification Lease.
const defaultLeaseErrorLogInterval = 30 * time.Second

// leaseHealth tracks whether this replica can take part in notification leader
// election. It logs an error as soon as a Lease call fails, again when the
// failing operation or reason changes, and repeats it every logEvery while the
// same failure lasts, so a missing Lease or missing RBAC never leaves
// notifications silently off.
//
// A replica is healthy after it creates or updates the Lease, or after it reads
// a Lease that another replica holds and keeps renewing. It's unhealthy after
// any other Lease error. Conflicts and AlreadyExists are normal races between
// replicas, and a NotFound read is followed by a create, so none of those
// change the state.
type leaseHealth struct {
	lease    string
	identity string
	log      *slog.Logger
	logEvery time.Duration
	now      func() time.Time

	healthy prometheus.Gauge
	leader  prometheus.Gauge
	errors  *prometheus.CounterVec

	mu         sync.Mutex
	failing    bool
	known      bool
	lastLogged time.Time
	lastOp     string
	lastReason string
	unlogged   int
	lastRV     string
}

func newLeaseHealth(cfg LeaderElectionConfig) *leaseHealth {
	h := &leaseHealth{
		lease:    cfg.LeaseNamespace + "/" + cfg.LeaseName,
		identity: cfg.Identity,
		log:      cfg.Logger,
		logEvery: cfg.ErrorLogInterval,
		now:      time.Now,
		healthy: prometheus.NewGauge(prometheus.GaugeOpts{
			Name: "jita_web_notification_lease_healthy",
			Help: "1 when this replica can read and write the notification leader-election Lease, 0 while Lease calls fail.",
		}),
		leader: prometheus.NewGauge(prometheus.GaugeOpts{
			Name: "jita_web_notification_leader",
			Help: "1 when this replica holds the notification Lease and sends notifications.",
		}),
		errors: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "jita_web_notification_lease_errors_total",
			Help: "Failed notification Lease calls by operation and Kubernetes reason.",
		}, []string{"operation", "reason"}),
	}
	if cfg.Registerer != nil {
		for _, c := range []prometheus.Collector{h.healthy, h.leader, h.errors} {
			if err := cfg.Registerer.Register(c); err != nil {
				h.log.Error("register notification lease metric", "error", redact.Reason(err))
			}
		}
	}
	return h
}

func (h *leaseHealth) setLeader(leading bool) {
	if leading {
		h.leader.Set(1)
	} else {
		h.leader.Set(0)
	}
}

func (h *leaseHealth) ok() {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.healthy.Set(1)
	if h.failing {
		h.log.Info("notification lease reachable again", "lease", h.lease, "identity", h.identity)
	}
	h.failing = false
	h.known = true
	h.unlogged = 0
}

func (h *leaseHealth) fail(operation string, err error) {
	reason := string(apierrors.ReasonForError(err))
	if reason == "" && errors.Is(err, context.DeadlineExceeded) {
		reason = "Timeout"
	}
	if reason == "" {
		reason = "Unknown"
	}
	h.errors.WithLabelValues(operation, reason).Inc()

	h.mu.Lock()
	defer h.mu.Unlock()
	h.healthy.Set(0)
	now := h.now()
	h.unlogged++
	if h.failing && h.lastOp == operation && h.lastReason == reason && now.Sub(h.lastLogged) < h.logEvery {
		return
	}
	attrs := []any{
		"lease", h.lease,
		"identity", h.identity,
		"operation", operation,
		"reason", reason,
		"error", redact.Reason(err),
		"failures", h.unlogged,
	}
	if hint := leaseHint(operation, err); hint != "" {
		attrs = append(attrs, "hint", hint)
	}
	message := "can't acquire the notification lease; this replica sends no notifications"
	if operation == "update" {
		message = "notification lease renewal failed; this replica may stop sending notifications"
	}
	h.log.Error(message, attrs...)
	h.failing = true
	h.known = true
	h.lastLogged = now
	h.lastOp = operation
	h.lastReason = reason
	h.unlogged = 0
}

// isHealthy reports whether a Lease call has completed and the last one left
// this replica healthy.
func (h *leaseHealth) isHealthy() bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.known && !h.failing
}

func leaseHint(operation string, err error) string {
	switch {
	case operation == "create" && apierrors.IsForbidden(err):
		return "the Lease doesn't exist and jita-web may only get and update it; jita-controller creates it (--web-notification-lease), or create it once by hand (see docs/web.md)"
	case apierrors.IsForbidden(err):
		return "check that the jita-web-notifications Role and RoleBinding name this Lease and the jita-web ServiceAccount"
	case operation == "update" && apierrors.IsNotFound(err):
		return "the Lease was deleted and jita-web may only get and update it; jita-controller recreates it (--web-notification-lease), or create it once by hand (see docs/web.md)"
	}
	return ""
}

// observe runs after each Lease read. A Lease that another replica holds and
// still renews means election works and this replica is a healthy follower.
// A renewal shows as a new resourceVersion, which doesn't depend on clocks
// agreeing, or as a renewTime that hasn't expired yet. Any other Lease leads
// client-go to create or update it, which reports the outcome itself.
func (h *leaseHealth) observe(lease *coordinationv1.Lease) {
	h.mu.Lock()
	changed := lease.ResourceVersion != h.lastRV
	h.lastRV = lease.ResourceVersion
	h.mu.Unlock()

	s := lease.Spec
	if s.HolderIdentity == nil || *s.HolderIdentity == "" || *s.HolderIdentity == h.identity {
		return
	}
	fresh := s.RenewTime != nil && s.LeaseDurationSeconds != nil &&
		s.RenewTime.Add(time.Duration(*s.LeaseDurationSeconds)*time.Second).After(h.now())
	if changed || fresh {
		h.ok()
	}
}

// observedLeases wraps a LeasesGetter so every Lease call leader election makes
// updates leaseHealth. stopCtx is the leader's outer run context: only its
// cancellation is ignored, so a per-attempt RenewDeadline timeout still marks
// the replica unhealthy.
type observedLeases struct {
	coordinationv1client.LeasesGetter
	health  *leaseHealth
	stopCtx context.Context
}

func (o observedLeases) Leases(namespace string) coordinationv1client.LeaseInterface {
	return observedLeaseClient{LeaseInterface: o.LeasesGetter.Leases(namespace), health: o.health, stopCtx: o.stopCtx}
}

type observedLeaseClient struct {
	coordinationv1client.LeaseInterface
	health  *leaseHealth
	stopCtx context.Context
}

func (c observedLeaseClient) stopping() bool {
	return c.stopCtx != nil && c.stopCtx.Err() != nil
}

func (c observedLeaseClient) Get(ctx context.Context, name string, opts metav1.GetOptions) (*coordinationv1.Lease, error) {
	lease, err := c.LeaseInterface.Get(ctx, name, opts)
	switch {
	case err == nil:
		c.health.observe(lease)
	case apierrors.IsNotFound(err), c.stopping():
	default:
		c.health.fail("get", err)
	}
	return lease, err
}

func (c observedLeaseClient) Create(ctx context.Context, lease *coordinationv1.Lease, opts metav1.CreateOptions) (*coordinationv1.Lease, error) {
	out, err := c.LeaseInterface.Create(ctx, lease, opts)
	switch {
	case err == nil:
		c.health.ok()
	case apierrors.IsAlreadyExists(err), c.stopping():
	default:
		c.health.fail("create", err)
	}
	return out, err
}

func (c observedLeaseClient) Update(ctx context.Context, lease *coordinationv1.Lease, opts metav1.UpdateOptions) (*coordinationv1.Lease, error) {
	out, err := c.LeaseInterface.Update(ctx, lease, opts)
	switch {
	case err == nil:
		c.health.ok()
	case apierrors.IsConflict(err), c.stopping():
	default:
		c.health.fail("update", err)
	}
	return out, err
}
