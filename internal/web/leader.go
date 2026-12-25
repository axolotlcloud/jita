package web

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"log/slog"
	"os"
	"sync"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	coordinationv1 "k8s.io/client-go/kubernetes/typed/coordination/v1"
	"k8s.io/client-go/tools/leaderelection"
	"k8s.io/client-go/tools/leaderelection/resourcelock"

	"github.com/axolotlcloud/jita/internal/notify"
	"github.com/axolotlcloud/jita/internal/redact"
)

const (
	// DefaultLeaderElectionID is the Lease name used by jita-web replicas to
	// elect a single notification sender.
	DefaultLeaderElectionID = "jita-web-notifications"

	// DefaultLeaderElectionNamespace is the namespace holding the notification
	// leader-election Lease.
	DefaultLeaderElectionNamespace = "jita-system"

	// NotificationDrainTimeout is the budget for stopping intake and draining
	// queued worker and HTTP deliveries while still holding and renewing the
	// Lease on graceful shutdown.
	NotificationDrainTimeout = 10 * time.Second

	// NotificationLeaseReleaseTimeout is the separate reserved budget for
	// stopping leader election and explicitly releasing the Lease after drain.
	NotificationLeaseReleaseTimeout = 5 * time.Second

	defaultLeaseDuration = 15 * time.Second
	defaultRenewDeadline = 10 * time.Second
	defaultRetryPeriod   = 2 * time.Second
)

// LeaderElectionConfig configures Lease-based leader election for notification
// delivery. Only the replica holding the Lease sends notifications; every
// replica keeps serving the web UI and SSE streams.
type LeaderElectionConfig struct {
	Client         coordinationv1.LeasesGetter
	LeaseName      string
	LeaseNamespace string
	Identity       string
	LeaseDuration  time.Duration
	RenewDeadline  time.Duration
	RetryPeriod    time.Duration
	Logger         *slog.Logger
	// Registerer, if set, receives the notification Lease metrics.
	Registerer prometheus.Registerer
	// ErrorLogInterval is how often a replica repeats its error log while it
	// can't read, create, or update the Lease.
	ErrorLogInterval time.Duration
	// OnLeadingChanged is called with the active leadership context when this
	// replica acquires the Lease, and with nil when it stops leading.
	OnLeadingChanged func(leadCtx context.Context)
}

func (c LeaderElectionConfig) withDefaults() LeaderElectionConfig {
	if c.LeaseName == "" {
		c.LeaseName = DefaultLeaderElectionID
	}
	if c.LeaseNamespace == "" {
		c.LeaseNamespace = DefaultLeaderElectionNamespace
	}
	if c.Identity == "" {
		c.Identity = NewLeaderIdentity()
	}
	if c.LeaseDuration <= 0 {
		c.LeaseDuration = defaultLeaseDuration
	}
	if c.RenewDeadline <= 0 {
		c.RenewDeadline = defaultRenewDeadline
	}
	if c.RetryPeriod <= 0 {
		c.RetryPeriod = defaultRetryPeriod
	}
	if c.ErrorLogInterval <= 0 {
		c.ErrorLogInterval = defaultLeaseErrorLogInterval
	}
	if c.Logger == nil {
		c.Logger = slog.New(slog.DiscardHandler)
	}
	if c.OnLeadingChanged == nil {
		c.OnLeadingChanged = func(context.Context) {}
	}
	return c
}

// NewLeaderIdentity returns a unique Lease holder identity for this replica.
func NewLeaderIdentity() string {
	host, err := os.Hostname()
	if err != nil || host == "" {
		host = "jita-web"
	}
	var suffix [4]byte
	_, _ = rand.Read(suffix[:])
	return fmt.Sprintf("%s-%s", host, hex.EncodeToString(suffix[:]))
}

// NotificationLeader runs Lease-based leader election for a replica and owns
// the ordered graceful shutdown path (drain worker and dispatcher while still
// holding and renewing the Lease, then explicitly release the Lease if an
// authoritative read after election stops confirms this replica still holds it).
type NotificationLeader struct {
	cfg    LeaderElectionConfig
	health *leaseHealth
	cancel context.CancelFunc
	done   chan struct{}
}

// StartNotificationLeader begins Lease leader election in the background once
// ready is closed (or immediately if ready is nil).
func StartNotificationLeader(ready <-chan struct{}, cfg LeaderElectionConfig) *NotificationLeader {
	cfg = cfg.withDefaults()
	leaseCtx, cancel := context.WithCancel(context.Background())
	l := &NotificationLeader{
		cfg:    cfg,
		health: newLeaseHealth(cfg),
		cancel: cancel,
		done:   make(chan struct{}),
	}
	go func() {
		defer close(l.done)
		if ready != nil {
			select {
			case <-ready:
			case <-leaseCtx.Done():
				return
			}
		}
		l.run(leaseCtx)
	}()
	return l
}

// Identity returns the Lease holder identity used by this replica.
func (l *NotificationLeader) Identity() string { return l.cfg.Identity }

// LeaseHealthy reports whether this replica's last notification Lease call
// succeeded. It's false until the first call completes and while Lease calls
// fail, for example because the Lease doesn't exist and jita-web can't create
// it.
func (l *NotificationLeader) LeaseHealthy() bool {
	return l.health.isHealthy()
}

func (l *NotificationLeader) run(ctx context.Context) {
	leaseDesc := l.cfg.LeaseNamespace + "/" + l.cfg.LeaseName
	for ctx.Err() == nil {
		var (
			mu          sync.Mutex
			stopped     bool
			startedDone chan struct{}
		)
		le, err := leaderelection.NewLeaderElector(leaderelection.LeaderElectionConfig{
			Lock: &resourcelock.LeaseLock{
				LeaseMeta: metav1.ObjectMeta{
					Name:      l.cfg.LeaseName,
					Namespace: l.cfg.LeaseNamespace,
				},
				Client: observedLeases{LeasesGetter: l.cfg.Client, health: l.health, stopCtx: ctx},
				LockConfig: resourcelock.ResourceLockConfig{
					Identity: l.cfg.Identity,
				},
			},
			// ReleaseOnCancel is disabled so involuntary renewal loss never
			// calls client-go's unverified tryRelease; graceful shutdown
			// releases explicitly after draining with a fresh holder check.
			ReleaseOnCancel: false,
			LeaseDuration:   l.cfg.LeaseDuration,
			RenewDeadline:   l.cfg.RenewDeadline,
			RetryPeriod:     l.cfg.RetryPeriod,
			Name:            leaseDesc,
			Callbacks: leaderelection.LeaderCallbacks{
				OnStartedLeading: func(leadCtx context.Context) {
					mu.Lock()
					if stopped || leadCtx.Err() != nil {
						mu.Unlock()
						return
					}
					done := make(chan struct{})
					startedDone = done
					l.cfg.OnLeadingChanged(leadCtx)
					l.health.setLeader(true)
					mu.Unlock()
					defer close(done)

					l.cfg.Logger.Info("acquired notification leader lease", "lease", leaseDesc, "identity", l.cfg.Identity)
					<-leadCtx.Done()
					mu.Lock()
					if !stopped {
						l.cfg.OnLeadingChanged(nil)
						l.health.setLeader(false)
					}
					mu.Unlock()
				},
				OnStoppedLeading: func() {
					mu.Lock()
					stopped = true
					done := startedDone
					l.cfg.OnLeadingChanged(nil)
					l.health.setLeader(false)
					mu.Unlock()
					if done != nil {
						<-done
					}
					l.cfg.Logger.Info("stopped leading notifications", "lease", leaseDesc, "identity", l.cfg.Identity)
				},
				OnNewLeader: func(identity string) {
					if identity != "" && identity != l.cfg.Identity {
						l.cfg.Logger.Info("observed notification leader", "lease", leaseDesc, "leader", identity)
					}
				},
			},
		})
		if err != nil {
			l.cfg.Logger.Error("create notification leader elector", "lease", leaseDesc, "error", redact.Reason(err))
			return
		}
		le.Run(ctx)
		if ctx.Err() != nil {
			return
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(l.cfg.RetryPeriod):
		}
	}
}

// Shutdown executes the graceful shutdown sequence using separate drain and
// release budgets:
//  1. Stop intake and drain the background notification worker into disp
//     within drainCtx.
//  2. Stop informers (if stopInformers is non-nil).
//  3. Drain and close disp (real HTTP deliveries) within drainCtx while still
//     holding and renewing the Lease.
//  4. Stop leader election within releaseCtx, then explicitly release the
//     Lease using a fresh GET confirming holderIdentity still equals this
//     replica and a resourceVersion-conditional Update.
func (l *NotificationLeader) Shutdown(drainCtx, releaseCtx context.Context, srv *Server, disp *notify.Dispatcher, stopInformers func()) {
	if srv != nil {
		srv.StopNotifications(drainCtx)
	}
	if stopInformers != nil {
		stopInformers()
	}
	if disp != nil {
		disp.Close(drainCtx)
	}
	if l == nil {
		return
	}
	if releaseCtx == nil {
		var cancel context.CancelFunc
		releaseCtx, cancel = context.WithTimeout(context.Background(), NotificationLeaseReleaseTimeout)
		defer cancel()
	}
	l.cancel()
	select {
	case <-l.done:
	case <-releaseCtx.Done():
		l.cfg.Logger.Warn("timed out waiting for notification leader election to stop")
		return
	}
	if err := ReleaseNotificationLease(releaseCtx, l.cfg.Client, l.cfg.LeaseNamespace, l.cfg.LeaseName, l.cfg.Identity); err != nil {
		l.cfg.Logger.Warn("release notification lease", "lease", l.cfg.LeaseNamespace+"/"+l.cfg.LeaseName, "error", redact.Reason(err))
	}
}

// ReleaseNotificationLease releases the Lease if and only if a fresh GET shows
// holderIdentity still equals identity, using a resourceVersion-conditional
// Update. On 409 Conflict it re-reads and re-checks ownership so a delayed
// release can never clear a successor's Lease.
func ReleaseNotificationLease(ctx context.Context, client coordinationv1.LeasesGetter, namespace, name, identity string) error {
	if client == nil || identity == "" {
		return nil
	}
	for {
		lease, err := client.Leases(namespace).Get(ctx, name, metav1.GetOptions{})
		if err != nil {
			if apierrors.IsNotFound(err) {
				return nil
			}
			return err
		}
		if lease.Spec.HolderIdentity == nil || *lease.Spec.HolderIdentity != identity {
			return nil
		}
		now := metav1.NewMicroTime(time.Now())
		empty := ""
		one := int32(1)
		lease.Spec.HolderIdentity = &empty
		lease.Spec.LeaseDurationSeconds = &one
		lease.Spec.AcquireTime = &now
		lease.Spec.RenewTime = &now
		_, err = client.Leases(namespace).Update(ctx, lease, metav1.UpdateOptions{})
		if err == nil {
			return nil
		}
		if !apierrors.IsConflict(err) {
			return err
		}
		if ctx.Err() != nil {
			return ctx.Err()
		}
	}
}
