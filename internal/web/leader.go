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

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	coordinationv1 "k8s.io/client-go/kubernetes/typed/coordination/v1"
	"k8s.io/client-go/tools/leaderelection"
	"k8s.io/client-go/tools/leaderelection/resourcelock"
)

const (
	// DefaultLeaderElectionID is the Lease name used by jita-web replicas to
	// elect a single notification sender.
	DefaultLeaderElectionID = "jita-web-notifications"

	// DefaultLeaderElectionNamespace is the namespace holding the notification
	// leader-election Lease.
	DefaultLeaderElectionNamespace = "jita-system"

	defaultLeaseDuration = 15 * time.Second
	defaultRenewDeadline = 10 * time.Second
	defaultRetryPeriod   = 2 * time.Second
)

// LeaderElectionConfig configures Lease-based leader election for notification
// delivery. Only the replica holding the Lease sends notifications; every
// replica keeps serving the web UI and SSE streams.
type LeaderElectionConfig struct {
	Client           coordinationv1.LeasesGetter
	LeaseName        string
	LeaseNamespace   string
	Identity         string
	LeaseDuration    time.Duration
	RenewDeadline    time.Duration
	RetryPeriod      time.Duration
	Logger           *slog.Logger
	OnLeadingChanged func(leading bool)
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

// RunNotificationLeaderElection participates in leader election on a
// coordination.k8s.io Lease until ctx is cancelled. When ctx is cancelled while
// this replica holds the Lease, it releases the Lease before returning.
func RunNotificationLeaderElection(ctx context.Context, cfg LeaderElectionConfig) {
	if cfg.LeaseName == "" {
		cfg.LeaseName = DefaultLeaderElectionID
	}
	if cfg.LeaseNamespace == "" {
		cfg.LeaseNamespace = DefaultLeaderElectionNamespace
	}
	if cfg.Identity == "" {
		cfg.Identity = NewLeaderIdentity()
	}
	if cfg.LeaseDuration <= 0 {
		cfg.LeaseDuration = defaultLeaseDuration
	}
	if cfg.RenewDeadline <= 0 {
		cfg.RenewDeadline = defaultRenewDeadline
	}
	if cfg.RetryPeriod <= 0 {
		cfg.RetryPeriod = defaultRetryPeriod
	}
	log := cfg.Logger
	if log == nil {
		log = slog.New(slog.DiscardHandler)
	}
	onLeading := cfg.OnLeadingChanged
	if onLeading == nil {
		onLeading = func(bool) {}
	}
	leaseDesc := cfg.LeaseNamespace + "/" + cfg.LeaseName

	for ctx.Err() == nil {
		var (
			mu          sync.Mutex
			stopped     bool
			startedDone chan struct{}
		)
		le, err := leaderelection.NewLeaderElector(leaderelection.LeaderElectionConfig{
			Lock: &resourcelock.LeaseLock{
				LeaseMeta: metav1.ObjectMeta{
					Name:      cfg.LeaseName,
					Namespace: cfg.LeaseNamespace,
				},
				Client: cfg.Client,
				LockConfig: resourcelock.ResourceLockConfig{
					Identity: cfg.Identity,
				},
			},
			ReleaseOnCancel: true,
			LeaseDuration:   cfg.LeaseDuration,
			RenewDeadline:   cfg.RenewDeadline,
			RetryPeriod:     cfg.RetryPeriod,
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
					onLeading(true)
					mu.Unlock()
					defer close(done)

					log.Info("acquired notification leader lease", "lease", leaseDesc, "identity", cfg.Identity)
					<-leadCtx.Done()
					mu.Lock()
					if !stopped {
						onLeading(false)
					}
					mu.Unlock()
				},
				OnStoppedLeading: func() {
					mu.Lock()
					stopped = true
					done := startedDone
					onLeading(false)
					mu.Unlock()
					if done != nil {
						<-done
					}
					log.Info("stopped leading notifications", "lease", leaseDesc, "identity", cfg.Identity)
				},
				OnNewLeader: func(identity string) {
					if identity != "" && identity != cfg.Identity {
						log.Info("observed notification leader", "lease", leaseDesc, "leader", identity)
					}
				},
			},
		})
		if err != nil {
			log.Error("create notification leader elector", "lease", leaseDesc, "error", err.Error())
			return
		}
		le.Run(ctx)
		if ctx.Err() != nil {
			return
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(cfg.RetryPeriod):
		}
	}
}
