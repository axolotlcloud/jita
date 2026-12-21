package controller

import (
	"context"
	"time"

	"github.com/go-logr/logr"
	coordinationv1 "k8s.io/api/coordination/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"
)

const (
	// DefaultWebNotificationLease is the name of the Lease jita-web replicas
	// use to elect one notification sender. It must match jita-web's default
	// --leader-election-id.
	DefaultWebNotificationLease = "jita-web-notifications"

	defaultWebNotificationLeaseInterval = 30 * time.Second
)

// WebNotificationLease creates jita-web's notification leader-election Lease
// when it's missing and checks for it again every Interval.
//
// jita-web may only get and update that one Lease, because Kubernetes RBAC
// can't limit create to a name. jita-controller already creates Leases in its
// leader-election namespace, so it creates this one too, and jita-web needs no
// broader access. A Lease in a manifest doesn't work everywhere: Argo CD never
// syncs coordination.k8s.io Leases.
//
// It runs on every replica, not only the leader. Creating the Lease is
// idempotent and doesn't depend on which replica leads.
type WebNotificationLease struct {
	// Reader reads the Lease without a cache, so jita-controller doesn't
	// watch Leases.
	Reader client.Reader
	Writer client.Writer
	Key    types.NamespacedName
	// Interval between checks. Zero means 30 seconds.
	Interval time.Duration
	Log      logr.Logger
}

// NeedLeaderElection lets every replica run the check.
func (w *WebNotificationLease) NeedLeaderElection() bool { return false }

// Start checks the Lease until ctx ends. It logs errors and keeps going
// instead of stopping the manager.
func (w *WebNotificationLease) Start(ctx context.Context) error {
	interval := w.Interval
	if interval <= 0 {
		interval = defaultWebNotificationLeaseInterval
	}
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	attemptTimeout := min(interval, 10*time.Second)
	for {
		attemptCtx, cancel := context.WithTimeout(ctx, attemptTimeout)
		created, err := w.Ensure(attemptCtx)
		cancel()
		switch {
		case err != nil && ctx.Err() == nil:
			w.Log.Error(err, "can't ensure the jita-web notification Lease; jita-web can't send notifications until it exists", "lease", w.Key.String())
		case created:
			w.Log.Info("created the jita-web notification Lease", "lease", w.Key.String())
		}
		select {
		case <-ctx.Done():
			return nil
		case <-ticker.C:
		}
	}
}

// Ensure creates the Lease with an empty spec if it doesn't exist. It never
// changes an existing Lease.
func (w *WebNotificationLease) Ensure(ctx context.Context) (bool, error) {
	err := w.Reader.Get(ctx, w.Key, &coordinationv1.Lease{})
	if err == nil {
		return false, nil
	}
	if !apierrors.IsNotFound(err) {
		return false, err
	}
	lease := &coordinationv1.Lease{
		ObjectMeta: metav1.ObjectMeta{
			Name:      w.Key.Name,
			Namespace: w.Key.Namespace,
			Labels: map[string]string{
				"app.kubernetes.io/name":       "jita-web",
				"app.kubernetes.io/part-of":    "jita",
				"app.kubernetes.io/managed-by": "jita-controller",
			},
		},
	}
	if err := w.Writer.Create(ctx, lease); err != nil {
		if apierrors.IsAlreadyExists(err) {
			return false, nil
		}
		return false, err
	}
	return true, nil
}
