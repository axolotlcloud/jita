package web

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	dto "github.com/prometheus/client_model/go"
	coordinationv1 "k8s.io/api/coordination/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	coordinationv1client "k8s.io/client-go/kubernetes/typed/coordination/v1"
)

type lockedBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *lockedBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *lockedBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

func startHealthTestLeader(t *testing.T, store *fakeLeaseStore, identity string) (*NotificationLeader, *lockedBuffer, *leaseHealth) {
	t.Helper()
	logs := &lockedBuffer{}
	l := StartNotificationLeader(nil, LeaderElectionConfig{
		Client:           store,
		Identity:         identity,
		LeaseDuration:    2 * time.Second,
		RenewDeadline:    1 * time.Second,
		RetryPeriod:      20 * time.Millisecond,
		ErrorLogInterval: 200 * time.Millisecond,
		Logger:           slog.New(slog.NewJSONHandler(logs, nil)),
		Registerer:       prometheus.NewRegistry(),
	})
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		l.Shutdown(ctx, ctx, nil, nil, nil)
	})
	return l, logs, l.health
}

func notificationLease() *coordinationv1.Lease {
	return &coordinationv1.Lease{ObjectMeta: metav1.ObjectMeta{
		Name:      DefaultLeaderElectionID,
		Namespace: DefaultLeaderElectionNamespace,
	}}
}

const leaseFailureLog = "can't acquire the notification lease"

// A missing Lease that jita-web can't create must be loud: repeated error
// logs, an unhealthy gauge, and an error counter. Once the Lease exists, the
// replica acquires it and reports that it recovered.
func TestLeaseHealthMissingLease(t *testing.T) {
	store := newFakeLeaseStore()
	l, logs, h := startHealthTestLeader(t, store, "replica-a")

	waitForCondition(t, "repeated lease error logs", func() bool {
		return strings.Count(logs.String(), leaseFailureLog) >= 2
	})
	out := logs.String()
	for _, want := range []string{`"level":"ERROR"`, `"operation":"create"`, `"reason":"Forbidden"`, `"hint":"the Lease doesn't exist`} {
		if !strings.Contains(out, want) {
			t.Errorf("logs lack %s:\n%s", want, out)
		}
	}
	// Retries run every 20ms but the error repeats only every 200ms, with the
	// number of failures since the last log.
	if n := strings.Count(out, leaseFailureLog); n > 10 {
		t.Errorf("logged the lease error %d times; it should be rate limited", n)
	}
	if !strings.Contains(out, `"failures":`) {
		t.Errorf("logs lack a failure count:\n%s", out)
	}
	if l.LeaseHealthy() {
		t.Error("LeaseHealthy() = true without a Lease")
	}
	if v := metricFloat(t, h.healthy); v != 0 {
		t.Errorf("healthy gauge = %v, want 0", v)
	}
	if v := metricFloat(t, h.errors.WithLabelValues("create", "Forbidden")); v < 2 {
		t.Errorf("errors{create,Forbidden} = %v, want at least 2", v)
	}
	if v := metricFloat(t, h.leader); v != 0 {
		t.Errorf("leader gauge = %v, want 0", v)
	}

	// jita-controller creates the Lease.
	store.mu.Lock()
	lease := notificationLease()
	lease.ResourceVersion = "100"
	store.leases[types.NamespacedName{Namespace: lease.Namespace, Name: lease.Name}] = lease
	store.nextRV = 101
	store.mu.Unlock()

	waitForCondition(t, "leadership after the Lease appears", func() bool {
		return store.holder(DefaultLeaderElectionNamespace, DefaultLeaderElectionID) == "replica-a" &&
			metricFloat(t, h.leader) == 1 && l.LeaseHealthy()
	})
	if v := metricFloat(t, h.healthy); v != 1 {
		t.Errorf("healthy gauge = %v, want 1", v)
	}
	if !strings.Contains(logs.String(), "notification lease reachable again") {
		t.Errorf("no recovery log:\n%s", logs.String())
	}
}

// A replica that only follows another replica's renewed Lease is healthy, and
// a replica that can't update a Lease is not.
func TestLeaseHealthFollowerAndUpdateFailure(t *testing.T) {
	store := newFakeLeaseStore(notificationLease())
	_, _, leaderHealth := startHealthTestLeader(t, store, "replica-a")
	waitForCondition(t, "first leader", func() bool {
		return store.holder(DefaultLeaderElectionNamespace, DefaultLeaderElectionID) == "replica-a"
	})
	follower, followerLogs, followerHealth := startHealthTestLeader(t, store, "replica-b")
	waitForCondition(t, "healthy follower", follower.LeaseHealthy)
	if v := metricFloat(t, followerHealth.leader); v != 0 {
		t.Errorf("follower leader gauge = %v, want 0", v)
	}
	if strings.Contains(followerLogs.String(), leaseFailureLog) {
		t.Errorf("healthy follower logged a lease error:\n%s", followerLogs.String())
	}

	// Renewals start failing: both replicas report it. The follower only
	// reports it after the Lease expires and it tries to take over with Update.
	store.setFailRenewals(true)
	waitForCondition(t, "leader update failures", func() bool {
		return metricFloat(t, leaderHealth.errors.WithLabelValues("update", "ServiceUnavailable")) > 0 &&
			metricFloat(t, leaderHealth.healthy) == 0
	})
	waitForCondition(t, "follower update failures", func() bool {
		return metricFloat(t, followerHealth.errors.WithLabelValues("update", "ServiceUnavailable")) > 0 &&
			!follower.LeaseHealthy()
	})
}

func TestLeaseHealthIgnoresRaces(t *testing.T) {
	h := newLeaseHealth(LeaderElectionConfig{
		LeaseName:        DefaultLeaderElectionID,
		LeaseNamespace:   DefaultLeaderElectionNamespace,
		Identity:         "replica-a",
		ErrorLogInterval: time.Minute,
		Logger:           slog.New(slog.DiscardHandler),
	})
	h.ok()
	store := newFakeLeaseStore(notificationLease())
	c := observedLeases{LeasesGetter: store, health: h}.Leases(DefaultLeaderElectionNamespace)
	ctx := context.Background()

	stale := notificationLease()
	stale.ResourceVersion = "0"
	if _, err := c.Update(ctx, stale, metav1.UpdateOptions{}); err == nil {
		t.Fatal("stale update succeeded")
	}
	if _, err := c.Get(ctx, "missing", metav1.GetOptions{}); err == nil {
		t.Fatal("get of a missing Lease succeeded")
	}
	if !h.isHealthy() {
		t.Error("a Conflict or a NotFound read made the replica unhealthy")
	}
}

// failingLeaseClient returns configured errors for every Lease write or read.
type failingLeaseClient struct {
	coordinationv1client.LeaseInterface
	getErr    error
	createErr error
	updateErr error
}

func (c failingLeaseClient) Get(context.Context, string, metav1.GetOptions) (*coordinationv1.Lease, error) {
	return nil, c.getErr
}

func (c failingLeaseClient) Create(context.Context, *coordinationv1.Lease, metav1.CreateOptions) (*coordinationv1.Lease, error) {
	return nil, c.createErr
}

func (c failingLeaseClient) Update(context.Context, *coordinationv1.Lease, metav1.UpdateOptions) (*coordinationv1.Lease, error) {
	return nil, c.updateErr
}

// A RenewDeadline timeout in client-go's renewal poll is a real failure even
// though the replica's outer context is still active. Only cancellation of the
// outer stop context during shutdown is ignored.
func TestLeaseHealthRenewDeadlineTimeout(t *testing.T) {
	var logs lockedBuffer
	h := newLeaseHealth(LeaderElectionConfig{
		LeaseName:        DefaultLeaderElectionID,
		LeaseNamespace:   DefaultLeaderElectionNamespace,
		Identity:         "replica-a",
		ErrorLogInterval: time.Minute,
		Logger:           slog.New(slog.NewJSONHandler(&logs, nil)),
	})
	h.ok()
	outerCtx := context.Background()
	c := observedLeaseClient{
		LeaseInterface: failingLeaseClient{updateErr: context.DeadlineExceeded, getErr: context.DeadlineExceeded},
		health:         h,
		stopCtx:        outerCtx,
	}

	if _, err := c.Update(outerCtx, notificationLease(), metav1.UpdateOptions{}); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("Update error = %v, want context.DeadlineExceeded", err)
	}
	if h.isHealthy() {
		t.Error("Update deadline exceeded left the replica healthy")
	}
	if v := metricFloat(t, h.errors.WithLabelValues("update", "Timeout")); v != 1 {
		t.Errorf("errors{update,Timeout} = %v, want 1", v)
	}
	if !strings.Contains(logs.String(), "notification lease renewal failed") {
		t.Errorf("renewal timeout log missing expected message:\n%s", logs.String())
	}

	h.ok()
	if _, err := c.Get(outerCtx, DefaultLeaderElectionID, metav1.GetOptions{}); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("Get error = %v, want context.DeadlineExceeded", err)
	}
	if h.isHealthy() {
		t.Error("Get deadline exceeded left the replica healthy")
	}
	if v := metricFloat(t, h.errors.WithLabelValues("get", "Timeout")); v != 1 {
		t.Errorf("errors{get,Timeout} = %v, want 1", v)
	}

	h.ok()
	stopCtx, cancel := context.WithCancel(context.Background())
	cancel()
	stopping := observedLeaseClient{
		LeaseInterface: failingLeaseClient{
			getErr:    context.Canceled,
			createErr: context.Canceled,
			updateErr: context.Canceled,
		},
		health:  h,
		stopCtx: stopCtx,
	}
	_, _ = stopping.Update(stopCtx, notificationLease(), metav1.UpdateOptions{})
	_, _ = stopping.Get(stopCtx, DefaultLeaderElectionID, metav1.GetOptions{})
	_, _ = stopping.Create(stopCtx, notificationLease(), metav1.CreateOptions{})
	if !h.isHealthy() {
		t.Error("cancelling the outer stop context made the replica unhealthy")
	}
	if v := metricFloat(t, h.errors.WithLabelValues("update", "Canceled")); v != 0 {
		t.Errorf("errors{update,Canceled} = %v, want 0 after stop", v)
	}
}

// Deleting the Lease at runtime first makes Update return NotFound and then
// Create return Forbidden. Both errors must log right away with their hints
// even inside a long log interval, and renewal errors must not claim this
// replica already sends no notifications.
func TestLeaseHealthRuntimeDeletionLogsHints(t *testing.T) {
	var logs lockedBuffer
	h := newLeaseHealth(LeaderElectionConfig{
		LeaseName:        DefaultLeaderElectionID,
		LeaseNamespace:   DefaultLeaderElectionNamespace,
		Identity:         "replica-a",
		ErrorLogInterval: time.Minute,
		Logger:           slog.New(slog.NewJSONHandler(&logs, nil)),
	})
	store := newFakeLeaseStore()
	ctx := context.Background()
	c := observedLeaseClient{
		LeaseInterface: store.Leases(DefaultLeaderElectionNamespace),
		health:         h,
		stopCtx:        ctx,
	}

	lease := notificationLease()
	lease.ResourceVersion = "1"
	if _, err := c.Update(ctx, lease, metav1.UpdateOptions{}); err == nil {
		t.Fatal("update of a deleted Lease succeeded")
	}
	if _, err := c.Create(ctx, notificationLease(), metav1.CreateOptions{}); err == nil {
		t.Fatal("create of the missing Lease succeeded")
	}

	out := logs.String()
	if n := strings.Count(out, `"level":"ERROR"`); n != 2 {
		t.Fatalf("got %d error logs, want 2 (immediate logs for both operations):\n%s", n, out)
	}
	if !strings.Contains(out, "notification lease renewal failed") ||
		!strings.Contains(out, `"operation":"update"`) ||
		!strings.Contains(out, "the Lease was deleted") {
		t.Errorf("deletion update log lacks renewal message or hint:\n%s", out)
	}
	if !strings.Contains(out, `"operation":"create"`) ||
		!strings.Contains(out, "the Lease doesn't exist") {
		t.Errorf("create log lacks missing-Lease hint:\n%s", out)
	}
	if v := metricFloat(t, h.errors.WithLabelValues("update", "NotFound")); v != 1 {
		t.Errorf("errors{update,NotFound} = %v, want 1", v)
	}
	if v := metricFloat(t, h.errors.WithLabelValues("create", "Forbidden")); v != 1 {
		t.Errorf("errors{create,Forbidden} = %v, want 1", v)
	}
}

// metricFloat returns the value of a single gauge or counter.
func metricFloat(t *testing.T, c prometheus.Collector) float64 {
	t.Helper()
	ch := make(chan prometheus.Metric, 1)
	c.Collect(ch)
	close(ch)
	m := <-ch
	if m == nil {
		t.Fatal("collector produced no metric")
	}
	var out dto.Metric
	if err := m.Write(&out); err != nil {
		t.Fatal(err)
	}
	if g := out.GetGauge(); g != nil {
		return g.GetValue()
	}
	return out.GetCounter().GetValue()
}

// A follower whose clock disagrees with the leader's still counts as healthy
// while the Lease keeps changing, and a Lease nobody renews doesn't make it
// healthy.
func TestLeaseHealthFollowerClockSkew(t *testing.T) {
	h := newLeaseHealth(LeaderElectionConfig{
		LeaseName:        DefaultLeaderElectionID,
		LeaseNamespace:   DefaultLeaderElectionNamespace,
		Identity:         "replica-b",
		ErrorLogInterval: time.Minute,
		Logger:           slog.New(slog.DiscardHandler),
	})
	holder := "replica-a"
	dur := int32(15)
	past := metav1.NewMicroTime(time.Now().Add(-time.Hour))
	lease := notificationLease()
	lease.ResourceVersion = "1"
	lease.Spec = coordinationv1.LeaseSpec{HolderIdentity: &holder, LeaseDurationSeconds: &dur, RenewTime: &past}

	h.observe(lease)
	if !h.isHealthy() {
		t.Fatal("first read of a Lease held by another replica isn't healthy")
	}
	h.fail("update", errors.New("simulated"))
	h.observe(lease)
	if h.isHealthy() {
		t.Fatal("an unchanged, expired Lease made the replica healthy again")
	}
	lease.ResourceVersion = "2"
	h.observe(lease)
	if !h.isHealthy() {
		t.Fatal("a renewed Lease with a skewed renewTime isn't healthy")
	}
}
