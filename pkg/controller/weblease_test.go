package controller

import (
	"bytes"
	"context"
	"log/slog"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/go-logr/logr"
	"github.com/prometheus/client_golang/prometheus"
	coordinationv1 "k8s.io/api/coordination/v1"
	rbacv1 "k8s.io/api/rbac/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/rest"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"

	"github.com/axolotlcloud/jita/internal/web"
)

func TestWebNotificationLeaseNameMatchesWebDefault(t *testing.T) {
	if DefaultWebNotificationLease != web.DefaultLeaderElectionID {
		t.Fatalf("DefaultWebNotificationLease = %q, jita-web uses %q", DefaultWebNotificationLease, web.DefaultLeaderElectionID)
	}
}

func TestWebNotificationLeaseEnsure(t *testing.T) {
	ctx := context.Background()
	scheme := runtime.NewScheme()
	if err := coordinationv1.AddToScheme(scheme); err != nil {
		t.Fatal(err)
	}
	key := types.NamespacedName{Namespace: "jita-system", Name: DefaultWebNotificationLease}

	c := fake.NewClientBuilder().WithScheme(scheme).Build()
	w := &WebNotificationLease{Reader: c, Writer: c, Key: key}
	created, err := w.Ensure(ctx)
	if err != nil || !created {
		t.Fatalf("Ensure on a missing Lease = (%v, %v), want (true, nil)", created, err)
	}
	var got coordinationv1.Lease
	if err := c.Get(ctx, key, &got); err != nil {
		t.Fatalf("get created Lease: %v", err)
	}
	if got.Labels["app.kubernetes.io/name"] != "jita-web" || got.Labels["app.kubernetes.io/managed-by"] != "jita-controller" {
		t.Errorf("created Lease labels = %v", got.Labels)
	}
	if got.Spec.HolderIdentity != nil {
		t.Errorf("created Lease holder = %q, want unset", *got.Spec.HolderIdentity)
	}

	// An existing Lease, held by a replica, is left alone.
	holder := "jita-web-0"
	held := &coordinationv1.Lease{
		ObjectMeta: metav1.ObjectMeta{Name: key.Name, Namespace: key.Namespace},
		Spec:       coordinationv1.LeaseSpec{HolderIdentity: &holder},
	}
	c = fake.NewClientBuilder().WithScheme(scheme).WithObjects(held).Build()
	w = &WebNotificationLease{Reader: c, Writer: c, Key: key}
	created, err = w.Ensure(ctx)
	if err != nil || created {
		t.Fatalf("Ensure on an existing Lease = (%v, %v), want (false, nil)", created, err)
	}
	if err := c.Get(ctx, key, &got); err != nil {
		t.Fatal(err)
	}
	if got.Spec.HolderIdentity == nil || *got.Spec.HolderIdentity != holder || len(got.Labels) != 0 {
		t.Errorf("existing Lease changed: holder=%v labels=%v", got.Spec.HolderIdentity, got.Labels)
	}

	// A concurrent replica created the Lease between this replica's Get and
	// Create; AlreadyExists is a normal race and not an error.
	empty := fake.NewClientBuilder().WithScheme(scheme).Build()
	w = &WebNotificationLease{Reader: empty, Writer: createAlreadyExistsClient{Client: empty}, Key: key}
	created, err = w.Ensure(ctx)
	if err != nil || created {
		t.Fatalf("Ensure when a concurrent create won = (%v, %v), want (false, nil)", created, err)
	}
}

type createAlreadyExistsClient struct {
	client.Client
}

func (createAlreadyExistsClient) Create(context.Context, client.Object, ...client.CreateOption) error {
	return apierrors.NewAlreadyExists(schema.GroupResource{Group: coordinationv1.GroupName, Resource: "leases"}, DefaultWebNotificationLease)
}

type blockingGetReader struct {
	client.Reader
}

func (blockingGetReader) Get(ctx context.Context, _ client.ObjectKey, _ client.Object, _ ...client.GetOption) error {
	<-ctx.Done()
	return ctx.Err()
}

// Start bounds each Ensure attempt so a stalled API request times out and the
// next tick retries, even though the manager context is still active.
func TestWebNotificationLeaseStartAttemptTimeout(t *testing.T) {
	logs := &syncBuffer{}
	w := &WebNotificationLease{
		Reader:   blockingGetReader{},
		Key:      types.NamespacedName{Namespace: "jita-system", Name: DefaultWebNotificationLease},
		Interval: 100 * time.Millisecond,
		Log:      logr.FromSlogHandler(slog.NewJSONHandler(logs, nil)),
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- w.Start(ctx) }()

	waitFor(t, "Start to retry after a per-attempt timeout", 3*time.Second, func() bool {
		return strings.Count(logs.String(), "can't ensure the jita-web notification Lease") >= 2
	})
	if !strings.Contains(logs.String(), context.DeadlineExceeded.Error()) {
		t.Errorf("Start logs lack a deadline exceeded error:\n%s", logs.String())
	}

	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("Start returned %v", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("Start didn't stop after context cancellation")
	}
}

// TestWebNotificationLease runs jita-web's notification leader election under
// the shipped jita-web RBAC with no Lease, as in an Argo CD install, which
// never syncs Leases. jita-web can't create the Lease, so it must say so
// loudly; once jita-controller creates it under the shipped controller RBAC,
// jita-web must acquire it.
func TestWebNotificationLease(t *testing.T) {
	cfg, adminClient, scheme := startTestEnv(t)
	ctx := context.Background()

	var webRole, webLeaseRole rbacv1.Role
	var webRoleBinding, webLeaseRoleBinding rbacv1.RoleBinding
	var webClusterRole rbacv1.ClusterRole
	var webClusterRoleBinding rbacv1.ClusterRoleBinding
	applyManifestYAML(t, ctx, adminClient, filepath.Join("..", "..", "deploy", "web", "rbac.yaml"),
		&webRole, &webRoleBinding, &webLeaseRole, &webLeaseRoleBinding, &webClusterRole, &webClusterRoleBinding)
	var ctrlRole, leaderRole rbacv1.Role
	var ctrlRoleBinding, leaderRoleBinding rbacv1.RoleBinding
	var ctrlClusterRole rbacv1.ClusterRole
	var ctrlClusterRoleBinding rbacv1.ClusterRoleBinding
	applyManifestYAML(t, ctx, adminClient, filepath.Join("..", "..", "deploy", "rbac", "controller_rbac.yaml"),
		&ctrlRole, &ctrlRoleBinding, &leaderRole, &leaderRoleBinding, &ctrlClusterRole, &ctrlClusterRoleBinding)

	webREST := rest.CopyConfig(cfg)
	webREST.Impersonate = rest.ImpersonationConfig{
		UserName: webUsername,
		Groups:   []string{"system:serviceaccounts", "system:serviceaccounts:jita-system"},
	}
	webKube, err := kubernetes.NewForConfig(webREST)
	if err != nil {
		t.Fatalf("create jita-web clientset: %v", err)
	}

	logs := &syncBuffer{}
	reg := prometheus.NewRegistry()
	acquired := make(chan struct{})
	var acquiredOnce sync.Once
	leader := web.StartNotificationLeader(nil, web.LeaderElectionConfig{
		Client:           webKube.CoordinationV1(),
		LeaseName:        web.DefaultLeaderElectionID,
		LeaseNamespace:   web.DefaultLeaderElectionNamespace,
		Identity:         "jita-web-lease-test",
		LeaseDuration:    2 * time.Second,
		RenewDeadline:    1 * time.Second,
		RetryPeriod:      100 * time.Millisecond,
		ErrorLogInterval: 300 * time.Millisecond,
		Logger:           slog.New(slog.NewJSONHandler(logs, nil)),
		Registerer:       reg,
		OnLeadingChanged: func(leadCtx context.Context) {
			if leadCtx != nil {
				acquiredOnce.Do(func() { close(acquired) })
			}
		},
	})
	t.Cleanup(func() {
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		leader.Shutdown(shutdownCtx, shutdownCtx, nil, nil, nil)
	})

	// Without the Lease, jita-web logs the error again and again and reports
	// it in metrics.
	const failure = "can't acquire the notification lease"
	waitFor(t, "repeated lease error logs", 10*time.Second, func() bool {
		return strings.Count(logs.String(), failure) >= 2
	})
	out := logs.String()
	for _, want := range []string{`"level":"ERROR"`, `"operation":"create"`, `"reason":"Forbidden"`, "jita-controller creates it"} {
		if !strings.Contains(out, want) {
			t.Errorf("lease error log lacks %s:\n%s", want, out)
		}
	}
	if leader.LeaseHealthy() {
		t.Error("LeaseHealthy() = true without a Lease")
	}
	if v := metricValue(t, reg, "jita_web_notification_lease_healthy", nil); v != 0 {
		t.Errorf("jita_web_notification_lease_healthy = %v, want 0", v)
	}
	if v := metricValue(t, reg, "jita_web_notification_leader", nil); v != 0 {
		t.Errorf("jita_web_notification_leader = %v, want 0", v)
	}
	if v := metricValue(t, reg, "jita_web_notification_lease_errors_total", map[string]string{"operation": "create", "reason": "Forbidden"}); v < 2 {
		t.Errorf("jita_web_notification_lease_errors_total{operation=create,reason=Forbidden} = %v, want at least 2", v)
	}
	select {
	case <-acquired:
		t.Fatal("jita-web acquired a Lease it can't create")
	default:
	}

	// jita-controller creates the missing Lease under its shipped RBAC.
	ctrlClient := impersonatedClient(t, cfg, scheme, testControllerUsername, "system:serviceaccounts", "system:serviceaccounts:jita-system")
	ensureCtx, stopEnsure := context.WithCancel(ctx)
	ensureDone := make(chan error, 1)
	go func() {
		ensureDone <- (&WebNotificationLease{
			Reader:   ctrlClient,
			Writer:   ctrlClient,
			Key:      types.NamespacedName{Namespace: "jita-system", Name: DefaultWebNotificationLease},
			Interval: 100 * time.Millisecond,
			Log:      logr.Discard(),
		}).Start(ensureCtx)
	}()
	defer func() {
		stopEnsure()
		if err := <-ensureDone; err != nil {
			t.Errorf("WebNotificationLease.Start returned %v", err)
		}
	}()

	select {
	case <-acquired:
	case <-time.After(15 * time.Second):
		t.Fatalf("jita-web didn't acquire the Lease jita-controller created; logs:\n%s", logs.String())
	}
	waitFor(t, "healthy lease metrics", 5*time.Second, func() bool {
		return leader.LeaseHealthy() &&
			metricValue(t, reg, "jita_web_notification_lease_healthy", nil) == 1 &&
			metricValue(t, reg, "jita_web_notification_leader", nil) == 1
	})
	if !strings.Contains(logs.String(), "notification lease reachable again") {
		t.Errorf("no recovery log after acquiring the Lease:\n%s", logs.String())
	}

	var lease coordinationv1.Lease
	if err := adminClient.Get(ctx, types.NamespacedName{Namespace: "jita-system", Name: DefaultWebNotificationLease}, &lease); err != nil {
		t.Fatalf("get notification Lease: %v", err)
	}
	if lease.Labels["app.kubernetes.io/managed-by"] != "jita-controller" {
		t.Errorf("notification Lease labels = %v, want managed-by jita-controller", lease.Labels)
	}
	if lease.Spec.HolderIdentity == nil || *lease.Spec.HolderIdentity != "jita-web-lease-test" {
		t.Errorf("notification Lease holder = %v, want jita-web-lease-test", lease.Spec.HolderIdentity)
	}
	oldUID := lease.UID
	leaseKey := types.NamespacedName{Namespace: "jita-system", Name: DefaultWebNotificationLease}

	// Deleting the Lease at runtime, as Flux pruning does on upgrade, makes
	// jita-controller recreate it and jita-web acquire it again cleanly.
	if err := adminClient.Delete(ctx, &lease); err != nil {
		t.Fatalf("delete notification Lease: %v", err)
	}
	waitFor(t, "jita-controller to recreate the deleted Lease", 10*time.Second, func() bool {
		var recreated coordinationv1.Lease
		if err := adminClient.Get(ctx, leaseKey, &recreated); err != nil {
			return false
		}
		return recreated.UID != oldUID && recreated.Labels["app.kubernetes.io/managed-by"] == "jita-controller"
	})
	waitFor(t, "jita-web to reacquire the recreated Lease", 10*time.Second, func() bool {
		var recreated coordinationv1.Lease
		if err := adminClient.Get(ctx, leaseKey, &recreated); err != nil {
			return false
		}
		return recreated.UID != oldUID &&
			recreated.Spec.HolderIdentity != nil && *recreated.Spec.HolderIdentity == "jita-web-lease-test" &&
			leader.LeaseHealthy() &&
			metricValue(t, reg, "jita_web_notification_lease_healthy", nil) == 1 &&
			metricValue(t, reg, "jita_web_notification_leader", nil) == 1
	})
}

type syncBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *syncBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *syncBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

func waitFor(t *testing.T, desc string, timeout time.Duration, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s", desc)
		}
		time.Sleep(50 * time.Millisecond)
	}
}

// metricValue returns the value of the gauge or counter called name whose
// labels include want, or -1 if there's none.
func metricValue(t *testing.T, reg *prometheus.Registry, name string, want map[string]string) float64 {
	t.Helper()
	families, err := reg.Gather()
	if err != nil {
		t.Fatalf("gather metrics: %v", err)
	}
	for _, f := range families {
		if f.GetName() != name {
			continue
		}
	metrics:
		for _, m := range f.GetMetric() {
			labels := map[string]string{}
			for _, l := range m.GetLabel() {
				labels[l.GetName()] = l.GetValue()
			}
			for k, v := range want {
				if labels[k] != v {
					continue metrics
				}
			}
			if g := m.GetGauge(); g != nil {
				return g.GetValue()
			}
			return m.GetCounter().GetValue()
		}
	}
	return -1
}
