package web

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"slices"
	"strconv"
	"sync"
	"testing"
	"time"

	coordinationv1 "k8s.io/api/coordination/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/apimachinery/pkg/watch"
	applycoordinationv1 "k8s.io/client-go/applyconfigurations/coordination/v1"
	coordinationv1client "k8s.io/client-go/kubernetes/typed/coordination/v1"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"

	"github.com/axolotlcloud/jita/api/v1alpha1"
	"github.com/axolotlcloud/jita/internal/notify"
)

// fakeLeaseStore implements coordinationv1client.LeasesGetter with
// ResourceVersion optimistic concurrency, matching Kubernetes apiserver Lease
// semantics for multi-replica leader election tests.
type fakeLeaseStore struct {
	mu              sync.Mutex
	leases          map[types.NamespacedName]*coordinationv1.Lease
	nextRV          uint64
	updates         int
	releaseAttempts int
	failRenewals    bool
	onGet           func(store *fakeLeaseStore, ns, name string)
	onBeforeUpd     func(store *fakeLeaseStore, ns, name string, incoming *coordinationv1.Lease)
	onAfterUpd      func(store *fakeLeaseStore, ns, name string, saved *coordinationv1.Lease)
}

func newFakeLeaseStore(initial ...*coordinationv1.Lease) *fakeLeaseStore {
	s := &fakeLeaseStore{
		leases: map[types.NamespacedName]*coordinationv1.Lease{},
		nextRV: 1,
	}
	for _, l := range initial {
		cp := l.DeepCopy()
		cp.ResourceVersion = strconv.FormatUint(s.nextRV, 10)
		s.nextRV++
		s.leases[types.NamespacedName{Namespace: cp.Namespace, Name: cp.Name}] = cp
	}
	return s
}

func (s *fakeLeaseStore) Leases(namespace string) coordinationv1client.LeaseInterface {
	return &fakeLeaseClient{store: s, ns: namespace}
}

func (s *fakeLeaseStore) holder(ns, name string) string {
	s.mu.Lock()
	defer s.mu.Unlock()
	l := s.leases[types.NamespacedName{Namespace: ns, Name: name}]
	if l == nil || l.Spec.HolderIdentity == nil {
		return ""
	}
	return *l.Spec.HolderIdentity
}

func (s *fakeLeaseStore) setFailRenewals(fail bool) {
	s.mu.Lock()
	s.failRenewals = fail
	s.mu.Unlock()
}

func (s *fakeLeaseStore) getReleaseAttempts() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.releaseAttempts
}

func (s *fakeLeaseStore) setHolder(ns, name, holder string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	key := types.NamespacedName{Namespace: ns, Name: name}
	l := s.leases[key].DeepCopy()
	now := metav1.NewMicroTime(time.Now())
	dur := int32(15)
	l.Spec.HolderIdentity = &holder
	l.Spec.LeaseDurationSeconds = &dur
	l.Spec.AcquireTime = &now
	l.Spec.RenewTime = &now
	l.ResourceVersion = strconv.FormatUint(s.nextRV, 10)
	s.nextRV++
	s.leases[key] = l
}

type fakeLeaseClient struct {
	store *fakeLeaseStore
	ns    string
}

var leaseGR = schema.GroupResource{Group: coordinationv1.GroupName, Resource: "leases"}

func (c *fakeLeaseClient) Get(_ context.Context, name string, _ metav1.GetOptions) (*coordinationv1.Lease, error) {
	c.store.mu.Lock()
	hook := c.store.onGet
	c.store.mu.Unlock()
	if hook != nil {
		hook(c.store, c.ns, name)
	}
	c.store.mu.Lock()
	defer c.store.mu.Unlock()
	l, ok := c.store.leases[types.NamespacedName{Namespace: c.ns, Name: name}]
	if !ok {
		return nil, apierrors.NewNotFound(leaseGR, name)
	}
	return l.DeepCopy(), nil
}

func (c *fakeLeaseClient) Create(_ context.Context, lease *coordinationv1.Lease, _ metav1.CreateOptions) (*coordinationv1.Lease, error) {
	return nil, apierrors.NewForbidden(leaseGR, lease.Name, errors.New("create not granted to jita-web"))
}

func (c *fakeLeaseClient) Update(_ context.Context, lease *coordinationv1.Lease, _ metav1.UpdateOptions) (*coordinationv1.Lease, error) {
	c.store.mu.Lock()
	beforeHook := c.store.onBeforeUpd
	afterHook := c.store.onAfterUpd
	c.store.mu.Unlock()
	if beforeHook != nil {
		beforeHook(c.store, c.ns, lease.Name, lease)
	}
	isRelease := lease.Spec.HolderIdentity == nil || *lease.Spec.HolderIdentity == ""
	c.store.mu.Lock()
	if isRelease {
		c.store.releaseAttempts++
	}
	if !isRelease && c.store.failRenewals {
		c.store.mu.Unlock()
		return nil, apierrors.NewServiceUnavailable("simulated lease renewal failure")
	}
	key := types.NamespacedName{Namespace: c.ns, Name: lease.Name}
	cur, ok := c.store.leases[key]
	if !ok {
		c.store.mu.Unlock()
		return nil, apierrors.NewNotFound(leaseGR, lease.Name)
	}
	if lease.ResourceVersion != cur.ResourceVersion {
		c.store.mu.Unlock()
		return nil, apierrors.NewConflict(leaseGR, lease.Name, fmt.Errorf("resourceVersion mismatch: got %q want %q", lease.ResourceVersion, cur.ResourceVersion))
	}
	cp := lease.DeepCopy()
	cp.Namespace = c.ns
	cp.ResourceVersion = strconv.FormatUint(c.store.nextRV, 10)
	c.store.nextRV++
	c.store.updates++
	c.store.leases[key] = cp
	saved := cp.DeepCopy()
	c.store.mu.Unlock()
	if afterHook != nil {
		afterHook(c.store, c.ns, lease.Name, saved)
	}
	return saved, nil
}

func (c *fakeLeaseClient) Delete(context.Context, string, metav1.DeleteOptions) error {
	return errors.New("not implemented")
}
func (c *fakeLeaseClient) DeleteCollection(context.Context, metav1.DeleteOptions, metav1.ListOptions) error {
	return errors.New("not implemented")
}
func (c *fakeLeaseClient) List(context.Context, metav1.ListOptions) (*coordinationv1.LeaseList, error) {
	return nil, errors.New("not implemented")
}
func (c *fakeLeaseClient) Watch(context.Context, metav1.ListOptions) (watch.Interface, error) {
	return nil, errors.New("not implemented")
}
func (c *fakeLeaseClient) Patch(context.Context, string, types.PatchType, []byte, metav1.PatchOptions, ...string) (*coordinationv1.Lease, error) {
	return nil, errors.New("not implemented")
}
func (c *fakeLeaseClient) Apply(context.Context, *applycoordinationv1.LeaseApplyConfiguration, metav1.ApplyOptions) (*coordinationv1.Lease, error) {
	return nil, errors.New("not implemented")
}

type testReplica struct {
	id           string
	srv          *Server
	disp         *notify.Dispatcher
	rec          *recorder
	leader       *NotificationLeader
	cancelWorker context.CancelFunc
	closed       bool
}

func (r *testReplica) shutdown(t *testing.T) {
	t.Helper()
	if r.closed {
		return
	}
	r.closed = true
	drainCtx, cancelDrain := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancelDrain()
	releaseCtx, cancelRelease := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancelRelease()
	r.leader.Shutdown(drainCtx, releaseCtx, r.srv, r.disp, nil)
	r.cancelWorker()
}

func (r *testReplica) events() []notify.Event {
	r.rec.mu.Lock()
	defer r.rec.mu.Unlock()
	return slices.Clone(r.rec.events)
}

type replicaTiming struct {
	leaseDuration time.Duration
	renewDeadline time.Duration
	retryPeriod   time.Duration
}

func startTestReplicasWithNotifier(
	t *testing.T,
	n int,
	leaseStore *fakeLeaseStore,
	timing replicaTiming,
	makeNotifier func(id string) (notify.Notifier, *recorder),
) []*testReplica {
	t.Helper()
	if timing.leaseDuration == 0 {
		timing = replicaTiming{
			leaseDuration: 2 * time.Second,
			renewDeadline: 1 * time.Second,
			retryPeriod:   50 * time.Millisecond,
		}
	}
	scheme := runtime.NewScheme()
	if err := v1alpha1.AddToScheme(scheme); err != nil {
		t.Fatal(err)
	}
	baseClient := fake.NewClientBuilder().WithScheme(scheme).
		WithObjects(testCatalog(), testAccessProvider()).
		WithStatusSubresource(&v1alpha1.AccessRequest{}, &v1alpha1.AccessProvider{}, &v1alpha1.TalosUpgrade{}).Build()

	replicas := make([]*testReplica, n)
	for i := range n {
		cfg := &Config{
			BaseURL: testBaseURL,
			Sources: []SourceConfig{{
				Name:        testSource,
				DisplayName: "Example",
				OIDC:        &OIDCConfig{Issuer: testIssuer, ClientID: "jita"},
			}},
			Session: SessionConfig{KeyFile: "unused"},
		}
		if err := cfg.setDefaultsAndValidate(); err != nil {
			t.Fatal(err)
		}
		id := fmt.Sprintf("jita-web-%d", i)
		var notif notify.Notifier
		var rec *recorder
		if makeNotifier != nil {
			notif, rec = makeNotifier(id)
		} else {
			rec = &recorder{}
			notif = rec
		}
		disp := notify.NewDispatcher(slog.New(slog.DiscardHandler), nil, notif)
		srv, err := New(Options{
			Config:         cfg,
			Store:          Store{Cache: baseClient, API: baseClient, Writer: baseClient},
			Authenticators: map[string]Authenticator{testSource: &fakeAuth{}},
			Notifier:       disp,
			LeaderElection: true,
			SessionKeys:    []byte("0123456789abcdef0123456789abcdef-test-key"),
			WriterUsername: "system:serviceaccount:jita-system:jita-web",
			Now:            func() time.Time { return testNow },
		})
		if err != nil {
			t.Fatal(err)
		}
		workerCtx, cancelWorker := context.WithCancel(context.Background())
		srv.StartNotifications(workerCtx)

		leader := StartNotificationLeader(nil, LeaderElectionConfig{
			Client:           leaseStore,
			LeaseName:        DefaultLeaderElectionID,
			LeaseNamespace:   DefaultLeaderElectionNamespace,
			Identity:         id,
			LeaseDuration:    timing.leaseDuration,
			RenewDeadline:    timing.renewDeadline,
			RetryPeriod:      timing.retryPeriod,
			OnLeadingChanged: srv.SetNotificationLeadership,
		})

		r := &testReplica{
			id:           id,
			srv:          srv,
			disp:         disp,
			rec:          rec,
			leader:       leader,
			cancelWorker: cancelWorker,
		}
		t.Cleanup(func() { r.shutdown(t) })
		replicas[i] = r
	}
	return replicas
}

func waitForLeader(t *testing.T, replicas []*testReplica, exclude string) *testReplica {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		var leaders []*testReplica
		for _, r := range replicas {
			if !r.closed && r.srv.IsNotificationLeader() {
				leaders = append(leaders, r)
			}
		}
		if len(leaders) == 1 && leaders[0].id != exclude {
			return leaders[0]
		}
		time.Sleep(15 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for a single leader (excluding %q)", exclude)
	return nil
}

func waitForCondition(t *testing.T, desc string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(15 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for %s", desc)
}

type gatedNotifier struct {
	mu          sync.Mutex
	onNotify    func(ctx context.Context, ev notify.Event) error
	delivered   []notify.Event
	holdersSeen []string
}

func (g *gatedNotifier) Name() string { return "gated" }

func (g *gatedNotifier) Notify(ctx context.Context, ev notify.Event) error {
	if g.onNotify != nil {
		if err := g.onNotify(ctx, ev); err != nil {
			return err
		}
	}
	g.mu.Lock()
	g.delivered = append(g.delivered, ev)
	g.mu.Unlock()
	return nil
}

func TestNotificationLeaderElection(t *testing.T) {
	newSeededLeaseStore := func() *fakeLeaseStore {
		return newFakeLeaseStore(&coordinationv1.Lease{
			ObjectMeta: metav1.ObjectMeta{
				Name:      DefaultLeaderElectionID,
				Namespace: DefaultLeaderElectionNamespace,
			},
		})
	}

	t.Run("only the leader sends with 3 replicas", func(t *testing.T) {
		leaseStore := newSeededLeaseStore()
		replicas := startTestReplicasWithNotifier(t, 3, leaseStore, replicaTiming{}, nil)
		leader := waitForLeader(t, replicas, "")

		// Every replica (including followers) keeps serving the UI/health endpoints.
		for _, r := range replicas {
			req := httptest.NewRequest(http.MethodGet, "/healthz", nil)
			rec := httptest.NewRecorder()
			r.srv.Handler().ServeHTTP(rec, req)
			if rec.Code != http.StatusOK {
				t.Fatalf("replica %s /healthz = %d, want 200", r.id, rec.Code)
			}
		}

		pending := testRequest("pod-exec-race", "pod-exec", "app", v1alpha1.PhasePending, "debug the race")
		approved := pending.DeepCopy()
		approved.Status.Phase = v1alpha1.PhaseApproved
		approved.Status.Approvals = []v1alpha1.Approval{{
			By:          "sso:sub-erin",
			At:          metav1.NewTime(testNow),
			Entry:       "sso-erin",
			DisplayName: "Erin",
		}}

		// Fan out live Add and Update events concurrently to all 3 replicas.
		fireAll := func(oldObj, newObj *v1alpha1.AccessRequest) {
			start := make(chan struct{})
			var wg sync.WaitGroup
			for _, r := range replicas {
				wg.Add(1)
				go func(r *testReplica) {
					defer wg.Done()
					<-start
					r.srv.OnRequestEvent(oldObj, newObj, false)
				}(r)
			}
			close(start)
			wg.Wait()
		}
		fireAll(nil, pending)
		fireAll(pending, approved)

		waitForCondition(t, "leader delivers both notifications", func() bool {
			return len(leader.events()) == 2
		})
		for _, r := range replicas {
			r.shutdown(t)
		}

		total := 0
		for _, r := range replicas {
			evs := r.events()
			total += len(evs)
			if r == leader {
				if len(evs) != 2 || evs[0].Kind != notify.EventCreated || evs[1].Kind != notify.EventDecided || evs[1].Outcome != "Approved" {
					t.Fatalf("leader %s events = %+v, want [created, Approved]", r.id, evs)
				}
			} else if len(evs) != 0 {
				t.Fatalf("follower %s sent %d notifications, want 0: %+v", r.id, len(evs), evs)
			}
		}
		if total != 2 {
			t.Fatalf("total notifications across 3 replicas = %d, want 2", total)
		}
	})

	t.Run("failover does not resend old requests", func(t *testing.T) {
		leaseStore := newSeededLeaseStore()
		replicas := startTestReplicasWithNotifier(t, 3, leaseStore, replicaTiming{}, nil)
		leader1 := waitForLeader(t, replicas, "")

		// Existing request from initial list must not notify on any replica.
		existing := testRequest("pod-exec-old", "pod-exec", "app", v1alpha1.PhasePending, "existed before")
		for _, r := range replicas {
			r.srv.OnRequestEvent(nil, existing, true)
		}

		// Live request created before failover notifies only on leader1.
		before := testRequest("pod-exec-before", "pod-exec", "app", v1alpha1.PhasePending, "created before failover")
		for _, r := range replicas {
			r.srv.OnRequestEvent(nil, before, false)
		}
		waitForCondition(t, "leader1 delivers created notification", func() bool {
			return len(leader1.events()) == 1
		})

		// Fail over by shutting down leader1 cleanly (releasing the lease).
		leader1.shutdown(t)
		leader2 := waitForLeader(t, replicas, leader1.id)

		// Informer resync (old == cur) after takeover must not resend old requests.
		for _, r := range replicas {
			if r.closed {
				continue
			}
			r.srv.OnRequestEvent(existing, existing, false)
			r.srv.OnRequestEvent(before, before, false)
		}

		// New live transitions after takeover notify once on leader2.
		beforeApproved := before.DeepCopy()
		beforeApproved.Status.Phase = v1alpha1.PhaseApproved
		beforeApproved.Status.Approvals = []v1alpha1.Approval{{
			By:    "sso:sub-erin",
			At:    metav1.NewTime(testNow),
			Entry: "sso-erin",
		}}
		after := testRequest("pod-exec-after", "pod-exec", "app", v1alpha1.PhasePending, "created after failover")
		for _, r := range replicas {
			if r.closed {
				continue
			}
			r.srv.OnRequestEvent(before, beforeApproved, false)
			r.srv.OnRequestEvent(nil, after, false)
		}

		waitForCondition(t, "leader2 delivers post-failover notifications", func() bool {
			return len(leader2.events()) == 2
		})
		for _, r := range replicas {
			r.shutdown(t)
		}

		l1Events := leader1.events()
		if len(l1Events) != 1 || l1Events[0].Kind != notify.EventCreated || l1Events[0].Name != before.Name {
			t.Fatalf("leader1 events = %+v, want [created:%s]", l1Events, before.Name)
		}
		l2Events := leader2.events()
		if len(l2Events) != 2 ||
			l2Events[0].Kind != notify.EventDecided || l2Events[0].Name != before.Name || l2Events[0].Outcome != "Approved" ||
			l2Events[1].Kind != notify.EventCreated || l2Events[1].Name != after.Name {
			t.Fatalf("leader2 events = %+v, want [Approved:%s, created:%s]", l2Events, before.Name, after.Name)
		}
		for _, r := range replicas {
			if r != leader1 && r != leader2 && len(r.events()) != 0 {
				t.Fatalf("follower %s sent %+v, want none", r.id, r.events())
			}
		}
	})

	t.Run("production shutdown drains gated notifier while holding lease then releases", func(t *testing.T) {
		leaseStore := newSeededLeaseStore()
		inFirstDelivery := make(chan struct{})
		unblockDelivery := make(chan struct{})
		var firstOnce sync.Once
		var gn *gatedNotifier
		gn = &gatedNotifier{
			onNotify: func(ctx context.Context, _ notify.Event) error {
				firstOnce.Do(func() {
					close(inFirstDelivery)
					select {
					case <-unblockDelivery:
					case <-ctx.Done():
					}
				})
				holder := leaseStore.holder(DefaultLeaderElectionNamespace, DefaultLeaderElectionID)
				gn.mu.Lock()
				gn.holdersSeen = append(gn.holdersSeen, holder)
				gn.mu.Unlock()
				return ctx.Err()
			},
		}

		replicas := startTestReplicasWithNotifier(t, 1, leaseStore, replicaTiming{}, func(string) (notify.Notifier, *recorder) {
			return gn, &recorder{}
		})
		r := replicas[0]
		waitForLeader(t, replicas, "")

		req1 := testRequest("pod-exec-drain-1", "pod-exec", "app", v1alpha1.PhasePending, "first")
		req2 := testRequest("pod-exec-drain-2", "pod-exec", "app", v1alpha1.PhasePending, "second")
		req3 := testRequest("pod-exec-drain-3", "pod-exec", "app", v1alpha1.PhasePending, "after stop")

		// Informer handler must stay non-blocking while real delivery is gated.
		doneEnqueue := make(chan struct{})
		go func() {
			r.srv.OnRequestEvent(nil, req1, false)
			r.srv.OnRequestEvent(nil, req2, false)
			close(doneEnqueue)
		}()
		select {
		case <-doneEnqueue:
		case <-time.After(time.Second):
			t.Fatal("OnRequestEvent blocked while notifier delivery was stalled")
		}
		select {
		case <-inFirstDelivery:
		case <-time.After(2 * time.Second):
			t.Fatal("gated notifier did not start delivering req1")
		}

		// Run the exact production Shutdown path while req1 is in-flight and req2 is queued.
		informerStopped := make(chan struct{})
		shutdownDone := make(chan struct{})
		go func() {
			defer close(shutdownDone)
			drainCtx, cancelDrain := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancelDrain()
			releaseCtx, cancelRelease := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancelRelease()
			r.leader.Shutdown(drainCtx, releaseCtx, r.srv, r.disp, func() { close(informerStopped) })
			r.cancelWorker()
		}()

		// Wait until intake and informers have stopped, while real delivery is still draining.
		select {
		case <-informerStopped:
		case <-time.After(2 * time.Second):
			t.Fatal("production shutdown did not stop intake and informers")
		}
		// While dispatcher is still draining req1 and req2, the Lease must remain held
		// by this replica, and new events must be ignored.
		if got := leaseStore.holder(DefaultLeaderElectionNamespace, DefaultLeaderElectionID); got != r.id {
			t.Fatalf("lease holder while draining dispatcher = %q, want %q", got, r.id)
		}
		r.srv.OnRequestEvent(nil, req3, false)

		// Unblock real delivery and wait for production Shutdown to finish.
		close(unblockDelivery)
		select {
		case <-shutdownDone:
		case <-time.After(5 * time.Second):
			t.Fatal("production shutdown timed out")
		}
		r.closed = true

		gn.mu.Lock()
		delivered := slices.Clone(gn.delivered)
		holders := slices.Clone(gn.holdersSeen)
		gn.mu.Unlock()

		if len(delivered) != 2 || delivered[0].Name != req1.Name || delivered[1].Name != req2.Name {
			t.Fatalf("delivered events = %+v, want [%s, %s] (and not %s)", delivered, req1.Name, req2.Name, req3.Name)
		}
		if len(holders) != 2 || holders[0] != r.id || holders[1] != r.id {
			t.Fatalf("lease holder observed during delivery = %v, want [%q, %q]", holders, r.id, r.id)
		}
		if got := leaseStore.holder(DefaultLeaderElectionNamespace, DefaultLeaderElectionID); got != "" {
			t.Fatalf("lease holder after production shutdown = %q, want empty (released)", got)
		}
	})

	t.Run("leadership loss cancels in-flight retry and drops queued sends", func(t *testing.T) {
		var (
			mu          sync.Mutex
			received    []string
			attempt1Hit = make(chan struct{})
			probeHit    = make(chan struct{})
			hit1Once    sync.Once
			probeOnce   sync.Once
		)
		webhookSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			b, _ := io.ReadAll(r.Body)
			var p notify.WebhookPayload
			_ = json.Unmarshal(b, &p)
			mu.Lock()
			received = append(received, p.Request.Name)
			mu.Unlock()
			if p.Request.Name == "live-probe" {
				probeOnce.Do(func() { close(probeHit) })
				w.WriteHeader(http.StatusOK)
				return
			}
			hit1Once.Do(func() { close(attempt1Hit) })
			// Trigger a long retry wait (30s) that must be cancelled on leadership loss.
			w.Header().Set("Retry-After", "30")
			w.WriteHeader(http.StatusTooManyRequests)
		}))
		defer webhookSrv.Close()

		leaseStore := newSeededLeaseStore()
		replicas := startTestReplicasWithNotifier(t, 1, leaseStore, replicaTiming{
			leaseDuration: 1 * time.Second,
			renewDeadline: 300 * time.Millisecond,
			retryPeriod:   50 * time.Millisecond,
		}, func(string) (notify.Notifier, *recorder) {
			return notify.NewWebhook("ops", webhookSrv.URL, nil), &recorder{}
		})
		r := replicas[0]
		waitForLeader(t, replicas, "")

		req1 := testRequest("pod-exec-loss-1", "pod-exec", "app", v1alpha1.PhasePending, "first")
		req2 := testRequest("pod-exec-loss-2", "pod-exec", "app", v1alpha1.PhasePending, "queued second")
		r.srv.OnRequestEvent(nil, req1, false)
		r.srv.OnRequestEvent(nil, req2, false)

		select {
		case <-attempt1Hit:
		case <-time.After(2 * time.Second):
			t.Fatal("first webhook attempt did not execute")
		}

		// Fail renewals ONLY while allowing (and recording) any release update so a
		// ReleaseOnCancel=true regression is caught immediately.
		leaseStore.setFailRenewals(true)
		waitForCondition(t, "replica loses leadership after renewal failure", func() bool {
			return !r.srv.IsNotificationLeader()
		})

		// Before Shutdown/Close is called:
		// 1. Involuntary loss must not have attempted any automatic release.
		if got := leaseStore.getReleaseAttempts(); got != 0 {
			t.Fatalf("involuntary leadership loss made %d lease release attempts, want 0", got)
		}
		if got := leaseStore.holder(DefaultLeaderElectionNamespace, DefaultLeaderElectionID); got != r.id {
			t.Fatalf("lease holder after involuntary loss = %q, want %q (left to expire)", got, r.id)
		}
		// 2. Sending a fresh live-context event must succeed immediately without
		//    calling Close, proving leadership cancellation aborted req1's 30s
		//    retry wait and dropped queued req2.
		r.disp.SendContext(context.Background(), notify.Event{
			Kind:      notify.EventCreated,
			Name:      "live-probe",
			Requester: "agents/build-agent",
			Grant:     "pod-exec",
			Reason:    "probe",
			URL:       testBaseURL + "/requests/live-probe",
			Time:      testNow,
		})
		select {
		case <-probeHit:
		case <-time.After(2 * time.Second):
			t.Fatal("live-probe did not deliver after leadership loss (old 30s retry wait was not cancelled)")
		}

		mu.Lock()
		gotReceived := slices.Clone(received)
		mu.Unlock()
		wantReceived := []string{req1.Name, "live-probe"}
		if !slices.Equal(gotReceived, wantReceived) {
			t.Fatalf("webhook received %v, want %v (req1 not retried and req2 dropped)", gotReceived, wantReceived)
		}

		r.shutdown(t)
	})

	t.Run("shutdown with retry longer than drain budget still explicitly releases lease", func(t *testing.T) {
		attempt1Hit := make(chan struct{})
		var hitOnce sync.Once
		webhookSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			hitOnce.Do(func() { close(attempt1Hit) })
			w.Header().Set("Retry-After", "30")
			w.WriteHeader(http.StatusTooManyRequests)
		}))
		defer webhookSrv.Close()

		leaseStore := newSeededLeaseStore()
		replicas := startTestReplicasWithNotifier(t, 1, leaseStore, replicaTiming{}, func(string) (notify.Notifier, *recorder) {
			return notify.NewWebhook("ops", webhookSrv.URL, nil), &recorder{}
		})
		r := replicas[0]
		waitForLeader(t, replicas, "")

		r.srv.OnRequestEvent(nil, testRequest("pod-exec-slow-retry", "pod-exec", "app", v1alpha1.PhasePending, "slow retry"), false)
		select {
		case <-attempt1Hit:
		case <-time.After(2 * time.Second):
			t.Fatal("first webhook attempt did not run")
		}

		// Drain budget (150ms) is much shorter than the 30s retry wait, while release
		// gets its own reserved budget (2s) and must still explicitly release the Lease.
		drainCtx, cancelDrain := context.WithTimeout(context.Background(), 150*time.Millisecond)
		defer cancelDrain()
		releaseCtx, cancelRelease := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancelRelease()
		r.leader.Shutdown(drainCtx, releaseCtx, r.srv, r.disp, nil)
		r.cancelWorker()
		r.closed = true

		if drainCtx.Err() == nil {
			t.Fatal("expected drainCtx to expire during 30s retry wait")
		}
		if got := leaseStore.holder(DefaultLeaderElectionNamespace, DefaultLeaderElectionID); got != "" {
			t.Fatalf("lease holder after drain timeout = %q, want empty (explicitly released)", got)
		}
	})

	t.Run("shutdown racing a finishing acquisition still releases lease", func(t *testing.T) {
		leaseStore := newSeededLeaseStore()
		writtenToStore := make(chan struct{})
		allowUpdateReturn := make(chan struct{})
		var trapOnce sync.Once
		leaseStore.onAfterUpd = func(_ *fakeLeaseStore, _, _ string, saved *coordinationv1.Lease) {
			if saved.Spec.HolderIdentity != nil && *saved.Spec.HolderIdentity != "" {
				trapOnce.Do(func() {
					close(writtenToStore)
					<-allowUpdateReturn
				})
			}
		}

		replicas := startTestReplicasWithNotifier(t, 1, leaseStore, replicaTiming{}, nil)
		r := replicas[0]

		// Wait until the acquisition Update has committed to the Lease store,
		// before client-go has returned from Update or run OnStartedLeading.
		select {
		case <-writtenToStore:
		case <-time.After(2 * time.Second):
			t.Fatal("initial lease acquisition did not commit")
		}
		if r.srv.IsNotificationLeader() {
			t.Fatal("expected OnStartedLeading not to have published leadership yet")
		}

		shutdownDone := make(chan struct{})
		go func() {
			defer close(shutdownDone)
			drainCtx, cancelDrain := context.WithTimeout(context.Background(), 2*time.Second)
			defer cancelDrain()
			releaseCtx, cancelRelease := context.WithTimeout(context.Background(), 2*time.Second)
			defer cancelRelease()
			r.leader.Shutdown(drainCtx, releaseCtx, r.srv, r.disp, nil)
			r.cancelWorker()
		}()

		// Let the in-flight acquisition Update return after Shutdown has started.
		close(allowUpdateReturn)
		select {
		case <-shutdownDone:
		case <-time.After(5 * time.Second):
			t.Fatal("shutdown timed out")
		}
		r.closed = true

		if got := leaseStore.holder(DefaultLeaderElectionNamespace, DefaultLeaderElectionID); got != "" {
			t.Fatalf("lease holder after shutdown racing acquisition = %q, want empty (released)", got)
		}
	})

	t.Run("release does not clear a successor Lease", func(t *testing.T) {
		// Case 1: stalled GET observes that a successor already holds the Lease.
		store1 := newSeededLeaseStore()
		store1.setHolder(DefaultLeaderElectionNamespace, DefaultLeaderElectionID, "jita-web-successor")
		updatesBefore := store1.updates
		if err := ReleaseNotificationLease(context.Background(), store1, DefaultLeaderElectionNamespace, DefaultLeaderElectionID, "jita-web-old"); err != nil {
			t.Fatalf("ReleaseNotificationLease: %v", err)
		}
		if got := store1.holder(DefaultLeaderElectionNamespace, DefaultLeaderElectionID); got != "jita-web-successor" {
			t.Fatalf("case 1 holder = %q, want jita-web-successor", got)
		}
		if store1.updates != updatesBefore {
			t.Fatalf("case 1 performed %d updates, want 0", store1.updates-updatesBefore)
		}

		// Case 2: GET sees old leader, then successor takes over before Update;
		// resourceVersion conflict triggers re-GET, sees successor, and leaves it intact.
		store2 := newSeededLeaseStore()
		store2.setHolder(DefaultLeaderElectionNamespace, DefaultLeaderElectionID, "jita-web-old")
		var injectOnce sync.Once
		store2.onBeforeUpd = func(s *fakeLeaseStore, ns, name string, _ *coordinationv1.Lease) {
			injectOnce.Do(func() {
				s.setHolder(ns, name, "jita-web-successor")
			})
		}
		if err := ReleaseNotificationLease(context.Background(), store2, DefaultLeaderElectionNamespace, DefaultLeaderElectionID, "jita-web-old"); err != nil {
			t.Fatalf("ReleaseNotificationLease on conflict race: %v", err)
		}
		if got := store2.holder(DefaultLeaderElectionNamespace, DefaultLeaderElectionID); got != "jita-web-successor" {
			t.Fatalf("case 2 holder = %q, want jita-web-successor", got)
		}
	})
}
