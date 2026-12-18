package web

import (
	"context"
	"errors"
	"fmt"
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
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"

	"github.com/axolotlcloud/jita/api/v1alpha1"
	"github.com/axolotlcloud/jita/internal/notify"
)

// fakeLeaseStore implements coordinationv1client.LeasesGetter with
// ResourceVersion optimistic concurrency, matching Kubernetes apiserver Lease
// semantics for multi-replica leader election tests.
type fakeLeaseStore struct {
	mu      sync.Mutex
	leases  map[types.NamespacedName]*coordinationv1.Lease
	nextRV  uint64
	updates int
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

type fakeLeaseClient struct {
	store *fakeLeaseStore
	ns    string
}

var leaseGR = schema.GroupResource{Group: coordinationv1.GroupName, Resource: "leases"}

func (c *fakeLeaseClient) Get(_ context.Context, name string, _ metav1.GetOptions) (*coordinationv1.Lease, error) {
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
	defer c.store.mu.Unlock()
	key := types.NamespacedName{Namespace: c.ns, Name: lease.Name}
	cur, ok := c.store.leases[key]
	if !ok {
		return nil, apierrors.NewNotFound(leaseGR, lease.Name)
	}
	if lease.ResourceVersion != cur.ResourceVersion {
		return nil, apierrors.NewConflict(leaseGR, lease.Name, fmt.Errorf("resourceVersion mismatch: got %q want %q", lease.ResourceVersion, cur.ResourceVersion))
	}
	cp := lease.DeepCopy()
	cp.Namespace = c.ns
	cp.ResourceVersion = strconv.FormatUint(c.store.nextRV, 10)
	c.store.nextRV++
	c.store.updates++
	c.store.leases[key] = cp
	return cp.DeepCopy(), nil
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
	cancelWorker context.CancelFunc
	cancelLease  context.CancelFunc
	leaseDone    chan struct{}
	closed       bool
}

func (r *testReplica) shutdown(t *testing.T) {
	t.Helper()
	if r.closed {
		return
	}
	r.closed = true
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	r.srv.StopNotifications(ctx)
	r.cancelWorker()
	r.cancelLease()
	select {
	case <-r.leaseDone:
	case <-ctx.Done():
		t.Fatalf("replica %s timed out releasing lease", r.id)
	}
	r.disp.Close(ctx)
}

func (r *testReplica) events() []notify.Event {
	r.rec.mu.Lock()
	defer r.rec.mu.Unlock()
	return slices.Clone(r.rec.events)
}

func startTestReplicas(t *testing.T, n int, leaseStore *fakeLeaseStore, cacheReader client.Reader) []*testReplica {
	t.Helper()
	scheme := runtime.NewScheme()
	if err := v1alpha1.AddToScheme(scheme); err != nil {
		t.Fatal(err)
	}
	baseClient := fake.NewClientBuilder().WithScheme(scheme).
		WithObjects(testCatalog(), testAccessProvider()).
		WithStatusSubresource(&v1alpha1.AccessRequest{}, &v1alpha1.AccessProvider{}, &v1alpha1.TalosUpgrade{}).Build()
	if cacheReader == nil {
		cacheReader = baseClient
	}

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
		rec := &recorder{}
		disp := notify.NewDispatcher(slog.New(slog.DiscardHandler), nil, rec)
		srv, err := New(Options{
			Config:         cfg,
			Store:          Store{Cache: cacheReader, API: baseClient, Writer: baseClient},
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

		leaseCtx, cancelLease := context.WithCancel(context.Background())
		leaseDone := make(chan struct{})
		id := fmt.Sprintf("jita-web-%d", i)
		go func() {
			defer close(leaseDone)
			RunNotificationLeaderElection(leaseCtx, LeaderElectionConfig{
				Client:           leaseStore,
				LeaseName:        DefaultLeaderElectionID,
				LeaseNamespace:   DefaultLeaderElectionNamespace,
				Identity:         id,
				LeaseDuration:    2 * time.Second,
				RenewDeadline:    1 * time.Second,
				RetryPeriod:      50 * time.Millisecond,
				OnLeadingChanged: srv.SetNotificationLeader,
			})
		}()

		r := &testReplica{
			id:           id,
			srv:          srv,
			disp:         disp,
			rec:          rec,
			cancelWorker: cancelWorker,
			cancelLease:  cancelLease,
			leaseDone:    leaseDone,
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
		replicas := startTestReplicas(t, 3, leaseStore, nil)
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
		replicas := startTestReplicas(t, 3, leaseStore, nil)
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

	t.Run("shutdown drains before releasing lease and closing dispatcher", func(t *testing.T) {
		scheme := runtime.NewScheme()
		if err := v1alpha1.AddToScheme(scheme); err != nil {
			t.Fatal(err)
		}
		baseClient := fake.NewClientBuilder().WithScheme(scheme).
			WithObjects(testCatalog(), testAccessProvider()).
			WithStatusSubresource(&v1alpha1.AccessRequest{}, &v1alpha1.AccessProvider{}, &v1alpha1.TalosUpgrade{}).Build()

		// Gate the background worker on its first catalog read so we can verify
		// OnRequestEvent stays non-blocking and shutdown drains before releasing
		// the lease and closing the dispatcher.
		workerBlocked := make(chan struct{})
		unblockWorker := make(chan struct{})
		var blockOnce sync.Once
		gatedCache := &gatedReader{
			Reader: baseClient,
			onGet: func(ctx context.Context) {
				blockOnce.Do(func() {
					close(workerBlocked)
					select {
					case <-unblockWorker:
					case <-ctx.Done():
					}
				})
			},
		}

		leaseStore := newSeededLeaseStore()
		replicas := startTestReplicas(t, 1, leaseStore, gatedCache)
		r := replicas[0]
		waitForLeader(t, replicas, "")

		req1 := testRequest("pod-exec-drain-1", "pod-exec", "app", v1alpha1.PhasePending, "first")
		req2 := testRequest("pod-exec-drain-2", "pod-exec", "app", v1alpha1.PhasePending, "second")
		req3 := testRequest("pod-exec-drain-3", "pod-exec", "app", v1alpha1.PhasePending, "after stop")

		// Both informer callbacks must return immediately without blocking on the worker.
		doneEnqueue := make(chan struct{})
		go func() {
			r.srv.OnRequestEvent(nil, req1, false)
			r.srv.OnRequestEvent(nil, req2, false)
			close(doneEnqueue)
		}()
		select {
		case <-doneEnqueue:
		case <-time.After(time.Second):
			t.Fatal("OnRequestEvent blocked while background notification worker was stalled")
		}
		select {
		case <-workerBlocked:
		case <-time.After(time.Second):
			t.Fatal("background worker did not start processing req1")
		}

		// Begin ordered SIGTERM shutdown while req1 is in-flight and req2 is queued.
		var mu sync.Mutex
		var order []string
		record := func(step string) {
			mu.Lock()
			order = append(order, step)
			mu.Unlock()
		}
		shutdownDone := make(chan struct{})
		go func() {
			defer close(shutdownDone)
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			r.srv.StopNotifications(ctx)
			r.cancelWorker()
			record("worker-drained")
			r.cancelLease()
			<-r.leaseDone
			record("lease-released")
			r.disp.Close(ctx)
			record("dispatcher-closed")
			r.closed = true
		}()

		// Wait until StopNotifications has closed the queue and stopped taking work.
		waitForCondition(t, "server stops accepting notifications", func() bool {
			return !r.srv.IsNotificationLeader()
		})
		// While draining, the lease must still be held and new events must be ignored.
		if got := leaseStore.holder(DefaultLeaderElectionNamespace, DefaultLeaderElectionID); got != r.id {
			t.Fatalf("lease holder while draining = %q, want %q", got, r.id)
		}
		r.srv.OnRequestEvent(nil, req3, false)

		// Unblock the worker and wait for the ordered shutdown to finish.
		close(unblockWorker)
		select {
		case <-shutdownDone:
		case <-time.After(5 * time.Second):
			t.Fatal("ordered shutdown timed out")
		}

		wantOrder := []string{"worker-drained", "lease-released", "dispatcher-closed"}
		if !slices.Equal(order, wantOrder) {
			t.Fatalf("shutdown order = %v, want %v", order, wantOrder)
		}
		if got := leaseStore.holder(DefaultLeaderElectionNamespace, DefaultLeaderElectionID); got != "" {
			t.Fatalf("lease holder after shutdown = %q, want empty (released)", got)
		}
		evs := r.events()
		if len(evs) != 2 || evs[0].Name != req1.Name || evs[1].Name != req2.Name {
			t.Fatalf("delivered events = %+v, want [%s, %s] (and not %s)", evs, req1.Name, req2.Name, req3.Name)
		}
	})
}

type gatedReader struct {
	client.Reader
	onGet func(context.Context)
}

func (g *gatedReader) Get(ctx context.Context, key client.ObjectKey, obj client.Object, opts ...client.GetOption) error {
	if g.onGet != nil {
		g.onGet(ctx)
	}
	return g.Reader.Get(ctx, key, obj, opts...)
}
