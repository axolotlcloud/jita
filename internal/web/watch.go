package web

import (
	"context"
	"net/url"
	"sync"
	"time"

	"github.com/axolotlcloud/jita/api/v1alpha1"
	"github.com/axolotlcloud/jita/internal/catalog"
	"github.com/axolotlcloud/jita/internal/notify"
)

const notifyQueueSize = 256

type notifyWork struct {
	kind notify.EventKind
	ar   *v1alpha1.AccessRequest
}

type notifyWorker struct {
	mu      sync.Mutex
	leading bool
	started bool
	stopped bool
	queue   chan notifyWork
	done    chan struct{}
	cancel  context.CancelFunc
}

func newNotifyWorker(leading bool) *notifyWorker {
	return &notifyWorker{
		leading: leading,
		queue:   make(chan notifyWork, notifyQueueSize),
	}
}

// StartNotifications starts the bounded background worker that builds and
// queues notifications. It is tied to ctx; call StopNotifications before
// releasing the leader lease and closing the dispatcher on shutdown.
func (s *Server) StartNotifications(ctx context.Context) {
	if ctx == nil {
		ctx = context.Background()
	}
	s.notify.mu.Lock()
	if s.notify.started || s.notify.stopped {
		s.notify.mu.Unlock()
		return
	}
	workCtx, cancel := context.WithCancel(ctx)
	s.notify.started = true
	s.notify.done = make(chan struct{})
	s.notify.cancel = cancel
	s.notify.mu.Unlock()

	go s.runNotifyWorker(workCtx)
}

// StopNotifications stops accepting new notification work and waits up to
// ctx's deadline for queued events to be processed by the background worker.
func (s *Server) StopNotifications(ctx context.Context) {
	s.notify.mu.Lock()
	if !s.notify.stopped {
		s.notify.stopped = true
		s.notify.leading = false
		close(s.notify.queue)
	}
	done := s.notify.done
	cancel := s.notify.cancel
	s.notify.mu.Unlock()

	if done == nil {
		return
	}
	select {
	case <-done:
	case <-ctx.Done():
		if cancel != nil {
			cancel()
		}
		<-done
	}
	if cancel != nil {
		cancel()
	}
}

// SetNotificationLeader sets whether this replica currently holds the
// notification leader lease. Only live transitions observed while leading are
// queued for delivery, so a failover never resends pre-existing requests.
func (s *Server) SetNotificationLeader(leading bool) {
	s.notify.mu.Lock()
	if !s.notify.stopped {
		s.notify.leading = leading
	}
	s.notify.mu.Unlock()
}

// IsNotificationLeader reports whether this replica is currently enabled to
// send notifications.
func (s *Server) IsNotificationLeader() bool {
	s.notify.mu.Lock()
	defer s.notify.mu.Unlock()
	return s.notify.leading && !s.notify.stopped
}

func (s *Server) runNotifyWorker(ctx context.Context) {
	defer close(s.notify.done)
	for {
		select {
		case work, ok := <-s.notify.queue:
			if !ok {
				return
			}
			s.deliverNotification(ctx, work)
		case <-ctx.Done():
			return
		}
	}
}

func (s *Server) deliverNotification(ctx context.Context, work notifyWork) {
	if !s.notifier.Enabled() {
		return
	}
	ev := s.event(ctx, work.kind, work.ar)
	if ctx.Err() != nil {
		return
	}
	s.notifier.Send(ev)
}

// OnRequestEvent handles an informer event for an AccessRequest: it wakes
// live pages and, when this replica leads notifications, queues live
// transitions for the bounded background worker without blocking the informer.
// old is nil for additions and cur is nil for deletions. Events from the
// informer's initial list never notify, so a restart or failover doesn't repeat
// notifications for requests that already existed.
func (s *Server) OnRequestEvent(old, cur *v1alpha1.AccessRequest, initialList bool) {
	s.hub.broadcast()
	if initialList || cur == nil || cur.Namespace != s.cfg.Namespace {
		return
	}
	var oldPhase v1alpha1.Phase
	if old != nil {
		oldPhase = old.Status.Phase
	}
	newPhase := cur.Status.Phase
	var kind notify.EventKind
	switch {
	case old == nil && (newPhase == "" || newPhase == v1alpha1.PhasePending) && !cur.Spec.Released:
		kind = notify.EventCreated
	case old != nil && oldPhase != newPhase &&
		(newPhase == v1alpha1.PhaseApproved || newPhase == v1alpha1.PhaseDenied || newPhase == v1alpha1.PhaseRevoked):
		kind = notify.EventDecided
	default:
		return
	}
	s.enqueueNotification(kind, cur)
}

func (s *Server) enqueueNotification(kind notify.EventKind, ar *v1alpha1.AccessRequest) {
	if !s.notifier.Enabled() {
		return
	}
	s.notify.mu.Lock()
	defer s.notify.mu.Unlock()
	if !s.notify.leading || !s.notify.started || s.notify.stopped {
		return
	}
	select {
	case s.notify.queue <- notifyWork{kind: kind, ar: ar.DeepCopy()}:
	default:
		s.log.Warn("notification worker queue is full; dropping event", "event", kind, "request", ar.Name)
	}
}

// OnCatalogEvent wakes live pages when the catalog changes.
func (s *Server) OnCatalogEvent() { s.hub.broadcast() }

// OnProviderEvent wakes live pages when an AccessProvider changes.
func (s *Server) OnProviderEvent() { s.hub.broadcast() }

func (s *Server) event(ctx context.Context, kind notify.EventKind, ar *v1alpha1.AccessRequest) notify.Event {
	ev := notify.Event{
		Kind:      kind,
		Name:      ar.Name,
		Requester: ar.Spec.Requester.Namespace + "/" + ar.Spec.Requester.Name,
		Grant:     ar.Spec.Grant,
		Target:    ar.Spec.Target,
		Reason:    ar.Spec.Reason,
		Outcome:   string(ar.Status.Phase),
		URL:       s.cfg.BaseURL + "/requests/" + url.PathEscape(ar.Name),
		Time:      s.now(),
	}
	var grant v1alpha1.CatalogGrant
	var ac *v1alpha1.AccessCatalog
	var ap *v1alpha1.AccessProvider
	if cat, err := s.catalog(ctx); err == nil {
		ac = cat
		if g, found := catalog.FindGrant(ac, ar.Spec.Grant); found {
			grant = g
			if g.Provider != "" {
				ap = s.accessProviders(ctx)[g.Provider]
			}
		}
	}
	ev.Duration = grant.DefaultDuration.Duration
	if ar.Spec.Duration != nil {
		ev.Duration = ar.Spec.Duration.Duration
	}
	ev.HighImpact = noTarget(ar, grant, ap, ac)
	switch ar.Status.Phase {
	case v1alpha1.PhaseApproved:
		if n := len(ar.Status.Approvals); n > 0 {
			last := ar.Status.Approvals[n-1]
			ev.DecidedBy = last.By
			ev.DecidedByName = last.DisplayName
		}
	case v1alpha1.PhaseDenied, v1alpha1.PhaseRevoked:
		if ar.Status.Decision != nil {
			ev.DecidedBy = ar.Status.Decision.By
		}
		if ev.DecidedBy == "" {
			ev.DecidedBy = "jita controller"
		}
	}
	if ev.Time.IsZero() {
		ev.Time = time.Now()
	}
	return ev
}
