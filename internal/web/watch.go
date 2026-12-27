package web

import (
	"context"
	"net/url"
	"sync"
	"time"

	"k8s.io/apimachinery/pkg/api/meta"

	"github.com/axolotlcloud/jita/api/v1alpha1"
	"github.com/axolotlcloud/jita/internal/catalog"
	"github.com/axolotlcloud/jita/internal/notify"
	"github.com/axolotlcloud/jita/internal/redact"
	"github.com/axolotlcloud/jita/pkg/provider/talos"
)

const notifyQueueSize = 256

type notifyWork struct {
	ctx  context.Context
	kind notify.EventKind
	ar   *v1alpha1.AccessRequest
}

type notifyWorker struct {
	mu      sync.Mutex
	leadCtx context.Context
	started bool
	stopped bool
	queue   chan notifyWork
	done    chan struct{}
	cancel  context.CancelFunc
}

func newNotifyWorker(leading bool) *notifyWorker {
	var leadCtx context.Context
	if leading {
		leadCtx = context.Background()
	}
	return &notifyWorker{
		leadCtx: leadCtx,
		queue:   make(chan notifyWork, notifyQueueSize),
	}
}

// StartNotifications starts the bounded background worker that builds and
// queues notifications. It is tied to ctx; call StopNotifications before
// closing the dispatcher and releasing the leader lease on shutdown.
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
		s.notify.leadCtx = nil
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

// SetNotificationLeadership sets the active leadership context for this
// replica (or nil when not leading). Queued work and dispatcher sends are
// tied to leadCtx so losing leadership immediately cancels in-flight attempts
// and drops queued sends.
func (s *Server) SetNotificationLeadership(leadCtx context.Context) {
	s.notify.mu.Lock()
	if !s.notify.stopped {
		s.notify.leadCtx = leadCtx
	}
	s.notify.mu.Unlock()
}

// IsNotificationLeader reports whether this replica currently has an active
// leadership session and is accepting notification work.
func (s *Server) IsNotificationLeader() bool {
	s.notify.mu.Lock()
	defer s.notify.mu.Unlock()
	return !s.notify.stopped && s.notify.leadCtx != nil && s.notify.leadCtx.Err() == nil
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

func (s *Server) deliverNotification(workerCtx context.Context, work notifyWork) {
	if !s.notifier.Enabled() || work.ctx.Err() != nil || workerCtx.Err() != nil {
		return
	}
	evCtx, cancel := context.WithCancel(work.ctx)
	stop := context.AfterFunc(workerCtx, cancel)
	ev := s.event(evCtx, work.kind, work.ar)
	stop()
	cancel()
	if work.ctx.Err() != nil || workerCtx.Err() != nil {
		return
	}
	s.notifier.SendContext(work.ctx, ev)
}

// OnRequestEvent handles an informer event for an AccessRequest: it wakes
// live pages and, when this replica leads notifications, queues live
// transitions for the bounded background worker without blocking the informer.
// old is nil for additions and cur is nil for deletions. Events from the
// informer's initial list never notify, so a restart doesn't repeat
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
	case cur.Status.IsBreakGlass() && newPhase == v1alpha1.PhaseGranted &&
		meta.IsStatusConditionTrue(cur.Status.Conditions, v1alpha1.ConditionCredentialPublished) &&
		(old == nil || !meta.IsStatusConditionTrue(old.Status.Conditions, v1alpha1.ConditionCredentialPublished)):
		kind = notify.EventIssued
	case cur.Status.IsBreakGlass() && oldPhase != newPhase && newPhase == v1alpha1.PhaseReleased:
		kind = notify.EventReleased
	case cur.Status.IsBreakGlass() && oldPhase != newPhase && newPhase == v1alpha1.PhaseExpired:
		kind = notify.EventExpired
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
	if !s.notify.started || s.notify.stopped || s.notify.leadCtx == nil || s.notify.leadCtx.Err() != nil {
		return
	}
	select {
	case s.notify.queue <- notifyWork{ctx: s.notify.leadCtx, kind: kind, ar: ar.DeepCopy()}:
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
	} else {
		s.log.Warn("read AccessCatalog for notification", "request", ar.Name, "error", redact.Reason(err))
	}
	ev.Nodes = ar.Status.BreakGlassNodes
	ev.BreakGlass = ar.Status.IsBreakGlass() || talos.IsBreakGlass(grant)
	if ev.BreakGlass && len(ev.Nodes) == 0 {
		effective := grant
		effective.Target, _ = catalog.EffectiveTargetMode(grant, ap, ac)
		if plan, err := talos.ResolveBreakGlass(ar, effective); err == nil && plan != nil {
			ev.Nodes = plan.Endpoints
		}
	}
	ev.Duration = grant.DefaultDuration.Duration
	if ar.Spec.Duration != nil {
		ev.Duration = ar.Spec.Duration.Duration
	}
	ev.HighImpact = ev.BreakGlass || noTarget(ar, grant, ap, ac)
	if ev.BreakGlass {
		if n := len(ar.Status.Approvals); n > 0 {
			ev.Approver = ar.Status.Approvals[n-1].By
		}
		if ar.Status.ExpiresAt != nil {
			ev.ExpiresAt = &ar.Status.ExpiresAt.Time
			if ar.Status.GrantedAt != nil {
				ev.Duration = ar.Status.ExpiresAt.Sub(ar.Status.GrantedAt.Time)
			}
		}
	}
	switch ar.Status.Phase {
	case v1alpha1.PhaseApproved:
		if i := catalog.DecidingApprovalIndex(ar.Status.Approvals); i >= 0 {
			ap := ar.Status.Approvals[i]
			ev.DecidedBy = ap.By
			ev.DecidedByName = ap.DisplayName
			if catalog.IsAutoApproval(ap) {
				ev.Automatic = true
				ev.AutoReason = ap.Reason
				ev.DecidedByName = ""
			}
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
