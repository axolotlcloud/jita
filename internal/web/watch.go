package web

import (
	"context"
	"net/url"
	"time"

	"github.com/axolotlcloud/jita/api/v1alpha1"
	"github.com/axolotlcloud/jita/internal/catalog"
	"github.com/axolotlcloud/jita/internal/notify"
)

// OnRequestEvent handles an informer event for an AccessRequest: it wakes
// live pages and sends notifications. old is nil for additions and cur is
// nil for deletions. Events from the informer's initial list don't notify,
// so a restart doesn't repeat notifications.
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
	switch {
	case old == nil && (newPhase == "" || newPhase == v1alpha1.PhasePending) && !cur.Spec.Released:
		s.notifier.Send(s.event(notify.EventCreated, cur))
	case old != nil && oldPhase != newPhase &&
		(newPhase == v1alpha1.PhaseApproved || newPhase == v1alpha1.PhaseDenied || newPhase == v1alpha1.PhaseRevoked):
		s.notifier.Send(s.event(notify.EventDecided, cur))
	}
}

// OnCatalogEvent wakes live pages when the catalog changes.
func (s *Server) OnCatalogEvent() { s.hub.broadcast() }

// OnProviderEvent wakes live pages when an AccessProvider changes.
func (s *Server) OnProviderEvent() { s.hub.broadcast() }

func (s *Server) event(kind notify.EventKind, ar *v1alpha1.AccessRequest) notify.Event {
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
	if cat, err := s.catalog(context.Background()); err == nil {
		ac = cat
		if g, found := catalog.FindGrant(ac, ar.Spec.Grant); found {
			grant = g
			if g.Provider != "" {
				ap = s.accessProviders(context.Background())[g.Provider]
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
