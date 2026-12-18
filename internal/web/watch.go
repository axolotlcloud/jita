package web

import (
	"context"
	"net/url"
	"strings"
	"time"

	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/types"

	"github.com/axolotlcloud/jita/api/v1alpha1"
	"github.com/axolotlcloud/jita/internal/catalog"
	"github.com/axolotlcloud/jita/internal/notify"
)

// NotificationAnnotation lists the notification events already claimed for an
// AccessRequest, separated by commas: created, Approved, Denied, or Revoked.
// Replicas claim an event with an optimistic-concurrency update before sending
// it, so only one replica sends each notification.
const NotificationAnnotation = "jita.axolotl.cloud/notified"

const notificationClaimAttempts = 5

// OnRequestEvent handles an informer event for an AccessRequest: it wakes
// live pages and sends notifications. old is nil for additions and cur is
// nil for deletions. Events from the informer's initial list don't notify,
// so a restart doesn't repeat notifications. Each notification event is
// claimed on the AccessRequest before it is queued, so concurrent replicas
// send it once.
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
	var token string
	switch {
	case old == nil && (newPhase == "" || newPhase == v1alpha1.PhasePending) && !cur.Spec.Released:
		kind, token = notify.EventCreated, "created"
	case old != nil && oldPhase != newPhase &&
		(newPhase == v1alpha1.PhaseApproved || newPhase == v1alpha1.PhaseDenied || newPhase == v1alpha1.PhaseRevoked):
		kind, token = notify.EventDecided, string(newPhase)
	default:
		return
	}
	if !s.notifier.Enabled() || !s.claimNotification(cur, token) {
		return
	}
	s.notifier.Send(s.event(kind, cur))
}

// claimNotification records token in the AccessRequest's notification
// annotation with an optimistic-concurrency update. It returns true only for
// the replica whose update won the claim. The annotation is written before
// delivery, so a crash after claiming can drop a notification but never
// duplicate it.
func (s *Server) claimNotification(ar *v1alpha1.AccessRequest, token string) bool {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	key := types.NamespacedName{Namespace: ar.Namespace, Name: ar.Name}
	for attempt := range notificationClaimAttempts {
		if attempt > 0 {
			select {
			case <-ctx.Done():
				return false
			case <-time.After(time.Duration(attempt) * 10 * time.Millisecond):
			}
		}
		var latest v1alpha1.AccessRequest
		if err := s.store.API.Get(ctx, key, &latest); err != nil {
			if !apierrors.IsNotFound(err) {
				s.log.Warn("read AccessRequest to claim notification", "request", ar.Name, "error", err.Error())
			}
			return false
		}
		if notificationSent(&latest, token) {
			return false
		}
		if latest.Annotations == nil {
			latest.Annotations = map[string]string{}
		}
		value := token
		if prev := latest.Annotations[NotificationAnnotation]; prev != "" {
			value = prev + "," + token
		}
		latest.Annotations[NotificationAnnotation] = value
		err := s.store.Writer.Update(ctx, &latest)
		if err == nil {
			return true
		}
		if !apierrors.IsConflict(err) {
			s.log.Warn("claim notification", "request", ar.Name, "event", token, "error", err.Error())
			return false
		}
	}
	s.log.Warn("could not claim notification after conflicts", "request", ar.Name, "event", token)
	return false
}

func notificationSent(ar *v1alpha1.AccessRequest, token string) bool {
	for _, got := range strings.Split(ar.Annotations[NotificationAnnotation], ",") {
		if got == token {
			return true
		}
	}
	return false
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
