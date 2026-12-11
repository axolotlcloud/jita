package web

import (
	"errors"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"

	"github.com/axolotlcloud/jita/api/v1alpha1"
	"github.com/axolotlcloud/jita/internal/catalog"
	"github.com/axolotlcloud/jita/internal/notify"
)

const maxDecisionReasonRunes = 280

// listPage loads requests and fills the shared page data.
func (s *Server) listPage(w http.ResponseWriter, r *http.Request, v *viewer, title, nav string) (*pageData, []v1alpha1.AccessRequest, bool) {
	items, err := s.listRequests(r.Context())
	if err != nil {
		s.log.Error("list AccessRequests", "error", err.Error())
		s.renderError(w, r, http.StatusServiceUnavailable, "Requests unavailable", "jita can't read access requests right now. Try again shortly.")
		return nil, nil, false
	}
	d := s.page(r, v, title)
	d.Nav = nav
	d.Live = true
	s.countRequests(d, items)
	d.Flash = s.flash(r, items)
	return d, items, true
}

func (s *Server) handlePending(w http.ResponseWriter, r *http.Request, v *viewer) {
	d, items, ok := s.listPage(w, r, v, "Pending", "pending")
	if !ok {
		return
	}
	for i := range items {
		ar := &items[i]
		if (ar.Status.Phase == "" || ar.Status.Phase == v1alpha1.PhasePending) && !ar.Spec.Released {
			d.Requests = append(d.Requests, s.viewRequest(ar, v.catalog, v, cardReasonRunes))
		}
	}
	// Oldest first: they're closest to their approval deadline.
	slices.SortFunc(d.Requests, func(a, b requestView) int { return a.Created.Compare(b.Created) })
	s.render(w, r, http.StatusOK, "pending", d)
}

func (s *Server) handleActive(w http.ResponseWriter, r *http.Request, v *viewer) {
	d, items, ok := s.listPage(w, r, v, "Active", "active")
	if !ok {
		return
	}
	for i := range items {
		ar := &items[i]
		if ar.Status.Phase == v1alpha1.PhaseGranted || ar.Status.Phase == v1alpha1.PhaseApproved {
			d.Requests = append(d.Requests, s.viewRequest(ar, v.catalog, v, cardReasonRunes))
		}
	}
	slices.SortFunc(d.Requests, func(a, b requestView) int {
		if a.ExpiresAt == nil || b.ExpiresAt == nil {
			return a.Created.Compare(b.Created)
		}
		return a.ExpiresAt.Compare(*b.ExpiresAt)
	})
	s.render(w, r, http.StatusOK, "active", d)
}

type historyFilter struct {
	Query string
	Phase string
	Grant string
	Limit int
}

var historyPhases = []string{"Pending", "Approved", "Granted", "Denied", "Revoked", "Released", "Expired"}

func (s *Server) handleHistory(w http.ResponseWriter, r *http.Request, v *viewer) {
	d, items, ok := s.listPage(w, r, v, "History", "history")
	if !ok {
		return
	}
	q := r.URL.Query()
	f := historyFilter{
		Query: strings.TrimSpace(notify.Clean(q.Get("q"), 100)),
		Phase: q.Get("phase"),
		Grant: q.Get("grant"),
		Limit: 50,
	}
	if !slices.Contains(historyPhases, f.Phase) {
		f.Phase = ""
	}
	if n, err := strconv.Atoi(q.Get("limit")); err == nil && n > 0 {
		f.Limit = min(n, 1000)
	}
	grants := map[string]bool{}
	for _, g := range v.catalog.Spec.Grants {
		grants[g.Name] = true
	}
	needle := strings.ToLower(f.Query)
	var matched []requestView
	for i := range items {
		ar := &items[i]
		grants[ar.Spec.Grant] = true
		if f.Phase != "" && string(ar.Status.Phase) != f.Phase && (f.Phase != "Pending" || ar.Status.Phase != "") {
			continue
		}
		if f.Grant != "" && ar.Spec.Grant != f.Grant {
			continue
		}
		if needle != "" && !matchesQuery(ar, needle) {
			continue
		}
		matched = append(matched, s.viewRequest(ar, v.catalog, v, cardReasonRunes))
	}
	if !grants[f.Grant] {
		f.Grant = ""
	}
	slices.SortFunc(matched, func(a, b requestView) int { return b.Created.Compare(a.Created) })
	d.Total = len(matched)
	if len(matched) > f.Limit {
		matched = matched[:f.Limit]
		mq := url.Values{}
		for k, vv := range q {
			mq[k] = vv
		}
		mq.Set("limit", strconv.Itoa(f.Limit+50))
		d.MoreURL = "/history?" + mq.Encode()
	}
	d.Requests = matched
	d.Filter = f
	d.Phases = historyPhases
	for g := range grants {
		d.Grants = append(d.Grants, g)
	}
	slices.Sort(d.Grants)
	s.render(w, r, http.StatusOK, "history", d)
}

func matchesQuery(ar *v1alpha1.AccessRequest, needle string) bool {
	for _, f := range []string{
		ar.Name, ar.Spec.Requester.Namespace + "/" + ar.Spec.Requester.Name, ar.Spec.Grant, ar.Spec.Target,
		ar.Spec.Reason, ar.Status.ApprovedBy, ar.Status.DecidedBy, string(ar.Status.Phase),
	} {
		if strings.Contains(strings.ToLower(f), needle) {
			return true
		}
	}
	if a := ar.Status.Approver; a != nil {
		return strings.Contains(strings.ToLower(a.DisplayName+" "+catalog.FormatClaims(a.Claims)), needle)
	}
	return false
}

func (s *Server) handleDetail(w http.ResponseWriter, r *http.Request, v *viewer) {
	d, items, ok := s.listPage(w, r, v, "Request", "detail")
	if !ok {
		return
	}
	name := r.PathValue("name")
	for i := range items {
		if items[i].Name == name {
			rv := s.viewRequest(&items[i], v.catalog, v, detailReasonRunes)
			d.Request = &rv
			d.Title = rv.Grant + " for " + rv.Requester
			d.Reauth = r.URL.Query().Get("reauth") == "1" && !rv.NeedsStepUp
			s.render(w, r, http.StatusOK, "detail", d)
			return
		}
	}
	s.notFound(w, r)
}

// confirmView describes an action awaiting confirmation.
type confirmView struct {
	Action  string
	Return  string
	Error   string
	Request requestView
}

func (s *Server) handleAction(w http.ResponseWriter, r *http.Request, v *viewer) {
	action := r.PathValue("action")
	if action != "approve" && action != "deny" && action != "revoke" {
		s.notFound(w, r)
		return
	}
	if !s.actionLimiter.allow(v.sess.approvedBy()) {
		s.metrics.decisions.WithLabelValues(action, "rate_limited").Inc()
		s.tooManyRequests(w, r)
		return
	}
	name := r.PathValue("name")
	ret := r.PostFormValue("return")
	if ret != "detail" && ret != "active" {
		ret = "pending"
	}

	// Decide on fresh state, not the cache (v.catalog was also read from API).
	var ar v1alpha1.AccessRequest
	if err := s.store.API.Get(r.Context(), types.NamespacedName{Namespace: s.cfg.Namespace, Name: name}, &ar); err != nil {
		if apierrors.IsNotFound(err) {
			s.notFound(w, r)
			return
		}
		s.log.Error("read AccessRequest", "request", name, "error", err.Error())
		s.renderError(w, r, http.StatusServiceUnavailable, "Request unavailable", "jita can't read this request right now. Try again shortly.")
		return
	}
	match, block, canAct := catalog.MatchSourceApprover(v.catalog, v.sess.Source, v.sess.claimData(v.catalog), ar.Spec.Grant)
	if !canAct {
		s.metrics.decisions.WithLabelValues(action, "forbidden").Inc()
		if block != nil {
			title, msg, reauthURL := claimBlockMessage(block, v.sess.Source, "/requests/"+url.PathEscape(ar.Name))
			s.renderErrorWithAction(w, r, http.StatusForbidden, title, msg, reauthURL)
			return
		}
		s.renderError(w, r, http.StatusForbidden, "Not allowed", "You aren't listed as an approver for this grant.")
		return
	}
	rv := s.viewRequest(&ar, v.catalog, v, detailReasonRunes)

	switch {
	case action == "approve" && !rv.CanApprove, action == "deny" && !rv.CanApprove:
		s.conflict(w, r, action, &rv, "This request isn't pending anymore.")
		return
	case action == "revoke" && !rv.CanRevoke:
		s.conflict(w, r, action, &rv, "This request isn't active anymore.")
		return
	}

	confirm := &confirmView{Action: action, Return: ret, Request: rv}
	if r.PostFormValue("confirm") != "1" {
		s.renderConfirm(w, r, v, http.StatusOK, confirm)
		return
	}
	if action == "approve" && rv.HighImpact && r.PostFormValue("ack") != "1" {
		confirm.Error = "Check the box to confirm you understand what this grants."
		s.renderConfirm(w, r, v, http.StatusUnprocessableEntity, confirm)
		return
	}
	if action == "approve" && rv.HighImpact && !v.sess.recentAuth(s.now(), s.cfg.StepUpMaxAge.Duration) {
		// A page with a link, not a redirect: the sign-in then starts as a
		// normal navigation, which CSP form-action doesn't restrict, so it
		// works with identity providers that redirect to other origins.
		s.metrics.decisions.WithLabelValues(action, "step_up").Inc()
		d := s.page(r, v, "Sign in again")
		d.Request = &rv
		d.Next = "/login?source=" + url.QueryEscape(v.sess.Source) + "&stepup=1&next=" + url.QueryEscape("/requests/"+url.PathEscape(ar.Name)+"?reauth=1")
		s.render(w, r, http.StatusOK, "stepup", d)
		return
	}

	note := strings.TrimSpace(notify.Clean(r.PostFormValue("note"), maxDecisionReasonRunes))
	now := metav1.NewTime(s.now().UTC().Truncate(time.Second))
	switch action {
	case "approve":
		ar.Status.Phase = v1alpha1.PhaseApproved
		ar.Status.ApprovedBy = v.sess.approvedBy()
		ar.Status.ApprovedAt = &now
		ar.Status.Approver = &v1alpha1.ApproverDetails{
			Entry:       match.Approver.Name,
			DisplayName: v.sess.approverDisplayName(),
			Claims:      match.Claims,
		}
	case "deny", "revoke":
		ar.Status.Phase = v1alpha1.PhaseDenied
		if action == "revoke" {
			ar.Status.Phase = v1alpha1.PhaseRevoked
		}
		ar.Status.DecidedBy = v.sess.approvedBy()
		ar.Status.DecidedAt = &now
		ar.Status.DecisionReason = note
		ar.Status.DecisionEntry = match.Approver.Name
	}
	logAttrs := []any{
		"action", action, "request", ar.Name, "grant", ar.Spec.Grant, "target", ar.Spec.Target,
		"requester", rv.Requester, "highImpact", rv.HighImpact,
		"source", v.sess.Source, "approvedBy", v.sess.approvedBy(), "approverName", v.sess.displayName(), "approverEmail", v.sess.Email,
		"matchedClaims", catalog.FormatClaims(match.Claims),
	}
	if err := s.store.Writer.Status().Update(r.Context(), &ar); err != nil {
		s.metrics.decisions.WithLabelValues(action, "error").Inc()
		s.log.Warn("decision failed", append(logAttrs, "error", err.Error())...)
		switch {
		case apierrors.IsConflict(err):
			s.conflict(w, r, action, &rv, "Someone else changed this request while you were looking at it.")
		case apierrors.IsForbidden(err) || apierrors.IsInvalid(err):
			s.renderError(w, r, http.StatusForbidden, "Not allowed", "The cluster refused this decision: "+notify.Clean(admissionMessage(err), 300))
		default:
			s.renderError(w, r, http.StatusServiceUnavailable, "Couldn't save", "jita couldn't save your decision. Try again.")
		}
		return
	}
	s.metrics.decisions.WithLabelValues(action, "success").Inc()
	s.log.Info("decision recorded", logAttrs...)

	target := "/"
	switch ret {
	case "detail":
		target = "/requests/" + url.PathEscape(ar.Name)
	case "active":
		target = "/active"
	}
	http.Redirect(w, r, target+"?done="+action+"&r="+url.QueryEscape(ar.Name), http.StatusSeeOther) //nolint:gosec // target is one of three fixed local paths.
}

// admissionMessage returns the API server's reason for refusing a write.
func admissionMessage(err error) string {
	var se apierrors.APIStatus
	if errors.As(err, &se) {
		return se.Status().Message
	}
	return "unknown reason"
}

func (s *Server) renderConfirm(w http.ResponseWriter, r *http.Request, v *viewer, status int, c *confirmView) {
	d := s.page(r, v, "Confirm")
	d.Confirm = c
	d.Request = &c.Request
	s.render(w, r, status, "confirm", d)
}

func (s *Server) conflict(w http.ResponseWriter, r *http.Request, action string, rv *requestView, msg string) {
	s.metrics.decisions.WithLabelValues(action, "conflict").Inc()
	s.renderError(w, r, http.StatusConflict, "Nothing to "+action, msg+" It's "+strings.ToLower(rv.PhaseLabel)+" now.")
}

// flash returns the message for a completed action named in the query.
func (s *Server) flash(r *http.Request, items []v1alpha1.AccessRequest) string {
	q := r.URL.Query()
	var verb string
	switch q.Get("done") {
	case "approve":
		verb = "Approved"
	case "deny":
		verb = "Denied"
	case "revoke":
		verb = "Revoked"
	default:
		return ""
	}
	name := q.Get("r")
	for i := range items {
		if items[i].Name == name {
			return verb + " " + items[i].Spec.Grant + " for " + notify.Clean(items[i].Spec.Requester.Namespace+"/"+items[i].Spec.Requester.Name, 200) + "."
		}
	}
	return verb + "."
}
