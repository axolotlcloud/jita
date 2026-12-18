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
	"github.com/axolotlcloud/jita/pkg/provider/talos"
)

const maxDecisionReasonRunes = 280

// canViewFailure reports whether a non-matching covering entry failure still
// allows viewing the request or grant: either fixable with a fresh sign-in, or
// blocked only by a missing maxAge claim (such as auth_time) alongside
// otherwise retryable conditions so the page can show why approval is blocked.
func canViewFailure(failure *catalog.EntryFailure) bool {
	if failure == nil || len(failure.Failures) == 0 {
		return false
	}
	if failure.CanFixWithFreshSignIn() {
		return true
	}
	for _, f := range failure.Failures {
		switch f.Kind {
		case catalog.FailureMaxAgeStale, catalog.FailureMaxAgeFuture:
			continue
		case catalog.FailureMaxAgeMissing:
			if f.UnknownReason != catalog.ClaimUnknownMissing {
				return false
			}
		case catalog.FailureClaimUnknown:
			if f.UnknownReason != catalog.ClaimUnknownStale {
				return false
			}
		case catalog.FailureMissingValue:
			if f.Claim == "amr" || f.Claim == "acr" {
				continue
			}
			if failure.Matched > 0 && f.Claim != "sub" && f.Claim != "email" && f.Claim != "groups" {
				continue
			}
			return false
		default:
			return false
		}
	}
	return true
}

// canViewRequest reports whether v has an approver entry covering ar (either
// satisfied now, satisfiable with a fresh sign-in, or blocked only by a
// missing maxAge claim).
func (s *Server) canViewRequest(v *viewer, ar *v1alpha1.AccessRequest, now time.Time) bool {
	if v == nil || v.catalog == nil {
		return false
	}
	_, failure, ok := catalog.MatchSourceApprover(v.catalog, v.sess.Source, v.sess.claimData(v.catalog), ar.Spec.Grant, ar.Spec.Subject.Entry, now)
	return ok || canViewFailure(failure)
}

// canViewGrant reports whether v has an approver entry covering grant (for any
// subject), either satisfied now, satisfiable with a fresh sign-in, or blocked
// only by a missing maxAge claim.
func (s *Server) canViewGrant(v *viewer, grant string, now time.Time) bool {
	if v == nil || v.catalog == nil {
		return false
	}
	_, failure, ok := catalog.MatchSourceApprover(v.catalog, v.sess.Source, v.sess.claimData(v.catalog), grant, "", now)
	return ok || canViewFailure(failure)
}

// listPage loads requests covered by v's approver entries and AccessProviders,
// and fills the shared page data.
func (s *Server) listPage(w http.ResponseWriter, r *http.Request, v *viewer, title, nav string) (*pageData, []v1alpha1.AccessRequest, map[string]*v1alpha1.AccessProvider, bool) {
	allItems, err := s.listRequests(r.Context())
	if err != nil {
		s.log.Error("list AccessRequests", "error", err.Error())
		s.renderError(w, r, http.StatusServiceUnavailable, "Requests unavailable", "jita can't read access requests right now. Try again shortly.")
		return nil, nil, nil, false
	}
	now := s.now().UTC().Truncate(time.Second)
	items := make([]v1alpha1.AccessRequest, 0, len(allItems))
	for i := range allItems {
		if s.canViewRequest(v, &allItems[i], now) {
			items = append(items, allItems[i])
		}
	}
	providers := s.accessProviders(r.Context())
	d := s.page(r, v, title)
	d.Nav = nav
	d.Live = true
	s.countRequests(d, items)
	d.Flash = s.flash(r, items)
	return d, items, providers, true
}

func (s *Server) handlePending(w http.ResponseWriter, r *http.Request, v *viewer) {
	d, items, providers, ok := s.listPage(w, r, v, "Pending", "pending")
	if !ok {
		return
	}
	for i := range items {
		ar := &items[i]
		if (ar.Status.Phase == "" || ar.Status.Phase == v1alpha1.PhasePending) && !ar.Spec.Released {
			d.Requests = append(d.Requests, s.viewRequest(r.Context(), ar, v.catalog, providers, v, cardReasonRunes))
		}
	}
	// Oldest first: they're closest to their approval deadline.
	slices.SortFunc(d.Requests, func(a, b requestView) int { return a.Created.Compare(b.Created) })
	s.render(w, r, http.StatusOK, "pending", d)
}

func (s *Server) handleActive(w http.ResponseWriter, r *http.Request, v *viewer) {
	d, items, providers, ok := s.listPage(w, r, v, "Active", "active")
	if !ok {
		return
	}
	for i := range items {
		ar := &items[i]
		if ar.Status.Phase == v1alpha1.PhaseGranted || ar.Status.Phase == v1alpha1.PhaseApproved {
			d.Requests = append(d.Requests, s.viewRequest(r.Context(), ar, v.catalog, providers, v, cardReasonRunes))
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
	d, items, providers, ok := s.listPage(w, r, v, "History", "history")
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
	now := s.now().UTC().Truncate(time.Second)
	grants := map[string]bool{}
	for _, g := range v.catalog.Spec.Grants {
		if s.canViewGrant(v, g.Name, now) {
			grants[g.Name] = true
		}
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
		matched = append(matched, s.viewRequest(r.Context(), ar, v.catalog, providers, v, cardReasonRunes))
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
		ar.Spec.Reason, string(ar.Status.Phase),
	} {
		if strings.Contains(strings.ToLower(f), needle) {
			return true
		}
	}
	for _, ap := range ar.Status.Approvals {
		if strings.Contains(strings.ToLower(ap.By+" "+ap.DisplayName+" "+catalog.FormatClaims(ap.Claims)), needle) {
			return true
		}
	}
	if d := ar.Status.Decision; d != nil {
		if strings.Contains(strings.ToLower(d.By+" "+d.Reason), needle) {
			return true
		}
	}
	return false
}

func (s *Server) handleDetail(w http.ResponseWriter, r *http.Request, v *viewer) {
	d, items, providers, ok := s.listPage(w, r, v, "Request", "detail")
	if !ok {
		return
	}
	name := r.PathValue("name")
	for i := range items {
		if items[i].Name == name {
			rv := s.viewRequest(r.Context(), &items[i], v.catalog, providers, v, detailReasonRunes)
			d.Request = &rv
			d.Title = rv.Grant + " for " + rv.Requester
			d.Reauth = r.URL.Query().Get("reauth") == "1" && rv.CanApprove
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
	nowTime := s.now().UTC().Truncate(time.Second)
	breakGlass := len(ar.Status.BreakGlassNodes) != 0
	if !breakGlass && action == "approve" {
		grant, _ := catalog.FindGrant(v.catalog, ar.Spec.Grant)
		plan, _ := talos.ResolveBreakGlass(&ar, grant)
		breakGlass = plan != nil
	}
	match, failure, canAct := matchRequestApprover(v, &ar, v.catalog, nowTime, action == "approve" && breakGlass)
	if !canAct {
		if failure != nil && failure.CanFixWithFreshSignIn() {
			s.metrics.decisions.WithLabelValues(action, "step_up").Inc()
		} else {
			s.metrics.decisions.WithLabelValues(action, "forbidden").Inc()
		}
		title, msg, actionURL, actionLabel := s.explainApproverFailure(v.catalog, v.sess.Source, ar.Spec.Grant, ar.Spec.Subject.Entry, failure, "/requests/"+url.PathEscape(ar.Name))
		s.renderErrorWithAction(w, r, http.StatusForbidden, title, msg, actionURL, actionLabel)
		return
	}
	var providers map[string]*v1alpha1.AccessProvider
	if grant, found := catalog.FindGrant(v.catalog, ar.Spec.Grant); found && grant.Provider != "" {
		ap, err := s.accessProviderAPI(r.Context(), grant.Provider)
		if err != nil && !apierrors.IsNotFound(err) {
			s.log.Error("read AccessProvider", "provider", grant.Provider, "error", err.Error())
			s.renderError(w, r, http.StatusServiceUnavailable, "Provider unavailable", "jita can't read the grant's AccessProvider right now. Try again shortly.")
			return
		}
		if ap != nil {
			providers = map[string]*v1alpha1.AccessProvider{ap.Name: ap}
		}
	}
	rv := s.viewRequest(r.Context(), &ar, v.catalog, providers, v, detailReasonRunes)

	switch action {
	case "approve":
		if ar.Status.Phase != v1alpha1.PhasePending || ar.Spec.Released {
			s.conflict(w, r, action, &rv, "This request isn't pending anymore.")
			return
		}
		if rv.AlreadyApproved {
			s.conflict(w, r, action, &rv, "You already approved this request.")
			return
		}
		if rv.GrantUnavailable {
			s.metrics.decisions.WithLabelValues(action, "unavailable").Inc()
			s.renderError(w, r, http.StatusConflict, "Grant unavailable", rv.GrantUnavailableReason)
			return
		}
	case "deny":
		if !rv.CanDeny {
			s.conflict(w, r, action, &rv, "This request isn't pending anymore.")
			return
		}
	case "revoke":
		if !rv.CanRevoke {
			s.conflict(w, r, action, &rv, "This request isn't active anymore.")
			return
		}
	}

	confirm := &confirmView{Action: action, Return: ret, Request: rv}
	if r.PostFormValue("confirm") != "1" {
		s.renderConfirm(w, r, v, http.StatusOK, confirm)
		return
	}
	if action == "approve" && rv.NeedsAck() && r.PostFormValue("ack") != "1" {
		confirm.Error = "Check the box to confirm you understand what this grants."
		s.renderConfirm(w, r, v, http.StatusUnprocessableEntity, confirm)
		return
	}
	if action == "approve" && rv.PlanDigest != "" {
		submitted := strings.TrimSpace(r.PostFormValue("planDigest"))
		if submitted == "" || submitted != rv.PlanDigest {
			s.metrics.decisions.WithLabelValues(action, "plan_changed").Inc()
			confirm.Error = "The resolved target plan changed since this confirmation form was rendered. Review the updated details and approve again."
			s.renderConfirm(w, r, v, http.StatusConflict, confirm)
			return
		}
	}

	note := strings.TrimSpace(notify.Clean(r.PostFormValue("note"), maxDecisionReasonRunes))
	now := metav1.NewTime(nowTime)
	switch action {
	case "approve":
		ar.Status.Approvals = append(ar.Status.Approvals, v1alpha1.Approval{
			By:          v.sess.approvedBy(),
			RecordedBy:  s.writerUsername,
			At:          now,
			Entry:       match.Approver.Name,
			DisplayName: v.sess.approverDisplayName(),
			Claims:      match.Claims,
			PlanDigest:  rv.PlanDigest,
		})
	case "deny", "revoke":
		ar.Status.Phase = v1alpha1.PhaseDenied
		if action == "revoke" {
			ar.Status.Phase = v1alpha1.PhaseRevoked
		}
		ar.Status.Decision = &v1alpha1.Decision{
			By:     v.sess.approvedBy(),
			At:     now,
			Entry:  match.Approver.Name,
			Reason: note,
		}
	}
	logAttrs := []any{
		"action", action, "request", ar.Name, "grant", ar.Spec.Grant, "target", ar.Spec.Target,
		"requester", rv.Requester, "noTarget", rv.NoTarget,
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
