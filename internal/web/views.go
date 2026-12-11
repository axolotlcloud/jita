package web

import (
	"bytes"
	"fmt"
	"html/template"
	"net/http"
	"net/url"
	"strings"
	"time"

	"k8s.io/apimachinery/pkg/api/meta"

	"github.com/axolotlcloud/jita/api/v1alpha1"
	"github.com/axolotlcloud/jita/internal/catalog"
	"github.com/axolotlcloud/jita/internal/notify"
)

const (
	cardReasonRunes   = 280
	detailReasonRunes = 1024
)

// pageData is the data every template receives.
type pageData struct {
	Title        string
	Nav          string
	Session      *session
	CSRF         string
	Version      string
	PendingCount int
	ActiveCount  int
	Live         bool

	Requests []requestView
	Request  *requestView
	Flash    string
	Notice   string

	ErrorTitle string
	Error      string

	Next         string
	Sources      []SourceConfig
	Identity     string
	Snippet      string
	BlockMessage string

	Filter  historyFilter
	Grants  []string
	Phases  []string
	Total   int
	MoreURL string

	Confirm *confirmView
	Reauth  bool

	StepUpMinutes        int
	NotificationsEnabled bool
}

// requestView is an AccessRequest prepared for display. Every string that
// came from the requester has been cleaned of control and bidirectional
// formatting characters and is escaped by html/template.
type requestView struct {
	Name            string
	Requester       string
	Grant           string
	Provider        string
	GrantMissing    bool
	Target          string
	Duration        string
	DurationSeconds int64
	Reason          string
	ReasonTruncated bool
	Phase           string
	PhaseLabel      string
	PhaseClass      string
	ClusterWide     bool
	HighImpact      bool
	Created         time.Time
	ApprovedAt      *time.Time
	ExpiresAt       *time.Time
	// ApprovedBy is the approver identity from status.approvedBy, or "you".
	ApprovedBy string
	// ApproverName is the display name the identity provider reported. It's
	// only ever shown next to ApprovedBy, never instead of it.
	ApproverName     string
	ApprovedClaims   string
	MatchedClaims    string
	DecidedBy        string
	DecidedAt        *time.Time
	DecisionReason   string
	Message          string
	Released         bool
	Waiting          bool
	CanApprove       bool
	CanRevoke        bool
	NeedsStepUp      bool
	BlockedReason    string
	BlockedReauthURL string
}

func (s *Server) viewRequest(ar *v1alpha1.AccessRequest, ac *v1alpha1.AccessCatalog, v *viewer, reasonRunes int) requestView {
	rv := requestView{
		Name:      ar.Name,
		Requester: notify.Clean(ar.Spec.Requester.Namespace+"/"+ar.Spec.Requester.Name, 200),
		Grant:     ar.Spec.Grant,
		Target:    notify.Clean(ar.Spec.Target, 63),
		Phase:     string(ar.Status.Phase),
		Created:   ar.CreationTimestamp.Time,
		Released:  ar.Spec.Released,
	}
	reason := notify.Clean(ar.Spec.Reason, reasonRunes)
	rv.Reason = reason
	rv.ReasonTruncated = len([]rune(ar.Spec.Reason)) > reasonRunes

	grant, found := catalog.FindGrant(ac, ar.Spec.Grant)
	rv.GrantMissing = !found
	rv.Provider = grant.Provider
	d := grant.DefaultDuration.Duration
	if ar.Spec.Duration != nil {
		d = ar.Spec.Duration.Duration
	}
	rv.Duration = notify.FormatDuration(d)
	rv.DurationSeconds = int64(d / time.Second)
	rv.ClusterWide, rv.HighImpact = impact(ar, grant)

	switch ar.Status.Phase {
	case "":
		rv.PhaseLabel, rv.PhaseClass, rv.Waiting = "New", "pending", true
	case v1alpha1.PhasePending:
		rv.PhaseLabel, rv.PhaseClass = "Pending", "pending"
	case v1alpha1.PhaseApproved:
		rv.PhaseLabel, rv.PhaseClass = "Approved", "approved"
	case v1alpha1.PhaseGranted:
		rv.PhaseLabel, rv.PhaseClass = "Active", "active"
	case v1alpha1.PhaseDenied:
		rv.PhaseLabel, rv.PhaseClass = "Denied", "denied"
	case v1alpha1.PhaseRevoked:
		rv.PhaseLabel, rv.PhaseClass = "Revoked", "denied"
	case v1alpha1.PhaseReleased:
		rv.PhaseLabel, rv.PhaseClass = "Released", "ended"
	case v1alpha1.PhaseExpired:
		rv.PhaseLabel, rv.PhaseClass = "Expired", "ended"
	default:
		rv.PhaseLabel, rv.PhaseClass = notify.Clean(string(ar.Status.Phase), 20), "ended"
	}
	if ar.Status.ApprovedAt != nil {
		t := ar.Status.ApprovedAt.Time
		rv.ApprovedAt = &t
	}
	if ar.Status.ExpiresAt != nil {
		t := ar.Status.ExpiresAt.Time
		rv.ExpiresAt = &t
	}
	rv.ApprovedBy = notify.Clean(ar.Status.ApprovedBy, 300)
	if a := ar.Status.Approver; a != nil {
		rv.ApproverName = notify.Clean(a.DisplayName, 128)
		rv.ApprovedClaims = notify.Clean(catalog.FormatClaims(a.Claims), 300)
	}
	rv.DecidedBy = notify.Clean(ar.Status.DecidedBy, 300)
	if v != nil && ar.Status.DecidedBy == v.sess.approvedBy() {
		rv.DecidedBy = "you"
	}
	if ar.Status.DecidedAt != nil {
		t := ar.Status.DecidedAt.Time
		rv.DecidedAt = &t
	}
	rv.DecisionReason = notify.Clean(ar.Status.DecisionReason, 300)
	if v != nil && ar.Status.ApprovedBy == v.sess.approvedBy() {
		rv.ApprovedBy, rv.ApproverName = "you", ""
	}
	if c := meta.FindStatusCondition(ar.Status.Conditions, v1alpha1.ConditionGranted); c != nil {
		rv.Message = notify.Clean(c.Message, 300)
	}
	canAct := false
	if v != nil {
		if m, block, ok := catalog.MatchSourceApprover(ac, v.sess.Source, v.sess.claimData(ac), ar.Spec.Grant); ok {
			canAct = true
			rv.MatchedClaims = notify.Clean(catalog.FormatClaims(m.Claims), 300)
		} else if block != nil && (ar.Status.Phase == v1alpha1.PhasePending || ar.Status.Phase == v1alpha1.PhaseApproved || ar.Status.Phase == v1alpha1.PhaseGranted) {
			_, rv.BlockedReason, rv.BlockedReauthURL = claimBlockMessage(block, v.sess.Source, "/requests/"+url.PathEscape(ar.Name))
		}
	}
	rv.CanApprove = ar.Status.Phase == v1alpha1.PhasePending && !ar.Spec.Released && found && canAct
	rv.CanRevoke = (ar.Status.Phase == v1alpha1.PhaseGranted || ar.Status.Phase == v1alpha1.PhaseApproved) && canAct
	if v != nil && rv.HighImpact {
		rv.NeedsStepUp = !v.sess.recentAuth(s.now(), s.cfg.StepUpMaxAge.Duration)
	}
	return rv
}

// impact reports whether a request is cluster-wide and whether it's high
// impact, which needs a fresh sign-in and an explicit confirmation to
// approve. A request without a target counts as cluster-wide even if its
// grant left the catalog.
func impact(ar *v1alpha1.AccessRequest, grant v1alpha1.CatalogGrant) (clusterWide, high bool) {
	clusterWide = grant.Target == v1alpha1.TargetNone || ar.Spec.Target == ""
	return clusterWide, clusterWide || grant.RequireRecentAuth
}

func (s *Server) page(r *http.Request, v *viewer, title string) *pageData {
	d := &pageData{
		Title:                title,
		Version:              s.version,
		StepUpMinutes:        int(s.cfg.StepUpMaxAge.Duration / time.Minute),
		NotificationsEnabled: s.notifier.Enabled(),
	}
	if v != nil {
		d.Session = v.sess
		d.CSRF = v.sess.CSRF
	} else if sess := s.currentSession(r); sess != nil {
		d.Session = sess
		d.CSRF = sess.CSRF
	}
	return d
}

func (s *Server) countRequests(d *pageData, items []v1alpha1.AccessRequest) {
	for i := range items {
		switch items[i].Status.Phase {
		case "", v1alpha1.PhasePending:
			if !items[i].Spec.Released {
				d.PendingCount++
			}
		case v1alpha1.PhaseApproved, v1alpha1.PhaseGranted:
			d.ActiveCount++
		}
	}
}

func (s *Server) render(w http.ResponseWriter, r *http.Request, status int, name string, data *pageData) {
	t, ok := s.pages[name]
	if !ok {
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	var buf bytes.Buffer
	if err := t.ExecuteTemplate(&buf, "layout", data); err != nil {
		s.log.Error("render template", "template", name, "path", r.URL.Path, "error", err.Error())
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(status)
	_, _ = buf.WriteTo(w)
}

func (s *Server) renderError(w http.ResponseWriter, r *http.Request, status int, title, msg string) {
	s.renderErrorWithAction(w, r, status, title, msg, "")
}

func (s *Server) renderErrorWithAction(w http.ResponseWriter, r *http.Request, status int, title, msg, next string) {
	d := s.page(r, nil, title)
	d.ErrorTitle = title
	d.Error = msg
	d.Next = next
	s.render(w, r, status, "error", d)
}

func claimBlockMessage(block *catalog.ClaimBlock, source, next string) (title, msg, reauthURL string) {
	switch block.Reason {
	case catalog.ClaimUnknownStale:
		return "Sign in again",
			"The access catalog changed since you signed in, so jita needs a fresh sign-in to check your claims.",
			"/login?source=" + url.QueryEscape(source) + "&next=" + url.QueryEscape(safeNext(next))
	case catalog.ClaimUnknownOverage:
		return "Can't verify your groups",
			"Your identity provider left your groups out of the sign-in because you belong to too many, so jita can't check group conditions. Ask an administrator to emit only the groups assigned to this application, or to list you by subject.",
			""
	case catalog.ClaimUnknownUnverified:
		return "Email address isn't verified",
			"Your identity provider didn't verify your email address (email_verified wasn't true), so jita can't check email conditions.",
			""
	default:
		return "Missing claim from sign-in",
			fmt.Sprintf("Your identity provider didn't include the %q claim in your sign-in, so jita can't verify it.", notify.Clean(block.Claim, 128)),
			""
	}
}

func templateFuncs(s *Server) template.FuncMap {
	return template.FuncMap{
		"ago":   func(t any) string { return formatAgo(s.now().Sub(toTime(t))) },
		"left":  func(t any) string { return formatLeft(toTime(t).Sub(s.now())) },
		"iso":   func(t any) string { return toTime(t).UTC().Format(time.RFC3339) },
		"clock": func(t any) string { return toTime(t).UTC().Format("Jan 2, 15:04 UTC") },
		"pick": func(cond bool, a, b string) string {
			if cond {
				return a
			}
			return b
		},
		"dict": func(kv ...any) (map[string]any, error) {
			if len(kv)%2 != 0 {
				return nil, fmt.Errorf("dict needs key and value pairs")
			}
			m := make(map[string]any, len(kv)/2)
			for i := 0; i < len(kv); i += 2 {
				k, ok := kv[i].(string)
				if !ok {
					return nil, fmt.Errorf("dict key %v isn't a string", kv[i])
				}
				m[k] = kv[i+1]
			}
			return m, nil
		},
		"progress": func(start, end *time.Time) string {
			if start == nil || end == nil || !end.After(*start) {
				return "0"
			}
			f := float64(end.Sub(s.now())) / float64(end.Sub(*start))
			return fmt.Sprintf("%.3f", min(max(f, 0), 1))
		},
		"initials": initials,
	}
}

func toTime(v any) time.Time {
	switch t := v.(type) {
	case time.Time:
		return t
	case *time.Time:
		if t != nil {
			return *t
		}
	}
	return time.Time{}
}

func formatAgo(d time.Duration) string {
	switch {
	case d < time.Minute:
		return "just now"
	case d < time.Hour:
		return fmt.Sprintf("%dm ago", int(d/time.Minute))
	case d < 48*time.Hour:
		return fmt.Sprintf("%dh ago", int(d/time.Hour))
	default:
		return fmt.Sprintf("%dd ago", int(d/(24*time.Hour)))
	}
}

func formatLeft(d time.Duration) string {
	switch {
	case d <= 0:
		return "ending"
	case d < time.Minute:
		return fmt.Sprintf("%ds left", int(d/time.Second))
	case d < 10*time.Minute:
		return fmt.Sprintf("%dm %02ds left", int(d/time.Minute), int(d%time.Minute/time.Second))
	case d < time.Hour:
		return fmt.Sprintf("%dm left", int(d/time.Minute))
	default:
		return fmt.Sprintf("%dh %dm left", int(d/time.Hour), int(d%time.Hour/time.Minute))
	}
}

func initials(name string) string {
	var out []rune
	prevSpace := true
	for _, r := range name {
		if r == ' ' || r == '.' || r == '@' || r == '-' || r == '_' {
			if r == '@' {
				break
			}
			prevSpace = true
			continue
		}
		if prevSpace {
			out = append(out, r)
			if len(out) == 2 {
				break
			}
		}
		prevSpace = false
	}
	if len(out) == 0 {
		return "?"
	}
	return strings.ToUpper(string(out))
}
