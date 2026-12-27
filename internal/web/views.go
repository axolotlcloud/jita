package web

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"html/template"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"

	"github.com/axolotlcloud/jita/api/v1alpha1"
	"github.com/axolotlcloud/jita/internal/catalog"
	"github.com/axolotlcloud/jita/internal/notify"
	"github.com/axolotlcloud/jita/internal/redact"
	"github.com/axolotlcloud/jita/pkg/provider/talos"
	"github.com/axolotlcloud/jita/pkg/provider/talos/maintenance"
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
	ActionLabel  string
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

	NotificationsEnabled bool
}

// approvalView is one recorded approval prepared for display.
type approvalView struct {
	By          string
	DisplayName string
	At          time.Time
	Claims      string
	IsSelf      bool
	// Automatic marks an approval the grant's provider controller recorded
	// under the grant's autoApprove opt-in; Reason is the reason it gave.
	Automatic bool
	Reason    string
}

// detailFact is a resolved label/value pair shown to approvers (for example
// the bound TalosUpgrade operation, nodes/endpoints, version/image, and mode).
type detailFact struct {
	Label string
	Value string
	Mono  bool
}

// requestView is an AccessRequest prepared for display. Every string that
// came from the requester has been cleaned of control and bidirectional
// formatting characters and is escaped by html/template.
type requestView struct {
	Name                   string
	Requester              string
	Grant                  string
	Provider               string
	GrantMissing           bool
	GrantUnavailable       bool
	GrantUnavailableReason string
	Target                 string
	TargetLabel            string
	TargetDetails          []detailFact
	PlanDigest             string
	PlanRevision           string
	RequestUID             string
	EvidenceRequired       bool
	Duration               string
	DurationSeconds        int64
	Reason                 string
	ReasonTruncated        bool
	Phase                  string
	PhaseLabel             string
	PhaseClass             string
	NoTarget               bool
	BreakGlass             bool
	Created                time.Time
	ApprovedAt             *time.Time
	ExpiresAt              *time.Time
	// Approvals lists every recorded approval from status.approvals.
	Approvals []approvalView
	// ApprovedBy is the latest approver identity from status.approvals, or "you".
	ApprovedBy string
	// ApproverName is the display name the identity provider reported. It's
	// only ever shown next to ApprovedBy, never instead of it.
	ApproverName string
	// AutoApproved is true when the latest approval was automatic.
	AutoApproved       bool
	ApprovedClaims     string
	MatchedClaims      string
	DecidedBy          string
	DecidedAt          *time.Time
	DecisionReason     string
	Message            string
	Released           bool
	Waiting            bool
	AlreadyApproved    bool
	CanApprove         bool
	CanDeny            bool
	CanRevoke          bool
	BlockedReason      string
	BlockedActionURL   string
	BlockedActionLabel string
}

func (rv requestView) NeedsAck() bool { return rv.NoTarget || rv.BreakGlass }

func (s *Server) viewRequest(ctx context.Context, ar *v1alpha1.AccessRequest, ac *v1alpha1.AccessCatalog, providers map[string]*v1alpha1.AccessProvider, v *viewer, reasonRunes int) requestView {
	rv := requestView{
		Name:        ar.Name,
		Requester:   notify.Clean(ar.Spec.Requester.Namespace+"/"+ar.Spec.Requester.Name, 200),
		Grant:       ar.Spec.Grant,
		Target:      notify.Clean(ar.Spec.Target, 128),
		TargetLabel: "Target",
		Phase:       string(ar.Status.Phase),
		Created:     ar.CreationTimestamp.Time,
		Released:    ar.Spec.Released,
	}
	reason := notify.Clean(ar.Spec.Reason, reasonRunes)
	rv.Reason = reason
	rv.ReasonTruncated = len([]rune(ar.Spec.Reason)) > reasonRunes

	grant, found := catalog.FindGrant(ac, ar.Spec.Grant)
	rv.BreakGlass = ar.Status.IsBreakGlass() || talos.IsBreakGlass(grant)
	rv.GrantMissing = !found
	rv.Provider = grant.Provider
	rv.EvidenceRequired = talos.RequiresEvidenceApproval(grant) || ar.Status.Plan != nil
	var ap *v1alpha1.AccessProvider
	if found && providers != nil {
		ap = providers[grant.Provider]
	}
	effective := grant
	effective.Target, _ = catalog.EffectiveTargetMode(grant, ap, ac)
	plan, planErr := talos.ResolveBreakGlass(ar, effective)
	if len(ar.Status.BreakGlassNodes) != 0 {
		rv.TargetDetails = []detailFact{{Label: "Talos endpoints (client defaults)", Value: formatEndpointList(ar.Status.BreakGlassNodes), Mono: true}}
	}
	rv.TargetLabel = notify.Clean(catalog.TargetDisplayName(ap), 64)
	if !found {
		rv.GrantUnavailable = true
		rv.GrantUnavailableReason = "This grant is no longer in the AccessCatalog."
	} else {
		if accepted, acceptReason, acceptMsg := catalog.GrantAccepted(ap, grant, ac); !accepted {
			rv.GrantUnavailable = true
			rv.GrantUnavailableReason = formatGrantUnavailableReason(grant.Provider, acceptReason, acceptMsg)
		} else if plan != nil {
			rv.TargetDetails = []detailFact{{Label: "Talos endpoints (client defaults)", Value: formatEndpointList(plan.Endpoints), Mono: true}}
			rv.PlanDigest = plan.Digest
			if !slices.Equal(plan.Endpoints, ar.Status.BreakGlassNodes) {
				rv.GrantUnavailable = true
				rv.GrantUnavailableReason = "The controller has not recorded these break-glass endpoints. If the endpoints changed, create a new request."
			}
		} else if rv.BreakGlass {
			rv.GrantUnavailable = true
			rv.GrantUnavailableReason = "This break-glass grant is no longer available."
		} else {
			s.populateTalosUpgradeDetails(ctx, ar, ac, grant, &rv)
		}
	}
	if rv.BreakGlass && planErr != nil {
		rv.GrantUnavailable = true
		rv.GrantUnavailableReason = redact.Message("resolve BREAK-GLASS plan", "", planErr)
	}
	d := grant.DefaultDuration.Duration
	if ar.Spec.Duration != nil {
		d = ar.Spec.Duration.Duration
	}
	rv.Duration = notify.FormatDuration(d)
	rv.DurationSeconds = int64(d / time.Second)
	rv.NoTarget = noTarget(ar, grant, ap, ac)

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
	for _, rec := range ar.Status.Approvals {
		isSelf := v != nil && rec.By == v.sess.approvedBy()
		if isSelf {
			rv.AlreadyApproved = true
		}
		av := approvalView{
			By:          notify.Clean(rec.By, 300),
			DisplayName: notify.Clean(rec.DisplayName, 128),
			At:          rec.At.Time,
			Claims:      notify.Clean(catalog.FormatClaims(rec.Claims), 300),
			IsSelf:      isSelf,
		}
		if catalog.IsAutoApproval(rec) {
			av.Automatic = true
			av.Reason = notify.Clean(rec.Reason, 256)
			av.DisplayName = ""
			av.Claims = ""
		}
		if isSelf {
			av.By, av.DisplayName = "you", ""
		}
		rv.Approvals = append(rv.Approvals, av)
	}
	if i := catalog.DecidingApprovalIndex(ar.Status.Approvals); i >= 0 {
		ap := rv.Approvals[i]
		t := ap.At
		rv.ApprovedAt = &t
		rv.ApprovedBy = ap.By
		rv.ApproverName = ap.DisplayName
		rv.AutoApproved = ap.Automatic
		rv.ApprovedClaims = ap.Claims
	}
	if ar.Status.ExpiresAt != nil {
		t := ar.Status.ExpiresAt.Time
		rv.ExpiresAt = &t
	}
	if dec := ar.Status.Decision; dec != nil {
		rv.DecidedBy = notify.Clean(dec.By, 300)
		if v != nil && dec.By == v.sess.approvedBy() {
			rv.DecidedBy = "you"
		}
		t := dec.At.Time
		rv.DecidedAt = &t
		rv.DecisionReason = notify.Clean(dec.Reason, 300)
	}
	if c := meta.FindStatusCondition(ar.Status.Conditions, v1alpha1.ConditionGranted); c != nil {
		rv.Message = formatGrantedCondition(c)
	}
	var canAct, canApprove bool
	if v != nil {
		now := s.now().UTC().Truncate(time.Second)
		m, failure, ok := matchRequestApprover(v, ar, ac, now, false)
		canAct, canApprove = ok, ok
		if rv.BreakGlass && ar.Status.Phase == v1alpha1.PhasePending {
			m, failure, canApprove = matchRequestApprover(v, ar, ac, now, true)
		}
		if canApprove {
			rv.MatchedClaims = notify.Clean(catalog.FormatClaims(m.Claims), 300)
		} else if (!rv.BreakGlass || failure != nil) && (ar.Status.Phase == v1alpha1.PhasePending || ar.Status.Phase == v1alpha1.PhaseApproved || ar.Status.Phase == v1alpha1.PhaseGranted) {
			_, rv.BlockedReason, rv.BlockedActionURL, rv.BlockedActionLabel = s.explainApproverFailure(ac, v.sess.Source, ar.Spec.Grant, ar.Spec.Subject.Entry, failure, "/requests/"+url.PathEscape(ar.Name))
		} else if rv.BreakGlass && ar.Status.Phase == v1alpha1.PhasePending && canAct {
			rv.BlockedReason = "BREAK-GLASS approval requires an approver rule with auth_time maxAge of 5 minutes or less."
		}
	}
	rv.CanDeny = ar.Status.Phase == v1alpha1.PhasePending && !ar.Spec.Released && canAct
	rv.CanApprove = ar.Status.Phase == v1alpha1.PhasePending && !ar.Spec.Released && canApprove && !rv.GrantUnavailable && !rv.AlreadyApproved && !rv.AutoApproved
	rv.CanRevoke = (ar.Status.Phase == v1alpha1.PhaseGranted || ar.Status.Phase == v1alpha1.PhaseApproved) && canAct
	return rv
}

func matchRequestApprover(v *viewer, ar *v1alpha1.AccessRequest, ac *v1alpha1.AccessCatalog, now time.Time, breakGlass bool) (catalog.ApproverMatch, *catalog.EntryFailure, bool) {
	claims := v.sess.claimData(ac)
	if breakGlass && ac != nil {
		scoped := *ac
		scoped.Spec.Approvers = nil
		for _, a := range ac.Spec.Approvers {
			if slices.ContainsFunc(a.When, func(c v1alpha1.ClaimCondition) bool {
				return c.Claim == "auth_time" && c.MaxAge != nil && c.MaxAge.Duration <= talos.BreakGlassSignInAge
			}) {
				scoped.Spec.Approvers = append(scoped.Spec.Approvers, a)
			}
		}
		ac = &scoped
	}
	return catalog.MatchSourceApprover(ac, v.sess.Source, claims, ar.Spec.Grant, ar.Spec.Subject.Entry, now)
}

func formatGrantUnavailableReason(provider, reason, _ string) string {
	if reason == "StaleValidation" {
		return fmt.Sprintf("This grant is waiting for AccessProvider %q to validate the current AccessCatalog.", notify.Clean(provider, 64))
	}
	if reason == "NotValidated" {
		return fmt.Sprintf("AccessProvider %q has not validated this grant yet.", notify.Clean(provider, 64))
	}
	if reason != "" {
		return fmt.Sprintf("This grant is unavailable (%s).", redact.Target(reason))
	}
	return fmt.Sprintf("This grant isn't accepted by AccessProvider %q.", notify.Clean(provider, 64))
}

func formatGrantedCondition(c *metav1.Condition) string {
	if c == nil {
		return ""
	}
	if c.Reason == "GrantFailed" || c.Reason == "CredentialPublishFailed" {
		if isSafeGrantFailureMessage(c.Message) {
			return c.Message
		}
		if c.Reason == "CredentialPublishFailed" {
			return "Credential publication failed (details withheld)."
		}
		return "Grant failed (details withheld)."
	}
	switch c.Reason {
	case "Granted":
		return "Access granted."
	case "PendingApproval":
		return "Waiting for approval."
	case "Approved":
		return "Approval requirements satisfied."
	case "Expired":
		return "Grant expired."
	case "ApprovalTimedOut":
		return "Approval timed out."
	case "Released":
		return "Released by requester."
	case "RequestDeleted":
		return "The AccessRequest is being deleted."
	case "Denied":
		return "Denied by approver."
	case "Revoked":
		return "Revoked by approver."
	case "GrantMissing":
		return "Grant status is missing provider information."
	case "InvalidStatus":
		return "Grant status is invalid."
	case "MissingApprover":
		return "Approval requirements are not satisfied."
	case "CatalogMissing":
		return "The default AccessCatalog does not exist."
	case "RequesterChanged":
		return "Requester ServiceAccount changed or no longer exists."
	case "GrantNotAccepted":
		return "Grant is not accepted by its AccessProvider."
	case "CatalogValidationFailed":
		return "Request failed AccessCatalog validation."
	case "ProviderValidationFailed":
		return "Request failed provider validation."
	case "CatalogChanged":
		return "AccessCatalog no longer allows this request."
	default:
		if c.Status == metav1.ConditionTrue {
			return "Access granted."
		}
		if c.Reason != "" {
			return fmt.Sprintf("Status: %s.", redact.Target(c.Reason))
		}
		return ""
	}
}

func isSafeGrantFailureMessage(msg string) bool {
	for _, prefix := range []string{"grant (", "prepare credential publish (", "publish credential ("} {
		rest, ok := strings.CutPrefix(msg, prefix)
		if !ok {
			continue
		}
		target, reason, ok := strings.Cut(rest, "): ")
		if !ok {
			return false
		}
		return redact.Name(target) && redact.IsSafeReason(reason)
	}
	return false
}

// populateTalosUpgradeDetails resolves a controller-mode Talos grant's bound
// TalosUpgrade object (<name>@<uid>) from the API server so approvers see the
// exact operation, nodes/endpoints, image/version, mode, and UID before
// approving, and blocks approval if the bound object is missing or replaced.
func (s *Server) populateTalosUpgradeDetails(ctx context.Context, ar *v1alpha1.AccessRequest, ac *v1alpha1.AccessCatalog, grant v1alpha1.CatalogGrant, rv *requestView) {
	if grant.Provider != talos.ProviderName {
		return
	}
	cfg, err := talos.ParseConfig(grant)
	if err != nil || cfg.EffectiveMode() != talos.ModeController {
		return
	}
	rv.TargetLabel = "TalosUpgrade"

	tuName, targetUID, err := talos.ParseControllerTarget(ar.Spec.Target)
	if err != nil {
		if ar.Status.Phase == "" || ar.Status.Phase == v1alpha1.PhasePending {
			rv.GrantUnavailable = true
			rv.GrantUnavailableReason = "Target is not a valid TalosUpgrade <name>@<uid> reference."
		}
		return
	}

	if s.store.API == nil {
		return
	}
	var tu v1alpha1.TalosUpgrade
	if err := s.store.API.Get(ctx, types.NamespacedName{Namespace: ar.Namespace, Name: tuName}, &tu); err != nil {
		if ar.Status.Phase == "" || ar.Status.Phase == v1alpha1.PhasePending {
			rv.GrantUnavailable = true
			if apierrors.IsNotFound(err) {
				rv.GrantUnavailableReason = fmt.Sprintf("Bound TalosUpgrade %q no longer exists.", notify.Clean(tuName, 64))
			} else {
				rv.GrantUnavailableReason = "Could not load the bound TalosUpgrade from the cluster."
			}
		}
		return
	}

	if tu.UID != targetUID || !tu.DeletionTimestamp.IsZero() {
		if ar.Status.Phase == "" || ar.Status.Phase == v1alpha1.PhasePending {
			rv.GrantUnavailable = true
			rv.GrantUnavailableReason = fmt.Sprintf("Bound TalosUpgrade %q UID does not match the requested UID (object was replaced or deleted).", notify.Clean(tuName, 64))
		}
		return
	}

	// Validate binding (skip snapshot directory check since web does not hold
	// the controller's local snapshot filesystem flag).
	snapshotDir := ""
	if tu.Spec.Operation == v1alpha1.TalosOperationEtcdSnapshot {
		snapshotDir = "/configured-in-controller"
	}
	if err := talos.ValidateUpgradeBinding(&tu, ar, cfg, snapshotDir); err != nil {
		if ar.Status.Phase == "" || ar.Status.Phase == v1alpha1.PhasePending {
			rv.GrantUnavailable = true
			rv.GrantUnavailableReason = "Bound TalosUpgrade failed validation: " + redact.Reason(err)
		}
		return
	}
	plan, err := talos.ComputeUpgradePlan(&tu, cfg)
	if err != nil {
		if errors.Is(err, talos.ErrConfigPatchPreviewOnly) {
			rv.TargetDetails = formatConfigPatchFacts(&tu, ar, ac, cfg, s.now())
			if ar.Status.Phase == "" || ar.Status.Phase == v1alpha1.PhasePending {
				rv.GrantUnavailable = true
				rv.GrantUnavailableReason = "ConfigPatch is preview-only: jita shows the planned machine config change but cannot apply it, so it can't be approved."
			}
			return
		}
		if errors.Is(err, talos.ErrClearFenceEvidencePending) {
			facts := []detailFact{
				{Label: "Operation", Value: notify.Clean(string(tu.Spec.Operation), 32), Mono: true},
			}
			if tu.Spec.ClearFence != nil && tu.Spec.ClearFence.TargetUpgrade != "" {
				facts = append(facts, detailFact{
					Label: "Target upgrade",
					Value: notify.Clean(tu.Spec.ClearFence.TargetUpgrade, 253),
					Mono:  true,
				})
			}
			facts = append(facts, detailFact{
				Label: "Object UID",
				Value: notify.Clean(string(tu.UID), 64),
				Mono:  true,
			})
			rv.TargetDetails = facts
			if ar.Status.Phase == "" || ar.Status.Phase == v1alpha1.PhasePending {
				rv.GrantUnavailable = true
				rv.GrantUnavailableReason = "Waiting for the Talos controller to gather read-only ClearFence evidence before approval."
			}
			return
		}
		if errors.Is(err, talos.ErrRollbackEvidencePending) {
			facts := []detailFact{
				{Label: "Operation", Value: notify.Clean(string(tu.Spec.Operation), 32), Mono: true},
			}
			if len(tu.Spec.Nodes) > 0 {
				facts = append(facts, detailFact{
					Label: "Node",
					Value: formatResolvedNodes(tu.Spec.Nodes, cfg.Endpoints),
					Mono:  true,
				})
			}
			if tu.Spec.Rollback != nil {
				if tu.Spec.Rollback.TargetUpgrade != "" {
					facts = append(facts, detailFact{
						Label: "Target upgrade",
						Value: notify.Clean(tu.Spec.Rollback.TargetUpgrade, 253),
						Mono:  true,
					})
				}
				if tu.Spec.Rollback.ToVersion != "" {
					facts = append(facts, detailFact{
						Label: "Rollback version",
						Value: notify.Clean(tu.Spec.Rollback.ToVersion, 64),
						Mono:  true,
					})
				}
				if tu.Spec.Rollback.Reason != "" {
					facts = append(facts, detailFact{
						Label: "Rollback reason",
						Value: notify.Clean(tu.Spec.Rollback.Reason, len(tu.Spec.Rollback.Reason)),
					})
				}
			}
			facts = append(facts,
				detailFact{
					Label: "Node drain",
					Value: "Rollback does not cordon or drain the node (like Reboot); drain workloads first.",
				},
				detailFact{
					Label: "Object UID",
					Value: notify.Clean(string(tu.UID), 64),
					Mono:  true,
				},
			)
			rv.TargetDetails = facts
			if ar.Status.Phase == "" || ar.Status.Phase == v1alpha1.PhasePending {
				rv.GrantUnavailable = true
				if strings.HasPrefix(tu.Status.Message, "rollback precondition not met:") {
					rv.GrantUnavailableReason = "Waiting for Rollback preconditions to be met before approval."
				} else {
					rv.GrantUnavailableReason = "Waiting for the Talos controller to gather read-only Rollback evidence before approval."
				}
			}
			return
		}
		if ar.Status.Phase == "" || ar.Status.Phase == v1alpha1.PhasePending {
			rv.GrantUnavailable = true
			rv.GrantUnavailableReason = "Could not compute resolved TalosUpgrade plan: " + redact.Reason(err)
		}
		return
	}
	if tu.Spec.Operation == v1alpha1.TalosOperationClearFence && (ar.Status.Phase == "" || ar.Status.Phase == v1alpha1.PhasePending) {
		var targetTU v1alpha1.TalosUpgrade
		if err := s.store.API.Get(ctx, types.NamespacedName{Namespace: ar.Namespace, Name: tu.Spec.ClearFence.TargetUpgrade}, &targetTU); err != nil {
			rv.GrantUnavailable = true
			if apierrors.IsNotFound(err) {
				rv.GrantUnavailableReason = fmt.Sprintf("Target fenced TalosUpgrade %q no longer exists.", notify.Clean(tu.Spec.ClearFence.TargetUpgrade, 64))
			} else {
				rv.GrantUnavailableReason = "Could not load the target fenced TalosUpgrade from the cluster."
			}
		} else if targetTU.UID != tu.Status.ClearFence.TargetUpgradeUID {
			rv.GrantUnavailable = true
			rv.GrantUnavailableReason = fmt.Sprintf("Target TalosUpgrade %q UID does not match the gathered evidence UID.", notify.Clean(tu.Spec.ClearFence.TargetUpgrade, 64))
		} else if !talos.IsFenceTargetEligible(&targetTU) {
			rv.GrantUnavailable = true
			rv.GrantUnavailableReason = fmt.Sprintf("Target TalosUpgrade %q no longer holds an active dispatch fence eligible to clear.", notify.Clean(tu.Spec.ClearFence.TargetUpgrade, 64))
		}
	}
	if tu.Spec.Operation == v1alpha1.TalosOperationRollback && (ar.Status.Phase == "" || ar.Status.Phase == v1alpha1.PhasePending) {
		var targetTU v1alpha1.TalosUpgrade
		if err := s.store.API.Get(ctx, types.NamespacedName{Namespace: ar.Namespace, Name: tu.Spec.Rollback.TargetUpgrade}, &targetTU); err != nil {
			rv.GrantUnavailable = true
			if apierrors.IsNotFound(err) {
				rv.GrantUnavailableReason = fmt.Sprintf("Target TalosUpgrade %q no longer exists.", notify.Clean(tu.Spec.Rollback.TargetUpgrade, 64))
			} else {
				rv.GrantUnavailableReason = "Could not load the target TalosUpgrade from the cluster."
			}
		} else if _, vErr := talos.ValidateRollbackTarget(&tu, &targetTU, cfg); vErr != nil {
			rv.GrantUnavailable = true
			rv.GrantUnavailableReason = "Rollback target validation failed: " + redact.Reason(vErr)
		} else {
			var lineageCM corev1.ConfigMap
			var lineagePtr *corev1.ConfigMap
			if cErr := s.store.API.Get(ctx, talos.BootLineageKey(), &lineageCM); cErr == nil {
				lineagePtr = &lineageCM
			} else if !apierrors.IsNotFound(cErr) {
				rv.GrantUnavailable = true
				rv.GrantUnavailableReason = "Could not verify Rollback boot lineage from cluster state."
			}
			if !rv.GrantUnavailable {
				if linErr := talos.ValidateRollbackBootLineage(&tu, &targetTU, lineagePtr); linErr != nil {
					rv.GrantUnavailable = true
					rv.GrantUnavailableReason = "Rollback lineage check failed: " + redact.Reason(linErr)
				}
			}
		}
	}
	evidenceMatches := false
	now := s.now()
	if rv.EvidenceRequired {
		evidenceMatches = talos.CheckEvidencePlan(&tu, ar, ac) == nil
		if evidenceMatches && talos.EvidenceReadyForApproval(ar.Status.Plan, now) {
			rv.PlanDigest = ar.Status.Plan.Digest
			rv.PlanRevision = ar.Status.Plan.Revision
			rv.RequestUID = string(ar.UID)
		} else if !rv.GrantUnavailable && (ar.Status.Phase == "" || ar.Status.Phase == v1alpha1.PhasePending) {
			rv.GrantUnavailable = true
			rv.GrantUnavailableReason = "Waiting for a fresh, published Talos evidence revision. Review the new evidence before approving."
			if evidenceMatches && talos.EvidenceFresh(ar.Status.Plan, now) {
				rv.GrantUnavailableReason = "Less than two minutes of evidence validity remain. Reload and review the refreshed evidence before approving."
			}
		}
	} else {
		rv.PlanDigest = plan.Digest
	}

	opLabel := notify.Clean(string(tu.Spec.Operation), 32)
	opMono := true
	if tu.Spec.Operation == v1alpha1.TalosOperationReboot && tu.Spec.Maintenance != nil {
		opLabel = "Read-only maintenance check (does not reboot; schema operation: Reboot)"
		opMono = false
	}
	facts := []detailFact{
		{Label: "Operation", Value: opLabel, Mono: opMono},
	}
	switch tu.Spec.Operation {
	case v1alpha1.TalosOperationUpgradeOS:
		facts = append(facts, detailFact{Label: "Nodes", Value: formatResolvedNodes(tu.Spec.Nodes, plan.Endpoints), Mono: true})
		if len(plan.EtcdEndpoints) > 0 {
			facts = append(facts, detailFact{Label: "Etcd endpoints", Value: formatEndpointList(plan.EtcdEndpoints), Mono: true})
		}
		if tu.Spec.UpgradeOS != nil {
			facts = append(facts, detailFact{Label: "Image", Value: notify.Clean(tu.Spec.UpgradeOS.Image, len(tu.Spec.UpgradeOS.Image)), Mono: true})
			mode := tu.Spec.UpgradeOS.RebootMode
			if mode == "" {
				mode = v1alpha1.TalosRebootModeDefault
			}
			facts = append(facts, detailFact{Label: "Reboot mode", Value: notify.Clean(string(mode), 32), Mono: true})
		}
	case v1alpha1.TalosOperationUpgradeK8s:
		allNodes := talos.SortedEndpointNames(plan.Endpoints)
		facts = append(facts, detailFact{
			Label: "Scope",
			Value: "Control-plane static pods and kubelets only; does not sync CoreDNS or other bootstrap manifests (" + formatResolvedNodes(allNodes, plan.Endpoints) + ")",
			Mono:  true,
		})
		if plan.ControlPlaneNode != "" && plan.ControlPlaneEndpoint != "" {
			facts = append(facts, detailFact{
				Label: "Control-plane endpoint",
				Value: notify.Clean(plan.ControlPlaneNode, 300) + " (" + notify.Clean(plan.ControlPlaneEndpoint, 300) + ")",
				Mono:  true,
			})
		}
		if len(plan.EtcdEndpoints) > 0 {
			facts = append(facts, detailFact{Label: "Etcd endpoints", Value: formatEndpointList(plan.EtcdEndpoints), Mono: true})
		}
		if tu.Spec.UpgradeK8s != nil {
			facts = append(facts, detailFact{Label: "Target version", Value: notify.Clean(tu.Spec.UpgradeK8s.ToVersion, 64), Mono: true})
			mode := "Live rollout"
			if tu.Spec.UpgradeK8s.DryRun {
				mode = "Dry run (read-only)"
			}
			facts = append(facts, detailFact{Label: "Mode", Value: mode})
		}
	case v1alpha1.TalosOperationReboot:
		switch {
		case tu.Spec.Maintenance != nil:
			facts = append(facts, detailFact{Label: "Node", Value: formatResolvedNodes(tu.Spec.Nodes, plan.Endpoints), Mono: true})
			if len(plan.EtcdMemberEndpoints) > 0 {
				memberNames := talos.SortedEndpointNames(plan.EtcdMemberEndpoints)
				facts = append(facts, detailFact{Label: "Etcd members", Value: formatResolvedNodes(memberNames, plan.EtcdMemberEndpoints), Mono: true})
			} else if len(plan.EtcdEndpoints) > 0 {
				facts = append(facts, detailFact{Label: "Etcd endpoints", Value: formatEndpointList(plan.EtcdEndpoints), Mono: true})
			}
			facts = append(facts, detailFact{
				Label: "Mode",
				Value: "Read-only maintenance check: evaluates maintenance predicates and records them in status; does not reboot, cordon, drain, or change anything",
			})
			if cfg.Maintenance != nil {
				facts = append(facts, detailFact{Label: "Check config", Value: formatMaintenanceConfig(cfg.Maintenance), Mono: true})
			}
		case tu.Spec.Reboot != nil:
			facts = append(facts, detailFact{Label: "Nodes", Value: formatResolvedNodes(tu.Spec.Nodes, plan.Endpoints), Mono: true})
			if len(plan.EtcdEndpoints) > 0 {
				facts = append(facts, detailFact{Label: "Etcd endpoints", Value: formatEndpointList(plan.EtcdEndpoints), Mono: true})
			}
			mode := tu.Spec.Reboot.Mode
			if mode == "" {
				mode = v1alpha1.TalosRebootModeDefault
			}
			facts = append(facts, detailFact{Label: "Reboot mode", Value: notify.Clean(string(mode), 32), Mono: true})
		default:
			facts = append(facts, detailFact{Label: "Nodes", Value: formatResolvedNodes(tu.Spec.Nodes, plan.Endpoints), Mono: true})
			if len(plan.EtcdEndpoints) > 0 {
				facts = append(facts, detailFact{Label: "Etcd endpoints", Value: formatEndpointList(plan.EtcdEndpoints), Mono: true})
			}
		}
	case v1alpha1.TalosOperationEtcdSnapshot:
		facts = append(facts, detailFact{Label: "Node", Value: formatResolvedNodes(tu.Spec.Nodes, plan.Endpoints), Mono: true})
	case v1alpha1.TalosOperationNodeMaintenance:
		facts = append(facts, formatNodeMaintenanceFacts(&tu, cfg, plan)...)
	case v1alpha1.TalosOperationClearFence:
		facts = append(facts, formatClearFenceFacts(tu.Status.ClearFence)...)
	case v1alpha1.TalosOperationRollback:
		facts = append(facts, formatRollbackFacts(&tu, plan)...)
	}
	facts = append(facts, detailFact{Label: "Object UID", Value: notify.Clean(string(tu.UID), 64), Mono: true})
	if rv.PlanDigest != "" {
		facts = append(facts, detailFact{Label: "Plan digest", Value: notify.Clean(rv.PlanDigest, 80), Mono: true})
	}
	if evidenceMatches {
		expiry := ar.Status.Plan.ValidUntil.UTC().Format(time.RFC3339)
		if remaining := ar.Status.Plan.ValidUntil.Sub(now); remaining > 0 {
			expiry = fmt.Sprintf("%s (expires in %s)", expiry, remaining.Round(time.Second))
		}
		facts = append(facts,
			detailFact{Label: "Evidence revision", Value: notify.Clean(ar.Status.Plan.Revision, 64), Mono: true},
			detailFact{Label: "Evidence valid until", Value: expiry, Mono: true},
		)
	}
	rv.TargetDetails = facts
}

// formatNodeMaintenanceFacts renders what one NodeMaintenance approval covers:
// the node, the action, the steps, the gates, and the manual checks the
// requester attests to before filing.
func formatNodeMaintenanceFacts(tu *v1alpha1.TalosUpgrade, cfg talos.GrantConfig, plan *talos.UpgradePlan) []detailFact {
	facts := []detailFact{{Label: "Node", Value: formatResolvedNodes(tu.Spec.Nodes, plan.Endpoints), Mono: true}}
	if len(plan.EtcdMemberEndpoints) > 0 {
		facts = append(facts, detailFact{Label: "Etcd members", Value: formatResolvedNodes(talos.SortedEndpointNames(plan.EtcdMemberEndpoints), plan.EtcdMemberEndpoints), Mono: true})
	}
	spec := tu.Spec.NodeMaintenance
	if spec == nil {
		return facts
	}
	facts = append(facts, detailFact{Label: "Action", Value: notify.Clean(string(spec.Action), 32), Mono: true})
	mode := v1alpha1.TalosRebootModeDefault
	switch {
	case spec.UpgradeOS != nil:
		facts = append(facts, detailFact{Label: "Image", Value: notify.Clean(spec.UpgradeOS.Image, len(spec.UpgradeOS.Image)), Mono: true})
		if spec.UpgradeOS.RebootMode != "" {
			mode = spec.UpgradeOS.RebootMode
		}
	case spec.Reboot != nil && spec.Reboot.Mode != "":
		mode = spec.Reboot.Mode
	}
	facts = append(facts,
		detailFact{Label: "Reboot mode", Value: notify.Clean(string(mode), 32), Mono: true},
		detailFact{
			Label: "Steps",
			Value: "Waits out the post-uncordon hold after the previous maintenance; preflight gates, Restored included (refuses the node that runs jita-talos-provider); live-migrate VMIs off the node; cordon; drain like kubectl drain --ignore-daemonsets --delete-emptydir-data (PodDisruptionBudgets enforced by the API server, full termination grace); window gates; " +
				notify.Clean(string(spec.Action), 32) + " with boot proof; safe-to-uncordon gates; uncordon; restored gates. Pass-wide Ceph noout stays manual. A failed gate stops the run with no automatic undo, and a cordoned node blocks other Reboot, UpgradeOS, and UpgradeK8s runs until a person uncordons it.",
		},
	)
	if nm := cfg.NodeMaintenance; nm != nil {
		vmis := "none (any VMI on the node fails the preflight)"
		if len(nm.AllowedVMIs) > 0 {
			names := make([]string, 0, len(nm.AllowedVMIs))
			for _, v := range nm.AllowedVMIs {
				names = append(names, notify.Clean(v.Namespace+"/"+v.Name, 317))
			}
			vmis = strings.Join(names, ", ")
		}
		facts = append(facts,
			detailFact{Label: "VMIs it may migrate", Value: vmis, Mono: true},
			detailFact{
				Label: "Timeouts",
				Value: "migration " + nm.EffectiveMigrationTimeout().String() + ", drain " + nm.EffectiveDrainTimeout().String() +
					", window " + nm.EffectiveWindowTimeout().String() + ", restore " + nm.EffectiveRestoreTimeout().String() +
					"; post-uncordon hold " + nm.EffectivePostUncordonHold().String() +
					"; needs " + nm.EffectiveMinGrantRemaining().String() + " of grant left at preflight",
				Mono: true,
			})
	}
	if cfg.Maintenance != nil {
		facts = append(facts, detailFact{Label: "Gate config", Value: formatMaintenanceConfig(cfg.Maintenance), Mono: true})
		// The run supplies boot-proof itself. target-apiserver-readyz stays:
		// only a check that resolves Node UIDs can tell the target is a
		// worker, and endpoint names or addresses here can't.
		if manual := maintenance.ManualGates(*cfg.Maintenance, "boot-proof"); len(manual) > 0 {
			names := make([]string, 0, len(manual))
			for _, g := range manual {
				if g.When != "" {
					names = append(names, g.Name+" ("+g.When+")")
				} else {
					names = append(names, g.Name)
				}
			}
			facts = append(facts, detailFact{
				Label: "Requester attests",
				Value: strings.Join(names, ", ") + " (manual gates jita can't observe; the requester checks them)",
				Mono:  true,
			})
		}
		if unconfigured := maintenance.UnconfiguredGates(*cfg.Maintenance); len(unconfigured) > 0 {
			facts = append(facts, detailFact{
				Label: "Unconfigured gates",
				Value: strings.Join(unconfigured, ", ") + " (config.maintenance omits these blocks, so jita checks nothing there; a run refuses them, and attesting doesn't help)",
				Mono:  true,
			})
		}
	}
	return facts
}

func formatClearFenceFacts(ev *v1alpha1.TalosClearFenceEvidence) []detailFact {
	if ev == nil {
		return nil
	}
	targetSummary := fmt.Sprintf("%s (UID %s, %s, phase %s)",
		notify.Clean(ev.TargetUpgrade, 253),
		notify.Clean(string(ev.TargetUpgradeUID), 64),
		notify.Clean(string(ev.TargetOperation), 32),
		notify.Clean(string(ev.TargetPhase), 32),
	)
	facts := []detailFact{
		{Label: "Target upgrade", Value: targetSummary, Mono: true},
		{Label: "Evidence gathered", Value: ev.GatheredAt.UTC().Truncate(time.Second).Format(time.RFC3339), Mono: true},
	}
	if ev.EtcdMembership != "" {
		facts = append(facts, detailFact{Label: "Cluster etcd membership", Value: displayEvidenceField(ev.EtcdMembership), Mono: true})
	}
	if ev.EtcdHealth != "" {
		facts = append(facts, detailFact{Label: "Cluster etcd health", Value: displayEtcdHealth(ev.EtcdHealth), Mono: true})
	}
	for _, n := range ev.Nodes {
		label := "Fenced node " + notify.Clean(n.Name, 253)
		if n.Endpoint != "" {
			label += " (" + notify.Clean(n.Endpoint, 253) + ")"
		}
		parts := []string{
			"Talos=" + displayEvidenceField(n.TalosVersion),
			"BootID=" + formatBootIDChange(n.PreBootID, n.PostBootID, n.Rebooted),
			"Services=" + displayServiceHealth(n.ServiceHealth),
		}
		if n.EtcdMembership != "" {
			parts = append(parts, "EtcdMembership="+displayEvidenceField(n.EtcdMembership))
		}
		if n.EtcdHealth != "" {
			parts = append(parts, "EtcdHealth="+displayEtcdHealth(n.EtcdHealth))
		}
		k8sSummary := "Ready=" + displayEvidenceField(n.KubeNodeReady)
		if n.KubeNodeName != "" {
			k8sSummary = notify.Clean(n.KubeNodeName, 253) + " " + k8sSummary
		}
		if n.KubeletVersion != "" {
			k8sSummary += " kubelet=" + notify.Clean(n.KubeletVersion, 128)
		}
		parts = append(parts, "K8s="+k8sSummary)
		facts = append(facts, detailFact{
			Label: label,
			Value: strings.Join(parts, "; "),
			Mono:  true,
		})
	}
	return facts
}

// formatConfigPatchFacts renders the requested edits and, only while it is
// fresh, belongs to this pending request whose requester still matches its
// subject entry, and still verifies against the current catalog, the
// published read-only preview. The node is shown by its catalog name and
// endpoint; nothing the node reported about itself is displayed except a
// normalized Talos version.
func formatConfigPatchFacts(tu *v1alpha1.TalosUpgrade, ar *v1alpha1.AccessRequest, ac *v1alpha1.AccessCatalog, cfg talos.GrantConfig, now time.Time) []detailFact {
	facts := []detailFact{
		{Label: "Operation", Value: notify.Clean(string(tu.Spec.Operation), 32), Mono: true},
		{Label: "Node", Value: formatResolvedNodes(tu.Spec.Nodes, cfg.Endpoints), Mono: true},
	}
	if tu.Spec.ConfigPatch != nil {
		for _, e := range tu.Spec.ConfigPatch.Edits {
			facts = append(facts, detailFact{
				Label: "Requested edit",
				Value: notify.Clean(string(e.Op), 16) + " " + notify.Clean(e.Path, 256) + " = " + notify.Clean(e.Value, 512),
				Mono:  true,
			})
		}
	}
	p := tu.Status.ConfigPatch
	waiting := ""
	switch {
	case p == nil || p.AccessRequestUID != ar.UID:
		waiting = "Waiting for the Talos controller to read the node's machine config and build a preview."
	case ar.Status.Phase != v1alpha1.PhasePending || ar.Spec.Released:
		waiting = "This request is no longer pending, so its preview isn't shown."
	case ac == nil || !catalog.IsSubject(ac, ar.Spec.Grant, ar.Spec.Requester, ar.Spec.Subject):
		waiting = "The requester no longer matches its subject entry, so the preview isn't shown."
	case !talos.ConfigPatchPreviewFresh(p, now) || talos.CheckConfigPatchPreview(tu, ar, ac) != nil:
		waiting = "The published preview is stale or no longer matches this request and grant; waiting for a fresh one."
	}
	if waiting != "" {
		facts = append(facts,
			detailFact{Label: "Preview", Value: waiting},
			detailFact{Label: "Object UID", Value: notify.Clean(string(tu.UID), 64), Mono: true},
		)
		return facts
	}
	facts = append(facts,
		detailFact{Label: "Talos release line", Value: notify.Clean(p.TalosReleaseLine, 8), Mono: true},
		detailFact{Label: "Node evidence", Value: notify.Clean(p.NodeEvidenceSHA256, 80), Mono: true},
	)
	for _, c := range p.Changes {
		var old string
		switch {
		case c.OldValueState == v1alpha1.TalosConfigPatchOldValueShown && c.OldValue != nil:
			old = notify.Clean(*c.OldValue, 16)
		case c.OldValueState == v1alpha1.TalosConfigPatchOldValueAbsent:
			old = "(absent)"
		default:
			old = "(current value withheld)"
		}
		facts = append(facts, detailFact{
			Label: "Change",
			Value: notify.Clean(c.Path, 256) + ": " + old + " -> " + notify.Clean(c.NewValue, 16),
			Mono:  true,
		})
	}
	facts = append(facts,
		detailFact{Label: "Current config", Value: notify.Clean(p.BaselineSHA256, 80), Mono: true},
		detailFact{Label: "Patched config", Value: notify.Clean(p.CandidateSHA256, 80), Mono: true},
		detailFact{
			Label: "Preview valid",
			Value: p.GatheredAt.UTC().Format(time.RFC3339) + " to " + p.ValidUntil.UTC().Format(time.RFC3339),
			Mono:  true,
		},
		detailFact{Label: "Object UID", Value: notify.Clean(string(tu.UID), 64), Mono: true},
		detailFact{Label: "Plan digest", Value: notify.Clean(p.PlanDigest, 80), Mono: true},
	)
	return facts
}

func formatRollbackFacts(tu *v1alpha1.TalosUpgrade, plan *talos.UpgradePlan) []detailFact {
	ev := tu.Status.Rollback
	if ev == nil {
		return nil
	}
	targetSummary := fmt.Sprintf("%s (UID %s, OS upgrade, phase %s)",
		notify.Clean(ev.TargetUpgrade, 253),
		notify.Clean(string(ev.TargetUpgradeUID), 64),
		notify.Clean(string(ev.TargetPhase), 32),
	)
	versionTransition := fmt.Sprintf("%s -> %s",
		displayEvidenceField(ev.CurrentVersion),
		displayEvidenceField(ev.RollbackVersion),
	)
	facts := []detailFact{
		{Label: "Node", Value: formatResolvedNodes(tu.Spec.Nodes, plan.Endpoints), Mono: true},
		{Label: "Node identity", Value: cleanOrUnknown(ev.NodeIdentity), Mono: true},
		{Label: "Hardware UUID", Value: cleanOrUnknown(ev.HardwareUUID), Mono: true},
		{Label: "Version", Value: versionTransition, Mono: true},
		{Label: "Target upgrade", Value: targetSummary, Mono: true},
		{Label: "Node drain", Value: "Rollback does not cordon or drain the node (like Reboot); drain workloads first."},
	}
	if tu.Spec.Rollback != nil && tu.Spec.Rollback.Reason != "" {
		facts = append(facts, detailFact{
			Label: "Rollback reason",
			Value: notify.Clean(tu.Spec.Rollback.Reason, len(tu.Spec.Rollback.Reason)),
		})
	}
	facts = append(facts, detailFact{
		Label: "Evidence gathered",
		Value: ev.GatheredAt.UTC().Truncate(time.Second).Format(time.RFC3339),
		Mono:  true,
	})
	targetParts := []string{
		"Talos=" + displayEvidenceField(ev.CurrentVersion),
		"BootID=" + displayEvidenceField(ev.BootID),
		"Services=" + displayServiceHealth(ev.ServiceHealth),
	}
	k8sSummary := "Ready=" + displayEvidenceField(ev.KubeNodeReady)
	if ev.KubeNodeName != "" {
		k8sSummary = notify.Clean(ev.KubeNodeName, 253) + " " + k8sSummary
	}
	targetParts = append(targetParts, "K8s="+k8sSummary)
	facts = append(facts, detailFact{
		Label: "Target node state",
		Value: strings.Join(targetParts, "; "),
		Mono:  true,
	})
	if ev.EtcdMembership != "" {
		facts = append(facts, detailFact{Label: "Cluster etcd membership", Value: displayEvidenceField(ev.EtcdMembership), Mono: true})
	}
	if ev.EtcdHealth != "" {
		facts = append(facts, detailFact{Label: "Cluster etcd health", Value: displayEtcdHealth(ev.EtcdHealth), Mono: true})
	}
	for _, peer := range ev.OtherNodes {
		label := "Other node " + notify.Clean(peer.Name, 253)
		if peer.Endpoint != "" {
			label += " (" + notify.Clean(peer.Endpoint, 253) + ")"
		}
		var parts []string
		if peer.TalosVersion != "" {
			parts = append(parts, "Talos="+displayEvidenceField(peer.TalosVersion))
		}
		parts = append(parts, "Services="+displayServiceHealth(peer.ServiceHealth))
		if peer.EtcdHealth != "" {
			parts = append(parts, "Etcd="+displayEtcdHealth(peer.EtcdHealth))
		}
		if peer.KubeNodeReady != "" {
			ks := "Ready=" + displayEvidenceField(peer.KubeNodeReady)
			if peer.KubeNodeName != "" {
				ks = notify.Clean(peer.KubeNodeName, 253) + " " + ks
			}
			parts = append(parts, "K8s="+ks)
		}
		facts = append(facts, detailFact{
			Label: label,
			Value: strings.Join(parts, "; "),
			Mono:  true,
		})
	}
	return facts
}

func displayEvidenceField(s string) string {
	if s == "" {
		return "unknown"
	}
	if rest, ok := strings.CutPrefix(s, "not an etcd endpoint; cluster: "); ok {
		return "not an etcd endpoint; cluster: " + displayEvidenceField(rest)
	}
	if rest, ok := strings.CutPrefix(s, "error:"); ok {
		rest = strings.TrimSpace(rest)
		if redact.IsSafeReason(rest) {
			return "error: " + rest
		}
		return "error: " + redact.Withheld
	}
	return notify.Clean(s, len(s))
}

func displayServiceHealth(s string) string {
	if s == "" {
		return "unknown"
	}
	if s == "healthy" {
		return "healthy"
	}
	if rest, ok := strings.CutPrefix(s, "unhealthy:"); ok {
		rest = strings.TrimSpace(rest)
		if redact.IsSafeReason(rest) {
			return "unhealthy: " + rest
		}
		return "unhealthy (details withheld)"
	}
	if rest, ok := strings.CutPrefix(s, "error:"); ok {
		rest = strings.TrimSpace(rest)
		if redact.IsSafeReason(rest) {
			return "error: " + rest
		}
		return "error: " + redact.Withheld
	}
	return "unhealthy (details withheld)"
}

func displayEtcdHealth(s string) string {
	if s == "" {
		return "unknown"
	}
	if rest, ok := strings.CutPrefix(s, "not an etcd endpoint; cluster: "); ok {
		return "not an etcd endpoint; cluster: " + displayEtcdHealth(rest)
	}
	if s == "healthy" || strings.HasPrefix(s, "healthy (") {
		return notify.Clean(s, len(s))
	}
	if s == "unhealthy (details withheld)" {
		return s
	}
	if rest, ok := strings.CutPrefix(s, "error:"); ok {
		rest = strings.TrimSpace(rest)
		if redact.IsSafeReason(rest) {
			return "error: " + rest
		}
		return "error: " + redact.Withheld
	}
	if isClusterEtcdHealthSummary(s) {
		if prefix, errPart, hasErr := strings.Cut(s, "; errors: "); hasErr {
			if isSafeEtcdErrorCount(errPart) {
				return notify.Clean(s, len(s))
			}
			return notify.Clean(prefix, len(prefix)) + "; errors: " + redact.Withheld
		}
		return notify.Clean(s, len(s))
	}
	return "unhealthy (details withheld)"
}

func isClusterEtcdHealthSummary(s string) bool {
	head, _, ok := strings.Cut(s, " ")
	if !ok {
		return false
	}
	a, b, ok := strings.Cut(head, "/")
	return ok && isASCIIUnsigned(a) && isASCIIUnsigned(b)
}

func isSafeEtcdErrorCount(s string) bool {
	n, ok := strings.CutSuffix(s, " endpoint error(s), details withheld")
	return ok && isASCIIUnsigned(n)
}

func isASCIIUnsigned(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

func cleanOrUnknown(s string) string {
	if s == "" {
		return "unknown"
	}
	return notify.Clean(s, len(s))
}

func formatBootIDChange(pre, post string, rebooted *bool) string {
	preStr := displayEvidenceField(pre)
	postStr := displayEvidenceField(post)
	rbStr := "unknown"
	if rebooted != nil {
		if *rebooted {
			rbStr = "yes"
		} else {
			rbStr = "no"
		}
	}
	return fmt.Sprintf("%s -> %s (rebooted=%s)", preStr, postStr, rbStr)
}

func formatEndpointList(endpoints []string) string {
	parts := make([]string, 0, len(endpoints))
	for _, ep := range endpoints {
		parts = append(parts, notify.Clean(ep, 300))
	}
	return strings.Join(parts, ", ")
}

func formatResolvedNodes(nodes []string, endpoints map[string]string) string {
	parts := make([]string, 0, len(nodes))
	for _, n := range nodes {
		ep := endpoints[n]
		if ep != "" {
			parts = append(parts, notify.Clean(n, 300)+" ("+notify.Clean(ep, 300)+")")
		} else {
			parts = append(parts, notify.Clean(n, 300))
		}
	}
	return strings.Join(parts, ", ")
}

// noTarget reports whether a request has no target (reaches the whole cluster).
func noTarget(ar *v1alpha1.AccessRequest, grant v1alpha1.CatalogGrant, ap *v1alpha1.AccessProvider, ac *v1alpha1.AccessCatalog) bool {
	if mode, ok := catalog.EffectiveTargetMode(grant, ap, ac); ok && mode == v1alpha1.TargetNone {
		return true
	}
	return ar.Spec.Target == ""
}

func (s *Server) page(r *http.Request, v *viewer, title string) *pageData {
	d := &pageData{
		Title:                title,
		Version:              s.version,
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
		s.log.Error("render template", "template", name, "path", r.URL.Path, "error", redact.Reason(err))
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(status)
	_, _ = buf.WriteTo(w)
}

func (s *Server) renderError(w http.ResponseWriter, r *http.Request, status int, title, msg string) {
	s.renderErrorWithAction(w, r, status, title, msg, "", "")
}

func (s *Server) renderErrorWithAction(w http.ResponseWriter, r *http.Request, status int, title, msg, next, actionLabel string) {
	d := s.page(r, nil, title)
	d.ErrorTitle = title
	d.Error = msg
	d.Next = next
	d.ActionLabel = actionLabel
	s.render(w, r, status, "error", d)
}

func (s *Server) sourceDisplayName(name string) string {
	if src, ok := s.cfg.Source(name); ok && src.DisplayName != "" {
		return src.DisplayName
	}
	return name
}

func (s *Server) otherWebSourceForRequest(ac *v1alpha1.AccessCatalog, curSource, grant, subject string) *SourceConfig {
	sources := catalog.ApproverSourcesForRequest(ac, grant, subject)
	for i := range s.cfg.Sources {
		src := &s.cfg.Sources[i]
		if src.Name == curSource {
			continue
		}
		if slices.Contains(sources, src.Name) {
			return src
		}
	}
	return nil
}

// explainApproverFailure formats why the current session can't act on a request
// and, when a fresh sign-in or another identity source could satisfy a
// covering entry, returns the login URL and button label.
func (s *Server) explainApproverFailure(ac *v1alpha1.AccessCatalog, source, grant, subject string, failure *catalog.EntryFailure, next string) (title, msg, actionURL, actionLabel string) {
	safe := safeNext(next)
	if failure != nil && failure.CanFixWithFreshSignIn() {
		onlyStale := true
		for _, f := range failure.Failures {
			if f.Kind != catalog.FailureClaimUnknown || f.UnknownReason != catalog.ClaimUnknownStale {
				onlyStale = false
				break
			}
		}
		if onlyStale {
			return "Sign in again",
				"The access catalog changed since you signed in, so jita needs a fresh sign-in to check your claims.",
				"/login?source=" + url.QueryEscape(source) + "&next=" + url.QueryEscape(safe),
				"Sign in again"
		}
		target := safe
		if strings.HasPrefix(target, "/requests/") && !strings.Contains(target, "reauth=1") {
			sep := "?"
			if strings.Contains(target, "?") {
				sep = "&"
			}
			target += sep + "reauth=1"
		}
		stepUpParam := ""
		if failure.NeedsStepUpParams() {
			stepUpParam = "&stepup=1"
		}
		what := formatFailureReasons(failure.Failures)
		return "Sign in again",
			fmt.Sprintf("This grant requires a fresh sign-in: %s.", what),
			"/login?source=" + url.QueryEscape(source) + stepUpParam + "&next=" + url.QueryEscape(target),
			"Sign in again"
	}

	if failure != nil {
		for _, f := range failure.Failures {
			if f.Kind != catalog.FailureClaimUnknown && f.Kind != catalog.FailureMaxAgeMissing {
				continue
			}
			switch f.UnknownReason {
			case catalog.ClaimUnknownOverage:
				if f.Claim == "groups" {
					return "Can't verify your groups",
						"Your identity provider left your groups out of the sign-in because you belong to too many, so jita can't check group conditions. Ask an administrator to emit only the groups assigned to this application, or to list you by subject.",
						"", ""
				}
				return "Can't verify claim",
					fmt.Sprintf("Your identity provider omitted the %q claim as a distributed claim (_claim_names), so jita can't check conditions on it.", notify.Clean(f.Claim, 128)),
					"", ""
			case catalog.ClaimUnknownUnverified:
				return "Email address isn't verified",
					"Your identity provider didn't verify your email address (email_verified wasn't true), so jita can't check email conditions.",
					"", ""
			case catalog.ClaimUnknownMissing:
				if f.Kind == catalog.FailureMaxAgeMissing && !hasIdentityOrDisallowedFailure(failure) {
					if f.Claim == "auth_time" {
						return "Missing auth_time from sign-in",
							"Your identity provider didn't include the \"auth_time\" claim in your sign-in, so jita can't verify when you authenticated. Configure the provider to emit auth_time in ID tokens without max_age (for Microsoft Entra ID, add the auth_time ID-token optional claim; see docs/web.md).",
							"", ""
					}
					return "Missing claim from sign-in",
						fmt.Sprintf("Your identity provider didn't include the %q claim in your sign-in, so jita can't verify it.", notify.Clean(f.Claim, 128)),
						"", ""
				}
				if f.Kind == catalog.FailureClaimUnknown {
					return "Missing claim from sign-in",
						fmt.Sprintf("Your identity provider didn't include the %q claim in your sign-in, so jita can't verify it.", notify.Clean(f.Claim, 128)),
						"", ""
				}
			}
		}
	}

	if other := s.otherWebSourceForRequest(ac, source, grant, subject); other != nil {
		label := "Sign in with " + other.DisplayName
		loginURL := "/login?source=" + url.QueryEscape(other.Name) + "&next=" + url.QueryEscape(safe)
		if failure != nil {
			if what := formatFailureReasons(failure.Failures); what != "" {
				return label,
					fmt.Sprintf("Your %s sign-in doesn't satisfy an approver entry for this request (%s). Sign in with %s instead.", s.sourceDisplayName(source), what, other.DisplayName),
					loginURL, label
			}
			return label,
				fmt.Sprintf("Your %s sign-in doesn't satisfy an approver entry for this request. Sign in with %s instead.", s.sourceDisplayName(source), other.DisplayName),
				loginURL, label
		}
		return label,
			fmt.Sprintf("Approving this request requires signing in with %s.", other.DisplayName),
			loginURL, label
	}

	if failure != nil {
		if what := formatFailureReasons(failure.Failures); what != "" {
			return "Not allowed",
				fmt.Sprintf("Your sign-in doesn't satisfy an approver entry for this request: %s.", what),
				"", ""
		}
		return "Not allowed", "You aren't listed as an approver for this request.", "", ""
	}

	if grant != "" && slices.Contains(catalog.ApproverSourcesForRequest(ac, grant, subject), catalog.KubernetesSource) {
		return "Not allowed", "This request can only be approved from kubectl (source kubernetes).", "", ""
	}
	return "Not allowed", "You aren't listed as an approver for this request.", "", ""
}

func formatFailureReasons(failures []catalog.ConditionFailure) string {
	var parts []string
	for _, f := range failures {
		claim := notify.Clean(f.Claim, 128)
		switch f.Kind {
		case catalog.FailureMaxAgeStale:
			parts = append(parts, fmt.Sprintf("%s is %s old (needs within %s)", claim, formatAge(f.Age), notify.FormatDuration(f.MaxAge)))
		case catalog.FailureMaxAgeFuture:
			parts = append(parts, fmt.Sprintf("%s is ahead of the current time (needs within %s)", claim, notify.FormatDuration(f.MaxAge)))
		case catalog.FailureMaxAgeMissing:
			parts = append(parts, fmt.Sprintf("missing %s (needs within %s)", claim, notify.FormatDuration(f.MaxAge)))
		case catalog.FailureMissingValue:
			parts = append(parts, fmt.Sprintf("%s must include %s", claim, formatExpectedValues(f.Values)))
		case catalog.FailureClaimUnknown:
			if f.UnknownReason == catalog.ClaimUnknownStale {
				parts = append(parts, fmt.Sprintf("%s wasn't checked when you signed in", claim))
			}
		}
	}
	return strings.Join(parts, "; ")
}

func formatExpectedValues(values []string) string {
	if len(values) == 0 {
		return "a required value"
	}
	clean := make([]string, 0, min(len(values), 3))
	for _, v := range values[:min(len(values), 3)] {
		clean = append(clean, notify.Clean(v, 64))
	}
	switch {
	case len(values) == 1:
		return clean[0]
	case len(values) == 2:
		return clean[0] + " or " + clean[1]
	case len(values) == 3:
		return clean[0] + ", " + clean[1] + ", or " + clean[2]
	default:
		return fmt.Sprintf("%s, %s, or %d more", clean[0], clean[1], len(values)-2)
	}
}

func hasIdentityOrDisallowedFailure(failure *catalog.EntryFailure) bool {
	if failure == nil {
		return false
	}
	for _, f := range failure.Failures {
		if !f.IsAuthContext() || f.Kind == catalog.FailureDisallowedValue {
			return true
		}
	}
	return false
}

func hasSourceClaimBlock(failure *catalog.EntryFailure) bool {
	if failure == nil {
		return false
	}
	for _, f := range failure.Failures {
		if f.Kind != catalog.FailureClaimUnknown && f.Kind != catalog.FailureMaxAgeMissing {
			continue
		}
		switch f.UnknownReason {
		case catalog.ClaimUnknownOverage, catalog.ClaimUnknownUnverified, catalog.ClaimUnknownMissing:
			return true
		}
	}
	return false
}

func formatAge(d time.Duration) string {
	if d < time.Second {
		return "less than 1s"
	}
	if d < time.Minute {
		return fmt.Sprintf("%ds", int(d/time.Second))
	}
	return notify.FormatDuration(d.Truncate(time.Minute))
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

// formatMaintenanceConfig renders the gate groups a maintenance check enables,
// so the approver sees what the check reads.
func formatMaintenanceConfig(c *maintenance.Config) string {
	var parts []string
	if c.Prometheus != nil {
		parts = append(parts, "prometheus="+notify.Clean(c.Prometheus.Namespace+"/"+c.Prometheus.Service, 300))
	}
	if c.Ceph != nil {
		osds := 0
		for _, ids := range c.Ceph.OSDs {
			osds += len(ids)
		}
		passFlags := ""
		if len(c.Ceph.PassFlags) > 0 {
			passFlags = ", pass-wide flags " + notify.Clean(strings.Join(c.Ceph.PassFlags, ","), 100)
		}
		parts = append(parts, fmt.Sprintf("ceph=%s/%s (%d hosts, %d OSDs, %d mons, pool size %d%s)",
			notify.Clean(c.Ceph.Namespace, 63), notify.Clean(c.Ceph.Cluster, 253), len(c.Ceph.OSDs), osds, len(c.Ceph.Mons), c.Ceph.PoolSize, passFlags))
	}
	if c.CNPG != nil {
		parts = append(parts, "cnpg (backup age <= "+c.CNPG.MaxBackupAge.Duration.String()+")")
	}
	if c.ArgoCD != nil {
		parts = append(parts, "argocd="+notify.Clean(c.ArgoCD.Namespace, 63))
	}
	if c.Mesh != nil {
		parts = append(parts, "mesh="+notify.Clean(c.Mesh.Namespace, 63))
	}
	if c.BGP != nil {
		parts = append(parts, fmt.Sprintf("bgp (%d expected peers, %d routes per node)", len(c.BGP.Peers), c.BGP.AdvertisedRoutesPerNode))
	}
	if c.MinMemAvailableGiB > 0 {
		parts = append(parts, fmt.Sprintf("memory >= %d GiB", c.MinMemAvailableGiB))
	}
	if len(c.OSImages) > 0 {
		parts = append(parts, "allowed OS images="+notify.Clean(strings.Join(c.OSImages, " or "), 300))
	}
	parts = append(parts, fmt.Sprintf("%d workloads, %d webhooks, %d node agents, %d VMIs",
		len(c.Workloads), len(c.Webhooks), len(c.NodeAgents), len(c.LiveMigrateVMIs)))
	return strings.Join(parts, "; ")
}
