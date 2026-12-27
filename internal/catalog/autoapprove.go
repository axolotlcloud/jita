package catalog

import (
	"fmt"
	"slices"
	"time"

	"github.com/axolotlcloud/jita/api/v1alpha1"
)

// SystemSource is the reserved identity source of automatic approvals
// (status.approvals[].by system:jita:auto). No approver entry or
// IdentitySource can use it.
const SystemSource = "system"

// AutoApproveMaxDuration is the longest autoApprove.maxDuration a grant can set.
const AutoApproveMaxDuration = time.Hour

// AutoApproveClaimGrant and AutoApproveClaimSubject are the claim keys an
// automatic approval records: the grant and subject entry it covered.
const (
	AutoApproveClaimGrant   = "grant"
	AutoApproveClaimSubject = "subject"
)

// IsAutoApproval reports whether ap claims to be an automatic approval.
func IsAutoApproval(ap v1alpha1.Approval) bool {
	return ap.By == v1alpha1.AutoApproveBy
}

// DecidingApprovalIndex preserves automatic attribution for requests that
// already recorded a racing human approval under an older admission policy.
func DecidingApprovalIndex(approvals []v1alpha1.Approval) int {
	if i := slices.IndexFunc(approvals, IsAutoApproval); i >= 0 {
		return i
	}
	return len(approvals) - 1
}

// EffectiveDuration returns the request's duration, or the grant's default
// when the request omits one.
func EffectiveDuration(spec v1alpha1.AccessRequestSpec, grant v1alpha1.CatalogGrant) time.Duration {
	if spec.Duration != nil {
		return spec.Duration.Duration
	}
	return grant.DefaultDuration.Duration
}

// CheckAutoApproveLimits checks the provider-independent limits of grant's
// autoApprove opt-in for a request: the grant opts in, the request's subject
// entry is listed (or the list is empty), and its effective duration is
// within autoApprove.maxDuration, the grant's maxDuration, and the hard cap.
func CheckAutoApproveLimits(grant v1alpha1.CatalogGrant, spec v1alpha1.AccessRequestSpec) error {
	aa := grant.AutoApprove
	if aa == nil {
		return fmt.Errorf("grant %q does not opt in to autoApprove", grant.Name)
	}
	if spec.Grant != grant.Name {
		return fmt.Errorf("request is for grant %q, not %q", spec.Grant, grant.Name)
	}
	limit := aa.MaxDuration.Duration
	if limit <= 0 || limit > AutoApproveMaxDuration || limit > grant.MaxDuration.Duration {
		return fmt.Errorf("grant %q has invalid autoApprove.maxDuration %s", grant.Name, limit)
	}
	if len(aa.Subjects) > 0 && !slices.Contains(aa.Subjects, spec.Subject.Entry) {
		return fmt.Errorf("subject entry %q is not listed in grant %q autoApprove.subjects", spec.Subject.Entry, grant.Name)
	}
	d := EffectiveDuration(spec, grant)
	if d <= 0 || d > limit {
		return fmt.Errorf("duration %s exceeds grant %q autoApprove.maxDuration %s", d, grant.Name, limit)
	}
	return nil
}

// AutoApproveAccepted reports whether ap reports a current AutoApprove=True
// condition for grant, validated against ac's UID and generation.
func AutoApproveAccepted(ap *v1alpha1.AccessProvider, grant v1alpha1.CatalogGrant, ac *v1alpha1.AccessCatalog) (bool, string) {
	if ap == nil || ac == nil {
		return false, "access provider or catalog is missing"
	}
	for _, gs := range ap.Status.Grants {
		if gs.Name != grant.Name {
			continue
		}
		if gs.ObservedCatalogUID != string(ac.UID) {
			return false, fmt.Sprintf("access provider %q has not validated grant %q for the current catalog", grant.Provider, grant.Name)
		}
		for _, c := range gs.Conditions {
			if c.Type != v1alpha1.ConditionAutoApprove {
				continue
			}
			if c.ObservedGeneration != ac.Generation {
				return false, fmt.Sprintf("access provider %q validated autoApprove for catalog generation %d, waiting for generation %d", grant.Provider, c.ObservedGeneration, ac.Generation)
			}
			if c.Status != "True" {
				return false, fmt.Sprintf("access provider %q refused autoApprove for grant %q", grant.Provider, grant.Name)
			}
			return true, ""
		}
		return false, fmt.Sprintf("access provider %q has not accepted autoApprove for grant %q", grant.Provider, grant.Name)
	}
	return false, fmt.Sprintf("access provider %q has not validated grant %q yet", grant.Provider, grant.Name)
}

// AutoApprovalClaimsMatch reports whether an automatic approval records
// exactly the grant and subject entry of the request it approves.
func AutoApprovalClaimsMatch(ap v1alpha1.Approval, spec v1alpha1.AccessRequestSpec) bool {
	if len(ap.Claims) != 2 {
		return false
	}
	g, okG := ap.Claims[AutoApproveClaimGrant]
	s, okS := ap.Claims[AutoApproveClaimSubject]
	return okG && okS &&
		g.Matched == spec.Grant && len(g.Absent) == 0 &&
		s.Matched == spec.Subject.Entry && len(s.Absent) == 0
}
