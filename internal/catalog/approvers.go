package catalog

import (
	"regexp"
	"slices"
	"strings"
	"time"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	"github.com/axolotlcloud/jita/api/v1alpha1"
)

const (
	// KubernetesSource is the built-in identity source for direct Kubernetes users.
	KubernetesSource = "kubernetes"
	// MaxAgeClockSkew allows a recorded time claim to be slightly ahead of
	// the approval's at timestamp to absorb clock skew between the IdP and cluster.
	MaxAgeClockSkew = time.Minute
	// MaxAgeLimit is the longest allowed maxAge duration on a ClaimCondition.
	MaxAgeLimit = 24 * time.Hour
)

var (
	sourceNamePattern = regexp.MustCompile(`^[a-z0-9]([a-z0-9.-]*[a-z0-9])?$`)
	entryNamePattern  = regexp.MustCompile(`^[a-z0-9]([-a-z0-9]*[a-z0-9])?$`)
)

// ValidSourceName reports whether name matches the AccessCatalog identity source pattern.
func ValidSourceName(name string) bool {
	return len(name) >= 1 && len(name) <= 63 && sourceNamePattern.MatchString(name)
}

// ValidEntryName reports whether name matches the AccessCatalog entry name pattern.
func ValidEntryName(name string) bool {
	return len(name) >= 1 && len(name) <= 40 && entryNamePattern.MatchString(name)
}

// ApprovedBy returns the <source>:<identity> value stored in
// status.approvals[].by and status.decision.by.
func ApprovedBy(source, identity string) string {
	return source + ":" + identity
}

// ParseApprovedBy splits <source>:<identity> at the first colon.
func ParseApprovedBy(s string) (source, identity string, ok bool) {
	source, identity, ok = strings.Cut(s, ":")
	if !ok || !ValidSourceName(source) || identity == "" {
		return "", "", false
	}
	return source, identity, true
}

// FindApprover looks up an approver entry in ac by its unique name.
func FindApprover(ac *v1alpha1.AccessCatalog, name string) (v1alpha1.Approver, bool) {
	if ac == nil || name == "" {
		return v1alpha1.Approver{}, false
	}
	for _, a := range ac.Spec.Approvers {
		if a.Name == name {
			return a, true
		}
	}
	return v1alpha1.Approver{}, false
}

// UnknownApproverGrants returns any grant names in a.Grants that do not exist
// in ac.Spec.Grants. Entries with unknown grants match nothing.
func UnknownApproverGrants(ac *v1alpha1.AccessCatalog, a v1alpha1.Approver) []string {
	if ac == nil || len(a.Grants) == 0 || (len(a.Grants) == 1 && a.Grants[0] == v1alpha1.WildcardAll) {
		return nil
	}
	var unknown []string
	for _, gn := range a.Grants {
		if gn == v1alpha1.WildcardAll {
			continue
		}
		if _, found := FindGrant(ac, gn); !found {
			unknown = append(unknown, gn)
		}
	}
	return unknown
}

// UnknownApproverSubjects returns any subject entry names in a.Subjects that
// do not exist in ac.Spec.Subjects. Entries with unknown subjects match nothing.
func UnknownApproverSubjects(ac *v1alpha1.AccessCatalog, a v1alpha1.Approver) []string {
	if ac == nil || len(a.Subjects) == 0 || (len(a.Subjects) == 1 && a.Subjects[0] == v1alpha1.WildcardAll) {
		return nil
	}
	var unknown []string
	for _, sn := range a.Subjects {
		if sn == v1alpha1.WildcardAll {
			continue
		}
		if _, found := FindSubject(ac, sn); !found {
			unknown = append(unknown, sn)
		}
	}
	return unknown
}

// ClaimUnknownReason explains why an approval source couldn't verify a claim.
type ClaimUnknownReason string

const (
	// ClaimUnknownMissing means the claim wasn't present in the token or had an
	// unsupported value type.
	ClaimUnknownMissing ClaimUnknownReason = "missing"
	// ClaimUnknownOverage means the provider omitted the claim as a
	// distributed claim (_claim_names) or via the hasgroups overage signal.
	ClaimUnknownOverage ClaimUnknownReason = "overage"
	// ClaimUnknownUnverified means the email claim was ignored because
	// email_verified wasn't true.
	ClaimUnknownUnverified ClaimUnknownReason = "unverified_email"
	// ClaimUnknownStale means the claim or value wasn't checked at sign-in
	// because the catalog changed since then, so a fresh sign-in is required.
	ClaimUnknownStale ClaimUnknownReason = "stale_session"
)

// ClaimData describes what an approval source knows about a single claim.
// When Complete is true, Values is the claim's full set and any other value is
// known absent. When Complete is false and Checked is non-empty, only values in
// Checked (and not in Values) are known absent; unchecked values require a
// fresh sign-in. Timestamps carries RFC 3339 UTC timestamps kept strictly for
// maxAge recency checks and never counts as complete value or absence evidence.
// Otherwise the claim is unknown (Unknown explains why) and no value may be
// attested as absent.
type ClaimData struct {
	Values     []string           `json:"v,omitempty"`
	Complete   bool               `json:"c,omitempty"`
	Checked    []string           `json:"k,omitempty"`
	Timestamps []string           `json:"t,omitempty"`
	Unknown    ClaimUnknownReason `json:"u,omitempty"`
}

// ConditionFailureKind explains why one ClaimCondition didn't match.
type ConditionFailureKind string

const (
	// FailureMissingValue means none of the condition's required values were present.
	FailureMissingValue ConditionFailureKind = "missing_value"
	// FailureDisallowedValue means a value from notValues was present.
	FailureDisallowedValue ConditionFailureKind = "disallowed_value"
	// FailureMaxAgeStale means the recorded timestamp was older than maxAge.
	FailureMaxAgeStale ConditionFailureKind = "max_age_stale"
	// FailureMaxAgeFuture means the recorded timestamp was ahead of now beyond clock skew.
	FailureMaxAgeFuture ConditionFailureKind = "max_age_future"
	// FailureMaxAgeMissing means the time claim wasn't present or wasn't a valid RFC 3339 UTC timestamp.
	FailureMaxAgeMissing ConditionFailureKind = "max_age_missing"
	// FailureClaimUnknown means the claim was unknown or unchecked at sign-in.
	FailureClaimUnknown ConditionFailureKind = "claim_unknown"
)

// ConditionFailure describes one unmet ClaimCondition on an approver entry.
type ConditionFailure struct {
	Claim         string
	Kind          ConditionFailureKind
	UnknownReason ClaimUnknownReason
	Values        []string
	MaxAge        time.Duration
	Age           time.Duration
}

// IsAuthContext reports whether the condition concerns how or when the user signed in.
func (f ConditionFailure) IsAuthContext() bool {
	return isAuthContextClaim(f.Claim)
}

func isAuthContextClaim(claim string) bool {
	return claim == "amr" || claim == "acr" || claim == "auth_time"
}

func (f ConditionFailure) canFixWithStepUp() bool {
	if !f.IsAuthContext() {
		return false
	}
	switch f.Kind {
	case FailureMaxAgeStale, FailureMaxAgeFuture, FailureMissingValue:
		return true
	default:
		return false
	}
}

func (f ConditionFailure) needsClaimRefresh() bool {
	return f.Kind == FailureClaimUnknown && f.UnknownReason == ClaimUnknownStale
}

// EntryFailure describes why a covering approver entry didn't match.
type EntryFailure struct {
	Entry           string
	Matched         int
	IdentityMatched bool
	Failures        []ConditionFailure
}

// CanFixWithFreshSignIn reports whether every failing condition on this entry
// could be satisfied by a fresh sign-in on the same source.
func (ef *EntryFailure) CanFixWithFreshSignIn() bool {
	if ef == nil || len(ef.Failures) == 0 {
		return false
	}
	for _, f := range ef.Failures {
		if !f.canFixWithStepUp() && !f.needsClaimRefresh() {
			return false
		}
	}
	return true
}

// NeedsStepUpParams reports whether a fresh sign-in for this failure should
// send prompt=login (as opposed to only refreshing catalog claims).
func (ef *EntryFailure) NeedsStepUpParams() bool {
	if ef == nil {
		return false
	}
	for _, f := range ef.Failures {
		if f.canFixWithStepUp() {
			return true
		}
	}
	return false
}

// CanPreview reports whether identity is verified and only authentication
// context blocks approval for this entry.
func (ef *EntryFailure) CanPreview() bool {
	if ef == nil || !ef.IdentityMatched || len(ef.Failures) == 0 {
		return false
	}
	for _, f := range ef.Failures {
		if !f.IsAuthContext() {
			return false
		}
		if f.canFixWithStepUp() || f.needsClaimRefresh() ||
			(f.Kind == FailureMaxAgeMissing && f.UnknownReason == ClaimUnknownMissing) {
			continue
		}
		return false
	}
	return true
}

// TrackedClaim describes what a source needs to snapshot at sign-in for one
// claim referenced in the catalog.
type TrackedClaim struct {
	Values []string
	MaxAge bool
}

// ParseRFC3339UTC parses an RFC 3339 UTC timestamp string (ending in 'Z').
func ParseRFC3339UTC(s string) (time.Time, bool) {
	if !strings.HasSuffix(s, "Z") {
		return time.Time{}, false
	}
	t, err := time.Parse(time.RFC3339Nano, s)
	if err != nil {
		return time.Time{}, false
	}
	return t.UTC(), true
}

func validMaxAge(d *metav1.Duration) bool {
	return d != nil && d.Duration > 0 && d.Duration <= MaxAgeLimit
}

func validCondition(w v1alpha1.ClaimCondition) bool {
	if w.MaxAge != nil {
		return validMaxAge(w.MaxAge) && len(w.Values) == 0 && len(w.NotValues) == 0
	}
	return len(w.Values) > 0 || len(w.NotValues) > 0
}

func checkMaxAge(recorded string, at time.Time, maxAge time.Duration) (age time.Duration, ok, future bool) {
	if at.IsZero() || maxAge <= 0 || maxAge > MaxAgeLimit {
		return 0, false, false
	}
	recTime, valid := ParseRFC3339UTC(recorded)
	if !valid {
		return 0, false, false
	}
	if recTime.After(at.Add(MaxAgeClockSkew)) {
		return 0, false, true
	}
	age = at.Sub(recTime)
	if age > maxAge {
		return age, false, false
	}
	return age, true, false
}

// ApprovalHasFreshSignIn checks auth_time evidence from an external identity
// source against the recorded approval time, not the current time.
func ApprovalHasFreshSignIn(ap v1alpha1.Approval, maxAge time.Duration) bool {
	source, _, ok := ParseApprovedBy(ap.By)
	if !ok || source == KubernetesSource {
		return false
	}
	_, fresh, _ := checkMaxAge(ap.Claims["auth_time"].Matched, ap.At.Time, maxAge)
	return fresh
}

// ApproverMatch is the approver entry an identity matched and the minimal
// matched and verified-absent claim values to record in status.approver.claims.
type ApproverMatch struct {
	Approver v1alpha1.Approver
	Claims   map[string]v1alpha1.ClaimRecord
}

func validScopeList(items []string) bool {
	if len(items) == 0 {
		return false
	}
	if slices.Contains(items, v1alpha1.WildcardAll) {
		return len(items) == 1
	}
	return true
}

func scopeListMatches(items []string, target string, allowAny bool) bool {
	if !validScopeList(items) {
		return false
	}
	if len(items) == 1 && items[0] == v1alpha1.WildcardAll {
		return allowAny || target != ""
	}
	if allowAny && target == "" {
		return true
	}
	return target != "" && slices.Contains(items, target)
}

func grantMatches(a v1alpha1.Approver, grant string, allowAny bool) bool {
	return scopeListMatches(a.Grants, grant, allowAny)
}

func subjectMatches(a v1alpha1.Approver, subject string, allowAny bool) bool {
	return scopeListMatches(a.Subjects, subject, allowAny)
}

func hasUsernameValuesCondition(when []v1alpha1.ClaimCondition) bool {
	for _, w := range when {
		if w.Claim == "username" && len(w.Values) > 0 {
			return true
		}
	}
	return false
}

func hasMaxAgeCondition(when []v1alpha1.ClaimCondition) bool {
	for _, w := range when {
		if w.MaxAge != nil {
			return true
		}
	}
	return false
}

// matchConditions checks that every condition in when holds against claims
// (exact match, plus maxAge against now) and returns one matched value and all
// verified-absent values per claim. When completeByDefault is false, claims not
// proven complete or checked never satisfy notValues.
func matchConditions(entryName string, when []v1alpha1.ClaimCondition, claims map[string]ClaimData, completeByDefault bool, now time.Time) (map[string]v1alpha1.ClaimRecord, *EntryFailure, bool) {
	if len(when) == 0 {
		return nil, nil, false
	}
	out := make(map[string]v1alpha1.ClaimRecord, len(when))
	seen := make(map[string]bool, len(when))
	var failures []ConditionFailure
	matchedCount := 0
	identityMatched := false

	for _, w := range when {
		if !validCondition(w) || seen[w.Claim] {
			return nil, nil, false
		}
		seen[w.Claim] = true

		cd, exists := claims[w.Claim]
		if !exists {
			if completeByDefault {
				cd = ClaimData{Complete: true}
			} else {
				cd = ClaimData{Unknown: ClaimUnknownMissing}
			}
		}

		if w.MaxAge != nil {
			if len(cd.Timestamps) == 0 && len(cd.Values) == 0 && cd.Unknown == ClaimUnknownStale {
				failures = append(failures, ConditionFailure{
					Claim:         w.Claim,
					Kind:          FailureClaimUnknown,
					UnknownReason: ClaimUnknownStale,
					MaxAge:        w.MaxAge.Duration,
				})
				continue
			}
			var (
				matchedVal string
				staleAge   time.Duration
				hadStale   bool
				hadFuture  bool
			)
			candidates := cd.Timestamps
			if len(candidates) == 0 {
				candidates = cd.Values
			} else if len(cd.Values) > 0 {
				candidates = make([]string, 0, len(cd.Timestamps)+len(cd.Values))
				candidates = append(candidates, cd.Timestamps...)
				for _, v := range cd.Values {
					if !slices.Contains(candidates, v) {
						candidates = append(candidates, v)
					}
				}
			}
			for _, v := range candidates {
				if _, valid := ParseRFC3339UTC(v); !valid {
					continue
				}
				age, ok, future := checkMaxAge(v, now, w.MaxAge.Duration)
				if ok {
					matchedVal = v
					break
				}
				if future {
					hadFuture = true
				} else if !hadStale || age < staleAge {
					hadStale = true
					staleAge = age
				}
			}
			switch {
			case matchedVal != "":
				out[w.Claim] = v1alpha1.ClaimRecord{Matched: matchedVal}
				matchedCount++
			case hadStale:
				failures = append(failures, ConditionFailure{
					Claim:  w.Claim,
					Kind:   FailureMaxAgeStale,
					MaxAge: w.MaxAge.Duration,
					Age:    staleAge,
				})
			case hadFuture:
				failures = append(failures, ConditionFailure{
					Claim:  w.Claim,
					Kind:   FailureMaxAgeFuture,
					MaxAge: w.MaxAge.Duration,
				})
			default:
				reason := cd.Unknown
				if reason == "" {
					reason = ClaimUnknownMissing
				}
				failures = append(failures, ConditionFailure{
					Claim:         w.Claim,
					Kind:          FailureMaxAgeMissing,
					UnknownReason: reason,
					MaxAge:        w.MaxAge.Duration,
				})
			}
			continue
		}

		condFailed := false
		// Any disallowed value actually present is a definitive mismatch.
		for _, nv := range w.NotValues {
			if slices.Contains(cd.Values, nv) {
				failures = append(failures, ConditionFailure{Claim: w.Claim, Kind: FailureDisallowedValue})
				condFailed = true
				break
			}
		}
		if condFailed {
			continue
		}

		var rec v1alpha1.ClaimRecord
		if len(w.Values) > 0 {
			for _, v := range cd.Values {
				if slices.Contains(w.Values, v) {
					rec.Matched = v
					break
				}
			}
			if rec.Matched == "" {
				condFailed = true
				switch {
				case cd.Complete:
					failures = append(failures, ConditionFailure{Claim: w.Claim, Kind: FailureMissingValue, Values: slices.Clone(w.Values)})
				case cd.Unknown == ClaimUnknownMissing:
					failures = append(failures, ConditionFailure{Claim: w.Claim, Kind: FailureMissingValue, Values: slices.Clone(w.Values)})
				case cd.Unknown != "":
					failures = append(failures, ConditionFailure{Claim: w.Claim, Kind: FailureClaimUnknown, UnknownReason: cd.Unknown})
				default:
					allChecked := len(cd.Checked) > 0
					for _, v := range w.Values {
						if !slices.Contains(cd.Checked, v) {
							allChecked = false
							break
						}
					}
					if allChecked {
						failures = append(failures, ConditionFailure{Claim: w.Claim, Kind: FailureMissingValue, Values: slices.Clone(w.Values)})
					} else if len(cd.Checked) > 0 {
						failures = append(failures, ConditionFailure{Claim: w.Claim, Kind: FailureClaimUnknown, UnknownReason: ClaimUnknownStale})
					} else {
						failures = append(failures, ConditionFailure{Claim: w.Claim, Kind: FailureMissingValue, Values: slices.Clone(w.Values)})
					}
				}
			}
		}
		if len(w.NotValues) > 0 {
			for _, nv := range w.NotValues {
				if cd.Complete || slices.Contains(cd.Checked, nv) {
					if !slices.Contains(rec.Absent, nv) {
						rec.Absent = append(rec.Absent, nv)
					}
					continue
				}
				condFailed = true
				reason := cd.Unknown
				switch {
				case reason != "":
				case len(cd.Checked) > 0:
					reason = ClaimUnknownStale
				default:
					reason = ClaimUnknownMissing
				}
				failures = append(failures, ConditionFailure{Claim: w.Claim, Kind: FailureClaimUnknown, UnknownReason: reason})
				break
			}
		}
		if !condFailed {
			out[w.Claim] = rec
			matchedCount++
			identityMatched = identityMatched || (rec.Matched != "" && !isAuthContextClaim(w.Claim))
		}
	}
	if len(failures) > 0 {
		return nil, &EntryFailure{Entry: entryName, Matched: matchedCount, IdentityMatched: identityMatched, Failures: failures}, false
	}
	return out, nil, true
}

func satisfiesConditions(when []v1alpha1.ClaimCondition, recorded map[string]v1alpha1.ClaimRecord, approvedAt time.Time) bool {
	if len(when) == 0 {
		return false
	}
	for _, w := range when {
		if !validCondition(w) {
			return false
		}
		rec, ok := recorded[w.Claim]
		if !ok {
			return false
		}
		if w.MaxAge != nil {
			if rec.Matched == "" {
				return false
			}
			if _, ok, _ := checkMaxAge(rec.Matched, approvedAt, w.MaxAge.Duration); !ok {
				return false
			}
			continue
		}
		if len(w.Values) > 0 {
			if rec.Matched == "" || !slices.Contains(w.Values, rec.Matched) {
				return false
			}
		}
		for _, nv := range w.NotValues {
			if !slices.Contains(rec.Absent, nv) {
				return false
			}
		}
	}
	return true
}

func entryFailureScore(ef *EntryFailure) (tier, matched, negFailures int) {
	if ef == nil {
		return -1, 0, 0
	}
	if ef.CanFixWithFreshSignIn() {
		return 4, ef.Matched, -len(ef.Failures)
	}
	hasSourceBlock := false
	hasDisallowed := false
	for _, f := range ef.Failures {
		if (f.Kind == FailureClaimUnknown || f.Kind == FailureMaxAgeMissing) && (f.UnknownReason == ClaimUnknownOverage || f.UnknownReason == ClaimUnknownUnverified || f.UnknownReason == ClaimUnknownMissing) {
			hasSourceBlock = true
		}
		if f.Kind == FailureDisallowedValue {
			hasDisallowed = true
		}
	}
	switch {
	case hasSourceBlock && !hasDisallowed:
		return 3, ef.Matched, -len(ef.Failures)
	case !hasDisallowed:
		return 2, ef.Matched, -len(ef.Failures)
	default:
		return 1, ef.Matched, -len(ef.Failures)
	}
}

func betterFailure(a, b *EntryFailure) bool {
	if a.CanPreview() != b.CanPreview() {
		return a.CanPreview()
	}
	ta, ma, fa := entryFailureScore(a)
	tb, mb, fb := entryFailureScore(b)
	if ta != tb {
		return ta > tb
	}
	if ma != mb {
		return ma > mb
	}
	return fa > fb
}

// MatchSourceApprover returns the first approver in ac for source that
// matches claims at now and covers grant (or any grant when grant is empty)
// and subject (or any subject when subject is empty). If no entry matches, it
// returns the most actionable EntryFailure among the entries covering grant
// and subject on source, if any.
func MatchSourceApprover(ac *v1alpha1.AccessCatalog, source string, claims map[string]ClaimData, grant, subject string, now time.Time) (ApproverMatch, *EntryFailure, bool) {
	if ac == nil || !ValidSourceName(source) || source == KubernetesSource {
		return ApproverMatch{}, nil, false
	}
	var bestFailure *EntryFailure
	for _, a := range ac.Spec.Approvers {
		if a.Source != source ||
			len(UnknownApproverGrants(ac, a)) > 0 || !grantMatches(a, grant, true) ||
			len(UnknownApproverSubjects(ac, a)) > 0 || !subjectMatches(a, subject, true) {
			continue
		}
		matched, failure, ok := matchConditions(a.Name, a.When, claims, false, now)
		if ok {
			return ApproverMatch{Approver: a, Claims: matched}, nil, true
		}
		if failure != nil && (bestFailure == nil || betterFailure(failure, bestFailure)) {
			bestFailure = failure
		}
	}
	return ApproverMatch{}, bestFailure, false
}

// ApproverSourcesForRequest returns the unique identity source names in ac
// that have at least one valid approver entry covering grant (or any grant
// when grant is empty) and subject (or any subject when subject is empty),
// preserving catalog order.
func ApproverSourcesForRequest(ac *v1alpha1.AccessCatalog, grant, subject string) []string {
	if ac == nil {
		return nil
	}
	var out []string
	for _, a := range ac.Spec.Approvers {
		if len(UnknownApproverGrants(ac, a)) > 0 || !grantMatches(a, grant, true) ||
			len(UnknownApproverSubjects(ac, a)) > 0 || !subjectMatches(a, subject, true) {
			continue
		}
		if !slices.Contains(out, a.Source) {
			out = append(out, a.Source)
		}
	}
	return out
}

// KubernetesUserClaims converts Kubernetes userInfo fields into the top-level
// claims map used for source kubernetes matching.
func KubernetesUserClaims(username, uid string, groups []string, extra map[string][]string) map[string][]string {
	claims := map[string][]string{}
	if username != "" {
		claims["username"] = []string{username}
	}
	if uid != "" {
		claims["uid"] = []string{uid}
	}
	if len(groups) > 0 {
		claims["groups"] = groups
	}
	for k, v := range extra {
		if k != "" && len(v) > 0 {
			claims["extra."+k] = v
		}
	}
	return claims
}

// MatchKubernetesApprover returns the first kubernetes approver in ac that
// matches the user and covers grant (or any grant when grant is empty) and
// subject (or any subject when subject is empty). ServiceAccounts match only
// entries naming their username in values.
func MatchKubernetesApprover(
	ac *v1alpha1.AccessCatalog,
	username, uid string,
	groups []string,
	extra map[string][]string,
	grant, subject string,
) (ApproverMatch, bool) {
	if ac == nil || username == "" {
		return ApproverMatch{}, false
	}
	raw := KubernetesUserClaims(username, uid, groups, extra)
	claims := make(map[string]ClaimData, len(raw))
	for k, v := range raw {
		claims[k] = ClaimData{Values: v, Complete: true}
	}
	isSA := isServiceAccount(username)
	for _, a := range ac.Spec.Approvers {
		if a.Source != KubernetesSource ||
			len(UnknownApproverGrants(ac, a)) > 0 || !grantMatches(a, grant, true) ||
			len(UnknownApproverSubjects(ac, a)) > 0 || !subjectMatches(a, subject, true) {
			continue
		}
		if hasMaxAgeCondition(a.When) {
			continue
		}
		if isSA && !hasUsernameValuesCondition(a.When) {
			continue
		}
		if matched, _, ok := matchConditions(a.Name, a.When, claims, true, time.Time{}); ok {
			return ApproverMatch{Approver: a, Claims: matched}, true
		}
	}
	return ApproverMatch{}, false
}

// ApproverTrackedClaims returns, for each claim referenced by source in ac,
// the unique values mentioned in values or notValues and whether any condition
// uses maxAge.
func ApproverTrackedClaims(ac *v1alpha1.AccessCatalog, source string) map[string]TrackedClaim {
	if ac == nil || source == "" {
		return nil
	}
	out := map[string]TrackedClaim{}
	for _, a := range ac.Spec.Approvers {
		if a.Source != source {
			continue
		}
		for _, w := range a.When {
			tc := out[w.Claim]
			for _, v := range w.Values {
				if !slices.Contains(tc.Values, v) {
					tc.Values = append(tc.Values, v)
				}
			}
			for _, v := range w.NotValues {
				if !slices.Contains(tc.Values, v) {
					tc.Values = append(tc.Values, v)
				}
			}
			if w.MaxAge != nil {
				tc.MaxAge = true
			}
			out[w.Claim] = tc
		}
	}
	return out
}

// ApproverClaimValues returns, for each claim referenced by source in ac, the
// unique values mentioned in values or notValues across all entries for source.
func ApproverClaimValues(ac *v1alpha1.AccessCatalog, source string) map[string][]string {
	tracked := ApproverTrackedClaims(ac, source)
	if len(tracked) == 0 {
		return nil
	}
	out := make(map[string][]string, len(tracked))
	for k, tc := range tracked {
		out[k] = tc.Values
	}
	return out
}

// ApproverNotValues returns, for each claim referenced in notValues by source
// in ac, the unique disallowed values across all entries for source.
func ApproverNotValues(ac *v1alpha1.AccessCatalog, source string) map[string][]string {
	if ac == nil || source == "" {
		return nil
	}
	out := map[string][]string{}
	for _, a := range ac.Spec.Approvers {
		if a.Source != source {
			continue
		}
		for _, w := range a.When {
			for _, v := range w.NotValues {
				if !slices.Contains(out[w.Claim], v) {
					out[w.Claim] = append(out[w.Claim], v)
				}
			}
		}
	}
	return out
}

func recordConsistentWithIdentity(claims map[string]v1alpha1.ClaimRecord, claim, id string) bool {
	rec, ok := claims[claim]
	if !ok {
		return true
	}
	if rec.Matched != "" && rec.Matched != id {
		return false
	}
	return !slices.Contains(rec.Absent, id)
}

func validKubernetesClaimKey(k string) bool {
	return k == "username" || k == "uid" || k == "groups" || (strings.HasPrefix(k, "extra.") && len(k) > len("extra."))
}

func validClaimRecords(claims map[string]v1alpha1.ClaimRecord, kubernetes bool) bool {
	if len(claims) == 0 {
		return false
	}
	for k, rec := range claims {
		if k == "" || (kubernetes && !validKubernetesClaimKey(k)) {
			return false
		}
		if rec.Matched == "" && len(rec.Absent) == 0 {
			return false
		}
		for _, v := range rec.Absent {
			if v == "" || v == rec.Matched {
				return false
			}
		}
	}
	return true
}

// IsApprover reports whether approval satisfies its named approver entry in ac
// for grant and subject. It mirrors the admission policy so a stale or edited
// approval can't grant access after its entry is removed, narrowed, or loses
// access to grant or subject.
func IsApprover(ac *v1alpha1.AccessCatalog, grant, subject string, ap v1alpha1.Approval) bool {
	if ac == nil || ap.Entry == "" {
		return false
	}
	src, id, ok := ParseApprovedBy(ap.By)
	if !ok {
		return false
	}
	if !validClaimRecords(ap.Claims, src == KubernetesSource) {
		return false
	}
	if src == KubernetesSource {
		if ap.RecordedBy != id {
			return false
		}
		if !recordConsistentWithIdentity(ap.Claims, "username", id) {
			return false
		}
	} else {
		bound := ac.Status.Sources[src]
		if bound == "" || ap.RecordedBy == "" || ap.RecordedBy != bound {
			return false
		}
		if !recordConsistentWithIdentity(ap.Claims, "sub", id) {
			return false
		}
	}
	a, found := FindApprover(ac, ap.Entry)
	if !found || a.Source != src ||
		len(UnknownApproverGrants(ac, a)) > 0 || !grantMatches(a, grant, false) ||
		len(UnknownApproverSubjects(ac, a)) > 0 || !subjectMatches(a, subject, false) {
		return false
	}
	if src == KubernetesSource && hasMaxAgeCondition(a.When) {
		return false
	}
	if src == KubernetesSource && isServiceAccount(id) && !hasUsernameValuesCondition(a.When) {
		return false
	}
	return satisfiesConditions(a.When, ap.Claims, ap.At.Time)
}

// FormatClaims renders recorded claim values as a sorted summary.
func FormatClaims(claims map[string]v1alpha1.ClaimRecord) string {
	if len(claims) == 0 {
		return ""
	}
	keys := make([]string, 0, len(claims))
	for k := range claims {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	parts := make([]string, 0, len(keys))
	for _, k := range keys {
		rec := claims[k]
		if rec.Matched != "" {
			parts = append(parts, k+"="+rec.Matched)
		}
		if len(rec.Absent) > 0 {
			parts = append(parts, k+"!="+strings.Join(rec.Absent, ", "))
		}
	}
	return strings.Join(parts, "; ")
}

func isServiceAccount(username string) bool {
	return strings.HasPrefix(username, serviceAccountUsernamePrefix)
}

// LowerASCII lowercases ASCII letters only.
func LowerASCII(s string) string {
	b := []byte(s)
	for i, c := range b {
		if 'A' <= c && c <= 'Z' {
			b[i] = c + ('a' - 'A')
		}
	}
	return string(b)
}
