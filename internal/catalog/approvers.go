package catalog

import (
	"regexp"
	"slices"
	"strings"

	"github.com/axolotlcloud/jita/api/v1alpha1"
)

// KubernetesSource is the built-in approver source for direct Kubernetes users.
const KubernetesSource = "kubernetes"

var (
	sourceNamePattern = regexp.MustCompile(`^[a-z0-9]([a-z0-9.-]*[a-z0-9])?$`)
	entryNamePattern  = regexp.MustCompile(`^[a-z0-9]([-a-z0-9]*[a-z0-9])?$`)
)

// ValidSourceName reports whether name matches the AccessCatalog source pattern.
func ValidSourceName(name string) bool {
	return len(name) >= 1 && len(name) <= 63 && sourceNamePattern.MatchString(name)
}

// ValidEntryName reports whether name matches the AccessCatalog approver entry
// name pattern.
func ValidEntryName(name string) bool {
	return len(name) >= 1 && len(name) <= 40 && entryNamePattern.MatchString(name)
}

// ApprovedBy returns the <source>:<identity> value stored in status.approvedBy
// and status.decidedBy.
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

// IsSubjectApprovedBy reports whether approvedBy names one of ac's subjects
// under the kubernetes source.
func IsSubjectApprovedBy(ac *v1alpha1.AccessCatalog, approvedBy string) bool {
	src, id, ok := ParseApprovedBy(approvedBy)
	return ok && src == KubernetesSource && IsSubjectUsername(ac, id)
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
	if ac == nil || len(a.Grants) == 0 {
		return nil
	}
	var unknown []string
	for _, gn := range a.Grants {
		if _, found := FindGrant(ac, gn); !found {
			unknown = append(unknown, gn)
		}
	}
	return unknown
}

// ApproverMatch is the approver entry an identity matched and the minimal
// matched and verified-absent claim values to record in status.approver.claims.
type ApproverMatch struct {
	Approver v1alpha1.Approver
	Claims   map[string]v1alpha1.ClaimRecord
}

func grantMatches(a v1alpha1.Approver, grant string, allowAny bool) bool {
	if len(a.Grants) == 0 {
		return true
	}
	if allowAny && grant == "" {
		return true
	}
	return slices.Contains(a.Grants, grant)
}

func hasUsernameValuesCondition(when []v1alpha1.ClaimCondition) bool {
	for _, w := range when {
		if w.Claim == "username" && len(w.Values) > 0 {
			return true
		}
	}
	return false
}

// matchConditions checks that every condition in when holds against claims
// (exact match) and returns one matched value and all verified-absent values
// per claim.
func matchConditions(when []v1alpha1.ClaimCondition, claims map[string][]string) (map[string]v1alpha1.ClaimRecord, bool) {
	if len(when) == 0 {
		return nil, false
	}
	out := make(map[string]v1alpha1.ClaimRecord, len(when))
	for _, w := range when {
		if len(w.Values) == 0 && len(w.NotValues) == 0 {
			return nil, false
		}
		if _, dup := out[w.Claim]; dup {
			return nil, false
		}
		vals := claims[w.Claim]
		var rec v1alpha1.ClaimRecord
		if len(w.Values) > 0 {
			for _, v := range vals {
				if slices.Contains(w.Values, v) {
					rec.Matched = v
					break
				}
			}
			if rec.Matched == "" {
				return nil, false
			}
		}
		if len(w.NotValues) > 0 {
			for _, nv := range w.NotValues {
				if slices.Contains(vals, nv) {
					return nil, false
				}
				if !slices.Contains(rec.Absent, nv) {
					rec.Absent = append(rec.Absent, nv)
				}
			}
		}
		out[w.Claim] = rec
	}
	return out, true
}

func satisfiesConditions(when []v1alpha1.ClaimCondition, recorded map[string]v1alpha1.ClaimRecord) bool {
	if len(when) == 0 {
		return false
	}
	for _, w := range when {
		if len(w.Values) == 0 && len(w.NotValues) == 0 {
			return false
		}
		rec, ok := recorded[w.Claim]
		if !ok {
			return false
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

// MatchSourceApprover returns the first approver in ac for source that matches
// claims and covers grant (or any grant when grant is empty).
func MatchSourceApprover(ac *v1alpha1.AccessCatalog, source string, claims map[string][]string, grant string) (ApproverMatch, bool) {
	if ac == nil || !ValidSourceName(source) || source == KubernetesSource {
		return ApproverMatch{}, false
	}
	for _, a := range ac.Spec.Approvers {
		if a.Source != source || len(UnknownApproverGrants(ac, a)) > 0 || !grantMatches(a, grant, true) {
			continue
		}
		if matched, ok := matchConditions(a.When, claims); ok {
			return ApproverMatch{Approver: a, Claims: matched}, true
		}
	}
	return ApproverMatch{}, false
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
// matches the user and covers grant (or any grant when grant is empty).
// ServiceAccounts match only entries naming their username in values.
func MatchKubernetesApprover(
	ac *v1alpha1.AccessCatalog,
	username, uid string,
	groups []string,
	extra map[string][]string,
	grant string,
) (ApproverMatch, bool) {
	if ac == nil || username == "" {
		return ApproverMatch{}, false
	}
	claims := KubernetesUserClaims(username, uid, groups, extra)
	isSA := isServiceAccount(username)
	for _, a := range ac.Spec.Approvers {
		if a.Source != KubernetesSource || len(UnknownApproverGrants(ac, a)) > 0 || !grantMatches(a, grant, true) {
			continue
		}
		if isSA && !hasUsernameValuesCondition(a.When) {
			continue
		}
		if matched, ok := matchConditions(a.When, claims); ok {
			return ApproverMatch{Approver: a, Claims: matched}, true
		}
	}
	return ApproverMatch{}, false
}

// ApproverClaimValues returns, for each claim referenced by source in ac, the
// unique values mentioned in values or notValues across all entries for source.
func ApproverClaimValues(ac *v1alpha1.AccessCatalog, source string) map[string][]string {
	if ac == nil || source == "" {
		return nil
	}
	out := map[string][]string{}
	for _, a := range ac.Spec.Approvers {
		if a.Source != source {
			continue
		}
		for _, w := range a.When {
			for _, v := range w.Values {
				if !slices.Contains(out[w.Claim], v) {
					out[w.Claim] = append(out[w.Claim], v)
				}
			}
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

func recordsDisjoint(claims map[string]v1alpha1.ClaimRecord) bool {
	for _, rec := range claims {
		if rec.Matched != "" && slices.Contains(rec.Absent, rec.Matched) {
			return false
		}
	}
	return true
}

// IsApprover reports whether an approval recorded as approvedBy and details
// satisfies the named approver entry (details.Entry) in ac for grant. It
// mirrors the admission policy so a stale or edited approval can't grant
// access after its entry is removed, narrowed, or loses access to grant.
func IsApprover(ac *v1alpha1.AccessCatalog, grant, approvedBy string, details *v1alpha1.ApproverDetails) bool {
	if ac == nil || details == nil || details.Entry == "" || len(details.Claims) == 0 || !recordsDisjoint(details.Claims) {
		return false
	}
	src, id, ok := ParseApprovedBy(approvedBy)
	if !ok {
		return false
	}
	if src == KubernetesSource {
		if !recordConsistentWithIdentity(details.Claims, "username", id) {
			return false
		}
	} else {
		if !recordConsistentWithIdentity(details.Claims, "sub", id) {
			return false
		}
	}
	a, found := FindApprover(ac, details.Entry)
	if !found || a.Source != src || len(UnknownApproverGrants(ac, a)) > 0 || !grantMatches(a, grant, false) {
		return false
	}
	if src == KubernetesSource && isServiceAccount(id) && !hasUsernameValuesCondition(a.When) {
		return false
	}
	return satisfiesConditions(a.When, details.Claims)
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
