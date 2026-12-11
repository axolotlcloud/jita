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

// ClaimUnknownReason explains why an approval source couldn't verify a claim.
type ClaimUnknownReason string

const (
	// ClaimUnknownMissing means the claim wasn't present in the token or had an
	// unsupported value type.
	ClaimUnknownMissing ClaimUnknownReason = "missing"
	// ClaimUnknownOverage means the provider omitted groups because the user
	// belongs to too many (such as Microsoft Entra ID overage).
	ClaimUnknownOverage ClaimUnknownReason = "groups_overage"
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
// fresh sign-in. Otherwise the claim is unknown (Unknown explains why) and no
// value may be attested as absent.
type ClaimData struct {
	Values   []string           `json:"v,omitempty"`
	Complete bool               `json:"c,omitempty"`
	Checked  []string           `json:"k,omitempty"`
	Unknown  ClaimUnknownReason `json:"u,omitempty"`
}

// ClaimBlock explains why an approver entry couldn't be verified against the
// caller's claims.
type ClaimBlock struct {
	Claim  string
	Reason ClaimUnknownReason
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
// per claim. When completeByDefault is false, claims not proven complete or
// checked never satisfy notValues.
func matchConditions(when []v1alpha1.ClaimCondition, claims map[string]ClaimData, completeByDefault bool) (map[string]v1alpha1.ClaimRecord, *ClaimBlock, bool) {
	if len(when) == 0 {
		return nil, nil, false
	}
	out := make(map[string]v1alpha1.ClaimRecord, len(when))
	var firstBlock *ClaimBlock
	recordBlock := func(claim string, reason ClaimUnknownReason) {
		if firstBlock == nil {
			firstBlock = &ClaimBlock{Claim: claim, Reason: reason}
		}
	}
	for _, w := range when {
		if len(w.Values) == 0 && len(w.NotValues) == 0 {
			return nil, nil, false
		}
		if _, dup := out[w.Claim]; dup {
			return nil, nil, false
		}
		cd, exists := claims[w.Claim]
		if !exists {
			if completeByDefault {
				cd = ClaimData{Complete: true}
			} else {
				cd = ClaimData{Unknown: ClaimUnknownMissing}
			}
		}
		// Any disallowed value actually present is a definitive mismatch.
		for _, nv := range w.NotValues {
			if slices.Contains(cd.Values, nv) {
				return nil, nil, false
			}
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
				switch {
				case cd.Complete:
					return nil, nil, false
				case cd.Unknown == ClaimUnknownMissing:
					// A missing claim simply doesn't hold any required positive value.
					return nil, nil, false
				case cd.Unknown != "":
					recordBlock(w.Claim, cd.Unknown)
				default:
					allChecked := len(cd.Checked) > 0
					for _, v := range w.Values {
						if !slices.Contains(cd.Checked, v) {
							allChecked = false
							break
						}
					}
					if allChecked {
						return nil, nil, false
					}
					if len(cd.Checked) > 0 {
						recordBlock(w.Claim, ClaimUnknownStale)
					} else {
						return nil, nil, false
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
				switch {
				case cd.Unknown != "":
					recordBlock(w.Claim, cd.Unknown)
				case len(cd.Checked) > 0:
					recordBlock(w.Claim, ClaimUnknownStale)
				default:
					recordBlock(w.Claim, ClaimUnknownMissing)
				}
			}
		}
		out[w.Claim] = rec
	}
	if firstBlock != nil {
		return nil, firstBlock, false
	}
	return out, nil, true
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

func blockPriority(r ClaimUnknownReason) int {
	switch r {
	case ClaimUnknownStale:
		return 3
	case ClaimUnknownOverage, ClaimUnknownUnverified:
		return 2
	case ClaimUnknownMissing:
		return 1
	default:
		return 0
	}
}

// MatchSourceApprover returns the first approver in ac for source that matches
// claims and covers grant (or any grant when grant is empty). If no entry
// matches but at least one couldn't be verified because a claim was unknown or
// unchecked at sign-in, it returns that ClaimBlock.
func MatchSourceApprover(ac *v1alpha1.AccessCatalog, source string, claims map[string]ClaimData, grant string) (ApproverMatch, *ClaimBlock, bool) {
	if ac == nil || !ValidSourceName(source) || source == KubernetesSource {
		return ApproverMatch{}, nil, false
	}
	var bestBlock *ClaimBlock
	for _, a := range ac.Spec.Approvers {
		if a.Source != source || len(UnknownApproverGrants(ac, a)) > 0 || !grantMatches(a, grant, true) {
			continue
		}
		matched, block, ok := matchConditions(a.When, claims, false)
		if ok {
			return ApproverMatch{Approver: a, Claims: matched}, nil, true
		}
		if block != nil && (bestBlock == nil || blockPriority(block.Reason) > blockPriority(bestBlock.Reason)) {
			bestBlock = block
		}
	}
	return ApproverMatch{}, bestBlock, false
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
	raw := KubernetesUserClaims(username, uid, groups, extra)
	claims := make(map[string]ClaimData, len(raw))
	for k, v := range raw {
		claims[k] = ClaimData{Values: v, Complete: true}
	}
	isSA := isServiceAccount(username)
	for _, a := range ac.Spec.Approvers {
		if a.Source != KubernetesSource || len(UnknownApproverGrants(ac, a)) > 0 || !grantMatches(a, grant, true) {
			continue
		}
		if isSA && !hasUsernameValuesCondition(a.When) {
			continue
		}
		if matched, _, ok := matchConditions(a.When, claims, true); ok {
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

// IsApprover reports whether an approval recorded as approvedBy and details
// satisfies the named approver entry (details.Entry) in ac for grant. It
// mirrors the admission policy so a stale or edited approval can't grant
// access after its entry is removed, narrowed, or loses access to grant.
func IsApprover(ac *v1alpha1.AccessCatalog, grant, approvedBy string, details *v1alpha1.ApproverDetails) bool {
	if ac == nil || details == nil || details.Entry == "" {
		return false
	}
	src, id, ok := ParseApprovedBy(approvedBy)
	if !ok {
		return false
	}
	if !validClaimRecords(details.Claims, src == KubernetesSource) {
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
