package catalog

import (
	"slices"
	"time"

	"github.com/axolotlcloud/jita/api/v1alpha1"
)

func subjectSource(s v1alpha1.Subject) string {
	if s.Source == "" {
		return KubernetesSource
	}
	return s.Source
}

// FindSubject looks up a subject entry in ac by its unique name.
func FindSubject(ac *v1alpha1.AccessCatalog, name string) (v1alpha1.Subject, bool) {
	if ac == nil || name == "" {
		return v1alpha1.Subject{}, false
	}
	for _, s := range ac.Spec.Subjects {
		if s.Name == name {
			return s, true
		}
	}
	return v1alpha1.Subject{}, false
}

// UnknownSubjectGrants returns any grant names in s.Grants that do not exist
// in ac.Spec.Grants. Entries with unknown grants match nothing.
func UnknownSubjectGrants(ac *v1alpha1.AccessCatalog, s v1alpha1.Subject) []string {
	if ac == nil || len(s.Grants) == 0 || (len(s.Grants) == 1 && s.Grants[0] == v1alpha1.WildcardAll) {
		return nil
	}
	var unknown []string
	for _, gn := range s.Grants {
		if gn == v1alpha1.WildcardAll {
			continue
		}
		if _, found := FindGrant(ac, gn); !found {
			unknown = append(unknown, gn)
		}
	}
	return unknown
}

// SubjectMatch is the subject entry an identity matched and the minimal
// matched and verified-absent claim values to record in spec.subject.claims.
type SubjectMatch struct {
	Subject v1alpha1.Subject
	Claims  map[string]v1alpha1.ClaimRecord
}

// MatchKubernetesSubject returns the first kubernetes subject entry in ac that
// matches the user and covers grant (or any grant when grant is empty).
func MatchKubernetesSubject(
	ac *v1alpha1.AccessCatalog,
	username, uid string,
	groups []string,
	extra map[string][]string,
	grant string,
) (SubjectMatch, bool) {
	if ac == nil || username == "" {
		return SubjectMatch{}, false
	}
	raw := KubernetesUserClaims(username, uid, groups, extra)
	claims := make(map[string]ClaimData, len(raw))
	for k, v := range raw {
		claims[k] = ClaimData{Values: v, Complete: true}
	}
	for _, s := range ac.Spec.Subjects {
		if subjectSource(s) != KubernetesSource || len(UnknownSubjectGrants(ac, s)) > 0 || !scopeListMatches(s.Grants, grant, true) {
			continue
		}
		if hasMaxAgeCondition(s.When) {
			continue
		}
		if matched, _, ok := matchConditions(s.Name, s.When, claims, true, time.Time{}); ok {
			return SubjectMatch{Subject: s, Claims: matched}, true
		}
	}
	return SubjectMatch{}, false
}

// IsSubject reports whether a request's recorded spec.subject satisfies the
// named subject entry in ac for grant and is consistent with requester.
func IsSubject(ac *v1alpha1.AccessCatalog, grant string, requester v1alpha1.ServiceAccountReference, details v1alpha1.SubjectDetails) bool {
	if ac == nil || requester.Namespace == "" || requester.Name == "" || details.Entry == "" {
		return false
	}
	if !validClaimRecords(details.Claims, true) {
		return false
	}
	if !recordConsistentWithIdentity(details.Claims, "username", ServiceAccountUsername(requester)) {
		return false
	}
	s, found := FindSubject(ac, details.Entry)
	if !found || subjectSource(s) != KubernetesSource || len(UnknownSubjectGrants(ac, s)) > 0 || !scopeListMatches(s.Grants, grant, false) {
		return false
	}
	if hasMaxAgeCondition(s.When) {
		return false
	}
	return satisfiesConditions(s.When, details.Claims, time.Time{})
}

// IsSubjectApproval reports whether the evidence recorded on ap proves that
// the approving Kubernetes identity matches any subject entry covering grant
// in ac.
//
// Because an approval records only the approver's identity (ap.By) and the
// minimal claims that satisfied its approver entry, this retrospective check
// decides only what that recorded evidence can prove: exact username matches
// (username is single-valued), deterministic ServiceAccount groups, single-
// valued uid when matched, and recorded matched/absent values on other claims.
// Any unrecorded claim or unchecked value is treated as unknown and never
// satisfies a negative (notValues) condition. The admission policy performs
// the authoritative check against the full live request.userInfo.
func IsSubjectApproval(ac *v1alpha1.AccessCatalog, grant string, ap v1alpha1.Approval) bool {
	if ac == nil {
		return false
	}
	src, id, ok := ParseApprovedBy(ap.By)
	if !ok || src != KubernetesSource {
		return false
	}
	claims := map[string]ClaimData{
		"username": {Values: []string{id}, Complete: true},
	}
	var groups []string
	var groupsChecked []string
	if ref, isSA := ParseServiceAccountUsername(id); isSA {
		groups = []string{
			"system:serviceaccounts",
			"system:serviceaccounts:" + ref.Namespace,
			"system:authenticated",
		}
	}
	for k, rec := range ap.Claims {
		if k == "username" || !validKubernetesClaimKey(k) {
			continue
		}
		if k == "groups" {
			if rec.Matched != "" && !slices.Contains(groups, rec.Matched) {
				groups = append(groups, rec.Matched)
			}
			for _, a := range rec.Absent {
				if !slices.Contains(groupsChecked, a) {
					groupsChecked = append(groupsChecked, a)
				}
			}
			continue
		}
		var vals []string
		if rec.Matched != "" {
			vals = []string{rec.Matched}
		}
		claims[k] = ClaimData{
			Values:   vals,
			Complete: k == "uid" && rec.Matched != "",
			Checked:  rec.Absent,
		}
	}
	if len(groups) > 0 || len(groupsChecked) > 0 {
		claims["groups"] = ClaimData{Values: groups, Checked: groupsChecked}
	}
	for _, s := range ac.Spec.Subjects {
		if subjectSource(s) != KubernetesSource || len(UnknownSubjectGrants(ac, s)) > 0 || !scopeListMatches(s.Grants, grant, false) {
			continue
		}
		if hasMaxAgeCondition(s.When) {
			continue
		}
		if _, _, ok := matchConditions(s.Name, s.When, claims, false, time.Time{}); ok {
			return true
		}
	}
	return false
}
