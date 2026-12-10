package catalog

import (
	"slices"
	"strings"

	"github.com/axolotlcloud/jita/api/v1alpha1"
)

// OIDCApprovedByPrefix starts every status.approvedBy written by the web interface.
const OIDCApprovedByPrefix = "oidc:"

// OIDCApprovedBy returns the status.approvedBy value for a web approval. OIDC
// issuers have no fragment, so the first # separates issuer and subject.
func OIDCApprovedBy(issuer, subject string) string {
	return OIDCApprovedByPrefix + issuer + "#" + subject
}

// OIDCIdentity is an identity verified from an ID token.
type OIDCIdentity struct {
	Issuer        string
	Subject       string
	Email         string
	EmailVerified bool
	Groups        []string
}

// OIDCMatch is the approver entry an identity matched, and the email or group
// it matched by, if any.
type OIDCMatch struct {
	Approver v1alpha1.OIDCApprover
	Email    string
	Group    string
}

// MatchOIDCApprover returns the first OIDC approver in ac that matches id.
// Subject matches are preferred, then email, then group, so the recorded
// approval is as specific as possible.
func MatchOIDCApprover(ac *v1alpha1.AccessCatalog, id OIDCIdentity) (OIDCMatch, bool) {
	if ac == nil || id.Issuer == "" || id.Subject == "" {
		return OIDCMatch{}, false
	}
	var byEmail, byGroup *OIDCMatch
	for _, a := range ac.Spec.Approvers {
		o := a.OIDC
		if o == nil || o.Issuer != id.Issuer {
			continue
		}
		switch {
		case o.Subject != "":
			if o.Subject == id.Subject {
				return OIDCMatch{Approver: *o}, true
			}
		case o.Email != "":
			if byEmail == nil && id.EmailVerified && id.Email != "" && EqualFoldASCII(o.Email, id.Email) {
				byEmail = &OIDCMatch{Approver: *o, Email: LowerASCII(id.Email)}
			}
		case o.Group != "":
			if byGroup == nil && slices.Contains(id.Groups, o.Group) {
				byGroup = &OIDCMatch{Approver: *o, Group: o.Group}
			}
		}
	}
	if byEmail != nil {
		return *byEmail, true
	}
	if byGroup != nil {
		return *byGroup, true
	}
	return OIDCMatch{}, false
}

// ApproverGroups returns the groups named by the OIDC approvers for issuer.
func ApproverGroups(ac *v1alpha1.AccessCatalog, issuer string) []string {
	if ac == nil {
		return nil
	}
	var out []string
	for _, a := range ac.Spec.Approvers {
		if a.OIDC != nil && a.OIDC.Issuer == issuer && a.OIDC.Group != "" && !slices.Contains(out, a.OIDC.Group) {
			out = append(out, a.OIDC.Group)
		}
	}
	return out
}

// IsApprover reports whether an approval recorded as approvedBy and details
// names one of ac's approvers. It mirrors the admission policy so a stale or
// edited approval can't grant access after its approver leaves the catalog.
func IsApprover(ac *v1alpha1.AccessCatalog, approvedBy string, details *v1alpha1.ApproverDetails) bool {
	if ac == nil || approvedBy == "" {
		return false
	}
	for _, a := range ac.Spec.Approvers {
		switch {
		case a.Kubernetes != nil:
			if kubernetesApproverMatches(*a.Kubernetes, approvedBy, details) {
				return true
			}
		case a.OIDC != nil:
			if oidcApproverMatches(*a.OIDC, approvedBy, details) {
				return true
			}
		}
	}
	return false
}

// MatchKubernetesApprover returns the first Kubernetes approver in ac that
// matches the user. It prefers username entries, and ServiceAccounts match
// only by username so a broad group can't make workloads approvers.
func MatchKubernetesApprover(ac *v1alpha1.AccessCatalog, username string, groups []string) (v1alpha1.KubernetesApprover, bool) {
	if ac == nil || username == "" {
		return v1alpha1.KubernetesApprover{}, false
	}
	var byGroup *v1alpha1.KubernetesApprover
	for _, a := range ac.Spec.Approvers {
		k := a.Kubernetes
		if k == nil {
			continue
		}
		if k.Username != "" && k.Username == username {
			return *k, true
		}
		if byGroup == nil && k.Group != "" && !isServiceAccount(username) && slices.Contains(groups, k.Group) {
			byGroup = k
		}
	}
	if byGroup != nil {
		return *byGroup, true
	}
	return v1alpha1.KubernetesApprover{}, false
}

func kubernetesApproverMatches(k v1alpha1.KubernetesApprover, approvedBy string, details *v1alpha1.ApproverDetails) bool {
	// Web identities never match Kubernetes entries; the admission policy
	// lets only the web interface record them.
	if IsOIDCApprovedBy(approvedBy) {
		return false
	}
	switch {
	case k.Username != "":
		return k.Username == approvedBy
	case k.Group != "":
		return !isServiceAccount(approvedBy) && details != nil && details.Group == k.Group
	}
	return false
}

// IsOIDCApprovedBy reports whether s has the form the web interface records,
// oidc:<issuer URL>#<subject>.
func IsOIDCApprovedBy(s string) bool {
	rest, ok := strings.CutPrefix(s, OIDCApprovedByPrefix)
	if !ok {
		return false
	}
	issuer, _, ok := strings.Cut(rest, "#")
	return ok && (strings.HasPrefix(issuer, "https://") || strings.HasPrefix(issuer, "http://"))
}

func isServiceAccount(username string) bool {
	return strings.HasPrefix(username, serviceAccountUsernamePrefix)
}

func oidcApproverMatches(o v1alpha1.OIDCApprover, approvedBy string, details *v1alpha1.ApproverDetails) bool {
	prefix := OIDCApprovedBy(o.Issuer, "")
	subject, ok := strings.CutPrefix(approvedBy, prefix)
	if !ok || subject == "" {
		return false
	}
	switch {
	case o.Subject != "":
		return subject == o.Subject
	case o.Email != "":
		return details != nil && details.Email != "" && EqualFoldASCII(details.Email, o.Email)
	case o.Group != "":
		return details != nil && details.Group == o.Group
	}
	return false
}

// LowerASCII lowercases ASCII letters only, matching CEL's lowerAscii.
func LowerASCII(s string) string {
	b := []byte(s)
	for i, c := range b {
		if 'A' <= c && c <= 'Z' {
			b[i] = c + ('a' - 'A')
		}
	}
	return string(b)
}

// EqualFoldASCII compares a and b ignoring ASCII case only.
func EqualFoldASCII(a, b string) bool {
	return LowerASCII(a) == LowerASCII(b)
}
