package catalog

import (
	"maps"
	"slices"
	"testing"

	"github.com/axolotlcloud/jita/api/v1alpha1"
)

func approverCatalog() *v1alpha1.AccessCatalog {
	ac := testAccessCatalog()
	ac.Spec.Approvers = []v1alpha1.Approver{
		{Source: KubernetesSource, When: []v1alpha1.ClaimCondition{{Claim: "username", Values: []string{"alice"}}}},
		{Source: KubernetesSource, When: []v1alpha1.ClaimCondition{{Claim: "groups", Values: []string{"platform-admins", "sre"}}}},
		{Source: KubernetesSource, When: []v1alpha1.ClaimCondition{{Claim: "groups", Values: []string{"system:serviceaccounts"}}}},
		{Source: KubernetesSource, When: []v1alpha1.ClaimCondition{{Claim: "username", Values: []string{"system:serviceaccount:ops:approver-bot"}}}},
		{Source: KubernetesSource, When: []v1alpha1.ClaimCondition{{Claim: "groups", Values: []string{"pod-leads"}}}, Grants: []string{"pod-exec"}},
		{Source: KubernetesSource, When: []v1alpha1.ClaimCondition{
			{Claim: "groups", Values: []string{"ops"}},
			{Claim: "extra.env", Values: []string{"prod"}},
		}},
		{Source: KubernetesSource, When: []v1alpha1.ClaimCondition{
			{Claim: "groups", Values: []string{"oncall"}, NotValues: []string{"contractors", "interns"}},
		}},
		{Source: KubernetesSource, When: []v1alpha1.ClaimCondition{
			{Claim: "username", NotValues: []string{"blocked-user"}},
		}, Grants: []string{"cluster-admin"}},
		{Source: "sso", When: []v1alpha1.ClaimCondition{{Claim: "sub", Values: []string{"sub-bob"}}}},
		{Source: "sso", When: []v1alpha1.ClaimCondition{{Claim: "email", Values: []string{"carol@example.com"}}}},
		{Source: "sso", When: []v1alpha1.ClaimCondition{{Claim: "groups", Values: []string{"approvers"}}}},
		{Source: "sso", When: []v1alpha1.ClaimCondition{
			{Claim: "groups", Values: []string{"sec-team"}},
			{Claim: "amr", Values: []string{"mfa", "hwk"}},
		}, Grants: []string{"cluster-admin"}},
		{Source: "sso", When: []v1alpha1.ClaimCondition{{Claim: "groups", Values: []string{"app-leads"}}}, Grants: []string{"pod-exec"}},
		{Source: "sso", When: []v1alpha1.ClaimCondition{
			{Claim: "groups", Values: []string{"staff"}, NotValues: []string{"suspended"}},
		}},
		{Source: "sso", When: []v1alpha1.ClaimCondition{
			{Claim: "groups", NotValues: []string{"external"}},
		}, Grants: []string{"pod-exec"}},
		{Source: "other-idp", When: []v1alpha1.ClaimCondition{{Claim: "sub", Values: []string{"sub-dave"}}}},
	}
	return ac
}

func claimsEqual(a, b map[string]v1alpha1.ClaimRecord) bool {
	return maps.EqualFunc(a, b, func(x, y v1alpha1.ClaimRecord) bool {
		return slices.Equal(x.Matched, y.Matched) && slices.Equal(x.Absent, y.Absent)
	})
}

func matched(vals ...string) v1alpha1.ClaimRecord {
	return v1alpha1.ClaimRecord{Matched: vals}
}

func TestParseApprovedBy(t *testing.T) {
	tests := []struct {
		in      string
		wantSrc string
		wantID  string
		wantOK  bool
	}{
		{in: "kubernetes:alice", wantSrc: "kubernetes", wantID: "alice", wantOK: true},
		{in: "kubernetes:system:serviceaccount:ops:bot", wantSrc: "kubernetes", wantID: "system:serviceaccount:ops:bot", wantOK: true},
		{in: "sso:sub-123", wantSrc: "sso", wantID: "sub-123", wantOK: true},
		{in: "alice", wantOK: false},
		{in: ":alice", wantOK: false},
		{in: "sso:", wantOK: false},
		{in: "BadSource:sub", wantOK: false},
	}
	for _, tc := range tests {
		src, id, ok := ParseApprovedBy(tc.in)
		if ok != tc.wantOK || src != tc.wantSrc || id != tc.wantID {
			t.Errorf("ParseApprovedBy(%q) = (%q, %q, %v), want (%q, %q, %v)", tc.in, src, id, ok, tc.wantSrc, tc.wantID, tc.wantOK)
		}
	}
}

func TestMatchSourceApprover(t *testing.T) {
	ac := approverCatalog()
	cases := []struct {
		name       string
		source     string
		claims     map[string][]string
		grant      string
		ok         bool
		wantClaims map[string]v1alpha1.ClaimRecord
	}{
		{
			name:       "single sub condition",
			source:     "sso",
			claims:     map[string][]string{"sub": {"sub-bob"}},
			grant:      "pod-exec",
			ok:         true,
			wantClaims: map[string]v1alpha1.ClaimRecord{"sub": matched("sub-bob")},
		},
		{
			name:   "subject from another source",
			source: "sso",
			claims: map[string][]string{"sub": {"sub-dave"}, "groups": {"external"}},
			grant:  "pod-exec",
		},
		{
			name:       "exact email match",
			source:     "sso",
			claims:     map[string][]string{"sub": {"x"}, "email": {"carol@example.com"}},
			grant:      "pod-exec",
			ok:         true,
			wantClaims: map[string]v1alpha1.ClaimRecord{"email": matched("carol@example.com")},
		},
		{
			name:   "email matching is exact (case-sensitive)",
			source: "sso",
			claims: map[string][]string{"sub": {"x"}, "email": {"Carol@Example.com"}, "groups": {"external"}},
			grant:  "pod-exec",
		},
		{
			name:       "multi-condition AND with any-of values",
			source:     "sso",
			claims:     map[string][]string{"sub": {"x"}, "groups": {"dev", "sec-team"}, "amr": {"pwd", "hwk"}},
			grant:      "cluster-admin",
			ok:         true,
			wantClaims: map[string]v1alpha1.ClaimRecord{"groups": matched("sec-team"), "amr": matched("hwk")},
		},
		{
			name:   "multi-condition AND fails when one condition is missing",
			source: "sso",
			claims: map[string][]string{"sub": {"x"}, "groups": {"sec-team"}, "amr": {"pwd"}},
			grant:  "cluster-admin",
		},
		{
			name:   "kubernetes source rejected by MatchSourceApprover",
			source: KubernetesSource,
			claims: map[string][]string{"username": {"alice"}},
			grant:  "pod-exec",
		},
		{
			name:       "grant-scoped group matches listed grant",
			source:     "sso",
			claims:     map[string][]string{"groups": {"app-leads"}},
			grant:      "pod-exec",
			ok:         true,
			wantClaims: map[string]v1alpha1.ClaimRecord{"groups": matched("app-leads")},
		},
		{
			name:   "grant-scoped group rejects unlisted grant",
			source: "sso",
			claims: map[string][]string{"groups": {"app-leads"}},
			grant:  "cluster-admin",
		},
		{
			name:       "grant-scoped group matches empty grant for sign-in",
			source:     "sso",
			claims:     map[string][]string{"groups": {"app-leads"}},
			grant:      "",
			ok:         true,
			wantClaims: map[string]v1alpha1.ClaimRecord{"groups": matched("app-leads")},
		},
		{
			name:       "multi-group user picks matching entry for cluster-admin",
			source:     "sso",
			claims:     map[string][]string{"groups": {"app-leads", "approvers"}},
			grant:      "cluster-admin",
			ok:         true,
			wantClaims: map[string]v1alpha1.ClaimRecord{"groups": matched("approvers")},
		},
		{
			name:       "values and notValues both satisfied",
			source:     "sso",
			claims:     map[string][]string{"groups": {"staff", "eng"}},
			grant:      "cluster-admin",
			ok:         true,
			wantClaims: map[string]v1alpha1.ClaimRecord{"groups": {Matched: []string{"staff"}, Absent: []string{"suspended"}}},
		},
		{
			name:   "values and notValues rejected when disallowed value present",
			source: "sso",
			claims: map[string][]string{"groups": {"staff", "suspended"}},
			grant:  "cluster-admin",
		},
		{
			name:       "notValues only matches when claim is absent or lacks value",
			source:     "sso",
			claims:     map[string][]string{"groups": {"eng"}},
			grant:      "pod-exec",
			ok:         true,
			wantClaims: map[string]v1alpha1.ClaimRecord{"groups": {Absent: []string{"external"}}},
		},
		{
			name:   "notValues only rejects when disallowed value is present",
			source: "sso",
			claims: map[string][]string{"groups": {"eng", "external"}},
			grant:  "pod-exec",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			m, ok := MatchSourceApprover(ac, tc.source, tc.claims, tc.grant)
			if ok != tc.ok {
				t.Fatalf("ok = %v, want %v", ok, tc.ok)
			}
			if ok && !claimsEqual(m.Claims, tc.wantClaims) {
				t.Fatalf("claims = %+v, want %+v", m.Claims, tc.wantClaims)
			}
		})
	}
}

func TestIsApprover(t *testing.T) {
	ac := approverCatalog()
	cases := []struct {
		name       string
		grant      string
		approvedBy string
		details    *v1alpha1.ApproverDetails
		want       bool
	}{
		{name: "kubernetes username", grant: "pod-exec", approvedBy: "kubernetes:alice", details: &v1alpha1.ApproverDetails{Claims: map[string]v1alpha1.ClaimRecord{"username": matched("alice")}}, want: true},
		{name: "missing claims rejected", grant: "pod-exec", approvedBy: "kubernetes:alice"},
		{name: "unprefixed username rejected", grant: "pod-exec", approvedBy: "alice", details: &v1alpha1.ApproverDetails{Claims: map[string]v1alpha1.ClaimRecord{"username": matched("alice")}}},
		{name: "tampered username claim rejected", grant: "pod-exec", approvedBy: "kubernetes:mallory", details: &v1alpha1.ApproverDetails{Claims: map[string]v1alpha1.ClaimRecord{"username": matched("alice")}}},
		{name: "tampered absent username claim rejected", grant: "cluster-admin", approvedBy: "kubernetes:blocked-user", details: &v1alpha1.ApproverDetails{Claims: map[string]v1alpha1.ClaimRecord{"username": {Absent: []string{"blocked-user"}}}}},
		{name: "kubernetes username notValues allows other human", grant: "cluster-admin", approvedBy: "kubernetes:heidi", details: &v1alpha1.ApproverDetails{Claims: map[string]v1alpha1.ClaimRecord{"username": {Absent: []string{"blocked-user"}}}}, want: true},
		{name: "service account rejected by username notValues only", grant: "cluster-admin", approvedBy: "kubernetes:system:serviceaccount:ops:other", details: &v1alpha1.ApproverDetails{Claims: map[string]v1alpha1.ClaimRecord{"username": {Absent: []string{"blocked-user"}}}}},
		{name: "kubernetes any-of groups", grant: "pod-exec", approvedBy: "kubernetes:heidi", details: &v1alpha1.ApproverDetails{Claims: map[string]v1alpha1.ClaimRecord{"groups": matched("sre")}}, want: true},
		{name: "kubernetes multi-condition with extra claim", grant: "pod-exec", approvedBy: "kubernetes:heidi", details: &v1alpha1.ApproverDetails{Claims: map[string]v1alpha1.ClaimRecord{"groups": matched("ops"), "extra.env": matched("prod")}}, want: true},
		{name: "kubernetes multi-condition missing extra claim", grant: "pod-exec", approvedBy: "kubernetes:heidi", details: &v1alpha1.ApproverDetails{Claims: map[string]v1alpha1.ClaimRecord{"groups": matched("ops")}}},
		{name: "kubernetes values and notValues satisfied", grant: "pod-exec", approvedBy: "kubernetes:heidi", details: &v1alpha1.ApproverDetails{Claims: map[string]v1alpha1.ClaimRecord{"groups": {Matched: []string{"oncall"}, Absent: []string{"contractors", "interns"}}}}, want: true},
		{name: "kubernetes values and notValues missing one absent value", grant: "pod-exec", approvedBy: "kubernetes:heidi", details: &v1alpha1.ApproverDetails{Claims: map[string]v1alpha1.ClaimRecord{"groups": {Matched: []string{"oncall"}, Absent: []string{"contractors"}}}}},
		{name: "overlapping matched and absent rejected", grant: "pod-exec", approvedBy: "kubernetes:heidi", details: &v1alpha1.ApproverDetails{Claims: map[string]v1alpha1.ClaimRecord{"groups": {Matched: []string{"oncall"}, Absent: []string{"oncall", "contractors", "interns"}}}}},
		{name: "kubernetes grant-scoped group allowed", grant: "pod-exec", approvedBy: "kubernetes:heidi", details: &v1alpha1.ApproverDetails{Claims: map[string]v1alpha1.ClaimRecord{"groups": matched("pod-leads")}}, want: true},
		{name: "kubernetes grant-scoped group denied for other grant", grant: "cluster-admin", approvedBy: "kubernetes:heidi", details: &v1alpha1.ApproverDetails{Claims: map[string]v1alpha1.ClaimRecord{"groups": matched("pod-leads")}}},
		{name: "service account listed by username", grant: "pod-exec", approvedBy: "kubernetes:system:serviceaccount:ops:approver-bot", details: &v1alpha1.ApproverDetails{Claims: map[string]v1alpha1.ClaimRecord{"username": matched("system:serviceaccount:ops:approver-bot")}}, want: true},
		{name: "service account through system:serviceaccounts group rejected", grant: "pod-exec", approvedBy: "kubernetes:system:serviceaccount:jita-system:jita-controller", details: &v1alpha1.ApproverDetails{Claims: map[string]v1alpha1.ClaimRecord{"groups": matched("system:serviceaccounts")}}},
		{name: "service account through named group rejected", grant: "pod-exec", approvedBy: "kubernetes:system:serviceaccount:jita-system:jita-controller", details: &v1alpha1.ApproverDetails{Claims: map[string]v1alpha1.ClaimRecord{"groups": matched("platform-admins")}}},
		{name: "sso sub", grant: "pod-exec", approvedBy: "sso:sub-bob", details: &v1alpha1.ApproverDetails{Claims: map[string]v1alpha1.ClaimRecord{"sub": matched("sub-bob")}}, want: true},
		{name: "sso tampered sub claim rejected", grant: "pod-exec", approvedBy: "sso:sub-mallory", details: &v1alpha1.ApproverDetails{Claims: map[string]v1alpha1.ClaimRecord{"sub": matched("sub-bob")}}},
		{name: "sso multi-condition AND", grant: "cluster-admin", approvedBy: "sso:x", details: &v1alpha1.ApproverDetails{Claims: map[string]v1alpha1.ClaimRecord{"groups": matched("sec-team"), "amr": matched("mfa")}}, want: true},
		{name: "sso multi-condition missing one claim", grant: "cluster-admin", approvedBy: "sso:x", details: &v1alpha1.ApproverDetails{Claims: map[string]v1alpha1.ClaimRecord{"groups": matched("sec-team")}}},
		{name: "sso values and notValues satisfied", grant: "cluster-admin", approvedBy: "sso:x", details: &v1alpha1.ApproverDetails{Claims: map[string]v1alpha1.ClaimRecord{"groups": {Matched: []string{"staff"}, Absent: []string{"suspended"}}}}, want: true},
		{name: "sso notValues only satisfied", grant: "pod-exec", approvedBy: "sso:x", details: &v1alpha1.ApproverDetails{Claims: map[string]v1alpha1.ClaimRecord{"groups": {Absent: []string{"external"}}}}, want: true},
		{name: "sso group from another source rejected", grant: "pod-exec", approvedBy: "other-idp:x", details: &v1alpha1.ApproverDetails{Claims: map[string]v1alpha1.ClaimRecord{"groups": matched("approvers")}}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := IsApprover(ac, tc.grant, tc.approvedBy, tc.details); got != tc.want {
				t.Fatalf("IsApprover(%q, %q) = %v, want %v", tc.grant, tc.approvedBy, got, tc.want)
			}
		})
	}
	if IsApprover(nil, "pod-exec", "kubernetes:alice", &v1alpha1.ApproverDetails{Claims: map[string]v1alpha1.ClaimRecord{"username": matched("alice")}}) {
		t.Fatal("IsApprover with a nil catalog must be false")
	}
}

func TestExternalIdentitiesNeverMatchKubernetesEntries(t *testing.T) {
	ac := &v1alpha1.AccessCatalog{Spec: v1alpha1.AccessCatalogSpec{Approvers: []v1alpha1.Approver{
		{Source: KubernetesSource, When: []v1alpha1.ClaimCondition{{Claim: "groups", Values: []string{"platform"}}}},
		{Source: KubernetesSource, When: []v1alpha1.ClaimCondition{{Claim: "username", Values: []string{"sso:sub-x"}}}},
	}}}
	if IsApprover(ac, "pod-exec", "sso:anyone", &v1alpha1.ApproverDetails{Claims: map[string]v1alpha1.ClaimRecord{"groups": matched("platform")}}) {
		t.Fatal("an external source identity matched a kubernetes group approver")
	}
	if IsApprover(ac, "pod-exec", "sso:sub-x", &v1alpha1.ApproverDetails{Claims: map[string]v1alpha1.ClaimRecord{"username": matched("sso:sub-x")}}) {
		t.Fatal("an external source identity matched a kubernetes username approver")
	}
	if !IsApprover(ac, "pod-exec", "kubernetes:sso:sub-x", &v1alpha1.ApproverDetails{Claims: map[string]v1alpha1.ClaimRecord{"username": matched("sso:sub-x")}}) {
		t.Fatal("a kubernetes user whose username contains a colon should match under kubernetes:")
	}
}

func TestApproverClaimValues(t *testing.T) {
	got := ApproverClaimValues(approverCatalog(), "sso")
	if !slices.Equal(got["groups"], []string{"approvers", "sec-team", "app-leads", "staff", "suspended", "external"}) ||
		!slices.Equal(got["amr"], []string{"mfa", "hwk"}) ||
		!slices.Equal(got["sub"], []string{"sub-bob"}) {
		t.Fatalf("ApproverClaimValues = %v", got)
	}
}

func TestFormatClaims(t *testing.T) {
	got := FormatClaims(map[string]v1alpha1.ClaimRecord{
		"groups": {Matched: []string{"staff"}, Absent: []string{"suspended"}},
		"amr":    {Matched: []string{"mfa"}},
	})
	if got != "amr=mfa; groups=staff; groups!=suspended" {
		t.Fatalf("FormatClaims = %q", got)
	}
}

func TestMatchKubernetesApprover(t *testing.T) {
	ac := approverCatalog()
	cases := []struct {
		name       string
		username   string
		uid        string
		groups     []string
		extra      map[string][]string
		grant      string
		ok         bool
		wantClaims map[string]v1alpha1.ClaimRecord
	}{
		{name: "username", username: "alice", groups: []string{"platform-admins"}, grant: "pod-exec", ok: true, wantClaims: map[string]v1alpha1.ClaimRecord{"username": matched("alice")}},
		{name: "group any-of", username: "heidi", groups: []string{"system:authenticated", "sre"}, grant: "pod-exec", ok: true, wantClaims: map[string]v1alpha1.ClaimRecord{"groups": matched("sre")}},
		{name: "multi-condition with extra", username: "heidi", groups: []string{"ops"}, extra: map[string][]string{"env": {"prod"}}, grant: "pod-exec", ok: true, wantClaims: map[string]v1alpha1.ClaimRecord{"groups": matched("ops"), "extra.env": matched("prod")}},
		{name: "values and notValues satisfied", username: "heidi", groups: []string{"oncall"}, grant: "pod-exec", ok: true, wantClaims: map[string]v1alpha1.ClaimRecord{"groups": {Matched: []string{"oncall"}, Absent: []string{"contractors", "interns"}}}},
		{name: "values and notValues rejected when contractor", username: "heidi", groups: []string{"oncall", "contractors"}, grant: "pod-exec"},
		{name: "notValues only on username for human", username: "heidi", grant: "cluster-admin", ok: true, wantClaims: map[string]v1alpha1.ClaimRecord{"username": {Absent: []string{"blocked-user"}}}},
		{name: "notValues only on username rejects blocked user", username: "blocked-user", grant: "cluster-admin"},
		{name: "grant-scoped group matches", username: "heidi", groups: []string{"pod-leads"}, grant: "pod-exec", ok: true, wantClaims: map[string]v1alpha1.ClaimRecord{"groups": matched("pod-leads")}},
		{name: "grant-scoped group skips unlisted grant", username: "heidi", groups: []string{"pod-leads"}, grant: "cluster-admin", ok: true, wantClaims: map[string]v1alpha1.ClaimRecord{"username": {Absent: []string{"blocked-user"}}}},
		{name: "service account by username", username: "system:serviceaccount:ops:approver-bot", grant: "pod-exec", ok: true, wantClaims: map[string]v1alpha1.ClaimRecord{"username": matched("system:serviceaccount:ops:approver-bot")}},
		{name: "service account never by group", username: "system:serviceaccount:jita-system:jita-controller", groups: []string{"system:serviceaccounts", "platform-admins"}, grant: "pod-exec"},
		{name: "service account never by username notValues only", username: "system:serviceaccount:jita-system:jita-controller", grant: "cluster-admin"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			m, ok := MatchKubernetesApprover(ac, tc.username, tc.uid, tc.groups, tc.extra, tc.grant)
			if ok != tc.ok {
				t.Fatalf("ok = %v, want %v", ok, tc.ok)
			}
			if ok && !claimsEqual(m.Claims, tc.wantClaims) {
				t.Fatalf("claims = %+v, want %+v", m.Claims, tc.wantClaims)
			}
		})
	}
}
