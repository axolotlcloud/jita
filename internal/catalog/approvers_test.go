package catalog

import (
	"maps"
	"slices"
	"testing"
	"time"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	"github.com/axolotlcloud/jita/api/v1alpha1"
)

var testTime = time.Date(2026, 4, 17, 12, 0, 0, 0, time.UTC)

var allScope = []string{v1alpha1.WildcardAll}

func approverCatalog() *v1alpha1.AccessCatalog {
	ac := testAccessCatalog()
	ac.Spec.Grants = append(ac.Spec.Grants, v1alpha1.CatalogGrant{
		Name:     "pod-exec",
		Provider: "kubernetes",
		Target:   v1alpha1.TargetRequired,
	})
	ac.Spec.Approvers = []v1alpha1.Approver{
		{Name: "k8s-alice", Source: KubernetesSource, When: []v1alpha1.ClaimCondition{{Claim: "username", Values: []string{"alice"}}}, Grants: allScope, Subjects: allScope},
		{Name: "k8s-admins", Source: KubernetesSource, When: []v1alpha1.ClaimCondition{{Claim: "groups", Values: []string{"platform-admins", "sre"}}}, Grants: allScope, Subjects: allScope},
		{Name: "k8s-sa-group", Source: KubernetesSource, When: []v1alpha1.ClaimCondition{{Claim: "groups", Values: []string{"system:serviceaccounts"}}}, Grants: allScope, Subjects: allScope},
		{Name: "k8s-bot", Source: KubernetesSource, When: []v1alpha1.ClaimCondition{{Claim: "username", Values: []string{"system:serviceaccount:ops:approver-bot"}}}, Grants: allScope, Subjects: allScope},
		{Name: "k8s-pod-leads", Source: KubernetesSource, When: []v1alpha1.ClaimCondition{{Claim: "groups", Values: []string{"pod-leads"}}}, Grants: []string{"pod-exec"}, Subjects: allScope},
		{Name: "k8s-agent-a-lead", Source: KubernetesSource, When: []v1alpha1.ClaimCondition{{Claim: "groups", Values: []string{"agent-a-leads"}}}, Grants: []string{"pod-exec"}, Subjects: []string{"agent-a"}},
		{Name: "k8s-ops-prod", Source: KubernetesSource, When: []v1alpha1.ClaimCondition{
			{Claim: "groups", Values: []string{"ops"}},
			{Claim: "extra.env", Values: []string{"prod"}},
		}, Grants: allScope, Subjects: allScope},
		{Name: "k8s-oncall", Source: KubernetesSource, When: []v1alpha1.ClaimCondition{
			{Claim: "groups", Values: []string{"oncall"}, NotValues: []string{"contractors", "interns"}},
		}, Grants: allScope, Subjects: allScope},
		{Name: "k8s-not-blocked", Source: KubernetesSource, When: []v1alpha1.ClaimCondition{
			{Claim: "username", NotValues: []string{"blocked-user"}},
		}, Grants: []string{"cluster-admin"}, Subjects: allScope},
		{Name: "k8s-bad-grant", Source: KubernetesSource, When: []v1alpha1.ClaimCondition{{Claim: "username", Values: []string{"bad-grant-user"}}}, Grants: []string{"pod-exec", "no-such-grant"}, Subjects: allScope},
		{Name: "k8s-bad-subject", Source: KubernetesSource, When: []v1alpha1.ClaimCondition{{Claim: "username", Values: []string{"bad-subject-user"}}}, Grants: allScope, Subjects: []string{"agent-a", "no-such-subject"}},
		{Name: "sso-bob", Source: "sso", When: []v1alpha1.ClaimCondition{{Claim: "sub", Values: []string{"sub-bob"}}}, Grants: allScope, Subjects: allScope},
		{Name: "sso-carol", Source: "sso", When: []v1alpha1.ClaimCondition{{Claim: "email", Values: []string{"carol@example.com"}}}, Grants: allScope, Subjects: allScope},
		{Name: "sso-approvers", Source: "sso", When: []v1alpha1.ClaimCondition{{Claim: "groups", Values: []string{"approvers"}}}, Grants: allScope, Subjects: allScope},
		{Name: "sso-sec", Source: "sso", When: []v1alpha1.ClaimCondition{
			{Claim: "groups", Values: []string{"sec-team"}},
			{Claim: "amr", Values: []string{"mfa", "hwk"}},
		}, Grants: []string{"cluster-admin"}, Subjects: allScope},
		{Name: "sso-app-leads", Source: "sso", When: []v1alpha1.ClaimCondition{{Claim: "groups", Values: []string{"app-leads"}}}, Grants: []string{"pod-exec"}, Subjects: allScope},
		{Name: "sso-agent-a-only", Source: "sso", When: []v1alpha1.ClaimCondition{{Claim: "groups", Values: []string{"agent-a-approvers"}}}, Grants: allScope, Subjects: []string{"agent-a"}},
		{Name: "sso-staff", Source: "sso", When: []v1alpha1.ClaimCondition{
			{Claim: "groups", Values: []string{"staff"}, NotValues: []string{"suspended"}},
		}, Grants: allScope, Subjects: allScope},
		{Name: "sso-internal", Source: "sso", When: []v1alpha1.ClaimCondition{
			{Claim: "groups", NotValues: []string{"external"}},
		}, Grants: []string{"pod-exec"}, Subjects: allScope},
		{Name: "sso-bad-grant", Source: "sso", When: []v1alpha1.ClaimCondition{{Claim: "sub", Values: []string{"sub-bad-grant"}}}, Grants: []string{"no-such-grant"}, Subjects: allScope},
		{Name: "sso-bad-subject", Source: "sso", When: []v1alpha1.ClaimCondition{{Claim: "sub", Values: []string{"sub-bad-subject"}}}, Grants: allScope, Subjects: []string{"no-such-subject"}},
		{Name: "other-dave", Source: "other-idp", When: []v1alpha1.ClaimCondition{{Claim: "sub", Values: []string{"sub-dave"}}}, Grants: allScope, Subjects: []string{"agent-a"}},
	}
	return ac
}

func claimsEqual(a, b map[string]v1alpha1.ClaimRecord) bool {
	return maps.EqualFunc(a, b, func(x, y v1alpha1.ClaimRecord) bool {
		return x.Matched == y.Matched && slices.Equal(x.Absent, y.Absent)
	})
}

func matched(val string) v1alpha1.ClaimRecord {
	return v1alpha1.ClaimRecord{Matched: val}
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

func completeClaims(raw map[string][]string) map[string]ClaimData {
	out := make(map[string]ClaimData, len(raw))
	for k, v := range raw {
		out[k] = ClaimData{Values: v, Complete: true}
	}
	return out
}

func TestMatchSourceApprover(t *testing.T) {
	ac := approverCatalog()
	cases := []struct {
		name              string
		source            string
		claims            map[string]ClaimData
		grant             string
		subject           string
		ok                bool
		wantEntry         string
		wantClaims        map[string]v1alpha1.ClaimRecord
		wantUnknownClaim  string
		wantUnknownReason ClaimUnknownReason
	}{
		{
			name:       "single sub condition",
			source:     "sso",
			claims:     completeClaims(map[string][]string{"sub": {"sub-bob"}}),
			grant:      "pod-exec",
			ok:         true,
			wantEntry:  "sso-bob",
			wantClaims: map[string]v1alpha1.ClaimRecord{"sub": matched("sub-bob")},
		},
		{
			name:   "entry referencing unknown grant matches nothing",
			source: "sso",
			claims: completeClaims(map[string][]string{"sub": {"sub-bad-grant"}, "groups": {"external"}}),
			grant:  "pod-exec",
		},
		{
			name:   "subject from another source",
			source: "sso",
			claims: completeClaims(map[string][]string{"sub": {"sub-dave"}, "groups": {"external"}}),
			grant:  "pod-exec",
		},
		{
			name:       "exact email match",
			source:     "sso",
			claims:     completeClaims(map[string][]string{"sub": {"x"}, "email": {"carol@example.com"}}),
			grant:      "pod-exec",
			ok:         true,
			wantEntry:  "sso-carol",
			wantClaims: map[string]v1alpha1.ClaimRecord{"email": matched("carol@example.com")},
		},
		{
			name:   "email matching is exact (case-sensitive)",
			source: "sso",
			claims: completeClaims(map[string][]string{"sub": {"x"}, "email": {"Carol@Example.com"}, "groups": {"external"}}),
			grant:  "pod-exec",
		},
		{
			name:       "multi-condition AND with any-of values",
			source:     "sso",
			claims:     completeClaims(map[string][]string{"sub": {"x"}, "groups": {"dev", "sec-team"}, "amr": {"pwd", "hwk"}}),
			grant:      "cluster-admin",
			ok:         true,
			wantEntry:  "sso-sec",
			wantClaims: map[string]v1alpha1.ClaimRecord{"groups": matched("sec-team"), "amr": matched("hwk")},
		},
		{
			name:   "multi-condition AND fails when one condition is missing",
			source: "sso",
			claims: completeClaims(map[string][]string{"sub": {"x"}, "groups": {"sec-team"}, "amr": {"pwd"}}),
			grant:  "cluster-admin",
		},
		{
			name:   "kubernetes source rejected by MatchSourceApprover",
			source: KubernetesSource,
			claims: completeClaims(map[string][]string{"username": {"alice"}}),
			grant:  "pod-exec",
		},
		{
			name:       "grant-scoped group matches listed grant",
			source:     "sso",
			claims:     completeClaims(map[string][]string{"groups": {"app-leads"}}),
			grant:      "pod-exec",
			ok:         true,
			wantEntry:  "sso-app-leads",
			wantClaims: map[string]v1alpha1.ClaimRecord{"groups": matched("app-leads")},
		},
		{
			name:   "grant-scoped group rejects unlisted grant",
			source: "sso",
			claims: completeClaims(map[string][]string{"groups": {"app-leads"}}),
			grant:  "cluster-admin",
		},
		{
			name:       "grant-scoped group matches empty grant for sign-in",
			source:     "sso",
			claims:     completeClaims(map[string][]string{"groups": {"app-leads"}}),
			grant:      "",
			ok:         true,
			wantEntry:  "sso-app-leads",
			wantClaims: map[string]v1alpha1.ClaimRecord{"groups": matched("app-leads")},
		},
		{
			name:       "multi-group user picks matching entry for cluster-admin",
			source:     "sso",
			claims:     completeClaims(map[string][]string{"groups": {"app-leads", "approvers"}}),
			grant:      "cluster-admin",
			ok:         true,
			wantEntry:  "sso-approvers",
			wantClaims: map[string]v1alpha1.ClaimRecord{"groups": matched("approvers")},
		},
		{
			name:       "values and notValues both satisfied",
			source:     "sso",
			claims:     completeClaims(map[string][]string{"groups": {"staff", "eng"}}),
			grant:      "cluster-admin",
			ok:         true,
			wantEntry:  "sso-staff",
			wantClaims: map[string]v1alpha1.ClaimRecord{"groups": {Matched: "staff", Absent: []string{"suspended"}}},
		},
		{
			name:   "values and notValues rejected when disallowed value present",
			source: "sso",
			claims: completeClaims(map[string][]string{"groups": {"staff", "suspended"}}),
			grant:  "cluster-admin",
		},
		{
			name:       "notValues only matches when claim is known complete and lacks value",
			source:     "sso",
			claims:     completeClaims(map[string][]string{"groups": {"eng"}}),
			grant:      "pod-exec",
			ok:         true,
			wantEntry:  "sso-internal",
			wantClaims: map[string]v1alpha1.ClaimRecord{"groups": {Absent: []string{"external"}}},
		},
		{
			name:   "notValues only rejects when disallowed value is present",
			source: "sso",
			claims: completeClaims(map[string][]string{"groups": {"eng", "external"}}),
			grant:  "pod-exec",
		},
		{
			name:              "notValues fails closed when claim is missing",
			source:            "sso",
			claims:            map[string]ClaimData{"sub": {Values: []string{"sub-nobody"}, Complete: true}},
			grant:             "pod-exec",
			wantUnknownClaim:  "groups",
			wantUnknownReason: ClaimUnknownMissing,
		},
		{
			name:   "notValues fails closed on groups overage",
			source: "sso",
			claims: map[string]ClaimData{
				"sub":    {Values: []string{"sub-nobody"}, Complete: true},
				"groups": {Unknown: ClaimUnknownOverage},
			},
			grant:             "pod-exec",
			wantUnknownClaim:  "groups",
			wantUnknownReason: ClaimUnknownOverage,
		},
		{
			name:   "checked snapshot satisfies notValues when checked",
			source: "sso",
			claims: map[string]ClaimData{
				"groups": {Values: []string{"staff"}, Checked: []string{"staff", "suspended"}},
			},
			grant:      "cluster-admin",
			ok:         true,
			wantEntry:  "sso-staff",
			wantClaims: map[string]v1alpha1.ClaimRecord{"groups": {Matched: "staff", Absent: []string{"suspended"}}},
		},
		{
			name:   "checked snapshot fails closed with stale reason when notValue unchecked",
			source: "sso",
			claims: map[string]ClaimData{
				"sub":    {Values: []string{"sub-nobody"}, Complete: true},
				"groups": {Values: []string{"staff"}, Checked: []string{"staff"}},
			},
			grant:             "cluster-admin",
			wantUnknownClaim:  "groups",
			wantUnknownReason: ClaimUnknownStale,
		},
		{
			name:   "definitive disallowed value beats stale check",
			source: "sso",
			claims: map[string]ClaimData{
				"sub":    {Values: []string{"sub-nobody"}, Complete: true},
				"groups": {Values: []string{"staff", "suspended"}, Checked: []string{"staff", "suspended"}},
			},
			grant: "cluster-admin",
		},
		{
			name:   "another matching entry succeeds despite overage on groups",
			source: "sso",
			claims: map[string]ClaimData{
				"sub":    {Values: []string{"sub-bob"}, Complete: true},
				"groups": {Unknown: ClaimUnknownOverage},
			},
			grant:      "pod-exec",
			ok:         true,
			wantEntry:  "sso-bob",
			wantClaims: map[string]v1alpha1.ClaimRecord{"sub": matched("sub-bob")},
		},
		{
			name:       "subject-scoped approver matches listed subject",
			source:     "sso",
			claims:     completeClaims(map[string][]string{"groups": {"agent-a-approvers", "external"}}),
			grant:      "pod-exec",
			subject:    "agent-a",
			ok:         true,
			wantEntry:  "sso-agent-a-only",
			wantClaims: map[string]v1alpha1.ClaimRecord{"groups": matched("agent-a-approvers")},
		},
		{
			name:    "subject-scoped approver rejects unlisted subject",
			source:  "sso",
			claims:  completeClaims(map[string][]string{"groups": {"agent-a-approvers", "external"}}),
			grant:   "pod-exec",
			subject: "agent-b",
		},
		{
			name:       "subject-scoped approver matches empty subject for sign-in",
			source:     "sso",
			claims:     completeClaims(map[string][]string{"groups": {"agent-a-approvers", "external"}}),
			grant:      "",
			subject:    "",
			ok:         true,
			wantEntry:  "sso-agent-a-only",
			wantClaims: map[string]v1alpha1.ClaimRecord{"groups": matched("agent-a-approvers")},
		},
		{
			name:    "entry referencing unknown subject matches nothing",
			source:  "sso",
			claims:  completeClaims(map[string][]string{"sub": {"sub-bad-subject"}, "groups": {"external"}}),
			grant:   "pod-exec",
			subject: "agent-a",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			subj := tc.subject
			if subj == "" && tc.grant != "" {
				subj = "agent-a"
			}
			m, failure, ok := MatchSourceApprover(ac, tc.source, tc.claims, tc.grant, subj, testTime)
			if ok != tc.ok {
				t.Fatalf("ok = %v (failure=%+v), want %v", ok, failure, tc.ok)
			}
			if ok && (m.Approver.Name != tc.wantEntry || !claimsEqual(m.Claims, tc.wantClaims)) {
				t.Fatalf("got entry=%q claims=%+v, want entry=%q claims=%+v", m.Approver.Name, m.Claims, tc.wantEntry, tc.wantClaims)
			}
			if tc.wantUnknownClaim != "" {
				if failure == nil || len(failure.Failures) == 0 ||
					failure.Failures[0].Claim != tc.wantUnknownClaim ||
					failure.Failures[0].UnknownReason != tc.wantUnknownReason {
					t.Fatalf("failure = %+v, want claim=%q reason=%q", failure, tc.wantUnknownClaim, tc.wantUnknownReason)
				}
			}
		})
	}

	// Unverified email blocks email notValues rather than treating email as absent.
	emailCat := approverCatalog()
	emailCat.Spec.Approvers = []v1alpha1.Approver{
		{
			Name:   "sso-email-not-blocked",
			Source: "sso",
			When: []v1alpha1.ClaimCondition{
				{Claim: "groups", Values: []string{"staff"}},
				{Claim: "email", NotValues: []string{"blocked@example.com"}},
			},
			Grants:   allScope,
			Subjects: allScope,
		},
	}
	_, failure, ok := MatchSourceApprover(emailCat, "sso", map[string]ClaimData{
		"groups": {Values: []string{"staff"}, Complete: true},
		"email":  {Unknown: ClaimUnknownUnverified},
	}, "pod-exec", "agent-a", testTime)
	if ok || failure == nil || len(failure.Failures) != 1 || failure.Failures[0].Claim != "email" || failure.Failures[0].UnknownReason != ClaimUnknownUnverified {
		t.Fatalf("unverified email notValues: ok=%v failure=%+v, want blocked on email unverified_email", ok, failure)
	}
}

func TestMaxAgeMatchingAndVerification(t *testing.T) {
	fiveMin := &metav1.Duration{Duration: 5 * time.Minute}
	ac := testAccessCatalog()
	ac.Spec.Approvers = []v1alpha1.Approver{
		{
			Name:   "sso-admin-fresh",
			Source: "sso",
			When: []v1alpha1.ClaimCondition{
				{Claim: "groups", Values: []string{"admins"}},
				{Claim: "amr", Values: []string{"mfa"}},
				{Claim: "auth_time", MaxAge: fiveMin},
			},
			Grants:   []string{"cluster-admin"},
			Subjects: allScope,
		},
		{
			Name:   "sso-admin-fallback",
			Source: "sso",
			When: []v1alpha1.ClaimCondition{
				{Claim: "sub", Values: []string{"sub-breakglass"}},
			},
			Grants:   []string{"cluster-admin"},
			Subjects: allScope,
		},
		{
			Name:   "k8s-illegal-maxage",
			Source: KubernetesSource,
			When: []v1alpha1.ClaimCondition{
				{Claim: "username", Values: []string{"alice"}},
				{Claim: "auth_time", MaxAge: fiveMin},
			},
			Grants:   allScope,
			Subjects: allScope,
		},
	}

	recentTS := testTime.Add(-2 * time.Minute).UTC().Format(time.RFC3339)
	exactTS := testTime.Add(-5 * time.Minute).UTC().Format(time.RFC3339)
	staleTS := testTime.Add(-5*time.Minute - time.Second).UTC().Format(time.RFC3339)
	withinSkewTS := testTime.Add(30 * time.Second).UTC().Format(time.RFC3339)
	futureTS := testTime.Add(time.Minute + time.Second).UTC().Format(time.RFC3339)
	nonUTCTS := testTime.Add(-time.Minute).In(time.FixedZone("EST", -5*3600)).Format(time.RFC3339)

	// MatchSourceApprover: satisfied within maxAge.
	m, failure, ok := MatchSourceApprover(ac, "sso", completeClaims(map[string][]string{
		"groups": {"admins"}, "amr": {"mfa"}, "auth_time": {recentTS},
	}), "cluster-admin", "agent-a", testTime)
	if !ok || failure != nil || m.Approver.Name != "sso-admin-fresh" || m.Claims["auth_time"].Matched != recentTS {
		t.Fatalf("recent auth_time: ok=%v failure=%+v match=%+v", ok, failure, m)
	}

	// MatchSourceApprover: exact maxAge boundary and within 1m clock skew both pass.
	for _, ts := range []string{exactTS, withinSkewTS} {
		if _, _, ok := MatchSourceApprover(ac, "sso", completeClaims(map[string][]string{
			"groups": {"admins"}, "amr": {"mfa"}, "auth_time": {ts},
		}), "cluster-admin", "agent-a", testTime); !ok {
			t.Fatalf("timestamp %s should satisfy maxAge 5m at %s", ts, testTime)
		}
	}

	// MatchSourceApprover: stale auth_time reports FailureMaxAgeStale and CanFixWithFreshSignIn.
	_, failure, ok = MatchSourceApprover(ac, "sso", completeClaims(map[string][]string{
		"groups": {"admins"}, "amr": {"mfa"}, "auth_time": {staleTS},
	}), "cluster-admin", "agent-a", testTime)
	if ok || failure == nil || !failure.CanFixWithFreshSignIn() || !failure.NeedsStepUpParams() ||
		len(failure.Failures) != 1 || failure.Failures[0].Kind != FailureMaxAgeStale {
		t.Fatalf("stale auth_time: ok=%v failure=%+v", ok, failure)
	}

	custom := ac.DeepCopy()
	custom.Spec.Approvers[0].When[2].Claim = "department_verified_at"
	_, failure, ok = MatchSourceApprover(custom, "sso", completeClaims(map[string][]string{
		"groups": {"admins"}, "amr": {"mfa"}, "department_verified_at": {staleTS},
	}), "cluster-admin", "agent-a", testTime)
	if ok || failure == nil || failure.CanFixWithFreshSignIn() || failure.NeedsStepUpParams() {
		t.Fatalf("stale custom timestamp must not trigger authentication step-up: ok=%v failure=%+v", ok, failure)
	}

	// MatchSourceApprover: future beyond clock skew reports FailureMaxAgeFuture.
	_, failure, ok = MatchSourceApprover(ac, "sso", completeClaims(map[string][]string{
		"groups": {"admins"}, "amr": {"mfa"}, "auth_time": {futureTS},
	}), "cluster-admin", "agent-a", testTime)
	if ok || failure == nil || len(failure.Failures) != 1 || failure.Failures[0].Kind != FailureMaxAgeFuture {
		t.Fatalf("future auth_time: ok=%v failure=%+v", ok, failure)
	}

	// MatchSourceApprover: non-UTC RFC 3339 rejected as missing/invalid (not retryable via step-up).
	_, failure, ok = MatchSourceApprover(ac, "sso", completeClaims(map[string][]string{
		"groups": {"admins"}, "amr": {"mfa"}, "auth_time": {nonUTCTS},
	}), "cluster-admin", "agent-a", testTime)
	if ok || failure == nil || failure.CanFixWithFreshSignIn() || failure.NeedsStepUpParams() ||
		len(failure.Failures) != 1 || failure.Failures[0].Kind != FailureMaxAgeMissing {
		t.Fatalf("non-UTC auth_time: ok=%v failure=%+v", ok, failure)
	}

	// MatchSourceApprover: chooses a satisfiable entry when another has stale auth_time.
	m, _, ok = MatchSourceApprover(ac, "sso", completeClaims(map[string][]string{
		"sub": {"sub-breakglass"}, "groups": {"admins"}, "amr": {"mfa"}, "auth_time": {staleTS},
	}), "cluster-admin", "agent-a", testTime)
	if !ok || m.Approver.Name != "sso-admin-fallback" {
		t.Fatalf("expected satisfiable fallback entry, got ok=%v match=%+v", ok, m)
	}

	// IsApprover checks maxAge against approval.At and live source registration.
	ac.Status.Sources = map[string]string{"sso": "system:serviceaccount:jita-system:jita-web"}
	approval := func(ts string, at time.Time) v1alpha1.Approval {
		return v1alpha1.Approval{
			By:         "sso:sub-1",
			RecordedBy: "system:serviceaccount:jita-system:jita-web",
			At:         metav1.NewTime(at),
			Entry:      "sso-admin-fresh",
			Claims: map[string]v1alpha1.ClaimRecord{
				"groups":    matched("admins"),
				"amr":       matched("mfa"),
				"auth_time": matched(ts),
			},
		}
	}
	if !IsApprover(ac, "cluster-admin", "agent-a", approval(recentTS, testTime)) {
		t.Fatal("IsApprover rejected fresh maxAge")
	}
	if !IsApprover(ac, "cluster-admin", "agent-a", approval(withinSkewTS, testTime)) {
		t.Fatal("IsApprover rejected auth_time within clock skew")
	}
	if IsApprover(ac, "cluster-admin", "agent-a", approval(staleTS, testTime)) {
		t.Fatal("IsApprover accepted stale auth_time")
	}
	if IsApprover(ac, "cluster-admin", "agent-a", approval(futureTS, testTime)) {
		t.Fatal("IsApprover accepted auth_time beyond clock skew")
	}
	if IsApprover(ac, "cluster-admin", "agent-a", approval(nonUTCTS, testTime)) {
		t.Fatal("IsApprover accepted non-UTC timestamp")
	}
	if IsApprover(ac, "cluster-admin", "agent-a", approval(recentTS, time.Time{})) {
		t.Fatal("IsApprover accepted zero approval.At with maxAge")
	}
	// Lowering maxAge revokes previously valid approval.
	ac.Spec.Approvers[0].When[2].MaxAge = &metav1.Duration{Duration: time.Minute}
	if IsApprover(ac, "cluster-admin", "agent-a", approval(recentTS, testTime)) {
		t.Fatal("IsApprover did not revoke when maxAge was lowered below recorded age")
	}
	// Kubernetes provider with maxAge is rejected defensively.
	k8sAp := v1alpha1.Approval{
		By:         "kubernetes:alice",
		RecordedBy: "alice",
		At:         metav1.NewTime(testTime),
		Entry:      "k8s-illegal-maxage",
		Claims: map[string]v1alpha1.ClaimRecord{
			"username":  matched("alice"),
			"auth_time": matched(recentTS),
		},
	}
	if IsApprover(ac, "cluster-admin", "agent-a", k8sAp) {
		t.Fatal("IsApprover accepted kubernetes entry with maxAge")
	}
}

func TestMissingCustomClaimStepUpRequiresMatchedIdentityCondition(t *testing.T) {
	ac := &v1alpha1.AccessCatalog{
		Spec: v1alpha1.AccessCatalogSpec{
			Subjects: []v1alpha1.Subject{{Name: "agent-a", Grants: allScope}},
			Grants:   []v1alpha1.CatalogGrant{{Name: "pod-exec", Provider: "kubernetes", Target: v1alpha1.TargetRequired}},
			Approvers: []v1alpha1.Approver{{
				Name:   "sso-upn-approvers",
				Source: "sso",
				When: []v1alpha1.ClaimCondition{
					{Claim: "groups", Values: []string{"approvers"}},
					{Claim: "upn", Values: []string{"erin@example.com"}},
				},
				Grants: allScope, Subjects: allScope,
			}},
		},
	}
	_, failure, ok := MatchSourceApprover(ac, "sso", map[string]ClaimData{
		"groups": {Values: []string{"approvers"}, Complete: true},
		"upn":    {Complete: true},
	}, "pod-exec", "agent-a", testTime)
	if ok || failure == nil || len(failure.Failures) != 1 ||
		failure.Failures[0].Claim != "upn" || failure.Failures[0].Kind != FailureMissingValue {
		t.Fatalf("expected failure only on missing upn value, got ok=%v failure=%+v", ok, failure)
	}
	if failure.CanFixWithFreshSignIn() {
		t.Fatalf("missing custom claim upn must not be step-up-fixable when only groups matched")
	}
}

func TestTimestampOnlyClaimEvidenceNotCompleteForValuesOrNotValues(t *testing.T) {
	ac := &v1alpha1.AccessCatalog{
		Spec: v1alpha1.AccessCatalogSpec{
			Subjects: []v1alpha1.Subject{{Name: "agent-a", Grants: allScope}},
			Grants:   []v1alpha1.CatalogGrant{{Name: "pod-exec"}},
			Approvers: []v1alpha1.Approver{
				{
					Name:   "sso-notval",
					Source: "sso",
					When: []v1alpha1.ClaimCondition{
						{Claim: "auth_time", NotValues: []string{"blocked"}},
					},
					Grants:   allScope,
					Subjects: allScope,
				},
				{
					Name:   "sso-val",
					Source: "sso",
					When: []v1alpha1.ClaimCondition{
						{Claim: "auth_time", Values: []string{testTime.Add(-time.Minute).Format(time.RFC3339)}},
					},
					Grants:   allScope,
					Subjects: allScope,
				},
				{
					Name:   "sso-maxage",
					Source: "sso",
					When: []v1alpha1.ClaimCondition{
						{Claim: "auth_time", MaxAge: &metav1.Duration{Duration: 5 * time.Minute}},
					},
					Grants:   allScope,
					Subjects: allScope,
				},
			},
		},
	}
	staleTS := testTime.Add(-20 * time.Minute).Format(time.RFC3339)
	recentTS := testTime.Add(-time.Minute).Format(time.RFC3339)
	tsOnly := map[string]ClaimData{
		"sub":       {Values: []string{"u1"}, Complete: true},
		"auth_time": {Timestamps: []string{staleTS, recentTS}, Unknown: ClaimUnknownStale},
	}
	// maxAge considers every value in Timestamps and picks the fresh one.
	m, _, ok := MatchSourceApprover(ac, "sso", tsOnly, "pod-exec", "agent-a", testTime)
	if !ok || m.Approver.Name != "sso-maxage" || m.Claims["auth_time"].Matched != recentTS {
		t.Fatalf("expected sso-maxage to match fresh timestamp in multi-valued Timestamps, got ok=%v m=%+v", ok, m)
	}
	// Remove maxAge entry: neither notValues nor values may match timestamp-only evidence.
	ac.Spec.Approvers = ac.Spec.Approvers[:2]
	if _, failure, ok := MatchSourceApprover(ac, "sso", tsOnly, "pod-exec", "agent-a", testTime); ok || failure == nil || !failure.CanFixWithFreshSignIn() {
		t.Fatalf("timestamp-only claim must require fresh sign-in for values/notValues, got ok=%v failure=%+v", ok, failure)
	}
}

func TestIsApprover(t *testing.T) {
	const webSA = "system:serviceaccount:jita-system:jita-web"
	ac := approverCatalog()
	ac.Status.Sources = map[string]string{"sso": webSA}
	at := metav1.NewTime(testTime)
	cases := []struct {
		name    string
		grant   string
		subject string
		ap      v1alpha1.Approval
		want    bool
	}{
		{name: "kubernetes username", grant: "pod-exec", ap: v1alpha1.Approval{By: "kubernetes:alice", RecordedBy: "alice", At: at, Entry: "k8s-alice", Claims: map[string]v1alpha1.ClaimRecord{"username": matched("alice")}}, want: true},
		{name: "kubernetes missing recordedBy rejected", grant: "pod-exec", ap: v1alpha1.Approval{By: "kubernetes:alice", At: at, Entry: "k8s-alice", Claims: map[string]v1alpha1.ClaimRecord{"username": matched("alice")}}},
		{name: "kubernetes mismatched recordedBy rejected", grant: "pod-exec", ap: v1alpha1.Approval{By: "kubernetes:alice", RecordedBy: "bob", At: at, Entry: "k8s-alice", Claims: map[string]v1alpha1.ClaimRecord{"username": matched("alice")}}},
		{name: "missing entry rejected", grant: "pod-exec", ap: v1alpha1.Approval{By: "kubernetes:alice", RecordedBy: "alice", At: at, Claims: map[string]v1alpha1.ClaimRecord{"username": matched("alice")}}},
		{name: "wrong entry rejected even when another entry would match", grant: "pod-exec", ap: v1alpha1.Approval{By: "kubernetes:alice", RecordedBy: "alice", At: at, Entry: "k8s-admins", Claims: map[string]v1alpha1.ClaimRecord{"username": matched("alice")}}},
		{name: "entry with unknown grant rejected", grant: "pod-exec", ap: v1alpha1.Approval{By: "kubernetes:bad-grant-user", RecordedBy: "bad-grant-user", At: at, Entry: "k8s-bad-grant", Claims: map[string]v1alpha1.ClaimRecord{"username": matched("bad-grant-user")}}},
		{name: "missing claims rejected", grant: "pod-exec", ap: v1alpha1.Approval{By: "kubernetes:alice", RecordedBy: "alice", At: at, Entry: "k8s-alice"}},
		{name: "unprefixed username rejected", grant: "pod-exec", ap: v1alpha1.Approval{By: "alice", RecordedBy: "alice", At: at, Entry: "k8s-alice", Claims: map[string]v1alpha1.ClaimRecord{"username": matched("alice")}}},
		{name: "tampered username claim rejected", grant: "pod-exec", ap: v1alpha1.Approval{By: "kubernetes:mallory", RecordedBy: "mallory", At: at, Entry: "k8s-alice", Claims: map[string]v1alpha1.ClaimRecord{"username": matched("alice")}}},
		{name: "tampered absent username claim rejected", grant: "cluster-admin", ap: v1alpha1.Approval{By: "kubernetes:blocked-user", RecordedBy: "blocked-user", At: at, Entry: "k8s-not-blocked", Claims: map[string]v1alpha1.ClaimRecord{"username": {Absent: []string{"blocked-user"}}}}},
		{name: "kubernetes username notValues allows other human", grant: "cluster-admin", ap: v1alpha1.Approval{By: "kubernetes:heidi", RecordedBy: "heidi", At: at, Entry: "k8s-not-blocked", Claims: map[string]v1alpha1.ClaimRecord{"username": {Absent: []string{"blocked-user"}}}}, want: true},
		{name: "service account rejected by username notValues only", grant: "cluster-admin", ap: v1alpha1.Approval{By: "kubernetes:system:serviceaccount:ops:other", RecordedBy: "system:serviceaccount:ops:other", At: at, Entry: "k8s-not-blocked", Claims: map[string]v1alpha1.ClaimRecord{"username": {Absent: []string{"blocked-user"}}}}},
		{name: "kubernetes any-of groups", grant: "pod-exec", ap: v1alpha1.Approval{By: "kubernetes:heidi", RecordedBy: "heidi", At: at, Entry: "k8s-admins", Claims: map[string]v1alpha1.ClaimRecord{"groups": matched("sre")}}, want: true},
		{name: "kubernetes multi-condition with extra claim", grant: "pod-exec", ap: v1alpha1.Approval{By: "kubernetes:heidi", RecordedBy: "heidi", At: at, Entry: "k8s-ops-prod", Claims: map[string]v1alpha1.ClaimRecord{"groups": matched("ops"), "extra.env": matched("prod")}}, want: true},
		{name: "kubernetes multi-condition missing extra claim", grant: "pod-exec", ap: v1alpha1.Approval{By: "kubernetes:heidi", RecordedBy: "heidi", At: at, Entry: "k8s-ops-prod", Claims: map[string]v1alpha1.ClaimRecord{"groups": matched("ops")}}},
		{name: "kubernetes values and notValues satisfied", grant: "pod-exec", ap: v1alpha1.Approval{By: "kubernetes:heidi", RecordedBy: "heidi", At: at, Entry: "k8s-oncall", Claims: map[string]v1alpha1.ClaimRecord{"groups": {Matched: "oncall", Absent: []string{"contractors", "interns"}}}}, want: true},
		{name: "kubernetes values and notValues missing one absent value", grant: "pod-exec", ap: v1alpha1.Approval{By: "kubernetes:heidi", RecordedBy: "heidi", At: at, Entry: "k8s-oncall", Claims: map[string]v1alpha1.ClaimRecord{"groups": {Matched: "oncall", Absent: []string{"contractors"}}}}},
		{name: "overlapping matched and absent rejected", grant: "pod-exec", ap: v1alpha1.Approval{By: "kubernetes:heidi", RecordedBy: "heidi", At: at, Entry: "k8s-oncall", Claims: map[string]v1alpha1.ClaimRecord{"groups": {Matched: "oncall", Absent: []string{"oncall", "contractors", "interns"}}}}},
		{name: "kubernetes grant-scoped group allowed", grant: "pod-exec", ap: v1alpha1.Approval{By: "kubernetes:heidi", RecordedBy: "heidi", At: at, Entry: "k8s-pod-leads", Claims: map[string]v1alpha1.ClaimRecord{"groups": matched("pod-leads")}}, want: true},
		{name: "kubernetes grant-scoped group denied for other grant", grant: "cluster-admin", ap: v1alpha1.Approval{By: "kubernetes:heidi", RecordedBy: "heidi", At: at, Entry: "k8s-pod-leads", Claims: map[string]v1alpha1.ClaimRecord{"groups": matched("pod-leads")}}},
		{name: "service account listed by username", grant: "pod-exec", ap: v1alpha1.Approval{By: "kubernetes:system:serviceaccount:ops:approver-bot", RecordedBy: "system:serviceaccount:ops:approver-bot", At: at, Entry: "k8s-bot", Claims: map[string]v1alpha1.ClaimRecord{"username": matched("system:serviceaccount:ops:approver-bot")}}, want: true},
		{name: "service account through system:serviceaccounts group rejected", grant: "pod-exec", ap: v1alpha1.Approval{By: "kubernetes:system:serviceaccount:jita-system:jita-controller", RecordedBy: "system:serviceaccount:jita-system:jita-controller", At: at, Entry: "k8s-sa-group", Claims: map[string]v1alpha1.ClaimRecord{"groups": matched("system:serviceaccounts")}}},
		{name: "service account through named group rejected", grant: "pod-exec", ap: v1alpha1.Approval{By: "kubernetes:system:serviceaccount:jita-system:jita-controller", RecordedBy: "system:serviceaccount:jita-system:jita-controller", At: at, Entry: "k8s-admins", Claims: map[string]v1alpha1.ClaimRecord{"groups": matched("platform-admins")}}},
		{name: "sso sub", grant: "pod-exec", ap: v1alpha1.Approval{By: "sso:sub-bob", RecordedBy: webSA, At: at, Entry: "sso-bob", Claims: map[string]v1alpha1.ClaimRecord{"sub": matched("sub-bob")}}, want: true},
		{name: "sso missing recordedBy rejected", grant: "pod-exec", ap: v1alpha1.Approval{By: "sso:sub-bob", At: at, Entry: "sso-bob", Claims: map[string]v1alpha1.ClaimRecord{"sub": matched("sub-bob")}}},
		{name: "sso wrong recordedBy rejected", grant: "pod-exec", ap: v1alpha1.Approval{By: "sso:sub-bob", RecordedBy: "system:serviceaccount:other:sa", At: at, Entry: "sso-bob", Claims: map[string]v1alpha1.ClaimRecord{"sub": matched("sub-bob")}}},
		{name: "sso tampered sub claim rejected", grant: "pod-exec", ap: v1alpha1.Approval{By: "sso:sub-mallory", RecordedBy: webSA, At: at, Entry: "sso-bob", Claims: map[string]v1alpha1.ClaimRecord{"sub": matched("sub-bob")}}},
		{name: "sso multi-condition AND", grant: "cluster-admin", ap: v1alpha1.Approval{By: "sso:x", RecordedBy: webSA, At: at, Entry: "sso-sec", Claims: map[string]v1alpha1.ClaimRecord{"groups": matched("sec-team"), "amr": matched("mfa")}}, want: true},
		{name: "sso multi-condition missing one claim", grant: "cluster-admin", ap: v1alpha1.Approval{By: "sso:x", RecordedBy: webSA, At: at, Entry: "sso-sec", Claims: map[string]v1alpha1.ClaimRecord{"groups": matched("sec-team")}}},
		{name: "sso values and notValues satisfied", grant: "cluster-admin", ap: v1alpha1.Approval{By: "sso:x", RecordedBy: webSA, At: at, Entry: "sso-staff", Claims: map[string]v1alpha1.ClaimRecord{"groups": {Matched: "staff", Absent: []string{"suspended"}}}}, want: true},
		{name: "sso notValues only satisfied", grant: "pod-exec", ap: v1alpha1.Approval{By: "sso:x", RecordedBy: webSA, At: at, Entry: "sso-internal", Claims: map[string]v1alpha1.ClaimRecord{"groups": {Absent: []string{"external"}}}}, want: true},
		{name: "sso group from another provider rejected", grant: "pod-exec", ap: v1alpha1.Approval{By: "other-idp:x", RecordedBy: webSA, At: at, Entry: "sso-approvers", Claims: map[string]v1alpha1.ClaimRecord{"groups": matched("approvers")}}},
		{name: "kubernetes non-kubernetes claim key rejected", grant: "pod-exec", ap: v1alpha1.Approval{By: "kubernetes:alice", RecordedBy: "alice", At: at, Entry: "k8s-alice", Claims: map[string]v1alpha1.ClaimRecord{"username": matched("alice"), "email": matched("alice@example.com")}}},
		{name: "kubernetes empty extra key suffix rejected", grant: "pod-exec", ap: v1alpha1.Approval{By: "kubernetes:alice", RecordedBy: "alice", At: at, Entry: "k8s-alice", Claims: map[string]v1alpha1.ClaimRecord{"username": matched("alice"), "extra.": matched("x")}}},
		{name: "kubernetes empty claim record rejected", grant: "pod-exec", ap: v1alpha1.Approval{By: "kubernetes:alice", RecordedBy: "alice", At: at, Entry: "k8s-alice", Claims: map[string]v1alpha1.ClaimRecord{"username": matched("alice"), "groups": {}}}},
		{name: "external empty claim record rejected", grant: "pod-exec", ap: v1alpha1.Approval{By: "sso:sub-bob", RecordedBy: webSA, At: at, Entry: "sso-bob", Claims: map[string]v1alpha1.ClaimRecord{"sub": matched("sub-bob"), "groups": {}}}},
		{name: "empty string in absent rejected", grant: "pod-exec", ap: v1alpha1.Approval{By: "sso:x", RecordedBy: webSA, At: at, Entry: "sso-internal", Claims: map[string]v1alpha1.ClaimRecord{"groups": {Absent: []string{"external", ""}}}}},
		{name: "empty claim key rejected", grant: "pod-exec", ap: v1alpha1.Approval{By: "sso:sub-bob", RecordedBy: webSA, At: at, Entry: "sso-bob", Claims: map[string]v1alpha1.ClaimRecord{"sub": matched("sub-bob"), "": matched("x")}}},
		{name: "kubernetes subject-scoped entry allowed for listed subject", grant: "pod-exec", subject: "agent-a", ap: v1alpha1.Approval{By: "kubernetes:heidi", RecordedBy: "heidi", At: at, Entry: "k8s-agent-a-lead", Claims: map[string]v1alpha1.ClaimRecord{"groups": matched("agent-a-leads")}}, want: true},
		{name: "kubernetes subject-scoped entry denied for unlisted subject", grant: "pod-exec", subject: "agent-b", ap: v1alpha1.Approval{By: "kubernetes:heidi", RecordedBy: "heidi", At: at, Entry: "k8s-agent-a-lead", Claims: map[string]v1alpha1.ClaimRecord{"groups": matched("agent-a-leads")}}},
		{name: "kubernetes entry with unknown subject rejected", grant: "pod-exec", subject: "agent-a", ap: v1alpha1.Approval{By: "kubernetes:bad-subject-user", RecordedBy: "bad-subject-user", At: at, Entry: "k8s-bad-subject", Claims: map[string]v1alpha1.ClaimRecord{"username": matched("bad-subject-user")}}},
		{name: "sso subject-scoped entry allowed for listed subject", grant: "pod-exec", subject: "agent-a", ap: v1alpha1.Approval{By: "sso:x", RecordedBy: webSA, At: at, Entry: "sso-agent-a-only", Claims: map[string]v1alpha1.ClaimRecord{"groups": matched("agent-a-approvers")}}, want: true},
		{name: "sso subject-scoped entry denied for unlisted subject", grant: "pod-exec", subject: "agent-b", ap: v1alpha1.Approval{By: "sso:x", RecordedBy: webSA, At: at, Entry: "sso-agent-a-only", Claims: map[string]v1alpha1.ClaimRecord{"groups": matched("agent-a-approvers")}}},
		{name: "sso entry with unknown subject rejected", grant: "pod-exec", subject: "agent-a", ap: v1alpha1.Approval{By: "sso:sub-bad-subject", RecordedBy: webSA, At: at, Entry: "sso-bad-subject", Claims: map[string]v1alpha1.ClaimRecord{"sub": matched("sub-bad-subject")}}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			subj := tc.subject
			if subj == "" {
				subj = "agent-a"
			}
			if got := IsApprover(ac, tc.grant, subj, tc.ap); got != tc.want {
				t.Fatalf("IsApprover(%q, %q, %q) = %v, want %v", tc.grant, subj, tc.ap.By, got, tc.want)
			}
		})
	}
	// Removing or rebinding an IdentitySource invalidates its approvals.
	ssoAp := v1alpha1.Approval{By: "sso:sub-bob", RecordedBy: webSA, At: at, Entry: "sso-bob", Claims: map[string]v1alpha1.ClaimRecord{"sub": matched("sub-bob")}}
	ac.Status.Sources["sso"] = "system:serviceaccount:jita-system:jita-web-v2"
	if IsApprover(ac, "pod-exec", "agent-a", ssoAp) {
		t.Fatal("IsApprover accepted approval after IdentitySource was rebound to a different ServiceAccount")
	}
	delete(ac.Status.Sources, "sso")
	if IsApprover(ac, "pod-exec", "agent-a", ssoAp) {
		t.Fatal("IsApprover accepted approval after IdentitySource was removed from catalog status")
	}
	if IsApprover(nil, "pod-exec", "agent-a", v1alpha1.Approval{By: "kubernetes:alice", RecordedBy: "alice", At: at, Entry: "k8s-alice", Claims: map[string]v1alpha1.ClaimRecord{"username": matched("alice")}}) {
		t.Fatal("IsApprover with a nil catalog must be false")
	}
	// Empty grants/subjects or mixed wildcard on an approver fails closed.
	invalidScopeCat := testAccessCatalog()
	invalidScopeCat.Spec.Approvers = []v1alpha1.Approver{
		{Name: "empty-grants", Source: KubernetesSource, When: []v1alpha1.ClaimCondition{{Claim: "username", Values: []string{"alice"}}}, Subjects: allScope},
		{Name: "empty-subjects", Source: KubernetesSource, When: []v1alpha1.ClaimCondition{{Claim: "username", Values: []string{"alice"}}}, Grants: allScope},
		{Name: "mixed-grants", Source: KubernetesSource, When: []v1alpha1.ClaimCondition{{Claim: "username", Values: []string{"alice"}}}, Grants: []string{"*", "secrets-reader"}, Subjects: allScope},
		{Name: "mixed-subjects", Source: KubernetesSource, When: []v1alpha1.ClaimCondition{{Claim: "username", Values: []string{"alice"}}}, Grants: allScope, Subjects: []string{"*", "agent-a"}},
	}
	for _, entry := range []string{"empty-grants", "empty-subjects", "mixed-grants", "mixed-subjects"} {
		if IsApprover(invalidScopeCat, "secrets-reader", "agent-a", v1alpha1.Approval{By: "kubernetes:alice", RecordedBy: "alice", At: at, Entry: entry, Claims: map[string]v1alpha1.ClaimRecord{"username": matched("alice")}}) {
			t.Fatalf("IsApprover accepted invalid scope entry %q", entry)
		}
	}
	if _, ok := MatchKubernetesApprover(invalidScopeCat, "alice", "", nil, nil, "secrets-reader", "agent-a"); ok {
		t.Fatal("MatchKubernetesApprover matched an entry with invalid scope lists")
	}
	// UnknownApproverSubjects reports entries referencing unknown subject names.
	badSubj, ok := FindApprover(ac, "k8s-bad-subject")
	if !ok {
		t.Fatal("missing k8s-bad-subject fixture")
	}
	if unknown := UnknownApproverSubjects(ac, badSubj); !slices.Equal(unknown, []string{"no-such-subject"}) {
		t.Fatalf("UnknownApproverSubjects = %v, want [no-such-subject]", unknown)
	}
}

func TestExternalIdentitiesNeverMatchKubernetesEntries(t *testing.T) {
	at := metav1.NewTime(testTime)
	ac := &v1alpha1.AccessCatalog{
		Spec: v1alpha1.AccessCatalogSpec{
			Subjects: []v1alpha1.Subject{{Name: "agent-a", Grants: allScope}},
			Grants:   []v1alpha1.CatalogGrant{{Name: "pod-exec"}},
			Approvers: []v1alpha1.Approver{
				{Name: "k8s-platform", Source: KubernetesSource, When: []v1alpha1.ClaimCondition{{Claim: "groups", Values: []string{"platform"}}}, Grants: allScope, Subjects: allScope},
				{Name: "k8s-lookalike", Source: KubernetesSource, When: []v1alpha1.ClaimCondition{{Claim: "username", Values: []string{"sso:sub-x"}}}, Grants: allScope, Subjects: allScope},
			},
		},
		Status: v1alpha1.AccessCatalogStatus{
			Sources: map[string]string{"sso": "system:serviceaccount:jita-system:jita-web"},
		},
	}
	if IsApprover(ac, "pod-exec", "agent-a", v1alpha1.Approval{By: "sso:anyone", RecordedBy: "system:serviceaccount:jita-system:jita-web", At: at, Entry: "k8s-platform", Claims: map[string]v1alpha1.ClaimRecord{"groups": matched("platform")}}) {
		t.Fatal("an external source identity matched a kubernetes group approver")
	}
	if IsApprover(ac, "pod-exec", "agent-a", v1alpha1.Approval{By: "sso:sub-x", RecordedBy: "system:serviceaccount:jita-system:jita-web", At: at, Entry: "k8s-lookalike", Claims: map[string]v1alpha1.ClaimRecord{"username": matched("sso:sub-x")}}) {
		t.Fatal("an external source identity matched a kubernetes username approver")
	}
	if !IsApprover(ac, "pod-exec", "agent-a", v1alpha1.Approval{By: "kubernetes:sso:sub-x", RecordedBy: "sso:sub-x", At: at, Entry: "k8s-lookalike", Claims: map[string]v1alpha1.ClaimRecord{"username": matched("sso:sub-x")}}) {
		t.Fatal("a kubernetes user whose username contains a colon should match under kubernetes:")
	}
}

func TestApproverTrackedClaims(t *testing.T) {
	ac := approverCatalog()
	ac.Spec.Approvers = append(ac.Spec.Approvers, v1alpha1.Approver{
		Name:   "sso-fresh",
		Source: "sso",
		When: []v1alpha1.ClaimCondition{
			{Claim: "auth_time", MaxAge: &metav1.Duration{Duration: 5 * time.Minute}},
		},
		Grants:   allScope,
		Subjects: allScope,
	})
	got := ApproverTrackedClaims(ac, "sso")
	if !slices.Equal(got["groups"].Values, []string{"approvers", "sec-team", "app-leads", "agent-a-approvers", "staff", "suspended", "external"}) ||
		!slices.Equal(got["amr"].Values, []string{"mfa", "hwk"}) ||
		!slices.Equal(got["sub"].Values, []string{"sub-bob", "sub-bad-grant", "sub-bad-subject"}) ||
		!got["auth_time"].MaxAge {
		t.Fatalf("ApproverTrackedClaims = %+v", got)
	}
	if srcs := ApproverSourcesForRequest(ac, "cluster-admin", "agent-a"); !slices.Contains(srcs, KubernetesSource) || !slices.Contains(srcs, "sso") || !slices.Contains(srcs, "other-idp") {
		t.Fatalf("ApproverSourcesForRequest(cluster-admin, agent-a) = %v", srcs)
	}
	if srcs := ApproverSourcesForRequest(ac, "cluster-admin", "agent-b"); slices.Contains(srcs, "other-idp") {
		t.Fatalf("ApproverSourcesForRequest(cluster-admin, agent-b) should exclude other-idp (scoped to agent-a), got %v", srcs)
	}
}

func TestFormatClaims(t *testing.T) {
	got := FormatClaims(map[string]v1alpha1.ClaimRecord{
		"groups": {Matched: "staff", Absent: []string{"suspended"}},
		"amr":    {Matched: "mfa"},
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
		subject    string
		ok         bool
		wantEntry  string
		wantClaims map[string]v1alpha1.ClaimRecord
	}{
		{name: "username", username: "alice", groups: []string{"platform-admins"}, grant: "pod-exec", ok: true, wantEntry: "k8s-alice", wantClaims: map[string]v1alpha1.ClaimRecord{"username": matched("alice")}},
		{name: "entry with unknown grant skipped", username: "bad-grant-user", grant: "pod-exec"},
		{name: "entry with unknown subject skipped", username: "bad-subject-user", grant: "pod-exec"},
		{name: "group any-of", username: "heidi", groups: []string{"system:authenticated", "sre"}, grant: "pod-exec", ok: true, wantEntry: "k8s-admins", wantClaims: map[string]v1alpha1.ClaimRecord{"groups": matched("sre")}},
		{name: "multi-condition with extra", username: "heidi", groups: []string{"ops"}, extra: map[string][]string{"env": {"prod"}}, grant: "pod-exec", ok: true, wantEntry: "k8s-ops-prod", wantClaims: map[string]v1alpha1.ClaimRecord{"groups": matched("ops"), "extra.env": matched("prod")}},
		{name: "values and notValues satisfied", username: "heidi", groups: []string{"oncall"}, grant: "pod-exec", ok: true, wantEntry: "k8s-oncall", wantClaims: map[string]v1alpha1.ClaimRecord{"groups": {Matched: "oncall", Absent: []string{"contractors", "interns"}}}},
		{name: "values and notValues rejected when contractor", username: "heidi", groups: []string{"oncall", "contractors"}, grant: "pod-exec"},
		{name: "notValues only on username for human", username: "heidi", grant: "cluster-admin", ok: true, wantEntry: "k8s-not-blocked", wantClaims: map[string]v1alpha1.ClaimRecord{"username": {Absent: []string{"blocked-user"}}}},
		{name: "notValues only on username rejects blocked user", username: "blocked-user", grant: "cluster-admin"},
		{name: "grant-scoped group matches", username: "heidi", groups: []string{"pod-leads"}, grant: "pod-exec", ok: true, wantEntry: "k8s-pod-leads", wantClaims: map[string]v1alpha1.ClaimRecord{"groups": matched("pod-leads")}},
		{name: "grant-scoped group skips unlisted grant", username: "heidi", groups: []string{"pod-leads"}, grant: "cluster-admin", ok: true, wantEntry: "k8s-not-blocked", wantClaims: map[string]v1alpha1.ClaimRecord{"username": {Absent: []string{"blocked-user"}}}},
		{name: "subject-scoped group matches listed subject", username: "heidi", groups: []string{"agent-a-leads"}, grant: "pod-exec", subject: "agent-a", ok: true, wantEntry: "k8s-agent-a-lead", wantClaims: map[string]v1alpha1.ClaimRecord{"groups": matched("agent-a-leads")}},
		{name: "subject-scoped group skips unlisted subject", username: "heidi", groups: []string{"agent-a-leads"}, grant: "pod-exec", subject: "agent-b"},
		{name: "service account by username", username: "system:serviceaccount:ops:approver-bot", grant: "pod-exec", ok: true, wantEntry: "k8s-bot", wantClaims: map[string]v1alpha1.ClaimRecord{"username": matched("system:serviceaccount:ops:approver-bot")}},
		{name: "service account never by group", username: "system:serviceaccount:jita-system:jita-controller", groups: []string{"system:serviceaccounts", "platform-admins"}, grant: "pod-exec"},
		{name: "service account never by username notValues only", username: "system:serviceaccount:jita-system:jita-controller", grant: "cluster-admin"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			subj := tc.subject
			if subj == "" {
				subj = "agent-a"
			}
			m, ok := MatchKubernetesApprover(ac, tc.username, tc.uid, tc.groups, tc.extra, tc.grant, subj)
			if ok != tc.ok {
				t.Fatalf("ok = %v, want %v", ok, tc.ok)
			}
			if ok && (m.Approver.Name != tc.wantEntry || !claimsEqual(m.Claims, tc.wantClaims)) {
				t.Fatalf("got entry=%q claims=%+v, want entry=%q claims=%+v", m.Approver.Name, m.Claims, tc.wantEntry, tc.wantClaims)
			}
		})
	}
}
