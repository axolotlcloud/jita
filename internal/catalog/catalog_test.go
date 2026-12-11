package catalog

import (
	"testing"
	"time"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	"github.com/axolotlcloud/jita/api/v1alpha1"
)

func testAccessCatalog() *v1alpha1.AccessCatalog {
	return &v1alpha1.AccessCatalog{
		ObjectMeta: metav1.ObjectMeta{Name: v1alpha1.DefaultAccessCatalogName},
		Spec: v1alpha1.AccessCatalogSpec{
			Subjects: []v1alpha1.Subject{
				{
					Name:   "agent-a",
					Source: KubernetesSource,
					When: []v1alpha1.ClaimCondition{
						{Claim: "username", Values: []string{"system:serviceaccount:jita:agent-a"}},
					},
					Grants: []string{v1alpha1.WildcardAll},
				},
				{
					Name:   "agent-b",
					Source: KubernetesSource,
					When: []v1alpha1.ClaimCondition{
						{Claim: "username", Values: []string{"system:serviceaccount:jita:agent-b"}},
					},
					Grants: []string{v1alpha1.WildcardAll},
				},
			},
			Grants: []v1alpha1.CatalogGrant{
				{
					Name:            "secrets-reader",
					Provider:        "kubernetes",
					DefaultDuration: metav1.Duration{Duration: 30 * time.Minute},
					MaxDuration:     metav1.Duration{Duration: 2 * time.Hour},
					Target:          v1alpha1.TargetRequired,
				},
				{
					Name:            "custom-targeted",
					Provider:        "custom",
					DefaultDuration: metav1.Duration{Duration: 15 * time.Minute},
					MaxDuration:     metav1.Duration{Duration: time.Hour},
					Target:          v1alpha1.TargetRequired,
				},
				{
					Name:            "cluster-admin",
					Provider:        "kubernetes",
					DefaultDuration: metav1.Duration{Duration: 15 * time.Minute},
					MaxDuration:     metav1.Duration{Duration: time.Hour},
					Target:          v1alpha1.TargetNone,
				},
			},
		},
	}
}

func subjectFor(entry string, ref v1alpha1.ServiceAccountReference) v1alpha1.SubjectDetails {
	return v1alpha1.SubjectDetails{
		Entry: entry,
		Claims: map[string]v1alpha1.ClaimRecord{
			"username": {Matched: ServiceAccountUsername(ref)},
		},
	}
}

func durPtr(d time.Duration) *metav1.Duration {
	return &metav1.Duration{Duration: d}
}

func TestValidateRequest(t *testing.T) {
	ap := testAccessCatalog()
	agentA := v1alpha1.ServiceAccountReference{Namespace: "jita", Name: "agent-a"}
	agentB := v1alpha1.ServiceAccountReference{Namespace: "jita", Name: "agent-b"}
	subjA := subjectFor("agent-a", agentA)
	subjB := subjectFor("agent-b", agentB)
	acWithoutB := testAccessCatalog()
	acWithoutB.Spec.Subjects = acWithoutB.Spec.Subjects[:1]

	tests := []struct {
		name     string
		spec     v1alpha1.AccessRequestSpec
		catalog  *v1alpha1.AccessCatalog
		wantErr  bool
		wantDur  time.Duration
		wantProv string
	}{
		{
			name: "valid namespace-scoped grant with explicit duration",
			spec: v1alpha1.AccessRequestSpec{
				Requester: agentA,
				Subject:   subjA,
				Grant:     "secrets-reader",
				Target:    "app",
				Duration:  durPtr(45 * time.Minute),
				Reason:    "debug",
			},
			catalog:  ap,
			wantDur:  45 * time.Minute,
			wantProv: "kubernetes",
		},
		{
			name: "uses default duration when omitted",
			spec: v1alpha1.AccessRequestSpec{
				Requester: agentA,
				Subject:   subjA,
				Grant:     "secrets-reader",
				Target:    "app",
				Reason:    "debug",
			},
			catalog:  ap,
			wantDur:  30 * time.Minute,
			wantProv: "kubernetes",
		},
		{
			name: "target None accepts empty target",
			spec: v1alpha1.AccessRequestSpec{
				Requester: agentA,
				Subject:   subjA,
				Grant:     "cluster-admin",
				Duration:  durPtr(time.Hour),
				Reason:    "inspect node",
			},
			catalog:  ap,
			wantDur:  time.Hour,
			wantProv: "kubernetes",
		},
		{
			name: "target None rejects non-empty target",
			spec: v1alpha1.AccessRequestSpec{
				Requester: agentA,
				Subject:   subjA,
				Grant:     "cluster-admin",
				Target:    "app",
				Reason:    "unexpected target",
			},
			catalog: ap,
			wantErr: true,
		},
		{
			name: "target Required rejects empty target",
			spec: v1alpha1.AccessRequestSpec{
				Requester: agentA,
				Subject:   subjA,
				Grant:     "secrets-reader",
				Reason:    "missing target",
			},
			catalog: ap,
			wantErr: true,
		},
		{
			name: "target Required accepts non-empty target for custom provider",
			spec: v1alpha1.AccessRequestSpec{
				Requester: agentA,
				Subject:   subjA,
				Grant:     "custom-targeted",
				Target:    "staging",
				Reason:    "targeted grant",
			},
			catalog:  ap,
			wantDur:  15 * time.Minute,
			wantProv: "custom",
		},
		{
			name: "unknown grant rejected",
			spec: v1alpha1.AccessRequestSpec{
				Requester: agentA,
				Subject:   subjA,
				Grant:     "unknown",
				Target:    "app",
				Reason:    "nope",
			},
			catalog: ap,
			wantErr: true,
		},
		{
			name: "duration over maxDuration rejected",
			spec: v1alpha1.AccessRequestSpec{
				Requester: agentA,
				Subject:   subjA,
				Grant:     "secrets-reader",
				Target:    "app",
				Duration:  durPtr(2*time.Hour + time.Second),
				Reason:    "too long",
			},
			catalog: ap,
			wantErr: true,
		},
		{
			name: "zero duration rejected",
			spec: v1alpha1.AccessRequestSpec{
				Requester: agentA,
				Subject:   subjA,
				Grant:     "secrets-reader",
				Target:    "app",
				Duration:  durPtr(0),
				Reason:    "zero",
			},
			catalog: ap,
			wantErr: true,
		},
		{
			name: "second subject is accepted as requester",
			spec: v1alpha1.AccessRequestSpec{
				Requester: agentB,
				Subject:   subjB,
				Grant:     "secrets-reader",
				Target:    "app",
				Reason:    "debug",
			},
			catalog:  ap,
			wantDur:  30 * time.Minute,
			wantProv: "kubernetes",
		},
		{
			name: "requester removed from subjects rejected",
			spec: v1alpha1.AccessRequestSpec{
				Requester: agentB,
				Subject:   subjB,
				Grant:     "secrets-reader",
				Target:    "app",
				Reason:    "removed subject",
			},
			catalog: acWithoutB,
			wantErr: true,
		},
		{
			name: "requester that was never a subject rejected",
			spec: v1alpha1.AccessRequestSpec{
				Requester: v1alpha1.ServiceAccountReference{Namespace: "other", Name: "agent-a"},
				Subject:   subjectFor("agent-a", v1alpha1.ServiceAccountReference{Namespace: "other", Name: "agent-a"}),
				Grant:     "secrets-reader",
				Target:    "app",
				Reason:    "not a subject",
			},
			catalog: ap,
			wantErr: true,
		},
		{
			name: "missing requester rejected",
			spec: v1alpha1.AccessRequestSpec{
				Subject: subjA,
				Grant:   "secrets-reader",
				Target:  "app",
				Reason:  "missing requester",
			},
			catalog: ap,
			wantErr: true,
		},
		{
			name: "nil access catalog rejected",
			spec: v1alpha1.AccessRequestSpec{
				Requester: agentA,
				Subject:   subjA,
				Grant:     "secrets-reader",
				Target:    "app",
				Reason:    "nil",
			},
			catalog: nil,
			wantErr: true,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got, err := ValidateRequest(tc.spec, tc.catalog, nil)
			if tc.wantErr {
				if err == nil {
					t.Fatalf("expected error, got nil (validated=%+v)", got)
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if got.Duration != tc.wantDur {
				t.Errorf("Duration = %s, want %s", got.Duration, tc.wantDur)
			}
			if got.Grant.Provider != tc.wantProv {
				t.Errorf("Provider = %q, want %q", got.Grant.Provider, tc.wantProv)
			}
			if got.Requester != tc.spec.Requester {
				t.Errorf("Requester = %+v, want %+v", got.Requester, tc.spec.Requester)
			}
		})
	}
}

func TestTargetModeDefaulting(t *testing.T) {
	singleReq := &v1alpha1.AccessProvider{
		ObjectMeta: metav1.ObjectMeta{Name: "aws"},
		Spec:       v1alpha1.AccessProviderSpec{Target: v1alpha1.AccessProviderTarget{Modes: []v1alpha1.TargetMode{v1alpha1.TargetRequired}}},
	}
	singleNone := &v1alpha1.AccessProvider{
		ObjectMeta: metav1.ObjectMeta{Name: "vpn"},
		Spec:       v1alpha1.AccessProviderSpec{Target: v1alpha1.AccessProviderTarget{Modes: []v1alpha1.TargetMode{v1alpha1.TargetNone}}},
	}
	multi := &v1alpha1.AccessProvider{
		ObjectMeta: metav1.ObjectMeta{Name: "kubernetes"},
		Spec:       v1alpha1.AccessProviderSpec{Target: v1alpha1.AccessProviderTarget{Modes: []v1alpha1.TargetMode{v1alpha1.TargetRequired, v1alpha1.TargetNone}}},
	}

	// Single-mode provider fills in omitted target.
	g := v1alpha1.CatalogGrant{Name: "aws-role", Provider: "aws"}
	if mode, reason, _, ok := ResolveTargetMode(g, singleReq.Spec.Target.Modes); !ok || mode != v1alpha1.TargetRequired || reason != "" {
		t.Fatalf("single Required default: ok=%v mode=%q reason=%q", ok, mode, reason)
	}
	gNone := v1alpha1.CatalogGrant{Name: "vpn-access", Provider: "vpn"}
	if mode, reason, _, ok := ResolveTargetMode(gNone, singleNone.Spec.Target.Modes); !ok || mode != v1alpha1.TargetNone || reason != "" {
		t.Fatalf("single None default: ok=%v mode=%q reason=%q", ok, mode, reason)
	}
	// Multi-mode provider rejects omitted target with TargetModeRequired.
	gMulti := v1alpha1.CatalogGrant{Name: "pod-exec", Provider: "kubernetes"}
	if mode, reason, _, ok := ResolveTargetMode(gMulti, multi.Spec.Target.Modes); ok || mode != "" || reason != "TargetModeRequired" {
		t.Fatalf("multi omitted target: ok=%v mode=%q reason=%q, want TargetModeRequired", ok, mode, reason)
	}
	// Explicit unsupported target fails with UnsupportedTargetMode.
	gWrong := v1alpha1.CatalogGrant{Name: "aws-role", Provider: "aws", Target: v1alpha1.TargetNone}
	if mode, reason, _, ok := ResolveTargetMode(gWrong, singleReq.Spec.Target.Modes); ok || mode != "" || reason != "UnsupportedTargetMode" {
		t.Fatalf("wrong explicit target: ok=%v mode=%q reason=%q, want UnsupportedTargetMode", ok, mode, reason)
	}

	// ValidateRequest resolves omitted target from AccessProvider or AccessCatalog.status.providers.
	ac := testAccessCatalog()
	ac.Spec.Grants = append(ac.Spec.Grants,
		v1alpha1.CatalogGrant{
			Name:            "aws-role",
			Provider:        "aws",
			DefaultDuration: metav1.Duration{Duration: 15 * time.Minute},
			MaxDuration:     metav1.Duration{Duration: time.Hour},
		},
		v1alpha1.CatalogGrant{
			Name:            "vpn-access",
			Provider:        "vpn",
			DefaultDuration: metav1.Duration{Duration: 15 * time.Minute},
			MaxDuration:     metav1.Duration{Duration: time.Hour},
		},
		v1alpha1.CatalogGrant{
			Name:            "k8s-missing-target",
			Provider:        "kubernetes",
			DefaultDuration: metav1.Duration{Duration: 15 * time.Minute},
			MaxDuration:     metav1.Duration{Duration: time.Hour},
		},
	)
	ac.Status.Providers = map[string]v1alpha1.AccessProviderBinding{
		"aws":        {TargetModes: []v1alpha1.TargetMode{v1alpha1.TargetRequired}},
		"vpn":        {TargetModes: []v1alpha1.TargetMode{v1alpha1.TargetNone}},
		"kubernetes": {TargetModes: []v1alpha1.TargetMode{v1alpha1.TargetRequired, v1alpha1.TargetNone}},
	}
	agentA := v1alpha1.ServiceAccountReference{Namespace: "jita", Name: "agent-a"}
	subjA := subjectFor("agent-a", agentA)

	// Single Required via ap: accepts target, rejects empty target.
	vr, err := ValidateRequest(v1alpha1.AccessRequestSpec{Requester: agentA, Subject: subjA, Grant: "aws-role", Target: "prod", Reason: "r"}, ac, singleReq)
	if err != nil || vr.Grant.Target != v1alpha1.TargetRequired {
		t.Fatalf("aws-role with target: vr=%+v err=%v", vr, err)
	}
	if _, err := ValidateRequest(v1alpha1.AccessRequestSpec{Requester: agentA, Subject: subjA, Grant: "aws-role", Reason: "r"}, ac, singleReq); err == nil {
		t.Fatal("aws-role without target should fail when provider defaults to Required")
	}
	// Single None via catalog status fallback (ap == nil): accepts empty target, rejects non-empty target.
	vr, err = ValidateRequest(v1alpha1.AccessRequestSpec{Requester: agentA, Subject: subjA, Grant: "vpn-access", Reason: "r"}, ac, nil)
	if err != nil || vr.Grant.Target != v1alpha1.TargetNone {
		t.Fatalf("vpn-access without target: vr=%+v err=%v", vr, err)
	}
	if _, err := ValidateRequest(v1alpha1.AccessRequestSpec{Requester: agentA, Subject: subjA, Grant: "vpn-access", Target: "eu", Reason: "r"}, ac, nil); err == nil {
		t.Fatal("vpn-access with target should fail when provider defaults to None")
	}
	// Multi-mode provider with omitted target fails.
	if _, err := ValidateRequest(v1alpha1.AccessRequestSpec{Requester: agentA, Subject: subjA, Grant: "k8s-missing-target", Target: "app", Reason: "r"}, ac, multi); err == nil {
		t.Fatal("k8s grant without target must fail for multi-mode provider")
	}
	// GrantAccepted reports TargetModeRequired for multi-mode provider with omitted target.
	acMeta := &v1alpha1.AccessCatalog{ObjectMeta: metav1.ObjectMeta{Name: "default", UID: "u1", Generation: 1}}
	multi.Status.ObservedCatalogGeneration = 1
	multi.Status.ObservedCatalogUID = "u1"
	if ok, reason, _ := GrantAccepted(multi, gMulti, acMeta); ok || reason != "TargetModeRequired" {
		t.Fatalf("GrantAccepted multi omitted target: ok=%v reason=%q, want TargetModeRequired", ok, reason)
	}
	singleReq.Status.ObservedCatalogGeneration = 1
	singleReq.Status.ObservedCatalogUID = "u1"
	singleReq.Status.Grants = []v1alpha1.GrantValidationStatus{{
		Name:               "aws-role",
		ObservedCatalogUID: "u1",
		Conditions: []metav1.Condition{{
			Type:               v1alpha1.ConditionAccepted,
			Status:             metav1.ConditionTrue,
			ObservedGeneration: 1,
			Reason:             "Accepted",
		}},
	}}
	if ok, reason, _ := GrantAccepted(singleReq, g, acMeta); !ok {
		t.Fatalf("GrantAccepted single omitted target: ok=%v reason=%q, want true", ok, reason)
	}
}

func TestServiceAccountUsername(t *testing.T) {
	ref := v1alpha1.ServiceAccountReference{Namespace: "jita", Name: "jita-requester"}
	if got := ServiceAccountUsername(ref); got != "system:serviceaccount:jita:jita-requester" {
		t.Fatalf("ServiceAccountUsername = %q, want system:serviceaccount:jita:jita-requester", got)
	}
}

func TestParseServiceAccountUsername(t *testing.T) {
	tests := []struct {
		username string
		want     v1alpha1.ServiceAccountReference
		wantOK   bool
	}{
		{"system:serviceaccount:jita:agent-a", v1alpha1.ServiceAccountReference{Namespace: "jita", Name: "agent-a"}, true},
		{"system:serviceaccount:jita:agent.a", v1alpha1.ServiceAccountReference{Namespace: "jita", Name: "agent.a"}, true},
		{"alice", v1alpha1.ServiceAccountReference{}, false},
		{"system:serviceaccount:jita", v1alpha1.ServiceAccountReference{}, false},
		{"system:serviceaccount::agent-a", v1alpha1.ServiceAccountReference{}, false},
		{"system:serviceaccount:jita:", v1alpha1.ServiceAccountReference{}, false},
		{"system:serviceaccount:jita:a:b", v1alpha1.ServiceAccountReference{}, false},
	}
	for _, tc := range tests {
		got, ok := ParseServiceAccountUsername(tc.username)
		if ok != tc.wantOK || got != tc.want {
			t.Errorf("ParseServiceAccountUsername(%q) = %+v, %v; want %+v, %v", tc.username, got, ok, tc.want, tc.wantOK)
		}
	}
}

func TestSubjectMatchingAndApprovalExclusion(t *testing.T) {
	ac := testAccessCatalog()
	ac.Spec.Subjects = append(ac.Spec.Subjects,
		v1alpha1.Subject{
			Name: "agents-group",
			When: []v1alpha1.ClaimCondition{
				{Claim: "groups", Values: []string{"system:serviceaccounts:agents"}, NotValues: []string{"blocked"}},
			},
			Grants: []string{"secrets-reader"},
		},
		v1alpha1.Subject{
			Name: "bad-grant-subj",
			When: []v1alpha1.ClaimCondition{
				{Claim: "username", Values: []string{"system:serviceaccount:agents:bad"}},
			},
			Grants: []string{"no-such-grant"},
		},
	)

	// Group-based subject matches listed grant and records matched + absent claims.
	m, ok := MatchKubernetesSubject(ac, "system:serviceaccount:agents:bot", "uid-1", []string{"system:serviceaccounts:agents"}, nil, "secrets-reader")
	if !ok || m.Subject.Name != "agents-group" || m.Claims["groups"].Matched != "system:serviceaccounts:agents" || len(m.Claims["groups"].Absent) != 1 || m.Claims["groups"].Absent[0] != "blocked" {
		t.Fatalf("MatchKubernetesSubject = %+v, %v", m, ok)
	}
	// Grant-scoped subject doesn't match unlisted grant.
	if _, ok := MatchKubernetesSubject(ac, "system:serviceaccount:agents:bot", "", []string{"system:serviceaccounts:agents"}, nil, "cluster-admin"); ok {
		t.Fatal("grant-scoped subject matched unlisted grant")
	}
	// Subject referencing an unknown grant matches nothing.
	if _, ok := MatchKubernetesSubject(ac, "system:serviceaccount:agents:bad", "", nil, nil, "secrets-reader"); ok {
		t.Fatal("subject referencing unknown grant matched")
	}

	// IsSubject validates recorded entry + claims and revokes on narrowing.
	bot := v1alpha1.ServiceAccountReference{Namespace: "agents", Name: "bot"}
	details := v1alpha1.SubjectDetails{Entry: m.Subject.Name, Claims: m.Claims}
	if !IsSubject(ac, "secrets-reader", bot, details) {
		t.Fatal("IsSubject rejected valid group subject")
	}
	if IsSubject(ac, "cluster-admin", bot, details) {
		t.Fatal("IsSubject accepted grant outside subject.grants")
	}
	// Narrowing subject by adding another notValue invalidates old claims.
	ac.Spec.Subjects[2].When[0].NotValues = append(ac.Spec.Subjects[2].When[0].NotValues, "suspended")
	if IsSubject(ac, "secrets-reader", bot, details) {
		t.Fatal("IsSubject did not reject after notValues narrowed")
	}

	// IsSubjectApproval decides only from recorded evidence:
	// - When the subject entry has a notValues condition on groups, an approval
	//   that only recorded username cannot prove "blocked" is absent, so it is
	//   treated as unknown (returns false; the admission policy checks live
	//   request.userInfo).
	ac.Spec.Subjects[2].When[0].NotValues = []string{"blocked"}
	saApproval := v1alpha1.Approval{
		By:         "kubernetes:system:serviceaccount:agents:bot",
		RecordedBy: "system:serviceaccount:agents:bot",
		Entry:      "bot-approver",
		Claims:     map[string]v1alpha1.ClaimRecord{"username": {Matched: "system:serviceaccount:agents:bot"}},
	}
	if IsSubjectApproval(ac, "secrets-reader", saApproval) {
		t.Fatal("unknown groups absence must not satisfy a notValues condition in retrospective check")
	}
	// When the approval explicitly recorded that "blocked" was absent on groups,
	// the retrospective check has complete evidence for the condition and catches it.
	saApprovalWithAbsent := v1alpha1.Approval{
		By:         "kubernetes:system:serviceaccount:agents:bot",
		RecordedBy: "system:serviceaccount:agents:bot",
		Entry:      "bot-approver",
		Claims: map[string]v1alpha1.ClaimRecord{
			"username": {Matched: "system:serviceaccount:agents:bot"},
			"groups":   {Absent: []string{"blocked"}},
		},
	}
	if !IsSubjectApproval(ac, "secrets-reader", saApprovalWithAbsent) {
		t.Fatal("expected SA in agents namespace with recorded absent group to be blocked from approving secrets-reader")
	}
	// Without notValues, deterministic SA groups alone prove membership.
	ac.Spec.Subjects[2].When[0].NotValues = nil
	if !IsSubjectApproval(ac, "secrets-reader", saApproval) {
		t.Fatal("expected SA in agents namespace to be blocked from approving secrets-reader")
	}
	if IsSubjectApproval(ac, "cluster-admin", saApproval) {
		t.Fatal("SA subject scoped only to secrets-reader should not be treated as a subject for cluster-admin")
	}
	// Exact username subject with negative username condition is decidable
	// because username is single-valued.
	ac.Spec.Subjects = append(ac.Spec.Subjects, v1alpha1.Subject{
		Name: "not-alice-user",
		When: []v1alpha1.ClaimCondition{
			{Claim: "username", NotValues: []string{"alice"}},
			{Claim: "extra.team", NotValues: []string{"ops"}},
		},
		Grants: []string{"secrets-reader"},
	})
	bobNoExtra := v1alpha1.Approval{
		By:         "kubernetes:bob",
		RecordedBy: "bob",
		Entry:      "bob-approver",
		Claims:     map[string]v1alpha1.ClaimRecord{"username": {Matched: "bob"}},
	}
	if IsSubjectApproval(ac, "secrets-reader", bobNoExtra) {
		t.Fatal("unrecorded extra.team must not satisfy notValues in retrospective check")
	}
	bobWithAbsentExtra := v1alpha1.Approval{
		By:         "kubernetes:bob",
		RecordedBy: "bob",
		Entry:      "bob-approver",
		Claims: map[string]v1alpha1.ClaimRecord{
			"username":   {Matched: "bob"},
			"extra.team": {Absent: []string{"ops"}},
		},
	}
	if !IsSubjectApproval(ac, "secrets-reader", bobWithAbsentExtra) {
		t.Fatal("recorded absent extra.team plus exact username should be decidable and return true")
	}
	// Subject with empty grants or mixed wildcard fails closed.
	emptyGrantCat := testAccessCatalog()
	emptyGrantCat.Spec.Subjects = []v1alpha1.Subject{
		{Name: "empty-grants", When: []v1alpha1.ClaimCondition{{Claim: "username", Values: []string{"system:serviceaccount:agents:e"}}}},
		{Name: "mixed-wildcard", When: []v1alpha1.ClaimCondition{{Claim: "username", Values: []string{"system:serviceaccount:agents:m"}}}, Grants: []string{"*", "secrets-reader"}},
	}
	if _, ok := MatchKubernetesSubject(emptyGrantCat, "system:serviceaccount:agents:e", "", nil, nil, "secrets-reader"); ok {
		t.Fatal("subject with empty grants matched")
	}
	if _, ok := MatchKubernetesSubject(emptyGrantCat, "system:serviceaccount:agents:m", "", nil, nil, "secrets-reader"); ok {
		t.Fatal("subject with mixed wildcard grants matched")
	}
	if IsSubject(emptyGrantCat, "secrets-reader", v1alpha1.ServiceAccountReference{Namespace: "agents", Name: "e"}, subjectFor("empty-grants", v1alpha1.ServiceAccountReference{Namespace: "agents", Name: "e"})) {
		t.Fatal("IsSubject accepted subject with empty grants")
	}
	if IsSubject(emptyGrantCat, "secrets-reader", v1alpha1.ServiceAccountReference{Namespace: "agents", Name: "m"}, subjectFor("mixed-wildcard", v1alpha1.ServiceAccountReference{Namespace: "agents", Name: "m"})) {
		t.Fatal("IsSubject accepted subject with mixed wildcard grants")
	}

	// External provider approval never matches a kubernetes subject.
	if IsSubjectApproval(ac, "secrets-reader", v1alpha1.Approval{By: "sso:sub-1", RecordedBy: "system:serviceaccount:jita:jita-web", Entry: "sso-a", Claims: map[string]v1alpha1.ClaimRecord{"sub": {Matched: "sub-1"}}}) {
		t.Fatal("external approval should never match a kubernetes subject")
	}
}

func TestGrantAccepted(t *testing.T) {
	g := v1alpha1.CatalogGrant{Name: "secrets-reader", Provider: "kubernetes", Target: v1alpha1.TargetRequired}
	ac := &v1alpha1.AccessCatalog{
		ObjectMeta: metav1.ObjectMeta{Name: "default", UID: "cat-uid-1", Generation: 3},
	}
	if ok, reason, _ := GrantAccepted(nil, g, ac); ok || reason != "ProviderNotRegistered" {
		t.Fatalf("nil provider: ok=%v reason=%q", ok, reason)
	}
	ap := &v1alpha1.AccessProvider{
		ObjectMeta: metav1.ObjectMeta{Name: "kubernetes"},
		Spec: v1alpha1.AccessProviderSpec{
			Target: v1alpha1.AccessProviderTarget{Modes: []v1alpha1.TargetMode{v1alpha1.TargetNone}, DisplayName: "Namespace"},
		},
	}
	if got := TargetDisplayName(ap); got != "Namespace" {
		t.Fatalf("TargetDisplayName = %q, want Namespace", got)
	}
	if got := TargetDisplayName(nil); got != "target" {
		t.Fatalf("TargetDisplayName(nil) = %q, want target", got)
	}
	if ok, reason, _ := GrantAccepted(ap, g, ac); ok || reason != "UnsupportedTargetMode" {
		t.Fatalf("unsupported mode: ok=%v reason=%q", ok, reason)
	}
	ap.Spec.Target.Modes = []v1alpha1.TargetMode{v1alpha1.TargetRequired, v1alpha1.TargetNone}
	if ok, reason, _ := GrantAccepted(ap, g, ac); ok || reason != "StaleValidation" {
		t.Fatalf("uninitialized provider status: ok=%v reason=%q, want false/StaleValidation", ok, reason)
	}
	ap.Status.ObservedCatalogGeneration = 3
	ap.Status.ObservedCatalogUID = "cat-uid-1"
	if ok, reason, _ := GrantAccepted(ap, g, ac); ok || reason != "NotValidated" {
		t.Fatalf("not validated: ok=%v reason=%q", ok, reason)
	}
	ap.Status.Grants = []v1alpha1.GrantValidationStatus{{
		Name:               "secrets-reader",
		ObservedCatalogUID: "cat-uid-1",
		Conditions: []metav1.Condition{{
			Type:               v1alpha1.ConditionAccepted,
			Status:             metav1.ConditionFalse,
			ObservedGeneration: 3,
			Reason:             "InvalidConfig",
			Message:            "bad clusterRole",
		}},
	}}
	if ok, reason, msg := GrantAccepted(ap, g, ac); ok || reason != "InvalidConfig" || msg != "bad clusterRole" {
		t.Fatalf("rejected: ok=%v reason=%q msg=%q", ok, reason, msg)
	}
	ap.Status.Grants[0].Conditions[0].Status = metav1.ConditionTrue
	ap.Status.Grants[0].Conditions[0].Reason = "Accepted"
	if ok, _, _ := GrantAccepted(ap, g, ac); !ok {
		t.Fatal("expected Accepted=True with matching catalog UID and generation to pass")
	}

	// Per-grant condition observedGeneration mismatch -> StaleValidation.
	acGen4 := ac.DeepCopy()
	acGen4.Generation = 4
	if ok, reason, _ := GrantAccepted(ap, g, acGen4); ok || reason != "StaleValidation" {
		t.Fatalf("stale observedGeneration: ok=%v reason=%q, want false/StaleValidation", ok, reason)
	}

	// Summary observedCatalogGeneration mismatch -> StaleValidation even when grant condition matches.
	apStaleSummaryGen := ap.DeepCopy()
	apStaleSummaryGen.Status.ObservedCatalogGeneration = 2
	if ok, reason, _ := GrantAccepted(apStaleSummaryGen, g, ac); ok || reason != "StaleValidation" {
		t.Fatalf("stale summary observedCatalogGeneration: ok=%v reason=%q, want false/StaleValidation", ok, reason)
	}

	// Summary observedCatalogUID mismatch -> StaleValidation.
	apStaleSummaryUID := ap.DeepCopy()
	apStaleSummaryUID.Status.ObservedCatalogUID = "cat-uid-old"
	if ok, reason, _ := GrantAccepted(apStaleSummaryUID, g, ac); ok || reason != "StaleValidation" {
		t.Fatalf("stale summary observedCatalogUID: ok=%v reason=%q, want false/StaleValidation", ok, reason)
	}

	// Per-grant observedCatalogUID mismatch (e.g. catalog recreated at same generation) -> StaleValidation.
	acRecreated := ac.DeepCopy()
	acRecreated.UID = "cat-uid-2"
	if ok, reason, _ := GrantAccepted(ap, g, acRecreated); ok || reason != "StaleValidation" {
		t.Fatalf("recreated catalog UID mismatch: ok=%v reason=%q, want false/StaleValidation", ok, reason)
	}
	apStaleGrantUID := ap.DeepCopy()
	apStaleGrantUID.Status.Grants[0].ObservedCatalogUID = "cat-uid-old"
	if ok, reason, _ := GrantAccepted(apStaleGrantUID, g, ac); ok || reason != "StaleValidation" {
		t.Fatalf("stale per-grant observedCatalogUID: ok=%v reason=%q, want false/StaleValidation", ok, reason)
	}

	// Nil catalog is rejected as StaleValidation.
	if ok, reason, _ := GrantAccepted(ap, g, nil); ok || reason != "StaleValidation" {
		t.Fatalf("nil catalog: ok=%v reason=%q, want false/StaleValidation", ok, reason)
	}
}
