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
			Subjects: []v1alpha1.ServiceAccountReference{
				{Namespace: "jita", Name: "agent-a"},
				{Namespace: "jita", Name: "agent-b"},
			},
			Grants: []v1alpha1.CatalogGrant{
				{
					Name:            "secrets-reader",
					Provider:        "kubernetes",
					DefaultDuration: metav1.Duration{Duration: 30 * time.Minute},
					MaxDuration:     metav1.Duration{Duration: 2 * time.Hour},
					Scope:           v1alpha1.GrantScopeNamespace,
					Target: &v1alpha1.TargetPolicy{
						Forbidden: []string{"jita", "kube-system"},
					},
				},
				{
					Name:            "scoped-allowlist",
					Provider:        "custom",
					DefaultDuration: metav1.Duration{Duration: 15 * time.Minute},
					MaxDuration:     metav1.Duration{Duration: time.Hour},
					Scope:           v1alpha1.GrantScopeNamespace,
					Target: &v1alpha1.TargetPolicy{
						Allowed:   []string{"staging", "prod"},
						Forbidden: []string{"prod"},
					},
				},
				{
					Name:            "cluster-admin",
					Provider:        "kubernetes",
					DefaultDuration: metav1.Duration{Duration: 15 * time.Minute},
					MaxDuration:     metav1.Duration{Duration: time.Hour},
					Scope:           v1alpha1.GrantScopeCluster,
				},
			},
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
				Grant:     "secrets-reader",
				Target:    "app",
				Reason:    "debug",
			},
			catalog:  ap,
			wantDur:  30 * time.Minute,
			wantProv: "kubernetes",
		},
		{
			name: "scope Cluster accepts empty target",
			spec: v1alpha1.AccessRequestSpec{
				Requester: agentA,
				Grant:     "cluster-admin",
				Duration:  durPtr(time.Hour),
				Reason:    "inspect node",
			},
			catalog:  ap,
			wantDur:  time.Hour,
			wantProv: "kubernetes",
		},
		{
			name: "scope Cluster rejects non-empty target",
			spec: v1alpha1.AccessRequestSpec{
				Requester: agentA,
				Grant:     "cluster-admin",
				Target:    "app",
				Reason:    "unexpected target",
			},
			catalog: ap,
			wantErr: true,
		},
		{
			name: "scope Namespace rejects empty target",
			spec: v1alpha1.AccessRequestSpec{
				Requester: agentA,
				Grant:     "secrets-reader",
				Reason:    "missing target",
			},
			catalog: ap,
			wantErr: true,
		},
		{
			name: "scope Namespace with an allowed list rejects empty target",
			spec: v1alpha1.AccessRequestSpec{
				Requester: agentA,
				Grant:     "scoped-allowlist",
				Reason:    "no target",
			},
			catalog: ap,
			wantErr: true,
		},
		{
			name: "scope Namespace accepts allowed target",
			spec: v1alpha1.AccessRequestSpec{
				Requester: agentA,
				Grant:     "scoped-allowlist",
				Target:    "staging",
				Reason:    "allowed target",
			},
			catalog:  ap,
			wantDur:  15 * time.Minute,
			wantProv: "custom",
		},
		{
			name: "target not in allowed list rejected",
			spec: v1alpha1.AccessRequestSpec{
				Requester: agentA,
				Grant:     "scoped-allowlist",
				Target:    "dev",
				Reason:    "not allowed",
			},
			catalog: ap,
			wantErr: true,
		},
		{
			name: "forbidden takes precedence over allowed",
			spec: v1alpha1.AccessRequestSpec{
				Requester: agentA,
				Grant:     "scoped-allowlist",
				Target:    "prod",
				Reason:    "forbidden",
			},
			catalog: ap,
			wantErr: true,
		},
		{
			name: "forbidden target rejected",
			spec: v1alpha1.AccessRequestSpec{
				Requester: agentA,
				Grant:     "secrets-reader",
				Target:    "kube-system",
				Reason:    "forbidden",
			},
			catalog: ap,
			wantErr: true,
		},
		{
			name: "unknown grant rejected",
			spec: v1alpha1.AccessRequestSpec{
				Requester: agentA,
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
				Grant:  "secrets-reader",
				Target: "app",
				Reason: "missing requester",
			},
			catalog: ap,
			wantErr: true,
		},
		{
			name: "nil access catalog rejected",
			spec: v1alpha1.AccessRequestSpec{
				Requester: agentA,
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
			got, err := ValidateRequest(tc.spec, tc.catalog)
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

func TestIsSubjectUsername(t *testing.T) {
	ac := testAccessCatalog()
	if !IsSubjectUsername(ac, "system:serviceaccount:jita:agent-b") {
		t.Fatal("expected agent-b to be a subject")
	}
	for _, username := range []string{"alice", "system:serviceaccount:jita:agent-c", "system:serviceaccount:other:agent-a"} {
		if IsSubjectUsername(ac, username) {
			t.Fatalf("expected %q not to be a subject", username)
		}
	}
	if IsSubjectUsername(nil, "system:serviceaccount:jita:agent-a") {
		t.Fatal("expected nil catalog to have no subjects")
	}
}
