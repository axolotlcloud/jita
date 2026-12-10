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
			Subject: v1alpha1.CatalogSubject{
				Name:      "jita-requester",
				Namespace: "jita",
			},
			Grants: []v1alpha1.CatalogGrant{
				{
					Name:            "secrets-reader",
					Provider:        "kubernetes",
					DefaultDuration: metav1.Duration{Duration: 30 * time.Minute},
					MaxDuration:     metav1.Duration{Duration: 2 * time.Hour},
					Target: &v1alpha1.TargetPolicy{
						Mode:      v1alpha1.TargetModeRequired,
						Forbidden: []string{"jita", "kube-system"},
					},
				},
				{
					Name:            "scoped-allowlist",
					Provider:        "custom",
					DefaultDuration: metav1.Duration{Duration: 15 * time.Minute},
					MaxDuration:     metav1.Duration{Duration: time.Hour},
					Target: &v1alpha1.TargetPolicy{
						Mode:      v1alpha1.TargetModeOptional,
						Allowed:   []string{"staging", "prod"},
						Forbidden: []string{"prod"},
					},
				},
				{
					Name:            "cluster-admin",
					Provider:        "kubernetes",
					DefaultDuration: metav1.Duration{Duration: 15 * time.Minute},
					MaxDuration:     metav1.Duration{Duration: time.Hour},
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
	apMissingSubject := testAccessCatalog()
	apMissingSubject.Spec.Subject = v1alpha1.CatalogSubject{}

	tests := []struct {
		name     string
		spec     v1alpha1.AccessRequestSpec
		catalog  *v1alpha1.AccessCatalog
		wantErr  bool
		wantDur  time.Duration
		wantProv string
	}{
		{
			name: "valid required-target grant with explicit duration",
			spec: v1alpha1.AccessRequestSpec{
				Grant:    "secrets-reader",
				Target:   "app",
				Duration: durPtr(45 * time.Minute),
				Reason:   "debug",
			},
			catalog:   ap,
			wantDur:  45 * time.Minute,
			wantProv: "kubernetes",
		},
		{
			name: "uses default duration when omitted",
			spec: v1alpha1.AccessRequestSpec{
				Grant:  "secrets-reader",
				Target: "app",
				Reason: "debug",
			},
			catalog:   ap,
			wantDur:  30 * time.Minute,
			wantProv: "kubernetes",
		},
		{
			name: "omitted target policy defaults to mode None",
			spec: v1alpha1.AccessRequestSpec{
				Grant:    "cluster-admin",
				Duration: durPtr(time.Hour),
				Reason:   "inspect node",
			},
			catalog:   ap,
			wantDur:  time.Hour,
			wantProv: "kubernetes",
		},
		{
			name: "mode None rejects non-empty target",
			spec: v1alpha1.AccessRequestSpec{
				Grant:  "cluster-admin",
				Target: "app",
				Reason: "unexpected target",
			},
			catalog:  ap,
			wantErr: true,
		},
		{
			name: "mode Required rejects empty target",
			spec: v1alpha1.AccessRequestSpec{
				Grant:  "secrets-reader",
				Reason: "missing target",
			},
			catalog:  ap,
			wantErr: true,
		},
		{
			name: "mode Optional accepts empty target",
			spec: v1alpha1.AccessRequestSpec{
				Grant:  "scoped-allowlist",
				Reason: "no target",
			},
			catalog:   ap,
			wantDur:  15 * time.Minute,
			wantProv: "custom",
		},
		{
			name: "mode Optional accepts allowed target",
			spec: v1alpha1.AccessRequestSpec{
				Grant:  "scoped-allowlist",
				Target: "staging",
				Reason: "allowed target",
			},
			catalog:   ap,
			wantDur:  15 * time.Minute,
			wantProv: "custom",
		},
		{
			name: "target not in allowed list rejected",
			spec: v1alpha1.AccessRequestSpec{
				Grant:  "scoped-allowlist",
				Target: "dev",
				Reason: "not allowed",
			},
			catalog:  ap,
			wantErr: true,
		},
		{
			name: "forbidden takes precedence over allowed",
			spec: v1alpha1.AccessRequestSpec{
				Grant:  "scoped-allowlist",
				Target: "prod",
				Reason: "forbidden",
			},
			catalog:  ap,
			wantErr: true,
		},
		{
			name: "forbidden target rejected",
			spec: v1alpha1.AccessRequestSpec{
				Grant:  "secrets-reader",
				Target: "kube-system",
				Reason: "forbidden",
			},
			catalog:  ap,
			wantErr: true,
		},
		{
			name: "unknown grant rejected",
			spec: v1alpha1.AccessRequestSpec{
				Grant:  "unknown",
				Target: "app",
				Reason: "nope",
			},
			catalog:  ap,
			wantErr: true,
		},
		{
			name: "duration over maxDuration rejected",
			spec: v1alpha1.AccessRequestSpec{
				Grant:    "secrets-reader",
				Target:   "app",
				Duration: durPtr(2*time.Hour + time.Second),
				Reason:   "too long",
			},
			catalog:  ap,
			wantErr: true,
		},
		{
			name: "zero duration rejected",
			spec: v1alpha1.AccessRequestSpec{
				Grant:    "secrets-reader",
				Target:   "app",
				Duration: durPtr(0),
				Reason:   "zero",
			},
			catalog:  ap,
			wantErr: true,
		},
		{
			name: "missing catalog subject rejected",
			spec: v1alpha1.AccessRequestSpec{
				Grant:  "secrets-reader",
				Target: "app",
				Reason: "missing subject",
			},
			catalog:  apMissingSubject,
			wantErr: true,
		},
		{
			name: "nil access catalog rejected",
			spec: v1alpha1.AccessRequestSpec{
				Grant:  "secrets-reader",
				Target: "app",
				Reason: "nil",
			},
			catalog:  nil,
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
			if got.Subject != tc.catalog.Spec.Subject {
				t.Errorf("Subject = %+v, want %+v", got.Subject, tc.catalog.Spec.Subject)
			}
		})
	}
}

func TestSubjectUsername(t *testing.T) {
	if got := SubjectUsername("jita", "jita-requester"); got != "system:serviceaccount:jita:jita-requester" {
		t.Fatalf("SubjectUsername = %q, want system:serviceaccount:jita:jita-requester", got)
	}
}
