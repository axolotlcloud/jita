package policy

import (
	"regexp"
	"testing"
	"time"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"

	"github.com/axolotlcloud/jita/api/v1alpha1"
)

func testCatalog() *v1alpha1.Catalog {
	return &v1alpha1.Catalog{
		ObjectMeta: metav1.ObjectMeta{Name: v1alpha1.CatalogName},
		Spec: v1alpha1.CatalogSpec{
			Subject: v1alpha1.CatalogSubject{
				Name:      "jita-requester",
				Namespace: "jita",
			},
			ForbiddenNamespaces: []string{"jita", "kyverno", "kube-system", "extra-forbidden"},
			Roles: []v1alpha1.CatalogRole{
				{
					Name:            "secrets-reader",
					ClusterRole:     "jita-secrets-reader",
					Scope:           v1alpha1.ScopeNamespace,
					DefaultDuration: metav1.Duration{Duration: 30 * time.Minute},
					MaxDuration:     metav1.Duration{Duration: 2 * time.Hour},
				},
				{
					Name:            "cluster-admin",
					ClusterRole:     "cluster-admin",
					Scope:           v1alpha1.ScopeCluster,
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
	cat := testCatalog()
	catWithoutHardcoded := testCatalog()
	catWithoutHardcoded.Spec.ForbiddenNamespaces = nil
	catMissingSubject := testCatalog()
	catMissingSubject.Spec.Subject = v1alpha1.CatalogSubject{}

	tests := []struct {
		name        string
		spec        v1alpha1.AccessRequestSpec
		catalog     *v1alpha1.Catalog
		wantErr     bool
		wantDur     time.Duration
		wantCluster string
	}{
		{
			name: "valid namespace role with explicit duration",
			spec: v1alpha1.AccessRequestSpec{
				Role:      "secrets-reader",
				Namespace: "app",
				Duration:  durPtr(45 * time.Minute),
				Reason:    "debug",
			},
			catalog:     cat,
			wantDur:     45 * time.Minute,
			wantCluster: "jita-secrets-reader",
		},
		{
			name: "valid namespace role uses default duration when omitted",
			spec: v1alpha1.AccessRequestSpec{
				Role:      "secrets-reader",
				Namespace: "app",
				Reason:    "debug",
			},
			catalog:     cat,
			wantDur:     30 * time.Minute,
			wantCluster: "jita-secrets-reader",
		},
		{
			name: "valid cluster role without namespace",
			spec: v1alpha1.AccessRequestSpec{
				Role:     "cluster-admin",
				Duration: durPtr(time.Hour),
				Reason:   "inspect node",
			},
			catalog:     cat,
			wantDur:     time.Hour,
			wantCluster: "cluster-admin",
		},
		{
			name: "unknown role rejected",
			spec: v1alpha1.AccessRequestSpec{
				Role:      "super-admin",
				Namespace: "app",
				Duration:  durPtr(15 * time.Minute),
				Reason:    "nope",
			},
			catalog: cat,
			wantErr: true,
		},
		{
			name: "duration over maxDuration rejected",
			spec: v1alpha1.AccessRequestSpec{
				Role:      "secrets-reader",
				Namespace: "app",
				Duration:  durPtr(2*time.Hour + time.Second),
				Reason:    "too long",
			},
			catalog: cat,
			wantErr: true,
		},
		{
			name: "zero duration rejected",
			spec: v1alpha1.AccessRequestSpec{
				Role:      "secrets-reader",
				Namespace: "app",
				Duration:  durPtr(0),
				Reason:    "zero",
			},
			catalog: cat,
			wantErr: true,
		},
		{
			name: "negative duration rejected",
			spec: v1alpha1.AccessRequestSpec{
				Role:      "secrets-reader",
				Namespace: "app",
				Duration:  durPtr(-5 * time.Minute),
				Reason:    "neg",
			},
			catalog: cat,
			wantErr: true,
		},
		{
			name: "namespace-scoped role without namespace rejected",
			spec: v1alpha1.AccessRequestSpec{
				Role:   "secrets-reader",
				Reason: "missing ns",
			},
			catalog: cat,
			wantErr: true,
		},
		{
			name: "cluster-scoped role with namespace rejected",
			spec: v1alpha1.AccessRequestSpec{
				Role:      "cluster-admin",
				Namespace: "app",
				Reason:    "unexpected ns",
			},
			catalog: cat,
			wantErr: true,
		},
		{
			name: "catalog forbidden namespace rejected",
			spec: v1alpha1.AccessRequestSpec{
				Role:      "secrets-reader",
				Namespace: "extra-forbidden",
				Reason:    "forbidden",
			},
			catalog: cat,
			wantErr: true,
		},
		{
			name: "hardcoded forbidden jita rejected even if omitted from catalog",
			spec: v1alpha1.AccessRequestSpec{
				Role:      "secrets-reader",
				Namespace: "jita",
				Reason:    "forbidden",
			},
			catalog: catWithoutHardcoded,
			wantErr: true,
		},
		{
			name: "hardcoded forbidden kyverno rejected even if omitted from catalog",
			spec: v1alpha1.AccessRequestSpec{
				Role:      "secrets-reader",
				Namespace: "kyverno",
				Reason:    "forbidden",
			},
			catalog: catWithoutHardcoded,
			wantErr: true,
		},
		{
			name: "hardcoded forbidden kube-system rejected even if omitted from catalog",
			spec: v1alpha1.AccessRequestSpec{
				Role:      "secrets-reader",
				Namespace: "kube-system",
				Reason:    "forbidden",
			},
			catalog: catWithoutHardcoded,
			wantErr: true,
		},
		{
			name: "missing catalog subject rejected",
			spec: v1alpha1.AccessRequestSpec{
				Role:      "secrets-reader",
				Namespace: "app",
				Reason:    "missing subject",
			},
			catalog: catMissingSubject,
			wantErr: true,
		},
		{
			name: "nil catalog rejected",
			spec: v1alpha1.AccessRequestSpec{
				Role:      "secrets-reader",
				Namespace: "app",
				Reason:    "nil cat",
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
			if got.Role.ClusterRole != tc.wantCluster {
				t.Errorf("ClusterRole = %q, want %q", got.Role.ClusterRole, tc.wantCluster)
			}
			if got.Subject != tc.catalog.Spec.Subject {
				t.Errorf("Subject = %+v, want %+v", got.Subject, tc.catalog.Spec.Subject)
			}
		})
	}
}

func TestBindingName(t *testing.T) {
	dnsLabel := regexp.MustCompile(`^[a-z0-9]([-a-z0-9]*[a-z0-9])?$`)

	name1 := BindingName("secrets-reader", types.UID("550e8400-e29b-41d4-a716-446655440000"))
	name2 := BindingName("secrets-reader", types.UID("550e8400-e29b-41d4-a716-446655440000"))
	name3 := BindingName("secrets-reader", types.UID("660e8400-e29b-41d4-a716-446655440000"))

	if name1 != name2 {
		t.Fatalf("BindingName is not deterministic: %q != %q", name1, name2)
	}
	if name1 == name3 {
		t.Fatalf("distinct UIDs produced the same BindingName: %q", name1)
	}
	if !dnsLabel.MatchString(name1) {
		t.Errorf("BindingName %q is not a valid DNS label", name1)
	}

	longRole := "a234567890123456789012345678901234567890" // CRD maxLength=40
	longName := BindingName(longRole, types.UID("uid-123"))
	if len(longName) > 63 {
		t.Errorf("BindingName length %d exceeds 63: %q", len(longName), longName)
	}
	if !dnsLabel.MatchString(longName) {
		t.Errorf("BindingName %q is not a valid DNS label", longName)
	}
}

func TestFormatTTL(t *testing.T) {
	labelVal := regexp.MustCompile(`^[A-Za-z0-9]([-A-Za-z0-9_.]*[A-Za-z0-9])?$`)

	cases := []struct {
		in   time.Duration
		want string
	}{
		{200 * time.Millisecond, "1s"},
		{time.Second, "1s"},
		{45*time.Second + 900*time.Millisecond, "45s"},
		{30 * time.Minute, "30m"},
		{29*time.Minute + 59*time.Second + 800*time.Millisecond, "29m59s"},
		{2 * time.Hour, "2h"},
		{time.Hour + 15*time.Minute, "1h15m"},
		{time.Hour + 5*time.Second, "1h0m5s"},
	}

	for _, tc := range cases {
		got := FormatTTL(tc.in)
		if got != tc.want {
			t.Errorf("FormatTTL(%s) = %q, want %q", tc.in, got, tc.want)
		}
		if !labelVal.MatchString(got) {
			t.Errorf("FormatTTL(%s) = %q is not a valid label value", tc.in, got)
		}
		parsed, err := time.ParseDuration(got)
		if err != nil {
			t.Errorf("time.ParseDuration(%q) failed: %v", got, err)
		}
		expectedDur := tc.in.Truncate(time.Second)
		if tc.in < time.Second {
			expectedDur = time.Second
		}
		if parsed != expectedDur {
			t.Errorf("parsed FormatTTL(%s) = %s, want %s", tc.in, parsed, expectedDur)
		}
	}
}

func TestSubjectUsername(t *testing.T) {
	if got := SubjectUsername("jita", "jita-requester"); got != "system:serviceaccount:jita:jita-requester" {
		t.Fatalf("SubjectUsername = %q, want system:serviceaccount:jita:jita-requester", got)
	}
}
