package catalog

import (
	"maps"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	"github.com/axolotlcloud/jita/api/v1alpha1"
)

func TestApprovalHasFreshSignIn(t *testing.T) {
	atTime := testTime.Add(30 * time.Minute)
	maxAge := 10 * time.Minute
	recorded := func(d time.Duration) string {
		return atTime.Add(d).UTC().Format(time.RFC3339)
	}
	approval := func(by string, at time.Time, authTime string) v1alpha1.Approval {
		ap := v1alpha1.Approval{
			By:     by,
			At:     metav1.NewTime(at),
			Claims: map[string]v1alpha1.ClaimRecord{},
		}
		if authTime != "" {
			ap.Claims["auth_time"] = v1alpha1.ClaimRecord{Matched: authTime}
		}
		return ap
	}

	tests := []struct {
		name   string
		ap     v1alpha1.Approval
		maxAge time.Duration
		want   bool
	}{
		{
			name:   "fresh external sign-in",
			ap:     approval("sso:sub-1", atTime, recorded(-5*time.Minute)),
			maxAge: maxAge,
			want:   true,
		},
		{
			name:   "outside standard source accepted with fresh sign-in",
			ap:     approval("other-idp:sub-1", atTime, recorded(-5*time.Minute)),
			maxAge: maxAge,
			want:   true,
		},
		{
			name:   "exact maxAge boundary allowed",
			ap:     approval("sso:sub-1", atTime, recorded(-maxAge)),
			maxAge: maxAge,
			want:   true,
		},
		{
			name:   "stale sign-in rejected",
			ap:     approval("sso:sub-1", atTime, recorded(-maxAge-time.Second)),
			maxAge: maxAge,
			want:   false,
		},
		{
			name:   "future beyond clock skew rejected",
			ap:     approval("sso:sub-1", atTime, recorded(MaxAgeClockSkew+time.Second)),
			maxAge: maxAge,
			want:   false,
		},
		{
			name:   "future within clock skew allowed",
			ap:     approval("sso:sub-1", atTime, recorded(MaxAgeClockSkew/2)),
			maxAge: maxAge,
			want:   true,
		},
		{
			name:   "kubernetes approvals are never fresh external sign-in",
			ap:     approval("kubernetes:alice", atTime, recorded(-time.Minute)),
			maxAge: maxAge,
			want:   false,
		},
		{
			name:   "malformed approver identity rejected",
			ap:     approval("not-a-source", atTime, recorded(-time.Minute)),
			maxAge: maxAge,
			want:   false,
		},
		{
			name:   "missing auth_time rejected",
			ap:     approval("sso:sub-1", atTime, ""),
			maxAge: maxAge,
			want:   false,
		},
		{
			name:   "non-RFC3339 auth_time rejected",
			ap:     approval("sso:sub-1", atTime, "yesterday"),
			maxAge: maxAge,
			want:   false,
		},
		{
			name:   "zero approval time rejected",
			ap:     approval("sso:sub-1", time.Time{}, recorded(-time.Minute)),
			maxAge: maxAge,
			want:   false,
		},
		{
			name:   "zero maxAge rejected",
			ap:     approval("sso:sub-1", atTime, recorded(-time.Minute)),
			maxAge: 0,
			want:   false,
		},
		{
			name:   "maxAge above hard limit rejected",
			ap:     approval("sso:sub-1", atTime, recorded(-time.Minute)),
			maxAge: MaxAgeLimit + time.Second,
			want:   false,
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := ApprovalHasFreshSignIn(tc.ap, tc.maxAge); got != tc.want {
				t.Fatalf("ApprovalHasFreshSignIn() = %v, want %v", got, tc.want)
			}
		})
	}
}

func TestApproverClaimAndNotValueAggregation(t *testing.T) {
	maxAge := metav1.Duration{Duration: 15 * time.Minute}
	ac := &v1alpha1.AccessCatalog{
		Spec: v1alpha1.AccessCatalogSpec{
			Approvers: []v1alpha1.Approver{
				{
					Name:   "sso-a",
					Source: "sso",
					When: []v1alpha1.ClaimCondition{
						{Claim: "groups", Values: []string{"staff", "sec"}, NotValues: []string{"suspended"}},
						{Claim: "email", Values: []string{"a@example.com", "b@example.com"}},
						{Claim: "auth_time", MaxAge: &maxAge},
					},
				},
				{
					Name:   "sso-b",
					Source: "sso",
					When: []v1alpha1.ClaimCondition{
						{Claim: "groups", Values: []string{"staff", "extra"}, NotValues: []string{"contractor", "suspended"}, MaxAge: &maxAge},
						{Claim: "email", NotValues: []string{"blocked@example.com", "b@example.com"}},
					},
				},
				{
					Name:   "other-c",
					Source: "other",
					When: []v1alpha1.ClaimCondition{
						{Claim: "groups", Values: []string{"other-group"}, NotValues: []string{"other-blocked"}},
					},
				},
			},
		},
	}

	tracked := ApproverTrackedClaims(ac, "sso")
	wantTracked := map[string]TrackedClaim{
		"groups":    {Values: []string{"staff", "sec", "suspended", "extra", "contractor"}, MaxAge: true},
		"email":     {Values: []string{"a@example.com", "b@example.com", "blocked@example.com"}},
		"auth_time": {MaxAge: true},
	}
	if !reflect.DeepEqual(tracked, wantTracked) {
		t.Fatalf("ApproverTrackedClaims() = %#v, want %#v", tracked, wantTracked)
	}

	claimValues := ApproverClaimValues(ac, "sso")
	wantClaimValues := map[string][]string{}
	for claim, tc := range wantTracked {
		wantClaimValues[claim] = tc.Values
	}
	if !maps.EqualFunc(claimValues, wantClaimValues, slices.Equal) {
		t.Fatalf("ApproverClaimValues() = %#v, want %#v", claimValues, wantClaimValues)
	}

	gotNotValues := ApproverNotValues(ac, "sso")
	wantNotValues := map[string][]string{
		"groups": {"suspended", "contractor"},
		"email":  {"blocked@example.com", "b@example.com"},
	}
	if !maps.EqualFunc(gotNotValues, wantNotValues, slices.Equal) {
		t.Fatalf("ApproverNotValues() = %#v, want %#v", gotNotValues, wantNotValues)
	}

	for _, tc := range []struct {
		name string
		ac   *v1alpha1.AccessCatalog
		src  string
	}{
		{"nil catalog", nil, "sso"},
		{"empty source", ac, ""},
		{"unknown source", ac, "missing"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := ApproverClaimValues(tc.ac, tc.src); got != nil {
				t.Errorf("ApproverClaimValues() = %#v, want nil", got)
			}
			if tc.ac == nil || tc.src == "" {
				if got := ApproverNotValues(tc.ac, tc.src); got != nil {
					t.Errorf("ApproverNotValues() = %#v, want nil", got)
				}
			}
		})
	}
	if got := ApproverNotValues(ac, "missing"); got == nil || len(got) != 0 {
		t.Errorf("ApproverNotValues(unknown source) = %#v, want empty non-nil map", got)
	}
}

func TestEffectiveTargetModeResolutionOrder(t *testing.T) {
	grant := func(target v1alpha1.TargetMode) v1alpha1.CatalogGrant {
		return v1alpha1.CatalogGrant{Name: "g", Provider: "p", Target: target}
	}
	provider := func(modes ...v1alpha1.TargetMode) *v1alpha1.AccessProvider {
		return &v1alpha1.AccessProvider{Spec: v1alpha1.AccessProviderSpec{
			Target: v1alpha1.AccessProviderTarget{Modes: modes},
		}}
	}
	catalogWithProvider := func(modes ...v1alpha1.TargetMode) *v1alpha1.AccessCatalog {
		return &v1alpha1.AccessCatalog{Status: v1alpha1.AccessCatalogStatus{
			Providers: map[string]v1alpha1.AccessProviderBinding{
				"p": {TargetModes: modes},
			},
		}}
	}

	tests := []struct {
		name       string
		grant      v1alpha1.CatalogGrant
		ap         *v1alpha1.AccessProvider
		ac         *v1alpha1.AccessCatalog
		wantMode   v1alpha1.TargetMode
		wantAccept bool
	}{
		{
			name:       "live provider supplies single target mode",
			grant:      grant(""),
			ap:         provider(v1alpha1.TargetRequired),
			wantMode:   v1alpha1.TargetRequired,
			wantAccept: true,
		},
		{
			name:       "multi-mode provider requires explicit target",
			grant:      grant(""),
			ap:         provider(v1alpha1.TargetRequired, v1alpha1.TargetNone),
			wantAccept: false,
		},
		{
			name:       "explicit target accepted by live provider",
			grant:      grant(v1alpha1.TargetNone),
			ap:         provider(v1alpha1.TargetRequired, v1alpha1.TargetNone),
			wantMode:   v1alpha1.TargetNone,
			wantAccept: true,
		},
		{
			name:       "explicit target rejected by live provider",
			grant:      grant(v1alpha1.TargetNone),
			ap:         provider(v1alpha1.TargetRequired),
			wantAccept: false,
		},
		{
			name:       "live provider takes precedence over catalog status",
			grant:      grant(""),
			ap:         provider(v1alpha1.TargetRequired),
			ac:         catalogWithProvider(v1alpha1.TargetNone),
			wantMode:   v1alpha1.TargetRequired,
			wantAccept: true,
		},
		{
			name:       "catalog status binding supplies mode when provider unavailable",
			grant:      grant(""),
			ac:         catalogWithProvider(v1alpha1.TargetNone),
			wantMode:   v1alpha1.TargetNone,
			wantAccept: true,
		},
		{
			name:       "catalog status binding rejects missing explicit target for multi-mode provider",
			grant:      grant(""),
			ac:         catalogWithProvider(v1alpha1.TargetRequired, v1alpha1.TargetNone),
			wantAccept: false,
		},
		{
			name:       "catalog without provider binding falls back to grant target",
			grant:      grant(v1alpha1.TargetRequired),
			ac:         &v1alpha1.AccessCatalog{},
			wantMode:   v1alpha1.TargetRequired,
			wantAccept: true,
		},
		{
			name:       "no provider or catalog falls back to grant target",
			grant:      grant(v1alpha1.TargetNone),
			wantMode:   v1alpha1.TargetNone,
			wantAccept: true,
		},
		{
			name:       "fallback rejects omitted target",
			grant:      grant(""),
			wantAccept: false,
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			mode, ok := EffectiveTargetMode(tc.grant, tc.ap, tc.ac)
			if ok != tc.wantAccept || (ok && mode != tc.wantMode) {
				t.Fatalf("EffectiveTargetMode() = (%q, %v), want (%q, %v)", mode, ok, tc.wantMode, tc.wantAccept)
			}
		})
	}
}

func TestEntryNamesApprovedByAndLowerASCII(t *testing.T) {
	validLong := "a" + strings.Repeat("a", 38) + "b"
	for _, tc := range []struct {
		name string
		ok   bool
	}{
		{"a", true},
		{"approver-1", true},
		{"1abc", true},
		{"", false},
		{"-leading", false},
		{"trailing-", false},
		{"UpperCase", false},
		{"with.dot", false},
		{"with_underscore", false},
		{validLong, true},
		{validLong + "a", false},
	} {
		if got := ValidEntryName(tc.name); got != tc.ok {
			t.Errorf("ValidEntryName(%q) = %v, want %v", tc.name, got, tc.ok)
		}
	}

	encoded := ApprovedBy("sso", "sub:with:colons")
	if encoded != "sso:sub:with:colons" {
		t.Fatalf("ApprovedBy() = %q", encoded)
	}
	source, identity, ok := ParseApprovedBy(encoded)
	if !ok || source != "sso" || identity != "sub:with:colons" {
		t.Fatalf("ParseApprovedBy(%q) = (%q, %q, %v)", encoded, source, identity, ok)
	}

	for in, want := range map[string]string{
		"":              "",
		"ABC-123":       "abc-123",
		"MixedCase":     "mixedcase",
		"ÄÖÜ-ß-İ":       "ÄÖÜ-ß-İ",
		"UPPER-ü-END":   "upper-ü-end",
		"already lower": "already lower",
	} {
		if got := LowerASCII(in); got != want {
			t.Errorf("LowerASCII(%q) = %q, want %q", in, got, want)
		}
	}

	if _, ok := FindApprover(nil, "x"); ok {
		t.Fatal("FindApprover(nil) found an approver")
	}
	if _, ok := FindApprover(&v1alpha1.AccessCatalog{}, ""); ok {
		t.Fatal("FindApprover with empty name found an approver")
	}
}
