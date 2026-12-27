package catalog

import (
	"strings"
	"testing"
	"time"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	"github.com/axolotlcloud/jita/api/v1alpha1"
)

func autoGrant(subjects ...string) v1alpha1.CatalogGrant {
	return v1alpha1.CatalogGrant{
		Name:            "talos-cluster-reader",
		Provider:        "talos",
		DefaultDuration: metav1.Duration{Duration: 15 * time.Minute},
		MaxDuration:     metav1.Duration{Duration: time.Hour},
		AutoApprove: &v1alpha1.AutoApprovePolicy{
			MaxDuration: metav1.Duration{Duration: 30 * time.Minute},
			Subjects:    subjects,
		},
	}
}

func autoSpec(subject string, d *time.Duration) v1alpha1.AccessRequestSpec {
	spec := v1alpha1.AccessRequestSpec{Grant: "talos-cluster-reader", Subject: v1alpha1.SubjectDetails{Entry: subject}}
	if d != nil {
		spec.Duration = &metav1.Duration{Duration: *d}
	}
	return spec
}

func TestCheckAutoApproveLimits(t *testing.T) {
	d := func(x time.Duration) *time.Duration { return &x }
	for _, tc := range []struct {
		name    string
		grant   v1alpha1.CatalogGrant
		spec    v1alpha1.AccessRequestSpec
		wantErr string
	}{
		{name: "default duration, any subject", grant: autoGrant(), spec: autoSpec("devbox", nil)},
		{name: "explicit duration at the cap", grant: autoGrant("devbox"), spec: autoSpec("devbox", d(30*time.Minute))},
		{name: "duration over the cap", grant: autoGrant(), spec: autoSpec("devbox", d(31*time.Minute)), wantErr: "exceeds"},
		{name: "default duration over the cap", grant: func() v1alpha1.CatalogGrant {
			g := autoGrant()
			g.DefaultDuration.Duration = 45 * time.Minute
			return g
		}(), spec: autoSpec("devbox", nil), wantErr: "exceeds"},
		{name: "unlisted subject", grant: autoGrant("devbox"), spec: autoSpec("ci", nil), wantErr: "not listed"},
		{name: "no opt-in", grant: func() v1alpha1.CatalogGrant { g := autoGrant(); g.AutoApprove = nil; return g }(), spec: autoSpec("devbox", nil), wantErr: "does not opt in"},
		{name: "other grant", grant: autoGrant(), spec: func() v1alpha1.AccessRequestSpec { s := autoSpec("devbox", nil); s.Grant = "other"; return s }(), wantErr: "not"},
		{name: "opt-in over the hard cap", grant: func() v1alpha1.CatalogGrant {
			g := autoGrant()
			g.AutoApprove.MaxDuration.Duration = 2 * time.Hour
			g.MaxDuration.Duration = 3 * time.Hour
			return g
		}(), spec: autoSpec("devbox", nil), wantErr: "invalid autoApprove.maxDuration"},
		{name: "opt-in over the grant's maxDuration", grant: func() v1alpha1.CatalogGrant {
			g := autoGrant()
			g.MaxDuration.Duration = 20 * time.Minute
			return g
		}(), spec: autoSpec("devbox", nil), wantErr: "invalid autoApprove.maxDuration"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := CheckAutoApproveLimits(tc.grant, tc.spec)
			if tc.wantErr == "" {
				if err != nil {
					t.Fatalf("CheckAutoApproveLimits = %v, want nil", err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("CheckAutoApproveLimits = %v, want error containing %q", err, tc.wantErr)
			}
		})
	}
}

func TestAutoApproveAccepted(t *testing.T) {
	ac := &v1alpha1.AccessCatalog{ObjectMeta: metav1.ObjectMeta{UID: "cat", Generation: 4}}
	grant := autoGrant()
	ap := func(uid string, gen int64, status metav1.ConditionStatus) *v1alpha1.AccessProvider {
		return &v1alpha1.AccessProvider{Status: v1alpha1.AccessProviderStatus{Grants: []v1alpha1.GrantValidationStatus{{
			Name:               grant.Name,
			ObservedCatalogUID: uid,
			Conditions: []metav1.Condition{
				{Type: v1alpha1.ConditionAccepted, Status: metav1.ConditionTrue, ObservedGeneration: gen},
				{Type: v1alpha1.ConditionAutoApprove, Status: status, ObservedGeneration: gen, Message: "refused for a reason"},
			},
		}}}}
	}
	if ok, msg := AutoApproveAccepted(ap("cat", 4, metav1.ConditionTrue), grant, ac); !ok {
		t.Fatalf("current True condition not accepted: %s", msg)
	}
	refused := ap("cat", 4, metav1.ConditionFalse)
	refused.Status.Grants[0].Conditions[1].Message = "persisted secret-canary"
	if ok, msg := AutoApproveAccepted(refused, grant, ac); ok || msg != `access provider "talos" refused autoApprove for grant "talos-cluster-reader"` {
		t.Fatalf("False condition = %v %q", ok, msg)
	}
	if ok, _ := AutoApproveAccepted(ap("cat", 3, metav1.ConditionTrue), grant, ac); ok {
		t.Fatal("stale generation accepted")
	}
	if ok, _ := AutoApproveAccepted(ap("other", 4, metav1.ConditionTrue), grant, ac); ok {
		t.Fatal("other catalog UID accepted")
	}
	noCond := ap("cat", 4, metav1.ConditionTrue)
	noCond.Status.Grants[0].Conditions = noCond.Status.Grants[0].Conditions[:1]
	if ok, _ := AutoApproveAccepted(noCond, grant, ac); ok {
		t.Fatal("missing AutoApprove condition accepted")
	}
	if ok, _ := AutoApproveAccepted(nil, grant, ac); ok {
		t.Fatal("nil AccessProvider accepted")
	}
}

func TestAutoApprovalClaimsMatch(t *testing.T) {
	spec := autoSpec("devbox", nil)
	good := v1alpha1.Approval{By: v1alpha1.AutoApproveBy, Claims: map[string]v1alpha1.ClaimRecord{
		AutoApproveClaimGrant:   {Matched: spec.Grant},
		AutoApproveClaimSubject: {Matched: "devbox"},
	}}
	if !IsAutoApproval(good) || !AutoApprovalClaimsMatch(good, spec) {
		t.Fatal("matching automatic approval rejected")
	}
	other := autoSpec("ci", nil)
	if AutoApprovalClaimsMatch(good, other) {
		t.Fatal("automatic approval for another subject accepted")
	}
	extra := *good.DeepCopy()
	extra.Claims["username"] = v1alpha1.ClaimRecord{Matched: "alice"}
	if AutoApprovalClaimsMatch(extra, spec) {
		t.Fatal("automatic approval with extra claims accepted")
	}
	if IsAutoApproval(v1alpha1.Approval{By: "kubernetes:alice"}) {
		t.Fatal("human approval classified as automatic")
	}
}
