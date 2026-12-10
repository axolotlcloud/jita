package catalog

import (
	"testing"

	"github.com/axolotlcloud/jita/api/v1alpha1"
)

const testIssuer = "https://login.example.com"

func approverCatalog() *v1alpha1.AccessCatalog {
	ac := testAccessCatalog()
	ac.Spec.Approvers = []v1alpha1.Approver{
		{Kubernetes: &v1alpha1.KubernetesApprover{Username: "alice"}},
		{Kubernetes: &v1alpha1.KubernetesApprover{Group: "platform-admins"}},
		{Kubernetes: &v1alpha1.KubernetesApprover{Group: "system:serviceaccounts"}},
		{Kubernetes: &v1alpha1.KubernetesApprover{Username: "system:serviceaccount:ops:approver-bot"}},
		{OIDC: &v1alpha1.OIDCApprover{Issuer: testIssuer, Subject: "sub-bob"}},
		{OIDC: &v1alpha1.OIDCApprover{Issuer: testIssuer, Email: "Carol@Example.com"}},
		{OIDC: &v1alpha1.OIDCApprover{Issuer: testIssuer, Group: "approvers"}},
		{OIDC: &v1alpha1.OIDCApprover{Issuer: "https://other.example.com", Subject: "sub-dave"}},
	}
	return ac
}

func TestMatchOIDCApprover(t *testing.T) {
	ac := approverCatalog()
	cases := []struct {
		name      string
		id        OIDCIdentity
		ok        bool
		wantEmail string
		wantGroup string
	}{
		{name: "subject", id: OIDCIdentity{Issuer: testIssuer, Subject: "sub-bob"}, ok: true},
		{name: "subject from another issuer", id: OIDCIdentity{Issuer: testIssuer, Subject: "sub-dave"}},
		{name: "verified email ignores ASCII case", id: OIDCIdentity{Issuer: testIssuer, Subject: "x", Email: "carol@example.COM", EmailVerified: true}, ok: true, wantEmail: "carol@example.com"},
		{name: "unverified email", id: OIDCIdentity{Issuer: testIssuer, Subject: "x", Email: "carol@example.com"}},
		{name: "group", id: OIDCIdentity{Issuer: testIssuer, Subject: "x", Groups: []string{"dev", "approvers"}}, ok: true, wantGroup: "approvers"},
		{name: "group is case-sensitive", id: OIDCIdentity{Issuer: testIssuer, Subject: "x", Groups: []string{"Approvers"}}},
		{name: "email preferred over group", id: OIDCIdentity{Issuer: testIssuer, Subject: "x", Email: "carol@example.com", EmailVerified: true, Groups: []string{"approvers"}}, ok: true, wantEmail: "carol@example.com"},
		{name: "wrong issuer", id: OIDCIdentity{Issuer: "https://evil.example.com", Subject: "sub-bob", Groups: []string{"approvers"}}},
		{name: "empty subject", id: OIDCIdentity{Issuer: testIssuer, Groups: []string{"approvers"}}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			m, ok := MatchOIDCApprover(ac, tc.id)
			if ok != tc.ok {
				t.Fatalf("ok = %v, want %v", ok, tc.ok)
			}
			if m.Email != tc.wantEmail || m.Group != tc.wantGroup {
				t.Fatalf("match = %+v, want email %q group %q", m, tc.wantEmail, tc.wantGroup)
			}
		})
	}
}

func TestIsApprover(t *testing.T) {
	ac := approverCatalog()
	cases := []struct {
		name       string
		approvedBy string
		details    *v1alpha1.ApproverDetails
		want       bool
	}{
		{name: "kubernetes username", approvedBy: "alice", want: true},
		{name: "unlisted username", approvedBy: "mallory"},
		{name: "empty", approvedBy: ""},
		{name: "kubernetes group", approvedBy: "heidi", details: &v1alpha1.ApproverDetails{Group: "platform-admins"}, want: true},
		{name: "unlisted kubernetes group", approvedBy: "heidi", details: &v1alpha1.ApproverDetails{Group: "developers"}},
		{name: "service account listed by username", approvedBy: "system:serviceaccount:ops:approver-bot", want: true},
		{name: "service account through a group", approvedBy: "system:serviceaccount:jita-system:jita-controller", details: &v1alpha1.ApproverDetails{Group: "system:serviceaccounts"}},
		{name: "service account through a named group", approvedBy: "system:serviceaccount:jita-system:jita-controller", details: &v1alpha1.ApproverDetails{Group: "platform-admins"}},
		{name: "oidc subject", approvedBy: "oidc:" + testIssuer + "#sub-bob", want: true},
		{name: "oidc subject with another issuer", approvedBy: "oidc:https://other.example.com#sub-bob"},
		{name: "oidc subject without prefix", approvedBy: testIssuer + "#sub-bob"},
		{name: "oidc email", approvedBy: "oidc:" + testIssuer + "#x", details: &v1alpha1.ApproverDetails{Email: "carol@example.com"}, want: true},
		{name: "oidc email without subject", approvedBy: "oidc:" + testIssuer + "#", details: &v1alpha1.ApproverDetails{Email: "carol@example.com"}},
		{name: "oidc group", approvedBy: "oidc:" + testIssuer + "#x", details: &v1alpha1.ApproverDetails{Group: "approvers"}, want: true},
		{name: "oidc group from another issuer", approvedBy: "oidc:https://other.example.com#x", details: &v1alpha1.ApproverDetails{Group: "approvers"}},
		{name: "oidc unlisted group", approvedBy: "oidc:" + testIssuer + "#x", details: &v1alpha1.ApproverDetails{Group: "dev"}},
		{name: "oidc name alone", approvedBy: "oidc:" + testIssuer + "#x", details: &v1alpha1.ApproverDetails{Name: "approvers"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := IsApprover(ac, tc.approvedBy, tc.details); got != tc.want {
				t.Fatalf("IsApprover(%q) = %v, want %v", tc.approvedBy, got, tc.want)
			}
		})
	}
	if IsApprover(nil, "alice", nil) {
		t.Fatal("IsApprover with a nil catalog must be false")
	}
}

func TestKubernetesEntriesNeverMatchWebIdentities(t *testing.T) {
	ac := &v1alpha1.AccessCatalog{Spec: v1alpha1.AccessCatalogSpec{Approvers: []v1alpha1.Approver{
		{Kubernetes: &v1alpha1.KubernetesApprover{Group: "platform"}},
		{Kubernetes: &v1alpha1.KubernetesApprover{Username: "oidc:https://login.example.com#sub-x"}},
		{Kubernetes: &v1alpha1.KubernetesApprover{Username: "oidc:alice@example.com"}},
	}}}
	if IsApprover(ac, "oidc:https://attacker.example#anyone", &v1alpha1.ApproverDetails{Group: "platform"}) {
		t.Fatal("a web identity from an unlisted issuer matched a Kubernetes group approver")
	}
	if IsApprover(ac, "oidc:https://login.example.com#sub-x", nil) {
		t.Fatal("a web identity matched a Kubernetes username approver")
	}
	if !IsApprover(ac, "oidc:alice@example.com", nil) {
		t.Fatal("a Kubernetes username with an oidc: prefix but no issuer should still match")
	}
}

func TestApproverGroups(t *testing.T) {
	got := ApproverGroups(approverCatalog(), testIssuer)
	if len(got) != 1 || got[0] != "approvers" {
		t.Fatalf("ApproverGroups = %v", got)
	}
}

func TestMatchKubernetesApprover(t *testing.T) {
	ac := approverCatalog()
	cases := []struct {
		name      string
		username  string
		groups    []string
		ok        bool
		wantGroup string
	}{
		{name: "username", username: "alice", groups: []string{"platform-admins"}, ok: true},
		{name: "group", username: "heidi", groups: []string{"system:authenticated", "platform-admins"}, ok: true, wantGroup: "platform-admins"},
		{name: "no match", username: "mallory", groups: []string{"system:authenticated"}},
		{name: "service account by username", username: "system:serviceaccount:ops:approver-bot", ok: true},
		{name: "service account never by group", username: "system:serviceaccount:jita-system:jita-controller", groups: []string{"system:serviceaccounts", "platform-admins"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			k, ok := MatchKubernetesApprover(ac, tc.username, tc.groups)
			if ok != tc.ok || k.Group != tc.wantGroup {
				t.Fatalf("MatchKubernetesApprover = %+v, %v; want group %q, %v", k, ok, tc.wantGroup, tc.ok)
			}
		})
	}
}
