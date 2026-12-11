package controller

import (
	"context"
	"fmt"
	"path/filepath"
	"strings"
	"testing"
	"time"

	admissionv1 "k8s.io/api/admissionregistration/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/rest"
	"sigs.k8s.io/controller-runtime/pkg/client"

	"github.com/axolotlcloud/jita/api/v1alpha1"
)

// pad256 returns a unique 256-character string with the given prefix.
func pad256(prefix string) string {
	if len(prefix) >= 256 {
		return prefix[:256]
	}
	return prefix + strings.Repeat("x", 256-len(prefix))
}

// TestWorstCaseCELCostWithinLimits saturates AccessCatalog and ClaimRecord to
// their exact CRD maximum bounds and arranges every comparison to hit the
// worst-case path, verifying that neither CRD validation nor the
// ValidatingAdmissionPolicy exceeds Kubernetes' 1M per-expression CEL runtime
// cost limit.
func TestWorstCaseCELCostWithinLimits(t *testing.T) {
	cfg, adminClient, scheme := startTestEnv(t)
	ctx := context.Background()

	const (
		maxGrants    = 32
		maxApprovers = 32
		maxWhen      = 4
		maxValues    = 8
		maxNotValues = 8
		maxMatched   = 4
	)

	grants := make([]v1alpha1.CatalogGrant, maxGrants)
	grantNames := make([]string, maxGrants)
	for i := range maxGrants {
		name := fmt.Sprintf("g-%02d", i)
		grantNames[i] = name
		grants[i] = v1alpha1.CatalogGrant{
			Name:            name,
			Provider:        "kubernetes",
			DefaultDuration: metav1.Duration{Duration: 15 * time.Minute},
			MaxDuration:     metav1.Duration{Duration: time.Hour},
			Target:          v1alpha1.TargetRequired,
		}
	}

	claimNames := []string{"groups", "extra.k1", "extra.k2", "extra.k3"}

	// Build max-size recorded claims: 4 claims x (4 matched + 8 absent) x 256 chars.
	recordedClaims := make(map[string]v1alpha1.ClaimRecord, maxWhen)
	userGroups := []string{"system:masters"}
	userExtra := map[string][]string{}
	for ci, cn := range claimNames {
		matchedVals := make([]string, maxMatched)
		for mi := range maxMatched {
			matchedVals[mi] = pad256(fmt.Sprintf("m-%d-%d-", ci, mi))
		}
		absentVals := make([]string, maxNotValues)
		for ai := range maxNotValues {
			absentVals[ai] = pad256(fmt.Sprintf("a-%d-%d-", ci, ai))
		}
		recordedClaims[cn] = v1alpha1.ClaimRecord{
			Matched: matchedVals,
			Absent:  absentVals,
		}
		if cn == "groups" {
			userGroups = append(userGroups, matchedVals...)
		} else {
			userExtra[strings.TrimPrefix(cn, "extra.")] = matchedVals
		}
	}

	buildApprovers := func(source string, lastMatches bool) []v1alpha1.Approver {
		out := make([]v1alpha1.Approver, maxApprovers)
		for ai := range maxApprovers {
			when := make([]v1alpha1.ClaimCondition, maxWhen)
			for ci, cn := range claimNames {
				vals := make([]string, maxValues)
				for vi := range maxValues - 1 {
					vals[vi] = pad256(fmt.Sprintf("nomatch-%d-%d-%d-", ai, ci, vi))
				}
				// Put the single matching value last so every scan reaches the end.
				vals[maxValues-1] = recordedClaims[cn].Matched[maxMatched-1]

				notVals := make([]string, maxNotValues)
				for ni := range maxNotValues {
					// Reverse order relative to recorded absent slice.
					notVals[ni] = recordedClaims[cn].Absent[maxNotValues-1-ni]
				}
				// Make entries 0..30 (and 31 when !lastMatches) fail on the very
				// last notValue of the very last condition.
				if ci == maxWhen-1 && (ai < maxApprovers-1 || !lastMatches) {
					notVals[maxNotValues-1] = pad256(fmt.Sprintf("unproven-%d-", ai))
				}
				when[ci] = v1alpha1.ClaimCondition{
					Claim:     cn,
					Values:    vals,
					NotValues: notVals,
				}
			}
			out[ai] = v1alpha1.Approver{
				Source: source,
				When:   when,
				Grants: grantNames,
			}
		}
		return out
	}

	ac := &v1alpha1.AccessCatalog{
		ObjectMeta: metav1.ObjectMeta{Name: v1alpha1.DefaultAccessCatalogName},
		Spec: v1alpha1.AccessCatalogSpec{
			Subjects:  []v1alpha1.ServiceAccountReference{testRequester},
			Approvers: buildApprovers(testSource, true),
			Grants:    grants,
		},
	}
	if err := adminClient.Create(ctx, ac); err != nil {
		t.Fatalf("create max-bounds AccessCatalog: %v", err)
	}

	var vap admissionv1.ValidatingAdmissionPolicy
	var vapBinding admissionv1.ValidatingAdmissionPolicyBinding
	applyManifestYAML(t, ctx, adminClient, filepath.Join("..", "..", "config", "policy", "validatingadmissionpolicy.yaml"), &vap, &vapBinding)
	waitForVAPActive(t, ctx, adminClient)

	requesterClient := impersonatedClient(t, cfg, scheme, testRequesterUsername, "system:masters")
	controllerClient := impersonatedClient(t, cfg, scheme, testControllerUsername, "system:masters")
	webClient := impersonatedClient(t, cfg, scheme, webUsername, "system:masters")

	k8sCfg := rest.CopyConfig(cfg)
	k8sCfg.Impersonate = rest.ImpersonationConfig{
		UserName: "worst-case-user",
		Groups:   userGroups,
		Extra:    userExtra,
	}
	k8sClient, err := client.New(k8sCfg, client.Options{Scheme: scheme})
	if err != nil {
		t.Fatalf("create k8s client: %v", err)
	}

	newPending := func(t *testing.T) *v1alpha1.AccessRequest {
		t.Helper()
		ar := &v1alpha1.AccessRequest{
			ObjectMeta: metav1.ObjectMeta{GenerateName: "maxbounds-", Namespace: "jita"},
			Spec: v1alpha1.AccessRequestSpec{
				Requester: testRequester,
				Grant:     grantNames[maxGrants-1],
				Target:    "app",
				Duration:  dur(15 * time.Minute),
				Reason:    "worst-case cost check",
			},
		}
		if err := requesterClient.Create(ctx, ar); err != nil {
			t.Fatalf("create request: %v", err)
		}
		ar.Status.Phase = v1alpha1.PhasePending
		if err := controllerClient.Status().Update(ctx, ar); err != nil {
			t.Fatalf("set Pending: %v", err)
		}
		return ar
	}

	// 1. External source worst-case match (32nd approver matches on last check).
	t.Run("external source approval at maximum bounds", func(t *testing.T) {
		ar := newPending(t)
		now := metav1.Now()
		ar.Status.Phase = v1alpha1.PhaseApproved
		ar.Status.ApprovedBy = testSource + ":sub-worst"
		ar.Status.ApprovedAt = &now
		ar.Status.Approver = &v1alpha1.ApproverDetails{DisplayName: "Worst", Claims: recordedClaims}
		if err := webClient.Status().Update(ctx, ar); err != nil {
			t.Fatalf("max-bounds external source approval failed (check CEL cost budget): %v", err)
		}
	})

	// 2. External source worst-case non-match (all 32 approvers scanned in full).
	t.Run("external source denial at maximum bounds", func(t *testing.T) {
		var cur v1alpha1.AccessCatalog
		if err := adminClient.Get(ctx, client.ObjectKeyFromObject(ac), &cur); err != nil {
			t.Fatalf("get catalog: %v", err)
		}
		cur.Spec.Approvers = buildApprovers(testSource, false)
		if err := adminClient.Update(ctx, &cur); err != nil {
			t.Fatalf("update catalog: %v", err)
		}
		// Wait for VAP param cache to observe the non-matching catalog.
		waitUntil(t, 10*time.Second, "VAP rejects non-matching max-bounds approval", func() bool {
			ar := newPending(t)
			now := metav1.Now()
			ar.Status.Phase = v1alpha1.PhaseApproved
			ar.Status.ApprovedBy = testSource + ":sub-worst"
			ar.Status.ApprovedAt = &now
			ar.Status.Approver = &v1alpha1.ApproverDetails{DisplayName: "Worst", Claims: recordedClaims}
			err := webClient.Status().Update(ctx, ar)
			if err == nil {
				return false
			}
			if strings.Contains(err.Error(), "cost limit") || strings.Contains(err.Error(), "budget") {
				t.Fatalf("hit CEL cost budget: %v", err)
			}
			return strings.Contains(err.Error(), "bound to this source")
		})
	})

	// 3. Direct Kubernetes worst-case approval + deny at maximum bounds.
	t.Run("kubernetes approval and deny at maximum bounds", func(t *testing.T) {
		var cur v1alpha1.AccessCatalog
		if err := adminClient.Get(ctx, client.ObjectKeyFromObject(ac), &cur); err != nil {
			t.Fatalf("get catalog: %v", err)
		}
		cur.Spec.Approvers = buildApprovers("kubernetes", true)
		if err := adminClient.Update(ctx, &cur); err != nil {
			t.Fatalf("update catalog for kubernetes: %v", err)
		}
		waitUntil(t, 10*time.Second, "VAP allows max-bounds kubernetes approval", func() bool {
			ar := newPending(t)
			now := metav1.Now()
			ar.Status.Phase = v1alpha1.PhaseApproved
			ar.Status.ApprovedBy = "kubernetes:worst-case-user"
			ar.Status.ApprovedAt = &now
			ar.Status.Approver = &v1alpha1.ApproverDetails{Claims: recordedClaims}
			err := k8sClient.Status().Update(ctx, ar)
			if err != nil {
				if strings.Contains(err.Error(), "cost limit") || strings.Contains(err.Error(), "budget") {
					t.Fatalf("hit CEL cost budget: %v", err)
				}
				return false
			}
			return true
		})

		// Also verify deny (isKubernetesApprover) at maximum bounds.
		arDeny := newPending(t)
		now := metav1.Now()
		arDeny.Status.Phase = v1alpha1.PhaseDenied
		arDeny.Status.DecidedBy = "kubernetes:worst-case-user"
		arDeny.Status.DecidedAt = &now
		if err := k8sClient.Status().Update(ctx, arDeny); err != nil {
			t.Fatalf("max-bounds kubernetes deny failed (check CEL cost budget): %v", err)
		}
	})
}
