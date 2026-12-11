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

// TestWorstCaseCELCostWithinLimits saturates AccessCatalog, ClaimRecord, and
// caller identities (500 groups and 7 extra keys x 64 values, 256-char strings)
// to worst-case bounds and exercises approve, deny, revoke, maxAge, and sub
// consistency checks to verify neither CRD validation nor the
// ValidatingAdmissionPolicy exceeds Kubernetes' 1M per-expression CEL runtime
// cost limit.
func TestWorstCaseCELCostWithinLimits(t *testing.T) {
	cfg, adminClient, scheme := startTestEnv(t)
	ctx := context.Background()

	const (
		maxGrants       = 32
		maxApprovers    = 256
		maxWhen         = 8
		maxValues       = 256
		maxNotValues    = 32
		largeGroups     = 500
		largeExtraCount = 64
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

	claimNames := []string{
		"groups", "extra.k1", "extra.k2", "extra.k3",
		"extra.k4", "extra.k5", "extra.k6", "extra.k7",
	}

	// Build max-size recorded claims: 8 claims x (1 matched + 32 absent) x 256 chars,
	// plus a large Kubernetes caller identity (500 groups and 7 extra keys x 64
	// values, all 256-char strings) with the matching value placed last so every
	// linear scan runs to completion.
	recordedClaims := make(map[string]v1alpha1.ClaimRecord, maxWhen)
	userGroups := make([]string, 0, largeGroups+1)
	userGroups = append(userGroups, "system:masters")
	for gi := range largeGroups - 1 {
		userGroups = append(userGroups, pad256(fmt.Sprintf("caller-grp-%03d-", gi)))
	}
	userExtra := map[string][]string{}
	for ci, cn := range claimNames {
		matchedVal := pad256(fmt.Sprintf("m-%d-", ci))
		absentVals := make([]string, maxNotValues)
		for ai := range maxNotValues {
			absentVals[ai] = pad256(fmt.Sprintf("a-%d-%d-", ci, ai))
		}
		recordedClaims[cn] = v1alpha1.ClaimRecord{
			Matched: matchedVal,
			Absent:  absentVals,
		}
		if cn == "groups" {
			userGroups = append(userGroups, matchedVal)
		} else {
			extraVals := make([]string, largeExtraCount)
			for ei := range largeExtraCount - 1 {
				extraVals[ei] = pad256(fmt.Sprintf("caller-ext-%d-%02d-", ci, ei))
			}
			extraVals[largeExtraCount-1] = matchedVal
			userExtra[strings.TrimPrefix(cn, "extra.")] = extraVals
		}
	}

	// Build 256 approvers with the target entry last so the name filter scans
	// all 256 entries, and saturate the target entry to 8 conditions x (256
	// values + 32 notValues) x 256-char strings + 32 grants.
	targetEntryName := fmt.Sprintf("entry-%03d", maxApprovers-1)
	buildApprovers := func(source string, lastMatches bool) []v1alpha1.Approver {
		out := make([]v1alpha1.Approver, maxApprovers)
		for ai := range maxApprovers - 1 {
			out[ai] = v1alpha1.Approver{
				Name:   fmt.Sprintf("entry-%03d", ai),
				Source: source,
				When:   []v1alpha1.ClaimCondition{{Claim: "groups", Values: []string{"g"}}},
			}
		}
		when := make([]v1alpha1.ClaimCondition, maxWhen)
		for ci, cn := range claimNames {
			vals := make([]string, maxValues)
			for vi := range maxValues - 1 {
				vals[vi] = pad256(fmt.Sprintf("nomatch-%d-%d-", ci, vi))
			}
			// Put the single matching value last so every scan reaches the end.
			vals[maxValues-1] = recordedClaims[cn].Matched

			notVals := make([]string, maxNotValues)
			for ni := range maxNotValues {
				// Reverse order relative to recorded absent slice.
				notVals[ni] = recordedClaims[cn].Absent[maxNotValues-1-ni]
			}
			if ci == maxWhen-1 && !lastMatches {
				notVals[maxNotValues-1] = pad256("unproven-")
			}
			when[ci] = v1alpha1.ClaimCondition{
				Claim:     cn,
				Values:    vals,
				NotValues: notVals,
			}
		}
		out[maxApprovers-1] = v1alpha1.Approver{
			Name:   targetEntryName,
			Source: source,
			When:   when,
			Grants: grantNames,
		}
		return out
	}

	// Build an external entry with 8 maxAge conditions (maximum condition count)
	// plus another with sub consistency + values/notValues + maxAge at max bounds.
	maxAgeEntryName := fmt.Sprintf("entry-%03d", maxApprovers-1)
	buildMaxAgeApprovers := func(mixed bool) ([]v1alpha1.Approver, string, map[string]v1alpha1.ClaimRecord) {
		out := make([]v1alpha1.Approver, maxApprovers)
		for ai := range maxApprovers - 1 {
			out[ai] = v1alpha1.Approver{
				Name:   fmt.Sprintf("entry-%03d", ai),
				Source: testSource,
				When:   []v1alpha1.ClaimCondition{{Claim: "groups", Values: []string{"g"}}},
			}
		}
		ts := time.Now().Add(-time.Minute).UTC().Format(time.RFC3339)
		subVal := pad256("sub-worst-")
		when := make([]v1alpha1.ClaimCondition, maxWhen)
		claims := make(map[string]v1alpha1.ClaimRecord, maxWhen)
		if !mixed {
			for ci := range maxWhen {
				cn := fmt.Sprintf("ts_%d", ci)
				when[ci] = v1alpha1.ClaimCondition{
					Claim:  cn,
					MaxAge: &metav1.Duration{Duration: 24 * time.Hour},
				}
				claims[cn] = v1alpha1.ClaimRecord{Matched: ts}
			}
		} else {
			// Condition 0: sub consistency check with 256 values + 32 notValues (256-char strings).
			subVals := make([]string, maxValues)
			for vi := range maxValues - 1 {
				subVals[vi] = pad256(fmt.Sprintf("nomatch-sub-%d-", vi))
			}
			subVals[maxValues-1] = subVal
			subAbsent := make([]string, maxNotValues)
			subNotVals := make([]string, maxNotValues)
			for ni := range maxNotValues {
				subAbsent[ni] = pad256(fmt.Sprintf("absent-sub-%d-", ni))
				subNotVals[maxNotValues-1-ni] = subAbsent[ni]
			}
			when[0] = v1alpha1.ClaimCondition{Claim: "sub", Values: subVals, NotValues: subNotVals}
			claims["sub"] = v1alpha1.ClaimRecord{Matched: subVal, Absent: subAbsent}

			// Conditions 1..6: 6 max-size values + notValues conditions.
			for ci := 1; ci < maxWhen-1; ci++ {
				cn := claimNames[ci]
				vals := make([]string, maxValues)
				for vi := range maxValues - 1 {
					vals[vi] = pad256(fmt.Sprintf("nomatch-%d-%d-", ci, vi))
				}
				vals[maxValues-1] = recordedClaims[cn].Matched
				notVals := make([]string, maxNotValues)
				for ni := range maxNotValues {
					notVals[ni] = recordedClaims[cn].Absent[maxNotValues-1-ni]
				}
				when[ci] = v1alpha1.ClaimCondition{Claim: cn, Values: vals, NotValues: notVals}
				claims[cn] = recordedClaims[cn]
			}
			// Condition 7: auth_time maxAge.
			when[maxWhen-1] = v1alpha1.ClaimCondition{
				Claim:  "auth_time",
				MaxAge: &metav1.Duration{Duration: 5 * time.Minute},
			}
			claims["auth_time"] = v1alpha1.ClaimRecord{Matched: ts}
		}
		out[maxApprovers-1] = v1alpha1.Approver{
			Name:   maxAgeEntryName,
			Source: testSource,
			When:   when,
			Grants: grantNames,
		}
		return out, subVal, claims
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
		UserName: pad256("worst-case-user-"),
		Groups:   userGroups,
		Extra:    userExtra,
	}
	k8sClient, err := client.New(k8sCfg, client.Options{Scheme: scheme})
	if err != nil {
		t.Fatalf("create k8s client: %v", err)
	}

	newWithPhase := func(t *testing.T, phase v1alpha1.Phase) *v1alpha1.AccessRequest {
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
		ar.Status.Phase = phase
		if phase == v1alpha1.PhaseGranted {
			now := metav1.Now()
			exp := metav1.NewTime(now.Add(15 * time.Minute))
			ar.Status.ApprovedBy = testSource + ":sub-worst"
			ar.Status.ApprovedAt = &now
			ar.Status.GrantRef = "jita-g-31-12345678"
			ar.Status.ExpiresAt = &exp
		}
		if err := controllerClient.Status().Update(ctx, ar); err != nil {
			t.Fatalf("set %s: %v", phase, err)
		}
		return ar
	}
	newPending := func(t *testing.T) *v1alpha1.AccessRequest {
		return newWithPhase(t, v1alpha1.PhasePending)
	}

	updateCatalog := func(t *testing.T, approvers []v1alpha1.Approver) {
		t.Helper()
		var cur v1alpha1.AccessCatalog
		if err := adminClient.Get(ctx, client.ObjectKeyFromObject(ac), &cur); err != nil {
			t.Fatalf("get catalog: %v", err)
		}
		cur.Spec.Approvers = approvers
		if err := adminClient.Update(ctx, &cur); err != nil {
			t.Fatalf("update catalog: %v", err)
		}
	}

	// 1. External source worst-case approve, deny, and revoke (256th entry, 8 conditions, 256 values, 32 notValues).
	t.Run("external source approve, deny, and revoke at maximum bounds", func(t *testing.T) {
		ar := newPending(t)
		now := metav1.Now()
		ar.Status.Phase = v1alpha1.PhaseApproved
		ar.Status.ApprovedBy = testSource + ":sub-worst"
		ar.Status.ApprovedAt = &now
		ar.Status.Approver = &v1alpha1.ApproverDetails{
			Entry:       targetEntryName,
			DisplayName: "Worst",
			Claims:      recordedClaims,
		}
		if err := webClient.Status().Update(ctx, ar); err != nil {
			t.Fatalf("max-bounds external source approval failed (check CEL cost budget): %v", err)
		}

		arDeny := newPending(t)
		arDeny.Status.Phase = v1alpha1.PhaseDenied
		arDeny.Status.DecidedBy = testSource + ":sub-worst"
		arDeny.Status.DecidedAt = &now
		arDeny.Status.DecisionEntry = targetEntryName
		if err := webClient.Status().Update(ctx, arDeny); err != nil {
			t.Fatalf("max-bounds external source deny failed (check CEL cost budget): %v", err)
		}

		arRevoke := newWithPhase(t, v1alpha1.PhaseGranted)
		arRevoke.Status.Phase = v1alpha1.PhaseRevoked
		arRevoke.Status.DecidedBy = testSource + ":sub-worst"
		arRevoke.Status.DecidedAt = &now
		arRevoke.Status.DecisionEntry = targetEntryName
		if err := webClient.Status().Update(ctx, arRevoke); err != nil {
			t.Fatalf("max-bounds external source revoke failed (check CEL cost budget): %v", err)
		}
	})

	// 2. External source maxAge conditions at maximum bounds (8 maxAge + mixed with sub consistency).
	t.Run("external source maxAge and sub consistency at maximum bounds", func(t *testing.T) {
		for _, tc := range []struct {
			name  string
			mixed bool
		}{
			{name: "8 maxAge conditions", mixed: false},
			{name: "sub consistency + 6 values/notValues + maxAge", mixed: true},
		} {
			t.Run(tc.name, func(t *testing.T) {
				approvers, subVal, claims := buildMaxAgeApprovers(tc.mixed)
				updateCatalog(t, approvers)
				waitUntil(t, 10*time.Second, "VAP allows max-bounds "+tc.name, func() bool {
					ar := newPending(t)
					now := metav1.Now()
					ar.Status.Phase = v1alpha1.PhaseApproved
					ar.Status.ApprovedBy = testSource + ":" + subVal
					ar.Status.ApprovedAt = &now
					ar.Status.Approver = &v1alpha1.ApproverDetails{
						Entry:       maxAgeEntryName,
						DisplayName: "Worst",
						Claims:      claims,
					}
					err := webClient.Status().Update(ctx, ar)
					if err != nil {
						if strings.Contains(err.Error(), "cost limit") || strings.Contains(err.Error(), "budget") {
							t.Fatalf("hit CEL cost budget: %v", err)
						}
						return false
					}
					return true
				})
			})
		}
	})

	// 3. External source worst-case non-match (fails on the last notValue of the 8th condition).
	t.Run("external source non-match at maximum bounds", func(t *testing.T) {
		updateCatalog(t, buildApprovers(testSource, false))
		waitUntil(t, 10*time.Second, "VAP rejects non-matching max-bounds approval", func() bool {
			ar := newPending(t)
			now := metav1.Now()
			ar.Status.Phase = v1alpha1.PhaseApproved
			ar.Status.ApprovedBy = testSource + ":sub-worst"
			ar.Status.ApprovedAt = &now
			ar.Status.Approver = &v1alpha1.ApproverDetails{
				Entry:       targetEntryName,
				DisplayName: "Worst",
				Claims:      recordedClaims,
			}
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

	// 4. Direct Kubernetes worst-case approve, deny, and revoke with large caller
	// identity (500 groups and 7 extra keys x 64 values, 256-char strings).
	t.Run("kubernetes approve, deny, and revoke with large caller identity", func(t *testing.T) {
		updateCatalog(t, buildApprovers("kubernetes", true))
		waitUntil(t, 10*time.Second, "VAP allows max-bounds kubernetes approval", func() bool {
			ar := newPending(t)
			now := metav1.Now()
			ar.Status.Phase = v1alpha1.PhaseApproved
			ar.Status.ApprovedBy = "kubernetes:" + k8sCfg.Impersonate.UserName
			ar.Status.ApprovedAt = &now
			ar.Status.Approver = &v1alpha1.ApproverDetails{
				Entry:  targetEntryName,
				Claims: recordedClaims,
			}
			err := k8sClient.Status().Update(ctx, ar)
			if err != nil {
				if strings.Contains(err.Error(), "cost limit") || strings.Contains(err.Error(), "budget") {
					t.Fatalf("hit CEL cost budget on kubernetes approve: %v", err)
				}
				return false
			}
			return true
		})

		arDeny := newPending(t)
		now := metav1.Now()
		arDeny.Status.Phase = v1alpha1.PhaseDenied
		arDeny.Status.DecidedBy = "kubernetes:" + k8sCfg.Impersonate.UserName
		arDeny.Status.DecidedAt = &now
		arDeny.Status.DecisionEntry = targetEntryName
		if err := k8sClient.Status().Update(ctx, arDeny); err != nil {
			t.Fatalf("max-bounds kubernetes deny failed (check CEL cost budget): %v", err)
		}

		arRevoke := newWithPhase(t, v1alpha1.PhaseGranted)
		arRevoke.Status.Phase = v1alpha1.PhaseRevoked
		arRevoke.Status.DecidedBy = "kubernetes:" + k8sCfg.Impersonate.UserName
		arRevoke.Status.DecidedAt = &now
		arRevoke.Status.DecisionEntry = targetEntryName
		if err := k8sClient.Status().Update(ctx, arRevoke); err != nil {
			t.Fatalf("max-bounds kubernetes revoke failed (check CEL cost budget): %v", err)
		}
	})
}
