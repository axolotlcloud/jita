package controller

import (
	"context"
	"fmt"
	"strings"
	"testing"
	"time"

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

// TestWorstCaseCELCostWithinLimits saturates AccessCatalog (32 grants, 64
// subjects, 256 approvers), status.approvals (8 entries), ClaimRecord, and
// caller identities (500 groups and 7 extra keys x 64 values, 256-char strings)
// to worst-case bounds and exercises create, approve, deny, revoke, maxAge, and
// sub consistency checks to verify neither CRD validation nor the
// ValidatingAdmissionPolicy exceeds Kubernetes' 1M per-expression CEL runtime
// cost limit.
func TestWorstCaseCELCostWithinLimits(t *testing.T) {
	cfg, adminClient, scheme := startTestEnv(t)
	ctx := context.Background()

	const (
		maxGrants        = 32
		maxSubjects      = 64
		maxApprovers     = 256
		maxApprovals     = 8
		maxWhen          = 8
		maxSubjectValues = 64
		maxValues        = 256
		maxNotValues     = 32
		largeGroups      = 500
		largeExtraCount  = 64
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
	// plus large Kubernetes caller identities (500 groups and 7 extra keys x 64
	// values, all 256-char strings) with the matching value placed last so every
	// linear scan runs to completion. The requester differs from the k8s approver
	// only on the 8th claim's matched value, so callerIsSubject scans all 64
	// subjects and all 8 conditions of the last subject before rejecting.
	recordedClaims := make(map[string]v1alpha1.ClaimRecord, maxWhen)
	subjectClaims := make(map[string]v1alpha1.ClaimRecord, maxWhen)
	userGroups := make([]string, 0, largeGroups+1)
	userGroups = append(userGroups, "system:masters")
	for gi := range largeGroups - 1 {
		userGroups = append(userGroups, pad256(fmt.Sprintf("caller-grp-%03d-", gi)))
	}
	userExtra := map[string][]string{}
	reqExtra := map[string][]string{}
	for ci, cn := range claimNames {
		matchedVal := pad256(fmt.Sprintf("m-%d-", ci))
		subjMatchedVal := matchedVal
		if ci == maxWhen-1 {
			subjMatchedVal = pad256(fmt.Sprintf("sm-%d-", ci))
		}
		absentVals := make([]string, maxNotValues)
		for ai := range maxNotValues {
			absentVals[ai] = pad256(fmt.Sprintf("a-%d-%d-", ci, ai))
		}
		recordedClaims[cn] = v1alpha1.ClaimRecord{
			Matched: matchedVal,
			Absent:  absentVals,
		}
		subjectClaims[cn] = v1alpha1.ClaimRecord{
			Matched: subjMatchedVal,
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

			reqExtraVals := append([]string(nil), extraVals...)
			reqExtraVals[largeExtraCount-1] = subjMatchedVal
			reqExtra[strings.TrimPrefix(cn, "extra.")] = reqExtraVals
		}
	}

	buildMaxWhen := func(numValues int, claims map[string]v1alpha1.ClaimRecord, lastMatches bool) []v1alpha1.ClaimCondition {
		when := make([]v1alpha1.ClaimCondition, maxWhen)
		for ci, cn := range claimNames {
			vals := make([]string, numValues)
			for vi := range numValues - 1 {
				vals[vi] = pad256(fmt.Sprintf("nomatch-%d-%d-", ci, vi))
			}
			// Put the single matching value last so every scan reaches the end.
			vals[numValues-1] = claims[cn].Matched

			notVals := make([]string, maxNotValues)
			for ni := range maxNotValues {
				// Reverse order relative to recorded absent slice.
				notVals[ni] = claims[cn].Absent[maxNotValues-1-ni]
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
		return when
	}

	// Build 64 subjects with the target subject entry last, saturated to 8
	// conditions x (64 values + 32 notValues) x 256-char strings + 32 grants.
	// Earlier subjects use 8 single-value conditions (matching 0..6, failing on
	// 7) + all 32 grants so callerIsSubject scans every subject and condition
	// while keeping the AccessCatalog under the 3 MiB API server object limit.
	targetSubjectEntry := fmt.Sprintf("subj-%02d", maxSubjects-1)
	subjects := make([]v1alpha1.Subject, maxSubjects)
	compactSubjectWhen := make([]v1alpha1.ClaimCondition, maxWhen)
	for ci, cn := range claimNames {
		compactSubjectWhen[ci] = v1alpha1.ClaimCondition{
			Claim:  cn,
			Values: []string{subjectClaims[cn].Matched},
		}
	}
	for si := range maxSubjects - 1 {
		subjects[si] = v1alpha1.Subject{
			Name:   fmt.Sprintf("subj-%02d", si),
			Source: "kubernetes",
			When:   compactSubjectWhen,
			Grants: grantNames,
		}
	}
	subjects[maxSubjects-1] = v1alpha1.Subject{
		Name:   targetSubjectEntry,
		Source: "kubernetes",
		When:   buildMaxWhen(maxSubjectValues, subjectClaims, true),
		Grants: grantNames,
	}

	// Build 256 approvers with the target entry last so the name filter scans
	// all 256 entries, plus a lightweight filler entry so we can pre-fill 7
	// approvals before testing the worst-case 8th approval append.
	targetEntryName := fmt.Sprintf("entry-%03d", maxApprovers-1)
	fillerEntryName := "entry-000"
	buildApprovers := func(source string, lastMatches bool) []v1alpha1.Approver {
		out := make([]v1alpha1.Approver, maxApprovers)
		out[0] = v1alpha1.Approver{
			Name:   fillerEntryName,
			Source: testSource,
			When:   []v1alpha1.ClaimCondition{{Claim: "groups", Values: []string{"g"}}},
		}
		for ai := 1; ai < maxApprovers-1; ai++ {
			out[ai] = v1alpha1.Approver{
				Name:   fmt.Sprintf("entry-%03d", ai),
				Source: source,
				When:   []v1alpha1.ClaimCondition{{Claim: "groups", Values: []string{"g"}}},
			}
		}
		out[maxApprovers-1] = v1alpha1.Approver{
			Name:   targetEntryName,
			Source: source,
			When:   buildMaxWhen(maxValues, recordedClaims, lastMatches),
			Grants: grantNames,
		}
		return out
	}

	// Build an external entry with 8 maxAge conditions (maximum condition count)
	// plus another with sub consistency + values/notValues + maxAge at max bounds.
	maxAgeEntryName := fmt.Sprintf("entry-%03d", maxApprovers-1)
	buildMaxAgeApprovers := func(mixed bool) ([]v1alpha1.Approver, string, map[string]v1alpha1.ClaimRecord) {
		out := make([]v1alpha1.Approver, maxApprovers)
		out[0] = v1alpha1.Approver{
			Name:   fillerEntryName,
			Source: testSource,
			When:   []v1alpha1.ClaimCondition{{Claim: "groups", Values: []string{"g"}}},
		}
		for ai := 1; ai < maxApprovers-1; ai++ {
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
			Subjects:  subjects,
			Approvers: buildApprovers(testSource, true),
			Grants:    grants,
		},
	}
	if err := adminClient.Create(ctx, ac); err != nil {
		t.Fatalf("create max-bounds AccessCatalog: %v", err)
	}
	providers := map[string]v1alpha1.AccessProviderBinding{
		"kubernetes": {
			Username:    testControllerUsername,
			TargetModes: []v1alpha1.TargetMode{v1alpha1.TargetRequired, v1alpha1.TargetNone},
		},
	}
	sources := map[string]string{
		testSource: webUsername,
	}
	for i := range 15 {
		providers[fmt.Sprintf("prov-%02d", i)] = v1alpha1.AccessProviderBinding{
			Username:    fmt.Sprintf("system:serviceaccount:jita-system:prov-%02d", i),
			TargetModes: []v1alpha1.TargetMode{v1alpha1.TargetRequired},
		}
		sources[fmt.Sprintf("src-%02d", i)] = fmt.Sprintf("system:serviceaccount:jita-system:src-%02d", i)
	}
	setCatalogBindings(t, ctx, adminClient, providers, sources)

	applyPolicies(t, ctx, adminClient)
	waitForVAPActive(t, ctx, adminClient)

	// Requester with a large caller identity (500 groups and 7 extra keys x 64
	// values) so CREATE exercises the worst-case spec.subject verification.
	reqCfg := rest.CopyConfig(cfg)
	reqCfg.Impersonate = rest.ImpersonationConfig{
		UserName: testRequesterUsername,
		Groups:   userGroups,
		Extra:    reqExtra,
	}
	requesterClient, err := client.New(reqCfg, client.Options{Scheme: scheme})
	if err != nil {
		t.Fatalf("create requester client: %v", err)
	}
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

	// newPendingWithApprovals creates a request (exercising worst-case CREATE),
	// transitions it to Pending, and pre-appends n approvals so appending the
	// next approval reaches the status.approvals bound (maxApprovals = 8).
	newPendingWithApprovals := func(t *testing.T, n int) *v1alpha1.AccessRequest {
		t.Helper()
		ar := &v1alpha1.AccessRequest{
			ObjectMeta: metav1.ObjectMeta{GenerateName: "maxbounds-", Namespace: "jita"},
			Spec: v1alpha1.AccessRequestSpec{
				Requester: testRequester,
				Subject: v1alpha1.SubjectDetails{
					Entry:  targetSubjectEntry,
					Claims: subjectClaims,
				},
				Grant:    grantNames[maxGrants-1],
				Target:   "app",
				Duration: dur(15 * time.Minute),
				Reason:   "worst-case cost check",
			},
		}
		if err := requesterClient.Create(ctx, ar); err != nil {
			t.Fatalf("create max-bounds request (check CREATE CEL cost budget): %v", err)
		}
		ar.Status.Phase = v1alpha1.PhasePending
		if err := controllerClient.Status().Update(ctx, ar); err != nil {
			t.Fatalf("set Pending: %v", err)
		}
		for i := range n {
			ar.Status.Approvals = append(ar.Status.Approvals, v1alpha1.Approval{
				By:          testSource + ":" + pad256(fmt.Sprintf("prior-%02d-", i)),
				At:          metav1.Now(),
				Entry:       fillerEntryName,
				DisplayName: pad256(fmt.Sprintf("Prior %d ", i)),
				Claims:      map[string]v1alpha1.ClaimRecord{"groups": matchedClaim("g")},
			})
			if err := webClient.Status().Update(ctx, ar); err != nil {
				t.Fatalf("pre-append approval %d: %v", i, err)
			}
		}
		return ar
	}

	newGrantedAtBound := func(t *testing.T) *v1alpha1.AccessRequest {
		t.Helper()
		ar := newPendingWithApprovals(t, maxApprovals)
		exp := metav1.NewTime(time.Now().Add(15 * time.Minute).Truncate(time.Second))
		ar.Status.Phase = v1alpha1.PhaseGranted
		ar.Status.GrantRef = "jita-g-31-12345678"
		ar.Status.ExpiresAt = &exp
		if err := controllerClient.Status().Update(ctx, ar); err != nil {
			t.Fatalf("set Granted: %v", err)
		}
		return ar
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

	// 1. External source worst-case 8th approval append, deny, and revoke (256th entry, 8 conditions, 256 values, 32 notValues).
	t.Run("external source approve at bound 8, deny, and revoke", func(t *testing.T) {
		ar := newPendingWithApprovals(t, maxApprovals-1)
		ar.Status.Approvals = append(ar.Status.Approvals, v1alpha1.Approval{
			By:          testSource + ":" + pad256("sub-worst-"),
			At:          metav1.Now(),
			Entry:       targetEntryName,
			DisplayName: "Worst",
			Claims:      recordedClaims,
		})
		if err := webClient.Status().Update(ctx, ar); err != nil {
			t.Fatalf("max-bounds external source 8th approval failed (check CEL cost budget): %v", err)
		}

		arDeny := newPendingWithApprovals(t, maxApprovals-1)
		arDeny.Status.Phase = v1alpha1.PhaseDenied
		arDeny.Status.Decision = &v1alpha1.Decision{
			By:    testSource + ":" + pad256("sub-worst-"),
			At:    metav1.Now(),
			Entry: targetEntryName,
		}
		if err := webClient.Status().Update(ctx, arDeny); err != nil {
			t.Fatalf("max-bounds external source deny failed (check CEL cost budget): %v", err)
		}

		arRevoke := newGrantedAtBound(t)
		arRevoke.Status.Phase = v1alpha1.PhaseRevoked
		arRevoke.Status.Decision = &v1alpha1.Decision{
			By:    testSource + ":" + pad256("sub-worst-"),
			At:    metav1.Now(),
			Entry: targetEntryName,
		}
		if err := webClient.Status().Update(ctx, arRevoke); err != nil {
			t.Fatalf("max-bounds external source revoke failed (check CEL cost budget): %v", err)
		}
	})

	// 2. External source maxAge conditions at maximum bounds (8 maxAge + mixed with sub consistency) on 8th approval.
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
					ar := newPendingWithApprovals(t, maxApprovals-1)
					ar.Status.Approvals = append(ar.Status.Approvals, v1alpha1.Approval{
						By:          testSource + ":" + subVal,
						At:          metav1.Now(),
						Entry:       maxAgeEntryName,
						DisplayName: "Worst",
						Claims:      claims,
					})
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

	// 3. External source worst-case non-match (fails on the last notValue of the 8th condition, 8th approval).
	t.Run("external source non-match at maximum bounds", func(t *testing.T) {
		updateCatalog(t, buildApprovers(testSource, false))
		waitUntil(t, 10*time.Second, "VAP rejects non-matching max-bounds approval", func() bool {
			ar := newPendingWithApprovals(t, maxApprovals-1)
			ar.Status.Approvals = append(ar.Status.Approvals, v1alpha1.Approval{
				By:          testSource + ":" + pad256("sub-worst-"),
				At:          metav1.Now(),
				Entry:       targetEntryName,
				DisplayName: "Worst",
				Claims:      recordedClaims,
			})
			err := webClient.Status().Update(ctx, ar)
			if err == nil {
				return false
			}
			if strings.Contains(err.Error(), "cost limit") || strings.Contains(err.Error(), "budget") {
				t.Fatalf("hit CEL cost budget: %v", err)
			}
			return strings.Contains(err.Error(), "bound to this identity source")
		})
	})

	// 4. Direct Kubernetes worst-case 8th approval append, deny, and revoke with
	// large caller identity (500 groups and 7 extra keys x 64 values, 256-char strings).
	t.Run("kubernetes approve at bound 8, deny, and revoke with large caller identity", func(t *testing.T) {
		updateCatalog(t, buildApprovers("kubernetes", true))
		waitUntil(t, 10*time.Second, "VAP allows max-bounds kubernetes approval", func() bool {
			ar := newPendingWithApprovals(t, maxApprovals-1)
			ar.Status.Approvals = append(ar.Status.Approvals, v1alpha1.Approval{
				By:     "kubernetes:" + k8sCfg.Impersonate.UserName,
				At:     metav1.Now(),
				Entry:  targetEntryName,
				Claims: recordedClaims,
			})
			err := k8sClient.Status().Update(ctx, ar)
			if err != nil {
				if strings.Contains(err.Error(), "cost limit") || strings.Contains(err.Error(), "budget") {
					t.Fatalf("hit CEL cost budget on kubernetes approve: %v", err)
				}
				return false
			}
			return true
		})

		arDeny := newPendingWithApprovals(t, maxApprovals-1)
		arDeny.Status.Phase = v1alpha1.PhaseDenied
		arDeny.Status.Decision = &v1alpha1.Decision{
			By:    "kubernetes:" + k8sCfg.Impersonate.UserName,
			At:    metav1.Now(),
			Entry: targetEntryName,
		}
		if err := k8sClient.Status().Update(ctx, arDeny); err != nil {
			t.Fatalf("max-bounds kubernetes deny failed (check CEL cost budget): %v", err)
		}

		arRevoke := newGrantedAtBound(t)
		arRevoke.Status.Phase = v1alpha1.PhaseRevoked
		arRevoke.Status.Decision = &v1alpha1.Decision{
			By:    "kubernetes:" + k8sCfg.Impersonate.UserName,
			At:    metav1.Now(),
			Entry: targetEntryName,
		}
		if err := k8sClient.Status().Update(ctx, arRevoke); err != nil {
			t.Fatalf("max-bounds kubernetes revoke failed (check CEL cost budget): %v", err)
		}
	})
}
