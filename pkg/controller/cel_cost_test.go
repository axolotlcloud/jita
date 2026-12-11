package controller

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/rest"
	"sigs.k8s.io/controller-runtime/pkg/client"

	"github.com/axolotlcloud/jita/api/v1alpha1"
)

// padLen returns a string of exactly n characters with the given prefix.
func padLen(prefix string, n int) string {
	if len(prefix) >= n {
		return prefix[:n]
	}
	return prefix + strings.Repeat("x", n-len(prefix))
}

// pad256 returns a unique 256-character string with the given prefix.
func pad256(prefix string) string {
	return padLen(prefix, 256)
}

// TestWorstCaseCELCostWithinLimits saturates AccessCatalog (32 grants including
// target None, 64 subjects with values/notValues at their bounds, 256 approvers,
// 64 status.providers, 64 status.sources), status.approvals (8 saturated
// entries), ClaimRecord, and caller identities (500 groups and 7 extra keys x
// 64 values, 256-char strings) to worst-case bounds and exercises create,
// unset-phase direct append, approve, deny, revoke (from Approved and Granted),
// target None grants, requester release, maxAge, sub consistency, and the
// catalog-status policy to verify neither CRD validation nor the
// ValidatingAdmissionPolicies exceed Kubernetes' 1M per-expression CEL runtime
// cost limit.
func TestWorstCaseCELCostWithinLimits(t *testing.T) {
	cfg, adminClient, scheme := startTestEnv(t)
	ctx := context.Background()

	const (
		maxGrants        = 32
		maxSubjects      = 64
		maxApprovers     = 256
		maxProviders     = 64
		maxSources       = 64
		maxApprovals     = 8
		maxWhen          = 8
		maxSubjectValues = 64
		maxValues        = 256
		maxNotValues     = 32
		largeGroups      = 500
		largeExtraCount  = 64
	)

	singleModeProv := padLen("prov-00-", 63)
	grants := make([]v1alpha1.CatalogGrant, maxGrants)
	grantNames := make([]string, maxGrants)
	for i := range maxGrants {
		name := fmt.Sprintf("g-%02d", i)
		if i >= maxGrants-3 {
			name = padLen(fmt.Sprintf("g-%02d-", i), 40)
		}
		grantNames[i] = name
		provName := "kubernetes"
		targetMode := v1alpha1.TargetRequired
		switch i {
		case maxGrants - 3:
			provName = singleModeProv
			targetMode = "" // omitted: defaults from singleModeProv's single mode (Required)
		case maxGrants - 2:
			targetMode = v1alpha1.TargetNone
		}
		grants[i] = v1alpha1.CatalogGrant{
			Name:            name,
			Provider:        provName,
			DefaultDuration: metav1.Duration{Duration: 15 * time.Minute},
			MaxDuration:     metav1.Duration{Duration: time.Hour},
			Target:          targetMode,
		}
	}
	defaultedTargetGrant := grantNames[maxGrants-3]
	targetNoneGrant := grantNames[maxGrants-2]
	targetRequiredGrant := grantNames[maxGrants-1]

	claimNames := []string{
		"groups", "extra.k1", "extra.k2", "extra.k3",
		"extra.k4", "extra.k5", "extra.k6", "extra.k7",
	}

	// Build max-size recorded claims: 8 claims x (1 matched + 32 absent) x 256 chars,
	// plus large Kubernetes caller identities (500 groups and 7 extra keys x 64
	// values, all 256-char strings) with the matching value placed last so every
	// linear scan runs to completion. The requester differs from the k8s approver
	// only on the 8th claim's matched value, so isSubjectForGrant scans all 64
	// subjects and all 8 conditions (64 values + 32 notValues each) before rejecting.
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

	// Build 64 subjects with ALL 64 subjects saturated at 8 conditions x (64
	// values + 32 notValues) + 32 grants. Subjects 0..62 use minimal filler
	// strings so the catalog (plus Kubernetes managedFields for listType=set)
	// stays under etcd's 1.5 MiB limit while still forcing isSubjectForGrant to
	// evaluate all 64 values and all 32 notValues of all 8 conditions on every
	// subject (failing on the 32nd notValue of condition 7 for k8sClient).
	// Subject 63 (targetSubjectEntry) uses 256-char strings for every value and
	// notValue.
	targetSubjectEntry := padLen(fmt.Sprintf("subj-%02d-", maxSubjects-1), 40)
	subjectNames := make([]string, maxSubjects)
	subjects := make([]v1alpha1.Subject, maxSubjects)
	saturatedCompactSubjectWhen := make([]v1alpha1.ClaimCondition, maxWhen)
	for ci, cn := range claimNames {
		vals := make([]string, maxSubjectValues)
		for vi := range maxSubjectValues - 1 {
			vals[vi] = fmt.Sprintf("v%x", vi)
		}
		// k8sClient holds recordedClaims[cn].Matched on every claim; putting it
		// last forces values.exists to scan all 64 values before matching.
		vals[maxSubjectValues-1] = recordedClaims[cn].Matched

		notVals := make([]string, maxNotValues)
		for ni := range maxNotValues {
			notVals[ni] = fmt.Sprintf("n%x", ni)
		}
		if ci == maxWhen-1 {
			// Put k8sClient's value last in notValues on condition 7 so
			// isSubjectForGrant scans all 64 values AND all 32 notValues of
			// all 8 conditions before rejecting each subject 0..62.
			notVals[maxNotValues-1] = recordedClaims[cn].Matched
		}
		saturatedCompactSubjectWhen[ci] = v1alpha1.ClaimCondition{
			Claim:     cn,
			Values:    vals,
			NotValues: notVals,
		}
	}
	for si := range maxSubjects - 1 {
		name := fmt.Sprintf("subj-%02d", si)
		subjectNames[si] = name
		subjects[si] = v1alpha1.Subject{
			Name:   name,
			Source: "kubernetes",
			When:   saturatedCompactSubjectWhen,
			Grants: grantNames,
		}
	}
	subjectNames[maxSubjects-1] = targetSubjectEntry
	subjects[maxSubjects-1] = v1alpha1.Subject{
		Name:   targetSubjectEntry,
		Source: "kubernetes",
		When:   buildMaxWhen(maxSubjectValues, subjectClaims, true),
		Grants: grantNames,
	}

	// Build 256 approvers with the target entry last (saturated to 8 conditions x
	// (256 values + 32 notValues) x 256-char strings + 32 grants + 64 subjects).
	// Entry 0 (fillerEntryName) has all 8 conditions matching recordedClaims
	// (including 32 notValues x 256 chars), 32 grants, and 64 subjects so all 7
	// pre-filled prior approvals are saturated to their maximum bounds.
	// Intermediate entries 1..254 use ["*"] so the catalog carries both wildcard
	// and full lists while staying under etcd's 1.5 MiB object limit.
	targetEntryName := padLen(fmt.Sprintf("entry-%03d-", maxApprovers-1), 40)
	fillerEntryName := padLen("entry-000-", 40)
	fillerWhen := make([]v1alpha1.ClaimCondition, maxWhen)
	for ci, cn := range claimNames {
		notVals := make([]string, maxNotValues)
		for ni := range maxNotValues {
			notVals[ni] = recordedClaims[cn].Absent[maxNotValues-1-ni]
		}
		fillerWhen[ci] = v1alpha1.ClaimCondition{
			Claim:     cn,
			Values:    []string{recordedClaims[cn].Matched},
			NotValues: notVals,
		}
	}
	wildcardList := []string{"*"}
	buildApprovers := func(source string, lastMatches bool) []v1alpha1.Approver {
		out := make([]v1alpha1.Approver, maxApprovers)
		out[0] = v1alpha1.Approver{
			Name:     fillerEntryName,
			Source:   testSource,
			When:     fillerWhen,
			Grants:   grantNames,
			Subjects: subjectNames,
		}
		for ai := 1; ai < maxApprovers-1; ai++ {
			out[ai] = v1alpha1.Approver{
				Name:     fmt.Sprintf("entry-%03d", ai),
				Source:   source,
				When:     []v1alpha1.ClaimCondition{{Claim: "groups", Values: []string{"g"}}},
				Grants:   wildcardList,
				Subjects: wildcardList,
			}
		}
		out[maxApprovers-1] = v1alpha1.Approver{
			Name:     targetEntryName,
			Source:   source,
			When:     buildMaxWhen(maxValues, recordedClaims, lastMatches),
			Grants:   grantNames,
			Subjects: subjectNames,
		}
		return out
	}

	// Build an external entry with 8 maxAge conditions (maximum condition count)
	// plus another with sub consistency + values/notValues + maxAge at max bounds.
	maxAgeEntryName := targetEntryName
	buildMaxAgeApprovers := func(mixed bool) ([]v1alpha1.Approver, string, map[string]v1alpha1.ClaimRecord) {
		out := make([]v1alpha1.Approver, maxApprovers)
		out[0] = v1alpha1.Approver{
			Name:     fillerEntryName,
			Source:   testSource,
			When:     fillerWhen,
			Grants:   grantNames,
			Subjects: subjectNames,
		}
		for ai := 1; ai < maxApprovers-1; ai++ {
			out[ai] = v1alpha1.Approver{
				Name:     fmt.Sprintf("entry-%03d", ai),
				Source:   testSource,
				When:     []v1alpha1.ClaimCondition{{Claim: "groups", Values: []string{"g"}}},
				Grants:   wildcardList,
				Subjects: wildcardList,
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
			Name:     maxAgeEntryName,
			Source:   testSource,
			When:     when,
			Grants:   grantNames,
			Subjects: subjectNames,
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
	if raw, err := json.Marshal(ac); err == nil {
		t.Logf("initial AccessCatalog spec JSON size: %d bytes", len(raw))
	}
	if err := adminClient.Create(ctx, ac); err != nil {
		t.Fatalf("create max-bounds AccessCatalog: %v", err)
	}

	// Saturate status.providers (64) and status.sources (64) with max-length
	// names and usernames.
	providers := make(map[string]v1alpha1.AccessProviderBinding, maxProviders)
	sources := make(map[string]string, maxSources)
	providers["kubernetes"] = v1alpha1.AccessProviderBinding{
		Username:    testControllerUsername,
		TargetModes: []v1alpha1.TargetMode{v1alpha1.TargetRequired, v1alpha1.TargetNone},
	}
	sources[testSource] = webUsername
	for i := range maxProviders - 1 {
		modes := []v1alpha1.TargetMode{v1alpha1.TargetRequired, v1alpha1.TargetNone}
		if i == 0 {
			modes = []v1alpha1.TargetMode{v1alpha1.TargetRequired}
		}
		providers[padLen(fmt.Sprintf("prov-%02d-", i), 63)] = v1alpha1.AccessProviderBinding{
			Username:    padLen(fmt.Sprintf("system:serviceaccount:jita-system:prov-%02d-", i), 340),
			TargetModes: modes,
		}
	}
	for i := range maxSources - 1 {
		sources[padLen(fmt.Sprintf("src-%02d-", i), 63)] = padLen(fmt.Sprintf("system:serviceaccount:jita-system:src-%02d-", i), 340)
	}
	setCatalogBindings(t, ctx, adminClient, providers, sources)

	// Log saturated AccessCatalog size.
	var fullCatalog v1alpha1.AccessCatalog
	if err := adminClient.Get(ctx, client.ObjectKeyFromObject(ac), &fullCatalog); err != nil {
		t.Fatalf("get saturated catalog: %v", err)
	}
	catalogJSON, _ := json.Marshal(&fullCatalog)
	t.Logf("saturated AccessCatalog size: %d bytes (grants=%d, subjects=%d, approvers=%d, providers=%d, sources=%d)",
		len(catalogJSON), len(fullCatalog.Spec.Grants), len(fullCatalog.Spec.Subjects),
		len(fullCatalog.Spec.Approvers), len(fullCatalog.Status.Providers), len(fullCatalog.Status.Sources))

	applyPolicies(t, ctx, adminClient)
	waitForVAPActive(t, ctx, adminClient)

	// Requester with a large caller identity (500 groups and 7 extra keys x 64
	// values) and max-length UID so CREATE and release exercise worst-case checks.
	requesterUID := padLen("req-uid-", 64)
	reqCfg := rest.CopyConfig(cfg)
	reqCfg.Impersonate = rest.ImpersonationConfig{
		UserName: testRequesterUsername,
		UID:      requesterUID,
		Groups:   userGroups,
		Extra:    reqExtra,
	}
	requesterClient, err := client.New(reqCfg, client.Options{Scheme: scheme})
	if err != nil {
		t.Fatalf("create requester client: %v", err)
	}
	controllerClient := impersonatedClient(t, cfg, scheme, testControllerUsername, "system:masters")
	otherProviderClient := impersonatedClient(t, cfg, scheme, padLen("system:serviceaccount:jita-system:prov-62-", 340), "system:masters")
	webClient := impersonatedClient(t, cfg, scheme, webUsername, "system:masters")
	nonControllerClient := impersonatedClient(t, cfg, scheme, "system:serviceaccount:default:not-controller", "system:masters")

	k8sCfg := rest.CopyConfig(cfg)
	k8sCfg.Impersonate = rest.ImpersonationConfig{
		UserName: pad256("worst-case-user-"),
		UID:      padLen("k8s-uid-", 64),
		Groups:   userGroups,
		Extra:    userExtra,
	}
	k8sClient, err := client.New(k8sCfg, client.Options{Scheme: scheme})
	if err != nil {
		t.Fatalf("create k8s client: %v", err)
	}

	maxReason := padLen("worst-case reason ", 1024)
	maxExternalBy := testSource + ":" + padLen("sub-worst-", 320-len(testSource)-1)
	maxK8sBy := "kubernetes:" + k8sCfg.Impersonate.UserName

	checkBudget := func(t *testing.T, label string, err error) {
		t.Helper()
		if err != nil && (strings.Contains(err.Error(), "cost limit") || strings.Contains(err.Error(), "budget")) {
			t.Fatalf("%s hit CEL cost budget: %v", label, err)
		}
	}

	// createMaxRequest creates a max-bounds AccessRequest (phase unset).
	createMaxRequest := func(t *testing.T, grantName, target string) *v1alpha1.AccessRequest {
		t.Helper()
		ar := &v1alpha1.AccessRequest{
			ObjectMeta: metav1.ObjectMeta{GenerateName: "maxbounds-", Namespace: "jita"},
			Spec: v1alpha1.AccessRequestSpec{
				Requester:    testRequester,
				RequesterUID: requesterUID,
				Subject: v1alpha1.SubjectDetails{
					Entry:  targetSubjectEntry,
					Claims: subjectClaims,
				},
				Grant:    grantName,
				Target:   target,
				Duration: dur(15 * time.Minute),
				Reason:   maxReason,
			},
		}
		if err := requesterClient.Create(ctx, ar); err != nil {
			t.Fatalf("create max-bounds request (grant=%s target=%q): %v", grantName, target, err)
		}
		return ar
	}

	// prefillApprovals appends n saturated prior Approval records (each 8 claims
	// x (1 matched + 32 absent) x 256-char strings, 320-char By, 256-char
	// DisplayName, 40-char Entry) so oldApprovals equality/filtering runs on
	// max-size prior records.
	prefillApprovals := func(t *testing.T, ar *v1alpha1.AccessRequest, n int) {
		t.Helper()
		for i := range n {
			ar.Status.Approvals = append(ar.Status.Approvals, v1alpha1.Approval{
				By:          testSource + ":" + padLen(fmt.Sprintf("prior-%02d-", i), 320-len(testSource)-1),
				At:          metav1.Now(),
				Entry:       fillerEntryName,
				RecordedBy:  webUsername,
				DisplayName: pad256(fmt.Sprintf("Prior %d ", i)),
				Claims:      recordedClaims,
			})
			if err := webClient.Status().Update(ctx, ar); err != nil {
				t.Fatalf("pre-append saturated approval %d: %v", i, err)
			}
		}
	}

	// newPendingWithApprovals creates a request, transitions it to Pending, and
	// pre-appends n saturated prior approvals.
	newPendingWithApprovals := func(t *testing.T, grantName, target string, n int) *v1alpha1.AccessRequest {
		t.Helper()
		ar := createMaxRequest(t, grantName, target)
		ar.Status.Phase = v1alpha1.PhasePending
		if err := controllerClient.Status().Update(ctx, ar); err != nil {
			t.Fatalf("set Pending: %v", err)
		}
		prefillApprovals(t, ar, n)
		return ar
	}

	newApprovedAtBound := func(t *testing.T, grantName, target string) *v1alpha1.AccessRequest {
		t.Helper()
		ar := newPendingWithApprovals(t, grantName, target, maxApprovals)
		now := metav1.NewTime(time.Now().UTC().Truncate(time.Second))
		ar.Status.Phase = v1alpha1.PhaseApproved
		ar.Status.ApprovedAt = &now
		if err := controllerClient.Status().Update(ctx, ar); err != nil {
			t.Fatalf("set Approved: %v", err)
		}
		return ar
	}

	newGrantedAtBound := func(t *testing.T, grantName, target string) *v1alpha1.AccessRequest {
		t.Helper()
		ar := newPendingWithApprovals(t, grantName, target, maxApprovals)
		now := metav1.NewTime(time.Now().UTC().Truncate(time.Second))
		exp := metav1.NewTime(now.Add(15 * time.Minute))
		ar.Status.Phase = v1alpha1.PhaseGranted
		ar.Status.Provider = "kubernetes"
		ar.Status.GrantRef = "jita-g-31-12345678"
		ar.Status.ApprovedAt = &now
		ar.Status.GrantedAt = &now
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

	// 0. Catalog-status policy at scale (64 providers + 64 sources) and maxProperties=64 caps.
	t.Run("catalog-status policy at scale and maxProperties caps", func(t *testing.T) {
		var cur v1alpha1.AccessCatalog
		if err := adminClient.Get(ctx, client.ObjectKeyFromObject(ac), &cur); err != nil {
			t.Fatalf("get catalog: %v", err)
		}
		// Controller status update with 64 providers and 64 sources succeeds.
		if err := controllerClient.Status().Update(ctx, &cur); err != nil {
			t.Fatalf("controller catalog status update at 64/64 failed: %v", err)
		}

		// Non-controller no-op status update forces deep equality over all 64
		// providers and 64 sources in jita-accesscatalog-status.
		if err := nonControllerClient.Status().Update(ctx, &cur); err != nil {
			t.Fatalf("non-controller unchanged catalog status update at 64/64 failed: %v", err)
		}

		// Non-controller modifying the 64th source is denied by policy (not cost budget).
		curMod := cur.DeepCopy()
		curMod.Status.Sources[testSource] = "system:serviceaccount:jita-system:hijacked"
		err := nonControllerClient.Status().Update(ctx, curMod)
		checkBudget(t, "catalog-status source tamper", err)
		if err == nil || !strings.Contains(err.Error(), "only jita-controller") {
			t.Fatalf("expected catalog-status policy denial for source tamper, got: %v", err)
		}

		// Non-controller modifying a provider is denied by policy (not cost budget).
		curProvMod := cur.DeepCopy()
		curProvMod.Status.Providers["kubernetes"] = v1alpha1.AccessProviderBinding{
			Username:    "system:serviceaccount:jita-system:hijacked",
			TargetModes: []v1alpha1.TargetMode{v1alpha1.TargetRequired},
		}
		err = nonControllerClient.Status().Update(ctx, curProvMod)
		checkBudget(t, "catalog-status provider tamper", err)
		if err == nil || !strings.Contains(err.Error(), "only jita-controller") {
			t.Fatalf("expected catalog-status policy denial for provider tamper, got: %v", err)
		}

		// Non-controller modifying status.conditions is denied by policy (not cost budget).
		curCondMod := cur.DeepCopy()
		curCondMod.Status.Conditions = []metav1.Condition{{
			Type:               v1alpha1.ConditionProvidersSynced,
			Status:             metav1.ConditionFalse,
			ObservedGeneration: cur.Generation,
			Reason:             "Spoofed",
			Message:            "tampered",
			LastTransitionTime: metav1.Now(),
		}}
		err = nonControllerClient.Status().Update(ctx, curCondMod)
		checkBudget(t, "catalog-status condition tamper", err)
		if err == nil || !strings.Contains(err.Error(), "only jita-controller") {
			t.Fatalf("expected catalog-status policy denial for condition tamper, got: %v", err)
		}

		// CRD maxProperties=64 rejects 65 providers and 65 sources with schema errors.
		curOverProv := cur.DeepCopy()
		curOverProv.Status.Providers["prov-overflow"] = v1alpha1.AccessProviderBinding{
			Username:    "system:serviceaccount:jita-system:prov-overflow",
			TargetModes: []v1alpha1.TargetMode{v1alpha1.TargetRequired},
		}
		err = controllerClient.Status().Update(ctx, curOverProv)
		checkBudget(t, "65 providers cap", err)
		if err == nil || !strings.Contains(err.Error(), "status.providers") || !strings.Contains(err.Error(), "64") {
			t.Fatalf("expected CRD maxProperties=64 schema error for 65 providers, got: %v", err)
		}

		curOverSrc := cur.DeepCopy()
		curOverSrc.Status.Sources["src-overflow"] = "system:serviceaccount:jita-system:src-overflow"
		err = controllerClient.Status().Update(ctx, curOverSrc)
		checkBudget(t, "65 sources cap", err)
		if err == nil || !strings.Contains(err.Error(), "status.sources") || !strings.Contains(err.Error(), "64") {
			t.Fatalf("expected CRD maxProperties=64 schema error for 65 sources, got: %v", err)
		}

		// CRD XValidation enforces the 64-value cap on Subject claim conditions
		// (even though the shared ClaimCondition schema has maxItems: 256).
		curOverSubjVals := cur.DeepCopy()
		curOverSubjVals.Spec.Subjects[0].When[0].Values = append(
			append([]string(nil), curOverSubjVals.Spec.Subjects[0].When[0].Values...),
			"v-overflow",
		)
		err = adminClient.Update(ctx, curOverSubjVals)
		checkBudget(t, "65 subject condition values cap", err)
		if err == nil || !strings.Contains(err.Error(), "subject claim conditions may list at most 64 values") {
			t.Fatalf("expected CRD XValidation rejection for 65 subject condition values, got: %v", err)
		}
	})

	// 1. External source worst-case 8th approval append (with 7 saturated prior
	// approvals), deny, revoke from Approved, and revoke from Granted.
	t.Run("external source approve at bound 8, deny, and revoke from Approved and Granted", func(t *testing.T) {
		ar := newPendingWithApprovals(t, targetRequiredGrant, "app", maxApprovals-1)
		ar.Status.Approvals = append(ar.Status.Approvals, v1alpha1.Approval{
			By:          maxExternalBy,
			At:          metav1.Now(),
			Entry:       targetEntryName,
			RecordedBy:  webUsername,
			DisplayName: pad256("Worst "),
			Claims:      recordedClaims,
		})
		if err := webClient.Status().Update(ctx, ar); err != nil {
			t.Fatalf("max-bounds external source 8th approval failed (check CEL cost budget): %v", err)
		}
		reqJSON, _ := json.Marshal(ar)
		t.Logf("saturated AccessRequest size (8 approvals): %d bytes", len(reqJSON))

		arDeny := newPendingWithApprovals(t, targetRequiredGrant, "app", maxApprovals-1)
		arDeny.Status.Phase = v1alpha1.PhaseDenied
		arDeny.Status.Decision = &v1alpha1.Decision{
			By:     maxExternalBy,
			At:     metav1.Now(),
			Entry:  targetEntryName,
			Reason: maxReason,
		}
		if err := webClient.Status().Update(ctx, arDeny); err != nil {
			t.Fatalf("max-bounds external source deny failed (check CEL cost budget): %v", err)
		}

		arRevokeApproved := newApprovedAtBound(t, targetRequiredGrant, "app")
		arRevokeApproved.Status.Phase = v1alpha1.PhaseRevoked
		arRevokeApproved.Status.Decision = &v1alpha1.Decision{
			By:     maxExternalBy,
			At:     metav1.Now(),
			Entry:  targetEntryName,
			Reason: maxReason,
		}
		if err := webClient.Status().Update(ctx, arRevokeApproved); err != nil {
			t.Fatalf("max-bounds external source revoke from Approved failed (check CEL cost budget): %v", err)
		}

		// External source attempting unset-phase append is denied cleanly by policy.
		arExtUnset := createMaxRequest(t, targetRequiredGrant, "app")
		arExtUnset.Status.Approvals = append(arExtUnset.Status.Approvals, v1alpha1.Approval{
			By:          maxExternalBy,
			At:          metav1.Now(),
			Entry:       fillerEntryName,
			RecordedBy:  webUsername,
			DisplayName: pad256("Unset "),
			Claims:      recordedClaims,
		})
		err := webClient.Status().Update(ctx, arExtUnset)
		checkBudget(t, "external source unset-phase append", err)
		if err == nil || !strings.Contains(err.Error(), "an identity source may only append") {
			t.Fatalf("expected external source unset-phase denial, got: %v", err)
		}

		// Another registered provider (63rd of 64) cannot write controller fields
		// for a request belonging to the kubernetes provider.
		arOtherProv := newGrantedAtBound(t, targetRequiredGrant, "app")
		arOtherProv.Status.Phase = v1alpha1.PhaseRevoked
		err = otherProviderClient.Status().Update(ctx, arOtherProv)
		checkBudget(t, "cross-provider status write", err)
		if err == nil || !strings.Contains(err.Error(), "only approvers in the default AccessCatalog may deny or revoke") {
			t.Fatalf("expected policy denial for cross-provider status write, got: %v", err)
		}

		arRevokeGranted := newGrantedAtBound(t, targetRequiredGrant, "app")
		arRevokeGranted.Status.Phase = v1alpha1.PhaseRevoked
		arRevokeGranted.Status.Decision = &v1alpha1.Decision{
			By:     maxExternalBy,
			At:     metav1.Now(),
			Entry:  targetEntryName,
			Reason: maxReason,
		}
		if err := webClient.Status().Update(ctx, arRevokeGranted); err != nil {
			t.Fatalf("max-bounds external source revoke from Granted failed (check CEL cost budget): %v", err)
		}
	})

	// 2. Target None grant: create (Target==""), 8th saturated approval, deny,
	// and revoke from Approved.
	t.Run("target None grant create, approve at bound 8, deny, and revoke", func(t *testing.T) {
		ar := newPendingWithApprovals(t, targetNoneGrant, "", maxApprovals-1)
		ar.Status.Approvals = append(ar.Status.Approvals, v1alpha1.Approval{
			By:          maxExternalBy,
			At:          metav1.Now(),
			Entry:       targetEntryName,
			RecordedBy:  webUsername,
			DisplayName: pad256("Worst "),
			Claims:      recordedClaims,
		})
		if err := webClient.Status().Update(ctx, ar); err != nil {
			t.Fatalf("max-bounds target None 8th approval failed: %v", err)
		}

		arDeny := newPendingWithApprovals(t, targetNoneGrant, "", maxApprovals-1)
		arDeny.Status.Phase = v1alpha1.PhaseDenied
		arDeny.Status.Decision = &v1alpha1.Decision{
			By:     maxExternalBy,
			At:     metav1.Now(),
			Entry:  targetEntryName,
			Reason: maxReason,
		}
		if err := webClient.Status().Update(ctx, arDeny); err != nil {
			t.Fatalf("max-bounds target None deny failed: %v", err)
		}

		arRevoke := newApprovedAtBound(t, targetNoneGrant, "")
		arRevoke.Status.Phase = v1alpha1.PhaseRevoked
		arRevoke.Status.Decision = &v1alpha1.Decision{
			By:     maxExternalBy,
			At:     metav1.Now(),
			Entry:  targetEntryName,
			Reason: maxReason,
		}
		if err := webClient.Status().Update(ctx, arRevoke); err != nil {
			t.Fatalf("max-bounds target None revoke from Approved failed: %v", err)
		}
	})

	// 3. Requester release (spec.released false -> true) at scale.
	t.Run("requester release at maximum bounds", func(t *testing.T) {
		ar := newGrantedAtBound(t, targetRequiredGrant, "app")
		ar.Spec.Released = true
		if err := requesterClient.Update(ctx, ar); err != nil {
			t.Fatalf("max-bounds requester release failed (check CEL cost budget): %v", err)
		}
	})

	// 4. External source maxAge conditions at maximum bounds (8 maxAge + mixed with sub consistency) on 8th approval.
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
					ar := newPendingWithApprovals(t, targetRequiredGrant, "app", maxApprovals-1)
					ar.Status.Approvals = append(ar.Status.Approvals, v1alpha1.Approval{
						By:          testSource + ":" + subVal,
						At:          metav1.Now(),
						Entry:       maxAgeEntryName,
						RecordedBy:  webUsername,
						DisplayName: pad256("Worst "),
						Claims:      claims,
					})
					err := webClient.Status().Update(ctx, ar)
					checkBudget(t, tc.name, err)
					return err == nil
				})
			})
		}
	})

	// 5. External source worst-case non-match (fails on the last notValue of the 8th condition, 8th approval).
	t.Run("external source non-match at maximum bounds", func(t *testing.T) {
		updateCatalog(t, buildApprovers(testSource, false))
		waitUntil(t, 10*time.Second, "VAP rejects non-matching max-bounds approval", func() bool {
			ar := newPendingWithApprovals(t, targetRequiredGrant, "app", maxApprovals-1)
			ar.Status.Approvals = append(ar.Status.Approvals, v1alpha1.Approval{
				By:          maxExternalBy,
				At:          metav1.Now(),
				Entry:       targetEntryName,
				RecordedBy:  webUsername,
				DisplayName: pad256("Worst "),
				Claims:      recordedClaims,
			})
			err := webClient.Status().Update(ctx, ar)
			if err == nil {
				return false
			}
			checkBudget(t, "external source non-match", err)
			return strings.Contains(err.Error(), "bound to this identity source")
		})
	})

	// 6. Direct Kubernetes worst-case unset-phase direct append, 8th approval
	// append, deny, and revoke (from Approved and Granted) with large caller
	// identity (500 groups and 7 extra keys x 64 values, 256-char strings).
	t.Run("kubernetes unset-phase direct append, approve at bound 8, deny, and revoke", func(t *testing.T) {
		updateCatalog(t, buildApprovers("kubernetes", true))

		// Unset-phase direct append: k8sClient appends while oldPhase == "" and
		// newPhase == "" (before controller transitions to Pending).
		waitUntil(t, 10*time.Second, "VAP allows max-bounds kubernetes unset-phase direct append", func() bool {
			ar := createMaxRequest(t, targetRequiredGrant, "app")
			ar.Status.Approvals = append(ar.Status.Approvals, v1alpha1.Approval{
				By:         maxK8sBy,
				At:         metav1.Now(),
				Entry:      targetEntryName,
				RecordedBy: k8sCfg.Impersonate.UserName,
				Claims:     recordedClaims,
			})
			err := k8sClient.Status().Update(ctx, ar)
			checkBudget(t, "kubernetes unset-phase direct append", err)
			return err == nil
		})

		// Unset-phase direct append at bound 8: pre-append 7 saturated k8s
		// approvals while phase == "", then k8sClient appends the 8th.
		arUnset8 := createMaxRequest(t, targetRequiredGrant, "app")
		for i := range maxApprovals - 1 {
			priorUser := pad256(fmt.Sprintf("prior-k8s-%02d-", i))
			priorCfg := rest.CopyConfig(k8sCfg)
			priorCfg.Impersonate.UserName = priorUser
			priorClient, err := client.New(priorCfg, client.Options{Scheme: scheme})
			if err != nil {
				t.Fatalf("create prior k8s client %d: %v", i, err)
			}
			arUnset8.Status.Approvals = append(arUnset8.Status.Approvals, v1alpha1.Approval{
				By:         "kubernetes:" + priorUser,
				At:         metav1.Now(),
				Entry:      targetEntryName,
				RecordedBy: priorUser,
				Claims:     recordedClaims,
			})
			if err := priorClient.Status().Update(ctx, arUnset8); err != nil {
				t.Fatalf("unset-phase prior k8s approval %d failed: %v", i, err)
			}
		}
		arUnset8.Status.Approvals = append(arUnset8.Status.Approvals, v1alpha1.Approval{
			By:         maxK8sBy,
			At:         metav1.Now(),
			Entry:      targetEntryName,
			RecordedBy: k8sCfg.Impersonate.UserName,
			Claims:     recordedClaims,
		})
		if err := k8sClient.Status().Update(ctx, arUnset8); err != nil {
			t.Fatalf("max-bounds kubernetes unset-phase 8th approval failed (check CEL cost budget): %v", err)
		}

		// Pending phase 8th approval append (with 7 saturated prior external approvals).
		arPending := newPendingWithApprovals(t, targetRequiredGrant, "app", maxApprovals-1)
		arPending.Status.Approvals = append(arPending.Status.Approvals, v1alpha1.Approval{
			By:         maxK8sBy,
			At:         metav1.Now(),
			Entry:      targetEntryName,
			RecordedBy: k8sCfg.Impersonate.UserName,
			Claims:     recordedClaims,
		})
		if err := k8sClient.Status().Update(ctx, arPending); err != nil {
			t.Fatalf("max-bounds kubernetes Pending 8th approval failed (check CEL cost budget): %v", err)
		}

		// Target None grant with direct Kubernetes 8th approval.
		arNone := newPendingWithApprovals(t, targetNoneGrant, "", maxApprovals-1)
		arNone.Status.Approvals = append(arNone.Status.Approvals, v1alpha1.Approval{
			By:         maxK8sBy,
			At:         metav1.Now(),
			Entry:      targetEntryName,
			RecordedBy: k8sCfg.Impersonate.UserName,
			Claims:     recordedClaims,
		})
		if err := k8sClient.Status().Update(ctx, arNone); err != nil {
			t.Fatalf("max-bounds kubernetes target None 8th approval failed (check CEL cost budget): %v", err)
		}

		arDeny := newPendingWithApprovals(t, targetRequiredGrant, "app", maxApprovals-1)
		arDeny.Status.Phase = v1alpha1.PhaseDenied
		arDeny.Status.Decision = &v1alpha1.Decision{
			By:     maxK8sBy,
			At:     metav1.Now(),
			Entry:  targetEntryName,
			Reason: maxReason,
		}
		if err := k8sClient.Status().Update(ctx, arDeny); err != nil {
			t.Fatalf("max-bounds kubernetes deny failed (check CEL cost budget): %v", err)
		}

		arRevokeApproved := newApprovedAtBound(t, targetRequiredGrant, "app")
		arRevokeApproved.Status.Phase = v1alpha1.PhaseRevoked
		arRevokeApproved.Status.Decision = &v1alpha1.Decision{
			By:     maxK8sBy,
			At:     metav1.Now(),
			Entry:  targetEntryName,
			Reason: maxReason,
		}
		if err := k8sClient.Status().Update(ctx, arRevokeApproved); err != nil {
			t.Fatalf("max-bounds kubernetes revoke from Approved failed (check CEL cost budget): %v", err)
		}

		arRevokeGranted := newGrantedAtBound(t, targetRequiredGrant, "app")
		arRevokeGranted.Status.Phase = v1alpha1.PhaseRevoked
		arRevokeGranted.Status.Decision = &v1alpha1.Decision{
			By:     maxK8sBy,
			At:     metav1.Now(),
			Entry:  targetEntryName,
			Reason: maxReason,
		}
		if err := k8sClient.Status().Update(ctx, arRevokeGranted); err != nil {
			t.Fatalf("max-bounds kubernetes revoke from Granted failed (check CEL cost budget): %v", err)
		}
	})

	// 6b. Defaulted grant target (omitted on single-mode provider) and wildcard
	// ("*") grants/subjects at maximum catalog saturation.
	t.Run("defaulted target and wildcard grants/subjects at maximum bounds", func(t *testing.T) {
		// Omitted target on singleModeProv defaults to TargetRequired.
		arDefaulted := createMaxRequest(t, defaultedTargetGrant, "app")
		if err := adminClient.Delete(ctx, arDefaulted); err != nil {
			t.Fatalf("delete defaulted-target request: %v", err)
		}
		arDefaultedEmpty := &v1alpha1.AccessRequest{
			ObjectMeta: metav1.ObjectMeta{GenerateName: "defaulted-empty-", Namespace: "jita"},
			Spec: v1alpha1.AccessRequestSpec{
				Requester:    testRequester,
				RequesterUID: requesterUID,
				Subject:      v1alpha1.SubjectDetails{Entry: targetSubjectEntry, Claims: subjectClaims},
				Grant:        defaultedTargetGrant,
				Reason:       maxReason,
			},
		}
		err := requesterClient.Create(ctx, arDefaultedEmpty)
		checkBudget(t, "defaulted target empty reject", err)
		if err == nil || !strings.Contains(err.Error(), "target Required") {
			t.Fatalf("expected defaulted single-mode Required grant without target to be rejected, got: %v", err)
		}

		// Switch target subject and target approver (and filler) to ["*"] wildcards
		// while keeping all 64 subjects / 256 approvers / 8x(256+32) conditions saturated.
		var cur v1alpha1.AccessCatalog
		if err := adminClient.Get(ctx, client.ObjectKeyFromObject(ac), &cur); err != nil {
			t.Fatalf("get catalog: %v", err)
		}
		cur.Spec.Subjects[maxSubjects-1].Grants = wildcardList
		cur.Spec.Approvers = buildApprovers(testSource, true)
		cur.Spec.Approvers[0].Grants = wildcardList
		cur.Spec.Approvers[0].Subjects = wildcardList
		cur.Spec.Approvers[maxApprovers-1].Grants = wildcardList
		cur.Spec.Approvers[maxApprovers-1].Subjects = wildcardList
		if err := adminClient.Update(ctx, &cur); err != nil {
			t.Fatalf("update catalog with wildcards: %v", err)
		}

		waitUntil(t, 10*time.Second, "VAP allows wildcard subject create and external 8th approval", func() bool {
			ar := newPendingWithApprovals(t, targetRequiredGrant, "app", maxApprovals-1)
			ar.Status.Approvals = append(ar.Status.Approvals, v1alpha1.Approval{
				By:          maxExternalBy,
				At:          metav1.Now(),
				Entry:       targetEntryName,
				RecordedBy:  webUsername,
				DisplayName: pad256("Wildcard "),
				Claims:      recordedClaims,
			})
			err := webClient.Status().Update(ctx, ar)
			checkBudget(t, "wildcard external 8th approval", err)
			return err == nil
		})

		arWildDeny := newPendingWithApprovals(t, targetRequiredGrant, "app", maxApprovals-1)
		arWildDeny.Status.Phase = v1alpha1.PhaseDenied
		arWildDeny.Status.Decision = &v1alpha1.Decision{
			By:     maxExternalBy,
			At:     metav1.Now(),
			Entry:  targetEntryName,
			Reason: maxReason,
		}
		if err := webClient.Status().Update(ctx, arWildDeny); err != nil {
			t.Fatalf("wildcard external deny failed: %v", err)
		}

		// Also exercise direct Kubernetes wildcard approve + revoke.
		k8sWild := buildApprovers("kubernetes", true)
		k8sWild[0].Grants = wildcardList
		k8sWild[0].Subjects = wildcardList
		k8sWild[maxApprovers-1].Grants = wildcardList
		k8sWild[maxApprovers-1].Subjects = wildcardList
		updateCatalog(t, k8sWild)
		waitUntil(t, 10*time.Second, "VAP allows wildcard kubernetes 8th approval", func() bool {
			ar := newPendingWithApprovals(t, targetRequiredGrant, "app", maxApprovals-1)
			ar.Status.Approvals = append(ar.Status.Approvals, v1alpha1.Approval{
				By:         maxK8sBy,
				At:         metav1.Now(),
				Entry:      targetEntryName,
				RecordedBy: k8sCfg.Impersonate.UserName,
				Claims:     recordedClaims,
			})
			err := k8sClient.Status().Update(ctx, ar)
			checkBudget(t, "wildcard kubernetes 8th approval", err)
			return err == nil
		})
		arWildRevoke := newGrantedAtBound(t, targetRequiredGrant, "app")
		arWildRevoke.Status.Phase = v1alpha1.PhaseRevoked
		arWildRevoke.Status.Decision = &v1alpha1.Decision{
			By:     maxK8sBy,
			At:     metav1.Now(),
			Entry:  targetEntryName,
			Reason: maxReason,
		}
		if err := k8sClient.Status().Update(ctx, arWildRevoke); err != nil {
			t.Fatalf("wildcard kubernetes revoke failed: %v", err)
		}

		// Restore full lists before subtest 7.
		if err := adminClient.Get(ctx, client.ObjectKeyFromObject(ac), &cur); err != nil {
			t.Fatalf("get catalog to restore: %v", err)
		}
		cur.Spec.Subjects[maxSubjects-1].Grants = grantNames
		cur.Spec.Approvers = buildApprovers("kubernetes", true)
		if err := adminClient.Update(ctx, &cur); err != nil {
			t.Fatalf("restore catalog: %v", err)
		}
	})

	// 7. Ownerless Pending request cleanup by jita-controller after its grant is
	// removed from a saturated catalog.
	t.Run("ownerless Pending request cleanup at maximum bounds", func(t *testing.T) {
		ar := newPendingWithApprovals(t, targetRequiredGrant, "app", maxApprovals)

		// Remove targetRequiredGrant from the saturated catalog (31 grants remain).
		var cur v1alpha1.AccessCatalog
		if err := adminClient.Get(ctx, client.ObjectKeyFromObject(ac), &cur); err != nil {
			t.Fatalf("get catalog: %v", err)
		}
		cur.Spec.Grants = cur.Spec.Grants[:len(cur.Spec.Grants)-1]
		if err := adminClient.Update(ctx, &cur); err != nil {
			t.Fatalf("remove grant from catalog: %v", err)
		}

		// Wait until VAP observes the removal (Approved is now rejected), then
		// verify jita-controller can end the ownerless request as Expired with its
		// condition without hitting the CEL cost budget.
		waitUntil(t, 10*time.Second, "VAP observes grant removal", func() bool {
			probe := ar.DeepCopy()
			probe.Status.Phase = v1alpha1.PhaseApproved
			err := controllerClient.Status().Update(ctx, probe)
			checkBudget(t, "ownerless Approved rejection", err)
			return err != nil && strings.Contains(err.Error(), "approvers may only")
		})
		ar.Status.Phase = v1alpha1.PhaseExpired
		ar.Status.Conditions = []metav1.Condition{{
			Type:               v1alpha1.ConditionGranted,
			Status:             metav1.ConditionFalse,
			ObservedGeneration: ar.Generation,
			Reason:             "ApprovalTimedOut",
			Message:            "request expired after grant removal",
			LastTransitionTime: metav1.Now(),
		}}
		err := controllerClient.Status().Update(ctx, ar)
		checkBudget(t, "ownerless cleanup Expired", err)
		if err != nil {
			t.Fatalf("max-bounds ownerless cleanup failed: %v", err)
		}
	})
}
