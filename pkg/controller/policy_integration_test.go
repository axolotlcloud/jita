package controller

import (
	"context"
	"path/filepath"
	"strings"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	rbacv1 "k8s.io/api/rbac/v1"
	apiextensionsv1 "k8s.io/apiextensions-apiserver/pkg/apis/apiextensions/v1"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/rest"
	"k8s.io/client-go/util/retry"
	"sigs.k8s.io/controller-runtime/pkg/client"

	"github.com/axolotlcloud/jita/api/v1alpha1"
	k8sprovider "github.com/axolotlcloud/jita/pkg/provider/kubernetes"
)

// policyEnv runs the shipped AccessCatalog and admission policy together with
// a kubernetes provider controller, so tests see what a real cluster enforces.
type policyEnv struct {
	ctx        context.Context
	cfg        *rest.Config
	scheme     *runtime.Scheme
	admin      client.Client
	requester  client.Client
	alice      client.Client
	controller client.Client
}

func startPolicyEnv(t *testing.T, pendingTimeout time.Duration, extraGrants ...v1alpha1.CatalogGrant) *policyEnv {
	t.Helper()
	cfg, admin, scheme := startTestEnv(t)
	ctx := context.Background()

	var ac v1alpha1.AccessCatalog
	applyManifestYAML(t, ctx, admin, filepath.Join("..", "..", "config", "accesscatalog", "accesscatalog.yaml"), &ac)
	ac.Spec.Grants = append(ac.Spec.Grants, extraGrants...)
	ac.Spec.Approvers = append(ac.Spec.Approvers, testApprovers()...)
	if err := admin.Update(ctx, &ac); err != nil {
		t.Fatalf("add grants and approvers to the AccessCatalog: %v", err)
	}
	var k8sAP v1alpha1.AccessProvider
	applyManifestYAML(t, ctx, admin, filepath.Join("..", "..", "config", "controller", "accessprovider.yaml"), &k8sAP)
	var ssoSrc v1alpha1.IdentitySource
	applyManifestYAML(t, ctx, admin, filepath.Join("..", "..", "config", "web", "identitysource.yaml"), &ssoSrc)

	applyPolicies(t, ctx, admin)
	waitForVAPActive(t, ctx, admin)

	startControllerWithSync(t, cfg, scheme, pendingTimeout, true, k8sprovider.New("jita", "jita-system"))
	waitUntil(t, 15*time.Second, "AccessCatalog status.providers and AccessProvider status populated", func() bool {
		var curAC v1alpha1.AccessCatalog
		var curAP v1alpha1.AccessProvider
		return admin.Get(ctx, types.NamespacedName{Name: "default"}, &curAC) == nil &&
			curAC.Status.Providers["kubernetes"].Username != "" &&
			curAC.Status.Sources["sso"] != "" &&
			admin.Get(ctx, types.NamespacedName{Name: "kubernetes"}, &curAP) == nil &&
			len(curAP.Status.Grants) > 0
	})

	return &policyEnv{
		ctx:        ctx,
		cfg:        cfg,
		scheme:     scheme,
		admin:      admin,
		requester:  impersonatedClient(t, cfg, scheme, testRequesterUsername, "system:masters"),
		alice:      impersonatedClient(t, cfg, scheme, "alice", "system:masters"),
		controller: impersonatedClient(t, cfg, scheme, testControllerUsername, "system:masters"),
	}
}

func (e *policyEnv) create(t *testing.T, spec v1alpha1.AccessRequestSpec) types.NamespacedName {
	t.Helper()
	spec.Requester = testRequester
	if spec.Subject.Entry == "" {
		spec.Subject = testRequesterSubject()
	}
	if spec.Reason == "" {
		spec.Reason = "test"
	}
	ar := &v1alpha1.AccessRequest{ObjectMeta: metav1.ObjectMeta{GenerateName: spec.Grant + "-", Namespace: "jita"}, Spec: spec}
	if err := e.requester.Create(e.ctx, ar); err != nil {
		t.Fatalf("create request: %v", err)
	}
	return client.ObjectKeyFromObject(ar)
}

func (e *policyEnv) get(t *testing.T, key types.NamespacedName) v1alpha1.AccessRequest {
	t.Helper()
	var ar v1alpha1.AccessRequest
	if err := e.admin.Get(e.ctx, key, &ar); err != nil {
		t.Fatalf("get request: %v", err)
	}
	return ar
}

func (e *policyEnv) waitPhase(t *testing.T, key types.NamespacedName, phase v1alpha1.Phase) v1alpha1.AccessRequest {
	t.Helper()
	var ar v1alpha1.AccessRequest
	waitUntil(t, 15*time.Second, "phase "+string(phase), func() bool {
		return e.admin.Get(e.ctx, key, &ar) == nil && ar.Status.Phase == phase
	})
	return ar
}

// writeStatus applies mutate to the latest request and updates its status as c.
func (e *policyEnv) writeStatus(t *testing.T, c client.Client, key types.NamespacedName, mutate func(*v1alpha1.AccessRequest)) error {
	t.Helper()
	return retry.RetryOnConflict(retry.DefaultRetry, func() error {
		var ar v1alpha1.AccessRequest
		if err := c.Get(e.ctx, key, &ar); err != nil {
			return err
		}
		mutate(&ar)
		return c.Status().Update(e.ctx, &ar)
	})
}

func approveAs(identity string) func(*v1alpha1.AccessRequest) {
	return func(ar *v1alpha1.AccessRequest) {
		ap := v1alpha1.Approval{
			By: identity,
			At: metav1.NewTime(time.Now()),
		}
		if user, ok := strings.CutPrefix(identity, "kubernetes:"); ok {
			ap.Entry = "alice"
			ap.Claims = map[string]v1alpha1.ClaimRecord{"username": {Matched: user}}
		}
		ar.Status.Approvals = append(ar.Status.Approvals, ap)
	}
}

func decideAs(identity string, phase v1alpha1.Phase, reason string) func(*v1alpha1.AccessRequest) {
	return func(ar *v1alpha1.AccessRequest) {
		ar.Status.Phase = phase
		ar.Status.Decision = &v1alpha1.Decision{
			By:     identity,
			At:     metav1.NewTime(time.Now()),
			Entry:  "alice",
			Reason: reason,
		}
	}
}

func wantRejected(t *testing.T, err error, substr string) {
	t.Helper()
	if err == nil || !strings.Contains(err.Error(), substr) {
		t.Fatalf("expected the write to be rejected with %q, got %v", substr, err)
	}
}

func TestStatusIntegrity(t *testing.T) {
	e := startPolicyEnv(t, time.Hour)

	t.Run("only a registered AccessProvider controller sets grantRef, grantedAt, expiresAt, and conditions", func(t *testing.T) {
		key := e.create(t, v1alpha1.AccessRequestSpec{Grant: "cluster-admin"})
		e.waitPhase(t, key, v1alpha1.PhasePending)

		farFuture := metav1.NewTime(time.Now().Add(365 * 24 * time.Hour))
		for name, mutate := range map[string]func(*v1alpha1.AccessRequest){
			"expiresAt": func(ar *v1alpha1.AccessRequest) { ar.Status.ExpiresAt = &farFuture },
			"grantedAt": func(ar *v1alpha1.AccessRequest) { ar.Status.GrantedAt = &farFuture },
			"grantRef":  func(ar *v1alpha1.AccessRequest) { ar.Status.GrantRef = "system:kube-scheduler" },
			"conditions": func(ar *v1alpha1.AccessRequest) {
				meta.SetStatusCondition(&ar.Status.Conditions, metav1.Condition{Type: v1alpha1.ConditionGranted, Status: metav1.ConditionTrue, Reason: "Granted"})
			},
		} {
			err := e.writeStatus(t, e.alice, key, func(ar *v1alpha1.AccessRequest) {
				approveAs("kubernetes:alice")(ar)
				mutate(ar)
			})
			if err == nil || !strings.Contains(err.Error(), "only a registered AccessProvider controller can set") {
				t.Fatalf("expected an approver setting %s to be rejected, got %v", name, err)
			}
		}

		if err := e.writeStatus(t, e.alice, key, approveAs("kubernetes:alice")); err != nil {
			t.Fatalf("approve: %v", err)
		}
		granted := e.waitPhase(t, key, v1alpha1.PhaseGranted)
		if want := k8sprovider.BindingName("cluster-admin", granted.UID); granted.Status.GrantRef != want {
			t.Fatalf("grantRef = %q, want %q", granted.Status.GrantRef, want)
		}
		if granted.Status.GrantedAt == nil || granted.Status.ExpiresAt == nil {
			t.Fatalf("grantedAt and expiresAt must be set, got %+v", granted.Status)
		}
		if window := granted.Status.ExpiresAt.Sub(granted.Status.GrantedAt.Time); window != 15*time.Minute {
			t.Fatalf("grant window = %s, want the default duration 15m", window)
		}
	})

	t.Run("approvers can't point a revoke at another binding", func(t *testing.T) {
		victim := &rbacv1.ClusterRoleBinding{
			ObjectMeta: metav1.ObjectMeta{Name: "victim-crb"},
			RoleRef:    rbacv1.RoleRef{APIGroup: rbacv1.GroupName, Kind: "ClusterRole", Name: "view"},
			Subjects:   []rbacv1.Subject{{Kind: "User", Name: "someone", APIGroup: rbacv1.GroupName}},
		}
		if err := e.admin.Create(e.ctx, victim); err != nil {
			t.Fatalf("create ClusterRoleBinding: %v", err)
		}
		key := e.create(t, v1alpha1.AccessRequestSpec{Grant: "cluster-admin"})
		e.waitPhase(t, key, v1alpha1.PhasePending)
		if err := e.writeStatus(t, e.alice, key, approveAs("kubernetes:alice")); err != nil {
			t.Fatalf("approve: %v", err)
		}
		e.waitPhase(t, key, v1alpha1.PhaseGranted)
		wantRejected(t, e.writeStatus(t, e.alice, key, func(ar *v1alpha1.AccessRequest) {
			decideAs("kubernetes:alice", v1alpha1.PhaseRevoked, "")(ar)
			ar.Status.GrantRef = victim.Name
		}), "only a registered AccessProvider controller can set")
		if err := e.admin.Get(e.ctx, client.ObjectKeyFromObject(victim), &rbacv1.ClusterRoleBinding{}); err != nil {
			t.Fatalf("victim ClusterRoleBinding must survive: %v", err)
		}
	})

	t.Run("approvers can't set controller-owned phases including Approved", func(t *testing.T) {
		key := e.create(t, v1alpha1.AccessRequestSpec{Grant: "cluster-admin"})
		e.waitPhase(t, key, v1alpha1.PhasePending)
		for _, phase := range []v1alpha1.Phase{v1alpha1.PhaseApproved, v1alpha1.PhaseGranted, v1alpha1.PhaseExpired, v1alpha1.PhaseReleased} {
			err := e.writeStatus(t, e.alice, key, func(ar *v1alpha1.AccessRequest) {
				ar.Status.Phase = phase
			})
			wantRejected(t, err, "approvers may only")
		}
		// Revoking a Pending request is also disallowed even with a valid decision.
		wantRejected(t, e.writeStatus(t, e.alice, key, decideAs("kubernetes:alice", v1alpha1.PhaseRevoked, "")), "approvers may only")
	})

	t.Run("deny and revoke record status.decision", func(t *testing.T) {
		key := e.create(t, v1alpha1.AccessRequestSpec{Grant: "pod-exec", Target: "app"})
		e.waitPhase(t, key, v1alpha1.PhasePending)

		wantRejected(t, e.writeStatus(t, e.alice, key, decideAs("kubernetes:bob", v1alpha1.PhaseDenied, "")), "status.decision.by must match")
		wantRejected(t, e.writeStatus(t, e.alice, key, func(ar *v1alpha1.AccessRequest) {
			decideAs("kubernetes:alice", v1alpha1.PhaseDenied, "")(ar)
			approveAs("kubernetes:alice")(ar)
		}), "without changing status.phase")

		if err := e.writeStatus(t, e.alice, key, decideAs("kubernetes:alice", v1alpha1.PhaseDenied, "not needed")); err != nil {
			t.Fatalf("deny: %v", err)
		}
		waitUntil(t, 10*time.Second, "the controller records the decision", func() bool {
			ar := e.get(t, key)
			cond := meta.FindStatusCondition(ar.Status.Conditions, v1alpha1.ConditionGranted)
			return cond != nil && cond.Reason == "Denied" && cond.Message == "denied by kubernetes:alice: not needed"
		})

		granted := e.create(t, v1alpha1.AccessRequestSpec{Grant: "pod-exec", Target: "app"})
		e.waitPhase(t, granted, v1alpha1.PhasePending)
		if err := e.writeStatus(t, e.alice, granted, approveAs("kubernetes:alice")); err != nil {
			t.Fatalf("approve: %v", err)
		}
		e.waitPhase(t, granted, v1alpha1.PhaseGranted)
		wantRejected(t, e.writeStatus(t, e.alice, granted, decideAs("kubernetes:bob", v1alpha1.PhaseRevoked, "")), "status.decision.by must match")
		if err := e.writeStatus(t, e.alice, granted, decideAs("kubernetes:alice", v1alpha1.PhaseRevoked, "")); err != nil {
			t.Fatalf("revoke: %v", err)
		}
		waitUntil(t, 10*time.Second, "the controller records the revocation", func() bool {
			ar := e.get(t, granted)
			cond := meta.FindStatusCondition(ar.Status.Conditions, v1alpha1.ConditionGranted)
			return cond != nil && cond.Reason == "Revoked" && cond.Message == "revoked by kubernetes:alice"
		})
	})

	t.Run("terminal phases are final", func(t *testing.T) {
		denied := e.create(t, v1alpha1.AccessRequestSpec{Grant: "pod-exec", Target: "app"})
		e.waitPhase(t, denied, v1alpha1.PhasePending)
		if err := e.writeStatus(t, e.alice, denied, decideAs("kubernetes:alice", v1alpha1.PhaseDenied, "")); err != nil {
			t.Fatalf("deny: %v", err)
		}

		timedOut := e.create(t, v1alpha1.AccessRequestSpec{Grant: "pod-exec", Target: "app"})
		e.waitPhase(t, timedOut, v1alpha1.PhasePending)
		if err := e.writeStatus(t, e.controller, timedOut, func(ar *v1alpha1.AccessRequest) {
			ar.Status.Phase = v1alpha1.PhaseExpired
			meta.SetStatusCondition(&ar.Status.Conditions, metav1.Condition{Type: v1alpha1.ConditionGranted, Status: metav1.ConditionFalse, Reason: "ApprovalTimedOut"})
		}); err != nil {
			t.Fatalf("expire as the controller: %v", err)
		}

		revoked := e.create(t, v1alpha1.AccessRequestSpec{Grant: "pod-exec", Target: "app"})
		e.waitPhase(t, revoked, v1alpha1.PhasePending)
		if err := e.writeStatus(t, e.alice, revoked, approveAs("kubernetes:alice")); err != nil {
			t.Fatalf("approve: %v", err)
		}
		e.waitPhase(t, revoked, v1alpha1.PhaseGranted)
		if err := e.writeStatus(t, e.alice, revoked, decideAs("kubernetes:alice", v1alpha1.PhaseRevoked, "")); err != nil {
			t.Fatalf("revoke: %v", err)
		}
		e.waitPhase(t, revoked, v1alpha1.PhaseRevoked)

		for _, key := range []types.NamespacedName{denied, timedOut} {
			wantRejected(t, e.writeStatus(t, e.alice, key, approveAs("kubernetes:alice")), "while Pending")
		}
		wantRejected(t, e.writeStatus(t, e.alice, revoked, approveAs("kubernetes:bob")), "while Pending")
		for _, key := range []types.NamespacedName{denied, timedOut, revoked} {
			wantRejected(t, e.writeStatus(t, e.controller, key, func(ar *v1alpha1.AccessRequest) {
				ar.Status.Phase = v1alpha1.PhaseGranted
			}), "terminal phase")
		}

		granted := e.create(t, v1alpha1.AccessRequestSpec{Grant: "pod-exec", Target: "app"})
		e.waitPhase(t, granted, v1alpha1.PhasePending)
		if err := e.writeStatus(t, e.alice, granted, approveAs("kubernetes:alice")); err != nil {
			t.Fatalf("approve: %v", err)
		}
		e.waitPhase(t, granted, v1alpha1.PhaseGranted)
		wantRejected(t, e.writeStatus(t, e.controller, granted, approveAs("kubernetes:"+testControllerUsername)), "append a single approval")
	})

	t.Run("approval needs at before the pending deadline", func(t *testing.T) {
		key := e.create(t, v1alpha1.AccessRequestSpec{Grant: "pod-exec", Target: "app"})
		ar := e.waitPhase(t, key, v1alpha1.PhasePending)
		late := metav1.NewTime(ar.CreationTimestamp.Add(2 * time.Hour))
		wantRejected(t, e.writeStatus(t, e.alice, key, func(ar *v1alpha1.AccessRequest) {
			ap := aliceApproval(late.Time)
			ar.Status.Approvals = append(ar.Status.Approvals, ap)
		}), "before the pending deadline")
	})

	t.Run("only jita-controller may update AccessCatalog status.providers and status.sources", func(t *testing.T) {
		var ac v1alpha1.AccessCatalog
		if err := e.alice.Get(e.ctx, types.NamespacedName{Name: "default"}, &ac); err != nil {
			t.Fatalf("get AccessCatalog: %v", err)
		}
		ac.Status.Sources["evil"] = "system:serviceaccount:default:evil"
		wantRejected(t, e.alice.Status().Update(e.ctx, &ac), "only jita-controller may update AccessCatalog status.providers and status.sources")
	})
}

func TestNamespaceSelectorWithAdmissionPolicy(t *testing.T) {
	e := startPolicyEnv(t, time.Hour, v1alpha1.CatalogGrant{
		Name:            "unprotected-admin",
		Provider:        k8sprovider.ProviderName,
		DefaultDuration: metav1.Duration{Duration: 30 * time.Minute},
		MaxDuration:     metav1.Duration{Duration: time.Hour},
		Target:          v1alpha1.TargetRequired,
		Config: &apiextensionsv1.JSON{
			Raw: []byte(`{"clusterRole":"admin","namespaceSelector":{"matchExpressions":[{"key":"jita.axolotl.cloud/protected","operator":"DoesNotExist"},{"key":"kubernetes.io/metadata.name","operator":"NotIn","values":["excluded-ns"]}]}}`),
		},
	})

	for _, ns := range []*corev1.Namespace{
		{ObjectMeta: metav1.ObjectMeta{Name: "protected-ns", Labels: map[string]string{"jita.axolotl.cloud/protected": "true"}}},
		{ObjectMeta: metav1.ObjectMeta{Name: "excluded-ns"}},
	} {
		if err := e.admin.Create(e.ctx, ns); err != nil {
			t.Fatalf("create namespace %s: %v", ns.Name, err)
		}
	}

	// Admission can't read namespace labels, so requests for protected or
	// excluded namespaces pass admission and are denied by the controller
	// before anyone approves them.
	for _, target := range []string{"protected-ns", "excluded-ns"} {
		key := e.create(t, v1alpha1.AccessRequestSpec{Grant: "unprotected-admin", Target: target})
		denied := e.waitPhase(t, key, v1alpha1.PhaseDenied)
		cond := meta.FindStatusCondition(denied.Status.Conditions, v1alpha1.ConditionGranted)
		if cond == nil || cond.Reason != "ProviderValidationFailed" || !strings.Contains(cond.Message, "namespaceSelector") {
			t.Fatalf("target %s: expected ProviderValidationFailed mentioning namespaceSelector, got %+v", target, cond)
		}
	}
}
