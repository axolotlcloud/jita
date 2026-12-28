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
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/rest"
	"k8s.io/client-go/util/retry"
	"sigs.k8s.io/controller-runtime/pkg/client"

	"github.com/axolotlcloud/jita/api/v1alpha1"
	"github.com/axolotlcloud/jita/internal/admissiontest"
	"github.com/axolotlcloud/jita/internal/catalog"
	k8sprovider "github.com/axolotlcloud/jita/pkg/provider/kubernetes"
)

// policyEnv runs the shipped AccessCatalog and admission policy together with
// a kubernetes provider controller, so tests see what a real cluster enforces.
type policyEnv struct {
	ctx          context.Context
	cfg          *rest.Config
	scheme       *runtime.Scheme
	admin        client.Client
	requester    client.Client
	requesterUID string
	alice        client.Client
	controller   client.Client
}

func startPolicyEnv(t *testing.T, pendingTimeout time.Duration, extraGrants ...v1alpha1.CatalogGrant) *policyEnv {
	t.Helper()
	cfg, admin, scheme := startTestEnv(t)
	ctx := context.Background()

	var ac v1alpha1.AccessCatalog
	applyManifestYAML(t, ctx, admin, filepath.Join("..", "..", "examples", "accesscatalog.yaml"), &ac)
	ac.Spec.Grants = append(ac.Spec.Grants, extraGrants...)
	ac.Spec.Approvers = append(ac.Spec.Approvers, testApprovers()...)
	if err := admin.Update(ctx, &ac); err != nil {
		t.Fatalf("add grants and approvers to the AccessCatalog: %v", err)
	}
	var k8sAP v1alpha1.AccessProvider
	applyManifestYAML(t, ctx, admin, filepath.Join("..", "..", "deploy", "controller", "accessprovider.yaml"), &k8sAP)
	var ssoSrc v1alpha1.IdentitySource
	applyManifestYAML(t, ctx, admin, filepath.Join("..", "..", "examples", "identitysource.yaml"), &ssoSrc)

	applyPolicies(t, ctx, admin)
	waitForVAPActive(t, ctx, admin)

	startControllerWithSync(t, cfg, scheme, pendingTimeout, true, k8sprovider.New())
	waitUntil(t, 15*time.Second, "AccessCatalog status.providers and AccessProvider status populated", func() bool {
		var curAC v1alpha1.AccessCatalog
		var curAP v1alpha1.AccessProvider
		return admin.Get(ctx, types.NamespacedName{Name: "default"}, &curAC) == nil &&
			curAC.Status.Providers["kubernetes"].Username != "" &&
			curAC.Status.Sources["sso"] != "" &&
			admin.Get(ctx, types.NamespacedName{Name: "kubernetes"}, &curAP) == nil &&
			len(curAP.Status.Grants) > 0
	})

	reqUID := saUID(t, ctx, admin, testRequester)
	return &policyEnv{
		ctx:          ctx,
		cfg:          cfg,
		scheme:       scheme,
		admin:        admin,
		requester:    impersonatedClientWithUID(t, cfg, scheme, testRequesterUsername, reqUID, "system:masters"),
		requesterUID: reqUID,
		alice:        impersonatedClient(t, cfg, scheme, "alice", "system:masters"),
		controller:   impersonatedClient(t, cfg, scheme, testControllerUsername, "system:masters"),
	}
}

func (e *policyEnv) create(t *testing.T, spec v1alpha1.AccessRequestSpec) types.NamespacedName {
	t.Helper()
	spec.Requester = testRequester
	if spec.RequesterUID == "" {
		spec.RequesterUID = e.requesterUID
	}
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
			ap.RecordedBy = user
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

	t.Run("foreground deletion revokes the grant and completes", func(t *testing.T) {
		key := e.create(t, v1alpha1.AccessRequestSpec{Grant: "pod-exec", Target: "app"})
		e.waitPhase(t, key, v1alpha1.PhasePending)
		if err := e.writeStatus(t, e.alice, key, approveAs("kubernetes:alice")); err != nil {
			t.Fatalf("approve: %v", err)
		}
		ar := e.waitPhase(t, key, v1alpha1.PhaseGranted)
		binding := types.NamespacedName{Namespace: ar.Spec.Target, Name: ar.Status.GrantRef}
		if err := e.admin.Get(e.ctx, binding, &rbacv1.RoleBinding{}); err != nil {
			t.Fatalf("get active binding: %v", err)
		}
		if err := e.admin.Delete(e.ctx, &ar, client.PropagationPolicy(metav1.DeletePropagationForeground)); err != nil {
			t.Fatalf("foreground delete: %v", err)
		}
		ar = e.waitPhase(t, key, v1alpha1.PhaseRevoked)
		if ar.DeletionTimestamp.IsZero() || len(ar.Finalizers) != 1 || ar.Finalizers[0] != metav1.FinalizerDeleteDependents {
			t.Fatalf("expected foreground deletion to be waiting on its finalizer, got %v", ar.Finalizers)
		}
		if err := e.admin.Get(e.ctx, binding, &rbacv1.RoleBinding{}); !apierrors.IsNotFound(err) {
			t.Fatalf("grant binding should be revoked before finalization, got %v", err)
		}

		// envtest has no garbage collector; send its finalizer patch through admission.
		gc := impersonatedClient(t, e.cfg, e.scheme, "system:serviceaccount:kube-system:generic-garbage-collector", "system:masters")
		patch := client.MergeFrom(ar.DeepCopy())
		ar.Finalizers = nil
		if err := gc.Patch(e.ctx, &ar, patch); err != nil {
			t.Fatalf("garbage collector removes foregroundDeletion: %v", err)
		}
		waitUntil(t, 10*time.Second, "foreground deletion completes", func() bool {
			return apierrors.IsNotFound(e.admin.Get(e.ctx, key, &v1alpha1.AccessRequest{}))
		})
	})

	t.Run("only a registered AccessProvider controller sets grantRef, grantedAt, expiresAt, and conditions", func(t *testing.T) {
		key := e.create(t, v1alpha1.AccessRequestSpec{Grant: "cluster-admin"})
		e.waitPhase(t, key, v1alpha1.PhasePending)

		farFuture := metav1.NewTime(time.Now().Add(365 * 24 * time.Hour))
		for name, mutate := range map[string]func(*v1alpha1.AccessRequest){
			"expiresAt": func(ar *v1alpha1.AccessRequest) { ar.Status.ExpiresAt = &farFuture },
			"grantedAt": func(ar *v1alpha1.AccessRequest) { ar.Status.GrantedAt = &farFuture },
			"grantRef":  func(ar *v1alpha1.AccessRequest) { ar.Status.GrantRef = "system:kube-scheduler" },
			"credential": func(ar *v1alpha1.AccessRequest) {
				ar.Status.Credential = &v1alpha1.CredentialRef{
					SecretRef: v1alpha1.SecretReference{Namespace: testRequester.Namespace, Name: "forged-credential"},
					Key:       "talosconfig",
				}
			},
			"conditions": func(ar *v1alpha1.AccessRequest) {
				meta.SetStatusCondition(&ar.Status.Conditions, metav1.Condition{Type: v1alpha1.ConditionGranted, Status: metav1.ConditionTrue, Reason: "Granted"})
			},
		} {
			err := e.writeStatus(t, e.alice, key, func(ar *v1alpha1.AccessRequest) {
				approveAs("kubernetes:alice")(ar)
				mutate(ar)
			})
			if err == nil || !strings.Contains(err.Error(), "only a registered AccessProvider controller for this request can set") {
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

	t.Run("status.credential.secretRef.namespace must match spec.requester.namespace", func(t *testing.T) {
		key := e.create(t, v1alpha1.AccessRequestSpec{Grant: "pod-exec", Target: "app"})
		e.waitPhase(t, key, v1alpha1.PhasePending)

		if err := e.writeStatus(t, e.controller, key, func(ar *v1alpha1.AccessRequest) {
			ar.Status.Credential = &v1alpha1.CredentialRef{
				SecretRef: v1alpha1.SecretReference{Namespace: testRequester.Namespace, Name: "same-namespace-credential"},
				Key:       "talosconfig",
			}
		}); err != nil {
			t.Fatalf("registered controller writing a same-namespace credential should be accepted: %v", err)
		}
		wantRejected(t, e.writeStatus(t, e.controller, key, func(ar *v1alpha1.AccessRequest) {
			ar.Status.Credential = &v1alpha1.CredentialRef{
				SecretRef: v1alpha1.SecretReference{Namespace: "other", Name: "foreign-credential"},
				Key:       "talosconfig",
			}
		}), "status.credential.secretRef.namespace must match spec.requester.namespace")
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
		}), "only a registered AccessProvider controller for this request can set")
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

	t.Run("status.decision can only be set when denying or revoking", func(t *testing.T) {
		key := e.create(t, v1alpha1.AccessRequestSpec{Grant: "pod-exec", Target: "app"})
		e.waitPhase(t, key, v1alpha1.PhasePending)

		wantRejected(t, e.writeStatus(t, e.alice, key, func(ar *v1alpha1.AccessRequest) {
			approveAs("kubernetes:alice")(ar)
			ar.Status.Decision = &v1alpha1.Decision{
				By:    "kubernetes:alice",
				At:    metav1.NewTime(time.Now()),
				Entry: "alice",
			}
		}), "status.decision can only be set when denying or revoking")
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

	t.Run("only jita-controller may update AccessCatalog status.providers, status.sources, and status.conditions", func(t *testing.T) {
		var ac v1alpha1.AccessCatalog
		if err := e.alice.Get(e.ctx, types.NamespacedName{Name: "default"}, &ac); err != nil {
			t.Fatalf("get AccessCatalog: %v", err)
		}
		ac.Status.Sources["evil"] = "system:serviceaccount:default:evil"
		wantRejected(t, e.alice.Status().Update(e.ctx, &ac), "only jita-controller may update AccessCatalog status.providers, status.sources, and status.conditions")
	})

	t.Run("provider controller authority is scoped to its own requests and status.provider is immutable", func(t *testing.T) {
		otherProviderSA := v1alpha1.ServiceAccountReference{Namespace: "jita-system", Name: "other-provider-ctrl"}
		otherAP := &v1alpha1.AccessProvider{
			ObjectMeta: metav1.ObjectMeta{Name: "other-provider"},
			Spec: v1alpha1.AccessProviderSpec{
				ServiceAccount: otherProviderSA,
				Target:         v1alpha1.AccessProviderTarget{Modes: []v1alpha1.TargetMode{v1alpha1.TargetRequired}},
			},
		}
		if err := e.admin.Create(e.ctx, otherAP); err != nil {
			t.Fatalf("create other-provider AccessProvider: %v", err)
		}
		waitUntil(t, 10*time.Second, "other-provider synced to AccessCatalog status.providers", func() bool {
			var ac v1alpha1.AccessCatalog
			return e.admin.Get(e.ctx, types.NamespacedName{Name: "default"}, &ac) == nil &&
				ac.Status.Providers["other-provider"].Username == saUsername(otherProviderSA)
		})
		otherCtrl := impersonatedClient(t, e.cfg, e.scheme, saUsername(otherProviderSA), "system:masters")

		// Before provisioning: other-provider cannot write controller-owned fields
		// or phases on a kubernetes grant request.
		pending := e.create(t, v1alpha1.AccessRequestSpec{Grant: "pod-exec", Target: "app"})
		e.waitPhase(t, pending, v1alpha1.PhasePending)

		wantRejected(t, e.writeStatus(t, otherCtrl, pending, func(ar *v1alpha1.AccessRequest) {
			ar.Status.Phase = v1alpha1.PhaseDenied
		}), "only approvers in the default AccessCatalog may deny")
		wantRejected(t, e.writeStatus(t, otherCtrl, pending, func(ar *v1alpha1.AccessRequest) {
			ar.Status.Phase = v1alpha1.PhaseGranted
		}), "approvers may only")
		wantRejected(t, e.writeStatus(t, otherCtrl, pending, func(ar *v1alpha1.AccessRequest) {
			ar.Status.Provider = "other-provider"
		}), "status.provider is immutable")
		wantRejected(t, e.writeStatus(t, otherCtrl, pending, func(ar *v1alpha1.AccessRequest) {
			ar.Status.GrantRef = "forged-ref"
		}), "only a registered AccessProvider controller for this request")
		// A registered provider controller also cannot append status.approvals.
		wantRejected(t, e.writeStatus(t, otherCtrl, pending, func(ar *v1alpha1.AccessRequest) {
			ar.Status.Approvals = append(ar.Status.Approvals, v1alpha1.Approval{
				By:         "kubernetes:" + saUsername(otherProviderSA),
				RecordedBy: saUsername(otherProviderSA),
				At:         metav1.Now(),
				Entry:      "alice",
				Claims:     map[string]v1alpha1.ClaimRecord{"username": {Matched: saUsername(otherProviderSA)}},
			})
		}), "append a single approval")

		// Approve and let kubernetes controller grant it.
		if err := e.writeStatus(t, e.alice, pending, approveAs("kubernetes:alice")); err != nil {
			t.Fatalf("approve: %v", err)
		}
		granted := e.waitPhase(t, pending, v1alpha1.PhaseGranted)
		if granted.Status.Provider != "kubernetes" {
			t.Fatalf("status.provider = %q, want kubernetes", granted.Status.Provider)
		}

		// After provisioning: other-provider still cannot touch it.
		wantRejected(t, e.writeStatus(t, otherCtrl, pending, func(ar *v1alpha1.AccessRequest) {
			ar.Status.Phase = v1alpha1.PhaseRevoked
		}), "only approvers in the default AccessCatalog may deny or revoke")
		wantRejected(t, e.writeStatus(t, otherCtrl, pending, func(ar *v1alpha1.AccessRequest) {
			ar.Status.Phase = v1alpha1.PhaseExpired
		}), "approvers may only")

		// And kubernetes controller itself cannot mutate status.provider once set.
		wantRejected(t, e.writeStatus(t, e.controller, pending, func(ar *v1alpha1.AccessRequest) {
			ar.Status.Provider = "other-provider"
		}), "immutable")
		wantRejected(t, e.writeStatus(t, e.controller, pending, func(ar *v1alpha1.AccessRequest) {
			ar.Status.Provider = ""
		}), "immutable")
	})

	t.Run("recordedBy must match request.userInfo.username for Kubernetes and external approvals", func(t *testing.T) {
		key := e.create(t, v1alpha1.AccessRequestSpec{Grant: "pod-exec", Target: "app"})
		e.waitPhase(t, key, v1alpha1.PhasePending)

		// Alice cannot record another writer in recordedBy.
		wantRejected(t, e.writeStatus(t, e.alice, key, func(ar *v1alpha1.AccessRequest) {
			ap := aliceApproval(time.Now())
			ap.RecordedBy = webUsername
			ar.Status.Approvals = append(ar.Status.Approvals, ap)
		}), "recordedBy")

		// jita-web cannot record another writer in recordedBy.
		webClient := impersonatedClient(t, e.cfg, e.scheme, webUsername, "system:masters")
		wantRejected(t, e.writeStatus(t, webClient, key, func(ar *v1alpha1.AccessRequest) {
			ar.Status.Approvals = append(ar.Status.Approvals, v1alpha1.Approval{
				By:         testSource + ":sub-erin",
				RecordedBy: "alice",
				At:         metav1.Now(),
				Entry:      "sso-erin",
				Claims:     map[string]v1alpha1.ClaimRecord{"sub": {Matched: "sub-erin"}},
			})
		}), "recordedBy")

		// jita-web with matching recordedBy succeeds.
		if err := e.writeStatus(t, webClient, key, func(ar *v1alpha1.AccessRequest) {
			ar.Status.Approvals = append(ar.Status.Approvals, v1alpha1.Approval{
				By:         testSource + ":sub-erin",
				RecordedBy: webUsername,
				At:         metav1.Now(),
				Entry:      "sso-erin",
				Claims:     map[string]v1alpha1.ClaimRecord{"sub": {Matched: "sub-erin"}},
			})
		}); err != nil {
			t.Fatalf("expected web approval with matching recordedBy to succeed: %v", err)
		}
	})

	t.Run("spec.requesterUID must match request.userInfo.uid on create and stays immutable on release", func(t *testing.T) {
		wrongUID := &v1alpha1.AccessRequest{
			ObjectMeta: metav1.ObjectMeta{GenerateName: "wrong-uid-", Namespace: "jita"},
			Spec: v1alpha1.AccessRequestSpec{
				Requester:    testRequester,
				RequesterUID: "00000000-0000-0000-0000-000000000000",
				Subject:      testRequesterSubject(),
				Grant:        "pod-exec",
				Target:       "app",
				Reason:       "forged uid",
			},
		}
		wantRejected(t, e.requester.Create(e.ctx, wrongUID), "spec.requesterUID")

		key := e.create(t, v1alpha1.AccessRequestSpec{Grant: "pod-exec", Target: "app"})
		ar := e.waitPhase(t, key, v1alpha1.PhasePending)
		patch := client.RawPatch(types.MergePatchType, []byte(`{"spec":{"requesterUID":"00000000-0000-0000-0000-000000000000","released":true}}`))
		wantRejected(t, e.requester.Patch(e.ctx, ar.DeepCopy(), patch), "immutable")
	})

	t.Run("status.approvedAt is controller-only and immutable once set", func(t *testing.T) {
		key := e.create(t, v1alpha1.AccessRequestSpec{Grant: "pod-exec", Target: "app"})
		e.waitPhase(t, key, v1alpha1.PhasePending)

		ts := metav1.NewTime(time.Now().UTC().Truncate(time.Second))
		// Approver cannot set status.approvedAt.
		wantRejected(t, e.writeStatus(t, e.alice, key, func(ar *v1alpha1.AccessRequest) {
			ar.Status.ApprovedAt = &ts
		}), "only a registered AccessProvider controller for this request can set status.approvedAt")

		// Approve and wait for controller to grant (which sets status.approvedAt
		// during Pending -> Approved).
		if err := e.writeStatus(t, e.alice, key, approveAs("kubernetes:alice")); err != nil {
			t.Fatalf("approve: %v", err)
		}
		granted := e.waitPhase(t, key, v1alpha1.PhaseGranted)
		if granted.Status.ApprovedAt == nil {
			t.Fatal("expected controller to set status.approvedAt on Pending -> Approved")
		}

		// Even the controller cannot mutate or clear status.approvedAt once set.
		later := metav1.NewTime(granted.Status.ApprovedAt.Add(time.Minute))
		wantRejected(t, e.writeStatus(t, e.controller, key, func(ar *v1alpha1.AccessRequest) {
			ar.Status.ApprovedAt = &later
		}), "immutable")
		wantRejected(t, e.writeStatus(t, e.controller, key, func(ar *v1alpha1.AccessRequest) {
			ar.Status.ApprovedAt = nil
		}), "immutable")
	})

	t.Run("AccessCatalog status.conditions is protected by jita-accesscatalog-status", func(t *testing.T) {
		var ac v1alpha1.AccessCatalog
		if err := e.admin.Get(e.ctx, types.NamespacedName{Name: v1alpha1.DefaultAccessCatalogName}, &ac); err != nil {
			t.Fatalf("get catalog: %v", err)
		}
		tampered := ac.DeepCopy()
		meta.SetStatusCondition(&tampered.Status.Conditions, metav1.Condition{
			Type:               v1alpha1.ConditionProvidersSynced,
			Status:             metav1.ConditionFalse,
			ObservedGeneration: ac.Generation,
			Reason:             "Spoofed",
			Message:            "tampered by non-controller",
		})
		wantRejected(t, e.alice.Status().Update(e.ctx, tampered), "only jita-controller")
	})

	t.Run("ownerless request whose grant was removed can be ended only by jita-controller", func(t *testing.T) {
		otherCtrl := impersonatedClient(t, e.cfg, e.scheme, "system:serviceaccount:jita-system:other-controller", "system:masters")

		// Add a disposable grant to the catalog so we can create requests and then remove it.
		const tempGrant = "temp-cleanup-grant"
		var catalogRV string
		addGrant := func() {
			err := retry.RetryOnConflict(retry.DefaultRetry, func() error {
				var ac v1alpha1.AccessCatalog
				if err := e.admin.Get(e.ctx, types.NamespacedName{Name: v1alpha1.DefaultAccessCatalogName}, &ac); err != nil {
					return err
				}
				ac.Spec.Grants = append(ac.Spec.Grants, v1alpha1.CatalogGrant{
					Name:            tempGrant,
					Provider:        k8sprovider.ProviderName,
					DefaultDuration: metav1.Duration{Duration: 15 * time.Minute},
					MaxDuration:     metav1.Duration{Duration: time.Hour},
					Target:          v1alpha1.TargetRequired,
					Config:          &apiextensionsv1.JSON{Raw: []byte(`{"clusterRole":"jita-pod-exec"}`)},
				})
				if err := e.admin.Update(e.ctx, &ac); err != nil {
					return err
				}
				catalogRV = ac.ResourceVersion
				return nil
			})
			if err != nil {
				t.Fatalf("add temp grant: %v", err)
			}
			// The requester can only create requests for the grant once
			// jita-accessrequest evaluates the catalog that has it.
			if err := admissiontest.WaitForAccessCatalogParam(e.ctx, e.admin, catalogRV, 10*time.Second); err != nil {
				t.Fatal(err)
			}
			waitUntil(t, 10*time.Second, "temp grant accepted", func() bool {
				var ac v1alpha1.AccessCatalog
				var ap v1alpha1.AccessProvider
				if e.admin.Get(e.ctx, types.NamespacedName{Name: v1alpha1.DefaultAccessCatalogName}, &ac) != nil ||
					e.admin.Get(e.ctx, types.NamespacedName{Name: k8sprovider.ProviderName}, &ap) != nil {
					return false
				}
				if g, ok := catalog.FindGrant(&ac, tempGrant); ok {
					accepted, _, _ := catalog.GrantAccepted(&ap, g, &ac)
					return accepted
				}
				return false
			})
		}
		removeGrant := func() {
			err := retry.RetryOnConflict(retry.DefaultRetry, func() error {
				var ac v1alpha1.AccessCatalog
				if err := e.admin.Get(e.ctx, types.NamespacedName{Name: v1alpha1.DefaultAccessCatalogName}, &ac); err != nil {
					return err
				}
				filtered := ac.Spec.Grants[:0]
				for _, g := range ac.Spec.Grants {
					if g.Name != tempGrant {
						filtered = append(filtered, g)
					}
				}
				ac.Spec.Grants = filtered
				if err := e.admin.Update(e.ctx, &ac); err != nil {
					return err
				}
				catalogRV = ac.ResourceVersion
				return nil
			})
			if err != nil {
				t.Fatalf("remove temp grant: %v", err)
			}
		}

		addGrant()
		// Create four Pending requests (all ownerless: status.provider == "").
		keyRelease := e.create(t, v1alpha1.AccessRequestSpec{Grant: tempGrant, Target: "app"})
		keyExpire := e.create(t, v1alpha1.AccessRequestSpec{Grant: tempGrant, Target: "app"})
		keyDeny := e.create(t, v1alpha1.AccessRequestSpec{Grant: tempGrant, Target: "app"})
		keyGuard := e.create(t, v1alpha1.AccessRequestSpec{Grant: tempGrant, Target: "app"})
		for _, k := range []types.NamespacedName{keyRelease, keyExpire, keyDeny, keyGuard} {
			ar := e.waitPhase(t, k, v1alpha1.PhasePending)
			if ar.Status.Provider != "" {
				t.Fatalf("expected ownerless Pending request, got status.provider=%q", ar.Status.Provider)
			}
		}

		// Remove the grant from the AccessCatalog so all four requests are ownerless
		// and their grant no longer exists in the catalog.
		removeGrant()

		// Wait until jita-accessrequest evaluates the catalog without the
		// grant. Probing with a real write here would race: while admission
		// still sees the grant, jita-controller is keyGuard's provider and may
		// approve it, and the running controller then denies the grant-less
		// request, so the writes below would no longer be decisions.
		if err := admissiontest.WaitForAccessCatalogParam(e.ctx, e.admin, catalogRV, 10*time.Second); err != nil {
			t.Fatal(err)
		}
		if ar := e.get(t, keyGuard); ar.Status.Phase != v1alpha1.PhasePending || ar.Status.Provider != "" {
			t.Fatalf("keyGuard must still be an ownerless Pending request, got phase=%q provider=%q", ar.Status.Phase, ar.Status.Provider)
		}

		// Another registered provider cannot end the ownerless request.
		wantRejected(t, e.writeStatus(t, otherCtrl, keyGuard, func(ar *v1alpha1.AccessRequest) {
			ar.Status.Phase = v1alpha1.PhaseDenied
		}), "only approvers in the default AccessCatalog may deny or revoke")
		wantRejected(t, e.writeStatus(t, otherCtrl, keyGuard, func(ar *v1alpha1.AccessRequest) {
			ar.Status.Phase = v1alpha1.PhaseExpired
		}), "approvers may only")

		// jita-controller cannot abuse the narrow escape hatch to approve, grant,
		// or set status.provider / status.grantRef / status.approvedAt.
		wantRejected(t, e.writeStatus(t, e.controller, keyGuard, func(ar *v1alpha1.AccessRequest) {
			ar.Status.Phase = v1alpha1.PhaseApproved
		}), "approvers may only")
		wantRejected(t, e.writeStatus(t, e.controller, keyGuard, func(ar *v1alpha1.AccessRequest) {
			ar.Status.Phase = v1alpha1.PhaseDenied
			ar.Status.Provider = k8sprovider.ProviderName
		}), "only approvers in the default AccessCatalog may deny or revoke")
		ts := metav1.NewTime(time.Now().UTC().Truncate(time.Second))
		wantRejected(t, e.writeStatus(t, e.controller, keyGuard, func(ar *v1alpha1.AccessRequest) {
			ar.Status.Phase = v1alpha1.PhaseDenied
			ar.Status.ApprovedAt = &ts
		}), "only approvers in the default AccessCatalog may deny or revoke")

		// jita-controller CAN end ownerless requests as Expired or Denied with its condition.
		if err := e.writeStatus(t, e.controller, keyExpire, func(ar *v1alpha1.AccessRequest) {
			ar.Status.Phase = v1alpha1.PhaseExpired
			meta.SetStatusCondition(&ar.Status.Conditions, metav1.Condition{
				Type:               v1alpha1.ConditionGranted,
				Status:             metav1.ConditionFalse,
				ObservedGeneration: ar.Generation,
				Reason:             "ApprovalTimedOut",
				Message:            "request expired without approval",
			})
		}); err != nil {
			t.Fatalf("jita-controller ending ownerless request as Expired failed: %v", err)
		}
		if err := e.writeStatus(t, e.controller, keyDeny, func(ar *v1alpha1.AccessRequest) {
			ar.Status.Phase = v1alpha1.PhaseDenied
			meta.SetStatusCondition(&ar.Status.Conditions, metav1.Condition{
				Type:               v1alpha1.ConditionGranted,
				Status:             metav1.ConditionFalse,
				ObservedGeneration: ar.Generation,
				Reason:             "GrantRemoved",
				Message:            "grant no longer exists in AccessCatalog",
			})
		}); err != nil {
			t.Fatalf("jita-controller ending ownerless request as Denied failed: %v", err)
		}

		// Live end-to-end path: requester releases keyRelease while its grant is
		// missing, and the running jita-controller transitions it to Released!
		var relAR v1alpha1.AccessRequest
		if err := e.admin.Get(e.ctx, keyRelease, &relAR); err != nil {
			t.Fatalf("get keyRelease: %v", err)
		}
		relAR.Spec.Released = true
		if err := e.requester.Update(e.ctx, &relAR); err != nil {
			t.Fatalf("requester release ownerless request: %v", err)
		}
		released := e.waitPhase(t, keyRelease, v1alpha1.PhaseReleased)
		if cond := meta.FindStatusCondition(released.Status.Conditions, v1alpha1.ConditionGranted); cond == nil || cond.Reason != "Released" {
			t.Fatalf("released ownerless request condition = %+v, want Reason=Released", cond)
		}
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

	// Sample catalog grants exclude jita, jita-system, kube-system, and protected namespaces via namespaceSelector.
	for _, target := range []string{"jita", "jita-system", "kube-system", "protected-ns"} {
		key := e.create(t, v1alpha1.AccessRequestSpec{Grant: "pod-exec", Target: target})
		denied := e.waitPhase(t, key, v1alpha1.PhaseDenied)
		cond := meta.FindStatusCondition(denied.Status.Conditions, v1alpha1.ConditionGranted)
		if cond == nil || cond.Reason != "ProviderValidationFailed" || !strings.Contains(cond.Message, "namespaceSelector") {
			t.Fatalf("pod-exec target %s: expected ProviderValidationFailed mentioning namespaceSelector, got %+v", target, cond)
		}
	}
}
