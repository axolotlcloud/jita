package controller

import (
	"context"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	eventsv1 "k8s.io/api/events/v1"
	rbacv1 "k8s.io/api/rbac/v1"
	apiextensionsv1 "k8s.io/apiextensions-apiserver/pkg/apis/apiextensions/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/util/retry"
	"sigs.k8s.io/controller-runtime/pkg/client"

	"github.com/axolotlcloud/jita/api/v1alpha1"
	k8sprovider "github.com/axolotlcloud/jita/pkg/provider/kubernetes"
)

// catalogEnv runs a kubernetes provider controller against the shipped
// AccessCatalog, without the admission policy, so tests can edit or delete
// the catalog under active grants.
type catalogEnv struct {
	ctx          context.Context
	c            client.Client
	requesterUID string
}

func startCatalogEnv(t *testing.T, extraGrants ...v1alpha1.CatalogGrant) *catalogEnv {
	t.Helper()
	cfg, c, scheme := startTestEnv(t)
	ctx := context.Background()
	var ac v1alpha1.AccessCatalog
	applyManifestYAML(t, ctx, c, filepath.Join("..", "..", "config", "accesscatalog", "accesscatalog.yaml"), &ac)
	ac.Spec.Grants = append(ac.Spec.Grants, extraGrants...)
	ac.Spec.Approvers = append(ac.Spec.Approvers, testApprovers()...)
	if err := c.Update(ctx, &ac); err != nil {
		t.Fatalf("add grants and approvers to the AccessCatalog: %v", err)
	}
	var k8sAP v1alpha1.AccessProvider
	applyManifestYAML(t, ctx, c, filepath.Join("..", "..", "config", "controller", "accessprovider.yaml"), &k8sAP)
	ssoSrc := &v1alpha1.IdentitySource{
		ObjectMeta: metav1.ObjectMeta{Name: testSource},
		Spec: v1alpha1.IdentitySourceSpec{
			ServiceAccount: v1alpha1.ServiceAccountReference{Namespace: "jita-system", Name: "jita-web"},
		},
	}
	if err := c.Create(ctx, ssoSrc); err != nil {
		t.Fatalf("create sso IdentitySource: %v", err)
	}
	startControllerWithSync(t, cfg, scheme, time.Hour, true, k8sprovider.New())
	waitUntil(t, 15*time.Second, "kubernetes AccessProvider status and catalog sources populated", func() bool {
		var ap v1alpha1.AccessProvider
		var curAC v1alpha1.AccessCatalog
		return c.Get(ctx, types.NamespacedName{Name: "kubernetes"}, &ap) == nil &&
			len(ap.Status.Grants) > 0 &&
			c.Get(ctx, types.NamespacedName{Name: v1alpha1.DefaultAccessCatalogName}, &curAC) == nil &&
			curAC.Status.Sources[testSource] == webUsername
	})
	return &catalogEnv{ctx: ctx, c: c, requesterUID: saUID(t, ctx, c, testRequester)}
}

func (e *catalogEnv) request(t *testing.T, grant, target string, d time.Duration) types.NamespacedName {
	t.Helper()
	ar := &v1alpha1.AccessRequest{
		ObjectMeta: metav1.ObjectMeta{GenerateName: grant + "-", Namespace: "jita"},
		Spec: v1alpha1.AccessRequestSpec{
			Requester:    testRequester,
			RequesterUID: e.requesterUID,
			Subject:      testRequesterSubject(),
			Grant:        grant,
			Target:       target,
			Duration:     dur(d),
			Reason:       "test",
		},
	}
	if err := e.c.Create(e.ctx, ar); err != nil {
		t.Fatalf("create request: %v", err)
	}
	key := client.ObjectKeyFromObject(ar)
	e.wait(t, key, v1alpha1.PhasePending, "")
	return key
}

func (e *catalogEnv) approve(t *testing.T, key types.NamespacedName) {
	t.Helper()
	err := retry.RetryOnConflict(retry.DefaultRetry, func() error {
		var ar v1alpha1.AccessRequest
		if err := e.c.Get(e.ctx, key, &ar); err != nil {
			return err
		}
		ar.Status.Approvals = append(ar.Status.Approvals, aliceApproval(time.Now()))
		return e.c.Status().Update(e.ctx, &ar)
	})
	if err != nil {
		t.Fatalf("approve: %v", err)
	}
}

func (e *catalogEnv) grant(t *testing.T, grant, target string, d time.Duration) v1alpha1.AccessRequest {
	t.Helper()
	key := e.request(t, grant, target, d)
	e.approve(t, key)
	return e.wait(t, key, v1alpha1.PhaseGranted, "")
}

// wait waits for phase and, if reason isn't empty, the Granted condition's reason.
func (e *catalogEnv) wait(t *testing.T, key types.NamespacedName, phase v1alpha1.Phase, reason string) v1alpha1.AccessRequest {
	t.Helper()
	var ar v1alpha1.AccessRequest
	waitUntil(t, 15*time.Second, "phase "+string(phase)+" "+reason, func() bool {
		if e.c.Get(e.ctx, key, &ar) != nil || ar.Status.Phase != phase {
			return false
		}
		cond := meta.FindStatusCondition(ar.Status.Conditions, v1alpha1.ConditionGranted)
		return reason == "" || (cond != nil && cond.Reason == reason)
	})
	return ar
}

func (e *catalogEnv) editCatalog(t *testing.T, mutate func(*v1alpha1.AccessCatalog)) {
	t.Helper()
	err := retry.RetryOnConflict(retry.DefaultRetry, func() error {
		var ac v1alpha1.AccessCatalog
		if err := e.c.Get(e.ctx, types.NamespacedName{Name: v1alpha1.DefaultAccessCatalogName}, &ac); err != nil {
			return err
		}
		mutate(&ac)
		return e.c.Update(e.ctx, &ac)
	})
	if err != nil {
		t.Fatalf("edit AccessCatalog: %v", err)
	}
}

func (e *catalogEnv) waitBindingGone(t *testing.T, ar v1alpha1.AccessRequest) {
	t.Helper()
	key := types.NamespacedName{Namespace: ar.Spec.Target, Name: ar.Status.GrantRef}
	waitUntil(t, 15*time.Second, "binding "+key.String()+" deleted", func() bool {
		var obj client.Object = &rbacv1.RoleBinding{}
		if ar.Spec.Target == "" {
			obj = &rbacv1.ClusterRoleBinding{}
		}
		return apierrors.IsNotFound(e.c.Get(e.ctx, key, obj))
	})
}

func TestCatalogDeletion(t *testing.T) {
	e := startCatalogEnv(t)

	t.Run("deleting the catalog revokes Granted requests and denies Approved ones", func(t *testing.T) {
		granted := e.grant(t, "pod-exec", "app", 30*time.Minute)
		pending := e.request(t, "pod-exec", "app", 30*time.Minute)

		var ac v1alpha1.AccessCatalog
		if err := e.c.Get(e.ctx, types.NamespacedName{Name: v1alpha1.DefaultAccessCatalogName}, &ac); err != nil {
			t.Fatalf("get AccessCatalog: %v", err)
		}
		if err := e.c.Delete(e.ctx, &ac); err != nil {
			t.Fatalf("delete AccessCatalog: %v", err)
		}

		e.wait(t, client.ObjectKeyFromObject(&granted), v1alpha1.PhaseRevoked, ReasonCatalogMissing)
		e.waitBindingGone(t, granted)

		e.approve(t, pending)
		e.wait(t, pending, v1alpha1.PhaseDenied, ReasonCatalogMissing)
	})
}

func TestCatalogChanges(t *testing.T) {
	e := startCatalogEnv(t)

	editGrant := func(t *testing.T, name string, mutate func(*v1alpha1.CatalogGrant)) {
		t.Helper()
		e.editCatalog(t, func(ac *v1alpha1.AccessCatalog) {
			for i := range ac.Spec.Grants {
				if ac.Spec.Grants[i].Name == name {
					mutate(&ac.Spec.Grants[i])
				}
			}
		})
	}
	wantRevoked := func(t *testing.T, granted v1alpha1.AccessRequest) {
		t.Helper()
		e.wait(t, client.ObjectKeyFromObject(&granted), v1alpha1.PhaseRevoked, ReasonCatalogChanged)
		e.waitBindingGone(t, granted)
	}

	t.Run("changing a grant's provider revokes it through the provider that granted it", func(t *testing.T) {
		granted := e.grant(t, "pod-operator", "app", 30*time.Minute)
		if granted.Status.Provider != k8sprovider.ProviderName {
			t.Fatalf("status.provider = %q, want %q", granted.Status.Provider, k8sprovider.ProviderName)
		}
		editGrant(t, "pod-operator", func(g *v1alpha1.CatalogGrant) { g.Provider = "another-provider" })
		wantRevoked(t, granted)
	})

	t.Run("changing a grant's role revokes its active grants", func(t *testing.T) {
		granted := e.grant(t, "namespace-admin", "app", 30*time.Minute)
		editGrant(t, "namespace-admin", func(g *v1alpha1.CatalogGrant) {
			g.Config = &apiextensionsv1.JSON{Raw: []byte(`{"clusterRole":"view"}`)}
		})
		wantRevoked(t, granted)
	})

	t.Run("narrowing namespaceSelector revokes active grants for excluded namespaces", func(t *testing.T) {
		granted := e.grant(t, "pod-exec", "app", 30*time.Minute)
		other := e.grant(t, "pod-exec", "other", 30*time.Minute)
		editGrant(t, "pod-exec", func(g *v1alpha1.CatalogGrant) {
			g.Config = &apiextensionsv1.JSON{
				Raw: []byte(`{"clusterRole":"jita-pod-exec","namespaceSelector":{"matchExpressions":[{"key":"kubernetes.io/metadata.name","operator":"NotIn","values":["app"]}]}}`),
			}
		})
		wantRevoked(t, granted)
		if cur := e.wait(t, client.ObjectKeyFromObject(&other), v1alpha1.PhaseGranted, ""); cur.Status.GrantRef == "" {
			t.Fatal("the grant for namespace other should stay Granted")
		}
	})

	t.Run("lowering maxDuration below the requested duration revokes", func(t *testing.T) {
		granted := e.grant(t, "secrets-reader", "app", time.Hour)
		editGrant(t, "secrets-reader", func(g *v1alpha1.CatalogGrant) {
			g.DefaultDuration = metav1.Duration{Duration: 10 * time.Minute}
			g.MaxDuration = metav1.Duration{Duration: 30 * time.Minute}
		})
		wantRevoked(t, granted)
	})

	t.Run("removing a grant revokes its active grants", func(t *testing.T) {
		granted := e.grant(t, "cluster-admin", "", 15*time.Minute)
		e.editCatalog(t, func(ac *v1alpha1.AccessCatalog) {
			ac.Spec.Grants = slices.DeleteFunc(ac.Spec.Grants, func(g v1alpha1.CatalogGrant) bool { return g.Name == "cluster-admin" })
		})
		wantRevoked(t, granted)
	})
}

func TestApproverRemoval(t *testing.T) {
	e := startCatalogEnv(t)
	granted := e.grant(t, "pod-exec", "app", 30*time.Minute)
	pending := e.request(t, "pod-exec", "app", 30*time.Minute)

	e.editCatalog(t, func(ac *v1alpha1.AccessCatalog) {
		ac.Spec.Approvers = slices.DeleteFunc(ac.Spec.Approvers, func(a v1alpha1.Approver) bool {
			return a.Source == "kubernetes" && len(a.When) == 1 && a.When[0].Claim == "username" && slices.Contains(a.When[0].Values, "alice")
		})
	})
	e.wait(t, client.ObjectKeyFromObject(&granted), v1alpha1.PhaseRevoked, ReasonApproverRemoved)
	e.waitBindingGone(t, granted)

	// An approval recorded by the removed approver is denied instead of granted.
	e.approve(t, pending)
	e.wait(t, pending, v1alpha1.PhaseDenied, ReasonApproverNotListed)
}

func TestNamespaceSelectorLifecycle(t *testing.T) {
	unprotectedGrant := v1alpha1.CatalogGrant{
		Name:            "unprotected-admin",
		Provider:        k8sprovider.ProviderName,
		DefaultDuration: metav1.Duration{Duration: 30 * time.Minute},
		MaxDuration:     metav1.Duration{Duration: time.Hour},
		Target:          v1alpha1.TargetRequired,
		Config: &apiextensionsv1.JSON{
			Raw: []byte(`{"clusterRole":"admin","namespaceSelector":{"matchExpressions":[{"key":"jita.axolotl.cloud/protected","operator":"DoesNotExist"},{"key":"kubernetes.io/metadata.name","operator":"NotIn","values":["kube-public","kube-node-lease","cilium-secrets"]}]}}`),
		},
	}
	labeledGrant := v1alpha1.CatalogGrant{
		Name:            "dev-admin",
		Provider:        k8sprovider.ProviderName,
		DefaultDuration: metav1.Duration{Duration: 30 * time.Minute},
		MaxDuration:     metav1.Duration{Duration: time.Hour},
		Target:          v1alpha1.TargetRequired,
		Config: &apiextensionsv1.JSON{
			Raw: []byte(`{"clusterRole":"admin","namespaceSelector":{"matchLabels":{"env":"dev"}}}`),
		},
	}

	e := startCatalogEnv(t, unprotectedGrant, labeledGrant)

	for _, ns := range []*corev1.Namespace{
		{ObjectMeta: metav1.ObjectMeta{Name: "protected-ns", Labels: map[string]string{"jita.axolotl.cloud/protected": "true"}}},
		{ObjectMeta: metav1.ObjectMeta{Name: "cilium-secrets"}},
		{ObjectMeta: metav1.ObjectMeta{Name: "dev-a", Labels: map[string]string{"env": "dev"}}},
		{ObjectMeta: metav1.ObjectMeta{Name: "dev-b"}},
	} {
		if err := e.c.Create(e.ctx, ns); err != nil {
			t.Fatalf("create namespace %s: %v", ns.Name, err)
		}
	}

	setLabels := func(t *testing.T, name string, lbls map[string]string) {
		t.Helper()
		err := retry.RetryOnConflict(retry.DefaultRetry, func() error {
			var ns corev1.Namespace
			if err := e.c.Get(e.ctx, types.NamespacedName{Name: name}, &ns); err != nil {
				return err
			}
			ns.Labels = lbls
			return e.c.Update(e.ctx, &ns)
		})
		if err != nil {
			t.Fatalf("update namespace %s labels: %v", name, err)
		}
	}

	t.Run("non-matching and missing namespaces are denied before approval with clear reasons", func(t *testing.T) {
		create := func(grant, target string) types.NamespacedName {
			ar := &v1alpha1.AccessRequest{
				ObjectMeta: metav1.ObjectMeta{GenerateName: grant + "-", Namespace: "jita"},
				Spec:       v1alpha1.AccessRequestSpec{Requester: testRequester, RequesterUID: e.requesterUID, Subject: testRequesterSubject(), Grant: grant, Target: target, Duration: dur(30 * time.Minute), Reason: "test"},
			}
			if err := e.c.Create(e.ctx, ar); err != nil {
				t.Fatalf("create request: %v", err)
			}
			return client.ObjectKeyFromObject(ar)
		}

		nonMatching := create("unprotected-admin", "protected-ns")
		denied := e.wait(t, nonMatching, v1alpha1.PhaseDenied, "ProviderValidationFailed")
		cond := meta.FindStatusCondition(denied.Status.Conditions, v1alpha1.ConditionGranted)
		if cond == nil || !strings.Contains(cond.Message, "namespaceSelector") {
			t.Fatalf("expected denial message mentioning namespaceSelector, got %+v", cond)
		}

		missing := create("unprotected-admin", "does-not-exist")
		deniedMissing := e.wait(t, missing, v1alpha1.PhaseDenied, "ProviderValidationFailed")
		cond = meta.FindStatusCondition(deniedMissing.Status.Conditions, v1alpha1.ConditionGranted)
		if cond == nil || !strings.Contains(cond.Message, "does not exist") {
			t.Fatalf("expected denial message mentioning missing namespace, got %+v", cond)
		}

		// Excluded by kubernetes.io/metadata.name NotIn: denied before approval.
		excludedByName := create("unprotected-admin", "cilium-secrets")
		e.wait(t, excludedByName, v1alpha1.PhaseDenied, "ProviderValidationFailed")

		// Unlabeled namespace fails matchLabels selector: denied before approval.
		unlabeled := create("dev-admin", "dev-b")
		e.wait(t, unlabeled, v1alpha1.PhaseDenied, "ProviderValidationFailed")
	})

	t.Run("labeling a namespace as protected denies pending requests before approval", func(t *testing.T) {
		if err := e.c.Create(e.ctx, &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "pending-ns"}}); err != nil {
			t.Fatalf("create namespace pending-ns: %v", err)
		}
		pending := e.request(t, "unprotected-admin", "pending-ns", 30*time.Minute)

		setLabels(t, "pending-ns", map[string]string{"jita.axolotl.cloud/protected": "true"})

		denied := e.wait(t, pending, v1alpha1.PhaseDenied, "ProviderValidationFailed")
		cond := meta.FindStatusCondition(denied.Status.Conditions, v1alpha1.ConditionGranted)
		if cond == nil || !strings.Contains(cond.Message, "namespaceSelector") {
			t.Fatalf("expected denial message mentioning namespaceSelector, got %+v", cond)
		}
	})

	t.Run("labeling a namespace as protected revokes active grants there promptly", func(t *testing.T) {
		appGrant := e.grant(t, "unprotected-admin", "app", 30*time.Minute)
		otherGrant := e.grant(t, "unprotected-admin", "other", 30*time.Minute)

		setLabels(t, "app", map[string]string{"jita.axolotl.cloud/protected": "true"})

		revoked := e.wait(t, client.ObjectKeyFromObject(&appGrant), v1alpha1.PhaseRevoked, ReasonCatalogChanged)
		e.waitBindingGone(t, appGrant)
		cond := meta.FindStatusCondition(revoked.Status.Conditions, v1alpha1.ConditionGranted)
		if cond == nil || !strings.Contains(cond.Message, "namespaceSelector") {
			t.Fatalf("expected revocation message mentioning namespaceSelector, got %+v", cond)
		}
		if cur := e.wait(t, client.ObjectKeyFromObject(&otherGrant), v1alpha1.PhaseGranted, ""); cur.Status.GrantRef == "" {
			t.Fatal("grant for other namespace should stay Granted")
		}
	})

	t.Run("removing a required label while active revokes the grant promptly", func(t *testing.T) {
		granted := e.grant(t, "dev-admin", "dev-a", 30*time.Minute)

		setLabels(t, "dev-a", nil)

		revoked := e.wait(t, client.ObjectKeyFromObject(&granted), v1alpha1.PhaseRevoked, ReasonCatalogChanged)
		e.waitBindingGone(t, granted)
		cond := meta.FindStatusCondition(revoked.Status.Conditions, v1alpha1.ConditionGranted)
		if cond == nil || !strings.Contains(cond.Message, "namespaceSelector") {
			t.Fatalf("expected revocation message mentioning namespaceSelector, got %+v", cond)
		}
	})
}

func TestApproverGrantsNarrowed(t *testing.T) {
	e := startCatalogEnv(t)
	podGranted := e.grant(t, "pod-exec", "app", 30*time.Minute)
	secGranted := e.grant(t, "secrets-reader", "app", 30*time.Minute)
	secPending := e.request(t, "secrets-reader", "app", 30*time.Minute)

	// Restrict alice to pod-exec only: secrets-reader active grant is revoked
	// and pending approval is denied, while pod-exec stays active.
	e.editCatalog(t, func(ac *v1alpha1.AccessCatalog) {
		for i := range ac.Spec.Approvers {
			a := &ac.Spec.Approvers[i]
			if a.Source == "kubernetes" && len(a.When) == 1 && a.When[0].Claim == "username" && slices.Contains(a.When[0].Values, "alice") {
				a.Grants = []string{"pod-exec"}
			}
		}
	})
	e.wait(t, client.ObjectKeyFromObject(&secGranted), v1alpha1.PhaseRevoked, ReasonApproverRemoved)
	e.waitBindingGone(t, secGranted)
	if cur := e.wait(t, client.ObjectKeyFromObject(&podGranted), v1alpha1.PhaseGranted, ""); cur.Status.GrantRef == "" {
		t.Fatal("pod-exec grant should stay Granted when still in alice's grants")
	}

	e.approve(t, secPending)
	e.wait(t, secPending, v1alpha1.PhaseDenied, ReasonApproverNotListed)

	// Adding a second required condition to alice's entry revokes her active pod-exec grant.
	e.editCatalog(t, func(ac *v1alpha1.AccessCatalog) {
		for i := range ac.Spec.Approvers {
			a := &ac.Spec.Approvers[i]
			if a.Source == "kubernetes" && len(a.When) == 1 && a.When[0].Claim == "username" && slices.Contains(a.When[0].Values, "alice") {
				a.When = append(a.When, v1alpha1.ClaimCondition{Claim: "groups", Values: []string{"mfa-verified"}})
			}
		}
	})
	e.wait(t, client.ObjectKeyFromObject(&podGranted), v1alpha1.PhaseRevoked, ReasonApproverRemoved)
	e.waitBindingGone(t, podGranted)
}

func TestApproverNotValueAddedRevokes(t *testing.T) {
	e := startCatalogEnv(t)

	// Grant and pending request approved via sso groups=[approvers].
	approveAsApprovers := func(key types.NamespacedName) {
		err := retry.RetryOnConflict(retry.DefaultRetry, func() error {
			var ar v1alpha1.AccessRequest
			if err := e.c.Get(e.ctx, key, &ar); err != nil {
				return err
			}
			ar.Status.Approvals = append(ar.Status.Approvals, v1alpha1.Approval{
				By:          testSource + ":sub-frank",
				RecordedBy:  webUsername,
				At:          metav1.Now(),
				Entry:       "sso-approvers",
				DisplayName: "Frank",
				Claims:      map[string]v1alpha1.ClaimRecord{"groups": {Matched: "approvers"}},
			})
			return e.c.Status().Update(e.ctx, &ar)
		})
		if err != nil {
			t.Fatalf("approve: %v", err)
		}
	}

	grantedKey := e.request(t, "pod-exec", "app", 30*time.Minute)
	approveAsApprovers(grantedKey)
	granted := e.wait(t, grantedKey, v1alpha1.PhaseGranted, "")

	pendingKey := e.request(t, "pod-exec", "app", 30*time.Minute)

	// Adding notValues: [contractors] to the sso approvers entry revokes active
	// grants whose record didn't prove contractors absent, and denies a pending
	// approval with the old record.
	e.editCatalog(t, func(ac *v1alpha1.AccessCatalog) {
		for i := range ac.Spec.Approvers {
			a := &ac.Spec.Approvers[i]
			if a.Source == testSource && len(a.When) == 1 && a.When[0].Claim == "groups" && slices.Contains(a.When[0].Values, "approvers") {
				a.When[0].NotValues = []string{"contractors"}
			}
		}
	})
	e.wait(t, client.ObjectKeyFromObject(&granted), v1alpha1.PhaseRevoked, ReasonApproverRemoved)
	e.waitBindingGone(t, granted)

	approveAsApprovers(pendingKey)
	e.wait(t, pendingKey, v1alpha1.PhaseDenied, ReasonApproverNotListed)
}

func TestInvalidApproverGrantsEmitsWarningEventAndMatchesNothing(t *testing.T) {
	e := startCatalogEnv(t)

	// Add an approver entry referencing a grant not in spec.grants.
	e.editCatalog(t, func(ac *v1alpha1.AccessCatalog) {
		ac.Spec.Approvers = append(ac.Spec.Approvers, v1alpha1.Approver{
			Name:     "broken-entry",
			Source:   "kubernetes",
			When:     []v1alpha1.ClaimCondition{{Claim: "username", Values: []string{"charlie"}}},
			Grants:   []string{"pod-exec", "no-such-grant"},
			Subjects: []string{"*"},
		})
	})

	// Controller emits a Warning event on the AccessCatalog.
	waitUntil(t, 15*time.Second, "Warning event InvalidApproverGrants on AccessCatalog", func() bool {
		var list eventsv1.EventList
		if err := e.c.List(e.ctx, &list); err != nil {
			return false
		}
		for _, ev := range list.Items {
			if ev.Regarding.Kind == "AccessCatalog" &&
				ev.Regarding.Name == v1alpha1.DefaultAccessCatalogName &&
				ev.Type == corev1.EventTypeWarning &&
				ev.Reason == ReasonInvalidApproverGrants &&
				strings.Contains(ev.Note, "broken-entry") &&
				strings.Contains(ev.Note, "no-such-grant") {
				return true
			}
		}
		return false
	})

	// An approval claiming that broken entry is denied even for pod-exec.
	pendingKey := e.request(t, "pod-exec", "app", 30*time.Minute)
	err := retry.RetryOnConflict(retry.DefaultRetry, func() error {
		var ar v1alpha1.AccessRequest
		if err := e.c.Get(e.ctx, pendingKey, &ar); err != nil {
			return err
		}
		ar.Status.Approvals = append(ar.Status.Approvals, v1alpha1.Approval{
			By:         "kubernetes:charlie",
			RecordedBy: "charlie",
			At:         metav1.Now(),
			Entry:      "broken-entry",
			Claims:     map[string]v1alpha1.ClaimRecord{"username": {Matched: "charlie"}},
		})
		return e.c.Status().Update(e.ctx, &ar)
	})
	if err != nil {
		t.Fatalf("approve with broken entry: %v", err)
	}
	e.wait(t, pendingKey, v1alpha1.PhaseDenied, ReasonApproverNotListed)
}

func TestApproverAddedToSubjectsRevokesGrant(t *testing.T) {
	e := startCatalogEnv(t)

	botSA := v1alpha1.ServiceAccountReference{Namespace: "ops", Name: "approver-bot"}
	botUser := "system:serviceaccount:ops:approver-bot"
	e.editCatalog(t, func(ac *v1alpha1.AccessCatalog) {
		ac.Spec.Approvers = append(ac.Spec.Approvers, v1alpha1.Approver{
			Name:     "k8s-bot",
			Source:   "kubernetes",
			When:     []v1alpha1.ClaimCondition{{Claim: "username", Values: []string{botUser}}},
			Grants:   []string{"*"},
			Subjects: []string{"*"},
		})
	})

	key := e.request(t, "pod-exec", "app", 30*time.Minute)
	err := retry.RetryOnConflict(retry.DefaultRetry, func() error {
		var ar v1alpha1.AccessRequest
		if err := e.c.Get(e.ctx, key, &ar); err != nil {
			return err
		}
		ar.Status.Approvals = append(ar.Status.Approvals, v1alpha1.Approval{
			By:         "kubernetes:" + botUser,
			RecordedBy: botUser,
			At:         metav1.Now(),
			Entry:      "k8s-bot",
			Claims:     map[string]v1alpha1.ClaimRecord{"username": {Matched: botUser}},
		})
		return e.c.Status().Update(e.ctx, &ar)
	})
	if err != nil {
		t.Fatalf("approve as bot SA: %v", err)
	}
	granted := e.wait(t, key, v1alpha1.PhaseGranted, "")

	// Adding the approving ServiceAccount to spec.subjects while leaving it in
	// spec.approvers revokes its active grant.
	e.editCatalog(t, func(ac *v1alpha1.AccessCatalog) {
		ac.Spec.Subjects = append(ac.Spec.Subjects, saSubjectEntry("approver-bot", botSA))
	})
	e.wait(t, client.ObjectKeyFromObject(&granted), v1alpha1.PhaseRevoked, ReasonSubjectApprovalForbidden)
	e.waitBindingGone(t, granted)
}

func TestApproverMaxAgeLoweredRevokes(t *testing.T) {
	e := startCatalogEnv(t)

	approveFresh := func(key types.NamespacedName, authAge time.Duration) {
		err := retry.RetryOnConflict(retry.DefaultRetry, func() error {
			var ar v1alpha1.AccessRequest
			if err := e.c.Get(e.ctx, key, &ar); err != nil {
				return err
			}
			now := metav1.Now()
			ar.Status.Approvals = append(ar.Status.Approvals, v1alpha1.Approval{
				By:          testSource + ":sub-fresh",
				RecordedBy:  webUsername,
				At:          now,
				Entry:       "sso-fresh",
				DisplayName: "Fresh",
				Claims: map[string]v1alpha1.ClaimRecord{
					"groups":    {Matched: "fresh-admins"},
					"auth_time": {Matched: now.Add(-authAge).UTC().Format(time.RFC3339)},
				},
			})
			return e.c.Status().Update(e.ctx, &ar)
		})
		if err != nil {
			t.Fatalf("approve: %v", err)
		}
	}

	grantedKey := e.request(t, "pod-exec", "app", 30*time.Minute)
	approveFresh(grantedKey, 3*time.Minute)
	granted := e.wait(t, grantedKey, v1alpha1.PhaseGranted, "")

	pendingKey := e.request(t, "pod-exec", "app", 30*time.Minute)

	// Lowering maxAge from 5m to 2m revokes the active grant (whose auth_time
	// was 3m old at approvals[].at) and denies a new approval with a 3m-old auth_time.
	e.editCatalog(t, func(ac *v1alpha1.AccessCatalog) {
		for i := range ac.Spec.Approvers {
			a := &ac.Spec.Approvers[i]
			if a.Name == "sso-fresh" {
				a.When[1].MaxAge = &metav1.Duration{Duration: 2 * time.Minute}
			}
		}
	})
	e.wait(t, client.ObjectKeyFromObject(&granted), v1alpha1.PhaseRevoked, ReasonApproverRemoved)
	e.waitBindingGone(t, granted)

	approveFresh(pendingKey, 3*time.Minute)
	e.wait(t, pendingKey, v1alpha1.PhaseDenied, ReasonApproverNotListed)
}

func TestSubjectNarrowedRevokes(t *testing.T) {
	e := startCatalogEnv(t)

	podGranted := e.grant(t, "pod-exec", "app", 30*time.Minute)
	secGranted := e.grant(t, "secrets-reader", "app", 30*time.Minute)

	// Restrict the subject entry to pod-exec only: secrets-reader is revoked
	// with SubjectRemoved while pod-exec stays Granted.
	e.editCatalog(t, func(ac *v1alpha1.AccessCatalog) {
		for i := range ac.Spec.Subjects {
			if ac.Spec.Subjects[i].Name == "jita-requester" {
				ac.Spec.Subjects[i].Grants = []string{"pod-exec"}
			}
		}
	})
	e.wait(t, client.ObjectKeyFromObject(&secGranted), v1alpha1.PhaseRevoked, ReasonSubjectRemoved)
	e.waitBindingGone(t, secGranted)
	if cur := e.wait(t, client.ObjectKeyFromObject(&podGranted), v1alpha1.PhaseGranted, ""); cur.Status.GrantRef == "" {
		t.Fatal("pod-exec grant should stay Granted when still in subject's grants")
	}

	// Adding an unmet condition revokes pod-exec as well.
	e.editCatalog(t, func(ac *v1alpha1.AccessCatalog) {
		for i := range ac.Spec.Subjects {
			if ac.Spec.Subjects[i].Name == "jita-requester" {
				ac.Spec.Subjects[i].When = append(ac.Spec.Subjects[i].When, v1alpha1.ClaimCondition{
					Claim:  "groups",
					Values: []string{"extra-required-group"},
				})
			}
		}
	})
	e.wait(t, client.ObjectKeyFromObject(&podGranted), v1alpha1.PhaseRevoked, ReasonSubjectRemoved)
	e.waitBindingGone(t, podGranted)
}

func TestMultipleApprovalsRechecked(t *testing.T) {
	e := startCatalogEnv(t)

	// Record two valid approvals (alice and sso-erin) on one request.
	key := e.request(t, "pod-exec", "app", 30*time.Minute)
	err := retry.RetryOnConflict(retry.DefaultRetry, func() error {
		var ar v1alpha1.AccessRequest
		if err := e.c.Get(e.ctx, key, &ar); err != nil {
			return err
		}
		ar.Status.Approvals = []v1alpha1.Approval{
			aliceApproval(time.Now()),
			{
				By:          testSource + ":sub-erin",
				RecordedBy:  webUsername,
				At:          metav1.Now(),
				Entry:       "sso-erin",
				DisplayName: "Erin",
				Claims:      map[string]v1alpha1.ClaimRecord{"sub": {Matched: "sub-erin"}},
			},
		}
		return e.c.Status().Update(e.ctx, &ar)
	})
	if err != nil {
		t.Fatalf("record two approvals: %v", err)
	}
	granted := e.wait(t, key, v1alpha1.PhaseGranted, "")

	// Removing the second approver (sso-erin) revokes the grant even though
	// alice is still listed.
	e.editCatalog(t, func(ac *v1alpha1.AccessCatalog) {
		ac.Spec.Approvers = slices.DeleteFunc(ac.Spec.Approvers, func(a v1alpha1.Approver) bool {
			return a.Name == "sso-erin"
		})
	})
	e.wait(t, client.ObjectKeyFromObject(&granted), v1alpha1.PhaseRevoked, ReasonApproverRemoved)
	e.waitBindingGone(t, granted)
}

func TestIdentitySourceDeletionRevokesActiveGrant(t *testing.T) {
	e := startCatalogEnv(t)

	key := e.request(t, "pod-exec", "app", 30*time.Minute)
	err := retry.RetryOnConflict(retry.DefaultRetry, func() error {
		var ar v1alpha1.AccessRequest
		if err := e.c.Get(e.ctx, key, &ar); err != nil {
			return err
		}
		ar.Status.Approvals = []v1alpha1.Approval{{
			By:         testSource + ":sub-erin",
			RecordedBy: webUsername,
			At:         metav1.Now(),
			Entry:      "sso-erin",
			Claims:     map[string]v1alpha1.ClaimRecord{"sub": {Matched: "sub-erin"}},
		}}
		return e.c.Status().Update(e.ctx, &ar)
	})
	if err != nil {
		t.Fatalf("approve via sso: %v", err)
	}
	granted := e.wait(t, key, v1alpha1.PhaseGranted, "")

	// Deleting the IdentitySource removes it from AccessCatalog.status.sources
	// via ProviderSyncReconciler, which triggers revocation of active grants.
	var src v1alpha1.IdentitySource
	if err := e.c.Get(e.ctx, types.NamespacedName{Name: testSource}, &src); err != nil {
		t.Fatalf("get IdentitySource: %v", err)
	}
	if err := e.c.Delete(e.ctx, &src); err != nil {
		t.Fatalf("delete IdentitySource: %v", err)
	}
	e.wait(t, client.ObjectKeyFromObject(&granted), v1alpha1.PhaseRevoked, ReasonApproverRemoved)
	e.waitBindingGone(t, granted)
}

func TestRequesterServiceAccountReplacementRevokesActiveGrant(t *testing.T) {
	e := startCatalogEnv(t)

	granted := e.grant(t, "pod-exec", "app", 30*time.Minute)

	// Delete and recreate the requester ServiceAccount with the same name.
	// Its new UID does not match spec.requesterUID, so the watch triggers
	// revocation and deletes the RoleBinding.
	var sa corev1.ServiceAccount
	if err := e.c.Get(e.ctx, types.NamespacedName{Namespace: testRequester.Namespace, Name: testRequester.Name}, &sa); err != nil {
		t.Fatalf("get requester ServiceAccount: %v", err)
	}
	if err := e.c.Delete(e.ctx, &sa); err != nil {
		t.Fatalf("delete requester ServiceAccount: %v", err)
	}
	waitUntil(t, 10*time.Second, "requester ServiceAccount deleted", func() bool {
		return apierrors.IsNotFound(e.c.Get(e.ctx, types.NamespacedName{Namespace: testRequester.Namespace, Name: testRequester.Name}, &corev1.ServiceAccount{}))
	})
	if err := e.c.Create(e.ctx, &corev1.ServiceAccount{ObjectMeta: metav1.ObjectMeta{Name: testRequester.Name, Namespace: testRequester.Namespace}}); err != nil {
		t.Fatalf("recreate requester ServiceAccount: %v", err)
	}

	e.wait(t, client.ObjectKeyFromObject(&granted), v1alpha1.PhaseRevoked, ReasonRequesterChanged)
	e.waitBindingGone(t, granted)
}

func TestApproverSubjectsNarrowedRevokesAndDenies(t *testing.T) {
	e := startCatalogEnv(t)
	e.editCatalog(t, func(ac *v1alpha1.AccessCatalog) {
		ac.Spec.Subjects = append(ac.Spec.Subjects, saSubjectEntry("agent-a", agentA))
	})

	aUID := saUID(t, e.ctx, e.c, agentA)
	reqForAgentA := func() types.NamespacedName {
		ar := podExecRequest("agent-a-", agentA, aUID)
		if err := e.c.Create(e.ctx, ar); err != nil {
			t.Fatalf("create agent-a request: %v", err)
		}
		key := client.ObjectKeyFromObject(ar)
		e.wait(t, key, v1alpha1.PhasePending, "")
		return key
	}

	reqGranted := e.grant(t, "pod-exec", "app", 30*time.Minute)
	agentAKey := reqForAgentA()
	e.approve(t, agentAKey)
	agentAGranted := e.wait(t, agentAKey, v1alpha1.PhaseGranted, "")
	reqPending := e.request(t, "pod-exec", "app", 30*time.Minute)

	// Narrow alice's subjects from ["*"] to ["agent-a"]: jita-requester's active
	// grant is revoked and pending approval is denied, while agent-a stays Granted.
	e.editCatalog(t, func(ac *v1alpha1.AccessCatalog) {
		for i := range ac.Spec.Approvers {
			if ac.Spec.Approvers[i].Name == "alice" {
				ac.Spec.Approvers[i].Subjects = []string{"agent-a"}
			}
		}
	})
	e.wait(t, client.ObjectKeyFromObject(&reqGranted), v1alpha1.PhaseRevoked, ReasonApproverRemoved)
	e.waitBindingGone(t, reqGranted)
	if cur := e.wait(t, client.ObjectKeyFromObject(&agentAGranted), v1alpha1.PhaseGranted, ""); cur.Status.GrantRef == "" {
		t.Fatal("agent-a grant should stay Granted when still in alice's subjects")
	}

	e.approve(t, reqPending)
	e.wait(t, reqPending, v1alpha1.PhaseDenied, ReasonApproverNotListed)
}

func TestInvalidApproverSubjectsEmitsWarningEventAndMatchesNothing(t *testing.T) {
	e := startCatalogEnv(t)

	// Add an approver entry referencing a subject not in spec.subjects.
	e.editCatalog(t, func(ac *v1alpha1.AccessCatalog) {
		ac.Spec.Approvers = append(ac.Spec.Approvers, v1alpha1.Approver{
			Name:     "broken-subjects-entry",
			Source:   "kubernetes",
			When:     []v1alpha1.ClaimCondition{{Claim: "username", Values: []string{"charlie"}}},
			Grants:   []string{"*"},
			Subjects: []string{"jita-requester", "no-such-subject"},
		})
	})

	waitUntil(t, 15*time.Second, "Warning event InvalidApproverSubjects on AccessCatalog", func() bool {
		var list eventsv1.EventList
		if err := e.c.List(e.ctx, &list); err != nil {
			return false
		}
		for _, ev := range list.Items {
			if ev.Regarding.Kind == "AccessCatalog" &&
				ev.Regarding.Name == v1alpha1.DefaultAccessCatalogName &&
				ev.Type == corev1.EventTypeWarning &&
				ev.Reason == ReasonInvalidApproverSubjects &&
				strings.Contains(ev.Note, "broken-subjects-entry") &&
				strings.Contains(ev.Note, "no-such-subject") {
				return true
			}
		}
		return false
	})

	// An approval claiming that broken entry is denied even for jita-requester.
	pendingKey := e.request(t, "pod-exec", "app", 30*time.Minute)
	err := retry.RetryOnConflict(retry.DefaultRetry, func() error {
		var ar v1alpha1.AccessRequest
		if err := e.c.Get(e.ctx, pendingKey, &ar); err != nil {
			return err
		}
		ar.Status.Approvals = append(ar.Status.Approvals, v1alpha1.Approval{
			By:         "kubernetes:charlie",
			RecordedBy: "charlie",
			At:         metav1.Now(),
			Entry:      "broken-subjects-entry",
			Claims:     map[string]v1alpha1.ClaimRecord{"username": {Matched: "charlie"}},
		})
		return e.c.Status().Update(e.ctx, &ar)
	})
	if err != nil {
		t.Fatalf("approve with broken subjects entry: %v", err)
	}
	e.wait(t, pendingKey, v1alpha1.PhaseDenied, ReasonApproverNotListed)
}
