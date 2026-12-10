package controller

import (
	"context"
	"path/filepath"
	"slices"
	"testing"
	"time"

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
	ctx context.Context
	c   client.Client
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
	startController(t, cfg, scheme, time.Hour, k8sprovider.New("jita", "jita-system"))
	return &catalogEnv{ctx: ctx, c: c}
}

func (e *catalogEnv) request(t *testing.T, grant, target string, d time.Duration) types.NamespacedName {
	t.Helper()
	ar := &v1alpha1.AccessRequest{
		ObjectMeta: metav1.ObjectMeta{GenerateName: grant + "-", Namespace: "jita"},
		Spec:       v1alpha1.AccessRequestSpec{Requester: testRequester, Grant: grant, Target: target, Duration: dur(d), Reason: "test"},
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
		ar.Status.Phase = v1alpha1.PhaseApproved
		ar.Status.ApprovedBy = "alice"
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

	t.Run("forbidding the target revokes active grants for it", func(t *testing.T) {
		granted := e.grant(t, "pod-exec", "app", 30*time.Minute)
		other := e.grant(t, "pod-exec", "other", 30*time.Minute)
		editGrant(t, "pod-exec", func(g *v1alpha1.CatalogGrant) { g.Target.Forbidden = append(g.Target.Forbidden, "app") })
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
			return a.Kubernetes != nil && a.Kubernetes.Username == "alice"
		})
	})
	e.wait(t, client.ObjectKeyFromObject(&granted), v1alpha1.PhaseRevoked, ReasonApproverRemoved)
	e.waitBindingGone(t, granted)

	// An approval recorded by the removed approver is denied instead of granted.
	e.approve(t, pending)
	e.wait(t, pending, v1alpha1.PhaseDenied, ReasonApproverNotListed)
}
