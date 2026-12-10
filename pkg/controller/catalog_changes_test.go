package controller

import (
	"context"
	"path/filepath"
	"testing"
	"time"

	rbacv1 "k8s.io/api/rbac/v1"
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
	if len(extraGrants) > 0 {
		ac.Spec.Grants = append(ac.Spec.Grants, extraGrants...)
		if err := c.Update(ctx, &ac); err != nil {
			t.Fatalf("add grants to the AccessCatalog: %v", err)
		}
	}
	startController(t, cfg, scheme, time.Hour, k8sprovider.New())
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

	t.Run("a grant stays with the provider that granted it when the catalog names another", func(t *testing.T) {
		granted := e.grant(t, "pod-operator", "app", 3*time.Second)
		if granted.Status.Provider != k8sprovider.ProviderName {
			t.Fatalf("status.provider = %q, want %q", granted.Status.Provider, k8sprovider.ProviderName)
		}
		e.editCatalog(t, func(ac *v1alpha1.AccessCatalog) {
			for i := range ac.Spec.Grants {
				if ac.Spec.Grants[i].Name == "pod-operator" {
					ac.Spec.Grants[i].Provider = "another-provider"
				}
			}
		})
		e.wait(t, client.ObjectKeyFromObject(&granted), v1alpha1.PhaseExpired, "Expired")
		e.waitBindingGone(t, granted)
	})
}
