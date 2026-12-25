package kubernetes

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"

	corev1 "k8s.io/api/core/v1"
	rbacv1 "k8s.io/api/rbac/v1"
	apiextensionsv1 "k8s.io/apiextensions-apiserver/pkg/apis/apiextensions/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/labels"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/builder"
	"sigs.k8s.io/controller-runtime/pkg/cache"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"

	"github.com/axolotlcloud/jita/api/v1alpha1"
	"github.com/axolotlcloud/jita/pkg/provider"
)

func behaviorScheme(t *testing.T) *runtime.Scheme {
	t.Helper()
	scheme := runtime.NewScheme()
	for _, add := range []func(*runtime.Scheme) error{
		corev1.AddToScheme,
		rbacv1.AddToScheme,
		v1alpha1.AddToScheme,
	} {
		if err := add(scheme); err != nil {
			t.Fatalf("add to scheme: %v", err)
		}
	}
	return scheme
}

func behaviorClient(t *testing.T, objs ...client.Object) client.WithWatch {
	t.Helper()
	return fake.NewClientBuilder().WithScheme(behaviorScheme(t)).WithObjects(objs...).Build()
}

func behaviorProvider(c client.Client) *Provider {
	return &Provider{Client: c, APIReader: c}
}

func behaviorRequest(target string) *v1alpha1.AccessRequest {
	return &v1alpha1.AccessRequest{
		ObjectMeta: metav1.ObjectMeta{Name: "request-1", Namespace: "jita", UID: types.UID("request-uid-1")},
		Spec:       v1alpha1.AccessRequestSpec{Grant: "pod-exec", Target: target, Reason: "debugging"},
	}
}

func behaviorGrant(target v1alpha1.TargetMode, clusterRole string) v1alpha1.CatalogGrant {
	return v1alpha1.CatalogGrant{
		Name:     "pod-exec",
		Provider: ProviderName,
		Target:   target,
		Config:   &apiextensionsv1.JSON{Raw: []byte(fmt.Sprintf(`{"clusterRole":%q}`, clusterRole))},
	}
}

func behaviorContext(req *v1alpha1.AccessRequest, grant v1alpha1.CatalogGrant, grantRef string) provider.GrantContext {
	return provider.GrantContext{
		Request:   req,
		Grant:     grant,
		Requester: v1alpha1.ServiceAccountReference{Namespace: "jita", Name: "agent"},
		GrantRef:  grantRef,
	}
}

func behaviorOwnedLabels(req *v1alpha1.AccessRequest) map[string]string {
	return map[string]string{
		LabelManagedBy:        ManagedByValue,
		LabelRole:             req.Spec.Grant,
		LabelRequest:          req.Name,
		LabelRequestNamespace: req.Namespace,
		LabelRequestUID:       string(req.UID),
	}
}

func behaviorBindingMeta(name, namespace string, lbls map[string]string) metav1.ObjectMeta {
	return metav1.ObjectMeta{Name: name, Namespace: namespace, UID: types.UID("uid-" + name), Labels: lbls}
}

func behaviorOwnedRoleBinding(req *v1alpha1.AccessRequest, name, namespace, clusterRole string) *rbacv1.RoleBinding {
	return &rbacv1.RoleBinding{
		ObjectMeta: behaviorBindingMeta(name, namespace, behaviorOwnedLabels(req)),
		RoleRef:    bindingRoleRef(clusterRole),
		Subjects:   bindingSubjects(v1alpha1.ServiceAccountReference{Namespace: "jita", Name: "agent"}),
	}
}

func behaviorOwnedClusterRoleBinding(req *v1alpha1.AccessRequest, name, clusterRole string) *rbacv1.ClusterRoleBinding {
	return &rbacv1.ClusterRoleBinding{
		ObjectMeta: behaviorBindingMeta(name, "", behaviorOwnedLabels(req)),
		RoleRef:    bindingRoleRef(clusterRole),
		Subjects:   bindingSubjects(v1alpha1.ServiceAccountReference{Namespace: "jita", Name: "agent"}),
	}
}

func TestProviderIdentityConfigAndGrantRef(t *testing.T) {
	c := behaviorClient(t)
	p := New()
	if got := p.Name(); got != ProviderName {
		t.Fatalf("Name() = %q, want %q", got, ProviderName)
	}
	p.Client = c
	if got := p.reader(); got != c {
		t.Fatalf("reader() should fall back to Client")
	}
	apiReader := behaviorClient(t)
	p.Client, p.APIReader = c, apiReader
	if got := p.reader(); got != apiReader {
		t.Fatalf("reader() should prefer APIReader")
	}

	req := behaviorRequest("app")
	wantRef := BindingName(req.Spec.Grant, req.UID)
	if got := p.NewGrantRef(req, v1alpha1.CatalogGrant{}); got != wantRef {
		t.Fatalf("NewGrantRef() = %q, want %q", got, wantRef)
	}

	tests := []struct {
		name    string
		grant   v1alpha1.CatalogGrant
		wantErr bool
	}{
		{
			name:  "namespace-scoped config",
			grant: v1alpha1.CatalogGrant{Name: "g", Target: v1alpha1.TargetRequired, Config: rawJSON(`{"clusterRole":"admin","namespaceSelector":{"matchLabels":{"env":"dev"}}}`)},
		},
		{
			name:  "cluster-scoped config",
			grant: v1alpha1.CatalogGrant{Name: "g", Target: v1alpha1.TargetNone, Config: rawJSON(`{"clusterRole":"cluster-admin"}`)},
		},
		{
			name:    "unknown target mode",
			grant:   v1alpha1.CatalogGrant{Name: "g", Target: v1alpha1.TargetMode("bogus"), Config: rawJSON(`{"clusterRole":"admin"}`)},
			wantErr: true,
		},
		{
			name:    "missing config",
			grant:   v1alpha1.CatalogGrant{Name: "g", Target: v1alpha1.TargetRequired},
			wantErr: true,
		},
		{
			name:    "selector on cluster-scoped grant",
			grant:   v1alpha1.CatalogGrant{Name: "g", Target: v1alpha1.TargetNone, Config: rawJSON(`{"clusterRole":"admin","namespaceSelector":{}}`)},
			wantErr: true,
		},
		{
			name:    "malformed selector",
			grant:   v1alpha1.CatalogGrant{Name: "g", Target: v1alpha1.TargetRequired, Config: rawJSON(`{"clusterRole":"admin","namespaceSelector":{"matchExpressions":[{"key":"env","operator":"Bad"}]}}`)},
			wantErr: true,
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			err := p.ValidateGrantConfig(context.Background(), tc.grant)
			if (err != nil) != tc.wantErr {
				t.Fatalf("ValidateGrantConfig() error = %v, wantErr %v", err, tc.wantErr)
			}
		})
	}
}

func TestGrantCreatesAndVerifiesRoleBinding(t *testing.T) {
	ctx := context.Background()
	req := behaviorRequest("app")
	grant := behaviorGrant(v1alpha1.TargetRequired, "jita-pod-exec")
	gctx := behaviorContext(req, grant, "jita-pod-exec-12345678")

	for _, tc := range []struct {
		name   string
		mutate func(*rbacv1.RoleBinding)
	}{
		{name: "labels changed", mutate: func(rb *rbacv1.RoleBinding) { rb.Labels[LabelRequestUID] = "other" }},
		{name: "roleRef changed", mutate: func(rb *rbacv1.RoleBinding) { rb.RoleRef.Name = "cluster-admin" }},
		{name: "subject changed", mutate: func(rb *rbacv1.RoleBinding) { rb.Subjects[0].Name = "other" }},
		{name: "subject count changed", mutate: func(rb *rbacv1.RoleBinding) {
			rb.Subjects = append(rb.Subjects, rb.Subjects[0])
		}},
	} {
		t.Run("existing "+tc.name, func(t *testing.T) {
			existing := behaviorOwnedRoleBinding(req, gctx.GrantRef, "app", "jita-pod-exec")
			tc.mutate(existing)
			c := behaviorClient(t, existing)
			p := behaviorProvider(c)
			if err := p.Grant(ctx, gctx); err == nil {
				t.Fatal("Grant() accepted an existing binding that does not match the request")
			}
		})
	}

	c := behaviorClient(t)
	p := behaviorProvider(c)
	if err := p.Grant(ctx, gctx); err != nil {
		t.Fatalf("Grant() create: %v", err)
	}
	var rb rbacv1.RoleBinding
	key := types.NamespacedName{Namespace: "app", Name: gctx.GrantRef}
	if err := c.Get(ctx, key, &rb); err != nil {
		t.Fatalf("get created RoleBinding: %v", err)
	}
	if rb.Annotations[AnnotationReason] != "debugging" || rb.Labels[LabelManagedBy] != ManagedByValue ||
		rb.Labels[LabelRole] != req.Spec.Grant || rb.Labels[LabelRequest] != req.Name ||
		rb.Labels[LabelRequestNamespace] != req.Namespace || rb.Labels[LabelRequestUID] != string(req.UID) {
		t.Fatalf("created RoleBinding has unexpected metadata: %+v", rb.ObjectMeta)
	}
	if rb.RoleRef != bindingRoleRef("jita-pod-exec") {
		t.Fatalf("RoleRef = %+v, want %+v", rb.RoleRef, bindingRoleRef("jita-pod-exec"))
	}
	wantSubjects := bindingSubjects(gctx.Requester)
	if len(rb.Subjects) != 1 || rb.Subjects[0] != wantSubjects[0] {
		t.Fatalf("Subjects = %+v, want %+v", rb.Subjects, wantSubjects)
	}
	if err := p.Grant(ctx, gctx); err != nil {
		t.Fatalf("Grant() idempotent retry: %v", err)
	}
}

func TestGrantCreatesAndVerifiesClusterRoleBinding(t *testing.T) {
	ctx := context.Background()
	req := behaviorRequest("")
	grant := behaviorGrant(v1alpha1.TargetNone, "cluster-admin")
	gctx := behaviorContext(req, grant, "jita-cluster-admin-12345678")

	for _, tc := range []struct {
		name   string
		mutate func(*rbacv1.ClusterRoleBinding)
	}{
		{name: "labels changed", mutate: func(crb *rbacv1.ClusterRoleBinding) { crb.Labels[LabelRequest] = "other" }},
		{name: "roleRef changed", mutate: func(crb *rbacv1.ClusterRoleBinding) { crb.RoleRef.Name = "view" }},
		{name: "subject changed", mutate: func(crb *rbacv1.ClusterRoleBinding) { crb.Subjects[0].Namespace = "other" }},
	} {
		t.Run("existing "+tc.name, func(t *testing.T) {
			existing := behaviorOwnedClusterRoleBinding(req, gctx.GrantRef, "cluster-admin")
			tc.mutate(existing)
			p := behaviorProvider(behaviorClient(t, existing))
			if err := p.Grant(ctx, gctx); err == nil {
				t.Fatal("Grant() accepted an existing binding that does not match the request")
			}
		})
	}

	c := behaviorClient(t)
	p := behaviorProvider(c)
	if err := p.Grant(ctx, gctx); err != nil {
		t.Fatalf("Grant() create: %v", err)
	}
	var crb rbacv1.ClusterRoleBinding
	key := types.NamespacedName{Name: gctx.GrantRef}
	if err := c.Get(ctx, key, &crb); err != nil {
		t.Fatalf("get created ClusterRoleBinding: %v", err)
	}
	if crb.Namespace != "" || crb.Annotations[AnnotationReason] != "debugging" || crb.Labels[LabelRequestUID] != string(req.UID) {
		t.Fatalf("created ClusterRoleBinding has unexpected metadata: %+v", crb.ObjectMeta)
	}
	if crb.RoleRef != bindingRoleRef("cluster-admin") || len(crb.Subjects) != 1 || crb.Subjects[0].Name != "agent" {
		t.Fatalf("created ClusterRoleBinding has unexpected role/subjects: ref=%+v subjects=%+v", crb.RoleRef, crb.Subjects)
	}
	if err := p.Grant(ctx, gctx); err != nil {
		t.Fatalf("Grant() idempotent retry: %v", err)
	}
}

func TestGrantRejectsInvalidModesAndAPIErrors(t *testing.T) {
	ctx := context.Background()
	c := behaviorClient(t)
	p := behaviorProvider(c)

	cases := []struct {
		name  string
		req   *v1alpha1.AccessRequest
		grant v1alpha1.CatalogGrant
	}{
		{"namespace grant with empty target", behaviorRequest(""), behaviorGrant(v1alpha1.TargetRequired, "admin")},
		{"cluster grant with target", behaviorRequest("app"), behaviorGrant(v1alpha1.TargetNone, "admin")},
		{"unknown target mode", behaviorRequest("app"), behaviorGrant(v1alpha1.TargetMode("wat"), "admin")},
		{"invalid config", behaviorRequest("app"), v1alpha1.CatalogGrant{Name: "pod-exec", Target: v1alpha1.TargetRequired, Config: rawJSON(`{}`)}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			err := p.Grant(ctx, behaviorContext(tc.req, tc.grant, "ref"))
			if !errors.Is(err, provider.ErrPermanent) {
				t.Fatalf("Grant() error = %v, want ErrPermanent", err)
			}
		})
	}

	req := behaviorRequest("app")
	grant := behaviorGrant(v1alpha1.TargetRequired, "admin")
	gctx := behaviorContext(req, grant, "ref")

	t.Run("create returns not found", func(t *testing.T) {
		c := fake.NewClientBuilder().WithScheme(behaviorScheme(t)).WithInterceptorFuncs(interceptor.Funcs{
			Create: func(context.Context, client.WithWatch, client.Object, ...client.CreateOption) error {
				return apierrors.NewNotFound(rbacv1.Resource("rolebindings"), "ref")
			},
		}).Build()
		err := behaviorProvider(c).Grant(ctx, gctx)
		if !errors.Is(err, provider.ErrPermanent) {
			t.Fatalf("Grant() error = %v, want ErrPermanent for missing namespace", err)
		}
	})

	t.Run("create returns transient error", func(t *testing.T) {
		c := fake.NewClientBuilder().WithScheme(behaviorScheme(t)).WithInterceptorFuncs(interceptor.Funcs{
			Create: func(context.Context, client.WithWatch, client.Object, ...client.CreateOption) error {
				return apierrors.NewInternalError(errors.New("apiserver unavailable"))
			},
		}).Build()
		err := behaviorProvider(c).Grant(ctx, gctx)
		if err == nil || errors.Is(err, provider.ErrPermanent) {
			t.Fatalf("Grant() error = %v, want transient error", err)
		}
	})

	t.Run("cluster binding forbidden", func(t *testing.T) {
		c := fake.NewClientBuilder().WithScheme(behaviorScheme(t)).WithInterceptorFuncs(interceptor.Funcs{
			Create: func(context.Context, client.WithWatch, client.Object, ...client.CreateOption) error {
				return apierrors.NewForbidden(rbacv1.Resource("clusterrolebindings"), "ref", errors.New("denied"))
			},
		}).Build()
		clusterReq := behaviorRequest("")
		clusterGrant := behaviorGrant(v1alpha1.TargetNone, "cluster-admin")
		err := behaviorProvider(c).Grant(ctx, behaviorContext(clusterReq, clusterGrant, "ref"))
		if !errors.Is(err, provider.ErrPermanent) {
			t.Fatalf("Grant() error = %v, want ErrPermanent", err)
		}
	})

	t.Run("reader error during lookup", func(t *testing.T) {
		c := fake.NewClientBuilder().WithScheme(behaviorScheme(t)).WithInterceptorFuncs(interceptor.Funcs{
			Get: func(context.Context, client.WithWatch, client.ObjectKey, client.Object, ...client.GetOption) error {
				return apierrors.NewInternalError(errors.New("read failed"))
			},
		}).Build()
		err := behaviorProvider(c).Grant(ctx, gctx)
		if err == nil || errors.Is(err, provider.ErrPermanent) {
			t.Fatalf("Grant() error = %v, want transient read error", err)
		}
	})
}

type sequencedReader struct {
	client.Reader
	gets int
	err  error
}

func (r *sequencedReader) Get(ctx context.Context, key client.ObjectKey, obj client.Object, opts ...client.GetOption) error {
	r.gets++
	if r.gets == 1 && r.err != nil {
		return r.err
	}
	return r.Reader.Get(ctx, key, obj, opts...)
}

func TestGrantHandlesCreateAlreadyExistsRace(t *testing.T) {
	ctx := context.Background()

	t.Run("matching RoleBinding", func(t *testing.T) {
		req := behaviorRequest("app")
		grant := behaviorGrant(v1alpha1.TargetRequired, "admin")
		gctx := behaviorContext(req, grant, "ref")
		existing := behaviorOwnedRoleBinding(req, "ref", "app", "admin")
		base := behaviorClient(t, existing)
		c := interceptor.NewClient(base, interceptor.Funcs{
			Create: func(context.Context, client.WithWatch, client.Object, ...client.CreateOption) error {
				return apierrors.NewAlreadyExists(rbacv1.Resource("rolebindings"), "ref")
			},
		})
		reader := &sequencedReader{Reader: base, err: apierrors.NewNotFound(rbacv1.Resource("rolebindings"), "ref")}
		p := &Provider{Client: c, APIReader: reader}
		if err := p.Grant(ctx, gctx); err != nil {
			t.Fatalf("Grant() after AlreadyExists race: %v", err)
		}
	})

	t.Run("mismatched RoleBinding", func(t *testing.T) {
		req := behaviorRequest("app")
		grant := behaviorGrant(v1alpha1.TargetRequired, "admin")
		gctx := behaviorContext(req, grant, "ref")
		existing := behaviorOwnedRoleBinding(req, "ref", "app", "view")
		base := behaviorClient(t, existing)
		c := interceptor.NewClient(base, interceptor.Funcs{
			Create: func(context.Context, client.WithWatch, client.Object, ...client.CreateOption) error {
				return apierrors.NewAlreadyExists(rbacv1.Resource("rolebindings"), "ref")
			},
		})
		reader := &sequencedReader{Reader: base, err: apierrors.NewNotFound(rbacv1.Resource("rolebindings"), "ref")}
		p := &Provider{Client: c, APIReader: reader}
		if err := p.Grant(ctx, gctx); err == nil {
			t.Fatal("Grant() accepted a mismatched binding after AlreadyExists race")
		}
	})

	t.Run("matching and mismatched ClusterRoleBinding", func(t *testing.T) {
		for _, clusterRole := range []string{"cluster-admin", "view"} {
			req := behaviorRequest("")
			grant := behaviorGrant(v1alpha1.TargetNone, "cluster-admin")
			gctx := behaviorContext(req, grant, "ref")
			existing := behaviorOwnedClusterRoleBinding(req, "ref", clusterRole)
			base := behaviorClient(t, existing)
			c := interceptor.NewClient(base, interceptor.Funcs{
				Create: func(context.Context, client.WithWatch, client.Object, ...client.CreateOption) error {
					return apierrors.NewAlreadyExists(rbacv1.Resource("clusterrolebindings"), "ref")
				},
			})
			reader := &sequencedReader{Reader: base, err: apierrors.NewNotFound(rbacv1.Resource("clusterrolebindings"), "ref")}
			p := &Provider{Client: c, APIReader: reader}
			err := p.Grant(ctx, gctx)
			if clusterRole == "cluster-admin" && err != nil {
				t.Fatalf("Grant() after AlreadyExists race: %v", err)
			}
			if clusterRole != "cluster-admin" && err == nil {
				t.Fatal("Grant() accepted a mismatched ClusterRoleBinding after AlreadyExists race")
			}
		}
	})
}

func TestRevokeOnlyDeletesBindingsOwnedByRequestUID(t *testing.T) {
	ctx := context.Background()
	req := behaviorRequest("app")
	other := behaviorRequest("app")
	other.UID = "request-uid-old"

	grantRef := "jita-pod-exec-12345678"
	owned := behaviorOwnedRoleBinding(req, grantRef, "app", "jita-pod-exec")
	extraLabeled := behaviorOwnedRoleBinding(req, "leftover", "other", "jita-pod-exec")
	clusterLeftover := behaviorOwnedClusterRoleBinding(req, "cluster-leftover", "jita-pod-exec")
	otherUID := behaviorOwnedRoleBinding(other, "old-request", "app", "jita-pod-exec")
	unrelated := behaviorOwnedRoleBinding(other, "unrelated", "app", "jita-pod-exec")
	unrelated.Labels[LabelRequestUID] = "unrelated-uid"
	unmanaged := &rbacv1.RoleBinding{
		ObjectMeta: metav1.ObjectMeta{Name: "unmanaged", Namespace: "app", UID: "unmanaged-uid", Labels: map[string]string{LabelRequest: req.Name}},
	}

	c := behaviorClient(t, owned, extraLabeled, clusterLeftover, otherUID, unrelated, unmanaged)
	p := behaviorProvider(c)
	if err := p.Revoke(ctx, req, grantRef); err != nil {
		t.Fatalf("Revoke(): %v", err)
	}

	deleted := map[string]bool{}
	for _, obj := range []client.Object{owned, extraLabeled, clusterLeftover} {
		err := c.Get(ctx, client.ObjectKeyFromObject(obj), obj)
		deleted[obj.GetName()] = apierrors.IsNotFound(err)
	}
	for _, obj := range []client.Object{otherUID, unrelated, unmanaged} {
		if err := c.Get(ctx, client.ObjectKeyFromObject(obj), obj); err != nil {
			t.Fatalf("Revoke() deleted %T %s: %v", obj, obj.GetName(), err)
		}
	}
	for name, gone := range deleted {
		if !gone {
			t.Errorf("binding %s should have been deleted", name)
		}
	}

	t.Run("foreign binding with grantRef name is untouched", func(t *testing.T) {
		foreign := behaviorOwnedRoleBinding(other, grantRef, "app", "jita-pod-exec")
		c := behaviorClient(t, foreign)
		p := behaviorProvider(c)
		if err := p.Revoke(ctx, req, grantRef); err != nil {
			t.Fatalf("Revoke(): %v", err)
		}
		if err := c.Get(ctx, client.ObjectKeyFromObject(foreign), foreign); err != nil {
			t.Fatalf("foreign binding was deleted: %v", err)
		}
	})

	t.Run("empty grantRef still cleans up by request labels", func(t *testing.T) {
		leftover := behaviorOwnedRoleBinding(req, "leftover", "app", "jita-pod-exec")
		c := behaviorClient(t, leftover)
		if err := behaviorProvider(c).Revoke(ctx, req, ""); err != nil {
			t.Fatalf("Revoke(): %v", err)
		}
		if err := c.Get(ctx, client.ObjectKeyFromObject(leftover), leftover); !apierrors.IsNotFound(err) {
			t.Fatalf("leftover binding still present: %v", err)
		}
	})
}

func TestRevokePropagatesErrorsAndUsesUIDPreconditions(t *testing.T) {
	ctx := context.Background()
	req := behaviorRequest("app")
	binding := behaviorOwnedRoleBinding(req, "ref", "app", "jita-pod-exec")

	t.Run("get error", func(t *testing.T) {
		c := fake.NewClientBuilder().WithScheme(behaviorScheme(t)).WithInterceptorFuncs(interceptor.Funcs{
			Get: func(context.Context, client.WithWatch, client.ObjectKey, client.Object, ...client.GetOption) error {
				return errors.New("get exploded")
			},
		}).Build()
		err := behaviorProvider(c).Revoke(ctx, req, "ref")
		if err == nil || !strings.Contains(err.Error(), "get exploded") {
			t.Fatalf("Revoke() error = %v, want get error", err)
		}
	})

	for _, tc := range []struct {
		name string
		err  error
	}{
		{name: "delete conflict is ignored", err: apierrors.NewConflict(rbacv1.Resource("rolebindings"), "ref", errors.New("conflict"))},
		{name: "delete not found is ignored", err: apierrors.NewNotFound(rbacv1.Resource("rolebindings"), "ref")},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := fake.NewClientBuilder().WithScheme(behaviorScheme(t)).WithObjects(binding.DeepCopy()).WithInterceptorFuncs(interceptor.Funcs{
				Delete: func(context.Context, client.WithWatch, client.Object, ...client.DeleteOption) error {
					return tc.err
				},
			}).Build()
			if err := behaviorProvider(c).Revoke(ctx, req, "ref"); err != nil {
				t.Fatalf("Revoke() error = %v, want nil", err)
			}
		})
	}

	t.Run("delete error is propagated", func(t *testing.T) {
		c := fake.NewClientBuilder().WithScheme(behaviorScheme(t)).WithObjects(binding.DeepCopy()).WithInterceptorFuncs(interceptor.Funcs{
			Delete: func(context.Context, client.WithWatch, client.Object, ...client.DeleteOption) error {
				return errors.New("delete exploded")
			},
		}).Build()
		if err := behaviorProvider(c).Revoke(ctx, req, "ref"); err == nil || !strings.Contains(err.Error(), "delete exploded") {
			t.Fatalf("Revoke() error = %v, want delete error", err)
		}
	})

	t.Run("delete uses observed UID precondition", func(t *testing.T) {
		var gotUID types.UID
		var sawPrecondition bool
		c := fake.NewClientBuilder().WithScheme(behaviorScheme(t)).WithObjects(binding.DeepCopy()).WithInterceptorFuncs(interceptor.Funcs{
			Delete: func(ctx context.Context, c client.WithWatch, obj client.Object, opts ...client.DeleteOption) error {
				var o client.DeleteOptions
				for _, opt := range opts {
					opt.ApplyToDelete(&o)
				}
				sawPrecondition = o.Preconditions != nil && o.Preconditions.UID != nil
				if o.Preconditions != nil && o.Preconditions.UID != nil {
					gotUID = *o.Preconditions.UID
				}
				return c.Delete(ctx, obj, opts...)
			},
		}).Build()
		if err := behaviorProvider(c).Revoke(ctx, req, "ref"); err != nil {
			t.Fatalf("Revoke(): %v", err)
		}
		if !sawPrecondition || gotUID != binding.UID {
			t.Fatalf("delete precondition UID = %q (present=%v), want %q", gotUID, sawPrecondition, binding.UID)
		}
	})

	t.Run("cleanup list error is propagated", func(t *testing.T) {
		c := fake.NewClientBuilder().WithScheme(behaviorScheme(t)).WithObjects(binding.DeepCopy()).WithInterceptorFuncs(interceptor.Funcs{
			List: func(context.Context, client.WithWatch, client.ObjectList, ...client.ListOption) error {
				return errors.New("list exploded")
			},
		}).Build()
		if err := behaviorProvider(c).Revoke(ctx, req, ""); err == nil || !strings.Contains(err.Error(), "list exploded") {
			t.Fatalf("Revoke() error = %v, want list error", err)
		}
	})
}

func TestIsActiveDetectsAuthorizationDrift(t *testing.T) {
	ctx := context.Background()
	ref := "jita-pod-exec-12345678"
	req := behaviorRequest("app")
	grant := behaviorGrant(v1alpha1.TargetRequired, "jita-pod-exec")

	t.Run("empty grantRef is inactive", func(t *testing.T) {
		ok, err := behaviorProvider(behaviorClient(t)).IsActive(ctx, behaviorContext(req, grant, ""))
		if ok || err != nil {
			t.Fatalf("IsActive() = (%v, %v), want (false, nil)", ok, err)
		}
	})

	t.Run("missing and foreign bindings are inactive", func(t *testing.T) {
		foreignReq := behaviorRequest("app")
		foreignReq.UID = "someone-else"
		foreign := behaviorOwnedRoleBinding(foreignReq, ref, "app", "jita-pod-exec")
		ok, err := behaviorProvider(behaviorClient(t, foreign)).IsActive(ctx, behaviorContext(req, grant, ref))
		if ok || err != nil {
			t.Fatalf("IsActive() on foreign binding = (%v, %v), want (false, nil)", ok, err)
		}
	})

	t.Run("matching RoleBinding and ClusterRoleBinding are active", func(t *testing.T) {
		rb := behaviorOwnedRoleBinding(req, ref, "app", "jita-pod-exec")
		if ok, err := behaviorProvider(behaviorClient(t, rb)).IsActive(ctx, behaviorContext(req, grant, ref)); !ok || err != nil {
			t.Fatalf("IsActive() RB = (%v, %v), want (true, nil)", ok, err)
		}
		clusterReq := behaviorRequest("")
		clusterGrant := behaviorGrant(v1alpha1.TargetNone, "cluster-admin")
		crb := behaviorOwnedClusterRoleBinding(clusterReq, ref, "cluster-admin")
		if ok, err := behaviorProvider(behaviorClient(t, crb)).IsActive(ctx, behaviorContext(clusterReq, clusterGrant, ref)); !ok || err != nil {
			t.Fatalf("IsActive() CRB = (%v, %v), want (true, nil)", ok, err)
		}
	})

	cases := []struct {
		name        string
		req         *v1alpha1.AccessRequest
		grant       v1alpha1.CatalogGrant
		objects     []client.Object
		wantChanged bool
	}{
		{
			name:        "RoleBinding roleRef changed",
			req:         req,
			grant:       grant,
			objects:     []client.Object{behaviorOwnedRoleBinding(req, ref, "app", "view")},
			wantChanged: true,
		},
		{
			name:        "grant now names a different ClusterRole",
			req:         req,
			grant:       behaviorGrant(v1alpha1.TargetRequired, "cluster-admin"),
			objects:     []client.Object{behaviorOwnedRoleBinding(req, ref, "app", "jita-pod-exec")},
			wantChanged: true,
		},
		{
			name:  "RoleBinding subject changed",
			req:   req,
			grant: grant,
			objects: func() []client.Object {
				rb := behaviorOwnedRoleBinding(req, ref, "app", "jita-pod-exec")
				rb.Subjects[0].Namespace = "other"
				return []client.Object{rb}
			}(),
			wantChanged: true,
		},
		{
			name:        "grant target changed to None while RoleBinding exists",
			req:         req,
			grant:       behaviorGrant(v1alpha1.TargetNone, "jita-pod-exec"),
			objects:     []client.Object{behaviorOwnedRoleBinding(req, ref, "app", "jita-pod-exec")},
			wantChanged: true,
		},
		{
			name:        "ClusterRoleBinding with Required grant",
			req:         behaviorRequest(""),
			grant:       behaviorGrant(v1alpha1.TargetRequired, "jita-pod-exec"),
			objects:     []client.Object{behaviorOwnedClusterRoleBinding(behaviorRequest(""), ref, "jita-pod-exec")},
			wantChanged: true,
		},
		{
			name:        "invalid grant config",
			req:         req,
			grant:       v1alpha1.CatalogGrant{Name: "pod-exec", Target: v1alpha1.TargetRequired, Config: rawJSON(`{}`)},
			objects:     []client.Object{behaviorOwnedRoleBinding(req, ref, "app", "jita-pod-exec")},
			wantChanged: true,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ok, err := behaviorProvider(behaviorClient(t, tc.objects...)).IsActive(ctx, behaviorContext(tc.req, tc.grant, ref))
			if ok {
				t.Fatal("IsActive() = true, want false")
			}
			if tc.wantChanged && !errors.Is(err, provider.ErrGrantChanged) {
				t.Fatalf("IsActive() error = %v, want ErrGrantChanged", err)
			}
		})
	}

	t.Run("reader error is propagated", func(t *testing.T) {
		boom := errors.New("read failed")
		c := fake.NewClientBuilder().WithScheme(behaviorScheme(t)).WithInterceptorFuncs(interceptor.Funcs{
			Get: func(context.Context, client.WithWatch, client.ObjectKey, client.Object, ...client.GetOption) error {
				return boom
			},
		}).Build()
		ok, err := behaviorProvider(c).IsActive(ctx, behaviorContext(req, grant, ref))
		if ok || !errors.Is(err, boom) || errors.Is(err, provider.ErrGrantChanged) {
			t.Fatalf("IsActive() = (%v, %v), want (false, transient error)", ok, err)
		}
	})
}

func TestCleanupOrphansSelectsByRequestNameAndKeepsCurrentUID(t *testing.T) {
	ctx := context.Background()
	req := behaviorRequest("app")
	key := client.ObjectKeyFromObject(req)

	current := behaviorOwnedRoleBinding(req, "current", "app", "jita-pod-exec")
	oldRB := behaviorOwnedRoleBinding(req, "old-rb", "other", "jita-pod-exec")
	oldRB.Labels[LabelRequestUID] = "prior-request-uid"
	oldCRB := behaviorOwnedClusterRoleBinding(req, "old-crb", "jita-pod-exec")
	oldCRB.Labels[LabelRequestUID] = "prior-request-uid"
	otherName := behaviorOwnedRoleBinding(req, "other-name", "app", "jita-pod-exec")
	otherName.Labels[LabelRequest] = "other-request"
	unmanaged := &rbacv1.RoleBinding{
		ObjectMeta: metav1.ObjectMeta{Name: "unmanaged", Namespace: "app", UID: "unmanaged-uid", Labels: map[string]string{LabelRequest: req.Name}},
	}

	c := behaviorClient(t, current, oldRB, oldCRB, otherName, unmanaged)
	if err := behaviorProvider(c).CleanupOrphans(ctx, key, req.UID); err != nil {
		t.Fatalf("CleanupOrphans(): %v", err)
	}
	for _, obj := range []client.Object{oldRB, oldCRB} {
		if err := c.Get(ctx, client.ObjectKeyFromObject(obj), obj); !apierrors.IsNotFound(err) {
			t.Errorf("orphan %s should be deleted, got %v", obj.GetName(), err)
		}
	}
	for _, obj := range []client.Object{current, otherName, unmanaged} {
		if err := c.Get(ctx, client.ObjectKeyFromObject(obj), obj); err != nil {
			t.Errorf("binding %s should survive cleanup: %v", obj.GetName(), err)
		}
	}

	t.Run("empty keep deletes every matching binding", func(t *testing.T) {
		c := behaviorClient(t, current.DeepCopy())
		if err := behaviorProvider(c).CleanupOrphans(ctx, key, ""); err != nil {
			t.Fatalf("CleanupOrphans(): %v", err)
		}
		if err := c.Get(ctx, client.ObjectKeyFromObject(current), &rbacv1.RoleBinding{}); !apierrors.IsNotFound(err) {
			t.Fatalf("binding still present after keep=\"\": %v", err)
		}
	})

	t.Run("list errors for each binding kind propagate", func(t *testing.T) {
		for _, listType := range []string{"RoleBindingList", "ClusterRoleBindingList"} {
			c := fake.NewClientBuilder().WithScheme(behaviorScheme(t)).WithInterceptorFuncs(interceptor.Funcs{
				List: func(_ context.Context, _ client.WithWatch, list client.ObjectList, _ ...client.ListOption) error {
					if fmt.Sprintf("%T", list) == "*v1."+listType {
						return errors.New("list " + listType + " failed")
					}
					return nil
				},
			}).Build()
			if err := behaviorProvider(c).CleanupOrphans(ctx, key, ""); err == nil || !strings.Contains(err.Error(), listType) {
				t.Fatalf("CleanupOrphans() error = %v, want %s list error", err, listType)
			}
		}
	})

	t.Run("delete error propagates", func(t *testing.T) {
		c := fake.NewClientBuilder().WithScheme(behaviorScheme(t)).WithObjects(oldRB.DeepCopy()).WithInterceptorFuncs(interceptor.Funcs{
			Delete: func(context.Context, client.WithWatch, client.Object, ...client.DeleteOption) error {
				return errors.New("delete failed")
			},
		}).Build()
		if err := behaviorProvider(c).CleanupOrphans(ctx, key, ""); err == nil || !strings.Contains(err.Error(), "delete failed") {
			t.Fatalf("CleanupOrphans() error = %v, want delete error", err)
		}
	})
}

func TestConfigureCacheScopesManagedBindings(t *testing.T) {
	existingRBKey := &rbacv1.RoleBinding{}
	podKey := &corev1.Pod{}
	opts := cache.Options{ByObject: map[client.Object]cache.ByObject{
		existingRBKey: {Label: labels.Nothing()},
		podKey:        {},
	}}
	p := New()
	p.ConfigureCache(&opts)

	if len(opts.ByObject) != 3 {
		t.Fatalf("ByObject has %d entries, want 3", len(opts.ByObject))
	}
	// The existing RoleBinding key is updated in place instead of adding a duplicate.
	if _, ok := opts.ByObject[existingRBKey]; !ok {
		t.Fatal("existing RoleBinding map key was replaced instead of updated")
	}
	if _, ok := opts.ByObject[&rbacv1.RoleBinding{}]; ok {
		t.Fatal("duplicate RoleBinding key was added")
	}
	if _, ok := opts.ByObject[podKey]; !ok {
		t.Fatal("unrelated Pod cache entry was dropped")
	}
	for _, obj := range []client.Object{&rbacv1.RoleBinding{}, &rbacv1.ClusterRoleBinding{}} {
		var byObj cache.ByObject
		for key, value := range opts.ByObject {
			if fmt.Sprintf("%T", key) == fmt.Sprintf("%T", obj) {
				byObj = value
				break
			}
		}
		if byObj.Label == nil {
			t.Fatalf("%T has no label selector", obj)
		}
		if !byObj.Label.Matches(labels.Set{LabelManagedBy: ManagedByValue}) {
			t.Fatalf("%T selector does not match managed bindings", obj)
		}
		if byObj.Label.Matches(labels.Set{LabelManagedBy: "someone-else"}) {
			t.Fatalf("%T selector matches unmanaged bindings", obj)
		}
	}

	var nilOpts cache.Options
	p.ConfigureCache(&nilOpts)
	if len(nilOpts.ByObject) != 2 {
		t.Fatalf("ConfigureCache with nil ByObject created %d entries, want 2", len(nilOpts.ByObject))
	}
}

type stubManager struct {
	ctrl.Manager
	client client.Client
	reader client.Reader
}

func (m *stubManager) GetClient() client.Client { return m.client }
func (m *stubManager) GetAPIReader() client.Reader {
	return m.reader
}

func TestSetupWatchFillsClientAndAPIReader(t *testing.T) {
	c := behaviorClient(t)
	reader := behaviorClient(t)
	mgr := &stubManager{Manager: nil, client: c, reader: reader}

	p := New()
	b := builder.ControllerManagedBy(mgr)
	if err := p.SetupWatch(b, mgr, func(req types.NamespacedName) reconcile.Request {
		return reconcile.Request{NamespacedName: req}
	}); err != nil {
		t.Fatalf("SetupWatch(): %v", err)
	}
	if p.Client != c || p.APIReader != reader {
		t.Fatalf("SetupWatch() did not initialize Client and APIReader from manager")
	}

	p2 := &Provider{Client: c, APIReader: reader}
	if err := p2.SetupWatch(builder.ControllerManagedBy(mgr), mgr, func(req types.NamespacedName) reconcile.Request {
		return reconcile.Request{NamespacedName: req}
	}); err != nil {
		t.Fatalf("SetupWatch() with existing clients: %v", err)
	}
	if p2.Client != c || p2.APIReader != reader {
		t.Fatalf("SetupWatch() overwrote existing Client or APIReader")
	}
}

func TestOwnedByRequiresRequestUID(t *testing.T) {
	req := behaviorRequest("app")
	lbls := behaviorOwnedLabels(req)
	if !ownedBy(lbls, req) {
		t.Fatal("ownedBy() rejected complete labels")
	}
	emptyUID := behaviorRequest("app")
	emptyUID.UID = ""
	if ownedBy(lbls, emptyUID) {
		t.Fatal("ownedBy() accepted a request with empty UID")
	}
	for _, key := range []string{LabelManagedBy, LabelRequest, LabelRequestNamespace, LabelRequestUID} {
		changed := behaviorOwnedLabels(req)
		changed[key] = "changed"
		if ownedBy(changed, req) {
			t.Errorf("ownedBy() accepted labels with changed %s", key)
		}
	}
}
