package kubernetes

import (
	"context"
	"errors"
	"regexp"
	"strings"
	"testing"

	corev1 "k8s.io/api/core/v1"
	rbacv1 "k8s.io/api/rbac/v1"
	apiextensionsv1 "k8s.io/apiextensions-apiserver/pkg/apis/apiextensions/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"

	"github.com/axolotlcloud/jita/api/v1alpha1"
	"github.com/axolotlcloud/jita/pkg/provider"
)

func rawJSON(s string) *apiextensionsv1.JSON {
	return &apiextensionsv1.JSON{Raw: []byte(s)}
}

func TestValidate(t *testing.T) {
	p := New("jita", "jita-system")
	ctx := context.Background()

	tests := []struct {
		name     string
		req      *v1alpha1.AccessRequest
		grant    v1alpha1.CatalogGrant
		provider *Provider
		wantErr  bool
	}{
		{
			name: "valid namespace-scoped grant",
			req:  &v1alpha1.AccessRequest{Spec: v1alpha1.AccessRequestSpec{Grant: "pod-exec", Target: "app"}},
			grant: v1alpha1.CatalogGrant{
				Name:     "pod-exec",
				Provider: ProviderName,
				Scope:    v1alpha1.GrantScopeNamespace,
				Config:   rawJSON(`{"clusterRole":"jita-pod-exec"}`),
			},
		},
		{
			name: "valid cluster-scoped grant",
			req:  &v1alpha1.AccessRequest{Spec: v1alpha1.AccessRequestSpec{Grant: "cluster-admin"}},
			grant: v1alpha1.CatalogGrant{
				Name:     "cluster-admin",
				Provider: ProviderName,
				Scope:    v1alpha1.GrantScopeCluster,
				Config:   rawJSON(`{"clusterRole":"cluster-admin"}`),
			},
		},
		{
			name: "rejects a grant without a scope",
			req:  &v1alpha1.AccessRequest{Spec: v1alpha1.AccessRequestSpec{Grant: "flex"}},
			grant: v1alpha1.CatalogGrant{
				Name:     "flex",
				Provider: ProviderName,
				Config:   rawJSON(`{"clusterRole":"admin"}`),
			},
			wantErr: true,
		},
		{
			name: "rejects unknown JSON fields in config",
			req:  &v1alpha1.AccessRequest{Spec: v1alpha1.AccessRequestSpec{Grant: "pod-exec", Target: "app"}},
			grant: v1alpha1.CatalogGrant{
				Name:     "pod-exec",
				Provider: ProviderName,
				Scope:    v1alpha1.GrantScopeNamespace,
				Config:   rawJSON(`{"clusterRole":"jita-pod-exec","unexpected":true}`),
			},
			wantErr: true,
		},
		{
			name: "rejects missing config",
			req:  &v1alpha1.AccessRequest{Spec: v1alpha1.AccessRequestSpec{Grant: "pod-exec", Target: "app"}},
			grant: v1alpha1.CatalogGrant{
				Name:     "pod-exec",
				Provider: ProviderName,
				Scope:    v1alpha1.GrantScopeNamespace,
			},
			wantErr: true,
		},
		{
			name: "rejects empty clusterRole",
			req:  &v1alpha1.AccessRequest{Spec: v1alpha1.AccessRequestSpec{Grant: "pod-exec", Target: "app"}},
			grant: v1alpha1.CatalogGrant{
				Name:     "pod-exec",
				Provider: ProviderName,
				Scope:    v1alpha1.GrantScopeNamespace,
				Config:   rawJSON(`{"clusterRole":""}`),
			},
			wantErr: true,
		},
		{
			name: "rejects trailing JSON data",
			req:  &v1alpha1.AccessRequest{Spec: v1alpha1.AccessRequestSpec{Grant: "pod-exec", Target: "app"}},
			grant: v1alpha1.CatalogGrant{
				Name:     "pod-exec",
				Provider: ProviderName,
				Scope:    v1alpha1.GrantScopeNamespace,
				Config:   rawJSON(`{"clusterRole":"admin"}{"extra":1}`),
			},
			wantErr: true,
		},
		{
			name: "always refuses jita namespace even when the catalog omits a forbidden list",
			req:  &v1alpha1.AccessRequest{Spec: v1alpha1.AccessRequestSpec{Grant: "pod-exec", Target: "jita"}},
			grant: v1alpha1.CatalogGrant{
				Name:     "pod-exec",
				Provider: ProviderName,
				Scope:    v1alpha1.GrantScopeNamespace,
				Config:   rawJSON(`{"clusterRole":"jita-pod-exec"}`),
			},
			wantErr: true,
		},
		{
			name: "always refuses jita-system namespace",
			req:  &v1alpha1.AccessRequest{Spec: v1alpha1.AccessRequestSpec{Grant: "pod-exec", Target: "jita-system"}},
			grant: v1alpha1.CatalogGrant{
				Name:     "pod-exec",
				Provider: ProviderName,
				Scope:    v1alpha1.GrantScopeNamespace,
				Config:   rawJSON(`{"clusterRole":"jita-pod-exec"}`),
			},
			wantErr: true,
		},
		{
			name: "always refuses kube-system namespace",
			req:  &v1alpha1.AccessRequest{Spec: v1alpha1.AccessRequestSpec{Grant: "pod-exec", Target: "kube-system"}},
			grant: v1alpha1.CatalogGrant{
				Name:     "pod-exec",
				Provider: ProviderName,
				Scope:    v1alpha1.GrantScopeNamespace,
				Config:   rawJSON(`{"clusterRole":"jita-pod-exec"}`),
			},
			wantErr: true,
		},
		{
			name: "allows the jita namespace when it isn't configured as forbidden",
			req:  &v1alpha1.AccessRequest{Spec: v1alpha1.AccessRequestSpec{Grant: "pod-exec", Target: "jita"}},
			grant: v1alpha1.CatalogGrant{
				Name:     "pod-exec",
				Provider: ProviderName,
				Scope:    v1alpha1.GrantScopeNamespace,
				Config:   rawJSON(`{"clusterRole":"jita-pod-exec"}`),
			},
			provider: New("other-requests", "other-system"),
		},
		{
			name: "refuses a configured forbidden namespace",
			req:  &v1alpha1.AccessRequest{Spec: v1alpha1.AccessRequestSpec{Grant: "pod-exec", Target: "other-system"}},
			grant: v1alpha1.CatalogGrant{
				Name:     "pod-exec",
				Provider: ProviderName,
				Scope:    v1alpha1.GrantScopeNamespace,
				Config:   rawJSON(`{"clusterRole":"jita-pod-exec"}`),
			},
			provider: New("other-requests", "other-system"),
			wantErr:  true,
		},
		{
			name: "always refuses kube-system even with no configured namespaces",
			req:  &v1alpha1.AccessRequest{Spec: v1alpha1.AccessRequestSpec{Grant: "pod-exec", Target: "kube-system"}},
			grant: v1alpha1.CatalogGrant{
				Name:     "pod-exec",
				Provider: ProviderName,
				Scope:    v1alpha1.GrantScopeNamespace,
				Config:   rawJSON(`{"clusterRole":"jita-pod-exec"}`),
			},
			provider: New(),
			wantErr:  true,
		},
		{
			name: "rejects target for a cluster-scoped grant",
			req:  &v1alpha1.AccessRequest{Spec: v1alpha1.AccessRequestSpec{Grant: "cluster-admin", Target: "app"}},
			grant: v1alpha1.CatalogGrant{
				Name:     "cluster-admin",
				Provider: ProviderName,
				Scope:    v1alpha1.GrantScopeCluster,
				Config:   rawJSON(`{"clusterRole":"cluster-admin"}`),
			},
			wantErr: true,
		},
		{
			name: "rejects empty target for a namespace-scoped grant",
			req:  &v1alpha1.AccessRequest{Spec: v1alpha1.AccessRequestSpec{Grant: "pod-exec"}},
			grant: v1alpha1.CatalogGrant{
				Name:     "pod-exec",
				Provider: ProviderName,
				Scope:    v1alpha1.GrantScopeNamespace,
				Config:   rawJSON(`{"clusterRole":"jita-pod-exec"}`),
			},
			wantErr: true,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			prov := p
			if tc.provider != nil {
				prov = tc.provider
			}
			err := prov.Validate(ctx, tc.req, tc.grant)
			if tc.wantErr && err == nil {
				t.Fatal("expected error, got nil")
			}
			if !tc.wantErr && err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
		})
	}
}

func TestBindingName(t *testing.T) {
	dnsLabel := regexp.MustCompile(`^[a-z0-9]([-a-z0-9]*[a-z0-9])?$`)

	name1 := BindingName("secrets-reader", types.UID("550e8400-e29b-41d4-a716-446655440000"))
	name2 := BindingName("secrets-reader", types.UID("550e8400-e29b-41d4-a716-446655440000"))
	name3 := BindingName("secrets-reader", types.UID("660e8400-e29b-41d4-a716-446655440000"))

	if name1 != name2 {
		t.Fatalf("BindingName is not deterministic: %q != %q", name1, name2)
	}
	if name1 == name3 {
		t.Fatalf("distinct UIDs produced the same BindingName: %q", name1)
	}
	if !dnsLabel.MatchString(name1) {
		t.Errorf("BindingName %q is not a valid DNS label", name1)
	}

	longGrant := "a234567890123456789012345678901234567890" // CRD maxLength=40
	longName := BindingName(longGrant, types.UID("uid-123"))
	if len(longName) > 63 {
		t.Errorf("BindingName length %d exceeds 63: %q", len(longName), longName)
	}
	if !dnsLabel.MatchString(longName) {
		t.Errorf("BindingName %q is not a valid DNS label", longName)
	}
}

func TestGrantTreatsAForbiddenBindAsPermanent(t *testing.T) {
	scheme := runtime.NewScheme()
	if err := rbacv1.AddToScheme(scheme); err != nil {
		t.Fatalf("add rbac to scheme: %v", err)
	}
	c := fake.NewClientBuilder().WithScheme(scheme).WithInterceptorFuncs(interceptor.Funcs{
		Create: func(context.Context, client.WithWatch, client.Object, ...client.CreateOption) error {
			return apierrors.NewForbidden(rbacv1.Resource("rolebindings"), "x", errors.New("not allowed to bind"))
		},
	}).Build()
	p := &Provider{Client: c, APIReader: c}
	gctx := provider.GrantContext{
		Request: &v1alpha1.AccessRequest{
			ObjectMeta: metav1.ObjectMeta{Name: "r", Namespace: "jita", UID: "uid"},
			Spec:       v1alpha1.AccessRequestSpec{Grant: "pod-exec", Target: "app"},
		},
		Grant: v1alpha1.CatalogGrant{
			Name:   "pod-exec",
			Scope:  v1alpha1.GrantScopeNamespace,
			Config: rawJSON(`{"clusterRole":"unlisted"}`),
		},
		Requester: v1alpha1.ServiceAccountReference{Namespace: "jita", Name: "agent"},
		GrantRef:  "jita-pod-exec-12345678",
	}
	if err := p.Grant(context.Background(), gctx); !errors.Is(err, provider.ErrPermanent) {
		t.Fatalf("expected a permanent error, got %v", err)
	}
}

func TestNamespaceSelector(t *testing.T) {
	scheme := runtime.NewScheme()
	if err := corev1.AddToScheme(scheme); err != nil {
		t.Fatalf("add corev1 to scheme: %v", err)
	}
	if err := rbacv1.AddToScheme(scheme); err != nil {
		t.Fatalf("add rbacv1 to scheme: %v", err)
	}

	c := fake.NewClientBuilder().WithScheme(scheme).WithObjects(
		&corev1.Namespace{
			ObjectMeta: metav1.ObjectMeta{
				Name:   "app",
				Labels: map[string]string{"env": "dev"},
			},
		},
		&corev1.Namespace{
			ObjectMeta: metav1.ObjectMeta{
				Name:   "protected",
				Labels: map[string]string{"jita.axolotl.cloud/protected": "true"},
			},
		},
	).Build()

	p := &Provider{
		Client:              c,
		APIReader:           c,
		ForbiddenNamespaces: []string{"jita", "jita-system"},
	}
	ctx := context.Background()

	protectedSelector := `{"clusterRole":"admin","namespaceSelector":{"matchExpressions":[{"key":"jita.axolotl.cloud/protected","operator":"DoesNotExist"}]}}`
	envSelector := `{"clusterRole":"admin","namespaceSelector":{"matchLabels":{"env":"dev"}}}`

	tests := []struct {
		name        string
		req         *v1alpha1.AccessRequest
		grant       v1alpha1.CatalogGrant
		wantErrPart string
	}{
		{
			name: "matching namespace passes DoesNotExist selector",
			req:  &v1alpha1.AccessRequest{Spec: v1alpha1.AccessRequestSpec{Grant: "ns-admin", Target: "app"}},
			grant: v1alpha1.CatalogGrant{
				Name:     "ns-admin",
				Provider: ProviderName,
				Scope:    v1alpha1.GrantScopeNamespace,
				Config:   rawJSON(protectedSelector),
			},
		},
		{
			name: "matching namespace passes matchLabels selector",
			req:  &v1alpha1.AccessRequest{Spec: v1alpha1.AccessRequestSpec{Grant: "ns-admin", Target: "app"}},
			grant: v1alpha1.CatalogGrant{
				Name:     "ns-admin",
				Provider: ProviderName,
				Scope:    v1alpha1.GrantScopeNamespace,
				Config:   rawJSON(envSelector),
			},
		},
		{
			name: "non-matching namespace fails DoesNotExist selector",
			req:  &v1alpha1.AccessRequest{Spec: v1alpha1.AccessRequestSpec{Grant: "ns-admin", Target: "protected"}},
			grant: v1alpha1.CatalogGrant{
				Name:     "ns-admin",
				Provider: ProviderName,
				Scope:    v1alpha1.GrantScopeNamespace,
				Config:   rawJSON(protectedSelector),
			},
			wantErrPart: "does not match namespaceSelector",
		},
		{
			name: "non-matching namespace fails matchLabels selector",
			req:  &v1alpha1.AccessRequest{Spec: v1alpha1.AccessRequestSpec{Grant: "ns-admin", Target: "protected"}},
			grant: v1alpha1.CatalogGrant{
				Name:     "ns-admin",
				Provider: ProviderName,
				Scope:    v1alpha1.GrantScopeNamespace,
				Config:   rawJSON(envSelector),
			},
			wantErrPart: "does not match namespaceSelector",
		},
		{
			name: "missing namespace fails validation",
			req:  &v1alpha1.AccessRequest{Spec: v1alpha1.AccessRequestSpec{Grant: "ns-admin", Target: "missing"}},
			grant: v1alpha1.CatalogGrant{
				Name:     "ns-admin",
				Provider: ProviderName,
				Scope:    v1alpha1.GrantScopeNamespace,
				Config:   rawJSON(protectedSelector),
			},
			wantErrPart: "does not exist",
		},
		{
			name: "empty selector matches existing namespace",
			req:  &v1alpha1.AccessRequest{Spec: v1alpha1.AccessRequestSpec{Grant: "ns-admin", Target: "app"}},
			grant: v1alpha1.CatalogGrant{
				Name:     "ns-admin",
				Provider: ProviderName,
				Scope:    v1alpha1.GrantScopeNamespace,
				Config:   rawJSON(`{"clusterRole":"admin","namespaceSelector":{}}`),
			},
		},
		{
			name: "empty selector rejects missing namespace",
			req:  &v1alpha1.AccessRequest{Spec: v1alpha1.AccessRequestSpec{Grant: "ns-admin", Target: "missing"}},
			grant: v1alpha1.CatalogGrant{
				Name:     "ns-admin",
				Provider: ProviderName,
				Scope:    v1alpha1.GrantScopeNamespace,
				Config:   rawJSON(`{"clusterRole":"admin","namespaceSelector":{}}`),
			},
			wantErrPart: "does not exist",
		},
		{
			name: "selector on a Cluster grant is rejected",
			req:  &v1alpha1.AccessRequest{Spec: v1alpha1.AccessRequestSpec{Grant: "cluster-admin"}},
			grant: v1alpha1.CatalogGrant{
				Name:     "cluster-admin",
				Provider: ProviderName,
				Scope:    v1alpha1.GrantScopeCluster,
				Config:   rawJSON(protectedSelector),
			},
			wantErrPart: "applies only to Namespace-scoped grants",
		},
		{
			name: "invalid operator in selector is rejected",
			req:  &v1alpha1.AccessRequest{Spec: v1alpha1.AccessRequestSpec{Grant: "ns-admin", Target: "app"}},
			grant: v1alpha1.CatalogGrant{
				Name:     "ns-admin",
				Provider: ProviderName,
				Scope:    v1alpha1.GrantScopeNamespace,
				Config:   rawJSON(`{"clusterRole":"admin","namespaceSelector":{"matchExpressions":[{"key":"env","operator":"Bogus"}]}}`),
			},
			wantErrPart: "invalid config.namespaceSelector",
		},
		{
			name: "DoesNotExist with values is rejected",
			req:  &v1alpha1.AccessRequest{Spec: v1alpha1.AccessRequestSpec{Grant: "ns-admin", Target: "app"}},
			grant: v1alpha1.CatalogGrant{
				Name:     "ns-admin",
				Provider: ProviderName,
				Scope:    v1alpha1.GrantScopeNamespace,
				Config:   rawJSON(`{"clusterRole":"admin","namespaceSelector":{"matchExpressions":[{"key":"env","operator":"DoesNotExist","values":["prod"]}]}}`),
			},
			wantErrPart: "invalid config.namespaceSelector",
		},
		{
			name: "unknown field inside namespaceSelector is rejected",
			req:  &v1alpha1.AccessRequest{Spec: v1alpha1.AccessRequestSpec{Grant: "ns-admin", Target: "app"}},
			grant: v1alpha1.CatalogGrant{
				Name:     "ns-admin",
				Provider: ProviderName,
				Scope:    v1alpha1.GrantScopeNamespace,
				Config:   rawJSON(`{"clusterRole":"admin","namespaceSelector":{"bogus":true}}`),
			},
			wantErrPart: "invalid kubernetes config",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			err := p.Validate(ctx, tc.req, tc.grant)
			if tc.wantErrPart == "" {
				if err != nil {
					t.Fatalf("unexpected error: %v", err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tc.wantErrPart) {
				t.Fatalf("expected error containing %q, got %v", tc.wantErrPart, err)
			}
			if !errors.Is(err, provider.ErrRejected) {
				t.Fatalf("expected error wrapping provider.ErrRejected, got %v", err)
			}
		})
	}

	t.Run("transient namespace Get error is not wrapped as ErrRejected", func(t *testing.T) {
		transientErr := apierrors.NewInternalError(errors.New("apiserver unavailable"))
		errClient := fake.NewClientBuilder().WithScheme(scheme).WithInterceptorFuncs(interceptor.Funcs{
			Get: func(context.Context, client.WithWatch, client.ObjectKey, client.Object, ...client.GetOption) error {
				return transientErr
			},
		}).Build()
		tp := &Provider{Client: errClient, APIReader: errClient}
		err := tp.Validate(ctx,
			&v1alpha1.AccessRequest{Spec: v1alpha1.AccessRequestSpec{Grant: "ns-admin", Target: "app"}},
			v1alpha1.CatalogGrant{
				Name:     "ns-admin",
				Provider: ProviderName,
				Scope:    v1alpha1.GrantScopeNamespace,
				Config:   rawJSON(protectedSelector),
			},
		)
		if err == nil {
			t.Fatal("expected transient error, got nil")
		}
		if errors.Is(err, provider.ErrRejected) {
			t.Fatalf("transient Get error must not wrap provider.ErrRejected, got %v", err)
		}
	})

	t.Run("Grant rejects non-matching and missing namespaces as permanent errors", func(t *testing.T) {
		for _, target := range []string{"protected", "missing"} {
			gctx := provider.GrantContext{
				Request: &v1alpha1.AccessRequest{
					ObjectMeta: metav1.ObjectMeta{Name: "r-" + target, Namespace: "jita", UID: types.UID("uid-" + target)},
					Spec:       v1alpha1.AccessRequestSpec{Grant: "ns-admin", Target: target},
				},
				Grant: v1alpha1.CatalogGrant{
					Name:     "ns-admin",
					Provider: ProviderName,
					Scope:    v1alpha1.GrantScopeNamespace,
					Config:   rawJSON(protectedSelector),
				},
				Requester: v1alpha1.ServiceAccountReference{Namespace: "jita", Name: "agent"},
				GrantRef:  "jita-ns-admin-12345678",
			}
			if err := p.Grant(ctx, gctx); !errors.Is(err, provider.ErrPermanent) {
				t.Fatalf("target %q: expected permanent error, got %v", target, err)
			}
		}
	})
}
