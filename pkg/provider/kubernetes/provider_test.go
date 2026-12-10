package kubernetes

import (
	"context"
	"regexp"
	"testing"

	apiextensionsv1 "k8s.io/apiextensions-apiserver/pkg/apis/apiextensions/v1"
	"k8s.io/apimachinery/pkg/types"

	"github.com/axolotlcloud/jita/api/v1alpha1"
)

func rawJSON(s string) *apiextensionsv1.JSON {
	return &apiextensionsv1.JSON{Raw: []byte(s)}
}

func TestValidate(t *testing.T) {
	p := New()
	ctx := context.Background()

	tests := []struct {
		name    string
		req     *v1alpha1.AccessRequest
		grant   v1alpha1.CatalogGrant
		wantErr bool
	}{
		{
			name: "valid namespace-scoped grant",
			req:  &v1alpha1.AccessRequest{Spec: v1alpha1.AccessRequestSpec{Grant: "pod-exec", Target: "app"}},
			grant: v1alpha1.CatalogGrant{
				Name:     "pod-exec",
				Provider: ProviderName,
				Target:   &v1alpha1.TargetPolicy{Mode: v1alpha1.TargetModeRequired},
				Config:   rawJSON(`{"clusterRole":"jita-pod-exec"}`),
			},
		},
		{
			name: "valid cluster-scoped grant with omitted target policy",
			req:  &v1alpha1.AccessRequest{Spec: v1alpha1.AccessRequestSpec{Grant: "cluster-admin"}},
			grant: v1alpha1.CatalogGrant{
				Name:     "cluster-admin",
				Provider: ProviderName,
				Config:   rawJSON(`{"clusterRole":"cluster-admin"}`),
			},
		},
		{
			name: "valid optional target grant without target",
			req:  &v1alpha1.AccessRequest{Spec: v1alpha1.AccessRequestSpec{Grant: "flex"}},
			grant: v1alpha1.CatalogGrant{
				Name:     "flex",
				Provider: ProviderName,
				Target:   &v1alpha1.TargetPolicy{Mode: v1alpha1.TargetModeOptional},
				Config:   rawJSON(`{"clusterRole":"admin"}`),
			},
		},
		{
			name: "rejects unknown JSON fields in config",
			req:  &v1alpha1.AccessRequest{Spec: v1alpha1.AccessRequestSpec{Grant: "pod-exec", Target: "app"}},
			grant: v1alpha1.CatalogGrant{
				Name:     "pod-exec",
				Provider: ProviderName,
				Target:   &v1alpha1.TargetPolicy{Mode: v1alpha1.TargetModeRequired},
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
				Target:   &v1alpha1.TargetPolicy{Mode: v1alpha1.TargetModeRequired},
			},
			wantErr: true,
		},
		{
			name: "rejects empty clusterRole",
			req:  &v1alpha1.AccessRequest{Spec: v1alpha1.AccessRequestSpec{Grant: "pod-exec", Target: "app"}},
			grant: v1alpha1.CatalogGrant{
				Name:     "pod-exec",
				Provider: ProviderName,
				Target:   &v1alpha1.TargetPolicy{Mode: v1alpha1.TargetModeRequired},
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
				Target:   &v1alpha1.TargetPolicy{Mode: v1alpha1.TargetModeRequired},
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
				Target:   &v1alpha1.TargetPolicy{Mode: v1alpha1.TargetModeRequired},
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
				Target:   &v1alpha1.TargetPolicy{Mode: v1alpha1.TargetModeRequired},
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
				Target:   &v1alpha1.TargetPolicy{Mode: v1alpha1.TargetModeRequired},
				Config:   rawJSON(`{"clusterRole":"jita-pod-exec"}`),
			},
			wantErr: true,
		},
		{
			name: "rejects target when mode is None",
			req:  &v1alpha1.AccessRequest{Spec: v1alpha1.AccessRequestSpec{Grant: "cluster-admin", Target: "app"}},
			grant: v1alpha1.CatalogGrant{
				Name:     "cluster-admin",
				Provider: ProviderName,
				Target:   &v1alpha1.TargetPolicy{Mode: v1alpha1.TargetModeNone},
				Config:   rawJSON(`{"clusterRole":"cluster-admin"}`),
			},
			wantErr: true,
		},
		{
			name: "rejects empty target when mode is Required",
			req:  &v1alpha1.AccessRequest{Spec: v1alpha1.AccessRequestSpec{Grant: "pod-exec"}},
			grant: v1alpha1.CatalogGrant{
				Name:     "pod-exec",
				Provider: ProviderName,
				Target:   &v1alpha1.TargetPolicy{Mode: v1alpha1.TargetModeRequired},
				Config:   rawJSON(`{"clusterRole":"jita-pod-exec"}`),
			},
			wantErr: true,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			err := p.Validate(ctx, tc.req, tc.grant)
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
