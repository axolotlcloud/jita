package talos

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	apiextensionsv1 "k8s.io/apiextensions-apiserver/pkg/apis/apiextensions/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"

	"github.com/axolotlcloud/jita/api/v1alpha1"
	"github.com/axolotlcloud/jita/internal/catalog"
	"github.com/axolotlcloud/jita/pkg/provider"
)

func TestBreakGlassGrantGuardrails(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	certPEM, keyPEM, _ := generateTestCA(t, "test-ca", now.Add(-time.Hour), now.Add(time.Hour), false)
	ca := &corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{Name: DefaultCASecretName, Namespace: DefaultCASecretNamespace},
		Type:       corev1.SecretTypeTLS,
		Data:       map[string][]byte{corev1.TLSCertKey: certPEM, corev1.TLSPrivateKeyKey: keyPEM},
	}
	scheme := runtime.NewScheme()
	if err := corev1.AddToScheme(scheme); err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	const duration = 10 * time.Minute
	const expiryError = "expiry must be within the original request duration"
	for _, tc := range []struct {
		name        string
		change      func(*provider.GrantContext)
		wantErr     string
		validate    bool
		advanceAtCA bool
	}{
		{name: "fresh approval"},
		{name: "Kubernetes approval with auth_time", wantErr: "external approval", change: func(g *provider.GrantContext) {
			g.Request.Status.Approvals[0].By = "kubernetes:alice"
		}},
		{name: "approval before creation", wantErr: "external approval", change: func(g *provider.GrantContext) {
			g.Request.CreationTimestamp = metav1.NewTime(now.Add(time.Second))
		}},
		{name: "future approval", wantErr: "external approval", change: func(g *provider.GrantContext) {
			ap := &g.Request.Status.Approvals[0]
			at := now.Add(catalog.MaxAgeClockSkew + time.Second)
			ap.At = metav1.NewTime(at)
			ap.Claims["auth_time"] = v1alpha1.ClaimRecord{Matched: at.Format(time.RFC3339)}
		}},
		{name: "approval before marking", validate: true, wantErr: "endpoints changed or were not recorded", change: func(g *provider.GrantContext) {
			g.Request.Status.BreakGlass = false
			g.Request.Status.BreakGlassNodes = nil
		}},
		{name: "break-glass disabled while pending", validate: true, wantErr: "no longer marked BREAK-GLASS", change: func(g *provider.GrantContext) {
			g.Request.Status.BreakGlassNodes = nil
			g.Grant.Config.Raw = []byte(`{"roles":["os:reader"],"endpoints":{"cp-1":"10.0.0.11"}}`)
		}},
		{name: "endpoint changed after recording", validate: true, wantErr: "endpoints changed or were not recorded", change: func(g *provider.GrantContext) {
			g.Grant.Config.Raw = []byte(`{"breakGlass":true,"roles":["os:admin"],"endpoints":{"cp-1":"10.0.0.21"}}`)
		}},
		{name: "retry after expiry", wantErr: expiryError, change: func(g *provider.GrantContext) {
			g.ExpiresAt = now.Add(-time.Second)
			start := metav1.NewTime(g.ExpiresAt.Add(-duration))
			g.Request.Status.GrantedAt = &start
		}},
		{name: "retry extends deadline", wantErr: expiryError, change: func(g *provider.GrantContext) {
			start := metav1.NewTime(now.Add(-time.Second))
			g.Request.Status.GrantedAt = &start
		}},
		{name: "future start does not extend lifetime", wantErr: expiryError, change: func(g *provider.GrantContext) {
			start := metav1.NewTime(now.Add(time.Second))
			g.Request.Status.GrantedAt = &start
			g.ExpiresAt = start.Add(duration)
		}},
		{name: "missing original start", wantErr: expiryError, change: func(g *provider.GrantContext) {
			g.Request.Status.GrantedAt = nil
		}},
		{name: "expires while reading CA", wantErr: expiryError, advanceAtCA: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			grant := v1alpha1.CatalogGrant{
				Name: "talos-break-glass", Provider: ProviderName, Target: v1alpha1.TargetNone,
				DefaultDuration: metav1.Duration{Duration: duration}, MaxDuration: metav1.Duration{Duration: duration},
				Config: &apiextensionsv1.JSON{Raw: []byte(`{"breakGlass":true,"roles":["os:admin"],"endpoints":{"cp-1":"10.0.0.11"}}`)},
			}
			sa := v1alpha1.ServiceAccountReference{Namespace: "jita", Name: "agent"}
			at := metav1.NewTime(now)
			req := &v1alpha1.AccessRequest{
				ObjectMeta: metav1.ObjectMeta{Name: "emergency", Namespace: "jita", UID: "request-uid", CreationTimestamp: at},
				Spec:       v1alpha1.AccessRequestSpec{Grant: grant.Name, Requester: sa, RequesterUID: "agent-uid"},
				Status: v1alpha1.AccessRequestStatus{
					BreakGlass: true, BreakGlassNodes: []string{"10.0.0.11"}, GrantedAt: &at,
					Approvals: []v1alpha1.Approval{{By: "sso:alice", At: at, Claims: map[string]v1alpha1.ClaimRecord{
						"auth_time": {Matched: now.Add(-time.Minute).Format(time.RFC3339)},
					}}},
				},
			}
			gctx := provider.GrantContext{Request: req, Grant: grant, Requester: sa, ExpiresAt: now.Add(duration)}
			if tc.change != nil {
				tc.change(&gctx)
			}
			// Bind the approval to the current plan in order to exercise the
			// independent endpoint snapshot and sign-in checks.
			plan, err := ResolveBreakGlass(req, gctx.Grant)
			if err != nil {
				t.Fatal(err)
			}
			if plan != nil {
				req.Status.Approvals[0].PlanDigest = plan.Digest
			}
			clock := now
			gets := 0
			c := fake.NewClientBuilder().WithScheme(scheme).WithObjects(ca.DeepCopy()).WithInterceptorFuncs(interceptor.Funcs{
				Get: func(ctx context.Context, c client.WithWatch, key client.ObjectKey, obj client.Object, opts ...client.GetOption) error {
					gets++
					if tc.advanceAtCA && key.Name == ca.Name {
						clock = gctx.ExpiresAt
					}
					return c.Get(ctx, key, obj, opts...)
				},
			}).Build()
			p := New(Options{Clock: func() time.Time { return clock }})
			p.Client = c
			if tc.validate {
				if err := p.Validate(ctx, req, gctx.Grant); !errors.Is(err, provider.ErrRejected) || !strings.Contains(err.Error(), tc.wantErr) {
					t.Errorf("Validate = %v, want rejection containing %q", err, tc.wantErr)
				}
			}
			err = p.Grant(ctx, gctx)
			if tc.wantErr == "" {
				if err != nil {
					t.Fatalf("Grant = %v, want success", err)
				}
				return
			}
			if !errors.Is(err, provider.ErrPermanent) || !strings.Contains(err.Error(), tc.wantErr) {
				t.Errorf("Grant = %v, want permanent failure containing %q", err, tc.wantErr)
			}
			if !tc.advanceAtCA && gets != 0 {
				t.Errorf("rejected grant attempted %d Kubernetes reads before failing", gets)
			}
		})
	}
}
