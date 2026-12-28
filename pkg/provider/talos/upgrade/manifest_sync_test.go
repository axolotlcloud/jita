package upgrade

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	cosiapi "github.com/cosi-project/runtime/api/v1alpha1"
	cosires "github.com/cosi-project/runtime/pkg/resource"
	"github.com/cosi-project/runtime/pkg/state/impl/inmem"
	cosipbserver "github.com/cosi-project/runtime/pkg/state/protobuf/server"
	"github.com/siderolabs/go-kubernetes/kubernetes/ssa"
	"github.com/siderolabs/talos/pkg/machinery/api/machine"
	"github.com/siderolabs/talos/pkg/machinery/config/configloader"
	"github.com/siderolabs/talos/pkg/machinery/constants"
	taloscfg "github.com/siderolabs/talos/pkg/machinery/resources/config"
	talosk8sres "github.com/siderolabs/talos/pkg/machinery/resources/k8s"
	talosv1alpha1 "github.com/siderolabs/talos/pkg/machinery/resources/v1alpha1"
	"google.golang.org/grpc"
	"google.golang.org/grpc/metadata"
	admissionv1 "k8s.io/api/admissionregistration/v1"
	appsv1 "k8s.io/api/apps/v1"
	authenticationv1 "k8s.io/api/authentication/v1"
	authzv1 "k8s.io/api/authorization/v1"
	autoscalingv1 "k8s.io/api/autoscaling/v1"
	corev1 "k8s.io/api/core/v1"
	rbacv1 "k8s.io/api/rbac/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/apimachinery/pkg/util/intstr"
	"k8s.io/client-go/kubernetes"
	k8sfake "k8s.io/client-go/kubernetes/fake"
	k8sscheme "k8s.io/client-go/kubernetes/scheme"
	"k8s.io/client-go/rest"
	k8stesting "k8s.io/client-go/testing"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/envtest"

	"github.com/axolotlcloud/jita/api/v1alpha1"
	"github.com/axolotlcloud/jita/internal/admissiontest"
	"github.com/axolotlcloud/jita/pkg/controller"
	"github.com/axolotlcloud/jita/pkg/provider"
	"github.com/axolotlcloud/jita/pkg/provider/talos"
)

func TestIsBootstrapTokenSecret(t *testing.T) {
	cases := []struct {
		name string
		obj  *unstructured.Unstructured
		want bool
	}{
		{
			name: "valid bootstrap token secret",
			obj: &unstructured.Unstructured{Object: map[string]any{
				"apiVersion": "v1",
				"kind":       "Secret",
				"metadata":   map[string]any{"name": "bootstrap-token-abcdef", "namespace": "kube-system"},
				"type":       "bootstrap.kubernetes.io/token",
			}},
			want: true,
		},
		{name: "nil object", obj: nil, want: false},
		{
			name: "wrong namespace",
			obj: &unstructured.Unstructured{Object: map[string]any{
				"apiVersion": "v1",
				"kind":       "Secret",
				"metadata":   map[string]any{"name": "bootstrap-token-abcdef", "namespace": "default"},
				"type":       "bootstrap.kubernetes.io/token",
			}},
			want: false,
		},
		{
			name: "wrong type",
			obj: &unstructured.Unstructured{Object: map[string]any{
				"apiVersion": "v1",
				"kind":       "Secret",
				"metadata":   map[string]any{"name": "bootstrap-token-abcdef", "namespace": "kube-system"},
				"type":       "Opaque",
			}},
			want: false,
		},
		{
			name: "empty token id",
			obj: &unstructured.Unstructured{Object: map[string]any{
				"apiVersion": "v1",
				"kind":       "Secret",
				"metadata":   map[string]any{"name": "bootstrap-token-", "namespace": "kube-system"},
				"type":       "bootstrap.kubernetes.io/token",
			}},
			want: false,
		},
		{
			name: "non-secret kind",
			obj: &unstructured.Unstructured{Object: map[string]any{
				"apiVersion": "v1",
				"kind":       "ConfigMap",
				"metadata":   map[string]any{"name": "bootstrap-token-abcdef", "namespace": "kube-system"},
				"type":       "bootstrap.kubernetes.io/token",
			}},
			want: false,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := isBootstrapTokenSecret(tc.obj); got != tc.want {
				t.Fatalf("isBootstrapTokenSecret = %v, want %v", got, tc.want)
			}
		})
	}
}

func TestIsKubeconfigInClusterConfigMap(t *testing.T) {
	cases := []struct {
		name string
		obj  *unstructured.Unstructured
		want bool
	}{
		{
			name: "exact kubeconfig-in-cluster ConfigMap",
			obj: &unstructured.Unstructured{Object: map[string]any{
				"apiVersion": "v1",
				"kind":       "ConfigMap",
				"metadata":   map[string]any{"name": "kubeconfig-in-cluster", "namespace": "kube-system"},
			}},
			want: true,
		},
		{name: "nil object", obj: nil, want: false},
		{
			name: "wrong namespace",
			obj: &unstructured.Unstructured{Object: map[string]any{
				"apiVersion": "v1",
				"kind":       "ConfigMap",
				"metadata":   map[string]any{"name": "kubeconfig-in-cluster", "namespace": "default"},
			}},
			want: false,
		},
		{
			name: "wrong kind",
			obj: &unstructured.Unstructured{Object: map[string]any{
				"apiVersion": "v1",
				"kind":       "Secret",
				"metadata":   map[string]any{"name": "kubeconfig-in-cluster", "namespace": "kube-system"},
			}},
			want: false,
		},
		{
			name: "wrong name",
			obj: &unstructured.Unstructured{Object: map[string]any{
				"apiVersion": "v1",
				"kind":       "ConfigMap",
				"metadata":   map[string]any{"name": "coredns", "namespace": "kube-system"},
			}},
			want: false,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := isKubeconfigInClusterConfigMap(tc.obj); got != tc.want {
				t.Fatalf("isKubeconfigInClusterConfigMap = %v, want %v", got, tc.want)
			}
		})
	}
}

func newServedFakeClientset() *k8sfake.Clientset {
	cs := k8sfake.NewClientset()
	cs.Resources = []*metav1.APIResourceList{
		{
			GroupVersion: "v1",
			APIResources: []metav1.APIResource{
				{Name: "configmaps", Namespaced: true, Kind: "ConfigMap"},
				{Name: "serviceaccounts", Namespaced: true, Kind: "ServiceAccount"},
				{Name: "services", Namespaced: true, Kind: "Service"},
				{Name: "namespaces", Namespaced: false, Kind: "Namespace"},
			},
		},
		{
			GroupVersion: "apps/v1",
			APIResources: []metav1.APIResource{
				{Name: "deployments", Namespaced: true, Kind: "Deployment"},
			},
		},
		{
			GroupVersion: "rbac.authorization.k8s.io/v1",
			APIResources: []metav1.APIResource{
				{Name: "clusterroles", Namespaced: false, Kind: "ClusterRole"},
				{Name: "clusterrolebindings", Namespaced: false, Kind: "ClusterRoleBinding"},
			},
		},
	}
	return cs
}

func TestPreflightManifestSyncRBAC(t *testing.T) {
	ctx := context.Background()
	sampleObjs := []*unstructured.Unstructured{
		{Object: map[string]any{
			"apiVersion": "v1",
			"kind":       "ConfigMap",
			"metadata":   map[string]any{"name": "coredns", "namespace": "kube-system"},
		}},
		{Object: map[string]any{
			"apiVersion": "apps/v1",
			"kind":       "Deployment",
			"metadata":   map[string]any{"name": "coredns", "namespace": "kube-system"},
		}},
	}

	t.Run("rejects Secret before SSAR", func(t *testing.T) {
		cs := newServedFakeClientset()
		ssarCalled := false
		cs.PrependReactor("create", "selfsubjectaccessreviews", func(action k8stesting.Action) (bool, runtime.Object, error) {
			ssarCalled = true
			return true, &authzv1.SelfSubjectAccessReview{Status: authzv1.SubjectAccessReviewStatus{Allowed: true}}, nil
		})
		objs := append(slices.Clone(sampleObjs), &unstructured.Unstructured{Object: map[string]any{
			"apiVersion": "v1",
			"kind":       "Secret",
			"metadata":   map[string]any{"name": "unexpected-secret", "namespace": "kube-system"},
		}})
		if _, _, err := preflightManifestSyncRBAC(ctx, cs, objs, false); err == nil || !strings.Contains(err.Error(), "forbidden Kubernetes resource") {
			t.Fatalf("expected forbidden resource error for Secret, got %v", err)
		}
		if ssarCalled {
			t.Fatal("expected Secret to fail closed before issuing SSAR")
		}
	})

	t.Run("rejects kubeconfig-in-cluster before SSAR", func(t *testing.T) {
		cs := newServedFakeClientset()
		ssarCalled := false
		cs.PrependReactor("create", "selfsubjectaccessreviews", func(action k8stesting.Action) (bool, runtime.Object, error) {
			ssarCalled = true
			return true, &authzv1.SelfSubjectAccessReview{Status: authzv1.SubjectAccessReviewStatus{Allowed: true}}, nil
		})
		objs := append(slices.Clone(sampleObjs), &unstructured.Unstructured{Object: map[string]any{
			"apiVersion": "v1",
			"kind":       "ConfigMap",
			"metadata":   map[string]any{"name": "kubeconfig-in-cluster", "namespace": "kube-system"},
		}})
		if _, _, err := preflightManifestSyncRBAC(ctx, cs, objs, false); err == nil || !strings.Contains(err.Error(), "outside the supported manifest-sync allowlist") {
			t.Fatalf("expected allowlist rejection for kubeconfig-in-cluster, got %v", err)
		}
		if ssarCalled {
			t.Fatal("expected kubeconfig-in-cluster rejected before SSAR")
		}
	})

	t.Run("rejects jita-system/jita-talos-boot-lineage before SSAR even if SSAR allows all", func(t *testing.T) {
		cs := newServedFakeClientset()
		ssarCalled := false
		cs.PrependReactor("create", "selfsubjectaccessreviews", func(action k8stesting.Action) (bool, runtime.Object, error) {
			ssarCalled = true
			return true, &authzv1.SelfSubjectAccessReview{Status: authzv1.SubjectAccessReviewStatus{Allowed: true}}, nil
		})
		objs := append(slices.Clone(sampleObjs), &unstructured.Unstructured{Object: map[string]any{
			"apiVersion": "v1",
			"kind":       "ConfigMap",
			"metadata":   map[string]any{"name": "jita-talos-boot-lineage", "namespace": "jita-system"},
		}})
		if _, _, err := preflightManifestSyncRBAC(ctx, cs, objs, false); err == nil || !strings.Contains(err.Error(), "outside the supported manifest-sync allowlist") {
			t.Fatalf("expected allowlist rejection for jita-talos-boot-lineage, got %v", err)
		}
		if ssarCalled {
			t.Fatal("expected standing provider object to fail closed BEFORE SSAR")
		}
	})

	t.Run("fails closed on unserved API version before SSAR", func(t *testing.T) {
		cs := k8sfake.NewClientset()
		cs.Resources = []*metav1.APIResourceList{{
			GroupVersion: "v1",
			APIResources: []metav1.APIResource{{Name: "configmaps", Namespaced: true, Kind: "ConfigMap"}},
		}}
		ssarCalled := false
		cs.PrependReactor("create", "selfsubjectaccessreviews", func(action k8stesting.Action) (bool, runtime.Object, error) {
			ssarCalled = true
			return true, &authzv1.SelfSubjectAccessReview{Status: authzv1.SubjectAccessReviewStatus{Allowed: true}}, nil
		})
		if _, _, err := preflightManifestSyncRBAC(ctx, cs, sampleObjs, false); err == nil || !strings.Contains(err.Error(), "not served by this cluster") {
			t.Fatalf("expected strict discovery error for unserved apps/v1, got %v", err)
		}
		if ssarCalled {
			t.Fatal("expected unserved API version to fail closed before SSAR")
		}
	})

	t.Run("legacy vs SSA allowed targets and trimmed named-only SSAR checks", func(t *testing.T) {
		run := func(useSSA bool) (map[k8sMutationTarget]struct{}, []authzv1.ResourceAttributes) {
			cs := newServedFakeClientset()
			var seen []authzv1.ResourceAttributes
			cs.PrependReactor("create", "selfsubjectaccessreviews", func(action k8stesting.Action) (bool, runtime.Object, error) {
				ca := action.(k8stesting.CreateAction)
				sar := ca.GetObject().(*authzv1.SelfSubjectAccessReview).DeepCopy()
				if sar.Spec.ResourceAttributes != nil {
					seen = append(seen, *sar.Spec.ResourceAttributes)
				}
				sar.Status.Allowed = true
				return true, sar, nil
			})
			_, allowed, err := preflightManifestSyncRBAC(ctx, cs, sampleObjs, useSSA)
			if err != nil {
				t.Fatalf("preflightManifestSyncRBAC(useSSA=%v): %v", useSSA, err)
			}
			return allowed, seen
		}

		invTarget := k8sMutationTarget{
			Group:     "",
			Resource:  "configmaps",
			Namespace: constants.KubernetesInventoryNamespace,
			Name:      constants.KubernetesBootstrapManifestsInventoryName,
		}
		legacyAllowed, legacyChecks := run(false)
		if _, ok := legacyAllowed[invTarget]; ok {
			t.Fatal("legacy sync must NOT allow SSA inventory ConfigMap")
		}
		for _, ra := range legacyChecks {
			if ra.Verb == "create" || ra.Resource == "replicasets" || ra.Name == "" || ra.Name == invTarget.Name {
				t.Fatalf("unexpected legacy preflight SSAR check %+v", ra)
			}
		}

		ssaAllowed, ssaChecks := run(true)
		if _, ok := ssaAllowed[invTarget]; !ok {
			t.Fatal("SSA sync must allow SSA inventory ConfigMap")
		}
		var sawInvUpdate, sawNSGet bool
		for _, ra := range ssaChecks {
			if ra.Verb == "create" || ra.Resource == "replicasets" || ra.Name == "" {
				t.Fatalf("unexpected broad SSA preflight SSAR check %+v", ra)
			}
			if ra.Resource == "configmaps" && ra.Name == invTarget.Name && ra.Verb == "update" {
				sawInvUpdate = true
			}
			if ra.Resource == "namespaces" && ra.Name == "kube-system" && ra.Verb == "get" {
				sawNSGet = true
			}
		}
		if !sawInvUpdate || !sawNSGet {
			t.Fatalf("SSA preflight missing checks: invUpdate=%v nsGet=%v", sawInvUpdate, sawNSGet)
		}
	})

	t.Run("unlisted new Talos manifest fails closed via allowlist before SSAR", func(t *testing.T) {
		cs := newServedFakeClientset()
		ssarCalled := false
		cs.PrependReactor("create", "selfsubjectaccessreviews", func(action k8stesting.Action) (bool, runtime.Object, error) {
			ssarCalled = true
			return true, &authzv1.SelfSubjectAccessReview{Status: authzv1.SubjectAccessReviewStatus{Allowed: true}}, nil
		})
		objs := append(slices.Clone(sampleObjs), &unstructured.Unstructured{Object: map[string]any{
			"apiVersion": "v1",
			"kind":       "ConfigMap",
			"metadata":   map[string]any{"name": "talos-new-feature", "namespace": "kube-system"},
		}})
		_, _, err := preflightManifestSyncRBAC(ctx, cs, objs, true)
		if err == nil || !strings.Contains(err.Error(), "talos-new-feature") || !strings.Contains(err.Error(), "allowlist") {
			t.Fatalf("expected clear allowlist preflight denial naming talos-new-feature, got %v", err)
		}
		if ssarCalled {
			t.Fatal("expected unlisted manifest rejected before SSAR")
		}
	})
}

func TestMintManifestSyncRestConfigBounds(t *testing.T) {
	ctx := context.Background()
	now := time.Date(2026, 12, 18, 12, 0, 0, 0, time.UTC)

	var calls atomic.Int32
	var lastExpSec atomic.Int64
	var returnExp time.Time
	var mu sync.Mutex

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		wantPath := "/api/v1/namespaces/" + ManifestSyncServiceAccountNamespace + "/serviceaccounts/" + ManifestSyncServiceAccountName + "/token"
		if r.Method != http.MethodPost || r.URL.Path != wantPath {
			http.Error(w, "unexpected path "+r.URL.Path, http.StatusNotFound)
			return
		}
		calls.Add(1)
		body, _ := io.ReadAll(r.Body)
		var req authenticationv1.TokenRequest
		if err := json.Unmarshal(body, &req); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		if req.Spec.ExpirationSeconds != nil {
			lastExpSec.Store(*req.Spec.ExpirationSeconds)
		}
		mu.Lock()
		exp := returnExp
		mu.Unlock()
		resp := authenticationv1.TokenRequest{
			TypeMeta: metav1.TypeMeta{APIVersion: "authentication.k8s.io/v1", Kind: "TokenRequest"},
			Status: authenticationv1.TokenRequestStatus{
				Token:               "minted-sync-jwt",
				ExpirationTimestamp: metav1.NewTime(exp),
			},
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(resp)
	}))
	defer srv.Close()

	providerCfg := &rest.Config{
		Host:          srv.URL,
		BearerToken:   "provider-token",
		ContentConfig: rest.ContentConfig{ContentType: runtime.ContentTypeJSON},
		Impersonate:   rest.ImpersonationConfig{UserName: "should-be-stripped"},
	}

	t.Run("refuses expired grant without calling API", func(t *testing.T) {
		calls.Store(0)
		_, err := mintManifestSyncRestConfig(ctx, providerCfg, now, now)
		if !errors.Is(err, errRequestCancelled) {
			t.Fatalf("expected errRequestCancelled, got %v", err)
		}
		if calls.Load() != 0 {
			t.Fatalf("expected 0 TokenRequest calls, got %d", calls.Load())
		}
	})

	t.Run("budgets skew before issuing (refuses 10m14s without calling API)", func(t *testing.T) {
		calls.Store(0)
		_, err := mintManifestSyncRestConfig(ctx, providerCfg, now, now.Add(manifestSyncTokenDuration+manifestSyncTokenSkewBudget-time.Second))
		if err == nil || !strings.Contains(err.Error(), "skew budget") {
			t.Fatalf("expected skew-budget refusal, got %v", err)
		}
		if calls.Load() != 0 {
			t.Fatalf("expected 0 TokenRequest calls, got %d", calls.Load())
		}
	})

	t.Run("requests exactly 600s, strips provider credentials, and sets talos UserAgent", func(t *testing.T) {
		calls.Store(0)
		lastExpSec.Store(0)
		mu.Lock()
		returnExp = now.Add(10 * time.Minute)
		mu.Unlock()

		syncCfg, err := mintManifestSyncRestConfig(ctx, providerCfg, now, now.Add(45*time.Minute))
		if err != nil {
			t.Fatalf("mintManifestSyncRestConfig: %v", err)
		}
		if calls.Load() != 1 {
			t.Fatalf("expected 1 TokenRequest call, got %d", calls.Load())
		}
		if got := lastExpSec.Load(); got != 600 {
			t.Fatalf("expected expirationSeconds=600, got %d", got)
		}
		if syncCfg.BearerToken != "minted-sync-jwt" {
			t.Fatalf("unexpected sync BearerToken %q", syncCfg.BearerToken)
		}
		if syncCfg.Impersonate.UserName != "" {
			t.Fatalf("expected impersonation stripped from sync config, got %q", syncCfg.Impersonate.UserName)
		}
		if syncCfg.UserAgent != constants.KubernetesFieldManagerName {
			t.Fatalf("expected UserAgent=%q, got %q", constants.KubernetesFieldManagerName, syncCfg.UserAgent)
		}
	})

	t.Run("rejects server-returned expiration exceeding 10m cap", func(t *testing.T) {
		mu.Lock()
		returnExp = now.Add(30 * time.Minute)
		mu.Unlock()
		_, err := mintManifestSyncRestConfig(ctx, providerCfg, now, now.Add(45*time.Minute))
		if err == nil || !strings.Contains(err.Error(), "exceeding 10m0s cap") {
			t.Fatalf("expected cap rejection, got %v", err)
		}
	})

	t.Run("rejects server-returned expiration 1s past grant expiry with zero allowance", func(t *testing.T) {
		grantExp := now.Add(manifestSyncTokenDuration + manifestSyncTokenSkewBudget)
		mu.Lock()
		returnExp = grantExp.Add(time.Second)
		mu.Unlock()
		_, err := mintManifestSyncRestConfig(ctx, providerCfg, now, grantExp)
		if err == nil || !strings.Contains(err.Error(), "past grant expiry") {
			t.Fatalf("expected grant-expiry rejection, got %v", err)
		}
	})

	t.Run("grant-expiry boundary tested independently of 10m+skew cap", func(t *testing.T) {
		// Returned expiration (now+10m06s) is strictly within the 10m+15s cap
		// (now+10m15s), so removing the grant-expiry check would falsely admit it.
		grantExp := now.Add(10*time.Minute + 5*time.Second)
		tr := &authenticationv1.TokenRequest{
			Status: authenticationv1.TokenRequestStatus{
				Token:               "jwt",
				ExpirationTimestamp: metav1.NewTime(grantExp.Add(time.Second)),
			},
		}
		if err := validateManifestSyncTokenResponse(tr, now, grantExp); err == nil || !strings.Contains(err.Error(), "past grant expiry") {
			t.Fatalf("expected independent grant-expiry rejection, got %v", err)
		}
		// Exact grant expiry is allowed.
		tr.Status.ExpirationTimestamp = metav1.NewTime(grantExp)
		if err := validateManifestSyncTokenResponse(tr, now, grantExp); err != nil {
			t.Fatalf("expected exact grant expiry allowed, got %v", err)
		}
	})
}

type stubLiveGrantVerifier struct {
	fn func(ctx context.Context, key client.ObjectKey, uid types.UID, p provider.Provider) (controller.LiveGrantVerification, error)
}

func (s stubLiveGrantVerifier) VerifyLiveGrant(ctx context.Context, key client.ObjectKey, uid types.UID, p provider.Provider) (controller.LiveGrantVerification, error) {
	return s.fn(ctx, key, uid, p)
}

func validTestVAPAndBinding(t *testing.T) (*admissionv1.ValidatingAdmissionPolicy, *admissionv1.ValidatingAdmissionPolicyBinding) {
	t.Helper()
	p, b, err := loadShippedManifestSyncPolicy()
	if err != nil {
		t.Fatalf("loadShippedManifestSyncPolicy: %v", err)
	}
	return p.DeepCopy(), b.DeepCopy()
}

func TestReconcilerMintManifestSyncConfigGating(t *testing.T) {
	ctx := context.Background()
	now := time.Date(2026, 12, 18, 12, 0, 0, 0, time.UTC)

	var stateMu sync.Mutex
	curPolicy, curBinding := validTestVAPAndBinding(t)
	curNow := now
	var advanceClockOnPolicyGet time.Duration

	var tokenCalls atomic.Int32
	var lastExpSec atomic.Int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/apis/admissionregistration.k8s.io/v1/validatingadmissionpolicies/"+ManifestSyncPolicyName:
			stateMu.Lock()
			pol := curPolicy
			if advanceClockOnPolicyGet > 0 {
				curNow = curNow.Add(advanceClockOnPolicyGet)
			}
			stateMu.Unlock()
			if pol == nil {
				w.WriteHeader(http.StatusNotFound)
				_ = json.NewEncoder(w).Encode(apierrors.NewNotFound(admissionv1.Resource("validatingadmissionpolicies"), ManifestSyncPolicyName).Status())
				return
			}
			_ = json.NewEncoder(w).Encode(pol)
		case r.Method == http.MethodGet && r.URL.Path == "/apis/admissionregistration.k8s.io/v1/validatingadmissionpolicybindings/"+ManifestSyncPolicyName:
			stateMu.Lock()
			bind := curBinding
			stateMu.Unlock()
			if bind == nil {
				w.WriteHeader(http.StatusNotFound)
				_ = json.NewEncoder(w).Encode(apierrors.NewNotFound(admissionv1.Resource("validatingadmissionpolicybindings"), ManifestSyncPolicyName).Status())
				return
			}
			_ = json.NewEncoder(w).Encode(bind)
		case r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/serviceaccounts/"+ManifestSyncServiceAccountName+"/token"):
			tokenCalls.Add(1)
			body, _ := io.ReadAll(r.Body)
			var req authenticationv1.TokenRequest
			_ = json.Unmarshal(body, &req)
			if req.Spec.ExpirationSeconds != nil {
				lastExpSec.Store(*req.Spec.ExpirationSeconds)
			}
			stateMu.Lock()
			clk := curNow
			stateMu.Unlock()
			resp := authenticationv1.TokenRequest{
				TypeMeta: metav1.TypeMeta{APIVersion: "authentication.k8s.io/v1", Kind: "TokenRequest"},
				Status: authenticationv1.TokenRequestStatus{
					Token:               "valid-sync-jwt",
					ExpirationTimestamp: metav1.NewTime(clk.Add(10 * time.Minute)),
				},
			}
			_ = json.NewEncoder(w).Encode(resp)
		default:
			http.Error(w, "unexpected "+r.Method+" "+r.URL.Path, http.StatusNotFound)
		}
	}))
	defer srv.Close()

	rawGrantCfg := makeRawJSON(t, map[string]any{
		"mode":         "controller",
		"operation":    "UpgradeK8s",
		"endpoints":    map[string]string{"cp-1": "10.0.0.1:50000"},
		"maxMinorStep": 1,
	})
	grant := v1alpha1.CatalogGrant{
		Name:            "talos-upgrade-k8s",
		Provider:        talos.ProviderName,
		DefaultDuration: metav1.Duration{Duration: 30 * time.Minute},
		MaxDuration:     metav1.Duration{Duration: time.Hour},
		Target:          v1alpha1.TargetRequired,
		Config:          rawGrantCfg,
	}
	parsedCfg, err := talos.ParseConfig(grant)
	if err != nil {
		t.Fatal(err)
	}

	makeUpgrade := func() *v1alpha1.TalosUpgrade {
		dispatched := metav1.NewTime(now.Add(-time.Minute))
		return &v1alpha1.TalosUpgrade{
			ObjectMeta: metav1.ObjectMeta{Name: "up-1", Namespace: "jita", UID: "tu-uid-1"},
			Spec: v1alpha1.TalosUpgradeSpec{
				Requester:    v1alpha1.ServiceAccountReference{Namespace: "agents", Name: "upgrader"},
				RequesterUID: "sa-uid-1",
				Operation:    v1alpha1.TalosOperationUpgradeK8s,
				UpgradeK8s:   &v1alpha1.TalosUpgradeK8sSpec{ToVersion: "v1.33.1", DryRun: false},
			},
			Status: v1alpha1.TalosUpgradeStatus{
				Phase:             v1alpha1.TalosUpgradePhaseRunning,
				AccessRequestName: "ar-1",
				AccessRequestUID:  "ar-uid-1",
				Nodes:             []v1alpha1.TalosUpgradeNodeStatus{{Name: "cp-1", Endpoint: "10.0.0.1:50000", DispatchedAt: &dispatched}},
			},
		}
	}

	baseTU := makeUpgrade()
	plan, err := talos.ComputeUpgradePlan(baseTU, parsedCfg)
	if err != nil {
		t.Fatal(err)
	}
	makeAuthorizedUpgrade := func() *v1alpha1.TalosUpgrade {
		tu := makeUpgrade()
		tu.Status.ApprovedPlanDigest = plan.Digest
		tu.Status.ApprovedEndpoints = map[string]string{"cp-1": "10.0.0.1:50000"}
		tu.Status.ApprovedEtcdEndpoints = plan.EtcdEndpoints
		return tu
	}

	makeValidVerification := func(exp time.Time) controller.LiveGrantVerification {
		return controller.LiveGrantVerification{
			Request: &v1alpha1.AccessRequest{
				ObjectMeta: metav1.ObjectMeta{Name: "ar-1", Namespace: "jita", UID: "ar-uid-1"},
				Spec: v1alpha1.AccessRequestSpec{
					Grant:        "talos-upgrade-k8s",
					Target:       talos.FormatControllerTarget(baseTU.Name, baseTU.UID),
					Requester:    baseTU.Spec.Requester,
					RequesterUID: baseTU.Spec.RequesterUID,
				},
				Status: v1alpha1.AccessRequestStatus{
					Phase:     v1alpha1.PhaseGranted,
					Provider:  talos.ProviderName,
					GrantRef:  talos.ControllerGrantRef("jita", baseTU.Name, baseTU.UID),
					ExpiresAt: &metav1.Time{Time: exp},
					Approvals: []v1alpha1.Approval{{PlanDigest: plan.Digest}},
				},
			},
			Grant: grant,
		}
	}

	newRec := func(verifier LiveGrantVerifier) *Reconciler {
		return &Reconciler{
			KubeConfig: &rest.Config{
				Host:          srv.URL,
				ContentConfig: rest.ContentConfig{ContentType: runtime.ContentTypeJSON},
			},
			UpgradeNamespace: "jita",
			GrantVerifier:    verifier,
			Clock: func() time.Time {
				stateMu.Lock()
				defer stateMu.Unlock()
				return curNow
			},
			ValidationWaitTimeout: 50 * time.Millisecond,
		}
	}

	okVerifier := stubLiveGrantVerifier{
		fn: func(context.Context, client.ObjectKey, types.UID, provider.Provider) (controller.LiveGrantVerification, error) {
			return makeValidVerification(now.Add(25 * time.Minute)), nil
		},
	}

	resetVAP := func() {
		p, b := validTestVAPAndBinding(t)
		stateMu.Lock()
		curPolicy, curBinding = p, b
		curNow = now
		advanceClockOnPolicyGet = 0
		stateMu.Unlock()
	}

	t.Run("refuses nil TalosUpgrade", func(t *testing.T) {
		resetVAP()
		tokenCalls.Store(0)
		if _, err := newRec(okVerifier).mintManifestSyncConfig(ctx, nil, now.Add(25*time.Minute)); err == nil {
			t.Fatal("expected refusal for nil TalosUpgrade")
		}
		if tokenCalls.Load() != 0 {
			t.Fatalf("expected 0 TokenRequest calls, got %d", tokenCalls.Load())
		}
	})

	t.Run("refuses non-UpgradeK8s operation", func(t *testing.T) {
		resetVAP()
		tokenCalls.Store(0)
		tu := makeAuthorizedUpgrade()
		tu.Spec.Operation = v1alpha1.TalosOperationUpgradeOS
		if _, err := newRec(okVerifier).mintManifestSyncConfig(ctx, tu, now.Add(25*time.Minute)); err == nil {
			t.Fatal("expected refusal for OS Upgrade operation")
		}
		if tokenCalls.Load() != 0 {
			t.Fatalf("expected 0 TokenRequest calls, got %d", tokenCalls.Load())
		}
	})

	t.Run("refuses dry-run UpgradeK8s", func(t *testing.T) {
		resetVAP()
		tokenCalls.Store(0)
		tu := makeAuthorizedUpgrade()
		tu.Spec.UpgradeK8s.DryRun = true
		if _, err := newRec(okVerifier).mintManifestSyncConfig(ctx, tu, now.Add(25*time.Minute)); err == nil {
			t.Fatal("expected refusal for dry-run UpgradeK8s")
		}
		if tokenCalls.Load() != 0 {
			t.Fatalf("expected 0 TokenRequest calls, got %d", tokenCalls.Load())
		}
	})

	t.Run("refuses non-Running phase", func(t *testing.T) {
		resetVAP()
		for _, phase := range []v1alpha1.TalosUpgradePhase{
			v1alpha1.TalosUpgradePhaseWaitingForApproval,
			v1alpha1.TalosUpgradePhaseAuthorized,
			v1alpha1.TalosUpgradePhaseSucceeded,
			v1alpha1.TalosUpgradePhaseFailed,
		} {
			tokenCalls.Store(0)
			tu := makeAuthorizedUpgrade()
			tu.Status.Phase = phase
			if _, err := newRec(okVerifier).mintManifestSyncConfig(ctx, tu, now.Add(25*time.Minute)); err == nil {
				t.Fatalf("expected refusal for phase %s", phase)
			}
			if tokenCalls.Load() != 0 {
				t.Fatalf("phase %s: expected 0 TokenRequest calls, got %d", phase, tokenCalls.Load())
			}
		}
	})

	t.Run("refuses undispatched UpgradeK8s", func(t *testing.T) {
		resetVAP()
		tokenCalls.Store(0)
		tu := makeAuthorizedUpgrade()
		tu.Status.Nodes[0].DispatchedAt = nil
		if _, err := newRec(okVerifier).mintManifestSyncConfig(ctx, tu, now.Add(25*time.Minute)); err == nil {
			t.Fatal("expected refusal before dispatch")
		}
		if tokenCalls.Load() != 0 {
			t.Fatalf("expected 0 TokenRequest calls, got %d", tokenCalls.Load())
		}
	})

	t.Run("refuses revoked or unapproved AccessRequest", func(t *testing.T) {
		resetVAP()
		tokenCalls.Store(0)
		revokedVerifier := stubLiveGrantVerifier{
			fn: func(context.Context, client.ObjectKey, types.UID, provider.Provider) (controller.LiveGrantVerification, error) {
				return controller.LiveGrantVerification{}, errors.New("access request revoked")
			},
		}
		if _, err := newRec(revokedVerifier).mintManifestSyncConfig(ctx, makeAuthorizedUpgrade(), now.Add(25*time.Minute)); err == nil {
			t.Fatal("expected refusal when live grant verification fails")
		}
		if tokenCalls.Load() != 0 {
			t.Fatalf("expected 0 TokenRequest calls, got %d", tokenCalls.Load())
		}
	})

	t.Run("refuses when remaining live grant lifetime is under 10m+skew", func(t *testing.T) {
		resetVAP()
		tokenCalls.Store(0)
		shortVerifier := stubLiveGrantVerifier{
			fn: func(context.Context, client.ObjectKey, types.UID, provider.Provider) (controller.LiveGrantVerification, error) {
				return makeValidVerification(now.Add(10 * time.Minute)), nil
			},
		}
		if _, err := newRec(shortVerifier).mintManifestSyncConfig(ctx, makeAuthorizedUpgrade(), now.Add(10*time.Minute)); err == nil {
			t.Fatal("expected refusal when remaining grant < 10m+skew")
		}
		if tokenCalls.Load() != 0 {
			t.Fatalf("expected 0 TokenRequest calls, got %d", tokenCalls.Load())
		}
	})

	t.Run("refuses when VAP or binding is missing or misconfigured", func(t *testing.T) {
		badCases := []struct {
			name   string
			mutate func(p *admissionv1.ValidatingAdmissionPolicy, b *admissionv1.ValidatingAdmissionPolicyBinding) (*admissionv1.ValidatingAdmissionPolicy, *admissionv1.ValidatingAdmissionPolicyBinding)
		}{
			{
				name: "missing policy",
				mutate: func(_ *admissionv1.ValidatingAdmissionPolicy, b *admissionv1.ValidatingAdmissionPolicyBinding) (*admissionv1.ValidatingAdmissionPolicy, *admissionv1.ValidatingAdmissionPolicyBinding) {
					return nil, b
				},
			},
			{
				name: "missing binding",
				mutate: func(p *admissionv1.ValidatingAdmissionPolicy, _ *admissionv1.ValidatingAdmissionPolicyBinding) (*admissionv1.ValidatingAdmissionPolicy, *admissionv1.ValidatingAdmissionPolicyBinding) {
					return p, nil
				},
			},
			{
				name: "failurePolicy Ignore",
				mutate: func(p *admissionv1.ValidatingAdmissionPolicy, b *admissionv1.ValidatingAdmissionPolicyBinding) (*admissionv1.ValidatingAdmissionPolicy, *admissionv1.ValidatingAdmissionPolicyBinding) {
					ignore := admissionv1.Ignore
					p.Spec.FailurePolicy = &ignore
					return p, b
				},
			},
			{
				name: "missing Deny action",
				mutate: func(p *admissionv1.ValidatingAdmissionPolicy, b *admissionv1.ValidatingAdmissionPolicyBinding) (*admissionv1.ValidatingAdmissionPolicy, *admissionv1.ValidatingAdmissionPolicyBinding) {
					b.Spec.ValidationActions = []admissionv1.ValidationAction{admissionv1.Warn}
					return p, b
				},
			},
			{
				name: "narrowed matchResources on binding",
				mutate: func(p *admissionv1.ValidatingAdmissionPolicy, b *admissionv1.ValidatingAdmissionPolicyBinding) (*admissionv1.ValidatingAdmissionPolicy, *admissionv1.ValidatingAdmissionPolicyBinding) {
					b.Spec.MatchResources = &admissionv1.MatchResources{NamespaceSelector: &metav1.LabelSelector{MatchLabels: map[string]string{"x": "y"}}}
					return p, b
				},
			},
			{
				name: "policy does not match sync SA",
				mutate: func(p *admissionv1.ValidatingAdmissionPolicy, b *admissionv1.ValidatingAdmissionPolicyBinding) (*admissionv1.ValidatingAdmissionPolicy, *admissionv1.ValidatingAdmissionPolicyBinding) {
					p.Spec.MatchConditions[0].Expression = "request.userInfo.username == 'system:serviceaccount:default:other'"
					return p, b
				},
			},
			{
				name: "weakened policy validation expression",
				mutate: func(p *admissionv1.ValidatingAdmissionPolicy, b *admissionv1.ValidatingAdmissionPolicyBinding) (*admissionv1.ValidatingAdmissionPolicy, *admissionv1.ValidatingAdmissionPolicyBinding) {
					p.Spec.Validations[len(p.Spec.Validations)-1].Expression = "true"
					return p, b
				},
			},
			{
				name: "dropped policy validation rule",
				mutate: func(p *admissionv1.ValidatingAdmissionPolicy, b *admissionv1.ValidatingAdmissionPolicyBinding) (*admissionv1.ValidatingAdmissionPolicy, *admissionv1.ValidatingAdmissionPolicyBinding) {
					p.Spec.Validations = p.Spec.Validations[:len(p.Spec.Validations)-1]
					return p, b
				},
			},
		}
		for _, tc := range badCases {
			t.Run(tc.name, func(t *testing.T) {
				p, b := validTestVAPAndBinding(t)
				p, b = tc.mutate(p, b)
				stateMu.Lock()
				curPolicy, curBinding = p, b
				curNow = now
				advanceClockOnPolicyGet = 0
				stateMu.Unlock()
				tokenCalls.Store(0)
				if _, err := newRec(okVerifier).mintManifestSyncConfig(ctx, makeAuthorizedUpgrade(), now.Add(25*time.Minute)); err == nil {
					t.Fatalf("%s: expected refusal, got nil", tc.name)
				}
				if tokenCalls.Load() != 0 {
					t.Fatalf("%s: expected 0 TokenRequest calls, got %d", tc.name, tokenCalls.Load())
				}
			})
		}
	})

	t.Run("samples clock after policy GETs so elapsed policy latency blocks TokenRequest", func(t *testing.T) {
		resetVAP()
		// Grant has 10m16s remaining initially, but the policy GET takes 5s so
		// only 10m11s remain (< 10m15s budget) when clock is sampled right before issuance.
		grantExp := now.Add(manifestSyncTokenDuration + manifestSyncTokenSkewBudget + time.Second)
		stateMu.Lock()
		advanceClockOnPolicyGet = 5 * time.Second
		stateMu.Unlock()
		tightVerifier := stubLiveGrantVerifier{
			fn: func(context.Context, client.ObjectKey, types.UID, provider.Provider) (controller.LiveGrantVerification, error) {
				return makeValidVerification(grantExp), nil
			},
		}
		tokenCalls.Store(0)
		if _, err := newRec(tightVerifier).mintManifestSyncConfig(ctx, makeAuthorizedUpgrade(), grantExp); err == nil || !strings.Contains(err.Error(), "skew budget") {
			t.Fatalf("expected post-policy clock sample to refuse under skew budget, got %v", err)
		}
		if tokenCalls.Load() != 0 {
			t.Fatalf("expected 0 TokenRequest calls when post-policy clock exceeds budget, got %d", tokenCalls.Load())
		}
	})

	t.Run("mints 600s token only for verified active live UpgradeK8s with valid VAP", func(t *testing.T) {
		resetVAP()
		tokenCalls.Store(0)
		lastExpSec.Store(0)
		cfg, err := newRec(okVerifier).mintManifestSyncConfig(ctx, makeAuthorizedUpgrade(), now.Add(25*time.Minute))
		if err != nil {
			t.Fatalf("expected mint to succeed, got %v", err)
		}
		if cfg.BearerToken != "valid-sync-jwt" {
			t.Fatalf("unexpected token %q", cfg.BearerToken)
		}
		if tokenCalls.Load() != 1 || lastExpSec.Load() != 600 {
			t.Fatalf("expected 1 call with 600s exp, got calls=%d exp=%d", tokenCalls.Load(), lastExpSec.Load())
		}
	})
}

func TestK8sMutationGuard(t *testing.T) {
	allowedTarget := k8sMutationTarget{
		Group:     "",
		Resource:  "configmaps",
		Namespace: "kube-system",
		Name:      "coredns",
	}
	// Deliberately include a Secret target in allowedTargets to prove
	// isForbiddenK8sMutation rejects Secrets independently of allowedTargets.
	secretTarget := k8sMutationTarget{
		Group:     "",
		Resource:  "secrets",
		Namespace: "kube-system",
		Name:      "bootstrap-token-abcdef",
	}
	var baseCalls int
	var mutated int
	var denyOnMutate bool
	var nextBaseResp *http.Response
	var nextBaseErr error
	var lastPatchBody []byte
	appliedLog := &appliedMutationLog{}
	guard := &k8sMutationGuard{
		base: roundTripperFunc(func(r *http.Request) (*http.Response, error) {
			baseCalls++
			if r.Method == http.MethodPatch && r.Body != nil {
				lastPatchBody, _ = io.ReadAll(r.Body)
			}
			if nextBaseErr != nil {
				e := nextBaseErr
				nextBaseErr = nil
				return nil, e
			}
			if nextBaseResp != nil {
				resp := nextBaseResp
				nextBaseResp = nil
				return resp, nil
			}
			return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader("{}"))}, nil
		}),
		allowedTargets: map[k8sMutationTarget]struct{}{
			allowedTarget: {},
			secretTarget:  {},
		},
		verifiedSnapshots: map[k8sMutationTarget]verifiedTargetSnapshot{
			allowedTarget: {
				target: allowedTarget,
				rv:     "42",
			},
		},
		appliedLog: appliedLog,
		onMutate: func(context.Context) error {
			mutated++
			if denyOnMutate {
				return errors.New("live grant revoked")
			}
			return nil
		},
	}

	doReq := func(method, urlStr, contentType, body string) error {
		req, err := http.NewRequest(method, urlStr, strings.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		if contentType != "" {
			req.Header.Set("Content-Type", contentType)
		}
		resp, err := guard.RoundTrip(req)
		if resp != nil && resp.Body != nil {
			_ = resp.Body.Close()
		}
		return err
	}

	if err := doReq(http.MethodGet, "https://k8s/api/v1/namespaces/kube-system/configmaps/coredns", "", ""); err != nil {
		t.Fatalf("GET denied: %v", err)
	}
	if mutated != 0 || baseCalls != 1 {
		t.Fatalf("expected 0 mutations and 1 base call for GET, got mutated=%d baseCalls=%d", mutated, baseCalls)
	}

	// All denied requests must NEVER reach base transport.
	baseBefore := baseCalls
	if err := doReq(http.MethodDelete, "https://k8s/api/v1/namespaces/kube-system/configmaps/coredns", "", ""); err == nil {
		t.Fatal("expected DELETE denied")
	}
	if err := doReq(http.MethodPost, "https://k8s/api/v1/namespaces/kube-system/configmaps", "application/json", `{"metadata":{"name":"coredns"}}`); err == nil {
		t.Fatal("expected POST (create) denied")
	}
	// Subresource on an ALLOWLISTED target must be rejected by the independent subresource guard.
	if err := doReq(http.MethodPatch, "https://k8s/api/v1/namespaces/kube-system/configmaps/coredns/status", "application/merge-patch+json", `{}`); err == nil || !strings.Contains(err.Error(), "subresource") {
		t.Fatalf("expected independent subresource PATCH denial, got %v", err)
	}
	// Secret even when present in allowedTargets must be rejected by the independent Secret guard.
	if err := doReq(http.MethodPut, "https://k8s/api/v1/namespaces/kube-system/secrets/bootstrap-token-abcdef", "application/json", `{}`); err == nil || !strings.Contains(err.Error(), "guardrails") {
		t.Fatalf("expected independent Secret PUT denial, got %v", err)
	}
	if err := doReq(http.MethodPut, "https://k8s/api/v1/namespaces/kube-system/configmaps/other", "application/json", `{}`); err == nil {
		t.Fatal("expected unlisted PUT denied")
	}
	if baseCalls != baseBefore {
		t.Fatalf("denied requests must NEVER reach base transport, got %d calls", baseCalls-baseBefore)
	}

	// Drifted resourceVersion on PUT must be rejected BEFORE reaching base transport.
	if err := doReq(http.MethodPut, "https://k8s/api/v1/namespaces/kube-system/configmaps/coredns", "application/json", `{"metadata":{"name":"coredns","resourceVersion":"99"}}`); err == nil || !strings.Contains(err.Error(), "drifted") {
		t.Fatalf("expected RV drift rejection on PUT, got %v", err)
	}
	if baseCalls != baseBefore {
		t.Fatalf("RV-drifted PUT must NEVER reach base transport, got %d calls", baseCalls-baseBefore)
	}

	// Callback denial on an allowlisted live write must abort before reaching base transport.
	denyOnMutate = true
	if err := doReq(http.MethodPut, "https://k8s/api/v1/namespaces/kube-system/configmaps/coredns", "application/json", `{"metadata":{"name":"coredns","resourceVersion":"42"}}`); err == nil || !strings.Contains(err.Error(), "live grant revoked") {
		t.Fatalf("expected onMutate callback denial, got %v", err)
	}
	if baseCalls != baseBefore {
		t.Fatalf("callback-denied live write must NEVER reach base transport, got %d calls", baseCalls-baseBefore)
	}
	if c, u := appliedLog.outcomes(); len(c) != 0 || len(u) != 0 {
		t.Fatalf("callback-denied write must not be recorded, got confirmed=%v unknown=%v", c, u)
	}
	denyOnMutate = false

	// dryRun=All PUT/PATCH to allowlisted object skips onMutate and is not recorded.
	mutBefore := mutated
	if err := doReq(http.MethodPatch, "https://k8s/api/v1/namespaces/kube-system/configmaps/coredns?dryRun=All", "application/apply-patch+yaml", `{"metadata":{"name":"coredns"}}`); err != nil {
		t.Fatalf("dryRun=All PATCH denied: %v", err)
	}
	if c, u := appliedLog.outcomes(); mutated != mutBefore || len(c) != 0 || len(u) != 0 {
		t.Fatalf("expected dryRun=All not to invoke onMutate or record outcomes, got mutated=%d confirmed=%v unknown=%v", mutated-mutBefore, c, u)
	}

	// Definitive 4xx (e.g. 409 Conflict) is recorded as neither confirmed nor unknown.
	nextBaseResp = &http.Response{StatusCode: http.StatusConflict, Body: io.NopCloser(strings.NewReader("{}"))}
	if err := doReq(http.MethodPut, "https://k8s/api/v1/namespaces/kube-system/configmaps/coredns", "application/json", `{"metadata":{"name":"coredns","resourceVersion":"42"}}`); err != nil {
		t.Fatalf("409 response should return nil transport err, got %v", err)
	}
	if c, u := appliedLog.outcomes(); len(c) != 0 || len(u) != 0 {
		t.Fatalf("definitive 4xx must record neither confirmed nor unknown, got confirmed=%v unknown=%v", c, u)
	}

	// Transport error records target in unknown (NOT confirmed).
	nextBaseErr = io.ErrUnexpectedEOF
	if err := doReq(http.MethodPut, "https://k8s/api/v1/namespaces/kube-system/configmaps/coredns", "application/json", `{"metadata":{"name":"coredns","resourceVersion":"42"}}`); !errors.Is(err, io.ErrUnexpectedEOF) {
		t.Fatalf("expected EOF, got %v", err)
	}
	if c, u := appliedLog.outcomes(); len(c) != 0 || len(u) != 1 || u[0] != "configmaps kube-system/coredns" {
		t.Fatalf("expected unknown=[configmaps kube-system/coredns], got confirmed=%v unknown=%v", c, u)
	}

	// Live PUT and SSA PATCH (injecting resourceVersion=42!) succeed and move target to confirmed.
	if err := doReq(http.MethodPut, "https://k8s/api/v1/namespaces/kube-system/configmaps/coredns", "application/json", `{"metadata":{"name":"coredns","resourceVersion":"42"}}`); err != nil {
		t.Fatalf("live PUT denied: %v", err)
	}
	if err := doReq(http.MethodPatch, "https://k8s/api/v1/namespaces/kube-system/configmaps/coredns", "application/apply-patch+yaml", `{"metadata":{"name":"coredns"}}`); err != nil {
		t.Fatalf("live PATCH denied: %v", err)
	}
	if !strings.Contains(string(lastPatchBody), `"resourceVersion":"42"`) {
		t.Fatalf("expected SSA PATCH to inject resourceVersion=42 precondition, got %s", string(lastPatchBody))
	}
	if c, u := appliedLog.outcomes(); len(c) != 1 || c[0] != "configmaps kube-system/coredns" || len(u) != 0 {
		t.Fatalf("expected confirmed=[configmaps kube-system/coredns] and unknown=[], got confirmed=%v unknown=%v", c, u)
	}

	// Re-verification before conditional write: status-only RV bump succeeds
	// with the fresh RV, while non-status or ownership drift is refused before
	// reaching base transport.
	baseCM := &unstructured.Unstructured{
		Object: map[string]any{
			"apiVersion": "v1",
			"kind":       "ConfigMap",
			"metadata": map[string]any{
				"name":            "coredns",
				"namespace":       "kube-system",
				"uid":             "uid-cm-1",
				"generation":      int64(1),
				"resourceVersion": "42",
			},
			"data": map[string]any{"Corefile": ".:53 {\n    errors\n}\n"},
		},
	}
	desiredCM := baseCM.DeepCopy()
	desiredCM.Object["data"] = map[string]any{"Corefile": ".:53 {\n    errors\n    health\n}\n"}
	guard.verifiedSnapshots[allowedTarget] = verifiedTargetSnapshot{
		target:     allowedTarget,
		isLegacy:   true,
		rv:         "42",
		uid:        "uid-cm-1",
		generation: 1,
		normalized: normalizeObjectIgnoringStatus(baseCM),
		desired:    desiredCM,
	}
	var liveObj *unstructured.Unstructured
	guard.reverifyTarget = func(context.Context, verifiedTargetSnapshot) (*unstructured.Unstructured, error) {
		return liveObj.DeepCopy(), nil
	}

	// Status-only bump (rv 42 -> 43): PUT and PATCH succeed with fresh RV 43.
	liveObj = baseCM.DeepCopy()
	liveObj.SetResourceVersion("43")
	liveObj.Object["status"] = map[string]any{"observed": "status-bump"}
	if err := doReq(http.MethodPut, "https://k8s/api/v1/namespaces/kube-system/configmaps/coredns", "application/json", `{"metadata":{"name":"coredns","resourceVersion":"42"}}`); err != nil {
		t.Fatalf("status-only RV bump PUT should succeed with fresh RV, got %v", err)
	}
	if err := doReq(http.MethodPatch, "https://k8s/api/v1/namespaces/kube-system/configmaps/coredns", "application/apply-patch+yaml", `{"metadata":{"name":"coredns"}}`); err != nil {
		t.Fatalf("status-only RV bump PATCH should succeed with fresh RV, got %v", err)
	}
	if !strings.Contains(string(lastPatchBody), `"resourceVersion":"43"`) {
		t.Fatalf("expected SSA PATCH to stamp fresh resourceVersion=43, got %s", string(lastPatchBody))
	}

	// Non-status drift (data.Corefile changed): refused before calling base transport.
	baseBeforeDrift := baseCalls
	liveObj = baseCM.DeepCopy()
	liveObj.SetResourceVersion("44")
	liveObj.Object["data"] = map[string]any{"Corefile": ".:53 {\n    # drifted\n}\n"}
	if err := doReq(http.MethodPut, "https://k8s/api/v1/namespaces/kube-system/configmaps/coredns", "application/json", `{"metadata":{"name":"coredns","resourceVersion":"44"}}`); err == nil || !strings.Contains(err.Error(), "changed outside status") {
		t.Fatalf("expected non-status drift rejection on PUT, got %v", err)
	}
	if baseCalls != baseBeforeDrift {
		t.Fatalf("drifted write must NEVER reach base transport, got %d calls", baseCalls-baseBeforeDrift)
	}
}

func TestClassifyDeadlineErrPreservesMutationOutcomes(t *testing.T) {
	now := time.Date(2026, 12, 18, 21, 0, 0, 0, time.UTC)
	r := &Reconciler{
		Clock: func() time.Time { return now },
	}
	tu := &v1alpha1.TalosUpgrade{
		ObjectMeta: metav1.ObjectMeta{UID: "tu-uid-1"},
		Status:     v1alpha1.TalosUpgradeStatus{AccessRequestUID: "ar-uid-1"},
	}
	syncErr := fmt.Errorf("manifest sync failed (confirmed: [configmaps kube-system/coredns]; unknown outcome: [apps/deployments kube-system/coredns]): %w", context.DeadlineExceeded)
	got := r.classifyDeadlineErr(tu, now.Add(-time.Second), syncErr)
	if !errors.Is(got, errRequestCancelled) {
		t.Fatalf("expected errRequestCancelled, got %v", got)
	}
	if !strings.Contains(got.Error(), "confirmed: [configmaps kube-system/coredns]") ||
		!strings.Contains(got.Error(), "unknown outcome: [apps/deployments kube-system/coredns]") {
		t.Fatalf("classifyDeadlineErr must preserve confirmed/unknown targets, got %q", got.Error())
	}
}

func TestCheckForeignFieldOwnershipSSA(t *testing.T) {
	// 1. Atomic map leaf (Deployment.spec.template.spec.nodeSelector):
	// an extra foreign-owned key alongside a matching desired key must be refused
	// in SSA mode because forced SSA replaces atomic maps wholesale.
	curDep := &unstructured.Unstructured{
		Object: map[string]any{
			"apiVersion": "apps/v1",
			"kind":       "Deployment",
			"metadata": map[string]any{
				"name":      "coredns",
				"namespace": "kube-system",
			},
			"spec": map[string]any{
				"template": map[string]any{
					"spec": map[string]any{
						"nodeSelector": map[string]any{
							"kubernetes.io/os": "linux",
							"node-pool":        "dns",
						},
					},
				},
			},
		},
	}
	curDep.SetManagedFields([]metav1.ManagedFieldsEntry{{
		Manager:    "kubectl-edit",
		Operation:  metav1.ManagedFieldsOperationUpdate,
		APIVersion: "apps/v1",
		FieldsType: "FieldsV1",
		FieldsV1:   metav1.NewFieldsV1(`{"f:spec":{"f:template":{"f:spec":{"f:nodeSelector":{}}}}}`),
	}})
	desDep := &unstructured.Unstructured{
		Object: map[string]any{
			"apiVersion": "apps/v1",
			"kind":       "Deployment",
			"metadata": map[string]any{
				"name":      "coredns",
				"namespace": "kube-system",
			},
			"spec": map[string]any{
				"template": map[string]any{
					"spec": map[string]any{
						"nodeSelector": map[string]any{
							"kubernetes.io/os": "linux",
						},
					},
				},
			},
		},
	}
	if err := checkForeignFieldOwnership(curDep, desDep, false); err == nil || !strings.Contains(err.Error(), "nodeSelector") || !strings.Contains(err.Error(), "kubectl-edit") {
		t.Fatalf("expected SSA refusal on extra foreign-owned nodeSelector key, got %v", err)
	}

	// 2. Co-owned field (talos Apply + foreign Update): identical value proceeds,
	// differing value is refused while the foreign manager still co-owns it.
	curCM := &unstructured.Unstructured{
		Object: map[string]any{
			"apiVersion": "v1",
			"kind":       "ConfigMap",
			"metadata": map[string]any{
				"name":      "coredns",
				"namespace": "kube-system",
			},
			"data": map[string]any{"Corefile": ".:53 {\n    errors\n}\n"},
		},
	}
	curCM.SetManagedFields([]metav1.ManagedFieldsEntry{
		{
			Manager:    "kubectl-edit",
			Operation:  metav1.ManagedFieldsOperationUpdate,
			APIVersion: "v1",
			FieldsType: "FieldsV1",
			FieldsV1:   metav1.NewFieldsV1(`{"f:data":{"f:Corefile":{}}}`),
		},
		{
			Manager:    constants.KubernetesFieldManagerName,
			Operation:  metav1.ManagedFieldsOperationApply,
			APIVersion: "v1",
			FieldsType: "FieldsV1",
			FieldsV1:   metav1.NewFieldsV1(`{"f:data":{"f:Corefile":{}}}`),
		},
	})
	sameCM := curCM.DeepCopy()
	if err := checkForeignFieldOwnership(curCM, sameCM, false); err != nil {
		t.Fatalf("expected co-owned identical Corefile to proceed, got %v", err)
	}
	diffCM := curCM.DeepCopy()
	diffCM.Object["data"] = map[string]any{"Corefile": ".:53 {\n    errors\n    health\n}\n"}
	if err := checkForeignFieldOwnership(curCM, diffCM, false); err == nil || !strings.Contains(err.Error(), "kubectl-edit") || !strings.Contains(err.Error(), "data.Corefile") {
		t.Fatalf("expected co-owned differing Corefile to be refused, got %v", err)
	}
}

func TestWaitCoreDNSReadySurge(t *testing.T) {
	ctx := context.Background()
	replicas := int32(2)
	dep := &appsv1.Deployment{
		ObjectMeta: metav1.ObjectMeta{Name: "coredns", Namespace: "kube-system", Generation: 2},
		Spec:       appsv1.DeploymentSpec{Replicas: &replicas},
		Status: appsv1.DeploymentStatus{
			ObservedGeneration:  2,
			Replicas:            3, // surge: 2 updated + 1 old pod still present
			UpdatedReplicas:     2,
			ReadyReplicas:       2, // aggregate ready=2 (e.g. 1 old + 1 new)
			AvailableReplicas:   2,
			UnavailableReplicas: 0, // isolates Replicas == UpdatedReplicas (no old pods) check
			Conditions: []appsv1.DeploymentCondition{{
				Type:   appsv1.DeploymentAvailable,
				Status: corev1.ConditionTrue,
			}},
		},
	}
	cs := k8sfake.NewClientset(dep)
	if err := waitCoreDNSReady(ctx, cs, 10*time.Millisecond, 60*time.Millisecond); err == nil || !strings.Contains(err.Error(), "replicas=3/2") {
		t.Fatalf("expected waitCoreDNSReady to reject surge state with old pods, got %v", err)
	}

	// Once old pods drain (replicas == updated == ready == available == 2, unavailable == 0), it succeeds.
	dep.Status.Replicas = 2
	if _, err := cs.AppsV1().Deployments("kube-system").UpdateStatus(ctx, dep, metav1.UpdateOptions{}); err != nil {
		t.Fatal(err)
	}
	if err := waitCoreDNSReady(ctx, cs, 10*time.Millisecond, 200*time.Millisecond); err != nil {
		t.Fatalf("expected waitCoreDNSReady to pass once old pods drained, got %v", err)
	}
}

// TestWaitCoreDNSReadyDeadlineDuringGet: when the readiness deadline expires
// inside a Deployment GET rather than between polls, the wait reports the
// same "did not become Available" result instead of the wrapped GET error.
// The caller's own cancellation still surfaces as a GET error.
func TestWaitCoreDNSReadyDeadlineDuringGet(t *testing.T) {
	replicas := int32(2)
	unready, err := json.Marshal(&appsv1.Deployment{
		TypeMeta:   metav1.TypeMeta{APIVersion: "apps/v1", Kind: "Deployment"},
		ObjectMeta: metav1.ObjectMeta{Name: "coredns", Namespace: "kube-system", Generation: 1},
		Spec:       appsv1.DeploymentSpec{Replicas: &replicas},
		Status: appsv1.DeploymentStatus{
			ObservedGeneration: 1, Replicas: 2, UpdatedReplicas: 2, UnavailableReplicas: 2,
			Conditions: []appsv1.DeploymentCondition{{Type: appsv1.DeploymentAvailable, Status: corev1.ConditionFalse}},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	// stallAfter GETs are answered with an unready Deployment; every later
	// GET blocks until the client gives up.
	newClient := func(t *testing.T, stallAfter int32) kubernetes.Interface {
		var gets atomic.Int32
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Method != http.MethodGet || r.URL.Path != "/apis/apps/v1/namespaces/kube-system/deployments/coredns" {
				http.Error(w, "unexpected request "+r.URL.Path, http.StatusNotFound)
				return
			}
			if gets.Add(1) > stallAfter {
				<-r.Context().Done()
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write(unready)
		}))
		t.Cleanup(srv.Close)
		cs, err := kubernetes.NewForConfig(&rest.Config{Host: srv.URL})
		if err != nil {
			t.Fatal(err)
		}
		return cs
	}
	for name, tc := range map[string]struct {
		stallAfter int32
		want       string
	}{
		"first GET":          {stallAfter: 0, want: "no Deployment status read before the deadline"},
		"GET after one poll": {stallAfter: 1, want: "ready=0/2"},
	} {
		t.Run(name, func(t *testing.T) {
			cs := newClient(t, tc.stallAfter)
			err := waitCoreDNSReady(context.Background(), cs, 10*time.Millisecond, 150*time.Millisecond)
			if err == nil || !strings.Contains(err.Error(), "deployment kube-system/coredns did not become Available") ||
				!strings.Contains(err.Error(), tc.want) || strings.Contains(err.Error(), "get Deployment") ||
				!errors.Is(err, context.DeadlineExceeded) {
				t.Fatalf("waitCoreDNSReady = %v, want the readiness timeout with %q", err, tc.want)
			}
		})
	}
	t.Run("caller cancellation", func(t *testing.T) {
		cs := newClient(t, 0)
		ctx, cancel := context.WithCancel(context.Background())
		time.AfterFunc(50*time.Millisecond, cancel)
		err := waitCoreDNSReady(ctx, cs, 10*time.Millisecond, time.Minute)
		if err == nil || !strings.Contains(err.Error(), "get Deployment kube-system/coredns for readiness check") || !errors.Is(err, context.Canceled) {
			t.Fatalf("waitCoreDNSReady = %v, want the GET error for the caller's cancellation", err)
		}
	})
	t.Run("other GET error at the deadline", func(t *testing.T) {
		// The fake clientset ignores the context, so this 403 arrives after
		// the readiness deadline has passed; it must not become a timeout.
		cs := k8sfake.NewClientset()
		cs.PrependReactor("get", "deployments", func(k8stesting.Action) (bool, runtime.Object, error) {
			time.Sleep(100 * time.Millisecond)
			return true, nil, apierrors.NewForbidden(appsv1.Resource("deployments"), "coredns", errors.New("denied"))
		})
		err := waitCoreDNSReady(context.Background(), cs, 10*time.Millisecond, 20*time.Millisecond)
		if err == nil || !strings.Contains(err.Error(), "get Deployment kube-system/coredns for readiness check") || !apierrors.IsForbidden(err) {
			t.Fatalf("waitCoreDNSReady = %v, want the Forbidden GET error", err)
		}
	})
}

func TestRPCGuardManifestSyncListScoping(t *testing.T) {
	policy := &upgradeK8sPayloadPolicy{
		controlPlaneHosts: map[string]struct{}{"10.0.0.1": {}},
	}
	guard := newRPCGuard(talos.RoleAdmin, map[string]struct{}{"10.0.0.1": {}, "10.0.0.2": {}})
	restore := guard.withOperationPolicy(rpcOpUpgradeK8sManifestSync, policy, nil)
	defer restore()

	cpCtx := metadata.NewOutgoingContext(context.Background(), metadata.Pairs("node", "10.0.0.1"))
	otherCtx := metadata.NewOutgoingContext(context.Background(), metadata.Pairs("node", "10.0.0.2"))

	if err := guard.check(cpCtx, "/cosi.resource.State/List"); err != nil {
		t.Fatalf("expected /cosi.resource.State/List allowed for manifest sync op: %v", err)
	}
	if err := guard.check(cpCtx, "/machine.MachineService/ApplyConfiguration"); err == nil {
		t.Fatal("expected ApplyConfiguration denied during manifest sync op")
	}

	noopStream := &stubClientStream{}
	gs := &guardedClientStream{
		ClientStream: noopStream,
		ctx:          cpCtx,
		method:       "/cosi.resource.State/List",
		op:           rpcOpUpgradeK8sManifestSync,
		policy:       policy,
		cancel:       func() {},
	}
	if err := gs.SendMsg(&cosiapi.ListRequest{
		Namespace: talosk8sres.ControlPlaneNamespaceName,
		Type:      talosk8sres.ManifestType,
	}); err != nil {
		t.Fatalf("expected controlplane/Manifests ListRequest allowed, got %v", err)
	}
	if err := gs.SendMsg(&cosiapi.ListRequest{
		Namespace: "secrets",
		Type:      "KubernetesSecrets.secrets.talos.dev",
	}); err == nil {
		t.Fatal("expected non-Manifest COSI ListRequest denied")
	}
	gsOther := &guardedClientStream{
		ClientStream: noopStream,
		ctx:          otherCtx,
		method:       "/cosi.resource.State/List",
		op:           rpcOpUpgradeK8sManifestSync,
		policy:       policy,
		cancel:       func() {},
	}
	if err := gsOther.SendMsg(&cosiapi.ListRequest{
		Namespace: talosk8sres.ControlPlaneNamespaceName,
		Type:      talosk8sres.ManifestType,
	}); err == nil {
		t.Fatal("expected controlplane/Manifests ListRequest on non-control-plane host denied")
	}
}

type stubClientStream struct {
	grpc.ClientStream
}

func (s *stubClientStream) SendMsg(any) error { return nil }

func realTalosCoreDNSManifestObjects(image string, includeTalosNodes bool) map[string][]map[string]any {
	manifests := map[string][]map[string]any{
		"00-kubelet-bootstrapping-token": {{
			"apiVersion": "v1",
			"kind":       "Secret",
			"metadata": map[string]any{
				"name":      "bootstrap-token-abcdef",
				"namespace": "kube-system",
			},
			"type": "bootstrap.kubernetes.io/token",
			"data": map[string]any{
				"token-id":     "YWJjZGVm",
				"token-secret": "MDEyMzQ1Njc4OWFiY2RlZg==",
			},
		}},
		"01-csr-approver-role-binding": {{
			"apiVersion": "rbac.authorization.k8s.io/v1",
			"kind":       "ClusterRoleBinding",
			"metadata":   map[string]any{"name": "system-bootstrap-approve-node-client-csr"},
			"roleRef": map[string]any{
				"apiGroup": "rbac.authorization.k8s.io",
				"kind":     "ClusterRole",
				"name":     "system:certificates.k8s.io:certificatesigningrequests:nodeclient",
			},
			"subjects": []any{map[string]any{
				"apiGroup": "rbac.authorization.k8s.io",
				"kind":     "Group",
				"name":     "system:bootstrappers:nodes",
			}},
		}},
		"01-csr-node-bootstrap": {{
			"apiVersion": "rbac.authorization.k8s.io/v1",
			"kind":       "ClusterRoleBinding",
			"metadata":   map[string]any{"name": "system-bootstrap-node-bootstrapper"},
			"roleRef": map[string]any{
				"apiGroup": "rbac.authorization.k8s.io",
				"kind":     "ClusterRole",
				"name":     "system:node-bootstrapper",
			},
			"subjects": []any{
				map[string]any{"apiGroup": "rbac.authorization.k8s.io", "kind": "Group", "name": "system:bootstrappers:nodes"},
				map[string]any{"apiGroup": "rbac.authorization.k8s.io", "kind": "Group", "name": "system:nodes"},
			},
		}},
		"01-csr-renewal-role-binding": {{
			"apiVersion": "rbac.authorization.k8s.io/v1",
			"kind":       "ClusterRoleBinding",
			"metadata":   map[string]any{"name": "system-bootstrap-node-renewal"},
			"roleRef": map[string]any{
				"apiGroup": "rbac.authorization.k8s.io",
				"kind":     "ClusterRole",
				"name":     "system:certificates.k8s.io:certificatesigningrequests:selfnodeclient",
			},
			"subjects": []any{map[string]any{
				"apiGroup": "rbac.authorization.k8s.io",
				"kind":     "Group",
				"name":     "system:nodes",
			}},
		}},
		"11-kube-config-in-cluster": {{
			"apiVersion": "v1",
			"kind":       "ConfigMap",
			"metadata": map[string]any{
				"name":      "kubeconfig-in-cluster",
				"namespace": "kube-system",
			},
			"data": map[string]any{"kubeconfig": "apiVersion: v1\nkind: Config\n# rendered-should-be-skipped\n"},
		}},
		"11-coredns": {
			{
				"apiVersion": "v1",
				"kind":       "ServiceAccount",
				"metadata":   map[string]any{"name": "coredns", "namespace": "kube-system"},
			},
			{
				"apiVersion": "rbac.authorization.k8s.io/v1",
				"kind":       "ClusterRole",
				"metadata": map[string]any{
					"name":   "system:coredns",
					"labels": map[string]any{"kubernetes.io/bootstrapping": "rbac-defaults"},
				},
				"rules": []any{
					map[string]any{
						"apiGroups": []any{""},
						"resources": []any{"endpoints", "services", "pods", "namespaces"},
						"verbs":     []any{"list", "watch"},
					},
					map[string]any{
						"apiGroups": []any{"discovery.k8s.io"},
						"resources": []any{"endpointslices"},
						"verbs":     []any{"list", "watch"},
					},
				},
			},
			{
				"apiVersion": "rbac.authorization.k8s.io/v1",
				"kind":       "ClusterRoleBinding",
				"metadata":   map[string]any{"name": "system:coredns"},
				"roleRef": map[string]any{
					"apiGroup": "rbac.authorization.k8s.io",
					"kind":     "ClusterRole",
					"name":     "system:coredns",
				},
				"subjects": []any{map[string]any{
					"kind":      "ServiceAccount",
					"name":      "coredns",
					"namespace": "kube-system",
				}},
			},
			{
				"apiVersion": "v1",
				"kind":       "ConfigMap",
				"metadata":   map[string]any{"name": "coredns", "namespace": "kube-system"},
				"data":       map[string]any{"Corefile": ".:53 {\n    errors\n    health\n}\n"},
			},
			{
				"apiVersion": "apps/v1",
				"kind":       "Deployment",
				"metadata": map[string]any{
					"name":      "coredns",
					"namespace": "kube-system",
					"labels":    map[string]any{"k8s-app": "kube-dns", "kubernetes.io/name": "CoreDNS"},
				},
				"spec": map[string]any{
					"replicas": int64(2),
					"selector": map[string]any{"matchLabels": map[string]any{"k8s-app": "kube-dns"}},
					"template": map[string]any{
						"metadata": map[string]any{"labels": map[string]any{"k8s-app": "kube-dns"}},
						"spec": map[string]any{
							"serviceAccountName": "coredns",
							"priorityClassName":  "system-cluster-critical",
							"dnsPolicy":          "Default",
							"nodeSelector":       map[string]any{"kubernetes.io/os": "linux"},
							"containers": []any{map[string]any{
								"name":  "coredns",
								"image": image,
								"args":  []any{"-conf", "/etc/coredns/Corefile"},
								"ports": []any{
									map[string]any{"name": "dns", "containerPort": int64(53), "protocol": "UDP"},
									map[string]any{"name": "dns-tcp", "containerPort": int64(53), "protocol": "TCP"},
									map[string]any{"name": "metrics", "containerPort": int64(9153), "protocol": "TCP"},
								},
								"volumeMounts": []any{map[string]any{
									"name":      "config-volume",
									"mountPath": "/etc/coredns",
									"readOnly":  true,
								}},
								"securityContext": map[string]any{
									"allowPrivilegeEscalation": false,
									"readOnlyRootFilesystem":   true,
									"capabilities": map[string]any{
										"add":  []any{"NET_BIND_SERVICE"},
										"drop": []any{"ALL"},
									},
								},
							}},
							"volumes": []any{map[string]any{
								"name": "config-volume",
								"configMap": map[string]any{
									"name":  "coredns",
									"items": []any{map[string]any{"key": "Corefile", "path": "Corefile"}},
								},
							}},
						},
					},
				},
			},
			{
				"apiVersion": "v1",
				"kind":       "Service",
				"metadata": map[string]any{
					"name":      "kube-dns",
					"namespace": "kube-system",
					"labels":    map[string]any{"k8s-app": "kube-dns", "kubernetes.io/name": "CoreDNS"},
				},
				"spec": map[string]any{
					"type":      "ClusterIP",
					"clusterIP": "10.96.0.10",
					"selector":  map[string]any{"k8s-app": "kube-dns"},
					"ports": []any{
						map[string]any{"name": "dns", "port": int64(53), "protocol": "UDP", "targetPort": int64(53)},
						map[string]any{"name": "dns-tcp", "port": int64(53), "protocol": "TCP", "targetPort": int64(53)},
						map[string]any{"name": "metrics", "port": int64(9153), "protocol": "TCP", "targetPort": int64(9153)},
					},
				},
			},
		},
	}
	if includeTalosNodes {
		manifests["04-talos-nodes"] = []map[string]any{
			{
				"apiVersion": "rbac.authorization.k8s.io/v1",
				"kind":       "ClusterRole",
				"metadata": map[string]any{
					"name":   "system:talos-nodes",
					"labels": map[string]any{"kubernetes.io/bootstrapping": "rbac-defaults"},
				},
				"rules": []any{map[string]any{
					"apiGroups": []any{"discovery.k8s.io"},
					"resources": []any{"endpointslices"},
					"verbs":     []any{"get", "list", "watch"},
				}},
			},
			{
				"apiVersion": "rbac.authorization.k8s.io/v1",
				"kind":       "ClusterRoleBinding",
				"metadata":   map[string]any{"name": "system:talos-nodes"},
				"roleRef": map[string]any{
					"apiGroup": "rbac.authorization.k8s.io",
					"kind":     "ClusterRole",
					"name":     "system:talos-nodes",
				},
				"subjects": []any{map[string]any{
					"apiGroup": "rbac.authorization.k8s.io",
					"kind":     "Group",
					"name":     "system:nodes",
				}},
			},
		}
	}
	return manifests
}

func seedCOSIBootstrapManifests(t *testing.T, ctx context.Context, st *inmem.State, items map[string][]map[string]any) {
	t.Helper()
	existing, err := st.List(ctx, cosires.NewMetadata(talosk8sres.ControlPlaneNamespaceName, talosk8sres.ManifestType, "", cosires.VersionUndefined))
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range existing.Items {
		if err := st.Destroy(ctx, r.Metadata()); err != nil {
			t.Fatal(err)
		}
	}
	for id, rawObjs := range items {
		m := talosk8sres.NewManifest(talosk8sres.ControlPlaneNamespaceName, id)
		specItems := make([]talosk8sres.SingleManifest, 0, len(rawObjs))
		for _, obj := range rawObjs {
			specItems = append(specItems, talosk8sres.SingleManifest{Object: obj})
		}
		m.TypedSpec().Items = specItems
		if err := st.Create(ctx, m); err != nil {
			t.Fatalf("seed manifest %s: %v", id, err)
		}
	}
}

func loadCaptured1109Objects(t *testing.T) []*unstructured.Unstructured {
	t.Helper()
	fixtureDir := filepath.Join("testdata", "coredns-1.10.9")
	entries, err := os.ReadDir(fixtureDir)
	if err != nil {
		t.Fatalf("read %s: %v", fixtureDir, err)
	}
	var names []string
	for _, e := range entries {
		if !e.IsDir() && strings.HasSuffix(e.Name(), ".json") {
			names = append(names, e.Name())
		}
	}
	sort.Strings(names)
	if len(names) != 9 {
		t.Fatalf("expected 9 captured 1.10.9 fixtures in %s, got %d", fixtureDir, len(names))
	}
	out := make([]*unstructured.Unstructured, 0, len(names))
	for _, name := range names {
		raw, err := os.ReadFile(filepath.Join(fixtureDir, name))
		if err != nil {
			t.Fatal(err)
		}
		var obj map[string]any
		if err := json.Unmarshal(raw, &obj); err != nil {
			t.Fatalf("unmarshal %s: %v", name, err)
		}
		out = append(out, &unstructured.Unstructured{Object: obj})
	}
	return out
}

func startManifestSyncEnvtest(t *testing.T) *rest.Config {
	t.Helper()
	env := &envtest.Environment{
		CRDDirectoryPaths: []string{filepath.Join("..", "..", "..", "..", "deploy", "crd", "bases")},
	}
	// Match the captured kube-dns Service ClusterIP (10.96.0.10) range.
	env.ControlPlane.GetAPIServer().Configure().Set("service-cluster-ip-range", "10.96.0.0/16")
	cfg, err := env.Start()
	if err != nil {
		t.Fatalf("start envtest: %v", err)
	}
	t.Cleanup(func() { _ = env.Stop() })
	return cfg
}

func TestTalosManifestSyncPolicyAndRBACEnvtest(t *testing.T) {
	scheme := runtime.NewScheme()
	for _, add := range []func(*runtime.Scheme) error{
		corev1.AddToScheme,
		appsv1.AddToScheme,
		rbacv1.AddToScheme,
		admissionv1.AddToScheme,
		v1alpha1.AddToScheme,
	} {
		if err := add(scheme); err != nil {
			t.Fatal(err)
		}
	}

	cfg := startManifestSyncEnvtest(t)
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)

	admin, err := client.New(cfg, client.Options{Scheme: scheme})
	if err != nil {
		t.Fatal(err)
	}
	adminCS, err := kubernetes.NewForConfig(cfg)
	if err != nil {
		t.Fatal(err)
	}
	for _, ns := range []string{"jita", "jita-system"} {
		if err := admin.Create(ctx, &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: ns}}); err != nil {
			t.Fatal(err)
		}
	}

	deployRoot := filepath.Join("..", "..", "..", "..", "deploy")
	applyYAMLManifests(t, ctx, admin,
		filepath.Join(deployRoot, "rbac", "controller_rbac.yaml"),
		filepath.Join(deployRoot, "providers", "talos", "rbac.yaml"),
		filepath.Join(deployRoot, "providers", "talos", "validatingadmissionpolicy.yaml"),
	)

	for _, saName := range []string{"jita-controller", "jita-talos-provider", ManifestSyncServiceAccountName} {
		if err := admin.Create(ctx, &corev1.ServiceAccount{
			ObjectMeta: metav1.ObjectMeta{Name: saName, Namespace: ManifestSyncServiceAccountNamespace},
		}); err != nil && !apierrors.IsAlreadyExists(err) {
			t.Fatal(err)
		}
	}

	// Pre-seed all existing bootstrap objects (as admin, owned by "talos")
	// because shipped RBAC grants ZERO collection create permissions.
	capturedObjs := loadCaptured1109Objects(t)
	for _, obj := range capturedObjs {
		if err := admin.Create(ctx, obj.DeepCopy(), client.FieldOwner(constants.KubernetesFieldManagerName)); err != nil {
			t.Fatalf("seed captured %s %s/%s: %v", obj.GetKind(), obj.GetNamespace(), obj.GetName(), err)
		}
	}
	for _, extra := range []client.Object{
		&corev1.ConfigMap{
			ObjectMeta: metav1.ObjectMeta{Name: "kubeconfig-in-cluster", Namespace: "kube-system"},
			Data:       map[string]string{"kubeconfig": "untouched"},
		},
		&corev1.ConfigMap{
			ObjectMeta: metav1.ObjectMeta{
				Name:      constants.KubernetesBootstrapManifestsInventoryName,
				Namespace: constants.KubernetesInventoryNamespace,
			},
		},
		&rbacv1.ClusterRole{
			ObjectMeta: metav1.ObjectMeta{
				Name:   "system:talos-nodes",
				Labels: map[string]string{"kubernetes.io/bootstrapping": "rbac-defaults"},
			},
			Rules: []rbacv1.PolicyRule{{APIGroups: []string{"discovery.k8s.io"}, Resources: []string{"endpointslices"}, Verbs: []string{"get", "list", "watch"}}},
		},
		&rbacv1.ClusterRoleBinding{
			ObjectMeta: metav1.ObjectMeta{Name: "system:talos-nodes"},
			RoleRef:    rbacv1.RoleRef{APIGroup: rbacv1.GroupName, Kind: "ClusterRole", Name: "system:talos-nodes"},
			Subjects:   []rbacv1.Subject{{APIGroup: rbacv1.GroupName, Kind: rbacv1.GroupKind, Name: "system:nodes"}},
		},
	} {
		if err := admin.Create(ctx, extra, client.FieldOwner(constants.KubernetesFieldManagerName)); err != nil {
			t.Fatalf("seed %T: %v", extra, err)
		}
	}

	mintAsAdmin := func(saName string) *rest.Config {
		t.Helper()
		exp := int64(600)
		tr, tokErr := adminCS.CoreV1().ServiceAccounts(ManifestSyncServiceAccountNamespace).CreateToken(ctx, saName, &authenticationv1.TokenRequest{
			Spec: authenticationv1.TokenRequestSpec{ExpirationSeconds: &exp},
		}, metav1.CreateOptions{})
		if tokErr != nil {
			t.Fatalf("mint token for %s: %v", saName, tokErr)
		}
		c := rest.AnonymousClientConfig(cfg)
		c.BearerToken = tr.Status.Token
		return c
	}

	// 1. Verify token-minting, impersonation, and escalation isolation across shipped roles.
	provCfg := mintAsAdmin("jita-talos-provider")
	provCS, err := kubernetes.NewForConfig(provCfg)
	if err != nil {
		t.Fatal(err)
	}
	provClient, err := client.New(provCfg, client.Options{Scheme: scheme})
	if err != nil {
		t.Fatal(err)
	}
	ctrlCfg := mintAsAdmin("jita-controller")
	ctrlCS, err := kubernetes.NewForConfig(ctrlCfg)
	if err != nil {
		t.Fatal(err)
	}

	// jita-talos-provider can verify the manifest-sync VAP + binding.
	if err := verifyManifestSyncAdmissionPolicy(ctx, provCfg); err != nil {
		t.Fatalf("jita-talos-provider verifyManifestSyncAdmissionPolicy failed: %v", err)
	}

	exp := int64(600)
	if _, err := provCS.CoreV1().ServiceAccounts("jita-system").CreateToken(ctx, "jita-controller", &authenticationv1.TokenRequest{
		Spec: authenticationv1.TokenRequestSpec{ExpirationSeconds: &exp},
	}, metav1.CreateOptions{}); !apierrors.IsForbidden(err) {
		t.Fatalf("expected jita-talos-provider TokenRequest for jita-controller Forbidden, got %v", err)
	}
	if _, err := ctrlCS.CoreV1().ServiceAccounts(ManifestSyncServiceAccountNamespace).CreateToken(ctx, ManifestSyncServiceAccountName, &authenticationv1.TokenRequest{
		Spec: authenticationv1.TokenRequestSpec{ExpirationSeconds: &exp},
	}, metav1.CreateOptions{}); !apierrors.IsForbidden(err) {
		t.Fatalf("expected jita-controller TokenRequest for jita-talos-manifest-sync Forbidden, got %v", err)
	}
	ctrlImpCfg := rest.CopyConfig(ctrlCfg)
	ctrlImpCfg.Impersonate = rest.ImpersonationConfig{UserName: ManifestSyncUsername}
	ctrlImpCS, err := kubernetes.NewForConfig(ctrlImpCfg)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ctrlImpCS.CoreV1().ConfigMaps("kube-system").Get(ctx, "coredns", metav1.GetOptions{}); !apierrors.IsForbidden(err) {
		t.Fatalf("expected jita-controller impersonation of jita-talos-manifest-sync Forbidden, got %v", err)
	}
	if err := provClient.Create(ctx, &corev1.ConfigMap{
		ObjectMeta: metav1.ObjectMeta{Name: "other", Namespace: "kube-system"},
	}); !apierrors.IsForbidden(err) {
		t.Fatalf("expected jita-talos-provider direct kube-system ConfigMap create Forbidden, got %v", err)
	}
	for _, crName := range []string{"system:coredns", "system:talos-nodes"} {
		if err := provClient.Create(ctx, &rbacv1.RoleBinding{
			ObjectMeta: metav1.ObjectMeta{Name: "escalate-" + strings.ReplaceAll(crName, ":", "-"), Namespace: "jita"},
			RoleRef:    rbacv1.RoleRef{APIGroup: rbacv1.GroupName, Kind: "ClusterRole", Name: crName},
			Subjects:   []rbacv1.Subject{{Kind: rbacv1.ServiceAccountKind, Name: "jita-talos-provider", Namespace: "jita-system"}},
		}); !apierrors.IsForbidden(err) {
			t.Fatalf("expected jita-talos-provider bind %s in jita Forbidden, got %v", crName, err)
		}
	}

	// 2. Mint a REAL 600s TokenRequest JWT as jita-talos-provider for
	// jita-system/jita-talos-manifest-sync.
	syncCfg, err := mintManifestSyncRestConfig(ctx, provCfg, time.Now().UTC(), time.Now().UTC().Add(30*time.Minute))
	if err != nil {
		t.Fatalf("jita-talos-provider mintManifestSyncRestConfig: %v", err)
	}
	syncClient, err := client.New(syncCfg, client.Options{Scheme: scheme})
	if err != nil {
		t.Fatal(err)
	}
	syncCS, err := kubernetes.NewForConfig(syncCfg)
	if err != nil {
		t.Fatal(err)
	}

	// --- Direct RBAC negative probes (distinct from VAP!) ---
	// Zero collection create permissions on any resource type.
	if err := syncClient.Create(ctx, &corev1.ConfigMap{ObjectMeta: metav1.ObjectMeta{Name: "other-cm", Namespace: "kube-system"}}); !apierrors.IsForbidden(err) {
		t.Fatalf("sync SA creating ConfigMap: expected RBAC Forbidden, got %v", err)
	}
	if err := syncClient.Create(ctx, &appsv1.Deployment{ObjectMeta: metav1.ObjectMeta{Name: "other-dep", Namespace: "kube-system"}}); !apierrors.IsForbidden(err) {
		t.Fatalf("sync SA creating Deployment: expected RBAC Forbidden, got %v", err)
	}
	if err := syncClient.Create(ctx, &corev1.Service{ObjectMeta: metav1.ObjectMeta{Name: "other-svc", Namespace: "kube-system"}}); !apierrors.IsForbidden(err) {
		t.Fatalf("sync SA creating Service: expected RBAC Forbidden, got %v", err)
	}
	if err := syncClient.Create(ctx, &corev1.ServiceAccount{ObjectMeta: metav1.ObjectMeta{Name: "other-sa", Namespace: "kube-system"}}); !apierrors.IsForbidden(err) {
		t.Fatalf("sync SA creating ServiceAccount: expected RBAC Forbidden, got %v", err)
	}
	if err := syncClient.Create(ctx, &rbacv1.ClusterRole{ObjectMeta: metav1.ObjectMeta{Name: "other-cr"}}); !apierrors.IsForbidden(err) {
		t.Fatalf("sync SA creating ClusterRole: expected RBAC Forbidden, got %v", err)
	}
	if err := syncClient.Create(ctx, &rbacv1.ClusterRoleBinding{
		ObjectMeta: metav1.ObjectMeta{Name: "other-crb"},
		RoleRef:    rbacv1.RoleRef{APIGroup: rbacv1.GroupName, Kind: "ClusterRole", Name: "system:coredns"},
		Subjects:   []rbacv1.Subject{{Kind: rbacv1.ServiceAccountKind, Name: "coredns", Namespace: "kube-system"}},
	}); !apierrors.IsForbidden(err) {
		t.Fatalf("sync SA creating ClusterRoleBinding: expected RBAC Forbidden, got %v", err)
	}
	// No Pod, Secret, kubeconfig-in-cluster, jita-system, RoleBinding, ReplicaSet list, or DELETE access.
	if err := syncClient.Create(ctx, &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{Name: "evil-pod", Namespace: "kube-system"},
		Spec:       corev1.PodSpec{Containers: []corev1.Container{{Name: "c", Image: "registry.k8s.io/coredns/coredns:v1.12.1"}}},
	}); !apierrors.IsForbidden(err) {
		t.Fatalf("sync SA creating Pod: expected RBAC Forbidden, got %v", err)
	}
	if err := syncClient.Create(ctx, &corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{Name: "bootstrap-token-abcdef", Namespace: "kube-system"},
		Type:       corev1.SecretTypeBootstrapToken,
	}); !apierrors.IsForbidden(err) {
		t.Fatalf("sync SA creating Secret: expected RBAC Forbidden, got %v", err)
	}
	if _, err := syncCS.CoreV1().ConfigMaps("kube-system").Get(ctx, "kubeconfig-in-cluster", metav1.GetOptions{}); !apierrors.IsForbidden(err) {
		t.Fatalf("sync SA reading kubeconfig-in-cluster: expected RBAC Forbidden, got %v", err)
	}
	if err := syncClient.Create(ctx, &corev1.ConfigMap{ObjectMeta: metav1.ObjectMeta{Name: "jita-talos-boot-lineage", Namespace: "jita-system"}}); !apierrors.IsForbidden(err) {
		t.Fatalf("sync SA creating ConfigMap in jita-system: expected RBAC Forbidden, got %v", err)
	}
	if err := syncClient.Create(ctx, &rbacv1.RoleBinding{
		ObjectMeta: metav1.ObjectMeta{Name: "rogue-rb", Namespace: "jita"},
		RoleRef:    rbacv1.RoleRef{APIGroup: rbacv1.GroupName, Kind: "ClusterRole", Name: "system:coredns"},
		Subjects:   []rbacv1.Subject{{Kind: rbacv1.ServiceAccountKind, Name: ManifestSyncServiceAccountName, Namespace: ManifestSyncServiceAccountNamespace}},
	}); !apierrors.IsForbidden(err) {
		t.Fatalf("sync SA creating RoleBinding in jita: expected RBAC Forbidden, got %v", err)
	}
	if _, err := syncCS.AppsV1().ReplicaSets("kube-system").List(ctx, metav1.ListOptions{}); !apierrors.IsForbidden(err) {
		t.Fatalf("sync SA listing kube-system ReplicaSets (trimmed read): expected RBAC Forbidden, got %v", err)
	}
	if err := syncClient.Delete(ctx, &corev1.ConfigMap{ObjectMeta: metav1.ObjectMeta{Name: "coredns", Namespace: "kube-system"}}); !apierrors.IsForbidden(err) {
		t.Fatalf("sync SA DELETE ConfigMap: expected RBAC Forbidden, got %v", err)
	}
	if err := syncClient.Delete(ctx, &appsv1.Deployment{ObjectMeta: metav1.ObjectMeta{Name: "coredns", Namespace: "kube-system"}}); !apierrors.IsForbidden(err) {
		t.Fatalf("sync SA DELETE Deployment: expected RBAC Forbidden, got %v", err)
	}
	// Direct RBAC denials on /scale, /status, and /token subresources.
	if _, err := syncCS.AppsV1().Deployments("kube-system").UpdateScale(ctx, "coredns", &autoscalingv1.Scale{
		ObjectMeta: metav1.ObjectMeta{Name: "coredns", Namespace: "kube-system"},
		Spec:       autoscalingv1.ScaleSpec{Replicas: 0},
	}, metav1.UpdateOptions{}); !apierrors.IsForbidden(err) {
		t.Fatalf("sync SA UpdateScale on Deployment/coredns/scale: expected RBAC Forbidden, got %v", err)
	}
	var depForStatus appsv1.Deployment
	if err := syncClient.Get(ctx, types.NamespacedName{Namespace: "kube-system", Name: "coredns"}, &depForStatus); err != nil {
		t.Fatal(err)
	}
	depForStatus.Status.AvailableReplicas = 99
	if err := syncClient.Status().Update(ctx, &depForStatus); !apierrors.IsForbidden(err) {
		t.Fatalf("sync SA UpdateStatus on Deployment/coredns/status: expected RBAC Forbidden, got %v", err)
	}
	if _, err := syncCS.CoreV1().ServiceAccounts("kube-system").CreateToken(ctx, "coredns", &authenticationv1.TokenRequest{
		Spec: authenticationv1.TokenRequestSpec{ExpirationSeconds: &exp},
	}, metav1.CreateOptions{}); !apierrors.IsForbidden(err) {
		t.Fatalf("sync SA CreateToken on ServiceAccount/coredns/token: expected RBAC Forbidden, got %v", err)
	}
	// Direct RBAC denial on Pod /ephemeralcontainers subresource.
	ephPod := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{Name: "coredns-ephemeral-probe", Namespace: "kube-system"},
		Spec:       corev1.PodSpec{Containers: []corev1.Container{{Name: "coredns", Image: "registry.k8s.io/coredns/coredns:v1.12.1"}}},
	}
	if err := admin.Create(ctx, ephPod); err != nil {
		t.Fatal(err)
	}
	ephPod.Spec.EphemeralContainers = []corev1.EphemeralContainer{{
		EphemeralContainerCommon: corev1.EphemeralContainerCommon{Name: "dbg", Image: "docker.io/library/busybox:latest"},
	}}
	if _, err := syncCS.CoreV1().Pods("kube-system").UpdateEphemeralContainers(ctx, ephPod.Name, ephPod, metav1.UpdateOptions{}); !apierrors.IsForbidden(err) {
		t.Fatalf("sync SA UpdateEphemeralContainers on Pod/ephemeralcontainers: expected RBAC Forbidden, got %v", err)
	}
	// Wildcard ClusterRole update blocked by RBAC (no escalate).
	var crWild rbacv1.ClusterRole
	if err := syncClient.Get(ctx, types.NamespacedName{Name: "system:coredns"}, &crWild); err != nil {
		t.Fatal(err)
	}
	crWild.Rules = []rbacv1.PolicyRule{{APIGroups: []string{"*"}, Resources: []string{"*"}, Verbs: []string{"*"}}}
	if err := syncClient.Update(ctx, &crWild); !apierrors.IsForbidden(err) {
		t.Fatalf("wildcard ClusterRole update: expected RBAC Forbidden (no escalate), got %v", err)
	}

	// Wait until kube-apiserver's ValidatingAdmissionPolicy informer compiles
	// and activates jita-talos-provider-manifest-sync before VAP probes.
	vapDeadline := time.Now().Add(5 * time.Second)
	for {
		var cmProbe corev1.ConfigMap
		if err := syncClient.Get(ctx, types.NamespacedName{Namespace: "kube-system", Name: "coredns"}, &cmProbe); err != nil {
			t.Fatal(err)
		}
		cmProbe.OwnerReferences = []metav1.OwnerReference{{
			APIVersion: "v1", Kind: "ConfigMap", Name: "probe", UID: "11111111-1111-1111-1111-111111111111",
		}}
		probeErr := syncClient.Update(ctx, &cmProbe, client.DryRunAll)
		if probeErr != nil && strings.Contains(probeErr.Error(), ManifestSyncPolicyName) {
			break
		}
		if time.Now().After(vapDeadline) {
			t.Fatalf("timed out waiting for %s VAP to activate (last err=%v)", ManifestSyncPolicyName, probeErr)
		}
		time.Sleep(25 * time.Millisecond)
	}

	assertVAPDenied := func(desc string, err error, wantSubstr string) {
		t.Helper()
		if err == nil {
			t.Fatalf("%s: expected VAP denial, got nil", desc)
		}
		if !strings.Contains(err.Error(), ManifestSyncPolicyName) {
			t.Fatalf("%s: expected denial from %s VAP, got %v", desc, ManifestSyncPolicyName, err)
		}
		if wantSubstr != "" && !strings.Contains(err.Error(), wantSubstr) {
			t.Fatalf("%s: expected denial containing %q, got %v", desc, wantSubstr, err)
		}
	}

	// Helper fetching fresh live Deployment/coredns and applying one mutation via dryRun Update.
	probeDepUpdate := func(desc, wantSubstr string, mutate func(*appsv1.Deployment)) {
		t.Helper()
		var dep appsv1.Deployment
		if err := syncClient.Get(ctx, types.NamespacedName{Namespace: "kube-system", Name: "coredns"}, &dep); err != nil {
			t.Fatal(err)
		}
		mutate(&dep)
		assertVAPDenied(desc, syncClient.Update(ctx, &dep, client.DryRunAll), wantSubstr)
	}

	// --- Independent 1-change VAP negative probes on Deployment/coredns ---
	privTrue := true
	probeDepUpdate("privileged-only", "privileged", func(d *appsv1.Deployment) {
		d.Spec.Template.Spec.Containers[0].SecurityContext.Privileged = &privTrue
		d.Spec.Template.Spec.Containers[0].SecurityContext.AllowPrivilegeEscalation = nil
	})
	allowEscTrue := true
	probeDepUpdate("allowPrivilegeEscalation-only", "privilege escalation", func(d *appsv1.Deployment) {
		d.Spec.Template.Spec.Containers[0].SecurityContext.AllowPrivilegeEscalation = &allowEscTrue
	})
	roFalse := false
	probeDepUpdate("readOnlyRootFilesystem=false", "read-only root filesystem", func(d *appsv1.Deployment) {
		d.Spec.Template.Spec.Containers[0].SecurityContext.ReadOnlyRootFilesystem = &roFalse
	})
	probeDepUpdate("hostNetwork-only", "host namespaces", func(d *appsv1.Deployment) {
		d.Spec.Template.Spec.HostNetwork = true
	})
	probeDepUpdate("hostPID-only", "host namespaces", func(d *appsv1.Deployment) {
		d.Spec.Template.Spec.HostPID = true
	})
	probeDepUpdate("hostIPC-only", "host namespaces", func(d *appsv1.Deployment) {
		d.Spec.Template.Spec.HostIPC = true
	})
	probeDepUpdate("initContainers-only", "init/ephemeral containers", func(d *appsv1.Deployment) {
		d.Spec.Template.Spec.InitContainers = []corev1.Container{{
			Name:  "init",
			Image: "registry.k8s.io/coredns/coredns:v1.12.1",
		}}
	})
	probeDepUpdate("hostPath-only volume", "hostPath", func(d *appsv1.Deployment) {
		d.Spec.Template.Spec.Volumes = []corev1.Volume{{
			Name:         "config-volume",
			VolumeSource: corev1.VolumeSource{HostPath: &corev1.HostPathVolumeSource{Path: "/etc"}},
		}}
	})
	probeDepUpdate("secret-only volume", "secret volumes", func(d *appsv1.Deployment) {
		d.Spec.Template.Spec.Volumes = []corev1.Volume{{
			Name:         "config-volume",
			VolumeSource: corev1.VolumeSource{Secret: &corev1.SecretVolumeSource{SecretName: "some-secret"}},
		}}
	})
	probeDepUpdate("projected-only volume", "ConfigMap or emptyDir", func(d *appsv1.Deployment) {
		d.Spec.Template.Spec.Volumes = []corev1.Volume{{
			Name:         "config-volume",
			VolumeSource: corev1.VolumeSource{Projected: &corev1.ProjectedVolumeSource{Sources: []corev1.VolumeProjection{{ServiceAccountToken: &corev1.ServiceAccountTokenProjection{Path: "tok"}}}}},
		}}
	})
	probeDepUpdate("downwardAPI-only volume", "ConfigMap or emptyDir", func(d *appsv1.Deployment) {
		d.Spec.Template.Spec.Volumes = []corev1.Volume{{
			Name:         "config-volume",
			VolumeSource: corev1.VolumeSource{DownwardAPI: &corev1.DownwardAPIVolumeSource{}},
		}}
	})
	probeDepUpdate("csi-only volume", "ConfigMap or emptyDir", func(d *appsv1.Deployment) {
		d.Spec.Template.Spec.Volumes = []corev1.Volume{{
			Name:         "config-volume",
			VolumeSource: corev1.VolumeSource{CSI: &corev1.CSIVolumeSource{Driver: "example.csi"}},
		}}
	})
	probeDepUpdate("wrong configMap volume", "coredns ConfigMap", func(d *appsv1.Deployment) {
		d.Spec.Template.Spec.Volumes = []corev1.Volume{{
			Name:         "config-volume",
			VolumeSource: corev1.VolumeSource{ConfigMap: &corev1.ConfigMapVolumeSource{LocalObjectReference: corev1.LocalObjectReference{Name: "other-cm"}}},
		}}
	})
	probeDepUpdate("wrong-image", "registry.k8s.io/coredns", func(d *appsv1.Deployment) {
		d.Spec.Template.Spec.Containers[0].Image = "docker.io/library/busybox:latest"
	})
	probeDepUpdate("NET_ADMIN capability", "NET_BIND_SERVICE", func(d *appsv1.Deployment) {
		d.Spec.Template.Spec.Containers[0].SecurityContext.Capabilities.Add = []corev1.Capability{"NET_ADMIN"}
	})
	probeDepUpdate("wrong serviceAccountName", "ServiceAccount coredns", func(d *appsv1.Deployment) {
		d.Spec.Template.Spec.ServiceAccountName = "default"
		d.Spec.Template.Spec.DeprecatedServiceAccount = "default"
	})
	probeDepUpdate("envFrom", "envFrom", func(d *appsv1.Deployment) {
		d.Spec.Template.Spec.Containers[0].EnvFrom = []corev1.EnvFromSource{{
			ConfigMapRef: &corev1.ConfigMapEnvSource{LocalObjectReference: corev1.LocalObjectReference{Name: "coredns"}},
		}}
	})
	probeDepUpdate("env secretKeyRef", "valueFrom limited to ConfigMap coredns", func(d *appsv1.Deployment) {
		d.Spec.Template.Spec.Containers[0].Env = append(d.Spec.Template.Spec.Containers[0].Env, corev1.EnvVar{
			Name:      "LEAK",
			ValueFrom: &corev1.EnvVarSource{SecretKeyRef: &corev1.SecretKeySelector{LocalObjectReference: corev1.LocalObjectReference{Name: "s"}, Key: "k"}},
		})
	})
	probeDepUpdate("env configMapKeyRef wrong CM", "valueFrom limited to ConfigMap coredns", func(d *appsv1.Deployment) {
		d.Spec.Template.Spec.Containers[0].Env = append(d.Spec.Template.Spec.Containers[0].Env, corev1.EnvVar{
			Name:      "OTHER",
			ValueFrom: &corev1.EnvVarSource{ConfigMapKeyRef: &corev1.ConfigMapKeySelector{LocalObjectReference: corev1.LocalObjectReference{Name: "kubeconfig-in-cluster"}, Key: "kubeconfig"}},
		})
	})
	probeDepUpdate("env fieldRef", "valueFrom limited to ConfigMap coredns", func(d *appsv1.Deployment) {
		d.Spec.Template.Spec.Containers[0].Env = append(d.Spec.Template.Spec.Containers[0].Env, corev1.EnvVar{
			Name:      "NODE",
			ValueFrom: &corev1.EnvVarSource{FieldRef: &corev1.ObjectFieldSelector{FieldPath: "spec.nodeName"}},
		})
	})
	probeDepUpdate("livenessProbe httpGet.host", "no probe host", func(d *appsv1.Deployment) {
		d.Spec.Template.Spec.Containers[0].LivenessProbe.HTTPGet.Host = "127.0.0.1"
	})
	probeDepUpdate("readinessProbe tcpSocket.host", "no probe host", func(d *appsv1.Deployment) {
		d.Spec.Template.Spec.Containers[0].ReadinessProbe = &corev1.Probe{
			ProbeHandler: corev1.ProbeHandler{
				TCPSocket: &corev1.TCPSocketAction{Host: "169.254.169.254", Port: intstr.FromInt(80)},
			},
		}
	})
	probeDepUpdate("container lifecycle postStart httpGet", "no lifecycle hooks", func(d *appsv1.Deployment) {
		d.Spec.Template.Spec.Containers[0].Lifecycle = &corev1.Lifecycle{
			PostStart: &corev1.LifecycleHandler{
				HTTPGet: &corev1.HTTPGetAction{Host: "169.254.169.254", Path: "/", Port: intstr.FromInt(80)},
			},
		}
	})
	zeroReplicas := int32(0)
	probeDepUpdate("replicas=0", "replicas >= 1", func(d *appsv1.Deployment) {
		d.Spec.Replicas = &zeroReplicas
	})
	probeDepUpdate("pod template extra label mismatch", "match Pod template labels", func(d *appsv1.Deployment) {
		d.Spec.Template.Labels["rogue"] = "true"
	})

	// Positive: env valueFrom.configMapKeyRef from ConfigMap "coredns" is admitted.
	var depValidEnv appsv1.Deployment
	if err := syncClient.Get(ctx, types.NamespacedName{Namespace: "kube-system", Name: "coredns"}, &depValidEnv); err != nil {
		t.Fatal(err)
	}
	depValidEnv.Spec.Template.Spec.Containers[0].Env = append(depValidEnv.Spec.Template.Spec.Containers[0].Env, corev1.EnvVar{
		Name:      "COREFILE_REF",
		ValueFrom: &corev1.EnvVarSource{ConfigMapKeyRef: &corev1.ConfigMapKeySelector{LocalObjectReference: corev1.LocalObjectReference{Name: "coredns"}, Key: "Corefile"}},
	})
	if err := syncClient.Update(ctx, &depValidEnv, client.DryRunAll); err != nil {
		t.Fatalf("expected env valueFrom ConfigMap coredns admitted, got %v", err)
	}

	// --- Independent VAP negative probes on Service/kube-dns ---
	probeSvcUpdate := func(desc, wantSubstr string, mutate func(*corev1.Service)) {
		t.Helper()
		var svc corev1.Service
		if err := syncClient.Get(ctx, types.NamespacedName{Namespace: "kube-system", Name: "kube-dns"}, &svc); err != nil {
			t.Fatal(err)
		}
		mutate(&svc)
		assertVAPDenied(desc, syncClient.Update(ctx, &svc, client.DryRunAll), wantSubstr)
	}
	probeSvcUpdate("Service type NodePort", "ClusterIP", func(s *corev1.Service) {
		s.Spec.Type = corev1.ServiceTypeNodePort
	})
	probeSvcUpdate("Service wrong selector", "k8s-app=kube-dns", func(s *corev1.Service) {
		s.Spec.Selector = map[string]string{"k8s-app": "other-backend"}
	})
	probeSvcUpdate("Service disallowed port", "53/UDP, 53/TCP", func(s *corev1.Service) {
		s.Spec.Ports = append(s.Spec.Ports, corev1.ServicePort{
			Name: "evil", Port: 8080, Protocol: corev1.ProtocolTCP, TargetPort: intstr.FromInt(8080),
		})
	})

	// --- Independent VAP negative probes on ownerReferences, ClusterRole, and ClusterRoleBinding ---
	var cmOwner corev1.ConfigMap
	if err := syncClient.Get(ctx, types.NamespacedName{Namespace: "kube-system", Name: "coredns"}, &cmOwner); err != nil {
		t.Fatal(err)
	}
	cmOwner.OwnerReferences = []metav1.OwnerReference{{
		APIVersion: "v1", Kind: "ConfigMap", Name: "fake-owner", UID: "11111111-1111-1111-1111-111111111111",
	}}
	assertVAPDenied("ownerReferences on UPDATE", syncClient.Update(ctx, &cmOwner, client.DryRunAll), "ownerReferences")

	probeCRUpdate := func(desc string, mutate func(*rbacv1.ClusterRole)) {
		t.Helper()
		var cr rbacv1.ClusterRole
		if err := syncClient.Get(ctx, types.NamespacedName{Name: "system:coredns"}, &cr); err != nil {
			t.Fatal(err)
		}
		mutate(&cr)
		assertVAPDenied(desc, syncClient.Update(ctx, &cr, client.DryRunAll), "system:coredns")
	}
	probeCRUpdate("ClusterRole aggregation label", func(cr *rbacv1.ClusterRole) {
		if cr.Labels == nil {
			cr.Labels = map[string]string{}
		}
		cr.Labels["rbac.authorization.k8s.io/aggregate-to-admin"] = "true"
	})
	probeCRUpdate("ClusterRole empty label map (removes bootstrapping label)", func(cr *rbacv1.ClusterRole) {
		cr.Labels = map[string]string{}
	})
	probeCRUpdate("ClusterRole subset rules", func(cr *rbacv1.ClusterRole) {
		cr.Rules = []rbacv1.PolicyRule{{APIGroups: []string{""}, Resources: []string{"endpoints", "services", "pods", "namespaces"}, Verbs: []string{"list", "watch"}}}
	})
	probeCRUpdate("ClusterRole widened rules (adds held get verb)", func(cr *rbacv1.ClusterRole) {
		cr.Rules = []rbacv1.PolicyRule{
			{APIGroups: []string{""}, Resources: []string{"endpoints", "services", "pods", "namespaces"}, Verbs: []string{"list", "watch"}},
			{APIGroups: []string{"discovery.k8s.io"}, Resources: []string{"endpointslices"}, Verbs: []string{"get", "list", "watch"}},
		}
	})
	probeCRUpdate("ClusterRole resourceNames", func(cr *rbacv1.ClusterRole) {
		cr.Rules[0].ResourceNames = []string{"foo"}
	})

	probeCRBUpdate := func(name, desc string, mutate func(*rbacv1.ClusterRoleBinding)) {
		t.Helper()
		var crb rbacv1.ClusterRoleBinding
		if err := syncClient.Get(ctx, types.NamespacedName{Name: name}, &crb); err != nil {
			t.Fatal(err)
		}
		mutate(&crb)
		assertVAPDenied(desc, syncClient.Update(ctx, &crb, client.DryRunAll), "ClusterRoleBinding")
	}
	probeCRBUpdate("system-bootstrap-node-bootstrapper", "1-group node-bootstrapper CRB", func(crb *rbacv1.ClusterRoleBinding) {
		crb.Subjects = []rbacv1.Subject{{APIGroup: rbacv1.GroupName, Kind: rbacv1.GroupKind, Name: "system:nodes"}}
	})
	probeCRBUpdate("system-bootstrap-node-bootstrapper", "duplicate-group node-bootstrapper CRB", func(crb *rbacv1.ClusterRoleBinding) {
		crb.Subjects = []rbacv1.Subject{
			{APIGroup: rbacv1.GroupName, Kind: rbacv1.GroupKind, Name: "system:nodes"},
			{APIGroup: rbacv1.GroupName, Kind: rbacv1.GroupKind, Name: "system:nodes"},
		}
	})
	probeCRBUpdate("system:coredns", "wrong-subject system:coredns CRB", func(crb *rbacv1.ClusterRoleBinding) {
		crb.Subjects = []rbacv1.Subject{{Kind: rbacv1.ServiceAccountKind, Name: "other", Namespace: "kube-system"}}
	})

	// --- Positive admission of ALL 9 real captured Talos 1.10.9 objects (including Service at 10.96.0.10) ---
	for _, obj := range capturedObjs {
		live := &unstructured.Unstructured{}
		live.SetGroupVersionKind(obj.GroupVersionKind())
		if err := syncClient.Get(ctx, client.ObjectKey{Namespace: obj.GetNamespace(), Name: obj.GetName()}, live); err != nil {
			t.Fatalf("get pre-seeded %s %s/%s: %v", obj.GetKind(), obj.GetNamespace(), obj.GetName(), err)
		}
		upd := obj.DeepCopy()
		upd.SetResourceVersion(live.GetResourceVersion())
		if err := syncClient.Update(ctx, upd); err != nil {
			t.Fatalf("captured 1.10.9 %s %s/%s update must be admitted, got %v",
				obj.GetKind(), obj.GetNamespace(), obj.GetName(), err)
		}
	}

	// Order-independent updates of ClusterRole/system:coredns and ClusterRoleBinding/system-bootstrap-node-bootstrapper.
	var cr rbacv1.ClusterRole
	if err := syncClient.Get(ctx, types.NamespacedName{Name: "system:coredns"}, &cr); err != nil {
		t.Fatal(err)
	}
	slices.Reverse(cr.Rules)
	if err := syncClient.Update(ctx, &cr); err != nil {
		t.Fatalf("order-independent ClusterRole/system:coredns update must be admitted, got %v", err)
	}
	var crb rbacv1.ClusterRoleBinding
	if err := syncClient.Get(ctx, types.NamespacedName{Name: "system-bootstrap-node-bootstrapper"}, &crb); err != nil {
		t.Fatal(err)
	}
	slices.Reverse(crb.Subjects)
	if err := syncClient.Update(ctx, &crb); err != nil {
		t.Fatalf("order-independent CRB update must be admitted, got %v", err)
	}
}

func TestTalosUpgradeK8sManifestSyncEndToEndEnvtest(t *testing.T) {
	scheme := runtime.NewScheme()
	for _, add := range []func(*runtime.Scheme) error{
		corev1.AddToScheme,
		appsv1.AddToScheme,
		rbacv1.AddToScheme,
		admissionv1.AddToScheme,
		v1alpha1.AddToScheme,
	} {
		if err := add(scheme); err != nil {
			t.Fatal(err)
		}
	}

	cfg := startManifestSyncEnvtest(t)
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)

	admin, err := client.New(cfg, client.Options{Scheme: scheme})
	if err != nil {
		t.Fatal(err)
	}
	adminCS, err := kubernetes.NewForConfig(cfg)
	if err != nil {
		t.Fatal(err)
	}
	for _, ns := range []string{"jita", "jita-system", "agents"} {
		if err := admin.Create(ctx, &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: ns}}); err != nil {
			t.Fatal(err)
		}
	}

	deployRoot := filepath.Join("..", "..", "..", "..", "deploy")
	applyYAMLManifests(t, ctx, admin,
		filepath.Join(deployRoot, "policy", "validatingadmissionpolicy.yaml"),
		filepath.Join(deployRoot, "providers", "talos", "validatingadmissionpolicy.yaml"),
		filepath.Join(deployRoot, "rbac", "controller_rbac.yaml"),
		filepath.Join(deployRoot, "rbac", "requester_rbac.yaml"),
		filepath.Join(deployRoot, "rbac", "approver_rbac.yaml"),
		filepath.Join(deployRoot, "providers", "talos", "rbac.yaml"),
	)
	// WaitForAccessCatalogParam below only waits for the catalog to reach
	// admission; it relies on jita-accessrequest being enforced already. No
	// catalog exists yet, so the policy denies any AccessRequest.
	if err := admissiontest.WaitForPolicyEnforced(ctx, admin, "jita-accessrequest", &v1alpha1.AccessRequest{
		ObjectMeta: metav1.ObjectMeta{GenerateName: "vap-probe-", Namespace: "jita"},
		Spec: v1alpha1.AccessRequestSpec{
			Grant:        "talos-upgrade-k8s",
			Target:       "probe",
			Requester:    v1alpha1.ServiceAccountReference{Namespace: "agents", Name: "upgrader"},
			RequesterUID: "00000000-0000-0000-0000-000000000000",
			Subject: v1alpha1.SubjectDetails{
				Entry:  "upgrader-sub",
				Claims: map[string]v1alpha1.ClaimRecord{"username": {Matched: "system:serviceaccount:agents:upgrader"}},
			},
			Reason: "probe",
		},
	}, 15*time.Second); err != nil {
		t.Fatal(err)
	}

	agentSA := &corev1.ServiceAccount{ObjectMeta: metav1.ObjectMeta{Name: "upgrader", Namespace: "agents"}}
	jitaCtrlSA := &corev1.ServiceAccount{ObjectMeta: metav1.ObjectMeta{Name: "jita-controller", Namespace: "jita-system"}}
	talosProvSA := &corev1.ServiceAccount{ObjectMeta: metav1.ObjectMeta{Name: "jita-talos-provider", Namespace: "jita-system"}}
	manifestSyncSA := &corev1.ServiceAccount{ObjectMeta: metav1.ObjectMeta{Name: ManifestSyncServiceAccountName, Namespace: ManifestSyncServiceAccountNamespace}}
	for _, sa := range []*corev1.ServiceAccount{agentSA, jitaCtrlSA, talosProvSA, manifestSyncSA} {
		if err := admin.Create(ctx, sa); apierrors.IsAlreadyExists(err) {
			if err := admin.Get(ctx, client.ObjectKeyFromObject(sa), sa); err != nil {
				t.Fatal(err)
			}
		} else if err != nil {
			t.Fatal(err)
		}
	}

	for _, obj := range []client.Object{
		&rbacv1.RoleBinding{
			ObjectMeta: metav1.ObjectMeta{Name: "upgrader-requester", Namespace: "jita"},
			RoleRef:    rbacv1.RoleRef{APIGroup: rbacv1.GroupName, Kind: "Role", Name: "jita-requester"},
			Subjects:   []rbacv1.Subject{{Kind: rbacv1.ServiceAccountKind, Name: "upgrader", Namespace: "agents"}},
		},
		&rbacv1.ClusterRoleBinding{
			ObjectMeta: metav1.ObjectMeta{Name: "upgrader-requester-crb"},
			RoleRef:    rbacv1.RoleRef{APIGroup: rbacv1.GroupName, Kind: "ClusterRole", Name: "jita-requester"},
			Subjects:   []rbacv1.Subject{{Kind: rbacv1.ServiceAccountKind, Name: "upgrader", Namespace: "agents"}},
		},
		&rbacv1.RoleBinding{
			ObjectMeta: metav1.ObjectMeta{Name: "upgrader-talosupgrade", Namespace: "jita"},
			RoleRef:    rbacv1.RoleRef{APIGroup: rbacv1.GroupName, Kind: "Role", Name: "jita-talos-upgrade-requester"},
			Subjects:   []rbacv1.Subject{{Kind: rbacv1.ServiceAccountKind, Name: "upgrader", Namespace: "agents"}},
		},
		&rbacv1.RoleBinding{
			ObjectMeta: metav1.ObjectMeta{Name: "alice-approver", Namespace: "jita"},
			RoleRef:    rbacv1.RoleRef{APIGroup: rbacv1.GroupName, Kind: "Role", Name: "jita-approver"},
			Subjects:   []rbacv1.Subject{{Kind: rbacv1.UserKind, Name: "alice"}},
		},
		&rbacv1.ClusterRoleBinding{
			ObjectMeta: metav1.ObjectMeta{Name: "alice-approver-crb"},
			RoleRef:    rbacv1.RoleRef{APIGroup: rbacv1.GroupName, Kind: "ClusterRole", Name: "jita-approver"},
			Subjects:   []rbacv1.Subject{{Kind: rbacv1.UserKind, Name: "alice"}},
		},
	} {
		if err := admin.Create(ctx, obj); err != nil {
			t.Fatal(err)
		}
	}

	// Pre-seed the 9 real captured Talos 1.10.9 objects owned by "talos"
	// (including Service/kube-dns at 10.96.0.10, with older CoreDNS image
	// v1.11.3 so legacy sync performs a real update) plus a sentinel
	// kubeconfig-in-cluster ConfigMap that sync must never touch.
	capturedObjs := loadCaptured1109Objects(t)
	for _, obj := range capturedObjs {
		seedObj := obj.DeepCopy()
		if seedObj.GetKind() == "Deployment" && seedObj.GetName() == "coredns" {
			containers, _, _ := unstructured.NestedSlice(seedObj.Object, "spec", "template", "spec", "containers")
			containers[0].(map[string]any)["image"] = "registry.k8s.io/coredns/coredns:v1.11.3"
			_ = unstructured.SetNestedSlice(seedObj.Object, containers, "spec", "template", "spec", "containers")
		}
		if err := admin.Create(ctx, seedObj, client.FieldOwner(constants.KubernetesFieldManagerName)); err != nil {
			t.Fatalf("seed captured %s %s/%s: %v", seedObj.GetKind(), seedObj.GetNamespace(), seedObj.GetName(), err)
		}
	}
	if err := admin.Create(ctx, &corev1.ConfigMap{
		ObjectMeta: metav1.ObjectMeta{Name: "kubeconfig-in-cluster", Namespace: "kube-system"},
		Data:       map[string]string{"kubeconfig": "sentinel-untouched"},
	}, client.FieldOwner(constants.KubernetesFieldManagerName)); err != nil {
		t.Fatal(err)
	}

	mintSA := func(ns, name string) *rest.Config {
		t.Helper()
		exp := int64(900)
		tr, tokErr := adminCS.CoreV1().ServiceAccounts(ns).CreateToken(ctx, name, &authenticationv1.TokenRequest{
			Spec: authenticationv1.TokenRequestSpec{ExpirationSeconds: &exp},
		}, metav1.CreateOptions{})
		if tokErr != nil {
			t.Fatalf("mint token for %s/%s: %v", ns, name, tokErr)
		}
		c := rest.AnonymousClientConfig(cfg)
		c.BearerToken = tr.Status.Token
		return c
	}
	agentClient := clientAs(t, cfg, scheme, "system:serviceaccount:agents:upgrader", string(agentSA.UID), "system:serviceaccounts", "system:serviceaccounts:agents")
	approverClient := clientAs(t, cfg, scheme, "alice", "alice-uid", "system:authenticated")
	jitaCtrlRestCfg := mintSA("jita-system", "jita-controller")
	jitaCtrlClient, err := client.New(jitaCtrlRestCfg, client.Options{Scheme: scheme})
	if err != nil {
		t.Fatal(err)
	}

	// Spy on TokenRequest calls issued by jita-talos-provider so every scenario
	// proves exact token minting count and 600s expiration.
	var tokenReqMu sync.Mutex
	var tokenReqCount int
	var tokenReqExpirations []int64
	talosProvRestCfg := mintSA("jita-system", "jita-talos-provider")
	talosProvRestCfg.Wrap(func(rt http.RoundTripper) http.RoundTripper {
		return roundTripperFunc(func(r *http.Request) (*http.Response, error) {
			if r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/serviceaccounts/"+ManifestSyncServiceAccountName+"/token") {
				var bodyBytes []byte
				if r.Body != nil {
					bodyBytes, _ = io.ReadAll(r.Body)
					r.Body = io.NopCloser(bytes.NewReader(bodyBytes))
				}
				if obj, _, decErr := k8sscheme.Codecs.UniversalDeserializer().Decode(bodyBytes, nil, nil); decErr == nil {
					if tr, ok := obj.(*authenticationv1.TokenRequest); ok && tr.Spec.ExpirationSeconds != nil {
						tokenReqMu.Lock()
						tokenReqExpirations = append(tokenReqExpirations, *tr.Spec.ExpirationSeconds)
						tokenReqMu.Unlock()
					}
				}
				tokenReqMu.Lock()
				tokenReqCount++
				tokenReqMu.Unlock()
			}
			return rt.RoundTrip(r)
		})
	})
	talosProvClient, err := client.New(talosProvRestCfg, client.Options{Scheme: scheme})
	if err != nil {
		t.Fatal(err)
	}

	pki := newTestPKI(t)
	if err := admin.Create(ctx, &corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{Name: "jita-talos-ca", Namespace: "jita-system"},
		Type:       corev1.SecretTypeTLS,
		Data:       map[string][]byte{corev1.TLSCertKey: pki.caCertPEM, corev1.TLSPrivateKeyKey: pki.caKeyPEM},
	}); err != nil {
		t.Fatal(err)
	}

	cosiState := inmem.NewState()
	var mcMu sync.Mutex
	curK8sVer := "v1.32.1"
	seedMachineConfig := func(ver string) {
		mcYAML := "version: v1alpha1\nmachine:\n  type: controlplane\n  kubelet:\n    image: ghcr.io/siderolabs/kubelet:" + ver + "\ncluster:\n  controlPlane:\n    endpoint: https://127.0.0.1:6443\n  apiServer:\n    image: registry.k8s.io/kube-apiserver:" + ver + "\n  controllerManager:\n    image: registry.k8s.io/kube-controller-manager:" + ver + "\n  scheduler:\n    image: registry.k8s.io/kube-scheduler:" + ver + "\n"
		providerCfg, err := configloader.NewFromBytes([]byte(mcYAML))
		if err != nil {
			t.Fatal(err)
		}
		res := taloscfg.NewMachineConfig(providerCfg)
		existing, getErr := cosiState.Get(ctx, res.Metadata())
		if getErr == nil {
			res.Metadata().SetVersion(existing.Metadata().Version())
			if err := cosiState.Update(ctx, res); err != nil {
				t.Fatal(err)
			}
		} else if err := cosiState.Create(ctx, res); err != nil {
			t.Fatal(err)
		}
	}
	seedMachineConfig(curK8sVer)
	for _, svcName := range []string{"kubelet", "etcd", "apid", "machined"} {
		svc := talosv1alpha1.NewService(svcName)
		svc.TypedSpec().Running = true
		svc.TypedSpec().Healthy = true
		if err := cosiState.Create(ctx, svc); err != nil {
			t.Fatal(err)
		}
	}
	kubeletSpec := talosk8sres.NewKubeletSpec(talosk8sres.NamespaceName, talosk8sres.KubeletID)
	kubeletSpec.TypedSpec().Image = "ghcr.io/siderolabs/kubelet:" + curK8sVer
	if err := cosiState.Create(ctx, kubeletSpec); err != nil {
		t.Fatal(err)
	}
	apiCfg := talosk8sres.NewAPIServerConfig(talosk8sres.FinalPrefix + "kube-apiserver")
	apiCfg.TypedSpec().Image = "registry.k8s.io/kube-apiserver:" + curK8sVer
	if err := cosiState.Create(ctx, apiCfg); err != nil {
		t.Fatal(err)
	}
	cmCfg := talosk8sres.NewControllerManagerConfig(talosk8sres.FinalPrefix + "kube-controller-manager")
	cmCfg.TypedSpec().Image = "registry.k8s.io/kube-controller-manager:" + curK8sVer
	if err := cosiState.Create(ctx, cmCfg); err != nil {
		t.Fatal(err)
	}
	schedCfg := talosk8sres.NewSchedulerConfig(talosk8sres.FinalPrefix + "kube-scheduler")
	schedCfg.TypedSpec().Image = "registry.k8s.io/kube-scheduler:" + curK8sVer
	if err := cosiState.Create(ctx, schedCfg); err != nil {
		t.Fatal(err)
	}
	seedCOSIStaticPods(t, ctx, cosiState)

	cpNode := &corev1.Node{
		ObjectMeta: metav1.ObjectMeta{
			Name:   "cp-1",
			Labels: map[string]string{"node-role.kubernetes.io/control-plane": ""},
		},
	}
	if err := admin.Create(ctx, cpNode); err != nil {
		t.Fatal(err)
	}
	updateNodeAndPods := func(ver, cfgVer string) {
		var n corev1.Node
		if err := admin.Get(ctx, types.NamespacedName{Name: "cp-1"}, &n); err != nil {
			t.Fatal(err)
		}
		n.Status = corev1.NodeStatus{
			Addresses:  []corev1.NodeAddress{{Type: corev1.NodeInternalIP, Address: "127.0.0.1"}},
			Conditions: []corev1.NodeCondition{{Type: corev1.NodeReady, Status: corev1.ConditionTrue}},
			NodeInfo:   corev1.NodeSystemInfo{KubeletVersion: ver},
		}
		if err := admin.Status().Update(ctx, &n); err != nil {
			t.Fatal(err)
		}
		for _, comp := range []struct{ id, img string }{
			{"kube-apiserver", "registry.k8s.io/kube-apiserver:" + ver},
			{"kube-controller-manager", "registry.k8s.io/kube-controller-manager:" + ver},
			{"kube-scheduler", "registry.k8s.io/kube-scheduler:" + ver},
		} {
			name := comp.id + "-cp-1"
			var p corev1.Pod
			err := admin.Get(ctx, types.NamespacedName{Namespace: "kube-system", Name: name}, &p)
			if apierrors.IsNotFound(err) {
				p = corev1.Pod{
					ObjectMeta: metav1.ObjectMeta{
						Name:      name,
						Namespace: "kube-system",
						Labels:    map[string]string{"k8s-app": comp.id},
						Annotations: map[string]string{
							constants.AnnotationStaticPodConfigVersion: cfgVer,
						},
					},
					Spec: corev1.PodSpec{
						NodeName:   "cp-1",
						Containers: []corev1.Container{{Name: comp.id, Image: comp.img}},
					},
				}
				if err := admin.Create(ctx, &p); err != nil {
					t.Fatal(err)
				}
			} else if err != nil {
				t.Fatal(err)
			} else {
				p.Spec.Containers[0].Image = comp.img
				if p.Annotations == nil {
					p.Annotations = map[string]string{}
				}
				p.Annotations[constants.AnnotationStaticPodConfigVersion] = cfgVer
				if err := admin.Update(ctx, &p); err != nil {
					t.Fatal(err)
				}
			}
			p.Status = corev1.PodStatus{
				Phase:      corev1.PodRunning,
				HostIP:     "127.0.0.1",
				Conditions: []corev1.PodCondition{{Type: corev1.PodReady, Status: corev1.ConditionTrue}},
				ContainerStatuses: []corev1.ContainerStatus{{
					Name:  comp.id,
					Image: comp.img,
					Ready: true,
					State: corev1.ContainerState{Running: &corev1.ContainerStateRunning{}},
				}},
			}
			if err := admin.Status().Update(ctx, &p); err != nil {
				t.Fatal(err)
			}
		}
	}
	updateNodeAndPods(curK8sVer, "1")

	var pauseCoreDNSMirror atomic.Bool
	go func() {
		ticker := time.NewTicker(40 * time.Millisecond)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				if pauseCoreDNSMirror.Load() {
					continue
				}
				var dep appsv1.Deployment
				if err := admin.Get(ctx, types.NamespacedName{Namespace: "kube-system", Name: "coredns"}, &dep); err != nil {
					continue
				}
				wantReplicas := int32(1)
				if dep.Spec.Replicas != nil {
					wantReplicas = *dep.Spec.Replicas
				}
				if dep.Status.ObservedGeneration == dep.Generation &&
					dep.Status.UpdatedReplicas == wantReplicas &&
					dep.Status.ReadyReplicas == wantReplicas &&
					dep.Status.AvailableReplicas == wantReplicas {
					continue
				}
				dep.Status = appsv1.DeploymentStatus{
					ObservedGeneration: dep.Generation,
					Replicas:           wantReplicas,
					UpdatedReplicas:    wantReplicas,
					ReadyReplicas:      wantReplicas,
					AvailableReplicas:  wantReplicas,
					Conditions: []appsv1.DeploymentCondition{
						{Type: appsv1.DeploymentAvailable, Status: corev1.ConditionTrue, Reason: "MinimumReplicasAvailable"},
						{Type: appsv1.DeploymentProgressing, Status: corev1.ConditionTrue, Reason: "NewReplicaSetAvailable"},
					},
				}
				_ = admin.Status().Update(ctx, &dep)
			}
		}
	}()

	var applyCfgCalls int
	fakeSrv := &fakeMachineServer{
		version:      "v1.10.9",
		hostname:     "cp-1",
		members:      []*machine.EtcdMember{{Id: 1, Hostname: "cp-1"}},
		statusMember: 1,
		statusLeader: 1,
		serviceListResp: &machine.ServiceListResponse{
			Messages: []*machine.ServiceList{{
				Services: []*machine.ServiceInfo{
					{Id: "kubelet", State: "Running", Health: &machine.ServiceHealth{Healthy: true}},
					{Id: "etcd", State: "Running", Health: &machine.ServiceHealth{Healthy: true}},
					{Id: "apid", State: "Running", Health: &machine.ServiceHealth{Healthy: true}},
					{Id: "machined", State: "Running", Health: &machine.ServiceHealth{Healthy: true}},
				},
			}},
		},
		onApplyConfig: func(_ context.Context, req *machine.ApplyConfigurationRequest) (*machine.ApplyConfigurationResponse, error) {
			mcMu.Lock()
			applyCfgCalls++
			data := string(req.GetData())
			if strings.Contains(data, ":v1.33.1") {
				curK8sVer = "v1.33.1"
			}
			v := curK8sVer
			mcMu.Unlock()

			seedMachineConfig(v)
			var latestCfgVer string
			if strings.Contains(data, "kube-apiserver:") {
				if cur, err := cosiState.Get(ctx, apiCfg.Metadata()); err == nil {
					cp := cur.(*talosk8sres.APIServerConfig).DeepCopy().(*talosk8sres.APIServerConfig)
					cp.TypedSpec().Image = "registry.k8s.io/kube-apiserver:" + v
					_ = cosiState.Update(ctx, cp)
					latestCfgVer = cp.Metadata().Version().String()
				}
			}
			if strings.Contains(data, "kube-controller-manager:") {
				if cur, err := cosiState.Get(ctx, cmCfg.Metadata()); err == nil {
					cp := cur.(*talosk8sres.ControllerManagerConfig).DeepCopy().(*talosk8sres.ControllerManagerConfig)
					cp.TypedSpec().Image = "registry.k8s.io/kube-controller-manager:" + v
					_ = cosiState.Update(ctx, cp)
					latestCfgVer = cp.Metadata().Version().String()
				}
			}
			if strings.Contains(data, "kube-scheduler:") {
				if cur, err := cosiState.Get(ctx, schedCfg.Metadata()); err == nil {
					cp := cur.(*talosk8sres.SchedulerConfig).DeepCopy().(*talosk8sres.SchedulerConfig)
					cp.TypedSpec().Image = "registry.k8s.io/kube-scheduler:" + v
					_ = cosiState.Update(ctx, cp)
					latestCfgVer = cp.Metadata().Version().String()
				}
			}
			if strings.Contains(data, "kubelet:") {
				if cur, err := cosiState.Get(ctx, kubeletSpec.Metadata()); err == nil {
					cp := cur.(*talosk8sres.KubeletSpec).DeepCopy().(*talosk8sres.KubeletSpec)
					cp.TypedSpec().Image = "ghcr.io/siderolabs/kubelet:" + v
					_ = cosiState.Update(ctx, cp)
				}
				svcMD := cosires.NewMetadata(talosv1alpha1.NamespaceName, talosv1alpha1.ServiceType, "kubelet", cosires.VersionUndefined)
				_ = cosiState.Destroy(ctx, svcMD)
				restarted := talosv1alpha1.NewService("kubelet")
				restarted.TypedSpec().Running = true
				restarted.TypedSpec().Healthy = true
				_ = cosiState.Create(ctx, restarted)
			}
			if latestCfgVer == "" {
				latestCfgVer = "2"
			}
			updateNodeAndPods(v, latestCfgVer)
			return &machine.ApplyConfigurationResponse{
				Messages: []*machine.ApplyConfiguration{{Mode: req.GetMode()}},
			}, nil
		},
	}
	cosiSrv := cosipbserver.NewState(cosiState)
	cpAddr := startFakeTalosServerWithCOSI(t, pki, fakeSrv, cosiSrv)

	rawGrantCfg := makeRawJSON(t, map[string]any{
		"mode":         "controller",
		"operation":    "UpgradeK8s",
		"endpoints":    map[string]string{"cp-1": cpAddr},
		"maxMinorStep": 1,
	})
	ac := &v1alpha1.AccessCatalog{
		ObjectMeta: metav1.ObjectMeta{Name: v1alpha1.DefaultAccessCatalogName},
		Spec: v1alpha1.AccessCatalogSpec{
			Subjects: []v1alpha1.Subject{{
				Name:   "upgrader-sub",
				Source: "kubernetes",
				When:   []v1alpha1.ClaimCondition{{Claim: "username", Values: []string{"system:serviceaccount:agents:upgrader"}}},
				Grants: []string{"talos-upgrade-k8s"},
			}},
			Approvers: []v1alpha1.Approver{{
				Name:     "alice",
				Source:   "kubernetes",
				When:     []v1alpha1.ClaimCondition{{Claim: "username", Values: []string{"alice"}}},
				Grants:   []string{"*"},
				Subjects: []string{"*"},
			}},
			Grants: []v1alpha1.CatalogGrant{{
				Name:            "talos-upgrade-k8s",
				Provider:        talos.ProviderName,
				DefaultDuration: metav1.Duration{Duration: 30 * time.Minute},
				MaxDuration:     metav1.Duration{Duration: time.Hour},
				Target:          v1alpha1.TargetRequired,
				Config:          rawGrantCfg,
			}},
		},
	}
	if err := admin.Create(ctx, ac); err != nil {
		t.Fatal(err)
	}
	ap := &v1alpha1.AccessProvider{
		ObjectMeta: metav1.ObjectMeta{Name: talos.ProviderName},
		Spec: v1alpha1.AccessProviderSpec{
			ServiceAccount: v1alpha1.ServiceAccountReference{Namespace: "jita-system", Name: "jita-talos-provider"},
			Target:         v1alpha1.AccessProviderTarget{Modes: []v1alpha1.TargetMode{v1alpha1.TargetRequired, v1alpha1.TargetNone}},
		},
	}
	if err := admin.Create(ctx, ap); err != nil {
		t.Fatal(err)
	}
	ap.Status = v1alpha1.AccessProviderStatus{
		ObservedCatalogUID:        string(ac.UID),
		ObservedCatalogGeneration: ac.Generation,
		Grants: []v1alpha1.GrantValidationStatus{{
			Name:               "talos-upgrade-k8s",
			ObservedCatalogUID: string(ac.UID),
			Conditions: []metav1.Condition{{
				Type:               v1alpha1.ConditionAccepted,
				Status:             metav1.ConditionTrue,
				ObservedGeneration: ac.Generation,
				LastTransitionTime: metav1.Now(),
				Reason:             "Valid",
			}},
		}},
	}
	if err := admin.Status().Update(ctx, ap); err != nil {
		t.Fatal(err)
	}
	var acCur v1alpha1.AccessCatalog
	if err := admin.Get(ctx, types.NamespacedName{Name: v1alpha1.DefaultAccessCatalogName}, &acCur); err != nil {
		t.Fatal(err)
	}
	acCur.Status.Providers = map[string]v1alpha1.AccessProviderBinding{
		talos.ProviderName: {
			Username:    "system:serviceaccount:jita-system:jita-talos-provider",
			TargetModes: []v1alpha1.TargetMode{v1alpha1.TargetRequired, v1alpha1.TargetNone},
		},
	}
	if err := jitaCtrlClient.Status().Update(ctx, &acCur); err != nil {
		t.Fatal(err)
	}
	// Every AccessRequest write below is decided by jita-accessrequest against
	// this catalog: its grant for the requester, and status.providers for the
	// talos provider's status writes.
	if err := admissiontest.WaitForAccessCatalogParam(ctx, admin, acCur.ResourceVersion, 10*time.Second); err != nil {
		t.Fatal(err)
	}

	prov := talos.New(talos.Options{
		CredentialNamespaces: []string{"jita"},
		UpgradeNamespace:     "jita",
	})
	prov.Client = talosProvClient
	prov.APIReader = talosProvClient
	provARRec := &controller.AccessRequestReconciler{
		Client:    talosProvClient,
		APIReader: talosProvClient,
		Namespace: "jita",
		Providers: []provider.Provider{prov},
	}
	liveFactory := &LiveClientFactory{
		APIReader:               talosProvClient,
		CASecret:                types.NamespacedName{Namespace: "jita-system", Name: "jita-talos-ca"},
		KubeConfig:              talosProvRestCfg,
		ConvergencePollInterval: 25 * time.Millisecond,
	}
	var hookMu sync.Mutex
	var syncCfgWrapHook func(*rest.Config)
	wrappedFactory := &upgradeK8sInterceptFactory{
		inner: liveFactory,
		onUpgradeK8s: func(req *UpgradeK8sRequest) {
			hookMu.Lock()
			w := syncCfgWrapHook
			hookMu.Unlock()
			if w == nil || req.MintManifestSyncConfig == nil {
				return
			}
			origMint := req.MintManifestSyncConfig
			req.MintManifestSyncConfig = func(syncCtx context.Context) (*rest.Config, error) {
				cfg, err := origMint(syncCtx)
				if err != nil || cfg == nil {
					return cfg, err
				}
				w(cfg)
				return cfg, nil
			}
		},
	}
	checkNodes := true
	upgradeRec := &Reconciler{
		Client:           talosProvClient,
		APIReader:        talosProvClient,
		KubeConfig:       talosProvRestCfg,
		UpgradeNamespace: "jita",
		GrantVerifier:    provARRec,
		TalosProvider:    prov,
		ClientFactory:    wrappedFactory,
		CheckK8sNodes:    &checkNodes,
		PollInterval:     20 * time.Millisecond,
		NodeWaitTimeout:  10 * time.Second,
	}
	prov.OnRevokeUpgrade = upgradeRec.Cancel

	// UpgradeK8s status publishes only sentinels and codes, never the client
	// error's text. The hook keeps the raw client errors of the latest run, so
	// each scenario still checks which refusal fired.
	var clientErrMu sync.Mutex
	var clientErrs []string
	upgradeRec.sourceErrorHook = func(err error) {
		clientErrMu.Lock()
		clientErrs = append(clientErrs, err.Error())
		clientErrMu.Unlock()
	}
	clientErrText := func() string {
		clientErrMu.Lock()
		defer clientErrMu.Unlock()
		return strings.Join(clientErrs, "\n")
	}
	upgradeK8sFailedWith := func(res *v1alpha1.TalosUpgrade, want string) bool {
		t.Helper()
		if strings.Contains(res.Status.Message, want) {
			t.Fatalf("status message %q publishes UpgradeK8s client error text %q", res.Status.Message, want)
		}
		return res.Status.Phase == v1alpha1.TalosUpgradePhaseFailed && strings.Contains(clientErrText(), want)
	}

	assertNoBootstrapTokenSecret := func(stage string) {
		t.Helper()
		var sec corev1.Secret
		if err := admin.Get(ctx, types.NamespacedName{Namespace: "kube-system", Name: "bootstrap-token-abcdef"}, &sec); !apierrors.IsNotFound(err) {
			t.Fatalf("%s: bootstrap-token Secret must NEVER be written, got err=%v", stage, err)
		}
	}

	runApprovedUpgradeK8sCtx := func(runCtx context.Context, name, toVer string, dryRun bool, duration time.Duration) *v1alpha1.TalosUpgrade {
		t.Helper()
		clientErrMu.Lock()
		clientErrs = nil
		clientErrMu.Unlock()
		tu := &v1alpha1.TalosUpgrade{
			ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: "jita"},
			Spec: v1alpha1.TalosUpgradeSpec{
				Requester:    v1alpha1.ServiceAccountReference{Namespace: "agents", Name: "upgrader"},
				RequesterUID: string(agentSA.UID),
				Operation:    v1alpha1.TalosOperationUpgradeK8s,
				UpgradeK8s:   &v1alpha1.TalosUpgradeK8sSpec{ToVersion: toVer, DryRun: dryRun},
			},
		}
		if err := agentClient.Create(ctx, tu); err != nil {
			t.Fatalf("create TalosUpgrade %s: %v", name, err)
		}
		parsedCfg, err := talos.ParseConfig(ac.Spec.Grants[0])
		if err != nil {
			t.Fatal(err)
		}
		plan, err := talos.ComputeUpgradePlan(tu, parsedCfg)
		if err != nil {
			t.Fatal(err)
		}
		ar := &v1alpha1.AccessRequest{
			ObjectMeta: metav1.ObjectMeta{Name: "ar-" + name, Namespace: "jita"},
			Spec: v1alpha1.AccessRequestSpec{
				Grant:        "talos-upgrade-k8s",
				Target:       talos.FormatControllerTarget(tu.Name, tu.UID),
				Requester:    v1alpha1.ServiceAccountReference{Namespace: "agents", Name: "upgrader"},
				RequesterUID: string(agentSA.UID),
				Subject: v1alpha1.SubjectDetails{
					Entry:  "upgrader-sub",
					Claims: map[string]v1alpha1.ClaimRecord{"username": {Matched: "system:serviceaccount:agents:upgrader"}},
				},
				Duration: &metav1.Duration{Duration: duration},
				Reason:   "e2e manifest sync test " + name,
			},
		}
		if err := agentClient.Create(ctx, ar); err != nil {
			t.Fatalf("create AccessRequest %s: %v", name, err)
		}
		if _, err := provARRec.Reconcile(ctx, ctrl.Request{NamespacedName: client.ObjectKeyFromObject(ar)}); err != nil {
			t.Fatalf("reconcile AR Pending: %v", err)
		}
		if err := approverClient.Get(ctx, client.ObjectKeyFromObject(ar), ar); err != nil {
			t.Fatal(err)
		}
		ar.Status.Approvals = []v1alpha1.Approval{{
			By:         "kubernetes:alice",
			RecordedBy: "alice",
			Entry:      "alice",
			At:         metav1.Now(),
			Claims:     map[string]v1alpha1.ClaimRecord{"username": {Matched: "alice"}},
			PlanDigest: plan.Digest,
		}}
		if err := approverClient.Status().Update(ctx, ar); err != nil {
			t.Fatalf("approve AR: %v", err)
		}
		if _, err := provARRec.Reconcile(ctx, ctrl.Request{NamespacedName: client.ObjectKeyFromObject(ar)}); err != nil {
			t.Fatalf("reconcile AR Approved: %v", err)
		}
		if _, err := provARRec.Reconcile(ctx, ctrl.Request{NamespacedName: client.ObjectKeyFromObject(ar)}); err != nil {
			t.Fatalf("reconcile AR Granted: %v", err)
		}
		_, _ = upgradeRec.Reconcile(runCtx, ctrl.Request{NamespacedName: client.ObjectKeyFromObject(tu)})
		var out v1alpha1.TalosUpgrade
		if err := admin.Get(ctx, client.ObjectKeyFromObject(tu), &out); err != nil {
			t.Fatal(err)
		}
		return &out
	}
	runApprovedUpgradeK8s := func(name, toVer string, dryRun bool, duration time.Duration) *v1alpha1.TalosUpgrade {
		return runApprovedUpgradeK8sCtx(ctx, name, toVer, dryRun, duration)
	}

	capturedMaps := make([]map[string]any, 0, len(capturedObjs))
	for _, o := range capturedObjs {
		capturedMaps = append(capturedMaps, o.Object)
	}
	baseCapturedManifests := func() map[string][]map[string]any {
		return map[string][]map[string]any{
			"00-kubelet-bootstrapping-token": {{
				"apiVersion": "v1",
				"kind":       "Secret",
				"metadata":   map[string]any{"name": "bootstrap-token-abcdef", "namespace": "kube-system"},
				"type":       "bootstrap.kubernetes.io/token",
				"data":       map[string]any{"token-id": "YWJjZGVm", "token-secret": "MDEyMzQ1Njc4OWFiY2RlZg=="},
			}},
			"11-kube-config-in-cluster": {{
				"apiVersion": "v1",
				"kind":       "ConfigMap",
				"metadata":   map[string]any{"name": "kubeconfig-in-cluster", "namespace": "kube-system"},
				"data":       map[string]any{"kubeconfig": "should-never-be-written"},
			}},
			"11-captured-1109": capturedMaps,
		}
	}

	// === Scenario A1: Incompatible non-same-version render (v1.32.1 -> v1.33.1) fails BEFORE dispatch ===
	withKubeProxy := baseCapturedManifests()
	withKubeProxy["10-kube-proxy"] = []map[string]any{{
		"apiVersion": "apps/v1",
		"kind":       "DaemonSet",
		"metadata":   map[string]any{"name": "kube-proxy", "namespace": "kube-system"},
	}}
	seedCOSIBootstrapManifests(t, ctx, cosiState, withKubeProxy)
	resA1 := runApprovedUpgradeK8s("e2e-predispatch-unlisted", "v1.33.1", false, 30*time.Minute)
	// The refusal is published without the rendered manifest's names.
	if !strings.Contains(resA1.Status.Message, "operation not dispatched") || !upgradeK8sFailedWith(resA1, "kube-proxy") {
		t.Fatalf("Scenario A1: expected pre-dispatch Failed without manifest names, got %s (%s)", resA1.Status.Phase, resA1.Status.Message)
	}
	mcMu.Lock()
	if applyCfgCalls != 0 {
		t.Fatalf("Scenario A1: expected 0 ApplyConfiguration calls on pre-dispatch rejection, got %d", applyCfgCalls)
	}
	mcMu.Unlock()
	if len(resA1.Finalizers) != 0 {
		t.Fatalf("Scenario A1: expected dispatch fence cleared on pre-dispatch rejection, got finalizers=%v", resA1.Finalizers)
	}

	// === Scenario A2: Secret-shaped object under wrong manifest ID fails BEFORE dispatch ===
	withSneakySecret := baseCapturedManifests()
	withSneakySecret["99-sneaky-secret"] = []map[string]any{{
		"apiVersion": "v1",
		"kind":       "Secret",
		"metadata":   map[string]any{"name": "bootstrap-token-abcdef", "namespace": "kube-system"},
		"type":       "bootstrap.kubernetes.io/token",
	}}
	seedCOSIBootstrapManifests(t, ctx, cosiState, withSneakySecret)
	resA2 := runApprovedUpgradeK8s("e2e-predispatch-secret", "v1.33.1", false, 30*time.Minute)
	if resA2.Status.Phase != v1alpha1.TalosUpgradePhaseFailed || !upgradeK8sFailedWith(resA2, "forbidden Kubernetes resource") {
		t.Fatalf("Scenario A2: expected pre-dispatch Secret rejection, got %s (%s)", resA2.Status.Phase, resA2.Status.Message)
	}
	mcMu.Lock()
	if applyCfgCalls != 0 {
		t.Fatalf("Scenario A2: expected 0 ApplyConfiguration calls, got %d", applyCfgCalls)
	}
	mcMu.Unlock()

	// === Scenario A2b: kubeconfig-in-cluster under wrong COSI ID fails BEFORE dispatch ===
	withWrongKubeconfigID := baseCapturedManifests()
	delete(withWrongKubeconfigID, "11-kube-config-in-cluster")
	withWrongKubeconfigID["02-kubeconfig-in-cluster"] = []map[string]any{{
		"apiVersion": "v1",
		"kind":       "ConfigMap",
		"metadata":   map[string]any{"name": "kubeconfig-in-cluster", "namespace": "kube-system"},
		"data":       map[string]any{"kubeconfig": "wrong-id"},
	}}
	seedCOSIBootstrapManifests(t, ctx, cosiState, withWrongKubeconfigID)
	resA2b := runApprovedUpgradeK8s("e2e-predispatch-wrong-kc-id", "v1.33.1", false, 30*time.Minute)
	if resA2b.Status.Phase != v1alpha1.TalosUpgradePhaseFailed || !upgradeK8sFailedWith(resA2b, "kubeconfig-in-cluster") {
		t.Fatalf("Scenario A2b: expected wrong kubeconfig COSI ID rejected, got %s (%s)", resA2b.Status.Phase, resA2b.Status.Message)
	}
	mcMu.Lock()
	if applyCfgCalls != 0 {
		t.Fatalf("Scenario A2b: expected 0 ApplyConfiguration calls, got %d", applyCfgCalls)
	}
	mcMu.Unlock()

	// === Scenario A3: Non-same-version run with < 15m grant lifetime fails BEFORE dispatch ===
	seedCOSIBootstrapManifests(t, ctx, cosiState, baseCapturedManifests())
	resA3 := runApprovedUpgradeK8s("e2e-predispatch-shortgrant", "v1.33.1", false, 12*time.Minute)
	if resA3.Status.Phase != v1alpha1.TalosUpgradePhaseFailed || !strings.Contains(resA3.Status.Message, "15m0s minimum") {
		t.Fatalf("Scenario A3: expected pre-dispatch 15m refusal, got %s (%s)", resA3.Status.Phase, resA3.Status.Message)
	}
	mcMu.Lock()
	if applyCfgCalls != 0 {
		t.Fatalf("Scenario A3: expected 0 ApplyConfiguration calls, got %d", applyCfgCalls)
	}
	mcMu.Unlock()

	// === Scenario A4: Missing ValidatingAdmissionPolicyBinding fails BEFORE dispatch ===
	var savedBinding admissionv1.ValidatingAdmissionPolicyBinding
	if err := admin.Get(ctx, types.NamespacedName{Name: ManifestSyncPolicyName}, &savedBinding); err != nil {
		t.Fatal(err)
	}
	if err := admin.Delete(ctx, &savedBinding); err != nil {
		t.Fatal(err)
	}
	resA4 := runApprovedUpgradeK8s("e2e-predispatch-novap", "v1.33.1", false, 30*time.Minute)
	if resA4.Status.Phase != v1alpha1.TalosUpgradePhaseFailed || !strings.Contains(resA4.Status.Message, "ValidatingAdmissionPolicyBinding") || !strings.Contains(resA4.Status.Message, ": kubernetes NotFound (404)") {
		t.Fatalf("Scenario A4: expected pre-dispatch missing VAP binding failure, got %s (%s)", resA4.Status.Phase, resA4.Status.Message)
	}
	mcMu.Lock()
	if applyCfgCalls != 0 {
		t.Fatalf("Scenario A4: expected 0 ApplyConfiguration calls, got %d", applyCfgCalls)
	}
	mcMu.Unlock()
	if err := admin.Create(ctx, &admissionv1.ValidatingAdmissionPolicyBinding{
		ObjectMeta: metav1.ObjectMeta{Name: ManifestSyncPolicyName},
		Spec:       savedBinding.Spec,
	}); err != nil {
		t.Fatal(err)
	}

	// === Scenario A5: Differing foreign-owned Corefile fails BEFORE the first Talos write on a version-changing run ===
	var cmPreDispatch corev1.ConfigMap
	if err := admin.Get(ctx, types.NamespacedName{Namespace: "kube-system", Name: "coredns"}, &cmPreDispatch); err != nil {
		t.Fatal(err)
	}
	savedSeedCorefile := cmPreDispatch.Data["Corefile"]
	cmPreDispatch.Data["Corefile"] = ".:53 {\n    # predispatch-kubectl-edit-diff\n    errors\n}\n"
	if err := admin.Update(ctx, &cmPreDispatch, client.FieldOwner("kubectl-edit")); err != nil {
		t.Fatal(err)
	}
	seedCOSIBootstrapManifests(t, ctx, cosiState, baseCapturedManifests())
	resA5 := runApprovedUpgradeK8s("e2e-predispatch-foreign-diff", "v1.33.1", false, 30*time.Minute)
	if resA5.Status.Phase != v1alpha1.TalosUpgradePhaseFailed || !upgradeK8sFailedWith(resA5, "kubectl-edit") {
		t.Fatalf("Scenario A5: expected pre-dispatch foreign-owner refusal naming kubectl-edit, got %s (%s)", resA5.Status.Phase, resA5.Status.Message)
	}
	if talos.HasActiveFence(resA5) {
		t.Fatalf("Scenario A5: pre-dispatch refusal must NOT hold an active dispatch fence")
	}
	mcMu.Lock()
	if applyCfgCalls != 0 {
		t.Fatalf("Scenario A5: expected 0 ApplyConfiguration calls before dispatch on differing foreign owner, got %d", applyCfgCalls)
	}
	mcMu.Unlock()
	// Restore ConfigMap/coredns to talos ownership for Scenario B.
	if err := admin.Delete(ctx, &cmPreDispatch); err != nil {
		t.Fatal(err)
	}
	if err := admin.Create(ctx, &corev1.ConfigMap{
		ObjectMeta: metav1.ObjectMeta{Name: "coredns", Namespace: "kube-system"},
		Data:       map[string]string{"Corefile": savedSeedCorefile},
	}, client.FieldOwner(constants.KubernetesFieldManagerName)); err != nil {
		t.Fatal(err)
	}
	tokenReqMu.Lock()
	if tokenReqCount != 0 {
		t.Fatalf("Scenarios A1-A5: expected 0 TokenRequests on pre-dispatch rejections, got %d", tokenReqCount)
	}
	tokenReqMu.Unlock()

	// === Scenario B: Legacy sync (v1.32.1 -> v1.33.1) using ALL 9 real captured Talos 1.10.9 fixtures ===
	seedCOSIBootstrapManifests(t, ctx, cosiState, baseCapturedManifests())
	resB := runApprovedUpgradeK8s("e2e-legacy", "v1.33.1", false, 30*time.Minute)
	if resB.Status.Phase != v1alpha1.TalosUpgradePhaseSucceeded {
		t.Fatalf("Scenario B (legacy): expected Succeeded, got %s (%s)", resB.Status.Phase, resB.Status.Message)
	}
	assertNoBootstrapTokenSecret("after Scenario B")
	var kcCM corev1.ConfigMap
	if err := admin.Get(ctx, types.NamespacedName{Namespace: "kube-system", Name: "kubeconfig-in-cluster"}, &kcCM); err != nil {
		t.Fatal(err)
	}
	if kcCM.Data["kubeconfig"] != "sentinel-untouched" {
		t.Fatalf("Scenario B: kubeconfig-in-cluster must be skipped and untouched, got %q", kcCM.Data["kubeconfig"])
	}
	tokenReqMu.Lock()
	if tokenReqCount != 1 || len(tokenReqExpirations) != 1 || tokenReqExpirations[0] != 600 {
		t.Fatalf("Scenario B: expected 1 TokenRequest with 600s exp, got count=%d exps=%v", tokenReqCount, tokenReqExpirations)
	}
	tokenReqMu.Unlock()
	var dep appsv1.Deployment
	if err := admin.Get(ctx, types.NamespacedName{Namespace: "kube-system", Name: "coredns"}, &dep); err != nil {
		t.Fatal(err)
	}
	if got := dep.Spec.Template.Spec.Containers[0].Image; got != "registry.k8s.io/coredns/coredns:v1.12.1" {
		t.Fatalf("Scenario B: expected CoreDNS updated to v1.12.1, got %q", got)
	}
	var svc corev1.Service
	if err := admin.Get(ctx, types.NamespacedName{Namespace: "kube-system", Name: "kube-dns"}, &svc); err != nil {
		t.Fatal(err)
	}
	if svc.Spec.ClusterIP != "10.96.0.10" {
		t.Fatalf("Scenario B: expected kube-dns ClusterIP preserved at 10.96.0.10, got %q", svc.Spec.ClusterIP)
	}
	var invCM corev1.ConfigMap
	if err := admin.Get(ctx, types.NamespacedName{Namespace: "kube-system", Name: constants.KubernetesBootstrapManifestsInventoryName}, &invCM); !apierrors.IsNotFound(err) {
		t.Fatalf("Scenario B (legacy): expected NO SSA inventory ConfigMap, got err=%v", err)
	}

	// === Scenario B2: Status-only Deployment resourceVersion bump between Corefile and Deployment writes succeeds ===
	var origLegacyCM corev1.ConfigMap
	if err := admin.Get(ctx, types.NamespacedName{Namespace: "kube-system", Name: "coredns"}, &origLegacyCM); err != nil {
		t.Fatal(err)
	}
	origCorefile := origLegacyCM.Data["Corefile"]
	statusBumpRender := realTalosCoreDNSManifestObjects("registry.k8s.io/coredns/coredns:v1.12.2", false)
	for _, obj := range statusBumpRender["11-coredns"] {
		if obj["kind"] == "ConfigMap" {
			obj["data"] = map[string]any{"Corefile": origCorefile + "# status-bump-sync\n"}
		}
	}
	seedCOSIBootstrapManifests(t, ctx, cosiState, statusBumpRender)
	var statusBumped atomic.Bool
	hookMu.Lock()
	syncCfgWrapHook = func(syncCfg *rest.Config) {
		syncCfg.Wrap(func(rt http.RoundTripper) http.RoundTripper {
			return roundTripperFunc(func(r *http.Request) (*http.Response, error) {
				resp, err := rt.RoundTrip(r)
				if err == nil && resp != nil && resp.StatusCode >= 200 && resp.StatusCode < 300 &&
					(r.Method == http.MethodPut || r.Method == http.MethodPatch) &&
					r.URL.Path == "/api/v1/namespaces/kube-system/configmaps/coredns" &&
					r.URL.Query().Get("dryRun") != metav1.DryRunAll &&
					statusBumped.CompareAndSwap(false, true) {
					var liveDep appsv1.Deployment
					if getErr := admin.Get(ctx, types.NamespacedName{Namespace: "kube-system", Name: "coredns"}, &liveDep); getErr == nil {
						rvBefore := liveDep.ResourceVersion
						liveDep.Status.Conditions = []appsv1.DeploymentCondition{{
							Type:    appsv1.DeploymentAvailable,
							Status:  corev1.ConditionTrue,
							Reason:  "MinimumReplicasAvailable",
							Message: "status bumped between Corefile and Deployment writes",
						}}
						if updErr := admin.Status().Update(ctx, &liveDep); updErr != nil || liveDep.ResourceVersion == rvBefore {
							statusBumped.Store(false)
						}
					}
				}
				return resp, err
			})
		})
	}
	hookMu.Unlock()
	resB2 := runApprovedUpgradeK8s("e2e-legacy-status-bump", "v1.33.1", false, 30*time.Minute)
	hookMu.Lock()
	syncCfgWrapHook = nil
	hookMu.Unlock()
	if resB2.Status.Phase != v1alpha1.TalosUpgradePhaseSucceeded {
		t.Fatalf("Scenario B2 (legacy status-only RV bump): expected Succeeded, got %s (%s)", resB2.Status.Phase, resB2.Status.Message)
	}
	if !statusBumped.Load() {
		t.Fatal("Scenario B2: expected Deployment /status RV bump to run between Corefile and Deployment writes")
	}
	if err := admin.Get(ctx, types.NamespacedName{Namespace: "kube-system", Name: "coredns"}, &dep); err != nil {
		t.Fatal(err)
	}
	if got := dep.Spec.Template.Spec.Containers[0].Image; got != "registry.k8s.io/coredns/coredns:v1.12.2" {
		t.Fatalf("Scenario B2: expected CoreDNS Deployment updated to v1.12.2 after status bump, got %q", got)
	}
	// Restore baseCapturedManifests Corefile under talos for Scenarios C0/C/C2.
	seedCOSIBootstrapManifests(t, ctx, cosiState, baseCapturedManifests())
	if err := admin.Delete(ctx, &origLegacyCM); err != nil {
		t.Fatal(err)
	}
	if err := admin.Create(ctx, &corev1.ConfigMap{
		ObjectMeta: metav1.ObjectMeta{Name: "coredns", Namespace: "kube-system"},
		Data:       map[string]string{"Corefile": origCorefile},
	}, client.FieldOwner(constants.KubernetesFieldManagerName)); err != nil {
		t.Fatal(err)
	}

	// === Scenario C0: Foreign field manager owning byte-identical Corefile proceeds cleanly ===
	// Simulate kubectl-edit owning data.Corefile with a value identical to
	// Talos's render (delete + recreate under kubectl-edit so managedFields
	// records kubectl-edit on data.Corefile).
	if err := admin.Delete(ctx, &corev1.ConfigMap{ObjectMeta: metav1.ObjectMeta{Name: "coredns", Namespace: "kube-system"}}); err != nil {
		t.Fatal(err)
	}
	if err := admin.Create(ctx, &corev1.ConfigMap{
		ObjectMeta: metav1.ObjectMeta{Name: "coredns", Namespace: "kube-system"},
		Data:       map[string]string{"Corefile": origCorefile},
	}, client.FieldOwner("kubectl-edit")); err != nil {
		t.Fatal(err)
	}
	resC0 := runApprovedUpgradeK8s("e2e-foreign-owner-identical", "v1.33.1", false, 30*time.Minute)
	if resC0.Status.Phase != v1alpha1.TalosUpgradePhaseSucceeded {
		t.Fatalf("Scenario C0 (foreign owner with identical value): expected Succeeded, got %s (%s)", resC0.Status.Phase, resC0.Status.Message)
	}

	// === Scenario C: Foreign field manager with differing Corefile refuses takeover before any live write ===
	var cmForeign corev1.ConfigMap
	if err := admin.Get(ctx, types.NamespacedName{Namespace: "kube-system", Name: "coredns"}, &cmForeign); err != nil {
		t.Fatal(err)
	}
	cmForeign.Data["Corefile"] = ".:53 {\n    # custom-kubectl-edit\n    errors\n}\n"
	if err := admin.Update(ctx, &cmForeign, client.FieldOwner("kubectl-edit")); err != nil {
		t.Fatal(err)
	}
	resC := runApprovedUpgradeK8s("e2e-foreign-owner", "v1.33.1", false, 30*time.Minute)
	if resC.Status.Phase != v1alpha1.TalosUpgradePhaseFailed || !upgradeK8sFailedWith(resC, "kubectl-edit") {
		t.Fatalf("Scenario C: expected foreign-manager refusal naming kubectl-edit, got %s (%s)", resC.Status.Phase, resC.Status.Message)
	}
	var cmAfterC corev1.ConfigMap
	if err := admin.Get(ctx, types.NamespacedName{Namespace: "kube-system", Name: "coredns"}, &cmAfterC); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(cmAfterC.Data["Corefile"], "custom-kubectl-edit") {
		t.Fatalf("Scenario C: foreign-managed Corefile must remain untouched, got %q", cmAfterC.Data["Corefile"])
	}
	// === Scenario C2: Legacy replacement refuses dropping an omitted foreign-owned key ===
	// Restore Corefile under talos, then add an extra key "custom.zone" owned by kubectl-edit.
	if err := admin.Delete(ctx, &cmAfterC); err != nil {
		t.Fatal(err)
	}
	if err := admin.Create(ctx, &corev1.ConfigMap{
		ObjectMeta: metav1.ObjectMeta{Name: "coredns", Namespace: "kube-system"},
		Data:       map[string]string{"Corefile": origCorefile},
	}, client.FieldOwner(constants.KubernetesFieldManagerName)); err != nil {
		t.Fatal(err)
	}
	if err := admin.Get(ctx, types.NamespacedName{Namespace: "kube-system", Name: "coredns"}, &cmForeign); err != nil {
		t.Fatal(err)
	}
	cmForeign.Data["custom.zone"] = "example.internal.\n"
	if err := admin.Update(ctx, &cmForeign, client.FieldOwner("kubectl-edit")); err != nil {
		t.Fatal(err)
	}
	resC2 := runApprovedUpgradeK8s("e2e-legacy-omitted-foreign-key", "v1.33.1", false, 30*time.Minute)
	if resC2.Status.Phase != v1alpha1.TalosUpgradePhaseFailed || !upgradeK8sFailedWith(resC2, "custom.zone") || !upgradeK8sFailedWith(resC2, "kubectl-edit") {
		t.Fatalf("Scenario C2: expected legacy refusal protecting omitted foreign key custom.zone, got %s (%s)", resC2.Status.Phase, resC2.Status.Message)
	}
	if err := admin.Get(ctx, types.NamespacedName{Namespace: "kube-system", Name: "coredns"}, &cmAfterC); err != nil {
		t.Fatal(err)
	}
	if cmAfterC.Data["custom.zone"] == "" {
		t.Fatal("Scenario C2: omitted foreign-owned key custom.zone must remain untouched")
	}
	// Restore ConfigMap/coredns cleanly to talos ownership for remaining scenarios.
	if err := admin.Delete(ctx, &cmAfterC); err != nil {
		t.Fatal(err)
	}
	if err := admin.Create(ctx, &corev1.ConfigMap{
		ObjectMeta: metav1.ObjectMeta{Name: "coredns", Namespace: "kube-system"},
		Data:       map[string]string{"Corefile": origCorefile},
	}, client.FieldOwner(constants.KubernetesFieldManagerName)); err != nil {
		t.Fatal(err)
	}

	// === Scenario D: Missing objects on Talos v1.14.8 fail closed BEFORE first write ===
	fakeSrv.mu.Lock()
	fakeSrv.version = "v1.14.8"
	fakeSrv.mu.Unlock()
	seedCOSIBootstrapManifests(t, ctx, cosiState, realTalosCoreDNSManifestObjects("registry.k8s.io/coredns/coredns:v1.12.2", true))
	resD := runApprovedUpgradeK8s("e2e-missing-objects", "v1.33.1", false, 30*time.Minute)
	if resD.Status.Phase != v1alpha1.TalosUpgradePhaseFailed || !upgradeK8sFailedWith(resD, "does not exist") {
		t.Fatalf("Scenario D (missing SSA inventory): expected refusal, got %s (%s)", resD.Status.Phase, resD.Status.Message)
	}
	// === Scenario D3: Immutable SSA inventory ConfigMap fails closed BEFORE any live write ===
	immutableTrue := true
	immInv := &corev1.ConfigMap{
		ObjectMeta: metav1.ObjectMeta{
			Name:      constants.KubernetesBootstrapManifestsInventoryName,
			Namespace: constants.KubernetesInventoryNamespace,
		},
		Immutable: &immutableTrue,
	}
	if err := admin.Create(ctx, immInv, client.FieldOwner(constants.KubernetesFieldManagerName)); err != nil {
		t.Fatal(err)
	}
	resD3 := runApprovedUpgradeK8s("e2e-immutable-inventory", "v1.33.1", false, 30*time.Minute)
	if resD3.Status.Phase != v1alpha1.TalosUpgradePhaseFailed || !upgradeK8sFailedWith(resD3, "immutable") {
		t.Fatalf("Scenario D3 (immutable inventory): expected refusal naming immutable, got %s (%s)", resD3.Status.Phase, resD3.Status.Message)
	}
	if err := admin.Delete(ctx, immInv); err != nil {
		t.Fatal(err)
	}

	// Create mutable inventory only; missing system:talos-nodes should still fail closed.
	if err := admin.Create(ctx, &corev1.ConfigMap{
		ObjectMeta: metav1.ObjectMeta{
			Name:      "keep-me-no-prune",
			Namespace: "kube-system",
			Annotations: map[string]string{
				ssa.InventoryAnnotationKey: constants.KubernetesBootstrapManifestsInventoryName,
			},
		},
		Data: map[string]string{"keep": "true"},
	}, client.FieldOwner(constants.KubernetesFieldManagerName)); err != nil {
		t.Fatal(err)
	}
	if err := admin.Create(ctx, &corev1.ConfigMap{
		ObjectMeta: metav1.ObjectMeta{
			Name:      constants.KubernetesBootstrapManifestsInventoryName,
			Namespace: constants.KubernetesInventoryNamespace,
		},
		Data: map[string]string{
			"kube-system_keep-me-no-prune__ConfigMap": "",
		},
	}, client.FieldOwner(constants.KubernetesFieldManagerName)); err != nil {
		t.Fatal(err)
	}
	resD2 := runApprovedUpgradeK8s("e2e-missing-talos-nodes", "v1.33.1", false, 30*time.Minute)
	if resD2.Status.Phase != v1alpha1.TalosUpgradePhaseFailed || !upgradeK8sFailedWith(resD2, "system:talos-nodes") {
		t.Fatalf("Scenario D2 (missing system:talos-nodes): expected refusal naming system:talos-nodes, got %s (%s)", resD2.Status.Phase, resD2.Status.Message)
	}

	// === Scenario E: Same-version SSA sync (Talos v1.14.8, pre-provisioned system:talos-nodes, identical foreign owner, REAL NoPrune) ===
	// Seed ConfigMap/coredns under kubectl-edit with a Corefile byte-identical
	// to the SSA render so Scenario E also verifies SSA takes ownership cleanly
	// when a foreign manager's value already equals the render.
	if err := admin.Delete(ctx, &corev1.ConfigMap{ObjectMeta: metav1.ObjectMeta{Name: "coredns", Namespace: "kube-system"}}); err != nil {
		t.Fatal(err)
	}
	if err := admin.Create(ctx, &corev1.ConfigMap{
		ObjectMeta: metav1.ObjectMeta{Name: "coredns", Namespace: "kube-system"},
		Data:       map[string]string{"Corefile": ".:53 {\n    errors\n    health\n}\n"},
	}, client.FieldOwner("kubectl-edit")); err != nil {
		t.Fatal(err)
	}
	for _, obj := range []client.Object{
		&rbacv1.ClusterRole{
			ObjectMeta: metav1.ObjectMeta{
				Name:   "system:talos-nodes",
				Labels: map[string]string{"kubernetes.io/bootstrapping": "rbac-defaults"},
			},
			Rules: []rbacv1.PolicyRule{{APIGroups: []string{"discovery.k8s.io"}, Resources: []string{"endpointslices"}, Verbs: []string{"get", "list", "watch"}}},
		},
		&rbacv1.ClusterRoleBinding{
			ObjectMeta: metav1.ObjectMeta{Name: "system:talos-nodes"},
			RoleRef:    rbacv1.RoleRef{APIGroup: rbacv1.GroupName, Kind: "ClusterRole", Name: "system:talos-nodes"},
			Subjects:   []rbacv1.Subject{{APIGroup: rbacv1.GroupName, Kind: rbacv1.GroupKind, Name: "system:nodes"}},
		},
	} {
		if err := admin.Create(ctx, obj, client.FieldOwner(constants.KubernetesFieldManagerName)); err != nil {
			t.Fatal(err)
		}
	}
	mcMu.Lock()
	applyBeforeE := applyCfgCalls
	mcMu.Unlock()
	resE := runApprovedUpgradeK8s("e2e-ssa-samever", "v1.33.1", false, 30*time.Minute)
	if resE.Status.Phase != v1alpha1.TalosUpgradePhaseSucceeded {
		t.Fatalf("Scenario E (SSA same-version): expected Succeeded, got %s (%s)", resE.Status.Phase, resE.Status.Message)
	}
	mcMu.Lock()
	if applyCfgCalls != applyBeforeE {
		t.Fatalf("Scenario E (same-version): expected 0 Talos ApplyConfiguration calls, got %d", applyCfgCalls-applyBeforeE)
	}
	mcMu.Unlock()
	assertNoBootstrapTokenSecret("after Scenario E")
	var cmAfterE corev1.ConfigMap
	if err := admin.Get(ctx, types.NamespacedName{Namespace: "kube-system", Name: "coredns"}, &cmAfterE); err != nil {
		t.Fatal(err)
	}
	talosOwnsAfterE := false
	for _, mf := range cmAfterE.ManagedFields {
		if mf.Manager == constants.KubernetesFieldManagerName && mf.Operation == metav1.ManagedFieldsOperationApply {
			talosOwnsAfterE = true
		}
	}
	if !talosOwnsAfterE {
		t.Fatalf("Scenario E (SSA): expected talos to take SSA ownership of identical Corefile, got managedFields=%+v", cmAfterE.ManagedFields)
	}
	if err := admin.Get(ctx, types.NamespacedName{Namespace: "kube-system", Name: "coredns"}, &dep); err != nil {
		t.Fatal(err)
	}
	if got := dep.Spec.Template.Spec.Containers[0].Image; got != "registry.k8s.io/coredns/coredns:v1.12.2" {
		t.Fatalf("Scenario E (SSA): expected CoreDNS image updated to v1.12.2, got %q", got)
	}
	var keepCM corev1.ConfigMap
	if err := admin.Get(ctx, types.NamespacedName{Namespace: "kube-system", Name: "keep-me-no-prune"}, &keepCM); err != nil {
		t.Fatalf("Scenario E (NoPrune): expected keep-me-no-prune preserved: %v", err)
	}

	// === Scenario E2 (SSA): Changed render is refused while foreign manager still co-owns Corefile ===
	// Scenario E succeeded with kubectl-edit owning an identical Corefile, so
	// talos (Apply) and kubectl-edit (Update) now co-own data.Corefile. A
	// subsequent SSA run with a different Corefile must fail closed instead of
	// overwriting the co-owned field.
	changedCoOwnedRender := realTalosCoreDNSManifestObjects("registry.k8s.io/coredns/coredns:v1.12.2", true)
	for _, obj := range changedCoOwnedRender["11-coredns"] {
		if obj["kind"] == "ConfigMap" {
			obj["data"] = map[string]any{"Corefile": ".:53 {\n    errors\n    health\n    ready\n}\n"}
		}
	}
	seedCOSIBootstrapManifests(t, ctx, cosiState, changedCoOwnedRender)
	resE2 := runApprovedUpgradeK8s("e2e-ssa-coowned-diff", "v1.33.1", false, 30*time.Minute)
	if resE2.Status.Phase != v1alpha1.TalosUpgradePhaseFailed || !upgradeK8sFailedWith(resE2, "kubectl-edit") || !upgradeK8sFailedWith(resE2, "data.Corefile") {
		t.Fatalf("Scenario E2 (SSA co-owned differing Corefile): expected refusal naming kubectl-edit and data.Corefile, got %s (%s)", resE2.Status.Phase, resE2.Status.Message)
	}
	if err := admin.Get(ctx, types.NamespacedName{Namespace: "kube-system", Name: "coredns"}, &cmAfterE); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(cmAfterE.Data["Corefile"], "ready") {
		t.Fatalf("Scenario E2: co-owned Corefile must remain untouched, got %q", cmAfterE.Data["Corefile"])
	}
	// Restore ConfigMap/coredns cleanly to talos-only ownership and reset render.
	if err := admin.Delete(ctx, &cmAfterE); err != nil {
		t.Fatal(err)
	}
	if err := admin.Create(ctx, &corev1.ConfigMap{
		ObjectMeta: metav1.ObjectMeta{Name: "coredns", Namespace: "kube-system"},
		Data:       map[string]string{"Corefile": ".:53 {\n    errors\n    health\n}\n"},
	}, client.FieldOwner(constants.KubernetesFieldManagerName)); err != nil {
		t.Fatal(err)
	}
	seedCOSIBootstrapManifests(t, ctx, cosiState, realTalosCoreDNSManifestObjects("registry.k8s.io/coredns/coredns:v1.12.2", true))

	// === Scenario E3 (SSA): Extra foreign-owned key on atomic CoreDNS Deployment nodeSelector is refused ===
	updateCoreDNSNodeSelector := func(sel map[string]string, owner string) {
		t.Helper()
		for range 10 {
			if err := admin.Get(ctx, types.NamespacedName{Namespace: "kube-system", Name: "coredns"}, &dep); err != nil {
				t.Fatal(err)
			}
			dep.Spec.Template.Spec.NodeSelector = sel
			err := admin.Update(ctx, &dep, client.FieldOwner(owner))
			if err == nil {
				return
			}
			if !apierrors.IsConflict(err) {
				t.Fatal(err)
			}
			time.Sleep(15 * time.Millisecond)
		}
		t.Fatal("timed out retrying Deployment/coredns nodeSelector update on conflict")
	}
	updateCoreDNSNodeSelector(map[string]string{
		"kubernetes.io/os": "linux",
		"node-pool":        "dns",
	}, "kubectl-edit")
	resE3 := runApprovedUpgradeK8s("e2e-ssa-nodeselector-extra", "v1.33.1", false, 30*time.Minute)
	if resE3.Status.Phase != v1alpha1.TalosUpgradePhaseFailed || !upgradeK8sFailedWith(resE3, "kubectl-edit") || !upgradeK8sFailedWith(resE3, "nodeSelector") {
		t.Fatalf("Scenario E3 (SSA foreign nodeSelector extra key): expected refusal naming kubectl-edit and nodeSelector, got %s (%s)", resE3.Status.Phase, resE3.Status.Message)
	}
	if err := admin.Get(ctx, types.NamespacedName{Namespace: "kube-system", Name: "coredns"}, &dep); err != nil {
		t.Fatal(err)
	}
	if dep.Spec.Template.Spec.NodeSelector["node-pool"] != "dns" {
		t.Fatalf("Scenario E3: foreign-owned node-pool selector must remain untouched, got %v", dep.Spec.Template.Spec.NodeSelector)
	}
	// Restore Deployment/coredns nodeSelector cleanly under talos ownership for Scenarios F/G1-G4.
	updateCoreDNSNodeSelector(map[string]string{"kubernetes.io/os": "linux"}, constants.KubernetesFieldManagerName)

	// === Scenario F: Unchanged-but-unready CoreDNS fails with explicit readiness error ===
	// Re-run the exact same SSA render (no-op diff) while CoreDNS is NOT Available.
	pauseCoreDNSMirror.Store(true)
	for attempt := range 10 {
		if err := admin.Get(ctx, types.NamespacedName{Namespace: "kube-system", Name: "coredns"}, &dep); err != nil {
			t.Fatal(err)
		}
		dep.Status = appsv1.DeploymentStatus{
			ObservedGeneration:  dep.Generation,
			Replicas:            2,
			UpdatedReplicas:     2,
			ReadyReplicas:       0,
			AvailableReplicas:   0,
			UnavailableReplicas: 2,
			Conditions: []appsv1.DeploymentCondition{
				{Type: appsv1.DeploymentAvailable, Status: corev1.ConditionFalse, Reason: "MinimumReplicasUnavailable"},
			},
		}
		err := admin.Status().Update(ctx, &dep)
		if err == nil {
			break
		}
		if !apierrors.IsConflict(err) || attempt == 9 {
			t.Fatal(err)
		}
		time.Sleep(15 * time.Millisecond)
	}
	liveFactory.ManifestSyncReadinessTimeout = 350 * time.Millisecond
	resF := runApprovedUpgradeK8s("e2e-unchanged-unready", "v1.33.1", false, 30*time.Minute)
	liveFactory.ManifestSyncReadinessTimeout = 0
	pauseCoreDNSMirror.Store(false)
	if resF.Status.Phase != v1alpha1.TalosUpgradePhaseFailed || !upgradeK8sFailedWith(resF, "deployment kube-system/coredns did not become Available") {
		t.Fatalf("Scenario F (unchanged-but-unready CoreDNS): expected Failed with readiness message, got %s (%q)", resF.Status.Phase, resF.Status.Message)
	}
	if err := talosProvClient.Get(ctx, client.ObjectKeyFromObject(resF), resF); err == nil {
		resF.Finalizers = nil
		if err := talosProvClient.Update(ctx, resF); err != nil {
			t.Fatalf("clear Scenario F finalizer: %v", err)
		}
		if err := admin.Delete(ctx, resF); err != nil && !apierrors.IsNotFound(err) {
			t.Fatalf("delete Scenario F TalosUpgrade: %v", err)
		}
	}
	// Wait briefly for mirror goroutine to restore CoreDNS Available=True.
	readyDeadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(readyDeadline) {
		if admin.Get(ctx, types.NamespacedName{Namespace: "kube-system", Name: "coredns"}, &dep) == nil && dep.Status.AvailableReplicas == 2 && dep.Status.UnavailableReplicas == 0 {
			break
		}
		time.Sleep(30 * time.Millisecond)
	}

	// === Scenario G1 (reconciler-level): RV precondition rejects concurrent foreign edit between preflight and live SSA PATCH ===
	nextRender := realTalosCoreDNSManifestObjects("registry.k8s.io/coredns/coredns:v1.12.3", true)
	for _, obj := range nextRender["11-coredns"] {
		if obj["kind"] == "ConfigMap" {
			obj["data"] = map[string]any{"Corefile": ".:53 {\n    errors\n    health\n    ready\n}\n"}
		}
	}
	seedCOSIBootstrapManifests(t, ctx, cosiState, nextRender)
	var racedOnce atomic.Bool
	hookMu.Lock()
	syncCfgWrapHook = func(syncCfg *rest.Config) {
		syncCfg.Wrap(func(rt http.RoundTripper) http.RoundTripper {
			return roundTripperFunc(func(r *http.Request) (*http.Response, error) {
				if r.Method == http.MethodPatch &&
					r.URL.Path == "/api/v1/namespaces/kube-system/configmaps/coredns" &&
					r.URL.Query().Get("dryRun") != metav1.DryRunAll &&
					racedOnce.CompareAndSwap(false, true) {
					var liveCM corev1.ConfigMap
					if getErr := admin.Get(ctx, types.NamespacedName{Namespace: "kube-system", Name: "coredns"}, &liveCM); getErr == nil {
						liveCM.Data["Corefile"] = ".:53 {\n    # concurrent-gitops-edit\n}\n"
						_ = admin.Update(ctx, &liveCM, client.FieldOwner("flux-kustomize-controller"))
					}
				}
				return rt.RoundTrip(r)
			})
		})
	}
	hookMu.Unlock()
	resG1 := runApprovedUpgradeK8s("e2e-rv-race", "v1.33.1", false, 30*time.Minute)
	hookMu.Lock()
	syncCfgWrapHook = nil
	hookMu.Unlock()
	if resG1.Status.Phase != v1alpha1.TalosUpgradePhaseFailed || !strings.Contains(resG1.Status.Message, "kubernetes Conflict (409)") || !strings.Contains(strings.ToLower(clientErrText()), "modified") {
		t.Fatalf("Scenario G1 (RV precondition race): expected 409 Conflict failure, got %s (%q)", resG1.Status.Phase, resG1.Status.Message)
	}
	var cmAfterG1 corev1.ConfigMap
	if err := admin.Get(ctx, types.NamespacedName{Namespace: "kube-system", Name: "coredns"}, &cmAfterG1); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(cmAfterG1.Data["Corefile"], "concurrent-gitops-edit") {
		t.Fatalf("Scenario G1: concurrent foreign edit must be preserved on 409 Conflict, got %q", cmAfterG1.Data["Corefile"])
	}
	if err := talosProvClient.Get(ctx, client.ObjectKeyFromObject(resG1), resG1); err == nil {
		resG1.Finalizers = nil
		if err := talosProvClient.Update(ctx, resG1); err != nil {
			t.Fatalf("clear Scenario G1 finalizer: %v", err)
		}
		if err := admin.Delete(ctx, resG1); err != nil && !apierrors.IsNotFound(err) {
			t.Fatalf("delete Scenario G1 TalosUpgrade: %v", err)
		}
	}
	// Restore ConfigMap/coredns to talos ownership for Scenarios G2/G3/G4.
	if err := admin.Delete(ctx, &cmAfterG1); err != nil {
		t.Fatal(err)
	}
	if err := admin.Create(ctx, &corev1.ConfigMap{
		ObjectMeta: metav1.ObjectMeta{Name: "coredns", Namespace: "kube-system"},
		Data:       map[string]string{"Corefile": ".:53 {\n    errors\n    health\n}\n"},
	}, client.FieldOwner(constants.KubernetesFieldManagerName)); err != nil {
		t.Fatal(err)
	}

	// === Scenario G2 (reconciler-level): Post-first-write partial failure persists Failed, keeps fence, and reports confirmed targets ===
	hookMu.Lock()
	syncCfgWrapHook = func(syncCfg *rest.Config) {
		syncCfg.Wrap(func(rt http.RoundTripper) http.RoundTripper {
			return roundTripperFunc(func(r *http.Request) (*http.Response, error) {
				if (r.Method == http.MethodPut || r.Method == http.MethodPatch) &&
					r.URL.Path == "/apis/apps/v1/namespaces/kube-system/deployments/coredns" &&
					r.URL.Query().Get("dryRun") != metav1.DryRunAll {
					statusBody, _ := json.Marshal(apierrors.NewForbidden(
						appsv1.Resource("deployments"), "coredns",
						errors.New("injected post-first-write failure on Deployment/coredns"),
					).Status())
					return &http.Response{
						StatusCode: http.StatusForbidden,
						Header:     http.Header{"Content-Type": []string{"application/json"}},
						Body:       io.NopCloser(bytes.NewReader(statusBody)),
					}, nil
				}
				return rt.RoundTrip(r)
			})
		})
	}
	hookMu.Unlock()
	resG2 := runApprovedUpgradeK8s("e2e-partial-failure", "v1.33.1", false, 30*time.Minute)
	hookMu.Lock()
	syncCfgWrapHook = nil
	hookMu.Unlock()
	if resG2.Status.Phase != v1alpha1.TalosUpgradePhaseFailed {
		t.Fatalf("Scenario G2 (post-first-write failure): expected Failed, got %s (%q)", resG2.Status.Phase, resG2.Status.Message)
	}
	if !upgradeK8sFailedWith(resG2, "confirmed: [") || !upgradeK8sFailedWith(resG2, "configmaps kube-system/coredns") {
		t.Fatalf("Scenario G2: expected confirmed target in status message, got %q", resG2.Status.Message)
	}
	if !slices.Contains(resG2.Finalizers, TalosUpgradeFinalizer) || !talos.HasActiveFence(resG2) {
		t.Fatalf("Scenario G2: expected active dispatch fence preserved after confirmed write, got finalizers=%v activeFence=%v", resG2.Finalizers, talos.HasActiveFence(resG2))
	}
	if err := talosProvClient.Get(ctx, client.ObjectKeyFromObject(resG2), resG2); err == nil {
		resG2.Finalizers = nil
		if err := talosProvClient.Update(ctx, resG2); err != nil {
			t.Fatalf("clear Scenario G2 finalizer: %v", err)
		}
		if err := admin.Delete(ctx, resG2); err != nil && !apierrors.IsNotFound(err) {
			t.Fatalf("delete Scenario G2 TalosUpgrade: %v", err)
		}
	}

	// === Scenario G3 (reconciler-level): Server-committed write with lost response preserves active fence and reports unknown outcome ===
	// Render a new Corefile so ConfigMap/coredns is live-written; let envtest
	// ACTUALLY COMMIT the write, then discard the response and return a
	// transport disconnect error (and drop any subsequent live write such as
	// inventory so confirmed stays empty). Both the persisted Corefile in
	// envtest AND talos.HasActiveFence(resG3) must hold!
	lostRender := realTalosCoreDNSManifestObjects("registry.k8s.io/coredns/coredns:v1.12.3", true)
	for _, obj := range lostRender["11-coredns"] {
		if obj["kind"] == "ConfigMap" {
			obj["data"] = map[string]any{"Corefile": ".:53 {\n    errors\n    health\n    ready\n    reload\n}\n"}
		}
	}
	seedCOSIBootstrapManifests(t, ctx, cosiState, lostRender)
	var droppedLive atomic.Bool
	hookMu.Lock()
	syncCfgWrapHook = func(syncCfg *rest.Config) {
		syncCfg.Wrap(func(rt http.RoundTripper) http.RoundTripper {
			return roundTripperFunc(func(r *http.Request) (*http.Response, error) {
				if (r.Method == http.MethodPut || r.Method == http.MethodPatch) &&
					r.URL.Query().Get("dryRun") != metav1.DryRunAll {
					if r.URL.Path == "/api/v1/namespaces/kube-system/configmaps/coredns" && droppedLive.CompareAndSwap(false, true) {
						resp, err := rt.RoundTrip(r)
						if err == nil && resp != nil && resp.Body != nil {
							_, _ = io.Copy(io.Discard, resp.Body)
							_ = resp.Body.Close()
						}
						return nil, errors.New("simulated transport disconnect after server commit")
					}
					if droppedLive.Load() {
						return nil, errors.New("simulated transport disconnect after server commit")
					}
				}
				return rt.RoundTrip(r)
			})
		})
	}
	hookMu.Unlock()
	resG3 := runApprovedUpgradeK8s("e2e-unknown-outcome", "v1.33.1", false, 30*time.Minute)
	hookMu.Lock()
	syncCfgWrapHook = nil
	hookMu.Unlock()
	if resG3.Status.Phase != v1alpha1.TalosUpgradePhaseFailed {
		t.Fatalf("Scenario G3 (unknown write outcome): expected Failed, got %s (%q)", resG3.Status.Phase, resG3.Status.Message)
	}
	if strings.Contains(clientErrText(), "confirmed: [") {
		t.Fatalf("Scenario G3: expected zero confirmed commits, got %q", resG3.Status.Message)
	}
	if !upgradeK8sFailedWith(resG3, "unknown outcome: [") || !upgradeK8sFailedWith(resG3, "configmaps kube-system/coredns") {
		t.Fatalf("Scenario G3: expected unknown outcome in status message, got %q", resG3.Status.Message)
	}
	var cmAfterG3 corev1.ConfigMap
	if err := admin.Get(ctx, types.NamespacedName{Namespace: "kube-system", Name: "coredns"}, &cmAfterG3); err != nil {
		t.Fatalf("Scenario G3: get ConfigMap/coredns: %v", err)
	}
	if !strings.Contains(cmAfterG3.Data["Corefile"], "reload") {
		t.Fatalf("Scenario G3: expected server-committed Corefile to be persisted despite lost response, got %q", cmAfterG3.Data["Corefile"])
	}
	if !talos.HasActiveFence(resG3) || !slices.Contains(resG3.Finalizers, TalosUpgradeFinalizer) {
		t.Fatalf("Scenario G3: active dispatch fence MUST be preserved on lost-response commit, got activeFence=%v finalizers=%v", talos.HasActiveFence(resG3), resG3.Finalizers)
	}
	if err := talosProvClient.Get(ctx, client.ObjectKeyFromObject(resG3), resG3); err == nil {
		resG3.Finalizers = nil
		if err := talosProvClient.Update(ctx, resG3); err != nil {
			t.Fatalf("clear Scenario G3 finalizer: %v", err)
		}
		if err := admin.Delete(ctx, resG3); err != nil && !apierrors.IsNotFound(err) {
			t.Fatalf("delete Scenario G3 TalosUpgrade: %v", err)
		}
	}

	// === Scenario G4 (reconciler-level): Mid-sync revocation transitions TalosUpgrade to Cancelled and keeps fence ===
	// Allow ConfigMap/coredns live write to commit, then revoke ar-e2e-revoked-midsync
	// right before Deployment/coredns live write so reconciler persists Cancelled
	// with the dispatch fence still held.
	revokeRender := realTalosCoreDNSManifestObjects("registry.k8s.io/coredns/coredns:v1.12.4", true)
	for _, obj := range revokeRender["11-coredns"] {
		if obj["kind"] == "ConfigMap" {
			obj["data"] = map[string]any{"Corefile": ".:53 {\n    errors\n    health\n    ready\n    loop\n}\n"}
		}
	}
	seedCOSIBootstrapManifests(t, ctx, cosiState, revokeRender)
	var revokedOnce atomic.Bool
	hookMu.Lock()
	syncCfgWrapHook = func(syncCfg *rest.Config) {
		syncCfg.Wrap(func(rt http.RoundTripper) http.RoundTripper {
			return roundTripperFunc(func(r *http.Request) (*http.Response, error) {
				resp, err := rt.RoundTrip(r)
				if err == nil && resp != nil && resp.StatusCode >= 200 && resp.StatusCode < 300 &&
					(r.Method == http.MethodPut || r.Method == http.MethodPatch) &&
					r.URL.Path == "/api/v1/namespaces/kube-system/configmaps/coredns" &&
					r.URL.Query().Get("dryRun") != metav1.DryRunAll &&
					revokedOnce.CompareAndSwap(false, true) {
					var arRev v1alpha1.AccessRequest
					if getErr := approverClient.Get(ctx, types.NamespacedName{Namespace: "jita", Name: "ar-e2e-revoked-midsync"}, &arRev); getErr == nil {
						nowRev := metav1.Now()
						arRev.Status.Phase = v1alpha1.PhaseRevoked
						arRev.Status.Decision = &v1alpha1.Decision{
							By:     "kubernetes:alice",
							Entry:  "alice",
							At:     nowRev,
							Reason: "mid-sync revocation test",
						}
						_ = approverClient.Status().Update(ctx, &arRev)
					}
				}
				return resp, err
			})
		})
	}
	hookMu.Unlock()
	resG4 := runApprovedUpgradeK8s("e2e-revoked-midsync", "v1.33.1", false, 30*time.Minute)
	hookMu.Lock()
	syncCfgWrapHook = nil
	hookMu.Unlock()
	if resG4.Status.Phase != v1alpha1.TalosUpgradePhaseCancelled {
		t.Fatalf("Scenario G4 (mid-sync revocation): expected Cancelled, got %s (%q)", resG4.Status.Phase, resG4.Status.Message)
	}
	if !talos.HasActiveFence(resG4) || !slices.Contains(resG4.Finalizers, TalosUpgradeFinalizer) {
		t.Fatalf("Scenario G4: active dispatch fence MUST be preserved on mid-sync revocation, got activeFence=%v finalizers=%v", talos.HasActiveFence(resG4), resG4.Finalizers)
	}
	if err := talosProvClient.Get(ctx, client.ObjectKeyFromObject(resG4), resG4); err == nil {
		resG4.Finalizers = nil
		if err := talosProvClient.Update(ctx, resG4); err != nil {
			t.Fatalf("clear Scenario G4 finalizer: %v", err)
		}
		if err := admin.Delete(ctx, resG4); err != nil && !apierrors.IsNotFound(err) {
			t.Fatalf("delete Scenario G4 TalosUpgrade: %v", err)
		}
	}

	// === Scenario H: Dry-run UpgradeK8s reports live-only and mints 0 tokens ===
	tokenReqMu.Lock()
	tokenCountBeforeH := tokenReqCount
	tokenReqMu.Unlock()
	resH := runApprovedUpgradeK8s("e2e-dryrun", "v1.33.1", true, 30*time.Minute)
	if resH.Status.Phase != v1alpha1.TalosUpgradePhaseSucceeded {
		t.Fatalf("Scenario H (dry-run): expected Succeeded, got %s (%s)", resH.Status.Phase, resH.Status.Message)
	}
	if !strings.Contains(resH.Status.Message, "checked and run live only") {
		t.Fatalf("Scenario H (dry-run): expected live-only manifest sync note, got %q", resH.Status.Message)
	}
	tokenReqMu.Lock()
	if tokenReqCount != tokenCountBeforeH {
		t.Fatalf("Scenario H (dry-run): expected 0 TokenRequests, got %d", tokenReqCount-tokenCountBeforeH)
	}
	tokenReqMu.Unlock()

	// Confirm jita-talos-provider itself still has zero direct write access to kube-system.
	if err := talosProvClient.Update(ctx, &keepCM); !apierrors.IsForbidden(err) {
		t.Fatalf("expected direct kube-system ConfigMap write by jita-talos-provider Forbidden, got %v", err)
	}
}

type upgradeK8sInterceptFactory struct {
	inner        ClientFactory
	onUpgradeK8s func(*UpgradeK8sRequest)
}

func (f *upgradeK8sInterceptFactory) ForRole(ctx context.Context, role, commonName string, expiresAt time.Time, endpoints []string, serverCAPEM []byte) (Client, func(), error) {
	cli, cleanup, err := f.inner.ForRole(ctx, role, commonName, expiresAt, endpoints, serverCAPEM)
	if err != nil {
		return nil, nil, err
	}
	return &upgradeK8sInterceptClient{Client: cli, onUpgradeK8s: f.onUpgradeK8s}, cleanup, nil
}

type upgradeK8sInterceptClient struct {
	Client
	onUpgradeK8s func(*UpgradeK8sRequest)
}

func (c *upgradeK8sInterceptClient) UpgradeK8s(ctx context.Context, req UpgradeK8sRequest) (string, string, error) {
	if c.onUpgradeK8s != nil {
		c.onUpgradeK8s(&req)
	}
	return c.Client.UpgradeK8s(ctx, req)
}
