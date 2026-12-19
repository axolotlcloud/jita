package upgrade

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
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
	corev1 "k8s.io/api/core/v1"
	rbacv1 "k8s.io/api/rbac/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/kubernetes"
	k8sfake "k8s.io/client-go/kubernetes/fake"
	k8sscheme "k8s.io/client-go/kubernetes/scheme"
	"k8s.io/client-go/rest"
	k8stesting "k8s.io/client-go/testing"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/envtest"

	"github.com/axolotlcloud/jita/api/v1alpha1"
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
		{
			name: "nil object",
			obj:  nil,
			want: false,
		},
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
				{Name: "replicasets", Namespaced: true, Kind: "ReplicaSet"},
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
		if _, err := preflightManifestSyncRBAC(ctx, cs, objs, false); err == nil || !strings.Contains(err.Error(), "forbidden Kubernetes resource") {
			t.Fatalf("expected forbidden resource error for Secret, got %v", err)
		}
		if ssarCalled {
			t.Fatal("expected Secret to fail closed before issuing SSAR")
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
		if _, err := preflightManifestSyncRBAC(ctx, cs, objs, false); err == nil || !strings.Contains(err.Error(), "outside the supported manifest-sync allowlist") {
			t.Fatalf("expected allowlist rejection for jita-talos-boot-lineage, got %v", err)
		}
		if ssarCalled {
			t.Fatal("expected standing provider object to fail closed BEFORE SSAR")
		}
	})

	t.Run("fails closed on unserved API version before SSAR", func(t *testing.T) {
		cs := k8sfake.NewClientset()
		// Serve only v1 (omit apps/v1 so Deployment fails strict discovery).
		cs.Resources = []*metav1.APIResourceList{{
			GroupVersion: "v1",
			APIResources: []metav1.APIResource{{Name: "configmaps", Namespaced: true, Kind: "ConfigMap"}},
		}}
		ssarCalled := false
		cs.PrependReactor("create", "selfsubjectaccessreviews", func(action k8stesting.Action) (bool, runtime.Object, error) {
			ssarCalled = true
			return true, &authzv1.SelfSubjectAccessReview{Status: authzv1.SubjectAccessReviewStatus{Allowed: true}}, nil
		})
		if _, err := preflightManifestSyncRBAC(ctx, cs, sampleObjs, false); err == nil || !strings.Contains(err.Error(), "not served by this cluster") {
			t.Fatalf("expected strict discovery error for unserved apps/v1, got %v", err)
		}
		if ssarCalled {
			t.Fatal("expected unserved API version to fail closed before SSAR")
		}
	})

	t.Run("legacy vs SSA allowed targets and checks", func(t *testing.T) {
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
			allowed, err := preflightManifestSyncRBAC(ctx, cs, sampleObjs, useSSA)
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
			if ra.Resource == "replicasets" || ra.Name == invTarget.Name {
				t.Fatalf("legacy preflight should not check SSA-only attribute %+v", ra)
			}
		}

		ssaAllowed, ssaChecks := run(true)
		if _, ok := ssaAllowed[invTarget]; !ok {
			t.Fatal("SSA sync must allow SSA inventory ConfigMap")
		}
		var sawInvUpdate, sawNSGet, sawRSList bool
		for _, ra := range ssaChecks {
			if ra.Resource == "configmaps" && ra.Name == invTarget.Name && ra.Verb == "update" {
				sawInvUpdate = true
			}
			if ra.Resource == "namespaces" && ra.Name == "kube-system" && ra.Verb == "get" {
				sawNSGet = true
			}
			if ra.Group == "apps" && ra.Resource == "replicasets" && ra.Namespace == "kube-system" && ra.Verb == "list" {
				sawRSList = true
			}
		}
		if !sawInvUpdate || !sawNSGet || !sawRSList {
			t.Fatalf("SSA preflight missing checks: invUpdate=%v nsGet=%v rsList=%v", sawInvUpdate, sawNSGet, sawRSList)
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
		_, err := preflightManifestSyncRBAC(ctx, cs, objs, true)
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

	t.Run("refuses remaining grant shorter than 10m minimum without calling API", func(t *testing.T) {
		calls.Store(0)
		_, err := mintManifestSyncRestConfig(ctx, providerCfg, now, now.Add(9*time.Minute+59*time.Second))
		if err == nil || !strings.Contains(err.Error(), "outlives the grant") {
			t.Fatalf("expected grant-outlive refusal, got %v", err)
		}
		if calls.Load() != 0 {
			t.Fatalf("expected 0 TokenRequest calls, got %d", calls.Load())
		}
	})

	t.Run("caps TokenRequest expirationSeconds at 600s and strips provider credentials", func(t *testing.T) {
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

	t.Run("rejects server-returned expiration past grant expiry", func(t *testing.T) {
		mu.Lock()
		returnExp = now.Add(10*time.Minute + 30*time.Second)
		mu.Unlock()
		_, err := mintManifestSyncRestConfig(ctx, providerCfg, now, now.Add(10*time.Minute))
		if err == nil {
			t.Fatal("expected rejection when token expiration exceeds grant expiry")
		}
	})
}

type stubLiveGrantVerifier struct {
	fn func(ctx context.Context, key client.ObjectKey, uid types.UID, p provider.Provider) (controller.LiveGrantVerification, error)
}

func (s stubLiveGrantVerifier) VerifyLiveGrant(ctx context.Context, key client.ObjectKey, uid types.UID, p provider.Provider) (controller.LiveGrantVerification, error) {
	return s.fn(ctx, key, uid, p)
}

func TestReconcilerMintManifestSyncConfigGating(t *testing.T) {
	ctx := context.Background()
	now := time.Date(2026, 12, 18, 12, 0, 0, 0, time.UTC)

	var tokenCalls atomic.Int32
	var lastExpSec atomic.Int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		tokenCalls.Add(1)
		body, _ := io.ReadAll(r.Body)
		var req authenticationv1.TokenRequest
		_ = json.Unmarshal(body, &req)
		if req.Spec.ExpirationSeconds != nil {
			lastExpSec.Store(*req.Spec.ExpirationSeconds)
		}
		resp := authenticationv1.TokenRequest{
			TypeMeta: metav1.TypeMeta{APIVersion: "authentication.k8s.io/v1", Kind: "TokenRequest"},
			Status: authenticationv1.TokenRequestStatus{
				Token:               "valid-sync-jwt",
				ExpirationTimestamp: metav1.NewTime(now.Add(10 * time.Minute)),
			},
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(resp)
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
			UpgradeNamespace:      "jita",
			GrantVerifier:         verifier,
			Clock:                 func() time.Time { return now },
			ValidationWaitTimeout: 50 * time.Millisecond,
		}
	}

	okVerifier := stubLiveGrantVerifier{
		fn: func(context.Context, client.ObjectKey, types.UID, provider.Provider) (controller.LiveGrantVerification, error) {
			return makeValidVerification(now.Add(25 * time.Minute)), nil
		},
	}

	t.Run("refuses nil TalosUpgrade", func(t *testing.T) {
		tokenCalls.Store(0)
		if _, err := newRec(okVerifier).mintManifestSyncConfig(ctx, nil, now.Add(25*time.Minute)); err == nil {
			t.Fatal("expected refusal for nil TalosUpgrade")
		}
		if tokenCalls.Load() != 0 {
			t.Fatalf("expected 0 TokenRequest calls, got %d", tokenCalls.Load())
		}
	})

	t.Run("refuses non-UpgradeK8s operation", func(t *testing.T) {
		tokenCalls.Store(0)
		tu := makeUpgrade()
		tu.Spec.Operation = v1alpha1.TalosOperationUpgradeOS
		if _, err := newRec(okVerifier).mintManifestSyncConfig(ctx, tu, now.Add(25*time.Minute)); err == nil {
			t.Fatal("expected refusal for OS Upgrade operation")
		}
		if tokenCalls.Load() != 0 {
			t.Fatalf("expected 0 TokenRequest calls, got %d", tokenCalls.Load())
		}
	})

	t.Run("refuses dry-run UpgradeK8s", func(t *testing.T) {
		tokenCalls.Store(0)
		tu := makeUpgrade()
		tu.Spec.UpgradeK8s.DryRun = true
		if _, err := newRec(okVerifier).mintManifestSyncConfig(ctx, tu, now.Add(25*time.Minute)); err == nil {
			t.Fatal("expected refusal for dry-run UpgradeK8s")
		}
		if tokenCalls.Load() != 0 {
			t.Fatalf("expected 0 TokenRequest calls, got %d", tokenCalls.Load())
		}
	})

	t.Run("refuses non-Running phase", func(t *testing.T) {
		for _, phase := range []v1alpha1.TalosUpgradePhase{
			v1alpha1.TalosUpgradePhaseWaitingForApproval,
			v1alpha1.TalosUpgradePhaseAuthorized,
			v1alpha1.TalosUpgradePhaseSucceeded,
			v1alpha1.TalosUpgradePhaseFailed,
		} {
			tokenCalls.Store(0)
			tu := makeUpgrade()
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
		tokenCalls.Store(0)
		tu := makeUpgrade()
		tu.Status.Nodes[0].DispatchedAt = nil
		if _, err := newRec(okVerifier).mintManifestSyncConfig(ctx, tu, now.Add(25*time.Minute)); err == nil {
			t.Fatal("expected refusal before dispatch")
		}
		if tokenCalls.Load() != 0 {
			t.Fatalf("expected 0 TokenRequest calls, got %d", tokenCalls.Load())
		}
	})

	t.Run("refuses revoked or unapproved AccessRequest", func(t *testing.T) {
		tokenCalls.Store(0)
		revokedVerifier := stubLiveGrantVerifier{
			fn: func(context.Context, client.ObjectKey, types.UID, provider.Provider) (controller.LiveGrantVerification, error) {
				return controller.LiveGrantVerification{}, errors.New("access request revoked")
			},
		}
		if _, err := newRec(revokedVerifier).mintManifestSyncConfig(ctx, makeUpgrade(), now.Add(25*time.Minute)); err == nil {
			t.Fatal("expected refusal when live grant verification fails")
		}
		if tokenCalls.Load() != 0 {
			t.Fatalf("expected 0 TokenRequest calls, got %d", tokenCalls.Load())
		}
	})

	t.Run("refuses when remaining live grant lifetime is under 10m", func(t *testing.T) {
		tokenCalls.Store(0)
		shortVerifier := stubLiveGrantVerifier{
			fn: func(context.Context, client.ObjectKey, types.UID, provider.Provider) (controller.LiveGrantVerification, error) {
				return makeValidVerification(now.Add(5 * time.Minute)), nil
			},
		}
		if _, err := newRec(shortVerifier).mintManifestSyncConfig(ctx, makeUpgrade(), now.Add(5*time.Minute)); err == nil {
			t.Fatal("expected refusal when remaining grant < 10m")
		}
		if tokenCalls.Load() != 0 {
			t.Fatalf("expected 0 TokenRequest calls, got %d", tokenCalls.Load())
		}
	})

	t.Run("mints 10m token only for verified active live UpgradeK8s", func(t *testing.T) {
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
	var mutated int
	guard := &k8sMutationGuard{
		base: roundTripperFunc(func(r *http.Request) (*http.Response, error) {
			return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader("{}"))}, nil
		}),
		allowedTargets: map[k8sMutationTarget]struct{}{allowedTarget: {}},
		onMutate: func(context.Context) error {
			mutated++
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
	if mutated != 0 {
		t.Fatalf("expected 0 mutations for GET, got %d", mutated)
	}
	if err := doReq(http.MethodDelete, "https://k8s/api/v1/namespaces/kube-system/configmaps/coredns", "", ""); err == nil {
		t.Fatal("expected DELETE denied")
	}
	if err := doReq(http.MethodPatch, "https://k8s/api/v1/namespaces/kube-system/configmaps/coredns/status", "application/merge-patch+json", `{}`); err == nil {
		t.Fatal("expected subresource PATCH denied")
	}
	if err := doReq(http.MethodPost, "https://k8s/api/v1/namespaces/kube-system/secrets", "application/json", `{"metadata":{"name":"bootstrap-token-abcdef"}}`); err == nil {
		t.Fatal("expected Secret POST denied")
	}
	if err := doReq(http.MethodPut, "https://k8s/api/v1/namespaces/kube-system/configmaps/other", "application/json", `{}`); err == nil {
		t.Fatal("expected unlisted PUT denied")
	}
	if err := doReq(http.MethodPost, "https://k8s/api/v1/namespaces/kube-system/configmaps", "application/json", `{"metadata":{"name":"other"}}`); err == nil {
		t.Fatal("expected unlisted POST denied")
	}
	if err := doReq(http.MethodPost, "https://k8s/api/v1/namespaces/kube-system/configmaps", "application/vnd.kubernetes.protobuf", "not-valid-protobuf"); err == nil {
		t.Fatal("expected invalid protobuf POST denied")
	}
	if err := doReq(http.MethodPost, "https://k8s/api/v1/namespaces/kube-system/configmaps?dryRun=All", "application/json", `{"metadata":{"name":"coredns"}}`); err != nil {
		t.Fatalf("dry-run POST to allowlisted object denied: %v", err)
	}
	if mutated != 0 {
		t.Fatalf("expected dryRun=All NOT to invoke onMutate, got %d", mutated)
	}
	if err := doReq(http.MethodPost, "https://k8s/api/v1/namespaces/kube-system/configmaps", "application/json", `{"metadata":{"name":"coredns"}}`); err != nil {
		t.Fatalf("live POST to allowlisted object denied: %v", err)
	}
	if err := doReq(http.MethodPut, "https://k8s/api/v1/namespaces/kube-system/configmaps/coredns", "application/json", `{}`); err != nil {
		t.Fatalf("live PUT to allowlisted object denied: %v", err)
	}
	if err := doReq(http.MethodPatch, "https://k8s/api/v1/namespaces/kube-system/configmaps/coredns", "application/apply-patch+yaml", `{}`); err != nil {
		t.Fatalf("live PATCH to allowlisted object denied: %v", err)
	}
	if mutated != 3 {
		t.Fatalf("expected 3 live mutations recorded, got %d", mutated)
	}

	var seenBody []byte
	guard.base = roundTripperFunc(func(r *http.Request) (*http.Response, error) {
		seenBody, _ = io.ReadAll(r.Body)
		return &http.Response{StatusCode: http.StatusCreated, Body: io.NopCloser(bytes.NewReader(nil))}, nil
	})
	wantBody := `{"apiVersion":"v1","kind":"ConfigMap","metadata":{"name":"coredns"}}`
	if err := doReq(http.MethodPost, "https://k8s/api/v1/namespaces/kube-system/configmaps", "application/json", wantBody); err != nil {
		t.Fatalf("live POST body check: %v", err)
	}
	if string(seenBody) != wantBody {
		t.Fatalf("POST body mangled: got %q, want %q", string(seenBody), wantBody)
	}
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
		"02-kubeconfig-in-cluster": {{
			"apiVersion": "v1",
			"kind":       "ConfigMap",
			"metadata": map[string]any{
				"name":      "kubeconfig-in-cluster",
				"namespace": "kube-system",
			},
			"data": map[string]any{"kubeconfig": "apiVersion: v1\nkind: Config\n"},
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
				"metadata":   map[string]any{"name": "system:coredns"},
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
							"containers": []any{map[string]any{
								"name":  "coredns",
								"image": image,
								"args":  []any{"-conf", "/etc/coredns/Corefile"},
								"ports": []any{
									map[string]any{"name": "dns", "containerPort": int64(53), "protocol": "UDP"},
									map[string]any{"name": "dns-tcp", "containerPort": int64(53), "protocol": "TCP"},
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
					"selector": map[string]any{"k8s-app": "kube-dns"},
					"ports": []any{
						map[string]any{"name": "dns", "port": int64(53), "protocol": "UDP", "targetPort": int64(53)},
						map[string]any{"name": "dns-tcp", "port": int64(53), "protocol": "TCP", "targetPort": int64(53)},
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
				"metadata":   map[string]any{"name": "system:talos-nodes"},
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
	if len(names) != 10 {
		t.Fatalf("expected 10 captured 1.10.9 fixtures in %s, got %d", fixtureDir, len(names))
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

func validCoreDNSDeployment() *appsv1.Deployment {
	replicas := int32(2)
	allowPrivEsc := false
	readOnlyRoot := true
	return &appsv1.Deployment{
		ObjectMeta: metav1.ObjectMeta{
			Name:      "coredns",
			Namespace: "kube-system",
			Labels:    map[string]string{"k8s-app": "kube-dns"},
		},
		Spec: appsv1.DeploymentSpec{
			Replicas: &replicas,
			Selector: &metav1.LabelSelector{MatchLabels: map[string]string{"k8s-app": "kube-dns"}},
			Template: corev1.PodTemplateSpec{
				ObjectMeta: metav1.ObjectMeta{Labels: map[string]string{"k8s-app": "kube-dns"}},
				Spec: corev1.PodSpec{
					ServiceAccountName: "coredns",
					PriorityClassName:  "system-cluster-critical",
					DNSPolicy:          corev1.DNSDefault,
					Containers: []corev1.Container{{
						Name:  "coredns",
						Image: "registry.k8s.io/coredns/coredns:v1.12.1",
						Args:  []string{"-conf", "/etc/coredns/Corefile"},
						SecurityContext: &corev1.SecurityContext{
							AllowPrivilegeEscalation: &allowPrivEsc,
							ReadOnlyRootFilesystem:   &readOnlyRoot,
							Capabilities: &corev1.Capabilities{
								Add:  []corev1.Capability{"NET_BIND_SERVICE"},
								Drop: []corev1.Capability{"ALL"},
							},
						},
						VolumeMounts: []corev1.VolumeMount{{
							Name:      "config-volume",
							MountPath: "/etc/coredns",
							ReadOnly:  true,
						}},
					}},
					Volumes: []corev1.Volume{{
						Name: "config-volume",
						VolumeSource: corev1.VolumeSource{
							ConfigMap: &corev1.ConfigMapVolumeSource{
								LocalObjectReference: corev1.LocalObjectReference{Name: "coredns"},
							},
						},
					}},
				},
			},
		},
	}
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

	env := &envtest.Environment{
		CRDDirectoryPaths: []string{filepath.Join("..", "..", "..", "..", "deploy", "crd", "bases")},
	}
	cfg, err := env.Start()
	if err != nil {
		t.Fatalf("start envtest: %v", err)
	}
	t.Cleanup(func() { _ = env.Stop() })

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

	// 1. Verify token-minting and impersonation isolation across shipped roles.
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

	exp := int64(600)
	// jita-talos-provider MUST NOT mint tokens for any other ServiceAccount.
	if _, err := provCS.CoreV1().ServiceAccounts("jita-system").CreateToken(ctx, "jita-controller", &authenticationv1.TokenRequest{
		Spec: authenticationv1.TokenRequestSpec{ExpirationSeconds: &exp},
	}, metav1.CreateOptions{}); !apierrors.IsForbidden(err) {
		t.Fatalf("expected jita-talos-provider TokenRequest for jita-controller Forbidden, got %v", err)
	}
	// jita-controller MUST NOT mint tokens for jita-talos-manifest-sync.
	if _, err := ctrlCS.CoreV1().ServiceAccounts(ManifestSyncServiceAccountNamespace).CreateToken(ctx, ManifestSyncServiceAccountName, &authenticationv1.TokenRequest{
		Spec: authenticationv1.TokenRequestSpec{ExpirationSeconds: &exp},
	}, metav1.CreateOptions{}); !apierrors.IsForbidden(err) {
		t.Fatalf("expected jita-controller TokenRequest for jita-talos-manifest-sync Forbidden, got %v", err)
	}
	// jita-controller MUST NOT impersonate jita-talos-manifest-sync.
	ctrlImpCfg := rest.CopyConfig(ctrlCfg)
	ctrlImpCfg.Impersonate = rest.ImpersonationConfig{UserName: ManifestSyncUsername}
	ctrlImpCS, err := kubernetes.NewForConfig(ctrlImpCfg)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ctrlImpCS.CoreV1().ConfigMaps("kube-system").Get(ctx, "coredns", metav1.GetOptions{}); !apierrors.IsForbidden(err) {
		t.Fatalf("expected jita-controller impersonation of jita-talos-manifest-sync Forbidden, got %v", err)
	}
	// jita-talos-provider MUST NOT directly write kube-system objects.
	if err := provClient.Create(ctx, &corev1.ConfigMap{
		ObjectMeta: metav1.ObjectMeta{Name: "coredns", Namespace: "kube-system"},
	}); !apierrors.IsForbidden(err) {
		t.Fatalf("expected jita-talos-provider direct kube-system ConfigMap create Forbidden, got %v", err)
	}

	// 2. Mint a REAL short-lived TokenRequest JWT as jita-talos-provider for
	// jita-system/jita-talos-manifest-sync and verify RBAC + VAP enforcement.
	syncCfg, err := mintManifestSyncRestConfig(ctx, provCfg, time.Now().UTC(), time.Now().UTC().Add(30*time.Minute))
	if err != nil {
		t.Fatalf("jita-talos-provider mintManifestSyncRestConfig: %v", err)
	}
	syncClient, err := client.New(syncCfg, client.Options{Scheme: scheme})
	if err != nil {
		t.Fatal(err)
	}

	assertVAPDenied := func(desc string, err error, wantSubstr string) {
		t.Helper()
		if err == nil {
			t.Fatalf("%s: expected VAP denial, got nil", desc)
		}
		if !strings.Contains(err.Error(), "jita-talos-provider-manifest-sync") {
			t.Fatalf("%s: expected denial from jita-talos-provider-manifest-sync VAP, got %v", desc, err)
		}
		if wantSubstr != "" && !strings.Contains(err.Error(), wantSubstr) {
			t.Fatalf("%s: expected denial containing %q, got %v", desc, wantSubstr, err)
		}
	}

	// --- Independent RBAC negative probes ---
	if err := syncClient.Create(ctx, &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{Name: "evil-pod", Namespace: "kube-system"},
		Spec:       corev1.PodSpec{Containers: []corev1.Container{{Name: "c", Image: "registry.k8s.io/coredns/coredns:v1.12.1"}}},
	}); !apierrors.IsForbidden(err) {
		t.Fatalf("sync SA creating Pod: expected Forbidden, got %v", err)
	}
	if err := syncClient.Create(ctx, &corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{Name: "bootstrap-token-abcdef", Namespace: "kube-system"},
		Type:       corev1.SecretTypeBootstrapToken,
	}); !apierrors.IsForbidden(err) {
		t.Fatalf("sync SA creating Secret: expected Forbidden, got %v", err)
	}
	if err := syncClient.Create(ctx, &corev1.ConfigMap{
		ObjectMeta: metav1.ObjectMeta{Name: "jita-talos-boot-lineage", Namespace: "jita-system"},
	}); !apierrors.IsForbidden(err) {
		t.Fatalf("sync SA creating ConfigMap in jita-system: expected Forbidden, got %v", err)
	}
	if err := syncClient.Create(ctx, &rbacv1.RoleBinding{
		ObjectMeta: metav1.ObjectMeta{Name: "rogue-rb", Namespace: "jita"},
		RoleRef:    rbacv1.RoleRef{APIGroup: rbacv1.GroupName, Kind: "ClusterRole", Name: "system:coredns"},
		Subjects:   []rbacv1.Subject{{Kind: rbacv1.ServiceAccountKind, Name: ManifestSyncServiceAccountName, Namespace: ManifestSyncServiceAccountNamespace}},
	}); !apierrors.IsForbidden(err) {
		t.Fatalf("sync SA creating RoleBinding in jita: expected Forbidden, got %v", err)
	}

	// Wait until kube-apiserver's ValidatingAdmissionPolicy informer compiles
	// and activates jita-talos-provider-manifest-sync before probing.
	vapDeadline := time.Now().Add(5 * time.Second)
	for {
		probeErr := syncClient.Create(ctx, &corev1.ConfigMap{
			ObjectMeta: metav1.ObjectMeta{Name: "vap-warmup-probe", Namespace: "kube-system"},
		}, client.DryRunAll)
		if probeErr != nil && strings.Contains(probeErr.Error(), "jita-talos-provider-manifest-sync") {
			break
		}
		if time.Now().After(vapDeadline) {
			t.Fatalf("timed out waiting for jita-talos-provider-manifest-sync VAP to activate (last err=%v)", probeErr)
		}
		time.Sleep(25 * time.Millisecond)
	}

	// --- Independent VAP negative probes ---
	assertVAPDenied("unlisted ConfigMap name",
		syncClient.Create(ctx, &corev1.ConfigMap{ObjectMeta: metav1.ObjectMeta{Name: "other-cm", Namespace: "kube-system"}}),
		"ConfigMap",
	)
	unlistedDep := validCoreDNSDeployment()
	unlistedDep.Name = "rogue-deploy"
	assertVAPDenied("unlisted Deployment name", syncClient.Create(ctx, unlistedDep), "Deployment")

	privTrue := true
	privOnly := validCoreDNSDeployment()
	privOnly.Spec.Template.Spec.Containers[0].SecurityContext.Privileged = &privTrue
	privOnly.Spec.Template.Spec.Containers[0].SecurityContext.AllowPrivilegeEscalation = nil // K8s schema rejects privileged+allowPrivilegeEscalation=false before VAP
	assertVAPDenied("privileged-only Deployment", syncClient.Create(ctx, privOnly), "privileged")

	allowEscTrue := true
	escOnly := validCoreDNSDeployment()
	escOnly.Spec.Template.Spec.Containers[0].SecurityContext.AllowPrivilegeEscalation = &allowEscTrue
	assertVAPDenied("allowPrivilegeEscalation-only Deployment", syncClient.Create(ctx, escOnly), "privilege escalation")

	hostPathOnly := validCoreDNSDeployment()
	hostPathOnly.Spec.Template.Spec.Volumes = []corev1.Volume{{
		Name:         "config-volume",
		VolumeSource: corev1.VolumeSource{HostPath: &corev1.HostPathVolumeSource{Path: "/etc"}},
	}}
	assertVAPDenied("hostPath-only Deployment", syncClient.Create(ctx, hostPathOnly), "hostPath")

	hostNetOnly := validCoreDNSDeployment()
	hostNetOnly.Spec.Template.Spec.HostNetwork = true
	assertVAPDenied("hostNetwork-only Deployment", syncClient.Create(ctx, hostNetOnly), "host namespaces")

	wrongImgOnly := validCoreDNSDeployment()
	wrongImgOnly.Spec.Template.Spec.Containers[0].Image = "docker.io/library/busybox:latest"
	assertVAPDenied("wrong-image Deployment", syncClient.Create(ctx, wrongImgOnly), "registry.k8s.io/coredns")

	wrongCapOnly := validCoreDNSDeployment()
	wrongCapOnly.Spec.Template.Spec.Containers[0].SecurityContext.Capabilities.Add = []corev1.Capability{"NET_ADMIN"}
	assertVAPDenied("NET_ADMIN Deployment", syncClient.Create(ctx, wrongCapOnly), "NET_BIND_SERVICE")

	wrongSAOnly := validCoreDNSDeployment()
	wrongSAOnly.Spec.Template.Spec.ServiceAccountName = "default"
	assertVAPDenied("wrong-SA Deployment", syncClient.Create(ctx, wrongSAOnly), "ServiceAccount coredns")

	cmWithOwner := &corev1.ConfigMap{
		ObjectMeta: metav1.ObjectMeta{
			Name:      "coredns",
			Namespace: "kube-system",
			OwnerReferences: []metav1.OwnerReference{{
				APIVersion: "v1",
				Kind:       "ConfigMap",
				Name:       "fake-owner",
				UID:        "11111111-1111-1111-1111-111111111111",
			}},
		},
	}
	assertVAPDenied("ownerReferences on CREATE", syncClient.Create(ctx, cmWithOwner), "ownerReferences")

	// ClusterRole pinning probes: wildcard is blocked by RBAC (no escalate);
	// subset, cross-role rule widening, and resourceNames pass RBAC escalation
	// checks and are blocked by the VAP.
	if err := syncClient.Create(ctx, &rbacv1.ClusterRole{
		ObjectMeta: metav1.ObjectMeta{Name: "system:coredns"},
		Rules:      []rbacv1.PolicyRule{{APIGroups: []string{"*"}, Resources: []string{"*"}, Verbs: []string{"*"}}},
	}); !apierrors.IsForbidden(err) {
		t.Fatalf("wildcard ClusterRole: expected RBAC Forbidden (no escalate), got %v", err)
	}
	assertVAPDenied("subset ClusterRole", syncClient.Create(ctx, &rbacv1.ClusterRole{
		ObjectMeta: metav1.ObjectMeta{Name: "system:coredns"},
		Rules:      []rbacv1.PolicyRule{{APIGroups: []string{""}, Resources: []string{"endpoints", "services", "pods", "namespaces"}, Verbs: []string{"list", "watch"}}},
	}), "system:coredns")
	assertVAPDenied("widened ClusterRole (adds held get verb to system:coredns)", syncClient.Create(ctx, &rbacv1.ClusterRole{
		ObjectMeta: metav1.ObjectMeta{Name: "system:coredns"},
		Rules: []rbacv1.PolicyRule{
			{APIGroups: []string{""}, Resources: []string{"endpoints", "services", "pods", "namespaces"}, Verbs: []string{"list", "watch"}},
			{APIGroups: []string{"discovery.k8s.io"}, Resources: []string{"endpointslices"}, Verbs: []string{"get", "list", "watch"}},
		},
	}), "system:coredns")
	assertVAPDenied("resourceNames ClusterRole", syncClient.Create(ctx, &rbacv1.ClusterRole{
		ObjectMeta: metav1.ObjectMeta{Name: "system:coredns"},
		Rules: []rbacv1.PolicyRule{
			{APIGroups: []string{""}, Resources: []string{"endpoints", "services", "pods", "namespaces"}, Verbs: []string{"list", "watch"}, ResourceNames: []string{"foo"}},
			{APIGroups: []string{"discovery.k8s.io"}, Resources: []string{"endpointslices"}, Verbs: []string{"list", "watch"}},
		},
	}), "system:coredns")

	// ClusterRoleBinding pinning probes (missing second group, duplicate group, wrong subject, unlisted).
	assertVAPDenied("1-group node-bootstrapper CRB", syncClient.Create(ctx, &rbacv1.ClusterRoleBinding{
		ObjectMeta: metav1.ObjectMeta{Name: "system-bootstrap-node-bootstrapper"},
		RoleRef:    rbacv1.RoleRef{APIGroup: rbacv1.GroupName, Kind: "ClusterRole", Name: "system:node-bootstrapper"},
		Subjects:   []rbacv1.Subject{{APIGroup: rbacv1.GroupName, Kind: rbacv1.GroupKind, Name: "system:nodes"}},
	}), "ClusterRoleBinding")
	assertVAPDenied("duplicate-group node-bootstrapper CRB", syncClient.Create(ctx, &rbacv1.ClusterRoleBinding{
		ObjectMeta: metav1.ObjectMeta{Name: "system-bootstrap-node-bootstrapper"},
		RoleRef:    rbacv1.RoleRef{APIGroup: rbacv1.GroupName, Kind: "ClusterRole", Name: "system:node-bootstrapper"},
		Subjects: []rbacv1.Subject{
			{APIGroup: rbacv1.GroupName, Kind: rbacv1.GroupKind, Name: "system:nodes"},
			{APIGroup: rbacv1.GroupName, Kind: rbacv1.GroupKind, Name: "system:nodes"},
		},
	}), "ClusterRoleBinding")
	assertVAPDenied("wrong-subject system:coredns CRB", syncClient.Create(ctx, &rbacv1.ClusterRoleBinding{
		ObjectMeta: metav1.ObjectMeta{Name: "system:coredns"},
		RoleRef:    rbacv1.RoleRef{APIGroup: rbacv1.GroupName, Kind: "ClusterRole", Name: "system:coredns"},
		Subjects:   []rbacv1.Subject{{Kind: rbacv1.ServiceAccountKind, Name: "other", Namespace: "kube-system"}},
	}), "ClusterRoleBinding")
	assertVAPDenied("unlisted CRB", syncClient.Create(ctx, &rbacv1.ClusterRoleBinding{
		ObjectMeta: metav1.ObjectMeta{Name: "rogue-crb"},
		RoleRef:    rbacv1.RoleRef{APIGroup: rbacv1.GroupName, Kind: "ClusterRole", Name: "system:coredns"},
		Subjects:   []rbacv1.Subject{{Kind: rbacv1.ServiceAccountKind, Name: "coredns", Namespace: "kube-system"}},
	}), "ClusterRoleBinding")

	// --- Positive admission of ALL 10 real captured Talos 1.10.9 fixtures ---
	for _, obj := range loadCaptured1109Objects(t) {
		if err := syncClient.Create(ctx, obj.DeepCopy()); err != nil {
			t.Fatalf("captured 1.10.9 %s %s/%s must be admitted, got %v",
				obj.GetKind(), obj.GetNamespace(), obj.GetName(), err)
		}
	}

	// Order-independent update of ClusterRole/system:coredns and ClusterRoleBinding/system-bootstrap-node-bootstrapper.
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

	// Negative: ownerReferences added on UPDATE rejected by VAP.
	var cm corev1.ConfigMap
	if err := syncClient.Get(ctx, types.NamespacedName{Namespace: "kube-system", Name: "coredns"}, &cm); err != nil {
		t.Fatal(err)
	}
	cm.OwnerReferences = []metav1.OwnerReference{{
		APIVersion: "v1",
		Kind:       "ConfigMap",
		Name:       "fake-owner",
		UID:        "11111111-1111-1111-1111-111111111111",
	}}
	assertVAPDenied("ownerReferences on UPDATE", syncClient.Update(ctx, &cm), "ownerReferences")

	// Negative: DELETE denied by RBAC (no delete verb).
	if err := syncClient.Delete(ctx, &corev1.ConfigMap{ObjectMeta: metav1.ObjectMeta{Name: "coredns", Namespace: "kube-system"}}); !apierrors.IsForbidden(err) {
		t.Fatalf("sync SA DELETE ConfigMap: expected Forbidden, got %v", err)
	}
	if err := syncClient.Delete(ctx, &appsv1.Deployment{ObjectMeta: metav1.ObjectMeta{Name: "coredns", Namespace: "kube-system"}}); !apierrors.IsForbidden(err) {
		t.Fatalf("sync SA DELETE Deployment: expected Forbidden, got %v", err)
	}

	// Positive: Talos 1.14 system:talos-nodes + SSA inventory ConfigMap admitted.
	if err := syncClient.Create(ctx, &rbacv1.ClusterRole{
		ObjectMeta: metav1.ObjectMeta{Name: "system:talos-nodes"},
		Rules:      []rbacv1.PolicyRule{{APIGroups: []string{"discovery.k8s.io"}, Resources: []string{"endpointslices"}, Verbs: []string{"get", "list", "watch"}}},
	}); err != nil {
		t.Fatalf("ClusterRole/system:talos-nodes must be admitted, got %v", err)
	}
	if err := syncClient.Create(ctx, &rbacv1.ClusterRoleBinding{
		ObjectMeta: metav1.ObjectMeta{Name: "system:talos-nodes"},
		RoleRef:    rbacv1.RoleRef{APIGroup: rbacv1.GroupName, Kind: "ClusterRole", Name: "system:talos-nodes"},
		Subjects:   []rbacv1.Subject{{APIGroup: rbacv1.GroupName, Kind: rbacv1.GroupKind, Name: "system:nodes"}},
	}); err != nil {
		t.Fatalf("ClusterRoleBinding/system:talos-nodes must be admitted, got %v", err)
	}
	if err := syncClient.Create(ctx, &corev1.ConfigMap{
		ObjectMeta: metav1.ObjectMeta{
			Name:      constants.KubernetesBootstrapManifestsInventoryName,
			Namespace: constants.KubernetesInventoryNamespace,
		},
	}); err != nil {
		t.Fatalf("SSA inventory ConfigMap must be admitted, got %v", err)
	}

	// Verify jita-talos-provider (with its full shipped RBAC, including
	// RoleBinding create in credential namespace jita) CANNOT escalate by
	// binding the now-existing system:coredns or system:talos-nodes ClusterRoles.
	for _, crName := range []string{"system:coredns", "system:talos-nodes"} {
		if err := provClient.Create(ctx, &rbacv1.RoleBinding{
			ObjectMeta: metav1.ObjectMeta{Name: "escalate-" + strings.ReplaceAll(crName, ":", "-"), Namespace: "jita"},
			RoleRef:    rbacv1.RoleRef{APIGroup: rbacv1.GroupName, Kind: "ClusterRole", Name: crName},
			Subjects:   []rbacv1.Subject{{Kind: rbacv1.ServiceAccountKind, Name: "jita-talos-provider", Namespace: "jita-system"}},
		}); !apierrors.IsForbidden(err) {
			t.Fatalf("expected jita-talos-provider bind %s in jita Forbidden, got %v", crName, err)
		}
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

	env := &envtest.Environment{
		CRDDirectoryPaths: []string{filepath.Join("..", "..", "..", "..", "deploy", "crd", "bases")},
	}
	cfg, err := env.Start()
	if err != nil {
		t.Fatalf("start envtest: %v", err)
	}
	t.Cleanup(func() { _ = env.Stop() })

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
	// proves exact token minting count and <= 600s expiration.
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

	go func() {
		ticker := time.NewTicker(40 * time.Millisecond)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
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
	checkNodes := true
	upgradeRec := &Reconciler{
		Client:           talosProvClient,
		APIReader:        talosProvClient,
		KubeConfig:       talosProvRestCfg,
		UpgradeNamespace: "jita",
		GrantVerifier:    provARRec,
		TalosProvider:    prov,
		ClientFactory:    liveFactory,
		CheckK8sNodes:    &checkNodes,
		PollInterval:     20 * time.Millisecond,
		NodeWaitTimeout:  10 * time.Second,
	}
	prov.OnRevokeUpgrade = upgradeRec.Cancel

	assertNoBootstrapTokenSecret := func(stage string) {
		t.Helper()
		var sec corev1.Secret
		if err := admin.Get(ctx, types.NamespacedName{Namespace: "kube-system", Name: "bootstrap-token-abcdef"}, &sec); !apierrors.IsNotFound(err) {
			t.Fatalf("%s: bootstrap-token Secret must NEVER be written, got err=%v", stage, err)
		}
	}

	runApprovedUpgradeK8s := func(name, toVer string, dryRun bool, duration time.Duration) *v1alpha1.TalosUpgrade {
		t.Helper()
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
		if _, err := upgradeRec.Reconcile(ctx, ctrl.Request{NamespacedName: client.ObjectKeyFromObject(tu)}); err != nil {
			t.Fatalf("reconcile TalosUpgrade %s: %v", name, err)
		}
		var out v1alpha1.TalosUpgrade
		if err := admin.Get(ctx, client.ObjectKeyFromObject(tu), &out); err != nil {
			t.Fatal(err)
		}
		return &out
	}

	// === Scenario A: Legacy sync using REAL captured Talos 1.10.9 fixtures ===
	capturedObjs := loadCaptured1109Objects(t)
	capturedMaps := make([]map[string]any, 0, len(capturedObjs))
	for _, o := range capturedObjs {
		capturedMaps = append(capturedMaps, o.Object)
	}
	seedCOSIBootstrapManifests(t, ctx, cosiState, map[string][]map[string]any{
		"00-kubelet-bootstrapping-token": {{
			"apiVersion": "v1",
			"kind":       "Secret",
			"metadata":   map[string]any{"name": "bootstrap-token-abcdef", "namespace": "kube-system"},
			"type":       "bootstrap.kubernetes.io/token",
			"data":       map[string]any{"token-id": "YWJjZGVm", "token-secret": "MDEyMzQ1Njc4OWFiY2RlZg=="},
		}},
		"11-captured-1109": capturedMaps,
	})
	resA := runApprovedUpgradeK8s("e2e-legacy", "v1.33.1", false, 30*time.Minute)
	if resA.Status.Phase != v1alpha1.TalosUpgradePhaseSucceeded {
		t.Fatalf("Scenario A (legacy): expected Succeeded, got %s (%s)", resA.Status.Phase, resA.Status.Message)
	}
	assertNoBootstrapTokenSecret("after Scenario A")
	tokenReqMu.Lock()
	if tokenReqCount != 1 || len(tokenReqExpirations) != 1 || tokenReqExpirations[0] != 600 {
		t.Fatalf("Scenario A: expected 1 TokenRequest with 600s exp, got count=%d exps=%v", tokenReqCount, tokenReqExpirations)
	}
	tokenReqMu.Unlock()
	var dep appsv1.Deployment
	if err := admin.Get(ctx, types.NamespacedName{Namespace: "kube-system", Name: "coredns"}, &dep); err != nil {
		t.Fatalf("Scenario A: expected Deployment/coredns created: %v", err)
	}
	if got := dep.Spec.Template.Spec.Containers[0].Image; got != "registry.k8s.io/coredns/coredns:v1.12.1" {
		t.Fatalf("Scenario A: unexpected coredns image %q", got)
	}
	var invCM corev1.ConfigMap
	if err := admin.Get(ctx, types.NamespacedName{Namespace: "kube-system", Name: constants.KubernetesBootstrapManifestsInventoryName}, &invCM); !apierrors.IsNotFound(err) {
		t.Fatalf("Scenario A (legacy): expected NO SSA inventory ConfigMap, got err=%v", err)
	}

	// === Scenario B: Same-version SSA sync (Talos v1.14.8, system:talos-nodes, REAL NoPrune) ===
	fakeSrv.mu.Lock()
	fakeSrv.version = "v1.14.8"
	fakeSrv.mu.Unlock()
	mcMu.Lock()
	applyBefore := applyCfgCalls
	mcMu.Unlock()
	if err := admin.Create(ctx, &corev1.ConfigMap{
		ObjectMeta: metav1.ObjectMeta{
			Name:      "keep-me-no-prune",
			Namespace: "kube-system",
			Annotations: map[string]string{
				ssa.InventoryAnnotationKey: constants.KubernetesBootstrapManifestsInventoryName,
			},
		},
		Data: map[string]string{"keep": "true"},
	}); err != nil {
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
	}); err != nil {
		t.Fatal(err)
	}
	seedCOSIBootstrapManifests(t, ctx, cosiState, realTalosCoreDNSManifestObjects("registry.k8s.io/coredns/coredns:v1.12.2", true))
	resB := runApprovedUpgradeK8s("e2e-ssa-samever", "v1.33.1", false, 30*time.Minute)
	if resB.Status.Phase != v1alpha1.TalosUpgradePhaseSucceeded {
		t.Fatalf("Scenario B (SSA same-version): expected Succeeded, got %s (%s)", resB.Status.Phase, resB.Status.Message)
	}
	mcMu.Lock()
	applyDelta := applyCfgCalls - applyBefore
	mcMu.Unlock()
	if applyDelta != 0 {
		t.Fatalf("Scenario B (same-version): expected 0 Talos ApplyConfiguration calls, got %d", applyDelta)
	}
	assertNoBootstrapTokenSecret("after Scenario B")
	if err := admin.Get(ctx, types.NamespacedName{Namespace: "kube-system", Name: "coredns"}, &dep); err != nil {
		t.Fatal(err)
	}
	if got := dep.Spec.Template.Spec.Containers[0].Image; got != "registry.k8s.io/coredns/coredns:v1.12.2" {
		t.Fatalf("Scenario B (SSA): expected CoreDNS image updated to v1.12.2, got %q", got)
	}
	var talosNodesCR rbacv1.ClusterRole
	if err := admin.Get(ctx, types.NamespacedName{Name: "system:talos-nodes"}, &talosNodesCR); err != nil {
		t.Fatalf("Scenario B (SSA): expected ClusterRole/system:talos-nodes created: %v", err)
	}
	if err := admin.Get(ctx, types.NamespacedName{Namespace: "kube-system", Name: constants.KubernetesBootstrapManifestsInventoryName}, &invCM); err != nil {
		t.Fatalf("Scenario B (SSA): expected SSA inventory ConfigMap created: %v", err)
	}
	var keepCM corev1.ConfigMap
	if err := admin.Get(ctx, types.NamespacedName{Namespace: "kube-system", Name: "keep-me-no-prune"}, &keepCM); err != nil {
		t.Fatalf("Scenario B (NoPrune): expected keep-me-no-prune preserved: %v", err)
	}

	// === Scenario C: Unlisted / new Talos manifest fails closed ===
	withExtra := realTalosCoreDNSManifestObjects("registry.k8s.io/coredns/coredns:v1.12.2", true)
	withExtra["99-future-talos"] = []map[string]any{{
		"apiVersion": "v1",
		"kind":       "ConfigMap",
		"metadata":   map[string]any{"name": "talos-future-feature", "namespace": "kube-system"},
		"data":       map[string]any{"v": "1"},
	}}
	seedCOSIBootstrapManifests(t, ctx, cosiState, withExtra)
	resC := runApprovedUpgradeK8s("e2e-unlisted", "v1.33.1", false, 30*time.Minute)
	if resC.Status.Phase != v1alpha1.TalosUpgradePhaseFailed {
		t.Fatalf("Scenario C (unlisted manifest): expected Failed, got %s (%s)", resC.Status.Phase, resC.Status.Message)
	}
	if !strings.Contains(resC.Status.Message, "talos-future-feature") {
		t.Fatalf("Scenario C: expected failure message to name talos-future-feature, got %q", resC.Status.Message)
	}

	// === Scenario D: Live UpgradeK8s with < 10m remaining grant refuses to mint token ===
	seedCOSIBootstrapManifests(t, ctx, cosiState, realTalosCoreDNSManifestObjects("registry.k8s.io/coredns/coredns:v1.12.2", true))
	tokenReqMu.Lock()
	tokenCountBeforeD := tokenReqCount
	tokenReqMu.Unlock()
	resD := runApprovedUpgradeK8s("e2e-short-grant", "v1.33.1", false, 5*time.Minute)
	if resD.Status.Phase != v1alpha1.TalosUpgradePhaseFailed {
		t.Fatalf("Scenario D (short grant): expected Failed, got %s (%s)", resD.Status.Phase, resD.Status.Message)
	}
	if !strings.Contains(resD.Status.Message, "outlives the grant") {
		t.Fatalf("Scenario D: expected grant-outlive error, got %q", resD.Status.Message)
	}
	tokenReqMu.Lock()
	if tokenReqCount != tokenCountBeforeD {
		t.Fatalf("Scenario D: expected 0 TokenRequests for short grant, got %d", tokenReqCount-tokenCountBeforeD)
	}
	tokenReqMu.Unlock()

	// === Scenario E: Dry-run UpgradeK8s reports live-only and mints 0 tokens ===
	tokenReqMu.Lock()
	tokenCountBeforeE := tokenReqCount
	tokenReqMu.Unlock()
	resE := runApprovedUpgradeK8s("e2e-dryrun", "v1.33.1", true, 30*time.Minute)
	if resE.Status.Phase != v1alpha1.TalosUpgradePhaseSucceeded {
		t.Fatalf("Scenario E (dry-run): expected Succeeded, got %s (%s)", resE.Status.Phase, resE.Status.Message)
	}
	if !strings.Contains(resE.Status.Message, "checked and run live only") {
		t.Fatalf("Scenario E (dry-run): expected live-only manifest sync note, got %q", resE.Status.Message)
	}
	tokenReqMu.Lock()
	if tokenReqCount != tokenCountBeforeE {
		t.Fatalf("Scenario E (dry-run): expected 0 TokenRequests, got %d", tokenReqCount-tokenCountBeforeE)
	}
	tokenReqMu.Unlock()

	// Confirm jita-talos-provider itself still has zero direct write access to kube-system.
	if err := talosProvClient.Update(ctx, &keepCM); !apierrors.IsForbidden(err) {
		t.Fatalf("expected direct kube-system ConfigMap write by jita-talos-provider Forbidden, got %v", err)
	}
}
