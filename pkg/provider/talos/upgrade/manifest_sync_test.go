package upgrade

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"sync"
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

	// Read-only always allowed without calling onMutate.
	if err := doReq(http.MethodGet, "https://k8s/api/v1/namespaces/kube-system/configmaps/coredns", "", ""); err != nil {
		t.Fatalf("GET denied: %v", err)
	}
	if mutated != 0 {
		t.Fatalf("expected 0 mutations for GET, got %d", mutated)
	}

	// DELETE always denied even for allowlisted target.
	if err := doReq(http.MethodDelete, "https://k8s/api/v1/namespaces/kube-system/configmaps/coredns", "", ""); err == nil {
		t.Fatal("expected DELETE denied")
	}

	// Subresource writes always denied.
	if err := doReq(http.MethodPatch, "https://k8s/api/v1/namespaces/kube-system/configmaps/coredns/status", "application/merge-patch+json", `{}`); err == nil {
		t.Fatal("expected subresource PATCH denied")
	}

	// Secret always denied.
	if err := doReq(http.MethodPost, "https://k8s/api/v1/namespaces/kube-system/secrets", "application/json", `{"metadata":{"name":"bootstrap-token-abcdef"}}`); err == nil {
		t.Fatal("expected Secret POST denied")
	}

	// Unlisted object denied on PUT, PATCH, and POST.
	if err := doReq(http.MethodPut, "https://k8s/api/v1/namespaces/kube-system/configmaps/other", "application/json", `{}`); err == nil {
		t.Fatal("expected unlisted PUT denied")
	}
	if err := doReq(http.MethodPost, "https://k8s/api/v1/namespaces/kube-system/configmaps", "application/json", `{"metadata":{"name":"other"}}`); err == nil {
		t.Fatal("expected unlisted POST denied")
	}
	// Undecodable non-JSON/non-protobuf POST fails closed.
	if err := doReq(http.MethodPost, "https://k8s/api/v1/namespaces/kube-system/configmaps", "application/vnd.kubernetes.protobuf", "not-valid-protobuf"); err == nil {
		t.Fatal("expected invalid protobuf POST denied")
	}

	// Dry-run POST to allowlisted object allowed without calling onMutate.
	if err := doReq(http.MethodPost, "https://k8s/api/v1/namespaces/kube-system/configmaps?dryRun=All", "application/json", `{"metadata":{"name":"coredns"}}`); err != nil {
		t.Fatalf("dry-run POST to allowlisted object denied: %v", err)
	}
	if mutated != 0 {
		t.Fatalf("expected dryRun=All NOT to invoke onMutate, got %d", mutated)
	}

	// Live POST, PUT, PATCH to allowlisted object allowed and invoke onMutate.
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

	// Ensure request body was preserved for downstream RoundTripper after POST inspection.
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

	// Verify guardedClientStream.SendMsg enforces controlplane/Manifests scope
	// and single control-plane host restriction.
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
	// Remove any previously seeded manifests.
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
	manifestSyncSA := &corev1.ServiceAccount{ObjectMeta: metav1.ObjectMeta{Name: controller.TalosManifestSyncServiceAccountName, Namespace: controller.TalosManifestSyncServiceAccountNamespace}}
	for _, sa := range []*corev1.ServiceAccount{agentSA, jitaCtrlSA, talosProvSA, manifestSyncSA} {
		if err := admin.Create(ctx, sa); apierrors.IsAlreadyExists(err) {
			if err := admin.Get(ctx, client.ObjectKeyFromObject(sa), sa); err != nil {
				t.Fatal(err)
			}
		} else if err != nil {
			t.Fatal(err)
		}
	}

	// Bind shipped requester and approver roles.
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

	// Authenticate jita-controller and jita-talos-provider via REAL TokenRequest
	// JWTs so jita-controller exercises real impersonation dryRun probes and
	// jita-talos-provider mints real TokenRequest tokens for jita-talos-manifest-sync!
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
	talosProvRestCfg := mintSA("jita-system", "jita-talos-provider")
	talosProvClient, err := client.New(talosProvRestCfg, client.Options{Scheme: scheme})
	if err != nil {
		t.Fatal(err)
	}

	// Build fake TLS 1.3 Talos control-plane server with COSI state + Talos CA Secret.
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

	// Seed real Kubernetes Node + static pods for cp-1.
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

	// Start Deployment status mirror goroutine so SSA ssacli.Wait converges in envtest.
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
			// Update COSI static pod configs & mirror their version onto envtest pods.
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

	// Configure AccessCatalog & AccessProvider for UpgradeK8s.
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

	// Wire REAL jita-controller (TalosManifestSyncReconciler) + REAL jita-talos-provider!
	jitaARRec := &controller.AccessRequestReconciler{
		Client:    jitaCtrlClient,
		APIReader: jitaCtrlClient,
		Namespace: "jita",
	}
	binder := &controller.TalosManifestSyncReconciler{
		Client:          jitaCtrlClient,
		APIReader:       jitaCtrlClient,
		RestConfig:      jitaCtrlRestCfg,
		Namespace:       "jita",
		GrantVerifier:   jitaARRec,
		MaxSyncDuration: 15 * time.Minute,
	}

	// Background binder loop reacting to TalosUpgrade status changes (emulates manager watch).
	var sawBindingsActiveMu sync.Mutex
	sawBindingsActive := map[string]bool{}
	go func() {
		ticker := time.NewTicker(25 * time.Millisecond)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				var list v1alpha1.TalosUpgradeList
				if err := admin.List(ctx, &list, client.InNamespace("jita")); err != nil {
					continue
				}
				for i := range list.Items {
					item := &list.Items[i]
					_, _ = binder.Reconcile(ctx, ctrl.Request{NamespacedName: client.ObjectKeyFromObject(item)})
					bName := controller.ManifestSyncBindingName(item.UID)
					var crb rbacv1.ClusterRoleBinding
					if err := admin.Get(ctx, types.NamespacedName{Name: bName}, &crb); err == nil {
						sawBindingsActiveMu.Lock()
						sawBindingsActive[item.Name] = true
						sawBindingsActiveMu.Unlock()
					}
				}
			}
		}
	}()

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
	newReconciler := func() *Reconciler {
		r := &Reconciler{
			Client:                     talosProvClient,
			APIReader:                  talosProvClient,
			KubeConfig:                 talosProvRestCfg,
			UpgradeNamespace:           "jita",
			GrantVerifier:              provARRec,
			TalosProvider:              prov,
			ClientFactory:              liveFactory,
			CheckK8sNodes:              &checkNodes,
			PollInterval:               20 * time.Millisecond,
			NodeWaitTimeout:            10 * time.Second,
			ManifestSyncBindTimeout:    5 * time.Second,
			ManifestSyncReleaseTimeout: 5 * time.Second,
		}
		prov.OnRevokeUpgrade = r.Cancel
		return r
	}
	upgradeRec := newReconciler()

	assertNoTransientBindings := func(stage string) {
		t.Helper()
		deadline := time.Now().Add(5 * time.Second)
		for time.Now().Before(deadline) {
			var crbs rbacv1.ClusterRoleBindingList
			if err := admin.List(ctx, &crbs, client.MatchingLabels{controller.LabelTalosManifestSync: "true"}); err != nil {
				t.Fatal(err)
			}
			var rbs rbacv1.RoleBindingList
			if err := admin.List(ctx, &rbs, client.InNamespace("kube-system"), client.MatchingLabels{controller.LabelTalosManifestSync: "true"}); err != nil {
				t.Fatal(err)
			}
			if len(crbs.Items) == 0 && len(rbs.Items) == 0 {
				return
			}
			time.Sleep(30 * time.Millisecond)
		}
		t.Fatalf("%s: expected zero transient manifest-sync bindings, some still exist", stage)
	}

	assertNoBootstrapTokenSecret := func(stage string) {
		t.Helper()
		var sec corev1.Secret
		if err := admin.Get(ctx, types.NamespacedName{Namespace: "kube-system", Name: "bootstrap-token-abcdef"}, &sec); !apierrors.IsNotFound(err) {
			t.Fatalf("%s: bootstrap-token Secret must NEVER be written, got err=%v", stage, err)
		}
	}

	runApprovedLiveUpgradeK8s := func(name, toVer string) *v1alpha1.TalosUpgrade {
		t.Helper()
		tu := &v1alpha1.TalosUpgrade{
			ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: "jita"},
			Spec: v1alpha1.TalosUpgradeSpec{
				Requester:    v1alpha1.ServiceAccountReference{Namespace: "agents", Name: "upgrader"},
				RequesterUID: string(agentSA.UID),
				Operation:    v1alpha1.TalosOperationUpgradeK8s,
				UpgradeK8s:   &v1alpha1.TalosUpgradeK8sSpec{ToVersion: toVer, DryRun: false},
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
				Duration: &metav1.Duration{Duration: 30 * time.Minute},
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

	// Ensure no standing transient bindings exist before any run.
	assertNoTransientBindings("before runs")

	// === Scenario A: Legacy sync using REAL captured Talos 1.10.9 fixtures ===
	loadCaptured1109Manifests := func() map[string][]map[string]any {
		t.Helper()
		fixtureDir := filepath.Join("..", "..", "..", "controller", "testdata", "coredns-1.10.9")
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
		out := map[string][]map[string]any{
			"00-kubelet-bootstrapping-token": {{
				"apiVersion": "v1",
				"kind":       "Secret",
				"metadata":   map[string]any{"name": "bootstrap-token-abcdef", "namespace": "kube-system"},
				"type":       "bootstrap.kubernetes.io/token",
				"data":       map[string]any{"token-id": "YWJjZGVm", "token-secret": "MDEyMzQ1Njc4OWFiY2RlZg=="},
			}},
		}
		var captured []map[string]any
		for _, name := range names {
			raw, err := os.ReadFile(filepath.Join(fixtureDir, name))
			if err != nil {
				t.Fatal(err)
			}
			var obj map[string]any
			if err := json.Unmarshal(raw, &obj); err != nil {
				t.Fatalf("unmarshal %s: %v", name, err)
			}
			captured = append(captured, obj)
		}
		out["11-captured-1109"] = captured
		return out
	}
	seedCOSIBootstrapManifests(t, ctx, cosiState, loadCaptured1109Manifests())
	resA := runApprovedLiveUpgradeK8s("e2e-legacy", "v1.33.1")
	if resA.Status.Phase != v1alpha1.TalosUpgradePhaseSucceeded {
		t.Fatalf("Scenario A (legacy): expected Succeeded, got %s (%s)", resA.Status.Phase, resA.Status.Message)
	}
	if resA.Status.ManifestSync == nil || resA.Status.ManifestSync.Phase != v1alpha1.TalosManifestSyncPhaseSucceeded {
		t.Fatalf("Scenario A (legacy): expected manifestSync Succeeded, got %+v", resA.Status.ManifestSync)
	}
	assertNoTransientBindings("after Scenario A")
	assertNoBootstrapTokenSecret("after Scenario A")
	sawBindingsActiveMu.Lock()
	sawA := sawBindingsActive["e2e-legacy"]
	sawBindingsActiveMu.Unlock()
	if !sawA {
		t.Fatal("Scenario A: expected transient bindings to be observed during manifest sync")
	}
	// Verify CoreDNS Deployment and kubeconfig-in-cluster were created, and NO SSA inventory ConfigMap.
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
	// Seed a stale ConfigMap TRACKED IN the SSA inventory ConfigMap so that
	// disabling NoPrune would attempt to delete it, proving NoPrune: true works!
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
	resB := runApprovedLiveUpgradeK8s("e2e-ssa-samever", "v1.33.1")
	if resB.Status.Phase != v1alpha1.TalosUpgradePhaseSucceeded {
		t.Fatalf("Scenario B (SSA same-version): expected Succeeded, got %s (%s)", resB.Status.Phase, resB.Status.Message)
	}
	if resB.Status.ManifestSync == nil || resB.Status.ManifestSync.Phase != v1alpha1.TalosManifestSyncPhaseSucceeded {
		t.Fatalf("Scenario B (SSA): expected manifestSync Succeeded, got %+v", resB.Status.ManifestSync)
	}
	mcMu.Lock()
	applyDelta := applyCfgCalls - applyBefore
	mcMu.Unlock()
	if applyDelta != 0 {
		t.Fatalf("Scenario B (same-version): expected 0 Talos ApplyConfiguration calls, got %d", applyDelta)
	}
	assertNoTransientBindings("after Scenario B")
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

	// === Scenario C: Unlisted / new Talos manifest fails closed & cleans up bindings ===
	withExtra := realTalosCoreDNSManifestObjects("registry.k8s.io/coredns/coredns:v1.12.2", true)
	withExtra["99-future-talos"] = []map[string]any{{
		"apiVersion": "v1",
		"kind":       "ConfigMap",
		"metadata":   map[string]any{"name": "talos-future-feature", "namespace": "kube-system"},
		"data":       map[string]any{"v": "1"},
	}}
	seedCOSIBootstrapManifests(t, ctx, cosiState, withExtra)
	resC := runApprovedLiveUpgradeK8s("e2e-unlisted", "v1.33.1")
	if resC.Status.Phase != v1alpha1.TalosUpgradePhaseFailed {
		t.Fatalf("Scenario C (unlisted manifest): expected Failed, got %s (%s)", resC.Status.Phase, resC.Status.Message)
	}
	if !strings.Contains(resC.Status.Message, "talos-future-feature") {
		t.Fatalf("Scenario C: expected failure message to name talos-future-feature, got %q", resC.Status.Message)
	}
	if resC.Status.ManifestSync == nil || resC.Status.ManifestSync.Phase != v1alpha1.TalosManifestSyncPhaseFailed {
		t.Fatalf("Scenario C: expected manifestSync Failed, got %+v", resC.Status.ManifestSync)
	}
	assertNoTransientBindings("after Scenario C failure")

	// === Scenario D: Missing ValidatingAdmissionPolicy refuses binding & fails closed ===
	seedCOSIBootstrapManifests(t, ctx, cosiState, realTalosCoreDNSManifestObjects("registry.k8s.io/coredns/coredns:v1.12.2", true))
	var savedVAP admissionv1.ValidatingAdmissionPolicy
	if err := admin.Get(ctx, types.NamespacedName{Name: controller.TalosManifestSyncPolicyName}, &savedVAP); err != nil {
		t.Fatal(err)
	}
	if err := admin.Delete(ctx, &savedVAP); err != nil {
		t.Fatal(err)
	}
	resD := runApprovedLiveUpgradeK8s("e2e-missing-vap", "v1.33.1")
	if resD.Status.Phase != v1alpha1.TalosUpgradePhaseFailed {
		t.Fatalf("Scenario D (missing VAP): expected Failed, got %s (%s)", resD.Status.Phase, resD.Status.Message)
	}
	if !strings.Contains(resD.Status.Message, controller.ReasonManifestSyncPolicyMissing) {
		t.Fatalf("Scenario D: expected failure message mentioning %s, got %q", controller.ReasonManifestSyncPolicyMissing, resD.Status.Message)
	}
	assertNoTransientBindings("after Scenario D missing VAP")

	// Restore VAP for Scenario E.
	restoreVAP := &admissionv1.ValidatingAdmissionPolicy{
		ObjectMeta: metav1.ObjectMeta{Name: savedVAP.Name},
		Spec:       savedVAP.Spec,
	}
	if err := admin.Create(ctx, restoreVAP); err != nil {
		t.Fatal(err)
	}

	// === Scenario E: Crash/restart cleanup during active manifest sync ===
	crashedTU := &v1alpha1.TalosUpgrade{
		ObjectMeta: metav1.ObjectMeta{Name: "e2e-crashed", Namespace: "jita"},
		Spec: v1alpha1.TalosUpgradeSpec{
			Requester:    v1alpha1.ServiceAccountReference{Namespace: "agents", Name: "upgrader"},
			RequesterUID: string(agentSA.UID),
			Operation:    v1alpha1.TalosOperationUpgradeK8s,
			UpgradeK8s:   &v1alpha1.TalosUpgradeK8sSpec{ToVersion: "v1.33.1", DryRun: false},
		},
	}
	if err := agentClient.Create(ctx, crashedTU); err != nil {
		t.Fatal(err)
	}
	parsedCfg, err := talos.ParseConfig(ac.Spec.Grants[0])
	if err != nil {
		t.Fatal(err)
	}
	crashPlan, err := talos.ComputeUpgradePlan(crashedTU, parsedCfg)
	if err != nil {
		t.Fatal(err)
	}
	crashAR := &v1alpha1.AccessRequest{
		ObjectMeta: metav1.ObjectMeta{Name: "ar-e2e-crashed", Namespace: "jita"},
		Spec: v1alpha1.AccessRequestSpec{
			Grant:        "talos-upgrade-k8s",
			Target:       talos.FormatControllerTarget(crashedTU.Name, crashedTU.UID),
			Requester:    v1alpha1.ServiceAccountReference{Namespace: "agents", Name: "upgrader"},
			RequesterUID: string(agentSA.UID),
			Subject: v1alpha1.SubjectDetails{
				Entry:  "upgrader-sub",
				Claims: map[string]v1alpha1.ClaimRecord{"username": {Matched: "system:serviceaccount:agents:upgrader"}},
			},
			Duration: &metav1.Duration{Duration: 30 * time.Minute},
			Reason:   "crash recovery test",
		},
	}
	if err := agentClient.Create(ctx, crashAR); err != nil {
		t.Fatal(err)
	}
	if _, err := provARRec.Reconcile(ctx, ctrl.Request{NamespacedName: client.ObjectKeyFromObject(crashAR)}); err != nil {
		t.Fatal(err)
	}
	if err := approverClient.Get(ctx, client.ObjectKeyFromObject(crashAR), crashAR); err != nil {
		t.Fatal(err)
	}
	crashAR.Status.Approvals = []v1alpha1.Approval{{
		By:         "kubernetes:alice",
		RecordedBy: "alice",
		Entry:      "alice",
		At:         metav1.Now(),
		Claims:     map[string]v1alpha1.ClaimRecord{"username": {Matched: "alice"}},
		PlanDigest: crashPlan.Digest,
	}}
	if err := approverClient.Status().Update(ctx, crashAR); err != nil {
		t.Fatal(err)
	}
	if _, err := provARRec.Reconcile(ctx, ctrl.Request{NamespacedName: client.ObjectKeyFromObject(crashAR)}); err != nil {
		t.Fatal(err)
	}
	if _, err := provARRec.Reconcile(ctx, ctrl.Request{NamespacedName: client.ObjectKeyFromObject(crashAR)}); err != nil {
		t.Fatal(err)
	}
	if err := admin.Get(ctx, client.ObjectKeyFromObject(crashAR), crashAR); err != nil {
		t.Fatal(err)
	}
	// Put crashedTU into Running + DispatchedAt + Active manifestSync (as if crashed mid-sync).
	now := metav1.Now()
	if err := talosProvClient.Get(ctx, client.ObjectKeyFromObject(crashedTU), crashedTU); err != nil {
		t.Fatal(err)
	}
	crashedTU.Status.Phase = v1alpha1.TalosUpgradePhaseRunning
	crashedTU.Status.Nodes = []v1alpha1.TalosUpgradeNodeStatus{{
		Name:         "cp-1",
		Endpoint:     cpAddr,
		Phase:        v1alpha1.TalosNodePhaseUpgrading,
		DispatchedAt: &now,
	}}
	crashedTU.Status.ManifestSync = &v1alpha1.TalosManifestSyncStatus{
		Phase:     v1alpha1.TalosManifestSyncPhaseActive,
		StartedAt: &now,
	}
	if err := talosProvClient.Status().Update(ctx, crashedTU); err != nil {
		t.Fatal(err)
	}
	// Wait until background binder creates the transient bindings for crashedTU.
	bindDeadline := time.Now().Add(5 * time.Second)
	for {
		var cur v1alpha1.TalosUpgrade
		if err := admin.Get(ctx, client.ObjectKeyFromObject(crashedTU), &cur); err == nil &&
			cur.Status.ManifestSyncBinding != nil &&
			cur.Status.ManifestSyncBinding.State == v1alpha1.TalosManifestSyncBindingBound {
			break
		}
		if time.Now().After(bindDeadline) {
			t.Fatalf("Scenario E: timed out waiting for binder to bind crashedTU (binding=%+v, phase=%s)", cur.Status.ManifestSyncBinding, cur.Status.Phase)
		}
		time.Sleep(25 * time.Millisecond)
	}

	// Simulate fresh jita-talos-provider process restart reconciling crashedTU.
	restartedRec := newReconciler()
	if _, err := restartedRec.Reconcile(ctx, ctrl.Request{NamespacedName: client.ObjectKeyFromObject(crashedTU)}); err != nil {
		t.Fatalf("Scenario E: restarted reconciler error: %v", err)
	}
	var afterCrash v1alpha1.TalosUpgrade
	if err := admin.Get(ctx, client.ObjectKeyFromObject(crashedTU), &afterCrash); err != nil {
		t.Fatal(err)
	}
	if afterCrash.Status.Phase != v1alpha1.TalosUpgradePhaseFailed {
		t.Fatalf("Scenario E: expected Failed after restart, got %s (%s)", afterCrash.Status.Phase, afterCrash.Status.Message)
	}
	if afterCrash.Status.ManifestSync == nil || afterCrash.Status.ManifestSync.Phase != v1alpha1.TalosManifestSyncPhaseFailed {
		t.Fatalf("Scenario E: expected manifestSync Failed after restart, got %+v", afterCrash.Status.ManifestSync)
	}
	assertNoTransientBindings("after Scenario E restart cleanup")

	// Confirm zero standing write access remains for jita-talos-provider.
	if err := talosProvClient.Update(ctx, &keepCM); !apierrors.IsForbidden(err) {
		t.Fatalf("expected standing kube-system ConfigMap write Forbidden, got %v", err)
	}
}

// Keep unused imports check clean if metadata is needed in helper extensions.
var _ = metadata.NewIncomingContext
var _ = json.Marshal
