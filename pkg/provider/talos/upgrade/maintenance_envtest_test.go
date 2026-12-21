package upgrade

import (
	"bytes"
	"context"
	"errors"
	"io"
	"path/filepath"
	"strings"
	"testing"

	appsv1 "k8s.io/api/apps/v1"
	authzv1 "k8s.io/api/authorization/v1"
	corev1 "k8s.io/api/core/v1"
	rbacv1 "k8s.io/api/rbac/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	k8syaml "k8s.io/apimachinery/pkg/util/yaml"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/envtest"

	"github.com/axolotlcloud/jita/api/v1alpha1"
)

func applyRenderedRBAC(t *testing.T, ctx context.Context, c client.Client, raw []byte) ([]rbacv1.ClusterRole, []rbacv1.Role) {
	t.Helper()
	dec := k8syaml.NewYAMLOrJSONDecoder(bytes.NewReader(raw), 4096)
	var clusterRoles []rbacv1.ClusterRole
	var roles []rbacv1.Role
	for {
		var u unstructured.Unstructured
		err := dec.Decode(&u)
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			t.Fatalf("decode kustomize render: %v", err)
		}
		if len(u.Object) == 0 {
			continue
		}
		switch u.GetKind() {
		case "ClusterRole":
			var obj rbacv1.ClusterRole
			if err := runtime.DefaultUnstructuredConverter.FromUnstructured(u.Object, &obj); err != nil {
				t.Fatalf("convert ClusterRole: %v", err)
			}
			if err := c.Create(ctx, &obj); err != nil && !apierrors.IsAlreadyExists(err) {
				t.Fatalf("create ClusterRole %s: %v", obj.Name, err)
			}
			clusterRoles = append(clusterRoles, obj)
		case "ClusterRoleBinding":
			var obj rbacv1.ClusterRoleBinding
			if err := runtime.DefaultUnstructuredConverter.FromUnstructured(u.Object, &obj); err != nil {
				t.Fatalf("convert ClusterRoleBinding: %v", err)
			}
			if err := c.Create(ctx, &obj); err != nil && !apierrors.IsAlreadyExists(err) {
				t.Fatalf("create ClusterRoleBinding %s: %v", obj.Name, err)
			}
		case "Role":
			var obj rbacv1.Role
			if err := runtime.DefaultUnstructuredConverter.FromUnstructured(u.Object, &obj); err != nil {
				t.Fatalf("convert Role: %v", err)
			}
			if err := c.Create(ctx, &obj); err != nil && !apierrors.IsAlreadyExists(err) {
				t.Fatalf("create Role %s/%s: %v", obj.Namespace, obj.Name, err)
			}
			roles = append(roles, obj)
		case "RoleBinding":
			var obj rbacv1.RoleBinding
			if err := runtime.DefaultUnstructuredConverter.FromUnstructured(u.Object, &obj); err != nil {
				t.Fatalf("convert RoleBinding: %v", err)
			}
			if err := c.Create(ctx, &obj); err != nil && !apierrors.IsAlreadyExists(err) {
				t.Fatalf("create RoleBinding %s/%s: %v", obj.Namespace, obj.Name, err)
			}
		default:
			t.Fatalf("unexpected rendered manifest kind %q", u.GetKind())
		}
	}
	return clusterRoles, roles
}

func TestTalosMaintenanceEnvtestCRDAndRBAC(t *testing.T) {
	scheme := runtime.NewScheme()
	for _, add := range []func(*runtime.Scheme) error{
		corev1.AddToScheme,
		appsv1.AddToScheme,
		rbacv1.AddToScheme,
		authzv1.AddToScheme,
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

	ctx := context.Background()
	admin, err := client.New(cfg, client.Options{Scheme: scheme})
	if err != nil {
		t.Fatalf("admin client: %v", err)
	}
	for _, ns := range []string{"jita", "jita-system", "kube-system"} {
		if err := admin.Create(ctx, &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: ns}}); err != nil && !apierrors.IsAlreadyExists(err) {
			t.Fatalf("create namespace %s: %v", ns, err)
		}
	}

	t.Run("CRD CEL validation for spec.maintenance", func(t *testing.T) {
		valid := []*v1alpha1.TalosUpgrade{
			{
				ObjectMeta: metav1.ObjectMeta{Name: "mc-valid", Namespace: "jita"},
				Spec: v1alpha1.TalosUpgradeSpec{
					Requester:    v1alpha1.ServiceAccountReference{Namespace: "agents", Name: "upgrader"},
					RequesterUID: "sa-uid-1",
					Operation:    v1alpha1.TalosOperationReboot,
					Nodes:        []string{"cp-1"},
					Reboot:       &v1alpha1.TalosRebootSpec{},
					Maintenance:  &v1alpha1.TalosMaintenanceSpec{DryRun: true},
				},
			},
			{
				ObjectMeta: metav1.ObjectMeta{Name: "reboot-multinode", Namespace: "jita"},
				Spec: v1alpha1.TalosUpgradeSpec{
					Requester:    v1alpha1.ServiceAccountReference{Namespace: "agents", Name: "upgrader"},
					RequesterUID: "sa-uid-1",
					Operation:    v1alpha1.TalosOperationReboot,
					Nodes:        []string{"cp-1", "cp-2"},
					Reboot:       &v1alpha1.TalosRebootSpec{},
				},
			},
		}
		for _, obj := range valid {
			if err := admin.Create(ctx, obj); err != nil {
				t.Fatalf("expected %s accepted by CRD CEL, got %v", obj.Name, err)
			}
		}

		invalid := map[string]struct {
			tu   *v1alpha1.TalosUpgrade
			want string
		}{
			"dryRun false": {
				tu: &v1alpha1.TalosUpgrade{
					ObjectMeta: metav1.ObjectMeta{Name: "mc-dryrun-false", Namespace: "jita"},
					Spec: v1alpha1.TalosUpgradeSpec{
						Requester:    v1alpha1.ServiceAccountReference{Namespace: "agents", Name: "upgrader"},
						RequesterUID: "sa-uid-1",
						Operation:    v1alpha1.TalosOperationReboot,
						Nodes:        []string{"cp-1"},
						Reboot:       &v1alpha1.TalosRebootSpec{},
						Maintenance:  &v1alpha1.TalosMaintenanceSpec{DryRun: false},
					},
				},
				want: "only dryRun: true is supported",
			},
			"two nodes": {
				tu: &v1alpha1.TalosUpgrade{
					ObjectMeta: metav1.ObjectMeta{Name: "mc-two-nodes", Namespace: "jita"},
					Spec: v1alpha1.TalosUpgradeSpec{
						Requester:    v1alpha1.ServiceAccountReference{Namespace: "agents", Name: "upgrader"},
						RequesterUID: "sa-uid-1",
						Operation:    v1alpha1.TalosOperationReboot,
						Nodes:        []string{"cp-1", "cp-2"},
						Reboot:       &v1alpha1.TalosRebootSpec{},
						Maintenance:  &v1alpha1.TalosMaintenanceSpec{DryRun: true},
					},
				},
				want: "maintenance requires operation Reboot and exactly one node",
			},
			"UpgradeOS operation": {
				tu: &v1alpha1.TalosUpgrade{
					ObjectMeta: metav1.ObjectMeta{Name: "mc-upgrade-os", Namespace: "jita"},
					Spec: v1alpha1.TalosUpgradeSpec{
						Requester:    v1alpha1.ServiceAccountReference{Namespace: "agents", Name: "upgrader"},
						RequesterUID: "sa-uid-1",
						Operation:    v1alpha1.TalosOperationUpgradeOS,
						Nodes:        []string{"cp-1"},
						UpgradeOS:    &v1alpha1.TalosUpgradeOSSpec{Image: "factory.talos.dev/installer/abc:v1.12.0"},
						Maintenance:  &v1alpha1.TalosMaintenanceSpec{DryRun: true},
					},
				},
				want: "maintenance requires operation Reboot and exactly one node",
			},
			"EtcdSnapshot operation": {
				tu: &v1alpha1.TalosUpgrade{
					ObjectMeta: metav1.ObjectMeta{Name: "mc-etcd-snapshot", Namespace: "jita"},
					Spec: v1alpha1.TalosUpgradeSpec{
						Requester:    v1alpha1.ServiceAccountReference{Namespace: "agents", Name: "upgrader"},
						RequesterUID: "sa-uid-1",
						Operation:    v1alpha1.TalosOperationEtcdSnapshot,
						Nodes:        []string{"cp-1"},
						EtcdSnapshot: &v1alpha1.TalosEtcdSnapshotSpec{},
						Maintenance:  &v1alpha1.TalosMaintenanceSpec{DryRun: true},
					},
				},
				want: "maintenance requires operation Reboot and exactly one node",
			},
		}
		for name, tc := range invalid {
			err := admin.Create(ctx, tc.tu)
			if !apierrors.IsInvalid(err) {
				t.Fatalf("expected CRD CEL to reject %s, got %v", name, err)
			}
			if !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("expected CRD CEL rejection for %s to contain %q, got %v", name, tc.want, err)
			}
		}
	})

	t.Run("read-only RBAC kustomization", func(t *testing.T) {
		rbacDir := filepath.Join("..", "..", "..", "..", "deploy", "providers", "talos", "maintenance-check")
		clusterRoles, roles := applyRenderedRBAC(t, ctx, admin, renderKustomizeDir(t, rbacDir))
		if len(clusterRoles) != 1 || clusterRoles[0].Name != "jita-talos-provider-maintenance-check" {
			t.Fatalf("unexpected rendered ClusterRoles: %+v", clusterRoles)
		}
		if len(roles) != 1 || roles[0].Name != "jita-talos-provider-maintenance-check" || roles[0].Namespace != "kube-system" {
			t.Fatalf("unexpected rendered Roles: %+v", roles)
		}
		// Every rule in the rendered kustomization must be read-only and must
		// not grant Secrets, exec, or eviction access.
		for _, rules := range [][]rbacv1.PolicyRule{clusterRoles[0].Rules, roles[0].Rules} {
			for _, rule := range rules {
				for _, verb := range rule.Verbs {
					if verb != "get" && verb != "list" {
						t.Fatalf("maintenance-check RBAC grants non-read-only verb %q in %+v", verb, rule)
					}
				}
				for _, res := range rule.Resources {
					switch res {
					case "secrets", "pods/exec", "pods/eviction", "pods/attach", "pods/portforward":
						t.Fatalf("maintenance-check RBAC grants forbidden resource %q in %+v", res, rule)
					}
				}
			}
		}

		sa := &corev1.ServiceAccount{ObjectMeta: metav1.ObjectMeta{Name: "jita-talos-provider", Namespace: "jita-system"}}
		if err := admin.Create(ctx, sa); err != nil && !apierrors.IsAlreadyExists(err) {
			t.Fatal(err)
		}
		node := &corev1.Node{ObjectMeta: metav1.ObjectMeta{Name: "cp-1"}}
		if err := admin.Create(ctx, node); err != nil {
			t.Fatal(err)
		}
		pod := func(ns, name string) *corev1.Pod {
			return &corev1.Pod{
				ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: ns},
				Spec: corev1.PodSpec{
					Containers: []corev1.Container{{Name: "main", Image: "busybox"}},
				},
			}
		}
		if err := admin.Create(ctx, pod("default", "test-pod")); err != nil {
			t.Fatal(err)
		}
		if err := admin.Create(ctx, pod("kube-system", "node-agent")); err != nil {
			t.Fatal(err)
		}
		if err := admin.Create(ctx, &corev1.Secret{
			ObjectMeta: metav1.ObjectMeta{Name: "jita-talos-ca", Namespace: "jita-system"},
			Type:       corev1.SecretTypeOpaque,
			Data:       map[string][]byte{"tls.key": []byte("sensitive")},
		}); err != nil {
			t.Fatal(err)
		}

		const providerUser = "system:serviceaccount:jita-system:jita-talos-provider"
		providerGroups := []string{"system:authenticated", "system:serviceaccounts", "system:serviceaccounts:jita-system"}
		provider := clientAs(t, cfg, scheme, providerUser, string(sa.UID), providerGroups...)

		// Allowed reads.
		var nodes corev1.NodeList
		if err := provider.List(ctx, &nodes); err != nil {
			t.Fatalf("expected nodes list allowed, got %v", err)
		}
		var pods corev1.PodList
		if err := provider.List(ctx, &pods); err != nil {
			t.Fatalf("expected pods list allowed, got %v", err)
		}
		var namespaces corev1.NamespaceList
		if err := provider.List(ctx, &namespaces); err != nil {
			t.Fatalf("expected namespaces list allowed, got %v", err)
		}
		var gotNode corev1.Node
		if err := provider.Get(ctx, types.NamespacedName{Name: "cp-1"}, &gotNode); err != nil {
			t.Fatalf("expected node get allowed, got %v", err)
		}
		var gotPod corev1.Pod
		if err := provider.Get(ctx, types.NamespacedName{Namespace: "kube-system", Name: "node-agent"}, &gotPod); err != nil {
			t.Fatalf("expected pod get allowed, got %v", err)
		}

		// Denied writes and sensitive reads.
		if err := provider.Create(ctx, &corev1.ConfigMap{
			ObjectMeta: metav1.ObjectMeta{Name: "write-attempt", Namespace: "kube-system"},
		}); !apierrors.IsForbidden(err) {
			t.Fatalf("expected ConfigMap create Forbidden, got %v", err)
		}
		gotNode.Labels = map[string]string{"write-attempt": "true"}
		if err := provider.Update(ctx, &gotNode); !apierrors.IsForbidden(err) {
			t.Fatalf("expected Node update Forbidden, got %v", err)
		}
		if err := provider.Create(ctx, pod("default", "new-pod")); !apierrors.IsForbidden(err) {
			t.Fatalf("expected Pod create Forbidden, got %v", err)
		}
		if err := provider.Delete(ctx, &corev1.Pod{ObjectMeta: metav1.ObjectMeta{Name: "test-pod", Namespace: "default"}}); !apierrors.IsForbidden(err) {
			t.Fatalf("expected Pod delete Forbidden, got %v", err)
		}
		var gotSecret corev1.Secret
		if err := provider.Get(ctx, types.NamespacedName{Namespace: "jita-system", Name: "jita-talos-ca"}, &gotSecret); !apierrors.IsForbidden(err) {
			t.Fatalf("expected Secret get Forbidden, got %v", err)
		}
		var secrets corev1.SecretList
		if err := provider.List(ctx, &secrets); !apierrors.IsForbidden(err) {
			t.Fatalf("expected Secret list Forbidden, got %v", err)
		}

		sar := func(verb, group, resource, subresource, namespace, name string) bool {
			t.Helper()
			review := &authzv1.SubjectAccessReview{Spec: authzv1.SubjectAccessReviewSpec{
				User:   providerUser,
				Groups: providerGroups,
				UID:    string(sa.UID),
				ResourceAttributes: &authzv1.ResourceAttributes{
					Verb:        verb,
					Group:       group,
					Resource:    resource,
					Subresource: subresource,
					Namespace:   namespace,
					Name:        name,
				},
			}}
			if err := admin.Create(ctx, review); err != nil {
				t.Fatalf("SubjectAccessReview: %v", err)
			}
			return review.Status.Allowed
		}
		if !sar("get", "", "pods", "log", "kube-system", "node-agent") {
			t.Fatal("expected kube-system pods/log get allowed")
		}
		if sar("get", "", "pods", "log", "default", "test-pod") {
			t.Fatal("expected pods/log get outside kube-system denied")
		}
		if sar("create", "", "pods", "exec", "kube-system", "node-agent") {
			t.Fatal("expected pods/exec create denied")
		}
		if sar("create", "", "pods", "eviction", "default", "test-pod") {
			t.Fatal("expected pods/eviction create denied")
		}
		if !sar("get", "apps", "deployments", "", "kube-system", "coredns") {
			t.Fatal("expected deployments get allowed")
		}
		if sar("list", "apps", "deployments", "", "kube-system", "") {
			t.Fatal("expected deployments list denied")
		}
		if !sar("get", "", "services", "proxy", "monitoring", "http:prometheus-k8s:web") {
			t.Fatal("expected configured prometheus service proxy get allowed")
		}
		if sar("get", "", "services", "proxy", "monitoring", "other-service") {
			t.Fatal("expected unlisted service proxy get denied")
		}
	})
}
