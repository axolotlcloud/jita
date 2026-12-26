package upgrade

import (
	"bytes"
	"context"
	"errors"
	"io"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	admissionv1 "k8s.io/api/admissionregistration/v1"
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
	"k8s.io/client-go/rest"
	"k8s.io/client-go/util/retry"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/envtest"
	metricsserver "sigs.k8s.io/controller-runtime/pkg/metrics/server"

	"github.com/axolotlcloud/jita/api/v1alpha1"
	"github.com/axolotlcloud/jita/pkg/provider"
	"github.com/axolotlcloud/jita/pkg/provider/talos"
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

	ctx := context.Background()
	admin, err := client.New(cfg, client.Options{Scheme: scheme})
	if err != nil {
		t.Fatalf("admin client: %v", err)
	}
	for _, ns := range []string{"jita", "jita-system", "kube-system", "monitoring", "agents"} {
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
		if len(roles) != 2 {
			t.Fatalf("expected 2 rendered Roles (kube-system and monitoring), got %d: %+v", len(roles), roles)
		}
		roleByNS := map[string]rbacv1.Role{}
		for _, r := range roles {
			roleByNS[r.Namespace] = r
		}
		if _, ok := roleByNS["kube-system"]; !ok {
			t.Fatalf("missing kube-system Role in %+v", roles)
		}
		if _, ok := roleByNS["monitoring"]; !ok {
			t.Fatalf("missing monitoring Role in %+v", roles)
		}
		// ClusterRole must never grant services/proxy (must stay namespace-scoped).
		for _, rule := range clusterRoles[0].Rules {
			if slices.Contains(rule.Resources, "services/proxy") {
				t.Fatalf("ClusterRole must not grant services/proxy: %+v", rule)
			}
		}
		// Every rule in the rendered kustomization must be read-only and must
		// not grant Secrets, exec, or eviction access.
		ruleSets := [][]rbacv1.PolicyRule{clusterRoles[0].Rules}
		for _, r := range roles {
			ruleSets = append(ruleSets, r.Rules)
		}
		for _, rules := range ruleSets {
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
		// Negative exec checks for BOTH CONNECT verbs (create and WebSocket get).
		if sar("create", "", "pods", "exec", "kube-system", "node-agent") {
			t.Fatal("expected pods/exec create denied")
		}
		if sar("get", "", "pods", "exec", "kube-system", "node-agent") {
			t.Fatal("expected pods/exec get (WebSocket CONNECT) denied")
		}
		if sar("get", "", "pods", "exec", "default", "test-pod") {
			t.Fatal("expected pods/exec get in default namespace denied")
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
		if !sar("list", "apps", "replicasets", "", "kube-system", "") {
			t.Fatal("expected replicasets list allowed for Deployment Pod ownership resolution")
		}
		if !sar("get", "", "services", "proxy", "monitoring", "http:prometheus-k8s:web") {
			t.Fatal("expected configured prometheus service proxy get allowed in monitoring namespace")
		}
		if sar("get", "", "services", "proxy", "default", "http:prometheus-k8s:web") {
			t.Fatal("expected same prometheus service proxy name denied in default namespace")
		}
		if sar("get", "", "services", "proxy", "kube-system", "http:prometheus-k8s:web") {
			t.Fatal("expected same prometheus service proxy name denied in kube-system namespace")
		}
		if sar("get", "", "services", "proxy", "monitoring", "other-service") {
			t.Fatal("expected unlisted service proxy get denied")
		}
	})

	t.Run("VAP denies requester status.maintenance write and provider round-trips status.maintenance", func(t *testing.T) {
		deployRoot := filepath.Join("..", "..", "..", "..", "deploy")
		applyYAMLManifests(t, ctx, admin,
			filepath.Join(deployRoot, "providers", "talos", "validatingadmissionpolicy.yaml"),
		)

		reqSA := &corev1.ServiceAccount{ObjectMeta: metav1.ObjectMeta{Name: "upgrader", Namespace: "agents"}}
		if err := admin.Create(ctx, reqSA); err != nil && !apierrors.IsAlreadyExists(err) {
			t.Fatal(err)
		}
		var provSA corev1.ServiceAccount
		if err := admin.Get(ctx, types.NamespacedName{Namespace: "jita-system", Name: "jita-talos-provider"}, &provSA); err != nil {
			t.Fatal(err)
		}

		// Populate AccessCatalog + status.providers["talos"] for the VAP paramKind.
		maintGrantCfg := makeRawJSON(t, map[string]any{
			"mode":        "controller",
			"operation":   "Reboot",
			"endpoints":   map[string]string{"cp-1": "10.0.0.1:50000"},
			"maintenance": map[string]any{},
		})
		writeGrantCfg := makeRawJSON(t, map[string]any{
			"mode":                "controller",
			"operation":           "UpgradeOS",
			"endpoints":           map[string]string{"cp-1": "10.0.0.1:50000"},
			"allowedImagePattern": `^factory\.talos\.dev/installer/abc:v1\.[0-9]+\.[0-9]+$`,
			"maxMinorStep":        1,
			"maxVersion":          "v1.12.9",
		})
		ac := &v1alpha1.AccessCatalog{
			ObjectMeta: metav1.ObjectMeta{Name: v1alpha1.DefaultAccessCatalogName},
			Spec: v1alpha1.AccessCatalogSpec{
				Subjects: []v1alpha1.Subject{{
					Name:   "upgrader-sub",
					Source: "kubernetes",
					When: []v1alpha1.ClaimCondition{{
						Claim:  "username",
						Values: []string{"system:serviceaccount:agents:upgrader"},
					}},
					Grants: []string{"talos-maintenance-check", "talos-upgrade-os"},
				}},
				Approvers: []v1alpha1.Approver{{
					Name:     "alice",
					Source:   "kubernetes",
					When:     []v1alpha1.ClaimCondition{{Claim: "username", Values: []string{"alice"}}},
					Grants:   []string{"*"},
					Subjects: []string{"*"},
				}},
				Grants: []v1alpha1.CatalogGrant{
					{
						Name:            "talos-maintenance-check",
						Provider:        talos.ProviderName,
						Target:          v1alpha1.TargetRequired,
						DefaultDuration: metav1.Duration{Duration: 15 * time.Minute},
						MaxDuration:     metav1.Duration{Duration: time.Hour},
						Config:          maintGrantCfg,
					},
					{
						Name:            "talos-upgrade-os",
						Provider:        talos.ProviderName,
						Target:          v1alpha1.TargetRequired,
						DefaultDuration: metav1.Duration{Duration: 15 * time.Minute},
						MaxDuration:     metav1.Duration{Duration: time.Hour},
						Config:          writeGrantCfg,
					},
				},
			},
		}
		if err := admin.Create(ctx, ac); err != nil && !apierrors.IsAlreadyExists(err) {
			t.Fatal(err)
		}
		if err := admin.Get(ctx, types.NamespacedName{Name: v1alpha1.DefaultAccessCatalogName}, ac); err != nil {
			t.Fatal(err)
		}
		ac.Status.Providers = map[string]v1alpha1.AccessProviderBinding{
			talos.ProviderName: {
				Username:    "system:serviceaccount:jita-system:jita-talos-provider",
				TargetModes: []v1alpha1.TargetMode{v1alpha1.TargetRequired},
			},
		}
		if err := admin.Status().Update(ctx, ac); err != nil {
			t.Fatal(err)
		}

		// Grant BOTH requester and provider RBAC to write talosupgrades/status
		// so that denial proves the real VAP (not RBAC) blocks requester writes.
		role := &rbacv1.Role{
			ObjectMeta: metav1.ObjectMeta{Name: "talosupgrade-test-writer", Namespace: "jita"},
			Rules: []rbacv1.PolicyRule{{
				APIGroups: []string{v1alpha1.GroupVersion.Group},
				Resources: []string{"talosupgrades", "talosupgrades/status"},
				Verbs:     []string{"get", "list", "create", "update", "patch"},
			}},
		}
		if err := admin.Create(ctx, role); err != nil && !apierrors.IsAlreadyExists(err) {
			t.Fatal(err)
		}
		rb := &rbacv1.RoleBinding{
			ObjectMeta: metav1.ObjectMeta{Name: "talosupgrade-test-writer", Namespace: "jita"},
			RoleRef:    rbacv1.RoleRef{APIGroup: rbacv1.GroupName, Kind: "Role", Name: role.Name},
			Subjects: []rbacv1.Subject{
				{Kind: rbacv1.ServiceAccountKind, Name: "upgrader", Namespace: "agents"},
				{Kind: rbacv1.ServiceAccountKind, Name: "jita-talos-provider", Namespace: "jita-system"},
			},
		}
		if err := admin.Create(ctx, rb); err != nil && !apierrors.IsAlreadyExists(err) {
			t.Fatal(err)
		}

		requester := clientAs(t, cfg, scheme, "system:serviceaccount:agents:upgrader", string(reqSA.UID), "system:authenticated", "system:serviceaccounts", "system:serviceaccounts:agents")
		provider := clientAs(t, cfg, scheme, "system:serviceaccount:jita-system:jita-talos-provider", string(provSA.UID), "system:authenticated", "system:serviceaccounts", "system:serviceaccounts:jita-system")

		// Wait until jita-talosupgrade VAP is active by attempting a forged create.
		deadline := time.Now().Add(10 * time.Second)
		for {
			err := requester.Create(ctx, &v1alpha1.TalosUpgrade{
				ObjectMeta: metav1.ObjectMeta{Name: "vap-probe", Namespace: "jita"},
				Spec: v1alpha1.TalosUpgradeSpec{
					Requester:    v1alpha1.ServiceAccountReference{Namespace: "agents", Name: "someone-else"},
					RequesterUID: "forged-uid",
					Operation:    v1alpha1.TalosOperationReboot,
					Nodes:        []string{"cp-1"},
					Reboot:       &v1alpha1.TalosRebootSpec{},
					Maintenance:  &v1alpha1.TalosMaintenanceSpec{DryRun: true},
				},
			})
			if err != nil && strings.Contains(err.Error(), "ValidatingAdmissionPolicy 'jita-talosupgrade'") {
				break
			}
			if err == nil {
				_ = admin.Delete(ctx, &v1alpha1.TalosUpgrade{ObjectMeta: metav1.ObjectMeta{Name: "vap-probe", Namespace: "jita"}})
			}
			if time.Now().After(deadline) {
				t.Fatalf("timed out waiting for jita-talosupgrade VAP enforcement (last err=%v)", err)
			}
			time.Sleep(50 * time.Millisecond)
		}

		mc := &v1alpha1.TalosUpgrade{
			ObjectMeta: metav1.ObjectMeta{Name: "mc-vap-roundtrip", Namespace: "jita"},
			Spec: v1alpha1.TalosUpgradeSpec{
				Requester:    v1alpha1.ServiceAccountReference{Namespace: "agents", Name: "upgrader"},
				RequesterUID: string(reqSA.UID),
				Operation:    v1alpha1.TalosOperationReboot,
				Nodes:        []string{"cp-1"},
				Reboot:       &v1alpha1.TalosRebootSpec{},
				Maintenance:  &v1alpha1.TalosMaintenanceSpec{DryRun: true},
			},
		}
		if err := requester.Create(ctx, mc); err != nil {
			t.Fatalf("requester create maintenance TalosUpgrade: %v", err)
		}

		obsStart := metav1.NewTime(time.Date(2026, 12, 21, 12, 0, 0, 0, time.UTC))
		obsEnd := metav1.NewTime(time.Date(2026, 12, 21, 12, 0, 3, 0, time.UTC))
		maintStatus := &v1alpha1.TalosMaintenanceStatus{
			Node:               "cp-1",
			ObservedAt:         obsStart,
			ObservedFinishedAt: &obsEnd,
			Predicates: []v1alpha1.TalosMaintenancePredicate{
				{
					Name:   v1alpha1.TalosMaintenancePreDisruption,
					Passed: true,
					Gates: []v1alpha1.TalosMaintenanceGate{
						{Name: "etcd-members", Result: v1alpha1.TalosGatePass, Blocking: true, Message: "3/3 voting members healthy"},
						{Name: "ceph-balancer", Result: v1alpha1.TalosGateUnknown, Blocking: false, Message: "unverified (manual runbook check)"},
					},
				},
			},
			Pods: &v1alpha1.TalosMaintenancePodSummary{
				Workloads:  2,
				Rook:       2,
				DaemonSets: 3,
				Mirror:     1,
			},
		}

		// Requester MUST be denied writing status.maintenance by the VAP.
		reqCopy := mc.DeepCopy()
		reqCopy.Status.Phase = v1alpha1.TalosUpgradePhaseSucceeded
		reqCopy.Status.Maintenance = maintStatus
		if err := requester.Status().Update(ctx, reqCopy); err == nil ||
			!strings.Contains(err.Error(), "ValidatingAdmissionPolicy 'jita-talosupgrade'") ||
			!strings.Contains(err.Error(), "only jita-talos-provider may update TalosUpgrade status") {
			t.Fatalf("expected VAP to deny requester status.maintenance write, got %v", err)
		}

		// Provider SA writes status.maintenance and it round-trips cleanly.
		provCopy := mc.DeepCopy()
		provCopy.Status.Phase = v1alpha1.TalosUpgradePhaseSucceeded
		provCopy.Status.Maintenance = maintStatus
		if err := provider.Status().Update(ctx, provCopy); err != nil {
			t.Fatalf("provider status.maintenance update failed: %v", err)
		}

		var got v1alpha1.TalosUpgrade
		if err := admin.Get(ctx, client.ObjectKeyFromObject(mc), &got); err != nil {
			t.Fatal(err)
		}
		if got.Status.Maintenance == nil || got.Status.Maintenance.Node != "cp-1" {
			t.Fatalf("unexpected round-tripped status.maintenance: %+v", got.Status.Maintenance)
		}
		if !got.Status.Maintenance.ObservedAt.Equal(&obsStart) {
			t.Fatalf("observedAt = %v, want %v", got.Status.Maintenance.ObservedAt, obsStart)
		}
		if got.Status.Maintenance.ObservedFinishedAt == nil || !got.Status.Maintenance.ObservedFinishedAt.Equal(&obsEnd) {
			t.Fatalf("observedFinishedAt = %v, want %v", got.Status.Maintenance.ObservedFinishedAt, obsEnd)
		}
		if len(got.Status.Maintenance.Predicates) != 1 || len(got.Status.Maintenance.Predicates[0].Gates) != 2 {
			t.Fatalf("unexpected round-tripped predicates: %+v", got.Status.Maintenance.Predicates)
		}
		if got.Status.Maintenance.Pods == nil || got.Status.Maintenance.Pods.Workloads != 2 || got.Status.Maintenance.Pods.Mirror != 1 {
			t.Fatalf("unexpected round-tripped pods summary: %+v", got.Status.Maintenance.Pods)
		}
	})

	t.Run("isolated maintenance controller does not block concurrent fenced write", func(t *testing.T) {
		deployRoot := filepath.Join("..", "..", "..", "..", "deploy")
		applyYAMLManifests(t, ctx, admin, filepath.Join(deployRoot, "providers", "talos", "rbac.yaml"))

		var provSA corev1.ServiceAccount
		if err := admin.Get(ctx, types.NamespacedName{Namespace: "jita-system", Name: "jita-talos-provider"}, &provSA); err != nil {
			t.Fatal(err)
		}
		var reqSA corev1.ServiceAccount
		if err := admin.Get(ctx, types.NamespacedName{Namespace: "agents", Name: "upgrader"}, &reqSA); err != nil {
			t.Fatal(err)
		}
		requester := clientAs(t, cfg, scheme, "system:serviceaccount:agents:upgrader", string(reqSA.UID), "system:authenticated", "system:serviceaccounts", "system:serviceaccounts:agents")

		// Also allow jita-talos-provider to read ServiceAccounts for requester UID checks.
		saReadRole := &rbacv1.ClusterRole{
			ObjectMeta: metav1.ObjectMeta{Name: "test-provider-sa-reader"},
			Rules: []rbacv1.PolicyRule{
				{APIGroups: []string{""}, Resources: []string{"serviceaccounts", "configmaps"}, Verbs: []string{"get", "list", "watch", "create", "update", "patch"}},
				{APIGroups: []string{""}, Resources: []string{"events"}, Verbs: []string{"create", "patch"}},
				{APIGroups: []string{"apps"}, Resources: []string{"deployments", "daemonsets", "statefulsets", "replicasets"}, Verbs: []string{"get", "list", "watch"}},
				{APIGroups: []string{"discovery.k8s.io"}, Resources: []string{"endpointslices"}, Verbs: []string{"get", "list", "watch"}},
				{APIGroups: []string{"policy"}, Resources: []string{"poddisruptionbudgets"}, Verbs: []string{"get", "list", "watch"}},
				{APIGroups: []string{"certificates.k8s.io"}, Resources: []string{"certificatesigningrequests"}, Verbs: []string{"get", "list", "watch"}},
				{APIGroups: []string{"storage.k8s.io"}, Resources: []string{"volumeattachments"}, Verbs: []string{"get", "list", "watch"}},
				{APIGroups: []string{""}, Resources: []string{"nodes", "pods", "namespaces"}, Verbs: []string{"get", "list", "watch"}},
				{APIGroups: []string{v1alpha1.GroupVersion.Group}, Resources: []string{"accessrequests", "accesscatalogs", "accessproviders", "talosupgrades", "talosupgrades/status"}, Verbs: []string{"get", "list", "watch", "update", "patch"}},
			},
		}
		if err := admin.Create(ctx, saReadRole); err != nil && !apierrors.IsAlreadyExists(err) {
			t.Fatal(err)
		}
		saReadCRB := &rbacv1.ClusterRoleBinding{
			ObjectMeta: metav1.ObjectMeta{Name: "test-provider-sa-reader"},
			RoleRef:    rbacv1.RoleRef{APIGroup: rbacv1.GroupName, Kind: "ClusterRole", Name: saReadRole.Name},
			Subjects:   []rbacv1.Subject{{Kind: rbacv1.ServiceAccountKind, Name: "jita-talos-provider", Namespace: "jita-system"}},
		}
		if err := admin.Create(ctx, saReadCRB); err != nil && !apierrors.IsAlreadyExists(err) {
			t.Fatal(err)
		}

		// Configure AccessCatalog with both a maintenance check grant and a
		// fenced UpgradeOS grant, plus accepted AccessProvider status.
		var ac v1alpha1.AccessCatalog
		if err := admin.Get(ctx, types.NamespacedName{Name: v1alpha1.DefaultAccessCatalogName}, &ac); err != nil {
			t.Fatal(err)
		}
		maintGrantCfg := makeRawJSON(t, map[string]any{
			"mode":        "controller",
			"operation":   "Reboot",
			"endpoints":   map[string]string{"cp-1": "10.0.0.1:50000"},
			"maintenance": map[string]any{},
		})
		writeGrantCfg := makeRawJSON(t, map[string]any{
			"mode":                "controller",
			"operation":           "UpgradeOS",
			"endpoints":           map[string]string{"cp-1": "10.0.0.1:50000"},
			"allowedImagePattern": `^factory\.talos\.dev/installer/abc:v1\.[0-9]+\.[0-9]+$`,
			"maxMinorStep":        1,
			"maxVersion":          "v1.12.9",
		})
		ac.Spec.Subjects = []v1alpha1.Subject{{
			Name:   "upgrader",
			Source: "kubernetes",
			When: []v1alpha1.ClaimCondition{{
				Claim:  "username",
				Values: []string{"system:serviceaccount:agents:upgrader"},
			}},
			Grants: []string{"talos-maintenance-check", "talos-upgrade-os"},
		}}
		ac.Spec.Approvers = []v1alpha1.Approver{{
			Name:     "alice",
			Source:   "kubernetes",
			When:     []v1alpha1.ClaimCondition{{Claim: "username", Values: []string{"alice"}}},
			Grants:   []string{"*"},
			Subjects: []string{"*"},
		}}
		ac.Spec.Grants = []v1alpha1.CatalogGrant{
			{
				Name:            "talos-maintenance-check",
				Provider:        talos.ProviderName,
				Target:          v1alpha1.TargetRequired,
				DefaultDuration: metav1.Duration{Duration: 15 * time.Minute},
				MaxDuration:     metav1.Duration{Duration: time.Hour},
				Config:          maintGrantCfg,
			},
			{
				Name:            "talos-upgrade-os",
				Provider:        talos.ProviderName,
				Target:          v1alpha1.TargetRequired,
				DefaultDuration: metav1.Duration{Duration: 15 * time.Minute},
				MaxDuration:     metav1.Duration{Duration: time.Hour},
				Config:          writeGrantCfg,
			},
		}
		if err := admin.Update(ctx, &ac); err != nil {
			t.Fatal(err)
		}
		if err := admin.Get(ctx, types.NamespacedName{Name: v1alpha1.DefaultAccessCatalogName}, &ac); err != nil {
			t.Fatal(err)
		}

		ap := &v1alpha1.AccessProvider{
			ObjectMeta: metav1.ObjectMeta{Name: talos.ProviderName},
			Spec: v1alpha1.AccessProviderSpec{
				ServiceAccount: v1alpha1.ServiceAccountReference{Namespace: "jita-system", Name: "jita-talos-provider"},
				Target:         v1alpha1.AccessProviderTarget{Modes: []v1alpha1.TargetMode{v1alpha1.TargetRequired}},
			},
		}
		if err := admin.Create(ctx, ap); err != nil && !apierrors.IsAlreadyExists(err) {
			t.Fatal(err)
		}
		if err := admin.Get(ctx, types.NamespacedName{Name: talos.ProviderName}, ap); err != nil {
			t.Fatal(err)
		}
		ap.Status = v1alpha1.AccessProviderStatus{
			ObservedCatalogUID:        string(ac.UID),
			ObservedCatalogGeneration: ac.Generation,
			Grants: []v1alpha1.GrantValidationStatus{
				{
					Name:               "talos-maintenance-check",
					ObservedCatalogUID: string(ac.UID),
					Conditions: []metav1.Condition{{
						Type:               v1alpha1.ConditionAccepted,
						Status:             metav1.ConditionTrue,
						Reason:             "Accepted",
						ObservedGeneration: ac.Generation,
						LastTransitionTime: metav1.Now(),
					}},
				},
				{
					Name:               "talos-upgrade-os",
					ObservedCatalogUID: string(ac.UID),
					Conditions: []metav1.Condition{{
						Type:               v1alpha1.ConditionAccepted,
						Status:             metav1.ConditionTrue,
						Reason:             "Accepted",
						ObservedGeneration: ac.Generation,
						LastTransitionTime: metav1.Now(),
					}},
				},
			},
		}
		if err := admin.Status().Update(ctx, ap); err != nil {
			t.Fatal(err)
		}

		// Ensure cp-1 node is Ready with matching InternalIP 10.0.0.1.
		var node corev1.Node
		if err := admin.Get(ctx, types.NamespacedName{Name: "cp-1"}, &node); err != nil {
			t.Fatal(err)
		}
		node.Status.Conditions = []corev1.NodeCondition{{Type: corev1.NodeReady, Status: corev1.ConditionTrue}}
		node.Status.Addresses = []corev1.NodeAddress{{Type: corev1.NodeInternalIP, Address: "10.0.0.1"}}
		if err := admin.Status().Update(ctx, &node); err != nil {
			t.Fatal(err)
		}

		// Start a real controller-runtime Manager impersonating jita-talos-provider
		// with SetupWithManager, which registers the serialized write controller
		// and the isolated read-only maintenance-check controller.
		provCfg := rest.CopyConfig(cfg)
		provCfg.Impersonate = rest.ImpersonationConfig{
			UserName: "system:serviceaccount:jita-system:jita-talos-provider",
			UID:      string(provSA.UID),
			Groups:   []string{"system:authenticated", "system:serviceaccounts", "system:serviceaccounts:jita-system"},
		}
		mgr, err := ctrl.NewManager(provCfg, ctrl.Options{
			Scheme:  scheme,
			Metrics: metricsserver.Options{BindAddress: "0"},
		})
		if err != nil {
			t.Fatalf("NewManager: %v", err)
		}

		maintEntered := make(chan struct{})
		releaseMaint := make(chan struct{})
		var enterOnce sync.Once

		cluster := &fakeTalosCluster{
			versions:   map[string]string{"10.0.0.1:50000": "v1.11.5"},
			bootIDs:    map[string]string{"10.0.0.1:50000": "boot-1-cp1"},
			etcdHealth: EtcdHealth{Members: 3, HealthyMembers: 3},
			serviceErr: map[string]error{},
			etcdHealthHook: func(ctx context.Context, _ []string) (EtcdHealth, error) {
				// Block ONLY when the maintenance check calls EtcdHealth (os:reader
				// during maintenance check); the UpgradeOS path also calls EtcdHealth
				// before dispatching, so gate blocking via LogProber instead!
				return EtcdHealth{Members: 3, HealthyMembers: 3}, nil
			},
		}
		// Ensure a Ready, DaemonSet-owned kube-system pod exists on cp-1 so
		// gateTargetKubeletTLS invokes LogProber.
		isController := true
		dsPod := &corev1.Pod{
			ObjectMeta: metav1.ObjectMeta{
				Name:      "kube-proxy-cp-1",
				Namespace: "kube-system",
				OwnerReferences: []metav1.OwnerReference{{
					APIVersion: "apps/v1",
					Kind:       "DaemonSet",
					Name:       "kube-proxy",
					UID:        "ds-uid-kp",
					Controller: &isController,
				}},
			},
			Spec: corev1.PodSpec{
				NodeName:   "cp-1",
				Containers: []corev1.Container{{Name: "kube-proxy", Image: "registry.k8s.io/kube-proxy:v1.33.0"}},
			},
		}
		if err := admin.Create(ctx, dsPod); err != nil && !apierrors.IsAlreadyExists(err) {
			t.Fatal(err)
		}
		if err := admin.Get(ctx, client.ObjectKeyFromObject(dsPod), dsPod); err != nil {
			t.Fatal(err)
		}
		dsPod.Status.Phase = corev1.PodRunning
		dsPod.Status.Conditions = []corev1.PodCondition{{Type: corev1.PodReady, Status: corev1.ConditionTrue}}
		if err := admin.Status().Update(ctx, dsPod); err != nil {
			t.Fatal(err)
		}

		rec := &Reconciler{
			Client:           mgr.GetClient(),
			APIReader:        mgr.GetAPIReader(),
			UpgradeNamespace: "jita",
			ClientFactory:    cluster,
			LogProber: maintenanceLogProber{fn: func(ctx context.Context, _, _, _ string) error {
				enterOnce.Do(func() { close(maintEntered) })
				select {
				case <-releaseMaint:
					return nil
				case <-ctx.Done():
					return ctx.Err()
				}
			}},
			Clock:           time.Now,
			PollInterval:    20 * time.Millisecond,
			NodeWaitTimeout: 5 * time.Second,
		}
		if err := rec.SetupWithManager(mgr); err != nil {
			t.Fatalf("SetupWithManager: %v", err)
		}

		mgrCtx, cancelMgr := context.WithCancel(ctx)
		mgrDone := make(chan error, 1)
		go func() { mgrDone <- mgr.Start(mgrCtx) }()
		t.Cleanup(func() {
			cancelMgr()
			if err := <-mgrDone; err != nil {
				t.Errorf("manager exited with error: %v", err)
			}
		})
		if !mgr.GetCache().WaitForCacheSync(mgrCtx) {
			t.Fatal("manager cache did not sync")
		}

		providerClient := clientAs(t, cfg, scheme, "system:serviceaccount:jita-system:jita-talos-provider", string(provSA.UID), "system:authenticated", "system:serviceaccounts", "system:serviceaccounts:jita-system")
		talosProv := &talos.Provider{Client: providerClient, APIReader: providerClient, UpgradeNamespace: "jita"}
		grant := func(gctx provider.GrantContext) error {
			// A worker can record WaitingForApproval between Grant's GET and status update.
			return retry.RetryOnConflict(retry.DefaultRetry, func() error { return talosProv.Grant(ctx, gctx) })
		}

		// Create the maintenance check + granted AccessRequest and wait until
		// its worker is actively blocked inside LogProber.
		tuMaint := &v1alpha1.TalosUpgrade{
			ObjectMeta: metav1.ObjectMeta{Name: "mc-blocked", Namespace: "jita"},
			Spec: v1alpha1.TalosUpgradeSpec{
				Requester:    v1alpha1.ServiceAccountReference{Namespace: "agents", Name: "upgrader"},
				RequesterUID: string(reqSA.UID),
				Operation:    v1alpha1.TalosOperationReboot,
				Nodes:        []string{"cp-1"},
				Reboot:       &v1alpha1.TalosRebootSpec{},
				Maintenance:  &v1alpha1.TalosMaintenanceSpec{DryRun: true},
			},
		}
		if err := requester.Create(ctx, tuMaint); err != nil {
			t.Fatal(err)
		}
		parsedMaint, err := talos.ParseConfig(ac.Spec.Grants[0])
		if err != nil {
			t.Fatal(err)
		}
		maintPlan, err := talos.ComputeUpgradePlan(tuMaint, parsedMaint)
		if err != nil {
			t.Fatal(err)
		}
		now := metav1.Now()
		exp := metav1.NewTime(now.Add(15 * time.Minute))
		arMaint := &v1alpha1.AccessRequest{
			ObjectMeta: metav1.ObjectMeta{Name: "ar-mc-blocked", Namespace: "jita"},
			Spec: v1alpha1.AccessRequestSpec{
				Requester:    v1alpha1.ServiceAccountReference{Namespace: "agents", Name: "upgrader"},
				RequesterUID: string(reqSA.UID),
				Subject: v1alpha1.SubjectDetails{
					Entry:  "upgrader",
					Claims: map[string]v1alpha1.ClaimRecord{"username": {Matched: "system:serviceaccount:agents:upgrader"}},
				},
				Grant:    "talos-maintenance-check",
				Target:   tuMaint.Name + "@" + string(tuMaint.UID),
				Duration: &metav1.Duration{Duration: 15 * time.Minute},
				Reason:   "blocked maintenance check",
			},
		}
		if err := admin.Create(ctx, arMaint); err != nil {
			t.Fatal(err)
		}
		arMaint.Status = v1alpha1.AccessRequestStatus{
			Phase:     v1alpha1.PhaseGranted,
			Provider:  talos.ProviderName,
			GrantRef:  talos.ControllerGrantRef(tuMaint.Namespace, tuMaint.Name, tuMaint.UID),
			GrantedAt: &now,
			ExpiresAt: &exp,
			Approvals: []v1alpha1.Approval{{
				By:         "kubernetes:alice",
				RecordedBy: "alice",
				Entry:      "alice",
				At:         now,
				Claims:     map[string]v1alpha1.ClaimRecord{"username": {Matched: "alice"}},
				PlanDigest: maintPlan.Digest,
			}},
		}
		if err := admin.Status().Update(ctx, arMaint); err != nil {
			t.Fatal(err)
		}
		if err := grant(provider.GrantContext{Request: arMaint, Grant: ac.Spec.Grants[0], ExpiresAt: exp.Time}); err != nil {
			t.Fatalf("talosProv.Grant(maint): %v", err)
		}

		select {
		case <-maintEntered:
		case <-time.After(10 * time.Second):
			var cur v1alpha1.TalosUpgrade
			_ = admin.Get(ctx, client.ObjectKeyFromObject(tuMaint), &cur)
			t.Fatalf("timed out waiting for maintenance check to enter blocked source; status=%+v", cur.Status)
		}

		// While the maintenance check is still blocked, create a fenced
		// UpgradeOS + granted AccessRequest and verify it completes Succeeded!
		tuWrite := &v1alpha1.TalosUpgrade{
			ObjectMeta: metav1.ObjectMeta{Name: "write-concurrent", Namespace: "jita"},
			Spec: v1alpha1.TalosUpgradeSpec{
				Requester:    v1alpha1.ServiceAccountReference{Namespace: "agents", Name: "upgrader"},
				RequesterUID: string(reqSA.UID),
				Operation:    v1alpha1.TalosOperationUpgradeOS,
				Nodes:        []string{"cp-1"},
				UpgradeOS:    &v1alpha1.TalosUpgradeOSSpec{Image: "factory.talos.dev/installer/abc:v1.12.0"},
			},
		}
		if err := requester.Create(ctx, tuWrite); err != nil {
			t.Fatal(err)
		}
		parsedWrite, err := talos.ParseConfig(ac.Spec.Grants[1])
		if err != nil {
			t.Fatal(err)
		}
		writePlan, err := talos.ComputeUpgradePlan(tuWrite, parsedWrite)
		if err != nil {
			t.Fatal(err)
		}
		arWrite := &v1alpha1.AccessRequest{
			ObjectMeta: metav1.ObjectMeta{Name: "ar-write-concurrent", Namespace: "jita"},
			Spec: v1alpha1.AccessRequestSpec{
				Requester:    v1alpha1.ServiceAccountReference{Namespace: "agents", Name: "upgrader"},
				RequesterUID: string(reqSA.UID),
				Subject: v1alpha1.SubjectDetails{
					Entry:  "upgrader",
					Claims: map[string]v1alpha1.ClaimRecord{"username": {Matched: "system:serviceaccount:agents:upgrader"}},
				},
				Grant:    "talos-upgrade-os",
				Target:   tuWrite.Name + "@" + string(tuWrite.UID),
				Duration: &metav1.Duration{Duration: 15 * time.Minute},
				Reason:   "concurrent fenced write",
			},
		}
		if err := admin.Create(ctx, arWrite); err != nil {
			t.Fatal(err)
		}
		arWrite.Status = v1alpha1.AccessRequestStatus{
			Phase:     v1alpha1.PhaseGranted,
			Provider:  talos.ProviderName,
			GrantRef:  talos.ControllerGrantRef(tuWrite.Namespace, tuWrite.Name, tuWrite.UID),
			GrantedAt: &now,
			ExpiresAt: &exp,
			Approvals: []v1alpha1.Approval{{
				By:         "kubernetes:alice",
				RecordedBy: "alice",
				Entry:      "alice",
				At:         now,
				Claims:     map[string]v1alpha1.ClaimRecord{"username": {Matched: "alice"}},
				PlanDigest: writePlan.Digest,
			}},
		}
		if err := admin.Status().Update(ctx, arWrite); err != nil {
			t.Fatal(err)
		}
		if err := grant(provider.GrantContext{Request: arWrite, Grant: ac.Spec.Grants[1], ExpiresAt: exp.Time}); err != nil {
			t.Fatalf("talosProv.Grant(write): %v", err)
		}

		// Wait for the fenced write to reach Succeeded while maintenance is STILL blocked.
		writeDeadline := time.Now().Add(10 * time.Second)
		for {
			var got v1alpha1.TalosUpgrade
			if err := admin.Get(ctx, client.ObjectKeyFromObject(tuWrite), &got); err == nil && got.Status.Phase == v1alpha1.TalosUpgradePhaseSucceeded {
				break
			}
			if time.Now().After(writeDeadline) {
				var got v1alpha1.TalosUpgrade
				_ = admin.Get(ctx, client.ObjectKeyFromObject(tuWrite), &got)
				t.Fatalf("fenced write did not complete while maintenance check was blocked (phase=%s msg=%q)", got.Status.Phase, got.Status.Message)
			}
			time.Sleep(50 * time.Millisecond)
		}

		// Unblock the maintenance check and verify it also completes Succeeded.
		close(releaseMaint)
		maintDeadline := time.Now().Add(10 * time.Second)
		for {
			var got v1alpha1.TalosUpgrade
			if err := admin.Get(ctx, client.ObjectKeyFromObject(tuMaint), &got); err == nil && got.Status.Phase == v1alpha1.TalosUpgradePhaseSucceeded {
				break
			}
			if time.Now().After(maintDeadline) {
				var got v1alpha1.TalosUpgrade
				_ = admin.Get(ctx, client.ObjectKeyFromObject(tuMaint), &got)
				t.Fatalf("maintenance check did not complete after unblock (phase=%s msg=%q)", got.Status.Phase, got.Status.Message)
			}
			time.Sleep(50 * time.Millisecond)
		}
	})
}
