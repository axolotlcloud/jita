package upgrade

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"path/filepath"
	"strings"
	"testing"
	"time"

	authenticationv1 "k8s.io/api/authentication/v1"
	authzv1 "k8s.io/api/authorization/v1"
	corev1 "k8s.io/api/core/v1"
	policyv1 "k8s.io/api/policy/v1"
	rbacv1 "k8s.io/api/rbac/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"
	k8syaml "k8s.io/apimachinery/pkg/util/yaml"
	"k8s.io/client-go/dynamic"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/rest"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/envtest"

	"github.com/axolotlcloud/jita/api/v1alpha1"
	"github.com/axolotlcloud/jita/pkg/controller"
	"github.com/axolotlcloud/jita/pkg/provider"
	"github.com/axolotlcloud/jita/pkg/provider/talos"
	"github.com/axolotlcloud/jita/pkg/provider/talos/maintenance"
)

var vmimGVR = schema.GroupVersionResource{Group: "kubevirt.io", Version: "v1", Resource: "virtualmachineinstancemigrations"}

const drainPolicyDenial = "ValidatingAdmissionPolicy 'jita-talos-node-drain'"

// applyRendered creates every object in a rendered manifest stream.
func applyRendered(t *testing.T, ctx context.Context, dyn dynamic.Interface, raw []byte, include func(*unstructured.Unstructured) bool) {
	t.Helper()
	dec := k8syaml.NewYAMLOrJSONDecoder(bytes.NewReader(raw), 4096)
	for {
		var u unstructured.Unstructured
		if err := dec.Decode(&u.Object); err != nil {
			if errors.Is(err, io.EOF) {
				return
			}
			t.Fatalf("decode rendered manifest: %v", err)
		}
		if len(u.Object) == 0 || !include(&u) {
			continue
		}
		gvr := renderedGVR(u.GroupVersionKind())
		var ri dynamic.ResourceInterface = dyn.Resource(gvr)
		if ns := u.GetNamespace(); ns != "" {
			ri = dyn.Resource(gvr).Namespace(ns)
		}
		if _, err := ri.Create(ctx, &u, metav1.CreateOptions{}); err != nil && !apierrors.IsAlreadyExists(err) {
			t.Fatalf("create %s %s: %v", u.GetKind(), u.GetName(), err)
		}
	}
}

func renderedGVR(gvk schema.GroupVersionKind) schema.GroupVersionResource {
	plural := map[string]string{
		"ServiceAccount":                   "serviceaccounts",
		"ClusterRole":                      "clusterroles",
		"ClusterRoleBinding":               "clusterrolebindings",
		"Role":                             "roles",
		"RoleBinding":                      "rolebindings",
		"ValidatingAdmissionPolicy":        "validatingadmissionpolicies",
		"ValidatingAdmissionPolicyBinding": "validatingadmissionpolicybindings",
	}[gvk.Kind]
	return gvk.GroupVersion().WithResource(plural)
}

func isDrainPolicyDenial(err error, message string) bool {
	return err != nil && strings.Contains(err.Error(), drainPolicyDenial) && strings.Contains(err.Error(), message)
}

func isRBACForbidden(err error) bool {
	return apierrors.IsForbidden(err) && !strings.Contains(err.Error(), "ValidatingAdmissionPolicy")
}

func jsonPatch(ops ...string) []byte {
	return []byte("[" + strings.Join(ops, ",") + "]")
}

// TestNodeDrainIdentityEnvtest runs the shipped node-maintenance overlay on a
// real API server: the provider, with a token bound to its Pod, acts as
// jita-talos-node-drain by impersonation, and the drain policy and RBAC each
// narrow what that identity can write.
func TestNodeDrainIdentityEnvtest(t *testing.T) {
	scheme := nodeMaintenanceScheme(t)
	if err := rbacv1.AddToScheme(scheme); err != nil {
		t.Fatal(err)
	}
	env := &envtest.Environment{
		CRDDirectoryPaths: []string{
			filepath.Join("..", "..", "..", "..", "deploy", "crd", "bases"),
			filepath.Join("testdata", "kubevirt-vmim-crd.yaml"),
		},
		ErrorIfCRDPathMissing: true,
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
	adminCS := kubernetes.NewForConfigOrDie(cfg)
	adminDyn := dynamic.NewForConfigOrDie(cfg)
	for _, ns := range []string{"jita", "jita-system", "devbox", "rook-ceph", "kube-system", "monitoring"} {
		if err := admin.Create(ctx, &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: ns}}); err != nil && !apierrors.IsAlreadyExists(err) {
			t.Fatal(err)
		}
	}
	deployRoot := filepath.Join("..", "..", "..", "..", "deploy")
	applyYAMLManifests(t, ctx, admin,
		filepath.Join(deployRoot, "rbac", "controller_rbac.yaml"),
		filepath.Join(deployRoot, "providers", "talos", "rbac.yaml"),
		filepath.Join(deployRoot, "providers", "talos", "validatingadmissionpolicy.yaml"),
		filepath.Join(deployRoot, "providers", "talos", "maintenance-check", "rbac.yaml"),
	)
	waveTwo := func(obj *unstructured.Unstructured) bool {
		return obj.GetAnnotations()["argocd.argoproj.io/sync-wave"] == "2"
	}
	overlay := renderKustomizeDir(t, filepath.Join(deployRoot, "providers", "talos", "node-maintenance"))
	applyRendered(t, ctx, adminDyn, overlay, func(obj *unstructured.Unstructured) bool { return !waveTwo(obj) })
	accessAllowed := func(user string, attr authzv1.ResourceAttributes) bool {
		t.Helper()
		sar, err := adminCS.AuthorizationV1().SubjectAccessReviews().Create(ctx, &authzv1.SubjectAccessReview{
			Spec: authzv1.SubjectAccessReviewSpec{User: user, ResourceAttributes: &attr},
		}, metav1.CreateOptions{})
		if err != nil {
			t.Fatal(err)
		}
		return sar.Status.Allowed
	}
	const providerUsername = "system:serviceaccount:jita-system:jita-talos-provider"
	impersonate := authzv1.ResourceAttributes{Verb: "impersonate", Resource: "serviceaccounts", Namespace: NodeDrainServiceAccountNamespace, Name: NodeDrainServiceAccountName}
	patch := authzv1.ResourceAttributes{Verb: "patch", Resource: "nodes"}
	if accessAllowed(providerUsername, impersonate) || accessAllowed(NodeDrainUsername, patch) {
		t.Fatal("admission rollout phase installed drain access early")
	}
	applyRendered(t, ctx, adminDyn, overlay, waveTwo)
	for _, sa := range []struct{ ns, name string }{
		{"jita-system", "jita-talos-provider"},
		{"jita-system", "jita-controller"},
		{"jita-system", ManifestSyncServiceAccountName},
		{"devbox", "devbox"},
		{"devbox", NodeDrainServiceAccountName},
	} {
		if err := admin.Create(ctx, &corev1.ServiceAccount{ObjectMeta: metav1.ObjectMeta{Name: sa.name, Namespace: sa.ns}}); err != nil && !apierrors.IsAlreadyExists(err) {
			t.Fatal(err)
		}
	}
	// What infrastructure grants the drain identity in devbox.
	if err := admin.Create(ctx, &rbacv1.Role{
		ObjectMeta: metav1.ObjectMeta{Name: "jita-talos-node-drain-migrate", Namespace: "devbox"},
		Rules:      []rbacv1.PolicyRule{{APIGroups: []string{"kubevirt.io"}, Resources: []string{"virtualmachineinstancemigrations"}, Verbs: []string{"create"}}},
	}); err != nil {
		t.Fatal(err)
	}
	if err := admin.Create(ctx, &rbacv1.RoleBinding{
		ObjectMeta: metav1.ObjectMeta{Name: "jita-talos-node-drain-migrate", Namespace: "devbox"},
		RoleRef:    rbacv1.RoleRef{APIGroup: rbacv1.GroupName, Kind: "Role", Name: "jita-talos-node-drain-migrate"},
		Subjects:   []rbacv1.Subject{{Kind: rbacv1.ServiceAccountKind, Name: NodeDrainServiceAccountName, Namespace: NodeDrainServiceAccountNamespace}},
	}); err != nil {
		t.Fatal(err)
	}

	// A token bound to a Pod, as kubelet projects one into the Pod.
	podBoundConfig := func(ns, sa, podName string) (*rest.Config, *corev1.Pod) {
		t.Helper()
		pod, err := adminCS.CoreV1().Pods(ns).Create(ctx, &corev1.Pod{
			ObjectMeta: metav1.ObjectMeta{Name: podName, Namespace: ns},
			Spec:       corev1.PodSpec{ServiceAccountName: sa, Containers: []corev1.Container{{Name: "c", Image: "example.invalid/c"}}},
		}, metav1.CreateOptions{})
		if err != nil {
			t.Fatal(err)
		}
		exp := int64(3600)
		tr, err := adminCS.CoreV1().ServiceAccounts(ns).CreateToken(ctx, sa, &authenticationv1.TokenRequest{Spec: authenticationv1.TokenRequestSpec{
			ExpirationSeconds: &exp,
			BoundObjectRef:    &authenticationv1.BoundObjectReference{APIVersion: "v1", Kind: "Pod", Name: pod.Name, UID: pod.UID},
		}}, metav1.CreateOptions{})
		if err != nil {
			t.Fatal(err)
		}
		c := rest.AnonymousClientConfig(cfg)
		c.BearerToken = tr.Status.Token
		return c, pod
	}
	providerCfg, providerPod := podBoundConfig("jita-system", "jita-talos-provider", "jita-talos-provider-0")
	devboxCfg, devboxPod := podBoundConfig("devbox", "devbox", "devbox-agent")
	impersonating := func(base *rest.Config, ic rest.ImpersonationConfig) *rest.Config {
		c := rest.CopyConfig(base)
		c.Impersonate = ic
		return c
	}
	drainCfg := impersonating(providerCfg, rest.ImpersonationConfig{UserName: NodeDrainUsername})
	drainCS := kubernetes.NewForConfigOrDie(drainCfg)
	drainDyn := dynamic.NewForConfigOrDie(drainCfg)
	providerCS := kubernetes.NewForConfigOrDie(providerCfg)

	// Fixtures.
	const runUID = "0b7e3d4a-2f1c-4f7e-9a51-6c3f1a2b9d10"
	mkNode := func(name string, cordoned bool, marker string) *corev1.Node {
		t.Helper()
		n := &corev1.Node{ObjectMeta: metav1.ObjectMeta{Name: name, Labels: map[string]string{"role": "worker"}, Annotations: map[string]string{"keep": "me"}}}
		n.Spec.Unschedulable = cordoned
		if marker != "" {
			n.Annotations[v1alpha1.TalosMaintenanceCordonAnnotation] = marker
		}
		if err := admin.Create(ctx, n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	mkPod := func(ns, name string) *corev1.Pod {
		t.Helper()
		p, err := adminCS.CoreV1().Pods(ns).Create(ctx, &corev1.Pod{
			ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: ns},
			Spec:       corev1.PodSpec{Containers: []corev1.Container{{Name: "c", Image: "example.invalid/c"}}},
		}, metav1.CreateOptions{})
		if err != nil {
			t.Fatal(err)
		}
		return p
	}
	patchNode := func(cs kubernetes.Interface, name string, pt types.PatchType, body []byte) error {
		_, err := cs.CoreV1().Nodes().Patch(ctx, name, pt, body, metav1.PatchOptions{})
		return err
	}
	evict := func(cs kubernetes.Interface, pod *corev1.Pod, opts *metav1.DeleteOptions) error {
		return cs.PolicyV1().Evictions(pod.Namespace).Evict(ctx, &policyv1.Eviction{
			ObjectMeta:    metav1.ObjectMeta{Name: pod.Name, Namespace: pod.Namespace},
			DeleteOptions: opts,
		})
	}
	uidPre := func(pod *corev1.Pod) *metav1.Preconditions {
		return &metav1.Preconditions{UID: &pod.UID}
	}
	vmim := func(meta map[string]any, spec map[string]any) *unstructured.Unstructured {
		obj := map[string]any{"apiVersion": "kubevirt.io/v1", "kind": "VirtualMachineInstanceMigration", "metadata": meta}
		if spec != nil {
			obj["spec"] = spec
		}
		return &unstructured.Unstructured{Object: obj}
	}
	// KubeVirt's mutating webhook adds its finalizer and label before
	// validating admission, so the policy sees them on every real create.
	kubevirtMeta := func() map[string]any {
		return map[string]any{
			"generateName": "jita-maint-migrate-",
			"labels":       map[string]any{"kubevirt.io/vmi-name": "devbox", "jita.axolotl.cloud/talos-upgrade-uid": runUID},
			"finalizers":   []any{"kubevirt.io/migrationJobFinalize"},
		}
	}
	createVMIM := func(dyn dynamic.Interface, ns string, obj *unstructured.Unstructured) error {
		_, err := dyn.Resource(vmimGVR).Namespace(ns).Create(ctx, obj, metav1.CreateOptions{})
		return err
	}

	// ---- 1. Impersonation reaches the drain identity and nothing else. ----
	t.Run("impersonation", func(t *testing.T) {
		review, err := providerCS.AuthenticationV1().SelfSubjectReviews().Create(ctx, &authenticationv1.SelfSubjectReview{}, metav1.CreateOptions{})
		if err != nil {
			t.Fatal(err)
		}
		if got := review.Status.UserInfo.Extra[podUIDExtraKey]; len(got) != 1 || got[0] != string(providerPod.UID) {
			t.Fatalf("provider credential pod-uid %v, want %s", got, providerPod.UID)
		}
		if err := verifyPodBoundCredential(ctx, providerCfg, "jita-system", providerPod.Name, string(providerPod.UID)); err != nil {
			t.Fatalf("verifyPodBoundCredential on the real API server: %v", err)
		}
		if _, err := drainCS.CoreV1().Nodes().Get(ctx, "absent", metav1.GetOptions{}); !apierrors.IsNotFound(err) {
			t.Fatalf("provider impersonating the drain identity: want NotFound from an allowed get, got %v", err)
		}
		for name, ic := range map[string]rest.ImpersonationConfig{
			"jita-controller":                        {UserName: "system:serviceaccount:jita-system:jita-controller"},
			"manifest-sync":                          {UserName: ManifestSyncUsername},
			"jita-talos-provider itself":             {UserName: "system:serviceaccount:jita-system:jita-talos-provider"},
			"a drain-named SA in another namespace":  {UserName: "system:serviceaccount:devbox:" + NodeDrainServiceAccountName},
			"devbox":                                 {UserName: "system:serviceaccount:devbox:devbox"},
			"a user":                                 {UserName: "admin"},
			"a node":                                 {UserName: "system:node:n1"},
			"the drain identity plus a group":        {UserName: NodeDrainUsername, Groups: []string{"system:masters"}},
			"the drain identity plus its own groups": {UserName: NodeDrainUsername, Groups: []string{"system:serviceaccounts", "system:serviceaccounts:jita-system"}},
			"the drain identity plus a uid":          {UserName: NodeDrainUsername, UID: "1234"},
			"the drain identity plus an extra":       {UserName: NodeDrainUsername, Extra: map[string][]string{"scopes": {"x"}}},
		} {
			cs := kubernetes.NewForConfigOrDie(impersonating(providerCfg, ic))
			if _, err := cs.CoreV1().Nodes().Get(ctx, "absent", metav1.GetOptions{}); !apierrors.IsForbidden(err) || !strings.Contains(err.Error(), "cannot impersonate") {
				t.Errorf("provider impersonating %s: want impersonation Forbidden, got %v", name, err)
			}
		}
		// Nobody else can become the drain identity or mint its token.
		exp := int64(600)
		for name, c := range map[string]*rest.Config{
			"devbox":          devboxCfg,
			"jita-controller": clientConfigFor(t, ctx, adminCS, cfg, "jita-system", "jita-controller"),
		} {
			cs := kubernetes.NewForConfigOrDie(impersonating(c, rest.ImpersonationConfig{UserName: NodeDrainUsername}))
			if _, err := cs.CoreV1().Nodes().Get(ctx, "absent", metav1.GetOptions{}); !apierrors.IsForbidden(err) || !strings.Contains(err.Error(), "cannot impersonate") {
				t.Errorf("%s impersonating the drain identity: want Forbidden, got %v", name, err)
			}
			if _, err := kubernetes.NewForConfigOrDie(c).CoreV1().ServiceAccounts(NodeDrainServiceAccountNamespace).CreateToken(ctx, NodeDrainServiceAccountName,
				&authenticationv1.TokenRequest{Spec: authenticationv1.TokenRequestSpec{ExpirationSeconds: &exp}}, metav1.CreateOptions{}); !apierrors.IsForbidden(err) {
				t.Errorf("%s minting a drain token: want Forbidden, got %v", name, err)
			}
		}
		// The overlay gives the provider no TokenRequest for the drain identity.
		if _, err := providerCS.CoreV1().ServiceAccounts(NodeDrainServiceAccountNamespace).CreateToken(ctx, NodeDrainServiceAccountName,
			&authenticationv1.TokenRequest{Spec: authenticationv1.TokenRequestSpec{ExpirationSeconds: &exp}}, metav1.CreateOptions{}); !apierrors.IsForbidden(err) {
			t.Errorf("provider minting a drain token: want Forbidden, got %v", err)
		}
	})

	// ---- 2. The provider's own identity can't make the drain writes. ----
	t.Run("provider identity alone", func(t *testing.T) {
		mkNode("own-n", false, "")
		p := mkPod("rook-ceph", "own-p")
		if err := patchNode(providerCS, "own-n", types.MergePatchType, []byte(`{"spec":{"unschedulable":true},"metadata":{"annotations":{"jita.axolotl.cloud/maintenance-cordon":"`+runUID+`"}}}`)); !isRBACForbidden(err) {
			t.Errorf("provider cordon: want RBAC Forbidden, got %v", err)
		}
		if err := evict(providerCS, p, &metav1.DeleteOptions{Preconditions: uidPre(p)}); !isRBACForbidden(err) {
			t.Errorf("provider eviction: want RBAC Forbidden, got %v", err)
		}
		if err := createVMIM(dynamic.NewForConfigOrDie(providerCfg), "devbox", vmim(kubevirtMeta(), map[string]any{"vmiName": "devbox"})); !isRBACForbidden(err) {
			t.Errorf("provider VMIM create: want RBAC Forbidden, got %v", err)
		}
	})

	// ---- 3. The drain policy alone, with the drain RBAC widened. ----
	widen := &rbacv1.ClusterRoleBinding{
		ObjectMeta: metav1.ObjectMeta{Name: "test-widen-node-drain"},
		RoleRef:    rbacv1.RoleRef{APIGroup: rbacv1.GroupName, Kind: "ClusterRole", Name: "cluster-admin"},
		Subjects:   []rbacv1.Subject{{Kind: rbacv1.ServiceAccountKind, Name: NodeDrainServiceAccountName, Namespace: NodeDrainServiceAccountNamespace}},
	}
	if err := admin.Create(ctx, widen); err != nil {
		t.Fatal(err)
	}
	// Wait until the policy enforces: as cluster-admin, a ConfigMap create
	// succeeds only while the policy isn't loaded yet.
	deadline := time.Now().Add(30 * time.Second)
	for {
		_, err := drainCS.CoreV1().ConfigMaps("jita").Create(ctx, &corev1.ConfigMap{ObjectMeta: metav1.ObjectMeta{GenerateName: "probe-"}}, metav1.CreateOptions{})
		if isDrainPolicyDenial(err, "may only cordon") {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("drain policy never enforced: last error %v", err)
		}
		time.Sleep(200 * time.Millisecond)
	}

	t.Run("policy alone", func(t *testing.T) {
		mkNode("n-free", false, "")
		mkNode("n-human", true, "")
		mkNode("n-ours", true, runUID)
		mkNode("n-free-2", false, "")
		const marker = `jita.axolotl.cloud~1maintenance-cordon`
		cordon := `{"op":"add","path":"/spec/unschedulable","value":true}`
		mark := `{"op":"add","path":"/metadata/annotations/` + marker + `","value":"` + runUID + `"}`
		uncordon := `{"op":"replace","path":"/spec/unschedulable","value":false}`
		unmark := `{"op":"remove","path":"/metadata/annotations/` + marker + `"}`

		nodeDenials := map[string]struct {
			node string
			pt   types.PatchType
			body []byte
			msg  string
		}{
			"label":                             {"n-free", types.JSONPatchType, jsonPatch(cordon, mark, `{"op":"add","path":"/metadata/labels/x","value":"y"}`), "may change only"},
			"generateName":                      {"n-free", types.JSONPatchType, jsonPatch(cordon, mark, `{"op":"add","path":"/metadata/generateName","value":"changed-"}`), "may change only"},
			"other annotation":                  {"n-free", types.JSONPatchType, jsonPatch(cordon, mark, `{"op":"add","path":"/metadata/annotations/x","value":"y"}`), "may change only"},
			"remove annotation":                 {"n-free", types.JSONPatchType, jsonPatch(cordon, mark, `{"op":"remove","path":"/metadata/annotations/keep"}`), "may change only"},
			"taint":                             {"n-free", types.JSONPatchType, jsonPatch(cordon, mark, `{"op":"add","path":"/spec/taints","value":[{"key":"k","effect":"NoExecute"}]}`), "may change only"},
			"podCIDR":                           {"n-free", types.JSONPatchType, jsonPatch(cordon, mark, `{"op":"add","path":"/spec/podCIDR","value":"10.0.0.0/24"}`), "may change only"},
			"providerID":                        {"n-free", types.JSONPatchType, jsonPatch(cordon, mark, `{"op":"add","path":"/spec/providerID","value":"talos://x"}`), "may change only"},
			"finalizer":                         {"n-free", types.JSONPatchType, jsonPatch(cordon, mark, `{"op":"add","path":"/metadata/finalizers","value":["x.io/y"]}`), "may change only"},
			"ownerReference":                    {"n-free", types.JSONPatchType, jsonPatch(cordon, mark, `{"op":"add","path":"/metadata/ownerReferences","value":[{"apiVersion":"v1","kind":"ConfigMap","name":"x","uid":"`+runUID+`"}]}`), "may change only"},
			"label alone":                       {"n-free", types.JSONPatchType, jsonPatch(`{"op":"add","path":"/metadata/labels/x","value":"y"}`), "may change only"},
			"no-op":                             {"n-free", types.MergePatchType, []byte(`{"metadata":{"annotations":{"keep":"me"}}}`), "may only cordon a schedulable"},
			"cordon without marker":             {"n-free", types.JSONPatchType, jsonPatch(cordon), "may only cordon a schedulable"},
			"marker without cordon":             {"n-free", types.JSONPatchType, jsonPatch(mark), "may only cordon a schedulable"},
			"marker not a UID":                  {"n-free", types.JSONPatchType, jsonPatch(cordon, `{"op":"add","path":"/metadata/annotations/`+marker+`","value":"mine"}`), "may only cordon a schedulable"},
			"empty marker":                      {"n-free", types.JSONPatchType, jsonPatch(cordon, `{"op":"add","path":"/metadata/annotations/`+marker+`","value":""}`), "may only cordon a schedulable"},
			"mark a human cordon":               {"n-human", types.JSONPatchType, jsonPatch(mark), "may only cordon a schedulable"},
			"uncordon a human cordon":           {"n-human", types.JSONPatchType, jsonPatch(uncordon), "may only cordon a schedulable"},
			"uncordon keeping marker":           {"n-ours", types.JSONPatchType, jsonPatch(uncordon), "may only cordon a schedulable"},
			"unmark keeping cordon":             {"n-ours", types.JSONPatchType, jsonPatch(unmark), "may only cordon a schedulable"},
			"change marker":                     {"n-ours", types.JSONPatchType, jsonPatch(`{"op":"replace","path":"/metadata/annotations/` + marker + `","value":"1b7e3d4a-2f1c-4f7e-9a51-6c3f1a2b9d10"}`), "may only cordon a schedulable"},
			"uncordon and relabel":              {"n-ours", types.JSONPatchType, jsonPatch(uncordon, unmark, `{"op":"add","path":"/metadata/labels/x","value":"y"}`), "may change only"},
			"strategic cordon of a marked node": {"n-ours", types.StrategicMergePatchType, []byte(`{"spec":{"unschedulable":true}}`), "may only cordon a schedulable"},
		}
		for name, tc := range nodeDenials {
			if err := patchNode(drainCS, tc.node, tc.pt, tc.body); !isDrainPolicyDenial(err, tc.msg) {
				t.Errorf("node %s: want policy denial %q, got %v", name, tc.msg, err)
			}
		}
		owned := mkNode("n-ssa", false, "")
		// Taking ownership of an unchanged label must not ride along with a
		// valid transition. Dry-run ensures this fixture is never modified.
		ssa := fmt.Sprintf(`{"apiVersion":"v1","kind":"Node","metadata":{"name":%q,"labels":{"role":"worker"},"annotations":{"jita.axolotl.cloud/maintenance-cordon":%q}},"spec":{"unschedulable":true}}`, owned.Name, runUID)
		force := true
		if _, err := drainCS.CoreV1().Nodes().Patch(ctx, owned.Name, types.ApplyPatchType, []byte(ssa), metav1.PatchOptions{
			FieldManager: NodeDrainServiceAccountName, Force: &force, DryRun: []string{metav1.DryRunAll},
		}); !isDrainPolicyDenial(err, "may not change ownership of unrelated") {
			t.Errorf("SSA cordon claiming existing label ownership: want policy denial, got %v", err)
		}
		if _, err := drainCS.CoreV1().Nodes().Patch(ctx, "n-free", types.MergePatchType, []byte(`{"status":{"capacity":{"pods":"1"}}}`), metav1.PatchOptions{}, "status"); !isDrainPolicyDenial(err, "may only cordon or uncordon") {
			t.Errorf("nodes/status: want policy denial, got %v", err)
		}
		if err := drainCS.CoreV1().Nodes().Delete(ctx, "n-free-2", metav1.DeleteOptions{}); !isDrainPolicyDenial(err, "may only cordon or uncordon") {
			t.Errorf("node delete: want policy denial, got %v", err)
		}
		if _, err := drainCS.CoreV1().Nodes().Create(ctx, &corev1.Node{ObjectMeta: metav1.ObjectMeta{Name: "n-new"}}, metav1.CreateOptions{}); !isDrainPolicyDenial(err, "may only cordon or uncordon") {
			t.Errorf("node create: want policy denial, got %v", err)
		}
		n, err := drainCS.CoreV1().Nodes().Get(ctx, "n-free", metav1.GetOptions{})
		if err != nil {
			t.Fatal(err)
		}
		n.Labels["x"] = "y"
		if _, err := drainCS.CoreV1().Nodes().Update(ctx, n, metav1.UpdateOptions{}); !isDrainPolicyDenial(err, "may change only") {
			t.Errorf("node update with a label: want policy denial, got %v", err)
		}

		// Allowed: the exact cordon and uncordon writes a run sends.
		n, err = adminCS.CoreV1().Nodes().Get(ctx, "n-free", metav1.GetOptions{})
		if err != nil {
			t.Fatal(err)
		}
		if n.Spec.Unschedulable || n.Labels["x"] != "" {
			t.Fatalf("a denied write changed node n-free: %+v", n)
		}
		tests := fmt.Sprintf(`{"op":"test","path":"/metadata/uid","value":%q},{"op":"test","path":"/metadata/resourceVersion","value":%q}`, n.UID, n.ResourceVersion)
		if err := patchNode(drainCS, "n-free", types.JSONPatchType, jsonPatch(tests, cordon, mark)); err != nil {
			t.Fatalf("cordon with marker: %v", err)
		}
		n, err = adminCS.CoreV1().Nodes().Get(ctx, "n-free", metav1.GetOptions{})
		if err != nil {
			t.Fatal(err)
		}
		tests = fmt.Sprintf(`{"op":"test","path":"/metadata/uid","value":%q},{"op":"test","path":"/metadata/resourceVersion","value":%q},{"op":"test","path":"/metadata/annotations/%s","value":%q}`, n.UID, n.ResourceVersion, marker, runUID)
		if err := patchNode(drainCS, "n-free", types.JSONPatchType, jsonPatch(tests, uncordon, unmark)); err != nil {
			t.Fatalf("uncordon removing marker: %v", err)
		}
		if err := patchNode(drainCS, "n-ours", types.JSONPatchType, jsonPatch(`{"op":"remove","path":"/spec/unschedulable"}`, unmark)); err != nil {
			t.Fatalf("uncordon by removing spec.unschedulable: %v", err)
		}
		n, err = adminCS.CoreV1().Nodes().Get(ctx, "n-free", metav1.GetOptions{})
		if err != nil {
			t.Fatal(err)
		}
		if n.Spec.Unschedulable || n.Annotations[v1alpha1.TalosMaintenanceCordonAnnotation] != "" || n.Annotations["keep"] != "me" || n.Labels["role"] != "worker" {
			t.Fatalf("node n-free after cordon and uncordon: %+v", n.ObjectMeta)
		}

		// Evictions.
		p := mkPod("rook-ceph", "p-evict")
		grace := int64(0)
		bg := metav1.DeletePropagationBackground
		orphan := true
		empty := types.UID("")
		evictDenials := map[string]*metav1.DeleteOptions{
			"no deleteOptions":       nil,
			"no preconditions":       {},
			"empty uid precondition": {Preconditions: &metav1.Preconditions{UID: &empty}},
			"only rv precondition":   {Preconditions: &metav1.Preconditions{ResourceVersion: &p.ResourceVersion}},
			"grace override":         {Preconditions: uidPre(p), GracePeriodSeconds: &grace},
			"propagationPolicy":      {Preconditions: uidPre(p), PropagationPolicy: &bg},
			"orphanDependents":       {Preconditions: uidPre(p), OrphanDependents: &orphan},
		}
		for name, opts := range evictDenials {
			if err := evict(drainCS, p, opts); !isDrainPolicyDenial(err, "may only evict a Pod") {
				t.Errorf("eviction with %s: want policy denial, got %v", name, err)
			}
		}
		if err := evict(drainCS, p, &metav1.DeleteOptions{Preconditions: uidPre(p), DryRun: []string{metav1.DryRunAll}}); err != nil {
			t.Fatalf("dry-run eviction: %v", err)
		}
		if err := evict(drainCS, p, &metav1.DeleteOptions{Preconditions: uidPre(p)}); err != nil {
			t.Fatalf("eviction with a uid precondition: %v", err)
		}

		// Everything else it might send, with cluster-admin RBAC.
		q := mkPod("kube-system", "p-other")
		denyOther := map[string]error{}
		denyOther["pod delete"] = drainCS.CoreV1().Pods(q.Namespace).Delete(ctx, q.Name, metav1.DeleteOptions{})
		_, denyOther["pod create"] = drainCS.CoreV1().Pods("jita").Create(ctx, &corev1.Pod{ObjectMeta: metav1.ObjectMeta{Name: "x"}, Spec: q.Spec}, metav1.CreateOptions{})
		_, denyOther["pod patch"] = drainCS.CoreV1().Pods(q.Namespace).Patch(ctx, q.Name, types.MergePatchType, []byte(`{"metadata":{"labels":{"x":"y"}}}`), metav1.PatchOptions{})
		_, denyOther["pods/status"] = drainCS.CoreV1().Pods(q.Namespace).Patch(ctx, q.Name, types.MergePatchType, []byte(`{"status":{"phase":"Failed"}}`), metav1.PatchOptions{}, "status")
		_, denyOther["pods/ephemeralcontainers"] = drainCS.CoreV1().Pods(q.Namespace).Patch(ctx, q.Name, types.StrategicMergePatchType,
			[]byte(`{"spec":{"ephemeralContainers":[{"name":"dbg","image":"example.invalid/x"}]}}`), metav1.PatchOptions{}, "ephemeralcontainers")
		denyOther["pods/binding"] = drainCS.CoreV1().Pods(q.Namespace).Bind(ctx, &corev1.Binding{ObjectMeta: metav1.ObjectMeta{Name: q.Name}, Target: corev1.ObjectReference{Kind: "Node", Name: "n-free"}}, metav1.CreateOptions{})
		denyOther["pods deletecollection"] = drainCS.CoreV1().Pods("kube-system").DeleteCollection(ctx, metav1.DeleteOptions{}, metav1.ListOptions{})
		denyOther["pods/exec"] = drainCS.CoreV1().RESTClient().Post().Namespace(q.Namespace).Resource("pods").Name(q.Name).SubResource("exec").
			Param("command", "true").Param("stdout", "true").Do(ctx).Error()
		denyOther["pods/attach"] = drainCS.CoreV1().RESTClient().Post().Namespace(q.Namespace).Resource("pods").Name(q.Name).SubResource("attach").
			Param("stdout", "true").Do(ctx).Error()
		exp := int64(600)
		_, denyOther["serviceaccounts/token"] = drainCS.CoreV1().ServiceAccounts("jita-system").CreateToken(ctx, "jita-controller", &authenticationv1.TokenRequest{Spec: authenticationv1.TokenRequestSpec{ExpirationSeconds: &exp}}, metav1.CreateOptions{})
		_, denyOther["secret create"] = drainCS.CoreV1().Secrets("jita-system").Create(ctx, &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Name: "x"}}, metav1.CreateOptions{})
		_, denyOther["configmap create"] = drainCS.CoreV1().ConfigMaps("kube-system").Create(ctx, &corev1.ConfigMap{ObjectMeta: metav1.ObjectMeta{Name: "x"}}, metav1.CreateOptions{})
		_, denyOther["clusterrolebinding create"] = drainCS.RbacV1().ClusterRoleBindings().Create(ctx, &rbacv1.ClusterRoleBinding{
			ObjectMeta: metav1.ObjectMeta{Name: "x"}, RoleRef: rbacv1.RoleRef{APIGroup: rbacv1.GroupName, Kind: "ClusterRole", Name: "view"},
		}, metav1.CreateOptions{})
		_, denyOther["namespace create"] = drainCS.CoreV1().Namespaces().Create(ctx, &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "x"}}, metav1.CreateOptions{})
		if _, err := adminCS.CoreV1().ConfigMaps("jita-system").Create(ctx, &corev1.ConfigMap{ObjectMeta: metav1.ObjectMeta{Name: "victim"}}, metav1.CreateOptions{}); err != nil {
			t.Fatal(err)
		}
		_, denyOther["configmap patch"] = drainCS.CoreV1().ConfigMaps("jita-system").Patch(ctx, "victim", types.MergePatchType, []byte(`{"data":{"x":"y"}}`), metav1.PatchOptions{})
		denyOther["configmap delete"] = drainCS.CoreV1().ConfigMaps("jita-system").Delete(ctx, "victim", metav1.DeleteOptions{})
		_, vapErr := drainCS.AdmissionregistrationV1().ValidatingAdmissionPolicyBindings().Patch(ctx, NodeDrainPolicyName, types.MergePatchType, []byte(`{"metadata":{"labels":{"zz":"probe"}}}`), metav1.PatchOptions{DryRun: []string{metav1.DryRunAll}})
		// A policy doesn't apply to policy or binding objects, so only RBAC
		// (checked below) keeps the drain identity off its own policy.
		if vapErr != nil {
			t.Errorf("expected the drain policy not to cover its own binding (docs/security.md says so), got %v", vapErr)
		}
		for name, err := range denyOther {
			if !isDrainPolicyDenial(err, "may only cordon or uncordon") {
				t.Errorf("%s: want policy denial, got %v", name, err)
			}
		}

		// VirtualMachineInstanceMigrations.
		meta := func(edit func(map[string]any)) map[string]any {
			m := kubevirtMeta()
			edit(m)
			return m
		}
		labels := func(edit func(map[string]any)) map[string]any {
			return meta(func(m map[string]any) { edit(m["labels"].(map[string]any)) })
		}
		vmimDenials := map[string]*unstructured.Unstructured{
			"wrong generateName": vmim(meta(func(m map[string]any) { m["generateName"] = "kubevirt-evacuation-" }), map[string]any{"vmiName": "devbox"}),
			"fixed name": vmim(meta(func(m map[string]any) {
				delete(m, "generateName")
				m["name"] = "jita-maint-migrate-fixed"
			}), map[string]any{"vmiName": "devbox"}),
			"name outside the prefix": vmim(meta(func(m map[string]any) { m["name"] = "other" }), map[string]any{"vmiName": "devbox"}),
			"no spec":                 vmim(kubevirtMeta(), nil),
			"empty vmiName":           vmim(kubevirtMeta(), map[string]any{"vmiName": ""}),
			"addedNodeSelector":       vmim(kubevirtMeta(), map[string]any{"vmiName": "devbox", "addedNodeSelector": map[string]any{"a": "b"}}),
			"sendTo":                  vmim(kubevirtMeta(), map[string]any{"vmiName": "devbox", "sendTo": map[string]any{"connectURL": "x"}}),
			"receive":                 vmim(kubevirtMeta(), map[string]any{"vmiName": "devbox", "receive": map[string]any{"migrationID": "x"}}),
			"priority":                vmim(kubevirtMeta(), map[string]any{"vmiName": "devbox", "priority": "system-critical"}),
			"extra label":             vmim(labels(func(l map[string]any) { l["unrelated"] = "value" }), map[string]any{"vmiName": "devbox"}),
			"selector mismatch":       vmim(labels(func(l map[string]any) { l[nodeDrainVMILabel] = "other" }), map[string]any{"vmiName": "devbox"}),
			"missing run ID":          vmim(labels(func(l map[string]any) { delete(l, nodeDrainRunLabel) }), map[string]any{"vmiName": "devbox"}),
			"invalid run ID":          vmim(labels(func(l map[string]any) { l[nodeDrainRunLabel] = "not-a-uid" }), map[string]any{"vmiName": "devbox"}),
			"unrelated annotation": vmim(meta(func(m map[string]any) {
				m["annotations"] = map[string]any{"some.example/controller": "ignore"}
			}), map[string]any{"vmiName": "devbox"}),
			"ownerReferences": vmim(meta(func(m map[string]any) {
				m["ownerReferences"] = []any{map[string]any{"apiVersion": "v1", "kind": "ConfigMap", "name": "x", "uid": runUID}}
			}), map[string]any{"vmiName": "devbox"}),
			"another finalizer": vmim(meta(func(m map[string]any) {
				m["finalizers"] = []any{"kubevirt.io/migrationJobFinalize", "example.io/hold"}
			}), map[string]any{"vmiName": "devbox"}),
		}
		for name, obj := range vmimDenials {
			if err := createVMIM(drainDyn, "devbox", obj); !isDrainPolicyDenial(err, "may only create a VirtualMachineInstanceMigration") {
				t.Errorf("VMIM with %s: want policy denial, got %v", name, err)
			}
		}
		if err := createVMIM(drainDyn, "devbox", vmim(kubevirtMeta(), map[string]any{"vmiName": "devbox"})); err != nil {
			t.Fatalf("clean VMIM create: %v", err)
		}
		// Also without KubeVirt's webhook, as a cluster without it sends it.
		if err := createVMIM(drainDyn, "devbox", vmim(meta(func(m map[string]any) { delete(m, "finalizers") }), map[string]any{"vmiName": "devbox"})); err != nil {
			t.Fatalf("clean VMIM create without KubeVirt's mutations: %v", err)
		}
		list, err := adminDyn.Resource(vmimGVR).Namespace("devbox").List(ctx, metav1.ListOptions{})
		if err != nil || len(list.Items) != 2 {
			t.Fatalf("VMIMs after allowed creates: %v %v", list, err)
		}
		created := list.Items[0]
		if err := drainDyn.Resource(vmimGVR).Namespace("devbox").Delete(ctx, created.GetName(), metav1.DeleteOptions{}); !isDrainPolicyDenial(err, "may only cordon or uncordon") {
			t.Errorf("VMIM delete: want policy denial, got %v", err)
		}
		created.SetLabels(map[string]string{"x": "y"})
		if _, err := drainDyn.Resource(vmimGVR).Namespace("devbox").Update(ctx, &created, metav1.UpdateOptions{}); !isDrainPolicyDenial(err, "may only cordon or uncordon") {
			t.Errorf("VMIM update: want policy denial, got %v", err)
		}
		if _, err := drainDyn.Resource(vmimGVR).Namespace("devbox").Create(ctx, vmim(kubevirtMeta(), map[string]any{"vmiName": "devbox"}), metav1.CreateOptions{DryRun: []string{metav1.DryRunAll}}); err != nil {
			t.Fatalf("dry-run VMIM create: %v", err)
		}
	})

	if err := admin.Delete(ctx, widen); err != nil {
		t.Fatal(err)
	}

	// ---- 4. RBAC alone, with the drain policy's binding removed. ----
	t.Run("RBAC alone", func(t *testing.T) {
		binding := &unstructured.Unstructured{}
		binding.SetGroupVersionKind(schema.GroupVersionKind{Group: "admissionregistration.k8s.io", Version: "v1", Kind: "ValidatingAdmissionPolicyBinding"})
		if err := admin.Get(ctx, client.ObjectKey{Name: NodeDrainPolicyName}, binding); err != nil {
			t.Fatal(err)
		}
		if err := admin.Delete(ctx, binding); err != nil {
			t.Fatal(err)
		}
		// Wait until a write only the policy refuses goes through.
		mkNode("n-rbac", false, "")
		deadline := time.Now().Add(30 * time.Second)
		for {
			err := patchNode(drainCS, "n-rbac", types.MergePatchType, []byte(`{"metadata":{"labels":{"policy":"gone"}}}`))
			if err == nil {
				break
			}
			if time.Now().After(deadline) {
				t.Fatalf("drain policy still enforced after its binding was deleted: %v", err)
			}
			time.Sleep(200 * time.Millisecond)
		}

		type access struct{ group, resource, subresource, namespace, verb string }
		allowed := map[access]bool{
			{"", "nodes", "", "", "get"}:                                                true,
			{"", "nodes", "", "", "patch"}:                                              true,
			{"", "pods", "eviction", "rook-ceph", "create"}:                             true,
			{"", "pods", "eviction", "kube-system", "create"}:                           true,
			{"", "pods", "eviction", "jita-system", "create"}:                           true,
			{"", "pods", "eviction", "devbox", "create"}:                                true,
			{"kubevirt.io", "virtualmachineinstancemigrations", "", "devbox", "create"}: true,
		}
		verbs := []string{"get", "list", "watch", "create", "update", "patch", "delete", "deletecollection", "impersonate", "bind", "escalate", "approve"}
		resources := []access{
			{"", "nodes", "", "", ""}, {"", "nodes", "status", "", ""}, {"", "nodes", "proxy", "", ""},
			{"", "pods", "", "rook-ceph", ""}, {"", "pods", "eviction", "rook-ceph", ""}, {"", "pods", "eviction", "kube-system", ""},
			{"", "pods", "eviction", "jita-system", ""}, {"", "pods", "eviction", "devbox", ""},
			{"", "pods", "exec", "rook-ceph", ""}, {"", "pods", "attach", "rook-ceph", ""}, {"", "pods", "portforward", "rook-ceph", ""},
			{"", "pods", "status", "rook-ceph", ""}, {"", "pods", "binding", "rook-ceph", ""}, {"", "pods", "ephemeralcontainers", "rook-ceph", ""},
			{"", "pods", "log", "rook-ceph", ""}, {"", "secrets", "", "jita-system", ""}, {"", "secrets", "", "kube-system", ""},
			{"", "configmaps", "", "kube-system", ""}, {"", "serviceaccounts", "", "jita-system", ""}, {"", "serviceaccounts", "token", "jita-system", ""},
			{"", "persistentvolumes", "", "", ""}, {"", "persistentvolumeclaims", "", "devbox", ""}, {"", "namespaces", "", "", ""},
			{"", "users", "", "", ""}, {"", "groups", "", "", ""}, {"authentication.k8s.io", "uids", "", "", ""}, {"authentication.k8s.io", "userextras", "scopes", "", ""},
			{"policy", "poddisruptionbudgets", "", "rook-ceph", ""},
			{"kubevirt.io", "virtualmachineinstancemigrations", "", "devbox", ""}, {"kubevirt.io", "virtualmachineinstancemigrations", "", "rook-ceph", ""},
			{"kubevirt.io", "virtualmachineinstancemigrations", "", "", ""}, {"kubevirt.io", "virtualmachineinstances", "", "devbox", ""},
			{"kubevirt.io", "virtualmachines", "", "devbox", ""},
			{"admissionregistration.k8s.io", "validatingadmissionpolicies", "", "", ""}, {"admissionregistration.k8s.io", "validatingadmissionpolicybindings", "", "", ""},
			{"rbac.authorization.k8s.io", "clusterrolebindings", "", "", ""}, {"rbac.authorization.k8s.io", "rolebindings", "", "jita-system", ""},
			{"rbac.authorization.k8s.io", "clusterroles", "", "", ""}, {"coordination.k8s.io", "leases", "", "jita-system", ""},
			{"certificates.k8s.io", "certificatesigningrequests", "", "", ""},
			{"jita.axolotl.cloud", "talosupgrades", "", "jita", ""}, {"jita.axolotl.cloud", "talosupgrades", "status", "jita", ""},
			{"jita.axolotl.cloud", "accessrequests", "", "jita", ""},
		}
		for _, res := range resources {
			for _, verb := range verbs {
				a := res
				a.verb = verb
				sar, err := adminCS.AuthorizationV1().SubjectAccessReviews().Create(ctx, &authzv1.SubjectAccessReview{Spec: authzv1.SubjectAccessReviewSpec{
					User:   NodeDrainUsername,
					Groups: []string{"system:serviceaccounts", "system:serviceaccounts:" + NodeDrainServiceAccountNamespace, "system:authenticated"},
					ResourceAttributes: &authzv1.ResourceAttributes{
						Group: a.group, Resource: a.resource, Subresource: a.subresource, Namespace: a.namespace, Verb: a.verb,
					},
				}}, metav1.CreateOptions{})
				if err != nil {
					t.Fatal(err)
				}
				if sar.Status.Allowed != allowed[a] {
					t.Errorf("drain RBAC for %+v: allowed=%v, want %v", a, sar.Status.Allowed, allowed[a])
				}
			}
		}

		// The same, as real requests the drain identity sends.
		q := mkPod("kube-system", "p-rbac")
		denied := map[string]error{}
		_, denied["node list"] = drainCS.CoreV1().Nodes().List(ctx, metav1.ListOptions{})
		denied["node delete"] = drainCS.CoreV1().Nodes().Delete(ctx, "n-rbac", metav1.DeleteOptions{})
		_, denied["nodes/status"] = drainCS.CoreV1().Nodes().Patch(ctx, "n-rbac", types.MergePatchType, []byte(`{"status":{"capacity":{"pods":"1"}}}`), metav1.PatchOptions{}, "status")
		_, denied["pod get"] = drainCS.CoreV1().Pods(q.Namespace).Get(ctx, q.Name, metav1.GetOptions{})
		denied["pod delete"] = drainCS.CoreV1().Pods(q.Namespace).Delete(ctx, q.Name, metav1.DeleteOptions{})
		_, denied["secret list"] = drainCS.CoreV1().Secrets("jita-system").List(ctx, metav1.ListOptions{})
		exp := int64(600)
		_, denied["serviceaccounts/token"] = drainCS.CoreV1().ServiceAccounts("jita-system").CreateToken(ctx, NodeDrainServiceAccountName, &authenticationv1.TokenRequest{Spec: authenticationv1.TokenRequestSpec{ExpirationSeconds: &exp}}, metav1.CreateOptions{})
		denied["VMIM outside devbox"] = createVMIM(drainDyn, "rook-ceph", vmim(kubevirtMeta(), map[string]any{"vmiName": "devbox"}))
		denied["drain policy delete"] = drainCS.AdmissionregistrationV1().ValidatingAdmissionPolicies().Delete(ctx, NodeDrainPolicyName, metav1.DeleteOptions{})
		denied["talosupgrade binding delete"] = drainCS.AdmissionregistrationV1().ValidatingAdmissionPolicyBindings().Delete(ctx, TalosUpgradePolicyName, metav1.DeleteOptions{})
		for name, err := range denied {
			if !isRBACForbidden(err) {
				t.Errorf("%s: want RBAC Forbidden, got %v", name, err)
			}
		}
		// The overlay's own read grants for the provider stay read-only.
		for _, verb := range []string{"create", "update", "patch", "delete"} {
			for _, res := range []access{
				{"", "persistentvolumes", "", "", ""}, {"", "persistentvolumeclaims", "", "devbox", ""},
				{"kubevirt.io", "virtualmachineinstancemigrations", "", "devbox", ""},
				{"admissionregistration.k8s.io", "validatingadmissionpolicies", "", "", ""},
			} {
				sar, err := adminCS.AuthorizationV1().SubjectAccessReviews().Create(ctx, &authzv1.SubjectAccessReview{Spec: authzv1.SubjectAccessReviewSpec{
					User:   "system:serviceaccount:jita-system:jita-talos-provider",
					Groups: []string{"system:serviceaccounts", "system:serviceaccounts:jita-system", "system:authenticated"},
					ResourceAttributes: &authzv1.ResourceAttributes{
						Group: res.group, Resource: res.resource, Namespace: res.namespace, Verb: verb, Name: NodeDrainPolicyName,
					},
				}}, metav1.CreateOptions{})
				if err != nil {
					t.Fatal(err)
				}
				if sar.Status.Allowed {
					t.Errorf("provider may %s %+v", verb, res)
				}
			}
		}
		if err := admin.Create(ctx, &unstructured.Unstructured{Object: map[string]any{
			"apiVersion": "admissionregistration.k8s.io/v1", "kind": "ValidatingAdmissionPolicyBinding",
			"metadata": map[string]any{"name": NodeDrainPolicyName},
			"spec":     map[string]any{"policyName": NodeDrainPolicyName, "validationActions": []any{"Deny"}},
		}}); err != nil {
			t.Fatal(err)
		}
	})

	// ---- 5. The guarded writer on the real API server. ----
	t.Run("writer", func(t *testing.T) {
		node := mkNode("cp-1", false, "")
		other := mkNode("n-mint-other", false, "")
		providerReader, err := client.New(providerCfg, client.Options{Scheme: scheme})
		if err != nil {
			t.Fatal(err)
		}
		grant := v1alpha1.CatalogGrant{
			Name: "talos-node-maintenance", Provider: talos.ProviderName, Target: v1alpha1.TargetRequired,
			DefaultDuration: metav1.Duration{Duration: 90 * time.Minute}, MaxDuration: metav1.Duration{Duration: 2 * time.Hour},
			Config: makeRawJSON(t, map[string]any{
				"mode": "controller", "operation": "NodeMaintenance",
				"endpoints":   map[string]string{"cp-1": "10.0.0.1:50000"},
				"maintenance": map[string]any{"prometheus": map[string]any{}, "minMemAvailableGiB": 15},
				"nodeMaintenance": map[string]any{
					"allowedActions": []string{"Reboot"},
					"allowedVMIs":    []map[string]string{{"namespace": "devbox", "name": "devbox"}},
				},
			}),
		}
		parsed, err := talos.ParseConfig(grant)
		if err != nil {
			t.Fatal(err)
		}
		tu := nodeMaintenanceTU("nm")
		tu.UID = ""
		tu.Spec.Requester = v1alpha1.ServiceAccountReference{Namespace: devboxPod.Namespace, Name: "devbox"}
		sa, err := adminCS.CoreV1().ServiceAccounts(devboxPod.Namespace).Get(ctx, "devbox", metav1.GetOptions{})
		if err != nil {
			t.Fatal(err)
		}
		tu.Spec.RequesterUID = string(sa.UID)
		requester := clientAs(t, cfg, scheme, "system:serviceaccount:devbox:devbox", tu.Spec.RequesterUID, "system:masters")
		if err := requester.Create(ctx, tu); err != nil {
			t.Fatal(err)
		}
		plan, err := talos.ComputeUpgradePlan(tu, parsed)
		if err != nil {
			t.Fatal(err)
		}
		tu.Status = v1alpha1.TalosUpgradeStatus{
			Phase: v1alpha1.TalosUpgradePhaseRunning, AccessRequestName: "ar-1", AccessRequestUID: "ar-uid-1",
			ApprovedPlanDigest: plan.Digest, ApprovedEndpoints: plan.Endpoints, ApprovedEtcdEndpoints: plan.EtcdEndpoints,
			NodeMaintenance: &v1alpha1.TalosNodeMaintenanceStatus{Nodes: []v1alpha1.TalosNodeMaintenanceNodeStatus{{
				Name: node.Name, Step: v1alpha1.TalosNodeMaintenanceStepMigrateVMIs, KubeNodeUID: node.UID,
			}}},
		}
		if err := providerReader.Status().Update(ctx, tu); err != nil {
			t.Fatal(err)
		}
		expiresAt := time.Now().Add(time.Hour)
		verifier := stubLiveGrantVerifier{fn: func(context.Context, client.ObjectKey, types.UID, provider.Provider) (controller.LiveGrantVerification, error) {
			return controller.LiveGrantVerification{
				Request: &v1alpha1.AccessRequest{
					ObjectMeta: metav1.ObjectMeta{Name: "ar-1", Namespace: "jita", UID: "ar-uid-1"},
					Spec:       v1alpha1.AccessRequestSpec{Grant: grant.Name, Target: talos.FormatControllerTarget(tu.Name, tu.UID), Requester: tu.Spec.Requester, RequesterUID: tu.Spec.RequesterUID},
					Status: v1alpha1.AccessRequestStatus{
						Phase: v1alpha1.PhaseGranted, Provider: talos.ProviderName, GrantRef: talos.ControllerGrantRef(tu.Namespace, tu.Name, tu.UID),
						ExpiresAt: &metav1.Time{Time: expiresAt}, Approvals: []v1alpha1.Approval{{PlanDigest: plan.Digest}},
					},
				},
				Grant: grant,
			}, nil
		}}
		rec := func(kc *rest.Config, pod *corev1.Pod) *Reconciler {
			return &Reconciler{
				KubeConfig: kc, UpgradeNamespace: "jita", GrantVerifier: verifier, ValidationWaitTimeout: 50 * time.Millisecond,
				APIReader:       providerReader,
				NodeMaintenance: true,
				ProviderPod:     &maintenance.PodIdentity{Namespace: pod.Namespace, Name: pod.Name, UID: string(pod.UID)},
			}
		}
		mint := func(r *Reconciler) (*nodeDrainWriter, error) {
			return r.newNodeDrainWriter(ctx, tu, node.Name, tu.Status.NodeMaintenance.Nodes[0].Step, expiresAt)
		}
		setStep := func(step v1alpha1.TalosNodeMaintenanceStep) {
			t.Helper()
			tu.Status.NodeMaintenance.Nodes[0].Step = step
			if err := providerReader.Status().Update(ctx, tu); err != nil {
				t.Fatal(err)
			}
		}

		// Digests matching is not enough: wait for the real dry-run denial.
		var writer *nodeDrainWriter
		deadline := time.Now().Add(30 * time.Second)
		for {
			writer, err = mint(rec(providerCfg, providerPod))
			if err == nil {
				break
			}
			if !strings.Contains(err.Error(), "admission is not ready") || time.Now().After(deadline) {
				t.Fatalf("restored drain policy not enforced: %v", err)
			}
			time.Sleep(200 * time.Millisecond)
		}
		vmiResource := adminDyn.Resource(nodeDrainKubeVirtVersion.WithResource("virtualmachineinstances")).Namespace("devbox")
		createVMI := func(name, placement string) *unstructured.Unstructured {
			t.Helper()
			vmi, err := vmiResource.Create(ctx, &unstructured.Unstructured{Object: map[string]any{
				"apiVersion": "kubevirt.io/v1", "kind": "VirtualMachineInstance",
				"metadata": map[string]any{"name": name},
				"status": map[string]any{"nodeName": placement, "phase": "Running",
					"conditions": []any{map[string]any{"type": "LiveMigratable", "status": "True"}}},
			}}, metav1.CreateOptions{})
			if err != nil {
				t.Fatal(err)
			}
			return vmi
		}
		vmi := createVMI("devbox", other.Name)
		vmiKey := client.ObjectKeyFromObject(vmi)
		if _, err := writer.createMigration(vmiKey, vmi.GetUID()); err == nil || !strings.Contains(err.Error(), "no migration intent") {
			t.Fatalf("created a migration without a recorded intent: %v", err)
		}
		intent := metav1.NewTime(time.Now())
		tu.Status.NodeMaintenance.Nodes[0].MigrateVMIs = []v1alpha1.TalosNodeMaintenanceVMI{
			{Namespace: "devbox", Name: "devbox", MigrationStartedAt: &intent},
			{Namespace: "devbox", Name: "not-approved", MigrationStartedAt: &intent},
		}
		setStep(v1alpha1.TalosNodeMaintenanceStepMigrateVMIs)
		if _, err := writer.createMigration(vmiKey, vmi.GetUID()); err == nil || !strings.Contains(err.Error(), "not live-migratable on Node cp-1") {
			t.Fatalf("migrated an approved VMI from another Node: %v", err)
		}
		if err := unstructured.SetNestedField(vmi.Object, node.Name, "status", "nodeName"); err != nil {
			t.Fatal(err)
		}
		if _, err := vmiResource.Update(ctx, vmi, metav1.UpdateOptions{}); err != nil {
			t.Fatal(err)
		}
		unapproved := createVMI("not-approved", node.Name)
		if _, err := writer.createMigration(client.ObjectKeyFromObject(unapproved), unapproved.GetUID()); err == nil || !strings.Contains(err.Error(), "not in the approved") {
			t.Fatalf("migrated an unapproved VMI: %v", err)
		}
		migration, err := writer.createMigration(vmiKey, vmi.GetUID())
		if err != nil {
			t.Fatalf("create migration: %v", err)
		}
		ref := &v1alpha1.TalosNodeMaintenanceMigration{Namespace: vmiKey.Namespace, Name: migration.GetName(), VMIName: vmiKey.Name, UID: migration.GetUID()}
		tu.Status.NodeMaintenance.Nodes[0].Migration = ref
		setStep(v1alpha1.TalosNodeMaintenanceStepMigrateVMIs)
		if got, err := writer.resumeMigration(); err != nil || got.GetUID() != ref.UID {
			t.Fatalf("resume migration: %v, %v", got, err)
		}
		labels := migration.GetLabels()
		labels[nodeDrainRunLabel] = runUID
		migration.SetLabels(labels)
		if _, err := adminDyn.Resource(vmimGVR).Namespace(vmiKey.Namespace).Update(ctx, migration, metav1.UpdateOptions{}); err != nil {
			t.Fatal(err)
		}
		if _, err := writer.resumeMigration(); err == nil || !strings.Contains(err.Error(), "does not match the recorded UID, VMI") {
			t.Fatalf("resumed a migration with a different run label: %v", err)
		}

		setStep(v1alpha1.TalosNodeMaintenanceStepCordon)
		writer, err = mint(rec(providerCfg, providerPod))
		if err != nil {
			t.Fatal(err)
		}
		if err := writer.cordon(); err != nil {
			t.Fatalf("cordon with the guarded writer: %v", err)
		}
		readNode := func(name string) *corev1.Node {
			t.Helper()
			got, err := adminCS.CoreV1().Nodes().Get(ctx, name, metav1.GetOptions{})
			if err != nil {
				t.Fatal(err)
			}
			return got
		}
		if got := readNode(node.Name); !got.Spec.Unschedulable || got.Annotations[v1alpha1.TalosMaintenanceCordonAnnotation] != string(tu.UID) ||
			got.Labels["role"] != "worker" || got.Annotations["keep"] != "me" {
			t.Fatalf("cordon did not preserve the Node metadata and mark it with the real run UID: %+v", got)
		}
		if readNode(other.Name).Spec.Unschedulable {
			t.Fatal("cordon changed a different Node")
		}
		if err := writer.uncordon(); err == nil || !strings.Contains(err.Error(), "bound to Cordon") {
			t.Fatalf("Cordon writer accepted Uncordon: %v", err)
		}
		setStep(v1alpha1.TalosNodeMaintenanceStepDrain)
		if err := writer.cordon(); err == nil || !strings.Contains(err.Error(), `at step "Drain"`) {
			t.Fatalf("Cordon writer survived a live step change: %v", err)
		}
		writer, err = mint(rec(providerCfg, providerPod))
		if err != nil {
			t.Fatal(err)
		}
		createPod := func(name, placement string) *corev1.Pod {
			t.Helper()
			pod, err := adminCS.CoreV1().Pods("devbox").Create(ctx, &corev1.Pod{
				ObjectMeta: metav1.ObjectMeta{Name: name},
				Spec: corev1.PodSpec{NodeName: placement,
					Containers: []corev1.Container{{Name: "c", Image: "example.invalid/c"}}},
			}, metav1.CreateOptions{})
			if err != nil {
				t.Fatal(err)
			}
			return pod
		}
		offNode, onNode := createPod("off-node", other.Name), createPod("on-node", node.Name)
		if err := writer.evict(client.ObjectKeyFromObject(offNode), offNode.UID, time.Time{}); err == nil || !strings.Contains(err.Error(), "placement on Node cp-1") {
			t.Fatalf("Drain writer accepted a Pod on another Node: %v", err)
		}
		if err := writer.evict(client.ObjectKeyFromObject(onNode), offNode.UID, time.Time{}); err == nil || !strings.Contains(err.Error(), "requested UID") {
			t.Fatalf("Drain writer accepted a different Pod UID: %v", err)
		}
		if err := writer.evict(client.ObjectKeyFromObject(onNode), onNode.UID, time.Now().Add(-time.Second)); !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("Drain writer accepted an expired validUntil cap: %v", err)
		}
		if err := writer.evict(client.ObjectKeyFromObject(onNode), onNode.UID, time.Now().Add(time.Minute)); err != nil {
			t.Fatalf("evict on the target Node: %v", err)
		}
		if got, err := adminCS.CoreV1().Pods(onNode.Namespace).Get(ctx, onNode.Name, metav1.GetOptions{}); !apierrors.IsNotFound(err) && (err != nil || got.DeletionTimestamp == nil) {
			t.Fatalf("target Pod not evicted: %v, %v", got, err)
		}

		setStep(v1alpha1.TalosNodeMaintenanceStepUncordon)
		writer, err = mint(rec(providerCfg, providerPod))
		if err != nil {
			t.Fatal(err)
		}
		setMarker := func(marker string) {
			t.Helper()
			current := readNode(node.Name)
			current.Annotations[v1alpha1.TalosMaintenanceCordonAnnotation] = marker
			if _, err := adminCS.CoreV1().Nodes().Update(ctx, current, metav1.UpdateOptions{}); err != nil {
				t.Fatal(err)
			}
		}
		setMarker(runUID)
		if err := writer.uncordon(); err == nil || !strings.Contains(err.Error(), "not cordoned by this run") {
			t.Fatalf("Uncordon writer accepted another run's marker: %v", err)
		}
		setMarker(string(tu.UID))

		// The flag off.
		r := rec(providerCfg, providerPod)
		r.NodeMaintenance = false
		if cfg, err := mint(r); err == nil || cfg != nil {
			t.Fatal("mint with the flag off succeeded")
		}

		// Policy drift on the live cluster.
		var live = &unstructured.Unstructured{}
		live.SetGroupVersionKind(schema.GroupVersionKind{Group: "admissionregistration.k8s.io", Version: "v1", Kind: "ValidatingAdmissionPolicy"})
		if err := admin.Get(ctx, client.ObjectKey{Name: NodeDrainPolicyName}, live); err != nil {
			t.Fatal(err)
		}
		original := live.DeepCopy()
		validations, _, _ := unstructured.NestedSlice(live.Object, "spec", "validations")
		validations = validations[:len(validations)-1]
		if err := unstructured.SetNestedSlice(live.Object, validations, "spec", "validations"); err != nil {
			t.Fatal(err)
		}
		if err := admin.Update(ctx, live); err != nil {
			t.Fatal(err)
		}
		if err := writer.uncordon(); err == nil || !strings.Contains(err.Error(), "does not match the shipped policy") {
			t.Fatalf("existing writer dispatched with a drifted drain policy: %v", err)
		}
		if !readNode(node.Name).Spec.Unschedulable {
			t.Fatal("a drifted writer uncordoned the Node")
		}
		if cfg, err := mint(rec(providerCfg, providerPod)); err == nil || cfg != nil || !strings.Contains(err.Error(), "does not match the shipped policy") {
			t.Fatalf("mint with a drifted drain policy: want refusal, got %v", err)
		}
		if err := admin.Get(ctx, client.ObjectKey{Name: NodeDrainPolicyName}, live); err != nil {
			t.Fatal(err)
		}
		original.SetResourceVersion(live.GetResourceVersion())
		if err := admin.Update(ctx, original); err != nil {
			t.Fatal(err)
		}
		if err := writer.uncordon(); err == nil || !strings.Contains(err.Error(), "stopped after") {
			t.Fatalf("writer reused after observing policy drift: %v", err)
		}
		writer, err = mint(rec(providerCfg, providerPod))
		if err != nil {
			t.Fatal(err)
		}
		if err := writer.uncordon(); err != nil {
			t.Fatalf("uncordon after restoring the policy: %v", err)
		}
		if got := readNode(node.Name); got.Spec.Unschedulable || got.Annotations[v1alpha1.TalosMaintenanceCordonAnnotation] != "" || got.Annotations["keep"] != "me" {
			t.Fatalf("uncordon did not preserve unrelated metadata: %+v", got)
		}

		// The devbox SA can't mint, even running this code with its own Pod.
		if cfg, err := mint(rec(devboxCfg, devboxPod)); err == nil || cfg != nil || !strings.Contains(err.Error(), "forbidden") {
			t.Fatalf("mint as devbox: want refusal, got %v", err)
		}
		// Nor with the provider's Pod identity but its own credential.
		if cfg, err := mint(rec(devboxCfg, providerPod)); err == nil || cfg != nil {
			t.Fatalf("mint as devbox claiming the provider Pod: want refusal, got %v", err)
		}

		// Deleting the provider Pod ends the drain identity: the API server
		// stops accepting its bound token within its token cache TTL.
		zero := int64(0)
		if err := adminCS.CoreV1().Pods(providerPod.Namespace).Delete(ctx, providerPod.Name, metav1.DeleteOptions{GracePeriodSeconds: &zero}); err != nil {
			t.Fatal(err)
		}
		deadline = time.Now().Add(30 * time.Second)
		for {
			_, err := drainCS.CoreV1().Nodes().Get(ctx, node.Name, metav1.GetOptions{})
			if apierrors.IsUnauthorized(err) {
				break
			}
			if time.Now().After(deadline) {
				t.Fatalf("drain config still authenticates 30s after its Pod was deleted: %v", err)
			}
			time.Sleep(500 * time.Millisecond)
		}
		if cfg, err := mint(rec(providerCfg, providerPod)); err == nil || cfg != nil {
			t.Fatal("mint after the provider Pod was deleted succeeded")
		}
	})

	t.Run("rollback revokes access before removing admission", func(t *testing.T) {
		for _, err := range []error{
			adminCS.RbacV1().RoleBindings("devbox").Delete(ctx, "jita-talos-node-drain-migrate", metav1.DeleteOptions{}),
			adminCS.RbacV1().RoleBindings("jita-system").Delete(ctx, "jita-talos-provider-node-drain", metav1.DeleteOptions{}),
			adminCS.RbacV1().ClusterRoleBindings().Delete(ctx, NodeDrainServiceAccountName, metav1.DeleteOptions{}),
		} {
			if err != nil {
				t.Fatal(err)
			}
		}
		migrate := authzv1.ResourceAttributes{Verb: "create", Group: "kubevirt.io", Resource: "virtualmachineinstancemigrations", Namespace: "devbox"}
		deadline := time.Now().Add(30 * time.Second)
		for accessAllowed(providerUsername, impersonate) || accessAllowed(NodeDrainUsername, patch) || accessAllowed(NodeDrainUsername, migrate) {
			if time.Now().After(deadline) {
				t.Fatal("drain access remained after deleting the RBAC bindings")
			}
			time.Sleep(200 * time.Millisecond)
		}
		bindings := adminCS.AdmissionregistrationV1().ValidatingAdmissionPolicyBindings()
		if _, err := bindings.Get(ctx, NodeDrainPolicyName, metav1.GetOptions{}); err != nil {
			t.Fatalf("admission was removed before checking that RBAC was revoked: %v", err)
		}
		if err := bindings.Delete(ctx, NodeDrainPolicyName, metav1.DeleteOptions{}); err != nil {
			t.Fatal(err)
		}
		if accessAllowed(providerUsername, impersonate) || accessAllowed(NodeDrainUsername, patch) || accessAllowed(NodeDrainUsername, migrate) {
			t.Fatal("drain access after removing admission")
		}
	})
}

// clientConfigFor returns a config with an unbound token for ns/name.
func clientConfigFor(t *testing.T, ctx context.Context, adminCS kubernetes.Interface, base *rest.Config, ns, name string) *rest.Config {
	t.Helper()
	exp := int64(600)
	tr, err := adminCS.CoreV1().ServiceAccounts(ns).CreateToken(ctx, name, &authenticationv1.TokenRequest{Spec: authenticationv1.TokenRequestSpec{ExpirationSeconds: &exp}}, metav1.CreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	c := rest.AnonymousClientConfig(base)
	c.BearerToken = tr.Status.Token
	return c
}
