package upgrade

import (
	"bytes"
	"errors"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"

	admissionv1 "k8s.io/api/admissionregistration/v1"
	rbacv1 "k8s.io/api/rbac/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	k8syaml "k8s.io/apimachinery/pkg/util/yaml"
	"sigs.k8s.io/kustomize/api/krusty"
	"sigs.k8s.io/kustomize/kyaml/filesys"
)

func decodeVAPDocs(t *testing.T, raw []byte) (map[string]admissionv1.ValidatingAdmissionPolicy, map[string]admissionv1.ValidatingAdmissionPolicyBinding) {
	t.Helper()
	policies := map[string]admissionv1.ValidatingAdmissionPolicy{}
	bindings := map[string]admissionv1.ValidatingAdmissionPolicyBinding{}
	dec := k8syaml.NewYAMLOrJSONDecoder(bytes.NewReader(raw), 4096)
	for {
		var u unstructured.Unstructured
		err := dec.Decode(&u)
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			t.Fatalf("decode YAML: %v", err)
		}
		if len(u.Object) == 0 {
			continue
		}
		switch u.GetKind() {
		case "ValidatingAdmissionPolicy":
			var p admissionv1.ValidatingAdmissionPolicy
			if err := runtime.DefaultUnstructuredConverter.FromUnstructured(u.Object, &p); err != nil {
				t.Fatalf("convert ValidatingAdmissionPolicy %q: %v", u.GetName(), err)
			}
			policies[p.Name] = p
		case "ValidatingAdmissionPolicyBinding":
			var b admissionv1.ValidatingAdmissionPolicyBinding
			if err := runtime.DefaultUnstructuredConverter.FromUnstructured(u.Object, &b); err != nil {
				t.Fatalf("convert ValidatingAdmissionPolicyBinding %q: %v", u.GetName(), err)
			}
			bindings[b.Name] = b
		}
	}
	return policies, bindings
}

func renderKustomizeDir(t *testing.T, dir string) []byte {
	t.Helper()
	absDir, err := filepath.Abs(dir)
	if err != nil {
		t.Fatalf("abs path %q: %v", dir, err)
	}
	k := krusty.MakeKustomizer(krusty.MakeDefaultOptions())
	resMap, err := k.Run(filesys.MakeFsOnDisk(), absDir)
	if err != nil {
		t.Fatalf("kustomize render %q: %v", dir, err)
	}
	out, err := resMap.AsYaml()
	if err != nil {
		t.Fatalf("kustomize AsYaml %q: %v", dir, err)
	}
	return out
}

func assertVAPSpecsEqual(t *testing.T, name string, want, got admissionv1.ValidatingAdmissionPolicySpec) {
	t.Helper()
	wn := normalizeVAPSpec(want)
	gn := normalizeVAPSpec(got)
	if reflect.DeepEqual(wn, gn) {
		return
	}
	for i := 0; i < len(wn.Variables) && i < len(gn.Variables); i++ {
		if wn.Variables[i] != gn.Variables[i] {
			t.Errorf("ValidatingAdmissionPolicy %q variable[%d] (%s) differs:\n  embedded:  %q\n  kustomize: %q",
				name, i, wn.Variables[i].Name, wn.Variables[i].Expression, gn.Variables[i].Expression)
		}
	}
	for i := 0; i < len(wn.Validations) && i < len(gn.Validations); i++ {
		if wn.Validations[i] != gn.Validations[i] {
			t.Errorf("ValidatingAdmissionPolicy %q validation[%d] differs:\n  embedded:  %q\n  kustomize: %q",
				name, i, wn.Validations[i].Expression, gn.Validations[i].Expression)
		}
	}
	t.Fatalf("ValidatingAdmissionPolicy %q normalized spec differs between embedded loader and kustomize render", name)
}

func TestShippedManifestSyncPolicyMatchesKustomizeRender(t *testing.T) {
	shippedPolicy, shippedBinding, err := loadShippedManifestSyncPolicy()
	if err != nil {
		t.Fatalf("loadShippedManifestSyncPolicy: %v", err)
	}

	talosRendered := renderKustomizeDir(t, filepath.Join("..", "..", "..", "..", "deploy", "providers", "talos"))
	talosPolicies, talosBindings := decodeVAPDocs(t, talosRendered)

	gotPolicy, ok := talosPolicies[ManifestSyncPolicyName]
	if !ok {
		t.Fatalf("kustomize render of deploy/providers/talos missing ValidatingAdmissionPolicy %q", ManifestSyncPolicyName)
	}
	assertVAPSpecsEqual(t, ManifestSyncPolicyName, shippedPolicy.Spec, gotPolicy.Spec)

	gotBinding, ok := talosBindings[ManifestSyncPolicyName]
	if !ok {
		t.Fatalf("kustomize render of deploy/providers/talos missing ValidatingAdmissionPolicyBinding %q", ManifestSyncPolicyName)
	}
	if !reflect.DeepEqual(normalizeVAPBindingSpec(shippedBinding.Spec), normalizeVAPBindingSpec(gotBinding.Spec)) {
		t.Fatalf("ValidatingAdmissionPolicyBinding %q spec differs between embedded loader and kustomize render:\n  embedded:  %+v\n  kustomize: %+v",
			ManifestSyncPolicyName, shippedBinding.Spec, gotBinding.Spec)
	}

	// Verify every other ValidatingAdmissionPolicy under deploy/ also parses
	// identically between direct apimachinery decoding and kustomize rendering.
	for _, tc := range []struct {
		dir      string
		rawFile  string
		rendered map[string]admissionv1.ValidatingAdmissionPolicy
	}{
		{
			dir:      filepath.Join("..", "..", "..", "..", "deploy", "providers", "talos"),
			rawFile:  filepath.Join("..", "..", "..", "..", "deploy", "providers", "talos", "validatingadmissionpolicy.yaml"),
			rendered: talosPolicies,
		},
		{
			dir:     filepath.Join("..", "..", "..", "..", "deploy", "policy"),
			rawFile: filepath.Join("..", "..", "..", "..", "deploy", "policy", "validatingadmissionpolicy.yaml"),
		},
	} {
		rawBytes, err := os.ReadFile(tc.rawFile)
		if err != nil {
			t.Fatalf("read %s: %v", tc.rawFile, err)
		}
		rawPolicies, _ := decodeVAPDocs(t, rawBytes)
		renderedPolicies := tc.rendered
		if renderedPolicies == nil {
			renderedPolicies, _ = decodeVAPDocs(t, renderKustomizeDir(t, tc.dir))
		}
		for name, rawPolicy := range rawPolicies {
			got, ok := renderedPolicies[name]
			if !ok {
				t.Fatalf("kustomize render of %s missing ValidatingAdmissionPolicy %q", tc.dir, name)
			}
			assertVAPSpecsEqual(t, name, rawPolicy.Spec, got.Spec)
		}
	}
}

func TestShippedNodeDrainPolicyMatchesKustomizeRender(t *testing.T) {
	shippedPolicy, shippedBinding, err := loadShippedPolicy(NodeDrainPolicyName)
	if err != nil {
		t.Fatalf("loadShippedPolicy(%s): %v", NodeDrainPolicyName, err)
	}
	rendered := renderKustomizeDir(t, filepath.Join("..", "..", "..", "..", "deploy", "providers", "talos", "node-maintenance"))
	policies, bindings := decodeVAPDocs(t, rendered)
	gotPolicy, ok := policies[NodeDrainPolicyName]
	if !ok {
		t.Fatalf("node-maintenance overlay render lacks ValidatingAdmissionPolicy %q", NodeDrainPolicyName)
	}
	assertVAPSpecsEqual(t, NodeDrainPolicyName, shippedPolicy.Spec, gotPolicy.Spec)
	gotBinding, ok := bindings[NodeDrainPolicyName]
	if !ok {
		t.Fatalf("node-maintenance overlay render lacks ValidatingAdmissionPolicyBinding %q", NodeDrainPolicyName)
	}
	if !reflect.DeepEqual(normalizeVAPBindingSpec(shippedBinding.Spec), normalizeVAPBindingSpec(gotBinding.Spec)) {
		t.Fatalf("ValidatingAdmissionPolicyBinding %q differs between embedded loader and kustomize render", NodeDrainPolicyName)
	}
	if len(gotBinding.Spec.ValidationActions) != 1 || gotBinding.Spec.ValidationActions[0] != admissionv1.Deny || gotBinding.Spec.MatchResources != nil {
		t.Fatalf("ValidatingAdmissionPolicyBinding %q must Deny without narrowing: %+v", NodeDrainPolicyName, gotBinding.Spec)
	}
	if gotPolicy.Spec.FailurePolicy == nil || *gotPolicy.Spec.FailurePolicy != admissionv1.Fail {
		t.Fatalf("ValidatingAdmissionPolicy %q must fail closed", NodeDrainPolicyName)
	}
	rules := gotPolicy.Spec.MatchConstraints.ResourceRules
	if len(rules) != 1 || !reflect.DeepEqual(rules[0].APIGroups, []string{"*"}) || !reflect.DeepEqual(rules[0].APIVersions, []string{"*"}) ||
		!reflect.DeepEqual(rules[0].Operations, []admissionv1.OperationType{admissionv1.OperationAll}) || !reflect.DeepEqual(rules[0].Resources, []string{"*/*"}) ||
		len(gotPolicy.Spec.MatchConstraints.ExcludeResourceRules) != 0 {
		t.Fatalf("ValidatingAdmissionPolicy %q must match every request: %+v", NodeDrainPolicyName, gotPolicy.Spec.MatchConstraints)
	}
}

// TestNodeMaintenanceOverlayRBAC pins the overlay's RBAC: the only
// impersonation is of the drain ServiceAccount, namespaced, by name; no rule
// uses a wildcard; and the base install grants none of it.
func TestNodeMaintenanceOverlayRBAC(t *testing.T) {
	deployTalos := filepath.Join("..", "..", "..", "..", "deploy", "providers", "talos")
	rendered := renderKustomizeDir(t, filepath.Join(deployTalos, "node-maintenance"))
	dec := k8syaml.NewYAMLOrJSONDecoder(bytes.NewReader(rendered), 4096)
	impersonations := 0
	kinds := map[string]int{}
	for {
		var u unstructured.Unstructured
		if err := dec.Decode(&u); errors.Is(err, io.EOF) {
			break
		} else if err != nil {
			t.Fatal(err)
		}
		if len(u.Object) == 0 {
			continue
		}
		kinds[u.GetKind()]++
		wave := u.GetAnnotations()["argocd.argoproj.io/sync-wave"]
		switch u.GetKind() {
		case "ValidatingAdmissionPolicy", "ValidatingAdmissionPolicyBinding":
			if wave != "-1" {
				t.Fatalf("%s %s must sync before drain RBAC and prune after it, got wave %q", u.GetKind(), u.GetName(), wave)
			}
		case "RoleBinding", "ClusterRoleBinding":
			if u.GetName() != "jita-talos-provider-node-maintenance" && wave != "2" {
				t.Fatalf("%s %s must sync after admission and prune before it, got wave %q", u.GetKind(), u.GetName(), wave)
			}
		}
		if u.GetKind() == "ServiceAccount" {
			if v, _, _ := unstructured.NestedBool(u.Object, "automountServiceAccountToken"); v || u.GetName() != NodeDrainServiceAccountName || u.GetNamespace() != NodeDrainServiceAccountNamespace {
				t.Fatalf("unexpected ServiceAccount %s/%s (automount must be false)", u.GetNamespace(), u.GetName())
			}
		}
		if u.GetKind() != "ClusterRole" && u.GetKind() != "Role" {
			continue
		}
		var role rbacv1.Role
		if err := runtime.DefaultUnstructuredConverter.FromUnstructured(u.Object, &role); err != nil {
			t.Fatal(err)
		}
		for _, r := range role.Rules {
			for _, list := range [][]string{r.Verbs, r.Resources, r.APIGroups, r.ResourceNames} {
				for _, v := range list {
					if strings.Contains(v, "*") {
						t.Fatalf("%s %s uses a wildcard: %+v", u.GetKind(), u.GetName(), r)
					}
				}
			}
			if !slices.Contains(r.Verbs, "impersonate") {
				continue
			}
			impersonations++
			if u.GetKind() != "Role" || u.GetNamespace() != NodeDrainServiceAccountNamespace ||
				!reflect.DeepEqual(r.Verbs, []string{"impersonate"}) || !reflect.DeepEqual(r.APIGroups, []string{""}) ||
				!reflect.DeepEqual(r.Resources, []string{"serviceaccounts"}) || !reflect.DeepEqual(r.ResourceNames, []string{NodeDrainServiceAccountName}) {
				t.Fatalf("%s %s/%s impersonates beyond the drain ServiceAccount: %+v", u.GetKind(), u.GetNamespace(), u.GetName(), r)
			}
		}
	}
	if impersonations != 1 {
		t.Fatalf("want exactly one impersonate rule in the overlay, got %d", impersonations)
	}
	want := map[string]int{"ServiceAccount": 1, "ValidatingAdmissionPolicy": 1, "ValidatingAdmissionPolicyBinding": 1, "ClusterRole": 2, "ClusterRoleBinding": 2, "Role": 1, "RoleBinding": 1}
	if !reflect.DeepEqual(kinds, want) {
		t.Fatalf("overlay objects %v, want %v", kinds, want)
	}
	for _, dir := range []string{deployTalos, filepath.Join(deployTalos, "maintenance-check"), filepath.Join("..", "..", "..", "..", "deploy")} {
		out := string(renderKustomizeDir(t, dir))
		if strings.Contains(out, NodeDrainServiceAccountName) || strings.Contains(out, "impersonate") {
			t.Fatalf("%s grants or names the node-drain identity outside the opt-in overlay", dir)
		}
	}
}
