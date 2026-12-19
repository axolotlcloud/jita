package upgrade

import (
	"bytes"
	"errors"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"testing"

	admissionv1 "k8s.io/api/admissionregistration/v1"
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
