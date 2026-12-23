package upgrade

import (
	"context"
	"os"
	"path/filepath"
	"slices"
	"testing"

	admissionregistrationv1 "k8s.io/api/admissionregistration/v1"
	corev1 "k8s.io/api/core/v1"
	discoveryv1 "k8s.io/api/discovery/v1"
	apiextensionsv1 "k8s.io/apiextensions-apiserver/pkg/apis/apiextensions/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/util/yaml"
	"k8s.io/utils/ptr"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"

	"github.com/axolotlcloud/jita/api/v1alpha1"
)

func operationEnum(t *testing.T, path string) []string {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var crd apiextensionsv1.CustomResourceDefinition
	if err := yaml.Unmarshal(raw, &crd); err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, v := range crd.Spec.Versions {
		op := v.Schema.OpenAPIV3Schema.Properties["spec"].Properties["operation"]
		for _, e := range op.Enum {
			out = append(out, string(e.Raw))
		}
	}
	return out
}

// TestNodeMaintenanceIsUnknownToOlderSchemas pins the version-skew argument:
// a rehearsal is operation NodeMaintenance, which the released schema's enum
// rejects, so neither an older CRD nor an older executor can read it as a
// legacy Reboot.
func TestNodeMaintenanceIsUnknownToOlderSchemas(t *testing.T) {
	old := operationEnum(t, filepath.Join("testdata", "talosupgrades-v0.4.1.yaml"))
	if len(old) == 0 || slices.Contains(old, `"NodeMaintenance"`) || slices.Contains(old, `"ClearMaintenanceLease"`) {
		t.Fatalf("released schema enum = %v", old)
	}
	cur := operationEnum(t, filepath.Join("..", "..", "..", "..", "deploy", "crd", "bases", "jita.axolotl.cloud_talosupgrades.yaml"))
	if !slices.Contains(cur, `"NodeMaintenance"`) || !slices.Contains(cur, `"ClearMaintenanceLease"`) {
		t.Fatalf("current schema enum = %v", cur)
	}
	// A plain Reboot TalosUpgrade never takes the maintenance route, and a
	// NodeMaintenance object never takes the Reboot executor.
	r := &Reconciler{}
	u := &v1alpha1.TalosUpgrade{Spec: v1alpha1.TalosUpgradeSpec{Operation: v1alpha1.TalosOperationNodeMaintenance}}
	if err := r.executeReboot(context.Background(), u, nil); err == nil {
		t.Fatal("executeReboot accepted a NodeMaintenance object")
	}
}

func TestWebhookBackendsNeedServiceOwnedSlices(t *testing.T) {
	s := runtime.NewScheme()
	for _, add := range []func(*runtime.Scheme) error{corev1.AddToScheme, discoveryv1.AddToScheme, admissionregistrationv1.AddToScheme} {
		if err := add(s); err != nil {
			t.Fatal(err)
		}
	}
	svc := &corev1.Service{ObjectMeta: metav1.ObjectMeta{Name: "hook", Namespace: "x", UID: "svc-uid"}}
	vwc := &admissionregistrationv1.ValidatingWebhookConfiguration{
		ObjectMeta: metav1.ObjectMeta{Name: "v"},
		Webhooks: []admissionregistrationv1.ValidatingWebhook{{
			Name:         "v.example.com",
			ClientConfig: admissionregistrationv1.WebhookClientConfig{Service: &admissionregistrationv1.ServiceReference{Namespace: "x", Name: "hook"}},
		}},
	}
	slice := func(owner bool) *discoveryv1.EndpointSlice {
		es := &discoveryv1.EndpointSlice{
			ObjectMeta:  metav1.ObjectMeta{Name: "hook-1", Namespace: "x", Labels: map[string]string{discoveryv1.LabelServiceName: "hook"}},
			AddressType: discoveryv1.AddressTypeIPv4,
			Endpoints:   []discoveryv1.Endpoint{{Addresses: []string{"10.0.0.1"}, Conditions: discoveryv1.EndpointConditions{Ready: ptr.To(true)}}},
		}
		if owner {
			es.OwnerReferences = []metav1.OwnerReference{{APIVersion: "v1", Kind: "Service", Name: "hook", UID: "svc-uid", Controller: ptr.To(true)}}
		}
		return es
	}
	for _, tc := range []struct {
		owned bool
		ok    bool
	}{{false, false}, {true, true}} {
		c := fake.NewClientBuilder().WithScheme(s).WithObjects(svc, vwc, slice(tc.owned)).Build()
		r := &Reconciler{Client: c, APIReader: c}
		err := r.checkWebhookBackends(context.Background())
		if (err == nil) != tc.ok {
			t.Errorf("owned=%v: err=%v", tc.owned, err)
		}
	}
}
