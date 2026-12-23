package upgrade

import (
	"context"
	"os"
	"path/filepath"
	"slices"
	"testing"

	apiextensionsv1 "k8s.io/apiextensions-apiserver/pkg/apis/apiextensions/v1"
	"k8s.io/apimachinery/pkg/util/yaml"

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
