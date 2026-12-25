package web

import (
	"strings"
	"testing"

	"github.com/axolotlcloud/jita/api/v1alpha1"
	"github.com/axolotlcloud/jita/pkg/provider/talos"
	"github.com/axolotlcloud/jita/pkg/provider/talos/maintenance"
)

// The view can't tell a worker from an etcd member: the check resolves both
// to Kubernetes Node UIDs, so an alias, a bare host, or another address of
// the same Node still makes target-apiserver-readyz manual. The requester is
// always asked to attest it, with its case.
func TestNodeMaintenanceAlwaysAttestsTargetReadyz(t *testing.T) {
	cfg := talos.GrantConfig{Maintenance: &maintenance.Config{}}
	plan := &talos.UpgradePlan{
		Endpoints: map[string]string{
			"cp-1":     "10.0.0.11:50000",
			"cp-alias": "10.0.0.11:50000",
			"cp-other": "10.0.1.11:50000",
			"w-1":      "10.0.0.21:50000",
		},
		// Listed without the port, as the reviewer's example has it.
		EtcdMemberEndpoints: map[string]string{"cp-1": "10.0.0.11"},
	}
	attests := func(node string) string {
		tu := &v1alpha1.TalosUpgrade{Spec: v1alpha1.TalosUpgradeSpec{
			Operation:       v1alpha1.TalosOperationNodeMaintenance,
			Nodes:           []string{node},
			NodeMaintenance: &v1alpha1.TalosNodeMaintenanceSpec{Action: v1alpha1.TalosNodeMaintenanceReboot},
		}}
		for _, f := range formatNodeMaintenanceFacts(tu, cfg, plan) {
			if f.Label == "Requester attests" {
				return f.Value
			}
		}
		t.Fatalf("%s: no Requester attests fact", node)
		return ""
	}
	for _, node := range []string{"cp-1", "cp-alias", "cp-other", "w-1"} {
		got := attests(node)
		if !strings.Contains(got, "target-apiserver-readyz (unless a check verifies the target is a worker)") {
			t.Errorf("%s: attests %q, want target-apiserver-readyz with its case", node, got)
		}
		if strings.Contains(got, "-unconfigured") || strings.Contains(got, "boot-proof") || !strings.Contains(got, "apiserver-readyz") {
			t.Errorf("%s: attests %q", node, got)
		}
	}
}
