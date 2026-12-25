package web

import (
	"strings"
	"testing"

	"github.com/axolotlcloud/jita/api/v1alpha1"
	"github.com/axolotlcloud/jita/pkg/provider/talos"
	"github.com/axolotlcloud/jita/pkg/provider/talos/maintenance"
)

// On a worker, target-apiserver-readyz passes as not applicable, so the
// requester isn't asked to attest it; on an etcd member, they are.
func TestNodeMaintenanceAttestsTargetReadyzOnEtcdMembersOnly(t *testing.T) {
	cfg := talos.GrantConfig{Maintenance: &maintenance.Config{}}
	plan := &talos.UpgradePlan{
		Endpoints:           map[string]string{"cp-1": "10.0.0.1:50000", "w-1": "10.0.0.11:50000", "alias": "10.0.0.1:50000"},
		EtcdMemberEndpoints: map[string]string{"cp-1": "10.0.0.1:50000"},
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
	for node, want := range map[string]bool{"cp-1": true, "alias": true, "w-1": false} {
		got := attests(node)
		if strings.Contains(got, "target-apiserver-readyz") != want {
			t.Errorf("%s: attests %q, want target-apiserver-readyz listed = %v", node, got, want)
		}
		if strings.Contains(got, "-unconfigured") || !strings.Contains(got, "apiserver-readyz") {
			t.Errorf("%s: attests %q", node, got)
		}
	}
}
