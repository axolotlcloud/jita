package talos

import (
	"maps"
	"slices"
	"strings"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	"github.com/axolotlcloud/jita/api/v1alpha1"
)

const nmImage = "factory.talos.dev/installer-secureboot/0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef:v1.12.1"

func nmGrantConfig() map[string]any {
	return map[string]any{
		"mode":                "controller",
		"operation":           "NodeMaintenance",
		"allowedImagePattern": `^factory\.talos\.dev/installer-secureboot/0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef:v[0-9]+\.[0-9]+\.[0-9]+$`,
		"endpoints": map[string]string{
			"cp-1": "10.0.0.1:50000",
			"cp-2": "10.0.0.2:50000",
			"cp-3": "10.0.0.3:50000",
		},
		"maintenance":     map[string]any{"prometheus": map[string]any{}, "minMemAvailableGiB": 15},
		"nodeMaintenance": map[string]any{"allowedActions": []string{"Reboot", "UpgradeOS"}},
	}
}

func nmGrant(t *testing.T, cfg map[string]any) v1alpha1.CatalogGrant {
	t.Helper()
	g := maintenanceGrant(t, cfg)
	g.Name = "talos-node-maintenance"
	return g
}

func nmUpgrade(action v1alpha1.TalosNodeMaintenanceAction) *v1alpha1.TalosUpgrade {
	tu := &v1alpha1.TalosUpgrade{
		ObjectMeta: metav1.ObjectMeta{Name: "nm", Namespace: "jita", UID: "tu-uid-nm"},
		Spec: v1alpha1.TalosUpgradeSpec{
			Requester:       v1alpha1.ServiceAccountReference{Namespace: "agents", Name: "upgrader"},
			RequesterUID:    "sa-uid-1",
			Operation:       v1alpha1.TalosOperationNodeMaintenance,
			Nodes:           []string{"cp-1"},
			NodeMaintenance: &v1alpha1.TalosNodeMaintenanceSpec{Action: action},
		},
	}
	if action == v1alpha1.TalosNodeMaintenanceUpgradeOS {
		tu.Spec.NodeMaintenance.UpgradeOS = &v1alpha1.TalosUpgradeOSSpec{Image: nmImage}
	}
	return tu
}

func TestNodeMaintenanceGrantValidation(t *testing.T) {
	if _, err := ParseConfig(nmGrant(t, nmGrantConfig())); err != nil {
		t.Fatalf("valid grant rejected: %v", err)
	}
	rebootOnly := nmGrantConfig()
	delete(rebootOnly, "allowedImagePattern")
	rebootOnly["nodeMaintenance"] = map[string]any{"allowedActions": []string{"Reboot"}, "drainTimeout": "15m", "restoreTimeout": "1h"}
	cfg, err := ParseConfig(nmGrant(t, rebootOnly))
	if err != nil {
		t.Fatalf("valid Reboot-only grant rejected: %v", err)
	}
	if cfg.NodeMaintenance.EffectiveDrainTimeout() != 15*time.Minute || cfg.NodeMaintenance.EffectiveRestoreTimeout() != time.Hour {
		t.Fatalf("timeouts = %s, %s", cfg.NodeMaintenance.EffectiveDrainTimeout(), cfg.NodeMaintenance.EffectiveRestoreTimeout())
	}
	defaults, err := ParseConfig(nmGrant(t, nmGrantConfig()))
	if err != nil {
		t.Fatal(err)
	}
	if nm := defaults.NodeMaintenance; nm.EffectiveMigrationTimeout() != 10*time.Minute || nm.EffectiveDrainTimeout() != 15*time.Minute ||
		nm.EffectiveWindowTimeout() != 10*time.Minute || nm.EffectiveRestoreTimeout() != 20*time.Minute || nm.EffectiveMinGrantRemaining() != time.Hour {
		t.Fatalf("defaults = %s %s %s %s %s", nm.EffectiveMigrationTimeout(), nm.EffectiveDrainTimeout(), nm.EffectiveWindowTimeout(),
			nm.EffectiveRestoreTimeout(), nm.EffectiveMinGrantRemaining())
	}

	for name, tc := range map[string]struct {
		mutate func(map[string]any)
		want   string
	}{
		"no nodeMaintenance": {func(c map[string]any) { delete(c, "nodeMaintenance") }, "requires config.nodeMaintenance"},
		"no gate config":     {func(c map[string]any) { delete(c, "maintenance") }, "requires config.maintenance"},
		"no actions":         {func(c map[string]any) { c["nodeMaintenance"] = map[string]any{"allowedActions": []string{}} }, "allowedActions must list"},
		"unknown action":     {func(c map[string]any) { c["nodeMaintenance"] = map[string]any{"allowedActions": []string{"Rollback"}} }, "unsupported action"},
		"duplicate action": {func(c map[string]any) {
			c["nodeMaintenance"] = map[string]any{"allowedActions": []string{"Reboot", "Reboot"}}
		}, "twice"},
		"UpgradeOS without pattern": {func(c map[string]any) { delete(c, "allowedImagePattern") }, "requires config.allowedImagePattern"},
		"unanchored pattern":        {func(c map[string]any) { c["allowedImagePattern"] = "factory.*" }, "anchored"},
		"pattern without UpgradeOS": {func(c map[string]any) { c["nodeMaintenance"] = map[string]any{"allowedActions": []string{"Reboot"}} }, "unless config.nodeMaintenance.allowedActions includes UpgradeOS"},
		"zero drain timeout":        {func(c map[string]any) { c["nodeMaintenance"].(map[string]any)["drainTimeout"] = "0s" }, "drainTimeout must be positive"},
		"long migration timeout":    {func(c map[string]any) { c["nodeMaintenance"].(map[string]any)["migrationTimeout"] = "61m" }, "migrationTimeout must be positive"},
		"negative window timeout":   {func(c map[string]any) { c["nodeMaintenance"].(map[string]any)["windowTimeout"] = "-1m" }, "windowTimeout must be positive"},
		"short grant floor":         {func(c map[string]any) { c["nodeMaintenance"].(map[string]any)["minGrantRemaining"] = "10m" }, "minGrantRemaining must be between"},
		"long grant floor":          {func(c map[string]any) { c["nodeMaintenance"].(map[string]any)["minGrantRemaining"] = "3h" }, "minGrantRemaining must be between"},
		"short hold":                {func(c map[string]any) { c["nodeMaintenance"].(map[string]any)["postUncordonHold"] = "30s" }, "postUncordonHold must be between"},
		"long hold":                 {func(c map[string]any) { c["nodeMaintenance"].(map[string]any)["postUncordonHold"] = "2h" }, "postUncordonHold must be between"},
		"bad VMI namespace": {func(c map[string]any) {
			c["nodeMaintenance"].(map[string]any)["allowedVMIs"] = []map[string]string{{"namespace": "Dev_box", "name": "devbox"}}
		}, "allowedVMIs namespace"},
		"bad VMI name": {func(c map[string]any) {
			c["nodeMaintenance"].(map[string]any)["allowedVMIs"] = []map[string]string{{"namespace": "devbox", "name": ""}}
		}, "allowedVMIs name"},
		"duplicate VMI": {func(c map[string]any) {
			c["nodeMaintenance"].(map[string]any)["allowedVMIs"] = []map[string]string{{"namespace": "devbox", "name": "devbox"}, {"namespace": "devbox", "name": "devbox"}}
		}, "lists devbox/devbox twice"},
		"long restore timeout":        {func(c map[string]any) { c["nodeMaintenance"].(map[string]any)["restoreTimeout"] = "2h" }, "restoreTimeout must be positive"},
		"snapshot cap":                {func(c map[string]any) { c["maxSnapshotBytes"] = 1 }, "forbids config.maxSnapshotBytes"},
		"unknown nodeMaintenance key": {func(c map[string]any) { c["nodeMaintenance"].(map[string]any)["procedure"] = "x" }, "unknown field"},
	} {
		t.Run(name, func(t *testing.T) {
			c := nmGrantConfig()
			tc.mutate(c)
			_, err := ParseConfig(nmGrant(t, c))
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("err = %v, want %q", err, tc.want)
			}
		})
	}

	reboot := nmGrantConfig()
	reboot["operation"] = "Reboot"
	delete(reboot, "allowedImagePattern")
	if _, err := ParseConfig(nmGrant(t, reboot)); err == nil || !strings.Contains(err.Error(), "config.nodeMaintenance requires operation NodeMaintenance") {
		t.Fatalf("Reboot grant with nodeMaintenance: %v", err)
	}
	cert := map[string]any{"endpoints": map[string]string{"cp-1": "10.0.0.1"}, "roles": []string{RoleReader}, "nodeMaintenance": map[string]any{"allowedActions": []string{"Reboot"}}}
	if _, err := ParseConfig(nmGrant(t, cert)); err == nil || !strings.Contains(err.Error(), "forbids controller-mode fields") {
		t.Fatalf("cert grant with nodeMaintenance: %v", err)
	}
	upgradeOS := nmGrantConfig()
	upgradeOS["operation"] = "UpgradeOS"
	delete(upgradeOS, "nodeMaintenance")
	if _, err := ParseConfig(nmGrant(t, upgradeOS)); err == nil || !strings.Contains(err.Error(), "config.maintenance requires operation") {
		t.Fatalf("UpgradeOS grant with config.maintenance: %v", err)
	}
}

func TestNodeMaintenanceUpgradeValidation(t *testing.T) {
	cfg, err := ParseConfig(nmGrant(t, nmGrantConfig()))
	if err != nil {
		t.Fatal(err)
	}
	for _, a := range []v1alpha1.TalosNodeMaintenanceAction{v1alpha1.TalosNodeMaintenanceReboot, v1alpha1.TalosNodeMaintenanceUpgradeOS} {
		if err := ValidateUpgradeAgainstConfig(nmUpgrade(a), cfg, ""); err != nil {
			t.Fatalf("%s rejected: %v", a, err)
		}
	}

	rebootOnly := nmGrantConfig()
	delete(rebootOnly, "allowedImagePattern")
	rebootOnly["nodeMaintenance"] = map[string]any{"allowedActions": []string{"Reboot"}}
	rebootCfg, err := ParseConfig(nmGrant(t, rebootOnly))
	if err != nil {
		t.Fatal(err)
	}

	for name, tc := range map[string]struct {
		tu   func() *v1alpha1.TalosUpgrade
		cfg  GrantConfig
		want string
	}{
		"action not allowed": {func() *v1alpha1.TalosUpgrade { return nmUpgrade(v1alpha1.TalosNodeMaintenanceUpgradeOS) }, rebootCfg, "not in grant config.nodeMaintenance.allowedActions"},
		"image off pattern": {func() *v1alpha1.TalosUpgrade {
			tu := nmUpgrade(v1alpha1.TalosNodeMaintenanceUpgradeOS)
			tu.Spec.NodeMaintenance.UpgradeOS.Image = "ghcr.io/siderolabs/installer:v1.12.1"
			return tu
		}, cfg, "does not match grant allowedImagePattern"},
		"digest image": {func() *v1alpha1.TalosUpgrade {
			tu := nmUpgrade(v1alpha1.TalosNodeMaintenanceUpgradeOS)
			tu.Spec.NodeMaintenance.UpgradeOS.Image += "@sha256:00"
			return tu
		}, cfg, "digest"},
		"powercycle reboot": {func() *v1alpha1.TalosUpgrade {
			tu := nmUpgrade(v1alpha1.TalosNodeMaintenanceReboot)
			tu.Spec.NodeMaintenance.Reboot = &v1alpha1.TalosRebootSpec{Mode: v1alpha1.TalosRebootModePowercycle}
			return tu
		}, cfg, "powercycle"},
		"powercycle upgrade": {func() *v1alpha1.TalosUpgrade {
			tu := nmUpgrade(v1alpha1.TalosNodeMaintenanceUpgradeOS)
			tu.Spec.NodeMaintenance.UpgradeOS.RebootMode = v1alpha1.TalosRebootModePowercycle
			return tu
		}, cfg, "powercycle"},
		"UpgradeOS without block": {func() *v1alpha1.TalosUpgrade {
			tu := nmUpgrade(v1alpha1.TalosNodeMaintenanceUpgradeOS)
			tu.Spec.NodeMaintenance.UpgradeOS = nil
			return tu
		}, cfg, "requires nodeMaintenance.upgradeOS"},
		"Reboot with upgrade block": {func() *v1alpha1.TalosUpgrade {
			tu := nmUpgrade(v1alpha1.TalosNodeMaintenanceReboot)
			tu.Spec.NodeMaintenance.UpgradeOS = &v1alpha1.TalosUpgradeOSSpec{Image: nmImage}
			return tu
		}, cfg, "forbids nodeMaintenance.upgradeOS"},
		"two nodes": {func() *v1alpha1.TalosUpgrade {
			tu := nmUpgrade(v1alpha1.TalosNodeMaintenanceReboot)
			tu.Spec.Nodes = []string{"cp-1", "cp-2"}
			return tu
		}, cfg, "exactly one node"},
		"legacy reboot block": {func() *v1alpha1.TalosUpgrade {
			tu := nmUpgrade(v1alpha1.TalosNodeMaintenanceReboot)
			tu.Spec.Reboot = &v1alpha1.TalosRebootSpec{}
			return tu
		}, cfg, "forbids spec.upgradeOS, spec.reboot"},
		"check block": {func() *v1alpha1.TalosUpgrade {
			tu := nmUpgrade(v1alpha1.TalosNodeMaintenanceReboot)
			tu.Spec.Maintenance = &v1alpha1.TalosMaintenanceSpec{DryRun: true}
			return tu
		}, cfg, "spec.maintenance"},
		"missing block": {func() *v1alpha1.TalosUpgrade {
			tu := nmUpgrade(v1alpha1.TalosNodeMaintenanceReboot)
			tu.Spec.NodeMaintenance = nil
			return tu
		}, cfg, "spec.nodeMaintenance is required"},
		"node outside grant": {func() *v1alpha1.TalosUpgrade {
			tu := nmUpgrade(v1alpha1.TalosNodeMaintenanceReboot)
			tu.Spec.Nodes = []string{"w-9"}
			return tu
		}, cfg, "not in grant config.endpoints"},
	} {
		t.Run(name, func(t *testing.T) {
			err := ValidateUpgradeAgainstConfig(tc.tu(), tc.cfg, "")
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("err = %v, want %q", err, tc.want)
			}
		})
	}

	// A plain Reboot grant never authorizes a NodeMaintenance object, and a
	// NodeMaintenance grant never authorizes a Reboot carrying the block.
	plain, err := ParseConfig(nmGrant(t, map[string]any{"mode": "controller", "operation": "Reboot", "endpoints": map[string]string{"cp-1": "10.0.0.1:50000"}}))
	if err != nil {
		t.Fatal(err)
	}
	if err := ValidateUpgradeAgainstConfig(nmUpgrade(v1alpha1.TalosNodeMaintenanceReboot), plain, ""); err == nil || !strings.Contains(err.Error(), "does not match grant operation") {
		t.Fatalf("Reboot grant authorized NodeMaintenance: %v", err)
	}
	disguised := nmUpgrade(v1alpha1.TalosNodeMaintenanceReboot)
	disguised.Spec.Operation = v1alpha1.TalosOperationReboot
	disguised.Spec.Reboot = &v1alpha1.TalosRebootSpec{}
	if err := ValidateUpgradeAgainstConfig(disguised, plain, ""); err == nil || !strings.Contains(err.Error(), "only allowed with operation NodeMaintenance") {
		t.Fatalf("Reboot carrying nodeMaintenance accepted: %v", err)
	}
}

func TestNodeMaintenancePlanDigest(t *testing.T) {
	digest := func(t *testing.T, cfgRaw map[string]any, tu *v1alpha1.TalosUpgrade) string {
		t.Helper()
		cfg, err := ParseConfig(nmGrant(t, cfgRaw))
		if err != nil {
			t.Fatal(err)
		}
		plan, err := ComputeUpgradePlan(tu, cfg)
		if err != nil {
			t.Fatal(err)
		}
		return plan.Digest
	}
	base := digest(t, nmGrantConfig(), nmUpgrade(v1alpha1.TalosNodeMaintenanceUpgradeOS))
	if again := digest(t, nmGrantConfig(), nmUpgrade(v1alpha1.TalosNodeMaintenanceUpgradeOS)); again != base {
		t.Fatalf("digest is not stable: %s != %s", again, base)
	}
	reordered := nmGrantConfig()
	reordered["nodeMaintenance"] = map[string]any{"allowedActions": []string{"UpgradeOS", "Reboot"}}
	if d := digest(t, reordered, nmUpgrade(v1alpha1.TalosNodeMaintenanceUpgradeOS)); d != base {
		t.Fatal("allowedActions order changed the digest")
	}
	explicitDefaults := nmGrantConfig()
	explicitDefaults["nodeMaintenance"] = map[string]any{"allowedActions": []string{"Reboot", "UpgradeOS"}, "migrationTimeout": "10m", "drainTimeout": "15m", "windowTimeout": "10m", "restoreTimeout": "20m", "minGrantRemaining": "1h", "postUncordonHold": "15m"}
	if d := digest(t, explicitDefaults, nmUpgrade(v1alpha1.TalosNodeMaintenanceUpgradeOS)); d != base {
		t.Fatal("spelling out the default timeouts changed the digest")
	}

	nmBlock := func(extra map[string]any) map[string]any {
		c := nmGrantConfig()
		b := map[string]any{"allowedActions": []string{"Reboot", "UpgradeOS"}}
		for k, v := range extra {
			b[k] = v
		}
		c["nodeMaintenance"] = b
		return c
	}
	vmisAB := digest(t, nmBlock(map[string]any{"allowedVMIs": []map[string]string{{"namespace": "devbox", "name": "a"}, {"namespace": "devbox", "name": "b"}}}), nmUpgrade(v1alpha1.TalosNodeMaintenanceUpgradeOS))
	vmisBA := digest(t, nmBlock(map[string]any{"allowedVMIs": []map[string]string{{"namespace": "devbox", "name": "b"}, {"namespace": "devbox", "name": "a"}}}), nmUpgrade(v1alpha1.TalosNodeMaintenanceUpgradeOS))
	if vmisAB != vmisBA {
		t.Fatal("allowedVMIs order changed the digest")
	}

	seen := map[string]string{base: "base"}
	for name, d := range map[string]string{
		"allowed VMIs":        vmisAB,
		"allowed VMI":         digest(t, nmBlock(map[string]any{"allowedVMIs": []map[string]string{{"namespace": "devbox", "name": "devbox"}}}), nmUpgrade(v1alpha1.TalosNodeMaintenanceUpgradeOS)),
		"migration timeout":   digest(t, nmBlock(map[string]any{"migrationTimeout": "11m"}), nmUpgrade(v1alpha1.TalosNodeMaintenanceUpgradeOS)),
		"window timeout":      digest(t, nmBlock(map[string]any{"windowTimeout": "11m"}), nmUpgrade(v1alpha1.TalosNodeMaintenanceUpgradeOS)),
		"restore timeout":     digest(t, nmBlock(map[string]any{"restoreTimeout": "21m"}), nmUpgrade(v1alpha1.TalosNodeMaintenanceUpgradeOS)),
		"min grant remaining": digest(t, nmBlock(map[string]any{"minGrantRemaining": "61m"}), nmUpgrade(v1alpha1.TalosNodeMaintenanceUpgradeOS)),
		"post-uncordon hold":  digest(t, nmBlock(map[string]any{"postUncordonHold": "16m"}), nmUpgrade(v1alpha1.TalosNodeMaintenanceUpgradeOS)),
		"node": digest(t, nmGrantConfig(), func() *v1alpha1.TalosUpgrade {
			tu := nmUpgrade(v1alpha1.TalosNodeMaintenanceUpgradeOS)
			tu.Spec.Nodes = []string{"cp-2"}
			return tu
		}()),
		"action": digest(t, nmGrantConfig(), nmUpgrade(v1alpha1.TalosNodeMaintenanceReboot)),
		"image": digest(t, nmGrantConfig(), func() *v1alpha1.TalosUpgrade {
			tu := nmUpgrade(v1alpha1.TalosNodeMaintenanceUpgradeOS)
			tu.Spec.NodeMaintenance.UpgradeOS.Image = strings.Replace(nmImage, "v1.12.1", "v1.12.2", 1)
			return tu
		}()),
		"reboot mode": digest(t, func() map[string]any { c := nmGrantConfig(); c["allowPowercycle"] = true; return c }(), func() *v1alpha1.TalosUpgrade {
			tu := nmUpgrade(v1alpha1.TalosNodeMaintenanceUpgradeOS)
			tu.Spec.NodeMaintenance.UpgradeOS.RebootMode = v1alpha1.TalosRebootModePowercycle
			return tu
		}()),
		"gate config": digest(t, func() map[string]any {
			c := nmGrantConfig()
			c["maintenance"] = map[string]any{"prometheus": map[string]any{}, "minMemAvailableGiB": 16}
			return c
		}(), nmUpgrade(v1alpha1.TalosNodeMaintenanceUpgradeOS)),
		"drain timeout": digest(t, func() map[string]any {
			c := nmGrantConfig()
			c["nodeMaintenance"] = map[string]any{"allowedActions": []string{"Reboot", "UpgradeOS"}, "drainTimeout": "11m"}
			return c
		}(), nmUpgrade(v1alpha1.TalosNodeMaintenanceUpgradeOS)),
		"max version": digest(t, func() map[string]any { c := nmGrantConfig(); c["maxVersion"] = "1.12.99"; return c }(), nmUpgrade(v1alpha1.TalosNodeMaintenanceUpgradeOS)),
		"etcd endpoint": digest(t, func() map[string]any {
			c := nmGrantConfig()
			c["etcdEndpoints"] = map[string]string{"cp-1": "10.0.0.1:50000", "cp-2": "10.0.0.2:50000", "cp-3": "10.0.0.9:50000"}
			return c
		}(), nmUpgrade(v1alpha1.TalosNodeMaintenanceUpgradeOS)),
	} {
		if prev, dup := seen[d]; dup {
			t.Errorf("changing %s gave the same digest as %s", name, prev)
		}
		seen[d] = name
	}

	// With etcdEndpoints set to the control plane, a worker in endpoints is
	// in neither the target nor the etcd members, but the Restored step dials
	// it: remapping or adding one changes the digest.
	withWorkers := func(workers map[string]string) map[string]any {
		c := nmGrantConfig()
		eps := map[string]string{"cp-1": "10.0.0.1:50000", "cp-2": "10.0.0.2:50000", "cp-3": "10.0.0.3:50000"}
		c["etcdEndpoints"] = maps.Clone(eps)
		maps.Copy(eps, workers)
		c["endpoints"] = eps
		return c
	}
	peerSeen := map[string]string{}
	for name, workers := range map[string]map[string]string{
		"one worker":      {"w-1": "10.0.0.11:50000"},
		"remapped worker": {"w-1": "10.0.0.12:50000"},
		"two workers":     {"w-1": "10.0.0.11:50000", "w-2": "10.0.0.13:50000"},
		"no workers":      {},
		"renamed worker":  {"w-9": "10.0.0.11:50000"},
	} {
		d := digest(t, withWorkers(workers), nmUpgrade(v1alpha1.TalosNodeMaintenanceUpgradeOS))
		if prev, dup := peerSeen[d]; dup {
			t.Errorf("peer endpoints %s gave the same digest as %s", name, prev)
		}
		peerSeen[d] = name
	}
}

func TestNodeMaintenanceFenceAndCompletion(t *testing.T) {
	if !OperationRequiresFence(v1alpha1.TalosOperationNodeMaintenance) {
		t.Fatal("NodeMaintenance does not require a fence")
	}
	now := metav1.Now()
	tu := nmUpgrade(v1alpha1.TalosNodeMaintenanceReboot)
	tu.Status.Phase = v1alpha1.TalosUpgradePhaseRunning
	tu.Status.Nodes = []v1alpha1.TalosUpgradeNodeStatus{{Name: "cp-1", Phase: v1alpha1.TalosNodePhaseRebooting, DispatchedAt: &now}}
	if !HasActiveFence(tu) {
		t.Fatal("a dispatched NodeMaintenance holds no fence")
	}
	tu.Status.Phase = v1alpha1.TalosUpgradePhaseFailed
	if !IsFenceTargetEligible(tu) {
		t.Fatal("a fenced, failed NodeMaintenance is not eligible for ClearFence")
	}

	// A verified boot is not completion: the node must reach step Done.
	tu.Status.Phase = v1alpha1.TalosUpgradePhaseRunning
	tu.Status.Nodes[0].Phase = v1alpha1.TalosNodePhaseSucceeded
	if HasActiveFence(tu) {
		t.Fatal("a verified boot still holds the dispatch fence")
	}
	if HasDurableSuccess(tu) {
		t.Fatal("node Succeeded without Done is durable success")
	}
	tu.Status.NodeMaintenance = &v1alpha1.TalosNodeMaintenanceStatus{Nodes: []v1alpha1.TalosNodeMaintenanceNodeStatus{{Name: "cp-1", Step: v1alpha1.TalosNodeMaintenanceStepRestored}}}
	if HasDurableSuccess(tu) {
		t.Fatal("step Restored is durable success")
	}
	tu.Status.NodeMaintenance.Nodes[0].Step = v1alpha1.TalosNodeMaintenanceStepDone
	if !HasDurableSuccess(tu) {
		t.Fatal("node Succeeded and Done is not durable success")
	}
	tu.Status.NodeMaintenance.Nodes[0].Name = "cp-2"
	if HasDurableSuccess(tu) {
		t.Fatal("Done for another node is durable success")
	}
}

// Rollback undoes a NodeMaintenance UpgradeOS like a plain UpgradeOS, and
// its boot lineage entry carries operation NodeMaintenance. A NodeMaintenance
// Reboot changes no boot entry, so it can't be rolled back.
func TestRollbackAcceptsNodeMaintenanceUpgradeOS(t *testing.T) {
	dispatched := metav1.NewTime(time.Date(2026, 12, 12, 12, 0, 0, 0, time.UTC))
	target := nmUpgrade(v1alpha1.TalosNodeMaintenanceUpgradeOS)
	target.Name, target.UID = "nm-target", "uid-nm-target"
	target.Status = v1alpha1.TalosUpgradeStatus{
		Phase:         v1alpha1.TalosUpgradePhaseSucceeded,
		TargetVersion: "v1.12.1",
		Nodes: []v1alpha1.TalosUpgradeNodeStatus{{
			Name: "cp-1", Endpoint: "10.0.0.1:50000", Phase: v1alpha1.TalosNodePhaseSucceeded,
			FromVersion: "v1.11.6", ToVersion: "v1.12.1", NodeIdentity: "cp-1", HardwareUUID: "uuid-cp-1",
			PreBootID: "boot-1", DispatchedAt: &dispatched,
		}},
	}
	rb := &v1alpha1.TalosUpgrade{
		ObjectMeta: metav1.ObjectMeta{Name: "rb", Namespace: target.Namespace, UID: "uid-rb"},
		Spec: v1alpha1.TalosUpgradeSpec{
			Operation: v1alpha1.TalosOperationRollback,
			Nodes:     slices.Clone(target.Spec.Nodes),
			Rollback:  &v1alpha1.TalosRollbackSpec{TargetUpgrade: target.Name, ToVersion: "v1.11.6", Reason: "regression"},
		},
	}
	cfg := GrantConfig{Mode: ModeController, Operation: v1alpha1.TalosOperationRollback, Endpoints: map[string]string{"cp-1": "10.0.0.1:50000"}}
	if _, err := ValidateRollbackTarget(rb, target, cfg); err != nil {
		t.Fatalf("NodeMaintenance UpgradeOS target refused: %v", err)
	}
	if img, ok := RollbackTargetImage(target); !ok || img != nmImage {
		t.Fatalf("RollbackTargetImage = %q, %v", img, ok)
	}

	reboot := target.DeepCopy()
	reboot.Spec.NodeMaintenance = &v1alpha1.TalosNodeMaintenanceSpec{Action: v1alpha1.TalosNodeMaintenanceReboot}
	if _, err := ValidateRollbackTarget(rb, reboot, cfg); err == nil || !strings.Contains(err.Error(), "only UpgradeOS and NodeMaintenance with action UpgradeOS") {
		t.Fatalf("NodeMaintenance Reboot target: err = %v", err)
	}

	entry := BootLineageEntry{HardwareUUID: "uuid-cp-1", NodeIdentity: "cp-1", TalosUpgradeUID: target.UID,
		Operation: v1alpha1.TalosOperationNodeMaintenance, DispatchedAt: dispatched.Time}
	cm := &corev1.ConfigMap{}
	if err := SetBootLineageEntry(cm, entry); err != nil {
		t.Fatalf("NodeMaintenance lineage entry rejected: %v", err)
	}
	if err := ValidateRollbackBootLineage(rb, target, cm); err != nil {
		t.Fatalf("lineage of the NodeMaintenance target refused: %v", err)
	}
	// The entry must name the target's own operation.
	wrongOp := entry
	wrongOp.Operation = v1alpha1.TalosOperationUpgradeOS
	if err := SetBootLineageEntry(cm, wrongOp); err != nil {
		t.Fatal(err)
	}
	if err := ValidateRollbackBootLineage(rb, target, cm); err == nil {
		t.Fatal("an UpgradeOS lineage entry matched a NodeMaintenance target")
	}
	// A later NodeMaintenance on the machine supersedes the target.
	later := entry
	later.TalosUpgradeUID = "uid-later"
	if err := SetBootLineageEntry(cm, later); err != nil {
		t.Fatal(err)
	}
	if err := ValidateRollbackBootLineage(rb, target, cm); err == nil {
		t.Fatal("a superseded NodeMaintenance lineage entry was accepted")
	}
}
