package talos

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	apiextensionsv1 "k8s.io/apiextensions-apiserver/pkg/apis/apiextensions/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	yaml "sigs.k8s.io/yaml"

	"github.com/axolotlcloud/jita/api/v1alpha1"
	"github.com/axolotlcloud/jita/pkg/provider/talos/maintenance"
)

func maintenanceGrant(t *testing.T, cfg map[string]any) v1alpha1.CatalogGrant {
	t.Helper()
	return v1alpha1.CatalogGrant{
		Name:            "talos-maintenance-check",
		Provider:        ProviderName,
		Target:          v1alpha1.TargetRequired,
		DefaultDuration: metav1.Duration{Duration: 15 * time.Minute},
		MaxDuration:     metav1.Duration{Duration: 30 * time.Minute},
		Config:          rawJSON(t, cfg),
	}
}

func maintenanceGrantConfig(t *testing.T) map[string]any {
	t.Helper()
	return map[string]any{
		"mode":      "controller",
		"operation": "Reboot",
		"endpoints": map[string]string{
			"cp-1": "10.0.0.1:50000",
			"cp-2": "10.0.0.2:50000",
			"cp-3": "10.0.0.3:50000",
		},
		"maintenance": map[string]any{
			"prometheus":         map[string]any{},
			"minMemAvailableGiB": 15,
		},
	}
}

func maintenanceUpgrade(dryRun bool) *v1alpha1.TalosUpgrade {
	return &v1alpha1.TalosUpgrade{
		ObjectMeta: metav1.ObjectMeta{Name: "maintenance-check", Namespace: "jita", UID: "tu-uid-maintenance"},
		Spec: v1alpha1.TalosUpgradeSpec{
			Requester:    v1alpha1.ServiceAccountReference{Namespace: "agents", Name: "upgrader"},
			RequesterUID: "sa-uid-1",
			Operation:    v1alpha1.TalosOperationReboot,
			Nodes:        []string{"cp-1"},
			Reboot:       &v1alpha1.TalosRebootSpec{},
			Maintenance:  &v1alpha1.TalosMaintenanceSpec{DryRun: dryRun},
		},
	}
}

func TestParseMaintenanceExampleGrant(t *testing.T) {
	path := filepath.Join("..", "..", "..", "examples", "talos-maintenance-check", "grant.yaml")
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read example grant: %v", err)
	}
	var grants []v1alpha1.CatalogGrant
	if err := yaml.Unmarshal(data, &grants); err != nil {
		t.Fatalf("parse example grant: %v", err)
	}
	if len(grants) != 1 {
		t.Fatalf("expected 1 example grant, got %d", len(grants))
	}
	grant := grants[0]
	if grant.Name != "talos-maintenance-check" || grant.Provider != ProviderName || grant.Target != v1alpha1.TargetRequired {
		t.Fatalf("unexpected example grant header: %+v", grant)
	}
	cfg, err := ParseConfig(grant)
	if err != nil {
		t.Fatalf("ParseConfig(example grant): %v", err)
	}
	if cfg.Mode != ModeController || cfg.Operation != v1alpha1.TalosOperationReboot || cfg.Maintenance == nil {
		t.Fatalf("unexpected example grant config: %+v", cfg)
	}
	if len(cfg.Endpoints) != 3 || cfg.Endpoints["cp-2"] != "10.0.0.12:50000" {
		t.Fatalf("unexpected example endpoints: %+v", cfg.Endpoints)
	}
	m := cfg.Maintenance
	switch {
	case m.Prometheus == nil || m.Prometheus.Namespace != "monitoring" || m.Prometheus.Service != "http:prometheus-k8s:web":
		t.Fatalf("unexpected example prometheus source: %+v", m.Prometheus)
	case m.MaxSampleAge == nil || m.MaxSampleAge.Duration != time.Minute:
		t.Fatalf("expected default maxSampleAge 60s, got %+v", m.MaxSampleAge)
	case m.MinMemAvailableGiB != 15:
		t.Fatalf("unexpected minMemAvailableGiB: %d", m.MinMemAvailableGiB)
	case m.Ceph == nil || len(m.Ceph.OSDs) != 3 || m.Ceph.PoolSize != 3 || m.Ceph.MaxUsedPercent != 70:
		t.Fatalf("unexpected example ceph config: %+v", m.Ceph)
	case m.CNPG == nil || m.CNPG.MaxBackupAge == nil || m.CNPG.MaxBackupAge.Duration != 26*time.Hour:
		t.Fatalf("unexpected example cnpg config: %+v", m.CNPG)
	case m.ArgoCD == nil || m.ArgoCD.Namespace != "argocd":
		t.Fatalf("unexpected example argocd config: %+v", m.ArgoCD)
	case m.Mesh == nil || m.Mesh.Namespace != "istio-system" || m.Mesh.CNIDaemonSet != maintenance.DefaultCNIDaemonSet || m.Mesh.ZtunnelDaemonSet != maintenance.DefaultZtunnelDaemonSet:
		t.Fatalf("unexpected example mesh config: %+v", m.Mesh)
	case m.BGP == nil || m.BGP.AdvertisedRoutesPerNode != 5:
		t.Fatalf("unexpected example bgp config: %+v", m.BGP)
	case len(m.Workloads) != 3 || !m.Workloads[2].Advisory || m.Webhooks[0].Name != "cert-manager-webhook":
		t.Fatalf("unexpected example workloads/webhooks: workloads=%+v webhooks=%+v", m.Workloads, m.Webhooks)
	case len(m.NodeAgents) != 1 || m.NodeAgents[0].Name != "cilium" || len(m.LiveMigrateVMIs) != 1:
		t.Fatalf("unexpected example nodeAgents/liveMigrateVMIs: %+v %+v", m.NodeAgents, m.LiveMigrateVMIs)
	}
	if err := (&Provider{}).ValidateGrantConfig(context.Background(), grant); err != nil {
		t.Fatalf("ValidateGrantConfig(example grant): %v", err)
	}
}

func TestMaintenanceGrantPairing(t *testing.T) {
	maintCfg, err := ParseConfig(maintenanceGrant(t, maintenanceGrantConfig(t)))
	if err != nil {
		t.Fatalf("ParseConfig(maintenance grant): %v", err)
	}
	plainMap := maintenanceGrantConfig(t)
	delete(plainMap, "maintenance")
	plainCfg, err := ParseConfig(maintenanceGrant(t, plainMap))
	if err != nil {
		t.Fatalf("ParseConfig(plain grant): %v", err)
	}

	if err := ValidateUpgradeAgainstConfig(maintenanceUpgrade(true), maintCfg, ""); err != nil {
		t.Fatalf("expected paired maintenance grant and spec accepted, got %v", err)
	}
	for name, tc := range map[string]struct {
		tu   *v1alpha1.TalosUpgrade
		cfg  GrantConfig
		want string
	}{
		"spec maintenance without grant maintenance": {
			tu:   maintenanceUpgrade(true),
			cfg:  plainCfg,
			want: "spec.maintenance requires a grant with config.maintenance",
		},
		"grant maintenance without spec maintenance": {
			tu: func() *v1alpha1.TalosUpgrade {
				tu := maintenanceUpgrade(true)
				tu.Spec.Maintenance = nil
				return tu
			}(),
			cfg:  maintCfg,
			want: "only authorizes TalosUpgrades with spec.maintenance",
		},
		"spec maintenance dryRun false": {
			tu:   maintenanceUpgrade(false),
			cfg:  maintCfg,
			want: "spec.maintenance supports only dryRun: true",
		},
		"spec maintenance with two nodes": {
			tu: func() *v1alpha1.TalosUpgrade {
				tu := maintenanceUpgrade(true)
				tu.Spec.Nodes = []string{"cp-1", "cp-2"}
				return tu
			}(),
			cfg:  maintCfg,
			want: "exactly one node",
		},
	} {
		t.Run(name, func(t *testing.T) {
			err := ValidateUpgradeAgainstConfig(tc.tu, tc.cfg, "")
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("ValidateUpgradeAgainstConfig() = %v, want error containing %q", err, tc.want)
			}
		})
	}

	if _, err := ComputeUpgradePlan(maintenanceUpgrade(true), plainCfg); err == nil || !strings.Contains(err.Error(), "must both be set") {
		t.Fatalf("expected ComputeUpgradePlan pairing error for spec-only maintenance, got %v", err)
	}
	specLess := maintenanceUpgrade(true)
	specLess.Spec.Maintenance = nil
	if _, err := ComputeUpgradePlan(specLess, maintCfg); err == nil || !strings.Contains(err.Error(), "must both be set") {
		t.Fatalf("expected ComputeUpgradePlan pairing error for config-only maintenance, got %v", err)
	}

	nonReboot := maintenanceGrantConfig(t)
	nonReboot["operation"] = "UpgradeOS"
	if _, err := ParseConfig(maintenanceGrant(t, nonReboot)); err == nil || !strings.Contains(err.Error(), "requires operation Reboot") {
		t.Fatalf("expected config.maintenance on non-Reboot grant rejected, got %v", err)
	}
	invalidMaint := maintenanceGrantConfig(t)
	invalidMaint["maintenance"] = map[string]any{"minMemAvailableGiB": 1}
	if _, err := ParseConfig(maintenanceGrant(t, invalidMaint)); err == nil || !strings.Contains(err.Error(), "invalid config.maintenance") {
		t.Fatalf("expected invalid config.maintenance rejected, got %v", err)
	}
	removedHTTP := maintenanceGrantConfig(t)
	removedHTTP["maintenance"] = map[string]any{
		"httpProbes": []any{map[string]any{"name": "rgw", "url": "http://rgw.example.test/healthz"}},
	}
	if _, err := ParseConfig(maintenanceGrant(t, removedHTTP)); err == nil || !strings.Contains(err.Error(), "httpProbes") {
		t.Fatalf("expected removed config.maintenance.httpProbes rejected, got %v", err)
	}
	certWithMaint := &v1alpha1.CatalogGrant{
		Name:   "talos-reader",
		Target: v1alpha1.TargetRequired,
		Config: &apiextensionsv1.JSON{Raw: []byte(`{"roles":["os:reader"],"endpoints":{"cp-1":"10.0.0.1"},"maintenance":{}}`)},
	}
	if _, err := ParseConfig(*certWithMaint); err == nil || !strings.Contains(err.Error(), "forbids controller-mode fields") {
		t.Fatalf("expected cert-mode grant with config.maintenance rejected, got %v", err)
	}
}

func TestMaintenancePlanDigestChangesWithConfig(t *testing.T) {
	baseCfg, err := ParseConfig(maintenanceGrant(t, maintenanceGrantConfig(t)))
	if err != nil {
		t.Fatalf("ParseConfig(base): %v", err)
	}
	tu := maintenanceUpgrade(true)
	basePlan, err := ComputeUpgradePlan(tu, baseCfg)
	if err != nil {
		t.Fatalf("ComputeUpgradePlan(base): %v", err)
	}
	samePlan, err := ComputeUpgradePlan(tu, baseCfg)
	if err != nil {
		t.Fatalf("ComputeUpgradePlan(same): %v", err)
	}
	if basePlan.Digest != samePlan.Digest || !strings.HasPrefix(basePlan.Digest, "sha256:") {
		t.Fatalf("expected deterministic sha256 planDigest, got %q and %q", basePlan.Digest, samePlan.Digest)
	}

	for name, mutate := range map[string]func(map[string]any){
		"prometheus namespace": func(m map[string]any) {
			m["prometheus"] = map[string]any{"namespace": "observability"}
		},
		"max sample age": func(m map[string]any) {
			m["maxSampleAge"] = "30s"
		},
		"memory threshold": func(m map[string]any) {
			m["minMemAvailableGiB"] = 16
		},
		"cnpg backups": func(m map[string]any) {
			m["cnpg"] = map[string]any{"maxBackupAge": "12h"}
		},
		"os images": func(m map[string]any) {
			m["osImages"] = []string{"Talos (v1.11.5)", "Talos (v1.12.1)"}
		},
	} {
		t.Run(name, func(t *testing.T) {
			raw := maintenanceGrantConfig(t)
			maintenanceCfg := raw["maintenance"].(map[string]any)
			mutate(maintenanceCfg)
			cfg, err := ParseConfig(maintenanceGrant(t, raw))
			if err != nil {
				t.Fatalf("ParseConfig(mutated): %v", err)
			}
			plan, err := ComputeUpgradePlan(tu, cfg)
			if err != nil {
				t.Fatalf("ComputeUpgradePlan(mutated): %v", err)
			}
			if plan.Digest == basePlan.Digest {
				t.Fatalf("expected planDigest to change when maintenance config %s changes", name)
			}
		})
	}

	t.Run("ceph pass flags bind their set into the digest", func(t *testing.T) {
		digest := func(flags ...string) string {
			t.Helper()
			raw := maintenanceGrantConfig(t)
			ceph := map[string]any{
				"osds":           map[string][]int{"cp-1": {0}},
				"mons":           map[string]string{"a": "cp-1"},
				"pools":          []string{"p"},
				"metricSelector": map[string]string{"cluster": "test"},
			}
			if flags != nil {
				ceph["passFlags"] = flags
			}
			raw["maintenance"].(map[string]any)["ceph"] = ceph
			cfg, err := ParseConfig(maintenanceGrant(t, raw))
			if err != nil {
				t.Fatal(err)
			}
			plan, err := ComputeUpgradePlan(tu, cfg)
			if err != nil {
				t.Fatal(err)
			}
			return plan.Digest
		}
		withFlags := digest("noout", "noscrub")
		if withFlags == digest() {
			t.Fatal("adding ceph.passFlags did not change the digest")
		}
		if withFlags != digest("noscrub", "noout") {
			t.Fatal("reordering ceph.passFlags changed the digest")
		}
	})

	t.Run("swapping etcd member addresses while preserving address set changes planDigest", func(t *testing.T) {
		raw := maintenanceGrantConfig(t)
		raw["etcdEndpoints"] = map[string]string{
			"cp-1": "10.0.0.1:50000",
			"cp-2": "10.0.0.3:50000",
			"cp-3": "10.0.0.2:50000",
		}
		swappedCfg, err := ParseConfig(maintenanceGrant(t, raw))
		if err != nil {
			t.Fatalf("ParseConfig(swapped): %v", err)
		}
		swappedPlan, err := ComputeUpgradePlan(tu, swappedCfg)
		if err != nil {
			t.Fatalf("ComputeUpgradePlan(swapped): %v", err)
		}
		// The flat address set is identical, but the (member name, endpoint) binding changed.
		if strings.Join(basePlan.EtcdEndpoints, ",") != strings.Join(swappedPlan.EtcdEndpoints, ",") {
			t.Fatalf("expected same flat EtcdEndpoints set, got %v vs %v", basePlan.EtcdEndpoints, swappedPlan.EtcdEndpoints)
		}
		if swappedPlan.Digest == basePlan.Digest {
			t.Fatalf("expected planDigest to change when etcd member bindings swap addresses while preserving address set")
		}
		if swappedPlan.EtcdMemberEndpoints["cp-2"] != "10.0.0.3:50000" || swappedPlan.EtcdMemberEndpoints["cp-3"] != "10.0.0.2:50000" {
			t.Fatalf("unexpected EtcdMemberEndpoints: %+v", swappedPlan.EtcdMemberEndpoints)
		}
	})
}

func TestMaintenanceGrantRejectsInvalidOSImages(t *testing.T) {
	for _, images := range [][]string{{""}, {" "}, {"Talos (v1.11.5) "}, {"same", "same"}, {"a", "b", "c"}} {
		raw := maintenanceGrantConfig(t)
		raw["maintenance"].(map[string]any)["osImages"] = images
		if _, err := ParseConfig(maintenanceGrant(t, raw)); err == nil || !strings.Contains(err.Error(), "osImages") {
			t.Errorf("ParseConfig with osImages %q = %v, want an osImages error", images, err)
		}
	}
}
