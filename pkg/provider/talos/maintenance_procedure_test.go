package talos

import (
	"errors"
	"strings"
	"testing"
	"time"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	"github.com/axolotlcloud/jita/api/v1alpha1"
)

func maintenanceGrant(t *testing.T, op string, maint map[string]any, extra map[string]any) v1alpha1.CatalogGrant {
	t.Helper()
	cfg := map[string]any{
		"mode":      "controller",
		"operation": op,
		"endpoints": map[string]string{"w1": "10.0.0.21:50000"},
	}
	if maint != nil {
		cfg["maintenance"] = maint
	}
	for k, v := range extra {
		cfg[k] = v
	}
	return v1alpha1.CatalogGrant{Name: "node-rehearsal", Target: v1alpha1.TargetRequired, Config: rawJSON(t, cfg)}
}

func validMaintenance() map[string]any {
	return map[string]any{
		"execute":           true,
		"procedures":        []string{string(v1alpha1.TalosMaintenanceRehearsalV1)},
		"conflictingGrants": []string{"pod-evict"},
	}
}

func TestMaintenanceGrantConfigValidation(t *testing.T) {
	if _, err := ParseConfig(maintenanceGrant(t, "Reboot", validMaintenance(), nil)); err != nil {
		t.Fatalf("valid maintenance grant: %v", err)
	}
	if _, err := ParseConfig(maintenanceGrant(t, "ClearFence", map[string]any{"clearLease": true}, nil)); err != nil {
		t.Fatalf("valid clear-lease grant: %v", err)
	}
	with := func(k string, v any) map[string]any {
		m := validMaintenance()
		if v == nil {
			delete(m, k)
		} else {
			m[k] = v
		}
		return m
	}
	bad := []struct {
		name  string
		grant v1alpha1.CatalogGrant
		want  string
	}{
		{"execute false", maintenanceGrant(t, "Reboot", with("execute", false), nil), "execute: true"},
		{"no procedures", maintenanceGrant(t, "Reboot", with("procedures", []string{}), nil), "procedures must not be empty"},
		{"unknown procedure", maintenanceGrant(t, "Reboot", with("procedures", []string{"node-maintenance/v1"}), nil), "unsupported procedure"},
		{"no conflicting grants", maintenanceGrant(t, "Reboot", with("conflictingGrants", nil), nil), "conflictingGrants"},
		{"conflicting self", maintenanceGrant(t, "Reboot", with("conflictingGrants", []string{"node-rehearsal"}), nil), "itself"},
		{"clearLease on Reboot", maintenanceGrant(t, "Reboot", with("clearLease", true), nil), "clearLease"},
		{"powercycle", maintenanceGrant(t, "Reboot", validMaintenance(), map[string]any{"allowPowercycle": true}), "allowPowercycle"},
		{"UpgradeOS", maintenanceGrant(t, "UpgradeOS", validMaintenance(), map[string]any{"allowedImagePattern": "^x$"}), "forbids config.maintenance"},
		{"ClearFence with execute", maintenanceGrant(t, "ClearFence", map[string]any{"clearLease": true, "execute": true}, nil), "only config.maintenance.clearLease"},
		{"unknown key", maintenanceGrant(t, "Reboot", with("reboot", true), nil), "unknown field"},
	}
	for _, tc := range bad {
		_, err := ParseConfig(tc.grant)
		if err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: err = %v, want %q", tc.name, err, tc.want)
		}
	}
	cert := v1alpha1.CatalogGrant{Name: "reader", Target: v1alpha1.TargetRequired, Config: rawJSON(t, map[string]any{
		"endpoints": map[string]string{"w1": "10.0.0.21"}, "maintenance": validMaintenance(),
	})}
	if _, err := ParseConfig(cert); err == nil {
		t.Error("cert-mode grant accepted config.maintenance")
	}
}

func maintenanceTU() *v1alpha1.TalosUpgrade {
	return &v1alpha1.TalosUpgrade{
		ObjectMeta: metav1.ObjectMeta{Name: "rehearse", Namespace: "jita", UID: "tu-uid"},
		Spec: v1alpha1.TalosUpgradeSpec{
			Operation:   v1alpha1.TalosOperationReboot,
			Nodes:       []string{"w1"},
			Reboot:      &v1alpha1.TalosRebootSpec{},
			Maintenance: &v1alpha1.TalosMaintenanceSpec{Procedure: v1alpha1.TalosMaintenanceRehearsalV1},
		},
	}
}

func maintenancePlanFor(tu *v1alpha1.TalosUpgrade) *v1alpha1.TalosMaintenancePlan {
	proc, _ := LookupMaintenanceProcedure(tu.Spec.Maintenance.Procedure)
	at := metav1.NewTime(time.Date(2026, 12, 22, 12, 0, 0, 0, time.UTC))
	return &v1alpha1.TalosMaintenancePlan{
		Procedure: proc.Name, Steps: proc.Steps, Allowlist: proc.Allowlist, Checkpoints: proc.Checkpoints,
		GatheredAt: at, ValidUntil: metav1.NewTime(at.Add(proc.PlanValidity)),
		Node: "w1", Endpoint: "10.0.0.21:50000", KubeNodeName: "worker-1", KubeNodeUID: "node-uid", BootID: "boot-1",
		Catalog:           v1alpha1.TalosMaintenanceCatalogRef{UID: "cat", ResourceVersion: "7", Generation: 3},
		ConflictingGrants: []string{"pod-evict"},
		Lease:             v1alpha1.TalosMaintenanceLeaseRef{Namespace: "jita-system", Name: "jita-talos-maintenance", UID: "lease"},
		Pinned:            []v1alpha1.TalosMaintenancePinnedPod{{Namespace: "app", Name: "web-a", UID: "pod-a", OwnerKind: "Deployment", OwnerName: "web", OwnerUID: "dep"}},
	}
}

func TestMaintenanceBindingAndDigest(t *testing.T) {
	maintCfg, err := ParseConfig(maintenanceGrant(t, "Reboot", validMaintenance(), nil))
	if err != nil {
		t.Fatal(err)
	}
	plainCfg, err := ParseConfig(maintenanceGrant(t, "Reboot", nil, nil))
	if err != nil {
		t.Fatal(err)
	}
	tu := maintenanceTU()
	if err := ValidateUpgradeAgainstConfig(tu, maintCfg, ""); err != nil {
		t.Fatalf("maintenance TU with maintenance grant: %v", err)
	}
	if err := ValidateUpgradeAgainstConfig(tu, plainCfg, ""); err == nil {
		t.Error("a plain Reboot grant authorized a maintenance run")
	}
	plain := maintenanceTU()
	plain.Spec.Maintenance = nil
	if err := ValidateUpgradeAgainstConfig(plain, maintCfg, ""); err == nil {
		t.Error("a maintenance grant authorized a plain Reboot")
	}
	unsupported := maintenanceTU()
	unsupported.Spec.Maintenance.Procedure = "node-maintenance/v1"
	if err := ValidateUpgradeAgainstConfig(unsupported, maintCfg, ""); err == nil || !strings.Contains(err.Error(), "not supported") {
		t.Errorf("unsupported procedure: %v", err)
	}
	pc := maintenanceTU()
	pc.Spec.Reboot.Mode = v1alpha1.TalosRebootModePowercycle
	if err := ValidateUpgradeAgainstConfig(pc, maintCfg, ""); err == nil {
		t.Error("maintenance accepted powercycle")
	}

	if _, err := ComputeUpgradePlan(tu, maintCfg); !errors.Is(err, ErrMaintenancePlanPending) {
		t.Fatalf("digest before the plan: %v", err)
	}
	tu.Status.Maintenance = &v1alpha1.TalosMaintenanceStatus{Plan: maintenancePlanFor(tu)}
	base, err := ComputeUpgradePlan(tu, maintCfg)
	if err != nil {
		t.Fatal(err)
	}
	// The plain Reboot digest is unchanged by the new fields.
	plainPlan, err := ComputeUpgradePlan(plain, plainCfg)
	if err != nil {
		t.Fatal(err)
	}
	if plainPlan.Digest == base.Digest {
		t.Fatal("maintenance did not change the digest")
	}

	// Every bound input changes the digest; run status does not.
	mutations := map[string]func(*v1alpha1.TalosUpgrade){
		"pinned pod":  func(u *v1alpha1.TalosUpgrade) { u.Status.Maintenance.Plan.Pinned[0].UID = "pod-b" },
		"node uid":    func(u *v1alpha1.TalosUpgrade) { u.Status.Maintenance.Plan.KubeNodeUID = "other" },
		"boot id":     func(u *v1alpha1.TalosUpgrade) { u.Status.Maintenance.Plan.BootID = "boot-2" },
		"catalog rv":  func(u *v1alpha1.TalosUpgrade) { u.Status.Maintenance.Plan.Catalog.ResourceVersion = "8" },
		"lease uid":   func(u *v1alpha1.TalosUpgrade) { u.Status.Maintenance.Plan.Lease.UID = "other" },
		"conflicting": func(u *v1alpha1.TalosUpgrade) { u.Status.Maintenance.Plan.ConflictingGrants = nil },
		"storage": func(u *v1alpha1.TalosUpgrade) {
			u.Status.Maintenance.Plan.StorageBaseline = &v1alpha1.TalosMaintenanceStorageBaseline{FSID: "f"}
		},
	}
	for name, mutate := range mutations {
		c := tu.DeepCopy()
		mutate(c)
		p, err := ComputeUpgradePlan(c, maintCfg)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if p.Digest == base.Digest {
			t.Errorf("%s does not change the digest", name)
		}
	}
	withRun := tu.DeepCopy()
	withRun.Status.Maintenance.Run = &v1alpha1.TalosMaintenanceRun{State: v1alpha1.TalosMaintenanceRunning, Epoch: 4}
	if p, _ := ComputeUpgradePlan(withRun, maintCfg); p.Digest != base.Digest {
		t.Error("run status changed the plan digest")
	}
	// A plan that does not carry the frozen procedure is rejected.
	tampered := tu.DeepCopy()
	tampered.Status.Maintenance.Plan.Allowlist = append(tampered.Status.Maintenance.Plan.Allowlist, "Delete")
	if _, err := ComputeUpgradePlan(tampered, maintCfg); err == nil {
		t.Error("a widened allowlist was accepted")
	}
	tampered = tu.DeepCopy()
	tampered.Status.Maintenance.Plan.Checkpoints[0].Facts = nil
	if _, err := ComputeUpgradePlan(tampered, maintCfg); err == nil {
		t.Error("a weakened checkpoint was accepted")
	}
	// The grant's procedure list is bound too.
	wider := validMaintenance()
	wider["conflictingGrants"] = []string{"pod-evict", "node-maintainer"}
	widerCfg, err := ParseConfig(maintenanceGrant(t, "Reboot", wider, nil))
	if err != nil {
		t.Fatal(err)
	}
	if p, _ := ComputeUpgradePlan(tu, widerCfg); p.Digest == base.Digest {
		t.Error("grant conflictingGrants are not bound into the digest")
	}
}

func TestMaintenanceHoldsLeaseAndClearFenceKind(t *testing.T) {
	tu := maintenanceTU()
	if HasActiveFence(tu) {
		t.Fatal("unarmed run holds a fence")
	}
	now := metav1.Now()
	tu.Status.Maintenance = &v1alpha1.TalosMaintenanceStatus{Run: &v1alpha1.TalosMaintenanceRun{
		State: v1alpha1.TalosMaintenanceHeldUnknown, ClaimedAt: &now, Epoch: 3,
		Lease: v1alpha1.TalosMaintenanceLeaseRef{UID: "lease"},
	}}
	tu.Status.Phase = v1alpha1.TalosUpgradePhaseFailed
	if !HasActiveFence(tu) || !IsFenceTargetEligible(tu) {
		t.Fatal("held run must block like a fence and be clearable")
	}
	// A held run keeps its fence even if a plain ClearFence marked it cleared.
	tu.Status.FenceCleared = &v1alpha1.TalosFenceClearedStatus{ClearedBy: "x"}
	if !HasActiveFence(tu) {
		t.Fatal("fenceCleared alone released a maintenance Lease")
	}
	plainCF := &v1alpha1.TalosUpgrade{Spec: v1alpha1.TalosUpgradeSpec{
		Operation: v1alpha1.TalosOperationClearFence, ClearFence: &v1alpha1.TalosClearFenceSpec{TargetUpgrade: "rehearse"},
	}}
	if err := ValidateClearFenceTargetKind(plainCF, tu); err == nil {
		t.Error("a plain ClearFence may clear a maintenance run")
	}
	leaseCF := plainCF.DeepCopy()
	leaseCF.Spec.ClearFence.MaintenanceLease = &v1alpha1.TalosMaintenanceLeaseTarget{LeaseUID: "lease", Epoch: 3}
	if err := ValidateClearFenceTargetKind(leaseCF, tu); err != nil {
		t.Errorf("matching ClearFence-for-Lease: %v", err)
	}
	leaseCF.Spec.ClearFence.MaintenanceLease.Epoch = 2
	if err := ValidateClearFenceTargetKind(leaseCF, tu); err == nil {
		t.Error("ClearFence-for-Lease matched another epoch")
	}
	leaseCF.Spec.ClearFence.MaintenanceLease.Epoch = 3
	tu.Status.Maintenance.Run.State = v1alpha1.TalosMaintenanceRunning
	if err := ValidateClearFenceTargetKind(leaseCF, tu); err == nil {
		t.Error("ClearFence-for-Lease cleared a run that is not held")
	}
	released := metav1.Now()
	tu.Status.Maintenance.Run.LeaseReleasedAt = &released
	if HasActiveFence(tu) {
		t.Error("released Lease still fences")
	}

	clearCfg, err := ParseConfig(maintenanceGrant(t, "ClearFence", map[string]any{"clearLease": true}, nil))
	if err != nil {
		t.Fatal(err)
	}
	plainClearCfg, err := ParseConfig(maintenanceGrant(t, "ClearFence", nil, nil))
	if err != nil {
		t.Fatal(err)
	}
	if err := ValidateUpgradeAgainstConfig(leaseCF, plainClearCfg, ""); err == nil {
		t.Error("a plain ClearFence grant authorized ClearFence-for-Lease")
	}
	if err := ValidateUpgradeAgainstConfig(plainCF, clearCfg, ""); err == nil {
		t.Error("a clear-lease grant authorized a plain ClearFence")
	}
	if err := ValidateUpgradeAgainstConfig(leaseCF, clearCfg, ""); err != nil {
		t.Errorf("clear-lease grant: %v", err)
	}
}
