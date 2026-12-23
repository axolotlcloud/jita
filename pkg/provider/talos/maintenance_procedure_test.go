package talos

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"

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
		cfg["nodeMaintenance"] = maint
	}
	for k, v := range extra {
		cfg[k] = v
	}
	return v1alpha1.CatalogGrant{Name: "node-rehearsal", Target: v1alpha1.TargetRequired, Config: rawJSON(t, cfg)}
}

func validMaintenance() map[string]any {
	return map[string]any{
		"procedures":        []string{string(v1alpha1.TalosMaintenanceRehearsalV1)},
		"conflictingGrants": []string{"pod-evict"},
	}
}

func TestMaintenanceGrantConfigValidation(t *testing.T) {
	if _, err := ParseConfig(maintenanceGrant(t, "NodeMaintenance", validMaintenance(), nil)); err != nil {
		t.Fatalf("valid maintenance grant: %v", err)
	}
	if _, err := ParseConfig(maintenanceGrant(t, "ClearMaintenanceLease", nil, nil)); err != nil {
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
		{"missing block", maintenanceGrant(t, "NodeMaintenance", nil, nil), "requires config.nodeMaintenance"},
		{"no procedures", maintenanceGrant(t, "NodeMaintenance", with("procedures", []string{}), nil), "procedures must not be empty"},
		{"unknown procedure", maintenanceGrant(t, "NodeMaintenance", with("procedures", []string{"node-maintenance/v1"}), nil), "unsupported procedure"},
		{"no conflicting grants", maintenanceGrant(t, "NodeMaintenance", with("conflictingGrants", nil), nil), "conflictingGrants"},
		{"conflicting self", maintenanceGrant(t, "NodeMaintenance", with("conflictingGrants", []string{"node-rehearsal"}), nil), "itself"},
		{"clearLease on NodeMaintenance", maintenanceGrant(t, "NodeMaintenance", with("clearLease", true), nil), "unknown field"},
		{"powercycle", maintenanceGrant(t, "NodeMaintenance", validMaintenance(), map[string]any{"allowPowercycle": true}), "forbids upgrade/reboot/snapshot"},
		{"on Reboot", maintenanceGrant(t, "Reboot", validMaintenance(), nil), "forbids config.nodeMaintenance"},
		{"ClearFence with a maintenance block", maintenanceGrant(t, "ClearFence", map[string]any{}, nil), "forbids config.nodeMaintenance"},
		{"ClearMaintenanceLease with a maintenance block", maintenanceGrant(t, "ClearMaintenanceLease", validMaintenance(), nil), "forbids config.nodeMaintenance"},
		{"ClearMaintenanceLease with powercycle", maintenanceGrant(t, "ClearMaintenanceLease", nil, map[string]any{"allowPowercycle": true}), "forbids upgrade/reboot/snapshot"},
		{"unknown key", maintenanceGrant(t, "NodeMaintenance", with("execute", true), nil), "unknown field"},
	}
	for _, tc := range bad {
		_, err := ParseConfig(tc.grant)
		if err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: err = %v, want %q", tc.name, err, tc.want)
		}
	}
	cert := v1alpha1.CatalogGrant{Name: "reader", Target: v1alpha1.TargetRequired, Config: rawJSON(t, map[string]any{
		"endpoints": map[string]string{"w1": "10.0.0.21"}, "nodeMaintenance": validMaintenance(),
	})}
	if _, err := ParseConfig(cert); err == nil {
		t.Error("cert-mode grant accepted config.maintenance")
	}
}

func maintenanceTU() *v1alpha1.TalosUpgrade {
	return &v1alpha1.TalosUpgrade{
		ObjectMeta: metav1.ObjectMeta{Name: "rehearse", Namespace: "jita", UID: "tu-uid"},
		Spec: v1alpha1.TalosUpgradeSpec{
			Operation:       v1alpha1.TalosOperationNodeMaintenance,
			Nodes:           []string{"w1"},
			NodeMaintenance: &v1alpha1.TalosNodeMaintenanceSpec{Procedure: v1alpha1.TalosMaintenanceRehearsalV1},
		},
	}
}

func maintenancePlanFor(tu *v1alpha1.TalosUpgrade) *v1alpha1.TalosMaintenancePlan {
	proc, _ := LookupMaintenanceProcedure(tu.Spec.NodeMaintenance.Procedure)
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
	maintCfg, err := ParseConfig(maintenanceGrant(t, "NodeMaintenance", validMaintenance(), nil))
	if err != nil {
		t.Fatal(err)
	}
	plainCfg, err := ParseConfig(maintenanceGrant(t, "Reboot", nil, nil))
	if err != nil {
		t.Fatal(err)
	}
	tu := maintenanceTU()
	if err := ValidateUpgradeAgainstConfig(tu, maintCfg, ""); err != nil {
		t.Fatalf("NodeMaintenance TU with a NodeMaintenance grant: %v", err)
	}
	// A plain Reboot grant, the kind an older executor already trusts, never
	// authorizes a NodeMaintenance run: the operation itself differs.
	if err := ValidateUpgradeAgainstConfig(tu, plainCfg, ""); err == nil {
		t.Error("a plain Reboot grant authorized a maintenance run")
	}
	plain := &v1alpha1.TalosUpgrade{
		ObjectMeta: metav1.ObjectMeta{Name: "reboot", Namespace: "jita", UID: "tu-plain"},
		Spec: v1alpha1.TalosUpgradeSpec{
			Operation: v1alpha1.TalosOperationReboot, Nodes: []string{"w1"}, Reboot: &v1alpha1.TalosRebootSpec{},
		},
	}
	if err := ValidateUpgradeAgainstConfig(plain, maintCfg, ""); err == nil {
		t.Error("a NodeMaintenance grant authorized a plain Reboot")
	}
	smuggled := plain.DeepCopy()
	smuggled.Spec.NodeMaintenance = &v1alpha1.TalosNodeMaintenanceSpec{Procedure: v1alpha1.TalosMaintenanceRehearsalV1}
	if err := ValidateUpgradeAgainstConfig(smuggled, plainCfg, ""); err == nil {
		t.Error("a Reboot carrying spec.nodeMaintenance was accepted")
	}
	unsupported := maintenanceTU()
	unsupported.Spec.NodeMaintenance.Procedure = "node-maintenance/v1"
	if err := ValidateUpgradeAgainstConfig(unsupported, maintCfg, ""); err == nil || !strings.Contains(err.Error(), "not supported") {
		t.Errorf("unsupported procedure: %v", err)
	}
	twoNodes := maintenanceTU()
	twoNodes.Spec.Nodes = []string{"w1", "w2"}
	if err := ValidateUpgradeAgainstConfig(twoNodes, maintCfg, ""); err == nil {
		t.Error("NodeMaintenance accepted two nodes")
	}

	if _, err := ComputeUpgradePlan(tu, maintCfg); !errors.Is(err, ErrMaintenancePlanPending) {
		t.Fatalf("digest before the plan: %v", err)
	}
	tu.Status.NodeMaintenance = &v1alpha1.TalosNodeMaintenanceStatus{Plan: maintenancePlanFor(tu)}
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
		"pinned pod":  func(u *v1alpha1.TalosUpgrade) { u.Status.NodeMaintenance.Plan.Pinned[0].UID = "pod-b" },
		"node uid":    func(u *v1alpha1.TalosUpgrade) { u.Status.NodeMaintenance.Plan.KubeNodeUID = "other" },
		"boot id":     func(u *v1alpha1.TalosUpgrade) { u.Status.NodeMaintenance.Plan.BootID = "boot-2" },
		"catalog rv":  func(u *v1alpha1.TalosUpgrade) { u.Status.NodeMaintenance.Plan.Catalog.ResourceVersion = "8" },
		"lease uid":   func(u *v1alpha1.TalosUpgrade) { u.Status.NodeMaintenance.Plan.Lease.UID = "other" },
		"conflicting": func(u *v1alpha1.TalosUpgrade) { u.Status.NodeMaintenance.Plan.ConflictingGrants = nil },
		"storage": func(u *v1alpha1.TalosUpgrade) {
			u.Status.NodeMaintenance.Plan.StorageBaseline = &v1alpha1.TalosMaintenanceStorageBaseline{FSID: "f"}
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
	withRun.Status.NodeMaintenance.Run = &v1alpha1.TalosMaintenanceRun{State: v1alpha1.TalosMaintenanceRunning, Epoch: 4}
	if p, _ := ComputeUpgradePlan(withRun, maintCfg); p.Digest != base.Digest {
		t.Error("run status changed the plan digest")
	}
	// A plan that does not carry the frozen procedure is rejected.
	tampered := tu.DeepCopy()
	tampered.Status.NodeMaintenance.Plan.Allowlist = append(tampered.Status.NodeMaintenance.Plan.Allowlist, "Delete")
	if _, err := ComputeUpgradePlan(tampered, maintCfg); err == nil {
		t.Error("a widened allowlist was accepted")
	}
	tampered = tu.DeepCopy()
	tampered.Status.NodeMaintenance.Plan.Checkpoints[0].Facts = nil
	if _, err := ComputeUpgradePlan(tampered, maintCfg); err == nil {
		t.Error("a weakened checkpoint was accepted")
	}
	// The grant's procedure list is bound too.
	wider := validMaintenance()
	wider["conflictingGrants"] = []string{"pod-evict", "node-maintainer"}
	widerCfg, err := ParseConfig(maintenanceGrant(t, "NodeMaintenance", wider, nil))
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
	tu.Status.NodeMaintenance = &v1alpha1.TalosNodeMaintenanceStatus{Run: &v1alpha1.TalosMaintenanceRun{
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
	if err := ValidatePlainClearFenceTarget(tu); err == nil {
		t.Error("a plain ClearFence may clear a maintenance run")
	}
	plainCF := &v1alpha1.TalosUpgrade{Spec: v1alpha1.TalosUpgradeSpec{
		Operation: v1alpha1.TalosOperationClearFence, ClearFence: &v1alpha1.TalosClearFenceSpec{TargetUpgrade: "rehearse"},
	}}
	leaseCF := &v1alpha1.TalosUpgrade{
		ObjectMeta: metav1.ObjectMeta{Name: "clear", Namespace: "jita", UID: "cml-1"},
		Spec: v1alpha1.TalosUpgradeSpec{
			Operation: v1alpha1.TalosOperationClearMaintenanceLease,
			ClearMaintenanceLease: &v1alpha1.TalosClearMaintenanceLeaseSpec{
				TargetUpgrade: "rehearse", LeaseUID: "lease", Epoch: 3,
			},
		},
	}
	if err := ValidateLeaseClearTarget(leaseCF, tu); err != nil {
		t.Errorf("matching ClearMaintenanceLease: %v", err)
	}
	if err := ValidateLeaseClearTarget(plainCF, tu); err == nil {
		t.Error("a plain ClearFence passed as a ClearMaintenanceLease")
	}
	leaseCF.Spec.ClearMaintenanceLease.Epoch = 2
	if err := ValidateLeaseClearTarget(leaseCF, tu); err == nil {
		t.Error("ClearMaintenanceLease matched another epoch")
	}
	leaseCF.Spec.ClearMaintenanceLease.Epoch = 3
	tu.Status.NodeMaintenance.Run.State = v1alpha1.TalosMaintenanceRunning
	if err := ValidateLeaseClearTarget(leaseCF, tu); err == nil {
		t.Error("ClearMaintenanceLease cleared a run that is not held")
	}
	reboot := tu.DeepCopy()
	reboot.Spec.Operation = v1alpha1.TalosOperationReboot
	if err := ValidateLeaseClearTarget(leaseCF, reboot); err == nil {
		t.Error("ClearMaintenanceLease targeted a Reboot")
	}
	released := metav1.Now()
	tu.Status.NodeMaintenance.Run.LeaseReleasedAt = &released
	if HasActiveFence(tu) {
		t.Error("released Lease still fences")
	}

	clearCfg, err := ParseConfig(maintenanceGrant(t, "ClearMaintenanceLease", nil, nil))
	if err != nil {
		t.Fatal(err)
	}
	plainClearCfg, err := ParseConfig(maintenanceGrant(t, "ClearFence", nil, nil))
	if err != nil {
		t.Fatal(err)
	}
	if err := ValidateUpgradeAgainstConfig(leaseCF, plainClearCfg, ""); err == nil {
		t.Error("a plain ClearFence grant authorized ClearMaintenanceLease")
	}
	if err := ValidateUpgradeAgainstConfig(plainCF, clearCfg, ""); err == nil {
		t.Error("a ClearMaintenanceLease grant authorized a plain ClearFence")
	}
	if err := ValidateUpgradeAgainstConfig(leaseCF, clearCfg, ""); err != nil {
		t.Errorf("ClearMaintenanceLease grant: %v", err)
	}

	// The digest binds the Lease-clear evidence and refuses dispatch-fence
	// evidence or a mismatched target.
	leaseCF.Status.ClearFence = &v1alpha1.TalosClearFenceEvidence{
		TargetUpgrade: "rehearse", TargetUpgradeUID: "tu-uid", TargetPhase: v1alpha1.TalosUpgradePhaseFailed,
		Maintenance: &v1alpha1.TalosMaintenanceClearEvidence{
			Lease: v1alpha1.TalosMaintenanceLeaseRef{UID: "lease"}, Epoch: 3, RunState: v1alpha1.TalosMaintenanceHeldUnknown,
		},
	}
	p1, err := ComputeUpgradePlan(leaseCF, clearCfg)
	if err != nil {
		t.Fatal(err)
	}
	changed := leaseCF.DeepCopy()
	changed.Status.ClearFence.Maintenance.OwnedCordon = true
	if p2, err := ComputeUpgradePlan(changed, clearCfg); err != nil || p2.Digest == p1.Digest {
		t.Errorf("evidence is not bound into the digest: %v", err)
	}
	withNodes := leaseCF.DeepCopy()
	withNodes.Status.ClearFence.Nodes = []v1alpha1.TalosFenceNodeEvidence{{Name: "w1"}}
	if _, err := ComputeUpgradePlan(withNodes, clearCfg); err == nil {
		t.Error("ClearMaintenanceLease digest accepted dispatch-fence evidence")
	}
	plainWithLease := plainCF.DeepCopy()
	plainWithLease.UID = "cf-1"
	plainWithLease.Status.ClearFence = leaseCF.Status.ClearFence.DeepCopy()
	if _, err := ComputeUpgradePlan(plainWithLease, plainClearCfg); err == nil {
		t.Error("a plain ClearFence digest accepted maintenance Lease evidence")
	}
}

// TestRevokeLeavesMaintenanceOutcomesToTheirExecutor: revocation cancels a
// NodeMaintenance run's or ClearMaintenanceLease's in-flight work but never
// writes their status, so it cannot hide a held reservation or an exact
// commit.
func TestRevokeLeavesMaintenanceOutcomesToTheirExecutor(t *testing.T) {
	scheme := runtime.NewScheme()
	if err := v1alpha1.AddToScheme(scheme); err != nil {
		t.Fatal(err)
	}
	for _, op := range []v1alpha1.TalosUpgradeOperation{v1alpha1.TalosOperationNodeMaintenance, v1alpha1.TalosOperationClearMaintenanceLease} {
		tu := &v1alpha1.TalosUpgrade{
			ObjectMeta: metav1.ObjectMeta{Name: "m", Namespace: "jita", UID: "tu-m"},
			Spec:       v1alpha1.TalosUpgradeSpec{Operation: op},
			Status: v1alpha1.TalosUpgradeStatus{
				Phase: v1alpha1.TalosUpgradePhaseRunning, AccessRequestName: "ar", AccessRequestUID: "ar-uid",
			},
		}
		c := fake.NewClientBuilder().WithScheme(scheme).WithStatusSubresource(&v1alpha1.TalosUpgrade{}).WithObjects(tu).Build()
		p := New(Options{UpgradeNamespace: "jita"})
		p.Client, p.APIReader = c, c
		revoked := 0
		p.OnRevokeUpgrade = func(types.UID, types.UID) { revoked++ }
		ar := &v1alpha1.AccessRequest{ObjectMeta: metav1.ObjectMeta{Name: "ar", Namespace: "jita", UID: "ar-uid"}}
		if err := p.Revoke(context.Background(), ar, ControllerGrantRef("jita", tu.Name, tu.UID)); err != nil {
			t.Fatal(err)
		}
		var got v1alpha1.TalosUpgrade
		if err := c.Get(context.Background(), client.ObjectKeyFromObject(tu), &got); err != nil {
			t.Fatal(err)
		}
		if got.Status.Phase != v1alpha1.TalosUpgradePhaseRunning || revoked != 1 {
			t.Errorf("%s: phase %s, revoke callbacks %d", op, got.Status.Phase, revoked)
		}
	}
}
