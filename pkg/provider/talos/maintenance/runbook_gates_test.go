package maintenance

import (
	"slices"
	"strings"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	policyv1 "k8s.io/api/policy/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/util/intstr"

	"github.com/axolotlcloud/jita/api/v1alpha1"
)

func TestConfigPassFlags(t *testing.T) {
	base := func(flags ...string) Config {
		return Config{Prometheus: &PrometheusSource{}, Ceph: &CephConfig{
			OSDs: map[string][]int{"a": {0}}, Mons: map[string]string{"a": "a"}, Pools: []string{"p"},
			MetricSelector: map[string]string{"cluster": "x"}, PassFlags: flags,
		}}
	}
	c := base("noscrub", "noout")
	if err := c.Validate(); err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(c.Ceph.PassFlags, []string{"noout", "noscrub"}) {
		t.Fatalf("passFlags = %v, want sorted [noout noscrub]", c.Ceph.PassFlags)
	}
	c = base()
	c.Ceph.PassFlags = []string{}
	if err := c.Validate(); err != nil || c.Ceph.PassFlags != nil {
		t.Fatalf("empty passFlags: err %v, value %#v, want nil so the digest is unchanged", err, c.Ceph.PassFlags)
	}
	for _, flags := range [][]string{{"pause"}, {"nodown"}, {"norecover"}, {"noout", "noout"}, {""}} {
		c := base(flags...)
		if err := c.Validate(); err == nil || !strings.Contains(err.Error(), "ceph.passFlags") {
			t.Fatalf("passFlags %q: Validate() = %v, want a ceph.passFlags error", flags, err)
		}
	}
}

// setClusterFlags makes Ceph report exactly flags as cluster-wide OSD flags,
// alongside the other active health checks in extra, in Prometheus and in the
// CephCluster CR. No flags means HEALTH_OK unless extra is non-empty.
func setClusterFlags(f *fixture, flags []string, extra ...string) {
	checks := slices.Clone(extra)
	if len(flags) > 0 {
		checks = append(checks, "OSDMAP_FLAGS")
	}
	health, code := "HEALTH_OK", 0.0
	if len(checks) > 0 {
		health, code = "HEALTH_WARN", 1
	}
	f.prom.samples[cq("ceph_health_status")] = []Sample{{Labels: cephSrcLabels(), Value: code}}
	var detail []Sample
	if !slices.Contains(checks, "PG_DEGRADED") {
		detail = append(detail, Sample{Labels: cephSrcLabels("name", "PG_DEGRADED"), Value: 0})
	}
	for _, c := range checks {
		detail = append(detail, Sample{Labels: cephSrcLabels("name", c), Value: 1})
	}
	f.prom.samples[cq("ceph_health_detail")] = detail
	setCephClusterHealth(f, health, checks...)
	if len(flags) > 0 {
		setCephCheckMessage(f, "OSDMAP_FLAGS", strings.Join(flags, ",")+" flag(s) set")
	}
	for _, fl := range mgrOSDFlags {
		v := 0.0
		if slices.Contains(flags, fl) {
			v = 1
		}
		f.prom.samples[cq("ceph_osd_flag_"+strings.ReplaceAll(fl, "-", "_"))] = []Sample{{Labels: cephSrcLabels(), Value: v}}
	}
}

func setCephCheckMessage(f *fixture, check, msg string) {
	for _, o := range f.objs {
		if u, ok := o.(*unstructured.Unstructured); ok && u.GroupVersionKind() == gvkCephCluster {
			_ = unstructured.SetNestedField(u.Object, msg, "status", "ceph", "details", check, "message")
		}
	}
}

func passFlagFixture(flags ...string) *fixture {
	f := newFixture()
	f.cfg.Ceph.PassFlags = flags
	if err := f.cfg.Validate(); err != nil {
		panic(err)
	}
	return f
}

var passFlagGates = []struct {
	pred v1alpha1.TalosMaintenancePredicateName
	gate string
}{
	{pre, "ceph-health"}, {pre, "ceph-flags"}, {pre, "ceph-cluster-status"},
	{window, "ceph-health-checks"},
	{restore, "ceph-health"}, {restore, "ceph-flags"}, {restore, "ceph-cluster-status"},
}

func TestPassFlagsAcceptOnlyTheRunbookFlags(t *testing.T) {
	t.Run("noout only passes every Ceph health gate", func(t *testing.T) {
		f := passFlagFixture("noout")
		setClusterFlags(f, []string{"noout"})
		st := f.run(t)
		for _, g := range passFlagGates {
			expectGate(t, st, g.pred, g.gate, v1alpha1.TalosGatePass, "")
		}
		expectGate(t, st, pre, "ceph-health", v1alpha1.TalosGatePass, "HEALTH_WARN only for the pass-wide flags noout")
		expectGate(t, st, pre, "ceph-flags", v1alpha1.TalosGatePass, "only the pass-wide flags noout")
		expectGate(t, st, restore, "ceph-cluster-status", v1alpha1.TalosGatePass, "HEALTH_WARN only for the pass-wide flags noout")
		if p := predicate(t, st, pre); !p.ObservedSubsetPassed {
			t.Fatalf("PreDisruption observed subset failed: %v", failingGates(p))
		}
	})
	t.Run("noout during the window alongside a down host", func(t *testing.T) {
		f := passFlagFixture("noout")
		setClusterFlags(f, []string{"noout"}, "OSD_DOWN", "OSD_HOST_DOWN", "PG_DEGRADED")
		st := f.run(t)
		expectGate(t, st, window, "ceph-health-checks", v1alpha1.TalosGatePass, "noout")
		expectGate(t, st, pre, "ceph-health", v1alpha1.TalosGateFail, "OSD_DOWN")
		expectGate(t, st, pre, "ceph-flags", v1alpha1.TalosGatePass, "")
	})
	t.Run("noout plus another flag fails", func(t *testing.T) {
		f := passFlagFixture("noout")
		setClusterFlags(f, []string{"noout", "norebalance"})
		st := f.run(t)
		for _, g := range passFlagGates {
			expectGate(t, st, g.pred, g.gate, v1alpha1.TalosGateFail, "")
		}
		expectGate(t, st, pre, "ceph-flags", v1alpha1.TalosGateFail, "cluster flags noout,norebalance are not exactly ceph.passFlags noout")
		expectGate(t, st, window, "ceph-health-checks", v1alpha1.TalosGateFail, "OSDMAP_FLAGS")
	})
	t.Run("a flag without a gauge is still seen in the CephCluster message", func(t *testing.T) {
		f := passFlagFixture("noout")
		setClusterFlags(f, []string{"noout"})
		setCephCheckMessage(f, "OSDMAP_FLAGS", "pauserd,pausewr,noout flag(s) set")
		expectGate(t, f.run(t), pre, "ceph-flags", v1alpha1.TalosGateFail, "pauserd")
		f = passFlagFixture("noout")
		setClusterFlags(f, []string{"noout"})
		setCephCheckMessage(f, "OSDMAP_FLAGS", "full,noout flag(s) set")
		st := f.run(t)
		expectGate(t, st, pre, "ceph-health", v1alpha1.TalosGateFail, "cluster flags full,noout are not exactly ceph.passFlags noout")
		expectGate(t, st, window, "ceph-health-checks", v1alpha1.TalosGateFail, "full,noout")
	})
	t.Run("no flags: PreDisruption and Window require them, Restored accepts", func(t *testing.T) {
		f := passFlagFixture("noout")
		setClusterFlags(f, nil)
		st := f.run(t)
		expectGate(t, st, pre, "ceph-flags", v1alpha1.TalosGateFail, "run the runbook's Ceph prep first")
		expectGate(t, st, window, "ceph-health-checks", v1alpha1.TalosGateFail, "no cluster flag is set")
		expectGate(t, st, pre, "ceph-health", v1alpha1.TalosGatePass, "HEALTH_OK")
		expectGate(t, st, restore, "ceph-flags", v1alpha1.TalosGatePass, "no global or per-host OSD flags")
		expectGate(t, st, restore, "ceph-health", v1alpha1.TalosGatePass, "HEALTH_OK")
		expectGate(t, st, restore, "ceph-cluster-status", v1alpha1.TalosGatePass, "HEALTH_OK")
	})
	t.Run("per-host flags still fail ceph-flags", func(t *testing.T) {
		f := passFlagFixture("noout")
		setClusterFlags(f, []string{"noout"}, "OSD_FLAGS")
		st := f.run(t)
		expectGate(t, st, pre, "ceph-flags", v1alpha1.TalosGateFail, "OSD_FLAGS")
		expectGate(t, st, restore, "ceph-flags", v1alpha1.TalosGateFail, "OSD_FLAGS")
		expectGate(t, st, pre, "ceph-health", v1alpha1.TalosGateFail, "OSD_FLAGS")
		expectGate(t, st, window, "ceph-health-checks", v1alpha1.TalosGatePass, "OSD_FLAGS")
		expectGate(t, st, window, "ceph-noout-scope", v1alpha1.TalosGateUnknown, "only flag is noout on the target host")
		if g := gateOf(t, st, window, "ceph-noout-scope"); !g.Manual || !g.Blocking {
			t.Fatalf("ceph-noout-scope = %+v, want a blocking manual gate", g)
		}
	})
	t.Run("gauge disagreeing with the CephCluster is Unknown", func(t *testing.T) {
		f := passFlagFixture("noout")
		setClusterFlags(f, []string{"noout"})
		f.prom.samples[cq("ceph_osd_flag_noout")] = []Sample{{Labels: cephSrcLabels(), Value: 0}}
		st := f.run(t)
		for _, g := range passFlagGates {
			expectGate(t, st, g.pred, g.gate, v1alpha1.TalosGateUnknown, "")
		}
		expectGate(t, st, pre, "ceph-flags", v1alpha1.TalosGateUnknown, "ceph_osd_flag gauge for noout is 0")
	})
	t.Run("another flag's gauge set is Unknown", func(t *testing.T) {
		f := passFlagFixture("noout")
		setClusterFlags(f, []string{"noout"})
		f.prom.samples[cq("ceph_osd_flag_nodeep_scrub")] = []Sample{{Labels: cephSrcLabels(), Value: 1}}
		expectGate(t, f.run(t), pre, "ceph-flags", v1alpha1.TalosGateUnknown, "nodeep-scrub")
	})
	t.Run("without passFlags noout fails as before and reads no gauge", func(t *testing.T) {
		f := newFixture()
		setClusterFlags(f, []string{"noout"})
		st := f.run(t)
		for _, g := range passFlagGates {
			expectGate(t, st, g.pred, g.gate, v1alpha1.TalosGateFail, "")
		}
		for _, q := range f.prom.queries {
			if strings.Contains(q, "ceph_osd_flag_") {
				t.Fatalf("queried %s without ceph.passFlags", q)
			}
		}
	})
	t.Run("several pass flags must all be set", func(t *testing.T) {
		f := passFlagFixture("noout", "nodeep-scrub")
		setClusterFlags(f, []string{"nodeep-scrub", "noout"})
		expectGate(t, f.run(t), pre, "ceph-flags", v1alpha1.TalosGatePass, "nodeep-scrub,noout")
		f = passFlagFixture("noout", "nodeep-scrub")
		setClusterFlags(f, []string{"noout"})
		expectGate(t, f.run(t), pre, "ceph-flags", v1alpha1.TalosGateFail, "not exactly ceph.passFlags nodeep-scrub,noout")
	})
}

func TestPassFlagsRequireCorroboratedTelemetry(t *testing.T) {
	noup := cq("ceph_osd_flag_noup")
	for _, tc := range []struct {
		name   string
		want   string
		mutate func(*fixture)
	}{
		{"missing flag gauge", "returned no samples", func(f *fixture) {
			f.prom.samples[noup] = nil
		}},
		{"stale flag gauge", "61s old", func(f *fixture) {
			f.prom.samples["timestamp("+noup+")"] = []Sample{
				{Labels: cephSrcLabels(), Value: float64(testNow.Add(-61 * time.Second).Unix())},
			}
		}},
		{"wrong exporter flag gauge", "not the ceph_health_status exporter", func(f *fixture) {
			f.prom.samples[noup] = []Sample{{Labels: cephSrcLabels("job", "other-mgr"), Value: 0}}
		}},
		{"out of domain flag gauge", "out-of-domain value 2", func(f *fixture) {
			f.prom.samples[noup] = []Sample{{Labels: cephSrcLabels(), Value: 2}}
		}},
		{"missing flag message", "does not list flags", func(f *fixture) {
			eachObj(f, func(u *unstructured.Unstructured) {
				if u.GroupVersionKind() == gvkCephCluster {
					unstructured.RemoveNestedField(u.Object, "status", "ceph", "details", "OSDMAP_FLAGS", "message")
				}
			})
		}},
		{"empty flag message", "does not list flags", func(f *fixture) {
			setCephCheckMessage(f, "OSDMAP_FLAGS", "")
		}},
		{"unparseable flag message", "does not list flags", func(f *fixture) {
			setCephCheckMessage(f, "OSDMAP_FLAGS", "noout is set")
		}},
		{"stale CephCluster status", "CephCluster status is 2m1s old", func(f *fixture) {
			eachObj(f, func(u *unstructured.Unstructured) {
				if u.GroupVersionKind() == gvkCephCluster {
					ts := testNow.Add(-121 * time.Second).Format(time.RFC3339)
					_ = unstructured.SetNestedField(u.Object, ts, "status", "ceph", "lastChecked")
				}
			})
		}},
		{"missing health details", "reported 0 active checks", func(f *fixture) {
			f.prom.samples[cq("ceph_health_detail")] = nil
		}},
		{"conflicting health details", "disagree with CephCluster", func(f *fixture) {
			setCephClusterHealth(f, "HEALTH_WARN", "OSDMAP_FLAGS", "OSD_FULL")
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := passFlagFixture("noout")
			setClusterFlags(f, []string{"noout"})
			tc.mutate(f)
			st := f.run(t)
			for _, g := range passFlagGates {
				expectGate(t, st, g.pred, g.gate, v1alpha1.TalosGateUnknown, tc.want)
			}
		})
	}
}

func TestPassFlagsDoNotMaskCephHealthErrors(t *testing.T) {
	for _, tc := range []struct {
		name         string
		missingGauge bool
	}{
		{"corroborated flags", false},
		{"missing flag gauge", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := passFlagFixture("noout")
			setClusterFlags(f, []string{"noout"}, "OSD_FULL")
			f.prom.samples[cq("ceph_health_status")][0].Value = 2
			setCephClusterHealth(f, "HEALTH_ERR", "OSDMAP_FLAGS", "OSD_FULL")
			setCephCheckMessage(f, "OSDMAP_FLAGS", "noout flag(s) set")
			if tc.missingGauge {
				f.prom.samples[cq("ceph_osd_flag_noup")] = nil
			}
			st := f.run(t)
			for _, g := range passFlagGates {
				want, msg := v1alpha1.TalosGateFail, ""
				switch g.gate {
				case "ceph-health":
					msg = "ceph_health_status=2"
				case "ceph-cluster-status":
					msg = "HEALTH_ERR"
				case "ceph-health-checks", "ceph-flags":
					switch {
					case tc.missingGauge:
						want, msg = v1alpha1.TalosGateUnknown, "returned no samples"
					case g.gate == "ceph-flags":
						want, msg = v1alpha1.TalosGatePass, "pass-wide flags noout"
					default:
						msg = "OSD_FULL"
					}
				}
				expectGate(t, st, g.pred, g.gate, want, msg)
			}
		})
	}
}

// moveCNPGPrimaryToTarget puts the singleton primary db/postgres-1 on the
// target cp-2.
func moveCNPGPrimaryToTarget(f *fixture) {
	pg := findPod(f, "db", "postgres-1")
	pg.Spec.NodeName = "cp-2"
	pg.Status.HostIP = "10.0.0.2"
}

func setEnablePDB(f *fixture, v any) {
	for _, o := range f.objs {
		if u, ok := o.(*unstructured.Unstructured); ok && u.GroupVersionKind() == gvkCNPGCluster {
			_ = unstructured.SetNestedField(u.Object, v, "spec", "enablePDB")
		}
	}
}

func cnpgPrimaryPDB() *policyv1.PodDisruptionBudget {
	one := intstr.FromInt32(1)
	return &policyv1.PodDisruptionBudget{
		ObjectMeta: metav1.ObjectMeta{Namespace: "db", Name: "postgres-primary", Generation: 1},
		Spec: policyv1.PodDisruptionBudgetSpec{
			MinAvailable: &one,
			Selector: &metav1.LabelSelector{MatchLabels: map[string]string{
				"cnpg.io/cluster": "postgres", "cnpg.io/instanceRole": "primary",
			}},
		},
		Status: policyv1.PodDisruptionBudgetStatus{ObservedGeneration: 1, CurrentHealthy: 1, DesiredHealthy: 1},
	}
}

func TestCNPGHandOffAfterPDBRemoval(t *testing.T) {
	t.Run("enablePDB false and no PDB passes and lists the restart", func(t *testing.T) {
		f := newFixture()
		moveCNPGPrimaryToTarget(f)
		setEnablePDB(f, false)
		st := f.run(t)
		expectGate(t, st, pre, "target-cnpg-handoff", v1alpha1.TalosGatePass, "restarts on another node")
		expectGate(t, st, pre, "target-cnpg-handoff", v1alpha1.TalosGatePass, "db/postgres-1")
		expectGate(t, st, pre, "target-pods", v1alpha1.TalosGatePass, "")
		if !gateOf(t, st, pre, "target-cnpg-handoff").Blocking {
			t.Fatal("target-cnpg-handoff must stay blocking")
		}
	})
	t.Run("enablePDB false but a PDB still covers the primary fails", func(t *testing.T) {
		f := newFixture()
		moveCNPGPrimaryToTarget(f)
		setEnablePDB(f, false)
		f.objs = append(f.objs, cnpgPrimaryPDB())
		expectGate(t, f.run(t), pre, "target-cnpg-handoff", v1alpha1.TalosGateFail, "covered by PDB postgres-primary")
	})
	t.Run("an empty-selector PDB covers the primary too", func(t *testing.T) {
		f := newFixture()
		moveCNPGPrimaryToTarget(f)
		setEnablePDB(f, false)
		b := cnpgPrimaryPDB()
		b.Name = "everything"
		b.Spec.Selector = &metav1.LabelSelector{}
		f.objs = append(f.objs, b)
		expectGate(t, f.run(t), pre, "target-cnpg-handoff", v1alpha1.TalosGateFail, "covered by PDB everything")
	})
	t.Run("a nil-selector PDB does not cover the primary", func(t *testing.T) {
		f := newFixture()
		moveCNPGPrimaryToTarget(f)
		setEnablePDB(f, false)
		b := cnpgPrimaryPDB()
		b.Spec.Selector = nil
		f.objs = append(f.objs, b)
		st := f.run(t)
		expectGate(t, st, pre, "target-cnpg-handoff", v1alpha1.TalosGatePass, "restarts on another node")
		expectGate(t, st, pre, "target-pods", v1alpha1.TalosGatePass, "")
	})
	t.Run("a bare Pod with singleton primary labels still blocks disruption", func(t *testing.T) {
		f := newFixture()
		moveCNPGPrimaryToTarget(f)
		setEnablePDB(f, false)
		findPod(f, "db", "postgres-1").OwnerReferences = nil
		st := f.run(t)
		expectGate(t, st, pre, "target-pods", v1alpha1.TalosGateFail, "db/postgres-1 has no controller")
		expectGate(t, st, pre, "target-cnpg-handoff", v1alpha1.TalosGatePass, "no single-instance CloudNativePG primary on cp-2")
		if predicate(t, st, pre).ObservedSubsetPassed {
			t.Fatal("PreDisruption observed subset passed with a bare Pod")
		}
	})
	t.Run("enablePDB unset or true fails even without a PDB", func(t *testing.T) {
		f := newFixture()
		moveCNPGPrimaryToTarget(f)
		expectGate(t, f.run(t), pre, "target-cnpg-handoff", v1alpha1.TalosGateFail, "spec.enablePDB is not false")
		f = newFixture()
		moveCNPGPrimaryToTarget(f)
		setEnablePDB(f, true)
		expectGate(t, f.run(t), pre, "target-cnpg-handoff", v1alpha1.TalosGateFail, "spec.enablePDB is not false")
	})
	t.Run("non-boolean enablePDB is Unknown", func(t *testing.T) {
		f := newFixture()
		moveCNPGPrimaryToTarget(f)
		setEnablePDB(f, "false")
		expectGate(t, f.run(t), pre, "target-cnpg-handoff", v1alpha1.TalosGateUnknown, "not a boolean")
	})
	t.Run("primary off the target passes", func(t *testing.T) {
		f := newFixture()
		expectGate(t, f.run(t), pre, "target-cnpg-handoff", v1alpha1.TalosGatePass, "no single-instance CloudNativePG primary on cp-2")
	})
}

func TestCNPGSingletonPDBsAndHAClusters(t *testing.T) {
	t.Run("target-pods checks a singleton primary against its PDB", func(t *testing.T) {
		f := newFixture()
		moveCNPGPrimaryToTarget(f)
		setEnablePDB(f, false)
		f.objs = append(f.objs, cnpgPrimaryPDB())
		expectGate(t, f.run(t), pre, "target-pods", v1alpha1.TalosGateFail, "db/postgres-1 blocked by PDB postgres-primary")
	})
	t.Run("an HA cluster's primary without a PDB is not a singleton", func(t *testing.T) {
		f := newFixture()
		moveCNPGPrimaryToTarget(f)
		for _, o := range f.objs {
			if u, ok := o.(*unstructured.Unstructured); ok && u.GroupVersionKind() == gvkCNPGCluster {
				_ = unstructured.SetNestedField(u.Object, int64(3), "spec", "instances")
			}
		}
		st := f.run(t)
		expectGate(t, st, pre, "target-cnpg-handoff", v1alpha1.TalosGatePass, "no single-instance CloudNativePG primary on cp-2")
		expectGate(t, st, pre, "target-pods", v1alpha1.TalosGatePass, "")
	})
}

func setNodeImage(f *fixture, name, image string) {
	eachObj(f, func(n *corev1.Node) {
		if n.Name == name {
			n.Status.NodeInfo.OSImage = image
		}
	})
}

func TestNodesAcrossARollingOSPass(t *testing.T) {
	const from, to, other = "Talos (v1.11.5)", "Talos (v1.12.1)", "Talos (v1.10.9)"
	t.Run("one OS image passes with or without a pass pair", func(t *testing.T) {
		f := newFixture()
		expectGate(t, f.run(t), pre, "nodes", v1alpha1.TalosGatePass, from)
		f.target.OSImages = []string{from, to}
		expectGate(t, f.run(t), pre, "nodes", v1alpha1.TalosGatePass, from)
	})
	t.Run("the pass's two images pass in PreDisruption and Restored", func(t *testing.T) {
		f := newFixture()
		setNodeImage(f, "cp-1", to)
		f.target.OSImages = []string{from, to}
		st := f.run(t)
		expectGate(t, st, pre, "nodes", v1alpha1.TalosGatePass, from+" and "+to)
		expectGate(t, st, restore, "nodes", v1alpha1.TalosGatePass, "")
	})
	t.Run("two images without a pass pair fail as before", func(t *testing.T) {
		f := newFixture()
		setNodeImage(f, "cp-1", to)
		st := f.run(t)
		expectGate(t, st, pre, "nodes", v1alpha1.TalosGateFail, "nodes disagree on versions")
		expectGate(t, st, restore, "nodes", v1alpha1.TalosGateFail, "nodes disagree on versions")
	})
	t.Run("a standalone check uses the configured pass pair", func(t *testing.T) {
		f := newFixture()
		f.cfg.OSImages = []string{from, to}
		setNodeImage(f, "cp-1", to)
		st := f.run(t)
		expectGate(t, st, pre, "nodes", v1alpha1.TalosGatePass, from+" and "+to)
		expectGate(t, st, restore, "nodes", v1alpha1.TalosGatePass, from+" and "+to)
		setNodeImage(f, "cp-1", other)
		expectGate(t, f.run(t), pre, "nodes", v1alpha1.TalosGateFail, "cp-1 runs OS image")
	})
	t.Run("explicit target images override the configured pair", func(t *testing.T) {
		f := newFixture()
		f.cfg.OSImages = []string{from, other}
		f.target.OSImages = []string{from, to}
		setNodeImage(f, "cp-1", to)
		expectGate(t, f.run(t), pre, "nodes", v1alpha1.TalosGatePass, from+" and "+to)
		setNodeImage(f, "cp-1", other)
		expectGate(t, f.run(t), pre, "nodes", v1alpha1.TalosGateFail, "cp-1 runs OS image")
	})
	t.Run("a third image fails", func(t *testing.T) {
		f := newFixture()
		setNodeImage(f, "cp-1", to)
		setNodeImage(f, "cp-3", other)
		f.target.OSImages = []string{from, to}
		expectGate(t, f.run(t), pre, "nodes", v1alpha1.TalosGateFail, `cp-3 runs OS image "Talos (v1.10.9)"`)
	})
	t.Run("an OS image outside the pair fails even without three images", func(t *testing.T) {
		f := newFixture()
		setNodeImage(f, "cp-1", other)
		f.target.OSImages = []string{from, to}
		expectGate(t, f.run(t), pre, "nodes", v1alpha1.TalosGateFail, "cp-1 runs OS image")
		eachObj(f, func(n *corev1.Node) { n.Status.NodeInfo.OSImage = other })
		expectGate(t, f.run(t), restore, "nodes", v1alpha1.TalosGateFail, "runs OS image")
	})
	t.Run("one allowed image requires every node to run it", func(t *testing.T) {
		f := newFixture()
		f.target.OSImages = []string{from}
		expectGate(t, f.run(t), pre, "nodes", v1alpha1.TalosGatePass, from)
		setNodeImage(f, "cp-1", to)
		expectGate(t, f.run(t), pre, "nodes", v1alpha1.TalosGateFail, "cp-1 runs OS image")
	})
	t.Run("mixed kubelets fail even with a pass pair", func(t *testing.T) {
		f := newFixture()
		setNodeImage(f, "cp-1", to)
		eachObj(f, func(n *corev1.Node) {
			if n.Name == "cp-3" {
				n.Status.NodeInfo.KubeletVersion = "v1.34.0"
			}
		})
		f.target.OSImages = []string{from, to}
		expectGate(t, f.run(t), pre, "nodes", v1alpha1.TalosGateFail, "nodes disagree on versions")
	})
	for name, value := range map[string]string{"with UID": "tu-uid", "with empty value": ""} {
		t.Run("a maintenance-cordon marker "+name+" fails", func(t *testing.T) {
			f := newFixture()
			eachObj(f, func(n *corev1.Node) {
				if n.Name == "cp-3" {
					n.Annotations = map[string]string{MaintenanceCordonAnnotation: value}
				}
			})
			st := f.run(t)
			expectGate(t, st, pre, "nodes", v1alpha1.TalosGateFail, "cp-3 carries the jita.axolotl.cloud/maintenance-cordon marker")
			expectGate(t, st, restore, "nodes", v1alpha1.TalosGateFail, "maintenance-cordon")
		})
	}
	t.Run("an invalid pass pair is Unknown", func(t *testing.T) {
		for _, imgs := range [][]string{{from, to, other}, {from, from}, {""}, {" "}, {from + " ", to}} {
			f := newFixture()
			f.target.OSImages = imgs
			expectGate(t, f.run(t), pre, "nodes", v1alpha1.TalosGateUnknown, "one or two distinct")
		}
	})
	t.Run("OwnCordonMarker tolerates only the target node's own cordon", func(t *testing.T) {
		f := newFixture()
		f.target.OwnCordonMarker = "tu-uid"
		eachObj(f, func(n *corev1.Node) {
			if n.Name == "cp-2" {
				n.Spec.Unschedulable = true
				n.Annotations = map[string]string{MaintenanceCordonAnnotation: "tu-uid"}
			}
		})
		expectGate(t, f.run(t), pre, "nodes", v1alpha1.TalosGatePass, "3 nodes Ready")

		// Wrong marker on target still fails.
		fWrong := newFixture()
		fWrong.target.OwnCordonMarker = "tu-uid"
		eachObj(fWrong, func(n *corev1.Node) {
			if n.Name == "cp-2" {
				n.Spec.Unschedulable = true
				n.Annotations = map[string]string{MaintenanceCordonAnnotation: "other-uid"}
			}
		})
		expectGate(t, fWrong.run(t), pre, "nodes", v1alpha1.TalosGateFail, "cp-2 cordoned")

		// Target cordoned without marker still fails.
		fNoMarker := newFixture()
		fNoMarker.target.OwnCordonMarker = "tu-uid"
		eachObj(fNoMarker, func(n *corev1.Node) {
			if n.Name == "cp-2" {
				n.Spec.Unschedulable = true
			}
		})
		expectGate(t, fNoMarker.run(t), pre, "nodes", v1alpha1.TalosGateFail, "cp-2 cordoned")

		// Target marked but schedulable still fails.
		fSched := newFixture()
		fSched.target.OwnCordonMarker = "tu-uid"
		eachObj(fSched, func(n *corev1.Node) {
			if n.Name == "cp-2" {
				n.Annotations = map[string]string{MaintenanceCordonAnnotation: "tu-uid"}
			}
		})
		expectGate(t, fSched.run(t), pre, "nodes", v1alpha1.TalosGateFail, "maintenance-cordon")

		// Another node cordoned still fails.
		fOther := newFixture()
		fOther.target.OwnCordonMarker = "tu-uid"
		eachObj(fOther, func(n *corev1.Node) {
			if n.Name == "cp-2" {
				n.Spec.Unschedulable = true
				n.Annotations = map[string]string{MaintenanceCordonAnnotation: "tu-uid"}
			}
			if n.Name == "cp-3" {
				n.Spec.Unschedulable = true
			}
		})
		expectGate(t, fOther.run(t), pre, "nodes", v1alpha1.TalosGateFail, "cp-3 cordoned")
	})
}

func TestTargetVMIsRefuseUnsettledVMIs(t *testing.T) {
	vmi := func(status map[string]any) *unstructured.Unstructured {
		st := map[string]any{"phase": "Running", "nodeName": "cp-2", "conditions": []any{cond("LiveMigratable", "True")}}
		for k, v := range status {
			st[k] = v
		}
		return uobj(gvkVMI, "vms", "vm", map[string]any{"spec": map[string]any{"evictionStrategy": "LiveMigrate"}, "status": st})
	}
	t.Run("a Running, migratable VMI passes", func(t *testing.T) {
		f := newFixture()
		f.objs = append(f.objs, vmi(nil))
		expectGate(t, f.run(t), pre, "target-vmis", v1alpha1.TalosGatePass, "1 VMIs on cp-2")
	})
	t.Run("a stuck evacuation fails", func(t *testing.T) {
		f := newFixture()
		f.objs = append(f.objs, vmi(map[string]any{"evacuationNodeName": "cp-2"}))
		expectGate(t, f.run(t), pre, "target-vmis", v1alpha1.TalosGateFail, "vms/vm has a pending evacuation from cp-2")
	})
	t.Run("a non-Running phase fails", func(t *testing.T) {
		f := newFixture()
		f.objs = append(f.objs, vmi(map[string]any{"phase": "Scheduling"}))
		expectGate(t, f.run(t), pre, "target-vmis", v1alpha1.TalosGateFail, `vms/vm phase "Scheduling"`)
	})
	t.Run("a terminating VMI fails", func(t *testing.T) {
		f := newFixture()
		v := vmi(nil)
		now := metav1.NewTime(testNow)
		v.SetDeletionTimestamp(&now)
		v.SetFinalizers([]string{"kubevirt.io/virtualMachineControllerFinalize"})
		f.objs = append(f.objs, v)
		expectGate(t, f.run(t), pre, "target-vmis", v1alpha1.TalosGateFail, "vms/vm is terminating")
	})
}
