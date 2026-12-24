package maintenance

import (
	"context"
	"slices"
	"sort"
	"strings"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	discoveryv1 "k8s.io/api/discovery/v1"
	policyv1 "k8s.io/api/policy/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/types"

	"github.com/axolotlcloud/jita/api/v1alpha1"
)

// etcdCluster answers Etcd for a healthy cluster with the given member
// name -> endpoint roster, reporting only the queried endpoints, and records
// every query.
func etcdCluster(members map[string]string, queries *[][]string) func(context.Context, []string) (EtcdObservation, error) {
	names := make([]string, 0, len(members))
	for n := range members {
		names = append(names, n)
	}
	sort.Strings(names)
	idByEndpoint := map[string]uint64{}
	var roster []EtcdMember
	for i, n := range names {
		id := uint64(i + 1)
		roster = append(roster, EtcdMember{ID: id, Hostname: n})
		idByEndpoint[members[n]] = id
	}
	return func(_ context.Context, endpoints []string) (EtcdObservation, error) {
		*queries = append(*queries, slices.Clone(endpoints))
		obs := EtcdObservation{Roster: roster, LeaderID: 1}
		for _, ep := range endpoints {
			obs.Endpoints = append(obs.Endpoints, EtcdEndpointObservation{
				Endpoint: ep, MemberListOK: true, StatusOK: true, MemberID: idByEndpoint[ep], LeaderID: 1,
			})
		}
		return obs, nil
	}
}

func survivorQuery(queries [][]string) []string {
	for _, q := range queries {
		if len(q) < 3 {
			return q
		}
	}
	return nil
}

// The target is excluded from the etcd survivors by Node identity, not by
// its logical grant-endpoint name.
func TestEtcdTargetExcludedByNodeIdentity(t *testing.T) {
	t.Run("alias of the target member", func(t *testing.T) {
		f := newFixture()
		var queries [][]string
		f.talos.onEtcd = etcdCluster(f.target.EtcdEndpoints, &queries)
		f.target.Name = "worker-alias" // grant endpoint name differs from etcd member cp-2
		st := f.run(t)
		expectGate(t, st, window, "etcd-survivors", v1alpha1.TalosGatePass, "[cp-1 cp-3]")
		if got := survivorQuery(queries); !slices.Equal(got, []string{"10.0.0.1:50000", "10.0.0.3:50000"}) {
			t.Fatalf("survivor RPCs went to %v", got)
		}
	})
	t.Run("two-voter alias loses quorum", func(t *testing.T) {
		f := newFixture()
		var queries [][]string
		f.target.EtcdEndpoints = map[string]string{"cp-1": "10.0.0.1:50000", "cp-2": "10.0.0.2:50000"}
		f.talos.onEtcd = etcdCluster(f.target.EtcdEndpoints, &queries)
		f.target.Name = "worker-alias"
		st := f.run(t)
		expectGate(t, st, pre, "etcd-members", v1alpha1.TalosGateFail, "would leave 1/2")
		expectGate(t, st, window, "etcd-survivors", v1alpha1.TalosGateFail, "quorum would be lost")
		if p := predicate(t, st, window); p.ObservedSubsetPassed {
			t.Fatal("window observed subset passed although the target is half of the voters")
		}
	})
	t.Run("endpoint on a second interface of the target Node", func(t *testing.T) {
		f := newFixture()
		var queries [][]string
		f.talos.onEtcd = etcdCluster(f.target.EtcdEndpoints, &queries)
		eachObj(f, func(n *corev1.Node) {
			if n.Name == "cp-2" {
				n.Status.Addresses = append(n.Status.Addresses, corev1.NodeAddress{Type: corev1.NodeInternalIP, Address: "10.0.0.22"})
			}
		})
		f.target.Name, f.target.Endpoint, f.target.IP = "cp-2-storage", "10.0.0.22:50000", "10.0.0.22"
		st := f.run(t)
		expectGate(t, st, window, "etcd-survivors", v1alpha1.TalosGatePass, "[cp-1 cp-3]")
		expectGate(t, st, safe, "target-apiserver-pod-ready", v1alpha1.TalosGatePass, "")
	})
	t.Run("two members on one Node is Unknown", func(t *testing.T) {
		f := newFixture()
		eachObj(f, func(n *corev1.Node) {
			if n.Name == "cp-1" {
				n.Status.Addresses = append(n.Status.Addresses, corev1.NodeAddress{Type: corev1.NodeInternalIP, Address: "10.0.0.11"})
			}
		})
		f.target.EtcdEndpoints["cp-1b"] = "10.0.0.11:50000"
		expectGate(t, f.run(t), window, "etcd-survivors", v1alpha1.TalosGateUnknown, "both resolve to node cp-1")
	})
	t.Run("verified worker needs no target readyz", func(t *testing.T) {
		f := newFixture()
		f.objs = append(f.objs, node("cp-4", "10.0.0.4"))
		f.target.Name, f.target.Endpoint, f.target.IP = "cp-4", "10.0.0.4:50000", "10.0.0.4"
		st := f.run(t)
		g := gateOf(t, st, safe, "target-apiserver-readyz")
		if g.Result != v1alpha1.TalosGatePass || g.Manual || !strings.Contains(g.Message, "not applicable") {
			t.Fatalf("target-apiserver-readyz on a worker = %+v", g)
		}
	})
}

func dropPool(f *fixture, poolID string, metrics ...string) {
	for _, m := range metrics {
		var kept []Sample
		for _, s := range f.prom.samples[cq(m)] {
			if s.Labels["pool_id"] != poolID {
				kept = append(kept, s)
			}
		}
		f.prom.samples[cq(m)] = kept
	}
}

// Ceph facts must cover every expected pool from the one exporter, and the
// health-detail vector must match the complete CephCluster list.
func TestCephCoverageIsRequired(t *testing.T) {
	t.Run("pool missing from every PG vector", func(t *testing.T) {
		f := newFixture()
		dropPool(f, "2", "ceph_pg_total", "ceph_pg_active", "ceph_pg_clean")
		st := f.run(t)
		expectGate(t, st, pre, "ceph-pgs-clean", v1alpha1.TalosGateUnknown, "has no series for pool pool2")
		expectGate(t, st, window, "ceph-pgs-active", v1alpha1.TalosGateUnknown, "has no series for pool pool2")
	})
	t.Run("expected pool missing everywhere", func(t *testing.T) {
		f := newFixture()
		dropPool(f, "2", "ceph_pg_total", "ceph_pg_active", "ceph_pg_clean", "ceph_pool_metadata")
		expectGate(t, f.run(t), pre, "ceph-pgs-clean", v1alpha1.TalosGateUnknown, "missing [pool2]")
	})
	t.Run("unexpected pool", func(t *testing.T) {
		f := newFixture()
		f.cfg.Ceph.Pools = []string{"replicapool"}
		expectGate(t, f.run(t), pre, "ceph-pgs-clean", v1alpha1.TalosGateUnknown, "unexpected [pool2]")
	})
	t.Run("partial warning vector", func(t *testing.T) {
		f := newFixture()
		f.prom.samples[cq("ceph_health_status")] = []Sample{{Labels: cephSrcLabels(), Value: 1}}
		f.prom.samples[cq("ceph_health_detail")] = []Sample{{Labels: cephSrcLabels("name", "OSD_FLAGS"), Value: 1}}
		// The complete list also has a global flag the vector omits.
		setCephClusterHealth(f, "HEALTH_WARN", "OSD_FLAGS", "OSDMAP_FLAGS")
		st := f.run(t)
		expectGate(t, st, window, "ceph-health-checks", v1alpha1.TalosGateUnknown, "disagree with CephCluster status.ceph.details")
		expectGate(t, st, window, "ceph-noout-scope", v1alpha1.TalosGateUnknown, "disagree")
	})
	t.Run("second exporter filling a daemon gap", func(t *testing.T) {
		f := newFixture()
		var kept []Sample
		for _, s := range f.prom.samples[cq("ceph_osd_up")] {
			if s.Labels["ceph_daemon"] == "osd.5" {
				s.Labels["instance"] = "10.244.0.10:9283"
			}
			kept = append(kept, s)
		}
		f.prom.samples[cq("ceph_osd_up")] = kept
		expectGate(t, f.run(t), pre, "ceph-osds", v1alpha1.TalosGateUnknown, "not the ceph_health_status exporter")
	})
	t.Run("configured non-block pool missing from telemetry", func(t *testing.T) {
		f := newFixture()
		var kept []Sample
		for _, s := range f.prom.samples[cq("ceph_pool_metadata")] {
			if s.Labels["name"] != "pool2" {
				kept = append(kept, s)
			}
		}
		f.prom.samples[cq("ceph_pool_metadata")] = kept
		st := f.run(t)
		expectGate(t, st, pre, "ceph-pools", v1alpha1.TalosGateUnknown, "missing [pool2]")
		expectGate(t, st, pre, "ceph-pgs-clean", v1alpha1.TalosGateUnknown, "missing [pool2]")
	})
	t.Run("wholesale source replacement", func(t *testing.T) {
		f := newFixture()
		for q, samples := range f.prom.samples {
			if !strings.Contains(q, "ceph_") {
				continue
			}
			for i := range samples {
				samples[i].Labels["instance"] = "10.244.0.10:9283"
			}
			f.prom.samples[q] = samples
		}
		st := f.run(t)
		expectGate(t, st, pre, "ceph-health", v1alpha1.TalosGateUnknown, "ceph.metricSelector")
		expectGate(t, st, pre, "ceph-capacity", v1alpha1.TalosGateUnknown, "ceph.metricSelector")
	})
	t.Run("foreign-only capacity pair", func(t *testing.T) {
		f := newFixture()
		for _, metric := range []string{"ceph_cluster_total_used_bytes", "ceph_cluster_total_bytes"} {
			for i := range f.prom.samples[cq(metric)] {
				f.prom.samples[cq(metric)][i].Labels["instance"] = "10.244.0.10:9283"
			}
		}
		expectGate(t, f.run(t), pre, "ceph-capacity", v1alpha1.TalosGateUnknown, "not the ceph_health_status exporter")
	})
	t.Run("inactive-only detail vector contradicting the CephCluster", func(t *testing.T) {
		f := newFixture()
		// The scrape says HEALTH_OK with only an inactive detail row, while the
		// named CephCluster CR reports active warning checks.
		setCephClusterHealth(f, "HEALTH_WARN", "OSD_FLAGS")
		st := f.run(t)
		expectGate(t, st, pre, "ceph-flags", v1alpha1.TalosGateUnknown, "CephCluster reports HEALTH_WARN")
		expectGate(t, st, window, "ceph-health-checks", v1alpha1.TalosGateUnknown, "CephCluster reports HEALTH_WARN")
	})
}

// Omitted config blocks are manual, so passed always means full coverage.
func TestOmittedBlocksAreManual(t *testing.T) {
	f := newFixture()
	f.cfg.Mesh = nil
	f.cfg.BGP = nil
	st := f.run(t)
	restored := predicate(t, st, restore)
	if restored.Passed || !slices.Contains(restored.ManualVerification, "mesh-unconfigured") ||
		!slices.Contains(restored.ManualVerification, "bgp-unconfigured") {
		t.Fatalf("restored = passed %v, manual %v", restored.Passed, restored.ManualVerification)
	}
	for _, p := range st.Predicates {
		if p.Passed || len(p.ManualVerification) == 0 {
			t.Fatalf("%s passed=%v manual=%v: every predicate needs a person", p.Name, p.Passed, p.ManualVerification)
		}
	}
}

// A backup close to its age limit ends the result's validity.
func TestBackupAgeBoundsValidity(t *testing.T) {
	f := newFixture()
	last := testNow.Add(-26*time.Hour + 30*time.Second)
	eachObj(f, func(u *unstructured.Unstructured) {
		if u.GroupVersionKind() == gvkCNPGCluster {
			_ = unstructured.SetNestedField(u.Object, last.Format(time.RFC3339), "status", "lastSuccessfulBackup")
		}
	})
	st := f.run(t)
	expectGate(t, st, pre, "cnpg-backups", v1alpha1.TalosGatePass, "")
	if want := testNow.Add(30 * time.Second); st.ValidUntil == nil || !st.ValidUntil.Time.Equal(want) {
		t.Fatalf("validUntil = %v, want %v (when the backup ages out)", st.ValidUntil, want)
	}
}

// Endpoint slices count only when the live Service owns them, and Pod
// references stay in the Service's namespace.
func TestEndpointSlicesMustBelongToTheLiveService(t *testing.T) {
	t.Run("orphan slice after the Service was replaced", func(t *testing.T) {
		f := newFixture()
		eachObj(f, func(s *corev1.Service) {
			if s.Name == "postgres-rw" {
				s.UID = types.UID("replacement-service")
			}
		})
		expectGate(t, f.run(t), window, "cnpg-rw-endpoints", v1alpha1.TalosGateUnknown, "is not owned by Service db/postgres-rw")
	})
	t.Run("Service deleted", func(t *testing.T) {
		f := newFixture()
		objs := f.objs[:0]
		for _, o := range f.objs {
			if s, ok := o.(*corev1.Service); ok && s.Name == "cert-manager-webhook" {
				continue
			}
			objs = append(objs, o)
		}
		f.objs = objs
		expectGate(t, f.run(t), window, "webhooks", v1alpha1.TalosGateUnknown, "does not exist")
	})
	t.Run("cross-namespace Pod reference", func(t *testing.T) {
		f := newFixture()
		eachObj(f, func(es *discoveryv1.EndpointSlice) {
			if es.Namespace == "cert-manager" {
				es.Endpoints[0].TargetRef.Namespace = "db"
			}
		})
		expectGate(t, f.run(t), window, "webhooks", v1alpha1.TalosGateUnknown, "outside the Service namespace")
	})
}

// An OSD Pod counts every matching budget (including Rook's), skips only a
// sole budget Rook verifiably owns by the live CephCluster UID, and treats
// that as a handoff prerequisite rather than current evictability.
func TestOSDPodsHonourIndependentBudgets(t *testing.T) {
	osdBudget := func(name string, allowed int32, owned bool) *policyv1.PodDisruptionBudget {
		b := &policyv1.PodDisruptionBudget{
			ObjectMeta: metav1.ObjectMeta{Namespace: "rook-ceph", Name: name, Generation: 1},
			Spec:       policyv1.PodDisruptionBudgetSpec{Selector: &metav1.LabelSelector{MatchLabels: map[string]string{"app": "rook-ceph-osd"}}},
			Status:     policyv1.PodDisruptionBudgetStatus{ObservedGeneration: 1, DisruptionsAllowed: allowed},
		}
		if owned {
			controller := true
			b.OwnerReferences = []metav1.OwnerReference{{
				APIVersion: "ceph.rook.io/v1", Kind: "CephCluster", Name: "rook-ceph",
				UID: "cephcluster-uid", Controller: &controller,
			}}
		}
		return b
	}
	t.Run("sole verified Rook budget is a handoff prerequisite", func(t *testing.T) {
		f := newFixture()
		clearDefaultOSDPDBSelector(f)
		f.objs = append(f.objs, osdBudget("rook-ceph-osd-host-cp-1", 0, true))
		expectGate(t, f.run(t), pre, "target-pods", v1alpha1.TalosGatePass, "Rook OSD budget handoff")
	})
	t.Run("second zero budget blocks", func(t *testing.T) {
		f := newFixture()
		clearDefaultOSDPDBSelector(f)
		f.objs = append(f.objs, osdBudget("rook-ceph-osd-host-cp-1", 0, true), osdBudget("storage-guard", 0, false))
		expectGate(t, f.run(t), pre, "target-pods", v1alpha1.TalosGateFail, "overlapping PDBs")
	})
	t.Run("second budget with slack still overlaps", func(t *testing.T) {
		f := newFixture()
		clearDefaultOSDPDBSelector(f)
		f.objs = append(f.objs, osdBudget("rook-ceph-osd-host-cp-1", 0, true), osdBudget("storage-guard", 3, false))
		expectGate(t, f.run(t), pre, "target-pods", v1alpha1.TalosGateFail, "overlapping PDBs")
	})
	t.Run("stale CephCluster owner UID is not exempt", func(t *testing.T) {
		f := newFixture()
		clearDefaultOSDPDBSelector(f)
		b := osdBudget("rook-ceph-osd-host-cp-1", 0, true)
		b.OwnerReferences[0].UID = "previous-cephcluster-uid"
		f.objs = append(f.objs, b)
		expectGate(t, f.run(t), pre, "target-pods", v1alpha1.TalosGateFail, "blocked by PDB rook-ceph-osd-host-cp-1")
	})
	t.Run("lookalike name without Rook ownership still applies", func(t *testing.T) {
		f := newFixture()
		clearDefaultOSDPDBSelector(f)
		f.objs = append(f.objs, osdBudget("rook-ceph-osd-custom", 0, false))
		expectGate(t, f.run(t), pre, "target-pods", v1alpha1.TalosGateFail, "blocked by PDB rook-ceph-osd-custom")
	})
}

func clearDefaultOSDPDBSelector(f *fixture) {
	for _, o := range f.objs {
		if b, ok := o.(*policyv1.PodDisruptionBudget); ok && b.Namespace == "rook-ceph" && b.Name == "rook-ceph-osd" {
			b.Spec.Selector = nil
		}
	}
}

func defaultOSDPDB(f *fixture) *policyv1.PodDisruptionBudget {
	for _, o := range f.objs {
		if b, ok := o.(*policyv1.PodDisruptionBudget); ok && b.Namespace == "rook-ceph" && b.Name == "rook-ceph-osd" {
			return b
		}
	}
	panic("default OSD PDB not found")
}

// rook-pdbs trusts the default OSD budget only when it is controlled by the
// live CephCluster UID and its selector covers observed OSD Pods.
func TestRookPDBGateRequiresLiveOwnershipAndOSDSelector(t *testing.T) {
	t.Run("valid default owned by live CephCluster", func(t *testing.T) {
		f := newFixture()
		expectGate(t, f.run(t), pre, "rook-pdbs", v1alpha1.TalosGatePass, "controlled by live CephCluster rook-ceph")
		expectGate(t, f.run(t), restore, "rook-pdbs", v1alpha1.TalosGatePass, "covers all 1 observed OSD Pods")
	})
	t.Run("leftover budget from a replaced CephCluster", func(t *testing.T) {
		f := newFixture()
		b := defaultOSDPDB(f)
		b.OwnerReferences[0].UID = "previous-cephcluster-uid"
		expectGate(t, f.run(t), pre, "rook-pdbs", v1alpha1.TalosGateUnknown, "not controlled by live CephCluster")
	})
	t.Run("owner reference is not the controller", func(t *testing.T) {
		f := newFixture()
		b := defaultOSDPDB(f)
		b.OwnerReferences[0].Controller = nil
		expectGate(t, f.run(t), pre, "rook-pdbs", v1alpha1.TalosGateUnknown, "not controlled by live CephCluster")
	})
	t.Run("same-name budget selects unrelated Pods", func(t *testing.T) {
		f := newFixture()
		b := defaultOSDPDB(f)
		b.OwnerReferences = nil
		b.Spec.Selector = &metav1.LabelSelector{MatchLabels: map[string]string{"app": "unrelated"}}
		expectGate(t, f.run(t), pre, "rook-pdbs", v1alpha1.TalosGateUnknown, "not controlled by live CephCluster")
	})
	t.Run("owned budget with nonmatching selector", func(t *testing.T) {
		f := newFixture()
		b := defaultOSDPDB(f)
		b.Spec.Selector = &metav1.LabelSelector{MatchLabels: map[string]string{"app": "unrelated"}}
		expectGate(t, f.run(t), pre, "rook-pdbs", v1alpha1.TalosGateUnknown, "selector does not cover OSD Pods")
	})
	t.Run("nil selector cannot establish OSD coverage", func(t *testing.T) {
		f := newFixture()
		defaultOSDPDB(f).Spec.Selector = nil
		expectGate(t, f.run(t), pre, "rook-pdbs", v1alpha1.TalosGateUnknown, "has no selector")
	})
}
