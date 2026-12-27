package maintenance

import (
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	discoveryv1 "k8s.io/api/discovery/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/types"

	"github.com/axolotlcloud/jita/api/v1alpha1"
)

func eachObj[T any](f *fixture, fn func(T)) {
	for _, o := range f.objs {
		if v, ok := o.(T); ok {
			fn(v)
		}
	}
}

func setBGPStatus(f *fixture, node string, status map[string]any) {
	eachObj(f, func(u *unstructured.Unstructured) {
		if u.GetName() == node && u.GroupVersionKind() == gvkBGPNodeConfigs[0] {
			u.Object["status"] = status
		}
	})
}

// Missing proof can never make a runbook predicate green, and the observed
// subset is reported separately.
func TestManualFactsKeepPredicatesFromPassing(t *testing.T) {
	t.Run("required facts without a read-only source", func(t *testing.T) {
		st := newFixture().run(t)
		for _, p := range st.Predicates {
			if p.Passed || !p.ObservedSubsetPassed || len(p.ManualVerification) == 0 {
				t.Fatalf("%s: passed=%v observedSubset=%v manual=%v", p.Name, p.Passed, p.ObservedSubsetPassed, p.ManualVerification)
			}
		}
	})
	t.Run("observed failure clears the observed subset", func(t *testing.T) {
		f := newFixture()
		f.logs.err = errContext("kubelet unreachable")
		p := predicate(t, f.run(t), safe)
		if p.Passed || p.ObservedSubsetPassed {
			t.Fatalf("passed=%v observedSubset=%v", p.Passed, p.ObservedSubsetPassed)
		}
	})
	t.Run("active OSD_FLAGS needs manual noout scoping", func(t *testing.T) {
		f := newFixture()
		f.prom.samples[cq("ceph_health_status")] = []Sample{{Labels: cephSrcLabels(), Value: 1}}
		f.prom.samples[cq("ceph_health_detail")] = []Sample{{Labels: cephSrcLabels("name", "OSD_FLAGS"), Value: 1}}
		setCephClusterHealth(f, "HEALTH_WARN", "OSD_FLAGS")
		st := f.run(t)
		g := gateOf(t, st, window, "ceph-noout-scope")
		if g.Result != v1alpha1.TalosGateUnknown || !g.Manual || !g.Blocking {
			t.Fatalf("ceph-noout-scope = %+v", g)
		}
		if p := predicate(t, st, window); p.Passed {
			t.Fatal("window passed with unscoped OSD_FLAGS")
		}
	})
	t.Run("provider on the target fails placement", func(t *testing.T) {
		f := newFixture()
		pod := findPod(f, "jita-system", "jita-talos-provider-0")
		pod.Spec.NodeName = "cp-2"
		pod.Status.HostIP = "10.0.0.2"
		expectGate(t, f.run(t), pre, "provider-placement", v1alpha1.TalosGateFail, "runs on the target node cp-2")
	})
	t.Run("unknown provider identity is manual", func(t *testing.T) {
		f := newFixture()
		f.provider = nil
		st := f.run(t)
		g := gateOf(t, st, pre, "provider-placement")
		if g.Result != v1alpha1.TalosGateUnknown || !g.Manual {
			t.Fatalf("provider-placement = %+v", g)
		}
	})
	t.Run("replaced provider Pod is Unknown", func(t *testing.T) {
		f := newFixture()
		f.provider.UID = "old-uid"
		expectGate(t, f.run(t), pre, "provider-placement", v1alpha1.TalosGateUnknown, "want old-uid")
	})
}

type errContext string

func (e errContext) Error() string { return string(e) }

func cnpgRWSlice(f *fixture) *discoveryv1.EndpointSlice {
	var out *discoveryv1.EndpointSlice
	eachObj(f, func(es *discoveryv1.EndpointSlice) {
		if es.Namespace == "db" {
			out = es
		}
	})
	return out
}

func webhookSlice(f *fixture) *discoveryv1.EndpointSlice {
	var out *discoveryv1.EndpointSlice
	eachObj(f, func(es *discoveryv1.EndpointSlice) {
		if es.Namespace == "cert-manager" {
			out = es
		}
	})
	return out
}

// Endpoint evidence counts only unique backends bound to a live Ready Node,
// the exact Pod UID, and the Pod's own address.
func TestEndpointEvidenceRequiresVerifiedBackends(t *testing.T) {
	t.Run("nodeName only, no Pod target", func(t *testing.T) {
		f := newFixture()
		gone := "removed-node"
		es := webhookSlice(f)
		es.Endpoints[0].TargetRef = nil
		es.Endpoints[0].NodeName = &gone
		st := f.run(t)
		expectGate(t, st, window, "webhooks", v1alpha1.TalosGateUnknown, "no Pod targetRef")
		expectGate(t, st, pre, "webhooks", v1alpha1.TalosGateUnknown, "no Pod targetRef")
	})
	t.Run("targetRef without UID", func(t *testing.T) {
		f := newFixture()
		cnpgRWSlice(f).Endpoints[0].TargetRef.UID = ""
		expectGate(t, f.run(t), window, "cnpg-rw-endpoints", v1alpha1.TalosGateUnknown, "has no UID")
	})
	t.Run("same-name Pod replacement", func(t *testing.T) {
		f := newFixture()
		findPod(f, "db", "postgres-1").UID = types.UID("replacement")
		expectGate(t, f.run(t), window, "cnpg-rw-endpoints", v1alpha1.TalosGateUnknown, "was replaced")
	})
	t.Run("stale endpoint address", func(t *testing.T) {
		f := newFixture()
		cnpgRWSlice(f).Endpoints[0].Addresses = []string{"10.9.9.9"}
		expectGate(t, f.run(t), window, "cnpg-rw-endpoints", v1alpha1.TalosGateUnknown, "10.9.9.9 is not an IP of Pod")
	})
	t.Run("backend on an absent Node", func(t *testing.T) {
		f := newFixture()
		pod := findPod(f, "cert-manager", "cert-manager-webhook-1")
		pod.Spec.NodeName = "removed-node"
		pod.Status.HostIP = ""
		gone := "removed-node"
		webhookSlice(f).Endpoints[0].NodeName = &gone
		expectGate(t, f.run(t), window, "webhooks", v1alpha1.TalosGateUnknown, "node removed-node does not exist")
	})
	t.Run("backend on a NotReady Node", func(t *testing.T) {
		f := newFixture()
		eachObj(f, func(n *corev1.Node) {
			if n.Name == "cp-1" {
				n.Status.Conditions[0].Status = corev1.ConditionFalse
			}
		})
		expectGate(t, f.run(t), window, "cnpg-rw-endpoints", v1alpha1.TalosGateUnknown, "node cp-1 is not Ready")
	})
	t.Run("one Pod listed twice counts once", func(t *testing.T) {
		f := newFixture()
		es := webhookSlice(f)
		es.Endpoints = append(es.Endpoints, es.Endpoints[0])
		s := newSnapshot(t.Context(), f.cfg, f.sources(t), f.target)
		sum, err := s.AnalyzeEndpoints(ObjectRef{Namespace: "cert-manager", Name: "cert-manager-webhook"})
		if err != nil || sum.VerifiedOffTarget != 1 {
			t.Fatalf("summary = %+v, %v", sum, err)
		}
	})
}

// A DaemonSet's survivors count once per live Ready node, so duplicate Pods
// on one survivor cannot satisfy its window minimum.
func TestWorkloadWindowCountsUniqueVerifiedSurvivors(t *testing.T) {
	addDaemonSetWorkload := func(f *fixture) {
		f.cfg.Workloads = append(f.cfg.Workloads, Workload{Namespace: "kube-system", Kind: WorkloadDaemonSet, Name: "cilium"})
	}
	t.Run("duplicate DaemonSet Pods on one survivor", func(t *testing.T) {
		f := newFixture()
		addDaemonSetWorkload(f)
		eachObj(f, func(p *corev1.Pod) {
			if p.Name == "cilium-cp-3" {
				p.Spec.NodeName = "cp-1"
				p.Status.HostIP = "10.0.0.1"
			}
		})
		expectGate(t, f.run(t), window, "workloads-window", v1alpha1.TalosGateFail, "kube-system/cilium 1 verified off-target Ready, need 2")
	})
	t.Run("replica on an absent node is unprovable", func(t *testing.T) {
		f := newFixture()
		eachObj(f, func(p *corev1.Pod) {
			if p.Name == "coredns-1" {
				p.Spec.NodeName = "removed-node"
				p.Status.HostIP = ""
			}
		})
		expectGate(t, f.run(t), window, "workloads-window", v1alpha1.TalosGateUnknown, "unprovable")
	})
}

// Freshness is judged against the common query time, the design's maximum
// ages are enforced, and a result is valid only until its oldest input ages
// out.
func TestValidityDeadline(t *testing.T) {
	t.Run("oldest input sets validUntil", func(t *testing.T) {
		f := newFixture()
		st := f.run(t)
		// The CephCluster status was checked one minute before evaluation
		// (2m limit), Prometheus samples are 10s old (60s limit), and the Ceph
		// actuator observation is 5s old with a 30s limit, which is earliest.
		want := testNow.Add(-5 * time.Second).Add(30 * time.Second)
		if st.ValidUntil == nil || !st.ValidUntil.Time.Equal(want) {
			t.Fatalf("validUntil = %v, want %v", st.ValidUntil, want)
		}
	})
	t.Run("slow evaluation with an early sample just inside the limit expires", func(t *testing.T) {
		f := newFixture()
		f.prom.defaultAge = 59 * time.Second
		calls := 0
		f.now = func() time.Time {
			calls++
			if calls == 1 {
				return testNow // common query time
			}
			return testNow.Add(3 * time.Minute) // evaluation took three minutes
		}
		st := f.run(t)
		if !st.Expired {
			t.Fatalf("result with a 59s-old sample published after 3m must be expired; validUntil %v", st.ValidUntil)
		}
		for _, p := range st.Predicates {
			if p.Passed || p.ObservedSubsetPassed {
				t.Fatalf("%s still reports passing after expiry", p.Name)
			}
		}
	})
	t.Run("design limits cannot be relaxed", func(t *testing.T) {
		c := testConfig()
		c.MaxSampleAge = &metav1.Duration{Duration: 61 * time.Second}
		if err := c.Validate(); err == nil {
			t.Fatal("maxSampleAge above 60s accepted")
		}
		c = testConfig()
		c.Ceph.StatusMaxAge = &metav1.Duration{Duration: 3 * time.Minute}
		if err := c.Validate(); err == nil {
			t.Fatal("ceph.statusMaxAge above 2m accepted")
		}
	})
}

// BGP binds expected peer and family identities and requires complete,
// unique status.
func TestBGPPeerIdentities(t *testing.T) {
	for name, tc := range map[string]struct {
		status map[string]any
		result v1alpha1.TalosMaintenanceGateResult
		msg    string
	}{
		"absent peer": {bgpStatus(), v1alpha1.TalosGateFail, "cp-3 is missing peer axolotl/router"},
		"duplicate peer": {
			bgpStatus(bgpPeer("established", bgpRoutes("ipv4", "unicast", 5)), bgpPeer("established", bgpRoutes("ipv4", "unicast", 0))),
			v1alpha1.TalosGateFail, "reported more than once",
		},
		"unexpected peer providing the total": {
			bgpStatus(map[string]any{"name": "other", "peerAddress": "10.0.10.2", "peerASN": int64(64512),
				"peeringState": "established", "routeCount": []any{bgpRoutes("ipv4", "unicast", 5)}}),
			v1alpha1.TalosGateFail, "other is not an expected peer",
		},
		"duplicate family": {
			bgpStatus(bgpPeer("established", bgpRoutes("ipv4", "unicast", 3), bgpRoutes("ipv4", "unicast", 2))),
			v1alpha1.TalosGateFail, "more than once",
		},
		"missing advertised count despite the right aggregate elsewhere": {
			bgpStatus(bgpPeer("established", map[string]any{"afi": "ipv4", "safi": "unicast"})),
			v1alpha1.TalosGateUnknown, "has no advertised count",
		},
		"missing family": {bgpStatus(bgpPeer("established")), v1alpha1.TalosGateUnknown, "does not report family ipv4/unicast"},
		"wrong peer address": {
			bgpStatus(map[string]any{"name": "router", "peerAddress": "10.0.10.9", "peerASN": int64(64512),
				"peeringState": "established", "routeCount": []any{bgpRoutes("ipv4", "unicast", 5)}}),
			v1alpha1.TalosGateFail, `address "10.0.10.9"`,
		},
		"legacy families field is not read": {
			bgpStatus(map[string]any{"name": "router", "peerAddress": "10.0.10.1", "peerASN": int64(64512),
				"peeringState": "established", "families": []any{map[string]any{"advertised": int64(5)}}}),
			v1alpha1.TalosGateUnknown, "does not report family",
		},
	} {
		t.Run(name, func(t *testing.T) {
			f := newFixture()
			setBGPStatus(f, "cp-3", tc.status)
			expectGate(t, f.run(t), pre, "bgp", tc.result, tc.msg)
		})
	}
}
