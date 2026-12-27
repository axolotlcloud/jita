package maintenance

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/axolotlcloud/jita/api/v1alpha1"
	"github.com/axolotlcloud/jita/pkg/cephstatus"
)

// TestGateCephPoolsWithActuatorOKToStop exercises the PreDisruption ceph-pools
// gate end-to-end against recorded Ceph v19.2.3 ok-to-stop responses, live osd
// dump invariants (including internal pools without Rook CRs), target-node
// specificity, fail-closed error paths, expiry capping, and error redaction.
func TestGateCephPoolsWithActuatorOKToStop(t *testing.T) {
	t.Run("passes without failure_domain labels on ceph_pool_metadata when ok-to-stop passes", func(t *testing.T) {
		f := newFixture()
		// Stock Ceph v19.2.3 ceph_pool_metadata has no size, min_size, or failure_domain labels.
		f.prom.samples[cq("ceph_pool_metadata")] = []Sample{
			{Labels: cephSrcLabels("pool_id", "1", "name", "replicapool", "type", "replicated", "description", "replica:3", "compression_mode", "none"), Value: 1},
			{Labels: cephSrcLabels("pool_id", "2", "name", "pool2", "type", "replicated", "description", "replica:3", "compression_mode", "none"), Value: 1},
		}
		st := f.run(t)
		expectGate(t, st, pre, "ceph-pools", v1alpha1.TalosGatePass, "osd ok-to-stop passed for host cp-2")
		if f.cephStatus.fetches != 1 {
			t.Errorf("expected 1 memoized actuator fetch per snapshot, got %d", f.cephStatus.fetches)
		}
	})

	t.Run("evaluates against the specific target node at PreDisruption time", func(t *testing.T) {
		// cp-2 fails ok-to-stop, while cp-1 passes.
		f := newFixture()
		f.cephStatus.st.OKToStop.Hosts[1] = cephstatus.HostOKToStop{
			Host:        "cp-2",
			OSDs:        []int64{2, 3},
			OKToStop:    false,
			NumOKPGs:    125,
			NumNotOKPGs: 4,
			AffectedPGs: []string{"1.3f", "2.12", "2.18", "2.5a"},
		}
		expectGate(t, f.run(t), pre, "ceph-pools", v1alpha1.TalosGateFail, "1.3f, 2.12, 2.18, 2.5a")

		// Targeting cp-1 on the exact same cluster state passes ceph-pools
		// (moving provider Pod off cp-1 is irrelevant to ceph-pools).
		f.target.Name = "cp-1"
		f.target.Endpoint = "10.0.0.1:50000"
		f.target.IP = "10.0.0.1"
		expectGate(t, f.run(t), pre, "ceph-pools", v1alpha1.TalosGatePass, "osd ok-to-stop passed for host cp-1")
	})

	t.Run("internal pools without Rook CRs (.mgr, default.rgw.log) are checked for live size and min_size", func(t *testing.T) {
		f := newFixture()
		f.cfg.Ceph.Pools = []string{".mgr", "default.rgw.log", "pool2", "replicapool"}
		f.prom.samples[cq("ceph_pool_metadata")] = []Sample{
			{Labels: cephSrcLabels("pool_id", "1", "name", "replicapool", "type", "replicated"), Value: 1},
			{Labels: cephSrcLabels("pool_id", "2", "name", "pool2", "type", "replicated"), Value: 1},
			{Labels: cephSrcLabels("pool_id", "3", "name", ".mgr", "type", "replicated"), Value: 1},
			{Labels: cephSrcLabels("pool_id", "4", "name", "default.rgw.log", "type", "replicated"), Value: 1},
		}
		f.cephStatus.st.OSDMap.Pools = append(f.cephStatus.st.OSDMap.Pools,
			cephstatus.Pool{ID: 3, Name: ".mgr", PGNum: 1, Size: 3, MinSize: 2},
			cephstatus.Pool{ID: 4, Name: "default.rgw.log", PGNum: 2, Size: 3, MinSize: 1}, // drifted min_size!
		)
		expectGate(t, f.run(t), pre, "ceph-pools", v1alpha1.TalosGateFail, "live pool default.rgw.log min_size=1 invalid for size=3")
	})

	t.Run("fails closed on actuator error or timeout", func(t *testing.T) {
		f := newFixture()
		f.cephStatus.err = errors.New("dial tcp 10.244.0.99:8443: i/o timeout: secret-token-xyz")
		g := gateOf(t, f.run(t), pre, "ceph-pools")
		if g.Result != v1alpha1.TalosGateUnknown {
			t.Fatalf("got %s (%s), want Unknown", g.Result, g.Message)
		}
		if strings.Contains(g.Message, "secret-token-xyz") {
			t.Fatalf("gate message leaked untrusted source error: %q", g.Message)
		}
	})

	t.Run("fails closed when ok-to-stop reports host error (e.g. malformed output or EAGAIN) and scrubs remote error text", func(t *testing.T) {
		f := newFixture()
		f.cephStatus.st.OKToStop.Hosts[1] = cephstatus.HostOKToStop{
			Host:        "cp-2",
			OSDs:        []int64{2, 3},
			AffectedPGs: []string{},
			Error:       "osd ok-to-stop: decode: unexpected EOF secret-payload-99",
		}
		g := gateOf(t, f.run(t), pre, "ceph-pools")
		if g.Result != v1alpha1.TalosGateUnknown {
			t.Fatalf("got %s (%s), want Unknown", g.Result, g.Message)
		}
		if strings.Contains(g.Message, "secret-payload-99") {
			t.Fatalf("gate message leaked untrusted actuator host error: %q", g.Message)
		}
	})

	t.Run("fails closed on unknown host in CRUSH tree", func(t *testing.T) {
		f := newFixture()
		// Remove cp-2 bucket from CRUSH tree.
		f.cephStatus.st.OSDMap.Buckets = []cephstatus.Bucket{
			{ID: -1, Name: "default", Type: "root", Children: []int64{-4, -2}},
			{ID: -2, Name: "cp-1", Type: "host", Children: []int64{0, 1}},
			{ID: -4, Name: "cp-3", Type: "host", Children: []int64{4, 5}},
		}
		expectGate(t, f.run(t), pre, "ceph-pools", v1alpha1.TalosGateUnknown, "is not in the OSD tree")
	})

	t.Run("fails closed on zero OSDs on target host", func(t *testing.T) {
		f := newFixture()
		f.cephStatus.st.OSDMap.Buckets[2].Children = []int64{}
		expectGate(t, f.run(t), pre, "ceph-pools", v1alpha1.TalosGateUnknown, "has zero OSDs")
	})

	t.Run("fails closed when target host is absent from ceph.osds", func(t *testing.T) {
		f := newFixture()
		delete(f.cfg.Ceph.OSDs, "cp-2")
		expectGate(t, f.run(t), pre, "ceph-pools", v1alpha1.TalosGateUnknown, "has no configured Ceph OSDs")
	})

	t.Run("fails closed when CRUSH host OSDs disagree with ceph.osds", func(t *testing.T) {
		f := newFixture()
		f.cfg.Ceph.OSDs["cp-2"] = []int{2}
		expectGate(t, f.run(t), pre, "ceph-pools", v1alpha1.TalosGateUnknown, "ceph.osds expects [2]")
	})

	t.Run("fails closed when Prometheus and actuator pool inventories disagree", func(t *testing.T) {
		f := newFixture()
		f.cephStatus.st.OSDMap.Pools[0].ID = 99
		expectGate(t, f.run(t), pre, "ceph-pools", v1alpha1.TalosGateUnknown, "disagrees with")
	})

	t.Run("actuator observation timestamp caps validUntil", func(t *testing.T) {
		f := newFixture()
		// Actuator observed 20s ago with 30s maxAge -> validUntil must be <= testNow + 10s
		// (tighter than Prometheus's 10s-old sample with 60s maxAge -> testNow + 50s).
		oldObs := cephstatus.Observation{StartedAt: testNow.Add(-21 * time.Second), ObservedAt: testNow.Add(-20 * time.Second)}
		f.cephStatus.st.OSDMap.Observation = oldObs
		f.cephStatus.st.PGs.Observation = oldObs
		f.cephStatus.st.PGs.PGMapStamp = oldObs.ObservedAt.Add(-time.Second)
		f.cephStatus.st.OKToStop.Observation = oldObs
		st := f.run(t)
		expectGate(t, st, pre, "ceph-pools", v1alpha1.TalosGatePass, "")
		wantMax := testNow.Add(10 * time.Second)
		if st.ValidUntil == nil || st.ValidUntil.After(wantMax) {
			t.Fatalf("ValidUntil = %v, want <= %v", st.ValidUntil, wantMax)
		}
	})

	t.Run("aborts on context timeout from actuator fetch", func(t *testing.T) {
		f := newFixture()
		f.cephStatus.err = context.DeadlineExceeded
		if _, err := f.runErr(t, context.Background()); !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("expected context.DeadlineExceeded, got %v", err)
		}
	})

	t.Run("status round-trips through wire JSON cleanly", func(t *testing.T) {
		b, err := json.Marshal(healthyCephStatus())
		if err != nil {
			t.Fatal(err)
		}
		var decoded cephstatus.Status
		if err := json.Unmarshal(b, &decoded); err != nil {
			t.Fatal(err)
		}
		if err := decoded.Validate(); err != nil {
			t.Fatalf("decoded status failed Validate: %v", err)
		}
	})
}
