package cephstatus

import (
	"strings"
	"testing"
	"time"
)

var t0 = time.Date(2026, 12, 22, 12, 0, 0, 0, time.UTC)

func obs(at time.Time) Observation {
	return Observation{StartedAt: at.Add(-time.Second), ObservedAt: at}
}

func lim() Limits {
	return Limits{Now: t0.Add(5 * time.Second), MaxAge: 30 * time.Second, Skew: 2 * time.Second}
}

// twoHosts is a small healthy cluster: hosts h0 and h1 with one hdd OSD
// each, and one pool of 4 PGs, all active+clean.
func twoHosts() *Status {
	return &Status{
		FSID:     "6a3d1c9e-0b5f-4e2a-9c7d-1f2e3d4c5b6a",
		Monitors: Monitors{Observation: obs(t0), NumMons: 3, QuorumNames: []string{"a", "b", "c"}, MonmapEpoch: 3, OSDMapEpoch: 40},
		OSDMap: OSDMap{
			Observation: obs(t0), Epoch: 40, Flags: []string{"sortbitwise"},
			CrushNodeFlags: map[string][]string{}, DeviceClassFlags: map[string][]string{},
			OSDs: []OSD{
				{ID: 0, Up: true, In: true, State: []string{"exists", "up"}, DeviceClass: "hdd", InTree: true, UpFrom: 30},
				{ID: 1, Up: true, In: true, State: []string{"exists", "up"}, DeviceClass: "hdd", InTree: true, UpFrom: 32},
			},
			Buckets: []Bucket{
				{ID: -1, Name: "default", Type: "root", Children: []int64{-3, -2}},
				{ID: -2, Name: "h0", Type: "host", Children: []int64{0}},
				{ID: -3, Name: "h1", Type: "host", Children: []int64{1}},
			},
			Pools: []Pool{{ID: 1, Name: "rbd", PGNum: 4, Size: 2, MinSize: 1}},
		},
		PGs: PGs{
			Observation: obs(t0), ServedBy: &ServedBy{MgrEpoch: 9, ActiveGID: 4100},
			PGMapVersion: 100, PGMapStamp: t0.Add(-2 * time.Second), MinReportedEpoch: 40,
			Pools: []PoolPGs{{PoolID: 1, Total: 4, States: map[string]int64{"active+clean": 4}, Groups: []PGGroup{
				{Acting: []int64{0, 1}, Count: 2, MinReportedEpoch: 40, MaxReportedEpoch: 40},
				{Acting: []int64{1, 0}, Count: 2, MinReportedEpoch: 40, MaxReportedEpoch: 40},
			}}},
		},
		MgrMap:   MgrMap{Observation: obs(t0), Epoch: 9, Available: true, ActiveName: "x", ActiveGID: 4100, Standbys: []MgrDaemon{}},
		Health:   Health{Observation: obs(t0), Status: "HEALTH_OK", Checks: []HealthCheck{}},
		Balancer: Balancer{Observation: obs(t0), ServedBy: &ServedBy{MgrEpoch: 9, ActiveGID: 4100}, Mode: "upmap"},
	}
}

func TestFresh(t *testing.T) {
	o := obs(t0)
	if err := o.Fresh(t0.Add(30*time.Second), 30*time.Second, time.Second); err != nil {
		t.Errorf("at the limit: %v", err)
	}
	if err := o.Fresh(t0.Add(31*time.Second), 30*time.Second, time.Second); err == nil {
		t.Error("stale observation accepted")
	}
	if err := o.Fresh(t0.Add(-2*time.Second), 30*time.Second, time.Second); err == nil {
		t.Error("future observation accepted")
	}
	if err := (Observation{Error: "boom"}).Fresh(t0, time.Minute, 0); err == nil || err.Error() != "boom" {
		t.Errorf("error observation: %v", err)
	}
	if err := (Observation{}).Fresh(t0, time.Minute, 0); err == nil {
		t.Error("observation without times accepted")
	}
	if err := (Observation{StartedAt: t0, ObservedAt: t0.Add(-time.Second)}).Fresh(t0, time.Minute, 0); err == nil {
		t.Error("observation that ended before it started accepted")
	}
}

func TestEvaluateNoout(t *testing.T) {
	for _, tc := range []struct {
		name      string
		edit      func(*Status)
		target    string
		allow     bool
		wantScope NooutScope
		want      Result
		msg       string
	}{
		{name: "none", target: "h0", wantScope: NooutNone, want: Pass},
		{name: "target host only, allowed", edit: func(s *Status) { s.OSDMap.CrushNodeFlags["h0"] = []string{"noout"} },
			target: "h0", allow: true, wantScope: NooutTargetHost, want: Pass},
		{name: "target host only, not allowed", edit: func(s *Status) { s.OSDMap.CrushNodeFlags["h0"] = []string{"noout"} },
			target: "h0", wantScope: NooutTargetHost, want: Fail},
		{name: "another host", edit: func(s *Status) { s.OSDMap.CrushNodeFlags["h1"] = []string{"noout"} },
			target: "h0", allow: true, wantScope: NooutOther, want: Fail, msg: "bucket h1"},
		{name: "the root above the target", edit: func(s *Status) { s.OSDMap.CrushNodeFlags["default"] = []string{"noout"} },
			target: "h0", allow: true, wantScope: NooutOther, want: Fail, msg: "bucket default"},
		{name: "cluster-wide", edit: func(s *Status) { s.OSDMap.Flags = []string{"noout", "sortbitwise"} },
			target: "h0", allow: true, wantScope: NooutOther, want: Fail, msg: "cluster-wide"},
		{name: "device class", edit: func(s *Status) { s.OSDMap.DeviceClassFlags["hdd"] = []string{"noout"} },
			target: "h0", allow: true, wantScope: NooutOther, want: Fail, msg: "device class hdd"},
		{name: "one of the target's own OSDs", edit: func(s *Status) { s.OSDMap.OSDs[0].State = []string{"exists", "noout", "up"} },
			target: "h0", allow: true, wantScope: NooutOther, want: Fail, msg: "osd.0"},
		{name: "other flags on the target are not noout", edit: func(s *Status) { s.OSDMap.CrushNodeFlags["h0"] = []string{"noup"} },
			target: "h0", wantScope: NooutNone, want: Pass},
		{name: "flags on a bucket missing from the tree", edit: func(s *Status) { s.OSDMap.CrushNodeFlags["gone"] = []string{"noout"} },
			target: "h0", allow: true, wantScope: NooutUnknown, want: Unknown},
		{name: "flags on a class no OSD has", edit: func(s *Status) { s.OSDMap.DeviceClassFlags["ssd"] = []string{"noin"} },
			target: "h0", allow: true, wantScope: NooutUnknown, want: Unknown},
		{name: "target is not a host bucket", target: "default", wantScope: NooutUnknown, want: Unknown},
		{name: "target missing", target: "h9", wantScope: NooutUnknown, want: Unknown},
		{name: "no target", target: "", wantScope: NooutUnknown, want: Unknown},
		{name: "omitted cluster flags", edit: func(s *Status) { s.OSDMap.Flags = nil },
			target: "h0", wantScope: NooutUnknown, want: Unknown},
		{name: "omitted bucket flags", edit: func(s *Status) { s.OSDMap.CrushNodeFlags = nil },
			target: "h0", wantScope: NooutUnknown, want: Unknown},
		{name: "an OSD without its state set", edit: func(s *Status) { s.OSDMap.OSDs[0].State = nil },
			target: "h0", wantScope: NooutUnknown, want: Unknown},
		{name: "osd map errored", edit: func(s *Status) { s.OSDMap = OSDMap{Observation: Observation{Error: "timed out"}} },
			target: "h0", wantScope: NooutUnknown, want: Unknown},
		{name: "osd map stale", edit: func(s *Status) { s.OSDMap.Observation = obs(t0.Add(-time.Minute)) },
			target: "h0", wantScope: NooutUnknown, want: Unknown},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := twoHosts()
			if tc.edit != nil {
				tc.edit(s)
			}
			scope, o := EvaluateNoout(s, tc.target, tc.allow, lim())
			if scope != tc.wantScope || o.Result != tc.want || !strings.Contains(o.Message, tc.msg) {
				t.Fatalf("got %s %+v, want %s %s containing %q", scope, o, tc.wantScope, tc.want, tc.msg)
			}
		})
	}
}

func TestPGStates(t *testing.T) {
	for _, tc := range []struct {
		state         string
		active, clean bool
	}{
		{"active+clean", true, true},
		{"active+clean+scrubbing+deep", true, true},
		{"active+clean+snaptrim_wait", true, true},
		{"active+undersized+degraded", true, false},
		{"active+remapped+backfilling", true, false},
		{"active+clean+remapped", true, false},
		{"stale+active+clean", false, false},
		{"active+clean+laggy", false, false},
		{"active+clean+inconsistent", false, false},
		{"active+recovery_unfound+degraded", false, false},
		{"peering", false, false},
		{"unknown", false, false},
		{"down", false, false},
		{"activating+undersized", false, false},
		{"active+clean+something_new", false, false},
		{"clean", false, false},
	} {
		if got := PGStateActive(tc.state); got != tc.active {
			t.Errorf("%s: active %t, want %t", tc.state, got, tc.active)
		}
		if got := PGStateClean(tc.state); got != tc.clean {
			t.Errorf("%s: clean %t, want %t", tc.state, got, tc.clean)
		}
	}
}

func TestEvaluatePGs(t *testing.T) {
	for _, tc := range []struct {
		name  string
		edit  func(*Status)
		clean bool
		want  Result
		msg   string
	}{
		{name: "all clean", clean: true, want: Pass},
		{name: "degraded is active but not clean", edit: func(s *Status) {
			s.PGs.Pools[0].States = map[string]int64{"active+clean": 3, "active+undersized+degraded": 1}
		}, clean: true, want: Fail, msg: "rbd: 1 active+undersized+degraded"},
		{name: "rows still acting on an OSD that is down", edit: func(s *Status) {
			s.OSDMap.OSDs[1].Up, s.OSDMap.OSDs[1].DownAt, s.OSDMap.OSDs[1].State = false, 39, []string{"exists"}
		}, clean: true, want: Unknown, msg: "which is down at OSD map epoch 40"},
		{name: "rows from before an OSD map change, all OSDs up and counts unchanged", edit: func(s *Status) {
			s.PGs.Pools[0].Groups[0].MinReportedEpoch, s.PGs.Pools[0].Groups[0].MaxReportedEpoch = 38, 38
		}, want: Unknown, msg: "reported at epochs 38 to 38, not at the OSD map's epoch 40"},
		{name: "mixed epochs in one acting group, newest at the map", edit: func(s *Status) {
			s.PGs.Pools[0].Groups[0].MinReportedEpoch = 39
		}, want: Unknown, msg: "39 to 40"},
		{name: "mixed epochs in one acting group, newest after the map", edit: func(s *Status) {
			s.PGs.Pools[0].Groups[1].MaxReportedEpoch = 41
		}, want: Unknown, msg: "40 to 41"},
		{name: "rows from a newer OSD map", edit: func(s *Status) {
			s.PGs.Pools[0].Groups[1].MinReportedEpoch, s.PGs.Pools[0].Groups[1].MaxReportedEpoch = 41, 41
		}, want: Unknown, msg: "41 to 41"},
		{name: "a group whose oldest row is newer than its newest", edit: func(s *Status) {
			s.PGs.Pools[0].Groups[1].MaxReportedEpoch = 39
		}, want: Unknown, msg: "acting-set group"},
		{name: "rows naming an OSD the map lacks", edit: func(s *Status) {
			s.PGs.Pools[0].Groups[0].Acting = []int64{0, 7}
		}, want: Unknown, msg: "osd.7"},
		{name: "an erasure-coded hole is not an OSD", edit: func(s *Status) {
			s.PGs.Pools[0].Groups[0].Acting = []int64{0, 2147483647}
		}, want: Pass},
		{name: "groups that don't add up", edit: func(s *Status) {
			s.PGs.Pools[0].Groups[0].Count = 1
		}, want: Unknown, msg: "by acting set"},
		{name: "omitted pool list", edit: func(s *Status) {
			s.PGs.Pools = nil
		}, want: Unknown, msg: "no pools"},
		{name: "an empty pool inventory", edit: func(s *Status) {
			s.OSDMap.Pools = []Pool{}
		}, want: Unknown, msg: "no pools"},
		{name: "degraded passes the active gate", edit: func(s *Status) {
			s.PGs.Pools[0].States = map[string]int64{"active+clean": 3, "active+undersized+degraded": 1}
		}, want: Pass},
		{name: "a peering PG fails the active gate", edit: func(s *Status) {
			s.PGs.Pools[0].States = map[string]int64{"active+clean": 3, "peering": 1}
		}, want: Fail},
		{name: "fewer PGs than pg_num", edit: func(s *Status) {
			s.PGs.Pools[0].Total, s.PGs.Pools[0].States = 3, map[string]int64{"active+clean": 3}
			s.PGs.Pools[0].Groups[1].Count = 1
		}, want: Unknown, msg: "pg_num"},
		{name: "state counts don't add up", edit: func(s *Status) {
			s.PGs.Pools[0].States = map[string]int64{"active+clean": 3}
		}, want: Unknown},
		{name: "a pool missing from the PG map", edit: func(s *Status) {
			s.OSDMap.Pools = append(s.OSDMap.Pools, Pool{ID: 2, Name: "cephfs", PGNum: 8})
		}, want: Unknown, msg: "pools"},
		{name: "a PG map pool missing from the OSD map", edit: func(s *Status) {
			s.PGs.Pools = append(s.PGs.Pools, PoolPGs{PoolID: 7, Total: 1, States: map[string]int64{"active+clean": 1}, Groups: []PGGroup{{Acting: []int64{0}, Count: 1, MinReportedEpoch: 40, MaxReportedEpoch: 40}}})
		}, want: Unknown},
		{name: "PG map not updated recently", edit: func(s *Status) { s.PGs.PGMapStamp = t0.Add(-time.Minute) }, want: Unknown, msg: "last updated"},
		{name: "no stable serving mgr", edit: func(s *Status) { s.PGs.ServedBy = nil }, want: Unknown},
		{name: "pg dump errored", edit: func(s *Status) { s.PGs = PGs{Observation: Observation{Error: "pg_ready is false"}} }, want: Unknown},
		{name: "osd map stale", edit: func(s *Status) { s.OSDMap.Observation = obs(t0.Add(-time.Minute)) }, want: Unknown},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := twoHosts()
			if tc.edit != nil {
				tc.edit(s)
			}
			o := EvaluatePGs(s, tc.clean, lim())
			if o.Result != tc.want || !strings.Contains(o.Message, tc.msg) {
				t.Fatalf("got %+v, want %s containing %q", o, tc.want, tc.msg)
			}
		})
	}
}

func TestEvaluateQuorumAndBalancer(t *testing.T) {
	s := twoHosts()
	if o := EvaluateQuorum(s, lim()); o.Result != Pass {
		t.Errorf("%+v", o)
	}
	s.Monitors.QuorumNames = []string{"a", "b"}
	if o := EvaluateQuorum(s, lim()); o.Result != Fail {
		t.Errorf("%+v", o)
	}
	s.Monitors.Observation = Observation{Error: "timed out"}
	if o := EvaluateQuorum(s, lim()); o.Result != Unknown {
		t.Errorf("%+v", o)
	}

	s = twoHosts()
	b, err := ObserveBalancer(s, lim())
	if err != nil || b.Active || b.Mode != "upmap" {
		t.Errorf("%+v %v", b, err)
	}
	s.Balancer.ServedBy = nil
	if _, err := ObserveBalancer(s, lim()); err == nil {
		t.Error("balancer without a stable mgr accepted")
	}
	s = twoHosts()
	s.Balancer.Observation = obs(t0.Add(-time.Hour))
	if _, err := ObserveBalancer(s, lim()); err == nil {
		t.Error("stale balancer accepted")
	}
}
