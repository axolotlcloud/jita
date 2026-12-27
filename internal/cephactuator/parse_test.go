package cephactuator

import (
	"encoding/json"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strings"
	"testing"
	"time"

	"sigs.k8s.io/yaml"

	"github.com/axolotlcloud/jita/pkg/cephstatus"
)

const fixtureFSID = "c2a456d9-75b3-40c0-a3f2-9c0ea9072624"

func loadFixture(t *testing.T, name string) (*envelope, time.Time, time.Time) {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("testdata", name))
	if err != nil {
		t.Fatal(err)
	}
	var env envelope
	if err := json.Unmarshal(raw, &env); err != nil {
		t.Fatal(err)
	}
	start, _ := unixTime(env.Started)
	end, _ := unixTime(env.Finished)
	return &env, start.Add(-100 * time.Millisecond), end.Add(100 * time.Millisecond)
}

func mustClean(t *testing.T, st cephstatus.Status) {
	t.Helper()
	if st.Cycle.Error != "" {
		t.Fatalf("cycle error: %s", st.Cycle.Error)
	}
	for name, o := range st.Components() {
		if o.Error != "" {
			t.Fatalf("component %s: %s", name, o.Error)
		}
		if o.ObservedAt.IsZero() || o.StartedAt.IsZero() {
			t.Fatalf("component %s has no observation time", name)
		}
	}
}

func TestBuildStatusFromSquidOutput(t *testing.T) {
	env, start, end := loadFixture(t, "squid-19.2.3-base.json")
	st := buildStatus(env, start, end, fixtureFSID)
	mustClean(t, st)

	if st.FSID != fixtureFSID {
		t.Errorf("fsid %q", st.FSID)
	}
	if st.Monitors.NumMons != 1 || !slices.Equal(st.Monitors.QuorumNames, []string{"a"}) || st.Monitors.MonmapEpoch != 1 {
		t.Errorf("monitors %+v", st.Monitors)
	}
	if st.Health.Status != "HEALTH_WARN" || len(st.Health.Checks) != 1 || st.Health.Checks[0].Code != "AUTH_INSECURE_GLOBAL_ID_RECLAIM_ALLOWED" || len(st.Health.Checks[0].Detail) != 1 {
		t.Errorf("health %+v", st.Health)
	}
	m := st.OSDMap
	if len(m.OSDs) != 3 || len(m.Pools) != 2 || len(m.Buckets) != 4 {
		t.Fatalf("osd map %+v", m)
	}
	for _, o := range m.OSDs {
		if !o.Up || !o.In || !o.InTree || o.DeviceClass != "hdd" || !slices.Equal(o.State, []string{"exists", "up"}) {
			t.Errorf("osd %+v", o)
		}
	}
	if !slices.Equal(m.Flags, []string{"pglog_hardlimit", "purged_snapdirs", "recovery_deletes", "sortbitwise"}) {
		t.Errorf("flags %v", m.Flags)
	}
	if st.MgrMap.ActiveName != "x" || st.MgrMap.ActiveGID == 0 || !st.MgrMap.Available {
		t.Errorf("mgr map %+v", st.MgrMap)
	}
	if st.PGs.ServedBy == nil || st.PGs.ServedBy.ActiveGID != st.MgrMap.ActiveGID || st.Balancer.ServedBy == nil {
		t.Errorf("served by %+v %+v", st.PGs.ServedBy, st.Balancer.ServedBy)
	}
	var total int64
	for _, p := range st.PGs.Pools {
		total += p.Total
		if p.States["active+clean"] != p.Total {
			t.Errorf("pool %d states %v", p.PoolID, p.States)
		}
	}
	if total != 17 {
		t.Errorf("%d PGs, want 17", total)
	}
	if !st.Balancer.Active || st.Balancer.Mode != "upmap" || st.Balancer.LastOptimizeStarted == "" {
		t.Errorf("balancer %+v", st.Balancer)
	}

	lim := cephstatus.Limits{Now: st.OSDMap.ObservedAt.Add(time.Second), MaxAge: 30 * time.Second, Skew: time.Second}
	if o := cephstatus.EvaluatePGs(&st, true, lim); o.Result != cephstatus.Pass {
		t.Errorf("PGs %+v", o)
	}
	if scope, o := cephstatus.EvaluateNoout(&st, "harness-host-1", false, lim); scope != cephstatus.NooutNone || o.Result != cephstatus.Pass {
		t.Errorf("noout %s %+v", scope, o)
	}
	if len(st.OKToStop.Hosts) != 3 || st.OKToStop.ServedBy == nil || st.OKToStop.ServedBy.ActiveGID != st.MgrMap.ActiveGID {
		t.Errorf("okToStop %+v", st.OKToStop)
	}
	for _, h := range st.OKToStop.Hosts {
		if h.StartedAt.IsZero() || h.ObservedAt.IsZero() || h.StartedAt.After(h.ObservedAt) {
			t.Errorf("host %s missing observation interval: %+v", h.Host, h.Observation)
		}
	}
	for _, host := range []string{"harness-host-0", "harness-host-1", "harness-host-2"} {
		if o := cephstatus.EvaluatePools(&st, host, []string{".mgr", "harness"}, 3, lim); o.Result != cephstatus.Pass {
			t.Errorf("pools/ok-to-stop for %s: %+v", host, o)
		}
	}
}

func TestBuildStatusRecordedEBUSYFixture(t *testing.T) {
	env, start, end := loadFixture(t, "squid-19.2.3-oktostop-ebusy.json")
	st := buildStatus(env, start, end, fixtureFSID)
	mustClean(t, st)
	lim := cephstatus.Limits{Now: st.OSDMap.ObservedAt.Add(time.Second), MaxAge: 30 * time.Second, Skew: time.Second}
	byHost := map[string]cephstatus.HostOKToStop{}
	for _, h := range st.OKToStop.Hosts {
		byHost[h.Host] = h
	}
	for _, host := range []string{"harness-host-0", "harness-host-1"} {
		h, ok := byHost[host]
		if !ok || h.Error != "" || h.OKToStop || h.NumNotOKPGs == 0 || len(h.AffectedPGs) == 0 {
			t.Fatalf("%s: unexpected recorded EBUSY entry: %+v", host, h)
		}
		if o := cephstatus.EvaluatePools(&st, host, []string{".mgr", "harness"}, 3, lim); o.Result != cephstatus.Fail {
			t.Errorf("%s: EvaluatePools = %+v, want Fail", host, o)
		}
	}
	down, ok := byHost["harness-host-2"]
	if !ok || down.Error != "" || !down.OKToStop || down.NumOKPGs != 0 || down.NumNotOKPGs != 0 {
		t.Fatalf("harness-host-2: unexpected recorded down-host entry: %+v", down)
	}
	if o := cephstatus.EvaluatePools(&st, "harness-host-2", []string{".mgr", "harness"}, 3, lim); o.Result != cephstatus.Unknown {
		t.Errorf("harness-host-2 on degraded cluster: EvaluatePools = %+v, want Unknown", o)
	}
}

func TestBuildStatusFlagsAtEveryScope(t *testing.T) {
	env, start, end := loadFixture(t, "squid-19.2.3-flags.json")
	st := buildStatus(env, start, end, fixtureFSID)
	mustClean(t, st)
	m := st.OSDMap
	if !slices.Contains(m.Flags, "nodown") {
		t.Errorf("flags %v", m.Flags)
	}
	if !slices.Equal(m.CrushNodeFlags["harness-host-1"], []string{"noout"}) || !slices.Equal(m.DeviceClassFlags["hdd"], []string{"noout"}) {
		t.Errorf("bucket %v class %v", m.CrushNodeFlags, m.DeviceClassFlags)
	}
	i := slices.IndexFunc(m.OSDs, func(o cephstatus.OSD) bool { return o.ID == 2 })
	if !slices.Contains(m.OSDs[i].State, "noout") {
		t.Errorf("osd.2 state %v", m.OSDs[i].State)
	}
	lim := cephstatus.Limits{Now: m.ObservedAt.Add(time.Second), MaxAge: 30 * time.Second, Skew: time.Second}
	// Captured right after the flag changes: the OSD map epoch advanced ahead
	// of the PG rows' reported epochs.
	if o := cephstatus.EvaluatePGs(&st, false, lim); o.Result != cephstatus.Unknown || !strings.Contains(o.Message, "not at the OSD map's epoch") {
		t.Errorf("PGs against a newer OSD map: %+v", o)
	}
	scope, o := cephstatus.EvaluateNoout(&st, "harness-host-1", true, lim)
	if scope != cephstatus.NooutOther || o.Result != cephstatus.Fail || !strings.Contains(o.Message, "device class hdd") || !strings.Contains(o.Message, "osd.2") {
		t.Errorf("noout %s %+v", scope, o)
	}
}

// mutate decodes a fixture, applies f to the named result's decoded
// output, and re-encodes it.
func mutate(t *testing.T, env *envelope, name string, f func(map[string]any)) {
	t.Helper()
	for i := range env.Results {
		if env.Results[i].Name != name {
			continue
		}
		var v map[string]any
		if err := json.Unmarshal([]byte(*env.Results[i].Out), &v); err != nil {
			t.Fatal(err)
		}
		f(v)
		b, err := json.Marshal(v)
		if err != nil {
			t.Fatal(err)
		}
		s := string(b)
		env.Results[i].Out = &s
		return
	}
	t.Fatalf("no result %s", name)
}

func resultNamed(env *envelope, name string) *rawResult {
	for i := range env.Results {
		if env.Results[i].Name == name {
			return &env.Results[i]
		}
	}
	return nil
}

func TestBuildStatusFailsClosed(t *testing.T) {
	allFail := func(t *testing.T, st cephstatus.Status, want string) {
		t.Helper()
		if !strings.Contains(st.Cycle.Error, want) || st.FSID != "" {
			t.Fatalf("cycle error %q (fsid %q), want %q", st.Cycle.Error, st.FSID, want)
		}
		for name, o := range st.Components() {
			if o.Error == "" {
				t.Fatalf("component %s has data after a cycle failure", name)
			}
		}
	}
	only := func(t *testing.T, st cephstatus.Status, want string, failed ...string) {
		t.Helper()
		if st.Cycle.Error != "" {
			t.Fatalf("cycle error %q", st.Cycle.Error)
		}
		for name, o := range st.Components() {
			if slices.Contains(failed, name) {
				if !strings.Contains(o.Error, want) {
					t.Errorf("component %s error %q, want %q", name, o.Error, want)
				}
			} else if o.Error != "" {
				t.Errorf("component %s failed too: %s", name, o.Error)
			}
		}
	}

	for _, tc := range []struct {
		name  string
		edit  func(*envelope)
		check func(*testing.T, cephstatus.Status)
		fsid  string
	}{
		{name: "another configured fsid", fsid: "6a3d1c9e-0b5f-4e2a-9c7d-1f2e3d4c5b6a",
			check: func(t *testing.T, st cephstatus.Status) { allFail(t, st, "is not the configured") }},
		{name: "zero session fsid", edit: func(e *envelope) { e.SessionFSID = zeroUUID },
			check: func(t *testing.T, st cephstatus.Status) { allFail(t, st, "no monmap") }},
		{name: "end-of-session fsid differs", edit: func(e *envelope) { e.EndFSID = "6a3d1c9e-0b5f-4e2a-9c7d-1f2e3d4c5b6a" },
			check: func(t *testing.T, st cephstatus.Status) { allFail(t, st, "end of session") }},
		{name: "status reports another fsid", edit: func(e *envelope) {
			mutate(t, e, "status", func(v map[string]any) { v["fsid"] = "6a3d1c9e-0b5f-4e2a-9c7d-1f2e3d4c5b6a" })
		}, check: func(t *testing.T, st cephstatus.Status) { allFail(t, st, "status reported fsid") }},
		{name: "osd dump reports another fsid", edit: func(e *envelope) {
			mutate(t, e, "osd-dump", func(v map[string]any) { v["fsid"] = "6a3d1c9e-0b5f-4e2a-9c7d-1f2e3d4c5b6a" })
		}, check: func(t *testing.T, st cephstatus.Status) { allFail(t, st, "osd dump reported fsid") }},
		{name: "unknown version", edit: func(e *envelope) { e.Version = 2 },
			check: func(t *testing.T, st cephstatus.Status) { allFail(t, st, "version 2") }},
		{name: "results out of order", edit: func(e *envelope) { e.Results[0], e.Results[1] = e.Results[1], e.Results[0] },
			check: func(t *testing.T, st cephstatus.Status) { allFail(t, st, "want \"status\"") }},
		{name: "an extra result", edit: func(e *envelope) { e.Results = append(e.Results, e.Results[0]) },
			check: func(t *testing.T, st cephstatus.Status) { allFail(t, st, "results, want") }},
		{name: "a command outside the process lifetime", edit: func(e *envelope) {
			f := *e.Results[2].Finished + 3600
			e.Results[2].Finished = &f
		}, check: func(t *testing.T, st cephstatus.Status) { allFail(t, st, "implausible") }},
		{name: "health denied", edit: func(e *envelope) {
			r := resultNamed(e, "health")
			ret := -13
			r.Ret, r.Outs, r.Out = &ret, "access denied", nil
		}, check: func(t *testing.T, st cephstatus.Status) { only(t, st, "returned -13", "health") }},
		{name: "status times out", edit: func(e *envelope) {
			r := resultNamed(e, "status")
			ret := -110
			r.Ret, r.Out, r.Error = &ret, nil, "TimedOut: timed out"
		}, check: func(t *testing.T, st cephstatus.Status) { only(t, st, "timed out", "monitors") }},
		{name: "no osd tree", edit: func(e *envelope) {
			r := resultNamed(e, "osd-tree")
			ret := -22
			r.Ret, r.Out, r.Error, r.Started, r.Finished = &ret, nil, "no osd dump epoch", nil, nil
		}, check: func(t *testing.T, st cephstatus.Status) { only(t, st, "osd", "osdMap", "okToStop") }},
		{name: "pg map not ready after an mgr restart", edit: func(e *envelope) {
			mutate(t, e, "pg-dump", func(v map[string]any) { v["pg_ready"] = false })
		}, check: func(t *testing.T, st cephstatus.Status) { only(t, st, "pg_ready is false", "pgs") }},
		{name: "mgr failover between the mgr dumps", edit: func(e *envelope) {
			mutate(t, e, "mgr-dump-after", func(v map[string]any) {
				v["active_gid"] = 999999.0
				v["epoch"] = v["epoch"].(float64) + 1
			})
		}, check: func(t *testing.T, st cephstatus.Status) { only(t, st, "mgr map changed", "pgs", "balancer", "okToStop") }},
		{name: "no available mgr", edit: func(e *envelope) {
			for _, n := range []string{"mgr-dump-before", "mgr-dump-after"} {
				mutate(t, e, n, func(v map[string]any) { v["available"] = false })
			}
		}, check: func(t *testing.T, st cephstatus.Status) { only(t, st, "no available active mgr", "pgs", "balancer", "okToStop") }},
		{name: "ok-to-stop missing host", edit: func(e *envelope) {
			e.OKToStop = e.OKToStop[:2]
		}, check: func(t *testing.T, st cephstatus.Status) { only(t, st, "got 2 host results, want 3", "okToStop") }},
		{name: "ok-to-stop unexpected host", edit: func(e *envelope) {
			e.OKToStop[0].Host = "rogue-host"
		}, check: func(t *testing.T, st cephstatus.Status) { only(t, st, "unexpected host", "okToStop") }},
		{name: "ok-to-stop observer error", edit: func(e *envelope) {
			e.OKToStop = nil
			e.OKToStopError = "more than 64 CRUSH hosts"
		}, check: func(t *testing.T, st cephstatus.Status) { only(t, st, "more than 64 CRUSH hosts", "okToStop") }},
		{name: "osd-dump-after epoch changed during cycle", edit: func(e *envelope) {
			mutate(t, e, "osd-dump-after", func(v map[string]any) {
				v["epoch"] = v["epoch"].(float64) + 1
			})
		}, check: func(t *testing.T, st cephstatus.Status) { only(t, st, "OSD map epoch changed during cycle", "okToStop") }},
		{name: "osd-dump-after failed", edit: func(e *envelope) {
			r := resultNamed(e, "osd-dump-after")
			ret := -110
			r.Ret, r.Out, r.Error = &ret, nil, "TimedOut: timed out"
		}, check: func(t *testing.T, st cephstatus.Status) { only(t, st, "osd map after loop", "okToStop") }},
		{name: "osd-dump-after reports another fsid", edit: func(e *envelope) {
			mutate(t, e, "osd-dump-after", func(v map[string]any) { v["fsid"] = "6a3d1c9e-0b5f-4e2a-9c7d-1f2e3d4c5b6a" })
		}, check: func(t *testing.T, st cephstatus.Status) { allFail(t, st, "osd dump after reported fsid") }},
		{name: "ok-to-stop ran after osd-dump-after", edit: func(e *envelope) {
			f := *resultNamed(e, "osd-dump-after").Started + 10
			e.OKToStop[0].Finished = &f
		}, check: func(t *testing.T, st cephstatus.Status) { allFail(t, st, "implausible") }},
		{name: "ok-to-stop loop deadline marks remaining host errored without failing cycle", edit: func(e *envelope) {
			ret := -110
			e.OKToStop[2].Started = nil
			e.OKToStop[2].Finished = nil
			e.OKToStop[2].Ret = &ret
			e.OKToStop[2].Out = nil
			e.OKToStop[2].Error = "ok-to-stop loop deadline exceeded"
		}, check: func(t *testing.T, st cephstatus.Status) {
			mustClean(t, st)
			if st.OKToStop.Hosts[0].Error != "" || st.OKToStop.Hosts[1].Error != "" {
				t.Errorf("earlier hosts should stay clean: %+v", st.OKToStop.Hosts)
			}
			if !strings.Contains(st.OKToStop.Hosts[2].Error, "loop deadline exceeded") || st.OKToStop.Hosts[2].OKToStop {
				t.Errorf("third host should carry deadline error: %+v", st.OKToStop.Hosts[2])
			}
		}},
		{name: "trailing data after a document", edit: func(e *envelope) {
			r := resultNamed(e, "balancer-status")
			s := *r.Out + " {}"
			r.Out = &s
		}, check: func(t *testing.T, st cephstatus.Status) { only(t, st, "trailing data", "balancer") }},
		{name: "balancer status without active", edit: func(e *envelope) {
			mutate(t, e, "balancer-status", func(v map[string]any) { delete(v, "active") })
		}, check: func(t *testing.T, st cephstatus.Status) { only(t, st, "missing fields", "balancer") }},
		{name: "malformed pgid", edit: func(e *envelope) {
			mutate(t, e, "pg-dump", func(v map[string]any) {
				v["pg_map"].(map[string]any)["pg_stats"].([]any)[0].(map[string]any)["pgid"] = "x.1"
			})
		}, check: func(t *testing.T, st cephstatus.Status) { only(t, st, "malformed pgid", "pgs") }},
		{name: "a PG listed twice", edit: func(e *envelope) {
			mutate(t, e, "pg-dump", func(v map[string]any) {
				m := v["pg_map"].(map[string]any)
				m["pg_stats"] = append(m["pg_stats"].([]any), m["pg_stats"].([]any)[0])
			})
		}, check: func(t *testing.T, st cephstatus.Status) { only(t, st, "listed twice", "pgs") }},
		{name: "up disagrees with the state set", edit: func(e *envelope) {
			mutate(t, e, "osd-dump", func(v map[string]any) {
				v["osds"].([]any)[0].(map[string]any)["state"] = []any{"exists"}
			})
		}, check: func(t *testing.T, st cephstatus.Status) { only(t, st, "osd", "osdMap", "okToStop") }},
		{name: "tree names an unknown child", edit: func(e *envelope) {
			mutate(t, e, "osd-tree", func(v map[string]any) {
				n := v["nodes"].([]any)[0].(map[string]any)
				n["children"] = append(n["children"].([]any), -99.0)
			})
		}, check: func(t *testing.T, st cephstatus.Status) { only(t, st, "osd", "osdMap", "okToStop") }},
		{name: "tree holds an OSD the dump lacks", edit: func(e *envelope) {
			mutate(t, e, "osd-dump", func(v map[string]any) { v["osds"] = v["osds"].([]any)[:2] })
		}, check: func(t *testing.T, st cephstatus.Status) { only(t, st, "osd", "osdMap", "okToStop") }},
		{name: "unknown health status", edit: func(e *envelope) {
			mutate(t, e, "health", func(v map[string]any) { v["status"] = "HEALTH_FINE" })
		}, check: func(t *testing.T, st cephstatus.Status) { only(t, st, "unknown status", "health") }},
		{name: "quorum names exceed the monmap", edit: func(e *envelope) {
			mutate(t, e, "status", func(v map[string]any) {
				v["quorum_names"] = []any{"a", "b"}
				v["quorum"] = []any{0.0, 1.0}
			})
		}, check: func(t *testing.T, st cephstatus.Status) { only(t, st, "inconsistent monitor counts", "monitors") }},
		{name: "flag with control characters", edit: func(e *envelope) {
			mutate(t, e, "osd-dump", func(v map[string]any) { v["crush_node_flags"] = map[string]any{"harness-host-1": []any{"no\nout"}} })
		}, check: func(t *testing.T, st cephstatus.Status) { only(t, st, "osd", "osdMap", "okToStop") }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			env, start, end := loadFixture(t, "squid-19.2.3-base.json")
			if tc.edit != nil {
				tc.edit(env)
			}
			fsid := fixtureFSID
			if tc.fsid != "" {
				fsid = tc.fsid
			}
			tc.check(t, buildStatus(env, start, end, fsid))
		})
	}
}

func TestServableDropsStaleComponents(t *testing.T) {
	env, start, end := loadFixture(t, "squid-19.2.3-base.json")
	st := buildStatus(env, start, end, fixtureFSID)
	observed := st.OSDMap.ObservedAt

	fresh := servable(&st, observed.Add(10*time.Second), 5*time.Second, 30*time.Second)
	mustClean(t, fresh)
	if fresh.Schema != cephstatus.Schema || fresh.PollIntervalSeconds != 5 || fresh.MaxAgeSeconds != 30 {
		t.Errorf("envelope %+v", fresh)
	}

	stale := servable(&st, observed.Add(31*time.Second), 5*time.Second, 30*time.Second)
	for name, o := range stale.Components() {
		if !strings.Contains(o.Error, "older than 30s") {
			t.Errorf("%s: %q", name, o.Error)
		}
	}
	if len(stale.OSDMap.OSDs) != 0 || len(stale.PGs.Pools) != 0 || stale.Balancer.Active {
		t.Error("stale components kept their data")
	}

	future := servable(&st, observed.Add(-10*time.Second), 5*time.Second, 30*time.Second)
	if future.OSDMap.Error == "" {
		t.Error("an observation from the future was served")
	}

	none := servable(nil, time.Now(), 5*time.Second, 30*time.Second)
	for name, o := range none.Components() {
		if o.Error == "" {
			t.Errorf("%s served without any observation", name)
		}
	}

	// Individual host ok-to-stop entries older than maxAge lose their data
	// even if later hosts in the same loop are still fresh.
	perHost := st
	perHost.OKToStop.Hosts = slices.Clone(st.OKToStop.Hosts)
	perHost.OKToStop.Hosts[0].StartedAt = observed.Add(-35 * time.Second)
	perHost.OKToStop.Hosts[0].ObservedAt = observed.Add(-32 * time.Second)
	mixed := servable(&perHost, observed.Add(time.Second), 5*time.Second, 30*time.Second)
	if mixed.OKToStop.Error != "" {
		t.Fatalf("component error %q, want per-host staleness only", mixed.OKToStop.Error)
	}
	if !strings.Contains(mixed.OKToStop.Hosts[0].Error, "older than 30s") || mixed.OKToStop.Hosts[0].OKToStop {
		t.Errorf("stale host-0 not dropped: %+v", mixed.OKToStop.Hosts[0])
	}
	if mixed.OKToStop.Hosts[1].Error != "" || !mixed.OKToStop.Hosts[1].OKToStop {
		t.Errorf("fresh host-1 should remain usable: %+v", mixed.OKToStop.Hosts[1])
	}
}

// TestObserverCommandsMatchTheCaps keeps observe.py, the CephClient caps,
// and the parser's command list in step: every command the observer sends
// is granted, every grant is used, and nothing else appears.
func TestObserverCommandsMatchTheCaps(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("..", "..", "deploy", "ceph-actuator", "cephclient", "cephclient.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	var cc struct {
		Spec struct {
			Caps map[string]string `json:"caps"`
		} `json:"spec"`
	}
	if err := yaml.Unmarshal(raw, &cc); err != nil {
		t.Fatal(err)
	}
	if len(cc.Spec.Caps) != 1 || cc.Spec.Caps["mon"] == "" {
		t.Fatalf("caps %v: want mon caps only", cc.Spec.Caps)
	}
	var granted []string
	for _, g := range strings.Split(cc.Spec.Caps["mon"], ",") {
		m := regexp.MustCompile(`^allow command "([a-z -]+)"( with detail=detail)?$`).FindStringSubmatch(strings.TrimSpace(g))
		if m == nil {
			t.Fatalf("unexpected grant %q", g)
		}
		granted = append(granted, m[1])
	}
	sort.Strings(granted)

	var sent []string
	for _, m := range regexp.MustCompile(`"prefix": "([^"]+)"`).FindAllStringSubmatch(observeSource, -1) {
		if !slices.Contains(sent, m[1]) {
			sent = append(sent, m[1])
		}
	}
	sort.Strings(sent)
	if !slices.Equal(sent, granted) {
		t.Fatalf("observe.py sends %v, the caps grant %v", sent, granted)
	}
	for _, forbidden := range []string{"mgr_command", "osd_command", "pg_command", "ioctx", "open_ioctx", "conf_read_file()"} {
		if strings.Contains(observeSource, forbidden) {
			t.Errorf("observe.py uses %s", forbidden)
		}
	}
	if strings.Count(observeSource, "mon_command(") != 1 {
		t.Error("observe.py must send commands only through mon()")
	}
	if !strings.Contains(cc.Spec.Caps["mon"], `allow command "health" with detail=detail`) {
		t.Error("health must be granted only with the typed detail argument")
	}
}

func TestParseHostOKToStopSyntheticJSON(t *testing.T) {
	intPtr := func(v int) *int { return &v }
	strPtr := func(s string) *string { return &s }
	obs := cephstatus.Observation{
		StartedAt:  time.Date(2026, 12, 26, 12, 0, 0, 0, time.UTC),
		ObservedAt: time.Date(2026, 12, 26, 12, 0, 1, 0, time.UTC),
	}

	// Synthetic JSON fixtures matching Ceph v19.2.3 src/mgr/DaemonServer.h:offline_pg_report::dump.
	// Real recorded Ceph v19.2.3 payloads live in testdata/squid-19.2.3-{base,oktostop-ebusy}.json.
	const (
		okJSON     = `{"ok_to_stop":true,"osds":[2,3],"num_ok_pgs":64,"num_not_ok_pgs":0,"ok_become_degraded":["1.0","2.3"]}` + "\n"
		notOKJSON  = `{"ok_to_stop":false,"osds":[2,3],"num_ok_pgs":60,"num_not_ok_pgs":4,"bad_become_inactive":["1.3f","2.12","2.18","3.5a"],"ok_become_degraded":["1.0"]}` + "\n"
		eagainJSON = `{"ok_to_stop":false,"osds":[2,3],"num_ok_pgs":60,"num_not_ok_pgs":0,"unknown_pgs":["1.a"]}` + "\n"
	)

	t.Run("ok (ret 0)", func(t *testing.T) {
		got := parseHostOKToStop("cp-2", []int64{2, 3}, []int64{2, 3}, obs, rawResult{Name: "osd-ok-to-stop", Ret: intPtr(0), Out: strPtr(okJSON)})
		if got.Error != "" || !got.OKToStop || got.NumOKPGs != 64 || got.NumNotOKPGs != 0 || !slices.Equal(got.OSDs, []int64{2, 3}) || len(got.AffectedPGs) != 0 || got.Observation != obs {
			t.Fatalf("unexpected result: %+v", got)
		}
	})

	t.Run("not ok (ret -EBUSY)", func(t *testing.T) {
		got := parseHostOKToStop("cp-2", []int64{2, 3}, []int64{2, 3}, obs, rawResult{
			Name: "osd-ok-to-stop",
			Ret:  intPtr(cephErrnoEBUSY),
			Outs: "unsafe to stop osd(s) at this time (4 PGs are or would become offline)",
			Out:  strPtr(notOKJSON),
		})
		if got.Error != "" || got.OKToStop || got.NumOKPGs != 60 || got.NumNotOKPGs != 4 || got.Observation != obs {
			t.Fatalf("unexpected result: %+v", got)
		}
		if !slices.Equal(got.AffectedPGs, []string{"1.3f", "2.12", "2.18", "3.5a"}) {
			t.Fatalf("affected PGs = %v", got.AffectedPGs)
		}
	})

	t.Run("unknown PGs (ret -EAGAIN) fails closed as error", func(t *testing.T) {
		got := parseHostOKToStop("cp-2", []int64{2, 3}, []int64{2, 3}, obs, rawResult{
			Name: "osd-ok-to-stop",
			Ret:  intPtr(cephErrnoEAGAIN),
			Outs: "1 pgs have unknown state; cannot draw any conclusions",
			Out:  strPtr(eagainJSON),
		})
		if got.OKToStop || !strings.Contains(got.Error, "unknown state") {
			t.Fatalf("expected unknown state error, got %+v", got)
		}
	})

	for _, tc := range []struct {
		name     string
		wantOSDs []int64
		sentOSDs []int64
		raw      rawResult
		wantErr  string
	}{
		{name: "zero OSDs on host", wantOSDs: nil, sentOSDs: nil, raw: rawResult{Name: "osd-ok-to-stop", Ret: intPtr(0), Out: strPtr(okJSON)}, wantErr: "no OSDs"},
		{name: "sent OSDs mismatch", wantOSDs: []int64{2, 3}, sentOSDs: []int64{2}, raw: rawResult{Name: "osd-ok-to-stop", Ret: intPtr(0), Out: strPtr(okJSON)}, wantErr: "sent OSDs"},
		{name: "echoed OSDs mismatch", wantOSDs: []int64{2, 3}, sentOSDs: []int64{2, 3}, raw: rawResult{Name: "osd-ok-to-stop", Ret: intPtr(0), Out: strPtr(`{"ok_to_stop":true,"osds":[2],"num_ok_pgs":1,"num_not_ok_pgs":0}`)}, wantErr: "echoed OSDs"},
		{name: "malformed JSON", wantOSDs: []int64{2, 3}, sentOSDs: []int64{2, 3}, raw: rawResult{Name: "osd-ok-to-stop", Ret: intPtr(0), Out: strPtr(`{"ok_to_stop":`)}, wantErr: "decode"},
		{name: "trailing JSON", wantOSDs: []int64{2, 3}, sentOSDs: []int64{2, 3}, raw: rawResult{Name: "osd-ok-to-stop", Ret: intPtr(0), Out: strPtr(okJSON + "{}")}, wantErr: "trailing"},
		{name: "missing required fields", wantOSDs: []int64{2, 3}, sentOSDs: []int64{2, 3}, raw: rawResult{Name: "osd-ok-to-stop", Ret: intPtr(0), Out: strPtr(`{"ok_to_stop":true}`)}, wantErr: "missing required"},
		{name: "ret 0 disagrees with ok_to_stop false", wantOSDs: []int64{2, 3}, sentOSDs: []int64{2, 3}, raw: rawResult{Name: "osd-ok-to-stop", Ret: intPtr(0), Out: strPtr(notOKJSON)}, wantErr: "disagrees"},
		{name: "ret 0 together with unknown_pgs", wantOSDs: []int64{2, 3}, sentOSDs: []int64{2, 3}, raw: rawResult{Name: "osd-ok-to-stop", Ret: intPtr(0), Out: strPtr(`{"ok_to_stop":true,"osds":[2,3],"num_ok_pgs":60,"num_not_ok_pgs":0,"unknown_pgs":["1.a"]}`)}, wantErr: "unknown state"},
		{name: "monitor empty-body -EAGAIN", wantOSDs: []int64{2, 3}, sentOSDs: []int64{2, 3}, raw: rawResult{Name: "osd-ok-to-stop", Ret: intPtr(cephErrnoEAGAIN), Outs: "hit limit on proxied mgr commands", Out: strPtr("")}, wantErr: "-EAGAIN with empty body"},
		{name: "ret EBUSY disagrees with ok_to_stop true", wantOSDs: []int64{2, 3}, sentOSDs: []int64{2, 3}, raw: rawResult{Name: "osd-ok-to-stop", Ret: intPtr(cephErrnoEBUSY), Out: strPtr(okJSON)}, wantErr: "disagrees"},
		{name: "malformed pgid in bad_become_inactive", wantOSDs: []int64{2, 3}, sentOSDs: []int64{2, 3}, raw: rawResult{Name: "osd-ok-to-stop", Ret: intPtr(cephErrnoEBUSY), Out: strPtr(`{"ok_to_stop":false,"osds":[2,3],"num_ok_pgs":1,"num_not_ok_pgs":1,"bad_become_inactive":["not-a-pg"]}`)}, wantErr: "malformed pgid"},
		{name: "access denied", wantOSDs: []int64{2, 3}, sentOSDs: []int64{2, 3}, raw: rawResult{Name: "osd-ok-to-stop", Ret: intPtr(-13), Outs: "access denied"}, wantErr: "returned -13"},
		{name: "timeout error", wantOSDs: []int64{2, 3}, sentOSDs: []int64{2, 3}, raw: rawResult{Name: "osd-ok-to-stop", Ret: intPtr(-110), Error: "TimedOut: timed out"}, wantErr: "timed out"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := parseHostOKToStop("cp-2", tc.wantOSDs, tc.sentOSDs, obs, tc.raw)
			if got.OKToStop || !strings.Contains(got.Error, tc.wantErr) {
				t.Fatalf("got %+v, want error containing %q", got, tc.wantErr)
			}
		})
	}
}
