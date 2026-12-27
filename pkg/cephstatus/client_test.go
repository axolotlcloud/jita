package cephstatus

import (
	"encoding/json"
	"strings"
	"testing"
	"time"
)

// wire encodes a status as the actuator would and lets f edit the raw JSON.
func wire(t *testing.T, st *Status, f func(map[string]any)) []byte {
	t.Helper()
	st.Schema = Schema
	st.FSID = "6a3d1c9e-0b5f-4e2a-9c7d-1f2e3d4c5b6a"
	st.ServedAt = t0.Add(5 * time.Second)
	st.PollIntervalSeconds, st.MaxAgeSeconds = 5, 30
	b, err := json.Marshal(st)
	if err != nil {
		t.Fatal(err)
	}
	var m map[string]any
	if err := json.Unmarshal(b, &m); err != nil {
		t.Fatal(err)
	}
	if f != nil {
		f(m)
	}
	out, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func decodeClient() *Client {
	return &Client{cfg: ClientConfig{FSID: "6a3d1c9e-0b5f-4e2a-9c7d-1f2e3d4c5b6a", MaxSkew: 30 * time.Second}, now: func() time.Time { return t0.Add(5 * time.Second) }}
}

func obj(m map[string]any, path ...string) map[string]any {
	for _, p := range path {
		m = m[p].(map[string]any)
	}
	return m
}

func TestDecodeRequiresCompleteComponents(t *testing.T) {
	c := decodeClient()
	st, err := c.decode(wire(t, twoHosts(), nil))
	if err != nil {
		t.Fatalf("a complete response: %v", err)
	}
	lim := lim()
	if o := EvaluatePGs(st, true, lim); o.Result != Pass {
		t.Fatalf("a complete response through the wire: %+v", o)
	}
	if _, o := EvaluateNoout(st, "h0", false, lim); o.Result != Pass {
		t.Fatalf("a complete response through the wire: %+v", o)
	}

	for name, edit := range map[string]func(map[string]any){
		"omitted OSD map pools":   func(m map[string]any) { delete(obj(m, "osdMap"), "pools") },
		"empty pool inventory":    func(m map[string]any) { obj(m, "osdMap")["pools"] = []any{} },
		"omitted PG pools":        func(m map[string]any) { delete(obj(m, "pgs"), "pools") },
		"null PG pools":           func(m map[string]any) { obj(m, "pgs")["pools"] = nil },
		"omitted cluster flags":   func(m map[string]any) { delete(obj(m, "osdMap"), "flags") },
		"omitted bucket flags":    func(m map[string]any) { delete(obj(m, "osdMap"), "crushNodeFlags") },
		"omitted class flags":     func(m map[string]any) { delete(obj(m, "osdMap"), "deviceClassFlags") },
		"omitted OSDs":            func(m map[string]any) { delete(obj(m, "osdMap"), "osds") },
		"an OSD without state":    func(m map[string]any) { delete(obj(m, "osdMap")["osds"].([]any)[0].(map[string]any), "state") },
		"omitted buckets":         func(m map[string]any) { delete(obj(m, "osdMap"), "buckets") },
		"omitted acting groups":   func(m map[string]any) { delete(obj(m, "pgs")["pools"].([]any)[0].(map[string]any), "groups") },
		"omitted serving mgr":     func(m map[string]any) { delete(obj(m, "pgs"), "servedBy") },
		"omitted quorum names":    func(m map[string]any) { delete(obj(m, "monitors"), "quorumNames") },
		"omitted health checks":   func(m map[string]any) { delete(obj(m, "health"), "checks") },
		"omitted mgr standbys":    func(m map[string]any) { delete(obj(m, "mgrMap"), "standbys") },
		"an unknown field":        func(m map[string]any) { obj(m, "pgs")["extra"] = 1 },
		"a longer maximum age":    func(m map[string]any) { m["maxAgeSeconds"] = 300 },
		"no OSD map epoch":        func(m map[string]any) { delete(obj(m, "osdMap"), "epoch") },
		"a balancer without mode": func(m map[string]any) { delete(obj(m, "balancer"), "mode") },
		"omitted okToStop hosts":  func(m map[string]any) { delete(obj(m, "okToStop"), "hosts") },
		"empty okToStop hosts":    func(m map[string]any) { obj(m, "okToStop")["hosts"] = []any{} },
		"omitted okToStop mgr":    func(m map[string]any) { delete(obj(m, "okToStop"), "servedBy") },
		"omitted host osds":       func(m map[string]any) { delete(obj(m, "okToStop")["hosts"].([]any)[0].(map[string]any), "osds") },
		"omitted affectedPGs":     func(m map[string]any) { delete(obj(m, "okToStop")["hosts"].([]any)[0].(map[string]any), "affectedPGs") },
		"okToStop true with err": func(m map[string]any) {
			obj(m, "okToStop")["hosts"].([]any)[0].(map[string]any)["error"] = "timeout"
		},
		"okToStop false no pgs": func(m map[string]any) {
			obj(m, "okToStop")["hosts"].([]any)[0].(map[string]any)["okToStop"] = false
		},
		"okToStop host missing observedAt": func(m map[string]any) {
			delete(obj(m, "okToStop")["hosts"].([]any)[0].(map[string]any), "observedAt")
		},
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := c.decode(wire(t, twoHosts(), edit)); err == nil {
				t.Fatal("accepted")
			}
		})
	}

	t.Run("an errored component carries no data and passes nothing", func(t *testing.T) {
		st, err := c.decode(wire(t, twoHosts(), func(m map[string]any) {
			m["pgs"] = map[string]any{"error": "pg dump: pg_ready is false"}
		}))
		if err != nil {
			t.Fatal(err)
		}
		if o := EvaluatePGs(st, false, lim); o.Result != Unknown || !strings.Contains(o.Message, "pg_ready") {
			t.Fatalf("%+v", o)
		}
	})
}
