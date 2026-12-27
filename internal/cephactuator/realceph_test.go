package cephactuator

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes/fake"
	"sigs.k8s.io/yaml"

	"github.com/axolotlcloud/jita/pkg/cephstatus"
)

var updateFixtures = flag.Bool("update-fixtures", os.Getenv("JITA_CEPH_UPDATE_FIXTURES") == "1", "record real Ceph v19.2.3 envelopes into testdata/")

// The caps harness runs against a real Ceph v19.2.3 cluster started by
// hack/ceph-harness/run.sh, which sets these variables. Without them the
// test is skipped.
const (
	envHarnessDir    = "JITA_CEPH_HARNESS_DIR"
	envHarnessPython = "JITA_CEPH_HARNESS_PYTHON"
	envHarnessPort   = "JITA_CEPH_HARNESS_MON_PORT"
)

type harness struct {
	t       *testing.T
	dir     string
	python  string
	port    int
	keyring string
	fsid    string
}

func newHarness(t *testing.T) *harness {
	t.Helper()
	dir := os.Getenv(envHarnessDir)
	if dir == "" {
		t.Skipf("%s is not set; run hack/ceph-harness/run.sh for the Ceph v19.2.3 caps harness", envHarnessDir)
	}
	port, err := strconv.Atoi(os.Getenv(envHarnessPort))
	if err != nil {
		t.Fatalf("%s: %v", envHarnessPort, err)
	}
	h := &harness{t: t, dir: dir, python: os.Getenv(envHarnessPython), port: port, keyring: filepath.Join(dir, "jita-observe.keyring")}
	var st struct {
		FSID string `json:"fsid"`
	}
	h.adminJSON(&st, "status")
	h.fsid = st.FSID
	return h
}

// admin runs the ceph CLI as client.admin. It is only the test's own view of
// the cluster; the actuator never uses it.
func (h *harness) admin(args ...string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	full := append([]string{"-c", filepath.Join(h.dir, "ceph.conf"), "--connect-timeout", "20"}, args...)
	return exec.CommandContext(ctx, "ceph", full...).Output()
}

func (h *harness) mustAdmin(args ...string) []byte {
	h.t.Helper()
	out, err := h.admin(args...)
	if err != nil {
		var stderr string
		var ee *exec.ExitError
		if errors.As(err, &ee) {
			stderr = string(ee.Stderr)
		}
		h.t.Fatalf("ceph %s: %v: %s", strings.Join(args, " "), err, stderr)
	}
	return out
}

func (h *harness) adminJSON(v any, args ...string) {
	h.t.Helper()
	out := h.mustAdmin(append(args, "-f", "json")...)
	if err := json.Unmarshal(out, v); err != nil {
		h.t.Fatalf("ceph %s: decode: %v", strings.Join(args, " "), err)
	}
}

func (h *harness) runner(commandTimeout time.Duration) *Runner {
	okTimeout := 2 * commandTimeout
	return &Runner{
		Python:          h.python,
		User:            "jita-observe",
		Keyring:         h.keyring,
		CommandTimeout:  commandTimeout,
		OKToStopTimeout: okTimeout,
		CycleTimeout:    10*commandTimeout + okTimeout + 5*time.Second,
		MaxOutputBytes:  64 << 20,
	}
}

func (h *harness) observeRaw() (*envelope, cephstatus.Status) {
	h.t.Helper()
	monHost := "[v2:127.0.0.1:" + strconv.Itoa(h.port) + "]"
	start := time.Now().UTC()
	env, stderr, err := h.runner(10*time.Second).Observe(context.Background(), monHost)
	end := time.Now().UTC()
	if err != nil {
		h.t.Fatalf("observe: %v: %s", err, stderr)
	}
	return env, buildStatus(env, start, end, h.fsid)
}

func writeRecordedFixture(t *testing.T, name string, src *envelope) {
	t.Helper()
	raw, err := json.Marshal(src)
	if err != nil {
		t.Fatal(err)
	}
	var env envelope
	if err := json.Unmarshal(raw, &env); err != nil {
		t.Fatal(err)
	}
	// Drop available_modules from mgr dump outputs to keep fixtures compact;
	// the parser ignores that field.
	for i := range env.Results {
		if (env.Results[i].Name == "mgr-dump-before" || env.Results[i].Name == "mgr-dump-after") && env.Results[i].Out != nil {
			var doc map[string]any
			if err := json.Unmarshal([]byte(*env.Results[i].Out), &doc); err == nil {
				delete(doc, "available_modules")
				if b, err := json.Marshal(doc); err == nil {
					s := string(b)
					env.Results[i].Out = &s
				}
			}
		}
	}
	pretty, err := json.MarshalIndent(&env, "", " ")
	if err != nil {
		t.Fatal(err)
	}
	pretty = append(pretty, '\n')
	if err := os.WriteFile(filepath.Join("testdata", name), pretty, 0o600); err != nil {
		t.Fatal(err)
	}
	t.Logf("wrote recorded fixture testdata/%s (%d bytes)", name, len(pretty))
}

func (h *harness) poller(fsid string, commandTimeout time.Duration) *Poller {
	kube := fake.NewClientset(&corev1.ConfigMap{
		ObjectMeta: metav1.ObjectMeta{Namespace: "rook-ceph", Name: "rook-ceph-mon-endpoints"},
		Data:       map[string]string{"data": "a=127.0.0.1:6789"},
	})
	return &Poller{
		Runner:             h.runner(commandTimeout),
		Kube:               kube,
		EndpointsNamespace: "rook-ceph",
		EndpointsName:      "rook-ceph-mon-endpoints",
		MonPort:            h.port,
		FSID:               fsid,
		Interval:           MinPollInterval,
		Log:                slog.New(slog.NewTextHandler(io.Discard, nil)),
		// The harness tests Ceph; the guard check is tested in envtest.
		Guard: func(context.Context) error { return nil },
	}
}

func (h *harness) cycle() cephstatus.Status {
	h.t.Helper()
	return h.poller(h.fsid, 10*time.Second).Cycle(context.Background())
}

func (h *harness) cleanCycle() cephstatus.Status {
	h.t.Helper()
	st := h.cycle()
	if st.Cycle.Error != "" {
		h.t.Fatalf("cycle failed: %s", st.Cycle.Error)
	}
	for name, o := range st.Components() {
		if o.Error != "" {
			h.t.Fatalf("component %s failed: %s", name, o.Error)
		}
	}
	return st
}

// declaredCaps reads the caps from the shipped CephClient manifest, so the
// harness tests exactly what Rook will apply.
func declaredCaps(t *testing.T) map[string]string {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("..", "..", "deploy", "ceph-actuator", "cephclient", "cephclient.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	var cc struct {
		APIVersion string `json:"apiVersion"`
		Kind       string `json:"kind"`
		Metadata   struct {
			Name      string            `json:"name"`
			Namespace string            `json:"namespace"`
			Labels    map[string]string `json:"labels"`
		} `json:"metadata"`
		Spec struct {
			RemoveSecret bool              `json:"removeSecret"`
			Caps         map[string]string `json:"caps"`
		} `json:"spec"`
	}
	if err := yaml.UnmarshalStrict(raw, &cc); err != nil {
		t.Fatalf("decode CephClient: %v", err)
	}
	if cc.APIVersion != "ceph.rook.io/v1" || cc.Kind != "CephClient" || cc.Metadata.Name != "jita-observe" || !cc.Spec.RemoveSecret {
		t.Fatalf("CephClient must be jita-observe with removeSecret: true, got %q %t", cc.Metadata.Name, cc.Spec.RemoveSecret)
	}
	return cc.Spec.Caps
}

func TestRealCeph(t *testing.T) {
	h := newHarness(t)
	caps := declaredCaps(t)

	t.Run("the user has exactly the declared caps", func(t *testing.T) {
		if keys := slices.Sorted(func(yield func(string) bool) {
			for k := range caps {
				if !yield(k) {
					return
				}
			}
		}); !slices.Equal(keys, []string{"mon"}) {
			t.Fatalf("declared caps for %v; the read-only user must have mon caps only", keys)
		}
		// What Rook does: create the user, or set its caps to exactly these.
		_, _ = h.admin("auth", "rm", "client.jita-observe")
		args := []string{"auth", "get-or-create", "client.jita-observe"}
		for k, v := range caps {
			args = append(args, k, v)
		}
		h.mustAdmin(append(args, "-o", h.keyring)...)
		var live []struct {
			Entity string            `json:"entity"`
			Caps   map[string]string `json:"caps"`
		}
		h.adminJSON(&live, "auth", "get", "client.jita-observe")
		if len(live) != 1 || live[0].Entity != "client.jita-observe" {
			t.Fatalf("auth get returned %d entries", len(live))
		}
		if fmt.Sprint(live[0].Caps) != fmt.Sprint(caps) {
			t.Fatalf("live caps %v differ from the declared %v", live[0].Caps, caps)
		}
	})

	t.Run("positive controls agree with ceph -s, osd dump, and osd tree on three runs", func(t *testing.T) {
		for run := 1; run <= 3; run++ {
			// An OSDMap change (the mgr creating its pool, the balancer)
			// leaves rows at the old epoch for a few seconds, which is
			// Unknown by design; let them catch up, then require Pass.
			var env *envelope
			var st cephstatus.Status
			var o cephstatus.Outcome
			deadline := time.Now().Add(30 * time.Second)
			for {
				env, st = h.observeRaw()
				if st.Cycle.Error != "" {
					t.Fatalf("cycle failed: %s", st.Cycle.Error)
				}
				for name, c := range st.Components() {
					if c.Error != "" {
						t.Fatalf("component %s failed: %s", name, c.Error)
					}
				}
				lim := cephstatus.Limits{Now: time.Now(), MaxAge: 30 * time.Second, Skew: 2 * time.Second}
				if o = cephstatus.EvaluatePGs(&st, true, lim); o.Result != cephstatus.Unknown || time.Now().After(deadline) {
					break
				}
				time.Sleep(time.Second)
			}
			if o.Result != cephstatus.Pass {
				t.Fatalf("run %d: PGs: %+v", run, o)
			}
			if run == 1 && *updateFixtures {
				writeRecordedFixture(t, "squid-19.2.3-base.json", env)
			}
			checkAgainstAdmin(t, h, &st)
			lim := cephstatus.Limits{Now: time.Now(), MaxAge: 30 * time.Second, Skew: 2 * time.Second}
			if o := cephstatus.EvaluateQuorum(&st, lim); o.Result != cephstatus.Pass {
				t.Fatalf("run %d: quorum: %+v", run, o)
			}
			if _, o := cephstatus.EvaluateNoout(&st, "harness-host-0", false, lim); o.Result != cephstatus.Pass {
				t.Fatalf("run %d: noout: %+v", run, o)
			}
			if _, err := cephstatus.ObserveBalancer(&st, lim); err != nil {
				t.Fatalf("run %d: balancer: %v", run, err)
			}
			for _, host := range []string{"harness-host-0", "harness-host-1", "harness-host-2"} {
				if o := cephstatus.EvaluatePools(&st, host, []string{".mgr", "harness"}, 3, lim); o.Result != cephstatus.Pass {
					t.Fatalf("run %d: pools/ok-to-stop for %s: %+v", run, host, o)
				}
			}
			if o := cephstatus.EvaluatePools(&st, "no-such-host", []string{".mgr", "harness"}, 3, lim); o.Result != cephstatus.Unknown {
				t.Fatalf("run %d: unknown host must be Unknown, got %+v", run, o)
			}
			time.Sleep(time.Second)
		}
		// On a size=3, min_size=2 cluster, stopping one host passes (verified above),
		// while stopping two OSDs from different hosts must be refused with -EBUSY
		// and non-empty bad_become_inactive.
		twoRes := h.probe(t, []map[string]any{
			{"prefix": "osd ok-to-stop", "ids": []string{"0", "1"}, "format": "json"},
		})
		r := twoRes[0]
		if r.Ret == nil || *r.Ret != cephErrnoEBUSY || r.Out == nil {
			t.Fatalf("stopping osd.0 and osd.1 together: want -EBUSY (%d) with JSON, got ret=%v outs=%q err=%q", cephErrnoEBUSY, r.Ret, r.Outs, r.Error)
		}
		var body rawOKToStop
		if err := json.Unmarshal([]byte(*r.Out), &body); err != nil {
			t.Fatalf("decode two-OSD ok-to-stop: %v (%s)", err, *r.Out)
		}
		if body.OKToStop == nil || *body.OKToStop || body.NumNotOKPGs == nil || *body.NumNotOKPGs == 0 || len(body.BadBecomeInactive) == 0 {
			t.Fatalf("stopping osd.0 and osd.1 together: unexpected body %+v", body)
		}
	})

	t.Run("every write and every read outside the caps is denied with EACCES", func(t *testing.T) {
		denied := deniedCommands()
		results := h.probe(t, denied)
		for i, r := range results {
			cmd := denied[i]
			if r.Ret == nil || *r.Ret != -13 || !strings.Contains(r.Outs, "access denied") {
				ret := "none"
				if r.Ret != nil {
					ret = strconv.Itoa(*r.Ret)
				}
				t.Errorf("%v: want EACCES (-13, access denied), got ret %s outs %q error %q; a timeout or other error is inconclusive, not a pass", cmd, ret, r.Outs, r.Error)
			}
		}
		// Attribute each denial: the monitor logs it on its audit channel
		// against this entity. (`log last` keeps too few entries to rely on.)
		monLog, err := os.ReadFile(filepath.Join(h.dir, "log", "mon.a.log"))
		if err != nil {
			t.Fatal(err)
		}
		var lines []string
		capDenials := 0
		for _, l := range strings.Split(string(monLog), "\n") {
			if strings.Contains(l, "log_channel(audit)") && strings.Contains(l, "entity='client.jita-observe'") && strings.HasSuffix(l, "access denied") {
				lines = append(lines, l)
			}
			// Monitor::handle_command logs this when _allowed_command
			// refuses, for every command.
			if strings.HasSuffix(l, "handle_command access denied") {
				capDenials++
			}
		}
		if capDenials < len(denied) {
			t.Errorf("the monitor logged %d cap denials for %d denied commands", capDenials, len(denied))
		}
		for _, cmd := range denied {
			// Squid deliberately leaves denied config set and config-key
			// set out of the audit channel, so their values aren't logged;
			// the cap-denial count above covers them.
			if cmd["prefix"] == "config set" || cmd["prefix"] == "config-key set" {
				continue
			}
			want := fmt.Sprintf(`"prefix": %q`, cmd["prefix"])
			if !slices.ContainsFunc(lines, func(l string) bool { return strings.Contains(l, want) }) {
				t.Errorf("%v: no audit record of the denial for client.jita-observe", cmd)
			}
		}
		// Nothing changed.
		st := h.cleanCycle()
		if slices.Contains(st.OSDMap.Flags, "noout") || len(st.OSDMap.CrushNodeFlags) != 0 || len(st.OSDMap.DeviceClassFlags) != 0 {
			t.Errorf("flags changed: %v %v %v", st.OSDMap.Flags, st.OSDMap.CrushNodeFlags, st.OSDMap.DeviceClassFlags)
		}
		if !st.Balancer.Active {
			t.Error("the balancer was turned off")
		}
		var live []struct {
			Caps map[string]string `json:"caps"`
		}
		h.adminJSON(&live, "auth", "get", "client.jita-observe")
		if len(live) != 1 || fmt.Sprint(live[0].Caps) != fmt.Sprint(caps) {
			t.Errorf("caps changed: %v", live)
		}
		if _, err := h.admin("auth", "get", "client.jita-evil"); err == nil {
			t.Error("client.jita-evil exists")
		}
	})

	t.Run("a session to the wrong cluster fails every component", func(t *testing.T) {
		st := h.poller("6a3d1c9e-0b5f-4e2a-9c7d-1f2e3d4c5b6a", 10*time.Second).Cycle(context.Background())
		if !strings.Contains(st.Cycle.Error, "is not the configured") || st.FSID != "" {
			t.Fatalf("cycle error %q, fsid %q", st.Cycle.Error, st.FSID)
		}
		for name, o := range st.Components() {
			if o.Error == "" {
				t.Errorf("component %s has data despite the fsid mismatch", name)
			}
		}
	})

	t.Run("noout at every scope is seen and only the target host bucket passes", func(t *testing.T) {
		lim := func() cephstatus.Limits {
			return cephstatus.Limits{Now: time.Now(), MaxAge: 30 * time.Second, Skew: 2 * time.Second}
		}
		check := func(target string, allow bool, wantScope cephstatus.NooutScope, want cephstatus.Result) {
			t.Helper()
			st := h.cleanCycle()
			scope, o := cephstatus.EvaluateNoout(&st, target, allow, lim())
			if scope != wantScope || o.Result != want {
				t.Fatalf("target %s allow %t: got %s %+v, want %s %s", target, allow, scope, o, wantScope, want)
			}
		}
		check("harness-host-1", true, cephstatus.NooutNone, cephstatus.Pass)

		h.mustAdmin("osd", "set-group", "noout", "harness-host-1")
		check("harness-host-1", true, cephstatus.NooutTargetHost, cephstatus.Pass)
		check("harness-host-1", false, cephstatus.NooutTargetHost, cephstatus.Fail)
		check("harness-host-0", true, cephstatus.NooutOther, cephstatus.Fail)
		check("no-such-host", true, cephstatus.NooutUnknown, cephstatus.Unknown)

		h.mustAdmin("osd", "add-noout", "osd.1")
		check("harness-host-1", true, cephstatus.NooutOther, cephstatus.Fail)
		h.mustAdmin("osd", "rm-noout", "osd.1")

		h.mustAdmin("osd", "set-group", "noout", "hdd")
		check("harness-host-1", true, cephstatus.NooutOther, cephstatus.Fail)
		h.mustAdmin("osd", "unset-group", "noout", "hdd")

		h.mustAdmin("osd", "set", "noout")
		check("harness-host-1", true, cephstatus.NooutOther, cephstatus.Fail)
		h.mustAdmin("osd", "unset", "noout")

		h.mustAdmin("osd", "unset-group", "noout", "harness-host-1")
		check("harness-host-1", false, cephstatus.NooutNone, cephstatus.Pass)

		if *updateFixtures {
			// Capture the multi-scope flags fixture right after mutating the
			// OSDMap so PG rows still carry the prior epoch.
			h.mustAdmin("osd", "set", "nodown")
			h.mustAdmin("osd", "set-group", "noout", "harness-host-1")
			h.mustAdmin("osd", "set-group", "noout", "hdd")
			h.mustAdmin("osd", "add-noout", "osd.2")
			env, st := h.observeRaw()
			if st.Cycle.Error != "" || st.OSDMap.Error != "" || st.OKToStop.Error != "" {
				t.Fatalf("flags fixture capture failed: cycle=%q osdMap=%q okToStop=%q", st.Cycle.Error, st.OSDMap.Error, st.OKToStop.Error)
			}
			writeRecordedFixture(t, "squid-19.2.3-flags.json", env)
			h.mustAdmin("osd", "rm-noout", "osd.2")
			h.mustAdmin("osd", "unset-group", "noout", "hdd")
			h.mustAdmin("osd", "unset-group", "noout", "harness-host-1")
			h.mustAdmin("osd", "unset", "nodown")
		}
	})

	t.Run("PG rows from before a placement change never pass, with every OSD up", func(t *testing.T) {
		h.cleanCycle()
		h.mustAdmin("osd", "crush", "reweight", "osd.0", "0.00005")
		defer h.mustAdmin("osd", "crush", "reweight", "osd.0", "0.0002")
		lim := func() cephstatus.Limits {
			return cephstatus.Limits{Now: time.Now(), MaxAge: 30 * time.Second, Skew: 2 * time.Second}
		}
		deadline := time.Now().Add(90 * time.Second)
		sawStale := false
		for {
			st := h.cycle()
			stale := false
			for _, p := range st.PGs.Pools {
				for _, g := range p.Groups {
					if g.MinReportedEpoch != st.OSDMap.Epoch || g.MaxReportedEpoch != st.OSDMap.Epoch {
						stale = true
					}
				}
			}
			for _, o := range st.OSDMap.OSDs {
				if !o.Up {
					t.Fatalf("osd.%d went down; this test needs every OSD up", o.ID)
				}
			}
			o := cephstatus.EvaluatePGs(&st, false, lim())
			if stale && o.Result != cephstatus.Unknown {
				t.Fatalf("rows not at OSD map epoch %d gave %+v", st.OSDMap.Epoch, o)
			}
			sawStale = sawStale || stale
			if !stale && st.OSDMap.Error == "" && st.PGs.Error == "" && o.Result != cephstatus.Unknown {
				t.Logf("after the reweight: %s (saw rows predating the change: %t)", o.Message, sawStale)
				return
			}
			if time.Now().After(deadline) {
				t.Fatalf("no decided PG result after the reweight: %+v", o)
			}
			time.Sleep(time.Second)
		}
	})

	t.Run("an mgr failover changes the serving mgr and never mixes maps", func(t *testing.T) {
		before := h.cleanCycle()
		h.mustAdmin("mgr", "fail", before.MgrMap.ActiveName)
		deadline := time.Now().Add(90 * time.Second)
		sawGap := false
		for {
			st := h.cycle()
			if st.Cycle.Error != "" {
				t.Fatalf("cycle failed: %s", st.Cycle.Error)
			}
			for _, sb := range []*cephstatus.ServedBy{st.PGs.ServedBy, st.Balancer.ServedBy, st.OKToStop.ServedBy} {
				if sb != nil && (st.MgrMap.Error != "" || sb.ActiveGID != st.MgrMap.ActiveGID || sb.MgrEpoch != st.MgrMap.Epoch) {
					t.Fatalf("mgr-served data from gid %d epoch %d, mgr map gid %d epoch %d", sb.ActiveGID, sb.MgrEpoch, st.MgrMap.ActiveGID, st.MgrMap.Epoch)
				}
			}
			if st.PGs.Error != "" {
				sawGap = true
				lim := cephstatus.Limits{Now: time.Now(), MaxAge: 30 * time.Second, Skew: 2 * time.Second}
				if o := cephstatus.EvaluatePGs(&st, false, lim); o.Result != cephstatus.Unknown {
					t.Fatalf("PGs unavailable (%s) but the gate is %s", st.PGs.Error, o.Result)
				}
			}
			if st.MgrMap.Error == "" && st.MgrMap.ActiveGID != before.MgrMap.ActiveGID && st.PGs.Error == "" && st.Balancer.Error == "" && st.OKToStop.Error == "" {
				t.Logf("mgr gid %d -> %d; saw a gap without PG data: %t", before.MgrMap.ActiveGID, st.MgrMap.ActiveGID, sawGap)
				break
			}
			if time.Now().After(deadline) {
				t.Fatalf("no stable new mgr: map %+v pgs %q balancer %q", st.MgrMap, st.PGs.Error, st.Balancer.Error)
			}
			time.Sleep(2 * time.Second)
		}
	})

	t.Run("an mgr failover inside the bracket leaves no mgr-served data", func(t *testing.T) {
		before := h.cleanCycle()
		ceph, err := exec.LookPath("ceph")
		if err != nil {
			t.Fatal(err)
		}
		// The production observer, with client.admin failing the active mgr
		// right after the first mgr dump.
		anchor := `results.append(mon(cluster, "mgr-dump-before", {"prefix": "mgr dump", "format": "json"}, timeout))`
		if !strings.Contains(observeSource, anchor) {
			t.Fatal("observe.py changed; update the injection point")
		}
		inject := fmt.Sprintf("%s\n    __import__('subprocess').run([%q, '-c', %q, 'mgr', 'fail', %q], check=True)\n    __import__('time').sleep(3)",
			anchor, ceph, filepath.Join(h.dir, "ceph.conf"), before.MgrMap.ActiveName)
		program := strings.Replace(observeSource, anchor, inject, 1)
		in, _ := json.Marshal(observerInput{User: "jita-observe", Keyring: h.keyring, MonHost: "[v2:127.0.0.1:" + strconv.Itoa(h.port) + "]", Timeout: 10})
		r := h.runner(10 * time.Second)
		start := time.Now().UTC()
		out, stderr, err := r.run(context.Background(), program, in)
		if err != nil {
			t.Fatalf("%v: %s", err, stderr)
		}
		var env envelope
		if err := json.Unmarshal(out, &env); err != nil {
			t.Fatal(err)
		}
		st := buildStatus(&env, start, time.Now().UTC(), h.fsid)
		if st.PGs.Error == "" || st.Balancer.Error == "" || st.OKToStop.Error == "" {
			t.Fatalf("mgr-served data survived a failover inside the bracket: pgs %+v balancer %+v okToStop %+v", st.PGs.ServedBy, st.Balancer.ServedBy, st.OKToStop.ServedBy)
		}
		t.Logf("pgs: %s", st.PGs.Error)
		deadline := time.Now().Add(90 * time.Second)
		for h.cycle().PGs.Error != "" {
			if time.Now().After(deadline) {
				t.Fatal("no PG data after the failover settled")
			}
			time.Sleep(2 * time.Second)
		}
	})

	t.Run("deleting the CephX user fails the next cycle", func(t *testing.T) {
		h.cleanCycle()
		h.mustAdmin("auth", "rm", "client.jita-observe")
		st := h.cycle()
		if st.Cycle.Error == "" || st.FSID != "" {
			t.Fatalf("a cycle succeeded after auth rm: %+v", st.Cycle)
		}
		args := []string{"auth", "get-or-create", "client.jita-observe"}
		for k, v := range caps {
			args = append(args, k, v)
		}
		h.mustAdmin(append(args, "-o", h.keyring)...)
		h.cleanCycle()
	})

	t.Run("a hung monitor makes results stale and the gates Unknown", func(t *testing.T) {
		good := h.cleanCycle()
		pid := h.pid("mon.a")
		if err := syscall.Kill(pid, syscall.SIGSTOP); err != nil {
			t.Fatal(err)
		}
		defer func() { _ = syscall.Kill(pid, syscall.SIGCONT) }()

		hung := h.poller(h.fsid, 2*time.Second).Cycle(context.Background())
		if hung.Cycle.Error == "" {
			t.Fatal("a cycle against a stopped monitor succeeded")
		}
		lim := cephstatus.Limits{Now: time.Now(), MaxAge: 30 * time.Second, Skew: 2 * time.Second}
		if o := cephstatus.EvaluatePGs(&hung, false, lim); o.Result != cephstatus.Unknown {
			t.Errorf("PGs gate %s after a failed cycle", o.Result)
		}
		if _, o := cephstatus.EvaluateNoout(&hung, "harness-host-0", true, lim); o.Result != cephstatus.Unknown {
			t.Errorf("noout gate %s after a failed cycle", o.Result)
		}
		// The last good result ages out instead of being served as current.
		later := good.OSDMap.ObservedAt.Add(31 * time.Second)
		served := servable(&good, later, MinPollInterval, 30*time.Second)
		for name, o := range served.Components() {
			if !strings.Contains(o.Error, "older than 30s") {
				t.Errorf("component %s served at +31s: %q", name, o.Error)
			}
		}
		lim.Now = later
		if o := cephstatus.EvaluatePGs(&served, false, lim); o.Result != cephstatus.Unknown {
			t.Errorf("PGs gate %s on stale data", o.Result)
		}

		if err := syscall.Kill(pid, syscall.SIGCONT); err != nil {
			t.Fatal(err)
		}
		deadline := time.Now().Add(60 * time.Second)
		for h.cycle().Cycle.Error != "" {
			if time.Now().After(deadline) {
				t.Fatal("no clean cycle after the monitor resumed")
			}
			time.Sleep(2 * time.Second)
		}
	})

	t.Run("a down OSD and degraded PGs fail the clean gate", func(t *testing.T) {
		pid := h.pid("osd.2")
		if err := syscall.Kill(pid, syscall.SIGKILL); err != nil {
			t.Fatal(err)
		}
		h.mustAdmin("osd", "down", "2")
		deadline := time.Now().Add(60 * time.Second)
		sawUnknown := false
		for {
			env, st := h.observeRaw()
			lim := cephstatus.Limits{Now: time.Now(), MaxAge: 30 * time.Second, Skew: 2 * time.Second}
			// With osd.2 gone, no cycle may pass either PG gate, whatever
			// the mgr's rows still say.
			active, clean := cephstatus.EvaluatePGs(&st, false, lim), cephstatus.EvaluatePGs(&st, true, lim)
			if clean.Result == cephstatus.Pass {
				t.Fatalf("the clean gate passed with osd.2 down: %s", clean.Message)
			}
			if clean.Result == cephstatus.Unknown || active.Result == cephstatus.Unknown {
				sawUnknown = true
			}
			if st.OSDMap.Error == "" && st.PGs.Error == "" && st.OKToStop.Error == "" {
				i := slices.IndexFunc(st.OSDMap.OSDs, func(o cephstatus.OSD) bool { return o.ID == 2 })
				if i >= 0 && !st.OSDMap.OSDs[i].Up && clean.Result == cephstatus.Fail {
					// With osd.2 down on size=3, min_size=2 pools across 3 hosts,
					// every PG has only 2 surviving copies (on osd.0 and osd.1).
					// Stopping either surviving host would leave 1 < min_size, so
					// BOTH harness-host-0 and harness-host-1 must return -EBUSY
					// with non-empty bad_become_inactive, while the down host
					// harness-host-2 still evaluates cleanly.
					rawByHost := map[string]rawHostOKToStop{}
					for _, hr := range env.OKToStop {
						rawByHost[hr.Host] = hr
					}
					parsedByHost := map[string]cephstatus.HostOKToStop{}
					for _, h := range st.OKToStop.Hosts {
						parsedByHost[h.Host] = h
					}
					for _, host := range []string{"harness-host-0", "harness-host-1"} {
						hr, ok := rawByHost[host]
						if !ok || hr.Ret == nil || *hr.Ret != cephErrnoEBUSY || hr.Out == nil {
							t.Fatalf("%s: want raw -EBUSY (%d) with JSON, got %+v", host, cephErrnoEBUSY, hr)
						}
						var body rawOKToStop
						if err := json.Unmarshal([]byte(*hr.Out), &body); err != nil {
							t.Fatalf("%s: decode raw ok-to-stop: %v", host, err)
						}
						if len(body.BadBecomeInactive) == 0 {
							t.Fatalf("%s: expected non-empty bad_become_inactive, got %s", host, *hr.Out)
						}
						ph := parsedByHost[host]
						if ph.Error != "" || ph.OKToStop || ph.NumNotOKPGs == 0 || len(ph.AffectedPGs) == 0 {
							t.Fatalf("%s: unexpected parsed HostOKToStop %+v", host, ph)
						}
						if o := cephstatus.EvaluatePools(&st, host, []string{".mgr", "harness"}, 3, lim); o.Result != cephstatus.Fail {
							t.Fatalf("%s: EvaluatePools = %+v, want Fail", host, o)
						}
					}
					downHost := parsedByHost["harness-host-2"]
					if downHost.Error != "" || !downHost.OKToStop || downHost.NumOKPGs != 0 || downHost.NumNotOKPGs != 0 {
						t.Fatalf("down host harness-host-2: unexpected parsed HostOKToStop %+v", downHost)
					}
					if o := cephstatus.EvaluatePools(&st, "harness-host-2", []string{".mgr", "harness"}, 3, lim); o.Result != cephstatus.Unknown {
						t.Fatalf("down host harness-host-2 on degraded cluster: EvaluatePools = %+v, want Unknown", o)
					}
					if *updateFixtures {
						writeRecordedFixture(t, "squid-19.2.3-oktostop-ebusy.json", env)
					}
					t.Logf("clean gate: %s (saw rows predating the change: %t); ok-to-stop refused both surviving hosts with -EBUSY", clean.Message, sawUnknown)
					return
				}
			}
			if time.Now().After(deadline) {
				t.Fatalf("osd.2 never showed down with unclean PGs: %+v %+v", st.OSDMap.Observation, st.PGs.Observation)
			}
			time.Sleep(2 * time.Second)
		}
	})
}

func (h *harness) pid(name string) int {
	h.t.Helper()
	raw, err := os.ReadFile(filepath.Join(h.dir, "run", name+".pid"))
	if err != nil {
		h.t.Fatal(err)
	}
	pid, err := strconv.Atoi(strings.TrimSpace(string(raw)))
	if err != nil {
		h.t.Fatal(err)
	}
	return pid
}

// probe sends commands through the observer's own connect() and mon() in
// the same isolated Python process setup the actuator uses.
func (h *harness) probe(t *testing.T, cmds []map[string]any) []rawResult {
	t.Helper()
	src, err := json.Marshal(observeSource)
	if err != nil {
		t.Fatal(err)
	}
	program := `
import json, sys
ns = {"__name__": "jita_observe"}
exec(compile(` + string(src) + `, "observe.py", "exec"), ns)
cfg = json.loads(sys.stdin.read())
cluster = ns["connect"](cfg)
out = []
try:
    for i, cmd in enumerate(cfg["probe"]):
        out.append(ns["mon"](cluster, "probe-%d" % i, cmd, int(cfg["timeout"])))
finally:
    cluster.shutdown()
json.dump(out, sys.stdout)
`
	in, err := json.Marshal(map[string]any{
		"user":     "jita-observe",
		"keyring":  h.keyring,
		"mon_host": "[v2:127.0.0.1:" + strconv.Itoa(h.port) + "]",
		"timeout":  10,
		"probe":    cmds,
	})
	if err != nil {
		t.Fatal(err)
	}
	r := h.runner(10 * time.Second)
	r.CycleTimeout = 10 * time.Minute
	out, stderr, err := r.run(context.Background(), program, in)
	if err != nil {
		t.Fatalf("probe: %v: %s", err, stderr)
	}
	var results []rawResult
	if err := json.Unmarshal(out, &results); err != nil {
		t.Fatalf("probe output: %v", err)
	}
	if len(results) != len(cmds) {
		t.Fatalf("probe returned %d results for %d commands", len(results), len(cmds))
	}
	return results
}

// deniedCommands are the writes the actuator must never be able to make,
// and reads outside its caps (config, keys, logs, full reports).
func deniedCommands() []map[string]any {
	return []map[string]any{
		// Config and config-key, read or write.
		{"prefix": "config dump"},
		{"prefix": "config get", "who": "mgr", "key": "mgr/balancer/sleep_interval"},
		{"prefix": "config set", "who": "mgr", "name": "mgr/balancer/active", "value": "false"},
		{"prefix": "config-key get", "key": "mgr/dashboard/crt"},
		{"prefix": "config-key ls"},
		{"prefix": "config-key set", "key": "jita-harness", "val": "x"},
		// Auth.
		{"prefix": "auth ls"},
		{"prefix": "auth get", "entity": "client.admin"},
		{"prefix": "auth export"},
		{"prefix": "auth print-key", "entity": "client.admin"},
		{"prefix": "auth get-or-create", "entity": "client.jita-evil", "caps": []string{"mon", "allow *"}},
		{"prefix": "auth caps", "entity": "client.jita-observe", "caps": []string{"mon", "allow *"}},
		{"prefix": "auth del", "entity": "client.jita-observe"},
		// OSD flags at every scope, and OSD state.
		{"prefix": "osd set", "key": "noout"},
		{"prefix": "osd unset", "key": "noout"},
		{"prefix": "osd set-group", "flags": "noout", "who": []string{"harness-host-0"}},
		{"prefix": "osd unset-group", "flags": "noout", "who": []string{"harness-host-0"}},
		{"prefix": "osd add-noout", "ids": []string{"0"}},
		{"prefix": "osd rm-noout", "ids": []string{"0"}},
		{"prefix": "osd out", "ids": []string{"0"}},
		{"prefix": "osd down", "ids": []string{"0"}},
		// Pools.
		{"prefix": "osd pool create", "pool": "jita-evil", "pg_num": 8},
		{"prefix": "osd pool delete", "pool": "harness", "pool2": "harness", "yes_i_really_really_mean_it": true},
		{"prefix": "osd pool set", "pool": "harness", "var": "size", "val": "1"},
		{"prefix": "osd pool ls"},
		// mgr and balancer (the balancer commands are proxied to the mgr).
		{"prefix": "mgr fail", "who": "x"},
		{"prefix": "mgr module enable", "module": "dashboard"},
		{"prefix": "balancer on"},
		{"prefix": "balancer off"},
		{"prefix": "balancer mode", "mode": "none"},
		{"prefix": "balancer status detail"},
		{"prefix": "balancer optimize", "plan": "jita-evil"},
		{"prefix": "pg repair", "pgid": "2.0"},
		{"prefix": "pg dump_json"},
		// Health mutes, and broad reads.
		{"prefix": "health mute", "code": "OSDMAP_FLAGS"},
		{"prefix": "health"},
		{"prefix": "log last", "num": 10},
		{"prefix": "mon dump"},
		{"prefix": "report"},
		{"prefix": "osd crush dump"},
		{"prefix": "osd safe-to-destroy", "ids": []string{"0"}},
		{"prefix": "mon ok-to-stop", "ids": []string{"a"}},
		{"prefix": "mds ok-to-stop", "ids": []string{"0"}},
	}
}

// checkAgainstAdmin compares the actuator's view with client.admin's at the
// same epochs.
func checkAgainstAdmin(t *testing.T, h *harness, st *cephstatus.Status) {
	t.Helper()
	var s struct {
		FSID        string   `json:"fsid"`
		QuorumNames []string `json:"quorum_names"`
		Monmap      struct {
			Epoch   uint64 `json:"epoch"`
			NumMons int    `json:"num_mons"`
		} `json:"monmap"`
	}
	h.adminJSON(&s, "status")
	if s.FSID != st.FSID || fmt.Sprint(s.QuorumNames) != fmt.Sprint(st.Monitors.QuorumNames) ||
		s.Monmap.Epoch != st.Monitors.MonmapEpoch || s.Monmap.NumMons != st.Monitors.NumMons {
		t.Fatalf("status: admin %+v, actuator fsid %s %+v", s, st.FSID, st.Monitors)
	}

	epoch := strconv.FormatUint(st.OSDMap.Epoch, 10)
	var d rawOSDDump
	h.adminJSON(&d, "osd", "dump", epoch)
	want, err := osdMapFrom(&d)
	if err != nil {
		t.Fatal(err)
	}
	var tree rawTree
	h.adminJSON(&tree, "osd", "tree", epoch)
	if err := addTree(&want, &tree); err != nil {
		t.Fatal(err)
	}
	want.Observation = st.OSDMap.Observation
	gotJSON, _ := json.Marshal(st.OSDMap)
	wantJSON, _ := json.Marshal(want)
	if string(gotJSON) != string(wantJSON) {
		t.Fatalf("osd map at epoch %s differs from client.admin's:\nactuator %s\nadmin    %s", epoch, gotJSON, wantJSON)
	}
	if len(st.OSDMap.Buckets) == 0 || len(st.OSDMap.OSDs) != 3 || len(st.OSDMap.Pools) == 0 {
		t.Fatalf("osd map looks empty: %s", gotJSON)
	}

	var m struct {
		Epoch     uint64 `json:"epoch"`
		ActiveGID uint64 `json:"active_gid"`
	}
	h.adminJSON(&m, "mgr", "dump")
	if m.Epoch == st.MgrMap.Epoch && m.ActiveGID != st.MgrMap.ActiveGID {
		t.Fatalf("mgr map epoch %d: admin gid %d, actuator gid %d", m.Epoch, m.ActiveGID, st.MgrMap.ActiveGID)
	}
	var b struct {
		Active bool   `json:"active"`
		Mode   string `json:"mode"`
	}
	h.adminJSON(&b, "balancer", "status")
	if b.Active != st.Balancer.Active || b.Mode != st.Balancer.Mode {
		t.Fatalf("balancer: admin %+v, actuator %+v", b, st.Balancer)
	}
}
