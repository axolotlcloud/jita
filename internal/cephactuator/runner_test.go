package cephactuator

import (
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes/fake"
)

func TestMonHostFromEndpoints(t *testing.T) {
	for _, tc := range []struct {
		data, want, err string
	}{
		{data: "a=10.0.0.1:6789,b=10.0.0.2:6789,c=10.0.0.3:6789", want: "[v2:10.0.0.1:3300],[v2:10.0.0.2:3300],[v2:10.0.0.3:3300]"},
		{data: " a=10.96.1.2:3300 ", want: "[v2:10.96.1.2:3300]"},
		{data: "a=[fd00::1]:6789", want: "[v2:[fd00::1]:3300]"},
		{data: "", err: "no monitor endpoints"},
		{data: "a=mon-a.rook-ceph.svc:6789", err: "not an IP address"},
		{data: "a=10.0.0.1", err: "not an IP address"},
		{data: "a=10.0.0.1:6789,a=10.0.0.2:6789", err: "listed twice"},
		{data: "a=10.0.0.1:6789,b=10.0.0.1:6789", err: "listed twice"},
		{data: "A=10.0.0.1:6789", err: "malformed"},
		{data: "a=0.0.0.0:6789", err: "not a unicast"},
		{data: "a=224.0.0.1:6789", err: "not a unicast"},
		{data: "a=[fe80::1%eth0]:6789", err: "not a unicast"},
		{data: "a=1.1.1.1:1,b=1.1.1.2:1,c=1.1.1.3:1,d=1.1.1.4:1,e=1.1.1.5:1,f=1.1.1.6:1,g=1.1.1.7:1,h=1.1.1.8:1,i=1.1.1.9:1,j=1.1.1.10:1", err: "more than"},
	} {
		got, err := monHostFromEndpoints(tc.data, 3300)
		if tc.err != "" {
			if err == nil || !strings.Contains(err.Error(), tc.err) {
				t.Errorf("%q: error %v, want %q", tc.data, err, tc.err)
			}
			continue
		}
		if err != nil || got != tc.want {
			t.Errorf("%q: %q, %v; want %q", tc.data, got, err, tc.want)
		}
	}
	if _, err := monHostFromEndpoints("a=10.0.0.1:6789", 0); err == nil {
		t.Error("port 0 accepted")
	}
}

// fakePython writes a shell script that stands in for the interpreter. It
// records the environment the runner gave it, then takes the test's PATH so
// its tools resolve wherever the test runs.
func fakePython(t *testing.T, body string) string {
	t.Helper()
	dir := t.TempDir()
	p := filepath.Join(dir, "python3")
	script := "#!/bin/sh\nenv > " + dir + "/env\nexport PATH='" + os.Getenv("PATH") + "'\n" + body + "\n"
	if err := os.WriteFile(p, []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}
	return p
}

func testRunner(python string) *Runner {
	return &Runner{Python: python, User: "jita-observe", Keyring: "/k", CommandTimeout: time.Second, CycleTimeout: 2 * time.Second, MaxOutputBytes: 1 << 10}
}

func TestRunnerBoundsTheObserver(t *testing.T) {
	ctx := context.Background()

	t.Run("runs the embedded program in isolated mode with a minimal environment", func(t *testing.T) {
		dir := t.TempDir()
		py := fakePython(t, `printf '%s\n' "$@" > `+dir+`/args; cat > `+dir+`/stdin; echo '{"version":1}'`)
		env, _, err := testRunner(py).Observe(ctx, "[v2:10.0.0.1:3300]")
		if err != nil || env.Version != 1 {
			t.Fatalf("%v %+v", err, env)
		}
		args, _ := os.ReadFile(filepath.Join(dir, "args"))
		if !strings.HasPrefix(string(args), "-I\n-c\n") || !strings.Contains(string(args), "def observe(cluster, timeout, ok_to_stop_timeout=None)") {
			t.Errorf("args %q", string(args)[:40])
		}
		envOut, _ := os.ReadFile(filepath.Join(filepath.Dir(py), "env"))
		for _, l := range strings.Split(strings.TrimSpace(string(envOut)), "\n") {
			k, _, _ := strings.Cut(l, "=")
			if k != "PATH" && k != "LC_ALL" && k != "PWD" && k != "SHLVL" && k != "_" {
				t.Errorf("unexpected environment variable %s", k)
			}
		}
		stdin, _ := os.ReadFile(filepath.Join(dir, "stdin"))
		if string(stdin) != `{"user":"jita-observe","keyring":"/k","mon_host":"[v2:10.0.0.1:3300]","timeout":1}` {
			t.Errorf("stdin %s", stdin)
		}
	})

	t.Run("output larger than the limit", func(t *testing.T) {
		_, _, err := testRunner(fakePython(t, `head -c 4096 /dev/zero`)).Observe(ctx, "x")
		if err == nil || !strings.Contains(err.Error(), "larger than") {
			t.Fatalf("%v", err)
		}
	})

	t.Run("a hung observer is killed at the cycle timeout", func(t *testing.T) {
		start := time.Now()
		_, _, err := testRunner(fakePython(t, `exec sleep 30`)).Observe(ctx, "x")
		if err == nil || !strings.Contains(err.Error(), "did not finish") || time.Since(start) > 10*time.Second {
			t.Fatalf("%v after %s", err, time.Since(start))
		}
	})

	t.Run("a failing observer", func(t *testing.T) {
		_, stderr, err := testRunner(fakePython(t, `echo boom >&2; head -c 20000 /dev/zero | tr '\0' x >&2; exit 3`)).Observe(ctx, "x")
		if err == nil || !strings.HasPrefix(stderr, "boom") || len(stderr) > maxStderrBytes {
			t.Fatalf("%v, stderr %d bytes", err, len(stderr))
		}
	})

	t.Run("trailing data after the envelope", func(t *testing.T) {
		_, _, err := testRunner(fakePython(t, `echo '{"version":1} {}'`)).Observe(ctx, "x")
		if err == nil || !strings.Contains(err.Error(), "trailing") {
			t.Fatalf("%v", err)
		}
	})

	t.Run("the output buffer can't be filled around its limit", func(t *testing.T) {
		if _, ok := any(&limitedBuffer{}).(io.ReaderFrom); ok {
			t.Fatal("limitedBuffer implements io.ReaderFrom, which io.Copy would use instead of Write")
		}
	})

	t.Run("unconfigured limits", func(t *testing.T) {
		r := testRunner(fakePython(t, `echo '{}'`))
		r.CycleTimeout = r.CommandTimeout
		if _, _, err := r.Observe(ctx, "x"); err == nil {
			t.Fatal("ran without a cycle timeout above the command timeout")
		}
	})

	t.Run("ok-to-stop loop deadline marks remaining hosts errored without failing the cycle", func(t *testing.T) {
		python, err := exec.LookPath("python3")
		if err != nil {
			t.Skip("python3 not on PATH")
		}
		srcJSON, err := json.Marshal(observeSource)
		if err != nil {
			t.Fatal(err)
		}
		prog := `
import json, sys, time
ns = {"__name__": "jita_observe"}
exec(compile(` + string(srcJSON) + `, "observe.py", "exec"), ns)
class FakeCluster:
    def mon_command(self, cmd_s, inbuf, timeout=10):
        cmd = json.loads(cmd_s)
        p = cmd["prefix"]
        if p == "osd dump":
            return 0, json.dumps({"epoch": 7, "fsid": "9ff474da-2627-4e1c-87b7-fbbc2f53d953"}).encode(), ""
        if p == "osd tree":
            return 0, json.dumps({"nodes": [
                {"id": -1, "type": "root", "name": "default", "children": [-2, -3]},
                {"id": -2, "type": "host", "name": "h0", "children": [0]},
                {"id": -3, "type": "host", "name": "h1", "children": [1]},
                {"id": 0, "type": "osd", "name": "osd.0"},
                {"id": 1, "type": "osd", "name": "osd.1"},
            ], "stray": []}).encode(), ""
        if p == "osd ok-to-stop":
            time.sleep(0.15)
            return 0, json.dumps({"ok_to_stop": True, "osds": [int(x) for x in cmd["ids"]], "num_ok_pgs": 1, "num_not_ok_pgs": 0}).encode(), ""
        return 0, b"{}", ""
results, ok_to_stop, ok_err = ns["observe"](FakeCluster(), 5, 0.05)
json.dump({"results": results, "okToStop": ok_to_stop, "okToStopError": ok_err}, sys.stdout)
`
		out, err := exec.CommandContext(ctx, python, "-I", "-c", prog).CombinedOutput()
		if err != nil {
			t.Fatalf("python observe failed: %v: %s", err, out)
		}
		var res struct {
			Results       []rawResult       `json:"results"`
			OKToStop      []rawHostOKToStop `json:"okToStop"`
			OKToStopError string            `json:"okToStopError"`
		}
		if err := json.Unmarshal(out, &res); err != nil {
			t.Fatalf("decode: %v: %s", err, out)
		}
		if res.OKToStopError != "" {
			t.Fatalf("unexpected okToStopError: %q", res.OKToStopError)
		}
		if len(res.OKToStop) != 2 {
			t.Fatalf("got %d host results, want 2", len(res.OKToStop))
		}
		if res.OKToStop[0].Error != "" || res.OKToStop[0].Ret == nil || *res.OKToStop[0].Ret != 0 {
			t.Fatalf("first host should have completed before deadline: %+v", res.OKToStop[0])
		}
		if !strings.Contains(res.OKToStop[1].Error, "ok-to-stop loop deadline exceeded") {
			t.Fatalf("second host should have deadline error, got %+v", res.OKToStop[1])
		}
		// osd-dump-after and mgr-dump-after must still have run after the loop.
		if len(res.Results) != len(commandOrder) || res.Results[len(res.Results)-2].Name != "osd-dump-after" || res.Results[len(res.Results)-1].Name != "mgr-dump-after" {
			t.Fatalf("results order unexpected: %d results", len(res.Results))
		}
	})
}

func TestPollerCycle(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("testdata", "squid-19.2.3-base.json"))
	if err != nil {
		t.Fatal(err)
	}
	out := filepath.Join(t.TempDir(), "out.json")
	if err := os.WriteFile(out, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	newPoller := func(cm *corev1.ConfigMap, python string) *Poller {
		kube := fake.NewClientset()
		if cm != nil {
			kube = fake.NewClientset(cm)
		}
		r := testRunner(python)
		r.MaxOutputBytes = 1 << 20
		return &Poller{
			Runner: r, Kube: kube, EndpointsNamespace: "rook-ceph", EndpointsName: "rook-ceph-mon-endpoints",
			MonPort: 3300, FSID: fixtureFSID, Interval: MinPollInterval,
			Log:   slog.New(slog.NewTextHandler(io.Discard, nil)),
			Guard: func(context.Context) error { return nil },
		}
	}
	cm := &corev1.ConfigMap{
		ObjectMeta: metav1.ObjectMeta{Namespace: "rook-ceph", Name: "rook-ceph-mon-endpoints"},
		Data:       map[string]string{"data": "a=10.0.0.1:6789"},
	}

	t.Run("no endpoints ConfigMap", func(t *testing.T) {
		p := newPoller(nil, fakePython(t, `exit 1`))
		st := p.Cycle(context.Background())
		if !strings.Contains(st.Cycle.Error, "read monitor endpoints") || st.Health.Error == "" {
			t.Fatalf("%+v", st.Cycle)
		}
		if _, ok := p.Latest(); !ok {
			t.Fatal("a failed cycle was not stored")
		}
	})

	t.Run("observer output outside the process lifetime is rejected", func(t *testing.T) {
		// The fixture's timestamps are from when it was captured, so the
		// cycle that replays it now must refuse them.
		p := newPoller(cm, fakePython(t, `cat `+out))
		st := p.Cycle(context.Background())
		if !strings.Contains(st.Cycle.Error, "implausible") {
			t.Fatalf("%q", st.Cycle.Error)
		}
		if !p.Alive(time.Minute) {
			t.Error("not alive right after a cycle")
		}
	})

	t.Run("run refuses a zero fsid and a short interval", func(t *testing.T) {
		p := newPoller(cm, fakePython(t, `exit 1`))
		p.FSID = zeroUUID
		if err := p.Run(context.Background()); err == nil {
			t.Error("zero fsid accepted")
		}
		p.FSID = fixtureFSID
		p.Interval = time.Second
		if err := p.Run(context.Background()); err == nil {
			t.Error("1s interval accepted")
		}
	})
}
