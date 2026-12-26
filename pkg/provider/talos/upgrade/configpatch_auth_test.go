package upgrade

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"strings"
	"sync"
	"testing"
	"time"

	cosiapi "github.com/cosi-project/runtime/api/v1alpha1"
	"github.com/go-logr/logr/funcr"
	"github.com/siderolabs/talos/pkg/machinery/api/machine"
	machinetype "github.com/siderolabs/talos/pkg/machinery/config/machine"
	taloscfg "github.com/siderolabs/talos/pkg/machinery/resources/config"
	taloshw "github.com/siderolabs/talos/pkg/machinery/resources/hardware"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/connectivity"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/peer"
	"google.golang.org/grpc/status"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/log"

	"github.com/axolotlcloud/jita/api/v1alpha1"
	"github.com/axolotlcloud/jita/pkg/provider/talos"
)

func getConfigPatchStatus(t *testing.T, fc client.Client, tu *v1alpha1.TalosUpgrade) v1alpha1.TalosUpgradeStatus {
	t.Helper()
	var got v1alpha1.TalosUpgrade
	if err := fc.Get(context.Background(), client.ObjectKeyFromObject(tu), &got); err != nil {
		t.Fatal(err)
	}
	return got.Status
}

func configReads(cluster *fakeTalosCluster) int {
	cluster.mu.Lock()
	defer cluster.mu.Unlock()
	n := 0
	for _, e := range cluster.events {
		if strings.HasPrefix(e, "read-config:") {
			n++
		}
	}
	return n
}

// TestConfigPatchPreviewRequiresLiveAuthorization: a pending request keeps
// driving os:admin reads only while the core live checks pass, and a change
// during the read withdraws the result instead of publishing it.
func TestConfigPatchPreviewRequiresLiveAuthorization(t *testing.T) {
	ctx := context.Background()
	raw, _ := generatedMachineConfig(t, machinetype.TypeControlPlane)
	reconcile := func(t *testing.T, rec *Reconciler, tu *v1alpha1.TalosUpgrade) {
		t.Helper()
		if _, err := rec.Reconcile(ctx, ctrl.Request{NamespacedName: client.ObjectKeyFromObject(tu)}); err != nil {
			t.Fatalf("Reconcile: %v", err)
		}
	}
	removeSubject := func(t *testing.T, fc client.Client) {
		t.Helper()
		var ac v1alpha1.AccessCatalog
		if err := fc.Get(ctx, types.NamespacedName{Name: v1alpha1.DefaultAccessCatalogName}, &ac); err != nil {
			t.Fatal(err)
		}
		// The grant itself is unchanged; only the subject entry no longer
		// matches the requester.
		ac.Spec.Subjects[0].When[0].Values = []string{"system:serviceaccount:agents:someone-else"}
		if err := fc.Update(ctx, &ac); err != nil {
			t.Fatal(err)
		}
	}

	denied := map[string]struct {
		mutate func(t *testing.T, fc client.Client, rec *Reconciler)
		want   string
		// absent must not appear in the message.
		absent string
	}{
		"subject removed": {
			mutate: func(t *testing.T, fc client.Client, _ *Reconciler) { removeSubject(t, fc) },
			want:   "does not satisfy subject",
		},
		"requester replaced": {
			mutate: func(t *testing.T, fc client.Client, _ *Reconciler) {
				sa := &corev1.ServiceAccount{ObjectMeta: metav1.ObjectMeta{Name: "upgrader", Namespace: "agents"}}
				if err := fc.Delete(ctx, sa); err != nil {
					t.Fatal(err)
				}
				sa = &corev1.ServiceAccount{ObjectMeta: metav1.ObjectMeta{Name: "upgrader", Namespace: "agents", UID: "sa-uid-2"}}
				if err := fc.Create(ctx, sa); err != nil {
					t.Fatal(err)
				}
			},
			want: "was replaced",
		},
		"pending deadline passed": {
			mutate: func(_ *testing.T, _ client.Client, rec *Reconciler) {
				later := configPatchTestClock.Add(2 * time.Hour)
				rec.Clock = func() time.Time { return later }
			},
			want: "pending deadline",
		},
		"grant not accepted": {
			mutate: func(t *testing.T, fc client.Client, _ *Reconciler) {
				var ap v1alpha1.AccessProvider
				if err := fc.Get(ctx, types.NamespacedName{Name: talos.ProviderName}, &ap); err != nil {
					t.Fatal(err)
				}
				ap.Status.Grants[0].Conditions[0].Status = metav1.ConditionFalse
				ap.Status.Grants[0].Conditions[0].Reason = "RejectedByTest"
				ap.Status.Grants[0].Conditions[0].Message = "rejected by test"
				if err := fc.Status().Update(ctx, &ap); err != nil {
					t.Fatal(err)
				}
			},
			want: `is not accepted by AccessProvider "talos" (RejectedByTest)`,
			// The condition Message is never republished.
			absent: "rejected by test",
		},
	}
	for name, tc := range denied {
		t.Run(name+" before any read", func(t *testing.T) {
			fc, tu, _, cluster, rec := newConfigPatchFakeEnv(t, raw)
			tc.mutate(t, fc, rec)
			reconcile(t, rec, tu)
			st := getConfigPatchStatus(t, fc, tu)
			if st.ConfigPatch != nil || !strings.Contains(st.Message, tc.want) {
				t.Fatalf("status = %+v, want no preview and %q", st, tc.want)
			}
			if tc.absent != "" && strings.Contains(st.Message, tc.absent) {
				t.Fatalf("message %q contains %q", st.Message, tc.absent)
			}
			if n := configReads(cluster); n != 0 || len(cluster.rolesUsed()) != 0 {
				t.Fatalf("unauthorized request read the machine config (%d reads, %v)", n, cluster.rolesUsed())
			}
		})
		t.Run(name+" after publication", func(t *testing.T) {
			fc, tu, _, cluster, rec := newConfigPatchFakeEnv(t, raw)
			reconcile(t, rec, tu)
			if getConfigPatchStatus(t, fc, tu).ConfigPatch == nil {
				t.Fatal("no preview published")
			}
			tc.mutate(t, fc, rec)
			reconcile(t, rec, tu)
			st := getConfigPatchStatus(t, fc, tu)
			if st.ConfigPatch != nil || !strings.Contains(st.Message, tc.want) {
				t.Fatalf("status = %+v, want the preview withdrawn and %q", st, tc.want)
			}
			if tc.absent != "" && strings.Contains(st.Message, tc.absent) {
				t.Fatalf("message %q contains %q", st.Message, tc.absent)
			}
			if n := configReads(cluster); n != 1 {
				t.Fatalf("machine config read %d times, want only the first", n)
			}
		})
	}

	// Changes while the os:admin read is in flight.
	during := map[string]struct {
		mutate func(t *testing.T, fc client.Client)
		want   string
	}{
		"released": {
			mutate: func(t *testing.T, fc client.Client) {
				var ar v1alpha1.AccessRequest
				if err := fc.Get(ctx, types.NamespacedName{Namespace: "jita", Name: "ar-patch-1"}, &ar); err != nil {
					t.Fatal(err)
				}
				ar.Spec.Released = true
				if err := fc.Update(ctx, &ar); err != nil {
					t.Fatal(err)
				}
			},
			want: "released",
		},
		"approved": {
			mutate: func(t *testing.T, fc client.Client) {
				var ar v1alpha1.AccessRequest
				if err := fc.Get(ctx, types.NamespacedName{Namespace: "jita", Name: "ar-patch-1"}, &ar); err != nil {
					t.Fatal(err)
				}
				ar.Status.Approvals = []v1alpha1.Approval{{By: "kubernetes:alice", Entry: "alice", At: metav1.Now()}}
				if err := fc.Status().Update(ctx, &ar); err != nil {
					t.Fatal(err)
				}
			},
			want: "has approvals",
		},
		"subject removed": {
			mutate: func(t *testing.T, fc client.Client) { removeSubject(t, fc) },
			want:   "does not satisfy subject",
		},
		"grant edited": {
			mutate: func(t *testing.T, fc client.Client) {
				var ac v1alpha1.AccessCatalog
				if err := fc.Get(ctx, types.NamespacedName{Name: v1alpha1.DefaultAccessCatalogName}, &ac); err != nil {
					t.Fatal(err)
				}
				cfg := configPatchGrantConfig("10.0.0.11:50000", nil)
				cfg["configPatch"].(map[string]any)["allowedEdits"].([]map[string]string)[0]["valuePattern"] = `^[0-3]$`
				ac.Spec.Grants[0].Config = makeRawJSON(t, cfg)
				if err := fc.Update(ctx, &ac); err != nil {
					t.Fatal(err)
				}
			},
			want: "changed while the machine config was read",
		},
		"reason edited": {
			mutate: func(t *testing.T, fc client.Client) {
				var ar v1alpha1.AccessRequest
				if err := fc.Get(ctx, types.NamespacedName{Namespace: "jita", Name: "ar-patch-1"}, &ar); err != nil {
					t.Fatal(err)
				}
				ar.Spec.Reason = "something else"
				if err := fc.Update(ctx, &ar); err != nil {
					t.Fatal(err)
				}
			},
			want: "changed while the machine config was read",
		},
	}
	for name, tc := range during {
		t.Run(name+" during the read", func(t *testing.T) {
			fc, tu, _, cluster, rec := newConfigPatchFakeEnv(t, raw)
			var once sync.Once
			cluster.configReadHook = func(context.Context, string) { once.Do(func() { tc.mutate(t, fc) }) }
			reconcile(t, rec, tu)
			st := getConfigPatchStatus(t, fc, tu)
			if st.ConfigPatch != nil || !strings.Contains(st.Message, tc.want) {
				t.Fatalf("status = %+v, want no preview and %q", st, tc.want)
			}
			if n := configReads(cluster); n != 1 {
				t.Fatalf("machine config read %d times", n)
			}
		})
	}
}

// TestConfigPatchPreviewWithholdsCanaryOldValue: an operator may have stored
// anything at an allowlisted leaf. The status must say a value exists
// without copying it.
func TestConfigPatchPreviewWithholdsCanaryOldValue(t *testing.T) {
	ctx := context.Background()
	raw, secretValues := generatedMachineConfig(t, machinetype.TypeControlPlane)
	const canary = "SENTINEL-old-value-canary"
	raw = withSchedulerVerbosity(t, raw, `"`+canary+`"`)
	fc, tu, _, _, rec := newConfigPatchFakeEnv(t, raw)
	if err := fc.Get(ctx, client.ObjectKeyFromObject(tu), tu); err != nil {
		t.Fatal(err)
	}
	tu.Spec.ConfigPatch = &v1alpha1.TalosConfigPatchSpec{Edits: []v1alpha1.TalosConfigPatchEdit{
		{Op: v1alpha1.TalosConfigPatchReplace, Path: configPatchVerbosityPath, Value: "3"},
	}}
	if err := fc.Update(ctx, tu); err != nil {
		t.Fatal(err)
	}
	var logs strings.Builder
	var logMu sync.Mutex
	logCtx := log.IntoContext(ctx, funcr.New(func(prefix, args string) {
		logMu.Lock()
		defer logMu.Unlock()
		logs.WriteString(prefix + " " + args + "\n")
	}, funcr.Options{Verbosity: 10}))
	if _, err := rec.Reconcile(logCtx, ctrl.Request{NamespacedName: client.ObjectKeyFromObject(tu)}); err != nil {
		t.Fatal(err)
	}
	st := getConfigPatchStatus(t, fc, tu)
	if st.ConfigPatch == nil {
		t.Fatalf("no preview: %s", st.Message)
	}
	c := st.ConfigPatch.Changes[0]
	if c.OldValueState != v1alpha1.TalosConfigPatchOldValueWithheld || c.OldValue != nil || c.NewValue != "3" {
		t.Fatalf("old value not withheld: %+v", c)
	}
	out, err := json.Marshal(st)
	if err != nil {
		t.Fatal(err)
	}
	logMu.Lock()
	defer logMu.Unlock()
	for label, text := range map[string]string{"status": string(out), "logs": logs.String()} {
		if strings.Contains(text, "SENTINEL") {
			t.Fatalf("%s contains the canary: %s", label, text)
		}
	}
	assertNoMachineSecrets(t, "status", st, secretValues)
}

// TestConfigPatchPreviewSanitizesRemoteErrors: whatever text a node or proxy
// puts in an error, only the failed step and gRPC code cross into status
// and logs.
func TestConfigPatchPreviewSanitizesRemoteErrors(t *testing.T) {
	raw, _ := generatedMachineConfig(t, machinetype.TypeControlPlane)
	for name, tc := range map[string]struct {
		setup func(svc *fakeMachineServer, cosi *recordingCOSIState)
		code  string
	}{
		"identity read": {
			setup: func(svc *fakeMachineServer, _ *recordingCOSIState) {
				svc.hostnameErr = status.Error(codes.Internal, "SENTINEL-remote-hostname cluster.secret=SENTINEL-x")
			},
			code: "Internal",
		},
		"config read": {
			setup: func(_ *fakeMachineServer, cosi *recordingCOSIState) {
				cosi.onConfigGet = func(context.Context) error {
					return status.Error(codes.Unavailable, "SENTINEL-remote-config\nmachine:\n  token: SENTINEL-token")
				}
			},
			code: "Unavailable",
		},
	} {
		t.Run(name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
			defer cancel()
			pki := newTestPKI(t)
			cosi := newConfigPatchCOSIState(t, ctx, raw, "uuid-cp-1")
			svc := &fakeMachineServer{version: "v1.11.6", hostname: "cp-1", bootTime: 1700000000}
			tc.setup(svc, cosi)
			addr := startFakeTalosServerWithCOSI(t, pki, svc, cosi)
			fc, tu, _, _, rec := newConfigPatchFakeEnvAt(t, addr, pki.caCertPEM, map[string][]byte{addr: raw})
			rec.ClientFactory = newLiveFactory(t, pki, nil)
			// The live factory mints certificates against the real clock.
			rec.Clock = nil
			var ar v1alpha1.AccessRequest
			if err := fc.Get(ctx, types.NamespacedName{Namespace: "jita", Name: "ar-patch-1"}, &ar); err != nil {
				t.Fatal(err)
			}
			if err := fc.Delete(ctx, &ar); err != nil {
				t.Fatal(err)
			}
			ar.ResourceVersion, ar.CreationTimestamp = "", metav1.NewTime(time.Now().Add(-time.Minute))
			if err := fc.Create(ctx, &ar); err != nil {
				t.Fatal(err)
			}
			ar.Status = v1alpha1.AccessRequestStatus{Phase: v1alpha1.PhasePending, Provider: talos.ProviderName}
			if err := fc.Status().Update(ctx, &ar); err != nil {
				t.Fatal(err)
			}

			var logs strings.Builder
			var logMu sync.Mutex
			logCtx := log.IntoContext(ctx, funcr.New(func(prefix, args string) {
				logMu.Lock()
				defer logMu.Unlock()
				logs.WriteString(prefix + " " + args + "\n")
			}, funcr.Options{Verbosity: 10}))
			if _, err := rec.Reconcile(logCtx, ctrl.Request{NamespacedName: client.ObjectKeyFromObject(tu)}); err != nil {
				t.Fatal(err)
			}
			st := getConfigPatchStatus(t, fc, tu)
			if st.ConfigPatch != nil || !strings.Contains(st.Message, tc.code) {
				t.Fatalf("status = %+v, want a failure naming %s", st, tc.code)
			}
			logMu.Lock()
			defer logMu.Unlock()
			if !strings.Contains(logs.String(), tc.code) {
				t.Fatalf("logs do not record the failure: %s", logs.String())
			}
			for label, text := range map[string]string{"status": st.Message, "logs": logs.String()} {
				if strings.Contains(text, "SENTINEL") {
					t.Fatalf("%s contains remote error text: %s", label, text)
				}
			}
		})
	}
}

// startHandoffProxy listens on one address and forwards the first TCP
// connection to first and every later one to second, like a load balancer
// or DNS name that moves between machines.
func startHandoffProxy(t *testing.T, first, second string) string {
	t.Helper()
	lis, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	var mu sync.Mutex
	var conns []net.Conn
	n := 0
	go func() {
		for {
			c, err := lis.Accept()
			if err != nil {
				return
			}
			mu.Lock()
			n++
			target := second
			if n == 1 {
				target = first
			}
			mu.Unlock()
			b, err := net.Dial("tcp", target)
			if err != nil {
				_ = c.Close()
				continue
			}
			mu.Lock()
			conns = append(conns, c, b)
			mu.Unlock()
			go func() { _, _ = io.Copy(b, c); _ = b.Close() }()
			go func() { _, _ = io.Copy(c, b); _ = c.Close() }()
		}
	}()
	t.Cleanup(func() {
		_ = lis.Close()
		mu.Lock()
		defer mu.Unlock()
		for _, c := range conns {
			_ = c.Close()
		}
	})
	return lis.Addr().String()
}

// TestConfigPatchEvidenceFailsOnBackendHandoff: two machines that report the
// same identity sit behind one address. The first drains its connection
// right after serving the config. The preview client never reconnects, so
// the later reads fail instead of reaching the second machine, and equal
// identity readings can't make that a valid preview.
func TestConfigPatchEvidenceFailsOnBackendHandoff(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	pki := newTestPKI(t)
	raw, _ := generatedMachineConfig(t, machinetype.TypeControlPlane)

	startBackend := func(svc *fakeMachineServer, cosi *recordingCOSIState) (*grpc.Server, string) {
		lis, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		srv := grpc.NewServer(grpc.Creds(credentials.NewTLS(pki.srvTLS)))
		machine.RegisterMachineServiceServer(srv, svc)
		cosiapi.RegisterStateServer(srv, sensitiveCOSIState{cosi})
		go func() { _ = srv.Serve(lis) }()
		t.Cleanup(srv.Stop)
		return srv, lis.Addr().String()
	}
	svcA := &fakeMachineServer{version: "v1.11.6", hostname: "cp-1", bootTime: 1700000000}
	svcB := &fakeMachineServer{version: "v1.11.6", hostname: "cp-1", bootTime: 1700000000}
	cosiA := newConfigPatchCOSIState(t, ctx, raw, "uuid-cp-1")
	cosiB := newConfigPatchCOSIState(t, ctx, raw, "uuid-cp-1")
	srvA, addrA := startBackend(svcA, cosiA)
	_, addrB := startBackend(svcB, cosiB)
	cosiA.onConfigGet = func(context.Context) error {
		// GOAWAY reaches the client before this reply, so the next RPC
		// opens a new connection, which the proxy sends to B.
		go srvA.GracefulStop()
		time.Sleep(200 * time.Millisecond)
		return nil
	}
	addr := startHandoffProxy(t, addrA, addrB)

	factory := newLiveFactory(t, pki, nil)
	admin, cleanup, err := factory.ForConfigPatchPreview(ctx, "jita:configpatch-handoff", time.Now().Add(time.Minute), addr, pki.caCertPEM)
	if err != nil {
		t.Fatal(err)
	}
	defer cleanup()
	ev, err := admin.ReadConfigPatchEvidence(ctx, addr, allowConfigRead)
	if err == nil {
		t.Fatalf("evidence across a lost connection accepted: %+v", ev.Before)
	}
	if !errors.Is(err, errTransportLost) {
		t.Fatalf("got %v, want %v", err, errTransportLost)
	}
	if ev.Config != nil {
		t.Fatal("config bytes returned on failure")
	}
	if n := len(cosiA.recorded()); n == 0 {
		t.Fatal("the first machine served nothing")
	}
	svcB.mu.Lock()
	defer svcB.mu.Unlock()
	if len(svcB.calledMethods) != 0 || len(cosiB.recorded()) != 0 {
		t.Fatalf("the preview client reconnected to the second machine: %v %v", svcB.calledMethods, cosiB.recorded())
	}
}

type testAddr string

func (a testAddr) Network() string { return "tcp" }
func (a testAddr) String() string  { return string(a) }

func TestSessionBindingRejectsUnverifiedPeers(t *testing.T) {
	want, err := talos.ConfigPatchEndpoint("10.0.0.11:50000")
	if err != nil {
		t.Fatal(err)
	}
	for name, p := range map[string]*peer.Peer{
		"no peer":       nil,
		"no address":    {},
		"other address": {Addr: testAddr("10.0.0.12:50000"), AuthInfo: credentials.TLSInfo{}},
		"other port":    {Addr: testAddr("10.0.0.11:50001"), AuthInfo: credentials.TLSInfo{}},
		"no TLS":        {Addr: testAddr("10.0.0.11:50000")},
		"no peer cert":  {Addr: testAddr("10.0.0.11:50000"), AuthInfo: credentials.TLSInfo{}},
	} {
		b := &sessionBinding{want: want}
		b.observe(p)
		if err := b.check(); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	if err := (&sessionBinding{want: want}).check(); err == nil {
		t.Error("a binding with no observed reads passed")
	}
}

func TestConfigPatchReadLimitSharesEndpointSpellings(t *testing.T) {
	rec := &Reconciler{Clock: func() time.Time { return configPatchTestClock }}
	wait, release := rec.reserveConfigPatchRead("10.0.0.11")
	if wait != 0 {
		t.Fatalf("first read waits %v", wait)
	}
	release()
	if wait, _ := rec.reserveConfigPatchRead("10.0.0.11:50000"); wait != configPatchMinReadInterval {
		t.Fatalf("same node with an explicit default port waits %v", wait)
	}
	if wait, _ := rec.reserveConfigPatchRead("10.0.0.12:50000"); wait != 0 {
		t.Fatalf("another node waits %v", wait)
	}
}

// TestConfigPatchReadLimitRunsFromReadCompletion: a read that takes as long
// as the interval (a stalled node, up to the preview timeout) must not free
// the node for the next read the moment it ends. No second read starts
// while one is in flight, and the full interval runs from when it finished.
func TestConfigPatchReadLimitRunsFromReadCompletion(t *testing.T) {
	now := configPatchTestClock
	rec := &Reconciler{Clock: func() time.Time { return now }}
	wait, release := rec.reserveConfigPatchRead("10.0.0.11:50000")
	if wait != 0 {
		t.Fatalf("first read waits %v", wait)
	}
	// The read stalls for the whole preview timeout and more.
	now = now.Add(configPatchPreviewTimeout + time.Second)
	if wait, _ := rec.reserveConfigPatchRead("10.0.0.11"); wait != configPatchMinReadInterval {
		t.Fatalf("a second read of a node with a read in flight waits %v, want %v", wait, configPatchMinReadInterval)
	}
	release()
	release() // idempotent: a second call doesn't move the stamp
	now = now.Add(time.Second)
	if wait, _ := rec.reserveConfigPatchRead("10.0.0.11"); wait != configPatchMinReadInterval-time.Second {
		t.Fatalf("one second after a slow read finished: waits %v, want %v", wait, configPatchMinReadInterval-time.Second)
	}
	now = now.Add(configPatchMinReadInterval)
	if wait, release := rec.reserveConfigPatchRead("10.0.0.11"); wait != 0 {
		t.Fatalf("a full interval after the read finished: waits %v", wait)
	} else {
		release()
	}
}

func allowConfigRead(context.Context) error { return nil }

// TestConfigPatchConfigGetIsGatedAtSendTime: a revocation or policy change
// while the version and identity reads are in flight stops the config Get
// itself, not just publication.
func TestConfigPatchConfigGetIsGatedAtSendTime(t *testing.T) {
	ctx := context.Background()
	raw, _ := generatedMachineConfig(t, machinetype.TypeControlPlane)
	for name, tc := range map[string]struct {
		mutate func(t *testing.T, fc client.Client)
		want   string
	}{
		"released": {
			mutate: func(t *testing.T, fc client.Client) {
				var ar v1alpha1.AccessRequest
				if err := fc.Get(ctx, types.NamespacedName{Namespace: "jita", Name: "ar-patch-1"}, &ar); err != nil {
					t.Error(err)
					return
				}
				ar.Spec.Released = true
				if err := fc.Update(ctx, &ar); err != nil {
					t.Error(err)
				}
			},
			want: "released",
		},
		"subject removed": {
			mutate: func(t *testing.T, fc client.Client) {
				var ac v1alpha1.AccessCatalog
				if err := fc.Get(ctx, types.NamespacedName{Name: v1alpha1.DefaultAccessCatalogName}, &ac); err != nil {
					t.Error(err)
					return
				}
				ac.Spec.Subjects[0].When[0].Values = []string{"system:serviceaccount:agents:someone-else"}
				if err := fc.Update(ctx, &ac); err != nil {
					t.Error(err)
				}
			},
			want: "does not satisfy subject",
		},
		"grant edited": {
			mutate: func(t *testing.T, fc client.Client) {
				var ac v1alpha1.AccessCatalog
				if err := fc.Get(ctx, types.NamespacedName{Name: v1alpha1.DefaultAccessCatalogName}, &ac); err != nil {
					t.Error(err)
					return
				}
				cfg := configPatchGrantConfig("10.0.0.11:50000", nil)
				cfg["configPatch"].(map[string]any)["allowedEdits"].([]map[string]string)[0]["valuePattern"] = `^[0-3]$`
				ac.Spec.Grants[0].Config = makeRawJSON(t, cfg)
				if err := fc.Update(ctx, &ac); err != nil {
					t.Error(err)
				}
			},
			want: "changed before the machine config was read",
		},
		"endpoint remapped": {
			mutate: func(t *testing.T, fc client.Client) {
				var ac v1alpha1.AccessCatalog
				if err := fc.Get(ctx, types.NamespacedName{Name: v1alpha1.DefaultAccessCatalogName}, &ac); err != nil {
					t.Error(err)
					return
				}
				ac.Spec.Grants[0].Config = makeRawJSON(t, configPatchGrantConfig("10.0.0.99:50000", nil))
				if err := fc.Update(ctx, &ac); err != nil {
					t.Error(err)
				}
			},
			want: "changed before the machine config was read",
		},
	} {
		t.Run(name, func(t *testing.T) {
			fc, tu, _, cluster, rec := newConfigPatchFakeEnv(t, raw)
			var once sync.Once
			cluster.nodeVersionHook = func(context.Context, string) (string, error) {
				once.Do(func() { tc.mutate(t, fc) })
				return "v1.11.6", nil
			}
			if _, err := rec.Reconcile(ctx, ctrl.Request{NamespacedName: client.ObjectKeyFromObject(tu)}); err != nil {
				t.Fatal(err)
			}
			st := getConfigPatchStatus(t, fc, tu)
			if st.ConfigPatch != nil || !strings.Contains(st.Message, tc.want) {
				t.Fatalf("status = %+v, want no preview and %q", st, tc.want)
			}
			if n := configReads(cluster); n != 0 {
				t.Fatalf("machine config read %d times after the request lost authorization", n)
			}
		})
	}
}

// TestConfigPatchHandoffDuringPreludeSendsNoConfigGet: when the connection
// is lost during the identity reads, the rest of the prelude fails instead
// of reconnecting, and neither machine gets a config Get.
func TestConfigPatchHandoffDuringPreludeSendsNoConfigGet(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	pki := newTestPKI(t)
	raw, _ := generatedMachineConfig(t, machinetype.TypeControlPlane)
	startBackend := func(svc *fakeMachineServer, cosi *recordingCOSIState) (*grpc.Server, string) {
		lis, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		srv := grpc.NewServer(grpc.Creds(credentials.NewTLS(pki.srvTLS)))
		machine.RegisterMachineServiceServer(srv, svc)
		cosiapi.RegisterStateServer(srv, sensitiveCOSIState{cosi})
		go func() { _ = srv.Serve(lis) }()
		t.Cleanup(srv.Stop)
		return srv, lis.Addr().String()
	}
	svcA := &fakeMachineServer{version: "v1.11.6", hostname: "cp-1", bootTime: 1700000000}
	svcB := &fakeMachineServer{version: "v1.11.6", hostname: "cp-1", bootTime: 1700000000}
	cosiA := newConfigPatchCOSIState(t, ctx, raw, "uuid-cp-1")
	cosiB := newConfigPatchCOSIState(t, ctx, raw, "uuid-cp-1")
	srvA, addrA := startBackend(svcA, cosiA)
	_, addrB := startBackend(svcB, cosiB)
	var once sync.Once
	cosiA.onGet = func(_ context.Context, resourceType string) {
		if resourceType != taloshw.SystemInformationType {
			return
		}
		// Drain A during the first identity read; the rest of the prelude
		// reconnects to B.
		once.Do(func() {
			go srvA.GracefulStop()
			time.Sleep(200 * time.Millisecond)
		})
	}
	addr := startHandoffProxy(t, addrA, addrB)

	factory := newLiveFactory(t, pki, nil)
	admin, cleanup, err := factory.ForConfigPatchPreview(ctx, "jita:configpatch-prelude-handoff", time.Now().Add(time.Minute), addr, pki.caCertPEM)
	if err != nil {
		t.Fatal(err)
	}
	defer cleanup()
	gateCalls := 0
	_, err = admin.ReadConfigPatchEvidence(ctx, addr, func(context.Context) error { gateCalls++; return nil })
	if !errors.Is(err, errTransportLost) {
		t.Fatalf("got %v, want %v", err, errTransportLost)
	}
	if gateCalls != 0 {
		t.Fatal("the authorization gate ran after the connection was lost")
	}
	for label, cosi := range map[string]*recordingCOSIState{"A": cosiA, "B": cosiB} {
		for _, g := range cosi.recorded() {
			if strings.HasPrefix(g, taloscfg.MachineConfigType+"/") {
				t.Fatalf("machine %s served a config Get after the handoff: %v", label, cosi.recorded())
			}
		}
	}
	svcB.mu.Lock()
	defer svcB.mu.Unlock()
	if len(svcB.calledMethods) != 0 || len(cosiB.recorded()) != 0 {
		t.Fatalf("the preview client reconnected to the second machine: %v %v", svcB.calledMethods, cosiB.recorded())
	}
}

// TestConfigPatchConnectionLossBeforeConfigGetSendsNoGet: the first machine
// drops the connection while the send-time authorization gate runs, after
// the prelude and before the config Get. The preview client doesn't
// reconnect, so neither that machine nor the one a reconnect would reach
// gets the Get. "noticed" waits until the client sees the connection closed
// before the gate returns, so the transport check refuses the Get; in
// "unnoticed" the gate returns at once, so the Get may get past the check
// and must then fail on the closed connection without a redial.
func TestConfigPatchConnectionLossBeforeConfigGetSendsNoGet(t *testing.T) {
	for _, wait := range []bool{true, false} {
		name := "unnoticed"
		if wait {
			name = "noticed"
		}
		t.Run(name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
			defer cancel()
			pki := newTestPKI(t)
			raw, _ := generatedMachineConfig(t, machinetype.TypeControlPlane)
			startBackend := func(svc *fakeMachineServer, cosi *recordingCOSIState) (*grpc.Server, string) {
				lis, err := net.Listen("tcp", "127.0.0.1:0")
				if err != nil {
					t.Fatal(err)
				}
				srv := grpc.NewServer(grpc.Creds(credentials.NewTLS(pki.srvTLS)))
				machine.RegisterMachineServiceServer(srv, svc)
				cosiapi.RegisterStateServer(srv, sensitiveCOSIState{cosi})
				go func() { _ = srv.Serve(lis) }()
				t.Cleanup(srv.Stop)
				return srv, lis.Addr().String()
			}
			svcA := &fakeMachineServer{version: "v1.11.6", hostname: "cp-1", bootTime: 1700000000}
			svcB := &fakeMachineServer{version: "v1.11.6", hostname: "cp-1", bootTime: 1700000000}
			cosiA := newConfigPatchCOSIState(t, ctx, raw, "uuid-cp-1")
			cosiB := newConfigPatchCOSIState(t, ctx, raw, "uuid-cp-1")
			srvA, addrA := startBackend(svcA, cosiA)
			_, addrB := startBackend(svcB, cosiB)
			addr := startHandoffProxy(t, addrA, addrB)

			factory := newLiveFactory(t, pki, nil)
			admin, cleanup, err := factory.ForConfigPatchPreview(ctx, "jita:configpatch-drop-before-get", time.Now().Add(time.Minute), addr, pki.caCertPEM)
			if err != nil {
				t.Fatal(err)
			}
			defer cleanup()
			conn := admin.(*liveClient).raw.Conn()
			gateCalls := 0
			_, err = admin.ReadConfigPatchEvidence(ctx, addr, func(gctx context.Context) error {
				gateCalls++
				// A stops: its connection closes and the proxy would send any
				// new connection to B.
				srvA.Stop()
				if wait {
					for conn.GetState() == connectivity.Ready {
						if !conn.WaitForStateChange(gctx, connectivity.Ready) {
							return gctx.Err()
						}
					}
				}
				return nil
			})
			if err == nil {
				t.Fatal("evidence read across a dropped connection")
			}
			if gateCalls != 1 {
				t.Fatalf("gate ran %d times, want 1", gateCalls)
			}
			if wait && !errors.Is(err, errTransportLost) {
				t.Fatalf("got %v, want %v", err, errTransportLost)
			}
			for label, cosi := range map[string]*recordingCOSIState{"A": cosiA, "B": cosiB} {
				for _, g := range cosi.recorded() {
					if strings.HasPrefix(g, taloscfg.MachineConfigType+"/") {
						t.Fatalf("machine %s served a config Get: %v", label, cosi.recorded())
					}
				}
			}
			svcB.mu.Lock()
			defer svcB.mu.Unlock()
			if len(svcB.calledMethods) != 0 || len(cosiB.recorded()) != 0 {
				t.Fatalf("the preview client reconnected to the second machine: %v %v", svcB.calledMethods, cosiB.recorded())
			}
		})
	}
}

// TestSingleTransportDialsOnce: the preview dialer opens one connection, only
// to the pinned endpoint, and refuses every later dial.
func TestSingleTransportDialsOnce(t *testing.T) {
	lis, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	var mu sync.Mutex
	var accepted []net.Conn
	t.Cleanup(func() {
		_ = lis.Close()
		mu.Lock()
		defer mu.Unlock()
		for _, c := range accepted {
			_ = c.Close()
		}
	})
	go func() {
		for {
			c, err := lis.Accept()
			if err != nil {
				return
			}
			mu.Lock()
			accepted = append(accepted, c)
			mu.Unlock()
		}
	}()
	want, err := talos.ConfigPatchEndpoint(lis.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	foreign := &singleTransport{want: want}
	if c, err := foreign.dial(ctx, "127.0.0.2:1"); err == nil {
		_ = c.Close()
		t.Fatal("dialed an address other than the pinned endpoint")
	}

	st := &singleTransport{want: want}
	c, err := st.dial(ctx, lis.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	if st.lost() {
		t.Fatal("an open connection reported lost")
	}
	if c2, err := st.dial(ctx, lis.Addr().String()); !errors.Is(err, errTransportLost) {
		if c2 != nil {
			_ = c2.Close()
		}
		t.Fatalf("second dial: %v, want %v", err, errTransportLost)
	}
	if !st.lost() {
		t.Fatal("a refused redial was not reported")
	}
	_ = c.Close()
	if err := st.current(nil, c.LocalAddr().String()); !errors.Is(err, errTransportLost) {
		t.Fatalf("closed transport is current: %v", err)
	}
}

// TestConfigPatchGateStopsTheLiveGet: on the live client a refusing gate
// means the node never receives the config Get, and the guard refuses a
// config Get that carries no gate at all.
func TestConfigPatchGateStopsTheLiveGet(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	pki := newTestPKI(t)
	raw, _ := generatedMachineConfig(t, machinetype.TypeControlPlane)
	cosi := newConfigPatchCOSIState(t, ctx, raw, "uuid-cp-1")
	svc := &fakeMachineServer{version: "v1.11.6", hostname: "cp-1", bootTime: 1700000000}
	addr := startFakeTalosServerWithCOSI(t, pki, svc, cosi)
	factory := newLiveFactory(t, pki, nil)
	admin, cleanup, err := factory.ForConfigPatchPreview(ctx, "jita:configpatch-gate", time.Now().Add(time.Minute), addr, pki.caCertPEM)
	if err != nil {
		t.Fatal(err)
	}
	defer cleanup()
	refused := errors.New("revoked")
	if _, err := admin.ReadConfigPatchEvidence(ctx, addr, func(context.Context) error { return refused }); !errors.Is(err, refused) {
		t.Fatalf("got %v, want the gate's error", err)
	}
	if _, err := admin.ReadConfigPatchEvidence(ctx, addr, nil); err == nil {
		t.Fatal("evidence read without a gate")
	}
	live := admin.(*liveClient)
	restore := live.guard.withOperation(rpcOpConfigPatchPreview, nil)
	_, unboundErr := live.readActiveMachineConfig(ctx)
	// Session-bound but ungated, so only the gate requirement can stop it.
	_, err = live.readActiveMachineConfig(withSessionBinding(ctx, &sessionBinding{want: live.transport.want}))
	restore()
	if unboundErr == nil || !strings.Contains(unboundErr.Error(), "TLS session binding") {
		t.Fatalf("unbound config Get: %v", unboundErr)
	}
	if err == nil || !strings.Contains(err.Error(), "send-time authorization gate") {
		t.Fatalf("ungated config Get: %v", err)
	}
	for _, g := range cosi.recorded() {
		if strings.HasPrefix(g, taloscfg.MachineConfigType+"/") {
			t.Fatalf("the node received a config Get: %v", cosi.recorded())
		}
	}
}

// TestConfigPatchPreviewRetriesWhileAwaitingProviderValidation: a request
// that is Pending before the provider validates the current catalog is
// retried, not stranded, until its pending deadline.
func TestConfigPatchPreviewRetriesWhileAwaitingProviderValidation(t *testing.T) {
	ctx := context.Background()
	raw, _ := generatedMachineConfig(t, machinetype.TypeControlPlane)
	fc, tu, _, cluster, rec := newConfigPatchFakeEnv(t, raw)
	var ap v1alpha1.AccessProvider
	if err := fc.Get(ctx, types.NamespacedName{Name: talos.ProviderName}, &ap); err != nil {
		t.Fatal(err)
	}
	ap.Status.ObservedCatalogUID = "catalog-uid-old"
	if err := fc.Status().Update(ctx, &ap); err != nil {
		t.Fatal(err)
	}
	res, err := rec.Reconcile(ctx, ctrl.Request{NamespacedName: client.ObjectKeyFromObject(tu)})
	if err != nil {
		t.Fatal(err)
	}
	if res.RequeueAfter != configPatchAwaitRetry {
		t.Fatalf("RequeueAfter = %v, want %v", res.RequeueAfter, configPatchAwaitRetry)
	}
	st := getConfigPatchStatus(t, fc, tu)
	if st.ConfigPatch != nil || !strings.Contains(st.Message, "waiting to preview") {
		t.Fatalf("status = %+v", st)
	}
	if configReads(cluster) != 0 {
		t.Fatal("machine config read before provider validation")
	}

	// The provider catches up: the next pass publishes.
	ap.Status.ObservedCatalogUID = "catalog-uid-1"
	if err := fc.Status().Update(ctx, &ap); err != nil {
		t.Fatal(err)
	}
	if _, err := rec.Reconcile(ctx, ctrl.Request{NamespacedName: client.ObjectKeyFromObject(tu)}); err != nil {
		t.Fatal(err)
	}
	if getConfigPatchStatus(t, fc, tu).ConfigPatch == nil {
		t.Fatal("no preview after provider validation")
	}

	// Past the pending deadline the retry stops: the request is denied
	// outright and the core controller expires it.
	fc2, tu2, _, _, rec2 := newConfigPatchFakeEnv(t, raw)
	if err := fc2.Get(ctx, types.NamespacedName{Name: talos.ProviderName}, &ap); err != nil {
		t.Fatal(err)
	}
	ap.Status.ObservedCatalogUID = "catalog-uid-old"
	if err := fc2.Status().Update(ctx, &ap); err != nil {
		t.Fatal(err)
	}
	later := configPatchTestClock.Add(2 * time.Hour)
	rec2.Clock = func() time.Time { return later }
	res, err = rec2.Reconcile(ctx, ctrl.Request{NamespacedName: client.ObjectKeyFromObject(tu2)})
	if err != nil {
		t.Fatal(err)
	}
	if st := getConfigPatchStatus(t, fc2, tu2); res.RequeueAfter != 0 || !strings.Contains(st.Message, "pending deadline") {
		t.Fatalf("after the deadline: RequeueAfter = %v, status = %+v", res.RequeueAfter, st)
	}
}

func TestMapConfigPatchPolicyEnqueuesWaitingPreviews(t *testing.T) {
	ctx := context.Background()
	raw, _ := generatedMachineConfig(t, machinetype.TypeControlPlane)
	fc, tu, _, _, rec := newConfigPatchFakeEnv(t, raw)
	done := &v1alpha1.TalosUpgrade{
		ObjectMeta: metav1.ObjectMeta{Name: "reboot-done", Namespace: "jita"},
		Spec:       v1alpha1.TalosUpgradeSpec{Operation: v1alpha1.TalosOperationReboot, Nodes: []string{"cp-1"}},
	}
	if err := fc.Create(ctx, done); err != nil {
		t.Fatal(err)
	}
	want := []string{tu.Name}
	for name, obj := range map[string]client.Object{
		"catalog":  &v1alpha1.AccessCatalog{ObjectMeta: metav1.ObjectMeta{Name: v1alpha1.DefaultAccessCatalogName}},
		"provider": &v1alpha1.AccessProvider{ObjectMeta: metav1.ObjectMeta{Name: talos.ProviderName}},
	} {
		var got []string
		for _, r := range rec.mapConfigPatchPolicy(ctx, obj) {
			got = append(got, r.Name)
		}
		if strings.Join(got, ",") != strings.Join(want, ",") {
			t.Errorf("%s change enqueued %v, want %v", name, got, want)
		}
	}
	for name, obj := range map[string]client.Object{
		"other catalog":  &v1alpha1.AccessCatalog{ObjectMeta: metav1.ObjectMeta{Name: "other"}},
		"other provider": &v1alpha1.AccessProvider{ObjectMeta: metav1.ObjectMeta{Name: "kubernetes"}},
	} {
		if got := rec.mapConfigPatchPolicy(ctx, obj); len(got) != 0 {
			t.Errorf("%s change enqueued %v", name, got)
		}
	}
}
