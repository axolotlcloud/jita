package upgrade

import (
	"context"
	"encoding/json"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	cosiapi "github.com/cosi-project/runtime/api/v1alpha1"
	"github.com/go-logr/logr/funcr"
	"github.com/siderolabs/talos/pkg/machinery/api/machine"
	machinetype "github.com/siderolabs/talos/pkg/machinery/config/machine"
	taloscfg "github.com/siderolabs/talos/pkg/machinery/resources/config"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/metadata"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"
	"sigs.k8s.io/controller-runtime/pkg/log"

	"github.com/axolotlcloud/jita/api/v1alpha1"
	"github.com/axolotlcloud/jita/pkg/provider/talos"
)

// captureLogs returns a context whose logger records every line.
func captureLogs(ctx context.Context) (context.Context, func() string) {
	var mu sync.Mutex
	var logs strings.Builder
	logCtx := log.IntoContext(ctx, funcr.New(func(prefix, args string) {
		mu.Lock()
		defer mu.Unlock()
		logs.WriteString(prefix + " " + args + "\n")
	}, funcr.Options{Verbosity: 10}))
	return logCtx, func() string {
		mu.Lock()
		defer mu.Unlock()
		return logs.String()
	}
}

// newLiveConfigPatchEnv is the fake Kubernetes env wired to the real
// guarded client against a fake TLS Talos server at addr.
func newLiveConfigPatchEnv(t *testing.T, ctx context.Context, pki testPKI, addr string, raw []byte) (client.Client, *v1alpha1.TalosUpgrade, *Reconciler) {
	t.Helper()
	fc, tu, _, _, rec := newConfigPatchFakeEnvAt(t, addr, pki.caCertPEM, map[string][]byte{addr: raw})
	rec.ClientFactory = newLiveFactory(t, pki, nil)
	// The live factory mints certificates against the real clock, so the
	// request is recreated within its pending deadline on that clock.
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
	return fc, tu, rec
}

// TestConfigPatchPreviewDoesNotPublishNodeReportedStrings: successful
// Version, Hostname, SystemStat, and SystemInformation replies carry
// canaries. Status and logs show the catalog's node name, the provider-owned
// release-line literal, and a commitment, never the reported strings or the
// reported patch number.
func TestConfigPatchPreviewDoesNotPublishNodeReportedStrings(t *testing.T) {
	raw, _ := generatedMachineConfig(t, machinetype.TypeControlPlane)
	const (
		hostCanary = "SENTINEL-host.token-0123456789abcdef"
		uuidCanary = "SENTINEL-uuid-0123456789abcdef"
	)
	for name, tc := range map[string]struct {
		version  string
		hostname string
		uuid     string
		// line is the published release line when the preview is published.
		line string
		// refusal is in the status message when the preview is refused.
		refusal string
		// private must appear in neither status nor logs.
		private []string
	}{
		"hostname and hardware UUID": {version: "v1.11.6", hostname: hostCanary, uuid: uuidCanary, line: "v1.11", private: []string{"v1.11.6"}},
		// A patch number the provider never vetted, within an allowed release
		// line: only the line is published.
		"unvetted patch in an allowed line": {version: "v1.11.99", hostname: "cp-1", uuid: "uuid-cp-1", line: "v1.11", private: []string{"1.11.99", ".99"}},
		"long patch in an allowed line":     {version: "v1.10.4823", hostname: "cp-1", uuid: "uuid-cp-1", line: "v1.10", private: []string{"4823"}},
		"suffixed version":                  {version: "v1.11.6-SENTINEL-version", hostname: "cp-1", uuid: "uuid-cp-1", refusal: "vMAJOR.MINOR.PATCH"},
		// A private build identifier in release-tag syntax.
		"well-formed unsupported version": {version: "v7.31.4823", hostname: "cp-1", uuid: "uuid-cp-1", refusal: "not on a supported release line", private: []string{"7.31", "4823"}},
	} {
		t.Run(name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
			defer cancel()
			pki := newTestPKI(t)
			cosi := newConfigPatchCOSIState(t, ctx, raw, tc.uuid)
			svc := &fakeMachineServer{version: tc.version, hostname: tc.hostname, statHostname: hostCanary, bootTime: 1700000000}
			addr := startFakeTalosServerWithCOSI(t, pki, svc, cosi)
			fc, tu, rec := newLiveConfigPatchEnv(t, ctx, pki, addr, raw)

			logCtx, logs := captureLogs(ctx)
			if _, err := rec.Reconcile(logCtx, ctrl.Request{NamespacedName: client.ObjectKeyFromObject(tu)}); err != nil {
				t.Fatal(err)
			}
			st := getConfigPatchStatus(t, fc, tu)
			if tc.line != "" {
				p := st.ConfigPatch
				if p == nil {
					t.Fatalf("no preview: %s", st.Message)
				}
				want := talos.ConfigPatchNodeEvidenceSHA256(talos.ConfigPatchNodeEvidence{
					TalosVersion: tc.version, Hostname: tc.hostname, HardwareUUID: tc.uuid, BootProof: "boot-time:1700000000",
				}, raw)
				if p.Node != "cp-1" || p.Endpoint != addr || p.TalosReleaseLine != tc.line || p.NodeEvidenceSHA256 != want {
					t.Fatalf("unexpected preview identity: %+v (want evidence %s)", p, want)
				}
			} else if st.ConfigPatch != nil || !strings.Contains(st.Message, tc.refusal) {
				t.Fatalf("status = %+v, want no preview and a version refusal", st)
			}
			out, err := json.Marshal(st)
			if err != nil {
				t.Fatal(err)
			}
			for label, text := range map[string]string{"status": string(out), "logs": logs()} {
				if strings.Contains(text, "SENTINEL") {
					t.Fatalf("%s contains a node-reported canary: %s", label, text)
				}
				for _, private := range tc.private {
					if strings.Contains(text, private) {
						t.Fatalf("%s contains %q from the reported version: %s", label, private, text)
					}
				}
			}
		})
	}
}

// startRoutingAwareTalosServer starts a fake Talos API that records whether
// any call carried node routing metadata.
func startRoutingAwareTalosServer(t *testing.T, pki testPKI, svc *fakeMachineServer, cosi cosiapi.StateServer) (string, func() []string) {
	t.Helper()
	var mu sync.Mutex
	var routed []string
	record := func(ctx context.Context, method string) {
		md, _ := metadata.FromIncomingContext(ctx)
		if len(md.Get("node")) > 0 || len(md.Get("nodes")) > 0 {
			mu.Lock()
			routed = append(routed, method)
			mu.Unlock()
		}
	}
	lis, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	srv := grpc.NewServer(
		grpc.Creds(credentials.NewTLS(pki.srvTLS)),
		grpc.UnaryInterceptor(func(ctx context.Context, req any, info *grpc.UnaryServerInfo, handler grpc.UnaryHandler) (any, error) {
			record(ctx, info.FullMethod)
			return handler(ctx, req)
		}),
		grpc.StreamInterceptor(func(srv any, ss grpc.ServerStream, info *grpc.StreamServerInfo, handler grpc.StreamHandler) error {
			record(ss.Context(), info.FullMethod)
			return handler(srv, ss)
		}),
	)
	machine.RegisterMachineServiceServer(srv, svc)
	cosiapi.RegisterStateServer(srv, sensitiveCOSIState{cosi})
	go func() { _ = srv.Serve(lis) }()
	t.Cleanup(srv.Stop)
	return lis.Addr().String(), func() []string {
		mu.Lock()
		defer mu.Unlock()
		return append([]string(nil), routed...)
	}
}

// TestConfigPatchPreviewReadsAreServedLocally: the pinned endpoint forwards
// any call that names a node to another machine. The preview sends no
// routing metadata, so every read is answered by the pinned endpoint.
func TestConfigPatchPreviewReadsAreServedLocally(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	pki := newTestPKI(t)
	raw, _ := generatedMachineConfig(t, machinetype.TypeControlPlane)
	other := &fakeMachineServer{version: "v1.11.6", hostname: "SENTINEL-forwarded", bootTime: 1600000000}
	pinned := &fakeMachineServer{
		version: "v1.11.6", hostname: "cp-1", bootTime: 1700000000,
		// apid forwards a call routed to its own address to "other".
		peers: map[string]*fakeMachineServer{"127.0.0.1": other},
	}
	cosi := newConfigPatchCOSIState(t, ctx, raw, "uuid-cp-1")
	addr, routed := startRoutingAwareTalosServer(t, pki, pinned, cosi)
	factory := newLiveFactory(t, pki, nil)
	admin, cleanup, err := factory.ForConfigPatchPreview(ctx, "jita:configpatch-local", time.Now().Add(time.Minute), addr, pki.caCertPEM)
	if err != nil {
		t.Fatal(err)
	}
	defer cleanup()

	ev, err := admin.ReadConfigPatchEvidence(ctx, addr, allowConfigRead)
	if err != nil {
		t.Fatalf("ReadConfigPatchEvidence: %v", err)
	}
	clear(ev.Config)
	if got := routed(); len(got) != 0 {
		t.Fatalf("preview reads carried node routing metadata: %v", got)
	}
	if ev.Before.Identity != "cp-1" || ev.Before != ev.After {
		t.Fatalf("evidence did not come from the pinned endpoint: %+v %+v", ev.Before, ev.After)
	}
	other.mu.Lock()
	defer other.mu.Unlock()
	if len(other.calledMethods) != 0 {
		t.Fatalf("reads were forwarded to another machine: %v", other.calledMethods)
	}
	configGets := 0
	for _, g := range cosi.recorded() {
		if g == taloscfg.MachineConfigType+"/"+taloscfg.ActiveID {
			configGets++
		}
	}
	if configGets != 1 {
		t.Fatalf("the pinned endpoint served %d config Gets", configGets)
	}
}

// interceptedEnv wraps the fake env's API reader or client with funcs.
func interceptedClient(t *testing.T, fc client.Client, funcs interceptor.Funcs) client.WithWatch {
	t.Helper()
	ww, ok := fc.(client.WithWatch)
	if !ok {
		t.Fatal("fake client does not support watches")
	}
	return interceptor.NewClient(ww, funcs)
}

func releaseRequest(t *testing.T, c client.Client) {
	t.Helper()
	ctx := context.Background()
	var ar v1alpha1.AccessRequest
	if err := c.Get(ctx, types.NamespacedName{Namespace: "jita", Name: "ar-patch-1"}, &ar); err != nil {
		t.Error(err)
		return
	}
	ar.Spec.Released = true
	if err := c.Update(ctx, &ar); err != nil {
		t.Error(err)
	}
}

// TestConfigPatchReleaseDuringBlockedProviderValidation: the request is
// released while a live check waits on provider validation's TalosUpgrade
// read, after it has already read the request. The send-time gate sends no
// config Get, and the pre-publication check publishes nothing.
func TestConfigPatchReleaseDuringBlockedProviderValidation(t *testing.T) {
	ctx := context.Background()
	raw, _ := generatedMachineConfig(t, machinetype.TypeControlPlane)
	for name, tc := range map[string]struct {
		arm        func(cluster *fakeTalosCluster, armed *atomic.Bool)
		wantReads  int
		wantReason string
	}{
		"send-time gate": {
			arm: func(cluster *fakeTalosCluster, armed *atomic.Bool) {
				cluster.nodeVersionHook = func(context.Context, string) (string, error) {
					armed.Store(true)
					return "v1.11.6", nil
				}
			},
			wantReads:  0,
			wantReason: "released",
		},
		"pre-publication check": {
			arm: func(cluster *fakeTalosCluster, armed *atomic.Bool) {
				cluster.configReadHook = func(context.Context, string) { armed.Store(true) }
			},
			wantReads:  1,
			wantReason: "released",
		},
	} {
		t.Run(name, func(t *testing.T) {
			fc, tu, _, cluster, rec := newConfigPatchFakeEnv(t, raw)
			var armed, released atomic.Bool
			tc.arm(cluster, &armed)
			rec.APIReader = interceptedClient(t, fc, interceptor.Funcs{
				Get: func(ctx context.Context, c client.WithWatch, key client.ObjectKey, obj client.Object, opts ...client.GetOption) error {
					// Provider validation reads the TalosUpgrade after the
					// check has read the request; release it meanwhile.
					if _, ok := obj.(*v1alpha1.TalosUpgrade); ok && armed.Load() && released.CompareAndSwap(false, true) {
						releaseRequest(t, fc)
					}
					return c.Get(ctx, key, obj, opts...)
				},
			})
			if _, err := rec.Reconcile(ctx, ctrl.Request{NamespacedName: client.ObjectKeyFromObject(tu)}); err != nil {
				t.Fatal(err)
			}
			if !released.Load() {
				t.Fatal("the test did not release the request during provider validation")
			}
			st := getConfigPatchStatus(t, fc, tu)
			if st.ConfigPatch != nil || !strings.Contains(st.Message, tc.wantReason) {
				t.Fatalf("status = %+v, want no preview and %q", st, tc.wantReason)
			}
			if n := configReads(cluster); n != tc.wantReads {
				t.Fatalf("machine config read %d times, want %d", n, tc.wantReads)
			}
		})
	}
}

// TestConfigPatchPolicyChangeDuringBlockedProviderValidation: the catalog,
// the requester ServiceAccount, or the AccessProvider changes while a live
// check waits on provider validation's TalosUpgrade read, after it has read
// them. The request itself doesn't change. The send-time gate sends no config
// Get, the pre-publication check publishes nothing, and the preview is
// retried promptly instead of settling.
func TestConfigPatchPolicyChangeDuringBlockedProviderValidation(t *testing.T) {
	ctx := context.Background()
	raw, _ := generatedMachineConfig(t, machinetype.TypeControlPlane)
	boundaries := map[string]struct {
		arm       func(cluster *fakeTalosCluster, armed *atomic.Bool)
		wantReads int
	}{
		"send-time gate": {
			arm: func(cluster *fakeTalosCluster, armed *atomic.Bool) {
				cluster.nodeVersionHook = func(context.Context, string) (string, error) {
					armed.Store(true)
					return "v1.11.6", nil
				}
			},
			wantReads: 0,
		},
		"pre-publication check": {
			arm: func(cluster *fakeTalosCluster, armed *atomic.Bool) {
				cluster.configReadHook = func(context.Context, string) { armed.Store(true) }
			},
			wantReads: 1,
		},
	}
	changes := map[string]struct {
		change func(t *testing.T, c client.Client)
		want   string
	}{
		"catalog subject removed": {
			change: func(t *testing.T, c client.Client) {
				var ac v1alpha1.AccessCatalog
				if err := c.Get(ctx, types.NamespacedName{Name: v1alpha1.DefaultAccessCatalogName}, &ac); err != nil {
					t.Error(err)
					return
				}
				ac.Spec.Subjects[0].When[0].Values = []string{"system:serviceaccount:agents:someone-else"}
				if err := c.Update(ctx, &ac); err != nil {
					t.Error(err)
				}
			},
			want: "the AccessCatalog changed during the authorization check",
		},
		"requester ServiceAccount changed": {
			change: func(t *testing.T, c client.Client) {
				var sa corev1.ServiceAccount
				if err := c.Get(ctx, types.NamespacedName{Namespace: "agents", Name: "upgrader"}, &sa); err != nil {
					t.Error(err)
					return
				}
				sa.Labels = map[string]string{"changed": "true"}
				if err := c.Update(ctx, &sa); err != nil {
					t.Error(err)
				}
			},
			want: "the requester ServiceAccount changed during the authorization check",
		},
		"requester ServiceAccount deletion started": {
			change: func(t *testing.T, c client.Client) {
				startServiceAccountDeletion(t, c)
			},
			want: "the requester ServiceAccount changed during the authorization check",
		},
		"AccessProvider status changed": {
			change: func(t *testing.T, c client.Client) {
				var ap v1alpha1.AccessProvider
				if err := c.Get(ctx, types.NamespacedName{Name: talos.ProviderName}, &ap); err != nil {
					t.Error(err)
					return
				}
				ap.Status.Grants[0].Conditions[0].Message = "revalidated by test"
				if err := c.Status().Update(ctx, &ap); err != nil {
					t.Error(err)
				}
			},
			want: "the AccessProvider changed during the authorization check",
		},
	}
	for bName, b := range boundaries {
		for cName, ch := range changes {
			t.Run(bName+"/"+cName, func(t *testing.T) {
				fc, tu, _, cluster, rec := newConfigPatchFakeEnv(t, raw)
				var armed, changed atomic.Bool
				b.arm(cluster, &armed)
				rec.APIReader = interceptedClient(t, fc, interceptor.Funcs{
					Get: func(ctx context.Context, c client.WithWatch, key client.ObjectKey, obj client.Object, opts ...client.GetOption) error {
						if _, ok := obj.(*v1alpha1.TalosUpgrade); ok && armed.Load() && changed.CompareAndSwap(false, true) {
							ch.change(t, fc)
						}
						return c.Get(ctx, key, obj, opts...)
					},
				})
				res, err := rec.Reconcile(ctx, ctrl.Request{NamespacedName: client.ObjectKeyFromObject(tu)})
				if err != nil {
					t.Fatal(err)
				}
				if !changed.Load() {
					t.Fatal("the test did not change the policy during provider validation")
				}
				st := getConfigPatchStatus(t, fc, tu)
				if st.ConfigPatch != nil || !strings.Contains(st.Message, ch.want) {
					t.Fatalf("status = %+v, want no preview and %q", st, ch.want)
				}
				if res.RequeueAfter != configPatchChurnRetry {
					t.Fatalf("requeue after %v, want a prompt retry (%v)", res.RequeueAfter, configPatchChurnRetry)
				}
				if n := configReads(cluster); n != b.wantReads {
					t.Fatalf("machine config read %d times, want %d", n, b.wantReads)
				}
			})
		}
	}
}

// TestConfigPatchStatusConflictRevalidates: the policy changes and the
// preview's status write conflicts. The retry reruns the live check instead
// of rebasing the already-built preview onto the latest object.
func TestConfigPatchStatusConflictRevalidates(t *testing.T) {
	ctx := context.Background()
	raw, _ := generatedMachineConfig(t, machinetype.TypeControlPlane)
	fc, tu, _, cluster, rec := newConfigPatchFakeEnv(t, raw)
	var conflicted atomic.Bool
	rec.Client = interceptedClient(t, fc, interceptor.Funcs{
		SubResourceUpdate: func(ctx context.Context, c client.Client, sub string, obj client.Object, opts ...client.SubResourceUpdateOption) error {
			if u, ok := obj.(*v1alpha1.TalosUpgrade); ok && sub == "status" && u.Status.ConfigPatch != nil && conflicted.CompareAndSwap(false, true) {
				var ac v1alpha1.AccessCatalog
				if err := fc.Get(ctx, types.NamespacedName{Name: v1alpha1.DefaultAccessCatalogName}, &ac); err != nil {
					return err
				}
				ac.Spec.Subjects[0].When[0].Values = []string{"system:serviceaccount:agents:someone-else"}
				if err := fc.Update(ctx, &ac); err != nil {
					return err
				}
				return apierrors.NewConflict(schema.GroupResource{Group: v1alpha1.GroupVersion.Group, Resource: "talosupgrades"}, u.Name, nil)
			}
			return c.SubResource(sub).Update(ctx, obj, opts...)
		},
	})
	key := client.ObjectKeyFromObject(tu)
	res, err := rec.Reconcile(ctx, ctrl.Request{NamespacedName: key})
	if err != nil {
		t.Fatal(err)
	}
	if !conflicted.Load() {
		t.Fatal("the preview's status write was not attempted")
	}
	if st := getConfigPatchStatus(t, fc, tu); st.ConfigPatch != nil {
		t.Fatalf("preview published after a conflict: %+v", st)
	}
	if res.RequeueAfter == 0 || res.RequeueAfter > time.Second {
		t.Fatalf("RequeueAfter = %v, want a prompt retry", res.RequeueAfter)
	}
	if _, err := rec.Reconcile(ctx, ctrl.Request{NamespacedName: key}); err != nil {
		t.Fatal(err)
	}
	st := getConfigPatchStatus(t, fc, tu)
	if st.ConfigPatch != nil || !strings.Contains(st.Message, "does not satisfy subject") {
		t.Fatalf("status = %+v, want no preview and the subject denial", st)
	}
	if n := configReads(cluster); n != 1 {
		t.Fatalf("machine config read %d times", n)
	}
}

// TestConfigPatchPreviewValidUntilCappedAtPendingDeadline: a preview is
// never shown as valid past the request's pending deadline.
func TestConfigPatchPreviewValidUntilCappedAtPendingDeadline(t *testing.T) {
	ctx := context.Background()
	raw, _ := generatedMachineConfig(t, machinetype.TypeControlPlane)
	fc, tu, ar, _, rec := newConfigPatchFakeEnv(t, raw)
	// The default pending timeout is one hour: the deadline is two minutes
	// away, inside the five-minute preview TTL.
	if err := fc.Get(ctx, client.ObjectKeyFromObject(ar), ar); err != nil {
		t.Fatal(err)
	}
	if err := fc.Delete(ctx, ar); err != nil {
		t.Fatal(err)
	}
	ar.ResourceVersion, ar.CreationTimestamp = "", metav1.NewTime(configPatchTestClock.Add(-58*time.Minute))
	if err := fc.Create(ctx, ar); err != nil {
		t.Fatal(err)
	}
	ar.Status = v1alpha1.AccessRequestStatus{Phase: v1alpha1.PhasePending, Provider: talos.ProviderName}
	if err := fc.Status().Update(ctx, ar); err != nil {
		t.Fatal(err)
	}
	res, err := rec.Reconcile(ctx, ctrl.Request{NamespacedName: client.ObjectKeyFromObject(tu)})
	if err != nil {
		t.Fatal(err)
	}
	var got v1alpha1.TalosUpgrade
	if err := fc.Get(ctx, client.ObjectKeyFromObject(tu), &got); err != nil {
		t.Fatal(err)
	}
	p := got.Status.ConfigPatch
	if p == nil {
		t.Fatalf("no preview: %s", got.Status.Message)
	}
	deadline := configPatchTestClock.Add(2 * time.Minute)
	if !p.ValidUntil.Time.Equal(deadline) || res.RequeueAfter != 2*time.Minute {
		t.Fatalf("validUntil = %v, RequeueAfter = %v; want %v and 2m", p.ValidUntil, res.RequeueAfter, deadline)
	}
	var ac v1alpha1.AccessCatalog
	if err := fc.Get(ctx, types.NamespacedName{Name: v1alpha1.DefaultAccessCatalogName}, &ac); err != nil {
		t.Fatal(err)
	}
	if err := talos.CheckConfigPatchPreview(&got, ar, &ac); err != nil {
		t.Fatalf("capped preview does not verify: %v", err)
	}
}

// TestConfigPatchReadIsChargedToTheMintedEndpoint: when the endpoint is
// remapped after the request was first authorized, the read is charged to
// the endpoint the client is minted for.
func TestConfigPatchReadIsChargedToTheMintedEndpoint(t *testing.T) {
	ctx := context.Background()
	raw, _ := generatedMachineConfig(t, machinetype.TypeControlPlane)
	const first, second = "10.0.0.11:50000", "10.0.0.12:50000"
	fc, tu, _, cluster, rec := newConfigPatchFakeEnvAt(t, first, nil, map[string][]byte{first: raw, second: raw})
	if err := fc.Get(ctx, client.ObjectKeyFromObject(tu), tu); err != nil {
		t.Fatal(err)
	}
	auth, denial, err := rec.findPendingConfigPatchRequest(ctx, tu)
	if err != nil || auth == nil {
		t.Fatalf("not authorized: %+v %v", denial, err)
	}
	var ac v1alpha1.AccessCatalog
	if err := fc.Get(ctx, types.NamespacedName{Name: v1alpha1.DefaultAccessCatalogName}, &ac); err != nil {
		t.Fatal(err)
	}
	ac.Spec.Grants[0].Config = makeRawJSON(t, configPatchGrantConfig(second, nil))
	if err := fc.Update(ctx, &ac); err != nil {
		t.Fatal(err)
	}
	preview, denial, err := rec.gatherConfigPatchPreview(ctx, tu, auth)
	if err != nil || denial.denied() || preview == nil || preview.Endpoint != second {
		t.Fatalf("preview = %+v, denial = %+v, err = %v", preview, denial, err)
	}
	rec.mu.Lock()
	_, chargedFirst := rec.configPatchReads[first]
	_, chargedSecond := rec.configPatchReads[second]
	rec.mu.Unlock()
	if chargedFirst || !chargedSecond {
		t.Fatalf("read charged to %v, want only %s", rec.configPatchReads, second)
	}
	cluster.mu.Lock()
	defer cluster.mu.Unlock()
	if len(cluster.events) != 1 || cluster.events[0] != "read-config:"+second {
		t.Fatalf("Talos calls = %v", cluster.events)
	}
}

// TestConfigPatchGateRetriesTransientAPIErrors: a Kubernetes read error in
// the send-time gate withdraws the preview and retries, even when the same
// message is already in status, instead of settling as a denial.
func TestConfigPatchGateRetriesTransientAPIErrors(t *testing.T) {
	ctx := context.Background()
	raw, _ := generatedMachineConfig(t, machinetype.TypeControlPlane)
	fc, tu, _, cluster, rec := newConfigPatchFakeEnv(t, raw)
	now := configPatchTestClock
	rec.Clock = func() time.Time { return now }
	var inGate, failing atomic.Bool
	failing.Store(true)
	cluster.nodeVersionHook = func(context.Context, string) (string, error) {
		inGate.Store(true)
		return "v1.11.6", nil
	}
	rec.APIReader = interceptedClient(t, fc, interceptor.Funcs{
		Get: func(ctx context.Context, c client.WithWatch, key client.ObjectKey, obj client.Object, opts ...client.GetOption) error {
			if _, ok := obj.(*v1alpha1.AccessCatalog); ok && inGate.Load() && failing.Load() {
				return apierrors.NewServiceUnavailable("SENTINEL-apiserver-text")
			}
			return c.Get(ctx, key, obj, opts...)
		},
	})
	key := client.ObjectKeyFromObject(tu)
	for pass := range 2 {
		inGate.Store(false)
		res, err := rec.Reconcile(ctx, ctrl.Request{NamespacedName: key})
		if err != nil {
			t.Fatal(err)
		}
		st := getConfigPatchStatus(t, fc, tu)
		if res.RequeueAfter != configPatchRetryDelay || st.ConfigPatch != nil || !strings.Contains(st.Message, "retrying") {
			t.Fatalf("pass %d: RequeueAfter = %v, status = %+v; want a retry", pass, res.RequeueAfter, st)
		}
		if strings.Contains(st.Message, "SENTINEL") {
			t.Fatalf("status carries API error text: %s", st.Message)
		}
		now = now.Add(configPatchRetryDelay)
	}
	if n := configReads(cluster); n != 0 {
		t.Fatalf("machine config read %d times while the gate could not check", n)
	}
	failing.Store(false)
	if _, err := rec.Reconcile(ctx, ctrl.Request{NamespacedName: key}); err != nil {
		t.Fatal(err)
	}
	if st := getConfigPatchStatus(t, fc, tu); st.ConfigPatch == nil {
		t.Fatalf("no preview after the API recovered: %s", st.Message)
	}
}

// TestConfigPatchInitialCheckErrorWithdrawsPublishedPreview: once a preview
// is published, a Kubernetes API error in the first authorization check of a
// later pass (listing requests, or reading the requester ServiceAccount)
// withdraws it with a fixed message and retries, instead of leaving it up or
// reporting the API error text.
func TestConfigPatchInitialCheckErrorWithdrawsPublishedPreview(t *testing.T) {
	raw, _ := generatedMachineConfig(t, machinetype.TypeControlPlane)
	for name, fail := range map[string]interceptor.Funcs{
		"AccessRequest list": {
			List: func(ctx context.Context, c client.WithWatch, list client.ObjectList, opts ...client.ListOption) error {
				if _, ok := list.(*v1alpha1.AccessRequestList); ok {
					return apierrors.NewServiceUnavailable("SENTINEL-apiserver-text")
				}
				return c.List(ctx, list, opts...)
			},
		},
		"requester ServiceAccount read": {
			Get: func(ctx context.Context, c client.WithWatch, key client.ObjectKey, obj client.Object, opts ...client.GetOption) error {
				if _, ok := obj.(*corev1.ServiceAccount); ok {
					return apierrors.NewServiceUnavailable("SENTINEL-apiserver-text")
				}
				return c.Get(ctx, key, obj, opts...)
			},
		},
	} {
		t.Run(name, func(t *testing.T) {
			ctx, logs := captureLogs(context.Background())
			fc, tu, _, cluster, rec := newConfigPatchFakeEnv(t, raw)
			now := configPatchTestClock
			rec.Clock = func() time.Time { return now }
			key := client.ObjectKeyFromObject(tu)
			if _, err := rec.Reconcile(ctx, ctrl.Request{NamespacedName: key}); err != nil {
				t.Fatal(err)
			}
			if st := getConfigPatchStatus(t, fc, tu); st.ConfigPatch == nil {
				t.Fatalf("no preview to withdraw: %s", st.Message)
			}

			good := rec.APIReader
			rec.APIReader = interceptedClient(t, fc, fail)
			res, err := rec.Reconcile(ctx, ctrl.Request{NamespacedName: key})
			if err != nil {
				t.Fatalf("the API error reached controller-runtime: %v", err)
			}
			st := getConfigPatchStatus(t, fc, tu)
			if res.RequeueAfter != configPatchRetryDelay || st.ConfigPatch != nil || !strings.Contains(st.Message, "retrying") {
				t.Fatalf("RequeueAfter = %v, status = %+v; want the preview withdrawn and a retry", res.RequeueAfter, st)
			}
			out, err := json.Marshal(st)
			if err != nil {
				t.Fatal(err)
			}
			for label, text := range map[string]string{"status": string(out), "logs": logs()} {
				if strings.Contains(text, "SENTINEL") {
					t.Fatalf("%s carries API error text: %s", label, text)
				}
			}
			// An unchanged withdrawal still returns the retry.
			if res, err := rec.Reconcile(ctx, ctrl.Request{NamespacedName: key}); err != nil || res.RequeueAfter != configPatchRetryDelay {
				t.Fatalf("second failing pass: RequeueAfter = %v, err = %v", res.RequeueAfter, err)
			}

			rec.APIReader = good
			now = now.Add(configPatchRetryDelay)
			if _, err := rec.Reconcile(ctx, ctrl.Request{NamespacedName: key}); err != nil {
				t.Fatal(err)
			}
			if st := getConfigPatchStatus(t, fc, tu); st.ConfigPatch == nil {
				t.Fatalf("no preview after the API recovered: %s", st.Message)
			}
			if n := configReads(cluster); n != 2 {
				t.Fatalf("machine config read %d times, want 2", n)
			}
		})
	}
}

// startServiceAccountDeletion deletes the requester ServiceAccount behind a
// finalizer, so it stays readable with a deletion timestamp.
func startServiceAccountDeletion(t *testing.T, c client.Client) {
	t.Helper()
	ctx := context.Background()
	var sa corev1.ServiceAccount
	if err := c.Get(ctx, types.NamespacedName{Namespace: "agents", Name: "upgrader"}, &sa); err != nil {
		t.Error(err)
		return
	}
	sa.Finalizers = append(sa.Finalizers, "example.com/keep")
	if err := c.Update(ctx, &sa); err != nil {
		t.Error(err)
		return
	}
	if err := c.Delete(ctx, &sa); err != nil {
		t.Error(err)
	}
}

// TestConfigPatchTerminatingRequesterSettles: a requester ServiceAccount
// that is already terminating when the check first reads it, and stays that
// way behind a finalizer, is a stable denial. The preview isn't published,
// the node isn't read, and the controller doesn't recheck every second; it
// settles until something it watches changes.
func TestConfigPatchTerminatingRequesterSettles(t *testing.T) {
	ctx := context.Background()
	raw, _ := generatedMachineConfig(t, machinetype.TypeControlPlane)
	fc, tu, _, cluster, rec := newConfigPatchFakeEnv(t, raw)
	startServiceAccountDeletion(t, fc)
	if t.Failed() {
		t.FailNow()
	}
	var saReads atomic.Int32
	rec.APIReader = interceptedClient(t, fc, interceptor.Funcs{
		Get: func(ctx context.Context, c client.WithWatch, key client.ObjectKey, obj client.Object, opts ...client.GetOption) error {
			if _, ok := obj.(*corev1.ServiceAccount); ok {
				saReads.Add(1)
			}
			return c.Get(ctx, key, obj, opts...)
		},
	})
	for pass := range 3 {
		res, err := rec.Reconcile(ctx, ctrl.Request{NamespacedName: client.ObjectKeyFromObject(tu)})
		if err != nil {
			t.Fatal(err)
		}
		if res.RequeueAfter != 0 {
			t.Fatalf("pass %d: requeue after %v, want a settled denial", pass, res.RequeueAfter)
		}
		st := getConfigPatchStatus(t, fc, tu)
		if st.ConfigPatch != nil || !strings.Contains(st.Message, "requester ServiceAccount agents/upgrader is being deleted") ||
			strings.Contains(st.Message, "rechecking") {
			t.Fatalf("pass %d: status = %+v, want no preview and a stable terminating-account denial", pass, st)
		}
	}
	// One read per pass: the first read denies, without the second
	// (dependency recheck) read.
	if n := saReads.Load(); n != 3 {
		t.Fatalf("requester ServiceAccount read %d times in 3 passes, want 3", n)
	}
	if n := configReads(cluster); n != 0 {
		t.Fatalf("machine config read %d times, want 0", n)
	}
}
