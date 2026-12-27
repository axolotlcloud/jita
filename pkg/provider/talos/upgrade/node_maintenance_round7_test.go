package upgrade

import (
	"context"
	"fmt"
	"io"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/cosi-project/runtime/pkg/state/protobuf/server"
	"github.com/siderolabs/talos/pkg/machinery/api/machine"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"sigs.k8s.io/controller-runtime/pkg/client"

	"github.com/axolotlcloud/jita/api/v1alpha1"
	"github.com/axolotlcloud/jita/pkg/provider/talos"
)

type listHookReader struct {
	client.Reader
	onList func(client.ObjectList)
}

func (r *listHookReader) List(ctx context.Context, list client.ObjectList, opts ...client.ListOption) error {
	err := r.Reader.List(ctx, list, opts...)
	if err == nil && r.onList != nil {
		r.onList(list)
	}
	return err
}

// Round 7 blocker: the local Dispatch cutoff reads the persisted StepDeadline
// itself rather than recomputing StepStartedAt + timeout, which can be later
// than StepDeadline after whole-second Kubernetes status serialization of a
// fractional timeout.
func TestNodeMaintenanceRound7UsesPersistedStepDeadline(t *testing.T) {
	for _, action := range nmActions {
		t.Run(string(action), func(t *testing.T) {
			cfg := nmRunGrantCfg()
			cfg["nodeMaintenance"].(map[string]any)["windowTimeout"] = "1500ms"
			e := newNMEnv(t, nmOpts{action: action, grantCfg: cfg})
			e.rec.predicateValidFor = time.Hour
			e.rec.NodeWaitTimeout = 10 * time.Minute
			start := e.clock().Truncate(time.Second)
			e.seed(v1alpha1.TalosNodeMaintenanceStepDispatch, true, func(u *v1alpha1.TalosUpgrade) {
				st := &u.Status.NodeMaintenance.Nodes[0]
				started := metav1.NewTime(start)
				dl := metav1.NewTime(start.Add(time.Second))
				st.StepStartedAt = &started
				st.StepDeadline = &dl
			})
			// Start before persisted StepDeadline so nmSend runs, then advance
			// past persisted StepDeadline (start+1s) while still before
			// StepStartedAt+1500ms.
			e.mu.Lock()
			e.now = start.Add(500 * time.Millisecond)
			e.mu.Unlock()
			e.onFence(func() {
				e.mu.Lock()
				e.now = start.Add(1200 * time.Millisecond)
				e.mu.Unlock()
			})

			e.reconcile()
			e.assertUnsentStop("the checks before dispatch did not finish")
		})
	}
}

// Round 7 blocker: the mutating RPC context is bounded by the persisted
// StepDeadline and Window ValidUntil (as well as grant expiry and WaitDeadline),
// and if the step deadline passes after the last guard and before the RPC,
// nothing is sent and the unsent fence is cleared.
func TestNodeMaintenanceRound7RPCContextBoundedByStepDeadlineAndWindow(t *testing.T) {
	for _, action := range nmActions {
		t.Run(string(action)+"/step deadline caps rpcCtx", func(t *testing.T) {
			cfg := nmRunGrantCfg()
			cfg["nodeMaintenance"].(map[string]any)["windowTimeout"] = "2s"
			e := newNMEnv(t, nmOpts{action: action, grantCfg: cfg})
			e.rec.predicateValidFor = time.Hour
			e.rec.NodeWaitTimeout = 10 * time.Minute

			var gotRemaining time.Duration
			var hasDeadline bool
			checkCtx := func(ctx context.Context) {
				if dl, ok := ctx.Deadline(); ok {
					hasDeadline = true
					gotRemaining = time.Until(dl)
				}
			}
			e.cluster.rebootHook = func(ctx context.Context, _ string, _ v1alpha1.TalosRebootMode) error {
				checkCtx(ctx)
				return nil
			}
			e.cluster.upgradeOSHook = func(ctx context.Context, _, _ string, _ v1alpha1.TalosRebootMode) error {
				checkCtx(ctx)
				return nil
			}

			e.reconcile()
			if !hasDeadline || gotRemaining > 3*time.Second {
				t.Fatalf("rpcCtx deadline not capped by StepDeadline: hasDeadline=%v remaining=%s", hasDeadline, gotRemaining)
			}
		})

		t.Run(string(action)+"/window validUntil caps rpcCtx", func(t *testing.T) {
			e := newNMEnv(t, nmOpts{action: action})
			e.rec.predicateValidFor = 2 * time.Second
			e.rec.NodeWaitTimeout = 10 * time.Minute

			var gotRemaining time.Duration
			var hasDeadline bool
			checkCtx := func(ctx context.Context) {
				if dl, ok := ctx.Deadline(); ok {
					hasDeadline = true
					gotRemaining = time.Until(dl)
				}
			}
			e.cluster.rebootHook = func(ctx context.Context, _ string, _ v1alpha1.TalosRebootMode) error {
				checkCtx(ctx)
				return nil
			}
			e.cluster.upgradeOSHook = func(ctx context.Context, _, _ string, _ v1alpha1.TalosRebootMode) error {
				checkCtx(ctx)
				return nil
			}

			e.reconcile()
			if !hasDeadline || gotRemaining > 3*time.Second {
				t.Fatalf("rpcCtx deadline not capped by Window ValidUntil: hasDeadline=%v remaining=%s", hasDeadline, gotRemaining)
			}
		})

		t.Run(string(action)+"/deadline passes after last guard before RPC", func(t *testing.T) {
			e := newNMEnv(t, nmOpts{action: action})
			e.rec.predicateValidFor = time.Hour
			e.rec.NodeWaitTimeout = 10 * time.Minute
			e.seed(v1alpha1.TalosNodeMaintenanceStepDispatch, true, nil)

			// Advance past StepDeadline right after atSendBoundary's final
			// deadline check, before the RPC call is made.
			var fenced atomic.Bool
			var guardDone atomic.Bool
			var postGuardReads atomic.Int32
			e.onFence(func() { fenced.Store(true) })
			e.rec.APIReader = &listHookReader{
				Reader: e.rec.APIReader,
				onList: func(list client.ObjectList) {
					if _, ok := list.(*corev1.PodList); ok && fenced.Load() {
						guardDone.Store(true)
					}
				},
			}
			e.rec.Clock = func() time.Time {
				if guardDone.Load() {
					// 1st read after PodList is nmSendGuard's windowValidUntil check,
					// 2nd is atSendBoundary's b.by check, 3rd+ is RPC context construction.
					if postGuardReads.Add(1) >= 3 {
						e.mu.Lock()
						defer e.mu.Unlock()
						return e.now.Add(10 * time.Minute)
					}
				}
				return e.clock()
			}

			e.reconcile()
			e.assertUnsentStop("the checks before dispatch did not finish")
		})
	}
}

// stallProxy is a loopback TCP proxy that can drop active connections and hold
// new connections until released, simulating a gRPC transport that reconnects
// only after a deadline cutoff.
type stallProxy struct {
	lis     net.Listener
	backend string

	mu      sync.Mutex
	conns   []net.Conn
	stalled bool
	release chan struct{}
}

func startStallProxy(t *testing.T, backend string) *stallProxy {
	t.Helper()
	lis, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	p := &stallProxy{
		lis:     lis,
		backend: backend,
		release: make(chan struct{}),
	}
	go p.serve()
	t.Cleanup(func() {
		p.resume()
		_ = lis.Close()
		p.dropActive()
	})
	return p
}

func (p *stallProxy) addr() string { return p.lis.Addr().String() }

func (p *stallProxy) serve() {
	for {
		c, err := p.lis.Accept()
		if err != nil {
			return
		}
		go p.handle(c)
	}
}

func (p *stallProxy) handle(src net.Conn) {
	p.mu.Lock()
	stalled := p.stalled
	rel := p.release
	p.mu.Unlock()
	if stalled {
		<-rel
	}
	dst, err := net.Dial("tcp", p.backend)
	if err != nil {
		_ = src.Close()
		return
	}
	p.mu.Lock()
	p.conns = append(p.conns, src, dst)
	p.mu.Unlock()
	go func() {
		_, _ = io.Copy(dst, src)
		_ = dst.Close()
	}()
	_, _ = io.Copy(src, dst)
	_ = src.Close()
}

func (p *stallProxy) dropAndStall() {
	p.mu.Lock()
	if !p.stalled {
		p.stalled = true
		p.release = make(chan struct{})
	}
	conns := p.conns
	p.conns = nil
	p.mu.Unlock()
	for _, c := range conns {
		_ = c.Close()
	}
}

func (p *stallProxy) dropActive() {
	p.mu.Lock()
	conns := p.conns
	p.conns = nil
	p.mu.Unlock()
	for _, c := range conns {
		_ = c.Close()
	}
}

func (p *stallProxy) resume() {
	p.mu.Lock()
	if p.stalled {
		p.stalled = false
		close(p.release)
	}
	p.mu.Unlock()
}

type hybridClientFactory struct {
	reader ClientFactory
	writer ClientFactory
}

func (f *hybridClientFactory) ForRole(ctx context.Context, role, commonName string, expiresAt time.Time, endpoints []string, serverCAPEM []byte) (Client, func(), error) {
	if role == talos.RoleReader {
		return f.reader.ForRole(ctx, role, commonName, expiresAt, endpoints, serverCAPEM)
	}
	return f.writer.ForRole(ctx, role, commonName, expiresAt, endpoints, serverCAPEM)
}

func newLoopbackSendEnv(t *testing.T, action v1alpha1.TalosNodeMaintenanceAction, windowTimeout string, targetAddr string, pki testPKI, bootTime uint64, hwUUID string) *nmEnv {
	t.Helper()
	cfg := nmRunGrantCfg()
	cfg["serverCA"] = string(pki.caCertPEM)
	cfg["endpoints"] = map[string]string{"cp-1": targetAddr, "cp-2": "10.0.0.2:50000"}
	cfg["nodeMaintenance"].(map[string]any)["windowTimeout"] = windowTimeout

	e := newNMEnv(t, nmOpts{
		action:   action,
		grantCfg: cfg,
		nodes:    []client.Object{nmNodeObj("cp-1", "127.0.0.1"), nmNodeObj("cp-2", "10.0.0.2")},
	})
	e.rec.Clock = time.Now
	e.rec.predicateValidFor = time.Hour
	e.rec.NodeWaitTimeout = 10 * time.Minute
	e.rec.ClientFactory = &hybridClientFactory{
		reader: e.cluster,
		writer: newLiveFactory(t, pki, nil),
	}
	// Refresh the AccessRequest grant window for real wall-clock time.
	var ar v1alpha1.AccessRequest
	if err := e.fc.Get(context.Background(), client.ObjectKey{Namespace: e.tu.Namespace, Name: e.tu.Status.AccessRequestName}, &ar); err != nil {
		t.Fatal(err)
	}
	now := metav1.NewTime(time.Now())
	exp := metav1.NewTime(now.Add(time.Hour))
	ar.Status.GrantedAt = &now
	ar.Status.ExpiresAt = &exp
	if err := e.fc.Status().Update(context.Background(), &ar); err != nil {
		t.Fatal(err)
	}

	// Align preflight fake-reader boot proof with what the real loopback
	// fakeMachineServer + COSI state will report on the sending client.
	if e.cluster.bootIDs == nil {
		e.cluster.bootIDs = map[string]string{}
	}
	if e.cluster.identities == nil {
		e.cluster.identities = map[string]string{}
	}
	if e.cluster.hardwareUUIDs == nil {
		e.cluster.hardwareUUIDs = map[string]string{}
	}
	if e.cluster.versions == nil {
		e.cluster.versions = map[string]string{}
	}
	e.cluster.bootIDs[targetAddr] = bootIDFromBootTime(bootTime)
	e.cluster.identities[targetAddr] = "cp-1"
	e.cluster.hardwareUUIDs[targetAddr] = hwUUID
	e.cluster.versions[targetAddr] = "v1.11.5"
	return e
}

func bootIDFromBootTime(bt uint64) string {
	return fmt.Sprintf("boot-time:%d", bt)
}

// Round 7 blocker: with a real loopback gRPC client, both Reboot and UpgradeOS
// enforce the persisted StepDeadline on the RPC context:
//  1. When the transport drops after checkSendTarget and becomes ready only
//     after StepDeadline, gRPC aborts before transmitting so the server
//     receives nothing, while the controller keeps the fence as ambiguous and
//     never replays.
//  2. When the server receives the request and stalls past StepDeadline, the
//     client times out at StepDeadline (not WaitDeadline), keeps the fence,
//     and never replays.
func TestNodeMaintenanceRound7LoopbackTransportCutoffAndResponseTimeout(t *testing.T) {
	const (
		bootTime = uint64(1700000000)
		hwUUID   = "00000000-0000-0000-0000-00000000cp01"
	)

	for _, action := range nmActions {
		wantMethod := "Reboot"
		if action == v1alpha1.TalosNodeMaintenanceUpgradeOS {
			wantMethod = "Upgrade"
		}

		t.Run(string(action)+"/transport ready after cutoff", func(t *testing.T) {
			pki := newTestPKI(t)
			svc := &fakeMachineServer{
				version:  "v1.11.5",
				hostname: "cp-1",
				bootTime: bootTime,
			}
			cosiState := seedSystemInfoState(t, context.Background(), hwUUID)
			backendAddr := startFakeTalosServerWithCOSI(t, pki, svc, server.NewState(cosiState))
			proxy := startStallProxy(t, backendAddr)

			e := newLoopbackSendEnv(t, action, "2s", proxy.addr(), pki, bootTime, hwUUID)
			// Seed at Dispatch with a whole-second StepDeadline 1-2s in the
			// future so JSON status serialization does not truncate it into
			// the past.
			dlTime := time.Now().Truncate(time.Second).Add(2 * time.Second)
			e.seed(v1alpha1.TalosNodeMaintenanceStepDispatch, true, func(u *v1alpha1.TalosUpgrade) {
				u.Status.Nodes[0].Endpoint = proxy.addr()
				u.Status.Nodes[0].PreBootID = bootIDFromBootTime(bootTime)
				u.Status.Nodes[0].NodeIdentity = "cp-1"
				u.Status.Nodes[0].HardwareUUID = hwUUID
				now := metav1.NewTime(dlTime.Add(-2 * time.Second))
				dl := metav1.NewTime(dlTime)
				u.Status.NodeMaintenance.Nodes[0].StepStartedAt = &now
				u.Status.NodeMaintenance.Nodes[0].StepDeadline = &dl
			})

			// After the RPC-boundary nmSendGuard finishes its PodList (which
			// runs after checkSendTarget on the sending client), drop the
			// active TCP connection and hold reconnects past StepDeadline.
			var fenced atomic.Bool
			var dropped atomic.Bool
			resumed := make(chan struct{})
			e.onFence(func() { fenced.Store(true) })
			e.rec.APIReader = &listHookReader{
				Reader: e.rec.APIReader,
				onList: func(list client.ObjectList) {
					if _, ok := list.(*corev1.PodList); ok && fenced.Load() && dropped.CompareAndSwap(false, true) {
						proxy.dropAndStall()
						go func() {
							time.Sleep(time.Until(dlTime) + 300*time.Millisecond)
							proxy.resume()
							close(resumed)
						}()
					}
				},
			}

			e.reconcile()
			if !dropped.Load() {
				t.Fatalf("proxy was never dropped; status=%s message=%q", e.get().Status.Phase, e.get().Status.Message)
			}
			// Wait past proxy resume to confirm no delayed RPC arrives.
			<-resumed
			time.Sleep(100 * time.Millisecond)

			svc.mu.Lock()
			var sent int
			for _, m := range svc.calledMethods {
				if m == wantMethod {
					sent++
				}
			}
			svc.mu.Unlock()
			if sent != 0 {
				t.Fatalf("server received %d %s RPC(s) after StepDeadline cutoff", sent, wantMethod)
			}

			u := e.get()
			if u.Status.Phase != v1alpha1.TalosUpgradePhaseFailed || nmStep(u) != v1alpha1.TalosNodeMaintenanceStepDispatch {
				t.Fatalf("phase=%s step=%s message=%q", u.Status.Phase, nmStep(u), u.Status.Message)
			}
			if u.Status.Nodes[0].DispatchedAt == nil {
				t.Fatal("expected dispatch fence to be retained after ambiguous RPC timeout")
			}
			if !strings.Contains(u.Status.Message, "ClearFence") {
				t.Fatalf("expected ClearFence guidance, got %q", u.Status.Message)
			}
			if strings.Contains(u.Status.Message, "wait deadline") {
				t.Fatalf("unexpected wait deadline attribution on send-boundary timeout: %q", u.Status.Message)
			}

			// Reconciling again must not replay.
			e.reconcile()
			svc.mu.Lock()
			for _, m := range svc.calledMethods {
				if m == wantMethod {
					sent++
				}
			}
			svc.mu.Unlock()
			if sent != 0 {
				t.Fatalf("subsequent reconcile replayed %s", wantMethod)
			}
		})

		t.Run(string(action)+"/response timeout after server receives request", func(t *testing.T) {
			pki := newTestPKI(t)
			received := make(chan struct{}, 1)
			block := func(ctx context.Context) error {
				select {
				case received <- struct{}{}:
				default:
				}
				<-ctx.Done()
				return ctx.Err()
			}
			svc := &fakeMachineServer{
				version:  "v1.11.5",
				hostname: "cp-1",
				bootTime: bootTime,
				onReboot: func(ctx context.Context, _ *machine.RebootRequest) error { return block(ctx) },
				onUpgrade: func(ctx context.Context, _ *machine.UpgradeRequest) error {
					return block(ctx)
				},
			}
			cosiState := seedSystemInfoState(t, context.Background(), hwUUID)
			addr := startFakeTalosServerWithCOSI(t, pki, svc, server.NewState(cosiState))

			e := newLoopbackSendEnv(t, action, "2s", addr, pki, bootTime, hwUUID)
			dlTime := time.Now().Truncate(time.Second).Add(2 * time.Second)
			e.seed(v1alpha1.TalosNodeMaintenanceStepDispatch, true, func(u *v1alpha1.TalosUpgrade) {
				u.Status.Nodes[0].Endpoint = addr
				u.Status.Nodes[0].PreBootID = bootIDFromBootTime(bootTime)
				u.Status.Nodes[0].NodeIdentity = "cp-1"
				u.Status.Nodes[0].HardwareUUID = hwUUID
				now := metav1.NewTime(dlTime.Add(-2 * time.Second))
				dl := metav1.NewTime(dlTime)
				u.Status.NodeMaintenance.Nodes[0].StepStartedAt = &now
				u.Status.NodeMaintenance.Nodes[0].StepDeadline = &dl
			})

			start := time.Now()
			e.reconcile()
			elapsed := time.Since(start)
			if elapsed > 5*time.Second {
				t.Fatalf("reconcile took %s, expected StepDeadline (~350ms) timeout", elapsed)
			}

			select {
			case <-received:
			default:
				t.Fatalf("server never received %s RPC", wantMethod)
			}

			u := e.get()
			if u.Status.Phase != v1alpha1.TalosUpgradePhaseFailed || nmStep(u) != v1alpha1.TalosNodeMaintenanceStepDispatch {
				t.Fatalf("phase=%s step=%s message=%q", u.Status.Phase, nmStep(u), u.Status.Message)
			}
			if u.Status.Nodes[0].DispatchedAt == nil {
				t.Fatal("expected dispatch fence to be retained after response timeout")
			}
			if !strings.Contains(u.Status.Message, "ClearFence") {
				t.Fatalf("expected ClearFence guidance, got %q", u.Status.Message)
			}
			if strings.Contains(u.Status.Message, "wait deadline") {
				t.Fatalf("unexpected wait deadline attribution on send-boundary timeout: %q", u.Status.Message)
			}

			// Reconciling again must not replay.
			e.reconcile()
			svc.mu.Lock()
			var sent int
			for _, m := range svc.calledMethods {
				if m == wantMethod {
					sent++
				}
			}
			svc.mu.Unlock()
			if sent != 1 {
				t.Fatalf("expected exactly 1 %s RPC (no replay), got %d", wantMethod, sent)
			}
		})
	}
}
