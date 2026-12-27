package upgrade

import (
	"context"
	"errors"
	"net"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	cosiapi "github.com/cosi-project/runtime/api/v1alpha1"
	machinetype "github.com/siderolabs/talos/pkg/machinery/config/machine"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"
	"sigs.k8s.io/controller-runtime/pkg/event"

	"github.com/axolotlcloud/jita/api/v1alpha1"
	"github.com/axolotlcloud/jita/internal/catalog"
	"github.com/axolotlcloud/jita/pkg/controller"
	"github.com/axolotlcloud/jita/pkg/provider"
	"github.com/axolotlcloud/jita/pkg/provider/talos"
)

// TestConfigPatchRunsOnlyOnThePreviewWorker: a pending ConfigPatch never
// does work on the serialized write worker or the maintenance worker. Only
// the preview worker reads the node and publishes.
func TestConfigPatchRunsOnlyOnThePreviewWorker(t *testing.T) {
	ctx := context.Background()
	raw, _ := generatedMachineConfig(t, machinetype.TypeControlPlane)
	fc, tu, _, cluster, rec := newConfigPatchFakeEnv(t, raw)
	spy := &writeSpy{Client: fc}
	rec.Client = spy
	req := ctrl.Request{NamespacedName: client.ObjectKeyFromObject(tu)}
	unchanged := func(stage string) {
		t.Helper()
		st := getConfigPatchStatus(t, fc, tu)
		if st.Phase != "" || st.ConfigPatch != nil || st.Message != "" {
			t.Fatalf("%s changed status: %+v", stage, st)
		}
		if n := len(cluster.rolesUsed()); n != 0 {
			t.Fatalf("%s minted %d Talos clients", stage, n)
		}
		if len(spy.writes) != 0 {
			t.Fatalf("%s made non-status writes: %v", stage, spy.writes)
		}
	}

	if _, err := rec.reconcileWriteOnly(ctx, req); err != nil {
		t.Fatal(err)
	}
	unchanged("the write worker")
	if _, err := rec.reconcileMaintenanceOnly(ctx, req); err != nil {
		t.Fatal(err)
	}
	unchanged("the maintenance worker")
	// Even called directly, the write path leaves a pending ConfigPatch to
	// the preview worker instead of reading the node.
	var loaded v1alpha1.TalosUpgrade
	if err := fc.Get(ctx, req.NamespacedName, &loaded); err != nil {
		t.Fatal(err)
	}
	if _, err := rec.reconcileWrite(ctx, &loaded); err != nil {
		t.Fatal(err)
	}
	unchanged("reconcileWrite")

	if _, err := rec.reconcileConfigPatchOnly(ctx, req); err != nil {
		t.Fatal(err)
	}
	if st := getConfigPatchStatus(t, fc, tu); st.ConfigPatch == nil {
		t.Fatalf("the preview worker published nothing: %+v", st)
	}
	if roles := cluster.rolesUsed(); !slices.Equal(roles, []string{talos.RoleAdmin}) {
		t.Fatalf("roles used = %v", roles)
	}
	if len(spy.writes) != 0 {
		t.Fatalf("the preview worker made non-status writes: %v", spy.writes)
	}
}

// TestConfigPatchWorkerIgnoresOtherOperations: the preview worker drops an
// ordinary upgrade or a maintenance check it is handed (for example after
// a same-name replacement) without touching it.
func TestConfigPatchWorkerIgnoresOtherOperations(t *testing.T) {
	for name, opts := range map[string]fixtureOpts{
		"reboot": {
			operation: v1alpha1.TalosOperationReboot,
			nodes:     []string{"cp-1"},
			reboot:    &v1alpha1.TalosRebootSpec{},
			grantCfg: map[string]any{
				"mode":      "controller",
				"operation": "Reboot",
				"endpoints": map[string]string{"cp-1": "10.0.0.1:50000"},
			},
		},
		"maintenance check": {
			operation:   v1alpha1.TalosOperationReboot,
			nodes:       []string{"cp-1"},
			reboot:      &v1alpha1.TalosRebootSpec{},
			maintenance: &v1alpha1.TalosMaintenanceSpec{DryRun: true},
			grantCfg:    maintenanceReconcilerGrantConfig(),
		},
	} {
		t.Run(name, func(t *testing.T) {
			fc, stored, _, _, _, cluster, rec, _ := setupFixture(t, opts)
			var before v1alpha1.TalosUpgrade
			if err := fc.Get(context.Background(), client.ObjectKeyFromObject(stored), &before); err != nil {
				t.Fatal(err)
			}
			spy := &writeSpy{Client: fc}
			rec.Client = spy
			if _, err := rec.reconcileConfigPatchOnly(context.Background(), ctrl.Request{NamespacedName: client.ObjectKeyFromObject(stored)}); err != nil {
				t.Fatal(err)
			}
			var after v1alpha1.TalosUpgrade
			if err := fc.Get(context.Background(), client.ObjectKeyFromObject(stored), &after); err != nil {
				t.Fatal(err)
			}
			if len(spy.writes) != 0 || len(cluster.mints) != 0 || len(cluster.events) != 0 || after.ResourceVersion != before.ResourceVersion {
				t.Fatalf("preview worker touched a %s: writes %v, mints %v, events %v, rv %s -> %s",
					name, spy.writes, cluster.mints, cluster.events, before.ResourceVersion, after.ResourceVersion)
			}
		})
	}
}

// TestAuthorizedConfigPatchFailsClosed: a ConfigPatch that is somehow bound
// to a granted request is failed before any Talos client, both by the
// preview worker that owns it and by the write path's own refusal.
func TestAuthorizedConfigPatchFailsClosed(t *testing.T) {
	ctx := context.Background()
	raw, _ := generatedMachineConfig(t, machinetype.TypeControlPlane)
	for _, worker := range []string{"preview worker", "write path"} {
		t.Run(worker, func(t *testing.T) {
			fc, tu, ar, cluster, rec := newConfigPatchFakeEnv(t, raw)
			var ac v1alpha1.AccessCatalog
			if err := fc.Get(ctx, types.NamespacedName{Name: v1alpha1.DefaultAccessCatalogName}, &ac); err != nil {
				t.Fatal(err)
			}
			grant, ok := catalog.FindGrant(&ac, ar.Spec.Grant)
			if !ok {
				t.Fatal("no ConfigPatch grant in the catalog")
			}
			granted := ar.DeepCopy()
			granted.Status = v1alpha1.AccessRequestStatus{
				Phase:     v1alpha1.PhaseGranted,
				Provider:  talos.ProviderName,
				GrantRef:  talos.ControllerGrantRef(tu.Namespace, tu.Name, tu.UID),
				ExpiresAt: &metav1.Time{Time: configPatchTestClock.Add(30 * time.Minute)},
				Approvals: []v1alpha1.Approval{{By: "kubernetes:alice", Entry: "alice", At: metav1.NewTime(configPatchTestClock)}},
			}
			rec.GrantVerifier = stubLiveGrantVerifier{fn: func(context.Context, client.ObjectKey, types.UID, provider.Provider) (controller.LiveGrantVerification, error) {
				return controller.LiveGrantVerification{Request: granted, Grant: grant}, nil
			}}
			var bound v1alpha1.TalosUpgrade
			if err := fc.Get(ctx, client.ObjectKeyFromObject(tu), &bound); err != nil {
				t.Fatal(err)
			}
			bound.Status.AccessRequestName, bound.Status.AccessRequestUID = ar.Name, ar.UID
			if err := fc.Status().Update(ctx, &bound); err != nil {
				t.Fatal(err)
			}
			var err error
			if worker == "preview worker" {
				_, err = rec.reconcileConfigPatchOnly(ctx, ctrl.Request{NamespacedName: client.ObjectKeyFromObject(tu)})
			} else {
				_, err = rec.reconcileWrite(ctx, &bound)
			}
			if err != nil {
				t.Fatal(err)
			}
			st := getConfigPatchStatus(t, fc, tu)
			if st.Phase != v1alpha1.TalosUpgradePhaseFailed || !strings.Contains(st.Message, "preview-only") || st.ConfigPatch != nil {
				t.Fatalf("authorized ConfigPatch not failed closed: %+v", st)
			}
			if n := len(cluster.rolesUsed()); n != 0 {
				t.Fatalf("%d Talos clients minted for an authorized ConfigPatch", n)
			}
		})
	}
}

func TestConfigPatchWorkerLeavesStrayFinalizersToWriteWorker(t *testing.T) {
	ctx := context.Background()
	const otherFinalizer = "example.com/keep"
	for _, tt := range []struct {
		name        string
		before      v1alpha1.TalosUpgradePhase
		want        v1alpha1.TalosUpgradePhase
		deleting    bool
		verifyLive  controller.LiveGrantVerification
		wantMessage string
	}{
		{name: "deleting", deleting: true},
		{name: "already terminal", before: v1alpha1.TalosUpgradePhaseFailed, want: v1alpha1.TalosUpgradePhaseFailed},
		{
			name: "revoked", want: v1alpha1.TalosUpgradePhaseCancelled, wantMessage: "test revocation",
			verifyLive: controller.LiveGrantVerification{Revoked: true, RevokeMessage: "test revocation"},
		},
		{name: "invalid binding", want: v1alpha1.TalosUpgradePhaseFailed, wantMessage: "is not bound"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			fc, tu, ar, cluster, rec := newConfigPatchFakeEnv(t, nil)
			tu.Finalizers = []string{TalosUpgradeFinalizer, otherFinalizer}
			if err := fc.Update(ctx, tu); err != nil {
				t.Fatal(err)
			}
			tu.Status.Phase = tt.before
			tu.Status.AccessRequestName, tu.Status.AccessRequestUID = ar.Name, ar.UID
			if err := fc.Status().Update(ctx, tu); err != nil {
				t.Fatal(err)
			}
			if tt.deleting {
				if err := fc.Delete(ctx, tu); err != nil {
					t.Fatal(err)
				}
			}
			rec.GrantVerifier = stubLiveGrantVerifier{fn: func(context.Context, client.ObjectKey, types.UID, provider.Provider) (controller.LiveGrantVerification, error) {
				ver := tt.verifyLive
				ver.Request = ar
				if ver.Revoked {
					ver.Request = ar.DeepCopy()
					ver.Request.Status.Phase = v1alpha1.PhaseGranted
				}
				return ver, nil
			}}
			spy := &writeSpy{Client: fc}
			rec.Client = spy
			req := ctrl.Request{NamespacedName: client.ObjectKeyFromObject(tu)}
			if _, err := rec.reconcileConfigPatchOnly(ctx, req); err != nil {
				t.Fatal(err)
			}
			if len(spy.writes) != 0 {
				t.Fatalf("preview worker made non-status writes: %v", spy.writes)
			}
			var live v1alpha1.TalosUpgrade
			if err := fc.Get(ctx, req.NamespacedName, &live); err != nil {
				t.Fatal(err)
			}
			if !slices.Equal(live.Finalizers, []string{TalosUpgradeFinalizer, otherFinalizer}) ||
				live.Status.Phase != tt.want || !strings.Contains(live.Status.Message, tt.wantMessage) {
				t.Fatalf("after preview reconcile: finalizers %v, phase %q, message %q", live.Finalizers, live.Status.Phase, live.Status.Message)
			}
			if _, err := rec.reconcileWriteOnly(ctx, req); err != nil {
				t.Fatal(err)
			}
			if err := fc.Get(ctx, req.NamespacedName, &live); err != nil {
				t.Fatal(err)
			}
			if !slices.Equal(live.Finalizers, []string{otherFinalizer}) || live.Status.Phase != tt.want {
				t.Fatalf("after write worker cleanup: finalizers %v, phase %q", live.Finalizers, live.Status.Phase)
			}
			if n := len(cluster.rolesUsed()); n != 0 {
				t.Fatalf("workers minted %d Talos clients", n)
			}
		})
	}
}

// TestConfigPatchSlowReadKeepsTheNodeCooldown: a read that runs as long as
// the preview timeout must not let a second requester-created preview read
// the same node the moment it ends; the interval starts when the read ends.
func TestConfigPatchSlowReadKeepsTheNodeCooldown(t *testing.T) {
	ctx := context.Background()
	raw, _ := generatedMachineConfig(t, machinetype.TypeControlPlane)
	fc, tu, ar, cluster, rec := newConfigPatchFakeEnv(t, raw)
	var mu sync.Mutex
	now := configPatchTestClock
	rec.Clock = func() time.Time {
		mu.Lock()
		defer mu.Unlock()
		return now
	}
	cluster.configReadHook = func(context.Context, string) {
		mu.Lock()
		now = now.Add(configPatchPreviewTimeout)
		mu.Unlock()
	}
	if _, err := rec.reconcileConfigPatchOnly(ctx, ctrl.Request{NamespacedName: client.ObjectKeyFromObject(tu)}); err != nil {
		t.Fatal(err)
	}
	if n := configReads(cluster); n != 1 {
		t.Fatalf("first preview read the config %d times", n)
	}
	tu2 := tu.DeepCopy()
	tu2.ResourceVersion, tu2.Name, tu2.UID = "", "patch-cp-1-slow", "tu-uid-patch-slow"
	tu2.Status = v1alpha1.TalosUpgradeStatus{}
	ar2 := ar.DeepCopy()
	ar2.ResourceVersion, ar2.Name, ar2.UID = "", "ar-patch-slow", "ar-uid-patch-slow"
	ar2.Spec.Target = talos.FormatControllerTarget(tu2.Name, tu2.UID)
	if err := fc.Create(ctx, tu2); err != nil {
		t.Fatal(err)
	}
	if err := fc.Create(ctx, ar2); err != nil {
		t.Fatal(err)
	}
	ar2.Status = v1alpha1.AccessRequestStatus{Phase: v1alpha1.PhasePending, Provider: talos.ProviderName}
	if err := fc.Status().Update(ctx, ar2); err != nil {
		t.Fatal(err)
	}
	res, err := rec.reconcileConfigPatchOnly(ctx, ctrl.Request{NamespacedName: client.ObjectKeyFromObject(tu2)})
	if err != nil {
		t.Fatal(err)
	}
	if res.RequeueAfter != configPatchMinReadInterval {
		t.Fatalf("RequeueAfter = %v, want the full interval %v after the slow read", res.RequeueAfter, configPatchMinReadInterval)
	}
	if n := len(cluster.rolesUsed()); n != 1 {
		t.Fatalf("a second os:admin client was minted right after a slow read (%d clients)", n)
	}
}

func TestMapConfigPatchRequesterEnqueuesItsWaitingPreviews(t *testing.T) {
	ctx := context.Background()
	raw, _ := generatedMachineConfig(t, machinetype.TypeControlPlane)
	fc, tu, _, _, rec := newConfigPatchFakeEnv(t, raw)
	other := tu.DeepCopy()
	other.ResourceVersion, other.Name, other.UID = "", "patch-other-requester", "tu-uid-other"
	other.Spec.Requester.Name, other.Spec.RequesterUID = "someone-else", "sa-uid-other"
	other.Status = v1alpha1.TalosUpgradeStatus{}
	otherNamespace := tu.DeepCopy()
	otherNamespace.ResourceVersion, otherNamespace.Name, otherNamespace.UID = "", "patch-other-namespace", "tu-uid-elsewhere"
	otherNamespace.Spec.Requester.Namespace = "elsewhere"
	done := tu.DeepCopy()
	done.ResourceVersion, done.Name, done.UID = "", "patch-done", "tu-uid-done"
	done.Status = v1alpha1.TalosUpgradeStatus{}
	reboot := &v1alpha1.TalosUpgrade{
		ObjectMeta: metav1.ObjectMeta{Name: "reboot-same-requester", Namespace: "jita"},
		Spec: v1alpha1.TalosUpgradeSpec{
			Requester: tu.Spec.Requester, Operation: v1alpha1.TalosOperationReboot, Nodes: []string{"cp-1"},
		},
	}
	for _, obj := range []client.Object{other, otherNamespace, done, reboot} {
		if err := fc.Create(ctx, obj); err != nil {
			t.Fatal(err)
		}
	}
	done.Status.Phase = v1alpha1.TalosUpgradePhaseCancelled
	if err := fc.Status().Update(ctx, done); err != nil {
		t.Fatal(err)
	}
	rec.Client = interceptor.NewClient(fc.(client.WithWatch), interceptor.Funcs{
		List: func(ctx context.Context, c client.WithWatch, list client.ObjectList, opts ...client.ListOption) error {
			options := (&client.ListOptions{}).ApplyOptions(opts)
			if options.Namespace != tu.Namespace || options.FieldSelector == nil ||
				!strings.HasPrefix(options.FieldSelector.String(), configPatchRequesterIndex+"=agents/") {
				t.Fatalf("requester lookup is not scoped by namespace and requester index: %+v", options)
			}
			return c.List(ctx, list, opts...)
		},
	})
	names := func(reqs []ctrl.Request) []string {
		var out []string
		for _, r := range reqs {
			out = append(out, r.Name)
		}
		return out
	}
	sa := &corev1.ServiceAccount{ObjectMeta: metav1.ObjectMeta{Namespace: "agents", Name: "upgrader"}}
	if got := names(rec.mapConfigPatchRequester(ctx, sa)); !slices.Equal(got, []string{tu.Name}) {
		t.Fatalf("requester change enqueued %v, want [%s]", got, tu.Name)
	}
	if got := rec.mapConfigPatchRequester(ctx, &corev1.ServiceAccount{ObjectMeta: metav1.ObjectMeta{Namespace: "agents", Name: "nobody"}}); len(got) != 0 {
		t.Fatalf("unrelated ServiceAccount enqueued %v", names(got))
	}
	if got := rec.mapConfigPatchRequester(ctx, &corev1.ConfigMap{ObjectMeta: sa.ObjectMeta}); len(got) != 0 {
		t.Fatalf("a non-ServiceAccount enqueued %v", names(got))
	}
}

func TestConfigPatchRequesterWatchLifecycle(t *testing.T) {
	p := configPatchRequesterLifecycle()
	sa := &corev1.ServiceAccount{ObjectMeta: metav1.ObjectMeta{UID: "original"}}
	changed := sa.DeepCopy()
	changed.Labels = map[string]string{"unrelated": "change"}
	deleting := sa.DeepCopy()
	now := metav1.Now()
	deleting.DeletionTimestamp = &now
	replacement := sa.DeepCopy()
	replacement.UID = "replacement"
	if p.Create(event.CreateEvent{Object: sa, IsInInitialList: true}) || !p.Create(event.CreateEvent{Object: sa}) {
		t.Error("only ServiceAccount creates after startup should wake previews")
	}
	if p.Update(event.UpdateEvent{ObjectOld: sa, ObjectNew: changed}) ||
		p.Update(event.UpdateEvent{ObjectOld: deleting, ObjectNew: deleting.DeepCopy()}) {
		t.Error("updates without a lifecycle change should not wake previews")
	}
	if !p.Update(event.UpdateEvent{ObjectOld: sa, ObjectNew: deleting}) ||
		!p.Update(event.UpdateEvent{ObjectOld: sa, ObjectNew: replacement}) ||
		!p.Delete(event.DeleteEvent{Object: deleting}) {
		t.Error("deletion start, replacement, and final deletion must wake previews")
	}
}

func TestAccessRequestWatchOnlyEnqueuesTargetWorker(t *testing.T) {
	ctx := context.Background()
	newUpgrade := func(name string, op v1alpha1.TalosUpgradeOperation) *v1alpha1.TalosUpgrade {
		return &v1alpha1.TalosUpgrade{
			ObjectMeta: metav1.ObjectMeta{Namespace: "jita", Name: name, UID: types.UID(name + "-uid")},
			Spec:       v1alpha1.TalosUpgradeSpec{Operation: op},
		}
	}
	write := newUpgrade("write", v1alpha1.TalosOperationReboot)
	maintenance := newUpgrade("check", v1alpha1.TalosOperationReboot)
	maintenance.Spec.Maintenance = &v1alpha1.TalosMaintenanceSpec{DryRun: true}
	preview := newUpgrade("preview", v1alpha1.TalosOperationConfigPatch)
	rec := &Reconciler{
		Client:           fake.NewClientBuilder().WithScheme(newTestScheme(t)).WithObjects(write, maintenance, preview).Build(),
		APIReader:        fake.NewClientBuilder().WithScheme(newTestScheme(t)).Build(),
		UpgradeNamespace: "jita",
	}
	for _, tt := range []struct {
		name   string
		target *v1alpha1.TalosUpgrade
		bound  bool
		stale  bool
		worker upgradeWorker
	}{
		{name: "write", target: write, bound: true, worker: workerWrite},
		{name: "maintenance", target: maintenance, bound: true, worker: workerMaintenance},
		{name: "pending preview", target: preview, worker: workerConfigPatch},
		{name: "same name replaced", target: preview, stale: true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			key, uid := client.ObjectKeyFromObject(tt.target), tt.target.UID
			if tt.stale {
				uid = "old-uid"
			}
			ar := &v1alpha1.AccessRequest{
				ObjectMeta: metav1.ObjectMeta{Namespace: key.Namespace},
				Spec:       v1alpha1.AccessRequestSpec{Target: talos.FormatControllerTarget(key.Name, uid)},
			}
			if tt.bound {
				ar.Status.Provider = talos.ProviderName
				ar.Status.GrantRef = talos.ControllerGrantRef(key.Namespace, key.Name, uid)
				ar.Spec.Target = talos.FormatControllerTarget(preview.Name, preview.UID)
			}
			for _, worker := range []upgradeWorker{workerWrite, workerMaintenance, workerConfigPatch} {
				var want []ctrl.Request
				if !tt.stale && worker == tt.worker {
					want = []ctrl.Request{{NamespacedName: key}}
				}
				if got := rec.accessRequestMapper(worker)(ctx, ar); !slices.Equal(got, want) {
					t.Errorf("worker %d got %v, want %v", worker, got, want)
				}
			}
		})
	}
}

// TestConfigPatchTerminatingRequesterWithdrawsPublishedPreview: once the
// requester ServiceAccount starts deleting behind a finalizer, the pass the
// ServiceAccount watch triggers withdraws an already published preview.
func TestConfigPatchTerminatingRequesterWithdrawsPublishedPreview(t *testing.T) {
	ctx := context.Background()
	raw, _ := generatedMachineConfig(t, machinetype.TypeControlPlane)
	fc, tu, _, cluster, rec := newConfigPatchFakeEnv(t, raw)
	if _, err := rec.reconcileConfigPatchOnly(ctx, ctrl.Request{NamespacedName: client.ObjectKeyFromObject(tu)}); err != nil {
		t.Fatal(err)
	}
	if st := getConfigPatchStatus(t, fc, tu); st.ConfigPatch == nil {
		t.Fatalf("no preview published: %+v", st)
	}
	startServiceAccountDeletion(t, fc)
	if t.Failed() {
		t.FailNow()
	}
	var sa corev1.ServiceAccount
	if err := fc.Get(ctx, types.NamespacedName{Namespace: "agents", Name: "upgrader"}, &sa); err != nil {
		t.Fatal(err)
	}
	reqs := rec.mapConfigPatchRequester(ctx, &sa)
	if len(reqs) != 1 || reqs[0].NamespacedName != client.ObjectKeyFromObject(tu) {
		t.Fatalf("terminating requester enqueued %v", reqs)
	}
	if _, err := rec.reconcileConfigPatchOnly(ctx, reqs[0]); err != nil {
		t.Fatal(err)
	}
	st := getConfigPatchStatus(t, fc, tu)
	if st.ConfigPatch != nil || !strings.Contains(st.Message, "being deleted") {
		t.Fatalf("preview kept for a terminating requester: %+v", st)
	}
	if n := configReads(cluster); n != 1 {
		t.Fatalf("machine config read %d times, want 1", n)
	}
}

// TestConfigPatchPreviewGuardIsPreviewOnly: the guard of a preview client
// can't be switched to another operation or out of read-only mode, and only
// such a guard runs the preview operation.
func TestConfigPatchPreviewGuardIsPreviewOnly(t *testing.T) {
	ctx := context.Background()
	hosts := map[string]struct{}{"10.0.0.11": {}}
	g := newConfigPatchPreviewGuard(hosts)
	if _, err := g.checkAccess(ctx, "/machine.MachineService/Version", nil, true); err == nil {
		t.Error("a preview guard allowed a call before the preview operation was selected")
	}
	g.setReadOnly(false)
	for _, op := range []rpcOperation{rpcOpRead, rpcOpUpgradeOS, rpcOpRollback, rpcOpUpgradeK8sDryRun, rpcOpUpgradeK8s, rpcOpUpgradeK8sManifestSync, rpcOpReboot} {
		restore := g.withOperation(op, nil)
		for _, method := range []string{"/machine.MachineService/Version", "/machine.MachineService/Upgrade", "/machine.MachineService/Rollback", "/cosi.resource.State/Get"} {
			if _, err := g.checkAccess(ctx, method, &cosiapi.GetRequest{}, true); err == nil {
				t.Errorf("preview guard allowed %s under %s", method, op)
			}
		}
		restore()
	}
	g.mu.Lock()
	readOnly := g.readOnly
	g.mu.Unlock()
	if !readOnly {
		t.Error("setReadOnly(false) unlocked a preview guard")
	}
	restore := g.withOperation(rpcOpConfigPatchPreview, nil)
	if _, err := g.checkAccess(ctx, "/machine.MachineService/Version", nil, true); err != nil {
		t.Errorf("preview guard refused a preview read: %v", err)
	}
	restore()

	admin := newRPCGuard(talos.RoleAdmin, hosts)
	defer admin.withOperation(rpcOpConfigPatchPreview, nil)()
	if _, err := admin.checkAccess(ctx, "/machine.MachineService/Version", nil, true); err == nil {
		t.Error("an ordinary os:admin guard ran the preview operation")
	}
}

// TestConfigPatchPreviewUnaryRequiresSessionBinding: a preview read that
// isn't pinned to the TLS session is refused before it is sent.
func TestConfigPatchPreviewUnaryRequiresSessionBinding(t *testing.T) {
	g := newConfigPatchPreviewGuard(map[string]struct{}{"10.0.0.11": {}})
	defer g.withOperation(rpcOpConfigPatchPreview, nil)()
	sent := 0
	invoker := func(context.Context, string, any, any, *grpc.ClientConn, ...grpc.CallOption) error {
		sent++
		return nil
	}
	err := g.unaryInterceptor(context.Background(), "/machine.MachineService/Version", nil, nil, nil, invoker)
	if err == nil || !strings.Contains(err.Error(), "TLS session binding") || sent != 0 {
		t.Fatalf("unbound preview read: err %v, sent %d", err, sent)
	}
	want, err := talos.ConfigPatchEndpoint("10.0.0.11:50000")
	if err != nil {
		t.Fatal(err)
	}
	bound := withSessionBinding(context.Background(), &sessionBinding{want: want})
	if err := g.unaryInterceptor(bound, "/machine.MachineService/Version", nil, nil, nil, invoker); err != nil || sent != 1 {
		t.Fatalf("bound preview read: err %v, sent %d", err, sent)
	}
}

// TestConfigPatchPreviewClientRefusesOtherCalls: no Client method other than
// ReadConfigPatchEvidence reaches the node through a preview client.
func TestConfigPatchPreviewClientRefusesOtherCalls(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	pki := newTestPKI(t)
	raw, _ := generatedMachineConfig(t, machinetype.TypeControlPlane)
	cosi := newConfigPatchCOSIState(t, ctx, raw, "uuid-cp-1")
	svc := &fakeMachineServer{version: "v1.11.6", hostname: "cp-1", bootTime: 1700000000}
	addr := startFakeTalosServerWithCOSI(t, pki, svc, cosi)
	admin, cleanup, err := newLiveFactory(t, pki, nil).ForConfigPatchPreview(ctx, "jita:configpatch-other-calls", time.Now().Add(time.Minute), addr, pki.caCertPEM)
	if err != nil {
		t.Fatal(err)
	}
	defer cleanup()
	calls := map[string]func() error{
		"NodeVersion":     func() error { _, err := admin.NodeVersion(ctx, addr); return err },
		"NodeBootProof":   func() error { _, err := admin.NodeBootProof(ctx, addr); return err },
		"ServicesHealthy": func() error { return admin.ServicesHealthy(ctx, addr) },
		"EtcdAlarms":      func() error { _, err := admin.EtcdAlarms(ctx, []string{addr}); return err },
		"Rollback":        func() error { return admin.Rollback(ctx, addr) },
		"UpgradeOS":       func() error { return admin.UpgradeOS(ctx, addr, "ghcr.io/siderolabs/installer:v1.11.6", "") },
		"Reboot":          func() error { return admin.Reboot(ctx, addr, "") },
	}
	for name, call := range calls {
		if err := call(); err == nil {
			t.Errorf("%s succeeded on a preview client", name)
		}
	}
	svc.mu.Lock()
	defer svc.mu.Unlock()
	if len(svc.calledMethods) != 0 || len(cosi.recorded()) != 0 {
		t.Fatalf("the node received calls from a preview client: %v %v", svc.calledMethods, cosi.recorded())
	}
}

// TestSingleTransportDialDoesNotHoldTheLock: while the one dial is blocked
// (a blackholed address), lost, current, and a second dial answer at once,
// so cleanup isn't held up behind the connect.
func TestSingleTransportDialDoesNotHoldTheLock(t *testing.T) {
	want, err := talos.ConfigPatchEndpoint("10.0.0.11:50000")
	if err != nil {
		t.Fatal(err)
	}
	entered, unblock := make(chan struct{}), make(chan struct{})
	st := &singleTransport{want: want, dialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
		close(entered)
		select {
		case <-unblock:
		case <-ctx.Done():
		}
		return nil, errors.New("blackholed")
	}}
	dialed := make(chan error, 1)
	go func() {
		_, err := st.dial(context.Background(), "10.0.0.11:50000")
		dialed <- err
	}()
	<-entered
	answered := make(chan struct{})
	go func() {
		defer close(answered)
		if st.lost() {
			t.Error("a dial in progress reported lost")
		}
		if err := st.current(nil, "127.0.0.1:1"); !errors.Is(err, errTransportLost) {
			t.Errorf("current during a dial: %v", err)
		}
		if _, err := st.dial(context.Background(), "10.0.0.11:50000"); !errors.Is(err, errTransportLost) {
			t.Errorf("a concurrent second dial: %v, want %v", err, errTransportLost)
		}
	}()
	select {
	case <-answered:
	case <-time.After(5 * time.Second):
		t.Fatal("transport state blocked behind an in-progress dial")
	}
	close(unblock)
	if err := <-dialed; err == nil {
		t.Fatal("the blocked dial succeeded")
	}
}

// TestConfigPatchEvidenceReportsInitialConnectFailures: a failed initial TCP
// connect or TLS handshake reports the step and the gRPC code, not a
// missing peer or a connection lost between reads (no read ran).
func TestConfigPatchEvidenceReportsInitialConnectFailures(t *testing.T) {
	pki := newTestPKI(t)
	raw, _ := generatedMachineConfig(t, machinetype.TypeControlPlane)
	type server struct {
		addr string
		svc  *fakeMachineServer
		cosi *recordingCOSIState
	}
	for _, tc := range []struct {
		name  string
		start func(t *testing.T, ctx context.Context) server
	}{
		{"TCP connect refused", func(t *testing.T, _ context.Context) server {
			lis, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			addr := lis.Addr().String()
			_ = lis.Close()
			return server{addr: addr}
		}},
		{"TLS handshake rejected", func(t *testing.T, ctx context.Context) server {
			svc := &fakeMachineServer{version: "v1.11.6", hostname: "cp-1", bootTime: 1700000000}
			cosi := newConfigPatchCOSIState(t, ctx, raw, "uuid-cp-1")
			// The server's certificate isn't signed by the CA the client
			// trusts, and it doesn't trust the client's certificate.
			return server{addr: startFakeTalosServerWithCOSI(t, newTestPKI(t), svc, cosi), svc: svc, cosi: cosi}
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
			defer cancel()
			srv := tc.start(t, ctx)
			admin, cleanup, err := newLiveFactory(t, pki, nil).ForConfigPatchPreview(ctx, "jita:configpatch-connect", time.Now().Add(time.Minute), srv.addr, pki.caCertPEM)
			if err != nil {
				t.Fatal(err)
			}
			defer cleanup()
			_, err = admin.ReadConfigPatchEvidence(ctx, srv.addr, allowConfigRead)
			if err == nil {
				t.Fatal("evidence read succeeded")
			}
			if errors.Is(err, errTransportLost) || strings.Contains(err.Error(), "peer") {
				t.Fatalf("initial connect failure misreported: %v", err)
			}
			if want := "reading the Talos version failed: " + codes.Unavailable.String(); err.Error() != want {
				t.Fatalf("got %q, want %q", err.Error(), want)
			}
			if srv.svc != nil {
				srv.svc.mu.Lock()
				defer srv.svc.mu.Unlock()
				if len(srv.svc.calledMethods) != 0 || len(srv.cosi.recorded()) != 0 {
					t.Fatalf("the untrusted server served calls: %v %v", srv.svc.calledMethods, srv.cosi.recorded())
				}
			}
		})
	}
}

// TestNodeMaintenanceRoutesToWriteWorker: a NodeMaintenance run, with either
// action, belongs to the write worker, never the maintenance-check or
// ConfigPatch preview worker.
func TestNodeMaintenanceRoutesToWriteWorker(t *testing.T) {
	for _, action := range []v1alpha1.TalosNodeMaintenanceAction{
		v1alpha1.TalosNodeMaintenanceReboot,
		v1alpha1.TalosNodeMaintenanceUpgradeOS,
	} {
		u := &v1alpha1.TalosUpgrade{Spec: v1alpha1.TalosUpgradeSpec{
			Operation:       v1alpha1.TalosOperationNodeMaintenance,
			NodeMaintenance: &v1alpha1.TalosNodeMaintenanceSpec{Action: action},
		}}
		if got := upgradeWorkerFor(u); got != workerWrite {
			t.Errorf("NodeMaintenance %s routed to worker %d, want write worker %d", action, got, workerWrite)
		}
	}
}
