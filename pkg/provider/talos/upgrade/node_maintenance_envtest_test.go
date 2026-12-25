package upgrade

import (
	"context"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	admissionv1 "k8s.io/api/admissionregistration/v1"
	corev1 "k8s.io/api/core/v1"
	rbacv1 "k8s.io/api/rbac/v1"
	apiextensionsv1 "k8s.io/apiextensions-apiserver/pkg/apis/apiextensions/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/util/yaml"
	"k8s.io/client-go/rest"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/controller/controllerutil"
	"sigs.k8s.io/controller-runtime/pkg/envtest"

	"github.com/axolotlcloud/jita/api/v1alpha1"
	"github.com/axolotlcloud/jita/pkg/provider/talos"
)

var nmDeployRoot = filepath.Join("..", "..", "..", "..", "deploy")

func operationEnum(t *testing.T, path string) []string {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var crd apiextensionsv1.CustomResourceDefinition
	if err := yaml.Unmarshal(raw, &crd); err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, v := range crd.Spec.Versions {
		for _, e := range v.Schema.OpenAPIV3Schema.Properties["spec"].Properties["operation"].Enum {
			out = append(out, strings.Trim(string(e.Raw), `"`))
		}
	}
	return out
}

func startNodeMaintenanceEnv(t *testing.T, crdPath string) (*runtime.Scheme, client.Client, *rest.Config) {
	t.Helper()
	scheme := runtime.NewScheme()
	for _, add := range []func(*runtime.Scheme) error{corev1.AddToScheme, rbacv1.AddToScheme, admissionv1.AddToScheme, v1alpha1.AddToScheme} {
		if err := add(scheme); err != nil {
			t.Fatal(err)
		}
	}
	env := &envtest.Environment{CRDDirectoryPaths: []string{crdPath}, ErrorIfCRDPathMissing: true}
	cfg, err := env.Start()
	if err != nil {
		t.Fatalf("start envtest: %v", err)
	}
	t.Cleanup(func() { _ = env.Stop() })
	admin, err := client.New(cfg, client.Options{Scheme: scheme})
	if err != nil {
		t.Fatal(err)
	}
	for _, ns := range []string{"jita", "jita-system", "agents"} {
		if err := admin.Create(context.Background(), &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: ns}}); err != nil {
			t.Fatal(err)
		}
	}
	return scheme, admin, cfg
}

// TestNodeMaintenanceSchemaSkew: the v0.5.1 schema rejects operation
// NodeMaintenance, so no v0.5.1 executor can read one as a Reboot; the current
// schema accepts it.
func TestNodeMaintenanceSchemaSkew(t *testing.T) {
	released := filepath.Join("testdata", "talosupgrades-v0.5.1.yaml")
	if old := operationEnum(t, released); len(old) == 0 || slices.Contains(old, "NodeMaintenance") {
		t.Fatalf("v0.5.1 enum = %v", old)
	}
	if cur := operationEnum(t, filepath.Join(nmDeployRoot, "crd", "bases", "jita.axolotl.cloud_talosupgrades.yaml")); !slices.Contains(cur, "NodeMaintenance") {
		t.Fatalf("current enum = %v", cur)
	}
	if testing.Short() {
		return
	}
	_, admin, _ := startNodeMaintenanceEnv(t, released)
	u := &unstructured.Unstructured{Object: map[string]any{
		"apiVersion": "jita.axolotl.cloud/v1alpha1", "kind": "TalosUpgrade",
		"metadata": map[string]any{"name": "skew", "namespace": "jita"},
		"spec": map[string]any{
			"requester": map[string]any{"namespace": "agents", "name": "upgrader"}, "requesterUID": "req-uid",
			"operation": "NodeMaintenance", "nodes": []any{"cp-1"},
			"nodeMaintenance": map[string]any{"action": "Reboot"},
		},
	}}
	if err := admin.Create(context.Background(), u); err == nil || !strings.Contains(err.Error(), "spec.operation") {
		t.Fatalf("v0.5.1 schema accepted NodeMaintenance: %v", err)
	}
}

// TestNodeMaintenanceEnvtest covers, on a real API server, the CRD rules, the
// finalizer clauses of the shipped jita-talosupgrade policy, and the provider's
// policy check through its shipped RBAC.
func TestNodeMaintenanceEnvtest(t *testing.T) {
	if testing.Short() {
		t.Skip("envtest")
	}
	scheme, admin, cfg := startNodeMaintenanceEnv(t, filepath.Join(nmDeployRoot, "crd", "bases"))
	ctx := context.Background()
	applyYAMLManifests(t, ctx, admin,
		filepath.Join(nmDeployRoot, "providers", "talos", "validatingadmissionpolicy.yaml"),
		filepath.Join(nmDeployRoot, "providers", "talos", "rbac.yaml"),
	)
	for _, obj := range []client.Object{
		&rbacv1.Role{
			ObjectMeta: metav1.ObjectMeta{Name: "nm-requester", Namespace: "jita"},
			Rules: []rbacv1.PolicyRule{{
				APIGroups: []string{v1alpha1.GroupVersion.Group}, Resources: []string{"talosupgrades"},
				Verbs: []string{"create", "get", "update", "patch"},
			}},
		},
		&rbacv1.RoleBinding{
			ObjectMeta: metav1.ObjectMeta{Name: "nm-requester", Namespace: "jita"},
			RoleRef:    rbacv1.RoleRef{APIGroup: rbacv1.GroupName, Kind: "Role", Name: "nm-requester"},
			Subjects:   []rbacv1.Subject{{Kind: rbacv1.ServiceAccountKind, Name: "upgrader", Namespace: "agents"}},
		},
	} {
		if err := admin.Create(ctx, obj); err != nil {
			t.Fatal(err)
		}
	}
	requester := clientAs(t, cfg, scheme, "system:serviceaccount:agents:upgrader", "req-uid", "system:serviceaccounts")
	provider := clientAs(t, cfg, scheme, "system:serviceaccount:jita-system:jita-talos-provider", "provider-uid", "system:serviceaccounts")

	newTU := func(name string, mutate func(*v1alpha1.TalosUpgradeSpec)) *v1alpha1.TalosUpgrade {
		u := &v1alpha1.TalosUpgrade{
			ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: "jita"},
			Spec: v1alpha1.TalosUpgradeSpec{
				Requester:       v1alpha1.ServiceAccountReference{Namespace: "agents", Name: "upgrader"},
				RequesterUID:    "req-uid",
				Operation:       v1alpha1.TalosOperationNodeMaintenance,
				Nodes:           []string{"cp-1"},
				NodeMaintenance: &v1alpha1.TalosNodeMaintenanceSpec{Action: v1alpha1.TalosNodeMaintenanceReboot},
			},
		}
		if mutate != nil {
			mutate(&u.Spec)
		}
		return u
	}

	// The policy binding takes a moment to start enforcing.
	deadline := time.Now().Add(30 * time.Second)
	for {
		probe := newTU("probe", func(s *v1alpha1.TalosUpgradeSpec) { s.RequesterUID = "forged" })
		err := requester.Create(ctx, probe)
		if err != nil && strings.Contains(err.Error(), "ValidatingAdmissionPolicy 'jita-talosupgrade'") {
			break
		}
		if err == nil {
			_ = admin.Delete(ctx, probe)
		}
		if time.Now().After(deadline) {
			t.Fatalf("jita-talosupgrade never enforced: %v", err)
		}
		time.Sleep(200 * time.Millisecond)
	}

	t.Run("schema", func(t *testing.T) {
		image := &v1alpha1.TalosUpgradeOSSpec{Image: "factory.talos.dev/installer/abc:v1.12.1"}
		for name, mutate := range map[string]func(*v1alpha1.TalosUpgradeSpec){
			"reboot-default": nil,
			"reboot-mode": func(s *v1alpha1.TalosUpgradeSpec) {
				s.NodeMaintenance.Reboot = &v1alpha1.TalosRebootSpec{Mode: "default"}
			},
			"upgrade-os": func(s *v1alpha1.TalosUpgradeSpec) {
				s.NodeMaintenance = &v1alpha1.TalosNodeMaintenanceSpec{Action: v1alpha1.TalosNodeMaintenanceUpgradeOS, UpgradeOS: image}
			},
		} {
			if err := requester.Create(ctx, newTU("accept-"+name, mutate)); err != nil {
				t.Errorf("%s rejected: %v", name, err)
			}
		}
		for name, tc := range map[string]struct {
			mutate func(*v1alpha1.TalosUpgradeSpec)
			want   string
		}{
			"missing block":      {func(s *v1alpha1.TalosUpgradeSpec) { s.NodeMaintenance = nil }, "nodeMaintenance is required"},
			"block on reboot":    {func(s *v1alpha1.TalosUpgradeSpec) { s.Operation = "Reboot"; s.Reboot = &v1alpha1.TalosRebootSpec{} }, "only allowed with operation NodeMaintenance"},
			"two nodes":          {func(s *v1alpha1.TalosUpgradeSpec) { s.Nodes = []string{"cp-1", "cp-2"} }, "exactly one node"},
			"no nodes":           {func(s *v1alpha1.TalosUpgradeSpec) { s.Nodes = nil }, "exactly one node"},
			"legacy reboot":      {func(s *v1alpha1.TalosUpgradeSpec) { s.Reboot = &v1alpha1.TalosRebootSpec{} }, "forbids other operation blocks"},
			"legacy upgrade":     {func(s *v1alpha1.TalosUpgradeSpec) { s.UpgradeOS = image }, "forbids other operation blocks"},
			"maintenance check":  {func(s *v1alpha1.TalosUpgradeSpec) { s.Maintenance = &v1alpha1.TalosMaintenanceSpec{DryRun: true} }, "maintenance requires operation Reboot"},
			"UpgradeOS no image": {func(s *v1alpha1.TalosUpgradeSpec) { s.NodeMaintenance.Action = v1alpha1.TalosNodeMaintenanceUpgradeOS }, "upgradeOS is required"},
			"Reboot with image":  {func(s *v1alpha1.TalosUpgradeSpec) { s.NodeMaintenance.UpgradeOS = image }, "upgradeOS is required for and only allowed"},
			"UpgradeOS with reboot": {func(s *v1alpha1.TalosUpgradeSpec) {
				s.NodeMaintenance = &v1alpha1.TalosNodeMaintenanceSpec{Action: v1alpha1.TalosNodeMaintenanceUpgradeOS, UpgradeOS: image, Reboot: &v1alpha1.TalosRebootSpec{}}
			}, "reboot is only allowed with action Reboot"},
			"unknown action": {func(s *v1alpha1.TalosUpgradeSpec) { s.NodeMaintenance.Action = "Rollback" }, "spec.nodeMaintenance.action"},
		} {
			err := requester.Create(ctx, newTU("reject", tc.mutate))
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Errorf("%s: err = %v, want %q", name, err, tc.want)
				if err == nil {
					_ = admin.Delete(ctx, newTU("reject", nil))
				}
			}
		}
	})

	t.Run("finalizer", func(t *testing.T) {
		denied := func(what string, err error, want string) {
			t.Helper()
			if err == nil || !strings.Contains(err.Error(), "ValidatingAdmissionPolicy 'jita-talosupgrade'") || !strings.Contains(err.Error(), want) {
				t.Errorf("%s: err = %v, want a jita-talosupgrade denial containing %q", what, err, want)
			}
		}
		get := func(u *v1alpha1.TalosUpgrade) *v1alpha1.TalosUpgrade {
			t.Helper()
			var cur v1alpha1.TalosUpgrade
			if err := admin.Get(ctx, client.ObjectKeyFromObject(u), &cur); err != nil {
				t.Fatal(err)
			}
			return &cur
		}
		patchFinalizers := func(c client.Client, u *v1alpha1.TalosUpgrade, add bool) error {
			cur := get(u)
			base := cur.DeepCopy()
			if add {
				controllerutil.AddFinalizer(cur, MaintenanceFinalizer)
			} else {
				controllerutil.RemoveFinalizer(cur, MaintenanceFinalizer)
			}
			return c.Patch(ctx, cur, client.MergeFrom(base))
		}
		setStatus := func(u *v1alpha1.TalosUpgrade, mutate func(*v1alpha1.TalosUpgradeStatus)) {
			t.Helper()
			cur := get(u)
			mutate(&cur.Status)
			if err := provider.Status().Update(ctx, cur); err != nil {
				t.Fatalf("provider status write: %v", err)
			}
		}

		u := newTU("held", nil)
		withFinalizer := u.DeepCopy()
		withFinalizer.Name = "created-with-finalizer"
		withFinalizer.Finalizers = []string{MaintenanceFinalizer}
		denied("requester creates with the finalizer", requester.Create(ctx, withFinalizer), "only the jita fence finalizer is allowed")
		if err := requester.Create(ctx, u); err != nil {
			t.Fatal(err)
		}
		denied("requester adds the finalizer", patchFinalizers(requester, u, true), "may not add the jita maintenance finalizer")
		if err := patchFinalizers(provider, u, true); err != nil {
			t.Fatalf("provider adds the finalizer: %v", err)
		}

		// Non-terminal without a fence: nobody removes it.
		denied("provider removes it before the run ends", patchFinalizers(provider, u, false), "maintenance finalizer stays")
		setStatus(u, func(s *v1alpha1.TalosUpgradeStatus) { s.Phase = v1alpha1.TalosUpgradePhaseRunning })
		denied("provider removes it while Running", patchFinalizers(provider, u, false), "maintenance finalizer stays")

		// Terminal with a dispatch fence: nobody removes it.
		now := metav1.NewTime(time.Now().Truncate(time.Second))
		setStatus(u, func(s *v1alpha1.TalosUpgradeStatus) {
			s.Phase = v1alpha1.TalosUpgradePhaseFailed
			s.Nodes = []v1alpha1.TalosUpgradeNodeStatus{{Name: "cp-1", Phase: v1alpha1.TalosNodePhaseRebooting, DispatchedAt: &now}}
		})
		denied("provider removes it while fenced", patchFinalizers(provider, u, false), "maintenance finalizer stays")
		denied("requester removes it while fenced", patchFinalizers(requester, u, false), "maintenance finalizer stays")
		denied("admin removes it while fenced", patchFinalizers(admin, u, false), "maintenance finalizer stays")

		// A legacy status write that drops status.nodes would drop the fence;
		// the policy can't tell, which is why downgrades with fenced runs are
		// unsupported. The finalizer still holds while the object is fenced.

		// ClearFence releases the fence; then the finalizer can go.
		setStatus(u, func(s *v1alpha1.TalosUpgradeStatus) {
			s.FenceCleared = &v1alpha1.TalosFenceClearedStatus{ClearedBy: "clear", ClearedByUID: "clear-uid", AccessRequestName: "ar", AccessRequestUID: "ar-uid", ClearedAt: now}
		})
		if err := patchFinalizers(provider, u, false); err != nil {
			t.Fatalf("provider removes the finalizer of a cleared run: %v", err)
		}

		// A terminal run that never dispatched holds no fence.
		v := newTU("unfenced", nil)
		if err := requester.Create(ctx, v); err != nil {
			t.Fatal(err)
		}
		if err := patchFinalizers(provider, v, true); err != nil {
			t.Fatal(err)
		}
		setStatus(v, func(s *v1alpha1.TalosUpgradeStatus) { s.Phase = v1alpha1.TalosUpgradePhaseCancelled })
		if err := patchFinalizers(requester, v, false); err != nil {
			t.Fatalf("remove the finalizer of a terminal, unfenced run: %v", err)
		}
	})

	// A deleted run that is non-terminal and unfenced ends Cancelled before its
	// finalizer goes; removing the finalizer first is denied by the policy and
	// would leave the object Terminating and Running for good. Such a run can
	// only come from a newer release, so this release's refusal must still end
	// it, through the public reconcile path and with either flag setting,
	// without dispatching or undoing anything: a fenced run keeps its finalizer
	// and status, and a cordoned Node keeps its marker.
	t.Run("deleting run", func(t *testing.T) {
		done := metav1.NewTime(time.Now().Truncate(time.Second))
		marked := &corev1.Node{
			ObjectMeta: metav1.ObjectMeta{Name: "cp-1", Annotations: map[string]string{v1alpha1.TalosMaintenanceCordonAnnotation: "newer-release-run"}},
			Spec:       corev1.NodeSpec{Unschedulable: true},
		}
		if err := admin.Create(ctx, marked); err != nil {
			t.Fatal(err)
		}
		nodeRV := marked.ResourceVersion

		create := func(name string, status v1alpha1.TalosUpgradeStatus) *v1alpha1.TalosUpgrade {
			t.Helper()
			u := newTU(name, nil)
			if err := requester.Create(ctx, u); err != nil {
				t.Fatal(err)
			}
			var cur v1alpha1.TalosUpgrade
			if err := admin.Get(ctx, client.ObjectKeyFromObject(u), &cur); err != nil {
				t.Fatal(err)
			}
			base := cur.DeepCopy()
			controllerutil.AddFinalizer(&cur, MaintenanceFinalizer)
			if err := provider.Patch(ctx, &cur, client.MergeFrom(base)); err != nil {
				t.Fatal(err)
			}
			cur.Status = status
			if err := provider.Status().Update(ctx, &cur); err != nil {
				t.Fatal(err)
			}
			if err := admin.Delete(ctx, &cur); err != nil {
				t.Fatal(err)
			}
			if err := admin.Get(ctx, client.ObjectKeyFromObject(u), &cur); err != nil {
				t.Fatal(err)
			}
			if cur.DeletionTimestamp.IsZero() {
				t.Fatalf("%s: deletion did not wait for the finalizer", name)
			}
			return &cur
		}

		for _, enabled := range []bool{false, true} {
			rec := &statusRecorder{Client: provider}
			cluster := &fakeTalosCluster{}
			r := &Reconciler{Client: rec, APIReader: provider, ClientFactory: cluster, NodeMaintenance: enabled}
			defer func() {
				if roles := cluster.rolesUsed(); len(roles) != 0 {
					t.Errorf("enabled=%v: minted Talos clients: %v", enabled, roles)
				}
			}()
			reconcile := func(u *v1alpha1.TalosUpgrade) {
				t.Helper()
				res, err := r.Reconcile(ctx, ctrl.Request{NamespacedName: client.ObjectKeyFromObject(u)})
				if err != nil || res.RequeueAfter != 0 {
					t.Fatalf("enabled=%v %s: Reconcile = %+v, %v", enabled, u.Name, res, err)
				}
			}
			suffix := map[bool]string{false: "-off", true: "-on"}[enabled]

			for _, tc := range []struct {
				name   string
				status v1alpha1.TalosUpgradeStatus
				want   v1alpha1.TalosUpgradePhase
				node   v1alpha1.TalosUpgradeNodePhase
			}{
				{"authorized", v1alpha1.TalosUpgradeStatus{
					Phase: v1alpha1.TalosUpgradePhaseAuthorized,
					Nodes: []v1alpha1.TalosUpgradeNodeStatus{{Name: "cp-1", Phase: v1alpha1.TalosNodePhasePending}},
				}, v1alpha1.TalosUpgradePhaseCancelled, v1alpha1.TalosNodePhaseSkipped},
				// Started by a newer release: cordoned and drained, not yet
				// dispatched.
				{"running", v1alpha1.TalosUpgradeStatus{
					Phase: v1alpha1.TalosUpgradePhaseRunning,
					Nodes: []v1alpha1.TalosUpgradeNodeStatus{{Name: "cp-1", Phase: v1alpha1.TalosNodePhasePending}},
					NodeMaintenance: &v1alpha1.TalosNodeMaintenanceStatus{Nodes: []v1alpha1.TalosNodeMaintenanceNodeStatus{
						{Name: "cp-1", Step: v1alpha1.TalosNodeMaintenanceStepWindow, Marker: "newer-release-run"},
					}},
				}, v1alpha1.TalosUpgradePhaseCancelled, v1alpha1.TalosNodePhaseSkipped},
				// All work finished and only the terminal write was lost.
				{"done", v1alpha1.TalosUpgradeStatus{
					Phase: v1alpha1.TalosUpgradePhaseRunning,
					Nodes: []v1alpha1.TalosUpgradeNodeStatus{{Name: "cp-1", Phase: v1alpha1.TalosNodePhaseSucceeded, DispatchedAt: &done}},
					NodeMaintenance: &v1alpha1.TalosNodeMaintenanceStatus{Nodes: []v1alpha1.TalosNodeMaintenanceNodeStatus{
						{Name: "cp-1", Step: v1alpha1.TalosNodeMaintenanceStepDone},
					}},
				}, v1alpha1.TalosUpgradePhaseSucceeded, v1alpha1.TalosNodePhaseSucceeded},
			} {
				u := create("deleting-"+tc.name+suffix, tc.status)
				reconcile(u)
				var gone v1alpha1.TalosUpgrade
				if err := admin.Get(ctx, client.ObjectKeyFromObject(u), &gone); !apierrors.IsNotFound(err) {
					t.Errorf("enabled=%v %s: still present (phase %s, finalizers %v): %v", enabled, tc.name, gone.Status.Phase, gone.Finalizers, err)
				}
				st, ok := rec.last(u.Name)
				if !ok || st.Phase != tc.want || st.CompletedAt == nil || len(st.Nodes) != 1 || st.Nodes[0].Phase != tc.node {
					t.Errorf("enabled=%v %s: last status phase %q (written %v, nodes %+v), want %s with node %s", enabled, tc.name, st.Phase, ok, st.Nodes, tc.want, tc.node)
				}
			}

			// A fenced run keeps its finalizer and record for ClearFence.
			fenced := create("deleting-fenced"+suffix, v1alpha1.TalosUpgradeStatus{
				Phase: v1alpha1.TalosUpgradePhaseRunning,
				Nodes: []v1alpha1.TalosUpgradeNodeStatus{{Name: "cp-1", Phase: v1alpha1.TalosNodePhaseRebooting, DispatchedAt: &done}},
				NodeMaintenance: &v1alpha1.TalosNodeMaintenanceStatus{Nodes: []v1alpha1.TalosNodeMaintenanceNodeStatus{
					{Name: "cp-1", Step: v1alpha1.TalosNodeMaintenanceStepDispatch, Marker: "newer-release-run"},
				}},
			})
			reconcile(fenced)
			var after v1alpha1.TalosUpgrade
			if err := admin.Get(ctx, client.ObjectKeyFromObject(fenced), &after); err != nil {
				t.Fatalf("enabled=%v: fenced run removed: %v", enabled, err)
			}
			// With the flag off, nothing is written. With it on, the executor
			// ends the run Cancelled like any fenced run, keeping its fence.
			if !slices.Contains(after.Finalizers, MaintenanceFinalizer) || !talos.IsFenceTargetEligible(&after) {
				t.Errorf("enabled=%v: fenced run lost its fence: phase %s, finalizers %v", enabled, after.Status.Phase, after.Finalizers)
			}
			if !enabled && after.ResourceVersion != fenced.ResourceVersion {
				t.Errorf("fenced run written with the flag off: phase %s", after.Status.Phase)
			}
			if enabled && after.Status.Phase != v1alpha1.TalosUpgradePhaseCancelled {
				t.Errorf("fenced run phase %s, want Cancelled", after.Status.Phase)
			}
		}

		var node corev1.Node
		if err := admin.Get(ctx, client.ObjectKeyFromObject(marked), &node); err != nil {
			t.Fatal(err)
		}
		if node.ResourceVersion != nodeRV || !node.Spec.Unschedulable || node.Annotations[v1alpha1.TalosMaintenanceCordonAnnotation] != "newer-release-run" {
			t.Errorf("cordoned Node changed: unschedulable=%v annotations=%v", node.Spec.Unschedulable, node.Annotations)
		}
	})

	t.Run("provider policy check", func(t *testing.T) {
		u := newTU("refused", nil)
		if err := requester.Create(ctx, u); err != nil {
			t.Fatal(err)
		}
		// With the flag on, the request waits for approval like any other.
		for _, tc := range []struct {
			enabled bool
			phase   v1alpha1.TalosUpgradePhase
			want    string
		}{{false, v1alpha1.TalosUpgradePhaseFailed, msgNodeMaintenanceDisabled}, {true, v1alpha1.TalosUpgradePhaseWaitingForApproval, ""}} {
			cur := u.DeepCopy()
			if err := admin.Get(ctx, client.ObjectKeyFromObject(u), cur); err != nil {
				t.Fatal(err)
			}
			cur.Status = v1alpha1.TalosUpgradeStatus{Phase: v1alpha1.TalosUpgradePhaseWaitingForApproval}
			if err := provider.Status().Update(ctx, cur); err != nil {
				t.Fatal(err)
			}
			r := &Reconciler{Client: provider, APIReader: provider, ClientFactory: &fakeTalosCluster{}, NodeMaintenance: tc.enabled}
			if _, err := r.Reconcile(ctx, ctrl.Request{NamespacedName: client.ObjectKeyFromObject(u)}); err != nil {
				t.Fatal(err)
			}
			if err := admin.Get(ctx, client.ObjectKeyFromObject(u), cur); err != nil {
				t.Fatal(err)
			}
			if cur.Status.Phase != tc.phase || (tc.want != "" && cur.Status.Message != tc.want) || len(cur.Finalizers) != 0 {
				t.Errorf("enabled=%v: phase=%s message=%q finalizers=%v", tc.enabled, cur.Status.Phase, cur.Status.Message, cur.Finalizers)
			}
		}
	})
}

// statusRecorder keeps the last status written for each TalosUpgrade, so a
// test can read the terminal status of an object its finalizer removal let go.
type statusRecorder struct {
	client.Client
	mu       sync.Mutex
	statuses map[string]v1alpha1.TalosUpgradeStatus
}

func (s *statusRecorder) Status() client.SubResourceWriter {
	return &recordingStatusWriter{SubResourceWriter: s.Client.Status(), rec: s}
}

func (s *statusRecorder) last(name string) (v1alpha1.TalosUpgradeStatus, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	st, ok := s.statuses[name]
	return st, ok
}

type recordingStatusWriter struct {
	client.SubResourceWriter
	rec *statusRecorder
}

func (w *recordingStatusWriter) Update(ctx context.Context, obj client.Object, opts ...client.SubResourceUpdateOption) error {
	if err := w.SubResourceWriter.Update(ctx, obj, opts...); err != nil {
		return err
	}
	if tu, ok := obj.(*v1alpha1.TalosUpgrade); ok {
		w.rec.mu.Lock()
		defer w.rec.mu.Unlock()
		if w.rec.statuses == nil {
			w.rec.statuses = map[string]v1alpha1.TalosUpgradeStatus{}
		}
		w.rec.statuses[tu.Name] = *tu.Status.DeepCopy()
	}
	return nil
}
