package upgrade

import (
	"context"
	"path/filepath"
	"strings"
	"testing"
	"time"

	admissionv1 "k8s.io/api/admissionregistration/v1"
	corev1 "k8s.io/api/core/v1"
	rbacv1 "k8s.io/api/rbac/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/controller/controllerutil"
	"sigs.k8s.io/controller-runtime/pkg/envtest"

	"github.com/axolotlcloud/jita/api/v1alpha1"
)

func startCRDEnv(t *testing.T, scheme *runtime.Scheme, crdPaths ...string) (client.Client, *envtest.Environment) {
	t.Helper()
	env := &envtest.Environment{CRDDirectoryPaths: crdPaths, ErrorIfCRDPathMissing: true}
	cfg, err := env.Start()
	if err != nil {
		t.Fatalf("start envtest: %v", err)
	}
	t.Cleanup(func() { _ = env.Stop() })
	c, err := client.New(cfg, client.Options{Scheme: scheme})
	if err != nil {
		t.Fatal(err)
	}
	return c, env
}

// TestMaintenanceOperationsAreRejectedByTheReleasedSchema is the old-schema
// direction of version skew on a real API server: the released CRD rejects
// both maintenance operations, so neither can be stored where an older
// executor could read it as a Reboot or a dispatch-fence ClearFence.
func TestMaintenanceOperationsAreRejectedByTheReleasedSchema(t *testing.T) {
	scheme := runtime.NewScheme()
	for _, add := range []func(*runtime.Scheme) error{corev1.AddToScheme, v1alpha1.AddToScheme} {
		if err := add(scheme); err != nil {
			t.Fatal(err)
		}
	}
	admin, _ := startCRDEnv(t, scheme, filepath.Join("testdata", "talosupgrades-v0.4.1.yaml"))
	ctx := context.Background()
	if err := admin.Create(ctx, &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "jita"}}); err != nil {
		t.Fatal(err)
	}
	for _, spec := range []map[string]any{
		{"operation": "NodeMaintenance", "nodes": []any{"w1"}, "nodeMaintenance": map[string]any{"procedure": "node-maintenance-rehearsal/v1"}},
		{"operation": "ClearMaintenanceLease", "clearMaintenanceLease": map[string]any{"targetUpgrade": "held", "leaseUID": "lease", "epoch": int64(1)}},
	} {
		spec["requester"] = map[string]any{"namespace": "agents", "name": "upgrader"}
		spec["requesterUID"] = "req-uid"
		u := &unstructured.Unstructured{Object: map[string]any{
			"apiVersion": "jita.axolotl.cloud/v1alpha1", "kind": "TalosUpgrade",
			"metadata": map[string]any{"generateName": "skew-", "namespace": "jita"},
			"spec":     spec,
		}}
		err := admin.Create(ctx, u)
		if err == nil || !strings.Contains(err.Error(), "spec.operation") {
			t.Errorf("released schema accepted operation %v: %v", spec["operation"], err)
		}
	}
}

// TestMaintenanceJournalAdmissionEnvtest is the old-executor direction: the
// shipped Talos admission policy refuses a status write that drops or
// replaces an open run's journal (what a controller predating node
// maintenance sends, because its typed status has no such field) and the
// removal of the maintenance finalizer before the run completes.
func TestMaintenanceJournalAdmissionEnvtest(t *testing.T) {
	scheme := runtime.NewScheme()
	for _, add := range []func(*runtime.Scheme) error{corev1.AddToScheme, rbacv1.AddToScheme, admissionv1.AddToScheme, v1alpha1.AddToScheme} {
		if err := add(scheme); err != nil {
			t.Fatal(err)
		}
	}
	deployRoot := filepath.Join("..", "..", "..", "..", "deploy")
	admin, env := startCRDEnv(t, scheme, filepath.Join(deployRoot, "crd", "bases"))
	ctx := context.Background()
	for _, ns := range []string{"jita", "jita-system", "agents"} {
		if err := admin.Create(ctx, &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: ns}}); err != nil {
			t.Fatal(err)
		}
	}
	applyYAMLManifests(t, ctx, admin,
		filepath.Join(deployRoot, "providers", "talos", "validatingadmissionpolicy.yaml"),
		filepath.Join(deployRoot, "providers", "talos", "rbac.yaml"),
	)
	for _, obj := range []client.Object{
		&rbacv1.Role{
			ObjectMeta: metav1.ObjectMeta{Name: "skew-requester", Namespace: "jita"},
			Rules: []rbacv1.PolicyRule{{
				APIGroups: []string{v1alpha1.GroupVersion.Group}, Resources: []string{"talosupgrades"},
				Verbs: []string{"create", "get", "update", "patch"},
			}},
		},
		&rbacv1.RoleBinding{
			ObjectMeta: metav1.ObjectMeta{Name: "skew-requester", Namespace: "jita"},
			RoleRef:    rbacv1.RoleRef{APIGroup: rbacv1.GroupName, Kind: "Role", Name: "skew-requester"},
			Subjects:   []rbacv1.Subject{{Kind: rbacv1.ServiceAccountKind, Name: "upgrader", Namespace: "agents"}},
		},
	} {
		if err := admin.Create(ctx, obj); err != nil {
			t.Fatal(err)
		}
	}
	requester := clientAs(t, env.Config, scheme, "system:serviceaccount:agents:upgrader", "req-uid", "system:serviceaccounts")
	provider := clientAs(t, env.Config, scheme, "system:serviceaccount:jita-system:jita-talos-provider", "provider-uid", "system:serviceaccounts")

	u := &v1alpha1.TalosUpgrade{
		ObjectMeta: metav1.ObjectMeta{Name: "held", Namespace: "jita"},
		Spec: v1alpha1.TalosUpgradeSpec{
			Requester:       v1alpha1.ServiceAccountReference{Namespace: "agents", Name: "upgrader"},
			RequesterUID:    "req-uid",
			Operation:       v1alpha1.TalosOperationNodeMaintenance,
			Nodes:           []string{"w1"},
			NodeMaintenance: &v1alpha1.TalosNodeMaintenanceSpec{Procedure: v1alpha1.TalosMaintenanceRehearsalV1},
		},
	}
	// The policy binding takes a moment to start enforcing.
	deadline := time.Now().Add(30 * time.Second)
	for {
		probe := u.DeepCopy()
		probe.Name = "probe"
		probe.Spec.RequesterUID = "forged"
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
	if err := requester.Create(ctx, u); err != nil {
		t.Fatal(err)
	}

	// The provider adds the maintenance finalizer and journals an open run.
	base := u.DeepCopy()
	controllerutil.AddFinalizer(u, MaintenanceFinalizer)
	if err := provider.Patch(ctx, u, client.MergeFrom(base)); err != nil {
		t.Fatalf("provider adds the maintenance finalizer: %v", err)
	}
	now := metav1.NewTime(time.Now().Truncate(time.Second))
	u.Status.Phase = v1alpha1.TalosUpgradePhaseFailed
	u.Status.NodeMaintenance = &v1alpha1.TalosNodeMaintenanceStatus{
		Plan: &v1alpha1.TalosMaintenancePlan{
			Procedure: v1alpha1.TalosMaintenanceRehearsalV1, KubeNodeName: "w1", BootID: "boot-1",
			Steps: []string{"cordon"}, Allowlist: []v1alpha1.TalosMaintenanceAction{v1alpha1.TalosMaintenanceCordon},
			Checkpoints: []v1alpha1.TalosMaintenanceCheckpoint{}, ConflictingGrants: []string{"pod-evict"},
			GatheredAt: now, ValidUntil: now,
		},
		Run: &v1alpha1.TalosMaintenanceRun{
			State: v1alpha1.TalosMaintenanceHeldUnknown, Step: "drain", Epoch: 4, Incarnation: "inc-1", ClaimedAt: &now, NextSeq: 1,
			Lease: v1alpha1.TalosMaintenanceLeaseRef{Namespace: "jita-system", Name: "jita-talos-maintenance", UID: "lease"},
			Dirty: []string{"HeldUnknown: test"},
		},
	}
	if err := provider.Status().Update(ctx, u); err != nil {
		t.Fatalf("provider journals a run: %v", err)
	}

	denied := func(what string, err error, want string) {
		t.Helper()
		if err == nil || !strings.Contains(err.Error(), "ValidatingAdmissionPolicy 'jita-talosupgrade'") || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: err = %v, want a jita-talosupgrade denial containing %q", what, err, want)
		}
	}

	// A legacy controller's typed status write has no nodeMaintenance field.
	legacy := &unstructured.Unstructured{}
	legacy.SetGroupVersionKind(v1alpha1.GroupVersion.WithKind("TalosUpgrade"))
	if err := admin.Get(ctx, client.ObjectKeyFromObject(u), legacy); err != nil {
		t.Fatal(err)
	}
	unstructured.RemoveNestedField(legacy.Object, "status", "nodeMaintenance")
	_ = unstructured.SetNestedField(legacy.Object, "unsupported operation", "status", "message")
	denied("legacy status write", provider.Status().Update(ctx, legacy), "journal")

	for name, mutate := range map[string]func(*v1alpha1.TalosUpgrade){
		"drop run":          func(c *v1alpha1.TalosUpgrade) { c.Status.NodeMaintenance.Run = nil },
		"replace epoch":     func(c *v1alpha1.TalosUpgrade) { c.Status.NodeMaintenance.Run.Epoch = 5 },
		"replace lease":     func(c *v1alpha1.TalosUpgrade) { c.Status.NodeMaintenance.Run.Lease.UID = "other" },
		"drop plan":         func(c *v1alpha1.TalosUpgrade) { c.Status.NodeMaintenance.Plan = nil },
		"shrink dirty list": func(c *v1alpha1.TalosUpgrade) { c.Status.NodeMaintenance.Run.Dirty = nil },
	} {
		var cur v1alpha1.TalosUpgrade
		if err := admin.Get(ctx, client.ObjectKeyFromObject(u), &cur); err != nil {
			t.Fatal(err)
		}
		mutate(&cur)
		denied(name, provider.Status().Update(ctx, &cur), "journal")
	}

	var cur v1alpha1.TalosUpgrade
	if err := admin.Get(ctx, client.ObjectKeyFromObject(u), &cur); err != nil {
		t.Fatal(err)
	}
	base = cur.DeepCopy()
	controllerutil.RemoveFinalizer(&cur, MaintenanceFinalizer)
	denied("provider removes the finalizer of an open run", provider.Patch(ctx, &cur, client.MergeFrom(base)), "maintenance finalizer stays")
	denied("requester removes the maintenance finalizer", requester.Patch(ctx, &cur, client.MergeFrom(base)), "maintenance finalizer")

	// Completing the run in the same journal lets the provider remove it.
	if err := admin.Get(ctx, client.ObjectKeyFromObject(u), &cur); err != nil {
		t.Fatal(err)
	}
	cur.Status.NodeMaintenance.Run.LeaseReleasedAt = &now
	cur.Status.NodeMaintenance.Run.CompletedAt = &now
	if err := provider.Status().Update(ctx, &cur); err != nil {
		t.Fatalf("complete the run: %v", err)
	}
	base = cur.DeepCopy()
	controllerutil.RemoveFinalizer(&cur, MaintenanceFinalizer)
	if err := provider.Patch(ctx, &cur, client.MergeFrom(base)); err != nil {
		t.Fatalf("remove the finalizer of a completed run: %v", err)
	}
}
