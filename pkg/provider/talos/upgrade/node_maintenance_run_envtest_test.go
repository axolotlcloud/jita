package upgrade

import (
	"context"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	corev1 "k8s.io/api/core/v1"
	policyv1 "k8s.io/api/policy/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/resource"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/util/intstr"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/envtest"

	"github.com/axolotlcloud/jita/api/v1alpha1"
	"github.com/axolotlcloud/jita/pkg/provider/talos"
)

// TestNodeMaintenanceKubeEnvtest checks the run's Kubernetes requests
// against a real API server: the cordon and uncordon JSON patches and their
// preconditions, UID-preconditioned evictions under a PodDisruptionBudget,
// the drain plan's Pod and PersistentVolume reads, and migration creation.
func TestNodeMaintenanceKubeEnvtest(t *testing.T) {
	ctx := context.Background()
	scheme := runtime.NewScheme()
	for _, add := range []func(*runtime.Scheme) error{corev1.AddToScheme, policyv1.AddToScheme, v1alpha1.AddToScheme} {
		if err := add(scheme); err != nil {
			t.Fatal(err)
		}
	}
	env := &envtest.Environment{
		CRDDirectoryPaths:     []string{filepath.Join(nmDeployRoot, "crd", "bases"), filepath.Join("testdata", "kubevirt")},
		ErrorIfCRDPathMissing: true,
	}
	cfg, err := env.Start()
	if err != nil {
		t.Fatalf("start envtest: %v", err)
	}
	t.Cleanup(func() { _ = env.Stop() })
	c, err := client.New(cfg, client.Options{Scheme: scheme})
	if err != nil {
		t.Fatal(err)
	}
	for _, ns := range []string{"apps", "devbox"} {
		if err := c.Create(ctx, &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: ns}}); err != nil {
			t.Fatal(err)
		}
	}
	r := &Reconciler{Client: c, APIReader: c}
	const marker = "uid-run"

	t.Run("cordon and uncordon", func(t *testing.T) {
		node := &corev1.Node{ObjectMeta: metav1.ObjectMeta{Name: "cp-1"}}
		if err := c.Create(ctx, node); err != nil {
			t.Fatal(err)
		}
		get := func() *corev1.Node {
			var n corev1.Node
			if err := c.Get(ctx, client.ObjectKey{Name: "cp-1"}, &n); err != nil {
				t.Fatal(err)
			}
			return &n
		}
		patchNode := func(p client.Patch) error {
			return c.Patch(ctx, &corev1.Node{ObjectMeta: metav1.ObjectMeta{Name: "cp-1"}}, p)
		}

		// A cordon built from a stale read loses to a concurrent change.
		stale := get()
		touched := stale.DeepCopy()
		touched.Labels = map[string]string{"touched": "yes"}
		if err := c.Update(ctx, touched); err != nil {
			t.Fatal(err)
		}
		p, err := cordonPatch(stale, marker)
		if err != nil {
			t.Fatal(err)
		}
		if err := patchNode(p); err == nil || !isPatchPreconditionFailure(err) {
			t.Fatalf("stale cordon: err = %v", err)
		}
		if n := get(); n.Spec.Unschedulable || len(n.Annotations) != 0 {
			t.Fatalf("stale cordon changed the node: %+v", n)
		}

		// A fresh one applies the cordon and the marker together.
		p, err = cordonPatch(get(), marker)
		if err != nil {
			t.Fatal(err)
		}
		if err := patchNode(p); err != nil {
			t.Fatal(err)
		}
		cordoned := get()
		if !cordoned.Spec.Unschedulable || cordoned.Annotations[v1alpha1.TalosMaintenanceCordonAnnotation] != marker {
			t.Fatalf("cordon: %+v", cordoned)
		}

		// An uncordon needs this run's marker.
		p, err = uncordonPatch(cordoned, "uid-other")
		if err != nil {
			t.Fatal(err)
		}
		if err := patchNode(p); err == nil || !isPatchPreconditionFailure(err) {
			t.Fatalf("uncordon with a foreign marker: err = %v", err)
		}
		p, err = uncordonPatch(cordoned, marker)
		if err != nil {
			t.Fatal(err)
		}
		if err := patchNode(p); err != nil {
			t.Fatal(err)
		}
		if n := get(); n.Spec.Unschedulable || n.Annotations[v1alpha1.TalosMaintenanceCordonAnnotation] != "" || n.Labels["touched"] != "yes" {
			t.Fatalf("uncordon: %+v", n)
		}

		// The node is matched by UID: a recreated node isn't the bound one.
		st := &v1alpha1.TalosNodeMaintenanceNodeStatus{KubeNodeName: "cp-1", KubeNodeUID: "some-other-uid"}
		if _, err := r.getBoundNode(ctx, st); err == nil || !strings.Contains(err.Error(), "UID") {
			t.Fatalf("getBoundNode: err = %v", err)
		}
	})

	t.Run("drain plan and evictions", func(t *testing.T) {
		mk := func(name string, kind string, mutate func(*corev1.Pod)) *corev1.Pod {
			p := &corev1.Pod{
				ObjectMeta: metav1.ObjectMeta{Namespace: "apps", Name: name, Labels: map[string]string{"app": name}},
				Spec:       corev1.PodSpec{NodeName: "cp-1", Containers: []corev1.Container{{Name: "c", Image: "busybox"}}},
			}
			if kind != "" {
				p.OwnerReferences = []metav1.OwnerReference{{APIVersion: "apps/v1", Kind: kind, Name: name, UID: "owner-uid-" + "x", Controller: ptrTo(true)}}
			}
			if mutate != nil {
				mutate(p)
			}
			if err := c.Create(ctx, p); err != nil {
				t.Fatal(err)
			}
			// A Pending Pod may be evicted past its PDB; a Running one may not.
			p.Status.Phase = corev1.PodRunning
			p.Status.Conditions = []corev1.PodCondition{{Type: corev1.PodReady, Status: corev1.ConditionTrue}}
			if err := c.Status().Update(ctx, p); err != nil {
				t.Fatal(err)
			}
			return p
		}
		web := mk("web-0", "ReplicaSet", nil)
		free := mk("free-0", "ReplicaSet", nil)
		mk("cilium-x", "DaemonSet", nil)
		other := mk("elsewhere", "ReplicaSet", func(p *corev1.Pod) { p.Spec.NodeName = "cp-2" })
		_ = other
		local := &corev1.PersistentVolume{
			ObjectMeta: metav1.ObjectMeta{Name: "pv-local"},
			Spec: corev1.PersistentVolumeSpec{
				Capacity:               corev1.ResourceList{corev1.ResourceStorage: resource.MustParse("1Gi")},
				AccessModes:            []corev1.PersistentVolumeAccessMode{corev1.ReadWriteOnce},
				PersistentVolumeSource: corev1.PersistentVolumeSource{Local: &corev1.LocalVolumeSource{Path: "/var/mnt"}},
				NodeAffinity: &corev1.VolumeNodeAffinity{Required: &corev1.NodeSelector{NodeSelectorTerms: []corev1.NodeSelectorTerm{{
					MatchExpressions: []corev1.NodeSelectorRequirement{{Key: "kubernetes.io/hostname", Operator: corev1.NodeSelectorOpIn, Values: []string{"cp-1"}}},
				}}}},
			},
		}
		if err := c.Create(ctx, local); err != nil {
			t.Fatal(err)
		}
		pvc := &corev1.PersistentVolumeClaim{
			ObjectMeta: metav1.ObjectMeta{Namespace: "apps", Name: "data"},
			Spec: corev1.PersistentVolumeClaimSpec{
				AccessModes: []corev1.PersistentVolumeAccessMode{corev1.ReadWriteOnce},
				VolumeName:  "pv-local",
				Resources:   corev1.VolumeResourceRequirements{Requests: corev1.ResourceList{corev1.ResourceStorage: resource.MustParse("1Gi")}},
			},
		}
		if err := c.Create(ctx, pvc); err != nil {
			t.Fatal(err)
		}
		mk("db-0", "StatefulSet", func(p *corev1.Pod) {
			p.Spec.Volumes = []corev1.Volume{{Name: "data", VolumeSource: corev1.VolumeSource{PersistentVolumeClaim: &corev1.PersistentVolumeClaimVolumeSource{ClaimName: "data"}}}}
		})
		zero := intstr.FromInt32(0)
		pdb := &policyv1.PodDisruptionBudget{
			ObjectMeta: metav1.ObjectMeta{Namespace: "apps", Name: "web"},
			Spec:       policyv1.PodDisruptionBudgetSpec{MaxUnavailable: &zero, Selector: &metav1.LabelSelector{MatchLabels: map[string]string{"app": "web-0"}}},
		}
		if err := c.Create(ctx, pdb); err != nil {
			t.Fatal(err)
		}
		// envtest runs no disruption controller; record what it would.
		pdb.Status = policyv1.PodDisruptionBudgetStatus{
			ObservedGeneration: pdb.Generation, DisruptionsAllowed: 0,
			CurrentHealthy: 1, DesiredHealthy: 1, ExpectedPods: 1,
		}
		if err := c.Status().Update(ctx, pdb); err != nil {
			t.Fatal(err)
		}

		plan, err := r.planDrain(ctx, "cp-1")
		if err != nil {
			t.Fatal(err)
		}
		var evict []string
		for _, p := range plan.evict {
			evict = append(evict, p.Name)
		}
		if !slices.Equal(evict, []string{"free-0", "web-0"}) || len(plan.refused) != 1 || !strings.Contains(plan.refused[0], "apps/db-0 uses local PersistentVolume pv-local") {
			t.Fatalf("plan: evict=%v refused=%v", evict, plan.refused)
		}

		// A UID precondition for a replaced Pod is refused.
		replaced := free.DeepCopy()
		replaced.UID = "not-the-pod"
		if err := evictPod(ctx, c, replaced); !apierrors.IsConflict(err) {
			t.Fatalf("evict a replaced Pod: err = %v", err)
		}
		if err := evictPod(ctx, c, free); err != nil {
			t.Fatalf("evict: %v", err)
		}
		// The PDB allows no disruption: the API server answers 429.
		if err := evictPod(ctx, c, web); !apierrors.IsTooManyRequests(err) {
			t.Fatalf("evict behind a PDB: err = %v", err)
		}
		// With no kubelet, the evicted Pod stays terminating; the plan waits
		// for it without evicting again.
		plan, err = r.planDrain(ctx, "cp-1")
		if err != nil {
			t.Fatal(err)
		}
		if len(plan.terminating) != 1 || plan.terminating[0].Name != "free-0" {
			t.Fatalf("terminating = %v", plan.terminating)
		}
		for _, p := range plan.evict {
			if p.Name == "free-0" {
				t.Fatal("the terminating Pod is evicted again")
			}
		}
	})

	t.Run("migrations", func(t *testing.T) {
		u := &v1alpha1.TalosUpgrade{ObjectMeta: metav1.ObjectMeta{Namespace: "jita", Name: "run", UID: "uid-run"}}
		vmi := vmiObj("devbox", "devbox", "cp-1", nil)
		status := vmi.Object["status"]
		delete(vmi.Object, "status")
		vmi.SetUID("")
		if err := c.Create(ctx, vmi); err != nil {
			t.Fatal(err)
		}
		vmi.Object["status"] = status
		if err := c.Status().Update(ctx, vmi); err != nil {
			t.Fatal(err)
		}
		vmis, err := r.vmisOnNode(ctx, "cp-1")
		if err != nil || len(vmis) != 1 {
			t.Fatalf("vmisOnNode = %d, %v", len(vmis), err)
		}
		if err := r.checkVMIMigratable(ctx, &vmis[0], []talos.NamespacedName{{Namespace: "devbox", Name: "devbox"}}); err != nil {
			t.Fatalf("checkVMIMigratable: %v", err)
		}
		m := newMigration(u, "devbox", "devbox")
		if err := c.Create(ctx, m); err != nil {
			t.Fatal(err)
		}
		if !strings.HasPrefix(m.GetName(), NodeMaintenanceMigrationPrefix) || m.GetUID() == "" {
			t.Fatalf("created %s (%s)", m.GetName(), m.GetUID())
		}
		found, err := r.findRunMigration(ctx, u, "devbox", "devbox")
		if err != nil || found == nil || found.GetUID() != m.GetUID() {
			t.Fatalf("findRunMigration = %v, %v", found, err)
		}
		// An in-flight migration blocks a new one.
		if err := r.checkVMIMigratable(ctx, &vmis[0], []talos.NamespacedName{{Namespace: "devbox", Name: "devbox"}}); err == nil {
			t.Fatal("a VMI with a migration in flight counts as migratable")
		}
		// Another run's migration isn't adopted.
		if other, err := r.findRunMigration(ctx, &v1alpha1.TalosUpgrade{ObjectMeta: metav1.ObjectMeta{UID: "uid-other"}}, "devbox", "devbox"); err != nil || other != nil {
			t.Fatalf("other run adopted %v, %v", other, err)
		}

		// Done needs this migration's own migrationState.
		mig := &v1alpha1.TalosNodeMaintenanceMigration{Namespace: "devbox", Name: m.GetName(), VMIName: "devbox", UID: m.GetUID()}
		_ = unstructured.SetNestedField(m.Object, "Succeeded", "status", "phase")
		if err := c.Status().Update(ctx, m); err != nil {
			t.Fatal(err)
		}
		var cur unstructured.Unstructured
		cur.SetGroupVersionKind(gvkVMI)
		if err := c.Get(ctx, client.ObjectKey{Namespace: "devbox", Name: "devbox"}, &cur); err != nil {
			t.Fatal(err)
		}
		_ = unstructured.SetNestedField(cur.Object, "cp-2", "status", "nodeName")
		cur.SetLabels(map[string]string{"kubevirt.io/nodeName": "cp-2"})
		if err := c.Update(ctx, &cur); err != nil {
			t.Fatal(err)
		}
		_ = unstructured.SetNestedField(cur.Object, "cp-2", "status", "nodeName")
		if err := c.Status().Update(ctx, &cur); err != nil {
			t.Fatal(err)
		}
		if err := r.checkMigrationDone(ctx, mig, "cp-1"); err == nil || !strings.Contains(err.Error(), "earlier-migration") {
			t.Fatalf("stale migrationState: err = %v", err)
		}
		_ = unstructured.SetNestedMap(cur.Object, map[string]any{"migrationUid": string(m.GetUID()), "completed": true}, "status", "migrationState")
		if err := c.Status().Update(ctx, &cur); err != nil {
			t.Fatal(err)
		}
		if err := r.checkMigrationDone(ctx, mig, "cp-1"); err != nil {
			t.Fatalf("checkMigrationDone: %v", err)
		}
	})
}
