package upgrade

import (
	"context"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	authenticationv1 "k8s.io/api/authentication/v1"
	corev1 "k8s.io/api/core/v1"
	policyv1 "k8s.io/api/policy/v1"
	rbacv1 "k8s.io/api/rbac/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/resource"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/apimachinery/pkg/util/intstr"
	"k8s.io/client-go/dynamic"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/rest"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/envtest"

	"github.com/axolotlcloud/jita/api/v1alpha1"
	"github.com/axolotlcloud/jita/pkg/controller"
	"github.com/axolotlcloud/jita/pkg/provider"
	"github.com/axolotlcloud/jita/pkg/provider/talos"
	"github.com/axolotlcloud/jita/pkg/provider/talos/maintenance"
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

	t.Run("bound node UID check", func(t *testing.T) {
		node := &corev1.Node{ObjectMeta: metav1.ObjectMeta{Name: "cp-1"}}
		if err := c.Create(ctx, node); err != nil {
			t.Fatal(err)
		}
		// The node is matched by UID: a recreated node isn't the bound one.
		st := &v1alpha1.TalosNodeMaintenanceNodeStatus{KubeNodeName: "cp-1", KubeNodeUID: "some-other-uid"}
		if _, err := r.getBoundNode(ctx, st); err == nil || !strings.Contains(err.Error(), "UID") {
			t.Fatalf("getBoundNode: err = %v", err)
		}
		st.KubeNodeUID = node.UID
		if got, err := r.getBoundNode(ctx, st); err != nil || got.UID != node.UID {
			t.Fatalf("getBoundNode matching UID: got=%v err=%v", got, err)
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

		evictPodFn := func(p *corev1.Pod) error {
			uid := p.UID
			return c.SubResource("eviction").Create(ctx, p, &policyv1.Eviction{
				DeleteOptions: &metav1.DeleteOptions{Preconditions: &metav1.Preconditions{UID: &uid}},
			})
		}

		// A UID precondition for a replaced Pod is refused.
		replaced := free.DeepCopy()
		replaced.UID = "not-the-pod"
		if err := evictPodFn(replaced); !apierrors.IsConflict(err) {
			t.Fatalf("evict a replaced Pod: err = %v", err)
		}
		if err := evictPodFn(free); err != nil {
			t.Fatalf("evict: %v", err)
		}
		// The PDB allows no disruption: the API server answers 429.
		if err := evictPodFn(web); !apierrors.IsTooManyRequests(err) {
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
		m := &unstructured.Unstructured{Object: map[string]any{"spec": map[string]any{"vmiName": "devbox"}}}
		m.SetGroupVersionKind(gvkVMIM)
		m.SetNamespace("devbox")
		m.SetGenerateName(nodeDrainMigrationPrefix)
		m.SetLabels(map[string]string{nodeDrainRunLabel: string(u.UID), nodeDrainVMILabel: "devbox"})
		if err := c.Create(ctx, m); err != nil {
			t.Fatal(err)
		}
		if !strings.HasPrefix(m.GetName(), NodeMaintenanceMigrationPrefix) || m.GetUID() == "" {
			t.Fatalf("created %s (%s)", m.GetName(), m.GetUID())
		}
		found, err := r.listRunMigrations(ctx, u)
		if err != nil || len(found) != 1 || found[0].GetUID() != m.GetUID() {
			t.Fatalf("listRunMigrations = %v, %v", found, err)
		}
		// An in-flight migration blocks a new one.
		if err := r.checkVMIMigratable(ctx, &vmis[0], []talos.NamespacedName{{Namespace: "devbox", Name: "devbox"}}); err == nil {
			t.Fatal("a VMI with a migration in flight counts as migratable")
		}
		// Another run's migration isn't adopted.
		if other, err := r.listRunMigrations(ctx, &v1alpha1.TalosUpgrade{ObjectMeta: metav1.ObjectMeta{UID: "uid-other"}}); err != nil || len(other) != 0 {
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
		if err := r.checkMigrationDone(ctx, mig, "cp-1", ""); err == nil || !strings.Contains(err.Error(), "earlier-migration") {
			t.Fatalf("stale migrationState: err = %v", err)
		}
		_ = unstructured.SetNestedMap(cur.Object, map[string]any{"migrationUid": string(m.GetUID()), "completed": true}, "status", "migrationState")
		if err := c.Status().Update(ctx, &cur); err != nil {
			t.Fatal(err)
		}
		if err := r.checkMigrationDone(ctx, mig, "cp-1", ""); err != nil {
			t.Fatalf("checkMigrationDone: %v", err)
		}
	})
}

// TestNodeMaintenanceEndToEndEnvtest runs a complete NodeMaintenance Reboot
// reconciliation against a real envtest API server with the shipped opt-in
// node-maintenance overlay (RBAC + ValidatingAdmissionPolicy) installed.
// Every Kubernetes write (VMIM create, Node cordon, Pod eviction, Node
// uncordon) must succeed solely through the impersonated jita-talos-node-drain
// identity while the provider's own ServiceAccount is RBAC-forbidden from
// making any of those writes directly.
func TestNodeMaintenanceEndToEndEnvtest(t *testing.T) {
	scheme := nodeMaintenanceScheme(t)
	if err := rbacv1.AddToScheme(scheme); err != nil {
		t.Fatal(err)
	}
	env := &envtest.Environment{
		CRDDirectoryPaths: []string{
			filepath.Join(nmDeployRoot, "crd", "bases"),
			filepath.Join("testdata", "kubevirt"),
		},
		ErrorIfCRDPathMissing: true,
	}
	cfg, err := env.Start()
	if err != nil {
		t.Fatalf("start envtest: %v", err)
	}
	t.Cleanup(func() { _ = env.Stop() })
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)

	admin, err := client.New(cfg, client.Options{Scheme: scheme})
	if err != nil {
		t.Fatal(err)
	}
	adminCS := kubernetes.NewForConfigOrDie(cfg)
	adminDyn := dynamic.NewForConfigOrDie(cfg)

	for _, ns := range []string{"jita", "jita-system", "apps", "devbox", "monitoring", "rook-ceph"} {
		if err := admin.Create(ctx, &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: ns}}); err != nil && !apierrors.IsAlreadyExists(err) {
			t.Fatal(err)
		}
	}

	applyYAMLManifests(t, ctx, admin,
		filepath.Join(nmDeployRoot, "rbac", "controller_rbac.yaml"),
		filepath.Join(nmDeployRoot, "providers", "talos", "rbac.yaml"),
		filepath.Join(nmDeployRoot, "providers", "talos", "validatingadmissionpolicy.yaml"),
		filepath.Join(nmDeployRoot, "providers", "talos", "maintenance-check", "rbac.yaml"),
	)
	overlay := renderKustomizeDir(t, filepath.Join(nmDeployRoot, "providers", "talos", "node-maintenance"))
	applyRendered(t, ctx, adminDyn, overlay, func(*unstructured.Unstructured) bool { return true })

	for _, sa := range []struct{ ns, name string }{
		{"jita-system", "jita-talos-provider"},
		{"jita-system", "jita-controller"},
		{"devbox", "devbox"},
	} {
		if err := admin.Create(ctx, &corev1.ServiceAccount{ObjectMeta: metav1.ObjectMeta{Name: sa.name, Namespace: sa.ns}}); err != nil && !apierrors.IsAlreadyExists(err) {
			t.Fatal(err)
		}
	}
	// Namespace-scoped VMIM create permission for the drain identity in devbox.
	if err := admin.Create(ctx, &rbacv1.Role{
		ObjectMeta: metav1.ObjectMeta{Name: "jita-talos-node-drain-migrate", Namespace: "devbox"},
		Rules:      []rbacv1.PolicyRule{{APIGroups: []string{"kubevirt.io"}, Resources: []string{"virtualmachineinstancemigrations"}, Verbs: []string{"create"}}},
	}); err != nil {
		t.Fatal(err)
	}
	if err := admin.Create(ctx, &rbacv1.RoleBinding{
		ObjectMeta: metav1.ObjectMeta{Name: "jita-talos-node-drain-migrate", Namespace: "devbox"},
		RoleRef:    rbacv1.RoleRef{APIGroup: rbacv1.GroupName, Kind: "Role", Name: "jita-talos-node-drain-migrate"},
		Subjects:   []rbacv1.Subject{{Kind: rbacv1.ServiceAccountKind, Name: NodeDrainServiceAccountName, Namespace: NodeDrainServiceAccountNamespace}},
	}); err != nil {
		t.Fatal(err)
	}

	// Nodes cp-1 (target) and cp-2 (hosts provider Pod and receives migrated VMI).
	for _, nd := range []struct{ name, ip string }{{"cp-1", "10.0.0.1"}, {"cp-2", "10.0.0.2"}} {
		n := readyNodeWithIP(nd.name, nd.ip)
		n.Status.NodeInfo.OSImage = "Talos (v1.11.5)"
		status := n.Status
		n.Status = corev1.NodeStatus{}
		if err := admin.Create(ctx, n); err != nil {
			t.Fatal(err)
		}
		n.Status = status
		if err := admin.Status().Update(ctx, n); err != nil {
			t.Fatal(err)
		}
	}

	// Provider Pod on cp-2 with a Pod-bound ServiceAccount token.
	providerPod, err := adminCS.CoreV1().Pods("jita-system").Create(ctx, &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{
			Namespace: "jita-system",
			Name:      "jita-talos-provider-0",
			OwnerReferences: []metav1.OwnerReference{{
				APIVersion: "apps/v1",
				Kind:       "ReplicaSet",
				Name:       "jita-talos-provider",
				UID:        "rs-uid-provider",
				Controller: ptrTo(true),
			}},
		},
		Spec: corev1.PodSpec{
			ServiceAccountName: "jita-talos-provider",
			NodeName:           "cp-2",
			Containers:         []corev1.Container{{Name: "provider", Image: "example.invalid/provider"}},
		},
	}, metav1.CreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	providerPod.Status.Phase = corev1.PodRunning
	if err := admin.Status().Update(ctx, providerPod); err != nil {
		t.Fatal(err)
	}
	exp := int64(3600)
	tr, err := adminCS.CoreV1().ServiceAccounts("jita-system").CreateToken(ctx, "jita-talos-provider", &authenticationv1.TokenRequest{
		Spec: authenticationv1.TokenRequestSpec{
			ExpirationSeconds: &exp,
			BoundObjectRef:    &authenticationv1.BoundObjectReference{APIVersion: "v1", Kind: "Pod", Name: providerPod.Name, UID: providerPod.UID},
		},
	}, metav1.CreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	providerCfg := rest.AnonymousClientConfig(cfg)
	providerCfg.BearerToken = tr.Status.Token
	providerClient, err := client.New(providerCfg, client.Options{Scheme: scheme})
	if err != nil {
		t.Fatal(err)
	}
	providerCS := kubernetes.NewForConfigOrDie(providerCfg)
	providerDyn := dynamic.NewForConfigOrDie(providerCfg)

	// Workload on cp-1: one migratable VMI in devbox and one ReplicaSet Pod in apps.
	vmi := vmiObj("devbox", "devbox", "cp-1", nil)
	vmiStatus := vmi.Object["status"]
	delete(vmi.Object, "status")
	vmi.SetUID("")
	if err := admin.Create(ctx, vmi); err != nil {
		t.Fatal(err)
	}
	vmi.Object["status"] = vmiStatus
	if err := admin.Status().Update(ctx, vmi); err != nil {
		t.Fatal(err)
	}

	pod := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{
			Namespace: "apps",
			Name:      "web-0",
			OwnerReferences: []metav1.OwnerReference{{
				APIVersion: "apps/v1",
				Kind:       "ReplicaSet",
				Name:       "web",
				UID:        "rs-uid-web",
				Controller: ptrTo(true),
			}},
		},
		Spec: corev1.PodSpec{
			NodeName:   "cp-1",
			Containers: []corev1.Container{{Name: "c", Image: "busybox"}},
		},
	}
	if err := admin.Create(ctx, pod); err != nil {
		t.Fatal(err)
	}
	pod.Status.Phase = corev1.PodRunning
	pod.Status.Conditions = []corev1.PodCondition{{Type: corev1.PodReady, Status: corev1.ConditionTrue}}
	if err := admin.Status().Update(ctx, pod); err != nil {
		t.Fatal(err)
	}

	// Prove the provider's own ServiceAccount cannot write directly to Nodes,
	// Pod evictions, or VMIMs — only through the impersonated drain identity.
	if _, err := providerCS.CoreV1().Nodes().Patch(ctx, "cp-1", types.JSONPatchType,
		jsonPatch(`{"op":"add","path":"/spec/unschedulable","value":true}`), metav1.PatchOptions{}); !isRBACForbidden(err) {
		t.Fatalf("provider direct Node patch = %v, want RBAC Forbidden", err)
	}
	if err := providerCS.PolicyV1().Evictions("apps").Evict(ctx, &policyv1.Eviction{
		ObjectMeta:    metav1.ObjectMeta{Name: pod.Name, Namespace: pod.Namespace},
		DeleteOptions: &metav1.DeleteOptions{Preconditions: &metav1.Preconditions{UID: &pod.UID}},
	}); !isRBACForbidden(err) {
		t.Fatalf("provider direct Pod eviction = %v, want RBAC Forbidden", err)
	}
	if _, err := providerDyn.Resource(vmimGVR).Namespace("devbox").Create(ctx, &unstructured.Unstructured{
		Object: map[string]any{
			"apiVersion": "kubevirt.io/v1",
			"kind":       "VirtualMachineInstanceMigration",
			"metadata":   map[string]any{"generateName": nodeDrainMigrationPrefix, "namespace": "devbox"},
			"spec":       map[string]any{"vmiName": "devbox"},
		},
	}, metav1.CreateOptions{}); !isRBACForbidden(err) {
		t.Fatalf("provider direct VMIM create = %v, want RBAC Forbidden", err)
	}

	// Create TalosUpgrade as the devbox requester and wire a live GrantVerifier.
	now := time.Now().UTC().Truncate(time.Second)
	expires := now.Add(45 * time.Minute)
	grant := v1alpha1.CatalogGrant{
		Name:            "talos-node-maintenance",
		Provider:        talos.ProviderName,
		Target:          v1alpha1.TargetRequired,
		DefaultDuration: metav1.Duration{Duration: 90 * time.Minute},
		MaxDuration:     metav1.Duration{Duration: 2 * time.Hour},
		Config:          makeRawJSON(t, nmRunGrantCfg()),
	}
	parsed, err := talos.ParseConfig(grant)
	if err != nil {
		t.Fatal(err)
	}
	devboxSA, err := adminCS.CoreV1().ServiceAccounts("devbox").Get(ctx, "devbox", metav1.GetOptions{})
	if err != nil {
		t.Fatal(err)
	}
	tu := nodeMaintenanceTU("nm-e2e")
	tu.UID = ""
	tu.Spec.Requester = v1alpha1.ServiceAccountReference{Namespace: "devbox", Name: "devbox"}
	tu.Spec.RequesterUID = string(devboxSA.UID)
	requesterClient := clientAs(t, cfg, scheme, "system:serviceaccount:devbox:devbox", tu.Spec.RequesterUID, "system:masters")
	if err := requesterClient.Create(ctx, tu); err != nil {
		t.Fatalf("create TalosUpgrade as requester: %v", err)
	}
	plan, err := talos.ComputeUpgradePlan(tu, parsed)
	if err != nil {
		t.Fatal(err)
	}
	tu.Status = v1alpha1.TalosUpgradeStatus{
		Phase:                 v1alpha1.TalosUpgradePhaseWaitingForApproval,
		AccessRequestName:     "req-e2e",
		AccessRequestUID:      "req-e2e-uid",
		ApprovedPlanDigest:    plan.Digest,
		ApprovedEndpoints:     plan.Endpoints,
		ApprovedEtcdEndpoints: plan.EtcdEndpoints,
	}
	if err := providerClient.Status().Update(ctx, tu); err != nil {
		t.Fatalf("seed WaitingForApproval status: %v", err)
	}
	verifier := stubLiveGrantVerifier{fn: func(context.Context, client.ObjectKey, types.UID, provider.Provider) (controller.LiveGrantVerification, error) {
		return controller.LiveGrantVerification{
			Request: &v1alpha1.AccessRequest{
				ObjectMeta: metav1.ObjectMeta{Name: "req-e2e", Namespace: "jita", UID: "req-e2e-uid"},
				Spec: v1alpha1.AccessRequestSpec{
					Grant:        grant.Name,
					Target:       talos.FormatControllerTarget(tu.Name, tu.UID),
					Requester:    tu.Spec.Requester,
					RequesterUID: tu.Spec.RequesterUID,
				},
				Status: v1alpha1.AccessRequestStatus{
					Phase:     v1alpha1.PhaseGranted,
					Provider:  talos.ProviderName,
					GrantRef:  talos.ControllerGrantRef(tu.Namespace, tu.Name, tu.UID),
					ExpiresAt: &metav1.Time{Time: expires},
					Approvals: []v1alpha1.Approval{{PlanDigest: plan.Digest}},
				},
			},
			Grant: grant,
		}, nil
	}}

	// Fake Talos cluster for cp-1 and cp-2.
	cluster := &fakeTalosCluster{
		versions: map[string]string{
			"10.0.0.1:50000": "v1.11.5",
			"10.0.0.2:50000": "v1.11.5",
		},
		bootIDs: map[string]string{
			"10.0.0.1:50000": "boot-1-cp1",
			"10.0.0.2:50000": "boot-1-cp2",
		},
		etcdHealth: EtcdHealth{Members: 1, HealthyMembers: 1},
	}
	rec := &Reconciler{
		Client:                providerClient,
		APIReader:             providerClient,
		KubeConfig:            providerCfg,
		UpgradeNamespace:      "jita",
		GrantVerifier:         verifier,
		ValidationWaitTimeout: 50 * time.Millisecond,
		NodeMaintenance:       true,
		ProviderPod:           &maintenance.PodIdentity{Namespace: providerPod.Namespace, Name: providerPod.Name, UID: string(providerPod.UID)},
		ClientFactory:         cluster,
		PollInterval:          10 * time.Millisecond,
		NodeWaitTimeout:       5 * time.Second,
		predicateHook: func(_ context.Context, _ *v1alpha1.TalosUpgrade, name v1alpha1.TalosMaintenancePredicateName) (*v1alpha1.TalosMaintenancePredicate, error) {
			return &v1alpha1.TalosMaintenancePredicate{
				Name:   name,
				Passed: true,
				Gates:  []v1alpha1.TalosMaintenanceGate{{Name: "nodes", Blocking: true, Result: v1alpha1.TalosGatePass}},
			}, nil
		},
	}

	gvkVMIMList := gvkVMIM.GroupVersion().WithKind("VirtualMachineInstanceMigrationList")

	// Simulate KubeVirt completing the run's VMIM and kubelet removing the
	// evicted Pod once the impersonated drain identity writes them.
	simDone := make(chan struct{})
	var sawCordoned bool
	go func() {
		defer close(simDone)
		ticker := time.NewTicker(20 * time.Millisecond)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				var n corev1.Node
				if err := admin.Get(ctx, client.ObjectKey{Name: "cp-1"}, &n); err == nil &&
					n.Spec.Unschedulable && n.Annotations[v1alpha1.TalosMaintenanceCordonAnnotation] == string(tu.UID) {
					sawCordoned = true
				}
				var migList unstructured.UnstructuredList
				migList.SetGroupVersionKind(gvkVMIMList)
				if err := admin.List(ctx, &migList, client.InNamespace("devbox"), client.MatchingLabels{nodeDrainRunLabel: string(tu.UID)}); err == nil {
					for i := range migList.Items {
						m := &migList.Items[i]
						phase, _, _ := unstructured.NestedString(m.Object, "status", "phase")
						if phase != "Succeeded" {
							_ = unstructured.SetNestedField(m.Object, "Succeeded", "status", "phase")
							_ = admin.Status().Update(ctx, m)
							var cur unstructured.Unstructured
							cur.SetGroupVersionKind(gvkVMI)
							if err := admin.Get(ctx, client.ObjectKey{Namespace: "devbox", Name: "devbox"}, &cur); err == nil {
								cur.SetLabels(map[string]string{"kubevirt.io/nodeName": "cp-2"})
								_ = admin.Update(ctx, &cur)
								_ = unstructured.SetNestedField(cur.Object, "cp-2", "status", "nodeName")
								_ = unstructured.SetNestedMap(cur.Object, map[string]any{"migrationUid": string(m.GetUID()), "completed": true}, "status", "migrationState")
								_ = admin.Status().Update(ctx, &cur)
							}
						}
					}
				}
				var p corev1.Pod
				if err := admin.Get(ctx, client.ObjectKey{Namespace: "apps", Name: "web-0"}, &p); err == nil && p.DeletionTimestamp != nil {
					grace := int64(0)
					_ = adminCS.CoreV1().Pods("apps").Delete(ctx, "web-0", metav1.DeleteOptions{GracePeriodSeconds: &grace})
				}
			}
		}
	}()

	if _, err := rec.Reconcile(ctx, ctrl.Request{NamespacedName: client.ObjectKeyFromObject(tu)}); err != nil {
		t.Fatalf("Reconcile: %v", err)
	}
	cancel()
	<-simDone

	var final v1alpha1.TalosUpgrade
	if err := admin.Get(context.Background(), client.ObjectKeyFromObject(tu), &final); err != nil {
		t.Fatal(err)
	}
	if final.Status.Phase != v1alpha1.TalosUpgradePhaseSucceeded {
		t.Fatalf("phase=%s step=%s message=%q", final.Status.Phase, nmStep(&final), final.Status.Message)
	}
	if !sawCordoned {
		t.Fatal("cp-1 was never observed cordoned with the run's annotation")
	}
	var finalNode corev1.Node
	if err := admin.Get(context.Background(), client.ObjectKey{Name: "cp-1"}, &finalNode); err != nil {
		t.Fatal(err)
	}
	if finalNode.Spec.Unschedulable || finalNode.Annotations[v1alpha1.TalosMaintenanceCordonAnnotation] != "" {
		t.Fatalf("cp-1 not cleanly uncordoned: unschedulable=%v annotations=%v", finalNode.Spec.Unschedulable, finalNode.Annotations)
	}
	if err := admin.Get(context.Background(), client.ObjectKey{Namespace: "apps", Name: "web-0"}, &corev1.Pod{}); !apierrors.IsNotFound(err) {
		t.Fatalf("apps/web-0 still present after drain: err=%v", err)
	}
	var migList unstructured.UnstructuredList
	migList.SetGroupVersionKind(gvkVMIMList)
	if err := admin.List(context.Background(), &migList, client.InNamespace("devbox"), client.MatchingLabels{
		nodeDrainRunLabel: string(tu.UID),
		nodeDrainVMILabel: "devbox",
	}); err != nil || len(migList.Items) != 1 {
		t.Fatalf("expected 1 run-owned VMIM with both VAP labels, got %d (err=%v)", len(migList.Items), err)
	}
}
