package controller

import (
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	admissionv1 "k8s.io/api/admissionregistration/v1"
	corev1 "k8s.io/api/core/v1"
	rbacv1 "k8s.io/api/rbac/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	yamlutil "k8s.io/apimachinery/pkg/util/yaml"
	"k8s.io/client-go/rest"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/envtest"
	metricsserver "sigs.k8s.io/controller-runtime/pkg/metrics/server"

	"github.com/axolotlcloud/jita/api/v1alpha1"
	"github.com/axolotlcloud/jita/internal/policy"
)

func testScheme(t *testing.T) *runtime.Scheme {
	t.Helper()
	scheme := runtime.NewScheme()
	for _, add := range []func(*runtime.Scheme) error{
		corev1.AddToScheme,
		rbacv1.AddToScheme,
		admissionv1.AddToScheme,
		v1alpha1.AddToScheme,
	} {
		if err := add(scheme); err != nil {
			t.Fatalf("add to scheme: %v", err)
		}
	}
	return scheme
}

func startTestEnv(t *testing.T) (*rest.Config, client.Client, *runtime.Scheme) {
	t.Helper()
	scheme := testScheme(t)
	env := &envtest.Environment{
		CRDDirectoryPaths:     []string{filepath.Join("..", "..", "config", "crd", "bases")},
		ErrorIfCRDPathMissing: true,
	}
	cfg, err := env.Start()
	if err != nil {
		t.Fatalf("start envtest: %v (set KUBEBUILDER_ASSETS via setup-envtest)", err)
	}
	t.Cleanup(func() {
		if err := env.Stop(); err != nil {
			t.Errorf("stop envtest: %v", err)
		}
	})

	c, err := client.New(cfg, client.Options{Scheme: scheme})
	if err != nil {
		t.Fatalf("create client: %v", err)
	}

	ctx := context.Background()
	for _, ns := range []string{"jita", "app", "other", "kyverno"} {
		if err := c.Create(ctx, &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: ns}}); err != nil && !apierrors.IsAlreadyExists(err) {
			t.Fatalf("create namespace %s: %v", ns, err)
		}
	}

	return cfg, c, scheme
}

func applyManifestYAML(t *testing.T, ctx context.Context, c client.Client, path string, targets ...client.Object) {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read %s: %v", path, err)
	}
	dec := yamlutil.NewYAMLOrJSONDecoder(bytes.NewReader(data), 4096)
	for i, obj := range targets {
		if err := dec.Decode(obj); err != nil {
			t.Fatalf("decode doc %d of %s: %v", i, path, err)
		}
		if err := c.Create(ctx, obj); err != nil {
			t.Fatalf("create doc %d from %s: %v", i, path, err)
		}
	}
	// Ensure no unexpected trailing documents.
	var extra any
	if err := dec.Decode(&extra); !errors.Is(err, io.EOF) {
		t.Fatalf("unexpected extra document in %s: %v", path, err)
	}
}

func impersonatedClient(t *testing.T, base *rest.Config, scheme *runtime.Scheme, username string, groups ...string) client.Client {
	t.Helper()
	cfg := rest.CopyConfig(base)
	cfg.Impersonate = rest.ImpersonationConfig{
		UserName: username,
		Groups:   groups,
	}
	c, err := client.New(cfg, client.Options{Scheme: scheme})
	if err != nil {
		t.Fatalf("create impersonated client for %s: %v", username, err)
	}
	return c
}

func waitForVAPActive(t *testing.T, ctx context.Context, c client.Client) {
	t.Helper()
	deadline := time.Now().Add(15 * time.Second)
	for time.Now().Before(deadline) {
		probe := &v1alpha1.AccessRequest{
			ObjectMeta: metav1.ObjectMeta{
				GenerateName: "vap-probe-",
				Namespace:    "jita",
			},
			Spec: v1alpha1.AccessRequestSpec{
				Role:      "not-a-real-role",
				Namespace: "app",
				Reason:    "probe",
			},
		}
		err := c.Create(ctx, probe)
		if err != nil {
			if strings.Contains(err.Error(), "default Catalog") {
				return
			}
			t.Fatalf("unexpected error probing VAP: %v", err)
		}
		_ = c.Delete(ctx, probe)
		time.Sleep(100 * time.Millisecond)
	}
	t.Fatal("timed out waiting for ValidatingAdmissionPolicy to become active")
}

func waitUntil(t *testing.T, timeout time.Duration, desc string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for: %s", desc)
}

func dur(d time.Duration) *metav1.Duration {
	return &metav1.Duration{Duration: d}
}

func TestValidatingAdmissionPolicyAndCRDRules(t *testing.T) {
	cfg, adminClient, scheme := startTestEnv(t)
	ctx := context.Background()

	var catalog v1alpha1.Catalog
	applyManifestYAML(t, ctx, adminClient, filepath.Join("..", "..", "config", "catalog", "catalog.yaml"), &catalog)

	var vap admissionv1.ValidatingAdmissionPolicy
	var vapBinding admissionv1.ValidatingAdmissionPolicyBinding
	applyManifestYAML(t, ctx, adminClient, filepath.Join("..", "..", "config", "policy", "validatingadmissionpolicy.yaml"), &vap, &vapBinding)

	waitForVAPActive(t, ctx, adminClient)

	// Include system:masters so RBAC allows every call and every rejection
	// below is guaranteed to come from CRD CEL or our ValidatingAdmissionPolicy.
	devboxClient := impersonatedClient(t, cfg, scheme, "system:serviceaccount:devbox:devbox", "system:masters")
	aliceClient := impersonatedClient(t, cfg, scheme, "alice", "system:masters")
	controllerClient := impersonatedClient(t, cfg, scheme, "system:serviceaccount:jita:jita-controller", "system:masters")

	t.Run("rejects unknown role", func(t *testing.T) {
		ar := &v1alpha1.AccessRequest{
			ObjectMeta: metav1.ObjectMeta{GenerateName: "bad-role-", Namespace: "jita"},
			Spec: v1alpha1.AccessRequestSpec{
				Role:      "nonexistent",
				Namespace: "app",
				Reason:    "test",
			},
		}
		if err := devboxClient.Create(ctx, ar); err == nil {
			t.Fatal("expected unknown role to be rejected")
		}
	})

	t.Run("rejects duration over maxDuration", func(t *testing.T) {
		ar := &v1alpha1.AccessRequest{
			ObjectMeta: metav1.ObjectMeta{GenerateName: "bad-dur-", Namespace: "jita"},
			Spec: v1alpha1.AccessRequestSpec{
				Role:      "secrets-reader",
				Namespace: "app",
				Duration:  dur(3 * time.Hour), // max is 2h
				Reason:    "test",
			},
		}
		if err := devboxClient.Create(ctx, ar); err == nil {
			t.Fatal("expected duration over maxDuration to be rejected")
		}
	})

	t.Run("rejects forbidden namespaces", func(t *testing.T) {
		for _, ns := range []string{"jita", "kyverno", "kube-system"} {
			ar := &v1alpha1.AccessRequest{
				ObjectMeta: metav1.ObjectMeta{GenerateName: "bad-ns-", Namespace: "jita"},
				Spec: v1alpha1.AccessRequestSpec{
					Role:      "secrets-reader",
					Namespace: ns,
					Reason:    "test",
				},
			}
			if err := devboxClient.Create(ctx, ar); err == nil {
				t.Fatalf("expected forbidden namespace %q to be rejected", ns)
			}
		}
	})

	t.Run("rejects catalog extra forbidden namespace and hardcoded forbidden even if omitted from catalog", func(t *testing.T) {
		var cat v1alpha1.Catalog
		if err := adminClient.Get(ctx, types.NamespacedName{Name: "default"}, &cat); err != nil {
			t.Fatalf("get catalog: %v", err)
		}
		orig := append([]string(nil), cat.Spec.ForbiddenNamespaces...)
		cat.Spec.ForbiddenNamespaces = []string{"secret-ops"}
		if err := adminClient.Update(ctx, &cat); err != nil {
			t.Fatalf("update catalog: %v", err)
		}
		defer func() {
			var restore v1alpha1.Catalog
			if err := adminClient.Get(ctx, types.NamespacedName{Name: "default"}, &restore); err == nil {
				restore.Spec.ForbiddenNamespaces = orig
				_ = adminClient.Update(ctx, &restore)
			}
		}()

		for _, ns := range []string{"secret-ops", "jita", "kyverno", "kube-system"} {
			ar := &v1alpha1.AccessRequest{
				ObjectMeta: metav1.ObjectMeta{GenerateName: "forb-", Namespace: "jita"},
				Spec: v1alpha1.AccessRequestSpec{
					Role:      "secrets-reader",
					Namespace: ns,
					Reason:    "test",
				},
			}
			if err := devboxClient.Create(ctx, ar); err == nil {
				t.Fatalf("expected namespace %q to be rejected", ns)
			}
		}
	})

	t.Run("enforces scope vs namespace presence", func(t *testing.T) {
		// Namespace-scoped role without namespace -> rejected.
		ar1 := &v1alpha1.AccessRequest{
			ObjectMeta: metav1.ObjectMeta{GenerateName: "no-ns-", Namespace: "jita"},
			Spec: v1alpha1.AccessRequestSpec{
				Role:   "pod-exec",
				Reason: "test",
			},
		}
		if err := devboxClient.Create(ctx, ar1); err == nil {
			t.Fatal("expected namespace-scoped role without namespace to be rejected")
		}

		// Cluster-scoped role with namespace -> rejected.
		ar2 := &v1alpha1.AccessRequest{
			ObjectMeta: metav1.ObjectMeta{GenerateName: "with-ns-", Namespace: "jita"},
			Spec: v1alpha1.AccessRequestSpec{
				Role:      "cluster-admin",
				Namespace: "app",
				Reason:    "test",
			},
		}
		if err := devboxClient.Create(ctx, ar2); err == nil {
			t.Fatal("expected cluster-scoped role with namespace to be rejected")
		}

		// Cluster-scoped role without namespace -> accepted.
		ar3 := &v1alpha1.AccessRequest{
			ObjectMeta: metav1.ObjectMeta{GenerateName: "cluster-ok-", Namespace: "jita"},
			Spec: v1alpha1.AccessRequestSpec{
				Role:     "cluster-admin",
				Duration: dur(15 * time.Minute),
				Reason:   "inspect cluster",
			},
		}
		if err := devboxClient.Create(ctx, ar3); err != nil {
			t.Fatalf("expected valid cluster-scoped request to succeed: %v", err)
		}
	})

	t.Run("devbox SA update and status restrictions", func(t *testing.T) {
		ar := &v1alpha1.AccessRequest{
			ObjectMeta: metav1.ObjectMeta{GenerateName: "devbox-rules-", Namespace: "jita"},
			Spec: v1alpha1.AccessRequestSpec{
				Role:      "pod-exec",
				Namespace: "app",
				Duration:  dur(30 * time.Minute),
				Reason:    "debug pod",
			},
		}
		if err := devboxClient.Create(ctx, ar); err != nil {
			t.Fatalf("devbox create should succeed: %v", err)
		}

		// Devbox cannot write status.
		statusCopy := ar.DeepCopy()
		statusCopy.Status.Phase = v1alpha1.PhaseApproved
		statusCopy.Status.ApprovedBy = "system:serviceaccount:devbox:devbox"
		if err := devboxClient.Status().Update(ctx, statusCopy); err == nil || !strings.Contains(err.Error(), "cannot write AccessRequest status") {
			t.Fatalf("expected VAP to deny devbox status write, got err=%v", err)
		}

		// Devbox cannot change metadata labels or finalizers.
		metaPatch := client.RawPatch(types.MergePatchType, []byte(`{"metadata":{"labels":{"evil":"true"}},"spec":{"released":true}}`))
		if err := devboxClient.Patch(ctx, ar.DeepCopy(), metaPatch); err == nil || !strings.Contains(err.Error(), "spec.released from false to true") {
			t.Fatalf("expected VAP to deny devbox label+released patch, got err=%v", err)
		}
		finPatch := client.RawPatch(types.MergePatchType, []byte(`{"metadata":{"finalizers":["evil.example/keep"]},"spec":{"released":true}}`))
		if err := devboxClient.Patch(ctx, ar.DeepCopy(), finPatch); err == nil || !strings.Contains(err.Error(), "spec.released from false to true") {
			t.Fatalf("expected VAP to deny devbox finalizer+released patch, got err=%v", err)
		}

		// Devbox cannot change spec.reason.
		reasonPatch := client.RawPatch(types.MergePatchType, []byte(`{"spec":{"reason":"changed"}}`))
		if err := devboxClient.Patch(ctx, ar.DeepCopy(), reasonPatch); err == nil {
			t.Fatal("expected devbox reason patch to be denied")
		}

		// Devbox CAN patch spec.released from false to true.
		relPatch := client.RawPatch(types.MergePatchType, []byte(`{"spec":{"released":true}}`))
		if err := devboxClient.Patch(ctx, ar, relPatch); err != nil {
			t.Fatalf("expected devbox released false->true patch to succeed: %v", err)
		}

		// Devbox cannot patch spec.released back to false.
		unrelPatch := client.RawPatch(types.MergePatchType, []byte(`{"spec":{"released":false}}`))
		if err := devboxClient.Patch(ctx, ar.DeepCopy(), unrelPatch); err == nil {
			t.Fatal("expected devbox released true->false patch to be denied")
		}
	})

	t.Run("approval requires approvedBy matching approving username", func(t *testing.T) {
		ar := &v1alpha1.AccessRequest{
			ObjectMeta: metav1.ObjectMeta{GenerateName: "approve-check-", Namespace: "jita"},
			Spec: v1alpha1.AccessRequestSpec{
				Role:      "pod-operator",
				Namespace: "app",
				Duration:  dur(30 * time.Minute),
				Reason:    "restart pod",
			},
		}
		if err := devboxClient.Create(ctx, ar); err != nil {
			t.Fatalf("create request: %v", err)
		}

		// Missing approvedBy -> rejected.
		bad1 := ar.DeepCopy()
		bad1.Status.Phase = v1alpha1.PhaseApproved
		if err := aliceClient.Status().Update(ctx, bad1); err == nil {
			t.Fatal("expected approval without approvedBy to be denied")
		}

		// Mismatched approvedBy -> rejected.
		bad2 := ar.DeepCopy()
		bad2.Status.Phase = v1alpha1.PhaseApproved
		bad2.Status.ApprovedBy = "bob"
		if err := aliceClient.Status().Update(ctx, bad2); err == nil {
			t.Fatal("expected approval with mismatched approvedBy to be denied")
		}

		// Matching approvedBy -> accepted.
		good := ar.DeepCopy()
		good.Status.Phase = v1alpha1.PhaseApproved
		good.Status.ApprovedBy = "alice"
		if err := aliceClient.Status().Update(ctx, good); err != nil {
			t.Fatalf("expected approval with matching approvedBy to succeed: %v", err)
		}

		// Controller can perform Step 1 (write bindingName + expiresAt while staying Approved) without modifying approvedBy.
		step1 := good.DeepCopy()
		step1.Status.BindingName = "jita-pod-operator-12345678"
		exp := metav1.NewTime(time.Now().Add(30 * time.Minute))
		step1.Status.ExpiresAt = &exp
		if err := controllerClient.Status().Update(ctx, step1); err != nil {
			t.Fatalf("expected controller step 1 update to succeed: %v", err)
		}

		// Changing approvedBy while staying Approved -> rejected.
		tamper := step1.DeepCopy()
		tamper.Status.ApprovedBy = "bob"
		if err := controllerClient.Status().Update(ctx, tamper); err == nil {
			t.Fatal("expected modifying approvedBy while Approved to be denied")
		}

		// Controller can transition Approved -> Granted.
		step2 := step1.DeepCopy()
		step2.Status.Phase = v1alpha1.PhaseGranted
		if err := controllerClient.Status().Update(ctx, step2); err != nil {
			t.Fatalf("expected controller transition to Granted to succeed: %v", err)
		}
	})

	t.Run("fails closed when default Catalog is deleted", func(t *testing.T) {
		var cat v1alpha1.Catalog
		if err := adminClient.Get(ctx, types.NamespacedName{Name: "default"}, &cat); err != nil {
			t.Fatalf("get catalog: %v", err)
		}
		if err := adminClient.Delete(ctx, &cat); err != nil {
			t.Fatalf("delete catalog: %v", err)
		}
		waitUntil(t, 10*time.Second, "VAP denies when Catalog is missing", func() bool {
			ar := &v1alpha1.AccessRequest{
				ObjectMeta: metav1.ObjectMeta{GenerateName: "no-cat-", Namespace: "jita"},
				Spec: v1alpha1.AccessRequestSpec{
					Role:      "pod-exec",
					Namespace: "app",
					Reason:    "test",
				},
			}
			err := devboxClient.Create(ctx, ar)
			if err == nil {
				_ = adminClient.Delete(ctx, ar)
				return false
			}
			return true
		})
	})
}

func startController(t *testing.T, cfg *rest.Config, scheme *runtime.Scheme, pendingTimeout time.Duration) *AccessRequestReconciler {
	t.Helper()
	mgr, err := ctrl.NewManager(cfg, ctrl.Options{
		Scheme:                 scheme,
		Cache:                  CacheOptions("jita"),
		Metrics:                metricsserver.Options{BindAddress: "0"},
		HealthProbeBindAddress: "0",
		LeaderElection:         false,
	})
	if err != nil {
		t.Fatalf("create manager: %v", err)
	}

	r := &AccessRequestReconciler{
		Client:         mgr.GetClient(),
		APIReader:      mgr.GetAPIReader(),
		Namespace:      "jita",
		PendingTimeout: pendingTimeout,
	}
	if err := r.SetupWithManager(mgr); err != nil {
		t.Fatalf("setup controller: %v", err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	errCh := make(chan error, 1)
	go func() {
		errCh <- mgr.Start(ctx)
	}()
	t.Cleanup(func() {
		cancel()
		select {
		case err := <-errCh:
			if err != nil {
				t.Errorf("manager exited with error: %v", err)
			}
		case <-time.After(10 * time.Second):
			t.Errorf("timed out waiting for manager shutdown")
		}
	})

	if !mgr.GetCache().WaitForCacheSync(ctx) {
		t.Fatal("manager cache failed to sync")
	}
	return r
}

func TestControllerLifecycleAndSecurity(t *testing.T) {
	cfg, c, scheme := startTestEnv(t)
	ctx := context.Background()

	var catalog v1alpha1.Catalog
	applyManifestYAML(t, ctx, c, filepath.Join("..", "..", "config", "catalog", "catalog.yaml"), &catalog)

	// Start controller with short PendingTimeout (3s) so we can verify pending expiration quickly.
	startController(t, cfg, scheme, 3*time.Second)

	t.Run("namespace grant lifecycle: Pending -> Approved -> Granted -> Released", func(t *testing.T) {
		ar := &v1alpha1.AccessRequest{
			ObjectMeta: metav1.ObjectMeta{GenerateName: "ns-rel-", Namespace: "jita"},
			Spec: v1alpha1.AccessRequestSpec{
				Role:      "secrets-reader",
				Namespace: "app",
				Duration:  dur(30 * time.Minute),
				Reason:    "check app secret",
			},
		}
		if err := c.Create(ctx, ar); err != nil {
			t.Fatalf("create request: %v", err)
		}
		key := types.NamespacedName{Namespace: "jita", Name: ar.Name}

		// Moves to Pending.
		waitUntil(t, 10*time.Second, "phase Pending", func() bool {
			var cur v1alpha1.AccessRequest
			return c.Get(ctx, key, &cur) == nil && cur.Status.Phase == v1alpha1.PhasePending
		})

		// Approve via status subresource.
		var cur v1alpha1.AccessRequest
		if err := c.Get(ctx, key, &cur); err != nil {
			t.Fatalf("get request: %v", err)
		}
		cur.Status.Phase = v1alpha1.PhaseApproved
		cur.Status.ApprovedBy = "dennis"
		if err := c.Status().Update(ctx, &cur); err != nil {
			t.Fatalf("approve request: %v", err)
		}

		// Transitions to Granted with bindingName and expiresAt.
		waitUntil(t, 10*time.Second, "phase Granted", func() bool {
			return c.Get(ctx, key, &cur) == nil && cur.Status.Phase == v1alpha1.PhaseGranted
		})

		if cur.Status.BindingName != policy.BindingName("secrets-reader", cur.UID) {
			t.Fatalf("bindingName = %q, want %q", cur.Status.BindingName, policy.BindingName("secrets-reader", cur.UID))
		}
		if cur.Status.ExpiresAt == nil || !cur.Status.ExpiresAt.After(time.Now()) {
			t.Fatalf("unexpected expiresAt: %v", cur.Status.ExpiresAt)
		}
		if len(cur.Finalizers) != 0 {
			t.Fatalf("AccessRequest must not have finalizers, got %v", cur.Finalizers)
		}

		// Verify RoleBinding matches exact shared conventions.
		var rb rbacv1.RoleBinding
		if err := c.Get(ctx, types.NamespacedName{Namespace: "app", Name: cur.Status.BindingName}, &rb); err != nil {
			t.Fatalf("get RoleBinding: %v", err)
		}
		if rb.Labels[policy.LabelManagedBy] != "jita" ||
			rb.Labels[policy.LabelRole] != "secrets-reader" ||
			rb.Labels[policy.LabelRequest] != cur.Name {
			t.Fatalf("unexpected RoleBinding labels: %v", rb.Labels)
		}
		ttl, err := time.ParseDuration(rb.Labels[policy.LabelKyvernoTTL])
		if err != nil || ttl <= 0 || ttl > 30*time.Minute {
			t.Fatalf("unexpected TTL label %q (err=%v)", rb.Labels[policy.LabelKyvernoTTL], err)
		}
		if rb.Annotations[policy.AnnotationReason] != "check app secret" {
			t.Fatalf("unexpected reason annotation: %v", rb.Annotations)
		}
		if rb.RoleRef.APIGroup != rbacv1.GroupName || rb.RoleRef.Kind != "ClusterRole" || rb.RoleRef.Name != "jita-secrets-reader" {
			t.Fatalf("unexpected RoleRef: %+v", rb.RoleRef)
		}
		if len(rb.Subjects) != 1 || rb.Subjects[0] != (rbacv1.Subject{Kind: "ServiceAccount", Name: "devbox", Namespace: "devbox"}) {
			t.Fatalf("unexpected Subjects: %+v", rb.Subjects)
		}

		// Release via spec.released=true.
		if err := c.Patch(ctx, &cur, client.RawPatch(types.MergePatchType, []byte(`{"spec":{"released":true}}`))); err != nil {
			t.Fatalf("release patch: %v", err)
		}

		waitUntil(t, 10*time.Second, "phase Released and RoleBinding deleted", func() bool {
			var latest v1alpha1.AccessRequest
			if c.Get(ctx, key, &latest) != nil || latest.Status.Phase != v1alpha1.PhaseReleased {
				return false
			}
			var check rbacv1.RoleBinding
			return apierrors.IsNotFound(c.Get(ctx, types.NamespacedName{Namespace: "app", Name: cur.Status.BindingName}, &check))
		})
	})

	t.Run("cluster-scoped grant and Revoked deletes ClusterRoleBinding", func(t *testing.T) {
		ar := &v1alpha1.AccessRequest{
			ObjectMeta: metav1.ObjectMeta{GenerateName: "cluster-rev-", Namespace: "jita"},
			Spec: v1alpha1.AccessRequestSpec{
				Role:   "cluster-admin",
				Reason: "cluster maintenance",
			},
		}
		if err := c.Create(ctx, ar); err != nil {
			t.Fatalf("create request: %v", err)
		}
		key := types.NamespacedName{Namespace: "jita", Name: ar.Name}

		waitUntil(t, 10*time.Second, "phase Pending", func() bool {
			var cur v1alpha1.AccessRequest
			return c.Get(ctx, key, &cur) == nil && cur.Status.Phase == v1alpha1.PhasePending
		})

		var cur v1alpha1.AccessRequest
		if err := c.Get(ctx, key, &cur); err != nil {
			t.Fatalf("get request: %v", err)
		}
		cur.Status.Phase = v1alpha1.PhaseApproved
		cur.Status.ApprovedBy = "dennis"
		if err := c.Status().Update(ctx, &cur); err != nil {
			t.Fatalf("approve request: %v", err)
		}

		waitUntil(t, 10*time.Second, "phase Granted", func() bool {
			return c.Get(ctx, key, &cur) == nil && cur.Status.Phase == v1alpha1.PhaseGranted
		})

		var crb rbacv1.ClusterRoleBinding
		if err := c.Get(ctx, types.NamespacedName{Name: cur.Status.BindingName}, &crb); err != nil {
			t.Fatalf("get ClusterRoleBinding: %v", err)
		}
		if crb.RoleRef.Name != "cluster-admin" || crb.Labels[policy.LabelRole] != "cluster-admin" {
			t.Fatalf("unexpected ClusterRoleBinding: %+v", crb)
		}
		// Default duration for cluster-admin is 15m.
		ttl, err := time.ParseDuration(crb.Labels[policy.LabelKyvernoTTL])
		if err != nil || ttl <= 14*time.Minute || ttl > 15*time.Minute {
			t.Fatalf("expected ~15m default TTL, got %q", crb.Labels[policy.LabelKyvernoTTL])
		}

		// Revoke via status subresource.
		cur.Status.Phase = v1alpha1.PhaseRevoked
		if err := c.Status().Update(ctx, &cur); err != nil {
			t.Fatalf("revoke request: %v", err)
		}

		waitUntil(t, 10*time.Second, "ClusterRoleBinding deleted and Revoked condition set", func() bool {
			var check rbacv1.ClusterRoleBinding
			if !apierrors.IsNotFound(c.Get(ctx, types.NamespacedName{Name: cur.Status.BindingName}, &check)) {
				return false
			}
			var latest v1alpha1.AccessRequest
			if c.Get(ctx, key, &latest) != nil {
				return false
			}
			cond := meta.FindStatusCondition(latest.Status.Conditions, v1alpha1.ConditionGranted)
			return latest.Status.Phase == v1alpha1.PhaseRevoked && cond != nil && cond.Status == metav1.ConditionFalse && cond.Reason == "Revoked"
		})
	})

	t.Run("controller deletes binding at expiresAt itself and marks Expired", func(t *testing.T) {
		ar := &v1alpha1.AccessRequest{
			ObjectMeta: metav1.ObjectMeta{GenerateName: "short-exp-", Namespace: "jita"},
			Spec: v1alpha1.AccessRequestSpec{
				Role:      "pod-exec",
				Namespace: "app",
				Duration:  dur(2 * time.Second),
				Reason:    "quick check",
			},
		}
		if err := c.Create(ctx, ar); err != nil {
			t.Fatalf("create request: %v", err)
		}
		key := types.NamespacedName{Namespace: "jita", Name: ar.Name}

		waitUntil(t, 10*time.Second, "phase Pending", func() bool {
			var cur v1alpha1.AccessRequest
			return c.Get(ctx, key, &cur) == nil && cur.Status.Phase == v1alpha1.PhasePending
		})

		var cur v1alpha1.AccessRequest
		if err := c.Get(ctx, key, &cur); err != nil {
			t.Fatalf("get request: %v", err)
		}
		cur.Status.Phase = v1alpha1.PhaseApproved
		cur.Status.ApprovedBy = "dennis"
		if err := c.Status().Update(ctx, &cur); err != nil {
			t.Fatalf("approve request: %v", err)
		}

		waitUntil(t, 10*time.Second, "phase Granted", func() bool {
			return c.Get(ctx, key, &cur) == nil && cur.Status.Phase == v1alpha1.PhaseGranted
		})
		bindingName := cur.Status.BindingName

		waitUntil(t, 10*time.Second, "controller expires and deletes binding", func() bool {
			var latest v1alpha1.AccessRequest
			if c.Get(ctx, key, &latest) != nil || latest.Status.Phase != v1alpha1.PhaseExpired {
				return false
			}
			var rb rbacv1.RoleBinding
			return apierrors.IsNotFound(c.Get(ctx, types.NamespacedName{Namespace: "app", Name: bindingName}, &rb))
		})
	})

	t.Run("marks Expired when binding disappears externally", func(t *testing.T) {
		ar := &v1alpha1.AccessRequest{
			ObjectMeta: metav1.ObjectMeta{GenerateName: "ext-del-", Namespace: "jita"},
			Spec: v1alpha1.AccessRequestSpec{
				Role:      "pod-operator",
				Namespace: "app",
				Duration:  dur(30 * time.Minute),
				Reason:    "simulate kyverno deletion",
			},
		}
		if err := c.Create(ctx, ar); err != nil {
			t.Fatalf("create request: %v", err)
		}
		key := types.NamespacedName{Namespace: "jita", Name: ar.Name}

		waitUntil(t, 10*time.Second, "phase Pending", func() bool {
			var cur v1alpha1.AccessRequest
			return c.Get(ctx, key, &cur) == nil && cur.Status.Phase == v1alpha1.PhasePending
		})

		var cur v1alpha1.AccessRequest
		if err := c.Get(ctx, key, &cur); err != nil {
			t.Fatalf("get request: %v", err)
		}
		cur.Status.Phase = v1alpha1.PhaseApproved
		cur.Status.ApprovedBy = "dennis"
		if err := c.Status().Update(ctx, &cur); err != nil {
			t.Fatalf("approve request: %v", err)
		}

		waitUntil(t, 10*time.Second, "phase Granted", func() bool {
			return c.Get(ctx, key, &cur) == nil && cur.Status.Phase == v1alpha1.PhaseGranted
		})

		// Simulate Kyverno deleting the RoleBinding.
		if err := c.Delete(ctx, &rbacv1.RoleBinding{
			ObjectMeta: metav1.ObjectMeta{Name: cur.Status.BindingName, Namespace: "app"},
		}); err != nil {
			t.Fatalf("delete RoleBinding: %v", err)
		}

		waitUntil(t, 10*time.Second, "phase Expired after binding deletion", func() bool {
			var latest v1alpha1.AccessRequest
			return c.Get(ctx, key, &latest) == nil && latest.Status.Phase == v1alpha1.PhaseExpired
		})
	})

	t.Run("expires Pending request when unapproved past timeout", func(t *testing.T) {
		ar := &v1alpha1.AccessRequest{
			ObjectMeta: metav1.ObjectMeta{GenerateName: "pending-exp-", Namespace: "jita"},
			Spec: v1alpha1.AccessRequestSpec{
				Role:      "pod-exec",
				Namespace: "app",
				Duration:  dur(15 * time.Minute),
				Reason:    "nobody approves this",
			},
		}
		if err := c.Create(ctx, ar); err != nil {
			t.Fatalf("create request: %v", err)
		}
		key := types.NamespacedName{Namespace: "jita", Name: ar.Name}

		waitUntil(t, 10*time.Second, "Pending request expires", func() bool {
			var latest v1alpha1.AccessRequest
			return c.Get(ctx, key, &latest) == nil && latest.Status.Phase == v1alpha1.PhaseExpired
		})
	})

	t.Run("Pending request released before approval moves to Released", func(t *testing.T) {
		ar := &v1alpha1.AccessRequest{
			ObjectMeta: metav1.ObjectMeta{GenerateName: "pending-rel-", Namespace: "jita"},
			Spec: v1alpha1.AccessRequestSpec{
				Role:      "pod-exec",
				Namespace: "app",
				Duration:  dur(15 * time.Minute),
				Reason:    "never mind",
			},
		}
		if err := c.Create(ctx, ar); err != nil {
			t.Fatalf("create request: %v", err)
		}
		key := types.NamespacedName{Namespace: "jita", Name: ar.Name}

		waitUntil(t, 10*time.Second, "phase Pending", func() bool {
			var cur v1alpha1.AccessRequest
			return c.Get(ctx, key, &cur) == nil && cur.Status.Phase == v1alpha1.PhasePending
		})

		if err := c.Patch(ctx, ar, client.RawPatch(types.MergePatchType, []byte(`{"spec":{"released":true}}`))); err != nil {
			t.Fatalf("release patch: %v", err)
		}

		waitUntil(t, 10*time.Second, "phase Released", func() bool {
			var latest v1alpha1.AccessRequest
			return c.Get(ctx, key, &latest) == nil && latest.Status.Phase == v1alpha1.PhaseReleased
		})
	})

	t.Run("cleans up bindings when AccessRequest is deleted and cleans orphaned bindings", func(t *testing.T) {
		ar := &v1alpha1.AccessRequest{
			ObjectMeta: metav1.ObjectMeta{GenerateName: "del-ar-", Namespace: "jita"},
			Spec: v1alpha1.AccessRequestSpec{
				Role:      "pod-exec",
				Namespace: "app",
				Duration:  dur(30 * time.Minute),
				Reason:    "delete while granted",
			},
		}
		if err := c.Create(ctx, ar); err != nil {
			t.Fatalf("create request: %v", err)
		}
		key := types.NamespacedName{Namespace: "jita", Name: ar.Name}

		waitUntil(t, 10*time.Second, "phase Pending", func() bool {
			var cur v1alpha1.AccessRequest
			return c.Get(ctx, key, &cur) == nil && cur.Status.Phase == v1alpha1.PhasePending
		})

		var cur v1alpha1.AccessRequest
		if err := c.Get(ctx, key, &cur); err != nil {
			t.Fatalf("get request: %v", err)
		}
		cur.Status.Phase = v1alpha1.PhaseApproved
		cur.Status.ApprovedBy = "dennis"
		if err := c.Status().Update(ctx, &cur); err != nil {
			t.Fatalf("approve request: %v", err)
		}

		waitUntil(t, 10*time.Second, "phase Granted", func() bool {
			return c.Get(ctx, key, &cur) == nil && cur.Status.Phase == v1alpha1.PhaseGranted
		})
		bindingName := cur.Status.BindingName

		// Delete AccessRequest directly; controller must clean up the binding via watch.
		if err := c.Delete(ctx, &cur); err != nil {
			t.Fatalf("delete AccessRequest: %v", err)
		}
		waitUntil(t, 10*time.Second, "binding cleaned up after AccessRequest deletion", func() bool {
			var rb rbacv1.RoleBinding
			return apierrors.IsNotFound(c.Get(ctx, types.NamespacedName{Namespace: "app", Name: bindingName}, &rb))
		})

		// Also verify an orphaned ClusterRoleBinding with jita labels is cleaned up by the watch.
		orphan := &rbacv1.ClusterRoleBinding{
			ObjectMeta: metav1.ObjectMeta{
				Name: "jita-cluster-admin-deadbeef",
				Labels: map[string]string{
					policy.LabelManagedBy: policy.ManagedByValue,
					policy.LabelRole:      "cluster-admin",
					policy.LabelRequest:   "does-not-exist",
				},
			},
			RoleRef: rbacv1.RoleRef{
				APIGroup: rbacv1.GroupName,
				Kind:     "ClusterRole",
				Name:     "cluster-admin",
			},
			Subjects: []rbacv1.Subject{{Kind: "ServiceAccount", Name: "devbox", Namespace: "devbox"}},
		}
		if err := c.Create(ctx, orphan); err != nil {
			t.Fatalf("create orphan binding: %v", err)
		}
		waitUntil(t, 10*time.Second, "orphaned ClusterRoleBinding deleted", func() bool {
			var crb rbacv1.ClusterRoleBinding
			return apierrors.IsNotFound(c.Get(ctx, types.NamespacedName{Name: orphan.Name}, &crb))
		})
	})

	t.Run("controller defense-in-depth rejects forbidden namespaces, unknown roles, missing approver, self-approval, and missing namespace", func(t *testing.T) {
		cases := []struct {
			name       string
			spec       v1alpha1.AccessRequestSpec
			approvedBy string
		}{
			{
				name: "forbidden jita",
				spec: v1alpha1.AccessRequestSpec{
					Role:      "secrets-reader",
					Namespace: "jita",
					Duration:  dur(15 * time.Minute),
					Reason:    "bypass VAP",
				},
				approvedBy: "dennis",
			},
			{
				name: "forbidden kyverno",
				spec: v1alpha1.AccessRequestSpec{
					Role:      "secrets-reader",
					Namespace: "kyverno",
					Duration:  dur(15 * time.Minute),
					Reason:    "bypass VAP",
				},
				approvedBy: "dennis",
			},
			{
				name: "forbidden kube-system",
				spec: v1alpha1.AccessRequestSpec{
					Role:      "secrets-reader",
					Namespace: "kube-system",
					Duration:  dur(15 * time.Minute),
					Reason:    "bypass VAP",
				},
				approvedBy: "dennis",
			},
			{
				name: "unknown role",
				spec: v1alpha1.AccessRequestSpec{
					Role:      "not-in-catalog",
					Namespace: "app",
					Duration:  dur(15 * time.Minute),
					Reason:    "bypass VAP",
				},
				approvedBy: "dennis",
			},
			{
				name: "missing approvedBy",
				spec: v1alpha1.AccessRequestSpec{
					Role:      "pod-exec",
					Namespace: "app",
					Duration:  dur(15 * time.Minute),
					Reason:    "missing approver",
				},
				approvedBy: "",
			},
			{
				name: "self approval by devbox SA",
				spec: v1alpha1.AccessRequestSpec{
					Role:      "pod-exec",
					Namespace: "app",
					Duration:  dur(15 * time.Minute),
					Reason:    "self approve",
				},
				approvedBy: "system:serviceaccount:devbox:devbox",
			},
			{
				name: "nonexistent target namespace",
				spec: v1alpha1.AccessRequestSpec{
					Role:      "pod-exec",
					Namespace: "does-not-exist-ns",
					Duration:  dur(15 * time.Minute),
					Reason:    "typo ns",
				},
				approvedBy: "dennis",
			},
		}

		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				ar := &v1alpha1.AccessRequest{
					ObjectMeta: metav1.ObjectMeta{GenerateName: "deny-", Namespace: "jita"},
					Spec:       tc.spec,
				}
				if err := c.Create(ctx, ar); err != nil {
					t.Fatalf("create request: %v", err)
				}
				key := types.NamespacedName{Namespace: "jita", Name: ar.Name}

				waitUntil(t, 10*time.Second, "phase Pending", func() bool {
					var cur v1alpha1.AccessRequest
					return c.Get(ctx, key, &cur) == nil && cur.Status.Phase == v1alpha1.PhasePending
				})

				var cur v1alpha1.AccessRequest
				if err := c.Get(ctx, key, &cur); err != nil {
					t.Fatalf("get request: %v", err)
				}
				cur.Status.Phase = v1alpha1.PhaseApproved
				cur.Status.ApprovedBy = tc.approvedBy
				if err := c.Status().Update(ctx, &cur); err != nil {
					t.Fatalf("update status: %v", err)
				}

				waitUntil(t, 10*time.Second, "phase Denied", func() bool {
					var latest v1alpha1.AccessRequest
					return c.Get(ctx, key, &latest) == nil && latest.Status.Phase == v1alpha1.PhaseDenied
				})

				// Verify no binding was created.
				var rbs rbacv1.RoleBindingList
				if err := c.List(ctx, &rbs, client.MatchingLabels{policy.LabelRequest: ar.Name}); err != nil {
					t.Fatalf("list RoleBindings: %v", err)
				}
				if len(rbs.Items) != 0 {
					t.Fatalf("expected no RoleBindings, found %d", len(rbs.Items))
				}
			})
		}
	})

	t.Run("idempotent resume after crash between step 1 and step 2", func(t *testing.T) {
		ar := &v1alpha1.AccessRequest{
			ObjectMeta: metav1.ObjectMeta{GenerateName: "resume-", Namespace: "jita"},
			Spec: v1alpha1.AccessRequestSpec{
				Role:      "pod-exec",
				Namespace: "other",
				Duration:  dur(30 * time.Minute),
				Reason:    "crash recovery",
			},
		}
		if err := c.Create(ctx, ar); err != nil {
			t.Fatalf("create request: %v", err)
		}
		key := types.NamespacedName{Namespace: "jita", Name: ar.Name}

		waitUntil(t, 10*time.Second, "phase Pending", func() bool {
			var cur v1alpha1.AccessRequest
			return c.Get(ctx, key, &cur) == nil && cur.Status.Phase == v1alpha1.PhasePending
		})

		// Simulate state after Step 1 succeeded (bindingName + expiresAt written) and
		// controller crashed before creating binding.
		var cur v1alpha1.AccessRequest
		if err := c.Get(ctx, key, &cur); err != nil {
			t.Fatalf("get request: %v", err)
		}
		fixedName := "jita-pod-exec-cafe1234"
		fixedExp := metav1.NewTime(time.Now().UTC().Add(10 * time.Minute).Truncate(time.Second))
		cur.Status.Phase = v1alpha1.PhaseApproved
		cur.Status.ApprovedBy = "dennis"
		cur.Status.BindingName = fixedName
		cur.Status.ExpiresAt = &fixedExp
		if err := c.Status().Update(ctx, &cur); err != nil {
			t.Fatalf("simulate post-step-1 status: %v", err)
		}

		waitUntil(t, 10*time.Second, "resumed and Granted with original bindingName", func() bool {
			return c.Get(ctx, key, &cur) == nil && cur.Status.Phase == v1alpha1.PhaseGranted
		})

		if cur.Status.BindingName != fixedName {
			t.Fatalf("bindingName = %q, want %q", cur.Status.BindingName, fixedName)
		}
		var rb rbacv1.RoleBinding
		if err := c.Get(ctx, types.NamespacedName{Namespace: "other", Name: fixedName}, &rb); err != nil {
			t.Fatalf("expected RoleBinding %s: %v", fixedName, err)
		}
		ttl, err := time.ParseDuration(rb.Labels[policy.LabelKyvernoTTL])
		if err != nil || ttl > 10*time.Minute || ttl < 9*time.Minute {
			t.Fatalf("expected TTL equal to remaining ~10m, got %q", rb.Labels[policy.LabelKyvernoTTL])
		}
	})

	t.Run("expired while Approved after restart marks Expired without leaving binding", func(t *testing.T) {
		ar := &v1alpha1.AccessRequest{
			ObjectMeta: metav1.ObjectMeta{GenerateName: "resume-exp-", Namespace: "jita"},
			Spec: v1alpha1.AccessRequestSpec{
				Role:      "pod-exec",
				Namespace: "other",
				Duration:  dur(30 * time.Minute),
				Reason:    "expired before restart",
			},
		}
		if err := c.Create(ctx, ar); err != nil {
			t.Fatalf("create request: %v", err)
		}
		key := types.NamespacedName{Namespace: "jita", Name: ar.Name}

		waitUntil(t, 10*time.Second, "phase Pending", func() bool {
			var cur v1alpha1.AccessRequest
			return c.Get(ctx, key, &cur) == nil && cur.Status.Phase == v1alpha1.PhasePending
		})

		var cur v1alpha1.AccessRequest
		if err := c.Get(ctx, key, &cur); err != nil {
			t.Fatalf("get request: %v", err)
		}
		past := metav1.NewTime(time.Now().UTC().Add(-time.Minute).Truncate(time.Second))
		cur.Status.Phase = v1alpha1.PhaseApproved
		cur.Status.ApprovedBy = "dennis"
		cur.Status.BindingName = "jita-pod-exec-00000001"
		cur.Status.ExpiresAt = &past
		if err := c.Status().Update(ctx, &cur); err != nil {
			t.Fatalf("update status: %v", err)
		}

		waitUntil(t, 10*time.Second, "marked Expired", func() bool {
			return c.Get(ctx, key, &cur) == nil && cur.Status.Phase == v1alpha1.PhaseExpired
		})

		var rb rbacv1.RoleBinding
		if !apierrors.IsNotFound(c.Get(ctx, types.NamespacedName{Namespace: "other", Name: "jita-pod-exec-00000001"}, &rb)) {
			t.Fatal("expected no RoleBinding to exist for already-expired request")
		}
	})
}

func TestRBACManifests(t *testing.T) {
	cfg, adminClient, scheme := startTestEnv(t)
	ctx := context.Background()

	var catalog v1alpha1.Catalog
	applyManifestYAML(t, ctx, adminClient, filepath.Join("..", "..", "config", "catalog", "catalog.yaml"), &catalog)

	var devboxRole rbacv1.Role
	var devboxBinding rbacv1.RoleBinding
	applyManifestYAML(t, ctx, adminClient, filepath.Join("..", "..", "config", "rbac", "devbox_rbac.yaml"), &devboxRole, &devboxBinding)

	var ctrlRole rbacv1.Role
	var ctrlRoleBinding rbacv1.RoleBinding
	var ctrlClusterRole rbacv1.ClusterRole
	var ctrlClusterRoleBinding rbacv1.ClusterRoleBinding
	applyManifestYAML(t, ctx, adminClient, filepath.Join("..", "..", "config", "rbac", "controller_rbac.yaml"),
		&ctrlRole, &ctrlRoleBinding, &ctrlClusterRole, &ctrlClusterRoleBinding)

	// Create a ClusterRole that is NOT in the controller's bind resourceNames.
	unlistedCR := &rbacv1.ClusterRole{
		ObjectMeta: metav1.ObjectMeta{Name: "unlisted-super-role"},
		Rules: []rbacv1.PolicyRule{
			{APIGroups: []string{""}, Resources: []string{"secrets"}, Verbs: []string{"*"}},
		},
	}
	if err := adminClient.Create(ctx, unlistedCR); err != nil {
		t.Fatalf("create unlisted ClusterRole: %v", err)
	}
	// Create one of the allowed jita-* ClusterRoles so we can verify bind works.
	allowedCR := &rbacv1.ClusterRole{
		ObjectMeta: metav1.ObjectMeta{Name: "jita-secrets-reader"},
		Rules: []rbacv1.PolicyRule{
			{APIGroups: []string{""}, Resources: []string{"secrets"}, Verbs: []string{"get", "list"}},
		},
	}
	if err := adminClient.Create(ctx, allowedCR); err != nil {
		t.Fatalf("create allowed ClusterRole: %v", err)
	}

	devboxClient := impersonatedClient(t, cfg, scheme, "system:serviceaccount:devbox:devbox", "system:serviceaccounts", "system:serviceaccounts:devbox")
	ctrlClient := impersonatedClient(t, cfg, scheme, "system:serviceaccount:jita:jita-controller", "system:serviceaccounts", "system:serviceaccounts:jita")

	// Devbox can create, get, list, and patch AccessRequests in jita.
	ar := &v1alpha1.AccessRequest{
		ObjectMeta: metav1.ObjectMeta{GenerateName: "rbac-", Namespace: "jita"},
		Spec: v1alpha1.AccessRequestSpec{
			Role:      "secrets-reader",
			Namespace: "app",
			Duration:  dur(15 * time.Minute),
			Reason:    "rbac test",
		},
	}
	if err := devboxClient.Create(ctx, ar); err != nil {
		t.Fatalf("devbox should be able to create AccessRequest in jita: %v", err)
	}

	// Devbox CANNOT write status.
	statusAttempt := ar.DeepCopy()
	statusAttempt.Status.Phase = v1alpha1.PhaseApproved
	statusAttempt.Status.ApprovedBy = "dennis"
	if err := devboxClient.Status().Update(ctx, statusAttempt); !apierrors.IsForbidden(err) {
		t.Fatalf("expected Forbidden on devbox status update, got %v", err)
	}

	// Devbox CANNOT delete AccessRequests.
	if err := devboxClient.Delete(ctx, ar.DeepCopy()); !apierrors.IsForbidden(err) {
		t.Fatalf("expected Forbidden on devbox delete, got %v", err)
	}

	// Devbox CANNOT create AccessRequests outside namespace jita.
	wrongNS := &v1alpha1.AccessRequest{
		ObjectMeta: metav1.ObjectMeta{GenerateName: "wrong-", Namespace: "app"},
		Spec:       ar.Spec,
	}
	if err := devboxClient.Create(ctx, wrongNS); !apierrors.IsForbidden(err) {
		t.Fatalf("expected Forbidden on devbox create in app namespace, got %v", err)
	}

	// Devbox CAN patch spec.released=true.
	if err := devboxClient.Patch(ctx, ar.DeepCopy(), client.RawPatch(types.MergePatchType, []byte(`{"spec":{"released":true}}`))); err != nil {
		t.Fatalf("devbox should be able to patch spec.released: %v", err)
	}

	// Controller CAN read Catalog and update AccessRequest status, but CANNOT update AccessRequest spec/finalizers.
	var catCheck v1alpha1.Catalog
	if err := ctrlClient.Get(ctx, types.NamespacedName{Name: "default"}, &catCheck); err != nil {
		t.Fatalf("controller should be able to read default Catalog: %v", err)
	}
	var arForCtrl v1alpha1.AccessRequest
	if err := ctrlClient.Get(ctx, types.NamespacedName{Namespace: "jita", Name: ar.Name}, &arForCtrl); err != nil {
		t.Fatalf("controller should be able to read AccessRequest: %v", err)
	}
	arForCtrl.Status.Phase = v1alpha1.PhaseReleased
	if err := ctrlClient.Status().Update(ctx, &arForCtrl); err != nil {
		t.Fatalf("controller should be able to update AccessRequest status: %v", err)
	}
	arForCtrl.Finalizers = []string{"jita.axolotl.cloud/test"}
	if err := ctrlClient.Update(ctx, &arForCtrl); !apierrors.IsForbidden(err) {
		t.Fatalf("expected Forbidden on controller spec/finalizer update, got %v", err)
	}

	// Controller CAN bind listed ClusterRole jita-secrets-reader, and delete it.
	goodRB := &rbacv1.RoleBinding{
		ObjectMeta: metav1.ObjectMeta{Name: "jita-secrets-reader-12345678", Namespace: "app"},
		RoleRef:    rbacv1.RoleRef{APIGroup: rbacv1.GroupName, Kind: "ClusterRole", Name: "jita-secrets-reader"},
		Subjects:   []rbacv1.Subject{{Kind: "ServiceAccount", Name: "devbox", Namespace: "devbox"}},
	}
	if err := ctrlClient.Create(ctx, goodRB); err != nil {
		t.Fatalf("controller should be able to bind jita-secrets-reader: %v", err)
	}
	if err := ctrlClient.Delete(ctx, goodRB); err != nil {
		t.Fatalf("controller should be able to delete RoleBinding: %v", err)
	}

	// Controller CANNOT bind an unlisted ClusterRole (privilege escalation prevention).
	badRB := &rbacv1.RoleBinding{
		ObjectMeta: metav1.ObjectMeta{Name: "jita-evil-12345678", Namespace: "app"},
		RoleRef:    rbacv1.RoleRef{APIGroup: rbacv1.GroupName, Kind: "ClusterRole", Name: "unlisted-super-role"},
		Subjects:   []rbacv1.Subject{{Kind: "ServiceAccount", Name: "devbox", Namespace: "devbox"}},
	}
	if err := ctrlClient.Create(ctx, badRB); !apierrors.IsForbidden(err) {
		t.Fatalf("expected Forbidden when controller tries to bind unlisted ClusterRole, got %v", err)
	}
}
