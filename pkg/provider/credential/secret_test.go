package credential

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	rbacv1 "k8s.io/api/rbac/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/rest"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/envtest"

	"github.com/axolotlcloud/jita/api/v1alpha1"
	"github.com/axolotlcloud/jita/pkg/provider"
)

func TestSecretName(t *testing.T) {
	a := SecretName("talos", "uid-1")
	b := SecretName("talos", "uid-1")
	c := SecretName("talos", "uid-2")
	d := SecretName("other.provider", "uid-1")

	if a != b {
		t.Fatalf("SecretName not deterministic: %q vs %q", a, b)
	}
	if a == c || a == d {
		t.Fatalf("SecretName collided: %q %q %q", a, c, d)
	}
	if !strings.HasPrefix(a, "jita-cred-talos-") {
		t.Fatalf("unexpected prefix: %q", a)
	}
	if strings.Contains(d, ".") {
		t.Fatalf("expected dots sanitized in %q", d)
	}
	longName := SecretName(strings.Repeat("a", 63), "uid-long")
	if len(longName) > 63 {
		t.Fatalf("SecretName length %d exceeds 63: %q", len(longName), longName)
	}
}

func TestOwnedBy(t *testing.T) {
	req := &v1alpha1.AccessRequest{
		ObjectMeta: metav1.ObjectMeta{
			Name:      "talos-abc",
			Namespace: "jita",
			UID:       "uid-123",
		},
	}
	good := map[string]string{
		LabelManagedBy:        ManagedByValue,
		LabelCredential:       "true",
		LabelProvider:         "talos",
		LabelRequest:          "talos-abc",
		LabelRequestNamespace: "jita",
		LabelRequestUID:       "uid-123",
	}
	if !OwnedBy(good, req, "talos") {
		t.Fatal("expected OwnedBy true for matching labels")
	}
	if OwnedBy(good, req, "other") {
		t.Fatal("expected OwnedBy false for mismatched provider")
	}
	wrongUID := mapsClone(good)
	wrongUID[LabelRequestUID] = "uid-999"
	if OwnedBy(wrongUID, req, "talos") {
		t.Fatal("expected OwnedBy false for mismatched UID")
	}
	noCred := mapsClone(good)
	delete(noCred, LabelCredential)
	if OwnedBy(noCred, req, "talos") {
		t.Fatal("expected OwnedBy false without credential label")
	}
}

func mapsClone(m map[string]string) map[string]string {
	out := make(map[string]string, len(m))
	for k, v := range m {
		out[k] = v
	}
	return out
}

func TestSecretStoreEnvtest(t *testing.T) {
	env := &envtest.Environment{}
	cfg, err := env.Start()
	if err != nil {
		t.Fatalf("start envtest: %v (set KUBEBUILDER_ASSETS via setup-envtest)", err)
	}
	t.Cleanup(func() { _ = env.Stop() })

	scheme := runtime.NewScheme()
	if err := corev1.AddToScheme(scheme); err != nil {
		t.Fatal(err)
	}
	if err := rbacv1.AddToScheme(scheme); err != nil {
		t.Fatal(err)
	}
	if err := v1alpha1.AddToScheme(scheme); err != nil {
		t.Fatal(err)
	}

	adminClient, err := client.New(cfg, client.Options{Scheme: scheme})
	if err != nil {
		t.Fatalf("create admin client: %v", err)
	}
	ctx := context.Background()

	for _, ns := range []string{"agents", "forbidden-ns"} {
		if err := adminClient.Create(ctx, &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: ns}}); err != nil {
			t.Fatalf("create namespace %s: %v", ns, err)
		}
	}
	for _, sa := range []string{"agent-a", "agent-b"} {
		if err := adminClient.Create(ctx, &corev1.ServiceAccount{ObjectMeta: metav1.ObjectMeta{Name: sa, Namespace: "agents"}}); err != nil {
			t.Fatalf("create sa %s: %v", sa, err)
		}
	}
	// Pre-existing unrelated secret in the same namespace to verify RBAC isolation.
	otherSecret := &corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{Name: "unrelated-secret", Namespace: "agents"},
		Data:       map[string][]byte{"token": []byte("do-not-read")},
	}
	if err := adminClient.Create(ctx, otherSecret); err != nil {
		t.Fatalf("create unrelated secret: %v", err)
	}

	store := &SecretStore{
		ProviderName: "talos",
		Client:       adminClient,
		APIReader:    adminClient,
		Namespaces:   []string{"agents"},
	}

	req := &v1alpha1.AccessRequest{
		ObjectMeta: metav1.ObjectMeta{
			Name:      "talos-read-1",
			Namespace: "jita",
			UID:       "req-uid-1",
		},
		Spec: v1alpha1.AccessRequestSpec{
			Requester: v1alpha1.ServiceAccountReference{Namespace: "agents", Name: "agent-a"},
			Grant:     "talos-reader",
			Reason:    "check node health",
		},
	}
	gctx := provider.GrantContext{
		Request:   req,
		Requester: req.Spec.Requester,
		ExpiresAt: time.Now().UTC().Add(15 * time.Minute),
	}

	// Ensure rejects disallowed namespace as permanent.
	badReq := req.DeepCopy()
	badReq.Spec.Requester.Namespace = "forbidden-ns"
	badCtx := gctx
	badCtx.Request = badReq
	badCtx.Requester = badReq.Spec.Requester
	if err := store.Ensure(ctx, badCtx, map[string][]byte{"talosconfig": []byte("cfg")}); !errors.Is(err, provider.ErrPermanent) {
		t.Fatalf("expected ErrPermanent for disallowed namespace, got %v", err)
	}

	// Ensure creates Secret, Role, RoleBinding and is idempotent.
	if err := store.Ensure(ctx, gctx, map[string][]byte{"talosconfig": []byte("secret-payload")}); err != nil {
		t.Fatalf("Ensure failed: %v", err)
	}
	if err := store.Ensure(ctx, gctx, map[string][]byte{"talosconfig": []byte("secret-payload")}); err != nil {
		t.Fatalf("idempotent Ensure failed: %v", err)
	}

	ref := store.CredentialRef(req, "talosconfig", "TALOSCONFIG")
	key := types.NamespacedName{Namespace: ref.SecretRef.Namespace, Name: ref.SecretRef.Name}

	var sec corev1.Secret
	if err := adminClient.Get(ctx, key, &sec); err != nil {
		t.Fatalf("get credential secret: %v", err)
	}
	if sec.Immutable == nil || !*sec.Immutable {
		t.Fatalf("expected immutable Secret, got %v", sec.Immutable)
	}
	if !OwnedBy(sec.Labels, req, "talos") {
		t.Fatalf("secret labels %v not owned by req", sec.Labels)
	}

	active, err := store.IsActive(ctx, gctx, "talosconfig")
	if err != nil || !active {
		t.Fatalf("IsActive = (%v, %v), want (true, nil)", active, err)
	}

	// Real RBAC checks with impersonated ServiceAccounts.
	impersonate := func(sa string) client.Client {
		icfg := rest.CopyConfig(cfg)
		icfg.Impersonate = rest.ImpersonationConfig{
			UserName: "system:serviceaccount:agents:" + sa,
			Groups:   []string{"system:serviceaccounts", "system:serviceaccounts:agents", "system:authenticated"},
		}
		c, err := client.New(icfg, client.Options{Scheme: scheme})
		if err != nil {
			t.Fatalf("impersonate %s: %v", sa, err)
		}
		return c
	}

	agentAClient := impersonate("agent-a")
	agentBClient := impersonate("agent-b")

	// agent-a can get its own credential Secret.
	var got corev1.Secret
	if err := agentAClient.Get(ctx, key, &got); err != nil {
		t.Fatalf("agent-a get own credential secret: %v", err)
	}
	if string(got.Data["talosconfig"]) != "secret-payload" {
		t.Fatalf("payload = %q, want secret-payload", string(got.Data["talosconfig"]))
	}

	// agent-a cannot list secrets, read another secret, or delete its credential secret.
	var secList corev1.SecretList
	if err := agentAClient.List(ctx, &secList, client.InNamespace("agents")); !apierrors.IsForbidden(err) {
		t.Fatalf("expected agent-a list secrets Forbidden, got %v", err)
	}
	if err := agentAClient.Get(ctx, types.NamespacedName{Namespace: "agents", Name: "unrelated-secret"}, &corev1.Secret{}); !apierrors.IsForbidden(err) {
		t.Fatalf("expected agent-a get unrelated secret Forbidden, got %v", err)
	}
	if err := agentAClient.Delete(ctx, &got); !apierrors.IsForbidden(err) {
		t.Fatalf("expected agent-a delete credential secret Forbidden, got %v", err)
	}

	// agent-b in the same namespace cannot read agent-a's credential Secret.
	if err := agentBClient.Get(ctx, key, &corev1.Secret{}); !apierrors.IsForbidden(err) {
		t.Fatalf("expected agent-b get agent-a credential secret Forbidden, got %v", err)
	}

	// Tampering with RoleBinding subjects triggers ErrGrantChanged in IsActive.
	var rb rbacv1.RoleBinding
	if err := adminClient.Get(ctx, key, &rb); err != nil {
		t.Fatalf("get RoleBinding: %v", err)
	}
	rb.Subjects = append(rb.Subjects, rbacv1.Subject{
		Kind: rbacv1.ServiceAccountKind, Name: "agent-b", Namespace: "agents",
	})
	if err := adminClient.Update(ctx, &rb); err != nil {
		t.Fatalf("tamper RoleBinding: %v", err)
	}
	if active, err := store.IsActive(ctx, gctx, "talosconfig"); active || !errors.Is(err, provider.ErrGrantChanged) {
		t.Fatalf("IsActive after RoleBinding tamper = (%v, %v), want (false, ErrGrantChanged)", active, err)
	}

	// Delete removes RoleBinding, Role, and Secret, and agent-a loses access.
	if err := store.Delete(ctx, req); err != nil {
		t.Fatalf("Delete failed: %v", err)
	}
	if err := agentAClient.Get(ctx, key, &corev1.Secret{}); !apierrors.IsForbidden(err) {
		t.Fatalf("expected agent-a Forbidden after Delete, got %v", err)
	}
	for _, obj := range []client.Object{&rbacv1.RoleBinding{}, &rbacv1.Role{}, &corev1.Secret{}} {
		if err := adminClient.Get(ctx, key, obj); !apierrors.IsNotFound(err) {
			t.Fatalf("expected %T NotFound after Delete, got %v", obj, err)
		}
	}
	if active, err := store.IsActive(ctx, gctx, "talosconfig"); err != nil || active {
		t.Fatalf("IsActive after Delete = (%v, %v), want (false, nil)", active, err)
	}

	// CleanupOrphans deletes older UIDs for the same request name/namespace while keeping the live UID.
	oldReq := req.DeepCopy()
	oldReq.UID = "req-uid-old"
	oldCtx := gctx
	oldCtx.Request = oldReq
	if err := store.Ensure(ctx, oldCtx, map[string][]byte{"talosconfig": []byte("old")}); err != nil {
		t.Fatalf("Ensure old failed: %v", err)
	}
	if err := store.Ensure(ctx, gctx, map[string][]byte{"talosconfig": []byte("new")}); err != nil {
		t.Fatalf("Ensure new failed: %v", err)
	}
	if err := store.CleanupOrphans(ctx, types.NamespacedName{Namespace: req.Namespace, Name: req.Name}, req.UID); err != nil {
		t.Fatalf("CleanupOrphans failed: %v", err)
	}
	oldKey := types.NamespacedName{Namespace: "agents", Name: SecretName("talos", oldReq.UID)}
	if err := adminClient.Get(ctx, oldKey, &corev1.Secret{}); !apierrors.IsNotFound(err) {
		t.Fatalf("expected orphan secret deleted, got %v", err)
	}
	if err := adminClient.Get(ctx, key, &corev1.Secret{}); err != nil {
		t.Fatalf("expected current secret preserved, got %v", err)
	}
	if err := store.Delete(ctx, req); err != nil {
		t.Fatalf("final Delete failed: %v", err)
	}

	// Delete must not remove an unowned Secret that happens to share the name.
	unowned := &corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{Name: key.Name, Namespace: key.Namespace},
		Data:       map[string][]byte{"k": []byte("v")},
	}
	if err := adminClient.Create(ctx, unowned); err != nil {
		t.Fatalf("create unowned secret: %v", err)
	}
	if err := store.Delete(ctx, req); err != nil {
		t.Fatalf("Delete with unowned secret failed: %v", err)
	}
	if err := adminClient.Get(ctx, key, &corev1.Secret{}); err != nil {
		t.Fatalf("unowned secret should not have been deleted: %v", err)
	}
}
