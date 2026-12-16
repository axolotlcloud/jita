package credential

import (
	"context"
	"errors"
	"fmt"
	"reflect"
	"strings"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	rbacv1 "k8s.io/api/rbac/v1"
	apiextensionsv1 "k8s.io/apiextensions-apiserver/pkg/apis/apiextensions/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/labels"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/apimachinery/pkg/util/wait"
	"k8s.io/client-go/rest"
	"sigs.k8s.io/controller-runtime/pkg/cache"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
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

	for _, ns := range []string{"agents", "other-allowed-ns", "forbidden-ns", "jita-system"} {
		if err := adminClient.Create(ctx, &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: ns}}); err != nil {
			t.Fatalf("create namespace %s: %v", ns, err)
		}
	}
	for _, sa := range []string{"agent-a", "agent-b"} {
		if err := adminClient.Create(ctx, &corev1.ServiceAccount{ObjectMeta: metav1.ObjectMeta{Name: sa, Namespace: "agents"}}); err != nil {
			t.Fatalf("create sa %s: %v", sa, err)
		}
	}
	if err := adminClient.Create(ctx, &corev1.ServiceAccount{ObjectMeta: metav1.ObjectMeta{Name: "cred-provider", Namespace: "jita-system"}}); err != nil {
		t.Fatalf("create provider sa: %v", err)
	}
	// Grant the provider ServiceAccount ONLY minimal namespaced RBAC in allowed
	// namespaces (no cluster-admin, no permissions in "forbidden-ns") so tests
	// exercise real RBAC privilege-escalation checks when creating Roles/RoleBindings.
	for _, ns := range []string{"agents", "other-allowed-ns"} {
		providerRole := &rbacv1.Role{
			ObjectMeta: metav1.ObjectMeta{Name: "jita-cred-provider", Namespace: ns},
			Rules: []rbacv1.PolicyRule{
				{APIGroups: []string{""}, Resources: []string{"secrets"}, Verbs: []string{"get", "list", "watch", "create", "delete"}},
				{APIGroups: []string{"rbac.authorization.k8s.io"}, Resources: []string{"roles", "rolebindings"}, Verbs: []string{"get", "list", "watch", "create", "delete"}},
			},
		}
		if err := adminClient.Create(ctx, providerRole); err != nil {
			t.Fatalf("create provider role in %s: %v", ns, err)
		}
		providerRB := &rbacv1.RoleBinding{
			ObjectMeta: metav1.ObjectMeta{Name: "jita-cred-provider", Namespace: ns},
			RoleRef:    rbacv1.RoleRef{APIGroup: rbacv1.GroupName, Kind: "Role", Name: providerRole.Name},
			Subjects:   []rbacv1.Subject{{Kind: rbacv1.ServiceAccountKind, Name: "cred-provider", Namespace: "jita-system"}},
		}
		if err := adminClient.Create(ctx, providerRB); err != nil {
			t.Fatalf("create provider rolebinding in %s: %v", ns, err)
		}
	}

	providerCfg := rest.CopyConfig(cfg)
	providerCfg.Impersonate = rest.ImpersonationConfig{
		UserName: "system:serviceaccount:jita-system:cred-provider",
		Groups:   []string{"system:serviceaccounts", "system:serviceaccounts:jita-system", "system:authenticated"},
	}
	providerClient, err := client.New(providerCfg, client.Options{Scheme: scheme})
	if err != nil {
		t.Fatalf("create provider client: %v", err)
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
		Client:       providerClient,
		APIReader:    providerClient,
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
	if err := waitForForbidden(ctx, func(pollCtx context.Context) error {
		return agentAClient.Get(pollCtx, key, &corev1.Secret{})
	}); err != nil {
		t.Fatalf("expected agent-a Forbidden after Delete: %v", err)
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
	if err := adminClient.Delete(ctx, unowned); err != nil {
		t.Fatalf("cleanup unowned secret: %v", err)
	}

	// Partial provisioning drift: immutable Secret reuse must fail closed and
	// delete the stale Secret if ExpiresAt is shortened or Grant.Config changes.
	cfgCtx := gctx
	cfgCtx.Grant = v1alpha1.CatalogGrant{
		Name:     "talos-reader",
		Provider: "talos",
		Target:   v1alpha1.TargetNone,
		Config:   &apiextensionsv1.JSON{Raw: []byte(`{"roles":["os:operator"]}`)},
	}
	cfgCtx.ExpiresAt = time.Now().UTC().Truncate(time.Second).Add(30 * time.Minute)
	if err := store.Ensure(ctx, cfgCtx, map[string][]byte{"talosconfig": []byte("wide-or-long")}); err != nil {
		t.Fatalf("initial Ensure with config failed: %v", err)
	}

	// IsActive rejects shortened expiry or narrowed config as ErrGrantChanged.
	shorterCtx := cfgCtx
	shorterCtx.ExpiresAt = cfgCtx.ExpiresAt.Add(-15 * time.Minute)
	if active, err := store.IsActive(ctx, shorterCtx, "talosconfig"); active || !errors.Is(err, provider.ErrGrantChanged) {
		t.Fatalf("IsActive with shorter expiry = (%v, %v), want (false, ErrGrantChanged)", active, err)
	}
	narrowerCtx := cfgCtx
	narrowerCtx.Grant.Config = &apiextensionsv1.JSON{Raw: []byte(`{"roles":["os:reader"]}`)}
	if active, err := store.IsActive(ctx, narrowerCtx, "talosconfig"); active || !errors.Is(err, provider.ErrGrantChanged) {
		t.Fatalf("IsActive with narrowed config = (%v, %v), want (false, ErrGrantChanged)", active, err)
	}

	// Simulate partial provisioning (only Secret left) followed by shorter expiry:
	// Ensure must delete the stale Secret and fail closed with ErrPermanent.
	if err := store.Ensure(ctx, shorterCtx, map[string][]byte{"talosconfig": []byte("shorter")}); !errors.Is(err, provider.ErrPermanent) {
		t.Fatalf("Ensure with shorter expiry on existing Secret = %v, want ErrPermanent", err)
	}
	if err := adminClient.Get(ctx, key, &corev1.Secret{}); !apierrors.IsNotFound(err) {
		t.Fatalf("expected stale Secret deleted on shorter-expiry reuse failure, got %v", err)
	}

	// Repeat for narrowed config after partial provisioning.
	if err := store.Ensure(ctx, cfgCtx, map[string][]byte{"talosconfig": []byte("wide")}); err != nil {
		t.Fatalf("Ensure wide failed: %v", err)
	}
	if err := store.Ensure(ctx, narrowerCtx, map[string][]byte{"talosconfig": []byte("narrow")}); !errors.Is(err, provider.ErrPermanent) {
		t.Fatalf("Ensure with narrowed config on existing Secret = %v, want ErrPermanent", err)
	}
	if err := adminClient.Get(ctx, key, &corev1.Secret{}); !apierrors.IsNotFound(err) {
		t.Fatalf("expected stale Secret deleted on narrowed-config reuse failure, got %v", err)
	}

	// Draining a retired namespace: moving "agents" from Namespaces into
	// CleanupNamespaces flags active grants as ErrGrantChanged while Delete
	// still removes objects in "agents" until VerifyDrained confirms zero left.
	if err := store.Ensure(ctx, cfgCtx, map[string][]byte{"talosconfig": []byte("active")}); err != nil {
		t.Fatalf("Ensure before namespace narrowing failed: %v", err)
	}
	narrowedStore := &SecretStore{
		ProviderName:      "talos",
		Client:            providerClient,
		APIReader:         providerClient,
		Namespaces:        []string{"other-allowed-ns"},
		CleanupNamespaces: []string{"agents"},
	}
	if active, err := narrowedStore.IsActive(ctx, cfgCtx, "talosconfig"); active || !errors.Is(err, provider.ErrGrantChanged) {
		t.Fatalf("IsActive after namespace narrowed = (%v, %v), want (false, ErrGrantChanged)", active, err)
	}
	if err := narrowedStore.Delete(ctx, req); err != nil {
		t.Fatalf("Delete while draining retired namespace failed: %v", err)
	}
	for _, obj := range []client.Object{&rbacv1.RoleBinding{}, &rbacv1.Role{}, &corev1.Secret{}} {
		if err := adminClient.Get(ctx, key, obj); !apierrors.IsNotFound(err) {
			t.Fatalf("expected %T deleted while draining retired namespace, got %v", obj, err)
		}
	}
	if err := narrowedStore.VerifyDrained(ctx, "agents"); err != nil {
		t.Fatalf("VerifyDrained after draining Delete failed: %v", err)
	}

	// RBAC cleanup failure must still delete the Secret payload and surface the error.
	if err := store.Ensure(ctx, cfgCtx, map[string][]byte{"talosconfig": []byte("payload-must-die")}); err != nil {
		t.Fatalf("Ensure before rbac-fail delete failed: %v", err)
	}
	rbacFailErr := errors.New("injected rolebinding delete failure")
	failingStore := &SecretStore{
		ProviderName: "talos",
		Client:       &failRBDeleteClient{Client: providerClient, err: rbacFailErr},
		APIReader:    providerClient,
		Namespaces:   []string{"agents"},
	}
	if err := failingStore.Delete(ctx, req); !errors.Is(err, rbacFailErr) {
		t.Fatalf("Delete with failing RBAC delete = %v, want %v", err, rbacFailErr)
	}
	if err := adminClient.Get(ctx, key, &corev1.Secret{}); !apierrors.IsNotFound(err) {
		t.Fatalf("expected Secret payload deleted despite RoleBinding delete failure, got %v", err)
	}
	// Clean up remaining RBAC objects with real client.
	if err := store.Delete(ctx, req); err != nil {
		t.Fatalf("cleanup after rbac-fail test: %v", err)
	}

	// Large integer precision in grantFingerprint: distinct 64-bit integers that
	// collapse under float64 must NOT share a fingerprint or reuse a Secret.
	intCtxA := cfgCtx
	intCtxA.Grant.Config = &apiextensionsv1.JSON{Raw: []byte(`{"accountId":9007199254740992}`)}
	intCtxB := cfgCtx
	intCtxB.Grant.Config = &apiextensionsv1.JSON{Raw: []byte(`{"accountId":9007199254740993}`)}
	if grantFingerprint(intCtxA) == grantFingerprint(intCtxB) {
		t.Fatal("expected distinct grantFingerprint for 9007199254740992 vs 9007199254740993")
	}
	if err := store.Stage(ctx, intCtxA, map[string][]byte{"talosconfig": []byte("acct-a")}); err != nil {
		t.Fatalf("Stage intCtxA failed: %v", err)
	}
	if err := store.Stage(ctx, intCtxB, map[string][]byte{"talosconfig": []byte("acct-b")}); !errors.Is(err, provider.ErrPermanent) {
		t.Fatalf("Stage intCtxB reusing intCtxA Secret = %v, want ErrPermanent", err)
	}
	if err := adminClient.Get(ctx, key, &corev1.Secret{}); !apierrors.IsNotFound(err) {
		t.Fatalf("expected stale intCtxA Secret deleted on precision mismatch, got %v", err)
	}

	// CleanupNamespaces retains watches/orphan sweep across restart even after
	// the AccessRequest is gone while forbidding new deliveries.
	if err := store.Ensure(ctx, cfgCtx, map[string][]byte{"talosconfig": []byte("orphan-after-restart")}); err != nil {
		t.Fatalf("Ensure before restart failed: %v", err)
	}
	drainingStore := &SecretStore{
		ProviderName:      "talos",
		Client:            providerClient,
		APIReader:         providerClient,
		Namespaces:        []string{"other-allowed-ns"},
		CleanupNamespaces: []string{"agents"},
	}
	if err := drainingStore.ValidateNamespace("agents"); err == nil {
		t.Fatal("expected retired namespace in CleanupNamespaces to reject new deliveries")
	}
	if err := drainingStore.VerifyDrained(ctx, "agents"); err == nil {
		t.Fatal("expected VerifyDrained to report remaining objects before orphan cleanup")
	}
	cacheOpts := cache.Options{}
	drainingStore.ConfigureCache(&cacheOpts)
	for _, obj := range []client.Object{&corev1.Secret{}, &rbacv1.Role{}, &rbacv1.RoleBinding{}} {
		var found cache.ByObject
		for k, v := range cacheOpts.ByObject {
			if reflect.TypeOf(k) == reflect.TypeOf(obj) {
				found = v
			}
		}
		if _, ok := found.Namespaces["agents"]; !ok {
			t.Fatalf("expected CleanupNamespaces entry 'agents' in cache config for %T", obj)
		}
	}
	// Request is already deleted (keep == ""): CleanupOrphans sweeps the retired namespace.
	if err := drainingStore.CleanupOrphans(ctx, types.NamespacedName{Namespace: "jita", Name: req.Name}, ""); err != nil {
		t.Fatalf("CleanupOrphans on CleanupNamespaces failed: %v", err)
	}
	if err := drainingStore.VerifyDrained(ctx, "agents"); err != nil {
		t.Fatalf("VerifyDrained after CleanupOrphans failed: %v", err)
	}

	// Retiring the LAST delivery namespace (Namespaces empty, CleanupNamespaces non-empty)
	// must enter cleanup-only mode — NEVER falling back to cluster-wide delivery or list.
	if err := store.Ensure(ctx, cfgCtx, map[string][]byte{"talosconfig": []byte("last-ns-orphan")}); err != nil {
		t.Fatalf("Ensure before last-namespace retirement failed: %v", err)
	}
	cleanupOnlyStore := &SecretStore{
		ProviderName:      "talos",
		Client:            providerClient, // strictly namespaced RBAC in "agents" only!
		APIReader:         providerClient,
		Namespaces:        nil,
		CleanupNamespaces: []string{"agents"},
	}
	for _, ns := range []string{"agents", "other-allowed-ns", "default"} {
		if err := cleanupOnlyStore.ValidateNamespace(ns); err == nil {
			t.Fatalf("cleanup-only store must reject new delivery to %q", ns)
		}
	}
	cleanupCacheOpts := cache.Options{}
	cleanupOnlyStore.ConfigureCache(&cleanupCacheOpts)
	for _, obj := range []client.Object{&corev1.Secret{}, &rbacv1.Role{}, &rbacv1.RoleBinding{}} {
		var found cache.ByObject
		for k, v := range cleanupCacheOpts.ByObject {
			if reflect.TypeOf(k) == reflect.TypeOf(obj) {
				found = v
			}
		}
		if len(found.Namespaces) != 1 {
			t.Fatalf("cleanup-only store must scope %T cache to [agents], got %v", obj, found.Namespaces)
		}
		if _, ok := found.Namespaces["agents"]; !ok {
			t.Fatalf("cleanup-only store missing agents in %T cache: %v", obj, found.Namespaces)
		}
	}
	// Under namespaced-only RBAC, CleanupOrphans must sweep only "agents" and succeed.
	if err := cleanupOnlyStore.CleanupOrphans(ctx, types.NamespacedName{Namespace: "jita", Name: req.Name}, ""); err != nil {
		t.Fatalf("cleanup-only CleanupOrphans under namespaced RBAC failed: %v", err)
	}
	if err := cleanupOnlyStore.VerifyDrained(ctx, "agents"); err != nil {
		t.Fatalf("VerifyDrained after cleanup-only sweep failed: %v", err)
	}

	// Explicit RestrictNamespaces with empty delivery and cleanup lists denies all
	// deliveries and registers no cluster-wide cache selectors.
	denyAllStore := &SecretStore{
		ProviderName:       "talos",
		Client:             providerClient,
		APIReader:          providerClient,
		RestrictNamespaces: true,
	}
	if err := denyAllStore.ValidateNamespace("agents"); err == nil {
		t.Fatal("deny-all store must reject delivery")
	}
	denyAllCache := cache.Options{}
	denyAllStore.ConfigureCache(&denyAllCache)
	if len(denyAllCache.ByObject) != 0 {
		t.Fatalf("deny-all store must not register cluster-wide cache entries, got %d", len(denyAllCache.ByObject))
	}
	if err := denyAllStore.CleanupOrphans(ctx, types.NamespacedName{Namespace: "jita", Name: req.Name}, ""); err != nil {
		t.Fatalf("deny-all CleanupOrphans failed: %v", err)
	}

	// PreparePublish must reject a staged Secret when CatalogGeneration or
	// CatalogUID changed between Stage and PreparePublish, deleting the stale
	// Secret fail-closed without creating a RoleBinding.
	genCtx1 := cfgCtx
	genCtx1.CatalogUID = "cat-uid-1"
	genCtx1.CatalogGeneration = 4
	if err := store.Stage(ctx, genCtx1, map[string][]byte{"talosconfig": []byte("gen-4")}); err != nil {
		t.Fatalf("Stage gen 4 failed: %v", err)
	}
	genCtx2 := genCtx1
	genCtx2.CatalogGeneration = 5
	if err := store.PreparePublish(ctx, genCtx2, "talosconfig"); !errors.Is(err, provider.ErrPermanent) {
		t.Fatalf("PreparePublish with mismatched CatalogGeneration = %v, want ErrPermanent", err)
	}
	if err := adminClient.Get(ctx, key, &corev1.Secret{}); !apierrors.IsNotFound(err) {
		t.Fatalf("expected stale Secret deleted on CatalogGeneration mismatch, got %v", err)
	}

	if err := store.Stage(ctx, genCtx1, map[string][]byte{"talosconfig": []byte("uid-1")}); err != nil {
		t.Fatalf("Stage uid-1 failed: %v", err)
	}
	uidCtx2 := genCtx1
	uidCtx2.CatalogUID = "cat-uid-2" // same generation, recreated catalog UID
	if err := store.PreparePublish(ctx, uidCtx2, "talosconfig"); !errors.Is(err, provider.ErrPermanent) {
		t.Fatalf("PreparePublish with mismatched CatalogUID = %v, want ErrPermanent", err)
	}
	if err := adminClient.Get(ctx, key, &corev1.Secret{}); !apierrors.IsNotFound(err) {
		t.Fatalf("expected stale Secret deleted on CatalogUID mismatch, got %v", err)
	}

	// Unpublish withdraws only the RoleBinding (revoking requester read access)
	// while keeping the staged Secret and Role intact for retry.
	if err := store.Ensure(ctx, genCtx1, map[string][]byte{"talosconfig": []byte("unpublish-test")}); err != nil {
		t.Fatalf("Ensure for Unpublish test failed: %v", err)
	}
	if err := store.Unpublish(ctx, req); err != nil {
		t.Fatalf("Unpublish failed: %v", err)
	}
	if err := adminClient.Get(ctx, key, &rbacv1.RoleBinding{}); !apierrors.IsNotFound(err) {
		t.Fatalf("expected RoleBinding deleted by Unpublish, got %v", err)
	}
	if err := waitForForbidden(ctx, func(pollCtx context.Context) error {
		return agentAClient.Get(pollCtx, key, &corev1.Secret{})
	}); err != nil {
		t.Fatalf("expected agent-a Forbidden after Unpublish: %v", err)
	}
	if err := adminClient.Get(ctx, key, &corev1.Secret{}); err != nil {
		t.Fatalf("expected staged Secret preserved by Unpublish, got %v", err)
	}
	if err := adminClient.Get(ctx, key, &rbacv1.Role{}); err != nil {
		t.Fatalf("expected Role preserved by Unpublish, got %v", err)
	}
	if err := store.Delete(ctx, req); err != nil {
		t.Fatalf("Delete after Unpublish test failed: %v", err)
	}
	if err := store.VerifyDrained(ctx, "agents"); err != nil {
		t.Fatalf("VerifyDrained before RBAC drop failed: %v", err)
	}

	// After a verified drain, dropping the retired namespace from both Namespaces
	// and CleanupNamespaces and removing its provider RBAC must let Delete succeed
	// cleanly for retained terminal requests without retrying Forbidden forever.
	if err := adminClient.Delete(ctx, &rbacv1.RoleBinding{
		ObjectMeta: metav1.ObjectMeta{Name: "jita-cred-provider", Namespace: "agents"},
	}); err != nil {
		t.Fatalf("drop provider RoleBinding in retired namespace: %v", err)
	}
	// Sanity check: providerClient truly has no permissions in "agents" anymore.
	if err := waitForForbidden(ctx, func(pollCtx context.Context) error {
		return providerClient.List(pollCtx, &corev1.SecretList{}, client.InNamespace("agents"))
	}); err != nil {
		t.Fatalf("expected providerClient Forbidden in retired namespace after RBAC drop: %v", err)
	}
	retiredReq := req.DeepCopy()
	retiredReq.Status.Credential = store.CredentialRef(req, "talosconfig", "TALOSCONFIG")
	retiredStore := &SecretStore{
		ProviderName: "talos",
		Client:       providerClient,
		APIReader:    providerClient,
		Namespaces:   []string{"other-allowed-ns"},
	}
	if err := retiredStore.Delete(ctx, retiredReq); err != nil {
		t.Fatalf("Delete for retained terminal request in retired namespace returned error after drain/RBAC removal: %v", err)
	}
	if err := denyAllStore.Delete(ctx, retiredReq); err != nil {
		t.Fatalf("Delete in deny-all mode returned error after drain/RBAC removal: %v", err)
	}
}

type failRBDeleteClient struct {
	client.Client
	err error
}

func (f *failRBDeleteClient) Delete(ctx context.Context, obj client.Object, opts ...client.DeleteOption) error {
	if _, ok := obj.(*rbacv1.RoleBinding); ok {
		return f.err
	}
	return f.Client.Delete(ctx, obj, opts...)
}

// waitForForbidden polls fn until kube-apiserver's RBAC authorizer cache
// reflects a recently deleted RoleBinding and returns Forbidden.
func waitForForbidden(ctx context.Context, fn func(context.Context) error) error {
	var lastErr error
	if err := wait.PollUntilContextTimeout(ctx, 25*time.Millisecond, 5*time.Second, true, func(pollCtx context.Context) (bool, error) {
		err := fn(pollCtx)
		if apierrors.IsForbidden(err) {
			return true, nil
		}
		if err == nil || apierrors.IsNotFound(err) {
			lastErr = err
			return false, nil
		}
		return false, err
	}); err != nil {
		if lastErr != nil {
			return fmt.Errorf("timed out waiting for Forbidden (last error: %w): %w", lastErr, err)
		}
		return fmt.Errorf("timed out waiting for Forbidden (last error: <nil>): %w", err)
	}
	return nil
}

func TestConfigureCacheDeduplicatesByObject(t *testing.T) {
	countByType := func(m map[client.Object]cache.ByObject, target client.Object) (int, cache.ByObject) {
		want := reflect.TypeOf(target)
		n := 0
		var found cache.ByObject
		for k, v := range m {
			if reflect.TypeOf(k) == want {
				n++
				found = v
			}
		}
		return n, found
	}

	t.Run("cluster-wide RoleBinding before namespace-scoped SecretStore", func(t *testing.T) {
		opts := &cache.Options{
			ByObject: map[client.Object]cache.ByObject{
				&rbacv1.RoleBinding{}: {Label: labels.SelectorFromSet(labels.Set{LabelManagedBy: ManagedByValue})},
			},
		}
		s := &SecretStore{ProviderName: "talos", Namespaces: []string{"agents"}}
		s.ConfigureCache(opts)

		n, rbCfg := countByType(opts.ByObject, &rbacv1.RoleBinding{})
		if n != 1 {
			t.Fatalf("expected 1 RoleBinding ByObject entry, got %d", n)
		}
		if len(rbCfg.Namespaces) != 0 {
			t.Fatalf("expected cluster-wide RoleBinding entry preserved, got namespaces %v", rbCfg.Namespaces)
		}
		nSec, secCfg := countByType(opts.ByObject, &corev1.Secret{})
		if nSec != 1 || len(secCfg.Namespaces) != 1 {
			t.Fatalf("expected 1 namespace-scoped Secret entry, got count=%d ns=%v", nSec, secCfg.Namespaces)
		}
	})

	t.Run("two SecretStores merge namespaces without duplicate keys", func(t *testing.T) {
		opts := &cache.Options{}
		s1 := &SecretStore{ProviderName: "p1", Namespaces: []string{"ns-a"}}
		s2 := &SecretStore{ProviderName: "p2", Namespaces: []string{"ns-b"}}
		s1.ConfigureCache(opts)
		s2.ConfigureCache(opts)

		for _, obj := range []client.Object{&corev1.Secret{}, &rbacv1.Role{}, &rbacv1.RoleBinding{}} {
			n, cfg := countByType(opts.ByObject, obj)
			if n != 1 {
				t.Fatalf("expected 1 %T entry, got %d", obj, n)
			}
			if _, okA := cfg.Namespaces["ns-a"]; !okA {
				t.Fatalf("expected ns-a in %T namespaces: %v", obj, cfg.Namespaces)
			}
			if _, okB := cfg.Namespaces["ns-b"]; !okB {
				t.Fatalf("expected ns-b in %T namespaces: %v", obj, cfg.Namespaces)
			}
		}
	})
}

type stallingDeleteClient struct {
	client.Client
	stallRBGet    bool
	stallRBDelete bool
}

func (c *stallingDeleteClient) Get(ctx context.Context, key client.ObjectKey, obj client.Object, opts ...client.GetOption) error {
	if _, ok := obj.(*rbacv1.RoleBinding); ok && c.stallRBGet {
		<-ctx.Done()
		return ctx.Err()
	}
	return c.Client.Get(ctx, key, obj, opts...)
}

func (c *stallingDeleteClient) Delete(ctx context.Context, obj client.Object, opts ...client.DeleteOption) error {
	if _, ok := obj.(*rbacv1.RoleBinding); ok && c.stallRBDelete {
		<-ctx.Done()
		return ctx.Err()
	}
	return c.Client.Delete(ctx, obj, opts...)
}

func TestSecretStoreIsActiveBoundsStalledRBACWithoutCallerDeadline(t *testing.T) {
	origStep := defaultDeleteStepTimeout
	defaultDeleteStepTimeout = 50 * time.Millisecond
	t.Cleanup(func() { defaultDeleteStepTimeout = origStep })

	scheme := runtime.NewScheme()
	for _, add := range []func(*runtime.Scheme) error{corev1.AddToScheme, rbacv1.AddToScheme, v1alpha1.AddToScheme} {
		if err := add(scheme); err != nil {
			t.Fatal(err)
		}
	}
	rawFC := fake.NewClientBuilder().WithScheme(scheme).Build()
	ar := &v1alpha1.AccessRequest{
		ObjectMeta: metav1.ObjectMeta{
			Name:       "req-stalled-isactive",
			Namespace:  "jita",
			UID:        "uid-stalled-isactive",
			Generation: 1,
		},
		Spec: v1alpha1.AccessRequestSpec{
			Grant:        "reader",
			Requester:    v1alpha1.ServiceAccountReference{Namespace: "agents", Name: "bot"},
			RequesterUID: "sa-uid-1",
		},
	}
	gctx := provider.GrantContext{
		Request: ar,
		Grant: v1alpha1.CatalogGrant{
			Name:     "reader",
			Provider: "talos",
			Target:   v1alpha1.TargetNone,
		},
		Requester:         ar.Spec.Requester,
		ExpiresAt:         time.Date(2026, 12, 12, 12, 15, 0, 0, time.UTC),
		CatalogUID:        "cat-uid-1",
		CatalogGeneration: 1,
	}
	seedStore := SecretStore{ProviderName: "talos", Client: rawFC, APIReader: rawFC}
	if err := seedStore.Stage(context.Background(), gctx, map[string][]byte{"talosconfig": []byte("payload")}); err != nil {
		t.Fatalf("Stage: %v", err)
	}
	if err := seedStore.PreparePublish(context.Background(), gctx, "talosconfig"); err != nil {
		t.Fatalf("PreparePublish: %v", err)
	}
	if err := seedStore.Publish(context.Background(), gctx); err != nil {
		t.Fatalf("Publish: %v", err)
	}

	fc := &stallingDeleteClient{Client: rawFC, stallRBGet: true}
	store := SecretStore{ProviderName: "talos", Client: fc, APIReader: fc}
	_, err := store.IsActive(context.Background(), gctx, "talosconfig")
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("expected DeadlineExceeded from stalled RoleBinding GET with undated context, got %v", err)
	}
}

func TestSecretStoreDeleteBoundsStalledRBACWithoutCallerDeadline(t *testing.T) {
	origStep := defaultDeleteStepTimeout
	defaultDeleteStepTimeout = 50 * time.Millisecond
	t.Cleanup(func() { defaultDeleteStepTimeout = origStep })

	scheme := runtime.NewScheme()
	for _, add := range []func(*runtime.Scheme) error{corev1.AddToScheme, rbacv1.AddToScheme, v1alpha1.AddToScheme} {
		if err := add(scheme); err != nil {
			t.Fatal(err)
		}
	}
	rawFC := fake.NewClientBuilder().WithScheme(scheme).Build()
	ar := &v1alpha1.AccessRequest{
		ObjectMeta: metav1.ObjectMeta{
			Name:       "req-stalled",
			Namespace:  "jita",
			UID:        "uid-stalled-delete",
			Generation: 1,
		},
		Spec: v1alpha1.AccessRequestSpec{
			Grant:        "reader",
			Requester:    v1alpha1.ServiceAccountReference{Namespace: "agents", Name: "bot"},
			RequesterUID: "sa-uid-1",
		},
	}
	gctx := provider.GrantContext{
		Request: ar,
		Grant: v1alpha1.CatalogGrant{
			Name:     "reader",
			Provider: "talos",
			Target:   v1alpha1.TargetNone,
		},
		Requester:         ar.Spec.Requester,
		ExpiresAt:         time.Date(2026, 12, 12, 12, 15, 0, 0, time.UTC),
		CatalogUID:        "cat-uid-1",
		CatalogGeneration: 1,
	}
	seedStore := SecretStore{ProviderName: "talos", Client: rawFC, APIReader: rawFC}
	if err := seedStore.Stage(context.Background(), gctx, map[string][]byte{"talosconfig": []byte("payload")}); err != nil {
		t.Fatalf("Stage: %v", err)
	}
	if err := seedStore.PreparePublish(context.Background(), gctx, "talosconfig"); err != nil {
		t.Fatalf("PreparePublish: %v", err)
	}
	if err := seedStore.Publish(context.Background(), gctx); err != nil {
		t.Fatalf("Publish: %v", err)
	}

	fc := &stallingDeleteClient{Client: rawFC, stallRBDelete: true}
	store := SecretStore{ProviderName: "talos", Client: fc, APIReader: fc}
	err := store.Delete(context.Background(), ar)
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("expected DeadlineExceeded from stalled RoleBinding delete, got %v", err)
	}
	key := client.ObjectKey{Namespace: "agents", Name: SecretName("talos", ar.UID)}
	if err := rawFC.Get(context.Background(), key, &corev1.Secret{}); !apierrors.IsNotFound(err) {
		t.Fatalf("expected Secret payload deleted despite stalled RoleBinding delete with undated context, got %v", err)
	}
}
