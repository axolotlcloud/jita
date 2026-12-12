package cli

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	admissionv1 "k8s.io/api/admissionregistration/v1"
	corev1 "k8s.io/api/core/v1"
	rbacv1 "k8s.io/api/rbac/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/rest"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/builder"
	"sigs.k8s.io/controller-runtime/pkg/cache"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
	"sigs.k8s.io/controller-runtime/pkg/config"
	"sigs.k8s.io/controller-runtime/pkg/envtest"
	metricsserver "sigs.k8s.io/controller-runtime/pkg/metrics/server"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"

	"github.com/axolotlcloud/jita/api/v1alpha1"
	"github.com/axolotlcloud/jita/pkg/controller"
	"github.com/axolotlcloud/jita/pkg/provider"
	"github.com/axolotlcloud/jita/pkg/provider/credential"
)

func TestValidateCredentialKey(t *testing.T) {
	for _, good := range []string{"talosconfig", "kube.config", "token_v1-a"} {
		if err := validateCredentialKey(good); err != nil {
			t.Errorf("validateCredentialKey(%q) unexpected error: %v", good, err)
		}
	}
	for _, bad := range []string{"", ".", "..", "../escape", "dir/file", "a\\b", "has space", "bad\x00null"} {
		if err := validateCredentialKey(bad); err == nil {
			t.Errorf("validateCredentialKey(%q) expected error", bad)
		}
	}
}

func TestValidateCredentialEnvVar(t *testing.T) {
	for _, good := range []string{"", "TALOSCONFIG", "AWS_SHARED_CREDENTIALS_FILE", "MY_CRED_1"} {
		if err := validateCredentialEnvVar(good); err != nil {
			t.Errorf("validateCredentialEnvVar(%q) unexpected error: %v", good, err)
		}
	}
	for _, bad := range []string{
		"lowercase",
		"1STARTS_WITH_DIGIT",
		"BAD-DASH",
		"LD_PRELOAD",
		"LD_LIBRARY_PATH",
		"DYLD_INSERT_LIBRARIES",
		"BASH_FUNC_FOO",
		"PATH",
		"HOME",
		"SHELL",
		"TMPDIR",
		"JITA_CREDENTIAL_FILE",
		"PYTHONPATH",
		"NODE_OPTIONS",
		"GOFLAGS",
		"GIT_SSH_COMMAND",
		"HTTPS_PROXY",
		"SSL_CERT_FILE",
	} {
		if err := validateCredentialEnvVar(bad); err == nil {
			t.Errorf("validateCredentialEnvVar(%q) expected error", bad)
		}
	}
}

func TestFormatCredential(t *testing.T) {
	got := formatCredential(&v1alpha1.CredentialRef{
		SecretRef: v1alpha1.SecretReference{Namespace: "jita", Name: "jita-cred-talos-12345678"},
		Key:       "talosconfig",
		EnvVar:    "TALOSCONFIG",
	})
	want := "credential: secret/jita/jita-cred-talos-12345678 key=talosconfig env=TALOSCONFIG"
	if got != want {
		t.Fatalf("got %q, want %q", got, want)
	}

	gotNoEnv := formatCredential(&v1alpha1.CredentialRef{
		SecretRef: v1alpha1.SecretReference{Namespace: "jita", Name: "jita-cred-talos-12345678"},
		Key:       "token",
	})
	if gotNoEnv != "credential: secret/jita/jita-cred-talos-12345678 key=token" {
		t.Fatalf("got %q", gotNoEnv)
	}
}

func TestMaterializeCredentialValidation(t *testing.T) {
	scheme := runtime.NewScheme()
	if err := corev1.AddToScheme(scheme); err != nil {
		t.Fatal(err)
	}
	if err := v1alpha1.AddToScheme(scheme); err != nil {
		t.Fatal(err)
	}

	expiresAt := metav1.NewTime(time.Now().UTC().Truncate(time.Second).Add(time.Hour))
	expiresAtStr := expiresAt.UTC().Format(time.RFC3339)
	req := &v1alpha1.AccessRequest{
		ObjectMeta: metav1.ObjectMeta{
			Name:       "talos-abc",
			Namespace:  "jita",
			UID:        "uid-1",
			Generation: 1,
		},
		Spec: v1alpha1.AccessRequestSpec{
			Requester:    v1alpha1.ServiceAccountReference{Namespace: "jita", Name: "agent"},
			RequesterUID: "sa-uid-1",
		},
		Status: v1alpha1.AccessRequestStatus{
			Provider:  "talos",
			ExpiresAt: &expiresAt,
			Credential: &v1alpha1.CredentialRef{
				SecretRef: v1alpha1.SecretReference{Namespace: "jita", Name: "jita-cred-talos-11111111"},
				Key:       "talosconfig",
				EnvVar:    "TALOSCONFIG",
			},
		},
	}

	immutable := true
	goodSecret := &corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{
			Name:      "jita-cred-talos-11111111",
			Namespace: "jita",
			Labels: map[string]string{
				credential.LabelManagedBy:        credential.ManagedByValue,
				credential.LabelCredential:       "true",
				credential.LabelProvider:         "talos",
				credential.LabelRequest:          "talos-abc",
				credential.LabelRequestNamespace: "jita",
				credential.LabelRequestUID:       "uid-1",
			},
			Annotations: map[string]string{
				credential.AnnotationRequestGeneration: "1",
				credential.AnnotationRequesterUID:      "sa-uid-1",
				credential.AnnotationExpiresAt:         expiresAtStr,
			},
		},
		Immutable: &immutable,
		Type:      corev1.SecretTypeOpaque,
		Data:      map[string][]byte{"talosconfig": []byte("context: default\n")},
	}

	t.Run("rejects cross-namespace SecretRef", func(t *testing.T) {
		bad := req.DeepCopy()
		bad.Status.Credential.SecretRef.Namespace = "other"
		c := fake.NewClientBuilder().WithScheme(scheme).WithObjects(goodSecret).Build()
		if _, _, err := materializeCredential(context.Background(), c, bad, nil); err == nil {
			t.Fatal("expected error for cross-namespace SecretRef")
		}
	})

	t.Run("rejects unowned Secret", func(t *testing.T) {
		unowned := goodSecret.DeepCopy()
		unowned.Labels = map[string]string{"unrelated": "true"}
		c := fake.NewClientBuilder().WithScheme(scheme).WithObjects(unowned).Build()
		if _, _, err := materializeCredential(context.Background(), c, req, nil); err == nil {
			t.Fatal("expected error for unowned Secret")
		}
	})

	t.Run("rejects mismatched request generation annotation", func(t *testing.T) {
		stale := goodSecret.DeepCopy()
		stale.Annotations[credential.AnnotationRequestGeneration] = "2"
		c := fake.NewClientBuilder().WithScheme(scheme).WithObjects(stale).Build()
		if _, _, err := materializeCredential(context.Background(), c, req, nil); err == nil {
			t.Fatal("expected error for mismatched request generation annotation")
		}
	})

	t.Run("rejects mismatched requester UID annotation", func(t *testing.T) {
		stale := goodSecret.DeepCopy()
		stale.Annotations[credential.AnnotationRequesterUID] = "sa-uid-other"
		c := fake.NewClientBuilder().WithScheme(scheme).WithObjects(stale).Build()
		if _, _, err := materializeCredential(context.Background(), c, req, nil); err == nil {
			t.Fatal("expected error for mismatched requester UID annotation")
		}
	})

	t.Run("rejects mismatched expires-at annotation", func(t *testing.T) {
		stale := goodSecret.DeepCopy()
		stale.Annotations[credential.AnnotationExpiresAt] = "2026-12-12T13:00:00Z"
		c := fake.NewClientBuilder().WithScheme(scheme).WithObjects(stale).Build()
		if _, _, err := materializeCredential(context.Background(), c, req, nil); err == nil {
			t.Fatal("expected error for mismatched expires-at annotation")
		}
	})

	t.Run("rejects mutable Secret", func(t *testing.T) {
		mut := goodSecret.DeepCopy()
		f := false
		mut.Immutable = &f
		c := fake.NewClientBuilder().WithScheme(scheme).WithObjects(mut).Build()
		if _, _, err := materializeCredential(context.Background(), c, req, nil); err == nil {
			t.Fatal("expected error for mutable Secret")
		}
	})

	t.Run("rejects blocked envVar", func(t *testing.T) {
		bad := req.DeepCopy()
		bad.Status.Credential.EnvVar = "LD_PRELOAD"
		c := fake.NewClientBuilder().WithScheme(scheme).WithObjects(goodSecret).Build()
		if _, _, err := materializeCredential(context.Background(), c, bad, nil); err == nil {
			t.Fatal("expected error for blocked envVar")
		}
		if _, err := parseAllowedCredentialEnvVars([]string{"LD_PRELOAD"}); err == nil {
			t.Fatal("expected --allow-credential-env to reject blocked envVar")
		}
	})

	t.Run("does not export provider envVar without explicit local opt-in", func(t *testing.T) {
		gitCfg := req.DeepCopy()
		gitCfg.Status.Credential.EnvVar = "GIT_CONFIG_GLOBAL"
		c := fake.NewClientBuilder().WithScheme(scheme).WithObjects(goodSecret).Build()
		env, cleanup, err := materializeCredential(context.Background(), c, gitCfg, nil)
		if err != nil {
			t.Fatalf("materializeCredential: %v", err)
		}
		defer cleanup()
		if env[credentialFileEnvVar] == "" {
			t.Fatal("expected JITA_CREDENTIAL_FILE to be set by default")
		}
		if _, ok := env["GIT_CONFIG_GLOBAL"]; ok {
			t.Fatalf("provider envVar GIT_CONFIG_GLOBAL must NOT be exported without explicit opt-in, got %v", env)
		}
	})

	t.Run("rejects missing key", func(t *testing.T) {
		bad := req.DeepCopy()
		bad.Status.Credential.Key = "other"
		c := fake.NewClientBuilder().WithScheme(scheme).WithObjects(goodSecret).Build()
		if _, _, err := materializeCredential(context.Background(), c, bad, nil); err == nil {
			t.Fatal("expected error for missing key")
		}
	})

	t.Run("writes 0600 file in 0700 dir and wipes on cleanup", func(t *testing.T) {
		c := fake.NewClientBuilder().WithScheme(scheme).WithObjects(goodSecret).Build()
		allowed := map[string]struct{}{"TALOSCONFIG": {}}
		env, cleanup, err := materializeCredential(context.Background(), c, req, allowed)
		if err != nil {
			t.Fatalf("materializeCredential: %v", err)
		}
		path := env["TALOSCONFIG"]
		if path == "" || env[credentialFileEnvVar] != path {
			t.Fatalf("unexpected env: %v", env)
		}
		dir := filepath.Dir(path)
		dirInfo, err := os.Stat(dir)
		if err != nil {
			t.Fatalf("stat dir: %v", err)
		}
		if dirInfo.Mode().Perm() != 0o700 {
			t.Fatalf("dir perm = %o, want 700", dirInfo.Mode().Perm())
		}
		fileInfo, err := os.Stat(path)
		if err != nil {
			t.Fatalf("stat file: %v", err)
		}
		if fileInfo.Mode().Perm() != 0o600 {
			t.Fatalf("file perm = %o, want 600", fileInfo.Mode().Perm())
		}
		got, err := os.ReadFile(path)
		if err != nil {
			t.Fatalf("read file: %v", err)
		}
		if string(got) != "context: default\n" {
			t.Fatalf("file content = %q", string(got))
		}

		cleanup()
		if _, err := os.Stat(dir); !os.IsNotExist(err) {
			t.Fatalf("expected temp dir removed after cleanup, err=%v", err)
		}
	})

	t.Run("rejects two-phase grant while CredentialPublished is False even if Secret is readable", func(t *testing.T) {
		pendingAR := req.DeepCopy()
		pendingAR.Status.Phase = v1alpha1.PhaseGranted
		pendingAR.Status.Conditions = []metav1.Condition{
			{
				Type:   v1alpha1.ConditionCredentialPublished,
				Status: metav1.ConditionFalse,
				Reason: "PendingPublication",
			},
		}
		c := fake.NewClientBuilder().WithScheme(scheme).WithObjects(pendingAR, goodSecret).Build()
		ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
		defer cancel()
		if _, _, err := materializeCredential(ctx, c, pendingAR, nil); err == nil {
			t.Fatal("expected error when CredentialPublished=False even though Secret GET succeeds")
		}
	})

	t.Run("rejects two-phase grant revoked or released in live cluster state", func(t *testing.T) {
		publishedAR := req.DeepCopy()
		publishedAR.Status.Phase = v1alpha1.PhaseGranted
		publishedAR.Status.Conditions = []metav1.Condition{
			{
				Type:               v1alpha1.ConditionCredentialPublished,
				Status:             metav1.ConditionTrue,
				Reason:             "Published",
				ObservedGeneration: 1,
			},
		}
		revokedLive := publishedAR.DeepCopy()
		revokedLive.Status.Phase = v1alpha1.PhaseRevoked
		c := fake.NewClientBuilder().WithScheme(scheme).WithObjects(revokedLive, goodSecret).Build()
		if _, _, err := materializeCredential(context.Background(), c, publishedAR, nil); err == nil {
			t.Fatal("expected error when live AccessRequest is Revoked")
		}

		releasedLive := publishedAR.DeepCopy()
		releasedLive.Spec.Released = true
		c2 := fake.NewClientBuilder().WithScheme(scheme).WithObjects(releasedLive, goodSecret).Build()
		if _, _, err := materializeCredential(context.Background(), c2, publishedAR, nil); err == nil {
			t.Fatal("expected error when live AccessRequest is Released")
		}

		c3 := fake.NewClientBuilder().WithScheme(scheme).WithObjects(publishedAR, goodSecret).Build()
		env, cleanup, err := materializeCredential(context.Background(), c3, publishedAR, nil)
		if err != nil {
			t.Fatalf("expected published two-phase grant to materialize, got %v", err)
		}
		cleanup()
		if env[credentialFileEnvVar] == "" {
			t.Fatal("expected JITA_CREDENTIAL_FILE env var")
		}
		if _, ok := env["TALOSCONFIG"]; ok {
			t.Fatalf("expected TALOSCONFIG not exported without opt-in, got %v", env)
		}
	})

	t.Run("cleanup does not block if child replaces file with FIFO", func(t *testing.T) {
		c := fake.NewClientBuilder().WithScheme(scheme).WithObjects(goodSecret).Build()
		env, cleanup, err := materializeCredential(context.Background(), c, req, nil)
		if err != nil {
			t.Fatalf("materializeCredential: %v", err)
		}
		path := env[credentialFileEnvVar]
		dir := filepath.Dir(path)
		if err := os.Remove(path); err != nil {
			t.Fatalf("unlink credential file: %v", err)
		}
		if err := syscall.Mkfifo(path, 0o600); err != nil {
			t.Fatalf("mkfifo: %v", err)
		}
		done := make(chan struct{})
		go func() {
			cleanup()
			close(done)
		}()
		select {
		case <-done:
		case <-time.After(2 * time.Second):
			t.Fatal("cleanup blocked on child-created FIFO")
		}
		if _, err := os.Stat(dir); !os.IsNotExist(err) {
			t.Fatalf("expected temp dir removed after FIFO cleanup, err=%v", err)
		}
	})
}

type testCredProvider struct {
	name         string
	store        credential.SecretStore
	key          string
	envVar       string
	mu           sync.Mutex
	afterPublish func(ctx context.Context, gctx provider.GrantContext)
}

var _ provider.CredentialPublisher = (*testCredProvider)(nil)

func (p *testCredProvider) Name() string                                    { return p.name }
func (p *testCredProvider) ValidateGrantConfig(v1alpha1.CatalogGrant) error { return nil }
func (p *testCredProvider) Validate(context.Context, *v1alpha1.AccessRequest, v1alpha1.CatalogGrant) error {
	return nil
}
func (p *testCredProvider) NewGrantRef(req *v1alpha1.AccessRequest, _ v1alpha1.CatalogGrant) string {
	return "secret/" + req.Spec.Requester.Namespace + "/" + credential.SecretName(p.name, req.UID)
}
func (p *testCredProvider) CredentialRef(req *v1alpha1.AccessRequest, _ v1alpha1.CatalogGrant) *v1alpha1.CredentialRef {
	return p.store.CredentialRef(req, p.key, p.envVar)
}
func (p *testCredProvider) Grant(ctx context.Context, gctx provider.GrantContext) error {
	return p.store.Stage(ctx, gctx, map[string][]byte{
		p.key: []byte("talosconfig-for-" + gctx.Request.Name),
	})
}
func (p *testCredProvider) PreparePublish(ctx context.Context, gctx provider.GrantContext) error {
	return p.store.PreparePublish(ctx, gctx, p.key)
}
func (p *testCredProvider) Publish(ctx context.Context, gctx provider.GrantContext) error {
	if err := p.store.Publish(ctx, gctx); err != nil {
		return err
	}
	p.mu.Lock()
	hook := p.afterPublish
	p.mu.Unlock()
	if hook != nil {
		hook(ctx, gctx)
	}
	return nil
}
func (p *testCredProvider) Unpublish(ctx context.Context, req *v1alpha1.AccessRequest) error {
	return p.store.Unpublish(ctx, req)
}
func (p *testCredProvider) Revoke(ctx context.Context, req *v1alpha1.AccessRequest, _ string) error {
	return p.store.Delete(ctx, req)
}
func (p *testCredProvider) IsActive(ctx context.Context, gctx provider.GrantContext) (bool, error) {
	return p.store.IsActive(ctx, gctx, p.key)
}
func (p *testCredProvider) CleanupOrphans(ctx context.Context, request types.NamespacedName, keep types.UID) error {
	return p.store.CleanupOrphans(ctx, request, keep)
}
func (p *testCredProvider) ConfigureCache(opts *cache.Options) { p.store.ConfigureCache(opts) }
func (p *testCredProvider) SetupWatch(b *builder.Builder, mgr ctrl.Manager, enqueue func(request types.NamespacedName) reconcile.Request) error {
	return p.store.SetupWatch(b, mgr, enqueue)
}

func TestCLICredentialDelivery(t *testing.T) {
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

	env := &envtest.Environment{
		CRDDirectoryPaths:     []string{filepath.Join("..", "..", "deploy", "crd", "bases")},
		ErrorIfCRDPathMissing: true,
	}
	env.ControlPlane.GetAPIServer().Configure().Set("authorization-mode", "Node,RBAC")
	baseCfg, err := env.Start()
	if err != nil {
		t.Fatalf("start envtest: %v", err)
	}
	t.Cleanup(func() {
		if err := env.Stop(); err != nil {
			t.Errorf("stop envtest: %v", err)
		}
	})

	ctx := context.Background()
	adminClient, err := client.New(baseCfg, client.Options{Scheme: scheme})
	if err != nil {
		t.Fatalf("create admin client: %v", err)
	}
	for _, ns := range []string{"jita", "jita-system"} {
		if err := adminClient.Create(ctx, &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: ns}}); err != nil && !apierrors.IsAlreadyExists(err) {
			t.Fatalf("create ns %s: %v", ns, err)
		}
	}
	reqSA := &corev1.ServiceAccount{ObjectMeta: metav1.ObjectMeta{Name: "jita-requester", Namespace: "jita"}}
	if err := adminClient.Create(ctx, reqSA); err != nil {
		t.Fatalf("create requester SA: %v", err)
	}

	var vap, catalogVAP admissionv1.ValidatingAdmissionPolicy
	var vapBinding, catalogBinding admissionv1.ValidatingAdmissionPolicyBinding
	applyDocs(t, ctx, adminClient, filepath.Join("..", "..", "deploy", "policy", "validatingadmissionpolicy.yaml"),
		&vap, &vapBinding, &catalogVAP, &catalogBinding)

	var requesterRole rbacv1.Role
	var requesterClusterRole rbacv1.ClusterRole
	applyDocs(t, ctx, adminClient, filepath.Join("..", "..", "deploy", "rbac", "requester_rbac.yaml"),
		&requesterRole, &requesterClusterRole)
	requesterBinding := &rbacv1.RoleBinding{
		ObjectMeta: metav1.ObjectMeta{Name: "jita-requester", Namespace: "jita"},
		RoleRef:    rbacv1.RoleRef{APIGroup: rbacv1.GroupName, Kind: "Role", Name: "jita-requester"},
		Subjects:   []rbacv1.Subject{{Kind: rbacv1.ServiceAccountKind, Name: "jita-requester", Namespace: "jita"}},
	}
	requesterClusterBinding := &rbacv1.ClusterRoleBinding{
		ObjectMeta: metav1.ObjectMeta{Name: "jita-requester-catalog"},
		RoleRef:    rbacv1.RoleRef{APIGroup: rbacv1.GroupName, Kind: "ClusterRole", Name: "jita-requester"},
		Subjects:   []rbacv1.Subject{{Kind: rbacv1.ServiceAccountKind, Name: "jita-requester", Namespace: "jita"}},
	}
	var approverRole rbacv1.Role
	var approverClusterRole rbacv1.ClusterRole
	applyDocs(t, ctx, adminClient, filepath.Join("..", "..", "deploy", "rbac", "approver_rbac.yaml"), &approverRole, &approverClusterRole)
	approverBinding := &rbacv1.RoleBinding{
		ObjectMeta: metav1.ObjectMeta{Name: "jita-approver-alice", Namespace: "jita"},
		RoleRef:    rbacv1.RoleRef{APIGroup: rbacv1.GroupName, Kind: "Role", Name: "jita-approver"},
		Subjects:   []rbacv1.Subject{{Kind: "User", Name: "alice", APIGroup: rbacv1.GroupName}},
	}
	approverClusterBinding := &rbacv1.ClusterRoleBinding{
		ObjectMeta: metav1.ObjectMeta{Name: "jita-approver-catalog-alice"},
		RoleRef:    rbacv1.RoleRef{APIGroup: rbacv1.GroupName, Kind: "ClusterRole", Name: "jita-approver"},
		Subjects:   []rbacv1.Subject{{Kind: "User", Name: "alice", APIGroup: rbacv1.GroupName}},
	}
	for _, obj := range []client.Object{requesterBinding, requesterClusterBinding, approverBinding, approverClusterBinding} {
		if err := adminClient.Create(ctx, obj); err != nil {
			t.Fatalf("create %T: %v", obj, err)
		}
	}

	credProv := &testCredProvider{
		name:   "talos-test",
		store:  credential.SecretStore{ProviderName: "talos-test"},
		key:    "talosconfig",
		envVar: "TALOSCONFIG",
	}

	ap := &v1alpha1.AccessProvider{
		ObjectMeta: metav1.ObjectMeta{Name: credProv.name},
		Spec: v1alpha1.AccessProviderSpec{
			ServiceAccount: v1alpha1.ServiceAccountReference{Namespace: "jita-system", Name: "jita-controller"},
			Target:         v1alpha1.AccessProviderTarget{Modes: []v1alpha1.TargetMode{v1alpha1.TargetNone}},
		},
	}
	if err := adminClient.Create(ctx, ap); err != nil {
		t.Fatalf("create AccessProvider: %v", err)
	}

	ac := &v1alpha1.AccessCatalog{
		ObjectMeta: metav1.ObjectMeta{Name: v1alpha1.DefaultAccessCatalogName},
		Spec: v1alpha1.AccessCatalogSpec{
			Grants: []v1alpha1.CatalogGrant{
				{
					Name:            "talos-reader",
					Provider:        credProv.name,
					Target:          v1alpha1.TargetNone,
					DefaultDuration: metav1.Duration{Duration: 15 * time.Minute},
					MaxDuration:     metav1.Duration{Duration: time.Hour},
				},
			},
			Subjects: []v1alpha1.Subject{
				{
					Name:   "jita-requester",
					Source: "kubernetes",
					When:   []v1alpha1.ClaimCondition{{Claim: "username", Values: []string{"system:serviceaccount:jita:jita-requester"}}},
					Grants: []string{v1alpha1.WildcardAll},
				},
			},
			Approvers: []v1alpha1.Approver{
				{
					Name:     "alice",
					Source:   "kubernetes",
					When:     []v1alpha1.ClaimCondition{{Claim: "username", Values: []string{"alice"}}},
					Grants:   []string{v1alpha1.WildcardAll},
					Subjects: []string{v1alpha1.WildcardAll},
				},
			},
		},
	}
	if err := adminClient.Create(ctx, ac); err != nil {
		t.Fatalf("create AccessCatalog: %v", err)
	}
	waitForValidatingAdmissionPolicy(t, ctx, adminClient)

	ctrlCfg := rest.CopyConfig(baseCfg)
	ctrlCfg.Impersonate = rest.ImpersonationConfig{
		UserName: "system:serviceaccount:jita-system:jita-controller",
		Groups:   []string{"system:masters"},
	}
	ctrlClient, err := client.New(ctrlCfg, client.Options{Scheme: scheme})
	if err != nil {
		t.Fatalf("create ctrl client: %v", err)
	}
	ac.Status.Providers = map[string]v1alpha1.AccessProviderBinding{
		credProv.name: {
			Username:    "system:serviceaccount:jita-system:jita-controller",
			TargetModes: []v1alpha1.TargetMode{v1alpha1.TargetNone},
		},
	}
	if err := ctrlClient.Status().Update(ctx, ac); err != nil {
		t.Fatalf("update catalog status: %v", err)
	}

	cacheOpts := controller.CacheOptions("jita", credProv)
	skipNameValidation := true
	mgr, err := ctrl.NewManager(ctrlCfg, ctrl.Options{
		Scheme:                 scheme,
		Cache:                  cacheOpts,
		Metrics:                metricsserver.Options{BindAddress: "0"},
		HealthProbeBindAddress: "0",
		Controller:             config.Controller{SkipNameValidation: &skipNameValidation},
	})
	if err != nil {
		t.Fatalf("create manager: %v", err)
	}
	rec := &controller.AccessRequestReconciler{
		Client:    mgr.GetClient(),
		APIReader: mgr.GetAPIReader(),
		Providers: []provider.Provider{credProv},
		Namespace: "jita",
	}
	if err := rec.SetupWithManager(mgr); err != nil {
		t.Fatalf("setup reconciler: %v", err)
	}
	mgrCtx, cancelMgr := context.WithCancel(ctx)
	mgrDone := make(chan error, 1)
	go func() { mgrDone <- mgr.Start(mgrCtx) }()
	t.Cleanup(func() {
		cancelMgr()
		if err := <-mgrDone; err != nil {
			t.Errorf("manager exited with error: %v", err)
		}
	})
	if !mgr.GetCache().WaitForCacheSync(ctx) {
		t.Fatal("cache did not sync")
	}

	// Wait for GrantStatusReconciler to mark the grant accepted on AccessProvider.
	syncDeadline := time.Now().Add(10 * time.Second)
	for {
		var curAP v1alpha1.AccessProvider
		if err := adminClient.Get(ctx, types.NamespacedName{Name: credProv.name}, &curAP); err == nil && len(curAP.Status.Grants) == 1 {
			break
		}
		if time.Now().After(syncDeadline) {
			t.Fatal("timed out waiting for AccessProvider.status.grants sync")
		}
		time.Sleep(50 * time.Millisecond)
	}

	requesterCfg := rest.CopyConfig(baseCfg)
	requesterCfg.Impersonate = rest.ImpersonationConfig{
		UserName: "system:serviceaccount:jita:jita-requester",
		UID:      string(reqSA.UID),
		Groups:   []string{"system:serviceaccounts", "system:serviceaccounts:jita", "system:authenticated"},
	}
	approverCfg := rest.CopyConfig(baseCfg)
	approverCfg.Impersonate = rest.ImpersonationConfig{
		UserName: "alice",
		Groups:   []string{"system:authenticated"},
	}

	seen := map[string]bool{}
	findNewest := func(t *testing.T, prefix string) string {
		t.Helper()
		deadline := time.Now().Add(10 * time.Second)
		for time.Now().Before(deadline) {
			var list v1alpha1.AccessRequestList
			if err := adminClient.List(ctx, &list, client.InNamespace("jita")); err == nil {
				for _, item := range list.Items {
					if strings.HasPrefix(item.Name, prefix) && !seen[item.Name] && item.Status.Phase == v1alpha1.PhasePending {
						seen[item.Name] = true
						return item.Name
					}
				}
			}
			time.Sleep(50 * time.Millisecond)
		}
		t.Fatalf("timed out waiting for Pending request %s*", prefix)
		return ""
	}

	t.Run("jita request prints credential location", func(t *testing.T) {
		done := make(chan struct {
			stdout string
			err    error
		}, 1)
		go func() {
			out, _, err := runCLI(t, ctx, requesterCfg, "request", "talos-reader", "15m", "check nodes")
			done <- struct {
				stdout string
				err    error
			}{stdout: out, err: err}
		}()

		reqName := findNewest(t, "talos-reader-")
		if _, _, err := runCLI(t, ctx, approverCfg, "approve", "--yes", reqName); err != nil {
			t.Fatalf("approve: %v", err)
		}
		res := <-done
		if res.err != nil {
			t.Fatalf("jita request: %v", res.err)
		}
		if !strings.Contains(res.stdout, "credential: secret/jita/jita-cred-talos-test-") ||
			!strings.Contains(res.stdout, "key=talosconfig env=TALOSCONFIG") {
			t.Fatalf("unexpected jita request stdout:\n%s", res.stdout)
		}
		if _, _, err := runCLI(t, ctx, requesterCfg, "release", reqName); err != nil {
			t.Fatalf("release: %v", err)
		}
	})

	t.Run("jita run defaults to JITA_CREDENTIAL_FILE only and exports TALOSCONFIG with explicit opt-in", func(t *testing.T) {
		// Default (no --allow-credential-env): sets JITA_CREDENTIAL_FILE only,
		// does not export TALOSCONFIG.
		t.Setenv("TALOSCONFIG", "")
		doneDefault := make(chan struct {
			stdout string
			stderr string
			err    error
		}, 1)
		go func() {
			out, errOut, err := runCLI(t, ctx, requesterCfg,
				"run", "talos-reader", "15m", "default env only", "--",
				"sh", "-c", `printf "%s|%s|%s" "$TALOSCONFIG" "$JITA_CREDENTIAL_FILE" "$(cat "$JITA_CREDENTIAL_FILE")"`)
			doneDefault <- struct {
				stdout string
				stderr string
				err    error
			}{stdout: out, stderr: errOut, err: err}
		}()
		defaultReq := findNewest(t, "talos-reader-")
		if _, _, err := runCLI(t, ctx, approverCfg, "approve", "--yes", defaultReq); err != nil {
			t.Fatalf("approve default: %v", err)
		}
		resDefault := <-doneDefault
		if resDefault.err != nil {
			t.Fatalf("jita run default failed: %v\nstderr:\n%s", resDefault.err, resDefault.stderr)
		}
		defParts := strings.Split(resDefault.stdout, "|")
		if len(defParts) != 3 {
			t.Fatalf("unexpected default stdout %q", resDefault.stdout)
		}
		if defParts[0] != "" {
			t.Fatalf("expected TALOSCONFIG unset without --allow-credential-env, got %q", defParts[0])
		}
		if defParts[1] == "" || defParts[2] != "talosconfig-for-"+defaultReq {
			t.Fatalf("unexpected default credential delivery: %q", resDefault.stdout)
		}

		// With explicit --allow-credential-env=TALOSCONFIG: sets both
		// JITA_CREDENTIAL_FILE and TALOSCONFIG, cleans up, and releases.
		done := make(chan struct {
			stdout string
			stderr string
			err    error
		}, 1)
		go func() {
			out, errOut, err := runCLI(t, ctx, requesterCfg,
				"run", "--allow-credential-env=TALOSCONFIG", "talos-reader", "15m", "run talosctl", "--",
				"sh", "-c", `printf "%s|%s|%s" "$TALOSCONFIG" "$JITA_CREDENTIAL_FILE" "$(cat "$TALOSCONFIG")"`)
			done <- struct {
				stdout string
				stderr string
				err    error
			}{stdout: out, stderr: errOut, err: err}
		}()

		reqName := findNewest(t, "talos-reader-")
		if _, _, err := runCLI(t, ctx, approverCfg, "approve", "--yes", reqName); err != nil {
			t.Fatalf("approve: %v", err)
		}
		res := <-done
		if res.err != nil {
			t.Fatalf("jita run failed: %v\nstderr:\n%s", res.err, res.stderr)
		}

		parts := strings.Split(res.stdout, "|")
		if len(parts) != 3 {
			t.Fatalf("unexpected stdout %q", res.stdout)
		}
		talosPath, credPath, payload := parts[0], parts[1], parts[2]
		if talosPath == "" || talosPath != credPath {
			t.Fatalf("TALOSCONFIG=%q JITA_CREDENTIAL_FILE=%q", talosPath, credPath)
		}
		wantPayload := "talosconfig-for-" + reqName
		if payload != wantPayload {
			t.Fatalf("payload = %q, want %q", payload, wantPayload)
		}
		// Temp directory must be removed after jita run returns.
		if _, err := os.Stat(filepath.Dir(talosPath)); !os.IsNotExist(err) {
			t.Fatalf("expected temp credential dir %s to be deleted, stat err=%v", filepath.Dir(talosPath), err)
		}

		// Request must be released and Secret/Role/RoleBinding deleted.
		var ar v1alpha1.AccessRequest
		deadline := time.Now().Add(10 * time.Second)
		for time.Now().Before(deadline) {
			if err := adminClient.Get(ctx, types.NamespacedName{Namespace: "jita", Name: reqName}, &ar); err == nil && ar.Status.Phase == v1alpha1.PhaseReleased {
				break
			}
			time.Sleep(50 * time.Millisecond)
		}
		if ar.Status.Phase != v1alpha1.PhaseReleased {
			t.Fatalf("expected PhaseReleased, got %s", ar.Status.Phase)
		}
		secKey := types.NamespacedName{Namespace: "jita", Name: credential.SecretName(credProv.name, ar.UID)}
		for _, obj := range []client.Object{&corev1.Secret{}, &rbacv1.Role{}, &rbacv1.RoleBinding{}} {
			if err := adminClient.Get(ctx, secKey, obj); !apierrors.IsNotFound(err) {
				t.Fatalf("expected %T NotFound after jita run release, got %v", obj, err)
			}
		}
	})

	t.Run("jita run does not start child when post-verification revokes pending publication", func(t *testing.T) {
		origCatalog := &v1alpha1.AccessCatalog{}
		if err := adminClient.Get(ctx, types.NamespacedName{Name: v1alpha1.DefaultAccessCatalogName}, origCatalog); err != nil {
			t.Fatalf("get catalog: %v", err)
		}

		marker := filepath.Join(t.TempDir(), "child-ran")
		var mutated atomic.Bool
		credProv.mu.Lock()
		credProv.afterPublish = func(hookCtx context.Context, _ provider.GrantContext) {
			if !mutated.CompareAndSwap(false, true) {
				return
			}
			// Mutate catalog right after RoleBinding creation while
			// CredentialPublished is still False so post-verification revokes.
			var liveCat v1alpha1.AccessCatalog
			if err := adminClient.Get(hookCtx, types.NamespacedName{Name: v1alpha1.DefaultAccessCatalogName}, &liveCat); err != nil {
				t.Errorf("get catalog in afterPublish: %v", err)
				return
			}
			liveCat.Spec.Grants[0].DefaultDuration = metav1.Duration{Duration: 10 * time.Minute}
			if err := adminClient.Update(hookCtx, &liveCat); err != nil {
				t.Errorf("mutate catalog in afterPublish: %v", err)
			}
		}
		credProv.mu.Unlock()
		t.Cleanup(func() {
			credProv.mu.Lock()
			credProv.afterPublish = nil
			credProv.mu.Unlock()
			var liveCat v1alpha1.AccessCatalog
			if err := adminClient.Get(ctx, types.NamespacedName{Name: v1alpha1.DefaultAccessCatalogName}, &liveCat); err == nil {
				liveCat.Spec = origCatalog.Spec
				_ = adminClient.Update(ctx, &liveCat)
			}
		})

		done := make(chan struct {
			stdout string
			stderr string
			err    error
		}, 1)
		go func() {
			out, errOut, err := runCLI(t, ctx, requesterCfg,
				"run", "talos-reader", "15m", "should not run", "--",
				"sh", "-c", `touch "$1"`, "_", marker)
			done <- struct {
				stdout string
				stderr string
				err    error
			}{stdout: out, stderr: errOut, err: err}
		}()

		reqName := findNewest(t, "talos-reader-")
		if _, _, err := runCLI(t, ctx, approverCfg, "approve", "--yes", reqName); err != nil {
			t.Fatalf("approve: %v", err)
		}
		res := <-done
		if res.err == nil {
			t.Fatalf("expected jita run to fail when post-verification revokes, stdout=%q stderr=%q", res.stdout, res.stderr)
		}
		if _, err := os.Stat(marker); !os.IsNotExist(err) {
			t.Fatalf("child command MUST NOT start when post-verification revokes (marker stat err=%v)", err)
		}
	})
}
