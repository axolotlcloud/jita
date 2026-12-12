package controller

import (
	"context"
	"errors"
	"fmt"
	"reflect"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	rbacv1 "k8s.io/api/rbac/v1"
	apiextensionsv1 "k8s.io/apiextensions-apiserver/pkg/apis/apiextensions/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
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
	ctrlcontroller "sigs.k8s.io/controller-runtime/pkg/controller"
	"sigs.k8s.io/controller-runtime/pkg/event"
	"sigs.k8s.io/controller-runtime/pkg/handler"
	metricsserver "sigs.k8s.io/controller-runtime/pkg/metrics/server"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"
	"sigs.k8s.io/controller-runtime/pkg/source"

	"github.com/axolotlcloud/jita/api/v1alpha1"
	"github.com/axolotlcloud/jita/pkg/provider"
	"github.com/axolotlcloud/jita/pkg/provider/credential"
	kubeprovider "github.com/axolotlcloud/jita/pkg/provider/kubernetes"
)

type fakeCredProvider struct {
	name           string
	store          credential.SecretStore
	key            string
	envVar         string
	overrideCredNS string
	mu             sync.Mutex
	grantCalls     int
	prepareCalls   int
	publishCalls   int
	unpublishCalls int
	revokeCalls    int
	afterGrant     func(ctx context.Context, gctx provider.GrantContext)
	afterPrepare   func(ctx context.Context, gctx provider.GrantContext)
	beforePublish  func(ctx context.Context, gctx provider.GrantContext)
	afterPublish   func(ctx context.Context, gctx provider.GrantContext)
	publishErr     func(ctx context.Context, gctx provider.GrantContext) error
	publishHook    func(ctx context.Context, gctx provider.GrantContext) error
	cleanupErr     error
}

var _ provider.CredentialPublisher = (*fakeCredProvider)(nil)

func (p *fakeCredProvider) Name() string { return p.name }

func (p *fakeCredProvider) ValidateGrantConfig(v1alpha1.CatalogGrant) error { return nil }

func (p *fakeCredProvider) Validate(_ context.Context, req *v1alpha1.AccessRequest, _ v1alpha1.CatalogGrant) error {
	if err := p.store.ValidateNamespace(req.Spec.Requester.Namespace); err != nil {
		return err
	}
	return nil
}

func (p *fakeCredProvider) NewGrantRef(req *v1alpha1.AccessRequest, _ v1alpha1.CatalogGrant) string {
	return "secret/" + req.Spec.Requester.Namespace + "/" + credential.SecretName(p.name, req.UID)
}

func (p *fakeCredProvider) CredentialRef(req *v1alpha1.AccessRequest, _ v1alpha1.CatalogGrant) *v1alpha1.CredentialRef {
	ref := p.store.CredentialRef(req, p.key, p.envVar)
	if p.overrideCredNS != "" {
		ref.SecretRef.Namespace = p.overrideCredNS
	}
	return ref
}

func (p *fakeCredProvider) Grant(ctx context.Context, gctx provider.GrantContext) error {
	p.mu.Lock()
	p.grantCalls++
	hook := p.afterGrant
	p.mu.Unlock()
	if err := p.store.Stage(ctx, gctx, map[string][]byte{
		p.key: []byte("minted-for-" + string(gctx.Request.UID)),
	}); err != nil {
		return err
	}
	if hook != nil {
		hook(ctx, gctx)
	}
	return nil
}

func (p *fakeCredProvider) PreparePublish(ctx context.Context, gctx provider.GrantContext) error {
	p.mu.Lock()
	p.prepareCalls++
	hook := p.afterPrepare
	p.mu.Unlock()
	if err := p.store.PreparePublish(ctx, gctx, p.key); err != nil {
		return err
	}
	if hook != nil {
		hook(ctx, gctx)
	}
	return nil
}

func (p *fakeCredProvider) Publish(ctx context.Context, gctx provider.GrantContext) error {
	p.mu.Lock()
	p.publishCalls++
	beforeHook := p.beforePublish
	afterHook := p.afterPublish
	errFn := p.publishErr
	customFn := p.publishHook
	p.mu.Unlock()
	if beforeHook != nil {
		beforeHook(ctx, gctx)
	}
	if errFn != nil {
		if err := errFn(ctx, gctx); err != nil {
			return err
		}
	}
	if customFn != nil {
		return customFn(ctx, gctx)
	}
	if err := p.store.Publish(ctx, gctx); err != nil {
		return err
	}
	if afterHook != nil {
		afterHook(ctx, gctx)
	}
	return nil
}

func (p *fakeCredProvider) Unpublish(ctx context.Context, req *v1alpha1.AccessRequest) error {
	p.mu.Lock()
	p.unpublishCalls++
	p.mu.Unlock()
	return p.store.Unpublish(ctx, req)
}

func (p *fakeCredProvider) Revoke(ctx context.Context, req *v1alpha1.AccessRequest, _ string) error {
	p.mu.Lock()
	p.revokeCalls++
	p.mu.Unlock()
	return p.store.Delete(ctx, req)
}

func (p *fakeCredProvider) IsActive(ctx context.Context, gctx provider.GrantContext) (bool, error) {
	return p.store.IsActive(ctx, gctx, p.key)
}

func (p *fakeCredProvider) CleanupOrphans(ctx context.Context, request types.NamespacedName, keep types.UID) error {
	p.mu.Lock()
	err := p.cleanupErr
	p.mu.Unlock()
	if err != nil {
		return err
	}
	return p.store.CleanupOrphans(ctx, request, keep)
}

func (p *fakeCredProvider) ConfigureCache(opts *cache.Options) {
	p.store.ConfigureCache(opts)
}

func (p *fakeCredProvider) SetupWatch(b *builder.Builder, mgr ctrl.Manager, enqueue func(request types.NamespacedName) reconcile.Request) error {
	return p.store.SetupWatch(b, mgr, enqueue)
}

func TestCredentialDeliveryLifecycleAndPolicy(t *testing.T) {
	cfg, adminClient, scheme := startTestEnv(t)
	ctx := context.Background()

	for _, ns := range []string{"jita", "jita-system", "other-ns"} {
		if err := adminClient.Create(ctx, &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: ns}}); err != nil && !apierrors.IsAlreadyExists(err) {
			t.Fatalf("create namespace %s: %v", ns, err)
		}
	}
	reqSA := &corev1.ServiceAccount{ObjectMeta: metav1.ObjectMeta{Name: "jita-requester", Namespace: "jita"}}
	if err := adminClient.Create(ctx, reqSA); err != nil && !apierrors.IsAlreadyExists(err) {
		t.Fatalf("create requester SA: %v", err)
	}
	if err := adminClient.Get(ctx, types.NamespacedName{Namespace: "jita", Name: "jita-requester"}, reqSA); err != nil {
		t.Fatalf("get requester SA: %v", err)
	}
	ctrlSA := &corev1.ServiceAccount{ObjectMeta: metav1.ObjectMeta{Name: "jita-controller", Namespace: "jita-system"}}
	if err := adminClient.Create(ctx, ctrlSA); err != nil && !apierrors.IsAlreadyExists(err) {
		t.Fatalf("create controller SA: %v", err)
	}

	applyPolicies(t, ctx, adminClient)
	waitForVAPActive(t, ctx, adminClient)

	credProv := &fakeCredProvider{
		name:   "cred-test",
		store:  credential.SecretStore{ProviderName: "cred-test"},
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
					Name:            "cred-grant",
					Provider:        credProv.name,
					Target:          v1alpha1.TargetNone,
					DefaultDuration: metav1.Duration{Duration: 15 * time.Minute},
					MaxDuration:     metav1.Duration{Duration: time.Hour},
				},
			},
			Subjects:  []v1alpha1.Subject{saSubjectEntry("jita-requester", testRequester)},
			Approvers: testApprovers(),
		},
	}
	if err := adminClient.Create(ctx, ac); err != nil {
		t.Fatalf("create AccessCatalog: %v", err)
	}

	ctrlCfg := rest.CopyConfig(cfg)
	ctrlCfg.Impersonate = rest.ImpersonationConfig{
		UserName: testControllerUsername,
		Groups:   []string{"system:masters"},
	}
	ctrlClient, err := client.New(ctrlCfg, client.Options{Scheme: scheme})
	if err != nil {
		t.Fatalf("create controller client: %v", err)
	}
	setCatalogBindings(t, ctx, ctrlClient, map[string]v1alpha1.AccessProviderBinding{
		credProv.name: {
			Username:    testControllerUsername,
			TargetModes: []v1alpha1.TargetMode{v1alpha1.TargetNone},
		},
	}, nil)

	reqCfg := rest.CopyConfig(cfg)
	reqCfg.Impersonate = rest.ImpersonationConfig{
		UserName: testRequesterUsername,
		UID:      string(reqSA.UID),
		Groups:   []string{"system:masters"},
	}
	reqClient, err := client.New(reqCfg, client.Options{Scheme: scheme})
	if err != nil {
		t.Fatalf("create requester client: %v", err)
	}

	aliceCfg := rest.CopyConfig(cfg)
	aliceCfg.Impersonate = rest.ImpersonationConfig{
		UserName: "alice",
		Groups:   []string{"system:masters"},
	}
	aliceClient, err := client.New(aliceCfg, client.Options{Scheme: scheme})
	if err != nil {
		t.Fatalf("create alice client: %v", err)
	}

	nowMu := &sync.Mutex{}
	fakeNow := time.Now().UTC().Truncate(time.Second)
	nowFn := func() time.Time {
		nowMu.Lock()
		defer nowMu.Unlock()
		return fakeNow
	}

	cacheOpts := CacheOptions("jita", credProv)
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
	rec := &AccessRequestReconciler{
		Client:    mgr.GetClient(),
		APIReader: mgr.GetAPIReader(),
		Providers: []provider.Provider{credProv},
		Namespace: "jita",
		Clock:     nowFn,
	}
	if err := rec.SetupWithManager(mgr); err != nil {
		t.Fatalf("setup reconciler: %v", err)
	}
	mgrCtx, cancelMgr := context.WithCancel(ctx)
	mgrDone := make(chan error, 1)
	go func() { mgrDone <- mgr.Start(mgrCtx) }()
	var stopMgrOnce sync.Once
	var mgrStopErr error
	stopMgr := func() error {
		stopMgrOnce.Do(func() {
			cancelMgr()
			mgrStopErr = <-mgrDone
		})
		return mgrStopErr
	}
	t.Cleanup(func() {
		if err := stopMgr(); err != nil {
			t.Errorf("manager exited with error: %v", err)
		}
	})
	if !mgr.GetCache().WaitForCacheSync(ctx) {
		t.Fatal("cache did not sync")
	}

	waitPhase := func(name string, want v1alpha1.Phase) *v1alpha1.AccessRequest {
		t.Helper()
		var got v1alpha1.AccessRequest
		waitUntil(t, 10*time.Second, name+" phase "+string(want), func() bool {
			if err := adminClient.Get(ctx, types.NamespacedName{Namespace: "jita", Name: name}, &got); err != nil {
				return false
			}
			return got.Status.Phase == want
		})
		return &got
	}

	createAndApprove := func(name string, dur *time.Duration) *v1alpha1.AccessRequest {
		t.Helper()
		ar := &v1alpha1.AccessRequest{
			ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: "jita"},
			Spec: v1alpha1.AccessRequestSpec{
				Requester:    testRequester,
				RequesterUID: string(reqSA.UID),
				Subject:      testRequesterSubject(),
				Grant:        "cred-grant",
				Reason:       "test credential delivery",
			},
		}
		if dur != nil {
			ar.Spec.Duration = &metav1.Duration{Duration: *dur}
		}
		if err := reqClient.Create(ctx, ar); err != nil {
			t.Fatalf("create %s: %v", name, err)
		}
		ar = waitPhase(name, v1alpha1.PhasePending)
		ar.Status.Approvals = append(ar.Status.Approvals, aliceApproval(nowFn()))
		if err := aliceClient.Status().Update(ctx, ar); err != nil {
			t.Fatalf("approve %s: %v", name, err)
		}
		return ar
	}

	assertCredentialGone := func(ar *v1alpha1.AccessRequest) {
		t.Helper()
		secKey := types.NamespacedName{
			Namespace: ar.Spec.Requester.Namespace,
			Name:      credential.SecretName(credProv.name, ar.UID),
		}
		waitUntil(t, 10*time.Second, "credential objects deleted for "+ar.Name, func() bool {
			for _, obj := range []client.Object{&corev1.Secret{}, &rbacv1.Role{}, &rbacv1.RoleBinding{}} {
				if err := adminClient.Get(ctx, secKey, obj); !apierrors.IsNotFound(err) {
					return false
				}
			}
			return true
		})
	}

	t.Run("grant populates status.credential and release deletes all objects", func(t *testing.T) {
		ar := createAndApprove("cred-release", nil)
		granted := waitPhase(ar.Name, v1alpha1.PhaseGranted)
		if granted.Status.Credential == nil {
			t.Fatal("expected status.credential to be set")
		}
		wantName := credential.SecretName(credProv.name, granted.UID)
		if granted.Status.Credential.SecretRef.Namespace != "jita" ||
			granted.Status.Credential.SecretRef.Name != wantName ||
			granted.Status.Credential.Key != "talosconfig" ||
			granted.Status.Credential.EnvVar != "TALOSCONFIG" {
			t.Fatalf("unexpected status.credential: %+v", granted.Status.Credential)
		}

		// Verify VAP blocks approver from tampering with status.credential.
		tampered := granted.DeepCopy()
		tampered.Status.Credential.Key = "other"
		if err := aliceClient.Status().Update(ctx, tampered); err == nil {
			t.Fatal("expected VAP to block approver modifying status.credential")
		}

		// Verify VAP blocks even controller from writing cross-namespace status.credential.
		crossNS := granted.DeepCopy()
		crossNS.Status.Credential.SecretRef.Namespace = "other-ns"
		if err := ctrlClient.Status().Update(ctx, crossNS); err == nil || !strings.Contains(err.Error(), "spec.requester.namespace") {
			t.Fatalf("expected VAP cross-namespace rejection, got %v", err)
		}

		// Release request -> objects deleted.
		patch := client.RawPatch(types.MergePatchType, []byte(`{"spec":{"released":true}}`))
		if err := reqClient.Patch(ctx, granted, patch); err != nil {
			t.Fatalf("release: %v", err)
		}
		waitPhase(ar.Name, v1alpha1.PhaseReleased)
		assertCredentialGone(granted)
	})

	t.Run("revoke deletes credential objects", func(t *testing.T) {
		ar := createAndApprove("cred-revoke", nil)
		granted := waitPhase(ar.Name, v1alpha1.PhaseGranted)

		granted.Status.Phase = v1alpha1.PhaseRevoked
		granted.Status.Decision = &v1alpha1.Decision{
			By:    "kubernetes:alice",
			At:    metav1.NewTime(nowFn()),
			Entry: "alice",
		}
		if err := aliceClient.Status().Update(ctx, granted); err != nil {
			t.Fatalf("revoke: %v", err)
		}
		assertCredentialGone(granted)
	})

	t.Run("expiry deletes credential objects", func(t *testing.T) {
		dur := 2 * time.Second
		ar := createAndApprove("cred-expire", &dur)
		granted := waitPhase(ar.Name, v1alpha1.PhaseGranted)

		nowMu.Lock()
		fakeNow = fakeNow.Add(10 * time.Second)
		nowMu.Unlock()

		waitPhase(ar.Name, v1alpha1.PhaseExpired)
		assertCredentialGone(granted)
	})

	t.Run("provider returning cross-namespace CredentialRef is denied before Grant", func(t *testing.T) {
		credProv.overrideCredNS = "other-ns"
		t.Cleanup(func() { credProv.overrideCredNS = "" })

		credProv.mu.Lock()
		beforeCalls := credProv.grantCalls
		credProv.mu.Unlock()

		ar := createAndApprove("cred-cross-ns", nil)
		denied := waitPhase(ar.Name, v1alpha1.PhaseDenied)
		cond := meta.FindStatusCondition(denied.Status.Conditions, v1alpha1.ConditionGranted)
		if cond == nil || cond.Reason != "ProviderValidationFailed" {
			t.Fatalf("expected ProviderValidationFailed condition, got %+v", cond)
		}

		credProv.mu.Lock()
		afterCalls := credProv.grantCalls
		credProv.mu.Unlock()
		if afterCalls != beforeCalls {
			t.Fatalf("Grant should not have been called for cross-namespace CredentialRef (calls %d -> %d)", beforeCalls, afterCalls)
		}
	})

	t.Run("concurrent revocation during staging never exposes readable credential", func(t *testing.T) {
		// Unprivileged requester client (no system:masters) to verify read access
		// is NEVER granted when revocation lands before activation commits.
		unprivReqCfg := rest.CopyConfig(cfg)
		unprivReqCfg.Impersonate = rest.ImpersonationConfig{
			UserName: testRequesterUsername,
			Groups:   []string{"system:serviceaccounts", "system:serviceaccounts:jita", "system:authenticated"},
		}
		unprivReqClient, err := client.New(unprivReqCfg, client.Options{Scheme: scheme})
		if err != nil {
			t.Fatalf("create unprivileged requester client: %v", err)
		}

		credProv.mu.Lock()
		publishBefore := credProv.publishCalls
		credProv.mu.Unlock()

		var once sync.Once
		revokedCh := make(chan struct{})
		credProv.mu.Lock()
		credProv.afterGrant = func(ctx context.Context, gctx provider.GrantContext) {
			if gctx.Request.Name != "cred-concurrent-revoke" {
				return
			}
			once.Do(func() {
				// Staged Secret exists, but requester MUST NOT be able to read it yet.
				secKey := types.NamespacedName{
					Namespace: gctx.Requester.Namespace,
					Name:      credential.SecretName(credProv.name, gctx.Request.UID),
				}
				if err := adminClient.Get(ctx, secKey, &corev1.Secret{}); err != nil {
					t.Errorf("expected staged Secret to exist during Grant: %v", err)
				}
				if err := unprivReqClient.Get(ctx, secKey, &corev1.Secret{}); !apierrors.IsForbidden(err) {
					t.Errorf("requester read staged Secret before activation: got %v, want Forbidden", err)
				}

				var live v1alpha1.AccessRequest
				if err := adminClient.Get(ctx, client.ObjectKeyFromObject(gctx.Request), &live); err != nil {
					t.Errorf("get live request during Grant: %v", err)
					close(revokedCh)
					return
				}
				live.Status.Phase = v1alpha1.PhaseRevoked
				live.Status.Decision = &v1alpha1.Decision{
					By:    "kubernetes:alice",
					At:    metav1.NewTime(nowFn()),
					Entry: "alice",
				}
				if err := aliceClient.Status().Update(ctx, &live); err != nil {
					t.Errorf("concurrent revoke during Grant: %v", err)
				}
				close(revokedCh)
			})
		}
		credProv.mu.Unlock()
		t.Cleanup(func() {
			credProv.mu.Lock()
			credProv.afterGrant = nil
			credProv.mu.Unlock()
		})

		ar := createAndApprove("cred-concurrent-revoke", nil)
		select {
		case <-revokedCh:
		case <-time.After(10 * time.Second):
			t.Fatal("timed out waiting for concurrent revoke hook to fire")
		}
		waitPhase(ar.Name, v1alpha1.PhaseRevoked)
		assertCredentialGone(ar)

		credProv.mu.Lock()
		publishAfter := credProv.publishCalls
		credProv.mu.Unlock()
		if publishAfter != publishBefore {
			t.Fatalf("Publish must not run after pre-activation revocation (calls %d -> %d)", publishBefore, publishAfter)
		}

		secKey := types.NamespacedName{
			Namespace: ar.Spec.Requester.Namespace,
			Name:      credential.SecretName(credProv.name, ar.UID),
		}
		if err := unprivReqClient.Get(ctx, secKey, &corev1.Secret{}); !apierrors.IsForbidden(err) {
			t.Fatalf("requester Get after revoked rollback = %v, want Forbidden", err)
		}
	})

	t.Run("catalog change during staging blocks first publication", func(t *testing.T) {
		origCatalog := &v1alpha1.AccessCatalog{}
		if err := adminClient.Get(ctx, types.NamespacedName{Name: v1alpha1.DefaultAccessCatalogName}, origCatalog); err != nil {
			t.Fatalf("get catalog: %v", err)
		}
		var mutated atomic.Bool
		credProv.mu.Lock()
		credProv.afterGrant = func(hookCtx context.Context, _ provider.GrantContext) {
			if !mutated.CompareAndSwap(false, true) {
				return
			}
			var liveCat v1alpha1.AccessCatalog
			if err := adminClient.Get(hookCtx, types.NamespacedName{Name: v1alpha1.DefaultAccessCatalogName}, &liveCat); err != nil {
				t.Errorf("get catalog in hook: %v", err)
				return
			}
			// Remove the requester subject while staging is complete, before Publish.
			liveCat.Spec.Subjects = []v1alpha1.Subject{saSubjectEntry("other-requester", v1alpha1.ServiceAccountReference{Namespace: "jita", Name: "nobody"})}
			if err := adminClient.Update(hookCtx, &liveCat); err != nil {
				t.Errorf("update catalog in hook: %v", err)
			}
		}
		credProv.mu.Unlock()
		t.Cleanup(func() {
			credProv.mu.Lock()
			credProv.afterGrant = nil
			credProv.mu.Unlock()
			var liveCat v1alpha1.AccessCatalog
			if err := adminClient.Get(ctx, types.NamespacedName{Name: v1alpha1.DefaultAccessCatalogName}, &liveCat); err == nil {
				liveCat.Spec = origCatalog.Spec
				_ = adminClient.Update(ctx, &liveCat)
			}
		})

		ar := createAndApprove("cred-race-catalog-stage", nil)
		revoked := waitPhase(ar.Name, v1alpha1.PhaseRevoked)
		assertCredentialGone(revoked)
		if cond := meta.FindStatusCondition(revoked.Status.Conditions, v1alpha1.ConditionCredentialPublished); cond != nil && cond.Status == metav1.ConditionTrue {
			t.Fatalf("expected CredentialPublished never True when catalog changed during staging, got %+v", cond)
		}
		// Restore catalog immediately for subsequent subtests.
		var liveCat v1alpha1.AccessCatalog
		if err := adminClient.Get(ctx, types.NamespacedName{Name: v1alpha1.DefaultAccessCatalogName}, &liveCat); err != nil {
			t.Fatalf("get catalog to restore: %v", err)
		}
		liveCat.Spec = origCatalog.Spec
		if err := adminClient.Update(ctx, &liveCat); err != nil {
			t.Fatalf("restore catalog: %v", err)
		}
	})

	t.Run("requester ServiceAccount replacement during staging blocks first publication", func(t *testing.T) {
		var replaced atomic.Bool
		credProv.mu.Lock()
		credProv.afterGrant = func(hookCtx context.Context, _ provider.GrantContext) {
			if !replaced.CompareAndSwap(false, true) {
				return
			}
			if err := adminClient.Delete(hookCtx, &corev1.ServiceAccount{
				ObjectMeta: metav1.ObjectMeta{Name: "jita-requester", Namespace: "jita"},
			}); err != nil {
				t.Errorf("delete requester SA in hook: %v", err)
				return
			}
			if err := adminClient.Create(hookCtx, &corev1.ServiceAccount{
				ObjectMeta: metav1.ObjectMeta{Name: "jita-requester", Namespace: "jita"},
			}); err != nil {
				t.Errorf("recreate requester SA in hook: %v", err)
			}
		}
		credProv.mu.Unlock()
		t.Cleanup(func() {
			credProv.mu.Lock()
			credProv.afterGrant = nil
			credProv.mu.Unlock()
		})

		ar := createAndApprove("cred-race-sa-uid-stage", nil)
		revoked := waitPhase(ar.Name, v1alpha1.PhaseRevoked)
		assertCredentialGone(revoked)
		if cond := meta.FindStatusCondition(revoked.Status.Conditions, v1alpha1.ConditionCredentialPublished); cond != nil && cond.Status == metav1.ConditionTrue {
			t.Fatalf("expected CredentialPublished never True when requester SA replaced during staging, got %+v", cond)
		}
		// Refresh reqSA and reqClient with the recreated SA UID for subsequent subtests.
		if err := adminClient.Get(ctx, types.NamespacedName{Namespace: "jita", Name: "jita-requester"}, reqSA); err != nil {
			t.Fatalf("refresh recreated requester SA: %v", err)
		}
		reqCfg.Impersonate.UID = string(reqSA.UID)
		var err error
		reqClient, err = client.New(reqCfg, client.Options{Scheme: scheme})
		if err != nil {
			t.Fatalf("recreate reqClient: %v", err)
		}
	})

	t.Run("catalog change between publish and post-verify triggers immediate rollback", func(t *testing.T) {
		origCatalog := &v1alpha1.AccessCatalog{}
		if err := adminClient.Get(ctx, types.NamespacedName{Name: v1alpha1.DefaultAccessCatalogName}, origCatalog); err != nil {
			t.Fatalf("get catalog: %v", err)
		}
		var mutated atomic.Bool
		credProv.mu.Lock()
		credProv.afterPublish = func(hookCtx context.Context, _ provider.GrantContext) {
			if !mutated.CompareAndSwap(false, true) {
				return
			}
			var liveCat v1alpha1.AccessCatalog
			if err := adminClient.Get(hookCtx, types.NamespacedName{Name: v1alpha1.DefaultAccessCatalogName}, &liveCat); err != nil {
				t.Errorf("get catalog in afterPublish hook: %v", err)
				return
			}
			// Mutate catalog after Role/RoleBinding creation, before post-publish verify.
			liveCat.Spec.Grants[0].DefaultDuration = metav1.Duration{Duration: 10 * time.Minute}
			if err := adminClient.Update(hookCtx, &liveCat); err != nil {
				t.Errorf("update catalog in afterPublish hook: %v", err)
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

		ar := createAndApprove("cred-race-post-verify", nil)
		revoked := waitPhase(ar.Name, v1alpha1.PhaseRevoked)
		assertCredentialGone(revoked)
		if cond := meta.FindStatusCondition(revoked.Status.Conditions, v1alpha1.ConditionCredentialPublished); cond != nil && cond.Status == metav1.ConditionTrue {
			t.Fatalf("expected CredentialPublished never True on post-verify mismatch, got %+v", cond)
		}
		// Restore catalog immediately for subsequent subtests.
		var liveCat v1alpha1.AccessCatalog
		if err := adminClient.Get(ctx, types.NamespacedName{Name: v1alpha1.DefaultAccessCatalogName}, &liveCat); err != nil {
			t.Fatalf("get catalog to restore: %v", err)
		}
		liveCat.Spec = origCatalog.Spec
		if err := adminClient.Update(ctx, &liveCat); err != nil {
			t.Fatalf("restore catalog: %v", err)
		}
	})

	t.Run("transient publish failure retries safely while post-publication drift revokes", func(t *testing.T) {
		var attempts atomic.Int32
		credProv.mu.Lock()
		credProv.publishErr = func(_ context.Context, _ provider.GrantContext) error {
			if attempts.Add(1) == 1 {
				return fmt.Errorf("%w: simulated pre-bind apiserver error", provider.ErrPreBind)
			}
			return nil
		}
		credProv.mu.Unlock()
		t.Cleanup(func() {
			credProv.mu.Lock()
			credProv.publishErr = nil
			credProv.mu.Unlock()
		})

		ar := createAndApprove("cred-publish-retry", nil)
		waitUntil(t, 10*time.Second, "CredentialPublished=True after transient Publish retry", func() bool {
			var cur v1alpha1.AccessRequest
			if err := adminClient.Get(ctx, types.NamespacedName{Namespace: "jita", Name: ar.Name}, &cur); err != nil {
				return false
			}
			cond := meta.FindStatusCondition(cur.Status.Conditions, v1alpha1.ConditionCredentialPublished)
			return cur.Status.Phase == v1alpha1.PhaseGranted && cond != nil && cond.Status == metav1.ConditionTrue
		})
		if attempts.Load() < 2 {
			t.Fatalf("expected at least 2 Publish attempts, got %d", attempts.Load())
		}

		// After publication succeeded, deleting the RoleBinding must be treated as
		// external drift and revoke the grant rather than resurrecting the binding.
		var published v1alpha1.AccessRequest
		if err := adminClient.Get(ctx, types.NamespacedName{Namespace: "jita", Name: ar.Name}, &published); err != nil {
			t.Fatalf("get published request: %v", err)
		}
		rb := &rbacv1.RoleBinding{ObjectMeta: metav1.ObjectMeta{
			Namespace: published.Spec.Requester.Namespace,
			Name:      credential.SecretName(credProv.name, published.UID),
		}}
		if err := adminClient.Delete(ctx, rb); err != nil {
			t.Fatalf("delete RoleBinding after publish: %v", err)
		}
		revoked := waitPhase(ar.Name, v1alpha1.PhaseRevoked)
		assertCredentialGone(revoked)
	})

	t.Run("authorization change after PreparePublish never creates RoleBinding", func(t *testing.T) {
		origCatalog := &v1alpha1.AccessCatalog{}
		if err := adminClient.Get(ctx, types.NamespacedName{Name: v1alpha1.DefaultAccessCatalogName}, origCatalog); err != nil {
			t.Fatalf("get catalog: %v", err)
		}
		credProv.mu.Lock()
		publishBefore := credProv.publishCalls
		credProv.mu.Unlock()

		var mutated atomic.Bool
		credProv.mu.Lock()
		credProv.afterPrepare = func(hookCtx context.Context, _ provider.GrantContext) {
			if !mutated.CompareAndSwap(false, true) {
				return
			}
			var liveCat v1alpha1.AccessCatalog
			if err := adminClient.Get(hookCtx, types.NamespacedName{Name: v1alpha1.DefaultAccessCatalogName}, &liveCat); err != nil {
				t.Errorf("get catalog in afterPrepare hook: %v", err)
				return
			}
			// Remove the requester subject AFTER PreparePublish (Secret check + Role
			// creation) has completed, immediately before the final pre-bind check.
			liveCat.Spec.Subjects = []v1alpha1.Subject{saSubjectEntry("other-requester", v1alpha1.ServiceAccountReference{Namespace: "jita", Name: "nobody"})}
			if err := adminClient.Update(hookCtx, &liveCat); err != nil {
				t.Errorf("update catalog in afterPrepare hook: %v", err)
			}
		}
		credProv.mu.Unlock()
		t.Cleanup(func() {
			credProv.mu.Lock()
			credProv.afterPrepare = nil
			credProv.mu.Unlock()
			var liveCat v1alpha1.AccessCatalog
			if err := adminClient.Get(ctx, types.NamespacedName{Name: v1alpha1.DefaultAccessCatalogName}, &liveCat); err == nil {
				liveCat.Spec = origCatalog.Spec
				_ = adminClient.Update(ctx, &liveCat)
			}
		})

		ar := createAndApprove("cred-race-after-prepare", nil)
		revoked := waitPhase(ar.Name, v1alpha1.PhaseRevoked)
		assertCredentialGone(revoked)

		credProv.mu.Lock()
		publishAfter := credProv.publishCalls
		credProv.mu.Unlock()
		if publishAfter != publishBefore {
			t.Fatalf("Publish (RoleBinding Create) must NEVER be called when authorization changes after PreparePublish (calls %d -> %d)", publishBefore, publishAfter)
		}
		// Restore catalog immediately for subsequent subtests.
		var liveCat v1alpha1.AccessCatalog
		if err := adminClient.Get(ctx, types.NamespacedName{Name: v1alpha1.DefaultAccessCatalogName}, &liveCat); err != nil {
			t.Fatalf("get catalog to restore: %v", err)
		}
		liveCat.Spec = origCatalog.Spec
		if err := adminClient.Update(ctx, &liveCat); err != nil {
			t.Fatalf("restore catalog: %v", err)
		}
	})

	t.Run("recreated AccessCatalog with same generation between publish and post-verify revokes", func(t *testing.T) {
		origCatalog := &v1alpha1.AccessCatalog{}
		if err := adminClient.Get(ctx, types.NamespacedName{Name: v1alpha1.DefaultAccessCatalogName}, origCatalog); err != nil {
			t.Fatalf("get catalog: %v", err)
		}
		var recreated atomic.Bool
		credProv.mu.Lock()
		credProv.afterPublish = func(hookCtx context.Context, _ provider.GrantContext) {
			if !recreated.CompareAndSwap(false, true) {
				return
			}
			// Delete and recreate AccessCatalog so metadata.generation resets to 1
			// while UID changes.
			if err := adminClient.Delete(hookCtx, &v1alpha1.AccessCatalog{
				ObjectMeta: metav1.ObjectMeta{Name: v1alpha1.DefaultAccessCatalogName},
			}); err != nil {
				t.Errorf("delete catalog in afterPublish: %v", err)
				return
			}
			fresh := &v1alpha1.AccessCatalog{
				ObjectMeta: metav1.ObjectMeta{Name: v1alpha1.DefaultAccessCatalogName},
				Spec:       origCatalog.Spec,
			}
			if err := adminClient.Create(hookCtx, fresh); err != nil {
				t.Errorf("recreate catalog in afterPublish: %v", err)
				return
			}
			// Re-mirror AccessProvider binding on the recreated catalog status.
			fresh.Status = origCatalog.Status
			if err := ctrlClient.Status().Update(hookCtx, fresh); err != nil {
				t.Errorf("update recreated catalog status: %v", err)
			}
		}
		credProv.mu.Unlock()
		t.Cleanup(func() {
			credProv.mu.Lock()
			credProv.afterPublish = nil
			credProv.mu.Unlock()
		})

		ar := createAndApprove("cred-race-recreated-catalog-uid", nil)
		revoked := waitPhase(ar.Name, v1alpha1.PhaseRevoked)
		assertCredentialGone(revoked)
		if cond := meta.FindStatusCondition(revoked.Status.Conditions, v1alpha1.ConditionCredentialPublished); cond != nil && cond.Status == metav1.ConditionTrue {
			t.Fatalf("expected CredentialPublished never True when AccessCatalog UID changed during publish, got %+v", cond)
		}
		// Wait for GrantStatusReconciler to re-validate the recreated catalog UID
		// before subsequent subtests run.
		waitUntil(t, 10*time.Second, "AccessProvider synced to recreated catalog UID", func() bool {
			var curCat v1alpha1.AccessCatalog
			var curAP v1alpha1.AccessProvider
			if err := adminClient.Get(ctx, types.NamespacedName{Name: v1alpha1.DefaultAccessCatalogName}, &curCat); err != nil {
				return false
			}
			if err := adminClient.Get(ctx, types.NamespacedName{Name: credProv.name}, &curAP); err != nil {
				return false
			}
			return curAP.Status.ObservedCatalogUID == string(curCat.UID) && curAP.Status.ObservedCatalogGeneration == curCat.Generation
		})
	})

	t.Run("ambiguous Publish error withdraws committed RoleBinding immediately before retry", func(t *testing.T) {
		var attempts atomic.Int32
		var absentOnRetry atomic.Bool
		credProv.mu.Lock()
		credProv.publishHook = func(hookCtx context.Context, gctx provider.GrantContext) error {
			n := attempts.Add(1)
			if n == 1 {
				// Commit the RoleBinding to the API server, then return a simulated
				// lost-response/timeout error (not wrapping ErrPreBind).
				if err := credProv.store.Publish(hookCtx, gctx); err != nil {
					return err
				}
				return errors.New("simulated lost response after RoleBinding commit")
			}
			// Before attempt 2 creates the RoleBinding, verify attempt 1's
			// committed RoleBinding was actually withdrawn.
			key := types.NamespacedName{
				Namespace: gctx.Requester.Namespace,
				Name:      credential.SecretName(credProv.name, gctx.Request.UID),
			}
			if err := adminClient.Get(hookCtx, key, &rbacv1.RoleBinding{}); apierrors.IsNotFound(err) {
				absentOnRetry.Store(true)
			}
			return credProv.store.Publish(hookCtx, gctx)
		}
		credProv.mu.Unlock()
		t.Cleanup(func() {
			credProv.mu.Lock()
			credProv.publishHook = nil
			credProv.mu.Unlock()
		})

		ar := createAndApprove("cred-ambiguous-publish", nil)
		waitUntil(t, 10*time.Second, "CredentialPublished=True after ambiguous publish withdrawal and retry", func() bool {
			var cur v1alpha1.AccessRequest
			if err := adminClient.Get(ctx, types.NamespacedName{Namespace: "jita", Name: ar.Name}, &cur); err != nil {
				return false
			}
			cond := meta.FindStatusCondition(cur.Status.Conditions, v1alpha1.ConditionCredentialPublished)
			return cur.Status.Phase == v1alpha1.PhaseGranted && cond != nil && cond.Status == metav1.ConditionTrue
		})
		if !absentOnRetry.Load() {
			t.Fatal("expected RoleBinding committed during ambiguous attempt 1 to be withdrawn before attempt 2")
		}
		// Clean up.
		patch := client.RawPatch(types.MergePatchType, []byte(`{"spec":{"released":true}}`))
		if err := reqClient.Patch(ctx, ar, patch); err != nil {
			t.Fatalf("release: %v", err)
		}
		waitPhase(ar.Name, v1alpha1.PhaseReleased)
		assertCredentialGone(ar)
	})

	t.Run("restart retiring last delivery namespace sweeps orphans under namespaced RBAC", func(t *testing.T) {
		ar := createAndApprove("cred-restart-orphan", nil)
		granted := waitPhase(ar.Name, v1alpha1.PhaseGranted)
		secKey := types.NamespacedName{
			Namespace: granted.Spec.Requester.Namespace,
			Name:      credential.SecretName(credProv.name, granted.UID),
		}
		// Wait for two-phase Publish to finish creating Role and RoleBinding
		// before stopping the manager.
		waitUntil(t, 10*time.Second, "credential published before restart", func() bool {
			for _, obj := range []client.Object{&corev1.Secret{}, &rbacv1.Role{}, &rbacv1.RoleBinding{}} {
				if err := adminClient.Get(ctx, secKey, obj); err != nil {
					return false
				}
			}
			return true
		})

		// Stop the active manager before deleting the AccessRequest so the
		// credential Secret, Role, and RoleBinding are stranded while offline.
		if err := stopMgr(); err != nil {
			t.Fatalf("initial manager stop: %v", err)
		}
		if err := adminClient.Delete(ctx, granted); err != nil {
			t.Fatalf("delete AccessRequest while controller offline: %v", err)
		}

		// Grant the restarted controller ONLY namespaced Secret/Role/RoleBinding
		// permissions in "jita" (no cluster-wide list!) plus normal controller read RBAC.
		cleanupRole := &rbacv1.Role{
			ObjectMeta: metav1.ObjectMeta{Name: "cred-cleanup-only", Namespace: "jita"},
			Rules: []rbacv1.PolicyRule{
				{APIGroups: []string{""}, Resources: []string{"secrets"}, Verbs: []string{"get", "list", "watch", "delete"}},
				{APIGroups: []string{"rbac.authorization.k8s.io"}, Resources: []string{"roles", "rolebindings"}, Verbs: []string{"get", "list", "watch", "delete"}},
				{APIGroups: []string{"jita.axolotl.cloud"}, Resources: []string{"accessrequests"}, Verbs: []string{"get", "list", "watch"}},
				{APIGroups: []string{"jita.axolotl.cloud"}, Resources: []string{"accessrequests/status"}, Verbs: []string{"update"}},
			},
		}
		if err := adminClient.Create(ctx, cleanupRole); err != nil {
			t.Fatalf("create cleanup Role: %v", err)
		}
		cleanupRB := &rbacv1.RoleBinding{
			ObjectMeta: metav1.ObjectMeta{Name: "cred-cleanup-only", Namespace: "jita"},
			Subjects:   []rbacv1.Subject{{Kind: rbacv1.ServiceAccountKind, Name: "jita-controller", Namespace: "jita-system"}},
			RoleRef:    rbacv1.RoleRef{APIGroup: rbacv1.GroupName, Kind: "Role", Name: cleanupRole.Name},
		}
		if err := adminClient.Create(ctx, cleanupRB); err != nil {
			t.Fatalf("create cleanup RoleBinding: %v", err)
		}
		cleanupClusterRole := &rbacv1.ClusterRole{
			ObjectMeta: metav1.ObjectMeta{Name: "cred-cleanup-only-reads"},
			Rules: []rbacv1.PolicyRule{
				{APIGroups: []string{""}, Resources: []string{"serviceaccounts"}, Verbs: []string{"get", "list", "watch"}},
				{APIGroups: []string{"jita.axolotl.cloud"}, Resources: []string{"accesscatalogs", "accessproviders", "identitysources"}, Verbs: []string{"get", "list", "watch"}},
				{APIGroups: []string{"jita.axolotl.cloud"}, Resources: []string{"accessproviders/status"}, ResourceNames: []string{credProv.name}, Verbs: []string{"update", "patch"}},
			},
		}
		if err := adminClient.Create(ctx, cleanupClusterRole); err != nil {
			t.Fatalf("create cleanup ClusterRole: %v", err)
		}
		cleanupCRB := &rbacv1.ClusterRoleBinding{
			ObjectMeta: metav1.ObjectMeta{Name: "cred-cleanup-only-reads"},
			Subjects:   []rbacv1.Subject{{Kind: rbacv1.ServiceAccountKind, Name: "jita-controller", Namespace: "jita-system"}},
			RoleRef:    rbacv1.RoleRef{APIGroup: rbacv1.GroupName, Kind: "ClusterRole", Name: cleanupClusterRole.Name},
		}
		if err := adminClient.Create(ctx, cleanupCRB); err != nil {
			t.Fatalf("create cleanup ClusterRoleBinding: %v", err)
		}
		namespacedCtrlCfg := rest.CopyConfig(cfg)
		namespacedCtrlCfg.Impersonate = rest.ImpersonationConfig{
			UserName: testControllerUsername,
			Groups:   []string{"system:authenticated"},
		}

		// Restart controller with ALL delivery namespaces retired (Namespaces empty,
		// CleanupNamespaces: ["jita"]). It must stay in cleanup-only mode and NEVER
		// attempt cluster-wide Secret/Role/RoleBinding lists.
		restartedProv := &fakeCredProvider{
			name:   "cred-test",
			key:    "talosconfig",
			envVar: "TALOSCONFIG",
			store: credential.SecretStore{
				ProviderName:      "cred-test",
				Namespaces:        nil,
				CleanupNamespaces: []string{"jita"},
			},
		}
		skip := true
		mgr2, err := ctrl.NewManager(namespacedCtrlCfg, ctrl.Options{
			Scheme:                 scheme,
			Cache:                  CacheOptions("jita", restartedProv),
			Metrics:                metricsserver.Options{BindAddress: "0"},
			HealthProbeBindAddress: "0",
			Controller:             config.Controller{SkipNameValidation: &skip},
		})
		if err != nil {
			t.Fatalf("create restarted manager: %v", err)
		}
		restartedProv.store.Client = mgr2.GetClient()
		restartedProv.store.APIReader = mgr2.GetAPIReader()
		rec2 := &AccessRequestReconciler{
			Client:    mgr2.GetClient(),
			APIReader: mgr2.GetAPIReader(),
			Providers: []provider.Provider{restartedProv},
			Namespace: "jita",
			Clock:     nowFn,
		}
		if err := rec2.SetupWithManager(mgr2); err != nil {
			t.Fatalf("setup restarted reconciler: %v", err)
		}
		mgr2Ctx, cancelMgr2 := context.WithCancel(ctx)
		mgr2Done := make(chan error, 1)
		go func() { mgr2Done <- mgr2.Start(mgr2Ctx) }()
		t.Cleanup(func() {
			cancelMgr2()
			if err := <-mgr2Done; err != nil {
				t.Errorf("restarted manager exit error: %v", err)
			}
		})
		if !mgr2.GetCache().WaitForCacheSync(ctx) {
			t.Fatal("restarted cache did not sync")
		}

		assertCredentialGone(granted)
		if err := restartedProv.store.VerifyDrained(ctx, "jita"); err != nil {
			t.Fatalf("VerifyDrained after cleanup-only restart orphan sweep failed: %v", err)
		}
	})
}

type failingCatalogReader struct {
	client.Reader
	onGet func()
	err   error
}

func (f *failingCatalogReader) Get(ctx context.Context, key client.ObjectKey, obj client.Object, opts ...client.GetOption) error {
	if _, ok := obj.(*v1alpha1.AccessCatalog); ok {
		if f.onGet != nil {
			f.onGet()
		}
		return f.err
	}
	return f.Reader.Get(ctx, key, obj, opts...)
}

// TestReconcileProvisionedCatalogReadErrorSpanningExpiryRevokesImmediately
// verifies that if readCatalog latency spans past status.expiresAt on a
// Granted request, retryBeforeExpiry immediately revokes on the independent
// rollback budget and transitions to PhaseExpired instead of scheduling
// another retry or returning a bare error.
func TestReconcileProvisionedCatalogReadErrorSpanningExpiryRequeuesPositive(t *testing.T) {
	scheme := runtime.NewScheme()
	for _, add := range []func(*runtime.Scheme) error{
		corev1.AddToScheme,
		rbacv1.AddToScheme,
		v1alpha1.AddToScheme,
	} {
		if err := add(scheme); err != nil {
			t.Fatal(err)
		}
	}

	baseTime := time.Date(2026, 12, 12, 12, 0, 0, 0, time.UTC)
	grantedAt := metav1.NewTime(baseTime.Add(-10 * time.Minute))
	expires := metav1.NewTime(baseTime.Add(500 * time.Millisecond))
	ar := &v1alpha1.AccessRequest{
		ObjectMeta: metav1.ObjectMeta{Name: "expiring-ar", Namespace: "jita", UID: "uid-exp"},
		Spec:       v1alpha1.AccessRequestSpec{Grant: "cred-grant", Requester: v1alpha1.ServiceAccountReference{Namespace: "jita", Name: "agent"}},
		Status: v1alpha1.AccessRequestStatus{
			Phase:     v1alpha1.PhaseGranted,
			Provider:  "cred-test",
			GrantRef:  "ref",
			GrantedAt: &grantedAt,
			ExpiresAt: &expires,
			Conditions: []metav1.Condition{
				{
					Type:   v1alpha1.ConditionCredentialPublished,
					Status: metav1.ConditionTrue,
					Reason: "Published",
				},
			},
		},
	}
	fc := fake.NewClientBuilder().WithScheme(scheme).WithStatusSubresource(ar).WithObjects(ar).Build()

	now := baseTime
	reader := &failingCatalogReader{
		Reader: fc,
		onGet: func() {
			// Simulate readCatalog latency spanning past ExpiresAt.
			now = baseTime.Add(2 * time.Second)
		},
		err: errors.New("transient apiserver read error"),
	}
	rec := &AccessRequestReconciler{
		Client:    fc,
		APIReader: reader,
		Namespace: "jita",
		Clock:     func() time.Time { return now },
	}
	p := &fakeCredProvider{name: "cred-test", store: credential.SecretStore{ProviderName: "cred-test", Client: fc, APIReader: fc}}
	if _, err := rec.reconcileProvisioned(context.Background(), ar, p); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	var got v1alpha1.AccessRequest
	if err := fc.Get(context.Background(), client.ObjectKeyFromObject(ar), &got); err != nil {
		t.Fatalf("get AccessRequest: %v", err)
	}
	if got.Status.Phase != v1alpha1.PhaseExpired {
		t.Fatalf("expected immediate PhaseExpired when catalog read error spans expiry, got %s", got.Status.Phase)
	}
}

// TestPendingPublicationWithdrawsLeftoverBindingWhenAuthUnavailable verifies
// that if a crash or ambiguous write left a readable RoleBinding while
// CredentialPublished=False (PendingPublication), and live authorization is
// unavailable on retry (for example a catalog read failure), the controller
// actively deletes the unverified RoleBinding while keeping the staged Secret
// intact for retry.
func TestPendingPublicationWithdrawsLeftoverBindingWhenAuthUnavailable(t *testing.T) {
	scheme := runtime.NewScheme()
	for _, add := range []func(*runtime.Scheme) error{
		corev1.AddToScheme,
		rbacv1.AddToScheme,
		v1alpha1.AddToScheme,
	} {
		if err := add(scheme); err != nil {
			t.Fatal(err)
		}
	}

	baseTime := time.Date(2026, 12, 12, 12, 0, 0, 0, time.UTC)
	grantedAt := metav1.NewTime(baseTime.Add(-1 * time.Minute))
	expires := metav1.NewTime(baseTime.Add(15 * time.Minute))
	ar := &v1alpha1.AccessRequest{
		ObjectMeta: metav1.ObjectMeta{Name: "interrupted-ar", Namespace: "jita", UID: "uid-int", Generation: 1},
		Spec: v1alpha1.AccessRequestSpec{
			Grant:        "cred-grant",
			Requester:    v1alpha1.ServiceAccountReference{Namespace: "jita", Name: "agent"},
			RequesterUID: "sa-uid-1",
		},
		Status: v1alpha1.AccessRequestStatus{
			Phase:     v1alpha1.PhaseGranted,
			Provider:  "cred-test",
			GrantRef:  "ref",
			GrantedAt: &grantedAt,
			ExpiresAt: &expires,
			Credential: &v1alpha1.CredentialRef{
				SecretRef: v1alpha1.SecretReference{Namespace: "jita", Name: credential.SecretName("cred-test", "uid-int")},
				Key:       "talosconfig",
				EnvVar:    "TALOSCONFIG",
			},
			Conditions: []metav1.Condition{
				{
					Type:   v1alpha1.ConditionCredentialPublished,
					Status: metav1.ConditionFalse,
					Reason: "PendingPublication",
				},
			},
		},
	}
	fc := fake.NewClientBuilder().WithScheme(scheme).WithObjects(ar).Build()
	store := credential.SecretStore{ProviderName: "cred-test", Client: fc, APIReader: fc}
	gctx := provider.GrantContext{
		Request:   ar,
		Requester: ar.Spec.Requester,
		ExpiresAt: expires.Time,
	}
	// Simulate a crash right after RoleBinding Create committed, before
	// post-verification and ConditionCredentialPublished=True were written.
	if err := store.Ensure(context.Background(), gctx, map[string][]byte{"talosconfig": []byte("secret")}); err != nil {
		t.Fatalf("seed leftover credential objects: %v", err)
	}

	key := types.NamespacedName{Namespace: "jita", Name: credential.SecretName("cred-test", ar.UID)}
	if err := fc.Get(context.Background(), key, &rbacv1.RoleBinding{}); err != nil {
		t.Fatalf("expected seeded RoleBinding to exist: %v", err)
	}

	reader := &failingCatalogReader{
		Reader: fc,
		err:    errors.New("simulated catalog read outage after restart"),
	}
	rec := &AccessRequestReconciler{
		Client:    fc,
		APIReader: reader,
		Namespace: "jita",
		Clock:     func() time.Time { return baseTime },
	}
	p := &fakeCredProvider{name: "cred-test", store: store, key: "talosconfig", envVar: "TALOSCONFIG"}
	res, err := rec.reconcileProvisioned(context.Background(), ar, p)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if res.RequeueAfter <= 0 {
		t.Fatalf("expected positive RequeueAfter, got %v", res.RequeueAfter)
	}
	// Leftover unverified RoleBinding MUST be withdrawn immediately.
	if err := fc.Get(context.Background(), key, &rbacv1.RoleBinding{}); !apierrors.IsNotFound(err) {
		t.Fatalf("expected leftover unverified RoleBinding deleted when auth unavailable, got %v", err)
	}
	// Staged Secret and Role remain intact for retry once auth recovers.
	if err := fc.Get(context.Background(), key, &corev1.Secret{}); err != nil {
		t.Fatalf("expected staged Secret preserved for retry, got %v", err)
	}
	if err := fc.Get(context.Background(), key, &rbacv1.Role{}); err != nil {
		t.Fatalf("expected staged Role preserved for retry, got %v", err)
	}
}

type ctxCheckingClient struct {
	client.Client
}

func (c *ctxCheckingClient) Get(ctx context.Context, key client.ObjectKey, obj client.Object, opts ...client.GetOption) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	return c.Client.Get(ctx, key, obj, opts...)
}

func (c *ctxCheckingClient) List(ctx context.Context, list client.ObjectList, opts ...client.ListOption) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	return c.Client.List(ctx, list, opts...)
}

func (c *ctxCheckingClient) Create(ctx context.Context, obj client.Object, opts ...client.CreateOption) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	return c.Client.Create(ctx, obj, opts...)
}

func (c *ctxCheckingClient) Delete(ctx context.Context, obj client.Object, opts ...client.DeleteOption) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	return c.Client.Delete(ctx, obj, opts...)
}

func (c *ctxCheckingClient) Update(ctx context.Context, obj client.Object, opts ...client.UpdateOption) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	return c.Client.Update(ctx, obj, opts...)
}

func (c *ctxCheckingClient) Status() client.SubResourceWriter {
	return &ctxCheckingStatusWriter{SubResourceWriter: c.Client.Status()}
}

type ctxCheckingStatusWriter struct {
	client.SubResourceWriter
}

func (w *ctxCheckingStatusWriter) Update(ctx context.Context, obj client.Object, opts ...client.SubResourceUpdateOption) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	return w.SubResourceWriter.Update(ctx, obj, opts...)
}

// TestPendingPublicationRecoveryWithdrawsBindingOnFailedOrphanSweep verifies
// that recovering a PendingPublication request with a leftover RoleBinding
// withdraws the unverified binding BEFORE an unrelated orphan-sweep error can
// block recovery.
func TestPendingPublicationRecoveryWithdrawsBindingOnFailedOrphanSweep(t *testing.T) {
	scheme := runtime.NewScheme()
	for _, add := range []func(*runtime.Scheme) error{
		corev1.AddToScheme,
		rbacv1.AddToScheme,
		v1alpha1.AddToScheme,
	} {
		if err := add(scheme); err != nil {
			t.Fatal(err)
		}
	}

	baseTime := time.Date(2026, 12, 12, 12, 0, 0, 0, time.UTC)
	grantedAt := metav1.NewTime(baseTime.Add(-1 * time.Minute))
	expires := metav1.NewTime(baseTime.Add(15 * time.Minute))
	ar := &v1alpha1.AccessRequest{
		ObjectMeta: metav1.ObjectMeta{Name: "orphan-err-ar", Namespace: "jita", UID: "uid-orphan-err", Generation: 1},
		Spec: v1alpha1.AccessRequestSpec{
			Grant:        "cred-grant",
			Requester:    v1alpha1.ServiceAccountReference{Namespace: "jita", Name: "agent"},
			RequesterUID: "sa-uid-1",
		},
		Status: v1alpha1.AccessRequestStatus{
			Phase:     v1alpha1.PhaseGranted,
			Provider:  "cred-test",
			GrantRef:  "ref",
			GrantedAt: &grantedAt,
			ExpiresAt: &expires,
			Credential: &v1alpha1.CredentialRef{
				SecretRef: v1alpha1.SecretReference{Namespace: "jita", Name: credential.SecretName("cred-test", "uid-orphan-err")},
				Key:       "talosconfig",
				EnvVar:    "TALOSCONFIG",
			},
			Conditions: []metav1.Condition{
				{
					Type:   v1alpha1.ConditionCredentialPublished,
					Status: metav1.ConditionFalse,
					Reason: "PendingPublication",
				},
			},
		},
	}
	fc := fake.NewClientBuilder().WithScheme(scheme).WithObjects(ar).Build()
	store := credential.SecretStore{ProviderName: "cred-test", Client: fc, APIReader: fc}
	gctx := provider.GrantContext{
		Request:   ar,
		Requester: ar.Spec.Requester,
		ExpiresAt: expires.Time,
	}
	if err := store.Ensure(context.Background(), gctx, map[string][]byte{"talosconfig": []byte("secret")}); err != nil {
		t.Fatalf("seed leftover credential objects: %v", err)
	}
	key := types.NamespacedName{Namespace: "jita", Name: credential.SecretName("cred-test", ar.UID)}
	if err := fc.Get(context.Background(), key, &rbacv1.RoleBinding{}); err != nil {
		t.Fatalf("expected seeded RoleBinding to exist: %v", err)
	}

	orphanErr := errors.New("simulated orphan sweep list failure")
	p := &fakeCredProvider{
		name:       "cred-test",
		store:      store,
		key:        "talosconfig",
		envVar:     "TALOSCONFIG",
		cleanupErr: orphanErr,
	}
	rec := &AccessRequestReconciler{
		Client:    fc,
		APIReader: fc,
		Namespace: "jita",
		Providers: []provider.Provider{p},
		Clock:     func() time.Time { return baseTime },
	}

	res, err := rec.reconcileProvisioned(context.Background(), ar, p)
	if err != nil {
		t.Fatalf("expected expiry-capped requeue (nil error) on transient orphan sweep error, got %v", err)
	}
	if res.RequeueAfter <= 0 || res.RequeueAfter > ar.Status.ExpiresAt.Sub(baseTime) {
		t.Fatalf("expected 0 < RequeueAfter <= remaining expiry, got %s", res.RequeueAfter)
	}
	// Even though orphan cleanup failed, the leftover unverified RoleBinding
	// MUST already be deleted.
	if err := fc.Get(context.Background(), key, &rbacv1.RoleBinding{}); !apierrors.IsNotFound(err) {
		t.Fatalf("expected leftover unverified RoleBinding deleted before failed orphan sweep, got %v", err)
	}
	if err := fc.Get(context.Background(), key, &corev1.Secret{}); err != nil {
		t.Fatalf("expected staged Secret preserved for retry, got %v", err)
	}
}

// TestPublishCancellationAfterCommitWithdrawsBinding verifies that if the
// reconcile context is canceled immediately after RoleBinding Create commits
// (either returning context.Canceled from Publish or hitting post-verify with
// a canceled context), rollback still reaches the API server using an
// independent bounded context and deletes the unverified binding.
func TestPublishCancellationAfterCommitWithdrawsBinding(t *testing.T) {
	scheme := runtime.NewScheme()
	for _, add := range []func(*runtime.Scheme) error{
		corev1.AddToScheme,
		rbacv1.AddToScheme,
		v1alpha1.AddToScheme,
	} {
		if err := add(scheme); err != nil {
			t.Fatal(err)
		}
	}

	for _, tc := range []struct {
		name            string
		returnErrOnHook bool
	}{
		{name: "cancel returned by Publish after RoleBinding commits", returnErrOnHook: true},
		{name: "cancel hits post-verify immediately after Publish commits", returnErrOnHook: false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			baseTime := time.Date(2026, 12, 12, 12, 0, 0, 0, time.UTC)
			grantedAt := metav1.NewTime(baseTime.Add(-1 * time.Minute))
			expires := metav1.NewTime(baseTime.Add(15 * time.Minute))
			approvedAt := metav1.NewTime(baseTime.Add(-2 * time.Minute))

			sa := &corev1.ServiceAccount{
				ObjectMeta: metav1.ObjectMeta{Name: "agent", Namespace: "jita", UID: "sa-uid-1"},
			}
			grant := v1alpha1.CatalogGrant{
				Name:            "cred-grant",
				Provider:        "cred-test",
				Target:          v1alpha1.TargetNone,
				DefaultDuration: metav1.Duration{Duration: 15 * time.Minute},
				MaxDuration:     metav1.Duration{Duration: time.Hour},
			}
			ac := &v1alpha1.AccessCatalog{
				ObjectMeta: metav1.ObjectMeta{Name: v1alpha1.DefaultAccessCatalogName, UID: "cat-uid-1", Generation: 1},
				Spec: v1alpha1.AccessCatalogSpec{
					Subjects:  []v1alpha1.Subject{saSubjectEntry("agent-sub", v1alpha1.ServiceAccountReference{Namespace: "jita", Name: "agent"})},
					Approvers: testApprovers(),
					Grants:    []v1alpha1.CatalogGrant{grant},
				},
			}
			ap := &v1alpha1.AccessProvider{
				ObjectMeta: metav1.ObjectMeta{Name: "cred-test"},
				Spec: v1alpha1.AccessProviderSpec{
					ServiceAccount: v1alpha1.ServiceAccountReference{Namespace: "jita-system", Name: "cred-test"},
					Target:         v1alpha1.AccessProviderTarget{Modes: []v1alpha1.TargetMode{v1alpha1.TargetNone}},
				},
				Status: v1alpha1.AccessProviderStatus{
					ObservedCatalogUID:        string(ac.UID),
					ObservedCatalogGeneration: ac.Generation,
					Grants: []v1alpha1.GrantValidationStatus{
						{
							Name:               "cred-grant",
							ObservedCatalogUID: string(ac.UID),
							Conditions: []metav1.Condition{
								{
									Type:               v1alpha1.ConditionAccepted,
									Status:             metav1.ConditionTrue,
									ObservedGeneration: ac.Generation,
								},
							},
						},
					},
				},
			}
			reqSA := v1alpha1.ServiceAccountReference{Namespace: "jita", Name: "agent"}
			ar := &v1alpha1.AccessRequest{
				ObjectMeta: metav1.ObjectMeta{Name: "cancel-ar", Namespace: "jita", UID: "uid-cancel", Generation: 1},
				Spec: v1alpha1.AccessRequestSpec{
					Grant:        "cred-grant",
					Requester:    reqSA,
					RequesterUID: "sa-uid-1",
					Subject:      subjectDetailsFor("agent-sub", reqSA),
					Duration:     &metav1.Duration{Duration: 15 * time.Minute},
					Reason:       "cancel test",
				},
				Status: v1alpha1.AccessRequestStatus{
					Phase:     v1alpha1.PhaseGranted,
					Provider:  "cred-test",
					GrantRef:  "secret/jita/" + credential.SecretName("cred-test", "uid-cancel"),
					GrantedAt: &grantedAt,
					ExpiresAt: &expires,
					Approvals: []v1alpha1.Approval{
						{
							By:         "kubernetes:alice",
							RecordedBy: "alice",
							Entry:      "alice",
							At:         approvedAt,
							Claims:     map[string]v1alpha1.ClaimRecord{"username": matchedClaim("alice")},
						},
					},
					Credential: &v1alpha1.CredentialRef{
						SecretRef: v1alpha1.SecretReference{Namespace: "jita", Name: credential.SecretName("cred-test", "uid-cancel")},
						Key:       "talosconfig",
						EnvVar:    "TALOSCONFIG",
					},
					Conditions: []metav1.Condition{
						{
							Type:   v1alpha1.ConditionCredentialPublished,
							Status: metav1.ConditionFalse,
							Reason: "PendingPublication",
						},
					},
				},
			}

			rawFC := fake.NewClientBuilder().WithScheme(scheme).WithStatusSubresource(ar).WithObjects(sa, ac, ap, ar).Build()
			fc := &ctxCheckingClient{Client: rawFC}
			store := credential.SecretStore{ProviderName: "cred-test", Client: fc, APIReader: fc}
			stageCtx := provider.GrantContext{
				Request:           ar,
				Grant:             grant,
				Requester:         ar.Spec.Requester,
				ExpiresAt:         expires.Time,
				CatalogUID:        ac.UID,
				CatalogGeneration: ac.Generation,
			}
			if err := store.Stage(context.Background(), stageCtx, map[string][]byte{"talosconfig": []byte("secret")}); err != nil {
				t.Fatalf("Stage: %v", err)
			}

			reconcileCtx, cancel := context.WithCancel(context.Background())
			defer cancel()

			var publishCalled bool
			p := &fakeCredProvider{
				name:   "cred-test",
				store:  store,
				key:    "talosconfig",
				envVar: "TALOSCONFIG",
				publishHook: func(hookCtx context.Context, gctx provider.GrantContext) error {
					publishCalled = true
					if err := store.Publish(hookCtx, gctx); err != nil {
						return err
					}
					// Reconcile context is canceled immediately after RoleBinding commits.
					cancel()
					if tc.returnErrOnHook {
						return context.Canceled
					}
					return nil
				},
			}
			rec := &AccessRequestReconciler{
				Client:    fc,
				APIReader: fc,
				Namespace: "jita",
				Providers: []provider.Provider{p},
				Clock:     func() time.Time { return baseTime },
			}

			res, err := rec.reconcileProvisioned(reconcileCtx, ar, p)
			if !publishCalled {
				t.Fatalf("expected publishHook to run before cancellation; err=%v", err)
			}
			if err != nil {
				t.Fatalf("expected expiry-capped requeue (nil error) after rollback succeeded, got %v", err)
			}
			if res.RequeueAfter <= 0 || res.RequeueAfter > ar.Status.ExpiresAt.Sub(baseTime) {
				t.Fatalf("expected 0 < RequeueAfter <= remaining expiry, got %s", res.RequeueAfter)
			}

			key := types.NamespacedName{Namespace: "jita", Name: credential.SecretName("cred-test", ar.UID)}
			if err := rawFC.Get(context.Background(), key, &rbacv1.RoleBinding{}); !apierrors.IsNotFound(err) {
				t.Fatalf("expected committed RoleBinding withdrawn using independent rollback context, got %v", err)
			}
		})
	}
}

type statusCancelAndStalledGetClient struct {
	client.Client
	cancelReconcile   context.CancelFunc
	onStalledGetCheck func()
	statusUpdateFired atomic.Bool
	getStalled        atomic.Bool
}

type statusCancelWriter struct {
	client.SubResourceWriter
	parent *statusCancelAndStalledGetClient
}

func (c *statusCancelAndStalledGetClient) Status() client.SubResourceWriter {
	return statusCancelWriter{SubResourceWriter: c.Client.Status(), parent: c}
}

func (w statusCancelWriter) Update(ctx context.Context, obj client.Object, opts ...client.SubResourceUpdateOption) error {
	if ar, ok := obj.(*v1alpha1.AccessRequest); ok {
		cond := meta.FindStatusCondition(ar.Status.Conditions, v1alpha1.ConditionCredentialPublished)
		if cond != nil && cond.Status == metav1.ConditionTrue {
			w.parent.statusUpdateFired.Store(true)
			w.parent.cancelReconcile()
			return context.Canceled
		}
	}
	return w.SubResourceWriter.Update(ctx, obj, opts...)
}

func (c *statusCancelAndStalledGetClient) Get(ctx context.Context, key client.ObjectKey, obj client.Object, opts ...client.GetOption) error {
	if _, ok := obj.(*v1alpha1.AccessRequest); ok && c.statusUpdateFired.Load() {
		if c.onStalledGetCheck != nil {
			c.onStalledGetCheck()
		}
		<-ctx.Done()
		c.getStalled.Store(true)
		return ctx.Err()
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	return c.Client.Get(ctx, key, obj, opts...)
}

func (c *statusCancelAndStalledGetClient) Delete(ctx context.Context, obj client.Object, opts ...client.DeleteOption) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	return c.Client.Delete(ctx, obj, opts...)
}

// TestPublishStatusUpdateCancelWithdrawsBindingBeforeStalledGet verifies that
// when the CredentialPublished=True status update fails/cancels and a follow-up
// AccessRequest Get stalls until its rollback timeout expires, the committed
// RoleBinding is ALREADY withdrawn on its own dedicated rollback budget before
// the stalled Get even begins.
func TestPublishStatusUpdateCancelWithdrawsBindingBeforeStalledGet(t *testing.T) {
	origTimeout := publishRollbackTimeout
	publishRollbackTimeout = 50 * time.Millisecond
	t.Cleanup(func() { publishRollbackTimeout = origTimeout })

	scheme := runtime.NewScheme()
	for _, add := range []func(*runtime.Scheme) error{
		corev1.AddToScheme,
		rbacv1.AddToScheme,
		v1alpha1.AddToScheme,
	} {
		if err := add(scheme); err != nil {
			t.Fatal(err)
		}
	}

	baseTime := time.Date(2026, 12, 12, 12, 0, 0, 0, time.UTC)
	grantedAt := metav1.NewTime(baseTime.Add(-1 * time.Minute))
	expires := metav1.NewTime(baseTime.Add(15 * time.Minute))
	approvedAt := metav1.NewTime(baseTime.Add(-2 * time.Minute))

	reqSA := v1alpha1.ServiceAccountReference{Namespace: "jita", Name: "agent"}
	sa := &corev1.ServiceAccount{
		ObjectMeta: metav1.ObjectMeta{Name: reqSA.Name, Namespace: reqSA.Namespace, UID: "sa-uid-1"},
	}
	grant := v1alpha1.CatalogGrant{
		Name:            "cred-grant",
		Provider:        "cred-test",
		Target:          v1alpha1.TargetNone,
		DefaultDuration: metav1.Duration{Duration: 15 * time.Minute},
		MaxDuration:     metav1.Duration{Duration: time.Hour},
	}
	ac := &v1alpha1.AccessCatalog{
		ObjectMeta: metav1.ObjectMeta{Name: v1alpha1.DefaultAccessCatalogName, UID: "cat-uid-1", Generation: 1},
		Spec: v1alpha1.AccessCatalogSpec{
			Subjects:  []v1alpha1.Subject{saSubjectEntry("agent-sub", reqSA)},
			Approvers: testApprovers(),
			Grants:    []v1alpha1.CatalogGrant{grant},
		},
	}
	ap := &v1alpha1.AccessProvider{
		ObjectMeta: metav1.ObjectMeta{Name: "cred-test"},
		Spec: v1alpha1.AccessProviderSpec{
			ServiceAccount: v1alpha1.ServiceAccountReference{Namespace: "jita-system", Name: "cred-test"},
			Target:         v1alpha1.AccessProviderTarget{Modes: []v1alpha1.TargetMode{v1alpha1.TargetNone}},
		},
		Status: v1alpha1.AccessProviderStatus{
			ObservedCatalogUID:        string(ac.UID),
			ObservedCatalogGeneration: ac.Generation,
			Grants: []v1alpha1.GrantValidationStatus{
				{
					Name:               "cred-grant",
					ObservedCatalogUID: string(ac.UID),
					Conditions: []metav1.Condition{
						{Type: v1alpha1.ConditionAccepted, Status: metav1.ConditionTrue, ObservedGeneration: ac.Generation},
					},
				},
			},
		},
	}
	ar := &v1alpha1.AccessRequest{
		ObjectMeta: metav1.ObjectMeta{Name: "stalled-get-ar", Namespace: "jita", UID: "uid-stalled-get", Generation: 1},
		Spec: v1alpha1.AccessRequestSpec{
			Grant:        "cred-grant",
			Requester:    reqSA,
			RequesterUID: "sa-uid-1",
			Subject:      subjectDetailsFor("agent-sub", reqSA),
			Duration:     &metav1.Duration{Duration: 15 * time.Minute},
			Reason:       "stalled get rollback test",
		},
		Status: v1alpha1.AccessRequestStatus{
			Phase:     v1alpha1.PhaseGranted,
			Provider:  "cred-test",
			GrantRef:  "secret/jita/" + credential.SecretName("cred-test", "uid-stalled-get"),
			GrantedAt: &grantedAt,
			ExpiresAt: &expires,
			Approvals: []v1alpha1.Approval{
				{
					By:         "kubernetes:alice",
					RecordedBy: "alice",
					Entry:      "alice",
					At:         approvedAt,
					Claims:     map[string]v1alpha1.ClaimRecord{"username": matchedClaim("alice")},
				},
			},
			Credential: &v1alpha1.CredentialRef{
				SecretRef: v1alpha1.SecretReference{Namespace: "jita", Name: credential.SecretName("cred-test", "uid-stalled-get")},
				Key:       "talosconfig",
				EnvVar:    "TALOSCONFIG",
			},
			Conditions: []metav1.Condition{
				{Type: v1alpha1.ConditionCredentialPublished, Status: metav1.ConditionFalse, Reason: "PendingPublication"},
			},
		},
	}

	rawFC := fake.NewClientBuilder().WithScheme(scheme).WithStatusSubresource(ar).WithObjects(sa, ac, ap, ar).Build()
	reconcileCtx, cancel := context.WithCancel(context.Background())
	defer cancel()

	key := types.NamespacedName{Namespace: "jita", Name: credential.SecretName("cred-test", ar.UID)}
	var bindingGoneBeforeGet atomic.Bool
	fc := &statusCancelAndStalledGetClient{
		Client:          rawFC,
		cancelReconcile: cancel,
		onStalledGetCheck: func() {
			if err := rawFC.Get(context.Background(), key, &rbacv1.RoleBinding{}); apierrors.IsNotFound(err) {
				bindingGoneBeforeGet.Store(true)
			}
		},
	}

	store := credential.SecretStore{ProviderName: "cred-test", Client: fc, APIReader: fc}
	stageCtx := provider.GrantContext{
		Request:           ar,
		Grant:             grant,
		Requester:         ar.Spec.Requester,
		ExpiresAt:         expires.Time,
		CatalogUID:        ac.UID,
		CatalogGeneration: ac.Generation,
	}
	if err := store.Stage(context.Background(), stageCtx, map[string][]byte{"talosconfig": []byte("secret")}); err != nil {
		t.Fatalf("Stage: %v", err)
	}

	p := &fakeCredProvider{name: "cred-test", store: store, key: "talosconfig", envVar: "TALOSCONFIG"}
	rec := &AccessRequestReconciler{
		Client:    fc,
		APIReader: fc,
		Namespace: "jita",
		Providers: []provider.Provider{p},
		Clock:     func() time.Time { return baseTime },
	}

	res, err := rec.reconcileProvisioned(reconcileCtx, ar, p)
	if !fc.statusUpdateFired.Load() {
		t.Fatalf("expected CredentialPublished=True Status().Update to run; err=%v", err)
	}
	if err != nil {
		t.Fatalf("expected expiry-capped requeue (nil error) after status update rollback, got %v", err)
	}
	if res.RequeueAfter <= 0 || res.RequeueAfter > ar.Status.ExpiresAt.Sub(baseTime) {
		t.Fatalf("expected 0 < RequeueAfter <= remaining expiry, got %s", res.RequeueAfter)
	}
	if !bindingGoneBeforeGet.Load() {
		t.Fatal("expected committed RoleBinding to be withdrawn BEFORE the stalled follow-up AccessRequest Get")
	}
	if !fc.getStalled.Load() {
		t.Fatal("expected follow-up AccessRequest Get to stall until its own rollback timeout")
	}
	if err := rawFC.Get(context.Background(), key, &rbacv1.RoleBinding{}); !apierrors.IsNotFound(err) {
		t.Fatalf("expected RoleBinding absent after status-update cancel + stalled Get, got %v", err)
	}
}

// TestGrantedConfigDriftRevokesDespiteOrphanSweepFailure verifies that
// reconcileGranted checks IsActive and revokes a published credential whose
// effective catalog grant config drifted BEFORE sweeping unrelated orphans, so
// an orphan-list error in another namespace cannot keep a broader credential
// downloadable.
func TestGrantedConfigDriftRevokesDespiteOrphanSweepFailure(t *testing.T) {
	scheme := runtime.NewScheme()
	for _, add := range []func(*runtime.Scheme) error{
		corev1.AddToScheme,
		rbacv1.AddToScheme,
		v1alpha1.AddToScheme,
	} {
		if err := add(scheme); err != nil {
			t.Fatal(err)
		}
	}

	baseTime := time.Date(2026, 12, 12, 12, 0, 0, 0, time.UTC)
	grantedAt := metav1.NewTime(baseTime.Add(-1 * time.Minute))
	expires := metav1.NewTime(baseTime.Add(15 * time.Minute))
	approvedAt := metav1.NewTime(baseTime.Add(-2 * time.Minute))

	reqSA := v1alpha1.ServiceAccountReference{Namespace: "jita", Name: "agent"}
	sa := &corev1.ServiceAccount{
		ObjectMeta: metav1.ObjectMeta{Name: reqSA.Name, Namespace: reqSA.Namespace, UID: "sa-uid-1"},
	}
	oldGrant := v1alpha1.CatalogGrant{
		Name:            "cred-grant",
		Provider:        "cred-test",
		Target:          v1alpha1.TargetNone,
		DefaultDuration: metav1.Duration{Duration: 15 * time.Minute},
		MaxDuration:     metav1.Duration{Duration: time.Hour},
		Config:          &apiextensionsv1.JSON{Raw: []byte(`{"scope":"broad"}`)},
	}
	newGrant := oldGrant
	newGrant.Config = &apiextensionsv1.JSON{Raw: []byte(`{"scope":"narrow"}`)}

	ac := &v1alpha1.AccessCatalog{
		ObjectMeta: metav1.ObjectMeta{Name: v1alpha1.DefaultAccessCatalogName, UID: "cat-uid-1", Generation: 2},
		Spec: v1alpha1.AccessCatalogSpec{
			Subjects:  []v1alpha1.Subject{saSubjectEntry("agent-sub", reqSA)},
			Approvers: testApprovers(),
			Grants:    []v1alpha1.CatalogGrant{newGrant},
		},
	}
	ap := &v1alpha1.AccessProvider{
		ObjectMeta: metav1.ObjectMeta{Name: "cred-test"},
		Spec: v1alpha1.AccessProviderSpec{
			ServiceAccount: v1alpha1.ServiceAccountReference{Namespace: "jita-system", Name: "cred-test"},
			Target:         v1alpha1.AccessProviderTarget{Modes: []v1alpha1.TargetMode{v1alpha1.TargetNone}},
		},
		Status: v1alpha1.AccessProviderStatus{
			ObservedCatalogUID:        string(ac.UID),
			ObservedCatalogGeneration: ac.Generation,
			Grants: []v1alpha1.GrantValidationStatus{
				{
					Name:               "cred-grant",
					ObservedCatalogUID: string(ac.UID),
					Conditions: []metav1.Condition{
						{Type: v1alpha1.ConditionAccepted, Status: metav1.ConditionTrue, ObservedGeneration: ac.Generation},
					},
				},
			},
		},
	}
	ar := &v1alpha1.AccessRequest{
		ObjectMeta: metav1.ObjectMeta{Name: "drift-ar", Namespace: "jita", UID: "uid-drift", Generation: 1},
		Spec: v1alpha1.AccessRequestSpec{
			Grant:        "cred-grant",
			Requester:    reqSA,
			RequesterUID: "sa-uid-1",
			Subject:      subjectDetailsFor("agent-sub", reqSA),
			Duration:     &metav1.Duration{Duration: 15 * time.Minute},
			Reason:       "config drift vs orphan sweep test",
		},
		Status: v1alpha1.AccessRequestStatus{
			Phase:     v1alpha1.PhaseGranted,
			Provider:  "cred-test",
			GrantRef:  "secret/jita/" + credential.SecretName("cred-test", "uid-drift"),
			GrantedAt: &grantedAt,
			ExpiresAt: &expires,
			Approvals: []v1alpha1.Approval{
				{
					By:         "kubernetes:alice",
					RecordedBy: "alice",
					Entry:      "alice",
					At:         approvedAt,
					Claims:     map[string]v1alpha1.ClaimRecord{"username": matchedClaim("alice")},
				},
			},
			Credential: &v1alpha1.CredentialRef{
				SecretRef: v1alpha1.SecretReference{Namespace: "jita", Name: credential.SecretName("cred-test", "uid-drift")},
				Key:       "talosconfig",
				EnvVar:    "TALOSCONFIG",
			},
			Conditions: []metav1.Condition{
				{Type: v1alpha1.ConditionCredentialPublished, Status: metav1.ConditionTrue, Reason: "Published", ObservedGeneration: 1},
			},
		},
	}

	fc := fake.NewClientBuilder().WithScheme(scheme).WithStatusSubresource(ar).WithObjects(sa, ac, ap, ar).Build()
	store := credential.SecretStore{ProviderName: "cred-test", Client: fc, APIReader: fc}
	oldCtx := provider.GrantContext{
		Request:           ar,
		Grant:             oldGrant,
		Requester:         ar.Spec.Requester,
		ExpiresAt:         expires.Time,
		CatalogUID:        ac.UID,
		CatalogGeneration: 1,
	}
	if err := store.Stage(context.Background(), oldCtx, map[string][]byte{"talosconfig": []byte("broad-secret")}); err != nil {
		t.Fatalf("Stage: %v", err)
	}
	if err := store.PreparePublish(context.Background(), oldCtx, "talosconfig"); err != nil {
		t.Fatalf("PreparePublish: %v", err)
	}
	if err := store.Publish(context.Background(), oldCtx); err != nil {
		t.Fatalf("Publish: %v", err)
	}

	p := &fakeCredProvider{
		name:       "cred-test",
		store:      store,
		key:        "talosconfig",
		envVar:     "TALOSCONFIG",
		cleanupErr: errors.New("unrelated cleanup namespace list failed"),
	}
	rec := &AccessRequestReconciler{
		Client:    fc,
		APIReader: fc,
		Namespace: "jita",
		Providers: []provider.Provider{p},
		Clock:     func() time.Time { return baseTime },
	}

	if _, err := rec.reconcileProvisioned(context.Background(), ar, p); err != nil {
		t.Fatalf("reconcileProvisioned: %v", err)
	}

	var updated v1alpha1.AccessRequest
	if err := fc.Get(context.Background(), client.ObjectKeyFromObject(ar), &updated); err != nil {
		t.Fatalf("get updated AccessRequest: %v", err)
	}
	if updated.Status.Phase != v1alpha1.PhaseRevoked {
		t.Fatalf("expected PhaseRevoked on grant config drift despite failing orphan sweep, got %s", updated.Status.Phase)
	}
	key := types.NamespacedName{Namespace: "jita", Name: credential.SecretName("cred-test", ar.UID)}
	if err := fc.Get(context.Background(), key, &rbacv1.RoleBinding{}); !apierrors.IsNotFound(err) {
		t.Fatalf("expected RoleBinding deleted on config drift, got %v", err)
	}
	if err := fc.Get(context.Background(), key, &corev1.Secret{}); !apierrors.IsNotFound(err) {
		t.Fatalf("expected Secret deleted on config drift, got %v", err)
	}
}

type mixedCredProvider struct {
	fakeCredProvider
	noCredGrant string

	mu            sync.Mutex
	activeNoCred  map[types.UID]bool
	prepareCalls  map[types.UID]int
	publishCalls  map[types.UID]int
	unpubCallsMap map[types.UID]int
}

func (p *mixedCredProvider) CredentialRef(req *v1alpha1.AccessRequest, grant v1alpha1.CatalogGrant) *v1alpha1.CredentialRef {
	if grant.Name == p.noCredGrant {
		return nil
	}
	return p.fakeCredProvider.CredentialRef(req, grant)
}

func (p *mixedCredProvider) NewGrantRef(req *v1alpha1.AccessRequest, grant v1alpha1.CatalogGrant) string {
	if grant.Name == p.noCredGrant {
		return "controller/" + string(req.UID)
	}
	return p.fakeCredProvider.NewGrantRef(req, grant)
}

func (p *mixedCredProvider) Grant(ctx context.Context, gctx provider.GrantContext) error {
	if gctx.Grant.Name == p.noCredGrant {
		p.mu.Lock()
		p.activeNoCred[gctx.Request.UID] = true
		p.mu.Unlock()
		return nil
	}
	return p.fakeCredProvider.Grant(ctx, gctx)
}

func (p *mixedCredProvider) PreparePublish(ctx context.Context, gctx provider.GrantContext) error {
	p.mu.Lock()
	p.prepareCalls[gctx.Request.UID]++
	p.mu.Unlock()
	return p.fakeCredProvider.PreparePublish(ctx, gctx)
}

func (p *mixedCredProvider) Publish(ctx context.Context, gctx provider.GrantContext) error {
	p.mu.Lock()
	p.publishCalls[gctx.Request.UID]++
	p.mu.Unlock()
	return p.fakeCredProvider.Publish(ctx, gctx)
}

func (p *mixedCredProvider) Unpublish(ctx context.Context, req *v1alpha1.AccessRequest) error {
	p.mu.Lock()
	p.unpubCallsMap[req.UID]++
	p.mu.Unlock()
	return p.fakeCredProvider.Unpublish(ctx, req)
}

func (p *mixedCredProvider) IsActive(ctx context.Context, gctx provider.GrantContext) (bool, error) {
	if gctx.Grant.Name == p.noCredGrant {
		p.mu.Lock()
		active := p.activeNoCred[gctx.Request.UID]
		p.mu.Unlock()
		return active, nil
	}
	return p.fakeCredProvider.IsActive(ctx, gctx)
}

func (p *mixedCredProvider) Revoke(ctx context.Context, req *v1alpha1.AccessRequest, grantRef string) error {
	if req.Spec.Grant == p.noCredGrant {
		p.mu.Lock()
		delete(p.activeNoCred, req.UID)
		p.mu.Unlock()
		return nil
	}
	return p.fakeCredProvider.Revoke(ctx, req, grantRef)
}

// TestMixedCredentialPublisherSkipsPublicationForNilCredentialRef verifies that
// a provider implementing CredentialPublisher can serve both credential-bearing
// grants (two-phase publish) and credential-less grants (nil CredentialRef,
// single-phase) without stalling or revoking the credential-less grant on
// activation or resume from Granted.
func TestMixedCredentialPublisherSkipsPublicationForNilCredentialRef(t *testing.T) {
	scheme := runtime.NewScheme()
	for _, add := range []func(*runtime.Scheme) error{
		corev1.AddToScheme,
		rbacv1.AddToScheme,
		v1alpha1.AddToScheme,
	} {
		if err := add(scheme); err != nil {
			t.Fatal(err)
		}
	}

	baseTime := time.Date(2026, 12, 12, 12, 0, 0, 0, time.UTC)
	approvedAt := metav1.NewTime(baseTime.Add(-1 * time.Minute))
	reqSA := v1alpha1.ServiceAccountReference{Namespace: "jita", Name: "agent"}
	sa := &corev1.ServiceAccount{
		ObjectMeta: metav1.ObjectMeta{Name: reqSA.Name, Namespace: reqSA.Namespace, UID: "sa-uid-1"},
	}

	noCredGrant := v1alpha1.CatalogGrant{
		Name:            "controller-grant",
		Provider:        "mixed-prov",
		Target:          v1alpha1.TargetNone,
		DefaultDuration: metav1.Duration{Duration: 15 * time.Minute},
		MaxDuration:     metav1.Duration{Duration: time.Hour},
	}
	credGrant := v1alpha1.CatalogGrant{
		Name:            "cred-grant",
		Provider:        "mixed-prov",
		Target:          v1alpha1.TargetNone,
		DefaultDuration: metav1.Duration{Duration: 15 * time.Minute},
		MaxDuration:     metav1.Duration{Duration: time.Hour},
	}
	ac := &v1alpha1.AccessCatalog{
		ObjectMeta: metav1.ObjectMeta{Name: v1alpha1.DefaultAccessCatalogName, UID: "cat-uid-1", Generation: 1},
		Spec: v1alpha1.AccessCatalogSpec{
			Subjects:  []v1alpha1.Subject{saSubjectEntry("agent-sub", reqSA)},
			Approvers: testApprovers(),
			Grants:    []v1alpha1.CatalogGrant{noCredGrant, credGrant},
		},
	}
	ap := &v1alpha1.AccessProvider{
		ObjectMeta: metav1.ObjectMeta{Name: "mixed-prov"},
		Spec: v1alpha1.AccessProviderSpec{
			ServiceAccount: v1alpha1.ServiceAccountReference{Namespace: "jita-system", Name: "mixed-prov"},
			Target:         v1alpha1.AccessProviderTarget{Modes: []v1alpha1.TargetMode{v1alpha1.TargetNone}},
		},
		Status: v1alpha1.AccessProviderStatus{
			ObservedCatalogUID:        string(ac.UID),
			ObservedCatalogGeneration: ac.Generation,
			Grants: []v1alpha1.GrantValidationStatus{
				{
					Name:               noCredGrant.Name,
					ObservedCatalogUID: string(ac.UID),
					Conditions:         []metav1.Condition{{Type: v1alpha1.ConditionAccepted, Status: metav1.ConditionTrue, ObservedGeneration: ac.Generation}},
				},
				{
					Name:               credGrant.Name,
					ObservedCatalogUID: string(ac.UID),
					Conditions:         []metav1.Condition{{Type: v1alpha1.ConditionAccepted, Status: metav1.ConditionTrue, ObservedGeneration: ac.Generation}},
				},
			},
		},
	}

	makeApprovedAR := func(name string, uid types.UID, grantName string) *v1alpha1.AccessRequest {
		return &v1alpha1.AccessRequest{
			ObjectMeta: metav1.ObjectMeta{
				Name:              name,
				Namespace:         "jita",
				UID:               uid,
				Generation:        1,
				ResourceVersion:   "1",
				CreationTimestamp: metav1.NewTime(baseTime.Add(-2 * time.Minute)),
			},
			Spec: v1alpha1.AccessRequestSpec{
				Grant:        grantName,
				Requester:    reqSA,
				RequesterUID: "sa-uid-1",
				Subject:      subjectDetailsFor("agent-sub", reqSA),
				Duration:     &metav1.Duration{Duration: 15 * time.Minute},
				Reason:       "mixed provider test",
			},
			Status: v1alpha1.AccessRequestStatus{
				Phase: v1alpha1.PhaseApproved,
				Approvals: []v1alpha1.Approval{
					{
						By:         "kubernetes:alice",
						RecordedBy: "alice",
						Entry:      "alice",
						At:         approvedAt,
						Claims:     map[string]v1alpha1.ClaimRecord{"username": matchedClaim("alice")},
					},
				},
			},
		}
	}

	noCredAR := makeApprovedAR("no-cred-ar", "uid-nocred", noCredGrant.Name)
	credAR := makeApprovedAR("cred-ar", "uid-cred", credGrant.Name)

	fc := fake.NewClientBuilder().WithScheme(scheme).WithStatusSubresource(noCredAR, credAR).WithObjects(sa, ac, ap, noCredAR, credAR).Build()
	p := &mixedCredProvider{
		fakeCredProvider: fakeCredProvider{
			name:   "mixed-prov",
			store:  credential.SecretStore{ProviderName: "mixed-prov", Client: fc, APIReader: fc},
			key:    "talosconfig",
			envVar: "TALOSCONFIG",
		},
		noCredGrant:   noCredGrant.Name,
		activeNoCred:  map[types.UID]bool{},
		prepareCalls:  map[types.UID]int{},
		publishCalls:  map[types.UID]int{},
		unpubCallsMap: map[types.UID]int{},
	}
	rec := &AccessRequestReconciler{
		Client:    fc,
		APIReader: fc,
		Namespace: "jita",
		Providers: []provider.Provider{p},
		Clock:     func() time.Time { return baseTime },
	}

	// 1. Activate the credential-less grant and resume it from Granted.
	if _, err := rec.reconcileApproved(context.Background(), noCredAR, ac, p); err != nil {
		t.Fatalf("reconcileApproved(no-cred): %v", err)
	}
	var liveNoCred v1alpha1.AccessRequest
	if err := fc.Get(context.Background(), client.ObjectKeyFromObject(noCredAR), &liveNoCred); err != nil {
		t.Fatalf("get no-cred AR: %v", err)
	}
	if liveNoCred.Status.Phase != v1alpha1.PhaseGranted {
		t.Fatalf("expected no-cred PhaseGranted, got %s", liveNoCred.Status.Phase)
	}
	if liveNoCred.Status.Credential != nil {
		t.Fatalf("expected nil status.credential for controller-only grant, got %+v", liveNoCred.Status.Credential)
	}
	if cond := meta.FindStatusCondition(liveNoCred.Status.Conditions, v1alpha1.ConditionCredentialPublished); cond != nil {
		t.Fatalf("expected no CredentialPublished condition for controller-only grant, got %+v", cond)
	}

	// Resume from Granted (simulating controller restart or steady-state reconcile).
	if _, err := rec.reconcileProvisioned(context.Background(), &liveNoCred, p); err != nil {
		t.Fatalf("reconcileProvisioned(no-cred resume): %v", err)
	}
	if err := fc.Get(context.Background(), client.ObjectKeyFromObject(noCredAR), &liveNoCred); err != nil {
		t.Fatalf("get resumed no-cred AR: %v", err)
	}
	if liveNoCred.Status.Phase != v1alpha1.PhaseGranted {
		t.Fatalf("expected resumed no-cred AR to stay PhaseGranted, got %s", liveNoCred.Status.Phase)
	}
	p.mu.Lock()
	if p.prepareCalls[noCredAR.UID] != 0 || p.publishCalls[noCredAR.UID] != 0 || p.unpubCallsMap[noCredAR.UID] != 0 {
		t.Fatalf("expected zero publication calls for nil CredentialRef grant, got prepare=%d publish=%d unpublish=%d",
			p.prepareCalls[noCredAR.UID], p.publishCalls[noCredAR.UID], p.unpubCallsMap[noCredAR.UID])
	}
	p.mu.Unlock()

	// 2. Verify the credential-bearing grant on the SAME provider still uses two-phase publication.
	if _, err := rec.reconcileApproved(context.Background(), credAR, ac, p); err != nil {
		t.Fatalf("reconcileApproved(cred): %v", err)
	}
	var liveCred v1alpha1.AccessRequest
	if err := fc.Get(context.Background(), client.ObjectKeyFromObject(credAR), &liveCred); err != nil {
		t.Fatalf("get cred AR: %v", err)
	}
	if liveCred.Status.Phase != v1alpha1.PhaseGranted {
		t.Fatalf("expected cred PhaseGranted, got %s", liveCred.Status.Phase)
	}
	if liveCred.Status.Credential == nil {
		t.Fatal("expected non-nil status.credential for credential-bearing grant")
	}
	cond := meta.FindStatusCondition(liveCred.Status.Conditions, v1alpha1.ConditionCredentialPublished)
	if cond == nil || cond.Status != metav1.ConditionTrue {
		t.Fatalf("expected CredentialPublished=True for credential-bearing grant, got %+v", cond)
	}
	p.mu.Lock()
	if p.prepareCalls[credAR.UID] != 1 || p.publishCalls[credAR.UID] != 1 {
		t.Fatalf("expected prepare=1 publish=1 for credential-bearing grant, got prepare=%d publish=%d",
			p.prepareCalls[credAR.UID], p.publishCalls[credAR.UID])
	}
	p.mu.Unlock()
}

type postBindStallClient struct {
	client.Client
	stallOnGet    bool
	stallOnStatus bool

	bindingCreated atomic.Bool
	stalled        atomic.Bool
	sawDeadline    atomic.Bool
}

type postBindStallWriter struct {
	client.SubResourceWriter
	parent *postBindStallClient
}

func (c *postBindStallClient) Create(ctx context.Context, obj client.Object, opts ...client.CreateOption) error {
	if err := c.Client.Create(ctx, obj, opts...); err != nil {
		return err
	}
	if _, ok := obj.(*rbacv1.RoleBinding); ok {
		c.bindingCreated.Store(true)
	}
	return nil
}

func (c *postBindStallClient) Get(ctx context.Context, key client.ObjectKey, obj client.Object, opts ...client.GetOption) error {
	if c.stallOnGet && c.bindingCreated.Load() {
		if _, ok := obj.(*v1alpha1.AccessRequest); ok && c.stalled.CompareAndSwap(false, true) {
			if _, ok := ctx.Deadline(); ok {
				c.sawDeadline.Store(true)
			}
			<-ctx.Done()
			return ctx.Err()
		}
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	return c.Client.Get(ctx, key, obj, opts...)
}

func (c *postBindStallClient) Status() client.SubResourceWriter {
	return postBindStallWriter{SubResourceWriter: c.Client.Status(), parent: c}
}

func (w postBindStallWriter) Update(ctx context.Context, obj client.Object, opts ...client.SubResourceUpdateOption) error {
	if w.parent.stallOnStatus && w.parent.bindingCreated.Load() {
		if ar, ok := obj.(*v1alpha1.AccessRequest); ok {
			cond := meta.FindStatusCondition(ar.Status.Conditions, v1alpha1.ConditionCredentialPublished)
			if cond != nil && cond.Status == metav1.ConditionTrue && w.parent.stalled.CompareAndSwap(false, true) {
				if _, ok := ctx.Deadline(); ok {
					w.parent.sawDeadline.Store(true)
				}
				<-ctx.Done()
				return ctx.Err()
			}
		}
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	return w.SubResourceWriter.Update(ctx, obj, opts...)
}

func (c *postBindStallClient) Delete(ctx context.Context, obj client.Object, opts ...client.DeleteOption) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	return c.Client.Delete(ctx, obj, opts...)
}

// TestPublishPostBindStallTimesOutAndWithdrawsBindingWithoutExternalCancel
// verifies that Publish, post-bind live verification, and the publication
// status update all run under a short deadline capped by remaining grant
// lifetime. When a post-bind read or status write stalls without any external
// reconcile cancellation, the deadline fires and independent rollback removes
// the committed RoleBinding.
func TestPublishPostBindStallTimesOutAndWithdrawsBindingWithoutExternalCancel(t *testing.T) {
	newFixture := func(t *testing.T, baseTime, expiresAt time.Time, stallGet, stallStatus bool) (
		client.Client, *postBindStallClient, *AccessRequestReconciler, *fakeCredProvider, *v1alpha1.AccessRequest, client.ObjectKey,
	) {
		t.Helper()
		scheme := runtime.NewScheme()
		for _, add := range []func(*runtime.Scheme) error{
			corev1.AddToScheme,
			rbacv1.AddToScheme,
			v1alpha1.AddToScheme,
		} {
			if err := add(scheme); err != nil {
				t.Fatal(err)
			}
		}

		grantedAt := metav1.NewTime(baseTime.Add(-1 * time.Minute))
		expires := metav1.NewTime(expiresAt)
		approvedAt := metav1.NewTime(baseTime.Add(-2 * time.Minute))

		reqSA := v1alpha1.ServiceAccountReference{Namespace: "jita", Name: "agent"}
		sa := &corev1.ServiceAccount{
			ObjectMeta: metav1.ObjectMeta{Name: reqSA.Name, Namespace: reqSA.Namespace, UID: "sa-uid-1"},
		}
		grant := v1alpha1.CatalogGrant{
			Name:            "cred-grant",
			Provider:        "cred-test",
			Target:          v1alpha1.TargetNone,
			DefaultDuration: metav1.Duration{Duration: 15 * time.Minute},
			MaxDuration:     metav1.Duration{Duration: time.Hour},
		}
		ac := &v1alpha1.AccessCatalog{
			ObjectMeta: metav1.ObjectMeta{Name: v1alpha1.DefaultAccessCatalogName, UID: "cat-uid-1", Generation: 1},
			Spec: v1alpha1.AccessCatalogSpec{
				Subjects:  []v1alpha1.Subject{saSubjectEntry("agent-sub", reqSA)},
				Approvers: testApprovers(),
				Grants:    []v1alpha1.CatalogGrant{grant},
			},
		}
		ap := &v1alpha1.AccessProvider{
			ObjectMeta: metav1.ObjectMeta{Name: "cred-test"},
			Spec: v1alpha1.AccessProviderSpec{
				ServiceAccount: v1alpha1.ServiceAccountReference{Namespace: "jita-system", Name: "cred-test"},
				Target:         v1alpha1.AccessProviderTarget{Modes: []v1alpha1.TargetMode{v1alpha1.TargetNone}},
			},
			Status: v1alpha1.AccessProviderStatus{
				ObservedCatalogUID:        string(ac.UID),
				ObservedCatalogGeneration: ac.Generation,
				Grants: []v1alpha1.GrantValidationStatus{{
					Name:               "cred-grant",
					ObservedCatalogUID: string(ac.UID),
					Conditions: []metav1.Condition{
						{Type: v1alpha1.ConditionAccepted, Status: metav1.ConditionTrue, ObservedGeneration: ac.Generation},
					},
				}},
			},
		}
		secName := credential.SecretName("cred-test", "uid-postbind-stall")
		ar := &v1alpha1.AccessRequest{
			ObjectMeta: metav1.ObjectMeta{Name: "postbind-stall-ar", Namespace: "jita", UID: "uid-postbind-stall", Generation: 1},
			Spec: v1alpha1.AccessRequestSpec{
				Grant:        "cred-grant",
				Requester:    reqSA,
				RequesterUID: "sa-uid-1",
				Subject:      subjectDetailsFor("agent-sub", reqSA),
				Duration:     &metav1.Duration{Duration: 15 * time.Minute},
				Reason:       "post-bind stall deadline test",
			},
			Status: v1alpha1.AccessRequestStatus{
				Phase:     v1alpha1.PhaseGranted,
				Provider:  "cred-test",
				GrantRef:  "secret/jita/" + secName,
				GrantedAt: &grantedAt,
				ExpiresAt: &expires,
				Approvals: []v1alpha1.Approval{{
					By:         "kubernetes:alice",
					RecordedBy: "alice",
					Entry:      "alice",
					At:         approvedAt,
					Claims:     map[string]v1alpha1.ClaimRecord{"username": matchedClaim("alice")},
				}},
				Credential: &v1alpha1.CredentialRef{
					SecretRef: v1alpha1.SecretReference{Namespace: "jita", Name: secName},
					Key:       "talosconfig",
					EnvVar:    "TALOSCONFIG",
				},
				Conditions: []metav1.Condition{
					{Type: v1alpha1.ConditionCredentialPublished, Status: metav1.ConditionFalse, Reason: "PendingPublication", ObservedGeneration: 1},
				},
			},
		}

		rawFC := fake.NewClientBuilder().WithScheme(scheme).WithStatusSubresource(ar).WithObjects(sa, ac, ap, ar).Build()
		stageStore := credential.SecretStore{ProviderName: "cred-test", Client: rawFC, APIReader: rawFC}
		if err := stageStore.Stage(context.Background(), provider.GrantContext{
			Request:           ar,
			Grant:             grant,
			Requester:         ar.Spec.Requester,
			ExpiresAt:         expires.Time,
			CatalogUID:        ac.UID,
			CatalogGeneration: ac.Generation,
		}, map[string][]byte{"talosconfig": []byte("secret-bytes")}); err != nil {
			t.Fatalf("Stage: %v", err)
		}

		fc := &postBindStallClient{
			Client:        rawFC,
			stallOnGet:    stallGet,
			stallOnStatus: stallStatus,
		}
		p := &fakeCredProvider{
			name:   "cred-test",
			store:  credential.SecretStore{ProviderName: "cred-test", Client: fc, APIReader: fc},
			key:    "talosconfig",
			envVar: "TALOSCONFIG",
		}
		rec := &AccessRequestReconciler{
			Client:    fc,
			APIReader: fc,
			Namespace: "jita",
			Providers: []provider.Provider{p},
			Clock:     func() time.Time { return baseTime },
		}
		return rawFC, fc, rec, p, ar, client.ObjectKey{Namespace: "jita", Name: secName}
	}

	t.Run("post-bind verification read stalls until publishSequenceTimeout", func(t *testing.T) {
		origSeq := publishSequenceTimeout
		publishSequenceTimeout = 60 * time.Millisecond
		t.Cleanup(func() { publishSequenceTimeout = origSeq })

		baseTime := time.Date(2026, 12, 12, 12, 0, 0, 0, time.UTC)
		rawFC, fc, rec, p, ar, key := newFixture(t, baseTime, baseTime.Add(15*time.Minute), true, false)

		start := time.Now()
		res, err := rec.reconcileProvisioned(context.Background(), ar, p)
		elapsed := time.Since(start)

		if !fc.bindingCreated.Load() || !fc.stalled.Load() {
			t.Fatalf("expected RoleBinding create + post-bind Get stall; bindingCreated=%v stalled=%v err=%v",
				fc.bindingCreated.Load(), fc.stalled.Load(), err)
		}
		if !fc.sawDeadline.Load() {
			t.Fatal("expected post-bind AccessRequest Get to receive a bounded context deadline")
		}
		if err != nil {
			t.Fatalf("expected expiry-capped requeue (nil error) after post-bind timeout rollback, got %v", err)
		}
		if res.RequeueAfter <= 0 || res.RequeueAfter > ar.Status.ExpiresAt.Sub(baseTime) {
			t.Fatalf("expected 0 < RequeueAfter <= remaining expiry, got %s", res.RequeueAfter)
		}
		if elapsed > 2*time.Second {
			t.Fatalf("expected bounded completion near publishSequenceTimeout, took %s", elapsed)
		}
		if err := rawFC.Get(context.Background(), key, &rbacv1.RoleBinding{}); !apierrors.IsNotFound(err) {
			t.Fatalf("expected committed RoleBinding to be withdrawn after post-bind timeout, got %v", err)
		}
		if err := rawFC.Get(context.Background(), key, &corev1.Secret{}); !apierrors.IsNotFound(err) {
			t.Fatalf("expected staged Secret to be revoked after post-bind timeout, got %v", err)
		}
	})

	t.Run("status update stalls and is capped by remaining grant lifetime", func(t *testing.T) {
		origSeq := publishSequenceTimeout
		publishSequenceTimeout = 5 * time.Second
		t.Cleanup(func() { publishSequenceTimeout = origSeq })

		expiresAt := time.Date(2026, 12, 12, 12, 0, 1, 0, time.UTC)
		baseTime := expiresAt.Add(-80 * time.Millisecond)
		rawFC, fc, rec, p, ar, key := newFixture(t, baseTime, expiresAt, false, true)

		start := time.Now()
		res, err := rec.reconcileProvisioned(context.Background(), ar, p)
		elapsed := time.Since(start)

		if !fc.bindingCreated.Load() || !fc.stalled.Load() {
			t.Fatalf("expected RoleBinding create + Status().Update stall; bindingCreated=%v stalled=%v err=%v",
				fc.bindingCreated.Load(), fc.stalled.Load(), err)
		}
		if !fc.sawDeadline.Load() {
			t.Fatal("expected publication Status().Update to receive a bounded context deadline")
		}
		if err != nil {
			t.Fatalf("expected expiry-capped requeue (nil error) after status-write timeout rollback, got %v", err)
		}
		if res.RequeueAfter <= 0 || res.RequeueAfter > expiresAt.Sub(baseTime) {
			t.Fatalf("expected 0 < RequeueAfter <= remaining grant lifetime (80ms), got %s", res.RequeueAfter)
		}
		if elapsed > 2*time.Second {
			t.Fatalf("expected deadline capped by remaining grant lifetime (80ms), took %s", elapsed)
		}
		if err := rawFC.Get(context.Background(), key, &rbacv1.RoleBinding{}); !apierrors.IsNotFound(err) {
			t.Fatalf("expected committed RoleBinding to be withdrawn after status-write timeout, got %v", err)
		}
	})
}

// TestGrantedConfigDriftRevokesWhileProviderAcceptanceStale verifies that a
// published credential whose catalog grant config was narrowed is immediately
// revoked (both RoleBinding and Secret deleted) even when AccessProvider.status
// is still stuck on the previous catalog generation, while an unrelated catalog
// generation bump without config drift requeues without revoking.
func TestGrantedConfigDriftRevokesWhileProviderAcceptanceStale(t *testing.T) {
	runCase := func(t *testing.T, newConfig string, wantRevoked bool) {
		t.Helper()
		scheme := runtime.NewScheme()
		for _, add := range []func(*runtime.Scheme) error{
			corev1.AddToScheme,
			rbacv1.AddToScheme,
			v1alpha1.AddToScheme,
		} {
			if err := add(scheme); err != nil {
				t.Fatal(err)
			}
		}

		baseTime := time.Date(2026, 12, 12, 12, 0, 0, 0, time.UTC)
		grantedAt := metav1.NewTime(baseTime.Add(-1 * time.Minute))
		expires := metav1.NewTime(baseTime.Add(15 * time.Minute))
		approvedAt := metav1.NewTime(baseTime.Add(-2 * time.Minute))

		reqSA := v1alpha1.ServiceAccountReference{Namespace: "jita", Name: "agent"}
		sa := &corev1.ServiceAccount{
			ObjectMeta: metav1.ObjectMeta{Name: reqSA.Name, Namespace: reqSA.Namespace, UID: "sa-uid-1"},
		}
		oldGrant := v1alpha1.CatalogGrant{
			Name:            "cred-grant",
			Provider:        "cred-test",
			Target:          v1alpha1.TargetNone,
			DefaultDuration: metav1.Duration{Duration: 15 * time.Minute},
			MaxDuration:     metav1.Duration{Duration: time.Hour},
			Config:          &apiextensionsv1.JSON{Raw: []byte(`{"scope":"broad"}`)},
		}
		newGrant := oldGrant
		newGrant.Config = &apiextensionsv1.JSON{Raw: []byte(newConfig)}

		// AccessCatalog is at generation 2, while AccessProvider.status is
		// still at generation 1 (simulating a blocked status write).
		ac := &v1alpha1.AccessCatalog{
			ObjectMeta: metav1.ObjectMeta{Name: v1alpha1.DefaultAccessCatalogName, UID: "cat-uid-1", Generation: 2},
			Spec: v1alpha1.AccessCatalogSpec{
				Subjects:  []v1alpha1.Subject{saSubjectEntry("agent-sub", reqSA)},
				Approvers: testApprovers(),
				Grants:    []v1alpha1.CatalogGrant{newGrant},
			},
		}
		ap := &v1alpha1.AccessProvider{
			ObjectMeta: metav1.ObjectMeta{Name: "cred-test"},
			Spec: v1alpha1.AccessProviderSpec{
				ServiceAccount: v1alpha1.ServiceAccountReference{Namespace: "jita-system", Name: "cred-test"},
				Target:         v1alpha1.AccessProviderTarget{Modes: []v1alpha1.TargetMode{v1alpha1.TargetNone}},
			},
			Status: v1alpha1.AccessProviderStatus{
				ObservedCatalogUID:        string(ac.UID),
				ObservedCatalogGeneration: 1,
				Grants: []v1alpha1.GrantValidationStatus{{
					Name:               "cred-grant",
					ObservedCatalogUID: string(ac.UID),
					Conditions: []metav1.Condition{
						{Type: v1alpha1.ConditionAccepted, Status: metav1.ConditionTrue, ObservedGeneration: 1},
					},
				}},
			},
		}
		secName := credential.SecretName("cred-test", "uid-stale-drift")
		ar := &v1alpha1.AccessRequest{
			ObjectMeta: metav1.ObjectMeta{Name: "stale-drift-ar", Namespace: "jita", UID: "uid-stale-drift", Generation: 1},
			Spec: v1alpha1.AccessRequestSpec{
				Grant:        "cred-grant",
				Requester:    reqSA,
				RequesterUID: "sa-uid-1",
				Subject:      subjectDetailsFor("agent-sub", reqSA),
				Duration:     &metav1.Duration{Duration: 15 * time.Minute},
				Reason:       "stale acceptance drift test",
			},
			Status: v1alpha1.AccessRequestStatus{
				Phase:     v1alpha1.PhaseGranted,
				Provider:  "cred-test",
				GrantRef:  "secret/jita/" + secName,
				GrantedAt: &grantedAt,
				ExpiresAt: &expires,
				Approvals: []v1alpha1.Approval{{
					By:         "kubernetes:alice",
					RecordedBy: "alice",
					Entry:      "alice",
					At:         approvedAt,
					Claims:     map[string]v1alpha1.ClaimRecord{"username": matchedClaim("alice")},
				}},
				Credential: &v1alpha1.CredentialRef{
					SecretRef: v1alpha1.SecretReference{Namespace: "jita", Name: secName},
					Key:       "talosconfig",
					EnvVar:    "TALOSCONFIG",
				},
				Conditions: []metav1.Condition{
					{Type: v1alpha1.ConditionCredentialPublished, Status: metav1.ConditionTrue, Reason: "Published", ObservedGeneration: 1},
				},
			},
		}

		fc := fake.NewClientBuilder().WithScheme(scheme).WithStatusSubresource(ar).WithObjects(sa, ac, ap, ar).Build()
		store := credential.SecretStore{ProviderName: "cred-test", Client: fc, APIReader: fc}
		oldCtx := provider.GrantContext{
			Request:           ar,
			Grant:             oldGrant,
			Requester:         ar.Spec.Requester,
			ExpiresAt:         expires.Time,
			CatalogUID:        ac.UID,
			CatalogGeneration: 1,
		}
		if err := store.Stage(context.Background(), oldCtx, map[string][]byte{"talosconfig": []byte("broad-secret")}); err != nil {
			t.Fatalf("Stage: %v", err)
		}
		if err := store.PreparePublish(context.Background(), oldCtx, "talosconfig"); err != nil {
			t.Fatalf("PreparePublish: %v", err)
		}
		if err := store.Publish(context.Background(), oldCtx); err != nil {
			t.Fatalf("Publish: %v", err)
		}

		p := &fakeCredProvider{
			name:   "cred-test",
			store:  store,
			key:    "talosconfig",
			envVar: "TALOSCONFIG",
		}
		rec := &AccessRequestReconciler{
			Client:    fc,
			APIReader: fc,
			Namespace: "jita",
			Providers: []provider.Provider{p},
			Clock:     func() time.Time { return baseTime },
		}

		res, err := rec.reconcileProvisioned(context.Background(), ar, p)
		if err != nil {
			t.Fatalf("reconcileProvisioned: %v", err)
		}

		var updated v1alpha1.AccessRequest
		if err := fc.Get(context.Background(), client.ObjectKeyFromObject(ar), &updated); err != nil {
			t.Fatalf("get updated AccessRequest: %v", err)
		}
		key := client.ObjectKey{Namespace: "jita", Name: secName}

		if wantRevoked {
			if updated.Status.Phase != v1alpha1.PhaseRevoked {
				t.Fatalf("expected PhaseRevoked on config drift while acceptance stale, got %s", updated.Status.Phase)
			}
			if err := fc.Get(context.Background(), key, &rbacv1.RoleBinding{}); !apierrors.IsNotFound(err) {
				t.Fatalf("expected RoleBinding deleted on config drift while acceptance stale, got %v", err)
			}
			if err := fc.Get(context.Background(), key, &corev1.Secret{}); !apierrors.IsNotFound(err) {
				t.Fatalf("expected Secret deleted on config drift while acceptance stale, got %v", err)
			}
			return
		}

		if updated.Status.Phase != v1alpha1.PhaseGranted {
			t.Fatalf("expected unchanged grant to stay PhaseGranted while acceptance stale, got %s", updated.Status.Phase)
		}
		if res.RequeueAfter <= 0 {
			t.Fatalf("expected positive requeue while waiting for AccessProvider validation, got %+v", res)
		}
		if err := fc.Get(context.Background(), key, &rbacv1.RoleBinding{}); err != nil {
			t.Fatalf("expected RoleBinding preserved for unchanged grant, got %v", err)
		}
		if err := fc.Get(context.Background(), key, &corev1.Secret{}); err != nil {
			t.Fatalf("expected Secret preserved for unchanged grant, got %v", err)
		}
	}

	t.Run("narrowed config revokes despite stale AccessProvider acceptance", func(t *testing.T) {
		runCase(t, `{"scope":"narrow"}`, true)
	})
	t.Run("unrelated catalog bump requeues without revoking", func(t *testing.T) {
		runCase(t, `{"scope":"broad"}`, false)
	})
	t.Run("narrowed config withdraws read access despite stale acceptance and Role read failure", func(t *testing.T) {
		scheme := runtime.NewScheme()
		for _, add := range []func(*runtime.Scheme) error{
			corev1.AddToScheme,
			rbacv1.AddToScheme,
			v1alpha1.AddToScheme,
		} {
			if err := add(scheme); err != nil {
				t.Fatal(err)
			}
		}

		baseTime := time.Date(2026, 12, 12, 12, 0, 0, 0, time.UTC)
		grantedAt := metav1.NewTime(baseTime.Add(-1 * time.Minute))
		expires := metav1.NewTime(baseTime.Add(15 * time.Minute))
		approvedAt := metav1.NewTime(baseTime.Add(-2 * time.Minute))

		reqSA := v1alpha1.ServiceAccountReference{Namespace: "jita", Name: "agent"}
		sa := &corev1.ServiceAccount{
			ObjectMeta: metav1.ObjectMeta{Name: reqSA.Name, Namespace: reqSA.Namespace, UID: "sa-uid-1"},
		}
		oldGrant := v1alpha1.CatalogGrant{
			Name:            "cred-grant",
			Provider:        "cred-test",
			Target:          v1alpha1.TargetNone,
			DefaultDuration: metav1.Duration{Duration: 15 * time.Minute},
			MaxDuration:     metav1.Duration{Duration: time.Hour},
			Config:          &apiextensionsv1.JSON{Raw: []byte(`{"scope":"broad"}`)},
		}
		newGrant := oldGrant
		newGrant.Config = &apiextensionsv1.JSON{Raw: []byte(`{"scope":"narrow"}`)}

		ac := &v1alpha1.AccessCatalog{
			ObjectMeta: metav1.ObjectMeta{Name: v1alpha1.DefaultAccessCatalogName, UID: "cat-uid-1", Generation: 2},
			Spec: v1alpha1.AccessCatalogSpec{
				Subjects:  []v1alpha1.Subject{saSubjectEntry("agent-sub", reqSA)},
				Approvers: testApprovers(),
				Grants:    []v1alpha1.CatalogGrant{newGrant},
			},
		}
		ap := &v1alpha1.AccessProvider{
			ObjectMeta: metav1.ObjectMeta{Name: "cred-test"},
			Spec: v1alpha1.AccessProviderSpec{
				ServiceAccount: v1alpha1.ServiceAccountReference{Namespace: "jita-system", Name: "cred-test"},
				Target:         v1alpha1.AccessProviderTarget{Modes: []v1alpha1.TargetMode{v1alpha1.TargetNone}},
			},
			Status: v1alpha1.AccessProviderStatus{
				ObservedCatalogUID:        string(ac.UID),
				ObservedCatalogGeneration: 1,
				Grants: []v1alpha1.GrantValidationStatus{{
					Name:               "cred-grant",
					ObservedCatalogUID: string(ac.UID),
					Conditions: []metav1.Condition{
						{Type: v1alpha1.ConditionAccepted, Status: metav1.ConditionTrue, ObservedGeneration: 1},
					},
				}},
			},
		}
		secName := credential.SecretName("cred-test", "uid-stale-role-err")
		ar := &v1alpha1.AccessRequest{
			ObjectMeta: metav1.ObjectMeta{Name: "stale-role-err-ar", Namespace: "jita", UID: "uid-stale-role-err", Generation: 1},
			Spec: v1alpha1.AccessRequestSpec{
				Grant:        "cred-grant",
				Requester:    reqSA,
				RequesterUID: "sa-uid-1",
				Subject:      subjectDetailsFor("agent-sub", reqSA),
				Duration:     &metav1.Duration{Duration: 15 * time.Minute},
				Reason:       "stale acceptance with role read failure",
			},
			Status: v1alpha1.AccessRequestStatus{
				Phase:     v1alpha1.PhaseGranted,
				Provider:  "cred-test",
				GrantRef:  "secret/jita/" + secName,
				GrantedAt: &grantedAt,
				ExpiresAt: &expires,
				Approvals: []v1alpha1.Approval{{
					By:         "kubernetes:alice",
					RecordedBy: "alice",
					Entry:      "alice",
					At:         approvedAt,
					Claims:     map[string]v1alpha1.ClaimRecord{"username": matchedClaim("alice")},
				}},
				Credential: &v1alpha1.CredentialRef{
					SecretRef: v1alpha1.SecretReference{Namespace: "jita", Name: secName},
					Key:       "talosconfig",
					EnvVar:    "TALOSCONFIG",
				},
				Conditions: []metav1.Condition{
					{Type: v1alpha1.ConditionCredentialPublished, Status: metav1.ConditionTrue, Reason: "Published", ObservedGeneration: 1},
				},
			},
		}

		rawFC := fake.NewClientBuilder().WithScheme(scheme).WithStatusSubresource(ar).WithObjects(sa, ac, ap, ar).Build()
		seedStore := credential.SecretStore{ProviderName: "cred-test", Client: rawFC, APIReader: rawFC}
		oldCtx := provider.GrantContext{
			Request:           ar,
			Grant:             oldGrant,
			Requester:         ar.Spec.Requester,
			ExpiresAt:         expires.Time,
			CatalogUID:        ac.UID,
			CatalogGeneration: 1,
		}
		if err := seedStore.Stage(context.Background(), oldCtx, map[string][]byte{"talosconfig": []byte("broad-secret")}); err != nil {
			t.Fatalf("Stage: %v", err)
		}
		if err := seedStore.PreparePublish(context.Background(), oldCtx, "talosconfig"); err != nil {
			t.Fatalf("PreparePublish: %v", err)
		}
		if err := seedStore.Publish(context.Background(), oldCtx); err != nil {
			t.Fatalf("Publish: %v", err)
		}

		roleGetErr := errors.New("simulated transient Role GET failure")
		fc := &faultInjectClient{Client: rawFC, failRoleGet: roleGetErr}
		store := credential.SecretStore{ProviderName: "cred-test", Client: fc, APIReader: fc}
		p := &fakeCredProvider{
			name:   "cred-test",
			store:  store,
			key:    "talosconfig",
			envVar: "TALOSCONFIG",
		}
		rec := &AccessRequestReconciler{
			Client:    fc,
			APIReader: fc,
			Namespace: "jita",
			Providers: []provider.Provider{p},
			Clock:     func() time.Time { return baseTime },
		}

		// Revoke still returns the Role GET error so Role cleanup retries,
		// while BOTH the RoleBinding and Secret MUST already be deleted.
		_, err := rec.reconcileProvisioned(context.Background(), ar, p)
		if !errors.Is(err, roleGetErr) {
			t.Fatalf("expected Role cleanup retry error %v, got %v", roleGetErr, err)
		}
		key := client.ObjectKey{Namespace: "jita", Name: secName}
		if err := rawFC.Get(context.Background(), key, &rbacv1.RoleBinding{}); !apierrors.IsNotFound(err) {
			t.Fatalf("expected RoleBinding withdrawn despite Role GET failure, got %v", err)
		}
		if err := rawFC.Get(context.Background(), key, &corev1.Secret{}); !apierrors.IsNotFound(err) {
			t.Fatalf("expected Secret deleted despite Role GET failure, got %v", err)
		}
	})
}

type faultInjectClient struct {
	client.Client
	failRoleGet   error
	failRBDelete  error
	stallRBGet    bool
	stallRBDelete bool
	onRBGetStall  func()
}

func (c *faultInjectClient) Get(ctx context.Context, key client.ObjectKey, obj client.Object, opts ...client.GetOption) error {
	if _, ok := obj.(*rbacv1.RoleBinding); ok && c.stallRBGet {
		if c.onRBGetStall != nil {
			c.onRBGetStall()
		}
		<-ctx.Done()
		return ctx.Err()
	}
	if c.failRoleGet != nil {
		if _, ok := obj.(*rbacv1.Role); ok {
			return c.failRoleGet
		}
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	return c.Client.Get(ctx, key, obj, opts...)
}

func (c *faultInjectClient) Delete(ctx context.Context, obj client.Object, opts ...client.DeleteOption) error {
	if _, ok := obj.(*rbacv1.RoleBinding); ok {
		if c.stallRBDelete {
			<-ctx.Done()
			return ctx.Err()
		}
		if c.failRBDelete != nil {
			return c.failRBDelete
		}
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	return c.Client.Delete(ctx, obj, opts...)
}

// TestPublishRollbackDeletesPayloadWhenBindingDeletionFails verifies that if a
// committed RoleBinding cannot be deleted during publication rollback (either
// because RoleBinding deletion is denied or because it stalls past its
// rollback deadline), rollback falls back to deleting the staged Secret
// payload on a fresh bounded budget while still surfacing the RBAC cleanup
// error for retry.
func TestPublishRollbackDeletesPayloadWhenBindingDeletionFails(t *testing.T) {
	for _, tc := range []struct {
		name    string
		stallRB bool
	}{
		{name: "RoleBinding delete denied", stallRB: false},
		{name: "RoleBinding delete stalls past deadline", stallRB: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			origRollback := publishRollbackTimeout
			if tc.stallRB {
				publishRollbackTimeout = 150 * time.Millisecond
			}
			t.Cleanup(func() { publishRollbackTimeout = origRollback })

			scheme := runtime.NewScheme()
			for _, add := range []func(*runtime.Scheme) error{
				corev1.AddToScheme,
				rbacv1.AddToScheme,
				v1alpha1.AddToScheme,
			} {
				if err := add(scheme); err != nil {
					t.Fatal(err)
				}
			}

			baseTime := time.Date(2026, 12, 12, 12, 0, 0, 0, time.UTC)
			grantedAt := metav1.NewTime(baseTime.Add(-1 * time.Minute))
			expires := metav1.NewTime(baseTime.Add(15 * time.Minute))
			approvedAt := metav1.NewTime(baseTime.Add(-2 * time.Minute))

			reqSA := v1alpha1.ServiceAccountReference{Namespace: "jita", Name: "agent"}
			sa := &corev1.ServiceAccount{
				ObjectMeta: metav1.ObjectMeta{Name: reqSA.Name, Namespace: reqSA.Namespace, UID: "sa-uid-1"},
			}
			grant := v1alpha1.CatalogGrant{
				Name:            "cred-grant",
				Provider:        "cred-test",
				Target:          v1alpha1.TargetNone,
				DefaultDuration: metav1.Duration{Duration: 15 * time.Minute},
				MaxDuration:     metav1.Duration{Duration: time.Hour},
			}
			ac := &v1alpha1.AccessCatalog{
				ObjectMeta: metav1.ObjectMeta{Name: v1alpha1.DefaultAccessCatalogName, UID: "cat-uid-1", Generation: 1},
				Spec: v1alpha1.AccessCatalogSpec{
					Subjects:  []v1alpha1.Subject{saSubjectEntry("agent-sub", reqSA)},
					Approvers: testApprovers(),
					Grants:    []v1alpha1.CatalogGrant{grant},
				},
			}
			ap := &v1alpha1.AccessProvider{
				ObjectMeta: metav1.ObjectMeta{Name: "cred-test"},
				Spec: v1alpha1.AccessProviderSpec{
					ServiceAccount: v1alpha1.ServiceAccountReference{Namespace: "jita-system", Name: "cred-test"},
					Target:         v1alpha1.AccessProviderTarget{Modes: []v1alpha1.TargetMode{v1alpha1.TargetNone}},
				},
				Status: v1alpha1.AccessProviderStatus{
					ObservedCatalogUID:        string(ac.UID),
					ObservedCatalogGeneration: ac.Generation,
					Grants: []v1alpha1.GrantValidationStatus{{
						Name:               "cred-grant",
						ObservedCatalogUID: string(ac.UID),
						Conditions: []metav1.Condition{
							{Type: v1alpha1.ConditionAccepted, Status: metav1.ConditionTrue, ObservedGeneration: ac.Generation},
						},
					}},
				},
			}
			secName := credential.SecretName("cred-test", "uid-rb-del-fail")
			ar := &v1alpha1.AccessRequest{
				ObjectMeta: metav1.ObjectMeta{Name: "rb-del-fail-ar", Namespace: "jita", UID: "uid-rb-del-fail", Generation: 1},
				Spec: v1alpha1.AccessRequestSpec{
					Grant:        "cred-grant",
					Requester:    reqSA,
					RequesterUID: "sa-uid-1",
					Subject:      subjectDetailsFor("agent-sub", reqSA),
					Duration:     &metav1.Duration{Duration: 15 * time.Minute},
					Reason:       "binding delete failure fallback test",
				},
				Status: v1alpha1.AccessRequestStatus{
					Phase:     v1alpha1.PhaseGranted,
					Provider:  "cred-test",
					GrantRef:  "secret/jita/" + secName,
					GrantedAt: &grantedAt,
					ExpiresAt: &expires,
					Approvals: []v1alpha1.Approval{{
						By:         "kubernetes:alice",
						RecordedBy: "alice",
						Entry:      "alice",
						At:         approvedAt,
						Claims:     map[string]v1alpha1.ClaimRecord{"username": matchedClaim("alice")},
					}},
					Credential: &v1alpha1.CredentialRef{
						SecretRef: v1alpha1.SecretReference{Namespace: "jita", Name: secName},
						Key:       "talosconfig",
						EnvVar:    "TALOSCONFIG",
					},
					Conditions: []metav1.Condition{
						{Type: v1alpha1.ConditionCredentialPublished, Status: metav1.ConditionFalse, Reason: "PendingPublication"},
					},
				},
			}

			rawFC := fake.NewClientBuilder().WithScheme(scheme).WithStatusSubresource(ar).WithObjects(sa, ac, ap, ar).Build()
			rbDelErr := errors.New("simulated RoleBinding delete forbidden")
			fc := &faultInjectClient{
				Client:        rawFC,
				failRBDelete:  rbDelErr,
				stallRBDelete: tc.stallRB,
			}
			store := credential.SecretStore{ProviderName: "cred-test", Client: fc, APIReader: fc}
			stageCtx := provider.GrantContext{
				Request:           ar,
				Grant:             grant,
				Requester:         ar.Spec.Requester,
				ExpiresAt:         expires.Time,
				CatalogUID:        ac.UID,
				CatalogGeneration: ac.Generation,
			}
			if err := store.Stage(context.Background(), stageCtx, map[string][]byte{"talosconfig": []byte("sensitive-cert")}); err != nil {
				t.Fatalf("Stage: %v", err)
			}

			publishErr := errors.New("ambiguous error after RoleBinding commit")
			p := &fakeCredProvider{
				name:   "cred-test",
				store:  store,
				key:    "talosconfig",
				envVar: "TALOSCONFIG",
				publishHook: func(hookCtx context.Context, gctx provider.GrantContext) error {
					if err := store.Publish(hookCtx, gctx); err != nil {
						return err
					}
					return publishErr
				},
			}
			rec := &AccessRequestReconciler{
				Client:    fc,
				APIReader: fc,
				Namespace: "jita",
				Providers: []provider.Provider{p},
				Clock:     func() time.Time { return baseTime },
			}

			_, err := rec.reconcileProvisioned(context.Background(), ar, p)
			if err == nil {
				t.Fatal("expected rollback error to be surfaced for RBAC cleanup retry")
			}
			if tc.stallRB {
				if !errors.Is(err, context.DeadlineExceeded) {
					t.Fatalf("expected DeadlineExceeded in error chain, got %v", err)
				}
			} else if !errors.Is(err, rbDelErr) {
				t.Fatalf("expected RoleBinding delete error %v in error chain, got %v", rbDelErr, err)
			}

			key := client.ObjectKey{Namespace: "jita", Name: secName}
			if err := rawFC.Get(context.Background(), key, &corev1.Secret{}); !apierrors.IsNotFound(err) {
				t.Fatalf("expected staged Secret payload removed when binding withdrawal fails, got %v", err)
			}
		})
	}
}

func TestCacheOptionsMixedProvidersOrderIndependent(t *testing.T) {
	kubeProv := &kubeprovider.Provider{}
	credProv := &fakeCredProvider{
		name:  "cred-test",
		store: credential.SecretStore{ProviderName: "cred-test", Namespaces: []string{"agents"}},
	}

	for _, tc := range []struct {
		name      string
		providers []provider.Provider
	}{
		{name: "kubernetes then credential", providers: []provider.Provider{kubeProv, credProv}},
		{name: "credential then kubernetes", providers: []provider.Provider{credProv, kubeProv}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			opts := CacheOptions("jita", tc.providers...)
			counts := map[reflect.Type]int{}
			var rbCfg cache.ByObject
			for k, v := range opts.ByObject {
				rt := reflect.TypeOf(k)
				counts[rt]++
				if rt == reflect.TypeOf(&rbacv1.RoleBinding{}) {
					rbCfg = v
				}
			}
			for rt, n := range counts {
				if n != 1 {
					t.Errorf("expected exactly 1 ByObject entry for %v, got %d", rt, n)
				}
			}
			if counts[reflect.TypeOf(&rbacv1.RoleBinding{})] != 1 {
				t.Fatal("missing RoleBinding ByObject entry")
			}
			if len(rbCfg.Namespaces) != 0 {
				t.Fatalf("expected cluster-wide RoleBinding cache for mixed providers, got namespaces %v", rbCfg.Namespaces)
			}
		})
	}
}

// TestPublishedCredentialRevocationDeletesPayloadWhenRBACStalls verifies that
// ordinary revocation of an already-published credential (requester release,
// expiry, config drift, and terminal approver-revoke cleanup) runs under a
// bounded context with reserved payload-deletion budget so a stalled
// RoleBinding GET or DELETE cannot leave the Secret payload readable while
// RBAC cleanup awaits retry.
func TestPublishedCredentialRevocationDeletesPayloadWhenRBACStalls(t *testing.T) {
	type revokeMode string
	const (
		modeRelease       revokeMode = "release"
		modeExpiry        revokeMode = "expiry"
		modeDrift         revokeMode = "drift"
		modeApproverRevok revokeMode = "approver-revoke"
	)

	for _, tc := range []struct {
		name      string
		mode      revokeMode
		stallGet  bool
		wantPhase v1alpha1.Phase
	}{
		{name: "release with stalled RoleBinding delete", mode: modeRelease, stallGet: false, wantPhase: v1alpha1.PhaseReleased},
		{name: "expiry with stalled RoleBinding get", mode: modeExpiry, stallGet: true, wantPhase: v1alpha1.PhaseExpired},
		{name: "config drift with stalled RoleBinding delete", mode: modeDrift, stallGet: false, wantPhase: v1alpha1.PhaseRevoked},
		{name: "approver revoke cleanup with stalled RoleBinding delete", mode: modeApproverRevok, stallGet: false, wantPhase: v1alpha1.PhaseRevoked},
	} {
		t.Run(tc.name, func(t *testing.T) {
			origRollback := publishRollbackTimeout
			publishRollbackTimeout = 200 * time.Millisecond
			t.Cleanup(func() { publishRollbackTimeout = origRollback })

			scheme := runtime.NewScheme()
			for _, add := range []func(*runtime.Scheme) error{
				corev1.AddToScheme,
				rbacv1.AddToScheme,
				v1alpha1.AddToScheme,
			} {
				if err := add(scheme); err != nil {
					t.Fatal(err)
				}
			}

			baseTime := time.Date(2026, 12, 12, 12, 0, 0, 0, time.UTC)
			grantedAt := metav1.NewTime(baseTime.Add(-2 * time.Minute))
			expires := metav1.NewTime(baseTime.Add(15 * time.Minute))
			approvedAt := metav1.NewTime(baseTime.Add(-3 * time.Minute))

			reqSA := v1alpha1.ServiceAccountReference{Namespace: "jita", Name: "agent"}
			sa := &corev1.ServiceAccount{
				ObjectMeta: metav1.ObjectMeta{Name: reqSA.Name, Namespace: reqSA.Namespace, UID: "sa-uid-1"},
			}
			oldGrant := v1alpha1.CatalogGrant{
				Name:            "cred-grant",
				Provider:        "cred-test",
				Target:          v1alpha1.TargetNone,
				DefaultDuration: metav1.Duration{Duration: 15 * time.Minute},
				MaxDuration:     metav1.Duration{Duration: time.Hour},
				Config:          &apiextensionsv1.JSON{Raw: []byte(`{"scope":"broad"}`)},
			}
			liveGrant := oldGrant
			catGen := int64(1)
			if tc.mode == modeDrift {
				liveGrant.Config = &apiextensionsv1.JSON{Raw: []byte(`{"scope":"narrow"}`)}
				catGen = 2
			}
			ac := &v1alpha1.AccessCatalog{
				ObjectMeta: metav1.ObjectMeta{Name: v1alpha1.DefaultAccessCatalogName, UID: "cat-uid-1", Generation: catGen},
				Spec: v1alpha1.AccessCatalogSpec{
					Subjects:  []v1alpha1.Subject{saSubjectEntry("agent-sub", reqSA)},
					Approvers: testApprovers(),
					Grants:    []v1alpha1.CatalogGrant{liveGrant},
				},
			}
			ap := &v1alpha1.AccessProvider{
				ObjectMeta: metav1.ObjectMeta{Name: "cred-test"},
				Spec: v1alpha1.AccessProviderSpec{
					ServiceAccount: v1alpha1.ServiceAccountReference{Namespace: "jita-system", Name: "cred-test"},
					Target:         v1alpha1.AccessProviderTarget{Modes: []v1alpha1.TargetMode{v1alpha1.TargetNone}},
				},
				Status: v1alpha1.AccessProviderStatus{
					ObservedCatalogUID:        string(ac.UID),
					ObservedCatalogGeneration: catGen,
					Grants: []v1alpha1.GrantValidationStatus{{
						Name:               "cred-grant",
						ObservedCatalogUID: string(ac.UID),
						Conditions: []metav1.Condition{
							{Type: v1alpha1.ConditionAccepted, Status: metav1.ConditionTrue, ObservedGeneration: catGen},
						},
					}},
				},
			}

			uid := types.UID("uid-pub-revoke-" + string(tc.mode))
			secName := credential.SecretName("cred-test", uid)
			ar := &v1alpha1.AccessRequest{
				ObjectMeta: metav1.ObjectMeta{
					Name:       "pub-revoke-" + string(tc.mode),
					Namespace:  "jita",
					UID:        uid,
					Generation: 1,
				},
				Spec: v1alpha1.AccessRequestSpec{
					Grant:        "cred-grant",
					Requester:    reqSA,
					RequesterUID: "sa-uid-1",
					Subject:      subjectDetailsFor("agent-sub", reqSA),
					Duration:     &metav1.Duration{Duration: 15 * time.Minute},
					Reason:       "published credential revocation test",
				},
				Status: v1alpha1.AccessRequestStatus{
					Phase:     v1alpha1.PhaseGranted,
					Provider:  "cred-test",
					GrantRef:  "secret/jita/" + secName,
					GrantedAt: &grantedAt,
					ExpiresAt: &expires,
					Approvals: []v1alpha1.Approval{{
						By:         "kubernetes:alice",
						RecordedBy: "alice",
						Entry:      "alice",
						At:         approvedAt,
						Claims:     map[string]v1alpha1.ClaimRecord{"username": matchedClaim("alice")},
					}},
					Credential: &v1alpha1.CredentialRef{
						SecretRef: v1alpha1.SecretReference{Namespace: "jita", Name: secName},
						Key:       "talosconfig",
						EnvVar:    "TALOSCONFIG",
					},
					Conditions: []metav1.Condition{
						{Type: v1alpha1.ConditionCredentialPublished, Status: metav1.ConditionTrue, Reason: "Published", ObservedGeneration: 1},
					},
				},
			}

			now := baseTime
			switch tc.mode {
			case modeRelease:
				ar.Spec.Released = true
			case modeExpiry:
				now = expires.Add(time.Minute)
			case modeApproverRevok:
				ar.Status.Phase = v1alpha1.PhaseRevoked
			}

			rawFC := fake.NewClientBuilder().WithScheme(scheme).WithStatusSubresource(ar).WithObjects(sa, ac, ap, ar).Build()
			seedStore := credential.SecretStore{ProviderName: "cred-test", Client: rawFC, APIReader: rawFC}
			origCtx := provider.GrantContext{
				Request:           ar,
				Grant:             oldGrant,
				Requester:         ar.Spec.Requester,
				ExpiresAt:         expires.Time,
				CatalogUID:        ac.UID,
				CatalogGeneration: 1,
			}
			if err := seedStore.Stage(context.Background(), origCtx, map[string][]byte{"talosconfig": []byte("published-secret")}); err != nil {
				t.Fatalf("Stage: %v", err)
			}
			if err := seedStore.PreparePublish(context.Background(), origCtx, "talosconfig"); err != nil {
				t.Fatalf("PreparePublish: %v", err)
			}
			if err := seedStore.Publish(context.Background(), origCtx); err != nil {
				t.Fatalf("Publish: %v", err)
			}

			fc := &faultInjectClient{
				Client:        rawFC,
				stallRBGet:    tc.stallGet,
				stallRBDelete: !tc.stallGet,
			}
			p := &fakeCredProvider{
				name:   "cred-test",
				store:  credential.SecretStore{ProviderName: "cred-test", Client: fc, APIReader: fc},
				key:    "talosconfig",
				envVar: "TALOSCONFIG",
			}
			rec := &AccessRequestReconciler{
				Client:    fc,
				APIReader: fc,
				Namespace: "jita",
				Providers: []provider.Provider{p},
				Clock:     func() time.Time { return now },
			}

			// First reconcile uses an undated context.Background() just like
			// controller-runtime's normal Reconcile loop. It MUST bound the
			// stalled RoleBinding operation, delete the Secret payload before
			// returning, and surface the RBAC cleanup error so retry runs.
			_, err := rec.Reconcile(context.Background(), ctrl.Request{NamespacedName: client.ObjectKeyFromObject(ar)})
			if err == nil {
				t.Fatal("expected RBAC cleanup error to be surfaced for retry")
			}
			if !errors.Is(err, context.DeadlineExceeded) {
				t.Fatalf("expected DeadlineExceeded in error chain, got %v", err)
			}

			key := client.ObjectKey{Namespace: "jita", Name: secName}
			if err := rawFC.Get(context.Background(), key, &corev1.Secret{}); !apierrors.IsNotFound(err) {
				t.Fatalf("expected published Secret payload deleted BEFORE retry, got %v", err)
			}
			if !tc.stallGet {
				if err := rawFC.Get(context.Background(), key, &rbacv1.RoleBinding{}); err != nil {
					t.Fatalf("expected stalled RoleBinding to remain pending retry, got %v", err)
				}
			}

			// Lift the stall and retry: RBAC cleanup completes and the request
			// reaches its terminal phase cleanly.
			fc.stallRBGet = false
			fc.stallRBDelete = false
			if _, err := rec.Reconcile(context.Background(), ctrl.Request{NamespacedName: client.ObjectKeyFromObject(ar)}); err != nil {
				t.Fatalf("retry Reconcile: %v", err)
			}
			if err := rawFC.Get(context.Background(), key, &rbacv1.RoleBinding{}); !apierrors.IsNotFound(err) {
				t.Fatalf("expected RoleBinding deleted after retry, got %v", err)
			}
			if err := rawFC.Get(context.Background(), key, &rbacv1.Role{}); !apierrors.IsNotFound(err) {
				t.Fatalf("expected Role deleted after retry, got %v", err)
			}
			var finalAR v1alpha1.AccessRequest
			if err := rawFC.Get(context.Background(), client.ObjectKeyFromObject(ar), &finalAR); err != nil {
				t.Fatalf("get final AccessRequest: %v", err)
			}
			if finalAR.Status.Phase != tc.wantPhase {
				t.Fatalf("expected final phase %s, got %s", tc.wantPhase, finalAR.Status.Phase)
			}
		})
	}
}

// TestSteadyStateIsActiveStallDoesNotBlockReleasePayloadDeletion verifies that
// when steady-state published reconciliation stalls on RoleBinding GET inside
// IsActive, the steady-state check times out promptly on its own bounded
// deadline (without external cancellation) so a release recorded while the GET
// was stalled runs on the next reconcile and deletes the published Secret
// payload immediately even while the RoleBinding stall persists.
func TestSteadyStateIsActiveStallDoesNotBlockReleasePayloadDeletion(t *testing.T) {
	origReconcile := reconcileTimeout
	origVerify := steadyStateVerifyTimeout
	origRollback := publishRollbackTimeout
	reconcileTimeout = 2 * time.Second
	steadyStateVerifyTimeout = 150 * time.Millisecond
	publishRollbackTimeout = 200 * time.Millisecond
	t.Cleanup(func() {
		reconcileTimeout = origReconcile
		steadyStateVerifyTimeout = origVerify
		publishRollbackTimeout = origRollback
	})

	scheme := runtime.NewScheme()
	for _, add := range []func(*runtime.Scheme) error{
		corev1.AddToScheme,
		rbacv1.AddToScheme,
		v1alpha1.AddToScheme,
	} {
		if err := add(scheme); err != nil {
			t.Fatal(err)
		}
	}

	baseTime := time.Date(2026, 12, 12, 12, 0, 0, 0, time.UTC)
	grantedAt := metav1.NewTime(baseTime.Add(-2 * time.Minute))
	expires := metav1.NewTime(baseTime.Add(15 * time.Minute))
	approvedAt := metav1.NewTime(baseTime.Add(-3 * time.Minute))

	reqSA := v1alpha1.ServiceAccountReference{Namespace: "jita", Name: "agent"}
	sa := &corev1.ServiceAccount{
		ObjectMeta: metav1.ObjectMeta{Name: reqSA.Name, Namespace: reqSA.Namespace, UID: "sa-uid-1"},
	}
	grant := v1alpha1.CatalogGrant{
		Name:            "cred-grant",
		Provider:        "cred-test",
		Target:          v1alpha1.TargetNone,
		DefaultDuration: metav1.Duration{Duration: 15 * time.Minute},
		MaxDuration:     metav1.Duration{Duration: time.Hour},
		Config:          &apiextensionsv1.JSON{Raw: []byte(`{"scope":"broad"}`)},
	}
	ac := &v1alpha1.AccessCatalog{
		ObjectMeta: metav1.ObjectMeta{Name: v1alpha1.DefaultAccessCatalogName, UID: "cat-uid-1", Generation: 1},
		Spec: v1alpha1.AccessCatalogSpec{
			Subjects:  []v1alpha1.Subject{saSubjectEntry("agent-sub", reqSA)},
			Approvers: testApprovers(),
			Grants:    []v1alpha1.CatalogGrant{grant},
		},
	}
	ap := &v1alpha1.AccessProvider{
		ObjectMeta: metav1.ObjectMeta{Name: "cred-test"},
		Spec: v1alpha1.AccessProviderSpec{
			ServiceAccount: v1alpha1.ServiceAccountReference{Namespace: "jita-system", Name: "cred-test"},
			Target:         v1alpha1.AccessProviderTarget{Modes: []v1alpha1.TargetMode{v1alpha1.TargetNone}},
		},
		Status: v1alpha1.AccessProviderStatus{
			ObservedCatalogUID:        string(ac.UID),
			ObservedCatalogGeneration: 1,
			Grants: []v1alpha1.GrantValidationStatus{{
				Name:               "cred-grant",
				ObservedCatalogUID: string(ac.UID),
				Conditions: []metav1.Condition{
					{Type: v1alpha1.ConditionAccepted, Status: metav1.ConditionTrue, ObservedGeneration: 1},
				},
			}},
		},
	}

	uid := types.UID("uid-steady-stall-release")
	secName := credential.SecretName("cred-test", uid)
	ar := &v1alpha1.AccessRequest{
		ObjectMeta: metav1.ObjectMeta{
			Name:       "steady-stall-release",
			Namespace:  "jita",
			UID:        uid,
			Generation: 1,
		},
		Spec: v1alpha1.AccessRequestSpec{
			Grant:        "cred-grant",
			Requester:    reqSA,
			RequesterUID: "sa-uid-1",
			Subject:      subjectDetailsFor("agent-sub", reqSA),
			Duration:     &metav1.Duration{Duration: 15 * time.Minute},
			Reason:       "steady-state stall regression",
		},
		Status: v1alpha1.AccessRequestStatus{
			Phase:     v1alpha1.PhaseGranted,
			Provider:  "cred-test",
			GrantRef:  "secret/jita/" + secName,
			GrantedAt: &grantedAt,
			ExpiresAt: &expires,
			Approvals: []v1alpha1.Approval{{
				By:         "kubernetes:alice",
				RecordedBy: "alice",
				Entry:      "alice",
				At:         approvedAt,
				Claims:     map[string]v1alpha1.ClaimRecord{"username": matchedClaim("alice")},
			}},
			Credential: &v1alpha1.CredentialRef{
				SecretRef: v1alpha1.SecretReference{Namespace: "jita", Name: secName},
				Key:       "talosconfig",
				EnvVar:    "TALOSCONFIG",
			},
			Conditions: []metav1.Condition{
				{Type: v1alpha1.ConditionCredentialPublished, Status: metav1.ConditionTrue, Reason: "Published", ObservedGeneration: 1},
			},
		},
	}

	rawFC := fake.NewClientBuilder().WithScheme(scheme).WithStatusSubresource(ar).WithObjects(sa, ac, ap, ar).Build()
	seedStore := credential.SecretStore{ProviderName: "cred-test", Client: rawFC, APIReader: rawFC}
	gctx := provider.GrantContext{
		Request:           ar,
		Grant:             grant,
		Requester:         ar.Spec.Requester,
		ExpiresAt:         expires.Time,
		CatalogUID:        ac.UID,
		CatalogGeneration: 1,
	}
	if err := seedStore.Stage(context.Background(), gctx, map[string][]byte{"talosconfig": []byte("published-secret")}); err != nil {
		t.Fatalf("Stage: %v", err)
	}
	if err := seedStore.PreparePublish(context.Background(), gctx, "talosconfig"); err != nil {
		t.Fatalf("PreparePublish: %v", err)
	}
	if err := seedStore.Publish(context.Background(), gctx); err != nil {
		t.Fatalf("Publish: %v", err)
	}

	var once sync.Once
	rbGetEntered := make(chan struct{})
	fc := &faultInjectClient{
		Client:        rawFC,
		stallRBGet:    true,
		stallRBDelete: true,
		onRBGetStall: func() {
			once.Do(func() { close(rbGetEntered) })
		},
	}
	p := &fakeCredProvider{
		name:   "cred-test",
		store:  credential.SecretStore{ProviderName: "cred-test", Client: fc, APIReader: fc},
		key:    "talosconfig",
		envVar: "TALOSCONFIG",
	}
	rec := &AccessRequestReconciler{
		Client:    fc,
		APIReader: fc,
		Namespace: "jita",
		Providers: []provider.Provider{p},
		Clock:     func() time.Time { return baseTime },
	}

	req := ctrl.Request{NamespacedName: client.ObjectKeyFromObject(ar)}
	type reconcileOutcome struct {
		res ctrl.Result
		err error
	}
	steadyDone := make(chan reconcileOutcome, 1)
	go func() {
		res, err := rec.Reconcile(context.Background(), req)
		steadyDone <- reconcileOutcome{res: res, err: err}
	}()

	// Wait until steady-state IsActive is actively stalled on RoleBinding GET,
	// then record requester release while the GET is still blocked.
	select {
	case <-rbGetEntered:
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for steady-state IsActive RoleBinding GET to stall")
	}

	var liveAR v1alpha1.AccessRequest
	if err := rawFC.Get(context.Background(), req.NamespacedName, &liveAR); err != nil {
		t.Fatalf("get live AccessRequest for release: %v", err)
	}
	liveAR.Spec.Released = true
	if err := rawFC.Update(context.Background(), &liveAR); err != nil {
		t.Fatalf("record requester release during stall: %v", err)
	}

	// Steady-state Reconcile MUST finish promptly on its bounded deadline
	// without external cancellation and return an expiry-capped requeue (not a
	// bare error that triggers exponential backoff).
	select {
	case out := <-steadyDone:
		if out.err != nil {
			t.Fatalf("expected steady-state Reconcile expiry-capped requeue (nil error), got %v", out.err)
		}
		if out.res.RequeueAfter <= 0 || out.res.RequeueAfter > ar.Status.ExpiresAt.Sub(baseTime) {
			t.Fatalf("expected 0 < RequeueAfter <= remaining expiry, got %s", out.res.RequeueAfter)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("steady-state Reconcile remained wedged on stalled RoleBinding GET")
	}

	// Follow-up Reconcile runs while the RoleBinding stall STILL persists:
	// it MUST observe spec.released, run bounded Revoke, delete the published
	// Secret payload immediately, and surface the RBAC cleanup error for retry.
	_, err := rec.Reconcile(context.Background(), req)
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("expected release Reconcile to surface stalled RBAC DeadlineExceeded, got %v", err)
	}

	key := client.ObjectKey{Namespace: "jita", Name: secName}
	if err := rawFC.Get(context.Background(), key, &corev1.Secret{}); !apierrors.IsNotFound(err) {
		t.Fatalf("expected published Secret deleted while RoleBinding stall persists, got %v", err)
	}
	if err := rawFC.Get(context.Background(), key, &rbacv1.RoleBinding{}); err != nil {
		t.Fatalf("expected stalled RoleBinding to remain pending retry, got %v", err)
	}

	// Once the RBAC stall clears, retry completes RoleBinding cleanup and marks Released.
	fc.stallRBGet = false
	fc.stallRBDelete = false
	if _, err := rec.Reconcile(context.Background(), req); err != nil {
		t.Fatalf("retry Reconcile after stall cleared: %v", err)
	}
	if err := rawFC.Get(context.Background(), key, &rbacv1.RoleBinding{}); !apierrors.IsNotFound(err) {
		t.Fatalf("expected RoleBinding deleted after retry, got %v", err)
	}
	if err := rawFC.Get(context.Background(), req.NamespacedName, &liveAR); err != nil {
		t.Fatalf("get final AccessRequest: %v", err)
	}
	if liveAR.Status.Phase != v1alpha1.PhaseReleased {
		t.Fatalf("expected final phase PhaseReleased, got %s", liveAR.Status.Phase)
	}
}

type atomicRBStallClient struct {
	client.Client
	stallRBGet    atomic.Bool
	stallRBDelete atomic.Bool
	rbGetCalls    atomic.Int64
}

func (c *atomicRBStallClient) Get(ctx context.Context, key client.ObjectKey, obj client.Object, opts ...client.GetOption) error {
	if _, ok := obj.(*rbacv1.RoleBinding); ok && c.stallRBGet.Load() {
		c.rbGetCalls.Add(1)
		<-ctx.Done()
		return ctx.Err()
	}
	return c.Client.Get(ctx, key, obj, opts...)
}

func (c *atomicRBStallClient) Delete(ctx context.Context, obj client.Object, opts ...client.DeleteOption) error {
	if _, ok := obj.(*rbacv1.RoleBinding); ok && c.stallRBDelete.Load() {
		<-ctx.Done()
		return ctx.Err()
	}
	return c.Client.Delete(ctx, obj, opts...)
}

type failingOrphanGenericProvider struct {
	name        string
	orphanCalls atomic.Int64
	revokeCalls atomic.Int64
}

func (p *failingOrphanGenericProvider) Name() string { return p.name }
func (p *failingOrphanGenericProvider) Validate(context.Context, *v1alpha1.AccessRequest, v1alpha1.CatalogGrant) error {
	return nil
}
func (p *failingOrphanGenericProvider) NewGrantRef(req *v1alpha1.AccessRequest, _ v1alpha1.CatalogGrant) string {
	return "generic/" + string(req.UID)
}
func (p *failingOrphanGenericProvider) Grant(context.Context, provider.GrantContext) error {
	return nil
}
func (p *failingOrphanGenericProvider) Revoke(context.Context, *v1alpha1.AccessRequest, string) error {
	p.revokeCalls.Add(1)
	return nil
}
func (p *failingOrphanGenericProvider) IsActive(context.Context, provider.GrantContext) (bool, error) {
	return true, nil
}
func (p *failingOrphanGenericProvider) CleanupOrphans(context.Context, types.NamespacedName, types.UID) error {
	p.orphanCalls.Add(1)
	return errors.New("simulated transient orphan list failure")
}

// TestSteadyStateRepeatedFailuresDoNotDelayExpiryUnderDefaultPriorityQueue
// drives AccessRequestReconciler through controller-runtime's real default
// priority queue and rate limiter across repeated steady-state failures
// (stalled RoleBinding GET in IsActive, and repeated CleanupOrphans errors on
// a generic provider) with NO release and NO new watch events after expiry.
// Transient errors MUST be retried via expiry-capped RequeueAfter rather than
// bare errors that trigger exponential backoff past status.expiresAt.
func TestSteadyStateRepeatedFailuresDoNotDelayExpiryUnderDefaultPriorityQueue(t *testing.T) {
	origReconcile := reconcileTimeout
	origVerify := steadyStateVerifyTimeout
	origRollback := publishRollbackTimeout
	origRetry := activeGrantRetryInterval
	reconcileTimeout = 2 * time.Second
	steadyStateVerifyTimeout = 30 * time.Millisecond
	publishRollbackTimeout = 150 * time.Millisecond
	activeGrantRetryInterval = 20 * time.Millisecond
	t.Cleanup(func() {
		reconcileTimeout = origReconcile
		steadyStateVerifyTimeout = origVerify
		publishRollbackTimeout = origRollback
		activeGrantRetryInterval = origRetry
	})

	newScheme := func(t *testing.T) *runtime.Scheme {
		t.Helper()
		s := runtime.NewScheme()
		for _, add := range []func(*runtime.Scheme) error{
			corev1.AddToScheme,
			rbacv1.AddToScheme,
			v1alpha1.AddToScheme,
		} {
			if err := add(s); err != nil {
				t.Fatal(err)
			}
		}
		return s
	}

	t.Run("stalled RoleBinding GET in IsActive across expiry", func(t *testing.T) {
		scheme := newScheme(t)
		now := time.Now().UTC().Truncate(time.Second)
		grantedAt := metav1.NewTime(now.Add(-1 * time.Minute))
		expiresAt := now.Add(2 * time.Second)
		expires := metav1.NewTime(expiresAt)
		approvedAt := metav1.NewTime(now.Add(-2 * time.Minute))

		reqSA := v1alpha1.ServiceAccountReference{Namespace: "jita", Name: "agent"}
		sa := &corev1.ServiceAccount{
			ObjectMeta: metav1.ObjectMeta{Name: reqSA.Name, Namespace: reqSA.Namespace, UID: "sa-uid-1"},
		}
		grant := v1alpha1.CatalogGrant{
			Name:            "cred-grant",
			Provider:        "cred-test",
			Target:          v1alpha1.TargetNone,
			DefaultDuration: metav1.Duration{Duration: 15 * time.Minute},
			MaxDuration:     metav1.Duration{Duration: time.Hour},
		}
		ac := &v1alpha1.AccessCatalog{
			ObjectMeta: metav1.ObjectMeta{Name: v1alpha1.DefaultAccessCatalogName, UID: "cat-uid-1", Generation: 1},
			Spec: v1alpha1.AccessCatalogSpec{
				Subjects:  []v1alpha1.Subject{saSubjectEntry("agent-sub", reqSA)},
				Approvers: testApprovers(),
				Grants:    []v1alpha1.CatalogGrant{grant},
			},
		}
		ap := &v1alpha1.AccessProvider{
			ObjectMeta: metav1.ObjectMeta{Name: "cred-test"},
			Spec: v1alpha1.AccessProviderSpec{
				ServiceAccount: v1alpha1.ServiceAccountReference{Namespace: "jita-system", Name: "cred-test"},
				Target:         v1alpha1.AccessProviderTarget{Modes: []v1alpha1.TargetMode{v1alpha1.TargetNone}},
			},
			Status: v1alpha1.AccessProviderStatus{
				ObservedCatalogUID:        string(ac.UID),
				ObservedCatalogGeneration: 1,
				Grants: []v1alpha1.GrantValidationStatus{{
					Name:               "cred-grant",
					ObservedCatalogUID: string(ac.UID),
					Conditions: []metav1.Condition{
						{Type: v1alpha1.ConditionAccepted, Status: metav1.ConditionTrue, ObservedGeneration: 1},
					},
				}},
			},
		}

		uid := types.UID("uid-pq-expiry-stall")
		secName := credential.SecretName("cred-test", uid)
		ar := &v1alpha1.AccessRequest{
			ObjectMeta: metav1.ObjectMeta{Name: "pq-expiry-stall", Namespace: "jita", UID: uid, Generation: 1},
			Spec: v1alpha1.AccessRequestSpec{
				Grant:        "cred-grant",
				Requester:    reqSA,
				RequesterUID: "sa-uid-1",
				Subject:      subjectDetailsFor("agent-sub", reqSA),
				Duration:     &metav1.Duration{Duration: 15 * time.Minute},
				Reason:       "priority queue expiry backoff regression",
			},
			Status: v1alpha1.AccessRequestStatus{
				Phase:     v1alpha1.PhaseGranted,
				Provider:  "cred-test",
				GrantRef:  "secret/jita/" + secName,
				GrantedAt: &grantedAt,
				ExpiresAt: &expires,
				Approvals: []v1alpha1.Approval{{
					By:         "kubernetes:alice",
					RecordedBy: "alice",
					Entry:      "alice",
					At:         approvedAt,
					Claims:     map[string]v1alpha1.ClaimRecord{"username": matchedClaim("alice")},
				}},
				Credential: &v1alpha1.CredentialRef{
					SecretRef: v1alpha1.SecretReference{Namespace: "jita", Name: secName},
					Key:       "talosconfig",
					EnvVar:    "TALOSCONFIG",
				},
				Conditions: []metav1.Condition{
					{Type: v1alpha1.ConditionCredentialPublished, Status: metav1.ConditionTrue, Reason: "Published", ObservedGeneration: 1},
				},
			},
		}

		rawFC := fake.NewClientBuilder().WithScheme(scheme).WithStatusSubresource(ar).WithObjects(sa, ac, ap, ar).Build()
		gctx := provider.GrantContext{
			Request:           ar,
			Grant:             grant,
			Requester:         ar.Spec.Requester,
			ExpiresAt:         expiresAt,
			CatalogUID:        ac.UID,
			CatalogGeneration: ac.Generation,
		}
		seedStore := credential.SecretStore{ProviderName: "cred-test", Client: rawFC, APIReader: rawFC}
		if err := seedStore.Stage(context.Background(), gctx, map[string][]byte{"talosconfig": []byte("published-secret")}); err != nil {
			t.Fatalf("Stage: %v", err)
		}
		if err := seedStore.PreparePublish(context.Background(), gctx); err != nil {
			t.Fatalf("PreparePublish: %v", err)
		}
		if err := seedStore.Publish(context.Background(), gctx); err != nil {
			t.Fatalf("Publish: %v", err)
		}

		fc := &atomicRBStallClient{Client: rawFC}
		fc.stallRBGet.Store(true)
		fc.stallRBDelete.Store(true)

		p := &fakeCredProvider{
			name:   "cred-test",
			store:  credential.SecretStore{ProviderName: "cred-test", Client: fc, APIReader: fc},
			key:    "talosconfig",
			envVar: "TALOSCONFIG",
		}
		rec := &AccessRequestReconciler{
			Client:    fc,
			APIReader: fc,
			Namespace: "jita",
			Providers: []provider.Provider{p},
		}

		skip := true
		c, err := ctrlcontroller.NewUnmanaged("pq-expiry-isactive-test", ctrlcontroller.Options{
			Reconciler:         rec,
			SkipNameValidation: &skip,
		})
		if err != nil {
			t.Fatalf("NewUnmanaged: %v", err)
		}
		events := make(chan event.GenericEvent, 4)
		if err := c.Watch(source.Channel(events, &handler.EnqueueRequestForObject{})); err != nil {
			t.Fatalf("Watch: %v", err)
		}

		ctx, cancel := context.WithCancel(context.Background())
		done := make(chan error, 1)
		go func() { done <- c.Start(ctx) }()
		t.Cleanup(func() {
			cancel()
			if err := <-done; err != nil {
				t.Errorf("controller exited with error: %v", err)
			}
		})

		// Enqueue initial steady-state reconcile plus a second watch event to
		// pull any pending expiry timer forward, then send NO release and NO
		// further events across expiresAt.
		events <- event.GenericEvent{Object: ar}
		time.Sleep(50 * time.Millisecond)
		events <- event.GenericEvent{Object: ar}

		key := client.ObjectKey{Namespace: "jita", Name: secName}
		deadline := time.Until(expiresAt) + 600*time.Millisecond
		waitUntil(t, deadline, "published Secret deleted at expiry despite repeated IsActive stalls", func() bool {
			return apierrors.IsNotFound(rawFC.Get(context.Background(), key, &corev1.Secret{}))
		})
		if got := fc.rbGetCalls.Load(); got < 3 {
			t.Fatalf("expected >= 3 repeated RoleBinding GET stalls before expiry, got %d", got)
		}

		// Lift the RBAC stall with no new event: cleanup retry must remove the
		// RoleBinding and transition the AccessRequest to PhaseExpired.
		fc.stallRBGet.Store(false)
		fc.stallRBDelete.Store(false)
		waitUntil(t, 2*time.Second, "RoleBinding deleted and AccessRequest marked Expired", func() bool {
			if !apierrors.IsNotFound(rawFC.Get(context.Background(), key, &rbacv1.RoleBinding{})) {
				return false
			}
			var cur v1alpha1.AccessRequest
			if err := rawFC.Get(context.Background(), client.ObjectKeyFromObject(ar), &cur); err != nil {
				return false
			}
			return cur.Status.Phase == v1alpha1.PhaseExpired
		})
	})

	t.Run("repeated orphan sweep errors across expiry on generic grant", func(t *testing.T) {
		scheme := newScheme(t)
		now := time.Now().UTC().Truncate(time.Second)
		grantedAt := metav1.NewTime(now.Add(-1 * time.Minute))
		expiresAt := now.Add(2 * time.Second)
		expires := metav1.NewTime(expiresAt)
		approvedAt := metav1.NewTime(now.Add(-2 * time.Minute))

		reqSA := v1alpha1.ServiceAccountReference{Namespace: "jita", Name: "agent"}
		sa := &corev1.ServiceAccount{
			ObjectMeta: metav1.ObjectMeta{Name: reqSA.Name, Namespace: reqSA.Namespace, UID: "sa-uid-1"},
		}
		grant := v1alpha1.CatalogGrant{
			Name:            "generic-grant",
			Provider:        "generic-test",
			Target:          v1alpha1.TargetNone,
			DefaultDuration: metav1.Duration{Duration: 15 * time.Minute},
			MaxDuration:     metav1.Duration{Duration: time.Hour},
		}
		ac := &v1alpha1.AccessCatalog{
			ObjectMeta: metav1.ObjectMeta{Name: v1alpha1.DefaultAccessCatalogName, UID: "cat-uid-1", Generation: 1},
			Spec: v1alpha1.AccessCatalogSpec{
				Subjects:  []v1alpha1.Subject{saSubjectEntry("agent-sub", reqSA)},
				Approvers: testApprovers(),
				Grants:    []v1alpha1.CatalogGrant{grant},
			},
		}
		ap := &v1alpha1.AccessProvider{
			ObjectMeta: metav1.ObjectMeta{Name: "generic-test"},
			Spec: v1alpha1.AccessProviderSpec{
				ServiceAccount: v1alpha1.ServiceAccountReference{Namespace: "jita-system", Name: "generic-test"},
				Target:         v1alpha1.AccessProviderTarget{Modes: []v1alpha1.TargetMode{v1alpha1.TargetNone}},
			},
			Status: v1alpha1.AccessProviderStatus{
				ObservedCatalogUID:        string(ac.UID),
				ObservedCatalogGeneration: 1,
				Grants: []v1alpha1.GrantValidationStatus{{
					Name:               "generic-grant",
					ObservedCatalogUID: string(ac.UID),
					Conditions: []metav1.Condition{
						{Type: v1alpha1.ConditionAccepted, Status: metav1.ConditionTrue, ObservedGeneration: 1},
					},
				}},
			},
		}
		ar := &v1alpha1.AccessRequest{
			ObjectMeta: metav1.ObjectMeta{Name: "pq-expiry-orphan", Namespace: "jita", UID: "uid-pq-expiry-orphan", Generation: 1},
			Spec: v1alpha1.AccessRequestSpec{
				Grant:        "generic-grant",
				Requester:    reqSA,
				RequesterUID: "sa-uid-1",
				Subject:      subjectDetailsFor("agent-sub", reqSA),
				Duration:     &metav1.Duration{Duration: 15 * time.Minute},
				Reason:       "priority queue expiry orphan sweep regression",
			},
			Status: v1alpha1.AccessRequestStatus{
				Phase:     v1alpha1.PhaseGranted,
				Provider:  "generic-test",
				GrantRef:  "generic/uid-pq-expiry-orphan",
				GrantedAt: &grantedAt,
				ExpiresAt: &expires,
				Approvals: []v1alpha1.Approval{{
					By:         "kubernetes:alice",
					RecordedBy: "alice",
					Entry:      "alice",
					At:         approvedAt,
					Claims:     map[string]v1alpha1.ClaimRecord{"username": matchedClaim("alice")},
				}},
			},
		}

		fc := fake.NewClientBuilder().WithScheme(scheme).WithStatusSubresource(ar).WithObjects(sa, ac, ap, ar).Build()
		gp := &failingOrphanGenericProvider{name: "generic-test"}
		rec := &AccessRequestReconciler{
			Client:    fc,
			APIReader: fc,
			Namespace: "jita",
			Providers: []provider.Provider{gp},
		}

		skip := true
		c, err := ctrlcontroller.NewUnmanaged("pq-expiry-orphan-test", ctrlcontroller.Options{
			Reconciler:         rec,
			SkipNameValidation: &skip,
		})
		if err != nil {
			t.Fatalf("NewUnmanaged: %v", err)
		}
		events := make(chan event.GenericEvent, 4)
		if err := c.Watch(source.Channel(events, &handler.EnqueueRequestForObject{})); err != nil {
			t.Fatalf("Watch: %v", err)
		}

		ctx, cancel := context.WithCancel(context.Background())
		done := make(chan error, 1)
		go func() { done <- c.Start(ctx) }()
		t.Cleanup(func() {
			cancel()
			if err := <-done; err != nil {
				t.Errorf("controller exited with error: %v", err)
			}
		})

		events <- event.GenericEvent{Object: ar}
		time.Sleep(50 * time.Millisecond)
		events <- event.GenericEvent{Object: ar}

		deadline := time.Until(expiresAt) + 600*time.Millisecond
		waitUntil(t, deadline, "generic grant revoked and marked Expired despite repeated orphan sweep errors", func() bool {
			var cur v1alpha1.AccessRequest
			if err := fc.Get(context.Background(), client.ObjectKeyFromObject(ar), &cur); err != nil {
				return false
			}
			return cur.Status.Phase == v1alpha1.PhaseExpired && gp.revokeCalls.Load() >= 1
		})
		if got := gp.orphanCalls.Load(); got < 3 {
			t.Fatalf("expected >= 3 repeated orphan sweep errors before expiry, got %d", got)
		}
	})
}

type blockingAuthReadClient struct {
	client.Client
	blockCatalog bool
	blockSA      bool
	blocked      atomic.Int64
}

func (c *blockingAuthReadClient) Get(ctx context.Context, key client.ObjectKey, obj client.Object, opts ...client.GetOption) error {
	if c.blockCatalog {
		if _, ok := obj.(*v1alpha1.AccessCatalog); ok {
			c.blocked.Add(1)
			<-ctx.Done()
			return ctx.Err()
		}
	}
	if c.blockSA {
		if _, ok := obj.(*corev1.ServiceAccount); ok {
			c.blocked.Add(1)
			<-ctx.Done()
			return ctx.Err()
		}
	}
	return c.Client.Get(ctx, key, obj, opts...)
}

// TestContextBlockedAuthReadRevokesAtExpiryWithoutNewEvent verifies that a
// reconcile started just before status.expiresAt whose AccessCatalog read or
// live authorization read (evaluateGrantedState) blocks until context
// cancellation unblocks right at expiresAt (well before outer reconcileTimeout
// or steadyStateVerifyTimeout) and immediately revokes the live Kubernetes
// ClusterRoleBinding on the independent rollback budget with no new event.
func TestContextBlockedAuthReadRevokesAtExpiryWithoutNewEvent(t *testing.T) {
	origReconcile := reconcileTimeout
	origVerify := steadyStateVerifyTimeout
	origRollback := publishRollbackTimeout
	reconcileTimeout = 10 * time.Second
	steadyStateVerifyTimeout = 5 * time.Second
	publishRollbackTimeout = 2 * time.Second
	t.Cleanup(func() {
		reconcileTimeout = origReconcile
		steadyStateVerifyTimeout = origVerify
		publishRollbackTimeout = origRollback
	})

	for _, tc := range []struct {
		name         string
		blockCatalog bool
		blockSA      bool
	}{
		{name: "context-blocked AccessCatalog GET", blockCatalog: true},
		{name: "context-blocked ServiceAccount GET in evaluateGrantedState", blockSA: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			scheme := runtime.NewScheme()
			for _, add := range []func(*runtime.Scheme) error{
				corev1.AddToScheme,
				rbacv1.AddToScheme,
				v1alpha1.AddToScheme,
			} {
				if err := add(scheme); err != nil {
					t.Fatal(err)
				}
			}

			now := time.Now().UTC()
			// metav1.Time serializes at RFC3339 whole-second precision. Pick a
			// whole-second expiresAt strictly 300ms..1300ms in the future —
			// far shorter than steadyStateVerifyTimeout (5s) and
			// reconcileTimeout (10s), with enough margin for the worker to
			// enter the blocked read before expiry.
			expiresAt := now.Truncate(time.Second).Add(time.Second)
			if expiresAt.Sub(now) < 300*time.Millisecond {
				expiresAt = expiresAt.Add(time.Second)
			}
			grantedAt := metav1.NewTime(expiresAt.Add(-1 * time.Minute))
			expires := metav1.NewTime(expiresAt)
			approvedAt := metav1.NewTime(expiresAt.Add(-2 * time.Minute))

			reqSA := v1alpha1.ServiceAccountReference{Namespace: "jita", Name: "agent"}
			sa := &corev1.ServiceAccount{
				ObjectMeta: metav1.ObjectMeta{Name: reqSA.Name, Namespace: reqSA.Namespace, UID: "sa-uid-1"},
			}
			grant := v1alpha1.CatalogGrant{
				Name:            "cluster-reader",
				Provider:        "kubernetes",
				Target:          v1alpha1.TargetNone,
				DefaultDuration: metav1.Duration{Duration: 15 * time.Minute},
				MaxDuration:     metav1.Duration{Duration: time.Hour},
				Config:          &apiextensionsv1.JSON{Raw: []byte(`{"clusterRole":"view"}`)},
			}
			ac := &v1alpha1.AccessCatalog{
				ObjectMeta: metav1.ObjectMeta{Name: v1alpha1.DefaultAccessCatalogName, UID: "cat-uid-1", Generation: 1},
				Spec: v1alpha1.AccessCatalogSpec{
					Subjects:  []v1alpha1.Subject{saSubjectEntry("agent-sub", reqSA)},
					Approvers: testApprovers(),
					Grants:    []v1alpha1.CatalogGrant{grant},
				},
			}
			ap := &v1alpha1.AccessProvider{
				ObjectMeta: metav1.ObjectMeta{Name: "kubernetes"},
				Spec: v1alpha1.AccessProviderSpec{
					ServiceAccount: v1alpha1.ServiceAccountReference{Namespace: "jita-system", Name: "jita-controller"},
					Target:         v1alpha1.AccessProviderTarget{Modes: []v1alpha1.TargetMode{v1alpha1.TargetNone}},
				},
				Status: v1alpha1.AccessProviderStatus{
					ObservedCatalogUID:        string(ac.UID),
					ObservedCatalogGeneration: 1,
					Grants: []v1alpha1.GrantValidationStatus{{
						Name:               grant.Name,
						ObservedCatalogUID: string(ac.UID),
						Conditions: []metav1.Condition{
							{Type: v1alpha1.ConditionAccepted, Status: metav1.ConditionTrue, ObservedGeneration: 1},
						},
					}},
				},
			}

			uid := types.UID("uid-blocked-auth-read")
			ar := &v1alpha1.AccessRequest{
				ObjectMeta: metav1.ObjectMeta{Name: "blocked-auth-read", Namespace: "jita", UID: uid, Generation: 1},
				Spec: v1alpha1.AccessRequestSpec{
					Grant:        grant.Name,
					Requester:    reqSA,
					RequesterUID: "sa-uid-1",
					Subject:      subjectDetailsFor("agent-sub", reqSA),
					Duration:     &metav1.Duration{Duration: 15 * time.Minute},
					Reason:       "context-blocked auth read expiry regression",
				},
				Status: v1alpha1.AccessRequestStatus{
					Phase:     v1alpha1.PhaseGranted,
					Provider:  "kubernetes",
					GrantedAt: &grantedAt,
					ExpiresAt: &expires,
					Approvals: []v1alpha1.Approval{{
						By:         "kubernetes:alice",
						RecordedBy: "alice",
						Entry:      "alice",
						At:         approvedAt,
						Claims:     map[string]v1alpha1.ClaimRecord{"username": matchedClaim("alice")},
					}},
				},
			}

			rawFC := fake.NewClientBuilder().WithScheme(scheme).WithStatusSubresource(ar).WithObjects(sa, ac, ap, ar).Build()
			kpSeed := &kubeprovider.Provider{Client: rawFC, APIReader: rawFC}
			grantRef := kpSeed.NewGrantRef(ar, grant)
			ar.Status.GrantRef = grantRef
			if err := rawFC.Status().Update(context.Background(), ar); err != nil {
				t.Fatalf("update AR grantRef: %v", err)
			}
			if err := kpSeed.Grant(context.Background(), provider.GrantContext{
				Request:           ar,
				Grant:             grant,
				Requester:         ar.Spec.Requester,
				GrantRef:          grantRef,
				ExpiresAt:         expiresAt,
				CatalogUID:        ac.UID,
				CatalogGeneration: ac.Generation,
			}); err != nil {
				t.Fatalf("seed kubernetes Grant: %v", err)
			}
			crbName := strings.TrimPrefix(grantRef, "clusterrolebinding/")
			if err := rawFC.Get(context.Background(), client.ObjectKey{Name: crbName}, &rbacv1.ClusterRoleBinding{}); err != nil {
				t.Fatalf("expected seeded ClusterRoleBinding %q to exist: %v", crbName, err)
			}

			fc := &blockingAuthReadClient{
				Client:       rawFC,
				blockCatalog: tc.blockCatalog,
				blockSA:      tc.blockSA,
			}
			kp := &kubeprovider.Provider{Client: fc, APIReader: fc}
			rec := &AccessRequestReconciler{
				Client:    fc,
				APIReader: fc,
				Namespace: "jita",
				Providers: []provider.Provider{kp},
			}

			skip := true
			c, err := ctrlcontroller.NewUnmanaged("blocked-auth-read-"+tc.name, ctrlcontroller.Options{
				Reconciler:         rec,
				SkipNameValidation: &skip,
			})
			if err != nil {
				t.Fatalf("NewUnmanaged: %v", err)
			}
			events := make(chan event.GenericEvent, 2)
			if err := c.Watch(source.Channel(events, &handler.EnqueueRequestForObject{})); err != nil {
				t.Fatalf("Watch: %v", err)
			}

			ctx, cancel := context.WithCancel(context.Background())
			done := make(chan error, 1)
			go func() { done <- c.Start(ctx) }()
			t.Cleanup(func() {
				cancel()
				if err := <-done; err != nil {
					t.Errorf("controller exited with error: %v", err)
				}
			})

			// Trigger ONE reconcile before expiry and send NO further events.
			start := time.Now()
			events <- event.GenericEvent{Object: ar}

			// ClusterRoleBinding MUST be deleted right after expiresAt, long
			// before steadyStateVerifyTimeout (5s) or reconcileTimeout (10s).
			waitUntil(t, time.Until(expiresAt)+800*time.Millisecond, "ClusterRoleBinding revoked promptly at expiry without new event", func() bool {
				if !apierrors.IsNotFound(rawFC.Get(context.Background(), client.ObjectKey{Name: crbName}, &rbacv1.ClusterRoleBinding{})) {
					return false
				}
				var cur v1alpha1.AccessRequest
				if err := rawFC.Get(context.Background(), client.ObjectKeyFromObject(ar), &cur); err != nil {
					return false
				}
				return cur.Status.Phase == v1alpha1.PhaseExpired
			})
			if elapsed := time.Since(start); elapsed >= 3*time.Second {
				t.Fatalf("expected revocation right at expiry (before 5s verify timeout), took %s", elapsed)
			}
			if fc.blocked.Load() == 0 {
				t.Fatal("expected blocked authorization read to be hit before expiry")
			}
		})
	}
}

// commitThenStallPreparedStatusClient commits the first Approved prepared
// Status().Update to the backing fake client and then blocks until ctx is
// canceled, modeling an API server write whose response stalls after commit.
type commitThenStallPreparedStatusClient struct {
	client.Client
	stalled atomic.Int32
}

type commitThenStallStatusWriter struct {
	client.SubResourceWriter
	parent *commitThenStallPreparedStatusClient
}

func (c *commitThenStallPreparedStatusClient) Status() client.SubResourceWriter {
	return &commitThenStallStatusWriter{
		SubResourceWriter: c.Client.Status(),
		parent:            c,
	}
}

func (w *commitThenStallStatusWriter) Update(ctx context.Context, obj client.Object, opts ...client.SubResourceUpdateOption) error {
	if ar, ok := obj.(*v1alpha1.AccessRequest); ok && ar.Status.Phase == v1alpha1.PhaseApproved {
		if w.parent.stalled.CompareAndSwap(0, 1) {
			// Commit the prepared status update to the backing store first,
			// then stall the response until ctx expires.
			committed := ar.DeepCopy()
			if err := w.SubResourceWriter.Update(context.Background(), committed, opts...); err != nil {
				return err
			}
			<-ctx.Done()
			return ctx.Err()
		}
	}
	return w.SubResourceWriter.Update(ctx, obj, opts...)
}

// TestShortenedExpiryPreparedStatusStallAfterCommitRevokesAtNewExpiry verifies
// that when an Approved request already has a live binding from an ambiguous
// prior Grant and the catalog shortens the default duration, the prepared
// Status().Update is capped at the NEW shortened expiresAt so a response stall
// after commit unblocks at the shortened expiry and revokes the binding
// immediately on the independent rollback budget.
func TestShortenedExpiryPreparedStatusStallAfterCommitRevokesAtNewExpiry(t *testing.T) {
	origReconcile := reconcileTimeout
	origRollback := publishRollbackTimeout
	reconcileTimeout = 10 * time.Second
	publishRollbackTimeout = 2 * time.Second
	t.Cleanup(func() {
		reconcileTimeout = origReconcile
		publishRollbackTimeout = origRollback
	})

	scheme := runtime.NewScheme()
	for _, add := range []func(*runtime.Scheme) error{
		corev1.AddToScheme,
		rbacv1.AddToScheme,
		v1alpha1.AddToScheme,
	} {
		if err := add(scheme); err != nil {
			t.Fatal(err)
		}
	}

	now := time.Now().UTC()
	// Pick a whole-second shortened expiry ~700ms..1700ms in the future so it
	// is strictly earlier than the old 10m expiresAt and reconcileTimeout (10s)
	// while reliably giving the worker time to reach step 1's Status().Update.
	newExpiresAt := now.Truncate(time.Second).Add(time.Second)
	if newExpiresAt.Sub(now) < 700*time.Millisecond {
		newExpiresAt = newExpiresAt.Add(time.Second)
	}
	grantedAt := metav1.NewTime(newExpiresAt.Add(-10 * time.Second))
	oldExpires := metav1.NewTime(grantedAt.Add(10 * time.Minute))
	approvedAt := metav1.NewTime(grantedAt.Add(-time.Second))

	reqSA := v1alpha1.ServiceAccountReference{Namespace: "jita", Name: "agent"}
	sa := &corev1.ServiceAccount{
		ObjectMeta: metav1.ObjectMeta{Name: reqSA.Name, Namespace: reqSA.Namespace, UID: "sa-uid-1"},
	}
	// Catalog default duration lowered to 10s so grantedAt+10s == newExpiresAt.
	grant := v1alpha1.CatalogGrant{
		Name:            "cluster-reader",
		Provider:        "kubernetes",
		Target:          v1alpha1.TargetNone,
		DefaultDuration: metav1.Duration{Duration: 10 * time.Second},
		MaxDuration:     metav1.Duration{Duration: time.Hour},
		Config:          &apiextensionsv1.JSON{Raw: []byte(`{"clusterRole":"view"}`)},
	}
	ac := &v1alpha1.AccessCatalog{
		ObjectMeta: metav1.ObjectMeta{Name: v1alpha1.DefaultAccessCatalogName, UID: "cat-uid-1", Generation: 2},
		Spec: v1alpha1.AccessCatalogSpec{
			Subjects:  []v1alpha1.Subject{saSubjectEntry("agent-sub", reqSA)},
			Approvers: testApprovers(),
			Grants:    []v1alpha1.CatalogGrant{grant},
		},
	}
	ap := &v1alpha1.AccessProvider{
		ObjectMeta: metav1.ObjectMeta{Name: "kubernetes"},
		Spec: v1alpha1.AccessProviderSpec{
			ServiceAccount: v1alpha1.ServiceAccountReference{Namespace: "jita-system", Name: "jita-controller"},
			Target:         v1alpha1.AccessProviderTarget{Modes: []v1alpha1.TargetMode{v1alpha1.TargetNone}},
		},
		Status: v1alpha1.AccessProviderStatus{
			ObservedCatalogUID:        string(ac.UID),
			ObservedCatalogGeneration: ac.Generation,
			Grants: []v1alpha1.GrantValidationStatus{{
				Name:               grant.Name,
				ObservedCatalogUID: string(ac.UID),
				Conditions: []metav1.Condition{
					{Type: v1alpha1.ConditionAccepted, Status: metav1.ConditionTrue, ObservedGeneration: ac.Generation},
				},
			}},
		},
	}

	ar := &v1alpha1.AccessRequest{
		ObjectMeta: metav1.ObjectMeta{
			Name:              "shortened-prepare-stall",
			Namespace:         "jita",
			UID:               types.UID("uid-shortened-prepare"),
			Generation:        1,
			CreationTimestamp: metav1.NewTime(approvedAt.Add(-time.Second)),
		},
		Spec: v1alpha1.AccessRequestSpec{
			Grant:        grant.Name,
			Requester:    reqSA,
			RequesterUID: "sa-uid-1",
			Subject:      subjectDetailsFor("agent-sub", reqSA),
			// Nil Duration so catalog DefaultDuration controls expiresAt.
			Reason: "shortened expiry prepared status stall regression",
		},
		Status: v1alpha1.AccessRequestStatus{
			Phase:      v1alpha1.PhaseApproved,
			Provider:   "kubernetes",
			ApprovedAt: &approvedAt,
			GrantedAt:  &grantedAt,
			ExpiresAt:  &oldExpires,
			Approvals: []v1alpha1.Approval{{
				By:         "kubernetes:alice",
				RecordedBy: "alice",
				Entry:      "alice",
				At:         approvedAt,
				Claims:     map[string]v1alpha1.ClaimRecord{"username": matchedClaim("alice")},
			}},
		},
	}

	rawFC := fake.NewClientBuilder().WithScheme(scheme).WithStatusSubresource(ar).WithObjects(sa, ac, ap, ar).Build()
	kpSeed := &kubeprovider.Provider{Client: rawFC, APIReader: rawFC}
	grantRef := kpSeed.NewGrantRef(ar, grant)
	ar.Status.GrantRef = grantRef
	if err := rawFC.Status().Update(context.Background(), ar); err != nil {
		t.Fatalf("seed AR grantRef: %v", err)
	}
	if err := kpSeed.Grant(context.Background(), provider.GrantContext{
		Request:           ar,
		Grant:             grant,
		Requester:         ar.Spec.Requester,
		GrantRef:          grantRef,
		ExpiresAt:         oldExpires.Time,
		CatalogUID:        ac.UID,
		CatalogGeneration: ac.Generation,
	}); err != nil {
		t.Fatalf("seed pre-existing ClusterRoleBinding: %v", err)
	}
	crbName := strings.TrimPrefix(grantRef, "clusterrolebinding/")
	if err := rawFC.Get(context.Background(), client.ObjectKey{Name: crbName}, &rbacv1.ClusterRoleBinding{}); err != nil {
		t.Fatalf("expected seeded ClusterRoleBinding %q: %v", crbName, err)
	}

	fc := &commitThenStallPreparedStatusClient{Client: rawFC}
	kp := &kubeprovider.Provider{Client: fc, APIReader: fc}
	rec := &AccessRequestReconciler{
		Client:    fc,
		APIReader: fc,
		Namespace: "jita",
		Providers: []provider.Provider{kp},
	}

	skip := true
	c, err := ctrlcontroller.NewUnmanaged("shortened-prepare-stall", ctrlcontroller.Options{
		Reconciler:         rec,
		SkipNameValidation: &skip,
	})
	if err != nil {
		t.Fatalf("NewUnmanaged: %v", err)
	}
	events := make(chan event.GenericEvent, 2)
	if err := c.Watch(source.Channel(events, &handler.EnqueueRequestForObject{})); err != nil {
		t.Fatalf("Watch: %v", err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- c.Start(ctx) }()
	t.Cleanup(func() {
		cancel()
		if err := <-done; err != nil {
			t.Errorf("controller exited with error: %v", err)
		}
	})

	start := time.Now()
	events <- event.GenericEvent{Object: ar}

	waitUntil(t, time.Until(newExpiresAt)+1200*time.Millisecond, "ClusterRoleBinding revoked right at shortened expiry after stalled prepared status write", func() bool {
		if !apierrors.IsNotFound(rawFC.Get(context.Background(), client.ObjectKey{Name: crbName}, &rbacv1.ClusterRoleBinding{})) {
			return false
		}
		var cur v1alpha1.AccessRequest
		if err := rawFC.Get(context.Background(), client.ObjectKeyFromObject(ar), &cur); err != nil {
			return false
		}
		return cur.Status.Phase == v1alpha1.PhaseExpired && cur.Status.ExpiresAt != nil && cur.Status.ExpiresAt.Time.Equal(newExpiresAt)
	})
	if elapsed := time.Since(start); elapsed >= 3*time.Second {
		t.Fatalf("expected revocation right at shortened expiry (before old 10m expiry / 10s reconcileTimeout), took %s", elapsed)
	}
	if fc.stalled.Load() != 1 {
		t.Fatalf("expected prepared Status().Update stall-after-commit to fire once, got %d", fc.stalled.Load())
	}
}

// publishStatusFailAndStalledRecoveryGetClient fails or blocks the
// CredentialPublished=True Status().Update and stalls any subsequent
// AccessRequest Get until ctx is canceled.
type publishStatusFailAndStalledRecoveryGetClient struct {
	client.Client
	failImmediately bool
	statusHit       atomic.Bool
	getStalled      atomic.Int32
}

type publishStatusFailWriter struct {
	client.SubResourceWriter
	parent *publishStatusFailAndStalledRecoveryGetClient
}

func (c *publishStatusFailAndStalledRecoveryGetClient) Status() client.SubResourceWriter {
	return &publishStatusFailWriter{
		SubResourceWriter: c.Client.Status(),
		parent:            c,
	}
}

func (w *publishStatusFailWriter) Update(ctx context.Context, obj client.Object, opts ...client.SubResourceUpdateOption) error {
	if ar, ok := obj.(*v1alpha1.AccessRequest); ok && isCredentialPublished(ar) {
		if w.parent.statusHit.CompareAndSwap(false, true) {
			if w.parent.failImmediately {
				return errors.New("injected publish status write failure")
			}
			<-ctx.Done()
			return ctx.Err()
		}
	}
	return w.SubResourceWriter.Update(ctx, obj, opts...)
}

func (c *publishStatusFailAndStalledRecoveryGetClient) Get(ctx context.Context, key client.ObjectKey, obj client.Object, opts ...client.GetOption) error {
	if _, ok := obj.(*v1alpha1.AccessRequest); ok && c.statusHit.Load() {
		c.getStalled.Add(1)
		<-ctx.Done()
		return ctx.Err()
	}
	return c.Client.Get(ctx, key, obj, opts...)
}

// TestPublishStatusRecoveryStalledGetDoesNotDelayFullCleanupAtExpiry verifies
// that when recording CredentialPublished=True fails or times out around
// expiresAt and the optional follow-up AccessRequest GET stalls, rollback does
// not grant that GET a fresh 10s WithoutCancel budget: the RoleBinding,
// Secret, and Role are all removed promptly right at expiresAt.
func TestPublishStatusRecoveryStalledGetDoesNotDelayFullCleanupAtExpiry(t *testing.T) {
	origPublish := publishSequenceTimeout
	origRollback := publishRollbackTimeout
	publishSequenceTimeout = 10 * time.Second
	publishRollbackTimeout = 10 * time.Second
	t.Cleanup(func() {
		publishSequenceTimeout = origPublish
		publishRollbackTimeout = origRollback
	})

	for _, tc := range []struct {
		name            string
		failImmediately bool
		expectGetSkip   bool
	}{
		{
			name:            "publish status times out at expiresAt skips recovery GET",
			failImmediately: false,
			expectGetSkip:   true,
		},
		{
			name:            "publish status fails before expiresAt caps recovery GET to remaining lifetime",
			failImmediately: true,
			expectGetSkip:   false,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			scheme := runtime.NewScheme()
			for _, add := range []func(*runtime.Scheme) error{
				corev1.AddToScheme,
				rbacv1.AddToScheme,
				v1alpha1.AddToScheme,
			} {
				if err := add(scheme); err != nil {
					t.Fatal(err)
				}
			}

			now := time.Now().UTC()
			expiresAt := now.Truncate(time.Second).Add(time.Second)
			if expiresAt.Sub(now) < 350*time.Millisecond {
				expiresAt = expiresAt.Add(time.Second)
			}
			grantedAt := metav1.NewTime(expiresAt.Add(-1 * time.Minute))
			expires := metav1.NewTime(expiresAt)
			approvedAt := metav1.NewTime(expiresAt.Add(-2 * time.Minute))

			reqSA := v1alpha1.ServiceAccountReference{Namespace: "jita", Name: "agent"}
			sa := &corev1.ServiceAccount{
				ObjectMeta: metav1.ObjectMeta{Name: reqSA.Name, Namespace: reqSA.Namespace, UID: "sa-uid-1"},
			}
			grant := v1alpha1.CatalogGrant{
				Name:            "cred-grant",
				Provider:        "cred-test",
				Target:          v1alpha1.TargetNone,
				DefaultDuration: metav1.Duration{Duration: 15 * time.Minute},
				MaxDuration:     metav1.Duration{Duration: time.Hour},
			}
			ac := &v1alpha1.AccessCatalog{
				ObjectMeta: metav1.ObjectMeta{Name: v1alpha1.DefaultAccessCatalogName, UID: "cat-uid-1", Generation: 1},
				Spec: v1alpha1.AccessCatalogSpec{
					Subjects:  []v1alpha1.Subject{saSubjectEntry("agent-sub", reqSA)},
					Approvers: testApprovers(),
					Grants:    []v1alpha1.CatalogGrant{grant},
				},
			}
			ap := &v1alpha1.AccessProvider{
				ObjectMeta: metav1.ObjectMeta{Name: "cred-test"},
				Spec: v1alpha1.AccessProviderSpec{
					ServiceAccount: v1alpha1.ServiceAccountReference{Namespace: "jita-system", Name: "cred-test"},
					Target:         v1alpha1.AccessProviderTarget{Modes: []v1alpha1.TargetMode{v1alpha1.TargetNone}},
				},
				Status: v1alpha1.AccessProviderStatus{
					ObservedCatalogUID:        string(ac.UID),
					ObservedCatalogGeneration: ac.Generation,
					Grants: []v1alpha1.GrantValidationStatus{{
						Name:               grant.Name,
						ObservedCatalogUID: string(ac.UID),
						Conditions: []metav1.Condition{
							{Type: v1alpha1.ConditionAccepted, Status: metav1.ConditionTrue, ObservedGeneration: ac.Generation},
						},
					}},
				},
			}

			uid := types.UID("uid-stalled-recovery-get")
			secretName := credential.SecretName("cred-test", uid)
			ar := &v1alpha1.AccessRequest{
				ObjectMeta: metav1.ObjectMeta{Name: "stalled-recovery-get", Namespace: "jita", UID: uid, Generation: 1},
				Spec: v1alpha1.AccessRequestSpec{
					Grant:        grant.Name,
					Requester:    reqSA,
					RequesterUID: "sa-uid-1",
					Subject:      subjectDetailsFor("agent-sub", reqSA),
					Duration:     &metav1.Duration{Duration: 15 * time.Minute},
					Reason:       "stalled recovery GET cleanup test",
				},
				Status: v1alpha1.AccessRequestStatus{
					Phase:     v1alpha1.PhaseGranted,
					Provider:  "cred-test",
					GrantRef:  "secret/jita/" + secretName,
					GrantedAt: &grantedAt,
					ExpiresAt: &expires,
					Approvals: []v1alpha1.Approval{{
						By:         "kubernetes:alice",
						RecordedBy: "alice",
						Entry:      "alice",
						At:         approvedAt,
						Claims:     map[string]v1alpha1.ClaimRecord{"username": matchedClaim("alice")},
					}},
					Credential: &v1alpha1.CredentialRef{
						SecretRef: v1alpha1.SecretReference{Namespace: "jita", Name: secretName},
						Key:       "talosconfig",
						EnvVar:    "TALOSCONFIG",
					},
					Conditions: []metav1.Condition{
						{Type: v1alpha1.ConditionCredentialPublished, Status: metav1.ConditionFalse, Reason: "PendingPublication"},
					},
				},
			}

			rawFC := fake.NewClientBuilder().WithScheme(scheme).WithStatusSubresource(ar).WithObjects(sa, ac, ap, ar).Build()
			fc := &publishStatusFailAndStalledRecoveryGetClient{
				Client:          rawFC,
				failImmediately: tc.failImmediately,
			}

			store := credential.SecretStore{ProviderName: "cred-test", Client: fc, APIReader: fc}
			if err := store.Stage(context.Background(), provider.GrantContext{
				Request:           ar,
				Grant:             grant,
				Requester:         ar.Spec.Requester,
				ExpiresAt:         expiresAt,
				CatalogUID:        ac.UID,
				CatalogGeneration: ac.Generation,
			}, map[string][]byte{"talosconfig": []byte("secret-payload")}); err != nil {
				t.Fatalf("Stage: %v", err)
			}

			p := &fakeCredProvider{name: "cred-test", store: store, key: "talosconfig", envVar: "TALOSCONFIG"}
			rec := &AccessRequestReconciler{
				Client:    fc,
				APIReader: fc,
				Namespace: "jita",
				Providers: []provider.Provider{p},
			}

			start := time.Now()
			_, err := rec.reconcileProvisioned(context.Background(), ar, p)
			elapsed := time.Since(start)
			if err != nil {
				t.Fatalf("expected clean expired rollback, got err=%v", err)
			}
			if !fc.statusHit.Load() {
				t.Fatal("expected CredentialPublished=True Status().Update to run")
			}
			if tc.expectGetSkip && fc.getStalled.Load() != 0 {
				t.Fatalf("expected recovery AccessRequest GET to be skipped after expiry, got %d calls", fc.getStalled.Load())
			}
			if !tc.expectGetSkip && fc.getStalled.Load() == 0 {
				t.Fatal("expected recovery AccessRequest GET to be attempted and capped to remaining lifetime")
			}
			if elapsed >= 3*time.Second {
				t.Fatalf("expected full cleanup promptly at expiresAt (far below 10s publishRollbackTimeout), took %s", elapsed)
			}

			key := types.NamespacedName{Namespace: "jita", Name: secretName}
			if err := rawFC.Get(context.Background(), key, &rbacv1.RoleBinding{}); !apierrors.IsNotFound(err) {
				t.Fatalf("expected RoleBinding deleted immediately at expiry, got %v", err)
			}
			if err := rawFC.Get(context.Background(), key, &corev1.Secret{}); !apierrors.IsNotFound(err) {
				t.Fatalf("expected Secret deleted immediately at expiry (not delayed by stalled GET), got %v", err)
			}
			if err := rawFC.Get(context.Background(), key, &rbacv1.Role{}); !apierrors.IsNotFound(err) {
				t.Fatalf("expected Role deleted immediately at expiry (not delayed by stalled GET), got %v", err)
			}
			var cur v1alpha1.AccessRequest
			if err := rawFC.Get(context.Background(), client.ObjectKeyFromObject(ar), &cur); err != nil {
				t.Fatalf("get final AR: %v", err)
			}
			if cur.Status.Phase != v1alpha1.PhaseExpired {
				t.Fatalf("expected Phase=Expired, got %s", cur.Status.Phase)
			}
		})
	}
}

// TestShortenedExpiryStaleAcceptanceRevokesAtNewExpiry verifies that when the
// AccessCatalog shortens a grant's duration while AccessProvider acceptance is
// still at the previous catalog generation:
//   - an Approved request with a pre-existing ClusterRoleBinding revokes that
//     binding right at the new shortened expiry without any AccessProvider
//     update (and without allowing a new Grant before acceptance);
//   - a Granted request whose catalog maxDuration was tightened revokes
//     immediately before any blocking ServiceAccount/AccessProvider reads.
func TestShortenedExpiryStaleAcceptanceRevokesAtNewExpiry(t *testing.T) {
	origReconcile := reconcileTimeout
	origRollback := publishRollbackTimeout
	reconcileTimeout = 10 * time.Second
	publishRollbackTimeout = 2 * time.Second
	t.Cleanup(func() {
		reconcileTimeout = origReconcile
		publishRollbackTimeout = origRollback
	})

	newScheme := func(t *testing.T) *runtime.Scheme {
		t.Helper()
		s := runtime.NewScheme()
		for _, add := range []func(*runtime.Scheme) error{
			corev1.AddToScheme,
			rbacv1.AddToScheme,
			v1alpha1.AddToScheme,
		} {
			if err := add(s); err != nil {
				t.Fatal(err)
			}
		}
		return s
	}

	t.Run("Approved with stale acceptance and pre-existing binding revokes at new expiry", func(t *testing.T) {
		scheme := newScheme(t)

		now := time.Now().UTC()
		newExpiresAt := now.Truncate(time.Second).Add(time.Second)
		if newExpiresAt.Sub(now) < 400*time.Millisecond {
			newExpiresAt = newExpiresAt.Add(time.Second)
		}
		grantedAt := metav1.NewTime(newExpiresAt.Add(-10 * time.Second))
		oldExpires := metav1.NewTime(grantedAt.Add(10 * time.Minute))
		approvedAt := metav1.NewTime(grantedAt.Add(-time.Second))

		reqSA := v1alpha1.ServiceAccountReference{Namespace: "jita", Name: "agent"}
		sa := &corev1.ServiceAccount{
			ObjectMeta: metav1.ObjectMeta{Name: reqSA.Name, Namespace: reqSA.Namespace, UID: "sa-uid-1"},
		}
		// Catalog is at Generation 2 with shortened 10s defaultDuration,
		// while AccessProvider is still at ObservedCatalogGeneration 1.
		grant := v1alpha1.CatalogGrant{
			Name:            "cluster-reader",
			Provider:        "kubernetes",
			Target:          v1alpha1.TargetNone,
			DefaultDuration: metav1.Duration{Duration: 10 * time.Second},
			MaxDuration:     metav1.Duration{Duration: time.Hour},
			Config:          &apiextensionsv1.JSON{Raw: []byte(`{"clusterRole":"view"}`)},
		}
		ac := &v1alpha1.AccessCatalog{
			ObjectMeta: metav1.ObjectMeta{Name: v1alpha1.DefaultAccessCatalogName, UID: "cat-uid-1", Generation: 2},
			Spec: v1alpha1.AccessCatalogSpec{
				Subjects:  []v1alpha1.Subject{saSubjectEntry("agent-sub", reqSA)},
				Approvers: testApprovers(),
				Grants:    []v1alpha1.CatalogGrant{grant},
			},
		}
		ap := &v1alpha1.AccessProvider{
			ObjectMeta: metav1.ObjectMeta{Name: "kubernetes"},
			Spec: v1alpha1.AccessProviderSpec{
				ServiceAccount: v1alpha1.ServiceAccountReference{Namespace: "jita-system", Name: "jita-controller"},
				Target:         v1alpha1.AccessProviderTarget{Modes: []v1alpha1.TargetMode{v1alpha1.TargetNone}},
			},
			Status: v1alpha1.AccessProviderStatus{
				ObservedCatalogUID:        string(ac.UID),
				ObservedCatalogGeneration: 1, // lagging behind ac.Generation == 2
				Grants: []v1alpha1.GrantValidationStatus{{
					Name:               grant.Name,
					ObservedCatalogUID: string(ac.UID),
					Conditions: []metav1.Condition{
						{Type: v1alpha1.ConditionAccepted, Status: metav1.ConditionTrue, ObservedGeneration: 1},
					},
				}},
			},
		}

		ar := &v1alpha1.AccessRequest{
			ObjectMeta: metav1.ObjectMeta{
				Name:              "shortened-stale-accept",
				Namespace:         "jita",
				UID:               types.UID("uid-shortened-stale-accept"),
				Generation:        1,
				CreationTimestamp: metav1.NewTime(approvedAt.Add(-time.Second)),
			},
			Spec: v1alpha1.AccessRequestSpec{
				Grant:        grant.Name,
				Requester:    reqSA,
				RequesterUID: "sa-uid-1",
				Subject:      subjectDetailsFor("agent-sub", reqSA),
				Reason:       "shortened expiry stale acceptance regression",
			},
			Status: v1alpha1.AccessRequestStatus{
				Phase:      v1alpha1.PhaseApproved,
				Provider:   "kubernetes",
				ApprovedAt: &approvedAt,
				GrantedAt:  &grantedAt,
				ExpiresAt:  &oldExpires,
				Approvals: []v1alpha1.Approval{{
					By:         "kubernetes:alice",
					RecordedBy: "alice",
					Entry:      "alice",
					At:         approvedAt,
					Claims:     map[string]v1alpha1.ClaimRecord{"username": matchedClaim("alice")},
				}},
			},
		}

		rawFC := fake.NewClientBuilder().WithScheme(scheme).WithStatusSubresource(ar).WithObjects(sa, ac, ap, ar).Build()
		kp := &kubeprovider.Provider{Client: rawFC, APIReader: rawFC}
		grantRef := kp.NewGrantRef(ar, grant)
		ar.Status.GrantRef = grantRef
		if err := rawFC.Status().Update(context.Background(), ar); err != nil {
			t.Fatalf("seed AR grantRef: %v", err)
		}
		if err := kp.Grant(context.Background(), provider.GrantContext{
			Request:           ar,
			Grant:             grant,
			Requester:         ar.Spec.Requester,
			GrantRef:          grantRef,
			ExpiresAt:         oldExpires.Time,
			CatalogUID:        ac.UID,
			CatalogGeneration: 1,
		}); err != nil {
			t.Fatalf("seed pre-existing ClusterRoleBinding: %v", err)
		}
		crbName := strings.TrimPrefix(grantRef, "clusterrolebinding/")

		rec := &AccessRequestReconciler{
			Client:    rawFC,
			APIReader: rawFC,
			Namespace: "jita",
			Providers: []provider.Provider{kp},
		}

		skip := true
		c, err := ctrlcontroller.NewUnmanaged("shortened-stale-accept", ctrlcontroller.Options{
			Reconciler:         rec,
			SkipNameValidation: &skip,
		})
		if err != nil {
			t.Fatalf("NewUnmanaged: %v", err)
		}
		events := make(chan event.GenericEvent, 2)
		if err := c.Watch(source.Channel(events, &handler.EnqueueRequestForObject{})); err != nil {
			t.Fatalf("Watch: %v", err)
		}

		ctx, cancel := context.WithCancel(context.Background())
		done := make(chan error, 1)
		go func() { done <- c.Start(ctx) }()
		t.Cleanup(func() {
			cancel()
			if err := <-done; err != nil {
				t.Errorf("controller exited with error: %v", err)
			}
		})

		start := time.Now()
		events <- event.GenericEvent{Object: ar}

		// Never update AccessProvider; the pre-existing ClusterRoleBinding
		// must disappear right at newExpiresAt (never Granted before
		// acceptance, never surviving past newExpiresAt).
		waitUntil(t, time.Until(newExpiresAt)+1200*time.Millisecond, "pre-existing ClusterRoleBinding revoked at shortened expiry despite stale AccessProvider", func() bool {
			if !apierrors.IsNotFound(rawFC.Get(context.Background(), client.ObjectKey{Name: crbName}, &rbacv1.ClusterRoleBinding{})) {
				return false
			}
			var cur v1alpha1.AccessRequest
			if err := rawFC.Get(context.Background(), client.ObjectKeyFromObject(ar), &cur); err != nil {
				return false
			}
			return cur.Status.Phase == v1alpha1.PhaseExpired
		})
		if elapsed := time.Since(start); elapsed >= 3*time.Second {
			t.Fatalf("expected revocation right at new expiry (not 10m old expiry), took %s", elapsed)
		}
	})

	t.Run("Granted with tightened maxDuration revokes immediately before blocked ServiceAccount read", func(t *testing.T) {
		scheme := newScheme(t)
		now := time.Now().UTC().Truncate(time.Second)
		grantedAt := metav1.NewTime(now.Add(-2 * time.Minute))
		expiresAt := now.Add(10 * time.Minute)
		expires := metav1.NewTime(expiresAt)
		approvedAt := metav1.NewTime(grantedAt.Add(-time.Second))

		reqSA := v1alpha1.ServiceAccountReference{Namespace: "jita", Name: "agent"}
		sa := &corev1.ServiceAccount{
			ObjectMeta: metav1.ObjectMeta{Name: reqSA.Name, Namespace: reqSA.Namespace, UID: "sa-uid-1"},
		}
		// Tightened maxDuration (5m) is shorter than the granted 12m window.
		grant := v1alpha1.CatalogGrant{
			Name:            "cluster-reader",
			Provider:        "kubernetes",
			Target:          v1alpha1.TargetNone,
			DefaultDuration: metav1.Duration{Duration: 5 * time.Minute},
			MaxDuration:     metav1.Duration{Duration: 5 * time.Minute},
			Config:          &apiextensionsv1.JSON{Raw: []byte(`{"clusterRole":"view"}`)},
		}
		ac := &v1alpha1.AccessCatalog{
			ObjectMeta: metav1.ObjectMeta{Name: v1alpha1.DefaultAccessCatalogName, UID: "cat-uid-1", Generation: 2},
			Spec: v1alpha1.AccessCatalogSpec{
				Subjects:  []v1alpha1.Subject{saSubjectEntry("agent-sub", reqSA)},
				Approvers: testApprovers(),
				Grants:    []v1alpha1.CatalogGrant{grant},
			},
		}
		ap := &v1alpha1.AccessProvider{
			ObjectMeta: metav1.ObjectMeta{Name: "kubernetes"},
			Spec: v1alpha1.AccessProviderSpec{
				ServiceAccount: v1alpha1.ServiceAccountReference{Namespace: "jita-system", Name: "jita-controller"},
				Target:         v1alpha1.AccessProviderTarget{Modes: []v1alpha1.TargetMode{v1alpha1.TargetNone}},
			},
			Status: v1alpha1.AccessProviderStatus{
				ObservedCatalogUID:        string(ac.UID),
				ObservedCatalogGeneration: 1,
				Grants: []v1alpha1.GrantValidationStatus{{
					Name:               grant.Name,
					ObservedCatalogUID: string(ac.UID),
					Conditions: []metav1.Condition{
						{Type: v1alpha1.ConditionAccepted, Status: metav1.ConditionTrue, ObservedGeneration: 1},
					},
				}},
			},
		}

		ar := &v1alpha1.AccessRequest{
			ObjectMeta: metav1.ObjectMeta{Name: "tightened-max-duration", Namespace: "jita", UID: "uid-tightened-max", Generation: 1},
			Spec: v1alpha1.AccessRequestSpec{
				Grant:        grant.Name,
				Requester:    reqSA,
				RequesterUID: "sa-uid-1",
				Subject:      subjectDetailsFor("agent-sub", reqSA),
				Reason:       "tightened maxDuration immediate revocation regression",
			},
			Status: v1alpha1.AccessRequestStatus{
				Phase:     v1alpha1.PhaseGranted,
				Provider:  "kubernetes",
				GrantedAt: &grantedAt,
				ExpiresAt: &expires,
				Approvals: []v1alpha1.Approval{{
					By:         "kubernetes:alice",
					RecordedBy: "alice",
					Entry:      "alice",
					At:         approvedAt,
					Claims:     map[string]v1alpha1.ClaimRecord{"username": matchedClaim("alice")},
				}},
			},
		}

		rawFC := fake.NewClientBuilder().WithScheme(scheme).WithStatusSubresource(ar).WithObjects(sa, ac, ap, ar).Build()
		kpSeed := &kubeprovider.Provider{Client: rawFC, APIReader: rawFC}
		grantRef := kpSeed.NewGrantRef(ar, grant)
		ar.Status.GrantRef = grantRef
		if err := rawFC.Status().Update(context.Background(), ar); err != nil {
			t.Fatalf("seed grantRef: %v", err)
		}
		if err := kpSeed.Grant(context.Background(), provider.GrantContext{
			Request:           ar,
			Grant:             grant,
			Requester:         ar.Spec.Requester,
			GrantRef:          grantRef,
			ExpiresAt:         expiresAt,
			CatalogUID:        ac.UID,
			CatalogGeneration: 1,
		}); err != nil {
			t.Fatalf("seed ClusterRoleBinding: %v", err)
		}
		crbName := strings.TrimPrefix(grantRef, "clusterrolebinding/")

		// Block ServiceAccount reads completely; revocation must not touch SA.
		fc := &blockingAuthReadClient{Client: rawFC, blockSA: true}
		kp := &kubeprovider.Provider{Client: fc, APIReader: fc}
		rec := &AccessRequestReconciler{
			Client:    fc,
			APIReader: fc,
			Namespace: "jita",
			Providers: []provider.Provider{kp},
		}

		start := time.Now()
		_, err := rec.reconcileProvisioned(context.Background(), ar, kp)
		if err != nil {
			t.Fatalf("reconcileProvisioned: %v", err)
		}
		if elapsed := time.Since(start); elapsed >= 2*time.Second {
			t.Fatalf("expected immediate revocation before blocked SA read, took %s", elapsed)
		}
		if fc.blocked.Load() != 0 {
			t.Fatalf("expected revocation before ServiceAccount GET, got %d blocked SA reads", fc.blocked.Load())
		}
		if err := rawFC.Get(context.Background(), client.ObjectKey{Name: crbName}, &rbacv1.ClusterRoleBinding{}); !apierrors.IsNotFound(err) {
			t.Fatalf("expected ClusterRoleBinding revoked immediately, got %v", err)
		}
		var cur v1alpha1.AccessRequest
		if err := rawFC.Get(context.Background(), client.ObjectKeyFromObject(ar), &cur); err != nil {
			t.Fatalf("get AR: %v", err)
		}
		if cur.Status.Phase != v1alpha1.PhaseRevoked {
			t.Fatalf("expected Phase=Revoked, got %s", cur.Status.Phase)
		}
	})

	t.Run("Approved with stale acceptance persists tightened expiry before retry so follow-up catalog stall still revokes at new expiry", func(t *testing.T) {
		scheme := newScheme(t)

		base := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
		grantedAt := metav1.NewTime(base.Add(-9 * time.Second))
		oldExpires := metav1.NewTime(grantedAt.Add(10 * time.Minute))
		approvedAt := metav1.NewTime(grantedAt.Add(-time.Second))
		newExpiresAt := grantedAt.Add(10 * time.Second) // 1s after base

		var mu sync.Mutex
		curNow := base
		clock := func() time.Time {
			mu.Lock()
			defer mu.Unlock()
			return curNow
		}

		reqSA := v1alpha1.ServiceAccountReference{Namespace: "jita", Name: "agent"}
		sa := &corev1.ServiceAccount{
			ObjectMeta: metav1.ObjectMeta{Name: reqSA.Name, Namespace: reqSA.Namespace, UID: "sa-uid-1"},
		}
		grant := v1alpha1.CatalogGrant{
			Name:            "cluster-reader",
			Provider:        "kubernetes",
			Target:          v1alpha1.TargetNone,
			DefaultDuration: metav1.Duration{Duration: 10 * time.Second},
			MaxDuration:     metav1.Duration{Duration: time.Hour},
			Config:          &apiextensionsv1.JSON{Raw: []byte(`{"clusterRole":"view"}`)},
		}
		ac := &v1alpha1.AccessCatalog{
			ObjectMeta: metav1.ObjectMeta{Name: v1alpha1.DefaultAccessCatalogName, UID: "cat-uid-1", Generation: 2},
			Spec: v1alpha1.AccessCatalogSpec{
				Subjects:  []v1alpha1.Subject{saSubjectEntry("agent-sub", reqSA)},
				Approvers: testApprovers(),
				Grants:    []v1alpha1.CatalogGrant{grant},
			},
		}
		ap := &v1alpha1.AccessProvider{
			ObjectMeta: metav1.ObjectMeta{Name: "kubernetes"},
			Spec: v1alpha1.AccessProviderSpec{
				ServiceAccount: v1alpha1.ServiceAccountReference{Namespace: "jita-system", Name: "jita-controller"},
				Target:         v1alpha1.AccessProviderTarget{Modes: []v1alpha1.TargetMode{v1alpha1.TargetNone}},
			},
			Status: v1alpha1.AccessProviderStatus{
				ObservedCatalogUID:        string(ac.UID),
				ObservedCatalogGeneration: 1, // lagging behind ac.Generation == 2
				Grants: []v1alpha1.GrantValidationStatus{{
					Name:               grant.Name,
					ObservedCatalogUID: string(ac.UID),
					Conditions: []metav1.Condition{
						{Type: v1alpha1.ConditionAccepted, Status: metav1.ConditionTrue, ObservedGeneration: 1},
					},
				}},
			},
		}

		ar := &v1alpha1.AccessRequest{
			ObjectMeta: metav1.ObjectMeta{
				Name:              "shortened-stale-catalog-stall",
				Namespace:         "jita",
				UID:               types.UID("uid-shortened-stale-catalog-stall"),
				Generation:        1,
				CreationTimestamp: metav1.NewTime(approvedAt.Add(-time.Second)),
			},
			Spec: v1alpha1.AccessRequestSpec{
				Grant:        grant.Name,
				Requester:    reqSA,
				RequesterUID: "sa-uid-1",
				Subject:      subjectDetailsFor("agent-sub", reqSA),
				Reason:       "persist tightened expiry before stale acceptance retry",
			},
			Status: v1alpha1.AccessRequestStatus{
				Phase:      v1alpha1.PhaseApproved,
				Provider:   "kubernetes",
				ApprovedAt: &approvedAt,
				GrantedAt:  &grantedAt,
				ExpiresAt:  &oldExpires,
				Approvals: []v1alpha1.Approval{{
					By:         "kubernetes:alice",
					RecordedBy: "alice",
					Entry:      "alice",
					At:         approvedAt,
					Claims:     map[string]v1alpha1.ClaimRecord{"username": matchedClaim("alice")},
				}},
			},
		}

		rawFC := fake.NewClientBuilder().WithScheme(scheme).WithStatusSubresource(ar).WithObjects(sa, ac, ap, ar).Build()
		kpSeed := &kubeprovider.Provider{Client: rawFC, APIReader: rawFC}
		grantRef := kpSeed.NewGrantRef(ar, grant)
		ar.Status.GrantRef = grantRef
		if err := rawFC.Status().Update(context.Background(), ar); err != nil {
			t.Fatalf("seed grantRef: %v", err)
		}
		if err := kpSeed.Grant(context.Background(), provider.GrantContext{
			Request:           ar,
			Grant:             grant,
			Requester:         ar.Spec.Requester,
			GrantRef:          grantRef,
			ExpiresAt:         oldExpires.Time,
			CatalogUID:        ac.UID,
			CatalogGeneration: 1,
		}); err != nil {
			t.Fatalf("seed pre-existing ClusterRoleBinding: %v", err)
		}
		crbName := strings.TrimPrefix(grantRef, "clusterrolebinding/")

		fc := &blockingAuthReadClient{Client: rawFC}
		kp := &kubeprovider.Provider{Client: fc, APIReader: fc}
		rec := &AccessRequestReconciler{
			Client:    fc,
			APIReader: fc,
			Namespace: "jita",
			Providers: []provider.Provider{kp},
			Clock:     clock,
		}

		// Reconcile 1 (before newExpiresAt, stale AccessProvider acceptance):
		// must persist the tightened expiresAt immediately and requeue
		// without allowing a new Grant before acceptance.
		res1, err := rec.Reconcile(context.Background(), ctrl.Request{NamespacedName: client.ObjectKeyFromObject(ar)})
		if err != nil {
			t.Fatalf("reconcile 1: %v", err)
		}
		if res1.RequeueAfter <= 0 || res1.RequeueAfter > time.Second {
			t.Fatalf("reconcile 1 RequeueAfter = %s, want within (0, 1s]", res1.RequeueAfter)
		}
		var persisted v1alpha1.AccessRequest
		if err := rawFC.Get(context.Background(), client.ObjectKeyFromObject(ar), &persisted); err != nil {
			t.Fatalf("get AR after reconcile 1: %v", err)
		}
		if persisted.Status.Phase != v1alpha1.PhaseApproved {
			t.Fatalf("expected Phase=Approved while awaiting acceptance, got %s", persisted.Status.Phase)
		}
		if persisted.Status.ExpiresAt == nil || !persisted.Status.ExpiresAt.Time.Equal(newExpiresAt) {
			t.Fatalf("expected tightened expiresAt %s persisted before early retry, got %v", newExpiresAt, persisted.Status.ExpiresAt)
		}

		// Now advance clock past newExpiresAt AND block AccessCatalog GET
		// completely (simulating a stalled catalog read on the follow-up
		// reconcile, with no AccessProvider update).
		mu.Lock()
		curNow = newExpiresAt.Add(50 * time.Millisecond)
		mu.Unlock()
		fc.blockCatalog = true

		start := time.Now()
		res2, err := rec.Reconcile(context.Background(), ctrl.Request{NamespacedName: client.ObjectKeyFromObject(ar)})
		if err != nil {
			t.Fatalf("reconcile 2: %v", err)
		}
		if elapsed := time.Since(start); elapsed >= 2*time.Second {
			t.Fatalf("expected immediate revocation at persisted shortened expiry without waiting on blocked catalog GET, took %s", elapsed)
		}
		if fc.blocked.Load() != 0 {
			t.Fatalf("expected revocation before AccessCatalog GET, got %d blocked catalog reads", fc.blocked.Load())
		}
		if res2.RequeueAfter != 0 {
			t.Fatalf("expected no requeue after expiration, got %s", res2.RequeueAfter)
		}
		if err := rawFC.Get(context.Background(), client.ObjectKey{Name: crbName}, &rbacv1.ClusterRoleBinding{}); !apierrors.IsNotFound(err) {
			t.Fatalf("expected pre-existing ClusterRoleBinding deleted at shortened expiry despite blocked catalog GET, got %v", err)
		}
		if err := rawFC.Get(context.Background(), client.ObjectKeyFromObject(ar), &persisted); err != nil {
			t.Fatalf("get final AR: %v", err)
		}
		if persisted.Status.Phase != v1alpha1.PhaseExpired {
			t.Fatalf("expected Phase=Expired, got %s", persisted.Status.Phase)
		}
	})

	t.Run("combined tightened-expiry status failure, transient revoke failure, and follow-up catalog failure still revokes", func(t *testing.T) {
		for _, tc := range []struct {
			name            string
			failAllStatuses bool // true: fallback status write also fails (tests in-memory intent map); false: one-shot status fail + fresh reconciler (tests restart fallback persistence)
			beforeDeadline  bool // true: reconcile 2 runs BEFORE shortened deadline with healthy catalog
		}{
			{name: "same reconciler honors monotonic per-UID intent map", failAllStatuses: true},
			{name: "restarted reconciler honors best-effort persisted due expiry after deadline", failAllStatuses: false},
			{name: "restarted reconciler before shortened deadline revokes immediately", failAllStatuses: false, beforeDeadline: true},
		} {
			t.Run(tc.name, func(t *testing.T) {
				scheme := newScheme(t)

				base := time.Date(2026, 6, 1, 12, 0, 0, 500_000_000, time.UTC)
				grantedAt := metav1.NewTime(base.Add(-9 * time.Second))
				oldExpires := metav1.NewTime(grantedAt.Add(10 * time.Minute))
				approvedAt := metav1.NewTime(grantedAt.Add(-time.Second))
				newExpiresAt := grantedAt.Add(10 * time.Second) // 1s after base

				var mu sync.Mutex
				curNow := base
				clock := func() time.Time {
					mu.Lock()
					defer mu.Unlock()
					return curNow
				}

				reqSA := v1alpha1.ServiceAccountReference{Namespace: "jita", Name: "agent"}
				sa := &corev1.ServiceAccount{
					ObjectMeta: metav1.ObjectMeta{Name: reqSA.Name, Namespace: reqSA.Namespace, UID: "sa-uid-1"},
				}
				grant := v1alpha1.CatalogGrant{
					Name:            "cluster-reader",
					Provider:        "kubernetes",
					Target:          v1alpha1.TargetNone,
					DefaultDuration: metav1.Duration{Duration: 10 * time.Second},
					MaxDuration:     metav1.Duration{Duration: time.Hour},
					Config:          &apiextensionsv1.JSON{Raw: []byte(`{"clusterRole":"view"}`)},
				}
				ac := &v1alpha1.AccessCatalog{
					ObjectMeta: metav1.ObjectMeta{Name: v1alpha1.DefaultAccessCatalogName, UID: "cat-uid-1", Generation: 2},
					Spec: v1alpha1.AccessCatalogSpec{
						Subjects:  []v1alpha1.Subject{saSubjectEntry("agent-sub", reqSA)},
						Approvers: testApprovers(),
						Grants:    []v1alpha1.CatalogGrant{grant},
					},
				}
				ap := &v1alpha1.AccessProvider{
					ObjectMeta: metav1.ObjectMeta{Name: "kubernetes"},
					Spec: v1alpha1.AccessProviderSpec{
						ServiceAccount: v1alpha1.ServiceAccountReference{Namespace: "jita-system", Name: "jita-controller"},
						Target:         v1alpha1.AccessProviderTarget{Modes: []v1alpha1.TargetMode{v1alpha1.TargetNone}},
					},
					Status: v1alpha1.AccessProviderStatus{
						ObservedCatalogUID:        string(ac.UID),
						ObservedCatalogGeneration: 1, // stale acceptance
						Grants: []v1alpha1.GrantValidationStatus{{
							Name:               grant.Name,
							ObservedCatalogUID: string(ac.UID),
							Conditions: []metav1.Condition{
								{Type: v1alpha1.ConditionAccepted, Status: metav1.ConditionTrue, ObservedGeneration: 1},
							},
						}},
					},
				}
				ar := &v1alpha1.AccessRequest{
					ObjectMeta: metav1.ObjectMeta{
						Name:              "triple-fault-shortened-expiry",
						Namespace:         "jita",
						UID:               types.UID("uid-triple-fault-shortened-expiry"),
						Generation:        1,
						CreationTimestamp: metav1.NewTime(approvedAt.Add(-time.Second)),
					},
					Spec: v1alpha1.AccessRequestSpec{
						Grant:        grant.Name,
						Requester:    reqSA,
						RequesterUID: "sa-uid-1",
						Subject:      subjectDetailsFor("agent-sub", reqSA),
						Reason:       "triple fault test",
					},
					Status: v1alpha1.AccessRequestStatus{
						Phase:      v1alpha1.PhaseApproved,
						Provider:   "kubernetes",
						ApprovedAt: &approvedAt,
						GrantedAt:  &grantedAt,
						ExpiresAt:  &oldExpires,
						Approvals: []v1alpha1.Approval{{
							By:         "kubernetes:alice",
							RecordedBy: "alice",
							Entry:      "alice",
							At:         approvedAt,
							Claims:     map[string]v1alpha1.ClaimRecord{"username": matchedClaim("alice")},
						}},
					},
				}

				rawFC := fake.NewClientBuilder().WithScheme(scheme).WithStatusSubresource(ar).WithObjects(sa, ac, ap, ar).Build()
				kpSeed := &kubeprovider.Provider{Client: rawFC, APIReader: rawFC}
				grantRef := kpSeed.NewGrantRef(ar, grant)
				ar.Status.GrantRef = grantRef
				if err := rawFC.Status().Update(context.Background(), ar); err != nil {
					t.Fatalf("seed grantRef: %v", err)
				}
				if err := kpSeed.Grant(context.Background(), provider.GrantContext{
					Request:           ar,
					Grant:             grant,
					Requester:         ar.Spec.Requester,
					GrantRef:          grantRef,
					ExpiresAt:         oldExpires.Time,
					CatalogUID:        ac.UID,
					CatalogGeneration: 1,
				}); err != nil {
					t.Fatalf("seed pre-existing ClusterRoleBinding: %v", err)
				}
				crbName := strings.TrimPrefix(grantRef, "clusterrolebinding/")

				fc := &tripleFaultClient{
					Client:          rawFC,
					failStatusCount: 1,
					failDeleteCount: 1,
				}
				if tc.failAllStatuses {
					fc.failStatusCount = 2
				}
				kp := &kubeprovider.Provider{Client: fc, APIReader: fc}
				rec := &AccessRequestReconciler{
					Client:    fc,
					APIReader: fc,
					Namespace: "jita",
					Providers: []provider.Provider{kp},
					Clock:     clock,
				}

				// Reconcile 1: tightened expiry status write fails AND first
				// ClusterRoleBinding delete fails transiently.
				if _, err := rec.Reconcile(context.Background(), ctrl.Request{NamespacedName: client.ObjectKeyFromObject(ar)}); err == nil {
					t.Fatalf("expected transient revoke error on reconcile 1")
				}
				if err := rawFC.Get(context.Background(), client.ObjectKey{Name: crbName}, &rbacv1.ClusterRoleBinding{}); err != nil {
					t.Fatalf("expected pre-existing ClusterRoleBinding still present after transient delete error, got %v", err)
				}

				if tc.beforeDeadline {
					// Stay BEFORE newExpiresAt with a healthy catalog to ensure
					// a restarted reconciler does NOT read the catalog and
					// requeue until newExpiresAt instead of retrying delete now.
					mu.Lock()
					curNow = base.Add(100 * time.Millisecond)
					mu.Unlock()
					fc.mu.Lock()
					fc.failCatalogGet = false
					fc.catalogGets = 0
					fc.mu.Unlock()
				} else {
					// Advance clock past newExpiresAt and fail AccessCatalog GET on
					// the next reconcile while DELETE and status updates have recovered.
					mu.Lock()
					curNow = newExpiresAt.Add(50 * time.Millisecond)
					mu.Unlock()
					fc.mu.Lock()
					fc.failCatalogGet = true
					fc.catalogGets = 0
					fc.mu.Unlock()
				}

				nextRec := rec
				if !tc.failAllStatuses {
					// Simulate controller restart: brand-new reconciler with empty
					// in-memory intent map must still observe the persisted
					// immediately-due expiry.
					nextRec = &AccessRequestReconciler{
						Client:    fc,
						APIReader: fc,
						Namespace: "jita",
						Providers: []provider.Provider{kp},
						Clock:     clock,
					}
				}

				res2, err := nextRec.Reconcile(context.Background(), ctrl.Request{NamespacedName: client.ObjectKeyFromObject(ar)})
				if err != nil {
					t.Fatalf("reconcile 2: %v", err)
				}
				if res2.RequeueAfter != 0 {
					t.Fatalf("expected no requeue after revocation, got %s", res2.RequeueAfter)
				}
				fc.mu.Lock()
				catGets := fc.catalogGets
				fc.mu.Unlock()
				if catGets != 0 {
					t.Fatalf("expected revocation before AccessCatalog GET, got %d catalog reads", catGets)
				}
				if err := rawFC.Get(context.Background(), client.ObjectKey{Name: crbName}, &rbacv1.ClusterRoleBinding{}); !apierrors.IsNotFound(err) {
					t.Fatalf("expected ClusterRoleBinding deleted on reconcile 2, got %v", err)
				}
				var finalAR v1alpha1.AccessRequest
				if err := rawFC.Get(context.Background(), client.ObjectKeyFromObject(ar), &finalAR); err != nil {
					t.Fatalf("get final AR: %v", err)
				}
				wantPhase := v1alpha1.PhaseExpired
				if tc.failAllStatuses {
					wantPhase = v1alpha1.PhaseRevoked
				}
				if finalAR.Status.Phase != wantPhase {
					t.Fatalf("expected Phase=%s, got %s", wantPhase, finalAR.Status.Phase)
				}
			})
		}
	})

	t.Run("combined faults starting in Granted (lowered maxDuration, transient revoke failure, follow-up catalog failure) revokes immediately", func(t *testing.T) {
		for _, tc := range []struct {
			name            string
			restart         bool
			failAllStatuses bool
			wantPhase       v1alpha1.Phase
		}{
			{
				name:            "same reconciler latches revocation before delete and retries before catalog read",
				restart:         false,
				failAllStatuses: true, // even if fallback status write also fails, in-memory latch must revoke
				wantPhase:       v1alpha1.PhaseRevoked,
			},
			{
				name:            "restarted reconciler observes persisted due expiry before catalog read",
				restart:         true,
				failAllStatuses: false,
				wantPhase:       v1alpha1.PhaseExpired,
			},
		} {
			t.Run(tc.name, func(t *testing.T) {
				scheme := newScheme(t)

				base := time.Date(2026, 6, 1, 12, 0, 0, 500_000_000, time.UTC)
				grantedAt := metav1.NewTime(base.Add(-1 * time.Minute))
				oldExpires := metav1.NewTime(grantedAt.Add(15 * time.Minute))
				approvedAt := metav1.NewTime(grantedAt.Add(-time.Second))

				clock := func() time.Time { return base }

				reqSA := v1alpha1.ServiceAccountReference{Namespace: "jita", Name: "agent"}
				sa := &corev1.ServiceAccount{
					ObjectMeta: metav1.ObjectMeta{Name: reqSA.Name, Namespace: reqSA.Namespace, UID: "sa-uid-1"},
				}
				// Catalog lowered maxDuration below the active request's duration
				// (15m > 5m), so reconcileGranted must revoke immediately.
				grant := v1alpha1.CatalogGrant{
					Name:            "cluster-reader",
					Provider:        "kubernetes",
					Target:          v1alpha1.TargetNone,
					DefaultDuration: metav1.Duration{Duration: 5 * time.Minute},
					MaxDuration:     metav1.Duration{Duration: 5 * time.Minute},
					Config:          &apiextensionsv1.JSON{Raw: []byte(`{"clusterRole":"view"}`)},
				}
				ac := &v1alpha1.AccessCatalog{
					ObjectMeta: metav1.ObjectMeta{Name: v1alpha1.DefaultAccessCatalogName, UID: "cat-uid-1", Generation: 2},
					Spec: v1alpha1.AccessCatalogSpec{
						Subjects:  []v1alpha1.Subject{saSubjectEntry("agent-sub", reqSA)},
						Approvers: testApprovers(),
						Grants:    []v1alpha1.CatalogGrant{grant},
					},
				}
				ap := &v1alpha1.AccessProvider{
					ObjectMeta: metav1.ObjectMeta{Name: "kubernetes"},
					Spec: v1alpha1.AccessProviderSpec{
						ServiceAccount: v1alpha1.ServiceAccountReference{Namespace: "jita-system", Name: "jita-controller"},
						Target:         v1alpha1.AccessProviderTarget{Modes: []v1alpha1.TargetMode{v1alpha1.TargetNone}},
					},
					Status: v1alpha1.AccessProviderStatus{
						ObservedCatalogUID:        string(ac.UID),
						ObservedCatalogGeneration: 2,
						Grants: []v1alpha1.GrantValidationStatus{{
							Name:               grant.Name,
							ObservedCatalogUID: string(ac.UID),
							Conditions: []metav1.Condition{
								{Type: v1alpha1.ConditionAccepted, Status: metav1.ConditionTrue, ObservedGeneration: 2},
							},
						}},
					},
				}
				ar := &v1alpha1.AccessRequest{
					ObjectMeta: metav1.ObjectMeta{
						Name:              "granted-lowered-maxduration-fault",
						Namespace:         "jita",
						UID:               types.UID("uid-granted-lowered-maxduration-fault"),
						Generation:        1,
						CreationTimestamp: metav1.NewTime(approvedAt.Add(-time.Second)),
					},
					Spec: v1alpha1.AccessRequestSpec{
						Grant:        grant.Name,
						Requester:    reqSA,
						RequesterUID: "sa-uid-1",
						Subject:      subjectDetailsFor("agent-sub", reqSA),
						Duration:     &metav1.Duration{Duration: 15 * time.Minute},
						Reason:       "granted combined fault test",
					},
					Status: v1alpha1.AccessRequestStatus{
						Phase:      v1alpha1.PhaseGranted,
						Provider:   "kubernetes",
						ApprovedAt: &approvedAt,
						GrantedAt:  &grantedAt,
						ExpiresAt:  &oldExpires,
						Approvals: []v1alpha1.Approval{{
							By:         "kubernetes:alice",
							RecordedBy: "alice",
							Entry:      "alice",
							At:         approvedAt,
							Claims:     map[string]v1alpha1.ClaimRecord{"username": matchedClaim("alice")},
						}},
					},
				}

				rawFC := fake.NewClientBuilder().WithScheme(scheme).WithStatusSubresource(ar).WithObjects(sa, ac, ap, ar).Build()
				kpSeed := &kubeprovider.Provider{Client: rawFC, APIReader: rawFC}
				grantRef := kpSeed.NewGrantRef(ar, grant)
				ar.Status.GrantRef = grantRef
				if err := rawFC.Status().Update(context.Background(), ar); err != nil {
					t.Fatalf("seed grantRef: %v", err)
				}
				if err := kpSeed.Grant(context.Background(), provider.GrantContext{
					Request:           ar,
					Grant:             grant,
					Requester:         ar.Spec.Requester,
					GrantRef:          grantRef,
					ExpiresAt:         oldExpires.Time,
					CatalogUID:        ac.UID,
					CatalogGeneration: 1,
				}); err != nil {
					t.Fatalf("seed ClusterRoleBinding: %v", err)
				}
				crbName := strings.TrimPrefix(grantRef, "clusterrolebinding/")

				fc := &tripleFaultClient{
					Client:          rawFC,
					failDeleteCount: 1,
				}
				if tc.failAllStatuses {
					fc.failStatusCount = 1
				}
				kp := &kubeprovider.Provider{Client: fc, APIReader: fc}
				rec := &AccessRequestReconciler{
					Client:    fc,
					APIReader: fc,
					Namespace: "jita",
					Providers: []provider.Provider{kp},
					Clock:     clock,
				}

				// Reconcile 1: reconcileGranted detects lowered maxDuration,
				// latches revocation, and hits the one-shot binding delete error.
				if _, err := rec.Reconcile(context.Background(), ctrl.Request{NamespacedName: client.ObjectKeyFromObject(ar)}); err == nil {
					t.Fatal("expected transient binding delete error on reconcile 1")
				}
				if err := rawFC.Get(context.Background(), client.ObjectKey{Name: crbName}, &rbacv1.ClusterRoleBinding{}); err != nil {
					t.Fatalf("expected ClusterRoleBinding still present after transient delete error, got %v", err)
				}

				// Reconcile 2: catalog GET now fails while DELETE and status
				// writes work, and clock is still well before oldExpires.
				fc.mu.Lock()
				fc.failCatalogGet = true
				fc.catalogGets = 0
				fc.mu.Unlock()

				nextRec := rec
				if tc.restart {
					nextRec = &AccessRequestReconciler{
						Client:    fc,
						APIReader: fc,
						Namespace: "jita",
						Providers: []provider.Provider{kp},
						Clock:     clock,
					}
				}

				res2, err := nextRec.Reconcile(context.Background(), ctrl.Request{NamespacedName: client.ObjectKeyFromObject(ar)})
				if err != nil {
					t.Fatalf("reconcile 2: %v", err)
				}
				if res2.RequeueAfter != 0 {
					t.Fatalf("expected immediate revocation without requeue, got %s", res2.RequeueAfter)
				}
				fc.mu.Lock()
				catGets := fc.catalogGets
				fc.mu.Unlock()
				if catGets != 0 {
					t.Fatalf("expected revocation before AccessCatalog GET, got %d catalog reads", catGets)
				}
				if err := rawFC.Get(context.Background(), client.ObjectKey{Name: crbName}, &rbacv1.ClusterRoleBinding{}); !apierrors.IsNotFound(err) {
					t.Fatalf("expected ClusterRoleBinding deleted on reconcile 2 despite failed catalog GET, got %v", err)
				}
				var finalAR v1alpha1.AccessRequest
				if err := rawFC.Get(context.Background(), client.ObjectKeyFromObject(ar), &finalAR); err != nil {
					t.Fatalf("get final AR: %v", err)
				}
				if finalAR.Status.Phase != tc.wantPhase {
					t.Fatalf("expected Phase=%s, got %s", tc.wantPhase, finalAR.Status.Phase)
				}
			})
		}
	})
}

type tripleFaultClient struct {
	client.Client
	mu              sync.Mutex
	failStatusCount int
	failDeleteCount int
	failCatalogGet  bool
	catalogGets     int
}

func (c *tripleFaultClient) Get(ctx context.Context, key client.ObjectKey, obj client.Object, opts ...client.GetOption) error {
	if _, ok := obj.(*v1alpha1.AccessCatalog); ok {
		c.mu.Lock()
		c.catalogGets++
		fail := c.failCatalogGet
		c.mu.Unlock()
		if fail {
			return errors.New("injected AccessCatalog GET failure")
		}
	}
	return c.Client.Get(ctx, key, obj, opts...)
}

func (c *tripleFaultClient) Delete(ctx context.Context, obj client.Object, opts ...client.DeleteOption) error {
	if _, ok := obj.(*rbacv1.ClusterRoleBinding); ok {
		c.mu.Lock()
		if c.failDeleteCount > 0 {
			c.failDeleteCount--
			c.mu.Unlock()
			return errors.New("injected transient ClusterRoleBinding delete failure")
		}
		c.mu.Unlock()
	}
	return c.Client.Delete(ctx, obj, opts...)
}

func (c *tripleFaultClient) Status() client.SubResourceWriter {
	return &tripleFaultStatusWriter{SubResourceWriter: c.Client.Status(), parent: c}
}

type tripleFaultStatusWriter struct {
	client.SubResourceWriter
	parent *tripleFaultClient
}

func (w *tripleFaultStatusWriter) Update(ctx context.Context, obj client.Object, opts ...client.SubResourceUpdateOption) error {
	if _, ok := obj.(*v1alpha1.AccessRequest); ok {
		w.parent.mu.Lock()
		if w.parent.failStatusCount > 0 {
			w.parent.failStatusCount--
			w.parent.mu.Unlock()
			return errors.New("injected pre-commit AccessRequest status update failure")
		}
		w.parent.mu.Unlock()
	}
	return w.SubResourceWriter.Update(ctx, obj, opts...)
}

// TestSuccessfulDeleteFailedTerminalStatusWriteFailoverDoesNotResurrectBinding
// covers the exact failover window where a prepared Approved grant's tightened
// expiry status write fails, rollbackRevoke succeeds (deleting the binding),
// and the terminal rollbackSetPhase status write ALSO fails transiently. When
// a fresh replacement reconciler starts BEFORE the shortened deadline with
// healthy catalog/acceptance, it must honor the due-expiry fallback without
// reading AccessCatalog and must NEVER resurrect the deleted binding or mark
// the request Granted.
func TestSuccessfulDeleteFailedTerminalStatusWriteFailoverDoesNotResurrectBinding(t *testing.T) {
	scheme := runtime.NewScheme()
	for _, add := range []func(*runtime.Scheme) error{
		corev1.AddToScheme,
		rbacv1.AddToScheme,
		v1alpha1.AddToScheme,
	} {
		if err := add(scheme); err != nil {
			t.Fatal(err)
		}
	}

	now := time.Date(2026, 12, 12, 12, 0, 10, 0, time.UTC)
	clock := func() time.Time { return now }

	// Approved grant prepared at t=0 with old 10m expiry; catalog default is
	// lowered to 60s (shortened deadline at t=60s, still 50s in the future).
	grantedAt := metav1.NewTime(now.Add(-10 * time.Second))
	approvedAt := metav1.NewTime(grantedAt.Add(-time.Second))
	oldExpires := metav1.NewTime(grantedAt.Add(10 * time.Minute))

	reqSA := v1alpha1.ServiceAccountReference{Namespace: "jita", Name: "agent"}
	sa := &corev1.ServiceAccount{
		ObjectMeta: metav1.ObjectMeta{Name: reqSA.Name, Namespace: reqSA.Namespace, UID: "sa-uid-1"},
	}
	grant := v1alpha1.CatalogGrant{
		Name:            "cluster-reader",
		Provider:        "kubernetes",
		Target:          v1alpha1.TargetNone,
		DefaultDuration: metav1.Duration{Duration: time.Minute},
		MaxDuration:     metav1.Duration{Duration: time.Hour},
		Config:          &apiextensionsv1.JSON{Raw: []byte(`{"clusterRole":"view"}`)},
	}
	ac := &v1alpha1.AccessCatalog{
		ObjectMeta: metav1.ObjectMeta{Name: v1alpha1.DefaultAccessCatalogName, UID: "cat-uid-1", Generation: 2},
		Spec: v1alpha1.AccessCatalogSpec{
			Subjects:  []v1alpha1.Subject{saSubjectEntry("agent-sub", reqSA)},
			Approvers: testApprovers(),
			Grants:    []v1alpha1.CatalogGrant{grant},
		},
	}
	// Healthy, up-to-date AccessProvider acceptance on the shortened catalog.
	ap := &v1alpha1.AccessProvider{
		ObjectMeta: metav1.ObjectMeta{Name: "kubernetes"},
		Spec: v1alpha1.AccessProviderSpec{
			ServiceAccount: v1alpha1.ServiceAccountReference{Namespace: "jita-system", Name: "jita-controller"},
			Target:         v1alpha1.AccessProviderTarget{Modes: []v1alpha1.TargetMode{v1alpha1.TargetNone}},
		},
		Status: v1alpha1.AccessProviderStatus{
			ObservedCatalogUID:        string(ac.UID),
			ObservedCatalogGeneration: ac.Generation,
			Grants: []v1alpha1.GrantValidationStatus{{
				Name:               grant.Name,
				ObservedCatalogUID: string(ac.UID),
				Conditions: []metav1.Condition{
					{Type: v1alpha1.ConditionAccepted, Status: metav1.ConditionTrue, ObservedGeneration: ac.Generation},
				},
			}},
		},
	}

	ar := &v1alpha1.AccessRequest{
		ObjectMeta: metav1.ObjectMeta{
			Name:              "failover-no-resurrect",
			Namespace:         "jita",
			UID:               types.UID("uid-failover-no-resurrect"),
			Generation:        1,
			CreationTimestamp: metav1.NewTime(approvedAt.Add(-time.Second)),
		},
		Spec: v1alpha1.AccessRequestSpec{
			Grant:        grant.Name,
			Requester:    reqSA,
			RequesterUID: "sa-uid-1",
			Subject:      subjectDetailsFor("agent-sub", reqSA),
			Reason:       "successful delete plus failed terminal write failover regression",
		},
		Status: v1alpha1.AccessRequestStatus{
			Phase:      v1alpha1.PhaseApproved,
			Provider:   "kubernetes",
			ApprovedAt: &approvedAt,
			GrantedAt:  &grantedAt,
			ExpiresAt:  &oldExpires,
			Approvals: []v1alpha1.Approval{{
				By:         "kubernetes:alice",
				RecordedBy: "alice",
				Entry:      "alice",
				At:         approvedAt,
				Claims:     map[string]v1alpha1.ClaimRecord{"username": matchedClaim("alice")},
			}},
		},
	}

	rawFC := fake.NewClientBuilder().WithScheme(scheme).WithStatusSubresource(ar).WithObjects(sa, ac, ap, ar).Build()
	kpSeed := &kubeprovider.Provider{Client: rawFC, APIReader: rawFC}
	grantRef := kpSeed.NewGrantRef(ar, grant)
	ar.Status.GrantRef = grantRef
	if err := rawFC.Status().Update(context.Background(), ar); err != nil {
		t.Fatalf("seed grantRef: %v", err)
	}
	if err := kpSeed.Grant(context.Background(), provider.GrantContext{
		Request:           ar,
		Grant:             grant,
		Requester:         ar.Spec.Requester,
		GrantRef:          grantRef,
		ExpiresAt:         oldExpires.Time,
		CatalogUID:        ac.UID,
		CatalogGeneration: 1,
	}); err != nil {
		t.Fatalf("seed ClusterRoleBinding: %v", err)
	}
	crbName := strings.TrimPrefix(grantRef, "clusterrolebinding/")

	// Inject TWO pre-commit status update failures:
	//  1. tightened-expiry status write fails
	//  2. rollbackRevoke SUCCEEDS and deletes the ClusterRoleBinding
	//  3. terminal rollbackSetPhase status write fails
	//  4. persistRevocationDueFallback succeeds and records due expiresAt <= now
	fc := &tripleFaultClient{
		Client:          rawFC,
		failStatusCount: 2,
		failDeleteCount: 0,
	}
	kp := &kubeprovider.Provider{Client: fc, APIReader: fc}
	rec1 := &AccessRequestReconciler{
		Client:    fc,
		APIReader: fc,
		Namespace: "jita",
		Providers: []provider.Provider{kp},
		Clock:     clock,
	}

	if _, err := rec1.Reconcile(context.Background(), ctrl.Request{NamespacedName: client.ObjectKeyFromObject(ar)}); err == nil {
		t.Fatal("expected terminal status update error on reconcile 1")
	}
	if err := rawFC.Get(context.Background(), client.ObjectKey{Name: crbName}, &rbacv1.ClusterRoleBinding{}); !apierrors.IsNotFound(err) {
		t.Fatalf("expected ClusterRoleBinding deleted on reconcile 1, got %v", err)
	}

	// Simulate failover to a brand-new reconciler (empty in-memory intents)
	// still BEFORE the shortened deadline with healthy catalog and acceptance.
	fc.mu.Lock()
	fc.catalogGets = 0
	fc.mu.Unlock()
	rec2 := &AccessRequestReconciler{
		Client:    fc,
		APIReader: fc,
		Namespace: "jita",
		Providers: []provider.Provider{kp},
		Clock:     clock,
	}

	res2, err := rec2.Reconcile(context.Background(), ctrl.Request{NamespacedName: client.ObjectKeyFromObject(ar)})
	if err != nil {
		t.Fatalf("reconcile 2 on replacement reconciler: %v", err)
	}
	if res2.RequeueAfter != 0 {
		t.Fatalf("expected immediate terminal transition without requeue, got %s", res2.RequeueAfter)
	}
	fc.mu.Lock()
	catGets := fc.catalogGets
	fc.mu.Unlock()
	if catGets != 0 {
		t.Fatalf("expected zero AccessCatalog reads on replacement reconciler, got %d", catGets)
	}
	if err := rawFC.Get(context.Background(), client.ObjectKey{Name: crbName}, &rbacv1.ClusterRoleBinding{}); !apierrors.IsNotFound(err) {
		t.Fatalf("replacement reconciler resurrected deleted ClusterRoleBinding: %v", err)
	}
	var finalAR v1alpha1.AccessRequest
	if err := rawFC.Get(context.Background(), client.ObjectKeyFromObject(ar), &finalAR); err != nil {
		t.Fatalf("get final AR: %v", err)
	}
	if finalAR.Status.Phase == v1alpha1.PhaseGranted || !isTerminalPhase(finalAR.Status.Phase) {
		t.Fatalf("expected terminal phase (never Granted) after failover, got %s", finalAR.Status.Phase)
	}
}
