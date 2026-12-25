package controller

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"log/slog"
	"math/big"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/go-logr/logr"
	corev1 "k8s.io/api/core/v1"
	rbacv1 "k8s.io/api/rbac/v1"
	apiextensionsv1 "k8s.io/apiextensions-apiserver/pkg/apis/apiextensions/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/rest"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/config"
	metricsserver "sigs.k8s.io/controller-runtime/pkg/metrics/server"

	"github.com/axolotlcloud/jita/api/v1alpha1"
	"github.com/axolotlcloud/jita/internal/catalog"
	"github.com/axolotlcloud/jita/internal/cli"
	"github.com/axolotlcloud/jita/pkg/provider"
	talosprovider "github.com/axolotlcloud/jita/pkg/provider/talos"
)

func TestTalosProviderControllerIntegration(t *testing.T) {
	cfg, adminClient, scheme := startTestEnv(t)
	ctx := context.Background()

	for _, ns := range []string{"jita", "jita-system", "forbidden-ns"} {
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
	forbiddenSA := &corev1.ServiceAccount{ObjectMeta: metav1.ObjectMeta{Name: "forbidden-requester", Namespace: "forbidden-ns"}}
	if err := adminClient.Create(ctx, forbiddenSA); err != nil && !apierrors.IsAlreadyExists(err) {
		t.Fatalf("create forbidden requester SA: %v", err)
	}
	if err := adminClient.Get(ctx, types.NamespacedName{Namespace: "forbidden-ns", Name: "forbidden-requester"}, forbiddenSA); err != nil {
		t.Fatalf("get forbidden requester SA: %v", err)
	}

	// Apply the ACTUAL shipped manifests from deploy/providers/talos/ so the
	// provider runs under its real namespaced + cluster RBAC (no system:masters).
	var provSA, manifestSyncSA corev1.ServiceAccount
	applyManifestYAML(t, ctx, adminClient, filepath.Join("..", "..", "deploy", "providers", "talos", "serviceaccount.yaml"), &provSA, &manifestSyncSA)

	var (
		jitaRole, admissionRole, jitaCredRole, sysRole, webLineageRole, k8sInspectRole, upgradeReqRole rbacv1.Role
		jitaRB, admissionRB, jitaCredRB, sysRB, webLineageRB, k8sInspectRB, syncKubeSystemRB           rbacv1.RoleBinding
		provCR, syncClusterCR, syncKubeSystemCR                                                        rbacv1.ClusterRole
		provCRB, syncClusterCRB                                                                        rbacv1.ClusterRoleBinding
	)
	applyManifestYAML(t, ctx, adminClient, filepath.Join("..", "..", "deploy", "providers", "talos", "rbac.yaml"),
		&jitaRole, &jitaRB, &admissionRole, &admissionRB, &jitaCredRole, &jitaCredRB, &sysRole, &sysRB, &webLineageRole, &webLineageRB,
		&provCR, &provCRB, &k8sInspectRole, &k8sInspectRB,
		&syncClusterCR, &syncClusterCRB, &syncKubeSystemCR, &syncKubeSystemRB,
		&upgradeReqRole)

	var ap v1alpha1.AccessProvider
	applyManifestYAML(t, ctx, adminClient, filepath.Join("..", "..", "deploy", "providers", "talos", "accessprovider.yaml"), &ap)
	ap.Spec.Target.Modes = []v1alpha1.TargetMode{v1alpha1.TargetRequired}
	if err := adminClient.Update(ctx, &ap); err != nil {
		t.Fatal(err)
	}

	applyPolicies(t, ctx, adminClient)
	waitForVAPActive(t, ctx, adminClient)

	// Create a throwaway signing CA Secret in jita-system/jita-talos-ca plus a
	// separate server CA in ca.crt (matching the standard dedicated-client-CA install).
	nowMu := &sync.Mutex{}
	fakeNow := time.Now().UTC().Truncate(time.Second)
	nowFn := func() time.Time {
		nowMu.Lock()
		defer nowMu.Unlock()
		return fakeNow
	}

	caPub, caPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate CA key: %v", err)
	}
	caTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "jita-talos-ca"},
		NotBefore:             nowFn().Add(-time.Hour),
		NotAfter:              nowFn().Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, caPub, caPriv)
	if err != nil {
		t.Fatalf("create CA cert: %v", err)
	}
	caCert, err := x509.ParseCertificate(caDER)
	if err != nil {
		t.Fatalf("parse CA cert: %v", err)
	}
	caKeyDER, err := x509.MarshalPKCS8PrivateKey(caPriv)
	if err != nil {
		t.Fatalf("marshal CA key: %v", err)
	}
	caSecret := &corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{Name: talosprovider.DefaultCASecretName, Namespace: talosprovider.DefaultCASecretNamespace},
		Type:       corev1.SecretTypeTLS,
		Data: map[string][]byte{
			corev1.TLSCertKey:       pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER}),
			corev1.TLSPrivateKeyKey: pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: caKeyDER}),
		},
	}
	if err := adminClient.Create(ctx, caSecret); err != nil {
		t.Fatalf("create CA secret: %v", err)
	}
	otherSystemSecret := &corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{Name: "other-system-secret", Namespace: talosprovider.DefaultCASecretNamespace},
		Data:       map[string][]byte{"key": []byte("value")},
	}
	if err := adminClient.Create(ctx, otherSystemSecret); err != nil {
		t.Fatalf("create other system secret: %v", err)
	}

	const talosProviderUser = "system:serviceaccount:jita-system:jita-talos-provider"
	forbiddenRef := v1alpha1.ServiceAccountReference{Namespace: "forbidden-ns", Name: "forbidden-requester"}
	breakGlass := v1alpha1.CatalogGrant{
		Name:            "talos-break-glass",
		Provider:        talosprovider.ProviderName,
		DefaultDuration: metav1.Duration{Duration: 30 * time.Minute},
		MaxDuration:     metav1.Duration{Duration: 30 * time.Minute},
		Config:          &apiextensionsv1.JSON{Raw: []byte(`{"breakGlass":true,"roles":["os:admin"],"endpoints":{"cp-1":"10.0.0.11","cp-2":"10.0.0.12:50000"}}`)},
	}
	converted := breakGlass
	converted.Name = "talos-converted"
	converted.Config = &apiextensionsv1.JSON{Raw: []byte(`{"roles":["os:reader"],"endpoints":{"cp-1":"10.0.0.11"}}`)}
	source := &v1alpha1.IdentitySource{
		ObjectMeta: metav1.ObjectMeta{Name: testSource},
		Spec: v1alpha1.IdentitySourceSpec{
			ServiceAccount: v1alpha1.ServiceAccountReference{Namespace: "jita-system", Name: "jita-web"},
		},
	}
	if err := adminClient.Create(ctx, source); err != nil {
		t.Fatal(err)
	}
	webUser := saUsername(source.Spec.ServiceAccount)

	ac := &v1alpha1.AccessCatalog{
		ObjectMeta: metav1.ObjectMeta{Name: v1alpha1.DefaultAccessCatalogName},
		Spec: v1alpha1.AccessCatalogSpec{
			Grants: []v1alpha1.CatalogGrant{
				breakGlass,
				converted,
				{
					Name:            "talos-reader",
					Provider:        talosprovider.ProviderName,
					Target:          v1alpha1.TargetRequired,
					DefaultDuration: metav1.Duration{Duration: 15 * time.Minute},
					MaxDuration:     metav1.Duration{Duration: time.Hour},
					Config:          &apiextensionsv1.JSON{Raw: []byte(`{"roles":["os:reader"],"endpoints":{"cp-1":"10.0.0.11"}}`)},
				},
				{
					Name:            "talos-forbidden-admin",
					Provider:        talosprovider.ProviderName,
					Target:          v1alpha1.TargetRequired,
					DefaultDuration: metav1.Duration{Duration: 15 * time.Minute},
					MaxDuration:     metav1.Duration{Duration: time.Hour},
					Config:          &apiextensionsv1.JSON{Raw: []byte(`{"roles":["os:admin"],"endpoints":{"cp-1":"10.0.0.11"}}`)},
				},
				{
					Name:            "talos-forbidden-backup",
					Provider:        talosprovider.ProviderName,
					Target:          v1alpha1.TargetRequired,
					DefaultDuration: metav1.Duration{Duration: 15 * time.Minute},
					MaxDuration:     metav1.Duration{Duration: time.Hour},
					Config:          &apiextensionsv1.JSON{Raw: []byte(`{"roles":["os:etcd:backup"],"endpoints":{"cp-1":"10.0.0.11"}}`)},
				},
				{
					Name:            "talos-forbidden-operator",
					Provider:        talosprovider.ProviderName,
					Target:          v1alpha1.TargetRequired,
					DefaultDuration: metav1.Duration{Duration: 15 * time.Minute},
					MaxDuration:     metav1.Duration{Duration: time.Hour},
					Config:          &apiextensionsv1.JSON{Raw: []byte(`{"roles":["os:operator"],"endpoints":{"cp-1":"10.0.0.11"}}`)},
				},
			},
			Subjects: []v1alpha1.Subject{
				saSubjectEntry("jita-requester", testRequester),
				saSubjectEntry("forbidden-requester", forbiddenRef),
			},
			Approvers: testApprovers(),
		},
	}
	if err := adminClient.Create(ctx, ac); err != nil {
		t.Fatalf("create AccessCatalog: %v", err)
	}

	// Mirror AccessProvider into AccessCatalog.status using jita-controller identity.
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
		talosprovider.ProviderName: {
			Username:    talosProviderUser,
			TargetModes: []v1alpha1.TargetMode{v1alpha1.TargetRequired},
		},
	}, map[string]string{testSource: webUser})

	webCfg := rest.CopyConfig(cfg)
	webCfg.Impersonate = rest.ImpersonationConfig{UserName: webUser, Groups: []string{"system:masters"}}
	webClient, err := client.New(webCfg, client.Options{Scheme: scheme})
	if err != nil {
		t.Fatal(err)
	}

	// Seed an already-Approved out-of-allowlist request (no provisioning markers)
	// before starting the unprivileged manager so reconcileApproved directly
	// exercises ErrRejected -> Revoke -> Denied without looping on Forbidden.
	forbiddenReqCfg := rest.CopyConfig(cfg)
	forbiddenReqCfg.Impersonate = rest.ImpersonationConfig{
		UserName: saUsername(forbiddenRef),
		UID:      string(forbiddenSA.UID),
		Groups:   []string{"system:masters"},
	}
	forbiddenReqClient, err := client.New(forbiddenReqCfg, client.Options{Scheme: scheme})
	if err != nil {
		t.Fatalf("create forbidden requester client: %v", err)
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
	talosCfg := rest.CopyConfig(cfg)
	talosCfg.Impersonate = rest.ImpersonationConfig{
		UserName: talosProviderUser,
		Groups:   []string{"system:serviceaccounts", "system:serviceaccounts:jita-system", "system:authenticated"},
	}
	talosStatusClient, err := client.New(talosCfg, client.Options{Scheme: scheme})
	if err != nil {
		t.Fatalf("create talos provider client: %v", err)
	}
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
	seedPending := func(name, grant, target string) *v1alpha1.AccessRequest {
		t.Helper()
		ar := &v1alpha1.AccessRequest{
			ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: "jita"},
			Spec: v1alpha1.AccessRequestSpec{
				Requester: testRequester, RequesterUID: string(reqSA.UID), Subject: testRequesterSubject(),
				Grant: grant, Target: target, Reason: "incident recovery",
			},
		}
		waitUntil(t, 10*time.Second, "admission sees the Talos catalog binding", func() bool {
			return reqClient.Create(ctx, ar.DeepCopy(), client.DryRunAll) == nil
		})
		if err := reqClient.Create(ctx, ar); err != nil {
			t.Fatal(err)
		}
		ar.Status.Phase = v1alpha1.PhasePending
		if err := talosStatusClient.Status().Update(ctx, ar); err != nil {
			t.Fatal(err)
		}
		return ar
	}
	invalidPlan := seedPending("break-glass-invalid-plan", breakGlass.Name, "unknown-node")
	unmarked := invalidPlan.DeepCopy()
	unmarked.Status.Approvals = []v1alpha1.Approval{aliceApproval(invalidPlan.CreationTimestamp.Time)}
	if err := aliceClient.Status().Update(ctx, unmarked); err == nil || !strings.Contains(err.Error(), "BREAK-GLASS approvals must come from an external identity source") {
		t.Fatalf("direct approval before break-glass classification, with an invalid plan: %v", err)
	}
	beforeConversion := seedPending("approved-as-reader", converted.Name, "cp-1")
	emergency := converted
	emergency.Target = v1alpha1.TargetRequired
	emergency.Config = breakGlass.Config
	futurePlan, err := talosprovider.ResolveBreakGlass(beforeConversion, emergency)
	if err != nil {
		t.Fatal(err)
	}
	at := beforeConversion.CreationTimestamp
	// Even an external approval with fresh evidence and a matching digest
	// cannot confirm a break-glass snapshot that did not yet exist.
	beforeConversion.Status.Approvals = []v1alpha1.Approval{{
		By: "sso:sub-erin", RecordedBy: webUser, Entry: "sso-erin", At: at, PlanDigest: futurePlan.Digest,
		Claims: map[string]v1alpha1.ClaimRecord{
			"sub": matchedClaim("sub-erin"), "auth_time": matchedClaim(at.Add(-time.Minute).UTC().Format(time.RFC3339)),
		},
	}}
	if err := webClient.Status().Update(ctx, beforeConversion); err != nil {
		t.Fatalf("approve an ordinary Talos grant: %v", err)
	}
	if err := adminClient.Get(ctx, client.ObjectKeyFromObject(ac), ac); err != nil {
		t.Fatal(err)
	}
	for i := range ac.Spec.Grants {
		if ac.Spec.Grants[i].Name == converted.Name {
			ac.Spec.Grants[i].Config = breakGlass.Config.DeepCopy()
		}
	}
	if err := adminClient.Update(ctx, ac); err != nil {
		t.Fatalf("convert reader catalog grant to break-glass: %v", err)
	}

	approvedOutOfScope := &v1alpha1.AccessRequest{
		ObjectMeta: metav1.ObjectMeta{Name: "talos-approved-out-of-allowlist", Namespace: "jita"},
		Spec: v1alpha1.AccessRequestSpec{
			Requester:    forbiddenRef,
			RequesterUID: string(forbiddenSA.UID),
			Subject:      subjectForRequester(forbiddenRef),
			Grant:        "talos-reader",
			Target:       "cp-1",
			Reason:       "pre-approved out-of-allowlist check",
		},
	}
	if err := forbiddenReqClient.Create(ctx, approvedOutOfScope); err != nil {
		t.Fatalf("create pre-approved out-of-allowlist AccessRequest: %v", err)
	}
	approvedOutOfScope.Status.Phase = v1alpha1.PhasePending
	approvedOutOfScope.Status.Provider = talosprovider.ProviderName
	if err := talosStatusClient.Status().Update(ctx, approvedOutOfScope); err != nil {
		t.Fatalf("set Pending on pre-approved out-of-allowlist request: %v", err)
	}
	approvedOutOfScope.Status.Approvals = []v1alpha1.Approval{aliceApproval(nowFn())}
	if err := aliceClient.Status().Update(ctx, approvedOutOfScope); err != nil {
		t.Fatalf("approve pre-approved out-of-allowlist request: %v", err)
	}
	approvedOutOfScope.Status.Phase = v1alpha1.PhaseApproved
	if err := talosStatusClient.Status().Update(ctx, approvedOutOfScope); err != nil {
		t.Fatalf("set Approved on pre-approved out-of-allowlist request: %v", err)
	}

	// Start the dedicated talos provider manager under jita-talos-provider SA
	// WITHOUT system:masters — exercising the real shipped deploy/providers/talos/rbac.yaml.
	tp := talosprovider.New(talosprovider.Options{
		CredentialNamespaces: []string{"jita"},
		Clock:                nowFn,
	})
	skipNameValidation := true
	auditFile, err := os.CreateTemp(t.TempDir(), "audit")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = auditFile.Close() })
	mgr, err := ctrl.NewManager(talosCfg, ctrl.Options{
		Logger:                 logr.FromSlogHandler(slog.NewJSONHandler(auditFile, nil)),
		Scheme:                 scheme,
		Cache:                  CacheOptions("jita", tp),
		Metrics:                metricsserver.Options{BindAddress: "0"},
		HealthProbeBindAddress: "0",
		Controller:             config.Controller{SkipNameValidation: &skipNameValidation},
	})
	if err != nil {
		t.Fatalf("create talos manager: %v", err)
	}
	rec := &AccessRequestReconciler{
		Client:    mgr.GetClient(),
		APIReader: mgr.GetAPIReader(),
		Providers: []provider.Provider{tp},
		Namespace: "jita",
		Clock:     nowFn,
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

	// Verify GrantStatusReconciler accepts talos-reader and rejects os:admin,
	// os:etcd:backup, and os:operator using only the shipped accessproviders/status RBAC.
	waitUntil(t, 10*time.Second, "AccessProvider grant status populated", func() bool {
		var got v1alpha1.AccessProvider
		if err := adminClient.Get(ctx, types.NamespacedName{Name: talosprovider.ProviderName}, &got); err != nil {
			return false
		}
		var readerOK, adminRejected, backupRejected, operatorRejected, breakGlassOK bool
		for _, g := range got.Status.Grants {
			cond := meta.FindStatusCondition(g.Conditions, v1alpha1.ConditionAccepted)
			if cond == nil {
				continue
			}
			if g.Name == "talos-reader" && cond.Status == metav1.ConditionTrue {
				readerOK = true
			}
			if g.Name == breakGlass.Name && cond.Status == metav1.ConditionTrue {
				breakGlassOK = true
			}
			if g.Name == "talos-forbidden-admin" && cond.Status == metav1.ConditionFalse && strings.Contains(cond.Message, "os:admin") {
				adminRejected = true
			}
			if g.Name == "talos-forbidden-backup" && cond.Status == metav1.ConditionFalse && strings.Contains(cond.Message, "EtcdSnapshot") {
				backupRejected = true
			}
			if g.Name == "talos-forbidden-operator" && cond.Status == metav1.ConditionFalse && strings.Contains(cond.Message, "EtcdSnapshot") {
				operatorRejected = true
			}
		}
		return readerOK && adminRejected && backupRejected && operatorRejected && breakGlassOK
	})

	// Under shipped deploy/providers/talos/rbac.yaml, jita-talos-provider can read
	// ONLY jita-system/jita-talos-ca and is Forbidden from other jita-system Secrets.
	if err := talosStatusClient.Get(ctx, types.NamespacedName{Namespace: talosprovider.DefaultCASecretNamespace, Name: "other-system-secret"}, &corev1.Secret{}); !apierrors.IsForbidden(err) {
		t.Fatalf("talos provider Get other jita-system Secret = %v, want Forbidden", err)
	}

	for _, invalid := range []*v1alpha1.AccessRequest{invalidPlan, beforeConversion} {
		waitUntil(t, 10*time.Second, "invalid break-glass request denied", func() bool {
			return adminClient.Get(ctx, client.ObjectKeyFromObject(invalid), invalid) == nil &&
				(invalid.Status.Phase == v1alpha1.PhaseDenied || invalid.Status.Phase == v1alpha1.PhaseGranted)
		})
		if invalid.Status.Phase != v1alpha1.PhaseDenied || !invalid.Status.IsBreakGlass() || invalid.Status.Credential != nil {
			t.Fatalf("invalid request %s did not close without granting: %+v", invalid.Name, invalid.Status)
		}
	}
	cond := meta.FindStatusCondition(beforeConversion.Status.Conditions, v1alpha1.ConditionGranted)
	if cond == nil || !strings.Contains(cond.Message, "endpoints changed or were not recorded") {
		t.Fatalf("grant conversion did not reject approval without a snapshot: %+v", beforeConversion.Status)
	}
	unprivCfg := rest.CopyConfig(cfg)
	unprivCfg.Impersonate = rest.ImpersonationConfig{
		UserName: testRequesterUsername,
		Groups:   []string{"system:serviceaccounts", "system:serviceaccounts:jita", "system:authenticated"},
	}
	unprivClient, err := client.New(unprivCfg, client.Options{Scheme: scheme})
	if err != nil {
		t.Fatalf("create unprivileged requester client: %v", err)
	}

	// Verify the pre-Approved out-of-allowlist request transitions cleanly to Denied.
	waitUntil(t, 10*time.Second, "pre-Approved out-of-allowlist request Denied", func() bool {
		if err := adminClient.Get(ctx, client.ObjectKeyFromObject(approvedOutOfScope), approvedOutOfScope); err != nil {
			return false
		}
		return approvedOutOfScope.Status.Phase == v1alpha1.PhaseDenied
	})

	// Out-of-allowlist Pending requester (in forbidden-ns, where provider has ZERO RBAC)
	// must also be Denied cleanly without looping on Forbidden cleanup retries.
	outOfScope := &v1alpha1.AccessRequest{
		ObjectMeta: metav1.ObjectMeta{Name: "talos-out-of-allowlist", Namespace: "jita"},
		Spec: v1alpha1.AccessRequestSpec{
			Requester:    forbiddenRef,
			RequesterUID: string(forbiddenSA.UID),
			Subject:      subjectForRequester(forbiddenRef),
			Grant:        "talos-reader",
			Target:       "cp-1",
			Reason:       "out-of-allowlist check",
		},
	}
	if err := forbiddenReqClient.Create(ctx, outOfScope); err != nil {
		t.Fatalf("create out-of-allowlist AccessRequest: %v", err)
	}
	waitUntil(t, 10*time.Second, "out-of-allowlist Pending request Denied", func() bool {
		if err := adminClient.Get(ctx, client.ObjectKeyFromObject(outOfScope), outOfScope); err != nil {
			return false
		}
		return outOfScope.Status.Phase == v1alpha1.PhaseDenied
	})

	// Full grant lifecycle + release: unprivileged requester reads talosconfig,
	// then loses access (Forbidden) after release.
	ar := &v1alpha1.AccessRequest{
		ObjectMeta: metav1.ObjectMeta{Name: "talos-cp1-read", Namespace: "jita"},
		Spec: v1alpha1.AccessRequestSpec{
			Requester:    testRequester,
			RequesterUID: string(reqSA.UID),
			Subject:      testRequesterSubject(),
			Grant:        "talos-reader",
			Target:       "cp-1",
			Reason:       "inspect node services",
		},
	}
	if err := reqClient.Create(ctx, ar); err != nil {
		t.Fatalf("create AccessRequest: %v", err)
	}
	waitUntil(t, 10*time.Second, "Pending", func() bool {
		if err := adminClient.Get(ctx, client.ObjectKeyFromObject(ar), ar); err != nil {
			return false
		}
		return ar.Status.Phase == v1alpha1.PhasePending
	})
	ar.Status.Approvals = append(ar.Status.Approvals, aliceApproval(nowFn()))
	if err := aliceClient.Status().Update(ctx, ar); err != nil {
		t.Fatalf("approve AccessRequest: %v", err)
	}
	waitUntil(t, 10*time.Second, "Granted", func() bool {
		if err := adminClient.Get(ctx, client.ObjectKeyFromObject(ar), ar); err != nil {
			return false
		}
		return ar.Status.Phase == v1alpha1.PhaseGranted
	})
	if ar.Status.Credential == nil || ar.Status.Credential.Key != talosprovider.CredentialKey || ar.Status.Credential.EnvVar != talosprovider.CredentialEnvVar {
		t.Fatalf("unexpected status.credential: %+v", ar.Status.Credential)
	}

	secKey := types.NamespacedName{
		Namespace: ar.Status.Credential.SecretRef.Namespace,
		Name:      ar.Status.Credential.SecretRef.Name,
	}
	// Wait for two-phase Publish to create Role/RoleBinding so unprivileged
	// requester can read the Secret.
	var sec corev1.Secret
	waitUntil(t, 10*time.Second, "requester can read published talosconfig Secret", func() bool {
		return unprivClient.Get(ctx, secKey, &sec) == nil
	})
	// Requester with an active grant must still be Forbidden from reading the signing CA Secret.
	if err := unprivClient.Get(ctx, types.NamespacedName{Namespace: talosprovider.DefaultCASecretNamespace, Name: talosprovider.DefaultCASecretName}, &corev1.Secret{}); !apierrors.IsForbidden(err) {
		t.Fatalf("requester Get signing CA Secret = %v, want Forbidden", err)
	}
	parsed, err := talosprovider.ParseTalosConfig(sec.Data[talosprovider.CredentialKey])
	if err != nil {
		t.Fatalf("ParseTalosConfig: %v", err)
	}
	if !slices.Equal(parsed.Cert.Subject.Organization, []string{talosprovider.RoleReader}) {
		t.Fatalf("cert roles = %v, want [os:reader]", parsed.Cert.Subject.Organization)
	}
	if !parsed.Cert.NotAfter.Equal(ar.Status.ExpiresAt.Time.UTC().Truncate(time.Second)) {
		t.Fatalf("cert NotAfter = %s, want %s", parsed.Cert.NotAfter, ar.Status.ExpiresAt.Time)
	}
	roots := x509.NewCertPool()
	roots.AddCert(caCert)
	if _, err := parsed.Cert.Verify(x509.VerifyOptions{
		Roots:       roots,
		CurrentTime: nowFn(),
		KeyUsages:   []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}); err != nil {
		t.Fatalf("cert Verify failed: %v", err)
	}

	// Release deletes Secret, Role, and RoleBinding, and requester loses access.
	patch := client.RawPatch(types.MergePatchType, []byte(`{"spec":{"released":true}}`))
	if err := reqClient.Patch(ctx, ar, patch); err != nil {
		t.Fatalf("release AccessRequest: %v", err)
	}
	waitUntil(t, 10*time.Second, "Released and cleaned up", func() bool {
		if err := adminClient.Get(ctx, client.ObjectKeyFromObject(ar), ar); err != nil || ar.Status.Phase != v1alpha1.PhaseReleased {
			return false
		}
		for _, obj := range []client.Object{&corev1.Secret{}, &rbacv1.Role{}, &rbacv1.RoleBinding{}} {
			if err := adminClient.Get(ctx, secKey, obj); !apierrors.IsNotFound(err) {
				return false
			}
		}
		return true
	})
	if err := unprivClient.Get(ctx, secKey, &corev1.Secret{}); !apierrors.IsForbidden(err) {
		t.Fatalf("requester Get after release = %v, want Forbidden", err)
	}

	// Expiry deletes Secret, Role, and RoleBinding, and requester loses access.
	expDur := metav1.Duration{Duration: 2 * time.Second}
	expAR := &v1alpha1.AccessRequest{
		ObjectMeta: metav1.ObjectMeta{Name: "talos-cp1-expire", Namespace: "jita"},
		Spec: v1alpha1.AccessRequestSpec{
			Requester:    testRequester,
			RequesterUID: string(reqSA.UID),
			Subject:      testRequesterSubject(),
			Grant:        "talos-reader",
			Target:       "cp-1",
			Duration:     &expDur,
			Reason:       "verify expiry cleanup",
		},
	}
	if err := reqClient.Create(ctx, expAR); err != nil {
		t.Fatalf("create expiry AccessRequest: %v", err)
	}
	waitUntil(t, 10*time.Second, "expiry request Pending", func() bool {
		if err := adminClient.Get(ctx, client.ObjectKeyFromObject(expAR), expAR); err != nil {
			return false
		}
		return expAR.Status.Phase == v1alpha1.PhasePending
	})
	expAR.Status.Approvals = append(expAR.Status.Approvals, aliceApproval(nowFn()))
	if err := aliceClient.Status().Update(ctx, expAR); err != nil {
		t.Fatalf("approve expiry AccessRequest: %v", err)
	}
	waitUntil(t, 10*time.Second, "expiry request Granted", func() bool {
		if err := adminClient.Get(ctx, client.ObjectKeyFromObject(expAR), expAR); err != nil {
			return false
		}
		return expAR.Status.Phase == v1alpha1.PhaseGranted
	})
	expSecKey := types.NamespacedName{
		Namespace: expAR.Status.Credential.SecretRef.Namespace,
		Name:      expAR.Status.Credential.SecretRef.Name,
	}
	waitUntil(t, 10*time.Second, "requester can read expiry talosconfig Secret", func() bool {
		return unprivClient.Get(ctx, expSecKey, &corev1.Secret{}) == nil
	})

	nowMu.Lock()
	fakeNow = fakeNow.Add(10 * time.Second)
	nowMu.Unlock()

	waitUntil(t, 10*time.Second, "Expired and cleaned up", func() bool {
		if err := adminClient.Get(ctx, client.ObjectKeyFromObject(expAR), expAR); err != nil || expAR.Status.Phase != v1alpha1.PhaseExpired {
			return false
		}
		for _, obj := range []client.Object{&corev1.Secret{}, &rbacv1.Role{}, &rbacv1.RoleBinding{}} {
			if err := adminClient.Get(ctx, expSecKey, obj); !apierrors.IsNotFound(err) {
				return false
			}
		}
		return true
	})
	if err := unprivClient.Get(ctx, expSecKey, &corev1.Secret{}); !apierrors.IsForbidden(err) {
		t.Fatalf("requester Get after expiry = %v, want Forbidden", err)
	}

	nodes := []string{"10.0.0.11"}
	effective := breakGlass
	effective.Target, _ = catalog.EffectiveTargetMode(breakGlass, &ap, ac)
	assertAudit := func(t *testing.T, request *v1alpha1.AccessRequest, wantEvents []string, approver, denier, denialReason string) {
		t.Helper()
		waitUntil(t, 5*time.Second, "break-glass audit lifecycle", func() bool {
			raw, err := os.ReadFile(auditFile.Name())
			if err != nil {
				t.Fatal(err)
			}
			var events []string
			for line := range strings.SplitSeq(string(raw), "\n") {
				var record struct {
					Message                                     string `json:"msg"`
					BreakGlass                                  bool
					Event, Request, Requester, Approver, Reason string
					DeniedBy, DenialReason                      string
					Nodes                                       []string
					ExpiresAt                                   *time.Time
				}
				if json.Unmarshal([]byte(line), &record) != nil || record.Message != "BREAK-GLASS" ||
					record.Request != client.ObjectKeyFromObject(request).String() {
					continue
				}
				if !record.BreakGlass || record.Requester != "jita/jita-requester" ||
					record.Reason != "incident recovery" || !slices.Equal(record.Nodes, nodes) ||
					(record.Event != "request.created" && record.Approver != approver) {
					t.Fatalf("incomplete audit line: %s", line)
				}
				switch record.Event {
				case "request.issued", "request.released", "request.expired":
					if record.ExpiresAt == nil || !record.ExpiresAt.Equal(request.Status.ExpiresAt.Time) {
						t.Fatalf("incorrect audit expiry: %s", line)
					}
				case "request.denied":
					if record.DeniedBy != denier || record.DenialReason != denialReason {
						t.Fatalf("incorrect audit denial: %s", line)
					}
				}
				events = append(events, record.Event)
			}
			return slices.Equal(events, wantEvents)
		})
	}
	for _, tc := range []struct {
		name        string
		authAge     time.Duration
		wantDenial  string
		missingPlan bool
		userDenial  bool
		endPhase    v1alpha1.Phase
	}{
		{name: "missing-auth", wantDenial: "sign-in within five minutes"},
		{name: "stale-auth", authAge: 5*time.Minute + time.Second, wantDenial: "sign-in within five minutes"},
		{name: "missing-plan", authAge: time.Minute, missingPlan: true, wantDenial: "confirmed plan"},
		{name: "approver-denial", userDenial: true},
		{name: "release", authAge: 5 * time.Minute, endPhase: v1alpha1.PhaseReleased},
		{name: "expiry", authAge: time.Minute, endPhase: v1alpha1.PhaseExpired},
	} {
		t.Run("break-glass-"+tc.name, func(t *testing.T) {
			request := &v1alpha1.AccessRequest{
				ObjectMeta: metav1.ObjectMeta{Name: "break-glass-" + tc.name, Namespace: "jita"},
				Spec: v1alpha1.AccessRequestSpec{
					Requester: testRequester, RequesterUID: string(reqSA.UID), Subject: testRequesterSubject(),
					Grant: breakGlass.Name, Target: "cp-1", Reason: "incident recovery",
				},
			}
			if tc.endPhase == v1alpha1.PhaseExpired {
				request.Spec.Duration = &metav1.Duration{Duration: 2 * time.Second}
			}
			if err := reqClient.Create(ctx, request); err != nil {
				t.Fatal(err)
			}
			key := client.ObjectKeyFromObject(request)
			waitUntil(t, 10*time.Second, "break-glass request pending with snapshot", func() bool {
				return adminClient.Get(ctx, key, request) == nil &&
					request.Status.Phase == v1alpha1.PhasePending && slices.Equal(request.Status.BreakGlassNodes, nodes)
			})
			plan, err := talosprovider.ResolveBreakGlass(request, effective)
			if err != nil {
				t.Fatal(err)
			}
			at := request.CreationTimestamp
			if tc.userDenial {
				request.Status.Phase = v1alpha1.PhaseDenied
				request.Status.Decision = &v1alpha1.Decision{By: "sso:sub-erin", Entry: "sso-erin", At: at, Reason: "not justified"}
				if err := webClient.Status().Update(ctx, request); err != nil {
					t.Fatal(err)
				}
				assertAudit(t, request, []string{"request.created", "request.denied"}, "", "sso:sub-erin", "not justified")
				return
			}
			if tc.endPhase == v1alpha1.PhaseReleased {
				cliApp := &cli.App{Config: aliceCfg, Stdin: strings.NewReader(""), Stdout: &bytes.Buffer{}, Stderr: &bytes.Buffer{}}
				cmd := cliApp.NewRootCommand()
				cmd.SetArgs([]string{"approve", request.Name, "--yes"})
				if err := cmd.ExecuteContext(ctx); err == nil || !strings.Contains(err.Error(), "requires fresh sign-in and confirmation through jita-web") {
					t.Fatalf("CLI approval did not stop at the local break-glass check: %v", err)
				}
				changed := request.DeepCopy()
				changed.Status.BreakGlassNodes = []string{"10.0.0.99"}
				if err := talosStatusClient.Status().Update(ctx, changed); err == nil || !strings.Contains(err.Error(), "status.breakGlassNodes is immutable") {
					t.Fatalf("provider endpoint rewrite did not hit the immutability rule: %v", err)
				}
				changed = request.DeepCopy()
				changed.Status.BreakGlass = false
				if err := talosStatusClient.Status().Update(ctx, changed); err == nil || !strings.Contains(err.Error(), "status.breakGlass cannot be cleared") {
					t.Fatalf("provider marker removal did not hit the immutability rule: %v", err)
				}
			}
			ap := v1alpha1.Approval{By: "sso:sub-erin", RecordedBy: webUser, Entry: "sso-erin", At: at,
				Claims: map[string]v1alpha1.ClaimRecord{"sub": matchedClaim("sub-erin")}, PlanDigest: plan.Digest}
			if tc.authAge != 0 {
				ap.Claims["auth_time"] = matchedClaim(at.Add(-tc.authAge).UTC().Format(time.RFC3339))
			}
			if tc.missingPlan {
				ap.PlanDigest = ""
			}
			// This catalog entry deliberately does not require maxAge. Even an
			// approval that passes admission must pass the Talos controller check.
			request.Status.Approvals = []v1alpha1.Approval{ap}
			if tc.endPhase == v1alpha1.PhaseReleased {
				changed := request.DeepCopy()
				changed.Status.BreakGlassNodes = []string{"10.0.0.99"}
				if err := webClient.Status().Update(ctx, changed); err == nil || !strings.Contains(err.Error(), "only a registered AccessProvider controller") {
					t.Fatalf("identity source endpoint rewrite did not hit the ownership rule: %v", err)
				}
			}
			if err := webClient.Status().Update(ctx, request); err != nil {
				t.Fatal(err)
			}
			if tc.wantDenial != "" {
				waitUntil(t, 10*time.Second, "break-glass approval rejected", func() bool {
					return adminClient.Get(ctx, key, request) == nil && request.Status.Phase == v1alpha1.PhaseDenied
				})
				cond := meta.FindStatusCondition(request.Status.Conditions, v1alpha1.ConditionGranted)
				if cond == nil || !strings.Contains(cond.Message, tc.wantDenial) || request.Status.Credential != nil {
					t.Fatalf("denied request did not reject approval before provisioning: %+v", request.Status)
				}
				assertAudit(t, request, []string{"request.created", "request.denied"}, ap.By, "jita controller", "ProviderValidationFailed")
				return
			}
			waitUntil(t, 10*time.Second, "break-glass credential published", func() bool {
				return adminClient.Get(ctx, key, request) == nil &&
					meta.IsStatusConditionTrue(request.Status.Conditions, v1alpha1.ConditionCredentialPublished)
			})
			ref := request.Status.Credential.SecretRef
			secretKey := types.NamespacedName{Namespace: ref.Namespace, Name: ref.Name}
			var secret corev1.Secret
			if err := unprivClient.Get(ctx, secretKey, &secret); err != nil {
				t.Fatal(err)
			}
			parsed, err := talosprovider.ParseTalosConfig(secret.Data[talosprovider.CredentialKey])
			if err != nil {
				t.Fatal(err)
			}
			if !slices.Equal(parsed.Cert.Subject.Organization, []string{talosprovider.RoleAdmin}) ||
				!slices.Equal(parsed.Endpoints, nodes) ||
				!parsed.Cert.NotAfter.Equal(request.Status.ExpiresAt.Time) ||
				parsed.Cert.NotAfter.Sub(parsed.Cert.NotBefore) != plan.Duration {
				t.Fatalf("unexpected roles, scope, or TTL: roles=%v endpoints=%v validity=%s",
					parsed.Cert.Subject.Organization, parsed.Endpoints, parsed.Cert.NotAfter.Sub(parsed.Cert.NotBefore))
			}
			endEvent := "request.released"
			if tc.endPhase == v1alpha1.PhaseExpired {
				endEvent = "request.expired"
				nowMu.Lock()
				fakeNow = request.Status.ExpiresAt.Add(time.Second)
				nowMu.Unlock()
			} else if err := reqClient.Patch(ctx, request, patch); err != nil {
				t.Fatal(err)
			}
			waitUntil(t, 10*time.Second, "break-glass grant ended and credential removed", func() bool {
				return adminClient.Get(ctx, key, request) == nil && request.Status.Phase == tc.endPhase &&
					apierrors.IsNotFound(adminClient.Get(ctx, secretKey, &corev1.Secret{}))
			})

			assertAudit(t, request, []string{"request.created", "request.approved", "request.issued", endEvent}, ap.By, "", "")
		})
	}
}
