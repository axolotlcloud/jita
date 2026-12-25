package controller

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"io"
	"log/slog"
	"math/big"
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
	"k8s.io/client-go/util/retry"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/config"
	metricsserver "sigs.k8s.io/controller-runtime/pkg/metrics/server"

	"github.com/axolotlcloud/jita/api/v1alpha1"
	"github.com/axolotlcloud/jita/internal/catalog"
	"github.com/axolotlcloud/jita/pkg/provider"
	k8sprovider "github.com/axolotlcloud/jita/pkg/provider/kubernetes"
	talosprovider "github.com/axolotlcloud/jita/pkg/provider/talos"
)

// TestTalosAutoApproveIntegration runs the admission policy, the shipped Talos
// provider RBAC, and the Talos provider controller against envtest to check
// automatic approval of a read-only grant end to end: who may record it, which
// grants and requests qualify, and that release, expiry, and catalog changes
// still end the grant.
func TestTalosAutoApproveIntegration(t *testing.T) {
	cfg, adminClient, scheme := startTestEnv(t)
	ctx := context.Background()

	reqUID := saUID(t, ctx, adminClient, testRequester)
	agentUID := saUID(t, ctx, adminClient, agentA)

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
	var talosAP v1alpha1.AccessProvider
	applyManifestYAML(t, ctx, adminClient, filepath.Join("..", "..", "deploy", "providers", "talos", "accessprovider.yaml"), &talosAP)
	talosAP.Spec.Target.Modes = []v1alpha1.TargetMode{v1alpha1.TargetRequired}
	if err := adminClient.Update(ctx, &talosAP); err != nil {
		t.Fatal(err)
	}
	applyPolicies(t, ctx, adminClient)
	waitForVAPActive(t, ctx, adminClient)

	nowMu := &sync.Mutex{}
	fakeNow := time.Now().UTC().Truncate(time.Second)
	nowFn := func() time.Time {
		nowMu.Lock()
		defer nowMu.Unlock()
		return fakeNow
	}
	createTalosCA(t, ctx, adminClient, nowFn())

	source := &v1alpha1.IdentitySource{
		ObjectMeta: metav1.ObjectMeta{Name: testSource},
		Spec:       v1alpha1.IdentitySourceSpec{ServiceAccount: v1alpha1.ServiceAccountReference{Namespace: "jita-system", Name: "jita-web"}},
	}
	if err := adminClient.Create(ctx, source); err != nil {
		t.Fatal(err)
	}
	reserved := &v1alpha1.IdentitySource{
		ObjectMeta: metav1.ObjectMeta{Name: catalog.SystemSource},
		Spec:       source.Spec,
	}
	if err := adminClient.Create(ctx, reserved); err == nil || !strings.Contains(err.Error(), "reserved source names") {
		t.Fatalf("IdentitySource named system = %v, want rejected as reserved", err)
	}

	const talosProviderUser = "system:serviceaccount:jita-system:jita-talos-provider"
	const ep = `"endpoints":{"cp-1":"10.0.0.11"}`
	readerCfg := `{"roles":["os:reader"],` + ep + `}`
	autoApprove := &v1alpha1.AutoApprovePolicy{
		MaxDuration: metav1.Duration{Duration: 30 * time.Minute},
		Subjects:    []string{"jita-requester"},
	}
	grant := func(name, cfgJSON string, auto bool) v1alpha1.CatalogGrant {
		g := v1alpha1.CatalogGrant{
			Name:            name,
			Provider:        talosprovider.ProviderName,
			Target:          v1alpha1.TargetRequired,
			DefaultDuration: metav1.Duration{Duration: 15 * time.Minute},
			MaxDuration:     metav1.Duration{Duration: time.Hour},
			Config:          &apiextensionsv1.JSON{Raw: []byte(cfgJSON)},
		}
		if auto {
			g.AutoApprove = autoApprove.DeepCopy()
		}
		return g
	}
	breakGlass := grant("talos-auto-break-glass", `{"breakGlass":true,"roles":["os:admin"],`+ep+`}`, true)
	breakGlass.Target = ""
	breakGlass.MaxDuration.Duration = 30 * time.Minute
	k8sView := v1alpha1.CatalogGrant{
		Name:            "k8s-auto-view",
		Provider:        k8sprovider.ProviderName,
		Target:          v1alpha1.TargetNone,
		DefaultDuration: metav1.Duration{Duration: 15 * time.Minute},
		MaxDuration:     metav1.Duration{Duration: time.Hour},
		AutoApprove:     &v1alpha1.AutoApprovePolicy{MaxDuration: metav1.Duration{Duration: 30 * time.Minute}},
		Config:          &apiextensionsv1.JSON{Raw: []byte(`{"clusterRole":"view"}`)},
	}
	ac := &v1alpha1.AccessCatalog{
		ObjectMeta: metav1.ObjectMeta{Name: v1alpha1.DefaultAccessCatalogName},
		Spec: v1alpha1.AccessCatalogSpec{
			Grants: []v1alpha1.CatalogGrant{
				grant("talos-auto-reader", readerCfg, true),
				grant("talos-reader-manual", readerCfg, false),
				grant("talos-auto-admin", `{"roles":["os:admin"],`+ep+`}`, true),
				grant("talos-auto-operator", `{"roles":["os:operator"],`+ep+`}`, true),
				grant("talos-auto-backup", `{"roles":["os:etcd:backup"],`+ep+`}`, true),
				grant("talos-auto-controller", `{"mode":"controller","operation":"Reboot",`+ep+`}`, true),
				breakGlass,
				k8sView,
			},
			Subjects: []v1alpha1.Subject{
				saSubjectEntry("jita-requester", testRequester),
				saSubjectEntry("agent-a", agentA),
			},
			Approvers: testApprovers(),
		},
	}
	if err := adminClient.Create(ctx, ac); err != nil {
		t.Fatalf("create AccessCatalog: %v", err)
	}

	// The catalog refuses an opt-in over 1h, over the grant's maxDuration, or
	// an approver entry using the reserved system source.
	t.Run("catalog schema limits autoApprove", func(t *testing.T) {
		for name, mutate := range map[string]func(*v1alpha1.AccessCatalog){
			"over 1h": func(c *v1alpha1.AccessCatalog) {
				c.Spec.Grants[0].MaxDuration.Duration = 2 * time.Hour
				c.Spec.Grants[0].AutoApprove.MaxDuration.Duration = 2 * time.Hour
			},
			"over maxDuration": func(c *v1alpha1.AccessCatalog) {
				c.Spec.Grants[0].MaxDuration.Duration = 20 * time.Minute
			},
			"system approver": func(c *v1alpha1.AccessCatalog) {
				c.Spec.Approvers = append(c.Spec.Approvers, v1alpha1.Approver{
					Name: "fake-auto", Source: catalog.SystemSource, Grants: []string{"*"}, Subjects: []string{"*"},
					When: []v1alpha1.ClaimCondition{{Claim: "sub", Values: []string{"jita:auto"}}},
				})
			},
		} {
			c := ac.DeepCopy()
			mutate(c)
			if err := adminClient.Update(ctx, c); err == nil {
				t.Errorf("%s: catalog update accepted, want rejected", name)
			}
		}
	})

	ctrlClient := impersonatedClient(t, cfg, scheme, testControllerUsername, "system:masters")
	setCatalogBindings(t, ctx, ctrlClient, map[string]v1alpha1.AccessProviderBinding{
		talosprovider.ProviderName: {Username: talosProviderUser, TargetModes: []v1alpha1.TargetMode{v1alpha1.TargetRequired}},
		k8sprovider.ProviderName:   {Username: testControllerUsername, TargetModes: []v1alpha1.TargetMode{v1alpha1.TargetRequired, v1alpha1.TargetNone}},
	}, map[string]string{testSource: webUsername})

	reqClient := impersonatedClientWithUID(t, cfg, scheme, testRequesterUsername, reqUID, "system:masters")
	agentClient := impersonatedClientWithUID(t, cfg, scheme, saUsername(agentA), agentUID, "system:masters")
	aliceClient := impersonatedClient(t, cfg, scheme, "alice", "system:masters")
	webClient := impersonatedClient(t, cfg, scheme, webUsername, "system:masters")
	talosClient := impersonatedClient(t, cfg, scheme, talosProviderUser,
		"system:serviceaccounts", "system:serviceaccounts:jita-system", "system:authenticated")
	unprivClient := impersonatedClient(t, cfg, scheme, testRequesterUsername,
		"system:serviceaccounts", "system:serviceaccounts:jita", "system:authenticated")

	newRequest := func(c client.Client, requester v1alpha1.ServiceAccountReference, uid, g, target string, d *metav1.Duration) *v1alpha1.AccessRequest {
		t.Helper()
		ar := &v1alpha1.AccessRequest{
			ObjectMeta: metav1.ObjectMeta{GenerateName: "auto-", Namespace: "jita"},
			Spec: v1alpha1.AccessRequestSpec{
				Requester: requester, RequesterUID: uid, Subject: subjectForRequester(requester),
				Grant: g, Target: target, Duration: d, Reason: "read node services",
			},
		}
		if requester == testRequester {
			ar.Spec.Subject = testRequesterSubject()
		}
		waitUntil(t, 10*time.Second, "admission sees the catalog bindings", func() bool {
			return c.Create(ctx, ar.DeepCopy(), client.DryRunAll) == nil
		})
		if err := c.Create(ctx, ar); err != nil {
			t.Fatalf("create request for %s: %v", g, err)
		}
		return ar
	}
	autoApproval := func(ar *v1alpha1.AccessRequest, recordedBy string) v1alpha1.Approval {
		return v1alpha1.Approval{
			By:         v1alpha1.AutoApproveBy,
			At:         metav1.NewTime(time.Now().UTC().Truncate(time.Second)),
			Entry:      v1alpha1.AutoApproveEntry,
			RecordedBy: recordedBy,
			Reason:     "read-only grant opts in to autoApprove",
			Claims: map[string]v1alpha1.ClaimRecord{
				catalog.AutoApproveClaimGrant:   {Matched: ar.Spec.Grant},
				catalog.AutoApproveClaimSubject: {Matched: ar.Spec.Subject.Entry},
			},
		}
	}
	setPending := func(c client.Client, ar *v1alpha1.AccessRequest) {
		t.Helper()
		ar.Status.Phase = v1alpha1.PhasePending
		if err := c.Status().Update(ctx, ar); err != nil {
			t.Fatalf("set Pending on %s: %v", ar.Name, err)
		}
	}
	tryApprove := func(c client.Client, ar *v1alpha1.AccessRequest, ap v1alpha1.Approval) error {
		cp := ar.DeepCopy()
		cp.Status.Approvals = append(cp.Status.Approvals, ap)
		return c.Status().Update(ctx, cp)
	}
	const forgedMsg = "only the grant's provider controller may record an automatic approval"

	// Admission checks run before any controller starts, so nothing races the
	// direct status writes.
	var seeded []*v1alpha1.AccessRequest
	t.Run("admission policy guards automatic approvals", func(t *testing.T) {
		eligible := newRequest(reqClient, testRequester, reqUID, "talos-auto-reader", "cp-1", nil)
		setPending(talosClient, eligible)
		seeded = append(seeded, eligible)

		for _, tc := range []struct {
			name   string
			writer client.Client
			ap     v1alpha1.Approval
			want   string
		}{
			{name: "requester", writer: reqClient, ap: autoApproval(eligible, testRequesterUsername), want: "requesters cannot write AccessRequest status"},
			{name: "requester impersonating the provider in recordedBy", writer: reqClient, ap: autoApproval(eligible, talosProviderUser), want: "requesters cannot write AccessRequest status"},
			{name: "Kubernetes approver", writer: aliceClient, ap: autoApproval(eligible, "alice"), want: forgedMsg},
			{name: "identity source", writer: webClient, ap: autoApproval(eligible, webUsername), want: forgedMsg},
			{name: "kubernetes provider controller", writer: ctrlClient, ap: autoApproval(eligible, testControllerUsername), want: forgedMsg},
			{name: "provider with another recordedBy", writer: talosClient, ap: autoApproval(eligible, "alice"), want: forgedMsg},
			{name: "provider with another entry", writer: talosClient, ap: func() v1alpha1.Approval {
				ap := autoApproval(eligible, talosProviderUser)
				ap.Entry = "alice"
				return ap
			}(), want: forgedMsg},
			{name: "provider with another subject claim", writer: talosClient, ap: func() v1alpha1.Approval {
				ap := autoApproval(eligible, talosProviderUser)
				ap.Claims[catalog.AutoApproveClaimSubject] = v1alpha1.ClaimRecord{Matched: "agent-a"}
				return ap
			}(), want: forgedMsg},
			{name: "provider without a reason", writer: talosClient, ap: func() v1alpha1.Approval { ap := autoApproval(eligible, talosProviderUser); ap.Reason = ""; return ap }(), want: forgedMsg},
			{name: "human approval with a reason", writer: aliceClient, ap: func() v1alpha1.Approval { ap := aliceApproval(time.Now()); ap.Reason = "looks automatic"; return ap }(), want: "only automatic approvals may set"},
		} {
			t.Run(tc.name, func(t *testing.T) {
				if err := tryApprove(tc.writer, eligible, tc.ap); err == nil || !strings.Contains(err.Error(), tc.want) {
					t.Fatalf("approval write = %v, want denied with %q", err, tc.want)
				}
			})
		}

		for _, tc := range []struct {
			name      string
			c         client.Client
			requester v1alpha1.ServiceAccountReference
			uid       string
			grant     string
			target    string
			duration  *metav1.Duration
		}{
			{name: "grant without opt-in", c: reqClient, requester: testRequester, uid: reqUID, grant: "talos-reader-manual", target: "cp-1"},
			{name: "duration over autoApprove.maxDuration", c: reqClient, requester: testRequester, uid: reqUID, grant: "talos-auto-reader", target: "cp-1", duration: dur(45 * time.Minute)},
			{name: "unlisted subject", c: agentClient, requester: agentA, uid: agentUID, grant: "talos-auto-reader", target: "cp-1"},
			{name: "os:admin", c: reqClient, requester: testRequester, uid: reqUID, grant: "talos-auto-admin", target: "cp-1"},
			{name: "os:operator", c: reqClient, requester: testRequester, uid: reqUID, grant: "talos-auto-operator", target: "cp-1"},
			{name: "os:etcd:backup", c: reqClient, requester: testRequester, uid: reqUID, grant: "talos-auto-backup", target: "cp-1"},
			{name: "controller mode", c: reqClient, requester: testRequester, uid: reqUID, grant: "talos-auto-controller", target: "tu@0b6f2a1e-8c37-4f43-9d55-0a7b1f2b3c4d"},
			{name: "break-glass", c: reqClient, requester: testRequester, uid: reqUID, grant: breakGlass.Name, target: "cp-1"},
		} {
			t.Run("provider on "+tc.name, func(t *testing.T) {
				ar := newRequest(tc.c, tc.requester, tc.uid, tc.grant, tc.target, tc.duration)
				setPending(talosClient, ar)
				seeded = append(seeded, ar)
				if err := tryApprove(talosClient, ar, autoApproval(ar, talosProviderUser)); err == nil || !strings.Contains(err.Error(), forgedMsg) {
					t.Fatalf("automatic approval = %v, want denied with %q", err, forgedMsg)
				}
			})
		}

		t.Run("kubernetes grant with opt-in", func(t *testing.T) {
			ar := newRequest(reqClient, testRequester, reqUID, k8sView.Name, "", nil)
			setPending(ctrlClient, ar)
			seeded = append(seeded, ar)
			if err := tryApprove(ctrlClient, ar, autoApproval(ar, testControllerUsername)); err == nil || !strings.Contains(err.Error(), forgedMsg) {
				t.Fatalf("automatic approval = %v, want denied with %q", err, forgedMsg)
			}
		})

		t.Run("provider on an eligible request", func(t *testing.T) {
			if err := tryApprove(talosClient, eligible, autoApproval(eligible, talosProviderUser)); err != nil {
				t.Fatalf("automatic approval by the Talos provider = %v, want allowed", err)
			}
		})
	})
	for _, ar := range seeded {
		if err := adminClient.Delete(ctx, ar); err != nil && !apierrors.IsNotFound(err) {
			t.Fatalf("delete seeded request %s: %v", ar.Name, err)
		}
	}

	tp := talosprovider.New(talosprovider.Options{CredentialNamespaces: []string{"jita"}, Clock: nowFn})
	skipNameValidation := true
	talosCfg := rest.CopyConfig(cfg)
	talosCfg.Impersonate = rest.ImpersonationConfig{
		UserName: talosProviderUser,
		Groups:   []string{"system:serviceaccounts", "system:serviceaccounts:jita-system", "system:authenticated"},
	}
	mgr, err := ctrl.NewManager(talosCfg, ctrl.Options{
		Logger:                 logr.FromSlogHandler(slog.NewJSONHandler(io.Discard, nil)),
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

	t.Run("AccessProvider status reports the opt-in", func(t *testing.T) {
		want := map[string]string{
			"talos-auto-reader":     "",
			"talos-auto-admin":      "os:admin",
			"talos-auto-operator":   "os:operator",
			"talos-auto-backup":     "os:etcd:backup",
			"talos-auto-controller": `mode "controller"`,
			breakGlass.Name:         "BREAK-GLASS",
		}
		var last []v1alpha1.GrantValidationStatus
		deadline := time.Now().Add(15 * time.Second)
		for {
			var got v1alpha1.AccessProvider
			if err := adminClient.Get(ctx, types.NamespacedName{Name: talosprovider.ProviderName}, &got); err != nil {
				t.Fatal(err)
			}
			last = got.Status.Grants
			ok := len(last) == len(ac.Spec.Grants)-1
			for _, g := range last {
				cond := meta.FindStatusCondition(g.Conditions, v1alpha1.ConditionAutoApprove)
				msg, opted := want[g.Name]
				switch {
				case !opted:
					ok = ok && cond == nil
				case msg == "":
					ok = ok && cond != nil && cond.Status == metav1.ConditionTrue && cond.Reason == "AutoApproveAccepted"
				default:
					ok = ok && cond != nil && cond.Status == metav1.ConditionFalse && cond.Reason == "AutoApproveRefused" &&
						strings.Contains(cond.Message, "autoApprove refused") && strings.Contains(cond.Message, msg)
				}
			}
			if ok {
				return
			}
			if time.Now().After(deadline) {
				t.Fatalf("AccessProvider grant status = %+v", last)
			}
			time.Sleep(100 * time.Millisecond)
		}
	})

	get := func(ar *v1alpha1.AccessRequest) *v1alpha1.AccessRequest {
		if err := adminClient.Get(ctx, client.ObjectKeyFromObject(ar), ar); err != nil {
			t.Fatalf("get %s: %v", ar.Name, err)
		}
		return ar
	}
	waitPhase := func(ar *v1alpha1.AccessRequest, phase v1alpha1.Phase) {
		t.Helper()
		waitUntil(t, 15*time.Second, string(phase)+" "+ar.Spec.Grant, func() bool {
			return get(ar).Status.Phase == phase
		})
	}
	credentialGone := func(ar *v1alpha1.AccessRequest) func() bool {
		key := types.NamespacedName{Namespace: ar.Status.Credential.SecretRef.Namespace, Name: ar.Status.Credential.SecretRef.Name}
		return func() bool {
			for _, obj := range []client.Object{&corev1.Secret{}, &rbacv1.Role{}, &rbacv1.RoleBinding{}} {
				if err := adminClient.Get(ctx, key, obj); !apierrors.IsNotFound(err) {
					return false
				}
			}
			return apierrors.IsForbidden(unprivClient.Get(ctx, key, &corev1.Secret{}))
		}
	}
	checkAutoApproved := func(ar *v1alpha1.AccessRequest, want time.Duration) {
		t.Helper()
		if len(ar.Status.Approvals) != 1 {
			t.Fatalf("approvals = %+v, want one automatic approval", ar.Status.Approvals)
		}
		ap := ar.Status.Approvals[0]
		if ap.By != v1alpha1.AutoApproveBy || ap.RecordedBy != talosProviderUser || ap.Entry != v1alpha1.AutoApproveEntry ||
			!strings.Contains(ap.Reason, "autoApprove") || !catalog.AutoApprovalClaimsMatch(ap, ar.Spec) {
			t.Fatalf("automatic approval = %+v", ap)
		}
		if ar.Status.ApprovedAt == nil || ar.Status.GrantedAt == nil || ar.Status.ExpiresAt == nil ||
			ar.Status.ExpiresAt.Sub(ar.Status.GrantedAt.Time) != want {
			t.Fatalf("status times = approved %v granted %v expires %v, want a %s grant", ar.Status.ApprovedAt, ar.Status.GrantedAt, ar.Status.ExpiresAt, want)
		}
	}

	t.Run("approves, grants, and releases an eligible request", func(t *testing.T) {
		ar := newRequest(reqClient, testRequester, reqUID, "talos-auto-reader", "cp-1", nil)
		waitPhase(ar, v1alpha1.PhaseGranted)
		checkAutoApproved(ar, 15*time.Minute)
		key := types.NamespacedName{Namespace: ar.Status.Credential.SecretRef.Namespace, Name: ar.Status.Credential.SecretRef.Name}
		var sec corev1.Secret
		waitUntil(t, 10*time.Second, "requester reads the talosconfig", func() bool {
			return unprivClient.Get(ctx, key, &sec) == nil
		})
		parsed, err := talosprovider.ParseTalosConfig(sec.Data[talosprovider.CredentialKey])
		if err != nil {
			t.Fatal(err)
		}
		if !slices.Equal(parsed.Cert.Subject.Organization, []string{talosprovider.RoleReader}) {
			t.Fatalf("cert roles = %v, want [os:reader]", parsed.Cert.Subject.Organization)
		}
		if err := reqClient.Patch(ctx, ar, client.RawPatch(types.MergePatchType, []byte(`{"spec":{"released":true}}`))); err != nil {
			t.Fatalf("release: %v", err)
		}
		waitPhase(ar, v1alpha1.PhaseReleased)
		waitUntil(t, 10*time.Second, "credential removed after release", credentialGone(ar))
	})

	stillPending := func(ar *v1alpha1.AccessRequest) {
		t.Helper()
		waitPhase(ar, v1alpha1.PhasePending)
		time.Sleep(2 * time.Second)
		if got := get(ar); got.Status.Phase != v1alpha1.PhasePending || len(got.Status.Approvals) != 0 {
			t.Fatalf("%s: phase %s with approvals %+v, want Pending without approvals", ar.Spec.Grant, got.Status.Phase, got.Status.Approvals)
		}
	}

	t.Run("caps duration and leaves longer requests to a human", func(t *testing.T) {
		ar := newRequest(reqClient, testRequester, reqUID, "talos-auto-reader", "cp-1", dur(45*time.Minute))
		stillPending(ar)
		if err := tryApprove(aliceClient, ar, aliceApproval(nowFn())); err != nil {
			t.Fatalf("human approval: %v", err)
		}
		waitPhase(ar, v1alpha1.PhaseGranted)
		if len(ar.Status.Approvals) != 1 || ar.Status.Approvals[0].By != "kubernetes:alice" ||
			ar.Status.ExpiresAt.Sub(ar.Status.GrantedAt.Time) != 45*time.Minute {
			t.Fatalf("human-approved request status = %+v", ar.Status)
		}
		if err := reqClient.Patch(ctx, ar, client.RawPatch(types.MergePatchType, []byte(`{"spec":{"released":true}}`))); err != nil {
			t.Fatalf("release: %v", err)
		}
		waitPhase(ar, v1alpha1.PhaseReleased)

		capped := newRequest(reqClient, testRequester, reqUID, "talos-auto-reader", "cp-1", dur(30*time.Minute))
		waitPhase(capped, v1alpha1.PhaseGranted)
		checkAutoApproved(capped, 30*time.Minute)
		if err := reqClient.Patch(ctx, capped, client.RawPatch(types.MergePatchType, []byte(`{"spec":{"released":true}}`))); err != nil {
			t.Fatalf("release: %v", err)
		}
		waitPhase(capped, v1alpha1.PhaseReleased)
	})

	t.Run("leaves unlisted subjects and grants without opt-in to a human", func(t *testing.T) {
		stillPending(newRequest(agentClient, agentA, agentUID, "talos-auto-reader", "cp-1", nil))
		stillPending(newRequest(reqClient, testRequester, reqUID, "talos-reader-manual", "cp-1", nil))
	})

	t.Run("never approves refused grants", func(t *testing.T) {
		for _, g := range []string{"talos-auto-admin", "talos-auto-operator", "talos-auto-backup"} {
			ar := newRequest(reqClient, testRequester, reqUID, g, "cp-1", nil)
			waitPhase(ar, v1alpha1.PhaseDenied)
			if len(ar.Status.Approvals) != 0 || ar.Status.Credential != nil {
				t.Fatalf("%s: status = %+v, want denied without approvals", g, ar.Status)
			}
		}
	})

	t.Run("expires an automatically approved grant", func(t *testing.T) {
		ar := newRequest(reqClient, testRequester, reqUID, "talos-auto-reader", "cp-1", dur(2*time.Second))
		waitPhase(ar, v1alpha1.PhaseGranted)
		checkAutoApproved(ar, 2*time.Second)
		key := types.NamespacedName{Namespace: ar.Status.Credential.SecretRef.Namespace, Name: ar.Status.Credential.SecretRef.Name}
		waitUntil(t, 10*time.Second, "requester reads the talosconfig", func() bool {
			return unprivClient.Get(ctx, key, &corev1.Secret{}) == nil
		})
		nowMu.Lock()
		fakeNow = fakeNow.Add(10 * time.Second)
		nowMu.Unlock()
		waitPhase(ar, v1alpha1.PhaseExpired)
		waitUntil(t, 10*time.Second, "credential removed after expiry", credentialGone(ar))
	})

	t.Run("revokes when the catalog withdraws the opt-in", func(t *testing.T) {
		ar := newRequest(reqClient, testRequester, reqUID, "talos-auto-reader", "cp-1", nil)
		waitPhase(ar, v1alpha1.PhaseGranted)
		checkAutoApproved(ar, 15*time.Minute)
		err := retry.RetryOnConflict(retry.DefaultRetry, func() error {
			if err := adminClient.Get(ctx, client.ObjectKeyFromObject(ac), ac); err != nil {
				return err
			}
			ac.Spec.Grants[0].AutoApprove = nil
			return adminClient.Update(ctx, ac)
		})
		if err != nil {
			t.Fatalf("withdraw opt-in: %v", err)
		}
		waitPhase(ar, v1alpha1.PhaseRevoked)
		cond := meta.FindStatusCondition(ar.Status.Conditions, v1alpha1.ConditionGranted)
		if cond == nil || cond.Reason != ReasonAutoApprovalInvalid || !strings.Contains(cond.Message, "does not opt in") {
			t.Fatalf("revoked condition = %+v", cond)
		}
		waitUntil(t, 10*time.Second, "credential removed after revocation", credentialGone(ar))
	})
}

func createTalosCA(t *testing.T, ctx context.Context, c client.Client, now time.Time) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "jita-talos-ca"},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, pub, priv)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	if err := c.Create(ctx, &corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{Name: talosprovider.DefaultCASecretName, Namespace: talosprovider.DefaultCASecretNamespace},
		Type:       corev1.SecretTypeTLS,
		Data: map[string][]byte{
			corev1.TLSCertKey:       pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}),
			corev1.TLSPrivateKeyKey: pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER}),
		},
	}); err != nil {
		t.Fatalf("create Talos CA secret: %v", err)
	}
}
