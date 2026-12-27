package controller

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"fmt"
	"io"
	"log/slog"
	"math/big"
	"net"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/go-logr/logr"
	machine "github.com/siderolabs/talos/pkg/machinery/api/machine"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/peer"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/types/known/emptypb"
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
	applyPolicies(t, ctx, adminClient)
	waitForVAPActive(t, ctx, adminClient)

	nowMu := &sync.Mutex{}
	fakeNow := time.Now().UTC().Truncate(time.Second)
	nowFn := func() time.Time {
		nowMu.Lock()
		defer nowMu.Unlock()
		return fakeNow
	}
	ca := createTalosCA(t, ctx, adminClient, nowFn())
	first, _ := startTalosReaderProbe(t, ca, "127.0.0.1")
	second, probe := startTalosReaderProbe(t, ca, "127.0.0.2")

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
	probeEndpoints := fmt.Sprintf(`"endpoints":{"cp-1":%q,"cp-2":%q}`, first, second)
	readerCfg := `{"roles":["os:reader"],` + probeEndpoints + `}`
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
	clusterGrant := func(name, config string) v1alpha1.CatalogGrant {
		g := grant(name, config, true)
		g.Target = v1alpha1.TargetNone
		return g
	}
	breakGlass := grant("talos-auto-break-glass", `{"breakGlass":true,"roles":["os:admin"],`+ep+`}`, true)
	breakGlass.MaxDuration.Duration = 30 * time.Minute
	configPatchCfg := `{"mode":"controller","operation":"ConfigPatch",` + ep + `,"configPatch":{"allowedEdits":[{"path":"/cluster/scheduler/extraArgs/v","valuePattern":"^[0-4]$"}]}}`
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
				clusterGrant("talos-auto-reader", readerCfg),
				grant("talos-reader-manual", readerCfg, false),
				grant("talos-auto-per-node", readerCfg, true),
				grant("talos-auto-admin", `{"roles":["os:admin"],`+ep+`}`, true),
				grant("talos-auto-operator", `{"roles":["os:operator"],`+ep+`}`, true),
				grant("talos-auto-backup", `{"roles":["os:etcd:backup"],`+ep+`}`, true),
				grant("talos-auto-controller", `{"mode":"controller","operation":"Reboot",`+ep+`}`, true),
				grant("talos-auto-clear-fence", `{"mode":"controller","operation":"ClearFence",`+ep+`}`, true),
				grant("talos-auto-rollback", `{"mode":"controller","operation":"Rollback",`+ep+`}`, true),
				grant("talos-auto-node-maintenance", `{"mode":"controller","operation":"NodeMaintenance",`+ep+`,"maintenance":{"prometheus":{}},"nodeMaintenance":{"allowedActions":["Reboot"]}}`, true),
				grant("talos-auto-config-patch", configPatchCfg, true),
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
	invalidConfigs := []struct {
		name, raw, msg string
		accepted       metav1.ConditionStatus
	}{
		{"empty-mode", `{"mode":"","roles":["os:reader"],` + probeEndpoints + `}`, "grant must use cert mode", metav1.ConditionTrue},
		{"mode-alias", `{"Mode":"cert","roles":["os:reader"],` + probeEndpoints + `}`, "unsupported, null, or duplicate key", metav1.ConditionTrue},
		{"role-alias", `{"Roles":["os:reader"],` + probeEndpoints + `}`, "unsupported, null, or duplicate key", metav1.ConditionTrue},
		{"conflicting-mode", `{"Mode":"controller","mode":"cert","roles":["os:reader"],` + probeEndpoints + `}`, "unsupported, null, or duplicate key", metav1.ConditionTrue},
		{"unknown-field", `{"roles":["os:reader"],"extra":false,` + probeEndpoints + `}`, "grant configuration is invalid", metav1.ConditionFalse},
	}
	for _, invalid := range invalidConfigs {
		ac.Spec.Grants = append(ac.Spec.Grants, clusterGrant(invalid.name, invalid.raw))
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
		talosprovider.ProviderName: {Username: talosProviderUser, TargetModes: []v1alpha1.TargetMode{v1alpha1.TargetRequired, v1alpha1.TargetNone}},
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
		g, _ := catalog.FindGrant(ac, ar.Spec.Grant)
		return v1alpha1.Approval{
			By:         v1alpha1.AutoApproveBy,
			At:         metav1.NewTime(time.Now().UTC().Truncate(time.Second)),
			Entry:      v1alpha1.AutoApproveEntry,
			RecordedBy: recordedBy,
			Reason:     "read-only grant opts in to autoApprove",
			Automatic: &v1alpha1.AutomaticApprovalBinding{
				RequestUID: string(ar.UID), Duration: metav1.Duration{Duration: catalog.EffectiveDuration(ar.Spec, g)},
				GrantDigest: "sha256:" + strings.Repeat("a", 64),
			},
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
		eligible := newRequest(reqClient, testRequester, reqUID, "talos-auto-reader", "", nil)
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
			{name: "provider with another UID", writer: talosClient, ap: func() v1alpha1.Approval {
				ap := autoApproval(eligible, talosProviderUser)
				ap.Automatic.RequestUID = "another-request"
				return ap
			}(), want: forgedMsg},
			{name: "provider with another duration", writer: talosClient, ap: func() v1alpha1.Approval {
				ap := autoApproval(eligible, talosProviderUser)
				ap.Automatic.Duration.Duration = 10 * time.Minute
				return ap
			}(), want: forgedMsg},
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
			{name: "duration over autoApprove.maxDuration", c: reqClient, requester: testRequester, uid: reqUID, grant: "talos-auto-reader", duration: dur(45 * time.Minute)},
			{name: "unlisted subject", c: agentClient, requester: agentA, uid: agentUID, grant: "talos-auto-reader"},
			{name: "per-node reader", c: reqClient, requester: testRequester, uid: reqUID, grant: "talos-auto-per-node", target: "cp-1"},
			{name: "os:admin", c: reqClient, requester: testRequester, uid: reqUID, grant: "talos-auto-admin", target: "cp-1"},
			{name: "os:operator", c: reqClient, requester: testRequester, uid: reqUID, grant: "talos-auto-operator", target: "cp-1"},
			{name: "os:etcd:backup", c: reqClient, requester: testRequester, uid: reqUID, grant: "talos-auto-backup", target: "cp-1"},
			{name: "controller mode", c: reqClient, requester: testRequester, uid: reqUID, grant: "talos-auto-controller", target: "tu@0b6f2a1e-8c37-4f43-9d55-0a7b1f2b3c4d"},
			{name: "node maintenance", c: reqClient, requester: testRequester, uid: reqUID, grant: "talos-auto-node-maintenance", target: "tu@0b6f2a1e-8c37-4f43-9d55-0a7b1f2b3c4d"},
			{name: "config patch", c: reqClient, requester: testRequester, uid: reqUID, grant: "talos-auto-config-patch", target: "tu@0b6f2a1e-8c37-4f43-9d55-0a7b1f2b3c4d"},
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

		for _, invalid := range invalidConfigs {
			t.Run(invalid.name, func(t *testing.T) {
				ar := newRequest(reqClient, testRequester, reqUID, invalid.name, "", nil)
				setPending(talosClient, ar)
				seeded = append(seeded, ar)
				if err := tryApprove(talosClient, ar, autoApproval(ar, talosProviderUser)); err == nil || !strings.Contains(err.Error(), forgedMsg) {
					t.Fatalf("automatic approval = %v, want denied with %q", err, forgedMsg)
				}
			})
		}

		for _, name := range []string{"talos-auto-clear-fence", "talos-auto-rollback"} {
			t.Run(name, func(t *testing.T) {
				const uid = "0b6f2a1e-8c37-4f43-9d55-0a7b1f2b3c4d"
				ar := newRequest(reqClient, testRequester, reqUID, name, "tu@"+uid, nil)
				setPending(talosClient, ar)
				seeded = append(seeded, ar)
				if err := tryApprove(talosClient, ar, autoApproval(ar, talosProviderUser)); err == nil || !strings.Contains(err.Error(), forgedMsg) {
					t.Fatalf("automatic approval without plan = %v, want denied", err)
				}
				ar.Status.Plan = &v1alpha1.AccessRequestPlan{
					TargetUID: uid, Revision: "revision-1", Digest: "sha256:" + strings.Repeat("b", 64),
					GatheredAt: metav1.NewTime(nowFn()), ValidUntil: metav1.NewTime(nowFn().Add(10 * time.Minute)),
				}
				if err := talosClient.Status().Update(ctx, ar); err != nil {
					t.Fatalf("publish plan fixture: %v", err)
				}
				ap := autoApproval(ar, talosProviderUser)
				ap.PlanDigest, ap.PlanRevision = ar.Status.Plan.Digest, ar.Status.Plan.Revision
				if err := tryApprove(talosClient, ar, ap); err == nil || !strings.Contains(err.Error(), forgedMsg) {
					t.Fatalf("automatic approval with plan = %v, want denied", err)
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
			if err := talosClient.Get(ctx, client.ObjectKeyFromObject(eligible), eligible); err != nil {
				t.Fatal(err)
			}
			if err := tryApprove(aliceClient, eligible, aliceApproval(nowFn())); err == nil || !strings.Contains(err.Error(), "after an automatic approval") {
				t.Fatalf("racing human append = %v, want refused", err)
			}
			decideAs("kubernetes:alice", v1alpha1.PhaseDenied, "manual denial")(eligible)
			if err := aliceClient.Status().Update(ctx, eligible); err != nil {
				t.Fatalf("human denial after automatic record: %v", err)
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
		type statusWant struct {
			accepted   metav1.ConditionStatus
			autoStatus metav1.ConditionStatus
			autoMsg    string
		}
		want := map[string]statusWant{
			"talos-auto-reader":           {metav1.ConditionTrue, metav1.ConditionTrue, ""},
			"talos-reader-manual":         {metav1.ConditionTrue, "", ""},
			"talos-auto-per-node":         {metav1.ConditionTrue, metav1.ConditionFalse, "target: None"},
			"talos-auto-admin":            {metav1.ConditionFalse, metav1.ConditionFalse, "grant configuration is invalid"},
			"talos-auto-operator":         {metav1.ConditionFalse, metav1.ConditionFalse, "grant configuration is invalid"},
			"talos-auto-backup":           {metav1.ConditionFalse, metav1.ConditionFalse, "grant configuration is invalid"},
			"talos-auto-controller":       {metav1.ConditionTrue, metav1.ConditionFalse, "grant must use cert mode"},
			"talos-auto-clear-fence":      {metav1.ConditionTrue, metav1.ConditionFalse, "grant must use cert mode"},
			"talos-auto-rollback":         {metav1.ConditionTrue, metav1.ConditionFalse, "grant must use cert mode"},
			"talos-auto-node-maintenance": {metav1.ConditionTrue, metav1.ConditionFalse, "grant must use cert mode"},
			"talos-auto-config-patch":     {metav1.ConditionTrue, metav1.ConditionFalse, "grant must use cert mode"},
			breakGlass.Name:               {metav1.ConditionTrue, metav1.ConditionFalse, "break-glass grants are not read-only"},
		}
		for _, invalid := range invalidConfigs {
			want[invalid.name] = statusWant{invalid.accepted, metav1.ConditionFalse, invalid.msg}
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
				w, known := want[g.Name]
				if !known {
					ok = false
					continue
				}
				accepted := meta.FindStatusCondition(g.Conditions, v1alpha1.ConditionAccepted)
				ok = ok && accepted != nil && accepted.Status == w.accepted
				cond := meta.FindStatusCondition(g.Conditions, v1alpha1.ConditionAutoApprove)
				switch w.autoStatus {
				case "":
					ok = ok && cond == nil
				case metav1.ConditionTrue:
					ok = ok && cond != nil && cond.Status == metav1.ConditionTrue && cond.Reason == "AutoApproveAccepted"
				default:
					ok = ok && cond != nil && cond.Status == metav1.ConditionFalse && cond.Reason == "AutoApproveRefused" &&
						strings.Contains(cond.Message, "autoApprove refused") && strings.Contains(cond.Message, w.autoMsg)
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
			!strings.Contains(ap.Reason, "autoApprove") || !catalog.AutoApprovalClaimsMatch(ap, ar.Spec) ||
			ap.Automatic == nil || ap.Automatic.RequestUID != string(ar.UID) || ap.Automatic.Duration.Duration != want {
			t.Fatalf("automatic approval = %+v", ap)
		}
		if ar.Status.ApprovedAt == nil || ar.Status.GrantedAt == nil || ar.Status.ExpiresAt == nil ||
			ar.Status.ExpiresAt.Sub(ar.Status.GrantedAt.Time) != want {
			t.Fatalf("status times = approved %v granted %v expires %v, want a %s grant", ar.Status.ApprovedAt, ar.Status.GrantedAt, ar.Status.ExpiresAt, want)
		}
	}

	waitPublished := func(ar *v1alpha1.AccessRequest) corev1.Secret {
		t.Helper()
		key := types.NamespacedName{Namespace: ar.Status.Credential.SecretRef.Namespace, Name: ar.Status.Credential.SecretRef.Name}
		var sec corev1.Secret
		waitUntil(t, 10*time.Second, "requester reads the talosconfig", func() bool {
			return unprivClient.Get(ctx, key, &sec) == nil
		})
		return sec
	}
	t.Run("approves, grants, and releases an eligible request", func(t *testing.T) {
		ar := newRequest(reqClient, testRequester, reqUID, "talos-auto-reader", "", nil)
		waitPhase(ar, v1alpha1.PhaseGranted)
		checkAutoApproved(ar, 15*time.Minute)
		sec := waitPublished(ar)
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

	t.Run("a prior successful proof cannot hide a failed forwarded probe", func(t *testing.T) {
		probe.allowForwarded.Store(true)
		t.Cleanup(func() { probe.allowForwarded.Store(false) })
		ar := newRequest(reqClient, testRequester, reqUID, "talos-auto-reader", "", nil)
		stillPending(ar)
		if err := tryApprove(aliceClient, ar, aliceApproval(nowFn())); err != nil {
			t.Fatalf("human approval while automatic proof fails: %v", err)
		}
		waitPhase(ar, v1alpha1.PhaseGranted)
		waitPublished(ar)
		if err := reqClient.Patch(ctx, ar, client.RawPatch(types.MergePatchType, []byte(`{"spec":{"released":true}}`))); err != nil {
			t.Fatalf("release: %v", err)
		}
		waitPhase(ar, v1alpha1.PhaseReleased)
	})

	t.Run("caps duration and leaves longer requests to a human", func(t *testing.T) {
		ar := newRequest(reqClient, testRequester, reqUID, "talos-auto-reader", "", dur(45*time.Minute))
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

		capped := newRequest(reqClient, testRequester, reqUID, "talos-auto-reader", "", dur(30*time.Minute))
		waitPhase(capped, v1alpha1.PhaseGranted)
		checkAutoApproved(capped, 30*time.Minute)
		if err := reqClient.Patch(ctx, capped, client.RawPatch(types.MergePatchType, []byte(`{"spec":{"released":true}}`))); err != nil {
			t.Fatalf("release: %v", err)
		}
		waitPhase(capped, v1alpha1.PhaseReleased)
	})

	t.Run("leaves unlisted subjects and grants without opt-in to a human", func(t *testing.T) {
		stillPending(newRequest(agentClient, agentA, agentUID, "talos-auto-reader", "", nil))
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
		ar := newRequest(reqClient, testRequester, reqUID, "talos-auto-per-node", "cp-1", nil)
		stillPending(ar)
		if len(ar.Status.Approvals) != 0 || ar.Status.Credential != nil {
			t.Fatalf("talos-auto-per-node: status = %+v, want pending without approvals", ar.Status)
		}
	})

	t.Run("expires an automatically approved grant", func(t *testing.T) {
		ar := newRequest(reqClient, testRequester, reqUID, "talos-auto-reader", "", dur(2*time.Second))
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

	editReader := func(t *testing.T, edit func(*v1alpha1.CatalogGrant)) {
		t.Helper()
		if err := retry.RetryOnConflict(retry.DefaultRetry, func() error {
			if err := adminClient.Get(ctx, client.ObjectKeyFromObject(ac), ac); err != nil {
				return err
			}
			edit(&ac.Spec.Grants[0])
			return adminClient.Update(ctx, ac)
		}); err != nil {
			t.Fatalf("edit reader grant: %v", err)
		}
	}
	t.Run("lowering the default and cap revokes the existing published window", func(t *testing.T) {
		ar := newRequest(reqClient, testRequester, reqUID, "talos-auto-reader", "", nil)
		waitPhase(ar, v1alpha1.PhaseGranted)
		waitPublished(ar)
		editReader(t, func(g *v1alpha1.CatalogGrant) {
			g.DefaultDuration.Duration = 5 * time.Minute
			g.AutoApprove.MaxDuration.Duration = 5 * time.Minute
		})
		waitPhase(ar, v1alpha1.PhaseRevoked)
		cond := meta.FindStatusCondition(ar.Status.Conditions, v1alpha1.ConditionGranted)
		if cond == nil || cond.Reason != ReasonAutoApprovalInvalid || !strings.Contains(cond.Message, "automatic approval window") {
			t.Fatalf("revoked condition = %+v", cond)
		}
		waitUntil(t, 10*time.Second, "over-cap credential removed", credentialGone(ar))
		editReader(t, func(g *v1alpha1.CatalogGrant) {
			g.DefaultDuration.Duration = 15 * time.Minute
			g.AutoApprove.MaxDuration.Duration = 30 * time.Minute
		})
	})

	t.Run("withdraw the opt-in and drain before downgrade", func(t *testing.T) {
		ar := newRequest(reqClient, testRequester, reqUID, "talos-auto-reader", "", nil)
		waitPhase(ar, v1alpha1.PhaseGranted)
		waitPublished(ar)
		err := retry.RetryOnConflict(retry.DefaultRetry, func() error {
			oldProviderWrite := get(ar).DeepCopy()
			oldProviderWrite.Status.Approvals[0].Reason = ""
			oldProviderWrite.Status.Approvals[0].Automatic = nil
			return talosClient.Status().Update(ctx, oldProviderWrite)
		})
		if err == nil || !strings.Contains(err.Error(), "cannot edit or remove prior approvals") {
			t.Fatalf("old typed status update = %v, want immutable approval refusal", err)
		}
		editReader(t, func(g *v1alpha1.CatalogGrant) { g.AutoApprove = nil })
		waitPhase(ar, v1alpha1.PhaseRevoked)
		cond := meta.FindStatusCondition(ar.Status.Conditions, v1alpha1.ConditionGranted)
		if cond == nil || cond.Reason != ReasonAutoApprovalInvalid || !strings.Contains(cond.Message, "does not opt in") {
			t.Fatalf("revoked condition = %+v", cond)
		}
		waitUntil(t, 10*time.Second, "credential removed after revocation", credentialGone(ar))
		stillPending(newRequest(reqClient, testRequester, reqUID, "talos-auto-reader", "", nil))
	})
}

func createTalosCA(t *testing.T, ctx context.Context, c client.Client, now time.Time) *talosprovider.CASigner {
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
	secret := &corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{Name: talosprovider.DefaultCASecretName, Namespace: talosprovider.DefaultCASecretNamespace},
		Type:       corev1.SecretTypeTLS,
		Data: map[string][]byte{
			corev1.TLSCertKey:       pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}),
			corev1.TLSPrivateKeyKey: pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER}),
		},
	}
	if err := c.Create(ctx, secret); err != nil {
		t.Fatalf("create Talos CA secret: %v", err)
	}
	ca, err := talosprovider.ParseCASecret(secret)
	if err != nil {
		t.Fatal(err)
	}
	return ca
}

type talosReaderProbeServer struct {
	machine.UnimplementedMachineServiceServer
	allowForwarded atomic.Bool
}

func (*talosReaderProbeServer) Version(ctx context.Context, _ *emptypb.Empty) (*machine.VersionResponse, error) {
	p, _ := peer.FromContext(ctx)
	cert := p.AuthInfo.(credentials.TLSInfo).State.PeerCertificates[0]
	if !slices.Equal(cert.Subject.Organization, []string{talosprovider.RoleReader}) {
		return nil, status.Error(codes.PermissionDenied, "probe must use the reader role")
	}
	return &machine.VersionResponse{Messages: []*machine.Version{{
		Version: &machine.VersionInfo{Tag: "v1.11.6"}, Features: &machine.FeaturesInfo{Rbac: true},
	}}}, nil
}

func (s *talosReaderProbeServer) ApplyConfiguration(ctx context.Context, req *machine.ApplyConfigurationRequest) (*machine.ApplyConfigurationResponse, error) {
	if req.GetMode() != machine.ApplyConfigurationRequest_TRY || !req.GetDryRun() || string(req.GetData()) != "[" {
		return nil, status.Error(codes.FailedPrecondition, "probe must not make changes")
	}
	if s.allowForwarded.Load() && slices.Contains(metadata.ValueFromIncomingContext(ctx, "node"), "127.0.0.1") {
		return nil, status.Error(codes.InvalidArgument, "configuration parser reached on this forwarding path")
	}
	return nil, status.Error(codes.PermissionDenied, "not authorized")
}

func startTalosReaderProbe(t *testing.T, ca *talosprovider.CASigner, ip string) (string, *talosReaderProbeServer) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(2), NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour),
		IPAddresses: []net.IP{net.ParseIP(ip)}, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, ca.Cert, pub, ca.Signer)
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	roots.AddCert(ca.Cert)
	srv := grpc.NewServer(grpc.Creds(credentials.NewTLS(&tls.Config{
		MinVersion: tls.VersionTLS13, ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: roots,
		Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: priv}},
	})))
	stub := &talosReaderProbeServer{}
	machine.RegisterMachineServiceServer(srv, stub)
	lis, err := net.Listen("tcp", net.JoinHostPort(ip, "0"))
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- srv.Serve(lis) }()
	t.Cleanup(func() {
		srv.Stop()
		if err := <-done; err != nil {
			t.Errorf("serve Talos probe: %v", err)
		}
	})
	return lis.Addr().String(), stub
}
