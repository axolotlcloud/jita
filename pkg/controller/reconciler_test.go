package controller

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	admissionv1 "k8s.io/api/admissionregistration/v1"
	coordinationv1 "k8s.io/api/coordination/v1"
	corev1 "k8s.io/api/core/v1"
	eventsv1 "k8s.io/api/events/v1"
	rbacv1 "k8s.io/api/rbac/v1"
	apiextensionsv1 "k8s.io/apiextensions-apiserver/pkg/apis/apiextensions/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	yamlutil "k8s.io/apimachinery/pkg/util/yaml"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/rest"
	"k8s.io/client-go/util/retry"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/config"
	"sigs.k8s.io/controller-runtime/pkg/envtest"
	metricsserver "sigs.k8s.io/controller-runtime/pkg/metrics/server"

	"github.com/axolotlcloud/jita/api/v1alpha1"
	"github.com/axolotlcloud/jita/internal/web"
	"github.com/axolotlcloud/jita/pkg/provider"
	k8sprovider "github.com/axolotlcloud/jita/pkg/provider/kubernetes"
)

const (
	testRequesterUsername  = "system:serviceaccount:jita:jita-requester"
	testControllerUsername = "system:serviceaccount:jita-system:jita-controller"
)

var (
	testRequester = v1alpha1.ServiceAccountReference{Namespace: "jita", Name: "jita-requester"}
	agentA        = v1alpha1.ServiceAccountReference{Namespace: "jita", Name: "agent-a"}
	agentB        = v1alpha1.ServiceAccountReference{Namespace: "jita", Name: "agent-b"}
)

const testSource = "sso"

func matchedClaim(val string) v1alpha1.ClaimRecord {
	return v1alpha1.ClaimRecord{Matched: val}
}

func saUsername(sa v1alpha1.ServiceAccountReference) string {
	return "system:serviceaccount:" + sa.Namespace + ":" + sa.Name
}

func saSubjectEntry(name string, sa v1alpha1.ServiceAccountReference, grants ...string) v1alpha1.Subject {
	if len(grants) == 0 {
		grants = []string{"*"}
	}
	return v1alpha1.Subject{
		Name:   name,
		Source: "kubernetes",
		When:   []v1alpha1.ClaimCondition{{Claim: "username", Values: []string{saUsername(sa)}}},
		Grants: grants,
	}
}

func subjectDetailsFor(entry string, sa v1alpha1.ServiceAccountReference) v1alpha1.SubjectDetails {
	return v1alpha1.SubjectDetails{
		Entry:  entry,
		Claims: map[string]v1alpha1.ClaimRecord{"username": matchedClaim(saUsername(sa))},
	}
}

func testRequesterSubject() v1alpha1.SubjectDetails {
	return subjectDetailsFor("jita-requester", testRequester)
}

func subjectForRequester(sa v1alpha1.ServiceAccountReference) v1alpha1.SubjectDetails {
	return subjectDetailsFor(sa.Name, sa)
}

func aliceApproval(at time.Time) v1alpha1.Approval {
	return v1alpha1.Approval{
		By:         "kubernetes:alice",
		RecordedBy: "alice",
		At:         metav1.NewTime(at),
		Entry:      "alice",
		Claims:     map[string]v1alpha1.ClaimRecord{"username": matchedClaim("alice")},
	}
}

func applyPolicies(t *testing.T, ctx context.Context, c client.Client) {
	t.Helper()
	var arVAP, acVAP admissionv1.ValidatingAdmissionPolicy
	var arVAPB, acVAPB admissionv1.ValidatingAdmissionPolicyBinding
	applyManifestYAML(t, ctx, c, filepath.Join("..", "..", "deploy", "policy", "validatingadmissionpolicy.yaml"),
		&arVAP, &arVAPB, &acVAP, &acVAPB)
}

func setCatalogBindings(t *testing.T, ctx context.Context, controllerClient client.Client, providers map[string]v1alpha1.AccessProviderBinding, sources map[string]string) {
	t.Helper()
	err := retry.RetryOnConflict(retry.DefaultRetry, func() error {
		var ac v1alpha1.AccessCatalog
		if err := controllerClient.Get(ctx, types.NamespacedName{Name: v1alpha1.DefaultAccessCatalogName}, &ac); err != nil {
			return err
		}
		ac.Status.Providers = providers
		ac.Status.Sources = sources
		return controllerClient.Status().Update(ctx, &ac)
	})
	if err != nil {
		t.Fatalf("set AccessCatalog status bindings: %v", err)
	}
}

// testApprovers are the approvers the tests approve as.
func testApprovers() []v1alpha1.Approver {
	all := []string{"*"}
	return []v1alpha1.Approver{
		{Name: "alice", Source: "kubernetes", When: []v1alpha1.ClaimCondition{{Claim: "username", Values: []string{"alice"}}}, Grants: all, Subjects: all},
		{Name: "platform-admins", Source: "kubernetes", When: []v1alpha1.ClaimCondition{{Claim: "groups", Values: []string{"platform-admins", "sre"}}}, Grants: all, Subjects: all},
		{Name: "sa-group", Source: "kubernetes", When: []v1alpha1.ClaimCondition{{Claim: "groups", Values: []string{"system:serviceaccounts"}}}, Grants: all, Subjects: all},
		{Name: "pod-leads", Source: "kubernetes", When: []v1alpha1.ClaimCondition{{Claim: "groups", Values: []string{"pod-leads"}}}, Grants: []string{"pod-exec"}, Subjects: all},
		{Name: "ops-prod", Source: "kubernetes", When: []v1alpha1.ClaimCondition{
			{Claim: "groups", Values: []string{"ops"}},
			{Claim: "extra.env", Values: []string{"prod"}},
		}, Grants: all, Subjects: all},
		{Name: "oncall", Source: "kubernetes", When: []v1alpha1.ClaimCondition{
			{Claim: "groups", Values: []string{"oncall"}, NotValues: []string{"contractors"}},
		}, Grants: all, Subjects: all},
		{Name: "not-blocked", Source: "kubernetes", When: []v1alpha1.ClaimCondition{
			{Claim: "username", NotValues: []string{"blocked-user"}},
		}, Grants: []string{"namespace-admin"}, Subjects: all},
		{Name: "sso-erin", Source: testSource, When: []v1alpha1.ClaimCondition{{Claim: "sub", Values: []string{"sub-erin"}}}, Grants: all, Subjects: all},
		{Name: "sso-approvers", Source: testSource, When: []v1alpha1.ClaimCondition{{Claim: "groups", Values: []string{"approvers"}}}, Grants: all, Subjects: all},
		{Name: "sso-grace", Source: testSource, When: []v1alpha1.ClaimCondition{{Claim: "email", Values: []string{"grace@example.com"}}}, Grants: all, Subjects: all},
		{Name: "sso-sec", Source: testSource, When: []v1alpha1.ClaimCondition{
			{Claim: "groups", Values: []string{"sec-team"}},
			{Claim: "amr", Values: []string{"mfa", "hwk"}},
		}, Grants: all, Subjects: all},
		{Name: "sso-pod-leads", Source: testSource, When: []v1alpha1.ClaimCondition{{Claim: "groups", Values: []string{"web-pod-leads"}}}, Grants: []string{"pod-exec"}, Subjects: all},
		{Name: "sso-staff", Source: testSource, When: []v1alpha1.ClaimCondition{
			{Claim: "groups", Values: []string{"staff"}, NotValues: []string{"suspended"}},
		}, Grants: all, Subjects: all},
		{Name: "sso-internal", Source: testSource, When: []v1alpha1.ClaimCondition{
			{Claim: "groups", NotValues: []string{"external"}},
		}, Grants: []string{"pod-operator"}, Subjects: all},
		{Name: "sso-fresh", Source: testSource, When: []v1alpha1.ClaimCondition{
			{Claim: "groups", Values: []string{"fresh-admins"}},
			{Claim: "auth_time", MaxAge: &metav1.Duration{Duration: 5 * time.Minute}},
		}, Grants: all, Subjects: all},
		// An unbound external source: jita-web is not bound to slack in approverSources.
		{Name: "slack-u12345", Source: "slack", When: []v1alpha1.ClaimCondition{{Claim: "sub", Values: []string{"U12345"}}}, Grants: all, Subjects: all},
		// A Kubernetes username that looks like an external source identity.
		{Name: "k8s-lookalike", Source: "kubernetes", When: []v1alpha1.ClaimCondition{{Claim: "username", Values: []string{testSource + ":sub-kube"}}}, Grants: all, Subjects: all},
	}
}

const webUsername = "system:serviceaccount:jita-system:jita-web"

const (
	agentAUsername = "system:serviceaccount:jita:agent-a"
	agentBUsername = "system:serviceaccount:jita:agent-b"
)

func testScheme(t *testing.T) *runtime.Scheme {
	t.Helper()
	scheme := runtime.NewScheme()
	for _, add := range []func(*runtime.Scheme) error{
		corev1.AddToScheme,
		coordinationv1.AddToScheme,
		eventsv1.AddToScheme,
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
		CRDDirectoryPaths:     []string{filepath.Join("..", "..", "deploy", "crd", "bases")},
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
	for _, ns := range []string{"jita", "jita-system", "app", "other"} {
		if err := c.Create(ctx, &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: ns}}); err != nil && !apierrors.IsAlreadyExists(err) {
			t.Fatalf("create namespace %s: %v", ns, err)
		}
	}
	for _, sa := range []v1alpha1.ServiceAccountReference{testRequester, agentA, agentB} {
		if err := c.Create(ctx, &corev1.ServiceAccount{ObjectMeta: metav1.ObjectMeta{Name: sa.Name, Namespace: sa.Namespace}}); err != nil && !apierrors.IsAlreadyExists(err) {
			t.Fatalf("create serviceaccount %s/%s: %v", sa.Namespace, sa.Name, err)
		}
	}

	return cfg, c, scheme
}

func saUID(t *testing.T, ctx context.Context, c client.Client, ref v1alpha1.ServiceAccountReference) string {
	t.Helper()
	var sa corev1.ServiceAccount
	err := c.Get(ctx, types.NamespacedName{Namespace: ref.Namespace, Name: ref.Name}, &sa)
	if apierrors.IsNotFound(err) {
		sa = corev1.ServiceAccount{ObjectMeta: metav1.ObjectMeta{Name: ref.Name, Namespace: ref.Namespace}}
		if err := c.Create(ctx, &sa); err != nil {
			t.Fatalf("create serviceaccount %s/%s: %v", ref.Namespace, ref.Name, err)
		}
		return string(sa.UID)
	}
	if err != nil {
		t.Fatalf("get serviceaccount %s/%s: %v", ref.Namespace, ref.Name, err)
	}
	return string(sa.UID)
}

func impersonatedClientWithUID(t *testing.T, base *rest.Config, scheme *runtime.Scheme, username, uid string, groups ...string) client.Client {
	t.Helper()
	cfg := rest.CopyConfig(base)
	cfg.Impersonate = rest.ImpersonationConfig{
		UserName: username,
		UID:      uid,
		Groups:   groups,
	}
	c, err := client.New(cfg, client.Options{Scheme: scheme})
	if err != nil {
		t.Fatalf("create impersonated client for %s: %v", username, err)
	}
	return c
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
		if err := c.Create(ctx, obj); apierrors.IsAlreadyExists(err) {
			err = c.Get(ctx, client.ObjectKeyFromObject(obj), obj)
			if err != nil {
				t.Fatalf("get existing object from %s: %v", path, err)
			}
		} else if err != nil {
			t.Fatalf("create doc %d from %s: %v", i, path, err)
		}
	}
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
				Requester:    testRequester,
				RequesterUID: "00000000-0000-0000-0000-000000000000",
				Subject:      testRequesterSubject(),
				Grant:        "not-a-real-grant",
				Target:       "app",
				Reason:       "probe",
			},
		}
		err := c.Create(ctx, probe)
		if err != nil {
			if strings.Contains(err.Error(), "ValidatingAdmissionPolicy") {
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

func podExecRequest(generateName string, requester v1alpha1.ServiceAccountReference, requesterUID string) *v1alpha1.AccessRequest {
	return &v1alpha1.AccessRequest{
		ObjectMeta: metav1.ObjectMeta{GenerateName: generateName, Namespace: "jita"},
		Spec: v1alpha1.AccessRequestSpec{
			Requester:    requester,
			RequesterUID: requesterUID,
			Subject:      subjectForRequester(requester),
			Grant:        "pod-exec",
			Target:       "app",
			Duration:     dur(15 * time.Minute),
			Reason:       "test",
		},
	}
}

func setSubjects(t *testing.T, ctx context.Context, c client.Client, subjects ...v1alpha1.Subject) {
	t.Helper()
	err := retry.RetryOnConflict(retry.DefaultRetry, func() error {
		var ac v1alpha1.AccessCatalog
		if err := c.Get(ctx, types.NamespacedName{Name: v1alpha1.DefaultAccessCatalogName}, &ac); err != nil {
			return err
		}
		ac.Spec.Subjects = subjects
		return c.Update(ctx, &ac)
	})
	if err != nil {
		t.Fatalf("set AccessCatalog subjects: %v", err)
	}
}

func startController(t *testing.T, cfg *rest.Config, scheme *runtime.Scheme, pendingTimeout time.Duration, providers ...provider.Provider) *AccessRequestReconciler {
	t.Helper()
	return startControllerWithSync(t, cfg, scheme, pendingTimeout, false, providers...)
}

func startControllerWithSync(t *testing.T, cfg *rest.Config, scheme *runtime.Scheme, pendingTimeout time.Duration, syncProviders bool, providers ...provider.Provider) *AccessRequestReconciler {
	t.Helper()
	// Run as the controller's ServiceAccount, which the admission policy lets
	// write the controller-owned status fields.
	cfg = rest.CopyConfig(cfg)
	cfg.Impersonate = rest.ImpersonationConfig{UserName: testControllerUsername, Groups: []string{"system:masters"}}
	skipNameValidation := true
	mgr, err := ctrl.NewManager(cfg, ctrl.Options{
		Scheme:                 scheme,
		Cache:                  CacheOptions("jita", providers...),
		Controller:             config.Controller{SkipNameValidation: &skipNameValidation},
		Metrics:                metricsserver.Options{BindAddress: "0"},
		HealthProbeBindAddress: "0",
		LeaderElection:         false,
	})
	if err != nil {
		t.Fatalf("create manager: %v", err)
	}

	if syncProviders {
		if err := (&ProviderSyncReconciler{
			Client:    mgr.GetClient(),
			APIReader: mgr.GetAPIReader(),
		}).SetupWithManager(mgr); err != nil {
			t.Fatalf("setup provider sync controller: %v", err)
		}
	}

	r := &AccessRequestReconciler{
		Client:         mgr.GetClient(),
		APIReader:      mgr.GetAPIReader(),
		Providers:      providers,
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

func TestValidatingAdmissionPolicyAndCRDRules(t *testing.T) {
	cfg, adminClient, scheme := startTestEnv(t)
	ctx := context.Background()

	var accessCatalog v1alpha1.AccessCatalog
	applyManifestYAML(t, ctx, adminClient, filepath.Join("..", "..", "examples", "accesscatalog.yaml"), &accessCatalog)
	accessCatalog.Spec.Approvers = append(accessCatalog.Spec.Approvers, testApprovers()...)

	// Add custom grants exercising Required, None, and omitted target defaulting.
	accessCatalog.Spec.Grants = append(accessCatalog.Spec.Grants,
		v1alpha1.CatalogGrant{
			Name:            "custom-targeted",
			Provider:        "custom",
			DefaultDuration: metav1.Duration{Duration: 15 * time.Minute},
			MaxDuration:     metav1.Duration{Duration: time.Hour},
			Target:          v1alpha1.TargetRequired,
		},
		v1alpha1.CatalogGrant{
			Name:            "custom-cluster",
			Provider:        "custom",
			DefaultDuration: metav1.Duration{Duration: 15 * time.Minute},
			MaxDuration:     metav1.Duration{Duration: time.Hour},
			Target:          v1alpha1.TargetNone,
		},
		v1alpha1.CatalogGrant{
			Name:            "custom-missing-target",
			Provider:        "custom",
			DefaultDuration: metav1.Duration{Duration: 15 * time.Minute},
			MaxDuration:     metav1.Duration{Duration: time.Hour},
		},
		v1alpha1.CatalogGrant{
			Name:            "single-req-default",
			Provider:        "single-req",
			DefaultDuration: metav1.Duration{Duration: 15 * time.Minute},
			MaxDuration:     metav1.Duration{Duration: time.Hour},
		},
		v1alpha1.CatalogGrant{
			Name:            "single-none-default",
			Provider:        "single-none",
			DefaultDuration: metav1.Duration{Duration: 15 * time.Minute},
			MaxDuration:     metav1.Duration{Duration: time.Hour},
		},
	)
	if err := adminClient.Update(ctx, &accessCatalog); err != nil {
		t.Fatalf("extend AccessCatalog grants: %v", err)
	}

	reqUID := saUID(t, ctx, adminClient, testRequester)
	legacy := podExecRequest("legacy-finalizers-", testRequester, reqUID)
	legacy.Finalizers = []string{"test.example/first", "test.example/second"}
	if err := adminClient.Create(ctx, legacy); err != nil {
		t.Fatalf("seed request with legacy finalizers before admission is enabled: %v", err)
	}

	applyPolicies(t, ctx, adminClient)
	waitForVAPActive(t, ctx, adminClient)

	// Include system:masters so RBAC allows every call and every rejection
	// comes directly from CRD CEL or the ValidatingAdmissionPolicy.
	requesterClient := impersonatedClientWithUID(t, cfg, scheme, testRequesterUsername, reqUID, "system:masters")
	aliceClient := impersonatedClient(t, cfg, scheme, "alice", "system:masters")
	controllerClient := impersonatedClient(t, cfg, scheme, testControllerUsername, "system:masters")

	// Fail closed before any providers are copied into AccessCatalog.status.
	t.Run("fails closed when AccessCatalog status.providers has not registered the grant's provider", func(t *testing.T) {
		ar := podExecRequest("unreg-prov-", testRequester, reqUID)
		if err := requesterClient.Create(ctx, ar); err == nil || !strings.Contains(err.Error(), "provider is not registered") {
			t.Fatalf("expected unregistered provider to be rejected, got %v", err)
		}
	})

	// Only jita-controller may update AccessCatalog.status.{providers,sources}.
	t.Run("only jita-controller may write AccessCatalog status.providers and status.sources", func(t *testing.T) {
		var ac v1alpha1.AccessCatalog
		if err := aliceClient.Get(ctx, types.NamespacedName{Name: "default"}, &ac); err != nil {
			t.Fatalf("get catalog: %v", err)
		}
		ac.Status.Providers = map[string]v1alpha1.AccessProviderBinding{
			"kubernetes": {Username: testControllerUsername, TargetModes: []v1alpha1.TargetMode{v1alpha1.TargetRequired, v1alpha1.TargetNone}},
		}
		if err := aliceClient.Status().Update(ctx, &ac); err == nil || !strings.Contains(err.Error(), "only jita-controller") {
			t.Fatalf("expected non-controller AccessCatalog status write to be rejected, got %v", err)
		}
	})

	// Register kubernetes, custom (Required+None), and single-mode providers
	// plus the sso IdentitySource in AccessCatalog.status as jita-controller.
	defaultProviders := map[string]v1alpha1.AccessProviderBinding{
		"kubernetes":  {Username: testControllerUsername, TargetModes: []v1alpha1.TargetMode{v1alpha1.TargetRequired, v1alpha1.TargetNone}},
		"custom":      {Username: testControllerUsername, TargetModes: []v1alpha1.TargetMode{v1alpha1.TargetRequired, v1alpha1.TargetNone}},
		"single-req":  {Username: testControllerUsername, TargetModes: []v1alpha1.TargetMode{v1alpha1.TargetRequired}},
		"single-none": {Username: testControllerUsername, TargetModes: []v1alpha1.TargetMode{v1alpha1.TargetNone}},
	}
	setCatalogBindings(t, ctx, controllerClient, defaultProviders, map[string]string{testSource: webUsername})
	waitUntil(t, 10*time.Second, "VAP observes AccessCatalog status.providers", func() bool {
		ar := podExecRequest("prov-ready-", testRequester, reqUID)
		if err := requesterClient.Create(ctx, ar); err != nil {
			return false
		}
		_ = adminClient.Delete(ctx, ar)
		return true
	})

	t.Run("rejects grant whose target mode its provider does not list", func(t *testing.T) {
		restricted := map[string]v1alpha1.AccessProviderBinding{
			"kubernetes":  defaultProviders["kubernetes"],
			"custom":      {Username: testControllerUsername, TargetModes: []v1alpha1.TargetMode{v1alpha1.TargetRequired}},
			"single-req":  defaultProviders["single-req"],
			"single-none": defaultProviders["single-none"],
		}
		setCatalogBindings(t, ctx, controllerClient, restricted, map[string]string{testSource: webUsername})
		defer setCatalogBindings(t, ctx, controllerClient, defaultProviders, map[string]string{testSource: webUsername})
		waitUntil(t, 10*time.Second, "VAP rejects unsupported target mode None for custom", func() bool {
			ar := &v1alpha1.AccessRequest{
				ObjectMeta: metav1.ObjectMeta{GenerateName: "bad-mode-", Namespace: "jita"},
				Spec: v1alpha1.AccessRequestSpec{
					Requester:    testRequester,
					RequesterUID: reqUID,
					Subject:      testRequesterSubject(),
					Grant:        "custom-cluster",
					Reason:       "test",
				},
			}
			err := requesterClient.Create(ctx, ar)
			if err == nil {
				_ = adminClient.Delete(ctx, ar)
				return false
			}
			return strings.Contains(err.Error(), "target mode")
		})
	})

	t.Run("rejects unknown grant", func(t *testing.T) {
		ar := &v1alpha1.AccessRequest{
			ObjectMeta: metav1.ObjectMeta{GenerateName: "bad-grant-", Namespace: "jita"},
			Spec: v1alpha1.AccessRequestSpec{
				Requester:    testRequester,
				RequesterUID: reqUID,
				Subject:      testRequesterSubject(),
				Grant:        "nonexistent",
				Target:       "app",
				Reason:       "test",
			},
		}
		if err := requesterClient.Create(ctx, ar); err == nil {
			t.Fatal("expected unknown grant to be rejected")
		}
	})

	t.Run("rejects duration over maxDuration", func(t *testing.T) {
		ar := &v1alpha1.AccessRequest{
			ObjectMeta: metav1.ObjectMeta{GenerateName: "bad-dur-", Namespace: "jita"},
			Spec: v1alpha1.AccessRequestSpec{
				Requester:    testRequester,
				RequesterUID: reqUID,
				Subject:      testRequesterSubject(),
				Grant:        "secrets-reader",
				Target:       "app",
				Duration:     dur(3 * time.Hour),
				Reason:       "test",
			},
		}
		if err := requesterClient.Create(ctx, ar); err == nil {
			t.Fatal("expected duration over maxDuration to be rejected")
		}
	})

	t.Run("enforces grant target mode", func(t *testing.T) {
		create := func(prefix, grant, target string) error {
			return requesterClient.Create(ctx, &v1alpha1.AccessRequest{
				ObjectMeta: metav1.ObjectMeta{GenerateName: prefix, Namespace: "jita"},
				Spec: v1alpha1.AccessRequestSpec{
					Requester:    testRequester,
					RequesterUID: reqUID,
					Subject:      testRequesterSubject(),
					Grant:        grant,
					Target:       target,
					Duration:     dur(15 * time.Minute),
					Reason:       "test",
				},
			})
		}
		waitUntil(t, 10*time.Second, "VAP sees restored custom target modes", func() bool {
			ar := &v1alpha1.AccessRequest{
				ObjectMeta: metav1.ObjectMeta{GenerateName: "custom-ok-probe-", Namespace: "jita"},
				Spec: v1alpha1.AccessRequestSpec{
					Requester:    testRequester,
					RequesterUID: reqUID,
					Subject:      testRequesterSubject(),
					Grant:        "custom-cluster",
					Duration:     dur(15 * time.Minute),
					Reason:       "probe",
				},
			}
			if err := requesterClient.Create(ctx, ar); err != nil {
				return false
			}
			_ = adminClient.Delete(ctx, ar)
			return true
		})
		if err := create("req-empty-", "pod-exec", ""); err == nil || !strings.Contains(err.Error(), "target Required") {
			t.Fatalf("expected a Required grant without target to be rejected, got %v", err)
		}
		if err := create("custom-req-empty-", "custom-targeted", ""); err == nil || !strings.Contains(err.Error(), "target Required") {
			t.Fatalf("expected a custom Required grant without target to be rejected, got %v", err)
		}
		if err := create("none-target-", "cluster-admin", "app"); err == nil || !strings.Contains(err.Error(), "target None") {
			t.Fatalf("expected a None grant with target to be rejected, got %v", err)
		}
		if err := create("none-ok-", "cluster-admin", ""); err != nil {
			t.Fatalf("expected a None grant without target to succeed: %v", err)
		}
		if err := create("custom-none-ok-", "custom-cluster", ""); err != nil {
			t.Fatalf("expected a custom None grant without target to succeed: %v", err)
		}
		if err := create("custom-req-ok-", "custom-targeted", "staging"); err != nil {
			t.Fatalf("expected a custom Required grant with target to succeed: %v", err)
		}
		// Omitted grant.target on a multi-mode provider is rejected.
		if err := create("multi-missing-", "custom-missing-target", "staging"); err == nil || !strings.Contains(err.Error(), "target mode") {
			t.Fatalf("expected omitted target on multi-mode provider to be rejected, got %v", err)
		}
		// Omitted grant.target defaults from a single-mode provider.
		if err := create("single-req-empty-", "single-req-default", ""); err == nil || !strings.Contains(err.Error(), "target Required") {
			t.Fatalf("expected single-mode Required grant without target to be rejected, got %v", err)
		}
		if err := create("single-req-ok-", "single-req-default", "staging"); err != nil {
			t.Fatalf("expected single-mode Required grant with target to succeed: %v", err)
		}
		if err := create("single-none-target-", "single-none-default", "staging"); err == nil || !strings.Contains(err.Error(), "target None") {
			t.Fatalf("expected single-mode None grant with target to be rejected, got %v", err)
		}
		if err := create("single-none-ok-", "single-none-default", ""); err != nil {
			t.Fatalf("expected single-mode None grant without target to succeed: %v", err)
		}
	})

	t.Run("spec.target accepts only printable characters", func(t *testing.T) {
		for _, target := range []string{"app\x1b[1A\x1b[2K\rfake-row\tline\n", "app ns", "app\u202e"} {
			ar := &v1alpha1.AccessRequest{
				ObjectMeta: metav1.ObjectMeta{GenerateName: "unprintable-", Namespace: "jita"},
				Spec:       v1alpha1.AccessRequestSpec{Requester: testRequester, RequesterUID: reqUID, Subject: testRequesterSubject(), Grant: "pod-exec", Target: target, Reason: "test"},
			}
			if err := requesterClient.Create(ctx, ar); err == nil {
				t.Fatalf("expected target %q to be rejected", target)
			}
		}
	})

	t.Run("catalog grants reject invalid target mode values", func(t *testing.T) {
		var ac v1alpha1.AccessCatalog
		if err := adminClient.Get(ctx, types.NamespacedName{Name: "default"}, &ac); err != nil {
			t.Fatalf("get AccessCatalog: %v", err)
		}
		ac.Spec.Grants = append(ac.Spec.Grants, v1alpha1.CatalogGrant{
			Name:            "opt-target",
			Provider:        "custom",
			Target:          v1alpha1.TargetMode("Optional"),
			DefaultDuration: metav1.Duration{Duration: time.Minute},
			MaxDuration:     metav1.Duration{Duration: time.Hour},
		})
		if err := adminClient.Update(ctx, &ac); err == nil {
			t.Fatal("expected a grant with invalid target mode Optional to be rejected")
		}
	})

	t.Run("requester SA update and status restrictions", func(t *testing.T) {
		ar := &v1alpha1.AccessRequest{
			ObjectMeta: metav1.ObjectMeta{GenerateName: "requester-rules-", Namespace: "jita"},
			Spec: v1alpha1.AccessRequestSpec{
				Requester:    testRequester,
				RequesterUID: reqUID,
				Subject:      testRequesterSubject(),
				Grant:        "pod-exec",
				Target:       "app",
				Duration:     dur(30 * time.Minute),
				Reason:       "debug pod",
			},
		}
		if err := requesterClient.Create(ctx, ar); err != nil {
			t.Fatalf("requester create should succeed: %v", err)
		}

		statusCopy := ar.DeepCopy()
		statusCopy.Status.Approvals = []v1alpha1.Approval{{
			By:         "kubernetes:" + testRequesterUsername,
			RecordedBy: testRequesterUsername,
			At:         metav1.Now(),
			Entry:      "alice",
			Claims:     map[string]v1alpha1.ClaimRecord{"username": matchedClaim(testRequesterUsername)},
		}}
		if err := requesterClient.Status().Update(ctx, statusCopy); err == nil || !strings.Contains(err.Error(), "cannot write AccessRequest status") {
			t.Fatalf("expected VAP to deny requester status write, got err=%v", err)
		}

		metaPatch := client.RawPatch(types.MergePatchType, []byte(`{"metadata":{"labels":{"evil":"true"}},"spec":{"released":true}}`))
		if err := requesterClient.Patch(ctx, ar.DeepCopy(), metaPatch); err == nil || !strings.Contains(err.Error(), "spec.released from false to true") {
			t.Fatalf("expected VAP to deny requester label+released patch, got err=%v", err)
		}
		finPatch := client.RawPatch(types.MergePatchType, []byte(`{"metadata":{"finalizers":["evil.example/keep"]},"spec":{"released":true}}`))
		if err := requesterClient.Patch(ctx, ar.DeepCopy(), finPatch); err == nil || !strings.Contains(err.Error(), "spec.released from false to true") {
			t.Fatalf("expected VAP to deny requester finalizer+released patch, got err=%v", err)
		}

		reasonPatch := client.RawPatch(types.MergePatchType, []byte(`{"spec":{"reason":"changed"}}`))
		if err := requesterClient.Patch(ctx, ar.DeepCopy(), reasonPatch); err == nil {
			t.Fatal("expected requester reason patch to be denied")
		}

		relPatch := client.RawPatch(types.MergePatchType, []byte(`{"spec":{"released":true}}`))
		if err := requesterClient.Patch(ctx, ar, relPatch); err != nil {
			t.Fatalf("expected requester released false->true patch to succeed: %v", err)
		}

		unrelPatch := client.RawPatch(types.MergePatchType, []byte(`{"spec":{"released":false}}`))
		if err := requesterClient.Patch(ctx, ar.DeepCopy(), unrelPatch); err == nil {
			t.Fatal("expected requester released true->false patch to be denied")
		}
	})

	t.Run("non-requester finalizer removal cannot include other changes", func(t *testing.T) {
		for _, tc := range []struct {
			name   string
			mutate func(*v1alpha1.AccessRequest)
			want   string
		}{
			{"release", func(ar *v1alpha1.AccessRequest) { ar.Spec.Released = true }, "only update its own"},
			{"reason", func(ar *v1alpha1.AccessRequest) { ar.Spec.Reason = "changed" }, "immutable"},
			{"addition", func(ar *v1alpha1.AccessRequest) { ar.Finalizers = []string{"test.example/new"} }, "only update its own"},
			{"labels", func(ar *v1alpha1.AccessRequest) { ar.Labels = map[string]string{"test": "label"} }, "only update its own"},
			{"annotations", func(ar *v1alpha1.AccessRequest) { ar.Annotations = map[string]string{"test": "annotation"} }, "only update its own"},
			{"generate name", func(ar *v1alpha1.AccessRequest) { ar.GenerateName = "changed-" }, "only update its own"},
			{"owner references", func(ar *v1alpha1.AccessRequest) {
				ar.OwnerReferences = []metav1.OwnerReference{{APIVersion: "v1", Kind: "ConfigMap", Name: "owner", UID: "owner-uid"}}
			}, "only update its own"},
		} {
			t.Run(tc.name, func(t *testing.T) {
				ar := legacy.DeepCopy()
				ar.Finalizers = ar.Finalizers[:1]
				tc.mutate(ar)
				wantRejected(t, aliceClient.Update(ctx, ar, client.DryRunAll), tc.want)
			})
		}
		ar := legacy.DeepCopy()
		ar.Finalizers = ar.Finalizers[:1]
		if err := aliceClient.Update(ctx, ar); err != nil {
			t.Fatalf("non-requester should be able to remove one legacy finalizer: %v", err)
		}
	})

	t.Run("requests must be created unreleased without lifecycle metadata", func(t *testing.T) {
		for _, tc := range []struct {
			field string
			set   func(*v1alpha1.AccessRequest)
		}{
			{"spec.released", func(ar *v1alpha1.AccessRequest) { ar.Spec.Released = true }},
			{"finalizers", func(ar *v1alpha1.AccessRequest) { ar.Finalizers = []string{"test.example/hold"} }},
			{"ownerReferences", func(ar *v1alpha1.AccessRequest) {
				ar.OwnerReferences = []metav1.OwnerReference{{APIVersion: "v1", Kind: "ConfigMap", Name: "owner", UID: "owner-uid"}}
			}},
		} {
			t.Run(tc.field, func(t *testing.T) {
				ar := podExecRequest("create-fields-", testRequester, reqUID)
				tc.set(ar)
				if err := requesterClient.Create(ctx, ar, client.DryRunAll); err == nil || !strings.Contains(err.Error(), tc.field) {
					t.Fatalf("expected CREATE to reject %s, got %v", tc.field, err)
				}
			})
		}
	})

	t.Run("subjects may only create and release their own requests", func(t *testing.T) {
		defaultSubj := saSubjectEntry("jita-requester", testRequester)
		setSubjects(t, ctx, adminClient,
			defaultSubj,
			saSubjectEntry("agent-a", agentA),
			saSubjectEntry("agent-b", agentB),
			v1alpha1.Subject{
				Name:   "agent-group",
				Source: "kubernetes",
				When:   []v1alpha1.ClaimCondition{{Claim: "groups", Values: []string{"system:serviceaccounts:agents"}}},
				Grants: []string{"pod-exec"},
			},
		)
		defer setSubjects(t, ctx, adminClient, defaultSubj)

		aUID := saUID(t, ctx, adminClient, agentA)
		bUID := saUID(t, ctx, adminClient, agentB)
		intruderUID := "intruder-uid-1"
		aClient := impersonatedClientWithUID(t, cfg, scheme, agentAUsername, aUID, "system:masters")
		bClient := impersonatedClientWithUID(t, cfg, scheme, agentBUsername, bUID, "system:masters")
		intruderClient := impersonatedClientWithUID(t, cfg, scheme, "system:serviceaccount:jita:intruder", intruderUID, "system:masters")

		var aReq *v1alpha1.AccessRequest
		waitUntil(t, 10*time.Second, "admission sees agent-a as a subject", func() bool {
			aReq = podExecRequest("agent-a-", agentA, aUID)
			return aClient.Create(ctx, aReq) == nil
		})
		bReq := podExecRequest("agent-b-", agentB, bUID)
		if err := bClient.Create(ctx, bReq); err != nil {
			t.Fatalf("agent-b create: %v", err)
		}

		// Group-based subject entry allows pod-exec for a member of system:serviceaccounts:agents
		// and rejects an unlisted grant (cluster-admin) or forged group claim.
		groupSA := v1alpha1.ServiceAccountReference{Namespace: "agents", Name: "worker"}
		groupUID := "agents-worker-uid-1"
		groupClient := impersonatedClientWithUID(t, cfg, scheme, saUsername(groupSA), groupUID, "system:masters", "system:serviceaccounts:agents")
		groupReq := &v1alpha1.AccessRequest{
			ObjectMeta: metav1.ObjectMeta{GenerateName: "agent-grp-", Namespace: "jita"},
			Spec: v1alpha1.AccessRequestSpec{
				Requester:    groupSA,
				RequesterUID: groupUID,
				Subject: v1alpha1.SubjectDetails{
					Entry:  "agent-group",
					Claims: map[string]v1alpha1.ClaimRecord{"groups": matchedClaim("system:serviceaccounts:agents")},
				},
				Grant:  "pod-exec",
				Target: "app",
				Reason: "group subject",
			},
		}
		if err := groupClient.Create(ctx, groupReq); err != nil {
			t.Fatalf("group-based subject create: %v", err)
		}
		badGrantGroupReq := groupReq.DeepCopy()
		badGrantGroupReq.Name = ""
		badGrantGroupReq.ResourceVersion = ""
		badGrantGroupReq.Spec.Grant = "cluster-admin"
		badGrantGroupReq.Spec.Target = ""
		if err := groupClient.Create(ctx, badGrantGroupReq); err == nil || !strings.Contains(err.Error(), "subject entry") {
			t.Fatalf("expected group subject create for unlisted grant to be rejected, got %v", err)
		}
		forgedGroupReq := groupReq.DeepCopy()
		forgedGroupReq.Name = ""
		forgedGroupReq.ResourceVersion = ""
		forgedGroupReq.Spec.Requester = v1alpha1.ServiceAccountReference{Namespace: "jita", Name: "intruder"}
		forgedGroupReq.Spec.RequesterUID = intruderUID
		if err := intruderClient.Create(ctx, forgedGroupReq); err == nil || !strings.Contains(err.Error(), "creating ServiceAccount's identity") {
			t.Fatalf("expected forged group claim in spec.subject to be rejected, got %v", err)
		}

		intruder := podExecRequest("intruder-", v1alpha1.ServiceAccountReference{Namespace: "jita", Name: "intruder"}, intruderUID)
		if err := intruderClient.Create(ctx, intruder); err == nil || !strings.Contains(err.Error(), "subject entry") {
			t.Fatalf("expected a non-subject's create to be rejected, got %v", err)
		}

		if err := aClient.Create(ctx, podExecRequest("spoof-", agentB, bUID)); err == nil || !strings.Contains(err.Error(), "must be the ServiceAccount creating the request") {
			t.Fatalf("expected agent-a creating with requester agent-b to be rejected, got %v", err)
		}
		if err := aliceClient.Create(ctx, podExecRequest("spoof-user-", agentA, aUID)); err == nil || !strings.Contains(err.Error(), "must be the ServiceAccount creating the request") {
			t.Fatalf("expected a user creating with requester agent-a to be rejected, got %v", err)
		}

		relPatch := client.RawPatch(types.MergePatchType, []byte(`{"spec":{"released":true}}`))
		if err := aClient.Patch(ctx, bReq.DeepCopy(), relPatch); err == nil || !strings.Contains(err.Error(), "only update its own") {
			t.Fatalf("expected agent-a releasing agent-b's request to be rejected, got %v", err)
		}
		for _, tc := range []struct {
			field string
			patch client.Patch
		}{
			{"spec", relPatch},
			{"metadata", client.RawPatch(types.MergePatchType, []byte(`{"metadata":{"labels":{"example.com/category":"test"}}}`))},
		} {
			t.Run("non-subject cannot update "+tc.field, func(t *testing.T) {
				if err := intruderClient.Patch(ctx, bReq.DeepCopy(), tc.patch, client.DryRunAll); err == nil || !strings.Contains(err.Error(), "only update its own") {
					t.Fatalf("expected non-requester update to be rejected, got %v", err)
				}
			})
		}

		for _, tc := range []struct {
			c  client.Client
			ar *v1alpha1.AccessRequest
		}{{aClient, aReq}, {aClient, bReq}} {
			statusCopy := tc.ar.DeepCopy()
			statusCopy.Status.Approvals = []v1alpha1.Approval{{
				By:         "kubernetes:" + agentAUsername,
				RecordedBy: agentAUsername,
				At:         metav1.Now(),
				Entry:      "alice",
				Claims:     map[string]v1alpha1.ClaimRecord{"username": matchedClaim(agentAUsername)},
			}}
			if err := tc.c.Status().Update(ctx, statusCopy); err == nil || !strings.Contains(err.Error(), "cannot write AccessRequest status") {
				t.Fatalf("expected agent-a status write on %s to be rejected, got %v", tc.ar.Name, err)
			}
		}

		if err := aClient.Patch(ctx, aReq, relPatch); err != nil {
			t.Fatalf("agent-a releasing its own request: %v", err)
		}

		// A removed subject can't create or be approved, but can still release
		// its own request and still can't write status.
		bPending := podExecRequest("agent-b-pending-", agentB, bUID)
		if err := bClient.Create(ctx, bPending); err != nil {
			t.Fatalf("agent-b create: %v", err)
		}
		setSubjects(t, ctx, adminClient, defaultSubj, saSubjectEntry("agent-a", agentA))
		waitUntil(t, 10*time.Second, "admission stops accepting agent-b", func() bool {
			ar := podExecRequest("agent-b-removed-", agentB, bUID)
			err := bClient.Create(ctx, ar)
			if err == nil {
				_ = adminClient.Delete(ctx, ar)
				return false
			}
			return strings.Contains(err.Error(), "subject entry")
		})
		approve := bPending.DeepCopy()
		approve.Status.Approvals = append(approve.Status.Approvals, aliceApproval(time.Now()))
		if err := aliceClient.Status().Update(ctx, approve); err == nil || !strings.Contains(err.Error(), "subject entry") {
			t.Fatalf("expected approving a removed subject's request to be rejected, got %v", err)
		}
		bStatus := bPending.DeepCopy()
		bStatus.Status.Phase = v1alpha1.PhaseDenied
		if err := bClient.Status().Update(ctx, bStatus); err == nil || !strings.Contains(err.Error(), "cannot write AccessRequest status") {
			t.Fatalf("expected a removed subject's status write to be rejected, got %v", err)
		}
		if err := bClient.Patch(ctx, bPending, relPatch); err != nil {
			t.Fatalf("removed subject releasing its own request: %v", err)
		}
	})

	t.Run("approvals are append-only, require matching kubernetes:<username>, and cannot set phase Approved", func(t *testing.T) {
		ar := &v1alpha1.AccessRequest{
			ObjectMeta: metav1.ObjectMeta{GenerateName: "approve-check-", Namespace: "jita"},
			Spec: v1alpha1.AccessRequestSpec{
				Requester:    testRequester,
				RequesterUID: reqUID,
				Subject:      testRequesterSubject(),
				Grant:        "pod-operator",
				Target:       "app",
				Duration:     dur(30 * time.Minute),
				Reason:       "restart pod",
			},
		}
		if err := requesterClient.Create(ctx, ar); err != nil {
			t.Fatalf("create request: %v", err)
		}

		// Approver cannot set phase Approved directly.
		badPhase := ar.DeepCopy()
		badPhase.Status.Phase = v1alpha1.PhaseApproved
		badPhase.Status.Approvals = []v1alpha1.Approval{aliceApproval(time.Now())}
		if err := aliceClient.Status().Update(ctx, badPhase); err == nil {
			t.Fatal("expected approver setting phase Approved to be denied")
		}

		bad2 := ar.DeepCopy()
		bad2.Status.Approvals = []v1alpha1.Approval{{
			By:         "kubernetes:bob",
			RecordedBy: "alice",
			At:         metav1.Now(),
			Entry:      "alice",
			Claims:     map[string]v1alpha1.ClaimRecord{"username": matchedClaim("alice")},
		}}
		if err := aliceClient.Status().Update(ctx, bad2); err == nil {
			t.Fatal("expected approval with mismatched by to be denied")
		}

		badUnprefixed := ar.DeepCopy()
		badUnprefixed.Status.Approvals = []v1alpha1.Approval{{
			By:         "alice",
			RecordedBy: "alice",
			At:         metav1.Now(),
			Entry:      "alice",
			Claims:     map[string]v1alpha1.ClaimRecord{"username": matchedClaim("alice")},
		}}
		if err := aliceClient.Status().Update(ctx, badUnprefixed); err == nil {
			t.Fatal("expected unprefixed kubernetes by to be denied")
		}

		good := ar.DeepCopy()
		good.Status.Approvals = []v1alpha1.Approval{aliceApproval(time.Now())}
		if err := aliceClient.Status().Update(ctx, good); err != nil {
			t.Fatalf("expected approval with matching by to succeed: %v", err)
		}

		// Duplicate approval by the same identity is rejected.
		dup := good.DeepCopy()
		dup.Status.Approvals = append(dup.Status.Approvals, aliceApproval(time.Now()))
		if err := aliceClient.Status().Update(ctx, dup); err == nil {
			t.Fatal("expected duplicate approval for same identity to be denied")
		}

		// Second distinct approver can append without modifying alice's approval,
		// and cannot edit or remove alice's approval.
		heidiClient := impersonatedClient(t, cfg, scheme, "heidi", "system:masters", "platform-admins")
		heidiAp := v1alpha1.Approval{
			By:         "kubernetes:heidi",
			RecordedBy: "heidi",
			At:         metav1.Now(),
			Entry:      "platform-admins",
			Claims:     map[string]v1alpha1.ClaimRecord{"groups": matchedClaim("platform-admins")},
		}
		tamperPrior := good.DeepCopy()
		tamperPrior.Status.Approvals[0].Entry = "platform-admins"
		tamperPrior.Status.Approvals = append(tamperPrior.Status.Approvals, heidiAp)
		if err := heidiClient.Status().Update(ctx, tamperPrior); err == nil {
			t.Fatal("expected editing a prior approval to be denied")
		}
		removePrior := good.DeepCopy()
		removePrior.Status.Approvals = []v1alpha1.Approval{heidiAp}
		if err := heidiClient.Status().Update(ctx, removePrior); err == nil {
			t.Fatal("expected removing a prior approval to be denied")
		}
		secondGood := good.DeepCopy()
		secondGood.Status.Approvals = append(secondGood.Status.Approvals, heidiAp)
		if err := heidiClient.Status().Update(ctx, secondGood); err != nil {
			t.Fatalf("expected second distinct approver append to succeed: %v", err)
		}

		step1 := secondGood.DeepCopy()
		step1.Status.Phase = v1alpha1.PhaseApproved
		step1.Status.GrantRef = "jita-pod-operator-12345678"
		grantedAt := metav1.NewTime(time.Now())
		exp := metav1.NewTime(time.Now().Add(30 * time.Minute))
		step1.Status.GrantedAt = &grantedAt
		step1.Status.ExpiresAt = &exp
		if err := controllerClient.Status().Update(ctx, step1); err != nil {
			t.Fatalf("expected controller step 1 update to succeed: %v", err)
		}

		tamper := step1.DeepCopy()
		tamper.Status.Approvals[0].By = "kubernetes:bob"
		if err := controllerClient.Status().Update(ctx, tamper); err == nil {
			t.Fatal("expected controller modifying status.approvals to be denied")
		}

		step2 := step1.DeepCopy()
		step2.Status.Phase = v1alpha1.PhaseGranted
		if err := controllerClient.Status().Update(ctx, step2); err != nil {
			t.Fatalf("expected controller transition to Granted to succeed: %v", err)
		}
	})

	t.Run("validates AccessCatalog, AccessProvider, and IdentitySource rules via CRD CEL", func(t *testing.T) {
		all := []string{"*"}
		for name, bad := range map[string]v1alpha1.Approver{
			"missing name":                  {Source: testSource, When: []v1alpha1.ClaimCondition{{Claim: "sub", Values: []string{"a"}}}, Grants: all, Subjects: all},
			"invalid name":                  {Name: "Bad_Name", Source: testSource, When: []v1alpha1.ClaimCondition{{Claim: "sub", Values: []string{"a"}}}, Grants: all, Subjects: all},
			"empty when":                    {Name: "bad-when", Source: testSource, Grants: all, Subjects: all},
			"empty grants":                  {Name: "bad-grants", Source: testSource, When: []v1alpha1.ClaimCondition{{Claim: "sub", Values: []string{"a"}}}, Subjects: all},
			"empty subjects":                {Name: "bad-subjects", Source: testSource, When: []v1alpha1.ClaimCondition{{Claim: "sub", Values: []string{"a"}}}, Grants: all},
			"mixed wildcard grants":         {Name: "bad-wild-grants", Source: testSource, When: []v1alpha1.ClaimCondition{{Claim: "sub", Values: []string{"a"}}}, Grants: []string{"*", "pod-exec"}, Subjects: all},
			"mixed wildcard subjects":       {Name: "bad-wild-subjects", Source: testSource, When: []v1alpha1.ClaimCondition{{Claim: "sub", Values: []string{"a"}}}, Grants: all, Subjects: []string{"*", "jita-requester"}},
			"empty values":                  {Name: "bad-vals", Source: testSource, When: []v1alpha1.ClaimCondition{{Claim: "groups"}}, Grants: all, Subjects: all},
			"duplicate claim in when":       {Name: "dup-claim", Source: testSource, When: []v1alpha1.ClaimCondition{{Claim: "groups", Values: []string{"a"}}, {Claim: "groups", Values: []string{"b"}}}, Grants: all, Subjects: all},
			"email claim on kubernetes":     {Name: "bad-k8s-email", Source: "kubernetes", When: []v1alpha1.ClaimCondition{{Claim: "email", Values: []string{"alice@example.com"}}}, Grants: all, Subjects: all},
			"empty extra key on kubernetes": {Name: "bad-k8s-extra", Source: "kubernetes", When: []v1alpha1.ClaimCondition{{Claim: "extra.", Values: []string{"x"}}}, Grants: all, Subjects: all},
			"invalid source":                {Name: "bad-source", Source: "bad:source", When: []v1alpha1.ClaimCondition{{Claim: "sub", Values: []string{"a"}}}, Grants: all, Subjects: all},
			"maxAge with values":            {Name: "bad-maxage-vals", Source: testSource, When: []v1alpha1.ClaimCondition{{Claim: "auth_time", Values: []string{"2026-01-01T00:00:00Z"}, MaxAge: &metav1.Duration{Duration: 5 * time.Minute}}}, Grants: all, Subjects: all},
			"maxAge with notValues":         {Name: "bad-maxage-notvals", Source: testSource, When: []v1alpha1.ClaimCondition{{Claim: "auth_time", NotValues: []string{"x"}, MaxAge: &metav1.Duration{Duration: 5 * time.Minute}}}, Grants: all, Subjects: all},
			"maxAge zero":                   {Name: "bad-maxage-zero", Source: testSource, When: []v1alpha1.ClaimCondition{{Claim: "auth_time", MaxAge: &metav1.Duration{Duration: 0}}}, Grants: all, Subjects: all},
			"maxAge negative":               {Name: "bad-maxage-neg", Source: testSource, When: []v1alpha1.ClaimCondition{{Claim: "auth_time", MaxAge: &metav1.Duration{Duration: -time.Minute}}}, Grants: all, Subjects: all},
			"maxAge over 24h":               {Name: "bad-maxage-over", Source: testSource, When: []v1alpha1.ClaimCondition{{Claim: "auth_time", MaxAge: &metav1.Duration{Duration: 25 * time.Hour}}}, Grants: all, Subjects: all},
			"maxAge on kubernetes":          {Name: "bad-k8s-maxage", Source: "kubernetes", When: []v1alpha1.ClaimCondition{{Claim: "username", MaxAge: &metav1.Duration{Duration: 5 * time.Minute}}}, Grants: all, Subjects: all},
		} {
			var ac v1alpha1.AccessCatalog
			if err := adminClient.Get(ctx, types.NamespacedName{Name: "default"}, &ac); err != nil {
				t.Fatalf("get AccessCatalog: %v", err)
			}
			ac.Spec.Approvers = append(ac.Spec.Approvers, bad)
			if err := adminClient.Update(ctx, &ac); err == nil {
				t.Fatalf("expected invalid approver (%s) to be rejected", name)
			}
		}

		for name, bad := range map[string]v1alpha1.Subject{
			"non-kubernetes source": {Name: "bad-src", Source: testSource, When: []v1alpha1.ClaimCondition{{Claim: "sub", Values: []string{"a"}}}, Grants: all},
			"maxAge on subject":     {Name: "bad-age", Source: "kubernetes", When: []v1alpha1.ClaimCondition{{Claim: "username", MaxAge: &metav1.Duration{Duration: 5 * time.Minute}}}, Grants: all},
			"email on subject":      {Name: "bad-email", Source: "kubernetes", When: []v1alpha1.ClaimCondition{{Claim: "email", Values: []string{"a@b.c"}}}, Grants: all},
			"empty grants":          {Name: "bad-subj-grants", Source: "kubernetes", When: []v1alpha1.ClaimCondition{{Claim: "username", Values: []string{"system:serviceaccount:jita:a"}}}},
			"mixed wildcard grants": {Name: "bad-subj-wild", Source: "kubernetes", When: []v1alpha1.ClaimCondition{{Claim: "username", Values: []string{"system:serviceaccount:jita:a"}}}, Grants: []string{"*", "pod-exec"}},
		} {
			var ac v1alpha1.AccessCatalog
			if err := adminClient.Get(ctx, types.NamespacedName{Name: "default"}, &ac); err != nil {
				t.Fatalf("get AccessCatalog: %v", err)
			}
			ac.Spec.Subjects = append(ac.Spec.Subjects, bad)
			if err := adminClient.Update(ctx, &ac); err == nil {
				t.Fatalf("expected invalid subject (%s) to be rejected", name)
			}
		}

		// Reserved name "kubernetes" is rejected on IdentitySource by CRD CEL.
		if err := adminClient.Create(ctx, &v1alpha1.IdentitySource{
			ObjectMeta: metav1.ObjectMeta{Name: "kubernetes"},
			Spec: v1alpha1.IdentitySourceSpec{
				ServiceAccount: v1alpha1.ServiceAccountReference{Namespace: "jita-system", Name: "jita-web"},
			},
		}); err == nil {
			t.Fatal("expected IdentitySource named kubernetes to be rejected")
		}

		// AccessProvider requires at least one target mode.
		if err := adminClient.Create(ctx, &v1alpha1.AccessProvider{
			ObjectMeta: metav1.ObjectMeta{Name: "empty-modes"},
			Spec: v1alpha1.AccessProviderSpec{
				ServiceAccount: v1alpha1.ServiceAccountReference{Namespace: "jita-system", Name: "jita-controller"},
			},
		}); err == nil {
			t.Fatal("expected AccessProvider with empty target modes to be rejected")
		}
	})

	t.Run("restricts identity sources to their bound sources and decisions", func(t *testing.T) {
		webClient := impersonatedClient(t, cfg, scheme, webUsername, "system:masters")
		bobClient := impersonatedClient(t, cfg, scheme, "bob", "system:masters")

		// newRequest creates a request and moves it to phase as the controller.
		newRequestForGrant := func(t *testing.T, grant, target string, phase v1alpha1.Phase) *v1alpha1.AccessRequest {
			t.Helper()
			ar := &v1alpha1.AccessRequest{
				ObjectMeta: metav1.ObjectMeta{GenerateName: "web-", Namespace: "jita"},
				Spec: v1alpha1.AccessRequestSpec{
					Requester:    testRequester,
					RequesterUID: reqUID,
					Subject:      testRequesterSubject(),
					Grant:        grant,
					Target:       target,
					Duration:     dur(15 * time.Minute),
					Reason:       "test",
				},
			}
			if err := requesterClient.Create(ctx, ar); err != nil {
				t.Fatalf("create request: %v", err)
			}
			if phase == "" {
				return ar
			}
			if phase == v1alpha1.PhaseGranted {
				ar.Status.Phase = v1alpha1.PhasePending
				if err := controllerClient.Status().Update(ctx, ar); err != nil {
					t.Fatalf("set phase Pending: %v", err)
				}
				ar.Status.Approvals = []v1alpha1.Approval{aliceApproval(time.Now())}
				if err := aliceClient.Status().Update(ctx, ar); err != nil {
					t.Fatalf("append alice approval: %v", err)
				}
				ar.Status.Phase = v1alpha1.PhaseGranted
				ar.Status.GrantRef = "jita-" + grant + "-12345678"
				exp := metav1.NewTime(time.Now().Add(15 * time.Minute).Truncate(time.Second))
				ar.Status.ExpiresAt = &exp
				if err := controllerClient.Status().Update(ctx, ar); err != nil {
					t.Fatalf("set phase Granted: %v", err)
				}
				return ar
			}
			ar.Status.Phase = phase
			if err := controllerClient.Status().Update(ctx, ar); err != nil {
				t.Fatalf("set phase %s: %v", phase, err)
			}
			return ar
		}
		newRequest := func(t *testing.T, phase v1alpha1.Phase) *v1alpha1.AccessRequest {
			return newRequestForGrant(t, "pod-exec", "app", phase)
		}
		decide := func(ar *v1alpha1.AccessRequest, phase v1alpha1.Phase, decidedBy, entry string) *v1alpha1.AccessRequest {
			out := ar.DeepCopy()
			out.Status.Phase = phase
			out.Status.Decision = &v1alpha1.Decision{
				By:    decidedBy,
				At:    metav1.Now(),
				Entry: entry,
			}
			return out
		}
		webID := testSource + ":sub-erin"
		webApproval := func(by, entry, displayName string, claims map[string]v1alpha1.ClaimRecord) v1alpha1.Approval {
			recordedBy := webUsername
			if user, ok := strings.CutPrefix(by, "kubernetes:"); ok {
				recordedBy = user
			}
			return v1alpha1.Approval{
				By:          by,
				RecordedBy:  recordedBy,
				At:          metav1.Now(),
				Entry:       entry,
				DisplayName: displayName,
				Claims:      claims,
			}
		}
		appendApproval := func(ar *v1alpha1.AccessRequest, ap v1alpha1.Approval) *v1alpha1.AccessRequest {
			out := ar.DeepCopy()
			out.Status.Approvals = append(out.Status.Approvals, ap)
			return out
		}
		expectDenied := func(t *testing.T, err error, msg string) {
			t.Helper()
			if err == nil || !strings.Contains(err.Error(), msg) {
				t.Fatalf("expected admission to deny with %q, got %v", msg, err)
			}
		}

		t.Run("approves a Pending request as a listed source approver", func(t *testing.T) {
			for _, tc := range []struct {
				name  string
				grant string
				ap    v1alpha1.Approval
			}{
				{name: "sub", grant: "pod-exec", ap: webApproval(testSource+":sub-erin", "sso-erin", "Erin", map[string]v1alpha1.ClaimRecord{"sub": matchedClaim("sub-erin")})},
				{name: "groups", grant: "pod-exec", ap: webApproval(testSource+":sub-frank", "sso-approvers", "Frank", map[string]v1alpha1.ClaimRecord{"groups": matchedClaim("approvers")})},
				{name: "multi-condition AND with any-of values", grant: "pod-exec", ap: webApproval(testSource+":sub-sec", "sso-sec", "Sec", map[string]v1alpha1.ClaimRecord{"groups": matchedClaim("sec-team"), "amr": matchedClaim("hwk")})},
				{name: "grant-scoped group on listed grant", grant: "pod-exec", ap: webApproval(testSource+":sub-lead", "sso-pod-leads", "Lead", map[string]v1alpha1.ClaimRecord{"groups": matchedClaim("web-pod-leads")})},
				{name: "exact email", grant: "pod-exec", ap: webApproval(testSource+":sub-grace", "sso-grace", "Grace", map[string]v1alpha1.ClaimRecord{"email": matchedClaim("grace@example.com")})},
				{name: "values and notValues", grant: "pod-exec", ap: webApproval(testSource+":sub-staff", "sso-staff", "Staff", map[string]v1alpha1.ClaimRecord{"groups": {Matched: "staff", Absent: []string{"suspended"}}})},
				{name: "notValues only", grant: "pod-operator", ap: webApproval(testSource+":sub-int", "sso-internal", "Int", map[string]v1alpha1.ClaimRecord{"groups": {Absent: []string{"external"}}})},
				{name: "maxAge satisfied", grant: "pod-exec", ap: webApproval(testSource+":sub-fresh", "sso-fresh", "Fresh", map[string]v1alpha1.ClaimRecord{"groups": matchedClaim("fresh-admins"), "auth_time": matchedClaim(time.Now().Add(-2 * time.Minute).UTC().Format(time.RFC3339))})},
				{name: "maxAge within clock skew", grant: "pod-exec", ap: webApproval(testSource+":sub-fresh", "sso-fresh", "Fresh", map[string]v1alpha1.ClaimRecord{"groups": matchedClaim("fresh-admins"), "auth_time": matchedClaim(time.Now().Add(30 * time.Second).UTC().Format(time.RFC3339))})},
			} {
				t.Run(tc.name, func(t *testing.T) {
					ar := newRequestForGrant(t, tc.grant, "app", v1alpha1.PhasePending)
					if err := webClient.Status().Update(ctx, appendApproval(ar, tc.ap)); err != nil {
						t.Fatalf("expected web approval to be allowed: %v", err)
					}
				})
			}
		})

		t.Run("rejects approvals that don't identify an approver bound to this source", func(t *testing.T) {
			for _, tc := range []struct {
				name    string
				grant   string
				target  string
				ap      v1alpha1.Approval
				wantMsg string
			}{
				{name: "own username", grant: "pod-exec", target: "app", ap: webApproval(webUsername, "sso-erin", "Erin", map[string]v1alpha1.ClaimRecord{"sub": matchedClaim("sub-erin")})},
				{name: "Kubernetes approver username", grant: "pod-exec", target: "app", ap: func() v1alpha1.Approval { ap := aliceApproval(time.Now()); ap.RecordedBy = webUsername; return ap }()},
				{name: "unbound external source", grant: "pod-exec", target: "app", ap: webApproval("slack:U12345", "slack-u12345", "", map[string]v1alpha1.ClaimRecord{"sub": matchedClaim("U12345")})},
				{name: "missing entry", grant: "pod-exec", target: "app", ap: webApproval(testSource+":sub-erin", "", "", map[string]v1alpha1.ClaimRecord{"sub": matchedClaim("sub-erin")}), wantMsg: "entry"},
				{name: "wrong entry", grant: "pod-exec", target: "app", ap: webApproval(testSource+":sub-erin", "sso-approvers", "", map[string]v1alpha1.ClaimRecord{"sub": matchedClaim("sub-erin")})},
				{name: "missing claims", grant: "pod-exec", target: "app", ap: webApproval(testSource+":sub-erin", "sso-erin", "", nil), wantMsg: "claims"},
				{name: "tampered sub claim", grant: "pod-exec", target: "app", ap: webApproval(testSource+":sub-mallory", "sso-erin", "", map[string]v1alpha1.ClaimRecord{"sub": matchedClaim("sub-erin")})},
				{name: "empty subject", grant: "pod-exec", target: "app", ap: webApproval(testSource+":", "sso-approvers", "", map[string]v1alpha1.ClaimRecord{"groups": matchedClaim("approvers")})},
				{name: "unlisted group", grant: "pod-exec", target: "app", ap: webApproval(testSource+":sub-mallory", "sso-approvers", "", map[string]v1alpha1.ClaimRecord{"groups": matchedClaim("developers")})},
				{name: "multi-condition missing one claim", grant: "pod-exec", target: "app", ap: webApproval(testSource+":sub-sec", "sso-sec", "", map[string]v1alpha1.ClaimRecord{"groups": matchedClaim("sec-team")})},
				{name: "values and notValues missing absent proof", grant: "pod-exec", target: "app", ap: webApproval(testSource+":sub-staff", "sso-staff", "", map[string]v1alpha1.ClaimRecord{"groups": matchedClaim("staff")})},
				{name: "overlapping matched and absent rejected by CRD", grant: "pod-exec", target: "app", ap: webApproval(testSource+":sub-staff", "sso-staff", "", map[string]v1alpha1.ClaimRecord{"groups": {Matched: "staff", Absent: []string{"staff", "suspended"}}}), wantMsg: "both matched and absent"},
				{name: "grant-scoped group on unlisted grant", grant: "cluster-admin", target: "", ap: webApproval(testSource+":sub-lead", "sso-pod-leads", "", map[string]v1alpha1.ClaimRecord{"groups": matchedClaim("web-pod-leads")})},
				{name: "case-mismatched email rejected", grant: "pod-exec", target: "app", ap: webApproval(testSource+":sub-grace", "sso-grace", "", map[string]v1alpha1.ClaimRecord{"email": matchedClaim("Grace@Example.com")})},
				{name: "displayName alone without claims", grant: "pod-exec", target: "app", ap: webApproval(testSource+":sub-mallory", "sso-approvers", "approvers", nil), wantMsg: "claims"},
				{name: "maxAge stale", grant: "pod-exec", target: "app", ap: webApproval(testSource+":sub-fresh", "sso-fresh", "Fresh", map[string]v1alpha1.ClaimRecord{"groups": matchedClaim("fresh-admins"), "auth_time": matchedClaim(time.Now().Add(-10 * time.Minute).UTC().Format(time.RFC3339))})},
				{name: "maxAge future beyond clock skew", grant: "pod-exec", target: "app", ap: webApproval(testSource+":sub-fresh", "sso-fresh", "Fresh", map[string]v1alpha1.ClaimRecord{"groups": matchedClaim("fresh-admins"), "auth_time": matchedClaim(time.Now().Add(2 * time.Minute).UTC().Format(time.RFC3339))})},
				{name: "maxAge non-UTC timestamp", grant: "pod-exec", target: "app", ap: webApproval(testSource+":sub-fresh", "sso-fresh", "Fresh", map[string]v1alpha1.ClaimRecord{"groups": matchedClaim("fresh-admins"), "auth_time": matchedClaim(time.Now().Add(-time.Minute).In(time.FixedZone("EST", -5*3600)).Format(time.RFC3339))})},
				{name: "maxAge missing claim", grant: "pod-exec", target: "app", ap: webApproval(testSource+":sub-fresh", "sso-fresh", "Fresh", map[string]v1alpha1.ClaimRecord{"groups": matchedClaim("fresh-admins")})},
			} {
				t.Run(tc.name, func(t *testing.T) {
					ar := newRequestForGrant(t, tc.grant, tc.target, v1alpha1.PhasePending)
					err := webClient.Status().Update(ctx, appendApproval(ar, tc.ap))
					msg := tc.wantMsg
					if msg == "" {
						msg = "bound to this identity source"
					}
					expectDenied(t, err, msg)
				})
			}
		})

		t.Run("allows only Pending approval append or Deny and Approved/Granted to Revoked", func(t *testing.T) {
			erinAp := webApproval(webID, "sso-erin", "Erin", map[string]v1alpha1.ClaimRecord{"sub": matchedClaim("sub-erin")})
			for _, tc := range []struct {
				from, to v1alpha1.Phase
				appendAp bool
				allowed  bool
			}{
				{from: v1alpha1.PhasePending, to: v1alpha1.PhasePending, appendAp: true, allowed: true},
				{from: v1alpha1.PhasePending, to: v1alpha1.PhaseDenied, allowed: true},
				{from: v1alpha1.PhaseGranted, to: v1alpha1.PhaseRevoked, allowed: true},
				{from: "", to: "", appendAp: true},
				{from: "", to: v1alpha1.PhaseApproved, appendAp: true},
				{from: v1alpha1.PhasePending, to: v1alpha1.PhaseApproved, appendAp: true},
				{from: "", to: v1alpha1.PhaseDenied},
				{from: v1alpha1.PhasePending, to: v1alpha1.PhaseRevoked},
				{from: v1alpha1.PhasePending, to: v1alpha1.PhaseGranted},
				{from: v1alpha1.PhasePending, to: v1alpha1.PhaseExpired},
				{from: v1alpha1.PhaseGranted, to: v1alpha1.PhaseExpired},
				{from: v1alpha1.PhaseGranted, to: v1alpha1.PhaseDenied},
				{from: v1alpha1.PhaseDenied, to: v1alpha1.PhasePending},
				{from: v1alpha1.PhaseRevoked, to: v1alpha1.PhaseGranted},
			} {
				t.Run(fmt.Sprintf("%s to %s (append=%v)", tc.from, tc.to, tc.appendAp), func(t *testing.T) {
					ar := newRequest(t, tc.from)
					var next *v1alpha1.AccessRequest
					switch {
					case tc.appendAp:
						next = appendApproval(ar, erinAp)
						next.Status.Phase = tc.to
					case tc.to == v1alpha1.PhaseDenied || tc.to == v1alpha1.PhaseRevoked:
						next = decide(ar, tc.to, webID, "sso-erin")
					default:
						next = ar.DeepCopy()
						next.Status.Phase = tc.to
					}
					err := webClient.Status().Update(ctx, next)
					if tc.allowed && err != nil {
						t.Fatalf("expected web transition to be allowed: %v", err)
					}
					if !tc.allowed && err == nil {
						t.Fatal("expected admission to deny the transition")
					}
				})
			}
		})

		t.Run("revokes an Approved request", func(t *testing.T) {
			ar := newRequest(t, v1alpha1.PhasePending)
			withAp := appendApproval(ar, aliceApproval(time.Now()))
			if err := aliceClient.Status().Update(ctx, withAp); err != nil {
				t.Fatalf("append approval: %v", err)
			}
			approved := withAp.DeepCopy()
			approved.Status.Phase = v1alpha1.PhaseApproved
			if err := controllerClient.Status().Update(ctx, approved); err != nil {
				t.Fatalf("controller mark Approved: %v", err)
			}
			if err := webClient.Status().Update(ctx, decide(approved, v1alpha1.PhaseRevoked, webID, "sso-erin")); err != nil {
				t.Fatalf("expected the web interface to revoke an Approved request: %v", err)
			}
		})

		t.Run("can't change approval or grant fields on deny or revoke", func(t *testing.T) {
			erinAp := webApproval(webID, "sso-erin", "Erin", map[string]v1alpha1.ClaimRecord{"sub": matchedClaim("sub-erin")})
			ar := newRequest(t, v1alpha1.PhasePending)
			deny := decide(ar, v1alpha1.PhaseDenied, webID, "sso-erin")
			deny.Status.Approvals = append(deny.Status.Approvals, erinAp)
			expectDenied(t, webClient.Status().Update(ctx, deny), "without changing status.phase")

			granted := newRequest(t, v1alpha1.PhaseGranted)
			revoke := decide(granted, v1alpha1.PhaseRevoked, webID, "sso-erin")
			revoke.Status.Approvals = append(revoke.Status.Approvals, erinAp)
			expectDenied(t, webClient.Status().Update(ctx, revoke), "while Pending")

			revoke = decide(granted, v1alpha1.PhaseRevoked, webID, "sso-erin")
			revoke.Status.GrantRef = "jita-pod-exec-other"
			expectDenied(t, webClient.Status().Update(ctx, revoke), "only a registered AccessProvider controller for this request can set")

			pending := newRequest(t, v1alpha1.PhasePending)
			approve := appendApproval(pending, erinAp)
			exp := metav1.NewTime(time.Now().Add(24 * time.Hour).Truncate(time.Second))
			approve.Status.ExpiresAt = &exp
			expectDenied(t, webClient.Status().Update(ctx, approve), "only a registered AccessProvider controller for this request can set")
		})

		t.Run("decisions name an approver", func(t *testing.T) {
			ar := newRequest(t, v1alpha1.PhasePending)
			expectDenied(t, webClient.Status().Update(ctx, decide(ar, v1alpha1.PhaseDenied, webUsername, "sso-erin")), "status.decision.by must match")
			expectDenied(t, webClient.Status().Update(ctx, decide(ar, v1alpha1.PhaseDenied, "slack:U12345", "slack-u12345")), "status.decision.by must match")
			expectDenied(t, webClient.Status().Update(ctx, decide(ar, v1alpha1.PhaseDenied, webID, "")), "entry")
			expectDenied(t, bobClient.Status().Update(ctx, decide(ar, v1alpha1.PhaseDenied, "kubernetes:bob", "alice")), "only approvers in the default AccessCatalog may deny")
			saClient := impersonatedClient(t, cfg, scheme, "system:serviceaccount:jita:intruder", "system:masters", "platform-admins")
			expectDenied(t, saClient.Status().Update(ctx, decide(ar, v1alpha1.PhaseDenied, "kubernetes:system:serviceaccount:jita:intruder", "platform-admins")), "only approvers in the default AccessCatalog may deny")
			// Grant-scoped Kubernetes group cannot deny an unlisted grant.
			clusterReq := newRequestForGrant(t, "cluster-admin", "", v1alpha1.PhasePending)
			podLeadClient := impersonatedClient(t, cfg, scheme, "ivan", "system:masters", "pod-leads")
			expectDenied(t, podLeadClient.Status().Update(ctx, decide(clusterReq, v1alpha1.PhaseDenied, "kubernetes:ivan", "pod-leads")), "only approvers in the default AccessCatalog may deny")

			heidiClient := impersonatedClient(t, cfg, scheme, "heidi", "system:masters", "sre")
			expectDenied(t, heidiClient.Status().Update(ctx, decide(ar, v1alpha1.PhaseDenied, "kubernetes:heidi", "")), "entry")
			if err := heidiClient.Status().Update(ctx, decide(ar, v1alpha1.PhaseDenied, "kubernetes:heidi", "platform-admins")); err != nil {
				t.Fatalf("expected an any-of group approver to deny: %v", err)
			}
		})

		t.Run("can't create or update requests", func(t *testing.T) {
			expectDenied(t, webClient.Create(ctx, podExecRequest("web-create-", testRequester, reqUID)), "must be the ServiceAccount creating the request")

			ar := newRequest(t, v1alpha1.PhasePending)
			relPatch := client.RawPatch(types.MergePatchType, []byte(`{"spec":{"released":true}}`))
			expectDenied(t, webClient.Patch(ctx, ar, relPatch), "may only write AccessRequest status")
			labelPatch := client.RawPatch(types.MergePatchType, []byte(`{"metadata":{"labels":{"x":"y"}}}`))
			expectDenied(t, webClient.Patch(ctx, ar, labelPatch), "may only write AccessRequest status")
		})

		t.Run("Kubernetes claims are verified against userInfo, honor multi-condition AND, notValues, and grants, and ServiceAccounts match only by username", func(t *testing.T) {
			heidiClient := impersonatedClient(t, cfg, scheme, "heidi", "system:masters", "platform-admins")
			ar := newRequest(t, v1alpha1.PhasePending)
			// Claiming a group heidi is not in (sre) fails userInfo verification.
			expectDenied(t, heidiClient.Status().Update(ctx, appendApproval(ar, webApproval("kubernetes:heidi", "platform-admins", "", map[string]v1alpha1.ClaimRecord{"groups": matchedClaim("sre")}))), "only approvers in the default AccessCatalog")
			// Claiming another user's username fails userInfo verification.
			expectDenied(t, heidiClient.Status().Update(ctx, appendApproval(ar, webApproval("kubernetes:heidi", "alice", "", map[string]v1alpha1.ClaimRecord{"username": matchedClaim("alice")}))), "only approvers in the default AccessCatalog")
			// Claiming an extra value heidi doesn't hold fails userInfo verification.
			expectDenied(t, heidiClient.Status().Update(ctx, appendApproval(ar, webApproval("kubernetes:heidi", "ops-prod", "", map[string]v1alpha1.ClaimRecord{"groups": matchedClaim("platform-admins"), "extra.env": matchedClaim("prod")}))), "only approvers in the default AccessCatalog")

			// Claiming contractors is absent when caller IS in contractors fails userInfo verification.
			contractorClient := impersonatedClient(t, cfg, scheme, "con", "system:masters", "oncall", "contractors")
			expectDenied(t, contractorClient.Status().Update(ctx, appendApproval(ar, webApproval("kubernetes:con", "oncall", "", map[string]v1alpha1.ClaimRecord{"groups": {Matched: "oncall", Absent: []string{"contractors"}}}))), "only approvers in the default AccessCatalog")
			// Contractor also cannot deny via the oncall-not-contractors entry.
			expectDenied(t, contractorClient.Status().Update(ctx, decide(ar, v1alpha1.PhaseDenied, "kubernetes:con", "oncall")), "only approvers in the default AccessCatalog")
			// Oncall without contractors succeeds on approve.
			oncallClient := impersonatedClient(t, cfg, scheme, "oncall-user", "system:masters", "oncall")
			arOncall := newRequest(t, v1alpha1.PhasePending)
			if err := oncallClient.Status().Update(ctx, appendApproval(arOncall, webApproval("kubernetes:oncall-user", "oncall", "", map[string]v1alpha1.ClaimRecord{"groups": {Matched: "oncall", Absent: []string{"contractors"}}}))); err != nil {
				t.Fatalf("expected oncall without contractors to approve: %v", err)
			}

			// notValues-only on username: blocked-user rejected, other human allowed, ServiceAccount rejected!
			nsAdminReq := newRequestForGrant(t, "namespace-admin", "app", v1alpha1.PhasePending)
			blockedClient := impersonatedClient(t, cfg, scheme, "blocked-user", "system:masters")
			expectDenied(t, blockedClient.Status().Update(ctx, appendApproval(nsAdminReq, webApproval("kubernetes:blocked-user", "not-blocked", "", map[string]v1alpha1.ClaimRecord{"username": {Absent: []string{"blocked-user"}}}))), "only approvers in the default AccessCatalog")
			saNotValClient := impersonatedClient(t, cfg, scheme, "system:serviceaccount:ops:other-bot", "system:masters")
			expectDenied(t, saNotValClient.Status().Update(ctx, appendApproval(nsAdminReq, webApproval("kubernetes:system:serviceaccount:ops:other-bot", "not-blocked", "", map[string]v1alpha1.ClaimRecord{"username": {Absent: []string{"blocked-user"}}}))), "only approvers in the default AccessCatalog")
			expectDenied(t, saNotValClient.Status().Update(ctx, decide(nsAdminReq, v1alpha1.PhaseDenied, "kubernetes:system:serviceaccount:ops:other-bot", "not-blocked")), "only approvers in the default AccessCatalog")
			if err := bobClient.Status().Update(ctx, appendApproval(nsAdminReq, webApproval("kubernetes:bob", "not-blocked", "", map[string]v1alpha1.ClaimRecord{"username": {Absent: []string{"blocked-user"}}}))); err != nil {
				t.Fatalf("expected non-blocked human to approve via username notValues: %v", err)
			}

			podLeadClient := impersonatedClient(t, cfg, scheme, "ivan", "system:masters", "pod-leads")
			clusterReq := newRequestForGrant(t, "cluster-admin", "", v1alpha1.PhasePending)
			expectDenied(t, podLeadClient.Status().Update(ctx, appendApproval(clusterReq, webApproval("kubernetes:ivan", "pod-leads", "", map[string]v1alpha1.ClaimRecord{"groups": matchedClaim("pod-leads")}))), "only approvers in the default AccessCatalog")

			saClient := impersonatedClient(t, cfg, scheme, "system:serviceaccount:ops:unlisted-bot", "system:masters", "system:serviceaccounts", "platform-admins")
			for entry, group := range map[string]string{"sa-group": "system:serviceaccounts", "platform-admins": "platform-admins"} {
				err := saClient.Status().Update(ctx, appendApproval(ar, webApproval("kubernetes:system:serviceaccount:ops:unlisted-bot", entry, "", map[string]v1alpha1.ClaimRecord{"groups": matchedClaim(group)})))
				expectDenied(t, err, "only approvers in the default AccessCatalog")
			}

			// Multi-condition Kubernetes entry with groups + extra.env verified against userInfo.
			opsCfg := rest.CopyConfig(cfg)
			opsCfg.Impersonate = rest.ImpersonationConfig{
				UserName: "ops-user",
				Groups:   []string{"system:masters", "ops"},
				Extra:    map[string][]string{"env": {"prod"}},
			}
			opsClient, err := client.New(opsCfg, client.Options{Scheme: scheme})
			if err != nil {
				t.Fatalf("create ops client: %v", err)
			}
			// Missing extra.env fails multi-condition AND.
			expectDenied(t, opsClient.Status().Update(ctx, appendApproval(ar, webApproval("kubernetes:ops-user", "ops-prod", "", map[string]v1alpha1.ClaimRecord{"groups": matchedClaim("ops")}))), "only approvers in the default AccessCatalog")
			// Recording both verified claims succeeds.
			if err := opsClient.Status().Update(ctx, appendApproval(ar, webApproval("kubernetes:ops-user", "ops-prod", "", map[string]v1alpha1.ClaimRecord{"groups": matchedClaim("ops"), "extra.env": matchedClaim("prod")}))); err != nil {
				t.Fatalf("expected multi-condition kubernetes approver with extra claim to succeed: %v", err)
			}

			ar2 := newRequest(t, v1alpha1.PhasePending)
			if err := heidiClient.Status().Update(ctx, appendApproval(ar2, webApproval("kubernetes:heidi", "platform-admins", "", map[string]v1alpha1.ClaimRecord{"groups": matchedClaim("platform-admins")}))); err != nil {
				t.Fatalf("expected a group approver to approve: %v", err)
			}
		})

		t.Run("CLI approvers cannot set status.approvals[].displayName", func(t *testing.T) {
			ar := newRequest(t, v1alpha1.PhasePending)
			err := aliceClient.Status().Update(ctx, appendApproval(ar, webApproval("kubernetes:alice", "alice", "Erin Example (Security)", map[string]v1alpha1.ClaimRecord{"username": matchedClaim("alice")})))
			expectDenied(t, err, "displayName")
		})

		t.Run("Kubernetes users can't record external source identities", func(t *testing.T) {
			lookalike := testSource + ":sub-kube"
			kubeClient := impersonatedClient(t, cfg, scheme, lookalike, "system:masters")
			ar := newRequest(t, v1alpha1.PhasePending)
			badAp := webApproval(lookalike, "k8s-lookalike", "", map[string]v1alpha1.ClaimRecord{"username": matchedClaim(lookalike)})
			badAp.RecordedBy = lookalike
			expectDenied(t, kubeClient.Status().Update(ctx, appendApproval(ar, badAp)), "kubernetes:<username>")
			expectDenied(t, kubeClient.Status().Update(ctx, decide(ar, v1alpha1.PhaseDenied, lookalike, "k8s-lookalike")), "status.decision.by must match")
			// Recording under kubernetes: succeeds for a listed kubernetes username.
			if err := kubeClient.Status().Update(ctx, appendApproval(ar, webApproval("kubernetes:"+lookalike, "k8s-lookalike", "", map[string]v1alpha1.ClaimRecord{"username": matchedClaim(lookalike)}))); err != nil {
				t.Fatalf("expected kubernetes-prefixed lookalike username to succeed: %v", err)
			}
		})

		t.Run("CLI approvers must be listed and can't claim an external identity", func(t *testing.T) {
			ar := newRequest(t, v1alpha1.PhasePending)
			expectDenied(t, bobClient.Status().Update(ctx, appendApproval(ar, webApproval("kubernetes:bob", "alice", "", map[string]v1alpha1.ClaimRecord{"username": matchedClaim("bob")}))), "only approvers in the default AccessCatalog")
			forgedExt := webApproval(webID, "sso-erin", "Erin", map[string]v1alpha1.ClaimRecord{"sub": matchedClaim("sub-erin")})
			forgedExt.RecordedBy = "alice"
			expectDenied(t, aliceClient.Status().Update(ctx, appendApproval(ar, forgedExt)), "kubernetes:<username>")
			if err := aliceClient.Status().Update(ctx, appendApproval(ar, aliceApproval(time.Now()))); err != nil {
				t.Fatalf("expected a listed CLI approver to approve: %v", err)
			}
		})

		t.Run("enforces approver subjects on approve, deny, and revoke for kubernetes and external sources", func(t *testing.T) {
			var origSubjects []v1alpha1.Subject
			var origApprovers []v1alpha1.Approver
			err := retry.RetryOnConflict(retry.DefaultRetry, func() error {
				var ac v1alpha1.AccessCatalog
				if err := adminClient.Get(ctx, types.NamespacedName{Name: v1alpha1.DefaultAccessCatalogName}, &ac); err != nil {
					return err
				}
				if origSubjects == nil {
					origSubjects = slices.Clone(ac.Spec.Subjects)
					origApprovers = slices.Clone(ac.Spec.Approvers)
				}
				ac.Spec.Subjects = []v1alpha1.Subject{saSubjectEntry("jita-requester", testRequester), saSubjectEntry("agent-a", agentA)}
				ac.Spec.Approvers = append(slices.Clone(origApprovers),
					v1alpha1.Approver{Name: "agent-a-leads", Source: "kubernetes", When: []v1alpha1.ClaimCondition{{Claim: "groups", Values: []string{"agent-a-leads"}}}, Grants: []string{"*"}, Subjects: []string{"agent-a"}},
					v1alpha1.Approver{Name: "sso-agent-a-leads", Source: testSource, When: []v1alpha1.ClaimCondition{{Claim: "groups", Values: []string{"web-agent-a-leads"}}}, Grants: []string{"*"}, Subjects: []string{"agent-a"}},
				)
				return adminClient.Update(ctx, &ac)
			})
			if err != nil {
				t.Fatalf("add agent-a subject and approvers: %v", err)
			}
			defer func() {
				_ = retry.RetryOnConflict(retry.DefaultRetry, func() error {
					var ac v1alpha1.AccessCatalog
					if err := adminClient.Get(ctx, types.NamespacedName{Name: v1alpha1.DefaultAccessCatalogName}, &ac); err != nil {
						return err
					}
					ac.Spec.Subjects = origSubjects
					ac.Spec.Approvers = origApprovers
					return adminClient.Update(ctx, &ac)
				})
			}()

			aUID := saUID(t, ctx, adminClient, agentA)
			aClient := impersonatedClientWithUID(t, cfg, scheme, agentAUsername, aUID, "system:masters")
			k8sScoped := impersonatedClient(t, cfg, scheme, "scoped-lead", "system:masters", "agent-a-leads")

			// Wait until admission observes agent-a in spec.subjects.
			waitUntil(t, 10*time.Second, "VAP observes agent-a subject", func() bool {
				probe := podExecRequest("subj-probe-", agentA, aUID)
				if err := aClient.Create(ctx, probe); err != nil {
					return false
				}
				_ = adminClient.Delete(ctx, probe)
				return true
			})

			newAgentAReq := func(phase v1alpha1.Phase) *v1alpha1.AccessRequest {
				ar := podExecRequest("agent-a-scope-", agentA, aUID)
				if err := aClient.Create(ctx, ar); err != nil {
					t.Fatalf("create agent-a request: %v", err)
				}
				if phase == v1alpha1.PhaseGranted {
					ar.Status.Phase = v1alpha1.PhasePending
					if err := controllerClient.Status().Update(ctx, ar); err != nil {
						t.Fatalf("set Pending: %v", err)
					}
					ar.Status.Approvals = []v1alpha1.Approval{aliceApproval(time.Now())}
					if err := aliceClient.Status().Update(ctx, ar); err != nil {
						t.Fatalf("append alice approval: %v", err)
					}
					ar.Status.Phase = v1alpha1.PhaseGranted
					ar.Status.GrantRef = "jita-pod-exec-12345678"
					exp := metav1.NewTime(time.Now().Add(15 * time.Minute).Truncate(time.Second))
					ar.Status.ExpiresAt = &exp
					if err := controllerClient.Status().Update(ctx, ar); err != nil {
						t.Fatalf("set Granted: %v", err)
					}
					return ar
				}
				ar.Status.Phase = phase
				if err := controllerClient.Status().Update(ctx, ar); err != nil {
					t.Fatalf("set phase %s: %v", phase, err)
				}
				return ar
			}

			k8sAp := webApproval("kubernetes:scoped-lead", "agent-a-leads", "", map[string]v1alpha1.ClaimRecord{"groups": matchedClaim("agent-a-leads")})
			ssoAp := webApproval(testSource+":sub-alead", "sso-agent-a-leads", "A Lead", map[string]v1alpha1.ClaimRecord{"groups": matchedClaim("web-agent-a-leads")})

			// Out-of-scope subject (jita-requester): reject approve, deny, revoke for both k8s and sso.
			otherPending := newRequest(t, v1alpha1.PhasePending)
			otherGranted := newRequest(t, v1alpha1.PhaseGranted)
			expectDenied(t, k8sScoped.Status().Update(ctx, appendApproval(otherPending, k8sAp)), "only approvers in the default AccessCatalog")
			expectDenied(t, k8sScoped.Status().Update(ctx, decide(otherPending, v1alpha1.PhaseDenied, "kubernetes:scoped-lead", "agent-a-leads")), "only approvers in the default AccessCatalog")
			expectDenied(t, k8sScoped.Status().Update(ctx, decide(otherGranted, v1alpha1.PhaseRevoked, "kubernetes:scoped-lead", "agent-a-leads")), "only approvers in the default AccessCatalog")

			expectDenied(t, webClient.Status().Update(ctx, appendApproval(otherPending, ssoAp)), "bound to this identity source")
			expectDenied(t, webClient.Status().Update(ctx, decide(otherPending, v1alpha1.PhaseDenied, testSource+":sub-alead", "sso-agent-a-leads")), "status.decision.by must match")
			expectDenied(t, webClient.Status().Update(ctx, decide(otherGranted, v1alpha1.PhaseRevoked, testSource+":sub-alead", "sso-agent-a-leads")), "status.decision.by must match")

			// In-scope subject (agent-a): allow approve, deny, revoke for both k8s and sso.
			if err := k8sScoped.Status().Update(ctx, appendApproval(newAgentAReq(v1alpha1.PhasePending), k8sAp)); err != nil {
				t.Fatalf("k8s subject-scoped approve for agent-a failed: %v", err)
			}
			if err := k8sScoped.Status().Update(ctx, decide(newAgentAReq(v1alpha1.PhasePending), v1alpha1.PhaseDenied, "kubernetes:scoped-lead", "agent-a-leads")); err != nil {
				t.Fatalf("k8s subject-scoped deny for agent-a failed: %v", err)
			}
			if err := k8sScoped.Status().Update(ctx, decide(newAgentAReq(v1alpha1.PhaseGranted), v1alpha1.PhaseRevoked, "kubernetes:scoped-lead", "agent-a-leads")); err != nil {
				t.Fatalf("k8s subject-scoped revoke for agent-a failed: %v", err)
			}
			if err := webClient.Status().Update(ctx, appendApproval(newAgentAReq(v1alpha1.PhasePending), ssoAp)); err != nil {
				t.Fatalf("sso subject-scoped approve for agent-a failed: %v", err)
			}
			if err := webClient.Status().Update(ctx, decide(newAgentAReq(v1alpha1.PhasePending), v1alpha1.PhaseDenied, testSource+":sub-alead", "sso-agent-a-leads")); err != nil {
				t.Fatalf("sso subject-scoped deny for agent-a failed: %v", err)
			}
			if err := webClient.Status().Update(ctx, decide(newAgentAReq(v1alpha1.PhaseGranted), v1alpha1.PhaseRevoked, testSource+":sub-alead", "sso-agent-a-leads")); err != nil {
				t.Fatalf("sso subject-scoped revoke for agent-a failed: %v", err)
			}
		})
	})

	t.Run("fails closed when default AccessCatalog is deleted", func(t *testing.T) {
		var ap v1alpha1.AccessCatalog
		if err := adminClient.Get(ctx, types.NamespacedName{Name: "default"}, &ap); err != nil {
			t.Fatalf("get access catalog: %v", err)
		}
		if err := adminClient.Delete(ctx, &ap); err != nil {
			t.Fatalf("delete access catalog: %v", err)
		}
		waitUntil(t, 10*time.Second, "VAP denies when AccessCatalog is missing", func() bool {
			ar := &v1alpha1.AccessRequest{
				ObjectMeta: metav1.ObjectMeta{GenerateName: "no-pol-", Namespace: "jita"},
				Spec: v1alpha1.AccessRequestSpec{
					Requester:    testRequester,
					RequesterUID: reqUID,
					Subject:      testRequesterSubject(),
					Grant:        "pod-exec",
					Target:       "app",
					Reason:       "test",
				},
			}
			err := requesterClient.Create(ctx, ar)
			if err == nil {
				_ = adminClient.Delete(ctx, ar)
				return false
			}
			return true
		})
	})
}

func TestControllerLifecycleAndSecurity(t *testing.T) {
	cfg, c, scheme := startTestEnv(t)
	ctx := context.Background()

	var accessCatalog v1alpha1.AccessCatalog
	applyManifestYAML(t, ctx, c, filepath.Join("..", "..", "examples", "accesscatalog.yaml"), &accessCatalog)
	var k8sAP v1alpha1.AccessProvider
	applyManifestYAML(t, ctx, c, filepath.Join("..", "..", "deploy", "controller", "accessprovider.yaml"), &k8sAP)
	accessCatalog.Spec.Approvers = append(accessCatalog.Spec.Approvers, testApprovers()...)
	accessCatalog.Spec.Approvers = append(accessCatalog.Spec.Approvers, v1alpha1.Approver{
		Name:     "sso-agent-a-leads",
		Source:   testSource,
		When:     []v1alpha1.ClaimCondition{{Claim: "groups", Values: []string{"web-agent-a-leads"}}},
		Grants:   []string{"*"},
		Subjects: []string{agentA.Name},
	})

	// Add a kubernetes grant without a namespaceSelector to verify catalog
	// namespaceSelector is the sole namespace filter, plus a grant with bad
	// config to verify provider config validation.
	accessCatalog.Spec.Grants = append(accessCatalog.Spec.Grants,
		v1alpha1.CatalogGrant{
			Name:            "unrestricted-k8s",
			Provider:        k8sprovider.ProviderName,
			DefaultDuration: metav1.Duration{Duration: 15 * time.Minute},
			MaxDuration:     metav1.Duration{Duration: time.Hour},
			Target:          v1alpha1.TargetRequired,
			Config:          &apiextensionsv1.JSON{Raw: []byte(`{"clusterRole":"jita-secrets-reader"}`)},
		},
		v1alpha1.CatalogGrant{
			Name:            "bad-config-k8s",
			Provider:        k8sprovider.ProviderName,
			DefaultDuration: metav1.Duration{Duration: 15 * time.Minute},
			MaxDuration:     metav1.Duration{Duration: time.Hour},
			Target:          v1alpha1.TargetRequired,
			Config:          &apiextensionsv1.JSON{Raw: []byte(`{"clusterRole":"admin","bogus":true}`)},
		},
	)
	accessCatalog.Spec.Subjects = []v1alpha1.Subject{
		saSubjectEntry(testRequester.Name, testRequester),
		saSubjectEntry(agentA.Name, agentA),
		saSubjectEntry(agentB.Name, agentB),
	}
	if err := c.Update(ctx, &accessCatalog); err != nil {
		t.Fatalf("update AccessCatalog: %v", err)
	}
	if err := c.Create(ctx, &v1alpha1.IdentitySource{
		ObjectMeta: metav1.ObjectMeta{Name: testSource},
		Spec: v1alpha1.IdentitySourceSpec{
			ServiceAccount: v1alpha1.ServiceAccountReference{Namespace: "jita-system", Name: "jita-web"},
		},
	}); err != nil {
		t.Fatalf("create sso IdentitySource: %v", err)
	}
	setCatalogBindings(t, ctx, c,
		map[string]v1alpha1.AccessProviderBinding{
			k8sprovider.ProviderName: {Username: testControllerUsername, TargetModes: []v1alpha1.TargetMode{v1alpha1.TargetRequired, v1alpha1.TargetNone}},
		},
		map[string]string{testSource: webUsername},
	)

	reqUID := saUID(t, ctx, c, testRequester)
	aUID := saUID(t, ctx, c, agentA)
	bUID := saUID(t, ctx, c, agentB)

	startController(t, cfg, scheme, 3*time.Second, k8sprovider.New())
	waitUntil(t, 10*time.Second, "AccessProvider status populated", func() bool {
		var cur v1alpha1.AccessProvider
		return c.Get(ctx, types.NamespacedName{Name: k8sprovider.ProviderName}, &cur) == nil &&
			cur.Status.ObservedCatalogGeneration >= accessCatalog.Generation &&
			len(cur.Status.Grants) > 0
	})

	approveAndWait := func(t *testing.T, ar *v1alpha1.AccessRequest, want v1alpha1.Phase) v1alpha1.AccessRequest {
		t.Helper()
		key := client.ObjectKeyFromObject(ar)
		var cur v1alpha1.AccessRequest
		waitUntil(t, 10*time.Second, "phase Pending", func() bool {
			return c.Get(ctx, key, &cur) == nil && cur.Status.Phase == v1alpha1.PhasePending
		})
		cur.Status.Approvals = append(cur.Status.Approvals, aliceApproval(time.Now()))
		if err := c.Status().Update(ctx, &cur); err != nil {
			t.Fatalf("approve request: %v", err)
		}
		waitUntil(t, 10*time.Second, "phase "+string(want), func() bool {
			return c.Get(ctx, key, &cur) == nil && cur.Status.Phase == want
		})
		return cur
	}

	t.Run("namespace grant lifecycle: Pending -> Approved -> Granted -> Released", func(t *testing.T) {
		ar := &v1alpha1.AccessRequest{
			ObjectMeta: metav1.ObjectMeta{GenerateName: "ns-rel-", Namespace: "jita"},
			Spec: v1alpha1.AccessRequestSpec{
				Requester:    testRequester,
				RequesterUID: reqUID,
				Subject:      testRequesterSubject(),
				Grant:        "secrets-reader",
				Target:       "app",
				Duration:     dur(30 * time.Minute),
				Reason:       "check app secret",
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
		cur.Status.Approvals = append(cur.Status.Approvals, aliceApproval(time.Now()))
		if err := c.Status().Update(ctx, &cur); err != nil {
			t.Fatalf("approve request: %v", err)
		}

		waitUntil(t, 10*time.Second, "phase Granted", func() bool {
			return c.Get(ctx, key, &cur) == nil && cur.Status.Phase == v1alpha1.PhaseGranted
		})

		wantRef := k8sprovider.BindingName("secrets-reader", cur.UID)
		if cur.Status.GrantRef != wantRef {
			t.Fatalf("grantRef = %q, want %q", cur.Status.GrantRef, wantRef)
		}
		if cur.Status.ExpiresAt == nil || !cur.Status.ExpiresAt.After(time.Now()) {
			t.Fatalf("unexpected expiresAt: %v", cur.Status.ExpiresAt)
		}
		if len(cur.Finalizers) != 0 {
			t.Fatalf("AccessRequest must not have finalizers, got %v", cur.Finalizers)
		}

		var rb rbacv1.RoleBinding
		if err := c.Get(ctx, types.NamespacedName{Namespace: "app", Name: cur.Status.GrantRef}, &rb); err != nil {
			t.Fatalf("get RoleBinding: %v", err)
		}
		if rb.Labels[k8sprovider.LabelManagedBy] != "jita" ||
			rb.Labels[k8sprovider.LabelRole] != "secrets-reader" ||
			rb.Labels[k8sprovider.LabelRequest] != cur.Name ||
			rb.Labels[k8sprovider.LabelRequestNamespace] != "jita" ||
			rb.Labels[k8sprovider.LabelRequestUID] != string(cur.UID) {
			t.Fatalf("unexpected RoleBinding labels: %v", rb.Labels)
		}
		if len(rb.Labels) != 5 {
			t.Fatalf("expected exactly 5 labels on RoleBinding, got %v", rb.Labels)
		}
		if rb.Annotations[k8sprovider.AnnotationReason] != "check app secret" {
			t.Fatalf("unexpected reason annotation: %v", rb.Annotations)
		}
		if rb.RoleRef.APIGroup != rbacv1.GroupName || rb.RoleRef.Kind != "ClusterRole" || rb.RoleRef.Name != "jita-secrets-reader" {
			t.Fatalf("unexpected RoleRef: %+v", rb.RoleRef)
		}
		if len(rb.Subjects) != 1 || rb.Subjects[0] != (rbacv1.Subject{Kind: "ServiceAccount", Name: "jita-requester", Namespace: "jita"}) {
			t.Fatalf("unexpected Subjects: %+v", rb.Subjects)
		}

		if err := c.Patch(ctx, &cur, client.RawPatch(types.MergePatchType, []byte(`{"spec":{"released":true}}`))); err != nil {
			t.Fatalf("release patch: %v", err)
		}

		waitUntil(t, 10*time.Second, "phase Released and RoleBinding deleted", func() bool {
			var latest v1alpha1.AccessRequest
			if c.Get(ctx, key, &latest) != nil || latest.Status.Phase != v1alpha1.PhaseReleased {
				return false
			}
			var check rbacv1.RoleBinding
			return apierrors.IsNotFound(c.Get(ctx, types.NamespacedName{Namespace: "app", Name: cur.Status.GrantRef}, &check))
		})
	})

	t.Run("binds only the subject that requested the grant", func(t *testing.T) {
		ar := podExecRequest("agent-a-only-", agentA, aUID)
		if err := c.Create(ctx, ar); err != nil {
			t.Fatalf("create request: %v", err)
		}
		granted := approveAndWait(t, ar, v1alpha1.PhaseGranted)

		var rb rbacv1.RoleBinding
		if err := c.Get(ctx, types.NamespacedName{Namespace: "app", Name: granted.Status.GrantRef}, &rb); err != nil {
			t.Fatalf("get RoleBinding: %v", err)
		}
		want := rbacv1.Subject{Kind: "ServiceAccount", Namespace: "jita", Name: "agent-a"}
		if len(rb.Subjects) != 1 || rb.Subjects[0] != want {
			t.Fatalf("RoleBinding subjects = %+v, want only %+v", rb.Subjects, want)
		}
	})

	t.Run("removing a subject ends its grants and refuses new ones", func(t *testing.T) {
		defer setSubjects(t, ctx, c,
			saSubjectEntry(testRequester.Name, testRequester),
			saSubjectEntry(agentA.Name, agentA),
			saSubjectEntry(agentB.Name, agentB),
		)

		// Requests are created right before approval because Pending requests
		// expire after 3s in this test.
		aReq := podExecRequest("removed-a-", agentA, aUID)
		if err := c.Create(ctx, aReq); err != nil {
			t.Fatalf("create request: %v", err)
		}
		aGranted := approveAndWait(t, aReq, v1alpha1.PhaseGranted)
		bReq := podExecRequest("kept-b-", agentB, bUID)
		if err := c.Create(ctx, bReq); err != nil {
			t.Fatalf("create request: %v", err)
		}
		bGranted := approveAndWait(t, bReq, v1alpha1.PhaseGranted)

		setSubjects(t, ctx, c,
			saSubjectEntry(testRequester.Name, testRequester),
			saSubjectEntry(agentB.Name, agentB),
		)

		waitUntil(t, 10*time.Second, "agent-a's grant revoked with reason SubjectRemoved", func() bool {
			var cur v1alpha1.AccessRequest
			if c.Get(ctx, client.ObjectKeyFromObject(aReq), &cur) != nil || cur.Status.Phase != v1alpha1.PhaseRevoked {
				return false
			}
			cond := meta.FindStatusCondition(cur.Status.Conditions, v1alpha1.ConditionGranted)
			if cond == nil || cond.Status != metav1.ConditionFalse || cond.Reason != ReasonSubjectRemoved {
				return false
			}
			var rb rbacv1.RoleBinding
			return apierrors.IsNotFound(c.Get(ctx, types.NamespacedName{Namespace: "app", Name: aGranted.Status.GrantRef}, &rb))
		})

		var bCur v1alpha1.AccessRequest
		if err := c.Get(ctx, client.ObjectKeyFromObject(bReq), &bCur); err != nil || bCur.Status.Phase != v1alpha1.PhaseGranted {
			t.Fatalf("agent-b's grant should stay Granted, got phase %q (err=%v)", bCur.Status.Phase, err)
		}
		var bRB rbacv1.RoleBinding
		if err := c.Get(ctx, types.NamespacedName{Namespace: "app", Name: bGranted.Status.GrantRef}, &bRB); err != nil {
			t.Fatalf("agent-b's RoleBinding should still exist: %v", err)
		}

		aPending := podExecRequest("removed-a-again-", agentA, aUID)
		if err := c.Create(ctx, aPending); err != nil {
			t.Fatalf("create request: %v", err)
		}
		denied := approveAndWait(t, aPending, v1alpha1.PhaseDenied)
		cond := meta.FindStatusCondition(denied.Status.Conditions, v1alpha1.ConditionGranted)
		if cond == nil || cond.Reason != "CatalogValidationFailed" || !strings.Contains(cond.Message, "does not satisfy subject entry") {
			t.Fatalf("unexpected condition for removed subject's new request: %+v", cond)
		}
		var rbs rbacv1.RoleBindingList
		if err := c.List(ctx, &rbs, client.MatchingLabels{k8sprovider.LabelRequest: aPending.Name}); err != nil {
			t.Fatalf("list RoleBindings: %v", err)
		}
		if len(rbs.Items) != 0 {
			t.Fatalf("expected no RoleBindings for the removed subject's new request, found %d", len(rbs.Items))
		}
	})

	t.Run("cluster-scoped grant and Revoked deletes ClusterRoleBinding", func(t *testing.T) {
		ar := &v1alpha1.AccessRequest{
			ObjectMeta: metav1.ObjectMeta{GenerateName: "cluster-rev-", Namespace: "jita"},
			Spec: v1alpha1.AccessRequestSpec{
				Requester:    testRequester,
				RequesterUID: reqUID,
				Subject:      testRequesterSubject(),
				Grant:        "cluster-admin",
				Reason:       "cluster maintenance",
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
		cur.Status.Approvals = append(cur.Status.Approvals, aliceApproval(time.Now()))
		if err := c.Status().Update(ctx, &cur); err != nil {
			t.Fatalf("approve request: %v", err)
		}

		waitUntil(t, 10*time.Second, "phase Granted", func() bool {
			return c.Get(ctx, key, &cur) == nil && cur.Status.Phase == v1alpha1.PhaseGranted
		})

		var crb rbacv1.ClusterRoleBinding
		if err := c.Get(ctx, types.NamespacedName{Name: cur.Status.GrantRef}, &crb); err != nil {
			t.Fatalf("get ClusterRoleBinding: %v", err)
		}
		if crb.RoleRef.Name != "cluster-admin" || crb.Labels[k8sprovider.LabelRole] != "cluster-admin" {
			t.Fatalf("unexpected ClusterRoleBinding: %+v", crb)
		}
		if cur.Status.ExpiresAt == nil {
			t.Fatal("expected expiresAt to be populated")
		}
		rem := time.Until(cur.Status.ExpiresAt.Time)
		if rem <= 14*time.Minute || rem > 15*time.Minute {
			t.Fatalf("expected ~15m default expiry, got remaining %s", rem)
		}

		cur.Status.Phase = v1alpha1.PhaseRevoked
		if err := c.Status().Update(ctx, &cur); err != nil {
			t.Fatalf("revoke request: %v", err)
		}

		waitUntil(t, 10*time.Second, "ClusterRoleBinding deleted and Revoked condition set", func() bool {
			var check rbacv1.ClusterRoleBinding
			if !apierrors.IsNotFound(c.Get(ctx, types.NamespacedName{Name: cur.Status.GrantRef}, &check)) {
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

	t.Run("controller revokes binding at expiresAt itself and marks Expired", func(t *testing.T) {
		ar := &v1alpha1.AccessRequest{
			ObjectMeta: metav1.ObjectMeta{GenerateName: "short-exp-", Namespace: "jita"},
			Spec: v1alpha1.AccessRequestSpec{
				Requester:    testRequester,
				RequesterUID: reqUID,
				Subject:      testRequesterSubject(),
				Grant:        "pod-exec",
				Target:       "app",
				Duration:     dur(2 * time.Second),
				Reason:       "quick check",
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
		cur.Status.Approvals = append(cur.Status.Approvals, aliceApproval(time.Now()))
		if err := c.Status().Update(ctx, &cur); err != nil {
			t.Fatalf("approve request: %v", err)
		}

		waitUntil(t, 10*time.Second, "phase Granted", func() bool {
			return c.Get(ctx, key, &cur) == nil && cur.Status.Phase == v1alpha1.PhaseGranted
		})
		grantRef := cur.Status.GrantRef

		waitUntil(t, 10*time.Second, "controller expires and deletes binding", func() bool {
			var latest v1alpha1.AccessRequest
			if c.Get(ctx, key, &latest) != nil || latest.Status.Phase != v1alpha1.PhaseExpired {
				return false
			}
			var rb rbacv1.RoleBinding
			return apierrors.IsNotFound(c.Get(ctx, types.NamespacedName{Namespace: "app", Name: grantRef}, &rb))
		})
	})

	t.Run("marks Expired when binding disappears externally", func(t *testing.T) {
		ar := &v1alpha1.AccessRequest{
			ObjectMeta: metav1.ObjectMeta{GenerateName: "ext-del-", Namespace: "jita"},
			Spec: v1alpha1.AccessRequestSpec{
				Requester:    testRequester,
				RequesterUID: reqUID,
				Subject:      testRequesterSubject(),
				Grant:        "pod-operator",
				Target:       "app",
				Duration:     dur(30 * time.Minute),
				Reason:       "simulate external binding deletion",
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
		cur.Status.Approvals = append(cur.Status.Approvals, aliceApproval(time.Now()))
		if err := c.Status().Update(ctx, &cur); err != nil {
			t.Fatalf("approve request: %v", err)
		}

		waitUntil(t, 10*time.Second, "phase Granted", func() bool {
			return c.Get(ctx, key, &cur) == nil && cur.Status.Phase == v1alpha1.PhaseGranted
		})

		if err := c.Delete(ctx, &rbacv1.RoleBinding{
			ObjectMeta: metav1.ObjectMeta{Name: cur.Status.GrantRef, Namespace: "app"},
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
				Requester:    testRequester,
				RequesterUID: reqUID,
				Subject:      testRequesterSubject(),
				Grant:        "pod-exec",
				Target:       "app",
				Duration:     dur(15 * time.Minute),
				Reason:       "nobody approves this",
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
				Requester:    testRequester,
				RequesterUID: reqUID,
				Subject:      testRequesterSubject(),
				Grant:        "pod-exec",
				Target:       "app",
				Duration:     dur(15 * time.Minute),
				Reason:       "never mind",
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

	t.Run("cleans up bindings on AccessRequest deletion and cleans orphaned bindings", func(t *testing.T) {
		ar := &v1alpha1.AccessRequest{
			ObjectMeta: metav1.ObjectMeta{GenerateName: "del-ar-", Namespace: "jita"},
			Spec: v1alpha1.AccessRequestSpec{
				Requester:    testRequester,
				RequesterUID: reqUID,
				Subject:      testRequesterSubject(),
				Grant:        "pod-exec",
				Target:       "app",
				Duration:     dur(30 * time.Minute),
				Reason:       "delete while granted",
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
		cur.Status.Approvals = append(cur.Status.Approvals, aliceApproval(time.Now()))
		if err := c.Status().Update(ctx, &cur); err != nil {
			t.Fatalf("approve request: %v", err)
		}

		waitUntil(t, 10*time.Second, "phase Granted", func() bool {
			return c.Get(ctx, key, &cur) == nil && cur.Status.Phase == v1alpha1.PhaseGranted
		})
		grantRef := cur.Status.GrantRef

		if err := c.Delete(ctx, &cur); err != nil {
			t.Fatalf("delete AccessRequest: %v", err)
		}
		waitUntil(t, 10*time.Second, "binding cleaned up after AccessRequest deletion", func() bool {
			var rb rbacv1.RoleBinding
			return apierrors.IsNotFound(c.Get(ctx, types.NamespacedName{Namespace: "app", Name: grantRef}, &rb))
		})

		// Another jita install with its requests in namespace other-install.
		foreign := &rbacv1.ClusterRoleBinding{
			ObjectMeta: metav1.ObjectMeta{
				Name: "jita-cluster-admin-0ther1n5",
				Labels: map[string]string{
					k8sprovider.LabelManagedBy:        k8sprovider.ManagedByValue,
					k8sprovider.LabelRole:             "cluster-admin",
					k8sprovider.LabelRequest:          "does-not-exist",
					k8sprovider.LabelRequestNamespace: "other-install",
					k8sprovider.LabelRequestUID:       "11111111-1111-1111-1111-111111111111",
				},
			},
			RoleRef:  rbacv1.RoleRef{APIGroup: rbacv1.GroupName, Kind: "ClusterRole", Name: "view"},
			Subjects: []rbacv1.Subject{{Kind: "ServiceAccount", Name: "someone", Namespace: "other-install"}},
		}
		if err := c.Create(ctx, foreign); err != nil {
			t.Fatalf("create another install's binding: %v", err)
		}
		orphan := &rbacv1.ClusterRoleBinding{
			ObjectMeta: metav1.ObjectMeta{
				Name: "jita-cluster-admin-deadbeef",
				Labels: map[string]string{
					k8sprovider.LabelManagedBy:        k8sprovider.ManagedByValue,
					k8sprovider.LabelRole:             "cluster-admin",
					k8sprovider.LabelRequest:          "does-not-exist",
					k8sprovider.LabelRequestNamespace: "jita",
					k8sprovider.LabelRequestUID:       "00000000-0000-0000-0000-000000000000",
				},
			},
			RoleRef: rbacv1.RoleRef{
				APIGroup: rbacv1.GroupName,
				Kind:     "ClusterRole",
				Name:     "cluster-admin",
			},
			Subjects: []rbacv1.Subject{{Kind: "ServiceAccount", Name: "jita-requester", Namespace: "jita"}},
		}
		if err := c.Create(ctx, orphan); err != nil {
			t.Fatalf("create orphan binding: %v", err)
		}
		waitUntil(t, 10*time.Second, "orphaned ClusterRoleBinding deleted", func() bool {
			var crb rbacv1.ClusterRoleBinding
			return apierrors.IsNotFound(c.Get(ctx, types.NamespacedName{Name: orphan.Name}, &crb))
		})
		var crb rbacv1.ClusterRoleBinding
		if err := c.Get(ctx, types.NamespacedName{Name: foreign.Name}, &crb); err != nil {
			t.Fatalf("another install's binding must be left alone: %v", err)
		}
	})

	t.Run("invalid provider config is denied early before Pending", func(t *testing.T) {
		ar := &v1alpha1.AccessRequest{
			ObjectMeta: metav1.ObjectMeta{GenerateName: "bad-cfg-", Namespace: "jita"},
			Spec: v1alpha1.AccessRequestSpec{
				Requester:    testRequester,
				RequesterUID: reqUID,
				Subject:      testRequesterSubject(),
				Grant:        "bad-config-k8s",
				Target:       "app",
				Duration:     dur(15 * time.Minute),
				Reason:       "unknown config field",
			},
		}
		if err := c.Create(ctx, ar); err != nil {
			t.Fatalf("create request: %v", err)
		}
		var latest v1alpha1.AccessRequest
		waitUntil(t, 10*time.Second, "denied early with GrantNotAccepted", func() bool {
			if c.Get(ctx, client.ObjectKeyFromObject(ar), &latest) != nil || latest.Status.Phase != v1alpha1.PhaseDenied {
				return false
			}
			cond := meta.FindStatusCondition(latest.Status.Conditions, v1alpha1.ConditionGranted)
			return cond != nil && cond.Reason == ReasonGrantNotAccepted
		})
	})

	t.Run("defense-in-depth rejects catalog-excluded namespaces, unknown grant, missing approver, approval by a subject, subject-scoped mismatch, and missing namespace", func(t *testing.T) {
		cases := []struct {
			name       string
			spec       v1alpha1.AccessRequestSpec
			approval   *v1alpha1.Approval
			forcePhase v1alpha1.Phase
			reason     string
			denyEarly  bool
		}{
			{
				name: "sample catalog namespaceSelector excludes jita",
				spec: v1alpha1.AccessRequestSpec{
					Requester: testRequester,
					Subject:   testRequesterSubject(),
					Grant:     "pod-exec",
					Target:    "jita",
					Duration:  dur(15 * time.Minute),
					Reason:    "excluded by catalog",
				},
				denyEarly: true,
				reason:    "ProviderValidationFailed",
			},
			{
				name: "sample catalog namespaceSelector excludes jita-system",
				spec: v1alpha1.AccessRequestSpec{
					Requester: testRequester,
					Subject:   testRequesterSubject(),
					Grant:     "pod-exec",
					Target:    "jita-system",
					Duration:  dur(15 * time.Minute),
					Reason:    "excluded by catalog",
				},
				denyEarly: true,
				reason:    "ProviderValidationFailed",
			},
			{
				name: "sample catalog namespaceSelector excludes kube-system",
				spec: v1alpha1.AccessRequestSpec{
					Requester: testRequester,
					Subject:   testRequesterSubject(),
					Grant:     "pod-exec",
					Target:    "kube-system",
					Duration:  dur(15 * time.Minute),
					Reason:    "excluded by catalog",
				},
				denyEarly: true,
				reason:    "ProviderValidationFailed",
			},
			{
				name: "unknown grant",
				spec: v1alpha1.AccessRequestSpec{
					Requester: testRequester,
					Subject:   testRequesterSubject(),
					Grant:     "not-in-catalog",
					Target:    "app",
					Duration:  dur(15 * time.Minute),
					Reason:    "bypass VAP",
				},
				denyEarly: true,
				reason:    "CatalogValidationFailed",
			},
			{
				name: "Approved with no approvals recorded",
				spec: v1alpha1.AccessRequestSpec{
					Requester: testRequester,
					Subject:   testRequesterSubject(),
					Grant:     "pod-exec",
					Target:    "app",
					Duration:  dur(15 * time.Minute),
					Reason:    "missing approver",
				},
				forcePhase: v1alpha1.PhaseApproved,
			},
			{
				name: "self approval by requester SA",
				spec: v1alpha1.AccessRequestSpec{
					Requester: testRequester,
					Subject:   testRequesterSubject(),
					Grant:     "pod-exec",
					Target:    "app",
					Duration:  dur(15 * time.Minute),
					Reason:    "self approve",
				},
				approval: &v1alpha1.Approval{By: "kubernetes:" + testRequesterUsername, At: metav1.Now(), Entry: "alice", Claims: map[string]v1alpha1.ClaimRecord{"username": matchedClaim(testRequesterUsername)}},
				reason:   ReasonSubjectApprovalForbidden,
			},
			{
				name: "approval by another subject",
				spec: v1alpha1.AccessRequestSpec{
					Requester: testRequester,
					Subject:   testRequesterSubject(),
					Grant:     "pod-exec",
					Target:    "app",
					Duration:  dur(15 * time.Minute),
					Reason:    "approved by a peer",
				},
				approval: &v1alpha1.Approval{By: "kubernetes:" + agentBUsername, At: metav1.Now(), Entry: "alice", Claims: map[string]v1alpha1.ClaimRecord{"username": matchedClaim(agentBUsername)}},
				reason:   ReasonSubjectApprovalForbidden,
			},
			{
				name: "approval by a user who isn't an approver",
				spec: v1alpha1.AccessRequestSpec{
					Requester: testRequester,
					Subject:   testRequesterSubject(),
					Grant:     "pod-exec",
					Target:    "app",
					Duration:  dur(15 * time.Minute),
					Reason:    "approved by a stranger",
				},
				approval: &v1alpha1.Approval{By: "kubernetes:mallory", At: metav1.Now(), Entry: "alice", Claims: map[string]v1alpha1.ClaimRecord{"username": matchedClaim("mallory")}},
				reason:   ReasonApproverNotListed,
			},
			{
				name: "source approval by an unlisted subject",
				spec: v1alpha1.AccessRequestSpec{
					Requester: testRequester,
					Subject:   testRequesterSubject(),
					Grant:     "pod-exec",
					Target:    "app",
					Duration:  dur(15 * time.Minute),
					Reason:    "approved by a stranger",
				},
				approval: &v1alpha1.Approval{By: testSource + ":sub-mallory", At: metav1.Now(), Entry: "sso-erin", Claims: map[string]v1alpha1.ClaimRecord{"sub": matchedClaim("sub-mallory")}},
				reason:   ReasonApproverNotListed,
			},
			{
				name: "source approval claiming a group that isn't an approver",
				spec: v1alpha1.AccessRequestSpec{
					Requester: testRequester,
					Subject:   testRequesterSubject(),
					Grant:     "pod-exec",
					Target:    "app",
					Duration:  dur(15 * time.Minute),
					Reason:    "approved by a stranger",
				},
				approval: &v1alpha1.Approval{By: testSource + ":sub-mallory", At: metav1.Now(), Entry: "sso-approvers", DisplayName: "Mallory", Claims: map[string]v1alpha1.ClaimRecord{"groups": matchedClaim("developers")}},
				reason:   ReasonApproverNotListed,
			},
			{
				name: "source approval for an approver group from another source",
				spec: v1alpha1.AccessRequestSpec{
					Requester: testRequester,
					Subject:   testRequesterSubject(),
					Grant:     "pod-exec",
					Target:    "app",
					Duration:  dur(15 * time.Minute),
					Reason:    "approved by a stranger",
				},
				approval: &v1alpha1.Approval{By: "evil:sub-erin", At: metav1.Now(), Entry: "sso-approvers", Claims: map[string]v1alpha1.ClaimRecord{"groups": matchedClaim("approvers")}},
				reason:   ReasonApproverNotListed,
			},
			{
				name: "source approval by a grant-scoped group for an unlisted grant",
				spec: v1alpha1.AccessRequestSpec{
					Requester: testRequester,
					Subject:   testRequesterSubject(),
					Grant:     "cluster-admin",
					Duration:  dur(15 * time.Minute),
					Reason:    "out of scope",
				},
				approval: &v1alpha1.Approval{By: testSource + ":sub-lead", At: metav1.Now(), Entry: "sso-pod-leads", Claims: map[string]v1alpha1.ClaimRecord{"groups": matchedClaim("web-pod-leads")}},
				reason:   ReasonApproverNotListed,
			},
			{
				name: "source approval by a subject-scoped group for an unlisted subject",
				spec: v1alpha1.AccessRequestSpec{
					Requester: testRequester,
					Subject:   testRequesterSubject(),
					Grant:     "pod-exec",
					Target:    "app",
					Duration:  dur(15 * time.Minute),
					Reason:    "out of subject scope",
				},
				approval: &v1alpha1.Approval{By: testSource + ":sub-alead", At: metav1.Now(), Entry: "sso-agent-a-leads", Claims: map[string]v1alpha1.ClaimRecord{"groups": matchedClaim("web-agent-a-leads")}},
				reason:   ReasonApproverNotListed,
			},
			{
				name: "approval by a ServiceAccount through a group",
				spec: v1alpha1.AccessRequestSpec{
					Requester: testRequester,
					Subject:   testRequesterSubject(),
					Grant:     "pod-exec",
					Target:    "app",
					Duration:  dur(15 * time.Minute),
					Reason:    "approved by a workload",
				},
				approval: &v1alpha1.Approval{By: "kubernetes:system:serviceaccount:ops:unlisted-bot", At: metav1.Now(), Entry: "sa-group", Claims: map[string]v1alpha1.ClaimRecord{"groups": matchedClaim("system:serviceaccounts")}},
				reason:   ReasonApproverNotListed,
			},
			{
				name: "nonexistent target namespace with selector denied early",
				spec: v1alpha1.AccessRequestSpec{
					Requester: testRequester,
					Subject:   testRequesterSubject(),
					Grant:     "pod-exec",
					Target:    "does-not-exist-ns",
					Duration:  dur(15 * time.Minute),
					Reason:    "typo ns",
				},
				denyEarly: true,
				reason:    "ProviderValidationFailed",
			},
			{
				name: "nonexistent target namespace without selector denied on grant",
				spec: v1alpha1.AccessRequestSpec{
					Requester: testRequester,
					Subject:   testRequesterSubject(),
					Grant:     "unrestricted-k8s",
					Target:    "does-not-exist-ns",
					Duration:  dur(15 * time.Minute),
					Reason:    "typo ns",
				},
				approval: func() *v1alpha1.Approval { a := aliceApproval(time.Now()); return &a }(),
			},
		}

		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				spec := tc.spec
				if spec.RequesterUID == "" {
					spec.RequesterUID = reqUID
				}
				ar := &v1alpha1.AccessRequest{
					ObjectMeta: metav1.ObjectMeta{GenerateName: "deny-", Namespace: "jita"},
					Spec:       spec,
				}
				if err := c.Create(ctx, ar); err != nil {
					t.Fatalf("create request: %v", err)
				}
				key := types.NamespacedName{Namespace: "jita", Name: ar.Name}

				if !tc.denyEarly {
					waitUntil(t, 10*time.Second, "phase Pending", func() bool {
						var cur v1alpha1.AccessRequest
						return c.Get(ctx, key, &cur) == nil && cur.Status.Phase == v1alpha1.PhasePending
					})

					var cur v1alpha1.AccessRequest
					if err := c.Get(ctx, key, &cur); err != nil {
						t.Fatalf("get request: %v", err)
					}
					if tc.forcePhase != "" {
						cur.Status.Phase = tc.forcePhase
					}
					if tc.approval != nil {
						ap := *tc.approval
						if ap.RecordedBy == "" {
							if user, ok := strings.CutPrefix(ap.By, "kubernetes:"); ok {
								ap.RecordedBy = user
							} else {
								ap.RecordedBy = webUsername
							}
						}
						cur.Status.Approvals = append(cur.Status.Approvals, ap)
					}
					if err := c.Status().Update(ctx, &cur); err != nil {
						t.Fatalf("update status: %v", err)
					}
				}

				var latest v1alpha1.AccessRequest
				waitUntil(t, 10*time.Second, "phase Denied", func() bool {
					return c.Get(ctx, key, &latest) == nil && latest.Status.Phase == v1alpha1.PhaseDenied
				})
				if tc.reason != "" {
					cond := meta.FindStatusCondition(latest.Status.Conditions, v1alpha1.ConditionGranted)
					if cond == nil || cond.Reason != tc.reason {
						t.Fatalf("condition = %+v, want reason %s", cond, tc.reason)
					}
				}

				var rbs rbacv1.RoleBindingList
				if err := c.List(ctx, &rbs, client.MatchingLabels{k8sprovider.LabelRequest: ar.Name}); err != nil {
					t.Fatalf("list RoleBindings: %v", err)
				}
				if len(rbs.Items) != 0 {
					t.Fatalf("expected no RoleBindings, found %d", len(rbs.Items))
				}
			})
		}
	})

	t.Run("grants source approvals by a listed subject or group", func(t *testing.T) {
		for _, tc := range []struct {
			name string
			ap   v1alpha1.Approval
		}{
			{name: "sub", ap: v1alpha1.Approval{By: testSource + ":sub-erin", RecordedBy: webUsername, At: metav1.Now(), Entry: "sso-erin", DisplayName: "Erin", Claims: map[string]v1alpha1.ClaimRecord{"sub": matchedClaim("sub-erin")}}},
			{name: "groups", ap: v1alpha1.Approval{By: testSource + ":sub-frank", RecordedBy: webUsername, At: metav1.Now(), Entry: "sso-approvers", DisplayName: "Frank", Claims: map[string]v1alpha1.ClaimRecord{"groups": matchedClaim("approvers")}}},
			{name: "multi-condition AND", ap: v1alpha1.Approval{By: testSource + ":sub-sec", RecordedBy: webUsername, At: metav1.Now(), Entry: "sso-sec", DisplayName: "Sec", Claims: map[string]v1alpha1.ClaimRecord{"groups": matchedClaim("sec-team"), "amr": matchedClaim("mfa")}}},
			{name: "grant-scoped group", ap: v1alpha1.Approval{By: testSource + ":sub-lead", RecordedBy: webUsername, At: metav1.Now(), Entry: "sso-pod-leads", DisplayName: "Lead", Claims: map[string]v1alpha1.ClaimRecord{"groups": matchedClaim("web-pod-leads")}}},
			{name: "values and notValues", ap: v1alpha1.Approval{By: testSource + ":sub-staff", RecordedBy: webUsername, At: metav1.Now(), Entry: "sso-staff", DisplayName: "Staff", Claims: map[string]v1alpha1.ClaimRecord{"groups": {Matched: "staff", Absent: []string{"suspended"}}}}},
		} {
			t.Run(tc.name, func(t *testing.T) {
				ar := podExecRequest("oidc-ok-", testRequester, reqUID)
				if err := c.Create(ctx, ar); err != nil {
					t.Fatalf("create request: %v", err)
				}
				key := client.ObjectKeyFromObject(ar)
				var cur v1alpha1.AccessRequest
				waitUntil(t, 10*time.Second, "phase Pending", func() bool {
					return c.Get(ctx, key, &cur) == nil && cur.Status.Phase == v1alpha1.PhasePending
				})
				ap := tc.ap
				ap.At = metav1.Now()
				cur.Status.Approvals = append(cur.Status.Approvals, ap)
				if err := c.Status().Update(ctx, &cur); err != nil {
					t.Fatalf("approve request: %v", err)
				}
				waitUntil(t, 10*time.Second, "phase Granted", func() bool {
					return c.Get(ctx, key, &cur) == nil && cur.Status.Phase == v1alpha1.PhaseGranted
				})
				relPatch := client.RawPatch(types.MergePatchType, []byte(`{"spec":{"released":true}}`))
				if err := c.Patch(ctx, &cur, relPatch); err != nil {
					t.Fatalf("release request: %v", err)
				}
			})
		}
	})

	t.Run("idempotent resume after crash between step 1 and step 2", func(t *testing.T) {
		ar := &v1alpha1.AccessRequest{
			ObjectMeta: metav1.ObjectMeta{GenerateName: "resume-", Namespace: "jita"},
			Spec: v1alpha1.AccessRequestSpec{
				Requester:    testRequester,
				RequesterUID: reqUID,
				Subject:      testRequesterSubject(),
				Grant:        "pod-exec",
				Target:       "other",
				Duration:     dur(30 * time.Minute),
				Reason:       "crash recovery",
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
		fixedRef := "jita-pod-exec-cafe1234"
		grantedAt := metav1.NewTime(time.Now().UTC().Add(-time.Minute).Truncate(time.Second))
		fixedExp := metav1.NewTime(time.Now().UTC().Add(10 * time.Minute).Truncate(time.Second))
		cur.Status.Phase = v1alpha1.PhaseApproved
		cur.Status.Approvals = []v1alpha1.Approval{aliceApproval(time.Now())}
		cur.Status.Provider = k8sprovider.ProviderName
		cur.Status.GrantRef = fixedRef
		cur.Status.GrantedAt = &grantedAt
		cur.Status.ExpiresAt = &fixedExp
		if err := c.Status().Update(ctx, &cur); err != nil {
			t.Fatalf("simulate post-step-1 status: %v", err)
		}

		waitUntil(t, 10*time.Second, "resumed and Granted with original grantRef", func() bool {
			return c.Get(ctx, key, &cur) == nil && cur.Status.Phase == v1alpha1.PhaseGranted
		})

		if cur.Status.GrantRef != fixedRef {
			t.Fatalf("grantRef = %q, want %q", cur.Status.GrantRef, fixedRef)
		}
		var rb rbacv1.RoleBinding
		if err := c.Get(ctx, types.NamespacedName{Namespace: "other", Name: fixedRef}, &rb); err != nil {
			t.Fatalf("expected RoleBinding %s: %v", fixedRef, err)
		}
		if cur.Status.ExpiresAt == nil || !cur.Status.ExpiresAt.Equal(&fixedExp) {
			t.Fatalf("expiresAt = %v, want %v", cur.Status.ExpiresAt, fixedExp)
		}
	})

	t.Run("expired while Approved after restart marks Expired without leaving binding", func(t *testing.T) {
		ar := &v1alpha1.AccessRequest{
			ObjectMeta: metav1.ObjectMeta{GenerateName: "resume-exp-", Namespace: "jita"},
			Spec: v1alpha1.AccessRequestSpec{
				Requester:    testRequester,
				RequesterUID: reqUID,
				Subject:      testRequesterSubject(),
				Grant:        "pod-exec",
				Target:       "other",
				Duration:     dur(30 * time.Minute),
				Reason:       "expired before restart",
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
		grantedAt := metav1.NewTime(time.Now().UTC().Add(-2 * time.Minute).Truncate(time.Second))
		past := metav1.NewTime(time.Now().UTC().Add(-time.Minute).Truncate(time.Second))
		cur.Status.Phase = v1alpha1.PhaseApproved
		cur.Status.Approvals = []v1alpha1.Approval{aliceApproval(time.Now())}
		cur.Status.Provider = k8sprovider.ProviderName
		cur.Status.GrantRef = "jita-pod-exec-00000001"
		cur.Status.GrantedAt = &grantedAt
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

	// The admission policy keeps others from writing these fields; the
	// controller doesn't rely on that.
	t.Run("computes expiry itself and ignores grant fields it didn't write", func(t *testing.T) {
		ar := podExecRequest("own-expiry-", testRequester, reqUID)
		if err := c.Create(ctx, ar); err != nil {
			t.Fatalf("create request: %v", err)
		}
		key := client.ObjectKeyFromObject(ar)
		var cur v1alpha1.AccessRequest
		waitUntil(t, 10*time.Second, "phase Pending", func() bool {
			return c.Get(ctx, key, &cur) == nil && cur.Status.Phase == v1alpha1.PhasePending
		})
		farFuture := metav1.NewTime(time.Now().Add(365 * 24 * time.Hour))
		cur.Status.Approvals = []v1alpha1.Approval{aliceApproval(time.Now())}
		cur.Status.GrantRef = "someone-elses-binding"
		cur.Status.ExpiresAt = &farFuture
		if err := c.Status().Update(ctx, &cur); err != nil {
			t.Fatalf("approve: %v", err)
		}
		waitUntil(t, 10*time.Second, "phase Granted", func() bool {
			return c.Get(ctx, key, &cur) == nil && cur.Status.Phase == v1alpha1.PhaseGranted
		})
		if want := k8sprovider.BindingName("pod-exec", cur.UID); cur.Status.GrantRef != want {
			t.Fatalf("grantRef = %q, want %q", cur.Status.GrantRef, want)
		}
		if window := cur.Status.ExpiresAt.Sub(cur.Status.GrantedAt.Time); window != 15*time.Minute {
			t.Fatalf("grant window = %s, want the requested 15m", window)
		}
	})

	t.Run("revokes a grant whose expiresAt outlasts maxDuration", func(t *testing.T) {
		ar := podExecRequest("long-expiry-", testRequester, reqUID)
		if err := c.Create(ctx, ar); err != nil {
			t.Fatalf("create request: %v", err)
		}
		granted := approveAndWait(t, ar, v1alpha1.PhaseGranted)
		extended := metav1.NewTime(granted.Status.GrantedAt.Add(3 * time.Hour))
		granted.Status.ExpiresAt = &extended
		if err := c.Status().Update(ctx, &granted); err != nil {
			t.Fatalf("extend expiresAt: %v", err)
		}
		waitUntil(t, 10*time.Second, "Revoked with MaxDurationExceeded and binding deleted", func() bool {
			var cur v1alpha1.AccessRequest
			if c.Get(ctx, client.ObjectKeyFromObject(ar), &cur) != nil || cur.Status.Phase != v1alpha1.PhaseRevoked {
				return false
			}
			cond := meta.FindStatusCondition(cur.Status.Conditions, v1alpha1.ConditionGranted)
			var rb rbacv1.RoleBinding
			return cond != nil && cond.Reason == ReasonMaxDurationExceeded &&
				apierrors.IsNotFound(c.Get(ctx, types.NamespacedName{Namespace: "app", Name: granted.Status.GrantRef}, &rb))
		})
	})

	t.Run("revoke and expiry delete only bindings created for the request", func(t *testing.T) {
		victimCRB := &rbacv1.ClusterRoleBinding{
			ObjectMeta: metav1.ObjectMeta{Name: "unrelated-crb"},
			RoleRef:    rbacv1.RoleRef{APIGroup: rbacv1.GroupName, Kind: "ClusterRole", Name: "view"},
			Subjects:   []rbacv1.Subject{{Kind: "User", Name: "someone", APIGroup: rbacv1.GroupName}},
		}
		victimRB := &rbacv1.RoleBinding{
			ObjectMeta: metav1.ObjectMeta{Name: "unrelated-rb", Namespace: "app"},
			RoleRef:    rbacv1.RoleRef{APIGroup: rbacv1.GroupName, Kind: "ClusterRole", Name: "view"},
			Subjects:   []rbacv1.Subject{{Kind: "User", Name: "someone", APIGroup: rbacv1.GroupName}},
		}
		for _, obj := range []client.Object{victimCRB, victimRB} {
			if err := c.Create(ctx, obj); err != nil {
				t.Fatalf("create %s: %v", obj.GetName(), err)
			}
		}

		for _, tc := range []struct {
			grant, target, grantRef string
			phase                   v1alpha1.Phase
			want                    v1alpha1.Phase
		}{
			{"cluster-admin", "", victimCRB.Name, v1alpha1.PhaseRevoked, v1alpha1.PhaseRevoked},
			{"pod-exec", "app", victimRB.Name, v1alpha1.PhaseGranted, v1alpha1.PhaseExpired},
		} {
			ar := &v1alpha1.AccessRequest{
				ObjectMeta: metav1.ObjectMeta{GenerateName: "foreign-ref-", Namespace: "jita"},
				Spec:       v1alpha1.AccessRequestSpec{Requester: testRequester, RequesterUID: reqUID, Subject: testRequesterSubject(), Grant: tc.grant, Target: tc.target, Reason: "test"},
			}
			if err := c.Create(ctx, ar); err != nil {
				t.Fatalf("create request: %v", err)
			}
			key := client.ObjectKeyFromObject(ar)
			var cur v1alpha1.AccessRequest
			waitUntil(t, 10*time.Second, "phase Pending", func() bool {
				return c.Get(ctx, key, &cur) == nil && cur.Status.Phase == v1alpha1.PhasePending
			})
			cur.Status.Phase = tc.phase
			cur.Status.GrantRef = tc.grantRef
			if err := c.Status().Update(ctx, &cur); err != nil {
				t.Fatalf("write status: %v", err)
			}
			waitUntil(t, 10*time.Second, "the controller ends the request", func() bool {
				if c.Get(ctx, key, &cur) != nil || cur.Status.Phase != tc.want {
					return false
				}
				cond := meta.FindStatusCondition(cur.Status.Conditions, v1alpha1.ConditionGranted)
				return cond != nil && cond.Status == metav1.ConditionFalse && cond.Reason != "PendingApproval"
			})
		}

		if err := c.Get(ctx, client.ObjectKeyFromObject(victimCRB), &rbacv1.ClusterRoleBinding{}); err != nil {
			t.Fatalf("unrelated ClusterRoleBinding must survive: %v", err)
		}
		if err := c.Get(ctx, client.ObjectKeyFromObject(victimRB), &rbacv1.RoleBinding{}); err != nil {
			t.Fatalf("unrelated RoleBinding must survive: %v", err)
		}
	})

	t.Run("removes a deleted request's binding when a new request reuses its name", func(t *testing.T) {
		ar := &v1alpha1.AccessRequest{
			ObjectMeta: metav1.ObjectMeta{Name: "reused-name", Namespace: "jita"},
			Spec:       v1alpha1.AccessRequestSpec{Requester: testRequester, RequesterUID: reqUID, Subject: testRequesterSubject(), Grant: "pod-exec", Target: "app", Duration: dur(15 * time.Minute), Reason: "test"},
		}
		if err := c.Create(ctx, ar); err != nil {
			t.Fatalf("create request: %v", err)
		}
		granted := approveAndWait(t, ar, v1alpha1.PhaseGranted)

		// A binding left by an earlier request with the same name, which
		// was deleted while the controller was down.
		stale := &rbacv1.RoleBinding{
			ObjectMeta: metav1.ObjectMeta{
				Name:      "jita-namespace-admin-5ta1e000",
				Namespace: "app",
				Labels: map[string]string{
					k8sprovider.LabelManagedBy:        k8sprovider.ManagedByValue,
					k8sprovider.LabelRole:             "namespace-admin",
					k8sprovider.LabelRequest:          ar.Name,
					k8sprovider.LabelRequestNamespace: "jita",
					k8sprovider.LabelRequestUID:       "22222222-2222-2222-2222-222222222222",
				},
			},
			RoleRef:  rbacv1.RoleRef{APIGroup: rbacv1.GroupName, Kind: "ClusterRole", Name: "admin"},
			Subjects: []rbacv1.Subject{{Kind: "ServiceAccount", Name: "jita-requester", Namespace: "jita"}},
		}
		if err := c.Create(ctx, stale); err != nil {
			t.Fatalf("create stale binding: %v", err)
		}
		waitUntil(t, 10*time.Second, "stale binding deleted", func() bool {
			return apierrors.IsNotFound(c.Get(ctx, client.ObjectKeyFromObject(stale), &rbacv1.RoleBinding{}))
		})
		if err := c.Get(ctx, types.NamespacedName{Namespace: "app", Name: granted.Status.GrantRef}, &rbacv1.RoleBinding{}); err != nil {
			t.Fatalf("the current request's binding must stay: %v", err)
		}
	})
}

type mockProvider struct {
	name string

	mu      sync.Mutex
	active  map[string]provider.GrantContext
	granted []string
	revoked []string
}

func newMockProvider(name string) *mockProvider {
	return &mockProvider{
		name:   name,
		active: map[string]provider.GrantContext{},
	}
}

func (m *mockProvider) Name() string { return m.name }

func (m *mockProvider) Validate(_ context.Context, _ *v1alpha1.AccessRequest, _ v1alpha1.CatalogGrant) error {
	return nil
}

func (m *mockProvider) NewGrantRef(req *v1alpha1.AccessRequest, _ v1alpha1.CatalogGrant) string {
	return fmt.Sprintf("%s-%s", m.name, req.Name)
}

func (m *mockProvider) Grant(_ context.Context, gctx provider.GrantContext) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.active[gctx.GrantRef] = gctx
	m.granted = append(m.granted, gctx.GrantRef)
	return nil
}

func (m *mockProvider) Revoke(_ context.Context, _ *v1alpha1.AccessRequest, grantRef string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if grantRef != "" {
		delete(m.active, grantRef)
		m.revoked = append(m.revoked, grantRef)
	}
	return nil
}

func (m *mockProvider) IsActive(_ context.Context, gctx provider.GrantContext) (bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	_, ok := m.active[gctx.GrantRef]
	return ok, nil
}

func (m *mockProvider) requester(grantRef string) v1alpha1.ServiceAccountReference {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.active[grantRef].Requester
}

func (m *mockProvider) snapshot() (activeCount int, granted, revoked []string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return len(m.active), append([]string(nil), m.granted...), append([]string(nil), m.revoked...)
}

func TestMultiProviderIsolation(t *testing.T) {
	cfg, c, scheme := startTestEnv(t)
	ctx := context.Background()

	var accessCatalog v1alpha1.AccessCatalog
	applyManifestYAML(t, ctx, c, filepath.Join("..", "..", "examples", "accesscatalog.yaml"), &accessCatalog)
	var k8sAP v1alpha1.AccessProvider
	applyManifestYAML(t, ctx, c, filepath.Join("..", "..", "deploy", "controller", "accessprovider.yaml"), &k8sAP)
	mockAP := &v1alpha1.AccessProvider{
		ObjectMeta: metav1.ObjectMeta{Name: "mock-cloud"},
		Spec: v1alpha1.AccessProviderSpec{
			ServiceAccount: v1alpha1.ServiceAccountReference{Namespace: "jita-system", Name: "mock-cloud-controller"},
			Target:         v1alpha1.AccessProviderTarget{Modes: []v1alpha1.TargetMode{v1alpha1.TargetRequired}},
		},
	}
	if err := c.Create(ctx, mockAP); err != nil {
		t.Fatalf("create mock-cloud AccessProvider: %v", err)
	}
	accessCatalog.Spec.Approvers = append(accessCatalog.Spec.Approvers, testApprovers()...)
	accessCatalog.Spec.Grants = append(accessCatalog.Spec.Grants, v1alpha1.CatalogGrant{
		Name:            "mock-deploy",
		Provider:        "mock-cloud",
		DefaultDuration: metav1.Duration{Duration: 15 * time.Minute},
		MaxDuration:     metav1.Duration{Duration: time.Hour},
		// Target omitted: defaults from mock-cloud's single supported mode (Required).
		Config: &apiextensionsv1.JSON{Raw: []byte(`{"role":"deployer"}`)},
	})
	if err := c.Update(ctx, &accessCatalog); err != nil {
		t.Fatalf("update AccessCatalog: %v", err)
	}

	// Start ONLY the kubernetes controller first.
	reqUID := saUID(t, ctx, c, testRequester)
	startController(t, cfg, scheme, time.Hour, k8sprovider.New())

	// Create a request belonging to mock-cloud; kubernetes controller must ignore it.
	mockReq := &v1alpha1.AccessRequest{
		ObjectMeta: metav1.ObjectMeta{GenerateName: "mock-", Namespace: "jita"},
		Spec: v1alpha1.AccessRequestSpec{
			Requester:    testRequester,
			RequesterUID: reqUID,
			Subject:      testRequesterSubject(),
			Grant:        "mock-deploy",
			Target:       "staging",
			Duration:     dur(15 * time.Minute),
			Reason:       "deploy to staging",
		},
	}
	if err := c.Create(ctx, mockReq); err != nil {
		t.Fatalf("create mock request: %v", err)
	}

	// Also create a kubernetes request to confirm the kubernetes controller is active.
	k8sReq := &v1alpha1.AccessRequest{
		ObjectMeta: metav1.ObjectMeta{GenerateName: "k8s-", Namespace: "jita"},
		Spec: v1alpha1.AccessRequestSpec{
			Requester:    testRequester,
			RequesterUID: reqUID,
			Subject:      testRequesterSubject(),
			Grant:        "secrets-reader",
			Target:       "app",
			Duration:     dur(15 * time.Minute),
			Reason:       "read secret",
		},
	}
	if err := c.Create(ctx, k8sReq); err != nil {
		t.Fatalf("create k8s request: %v", err)
	}

	k8sKey := types.NamespacedName{Namespace: "jita", Name: k8sReq.Name}
	mockKey := types.NamespacedName{Namespace: "jita", Name: mockReq.Name}

	waitUntil(t, 10*time.Second, "k8s request becomes Pending", func() bool {
		var cur v1alpha1.AccessRequest
		return c.Get(ctx, k8sKey, &cur) == nil && cur.Status.Phase == v1alpha1.PhasePending
	})

	// Give the kubernetes controller extra time and assert it still has not touched mockReq.
	time.Sleep(300 * time.Millisecond)
	var untouched v1alpha1.AccessRequest
	if err := c.Get(ctx, mockKey, &untouched); err != nil {
		t.Fatalf("get mock request: %v", err)
	}
	if untouched.Status.Phase != "" {
		t.Fatalf("kubernetes controller should ignore mock-cloud request, got phase %q", untouched.Status.Phase)
	}

	// Now start a second independent controller running the out-of-tree mock-cloud provider.
	mockProv := newMockProvider("mock-cloud")
	startController(t, cfg, scheme, time.Hour, mockProv)

	waitUntil(t, 10*time.Second, "mock-cloud request becomes Pending", func() bool {
		var cur v1alpha1.AccessRequest
		return c.Get(ctx, mockKey, &cur) == nil && cur.Status.Phase == v1alpha1.PhasePending
	})

	// Approve both requests and verify each controller handles only its own provider.
	for _, key := range []types.NamespacedName{k8sKey, mockKey} {
		var cur v1alpha1.AccessRequest
		if err := c.Get(ctx, key, &cur); err != nil {
			t.Fatalf("get %s: %v", key.Name, err)
		}
		cur.Status.Approvals = append(cur.Status.Approvals, aliceApproval(time.Now()))
		if err := c.Status().Update(ctx, &cur); err != nil {
			t.Fatalf("approve %s: %v", key.Name, err)
		}
	}

	waitUntil(t, 10*time.Second, "both requests become Granted", func() bool {
		var a, b v1alpha1.AccessRequest
		return c.Get(ctx, k8sKey, &a) == nil && a.Status.Phase == v1alpha1.PhaseGranted &&
			c.Get(ctx, mockKey, &b) == nil && b.Status.Phase == v1alpha1.PhaseGranted
	})

	var grantedMock v1alpha1.AccessRequest
	if err := c.Get(ctx, mockKey, &grantedMock); err != nil {
		t.Fatalf("get granted mock request: %v", err)
	}
	wantMockRef := "mock-cloud-" + mockReq.Name
	if grantedMock.Status.GrantRef != wantMockRef {
		t.Fatalf("mock grantRef = %q, want %q", grantedMock.Status.GrantRef, wantMockRef)
	}
	if grantedMock.Status.Provider != "mock-cloud" {
		t.Fatalf("mock status.provider = %q, want mock-cloud", grantedMock.Status.Provider)
	}
	activeCount, grantedRefs, _ := mockProv.snapshot()
	if activeCount != 1 || len(grantedRefs) != 1 || grantedRefs[0] != wantMockRef {
		t.Fatalf("unexpected mock provider state: active=%d granted=%v", activeCount, grantedRefs)
	}
	if got := mockProv.requester(wantMockRef); got != testRequester {
		t.Fatalf("mock provider got requester %+v, want %+v", got, testRequester)
	}

	// Release the mock-cloud request and verify mockProv.Revoke runs cleanly.
	if err := c.Patch(ctx, &grantedMock, client.RawPatch(types.MergePatchType, []byte(`{"spec":{"released":true}}`))); err != nil {
		t.Fatalf("release mock request: %v", err)
	}
	waitUntil(t, 10*time.Second, "mock-cloud request Released and revoked", func() bool {
		var cur v1alpha1.AccessRequest
		if c.Get(ctx, mockKey, &cur) != nil || cur.Status.Phase != v1alpha1.PhaseReleased {
			return false
		}
		active, _, revoked := mockProv.snapshot()
		return active == 0 && len(revoked) >= 1 && revoked[0] == wantMockRef
	})
}

func TestRBACManifests(t *testing.T) {
	cfg, adminClient, scheme := startTestEnv(t)
	ctx := context.Background()

	var accessCatalog v1alpha1.AccessCatalog
	applyManifestYAML(t, ctx, adminClient, filepath.Join("..", "..", "examples", "accesscatalog.yaml"), &accessCatalog)
	var k8sAP v1alpha1.AccessProvider
	applyManifestYAML(t, ctx, adminClient, filepath.Join("..", "..", "deploy", "controller", "accessprovider.yaml"), &k8sAP)
	var ssoIS v1alpha1.IdentitySource
	applyManifestYAML(t, ctx, adminClient, filepath.Join("..", "..", "examples", "identitysource.yaml"), &ssoIS)
	otherAP := &v1alpha1.AccessProvider{
		ObjectMeta: metav1.ObjectMeta{Name: "other-provider"},
		Spec: v1alpha1.AccessProviderSpec{
			ServiceAccount: v1alpha1.ServiceAccountReference{Namespace: "other", Name: "ctrl"},
			Target:         v1alpha1.AccessProviderTarget{Modes: []v1alpha1.TargetMode{v1alpha1.TargetRequired}},
		},
	}
	if err := adminClient.Create(ctx, otherAP); err != nil {
		t.Fatalf("create other AccessProvider: %v", err)
	}

	var requesterRole rbacv1.Role
	var requesterBinding rbacv1.RoleBinding
	var requesterClusterRole rbacv1.ClusterRole
	var requesterClusterBinding rbacv1.ClusterRoleBinding
	applyManifestYAML(t, ctx, adminClient, filepath.Join("..", "..", "deploy", "rbac", "requester_rbac.yaml"),
		&requesterRole, &requesterClusterRole)
	var exampleRequesterSA corev1.ServiceAccount
	applyManifestYAML(t, ctx, adminClient, filepath.Join("..", "..", "examples", "requester.yaml"),
		&exampleRequesterSA, &requesterBinding, &requesterClusterBinding)

	var ctrlRole rbacv1.Role
	var ctrlRoleBinding rbacv1.RoleBinding
	var leaderRole rbacv1.Role
	var leaderRoleBinding rbacv1.RoleBinding
	var ctrlClusterRole rbacv1.ClusterRole
	var ctrlClusterRoleBinding rbacv1.ClusterRoleBinding
	applyManifestYAML(t, ctx, adminClient, filepath.Join("..", "..", "deploy", "rbac", "controller_rbac.yaml"),
		&ctrlRole, &ctrlRoleBinding, &leaderRole, &leaderRoleBinding, &ctrlClusterRole, &ctrlClusterRoleBinding)

	unlistedCR := &rbacv1.ClusterRole{
		ObjectMeta: metav1.ObjectMeta{Name: "unlisted-super-role"},
		Rules: []rbacv1.PolicyRule{
			{APIGroups: []string{""}, Resources: []string{"secrets"}, Verbs: []string{"*"}},
		},
	}
	if err := adminClient.Create(ctx, unlistedCR); err != nil {
		t.Fatalf("create unlisted ClusterRole: %v", err)
	}
	var secretsReader, podOperator, podExec rbacv1.ClusterRole
	applyManifestYAML(t, ctx, adminClient, filepath.Join("..", "..", "deploy", "rbac", "grant_roles.yaml"), &secretsReader, &podOperator, &podExec)

	reqUID := saUID(t, ctx, adminClient, testRequester)
	requesterClient := impersonatedClientWithUID(t, cfg, scheme, testRequesterUsername, reqUID, "system:serviceaccounts", "system:serviceaccounts:jita")
	ctrlClient := impersonatedClient(t, cfg, scheme, "system:serviceaccount:jita-system:jita-controller", "system:serviceaccounts", "system:serviceaccounts:jita-system")

	ar := &v1alpha1.AccessRequest{
		ObjectMeta: metav1.ObjectMeta{GenerateName: "rbac-", Namespace: "jita"},
		Spec: v1alpha1.AccessRequestSpec{
			Requester:    testRequester,
			RequesterUID: reqUID,
			Subject:      testRequesterSubject(),
			Grant:        "secrets-reader",
			Target:       "app",
			Duration:     dur(15 * time.Minute),
			Reason:       "rbac test",
		},
	}
	if err := requesterClient.Create(ctx, ar); err != nil {
		t.Fatalf("requester should be able to create AccessRequest in jita: %v", err)
	}

	if err := requesterClient.Get(ctx, types.NamespacedName{Name: "default"}, &v1alpha1.AccessCatalog{}); err != nil {
		t.Fatalf("requester should be able to read default AccessCatalog: %v", err)
	}
	if err := requesterClient.List(ctx, &v1alpha1.AccessProviderList{}); err != nil {
		t.Fatalf("requester should be able to list AccessProviders: %v", err)
	}

	statusAttempt := ar.DeepCopy()
	statusAttempt.Status.Approvals = []v1alpha1.Approval{aliceApproval(time.Now())}
	if err := requesterClient.Status().Update(ctx, statusAttempt); !apierrors.IsForbidden(err) {
		t.Fatalf("expected Forbidden on requester status update, got %v", err)
	}

	if err := requesterClient.Delete(ctx, ar.DeepCopy()); !apierrors.IsForbidden(err) {
		t.Fatalf("expected Forbidden on requester delete, got %v", err)
	}

	wrongNS := &v1alpha1.AccessRequest{
		ObjectMeta: metav1.ObjectMeta{GenerateName: "wrong-", Namespace: "app"},
		Spec:       ar.Spec,
	}
	if err := requesterClient.Create(ctx, wrongNS); !apierrors.IsForbidden(err) {
		t.Fatalf("expected Forbidden on requester create in app namespace, got %v", err)
	}

	if err := requesterClient.Patch(ctx, ar.DeepCopy(), client.RawPatch(types.MergePatchType, []byte(`{"spec":{"released":true}}`))); err != nil {
		t.Fatalf("requester should be able to patch spec.released: %v", err)
	}

	var apCheck v1alpha1.AccessCatalog
	if err := ctrlClient.Get(ctx, types.NamespacedName{Name: "default"}, &apCheck); err != nil {
		t.Fatalf("controller should be able to read default AccessCatalog: %v", err)
	}
	var nsCheck corev1.Namespace
	if err := ctrlClient.Get(ctx, types.NamespacedName{Name: "app"}, &nsCheck); err != nil {
		t.Fatalf("controller should be able to read Namespace: %v", err)
	}
	nsCheck.Labels = map[string]string{"tampered": "true"}
	if err := ctrlClient.Update(ctx, &nsCheck); !apierrors.IsForbidden(err) {
		t.Fatalf("expected Forbidden on controller Namespace update, got %v", err)
	}
	var saCheck corev1.ServiceAccount
	if err := ctrlClient.Get(ctx, types.NamespacedName{Namespace: "jita", Name: testRequester.Name}, &saCheck); err != nil {
		t.Fatalf("controller should be able to read ServiceAccount: %v", err)
	}
	saCheck.Labels = map[string]string{"tampered": "true"}
	if err := ctrlClient.Update(ctx, &saCheck); !apierrors.IsForbidden(err) {
		t.Fatalf("expected Forbidden on controller ServiceAccount update, got %v", err)
	}
	if err := ctrlClient.Status().Update(ctx, apCheck.DeepCopy()); err != nil {
		t.Fatalf("controller should be able to update default AccessCatalog status: %v", err)
	}
	if err := ctrlClient.List(ctx, &v1alpha1.AccessProviderList{}); err != nil {
		t.Fatalf("controller should be able to list AccessProviders: %v", err)
	}
	if err := ctrlClient.List(ctx, &v1alpha1.IdentitySourceList{}); err != nil {
		t.Fatalf("controller should be able to list IdentitySources: %v", err)
	}
	if err := ctrlClient.Status().Update(ctx, k8sAP.DeepCopy()); err != nil {
		t.Fatalf("controller should be able to update kubernetes AccessProvider status: %v", err)
	}
	if err := ctrlClient.Status().Update(ctx, otherAP.DeepCopy()); !apierrors.IsForbidden(err) {
		t.Fatalf("expected Forbidden on controller updating another AccessProvider's status, got %v", err)
	}
	if err := ctrlClient.Update(ctx, k8sAP.DeepCopy()); !apierrors.IsForbidden(err) {
		t.Fatalf("expected Forbidden on controller updating AccessProvider spec, got %v", err)
	}
	if err := ctrlClient.Update(ctx, ssoIS.DeepCopy()); !apierrors.IsForbidden(err) {
		t.Fatalf("expected Forbidden on controller updating IdentitySource spec, got %v", err)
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

	for _, role := range []*rbacv1.ClusterRole{&secretsReader, &podOperator, &podExec} {
		goodRB := &rbacv1.RoleBinding{
			ObjectMeta: metav1.ObjectMeta{Name: role.Name + "-12345678", Namespace: "app"},
			RoleRef:    rbacv1.RoleRef{APIGroup: rbacv1.GroupName, Kind: "ClusterRole", Name: role.Name},
			Subjects:   []rbacv1.Subject{{Kind: "ServiceAccount", Name: "jita-requester", Namespace: "jita"}},
		}
		if err := ctrlClient.Create(ctx, goodRB); err != nil {
			t.Fatalf("controller should be able to bind the shipped ClusterRole %s: %v", role.Name, err)
		}
		if err := ctrlClient.Delete(ctx, goodRB); err != nil {
			t.Fatalf("controller should be able to delete RoleBinding: %v", err)
		}
	}

	badRB := &rbacv1.RoleBinding{
		ObjectMeta: metav1.ObjectMeta{Name: "jita-evil-12345678", Namespace: "app"},
		RoleRef:    rbacv1.RoleRef{APIGroup: rbacv1.GroupName, Kind: "ClusterRole", Name: "unlisted-super-role"},
		Subjects:   []rbacv1.Subject{{Kind: "ServiceAccount", Name: "jita-requester", Namespace: "jita"}},
	}
	if err := ctrlClient.Create(ctx, badRB); !apierrors.IsForbidden(err) {
		t.Fatalf("expected Forbidden when controller tries to bind unlisted ClusterRole, got %v", err)
	}

	// Leader election Lease is allowed in namespace jita-system and forbidden elsewhere.
	sysLease := &coordinationv1.Lease{
		ObjectMeta: metav1.ObjectMeta{Name: "jita-controller-kubernetes", Namespace: "jita-system"},
	}
	if err := ctrlClient.Create(ctx, sysLease); err != nil {
		t.Fatalf("controller should be able to create leader election Lease in jita-system: %v", err)
	}
	for _, ns := range []string{"jita", "app"} {
		otherLease := &coordinationv1.Lease{
			ObjectMeta: metav1.ObjectMeta{Name: "jita-controller-kubernetes", Namespace: ns},
		}
		if err := ctrlClient.Create(ctx, otherLease); !apierrors.IsForbidden(err) {
			t.Fatalf("expected Forbidden when controller creates Lease in %s, got %v", ns, err)
		}
	}
}

func TestWebRBACManifest(t *testing.T) {
	cfg, adminClient, scheme := startTestEnv(t)
	ctx := context.Background()

	var accessCatalog v1alpha1.AccessCatalog
	applyManifestYAML(t, ctx, adminClient, filepath.Join("..", "..", "examples", "accesscatalog.yaml"), &accessCatalog)
	var k8sAP v1alpha1.AccessProvider
	applyManifestYAML(t, ctx, adminClient, filepath.Join("..", "..", "deploy", "controller", "accessprovider.yaml"), &k8sAP)
	var role rbacv1.Role
	var roleBinding rbacv1.RoleBinding
	var leaseRole rbacv1.Role
	var leaseRoleBinding rbacv1.RoleBinding
	var clusterRole rbacv1.ClusterRole
	var clusterRoleBinding rbacv1.ClusterRoleBinding
	applyManifestYAML(t, ctx, adminClient, filepath.Join("..", "..", "deploy", "web", "rbac.yaml"), &role, &roleBinding, &leaseRole, &leaseRoleBinding, &clusterRole, &clusterRoleBinding)
	// jita-controller creates the notification Lease; TestWebNotificationLease
	// covers that under the controller's shipped RBAC.
	ensurer := &WebNotificationLease{
		Reader: adminClient,
		Writer: adminClient,
		Key:    types.NamespacedName{Namespace: web.DefaultLeaderElectionNamespace, Name: web.DefaultLeaderElectionID},
	}
	if _, err := ensurer.Ensure(ctx); err != nil {
		t.Fatalf("create notification lease: %v", err)
	}

	otherLease := &coordinationv1.Lease{
		ObjectMeta: metav1.ObjectMeta{Name: "jita-controller-kubernetes", Namespace: "jita-system"},
	}
	if err := adminClient.Create(ctx, otherLease); err != nil {
		t.Fatalf("create other lease: %v", err)
	}

	reqUID := saUID(t, ctx, adminClient, testRequester)
	ar := podExecRequest("web-rbac-", testRequester, reqUID)
	if err := adminClient.Create(ctx, ar); err != nil {
		t.Fatalf("create request: %v", err)
	}
	webClient := impersonatedClient(t, cfg, scheme, webUsername, "system:serviceaccounts", "system:serviceaccounts:jita-system")

	var list v1alpha1.AccessRequestList
	if err := webClient.List(ctx, &list, client.InNamespace("jita")); err != nil {
		t.Fatalf("web should list AccessRequests: %v", err)
	}
	var ac v1alpha1.AccessCatalog
	if err := webClient.Get(ctx, types.NamespacedName{Name: "default"}, &ac); err != nil {
		t.Fatalf("web should read the AccessCatalog: %v", err)
	}
	if err := webClient.List(ctx, &v1alpha1.AccessProviderList{}); err != nil {
		t.Fatalf("web should list AccessProviders: %v", err)
	}
	var cur v1alpha1.AccessRequest
	if err := webClient.Get(ctx, client.ObjectKeyFromObject(ar), &cur); err != nil {
		t.Fatalf("web should get an AccessRequest: %v", err)
	}
	cur.Status.Phase = v1alpha1.PhasePending
	if err := webClient.Status().Update(ctx, &cur); err != nil {
		t.Fatalf("web should update status (no admission policy here): %v", err)
	}

	// Verify jita-web can acquire and release its single notification Lease.
	webREST := rest.CopyConfig(cfg)
	webREST.Impersonate = rest.ImpersonationConfig{
		UserName: webUsername,
		Groups:   []string{"system:serviceaccounts", "system:serviceaccounts:jita-system"},
	}
	webKube, err := kubernetes.NewForConfig(webREST)
	if err != nil {
		t.Fatalf("create impersonated kubernetes clientset: %v", err)
	}
	acquired := make(chan struct{})
	var acquiredOnce sync.Once
	leader := web.StartNotificationLeader(nil, web.LeaderElectionConfig{
		Client:         webKube.CoordinationV1(),
		LeaseName:      web.DefaultLeaderElectionID,
		LeaseNamespace: web.DefaultLeaderElectionNamespace,
		Identity:       "jita-web-rbac-test",
		LeaseDuration:  2 * time.Second,
		RenewDeadline:  1 * time.Second,
		RetryPeriod:    100 * time.Millisecond,
		OnLeadingChanged: func(leadCtx context.Context) {
			if leadCtx != nil {
				acquiredOnce.Do(func() { close(acquired) })
			}
		},
	})
	select {
	case <-acquired:
	case <-time.After(10 * time.Second):
		leader.Shutdown(ctx, ctx, nil, nil, nil)
		t.Fatal("web failed to acquire its notification Lease with shipped RBAC")
	}
	shutdownCtx, cancelShutdown := context.WithTimeout(ctx, 10*time.Second)
	defer cancelShutdown()
	leader.Shutdown(shutdownCtx, shutdownCtx, nil, nil, nil)

	var curNotifLease coordinationv1.Lease
	if err := adminClient.Get(ctx, types.NamespacedName{Namespace: "jita-system", Name: web.DefaultLeaderElectionID}, &curNotifLease); err != nil {
		t.Fatalf("read notification lease after release: %v", err)
	}
	if curNotifLease.Spec.HolderIdentity != nil && *curNotifLease.Spec.HolderIdentity != "" {
		t.Fatalf("notification lease holder after cancel = %q, want empty", *curNotifLease.Spec.HolderIdentity)
	}

	forbidden := map[string]error{
		"update spec":                  webClient.Update(ctx, cur.DeepCopy()),
		"delete request":               webClient.Delete(ctx, cur.DeepCopy()),
		"create request":               webClient.Create(ctx, podExecRequest("web-create-", testRequester, reqUID)),
		"list requests in app":         webClient.List(ctx, &v1alpha1.AccessRequestList{}, client.InNamespace("app")),
		"update catalog":               webClient.Update(ctx, ac.DeepCopy()),
		"update catalog status":        webClient.Status().Update(ctx, ac.DeepCopy()),
		"update accessprovider status": webClient.Status().Update(ctx, k8sAP.DeepCopy()),
		"create identitysource":        webClient.Create(ctx, &v1alpha1.IdentitySource{ObjectMeta: metav1.ObjectMeta{Name: "evil"}, Spec: v1alpha1.IdentitySourceSpec{ServiceAccount: v1alpha1.ServiceAccountReference{Namespace: "jita-system", Name: "jita-web"}}}),
		"get other lease":              webClient.Get(ctx, client.ObjectKeyFromObject(otherLease), &coordinationv1.Lease{}),
		"update other lease":           webClient.Update(ctx, otherLease.DeepCopy()),
		"delete notification lease":    webClient.Delete(ctx, curNotifLease.DeepCopy()),
		"create lease":                 webClient.Create(ctx, &coordinationv1.Lease{ObjectMeta: metav1.ObjectMeta{Name: "other-lease", Namespace: "jita-system"}}),
		"list leases":                  webClient.List(ctx, &coordinationv1.LeaseList{}, client.InNamespace("jita-system")),
		"create event":                 webClient.Create(ctx, &corev1.Event{ObjectMeta: metav1.ObjectMeta{Name: "web-ev", Namespace: "jita-system"}}),
		"list secrets":                 webClient.List(ctx, &corev1.SecretList{}, client.InNamespace("jita-system")),
		"create role binding":          webClient.Create(ctx, &rbacv1.RoleBinding{ObjectMeta: metav1.ObjectMeta{Name: "x", Namespace: "app"}, RoleRef: rbacv1.RoleRef{APIGroup: rbacv1.GroupName, Kind: "ClusterRole", Name: "view"}}),
		"list cluster bindings":        webClient.List(ctx, &rbacv1.ClusterRoleBindingList{}),
	}
	for name, err := range forbidden {
		if !apierrors.IsForbidden(err) {
			t.Errorf("%s: expected Forbidden, got %v", name, err)
		}
	}
}
