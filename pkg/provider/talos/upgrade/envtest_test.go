package upgrade

import (
	"context"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	admissionv1 "k8s.io/api/admissionregistration/v1"
	corev1 "k8s.io/api/core/v1"
	rbacv1 "k8s.io/api/rbac/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/apimachinery/pkg/util/yaml"
	"k8s.io/client-go/rest"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/envtest"

	"github.com/axolotlcloud/jita/api/v1alpha1"
	"github.com/axolotlcloud/jita/pkg/controller"
	"github.com/axolotlcloud/jita/pkg/provider"
	"github.com/axolotlcloud/jita/pkg/provider/talos"
)

func applyTalosUpgradePolicy(t *testing.T, ctx context.Context, c client.Client) {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("..", "..", "..", "..", "deploy", "providers", "talos", "validatingadmissionpolicy.yaml"))
	if err != nil {
		t.Fatalf("read talosupgrade VAP: %v", err)
	}
	dec := yaml.NewYAMLOrJSONDecoder(strings.NewReader(string(raw)), 4096)
	for {
		var vap admissionv1.ValidatingAdmissionPolicy
		var binding admissionv1.ValidatingAdmissionPolicyBinding
		var rawObj map[string]any
		if err := dec.Decode(&rawObj); err != nil {
			break
		}
		if len(rawObj) == 0 {
			continue
		}
		kind, _ := rawObj["kind"].(string)
		switch kind {
		case "ValidatingAdmissionPolicy":
			if err := runtime.DefaultUnstructuredConverter.FromUnstructured(rawObj, &vap); err != nil {
				t.Fatalf("decode VAP: %v", err)
			}
			if err := c.Create(ctx, &vap); err != nil {
				t.Fatalf("create VAP: %v", err)
			}
		case "ValidatingAdmissionPolicyBinding":
			if err := runtime.DefaultUnstructuredConverter.FromUnstructured(rawObj, &binding); err != nil {
				t.Fatalf("decode VAPBinding: %v", err)
			}
			if err := c.Create(ctx, &binding); err != nil {
				t.Fatalf("create VAPBinding: %v", err)
			}
		}
	}
}

func clientAs(t *testing.T, base *rest.Config, scheme *runtime.Scheme, username, uid string, groups ...string) client.Client {
	t.Helper()
	cfg := rest.CopyConfig(base)
	cfg.Impersonate = rest.ImpersonationConfig{
		UserName: username,
		UID:      uid,
		Groups:   groups,
	}
	c, err := client.New(cfg, client.Options{Scheme: scheme})
	if err != nil {
		t.Fatalf("clientAs(%s): %v", username, err)
	}
	return c
}

func TestTalosUpgradeEnvtestVAPAndEndToEnd(t *testing.T) {
	scheme := runtime.NewScheme()
	for _, add := range []func(*runtime.Scheme) error{
		corev1.AddToScheme,
		rbacv1.AddToScheme,
		admissionv1.AddToScheme,
		v1alpha1.AddToScheme,
	} {
		if err := add(scheme); err != nil {
			t.Fatal(err)
		}
	}

	env := &envtest.Environment{
		CRDDirectoryPaths: []string{filepath.Join("..", "..", "..", "..", "deploy", "crd", "bases")},
	}
	cfg, err := env.Start()
	if err != nil {
		t.Fatalf("start envtest: %v", err)
	}
	t.Cleanup(func() { _ = env.Stop() })

	ctx := context.Background()
	admin, err := client.New(cfg, client.Options{Scheme: scheme})
	if err != nil {
		t.Fatalf("admin client: %v", err)
	}

	for _, ns := range []string{"jita", "jita-system", "agents"} {
		if err := admin.Create(ctx, &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: ns}}); err != nil {
			t.Fatalf("create namespace %s: %v", ns, err)
		}
	}
	applyTalosUpgradePolicy(t, ctx, admin)

	// Wait for VAP admission enforcement to become active in kube-apiserver.
	agentSA := &corev1.ServiceAccount{ObjectMeta: metav1.ObjectMeta{Name: "upgrader", Namespace: "agents"}}
	if err := admin.Create(ctx, agentSA); err != nil {
		t.Fatalf("create agent SA: %v", err)
	}
	agentClient := clientAs(t, cfg, scheme, "system:serviceaccount:agents:upgrader", string(agentSA.UID), "system:masters")
	controllerClient := clientAs(t, cfg, scheme, "system:serviceaccount:jita-system:jita-talos-provider", "ctrl-uid", "system:masters")

	// Poll until VAP denies a forged spec.requester.
	isVAPDenied := func(err error) bool {
		return err != nil && strings.Contains(err.Error(), "ValidatingAdmissionPolicy 'jita-talosupgrade'")
	}
	deadline := time.Now().Add(10 * time.Second)
	for {
		forged := &v1alpha1.TalosUpgrade{
			ObjectMeta: metav1.ObjectMeta{Name: "forged-probe", Namespace: "jita"},
			Spec: v1alpha1.TalosUpgradeSpec{
				Requester:    v1alpha1.ServiceAccountReference{Namespace: "agents", Name: "someone-else"},
				RequesterUID: string(agentSA.UID),
				Operation:    v1alpha1.TalosOperationReboot,
				Nodes:        []string{"cp-1"},
				Reboot:       &v1alpha1.TalosRebootSpec{Mode: v1alpha1.TalosRebootModeDefault},
			},
		}
		err := agentClient.Create(ctx, forged)
		if isVAPDenied(err) {
			break
		}
		if err == nil {
			_ = admin.Delete(ctx, forged)
		}
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for jita-talosupgrade VAP to enforce; last err=%v", err)
		}
		time.Sleep(100 * time.Millisecond)
	}

	// VAP denies mismatched requesterUID.
	badUID := &v1alpha1.TalosUpgrade{
		ObjectMeta: metav1.ObjectMeta{Name: "bad-uid", Namespace: "jita"},
		Spec: v1alpha1.TalosUpgradeSpec{
			Requester:    v1alpha1.ServiceAccountReference{Namespace: "agents", Name: "upgrader"},
			RequesterUID: "wrong-uid",
			Operation:    v1alpha1.TalosOperationReboot,
			Nodes:        []string{"cp-1"},
			Reboot:       &v1alpha1.TalosRebootSpec{Mode: v1alpha1.TalosRebootModeDefault},
		},
	}
	if err := agentClient.Create(ctx, badUID); !isVAPDenied(err) {
		t.Fatalf("expected VAP to reject mismatched requesterUID, got %v", err)
	}

	// Requester creates valid TalosUpgrade.
	tu := &v1alpha1.TalosUpgrade{
		ObjectMeta: metav1.ObjectMeta{Name: "upgrade-cp", Namespace: "jita"},
		Spec: v1alpha1.TalosUpgradeSpec{
			Requester:    v1alpha1.ServiceAccountReference{Namespace: "agents", Name: "upgrader"},
			RequesterUID: string(agentSA.UID),
			Operation:    v1alpha1.TalosOperationUpgradeOS,
			Nodes:        []string{"cp-1", "cp-2"},
			UpgradeOS: &v1alpha1.TalosUpgradeOSSpec{
				Image: "factory.talos.dev/installer/abc:v1.12.0",
			},
		},
	}
	if err := agentClient.Create(ctx, tu); err != nil {
		t.Fatalf("agent create TalosUpgrade: %v", err)
	}

	// VAP denies requester spec mutation, finalizer addition, and status writes.
	mutated := tu.DeepCopy()
	mutated.Spec.Nodes = []string{"cp-1"}
	if err := agentClient.Update(ctx, mutated); !isVAPDenied(err) && !apierrors.IsInvalid(err) {
		t.Fatalf("expected spec mutation denied, got %v", err)
	}
	withFin := tu.DeepCopy()
	withFin.Finalizers = []string{"evil.example/keep"}
	if err := agentClient.Update(ctx, withFin); !isVAPDenied(err) {
		t.Fatalf("expected finalizer addition denied by VAP, got %v", err)
	}
	statusTry := tu.DeepCopy()
	statusTry.Status.Phase = v1alpha1.TalosUpgradePhaseAuthorized
	if err := agentClient.Status().Update(ctx, statusTry); !isVAPDenied(err) {
		t.Fatalf("expected non-controller status update denied by VAP, got %v", err)
	}

	// Create Ready Kubernetes nodes for pre-flight health checks.
	for _, n := range []string{"cp-1", "cp-2"} {
		if err := admin.Create(ctx, readyNode(n)); err != nil {
			t.Fatalf("create node %s: %v", n, err)
		}
	}

	// Set up AccessCatalog + AccessProvider + approved AccessRequest targeting tu.
	grantCfg := makeRawJSON(t, map[string]any{
		"mode":                "controller",
		"operation":           "UpgradeOS",
		"endpoints":           map[string]string{"cp-1": "10.0.0.1:50000", "cp-2": "10.0.0.2:50000"},
		"allowedImagePattern": `^factory\.talos\.dev/installer/abc:v1\.[0-9]+\.[0-9]+$`,
		"maxMinorStep":        1,
		"maxVersion":          "v1.12.9",
	})
	ac := &v1alpha1.AccessCatalog{
		ObjectMeta: metav1.ObjectMeta{Name: v1alpha1.DefaultAccessCatalogName},
		Spec: v1alpha1.AccessCatalogSpec{
			Subjects: []v1alpha1.Subject{{
				Name:   "upgrader-sub",
				Source: "kubernetes",
				When: []v1alpha1.ClaimCondition{{
					Claim:  "username",
					Values: []string{"system:serviceaccount:agents:upgrader"},
				}},
				Grants: []string{"talos-upgrade-os"},
			}},
			Approvers: []v1alpha1.Approver{{
				Name:     "alice",
				Source:   "kubernetes",
				When:     []v1alpha1.ClaimCondition{{Claim: "username", Values: []string{"alice"}}},
				Grants:   []string{"*"},
				Subjects: []string{"*"},
			}},
			Grants: []v1alpha1.CatalogGrant{{
				Name:            "talos-upgrade-os",
				Provider:        talos.ProviderName,
				Target:          v1alpha1.TargetRequired,
				DefaultDuration: metav1.Duration{Duration: 30 * time.Minute},
				MaxDuration:     metav1.Duration{Duration: time.Hour},
				Config:          grantCfg,
			}},
		},
	}
	if err := admin.Create(ctx, ac); err != nil {
		t.Fatalf("create AccessCatalog: %v", err)
	}

	ap := &v1alpha1.AccessProvider{
		ObjectMeta: metav1.ObjectMeta{Name: talos.ProviderName},
		Spec: v1alpha1.AccessProviderSpec{
			ServiceAccount: v1alpha1.ServiceAccountReference{Namespace: "jita-system", Name: "jita-talos-provider"},
			Target:         v1alpha1.AccessProviderTarget{Modes: []v1alpha1.TargetMode{v1alpha1.TargetRequired, v1alpha1.TargetNone}},
		},
	}
	if err := admin.Create(ctx, ap); err != nil {
		t.Fatalf("create AccessProvider: %v", err)
	}
	ap.Status = v1alpha1.AccessProviderStatus{
		ObservedCatalogUID:        string(ac.UID),
		ObservedCatalogGeneration: ac.Generation,
		Grants: []v1alpha1.GrantValidationStatus{{
			Name:               "talos-upgrade-os",
			ObservedCatalogUID: string(ac.UID),
			Conditions: []metav1.Condition{{
				Type:               v1alpha1.ConditionAccepted,
				Status:             metav1.ConditionTrue,
				Reason:             "Accepted",
				ObservedGeneration: ac.Generation,
				LastTransitionTime: metav1.Now(),
			}},
		}},
	}
	if err := admin.Status().Update(ctx, ap); err != nil {
		t.Fatalf("update AccessProvider status: %v", err)
	}

	ar := &v1alpha1.AccessRequest{
		ObjectMeta: metav1.ObjectMeta{Name: "req-upgrade-cp", Namespace: "jita"},
		Spec: v1alpha1.AccessRequestSpec{
			Grant:        "talos-upgrade-os",
			Target:       tu.Name,
			Requester:    v1alpha1.ServiceAccountReference{Namespace: "agents", Name: "upgrader"},
			RequesterUID: string(agentSA.UID),
			Subject: v1alpha1.SubjectDetails{
				Entry: "upgrader-sub",
				Claims: map[string]v1alpha1.ClaimRecord{
					"username": {Matched: "system:serviceaccount:agents:upgrader"},
				},
			},
			Duration: &metav1.Duration{Duration: 30 * time.Minute},
			Reason:   "upgrade control plane nodes",
		},
	}
	if err := admin.Create(ctx, ar); err != nil {
		t.Fatalf("create AccessRequest: %v", err)
	}

	cluster := &fakeTalosCluster{
		versions: map[string]string{
			"10.0.0.1:50000": "v1.11.5",
			"10.0.0.2:50000": "v1.11.5",
		},
		etcdHealth: EtcdHealth{Members: 3, HealthyMembers: 3},
		serviceErr: map[string]error{},
	}
	upgradeRec := &Reconciler{
		Client:           controllerClient,
		APIReader:        controllerClient,
		UpgradeNamespace: "jita",
		ClientFactory:    cluster,
		PollInterval:     time.Millisecond,
		NodeWaitTimeout:  5 * time.Second,
	}
	talosProv := &talos.Provider{
		Client:          controllerClient,
		APIReader:       controllerClient,
		OnRevokeUpgrade: upgradeRec.Cancel,
	}
	arRec := &controller.AccessRequestReconciler{
		Client:    controllerClient,
		APIReader: controllerClient,
		Namespace: "jita",
		Providers: []provider.Provider{talosProv},
	}

	// Before approval, upgradeReconciler keeps TalosUpgrade in WaitingForApproval.
	if _, err := upgradeRec.Reconcile(ctx, ctrl.Request{NamespacedName: client.ObjectKeyFromObject(tu)}); err != nil {
		t.Fatalf("upgradeRec before approval: %v", err)
	}
	var gotTU v1alpha1.TalosUpgrade
	if err := admin.Get(ctx, client.ObjectKeyFromObject(tu), &gotTU); err != nil {
		t.Fatal(err)
	}
	if gotTU.Status.Phase != v1alpha1.TalosUpgradePhaseWaitingForApproval {
		t.Fatalf("expected WaitingForApproval before approval, got %s", gotTU.Status.Phase)
	}
	if len(cluster.events) != 0 {
		t.Fatalf("expected zero Talos RPCs before approval, got %v", cluster.events)
	}

	// Approve the AccessRequest and run AccessRequestReconciler.
	if err := admin.Get(ctx, client.ObjectKeyFromObject(ar), ar); err != nil {
		t.Fatal(err)
	}
	ar.Status.Phase = v1alpha1.PhaseApproved
	ar.Status.Approvals = []v1alpha1.Approval{{
		By:         "kubernetes:alice",
		RecordedBy: "alice",
		Entry:      "alice",
		At:         metav1.Now(),
		Claims:     map[string]v1alpha1.ClaimRecord{"username": {Matched: "alice"}},
	}}
	if err := admin.Status().Update(ctx, ar); err != nil {
		t.Fatalf("approve AccessRequest: %v", err)
	}

	if _, err := arRec.Reconcile(ctx, ctrl.Request{NamespacedName: types.NamespacedName{Namespace: ar.Namespace, Name: ar.Name}}); err != nil {
		t.Fatalf("arRec.Reconcile(Approved): %v", err)
	}
	var grantedAR v1alpha1.AccessRequest
	if err := admin.Get(ctx, client.ObjectKeyFromObject(ar), &grantedAR); err != nil {
		t.Fatal(err)
	}
	if grantedAR.Status.Phase != v1alpha1.PhaseGranted {
		t.Fatalf("expected AccessRequest PhaseGranted, got %s", grantedAR.Status.Phase)
	}
	if grantedAR.Status.Credential != nil {
		t.Fatalf("expected nil status.credential for controller-mode grant, got %+v", grantedAR.Status.Credential)
	}

	// Zero Secrets or RoleBindings created in requester namespace.
	var secs corev1.SecretList
	if err := admin.List(ctx, &secs, client.InNamespace("agents")); err != nil {
		t.Fatal(err)
	}
	if len(secs.Items) != 0 {
		t.Fatalf("expected zero Secrets in agents namespace, got %d", len(secs.Items))
	}

	// Run upgradeReconciler -> executes sequential UpgradeOS and marks Succeeded.
	if _, err := upgradeRec.Reconcile(ctx, ctrl.Request{NamespacedName: client.ObjectKeyFromObject(tu)}); err != nil {
		t.Fatalf("upgradeRec.Reconcile(Authorized): %v", err)
	}
	if err := admin.Get(ctx, client.ObjectKeyFromObject(tu), &gotTU); err != nil {
		t.Fatal(err)
	}
	if gotTU.Status.Phase != v1alpha1.TalosUpgradePhaseSucceeded {
		t.Fatalf("expected TalosUpgrade Succeeded, got %s (%s)", gotTU.Status.Phase, gotTU.Status.Message)
	}
	if !slices.Equal(cluster.events, []string{"upgrade:10.0.0.1:50000", "upgrade:10.0.0.2:50000"}) {
		t.Fatalf("expected sequential upgrade events, got %v", cluster.events)
	}
}
