package upgrade

import (
	"context"
	"errors"
	"io"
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

func applyYAMLManifests(t *testing.T, ctx context.Context, c client.Client, paths ...string) {
	t.Helper()
	for _, p := range paths {
		raw, err := os.ReadFile(p)
		if err != nil {
			t.Fatalf("read manifest %s: %v", p, err)
		}
		dec := yaml.NewYAMLOrJSONDecoder(strings.NewReader(string(raw)), 4096)
		for {
			var rawObj map[string]any
			if err := dec.Decode(&rawObj); err != nil {
				if errors.Is(err, io.EOF) {
					break
				}
				t.Fatalf("decode manifest %s: %v", p, err)
			}
			if len(rawObj) == 0 {
				continue
			}
			kind, _ := rawObj["kind"].(string)
			var obj client.Object
			switch kind {
			case "ValidatingAdmissionPolicy":
				var v admissionv1.ValidatingAdmissionPolicy
				if err := runtime.DefaultUnstructuredConverter.FromUnstructured(rawObj, &v); err != nil {
					t.Fatalf("decode %s (%s): %v", kind, p, err)
				}
				obj = &v
			case "ValidatingAdmissionPolicyBinding":
				var v admissionv1.ValidatingAdmissionPolicyBinding
				if err := runtime.DefaultUnstructuredConverter.FromUnstructured(rawObj, &v); err != nil {
					t.Fatalf("decode %s (%s): %v", kind, p, err)
				}
				obj = &v
			case "Role":
				var v rbacv1.Role
				if err := runtime.DefaultUnstructuredConverter.FromUnstructured(rawObj, &v); err != nil {
					t.Fatalf("decode %s (%s): %v", kind, p, err)
				}
				obj = &v
			case "RoleBinding":
				var v rbacv1.RoleBinding
				if err := runtime.DefaultUnstructuredConverter.FromUnstructured(rawObj, &v); err != nil {
					t.Fatalf("decode %s (%s): %v", kind, p, err)
				}
				obj = &v
			case "ClusterRole":
				var v rbacv1.ClusterRole
				if err := runtime.DefaultUnstructuredConverter.FromUnstructured(rawObj, &v); err != nil {
					t.Fatalf("decode %s (%s): %v", kind, p, err)
				}
				obj = &v
			case "ClusterRoleBinding":
				var v rbacv1.ClusterRoleBinding
				if err := runtime.DefaultUnstructuredConverter.FromUnstructured(rawObj, &v); err != nil {
					t.Fatalf("decode %s (%s): %v", kind, p, err)
				}
				obj = &v
			default:
				continue
			}
			if err := c.Create(ctx, obj); err != nil && !apierrors.IsAlreadyExists(err) {
				t.Fatalf("create %s from %s: %v", kind, p, err)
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

	// Install BOTH admission policies and ALL shipped RBAC manifests so the
	// test exercises real non-admin RBAC + dual VAPs (never system:masters).
	deployRoot := filepath.Join("..", "..", "..", "..", "deploy")
	applyYAMLManifests(t, ctx, admin,
		filepath.Join(deployRoot, "policy", "validatingadmissionpolicy.yaml"),
		filepath.Join(deployRoot, "providers", "talos", "validatingadmissionpolicy.yaml"),
		filepath.Join(deployRoot, "rbac", "controller_rbac.yaml"),
		filepath.Join(deployRoot, "rbac", "requester_rbac.yaml"),
		filepath.Join(deployRoot, "rbac", "approver_rbac.yaml"),
		filepath.Join(deployRoot, "providers", "talos", "rbac.yaml"),
	)

	agentSA := &corev1.ServiceAccount{ObjectMeta: metav1.ObjectMeta{Name: "upgrader", Namespace: "agents"}}
	if err := admin.Create(ctx, agentSA); err != nil {
		t.Fatalf("create agent SA: %v", err)
	}
	jitaCtrlSA := &corev1.ServiceAccount{ObjectMeta: metav1.ObjectMeta{Name: "jita-controller", Namespace: "jita-system"}}
	if err := admin.Create(ctx, jitaCtrlSA); err != nil {
		t.Fatalf("create core jita-controller SA: %v", err)
	}
	ctrlSA := &corev1.ServiceAccount{ObjectMeta: metav1.ObjectMeta{Name: "jita-talos-provider", Namespace: "jita-system"}}
	if err := admin.Create(ctx, ctrlSA); err != nil {
		t.Fatalf("create controller SA: %v", err)
	}

	// Bind shipped requester and approver roles (no system:masters!).
	for _, obj := range []client.Object{
		&rbacv1.RoleBinding{
			ObjectMeta: metav1.ObjectMeta{Name: "upgrader-requester", Namespace: "jita"},
			RoleRef:    rbacv1.RoleRef{APIGroup: rbacv1.GroupName, Kind: "Role", Name: "jita-requester"},
			Subjects:   []rbacv1.Subject{{Kind: rbacv1.ServiceAccountKind, Name: "upgrader", Namespace: "agents"}},
		},
		&rbacv1.ClusterRoleBinding{
			ObjectMeta: metav1.ObjectMeta{Name: "upgrader-requester-crb"},
			RoleRef:    rbacv1.RoleRef{APIGroup: rbacv1.GroupName, Kind: "ClusterRole", Name: "jita-requester"},
			Subjects:   []rbacv1.Subject{{Kind: rbacv1.ServiceAccountKind, Name: "upgrader", Namespace: "agents"}},
		},
		&rbacv1.RoleBinding{
			ObjectMeta: metav1.ObjectMeta{Name: "upgrader-talosupgrade", Namespace: "jita"},
			RoleRef:    rbacv1.RoleRef{APIGroup: rbacv1.GroupName, Kind: "Role", Name: "jita-talos-upgrade-requester"},
			Subjects:   []rbacv1.Subject{{Kind: rbacv1.ServiceAccountKind, Name: "upgrader", Namespace: "agents"}},
		},
		&rbacv1.RoleBinding{
			ObjectMeta: metav1.ObjectMeta{Name: "alice-approver", Namespace: "jita"},
			RoleRef:    rbacv1.RoleRef{APIGroup: rbacv1.GroupName, Kind: "Role", Name: "jita-approver"},
			Subjects:   []rbacv1.Subject{{Kind: rbacv1.UserKind, Name: "alice"}},
		},
		&rbacv1.ClusterRoleBinding{
			ObjectMeta: metav1.ObjectMeta{Name: "alice-approver-crb"},
			RoleRef:    rbacv1.RoleRef{APIGroup: rbacv1.GroupName, Kind: "ClusterRole", Name: "jita-approver"},
			Subjects:   []rbacv1.Subject{{Kind: rbacv1.UserKind, Name: "alice"}},
		},
	} {
		if err := admin.Create(ctx, obj); err != nil {
			t.Fatalf("create RBAC binding %s: %v", obj.GetName(), err)
		}
	}

	// Real non-admin impersonated clients!
	agentClient := clientAs(t, cfg, scheme, "system:serviceaccount:agents:upgrader", string(agentSA.UID), "system:serviceaccounts", "system:serviceaccounts:agents")
	approverClient := clientAs(t, cfg, scheme, "alice", "alice-uid", "system:authenticated")
	controllerClient := clientAs(t, cfg, scheme, "system:serviceaccount:jita-system:jita-talos-provider", string(ctrlSA.UID), "system:serviceaccounts", "system:serviceaccounts:jita-system")

	// Set up AccessCatalog + AccessProvider + AccessCatalog.status.providers BEFORE
	// testing VAPs (jita-accessrequest reads AccessCatalog as paramKind).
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
	// Populate AccessCatalog.status.providers using shipped core jita-controller
	// RBAC (no system:masters), enforced by ValidatingAdmissionPolicy jita-accesscatalog-status.
	jitaCtrlClient := clientAs(t, cfg, scheme, "system:serviceaccount:jita-system:jita-controller", string(jitaCtrlSA.UID), "system:serviceaccounts", "system:serviceaccounts:jita-system")
	ac.Status.Providers = map[string]v1alpha1.AccessProviderBinding{
		talos.ProviderName: {
			Username:    "system:serviceaccount:jita-system:jita-talos-provider",
			TargetModes: []v1alpha1.TargetMode{v1alpha1.TargetRequired, v1alpha1.TargetNone},
		},
	}
	if err := jitaCtrlClient.Status().Update(ctx, ac); err != nil {
		t.Fatalf("update AccessCatalog status: %v", err)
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
	if err := controllerClient.Status().Update(ctx, ap); err != nil {
		t.Fatalf("controller update AccessProvider status (shipped RBAC): %v", err)
	}

	// Poll until jita-talosupgrade VAP denies a forged spec.requester.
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

	// VAP denies mismatched requesterUID AND denies ownerReferences on create.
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
	withOwnerRef := &v1alpha1.TalosUpgrade{
		ObjectMeta: metav1.ObjectMeta{
			Name:      "with-owner-ref",
			Namespace: "jita",
			OwnerReferences: []metav1.OwnerReference{{
				APIVersion: "v1",
				Kind:       "ConfigMap",
				Name:       "ephemeral",
				UID:        "owner-uid-1",
			}},
		},
		Spec: v1alpha1.TalosUpgradeSpec{
			Requester:    v1alpha1.ServiceAccountReference{Namespace: "agents", Name: "upgrader"},
			RequesterUID: string(agentSA.UID),
			Operation:    v1alpha1.TalosOperationReboot,
			Nodes:        []string{"cp-1"},
			Reboot:       &v1alpha1.TalosRebootSpec{Mode: v1alpha1.TalosRebootModeDefault},
		},
	}
	if err := agentClient.Create(ctx, withOwnerRef); !isVAPDenied(err) {
		t.Fatalf("expected VAP to reject ownerReferences on create, got %v", err)
	}

	// Requester creates valid TalosUpgrade using shipped jita-talos-upgrade-requester RBAC.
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

	// Shipped RBAC denies requester update, delete, and status update on TalosUpgrade.
	mutated := tu.DeepCopy()
	mutated.Spec.Nodes = []string{"cp-1"}
	if err := agentClient.Update(ctx, mutated); !apierrors.IsForbidden(err) && !isVAPDenied(err) {
		t.Fatalf("expected spec mutation forbidden, got %v", err)
	}
	if err := agentClient.Delete(ctx, tu); !apierrors.IsForbidden(err) {
		t.Fatalf("expected requester Delete forbidden by shipped RBAC, got %v", err)
	}
	statusTry := tu.DeepCopy()
	statusTry.Status.Phase = v1alpha1.TalosUpgradePhaseAuthorized
	if err := agentClient.Status().Update(ctx, statusTry); !apierrors.IsForbidden(err) && !isVAPDenied(err) {
		t.Fatalf("expected non-controller status update forbidden, got %v", err)
	}

	// Create Ready Kubernetes nodes with matching InternalIPs for pre-flight health checks.
	for name, ip := range map[string]string{"cp-1": "10.0.0.1", "cp-2": "10.0.0.2"} {
		if err := admin.Create(ctx, readyNodeWithIP(name, ip)); err != nil {
			t.Fatalf("create node %s: %v", name, err)
		}
	}

	// Wait until jita-accessrequest VAP is enforcing, then create AccessRequest as agentClient!
	ar := &v1alpha1.AccessRequest{
		ObjectMeta: metav1.ObjectMeta{Name: "req-upgrade-cp", Namespace: "jita"},
		Spec: v1alpha1.AccessRequestSpec{
			Grant:        "talos-upgrade-os",
			Target:       talos.FormatControllerTarget(tu.Name, tu.UID),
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
	if err := agentClient.Create(ctx, ar); err != nil {
		t.Fatalf("agent create AccessRequest (shipped RBAC + jita-accessrequest VAP): %v", err)
	}

	cluster := &fakeTalosCluster{
		versions: map[string]string{
			"10.0.0.1:50000": "v1.11.5",
			"10.0.0.2:50000": "v1.11.5",
		},
		bootIDs: map[string]string{
			"10.0.0.1:50000": "boot-1-cp1",
			"10.0.0.2:50000": "boot-1-cp2",
		},
		etcdHealth:     EtcdHealth{Members: 3, HealthyMembers: 3},
		serviceErr:     map[string]error{},
		skipBootRotate: map[string]bool{},
	}
	talosProv := talos.New(talos.Options{
		CredentialNamespaces: []string{"jita"},
		UpgradeNamespace:     "jita",
	})
	talosProv.Client = controllerClient
	talosProv.APIReader = controllerClient
	arRec := &controller.AccessRequestReconciler{
		Client:    controllerClient,
		APIReader: controllerClient,
		Namespace: "jita",
		Providers: []provider.Provider{talosProv},
	}
	upgradeRec := &Reconciler{
		Client:           controllerClient,
		APIReader:        controllerClient,
		UpgradeNamespace: "jita",
		GrantVerifier:    arRec,
		TalosProvider:    talosProv,
		ClientFactory:    cluster,
		PollInterval:     time.Millisecond,
		NodeWaitTimeout:  5 * time.Second,
	}
	talosProv.OnRevokeUpgrade = upgradeRec.Cancel

	// First reconcile of AccessRequest transitions "" -> Pending (passes jita-accessrequest VAP).
	if _, err := arRec.Reconcile(ctx, ctrl.Request{NamespacedName: types.NamespacedName{Namespace: ar.Namespace, Name: ar.Name}}); err != nil {
		t.Fatalf("arRec.Reconcile(New): %v", err)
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

	// Approve the AccessRequest as alice using shipped jita-approver RBAC + jita-accessrequest VAP,
	// binding the exact resolved upgrade plan digest shown at approval time.
	if err := approverClient.Get(ctx, client.ObjectKeyFromObject(ar), ar); err != nil {
		t.Fatalf("approver get AccessRequest: %v", err)
	}
	parsedGrantCfg, err := talos.ParseConfig(ac.Spec.Grants[0])
	if err != nil {
		t.Fatalf("ParseConfig: %v", err)
	}
	plan, err := talos.ComputeUpgradePlan(tu, parsedGrantCfg)
	if err != nil {
		t.Fatalf("ComputeUpgradePlan: %v", err)
	}
	ar.Status.Approvals = []v1alpha1.Approval{{
		By:         "kubernetes:alice",
		RecordedBy: "alice",
		Entry:      "alice",
		At:         metav1.Now(),
		Claims:     map[string]v1alpha1.ClaimRecord{"username": {Matched: "alice"}},
		PlanDigest: plan.Digest,
	}}
	if err := approverClient.Status().Update(ctx, ar); err != nil {
		t.Fatalf("approver update AccessRequest status (shipped RBAC + VAP): %v", err)
	}

	// Reconcile Pending+Approved -> Approved -> Granted via controllerClient!
	for range 2 {
		if _, err := arRec.Reconcile(ctx, ctrl.Request{NamespacedName: types.NamespacedName{Namespace: ar.Namespace, Name: ar.Name}}); err != nil {
			t.Fatalf("arRec.Reconcile: %v", err)
		}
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
	if grantedAR.Status.GrantRef != talos.ControllerGrantRef(tu.Namespace, tu.Name, tu.UID) {
		t.Fatalf("expected UID-bound grantRef, got %q", grantedAR.Status.GrantRef)
	}

	// Zero Secrets or RoleBindings created in requester namespace.
	var secs corev1.SecretList
	if err := admin.List(ctx, &secs, client.InNamespace("agents")); err != nil {
		t.Fatal(err)
	}
	if len(secs.Items) != 0 {
		t.Fatalf("expected zero Secrets in agents namespace, got %d", len(secs.Items))
	}

	// Run upgradeReconciler as real non-admin controllerClient -> executes sequential UpgradeOS!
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
