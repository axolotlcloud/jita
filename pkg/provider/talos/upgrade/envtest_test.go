package upgrade

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	cosiapi "github.com/cosi-project/runtime/api/v1alpha1"
	cosires "github.com/cosi-project/runtime/pkg/resource"
	"github.com/cosi-project/runtime/pkg/state/impl/inmem"
	cosipbserver "github.com/cosi-project/runtime/pkg/state/protobuf/server"
	"github.com/siderolabs/talos/pkg/machinery/api/machine"
	"github.com/siderolabs/talos/pkg/machinery/config/configloader"
	"github.com/siderolabs/talos/pkg/machinery/constants"
	taloscfg "github.com/siderolabs/talos/pkg/machinery/resources/config"
	talosk8sres "github.com/siderolabs/talos/pkg/machinery/resources/k8s"
	talosv1alpha1 "github.com/siderolabs/talos/pkg/machinery/resources/v1alpha1"
	"google.golang.org/grpc/metadata"
	admissionv1 "k8s.io/api/admissionregistration/v1"
	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	rbacv1 "k8s.io/api/rbac/v1"
	apiextensionsv1 "k8s.io/apiextensions-apiserver/pkg/apis/apiextensions/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/apimachinery/pkg/util/wait"
	"k8s.io/apimachinery/pkg/util/yaml"
	"k8s.io/client-go/rest"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/envtest"

	"github.com/axolotlcloud/jita/api/v1alpha1"
	"github.com/axolotlcloud/jita/internal/redact"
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
	cfg := configAs(base, username, uid, groups...)
	c, err := client.New(cfg, client.Options{Scheme: scheme})
	if err != nil {
		t.Fatalf("clientAs(%s): %v", username, err)
	}
	return c
}

func configAs(base *rest.Config, username, uid string, groups ...string) *rest.Config {
	cfg := rest.CopyConfig(base)
	cfg.Impersonate = rest.ImpersonationConfig{UserName: username, UID: uid, Groups: groups}
	return cfg
}

type envtestEndpointReader struct {
	client.Reader
	addresses        []corev1.EndpointAddress
	revisionSuffix   string
	unreachableAfter *atomic.Bool
}

func (r envtestEndpointReader) Get(ctx context.Context, key client.ObjectKey, obj client.Object, opts ...client.GetOption) error {
	if err := r.Reader.Get(ctx, key, obj, opts...); err != nil {
		return err
	}
	//nolint:staticcheck // Adapt the inventory read from the same authoritative resource as production.
	if endpoints, ok := obj.(*corev1.Endpoints); ok && key == (client.ObjectKey{Namespace: "default", Name: "kubernetes"}) && len(endpoints.Subsets) == 1 {
		endpoints.Subsets[0].Addresses = r.addresses
		endpoints.ResourceVersion += r.revisionSuffix
		if r.unreachableAfter != nil && r.unreachableAfter.Load() {
			endpoints.Subsets[0].Addresses = append(slices.Clone(r.addresses), corev1.EndpointAddress{IP: "127.0.0.2"})
			endpoints.ResourceVersion += "-after-dispatch"
		}
	}
	return nil
}

func envtestEvidenceReader(t *testing.T, cfg *rest.Config, reader client.Reader) envtestEndpointReader {
	t.Helper()
	// envtest listens on loopback, but Kubernetes advertises a non-loopback
	// address. Keep the real inventory read and probe the actual TLS listener.
	origin, err := url.Parse(cfg.Host)
	if err != nil {
		t.Fatal(err)
	}
	return envtestEndpointReader{Reader: reader, addresses: []corev1.EndpointAddress{{IP: origin.Hostname()}}}
}

func evidenceWebClient(t *testing.T, ctx context.Context, admin client.Client, cfg *rest.Config, scheme *runtime.Scheme) client.Client {
	t.Helper()
	sa := &corev1.ServiceAccount{ObjectMeta: metav1.ObjectMeta{Name: "jita-web", Namespace: "jita-system"}}
	if err := admin.Create(ctx, sa); err != nil {
		t.Fatal(err)
	}
	if err := admin.Create(ctx, &rbacv1.RoleBinding{
		ObjectMeta: metav1.ObjectMeta{Name: "web-evidence-approver", Namespace: "jita"},
		RoleRef:    rbacv1.RoleRef{APIGroup: rbacv1.GroupName, Kind: "Role", Name: "jita-approver"},
		Subjects:   []rbacv1.Subject{{Kind: rbacv1.ServiceAccountKind, Name: sa.Name, Namespace: sa.Namespace}},
	}); err != nil {
		t.Fatal(err)
	}
	return clientAs(t, cfg, scheme, evidenceWebUser, string(sa.UID), "system:serviceaccounts", "system:serviceaccounts:jita-system")
}

func isEvidencePolicyDenial(err error, message string) bool {
	return err != nil && strings.Contains(err.Error(), "ValidatingAdmissionPolicy 'jita-accessrequest'") &&
		strings.Contains(err.Error(), message)
}

func TestTalosUpgradeEnvtestVAPAndEndToEnd(t *testing.T) {
	scheme := runtime.NewScheme()
	for _, add := range []func(*runtime.Scheme) error{
		corev1.AddToScheme,
		appsv1.AddToScheme,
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
	ac.Spec.Approvers = append(ac.Spec.Approvers, evidenceApprover())
	if err := admin.Create(ctx, evidenceIdentitySource()); err != nil {
		t.Fatal(err)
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
	// Run the real core ProviderSyncReconciler under the shipped non-admin
	// jita-controller SA RBAC to populate AccessCatalog.status.providers
	// (enforced by ValidatingAdmissionPolicy jita-accesscatalog-status).
	jitaCtrlClient := clientAs(t, cfg, scheme, "system:serviceaccount:jita-system:jita-controller", string(jitaCtrlSA.UID), "system:serviceaccounts", "system:serviceaccounts:jita-system")
	providerSyncRec := &controller.ProviderSyncReconciler{
		Client:    jitaCtrlClient,
		APIReader: jitaCtrlClient,
	}
	if _, err := providerSyncRec.Reconcile(ctx, ctrl.Request{NamespacedName: types.NamespacedName{Name: v1alpha1.DefaultAccessCatalogName}}); err != nil {
		t.Fatalf("ProviderSyncReconciler.Reconcile under jita-controller SA: %v", err)
	}
	if err := admin.Get(ctx, types.NamespacedName{Name: v1alpha1.DefaultAccessCatalogName}, ac); err != nil {
		t.Fatalf("get synced AccessCatalog: %v", err)
	}
	if got := ac.Status.Providers[talos.ProviderName]; got.Username != "system:serviceaccount:jita-system:jita-talos-provider" {
		t.Fatalf("ProviderSyncReconciler did not bind talos provider in AccessCatalog.status.providers: %+v", ac.Status.Providers)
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
	withFinalizer := badUID.DeepCopy()
	withFinalizer.Name = "with-finalizer"
	withFinalizer.Spec.RequesterUID = string(agentSA.UID)
	withFinalizer.Finalizers = []string{"test.example/hold"}
	if err := agentClient.Create(ctx, withFinalizer, client.DryRunAll); !isVAPDenied(err) {
		t.Fatalf("expected VAP to reject an unrelated finalizer on create, got %v", err)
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
	talosProv.APIReader = envtestEvidenceReader(t, cfg, controllerClient)
	talosProv.APIServerConfig = configAs(cfg, "system:serviceaccount:jita-system:jita-talos-provider", string(ctrlSA.UID), "system:serviceaccounts", "system:serviceaccounts:jita-system")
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
	if slices.Contains(gotTU.Finalizers, TalosUpgradeFinalizer) {
		t.Fatalf("expected %s finalizer removed on Succeeded, got %v", TalosUpgradeFinalizer, gotTU.Finalizers)
	}
	if !slices.Equal(cluster.events, []string{"upgrade:10.0.0.1:50000", "upgrade:10.0.0.2:50000"}) {
		t.Fatalf("expected sequential upgrade events, got %v", cluster.events)
	}

	// Verify VAP blocks non-controller callers from stripping TalosUpgradeFinalizer on UPDATE
	// and that deletion retains the fence until post-op health verification passes.
	fencedTU := &v1alpha1.TalosUpgrade{
		ObjectMeta: metav1.ObjectMeta{Name: "upgrade-cancelled-fence", Namespace: "jita"},
		Spec: v1alpha1.TalosUpgradeSpec{
			Requester:    v1alpha1.ServiceAccountReference{Namespace: "agents", Name: "upgrader"},
			RequesterUID: string(agentSA.UID),
			Operation:    v1alpha1.TalosOperationUpgradeOS,
			Nodes:        []string{"cp-1"},
			UpgradeOS: &v1alpha1.TalosUpgradeOSSpec{
				Image: "factory.talos.dev/installer/abc:v1.12.0",
			},
		},
	}
	if err := agentClient.Create(ctx, fencedTU); err != nil {
		t.Fatalf("create fenced TalosUpgrade: %v", err)
	}
	if err := upgradeRec.ensureFinalizer(ctx, fencedTU); err != nil {
		t.Fatalf("controller ensureFinalizer under shipped RBAC: %v", err)
	}
	dispatchedAt := metav1.Now()
	fencedTU.Status = v1alpha1.TalosUpgradeStatus{
		Phase:                 v1alpha1.TalosUpgradePhaseCancelled,
		Grant:                 "talos-upgrade-os",
		ApprovedEndpoints:     map[string]string{"cp-1": "10.0.0.1:50000"},
		ApprovedEtcdEndpoints: []string{"10.0.0.1:50000", "10.0.0.2:50000"},
		Nodes: []v1alpha1.TalosUpgradeNodeStatus{{
			Name:         "cp-1",
			Endpoint:     "10.0.0.1:50000",
			Phase:        v1alpha1.TalosNodePhaseWaitingForReady,
			FromVersion:  "v1.11.5",
			ToVersion:    "v1.12.0",
			PreBootID:    "boot-2-10.0.0.1:50000",
			NodeIdentity: "node-10.0.0.1",
			DispatchedAt: &dispatchedAt,
		}},
	}
	if err := controllerClient.Status().Update(ctx, fencedTU); err != nil {
		t.Fatalf("controller update fenced TalosUpgrade status: %v", err)
	}

	// Even a non-controller user with full RBAC (admin) must be denied stripping jita's fence finalizer by VAP.
	stripAttempt := fencedTU.DeepCopy()
	stripAttempt.Finalizers = nil
	if err := admin.Update(ctx, stripAttempt); !isVAPDenied(err) {
		t.Fatalf("expected VAP to deny non-controller finalizer removal on UPDATE, got %v", err)
	}

	// Non-controller callers (such as the Kubernetes garbage collector) must still
	// be allowed to manage unrelated finalizers like foregroundDeletion while jita's
	// fence finalizer remains untouched.
	fgProp := metav1.DeletePropagationForeground
	if err := admin.Delete(ctx, fencedTU, &client.DeleteOptions{PropagationPolicy: &fgProp}); err != nil {
		t.Fatalf("foreground delete fenced TalosUpgrade: %v", err)
	}
	var fgTU v1alpha1.TalosUpgrade
	if err := admin.Get(ctx, client.ObjectKeyFromObject(fencedTU), &fgTU); err != nil {
		t.Fatalf("get foreground-deleting TalosUpgrade: %v", err)
	}
	if !slices.Contains(fgTU.Finalizers, metav1.FinalizerDeleteDependents) {
		t.Fatalf("expected %s finalizer after foreground delete, got %v", metav1.FinalizerDeleteDependents, fgTU.Finalizers)
	}
	// Simulate the garbage collector removing foregroundDeletion while keeping jita's fence finalizer.
	gcUpdate := fgTU.DeepCopy()
	gcUpdate.Finalizers = []string{TalosUpgradeFinalizer}
	if err := admin.Update(ctx, gcUpdate); err != nil {
		t.Fatalf("expected VAP to allow removing foregroundDeletion while keeping jita fence finalizer, got %v", err)
	}

	// Deleting fencedTU retains TalosUpgradeFinalizer without requeue or automatic release,
	// even after cp-1 reboots healthy with a new BootID.
	resDel, err := upgradeRec.Reconcile(ctx, ctrl.Request{NamespacedName: client.ObjectKeyFromObject(fencedTU)})
	if err != nil {
		t.Fatalf("upgradeRec.Reconcile(deleting fencedTU): %v", err)
	}
	if resDel.RequeueAfter != 0 {
		t.Fatalf("expected deleting fencedTU to wait for ClearFence without requeue, got %+v", resDel)
	}
	var terminatingTU v1alpha1.TalosUpgrade
	if err := admin.Get(ctx, client.ObjectKeyFromObject(fencedTU), &terminatingTU); err != nil {
		t.Fatalf("expected fencedTU to remain Terminating until ClearFence, got %v", err)
	}
	if !slices.Contains(terminatingTU.Finalizers, TalosUpgradeFinalizer) {
		t.Fatalf("expected %s finalizer retained while fenced, got %v", TalosUpgradeFinalizer, terminatingTU.Finalizers)
	}

	cluster.mu.Lock()
	cluster.bootIDs["10.0.0.1:50000"] = "boot-3-10.0.0.1:50000"
	cluster.versions["10.0.0.1:50000"] = "v1.12.0"
	cluster.mu.Unlock()
	resDel2, err := upgradeRec.Reconcile(ctx, ctrl.Request{NamespacedName: client.ObjectKeyFromObject(fencedTU)})
	if err != nil {
		t.Fatalf("upgradeRec.Reconcile(deleting fencedTU after reboot): %v", err)
	}
	if resDel2.RequeueAfter != 0 {
		t.Fatalf("expected deleting fencedTU to wait for ClearFence without requeue, got %+v", resDel2)
	}
	if err := admin.Get(ctx, client.ObjectKeyFromObject(fencedTU), &terminatingTU); err != nil {
		t.Fatalf("expected fencedTU to remain Terminating until ClearFence runs, got %v", err)
	}

	// CRD CEL must reject invalid ClearFence specs (e.g. non-empty nodes or missing clearFence block).
	badCF := &v1alpha1.TalosUpgrade{
		ObjectMeta: metav1.ObjectMeta{Name: "clear-fence-bad", Namespace: "jita"},
		Spec: v1alpha1.TalosUpgradeSpec{
			Requester:    v1alpha1.ServiceAccountReference{Namespace: "agents", Name: "upgrader"},
			RequesterUID: string(agentSA.UID),
			Operation:    v1alpha1.TalosOperationClearFence,
			Nodes:        []string{"cp-1"},
			ClearFence:   &v1alpha1.TalosClearFenceSpec{TargetUpgrade: fencedTU.Name},
		},
	}
	if err := agentClient.Create(ctx, badCF); !apierrors.IsInvalid(err) {
		t.Fatalf("expected CRD CEL to reject ClearFence with spec.nodes, got %v", err)
	}

	// Add a ClearFence grant to AccessCatalog and accept it in AccessProvider.
	if err := admin.Get(ctx, client.ObjectKeyFromObject(ac), ac); err != nil {
		t.Fatal(err)
	}
	cfCfgJSON, err := json.Marshal(map[string]any{
		"mode":      "controller",
		"operation": "ClearFence",
		"endpoints": map[string]string{
			"cp-1": "10.0.0.1:50000",
			"cp-2": "10.0.0.2:50000",
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	ac.Spec.Grants = append(ac.Spec.Grants, v1alpha1.CatalogGrant{
		Name:            "talos-clear-fence",
		Provider:        talos.ProviderName,
		DefaultDuration: metav1.Duration{Duration: 15 * time.Minute},
		MaxDuration:     metav1.Duration{Duration: 30 * time.Minute},
		Target:          v1alpha1.TargetRequired,
		Config:          &apiextensionsv1.JSON{Raw: cfCfgJSON},
	})
	if !slices.Contains(ac.Spec.Subjects[0].Grants, "*") {
		ac.Spec.Subjects[0].Grants = append(ac.Spec.Subjects[0].Grants, "talos-clear-fence")
	}
	if !slices.Contains(ac.Spec.Approvers[0].Grants, "*") {
		ac.Spec.Approvers[0].Grants = append(ac.Spec.Approvers[0].Grants, "talos-clear-fence")
	}
	if err := admin.Update(ctx, ac); err != nil {
		t.Fatalf("add ClearFence grant to AccessCatalog: %v", err)
	}
	var liveAP v1alpha1.AccessProvider
	if err := admin.Get(ctx, types.NamespacedName{Name: talos.ProviderName}, &liveAP); err != nil {
		t.Fatal(err)
	}
	liveAP.Status.ObservedCatalogUID = string(ac.UID)
	liveAP.Status.ObservedCatalogGeneration = ac.Generation
	liveAP.Status.Grants = append(liveAP.Status.Grants, v1alpha1.GrantValidationStatus{
		Name:               "talos-clear-fence",
		ObservedCatalogUID: string(ac.UID),
		Conditions: []metav1.Condition{{
			Type:               v1alpha1.ConditionAccepted,
			Status:             metav1.ConditionTrue,
			Reason:             "Accepted",
			ObservedGeneration: ac.Generation,
			LastTransitionTime: metav1.Now(),
		}},
	})
	if err := admin.Status().Update(ctx, &liveAP); err != nil {
		t.Fatalf("accept ClearFence grant on AccessProvider: %v", err)
	}

	// Agent creates ClearFence TalosUpgrade and matching AccessRequest.
	cfTU := &v1alpha1.TalosUpgrade{
		ObjectMeta: metav1.ObjectMeta{Name: "clear-cancelled-fence", Namespace: "jita"},
		Spec: v1alpha1.TalosUpgradeSpec{
			Requester:    v1alpha1.ServiceAccountReference{Namespace: "agents", Name: "upgrader"},
			RequesterUID: string(agentSA.UID),
			Operation:    v1alpha1.TalosOperationClearFence,
			ClearFence:   &v1alpha1.TalosClearFenceSpec{TargetUpgrade: fencedTU.Name},
		},
	}
	if err := agentClient.Create(ctx, cfTU); err != nil {
		t.Fatalf("agent create ClearFence TalosUpgrade: %v", err)
	}
	cfAR := &v1alpha1.AccessRequest{
		ObjectMeta: metav1.ObjectMeta{Name: "req-clear-cancelled-fence", Namespace: "jita"},
		Spec: v1alpha1.AccessRequestSpec{
			Grant:        "talos-clear-fence",
			Target:       talos.FormatControllerTarget(cfTU.Name, cfTU.UID),
			Requester:    v1alpha1.ServiceAccountReference{Namespace: "agents", Name: "upgrader"},
			RequesterUID: string(agentSA.UID),
			Subject: v1alpha1.SubjectDetails{
				Entry: "upgrader-sub",
				Claims: map[string]v1alpha1.ClaimRecord{
					"username": {Matched: "system:serviceaccount:agents:upgrader"},
				},
			},
			Duration: &metav1.Duration{Duration: 15 * time.Minute},
			Reason:   "clear verified cancelled fence",
		},
	}
	if err := agentClient.Create(ctx, cfAR); err != nil {
		t.Fatalf("agent create ClearFence AccessRequest: %v", err)
	}

	// Reconcile AccessRequest "" -> Pending, then reconcile ClearFence to gather read-only evidence.
	if _, err := arRec.Reconcile(ctx, ctrl.Request{NamespacedName: client.ObjectKeyFromObject(cfAR)}); err != nil {
		t.Fatalf("arRec.Reconcile(ClearFence New): %v", err)
	}
	if _, err := upgradeRec.Reconcile(ctx, ctrl.Request{NamespacedName: client.ObjectKeyFromObject(cfTU)}); err != nil {
		t.Fatalf("upgradeRec.Reconcile(ClearFence evidence): %v", err)
	}
	var cfWithEv v1alpha1.TalosUpgrade
	if err := admin.Get(ctx, client.ObjectKeyFromObject(cfTU), &cfWithEv); err != nil {
		t.Fatal(err)
	}
	if cfWithEv.Status.ClearFence == nil || len(cfWithEv.Status.ClearFence.Nodes) != 1 || cfWithEv.Status.ClearFence.Nodes[0].PostBootID != "boot-3-10.0.0.1:50000" {
		t.Fatalf("expected ClearFence read-only evidence populated via API server, got %+v", cfWithEv.Status.ClearFence)
	}

	// Approve the published ClearFence revision through the web identity.
	webClient := evidenceWebClient(t, ctx, admin, cfg, scheme)
	if err := approverClient.Get(ctx, client.ObjectKeyFromObject(cfAR), cfAR); err != nil {
		t.Fatal(err)
	}
	if cfAR.Status.Plan == nil {
		t.Fatal("ClearFence evidence plan was not published")
	}
	staleCF := cfAR.DeepCopy()
	t.Run("ClearFence rejects forged evidence", func(t *testing.T) {
		bogus := cfAR.DeepCopy()
		bogus.Status.Plan.Revision = "not-published"
		bogus.Status.Approvals = []v1alpha1.Approval{evidenceApproval(bogus.Status.Plan)}
		if err := webClient.Status().Update(ctx, bogus.DeepCopy(), client.DryRunAll); !isEvidencePolicyDenial(err, "only the Talos provider may change a pending evidence plan before approval") {
			t.Fatalf("expected forged ClearFence status denied, got %v", err)
		}
		if err := talosProv.VerifyEvidenceApproval(ctx, &cfWithEv, bogus); !errors.Is(err, provider.ErrRejected) {
			t.Fatalf("expected independent evidence check to reject forged ClearFence status, got %v", err)
		}
	})
	cfAR.Status.Approvals = []v1alpha1.Approval{evidenceApproval(cfAR.Status.Plan)}
	if err := webClient.Status().Update(ctx, cfAR); err != nil {
		t.Fatalf("web approval of ClearFence AccessRequest: %v", err)
	}
	t.Run("ClearFence approval wins refresh CAS and freezes the plan", func(t *testing.T) {
		staleCF.Status.Plan = nil
		if err := controllerClient.Status().Update(ctx, staleCF, client.DryRunAll); !apierrors.IsConflict(err) {
			t.Fatalf("expected stale withdrawal conflict, got %v", err)
		}
		current := cfAR.DeepCopy()
		current.Status.Plan = nil
		if err := controllerClient.Status().Update(ctx, current, client.DryRunAll); !isEvidencePolicyDenial(err, "only the Talos provider may change a pending evidence plan before approval") {
			t.Fatalf("expected withdrawal of frozen ClearFence plan denied, got %v", err)
		}
	})
	if err := talosProv.Validate(ctx, cfAR, ac.Spec.Grants[len(ac.Spec.Grants)-1]); err != nil {
		t.Fatalf("validate ClearFence approval: %v", err)
	}
	if _, err := arRec.Reconcile(ctx, ctrl.Request{NamespacedName: client.ObjectKeyFromObject(cfAR)}); err != nil {
		t.Fatalf("arRec.Reconcile(ClearFence Approved): %v", err)
	}
	t.Run("second request cannot replace approved ClearFence evidence", func(t *testing.T) {
		second := &v1alpha1.AccessRequest{ObjectMeta: metav1.ObjectMeta{Name: cfAR.Name + "-second", Namespace: cfAR.Namespace}, Spec: cfAR.Spec}
		if err := agentClient.Create(ctx, second); err != nil {
			t.Fatal(err)
		}
		if _, err := arRec.Reconcile(ctx, ctrl.Request{NamespacedName: client.ObjectKeyFromObject(second)}); err != nil {
			t.Fatal(err)
		}
		if _, err := upgradeRec.Reconcile(ctx, ctrl.Request{NamespacedName: client.ObjectKeyFromObject(cfTU)}); err != nil {
			t.Fatal(err)
		}
		var current v1alpha1.TalosUpgrade
		if err := controllerClient.Get(ctx, client.ObjectKeyFromObject(cfTU), &current); err != nil {
			t.Fatal(err)
		}
		if current.Status.EvidencePlan == nil || current.Status.EvidencePlan.RequestUID != string(cfAR.UID) ||
			current.Status.EvidencePlan.Plan.Revision != cfAR.Status.Plan.Revision {
			t.Fatal("the second request replaced evidence pinned by the first approval")
		}
	})
	if _, err := arRec.Reconcile(ctx, ctrl.Request{NamespacedName: client.ObjectKeyFromObject(cfAR)}); err != nil {
		t.Fatalf("arRec.Reconcile(ClearFence Grant): %v", err)
	}
	eventsBeforeCF := len(cluster.events)
	if _, err := upgradeRec.Reconcile(ctx, ctrl.Request{NamespacedName: client.ObjectKeyFromObject(cfTU)}); err != nil {
		t.Fatalf("upgradeRec.Reconcile(ClearFence execute): %v", err)
	}
	if len(cluster.events) != eventsBeforeCF {
		t.Fatalf("expected zero mutating Talos RPCs during ClearFence, got %v", cluster.events[eventsBeforeCF:])
	}
	if err := admin.Get(ctx, client.ObjectKeyFromObject(cfTU), &cfWithEv); err != nil {
		t.Fatal(err)
	}
	if cfWithEv.Status.Phase != v1alpha1.TalosUpgradePhaseSucceeded {
		if err := admin.Get(ctx, client.ObjectKeyFromObject(cfAR), cfAR); err != nil {
			t.Fatal(err)
		}
		t.Fatalf("expected ClearFence Succeeded, got %s (%s); request %s: %+v", cfWithEv.Status.Phase, cfWithEv.Status.Message, cfAR.Status.Phase, cfAR.Status.Conditions)
	}
	if err := admin.Get(ctx, client.ObjectKeyFromObject(fencedTU), &terminatingTU); !apierrors.IsNotFound(err) {
		t.Fatalf("expected fencedTU deleted once ClearFence removed finalizer, got err=%v finalizers=%v", err, terminatingTU.Finalizers)
	}
}

func TestTalosUpgradeK8sRealSDKEnvtest(t *testing.T) {
	scheme := runtime.NewScheme()
	for _, add := range []func(*runtime.Scheme) error{
		corev1.AddToScheme,
		appsv1.AddToScheme,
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
	for _, ns := range []string{"jita", "jita-system"} {
		if err := admin.Create(ctx, &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: ns}}); err != nil {
			t.Fatalf("create namespace %s: %v", ns, err)
		}
	}
	deployRoot := filepath.Join("..", "..", "..", "..", "deploy")
	applyYAMLManifests(t, ctx, admin, filepath.Join(deployRoot, "providers", "talos", "rbac.yaml"))

	ctrlSA := &corev1.ServiceAccount{ObjectMeta: metav1.ObjectMeta{Name: "jita-talos-provider", Namespace: "jita-system"}}
	if err := admin.Create(ctx, ctrlSA); err != nil {
		t.Fatalf("create controller SA: %v", err)
	}

	// Stock client-go config (ContentType == "" -> protobuf!) impersonating
	// the shipped jita-talos-provider ServiceAccount (ZERO Kubernetes
	// object-write RBAC for UpgradeK8s; only read-only nodes/pods plus
	// create on selfsubjectaccessreviews). Attach a transport spy recording
	// EVERY non-GET/HEAD/OPTIONS Kubernetes HTTP request, including
	// SelfSubjectAccessReview POSTs, so the test explicitly verifies both
	// that SSAR POSTs occur and that zero persisting writes are ever sent.
	var k8sReqMu sync.Mutex
	var k8sNonReadReqs []string
	var workerKubeletRestarted, polledAfterWorkerRestart bool
	talosSACfg := rest.CopyConfig(cfg)
	talosSACfg.Impersonate = rest.ImpersonationConfig{
		UserName: "system:serviceaccount:jita-system:jita-talos-provider",
		UID:      string(ctrlSA.UID),
		Groups:   []string{"system:serviceaccounts", "system:serviceaccounts:jita-system"},
	}
	talosSACfg.Wrap(func(rt http.RoundTripper) http.RoundTripper {
		return roundTripperFunc(func(r *http.Request) (*http.Response, error) {
			m := strings.ToUpper(r.Method)
			if m != http.MethodGet && m != http.MethodHead && m != http.MethodOptions {
				k8sReqMu.Lock()
				k8sNonReadReqs = append(k8sNonReadReqs, m+" "+r.URL.Path)
				k8sReqMu.Unlock()
			}
			res, err := rt.RoundTrip(r)
			if err == nil && res.StatusCode == http.StatusOK && m == http.MethodGet && r.URL.Path == "/api/v1/nodes" {
				k8sReqMu.Lock()
				polledAfterWorkerRestart = polledAfterWorkerRestart || workerKubeletRestarted
				k8sReqMu.Unlock()
			}
			return res, err
		})
	})
	assertOnlySSARNonReads := func(phase string) {
		t.Helper()
		k8sReqMu.Lock()
		got := append([]string(nil), k8sNonReadReqs...)
		k8sReqMu.Unlock()
		var ssarCount int
		var unexpected []string
		for _, reqLine := range got {
			if reqLine == "POST /apis/authorization.k8s.io/v1/selfsubjectaccessreviews" {
				ssarCount++
			} else {
				unexpected = append(unexpected, reqLine)
			}
		}
		if ssarCount == 0 {
			t.Fatalf("%s: expected preflight SelfSubjectAccessReview POST requests to be observed by HTTP spy, got %v", phase, got)
		}
		if len(unexpected) != 0 {
			t.Fatalf("%s: UpgradeK8s must NEVER issue persisting Kubernetes write requests, got %v", phase, unexpected)
		}
	}

	// Seed real Kubernetes nodes, static pods, stale kube-proxy DaemonSet+pods,
	// stale CoreDNS Deployment+pod, and an unrelated ConfigMap. UpgradeK8s must
	// upgrade only control-plane static pods and kubelets without touching any
	// bootstrap-manifest workload or requiring Kubernetes write RBAC.
	createNode := func(name, ip, ver string, isCP bool) {
		t.Helper()
		n := &corev1.Node{ObjectMeta: metav1.ObjectMeta{Name: name}}
		if isCP {
			n.Labels = map[string]string{"node-role.kubernetes.io/control-plane": ""}
		}
		if err := admin.Create(ctx, n); err != nil {
			t.Fatalf("create node %s: %v", name, err)
		}
		n.Status = corev1.NodeStatus{
			Addresses:  []corev1.NodeAddress{{Type: corev1.NodeInternalIP, Address: ip}},
			Conditions: []corev1.NodeCondition{{Type: corev1.NodeReady, Status: corev1.ConditionTrue}},
			NodeInfo:   corev1.NodeSystemInfo{KubeletVersion: ver},
		}
		if err := admin.Status().Update(ctx, n); err != nil {
			t.Fatalf("update node status %s: %v", name, err)
		}
	}
	createNode("cp-1", "127.0.0.1", "v1.33.1", true)
	createNode("worker-1", "127.0.0.2", "v1.33.1", false)

	createReadyPod := func(name, nodeName, hostIP, labelApp, containerName, image, cfgVer string, owners ...metav1.OwnerReference) {
		t.Helper()
		p := &corev1.Pod{
			ObjectMeta: metav1.ObjectMeta{
				Name:            name,
				Namespace:       "kube-system",
				Labels:          map[string]string{"k8s-app": labelApp},
				OwnerReferences: owners,
			},
			Spec: corev1.PodSpec{
				NodeName:   nodeName,
				Containers: []corev1.Container{{Name: containerName, Image: image}},
			},
		}
		if cfgVer != "" {
			p.Annotations = map[string]string{constants.AnnotationStaticPodConfigVersion: cfgVer}
		}
		if err := admin.Create(ctx, p); err != nil {
			t.Fatalf("create pod %s: %v", name, err)
		}
		p.Status = corev1.PodStatus{
			Phase:      corev1.PodRunning,
			HostIP:     hostIP,
			Conditions: []corev1.PodCondition{{Type: corev1.PodReady, Status: corev1.ConditionTrue}},
			ContainerStatuses: []corev1.ContainerStatus{{
				Name:  p.Spec.Containers[0].Name,
				Image: image,
				Ready: true,
				State: corev1.ContainerState{Running: &corev1.ContainerStateRunning{}},
			}},
		}
		if err := admin.Status().Update(ctx, p); err != nil {
			t.Fatalf("update pod status %s: %v", name, err)
		}
	}
	createReadyPod("kube-apiserver-cp-1", "cp-1", "127.0.0.1", "kube-apiserver", "kube-apiserver", "registry.k8s.io/kube-apiserver:v1.33.1", "1")
	createReadyPod("kube-controller-manager-cp-1", "cp-1", "127.0.0.1", "kube-controller-manager", "kube-controller-manager", "registry.k8s.io/kube-controller-manager:v1.33.1", "1")
	createReadyPod("kube-scheduler-cp-1", "cp-1", "127.0.0.1", "kube-scheduler", "kube-scheduler", "registry.k8s.io/kube-scheduler:v1.33.1", "1")

	proxyDS := &appsv1.DaemonSet{
		ObjectMeta: metav1.ObjectMeta{Name: "kube-proxy", Namespace: "kube-system"},
		Spec: appsv1.DaemonSetSpec{
			Selector: &metav1.LabelSelector{MatchLabels: map[string]string{"k8s-app": "kube-proxy"}},
			Template: corev1.PodTemplateSpec{
				ObjectMeta: metav1.ObjectMeta{Labels: map[string]string{"k8s-app": "kube-proxy"}},
				Spec:       corev1.PodSpec{Containers: []corev1.Container{{Name: "kube-proxy", Image: "registry.k8s.io/kube-proxy:v1.33.1"}}},
			},
		},
	}
	if err := admin.Create(ctx, proxyDS); err != nil {
		t.Fatalf("create kube-proxy DaemonSet: %v", err)
	}
	proxyDS.Status = appsv1.DaemonSetStatus{
		ObservedGeneration:     proxyDS.Generation,
		DesiredNumberScheduled: 2,
		CurrentNumberScheduled: 2,
		UpdatedNumberScheduled: 2,
		NumberReady:            2,
	}
	if err := admin.Status().Update(ctx, proxyDS); err != nil {
		t.Fatalf("update kube-proxy DaemonSet status: %v", err)
	}
	isCtrl := true
	proxyOwner := metav1.OwnerReference{APIVersion: "apps/v1", Kind: "DaemonSet", Name: proxyDS.Name, UID: proxyDS.UID, Controller: &isCtrl}
	createReadyPod("kube-proxy-cp-1", "cp-1", "127.0.0.1", "kube-proxy", "kube-proxy", "registry.k8s.io/kube-proxy:v1.33.1", "", proxyOwner)
	createReadyPod("kube-proxy-worker-1", "worker-1", "127.0.0.2", "kube-proxy", "kube-proxy", "registry.k8s.io/kube-proxy:v1.33.1", "", proxyOwner)

	replicas := int32(1)
	coreDNSDeploy := &appsv1.Deployment{
		ObjectMeta: metav1.ObjectMeta{Name: "coredns", Namespace: "kube-system"},
		Spec: appsv1.DeploymentSpec{
			Replicas: &replicas,
			Selector: &metav1.LabelSelector{MatchLabels: map[string]string{"k8s-app": "kube-dns"}},
			Template: corev1.PodTemplateSpec{
				ObjectMeta: metav1.ObjectMeta{Labels: map[string]string{"k8s-app": "kube-dns"}},
				Spec:       corev1.PodSpec{Containers: []corev1.Container{{Name: "coredns", Image: "registry.k8s.io/coredns/coredns:v1.11.3"}}},
			},
		},
	}
	if err := admin.Create(ctx, coreDNSDeploy); err != nil {
		t.Fatalf("create coredns Deployment: %v", err)
	}
	coreDNSDeploy.Status = appsv1.DeploymentStatus{
		ObservedGeneration: coreDNSDeploy.Generation,
		Replicas:           1,
		UpdatedReplicas:    1,
		ReadyReplicas:      1,
		AvailableReplicas:  1,
	}
	if err := admin.Status().Update(ctx, coreDNSDeploy); err != nil {
		t.Fatalf("update coredns Deployment status: %v", err)
	}
	coreDNSRS := &appsv1.ReplicaSet{
		ObjectMeta: metav1.ObjectMeta{
			Name:      "coredns-6f9c7b9d8f",
			Namespace: "kube-system",
			Labels:    map[string]string{"k8s-app": "kube-dns"},
			OwnerReferences: []metav1.OwnerReference{{
				APIVersion: "apps/v1",
				Kind:       "Deployment",
				Name:       coreDNSDeploy.Name,
				UID:        coreDNSDeploy.UID,
				Controller: &isCtrl,
			}},
		},
		Spec: appsv1.ReplicaSetSpec{
			Replicas: &replicas,
			Selector: &metav1.LabelSelector{MatchLabels: map[string]string{"k8s-app": "kube-dns"}},
			Template: coreDNSDeploy.Spec.Template,
		},
	}
	if err := admin.Create(ctx, coreDNSRS); err != nil {
		t.Fatalf("create coredns ReplicaSet: %v", err)
	}
	coreDNSOwner := metav1.OwnerReference{APIVersion: "apps/v1", Kind: "ReplicaSet", Name: coreDNSRS.Name, UID: coreDNSRS.UID, Controller: &isCtrl}
	createReadyPod("coredns-1", "cp-1", "127.0.0.1", "kube-dns", "coredns", "registry.k8s.io/coredns/coredns:v1.11.3", "", coreDNSOwner)

	unrelatedCM := &corev1.ConfigMap{
		ObjectMeta: metav1.ObjectMeta{Name: "unrelated-keep-me", Namespace: "kube-system"},
		Data:       map[string]string{"keep": "true"},
	}
	if err := admin.Create(ctx, unrelatedCM); err != nil {
		t.Fatalf("create unrelated ConfigMap: %v", err)
	}

	// Build real COSI in-memory state + loopback Talos gRPC server for Talos v1.13.5 (SSA enabled).
	pki := newTestPKI(t)
	coreState := inmem.NewState()

	const minimalMachineYAML = `version: v1alpha1
machine:
  type: controlplane
  kubelet:
    image: ghcr.io/siderolabs/kubelet:v1.33.1
cluster:
  controlPlane:
    endpoint: https://10.0.0.1:6443
  apiServer:
    image: registry.k8s.io/kube-apiserver:v1.33.1
  controllerManager:
    image: registry.k8s.io/kube-controller-manager:v1.33.1
  scheduler:
    image: registry.k8s.io/kube-scheduler:v1.33.1
  proxy:
    image: registry.k8s.io/kube-proxy:v1.33.1
`
	mcProvider, err := configloader.NewFromBytes([]byte(minimalMachineYAML))
	if err != nil {
		t.Fatalf("parse minimal Talos machine config: %v", err)
	}
	if err := coreState.Create(ctx, taloscfg.NewMachineConfig(mcProvider)); err != nil {
		t.Fatalf("create COSI MachineConfig: %v", err)
	}
	kubeletSvc := talosv1alpha1.NewService("kubelet")
	kubeletSvc.TypedSpec().Running = true
	kubeletSvc.TypedSpec().Healthy = true
	if err := coreState.Create(ctx, kubeletSvc); err != nil {
		t.Fatalf("create COSI kubelet Service: %v", err)
	}
	kubeletSpec := talosk8sres.NewKubeletSpec(talosk8sres.NamespaceName, "kubelet")
	kubeletSpec.TypedSpec().Image = "ghcr.io/siderolabs/kubelet:v1.33.1"
	if err := coreState.Create(ctx, kubeletSpec); err != nil {
		t.Fatalf("create COSI KubeletSpec: %v", err)
	}
	apiCfg := talosk8sres.NewAPIServerConfig(talosk8sres.FinalPrefix + "kube-apiserver")
	apiCfg.TypedSpec().Image = "registry.k8s.io/kube-apiserver:v1.33.1"
	if err := coreState.Create(ctx, apiCfg); err != nil {
		t.Fatalf("create COSI APIServerConfig: %v", err)
	}
	cmCfg := talosk8sres.NewControllerManagerConfig(talosk8sres.FinalPrefix + "kube-controller-manager")
	cmCfg.TypedSpec().Image = "registry.k8s.io/kube-controller-manager:v1.33.1"
	if err := coreState.Create(ctx, cmCfg); err != nil {
		t.Fatalf("create COSI ControllerManagerConfig: %v", err)
	}
	schedCfg := talosk8sres.NewSchedulerConfig(talosk8sres.FinalPrefix + "kube-scheduler")
	schedCfg.TypedSpec().Image = "registry.k8s.io/kube-scheduler:v1.33.1"
	if err := coreState.Create(ctx, schedCfg); err != nil {
		t.Fatalf("create COSI SchedulerConfig: %v", err)
	}
	seedCOSIStaticPods(t, ctx, coreState)
	// Seed Talos's unconditional 00-kubelet-bootstrapping-token Secret AND
	// 01-coredns in COSI Manifests. Live UpgradeK8s must NEVER list/sync them
	// and the bootstrap-token Secret must NOT block preflight.
	tokenMF := talosk8sres.NewManifest(talosk8sres.ControlPlaneNamespaceName, "00-kubelet-bootstrapping-token")
	tokenMF.TypedSpec().Items = []talosk8sres.SingleManifest{{
		Object: map[string]any{
			"apiVersion": "v1",
			"kind":       "Secret",
			"type":       "bootstrap.kubernetes.io/token",
			"metadata":   map[string]any{"name": "bootstrap-token-abcdef", "namespace": "kube-system"},
		},
	}}
	if err := coreState.Create(ctx, tokenMF); err != nil {
		t.Fatalf("create COSI bootstrap-token Manifest: %v", err)
	}
	bootstrapMF := talosk8sres.NewManifest(talosk8sres.ControlPlaneNamespaceName, "01-coredns")
	bootstrapMF.TypedSpec().Items = []talosk8sres.SingleManifest{{
		Object: map[string]any{
			"apiVersion": "v1",
			"kind":       "ConfigMap",
			"metadata":   map[string]any{"name": "coredns", "namespace": "kube-system"},
			"data":       map[string]any{"Corefile": ".:53 {\n  health\n}\n"},
		},
	}}
	if err := coreState.Create(ctx, bootstrapMF); err != nil {
		t.Fatalf("create COSI Manifest: %v", err)
	}

	var listMu sync.Mutex
	var cosiListCalls int
	cosiProxy := &nodeCaptureCOSIServer{
		inner: cosipbserver.NewState(coreState),
		onList: func(context.Context) {
			listMu.Lock()
			cosiListCalls++
			listMu.Unlock()
		},
	}

	// Simulate Talos applying machine config patches by updating COSI static-pod
	// configs, restarting the COSI kubelet service, and updating envtest pods
	// and node kubelet versions to v1.34.0.
	var applyMu sync.Mutex
	var applyCount int
	var appliedKubeProxy bool
	var staticPodsComplete bool
	var holdWorkerKubelet bool
	updatePodImageAndVer := func(podName, image, cfgVer string) {
		var p corev1.Pod
		if err := admin.Get(ctx, types.NamespacedName{Namespace: "kube-system", Name: podName}, &p); err != nil {
			return
		}
		p.Spec.Containers[0].Image = image
		if cfgVer != "" {
			if p.Annotations == nil {
				p.Annotations = map[string]string{}
			}
			p.Annotations[constants.AnnotationStaticPodConfigVersion] = cfgVer
		}
		if err := admin.Update(ctx, &p); err != nil {
			return
		}
		if err := admin.Get(ctx, types.NamespacedName{Namespace: "kube-system", Name: podName}, &p); err != nil {
			return
		}
		if len(p.Status.ContainerStatuses) > 0 {
			p.Status.ContainerStatuses[0].Image = image
			_ = admin.Status().Update(ctx, &p)
		}
	}
	updateNodeKubelet := func(nodeName, ver string) {
		var n corev1.Node
		if err := admin.Get(ctx, types.NamespacedName{Name: nodeName}, &n); err == nil {
			n.Status.NodeInfo.KubeletVersion = ver
			_ = admin.Status().Update(ctx, &n)
		}
	}
	svc := &fakeMachineServer{
		version: "v1.13.5",
		onApplyConfig: func(callCtx context.Context, req *machine.ApplyConfigurationRequest) (*machine.ApplyConfigurationResponse, error) {
			applyMu.Lock()
			applyCount++
			applyMu.Unlock()
			data := string(req.GetData())
			if strings.Contains(data, "kube-proxy:v1.34.0") {
				applyMu.Lock()
				appliedKubeProxy = true
				applyMu.Unlock()
			}
			if strings.Contains(data, "kube-apiserver:v1.34.0") {
				if cur, err := coreState.Get(ctx, cosires.NewMetadata(talosk8sres.ControlPlaneNamespaceName, talosk8sres.APIServerConfigType, talosk8sres.FinalPrefix+"kube-apiserver", cosires.VersionUndefined)); err == nil {
					if r, ok := cur.(*talosk8sres.APIServerConfig); ok && r.TypedSpec().Image != "registry.k8s.io/kube-apiserver:v1.34.0" {
						cp := r.DeepCopy().(*talosk8sres.APIServerConfig)
						cp.TypedSpec().Image = "registry.k8s.io/kube-apiserver:v1.34.0"
						_ = coreState.Update(ctx, cp)
						updatePodImageAndVer("kube-apiserver-cp-1", "registry.k8s.io/kube-apiserver:v1.34.0", cp.Metadata().Version().String())
					}
				}
			}
			if strings.Contains(data, "kube-controller-manager:v1.34.0") {
				if cur, err := coreState.Get(ctx, cosires.NewMetadata(talosk8sres.ControlPlaneNamespaceName, talosk8sres.ControllerManagerConfigType, talosk8sres.FinalPrefix+"kube-controller-manager", cosires.VersionUndefined)); err == nil {
					if r, ok := cur.(*talosk8sres.ControllerManagerConfig); ok && r.TypedSpec().Image != "registry.k8s.io/kube-controller-manager:v1.34.0" {
						cp := r.DeepCopy().(*talosk8sres.ControllerManagerConfig)
						cp.TypedSpec().Image = "registry.k8s.io/kube-controller-manager:v1.34.0"
						_ = coreState.Update(ctx, cp)
						updatePodImageAndVer("kube-controller-manager-cp-1", "registry.k8s.io/kube-controller-manager:v1.34.0", cp.Metadata().Version().String())
					}
				}
			}
			if strings.Contains(data, "kube-scheduler:v1.34.0") {
				if cur, err := coreState.Get(ctx, cosires.NewMetadata(talosk8sres.ControlPlaneNamespaceName, talosk8sres.SchedulerConfigType, talosk8sres.FinalPrefix+"kube-scheduler", cosires.VersionUndefined)); err == nil {
					if r, ok := cur.(*talosk8sres.SchedulerConfig); ok && r.TypedSpec().Image != "registry.k8s.io/kube-scheduler:v1.34.0" {
						cp := r.DeepCopy().(*talosk8sres.SchedulerConfig)
						cp.TypedSpec().Image = "registry.k8s.io/kube-scheduler:v1.34.0"
						_ = coreState.Update(ctx, cp)
						updatePodImageAndVer("kube-scheduler-cp-1", "registry.k8s.io/kube-scheduler:v1.34.0", cp.Metadata().Version().String())
					}
				}
				applyMu.Lock()
				staticPodsComplete = true
				applyMu.Unlock()
			}
			if strings.Contains(data, "kubelet:v1.34.0") {
				targetIP := "127.0.0.1"
				if md, ok := metadata.FromIncomingContext(callCtx); ok {
					if nodes := md.Get("node"); len(nodes) > 0 {
						targetIP = nodes[0]
					} else if nodes := md.Get("nodes"); len(nodes) > 0 {
						targetIP = nodes[0]
					}
				}
				// Simulate kubelet service stop + restart in COSI.
				svcMD := cosires.NewMetadata(talosv1alpha1.NamespaceName, talosv1alpha1.ServiceType, "kubelet", cosires.VersionUndefined)
				_ = coreState.Destroy(ctx, svcMD)
				restarted := talosv1alpha1.NewService("kubelet")
				restarted.TypedSpec().Running = true
				restarted.TypedSpec().Healthy = true
				_ = coreState.Create(ctx, restarted)

				if targetIP == "127.0.0.1" {
					updateNodeKubelet("cp-1", "v1.34.0")
				} else {
					applyMu.Lock()
					deferWorker := holdWorkerKubelet
					applyMu.Unlock()
					if !deferWorker {
						updateNodeKubelet("worker-1", "v1.34.0")
					} else {
						k8sReqMu.Lock()
						workerKubeletRestarted = true
						k8sReqMu.Unlock()
					}
				}
			}
			return &machine.ApplyConfigurationResponse{}, nil
		},
	}
	talosAddr := startFakeTalosServerWithCOSI(t, pki, svc, cosiProxy)

	factory := newLiveFactory(t, pki, talosSACfg)
	factory.ConvergencePollInterval = 25 * time.Millisecond
	cli, cleanup, err := factory.ForRole(ctx, talos.RoleAdmin, "jita:k8s-envtest-sdk", time.Now().Add(2*time.Minute), []string{talosAddr, "127.0.0.2:50000"}, pki.caCertPEM)
	if err != nil {
		t.Fatal(err)
	}
	defer cleanup()

	req := UpgradeK8sRequest{
		ControlPlaneEndpoint: talosAddr,
		AllowedEndpoints: map[string]string{
			"cp-1":     talosAddr,
			"worker-1": "127.0.0.2:50000",
		},
		ToVersion:    "v1.34.0",
		DryRun:       false,
		MaxMinorStep: 1,
	}

	// Step 1: With ONLY the shipped read-only RBAC (no write verbs) and a
	// bootstrap-token Secret in COSI Manifests, dry-run succeeds cleanly with
	// zero Talos mutations, zero COSI List calls, and zero K8s writes.
	dryReq := req
	dryReq.DryRun = true
	dryFrom, drySummary, err := cli.UpgradeK8s(ctx, dryReq)
	if err != nil {
		t.Fatalf("dry-run UpgradeK8s failed with shipped read-only RBAC: %v", err)
	}
	if dryFrom != "v1.33.1" || !strings.Contains(drySummary, "bootstrap manifest sync is checked and run live only") {
		t.Fatalf("unexpected dry-run result: fromVer=%q summary=%q", dryFrom, drySummary)
	}
	if applyCount != 0 {
		t.Fatalf("expected zero ApplyConfiguration calls during dry-run, got %d", applyCount)
	}
	assertOnlySSARNonReads("after dry-run")

	// Pre-seed the existing Talos-managed coredns and SSA inventory ConfigMaps
	// (zero collection create permissions; missing objects require a manual step,
	// and pre-dispatch preflight checks existence and ownership before any Talos write).
	if err := admin.Create(ctx, &corev1.ConfigMap{
		ObjectMeta: metav1.ObjectMeta{Name: "coredns", Namespace: "kube-system"},
		Data:       map[string]string{"Corefile": ".:53 {\n    errors\n}\n"},
	}, client.FieldOwner(constants.KubernetesFieldManagerName)); err != nil {
		t.Fatalf("seed coredns ConfigMap: %v", err)
	}
	if err := admin.Create(ctx, &corev1.ConfigMap{
		ObjectMeta: metav1.ObjectMeta{
			Name:      constants.KubernetesBootstrapManifestsInventoryName,
			Namespace: constants.KubernetesInventoryNamespace,
		},
	}, client.FieldOwner(constants.KubernetesFieldManagerName)); err != nil {
		t.Fatalf("seed SSA inventory ConfigMap: %v", err)
	}

	// Step 2: Verify AuthorizeMutation gates Talos mutations (aborting before
	// kubelet ApplyConfiguration stops before any kubelet is upgraded and
	// before manifest sync is entered).
	abortReq := req
	abortReq.AuthorizeMutation = func(context.Context) error {
		applyMu.Lock()
		doneStatic := staticPodsComplete
		applyMu.Unlock()
		if doneStatic {
			return errors.New("authorization revoked before kubelet upgrade")
		}
		return nil
	}
	_, _, err = cli.UpgradeK8s(ctx, abortReq)
	if err == nil || !strings.Contains(err.Error(), "authorization revoked before kubelet upgrade") {
		t.Fatalf("expected AuthorizeMutation to abort before kubelet upgrade, got %v", err)
	}
	var cpNodeAfterAbort corev1.Node
	if err := admin.Get(ctx, types.NamespacedName{Name: "cp-1"}, &cpNodeAfterAbort); err != nil {
		t.Fatal(err)
	}
	if cpNodeAfterAbort.Status.NodeInfo.KubeletVersion != "v1.33.1" {
		t.Fatalf("expected cp-1 kubelet unchanged after AuthorizeMutation abort, got %s", cpNodeAfterAbort.Status.NodeInfo.KubeletVersion)
	}
	assertOnlySSARNonReads("after aborted pre-kubelet rollout")

	syncSA := &corev1.ServiceAccount{ObjectMeta: metav1.ObjectMeta{Name: ManifestSyncServiceAccountName, Namespace: ManifestSyncServiceAccountNamespace}}
	if err := admin.Create(ctx, syncSA); err != nil && !apierrors.IsAlreadyExists(err) {
		t.Fatalf("create manifest-sync SA: %v", err)
	}
	syncSACfg := rest.CopyConfig(cfg)
	syncSACfg.UserAgent = constants.KubernetesFieldManagerName
	syncSACfg.Impersonate = rest.ImpersonationConfig{
		UserName: ManifestSyncUsername,
		Groups:   []string{"system:authenticated", "system:serviceaccounts", "system:serviceaccounts:jita-system"},
	}
	var syncTokenMints int
	mintSyncHook := func(context.Context) (*rest.Config, error) {
		syncTokenMints++
		return rest.CopyConfig(syncSACfg), nil
	}

	// Step 3: Live UpgradeK8s on Talos v1.13.5 (SSA) upgrades all control-plane
	// static pods and kubelets, mints the manifest-sync client ONLY for the
	// manifest-sync step, filters out 00-kubelet-bootstrapping-token Secret,
	// syncs coredns ConfigMap + SSA inventory ConfigMap with NoPrune: true,
	// and leaves unrelated objects intact.
	listMu.Lock()
	listsBeforeStep3 := cosiListCalls
	listMu.Unlock()
	var authMu sync.Mutex
	var fullAuthCalls int
	fullReq := req
	fullReq.AuthorizeMutation = func(context.Context) error {
		authMu.Lock()
		fullAuthCalls++
		authMu.Unlock()
		return nil
	}
	fullReq.MintManifestSyncConfig = mintSyncHook
	fromVer, summary, err := cli.UpgradeK8s(ctx, fullReq)
	if err != nil {
		t.Fatalf("live UpgradeK8s (SSA) failed: %v", err)
	}
	if fromVer != "v1.33.1" || !strings.Contains(summary, "v1.34.0") || !strings.Contains(summary, "SSA") {
		t.Fatalf("unexpected UpgradeK8s result: fromVer=%q summary=%q", fromVer, summary)
	}
	if fullAuthCalls < 2 {
		t.Fatalf("expected AuthorizeMutation invoked for Talos and K8s mutations, got %d", fullAuthCalls)
	}
	if appliedKubeProxy {
		t.Fatal("live UpgradeK8s must NEVER patch kube-proxy in machine config")
	}
	if syncTokenMints != 1 {
		t.Fatalf("expected manifest-sync token minted once, got %d", syncTokenMints)
	}
	listMu.Lock()
	gotLists := cosiListCalls - listsBeforeStep3
	listMu.Unlock()
	if gotLists != 2 {
		t.Fatalf("expected 2 COSI List calls during SSA UpgradeK8s (pre-dispatch + sync boundary), got %d", gotLists)
	}
	var bootSec corev1.Secret
	if getErr := admin.Get(ctx, types.NamespacedName{Namespace: "kube-system", Name: "bootstrap-token-abcdef"}, &bootSec); !apierrors.IsNotFound(getErr) {
		t.Fatalf("bootstrap-token Secret must NEVER be written, got err=%v", getErr)
	}
	var invCM corev1.ConfigMap
	if getErr := admin.Get(ctx, types.NamespacedName{Namespace: "kube-system", Name: constants.KubernetesBootstrapManifestsInventoryName}, &invCM); getErr != nil {
		t.Fatalf("expected SSA inventory ConfigMap created on Talos v1.13.5, got err=%v", getErr)
	}
	var corednsCM corev1.ConfigMap
	if getErr := admin.Get(ctx, types.NamespacedName{Namespace: "kube-system", Name: "coredns"}, &corednsCM); getErr != nil {
		t.Fatalf("expected coredns ConfigMap synced via SSA, got err=%v", getErr)
	}
	if !strings.Contains(corednsCM.Data["Corefile"], "health") {
		t.Fatalf("unexpected coredns ConfigMap data: %v", corednsCM.Data)
	}
	var gotProxy appsv1.DaemonSet
	if err := admin.Get(ctx, types.NamespacedName{Namespace: "kube-system", Name: "kube-proxy"}, &gotProxy); err != nil {
		t.Fatal(err)
	}
	if gotProxy.Spec.Template.Spec.Containers[0].Image != "registry.k8s.io/kube-proxy:v1.33.1" {
		t.Fatalf("expected kube-proxy DaemonSet untouched, got %q", gotProxy.Spec.Template.Spec.Containers[0].Image)
	}
	var keptCM corev1.ConfigMap
	if err := admin.Get(ctx, types.NamespacedName{Namespace: "kube-system", Name: "unrelated-keep-me"}, &keptCM); err != nil {
		t.Fatalf("unrelated ConfigMap should remain untouched (NoPrune): %v", err)
	}
	if slices.Contains(svc.calledMethods, "Kubeconfig") {
		t.Fatalf("UpgradeK8s must NEVER call Talos Kubeconfig RPC: %v", svc.calledMethods)
	}

	// Step 4: Verify delayed kubelet convergence polling and legacy non-SSA
	// manifest sync on pre-1.13 Talos (v1.12.5).
	_ = admin.Delete(ctx, &invCM)
	svc.mu.Lock()
	svc.version = "v1.12.5"
	svc.mu.Unlock()
	applyMu.Lock()
	holdWorkerKubelet = true
	applyMu.Unlock()
	updateNodeKubelet("cp-1", "v1.33.1")
	updateNodeKubelet("worker-1", "v1.33.1")

	workerUpdated := make(chan struct{})
	go func() {
		defer close(workerUpdated)
		deadline := time.Now().Add(15 * time.Second)
		for time.Now().Before(deadline) {
			var n corev1.Node
			if admin.Get(ctx, types.NamespacedName{Name: "cp-1"}, &n) == nil && n.Status.NodeInfo.KubeletVersion == "v1.34.0" {
				time.Sleep(150 * time.Millisecond)
				updateNodeKubelet("worker-1", "v1.34.0")
				return
			}
			time.Sleep(15 * time.Millisecond)
		}
	}()

	legacyFrom, legacySummary, err := cli.UpgradeK8s(ctx, fullReq)
	<-workerUpdated
	if err != nil {
		t.Fatalf("delayed kubelet convergence UpgradeK8s (legacy) failed: %v", err)
	}
	if legacyFrom != "v1.33.1" || !strings.Contains(legacySummary, "v1.34.0") || !strings.Contains(legacySummary, "legacy") {
		t.Fatalf("unexpected delayed convergence result: fromVer=%q summary=%q", legacyFrom, legacySummary)
	}
	if getErr := admin.Get(ctx, types.NamespacedName{Namespace: "kube-system", Name: constants.KubernetesBootstrapManifestsInventoryName}, &invCM); !apierrors.IsNotFound(getErr) {
		t.Fatalf("expected legacy manifest sync NOT to create SSA inventory ConfigMap, got err=%v", getErr)
	}

	// Step 5: Convergence deadline expiry when worker-1 kubelet never reaches v1.34.0.
	updateNodeKubelet("cp-1", "v1.33.1")
	updateNodeKubelet("worker-1", "v1.33.1")
	k8sReqMu.Lock()
	workerKubeletRestarted, polledAfterWorkerRestart = false, false
	k8sReqMu.Unlock()
	shortCtx, shortCancel := context.WithTimeout(ctx, 2*time.Second)
	defer shortCancel()
	_, _, err = cli.UpgradeK8s(shortCtx, fullReq)
	// client-go can reject a poll whose rate-limit wait would cross the deadline.
	const rateLimitDeadline = "client rate limiter Wait returned an error: rate: Wait(n=1) would exceed context deadline"
	if err == nil || !strings.Contains(err.Error(), `failed upgrading kubelet: error updating node "127.0.0.2": `) ||
		(!errors.Is(err, context.DeadlineExceeded) && !strings.HasSuffix(err.Error(), rateLimitDeadline)) {
		t.Fatalf("expected UpgradeK8s deadline failure when worker-1 kubelet never converges, got %v", err)
	}
	k8sReqMu.Lock()
	polled := polledAfterWorkerRestart
	k8sReqMu.Unlock()
	if !polled {
		t.Fatal("UpgradeK8s failed before polling kubelet convergence after the worker-1 restart")
	}
	var worker corev1.Node
	if err := admin.Get(ctx, types.NamespacedName{Name: "worker-1"}, &worker); err != nil {
		t.Fatal(err)
	}
	if got := worker.Status.NodeInfo.KubeletVersion; got != "v1.33.1" {
		t.Fatalf("expected worker-1 kubelet to stay on v1.33.1, got %s", got)
	}

	assertOnlySSARNonReads("across entire test")
}

type roundTripperFunc func(*http.Request) (*http.Response, error)

func (f roundTripperFunc) RoundTrip(r *http.Request) (*http.Response, error) {
	return f(r)
}

func TestTalosRollbackEnvtestEndToEnd(t *testing.T) {
	scheme := runtime.NewScheme()
	for _, add := range []func(*runtime.Scheme) error{
		corev1.AddToScheme,
		appsv1.AddToScheme,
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
		t.Fatal(err)
	}
	jitaCtrlSA := &corev1.ServiceAccount{ObjectMeta: metav1.ObjectMeta{Name: "jita-controller", Namespace: "jita-system"}}
	if err := admin.Create(ctx, jitaCtrlSA); err != nil {
		t.Fatal(err)
	}
	talosProvSA := &corev1.ServiceAccount{ObjectMeta: metav1.ObjectMeta{Name: "jita-talos-provider", Namespace: "jita-system"}}
	if err := admin.Create(ctx, talosProvSA); err != nil {
		t.Fatal(err)
	}

	// Start three real TLS 1.3 Talos MachineService servers on 127.0.0.{1,2,3}.
	pki := newTestPKI(t)
	if err := admin.Create(ctx, &corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{Name: "jita-talos-ca", Namespace: "jita-system"},
		Type:       corev1.SecretTypeTLS,
		Data: map[string][]byte{
			corev1.TLSCertKey:       pki.caCertPEM,
			corev1.TLSPrivateKeyKey: pki.caKeyPEM,
		},
	}); err != nil {
		t.Fatal(err)
	}

	allVoters := []*machine.EtcdMember{
		{Id: 1, Hostname: "cp-1"},
		{Id: 2, Hostname: "cp-2"},
		{Id: 3, Hostname: "cp-3"},
	}
	// These fake Talos nodes include dashboard (Talos can disable dashboard at
	// boot, so this is fixture-specific), a checkless service reporting Running
	// with Unknown zero-time health. It must not count against node health.
	healthySvcs := &machine.ServiceListResponse{
		Messages: []*machine.ServiceList{{
			Services: []*machine.ServiceInfo{
				{Id: "dashboard", State: "Running", Health: noCheckHealth()},
				{Id: "kubelet", State: "Running", Health: checkedHealth(true, "")},
			},
		}},
	}
	unhealthySvcs := &machine.ServiceListResponse{
		Messages: []*machine.ServiceList{{
			Services: []*machine.ServiceInfo{
				{Id: "dashboard", State: "Running", Health: noCheckHealth()},
				{Id: "kubelet", State: "Running", Health: checkedHealth(false, "crashlooping")},
			},
		}},
	}

	var cp1Srv *fakeMachineServer
	var rollbackStarted atomic.Bool
	var operationClock, advanceAfterSend atomic.Int64
	cp1Srv = &fakeMachineServer{
		version:         "v1.11.0",
		hostname:        "cp-1",
		bootTime:        1700000100,
		members:         allVoters,
		statusMember:    1,
		statusLeader:    2,
		serviceListResp: unhealthySvcs,
		onRollback: func(ctx context.Context) error {
			if expiry := advanceAfterSend.Load(); expiry != 0 {
				if deadline, ok := ctx.Deadline(); !ok || time.Until(deadline) <= 5*time.Second {
					return errors.New("Rollback RPC was bounded by evidence expiry instead of grant expiry")
				}
				operationClock.Store(expiry)
				rollbackStarted.Store(true)
			}
			// Simulate Secure Boot systemd-boot revert + reboot into v1.10.9.
			cp1Srv.mu.Lock()
			cp1Srv.version = "v1.10.9"
			cp1Srv.bootTime = 1700000200
			cp1Srv.serviceListResp = healthySvcs
			cp1Srv.mu.Unlock()
			var n corev1.Node
			if err := admin.Get(ctx, types.NamespacedName{Name: "cp-1"}, &n); err != nil {
				return err
			}
			n.Status.Conditions = []corev1.NodeCondition{{Type: corev1.NodeReady, Status: corev1.ConditionTrue}}
			return admin.Status().Update(ctx, &n)
		},
	}
	cp2Srv := &fakeMachineServer{
		version:         "v1.10.9",
		hostname:        "cp-2",
		bootTime:        1700000050,
		members:         allVoters,
		statusMember:    2,
		statusLeader:    2,
		serviceListResp: healthySvcs,
	}
	cp3Srv := &fakeMachineServer{
		version:         "v1.10.9",
		hostname:        "cp-3",
		bootTime:        1700000060,
		members:         allVoters,
		statusMember:    3,
		statusLeader:    2,
		serviceListResp: healthySvcs,
	}

	peers := map[string]*fakeMachineServer{
		"127.0.0.1": cp1Srv,
		"127.0.0.2": cp2Srv,
		"127.0.0.3": cp3Srv,
	}
	cp1Srv.peers = peers
	cp2Srv.peers = peers
	cp3Srv.peers = peers

	cosiPeers := map[string]cosiapi.StateServer{
		"127.0.0.1": cosipbserver.NewState(seedSystemInfoState(t, ctx, "uuid-cp-1")),
		"127.0.0.2": cosipbserver.NewState(seedSystemInfoState(t, ctx, "uuid-cp-2")),
		"127.0.0.3": cosipbserver.NewState(seedSystemInfoState(t, ctx, "uuid-cp-3")),
	}
	cp1Addr := startFakeTalosServerOnAddr(t, "127.0.0.1:0", pki, cp1Srv, &routingCOSIStateServer{local: cosiPeers["127.0.0.1"], peers: cosiPeers})
	cp2Addr := startFakeTalosServerOnAddr(t, "127.0.0.2:0", pki, cp2Srv, &routingCOSIStateServer{local: cosiPeers["127.0.0.2"], peers: cosiPeers})
	cp3Addr := startFakeTalosServerOnAddr(t, "127.0.0.3:0", pki, cp3Srv, &routingCOSIStateServer{local: cosiPeers["127.0.0.3"], peers: cosiPeers})

	// Seed Kubernetes Nodes: cp-1 is NotReady; cp-2 and cp-3 are Ready.
	seedNode := func(name, ip string, ready bool) {
		t.Helper()
		n := &corev1.Node{ObjectMeta: metav1.ObjectMeta{Name: name}}
		if err := admin.Create(ctx, n); err != nil {
			t.Fatal(err)
		}
		st := corev1.ConditionTrue
		if !ready {
			st = corev1.ConditionFalse
		}
		n.Status = corev1.NodeStatus{
			Addresses:  []corev1.NodeAddress{{Type: corev1.NodeInternalIP, Address: ip}},
			Conditions: []corev1.NodeCondition{{Type: corev1.NodeReady, Status: st}},
		}
		if err := admin.Status().Update(ctx, n); err != nil {
			t.Fatal(err)
		}
	}
	seedNode("cp-1", "127.0.0.1", false)
	seedNode("cp-2", "127.0.0.2", true)
	seedNode("cp-3", "127.0.0.3", true)

	rbCfgJSON, err := json.Marshal(map[string]any{
		"mode":      "controller",
		"operation": "Rollback",
		"endpoints": map[string]string{
			"cp-1": cp1Addr,
			"cp-2": cp2Addr,
			"cp-3": cp3Addr,
		},
		"etcdEndpoints": map[string]string{
			"cp-1": cp1Addr,
			"cp-2": cp2Addr,
			"cp-3": cp3Addr,
		},
		"serverCA": string(pki.caCertPEM),
	})
	if err != nil {
		t.Fatal(err)
	}
	ac := &v1alpha1.AccessCatalog{
		ObjectMeta: metav1.ObjectMeta{Name: v1alpha1.DefaultAccessCatalogName},
		Spec: v1alpha1.AccessCatalogSpec{
			Grants: []v1alpha1.CatalogGrant{{
				Name:            "talos-rollback",
				Provider:        talos.ProviderName,
				DefaultDuration: metav1.Duration{Duration: 30 * time.Minute},
				MaxDuration:     metav1.Duration{Duration: time.Hour},
				Target:          v1alpha1.TargetRequired,
				Config:          &apiextensionsv1.JSON{Raw: rbCfgJSON},
			}},
			Subjects: []v1alpha1.Subject{{
				Name:   "upgrader-sub",
				Source: "kubernetes",
				When:   []v1alpha1.ClaimCondition{{Claim: "username", Values: []string{"system:serviceaccount:agents:upgrader"}}},
				Grants: []string{"*"},
			}},
			Approvers: []v1alpha1.Approver{{
				Name:     "alice",
				Source:   "kubernetes",
				When:     []v1alpha1.ClaimCondition{{Claim: "username", Values: []string{"alice"}}},
				Grants:   []string{"*"},
				Subjects: []string{"*"},
			}},
		},
	}
	ac.Spec.Approvers = append(ac.Spec.Approvers, evidenceApprover())
	if err := admin.Create(ctx, evidenceIdentitySource()); err != nil {
		t.Fatal(err)
	}
	if err := admin.Create(ctx, ac); err != nil {
		t.Fatal(err)
	}
	ap := &v1alpha1.AccessProvider{
		ObjectMeta: metav1.ObjectMeta{Name: talos.ProviderName},
		Spec: v1alpha1.AccessProviderSpec{
			ServiceAccount: v1alpha1.ServiceAccountReference{Namespace: "jita-system", Name: "jita-talos-provider"},
			Target:         v1alpha1.AccessProviderTarget{Modes: []v1alpha1.TargetMode{v1alpha1.TargetRequired, v1alpha1.TargetNone}},
		},
	}
	if err := admin.Create(ctx, ap); err != nil {
		t.Fatal(err)
	}

	jitaCtrlClient := clientAs(t, cfg, scheme, "system:serviceaccount:jita-system:jita-controller", string(jitaCtrlSA.UID), "system:serviceaccounts", "system:serviceaccounts:jita-system")
	controllerClient := clientAs(t, cfg, scheme, "system:serviceaccount:jita-system:jita-talos-provider", string(talosProvSA.UID), "system:serviceaccounts", "system:serviceaccounts:jita-system")

	providerSyncRec := &controller.ProviderSyncReconciler{
		Client:    jitaCtrlClient,
		APIReader: jitaCtrlClient,
	}
	if _, err := providerSyncRec.Reconcile(ctx, ctrl.Request{NamespacedName: types.NamespacedName{Name: v1alpha1.DefaultAccessCatalogName}}); err != nil {
		t.Fatalf("ProviderSyncReconciler.Reconcile: %v", err)
	}
	ap.Status = v1alpha1.AccessProviderStatus{
		ObservedCatalogUID:        string(ac.UID),
		ObservedCatalogGeneration: ac.Generation,
		Grants: []v1alpha1.GrantValidationStatus{{
			Name:               "talos-rollback",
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
		t.Fatal(err)
	}

	if err := admin.Create(ctx, &rbacv1.RoleBinding{
		ObjectMeta: metav1.ObjectMeta{Name: "upgrader-requester", Namespace: "jita"},
		RoleRef:    rbacv1.RoleRef{APIGroup: rbacv1.GroupName, Kind: "Role", Name: "jita-requester"},
		Subjects:   []rbacv1.Subject{{Kind: "ServiceAccount", Name: "upgrader", Namespace: "agents"}},
	}); err != nil {
		t.Fatal(err)
	}
	if err := admin.Create(ctx, &rbacv1.RoleBinding{
		ObjectMeta: metav1.ObjectMeta{Name: "alice-approver", Namespace: "jita"},
		RoleRef:    rbacv1.RoleRef{APIGroup: rbacv1.GroupName, Kind: "Role", Name: "jita-approver"},
		Subjects:   []rbacv1.Subject{{Kind: "User", APIGroup: rbacv1.GroupName, Name: "alice"}},
	}); err != nil {
		t.Fatal(err)
	}
	if err := admin.Create(ctx, &rbacv1.RoleBinding{
		ObjectMeta: metav1.ObjectMeta{Name: "upgrader-talosupgrade", Namespace: "jita"},
		RoleRef:    rbacv1.RoleRef{APIGroup: rbacv1.GroupName, Kind: "Role", Name: "jita-talos-upgrade-requester"},
		Subjects:   []rbacv1.Subject{{Kind: "ServiceAccount", Name: "upgrader", Namespace: "agents"}},
	}); err != nil {
		t.Fatal(err)
	}

	agentClient := clientAs(t, cfg, scheme, "system:serviceaccount:agents:upgrader", string(agentSA.UID), "system:serviceaccounts", "system:serviceaccounts:agents")
	approverClient := clientAs(t, cfg, scheme, "alice", "user-alice-1", "system:authenticated")

	// CRD CEL rejects invalid Rollback specs (0 nodes, 2 nodes, missing rollback block, mixed spec blocks).
	for name, bad := range map[string]*v1alpha1.TalosUpgrade{
		"zero-nodes": {
			ObjectMeta: metav1.ObjectMeta{Name: "rb-bad-0", Namespace: "jita"},
			Spec: v1alpha1.TalosUpgradeSpec{
				Requester: v1alpha1.ServiceAccountReference{Namespace: "agents", Name: "upgrader"}, RequesterUID: string(agentSA.UID),
				Operation: v1alpha1.TalosOperationRollback,
				Rollback:  &v1alpha1.TalosRollbackSpec{TargetUpgrade: "upg-os-1", ToVersion: "v1.10.9"},
			},
		},
		"two-nodes": {
			ObjectMeta: metav1.ObjectMeta{Name: "rb-bad-2", Namespace: "jita"},
			Spec: v1alpha1.TalosUpgradeSpec{
				Requester: v1alpha1.ServiceAccountReference{Namespace: "agents", Name: "upgrader"}, RequesterUID: string(agentSA.UID),
				Operation: v1alpha1.TalosOperationRollback,
				Nodes:     []string{"cp-1", "cp-2"},
				Rollback:  &v1alpha1.TalosRollbackSpec{TargetUpgrade: "upg-os-1", ToVersion: "v1.10.9"},
			},
		},
		"missing-rollback-block": {
			ObjectMeta: metav1.ObjectMeta{Name: "rb-bad-nil", Namespace: "jita"},
			Spec: v1alpha1.TalosUpgradeSpec{
				Requester: v1alpha1.ServiceAccountReference{Namespace: "agents", Name: "upgrader"}, RequesterUID: string(agentSA.UID),
				Operation: v1alpha1.TalosOperationRollback,
				Nodes:     []string{"cp-1"},
			},
		},
		"mixed-with-upgradeOS": {
			ObjectMeta: metav1.ObjectMeta{Name: "rb-bad-mix", Namespace: "jita"},
			Spec: v1alpha1.TalosUpgradeSpec{
				Requester: v1alpha1.ServiceAccountReference{Namespace: "agents", Name: "upgrader"}, RequesterUID: string(agentSA.UID),
				Operation: v1alpha1.TalosOperationRollback,
				Nodes:     []string{"cp-1"},
				Rollback:  &v1alpha1.TalosRollbackSpec{TargetUpgrade: "upg-os-1", ToVersion: "v1.10.9"},
				UpgradeOS: &v1alpha1.TalosUpgradeOSSpec{Image: "factory.talos.dev/installer/abc:v1.11.0"},
			},
		},
	} {
		if err := agentClient.Create(ctx, bad); !apierrors.IsInvalid(err) {
			t.Fatalf("expected CRD CEL to reject %s, got %v", name, err)
		}
	}

	// Create a Succeeded UpgradeOS TalosUpgrade for cp-1 (v1.10.9 -> v1.11.0).
	origUpg := &v1alpha1.TalosUpgrade{
		ObjectMeta: metav1.ObjectMeta{Name: "upg-os-cp1", Namespace: "jita"},
		Spec: v1alpha1.TalosUpgradeSpec{
			Requester:    v1alpha1.ServiceAccountReference{Namespace: "agents", Name: "upgrader"},
			RequesterUID: string(agentSA.UID),
			Operation:    v1alpha1.TalosOperationUpgradeOS,
			Nodes:        []string{"cp-1"},
			UpgradeOS:    &v1alpha1.TalosUpgradeOSSpec{Image: "factory.talos.dev/installer/abc:v1.11.0"},
		},
	}
	if err := agentClient.Create(ctx, origUpg); err != nil {
		t.Fatal(err)
	}
	disp := metav1.Now()
	origUpg.Status = v1alpha1.TalosUpgradeStatus{
		Phase: v1alpha1.TalosUpgradePhaseSucceeded,
		Nodes: []v1alpha1.TalosUpgradeNodeStatus{{
			Name:         "cp-1",
			Endpoint:     cp1Addr,
			Phase:        v1alpha1.TalosNodePhaseSucceeded,
			FromVersion:  "v1.10.9",
			ToVersion:    "v1.11.0",
			NodeIdentity: "cp-1",
			HardwareUUID: "uuid-cp-1",
			DispatchedAt: &disp,
		}},
	}
	if err := controllerClient.Status().Update(ctx, origUpg); err != nil {
		t.Fatal(err)
	}

	// Verify shipped RBAC on the controller-owned boot lineage ConfigMap:
	// - controllerClient can create, get, and update jita-system/jita-talos-boot-lineage,
	//   but cannot patch it (unused verb dropped);
	// - jita-web can only get it (update is Forbidden);
	// - requester (agentClient) gets Forbidden on get/create/update/delete.
	webClient := evidenceWebClient(t, ctx, admin, cfg, scheme)

	lineageCM := &corev1.ConfigMap{
		ObjectMeta: metav1.ObjectMeta{
			Namespace: talos.BootLineageKey().Namespace,
			Name:      talos.BootLineageKey().Name,
			Labels:    talos.BootLineageLabels(),
		},
	}
	if err := talos.SetBootLineageEntry(lineageCM, talos.BootLineageEntry{
		HardwareUUID:    "uuid-cp-1",
		NodeIdentity:    "cp-1",
		TalosUpgradeUID: origUpg.UID,
		Operation:       v1alpha1.TalosOperationUpgradeOS,
		DispatchedAt:    disp.Time,
	}); err != nil {
		t.Fatal(err)
	}
	if err := agentClient.Create(ctx, lineageCM.DeepCopy()); !apierrors.IsForbidden(err) {
		t.Fatalf("expected requester Create on boot lineage ConfigMap Forbidden, got %v", err)
	}
	if err := controllerClient.Create(ctx, lineageCM); err != nil {
		t.Fatalf("expected controllerClient Create on boot lineage ConfigMap allowed under shipped RBAC: %v", err)
	}
	var gotCM corev1.ConfigMap
	if err := controllerClient.Get(ctx, talos.BootLineageKey(), &gotCM); err != nil {
		t.Fatalf("expected controllerClient Get on boot lineage ConfigMap allowed under shipped RBAC: %v", err)
	}
	patchedCM := gotCM.DeepCopy()
	if patchedCM.Annotations == nil {
		patchedCM.Annotations = map[string]string{}
	}
	patchedCM.Annotations["test"] = "patch-forbidden"
	if err := controllerClient.Patch(ctx, patchedCM, client.MergeFrom(&gotCM)); !apierrors.IsForbidden(err) {
		t.Fatalf("expected controllerClient Patch on boot lineage ConfigMap Forbidden (unused verb dropped), got %v", err)
	}
	if err := agentClient.Get(ctx, talos.BootLineageKey(), &gotCM); !apierrors.IsForbidden(err) {
		t.Fatalf("expected requester Get on boot lineage ConfigMap Forbidden, got %v", err)
	}
	if err := webClient.Get(ctx, talos.BootLineageKey(), &gotCM); err != nil {
		t.Fatalf("expected jita-web Get on boot lineage ConfigMap allowed under shipped RBAC: %v", err)
	}
	if err := webClient.Update(ctx, &gotCM); !apierrors.IsForbidden(err) {
		t.Fatalf("expected jita-web Update on boot lineage ConfigMap Forbidden, got %v", err)
	}
	if err := agentClient.Delete(ctx, &gotCM); !apierrors.IsForbidden(err) {
		t.Fatalf("expected requester Delete on boot lineage ConfigMap Forbidden, got %v", err)
	}

	// Agent creates Rollback TalosUpgrade and AccessRequest.
	rbTU := &v1alpha1.TalosUpgrade{
		ObjectMeta: metav1.ObjectMeta{Name: "rollback-cp1", Namespace: "jita"},
		Spec: v1alpha1.TalosUpgradeSpec{
			Requester:    v1alpha1.ServiceAccountReference{Namespace: "agents", Name: "upgrader"},
			RequesterUID: string(agentSA.UID),
			Operation:    v1alpha1.TalosOperationRollback,
			Nodes:        []string{"cp-1"},
			Rollback: &v1alpha1.TalosRollbackSpec{
				TargetUpgrade: origUpg.Name,
				ToVersion:     "v1.10.9",
				Reason:        "kubelet unhealthy after v1.11.0",
			},
		},
	}
	if err := agentClient.Create(ctx, rbTU); err != nil {
		t.Fatal(err)
	}
	rbAR := &v1alpha1.AccessRequest{
		ObjectMeta: metav1.ObjectMeta{Name: "req-rollback-cp1", Namespace: "jita"},
		Spec: v1alpha1.AccessRequestSpec{
			Grant:        "talos-rollback",
			Target:       talos.FormatControllerTarget(rbTU.Name, rbTU.UID),
			Requester:    v1alpha1.ServiceAccountReference{Namespace: "agents", Name: "upgrader"},
			RequesterUID: string(agentSA.UID),
			Subject: v1alpha1.SubjectDetails{
				Entry:  "upgrader-sub",
				Claims: map[string]v1alpha1.ClaimRecord{"username": {Matched: "system:serviceaccount:agents:upgrader"}},
			},
			Duration: &metav1.Duration{Duration: 30 * time.Minute},
			Reason:   "rollback cp-1 to v1.10.9",
		},
	}
	if err := agentClient.Create(ctx, rbAR); err != nil {
		t.Fatal(err)
	}

	// Wire real LiveClientFactory (real TLS 1.3 mTLS + rpcGuard!), Talos Provider,
	// AccessRequestReconciler, and TalosUpgrade Reconciler under shipped non-admin RBAC.
	liveFactory := &LiveClientFactory{
		APIReader: controllerClient,
		CASecret:  types.NamespacedName{Namespace: "jita-system", Name: "jita-talos-ca"},
	}
	prov := talos.New(talos.Options{
		CredentialNamespaces: []string{"jita"},
		UpgradeNamespace:     "jita",
	})
	prov.Client = controllerClient
	prov.APIReader = envtestEvidenceReader(t, cfg, controllerClient)
	prov.APIServerConfig = configAs(cfg, "system:serviceaccount:jita-system:jita-talos-provider", string(talosProvSA.UID), "system:serviceaccounts", "system:serviceaccounts:jita-system")
	arRec := &controller.AccessRequestReconciler{
		Client:    controllerClient,
		APIReader: controllerClient,
		Namespace: "jita",
		Providers: []provider.Provider{prov},
	}
	checkNodes := true
	upgradeRec := &Reconciler{
		Client:           controllerClient,
		APIReader:        controllerClient,
		UpgradeNamespace: "jita",
		GrantVerifier:    arRec,
		TalosProvider:    prov,
		ClientFactory:    liveFactory,
		CheckK8sNodes:    &checkNodes,
		PollInterval:     10 * time.Millisecond,
		NodeWaitTimeout:  5 * time.Second,
	}
	prov.OnRevokeUpgrade = upgradeRec.Cancel

	// Transition AccessRequest "" -> Pending, then gather read-only evidence over real TLS 1.3!
	if _, err := arRec.Reconcile(ctx, ctrl.Request{NamespacedName: client.ObjectKeyFromObject(rbAR)}); err != nil {
		t.Fatalf("arRec.Reconcile(New): %v", err)
	}
	if err := controllerClient.Get(ctx, client.ObjectKeyFromObject(rbAR), rbAR); err != nil {
		t.Fatal(err)
	}
	if _, _, err := prov.VerifyEvidenceAdmission(ctx, rbAR, rbTU); err != nil {
		t.Fatalf("verify admission before collecting evidence: %v", err)
	}
	if _, err := upgradeRec.Reconcile(ctx, ctrl.Request{NamespacedName: client.ObjectKeyFromObject(rbTU)}); err != nil {
		t.Fatalf("upgradeRec.Reconcile(evidence): %v", err)
	}
	var rbWithEv v1alpha1.TalosUpgrade
	if err := admin.Get(ctx, client.ObjectKeyFromObject(rbTU), &rbWithEv); err != nil {
		t.Fatal(err)
	}
	if rbWithEv.Status.Rollback == nil || rbWithEv.Status.Rollback.TargetUpgradeUID != origUpg.UID ||
		rbWithEv.Status.Rollback.CurrentVersion != "v1.11.0" || rbWithEv.Status.Rollback.RollbackVersion != "v1.10.9" ||
		rbWithEv.Status.Rollback.NodeIdentity != "cp-1" || rbWithEv.Status.Rollback.HardwareUUID != "uuid-cp-1" {
		t.Fatalf("expected Rollback read-only evidence populated via API server, got %+v (msg=%q)", rbWithEv.Status.Rollback, rbWithEv.Status.Message)
	}
	rollbackEvidence := rbWithEv.Status.Rollback
	// Service health evidence quotes Talos service text, so only the
	// unhealthy classification is published.
	if rollbackEvidence.ServiceHealth != "unhealthy: "+redact.Withheld {
		t.Fatalf("expected stored target service evidence to report unhealthy without Talos service text, got %q", rollbackEvidence.ServiceHealth)
	}
	if len(rollbackEvidence.OtherNodes) != 2 {
		t.Fatalf("expected stored peer evidence for cp-2 and cp-3, got %+v", rollbackEvidence.OtherNodes)
	}
	for _, peer := range rollbackEvidence.OtherNodes {
		if peer.ServiceHealth != "healthy" {
			t.Fatalf("expected stored peer %s service evidence healthy, got %+v", peer.Name, peer)
		}
	}

	// Check the legacy canonical plan's sensitivity to target node and version.
	parsedCfg, err := talos.ParseConfig(ac.Spec.Grants[0])
	if err != nil {
		t.Fatal(err)
	}

	// Verify a rollback cannot target a different node or version than approved:
	// an approval digest computed for a different node or version MUST be rejected!
	diffVerTU := rbWithEv.DeepCopy()
	diffVerTU.Spec.Rollback.ToVersion = "v1.10.8"
	diffVerTU.Status.Rollback.RollbackVersion = "v1.10.8"
	diffVerPlan, err := talos.ComputeUpgradePlan(diffVerTU, parsedCfg)
	if err != nil {
		t.Fatal(err)
	}
	diffNodeTU := rbWithEv.DeepCopy()
	diffNodeTU.Spec.Nodes = []string{"cp-2"}
	diffNodeTU.Status.Rollback.Node = "cp-2"
	diffNodeTU.Status.Rollback.Endpoint = cp2Addr
	diffNodePlan, err := talos.ComputeUpgradePlan(diffNodeTU, parsedCfg)
	if err != nil {
		t.Fatal(err)
	}
	for label, wrongDigest := range map[string]string{
		"different-version": diffVerPlan.Digest,
		"different-node":    diffNodePlan.Digest,
	} {
		testAR := rbAR.DeepCopy()
		testAR.Status.Approvals = []v1alpha1.Approval{{
			By:         "kubernetes:alice",
			RecordedBy: "alice",
			Entry:      "alice",
			At:         metav1.Now(),
			Claims:     map[string]v1alpha1.ClaimRecord{"username": {Matched: "alice"}},
			PlanDigest: wrongDigest,
		}}
		if err := prov.Validate(ctx, testAR, ac.Spec.Grants[0]); !errors.Is(err, provider.ErrRejected) {
			t.Fatalf("expected Rollback with %s planDigest rejected, got %v", label, err)
		}
	}

	// Approve with the exact published digest and revision, then grant and execute.
	if err := approverClient.Get(ctx, client.ObjectKeyFromObject(rbAR), rbAR); err != nil {
		t.Fatal(err)
	}
	if rbAR.Status.Plan == nil {
		t.Fatal("Rollback evidence plan was not published")
	}
	t.Run("requires a denial from every advertised API server", func(t *testing.T) {
		reader := envtestEvidenceReader(t, cfg, controllerClient)
		reader.addresses = append(reader.addresses, corev1.EndpointAddress{IP: "127.0.0.2"})
		previous := prov.APIReader
		prov.APIReader = reader
		t.Cleanup(func() { prov.APIReader = previous })
		if _, _, err := prov.VerifyEvidenceAdmission(ctx, rbAR, &rbWithEv); err == nil || !strings.Contains(err.Error(), "API server 127.0.0.2:") {
			t.Fatalf("expected unverified API endpoint to fail closed, got %v", err)
		}
	})
	t.Run("requires exact web confirmation", func(t *testing.T) {
		for _, tc := range []struct {
			name   string
			digest string
			rev    string
		}{
			{"missing digest", "", rbAR.Status.Plan.Revision},
			{"missing revision", rbAR.Status.Plan.Digest, ""},
			{"stale digest", "sha256:" + strings.Repeat("a", 64), rbAR.Status.Plan.Revision},
			{"stale revision", rbAR.Status.Plan.Digest, "old-evidence"},
		} {
			t.Run(tc.name, func(t *testing.T) {
				attempt := rbAR.DeepCopy()
				ap := evidenceApproval(attempt.Status.Plan)
				ap.PlanDigest, ap.PlanRevision = tc.digest, tc.rev
				attempt.Status.Approvals = []v1alpha1.Approval{ap}
				if err := webClient.Status().Update(ctx, attempt, client.DryRunAll); !isEvidencePolicyDenial(err, "must confirm the pending evidence plan digest and revision") {
					t.Fatalf("expected evidence confirmation denial, got %v", err)
				}
				late := rbAR.DeepCopy()
				lateApproval := evidenceApproval(late.Status.Plan)
				lateApproval.At = metav1.NewTime(late.Status.Plan.ValidUntil.Add(-talos.EvidenceApprovalMargin))
				late.Status.Approvals = []v1alpha1.Approval{lateApproval}
				if err := webClient.Status().Update(ctx, late, client.DryRunAll); !isEvidencePolicyDenial(err, "must confirm the pending evidence plan digest and revision") {
					t.Fatalf("expected approval inside the expiry margin denied, got %v", err)
				}
			})
		}
		direct := rbAR.DeepCopy()
		direct.Status.Approvals = []v1alpha1.Approval{{
			By: "kubernetes:alice", RecordedBy: "alice", Entry: "alice",
			At: direct.Status.Plan.GatheredAt, Claims: map[string]v1alpha1.ClaimRecord{"username": {Matched: "alice"}},
			PlanDigest: direct.Status.Plan.Digest, PlanRevision: direct.Status.Plan.Revision,
		}}
		if err := approverClient.Status().Update(ctx, direct, client.DryRunAll); !isEvidencePolicyDenial(err, "must come from jita-web") {
			t.Fatalf("expected direct Kubernetes approval denied even with correct evidence, got %v", err)
		}
		direct.Status.Approvals[0].PlanDigest = ""
		direct.Status.Approvals[0].PlanRevision = ""
		if err := approverClient.Status().Update(ctx, direct, client.DryRunAll); !isEvidencePolicyDenial(err, "must confirm the pending evidence plan digest and revision") {
			t.Fatalf("expected direct Kubernetes approval without evidence denied, got %v", err)
		}
		direct.Status.Approvals[0].PlanDigest = "sha256:" + strings.Repeat("a", 64)
		direct.Status.Approvals[0].PlanRevision = direct.Status.Plan.Revision
		if err := approverClient.Status().Update(ctx, direct, client.DryRunAll); !isEvidencePolicyDenial(err, "must confirm the pending evidence plan digest and revision") {
			t.Fatalf("expected direct Kubernetes approval with stale digest denied, got %v", err)
		}
	})
	t.Run("rejects bogus request status", func(t *testing.T) {
		bogus := rbAR.DeepCopy()
		bogus.Status.Phase = v1alpha1.PhaseGranted
		bogus.Status.Plan.Revision = "not-published-by-the-provider"
		bogus.Status.Approvals = []v1alpha1.Approval{evidenceApproval(bogus.Status.Plan)}
		if err := webClient.Status().Update(ctx, bogus.DeepCopy(), client.DryRunAll); !isEvidencePolicyDenial(err, "only the Talos provider may change a pending evidence plan before approval") {
			t.Fatalf("expected admission to deny forged request status, got %v", err)
		}
		if err := prov.VerifyEvidenceApproval(ctx, &rbWithEv, bogus); !errors.Is(err, provider.ErrRejected) ||
			!strings.Contains(err.Error(), "evidence plan changed") {
			t.Fatalf("expected provider to reject bogus status even with matching approval fields, got %v", err)
		}
	})
	t.Run("refresh wins the approval CAS", func(t *testing.T) {
		stale := rbAR.DeepCopy()
		stale.Status.Approvals = []v1alpha1.Approval{evidenceApproval(stale.Status.Plan)}
		operationClock.Store(stale.Status.Plan.ValidUntil.Add(-talos.EvidenceApprovalMargin + time.Second).Unix())
		clock := func() time.Time { return time.Unix(operationClock.Load(), 0) }
		prov.Clock, arRec.Clock, upgradeRec.Clock = clock, clock, clock
		if _, err := upgradeRec.Reconcile(ctx, ctrl.Request{NamespacedName: client.ObjectKeyFromObject(rbTU)}); err != nil {
			t.Fatalf("refresh expired rollback evidence: %v", err)
		}
		if err := webClient.Status().Update(ctx, stale); !apierrors.IsConflict(err) {
			t.Fatalf("expected stale confirmation to lose the refresh CAS, got %v", err)
		}
		if err := admin.Get(ctx, client.ObjectKeyFromObject(rbAR), rbAR); err != nil {
			t.Fatal(err)
		}
		if rbAR.Status.Plan == nil || rbAR.Status.Plan.Revision == stale.Status.Plan.Revision || len(rbAR.Status.Approvals) != 0 {
			t.Fatalf("refresh did not publish an unapproved new revision: %+v", rbAR.Status)
		}
	})
	t.Run("endpoint inventory revision can change before authorization", func(t *testing.T) {
		reader := envtestEvidenceReader(t, cfg, controllerClient)
		reader.revisionSuffix = "-changed"
		reader.unreachableAfter = &rollbackStarted
		prov.APIReader = reader
		var liveTarget v1alpha1.TalosUpgrade
		if err := controllerClient.Get(ctx, client.ObjectKeyFromObject(rbTU), &liveTarget); err != nil {
			t.Fatal(err)
		}
		guard, _, err := prov.VerifyEvidenceAdmission(ctx, rbAR, &liveTarget)
		if err != nil || guard != liveTarget.Status.EvidencePlan.AdmissionRevision {
			t.Fatalf("changed topology must re-probe without changing the guard revision: %s, %v", guard, err)
		}
	})
	staleRefresh := rbAR.DeepCopy()
	rbAR.Status.Approvals = []v1alpha1.Approval{evidenceApproval(rbAR.Status.Plan)}
	if err := webClient.Status().Update(ctx, rbAR); err != nil {
		t.Fatal(err)
	}
	t.Run("approval freezes the plan", func(t *testing.T) {
		staleRefresh.Status.Plan = nil
		if err := controllerClient.Status().Update(ctx, staleRefresh, client.DryRunAll); !apierrors.IsConflict(err) {
			t.Fatalf("expected stale withdrawal to lose the approval CAS, got %v", err)
		}
		attempt := rbAR.DeepCopy()
		attempt.Status.Plan = nil
		if err := controllerClient.Status().Update(ctx, attempt, client.DryRunAll); !isEvidencePolicyDenial(err, "only the Talos provider may change a pending evidence plan before approval") {
			t.Fatalf("expected provider plan withdrawal after approval to be denied, got %v", err)
		}
	})
	if err := prov.Validate(ctx, rbAR, ac.Spec.Grants[0]); err != nil {
		t.Fatalf("validate Rollback approval: %v", err)
	}
	// Bump the catalog generation without changing the approved grant.
	if err := admin.Get(ctx, client.ObjectKeyFromObject(ac), ac); err != nil {
		t.Fatal(err)
	}
	unrelated := *ac.Spec.Grants[0].DeepCopy()
	unrelated.Name = "unrelated-talos-grant"
	ac.Spec.Grants = append(ac.Spec.Grants, unrelated)
	if err := admin.Update(ctx, ac); err != nil {
		t.Fatal(err)
	}
	if _, err := arRec.Reconcile(ctx, ctrl.Request{NamespacedName: client.ObjectKeyFromObject(rbAR)}); err != nil {
		t.Fatal(err)
	}
	if err := admin.Get(ctx, client.ObjectKeyFromObject(rbAR), rbAR); err != nil || rbAR.Status.Phase != v1alpha1.PhasePending {
		t.Fatalf("expected Pending until the provider accepts the catalog generation, got %s: %v", rbAR.Status.Phase, err)
	}
	if err := admin.Get(ctx, client.ObjectKeyFromObject(ap), ap); err != nil {
		t.Fatal(err)
	}
	ap.Status.ObservedCatalogGeneration = ac.Generation
	ap.Status.Grants[0].Conditions[0].ObservedGeneration = ac.Generation
	if err := controllerClient.Status().Update(ctx, ap); err != nil {
		t.Fatal(err)
	}
	if _, err := arRec.Reconcile(ctx, ctrl.Request{NamespacedName: client.ObjectKeyFromObject(rbAR)}); err != nil {
		t.Fatalf("arRec.Reconcile(Approved): %v", err)
	}
	if _, err := arRec.Reconcile(ctx, ctrl.Request{NamespacedName: client.ObjectKeyFromObject(rbAR)}); err != nil {
		t.Fatalf("arRec.Reconcile(Grant): %v", err)
	}
	previousTime := operationClock.Load()
	operationClock.Store(rbAR.Status.Plan.ValidUntil.Add(-2 * time.Second).Unix())
	advanceAfterSend.Store(rbAR.Status.Plan.ValidUntil.Add(time.Second).Unix())
	if _, err := upgradeRec.Reconcile(ctx, ctrl.Request{NamespacedName: client.ObjectKeyFromObject(rbTU)}); err != nil {
		t.Fatalf("upgradeRec.Reconcile(Execute Rollback): %v", err)
	}
	if !rollbackStarted.Load() || !time.Unix(operationClock.Load(), 0).After(rbAR.Status.Plan.ValidUntil.Time) {
		t.Fatal("Rollback did not cross the evidence deadline with a changed API topology")
	}
	rollbackStarted.Store(false)
	operationClock.Store(previousTime)

	var rbDone v1alpha1.TalosUpgrade
	if err := admin.Get(ctx, client.ObjectKeyFromObject(rbTU), &rbDone); err != nil {
		t.Fatal(err)
	}
	if rbDone.Status.Phase != v1alpha1.TalosUpgradePhaseSucceeded {
		if err := admin.Get(ctx, client.ObjectKeyFromObject(rbAR), rbAR); err != nil {
			t.Fatal(err)
		}
		t.Fatalf("expected Rollback Succeeded, got %s (%s); request %s: %+v", rbDone.Status.Phase, rbDone.Status.Message, rbAR.Status.Phase, rbAR.Status.Conditions)
	}
	if slices.Contains(rbDone.Finalizers, TalosUpgradeFinalizer) {
		t.Fatalf("expected fence finalizer removed on Succeeded, got %v", rbDone.Finalizers)
	}

	// Confirm the ONLY mutating RPC received across all three real TLS servers
	// was MachineService/Rollback on cp-1 (and zero mutating RPCs on cp-2/cp-3).
	isReadOnly := func(m string) bool {
		switch m {
		case "Version", "ServiceList", "Hostname", "SystemStat", "EtcdMemberList", "EtcdStatus":
			return true
		default:
			return false
		}
	}
	var cp1Mutating []string
	cp1Srv.mu.Lock()
	for _, m := range cp1Srv.calledMethods {
		if !isReadOnly(m) {
			cp1Mutating = append(cp1Mutating, m)
		}
	}
	cp1Srv.mu.Unlock()
	if !slices.Equal(cp1Mutating, []string{"Rollback"}) {
		t.Fatalf("expected ONLY Rollback mutating RPC on cp-1, got %v", cp1Mutating)
	}
	t.Run("policy and binding removal fail closed", func(t *testing.T) {
		if err := admin.Get(ctx, client.ObjectKeyFromObject(rbAR), rbAR); err != nil {
			t.Fatal(err)
		}
		for _, obj := range []client.Object{&admissionv1.ValidatingAdmissionPolicyBinding{}, &admissionv1.ValidatingAdmissionPolicy{}} {
			if err := admin.Get(ctx, client.ObjectKey{Name: "jita-accessrequest"}, obj); err != nil {
				t.Fatal(err)
			}
			if err := admin.Delete(ctx, obj); err != nil {
				t.Fatal(err)
			}
			if _, isBinding := obj.(*admissionv1.ValidatingAdmissionPolicyBinding); isBinding {
				attempt := rbAR.DeepCopy()
				forged := evidenceApproval(attempt.Status.Plan)
				forged.By = "sso:inserted-during-gap"
				attempt.Status.Approvals = append(attempt.Status.Approvals, forged)
				if err := wait.PollUntilContextTimeout(ctx, 100*time.Millisecond, 10*time.Second, true, func(ctx context.Context) (bool, error) {
					err := approverClient.Status().Update(ctx, attempt)
					if isEvidencePolicyDenial(err, "evidence-bound approvals must come from jita-web") {
						return false, nil
					}
					return err == nil, err
				}); err != nil {
					t.Fatalf("expected the API to append the approval while admission was absent: %v", err)
				}
				rbAR = attempt
			}
			if _, _, err := prov.VerifyEvidenceAdmission(ctx, rbAR, &rbDone); !apierrors.IsNotFound(err) {
				t.Fatalf("expected admission loss for %T to fail closed, got %v", obj, err)
			}
			if err := prov.VerifyEvidenceApproval(ctx, &rbDone, rbAR); !errors.Is(err, provider.ErrRejected) {
				t.Fatalf("expected valid approval rejected without %T, got %v", obj, err)
			}
			obj.SetUID("")
			obj.SetResourceVersion("")
			obj.SetManagedFields(nil)
			if err := admin.Create(ctx, obj); err != nil {
				t.Fatal(err)
			}
			var probeErr error
			if err := wait.PollUntilContextTimeout(ctx, 100*time.Millisecond, 10*time.Second, true, func(ctx context.Context) (bool, error) {
				_, _, probeErr = prov.VerifyEvidenceAdmission(ctx, rbAR, &rbDone)
				return probeErr == nil, nil
			}); err != nil {
				t.Fatalf("restored %T did not become effective: %v", obj, probeErr)
			}
			if err := prov.VerifyEvidenceApproval(ctx, &rbDone, rbAR); !errors.Is(err, provider.ErrRejected) ||
				!strings.Contains(err.Error(), "admission guards changed") {
				t.Fatalf("expected guard replacement %T to invalidate prior approvals, got %v", obj, err)
			}
		}
	})
	for name, srv := range map[string]*fakeMachineServer{"cp-2": cp2Srv, "cp-3": cp3Srv} {
		srv.mu.Lock()
		for _, m := range srv.calledMethods {
			if !isReadOnly(m) {
				t.Fatalf("expected ZERO mutating RPCs on peer %s, got %s", name, m)
			}
		}
		srv.mu.Unlock()
	}

	// Confirm the controller-owned boot lineage ConfigMap was durably updated
	// to the Rollback UID so a second Rollback against origUpg is refused even
	// after rbDone is deleted.
	var finalCM corev1.ConfigMap
	if err := controllerClient.Get(ctx, talos.BootLineageKey(), &finalCM); err != nil {
		t.Fatalf("read final boot lineage ConfigMap: %v", err)
	}
	finalEntry, ok, err := talos.GetBootLineageEntry(&finalCM, "uuid-cp-1")
	if err != nil || !ok || finalEntry.TalosUpgradeUID != rbDone.UID || finalEntry.Operation != v1alpha1.TalosOperationRollback || finalEntry.NodeIdentity != "cp-1" {
		t.Fatalf("expected boot lineage updated to Rollback %s, got entry=%+v ok=%v err=%v", rbDone.UID, finalEntry, ok, err)
	}
	if err := admin.Delete(ctx, &rbDone); err != nil {
		t.Fatal(err)
	}
	rb2 := &v1alpha1.TalosUpgrade{
		ObjectMeta: metav1.ObjectMeta{Name: "rollback-cp1-second", Namespace: "jita"},
		Spec: v1alpha1.TalosUpgradeSpec{
			Requester:    v1alpha1.ServiceAccountReference{Namespace: "agents", Name: "upgrader"},
			RequesterUID: string(agentSA.UID),
			Operation:    v1alpha1.TalosOperationRollback,
			Nodes:        []string{"cp-1"},
			Rollback: &v1alpha1.TalosRollbackSpec{
				TargetUpgrade: origUpg.Name,
				ToVersion:     "v1.10.9",
			},
		},
	}
	if err := agentClient.Create(ctx, rb2); err != nil {
		t.Fatal(err)
	}
	rb2AR := &v1alpha1.AccessRequest{
		ObjectMeta: metav1.ObjectMeta{Name: "req-rollback-cp1-second", Namespace: "jita"},
		Spec: v1alpha1.AccessRequestSpec{
			Grant:        "talos-rollback",
			Target:       talos.FormatControllerTarget(rb2.Name, rb2.UID),
			Requester:    v1alpha1.ServiceAccountReference{Namespace: "agents", Name: "upgrader"},
			RequesterUID: string(agentSA.UID),
			Subject: v1alpha1.SubjectDetails{
				Entry:  "upgrader-sub",
				Claims: map[string]v1alpha1.ClaimRecord{"username": {Matched: "system:serviceaccount:agents:upgrader"}},
			},
			Duration: &metav1.Duration{Duration: 30 * time.Minute},
			Reason:   "second rollback should be refused",
		},
	}
	if err := agentClient.Create(ctx, rb2AR); err != nil {
		t.Fatal(err)
	}
	if err := prov.Validate(ctx, rb2AR, ac.Spec.Grants[0]); !errors.Is(err, provider.ErrRejected) {
		t.Fatalf("expected second rollback of origUpg rejected by controller-owned boot lineage, got %v", err)
	}
}
