package controller

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
	"time"

	admissionv1 "k8s.io/api/admissionregistration/v1"
	appsv1 "k8s.io/api/apps/v1"
	authenticationv1 "k8s.io/api/authentication/v1"
	corev1 "k8s.io/api/core/v1"
	rbacv1 "k8s.io/api/rbac/v1"
	apiextensionsv1 "k8s.io/apiextensions-apiserver/pkg/apis/apiextensions/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/resource"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/apimachinery/pkg/util/intstr"
	yamlutil "k8s.io/apimachinery/pkg/util/yaml"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/rest"
	"k8s.io/client-go/tools/events"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/envtest"
	metricsserver "sigs.k8s.io/controller-runtime/pkg/metrics/server"

	"github.com/axolotlcloud/jita/api/v1alpha1"
	k8sprovider "github.com/axolotlcloud/jita/pkg/provider/kubernetes"
	talosprovider "github.com/axolotlcloud/jita/pkg/provider/talos"
)

func applyAllManifestYAML(t *testing.T, ctx context.Context, c client.Client, path string) {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read %s: %v", path, err)
	}
	dec := yamlutil.NewYAMLOrJSONDecoder(bytes.NewReader(data), 4096)
	for i := 0; ; i++ {
		var u unstructured.Unstructured
		err := dec.Decode(&u)
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			t.Fatalf("decode doc %d of %s: %v", i, path, err)
		}
		if len(u.Object) == 0 {
			continue
		}
		if err := c.Create(ctx, &u); err != nil && !apierrors.IsAlreadyExists(err) {
			t.Fatalf("create %s %s/%s from %s: %v", u.GetKind(), u.GetNamespace(), u.GetName(), path, err)
		}
	}
}

func mintTokenRestConfig(t *testing.T, ctx context.Context, baseCfg *rest.Config, minter kubernetes.Interface, ns, name string) *rest.Config {
	t.Helper()
	exp := int64(600)
	tr, err := minter.CoreV1().ServiceAccounts(ns).CreateToken(ctx, name, &authenticationv1.TokenRequest{
		Spec: authenticationv1.TokenRequestSpec{ExpirationSeconds: &exp},
	}, metav1.CreateOptions{})
	if err != nil {
		t.Fatalf("mint TokenRequest for %s/%s: %v", ns, name, err)
	}
	anon := rest.AnonymousClientConfig(baseCfg)
	anon.BearerToken = tr.Status.Token
	return anon
}

func loadCapturedTalos1109Objects(t *testing.T) []*unstructured.Unstructured {
	t.Helper()
	dir := filepath.Join("testdata", "coredns-1.10.9")
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatalf("read %s: %v", dir, err)
	}
	var names []string
	for _, e := range entries {
		if !e.IsDir() && strings.HasSuffix(e.Name(), ".json") {
			names = append(names, e.Name())
		}
	}
	sort.Strings(names)
	if len(names) != 10 {
		t.Fatalf("expected 10 captured Talos 1.10.9 fixture files in %s, got %d (%v)", dir, len(names), names)
	}
	out := make([]*unstructured.Unstructured, 0, len(names))
	for _, name := range names {
		raw, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil {
			t.Fatalf("read fixture %s: %v", name, err)
		}
		var u unstructured.Unstructured
		if err := json.Unmarshal(raw, &u.Object); err != nil {
			t.Fatalf("unmarshal fixture %s: %v", name, err)
		}
		out = append(out, &u)
	}
	return out
}

func realTalos1109CoreDNSDeployment() *appsv1.Deployment {
	replicas := int32(2)
	maxUnavailable := intstr.FromInt(1)
	allowPrivEsc := false
	readOnlyRootFS := true
	defaultMode := int32(420)
	return &appsv1.Deployment{
		ObjectMeta: metav1.ObjectMeta{
			Name:      "coredns",
			Namespace: "kube-system",
			Labels: map[string]string{
				"k8s-app":            "kube-dns",
				"kubernetes.io/name": "CoreDNS",
			},
		},
		Spec: appsv1.DeploymentSpec{
			Replicas: &replicas,
			Strategy: appsv1.DeploymentStrategy{
				Type: appsv1.RollingUpdateDeploymentStrategyType,
				RollingUpdate: &appsv1.RollingUpdateDeployment{
					MaxUnavailable: &maxUnavailable,
				},
			},
			Selector: &metav1.LabelSelector{
				MatchLabels: map[string]string{"k8s-app": "kube-dns"},
			},
			Template: corev1.PodTemplateSpec{
				ObjectMeta: metav1.ObjectMeta{
					Labels: map[string]string{"k8s-app": "kube-dns"},
				},
				Spec: corev1.PodSpec{
					ServiceAccountName: "coredns",
					PriorityClassName:  "system-cluster-critical",
					DNSPolicy:          corev1.DNSDefault,
					NodeSelector:       map[string]string{"kubernetes.io/os": "linux"},
					Tolerations: []corev1.Toleration{
						{Key: "node-role.kubernetes.io/control-plane", Operator: corev1.TolerationOpExists, Effect: corev1.TaintEffectNoSchedule},
						{Key: "node.cloudprovider.kubernetes.io/uninitialized", Operator: corev1.TolerationOpExists, Effect: corev1.TaintEffectNoSchedule},
					},
					Containers: []corev1.Container{{
						Name:            "coredns",
						Image:           "registry.k8s.io/coredns/coredns:v1.12.1",
						ImagePullPolicy: corev1.PullIfNotPresent,
						Args:            []string{"-conf", "/etc/coredns/Corefile"},
						Env:             []corev1.EnvVar{{Name: "GOMEMLIMIT", Value: "161MiB"}},
						Resources: corev1.ResourceRequirements{
							Limits:   corev1.ResourceList{corev1.ResourceMemory: resource.MustParse("170Mi")},
							Requests: corev1.ResourceList{corev1.ResourceCPU: resource.MustParse("100m"), corev1.ResourceMemory: resource.MustParse("70Mi")},
						},
						Ports: []corev1.ContainerPort{
							{Name: "dns", ContainerPort: 53, Protocol: corev1.ProtocolUDP},
							{Name: "dns-tcp", ContainerPort: 53, Protocol: corev1.ProtocolTCP},
							{Name: "metrics", ContainerPort: 9153, Protocol: corev1.ProtocolTCP},
						},
						VolumeMounts: []corev1.VolumeMount{{
							Name:      "config-volume",
							MountPath: "/etc/coredns",
							ReadOnly:  true,
						}},
						SecurityContext: &corev1.SecurityContext{
							AllowPrivilegeEscalation: &allowPrivEsc,
							ReadOnlyRootFilesystem:   &readOnlyRootFS,
							Capabilities: &corev1.Capabilities{
								Add:  []corev1.Capability{"NET_BIND_SERVICE"},
								Drop: []corev1.Capability{"ALL"},
							},
						},
					}},
					Volumes: []corev1.Volume{{
						Name: "config-volume",
						VolumeSource: corev1.VolumeSource{
							ConfigMap: &corev1.ConfigMapVolumeSource{
								LocalObjectReference: corev1.LocalObjectReference{Name: "coredns"},
								DefaultMode:          &defaultMode,
								Items:                []corev1.KeyToPath{{Key: "Corefile", Path: "Corefile"}},
							},
						},
					}},
				},
			},
		},
	}
}

type admitAllProbeClient struct {
	client.Client
}

func (admitAllProbeClient) Create(context.Context, client.Object, ...client.CreateOption) error {
	return nil
}

func (admitAllProbeClient) Update(context.Context, client.Object, ...client.UpdateOption) error {
	return nil
}

func TestTalosManifestSyncBinderPolicyVerificationAndAdmissionEnvtest(t *testing.T) {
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
		CRDDirectoryPaths: []string{filepath.Join("..", "..", "deploy", "crd", "bases")},
	}
	cfg, err := env.Start()
	if err != nil {
		t.Fatalf("start envtest: %v", err)
	}
	t.Cleanup(func() { _ = env.Stop() })

	ctx := context.Background()
	admin, err := client.New(cfg, client.Options{Scheme: scheme})
	if err != nil {
		t.Fatal(err)
	}
	adminCS, err := kubernetes.NewForConfig(cfg)
	if err != nil {
		t.Fatal(err)
	}
	for _, ns := range []string{"jita", "jita-system", "agents"} {
		if err := admin.Create(ctx, &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: ns}}); err != nil {
			t.Fatal(err)
		}
	}

	// Install ALL shipped RBAC, ServiceAccounts, and ValidatingAdmissionPolicies.
	deployRoot := filepath.Join("..", "..", "deploy")
	applyPolicies(t, ctx, admin)
	var tuVAP, msVAP admissionv1.ValidatingAdmissionPolicy
	var tuVAPB, msVAPB admissionv1.ValidatingAdmissionPolicyBinding
	applyManifestYAML(t, ctx, admin, filepath.Join(deployRoot, "providers", "talos", "validatingadmissionpolicy.yaml"),
		&tuVAP, &tuVAPB, &msVAP, &msVAPB)
	applyAllManifestYAML(t, ctx, admin, filepath.Join(deployRoot, "rbac", "controller_rbac.yaml"))
	applyAllManifestYAML(t, ctx, admin, filepath.Join(deployRoot, "providers", "talos", "serviceaccount.yaml"))
	applyAllManifestYAML(t, ctx, admin, filepath.Join(deployRoot, "providers", "talos", "rbac.yaml"))

	// Verify canonical digest of live stored policy matches shipped embedded YAML.
	shippedDigest, err := ShippedManifestSyncPolicyDigest()
	if err != nil {
		t.Fatalf("ShippedManifestSyncPolicyDigest: %v", err)
	}
	var liveVAP admissionv1.ValidatingAdmissionPolicy
	if err := admin.Get(ctx, types.NamespacedName{Name: TalosManifestSyncPolicyName}, &liveVAP); err != nil {
		t.Fatalf("get live VAP: %v", err)
	}
	liveDigest, err := CanonicalPolicySpecDigest(&liveVAP.Spec)
	if err != nil {
		t.Fatalf("CanonicalPolicySpecDigest(live): %v", err)
	}
	if liveDigest != shippedDigest {
		t.Fatalf("live stored policy digest %s != shipped digest %s", liveDigest, shippedDigest)
	}

	// Ensure ServiceAccounts exist and populate their UIDs.
	agentSA := &corev1.ServiceAccount{ObjectMeta: metav1.ObjectMeta{Name: "upgrader", Namespace: "agents"}}
	jitaCtrlSA := &corev1.ServiceAccount{ObjectMeta: metav1.ObjectMeta{Name: "jita-controller", Namespace: "jita-system"}}
	talosProvSA := &corev1.ServiceAccount{ObjectMeta: metav1.ObjectMeta{Name: "jita-talos-provider", Namespace: "jita-system"}}
	manifestSyncSA := &corev1.ServiceAccount{ObjectMeta: metav1.ObjectMeta{Name: TalosManifestSyncServiceAccountName, Namespace: TalosManifestSyncServiceAccountNamespace}}
	for _, sa := range []*corev1.ServiceAccount{agentSA, jitaCtrlSA, talosProvSA, manifestSyncSA} {
		if err := admin.Create(ctx, sa); apierrors.IsAlreadyExists(err) {
			if err := admin.Get(ctx, client.ObjectKeyFromObject(sa), sa); err != nil {
				t.Fatal(err)
			}
		} else if err != nil {
			t.Fatal(err)
		}
	}

	// Authenticate jita-controller and jita-talos-provider via REAL TokenRequest
	// JWTs so jita-controller can exercise its real impersonate RBAC on
	// jita-talos-manifest-sync and jita-talos-provider can exercise its real
	// serviceaccounts/token RBAC on jita-talos-manifest-sync!
	jitaCtrlRestCfg := mintTokenRestConfig(t, ctx, cfg, adminCS, "jita-system", "jita-controller")
	jitaCtrlClient, err := client.New(jitaCtrlRestCfg, client.Options{Scheme: scheme})
	if err != nil {
		t.Fatal(err)
	}
	talosProvRestCfg := mintTokenRestConfig(t, ctx, cfg, adminCS, "jita-system", "jita-talos-provider")
	talosProvClient, err := client.New(talosProvRestCfg, client.Options{Scheme: scheme})
	if err != nil {
		t.Fatal(err)
	}
	talosProvCS, err := kubernetes.NewForConfig(talosProvRestCfg)
	if err != nil {
		t.Fatal(err)
	}

	// Verify jita-talos-provider CAN mint a TokenRequest for
	// jita-system/jita-talos-manifest-sync and CANNOT mint one for jita-controller!
	syncRestCfg := mintTokenRestConfig(t, ctx, cfg, talosProvCS, TalosManifestSyncServiceAccountNamespace, TalosManifestSyncServiceAccountName)
	syncClient, err := client.New(syncRestCfg, client.Options{Scheme: scheme})
	if err != nil {
		t.Fatal(err)
	}
	exp600 := int64(600)
	if _, tokErr := talosProvCS.CoreV1().ServiceAccounts("jita-system").CreateToken(ctx, "jita-controller", &authenticationv1.TokenRequest{
		Spec: authenticationv1.TokenRequestSpec{ExpirationSeconds: &exp600},
	}, metav1.CreateOptions{}); !apierrors.IsForbidden(tokErr) {
		t.Fatalf("expected jita-talos-provider TokenRequest for jita-controller Forbidden, got %v", tokErr)
	}

	// Verify jita-controller CANNOT impersonate jita-talos-provider (only jita-talos-manifest-sync).
	badImpCfg := rest.CopyConfig(jitaCtrlRestCfg)
	badImpCfg.Impersonate = rest.ImpersonationConfig{UserName: "system:serviceaccount:jita-system:jita-talos-provider"}
	badImpClient, err := client.New(badImpCfg, client.Options{Scheme: scheme})
	if err != nil {
		t.Fatal(err)
	}
	if impErr := badImpClient.List(ctx, &corev1.ConfigMapList{}, client.InNamespace("jita-system")); !apierrors.IsForbidden(impErr) {
		t.Fatalf("expected jita-controller impersonation of jita-talos-provider Forbidden, got %v", impErr)
	}

	// Verify jita-talos-manifest-sync has ZERO standing write RBAC before binding.
	if err := syncClient.Create(ctx, &corev1.ConfigMap{
		ObjectMeta: metav1.ObjectMeta{Name: "coredns", Namespace: "kube-system"},
	}); !apierrors.IsForbidden(err) {
		t.Fatalf("expected jita-talos-manifest-sync standing kube-system write Forbidden, got %v", err)
	}

	impersonate := func(username, uid string, groups ...string) client.Client {
		c := rest.CopyConfig(cfg)
		c.Impersonate = rest.ImpersonationConfig{UserName: username, UID: uid, Groups: groups}
		cl, cErr := client.New(c, client.Options{Scheme: scheme})
		if cErr != nil {
			t.Fatal(cErr)
		}
		return cl
	}
	agentClient := impersonate("system:serviceaccount:agents:upgrader", string(agentSA.UID), "system:serviceaccounts", "system:serviceaccounts:agents")
	aliceClient := impersonate("alice", "")

	// Give agent create permission on TalosUpgrade & AccessRequest, and alice approval permission, for setup.
	if err := admin.Create(ctx, &rbacv1.RoleBinding{
		ObjectMeta: metav1.ObjectMeta{Name: "agent-tu", Namespace: "jita"},
		RoleRef:    rbacv1.RoleRef{APIGroup: rbacv1.GroupName, Kind: "Role", Name: "jita-talos-upgrade-requester"},
		Subjects:   []rbacv1.Subject{{Kind: rbacv1.ServiceAccountKind, Name: "upgrader", Namespace: "agents"}},
	}); err != nil {
		t.Fatal(err)
	}
	if err := admin.Create(ctx, &rbacv1.Role{
		ObjectMeta: metav1.ObjectMeta{Name: "test-ar-setup", Namespace: "jita"},
		Rules: []rbacv1.PolicyRule{
			{APIGroups: []string{"jita.axolotl.cloud"}, Resources: []string{"accessrequests", "accessrequests/status"}, Verbs: []string{"get", "create", "update", "patch"}},
		},
	}); err != nil {
		t.Fatal(err)
	}
	if err := admin.Create(ctx, &rbacv1.RoleBinding{
		ObjectMeta: metav1.ObjectMeta{Name: "test-ar-setup", Namespace: "jita"},
		RoleRef:    rbacv1.RoleRef{APIGroup: rbacv1.GroupName, Kind: "Role", Name: "test-ar-setup"},
		Subjects: []rbacv1.Subject{
			{Kind: rbacv1.ServiceAccountKind, Name: "upgrader", Namespace: "agents"},
			{Kind: rbacv1.UserKind, Name: "alice"},
		},
	}); err != nil {
		t.Fatal(err)
	}

	// Set up AccessCatalog and AccessProvider for talos UpgradeK8s.
	rawGrantCfg, err := json.Marshal(map[string]any{
		"mode":         "controller",
		"operation":    "UpgradeK8s",
		"endpoints":    map[string]string{"cp-1": "10.0.0.1:50000"},
		"maxMinorStep": 1,
	})
	if err != nil {
		t.Fatal(err)
	}
	ac := &v1alpha1.AccessCatalog{
		ObjectMeta: metav1.ObjectMeta{Name: v1alpha1.DefaultAccessCatalogName},
		Spec: v1alpha1.AccessCatalogSpec{
			Subjects: []v1alpha1.Subject{{
				Name:   "upgrader",
				Source: "kubernetes",
				When:   []v1alpha1.ClaimCondition{{Claim: "username", Values: []string{"system:serviceaccount:agents:upgrader"}}},
				Grants: []string{"talos-upgrade-k8s"},
			}},
			Approvers: []v1alpha1.Approver{{
				Name:     "alice",
				Source:   "kubernetes",
				When:     []v1alpha1.ClaimCondition{{Claim: "username", Values: []string{"alice"}}},
				Grants:   []string{"*"},
				Subjects: []string{"*"},
			}},
			Grants: []v1alpha1.CatalogGrant{{
				Name:            "talos-upgrade-k8s",
				Provider:        talosprovider.ProviderName,
				DefaultDuration: metav1.Duration{Duration: 30 * time.Minute},
				MaxDuration:     metav1.Duration{Duration: time.Hour},
				Target:          v1alpha1.TargetRequired,
				Config:          &apiextensionsv1.JSON{Raw: rawGrantCfg},
			}},
		},
	}
	if err := admin.Create(ctx, ac); err != nil {
		t.Fatal(err)
	}
	ap := &v1alpha1.AccessProvider{
		ObjectMeta: metav1.ObjectMeta{Name: talosprovider.ProviderName},
		Spec: v1alpha1.AccessProviderSpec{
			ServiceAccount: v1alpha1.ServiceAccountReference{Namespace: "jita-system", Name: "jita-talos-provider"},
			Target:         v1alpha1.AccessProviderTarget{Modes: []v1alpha1.TargetMode{v1alpha1.TargetRequired, v1alpha1.TargetNone}},
		},
	}
	if err := admin.Create(ctx, ap); err != nil {
		t.Fatal(err)
	}
	syncProviderAccepted := func() {
		t.Helper()
		var curAC v1alpha1.AccessCatalog
		if err := admin.Get(ctx, types.NamespacedName{Name: v1alpha1.DefaultAccessCatalogName}, &curAC); err != nil {
			t.Fatal(err)
		}
		var curAP v1alpha1.AccessProvider
		if err := admin.Get(ctx, types.NamespacedName{Name: talosprovider.ProviderName}, &curAP); err != nil {
			t.Fatal(err)
		}
		curAP.Status = v1alpha1.AccessProviderStatus{
			ObservedCatalogUID:        string(curAC.UID),
			ObservedCatalogGeneration: curAC.Generation,
			Grants: []v1alpha1.GrantValidationStatus{{
				Name:               "talos-upgrade-k8s",
				ObservedCatalogUID: string(curAC.UID),
				Conditions: []metav1.Condition{{
					Type:               "Accepted",
					Status:             metav1.ConditionTrue,
					ObservedGeneration: curAC.Generation,
					LastTransitionTime: metav1.Now(),
					Reason:             "Valid",
				}},
			}},
		}
		if err := admin.Status().Update(ctx, &curAP); err != nil {
			t.Fatal(err)
		}
	}
	syncProviderAccepted()
	setCatalogBindings(t, ctx, jitaCtrlClient, map[string]v1alpha1.AccessProviderBinding{
		talosprovider.ProviderName: {
			Username:    "system:serviceaccount:jita-system:jita-talos-provider",
			TargetModes: []v1alpha1.TargetMode{v1alpha1.TargetRequired, v1alpha1.TargetNone},
		},
	}, nil)

	// Create live TalosUpgrade (dryRun=false) and authorized AccessRequest.
	now := time.Now().UTC().Truncate(time.Second)
	tu := &v1alpha1.TalosUpgrade{
		ObjectMeta: metav1.ObjectMeta{Name: "k8s-sync-1", Namespace: "jita"},
		Spec: v1alpha1.TalosUpgradeSpec{
			Requester:    v1alpha1.ServiceAccountReference{Namespace: "agents", Name: "upgrader"},
			RequesterUID: string(agentSA.UID),
			Operation:    v1alpha1.TalosOperationUpgradeK8s,
			UpgradeK8s:   &v1alpha1.TalosUpgradeK8sSpec{ToVersion: "v1.34.0", DryRun: false},
		},
	}
	if err := agentClient.Create(ctx, tu); err != nil {
		t.Fatalf("create TalosUpgrade: %v", err)
	}
	parsedCfg, err := talosprovider.ParseConfig(ac.Spec.Grants[0])
	if err != nil {
		t.Fatal(err)
	}
	plan, err := talosprovider.ComputeUpgradePlan(tu, parsedCfg)
	if err != nil {
		t.Fatal(err)
	}

	ar := &v1alpha1.AccessRequest{
		ObjectMeta: metav1.ObjectMeta{Name: "ar-k8s-sync-1", Namespace: "jita"},
		Spec: v1alpha1.AccessRequestSpec{
			Requester:    v1alpha1.ServiceAccountReference{Namespace: "agents", Name: "upgrader"},
			RequesterUID: string(agentSA.UID),
			Subject:      subjectDetailsFor("upgrader", v1alpha1.ServiceAccountReference{Namespace: "agents", Name: "upgrader"}),
			Grant:        "talos-upgrade-k8s",
			Target:       talosprovider.FormatControllerTarget(tu.Name, tu.UID),
			Reason:       "upgrade k8s with manifest sync",
		},
	}
	if err := agentClient.Create(ctx, ar); err != nil {
		t.Fatalf("create AccessRequest: %v", err)
	}
	grantedAt := metav1.NewTime(now)
	expiresAt := metav1.NewTime(now.Add(30 * time.Minute))
	ar.Status.Phase = v1alpha1.PhasePending
	if err := talosProvClient.Status().Update(ctx, ar); err != nil {
		t.Fatalf("set Pending: %v", err)
	}
	ar.Status.Approvals = []v1alpha1.Approval{{
		By:         "kubernetes:alice",
		RecordedBy: "alice",
		At:         grantedAt,
		Entry:      "alice",
		PlanDigest: plan.Digest,
		Claims:     map[string]v1alpha1.ClaimRecord{"username": matchedClaim("alice")},
	}}
	if err := aliceClient.Status().Update(ctx, ar); err != nil {
		t.Fatalf("append approval: %v", err)
	}
	ar.Status.Phase = v1alpha1.PhaseApproved
	ar.Status.ApprovedAt = &grantedAt
	ar.Status.Provider = talosprovider.ProviderName
	if err := talosProvClient.Status().Update(ctx, ar); err != nil {
		t.Fatalf("set Approved: %v", err)
	}
	ar.Status.Phase = v1alpha1.PhaseGranted
	ar.Status.GrantRef = talosprovider.ControllerGrantRef(tu.Namespace, tu.Name, tu.UID)
	ar.Status.GrantedAt = &grantedAt
	ar.Status.ExpiresAt = &expiresAt
	if err := talosProvClient.Status().Update(ctx, ar); err != nil {
		t.Fatalf("set Granted: %v", err)
	}

	// Move TalosUpgrade to Running with manifestSync.phase = Active WITHOUT
	// DispatchedAt first to verify binder requires the dispatch fence!
	tu.Status = v1alpha1.TalosUpgradeStatus{
		Phase:                 v1alpha1.TalosUpgradePhaseRunning,
		AccessRequestName:     ar.Name,
		AccessRequestUID:      ar.UID,
		Grant:                 "talos-upgrade-k8s",
		ApprovedPlanDigest:    plan.Digest,
		ApprovedEndpoints:     plan.Endpoints,
		ApprovedEtcdEndpoints: plan.EtcdEndpoints,
		AuthorizedAt:          &grantedAt,
		ExpiresAt:             &expiresAt,
		ManifestSync: &v1alpha1.TalosManifestSyncStatus{
			Phase:     v1alpha1.TalosManifestSyncPhaseActive,
			StartedAt: &grantedAt,
		},
	}
	if err := talosProvClient.Status().Update(ctx, tu); err != nil {
		t.Fatalf("talos provider update status: %v", err)
	}

	// Verify jita-talosupgrade VAP enforces ownership separation AND immutability
	// on status.manifestSync.startedAt!
	{
		var cur v1alpha1.TalosUpgrade
		if err := admin.Get(ctx, client.ObjectKeyFromObject(tu), &cur); err != nil {
			t.Fatal(err)
		}
		badProv := cur.DeepCopy()
		badProv.Status.ManifestSyncBinding = &v1alpha1.TalosManifestSyncBindingStatus{
			State:  v1alpha1.TalosManifestSyncBindingBound,
			Reason: "Forged",
		}
		if err := talosProvClient.Status().Update(ctx, badProv); err == nil {
			t.Fatal("expected jita-talosupgrade VAP to forbid jita-talos-provider writing status.manifestSyncBinding")
		}
		badStart := cur.DeepCopy()
		later := metav1.NewTime(now.Add(5 * time.Minute))
		badStart.Status.ManifestSync.StartedAt = &later
		if err := talosProvClient.Status().Update(ctx, badStart); err == nil {
			t.Fatal("expected jita-talosupgrade VAP to forbid jita-talos-provider extending status.manifestSync.startedAt")
		}
		badCtrl := cur.DeepCopy()
		badCtrl.Status.Phase = v1alpha1.TalosUpgradePhaseSucceeded
		if err := jitaCtrlClient.Status().Update(ctx, badCtrl); err == nil {
			t.Fatal("expected jita-talosupgrade VAP to forbid jita-controller writing status.phase")
		}
	}

	fakeClock := now
	rec := events.NewFakeRecorder(32)
	arReconciler := &AccessRequestReconciler{
		Client:    jitaCtrlClient,
		APIReader: jitaCtrlClient,
		Namespace: "jita",
		Clock:     func() time.Time { return fakeClock },
	}
	binder := &TalosManifestSyncReconciler{
		Client:          jitaCtrlClient,
		APIReader:       jitaCtrlClient,
		RestConfig:      jitaCtrlRestCfg,
		GrantVerifier:   arReconciler,
		Recorder:        rec,
		Namespace:       "jita",
		Clock:           func() time.Time { return fakeClock },
		MaxSyncDuration: 15 * time.Minute,
	}

	bindingName := ManifestSyncBindingName(tu.UID)
	assertNoBindings := func(stage string) {
		t.Helper()
		var crb rbacv1.ClusterRoleBinding
		if err := admin.Get(ctx, types.NamespacedName{Name: bindingName}, &crb); !apierrors.IsNotFound(err) {
			t.Fatalf("%s: expected no ClusterRoleBinding %s, got err=%v", stage, bindingName, err)
		}
		var rb rbacv1.RoleBinding
		if err := admin.Get(ctx, types.NamespacedName{Namespace: TalosManifestSyncNamespace, Name: bindingName}, &rb); !apierrors.IsNotFound(err) {
			t.Fatalf("%s: expected no RoleBinding %s/%s, got err=%v", stage, TalosManifestSyncNamespace, bindingName, err)
		}
	}
	assertRefused := func(stage, wantReason string) {
		t.Helper()
		if _, err := binder.Reconcile(ctx, ctrl.Request{NamespacedName: client.ObjectKeyFromObject(tu)}); err != nil {
			t.Fatalf("%s: Reconcile returned unexpected error: %v", stage, err)
		}
		assertNoBindings(stage)
		var got v1alpha1.TalosUpgrade
		if err := admin.Get(ctx, client.ObjectKeyFromObject(tu), &got); err != nil {
			t.Fatal(err)
		}
		if got.Status.ManifestSyncBinding == nil || got.Status.ManifestSyncBinding.State != v1alpha1.TalosManifestSyncBindingRefused || got.Status.ManifestSyncBinding.Reason != wantReason {
			t.Fatalf("%s: expected Refused/%s, got %+v", stage, wantReason, got.Status.ManifestSyncBinding)
		}
	}

	// 0. Refusal when dispatch fence (Nodes[0].DispatchedAt) is missing.
	assertRefused("missing dispatch fence", ReasonManifestSyncMissingFence)

	// Persist dispatch fence on Nodes[0].
	var fencedTU v1alpha1.TalosUpgrade
	if err := talosProvClient.Get(ctx, client.ObjectKeyFromObject(tu), &fencedTU); err != nil {
		t.Fatal(err)
	}
	fencedBase := fencedTU.DeepCopy()
	fencedTU.Status.Nodes = []v1alpha1.TalosUpgradeNodeStatus{{
		Name:         "cp-1",
		Endpoint:     "10.0.0.1:50000",
		Phase:        v1alpha1.TalosNodePhaseUpgrading,
		DispatchedAt: &grantedAt,
	}}
	if err := talosProvClient.Status().Patch(ctx, &fencedTU, client.MergeFrom(fencedBase)); err != nil {
		t.Fatalf("patch dispatch fence: %v", err)
	}

	// 1. Refusal when ValidatingAdmissionPolicy is missing.
	if err := admin.Delete(ctx, &msVAP); err != nil {
		t.Fatal(err)
	}
	assertRefused("missing VAP", ReasonManifestSyncPolicyMissing)

	// Recreate VAP, then test missing binding.
	recreateVAP := func(spec admissionv1.ValidatingAdmissionPolicySpec) {
		t.Helper()
		obj := &admissionv1.ValidatingAdmissionPolicy{
			ObjectMeta: metav1.ObjectMeta{Name: TalosManifestSyncPolicyName},
			Spec:       spec,
		}
		if err := admin.Delete(ctx, obj); err != nil && !apierrors.IsNotFound(err) {
			t.Fatal(err)
		}
		if err := admin.Create(ctx, obj); err != nil {
			t.Fatal(err)
		}
	}
	recreateVAP(liveVAP.Spec)

	if err := admin.Delete(ctx, &msVAPB); err != nil {
		t.Fatal(err)
	}
	assertRefused("missing VAPB", ReasonManifestSyncPolicyBindingMissing)

	// 2. Refusal when VAPB is in non-Deny (Warn-only) mode.
	warnBinding := &admissionv1.ValidatingAdmissionPolicyBinding{
		ObjectMeta: metav1.ObjectMeta{Name: TalosManifestSyncPolicyName},
		Spec: admissionv1.ValidatingAdmissionPolicyBindingSpec{
			PolicyName:        TalosManifestSyncPolicyName,
			ValidationActions: []admissionv1.ValidationAction{admissionv1.Warn},
		},
	}
	if err := admin.Create(ctx, warnBinding); err != nil {
		t.Fatal(err)
	}
	assertRefused("Warn-only VAPB", ReasonManifestSyncPolicyNotEnforcing)

	// 3. Refusal when VAPB narrows matchResources.
	warnBinding.Spec.ValidationActions = []admissionv1.ValidationAction{admissionv1.Deny}
	warnBinding.Spec.MatchResources = &admissionv1.MatchResources{
		NamespaceSelector: &metav1.LabelSelector{MatchLabels: map[string]string{"only": "nonexistent"}},
	}
	if err := admin.Update(ctx, warnBinding); err != nil {
		t.Fatal(err)
	}
	assertRefused("narrowed VAPB", ReasonManifestSyncPolicyBindingInvalid)

	// Restore valid Deny VAPB.
	warnBinding.Spec.MatchResources = nil
	if err := admin.Update(ctx, warnBinding); err != nil {
		t.Fatal(err)
	}

	// 4. Refusal when VAP spec has been modified/weakened.
	weakSpec := liveVAP.Spec.DeepCopy()
	weakSpec.Validations = weakSpec.Validations[:1]
	recreateVAP(*weakSpec)
	assertRefused("tampered VAP spec", ReasonManifestSyncPolicyMismatch)

	// Restore exact shipped VAP.
	recreateVAP(liveVAP.Spec)

	// 5. Refusal + rollback when effective dryRun enforcement probe fails
	// (simulating stale apiserver admission informer not yet enforcing Deny).
	binder.EnforcementProbeClient = admitAllProbeClient{}
	assertRefused("enforcement probe admitted", ReasonManifestSyncPolicyNotEnforcing)
	binder.EnforcementProbeClient = nil

	// 6. Prove binder IGNORES AccessProvider/talos.spec.serviceAccount changes
	// and ALWAYS binds ONLY to fixed jita-system/jita-talos-manifest-sync!
	var curAP v1alpha1.AccessProvider
	if err := admin.Get(ctx, types.NamespacedName{Name: talosprovider.ProviderName}, &curAP); err != nil {
		t.Fatal(err)
	}
	curAP.Spec.ServiceAccount = v1alpha1.ServiceAccountReference{Namespace: "agents", Name: "upgrader"}
	if err := admin.Update(ctx, &curAP); err != nil {
		t.Fatal(err)
	}

	// Now Reconcile succeeds with real impersonated dryRun enforcement probes!
	// Wait briefly if kube-apiserver's VAP informer is still catching up after
	// recreateVAP above (during which binder safely refuses and rolls back).
	var res ctrl.Result
	bindReadyDeadline := time.Now().Add(5 * time.Second)
	for {
		res, err = binder.Reconcile(ctx, ctrl.Request{NamespacedName: client.ObjectKeyFromObject(tu)})
		if err != nil {
			t.Fatalf("expected successful bind with shipped policy + live enforcement probes, got %v", err)
		}
		if res.RequeueAfter > 0 {
			break
		}
		var checkTU v1alpha1.TalosUpgrade
		if gErr := admin.Get(ctx, client.ObjectKeyFromObject(tu), &checkTU); gErr != nil {
			t.Fatal(gErr)
		}
		if checkTU.Status.ManifestSyncBinding != nil &&
			checkTU.Status.ManifestSyncBinding.Reason == ReasonManifestSyncPolicyNotEnforcing &&
			time.Now().Before(bindReadyDeadline) {
			assertNoBindings("rolled back while recreated VAP informer warming")
			time.Sleep(50 * time.Millisecond)
			continue
		}
		t.Fatalf("expected positive RequeueAfter while bound, got %+v (status=%+v)", res, checkTU.Status.ManifestSyncBinding)
	}
	var gotCRB rbacv1.ClusterRoleBinding
	if err := admin.Get(ctx, types.NamespacedName{Name: bindingName}, &gotCRB); err != nil {
		t.Fatalf("expected ClusterRoleBinding created: %v", err)
	}
	if len(gotCRB.Subjects) != 1 || gotCRB.Subjects[0].Namespace != TalosManifestSyncServiceAccountNamespace || gotCRB.Subjects[0].Name != TalosManifestSyncServiceAccountName {
		t.Fatalf("expected CRB bound strictly to fixed %s/%s, got %+v", TalosManifestSyncServiceAccountNamespace, TalosManifestSyncServiceAccountName, gotCRB.Subjects)
	}
	if gotCRB.Annotations[AnnotationManifestSyncExpiresAt] == "" {
		t.Fatal("expected CRB to carry latched expires-at annotation")
	}
	var gotRB rbacv1.RoleBinding
	if err := admin.Get(ctx, types.NamespacedName{Namespace: TalosManifestSyncNamespace, Name: bindingName}, &gotRB); err != nil {
		t.Fatalf("expected kube-system RoleBinding created: %v", err)
	}
	if len(gotRB.Subjects) != 1 || gotRB.Subjects[0].Namespace != TalosManifestSyncServiceAccountNamespace || gotRB.Subjects[0].Name != TalosManifestSyncServiceAccountName {
		t.Fatalf("expected RB bound strictly to fixed %s/%s, got %+v", TalosManifestSyncServiceAccountNamespace, TalosManifestSyncServiceAccountName, gotRB.Subjects)
	}
	var boundTU v1alpha1.TalosUpgrade
	if err := admin.Get(ctx, client.ObjectKeyFromObject(tu), &boundTU); err != nil {
		t.Fatal(err)
	}
	if boundTU.Status.ManifestSyncBinding == nil || boundTU.Status.ManifestSyncBinding.State != v1alpha1.TalosManifestSyncBindingBound || boundTU.Status.ManifestSyncBinding.ExpiresAt == nil {
		t.Fatalf("expected status.manifestSyncBinding Bound with latched ExpiresAt, got %+v", boundTU.Status.ManifestSyncBinding)
	}
	latchedExp := *boundTU.Status.ManifestSyncBinding.ExpiresAt

	// Verify jita-talosupgrade VAP prevents jita-controller from extending latched expiresAt.
	{
		extBase := boundTU.DeepCopy()
		extTU := boundTU.DeepCopy()
		laterExp := metav1.NewTime(latchedExp.Add(10 * time.Minute))
		extTU.Status.ManifestSyncBinding.ExpiresAt = &laterExp
		if err := jitaCtrlClient.Status().Patch(ctx, extTU, client.MergeFrom(extBase)); err == nil {
			t.Fatal("expected jita-talosupgrade VAP to forbid extending latched status.manifestSyncBinding.expiresAt")
		}
	}

	// Restore AccessProvider SA for subsequent checks.
	curAP.Spec.ServiceAccount = v1alpha1.ServiceAccountReference{Namespace: "jita-system", Name: "jita-talos-provider"}
	if err := admin.Update(ctx, &curAP); err != nil {
		t.Fatal(err)
	}

	// 7. While transient bindings exist, verify REAL kube-apiserver RBAC + VAP
	// enforcement against jita-talos-manifest-sync (via real TokenRequest JWT)!
	requireRBACDenied := func(desc string, fn func() error) {
		t.Helper()
		err := fn()
		if err == nil {
			t.Fatalf("%s: expected RBAC Forbidden, got nil", desc)
		}
		if !apierrors.IsForbidden(err) {
			t.Fatalf("%s: expected RBAC Forbidden, got %v", desc, err)
		}
	}
	requireVAPDenied := func(desc, wantSubstr string, fn func() error) {
		t.Helper()
		err := fn()
		if err == nil {
			t.Fatalf("%s: expected VAP denial, got nil", desc)
		}
		if !strings.Contains(err.Error(), TalosManifestSyncPolicyName) || !strings.Contains(err.Error(), wantSubstr) {
			t.Fatalf("%s: expected %s denial containing %q, got %v", desc, TalosManifestSyncPolicyName, wantSubstr, err)
		}
	}

	// Denied by RBAC: creating a RoleBinding in jita or writing boot-lineage ConfigMap in jita-system.
	requireRBACDenied("sync SA create RoleBinding in jita", func() error {
		return syncClient.Create(ctx, &rbacv1.RoleBinding{
			ObjectMeta: metav1.ObjectMeta{Name: "persist-coredns", Namespace: "jita"},
			RoleRef:    rbacv1.RoleRef{APIGroup: rbacv1.GroupName, Kind: "ClusterRole", Name: "system:coredns"},
			Subjects:   []rbacv1.Subject{{Kind: rbacv1.ServiceAccountKind, Name: "upgrader", Namespace: "agents"}},
		})
	})
	requireRBACDenied("sync SA write jita-system/jita-talos-boot-lineage", func() error {
		return syncClient.Create(ctx, &corev1.ConfigMap{
			ObjectMeta: metav1.ObjectMeta{Name: "jita-talos-boot-lineage", Namespace: "jita-system"},
		})
	})
	requireRBACDenied("sync SA create Pod in kube-system", func() error {
		return syncClient.Create(ctx, &corev1.Pod{
			ObjectMeta: metav1.ObjectMeta{Name: "evil-pod", Namespace: "kube-system"},
			Spec:       corev1.PodSpec{Containers: []corev1.Container{{Name: "c", Image: "registry.k8s.io/coredns/coredns:v1.12.1"}}},
		})
	})
	requireRBACDenied("sync SA create Secret in kube-system", func() error {
		return syncClient.Create(ctx, &corev1.Secret{
			ObjectMeta: metav1.ObjectMeta{Name: "bootstrap-token-abcdef", Namespace: "kube-system"},
			Type:       corev1.SecretType("bootstrap.kubernetes.io/token"),
			StringData: map[string]string{"token-id": "abcdef"},
		})
	})

	// Independent VAP negative probes (each mutates ONE attribute and asserts
	// the exact corresponding validation message!).
	requireVAPDenied("privileged-only Deployment/coredns", "must not run privileged", func() error {
		d := realTalos1109CoreDNSDeployment()
		priv := true
		d.Spec.Template.Spec.Containers[0].SecurityContext.Privileged = &priv
		d.Spec.Template.Spec.Containers[0].SecurityContext.AllowPrivilegeEscalation = nil
		return syncClient.Create(ctx, d)
	})
	requireVAPDenied("allowPrivilegeEscalation-only Deployment/coredns", "disable privilege escalation", func() error {
		d := realTalos1109CoreDNSDeployment()
		ape := true
		d.Spec.Template.Spec.Containers[0].SecurityContext.AllowPrivilegeEscalation = &ape
		return syncClient.Create(ctx, d)
	})
	requireVAPDenied("hostPath-only Deployment/coredns", "without hostPath or secret volumes", func() error {
		d := realTalos1109CoreDNSDeployment()
		d.Spec.Template.Spec.Volumes = append(d.Spec.Template.Spec.Volumes, corev1.Volume{
			Name:         "host-root",
			VolumeSource: corev1.VolumeSource{HostPath: &corev1.HostPathVolumeSource{Path: "/"}},
		})
		return syncClient.Create(ctx, d)
	})
	requireVAPDenied("unlisted Deployment name", "Deployment kube-system/coredns", func() error {
		d := realTalos1109CoreDNSDeployment()
		d.Name = "other-deployment"
		return syncClient.Create(ctx, d)
	})
	requireVAPDenied("wrong image Deployment/coredns", "registry.k8s.io/coredns", func() error {
		d := realTalos1109CoreDNSDeployment()
		d.Spec.Template.Spec.Containers[0].Image = "ghcr.io/evil/coredns:v1.12.1"
		return syncClient.Create(ctx, d)
	})
	requireVAPDenied("extra capability NET_ADMIN", "at most NET_BIND_SERVICE", func() error {
		d := realTalos1109CoreDNSDeployment()
		d.Spec.Template.Spec.Containers[0].SecurityContext.Capabilities.Add = []corev1.Capability{"NET_BIND_SERVICE", "NET_ADMIN"}
		return syncClient.Create(ctx, d)
	})
	requireVAPDenied("hostNetwork-only Deployment/coredns", "no host namespaces", func() error {
		d := realTalos1109CoreDNSDeployment()
		d.Spec.Template.Spec.HostNetwork = true
		return syncClient.Create(ctx, d)
	})
	requireVAPDenied("wrong serviceAccountName Deployment/coredns", "ServiceAccount coredns", func() error {
		d := realTalos1109CoreDNSDeployment()
		d.Spec.Template.Spec.ServiceAccountName = "default"
		return syncClient.Create(ctx, d)
	})
	requireVAPDenied("ownerReferences on CREATE", "ownerReferences", func() error {
		return syncClient.Create(ctx, &corev1.ConfigMap{
			ObjectMeta: metav1.ObjectMeta{
				Name:      "coredns",
				Namespace: "kube-system",
				OwnerReferences: []metav1.OwnerReference{{
					APIVersion: "v1",
					Kind:       "ConfigMap",
					Name:       "dangling-owner",
					UID:        "00000000-0000-0000-0000-000000000001",
				}},
			},
		})
	})

	// Exact RBAC pinning negatives (subset, duplicate, resourceNames, wrong subject).
	requireVAPDenied("ClusterRole/system:coredns subset rules", "exact Talos system:coredns", func() error {
		return syncClient.Create(ctx, &rbacv1.ClusterRole{
			ObjectMeta: metav1.ObjectMeta{Name: "system:coredns"},
			Rules:      []rbacv1.PolicyRule{{APIGroups: []string{""}, Resources: []string{"services"}, Verbs: []string{"list"}}},
		})
	})
	requireVAPDenied("ClusterRole/system:coredns with resourceNames", "exact Talos system:coredns", func() error {
		return syncClient.Create(ctx, &rbacv1.ClusterRole{
			ObjectMeta: metav1.ObjectMeta{Name: "system:coredns"},
			Rules: []rbacv1.PolicyRule{
				{APIGroups: []string{""}, Resources: []string{"endpoints", "services", "pods", "namespaces"}, ResourceNames: []string{"only-one"}, Verbs: []string{"list", "watch"}},
				{APIGroups: []string{"discovery.k8s.io"}, Resources: []string{"endpointslices"}, Verbs: []string{"list", "watch"}},
			},
		})
	})
	requireVAPDenied("ClusterRoleBinding/system-bootstrap-node-bootstrapper missing second group", "exact Talos bootstrap binding", func() error {
		return syncClient.Create(ctx, &rbacv1.ClusterRoleBinding{
			ObjectMeta: metav1.ObjectMeta{Name: "system-bootstrap-node-bootstrapper"},
			RoleRef:    rbacv1.RoleRef{APIGroup: rbacv1.GroupName, Kind: "ClusterRole", Name: "system:node-bootstrapper"},
			Subjects:   []rbacv1.Subject{{Kind: rbacv1.GroupKind, APIGroup: rbacv1.GroupName, Name: "system:nodes"}},
		})
	})
	requireVAPDenied("ClusterRoleBinding/system-bootstrap-node-bootstrapper duplicate group", "exact Talos bootstrap binding", func() error {
		return syncClient.Create(ctx, &rbacv1.ClusterRoleBinding{
			ObjectMeta: metav1.ObjectMeta{Name: "system-bootstrap-node-bootstrapper"},
			RoleRef:    rbacv1.RoleRef{APIGroup: rbacv1.GroupName, Kind: "ClusterRole", Name: "system:node-bootstrapper"},
			Subjects: []rbacv1.Subject{
				{Kind: rbacv1.GroupKind, APIGroup: rbacv1.GroupName, Name: "system:nodes"},
				{Kind: rbacv1.GroupKind, APIGroup: rbacv1.GroupName, Name: "system:nodes"},
			},
		})
	})
	requireVAPDenied("ClusterRoleBinding with different subjects", "exact Talos bootstrap binding", func() error {
		return syncClient.Create(ctx, &rbacv1.ClusterRoleBinding{
			ObjectMeta: metav1.ObjectMeta{Name: "system-bootstrap-node-bootstrapper"},
			RoleRef:    rbacv1.RoleRef{APIGroup: rbacv1.GroupName, Kind: "ClusterRole", Name: "system:node-bootstrapper"},
			Subjects:   []rbacv1.Subject{{Kind: rbacv1.ServiceAccountKind, Name: "jita-talos-provider", Namespace: "jita-system"}},
		})
	})
	requireVAPDenied("unlisted ClusterRoleBinding", "exact Talos bootstrap binding", func() error {
		return syncClient.Create(ctx, &rbacv1.ClusterRoleBinding{
			ObjectMeta: metav1.ObjectMeta{Name: "evil-crb"},
			RoleRef:    rbacv1.RoleRef{APIGroup: rbacv1.GroupName, Kind: "ClusterRole", Name: "system:node-bootstrapper"},
			Subjects:   []rbacv1.Subject{{Kind: rbacv1.GroupKind, APIGroup: rbacv1.GroupName, Name: "system:nodes"}},
		})
	})

	// Admitted: ALL 10 REAL CAPTURED Talos 1.10.9 objects from testdata/coredns-1.10.9!
	for _, obj := range loadCapturedTalos1109Objects(t) {
		if err := syncClient.Create(ctx, obj); err != nil {
			t.Fatalf("expected captured Talos 1.10.9 %s %s/%s to be admitted, got %v", obj.GetKind(), obj.GetNamespace(), obj.GetName(), err)
		}
	}

	// Also verify order-independence on ClusterRole/system:coredns and
	// ClusterRoleBinding/system-bootstrap-node-bootstrapper UPDATE, plus
	// Talos 1.14 system:talos-nodes & SSA inventory ConfigMap!
	{
		var cr rbacv1.ClusterRole
		if err := admin.Get(ctx, types.NamespacedName{Name: "system:coredns"}, &cr); err != nil {
			t.Fatal(err)
		}
		cr.Rules = []rbacv1.PolicyRule{
			{APIGroups: []string{"discovery.k8s.io"}, Resources: []string{"endpointslices"}, Verbs: []string{"watch", "list"}},
			{APIGroups: []string{""}, Resources: []string{"namespaces", "pods", "services", "endpoints"}, Verbs: []string{"watch", "list"}},
		}
		if err := syncClient.Update(ctx, &cr); err != nil {
			t.Fatalf("expected reordered ClusterRole/system:coredns admitted, got %v", err)
		}

		var crb rbacv1.ClusterRoleBinding
		if err := admin.Get(ctx, types.NamespacedName{Name: "system-bootstrap-node-bootstrapper"}, &crb); err != nil {
			t.Fatal(err)
		}
		crb.Subjects = []rbacv1.Subject{
			{Kind: rbacv1.GroupKind, APIGroup: rbacv1.GroupName, Name: "system:nodes"},
			{Kind: rbacv1.GroupKind, APIGroup: rbacv1.GroupName, Name: "system:bootstrappers:nodes"},
		}
		if err := syncClient.Update(ctx, &crb); err != nil {
			t.Fatalf("expected reordered ClusterRoleBinding/system-bootstrap-node-bootstrapper admitted, got %v", err)
		}
	}
	for _, obj := range []client.Object{
		&corev1.ConfigMap{ObjectMeta: metav1.ObjectMeta{Name: "talos-bootstrap-manifests-inventory", Namespace: "kube-system"}},
		&rbacv1.ClusterRole{
			ObjectMeta: metav1.ObjectMeta{Name: "system:talos-nodes"},
			Rules:      []rbacv1.PolicyRule{{APIGroups: []string{"discovery.k8s.io"}, Resources: []string{"endpointslices"}, Verbs: []string{"watch", "get", "list"}}},
		},
		&rbacv1.ClusterRoleBinding{
			ObjectMeta: metav1.ObjectMeta{Name: "system:talos-nodes"},
			RoleRef:    rbacv1.RoleRef{APIGroup: rbacv1.GroupName, Kind: "ClusterRole", Name: "system:talos-nodes"},
			Subjects:   []rbacv1.Subject{{Kind: rbacv1.GroupKind, APIGroup: rbacv1.GroupName, Name: "system:nodes"}},
		},
	} {
		if err := syncClient.Create(ctx, obj); err != nil {
			t.Fatalf("expected %T %s/%s admitted, got %v", obj, obj.GetNamespace(), obj.GetName(), err)
		}
	}

	// While transient bindings are LIVE AND system:coredns / system:talos-nodes
	// exist, verify jita-talos-provider (with its FULL shipped RBAC including
	// RoleBinding create in jita!) STILL CANNOT bind either ClusterRole in jita!
	for _, roleName := range []string{"system:coredns", "system:talos-nodes"} {
		requireRBACDenied("jita-talos-provider bind "+roleName+" in jita while sync active", func() error {
			return talosProvClient.Create(ctx, &rbacv1.RoleBinding{
				ObjectMeta: metav1.ObjectMeta{Name: "escalation-attempt-" + strings.ReplaceAll(roleName, ":", "-"), Namespace: "jita"},
				RoleRef:    rbacv1.RoleRef{APIGroup: rbacv1.GroupName, Kind: "ClusterRole", Name: roleName},
				Subjects:   []rbacv1.Subject{{Kind: rbacv1.ServiceAccountKind, Name: "upgrader", Namespace: "agents"}},
			})
		})
	}

	// Denied by VAP: adding ownerReferences on UPDATE of an existing object (indirect GC deletion).
	requireVAPDenied("add ownerReferences on UPDATE ConfigMap/coredns", "ownerReferences", func() error {
		var cm corev1.ConfigMap
		if err := admin.Get(ctx, types.NamespacedName{Namespace: "kube-system", Name: "coredns"}, &cm); err != nil {
			return err
		}
		cm.OwnerReferences = []metav1.OwnerReference{{
			APIVersion: "v1",
			Kind:       "ConfigMap",
			Name:       "dangling-owner",
			UID:        "00000000-0000-0000-0000-000000000002",
		}}
		return syncClient.Update(ctx, &cm)
	})

	// Denied: deleting Deployment/coredns even while bound.
	requireRBACDenied("delete Deployment/coredns", func() error {
		return syncClient.Delete(ctx, &appsv1.Deployment{ObjectMeta: metav1.ObjectMeta{Name: "coredns", Namespace: "kube-system"}})
	})

	// 8. Positive verification lost (pending catalog acceptance) MUST withdraw
	// existing live bindings immediately!
	var curAC v1alpha1.AccessCatalog
	if err := admin.Get(ctx, types.NamespacedName{Name: v1alpha1.DefaultAccessCatalogName}, &curAC); err != nil {
		t.Fatal(err)
	}
	curAC.Spec.Grants[0].MaxDuration = metav1.Duration{Duration: 2 * time.Hour}
	if err := admin.Update(ctx, &curAC); err != nil {
		t.Fatal(err)
	}
	resPending, err := binder.Reconcile(ctx, ctrl.Request{NamespacedName: client.ObjectKeyFromObject(tu)})
	if err != nil {
		t.Fatalf("reconcile while awaiting catalog validation: %v", err)
	}
	if resPending.RequeueAfter <= 0 {
		t.Fatalf("expected requeue while awaiting catalog validation, got %+v", resPending)
	}
	assertNoBindings("when positive verification is pending (AwaitingValidation)")

	// Restore catalog acceptance -> re-binds with the SAME latched ExpiresAt!
	syncProviderAccepted()
	fakeClock = now.Add(2 * time.Minute)
	if _, err := binder.Reconcile(ctx, ctrl.Request{NamespacedName: client.ObjectKeyFromObject(tu)}); err != nil {
		t.Fatalf("re-bind after catalog re-accepted: %v", err)
	}
	if err := admin.Get(ctx, client.ObjectKeyFromObject(tu), &boundTU); err != nil {
		t.Fatal(err)
	}
	if boundTU.Status.ManifestSyncBinding == nil || boundTU.Status.ManifestSyncBinding.ExpiresAt == nil || !boundTU.Status.ManifestSyncBinding.ExpiresAt.Equal(&latchedExp) {
		t.Fatalf("expected latched ExpiresAt %v preserved (not extended), got %+v", latchedExp, boundTU.Status.ManifestSyncBinding)
	}

	// 9. Expiry cleanup: advancing clock past latched deadline revokes both
	// bindings by name FIRST and transitions to irreversible Revoked.
	fakeClock = now.Add(16 * time.Minute)
	if _, err := binder.Reconcile(ctx, ctrl.Request{NamespacedName: client.ObjectKeyFromObject(tu)}); err != nil {
		t.Fatalf("reconcile after expiry: %v", err)
	}
	assertNoBindings("after latched deadline expiry")
	var expTU v1alpha1.TalosUpgrade
	if err := admin.Get(ctx, client.ObjectKeyFromObject(tu), &expTU); err != nil {
		t.Fatal(err)
	}
	if expTU.Status.ManifestSyncBinding == nil ||
		expTU.Status.ManifestSyncBinding.State != v1alpha1.TalosManifestSyncBindingRevoked ||
		expTU.Status.ManifestSyncBinding.Reason != ReasonManifestSyncExpired {
		t.Fatalf("expected Revoked/ManifestSyncExpired after timeout, got %+v", expTU.Status.ManifestSyncBinding)
	}

	// One attempt per upgrade: even if clock were earlier, a Revoked upgrade
	// NEVER gets bindings recreated!
	fakeClock = now.Add(1 * time.Minute)
	if _, err := binder.Reconcile(ctx, ctrl.Request{NamespacedName: client.ObjectKeyFromObject(tu)}); err != nil {
		t.Fatal(err)
	}
	assertNoBindings("revoked upgrade must never reopen bindings")

	// Confirm provider cannot reopen manifestSync after moving to Failed.
	{
		var curTU v1alpha1.TalosUpgrade
		if err := admin.Get(ctx, client.ObjectKeyFromObject(tu), &curTU); err != nil {
			t.Fatal(err)
		}
		base := curTU.DeepCopy()
		doneAt := metav1.NewTime(now.Add(16 * time.Minute))
		curTU.Status.ManifestSync.Phase = v1alpha1.TalosManifestSyncPhaseFailed
		curTU.Status.ManifestSync.CompletedAt = &doneAt
		if err := talosProvClient.Status().Patch(ctx, &curTU, client.MergeFrom(base)); err != nil {
			t.Fatalf("patch manifestSync Failed: %v", err)
		}
		reopenBase := curTU.DeepCopy()
		curTU.Status.ManifestSync.Phase = v1alpha1.TalosManifestSyncPhaseActive
		if err := talosProvClient.Status().Patch(ctx, &curTU, client.MergeFrom(reopenBase)); err == nil {
			t.Fatal("expected jita-talosupgrade VAP to forbid reopening manifestSync from Failed to Active")
		}
	}

	// Confirm standing write access is gone after bindings are removed.
	requireRBACDenied("sync SA update ConfigMap/coredns after revocation", func() error {
		var cm corev1.ConfigMap
		if err := admin.Get(ctx, types.NamespacedName{Namespace: "kube-system", Name: "coredns"}, &cm); err != nil {
			return err
		}
		cm.Data["Corefile"] = "modified"
		return syncClient.Update(ctx, &cm)
	})

	// 10. Startup sweep: orphaned bindings (deleted upgrade + expired annotation)
	// are removed without invoking Reconcile.
	orphanCRB := &rbacv1.ClusterRoleBinding{
		ObjectMeta: metav1.ObjectMeta{
			Name:        "jita-talos-sync-deadbeef",
			Labels:      manifestSyncBindingLabels(&v1alpha1.TalosUpgrade{ObjectMeta: metav1.ObjectMeta{Name: "deleted-tu", Namespace: "jita", UID: "orphan-uid"}}, ar),
			Annotations: manifestSyncBindingAnnotations(ar, now.Add(-1*time.Minute)),
		},
		RoleRef:  rbacv1.RoleRef{APIGroup: rbacv1.GroupName, Kind: "ClusterRole", Name: TalosManifestSyncClusterRoleName},
		Subjects: []rbacv1.Subject{{Kind: rbacv1.ServiceAccountKind, Name: TalosManifestSyncServiceAccountName, Namespace: TalosManifestSyncServiceAccountNamespace}},
	}
	orphanRB := &rbacv1.RoleBinding{
		ObjectMeta: metav1.ObjectMeta{
			Name:        "jita-talos-sync-deadbeef",
			Namespace:   "kube-system",
			Labels:      manifestSyncBindingLabels(&v1alpha1.TalosUpgrade{ObjectMeta: metav1.ObjectMeta{Name: "deleted-tu", Namespace: "jita", UID: "orphan-uid"}}, ar),
			Annotations: manifestSyncBindingAnnotations(ar, now.Add(-1*time.Minute)),
		},
		RoleRef:  rbacv1.RoleRef{APIGroup: rbacv1.GroupName, Kind: "ClusterRole", Name: TalosManifestSyncKubeSystemRoleName},
		Subjects: []rbacv1.Subject{{Kind: rbacv1.ServiceAccountKind, Name: TalosManifestSyncServiceAccountName, Namespace: TalosManifestSyncServiceAccountNamespace}},
	}
	if err := admin.Create(ctx, orphanCRB); err != nil {
		t.Fatal(err)
	}
	if err := admin.Create(ctx, orphanRB); err != nil {
		t.Fatal(err)
	}
	if err := binder.SweepOrphanBindings(ctx); err != nil {
		t.Fatalf("SweepOrphanBindings: %v", err)
	}
	if err := admin.Get(ctx, types.NamespacedName{Name: orphanCRB.Name}, &gotCRB); !apierrors.IsNotFound(err) {
		t.Fatalf("expected orphan CRB swept, got err=%v", err)
	}
	if err := admin.Get(ctx, types.NamespacedName{Namespace: "kube-system", Name: orphanRB.Name}, &gotRB); !apierrors.IsNotFound(err) {
		t.Fatalf("expected orphan RB swept, got err=%v", err)
	}

	// Verify at least one policy-refusal warning event was recorded.
	foundPolicyEvent := false
	for len(rec.Events) > 0 {
		ev := <-rec.Events
		if strings.Contains(ev, ReasonManifestSyncPolicyMissing) || strings.Contains(ev, ReasonManifestSyncPolicyMismatch) {
			foundPolicyEvent = true
		}
	}
	if !foundPolicyEvent {
		t.Fatal("expected Warning event recorded for manifest-sync policy refusal")
	}
}

func TestTalosManifestSyncManagerPolicyWatchRevocationEnvtest(t *testing.T) {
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
		CRDDirectoryPaths: []string{filepath.Join("..", "..", "deploy", "crd", "bases")},
	}
	cfg, err := env.Start()
	if err != nil {
		t.Fatalf("start envtest: %v", err)
	}
	t.Cleanup(func() { _ = env.Stop() })

	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)

	admin, err := client.New(cfg, client.Options{Scheme: scheme})
	if err != nil {
		t.Fatal(err)
	}
	adminCS, err := kubernetes.NewForConfig(cfg)
	if err != nil {
		t.Fatal(err)
	}
	for _, ns := range []string{"jita", "jita-system", "agents"} {
		if err := admin.Create(ctx, &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: ns}}); err != nil {
			t.Fatal(err)
		}
	}

	deployRoot := filepath.Join("..", "..", "deploy")
	applyPolicies(t, ctx, admin)
	var tuVAP, msVAP admissionv1.ValidatingAdmissionPolicy
	var tuVAPB, msVAPB admissionv1.ValidatingAdmissionPolicyBinding
	applyManifestYAML(t, ctx, admin, filepath.Join(deployRoot, "providers", "talos", "validatingadmissionpolicy.yaml"),
		&tuVAP, &tuVAPB, &msVAP, &msVAPB)
	applyAllManifestYAML(t, ctx, admin, filepath.Join(deployRoot, "rbac", "controller_rbac.yaml"))
	applyAllManifestYAML(t, ctx, admin, filepath.Join(deployRoot, "providers", "talos", "serviceaccount.yaml"))
	applyAllManifestYAML(t, ctx, admin, filepath.Join(deployRoot, "providers", "talos", "rbac.yaml"))

	agentSA := &corev1.ServiceAccount{ObjectMeta: metav1.ObjectMeta{Name: "upgrader", Namespace: "agents"}}
	jitaCtrlSA := &corev1.ServiceAccount{ObjectMeta: metav1.ObjectMeta{Name: "jita-controller", Namespace: "jita-system"}}
	talosProvSA := &corev1.ServiceAccount{ObjectMeta: metav1.ObjectMeta{Name: "jita-talos-provider", Namespace: "jita-system"}}
	for _, sa := range []*corev1.ServiceAccount{agentSA, jitaCtrlSA, talosProvSA} {
		if err := admin.Create(ctx, sa); apierrors.IsAlreadyExists(err) {
			if err := admin.Get(ctx, client.ObjectKeyFromObject(sa), sa); err != nil {
				t.Fatal(err)
			}
		} else if err != nil {
			t.Fatal(err)
		}
	}

	jitaCtrlRestCfg := mintTokenRestConfig(t, ctx, cfg, adminCS, "jita-system", "jita-controller")
	talosProvRestCfg := mintTokenRestConfig(t, ctx, cfg, adminCS, "jita-system", "jita-talos-provider")
	talosProvClient, err := client.New(talosProvRestCfg, client.Options{Scheme: scheme})
	if err != nil {
		t.Fatal(err)
	}
	agentCfg := rest.CopyConfig(cfg)
	agentCfg.Impersonate = rest.ImpersonationConfig{UserName: "system:serviceaccount:agents:upgrader", UID: string(agentSA.UID), Groups: []string{"system:serviceaccounts", "system:serviceaccounts:agents"}}
	agentClient, err := client.New(agentCfg, client.Options{Scheme: scheme})
	if err != nil {
		t.Fatal(err)
	}
	aliceCfg := rest.CopyConfig(cfg)
	aliceCfg.Impersonate = rest.ImpersonationConfig{UserName: "alice"}
	aliceClient, err := client.New(aliceCfg, client.Options{Scheme: scheme})
	if err != nil {
		t.Fatal(err)
	}

	if err := admin.Create(ctx, &rbacv1.RoleBinding{
		ObjectMeta: metav1.ObjectMeta{Name: "agent-tu", Namespace: "jita"},
		RoleRef:    rbacv1.RoleRef{APIGroup: rbacv1.GroupName, Kind: "Role", Name: "jita-talos-upgrade-requester"},
		Subjects:   []rbacv1.Subject{{Kind: rbacv1.ServiceAccountKind, Name: "upgrader", Namespace: "agents"}},
	}); err != nil {
		t.Fatal(err)
	}
	if err := admin.Create(ctx, &rbacv1.Role{
		ObjectMeta: metav1.ObjectMeta{Name: "test-ar-setup", Namespace: "jita"},
		Rules: []rbacv1.PolicyRule{
			{APIGroups: []string{"jita.axolotl.cloud"}, Resources: []string{"accessrequests", "accessrequests/status"}, Verbs: []string{"get", "create", "update", "patch"}},
		},
	}); err != nil {
		t.Fatal(err)
	}
	if err := admin.Create(ctx, &rbacv1.RoleBinding{
		ObjectMeta: metav1.ObjectMeta{Name: "test-ar-setup", Namespace: "jita"},
		RoleRef:    rbacv1.RoleRef{APIGroup: rbacv1.GroupName, Kind: "Role", Name: "test-ar-setup"},
		Subjects: []rbacv1.Subject{
			{Kind: rbacv1.ServiceAccountKind, Name: "upgrader", Namespace: "agents"},
			{Kind: rbacv1.UserKind, Name: "alice"},
		},
	}); err != nil {
		t.Fatal(err)
	}

	rawGrantCfg, err := json.Marshal(map[string]any{
		"mode":         "controller",
		"operation":    "UpgradeK8s",
		"endpoints":    map[string]string{"cp-1": "10.0.0.1:50000"},
		"maxMinorStep": 1,
	})
	if err != nil {
		t.Fatal(err)
	}
	ac := &v1alpha1.AccessCatalog{
		ObjectMeta: metav1.ObjectMeta{Name: v1alpha1.DefaultAccessCatalogName},
		Spec: v1alpha1.AccessCatalogSpec{
			Subjects: []v1alpha1.Subject{{
				Name:   "upgrader",
				Source: "kubernetes",
				When:   []v1alpha1.ClaimCondition{{Claim: "username", Values: []string{"system:serviceaccount:agents:upgrader"}}},
				Grants: []string{"talos-upgrade-k8s"},
			}},
			Approvers: []v1alpha1.Approver{{
				Name:     "alice",
				Source:   "kubernetes",
				When:     []v1alpha1.ClaimCondition{{Claim: "username", Values: []string{"alice"}}},
				Grants:   []string{"*"},
				Subjects: []string{"*"},
			}},
			Grants: []v1alpha1.CatalogGrant{{
				Name:            "talos-upgrade-k8s",
				Provider:        talosprovider.ProviderName,
				DefaultDuration: metav1.Duration{Duration: 30 * time.Minute},
				MaxDuration:     metav1.Duration{Duration: time.Hour},
				Target:          v1alpha1.TargetRequired,
				Config:          &apiextensionsv1.JSON{Raw: rawGrantCfg},
			}},
		},
	}
	if err := admin.Create(ctx, ac); err != nil {
		t.Fatal(err)
	}
	ap := &v1alpha1.AccessProvider{
		ObjectMeta: metav1.ObjectMeta{Name: talosprovider.ProviderName},
		Spec: v1alpha1.AccessProviderSpec{
			ServiceAccount: v1alpha1.ServiceAccountReference{Namespace: "jita-system", Name: "jita-talos-provider"},
			Target:         v1alpha1.AccessProviderTarget{Modes: []v1alpha1.TargetMode{v1alpha1.TargetRequired, v1alpha1.TargetNone}},
		},
	}
	if err := admin.Create(ctx, ap); err != nil {
		t.Fatal(err)
	}
	ap.Status = v1alpha1.AccessProviderStatus{
		ObservedCatalogUID:        string(ac.UID),
		ObservedCatalogGeneration: ac.Generation,
		Grants: []v1alpha1.GrantValidationStatus{{
			Name:               "talos-upgrade-k8s",
			ObservedCatalogUID: string(ac.UID),
			Conditions: []metav1.Condition{{
				Type:               "Accepted",
				Status:             metav1.ConditionTrue,
				ObservedGeneration: ac.Generation,
				LastTransitionTime: metav1.Now(),
				Reason:             "Valid",
			}},
		}},
	}
	if err := admin.Status().Update(ctx, ap); err != nil {
		t.Fatal(err)
	}
	jitaCtrlClient, err := client.New(jitaCtrlRestCfg, client.Options{Scheme: scheme})
	if err != nil {
		t.Fatal(err)
	}
	setCatalogBindings(t, ctx, jitaCtrlClient, map[string]v1alpha1.AccessProviderBinding{
		talosprovider.ProviderName: {
			Username:    "system:serviceaccount:jita-system:jita-talos-provider",
			TargetModes: []v1alpha1.TargetMode{v1alpha1.TargetRequired, v1alpha1.TargetNone},
		},
	}, nil)

	// Start a REAL controller-runtime Manager using production CacheOptions +
	// SetupWithManager under jita-controller's real shipped RBAC!
	k8sProv := &k8sprovider.Provider{}
	mgr, err := ctrl.NewManager(jitaCtrlRestCfg, ctrl.Options{
		Scheme:  scheme,
		Cache:   CacheOptions("jita", k8sProv),
		Metrics: metricsserver.Options{BindAddress: "0"},
	})
	if err != nil {
		t.Fatalf("create manager: %v", err)
	}
	arRec := &AccessRequestReconciler{
		Client:    mgr.GetClient(),
		APIReader: mgr.GetAPIReader(),
		Namespace: "jita",
	}
	binder := &TalosManifestSyncReconciler{
		Client:          mgr.GetClient(),
		APIReader:       mgr.GetAPIReader(),
		RestConfig:      mgr.GetConfig(),
		GrantVerifier:   arRec,
		Namespace:       "jita",
		RecheckInterval: 30 * time.Second, // long enough to prove revocation comes from watch, NOT polling!
	}
	if err := binder.SetupWithManager(mgr); err != nil {
		t.Fatalf("SetupWithManager: %v", err)
	}
	mgrDone := make(chan error, 1)
	go func() {
		mgrDone <- mgr.Start(ctx)
	}()
	t.Cleanup(func() {
		cancel()
		if err := <-mgrDone; err != nil && !errors.Is(err, context.Canceled) {
			t.Errorf("manager exited with error: %v", err)
		}
	})
	if !mgr.GetCache().WaitForCacheSync(ctx) {
		t.Fatal("manager cache failed to sync")
	}

	// Create an approved live TalosUpgrade and enter Active manifestSync; the
	// manager watch alone must bind it!
	now := time.Now().UTC().Truncate(time.Second)
	tu := &v1alpha1.TalosUpgrade{
		ObjectMeta: metav1.ObjectMeta{Name: "k8s-watch-1", Namespace: "jita"},
		Spec: v1alpha1.TalosUpgradeSpec{
			Requester:    v1alpha1.ServiceAccountReference{Namespace: "agents", Name: "upgrader"},
			RequesterUID: string(agentSA.UID),
			Operation:    v1alpha1.TalosOperationUpgradeK8s,
			UpgradeK8s:   &v1alpha1.TalosUpgradeK8sSpec{ToVersion: "v1.34.0", DryRun: false},
		},
	}
	if err := agentClient.Create(ctx, tu); err != nil {
		t.Fatal(err)
	}
	parsedCfg, err := talosprovider.ParseConfig(ac.Spec.Grants[0])
	if err != nil {
		t.Fatal(err)
	}
	plan, err := talosprovider.ComputeUpgradePlan(tu, parsedCfg)
	if err != nil {
		t.Fatal(err)
	}
	ar := &v1alpha1.AccessRequest{
		ObjectMeta: metav1.ObjectMeta{Name: "ar-k8s-watch-1", Namespace: "jita"},
		Spec: v1alpha1.AccessRequestSpec{
			Requester:    v1alpha1.ServiceAccountReference{Namespace: "agents", Name: "upgrader"},
			RequesterUID: string(agentSA.UID),
			Subject:      subjectDetailsFor("upgrader", v1alpha1.ServiceAccountReference{Namespace: "agents", Name: "upgrader"}),
			Grant:        "talos-upgrade-k8s",
			Target:       talosprovider.FormatControllerTarget(tu.Name, tu.UID),
			Reason:       "manager watch test",
		},
	}
	if err := agentClient.Create(ctx, ar); err != nil {
		t.Fatal(err)
	}
	grantedAt := metav1.NewTime(now)
	expiresAt := metav1.NewTime(now.Add(30 * time.Minute))
	ar.Status.Phase = v1alpha1.PhasePending
	if err := talosProvClient.Status().Update(ctx, ar); err != nil {
		t.Fatal(err)
	}
	ar.Status.Approvals = []v1alpha1.Approval{{
		By:         "kubernetes:alice",
		RecordedBy: "alice",
		At:         grantedAt,
		Entry:      "alice",
		PlanDigest: plan.Digest,
		Claims:     map[string]v1alpha1.ClaimRecord{"username": matchedClaim("alice")},
	}}
	if err := aliceClient.Status().Update(ctx, ar); err != nil {
		t.Fatal(err)
	}
	ar.Status.Phase = v1alpha1.PhaseApproved
	ar.Status.ApprovedAt = &grantedAt
	ar.Status.Provider = talosprovider.ProviderName
	if err := talosProvClient.Status().Update(ctx, ar); err != nil {
		t.Fatal(err)
	}
	ar.Status.Phase = v1alpha1.PhaseGranted
	ar.Status.GrantRef = talosprovider.ControllerGrantRef(tu.Namespace, tu.Name, tu.UID)
	ar.Status.GrantedAt = &grantedAt
	ar.Status.ExpiresAt = &expiresAt
	if err := talosProvClient.Status().Update(ctx, ar); err != nil {
		t.Fatal(err)
	}
	tu.Status = v1alpha1.TalosUpgradeStatus{
		Phase:                 v1alpha1.TalosUpgradePhaseRunning,
		AccessRequestName:     ar.Name,
		AccessRequestUID:      ar.UID,
		Grant:                 "talos-upgrade-k8s",
		ApprovedPlanDigest:    plan.Digest,
		ApprovedEndpoints:     plan.Endpoints,
		ApprovedEtcdEndpoints: plan.EtcdEndpoints,
		AuthorizedAt:          &grantedAt,
		ExpiresAt:             &expiresAt,
		Nodes: []v1alpha1.TalosUpgradeNodeStatus{{
			Name:         "cp-1",
			Endpoint:     "10.0.0.1:50000",
			Phase:        v1alpha1.TalosNodePhaseUpgrading,
			DispatchedAt: &grantedAt,
		}},
		ManifestSync: &v1alpha1.TalosManifestSyncStatus{
			Phase:     v1alpha1.TalosManifestSyncPhaseActive,
			StartedAt: &grantedAt,
		},
	}
	if err := talosProvClient.Status().Update(ctx, tu); err != nil {
		t.Fatal(err)
	}

	bindingName := ManifestSyncBindingName(tu.UID)
	bindDeadline := time.Now().Add(10 * time.Second)
	for {
		var cur v1alpha1.TalosUpgrade
		if err := admin.Get(ctx, client.ObjectKeyFromObject(tu), &cur); err == nil &&
			cur.Status.ManifestSyncBinding != nil &&
			cur.Status.ManifestSyncBinding.State == v1alpha1.TalosManifestSyncBindingBound {
			break
		}
		if time.Now().After(bindDeadline) {
			t.Fatal("timed out waiting for manager watch to bind TalosUpgrade")
		}
		time.Sleep(50 * time.Millisecond)
	}

	// Now weaken ValidatingAdmissionPolicyBinding to Warn-only; the manager
	// watch (RecheckInterval is 30s!) MUST delete BOTH bindings immediately!
	var curVAPB admissionv1.ValidatingAdmissionPolicyBinding
	if err := admin.Get(ctx, types.NamespacedName{Name: TalosManifestSyncPolicyName}, &curVAPB); err != nil {
		t.Fatal(err)
	}
	curVAPB.Spec.ValidationActions = []admissionv1.ValidationAction{admissionv1.Warn}
	if err := admin.Update(ctx, &curVAPB); err != nil {
		t.Fatal(err)
	}

	revokeDeadline := time.Now().Add(5 * time.Second)
	for {
		var crb rbacv1.ClusterRoleBinding
		var rb rbacv1.RoleBinding
		crbErr := admin.Get(ctx, types.NamespacedName{Name: bindingName}, &crb)
		rbErr := admin.Get(ctx, types.NamespacedName{Namespace: TalosManifestSyncNamespace, Name: bindingName}, &rb)
		if apierrors.IsNotFound(crbErr) && apierrors.IsNotFound(rbErr) {
			break
		}
		if time.Now().After(revokeDeadline) {
			t.Fatalf("timed out waiting for policy-binding watch to delete bindings (crbErr=%v rbErr=%v)", crbErr, rbErr)
		}
		time.Sleep(30 * time.Millisecond)
	}
}
