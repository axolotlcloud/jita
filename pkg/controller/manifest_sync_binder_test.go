package controller

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	admissionv1 "k8s.io/api/admissionregistration/v1"
	appsv1 "k8s.io/api/apps/v1"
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
	"k8s.io/client-go/rest"
	"k8s.io/client-go/tools/events"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/envtest"

	"github.com/axolotlcloud/jita/api/v1alpha1"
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
	for _, ns := range []string{"jita", "jita-system", "agents"} {
		if err := admin.Create(ctx, &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: ns}}); err != nil {
			t.Fatal(err)
		}
	}

	// Install all shipped RBAC and ValidatingAdmissionPolicies.
	deployRoot := filepath.Join("..", "..", "deploy")
	applyPolicies(t, ctx, admin)
	var tuVAP, msVAP admissionv1.ValidatingAdmissionPolicy
	var tuVAPB, msVAPB admissionv1.ValidatingAdmissionPolicyBinding
	applyManifestYAML(t, ctx, admin, filepath.Join(deployRoot, "providers", "talos", "validatingadmissionpolicy.yaml"),
		&tuVAP, &tuVAPB, &msVAP, &msVAPB)
	applyAllManifestYAML(t, ctx, admin, filepath.Join(deployRoot, "rbac", "controller_rbac.yaml"))
	applyAllManifestYAML(t, ctx, admin, filepath.Join(deployRoot, "providers", "talos", "rbac.yaml"))

	// Wait until the live policy is stored and verify canonical digest matches shipped YAML.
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
	for _, sa := range []*corev1.ServiceAccount{agentSA, jitaCtrlSA, talosProvSA} {
		if err := admin.Create(ctx, sa); apierrors.IsAlreadyExists(err) {
			if err := admin.Get(ctx, client.ObjectKeyFromObject(sa), sa); err != nil {
				t.Fatal(err)
			}
		} else if err != nil {
			t.Fatal(err)
		}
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
	jitaCtrlClient := impersonate("system:serviceaccount:jita-system:jita-controller", string(jitaCtrlSA.UID), "system:serviceaccounts", "system:serviceaccounts:jita-system")
	talosProvClient := impersonate("system:serviceaccount:jita-system:jita-talos-provider", string(talosProvSA.UID), "system:serviceaccounts", "system:serviceaccounts:jita-system")
	agentClient := impersonate("system:serviceaccount:agents:upgrader", string(agentSA.UID), "system:serviceaccounts", "system:serviceaccounts:agents")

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
	aliceClient := impersonate("alice", "")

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
	// Transition Pending -> approval appended by alice -> Approved -> Granted by talosProvClient.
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

	// Move TalosUpgrade to Running with manifestSync.phase = Active via talosProvClient.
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

	// Verify jita-talosupgrade VAP enforces ownership separation on status:
	// jita-talos-provider CANNOT write status.manifestSyncBinding, and
	// jita-controller CANNOT write status.phase or status.manifestSync.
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
		Recorder:        rec,
		GrantVerifier:   arReconciler,
		Namespace:       "jita",
		Clock:           func() time.Time { return fakeClock },
		MaxSyncDuration: 15 * time.Minute,
	}

	bindingName := ManifestSyncBindingName(tu.UID)
	assertNoBindings := func(label string) {
		t.Helper()
		var crb rbacv1.ClusterRoleBinding
		if err := admin.Get(ctx, types.NamespacedName{Name: bindingName}, &crb); !apierrors.IsNotFound(err) {
			t.Fatalf("%s: expected ClusterRoleBinding %s absent, got err=%v", label, bindingName, err)
		}
		var rb rbacv1.RoleBinding
		if err := admin.Get(ctx, types.NamespacedName{Namespace: "kube-system", Name: bindingName}, &rb); !apierrors.IsNotFound(err) {
			t.Fatalf("%s: expected RoleBinding kube-system/%s absent, got err=%v", label, bindingName, err)
		}
	}
	assertRefusedReason := func(wantReason string) {
		t.Helper()
		var cur v1alpha1.TalosUpgrade
		if err := admin.Get(ctx, client.ObjectKeyFromObject(tu), &cur); err != nil {
			t.Fatal(err)
		}
		if cur.Status.ManifestSyncBinding == nil ||
			cur.Status.ManifestSyncBinding.State != v1alpha1.TalosManifestSyncBindingRefused ||
			cur.Status.ManifestSyncBinding.Reason != wantReason {
			t.Fatalf("manifestSyncBinding = %+v, want Refused/%s", cur.Status.ManifestSyncBinding, wantReason)
		}
		assertNoBindings(wantReason)
	}

	// 1. Refuse when ValidatingAdmissionPolicyBinding is in non-Deny mode (Warn only).
	var curBinding admissionv1.ValidatingAdmissionPolicyBinding
	if err := admin.Get(ctx, types.NamespacedName{Name: TalosManifestSyncPolicyName}, &curBinding); err != nil {
		t.Fatal(err)
	}
	origBinding := curBinding.DeepCopy()
	curBinding.Spec.ValidationActions = []admissionv1.ValidationAction{admissionv1.Warn}
	if err := admin.Update(ctx, &curBinding); err != nil {
		t.Fatal(err)
	}
	if _, err := binder.Reconcile(ctx, ctrl.Request{NamespacedName: client.ObjectKeyFromObject(tu)}); err != nil {
		t.Fatalf("reconcile with Warn-only binding: %v", err)
	}
	assertRefusedReason(ReasonManifestSyncPolicyNotEnforcing)

	// 2. Refuse when ValidatingAdmissionPolicyBinding narrows matchResources.
	if err := admin.Get(ctx, types.NamespacedName{Name: TalosManifestSyncPolicyName}, &curBinding); err != nil {
		t.Fatal(err)
	}
	curBinding.Spec.ValidationActions = []admissionv1.ValidationAction{admissionv1.Deny}
	curBinding.Spec.MatchResources = &admissionv1.MatchResources{
		NamespaceSelector: &metav1.LabelSelector{MatchLabels: map[string]string{"unrelated": "only"}},
	}
	if err := admin.Update(ctx, &curBinding); err != nil {
		t.Fatal(err)
	}
	if _, err := binder.Reconcile(ctx, ctrl.Request{NamespacedName: client.ObjectKeyFromObject(tu)}); err != nil {
		t.Fatalf("reconcile with narrowed binding: %v", err)
	}
	assertRefusedReason(ReasonManifestSyncPolicyBindingInvalid)

	// 3. Refuse when ValidatingAdmissionPolicyBinding is missing.
	if err := admin.Delete(ctx, &curBinding); err != nil {
		t.Fatal(err)
	}
	if _, err := binder.Reconcile(ctx, ctrl.Request{NamespacedName: client.ObjectKeyFromObject(tu)}); err != nil {
		t.Fatalf("reconcile with missing binding: %v", err)
	}
	assertRefusedReason(ReasonManifestSyncPolicyBindingMissing)

	// Restore binding.
	restoredBinding := &admissionv1.ValidatingAdmissionPolicyBinding{
		ObjectMeta: metav1.ObjectMeta{Name: origBinding.Name},
		Spec:       origBinding.Spec,
	}
	if err := admin.Create(ctx, restoredBinding); err != nil {
		t.Fatal(err)
	}

	// 4. Refuse when ValidatingAdmissionPolicy spec is modified/weakened.
	var curPolicy admissionv1.ValidatingAdmissionPolicy
	if err := admin.Get(ctx, types.NamespacedName{Name: TalosManifestSyncPolicyName}, &curPolicy); err != nil {
		t.Fatal(err)
	}
	origPolicy := curPolicy.DeepCopy()
	ignore := admissionv1.Ignore
	curPolicy.Spec.FailurePolicy = &ignore
	if err := admin.Update(ctx, &curPolicy); err != nil {
		t.Fatal(err)
	}
	if _, err := binder.Reconcile(ctx, ctrl.Request{NamespacedName: client.ObjectKeyFromObject(tu)}); err != nil {
		t.Fatalf("reconcile with weakened policy: %v", err)
	}
	assertRefusedReason(ReasonManifestSyncPolicyMismatch)

	// 5. Refuse when ValidatingAdmissionPolicy is missing.
	if err := admin.Delete(ctx, &curPolicy); err != nil {
		t.Fatal(err)
	}
	if _, err := binder.Reconcile(ctx, ctrl.Request{NamespacedName: client.ObjectKeyFromObject(tu)}); err != nil {
		t.Fatalf("reconcile with missing policy: %v", err)
	}
	assertRefusedReason(ReasonManifestSyncPolicyMissing)

	// Restore exact shipped ValidatingAdmissionPolicy.
	if err := admin.Create(ctx, &admissionv1.ValidatingAdmissionPolicy{
		ObjectMeta: metav1.ObjectMeta{Name: origPolicy.Name},
		Spec:       origPolicy.Spec,
	}); err != nil {
		t.Fatal(err)
	}

	// 6. With the exact shipped enforcing policy present, jita-controller
	// creates both transient bindings using its own non-admin RBAC!
	res, err := binder.Reconcile(ctx, ctrl.Request{NamespacedName: client.ObjectKeyFromObject(tu)})
	if err != nil {
		t.Fatalf("reconcile with valid policy: %v", err)
	}
	if res.RequeueAfter <= 0 {
		t.Fatalf("expected positive RequeueAfter while bound, got %v", res.RequeueAfter)
	}
	var gotCRB rbacv1.ClusterRoleBinding
	if err := admin.Get(ctx, types.NamespacedName{Name: bindingName}, &gotCRB); err != nil {
		t.Fatalf("expected ClusterRoleBinding %s created: %v", bindingName, err)
	}
	var gotRB rbacv1.RoleBinding
	if err := admin.Get(ctx, types.NamespacedName{Namespace: "kube-system", Name: bindingName}, &gotRB); err != nil {
		t.Fatalf("expected RoleBinding kube-system/%s created: %v", bindingName, err)
	}
	var boundTU v1alpha1.TalosUpgrade
	if err := admin.Get(ctx, client.ObjectKeyFromObject(tu), &boundTU); err != nil {
		t.Fatal(err)
	}
	if boundTU.Status.ManifestSyncBinding == nil || boundTU.Status.ManifestSyncBinding.State != v1alpha1.TalosManifestSyncBindingBound {
		t.Fatalf("expected status.manifestSyncBinding Bound, got %+v", boundTU.Status.ManifestSyncBinding)
	}

	// 7. While the transient bindings exist, verify REAL kube-apiserver RBAC +
	// ValidatingAdmissionPolicy enforcement against jita-talos-provider!
	requireDenied := func(desc string, fn func() error) {
		t.Helper()
		err := fn()
		if err == nil {
			t.Fatalf("%s: expected denial, got nil", desc)
		}
		if !apierrors.IsForbidden(err) && !strings.Contains(err.Error(), TalosManifestSyncPolicyName) {
			t.Fatalf("%s: expected RBAC Forbidden or %s denial, got %v", desc, TalosManifestSyncPolicyName, err)
		}
	}
	requireVAPDenied := func(desc string, fn func() error) {
		t.Helper()
		err := fn()
		if err == nil {
			t.Fatalf("%s: expected VAP denial, got nil", desc)
		}
		if !strings.Contains(err.Error(), TalosManifestSyncPolicyName) {
			t.Fatalf("%s: expected %s denial, got %v", desc, TalosManifestSyncPolicyName, err)
		}
	}

	// Wait until VAP recreation has propagated in apiserver before asserting denials.
	vapReadyDeadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(vapReadyDeadline) {
		evilDep := realTalos1109CoreDNSDeployment()
		evilDep.Name = "vap-probe-unlisted"
		err := talosProvClient.Create(ctx, evilDep, client.DryRunAll)
		if err != nil && strings.Contains(err.Error(), TalosManifestSyncPolicyName) {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}

	// Denied: creating a Pod in kube-system (no pods create RBAC).
	requireDenied("create Pod in kube-system", func() error {
		return talosProvClient.Create(ctx, &corev1.Pod{
			ObjectMeta: metav1.ObjectMeta{Name: "evil-pod", Namespace: "kube-system"},
			Spec:       corev1.PodSpec{Containers: []corev1.Container{{Name: "c", Image: "registry.k8s.io/coredns/coredns:v1.12.1"}}},
		})
	})

	// Denied by VAP: creating a privileged Deployment/coredns.
	requireVAPDenied("create privileged Deployment/coredns", func() error {
		d := realTalos1109CoreDNSDeployment()
		priv := true
		d.Spec.Template.Spec.Containers[0].SecurityContext.Privileged = &priv
		d.Spec.Template.Spec.Containers[0].SecurityContext.AllowPrivilegeEscalation = &priv
		return talosProvClient.Create(ctx, d)
	})

	// Denied by VAP: creating a hostPath Deployment/coredns.
	requireVAPDenied("create hostPath Deployment/coredns", func() error {
		d := realTalos1109CoreDNSDeployment()
		d.Spec.Template.Spec.Volumes = append(d.Spec.Template.Spec.Volumes, corev1.Volume{
			Name:         "host-root",
			VolumeSource: corev1.VolumeSource{HostPath: &corev1.HostPathVolumeSource{Path: "/"}},
		})
		return talosProvClient.Create(ctx, d)
	})

	// Denied by VAP: creating a Deployment with another name in kube-system.
	requireVAPDenied("create unlisted Deployment in kube-system", func() error {
		d := realTalos1109CoreDNSDeployment()
		d.Name = "other-deployment"
		return talosProvClient.Create(ctx, d)
	})

	// Denied by VAP: Deployment/coredns with image outside registry.k8s.io/coredns.
	requireVAPDenied("create Deployment/coredns with non-coredns image", func() error {
		d := realTalos1109CoreDNSDeployment()
		d.Spec.Template.Spec.Containers[0].Image = "ghcr.io/evil/coredns:v1.12.1"
		return talosProvClient.Create(ctx, d)
	})

	// Denied by VAP: Deployment/coredns with extra capability beyond NET_BIND_SERVICE.
	requireVAPDenied("create Deployment/coredns with NET_ADMIN capability", func() error {
		d := realTalos1109CoreDNSDeployment()
		d.Spec.Template.Spec.Containers[0].SecurityContext.Capabilities.Add = []corev1.Capability{"NET_BIND_SERVICE", "NET_ADMIN"}
		return talosProvClient.Create(ctx, d)
	})

	// Denied by VAP: Deployment/coredns with hostNetwork=true.
	requireVAPDenied("create Deployment/coredns with hostNetwork", func() error {
		d := realTalos1109CoreDNSDeployment()
		d.Spec.Template.Spec.HostNetwork = true
		return talosProvClient.Create(ctx, d)
	})

	// Denied by VAP: Deployment/coredns with different serviceAccountName.
	requireVAPDenied("create Deployment/coredns with wrong serviceAccountName", func() error {
		d := realTalos1109CoreDNSDeployment()
		d.Spec.Template.Spec.ServiceAccountName = "default"
		return talosProvClient.Create(ctx, d)
	})

	// Denied: creating a Secret in kube-system.
	requireDenied("create Secret in kube-system", func() error {
		return talosProvClient.Create(ctx, &corev1.Secret{
			ObjectMeta: metav1.ObjectMeta{Name: "bootstrap-token-abcdef", Namespace: "kube-system"},
			Type:       corev1.SecretType("bootstrap.kubernetes.io/token"),
			StringData: map[string]string{"token-id": "abcdef"},
		})
	})

	// Denied by VAP: creating a ClusterRoleBinding with different subjects (CSR self-bind).
	requireVAPDenied("create ClusterRoleBinding with different subjects", func() error {
		return talosProvClient.Create(ctx, &rbacv1.ClusterRoleBinding{
			ObjectMeta: metav1.ObjectMeta{Name: "system-bootstrap-node-bootstrapper"},
			RoleRef:    rbacv1.RoleRef{APIGroup: rbacv1.GroupName, Kind: "ClusterRole", Name: "system:node-bootstrapper"},
			Subjects:   []rbacv1.Subject{{Kind: rbacv1.ServiceAccountKind, Name: "jita-talos-provider", Namespace: "jita-system"}},
		})
	})

	// Denied: creating an unlisted ClusterRoleBinding.
	requireDenied("create unlisted ClusterRoleBinding", func() error {
		return talosProvClient.Create(ctx, &rbacv1.ClusterRoleBinding{
			ObjectMeta: metav1.ObjectMeta{Name: "evil-crb"},
			RoleRef:    rbacv1.RoleRef{APIGroup: rbacv1.GroupName, Kind: "ClusterRole", Name: "system:node-bootstrapper"},
			Subjects:   []rbacv1.Subject{{Kind: rbacv1.GroupKind, APIGroup: rbacv1.GroupName, Name: "system:nodes"}},
		})
	})

	// Denied: creating a ClusterRole with wildcard verbs/resources.
	requireDenied("create ClusterRole with wildcard verbs", func() error {
		return talosProvClient.Create(ctx, &rbacv1.ClusterRole{
			ObjectMeta: metav1.ObjectMeta{Name: "system:coredns"},
			Rules:      []rbacv1.PolicyRule{{APIGroups: []string{""}, Resources: []string{"pods"}, Verbs: []string{"*"}}},
		})
	})

	// Admitted: real Talos 1.10.9 CoreDNS objects + CSR CRBs + kubeconfig-in-cluster + Talos 1.14 system:talos-nodes!
	admittedObjs := []client.Object{
		&corev1.ServiceAccount{ObjectMeta: metav1.ObjectMeta{Name: "coredns", Namespace: "kube-system"}},
		&corev1.ConfigMap{ObjectMeta: metav1.ObjectMeta{Name: "coredns", Namespace: "kube-system"}, Data: map[string]string{"Corefile": ".:53 {\n  health\n}\n"}},
		&corev1.ConfigMap{ObjectMeta: metav1.ObjectMeta{Name: "kubeconfig-in-cluster", Namespace: "kube-system"}, Data: map[string]string{"kubeconfig": "apiVersion: v1\n"}},
		&corev1.ConfigMap{ObjectMeta: metav1.ObjectMeta{Name: "talos-bootstrap-manifests-inventory", Namespace: "kube-system"}},
		&corev1.Service{
			ObjectMeta: metav1.ObjectMeta{Name: "kube-dns", Namespace: "kube-system"},
			Spec: corev1.ServiceSpec{
				Selector: map[string]string{"k8s-app": "kube-dns"},
				Ports:    []corev1.ServicePort{{Name: "dns", Port: 53, Protocol: corev1.ProtocolUDP, TargetPort: intstr.FromInt(53)}},
			},
		},
		&rbacv1.ClusterRole{
			ObjectMeta: metav1.ObjectMeta{Name: "system:coredns"},
			Rules: []rbacv1.PolicyRule{
				{APIGroups: []string{""}, Resources: []string{"endpoints", "services", "pods", "namespaces"}, Verbs: []string{"list", "watch"}},
				{APIGroups: []string{"discovery.k8s.io"}, Resources: []string{"endpointslices"}, Verbs: []string{"list", "watch"}},
			},
		},
		&rbacv1.ClusterRoleBinding{
			ObjectMeta: metav1.ObjectMeta{Name: "system:coredns"},
			RoleRef:    rbacv1.RoleRef{APIGroup: rbacv1.GroupName, Kind: "ClusterRole", Name: "system:coredns"},
			Subjects:   []rbacv1.Subject{{Kind: rbacv1.ServiceAccountKind, Name: "coredns", Namespace: "kube-system"}},
		},
		&rbacv1.ClusterRoleBinding{
			ObjectMeta: metav1.ObjectMeta{Name: "system-bootstrap-node-bootstrapper"},
			RoleRef:    rbacv1.RoleRef{APIGroup: rbacv1.GroupName, Kind: "ClusterRole", Name: "system:node-bootstrapper"},
			Subjects: []rbacv1.Subject{
				{Kind: rbacv1.GroupKind, APIGroup: rbacv1.GroupName, Name: "system:bootstrappers:nodes"},
				{Kind: rbacv1.GroupKind, APIGroup: rbacv1.GroupName, Name: "system:nodes"},
			},
		},
		&rbacv1.ClusterRoleBinding{
			ObjectMeta: metav1.ObjectMeta{Name: "system-bootstrap-approve-node-client-csr"},
			RoleRef:    rbacv1.RoleRef{APIGroup: rbacv1.GroupName, Kind: "ClusterRole", Name: "system:certificates.k8s.io:certificatesigningrequests:nodeclient"},
			Subjects:   []rbacv1.Subject{{Kind: rbacv1.GroupKind, APIGroup: rbacv1.GroupName, Name: "system:bootstrappers:nodes"}},
		},
		&rbacv1.ClusterRoleBinding{
			ObjectMeta: metav1.ObjectMeta{Name: "system-bootstrap-node-renewal"},
			RoleRef:    rbacv1.RoleRef{APIGroup: rbacv1.GroupName, Kind: "ClusterRole", Name: "system:certificates.k8s.io:certificatesigningrequests:selfnodeclient"},
			Subjects:   []rbacv1.Subject{{Kind: rbacv1.GroupKind, APIGroup: rbacv1.GroupName, Name: "system:nodes"}},
		},
		&rbacv1.ClusterRole{
			ObjectMeta: metav1.ObjectMeta{Name: "system:talos-nodes"},
			Rules:      []rbacv1.PolicyRule{{APIGroups: []string{"discovery.k8s.io"}, Resources: []string{"endpointslices"}, Verbs: []string{"get", "list", "watch"}}},
		},
		&rbacv1.ClusterRoleBinding{
			ObjectMeta: metav1.ObjectMeta{Name: "system:talos-nodes"},
			RoleRef:    rbacv1.RoleRef{APIGroup: rbacv1.GroupName, Kind: "ClusterRole", Name: "system:talos-nodes"},
			Subjects:   []rbacv1.Subject{{Kind: rbacv1.GroupKind, APIGroup: rbacv1.GroupName, Name: "system:nodes"}},
		},
		realTalos1109CoreDNSDeployment(),
		// Confirm jita-system/jita-talos-boot-lineage is unaffected by manifest-sync VAP.
		&corev1.ConfigMap{ObjectMeta: metav1.ObjectMeta{Name: "jita-talos-boot-lineage", Namespace: "jita-system"}},
	}
	for _, obj := range admittedObjs {
		if err := talosProvClient.Create(ctx, obj); err != nil {
			t.Fatalf("expected %T %s/%s to be admitted, got %v", obj, obj.GetNamespace(), obj.GetName(), err)
		}
	}

	// Denied: deleting Deployment/coredns even while bound.
	requireDenied("delete Deployment/coredns", func() error {
		return talosProvClient.Delete(ctx, &appsv1.Deployment{ObjectMeta: metav1.ObjectMeta{Name: "coredns", Namespace: "kube-system"}})
	})

	// 8. Expiry cleanup: advancing clock past MaxSyncDuration revokes both
	// bindings even if jita-talos-provider crashed and never updated status.
	fakeClock = now.Add(16 * time.Minute)
	if _, err := binder.Reconcile(ctx, ctrl.Request{NamespacedName: client.ObjectKeyFromObject(tu)}); err != nil {
		t.Fatalf("reconcile after expiry: %v", err)
	}
	assertNoBindings("after MaxSyncDuration expiry")
	var expTU v1alpha1.TalosUpgrade
	if err := admin.Get(ctx, client.ObjectKeyFromObject(tu), &expTU); err != nil {
		t.Fatal(err)
	}
	if expTU.Status.ManifestSyncBinding == nil ||
		expTU.Status.ManifestSyncBinding.State != v1alpha1.TalosManifestSyncBindingRevoked ||
		expTU.Status.ManifestSyncBinding.Reason != ReasonManifestSyncExpired {
		t.Fatalf("expected Revoked/ManifestSyncExpired after timeout, got %+v", expTU.Status.ManifestSyncBinding)
	}

	// 9. Re-bind with clock reset, then verify cleanup on manifestSync.phase = Succeeded.
	fakeClock = now.Add(1 * time.Minute)
	if _, err := binder.Reconcile(ctx, ctrl.Request{NamespacedName: client.ObjectKeyFromObject(tu)}); err != nil {
		t.Fatal(err)
	}
	if err := admin.Get(ctx, types.NamespacedName{Name: bindingName}, &gotCRB); err != nil {
		t.Fatalf("expected CRB recreated: %v", err)
	}

	var curTU v1alpha1.TalosUpgrade
	if err := admin.Get(ctx, client.ObjectKeyFromObject(tu), &curTU); err != nil {
		t.Fatal(err)
	}
	base := curTU.DeepCopy()
	doneAt := metav1.NewTime(fakeClock)
	curTU.Status.ManifestSync.Phase = v1alpha1.TalosManifestSyncPhaseSucceeded
	curTU.Status.ManifestSync.CompletedAt = &doneAt
	if err := talosProvClient.Status().Patch(ctx, &curTU, client.MergeFrom(base)); err != nil {
		t.Fatalf("patch manifestSync Succeeded: %v", err)
	}
	if _, err := binder.Reconcile(ctx, ctrl.Request{NamespacedName: client.ObjectKeyFromObject(tu)}); err != nil {
		t.Fatal(err)
	}
	assertNoBindings("after manifestSync Succeeded")

	// Confirm standing write access is gone after bindings are removed!
	requireDenied("update ConfigMap/coredns after bindings removed", func() error {
		var cm corev1.ConfigMap
		if err := admin.Get(ctx, types.NamespacedName{Namespace: "kube-system", Name: "coredns"}, &cm); err != nil {
			return err
		}
		cm.Data["Corefile"] = "modified"
		return talosProvClient.Update(ctx, &cm)
	})

	// 10. Startup sweep: create stale orphaned bindings (simulating crash/restart
	// where the TalosUpgrade no longer exists or is no longer Active) and verify
	// SweepOrphanBindings removes them.
	orphanCRB := &rbacv1.ClusterRoleBinding{
		ObjectMeta: metav1.ObjectMeta{
			Name:   "jita-talos-sync-deadbeef",
			Labels: manifestSyncBindingLabels(&v1alpha1.TalosUpgrade{ObjectMeta: metav1.ObjectMeta{Name: "deleted-tu", Namespace: "jita", UID: "orphan-uid"}}, ar),
		},
		RoleRef:  rbacv1.RoleRef{APIGroup: rbacv1.GroupName, Kind: "ClusterRole", Name: TalosManifestSyncClusterRoleName},
		Subjects: []rbacv1.Subject{{Kind: rbacv1.ServiceAccountKind, Name: "jita-talos-provider", Namespace: "jita-system"}},
	}
	orphanRB := &rbacv1.RoleBinding{
		ObjectMeta: metav1.ObjectMeta{
			Name:      "jita-talos-sync-deadbeef",
			Namespace: "kube-system",
			Labels:    manifestSyncBindingLabels(&v1alpha1.TalosUpgrade{ObjectMeta: metav1.ObjectMeta{Name: "deleted-tu", Namespace: "jita", UID: "orphan-uid"}}, ar),
		},
		RoleRef:  rbacv1.RoleRef{APIGroup: rbacv1.GroupName, Kind: "ClusterRole", Name: TalosManifestSyncKubeSystemRoleName},
		Subjects: []rbacv1.Subject{{Kind: rbacv1.ServiceAccountKind, Name: "jita-talos-provider", Namespace: "jita-system"}},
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
