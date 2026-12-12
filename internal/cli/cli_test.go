package cli

import (
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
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
	yamlutil "k8s.io/apimachinery/pkg/util/yaml"
	"k8s.io/client-go/rest"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/envtest"
	metricsserver "sigs.k8s.io/controller-runtime/pkg/metrics/server"

	"github.com/axolotlcloud/jita/api/v1alpha1"
	"github.com/axolotlcloud/jita/pkg/controller"
	"github.com/axolotlcloud/jita/pkg/provider"
	k8sprovider "github.com/axolotlcloud/jita/pkg/provider/kubernetes"
)

func TestParseRequestArgs(t *testing.T) {
	tests := []struct {
		name    string
		args    []string
		want    requestParams
		wantErr bool
	}{
		{
			name: "targetless 3 args",
			args: []string{"cluster-admin", "15m", "inspect cluster"},
			want: requestParams{
				Grant:    "cluster-admin",
				Duration: 15 * time.Minute,
				Reason:   "inspect cluster",
			},
		},
		{
			name: "targeted 4 args",
			args: []string{"pod-exec", "prod", "30m", "debug pod"},
			want: requestParams{
				Grant:    "pod-exec",
				Target:   "prod",
				Duration: 30 * time.Minute,
				Reason:   "debug pod",
			},
		},
		{
			name:    "invalid duration",
			args:    []string{"pod-exec", "prod", "forever", "debug"},
			wantErr: true,
		},
		{
			name:    "non-positive duration",
			args:    []string{"pod-exec", "prod", "0s", "debug"},
			wantErr: true,
		},
		{
			name:    "empty reason",
			args:    []string{"pod-exec", "prod", "15m", "   "},
			wantErr: true,
		},
		{
			name:    "too few args",
			args:    []string{"pod-exec", "15m"},
			wantErr: true,
		},
		{
			name:    "too many args",
			args:    []string{"a", "b", "15m", "c", "d"},
			wantErr: true,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got, err := parseRequestArgs(tc.args)
			if tc.wantErr {
				if err == nil {
					t.Fatalf("expected error, got %+v", got)
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if got != tc.want {
				t.Fatalf("got %+v, want %+v", got, tc.want)
			}
		})
	}
}

func TestSafe(t *testing.T) {
	for in, want := range map[string]string{
		"app":                 "app",
		"debug a pod":         "debug a pod",
		"app\x1b[1A\x1b[2K\r": `"app\x1b[1A\x1b[2K\r"`,
		"row\tfake\n":         `"row\tfake\n"`,
		"evil\u202etxt":       `"evil\u202etxt"`,
	} {
		if got := safe(in); got != want {
			t.Errorf("safe(%q) = %s, want %s", in, got, want)
		}
	}
}

func runCLI(t *testing.T, ctx context.Context, cfg *rest.Config, args ...string) (stdout, stderr string, err error) {
	t.Helper()
	return runCLIWithInput(t, ctx, cfg, "", args...)
}

func runCLIWithInput(t *testing.T, ctx context.Context, cfg *rest.Config, input string, args ...string) (stdout, stderr string, err error) {
	t.Helper()
	var outBuf, errBuf bytes.Buffer
	app := &App{
		Config: cfg,
		Stdin:  strings.NewReader(input),
		Stdout: &outBuf,
		Stderr: &errBuf,
	}
	cmd := app.NewRootCommand()
	cmd.SetArgs(args)
	err = cmd.ExecuteContext(ctx)
	return outBuf.String(), errBuf.String(), err
}

func applyDocs(t *testing.T, ctx context.Context, c client.Client, path string, targets ...client.Object) {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read %s: %v", path, err)
	}
	dec := yamlutil.NewYAMLOrJSONDecoder(bytes.NewReader(data), 4096)
	for _, obj := range targets {
		if err := dec.Decode(obj); err != nil {
			t.Fatalf("decode %s: %v", path, err)
		}
		if err := c.Create(ctx, obj); apierrors.IsAlreadyExists(err) {
			err = c.Get(ctx, client.ObjectKeyFromObject(obj), obj)
			if err != nil {
				t.Fatalf("get existing object from %s: %v", path, err)
			}
		} else if err != nil {
			t.Fatalf("create from %s: %v", path, err)
		}
	}
	var extra any
	if err := dec.Decode(&extra); !errors.Is(err, io.EOF) {
		t.Fatalf("unexpected extra doc in %s: %v", path, err)
	}
}

func TestCLIIntegration(t *testing.T) {
	scheme := runtime.NewScheme()
	for _, add := range []func(*runtime.Scheme) error{
		corev1.AddToScheme,
		rbacv1.AddToScheme,
		admissionv1.AddToScheme,
		v1alpha1.AddToScheme,
	} {
		if err := add(scheme); err != nil {
			t.Fatalf("add to scheme: %v", err)
		}
	}

	env := &envtest.Environment{
		CRDDirectoryPaths:     []string{filepath.Join("..", "..", "deploy", "crd", "bases")},
		ErrorIfCRDPathMissing: true,
	}
	env.ControlPlane.GetAPIServer().Configure().Set("authorization-mode", "Node,RBAC")
	baseCfg, err := env.Start()
	if err != nil {
		t.Fatalf("start envtest: %v", err)
	}
	t.Cleanup(func() {
		if err := env.Stop(); err != nil {
			t.Errorf("stop envtest: %v", err)
		}
	})

	ctx := context.Background()
	adminClient, err := client.New(baseCfg, client.Options{Scheme: scheme})
	if err != nil {
		t.Fatalf("create client: %v", err)
	}
	for _, ns := range []string{"jita", "app"} {
		if err := adminClient.Create(ctx, &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: ns}}); err != nil && !apierrors.IsAlreadyExists(err) {
			t.Fatalf("create namespace %s: %v", ns, err)
		}
	}
	requesterSA := &corev1.ServiceAccount{ObjectMeta: metav1.ObjectMeta{Name: "jita-requester", Namespace: "jita"}}
	if err := adminClient.Create(ctx, requesterSA); err != nil {
		t.Fatalf("create requester ServiceAccount: %v", err)
	}
	requesterUID := string(requesterSA.UID)

	var accessCatalog v1alpha1.AccessCatalog
	applyDocs(t, ctx, adminClient, filepath.Join("..", "..", "examples", "accesscatalog.yaml"), &accessCatalog)
	accessCatalog.Spec.Subjects = append(accessCatalog.Spec.Subjects, v1alpha1.Subject{
		Name:   "other-requester",
		Source: "kubernetes",
		When:   []v1alpha1.ClaimCondition{{Claim: "username", Values: []string{"system:serviceaccount:jita:other-requester"}}},
		Grants: []string{v1alpha1.WildcardAll},
	})
	accessCatalog.Spec.Approvers = append(accessCatalog.Spec.Approvers,
		v1alpha1.Approver{Name: "alice", Source: "kubernetes", When: []v1alpha1.ClaimCondition{{Claim: "username", Values: []string{"alice"}}}, Grants: []string{v1alpha1.WildcardAll}, Subjects: []string{v1alpha1.WildcardAll}},
		v1alpha1.Approver{Name: "platform-admins", Source: "kubernetes", When: []v1alpha1.ClaimCondition{{Claim: "groups", Values: []string{"platform-admins"}, NotValues: []string{"contractors"}}}, Grants: []string{v1alpha1.WildcardAll}, Subjects: []string{v1alpha1.WildcardAll}},
		v1alpha1.Approver{Name: "pod-leads", Source: "kubernetes", When: []v1alpha1.ClaimCondition{{Claim: "groups", Values: []string{"pod-leads"}}}, Grants: []string{"pod-exec"}, Subjects: []string{v1alpha1.WildcardAll}},
		v1alpha1.Approver{Name: "other-leads", Source: "kubernetes", When: []v1alpha1.ClaimCondition{{Claim: "groups", Values: []string{"other-leads"}}}, Grants: []string{v1alpha1.WildcardAll}, Subjects: []string{"other-requester"}},
	)
	if err := adminClient.Update(ctx, &accessCatalog); err != nil {
		t.Fatalf("add approver to AccessCatalog: %v", err)
	}
	var k8sAP v1alpha1.AccessProvider
	applyDocs(t, ctx, adminClient, filepath.Join("..", "..", "deploy", "controller", "accessprovider.yaml"), &k8sAP)

	var vap, catalogStatusVAP admissionv1.ValidatingAdmissionPolicy
	var vapBinding, catalogStatusBinding admissionv1.ValidatingAdmissionPolicyBinding
	applyDocs(t, ctx, adminClient, filepath.Join("..", "..", "deploy", "policy", "validatingadmissionpolicy.yaml"),
		&vap, &vapBinding, &catalogStatusVAP, &catalogStatusBinding)
	waitForValidatingAdmissionPolicy(t, ctx, adminClient)

	var requesterRole rbacv1.Role
	var requesterBinding rbacv1.RoleBinding
	var requesterClusterRole rbacv1.ClusterRole
	var requesterClusterBinding rbacv1.ClusterRoleBinding
	applyDocs(t, ctx, adminClient, filepath.Join("..", "..", "deploy", "rbac", "requester_rbac.yaml"),
		&requesterRole, &requesterClusterRole)
	var exampleRequesterSA corev1.ServiceAccount
	applyDocs(t, ctx, adminClient, filepath.Join("..", "..", "examples", "requester.yaml"),
		&exampleRequesterSA, &requesterBinding, &requesterClusterBinding)

	var approverRole rbacv1.Role
	var approverClusterRole rbacv1.ClusterRole
	applyDocs(t, ctx, adminClient, filepath.Join("..", "..", "deploy", "rbac", "approver_rbac.yaml"), &approverRole, &approverClusterRole)
	approverBinding := &rbacv1.RoleBinding{
		ObjectMeta: metav1.ObjectMeta{Name: "jita-approver-alice", Namespace: "jita"},
		RoleRef:    rbacv1.RoleRef{APIGroup: rbacv1.GroupName, Kind: "Role", Name: "jita-approver"},
		Subjects:   []rbacv1.Subject{{Kind: "User", Name: "alice", APIGroup: rbacv1.GroupName}},
	}
	approverCatalogBinding := &rbacv1.ClusterRoleBinding{
		ObjectMeta: metav1.ObjectMeta{Name: "jita-approver-catalog-alice"},
		RoleRef:    rbacv1.RoleRef{APIGroup: rbacv1.GroupName, Kind: "ClusterRole", Name: "jita-approver"},
		Subjects:   []rbacv1.Subject{{Kind: "User", Name: "alice", APIGroup: rbacv1.GroupName}},
	}
	groupApproverBinding := &rbacv1.RoleBinding{
		ObjectMeta: metav1.ObjectMeta{Name: "jita-approver-platform-admins", Namespace: "jita"},
		RoleRef:    rbacv1.RoleRef{APIGroup: rbacv1.GroupName, Kind: "Role", Name: "jita-approver"},
		Subjects:   []rbacv1.Subject{{Kind: "Group", Name: "platform-admins", APIGroup: rbacv1.GroupName}},
	}
	catalogReaderBinding := &rbacv1.ClusterRoleBinding{
		ObjectMeta: metav1.ObjectMeta{Name: "jita-approver-catalog-platform-admins"},
		RoleRef:    rbacv1.RoleRef{APIGroup: rbacv1.GroupName, Kind: "ClusterRole", Name: "jita-approver"},
		Subjects:   []rbacv1.Subject{{Kind: "Group", Name: "platform-admins", APIGroup: rbacv1.GroupName}},
	}
	for _, obj := range []client.Object{approverBinding, approverCatalogBinding, groupApproverBinding, catalogReaderBinding} {
		if err := adminClient.Create(ctx, obj); err != nil {
			t.Fatalf("create %T: %v", obj, err)
		}
	}

	k8sProv := k8sprovider.New()
	controllerCfg := rest.CopyConfig(baseCfg)
	controllerCfg.Impersonate = rest.ImpersonationConfig{
		UserName: "system:serviceaccount:jita-system:jita-controller",
		Groups:   []string{"system:masters"},
	}
	mgr, err := ctrl.NewManager(controllerCfg, ctrl.Options{
		Scheme:                 scheme,
		Cache:                  controller.CacheOptions("jita", k8sProv),
		Metrics:                metricsserver.Options{BindAddress: "0"},
		HealthProbeBindAddress: "0",
		LeaderElection:         false,
	})
	if err != nil {
		t.Fatalf("create manager: %v", err)
	}
	if err := (&controller.ProviderSyncReconciler{
		Client:    mgr.GetClient(),
		APIReader: mgr.GetAPIReader(),
	}).SetupWithManager(mgr); err != nil {
		t.Fatalf("setup provider sync reconciler: %v", err)
	}
	reconciler := &controller.AccessRequestReconciler{
		Client:    mgr.GetClient(),
		APIReader: mgr.GetAPIReader(),
		Providers: []provider.Provider{k8sProv},
		Namespace: "jita",
	}
	if err := reconciler.SetupWithManager(mgr); err != nil {
		t.Fatalf("setup reconciler: %v", err)
	}
	mgrCtx, cancelMgr := context.WithCancel(context.Background())
	mgrDone := make(chan error, 1)
	go func() { mgrDone <- mgr.Start(mgrCtx) }()
	t.Cleanup(func() {
		cancelMgr()
		if err := <-mgrDone; err != nil {
			t.Errorf("manager exited with error: %v", err)
		}
	})
	if !mgr.GetCache().WaitForCacheSync(mgrCtx) {
		t.Fatal("cache sync failed")
	}

	// Wait for ProviderSyncReconciler and GrantStatusReconciler to sync status.
	syncDeadline := time.Now().Add(10 * time.Second)
	for {
		var curAC v1alpha1.AccessCatalog
		var curAP v1alpha1.AccessProvider
		if err := adminClient.Get(ctx, types.NamespacedName{Name: "default"}, &curAC); err == nil &&
			curAC.Status.Providers["kubernetes"].Username != "" &&
			adminClient.Get(ctx, types.NamespacedName{Name: "kubernetes"}, &curAP) == nil &&
			len(curAP.Status.Grants) == len(accessCatalog.Spec.Grants) {
			break
		}
		if time.Now().After(syncDeadline) {
			t.Fatal("timed out waiting for AccessCatalog.status.providers and AccessProvider.status.grants sync")
		}
		time.Sleep(50 * time.Millisecond)
	}

	requesterCfg := rest.CopyConfig(baseCfg)
	requesterCfg.Impersonate = rest.ImpersonationConfig{
		UserName: "system:serviceaccount:jita:jita-requester",
		UID:      requesterUID,
		Groups:   []string{"system:serviceaccounts", "system:serviceaccounts:jita"},
	}
	approverCfg := rest.CopyConfig(baseCfg)
	approverCfg.Impersonate = rest.ImpersonationConfig{
		UserName: "alice",
		Groups:   []string{"system:authenticated"},
	}

	groupApproverCfg := rest.CopyConfig(baseCfg)
	groupApproverCfg.Impersonate = rest.ImpersonationConfig{
		UserName: "heidi",
		Groups:   []string{"system:authenticated", "platform-admins"},
	}

	findNewestRequest := func(t *testing.T, prefix string) string {
		t.Helper()
		deadline := time.Now().Add(10 * time.Second)
		for time.Now().Before(deadline) {
			var list v1alpha1.AccessRequestList
			if err := adminClient.List(ctx, &list, client.InNamespace("jita")); err == nil {
				for i := range list.Items {
					if strings.HasPrefix(list.Items[i].Name, prefix) && list.Items[i].Status.Phase == v1alpha1.PhasePending {
						return list.Items[i].Name
					}
				}
			}
			time.Sleep(50 * time.Millisecond)
		}
		t.Fatalf("timed out waiting for pending request with prefix %q", prefix)
		return ""
	}

	requesterSubject := v1alpha1.SubjectDetails{
		Entry: "jita-requester",
		Claims: map[string]v1alpha1.ClaimRecord{
			"username": {Matched: "system:serviceaccount:jita:jita-requester"},
		},
	}

	t.Run("grants lists catalog grants with target displayName and availability", func(t *testing.T) {
		out, _, err := runCLI(t, ctx, requesterCfg, "grants")
		if err != nil {
			t.Fatalf("jita grants failed: %v", err)
		}
		for _, want := range []string{"pod-exec", "kubernetes", "Namespace", "available", "cluster-admin"} {
			if !strings.Contains(out, want) {
				t.Fatalf("jita grants missing %q:\n%s", want, out)
			}
		}

		// Adding a grant with invalid provider config marks it unavailable in
		// jita grants.
		var curAC v1alpha1.AccessCatalog
		if err := adminClient.Get(ctx, types.NamespacedName{Name: "default"}, &curAC); err != nil {
			t.Fatalf("get catalog: %v", err)
		}
		origGrants := append([]v1alpha1.CatalogGrant(nil), curAC.Spec.Grants...)
		curAC.Spec.Grants = append(curAC.Spec.Grants, v1alpha1.CatalogGrant{
			Name:            "broken-grant",
			Provider:        "kubernetes",
			Target:          v1alpha1.TargetRequired,
			DefaultDuration: metav1.Duration{Duration: 15 * time.Minute},
			MaxDuration:     metav1.Duration{Duration: time.Hour},
		})
		if err := adminClient.Update(ctx, &curAC); err != nil {
			t.Fatalf("add broken grant: %v", err)
		}
		t.Cleanup(func() {
			var restore v1alpha1.AccessCatalog
			if err := adminClient.Get(ctx, types.NamespacedName{Name: "default"}, &restore); err == nil {
				restore.Spec.Grants = origGrants
				if err := adminClient.Update(ctx, &restore); err == nil {
					deadline := time.Now().Add(5 * time.Second)
					for time.Now().Before(deadline) {
						var ap v1alpha1.AccessProvider
						if adminClient.Get(ctx, types.NamespacedName{Name: "kubernetes"}, &ap) == nil &&
							ap.Status.ObservedCatalogGeneration == restore.Generation {
							break
						}
						time.Sleep(25 * time.Millisecond)
					}
				}
			}
		})
		waitBroken := time.Now().Add(10 * time.Second)
		for {
			out, _, err = runCLI(t, ctx, requesterCfg, "grants")
			if err == nil && strings.Contains(out, "broken-grant") && strings.Contains(out, "unavailable") {
				break
			}
			if time.Now().After(waitBroken) {
				t.Fatalf("timed out waiting for broken-grant unavailable in jita grants:\n%s (err=%v)", out, err)
			}
			time.Sleep(50 * time.Millisecond)
		}
	})

	t.Run("a group approver's approval records matched and absent claims", func(t *testing.T) {
		done := make(chan error, 1)
		go func() {
			_, _, err := runCLI(t, ctx, requesterCfg, "request", "pod-exec", "app", "15m", "group approval")
			done <- err
		}()
		reqName := findNewestRequest(t, "pod-exec-")
		if _, _, err := runCLI(t, ctx, groupApproverCfg, "approve", "--yes", reqName); err != nil {
			t.Fatalf("jita approve as a group approver failed: %v", err)
		}
		if err := <-done; err != nil {
			t.Fatalf("jita request failed: %v", err)
		}
		var ar v1alpha1.AccessRequest
		if err := adminClient.Get(ctx, types.NamespacedName{Namespace: "jita", Name: reqName}, &ar); err != nil {
			t.Fatalf("get request: %v", err)
		}
		if ar.Spec.RequesterUID != requesterUID {
			t.Fatalf("spec.requesterUID = %q, want %q", ar.Spec.RequesterUID, requesterUID)
		}
		if len(ar.Status.Approvals) != 1 {
			t.Fatalf("approvals = %+v, want 1 entry", ar.Status.Approvals)
		}
		ap := ar.Status.Approvals[0]
		rec := ap.Claims["groups"]
		if ap.By != "kubernetes:heidi" ||
			ap.RecordedBy != "heidi" ||
			ap.Entry != "platform-admins" ||
			rec.Matched != "platform-admins" ||
			len(rec.Absent) != 1 || rec.Absent[0] != "contractors" {
			t.Fatalf("approval = %+v, want kubernetes:heidi recordedBy=heidi entry=platform-admins via groups={matched:platform-admins absent:[contractors]}", ap)
		}
		if _, _, err := runCLI(t, ctx, requesterCfg, "release", reqName); err != nil {
			t.Fatalf("release: %v", err)
		}
	})

	t.Run("fallback to username explains catalog read failure when policy rejects", func(t *testing.T) {
		noCatalogBinding := &rbacv1.RoleBinding{
			ObjectMeta: metav1.ObjectMeta{Name: "jita-approver-nocatalog", Namespace: "jita"},
			RoleRef:    rbacv1.RoleRef{APIGroup: rbacv1.GroupName, Kind: "Role", Name: "jita-approver"},
			Subjects:   []rbacv1.Subject{{Kind: "User", Name: "no-catalog-group-user", APIGroup: rbacv1.GroupName}},
		}
		if err := adminClient.Create(ctx, noCatalogBinding); err != nil {
			t.Fatalf("create binding: %v", err)
		}
		noCatalogCfg := rest.CopyConfig(baseCfg)
		noCatalogCfg.Impersonate = rest.ImpersonationConfig{
			UserName: "no-catalog-group-user",
			Groups:   []string{"system:authenticated", "pod-leads"},
		}
		req := &v1alpha1.AccessRequest{
			ObjectMeta: metav1.ObjectMeta{GenerateName: "pod-exec-", Namespace: "jita"},
			Spec: v1alpha1.AccessRequestSpec{
				Requester:    v1alpha1.ServiceAccountReference{Namespace: "jita", Name: "jita-requester"},
				RequesterUID: requesterUID,
				Subject:      requesterSubject,
				Grant:        "pod-exec",
				Target:       "app",
				Reason:       "fallback test",
			},
		}
		reqClient, err := client.New(requesterCfg, client.Options{Scheme: scheme})
		if err != nil {
			t.Fatalf("create requester client: %v", err)
		}
		if err := reqClient.Create(ctx, req); err != nil {
			t.Fatalf("create request: %v", err)
		}
		reqName := findNewestRequest(t, req.Name)
		_, _, err = runCLI(t, ctx, noCatalogCfg, "approve", "--yes", reqName)
		if err == nil || !strings.Contains(err.Error(), "could not read AccessCatalog") || !strings.Contains(err.Error(), "fell back to username claim only") {
			t.Fatalf("expected clear catalog-read fallback error, got %v", err)
		}
		if _, _, err := runCLI(t, ctx, requesterCfg, "release", reqName); err != nil {
			t.Fatalf("release: %v", err)
		}
	})

	t.Run("a grant-scoped CLI group approver can approve only its grants", func(t *testing.T) {
		podLeadBinding := &rbacv1.RoleBinding{
			ObjectMeta: metav1.ObjectMeta{Name: "jita-approver-pod-leads", Namespace: "jita"},
			RoleRef:    rbacv1.RoleRef{APIGroup: rbacv1.GroupName, Kind: "Role", Name: "jita-approver"},
			Subjects:   []rbacv1.Subject{{Kind: "Group", Name: "pod-leads", APIGroup: rbacv1.GroupName}},
		}
		podLeadCatalog := &rbacv1.ClusterRoleBinding{
			ObjectMeta: metav1.ObjectMeta{Name: "jita-approver-catalog-pod-leads"},
			RoleRef:    rbacv1.RoleRef{APIGroup: rbacv1.GroupName, Kind: "ClusterRole", Name: "jita-approver"},
			Subjects:   []rbacv1.Subject{{Kind: "Group", Name: "pod-leads", APIGroup: rbacv1.GroupName}},
		}
		for _, obj := range []client.Object{podLeadBinding, podLeadCatalog} {
			if err := adminClient.Create(ctx, obj); err != nil {
				t.Fatalf("create %T: %v", obj, err)
			}
		}
		leadCfg := rest.CopyConfig(baseCfg)
		leadCfg.Impersonate = rest.ImpersonationConfig{
			UserName: "ivan",
			Groups:   []string{"system:authenticated", "pod-leads"},
		}
		// Cannot approve cluster-admin.
		reqCluster := &v1alpha1.AccessRequest{
			ObjectMeta: metav1.ObjectMeta{GenerateName: "cluster-admin-", Namespace: "jita"},
			Spec: v1alpha1.AccessRequestSpec{
				Requester:    v1alpha1.ServiceAccountReference{Namespace: "jita", Name: "jita-requester"},
				RequesterUID: requesterUID,
				Subject:      requesterSubject,
				Grant:        "cluster-admin",
				Reason:       "check",
			},
		}
		reqClient, err := client.New(requesterCfg, client.Options{Scheme: scheme})
		if err != nil {
			t.Fatalf("create requester client: %v", err)
		}
		if err := reqClient.Create(ctx, reqCluster); err != nil {
			t.Fatalf("create cluster-admin request: %v", err)
		}
		clusterName := findNewestRequest(t, reqCluster.Name)
		if _, _, err := runCLI(t, ctx, leadCfg, "approve", "--yes", clusterName); err == nil {
			t.Fatal("expected pod-leads to be refused approving cluster-admin")
		}
		if _, _, err := runCLI(t, ctx, requesterCfg, "release", clusterName); err != nil {
			t.Fatalf("release cluster request: %v", err)
		}

		// Can approve pod-exec and records group pod-leads.
		done := make(chan error, 1)
		go func() {
			_, _, err := runCLI(t, ctx, requesterCfg, "request", "pod-exec", "app", "15m", "lead approval")
			done <- err
		}()
		podName := findNewestRequest(t, "pod-exec-")
		if _, _, err := runCLI(t, ctx, leadCfg, "approve", "--yes", podName); err != nil {
			t.Fatalf("pod-leads approve pod-exec failed: %v", err)
		}
		if err := <-done; err != nil {
			t.Fatalf("request failed: %v", err)
		}
		var ar v1alpha1.AccessRequest
		if err := adminClient.Get(ctx, types.NamespacedName{Namespace: "jita", Name: podName}, &ar); err != nil {
			t.Fatalf("get request: %v", err)
		}
		if len(ar.Status.Approvals) != 1 || ar.Status.Approvals[0].By != "kubernetes:ivan" || ar.Status.Approvals[0].Entry != "pod-leads" || ar.Status.Approvals[0].Claims["groups"].Matched != "pod-leads" {
			t.Fatalf("approvals = %+v, want kubernetes:ivan entry=pod-leads via groups={matched:pod-leads}", ar.Status.Approvals)
		}
		if _, _, err := runCLI(t, ctx, requesterCfg, "release", podName); err != nil {
			t.Fatalf("release: %v", err)
		}
	})

	t.Run("a subject-scoped CLI group approver can approve only its subjects", func(t *testing.T) {
		otherLeadBinding := &rbacv1.RoleBinding{
			ObjectMeta: metav1.ObjectMeta{Name: "jita-approver-other-leads", Namespace: "jita"},
			RoleRef:    rbacv1.RoleRef{APIGroup: rbacv1.GroupName, Kind: "Role", Name: "jita-approver"},
			Subjects:   []rbacv1.Subject{{Kind: "Group", Name: "other-leads", APIGroup: rbacv1.GroupName}},
		}
		otherLeadCatalog := &rbacv1.ClusterRoleBinding{
			ObjectMeta: metav1.ObjectMeta{Name: "jita-approver-catalog-other-leads"},
			RoleRef:    rbacv1.RoleRef{APIGroup: rbacv1.GroupName, Kind: "ClusterRole", Name: "jita-approver"},
			Subjects:   []rbacv1.Subject{{Kind: "Group", Name: "other-leads", APIGroup: rbacv1.GroupName}},
		}
		for _, obj := range []client.Object{otherLeadBinding, otherLeadCatalog} {
			if err := adminClient.Create(ctx, obj); err != nil {
				t.Fatalf("create %T: %v", obj, err)
			}
		}
		otherLeadCfg := rest.CopyConfig(baseCfg)
		otherLeadCfg.Impersonate = rest.ImpersonationConfig{
			UserName: "judy",
			Groups:   []string{"system:authenticated", "other-leads"},
		}

		// Cannot approve or deny a request from jita-requester (only covers other-requester).
		req := &v1alpha1.AccessRequest{
			ObjectMeta: metav1.ObjectMeta{GenerateName: "pod-exec-", Namespace: "jita"},
			Spec: v1alpha1.AccessRequestSpec{
				Requester:    v1alpha1.ServiceAccountReference{Namespace: "jita", Name: "jita-requester"},
				RequesterUID: requesterUID,
				Subject:      requesterSubject,
				Grant:        "pod-exec",
				Target:       "app",
				Reason:       "subject scope check",
			},
		}
		reqClient, err := client.New(requesterCfg, client.Options{Scheme: scheme})
		if err != nil {
			t.Fatalf("create requester client: %v", err)
		}
		if err := reqClient.Create(ctx, req); err != nil {
			t.Fatalf("create request: %v", err)
		}
		reqName := findNewestRequest(t, req.Name)
		if _, _, err := runCLI(t, ctx, otherLeadCfg, "approve", "--yes", reqName); err == nil {
			t.Fatal("expected other-leads to be refused approving a jita-requester request")
		}
		if _, _, err := runCLI(t, ctx, otherLeadCfg, "deny", reqName); err == nil {
			t.Fatal("expected other-leads to be refused denying a jita-requester request")
		}
		if _, _, err := runCLI(t, ctx, requesterCfg, "release", reqName); err != nil {
			t.Fatalf("release: %v", err)
		}
	})

	t.Run("request, approve, ls, and release", func(t *testing.T) {
		reqDone := make(chan struct {
			stdout string
			err    error
		}, 1)
		go func() {
			out, _, err := runCLI(t, ctx, requesterCfg, "request", "secrets-reader", "app", "30m", "read config")
			reqDone <- struct {
				stdout string
				err    error
			}{stdout: out, err: err}
		}()

		reqName := findNewestRequest(t, "secrets-reader-")

		out, prompt, err := runCLIWithInput(t, ctx, approverCfg, "y\n", "approve", reqName)
		if err != nil {
			t.Fatalf("jita approve failed: %v", err)
		}
		if !strings.Contains(out, "approved "+reqName+" as kubernetes:alice") {
			t.Fatalf("unexpected approve output: %q", out)
		}
		for _, want := range []string{"jita/jita-requester", "secrets-reader", "Namespace:", "app", "30m0s", "read config", "Approve this request? [y/N]"} {
			if !strings.Contains(prompt, want) {
				t.Fatalf("approve prompt is missing %q:\n%s", want, prompt)
			}
		}

		res := <-reqDone
		if res.err != nil {
			t.Fatalf("jita request failed: %v (stdout=%q)", res.err, res.stdout)
		}
		if !strings.Contains(res.stdout, reqName) || !strings.Contains(res.stdout, "granted:") {
			t.Fatalf("unexpected request stdout: %q", res.stdout)
		}

		var created v1alpha1.AccessRequest
		if err := adminClient.Get(ctx, types.NamespacedName{Namespace: "jita", Name: reqName}, &created); err != nil {
			t.Fatalf("get request: %v", err)
		}
		wantRequester := v1alpha1.ServiceAccountReference{Namespace: "jita", Name: "jita-requester"}
		if created.Spec.Requester != wantRequester {
			t.Fatalf("spec.requester = %+v, want %+v", created.Spec.Requester, wantRequester)
		}

		lsOut, _, err := runCLI(t, ctx, requesterCfg, "ls")
		if err != nil {
			t.Fatalf("jita ls failed: %v", err)
		}
		if !strings.Contains(lsOut, reqName) || !strings.Contains(lsOut, "jita/jita-requester") || !strings.Contains(lsOut, "Granted") || !strings.Contains(lsOut, "kubernetes:alice") {
			t.Fatalf("unexpected ls output:\n%s", lsOut)
		}

		relOut, _, err := runCLI(t, ctx, requesterCfg, "release", reqName)
		if err != nil {
			t.Fatalf("jita release failed: %v", err)
		}
		if !strings.Contains(relOut, "released "+reqName) {
			t.Fatalf("unexpected release output: %q", relOut)
		}

		relOut2, _, err := runCLI(t, ctx, requesterCfg, "release", reqName)
		if err != nil {
			t.Fatalf("second jita release failed: %v", err)
		}
		if !strings.Contains(relOut2, "already released") {
			t.Fatalf("unexpected second release output: %q", relOut2)
		}
	})

	t.Run("approve does nothing unless confirmed, and escapes what it shows", func(t *testing.T) {
		ar := &v1alpha1.AccessRequest{
			ObjectMeta: metav1.ObjectMeta{GenerateName: "pod-exec-", Namespace: "jita"},
			Spec: v1alpha1.AccessRequestSpec{
				Requester:    v1alpha1.ServiceAccountReference{Namespace: "jita", Name: "jita-requester"},
				RequesterUID: requesterUID,
				Subject:      requesterSubject,
				Grant:        "pod-exec",
				Target:       "app",
				Reason:       "fix\x1b[2K\rapproved by everyone",
			},
		}
		requesterClient, err := client.New(requesterCfg, client.Options{Scheme: scheme})
		if err != nil {
			t.Fatalf("create requester client: %v", err)
		}
		if err := requesterClient.Create(ctx, ar); err != nil {
			t.Fatalf("create request: %v", err)
		}
		reqName := findNewestRequest(t, ar.Name)

		for _, input := range []string{"", "n\n", "maybe\n"} {
			_, prompt, err := runCLIWithInput(t, ctx, approverCfg, input, "approve", reqName)
			var exitErr *ExitError
			if !errors.As(err, &exitErr) || exitErr.Code != 1 {
				t.Fatalf("expected ExitError(1) for input %q, got %v", input, err)
			}
			if strings.ContainsRune(prompt, '\x1b') || !strings.Contains(prompt, `"fix\x1b[2K\rapproved by everyone"`) {
				t.Fatalf("approve prompt doesn't escape the reason:\n%q", prompt)
			}
		}
		var cur v1alpha1.AccessRequest
		if err := adminClient.Get(ctx, client.ObjectKeyFromObject(ar), &cur); err != nil {
			t.Fatalf("get request: %v", err)
		}
		if cur.Status.Phase != v1alpha1.PhasePending {
			t.Fatalf("phase = %q, want Pending after declining", cur.Status.Phase)
		}
		if _, _, err := runCLI(t, ctx, approverCfg, "deny", reqName); err != nil {
			t.Fatalf("deny: %v", err)
		}
	})

	t.Run("request refuses identities that aren't ServiceAccounts", func(t *testing.T) {
		_, _, err := runCLI(t, ctx, approverCfg, "request", "secrets-reader", "app", "30m", "not a service account")
		if err == nil || !strings.Contains(err.Error(), "must be created by a ServiceAccount") {
			t.Fatalf("expected a non-ServiceAccount request to fail, got %v", err)
		}
	})

	t.Run("request and deny exits with code 1", func(t *testing.T) {
		reqDone := make(chan error, 1)
		go func() {
			_, _, err := runCLI(t, ctx, requesterCfg, "request", "pod-operator", "app", "30m", "restart pod")
			reqDone <- err
		}()

		reqName := findNewestRequest(t, "pod-operator-")
		if _, _, err := runCLI(t, ctx, approverCfg, "deny", reqName, "--reason", "not needed"); err != nil {
			t.Fatalf("jita deny failed: %v", err)
		}

		err := <-reqDone
		var exitErr *ExitError
		if !errors.As(err, &exitErr) || exitErr.Code != 1 {
			t.Fatalf("expected ExitError(1), got %v", err)
		}
	})

	t.Run("revoke deletes binding", func(t *testing.T) {
		reqDone := make(chan error, 1)
		go func() {
			_, _, err := runCLI(t, ctx, requesterCfg, "request", "cluster-admin", "15m", "check cluster")
			reqDone <- err
		}()

		reqName := findNewestRequest(t, "cluster-admin-")
		if _, _, err := runCLI(t, ctx, approverCfg, "approve", "--yes", reqName); err != nil {
			t.Fatalf("approve failed: %v", err)
		}
		if err := <-reqDone; err != nil {
			t.Fatalf("request failed: %v", err)
		}

		if _, _, err := runCLI(t, ctx, approverCfg, "revoke", reqName); err != nil {
			t.Fatalf("revoke failed: %v", err)
		}

		deadline := time.Now().Add(10 * time.Second)
		for time.Now().Before(deadline) {
			var ar v1alpha1.AccessRequest
			if err := adminClient.Get(ctx, types.NamespacedName{Namespace: "jita", Name: reqName}, &ar); err == nil && ar.Status.Phase == v1alpha1.PhaseRevoked {
				var crb rbacv1.ClusterRoleBinding
				if apierrors.IsNotFound(adminClient.Get(ctx, types.NamespacedName{Name: ar.Status.GrantRef}, &crb)) {
					return
				}
			}
			time.Sleep(50 * time.Millisecond)
		}
		t.Fatal("timed out waiting for revoked binding deletion")
	})

	t.Run("run stops the command with SIGTERM and releases when cancelled", func(t *testing.T) {
		runCtx, cancel := context.WithCancel(ctx)
		defer cancel()
		runDone := make(chan error, 1)
		go func() {
			_, _, err := runCLI(t, runCtx, requesterCfg, "run", "pod-exec", "app", "15m", "interrupted", "--", "sh", "-c", "exec sleep 30")
			runDone <- err
		}()

		reqName := findNewestRequest(t, "pod-exec-")
		if _, _, err := runCLI(t, ctx, approverCfg, "approve", "--yes", reqName); err != nil {
			t.Fatalf("approve failed: %v", err)
		}
		deadline := time.Now().Add(10 * time.Second)
		for {
			var ar v1alpha1.AccessRequest
			if err := adminClient.Get(ctx, types.NamespacedName{Namespace: "jita", Name: reqName}, &ar); err == nil && ar.Status.Phase == v1alpha1.PhaseGranted {
				break
			}
			if time.Now().After(deadline) {
				t.Fatal("timed out waiting for Granted")
			}
			time.Sleep(50 * time.Millisecond)
		}
		time.Sleep(500 * time.Millisecond)
		cancel()

		err := <-runDone
		var exitErr *ExitError
		if !errors.As(err, &exitErr) || exitErr.Code != 128+15 {
			t.Fatalf("expected ExitError(143) for a command stopped by SIGTERM, got %v", err)
		}
		var ar v1alpha1.AccessRequest
		if err := adminClient.Get(ctx, types.NamespacedName{Namespace: "jita", Name: reqName}, &ar); err != nil {
			t.Fatalf("get request: %v", err)
		}
		if !ar.Spec.Released {
			t.Fatalf("expected request %s to be released after cancellation", reqName)
		}
	})

	t.Run("run preserves command flags, propagates exit code, and always releases", func(t *testing.T) {
		runDone := make(chan struct {
			stdout string
			err    error
		}, 1)
		go func() {
			out, _, err := runCLI(t, ctx, requesterCfg, "run", "pod-exec", "app", "15m", "run echo", "--", "sh", "-c", "printf '%s' 'hello-world'")
			runDone <- struct {
				stdout string
				err    error
			}{stdout: out, err: err}
		}()

		reqName1 := findNewestRequest(t, "pod-exec-")
		if _, _, err := runCLI(t, ctx, approverCfg, "approve", "--yes", reqName1); err != nil {
			t.Fatalf("approve failed: %v", err)
		}
		res1 := <-runDone
		if res1.err != nil {
			t.Fatalf("jita run failed: %v", res1.err)
		}
		if res1.stdout != "hello-world" {
			t.Fatalf("stdout = %q, want %q", res1.stdout, "hello-world")
		}

		var ar1 v1alpha1.AccessRequest
		if err := adminClient.Get(ctx, types.NamespacedName{Namespace: "jita", Name: reqName1}, &ar1); err != nil {
			t.Fatalf("get request: %v", err)
		}
		if !ar1.Spec.Released {
			t.Fatalf("expected request %s to be released after run", reqName1)
		}

		runDone2 := make(chan error, 1)
		go func() {
			_, _, err := runCLI(t, ctx, requesterCfg, "run", "namespace-admin", "app", "15m", "failing cmd", "--", "sh", "-c", "exit 42")
			runDone2 <- err
		}()

		reqName2 := findNewestRequest(t, "namespace-admin-")
		if _, _, err := runCLI(t, ctx, approverCfg, "approve", "--yes", reqName2); err != nil {
			t.Fatalf("approve failed: %v", err)
		}
		err2 := <-runDone2
		var exitErr *ExitError
		if !errors.As(err2, &exitErr) || exitErr.Code != 42 {
			t.Fatalf("expected ExitError(42), got %v", err2)
		}

		var ar2 v1alpha1.AccessRequest
		if err := adminClient.Get(ctx, types.NamespacedName{Namespace: "jita", Name: reqName2}, &ar2); err != nil {
			t.Fatalf("get request: %v", err)
		}
		if !ar2.Spec.Released {
			t.Fatalf("expected request %s to be released even after non-zero exit", reqName2)
		}
	})
}

func waitForValidatingAdmissionPolicy(t *testing.T, ctx context.Context, c client.Client) {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		probe := &v1alpha1.AccessRequest{
			ObjectMeta: metav1.ObjectMeta{GenerateName: "vap-probe-", Namespace: "jita"},
			Spec: v1alpha1.AccessRequestSpec{
				Requester:    v1alpha1.ServiceAccountReference{Namespace: "jita", Name: "jita-requester"},
				RequesterUID: "00000000-0000-0000-0000-000000000000",
				Subject: v1alpha1.SubjectDetails{
					Entry: "jita-requester",
					Claims: map[string]v1alpha1.ClaimRecord{
						"username": {Matched: "system:serviceaccount:jita:jita-requester"},
					},
				},
				Grant:  "not-a-real-grant",
				Target: "app",
				Reason: "probe",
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
