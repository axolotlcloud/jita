package cephactuator

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	rbacv1 "k8s.io/api/rbac/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/client-go/tools/clientcmd"
	clientcmdapi "k8s.io/client-go/tools/clientcmd/api"
)

// TestAdmissionProbeScript runs hack/ceph-actuator/probe-admission.sh, as
// an operator would at the end of stage 1, against a cluster holding only
// the scaffolding: Restricted Pod Security enforced, and no CephClient,
// keyring, Certificate, or workload.
func TestAdmissionProbeScript(t *testing.T) {
	kubectl, err := exec.LookPath("kubectl")
	if err != nil {
		t.Skip("kubectl is not on PATH")
	}
	cfg, cs := startEnvtest(t, filepath.Join("testdata", "crds.yaml"))
	ctx := context.Background()
	e := &admissionEnv{t: t, cfg: cfg, ctx: ctx}

	ps, bs := vapObjects(t, testImage)
	for _, p := range ps {
		must(cs.AdmissionregistrationV1().ValidatingAdmissionPolicies().Create(ctx, p, metav1.CreateOptions{}))(t)
	}
	for _, b := range bs {
		must(cs.AdmissionregistrationV1().ValidatingAdmissionPolicyBindings().Create(ctx, b, metav1.CreateOptions{}))(t)
	}
	// Argo CD's application controller holds cluster-wide rights in the
	// cluster (the probes impersonate it without system:masters).
	must(cs.RbacV1().ClusterRoleBindings().Create(ctx, &rbacv1.ClusterRoleBinding{
		ObjectMeta: metav1.ObjectMeta{Name: "argocd-application-controller"},
		RoleRef:    rbacv1.RoleRef{APIGroup: "rbac.authorization.k8s.io", Kind: "ClusterRole", Name: "cluster-admin"},
		Subjects:   []rbacv1.Subject{{Kind: "ServiceAccount", Namespace: "argocd", Name: "argocd-application-controller"}},
	}, metav1.CreateOptions{}))(t)
	argo := e.cs(userArgo)
	nsObj := manifest[corev1.Namespace](t, "scaffolding/namespace.yaml", "Namespace")
	deadline := time.Now().Add(30 * time.Second)
	for {
		_, err := e.cs(userAdmin).CoreV1().Namespaces().Create(ctx, nsObj.DeepCopy(), metav1.CreateOptions{DryRun: []string{metav1.DryRunAll}})
		if err != nil && strings.Contains(err.Error(), writersPolicy) {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("policies not enforced: %v", err)
		}
		time.Sleep(200 * time.Millisecond)
	}
	// The rest of stage 1, as Argo CD applies it.
	must(argo.CoreV1().Namespaces().Create(ctx, nsObj, metav1.CreateOptions{}))(t)
	must(argo.CoreV1().ServiceAccounts(ns).Create(ctx, manifest[corev1.ServiceAccount](t, "scaffolding/serviceaccount.yaml", "ServiceAccount"), metav1.CreateOptions{}))(t)
	must(argo.CoreV1().Services(ns).Create(ctx, manifest[corev1.Service](t, "scaffolding/service.yaml", "Service"), metav1.CreateOptions{}))(t)
	for _, n := range []string{"jita-system", "rook-ceph"} {
		must(cs.CoreV1().Namespaces().Create(ctx, &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: n}}, metav1.CreateOptions{}))(t)
	}
	for _, u := range readManifests(t, "scaffolding/rbac.yaml") {
		if u.GetKind() == "Role" && u.GetNamespace() == ns {
			var r rbacv1.Role
			allowed(t, "convert", runtime.DefaultUnstructuredConverter.FromUnstructured(u.Object, &r))
			must(argo.RbacV1().Roles(ns).Create(ctx, &r, metav1.CreateOptions{}))(t)
		}
	}

	kubeconfig := filepath.Join(t.TempDir(), "kubeconfig")
	allowed(t, "write kubeconfig", clientcmd.WriteToFile(clientcmdapi.Config{
		Clusters:       map[string]*clientcmdapi.Cluster{"envtest": {Server: cfg.Host, CertificateAuthorityData: cfg.CAData}},
		AuthInfos:      map[string]*clientcmdapi.AuthInfo{"admin": {ClientCertificateData: cfg.CertData, ClientKeyData: cfg.KeyData}},
		Contexts:       map[string]*clientcmdapi.Context{"envtest": {Cluster: "envtest", AuthInfo: "admin"}},
		CurrentContext: "envtest",
	}, kubeconfig))
	run := func() (string, error) {
		cmd := exec.Command("bash", filepath.Join("..", "..", "hack", "ceph-actuator", "probe-admission.sh"), "--image", testImage, cfg.Host)
		cmd.Env = append(os.Environ(), "KUBECONFIG="+kubeconfig, "PATH="+filepath.Dir(kubectl)+":"+os.Getenv("PATH"))
		out, err := cmd.CombinedOutput()
		return string(out), err
	}

	out, err := run()
	if err != nil {
		t.Fatalf("probes failed on a staged install: %v\n%s", err, out)
	}
	if strings.Count(out, "ok   ") != 6 {
		t.Fatalf("want 6 passing probes:\n%s", out)
	}
	t.Log(out)

	// Without the template binding, its probe must fail.
	allowed(t, "delete the template binding", cs.AdmissionregistrationV1().ValidatingAdmissionPolicyBindings().Delete(ctx, templatePolicy, metav1.DeleteOptions{}))
	deadline = time.Now().Add(30 * time.Second)
	for {
		out, err = run()
		if err != nil && strings.Contains(out, "FAIL") && strings.Contains(out, "another image was admitted") {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("the probes still pass without the template binding:\n%s", out)
		}
		time.Sleep(time.Second)
	}
}
