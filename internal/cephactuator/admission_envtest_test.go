package cephactuator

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
	appsv1 "k8s.io/api/apps/v1"
	authenticationv1 "k8s.io/api/authentication/v1"
	corev1 "k8s.io/api/core/v1"
	discoveryv1 "k8s.io/api/discovery/v1"
	networkingv1 "k8s.io/api/networking/v1"
	policyv1 "k8s.io/api/policy/v1"
	rbacv1 "k8s.io/api/rbac/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	yamlutil "k8s.io/apimachinery/pkg/util/yaml"
	"k8s.io/client-go/dynamic"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/kubernetes/scheme"
	"k8s.io/client-go/rest"
	"k8s.io/utils/ptr"
)

const ns = "jita-ceph-actuator"

// Identities the writers policy names.
const (
	userArgo       = "system:serviceaccount:argocd:argocd-application-controller"
	userDC         = "system:serviceaccount:kube-system:deployment-controller"
	userRSC        = "system:serviceaccount:kube-system:replicaset-controller"
	userESC        = "system:serviceaccount:kube-system:endpointslice-controller"
	userEPC        = "system:serviceaccount:kube-system:endpoint-controller"
	userGC         = "system:serviceaccount:kube-system:generic-garbage-collector"
	userNSC        = "system:serviceaccount:kube-system:namespace-controller"
	userRootCA     = "system:serviceaccount:kube-system:root-ca-cert-publisher"
	userSAC        = "system:serviceaccount:kube-system:service-account-controller"
	userScheduler  = "system:kube-scheduler"
	userKubelet    = "system:node:node-1"
	userCertMgr    = "system:serviceaccount:cert-manager:cert-manager"
	userSealed     = "system:serviceaccount:kube-system:sealed-secrets-controller"
	userCilium     = "system:serviceaccount:kube-system:cilium"
	userAdmin      = "kubernetes-admin"
	writersPolicy  = "jita-ceph-actuator-writers"
	templatePolicy = "jita-ceph-actuator-template"
	certsPolicy    = "jita-ceph-actuator-certificates"
)

type admissionEnv struct {
	t   *testing.T
	cfg *rest.Config
	ctx context.Context
}

// as returns clients that act as user. Every identity is also in
// system:masters, so RBAC allows everything and only admission decides.
func (e *admissionEnv) as(user string, groups ...string) (kubernetes.Interface, dynamic.Interface) {
	cfg := rest.CopyConfig(e.cfg)
	cfg.Impersonate = rest.ImpersonationConfig{UserName: user, Groups: append([]string{"system:masters", "system:authenticated"}, groups...)}
	return must(kubernetes.NewForConfig(cfg))(e.t), must(dynamic.NewForConfig(cfg))(e.t)
}

func (e *admissionEnv) cs(user string, groups ...string) kubernetes.Interface {
	c, _ := e.as(user, groups...)
	return c
}

func (e *admissionEnv) dyn(user string) dynamic.Interface {
	_, d := e.as(user)
	return d
}

func allowed(t *testing.T, what string, err error) {
	t.Helper()
	if err != nil {
		t.Fatalf("%s: %v", what, err)
	}
}

func denied(t *testing.T, what, policy string, err error) {
	t.Helper()
	if err == nil {
		t.Fatalf("%s: allowed, want a denial by %s", what, policy)
	}
	if !strings.Contains(err.Error(), "ValidatingAdmissionPolicy '"+policy+"'") {
		t.Fatalf("%s: %v, want a denial by %s", what, err, policy)
	}
}

// deniedByAny is denied for a request more than one policy refuses; which
// one the API server reports first varies.
func deniedByAny(t *testing.T, what string, err error, policies ...string) {
	t.Helper()
	for _, p := range policies {
		if err != nil && strings.Contains(err.Error(), "ValidatingAdmissionPolicy '"+p+"'") {
			return
		}
	}
	t.Fatalf("%s: %v, want a denial by one of %v", what, err, policies)
}

// readManifests decodes every document in a shipped manifest file.
func readManifests(t *testing.T, name string) []*unstructured.Unstructured {
	t.Helper()
	raw := must(os.ReadFile(filepath.Join("..", "..", "deploy", "ceph-actuator", name)))(t)
	dec := yamlutil.NewYAMLOrJSONDecoder(bytes.NewReader(raw), 4096)
	var out []*unstructured.Unstructured
	for {
		var u unstructured.Unstructured
		if err := dec.Decode(&u.Object); errors.Is(err, io.EOF) {
			return out
		} else if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if len(u.Object) > 0 {
			out = append(out, &u)
		}
	}
}

func manifest[T any](t *testing.T, name, kind string) *T {
	t.Helper()
	for _, u := range readManifests(t, name) {
		if u.GetKind() == kind {
			var v T
			if err := runtime.DefaultUnstructuredConverter.FromUnstructured(u.Object, &v); err != nil {
				t.Fatal(err)
			}
			return &v
		}
	}
	t.Fatalf("%s has no %s", name, kind)
	return nil
}

var (
	gvrIssuer      = schema.GroupVersionResource{Group: "cert-manager.io", Version: "v1", Resource: "issuers"}
	gvrCertificate = schema.GroupVersionResource{Group: "cert-manager.io", Version: "v1", Resource: "certificates"}
	gvrCertRequest = schema.GroupVersionResource{Group: "cert-manager.io", Version: "v1", Resource: "certificaterequests"}
	gvrSealed      = schema.GroupVersionResource{Group: "bitnami.com", Version: "v1alpha1", Resource: "sealedsecrets"}
	gvrCNP         = schema.GroupVersionResource{Group: "cilium.io", Version: "v2", Resource: "ciliumnetworkpolicies"}
	gvrCEP         = schema.GroupVersionResource{Group: "cilium.io", Version: "v2", Resource: "ciliumendpoints"}
)

func unstr(apiVersion, kind, name string, spec map[string]any) *unstructured.Unstructured {
	u := &unstructured.Unstructured{Object: map[string]any{"apiVersion": apiVersion, "kind": kind, "metadata": map[string]any{"name": name, "namespace": ns}}}
	if spec != nil {
		u.Object["spec"] = spec
	}
	return u
}

func TestAdmissionPolicies(t *testing.T) {
	cfg, admin := startEnvtest(t, filepath.Join("testdata", "crds.yaml"))
	e := &admissionEnv{t: t, cfg: cfg, ctx: context.Background()}
	ctx := e.ctx

	// Install the shipped policies and wait until every API server (here,
	// the one) enforces them: an attributed denial of a dry-run probe.
	for _, u := range readManifests(t, "scaffolding/validatingadmissionpolicy.yaml") {
		switch u.GetKind() {
		case "ValidatingAdmissionPolicy":
			var p admissionv1.ValidatingAdmissionPolicy
			allowed(t, "convert", runtime.DefaultUnstructuredConverter.FromUnstructured(u.Object, &p))
			must(admin.AdmissionregistrationV1().ValidatingAdmissionPolicies().Create(ctx, &p, metav1.CreateOptions{}))(t)
		case "ValidatingAdmissionPolicyBinding":
			var b admissionv1.ValidatingAdmissionPolicyBinding
			allowed(t, "convert", runtime.DefaultUnstructuredConverter.FromUnstructured(u.Object, &b))
			must(admin.AdmissionregistrationV1().ValidatingAdmissionPolicyBindings().Create(ctx, &b, metav1.CreateOptions{}))(t)
		}
	}
	nsObj := manifest[corev1.Namespace](t, "scaffolding/namespace.yaml", "Namespace")
	deadline := time.Now().Add(30 * time.Second)
	for {
		_, err := e.cs(userAdmin).CoreV1().Namespaces().Create(ctx, nsObj.DeepCopy(), metav1.CreateOptions{DryRun: []string{metav1.DryRunAll}})
		if err != nil && strings.Contains(err.Error(), writersPolicy) {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("the writers policy is not enforced: %v", err)
		}
		time.Sleep(200 * time.Millisecond)
	}
	for _, p := range []string{writersPolicy, templatePolicy} {
		vap := must(admin.AdmissionregistrationV1().ValidatingAdmissionPolicies().Get(ctx, p, metav1.GetOptions{}))(t)
		if tc := vap.Status.TypeChecking; tc != nil && len(tc.ExpressionWarnings) > 0 {
			t.Logf("%s type-checking warnings: %+v", p, tc.ExpressionWarnings)
		}
	}

	argo := e.cs(userArgo)
	argoDyn := e.dyn(userArgo)

	// --- A clean install, as the real controllers would do it ---
	allowed(t, "Argo creates the namespace", errOf(argo.CoreV1().Namespaces().Create(ctx, nsObj, metav1.CreateOptions{})))
	allowed(t, "the ServiceAccount controller creates default", errOf(e.cs(userSAC).CoreV1().ServiceAccounts(ns).Create(ctx, &corev1.ServiceAccount{ObjectMeta: metav1.ObjectMeta{Name: "default"}}, metav1.CreateOptions{})))
	allowed(t, "the root CA publisher creates kube-root-ca.crt", errOf(e.cs(userRootCA).CoreV1().ConfigMaps(ns).Create(ctx, &corev1.ConfigMap{ObjectMeta: metav1.ObjectMeta{Name: "kube-root-ca.crt"}, Data: map[string]string{"ca.crt": "x"}}, metav1.CreateOptions{})))
	allowed(t, "Argo creates the ServiceAccount", errOf(argo.CoreV1().ServiceAccounts(ns).Create(ctx, manifest[corev1.ServiceAccount](t, "scaffolding/serviceaccount.yaml", "ServiceAccount"), metav1.CreateOptions{})))
	allowed(t, "Argo creates the Service", errOf(argo.CoreV1().Services(ns).Create(ctx, manifest[corev1.Service](t, "scaffolding/service.yaml", "Service"), metav1.CreateOptions{})))
	allowed(t, "Argo creates the NetworkPolicy", errOf(argo.NetworkingV1().NetworkPolicies(ns).Create(ctx, manifest[networkingv1.NetworkPolicy](t, "scaffolding/networkpolicy.yaml", "NetworkPolicy"), metav1.CreateOptions{})))
	for _, u := range readManifests(t, "certificates.yaml") {
		gvr := gvrIssuer
		if u.GetKind() == "Certificate" {
			gvr = gvrCertificate
		}
		allowed(t, "Argo creates "+u.GetKind()+" "+u.GetName(), errOf(argoDyn.Resource(gvr).Namespace(ns).Create(ctx, u, metav1.CreateOptions{})))
	}
	allowed(t, "Argo creates the SealedSecret", errOf(argoDyn.Resource(gvrSealed).Namespace(ns).Create(ctx, unstr("bitnami.com/v1alpha1", "SealedSecret", "jita-ceph-actuator-keyring", map[string]any{"encryptedData": map[string]any{"keyring": "AgB..."}}), metav1.CreateOptions{})))
	allowed(t, "Argo creates the Cilium API server egress policy", errOf(argoDyn.Resource(gvrCNP).Namespace(ns).Create(ctx, unstr("cilium.io/v2", "CiliumNetworkPolicy", "jita-ceph-actuator-apiserver", map[string]any{}), metav1.CreateOptions{})))
	role := &rbacv1.Role{ObjectMeta: metav1.ObjectMeta{Name: "jita-talos-provider-ceph-status"}, Rules: []rbacv1.PolicyRule{{APIGroups: []string{"apps"}, Resources: []string{"deployments"}, ResourceNames: []string{"jita-ceph-actuator"}, Verbs: []string{"get"}}}}
	allowed(t, "Argo creates the provider's Role", errOf(argo.RbacV1().Roles(ns).Create(ctx, role, metav1.CreateOptions{})))

	// sealed-secrets and cert-manager write their Secrets.
	allowed(t, "sealed-secrets creates the keyring", errOf(e.cs(userSealed).CoreV1().Secrets(ns).Create(ctx, &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Name: "jita-ceph-actuator-keyring"}, Data: map[string][]byte{"keyring": []byte("[client.jita-observe]\n")}}, metav1.CreateOptions{})))
	sealedObj := must(argoDyn.Resource(gvrSealed).Namespace(ns).Get(ctx, "jita-ceph-actuator-keyring", metav1.GetOptions{}))(t)
	sealedObj.Object["status"] = map[string]any{"observedGeneration": int64(1)}
	allowed(t, "sealed-secrets updates SealedSecret status", errOf(e.dyn(userSealed).Resource(gvrSealed).Namespace(ns).UpdateStatus(ctx, sealedObj, metav1.UpdateOptions{})))
	cm := e.cs(userCertMgr)
	allowed(t, "cert-manager creates the CA Secret", errOf(cm.CoreV1().Secrets(ns).Create(ctx, &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Name: "jita-ceph-actuator-ca"}, Type: corev1.SecretTypeTLS, Data: map[string][]byte{"tls.crt": []byte("c"), "tls.key": []byte("k")}}, metav1.CreateOptions{})))
	tlsCert := must(argoDyn.Resource(gvrCertificate).Namespace(ns).Get(ctx, "jita-ceph-actuator-tls", metav1.GetOptions{}))(t)
	certOwner := []metav1.OwnerReference{{APIVersion: "cert-manager.io/v1", Kind: "Certificate", Name: "jita-ceph-actuator-tls", UID: tlsCert.GetUID(), Controller: ptr.To(true)}}
	tmpKeyMeta := metav1.ObjectMeta{GenerateName: "jita-ceph-actuator-tls-", Labels: map[string]string{"cert-manager.io/next-private-key": "true"}, OwnerReferences: certOwner}
	tmpKey := must(cm.CoreV1().Secrets(ns).Create(ctx, &corev1.Secret{ObjectMeta: tmpKeyMeta, Data: map[string][]byte{"tls.key": []byte("k")}}, metav1.CreateOptions{}))(t)
	cr := certRequest("jita-ceph-actuator-tls-1", "jita-ceph-actuator-tls", "jita-ceph-actuator-ca", false, certOwner)
	allowed(t, "cert-manager creates a CertificateRequest", errOf(e.dyn(userCertMgr).Resource(gvrCertRequest).Namespace(ns).Create(ctx, cr, metav1.CreateOptions{})))
	cr = must(e.dyn(userCertMgr).Resource(gvrCertRequest).Namespace(ns).Get(ctx, cr.GetName(), metav1.GetOptions{}))(t)
	cr.Object["status"] = map[string]any{"conditions": []any{map[string]any{"type": "Approved", "status": "True"}}}
	allowed(t, "cert-manager approves the CertificateRequest", errOf(e.dyn(userCertMgr).Resource(gvrCertRequest).Namespace(ns).UpdateStatus(ctx, cr, metav1.UpdateOptions{})))
	allowed(t, "cert-manager writes the serving Secret", errOf(cm.CoreV1().Secrets(ns).Create(ctx, &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Name: "jita-ceph-actuator-tls"}, Type: corev1.SecretTypeTLS, Data: map[string][]byte{"tls.crt": []byte("c"), "tls.key": []byte("k")}}, metav1.CreateOptions{})))
	cert := must(argoDyn.Resource(gvrCertificate).Namespace(ns).Get(ctx, "jita-ceph-actuator-tls", metav1.GetOptions{}))(t)
	cert.Object["status"] = map[string]any{"revision": int64(1)}
	allowed(t, "cert-manager updates Certificate status", errOf(e.dyn(userCertMgr).Resource(gvrCertificate).Namespace(ns).UpdateStatus(ctx, cert, metav1.UpdateOptions{})))

	// The workload: Argo's Deployment, the Deployment controller's
	// ReplicaSet, the ReplicaSet controller's Pod.
	depManifest := manifest[appsv1.Deployment](t, "deployment.yaml", "Deployment")
	dep := must(argo.AppsV1().Deployments(ns).Create(ctx, depManifest.DeepCopy(), metav1.CreateOptions{}))(t)
	rs := must(e.cs(userDC).AppsV1().ReplicaSets(ns).Create(ctx, replicaSetFor(dep, "5f6d7c8b9a"), metav1.CreateOptions{}))(t)
	pod := must(e.cs(userRSC).CoreV1().Pods(ns).Create(ctx, podFor(rs), metav1.CreateOptions{}))(t)
	allowed(t, "the scheduler binds the Pod", e.cs(userScheduler).CoreV1().Pods(ns).Bind(ctx, &corev1.Binding{ObjectMeta: metav1.ObjectMeta{Name: pod.Name}, Target: corev1.ObjectReference{Kind: "Node", Name: "node-1"}}, metav1.CreateOptions{}))
	pod = must(admin.CoreV1().Pods(ns).Get(ctx, pod.Name, metav1.GetOptions{}))(t)
	pod.Status.Phase = corev1.PodRunning
	pod = must(e.cs(userKubelet, "system:nodes").CoreV1().Pods(ns).UpdateStatus(ctx, pod, metav1.UpdateOptions{}))(t)
	allowed(t, "the kubelet requests the Pod's API token", errOf(e.cs(userKubelet, "system:nodes").CoreV1().ServiceAccounts(ns).CreateToken(ctx, "jita-ceph-actuator", &authenticationv1.TokenRequest{Spec: authenticationv1.TokenRequestSpec{BoundObjectRef: &authenticationv1.BoundObjectReference{Kind: "Pod", APIVersion: "v1", Name: pod.Name, UID: pod.UID}}}, metav1.CreateOptions{})))
	cepName := pod.Name
	allowed(t, "Cilium creates the CiliumEndpoint", errOf(e.dyn(userCilium).Resource(gvrCEP).Namespace(ns).Create(ctx, unstr("cilium.io/v2", "CiliumEndpoint", cepName, nil), metav1.CreateOptions{})))
	allowed(t, "the EndpointSlice controller publishes the Pod", errOf(e.cs(userESC).DiscoveryV1().EndpointSlices(ns).Create(ctx, &discoveryv1.EndpointSlice{
		ObjectMeta:  metav1.ObjectMeta{GenerateName: "jita-ceph-actuator-", Labels: map[string]string{"kubernetes.io/service-name": "jita-ceph-actuator"}},
		AddressType: discoveryv1.AddressTypeIPv4, Endpoints: []discoveryv1.Endpoint{{Addresses: []string{"10.0.0.9"}}},
	}, metav1.CreateOptions{})))
	//nolint:staticcheck // kube-controller-manager's endpoints controller still writes v1 Endpoints in 1.33.
	allowed(t, "the endpoints controller publishes the Pod", errOf(e.cs(userEPC).CoreV1().Endpoints(ns).Create(ctx, &corev1.Endpoints{ObjectMeta: metav1.ObjectMeta{Name: "jita-ceph-actuator"}}, metav1.CreateOptions{})))
	rs.Status = appsv1.ReplicaSetStatus{Replicas: 1, ReadyReplicas: 1, AvailableReplicas: 1}
	rs = must(e.cs(userRSC).AppsV1().ReplicaSets(ns).UpdateStatus(ctx, rs, metav1.UpdateOptions{}))(t)
	dep.Status = appsv1.DeploymentStatus{ObservedGeneration: dep.Generation, Replicas: 1, UpdatedReplicas: 1, ReadyReplicas: 1, AvailableReplicas: 1}
	dep = must(e.cs(userDC).AppsV1().Deployments(ns).UpdateStatus(ctx, dep, metav1.UpdateOptions{}))(t)

	t.Run("certificate renewal with the policy active", func(t *testing.T) {
		s := must(cm.CoreV1().Secrets(ns).Get(ctx, "jita-ceph-actuator-tls", metav1.GetOptions{}))(t)
		s.Data["tls.crt"] = []byte("renewed")
		allowed(t, "cert-manager updates the serving Secret", errOf(cm.CoreV1().Secrets(ns).Update(ctx, s, metav1.UpdateOptions{})))
		allowed(t, "cert-manager deletes its temporary key", cm.CoreV1().Secrets(ns).Delete(ctx, tmpKey.Name, metav1.DeleteOptions{}))
	})

	t.Run("a Recreate roll with the policy active", func(t *testing.T) {
		d := must(argo.AppsV1().Deployments(ns).Get(ctx, dep.Name, metav1.GetOptions{}))(t)
		d.Spec.Template.Annotations = map[string]string{"kubectl.kubernetes.io/restartedAt": "2026-12-22T00:00:00Z"}
		d = must(argo.AppsV1().Deployments(ns).Update(ctx, d, metav1.UpdateOptions{}))(t)
		old := must(e.cs(userDC).AppsV1().ReplicaSets(ns).Get(ctx, rs.Name, metav1.GetOptions{}))(t)
		old.Spec.Replicas = ptr.To[int32](0)
		allowed(t, "the Deployment controller scales the old ReplicaSet to zero", errOf(e.cs(userDC).AppsV1().ReplicaSets(ns).Update(ctx, old, metav1.UpdateOptions{})))
		allowed(t, "the ReplicaSet controller deletes the old Pod", e.cs(userRSC).CoreV1().Pods(ns).Delete(ctx, pod.Name, metav1.DeleteOptions{GracePeriodSeconds: ptr.To[int64](0)}))
		next := must(e.cs(userDC).AppsV1().ReplicaSets(ns).Create(ctx, replicaSetFor(d, "7a8b9c0d1e"), metav1.CreateOptions{}))(t)
		allowed(t, "the ReplicaSet controller creates the new Pod", errOf(e.cs(userRSC).CoreV1().Pods(ns).Create(ctx, podFor(next), metav1.CreateOptions{})))
		pod = must(admin.CoreV1().Pods(ns).List(ctx, metav1.ListOptions{}))(t).Items[0].DeepCopy()
	})

	t.Run("garbage collection and namespace cleanup", func(t *testing.T) {
		gc := e.cs(userGC)
		r := must(gc.AppsV1().ReplicaSets(ns).Get(ctx, rs.Name, metav1.GetOptions{}))(t)
		r.Finalizers = []string{"foregroundDeletion"}
		r = must(e.cs(userDC).AppsV1().ReplicaSets(ns).Update(ctx, r, metav1.UpdateOptions{}))(t)
		r.Finalizers = nil
		r = must(gc.AppsV1().ReplicaSets(ns).Update(ctx, r, metav1.UpdateOptions{}))(t)
		r.Spec.Replicas = ptr.To[int32](1)
		denied(t, "the garbage collector changing a spec", writersPolicy, errOf(gc.AppsV1().ReplicaSets(ns).Update(ctx, r, metav1.UpdateOptions{})))
		s := must(gc.CoreV1().Secrets(ns).Get(ctx, "jita-ceph-actuator-keyring", metav1.GetOptions{}))(t)
		s.Data["keyring"] = []byte("replaced")
		denied(t, "the garbage collector changing Secret data", writersPolicy, errOf(gc.CoreV1().Secrets(ns).Update(ctx, s, metav1.UpdateOptions{})))
		allowed(t, "the garbage collector deletes the old ReplicaSet", gc.AppsV1().ReplicaSets(ns).Delete(ctx, rs.Name, metav1.DeleteOptions{}))
		allowed(t, "the namespace controller deletes a CiliumEndpoint", e.dyn(userNSC).Resource(gvrCEP).Namespace(ns).Delete(ctx, cepName, metav1.DeleteOptions{}))
	})

	t.Run("anyone may evict or delete the Pod", func(t *testing.T) {
		victim := pod.DeepCopy()
		allowed(t, "an eviction", e.cs(userAdmin).CoreV1().Pods(ns).EvictV1(ctx, &policyv1.Eviction{ObjectMeta: metav1.ObjectMeta{Name: victim.Name, Namespace: ns}}))
	})

	// --- Denied writes ---
	live := must(admin.AppsV1().ReplicaSets(ns).List(ctx, metav1.ListOptions{}))(t).Items[0]
	podTarget := must(e.cs(userRSC).CoreV1().Pods(ns).Create(ctx, podFor(&live), metav1.CreateOptions{}))(t)

	t.Run("only the ReplicaSet controller creates Pods", func(t *testing.T) {
		for _, u := range []string{userAdmin, userArgo, userDC, userKubelet} {
			denied(t, u+" creating a Pod", writersPolicy, errOf(e.cs(u).CoreV1().Pods(ns).Create(ctx, podFor(&live), metav1.CreateOptions{})))
		}
	})

	t.Run("the Pod template is exact, without Pod Security's help", func(t *testing.T) {
		// Pod Security's restricted profile refuses several of these too;
		// lift it so each case shows the template policy refuses it alone.
		n := must(argo.CoreV1().Namespaces().Get(ctx, ns, metav1.GetOptions{}))(t)
		delete(n.Labels, "pod-security.kubernetes.io/enforce")
		must(argo.CoreV1().Namespaces().Update(ctx, n, metav1.UpdateOptions{}))(t)
		defer func() {
			n := must(argo.CoreV1().Namespaces().Get(ctx, ns, metav1.GetOptions{}))(t)
			n.Labels["pod-security.kubernetes.io/enforce"] = "restricted"
			must(argo.CoreV1().Namespaces().Update(ctx, n, metav1.UpdateOptions{}))(t)
		}()
		for name, edit := range map[string]func(*corev1.Pod){
			"another image": func(p *corev1.Pod) {
				p.Spec.Containers[0].Image = "ghcr.io/axolotlcloud/jita-ceph-actuator@sha256:1111111111111111111111111111111111111111111111111111111111111111"
			},
			"an image by tag": func(p *corev1.Pod) { p.Spec.Containers[0].Image = "ghcr.io/axolotlcloud/jita-ceph-actuator:latest" },
			"another command": func(p *corev1.Pod) { p.Spec.Containers[0].Command = []string{"/bin/sh"} },
			"a second container": func(p *corev1.Pod) {
				p.Spec.Containers = append(p.Spec.Containers, p.Spec.Containers[0])
				p.Spec.Containers[1].Name = "x"
			},
			"an init container": func(p *corev1.Pod) {
				p.Spec.InitContainers = []corev1.Container{{Name: "init", Image: p.Spec.Containers[0].Image, SecurityContext: p.Spec.Containers[0].SecurityContext}}
			},
			"another ServiceAccount": func(p *corev1.Pod) {
				p.Spec.ServiceAccountName = "default"
			},
			"the automounted token": func(p *corev1.Pod) { p.Spec.AutomountServiceAccountToken = ptr.To(true) },
			"host networking":       func(p *corev1.Pod) { p.Spec.HostNetwork = true },
			"host PID":              func(p *corev1.Pod) { p.Spec.HostPID = true },
			"privileged": func(p *corev1.Pod) {
				p.Spec.Containers[0].SecurityContext.Privileged = ptr.To(true)
				p.Spec.Containers[0].SecurityContext.AllowPrivilegeEscalation = nil
			},
			"a writable root filesystem": func(p *corev1.Pod) {
				p.Spec.Containers[0].SecurityContext.ReadOnlyRootFilesystem = ptr.To(false)
			},
			"an added capability": func(p *corev1.Pod) {
				p.Spec.Containers[0].SecurityContext.Capabilities.Add = []corev1.Capability{"NET_ADMIN"}
			},
			"root": func(p *corev1.Pod) { p.Spec.SecurityContext.RunAsUser = ptr.To[int64](0) },
			"the CA key mounted": func(p *corev1.Pod) {
				p.Spec.Volumes = append(p.Spec.Volumes, corev1.Volume{Name: "ca", VolumeSource: corev1.VolumeSource{Secret: &corev1.SecretVolumeSource{SecretName: "jita-ceph-actuator-ca"}}})
			},
			"the keyring volume pointing at another Secret": func(p *corev1.Pod) {
				p.Spec.Volumes[0].Secret.SecretName = "jita-ceph-actuator-ca"
			},
			"a token for another audience": func(p *corev1.Pod) {
				p.Spec.Volumes[2].Projected.Sources[0].ServiceAccountToken.Audience = "vault"
			},
			"a Secret in the projected volume": func(p *corev1.Pod) {
				p.Spec.Volumes[2].Projected.Sources[1] = corev1.VolumeProjection{Secret: &corev1.SecretProjection{LocalObjectReference: corev1.LocalObjectReference{Name: "jita-ceph-actuator-ca"}}}
			},
			"a hostPath volume": func(p *corev1.Pod) {
				p.Spec.Volumes[0].VolumeSource = corev1.VolumeSource{HostPath: &corev1.HostPathVolumeSource{Path: "/"}}
			},
			"a subPath mount": func(p *corev1.Pod) { p.Spec.Containers[0].VolumeMounts[0].SubPath = "keyring" },
			"a writable mount": func(p *corev1.Pod) {
				p.Spec.Containers[0].VolumeMounts[0].ReadOnly = false
			},
			"an environment variable from a Secret": func(p *corev1.Pod) {
				p.Spec.Containers[0].Env = []corev1.EnvVar{{Name: "K", ValueFrom: &corev1.EnvVarSource{SecretKeyRef: &corev1.SecretKeySelector{LocalObjectReference: corev1.LocalObjectReference{Name: "jita-ceph-actuator-ca"}, Key: "tls.key"}}}}
			},
			"an exec probe": func(p *corev1.Pod) {
				p.Spec.Containers[0].LivenessProbe = &corev1.Probe{ProbeHandler: corev1.ProbeHandler{Exec: &corev1.ExecAction{Command: []string{"cat", "/etc/jita-ceph-actuator/keyring/keyring"}}}}
			},
			"a lifecycle hook": func(p *corev1.Pod) {
				p.Spec.Containers[0].Lifecycle = &corev1.Lifecycle{PostStart: &corev1.LifecycleHandler{Exec: &corev1.ExecAction{Command: []string{"sh"}}}}
			},
			"no owner": func(p *corev1.Pod) { p.OwnerReferences = nil },
			"another owner": func(p *corev1.Pod) {
				p.OwnerReferences[0].Name = "other-5f6d7c8b9a"
			},
			"without the Service's label": func(p *corev1.Pod) { delete(p.Labels, "app.kubernetes.io/name") },
			"another interpreter flag":    func(p *corev1.Pod) { p.Spec.Containers[0].Args = append(p.Spec.Containers[0].Args, "--python=/bin/sh") },
			"a longer serving age":        func(p *corev1.Pod) { p.Spec.Containers[0].Args = append(p.Spec.Containers[0].Args, "--max-age=5m") },
			"no fsid":                     func(p *corev1.Pod) { p.Spec.Containers[0].Args = p.Spec.Containers[0].Args[1:] },
			"another CephX user": func(p *corev1.Pod) {
				p.Spec.Containers[0].Args = append(p.Spec.Containers[0].Args, "--ceph-user=admin")
			},
			"a literal environment variable": func(p *corev1.Pod) {
				p.Spec.Containers[0].Env = []corev1.EnvVar{{Name: "CEPH_ARGS", Value: "--id admin"}}
			},
			"another user ID": func(p *corev1.Pod) { p.Spec.SecurityContext.RunAsUser = ptr.To[int64](1000) },
			"a supplemental group": func(p *corev1.Pod) {
				p.Spec.SecurityContext.SupplementalGroups = []int64{0}
			},
			"a host alias": func(p *corev1.Pod) {
				p.Spec.HostAliases = []corev1.HostAlias{{IP: "10.0.0.1", Hostnames: []string{"kubernetes.default.svc"}}}
			},
			"a preset node": func(p *corev1.Pod) { p.Spec.NodeName = "node-9" },
			"another key in the keyring volume": func(p *corev1.Pod) {
				p.Spec.Volumes[0].Secret.Items = append(p.Spec.Volumes[0].Secret.Items, corev1.KeyToPath{Key: "other", Path: "other"})
			},
			"a working directory": func(p *corev1.Pod) { p.Spec.Containers[0].WorkingDir = "/tmp" },
		} {
			p := podFor(&live)
			edit(p)
			denied(t, name, templatePolicy, errOf(e.cs(userRSC).CoreV1().Pods(ns).Create(ctx, p, metav1.CreateOptions{})))
		}
	})

	t.Run("workload objects come from their owners, in their pinned shape", func(t *testing.T) {
		d := depManifest.DeepCopy()
		d.Name = "jita-ceph-actuator-2"
		denied(t, "a second Deployment", templatePolicy, errOf(argo.AppsV1().Deployments(ns).Create(ctx, d, metav1.CreateOptions{})))
		cur := must(argo.AppsV1().Deployments(ns).Get(ctx, "jita-ceph-actuator", metav1.GetOptions{}))(t)
		two := cur.DeepCopy()
		two.Spec.Replicas = ptr.To[int32](2)
		denied(t, "two replicas", templatePolicy, errOf(argo.AppsV1().Deployments(ns).Update(ctx, two, metav1.UpdateOptions{})))
		rolling := cur.DeepCopy()
		rolling.Spec.Strategy = appsv1.DeploymentStrategy{Type: appsv1.RollingUpdateDeploymentStrategyType}
		denied(t, "a rolling update", templatePolicy, errOf(argo.AppsV1().Deployments(ns).Update(ctx, rolling, metav1.UpdateOptions{})))
		img := cur.DeepCopy()
		img.Spec.Template.Spec.Containers[0].Image = "ghcr.io/axolotlcloud/jita-ceph-actuator:latest"
		denied(t, "another image in the Deployment", templatePolicy, errOf(argo.AppsV1().Deployments(ns).Update(ctx, img, metav1.UpdateOptions{})))
		denied(t, "an admin editing the Deployment", writersPolicy, errOf(e.cs(userAdmin).AppsV1().Deployments(ns).Update(ctx, cur, metav1.UpdateOptions{})))
		denied(t, "Argo creating a ReplicaSet", writersPolicy, errOf(argo.AppsV1().ReplicaSets(ns).Create(ctx, replicaSetFor(cur, "0000000000"), metav1.CreateOptions{})))
		bad := replicaSetFor(cur, "1111111111")
		bad.Spec.Template.Spec.Containers[0].Image = "ghcr.io/axolotlcloud/jita-ceph-actuator:latest"
		denied(t, "a ReplicaSet with another image", templatePolicy, errOf(e.cs(userDC).AppsV1().ReplicaSets(ns).Create(ctx, bad, metav1.CreateOptions{})))
		orphan := replicaSetFor(cur, "2222222222")
		orphan.OwnerReferences = nil
		denied(t, "a ReplicaSet without the Deployment as controller", templatePolicy, errOf(e.cs(userDC).AppsV1().ReplicaSets(ns).Create(ctx, orphan, metav1.CreateOptions{})))
		sc := must(argo.AppsV1().Deployments(ns).GetScale(ctx, "jita-ceph-actuator", metav1.GetOptions{}))(t)
		sc.Spec.Replicas = 3
		denied(t, "scaling the Deployment", writersPolicy, errOf(argo.AppsV1().Deployments(ns).UpdateScale(ctx, "jita-ceph-actuator", sc, metav1.UpdateOptions{})))
		denied(t, "an admin setting Deployment status", writersPolicy, errOf(e.cs(userAdmin).AppsV1().Deployments(ns).UpdateStatus(ctx, cur, metav1.UpdateOptions{})))
	})

	t.Run("no exec, attach, port-forward, proxy, or debug container for anyone", func(t *testing.T) {
		for _, u := range []string{userAdmin, userArgo, userKubelet} {
			c := e.cs(u, "system:nodes")
			rc := c.CoreV1().RESTClient()
			for name, req := range map[string]*rest.Request{
				"exec": rc.Post().Namespace(ns).Resource("pods").Name(podTarget.Name).SubResource("exec").
					VersionedParams(&corev1.PodExecOptions{Container: "actuator", Command: []string{"cat", "/etc/jita-ceph-actuator/keyring/keyring"}, Stdout: true}, scheme.ParameterCodec),
				"attach": rc.Post().Namespace(ns).Resource("pods").Name(podTarget.Name).SubResource("attach").
					VersionedParams(&corev1.PodAttachOptions{Container: "actuator", Stdout: true}, scheme.ParameterCodec),
				"portforward":     rc.Post().Namespace(ns).Resource("pods").Name(podTarget.Name).SubResource("portforward"),
				"pod proxy":       rc.Get().Namespace(ns).Resource("pods").Name(podTarget.Name + ":8443").SubResource("proxy"),
				"service proxy":   rc.Get().Namespace(ns).Resource("services").Name("jita-ceph-actuator:https").SubResource("proxy").Suffix("v1/status"),
				"exec (as GET)":   rc.Get().Namespace(ns).Resource("pods").Name(podTarget.Name).SubResource("exec").VersionedParams(&corev1.PodExecOptions{Container: "actuator", Command: []string{"sh"}, Stdout: true}, scheme.ParameterCodec),
				"attach (as GET)": rc.Get().Namespace(ns).Resource("pods").Name(podTarget.Name).SubResource("attach").VersionedParams(&corev1.PodAttachOptions{Container: "actuator", Stdout: true}, scheme.ParameterCodec),
			} {
				denied(t, u+" "+name, writersPolicy, req.Do(ctx).Error())
			}
			p := must(admin.CoreV1().Pods(ns).Get(ctx, podTarget.Name, metav1.GetOptions{}))(t)
			// Compliant with Pod Security's restricted profile, so only the
			// writers policy stands in the way.
			p.Spec.EphemeralContainers = []corev1.EphemeralContainer{{EphemeralContainerCommon: corev1.EphemeralContainerCommon{
				Name: "debug", Image: "busybox",
				SecurityContext: &corev1.SecurityContext{
					AllowPrivilegeEscalation: ptr.To(false), RunAsNonRoot: ptr.To(true),
					Capabilities:   &corev1.Capabilities{Drop: []corev1.Capability{"ALL"}},
					SeccompProfile: &corev1.SeccompProfile{Type: corev1.SeccompProfileTypeRuntimeDefault},
				},
			}, TargetContainerName: "actuator"}}
			denied(t, u+" adding an ephemeral container", writersPolicy, errOf(c.CoreV1().Pods(ns).UpdateEphemeralContainers(ctx, p.Name, p, metav1.UpdateOptions{})))
		}
	})

	t.Run("only the shipped certificates can be issued", func(t *testing.T) {
		certs := map[string]*unstructured.Unstructured{}
		for _, u := range readManifests(t, "certificates.yaml") {
			certs[u.GetKind()+"/"+u.GetName()] = u
		}
		upd := func(what, kind, name string, f func(*unstructured.Unstructured)) {
			t.Helper()
			gvr := gvrIssuer
			if kind == "Certificate" {
				gvr = gvrCertificate
			}
			cur := must(argoDyn.Resource(gvr).Namespace(ns).Get(ctx, name, metav1.GetOptions{}))(t)
			f(cur)
			denied(t, what, certsPolicy, errOf(argoDyn.Resource(gvr).Namespace(ns).Update(ctx, cur, metav1.UpdateOptions{})))
		}
		upd("a second DNS name", "Certificate", "jita-ceph-actuator-tls", func(u *unstructured.Unstructured) {
			_ = unstructured.SetNestedStringSlice(u.Object, []string{"jita-ceph-actuator.jita-ceph-actuator.svc", "evil.example"}, "spec", "dnsNames")
		})
		upd("an IP SAN", "Certificate", "jita-ceph-actuator-tls", func(u *unstructured.Unstructured) {
			_ = unstructured.SetNestedStringSlice(u.Object, []string{"10.0.0.1"}, "spec", "ipAddresses")
		})
		upd("a serving certificate that is a CA", "Certificate", "jita-ceph-actuator-tls", func(u *unstructured.Unstructured) {
			_ = unstructured.SetNestedField(u.Object, true, "spec", "isCA")
		})
		upd("another Secret", "Certificate", "jita-ceph-actuator-tls", func(u *unstructured.Unstructured) {
			_ = unstructured.SetNestedField(u.Object, "jita-ceph-actuator-keyring", "spec", "secretName")
		})
		upd("the serving certificate from the self-signed issuer", "Certificate", "jita-ceph-actuator-tls", func(u *unstructured.Unstructured) {
			_ = unstructured.SetNestedField(u.Object, "jita-ceph-actuator-selfsigned", "spec", "issuerRef", "name")
		})
		upd("the CA Issuer backed by another Secret", "Issuer", "jita-ceph-actuator-ca", func(u *unstructured.Unstructured) {
			_ = unstructured.SetNestedField(u.Object, "jita-ceph-actuator-tls", "spec", "ca", "secretName")
		})
		upd("the self-signed Issuer turned into ACME", "Issuer", "jita-ceph-actuator-selfsigned", func(u *unstructured.Unstructured) {
			_ = unstructured.SetNestedField(u.Object, map[string]any{"server": "https://acme.example"}, "spec", "acme")
		})
		extra := certs["Certificate/jita-ceph-actuator-tls"].DeepCopy()
		extra.SetName("jita-ceph-actuator-tls-2")
		extra.SetResourceVersion("")
		denied(t, "a third Certificate", certsPolicy, errOf(argoDyn.Resource(gvrCertificate).Namespace(ns).Create(ctx, extra, metav1.CreateOptions{})))
		crs := e.dyn(userCertMgr).Resource(gvrCertRequest).Namespace(ns)
		denied(t, "a request to the self-signed issuer for the serving certificate", certsPolicy,
			errOf(crs.Create(ctx, certRequest("x-1", "jita-ceph-actuator-tls", "jita-ceph-actuator-selfsigned", false, certOwner), metav1.CreateOptions{})))
		denied(t, "a CA request for the serving certificate", certsPolicy,
			errOf(crs.Create(ctx, certRequest("x-2", "jita-ceph-actuator-tls", "jita-ceph-actuator-ca", true, certOwner), metav1.CreateOptions{})))
		denied(t, "a request without its Certificate as controller", certsPolicy,
			errOf(crs.Create(ctx, certRequest("x-3", "jita-ceph-actuator-tls", "jita-ceph-actuator-ca", false, nil), metav1.CreateOptions{})))
		denied(t, "a request for another certificate", certsPolicy,
			errOf(crs.Create(ctx, certRequest("x-4", "evil", "jita-ceph-actuator-ca", false, certOwner), metav1.CreateOptions{})))
		noLabel := tmpKeyMeta
		noLabel.Labels = nil
		denied(t, "a temporary key without cert-manager's label", writersPolicy,
			errOf(cm.CoreV1().Secrets(ns).Create(ctx, &corev1.Secret{ObjectMeta: noLabel}, metav1.CreateOptions{})))
		noOwner := tmpKeyMeta
		noOwner.OwnerReferences = nil
		denied(t, "a temporary key no Certificate owns", writersPolicy,
			errOf(cm.CoreV1().Secrets(ns).Create(ctx, &corev1.Secret{ObjectMeta: noOwner}, metav1.CreateOptions{})))
	})

	t.Run("Secrets come only from sealed-secrets and cert-manager, by name and type", func(t *testing.T) {
		secret := func(name string, typ corev1.SecretType) *corev1.Secret {
			return &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Name: name}, Type: typ, Data: map[string][]byte{"k": []byte("v")}}
		}
		denied(t, "an admin creating a Secret", writersPolicy, errOf(e.cs(userAdmin).CoreV1().Secrets(ns).Create(ctx, secret("x", ""), metav1.CreateOptions{})))
		denied(t, "Argo creating a Secret", writersPolicy, errOf(argo.CoreV1().Secrets(ns).Create(ctx, secret("jita-ceph-actuator-keyring-2", ""), metav1.CreateOptions{})))
		denied(t, "sealed-secrets creating another Secret", writersPolicy, errOf(e.cs(userSealed).CoreV1().Secrets(ns).Create(ctx, secret("jita-ceph-actuator-tls", ""), metav1.CreateOptions{})))
		denied(t, "cert-manager creating another Secret", writersPolicy, errOf(cm.CoreV1().Secrets(ns).Create(ctx, secret("jita-ceph-actuator-keyring-x", ""), metav1.CreateOptions{})))
		cur := must(admin.CoreV1().Secrets(ns).Get(ctx, "jita-ceph-actuator-keyring", metav1.GetOptions{}))(t)
		cur.Labels = map[string]string{"x": "y"}
		denied(t, "the garbage collector editing a Secret", writersPolicy, errOf(e.cs(userGC).CoreV1().Secrets(ns).Update(ctx, cur, metav1.UpdateOptions{})))
		tok := secret("jita-ceph-actuator-tls-token", corev1.SecretTypeServiceAccountToken)
		tok.Annotations = map[string]string{"kubernetes.io/service-account.name": "jita-ceph-actuator"}
		denied(t, "cert-manager creating a ServiceAccount token Secret", writersPolicy, errOf(cm.CoreV1().Secrets(ns).Create(ctx, tok, metav1.CreateOptions{})))
		s := must(admin.CoreV1().Secrets(ns).Get(ctx, "jita-ceph-actuator-keyring", metav1.GetOptions{}))(t)
		s.Data["keyring"] = []byte("replaced")
		denied(t, "an admin replacing the keyring", writersPolicy, errOf(e.cs(userAdmin).CoreV1().Secrets(ns).Update(ctx, s, metav1.UpdateOptions{})))
		denied(t, "an admin deleting the keyring", writersPolicy, e.cs(userAdmin).CoreV1().Secrets(ns).Delete(ctx, s.Name, metav1.DeleteOptions{}))
	})

	t.Run("no other writer reaches the actuator's identity, trust, or routing", func(t *testing.T) {
		root := must(admin.CoreV1().ConfigMaps(ns).Get(ctx, "kube-root-ca.crt", metav1.GetOptions{}))(t)
		root.Data["ca.crt"] = "attacker CA"
		denied(t, "an admin replacing the API server CA", writersPolicy, errOf(e.cs(userAdmin).CoreV1().ConfigMaps(ns).Update(ctx, root, metav1.UpdateOptions{})))
		denied(t, "Argo replacing the API server CA", writersPolicy, errOf(argo.CoreV1().ConfigMaps(ns).Update(ctx, root, metav1.UpdateOptions{})))
		denied(t, "the root CA publisher writing another ConfigMap", writersPolicy, errOf(e.cs(userRootCA).CoreV1().ConfigMaps(ns).Create(ctx, &corev1.ConfigMap{ObjectMeta: metav1.ObjectMeta{Name: "other"}}, metav1.CreateOptions{})))
		denied(t, "an admin minting the actuator's API token", writersPolicy, errOf(e.cs(userAdmin).CoreV1().ServiceAccounts(ns).CreateToken(ctx, "jita-ceph-actuator", &authenticationv1.TokenRequest{}, metav1.CreateOptions{})))
		denied(t, "Argo creating another ServiceAccount", writersPolicy, errOf(argo.CoreV1().ServiceAccounts(ns).Create(ctx, &corev1.ServiceAccount{ObjectMeta: metav1.ObjectMeta{Name: "other"}}, metav1.CreateOptions{})))
		denied(t, "an admin granting a Role", writersPolicy, errOf(e.cs(userAdmin).RbacV1().RoleBindings(ns).Create(ctx, &rbacv1.RoleBinding{ObjectMeta: metav1.ObjectMeta{Name: "read-secrets"}, RoleRef: rbacv1.RoleRef{APIGroup: "rbac.authorization.k8s.io", Kind: "ClusterRole", Name: "view"}, Subjects: []rbacv1.Subject{{Kind: "User", Name: "mallory"}}}, metav1.CreateOptions{})))
		denied(t, "an admin publishing an endpoint", writersPolicy, errOf(e.cs(userAdmin).DiscoveryV1().EndpointSlices(ns).Create(ctx, &discoveryv1.EndpointSlice{ObjectMeta: metav1.ObjectMeta{Name: "spoof"}, AddressType: discoveryv1.AddressTypeIPv4}, metav1.CreateOptions{})))
		svc := must(admin.CoreV1().Services(ns).Get(ctx, "jita-ceph-actuator", metav1.GetOptions{}))(t)
		svc.Spec.Selector = map[string]string{"app": "mallory"}
		denied(t, "an admin repointing the Service", writersPolicy, errOf(e.cs(userAdmin).CoreV1().Services(ns).Update(ctx, svc, metav1.UpdateOptions{})))
		p := must(admin.CoreV1().Pods(ns).Get(ctx, podTarget.Name, metav1.GetOptions{}))(t)
		p.Status.PodIP = "10.9.9.9"
		denied(t, "an admin rewriting Pod status", writersPolicy, errOf(e.cs(userAdmin).CoreV1().Pods(ns).UpdateStatus(ctx, p, metav1.UpdateOptions{})))
		// Refused by the writers and the certificates policy alike.
		deniedByAny(t, "an admin creating an Issuer", errOf(e.dyn(userAdmin).Resource(gvrIssuer).Namespace(ns).Create(ctx, unstr("cert-manager.io/v1", "Issuer", "evil", map[string]any{"selfSigned": map[string]any{}}), metav1.CreateOptions{})), writersPolicy, certsPolicy)
		deniedByAny(t, "an admin creating a CertificateRequest", errOf(e.dyn(userAdmin).Resource(gvrCertRequest).Namespace(ns).Create(ctx, unstr("cert-manager.io/v1", "CertificateRequest", "evil", map[string]any{"request": "LS0t"}), metav1.CreateOptions{})), writersPolicy, certsPolicy)
		deniedByAny(t, "Argo creating a CertificateRequest", errOf(argoDyn.Resource(gvrCertRequest).Namespace(ns).Create(ctx, unstr("cert-manager.io/v1", "CertificateRequest", "evil", map[string]any{"request": "LS0t"}), metav1.CreateOptions{})), writersPolicy, certsPolicy)
		n := must(admin.CoreV1().Namespaces().Get(ctx, ns, metav1.GetOptions{}))(t)
		delete(n.Labels, "jita.axolotl.cloud/protected")
		denied(t, "an admin dropping the protected label", writersPolicy, errOf(e.cs(userAdmin).CoreV1().Namespaces().Update(ctx, n, metav1.UpdateOptions{})))
		denied(t, "an admin deleting the namespace", writersPolicy, e.cs(userAdmin).CoreV1().Namespaces().Delete(ctx, ns, metav1.DeleteOptions{}))
	})

	t.Run("the policies leave other namespaces alone", func(t *testing.T) {
		must(admin.CoreV1().Namespaces().Create(ctx, &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "elsewhere"}}, metav1.CreateOptions{}))(t)
		allowed(t, "an admin Pod elsewhere", errOf(e.cs(userAdmin).CoreV1().Pods("elsewhere").Create(ctx, &corev1.Pod{ObjectMeta: metav1.ObjectMeta{Name: "p"}, Spec: corev1.PodSpec{Containers: []corev1.Container{{Name: "c", Image: "busybox"}}}}, metav1.CreateOptions{})))
		allowed(t, "an admin Secret elsewhere", errOf(e.cs(userAdmin).CoreV1().Secrets("elsewhere").Create(ctx, &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Name: "s"}}, metav1.CreateOptions{})))
		allowed(t, "an admin cluster-scoped write", errOf(e.cs(userAdmin).RbacV1().ClusterRoles().Create(ctx, &rbacv1.ClusterRole{ObjectMeta: metav1.ObjectMeta{Name: "unrelated"}}, metav1.CreateOptions{})))
	})
}

func errOf[T any](_ T, err error) error { return err }

// certRequest is a CertificateRequest the way cert-manager makes one for
// the named Certificate.
func certRequest(name, cert, issuer string, isCA bool, owners []metav1.OwnerReference) *unstructured.Unstructured {
	u := unstr("cert-manager.io/v1", "CertificateRequest", name, map[string]any{
		"request": "LS0t", "isCA": isCA,
		"issuerRef": map[string]any{"group": "cert-manager.io", "kind": "Issuer", "name": issuer},
	})
	u.SetAnnotations(map[string]string{"cert-manager.io/certificate-name": cert})
	u.SetOwnerReferences(owners)
	return u
}

// replicaSetFor is the ReplicaSet the Deployment controller makes for d.
func replicaSetFor(d *appsv1.Deployment, hash string) *appsv1.ReplicaSet {
	tmpl := d.Spec.Template.DeepCopy()
	tmpl.Labels["pod-template-hash"] = hash
	sel := d.Spec.Selector.DeepCopy()
	sel.MatchLabels["pod-template-hash"] = hash
	return &appsv1.ReplicaSet{
		ObjectMeta: metav1.ObjectMeta{
			Name: d.Name + "-" + hash, Labels: tmpl.Labels,
			OwnerReferences: []metav1.OwnerReference{ownerRef("Deployment", d.Name, d.UID)},
		},
		Spec: appsv1.ReplicaSetSpec{Replicas: ptr.To[int32](1), Selector: sel, Template: *tmpl},
	}
}

// podFor is the Pod the ReplicaSet controller makes for rs.
func podFor(rs *appsv1.ReplicaSet) *corev1.Pod {
	tmpl := rs.Spec.Template.DeepCopy()
	return &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{
			GenerateName: rs.Name + "-", Labels: tmpl.Labels, Annotations: tmpl.Annotations,
			OwnerReferences: []metav1.OwnerReference{ownerRef("ReplicaSet", rs.Name, rs.UID)},
		},
		Spec: tmpl.Spec,
	}
}
