package cephactuator

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"log/slog"
	"math/big"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/time/rate"
	admissionv1 "k8s.io/api/admissionregistration/v1"
	appsv1 "k8s.io/api/apps/v1"
	authenticationv1 "k8s.io/api/authentication/v1"
	corev1 "k8s.io/api/core/v1"
	discoveryv1 "k8s.io/api/discovery/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"
	yamlutil "k8s.io/apimachinery/pkg/util/yaml"
	"k8s.io/client-go/dynamic"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/kubernetes/fake"
	"k8s.io/client-go/rest"
	"k8s.io/utils/ptr"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/envtest"

	"github.com/axolotlcloud/jita/deploy"
	"github.com/axolotlcloud/jita/pkg/cephstatus"
)

func startEnvtest(t *testing.T, crdPaths ...string) (*rest.Config, kubernetes.Interface) {
	t.Helper()
	env := &envtest.Environment{CRDDirectoryPaths: crdPaths, ErrorIfCRDPathMissing: len(crdPaths) > 0}
	cfg, err := env.Start()
	if err != nil {
		t.Fatalf("start envtest: %v (set KUBEBUILDER_ASSETS via setup-envtest)", err)
	}
	t.Cleanup(func() {
		if err := env.Stop(); err != nil {
			t.Errorf("stop envtest: %v", err)
		}
	})
	cs, err := kubernetes.NewForConfig(cfg)
	if err != nil {
		t.Fatal(err)
	}
	return cfg, cs
}

// must(f())(t) returns f's value, failing t on f's error.
func must[T any](v T, err error) func(*testing.T) T {
	return func(t *testing.T) T {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
		return v
	}
}

// providerWorkload is jita-talos-provider as Kubernetes would run it: a
// Deployment, its ReplicaSet, and a Running Pod, all linked by controller
// owner references.
type providerWorkload struct {
	dep *appsv1.Deployment
	rs  *appsv1.ReplicaSet
	pod *corev1.Pod
}

func ownerRef(kind, name string, uid types.UID) metav1.OwnerReference {
	return metav1.OwnerReference{APIVersion: "apps/v1", Kind: kind, Name: name, UID: uid, Controller: ptr.To(true), BlockOwnerDeletion: ptr.To(true)}
}

func podSpec(sa string) corev1.PodSpec {
	return corev1.PodSpec{ServiceAccountName: sa, Containers: []corev1.Container{{Name: "manager", Image: "ghcr.io/axolotlcloud/jita:test"}}}
}

func createProvider(t *testing.T, cs kubernetes.Interface, depName, sa string) providerWorkload {
	t.Helper()
	ctx := context.Background()
	labels := map[string]string{"app.kubernetes.io/name": depName}
	dep := must(cs.AppsV1().Deployments("jita-system").Create(ctx, &appsv1.Deployment{
		ObjectMeta: metav1.ObjectMeta{Name: depName},
		Spec: appsv1.DeploymentSpec{
			Selector: &metav1.LabelSelector{MatchLabels: labels},
			Template: corev1.PodTemplateSpec{ObjectMeta: metav1.ObjectMeta{Labels: labels}, Spec: podSpec(sa)},
		},
	}, metav1.CreateOptions{}))(t)
	rs := must(cs.AppsV1().ReplicaSets("jita-system").Create(ctx, &appsv1.ReplicaSet{
		ObjectMeta: metav1.ObjectMeta{Name: depName + "-abc12", OwnerReferences: []metav1.OwnerReference{ownerRef("Deployment", dep.Name, dep.UID)}},
		Spec: appsv1.ReplicaSetSpec{
			Selector: &metav1.LabelSelector{MatchLabels: labels},
			Template: corev1.PodTemplateSpec{ObjectMeta: metav1.ObjectMeta{Labels: labels}, Spec: podSpec(sa)},
		},
	}, metav1.CreateOptions{}))(t)
	pod := createPod(t, cs, depName+"-abc12-", sa, []metav1.OwnerReference{ownerRef("ReplicaSet", rs.Name, rs.UID)}, corev1.PodRunning)
	return providerWorkload{dep: dep, rs: rs, pod: pod}
}

func createPod(t *testing.T, cs kubernetes.Interface, generateName, sa string, owners []metav1.OwnerReference, phase corev1.PodPhase) *corev1.Pod {
	t.Helper()
	ctx := context.Background()
	pod := must(cs.CoreV1().Pods("jita-system").Create(ctx, &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{GenerateName: generateName, OwnerReferences: owners},
		Spec:       podSpec(sa),
	}, metav1.CreateOptions{}))(t)
	pod.Status.Phase = phase
	return must(cs.CoreV1().Pods("jita-system").UpdateStatus(ctx, pod, metav1.UpdateOptions{}))(t)
}

func boundToken(t *testing.T, cs kubernetes.Interface, sa string, pod *corev1.Pod, audiences ...string) string {
	t.Helper()
	tr := &authenticationv1.TokenRequest{Spec: authenticationv1.TokenRequestSpec{Audiences: audiences, ExpirationSeconds: ptr.To[int64](600)}}
	if pod != nil {
		tr.Spec.BoundObjectRef = &authenticationv1.BoundObjectReference{Kind: "Pod", APIVersion: "v1", Name: pod.Name, UID: pod.UID}
	}
	return must(cs.CoreV1().ServiceAccounts("jita-system").CreateToken(context.Background(), sa, tr, metav1.CreateOptions{}))(t).Status.Token
}

func callerEnv(t *testing.T) (*rest.Config, kubernetes.Interface, providerWorkload) {
	t.Helper()
	cfg, cs := startEnvtest(t, filepath.Join("testdata", "crds.yaml"))
	ctx := context.Background()
	must(cs.CoreV1().Namespaces().Create(ctx, &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "jita-system"}}, metav1.CreateOptions{}))(t)
	must(cs.CoreV1().Namespaces().Create(ctx, manifest[corev1.Namespace](t, "scaffolding/namespace.yaml", "Namespace"), metav1.CreateOptions{}))(t)
	for _, sa := range []string{"jita-talos-provider", "jita-web"} {
		must(cs.CoreV1().ServiceAccounts("jita-system").Create(ctx, &corev1.ServiceAccount{ObjectMeta: metav1.ObjectMeta{Name: sa}}, metav1.CreateOptions{}))(t)
	}
	return cfg, cs, createProvider(t, cs, "jita-talos-provider", "jita-talos-provider")
}

func policyFor(p providerWorkload) CallerPolicy {
	return CallerPolicy{
		Audience: "jita-ceph-actuator", Namespace: "jita-system", ServiceAccount: "jita-talos-provider",
		Deployment: "jita-talos-provider", DeploymentUID: p.dep.UID,
	}
}

func TestCallerAuthentication(t *testing.T) {
	_, cs, prov := callerEnv(t)
	ctx := context.Background()
	auth := &Authenticator{Kube: cs, Policy: policyFor(prov)}
	if err := auth.Policy.Validate(); err != nil {
		t.Fatal(err)
	}

	expect := func(t *testing.T, token string, want error) {
		t.Helper()
		caller, err := auth.Authenticate(ctx, token)
		if want == nil {
			if err != nil {
				t.Fatalf("refused: %v", err)
			}
			if caller.PodName != prov.pod.Name || caller.PodUID != prov.pod.UID {
				t.Fatalf("caller %+v", caller)
			}
			return
		}
		if !errors.Is(err, want) {
			t.Fatalf("error %v, want %v", err, want)
		}
	}

	t.Run("the provider Pod with the actuator audience, without any Lease", func(t *testing.T) {
		expect(t, boundToken(t, cs, "jita-talos-provider", prov.pod, "jita-ceph-actuator"), nil)
	})
	t.Run("a token with the API audience", func(t *testing.T) {
		expect(t, boundToken(t, cs, "jita-talos-provider", prov.pod), errUnauthenticated)
	})
	t.Run("a token minted for another audience as well", func(t *testing.T) {
		expect(t, boundToken(t, cs, "jita-talos-provider", prov.pod, "other", "jita-ceph-actuator"), errForbidden)
	})
	t.Run("a token with only another audience", func(t *testing.T) {
		expect(t, boundToken(t, cs, "jita-talos-provider", prov.pod, "other"), errUnauthenticated)
	})
	t.Run("a token not bound to a Pod", func(t *testing.T) {
		expect(t, boundToken(t, cs, "jita-talos-provider", nil, "jita-ceph-actuator"), errForbidden)
	})
	t.Run("not a token", func(t *testing.T) {
		expect(t, "a.b.c", errUnauthenticated)
	})
	t.Run("another ServiceAccount", func(t *testing.T) {
		pod := createPod(t, cs, "jita-web-", "jita-web", []metav1.OwnerReference{ownerRef("ReplicaSet", prov.rs.Name, prov.rs.UID)}, corev1.PodRunning)
		expect(t, boundToken(t, cs, "jita-web", pod, "jita-ceph-actuator"), errForbidden)
	})
	t.Run("a Pod outside the Deployment", func(t *testing.T) {
		other := createProvider(t, cs, "impostor", "jita-talos-provider")
		expect(t, boundToken(t, cs, "jita-talos-provider", other.pod, "jita-ceph-actuator"), errForbidden)
	})
	t.Run("a Pod without a controller", func(t *testing.T) {
		pod := createPod(t, cs, "bare-", "jita-talos-provider", nil, corev1.PodRunning)
		expect(t, boundToken(t, cs, "jita-talos-provider", pod, "jita-ceph-actuator"), errForbidden)
	})
	t.Run("a Pod whose owner reference names another ReplicaSet UID", func(t *testing.T) {
		pod := createPod(t, cs, "spoof-", "jita-talos-provider", []metav1.OwnerReference{ownerRef("ReplicaSet", prov.rs.Name, "6a3d1c9e-0b5f-4e2a-9c7d-1f2e3d4c5b6a")}, corev1.PodRunning)
		expect(t, boundToken(t, cs, "jita-talos-provider", pod, "jita-ceph-actuator"), errForbidden)
	})
	t.Run("a Pending Pod", func(t *testing.T) {
		pod := createPod(t, cs, "pending-", "jita-talos-provider", []metav1.OwnerReference{ownerRef("ReplicaSet", prov.rs.Name, prov.rs.UID)}, corev1.PodPending)
		expect(t, boundToken(t, cs, "jita-talos-provider", pod, "jita-ceph-actuator"), errForbidden)
	})
	t.Run("a deleting Pod", func(t *testing.T) {
		pod := createPod(t, cs, "deleting-", "jita-talos-provider", []metav1.OwnerReference{ownerRef("ReplicaSet", prov.rs.Name, prov.rs.UID)}, corev1.PodRunning)
		pod.Finalizers = []string{"jita.axolotl.cloud/test"}
		pod = must(cs.CoreV1().Pods("jita-system").Update(ctx, pod, metav1.UpdateOptions{}))(t)
		token := boundToken(t, cs, "jita-talos-provider", pod, "jita-ceph-actuator")
		if err := cs.CoreV1().Pods("jita-system").Delete(ctx, pod.Name, metav1.DeleteOptions{}); err != nil {
			t.Fatal(err)
		}
		if _, err := auth.Authenticate(ctx, token); err == nil {
			t.Fatal("a deleting Pod was accepted")
		}
	})
	t.Run("a deleted Pod", func(t *testing.T) {
		pod := createPod(t, cs, "deleted-", "jita-talos-provider", []metav1.OwnerReference{ownerRef("ReplicaSet", prov.rs.Name, prov.rs.UID)}, corev1.PodRunning)
		token := boundToken(t, cs, "jita-talos-provider", pod, "jita-ceph-actuator")
		if err := cs.CoreV1().Pods("jita-system").Delete(ctx, pod.Name, metav1.DeleteOptions{GracePeriodSeconds: ptr.To[int64](0)}); err != nil {
			t.Fatal(err)
		}
		expect(t, token, errUnauthenticated)
	})
	t.Run("a pinned Deployment UID that is not the live one", func(t *testing.T) {
		pinned := &Authenticator{Kube: cs, Policy: policyFor(prov)}
		pinned.Policy.DeploymentUID = "6a3d1c9e-0b5f-4e2a-9c7d-1f2e3d4c5b6a"
		if _, err := pinned.Authenticate(ctx, boundToken(t, cs, "jita-talos-provider", prov.pod, "jita-ceph-actuator")); !errors.Is(err, errForbidden) {
			t.Fatalf("%v", err)
		}
	})
	// Last, since it replaces the ServiceAccount.
	t.Run("a token from the ServiceAccount's previous UID", func(t *testing.T) {
		token := boundToken(t, cs, "jita-talos-provider", prov.pod, "jita-ceph-actuator")
		if err := cs.CoreV1().ServiceAccounts("jita-system").Delete(ctx, "jita-talos-provider", metav1.DeleteOptions{}); err != nil {
			t.Fatal(err)
		}
		must(cs.CoreV1().ServiceAccounts("jita-system").Create(ctx, &corev1.ServiceAccount{ObjectMeta: metav1.ObjectMeta{Name: "jita-talos-provider"}}, metav1.CreateOptions{}))(t)
		expect(t, token, errUnauthenticated)
	})
}

// --- TLS between the provider client and the actuator ---

type testPKI struct {
	dir        string
	caFile     string
	otherCA    string
	cert, key  string
	wrongCert  string
	wrongKey   string
	caCert     *x509.Certificate
	caKey      *ecdsa.PrivateKey
	otherCert  *x509.Certificate
	otherCAKey *ecdsa.PrivateKey
}

func newPKI(t *testing.T) *testPKI {
	t.Helper()
	p := &testPKI{dir: t.TempDir()}
	p.caCert, p.caKey = selfSignedCA(t, "jita-ceph-actuator CA")
	p.otherCert, p.otherCAKey = selfSignedCA(t, "other CA")
	p.caFile = p.write(t, "ca.crt", "CERTIFICATE", p.caCert.Raw)
	p.otherCA = p.write(t, "other-ca.crt", "CERTIFICATE", p.otherCert.Raw)
	p.cert, p.key = p.leaf(t, "serving", "localhost")
	p.wrongCert, p.wrongKey = p.leaf(t, "wrong", "jita-ceph-actuator.other.svc")
	return p
}

func selfSignedCA(t *testing.T, cn string) (*x509.Certificate, *ecdsa.PrivateKey) {
	t.Helper()
	key := must(ecdsa.GenerateKey(elliptic.P256(), rand.Reader))(t)
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: cn},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign,
	}
	der := must(x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key))(t)
	return must(x509.ParseCertificate(der))(t), key
}

func (p *testPKI) leaf(t *testing.T, name, dns string) (string, string) {
	t.Helper()
	key := must(ecdsa.GenerateKey(elliptic.P256(), rand.Reader))(t)
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(time.Now().UnixNano()), Subject: pkix.Name{CommonName: dns},
		DNSNames: []string{dns}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der := must(x509.CreateCertificate(rand.Reader, tmpl, p.caCert, &key.PublicKey, p.caKey))(t)
	return p.write(t, name+".crt", "CERTIFICATE", der), p.write(t, name+".key", "EC PRIVATE KEY", must(x509.MarshalECPrivateKey(key))(t))
}

func (p *testPKI) write(t *testing.T, name, typ string, der []byte) string {
	t.Helper()
	f := filepath.Join(p.dir, name)
	if err := os.WriteFile(f, pem.EncodeToMemory(&pem.Block{Type: typ, Bytes: der}), 0o600); err != nil {
		t.Fatal(err)
	}
	return f
}

type staticSource struct{ st cephstatus.Status }

func (s staticSource) Latest() (cephstatus.Status, bool) { return s.st, true }

// freshStatus replays the base fixture as if it had just been observed.
func freshStatus(t *testing.T) cephstatus.Status {
	t.Helper()
	env, _, _ := loadFixture(t, "squid-19.2.3-base.json")
	shift := float64(time.Now().Add(-2*time.Second).Unix()) - env.Finished
	env.Started += shift
	env.Connected += shift
	env.Finished += shift
	for i := range env.Results {
		if env.Results[i].Started != nil {
			s, f := *env.Results[i].Started+shift, *env.Results[i].Finished+shift
			env.Results[i].Started, env.Results[i].Finished = &s, &f
		}
	}
	for i := range env.OKToStop {
		if env.OKToStop[i].Started != nil {
			s, f := *env.OKToStop[i].Started+shift, *env.OKToStop[i].Finished+shift
			env.OKToStop[i].Started, env.OKToStop[i].Finished = &s, &f
		}
	}
	start, _ := unixTime(env.Started)
	end, _ := unixTime(env.Finished)
	st := buildStatus(env, start, end, fixtureFSID)
	mustClean(t, st)
	// The fixture's PG map stamp is from the capture; move it along too.
	st.PGs.PGMapStamp = st.PGs.ObservedAt.Add(-time.Second)
	return st
}

// serveTLS runs the actuator's HTTP server on hostIP with its own TLS
// configuration, as main does.
func serveTLS(t *testing.T, handler http.Handler, cert, key string) string {
	t.Helper()
	certs := &CertReloader{CertFile: cert, KeyFile: key}
	if err := certs.Load(); err != nil {
		t.Fatal(err)
	}
	l := must(net.Listen("tcp", net.JoinHostPort(hostIP(t), "0")))(t)
	srv := &http.Server{Handler: handler, TLSConfig: certs.TLSConfig(), ReadHeaderTimeout: 5 * time.Second}
	go func() { _ = srv.ServeTLS(l, "", "") }()
	t.Cleanup(func() { _ = srv.Close() })
	return l.Addr().String()
}

const (
	testDigest = "1111111111111111111111111111111111111111111111111111111111111111"
	testImage  = "ghcr.io/axolotlcloud/jita-ceph-actuator@sha256:" + testDigest
)

// actuatorEnv is the actuator installed the way the overlay would install
// it, with testImage pinned, a Pod serving on hostIP, and the guards live.
type actuatorEnv struct {
	t      *testing.T
	e      *admissionEnv
	cs     kubernetes.Interface
	reader client.Client
	dep    *appsv1.Deployment
	rs     *appsv1.ReplicaSet
	pod    *corev1.Pod
}

func vapObjects(t *testing.T, image string) ([]*admissionv1.ValidatingAdmissionPolicy, []*admissionv1.ValidatingAdmissionPolicyBinding) {
	t.Helper()
	var ps []*admissionv1.ValidatingAdmissionPolicy
	var bs []*admissionv1.ValidatingAdmissionPolicyBinding
	for _, u := range readManifests(t, "scaffolding/validatingadmissionpolicy.yaml") {
		switch u.GetKind() {
		case "ValidatingAdmissionPolicy":
			var p admissionv1.ValidatingAdmissionPolicy
			allowed(t, "convert", runtime.DefaultUnstructuredConverter.FromUnstructured(u.Object, &p))
			for i, v := range p.Spec.Variables {
				if v.Name == "pinnedImage" {
					p.Spec.Variables[i].Expression = "'" + image + "'"
				}
			}
			ps = append(ps, &p)
		case "ValidatingAdmissionPolicyBinding":
			var b admissionv1.ValidatingAdmissionPolicyBinding
			allowed(t, "convert", runtime.DefaultUnstructuredConverter.FromUnstructured(u.Object, &b))
			bs = append(bs, &b)
		}
	}
	return ps, bs
}

func cephClientObject(t *testing.T) *unstructured.Unstructured {
	t.Helper()
	u := &unstructured.Unstructured{}
	allowed(t, "decode CephClient", yamlutil.NewYAMLOrJSONDecoder(bytes.NewReader(deploy.CephActuatorCephClientYAML), 4096).Decode(&u.Object))
	return u
}

func installActuator(t *testing.T, cfg *rest.Config, cs kubernetes.Interface) *actuatorEnv {
	t.Helper()
	ctx := context.Background()
	scheme := runtime.NewScheme()
	for _, add := range []func(*runtime.Scheme) error{admissionv1.AddToScheme, appsv1.AddToScheme, corev1.AddToScheme, discoveryv1.AddToScheme} {
		allowed(t, "scheme", add(scheme))
	}
	a := &actuatorEnv{t: t, e: &admissionEnv{t: t, cfg: cfg, ctx: ctx}, cs: cs, reader: must(client.New(cfg, client.Options{Scheme: scheme}))(t)}

	must(cs.CoreV1().Namespaces().Create(ctx, &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "rook-ceph"}}, metav1.CreateOptions{}))(t)
	dyn := must(dynamic.NewForConfig(cfg))(t)
	cc := must(dyn.Resource(gvrCephClient).Namespace("rook-ceph").Create(ctx, cephClientObject(t), metav1.CreateOptions{}))(t)
	cc.Object["status"] = map[string]any{"phase": "Ready", "observedGeneration": cc.GetGeneration()}
	must(dyn.Resource(gvrCephClient).Namespace("rook-ceph").UpdateStatus(ctx, cc, metav1.UpdateOptions{}))(t)

	d := manifest[appsv1.Deployment](t, "deployment.yaml", "Deployment")
	d.Spec.Template.Spec.Containers[0].Image = testImage
	d.Spec.Template.Spec.Containers[0].Args = []string{"--ceph-fsid=" + fixtureFSID, "--caller-deployment-uid=6a3d1c9e-0b5f-4e2a-9c7d-1f2e3d4c5b6a"}
	d.Annotations = map[string]string{"deployment.kubernetes.io/revision": "1"}
	a.dep = must(cs.AppsV1().Deployments(ns).Create(ctx, d, metav1.CreateOptions{}))(t)
	a.dep.Status = appsv1.DeploymentStatus{ObservedGeneration: a.dep.Generation, Replicas: 1, UpdatedReplicas: 1, ReadyReplicas: 1, AvailableReplicas: 1}
	a.dep = must(cs.AppsV1().Deployments(ns).UpdateStatus(ctx, a.dep, metav1.UpdateOptions{}))(t)
	rs := replicaSetFor(a.dep, "5f6d7c8b9a")
	rs.Annotations = map[string]string{"deployment.kubernetes.io/revision": "1"}
	a.rs = must(cs.AppsV1().ReplicaSets(ns).Create(ctx, rs, metav1.CreateOptions{}))(t)
	a.pod = a.newPod(cs, cs)
	a.publish(cs, a.pod, hostIP(t))

	ps, bs := vapObjects(t, testImage)
	for _, p := range ps {
		must(cs.AdmissionregistrationV1().ValidatingAdmissionPolicies().Create(ctx, p, metav1.CreateOptions{}))(t)
	}
	for _, b := range bs {
		must(cs.AdmissionregistrationV1().ValidatingAdmissionPolicyBindings().Create(ctx, b, metav1.CreateOptions{}))(t)
	}
	deadline := time.Now().Add(30 * time.Second)
	for {
		_, err := a.e.cs(userAdmin).CoreV1().ConfigMaps(ns).Create(ctx, &corev1.ConfigMap{ObjectMeta: metav1.ObjectMeta{Name: "probe"}}, metav1.CreateOptions{DryRun: []string{metav1.DryRunAll}})
		if err != nil && strings.Contains(err.Error(), writersPolicy) {
			return a
		}
		if time.Now().After(deadline) {
			t.Fatalf("policies not enforced: %v", err)
		}
		time.Sleep(200 * time.Millisecond)
	}
}

// newPod creates a Pod of the current ReplicaSet as rsc and marks it Running
// and Ready on hostIP as kubelet.
func (a *actuatorEnv) newPod(rsc, kubelet kubernetes.Interface) *corev1.Pod {
	t := a.t
	ctx := context.Background()
	p := must(rsc.CoreV1().Pods(ns).Create(ctx, podFor(a.rs), metav1.CreateOptions{}))(t)
	p.Status = corev1.PodStatus{
		Phase: corev1.PodRunning, PodIP: hostIP(t),
		Conditions:        []corev1.PodCondition{{Type: corev1.PodReady, Status: corev1.ConditionTrue}},
		ContainerStatuses: []corev1.ContainerStatus{{Name: "actuator", Ready: true, Image: testImage, ImageID: "ghcr.io/axolotlcloud/jita-ceph-actuator@sha256:" + testDigest}},
	}
	return must(kubelet.CoreV1().Pods(ns).UpdateStatus(ctx, p, metav1.UpdateOptions{}))(t)
}

// publish makes pod the Service's only endpoint, at addr, as esc.
func (a *actuatorEnv) publish(esc kubernetes.Interface, pod *corev1.Pod, addr string) {
	t := a.t
	ctx := context.Background()
	sl := &discoveryv1.EndpointSlice{
		ObjectMeta:  metav1.ObjectMeta{Name: "jita-ceph-actuator-abcde", Labels: map[string]string{discoveryv1.LabelServiceName: "jita-ceph-actuator"}},
		AddressType: discoveryv1.AddressTypeIPv4,
		Endpoints: []discoveryv1.Endpoint{{
			Addresses: []string{addr}, Conditions: discoveryv1.EndpointConditions{Ready: ptr.To(true)},
			TargetRef: &corev1.ObjectReference{Kind: "Pod", Namespace: ns, Name: pod.Name, UID: pod.UID},
		}},
	}
	cur, err := esc.DiscoveryV1().EndpointSlices(ns).Get(ctx, sl.Name, metav1.GetOptions{})
	if err == nil {
		cur.Endpoints = sl.Endpoints
		must(esc.DiscoveryV1().EndpointSlices(ns).Update(ctx, cur, metav1.UpdateOptions{}))(t)
		return
	}
	must(esc.DiscoveryV1().EndpointSlices(ns).Create(ctx, sl, metav1.CreateOptions{}))(t)
}

var gvrCephClient = schema.GroupVersionResource{Group: "ceph.rook.io", Version: "v1", Resource: "cephclients"}

func TestStatusOverAuthenticatedTLS(t *testing.T) {
	cfg, cs, prov := callerEnv(t)
	ctx := context.Background()
	pki := newPKI(t)
	act := installActuator(t, cfg, cs)
	kubelet := act.e.cs(userKubelet, "system:nodes")
	esc := act.e.cs(userESC)
	rsc := act.e.cs(userRSC)

	srv := &Server{
		Auth: &Authenticator{Kube: cs, Policy: policyFor(prov)},
		Guard: func(ctx context.Context) error {
			return cephstatus.VerifyGuards(ctx, act.reader, "", cephstatus.DefaultCephUser)
		},
		Source:     staticSource{freshStatus(t)},
		Interval:   MinPollInterval,
		MaxAge:     MaxServedAge,
		Limiter:    rate.NewLimiter(rate.Inf, 1),
		Concurrent: make(chan struct{}, 4),
		Log:        slog.New(slog.NewTextHandler(io.Discard, nil)),
	}
	addr := serveTLS(t, srv, pki.cert, pki.key)
	port := mustPort(t, addr)

	tokenFile := filepath.Join(t.TempDir(), "token")
	writeToken := func(tok string) {
		if err := os.WriteFile(tokenFile, []byte(tok+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	providerToken := func() string { return boundToken(t, cs, "jita-talos-provider", prov.pod, "jita-ceph-actuator") }
	writeToken(providerToken())

	base := cephstatus.ClientConfig{
		ServerName:    "localhost",
		Port:          port,
		CAFile:        pki.caFile,
		TokenFile:     tokenFile,
		FSID:          fixtureFSID,
		DeploymentUID: act.dep.UID,
		Image:         testImage,
	}
	fetch := func(t *testing.T, mod func(*cephstatus.ClientConfig)) (*cephstatus.Status, error) {
		t.Helper()
		c := base
		if mod != nil {
			mod(&c)
		}
		cl, err := cephstatus.NewClient(c, act.reader)
		if err != nil {
			return nil, err
		}
		return cl.Fetch(ctx)
	}
	fails := func(t *testing.T, want string, mod func(*cephstatus.ClientConfig)) {
		t.Helper()
		if _, err := fetch(t, mod); err == nil || !strings.Contains(err.Error(), want) {
			t.Fatalf("error %v, want %q", err, want)
		}
	}
	works := func(t *testing.T) {
		t.Helper()
		if _, err := fetch(t, nil); err != nil {
			t.Fatalf("fetch: %v", err)
		}
	}

	// Raw requests to the actuator, as an attacker on the network would
	// send them.
	tlsClient := &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: func() *x509.CertPool {
		p := x509.NewCertPool()
		p.AddCert(pki.caCert)
		return p
	}(), ServerName: "localhost"}}}
	// do returns the status code and headers of a raw request.
	do := func(method, path, auth string) (int, http.Header) {
		req := must(http.NewRequest(method, "https://"+addr+path, nil))(t)
		if auth != "" {
			req.Header.Set("Authorization", auth)
		}
		resp, err := tlsClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = resp.Body.Close() }()
		return resp.StatusCode, resp.Header
	}
	t.Run("the provider fetches and verifies status from the verified Pod", func(t *testing.T) {
		st, err := fetch(t, nil)
		if err != nil {
			t.Fatal(err)
		}
		lim := cephstatus.Limits{Now: time.Now(), MaxAge: 30 * time.Second, Skew: 2 * time.Second}
		if o := cephstatus.EvaluatePGs(st, true, lim); o.Result != cephstatus.Pass {
			t.Fatalf("%+v", o)
		}
		if o := cephstatus.EvaluatePools(st, "harness-host-0", []string{".mgr", "harness"}, 2, lim); o.Result != cephstatus.Pass {
			t.Fatalf("%+v", o)
		}
	})

	t.Run("TLS: a CA other than the dedicated one", func(t *testing.T) {
		fails(t, "certificate signed by unknown authority", func(c *cephstatus.ClientConfig) { c.CAFile = pki.otherCA })
	})
	t.Run("TLS: a certificate for another name", func(t *testing.T) {
		p := mustPort(t, serveTLS(t, srv, pki.wrongCert, pki.wrongKey))
		fails(t, "certificate is valid for", func(c *cephstatus.ClientConfig) { c.Port = p })
	})
	t.Run("TLS: a plaintext server", func(t *testing.T) {
		plain := must(net.Listen("tcp", net.JoinHostPort(hostIP(t), "0")))(t)
		hs := &http.Server{Handler: srv, ReadHeaderTimeout: time.Second}
		go func() { _ = hs.Serve(plain) }()
		defer func() { _ = hs.Close() }()
		fails(t, "actuator request", func(c *cephstatus.ClientConfig) { c.Port = mustPort(t, plain.Addr().String()) })
	})
	t.Run("TLS: redirects are refused", func(t *testing.T) {
		p := mustPort(t, serveTLS(t, http.RedirectHandler("https://localhost:"+strconv.Itoa(port)+"/v1/status", http.StatusFound), pki.cert, pki.key))
		fails(t, "does not redirect", func(c *cephstatus.ClientConfig) { c.Port = p })
	})
	t.Run("TLS: a server name that is not a DNS name", func(t *testing.T) {
		fails(t, "is not a DNS name", func(c *cephstatus.ClientConfig) { c.ServerName = "https://localhost/" })
	})

	t.Run("identity: a pinned fsid the actuator does not report", func(t *testing.T) {
		fails(t, "not the configured", func(c *cephstatus.ClientConfig) { c.FSID = "6a3d1c9e-0b5f-4e2a-9c7d-1f2e3d4c5b6a" })
	})
	t.Run("identity: another actuator Deployment UID", func(t *testing.T) {
		fails(t, "is not the pinned", func(c *cephstatus.ClientConfig) { c.DeploymentUID = "6a3d1c9e-0b5f-4e2a-9c7d-1f2e3d4c5b6a" })
	})
	t.Run("identity: another image than the policy pins", func(t *testing.T) {
		fails(t, "pins", func(c *cephstatus.ClientConfig) {
			c.Image = "ghcr.io/axolotlcloud/jita-ceph-actuator@sha256:2222222222222222222222222222222222222222222222222222222222222222"
		})
	})
	t.Run("identity: an image without a digest is not accepted as config", func(t *testing.T) {
		fails(t, "pinned by sha256 digest", func(c *cephstatus.ClientConfig) { c.Image = "ghcr.io/axolotlcloud/jita-ceph-actuator:latest" })
	})

	t.Run("provenance: Ready counters without a Ready Pod", func(t *testing.T) {
		p := must(cs.CoreV1().Pods(ns).Get(ctx, act.pod.Name, metav1.GetOptions{}))(t)
		p.Status.Conditions[0].Status = corev1.ConditionFalse
		must(kubelet.CoreV1().Pods(ns).UpdateStatus(ctx, p, metav1.UpdateOptions{}))(t)
		fails(t, "is not Ready", nil)
		p = must(cs.CoreV1().Pods(ns).Get(ctx, act.pod.Name, metav1.GetOptions{}))(t)
		p.Status.Conditions[0].Status = corev1.ConditionTrue
		must(kubelet.CoreV1().Pods(ns).UpdateStatus(ctx, p, metav1.UpdateOptions{}))(t)
		works(t)
	})
	t.Run("provenance: a running image other than the pinned digest", func(t *testing.T) {
		p := must(cs.CoreV1().Pods(ns).Get(ctx, act.pod.Name, metav1.GetOptions{}))(t)
		p.Status.ContainerStatuses[0].ImageID = "ghcr.io/axolotlcloud/jita-ceph-actuator@sha256:" + strings.Repeat("3", 64)
		must(kubelet.CoreV1().Pods(ns).UpdateStatus(ctx, p, metav1.UpdateOptions{}))(t)
		fails(t, "pinned image digest", nil)
		p = must(cs.CoreV1().Pods(ns).Get(ctx, act.pod.Name, metav1.GetOptions{}))(t)
		p.Status.ContainerStatuses[0].ImageID = "ghcr.io/axolotlcloud/jita-ceph-actuator@sha256:" + testDigest
		must(kubelet.CoreV1().Pods(ns).UpdateStatus(ctx, p, metav1.UpdateOptions{}))(t)
		works(t)
	})
	t.Run("provenance: the Service endpoint is not the verified Pod", func(t *testing.T) {
		act.publish(esc, act.pod, "10.255.255.1")
		fails(t, "endpoint is not the verified Pod", nil)
		act.publish(esc, act.pod, hostIP(t))
		works(t)
	})
	t.Run("provenance: two live Pods overlap", func(t *testing.T) {
		extra := act.newPod(rsc, kubelet)
		fails(t, "more than one live actuator Pod", nil)
		allowed(t, "delete the extra Pod", cs.CoreV1().Pods(ns).Delete(ctx, extra.Name, metav1.DeleteOptions{GracePeriodSeconds: ptr.To[int64](0)}))
		works(t)
	})

	t.Run("guards: losing a policy, a binding, or the CephClient withdraws evidence", func(t *testing.T) {
		ps, bs := vapObjects(t, testImage)
		for i := range ps {
			allowed(t, "delete policy", cs.AdmissionregistrationV1().ValidatingAdmissionPolicies().Delete(ctx, ps[i].Name, metav1.DeleteOptions{}))
			fails(t, "admission policy "+ps[i].Name, nil)
			must(cs.AdmissionregistrationV1().ValidatingAdmissionPolicies().Create(ctx, ps[i], metav1.CreateOptions{}))(t)
			allowed(t, "delete binding", cs.AdmissionregistrationV1().ValidatingAdmissionPolicyBindings().Delete(ctx, bs[i].Name, metav1.DeleteOptions{}))
			fails(t, "admission policy binding "+bs[i].Name, nil)
			must(cs.AdmissionregistrationV1().ValidatingAdmissionPolicyBindings().Create(ctx, bs[i], metav1.CreateOptions{}))(t)
		}
		works(t)

		w := must(cs.AdmissionregistrationV1().ValidatingAdmissionPolicies().Get(ctx, writersPolicy, metav1.GetOptions{}))(t)
		orig := w.DeepCopy()
		w.Spec.Validations[0].Expression = "true"
		w = must(cs.AdmissionregistrationV1().ValidatingAdmissionPolicies().Update(ctx, w, metav1.UpdateOptions{}))(t)
		fails(t, "does not match the shipped policy", nil)
		w.Spec = orig.Spec
		must(cs.AdmissionregistrationV1().ValidatingAdmissionPolicies().Update(ctx, w, metav1.UpdateOptions{}))(t)
		b := must(cs.AdmissionregistrationV1().ValidatingAdmissionPolicyBindings().Get(ctx, templatePolicy, metav1.GetOptions{}))(t)
		b.Spec.MatchResources = &admissionv1.MatchResources{NamespaceSelector: &metav1.LabelSelector{MatchLabels: map[string]string{"x": "y"}}}
		b = must(cs.AdmissionregistrationV1().ValidatingAdmissionPolicyBindings().Update(ctx, b, metav1.UpdateOptions{}))(t)
		fails(t, "does not match the shipped binding", nil)
		b.Spec.MatchResources = nil
		must(cs.AdmissionregistrationV1().ValidatingAdmissionPolicyBindings().Update(ctx, b, metav1.UpdateOptions{}))(t)
		works(t)

		dyn := must(dynamic.NewForConfig(cfg))(t)
		cc := dyn.Resource(gvrCephClient).Namespace("rook-ceph")
		edit := func(want string, f func(*unstructured.Unstructured)) {
			t.Helper()
			obj := must(cc.Get(ctx, "jita-observe", metav1.GetOptions{}))(t)
			saved := obj.DeepCopy()
			f(obj)
			if _, ok := obj.Object["status"]; ok && obj.Object["status"].(map[string]any)["phase"] != "Ready" {
				must(cc.UpdateStatus(ctx, obj, metav1.UpdateOptions{}))(t)
			} else {
				must(cc.Update(ctx, obj, metav1.UpdateOptions{}))(t)
			}
			fails(t, want, nil)
			obj = must(cc.Get(ctx, "jita-observe", metav1.GetOptions{}))(t)
			obj.Object["spec"] = saved.Object["spec"]
			obj = must(cc.Update(ctx, obj, metav1.UpdateOptions{}))(t)
			obj.Object["status"] = map[string]any{"phase": "Ready", "observedGeneration": obj.GetGeneration()}
			must(cc.UpdateStatus(ctx, obj, metav1.UpdateOptions{}))(t)
			works(t)
		}
		edit("exactly the shipped caps", func(o *unstructured.Unstructured) {
			_ = unstructured.SetNestedField(o.Object, "allow r", "spec", "caps", "mon")
		})
		edit("exactly the shipped caps", func(o *unstructured.Unstructured) {
			_ = unstructured.SetNestedField(o.Object, "allow command \"status\"", "spec", "caps", "mgr")
		})
		edit("may keep its key in a Secret", func(o *unstructured.Unstructured) {
			_ = unstructured.SetNestedField(o.Object, false, "spec", "removeSecret")
		})
		edit("not Ready", func(o *unstructured.Unstructured) {
			o.Object["status"] = map[string]any{"phase": "Failure", "observedGeneration": o.GetGeneration()}
		})
		// Drift reverted but not yet reconciled: Ready is from an older
		// generation and doesn't vouch for the caps Rook applied.
		edit("has not reconciled generation", func(o *unstructured.Unstructured) {
			_ = unstructured.SetNestedField(o.Object, map[string]any{"jita.axolotl.cloud/touched": "true"}, "metadata", "annotations")
			_ = unstructured.SetNestedField(o.Object, "true", "spec", "touched")
		})
		saved := must(cc.Get(ctx, "jita-observe", metav1.GetOptions{}))(t)
		allowed(t, "delete CephClient", cc.Delete(ctx, "jita-observe", metav1.DeleteOptions{}))
		fails(t, "CephClient rook-ceph/jita-observe", nil)
		saved.SetResourceVersion("")
		saved = must(cc.Create(ctx, saved, metav1.CreateOptions{}))(t)
		saved.Object["status"] = map[string]any{"phase": "Ready", "observedGeneration": saved.GetGeneration()}
		must(cc.UpdateStatus(ctx, saved, metav1.UpdateOptions{}))(t)
		works(t)
	})

	t.Run("guards: the actuator opens no Ceph session while a guard is missing", func(t *testing.T) {
		dir := t.TempDir()
		py := fakePython(t, `touch `+dir+`/ran; echo '{"version":1}'`)
		kube := fake.NewClientset(&corev1.ConfigMap{ObjectMeta: metav1.ObjectMeta{Namespace: "rook-ceph", Name: "rook-ceph-mon-endpoints"}, Data: map[string]string{"data": "a=10.0.0.1:6789"}})
		r := testRunner(py)
		p := &Poller{
			Runner: r, Kube: kube, EndpointsNamespace: "rook-ceph", EndpointsName: "rook-ceph-mon-endpoints", MonPort: 3300,
			FSID: fixtureFSID, Interval: MinPollInterval, Log: slog.New(slog.NewTextHandler(io.Discard, nil)),
			Guard: func(ctx context.Context) error {
				return cephstatus.VerifyGuards(ctx, act.reader, "", cephstatus.DefaultCephUser)
			},
		}
		allowed(t, "delete the template binding", cs.AdmissionregistrationV1().ValidatingAdmissionPolicyBindings().Delete(ctx, templatePolicy, metav1.DeleteOptions{}))
		st := p.Cycle(ctx)
		if !strings.Contains(st.Cycle.Error, "no Ceph session was opened") || st.FSID != "" {
			t.Fatalf("cycle %+v", st.Cycle)
		}
		if _, err := os.Stat(filepath.Join(dir, "ran")); err == nil {
			t.Fatal("the observer ran while a guard was missing")
		}
		_, bs := vapObjects(t, testImage)
		for _, b := range bs {
			if b.Name == templatePolicy {
				must(cs.AdmissionregistrationV1().ValidatingAdmissionPolicyBindings().Create(ctx, b, metav1.CreateOptions{}))(t)
			}
		}
		st = p.Cycle(ctx)
		if strings.Contains(st.Cycle.Error, "no Ceph session was opened") {
			t.Fatalf("guards restored but cycle %+v", st.Cycle)
		}
		if _, err := os.Stat(filepath.Join(dir, "ran")); err != nil {
			t.Fatal("the observer did not run with the guards restored")
		}
		p.Guard = nil
		if st := p.Cycle(ctx); !strings.Contains(st.Cycle.Error, "no guard check") {
			t.Fatalf("a poller without a guard ran: %+v", st.Cycle)
		}
	})

	t.Run("guards: a guard lost during a poll withdraws its result", func(t *testing.T) {
		// A valid envelope, timed for a fake observer that takes a second.
		env, _, _ := loadFixture(t, "squid-19.2.3-base.json")
		shift := float64(time.Now().Add(300*time.Millisecond).UnixNano())/1e9 - env.Started
		env.Started += shift
		env.Connected += shift
		env.Finished += shift
		for i := range env.Results {
			if env.Results[i].Started != nil {
				a, b := *env.Results[i].Started+shift, *env.Results[i].Finished+shift
				env.Results[i].Started, env.Results[i].Finished = &a, &b
			}
		}
		for i := range env.OKToStop {
			if env.OKToStop[i].Started != nil {
				a, b := *env.OKToStop[i].Started+shift, *env.OKToStop[i].Finished+shift
				env.OKToStop[i].Started, env.OKToStop[i].Finished = &a, &b
			}
		}
		out := filepath.Join(t.TempDir(), "envelope.json")
		allowed(t, "write envelope", os.WriteFile(out, must(json.Marshal(env))(t), 0o600))
		r := testRunner(fakePython(t, `sleep 1; cat `+out))
		r.MaxOutputBytes, r.CycleTimeout = 1<<20, 10*time.Second
		p := &Poller{
			Runner: r, Kube: fake.NewClientset(&corev1.ConfigMap{ObjectMeta: metav1.ObjectMeta{Namespace: "rook-ceph", Name: "rook-ceph-mon-endpoints"}, Data: map[string]string{"data": "a=10.0.0.1:6789"}}),
			EndpointsNamespace: "rook-ceph", EndpointsName: "rook-ceph-mon-endpoints", MonPort: 3300,
			FSID: fixtureFSID, Interval: MinPollInterval, Log: slog.New(slog.NewTextHandler(io.Discard, nil)),
			Guard: func(ctx context.Context) error {
				return cephstatus.VerifyGuards(ctx, act.reader, "", cephstatus.DefaultCephUser)
			},
		}
		go func() {
			time.Sleep(400 * time.Millisecond)
			_ = cs.AdmissionregistrationV1().ValidatingAdmissionPolicyBindings().Delete(ctx, writersPolicy, metav1.DeleteOptions{})
		}()
		st := p.Cycle(ctx)
		if !strings.Contains(st.Cycle.Error, "after the poll, so its result is withdrawn") || st.FSID != "" || st.PGs.Error == "" {
			t.Fatalf("cycle %+v", st.Cycle)
		}
		_, bs := vapObjects(t, testImage)
		for _, b := range bs {
			if b.Name == writersPolicy {
				must(cs.AdmissionregistrationV1().ValidatingAdmissionPolicyBindings().Create(ctx, b, metav1.CreateOptions{}))(t)
			}
		}
		works(t)
	})

	t.Run("guards: the server refuses requests while a guard is missing", func(t *testing.T) {
		allowed(t, "delete the certificates binding", cs.AdmissionregistrationV1().ValidatingAdmissionPolicyBindings().Delete(ctx, certsPolicy, metav1.DeleteOptions{}))
		code, _ := do(http.MethodGet, "/v1/status", "Bearer "+providerToken())
		if code != http.StatusServiceUnavailable {
			t.Fatalf("status %d with a guard missing", code)
		}
		_, bs := vapObjects(t, testImage)
		for _, b := range bs {
			if b.Name == certsPolicy {
				must(cs.AdmissionregistrationV1().ValidatingAdmissionPolicyBindings().Create(ctx, b, metav1.CreateOptions{}))(t)
			}
		}
		if code, _ := do(http.MethodGet, "/v1/status", "Bearer "+providerToken()); code != http.StatusOK {
			t.Fatalf("status %d with the guards restored", code)
		}
	})

	t.Run("provenance: a Pod running as another CephX user than the provider checks", func(t *testing.T) {
		old := act.pod
		allowed(t, "delete the Pod", cs.CoreV1().Pods(ns).Delete(ctx, old.Name, metav1.DeleteOptions{GracePeriodSeconds: ptr.To[int64](0)}))
		p := podFor(act.rs)
		p.Spec.Containers[0].Args = append(p.Spec.Containers[0].Args, "--ceph-user=jita-observe-2")
		p = must(rsc.CoreV1().Pods(ns).Create(ctx, p, metav1.CreateOptions{}))(t)
		p.Status = old.Status
		p = must(kubelet.CoreV1().Pods(ns).UpdateStatus(ctx, p, metav1.UpdateOptions{}))(t)
		act.publish(esc, p, hostIP(t))
		fails(t, "as CephX user jita-observe", nil)
		allowed(t, "delete the Pod", cs.CoreV1().Pods(ns).Delete(ctx, p.Name, metav1.DeleteOptions{GracePeriodSeconds: ptr.To[int64](0)}))
		act.pod = act.newPod(rsc, kubelet)
		act.publish(esc, act.pod, hostIP(t))
		works(t)
	})

	t.Run("caller: a token with the API audience gets 401", func(t *testing.T) {
		writeToken(boundToken(t, cs, "jita-talos-provider", prov.pod))
		defer writeToken(providerToken())
		fails(t, "HTTP 401", nil)
	})
	t.Run("caller: another ServiceAccount gets 403", func(t *testing.T) {
		pod := createPod(t, cs, "web-", "jita-web", []metav1.OwnerReference{ownerRef("ReplicaSet", prov.rs.Name, prov.rs.UID)}, corev1.PodRunning)
		writeToken(boundToken(t, cs, "jita-web", pod, "jita-ceph-actuator"))
		defer writeToken(providerToken())
		fails(t, "HTTP 403", nil)
	})

	good := "Bearer " + providerToken()
	t.Run("server: only GET /v1/status exists", func(t *testing.T) {
		for _, tc := range []struct {
			method, path string
			want         int
		}{
			{http.MethodGet, "/v1/status", http.StatusOK},
			{http.MethodPost, "/v1/status", http.StatusMethodNotAllowed},
			{http.MethodGet, "/v1/actions", http.StatusNotFound},
			{http.MethodGet, "/", http.StatusNotFound},
			{http.MethodGet, "/v1/status?x=1", http.StatusNotFound},
		} {
			if got, _ := do(tc.method, tc.path, good); got != tc.want {
				t.Errorf("%s %s: %d, want %d", tc.method, tc.path, got, tc.want)
			}
		}
	})
	t.Run("server: missing or malformed credentials", func(t *testing.T) {
		for _, auth := range []string{"", "Basic dXNlcjpwYXNz", "Bearer ", "Bearer not a token", "bearer " + strings.TrimPrefix(good, "Bearer ")} {
			code, h := do(http.MethodGet, "/v1/status", auth)
			if code != http.StatusUnauthorized || h.Get("WWW-Authenticate") == "" {
				t.Errorf("%q: %d", auth, code)
			}
		}
	})
	t.Run("server: requests beyond the rate limit are refused before authentication", func(t *testing.T) {
		limited := *srv
		limited.Limiter = rate.NewLimiter(rate.Every(time.Hour), 1)
		var reviews countingAuth
		reviews.next = srv.Auth
		limited.Auth = &reviews
		a := serveTLS(t, &limited, pki.cert, pki.key)
		get := func() int {
			req := must(http.NewRequest(http.MethodGet, "https://"+a+"/v1/status", nil))(t)
			req.Header.Set("Authorization", good)
			resp, err := tlsClient.Do(req)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = resp.Body.Close() }()
			return resp.StatusCode
		}
		if c := get(); c != http.StatusOK {
			t.Fatalf("first request %d", c)
		}
		if c := get(); c != http.StatusTooManyRequests {
			t.Fatalf("second request %d", c)
		}
		if reviews.n != 1 {
			t.Fatalf("%d token reviews for one admitted request", reviews.n)
		}
	})
	t.Run("server: the response is bounded and carries no secrets", func(t *testing.T) {
		req := must(http.NewRequest(http.MethodGet, "https://"+addr+"/v1/status", nil))(t)
		req.Header.Set("Authorization", good)
		resp, err := tlsClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = resp.Body.Close() }()
		body := must(io.ReadAll(resp.Body))(t)
		if resp.Header.Get("Cache-Control") != "no-store" || len(body) > MaxResponseBytes {
			t.Fatalf("headers %v, %d bytes", resp.Header, len(body))
		}
		var generic map[string]any
		if err := json.Unmarshal(body, &generic); err != nil {
			t.Fatal(err)
		}
		for _, s := range []string{"key", "keyring", "addr", "config", "token", "secret"} {
			if strings.Contains(strings.ToLower(string(body)), `"`+s) {
				t.Errorf("response has a %q field", s)
			}
		}
	})

	// Last: it replaces the Pod.
	t.Run("provenance: a replacement during the request is refused", func(t *testing.T) {
		replacing := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			old := act.pod
			allowed(t, "delete the old Pod", cs.CoreV1().Pods(ns).Delete(ctx, old.Name, metav1.DeleteOptions{GracePeriodSeconds: ptr.To[int64](0)}))
			act.pod = act.newPod(rsc, kubelet)
			act.publish(esc, act.pod, hostIP(t))
			srv.ServeHTTP(w, r)
		})
		p := mustPort(t, serveTLS(t, replacing, pki.cert, pki.key))
		fails(t, "changed during the request", func(c *cephstatus.ClientConfig) { c.Port = p })
		works(t)
	})
}

// hostIP is one of this machine's own non-loopback addresses. The provider
// dials the verified Pod's IP, and EndpointSlices refuse loopback, so the
// test actuator serves here.
func hostIP(t *testing.T) string {
	t.Helper()
	addrs := must(net.InterfaceAddrs())(t)
	for _, a := range addrs {
		if n, ok := a.(*net.IPNet); ok && n.IP.To4() != nil && n.IP.IsGlobalUnicast() {
			return n.IP.String()
		}
	}
	t.Skip("no non-loopback IPv4 address to serve the test actuator on")
	return ""
}

func mustPort(t *testing.T, addr string) int {
	t.Helper()
	_, p, err := net.SplitHostPort(addr)
	if err != nil {
		t.Fatal(err)
	}
	return must(strconv.Atoi(p))(t)
}

type countingAuth struct {
	mu   sync.Mutex
	n    int
	next authenticator
}

func (c *countingAuth) Authenticate(ctx context.Context, token string) (*Caller, error) {
	c.mu.Lock()
	c.n++
	c.mu.Unlock()
	return c.next.Authenticate(ctx, token)
}
