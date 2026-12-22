package cephactuator

import (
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
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/time/rate"
	appsv1 "k8s.io/api/apps/v1"
	authenticationv1 "k8s.io/api/authentication/v1"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/rest"
	"k8s.io/utils/ptr"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/envtest"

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
	cfg, cs := startEnvtest(t)
	ctx := context.Background()
	for _, ns := range []string{"jita-system", "jita-ceph-actuator"} {
		must(cs.CoreV1().Namespaces().Create(ctx, &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: ns}}, metav1.CreateOptions{}))(t)
	}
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
	t.Run("a token with another audience as well", func(t *testing.T) {
		expect(t, boundToken(t, cs, "jita-talos-provider", prov.pod, "other", "jita-ceph-actuator"), nil)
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
	start, _ := unixTime(env.Started)
	end, _ := unixTime(env.Finished)
	st := buildStatus(env, start, end, fixtureFSID)
	mustClean(t, st)
	// The fixture's PG map stamp is from the capture; move it along too.
	st.PGs.PGMapStamp = st.PGs.ObservedAt.Add(-time.Second)
	return st
}

// serveTLS runs the actuator's HTTP server on 127.0.0.1 with its own TLS
// configuration, as main does.
func serveTLS(t *testing.T, handler http.Handler, cert, key string) string {
	t.Helper()
	certs := &CertReloader{CertFile: cert, KeyFile: key}
	if err := certs.Load(); err != nil {
		t.Fatal(err)
	}
	l := must(net.Listen("tcp", "127.0.0.1:0"))(t)
	srv := &http.Server{Handler: handler, TLSConfig: certs.TLSConfig(), ReadHeaderTimeout: 5 * time.Second}
	go func() { _ = srv.ServeTLS(l, "", "") }()
	t.Cleanup(func() { _ = srv.Close() })
	return l.Addr().String()
}

func actuatorDeployment(t *testing.T, cs kubernetes.Interface, image string) *appsv1.Deployment {
	t.Helper()
	ctx := context.Background()
	labels := map[string]string{"app.kubernetes.io/name": "jita-ceph-actuator"}
	dep := must(cs.AppsV1().Deployments("jita-ceph-actuator").Create(ctx, &appsv1.Deployment{
		ObjectMeta: metav1.ObjectMeta{Name: "jita-ceph-actuator"},
		Spec: appsv1.DeploymentSpec{
			Replicas: ptr.To[int32](1), Strategy: appsv1.DeploymentStrategy{Type: appsv1.RecreateDeploymentStrategyType},
			Selector: &metav1.LabelSelector{MatchLabels: labels},
			Template: corev1.PodTemplateSpec{ObjectMeta: metav1.ObjectMeta{Labels: labels}, Spec: corev1.PodSpec{
				Containers: []corev1.Container{{Name: "actuator", Image: image}},
			}},
		},
	}, metav1.CreateOptions{}))(t)
	dep.Status = appsv1.DeploymentStatus{ObservedGeneration: dep.Generation, Replicas: 1, UpdatedReplicas: 1, ReadyReplicas: 1, AvailableReplicas: 1}
	return must(cs.AppsV1().Deployments("jita-ceph-actuator").UpdateStatus(ctx, dep, metav1.UpdateOptions{}))(t)
}

func TestStatusOverAuthenticatedTLS(t *testing.T) {
	cfg, cs, prov := callerEnv(t)
	ctx := context.Background()
	pki := newPKI(t)
	const image = "ghcr.io/axolotlcloud/jita-ceph-actuator@sha256:1111111111111111111111111111111111111111111111111111111111111111"
	dep := actuatorDeployment(t, cs, image)

	scheme := runtime.NewScheme()
	_ = appsv1.AddToScheme(scheme)
	reader := must(client.New(cfg, client.Options{Scheme: scheme}))(t)

	srv := &Server{
		Auth:       &Authenticator{Kube: cs, Policy: policyFor(prov)},
		Source:     staticSource{freshStatus(t)},
		Interval:   MinPollInterval,
		MaxAge:     30 * time.Second,
		Limiter:    rate.NewLimiter(rate.Inf, 1),
		Concurrent: make(chan struct{}, 4),
		Log:        slog.New(slog.NewTextHandler(io.Discard, nil)),
	}
	addr := serveTLS(t, srv, pki.cert, pki.key)
	_, port, _ := net.SplitHostPort(addr)

	tokenFile := filepath.Join(t.TempDir(), "token")
	writeToken := func(tok string) {
		if err := os.WriteFile(tokenFile, []byte(tok+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	writeToken(boundToken(t, cs, "jita-talos-provider", prov.pod, "jita-ceph-actuator"))

	base := cephstatus.ClientConfig{
		URL:           "https://localhost:" + port + "/v1/status",
		ServerName:    "localhost",
		CAFile:        pki.caFile,
		TokenFile:     tokenFile,
		FSID:          fixtureFSID,
		DeploymentUID: dep.UID,
		Image:         image,
	}
	fetch := func(t *testing.T, mod func(*cephstatus.ClientConfig)) (*cephstatus.Status, error) {
		t.Helper()
		c := base
		if mod != nil {
			mod(&c)
		}
		cl, err := cephstatus.NewClient(c, reader)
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

	t.Run("the provider fetches and verifies status", func(t *testing.T) {
		st, err := fetch(t, nil)
		if err != nil {
			t.Fatal(err)
		}
		lim := cephstatus.Limits{Now: time.Now(), MaxAge: 30 * time.Second, Skew: 2 * time.Second}
		if o := cephstatus.EvaluatePGs(st, true, lim); o.Result != cephstatus.Pass {
			t.Fatalf("%+v", o)
		}
	})

	t.Run("TLS: a CA other than the dedicated one", func(t *testing.T) {
		fails(t, "certificate signed by unknown authority", func(c *cephstatus.ClientConfig) { c.CAFile = pki.otherCA })
	})
	t.Run("TLS: a certificate for another name", func(t *testing.T) {
		wrong := serveTLS(t, srv, pki.wrongCert, pki.wrongKey)
		_, p, _ := net.SplitHostPort(wrong)
		fails(t, "certificate is valid for", func(c *cephstatus.ClientConfig) { c.URL = "https://localhost:" + p + "/v1/status" })
	})
	t.Run("TLS: a URL whose host is not the pinned name", func(t *testing.T) {
		fails(t, "is not the pinned server name", func(c *cephstatus.ClientConfig) { c.URL = "https://127.0.0.1:" + port + "/v1/status" })
	})
	t.Run("TLS: plaintext is refused", func(t *testing.T) {
		fails(t, "must be https", func(c *cephstatus.ClientConfig) { c.URL = "http://localhost:" + port + "/v1/status" })
		plain := must(net.Listen("tcp", "127.0.0.1:0"))(t)
		hs := &http.Server{Handler: srv, ReadHeaderTimeout: time.Second}
		go func() { _ = hs.Serve(plain) }()
		defer func() { _ = hs.Close() }()
		_, p, _ := net.SplitHostPort(plain.Addr().String())
		fails(t, "actuator request", func(c *cephstatus.ClientConfig) { c.URL = "https://localhost:" + p + "/v1/status" })
	})
	t.Run("TLS: redirects are refused", func(t *testing.T) {
		redir := serveTLS(t, http.RedirectHandler("https://localhost:"+port+"/v1/status", http.StatusFound), pki.cert, pki.key)
		_, p, _ := net.SplitHostPort(redir)
		fails(t, "does not redirect", func(c *cephstatus.ClientConfig) { c.URL = "https://localhost:" + p + "/v1/status" })
	})

	t.Run("identity: a pinned fsid the actuator does not report", func(t *testing.T) {
		fails(t, "not the configured", func(c *cephstatus.ClientConfig) { c.FSID = "6a3d1c9e-0b5f-4e2a-9c7d-1f2e3d4c5b6a" })
	})
	t.Run("identity: another actuator Deployment UID", func(t *testing.T) {
		fails(t, "is not the pinned", func(c *cephstatus.ClientConfig) { c.DeploymentUID = "6a3d1c9e-0b5f-4e2a-9c7d-1f2e3d4c5b6a" })
	})
	t.Run("identity: another image", func(t *testing.T) {
		fails(t, "pinned image", func(c *cephstatus.ClientConfig) {
			c.Image = "ghcr.io/axolotlcloud/jita-ceph-actuator@sha256:2222222222222222222222222222222222222222222222222222222222222222"
		})
	})
	t.Run("identity: an image without a digest is not accepted as config", func(t *testing.T) {
		fails(t, "pinned by sha256 digest", func(c *cephstatus.ClientConfig) { c.Image = "ghcr.io/axolotlcloud/jita-ceph-actuator:latest" })
	})
	t.Run("identity: no Ready Pod of the current ReplicaSet", func(t *testing.T) {
		d := must(cs.AppsV1().Deployments("jita-ceph-actuator").Get(ctx, "jita-ceph-actuator", metav1.GetOptions{}))(t)
		d.Status.ReadyReplicas, d.Status.AvailableReplicas, d.Status.UnavailableReplicas = 0, 0, 1
		must(cs.AppsV1().Deployments("jita-ceph-actuator").UpdateStatus(ctx, d, metav1.UpdateOptions{}))(t)
		defer actuatorStatusReady(t, cs)
		fails(t, "not exactly one Ready Pod", nil)
	})

	t.Run("caller: a token with the API audience gets 401", func(t *testing.T) {
		writeToken(boundToken(t, cs, "jita-talos-provider", prov.pod))
		defer writeToken(boundToken(t, cs, "jita-talos-provider", prov.pod, "jita-ceph-actuator"))
		fails(t, "HTTP 401", nil)
	})
	t.Run("caller: another ServiceAccount gets 403", func(t *testing.T) {
		pod := createPod(t, cs, "web-", "jita-web", []metav1.OwnerReference{ownerRef("ReplicaSet", prov.rs.Name, prov.rs.UID)}, corev1.PodRunning)
		writeToken(boundToken(t, cs, "jita-web", pod, "jita-ceph-actuator"))
		defer writeToken(boundToken(t, cs, "jita-talos-provider", prov.pod, "jita-ceph-actuator"))
		fails(t, "HTTP 403", nil)
	})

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
	good := "Bearer " + boundToken(t, cs, "jita-talos-provider", prov.pod, "jita-ceph-actuator")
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

func actuatorStatusReady(t *testing.T, cs kubernetes.Interface) {
	t.Helper()
	ctx := context.Background()
	d := must(cs.AppsV1().Deployments("jita-ceph-actuator").Get(ctx, "jita-ceph-actuator", metav1.GetOptions{}))(t)
	d.Status = appsv1.DeploymentStatus{ObservedGeneration: d.Generation, Replicas: 1, UpdatedReplicas: 1, ReadyReplicas: 1, AvailableReplicas: 1}
	if _, err := cs.AppsV1().Deployments("jita-ceph-actuator").UpdateStatus(ctx, d, metav1.UpdateOptions{}); err != nil && !apierrors.IsConflict(err) {
		t.Fatal(err)
	}
}
