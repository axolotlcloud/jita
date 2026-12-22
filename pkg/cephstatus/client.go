package cephstatus

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"net"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"strconv"
	"strings"
	"time"

	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	discoveryv1 "k8s.io/api/discovery/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"
)

// Defaults for the provider's side of the connection.
const (
	DefaultServerName = "jita-ceph-actuator.jita-ceph-actuator.svc"
	DefaultPort       = 8443
	DefaultService    = "jita-ceph-actuator"
	DefaultCAFile     = "/etc/jita-ceph-actuator/ca.crt"
	DefaultTokenFile  = "/var/run/secrets/jita-ceph-actuator/token" // #nosec G101 -- a file path, not a credential
	DefaultNamespace  = "jita-ceph-actuator"
	DefaultDeployment = "jita-ceph-actuator"
	DefaultContainer  = "actuator"

	maxResponseBytes = 8 << 20
	maxTokenBytes    = 16 << 10
	maxCABytes       = 1 << 20
)

var (
	uuidRE    = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)
	digestRE  = regexp.MustCompile(`^[a-z0-9.\-/:]+@sha256:([0-9a-f]{64})$`)
	dnsNameRE = regexp.MustCompile(`^[a-z0-9]([a-z0-9.-]{0,251}[a-z0-9])?$`)
)

// ClientConfig is the provider's own configuration for the actuator. Every
// identity it trusts comes from here or from Kubernetes, never from the
// response: the CA, the DNS name, the fsid, and the Deployment's UID and
// image digest.
type ClientConfig struct {
	// ServerName is the name the actuator's certificate must carry. The
	// client dials the verified Pod's IP, not this name, so the Service's
	// routing can't pick a different peer.
	ServerName string
	Port       int
	// Service is the actuator's Service, whose EndpointSlices must name
	// exactly the verified Pod.
	Service string
	// CAFile is the dedicated CA bundle; no other roots are trusted.
	CAFile string
	// TokenFile is the projected token with audience jita-ceph-actuator.
	// It is reread for every request, since the kubelet rotates it.
	TokenFile string
	// FSID is the configured (or plan-frozen) cluster fsid.
	FSID          string
	Namespace     string
	Deployment    string
	DeploymentUID types.UID
	// Image is the actuator image pinned by digest.
	Image string
	// CephUser is the actuator's CephX user, whose CephClient is a guard.
	CephUser  string
	Container string
	Timeout   time.Duration
	// MaxSkew bounds how far the response's servedAt may be from the
	// provider's clock. Zero means 30 seconds.
	MaxSkew time.Duration
}

// WithDefaults fills unset names and paths with the shipped defaults.
func (c ClientConfig) WithDefaults() ClientConfig {
	def := func(v *string, d string) {
		if *v == "" {
			*v = d
		}
	}
	def(&c.ServerName, DefaultServerName)
	def(&c.Service, DefaultService)
	if c.Port == 0 {
		c.Port = DefaultPort
	}
	def(&c.CAFile, DefaultCAFile)
	def(&c.TokenFile, DefaultTokenFile)
	def(&c.Namespace, DefaultNamespace)
	def(&c.Deployment, DefaultDeployment)
	def(&c.Container, DefaultContainer)
	def(&c.CephUser, DefaultCephUser)
	if c.Timeout == 0 {
		c.Timeout = 10 * time.Second
	}
	if c.MaxSkew == 0 {
		c.MaxSkew = 30 * time.Second
	}
	return c
}

func (c ClientConfig) validate() error {
	switch {
	case !dnsNameRE.MatchString(c.ServerName):
		return fmt.Errorf("server name %q is not a DNS name", c.ServerName)
	case c.Port < 1 || c.Port > 65535:
		return errors.New("invalid actuator port")
	case !uuidRE.MatchString(c.FSID) || c.FSID == "00000000-0000-0000-0000-000000000000":
		return errors.New("the configured fsid is not a lowercase, non-zero UUID")
	case !uuidRE.MatchString(string(c.DeploymentUID)) || c.DeploymentUID == "00000000-0000-0000-0000-000000000000":
		return errors.New("the actuator Deployment UID is not a lowercase, non-zero UUID")
	case !digestRE.MatchString(c.Image):
		return errors.New("the actuator image must be pinned by sha256 digest")
	case c.Namespace == "" || c.Deployment == "" || c.Service == "" || c.Container == "" || c.CAFile == "" || c.TokenFile == "":
		return errors.New("namespace, Deployment, Service, container, CA file, and token file are required")
	case c.Timeout <= 0:
		return errors.New("timeout must be positive")
	}
	return nil
}

// Client fetches and verifies the actuator's status.
type Client struct {
	cfg  ClientConfig
	kube client.Reader
	now  func() time.Time
}

// NewClient validates cfg (after WithDefaults) and returns a client. kube
// should be an uncached reader.
func NewClient(cfg ClientConfig, kube client.Reader) (*Client, error) {
	cfg = cfg.WithDefaults()
	if err := cfg.validate(); err != nil {
		return nil, err
	}
	if kube == nil {
		return nil, errors.New("a Kubernetes reader is required")
	}
	return &Client{cfg: cfg, kube: kube, now: time.Now}, nil
}

// Fetch fetches the actuator's status and decides whether it is evidence.
// In order it:
//   - verifies the guards (both admission policies and bindings exactly as
//     shipped with this image pinned, and the CephClient);
//   - identifies the one actuator Pod it will talk to from Kubernetes alone;
//   - fetches over pinned TLS from that Pod's IP, presenting the provider's
//     token;
//   - identifies the Pod again and verifies the guards again, refusing any
//     change during the request;
//   - decodes strictly and validates every component.
//
// Any error means the caller has no evidence, and its gates are Unknown.
func (c *Client) Fetch(ctx context.Context) (*Status, error) {
	ctx, cancel := context.WithTimeout(ctx, c.cfg.Timeout)
	defer cancel()
	if err := VerifyGuards(ctx, c.kube, c.cfg.Image, c.cfg.CephUser); err != nil {
		return nil, fmt.Errorf("guards: %w", err)
	}
	before, err := c.identify(ctx)
	if err != nil {
		return nil, err
	}
	st, err := c.get(ctx, before.podIP)
	if err != nil {
		return nil, err
	}
	after, err := c.identify(ctx)
	if err != nil {
		return nil, fmt.Errorf("after the request: %w", err)
	}
	if after != before {
		return nil, fmt.Errorf("the actuator changed during the request (Pod %s %s, then %s %s)", before.podName, before.podUID, after.podName, after.podUID)
	}
	if err := VerifyGuards(ctx, c.kube, c.cfg.Image, c.cfg.CephUser); err != nil {
		return nil, fmt.Errorf("guards after the request: %w", err)
	}
	return st, nil
}

// actuatorIdentity is the incarnation the client talks to.
type actuatorIdentity struct {
	depGeneration int64
	rsUID         types.UID
	podName       string
	podUID        types.UID
	podIP         string
}

// identify finds the actuator from Kubernetes state alone: the pinned
// Deployment, its current ReplicaSet, and exactly one live, Ready Pod of it
// running the pinned image, which must also be the Service's only ready
// endpoint. Nothing in a response is used to decide whom to trust.
func (c *Client) identify(ctx context.Context) (actuatorIdentity, error) {
	var id actuatorIdentity
	var d appsv1.Deployment
	if err := c.kube.Get(ctx, types.NamespacedName{Namespace: c.cfg.Namespace, Name: c.cfg.Deployment}, &d); err != nil {
		return id, fmt.Errorf("get actuator Deployment: %w", err)
	}
	if d.UID != c.cfg.DeploymentUID {
		return id, fmt.Errorf("actuator Deployment UID %s is not the pinned %s", d.UID, c.cfg.DeploymentUID)
	}
	if d.DeletionTimestamp != nil {
		return id, errors.New("actuator Deployment is being deleted")
	}
	if d.Spec.Strategy.Type != appsv1.RecreateDeploymentStrategyType || d.Spec.Replicas == nil || *d.Spec.Replicas != 1 {
		return id, errors.New("actuator Deployment is not one replica with the Recreate strategy")
	}
	if !c.runsPinnedImage(d.Spec.Template.Spec.Containers) {
		return id, fmt.Errorf("actuator Deployment does not run exactly the pinned image %s as CephX user %s", c.cfg.Image, c.cfg.CephUser)
	}
	if d.Status.ObservedGeneration < d.Generation {
		return id, errors.New("actuator Deployment status is older than its spec")
	}
	revision := d.Annotations["deployment.kubernetes.io/revision"]
	if revision == "" {
		return id, errors.New("actuator Deployment has no revision yet")
	}
	id.depGeneration = d.Generation

	var rsList appsv1.ReplicaSetList
	if err := c.kube.List(ctx, &rsList, client.InNamespace(c.cfg.Namespace)); err != nil {
		return id, fmt.Errorf("list actuator ReplicaSets: %w", err)
	}
	owned := map[types.UID]bool{}
	var current *appsv1.ReplicaSet
	for i := range rsList.Items {
		rs := &rsList.Items[i]
		if ref := metav1.GetControllerOfNoCopy(rs); ref == nil || ref.UID != d.UID {
			continue
		}
		owned[rs.UID] = true
		if rs.Annotations["deployment.kubernetes.io/revision"] == revision {
			if current != nil {
				return id, errors.New("two ReplicaSets claim the current revision")
			}
			current = rs
		}
	}
	if current == nil || current.DeletionTimestamp != nil || !c.runsPinnedImage(current.Spec.Template.Spec.Containers) {
		return id, errors.New("no live current ReplicaSet running the pinned image")
	}
	id.rsUID = current.UID

	var pods corev1.PodList
	if err := c.kube.List(ctx, &pods, client.InNamespace(c.cfg.Namespace)); err != nil {
		return id, fmt.Errorf("list actuator Pods: %w", err)
	}
	var pod *corev1.Pod
	for i := range pods.Items {
		p := &pods.Items[i]
		ref := metav1.GetControllerOfNoCopy(p)
		if ref == nil || !owned[ref.UID] || p.Status.Phase == corev1.PodSucceeded || p.Status.Phase == corev1.PodFailed {
			continue
		}
		// Recreate: any other live Pod of the Deployment, current or old,
		// is an overlap.
		if pod != nil {
			return id, fmt.Errorf("more than one live actuator Pod (%s, %s)", pod.Name, p.Name)
		}
		pod = p
	}
	if pod == nil {
		return id, errors.New("no live actuator Pod")
	}
	if ref := metav1.GetControllerOfNoCopy(pod); ref.UID != current.UID {
		return id, fmt.Errorf("actuator Pod %s is not of the current ReplicaSet", pod.Name)
	}
	if err := c.checkPod(pod); err != nil {
		return id, fmt.Errorf("actuator Pod %s: %w", pod.Name, err)
	}
	id.podName, id.podUID, id.podIP = pod.Name, pod.UID, pod.Status.PodIP

	var slices discoveryv1.EndpointSliceList
	if err := c.kube.List(ctx, &slices, client.InNamespace(c.cfg.Namespace), client.MatchingLabels{discoveryv1.LabelServiceName: c.cfg.Service}); err != nil {
		return id, fmt.Errorf("list actuator EndpointSlices: %w", err)
	}
	var ready []discoveryv1.Endpoint
	for _, sl := range slices.Items {
		for _, ep := range sl.Endpoints {
			if ep.Conditions.Ready == nil || *ep.Conditions.Ready {
				ready = append(ready, ep)
			}
		}
	}
	if len(ready) != 1 {
		return id, fmt.Errorf("the actuator Service has %d ready endpoints, want exactly the verified Pod", len(ready))
	}
	ep := ready[0]
	if ep.TargetRef == nil || ep.TargetRef.Kind != "Pod" || ep.TargetRef.UID != pod.UID || len(ep.Addresses) != 1 || ep.Addresses[0] != pod.Status.PodIP {
		return id, errors.New("the actuator Service's endpoint is not the verified Pod")
	}
	return id, nil
}

// runsPinnedImage also requires the container's CephX user to be the one
// whose CephClient the guard check verified, so a split rotation (the
// provider checking one user while the Pod runs as another) is refused.
func (c *Client) runsPinnedImage(cs []corev1.Container) bool {
	return len(cs) == 1 && cs[0].Name == c.cfg.Container && cs[0].Image == c.cfg.Image && cephUserArg(cs[0].Args) == c.cfg.CephUser
}

// cephUserArg is the actuator's effective --ceph-user.
func cephUserArg(args []string) string {
	user := DefaultCephUser
	for _, a := range args {
		if v, ok := strings.CutPrefix(a, "--ceph-user="); ok {
			user = v
		}
	}
	return user
}

func (c *Client) checkPod(p *corev1.Pod) error {
	switch {
	case p.DeletionTimestamp != nil:
		return errors.New("is being deleted")
	case p.Status.Phase != corev1.PodRunning:
		return fmt.Errorf("phase %s, not Running", p.Status.Phase)
	case !c.runsPinnedImage(p.Spec.Containers):
		return fmt.Errorf("does not run exactly the pinned image as CephX user %s", c.cfg.CephUser)
	case net.ParseIP(p.Status.PodIP) == nil:
		return errors.New("has no Pod IP")
	}
	ready := false
	for _, cond := range p.Status.Conditions {
		if cond.Type == corev1.PodReady {
			ready = cond.Status == corev1.ConditionTrue
		}
	}
	if !ready {
		return errors.New("is not Ready")
	}
	digest := digestRE.FindStringSubmatch(c.cfg.Image)[1]
	if len(p.Status.ContainerStatuses) != 1 {
		return errors.New("does not report exactly one container")
	}
	cst := p.Status.ContainerStatuses[0]
	if cst.Name != c.cfg.Container || !cst.Ready || !strings.HasSuffix(cst.ImageID, "@sha256:"+digest) {
		return errors.New("its running container is not the pinned image digest, or not ready")
	}
	return nil
}

func (c *Client) get(ctx context.Context, podIP string) (*Status, error) {
	pem, err := readLimited(c.cfg.CAFile, maxCABytes)
	if err != nil {
		return nil, fmt.Errorf("read actuator CA: %w", err)
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(pem) {
		return nil, errors.New("actuator CA file holds no certificate")
	}
	token, err := readLimited(c.cfg.TokenFile, maxTokenBytes)
	if err != nil {
		return nil, fmt.Errorf("read actuator token: %w", err)
	}
	tok := strings.TrimSpace(string(token))
	if tok == "" {
		return nil, errors.New("actuator token file is empty")
	}

	hc := &http.Client{
		Transport: &http.Transport{
			Proxy: nil,
			TLSClientConfig: &tls.Config{
				RootCAs:    roots,
				ServerName: c.cfg.ServerName,
				MinVersion: tls.VersionTLS13,
			},
			DialContext:           (&net.Dialer{Timeout: 5 * time.Second}).DialContext,
			DisableKeepAlives:     true,
			ForceAttemptHTTP2:     false,
			ResponseHeaderTimeout: c.cfg.Timeout,
		},
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return errors.New("the actuator does not redirect")
		},
	}
	u := url.URL{Scheme: "https", Host: net.JoinHostPort(podIP, strconv.Itoa(c.cfg.Port)), Path: "/v1/status"}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	if err != nil {
		return nil, err
	}
	req.Host = c.cfg.ServerName
	req.Header.Set("Authorization", "Bearer "+tok)
	req.Header.Set("Accept", "application/json")
	resp, err := hc.Do(req)
	if err != nil {
		return nil, fmt.Errorf("actuator request: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("actuator returned HTTP %d", resp.StatusCode)
	}
	if mt, _, err := mime.ParseMediaType(resp.Header.Get("Content-Type")); err != nil || mt != "application/json" {
		return nil, errors.New("actuator response is not JSON")
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxResponseBytes+1))
	if err != nil {
		return nil, fmt.Errorf("read actuator response: %w", err)
	}
	if len(body) > maxResponseBytes {
		return nil, fmt.Errorf("actuator response larger than %d bytes", maxResponseBytes)
	}
	return c.decode(body)
}

func (c *Client) decode(body []byte) (*Status, error) {
	dec := json.NewDecoder(bytes.NewReader(body))
	dec.DisallowUnknownFields()
	var st Status
	if err := dec.Decode(&st); err != nil {
		return nil, fmt.Errorf("decode actuator response: %w", err)
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return nil, errors.New("trailing data after the actuator response")
	}
	if st.Schema != Schema {
		return nil, fmt.Errorf("actuator response schema %q, want %q", st.Schema, Schema)
	}
	if st.FSID != c.cfg.FSID {
		if st.FSID == "" {
			return nil, fmt.Errorf("the actuator has no verified fsid: %s", st.Cycle.Error)
		}
		return nil, fmt.Errorf("actuator reports fsid %s, not the configured %s", st.FSID, c.cfg.FSID)
	}
	now := c.now()
	if d := now.Sub(st.ServedAt); d > c.cfg.MaxSkew || d < -c.cfg.MaxSkew {
		return nil, fmt.Errorf("actuator response servedAt %s is %s from now", st.ServedAt.UTC().Format(time.RFC3339), d.Truncate(time.Second))
	}
	if st.MaxAgeSeconds < 1 || st.MaxAgeSeconds > 30 || st.PollIntervalSeconds < 5 {
		return nil, errors.New("actuator response has an out-of-range poll interval or maximum age")
	}
	if err := st.Validate(); err != nil {
		return nil, fmt.Errorf("actuator response is incomplete: %w", err)
	}
	return &st, nil
}

func readLimited(path string, limit int64) ([]byte, error) {
	f, err := os.Open(path) // #nosec G304 -- path is the provider's own configuration
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	b, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(b)) > limit {
		return nil, fmt.Errorf("%s is larger than %d bytes", path, limit)
	}
	return b, nil
}
