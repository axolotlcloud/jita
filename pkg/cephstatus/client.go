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
	"strings"
	"time"

	appsv1 "k8s.io/api/apps/v1"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"
)

// Defaults for the provider's side of the connection.
const (
	DefaultServerName = "jita-ceph-actuator.jita-ceph-actuator.svc"
	DefaultURL        = "https://" + DefaultServerName + ":8443/v1/status"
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
	uuidRE   = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)
	digestRE = regexp.MustCompile(`^[a-z0-9.\-/:]+@sha256:[0-9a-f]{64}$`)
)

// ClientConfig is the provider's own configuration for the actuator. Every
// identity it trusts comes from here or from Kubernetes, never from the
// response: the CA, the DNS name, the fsid, and the Deployment's UID and
// image digest.
type ClientConfig struct {
	URL        string
	ServerName string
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
	Image     string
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
	def(&c.URL, DefaultURL)
	def(&c.ServerName, DefaultServerName)
	def(&c.CAFile, DefaultCAFile)
	def(&c.TokenFile, DefaultTokenFile)
	def(&c.Namespace, DefaultNamespace)
	def(&c.Deployment, DefaultDeployment)
	def(&c.Container, DefaultContainer)
	if c.Timeout == 0 {
		c.Timeout = 10 * time.Second
	}
	if c.MaxSkew == 0 {
		c.MaxSkew = 30 * time.Second
	}
	return c
}

func (c ClientConfig) validate() error {
	u, err := url.Parse(c.URL)
	if err != nil {
		return fmt.Errorf("actuator URL: %w", err)
	}
	switch {
	case u.Scheme != "https":
		return errors.New("actuator URL must be https")
	case u.User != nil || u.RawQuery != "" || u.Fragment != "":
		return errors.New("actuator URL may not have user info, a query, or a fragment")
	case u.Hostname() != c.ServerName:
		return fmt.Errorf("actuator URL host %q is not the pinned server name %q", u.Hostname(), c.ServerName)
	case u.Path != "/v1/status":
		return errors.New("actuator URL path must be /v1/status")
	case !uuidRE.MatchString(c.FSID) || c.FSID == "00000000-0000-0000-0000-000000000000":
		return errors.New("the configured fsid is not a lowercase, non-zero UUID")
	case !uuidRE.MatchString(string(c.DeploymentUID)) || c.DeploymentUID == "00000000-0000-0000-0000-000000000000":
		return errors.New("the actuator Deployment UID is not a lowercase, non-zero UUID")
	case !digestRE.MatchString(c.Image):
		return errors.New("the actuator image must be pinned by sha256 digest")
	case c.Namespace == "" || c.Deployment == "" || c.Container == "" || c.CAFile == "" || c.TokenFile == "":
		return errors.New("namespace, Deployment, container, CA file, and token file are required")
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

// Fetch confirms the actuator workload from Kubernetes, fetches the status
// over pinned TLS with the provider's token, checks it, and confirms the
// workload again. Any error means the caller has no evidence: its gates are
// Unknown.
func (c *Client) Fetch(ctx context.Context) (*Status, error) {
	ctx, cancel := context.WithTimeout(ctx, c.cfg.Timeout)
	defer cancel()
	if err := c.verifyWorkload(ctx); err != nil {
		return nil, err
	}
	st, err := c.get(ctx)
	if err != nil {
		return nil, err
	}
	if err := c.verifyWorkload(ctx); err != nil {
		return nil, fmt.Errorf("after the request: %w", err)
	}
	return st, nil
}

// verifyWorkload checks the actuator Deployment is the pinned one, runs the
// pinned image, and has exactly one Ready Pod of its current ReplicaSet.
func (c *Client) verifyWorkload(ctx context.Context) error {
	var d appsv1.Deployment
	if err := c.kube.Get(ctx, types.NamespacedName{Namespace: c.cfg.Namespace, Name: c.cfg.Deployment}, &d); err != nil {
		return fmt.Errorf("get actuator Deployment: %w", err)
	}
	if d.UID != c.cfg.DeploymentUID {
		return fmt.Errorf("actuator Deployment UID %s is not the pinned %s", d.UID, c.cfg.DeploymentUID)
	}
	if d.DeletionTimestamp != nil {
		return errors.New("actuator Deployment is being deleted")
	}
	if d.Spec.Strategy.Type != appsv1.RecreateDeploymentStrategyType || d.Spec.Replicas == nil || *d.Spec.Replicas != 1 {
		return errors.New("actuator Deployment is not one replica with the Recreate strategy")
	}
	containers := d.Spec.Template.Spec.Containers
	if len(containers) != 1 || containers[0].Name != c.cfg.Container || containers[0].Image != c.cfg.Image {
		return fmt.Errorf("actuator Deployment does not run exactly the pinned image %s", c.cfg.Image)
	}
	s := d.Status
	if s.ObservedGeneration < d.Generation {
		return errors.New("actuator Deployment status is older than its spec")
	}
	if s.Replicas != 1 || s.UpdatedReplicas != 1 || s.ReadyReplicas != 1 || s.AvailableReplicas != 1 || s.UnavailableReplicas != 0 {
		return fmt.Errorf("actuator Deployment is not exactly one Ready Pod of its current ReplicaSet (replicas %d, updated %d, ready %d, available %d)",
			s.Replicas, s.UpdatedReplicas, s.ReadyReplicas, s.AvailableReplicas)
	}
	return nil
}

func (c *Client) get(ctx context.Context) (*Status, error) {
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
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.cfg.URL, nil)
	if err != nil {
		return nil, err
	}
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
