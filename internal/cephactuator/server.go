package cephactuator

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"regexp"
	"strings"
	"sync"
	"time"

	"golang.org/x/time/rate"

	"github.com/axolotlcloud/jita/pkg/cephstatus"
)

// StatusPath is the only route.
const StatusPath = "/v1/status"

const (
	maxTokenBytes = 8 << 10
	authTimeout   = 5 * time.Second
	// MaxResponseBytes caps a response; a larger one is an error, not cut.
	MaxResponseBytes = 8 << 20
)

// tokenRE is the shape of a JWT: three base64url segments.
var bearerRE = regexp.MustCompile(`^[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+$`)

type authenticator interface {
	Authenticate(ctx context.Context, token string) (*Caller, error)
}

type statusSource interface {
	Latest() (cephstatus.Status, bool)
}

// Server serves GET /v1/status to the authenticated provider.
type Server struct {
	Auth   authenticator
	Source statusSource
	// Guard verifies the admission policies, bindings, and CephClient on
	// every request; while it fails, requests get 503 and no data.
	Guard    func(context.Context) error
	Interval time.Duration
	MaxAge   time.Duration
	// Limiter bounds requests, before authentication, so callers can't turn
	// the actuator into a TokenReview amplifier.
	Limiter *rate.Limiter
	// Concurrent bounds requests in flight.
	Concurrent chan struct{}
	Log        *slog.Logger
	Now        func() time.Time
}

func (s *Server) now() time.Time {
	if s.Now != nil {
		return s.Now().UTC()
	}
	return time.Now().UTC()
}

// ServeHTTP implements http.Handler.
func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	h := w.Header()
	h.Set("Cache-Control", "no-store")
	h.Set("X-Content-Type-Options", "nosniff")
	if r.URL.Path != StatusPath || r.URL.RawQuery != "" {
		http.Error(w, "not found", http.StatusNotFound)
		return
	}
	if r.Method != http.MethodGet {
		h.Set("Allow", http.MethodGet)
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if !s.Limiter.Allow() {
		http.Error(w, "too many requests", http.StatusTooManyRequests)
		return
	}
	select {
	case s.Concurrent <- struct{}{}:
		defer func() { <-s.Concurrent }()
	default:
		http.Error(w, "too many requests", http.StatusTooManyRequests)
		return
	}

	token, ok := bearerToken(r)
	if !ok {
		h.Set("WWW-Authenticate", `Bearer realm="jita-ceph-actuator"`)
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), authTimeout)
	defer cancel()
	caller, err := s.Auth.Authenticate(ctx, token)
	if err != nil {
		// The error never contains the token.
		s.Log.Info("refused status request", "remote", r.RemoteAddr, "reason", clean(err.Error()))
		if errors.Is(err, errForbidden) {
			http.Error(w, "forbidden", http.StatusForbidden)
			return
		}
		h.Set("WWW-Authenticate", `Bearer realm="jita-ceph-actuator"`)
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}

	if s.Guard == nil {
		http.Error(w, "guards not verified", http.StatusServiceUnavailable)
		return
	}
	if err := s.Guard(ctx); err != nil {
		s.Log.Warn("refused status request: guards not verified", "error", clean(err.Error()))
		http.Error(w, "guards not verified", http.StatusServiceUnavailable)
		return
	}
	var latest *cephstatus.Status
	if st, ok := s.Source.Latest(); ok {
		latest = &st
	}
	body, err := json.Marshal(servable(latest, s.now(), s.Interval, s.MaxAge))
	if err != nil || len(body) > MaxResponseBytes {
		s.Log.Error("status response not served", "bytes", len(body), "error", err)
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	s.Log.Debug("served status", "pod", caller.PodName, "podUID", string(caller.PodUID))
	h.Set("Content-Type", "application/json")
	_, _ = w.Write(body)
}

func bearerToken(r *http.Request) (string, bool) {
	vals := r.Header.Values("Authorization")
	if len(vals) != 1 {
		return "", false
	}
	tok, ok := strings.CutPrefix(vals[0], "Bearer ")
	if !ok || len(tok) > maxTokenBytes || !bearerRE.MatchString(tok) {
		return "", false
	}
	return tok, true
}

// CertReloader serves the kubelet-mounted serving certificate, rereading it
// when cert-manager renews it.
type CertReloader struct {
	CertFile, KeyFile string

	mu      sync.Mutex
	cert    *tls.Certificate
	stamp   string
	checked time.Time
}

// Load reads the certificate, failing if it can't.
func (c *CertReloader) Load() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.reload(true)
}

func (c *CertReloader) reload(force bool) error {
	if !force && time.Since(c.checked) < 10*time.Second {
		return nil
	}
	c.checked = time.Now()
	var stamp strings.Builder
	for _, f := range []string{c.CertFile, c.KeyFile} {
		fi, err := os.Stat(f)
		if err != nil {
			return err
		}
		stamp.WriteString(fi.ModTime().String())
		stamp.WriteString(fi.Name())
	}
	if !force && stamp.String() == c.stamp && c.cert != nil {
		return nil
	}
	cert, err := tls.LoadX509KeyPair(c.CertFile, c.KeyFile)
	if err != nil {
		return err
	}
	c.cert, c.stamp = &cert, stamp.String()
	return nil
}

// GetCertificate implements tls.Config.GetCertificate. Renewal swaps the
// files atomically, so a failed reload means the certificate was removed
// or replaced with something unusable: it stops serving rather than keep
// the last key pair. An expired certificate is not served either.
func (c *CertReloader) GetCertificate(*tls.ClientHelloInfo) (*tls.Certificate, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if err := c.reload(false); err != nil {
		c.cert, c.stamp = nil, ""
		return nil, fmt.Errorf("serving certificate: %w", err)
	}
	if c.cert == nil || c.cert.Leaf == nil || time.Now().After(c.cert.Leaf.NotAfter) || time.Now().Before(c.cert.Leaf.NotBefore) {
		return nil, errors.New("no current serving certificate")
	}
	return c.cert, nil
}

// TLSConfig is the server's TLS configuration: TLS 1.3 only.
func (c *CertReloader) TLSConfig() *tls.Config {
	return &tls.Config{
		MinVersion:     tls.VersionTLS13,
		GetCertificate: c.GetCertificate,
		NextProtos:     []string{"http/1.1"},
	}
}
