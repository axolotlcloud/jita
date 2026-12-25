// Package web serves jita's approval interface: approvers sign in with OIDC
// and approve, deny, or revoke AccessRequests.
package web

import (
	"context"
	"crypto/sha256"
	"embed"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"html/template"
	"io/fs"
	"log/slog"
	"net/http"
	"net/url"
	"runtime/debug"
	"strings"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"golang.org/x/time/rate"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"

	"github.com/axolotlcloud/jita/api/v1alpha1"
	"github.com/axolotlcloud/jita/internal/catalog"
	"github.com/axolotlcloud/jita/internal/notify"
	"github.com/axolotlcloud/jita/internal/redact"
)

//go:embed templates static
var assets embed.FS

// Store is how the server reads and writes Kubernetes objects.
type Store struct {
	// Cache serves lists and the catalog from an informer cache.
	Cache client.Reader
	// API reads directly from the API server before a decision.
	API client.Reader
	// Writer updates AccessRequest status.
	Writer client.Client
}

// Options configure a Server.
type Options struct {
	Config         *Config
	Logger         *slog.Logger
	Store          Store
	WriterUsername string
	Authenticators map[string]Authenticator
	Notifier       *notify.Dispatcher
	// LeaderElection gates notification delivery behind SetNotificationLeadership
	// so only the replica holding the notification Lease sends notifications.
	LeaderElection bool
	Registry       prometheus.Registerer
	// SessionKeys is the content of the session key file.
	SessionKeys []byte
	// Ready reports whether the cache has synced.
	Ready func() bool
	Now   func() time.Time
}

// Server is the jita web interface.
type Server struct {
	cfg            *Config
	log            *slog.Logger
	store          Store
	writerUsername string
	auths          map[string]Authenticator
	notifier       *notify.Dispatcher
	notify         *notifyWorker
	metrics        *metrics
	hub            *hub
	sessions       *sealer
	logins         *sealer
	pages          map[string]*template.Template
	static         http.Handler
	version        string
	ready          func() bool
	now            func() time.Time
	origin         string

	revoked *revocations

	callbackLimiter *limiter
	actionLimiter   *limiter
}

// New returns a Server.
func New(opts Options) (*Server, error) {
	if opts.Config == nil || len(opts.Authenticators) == 0 || opts.Store.Cache == nil || opts.Store.API == nil || opts.Store.Writer == nil {
		return nil, errors.New("web: config, authenticators, and store are required")
	}
	auths := make(map[string]Authenticator, len(opts.Config.Sources))
	for _, src := range opts.Config.Sources {
		a := opts.Authenticators[src.Name]
		if a == nil {
			return nil, fmt.Errorf("web: missing authenticator for source %q", src.Name)
		}
		auths[src.Name] = a
	}
	sessions, err := newSealer(opts.SessionKeys, "session")
	if err != nil {
		return nil, err
	}
	logins, err := newSealer(opts.SessionKeys, "login")
	if err != nil {
		return nil, err
	}
	u, err := url.Parse(opts.Config.BaseURL)
	if err != nil {
		return nil, err
	}
	s := &Server{
		cfg:             opts.Config,
		log:             opts.Logger,
		store:           opts.Store,
		writerUsername:  opts.WriterUsername,
		auths:           auths,
		notifier:        opts.Notifier,
		notify:          newNotifyWorker(!opts.LeaderElection),
		hub:             newHub(),
		revoked:         newRevocations(),
		sessions:        sessions,
		logins:          logins,
		ready:           opts.Ready,
		now:             opts.Now,
		origin:          u.Scheme + "://" + u.Host,
		callbackLimiter: newLimiter(rate.Every(3*time.Second), 20),
		actionLimiter:   newLimiter(rate.Every(3*time.Second), 10),
	}
	if s.log == nil {
		s.log = slog.New(slog.DiscardHandler)
	}
	if s.now == nil {
		s.now = time.Now
	}
	if s.cfg.ClientIPHeader == "" {
		s.log.Warn("clientIPHeader isn't set, so failed sign-ins are limited per connecting address; behind a reverse proxy, set clientIPHeader and trustedProxies")
	}
	if s.ready == nil {
		s.ready = func() bool { return true }
	}
	reg := opts.Registry
	if reg == nil {
		reg = prometheus.NewRegistry()
	}
	if s.metrics, err = newMetrics(reg, s.hub); err != nil {
		return nil, err
	}
	if err := s.loadAssets(); err != nil {
		return nil, err
	}
	return s, nil
}

// NotificationResult records notification outcomes in the server's metrics.
func (s *Server) NotificationResult(name string, kind notify.EventKind, err error) {
	s.metrics.notificationResult(name, kind, err)
}

func (s *Server) loadAssets() error {
	staticFS, err := fs.Sub(assets, "static")
	if err != nil {
		return err
	}
	h := sha256.New()
	_ = fs.WalkDir(staticFS, ".", func(path string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		b, err := fs.ReadFile(staticFS, path)
		if err != nil {
			return err
		}
		h.Write([]byte(path))
		h.Write(b)
		return nil
	})
	s.version = hex.EncodeToString(h.Sum(nil))[:12]
	fileServer := http.StripPrefix("/static/", http.FileServerFS(staticFS))
	s.static = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, "/") {
			s.notFound(w, r)
			return
		}
		w.Header().Set("Cache-Control", "public, max-age=31536000, immutable")
		fileServer.ServeHTTP(w, r)
	})

	base, err := template.New("").Funcs(templateFuncs(s)).ParseFS(assets, "templates/layout.html", "templates/parts.html")
	if err != nil {
		return err
	}
	s.pages = map[string]*template.Template{}
	for _, name := range []string{"signin", "notapprover", "pending", "active", "history", "detail", "confirm", "error"} {
		t, err := base.Clone()
		if err != nil {
			return err
		}
		if _, err := t.ParseFS(assets, "templates/"+name+".html"); err != nil {
			return fmt.Errorf("parse template %s: %w", name, err)
		}
		s.pages[name] = t
	}
	return nil
}

// Handler returns the HTTP handler for the web interface, health checks
// included.
func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte("ok")) })
	mux.HandleFunc("GET /readyz", s.handleReadyz)
	mux.Handle("GET /static/", s.static)
	mux.HandleFunc("GET /signin", s.handleSignIn)
	mux.HandleFunc("GET /login", s.handleLogin)
	mux.HandleFunc("GET /callback/{source}", s.handleCallback)
	mux.HandleFunc("POST /logout", s.handleLogout)
	mux.HandleFunc("GET /{$}", s.approver(s.handlePending))
	mux.HandleFunc("GET /active", s.approver(s.handleActive))
	mux.HandleFunc("GET /history", s.approver(s.handleHistory))
	mux.HandleFunc("GET /requests/{name}", s.approver(s.handleDetail))
	mux.HandleFunc("POST /requests/{name}/{action}", s.approver(s.handleAction))
	mux.HandleFunc("GET /events", s.approver(s.handleEvents))
	mux.HandleFunc("/", s.notFound)
	return s.recoverer(s.securityHeaders(s.instrument(s.checkPost(mux))))
}

func (s *Server) handleReadyz(w http.ResponseWriter, _ *http.Request) {
	if !s.ready() {
		http.Error(w, "not ready", http.StatusServiceUnavailable)
		return
	}
	for _, src := range s.cfg.Sources {
		if a := s.auths[src.Name]; a == nil || !a.Ready() {
			http.Error(w, "not ready", http.StatusServiceUnavailable)
			return
		}
	}
	_, _ = w.Write([]byte("ok"))
}

func (s *Server) recoverer(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		defer func() {
			if v := recover(); v != nil {
				if err, ok := v.(error); ok && errors.Is(err, http.ErrAbortHandler) {
					panic(v)
				}
				s.log.Error("panic serving request", "path", r.URL.Path, "panic", redact.PanicValue(v), "stack", string(debug.Stack()))
				http.Error(w, "internal error", http.StatusInternalServerError)
			}
		}()
		next.ServeHTTP(w, r)
	})
}

func (s *Server) securityHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("Content-Security-Policy", "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self'; connect-src 'self'; font-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'")
		if strings.HasPrefix(s.cfg.BaseURL, "https://") {
			h.Set("Strict-Transport-Security", "max-age=63072000; includeSubDomains")
		}
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("X-Frame-Options", "DENY")
		h.Set("Referrer-Policy", "same-origin")
		h.Set("Cross-Origin-Opener-Policy", "same-origin")
		h.Set("Cross-Origin-Resource-Policy", "same-origin")
		h.Set("Permissions-Policy", "camera=(), microphone=(), geolocation=(), payment=(), usb=(), interest-cohort=()")
		h.Set("Cache-Control", "no-store")
		next.ServeHTTP(w, r)
	})
}

// checkPost rejects cross-site POSTs: the Origin (or Referer) must be the
// configured base URL and the form must carry the session's CSRF token.
func (s *Server) checkPost(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			next.ServeHTTP(w, r)
			return
		}
		r.Body = http.MaxBytesReader(w, r.Body, 16<<10)
		if !s.sameOrigin(r) {
			s.log.Warn("rejected cross-origin POST", "path", r.URL.Path, "origin", r.Header.Get("Origin"))
			s.renderError(w, r, http.StatusForbidden, "Request blocked", "This form came from another site, so jita ignored it.")
			return
		}
		sess := s.currentSession(r)
		if sess == nil {
			if r.URL.Path == "/logout" {
				next.ServeHTTP(w, r)
				return
			}
			http.Redirect(w, r, "/signin?m=expired", http.StatusSeeOther)
			return
		}
		if !tokensEqual(r.PostFormValue("csrf"), sess.CSRF) {
			s.log.Warn("rejected POST with a bad CSRF token", "path", r.URL.Path, "approvedBy", sess.approvedBy())
			s.renderError(w, r, http.StatusForbidden, "Request blocked", "This form is out of date. Reload the page and try again.")
			return
		}
		next.ServeHTTP(w, r)
	})
}

func (s *Server) sameOrigin(r *http.Request) bool {
	if site := r.Header.Get("Sec-Fetch-Site"); site != "" && site != "same-origin" {
		return false
	}
	if o := r.Header.Get("Origin"); o != "" {
		return o == s.origin
	}
	if ref := r.Header.Get("Referer"); ref != "" {
		u, err := url.Parse(ref)
		return err == nil && u.Scheme+"://"+u.Host == s.origin
	}
	return false
}

// viewer is a signed-in approver.
type viewer struct {
	sess    *session
	catalog *v1alpha1.AccessCatalog
}

// approver wraps handlers that need a signed-in approver.
func (s *Server) approver(h func(http.ResponseWriter, *http.Request, *viewer)) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		sess := s.currentSession(r)
		if sess == nil {
			if r.URL.Path == "/events" {
				http.Error(w, "signed out", http.StatusUnauthorized)
				return
			}
			next := r.URL.RequestURI()
			target := "/signin"
			if next != "/" {
				target += "?next=" + url.QueryEscape(next)
			}
			http.Redirect(w, r, target, http.StatusSeeOther)
			return
		}
		var (
			ac  *v1alpha1.AccessCatalog
			err error
		)
		if r.Method == http.MethodPost {
			ac, err = s.catalogAPI(r.Context())
		} else {
			ac, err = s.catalog(r.Context())
		}
		if err != nil {
			s.log.Error("read AccessCatalog", "error", redact.Reason(err))
			s.renderError(w, r, http.StatusServiceUnavailable, "Catalog unavailable", "jita can't read the AccessCatalog right now, so it can't check who may approve. Try again shortly.")
			return
		}
		if _, failure, ok := catalog.MatchSourceApprover(ac, sess.Source, sess.claimData(ac), "", "", s.now().UTC().Truncate(time.Second)); !ok {
			if r.URL.Path == "/events" {
				http.Error(w, "forbidden", http.StatusForbidden)
				return
			}
			data := s.page(r, nil, "Not an approver")
			data.Session = sess
			data.Identity = sess.approvedBy()
			data.Snippet = approverSnippet(sess)
			if failure != nil {
				title, msg, actionURL, actionLabel := s.explainApproverFailure(ac, sess.Source, "", "", failure, r.URL.RequestURI())
				if actionURL != "" {
					data.Title = title
					data.BlockMessage = msg
					data.Next = actionURL
					data.ActionLabel = actionLabel
				} else if hasSourceClaimBlock(failure) {
					data.BlockMessage = msg
				}
			}
			s.render(w, r, http.StatusForbidden, "notapprover", data)
			return
		}
		h(w, r, &viewer{sess: sess, catalog: ac})
	}
}

// approverSnippet returns a catalog entry for sess. JSON strings are valid
// YAML scalars, so json.Marshal quotes both values safely.
func approverSnippet(sess *session) string {
	src, _ := json.Marshal(sess.Source)
	subject, _ := json.Marshal(sess.Subject)
	return fmt.Sprintf("approvers:\n  - name: my-approver\n    source: %s\n    grants:\n      - \"*\"\n    subjects:\n      - \"*\"\n    when:\n      - claim: sub\n        values:\n          - %s", src, subject)
}

func (s *Server) catalog(ctx context.Context) (*v1alpha1.AccessCatalog, error) {
	var ac v1alpha1.AccessCatalog
	if err := s.store.Cache.Get(ctx, types.NamespacedName{Name: v1alpha1.DefaultAccessCatalogName}, &ac); err != nil {
		return nil, err
	}
	return &ac, nil
}

// catalogAPI reads the AccessCatalog directly from the API server, bypassing
// the informer cache for sign-in snapshots and approval decisions.
func (s *Server) catalogAPI(ctx context.Context) (*v1alpha1.AccessCatalog, error) {
	var ac v1alpha1.AccessCatalog
	if err := s.store.API.Get(ctx, types.NamespacedName{Name: v1alpha1.DefaultAccessCatalogName}, &ac); err != nil {
		return nil, err
	}
	return &ac, nil
}

func (s *Server) accessProviders(ctx context.Context) map[string]*v1alpha1.AccessProvider {
	var list v1alpha1.AccessProviderList
	if err := s.store.Cache.List(ctx, &list); err != nil {
		s.log.Warn("list AccessProviders", "error", redact.Reason(err))
		return nil
	}
	out := make(map[string]*v1alpha1.AccessProvider, len(list.Items))
	for i := range list.Items {
		ap := list.Items[i]
		out[ap.Name] = &ap
	}
	return out
}

func (s *Server) accessProviderAPI(ctx context.Context, name string) (*v1alpha1.AccessProvider, error) {
	var ap v1alpha1.AccessProvider
	if err := s.store.API.Get(ctx, types.NamespacedName{Name: name}, &ap); err != nil {
		return nil, err
	}
	return &ap, nil
}

func (s *Server) listRequests(ctx context.Context) ([]v1alpha1.AccessRequest, error) {
	var list v1alpha1.AccessRequestList
	if err := s.store.Cache.List(ctx, &list, client.InNamespace(s.cfg.Namespace)); err != nil {
		return nil, err
	}
	return list.Items, nil
}

func (s *Server) notFound(w http.ResponseWriter, r *http.Request) {
	s.renderError(w, r, http.StatusNotFound, "Page not found", "There's nothing at this address.")
}

func (s *Server) tooManyRequests(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Retry-After", "30")
	s.renderError(w, r, http.StatusTooManyRequests, "Slow down", "Too many attempts in a short time. Wait a moment and try again.")
}
