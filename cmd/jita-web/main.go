// Command jita-web serves jita's approval interface.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	stdlog "log"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/go-logr/logr"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/collectors"
	"github.com/prometheus/client_golang/prometheus/promhttp"
	authenticationv1 "k8s.io/api/authentication/v1"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/fields"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/rest"
	toolscache "k8s.io/client-go/tools/cache"
	"k8s.io/klog/v2"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/cache"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/cluster"

	"github.com/axolotlcloud/jita/api/v1alpha1"
	"github.com/axolotlcloud/jita/internal/notify"
	"github.com/axolotlcloud/jita/internal/redact"
	"github.com/axolotlcloud/jita/internal/web"
)

func main() {
	if err := run(); err != nil {
		slog.Error("jita-web stopped", "error", redact.Message("jita-web", "", err))
		os.Exit(1)
	}
}

func run() error {
	var (
		configPath              string
		listenAddr              string
		metricsAddr             string
		logLevel                string
		leaderElect             bool
		leaderElectionID        string
		leaderElectionNamespace string
	)
	flag.StringVar(&configPath, "config", "/etc/jita-web/config.yaml", "Path to the configuration file.")
	flag.StringVar(&listenAddr, "listen-address", ":8080", "Address for the web interface and health checks.")
	flag.StringVar(&metricsAddr, "metrics-address", ":9090", "Address for Prometheus metrics; empty disables them.")
	flag.StringVar(&logLevel, "log-level", "info", "Log level: debug, info, warn, or error.")
	flag.BoolVar(&leaderElect, "leader-elect", true, "Enable Lease leader election for notification delivery.")
	flag.StringVar(&leaderElectionID, "leader-election-id", web.DefaultLeaderElectionID, "Lease name for notification leader election.")
	flag.StringVar(&leaderElectionNamespace, "leader-election-namespace", web.DefaultLeaderElectionNamespace, "Namespace for the notification leader-election Lease.")
	flag.Parse()

	var level slog.Level
	if err := level.UnmarshalText([]byte(logLevel)); err != nil {
		return fmt.Errorf("parse --log-level: %w", err)
	}
	// redact.ReplaceAttr logs every error-typed attribute as redact.Reason
	// and withholds panic values; redact.Logger also caps klog below V(6)
	// body tracing for controller-runtime and client-go.
	log := slog.New(slog.NewJSONHandler(os.Stderr, &slog.HandlerOptions{Level: level, ReplaceAttr: redact.ReplaceAttr}))
	slog.SetDefault(log)
	ctrl.SetLogger(redact.Logger(logr.FromSlogHandler(log.Handler())))
	// Route klog (client-go leader election and exec credential refresh)
	// through a fixed-text sink so preformatted dependency errors cannot leak.
	klog.SetLogger(redact.DependencyLogger(logr.FromSlogHandler(log.With("component", "client-go").Handler())))
	stdlog.SetOutput(redact.StdlibWriter(ctrl.Log.WithName("stdlib")))
	stdlog.SetFlags(0)

	cfg, err := web.LoadConfig(configPath)
	if err != nil {
		return err
	}
	keys, err := os.ReadFile(cfg.Session.KeyFile)
	if err != nil {
		return fmt.Errorf("read session keys: %w", err)
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	scheme := runtime.NewScheme()
	if err := corev1.AddToScheme(scheme); err != nil {
		return err
	}
	if err := v1alpha1.AddToScheme(scheme); err != nil {
		return err
	}
	restCfg, err := ctrl.GetConfig()
	if err != nil {
		return fmt.Errorf("load Kubernetes configuration: %w", err)
	}
	// Kubernetes API Warning headers can quote admission input.
	warningHandler := redact.WarningHandler{Logger: ctrl.Log.WithName("client-go")}
	rest.SetDefaultWarningHandlerWithContext(warningHandler)
	restCfg.WarningHandlerWithContext = warningHandler
	kubeClient, err := kubernetes.NewForConfig(restCfg)
	if err != nil {
		return fmt.Errorf("create Kubernetes authentication client: %w", err)
	}
	review, err := kubeClient.AuthenticationV1().SelfSubjectReviews().Create(ctx, &authenticationv1.SelfSubjectReview{}, metav1.CreateOptions{})
	if err != nil {
		return fmt.Errorf("determine authenticated ServiceAccount via SelfSubjectReview: %w", err)
	}
	writerUsername := strings.TrimSpace(review.Status.UserInfo.Username)
	if writerUsername == "" {
		return errors.New("SelfSubjectReview returned an empty username")
	}
	cl, err := cluster.New(restCfg, func(o *cluster.Options) {
		o.Scheme = scheme
		o.Cache = cache.Options{
			ByObject: map[client.Object]cache.ByObject{
				&v1alpha1.AccessRequest{}: {Namespaces: map[string]cache.Config{cfg.Namespace: {}}},
				&v1alpha1.AccessCatalog{}: {Field: fields.OneTermEqualSelector("metadata.name", v1alpha1.DefaultAccessCatalogName)},
			},
		}
	})
	if err != nil {
		return fmt.Errorf("create Kubernetes client: %w", err)
	}

	reg := prometheus.NewRegistry()
	reg.MustRegister(collectors.NewGoCollector(), collectors.NewProcessCollector(collectors.ProcessCollectorOpts{}))

	oidcAuths, err := web.NewOIDCAuthenticators(cfg)
	if err != nil {
		return err
	}
	auths := make(map[string]web.Authenticator, len(oidcAuths))
	for name, a := range oidcAuths {
		auths[name] = a
	}
	notifiers, err := buildNotifiers(cfg)
	if err != nil {
		return err
	}

	synced := make(chan struct{})
	useLeaderElection := leaderElect && len(notifiers) > 0
	var srv *web.Server
	dispatcher := notify.NewDispatcher(log.With("component", "notify"), func(name string, kind notify.EventKind, err error) {
		srv.NotificationResult(name, kind, err)
	}, notifiers...)
	srv, err = web.New(web.Options{
		Config:         cfg,
		Logger:         log,
		Store:          web.Store{Cache: cl.GetClient(), API: cl.GetAPIReader(), Writer: cl.GetClient()},
		WriterUsername: writerUsername,
		Authenticators: auths,
		Notifier:       dispatcher,
		LeaderElection: useLeaderElection,
		Registry:       reg,
		SessionKeys:    keys,
		Ready: func() bool {
			select {
			case <-synced:
				return true
			default:
				return false
			}
		},
	})
	if err != nil {
		return err
	}

	workerCtx, cancelWorker := context.WithCancel(context.Background())
	defer cancelWorker()
	srv.StartNotifications(workerCtx)

	informerCtx, cancelInformer := context.WithCancel(context.Background())
	defer cancelInformer()
	if err := watch(informerCtx, cl, srv); err != nil {
		return err
	}

	errCh := make(chan error, 3)
	go func() { errCh <- cl.Start(informerCtx) }()
	go func() {
		if cl.GetCache().WaitForCacheSync(informerCtx) {
			close(synced)
			log.Info("cache synced")
		}
	}()
	var leader *web.NotificationLeader
	if useLeaderElection {
		leader = web.StartNotificationLeader(synced, web.LeaderElectionConfig{
			Client:           kubeClient.CoordinationV1(),
			LeaseName:        leaderElectionID,
			LeaseNamespace:   leaderElectionNamespace,
			Identity:         web.NewLeaderIdentity(),
			Logger:           log.With("component", "leaderelection"),
			Registerer:       reg,
			OnLeadingChanged: srv.SetNotificationLeadership,
		})
	}
	for name, a := range oidcAuths {
		go func(source string, auth interface {
			Discover(context.Context, func(error)) error
		}) {
			_ = auth.Discover(ctx, func(err error) {
				log.Warn("OIDC discovery failed; retrying", "source", source, "error", redact.Reason(err))
			})
		}(name, a)
	}

	baseCtx, cancelBase := context.WithCancel(context.Background())
	defer cancelBase()
	httpSrv := &http.Server{
		Addr:              listenAddr,
		Handler:           srv.Handler(),
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      30 * time.Second,
		IdleTimeout:       120 * time.Second,
		MaxHeaderBytes:    64 << 10,
		BaseContext:       func(net.Listener) context.Context { return baseCtx },
	}
	go func() {
		log.Info("serving web interface", "address", listenAddr, "baseURL", cfg.BaseURL, "notifiers", len(notifiers), "leaderElect", useLeaderElection)
		if err := httpSrv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			errCh <- err
		}
	}()
	var metricsSrv *http.Server
	if metricsAddr != "" {
		mux := http.NewServeMux()
		mux.Handle("GET /metrics", promhttp.HandlerFor(reg, promhttp.HandlerOpts{Registry: reg}))
		metricsSrv = &http.Server{Addr: metricsAddr, Handler: mux, ReadHeaderTimeout: 10 * time.Second}
		go func() {
			if err := metricsSrv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
				errCh <- err
			}
		}()
	}

	var runErr error
	select {
	case <-ctx.Done():
		log.Info("shutting down")
	case runErr = <-errCh:
	}

	stop()
	drainCtx, cancelDrain := context.WithTimeout(context.Background(), web.NotificationDrainTimeout)
	defer cancelDrain()
	releaseCtx, cancelRelease := context.WithTimeout(context.Background(), web.NotificationDrainTimeout+web.NotificationLeaseReleaseTimeout)
	defer cancelRelease()

	// Stop taking new notification work, drain the worker and dispatcher while
	// still holding and renewing the Lease, then release the Lease within its
	// own reserved budget if this replica still holds it.
	leader.Shutdown(drainCtx, releaseCtx, srv, dispatcher, cancelInformer)
	cancelWorker()

	// End live-update streams so HTTP shutdown doesn't wait for them.
	httpShutdownCtx, cancelHTTP := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancelHTTP()
	cancelBase()
	if err := httpSrv.Shutdown(httpShutdownCtx); err != nil {
		log.Warn("HTTP shutdown", "error", redact.Reason(err))
	}
	if metricsSrv != nil {
		_ = metricsSrv.Shutdown(httpShutdownCtx)
	}
	return runErr
}

func buildNotifiers(cfg *web.Config) ([]notify.Notifier, error) {
	var out []notify.Notifier
	for i, n := range cfg.Notifications {
		endpoint, err := readTrimmed(n.URLFile)
		if err != nil {
			return nil, fmt.Errorf("notifications[%d]: %w", i, err)
		}
		switch n.Type {
		case "discord":
			out = append(out, notify.NewDiscord(n.Name, string(endpoint)))
		case "webhook":
			var secret []byte
			if n.SecretFile != "" {
				if secret, err = readTrimmed(n.SecretFile); err != nil {
					return nil, fmt.Errorf("notifications[%d]: %w", i, err)
				}
			}
			out = append(out, notify.NewWebhook(n.Name, string(endpoint), secret))
		}
	}
	return out, nil
}

func readTrimmed(path string) ([]byte, error) {
	b, err := os.ReadFile(path) //nolint:gosec // The path comes from the operator's configuration.
	if err != nil {
		return nil, fmt.Errorf("read %s: %w", path, err)
	}
	for len(b) > 0 && (b[len(b)-1] == '\n' || b[len(b)-1] == '\r' || b[len(b)-1] == ' ') {
		b = b[:len(b)-1]
	}
	if len(b) == 0 {
		return nil, fmt.Errorf("%s is empty", path)
	}
	return b, nil
}

// watch forwards informer events to the server.
func watch(ctx context.Context, cl cluster.Cluster, srv *web.Server) error {
	reqInformer, err := cl.GetCache().GetInformer(ctx, &v1alpha1.AccessRequest{})
	if err != nil {
		return fmt.Errorf("watch AccessRequests: %w", err)
	}
	asRequest := func(obj any) *v1alpha1.AccessRequest {
		if t, ok := obj.(toolscache.DeletedFinalStateUnknown); ok {
			obj = t.Obj
		}
		ar, _ := obj.(*v1alpha1.AccessRequest)
		return ar
	}
	if _, err := reqInformer.AddEventHandler(toolscache.ResourceEventHandlerDetailedFuncs{
		AddFunc:    func(obj any, initial bool) { srv.OnRequestEvent(nil, asRequest(obj), initial) },
		UpdateFunc: func(oldObj, newObj any) { srv.OnRequestEvent(asRequest(oldObj), asRequest(newObj), false) },
		DeleteFunc: func(obj any) { srv.OnRequestEvent(asRequest(obj), nil, false) },
	}); err != nil {
		return err
	}
	catInformer, err := cl.GetCache().GetInformer(ctx, &v1alpha1.AccessCatalog{})
	if err != nil {
		return fmt.Errorf("watch AccessCatalogs: %w", err)
	}
	if _, err := catInformer.AddEventHandler(toolscache.ResourceEventHandlerFuncs{
		AddFunc:    func(any) { srv.OnCatalogEvent() },
		UpdateFunc: func(any, any) { srv.OnCatalogEvent() },
		DeleteFunc: func(any) { srv.OnCatalogEvent() },
	}); err != nil {
		return err
	}
	provInformer, err := cl.GetCache().GetInformer(ctx, &v1alpha1.AccessProvider{})
	if err != nil {
		return fmt.Errorf("watch AccessProviders: %w", err)
	}
	_, err = provInformer.AddEventHandler(toolscache.ResourceEventHandlerFuncs{
		AddFunc:    func(any) { srv.OnProviderEvent() },
		UpdateFunc: func(any, any) { srv.OnProviderEvent() },
		DeleteFunc: func(any) { srv.OnProviderEvent() },
	})
	return err
}
