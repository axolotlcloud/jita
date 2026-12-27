// Command jita-ceph-actuator serves read-only Ceph status to jita's Talos
// provider. It observes Ceph through a CephX user with read-only command
// caps, and sends no Ceph write.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"regexp"
	"syscall"
	"time"

	"golang.org/x/time/rate"
	admissionv1 "k8s.io/api/admissionregistration/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/rest"
	"sigs.k8s.io/controller-runtime/pkg/client"

	"github.com/axolotlcloud/jita/internal/cephactuator"
	"github.com/axolotlcloud/jita/pkg/cephstatus"
)

func main() {
	if err := run(); err != nil {
		slog.Error("jita-ceph-actuator stopped", "error", err.Error())
		os.Exit(1)
	}
}

// Everything that decides what the actuator trusts or exposes is fixed
// here, not configurable: the admission policy admits only the args below
// that an overlay must pin.
const (
	listenAddr         = ":8443"
	healthAddr         = ":8081"
	certFile           = "/etc/jita-ceph-actuator/tls/tls.crt"
	keyFile            = "/etc/jita-ceph-actuator/tls/tls.key"
	python             = "/usr/bin/python3"
	keyring            = "/etc/jita-ceph-actuator/keyring/keyring"
	endpointsNamespace = "rook-ceph"
	endpointsName      = "rook-ceph-mon-endpoints"
	monPort            = 3300
	interval           = cephactuator.MinPollInterval
	maxAge             = cephactuator.MaxServedAge
	commandTimeout     = 10 * time.Second
	okToStopTimeout    = 2 * commandTimeout
	audience           = "jita-ceph-actuator"
	callerNS           = "jita-system"
	callerSA           = "jita-talos-provider"
	callerDep          = "jita-talos-provider"
)

var cephUserRE = regexp.MustCompile(`^jita-observe(-[0-9]+)?$`)

func run() error {
	var logLevel, cephUser, fsid, callerDepUID string
	flag.StringVar(&cephUser, "ceph-user", "jita-observe", "CephX user, without the client. prefix: jita-observe, or jita-observe-N while rotating.")
	flag.StringVar(&fsid, "ceph-fsid", "", "Cluster fsid every session must report (required).")
	flag.StringVar(&callerDepUID, "caller-deployment-uid", "", "UID of the jita-talos-provider Deployment (required).")
	flag.StringVar(&logLevel, "log-level", "info", "Log level: debug, info, warn, or error.")
	flag.Parse()

	var level slog.Level
	if err := level.UnmarshalText([]byte(logLevel)); err != nil {
		return fmt.Errorf("parse --log-level: %w", err)
	}
	log := slog.New(slog.NewJSONHandler(os.Stderr, &slog.HandlerOptions{Level: level}))
	slog.SetDefault(log)

	if !cephUserRE.MatchString(cephUser) {
		return errors.New("--ceph-user must be jita-observe or jita-observe-N")
	}
	policy := cephactuator.CallerPolicy{
		Audience:       audience,
		Namespace:      callerNS,
		ServiceAccount: callerSA,
		Deployment:     callerDep,
		DeploymentUID:  types.UID(callerDepUID),
	}
	if err := policy.Validate(); err != nil {
		return err
	}

	restCfg, err := rest.InClusterConfig()
	if err != nil {
		return fmt.Errorf("in-cluster config: %w", err)
	}
	restCfg.Timeout = 10 * time.Second
	restCfg.UserAgent = "jita-ceph-actuator"
	kube, err := kubernetes.NewForConfig(restCfg)
	if err != nil {
		return err
	}
	scheme := runtime.NewScheme()
	if err := admissionv1.AddToScheme(scheme); err != nil {
		return err
	}
	// Uncached: every guard check is a live read.
	guardReader, err := client.New(restCfg, client.Options{Scheme: scheme})
	if err != nil {
		return err
	}

	certs := &cephactuator.CertReloader{CertFile: certFile, KeyFile: keyFile}
	if err := certs.Load(); err != nil {
		return fmt.Errorf("load serving certificate: %w", err)
	}

	guard := func(ctx context.Context) error {
		return cephstatus.VerifyGuards(ctx, guardReader, "", cephUser)
	}
	poller := &cephactuator.Poller{
		Runner: &cephactuator.Runner{
			Python:         python,
			User:           cephUser,
			Keyring:        keyring,
			CommandTimeout:  commandTimeout,
			OKToStopTimeout: okToStopTimeout,
			// connect + 9 fixed commands (each bounded by commandTimeout)
			// plus the bounded per-host osd ok-to-stop loop.
			CycleTimeout:   10*commandTimeout + okToStopTimeout + 5*time.Second,
			MaxOutputBytes: 64 << 20,
		},
		Kube:               kube,
		EndpointsNamespace: endpointsNamespace,
		EndpointsName:      endpointsName,
		MonPort:            monPort,
		FSID:               fsid,
		Interval:           interval,
		Guard:              guard,
		Log:                log.With("component", "poller"),
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	api := &http.Server{
		Addr: listenAddr,
		Handler: &cephactuator.Server{
			Auth:       &cephactuator.Authenticator{Kube: kube, Policy: policy},
			Guard:      guard,
			Source:     poller,
			Interval:   interval,
			MaxAge:     maxAge,
			Limiter:    rate.NewLimiter(rate.Limit(5), 10),
			Concurrent: make(chan struct{}, 4),
			Log:        log.With("component", "api"),
		},
		TLSConfig:         certs.TLSConfig(),
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       10 * time.Second,
		WriteTimeout:      20 * time.Second,
		IdleTimeout:       60 * time.Second,
		MaxHeaderBytes:    16 << 10,
		ErrorLog:          slog.NewLogLogger(log.Handler(), slog.LevelDebug),
		BaseContext:       func(net.Listener) context.Context { return ctx },
	}
	cycleLimit := 2*interval + poller.Runner.CycleTimeout
	health := &http.Server{
		Addr:              healthAddr,
		ReadHeaderTimeout: 5 * time.Second,
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch r.URL.Path {
			case "/healthz":
				if !poller.Alive(cycleLimit) {
					http.Error(w, "observation loop stalled", http.StatusServiceUnavailable)
					return
				}
			case "/readyz":
				if _, err := certs.GetCertificate(nil); err != nil {
					http.Error(w, "no serving certificate", http.StatusServiceUnavailable)
					return
				}
			default:
				http.NotFound(w, r)
				return
			}
			_, _ = w.Write([]byte("ok"))
		}),
	}

	errc := make(chan error, 3)
	go func() { errc <- poller.Run(ctx) }()
	go func() { errc <- api.ListenAndServeTLS("", "") }()
	go func() { errc <- health.ListenAndServe() }()
	log.Info("jita-ceph-actuator started", "listen", listenAddr, "cephUser", cephUser, "fsid", fsid)

	err = <-errc
	stop()
	shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_ = api.Shutdown(shutdownCtx)
	_ = health.Shutdown(shutdownCtx)
	if errors.Is(err, context.Canceled) || errors.Is(err, http.ErrServerClosed) {
		return nil
	}
	return err
}
