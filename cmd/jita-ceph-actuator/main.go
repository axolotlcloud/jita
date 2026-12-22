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
	"syscall"
	"time"

	"golang.org/x/time/rate"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/rest"

	"github.com/axolotlcloud/jita/internal/cephactuator"
)

func main() {
	if err := run(); err != nil {
		slog.Error("jita-ceph-actuator stopped", "error", err.Error())
		os.Exit(1)
	}
}

func run() error {
	var (
		listenAddr, healthAddr, logLevel        string
		certFile, keyFile                       string
		python, cephUser, keyring, fsid         string
		endpointsNamespace, endpointsName       string
		monPort                                 int
		interval, maxAge, commandTimeout        time.Duration
		audience, callerNS, callerSA, callerDep string
		callerDepUID                            string
	)
	flag.StringVar(&listenAddr, "listen-address", ":8443", "Address for the TLS status API.")
	flag.StringVar(&healthAddr, "health-address", ":8081", "Address for the plaintext liveness and readiness probes.")
	flag.StringVar(&logLevel, "log-level", "info", "Log level: debug, info, warn, or error.")
	flag.StringVar(&certFile, "tls-cert-file", "/etc/jita-ceph-actuator/tls/tls.crt", "Serving certificate.")
	flag.StringVar(&keyFile, "tls-key-file", "/etc/jita-ceph-actuator/tls/tls.key", "Serving certificate key.")
	flag.StringVar(&python, "python", "/usr/bin/python3", "Python interpreter with the Ceph rados binding.")
	flag.StringVar(&cephUser, "ceph-user", "jita-observe", "CephX user, without the client. prefix.")
	flag.StringVar(&keyring, "ceph-keyring", "/etc/jita-ceph-actuator/keyring/keyring", "Keyring of the CephX user.")
	flag.StringVar(&fsid, "ceph-fsid", "", "Cluster fsid every session must report (required).")
	flag.StringVar(&endpointsNamespace, "mon-endpoints-namespace", "rook-ceph", "Namespace of Rook's monitor endpoints ConfigMap.")
	flag.StringVar(&endpointsName, "mon-endpoints-configmap", "rook-ceph-mon-endpoints", "Name of Rook's monitor endpoints ConfigMap.")
	flag.IntVar(&monPort, "mon-port", 3300, "Monitor msgr2 port.")
	flag.DurationVar(&interval, "poll-interval", cephactuator.MinPollInterval, "Minimum time between observation cycles (at least 5s).")
	flag.DurationVar(&maxAge, "max-age", 30*time.Second, "Oldest observation served.")
	flag.DurationVar(&commandTimeout, "command-timeout", 10*time.Second, "Timeout for connecting and for each Ceph command.")
	flag.StringVar(&audience, "audience", "jita-ceph-actuator", "Token audience callers must present.")
	flag.StringVar(&callerNS, "caller-namespace", "jita-system", "Namespace of the calling provider.")
	flag.StringVar(&callerSA, "caller-service-account", "jita-talos-provider", "ServiceAccount of the calling provider.")
	flag.StringVar(&callerDep, "caller-deployment", "jita-talos-provider", "Deployment of the calling provider.")
	flag.StringVar(&callerDepUID, "caller-deployment-uid", "", "UID of the calling provider's Deployment (required).")
	flag.Parse()

	var level slog.Level
	if err := level.UnmarshalText([]byte(logLevel)); err != nil {
		return fmt.Errorf("parse --log-level: %w", err)
	}
	log := slog.New(slog.NewJSONHandler(os.Stderr, &slog.HandlerOptions{Level: level}))
	slog.SetDefault(log)

	if interval < cephactuator.MinPollInterval {
		return fmt.Errorf("--poll-interval must be at least %s", cephactuator.MinPollInterval)
	}
	if maxAge < interval || maxAge > 5*time.Minute {
		return errors.New("--max-age must be between the poll interval and 5m")
	}
	if commandTimeout < time.Second || commandTimeout > time.Minute {
		return errors.New("--command-timeout must be between 1s and 1m")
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

	certs := &cephactuator.CertReloader{CertFile: certFile, KeyFile: keyFile}
	if err := certs.Load(); err != nil {
		return fmt.Errorf("load serving certificate: %w", err)
	}

	poller := &cephactuator.Poller{
		Runner: &cephactuator.Runner{
			Python:         python,
			User:           cephUser,
			Keyring:        keyring,
			CommandTimeout: commandTimeout,
			// connect + 8 commands, each bounded by commandTimeout.
			CycleTimeout:   10*commandTimeout + 5*time.Second,
			MaxOutputBytes: 64 << 20,
		},
		Kube:               kube,
		EndpointsNamespace: endpointsNamespace,
		EndpointsName:      endpointsName,
		MonPort:            monPort,
		FSID:               fsid,
		Interval:           interval,
		Log:                log.With("component", "poller"),
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	api := &http.Server{
		Addr: listenAddr,
		Handler: &cephactuator.Server{
			Auth:       &cephactuator.Authenticator{Kube: kube, Policy: policy},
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
