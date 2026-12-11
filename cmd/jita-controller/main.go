package main

import (
	"flag"
	"fmt"
	"os"
	"slices"
	"strings"
	"time"

	corev1 "k8s.io/api/core/v1"
	rbacv1 "k8s.io/api/rbac/v1"
	"k8s.io/apimachinery/pkg/runtime"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/healthz"
	"sigs.k8s.io/controller-runtime/pkg/log/zap"
	metricsserver "sigs.k8s.io/controller-runtime/pkg/metrics/server"

	"github.com/axolotlcloud/jita/api/v1alpha1"
	"github.com/axolotlcloud/jita/internal/catalog"
	"github.com/axolotlcloud/jita/pkg/controller"
	"github.com/axolotlcloud/jita/pkg/provider"
	k8sprovider "github.com/axolotlcloud/jita/pkg/provider/kubernetes"
)

// buildProviders returns the providers named in spec. Built-in providers that
// grant within namespaces refuse forbiddenNamespaces.
func buildProviders(spec string, forbiddenNamespaces []string) ([]provider.Provider, []string, error) {
	seen := map[string]bool{}
	var out []provider.Provider
	var names []string
	for _, raw := range strings.Split(spec, ",") {
		name := strings.TrimSpace(raw)
		if name == "" || seen[name] {
			continue
		}
		seen[name] = true
		switch name {
		case k8sprovider.ProviderName:
			out = append(out, k8sprovider.New(forbiddenNamespaces...))
			names = append(names, name)
		default:
			return nil, nil, fmt.Errorf("unknown built-in provider %q", name)
		}
	}
	if len(out) == 0 {
		return nil, nil, fmt.Errorf("at least one provider must be specified via --provider")
	}
	slices.Sort(names)
	return out, names, nil
}

func main() {
	var (
		providerFlag            string
		namespace               string
		controllerNamespace     string
		pendingTimeout          time.Duration
		leaderElect             bool
		leaderElectionID        string
		leaderElectionNamespace string
		probeAddr               string
		metricsAddr             string
	)

	flag.StringVar(&providerFlag, "provider", k8sprovider.ProviderName, "Comma-separated list of built-in providers to enable.")
	flag.StringVar(&namespace, "namespace", catalog.DefaultNamespace, "Namespace watched for AccessRequests. Grants into it are always refused.")
	flag.StringVar(&controllerNamespace, "controller-namespace", "jita-system", "Namespace the controller runs in. Grants into it are always refused.")
	flag.DurationVar(&pendingTimeout, "pending-timeout", catalog.DefaultPendingTimeout, "How long a Pending request waits for approval before expiring.")
	flag.BoolVar(&leaderElect, "leader-elect", true, "Enable Lease leader election for the controller manager.")
	flag.StringVar(&leaderElectionID, "leader-election-id", "", "Lease name for leader election (defaults to jita-controller-<providers>).")
	flag.StringVar(&leaderElectionNamespace, "leader-election-namespace", "jita-system", "Namespace for the leader-election Lease.")
	flag.StringVar(&probeAddr, "health-probe-bind-address", ":8081", "Address for health and readiness probes.")
	flag.StringVar(&metricsAddr, "metrics-bind-address", "0", "Address for metrics server (0 disables).")

	zapOpts := zap.Options{}
	zapOpts.BindFlags(flag.CommandLine)
	flag.Parse()

	ctrl.SetLogger(zap.New(zap.UseFlagOptions(&zapOpts)))
	setupLog := ctrl.Log.WithName("setup")

	forbidden := []string{namespace, controllerNamespace}
	providers, names, err := buildProviders(providerFlag, forbidden)
	if err != nil {
		setupLog.Error(err, "configure providers")
		os.Exit(1)
	}
	if leaderElectionID == "" {
		leaderElectionID = "jita-controller-" + strings.Join(names, "-")
	}

	scheme := runtime.NewScheme()
	if err := corev1.AddToScheme(scheme); err != nil {
		setupLog.Error(err, "add corev1 to scheme")
		os.Exit(1)
	}
	if err := rbacv1.AddToScheme(scheme); err != nil {
		setupLog.Error(err, "add rbacv1 to scheme")
		os.Exit(1)
	}
	if err := v1alpha1.AddToScheme(scheme); err != nil {
		setupLog.Error(err, "add jita v1alpha1 to scheme")
		os.Exit(1)
	}

	mgr, err := ctrl.NewManager(ctrl.GetConfigOrDie(), ctrl.Options{
		Scheme:                 scheme,
		Cache:                  controller.CacheOptions(namespace, providers...),
		HealthProbeBindAddress: probeAddr,
		Metrics: metricsserver.Options{
			BindAddress: metricsAddr,
		},
		LeaderElection:                leaderElect,
		LeaderElectionID:              leaderElectionID,
		LeaderElectionNamespace:       leaderElectionNamespace,
		LeaderElectionReleaseOnCancel: true,
	})
	if err != nil {
		setupLog.Error(err, "create manager")
		os.Exit(1)
	}

	reconciler := &controller.AccessRequestReconciler{
		Client:         mgr.GetClient(),
		APIReader:      mgr.GetAPIReader(),
		Providers:      providers,
		Namespace:      namespace,
		PendingTimeout: pendingTimeout,
	}
	if err := reconciler.SetupWithManager(mgr); err != nil {
		setupLog.Error(err, "register AccessRequest controller")
		os.Exit(1)
	}

	providerSync := &controller.ProviderSyncReconciler{
		Client:    mgr.GetClient(),
		APIReader: mgr.GetAPIReader(),
	}
	if err := providerSync.SetupWithManager(mgr); err != nil {
		setupLog.Error(err, "register provider sync controller")
		os.Exit(1)
	}

	if err := mgr.AddHealthzCheck("healthz", healthz.Ping); err != nil {
		setupLog.Error(err, "register healthz check")
		os.Exit(1)
	}
	if err := mgr.AddReadyzCheck("readyz", healthz.Ping); err != nil {
		setupLog.Error(err, "register readyz check")
		os.Exit(1)
	}

	setupLog.Info("starting jita-controller",
		"providers", strings.Join(names, ","),
		"namespace", namespace,
		"controllerNamespace", controllerNamespace,
		"leaderElect", leaderElect,
		"leaderElectionID", leaderElectionID,
		"leaderElectionNamespace", leaderElectionNamespace,
		"pendingTimeout", pendingTimeout.String(),
	)
	if err := mgr.Start(ctrl.SetupSignalHandler()); err != nil {
		setupLog.Error(err, "run manager")
		os.Exit(1)
	}
}
