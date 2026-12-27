package main

import (
	"flag"
	"fmt"
	stdlog "log"
	"os"
	"slices"
	"strings"
	"time"

	admissionv1 "k8s.io/api/admissionregistration/v1"
	appsv1 "k8s.io/api/apps/v1"
	coordinationv1 "k8s.io/api/coordination/v1"
	corev1 "k8s.io/api/core/v1"
	discoveryv1 "k8s.io/api/discovery/v1"
	rbacv1 "k8s.io/api/rbac/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/rest"
	"k8s.io/klog/v2"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/healthz"
	"sigs.k8s.io/controller-runtime/pkg/log/zap"
	metricsserver "sigs.k8s.io/controller-runtime/pkg/metrics/server"

	"github.com/axolotlcloud/jita/api/v1alpha1"
	"github.com/axolotlcloud/jita/internal/catalog"
	"github.com/axolotlcloud/jita/internal/redact"
	"github.com/axolotlcloud/jita/pkg/cephstatus"
	"github.com/axolotlcloud/jita/pkg/controller"
	"github.com/axolotlcloud/jita/pkg/provider"
	k8sprovider "github.com/axolotlcloud/jita/pkg/provider/kubernetes"
	talosprovider "github.com/axolotlcloud/jita/pkg/provider/talos"
	"github.com/axolotlcloud/jita/pkg/provider/talos/maintenance"
	talosupgrade "github.com/axolotlcloud/jita/pkg/provider/talos/upgrade"
)

type providerOptions struct {
	talos talosprovider.Options
}

func parseCSV(raw string) []string {
	var out []string
	seen := map[string]bool{}
	for _, part := range strings.Split(raw, ",") {
		item := strings.TrimSpace(part)
		if item == "" || seen[item] {
			continue
		}
		seen[item] = true
		out = append(out, item)
	}
	return out
}

// buildProviders returns the providers named in spec.
func buildProviders(spec string, opts providerOptions) ([]provider.Provider, []string, error) {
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
			out = append(out, k8sprovider.New())
			names = append(names, name)
		case talosprovider.ProviderName:
			if err := talosprovider.ValidateOptions(opts.talos); err != nil {
				return nil, nil, err
			}
			out = append(out, talosprovider.New(opts.talos))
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
		providerFlag               string
		namespace                  string
		pendingTimeout             time.Duration
		syncCatalogStatus          bool
		talosCredNamespaces        string
		talosCredCleanupNamespaces string
		talosEtcdSnapshotDir       string
		talosNodeMaintenance       bool
		cephActuatorFSID           string
		cephActuatorDeploymentUID  string
		cephActuatorImage          string
		cephActuatorUser           string
		leaderElect                bool
		leaderElectionID           string
		leaderElectionNamespace    string
		webNotificationLease       string
		probeAddr                  string
		metricsAddr                string
	)

	flag.StringVar(&providerFlag, "provider", k8sprovider.ProviderName, "Comma-separated list of built-in providers to enable (kubernetes, talos).")
	flag.StringVar(&namespace, "namespace", catalog.DefaultNamespace, "Namespace watched for AccessRequests.")
	flag.DurationVar(&pendingTimeout, "pending-timeout", catalog.DefaultPendingTimeout, "How long a Pending request waits for approval before expiring.")
	flag.BoolVar(&syncCatalogStatus, "sync-catalog-status", true, "Sync AccessProvider and IdentitySource registrations into AccessCatalog.status. Set false on dedicated secondary provider deployments.")
	flag.StringVar(&talosCredNamespaces, "talos-credential-namespaces", "", "Optional comma-separated allowlist of requester namespaces where the talos provider may deliver credential Secrets (jita-system is forbidden).")
	flag.StringVar(&talosCredCleanupNamespaces, "talos-credential-cleanup-namespaces", "", "Optional comma-separated list of retired requester namespaces kept in watch and orphan-cleanup scope until drained (jita-system is forbidden).")
	flag.BoolVar(&talosNodeMaintenance, "talos-node-maintenance", false, "Kill switch for Tier 2 Talos NodeMaintenance operations (off by default). While off, each NodeMaintenance TalosUpgrade, including one under way, ends Failed with a status-only write. While on, a run still stops before its first Kubernetes write until the node drain identity is configured.")
	flag.StringVar(&talosEtcdSnapshotDir, "talos-etcd-snapshot-dir", "", "Optional absolute directory path where the Tier 2 Talos controller stores approved etcd snapshots. Empty disables EtcdSnapshot operations.")
	flag.StringVar(&cephActuatorFSID, "ceph-actuator-fsid", "", "Optional pinned Ceph cluster FSID for jita-ceph-actuator (requires --ceph-actuator-deployment-uid and --ceph-actuator-image).")
	flag.StringVar(&cephActuatorDeploymentUID, "ceph-actuator-deployment-uid", "", "Optional pinned Deployment UID of jita-ceph-actuator.")
	flag.StringVar(&cephActuatorImage, "ceph-actuator-image", "", "Optional digest-pinned image reference of jita-ceph-actuator.")
	flag.StringVar(&cephActuatorUser, "ceph-actuator-user", cephstatus.DefaultCephUser, "CephX user of jita-ceph-actuator (jita-observe or jita-observe-N).")
	flag.BoolVar(&leaderElect, "leader-elect", true, "Enable Lease leader election for the controller manager.")
	flag.StringVar(&leaderElectionID, "leader-election-id", "", "Lease name for leader election (defaults to jita-controller-<providers>).")
	flag.StringVar(&leaderElectionNamespace, "leader-election-namespace", "jita-system", "Namespace for the leader-election Lease.")
	flag.StringVar(&webNotificationLease, "web-notification-lease", controller.DefaultWebNotificationLease, "Name of jita-web's notification leader-election Lease to create in --leader-election-namespace when it's missing; empty disables.")
	flag.StringVar(&probeAddr, "health-probe-bind-address", ":8081", "Address for health and readiness probes.")
	flag.StringVar(&metricsAddr, "metrics-bind-address", "0", "Address for metrics server (0 disables).")

	zapOpts := zap.Options{}
	zapOpts.BindFlags(flag.CommandLine)
	flag.Parse()

	// Every log line from controllers, client-go, and controller-runtime goes
	// through redact.Logger, which logs errors as redact.Reason, withholds
	// panic values, and caps klog below V(6) body tracing. Flag/config setup
	// before touching Kubernetes keeps baseLog; manager creation and runtime
	// use the redacted logger.
	baseLog := zap.New(zap.UseFlagOptions(&zapOpts))
	ctrl.SetLogger(redact.Logger(baseLog))
	// Route klog (client-go, including exec credential refresh klog.Errorf)
	// through a fixed-text sink so preformatted dependency errors cannot leak.
	klog.SetLogger(redact.DependencyLogger(baseLog.WithName("client-go")))
	// Dependencies such as go-retry print errors through the standard
	// library logger as free text.
	stdlog.SetOutput(redact.StdlibWriter(ctrl.Log.WithName("stdlib")))
	stdlog.SetFlags(0)
	// Kubernetes API Warning headers can quote admission input.
	warningHandler := redact.WarningHandler{Logger: ctrl.Log.WithName("client-go")}
	rest.SetDefaultWarningHandlerWithContext(warningHandler)
	setupLog := baseLog.WithName("setup")
	runLog := ctrl.Log.WithName("setup")

	providers, names, err := buildProviders(providerFlag, providerOptions{
		talos: talosprovider.Options{
			CASecret: types.NamespacedName{
				Namespace: talosprovider.DefaultCASecretNamespace,
				Name:      talosprovider.DefaultCASecretName,
			},
			CredentialNamespaces:        parseCSV(talosCredNamespaces),
			CredentialCleanupNamespaces: parseCSV(talosCredCleanupNamespaces),
			UpgradeNamespace:            namespace,
			EtcdSnapshotDir:             talosEtcdSnapshotDir,
		},
	})
	if err != nil {
		setupLog.Error(err, "configure providers")
		os.Exit(1)
	}
	if leaderElectionID == "" {
		leaderElectionID = "jita-controller-" + strings.Join(names, "-")
	}

	scheme := runtime.NewScheme()
	if err := admissionv1.AddToScheme(scheme); err != nil {
		setupLog.Error(err, "add admissionregistration v1 to scheme")
		os.Exit(1)
	}
	if err := appsv1.AddToScheme(scheme); err != nil {
		setupLog.Error(err, "add apps v1 to scheme")
		os.Exit(1)
	}
	if err := corev1.AddToScheme(scheme); err != nil {
		setupLog.Error(err, "add corev1 to scheme")
		os.Exit(1)
	}
	if err := discoveryv1.AddToScheme(scheme); err != nil {
		setupLog.Error(err, "add discovery v1 to scheme")
		os.Exit(1)
	}
	if err := coordinationv1.AddToScheme(scheme); err != nil {
		setupLog.Error(err, "add coordinationv1 to scheme")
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

	restCfg := ctrl.GetConfigOrDie()
	// controller-runtime installs its own warning logger when none is set.
	restCfg.WarningHandlerWithContext = warningHandler
	mgr, err := ctrl.NewManager(restCfg, ctrl.Options{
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
		runLog.Error(err, "create manager")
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

	for _, p := range providers {
		if tp, ok := p.(*talosprovider.Provider); ok {
			// The Talos provider holds machine config secrets and os:admin
			// keys in memory: refuse to run if it can't block dumps.
			if err := talosupgrade.HardenProcess(); err != nil {
				setupLog.Error(err, "harden the Talos provider process")
				os.Exit(1)
			}
			var cephStatusClient maintenance.CephStatusFetcher
			if cephActuatorFSID != "" || cephActuatorDeploymentUID != "" || cephActuatorImage != "" {
				c, err := cephstatus.NewClient(cephstatus.ClientConfig{
					FSID:          cephActuatorFSID,
					DeploymentUID: types.UID(cephActuatorDeploymentUID),
					Image:         cephActuatorImage,
					CephUser:      cephActuatorUser,
				}, mgr.GetAPIReader())
				if err != nil {
					setupLog.Error(err, "configure jita-ceph-actuator client")
					os.Exit(1)
				}
				cephStatusClient = c
			}
			upgradeReconciler := &talosupgrade.Reconciler{
				Client:           mgr.GetClient(),
				APIReader:        mgr.GetAPIReader(),
				KubeConfig:       mgr.GetConfig(),
				UpgradeNamespace: namespace,
				EtcdSnapshotDir:  talosEtcdSnapshotDir,
				GrantVerifier:    reconciler,
				TalosProvider:    tp,
				ProviderPod:      providerPodIdentity(),
				NodeMaintenance:  talosNodeMaintenance,
				CephStatus:       cephStatusClient,
				ClientFactory: &talosupgrade.LiveClientFactory{
					APIReader:  mgr.GetAPIReader(),
					CASecret:   tp.CASecret,
					KubeConfig: mgr.GetConfig(),
				},
			}
			tp.OnRevokeUpgrade = upgradeReconciler.Cancel
			tp.OnCancelActiveUpgrade = upgradeReconciler.CancelActiveOnly
			if err := upgradeReconciler.SetupWithManager(mgr); err != nil {
				setupLog.Error(err, "register TalosUpgrade controller")
				os.Exit(1)
			}
		}
	}

	if syncCatalogStatus {
		providerSync := &controller.ProviderSyncReconciler{
			Client:    mgr.GetClient(),
			APIReader: mgr.GetAPIReader(),
		}
		if err := providerSync.SetupWithManager(mgr); err != nil {
			setupLog.Error(err, "register provider sync controller")
			os.Exit(1)
		}
	}

	if webNotificationLease != "" {
		if err := mgr.Add(&controller.WebNotificationLease{
			Reader: mgr.GetAPIReader(),
			Writer: mgr.GetClient(),
			Key:    types.NamespacedName{Namespace: leaderElectionNamespace, Name: webNotificationLease},
			Log:    ctrl.Log.WithName("web-notification-lease"),
		}); err != nil {
			setupLog.Error(err, "register jita-web notification Lease check")
			os.Exit(1)
		}
	}

	if err := mgr.AddHealthzCheck("healthz", healthz.Ping); err != nil {
		setupLog.Error(err, "register healthz check")
		os.Exit(1)
	}
	if err := mgr.AddReadyzCheck("readyz", healthz.Ping); err != nil {
		setupLog.Error(err, "register readyz check")
		os.Exit(1)
	}

	runLog.Info("starting jita-controller",
		"providers", strings.Join(names, ","),
		"namespace", namespace,
		"leaderElect", leaderElect,
		"leaderElectionID", leaderElectionID,
		"leaderElectionNamespace", leaderElectionNamespace,
		"webNotificationLease", webNotificationLease,
		"pendingTimeout", pendingTimeout.String(),
	)
	if err := mgr.Start(ctrl.SetupSignalHandler()); err != nil {
		runLog.Error(err, "run manager")
		os.Exit(1)
	}
}

// providerPodIdentity reads the Pod's own identity from the downward API
// environment, or returns nil when any part is missing.
func providerPodIdentity() *maintenance.PodIdentity {
	id := &maintenance.PodIdentity{
		Namespace: os.Getenv("POD_NAMESPACE"),
		Name:      os.Getenv("POD_NAME"),
		UID:       os.Getenv("POD_UID"),
	}
	if id.Namespace == "" || id.Name == "" || id.UID == "" {
		return nil
	}
	return id
}
