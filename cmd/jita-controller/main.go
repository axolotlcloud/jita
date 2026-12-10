// Command jita-controller reconciles AccessRequests into time-limited RBAC
// bindings according to the default Catalog.
package main

import (
	"flag"
	"os"
	"time"

	rbacv1 "k8s.io/api/rbac/v1"
	"k8s.io/apimachinery/pkg/runtime"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/healthz"
	"sigs.k8s.io/controller-runtime/pkg/log/zap"
	metricsserver "sigs.k8s.io/controller-runtime/pkg/metrics/server"

	"github.com/axolotlcloud/jita/api/v1alpha1"
	"github.com/axolotlcloud/jita/internal/controller"
	"github.com/axolotlcloud/jita/internal/policy"
)

func main() {
	var (
		namespace        string
		subjectName      string
		subjectNamespace string
		pendingTimeout   time.Duration
		probeAddr        string
		metricsAddr      string
	)

	flag.StringVar(&namespace, "namespace", policy.DefaultNamespace, "Namespace watched for AccessRequests.")
	flag.StringVar(&subjectName, "subject-name", policy.DefaultSubjectName, "ServiceAccount name granted by bindings.")
	flag.StringVar(&subjectNamespace, "subject-namespace", policy.DefaultSubjectNamespace, "Namespace of the ServiceAccount granted by bindings.")
	flag.DurationVar(&pendingTimeout, "pending-timeout", policy.DefaultPendingTimeout, "How long a Pending request waits for approval before expiring.")
	flag.StringVar(&probeAddr, "health-probe-bind-address", ":8081", "Address for health and readiness probes.")
	flag.StringVar(&metricsAddr, "metrics-bind-address", "0", "Address for metrics server (0 disables).")

	zapOpts := zap.Options{}
	zapOpts.BindFlags(flag.CommandLine)
	flag.Parse()

	ctrl.SetLogger(zap.New(zap.UseFlagOptions(&zapOpts)))
	setupLog := ctrl.Log.WithName("setup")

	scheme := runtime.NewScheme()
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
		Cache:                  controller.CacheOptions(namespace),
		HealthProbeBindAddress: probeAddr,
		Metrics: metricsserver.Options{
			BindAddress: metricsAddr,
		},
		LeaderElection: false,
	})
	if err != nil {
		setupLog.Error(err, "create manager")
		os.Exit(1)
	}

	reconciler := &controller.AccessRequestReconciler{
		Client:           mgr.GetClient(),
		APIReader:        mgr.GetAPIReader(),
		Namespace:        namespace,
		SubjectName:      subjectName,
		SubjectNamespace: subjectNamespace,
		PendingTimeout:   pendingTimeout,
	}
	if err := reconciler.SetupWithManager(mgr); err != nil {
		setupLog.Error(err, "register AccessRequest controller")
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
		"namespace", namespace,
		"subject", policy.SubjectUsername(subjectNamespace, subjectName),
		"pendingTimeout", pendingTimeout.String(),
	)
	if err := mgr.Start(ctrl.SetupSignalHandler()); err != nil {
		setupLog.Error(err, "run manager")
		os.Exit(1)
	}
}
