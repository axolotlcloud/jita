package controller

import (
	"context"
	"maps"
	"slices"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/tools/events"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/handler"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"

	"github.com/axolotlcloud/jita/api/v1alpha1"
	"github.com/axolotlcloud/jita/internal/catalog"
)

// ReasonReservedSourceName is the Warning event reason emitted on the
// default AccessCatalog when an IdentitySource uses the reserved name
// "kubernetes".
const ReasonReservedSourceName = "ReservedSourceName"

// ProviderSyncReconciler watches AccessProviders and IdentitySources and
// copies accepted bindings into the default AccessCatalog's status.providers
// and status.sources so ValidatingAdmissionPolicy rules can read them from
// params.
type ProviderSyncReconciler struct {
	client.Client

	// APIReader bypasses the informer cache so status reflects authoritative
	// cluster state.
	APIReader client.Reader

	Recorder events.EventRecorder
}

func (r *ProviderSyncReconciler) reader() client.Reader {
	if r.APIReader != nil {
		return r.APIReader
	}
	return r.Client
}

func (r *ProviderSyncReconciler) Reconcile(ctx context.Context, req ctrl.Request) (ctrl.Result, error) {
	if req.Name != v1alpha1.DefaultAccessCatalogName {
		return ctrl.Result{}, nil
	}

	var ac v1alpha1.AccessCatalog
	if err := r.reader().Get(ctx, types.NamespacedName{Name: v1alpha1.DefaultAccessCatalogName}, &ac); err != nil {
		if apierrors.IsNotFound(err) {
			return ctrl.Result{}, nil
		}
		return ctrl.Result{}, err
	}

	var providerList v1alpha1.AccessProviderList
	if err := r.reader().List(ctx, &providerList); err != nil {
		return ctrl.Result{}, err
	}
	var sourceList v1alpha1.IdentitySourceList
	if err := r.reader().List(ctx, &sourceList); err != nil {
		return ctrl.Result{}, err
	}

	want := v1alpha1.AccessCatalogStatus{}
	for i := range providerList.Items {
		ap := &providerList.Items[i]
		if !ap.DeletionTimestamp.IsZero() {
			continue
		}
		if ap.Spec.ServiceAccount.Namespace == "" || ap.Spec.ServiceAccount.Name == "" || len(ap.Spec.Target.Modes) == 0 {
			continue
		}
		modes := slices.Clone(ap.Spec.Target.Modes)
		slices.Sort(modes)
		modes = slices.Compact(modes)
		if want.Providers == nil {
			want.Providers = make(map[string]v1alpha1.AccessProviderBinding, len(providerList.Items))
		}
		want.Providers[ap.Name] = v1alpha1.AccessProviderBinding{
			Username:    catalog.ServiceAccountUsername(ap.Spec.ServiceAccount),
			TargetModes: modes,
		}
	}
	for i := range sourceList.Items {
		src := &sourceList.Items[i]
		if !src.DeletionTimestamp.IsZero() {
			continue
		}
		if src.Name == catalog.KubernetesSource {
			if r.Recorder != nil {
				r.Recorder.Eventf(&ac, nil, corev1.EventTypeWarning, ReasonReservedSourceName, "SyncProviders",
					"ignoring IdentitySource %q: the built-in kubernetes identity source cannot be registered", src.Name)
			}
			continue
		}
		if src.Spec.ServiceAccount.Namespace == "" || src.Spec.ServiceAccount.Name == "" {
			continue
		}
		if want.Sources == nil {
			want.Sources = make(map[string]string, len(sourceList.Items))
		}
		want.Sources[src.Name] = catalog.ServiceAccountUsername(src.Spec.ServiceAccount)
	}

	if catalogStatusEqual(ac.Status, want) {
		return ctrl.Result{}, nil
	}
	ac.Status = want
	if err := r.Status().Update(ctx, &ac); err != nil {
		return ctrl.Result{}, err
	}
	return ctrl.Result{}, nil
}

func catalogStatusEqual(a, b v1alpha1.AccessCatalogStatus) bool {
	if !maps.Equal(a.Sources, b.Sources) {
		return false
	}
	return maps.EqualFunc(a.Providers, b.Providers, func(x, y v1alpha1.AccessProviderBinding) bool {
		return x.Username == y.Username && slices.Equal(x.TargetModes, y.TargetModes)
	})
}

func enqueueDefaultCatalog(_ context.Context, _ client.Object) []reconcile.Request {
	return []reconcile.Request{{NamespacedName: types.NamespacedName{Name: v1alpha1.DefaultAccessCatalogName}}}
}

func (r *ProviderSyncReconciler) SetupWithManager(mgr ctrl.Manager) error {
	if r.Recorder == nil {
		r.Recorder = mgr.GetEventRecorder("jita-provider-sync")
	}
	return ctrl.NewControllerManagedBy(mgr).
		Named("accesscatalog-provider-sync").
		For(&v1alpha1.AccessCatalog{}).
		Watches(&v1alpha1.AccessProvider{}, handler.EnqueueRequestsFromMapFunc(enqueueDefaultCatalog)).
		Watches(&v1alpha1.IdentitySource{}, handler.EnqueueRequestsFromMapFunc(enqueueDefaultCatalog)).
		Complete(r)
}
