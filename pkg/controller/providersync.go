package controller

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"slices"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/tools/events"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/handler"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"

	"github.com/axolotlcloud/jita/api/v1alpha1"
	"github.com/axolotlcloud/jita/internal/catalog"
)

const (
	// ReasonReservedSourceName is the Warning event reason emitted on the
	// default AccessCatalog when an IdentitySource uses a reserved name
	// ("kubernetes" or "system").
	ReasonReservedSourceName = "ReservedSourceName"

	// ReasonProvidersCapExceeded is the condition and Warning event reason used
	// when active AccessProviders exceed MaxCatalogStatusRegistrations.
	ReasonProvidersCapExceeded = "ProvidersCapExceeded"

	// ReasonSourcesCapExceeded is the condition and Warning event reason used
	// when active IdentitySources exceed MaxCatalogStatusRegistrations.
	ReasonSourcesCapExceeded = "SourcesCapExceeded"
)

// ProviderSyncReconciler watches AccessProviders and IdentitySources and
// copies accepted bindings into the default AccessCatalog's status.providers
// and status.sources so ValidatingAdmissionPolicy rules can read them from
// params. Providers and sources are synced independently; if either exceeds
// MaxCatalogStatusRegistrations, that map is written empty (fail closed) with
// a condition and Warning event so revocations on both sides always propagate.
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

	want := v1alpha1.AccessCatalogStatus{
		Providers:  ac.Status.Providers,
		Sources:    ac.Status.Sources,
		Conditions: slices.Clone(ac.Status.Conditions),
	}

	var providerList v1alpha1.AccessProviderList
	provErr := r.reader().List(ctx, &providerList)
	if provErr == nil {
		var providers map[string]v1alpha1.AccessProviderBinding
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
			if providers == nil {
				providers = make(map[string]v1alpha1.AccessProviderBinding, len(providerList.Items))
			}
			providers[ap.Name] = v1alpha1.AccessProviderBinding{
				Username:    catalog.ServiceAccountUsername(ap.Spec.ServiceAccount),
				TargetModes: modes,
			}
		}
		if len(providers) > v1alpha1.MaxCatalogStatusRegistrations {
			want.Providers = nil
			msg := fmt.Sprintf("%d AccessProviders exceed the %d-entry status cap; cleared status.providers until count is within limit",
				len(providers), v1alpha1.MaxCatalogStatusRegistrations)
			meta.SetStatusCondition(&want.Conditions, metav1.Condition{
				Type:               v1alpha1.ConditionProvidersSynced,
				Status:             metav1.ConditionFalse,
				ObservedGeneration: ac.Generation,
				Reason:             ReasonProvidersCapExceeded,
				Message:            msg,
			})
			if r.Recorder != nil {
				r.Recorder.Eventf(&ac, nil, corev1.EventTypeWarning, ReasonProvidersCapExceeded, "SyncProviders", "%s", msg)
			}
		} else {
			want.Providers = providers
			meta.SetStatusCondition(&want.Conditions, metav1.Condition{
				Type:               v1alpha1.ConditionProvidersSynced,
				Status:             metav1.ConditionTrue,
				ObservedGeneration: ac.Generation,
				Reason:             "Synced",
				Message:            fmt.Sprintf("synced %d AccessProviders", len(providers)),
			})
		}
	}

	var sourceList v1alpha1.IdentitySourceList
	srcErr := r.reader().List(ctx, &sourceList)
	if srcErr == nil {
		var sources map[string]string
		for i := range sourceList.Items {
			src := &sourceList.Items[i]
			if !src.DeletionTimestamp.IsZero() {
				continue
			}
			if src.Name == catalog.KubernetesSource || src.Name == catalog.SystemSource {
				if r.Recorder != nil {
					r.Recorder.Eventf(&ac, nil, corev1.EventTypeWarning, ReasonReservedSourceName, "SyncSources",
						"ignoring IdentitySource %q: the kubernetes and system identity sources are reserved", src.Name)
				}
				continue
			}
			if src.Spec.ServiceAccount.Namespace == "" || src.Spec.ServiceAccount.Name == "" {
				continue
			}
			if sources == nil {
				sources = make(map[string]string, len(sourceList.Items))
			}
			sources[src.Name] = catalog.ServiceAccountUsername(src.Spec.ServiceAccount)
		}
		if len(sources) > v1alpha1.MaxCatalogStatusRegistrations {
			want.Sources = nil
			msg := fmt.Sprintf("%d IdentitySources exceed the %d-entry status cap; cleared status.sources until count is within limit",
				len(sources), v1alpha1.MaxCatalogStatusRegistrations)
			meta.SetStatusCondition(&want.Conditions, metav1.Condition{
				Type:               v1alpha1.ConditionSourcesSynced,
				Status:             metav1.ConditionFalse,
				ObservedGeneration: ac.Generation,
				Reason:             ReasonSourcesCapExceeded,
				Message:            msg,
			})
			if r.Recorder != nil {
				r.Recorder.Eventf(&ac, nil, corev1.EventTypeWarning, ReasonSourcesCapExceeded, "SyncSources", "%s", msg)
			}
		} else {
			want.Sources = sources
			meta.SetStatusCondition(&want.Conditions, metav1.Condition{
				Type:               v1alpha1.ConditionSourcesSynced,
				Status:             metav1.ConditionTrue,
				ObservedGeneration: ac.Generation,
				Reason:             "Synced",
				Message:            fmt.Sprintf("synced %d IdentitySources", len(sources)),
			})
		}
	}

	if !catalogStatusEqual(ac.Status, want) {
		ac.Status = want
		if err := r.Status().Update(ctx, &ac); err != nil {
			return ctrl.Result{}, err
		}
	}
	return ctrl.Result{}, errors.Join(provErr, srcErr)
}

func catalogStatusEqual(a, b v1alpha1.AccessCatalogStatus) bool {
	if !maps.Equal(a.Sources, b.Sources) {
		return false
	}
	if !maps.EqualFunc(a.Providers, b.Providers, func(x, y v1alpha1.AccessProviderBinding) bool {
		return x.Username == y.Username && slices.Equal(x.TargetModes, y.TargetModes)
	}) {
		return false
	}
	if len(a.Conditions) != len(b.Conditions) {
		return false
	}
	for i := range a.Conditions {
		ca, cb := a.Conditions[i], b.Conditions[i]
		if ca.Type != cb.Type || ca.Status != cb.Status || ca.Reason != cb.Reason ||
			ca.Message != cb.Message || ca.ObservedGeneration != cb.ObservedGeneration {
			return false
		}
	}
	return true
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
