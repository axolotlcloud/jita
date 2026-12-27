package controller

import (
	"context"
	"fmt"
	"slices"
	"time"

	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/handler"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"

	"github.com/axolotlcloud/jita/api/v1alpha1"
	"github.com/axolotlcloud/jita/internal/catalog"
	"github.com/axolotlcloud/jita/internal/redact"
	"github.com/axolotlcloud/jita/pkg/provider"
)

// GrantStatusReconciler validates every default AccessCatalog grant that names
// Provider and writes per-grant Accepted conditions to that provider's own
// AccessProvider status.
type GrantStatusReconciler struct {
	client.Client

	APIReader client.Reader
	Provider  provider.Provider
}

func (r *GrantStatusReconciler) reader() client.Reader {
	if r.APIReader != nil {
		return r.APIReader
	}
	return r.Client
}

func (r *GrantStatusReconciler) Reconcile(ctx context.Context, req ctrl.Request) (ctrl.Result, error) {
	if r.Provider == nil || req.Name != r.Provider.Name() {
		return ctrl.Result{}, nil
	}

	var ap v1alpha1.AccessProvider
	if err := r.reader().Get(ctx, types.NamespacedName{Name: r.Provider.Name()}, &ap); err != nil {
		if apierrors.IsNotFound(err) {
			return ctrl.Result{}, nil
		}
		return ctrl.Result{}, err
	}
	if !ap.DeletionTimestamp.IsZero() {
		return ctrl.Result{}, nil
	}

	var ac v1alpha1.AccessCatalog
	err := r.reader().Get(ctx, types.NamespacedName{Name: v1alpha1.DefaultAccessCatalogName}, &ac)
	if err != nil && !apierrors.IsNotFound(err) {
		return ctrl.Result{}, err
	}

	prevByName := make(map[string][]metav1.Condition, len(ap.Status.Grants))
	for _, g := range ap.Status.Grants {
		prevByName[g.Name] = slices.Clone(g.Conditions)
	}

	var wantStatus v1alpha1.AccessProviderStatus
	var result ctrl.Result
	if err == nil {
		wantStatus.ObservedCatalogUID = string(ac.UID)
		wantStatus.ObservedCatalogGeneration = ac.Generation
		validator, hasValidator := r.Provider.(provider.GrantConfigValidator)
		for _, g := range ac.Spec.Grants {
			if g.Provider != r.Provider.Name() {
				continue
			}
			cond := metav1.Condition{
				Type:               v1alpha1.ConditionAccepted,
				Status:             metav1.ConditionTrue,
				ObservedGeneration: ac.Generation,
				Reason:             "Accepted",
				Message:            "grant configuration accepted",
			}
			mode, reason, msg, ok := catalog.ResolveTargetMode(g, ap.Spec.Target.Modes)
			if !ok {
				cond.Status = metav1.ConditionFalse
				cond.Reason = reason
				cond.Message = msg
			} else if hasValidator {
				effective := g
				effective.Target = mode
				if valErr := validator.ValidateGrantConfig(ctx, effective); valErr != nil {
					cond.Status = metav1.ConditionFalse
					cond.Reason = "InvalidConfig"
					cond.Message = redact.Message("grant configuration", g.Name, valErr)
				}
			}
			conds := prevByName[g.Name]
			meta.SetStatusCondition(&conds, cond)
			if g.AutoApprove == nil {
				meta.RemoveStatusCondition(&conds, v1alpha1.ConditionAutoApprove)
			} else {
				meta.SetStatusCondition(&conds, r.autoApproveCondition(ctx, g, cond, ac.Generation))
				result.RequeueAfter = 30 * time.Second // Refresh live provider proofs even if no Kubernetes object changed.
			}
			wantStatus.Grants = append(wantStatus.Grants, v1alpha1.GrantValidationStatus{
				Name:               g.Name,
				ObservedCatalogUID: string(ac.UID),
				Conditions:         conds,
			})
		}
	}

	if accessProviderStatusEqual(ap.Status, wantStatus) {
		return result, nil
	}
	ap.Status = wantStatus
	if err := r.Status().Update(ctx, &ap); err != nil {
		return ctrl.Result{}, err
	}
	return result, nil
}

// autoApproveCondition reports whether the provider accepts grant's
// autoApprove opt-in. It fails closed: the provider must implement
// provider.AutoApproveValidator and prove the grant read-only, and the grant
// must be Accepted. The provider's refusal is reported first, since it says
// why the opt-in can never hold.
func (r *GrantStatusReconciler) autoApproveCondition(
	ctx context.Context,
	g v1alpha1.CatalogGrant,
	accepted metav1.Condition,
	generation int64,
) metav1.Condition {
	cond := metav1.Condition{
		Type:               v1alpha1.ConditionAutoApprove,
		Status:             metav1.ConditionFalse,
		ObservedGeneration: generation,
	}
	validator, ok := r.Provider.(provider.AutoApproveValidator)
	if !ok {
		cond.Reason = "AutoApproveUnsupported"
		cond.Message = fmt.Sprintf("autoApprove refused: provider %q can't prove grants read-only", r.Provider.Name())
		return cond
	}
	if err := validator.ValidateAutoApprove(ctx, g); err != nil {
		cond.Reason = "AutoApproveRefused"
		cond.Message = redact.Message("autoApprove refused", g.Name, err)
		return cond
	}
	if accepted.Status != metav1.ConditionTrue {
		cond.Reason = "GrantNotAccepted"
		cond.Message = "autoApprove refused: the grant itself is not accepted: " + accepted.Message
		return cond
	}
	cond.Status = metav1.ConditionTrue
	cond.Reason = "AutoApproveAccepted"
	cond.Message = fmt.Sprintf("read-only grant: requests up to %s are approved automatically", g.AutoApprove.MaxDuration.Duration)
	return cond
}

func accessProviderStatusEqual(a, b v1alpha1.AccessProviderStatus) bool {
	if a.ObservedCatalogUID != b.ObservedCatalogUID ||
		a.ObservedCatalogGeneration != b.ObservedCatalogGeneration ||
		len(a.Grants) != len(b.Grants) {
		return false
	}
	for i := range a.Grants {
		if a.Grants[i].Name != b.Grants[i].Name ||
			a.Grants[i].ObservedCatalogUID != b.Grants[i].ObservedCatalogUID ||
			len(a.Grants[i].Conditions) != len(b.Grants[i].Conditions) {
			return false
		}
		for j := range a.Grants[i].Conditions {
			ca, cb := a.Grants[i].Conditions[j], b.Grants[i].Conditions[j]
			if ca.Type != cb.Type || ca.Status != cb.Status || ca.Reason != cb.Reason ||
				ca.Message != cb.Message || ca.ObservedGeneration != cb.ObservedGeneration {
				return false
			}
		}
	}
	return true
}

func (r *GrantStatusReconciler) SetupWithManager(mgr ctrl.Manager) error {
	name := r.Provider.Name()
	enqueueSelf := func(_ context.Context, obj client.Object) []reconcile.Request {
		if obj.GetName() != v1alpha1.DefaultAccessCatalogName {
			return nil
		}
		return []reconcile.Request{{NamespacedName: types.NamespacedName{Name: name}}}
	}
	return ctrl.NewControllerManagedBy(mgr).
		Named("accessprovider-grants-"+name).
		For(&v1alpha1.AccessProvider{}).
		Watches(&v1alpha1.AccessCatalog{}, handler.EnqueueRequestsFromMapFunc(enqueueSelf)).
		Complete(r)
}
