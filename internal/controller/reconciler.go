// Package controller reconciles AccessRequests into time-limited RBAC bindings.
package controller

import (
	"context"
	"fmt"
	"strings"
	"time"

	rbacv1 "k8s.io/api/rbac/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/labels"
	"k8s.io/apimachinery/pkg/types"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/builder"
	"sigs.k8s.io/controller-runtime/pkg/cache"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/handler"
	"sigs.k8s.io/controller-runtime/pkg/log"
	"sigs.k8s.io/controller-runtime/pkg/predicate"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"

	"github.com/axolotlcloud/jita/api/v1alpha1"
	"github.com/axolotlcloud/jita/internal/policy"
)

type AccessRequestReconciler struct {
	client.Client

	// APIReader bypasses the informer cache for security-sensitive reads
	// (before granting, before marking Expired, and during orphan cleanup).
	APIReader client.Reader

	Namespace      string
	PendingTimeout time.Duration
	Clock          func() time.Time
}

// CacheOptions scopes AccessRequests to the jita namespace and restricts RBAC
// binding watches to bindings labeled app.kubernetes.io/managed-by=jita.
func CacheOptions(namespace string) cache.Options {
	if namespace == "" {
		namespace = policy.DefaultNamespace
	}
	managedSelector := labels.SelectorFromSet(labels.Set{
		policy.LabelManagedBy: policy.ManagedByValue,
	})
	return cache.Options{
		ByObject: map[client.Object]cache.ByObject{
			&v1alpha1.AccessRequest{}: {
				Namespaces: map[string]cache.Config{
					namespace: {},
				},
			},
			&rbacv1.RoleBinding{}: {
				Label: managedSelector,
			},
			&rbacv1.ClusterRoleBinding{}: {
				Label: managedSelector,
			},
		},
	}
}

func (r *AccessRequestReconciler) namespace() string {
	if r.Namespace == "" {
		return policy.DefaultNamespace
	}
	return r.Namespace
}

func (r *AccessRequestReconciler) pendingTimeout() time.Duration {
	if r.PendingTimeout <= 0 {
		return policy.DefaultPendingTimeout
	}
	return r.PendingTimeout
}

func (r *AccessRequestReconciler) now() time.Time {
	if r.Clock != nil {
		return r.Clock()
	}
	return time.Now()
}

func (r *AccessRequestReconciler) reader() client.Reader {
	if r.APIReader != nil {
		return r.APIReader
	}
	return r.Client
}

func (r *AccessRequestReconciler) Reconcile(ctx context.Context, req ctrl.Request) (ctrl.Result, error) {
	if req.Namespace != r.namespace() {
		return ctrl.Result{}, nil
	}

	var ar v1alpha1.AccessRequest
	if err := r.reader().Get(ctx, req.NamespacedName, &ar); err != nil {
		if apierrors.IsNotFound(err) {
			return ctrl.Result{}, r.cleanupBindingsForRequest(ctx, r.reader(), req.Name, "")
		}
		return ctrl.Result{}, err
	}

	switch ar.Status.Phase {
	case "":
		return r.reconcileNew(ctx, &ar)
	case v1alpha1.PhasePending:
		return r.reconcilePending(ctx, &ar)
	case v1alpha1.PhaseApproved:
		return r.reconcileApproved(ctx, &ar)
	case v1alpha1.PhaseGranted:
		return r.reconcileGranted(ctx, &ar)
	case v1alpha1.PhaseRevoked:
		return r.reconcileRevoked(ctx, &ar)
	case v1alpha1.PhaseDenied, v1alpha1.PhaseReleased, v1alpha1.PhaseExpired:
		return r.reconcileTerminal(ctx, &ar)
	default:
		log.FromContext(ctx).Info("ignoring AccessRequest with unrecognized phase", "phase", ar.Status.Phase)
		return ctrl.Result{}, r.cleanupBindingsForRequest(ctx, r.Client, ar.Name, "")
	}
}

func (r *AccessRequestReconciler) reconcileNew(ctx context.Context, ar *v1alpha1.AccessRequest) (ctrl.Result, error) {
	if ar.Spec.Released {
		return r.setPhase(ctx, ar, v1alpha1.PhaseReleased, metav1.ConditionFalse, "Released", "request was released before approval")
	}

	now := r.now()
	deadline := ar.CreationTimestamp.Add(r.pendingTimeout())
	if !now.Before(deadline) {
		return r.setPhase(ctx, ar, v1alpha1.PhaseExpired, metav1.ConditionFalse, "ApprovalTimedOut", "request was not approved within 1h")
	}

	if _, err := r.setPhase(ctx, ar, v1alpha1.PhasePending, metav1.ConditionFalse, "PendingApproval", "waiting for approval"); err != nil {
		return ctrl.Result{}, err
	}
	return ctrl.Result{RequeueAfter: deadline.Sub(now)}, nil
}

func (r *AccessRequestReconciler) reconcilePending(ctx context.Context, ar *v1alpha1.AccessRequest) (ctrl.Result, error) {
	// Clean up any stale binding from a deleted request that reused this name.
	if err := r.cleanupBindingsForRequest(ctx, r.Client, ar.Name, ""); err != nil {
		return ctrl.Result{}, err
	}

	if ar.Spec.Released {
		return r.setPhase(ctx, ar, v1alpha1.PhaseReleased, metav1.ConditionFalse, "Released", "released by requester")
	}

	now := r.now()
	deadline := ar.CreationTimestamp.Add(r.pendingTimeout())
	if !now.Before(deadline) {
		return r.setPhase(ctx, ar, v1alpha1.PhaseExpired, metav1.ConditionFalse, "ApprovalTimedOut", "request was not approved within 1h")
	}
	return ctrl.Result{RequeueAfter: deadline.Sub(now)}, nil
}

func (r *AccessRequestReconciler) reconcileApproved(ctx context.Context, ar *v1alpha1.AccessRequest) (ctrl.Result, error) {
	logger := log.FromContext(ctx)

	if ar.Spec.Released {
		if err := r.deleteNamedBinding(ctx, ar); err != nil {
			return ctrl.Result{}, err
		}
		return r.setPhase(ctx, ar, v1alpha1.PhaseReleased, metav1.ConditionFalse, "Released", "released by requester")
	}

	if strings.TrimSpace(ar.Status.ApprovedBy) == "" {
		if err := r.deleteNamedBinding(ctx, ar); err != nil {
			return ctrl.Result{}, err
		}
		return r.setPhase(ctx, ar, v1alpha1.PhaseDenied, metav1.ConditionFalse, "MissingApprover", "approved request is missing status.approvedBy")
	}

	// Read AccessPolicy directly from the API server so stale cache entries cannot
	// authorize a removed role, changed subject, or newly forbidden namespace.
	var ap v1alpha1.AccessPolicy
	if err := r.reader().Get(ctx, types.NamespacedName{Name: v1alpha1.DefaultAccessPolicyName}, &ap); err != nil {
		return ctrl.Result{}, fmt.Errorf("read default AccessPolicy: %w", err)
	}

	validated, err := policy.ValidateRequest(ar.Spec, &ap)
	if err != nil {
		logger.Info("denying approved request that failed AccessPolicy validation", "reason", err.Error())
		if delErr := r.deleteNamedBinding(ctx, ar); delErr != nil {
			return ctrl.Result{}, delErr
		}
		return r.setPhase(ctx, ar, v1alpha1.PhaseDenied, metav1.ConditionFalse, "PolicyValidationFailed", err.Error())
	}

	if ar.Status.ApprovedBy == policy.SubjectUsername(validated.Subject.Namespace, validated.Subject.Name) {
		if err := r.deleteNamedBinding(ctx, ar); err != nil {
			return ctrl.Result{}, err
		}
		return r.setPhase(ctx, ar, v1alpha1.PhaseDenied, metav1.ConditionFalse, "SelfApprovalForbidden", "the grant subject cannot approve its own request")
	}

	// Step 1 of two-step grant: persist bindingName and expiresAt via optimistic
	// concurrency before creating the binding so a crash or concurrent release/revoke
	// always knows which binding to clean up.
	if ar.Status.BindingName == "" || ar.Status.ExpiresAt == nil {
		now := r.now().UTC()
		if ar.Status.BindingName == "" {
			ar.Status.BindingName = policy.BindingName(ar.Spec.Role, ar.UID)
		}
		if ar.Status.ApprovedAt == nil {
			approvedAt := metav1.NewTime(now)
			ar.Status.ApprovedAt = &approvedAt
		}
		if ar.Status.ExpiresAt == nil {
			expiresAt := metav1.NewTime(now.Add(validated.Duration).Truncate(time.Second))
			ar.Status.ExpiresAt = &expiresAt
		}
		if err := r.Status().Update(ctx, ar); err != nil {
			return ctrl.Result{}, err
		}
	}

	remaining := ar.Status.ExpiresAt.Sub(r.now())
	if remaining <= 0 {
		if err := r.deleteNamedBinding(ctx, ar); err != nil {
			return ctrl.Result{}, err
		}
		return r.setPhase(ctx, ar, v1alpha1.PhaseExpired, metav1.ConditionFalse, "Expired", "grant expired before activation")
	}

	// Step 2 of two-step grant: create the binding with TTL equal to remaining time.
	nsNotFound, err := r.ensureBinding(ctx, ar, validated.Role, validated.Subject, remaining)
	if err != nil {
		return ctrl.Result{}, err
	}
	if nsNotFound {
		return r.setPhase(ctx, ar, v1alpha1.PhaseDenied, metav1.ConditionFalse, "NamespaceNotFound", fmt.Sprintf("namespace %q does not exist", ar.Spec.Namespace))
	}

	ar.Status.Phase = v1alpha1.PhaseGranted
	setGrantedCondition(ar, metav1.ConditionTrue, "Granted", fmt.Sprintf("binding %s active until %s", ar.Status.BindingName, ar.Status.ExpiresAt.UTC().Format(time.RFC3339)))
	if err := r.Status().Update(ctx, ar); err != nil {
		if apierrors.IsNotFound(err) {
			_ = r.deleteNamedBinding(ctx, ar)
			return ctrl.Result{}, nil
		}
		return ctrl.Result{}, err
	}

	remaining = ar.Status.ExpiresAt.Sub(r.now())
	if remaining < 0 {
		remaining = 0
	}
	return ctrl.Result{RequeueAfter: remaining}, nil
}

func (r *AccessRequestReconciler) reconcileGranted(ctx context.Context, ar *v1alpha1.AccessRequest) (ctrl.Result, error) {
	if ar.Spec.Released {
		if err := r.deleteNamedBinding(ctx, ar); err != nil {
			return ctrl.Result{}, err
		}
		return r.setPhase(ctx, ar, v1alpha1.PhaseReleased, metav1.ConditionFalse, "Released", "released by requester")
	}

	now := r.now()
	if ar.Status.ExpiresAt == nil || !now.Before(ar.Status.ExpiresAt.Time) {
		if err := r.deleteNamedBinding(ctx, ar); err != nil {
			return ctrl.Result{}, err
		}
		return r.setPhase(ctx, ar, v1alpha1.PhaseExpired, metav1.ConditionFalse, "Expired", "grant expired")
	}

	if ar.Status.BindingName == "" {
		return r.setPhase(ctx, ar, v1alpha1.PhaseExpired, metav1.ConditionFalse, "BindingMissing", "binding name is empty")
	}

	// Verify directly against the API server so cache lag never triggers a false Expired.
	exists, err := r.bindingExists(ctx, ar.Spec.Namespace, ar.Status.BindingName)
	if err != nil {
		return ctrl.Result{}, err
	}
	if !exists {
		return r.setPhase(ctx, ar, v1alpha1.PhaseExpired, metav1.ConditionFalse, "BindingDeleted", "binding no longer exists")
	}

	return ctrl.Result{RequeueAfter: ar.Status.ExpiresAt.Sub(now)}, nil
}

func (r *AccessRequestReconciler) reconcileRevoked(ctx context.Context, ar *v1alpha1.AccessRequest) (ctrl.Result, error) {
	if err := r.deleteNamedBinding(ctx, ar); err != nil {
		return ctrl.Result{}, err
	}
	if err := r.cleanupBindingsForRequest(ctx, r.Client, ar.Name, ""); err != nil {
		return ctrl.Result{}, err
	}

	cond := meta.FindStatusCondition(ar.Status.Conditions, v1alpha1.ConditionGranted)
	if cond == nil || cond.Status != metav1.ConditionFalse || cond.Reason != "Revoked" {
		return r.setPhase(ctx, ar, v1alpha1.PhaseRevoked, metav1.ConditionFalse, "Revoked", "grant revoked")
	}
	return ctrl.Result{}, nil
}

func (r *AccessRequestReconciler) reconcileTerminal(ctx context.Context, ar *v1alpha1.AccessRequest) (ctrl.Result, error) {
	if err := r.deleteNamedBinding(ctx, ar); err != nil {
		return ctrl.Result{}, err
	}
	return ctrl.Result{}, r.cleanupBindingsForRequest(ctx, r.Client, ar.Name, "")
}

func (r *AccessRequestReconciler) setPhase(
	ctx context.Context,
	ar *v1alpha1.AccessRequest,
	phase v1alpha1.Phase,
	condStatus metav1.ConditionStatus,
	reason, message string,
) (ctrl.Result, error) {
	ar.Status.Phase = phase
	setGrantedCondition(ar, condStatus, reason, message)
	if err := r.Status().Update(ctx, ar); err != nil {
		return ctrl.Result{}, err
	}
	return ctrl.Result{}, nil
}

func setGrantedCondition(ar *v1alpha1.AccessRequest, status metav1.ConditionStatus, reason, message string) {
	meta.SetStatusCondition(&ar.Status.Conditions, metav1.Condition{
		Type:               v1alpha1.ConditionGranted,
		Status:             status,
		ObservedGeneration: ar.Generation,
		Reason:             reason,
		Message:            message,
	})
}

func (r *AccessRequestReconciler) bindingMetadata(ar *v1alpha1.AccessRequest, remaining time.Duration) metav1.ObjectMeta {
	return metav1.ObjectMeta{
		Name: ar.Status.BindingName,
		Labels: map[string]string{
			policy.LabelManagedBy:  policy.ManagedByValue,
			policy.LabelRole:       ar.Spec.Role,
			policy.LabelKyvernoTTL: policy.FormatTTL(remaining),
			policy.LabelRequest:    ar.Name,
		},
		Annotations: map[string]string{
			policy.AnnotationReason: ar.Spec.Reason,
		},
	}
}

func (r *AccessRequestReconciler) bindingRoleRef(clusterRole string) rbacv1.RoleRef {
	return rbacv1.RoleRef{
		APIGroup: rbacv1.GroupName,
		Kind:     "ClusterRole",
		Name:     clusterRole,
	}
}

func bindingSubjects(subject v1alpha1.PolicySubject) []rbacv1.Subject {
	return []rbacv1.Subject{
		{
			Kind:      rbacv1.ServiceAccountKind,
			Name:      subject.Name,
			Namespace: subject.Namespace,
		},
	}
}

func (r *AccessRequestReconciler) matchesExistingBinding(
	ar *v1alpha1.AccessRequest,
	role v1alpha1.PolicyRole,
	subject v1alpha1.PolicySubject,
	lbls map[string]string,
	roleRef rbacv1.RoleRef,
	subjects []rbacv1.Subject,
) bool {
	if lbls[policy.LabelManagedBy] != policy.ManagedByValue || lbls[policy.LabelRequest] != ar.Name {
		return false
	}
	if roleRef != r.bindingRoleRef(role.ClusterRole) {
		return false
	}
	expected := bindingSubjects(subject)
	if len(subjects) != len(expected) {
		return false
	}
	return subjects[0] == expected[0]
}

func (r *AccessRequestReconciler) ensureBinding(
	ctx context.Context,
	ar *v1alpha1.AccessRequest,
	role v1alpha1.PolicyRole,
	subject v1alpha1.PolicySubject,
	remaining time.Duration,
) (nsNotFound bool, err error) {
	if role.Scope == v1alpha1.ScopeNamespace {
		var existing rbacv1.RoleBinding
		err := r.reader().Get(ctx, types.NamespacedName{Namespace: ar.Spec.Namespace, Name: ar.Status.BindingName}, &existing)
		if err == nil {
			if !r.matchesExistingBinding(ar, role, subject, existing.Labels, existing.RoleRef, existing.Subjects) {
				return false, fmt.Errorf("existing RoleBinding %s/%s does not match AccessRequest %s", ar.Spec.Namespace, ar.Status.BindingName, ar.Name)
			}
			return false, nil
		}
		if !apierrors.IsNotFound(err) {
			return false, err
		}

		rb := &rbacv1.RoleBinding{
			ObjectMeta: r.bindingMetadata(ar, remaining),
			RoleRef:    r.bindingRoleRef(role.ClusterRole),
			Subjects:   bindingSubjects(subject),
		}
		rb.Namespace = ar.Spec.Namespace
		if err := r.Create(ctx, rb); err != nil {
			if apierrors.IsNotFound(err) {
				return true, nil
			}
			if apierrors.IsAlreadyExists(err) {
				if getErr := r.reader().Get(ctx, types.NamespacedName{Namespace: ar.Spec.Namespace, Name: ar.Status.BindingName}, &existing); getErr != nil {
					return false, getErr
				}
				if !r.matchesExistingBinding(ar, role, subject, existing.Labels, existing.RoleRef, existing.Subjects) {
					return false, fmt.Errorf("existing RoleBinding %s/%s does not match AccessRequest %s", ar.Spec.Namespace, ar.Status.BindingName, ar.Name)
				}
				return false, nil
			}
			return false, err
		}
		return false, nil
	}

	var existing rbacv1.ClusterRoleBinding
	err = r.reader().Get(ctx, types.NamespacedName{Name: ar.Status.BindingName}, &existing)
	if err == nil {
		if !r.matchesExistingBinding(ar, role, subject, existing.Labels, existing.RoleRef, existing.Subjects) {
			return false, fmt.Errorf("existing ClusterRoleBinding %s does not match AccessRequest %s", ar.Status.BindingName, ar.Name)
		}
		return false, nil
	}
	if !apierrors.IsNotFound(err) {
		return false, err
	}

	crb := &rbacv1.ClusterRoleBinding{
		ObjectMeta: r.bindingMetadata(ar, remaining),
		RoleRef:    r.bindingRoleRef(role.ClusterRole),
		Subjects:   bindingSubjects(subject),
	}
	if err := r.Create(ctx, crb); err != nil {
		if apierrors.IsAlreadyExists(err) {
			if getErr := r.reader().Get(ctx, types.NamespacedName{Name: ar.Status.BindingName}, &existing); getErr != nil {
				return false, getErr
			}
			if !r.matchesExistingBinding(ar, role, subject, existing.Labels, existing.RoleRef, existing.Subjects) {
				return false, fmt.Errorf("existing ClusterRoleBinding %s does not match AccessRequest %s", ar.Status.BindingName, ar.Name)
			}
			return false, nil
		}
		return false, err
	}
	return false, nil
}

func (r *AccessRequestReconciler) bindingExists(ctx context.Context, namespace, name string) (bool, error) {
	if namespace != "" {
		var rb rbacv1.RoleBinding
		err := r.reader().Get(ctx, types.NamespacedName{Namespace: namespace, Name: name}, &rb)
		if apierrors.IsNotFound(err) {
			return false, nil
		}
		return err == nil, err
	}
	var crb rbacv1.ClusterRoleBinding
	err := r.reader().Get(ctx, types.NamespacedName{Name: name}, &crb)
	if apierrors.IsNotFound(err) {
		return false, nil
	}
	return err == nil, err
}

func (r *AccessRequestReconciler) deleteNamedBinding(ctx context.Context, ar *v1alpha1.AccessRequest) error {
	if ar.Status.BindingName == "" {
		return nil
	}
	if ar.Spec.Namespace != "" {
		rb := &rbacv1.RoleBinding{
			ObjectMeta: metav1.ObjectMeta{
				Name:      ar.Status.BindingName,
				Namespace: ar.Spec.Namespace,
			},
		}
		return client.IgnoreNotFound(r.Delete(ctx, rb))
	}
	crb := &rbacv1.ClusterRoleBinding{
		ObjectMeta: metav1.ObjectMeta{
			Name: ar.Status.BindingName,
		},
	}
	return client.IgnoreNotFound(r.Delete(ctx, crb))
}

func (r *AccessRequestReconciler) cleanupBindingsForRequest(ctx context.Context, listReader client.Reader, reqName, keepBindingName string) error {
	selector := labels.SelectorFromSet(labels.Set{
		policy.LabelManagedBy: policy.ManagedByValue,
		policy.LabelRequest:   reqName,
	})

	var rbList rbacv1.RoleBindingList
	if err := listReader.List(ctx, &rbList, &client.ListOptions{LabelSelector: selector}); err != nil {
		return err
	}
	for i := range rbList.Items {
		rb := &rbList.Items[i]
		if keepBindingName != "" && rb.Name == keepBindingName {
			continue
		}
		if err := client.IgnoreNotFound(r.Delete(ctx, rb)); err != nil {
			return err
		}
	}

	var crbList rbacv1.ClusterRoleBindingList
	if err := listReader.List(ctx, &crbList, &client.ListOptions{LabelSelector: selector}); err != nil {
		return err
	}
	for i := range crbList.Items {
		crb := &crbList.Items[i]
		if keepBindingName != "" && crb.Name == keepBindingName {
			continue
		}
		if err := client.IgnoreNotFound(r.Delete(ctx, crb)); err != nil {
			return err
		}
	}
	return nil
}

func (r *AccessRequestReconciler) mapBindingToRequest(_ context.Context, obj client.Object) []reconcile.Request {
	lbls := obj.GetLabels()
	if lbls[policy.LabelManagedBy] != policy.ManagedByValue {
		return nil
	}
	reqName := lbls[policy.LabelRequest]
	if reqName == "" {
		return nil
	}
	return []reconcile.Request{
		{
			NamespacedName: types.NamespacedName{
				Namespace: r.namespace(),
				Name:      reqName,
			},
		},
	}
}

func managedByJitaPredicate() predicate.Predicate {
	return predicate.NewPredicateFuncs(func(obj client.Object) bool {
		return obj.GetLabels()[policy.LabelManagedBy] == policy.ManagedByValue
	})
}

func (r *AccessRequestReconciler) SetupWithManager(mgr ctrl.Manager) error {
	managed := managedByJitaPredicate()
	return ctrl.NewControllerManagedBy(mgr).
		For(&v1alpha1.AccessRequest{}).
		Watches(
			&rbacv1.RoleBinding{},
			handler.EnqueueRequestsFromMapFunc(r.mapBindingToRequest),
			builder.WithPredicates(managed),
		).
		Watches(
			&rbacv1.ClusterRoleBinding{},
			handler.EnqueueRequestsFromMapFunc(r.mapBindingToRequest),
			builder.WithPredicates(managed),
		).
		Complete(r)
}
