package controller

import (
	"context"
	"errors"
	"fmt"
	"time"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"

	"github.com/axolotlcloud/jita/api/v1alpha1"
	"github.com/axolotlcloud/jita/internal/catalog"
	"github.com/axolotlcloud/jita/internal/redact"
	"github.com/axolotlcloud/jita/pkg/provider"
)

// LivePendingVerification is the result of VerifyLivePendingPreview. When
// Denied is false, Request, Catalog, and Grant are the live objects the
// check passed against; Grant has its effective target mode.
type LivePendingVerification struct {
	Request *v1alpha1.AccessRequest
	Catalog *v1alpha1.AccessCatalog
	Grant   v1alpha1.CatalogGrant
	// PendingDeadline is when the request stops being approvable. Anything
	// derived from this check must not be shown as valid past it.
	PendingDeadline time.Time
	Denied          bool
	Reason          string
	// AwaitingValidation is set with Denied when the only problem is that
	// the AccessProvider hasn't validated the current catalog generation
	// yet. The request may become previewable without changing, so callers
	// should retry until its pending deadline.
	AwaitingValidation bool
	// Churned is set with Denied when the requester ServiceAccount, the
	// AccessCatalog, or the AccessProvider changed while the check ran. The
	// check can't tell whether the new state still authorizes the request,
	// so callers should withdraw anything derived from it and retry promptly.
	Churned bool
}

func pendingDenied(reason string) LivePendingVerification {
	return LivePendingVerification{Denied: true, Reason: reason}
}

// pendingPreviewDenial returns why live may not drive a preview based on its
// own state, or "" if it may.
func (r *AccessRequestReconciler) pendingPreviewDenial(live *v1alpha1.AccessRequest, uid types.UID) string {
	switch {
	case live.UID != uid || !live.DeletionTimestamp.IsZero():
		return "the AccessRequest was deleted or replaced"
	case live.Status.Phase != v1alpha1.PhasePending:
		return fmt.Sprintf("the AccessRequest is %s, not Pending", live.Status.Phase)
	case live.Spec.Released:
		return "the AccessRequest was released"
	case len(live.Status.Approvals) > 0:
		return "the AccessRequest has approvals"
	case !r.now().Before(r.pendingDeadline(live)):
		return "the AccessRequest's pending deadline has passed"
	}
	return ""
}

// VerifyLivePendingPreview checks, from uncached reads, that the
// AccessRequest identified by key and uid may still drive a read-only
// preview: it exists with that UID, is Pending, unreleased, and unapproved,
// its pending deadline hasn't passed, its requester ServiceAccount still has
// the recorded UID, its grant is in the catalog for provider p and Accepted
// for the current catalog generation, the requester still matches the
// subject entry (which the core controller only checks once an approval
// arrives), and p.Validate accepts it. After provider validation, which can
// take a while, the requester ServiceAccount, the AccessCatalog, and the
// AccessProvider are read again and must be unchanged (same UID and
// resourceVersion), so a policy change while validation was in flight denies
// with Churned set instead of passing on the old snapshot. The request is
// read again last, after every dependency, and must be unchanged too, so a
// release, approval, or edit while a dependency read was in flight denies
// instead of passing on the first snapshot. It returns an error only for
// transient API failures. Callers must recheck right before each privileged
// read and again before publishing anything derived from it. The checks
// narrow the windows; they don't make a Kubernetes check and a remote read
// atomic.
func (r *AccessRequestReconciler) VerifyLivePendingPreview(
	ctx context.Context,
	key client.ObjectKey,
	uid types.UID,
	p provider.Provider,
) (LivePendingVerification, error) {
	if uid == "" || p == nil {
		return pendingDenied("the AccessRequest UID or provider is missing"), nil
	}
	var live v1alpha1.AccessRequest
	if err := r.reader().Get(ctx, key, &live); err != nil {
		if apierrors.IsNotFound(err) {
			return pendingDenied("the AccessRequest no longer exists"), nil
		}
		return LivePendingVerification{}, err
	}
	if reason := r.pendingPreviewDenial(&live, uid); reason != "" {
		return pendingDenied(reason), nil
	}
	sa, msg, err := r.requesterServiceAccount(ctx, &live)
	if err != nil {
		return LivePendingVerification{}, err
	}
	if sa == nil {
		return pendingDenied(msg), nil
	}
	// An account that is already terminating is a stable denial, not churn:
	// a finalizer can keep it around unchanged, and nothing about it will
	// make the request previewable again. Only a deletion that starts while
	// this check runs counts as churn (previewDependenciesChanged).
	if !sa.DeletionTimestamp.IsZero() {
		return pendingDenied(fmt.Sprintf("requester ServiceAccount %s/%s is being deleted", sa.Namespace, sa.Name)), nil
	}
	ac, err := r.readCatalog(ctx)
	if err != nil {
		return LivePendingVerification{}, err
	}
	if ac == nil {
		return pendingDenied("the default AccessCatalog doesn't exist"), nil
	}
	grant, found := catalog.FindGrant(ac, live.Spec.Grant)
	if !found || grant.Provider != p.Name() {
		return pendingDenied(fmt.Sprintf("grant %q is not a %s grant in the AccessCatalog", live.Spec.Grant, p.Name())), nil
	}
	acceptance, ap, effective, msg, err := r.checkGrantAccepted(ctx, ac, grant)
	if err != nil {
		return LivePendingVerification{}, err
	}
	switch acceptance {
	case grantAccepted:
	case grantAwaitingValidation:
		v := pendingDenied("the AccessProvider has not validated the current AccessCatalog generation")
		v.AwaitingValidation = true
		return v, nil
	default:
		return pendingDenied(msg), nil
	}
	if _, err := catalog.ValidateRequest(live.Spec, ac, ap); err != nil {
		return pendingDenied(redact.Policy("AccessCatalog validation", "", err)), nil
	}
	if err := p.Validate(ctx, &live, effective); err != nil {
		if !errors.Is(err, provider.ErrRejected) {
			return LivePendingVerification{}, err
		}
		return pendingDenied(providerValidationMessage(p.Name(), err)), nil
	}
	// Provider validation can block on its own reads; the policy inputs read
	// before it must still be current.
	if reason, err := r.previewDependenciesChanged(ctx, &live, sa, ac, ap); err != nil {
		return LivePendingVerification{}, err
	} else if reason != "" {
		v := pendingDenied(reason)
		v.Churned = true
		return v, nil
	}
	// Read the request last: every check above used the first snapshot.
	var last v1alpha1.AccessRequest
	if err := r.reader().Get(ctx, key, &last); err != nil {
		if apierrors.IsNotFound(err) {
			return pendingDenied("the AccessRequest no longer exists"), nil
		}
		return LivePendingVerification{}, err
	}
	if reason := r.pendingPreviewDenial(&last, uid); reason != "" {
		return pendingDenied(reason), nil
	}
	if last.ResourceVersion != live.ResourceVersion {
		return pendingDenied("the AccessRequest changed during the authorization check"), nil
	}
	return LivePendingVerification{
		Request:         &last,
		Catalog:         ac,
		Grant:           effective,
		PendingDeadline: r.pendingDeadline(&last),
	}, nil
}

// previewDependenciesChanged reads the requester ServiceAccount, the
// AccessCatalog, and the AccessProvider again and returns a fixed reason if
// any of them is gone, replaced, or changed (different UID, resourceVersion,
// or, for the catalog, generation) since the snapshot the check used.
func (r *AccessRequestReconciler) previewDependenciesChanged(
	ctx context.Context,
	ar *v1alpha1.AccessRequest,
	sa *corev1.ServiceAccount,
	ac *v1alpha1.AccessCatalog,
	ap *v1alpha1.AccessProvider,
) (string, error) {
	var nowSA corev1.ServiceAccount
	key := types.NamespacedName{Namespace: ar.Spec.Requester.Namespace, Name: ar.Spec.Requester.Name}
	if err := r.reader().Get(ctx, key, &nowSA); err != nil {
		if !apierrors.IsNotFound(err) {
			return "", err
		}
		return "the requester ServiceAccount changed during the authorization check", nil
	}
	if nowSA.UID != sa.UID || nowSA.ResourceVersion != sa.ResourceVersion || !nowSA.DeletionTimestamp.IsZero() {
		return "the requester ServiceAccount changed during the authorization check", nil
	}
	nowAC, err := r.readCatalog(ctx)
	if err != nil {
		return "", err
	}
	if nowAC == nil || nowAC.UID != ac.UID || nowAC.ResourceVersion != ac.ResourceVersion || nowAC.Generation != ac.Generation {
		return "the AccessCatalog changed during the authorization check", nil
	}
	nowAP, err := r.readAccessProvider(ctx, ap.Name)
	if err != nil {
		return "", err
	}
	if nowAP == nil || nowAP.UID != ap.UID || nowAP.ResourceVersion != ap.ResourceVersion {
		return "the AccessProvider changed during the authorization check", nil
	}
	return "", nil
}
