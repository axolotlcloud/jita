package controller

import (
	"context"
	"errors"
	"fmt"

	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"

	"github.com/axolotlcloud/jita/api/v1alpha1"
	"github.com/axolotlcloud/jita/internal/catalog"
	"github.com/axolotlcloud/jita/pkg/provider"
)

// LivePendingVerification is the result of VerifyLivePendingPreview. When
// Denied is false, Request, Catalog, and Grant are the live objects the
// check passed against; Grant has its effective target mode.
type LivePendingVerification struct {
	Request *v1alpha1.AccessRequest
	Catalog *v1alpha1.AccessCatalog
	Grant   v1alpha1.CatalogGrant
	Denied  bool
	Reason  string
	// AwaitingValidation is set with Denied when the only problem is that
	// the AccessProvider hasn't validated the current catalog generation
	// yet. The request may become previewable without changing, so callers
	// should retry until its pending deadline.
	AwaitingValidation bool
}

func pendingDenied(reason string) LivePendingVerification {
	return LivePendingVerification{Denied: true, Reason: reason}
}

// VerifyLivePendingPreview checks, from uncached reads, that the
// AccessRequest identified by key and uid may still drive a read-only
// preview: it exists with that UID, is Pending, unreleased, and unapproved,
// its pending deadline hasn't passed, its requester ServiceAccount still has
// the recorded UID, its grant is in the catalog for provider p and Accepted
// for the current catalog generation, the requester still matches the
// subject entry (which the core controller only checks once an approval
// arrives), and p.Validate accepts it. It returns an error only for
// transient API failures. Callers must recheck right before each privileged
// read and again before publishing anything derived from it.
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
	switch {
	case live.UID != uid || !live.DeletionTimestamp.IsZero():
		return pendingDenied("the AccessRequest was deleted or replaced"), nil
	case live.Status.Phase != v1alpha1.PhasePending:
		return pendingDenied(fmt.Sprintf("the AccessRequest is %s, not Pending", live.Status.Phase)), nil
	case live.Spec.Released:
		return pendingDenied("the AccessRequest was released"), nil
	case len(live.Status.Approvals) > 0:
		return pendingDenied("the AccessRequest has approvals"), nil
	case !r.now().Before(r.pendingDeadline(&live)):
		return pendingDenied("the AccessRequest's pending deadline has passed"), nil
	}
	if ok, msg, err := r.checkRequesterUID(ctx, &live); err != nil {
		return LivePendingVerification{}, err
	} else if !ok {
		return pendingDenied(msg), nil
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
		return pendingDenied(err.Error()), nil
	}
	if err := p.Validate(ctx, &live, effective); err != nil {
		if !errors.Is(err, provider.ErrRejected) {
			return LivePendingVerification{}, err
		}
		return pendingDenied(err.Error()), nil
	}
	if !r.now().Before(r.pendingDeadline(&live)) {
		return pendingDenied("the AccessRequest's pending deadline has passed"), nil
	}
	return LivePendingVerification{Request: &live, Catalog: ac, Grant: effective}, nil
}
