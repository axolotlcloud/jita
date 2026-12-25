package controller

import (
	"context"
	"fmt"
	"time"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"sigs.k8s.io/controller-runtime/pkg/log"

	"github.com/axolotlcloud/jita/api/v1alpha1"
	"github.com/axolotlcloud/jita/internal/catalog"
	"github.com/axolotlcloud/jita/pkg/provider"
)

// ReasonAutoApprovalInvalid is the condition reason for a request denied or
// revoked because its automatic approval no longer satisfies the grant's
// autoApprove opt-in (for example, the opt-in was removed or narrowed, or the
// provider no longer proves the grant read-only).
const ReasonAutoApprovalInvalid = "AutoApprovalInvalid"

// autoApproval returns the automatic approval this controller may append to a
// Pending request with no approvals, or nil when the request isn't eligible.
// grant must be the effective grant (target mode resolved) and ap its live
// AccessProvider. Every check fails closed.
func (r *AccessRequestReconciler) autoApproval(
	ctx context.Context,
	ac *v1alpha1.AccessCatalog,
	ap *v1alpha1.AccessProvider,
	grant v1alpha1.CatalogGrant,
	ar *v1alpha1.AccessRequest,
	p provider.Provider,
) *v1alpha1.Approval {
	if grant.AutoApprove == nil || p == nil || ap == nil {
		return nil
	}
	logger := log.FromContext(ctx).WithValues("grant", grant.Name)
	skip := func(why string) *v1alpha1.Approval {
		logger.V(1).Info("not approving automatically", "why", why)
		return nil
	}
	switch {
	case grant.Provider != p.Name() || ap.Name != grant.Provider:
		return skip("grant belongs to another provider")
	case ar.Status.Phase != v1alpha1.PhasePending || len(ar.Status.Approvals) != 0:
		return skip("request is not Pending without approvals")
	case ar.Spec.Released:
		return skip("request was released")
	case ar.Status.IsBreakGlass() || ar.Status.Plan != nil || ar.Status.Provider != "":
		return skip("request is break-glass, evidence-bound, or already provisioned")
	}
	if err := catalog.CheckAutoApproveLimits(grant, ar.Spec); err != nil {
		return skip(err.Error())
	}
	if _, err := catalog.ValidateRequest(ar.Spec, ac, ap); err != nil {
		return skip(err.Error())
	}
	if ok, msg := catalog.AutoApproveAccepted(ap, grant, ac); !ok {
		return skip(msg)
	}
	validator, ok := p.(provider.AutoApproveValidator)
	if !ok {
		return skip("provider can't prove grants read-only")
	}
	if err := validator.ValidateAutoApprove(ctx, grant); err != nil {
		return skip(err.Error())
	}
	now := r.now()
	if !now.Before(r.pendingDeadline(ar)) {
		return skip("pending deadline passed")
	}
	d := catalog.EffectiveDuration(ar.Spec, grant)
	return &v1alpha1.Approval{
		By:         v1alpha1.AutoApproveBy,
		At:         metav1.NewTime(now.UTC().Truncate(time.Second)),
		Entry:      v1alpha1.AutoApproveEntry,
		RecordedBy: catalog.ServiceAccountUsername(ap.Spec.ServiceAccount),
		Reason: fmt.Sprintf("read-only grant %s opts in to autoApprove; duration %s is within %s",
			grant.Name, d, grant.AutoApprove.MaxDuration.Duration),
		Claims: map[string]v1alpha1.ClaimRecord{
			catalog.AutoApproveClaimGrant:   {Matched: ar.Spec.Grant},
			catalog.AutoApproveClaimSubject: {Matched: ar.Spec.Subject.Entry},
		},
	}
}

// checkAutoApproval rechecks a recorded automatic approval against the live
// AccessCatalog, AccessProvider, and provider read-only proof. It returns
// false with a message when the approval no longer holds.
func (r *AccessRequestReconciler) checkAutoApproval(
	ctx context.Context,
	ac *v1alpha1.AccessCatalog,
	ar *v1alpha1.AccessRequest,
	rec v1alpha1.Approval,
) (bool, string, error) {
	if rec.Entry != v1alpha1.AutoApproveEntry || rec.DisplayName != "" || rec.PlanDigest != "" || rec.PlanRevision != "" {
		return false, "automatic approval has unexpected fields", nil
	}
	if !catalog.AutoApprovalClaimsMatch(rec, ar.Spec) {
		return false, "automatic approval does not record this request's grant and subject", nil
	}
	grant, found := catalog.FindGrant(ac, ar.Spec.Grant)
	if !found {
		return false, fmt.Sprintf("grant %q is not in the AccessCatalog", ar.Spec.Grant), nil
	}
	if ar.Status.Provider != "" && ar.Status.Provider != grant.Provider {
		return false, fmt.Sprintf("grant %q is now fulfilled by provider %q", grant.Name, grant.Provider), nil
	}
	if err := catalog.CheckAutoApproveLimits(grant, ar.Spec); err != nil {
		return false, err.Error(), nil
	}
	if ar.Status.IsBreakGlass() || ar.Status.Plan != nil {
		return false, "break-glass and evidence-bound requests can't be approved automatically", nil
	}
	p, ok := r.lookupProvider(grant.Provider)
	if !ok {
		return false, fmt.Sprintf("provider %q is not served by this controller", grant.Provider), nil
	}
	validator, ok := p.(provider.AutoApproveValidator)
	if !ok {
		return false, fmt.Sprintf("provider %q can't prove grants read-only", grant.Provider), nil
	}
	ap, err := r.readAccessProvider(ctx, grant.Provider)
	if err != nil {
		return false, "", err
	}
	if ap == nil {
		return false, fmt.Sprintf("AccessProvider %q is not registered", grant.Provider), nil
	}
	if rec.RecordedBy != catalog.ServiceAccountUsername(ap.Spec.ServiceAccount) {
		return false, fmt.Sprintf("automatic approval was recorded by %q, not provider %q", rec.RecordedBy, grant.Provider), nil
	}
	effective := grant
	if mode, resolved := catalog.EffectiveTargetMode(grant, ap, ac); resolved {
		effective.Target = mode
	}
	if err := validator.ValidateAutoApprove(ctx, effective); err != nil {
		return false, err.Error(), nil
	}
	return true, "", nil
}
