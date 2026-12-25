package upgrade

import (
	"context"
	"errors"
	"fmt"
	"time"

	apierrors "k8s.io/apimachinery/pkg/api/errors"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"

	"github.com/axolotlcloud/jita/api/v1alpha1"
	"github.com/axolotlcloud/jita/internal/catalog"
	"github.com/axolotlcloud/jita/pkg/provider"
	"github.com/axolotlcloud/jita/pkg/provider/talos"
)

type pendingEvidence struct {
	request *v1alpha1.AccessRequest
	catalog *v1alpha1.AccessCatalog
	config  talos.GrantConfig
	guard   string
}

func (r *Reconciler) pendingEvidence(ctx context.Context, u *v1alpha1.TalosUpgrade) (*pendingEvidence, error) {
	var ac v1alpha1.AccessCatalog
	if err := r.reader().Get(ctx, client.ObjectKey{Name: v1alpha1.DefaultAccessCatalogName}, &ac); err != nil {
		if apierrors.IsNotFound(err) {
			return nil, nil
		}
		return nil, fmt.Errorf("read AccessCatalog for Talos evidence: %w", err)
	}
	var requests v1alpha1.AccessRequestList
	if err := r.reader().List(ctx, &requests, client.InNamespace(u.Namespace)); err != nil {
		return nil, fmt.Errorf("list AccessRequests for Talos evidence: %w", err)
	}
	wantTarget := talos.FormatControllerTarget(u.Name, u.UID)
	var pending, pinned *pendingEvidence
	for i := range requests.Items {
		ar := &requests.Items[i]
		if ar.Spec.Released || !ar.DeletionTimestamp.IsZero() || ar.Status.Phase.IsTerminal() ||
			ar.Spec.Target != wantTarget || ar.Spec.Requester != u.Spec.Requester ||
			u.Spec.RequesterUID == "" || ar.Spec.RequesterUID != u.Spec.RequesterUID {
			continue
		}
		// The approved request owns this target's frozen revision until it ends.
		if len(ar.Status.Approvals) != 0 {
			return nil, nil
		}
		if ar.Status.Phase != v1alpha1.PhasePending {
			continue
		}
		grant, found := catalog.FindGrant(&ac, ar.Spec.Grant)
		if !found || !talos.RequiresEvidenceApproval(grant) {
			continue
		}
		cfg, err := talos.ParseConfig(grant)
		if err != nil || talos.ValidateUpgradeAgainstConfig(u, cfg, r.EtcdSnapshotDir) != nil {
			continue
		}
		if u.Status.EvidencePlan != nil && u.Status.EvidencePlan.RequestUID == string(ar.UID) {
			pinned = &pendingEvidence{request: ar, catalog: &ac, config: cfg}
			continue
		}
		if pending == nil || ar.CreationTimestamp.Before(&pending.request.CreationTimestamp) ||
			(ar.CreationTimestamp.Equal(&pending.request.CreationTimestamp) && ar.UID < pending.request.UID) {
			pending = &pendingEvidence{request: ar, catalog: &ac, config: cfg}
		}
	}
	if pinned != nil {
		return pinned, nil
	}
	return pending, nil
}

// Withdraw the displayed revision using the same resourceVersion an approver
// must use. Only the winner of this CAS may proceed; evidence is written to
// the target only after no approval can still reference the old revision.
func (r *Reconciler) prepareEvidence(ctx context.Context, u *v1alpha1.TalosUpgrade, pending *pendingEvidence) (bool, ctrl.Result, error) {
	ar := pending.request
	if len(ar.Status.Approvals) != 0 {
		return false, ctrl.Result{}, nil
	}
	guard, timeout, err := r.talosProvider().VerifyEvidenceAdmission(ctx, ar, u)
	if err != nil {
		if errors.Is(err, talos.ErrEvidenceAdmissionChanged) {
			res, err := r.quarantineEvidence(ctx, u, err)
			return false, res, err
		}
		return false, ctrl.Result{}, err
	}
	if record := u.Status.EvidencePlan; record != nil && record.AdmissionRevision != guard {
		res, err := r.quarantineEvidence(ctx, u, errors.New("the Talos evidence admission revision changed"))
		return false, res, err
	}
	now := r.now()
	if !now.Before(ar.CreationTimestamp.Add(timeout)) {
		return false, ctrl.Result{}, nil
	}
	if talos.EvidenceReadyForApproval(ar.Status.Plan, now) && talos.CheckEvidencePlan(u, ar, pending.catalog) == nil {
		return false, ctrl.Result{RequeueAfter: ar.Status.Plan.ValidUntil.Sub(now) - talos.EvidenceApprovalMargin}, nil
	}
	pending.guard = guard
	if ar.Status.Plan != nil {
		ar.Status.Plan = nil
		if err := r.Status().Update(ctx, ar); err != nil {
			if apierrors.IsConflict(err) {
				return false, ctrl.Result{RequeueAfter: 100 * time.Millisecond}, nil
			}
			return false, ctrl.Result{}, fmt.Errorf("withdraw pending Talos evidence: %w", err)
		}
	}
	return true, ctrl.Result{}, nil
}

func (r *Reconciler) quarantineEvidence(ctx context.Context, u *v1alpha1.TalosUpgrade, cause error) (ctrl.Result, error) {
	ctrl.LoggerFrom(ctx).Error(cause, "quarantining Talos evidence")
	err := r.finishTerminal(ctx, u, v1alpha1.TalosUpgradePhaseCancelled, "Talos evidence admission could not be verified; submit a new request")
	if errors.Is(err, errStaleStatusWrite) {
		return ctrl.Result{RequeueAfter: 100 * time.Millisecond}, nil
	}
	return ctrl.Result{}, err
}

func (r *Reconciler) publishEvidence(ctx context.Context, u *v1alpha1.TalosUpgrade, pending *pendingEvidence) (ctrl.Result, error) {
	ar := pending.request
	guard, _, err := r.talosProvider().VerifyEvidenceAdmission(ctx, ar, u)
	if err != nil {
		if errors.Is(err, talos.ErrEvidenceAdmissionChanged) {
			return r.quarantineEvidence(ctx, u, err)
		}
		return ctrl.Result{}, err
	}
	if guard != pending.guard {
		return r.quarantineEvidence(ctx, u, errors.New("the Talos evidence admission revision changed while collecting evidence"))
	}
	record, err := talos.NewEvidencePlan(u, ar, pending.catalog, guard)
	if err != nil {
		return ctrl.Result{}, err
	}
	if !talos.EvidenceReadyForApproval(&record.Plan, r.now()) {
		return ctrl.Result{}, errors.New("the Talos evidence aged out before publication")
	}
	u.Status.EvidencePlan = record
	if err := r.Status().Update(ctx, u); err != nil {
		if apierrors.IsConflict(err) {
			return ctrl.Result{RequeueAfter: 100 * time.Millisecond}, nil
		}
		return ctrl.Result{}, fmt.Errorf("pin Talos evidence on target: %w", err)
	}
	ar.Status.Plan = &record.Plan
	if err := r.Status().Update(ctx, ar); err != nil {
		if apierrors.IsConflict(err) {
			return ctrl.Result{RequeueAfter: 100 * time.Millisecond}, nil
		}
		return ctrl.Result{}, fmt.Errorf("publish pending Talos evidence: %w", err)
	}
	return ctrl.Result{RequeueAfter: max(time.Millisecond, record.Plan.ValidUntil.Sub(r.now())-talos.EvidenceApprovalMargin)}, nil
}

func (r *Reconciler) checkEvidenceFreshness(auth *authorizedContext) error {
	if !talos.EvidenceFresh(auth.request.Status.Plan, r.now()) {
		return fmt.Errorf("%w: Talos evidence expired; submit a new request", errRequestCancelled)
	}
	return nil
}

func (r *Reconciler) verifyEvidenceDispatch(ctx context.Context, u *v1alpha1.TalosUpgrade, auth *authorizedContext) error {
	if err := r.talosProvider().VerifyEvidenceApproval(ctx, u, auth.request); err != nil {
		if errors.Is(err, provider.ErrRejected) {
			return fmt.Errorf("%w: %w", errRequestCancelled, err)
		}
		ctrl.LoggerFrom(ctx).Error(err, "could not verify Talos evidence at dispatch; retrying")
		return fmt.Errorf("%w: %w", errAwaitingValidation, err)
	}
	return r.checkEvidenceFreshness(auth)
}

func clearFenceScopeMatches(ev *v1alpha1.TalosClearFenceEvidence, target *v1alpha1.TalosUpgrade, cfg talos.GrantConfig) bool {
	live := collectFencedNodes(target, cfg)
	if ev.TargetOperation != target.Spec.Operation || ev.TargetPhase != target.Status.Phase || len(ev.Nodes) != len(live) {
		return false
	}
	for i, node := range live {
		endpoint := node.endpoint
		if endpoint == "" {
			endpoint = cfg.Endpoints[node.name]
		}
		frozen := ev.Nodes[i]
		if frozen.Name != node.name || frozen.Endpoint != endpoint || frozen.PreBootID != node.preBootID ||
			!frozen.DispatchedAt.Equal(node.dispatchedAt) {
			return false
		}
	}
	return true
}
