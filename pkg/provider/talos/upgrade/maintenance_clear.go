package upgrade

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"slices"
	"strings"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/log"

	"github.com/axolotlcloud/jita/api/v1alpha1"
	"github.com/axolotlcloud/jita/pkg/maintenance"
	"github.com/axolotlcloud/jita/pkg/provider/talos"
)

// errLeaseClearRefused ends a ClearMaintenanceLease as Failed before its
// commit point.
var errLeaseClearRefused = errors.New("maintenance Lease clear refused")

func refuseLeaseClear(format string, args ...any) error {
	return fmt.Errorf("%w: %s", errLeaseClearRefused, fmt.Sprintf(format, args...))
}

func isMaintenanceLeaseClear(u *v1alpha1.TalosUpgrade) bool {
	return u.Spec.Operation == v1alpha1.TalosOperationClearMaintenanceLease || u.Spec.ClearMaintenanceLease != nil
}

func leaseClearRecord(u *v1alpha1.TalosUpgrade) *v1alpha1.TalosMaintenanceLeaseClearRecord {
	if u.Status.NodeMaintenance == nil {
		return nil
	}
	return u.Status.NodeMaintenance.LeaseClear
}

// committedBy reports whether target's release was authorized by clear.
func committedBy(target, clear *v1alpha1.TalosUpgrade) bool {
	run := maintenanceRun(target)
	return run != nil && run.ReleaseAuthorized != nil && run.ReleaseAuthorized.ClearFenceUID == clear.UID
}

// reconcileLeaseClear drives a ClearMaintenanceLease. Before its commit point
// it gathers read-only evidence and, once approved, re-verifies it and commits
// the release in one write on the exact target revision. After the commit
// point it completes from durable records alone: it needs neither its
// approval nor the grant. It never calls Talos.
//
// It owns its terminal outcome: an exact commit is reconciled before any
// terminal phase is taken at face value, so neither revocation nor an older
// controller can hide a committed release behind Cancelled or Failed.
func (r *Reconciler) reconcileLeaseClear(ctx context.Context, u *v1alpha1.TalosUpgrade) (ctrl.Result, error) {
	spec := u.Spec.ClearMaintenanceLease
	if u.Spec.Operation != v1alpha1.TalosOperationClearMaintenanceLease || spec == nil {
		if u.Status.Phase.IsTerminal() {
			return ctrl.Result{}, nil
		}
		return r.maintenanceResult(r.finishTerminal(ctx, u, v1alpha1.TalosUpgradePhaseFailed,
			"spec.clearMaintenanceLease is only valid with operation ClearMaintenanceLease"))
	}
	if rec := leaseClearRecord(u); rec != nil && rec.CompletedAt != nil && u.Status.Phase == v1alpha1.TalosUpgradePhaseSucceeded {
		r.clearUpgradeState(u.UID, u.Status.AccessRequestUID)
		return ctrl.Result{}, nil
	}
	var target *v1alpha1.TalosUpgrade
	var t v1alpha1.TalosUpgrade
	switch err := r.reader().Get(ctx, types.NamespacedName{Namespace: u.Namespace, Name: spec.TargetUpgrade}, &t); {
	case err == nil:
		target = &t
	case !apierrors.IsNotFound(err):
		return ctrl.Result{}, err
	}
	if leaseClearRecord(u) != nil || (target != nil && committedBy(target, u)) {
		return r.leaseClearResult(ctx, u, r.completeLeaseClear(ctx, u, target))
	}
	if u.Status.Phase.IsTerminal() {
		r.clearUpgradeState(u.UID, u.Status.AccessRequestUID)
		return ctrl.Result{}, nil
	}
	if !u.DeletionTimestamp.IsZero() {
		r.clearUpgradeState(u.UID, u.Status.AccessRequestUID)
		return ctrl.Result{}, nil
	}
	auth, err := r.verifyLiveAuthorization(ctx, u)
	if err != nil {
		switch {
		case errors.Is(err, errWaitingApproval):
			if u.Status.ClearFence == nil {
				return r.reconcileMaintenanceClearEvidence(ctx, u, target)
			}
			if u.Status.Phase == "" {
				u.Status.Phase = v1alpha1.TalosUpgradePhaseWaitingForApproval
				u.Status.Message = err.Error()
				return r.persistWaiting(ctx, u)
			}
			return ctrl.Result{}, nil
		case errors.Is(err, errAwaitingValidation):
			return ctrl.Result{RequeueAfter: validationRetryDelay}, nil
		case errors.Is(err, errRequestCancelled):
			return r.maintenanceResult(r.finishTerminal(ctx, u, v1alpha1.TalosUpgradePhaseCancelled, err.Error()))
		case errors.Is(err, errValidationFailed):
			return r.maintenanceResult(r.finishTerminal(ctx, u, v1alpha1.TalosUpgradePhaseFailed, err.Error()))
		}
		return ctrl.Result{}, err
	}
	return r.leaseClearResult(ctx, u, r.executeMaintenanceClear(ctx, u, auth, target))
}

func (r *Reconciler) leaseClearResult(ctx context.Context, u *v1alpha1.TalosUpgrade, err error) (ctrl.Result, error) {
	switch {
	case err == nil:
		return r.maintenanceResult(r.finishTerminal(ctx, u, v1alpha1.TalosUpgradePhaseSucceeded, u.Status.Message))
	case errors.Is(err, errLeaseClearRefused):
		return r.maintenanceResult(r.finishTerminal(ctx, u, v1alpha1.TalosUpgradePhaseFailed, err.Error()))
	case errors.Is(err, errRequestCancelled):
		return r.maintenanceResult(r.finishTerminal(ctx, u, v1alpha1.TalosUpgradePhaseCancelled, err.Error()))
	}
	return r.maintenanceResult(err)
}

// reconcileMaintenanceClearEvidence gathers the read-only evidence for a
// ClearMaintenanceLease. It never calls Talos.
func (r *Reconciler) reconcileMaintenanceClearEvidence(ctx context.Context, u, target *v1alpha1.TalosUpgrade) (ctrl.Result, error) {
	u.Status.Phase = v1alpha1.TalosUpgradePhaseWaitingForApproval
	if target == nil {
		u.Status.Message = fmt.Sprintf("target TalosUpgrade %s/%s not found", u.Namespace, u.Spec.ClearMaintenanceLease.TargetUpgrade)
		return r.persistWaiting(ctx, u)
	}
	ev, err := r.gatherMaintenanceClearEvidence(ctx, u, target)
	if err != nil {
		u.Status.Message = truncateMessage(err.Error())
		return r.persistWaiting(ctx, u)
	}
	u.Status.ClearFence = ev
	msg := fmt.Sprintf("read-only maintenance Lease evidence gathered for %s/%s; waiting for AccessRequest approval",
		target.Namespace, target.Name)
	if b := ev.Maintenance.Blockers; len(b) > 0 {
		msg += fmt.Sprintf("; %d blocker(s) keep the Lease held: %s", len(b), b[0])
	}
	u.Status.Message = truncateMessage(msg)
	return r.persistWaiting(ctx, u)
}

func (r *Reconciler) gatherMaintenanceClearEvidence(ctx context.Context, u, target *v1alpha1.TalosUpgrade) (*v1alpha1.TalosClearFenceEvidence, error) {
	if err := talos.ValidateLeaseClearTarget(u, target); err != nil {
		return nil, err
	}
	if !talos.IsFenceTargetEligible(target) {
		return nil, fmt.Errorf("target TalosUpgrade %s/%s is not eligible for ClearMaintenanceLease (phase=%q, held=%v)",
			target.Namespace, target.Name, target.Status.Phase, talos.HasActiveFence(target))
	}
	ev, err := r.maintenanceClearEvidence(ctx, target)
	if err != nil {
		return nil, err
	}
	return &v1alpha1.TalosClearFenceEvidence{
		TargetUpgrade:    target.Name,
		TargetUpgradeUID: target.UID,
		TargetOperation:  target.Spec.Operation,
		TargetPhase:      target.Status.Phase,
		GatheredAt:       metaTime(r.now()),
		Maintenance:      ev,
	}, nil
}

// maintenanceClearEvidence classifies every intent of the held run and lists
// what still blocks releasing its Lease:
//   - a cordon or uncordon with an unknown outcome is settled only when the
//     Node's resourceVersion moved past the tested one, so the patch can no
//     longer apply;
//   - an eviction with an unknown outcome stays unsettled: its PDB and Pod
//     writes can outlive the request, and no settlement evidence is validated;
//   - a non-terminal intent stays unsettled, because its claim was never
//     durably retired;
//   - the run's own cordon must be gone and the Restored predicate must hold.
func (r *Reconciler) maintenanceClearEvidence(ctx context.Context, target *v1alpha1.TalosUpgrade) (*v1alpha1.TalosMaintenanceClearEvidence, error) {
	run := maintenanceRun(target)
	plan := maintenancePlan(target)
	if run == nil || plan == nil {
		return nil, errors.New("target has no maintenance run")
	}
	ev := &v1alpha1.TalosMaintenanceClearEvidence{
		Lease:       run.Lease,
		Epoch:       run.Epoch,
		Incarnation: run.Incarnation,
		RunState:    run.State,
		Dirty:       slices.Clone(run.Dirty),
	}
	block := func(format string, args ...any) {
		if len(ev.Blockers) < 32 {
			ev.Blockers = append(ev.Blockers, truncateString(fmt.Sprintf(format, args...), 256))
		}
	}
	if !run.State.IsHeld() {
		block("run is %s, not held", run.State)
	}
	l, err := maintenance.Get(ctx, r.reader(), leaseRef(run.Lease))
	switch {
	case err != nil:
		block("maintenance Lease: %s", err.Error())
	case maintenance.HeldBy(l, target.UID, run.Epoch):
		ev.HolderLive = true
	default:
		block("maintenance Lease epoch %d is no longer held by this run", run.Epoch)
	}

	var node corev1.Node
	nodeErr := r.reader().Get(ctx, types.NamespacedName{Name: plan.KubeNodeName}, &node)
	switch {
	case nodeErr != nil:
		block("read Node %s: %s", plan.KubeNodeName, nodeErr.Error())
	case node.UID != plan.KubeNodeUID:
		block("node %s was replaced", plan.KubeNodeName)
	default:
		ev.KubeNodeUID = node.UID
		ev.NodeResourceVersion = node.ResourceVersion
		ev.OwnedCordon = node.Annotations[maintenanceMarker] == markerValue(target.UID, run.Epoch)
		ev.NodeUnschedulable = node.Spec.Unschedulable
	}
	if ev.OwnedCordon {
		block("node %s still carries this run's cordon; finish the inverse first", plan.KubeNodeName)
	}

	for _, in := range run.Intents {
		s := v1alpha1.TalosMaintenanceIntentSettlement{Seq: in.Seq, Action: in.Action, State: in.State}
		switch {
		case in.State == v1alpha1.TalosIntentObserved || in.State == v1alpha1.TalosIntentNotSent:
			s.Settled = true
			s.Reason = "terminal with a known outcome"
		case in.State == v1alpha1.TalosIntentUnknown &&
			(in.Action == v1alpha1.TalosMaintenanceCordon || in.Action == v1alpha1.TalosMaintenanceUncordon):
			if ev.KubeNodeUID == in.Target.UID && in.TestedResourceVersion != "" && ev.NodeResourceVersion != in.TestedResourceVersion {
				s.Settled = true
				s.Reason = fmt.Sprintf("fenced: the patch tests resourceVersion %s and the Node is at %s", in.TestedResourceVersion, ev.NodeResourceVersion)
			} else {
				s.Reason = "the Node is still at the tested resourceVersion"
			}
		case in.State == v1alpha1.TalosIntentUnknown:
			s.Reason = "ambiguous eviction: settlement of its PDB and Pod writes is not validated"
		default:
			s.Reason = fmt.Sprintf("intent is %s; its claim was never durably retired", in.State)
		}
		if !s.Settled {
			block("intent %d (%s) is not settled: %s", in.Seq, in.Action, s.Reason)
		}
		ev.Intents = append(ev.Intents, s)
	}
	// Live workload, budget, and storage recovery; a plan without a storage
	// baseline never passes.
	if nodeErr == nil && !ev.OwnedCordon {
		if err := r.checkRestored(ctx, plan, run); err != nil {
			block("restored: %s", err.Error())
		}
	}
	return ev, nil
}

// evidenceDigest is the SHA-256 of the canonical JSON of the settlement
// evidence a release authorization consumed.
func evidenceDigest(ev *v1alpha1.TalosMaintenanceClearEvidence) (string, error) {
	raw, err := json.Marshal(ev)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(raw)
	return "sha256:" + hex.EncodeToString(sum[:]), nil
}

// executeMaintenanceClear authorizes and completes the release of the exact
// held Lease epoch. It carries no mutation authority: it writes only the
// target's status, the Lease, its own status, and the target's finalizer,
// and every write outside a status needs the maintenance write flag.
//
// The commit point is ReleaseAuthorized on the target. It is written once,
// in a single compare-and-swap on exactly the target revision the evidence
// was re-verified against, and records the approved digest, the consumed
// evidence digest, and that revision. Any change to the target in between
// abandons the attempt, and the next reconcile re-verifies from fresh
// evidence. After the commit the release completes from durable Lease proof
// alone, driven by this request or by the target's own reconcile,
// independent of this approval's lifetime.
func (r *Reconciler) executeMaintenanceClear(ctx context.Context, u *v1alpha1.TalosUpgrade, auth *authorizedContext, target *v1alpha1.TalosUpgrade) error {
	approved := u.Status.ClearFence
	spec := u.Spec.ClearMaintenanceLease
	if approved == nil || approved.Maintenance == nil {
		return refuseLeaseClear("ClearMaintenanceLease cannot execute without gathered maintenance Lease evidence")
	}
	if err := r.requireWrites(ctx, nil); err != nil {
		return err
	}
	if target == nil {
		return refuseLeaseClear("target TalosUpgrade %s/%s not found", u.Namespace, spec.TargetUpgrade)
	}
	if target.UID != approved.TargetUpgradeUID {
		return refuseLeaseClear("target TalosUpgrade %s/%s UID %s does not match the approved evidence", target.Namespace, target.Name, target.UID)
	}
	if run := maintenanceRun(target); run != nil && run.ReleaseAuthorized != nil {
		return refuseLeaseClear("target's release was authorized by ClearMaintenanceLease %s", run.ReleaseAuthorized.ClearFence)
	}
	fresh, err := r.gatherMaintenanceClearEvidence(ctx, u, target)
	if err != nil {
		return refuseLeaseClear("%s", err.Error())
	}
	if !reflect.DeepEqual(fresh.Maintenance, approved.Maintenance) {
		return refuseLeaseClear("maintenance Lease evidence changed since approval; request a new ClearMaintenanceLease")
	}
	if len(fresh.Maintenance.Blockers) > 0 {
		return refuseLeaseClear("maintenance Lease stays held: %s", fresh.Maintenance.Blockers[0])
	}
	digest, err := evidenceDigest(approved.Maintenance)
	if err != nil {
		return err
	}
	if err := r.acknowledge(ctx, CheckpointBinding{
		UpgradeUID: target.UID, Epoch: spec.Epoch, PlanDigest: u.Status.ApprovedPlanDigest,
		Checkpoint: talos.CheckpointClearLease, Facts: talos.ClearLeaseFacts, Now: r.now(),
	}); err != nil {
		return fmt.Errorf("%w: %w", errAwaitingCheckpoint, err)
	}
	if _, err := r.verifyLiveAuthorizationWithWait(ctx, u, auth.expiresAt); err != nil {
		return err
	}
	if err := r.cut("before-authorize"); err != nil {
		return err
	}
	return r.authorizeRelease(ctx, u, target, digest)
}

// authorizeRelease is the commit boundary. The checkpoint and the
// authorization wait take time, so it re-reads the target and re-verifies the
// evidence (Lease, Node, intents, cordon, and the Restored predicate) and the
// live grant here, then writes the commit once, on exactly the re-verified
// target revision, under the grant's deadline and a context a revocation
// cancels.
//
// The target revision pins the journal only. Writes to the Node, the Lease,
// workloads, budgets, or storage between the final reads and the commit are
// excluded by the supervised sender-stopped and inverse-complete facts and
// the maintenance admission policies, not by this compare-and-swap.
//
// A definite refusal retries from fresh evidence. An ambiguous response is
// resolved from the target's durable status: committed by this request, or
// fenced by a status write that moves the target revision so the lost
// request can never land on stale evidence.
func (r *Reconciler) authorizeRelease(ctx context.Context, u, target *v1alpha1.TalosUpgrade, digest string) error {
	spec := u.Spec.ClearMaintenanceLease
	var latest v1alpha1.TalosUpgrade
	if err := r.reader().Get(ctx, client.ObjectKeyFromObject(target), &latest); err != nil {
		if apierrors.IsNotFound(err) {
			return refuseLeaseClear("target TalosUpgrade %s/%s not found", target.Namespace, target.Name)
		}
		return err
	}
	if latest.UID != target.UID {
		return refuseLeaseClear("target TalosUpgrade %s/%s was replaced", target.Namespace, target.Name)
	}
	final, err := r.gatherMaintenanceClearEvidence(ctx, u, &latest)
	if err != nil {
		return refuseLeaseClear("%s", err.Error())
	}
	if !reflect.DeepEqual(final.Maintenance, u.Status.ClearFence.Maintenance) {
		return refuseLeaseClear("maintenance Lease evidence changed since approval; request a new ClearMaintenanceLease")
	}
	if len(final.Maintenance.Blockers) > 0 {
		return refuseLeaseClear("maintenance Lease stays held: %s", final.Maintenance.Blockers[0])
	}
	liveAuth, err := r.verifyLiveAuthorization(ctx, u)
	if err != nil {
		return err
	}
	if !r.MaintenanceWrites {
		return errAwaitingWrites
	}
	activeCtx, release := r.registerActive(u.UID, liveAuth.request.UID, ctx)
	defer release()
	commitCtx, cancel, err := r.grantDeadlineContext(activeCtx, liveAuth.expiresAt.Add(-sendMargin))
	if err != nil {
		return err
	}
	defer cancel()

	journalRV := latest.ResourceVersion
	now := metav1.NewTime(r.now())
	cand := latest.DeepCopy()
	cr, err := requireRun(cand)
	if err != nil {
		return err
	}
	if cr.ReleaseAuthorized != nil || string(cr.Lease.UID) != spec.LeaseUID || cr.Epoch != spec.Epoch ||
		!cr.State.IsHeld() || cr.LeaseReleasedAt != nil {
		return refuseLeaseClear("target run no longer matches the approved held Lease epoch")
	}
	cr.ReleaseAuthorized = &v1alpha1.TalosMaintenanceReleaseAuthorization{
		ClearFence: u.Namespace + "/" + u.Name, ClearFenceUID: u.UID,
		AccessRequestName: liveAuth.request.Name, AccessRequestUID: liveAuth.request.UID,
		LeaseUID: cr.Lease.UID, Epoch: cr.Epoch, AuthorizedAt: now,
		PlanDigest: u.Status.ApprovedPlanDigest, EvidenceDigest: digest, JournalResourceVersion: journalRV,
	}
	if cr.EpochRetiredAt == nil {
		cr.EpochRetiredAt = &now
	}
	if err := commitCtx.Err(); err != nil {
		// Cancelled or out of time before anything was sent.
		return fmt.Errorf("%w: release authorization not sent: %w", errRequestCancelled, err)
	}
	if err := r.cut("authorize-submit"); err != nil {
		return err
	}
	err = r.Status().Update(commitCtx, cand)
	switch {
	case err == nil:
		*target = *cand
	case maintenance.NotApplied(err):
		return fmt.Errorf("%w: release authorization refused: %w", errStaleStatusWrite, err)
	default:
		if fErr := r.resolveAuthorization(ctx, u, target, journalRV); fErr != nil {
			return fmt.Errorf("%w (outcome of the authorization write: %w)", fErr, err)
		}
	}
	if err := r.cut("authorized"); err != nil {
		return fmt.Errorf("%w: %w", errReleaseInProgress, err)
	}
	return r.completeLeaseClear(ctx, u, target)
}

// resolveAuthorization settles an authorization write whose response was
// lost. It returns nil, with target updated, if the write committed; otherwise
// it makes sure the write can never land and returns an error that retries
// from fresh evidence.
func (r *Reconciler) resolveAuthorization(ctx context.Context, u, target *v1alpha1.TalosUpgrade, journalRV string) error {
	writeCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), statusPersistTimeout)
	defer cancel()
	for attempt := 0; attempt < 3; attempt++ {
		var latest v1alpha1.TalosUpgrade
		if err := r.reader().Get(writeCtx, client.ObjectKeyFromObject(target), &latest); err != nil {
			return fmt.Errorf("%w: read target after a lost authorization response: %w", errReleaseInProgress, err)
		}
		if latest.UID != target.UID {
			return refuseLeaseClear("target TalosUpgrade %s/%s was replaced", target.Namespace, target.Name)
		}
		if committedBy(&latest, u) {
			*target = latest
			return nil
		}
		if latest.ResourceVersion != journalRV {
			return fmt.Errorf("%w: the authorization did not commit and can no longer land", errStaleStatusWrite)
		}
		// Move the revision so the lost request can never commit.
		cr, err := requireRun(&latest)
		if err != nil {
			return err
		}
		cr.Message = truncateMessage(fmt.Sprintf("release authorization by %s/%s on revision %s lost its response; fenced",
			u.Namespace, u.Name, journalRV))
		if err := r.Status().Update(writeCtx, &latest); err == nil {
			return fmt.Errorf("%w: a lost release authorization was fenced", errStaleStatusWrite)
		} else if !apierrors.IsConflict(err) {
			return fmt.Errorf("%w: fence a lost release authorization: %w", errReleaseInProgress, err)
		}
	}
	return fmt.Errorf("%w: could not settle a lost release authorization", errReleaseInProgress)
}

// completeLeaseClear finishes a committed release. It records the commit in
// the request's own status, drives the target's exact-epoch release to
// completion, records that, and only then lets the target drop its
// finalizer, so the request's record outlives the target. It needs no
// approval.
func (r *Reconciler) completeLeaseClear(ctx context.Context, u, target *v1alpha1.TalosUpgrade) error {
	rec := leaseClearRecord(u)
	if target == nil || (rec != nil && target.UID != rec.TargetUpgradeUID) {
		if rec == nil {
			return refuseLeaseClear("target TalosUpgrade %s/%s not found", u.Namespace, u.Spec.ClearMaintenanceLease.TargetUpgrade)
		}
		// The admission policy keeps the target's finalizer until its run
		// completes, and the run keeps it until this record completes or this
		// request ends; a target that is gone therefore completed.
		return r.recordLeaseClearDone(ctx, u, fmt.Sprintf("released maintenance Lease epoch %d of TalosUpgrade %s/%s (target completed and was deleted)",
			rec.Epoch, u.Namespace, rec.TargetUpgrade))
	}
	run := maintenanceRun(target)
	if run == nil || run.ReleaseAuthorized == nil || run.ReleaseAuthorized.ClearFenceUID != u.UID {
		return refuseLeaseClear("target's release authorization does not name this request")
	}
	a := run.ReleaseAuthorized
	if rec == nil {
		if err := r.casMaintenance(ctx, u, func(c *v1alpha1.TalosUpgrade) error {
			if c.Status.NodeMaintenance == nil {
				c.Status.NodeMaintenance = &v1alpha1.TalosNodeMaintenanceStatus{}
			}
			if c.Status.NodeMaintenance.LeaseClear == nil {
				c.Status.NodeMaintenance.LeaseClear = &v1alpha1.TalosMaintenanceLeaseClearRecord{
					TargetUpgrade: target.Name, TargetUpgradeUID: target.UID,
					LeaseUID: a.LeaseUID, Epoch: a.Epoch, EvidenceDigest: a.EvidenceDigest,
					JournalResourceVersion: a.JournalResourceVersion, AuthorizedAt: a.AuthorizedAt,
				}
			}
			return nil
		}); err != nil {
			return err
		}
	}
	// Driving the target's release or completion writes another
	// TalosUpgrade's status, so it needs the write flag even when the Lease
	// needs no further write. With the flag off the target's own reconcile
	// may still finish its own status.
	if run.CompletedAt == nil {
		if err := r.requireWrites(ctx, nil); err != nil {
			return err
		}
	}
	var err error
	switch {
	case run.CompletedAt != nil:
	case run.LeaseReleasedAt != nil:
		err = r.finishCompletion(ctx, target)
	default:
		err = r.completeAuthorizedRelease(ctx, target)
	}
	if err != nil && !errors.Is(err, errAwaitingLeaseClearAck) {
		if errors.Is(err, errAwaitingWrites) {
			return err
		}
		return fmt.Errorf("%w: %w", errReleaseInProgress, err)
	}
	if maintenanceRun(target).CompletedAt == nil {
		return errReleaseInProgress
	}
	r.CancelActiveOnly(target.UID, target.Status.AccessRequestUID)
	r.clearUpgradeState(target.UID, target.Status.AccessRequestUID)
	if err := r.recordLeaseClearDone(ctx, u, fmt.Sprintf("released maintenance Lease epoch %d of TalosUpgrade %s/%s",
		a.Epoch, target.Namespace, target.Name)); err != nil {
		return err
	}
	// The record is complete; the target may drop its finalizers now. Its own
	// reconcile does the same if this write is lost.
	if fErr := r.finalizeCompletedRun(ctx, target); fErr != nil {
		log.FromContext(ctx).Info("target finalizer left for its own reconcile", "reason", fErr.Error())
	}
	return nil
}

func (r *Reconciler) recordLeaseClearDone(ctx context.Context, u *v1alpha1.TalosUpgrade, msg string) error {
	now := metav1.NewTime(r.now())
	if err := r.casMaintenance(ctx, u, func(c *v1alpha1.TalosUpgrade) error {
		rec := leaseClearRecord(c)
		if rec == nil {
			return errStaleStatusWrite
		}
		if rec.CompletedAt == nil {
			rec.CompletedAt = &now
		}
		// The record is the outcome: a committed release succeeded, whatever
		// terminal phase revocation or an older controller wrote first.
		if c.Status.Phase != v1alpha1.TalosUpgradePhaseSucceeded {
			c.Status.Phase = ""
			setTerminalPhase(c, v1alpha1.TalosUpgradePhaseSucceeded, msg, now)
		}
		c.Status.Message = truncateMessage(msg)
		return nil
	}); err != nil {
		return err
	}
	u.Status.Message = truncateMessage(msg)
	return nil
}

// leaseClearAcknowledged reports whether the ClearMaintenanceLease that
// authorized target's release has recorded its completion or is gone, so the
// target may drop its finalizers. A surviving request with the exact UID must
// have the durable record; its phase alone is not enough.
func (r *Reconciler) leaseClearAcknowledged(ctx context.Context, target *v1alpha1.TalosUpgrade, a *v1alpha1.TalosMaintenanceReleaseAuthorization) (bool, error) {
	ns, name, ok := strings.Cut(a.ClearFence, "/")
	if !ok {
		return true, nil
	}
	var cf v1alpha1.TalosUpgrade
	if err := r.reader().Get(ctx, types.NamespacedName{Namespace: ns, Name: name}, &cf); err != nil {
		if apierrors.IsNotFound(err) {
			return true, nil
		}
		return false, err
	}
	if cf.UID != a.ClearFenceUID {
		return true, nil
	}
	rec := leaseClearRecord(&cf)
	return rec != nil && rec.TargetUpgradeUID == target.UID && rec.CompletedAt != nil, nil
}

func setTerminalPhase(c *v1alpha1.TalosUpgrade, phase v1alpha1.TalosUpgradePhase, msg string, now metav1.Time) {
	if c.Status.Phase.IsTerminal() {
		return
	}
	c.Status.Phase = phase
	c.Status.CompletedAt = &now
	c.Status.Message = truncateMessage(msg)
	meta.SetStatusCondition(&c.Status.Conditions, metav1.Condition{
		Type:               v1alpha1.ConditionTalosUpgradeComplete,
		Status:             conditionFor(phase),
		ObservedGeneration: c.Generation,
		Reason:             string(phase),
		Message:            c.Status.Message,
	})
}
