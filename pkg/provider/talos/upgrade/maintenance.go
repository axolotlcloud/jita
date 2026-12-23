package upgrade

import (
	"context"
	"errors"
	"fmt"
	"time"

	coordinationv1 "k8s.io/api/coordination/v1"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/controller/controllerutil"
	"sigs.k8s.io/controller-runtime/pkg/log"

	"github.com/axolotlcloud/jita/api/v1alpha1"
	"github.com/axolotlcloud/jita/pkg/maintenance"
	"github.com/axolotlcloud/jita/pkg/provider/talos"
)

const (
	staleRequeue = 100 * time.Millisecond
	// sendMargin is how much grant lifetime a send needs left.
	sendMargin = 30 * time.Second
	// checkpointRequeue paces waiting for a checkpoint or for the flag.
	checkpointRequeue = 30 * time.Second
	maxDirtyEntries   = 32
	// maxIntents keeps the journal below its schema limit.
	maxIntents = 150
)

var (
	// errMaintenanceHalt marks an observation that stops the run as
	// HeldDirty: unexpected placement, loss of the storage baseline, or a
	// changed identity.
	errMaintenanceHalt = errors.New("maintenance halt")
	// errAwaitingCheckpoint means a supervised checkpoint is not acknowledged.
	errAwaitingCheckpoint = errors.New("waiting for a supervised checkpoint")
	// errAwaitingWrites means maintenance writes are disabled; the run keeps
	// its state and resumes once they are enabled.
	errAwaitingWrites = errors.New("waiting for maintenance writes to be enabled (--talos-maintenance-writes)")
	// errReleaseInProgress means an authorized release has not finished yet.
	errReleaseInProgress = errors.New("maintenance Lease release in progress")
	// errAwaitingLeaseClearAck means a completed run waits for the
	// ClearMaintenanceLease that released it to record the completion.
	errAwaitingLeaseClearAck = fmt.Errorf("%w: waiting for the ClearMaintenanceLease to record the release", errReleaseInProgress)
)

func metaTime(t time.Time) metav1.Time {
	return metav1.NewTime(t.UTC().Truncate(time.Second))
}

func maintenanceRun(u *v1alpha1.TalosUpgrade) *v1alpha1.TalosMaintenanceRun {
	if u.Status.NodeMaintenance == nil {
		return nil
	}
	return u.Status.NodeMaintenance.Run
}

func maintenancePlan(u *v1alpha1.TalosUpgrade) *v1alpha1.TalosMaintenancePlan {
	if u.Status.NodeMaintenance == nil {
		return nil
	}
	return u.Status.NodeMaintenance.Plan
}

func (r *Reconciler) incarnation() string {
	r.incarnationOnce.Do(func() {
		if r.incarnationID == "" {
			r.incarnationID = maintenance.NewIncarnation()
		}
	})
	return r.incarnationID
}

func (r *Reconciler) maintenanceWriter() client.Client {
	if r.MaintenanceClient != nil {
		return r.MaintenanceClient
	}
	return r.Client
}

// cut is a test hook between lifecycle steps; an error simulates a crash.
func (r *Reconciler) cut(stage string) error {
	if r.retireCut == nil {
		return nil
	}
	return r.retireCut(stage)
}

func leaseRef(l v1alpha1.TalosMaintenanceLeaseRef) maintenance.LeaseRef {
	return maintenance.LeaseRef{Namespace: l.Namespace, Name: l.Name, UID: l.UID}
}

// requireWrites gates every maintenance write outside the TalosUpgrade's own
// status: Node patches, evictions, Lease claims, fences, releases, receipt
// acknowledgements, writes to another TalosUpgrade, and finalizer changes.
// With the flag off the caller keeps its durable state and resumes later.
func (r *Reconciler) requireWrites(ctx context.Context, u *v1alpha1.TalosUpgrade) error {
	if r.MaintenanceWrites {
		return nil
	}
	if u != nil {
		if err := r.noteRunMessage(ctx, u, "waiting: "+errAwaitingWrites.Error()); err != nil {
			return err
		}
	}
	return errAwaitingWrites
}

// casMaintenance applies mutate to the latest TalosUpgrade and writes its
// status with optimistic concurrency, re-reading and re-applying mutate on a
// conflict. mutate must check the state it transitions from, so a re-applied
// mutation is still a compare-and-swap. It writes regardless of phase: a
// revoked run's journal and retirement still have to be recorded.
func (r *Reconciler) casMaintenance(ctx context.Context, u *v1alpha1.TalosUpgrade, mutate func(*v1alpha1.TalosUpgrade) error) error {
	return r.casMaintenanceAttempts(ctx, u, 4, mutate)
}

func (r *Reconciler) casMaintenanceAttempts(ctx context.Context, u *v1alpha1.TalosUpgrade, attempts int, mutate func(*v1alpha1.TalosUpgrade) error) error {
	writeCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), statusPersistTimeout)
	defer cancel()
	cur := u.DeepCopy()
	for attempt := 0; attempt < attempts; attempt++ {
		cand := cur.DeepCopy()
		if err := mutate(cand); err != nil {
			return err
		}
		err := r.Status().Update(writeCtx, cand)
		if err == nil {
			*u = *cand
			return nil
		}
		if apierrors.IsNotFound(err) {
			return fmt.Errorf("%w: %w", errUpgradeReplaced, err)
		}
		if !apierrors.IsConflict(err) {
			return fmt.Errorf("%w: %w", errStatusPersist, err)
		}
		var latest v1alpha1.TalosUpgrade
		if gErr := r.reader().Get(writeCtx, client.ObjectKeyFromObject(u), &latest); gErr != nil {
			return fmt.Errorf("%w: %w", errStatusPersist, gErr)
		}
		if latest.UID != u.UID {
			return fmt.Errorf("%w: TalosUpgrade %s/%s", errUpgradeReplaced, u.Namespace, u.Name)
		}
		cur = &latest
	}
	return errStaleStatusWrite
}

func requireRun(u *v1alpha1.TalosUpgrade) (*v1alpha1.TalosMaintenanceRun, error) {
	run := maintenanceRun(u)
	if run == nil {
		return nil, errors.New("maintenance run disappeared from status")
	}
	return run, nil
}

// maintenanceResult maps internal errors to a reconcile result.
func (r *Reconciler) maintenanceResult(err error) (ctrl.Result, error) {
	switch {
	case err == nil:
		return ctrl.Result{}, nil
	case errors.Is(err, errStaleStatusWrite):
		return ctrl.Result{RequeueAfter: staleRequeue}, nil
	case errors.Is(err, errAlreadyTerminal), errors.Is(err, errUpgradeReplaced):
		return ctrl.Result{}, nil
	case errors.Is(err, errAwaitingCheckpoint), errors.Is(err, errAwaitingWrites):
		return ctrl.Result{RequeueAfter: checkpointRequeue}, nil
	case errors.Is(err, errReleaseInProgress):
		return ctrl.Result{RequeueAfter: r.pollInterval()}, nil
	}
	return ctrl.Result{}, err
}

// reconcileMaintenance drives a NodeMaintenance TalosUpgrade. It never calls
// Talos.
func (r *Reconciler) reconcileMaintenance(ctx context.Context, u *v1alpha1.TalosUpgrade) (ctrl.Result, error) {
	if !u.DeletionTimestamp.IsZero() {
		r.CancelActiveOnly(u.UID, u.Status.AccessRequestUID)
	}
	if maintenanceRun(u) != nil {
		return r.driveMaintenanceRun(ctx, u)
	}
	if !u.DeletionTimestamp.IsZero() || u.Status.Phase.IsTerminal() {
		r.clearUpgradeState(u.UID, u.Status.AccessRequestUID)
		return r.maintenanceResult(r.releaseFinalizers(ctx, u))
	}
	if u.Status.StartedAt != nil {
		// A run was journaled once; this object never arms again.
		return r.maintenanceResult(r.finishTerminal(ctx, u, v1alpha1.TalosUpgradePhaseFailed,
			"maintenance run record is missing; refusing to arm again"))
	}
	if u.Spec.Operation != v1alpha1.TalosOperationNodeMaintenance || u.Spec.NodeMaintenance == nil {
		return r.maintenanceResult(r.finishTerminal(ctx, u, v1alpha1.TalosUpgradePhaseFailed,
			"spec.nodeMaintenance is only valid with operation NodeMaintenance"))
	}

	auth, err := r.verifyLiveAuthorization(ctx, u)
	if err != nil {
		switch {
		case errors.Is(err, errWaitingApproval):
			if maintenancePlan(u) == nil {
				return r.reconcileMaintenancePlan(ctx, u)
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
		default:
			return ctrl.Result{}, err
		}
	}
	return r.armMaintenance(ctx, u, auth)
}

// armMaintenance runs the closed gates and the preflight, journals the exact
// claim, and submits it. Each gate fails closed.
func (r *Reconciler) armMaintenance(ctx context.Context, u *v1alpha1.TalosUpgrade, auth *authorizedContext) (ctrl.Result, error) {
	fail := func(msg string) (ctrl.Result, error) {
		return r.maintenanceResult(r.finishTerminal(ctx, u, v1alpha1.TalosUpgradePhaseFailed, msg))
	}
	if !r.MaintenanceWrites {
		return fail("maintenance writes are disabled on this controller (--talos-maintenance-writes is false)")
	}
	plan := maintenancePlan(u)
	if plan == nil {
		return fail("maintenance run has no plan")
	}
	proc, ok := talos.LookupMaintenanceProcedure(plan.Procedure)
	if !ok {
		return fail(fmt.Sprintf("maintenance procedure %q is not supported", plan.Procedure))
	}
	if len(plan.Blockers) > 0 {
		return fail("maintenance plan cannot run: " + plan.Blockers[0])
	}
	if !r.now().Before(plan.ValidUntil.Time) {
		return fail("maintenance plan expired at " + plan.ValidUntil.UTC().Format(time.RFC3339) + "; request a new run")
	}
	if !r.now().Add(sendMargin).Before(auth.expiresAt) {
		return fail("grant expires too soon to start a maintenance run")
	}
	if err := r.checkMutualExclusion(ctx, u); err != nil {
		if errors.Is(err, errAnotherUpgradeActive) {
			return ctrl.Result{RequeueAfter: r.pollInterval()}, nil
		}
		return ctrl.Result{}, err
	}
	if err := r.verifyMaintenancePolicies(ctx); err != nil {
		return fail("maintenance admission policies: " + err.Error())
	}
	if err := r.probeWritePolicy(ctx, plan.KubeNodeName); err != nil {
		return fail("maintenance admission policies: " + err.Error())
	}
	if err := r.maintenancePreflight(ctx, u, plan); err != nil {
		return fail("maintenance preflight: " + err.Error())
	}
	cp, _ := proc.Checkpoint(talos.CheckpointPreflight)
	if err := r.acknowledge(ctx, CheckpointBinding{
		UpgradeUID: u.UID, PlanDigest: u.Status.ApprovedPlanDigest,
		Checkpoint: cp.Name, Facts: cp.Facts, Now: r.now(),
	}); err != nil {
		return r.maintenanceResult(r.noteWaiting(ctx, u, err))
	}

	ref := leaseRef(plan.Lease)
	l, err := maintenance.Get(ctx, r.reader(), ref)
	if err != nil {
		return fail("maintenance Lease: " + err.Error())
	}
	holder := maintenance.Holder{UpgradeUID: u.UID, Upgrade: u.Namespace + "/" + u.Name, Incarnation: r.incarnation()}
	// A Lease that is held, malformed, or closed refuses here, before
	// anything is journaled or written to it.
	epoch, err := maintenance.CheckClaimable(l, holder)
	if err != nil {
		if errors.Is(err, maintenance.ErrLeaseHeld) {
			return r.maintenanceResult(r.noteWaiting(ctx, u, err))
		}
		return fail("maintenance Lease cannot be claimed: " + err.Error())
	}
	holder.Epoch = epoch
	if err := r.patchMaintenanceFinalizer(ctx, u, true); err != nil {
		return r.maintenanceResult(err)
	}
	now := metav1.NewTime(r.now())
	// Journal the exact claim (Lease UID, revision, epoch, incarnation)
	// before submitting it, so an interrupted or ambiguous claim is always
	// found and settled before the finalizer can go.
	if err := r.casMaintenance(ctx, u, func(c *v1alpha1.TalosUpgrade) error {
		if c.Status.Phase.IsTerminal() || maintenanceRun(c) != nil || c.Status.StartedAt != nil {
			return errStaleStatusWrite
		}
		if !c.DeletionTimestamp.IsZero() {
			return fmt.Errorf("%w: TalosUpgrade %s/%s is being deleted", errUpgradeReplaced, c.Namespace, c.Name)
		}
		c.Status.Phase = v1alpha1.TalosUpgradePhaseRunning
		c.Status.StartedAt = &now
		c.Status.Message = "arming maintenance run"
		c.Status.NodeMaintenance.Run = &v1alpha1.TalosMaintenanceRun{
			State:                     v1alpha1.TalosMaintenanceArming,
			Step:                      talos.StepPreflight,
			Lease:                     plan.Lease,
			Epoch:                     epoch,
			Incarnation:               r.incarnation(),
			ClaimLeaseResourceVersion: l.ResourceVersion,
			NextSeq:                   1,
		}
		return nil
	}); err != nil {
		return r.maintenanceResult(err)
	}
	return r.submitClaim(ctx, u, l, holder)
}

// submitClaim rechecks the flag, live authorization (rejecting revocation
// and AwaitingValidation), the plan's validity, the grant deadline, and the
// admission policies immediately before submitting the journaled claim, and
// submits it under the grant's deadline with a context a revocation cancels.
// A claim this process knows it did not submit, or that the API server
// definitely refused, is settled as NotSubmitted in the same status write that
// ends the run, without any Lease write. Only an ambiguous outcome goes to
// resolveArming, which may have to fence it.
func (r *Reconciler) submitClaim(ctx context.Context, u *v1alpha1.TalosUpgrade, l *coordinationv1.Lease, h maintenance.Holder) (ctrl.Result, error) {
	if err := r.cut("journaled"); err != nil {
		return r.maintenanceResult(err)
	}
	notSubmitted := func(reason string) (ctrl.Result, error) {
		return r.maintenanceResult(r.abandonClaim(ctx, u, v1alpha1.TalosMaintenanceClaimNotSubmitted, l.ResourceVersion, reason))
	}
	if !r.MaintenanceWrites {
		return notSubmitted("maintenance writes are disabled on this controller")
	}
	plan := maintenancePlan(u)
	if err := r.verifyMaintenancePolicies(ctx); err != nil {
		return notSubmitted("maintenance admission policies: " + err.Error())
	}
	if err := r.probeWritePolicy(ctx, plan.KubeNodeName); err != nil {
		return notSubmitted("maintenance admission policies: " + err.Error())
	}
	if err := r.cut("probed"); err != nil {
		return r.maintenanceResult(err)
	}
	// The probes take time: re-read the exact arming journal and the live
	// object, and refresh authorization, after them.
	var live v1alpha1.TalosUpgrade
	if err := r.reader().Get(ctx, client.ObjectKeyFromObject(u), &live); err != nil {
		if apierrors.IsNotFound(err) {
			return r.maintenanceResult(fmt.Errorf("%w: TalosUpgrade %s/%s", errUpgradeReplaced, u.Namespace, u.Name))
		}
		return ctrl.Result{}, err
	}
	lr := maintenanceRun(&live)
	if live.UID != u.UID || lr == nil || lr.State != v1alpha1.TalosMaintenanceArming || lr.ClaimAbandoned != nil ||
		lr.ClaimLeaseResourceVersion != l.ResourceVersion || lr.Epoch != h.Epoch || lr.Incarnation != h.Incarnation {
		return r.maintenanceResult(fmt.Errorf("%w: the arming journal changed before the claim", errStaleStatusWrite))
	}
	*u = live
	if !u.DeletionTimestamp.IsZero() {
		return notSubmitted("TalosUpgrade is being deleted")
	}
	if err := r.probeJournalPolicy(ctx, u); err != nil {
		return notSubmitted("maintenance admission policies: " + err.Error())
	}
	auth, err := r.verifyLiveAuthorization(ctx, u)
	if err != nil {
		return notSubmitted("authorization recheck before the claim: " + err.Error())
	}
	// The claim must land before both the plan and the grant run out.
	deadline := auth.expiresAt.Add(-sendMargin)
	if plan.ValidUntil.Time.Before(deadline) {
		deadline = plan.ValidUntil.Time
	}
	if !r.now().Before(deadline) {
		return notSubmitted("the maintenance plan or the grant expires before the claim")
	}
	activeCtx, release := r.registerActive(u.UID, auth.request.UID, ctx)
	defer release()
	claimCtx, cancel, err := r.grantDeadlineContext(activeCtx, deadline)
	if err != nil {
		return notSubmitted(err.Error())
	}
	defer cancel()
	if err := r.cut("submit"); err != nil {
		return r.maintenanceResult(err)
	}
	if err := claimCtx.Err(); err != nil {
		// Cancelled or out of time before the request was sent.
		return notSubmitted("the claim was cancelled before it was sent: " + err.Error())
	}
	_, err = maintenance.Claim(claimCtx, r.Client, l, h, r.now())
	if err != nil {
		if errors.Is(err, maintenance.ErrClaimNotApplied) {
			return notSubmitted("the claim was refused: " + err.Error())
		}
		log.FromContext(ctx).Info("maintenance Lease claim outcome is unknown", "reason", err.Error())
	}
	return r.driveMaintenanceRun(ctx, u)
}

// abandonClaim records that the journaled claim can never commit and ends the
// run in the same status write, so a crash cannot leave an authorized object
// without its record and let it arm again.
func (r *Reconciler) abandonClaim(ctx context.Context, u *v1alpha1.TalosUpgrade, outcome v1alpha1.TalosMaintenanceClaimOutcome, leaseRV, reason string) error {
	now := metav1.NewTime(r.now())
	msg := "maintenance Lease claim did not happen and can no longer commit: " + reason
	if err := r.casMaintenance(ctx, u, func(c *v1alpha1.TalosUpgrade) error {
		cr, err := requireRun(c)
		if err != nil {
			return err
		}
		if cr.ClaimAbandoned != nil {
			return nil
		}
		if cr.ClaimedAt != nil || len(cr.Intents) > 0 || cr.State != v1alpha1.TalosMaintenanceArming {
			return errStaleStatusWrite
		}
		cr.ClaimAbandoned = &v1alpha1.TalosMaintenanceClaimAbandonment{
			Outcome: outcome, LeaseResourceVersion: leaseRV, At: now, Reason: truncateString(reason, 512),
		}
		cr.State = v1alpha1.TalosMaintenanceCompleted
		cr.CompletedAt = &now
		cr.Message = truncateMessage(msg)
		setTerminalPhase(c, v1alpha1.TalosUpgradePhaseFailed, msg, now)
		return nil
	}); err != nil {
		return err
	}
	r.clearUpgradeState(u.UID, u.Status.AccessRequestUID)
	return r.releaseFinalizers(ctx, u)
}

// releaseFinalizers removes a run's finalizers once its record allows it.
// They are metadata writes outside the object's status, so they need the
// write flag like every other maintenance write.
func (r *Reconciler) releaseFinalizers(ctx context.Context, u *v1alpha1.TalosUpgrade) error {
	if !controllerutil.ContainsFinalizer(u, MaintenanceFinalizer) && !controllerutil.ContainsFinalizer(u, TalosUpgradeFinalizer) {
		return nil
	}
	if err := r.requireWrites(ctx, nil); err != nil {
		return err
	}
	if err := r.patchMaintenanceFinalizer(ctx, u, false); err != nil {
		return err
	}
	return r.removeFinalizer(ctx, u)
}

// finalizeCompletedRun removes the finalizers of a completed run. A run
// released by a ClearMaintenanceLease keeps them until that request has
// recorded the completed release, so its record outlives the target.
func (r *Reconciler) finalizeCompletedRun(ctx context.Context, u *v1alpha1.TalosUpgrade) error {
	if a := maintenanceRun(u).ReleaseAuthorized; a != nil {
		acked, err := r.leaseClearAcknowledged(ctx, u, a)
		if err != nil {
			return err
		}
		if !acked {
			return errAwaitingLeaseClearAck
		}
	}
	r.clearUpgradeState(u.UID, u.Status.AccessRequestUID)
	return r.releaseFinalizers(ctx, u)
}

// maintenancePreflight is step 1 of the rehearsal: the Node, its Pods, the
// storage baseline, and the drained catalog still match the plan.
func (r *Reconciler) maintenancePreflight(ctx context.Context, u *v1alpha1.TalosUpgrade, plan *v1alpha1.TalosMaintenancePlan) error {
	n, err := r.checkSameBoot(ctx, plan)
	if err != nil {
		return err
	}
	if n.Spec.Unschedulable {
		return fmt.Errorf("node %s is already cordoned", n.Name)
	}
	if _, ok := n.Annotations[maintenanceMarker]; ok {
		return fmt.Errorf("node %s already carries a maintenance marker", n.Name)
	}
	if err := r.checkPlacement(ctx, plan); err != nil {
		return err
	}
	if _, err := r.checkStorage(ctx, plan, nil); err != nil {
		return err
	}
	return r.checkDrainedCatalog(ctx, u.Namespace, plan, true)
}

// noteWaiting records why the run waits, without rewriting an unchanged
// message.
func (r *Reconciler) noteWaiting(ctx context.Context, u *v1alpha1.TalosUpgrade, cause error) error {
	msg := truncateMessage("waiting: " + cause.Error())
	if u.Status.Message != msg {
		if err := r.casMaintenance(ctx, u, func(c *v1alpha1.TalosUpgrade) error {
			c.Status.Message = msg
			return nil
		}); err != nil {
			return err
		}
	}
	return fmt.Errorf("%w: %w", errAwaitingCheckpoint, cause)
}

// resolveArming settles a journaled claim. If the Lease names this epoch the
// claim happened. If the Lease is gone, replaced, or past the journaled
// revision without naming this holder, the claim can never commit. Otherwise
// the claim may still be in flight, so it is fenced by a competing write on
// that same revision before the run is discarded.
func (r *Reconciler) resolveArming(ctx context.Context, u *v1alpha1.TalosUpgrade) (ctrl.Result, error) {
	run := maintenanceRun(u)
	ref := leaseRef(run.Lease)
	l, err := maintenance.Get(ctx, r.reader(), ref)
	if err != nil && !errors.Is(err, maintenance.ErrLeaseReplaced) {
		return ctrl.Result{}, err
	}
	claimed, fenced := maintenance.ClaimSettled(l, ref, run.ClaimLeaseResourceVersion, u.UID, run.Epoch)
	if claimed {
		now := metav1.NewTime(r.now())
		if err := r.casMaintenance(ctx, u, func(c *v1alpha1.TalosUpgrade) error {
			cr, err := requireRun(c)
			if err != nil {
				return err
			}
			if cr.ClaimedAt != nil {
				return nil
			}
			cr.ClaimedAt = &now
			cr.State = v1alpha1.TalosMaintenanceRunning
			cr.Step = talos.StepCordon
			c.Status.Message = "maintenance Lease claimed"
			return nil
		}); err != nil {
			return r.maintenanceResult(err)
		}
		return ctrl.Result{RequeueAfter: time.Millisecond}, nil
	}
	leaseRV := ""
	if l != nil {
		leaseRV = l.ResourceVersion
	}
	if !fenced {
		if err := r.requireWrites(ctx, u); err != nil {
			return r.maintenanceResult(err)
		}
		if err := r.verifyMaintenancePolicies(ctx); err != nil {
			return r.maintenanceResult(r.noteWaiting(ctx, u, err))
		}
		rv, err := maintenance.Fence(ctx, r.Client, r.reader(), ref, run.ClaimLeaseResourceVersion, u.UID, run.Epoch)
		if err != nil {
			if errors.Is(err, maintenance.ErrLeaseHeld) || apierrors.IsConflict(err) {
				return ctrl.Result{RequeueAfter: staleRequeue}, nil
			}
			return ctrl.Result{}, err
		}
		leaseRV = rv
		if err := r.cut("fenced"); err != nil {
			return r.maintenanceResult(err)
		}
	}
	return r.maintenanceResult(r.abandonClaim(ctx, u, v1alpha1.TalosMaintenanceClaimFenced, leaseRV,
		fmt.Sprintf("the Lease moved past revision %s without naming this run", run.ClaimLeaseResourceVersion)))
}

// driveMaintenanceRun advances an armed run by one step.
func (r *Reconciler) driveMaintenanceRun(ctx context.Context, u *v1alpha1.TalosUpgrade) (ctrl.Result, error) {
	run := maintenanceRun(u)
	switch {
	case run.CompletedAt != nil:
		return r.maintenanceResult(r.finalizeCompletedRun(ctx, u))
	case run.LeaseReleasedAt != nil:
		return r.maintenanceResult(r.finishCompletion(ctx, u))
	case run.ReleaseAuthorized != nil:
		return r.maintenanceResult(r.completeAuthorizedRelease(ctx, u))
	case run.ClaimedAt == nil:
		return r.resolveArming(ctx, u)
	case run.State.IsHeld():
		return r.maintenanceResult(r.ensureHeldPhase(ctx, u))
	}

	disp, why := maintenance.RestartDisposition(run, r.incarnation())
	switch disp {
	case maintenance.Hold:
		return r.maintenanceResult(r.holdRun(ctx, u, v1alpha1.TalosMaintenanceHeldUnknown, why))
	case maintenance.FinishRetirement:
		return r.maintenanceResult(r.retireRun(ctx, u))
	}

	if idx, ok := maintenance.NonTerminal(run); ok {
		return r.maintenanceResult(r.settleOwnIntent(ctx, u, idx))
	}
	if maintenance.HasUnknown(run) {
		return r.maintenanceResult(r.holdRun(ctx, u, v1alpha1.TalosMaintenanceHeldUnknown, "a send has an unknown outcome"))
	}
	if run.RetiringAt != nil || run.Step == talos.StepRetire {
		return r.maintenanceResult(r.retireRun(ctx, u))
	}
	if !u.DeletionTimestamp.IsZero() {
		return r.maintenanceResult(r.endWithoutAuthority(ctx, u, "TalosUpgrade deleted during the run"))
	}

	auth, err := r.verifyLiveAuthorization(ctx, u)
	if err != nil {
		switch {
		case errors.Is(err, errWaitingApproval), errors.Is(err, errAwaitingValidation):
			return ctrl.Result{RequeueAfter: validationRetryDelay}, nil
		case errors.Is(err, errRequestCancelled), errors.Is(err, errValidationFailed):
			return r.maintenanceResult(r.endWithoutAuthority(ctx, u, "authorization ended: "+err.Error()))
		}
		return ctrl.Result{}, err
	}
	if err := r.requireWrites(ctx, u); err != nil {
		return r.maintenanceResult(err)
	}
	plan := maintenancePlan(u)
	proc, ok := talos.LookupMaintenanceProcedure(plan.Procedure)
	if !ok {
		return r.maintenanceResult(r.holdRun(ctx, u, v1alpha1.TalosMaintenanceHeldDirty, "procedure is no longer supported"))
	}
	mc := &maintCtx{proc: proc, plan: plan, auth: auth}

	var stepErr error
	switch run.Step {
	case talos.StepCordon:
		stepErr = r.stepCordon(ctx, u, mc)
	case talos.StepDrain:
		stepErr = r.stepDrain(ctx, u, mc)
	case talos.StepSafeToUncordon:
		stepErr = r.stepSafeToUncordon(ctx, u, mc)
	case talos.StepUncordon:
		stepErr = r.stepUncordon(ctx, u, mc)
	case talos.StepRestored:
		stepErr = r.stepRestored(ctx, u, mc)
	case talos.StepAbort:
		stepErr = r.stepAbort(ctx, u, mc)
	default:
		stepErr = r.holdRun(ctx, u, v1alpha1.TalosMaintenanceHeldDirty, fmt.Sprintf("unknown step %q", run.Step))
	}
	return r.stepResult(ctx, u, stepErr)
}

// errStepDone asks for an immediate requeue to run the next step.
var errStepDone = errors.New("step done")

// errStepWait asks for a requeue after the poll interval.
var errStepWait = errors.New("waiting for a precondition")

func (r *Reconciler) stepResult(ctx context.Context, u *v1alpha1.TalosUpgrade, err error) (ctrl.Result, error) {
	switch {
	case err == nil, errors.Is(err, errStepDone):
		return ctrl.Result{RequeueAfter: time.Millisecond}, nil
	case errors.Is(err, errMaintenanceHalt):
		return r.maintenanceResult(r.holdRun(ctx, u, v1alpha1.TalosMaintenanceHeldDirty, err.Error()))
	case errors.Is(err, errStepWait), errors.Is(err, errSendStale):
		if nErr := r.noteRunMessage(ctx, u, err.Error()); nErr != nil {
			return r.maintenanceResult(nErr)
		}
		return ctrl.Result{RequeueAfter: r.pollInterval()}, nil
	}
	return r.maintenanceResult(err)
}

func (r *Reconciler) noteRunMessage(ctx context.Context, u *v1alpha1.TalosUpgrade, msg string) error {
	msg = truncateMessage(msg)
	run := maintenanceRun(u)
	if run == nil || run.Message == msg {
		return nil
	}
	return r.casMaintenance(ctx, u, func(c *v1alpha1.TalosUpgrade) error {
		cr, err := requireRun(c)
		if err != nil {
			return err
		}
		cr.Message = msg
		return nil
	})
}

func waitf(format string, args ...any) error {
	return fmt.Errorf("%w: %s", errStepWait, fmt.Sprintf(format, args...))
}

// settleOwnIntent resolves a non-terminal intent this same process left at
// the start of a reconcile. Nothing is ever sent from Intended or Claimed, so
// those become NotSent. A Sending intent has an unknown outcome.
func (r *Reconciler) settleOwnIntent(ctx context.Context, u *v1alpha1.TalosUpgrade, idx int) error {
	in := maintenanceRun(u).Intents[idx]
	switch in.State {
	case v1alpha1.TalosIntentIntended:
		if err := r.moveIntent(ctx, u, in.Key, v1alpha1.TalosIntentIntended, v1alpha1.TalosIntentClaimed, ""); err != nil {
			return err
		}
		fallthrough
	case v1alpha1.TalosIntentClaimed:
		return r.moveIntent(ctx, u, in.Key, v1alpha1.TalosIntentClaimed, v1alpha1.TalosIntentNotSent, "claim abandoned before sending")
	default:
		if err := r.moveIntent(ctx, u, in.Key, v1alpha1.TalosIntentSending, v1alpha1.TalosIntentUnknown, "send outcome was not recorded"); err != nil {
			return err
		}
		return r.holdRun(ctx, u, v1alpha1.TalosMaintenanceHeldUnknown, fmt.Sprintf("intent %d has an unknown outcome", in.Seq))
	}
}

// endWithoutAuthority handles a run whose authorization ended or whose
// object is being deleted: with no observed effect it retires; otherwise it
// is HeldDirty, because the reservation must outlive the grant.
func (r *Reconciler) endWithoutAuthority(ctx context.Context, u *v1alpha1.TalosUpgrade, reason string) error {
	if maintenance.HasObservedEffects(maintenanceRun(u)) {
		return r.holdRun(ctx, u, v1alpha1.TalosMaintenanceHeldDirty, reason)
	}
	if err := r.noteRunMessage(ctx, u, reason); err != nil {
		return err
	}
	return r.retireRun(ctx, u)
}

// abortRun starts the known-unsent abort after a send was refused while the
// run still holds the Lease and the grant.
func (r *Reconciler) abortRun(ctx context.Context, u *v1alpha1.TalosUpgrade, reason string) error {
	if !maintenance.HasObservedEffects(maintenanceRun(u)) {
		if err := r.noteRunMessage(ctx, u, "aborted before any effect: "+reason); err != nil {
			return err
		}
		return r.retireRun(ctx, u)
	}
	if err := r.casMaintenance(ctx, u, func(c *v1alpha1.TalosUpgrade) error {
		cr, err := requireRun(c)
		if err != nil {
			return err
		}
		if cr.State != v1alpha1.TalosMaintenanceRunning && cr.State != v1alpha1.TalosMaintenanceAborting {
			return errStaleStatusWrite
		}
		cr.State = v1alpha1.TalosMaintenanceAborting
		cr.Step = talos.StepAbort
		cr.Message = truncateMessage("aborting: " + reason)
		return nil
	}); err != nil {
		return err
	}
	return errStepDone
}

// holdRun moves the run to a held state. The Lease, the finalizer, and the
// dirty record stay until a ClearMaintenanceLease releases this exact epoch.
func (r *Reconciler) holdRun(ctx context.Context, u *v1alpha1.TalosUpgrade, state v1alpha1.TalosMaintenanceRunState, reason string) error {
	log.FromContext(ctx).Info("holding maintenance run", "state", state, "reason", reason)
	now := metav1.NewTime(r.now())
	return r.casMaintenance(ctx, u, func(c *v1alpha1.TalosUpgrade) error {
		cr, err := requireRun(c)
		if err != nil {
			return err
		}
		if cr.LeaseReleasedAt != nil || cr.CompletedAt != nil || cr.ReleaseAuthorized != nil {
			return nil
		}
		if !cr.State.IsHeld() {
			cr.State = state
		}
		entry := truncateString(fmt.Sprintf("%s: %s", state, reason), 512)
		if len(cr.Dirty) < maxDirtyEntries {
			cr.Dirty = append(cr.Dirty, entry)
		}
		cr.Message = entry
		setHeldPhase(c, now)
		return nil
	})
}

func setHeldPhase(c *v1alpha1.TalosUpgrade, now metav1.Time) {
	if c.Status.Phase.IsTerminal() {
		return
	}
	c.Status.Phase = v1alpha1.TalosUpgradePhaseFailed
	c.Status.CompletedAt = &now
	c.Status.Message = truncateMessage("maintenance run held (" + string(maintenanceRun(c).State) +
		"); it keeps the maintenance Lease until a ClearMaintenanceLease releases it")
	meta.SetStatusCondition(&c.Status.Conditions, metav1.Condition{
		Type:               v1alpha1.ConditionTalosUpgradeComplete,
		Status:             metav1.ConditionFalse,
		ObservedGeneration: c.Generation,
		Reason:             string(v1alpha1.TalosUpgradePhaseFailed),
		Message:            c.Status.Message,
	})
}

func (r *Reconciler) ensureHeldPhase(ctx context.Context, u *v1alpha1.TalosUpgrade) error {
	if u.Status.Phase.IsTerminal() {
		return nil
	}
	now := metav1.NewTime(r.now())
	return r.casMaintenance(ctx, u, func(c *v1alpha1.TalosUpgrade) error {
		setHeldPhase(c, now)
		return nil
	})
}

// retireRun retires the run in the crash-safe order: close send admission,
// retire the epoch, release the Lease with an exact receipt, record the
// release, acknowledge the receipt, complete, and remove the finalizer. Each
// step is an idempotent compare-and-swap, so any process may resume it once
// send admission is closed. It needs the write flag but not the grant: it
// sends nothing to the cluster.
func (r *Reconciler) retireRun(ctx context.Context, u *v1alpha1.TalosUpgrade) error {
	run := maintenanceRun(u)
	if run.RetiringAt == nil {
		// Send admission closes here. Sends run only inside this object's
		// serialized reconcile, so no request of this process is outstanding.
		if _, ok := maintenance.NonTerminal(run); ok {
			return r.holdRun(ctx, u, v1alpha1.TalosMaintenanceHeldUnknown, "retirement found a non-terminal intent")
		}
		if run.Incarnation != r.incarnation() {
			return r.holdRun(ctx, u, v1alpha1.TalosMaintenanceHeldUnknown, "only the arming process can close send admission")
		}
		now := metav1.NewTime(r.now())
		if err := r.casMaintenance(ctx, u, func(c *v1alpha1.TalosUpgrade) error {
			cr, err := requireRun(c)
			if err != nil {
				return err
			}
			if cr.RetiringAt != nil {
				return nil
			}
			if _, ok := maintenance.NonTerminal(cr); ok || cr.State.IsHeld() {
				return errStaleStatusWrite
			}
			cr.RetiringAt = &now
			cr.RetiringIncarnation = r.incarnation()
			cr.State = v1alpha1.TalosMaintenanceRetiring
			return nil
		}); err != nil {
			return err
		}
		if err := r.cut("retiring"); err != nil {
			return err
		}
	}
	if maintenanceRun(u).EpochRetiredAt == nil {
		now := metav1.NewTime(r.now())
		if err := r.casMaintenance(ctx, u, func(c *v1alpha1.TalosUpgrade) error {
			cr, err := requireRun(c)
			if err != nil {
				return err
			}
			if cr.RetiringAt == nil {
				return errStaleStatusWrite
			}
			if cr.EpochRetiredAt == nil {
				cr.EpochRetiredAt = &now
			}
			return nil
		}); err != nil {
			return err
		}
		if err := r.cut("epoch-retired"); err != nil {
			return err
		}
	}
	return r.releaseAndRecord(ctx, u, nil)
}

// releaseAndRecord releases the run's exact Lease epoch, or proves it was
// released, and only then records LeaseReleasedAt (with FenceCleared for an
// authorized ClearFence) before finishing.
func (r *Reconciler) releaseAndRecord(ctx context.Context, u *v1alpha1.TalosUpgrade, cleared *v1alpha1.TalosFenceClearedStatus) error {
	if err := r.requireWrites(ctx, u); err != nil {
		return err
	}
	if err := r.verifyMaintenancePolicies(ctx); err != nil {
		return fmt.Errorf("%w: maintenance admission policies: %w", errReleaseInProgress, err)
	}
	run := maintenanceRun(u)
	res, err := maintenance.Release(ctx, r.Client, r.reader(), leaseRef(run.Lease), u.UID, run.Epoch, r.now())
	if err != nil {
		if errors.Is(err, maintenance.ErrNoReleaseProof) || errors.Is(err, maintenance.ErrLeaseReplaced) {
			if run.ReleaseAuthorized != nil {
				if nErr := r.noteRunMessage(ctx, u, "cannot prove the Lease epoch released: "+err.Error()); nErr != nil {
					return nErr
				}
				return fmt.Errorf("%w: %w", errReleaseInProgress, err)
			}
			return r.holdRun(ctx, u, v1alpha1.TalosMaintenanceHeldUnknown, "cannot prove the Lease epoch released: "+err.Error())
		}
		return fmt.Errorf("%w: %w", errReleaseInProgress, err)
	}
	log.FromContext(ctx).Info("maintenance Lease epoch released", "epoch", run.Epoch, "result", res)
	if err := r.cut("released"); err != nil {
		return err
	}
	now := metav1.NewTime(r.now())
	if err := r.casMaintenance(ctx, u, func(c *v1alpha1.TalosUpgrade) error {
		cr, err := requireRun(c)
		if err != nil {
			return err
		}
		if cr.LeaseReleasedAt == nil {
			cr.LeaseReleasedAt = &now
		}
		if cleared != nil && c.Status.FenceCleared == nil {
			c.Status.FenceCleared = cleared
		}
		return nil
	}); err != nil {
		return err
	}
	if err := r.cut("recorded"); err != nil {
		return err
	}
	return r.finishCompletion(ctx, u)
}

// finishCompletion acknowledges the Lease receipt, completes the run, and
// removes the finalizer. Each step is idempotent.
func (r *Reconciler) finishCompletion(ctx context.Context, u *v1alpha1.TalosUpgrade) error {
	run := maintenanceRun(u)
	// The receipt acknowledgement is the only write here. Once the exact
	// release is durable, a Lease that is gone, replaced, or no longer carries
	// this run's receipt needs no write, so that read-only branch is not gated
	// by the flag or the policies (and cannot fail on a Lease the policy now
	// lets a maintainer delete).
	l, err := maintenance.Get(ctx, r.reader(), leaseRef(run.Lease))
	switch {
	case errors.Is(err, maintenance.ErrLeaseReplaced):
	case err != nil:
		return fmt.Errorf("%w: %w", errReleaseInProgress, err)
	default:
		if _, outstanding := l.Annotations[maintenance.AnnotationReceiptPrefix+string(u.UID)]; outstanding {
			if err := r.requireWrites(ctx, u); err != nil {
				return err
			}
			if err := r.verifyMaintenancePolicies(ctx); err != nil {
				return fmt.Errorf("%w: maintenance admission policies: %w", errReleaseInProgress, err)
			}
			if err := maintenance.AckReceipt(ctx, r.Client, r.reader(), leaseRef(run.Lease), u.UID, run.Epoch); err != nil {
				return fmt.Errorf("%w: %w", errReleaseInProgress, err)
			}
			if err := r.cut("acked"); err != nil {
				return err
			}
		}
	}
	now := metav1.NewTime(r.now())
	if err := r.casMaintenance(ctx, u, func(c *v1alpha1.TalosUpgrade) error {
		cr, err := requireRun(c)
		if err != nil {
			return err
		}
		if cr.LeaseReleasedAt == nil {
			return errStaleStatusWrite
		}
		if cr.CompletedAt == nil {
			cr.CompletedAt = &now
		}
		phase := v1alpha1.TalosUpgradePhaseFailed
		msg := "maintenance run retired without completing: " + cr.Message
		switch {
		case cr.ReleaseAuthorized != nil:
			phase = v1alpha1.TalosUpgradePhaseCancelled
			msg = fmt.Sprintf("Lease epoch %d released by ClearMaintenanceLease %s", cr.Epoch, cr.ReleaseAuthorized.ClearFence)
			cr.Message = truncateMessage(msg)
		case cr.Step == talos.StepRetire:
			phase = v1alpha1.TalosUpgradePhaseSucceeded
			msg = "maintenance rehearsal completed and retired"
			cr.State = v1alpha1.TalosMaintenanceCompleted
		default:
			cr.State = v1alpha1.TalosMaintenanceCompleted
		}
		setTerminalPhase(c, phase, msg, now)
		return nil
	}); err != nil {
		return err
	}
	if err := r.cut("completed"); err != nil {
		return err
	}
	return r.finalizeCompletedRun(ctx, u)
}

// completeAuthorizedRelease finishes a ClearFence release whose commit point
// (ReleaseAuthorized) is recorded. It needs no approval: it only releases the
// exact recorded epoch with proof and never touches a successor.
func (r *Reconciler) completeAuthorizedRelease(ctx context.Context, u *v1alpha1.TalosUpgrade) error {
	run := maintenanceRun(u)
	a := run.ReleaseAuthorized
	if a.LeaseUID != run.Lease.UID || a.Epoch != run.Epoch {
		return r.noteRunMessage(ctx, u, "release authorization does not match the run's Lease epoch")
	}
	if run.EpochRetiredAt == nil {
		now := metav1.NewTime(r.now())
		if err := r.casMaintenance(ctx, u, func(c *v1alpha1.TalosUpgrade) error {
			cr, err := requireRun(c)
			if err != nil {
				return err
			}
			if cr.EpochRetiredAt == nil {
				cr.EpochRetiredAt = &now
			}
			return nil
		}); err != nil {
			return err
		}
	}
	return r.releaseAndRecord(ctx, u, &v1alpha1.TalosFenceClearedStatus{
		ClearedBy: a.ClearFence, ClearedByUID: a.ClearFenceUID,
		AccessRequestName: a.AccessRequestName, AccessRequestUID: a.AccessRequestUID,
		ClearedAt: a.AuthorizedAt,
	})
}

func conditionFor(phase v1alpha1.TalosUpgradePhase) metav1.ConditionStatus {
	if phase == v1alpha1.TalosUpgradePhaseSucceeded {
		return metav1.ConditionTrue
	}
	return metav1.ConditionFalse
}

// moveStep records progress to the next step.
func (r *Reconciler) moveStep(ctx context.Context, u *v1alpha1.TalosUpgrade, from, to string) error {
	if err := r.casMaintenance(ctx, u, func(c *v1alpha1.TalosUpgrade) error {
		cr, err := requireRun(c)
		if err != nil {
			return err
		}
		if cr.Step != from {
			return errStaleStatusWrite
		}
		cr.Step = to
		cr.Message = "step " + to
		return nil
	}); err != nil {
		return err
	}
	return errStepDone
}

// haltChecks runs before journaling a send: the storage baseline and the
// placement on the target. The same checks run again at the send edge.
func (r *Reconciler) haltChecks(ctx context.Context, u *v1alpha1.TalosUpgrade, plan *v1alpha1.TalosMaintenancePlan) error {
	if _, err := r.checkStorage(ctx, plan, maintenanceRun(u)); err != nil {
		if errors.Is(err, errMaintenanceHalt) {
			return err
		}
		return waitf("%s", err.Error())
	}
	if err := r.checkPlacement(ctx, plan); err != nil {
		if errors.Is(err, errMaintenanceHalt) {
			return err
		}
		return waitf("%s", err.Error())
	}
	return nil
}

func (r *Reconciler) stepCordon(ctx context.Context, u *v1alpha1.TalosUpgrade, mc *maintCtx) error {
	run := maintenanceRun(u)
	if maintenance.OwnedCordonOutstanding(run) {
		return r.moveStep(ctx, u, talos.StepCordon, talos.StepDrain)
	}
	if err := r.haltChecks(ctx, u, mc.plan); err != nil {
		return err
	}
	n, err := r.getPlannedNode(ctx, mc.plan)
	if err != nil {
		return fmt.Errorf("%w: %w", errMaintenanceHalt, err)
	}
	if n.Spec.Unschedulable || n.Annotations[maintenanceMarker] != "" {
		return r.abortRun(ctx, u, fmt.Sprintf("node %s was cordoned outside the run", n.Name))
	}
	out, err := r.sendIntent(ctx, u, mc, r.cordonSend(mc.plan, n, markerValue(u.UID, run.Epoch)))
	if err != nil {
		return err
	}
	return r.afterSend(ctx, u, out, talos.StepCordon, talos.StepDrain)
}

func (r *Reconciler) afterSend(ctx context.Context, u *v1alpha1.TalosUpgrade, out sendOutcome, from, to string) error {
	switch out.state {
	case v1alpha1.TalosIntentObserved:
		if to == "" {
			return errStepDone
		}
		return r.moveStep(ctx, u, from, to)
	case v1alpha1.TalosIntentNotSent:
		switch {
		case errors.Is(out.recheckErr, errMaintenanceHalt):
			return fmt.Errorf("%w: %s", errMaintenanceHalt, out.msg)
		case errors.Is(out.recheckErr, errSendStale):
			return waitf("%s", out.msg)
		}
		return r.abortRun(ctx, u, out.msg)
	default:
		return r.holdRun(ctx, u, v1alpha1.TalosMaintenanceHeldUnknown, out.msg)
	}
}

func (r *Reconciler) checkOwnedCordon(ctx context.Context, u *v1alpha1.TalosUpgrade, plan *v1alpha1.TalosMaintenancePlan) (*corev1.Node, error) {
	n, err := r.getPlannedNode(ctx, plan)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", errMaintenanceHalt, err)
	}
	if !n.Spec.Unschedulable || n.Annotations[maintenanceMarker] != markerValue(u.UID, maintenanceRun(u).Epoch) {
		return nil, fmt.Errorf("%w: the run's cordon on node %s changed outside the run", errMaintenanceHalt, n.Name)
	}
	return n, nil
}

func (r *Reconciler) stepDrain(ctx context.Context, u *v1alpha1.TalosUpgrade, mc *maintCtx) error {
	run := maintenanceRun(u)
	if err := r.checkReplacements(ctx, mc.plan, run); err != nil {
		if errors.Is(err, errMaintenanceHalt) {
			return err
		}
		return waitf("%s", err.Error())
	}
	for _, p := range mc.plan.Pinned {
		if maintenance.ObservedEviction(run, p.UID) {
			continue
		}
		pod, gone, err := r.getPinnedPod(ctx, p)
		if err != nil {
			return err
		}
		if gone {
			continue
		}
		if err := r.haltChecks(ctx, u, mc.plan); err != nil {
			return err
		}
		if err := r.evictionReady(ctx, u, mc.plan, p, pod); err != nil {
			if errors.Is(err, errMaintenanceHalt) {
				return err
			}
			return waitf("%s", err.Error())
		}
		baseline, err := r.replacementBaseline(ctx, p)
		if err != nil {
			if errors.Is(err, errSendStale) {
				return waitf("%s", err.Error())
			}
			return err
		}
		out, err := r.sendIntent(ctx, u, mc, r.evictSend(u, mc.plan, p, pod, baseline))
		if err != nil {
			return err
		}
		return r.afterSend(ctx, u, out, talos.StepDrain, "")
	}
	return r.moveStep(ctx, u, talos.StepDrain, talos.StepSafeToUncordon)
}

// evictionReady checks one pinned Pod's eviction preconditions: the run's
// cordon, the Pod's identity, owner, and Node, exactly the planned
// PodDisruptionBudget allowing a disruption, a Ready replica on another node,
// and a replacement for every earlier eviction.
func (r *Reconciler) evictionReady(ctx context.Context, u *v1alpha1.TalosUpgrade, plan *v1alpha1.TalosMaintenancePlan,
	p v1alpha1.TalosMaintenancePinnedPod, pod *corev1.Pod) error {
	if _, err := r.checkOwnedCordon(ctx, u, plan); err != nil {
		return err
	}
	if pod.UID != p.UID || pod.Spec.NodeName != plan.KubeNodeName {
		return fmt.Errorf("%w: pinned Pod %s/%s is no longer the planned Pod on %s", errMaintenanceHalt, p.Namespace, p.Name, plan.KubeNodeName)
	}
	owner := controllerOf(pod)
	if owner == nil {
		return fmt.Errorf("%w: pinned Pod %s/%s lost its controller", errMaintenanceHalt, p.Namespace, p.Name)
	}
	kind, _, uid, _, err := r.workloadOwner(ctx, pod, owner)
	if err != nil {
		return err
	}
	if kind != p.OwnerKind || uid != p.OwnerUID {
		return fmt.Errorf("%w: pinned Pod %s/%s changed owner", errMaintenanceHalt, p.Namespace, p.Name)
	}
	refs, live, err := r.matchingPDBs(ctx, pod)
	if err != nil {
		return fmt.Errorf("%w: %w", errMaintenanceHalt, err)
	}
	if len(refs) > 1 || !samePDBs(refs, p.PDBs) {
		return fmt.Errorf("%w: PodDisruptionBudgets of %s/%s changed since the plan", errMaintenanceHalt, p.Namespace, p.Name)
	}
	for _, b := range live {
		if b.Status.ObservedGeneration < b.Generation || b.Status.DisruptionsAllowed < 1 {
			return fmt.Errorf("%w: PodDisruptionBudget %s/%s allows no disruption", errSendStale, b.Namespace, b.Name)
		}
	}
	survivors, err := r.countSurvivors(ctx, p.Namespace, p.OwnerUID, plan.KubeNodeName)
	if err != nil {
		return err
	}
	if survivors < 1 {
		return fmt.Errorf("%w: %s %s/%s has no Ready replica on another node", errSendStale, p.OwnerKind, p.Namespace, p.OwnerName)
	}
	return r.checkReplacements(ctx, plan, maintenanceRun(u))
}

func samePDBs(a, b []v1alpha1.TalosMaintenancePDBRef) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

func (r *Reconciler) stepSafeToUncordon(ctx context.Context, u *v1alpha1.TalosUpgrade, mc *maintCtx) error {
	if err := r.checkReplacements(ctx, mc.plan, maintenanceRun(u)); err != nil {
		if errors.Is(err, errMaintenanceHalt) {
			return err
		}
		return waitf("%s", err.Error())
	}
	if err := r.haltChecks(ctx, u, mc.plan); err != nil {
		return err
	}
	if _, err := r.checkSameBoot(ctx, mc.plan); err != nil {
		if errors.Is(err, errMaintenanceHalt) {
			return err
		}
		return waitf("safe to uncordon: %s", err.Error())
	}
	if _, err := r.checkOwnedCordon(ctx, u, mc.plan); err != nil {
		return err
	}
	return r.moveStep(ctx, u, talos.StepSafeToUncordon, talos.StepUncordon)
}

func (r *Reconciler) stepUncordon(ctx context.Context, u *v1alpha1.TalosUpgrade, mc *maintCtx) error {
	run := maintenanceRun(u)
	if !maintenance.OwnedCordonOutstanding(run) {
		return r.moveStep(ctx, u, talos.StepUncordon, talos.StepRestored)
	}
	if err := r.haltChecks(ctx, u, mc.plan); err != nil {
		return err
	}
	n, err := r.checkOwnedCordon(ctx, u, mc.plan)
	if err != nil {
		return err
	}
	out, err := r.sendIntent(ctx, u, mc, r.uncordonSend(mc.plan, n, markerValue(u.UID, run.Epoch)))
	if err != nil {
		return err
	}
	return r.afterSend(ctx, u, out, talos.StepUncordon, talos.StepRestored)
}

func (r *Reconciler) stepRestored(ctx context.Context, u *v1alpha1.TalosUpgrade, mc *maintCtx) error {
	if err := r.checkRestored(ctx, mc.plan, maintenanceRun(u)); err != nil {
		if errors.Is(err, errMaintenanceHalt) {
			return err
		}
		return waitf("restored: %s", err.Error())
	}
	cp, _ := mc.proc.Checkpoint(talos.CheckpointFinal)
	if err := r.acknowledge(ctx, CheckpointBinding{
		UpgradeUID: u.UID, Epoch: maintenanceRun(u).Epoch, PlanDigest: u.Status.ApprovedPlanDigest,
		Checkpoint: cp.Name, Facts: cp.Facts, Now: r.now(),
	}); err != nil {
		return waitf("%s", err.Error())
	}
	return r.moveStep(ctx, u, talos.StepRestored, talos.StepRetire)
}

// stepAbort is the known-unsent abort: uncordon only the run's own cordon,
// with the same send-edge predicates as a normal uncordon (same boot,
// storage, placement), then the Restored predicate and checkpoint recovery,
// then retirement. A changed boot, storage baseline, or placement holds the
// run instead.
func (r *Reconciler) stepAbort(ctx context.Context, u *v1alpha1.TalosUpgrade, mc *maintCtx) error {
	run := maintenanceRun(u)
	if maintenance.OwnedCordonOutstanding(run) {
		if err := r.haltChecks(ctx, u, mc.plan); err != nil {
			return err
		}
		if _, err := r.checkSameBoot(ctx, mc.plan); err != nil {
			if errors.Is(err, errMaintenanceHalt) {
				return err
			}
			return waitf("abort: %s", err.Error())
		}
		n, err := r.checkOwnedCordon(ctx, u, mc.plan)
		if err != nil {
			return err
		}
		out, err := r.sendIntent(ctx, u, mc, r.uncordonSend(mc.plan, n, markerValue(u.UID, run.Epoch)))
		if err != nil {
			return err
		}
		switch out.state {
		case v1alpha1.TalosIntentObserved:
			return errStepDone
		case v1alpha1.TalosIntentNotSent:
			if errors.Is(out.recheckErr, errSendStale) {
				return waitf("%s", out.msg)
			}
			return r.holdRun(ctx, u, v1alpha1.TalosMaintenanceHeldDirty, "abort could not uncordon: "+out.msg)
		default:
			return r.holdRun(ctx, u, v1alpha1.TalosMaintenanceHeldUnknown, out.msg)
		}
	}
	if err := r.checkRestored(ctx, mc.plan, run); err != nil {
		if errors.Is(err, errMaintenanceHalt) {
			return err
		}
		return waitf("abort recovery: %s", err.Error())
	}
	cp, _ := mc.proc.Checkpoint(talos.CheckpointRecovery)
	if err := r.acknowledge(ctx, CheckpointBinding{
		UpgradeUID: u.UID, Epoch: run.Epoch, PlanDigest: u.Status.ApprovedPlanDigest,
		Checkpoint: cp.Name, Facts: cp.Facts, Now: r.now(),
	}); err != nil {
		return waitf("%s", err.Error())
	}
	return r.retireRun(ctx, u)
}

type maintCtx struct {
	proc talos.MaintenanceProcedure
	plan *v1alpha1.TalosMaintenancePlan
	auth *authorizedContext
}

func podKey(p v1alpha1.TalosMaintenancePinnedPod) types.NamespacedName {
	return types.NamespacedName{Namespace: p.Namespace, Name: p.Name}
}
