package upgrade

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"

	"github.com/axolotlcloud/jita/api/v1alpha1"
	"github.com/axolotlcloud/jita/pkg/provider/talos"
)

// errNodeMaintenanceStop stops a NodeMaintenance run Failed at its current
// step with no further writes and no automatic inverse.
var errNodeMaintenanceStop = errors.New("node maintenance stopped")

// errNodeMaintenanceBounce sends a run from Dispatch back to Drain: an
// evictable Pod landed on the cordoned node after the drain.
var errNodeMaintenanceBounce = errors.New("an evictable Pod landed on the node after the drain")

const (
	// safeToUncordonTimeout bounds the wait for SafeToUncordon after the boot
	// proof.
	safeToUncordonTimeout = 10 * time.Minute
	// maxDispatchBounces bounds persisted Dispatch -> Drain round trips.
	maxDispatchBounces = 3
	// maxNodePatchAttempts bounds re-reads after a cordon or uncordon patch
	// lost a race.
	maxNodePatchAttempts = 5
)

func stopf(format string, args ...any) error {
	return fmt.Errorf("%w: %s", errNodeMaintenanceStop, fmt.Sprintf(format, args...))
}

type nmStopError struct {
	reason   string
	recovery string
}

func (e *nmStopError) Error() string { return errNodeMaintenanceStop.Error() + ": " + e.reason }
func (e *nmStopError) Unwrap() error { return errNodeMaintenanceStop }

func stopWithRecovery(recovery, format string, args ...any) error {
	return &nmStopError{reason: fmt.Sprintf(format, args...), recovery: recovery}
}

// stepCallContext bounds an in-flight call by the earliest of callCap (if > 0),
// stepDeadline (if non-zero), and grantExpiresAt (if non-zero) on r.now().
func (r *Reconciler) stepCallContext(parent context.Context, callCap time.Duration, stepDeadline, grantExpiresAt time.Time) (context.Context, context.CancelFunc, error) {
	now := r.now()
	if !grantExpiresAt.IsZero() && !now.Before(grantExpiresAt) {
		return nil, nil, fmt.Errorf("%w: AccessRequest grant expired", errRequestCancelled)
	}
	d := callCap
	if !grantExpiresAt.IsZero() {
		if rem := grantExpiresAt.Sub(now); d <= 0 || rem < d {
			d = rem
		}
	}
	if !stepDeadline.IsZero() {
		rem := stepDeadline.Sub(now)
		if rem <= 0 {
			return nil, nil, context.DeadlineExceeded
		}
		if d <= 0 || rem < d {
			d = rem
		}
	}
	if d <= 0 {
		return parent, func() {}, nil
	}
	c, cancel := context.WithTimeout(parent, d)
	return c, cancel, nil
}

// nmNode returns the run's node status, creating it on first use.
func nmNode(u *v1alpha1.TalosUpgrade) *v1alpha1.TalosNodeMaintenanceNodeStatus {
	if u.Status.NodeMaintenance == nil {
		u.Status.NodeMaintenance = &v1alpha1.TalosNodeMaintenanceStatus{}
	}
	nm := u.Status.NodeMaintenance
	if len(nm.Nodes) != len(u.Spec.Nodes) {
		nm.Nodes = make([]v1alpha1.TalosNodeMaintenanceNodeStatus, len(u.Spec.Nodes))
		for i, n := range u.Spec.Nodes {
			nm.Nodes[i] = v1alpha1.TalosNodeMaintenanceNodeStatus{Name: n, Step: v1alpha1.TalosNodeMaintenanceStepPending}
		}
	}
	return &nm.Nodes[0]
}

// persistBoundedStepStatus persists a mutated u.Status under the earlier of
// stepDeadline and grantExpiresAt. On failure it restores prevStatus and
// prevRV (keeping status and resourceVersion paired) so nmStopped formats
// recovery against the last committed step, except for stale/terminal/replaced
// conflicts which already loaded the newer status and resourceVersion and must
// never be downgraded into a deadline stop.
func (r *Reconciler) persistBoundedStepStatus(ctx context.Context, u *v1alpha1.TalosUpgrade, prevStatus v1alpha1.TalosUpgradeStatus, stepDeadline, grantExpiresAt time.Time, timeoutMsg string) error {
	prevRV := u.ResourceVersion
	wctx, cancel, err := r.stepCallContext(ctx, 0, stepDeadline, grantExpiresAt)
	if err != nil {
		u.Status = prevStatus
		u.ResourceVersion = prevRV
		return r.classifyStepErr(ctx, nil, stepDeadline, grantExpiresAt, err, timeoutMsg)
	}
	err = r.persistStatusBounded(wctx, u)
	wTimedOut := errors.Is(wctx.Err(), context.DeadlineExceeded)
	cancel()
	if err == nil {
		return nil
	}
	if errors.Is(err, errStaleStatusWrite) || errors.Is(err, errAlreadyTerminal) || errors.Is(err, errUpgradeReplaced) {
		return err
	}
	u.Status = prevStatus
	u.ResourceVersion = prevRV
	if ctx.Err() != nil {
		return ctx.Err()
	}
	if !grantExpiresAt.IsZero() && !r.now().Before(grantExpiresAt) && (errors.Is(err, context.DeadlineExceeded) || wTimedOut) {
		return fmt.Errorf("%w: AccessRequest grant expired: %w", errRequestCancelled, err)
	}
	if !stepDeadline.IsZero() && (errors.Is(err, context.DeadlineExceeded) || wTimedOut || !r.now().Before(stepDeadline)) {
		if timeoutMsg == "" {
			timeoutMsg = "step deadline exceeded"
		}
		return stopf("%s: %v", timeoutMsg, err)
	}
	return err
}

// setStepBounded moves the run to step and persists it within stepDeadline and
// grantExpiresAt. When nextTimeout > 0, it persists StepDeadline = now + nextTimeout;
// otherwise it clears StepDeadline.
func (r *Reconciler) setStepBounded(ctx context.Context, u *v1alpha1.TalosUpgrade, stepDeadline, grantExpiresAt time.Time, step v1alpha1.TalosNodeMaintenanceStep, nextTimeout time.Duration, msg, timeoutMsg string, mutate func(*v1alpha1.TalosNodeMaintenanceNodeStatus)) error {
	prev := *u.Status.DeepCopy()
	st := nmNode(u)
	if mutate != nil {
		mutate(st)
	}
	now := metav1.NewTime(r.now())
	st.Step = step
	st.StepStartedAt = &now
	if nextTimeout > 0 {
		dl := metav1.NewTime(now.Add(nextTimeout))
		st.StepDeadline = &dl
	} else {
		st.StepDeadline = nil
	}
	st.Message = truncateNodeMessage(msg)
	u.Status.CurrentNode = st.Name
	u.Status.Message = truncateMessage(fmt.Sprintf("node %s: %s: %s", st.Name, step, msg))
	return r.persistBoundedStepStatus(ctx, u, prev, stepDeadline, grantExpiresAt, timeoutMsg)
}

func nmStepTimeout(cfg *talos.NodeMaintenanceConfig, step v1alpha1.TalosNodeMaintenanceStep) time.Duration {
	switch step {
	case v1alpha1.TalosNodeMaintenanceStepMigrateVMIs:
		return cfg.EffectiveMigrationTimeout()
	case v1alpha1.TalosNodeMaintenanceStepDrain:
		return cfg.EffectiveDrainTimeout()
	case v1alpha1.TalosNodeMaintenanceStepWindow:
		return cfg.EffectiveWindowTimeout()
	case v1alpha1.TalosNodeMaintenanceStepSafeToUncordon:
		return safeToUncordonTimeout
	case v1alpha1.TalosNodeMaintenanceStepRestored:
		return cfg.EffectiveRestoreTimeout()
	default:
		return 0
	}
}

func nmStepTimeoutMessage(step v1alpha1.TalosNodeMaintenanceStep) string {
	return fmt.Sprintf("%s timed out", step)
}

// persistedStepDeadline returns the step deadline persisted on a resumed
// Running NodeMaintenance object before live authorization has loaded the
// grant config.
func (r *Reconciler) persistedStepDeadline(u *v1alpha1.TalosUpgrade) (time.Time, string) {
	if !isNodeMaintenance(u) || u.Status.Phase != v1alpha1.TalosUpgradePhaseRunning ||
		u.Status.NodeMaintenance == nil || len(u.Status.NodeMaintenance.Nodes) == 0 {
		return time.Time{}, ""
	}
	st := &u.Status.NodeMaintenance.Nodes[0]
	if st.StepDeadline != nil {
		return st.StepDeadline.Time, nmStepTimeoutMessage(st.Step)
	}
	if st.Step == v1alpha1.TalosNodeMaintenanceStepSafeToUncordon && st.StepStartedAt != nil {
		return st.StepStartedAt.Add(safeToUncordonTimeout), nmStepTimeoutMessage(st.Step)
	}
	return time.Time{}, ""
}

// nmActiveStepDeadline computes the active step deadline once the grant's
// NodeMaintenanceConfig is known, falling back to StepStartedAt + step timeout
// if StepDeadline was not persisted.
func (r *Reconciler) nmActiveStepDeadline(u *v1alpha1.TalosUpgrade, cfg *talos.NodeMaintenanceConfig) (time.Time, string) {
	if d, msg := r.persistedStepDeadline(u); !d.IsZero() {
		return d, msg
	}
	if !isNodeMaintenance(u) || u.Status.Phase != v1alpha1.TalosUpgradePhaseRunning ||
		u.Status.NodeMaintenance == nil || len(u.Status.NodeMaintenance.Nodes) == 0 || cfg == nil {
		return time.Time{}, ""
	}
	st := &u.Status.NodeMaintenance.Nodes[0]
	timeout := nmStepTimeout(cfg, st.Step)
	if timeout <= 0 || st.StepStartedAt == nil {
		return time.Time{}, ""
	}
	if st.Step == v1alpha1.TalosNodeMaintenanceStepMigrateVMIs {
		return r.activeMigrationDeadline(st, timeout), nmStepTimeoutMessage(st.Step)
	}
	return st.StepStartedAt.Add(timeout), nmStepTimeoutMessage(st.Step)
}

// noteStepBounded updates the current step's message within stepDeadline and
// grantExpiresAt, persisting only a change.
func (r *Reconciler) noteStepBounded(ctx context.Context, u *v1alpha1.TalosUpgrade, stepDeadline, grantExpiresAt time.Time, msg, timeoutMsg string) error {
	st := nmNode(u)
	msg = truncateNodeMessage(msg)
	if st.Message == msg {
		return nil
	}
	prev := *u.Status.DeepCopy()
	st.Message = msg
	u.Status.Message = truncateMessage(fmt.Sprintf("node %s: %s: %s", st.Name, st.Step, msg))
	return r.persistBoundedStepStatus(ctx, u, prev, stepDeadline, grantExpiresAt, timeoutMsg)
}

// persistStepProgressBounded persists changes to st (such as st.Migration or
// st.MigrateVMIs) and updates the step message without resetting StepStartedAt,
// bounded by stepDeadline and grantExpiresAt.
func (r *Reconciler) persistStepProgressBounded(ctx context.Context, u *v1alpha1.TalosUpgrade, stepDeadline, grantExpiresAt time.Time, msg, timeoutMsg string, mutate func(*v1alpha1.TalosNodeMaintenanceNodeStatus)) error {
	prev := *u.Status.DeepCopy()
	st := nmNode(u)
	if mutate != nil {
		mutate(st)
	}
	st.Message = truncateNodeMessage(msg)
	u.Status.Message = truncateMessage(fmt.Sprintf("node %s: %s: %s", st.Name, st.Step, msg))
	return r.persistBoundedStepStatus(ctx, u, prev, stepDeadline, grantExpiresAt, timeoutMsg)
}

// classifyStepErr distinguishes parent cancellation, grant expiry, and step
// deadline expiration when a step-bounded call returns an error.
func (r *Reconciler) classifyStepErr(parent, stepCtx context.Context, deadline, grantExpiresAt time.Time, err error, timeoutMsg string) error {
	if err == nil {
		return nil
	}
	if errors.Is(err, errStaleStatusWrite) || errors.Is(err, errAlreadyTerminal) || errors.Is(err, errUpgradeReplaced) {
		return err
	}
	if parent.Err() != nil {
		return parent.Err()
	}
	if errors.Is(err, errRequestCancelled) || errors.Is(err, errNodeMaintenanceStop) {
		return err
	}
	if !grantExpiresAt.IsZero() && !r.now().Before(grantExpiresAt) && (errors.Is(err, context.DeadlineExceeded) || (stepCtx != nil && errors.Is(stepCtx.Err(), context.DeadlineExceeded))) {
		return fmt.Errorf("%w: AccessRequest grant expired: %w", errRequestCancelled, err)
	}
	if errors.Is(err, context.DeadlineExceeded) || (stepCtx != nil && errors.Is(stepCtx.Err(), context.DeadlineExceeded)) || (!deadline.IsZero() && !r.now().Before(deadline)) {
		return stopf("%s: %v", timeoutMsg, err)
	}
	return err
}

func truncateNodeMessage(msg string) string {
	if len(msg) <= 1024 {
		return msg
	}
	return msg[:1021] + "..."
}

func (r *Reconciler) stepDeadline(st *v1alpha1.TalosNodeMaintenanceNodeStatus, d time.Duration) time.Time {
	if st.StepStartedAt == nil {
		return r.now().Add(d)
	}
	return st.StepStartedAt.Add(d)
}

// sleepStep waits one poll interval, never past deadline or the grant.
func (r *Reconciler) sleepStep(ctx context.Context, deadline, grantExpiresAt time.Time) error {
	now := r.now()
	wait := r.pollInterval()
	if d := deadline.Sub(now); d < wait {
		wait = d
	}
	if d := grantExpiresAt.Sub(now); d <= 0 {
		return fmt.Errorf("%w: AccessRequest grant expired", errRequestCancelled)
	} else if d < wait {
		wait = d
	}
	if wait <= 0 {
		return nil
	}
	t := time.NewTimer(wait)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}

// executeNodeMaintenance runs a NodeMaintenance on its one node: preflight,
// migrate VMIs, cordon, drain, Window, the fenced Talos dispatch, SafeToUncordon,
// uncordon, and Restored. Each step re-derives its progress from live state,
// so a resumed run continues at its persisted step. A stop leaves the cluster
// as it is.
func (r *Reconciler) executeNodeMaintenance(ctx context.Context, u *v1alpha1.TalosUpgrade, auth *authorizedContext) error {
	spec := u.Spec.NodeMaintenance
	if spec == nil || len(u.Spec.Nodes) != 1 || len(u.Status.Nodes) != 1 {
		return fmt.Errorf("%w: NodeMaintenance requires spec.nodeMaintenance and exactly one node", errValidationFailed)
	}
	if auth.cfg.NodeMaintenance == nil || auth.cfg.Maintenance == nil {
		return fmt.Errorf("%w: grant has no config.nodeMaintenance or config.maintenance", errValidationFailed)
	}
	for {
		if err := ctx.Err(); err != nil {
			return r.nmStopped(ctx, u, err)
		}
		st := nmNode(u)
		var err error
		switch st.Step {
		case v1alpha1.TalosNodeMaintenanceStepPending, v1alpha1.TalosNodeMaintenanceStepPreflight:
			err = r.nmPreflight(ctx, u, auth)
		case v1alpha1.TalosNodeMaintenanceStepMigrateVMIs:
			err = r.nmMigrateVMIs(ctx, u, auth)
		case v1alpha1.TalosNodeMaintenanceStepCordon:
			err = r.nmCordon(ctx, u, auth)
		case v1alpha1.TalosNodeMaintenanceStepDrain:
			err = r.nmDrain(ctx, u, auth)
		case v1alpha1.TalosNodeMaintenanceStepWindow:
			err = r.nmWaitPredicate(ctx, u, auth, v1alpha1.TalosMaintenanceWindow, auth.cfg.NodeMaintenance.EffectiveWindowTimeout(), v1alpha1.TalosNodeMaintenanceStepDispatch)
		case v1alpha1.TalosNodeMaintenanceStepDispatch:
			err = r.nmDispatch(ctx, u, auth)
			if errors.Is(err, errNodeMaintenanceBounce) {
				nextBounces := st.DispatchBounces + 1
				if nextBounces > maxDispatchBounces {
					err = stopf("%v %d times before dispatch", err, nextBounces)
					break
				}
				err = r.setStepBounded(ctx, u, time.Time{}, auth.expiresAt, v1alpha1.TalosNodeMaintenanceStepDrain, auth.cfg.NodeMaintenance.EffectiveDrainTimeout(), "draining again: "+err.Error(), "", func(s *v1alpha1.TalosNodeMaintenanceNodeStatus) {
					s.DispatchBounces = nextBounces
				})
			}
		case v1alpha1.TalosNodeMaintenanceStepSafeToUncordon:
			err = r.nmWaitPredicate(ctx, u, auth, v1alpha1.TalosMaintenanceSafeToUncordon, safeToUncordonTimeout, v1alpha1.TalosNodeMaintenanceStepUncordon)
		case v1alpha1.TalosNodeMaintenanceStepUncordon:
			err = r.nmUncordon(ctx, u, auth)
		case v1alpha1.TalosNodeMaintenanceStepRestored:
			err = r.nmWaitPredicate(ctx, u, auth, v1alpha1.TalosMaintenanceRestored, auth.cfg.NodeMaintenance.EffectiveRestoreTimeout(), v1alpha1.TalosNodeMaintenanceStepDone)
		case v1alpha1.TalosNodeMaintenanceStepDone:
			u.Status.CurrentNode = ""
			u.Status.Message = fmt.Sprintf("maintained node %s (%s): drained, %s, verified, uncordoned, and restored",
				st.Name, spec.Action, map[v1alpha1.TalosNodeMaintenanceAction]string{
					v1alpha1.TalosNodeMaintenanceReboot:    "rebooted",
					v1alpha1.TalosNodeMaintenanceUpgradeOS: "upgraded to " + u.Status.TargetVersion,
				}[spec.Action])
			return nil
		default:
			err = stopf("unknown step %q", st.Step)
		}
		if err != nil {
			return r.nmStopped(ctx, u, err)
		}
	}
}

// nmStopped records why a step stopped and what the stop left behind (plan
// r2's stop table). Errors the reconcile loop retries pass through unchanged.
func (r *Reconciler) nmStopped(ctx context.Context, u *v1alpha1.TalosUpgrade, err error) error {
	for _, retry := range []error{errStatusPersist, errStaleStatusWrite, errAwaitingValidation, errAnotherUpgradeActive, errAlreadyTerminal, errUpgradeReplaced} {
		if errors.Is(err, retry) {
			return err
		}
	}
	st := nmNode(u)
	recovery := stopRecovery(st.Step)
	var se *nmStopError
	if errors.As(err, &se) && se.recovery != "" {
		recovery = se.recovery
	}
	reason := strings.TrimPrefix(err.Error(), errNodeMaintenanceStop.Error()+": ")
	// Put recovery guidance first so the 512-byte status summary limit can't
	// truncate what was left behind.
	msg := fmt.Sprintf("stopped at step %s: %s; reason: %s", st.Step, recovery, reason)
	if ctx.Err() != nil || errors.Is(err, errRequestCancelled) || errors.Is(err, context.Canceled) {
		// Revocation or expiry ends the run Cancelled; a shutdown leaves it
		// for the next leader. Either way this stop writes nothing.
		return fmt.Errorf("stopped at step %s: %s; %w", st.Step, recovery, err)
	}
	st.Message = truncateNodeMessage(msg)
	return r.persistFailure(ctx, u, errors.New(msg))
}

// formatNodeMaintenanceTerminal wraps a terminal reason with the step's
// recovery guidance so every NodeMaintenance terminal path leads with what was
// left behind. If msg already starts with "stopped at step ", it is returned
// unchanged.
func formatNodeMaintenanceTerminal(u *v1alpha1.TalosUpgrade, msg string) string {
	if !isNodeMaintenance(u) || !nodeMaintenanceStarted(u) {
		return msg
	}
	if strings.HasPrefix(msg, "stopped at step ") {
		return msg
	}
	step := v1alpha1.TalosNodeMaintenanceStepPending
	if nm := u.Status.NodeMaintenance; nm != nil && len(nm.Nodes) > 0 {
		step = nm.Nodes[0].Step
	}
	return fmt.Sprintf("stopped at step %s: %s; reason: %s", step, stopRecovery(step), msg)
}

// stopRecovery says what a stop at step left behind (plan r2, stop table).
func stopRecovery(step v1alpha1.TalosNodeMaintenanceStep) string {
	switch step {
	case v1alpha1.TalosNodeMaintenanceStepPending, v1alpha1.TalosNodeMaintenanceStepPreflight:
		return "nothing was changed"
	case v1alpha1.TalosNodeMaintenanceStepMigrateVMIs:
		return "the node is still uncordoned; inspect the VirtualMachineInstanceMigration"
	case v1alpha1.TalosNodeMaintenanceStepCordon:
		return fmt.Sprintf("the node may be cordoned with this run's marker, not drained or rebooted; verify the node, uncordon it by hand if still cordoned, and then remove this run's annotation %s if present to unlock other disruptions", v1alpha1.TalosMaintenanceCordonAnnotation)
	case v1alpha1.TalosNodeMaintenanceStepDrain:
		return fmt.Sprintf("the node may be cordoned and partly drained, not rebooted; verify the node, uncordon it by hand if still cordoned, and then remove this run's annotation %s if present to unlock other disruptions", v1alpha1.TalosMaintenanceCordonAnnotation)
	case v1alpha1.TalosNodeMaintenanceStepWindow:
		return fmt.Sprintf("the node may be cordoned and drained, not rebooted; verify its actual cordon state, uncordon it by hand if still cordoned, and then remove this run's annotation %s if present to unlock other disruptions", v1alpha1.TalosMaintenanceCordonAnnotation)
	case v1alpha1.TalosNodeMaintenanceStepDispatch:
		return fmt.Sprintf("the node may be cordoned; if the dispatch fence is held, approve a ClearFence first (or follow the runbook's out-of-band node-not-returning procedure if the node does not return), then verify the node, uncordon it by hand if still cordoned, and remove this run's annotation %s if present", v1alpha1.TalosMaintenanceCordonAnnotation)
	case v1alpha1.TalosNodeMaintenanceStepSafeToUncordon:
		return fmt.Sprintf("the node rebooted and may still be cordoned; verify its health, uncordon it by hand if still cordoned, and then remove this run's annotation %s if present to unlock other disruptions", v1alpha1.TalosMaintenanceCordonAnnotation)
	case v1alpha1.TalosNodeMaintenanceStepUncordon:
		return fmt.Sprintf("the node rebooted and may still be cordoned; verify its health, uncordon it by hand if still cordoned, and then remove this run's annotation %s if present to unlock other disruptions", v1alpha1.TalosMaintenanceCordonAnnotation)
	case v1alpha1.TalosNodeMaintenanceStepRestored:
		return "the node is uncordoned and its cordon marker is cleared, but recovery is unverified; stop the maintenance pass and do not start another disruption until the failing health gates recover"
	}
	return "inspect the node"
}

// nmPreflight is step 1. It writes nothing outside this object's status.
func (r *Reconciler) nmPreflight(ctx context.Context, u *v1alpha1.TalosUpgrade, auth *authorizedContext) error {
	st := nmNode(u)
	if st.Step != v1alpha1.TalosNodeMaintenanceStepPreflight {
		if err := r.setStepBounded(ctx, u, time.Time{}, auth.expiresAt, v1alpha1.TalosNodeMaintenanceStepPreflight, 0, "running preflight checks", "", nil); err != nil {
			return err
		}
		st = nmNode(u)
	}
	stepCtx, cancelStep, err := r.stepCallContext(ctx, 0, time.Time{}, auth.expiresAt)
	if err != nil {
		return err
	}
	defer cancelStep()
	cfg := auth.cfg.NodeMaintenance
	spec := u.Spec.NodeMaintenance
	if rem, want := auth.expiresAt.Sub(r.now()), cfg.EffectiveMinGrantRemaining(); rem < want {
		return stopf("%s of the grant is left, less than minGrantRemaining %s", rem.Truncate(time.Second), want)
	}
	if err := r.checkNodeMaintenanceAdmission(stepCtx); err != nil {
		if err = r.classifyDeadlineErr(u, auth.expiresAt, err); errors.Is(err, errRequestCancelled) {
			return err
		}
		return stopf("%v", err)
	}
	if err := r.checkMutualExclusion(stepCtx, u); err != nil {
		return r.classifyDeadlineErr(u, auth.expiresAt, err)
	}

	nodeName := u.Spec.Nodes[0]
	endpoint, err := resolvePinnedNodeEndpoint(u, 0, auth, nodeName)
	if err != nil {
		return err
	}
	proof, err := r.readNodeBootProof(stepCtx, u, auth, endpoint)
	if err != nil {
		if err = r.classifyDeadlineErr(u, auth.expiresAt, err); errors.Is(err, errRequestCancelled) {
			return err
		}
		return stopf("read boot proof of %s: %v", nodeName, err)
	}
	if proof.Identity == "" || proof.HardwareUUID == "" || proof.BootID == "" {
		return stopf("node %s (%s) reported an incomplete identity (identity %q, hardware UUID %q, boot ID %q)",
			nodeName, endpoint, proof.Identity, proof.HardwareUUID, proof.BootID)
	}

	var currentVer, targetVer talos.Semver
	if spec.Action == v1alpha1.TalosNodeMaintenanceUpgradeOS {
		targetVer, err = talos.ExtractInstallerImageVersion(spec.UpgradeOS.Image)
		if err != nil {
			return fmt.Errorf("%w: %w", errValidationFailed, err)
		}
		raw, err := r.readNodeVersion(stepCtx, u, auth, endpoint)
		if err != nil {
			if err = r.classifyDeadlineErr(u, auth.expiresAt, err); errors.Is(err, errRequestCancelled) {
				return err
			}
			return stopf("read Talos version of %s: %v", nodeName, err)
		}
		if currentVer, err = talos.ParseSemver(raw); err != nil {
			return stopf("parse Talos version %q of %s: %v", raw, nodeName, err)
		}
		if err := talos.ValidateVersionStep(currentVer, targetVer, auth.cfg.EffectiveMaxMinorStep(), auth.cfg.EffectiveMaxVersion()); err != nil {
			return stopf("%v", err)
		}
		if currentVer.Compare(targetVer) == 0 {
			return stopf("node %s already runs %s; NodeMaintenance refuses an UpgradeOS that would not reboot the drained node", nodeName, targetVer)
		}
		u.Status.CurrentVersion = currentVer.String()
		u.Status.TargetVersion = targetVer.String()
		u.Status.Nodes[0].FromVersion = currentVer.String()
		u.Status.Nodes[0].ToVersion = targetVer.String()
	}

	kn, all, err := r.kubeNodeForEndpoint(stepCtx, endpoint)
	if err != nil {
		if err = r.classifyDeadlineErr(u, auth.expiresAt, err); errors.Is(err, errRequestCancelled) {
			return err
		}
		return stopf("%v", err)
	}
	for i := range all {
		n := &all[i]
		if owner, ok := cordonMarker(n); ok {
			return stopf("Node %s carries the maintenance cordon marker of TalosUpgrade UID %q", n.Name, owner)
		}
		if n.Spec.Unschedulable {
			return stopf("Node %s is cordoned; NodeMaintenance starts only when every Node is schedulable", n.Name)
		}
	}
	if err := r.checkProviderOffNode(stepCtx, kn.Name); err != nil {
		return r.classifyDeadlineErr(u, auth.expiresAt, err)
	}
	plan, err := r.planDrain(stepCtx, kn.Name)
	if err != nil {
		return r.classifyDeadlineErr(u, auth.expiresAt, err)
	}
	if len(plan.refused) > 0 {
		return stopf("a drain of %s would be refused: %s", kn.Name, strings.Join(plan.refused, "; "))
	}
	vmis, err := r.vmisOnNode(stepCtx, kn.Name)
	if err != nil {
		return r.classifyDeadlineErr(u, auth.expiresAt, err)
	}
	vmiUIDs := make(map[talos.NamespacedName]types.UID, len(vmis))
	requiredVMIs := make([]v1alpha1.TalosNodeMaintenanceVMI, 0, len(vmis))
	for i := range vmis {
		key := talos.NamespacedName{Namespace: vmis[i].GetNamespace(), Name: vmis[i].GetName()}
		vmiUIDs[key] = vmis[i].GetUID()
		requiredVMIs = append(requiredVMIs, v1alpha1.TalosNodeMaintenanceVMI{
			Namespace: key.Namespace,
			Name:      key.Name,
			UID:       vmis[i].GetUID(),
		})
		if err := r.checkVMIMigratable(stepCtx, &vmis[i], cfg.AllowedVMIs); err != nil {
			if cErr := r.classifyDeadlineErr(u, auth.expiresAt, err); errors.Is(cErr, errRequestCancelled) {
				return cErr
			}
			return stopf("%v", err)
		}
	}
	for _, lp := range plan.launchers {
		uid, ok := vmiUIDs[lp.vmi]
		if !ok || (lp.vmiUID != "" && uid != lp.vmiUID) {
			return stopf("virt-launcher Pod %s runs on %s, but its VMI %s/%s is not reported on that node",
				lp.pod, kn.Name, lp.vmi.Namespace, lp.vmi.Name)
		}
	}

	var osImages []string
	if spec.Action == v1alpha1.TalosNodeMaintenanceUpgradeOS {
		osImages = osImagePair(kn.Status.NodeInfo.OSImage, currentVer, targetVer)
	}
	v, err := r.evaluateNodeMaintenancePredicate(stepCtx, u, auth, v1alpha1.TalosMaintenancePreDisruption, osImages, false)
	if err != nil {
		return r.classifyDeadlineErr(u, auth.expiresAt, err)
	}
	r.recordGate(st, v1alpha1.TalosMaintenancePreDisruption, v)
	if !v.passed {
		return stopf("PreDisruption did not pass: %s", v.detail)
	}

	msg := fmt.Sprintf("preflight passed for Kubernetes Node %s (%d Pods to drain, %d VMIs to migrate)", kn.Name, len(plan.evict)+len(plan.terminating), len(vmis))
	if len(v.attested) > 0 {
		msg += "; requester attests " + strings.Join(v.attested, ", ")
	}
	return r.setStepBounded(ctx, u, time.Time{}, auth.expiresAt, v1alpha1.TalosNodeMaintenanceStepMigrateVMIs, auth.cfg.NodeMaintenance.EffectiveMigrationTimeout(), msg, "", func(s *v1alpha1.TalosNodeMaintenanceNodeStatus) {
		s.KubeNodeName = kn.Name
		s.KubeNodeUID = kn.UID
		s.Marker = string(u.UID)
		if len(requiredVMIs) > 0 {
			s.MigrateVMIs = requiredVMIs
		} else {
			s.MigrateVMIs = nil
		}
		u.Status.Nodes[0].Endpoint = endpoint
		u.Status.Nodes[0].PreBootID = proof.BootID
		u.Status.Nodes[0].NodeIdentity = proof.Identity
		u.Status.Nodes[0].HardwareUUID = proof.HardwareUUID
	})
}

func findMigrateVMI(st *v1alpha1.TalosNodeMaintenanceNodeStatus, ns, name string) *v1alpha1.TalosNodeMaintenanceVMI {
	for i := range st.MigrateVMIs {
		if st.MigrateVMIs[i].Namespace == ns && st.MigrateVMIs[i].Name == name {
			return &st.MigrateVMIs[i]
		}
	}
	return nil
}

// ensureMigrateVMI ensures the VMI obligation is recorded in st.MigrateVMIs.
func ensureMigrateVMI(st *v1alpha1.TalosNodeMaintenanceNodeStatus, ns, name string, uid types.UID) *v1alpha1.TalosNodeMaintenanceVMI {
	if entry := findMigrateVMI(st, ns, name); entry != nil {
		if entry.UID == "" && uid != "" {
			entry.UID = uid
		}
		return entry
	}
	st.MigrateVMIs = append(st.MigrateVMIs, v1alpha1.TalosNodeMaintenanceVMI{
		Namespace: ns,
		Name:      name,
		UID:       uid,
	})
	return &st.MigrateVMIs[len(st.MigrateVMIs)-1]
}

// activeMigrationDeadline returns the persisted deadline for the current
// MigrateVMIs iteration: the active VMI's MigrationStartedAt + timeout if a
// VMI has an allocated, uncompleted migration budget, otherwise
// st.StepStartedAt + timeout.
func (r *Reconciler) activeMigrationDeadline(st *v1alpha1.TalosNodeMaintenanceNodeStatus, timeout time.Duration) time.Time {
	if st.Migration != nil {
		if entry := findMigrateVMI(st, st.Migration.Namespace, st.Migration.VMIName); entry != nil && entry.MigrationStartedAt != nil {
			return entry.MigrationStartedAt.Add(timeout)
		}
		return r.stepDeadline(st, timeout)
	}
	var earliest time.Time
	for i := range st.MigrateVMIs {
		e := &st.MigrateVMIs[i]
		if e.MigrationStartedAt != nil && e.MigratedAt == nil {
			d := e.MigrationStartedAt.Add(timeout)
			if earliest.IsZero() || d.Before(earliest) {
				earliest = d
			}
		}
	}
	if !earliest.IsZero() {
		return earliest
	}
	return r.stepDeadline(st, timeout)
}

type pendingVMIMigration struct {
	req       v1alpha1.TalosNodeMaintenanceVMI
	vmiUID    types.UID
	chosen    *unstructured.Unstructured
	succeeded int
	err       error
}

// activeLaunchersOnNode returns the names of any non-terminating virt-launcher
// Pods currently scheduled on nodeName.
func (r *Reconciler) activeLaunchersOnNode(ctx context.Context, nodeName string) ([]string, error) {
	pods, err := r.podsOnNode(ctx, nodeName)
	if err != nil {
		return nil, err
	}
	var out []string
	for i := range pods {
		p := &pods[i]
		if isMirrorPod(p) || podTerminal(p) || p.DeletionTimestamp != nil {
			continue
		}
		if ctrl := podController(p); ctrl != nil && ctrl.Kind == "VirtualMachineInstance" {
			out = append(out, p.Namespace+"/"+p.Name)
		}
	}
	slices.Sort(out)
	return out, nil
}

// verifyMigratedVMIs checks that every VMI observed at preflight or migrated by
// this run still exists with its bound UID and has a completed, healthy
// off-source migration owned by this run.
func (r *Reconciler) verifyMigratedVMIs(ctx context.Context, st *v1alpha1.TalosNodeMaintenanceNodeStatus, runMigs []unstructured.Unstructured) (*pendingVMIMigration, error) {
	required := make(map[talos.NamespacedName]v1alpha1.TalosNodeMaintenanceVMI, len(st.MigrateVMIs)+len(runMigs))
	for _, req := range st.MigrateVMIs {
		required[talos.NamespacedName{Namespace: req.Namespace, Name: req.Name}] = req
	}
	for i := range runMigs {
		key := talos.NamespacedName{Namespace: runMigs[i].GetNamespace(), Name: vmimVMIName(&runMigs[i])}
		if _, ok := required[key]; !ok {
			required[key] = v1alpha1.TalosNodeMaintenanceVMI{Namespace: key.Namespace, Name: key.Name}
		}
	}
	keys := make([]talos.NamespacedName, 0, len(required))
	for k := range required {
		keys = append(keys, k)
	}
	slices.SortFunc(keys, func(a, b talos.NamespacedName) int {
		return strings.Compare(a.Namespace+"/"+a.Name, b.Namespace+"/"+b.Name)
	})
	for _, k := range keys {
		req := required[k]
		v, err := r.getVMI(ctx, req.Namespace, req.Name)
		if err != nil {
			if apierrors.IsNotFound(err) {
				return nil, stopf("VMI %s/%s disappeared before migration completed", req.Namespace, req.Name)
			}
			return nil, err
		}
		if req.UID != "" && v.GetUID() != req.UID {
			return nil, stopf("VMI %s/%s was replaced (UID %s, preflight bound %s)", req.Namespace, req.Name, v.GetUID(), req.UID)
		}
		var succeeded []unstructured.Unstructured
		for i := range runMigs {
			if runMigs[i].GetNamespace() == req.Namespace && vmimVMIName(&runMigs[i]) == req.Name && vmimPhase(&runMigs[i]) == "Succeeded" {
				succeeded = append(succeeded, runMigs[i])
			}
		}
		if len(succeeded) == 0 {
			return nil, stopf("VMI %s/%s left node %s without a completed migration owned by this run", req.Namespace, req.Name, st.KubeNodeName)
		}
		// Match the completed VMIM by the VMI's actual migrationState UID
		// rather than a generated-name tie-breaker.
		state, _, _ := unstructured.NestedMap(v.Object, "status", "migrationState")
		stateUID, _ := state["migrationUid"].(string)
		var chosen *unstructured.Unstructured
		for i := range succeeded {
			if stateUID != "" && string(succeeded[i].GetUID()) == stateUID {
				chosen = &succeeded[i]
				break
			}
		}
		if chosen == nil {
			chosen = &succeeded[0]
		}
		mig := &v1alpha1.TalosNodeMaintenanceMigration{
			Namespace: chosen.GetNamespace(),
			Name:      chosen.GetName(),
			VMIName:   req.Name,
			UID:       chosen.GetUID(),
		}
		err = r.checkMigrationDone(ctx, mig, st.KubeNodeName)
		switch {
		case err == nil:
			continue
		case errors.Is(err, errNodeMaintenanceStop):
			return nil, err
		case errors.Is(err, errMigrationPending):
			return &pendingVMIMigration{
				req:       req,
				vmiUID:    v.GetUID(),
				chosen:    chosen,
				succeeded: len(succeeded),
				err:       err,
			}, nil
		default:
			return nil, err
		}
	}
	return nil, nil
}

// nmMigrateVMIs is step 2: live-migrate each allowlisted VMI off the node
// with a VirtualMachineInstanceMigration, before the cordon.
func (r *Reconciler) nmMigrateVMIs(ctx context.Context, u *v1alpha1.TalosUpgrade, auth *authorizedContext) error {
	timeout := auth.cfg.NodeMaintenance.EffectiveMigrationTimeout()
	allowed := auth.cfg.NodeMaintenance.AllowedVMIs
	knownGrantExpiresAt := auth.expiresAt
	var dc *drainClient
	var lastPending error
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		st := nmNode(u)
		deadline := r.activeMigrationDeadline(st, timeout)
		timeoutMsg := fmt.Sprintf("VMI migration did not finish within %s", timeout)
		if !r.now().Before(deadline) {
			if lastPending != nil {
				return stopf("%s: %v", timeoutMsg, lastPending)
			}
			return stopf("%s", timeoutMsg)
		}
		authCtx, cancelAuth, err := r.stepCallContext(ctx, 0, deadline, knownGrantExpiresAt)
		if err != nil {
			return r.classifyStepErr(ctx, nil, deadline, knownGrantExpiresAt, err, timeoutMsg)
		}
		live, err := r.verifyLiveAuthorization(authCtx, u)
		cancelAuth()
		if err != nil {
			return r.classifyStepErr(ctx, authCtx, deadline, knownGrantExpiresAt, err, timeoutMsg)
		}
		knownGrantExpiresAt = live.expiresAt
		stepCtx, cancelStep, err := r.stepCallContext(ctx, 0, deadline, live.expiresAt)
		if err != nil {
			return r.classifyStepErr(ctx, nil, deadline, live.expiresAt, err, timeoutMsg)
		}
		done, pendingErr, stepErr := r.nmMigrateVMIsIter(ctx, stepCtx, u, st, live, allowed, deadline, timeout, timeoutMsg, &dc)
		cancelStep()
		if stepErr != nil {
			return stepErr
		}
		if pendingErr != nil {
			lastPending = pendingErr
		}
		if done {
			return nil
		}
	}
}

func (r *Reconciler) nmMigrateVMIsIter(
	ctx, stepCtx context.Context,
	u *v1alpha1.TalosUpgrade,
	st *v1alpha1.TalosNodeMaintenanceNodeStatus,
	live *authorizedContext,
	allowed []talos.NamespacedName,
	deadline time.Time,
	timeout time.Duration,
	timeoutMsg string,
	dc **drainClient,
) (done bool, pendingErr, stepErr error) {
	if _, err := r.getBoundNode(stepCtx, st); err != nil {
		return false, nil, r.classifyStepErr(ctx, stepCtx, deadline, live.expiresAt, err, timeoutMsg)
	}
	if st.Migration != nil {
		err := r.checkMigrationDone(stepCtx, st.Migration, st.KubeNodeName)
		switch {
		case err == nil:
			if !r.now().Before(deadline) {
				return false, nil, stopf("VMI %s/%s did not finish migrating within %s", st.Migration.Namespace, st.Migration.VMIName, timeout)
			}
			migrated := *st.Migration
			doneMsg := fmt.Sprintf("migrated VMI %s/%s (%s)", migrated.Namespace, migrated.VMIName, migrated.Name)
			if err := r.persistStepProgressBounded(ctx, u, deadline, live.expiresAt, doneMsg, timeoutMsg, func(s *v1alpha1.TalosNodeMaintenanceNodeStatus) {
				now := metav1.NewTime(r.now())
				entry := ensureMigrateVMI(s, migrated.Namespace, migrated.VMIName, "")
				entry.MigratedAt = &now
				s.Migration = nil
				s.StepStartedAt = &now
				dl := metav1.NewTime(now.Add(timeout))
				s.StepDeadline = &dl
			}); err != nil {
				return false, nil, err
			}
			return false, nil, nil
		case errors.Is(err, errNodeMaintenanceStop):
			return false, nil, err
		case !errors.Is(err, errMigrationPending):
			return false, nil, r.classifyStepErr(ctx, stepCtx, deadline, live.expiresAt, err, timeoutMsg)
		}
		if !r.now().Before(deadline) {
			return false, err, stopf("VMI %s/%s did not migrate within %s: %v", st.Migration.Namespace, st.Migration.VMIName, timeout, err)
		}
		if err := r.noteStepBounded(ctx, u, deadline, live.expiresAt, fmt.Sprintf("waiting for migration %s/%s of VMI %s", st.Migration.Namespace, st.Migration.Name, st.Migration.VMIName), timeoutMsg); err != nil {
			return false, err, err
		}
		if err := r.sleepStep(ctx, deadline, live.expiresAt); err != nil {
			return false, err, err
		}
		return false, err, nil
	}

	// List all migrations this run created before checking vmisOnNode:
	// never silently retry a Failed run-owned migration, and adopt any
	// in-flight one even if KubeVirt already moved vmi.status.nodeName.
	runMigs, err := r.listRunMigrations(stepCtx, u)
	if err != nil {
		return false, nil, r.classifyStepErr(ctx, stepCtx, deadline, live.expiresAt, err, timeoutMsg)
	}
	for i := range runMigs {
		if vmimPhase(&runMigs[i]) == "Failed" {
			return false, nil, stopf("VirtualMachineInstanceMigration %s/%s for VMI %s failed",
				runMigs[i].GetNamespace(), runMigs[i].GetName(), vmimVMIName(&runMigs[i]))
		}
	}
	for i := range runMigs {
		if !vmimFinished(&runMigs[i]) {
			if err := r.trackMigration(ctx, u, deadline, live.expiresAt, timeout, timeoutMsg, &runMigs[i], ""); err != nil {
				return false, nil, err
			}
			return false, nil, nil
		}
	}

	// Record any already-completed run-owned migration whose VMI entry still
	// carries an uncompleted budget (for example after a lost create response
	// or restart before trackMigration), so its old deadline does not stay
	// active across subsequent VMIs.
	for i := range st.MigrateVMIs {
		e := &st.MigrateVMIs[i]
		if e.MigrationStartedAt == nil || e.MigratedAt != nil {
			continue
		}
		for j := range runMigs {
			m := &runMigs[j]
			if m.GetNamespace() != e.Namespace || vmimVMIName(m) != e.Name || vmimPhase(m) != "Succeeded" {
				continue
			}
			mig := &v1alpha1.TalosNodeMaintenanceMigration{
				Namespace: m.GetNamespace(),
				Name:      m.GetName(),
				VMIName:   e.Name,
				UID:       m.GetUID(),
			}
			if err := r.checkMigrationDone(stepCtx, mig, st.KubeNodeName); err == nil {
				doneMsg := fmt.Sprintf("migrated VMI %s/%s (%s)", mig.Namespace, mig.VMIName, mig.Name)
				if err := r.persistStepProgressBounded(ctx, u, deadline, live.expiresAt, doneMsg, timeoutMsg, func(s *v1alpha1.TalosNodeMaintenanceNodeStatus) {
					now := metav1.NewTime(r.now())
					entry := ensureMigrateVMI(s, mig.Namespace, mig.VMIName, e.UID)
					entry.MigratedAt = &now
					s.StepStartedAt = &now
					dl := metav1.NewTime(now.Add(timeout))
					s.StepDeadline = &dl
				}); err != nil {
					return false, nil, err
				}
				return false, nil, nil
			}
		}
	}

	vmis, err := r.vmisOnNode(stepCtx, st.KubeNodeName)
	if err != nil {
		return false, nil, r.classifyStepErr(ctx, stepCtx, deadline, live.expiresAt, err, timeoutMsg)
	}
	if len(vmis) == 0 {
		// An empty target VMI list never proves migration on its own: every
		// VMI observed at preflight (or migrated by this run) must be Running
		// and healthy on another node with a Succeeded VMIM owned by this run.
		pending, err := r.verifyMigratedVMIs(stepCtx, st, runMigs)
		if err != nil {
			return false, nil, r.classifyStepErr(ctx, stepCtx, deadline, live.expiresAt, err, timeoutMsg)
		}
		if pending != nil {
			vmiDeadline := deadline
			if pending.req.MigrationStartedAt != nil {
				vmiDeadline = pending.req.MigrationStartedAt.Add(timeout)
			}
			if !r.now().Before(vmiDeadline) {
				return false, pending.err, stopf("VMI %s/%s did not finish migrating within %s: %v", pending.req.Namespace, pending.req.Name, timeout, pending.err)
			}
			// Only lock st.Migration when there is one unambiguous candidate;
			// with multiple equal-timestamp VMIMs, keep re-reading until
			// migrationState.migrationUid identifies the active one.
			if pending.succeeded == 1 {
				if err := r.trackMigration(ctx, u, vmiDeadline, live.expiresAt, timeout, timeoutMsg, pending.chosen, pending.vmiUID); err != nil {
					return false, pending.err, err
				}
				return false, pending.err, nil
			}
			if err := r.noteStepBounded(ctx, u, vmiDeadline, live.expiresAt, fmt.Sprintf("waiting for VMI %s/%s migration state to settle", pending.req.Namespace, pending.req.Name), timeoutMsg); err != nil {
				return false, pending.err, err
			}
			if err := r.sleepStep(ctx, vmiDeadline, live.expiresAt); err != nil {
				return false, pending.err, err
			}
			return false, pending.err, nil
		}
		if !r.now().Before(deadline) {
			return false, nil, stopf("%s", timeoutMsg)
		}
		return true, nil, r.setStepBounded(ctx, u, deadline, live.expiresAt, v1alpha1.TalosNodeMaintenanceStepCordon, 0, "no VMI left on the node; cordoning", timeoutMsg, nil)
	}

	vmi := &vmis[0]
	ns, name := vmi.GetNamespace(), vmi.GetName()
	if existing := findMigrateVMI(st, ns, name); existing != nil && existing.UID != "" && vmi.GetUID() != existing.UID {
		return false, nil, stopf("VMI %s/%s was replaced (UID %s, preflight bound %s)", ns, name, vmi.GetUID(), existing.UID)
	}
	if err := r.checkVMIMigratable(stepCtx, vmi, allowed); err != nil {
		if cErr := r.classifyStepErr(ctx, stepCtx, deadline, live.expiresAt, err, timeoutMsg); !errors.Is(cErr, err) {
			return false, nil, cErr
		}
		return false, nil, stopf("%v", err)
	}
	// Allocate and persist this VMI's own migration budget before minting or
	// creating the VMIM, so retries or adoption after a restart reuse it.
	entry := findMigrateVMI(st, ns, name)
	if entry == nil || entry.MigrationStartedAt == nil {
		allocNow := metav1.NewTime(r.now())
		if err := r.persistStepProgressBounded(ctx, u, deadline, live.expiresAt,
			fmt.Sprintf("starting migration of VMI %s/%s", ns, name), timeoutMsg,
			func(s *v1alpha1.TalosNodeMaintenanceNodeStatus) {
				e := ensureMigrateVMI(s, ns, name, vmi.GetUID())
				if e.MigrationStartedAt == nil {
					e.MigrationStartedAt = &allocNow
				}
				dl := metav1.NewTime(e.MigrationStartedAt.Add(timeout))
				s.StepDeadline = &dl
			}); err != nil {
			return false, nil, err
		}
		st = nmNode(u)
		entry = findMigrateVMI(st, ns, name)
	}
	vmiDeadline := entry.MigrationStartedAt.Add(timeout)
	vmiTimeoutMsg := fmt.Sprintf("VMI %s/%s did not migrate within %s", ns, name, timeout)

	mintCtx, cancelMint, err := r.stepCallContext(ctx, 0, vmiDeadline, live.expiresAt)
	if err != nil {
		return false, nil, r.classifyStepErr(ctx, nil, vmiDeadline, live.expiresAt, err, vmiTimeoutMsg)
	}
	*dc, err = r.freshDrainClient(mintCtx, u, v1alpha1.TalosNodeMaintenanceStepMigrateVMIs, *dc)
	cancelMint()
	if err != nil {
		return false, nil, r.classifyStepErr(ctx, mintCtx, vmiDeadline, live.expiresAt, err, vmiTimeoutMsg)
	}
	grantExp := live.expiresAt
	if *dc != nil && !(*dc).grantExpiresAt.IsZero() && (*dc).grantExpiresAt.Before(grantExp) {
		grantExp = (*dc).grantExpiresAt
	}

	// Re-read the bound Node, check for in-flight VMIMs, and then perform a
	// final uncached VMI GET immediately before create so a replacement, move,
	// or concurrent migration during mint or the VMIM list cannot send a VMIM
	// for stale source state.
	postCtx, cancelPost, err := r.stepCallContext(ctx, 0, vmiDeadline, grantExp)
	if err != nil {
		return false, nil, r.classifyStepErr(ctx, nil, vmiDeadline, grantExp, err, vmiTimeoutMsg)
	}
	if _, err := r.getBoundNode(postCtx, st); err != nil {
		cancelPost()
		return false, nil, r.classifyStepErr(ctx, postCtx, vmiDeadline, grantExp, err, vmiTimeoutMsg)
	}
	if err := r.checkNoInFlightVMIM(postCtx, ns, name); err != nil {
		cancelPost()
		if cErr := r.classifyStepErr(ctx, postCtx, vmiDeadline, grantExp, err, vmiTimeoutMsg); !errors.Is(cErr, err) {
			return false, nil, cErr
		}
		return false, nil, stopf("%v", err)
	}
	freshVMI, err := r.getVMI(postCtx, ns, name)
	if err != nil {
		cancelPost()
		if apierrors.IsNotFound(err) {
			return false, nil, stopf("VMI %s/%s disappeared before migration was created", ns, name)
		}
		return false, nil, r.classifyStepErr(ctx, postCtx, vmiDeadline, grantExp, err, vmiTimeoutMsg)
	}
	if entry.UID != "" && freshVMI.GetUID() != entry.UID {
		cancelPost()
		return false, nil, stopf("VMI %s/%s was replaced (UID %s, preflight bound %s)", ns, name, freshVMI.GetUID(), entry.UID)
	}
	if freshVMI.GetUID() != vmi.GetUID() {
		cancelPost()
		return false, nil, stopf("VMI %s/%s was replaced during mint (UID %s, saw %s)", ns, name, freshVMI.GetUID(), vmi.GetUID())
	}
	if freshNode, _, _ := unstructured.NestedString(freshVMI.Object, "status", "nodeName"); freshNode != st.KubeNodeName {
		cancelPost()
		return false, nil, stopf("VMI %s/%s moved off node %s (now on %q) before migration was created", ns, name, st.KubeNodeName, freshNode)
	}
	if err := checkVMIEligible(freshVMI, allowed); err != nil {
		cancelPost()
		return false, nil, stopf("%v", err)
	}
	cancelPost()

	m := newMigration(u, ns, name)
	wctx, cancel, err := r.stepCallContext(ctx, kubeWriteTimeout, vmiDeadline, grantExp)
	if err != nil {
		return false, nil, r.classifyStepErr(ctx, nil, vmiDeadline, grantExp, err,
			fmt.Sprintf("create VirtualMachineInstanceMigration for VMI %s/%s: timed out after %s", ns, name, timeout))
	}
	err = (*dc).Create(wctx, m)
	cancel()
	if err != nil {
		if apierrors.IsForbidden(err) || apierrors.IsInvalid(err) {
			return false, nil, stopf("create VirtualMachineInstanceMigration for VMI %s/%s: %v", ns, name, err)
		}
		if ctx.Err() != nil {
			return false, nil, ctx.Err()
		}
		// The create may have landed; the next pass adopts it or tries
		// again until this VMI's deadline.
		if !r.now().Before(vmiDeadline) {
			return false, nil, stopf("create VirtualMachineInstanceMigration for VMI %s/%s: %v", ns, name, err)
		}
		if err := r.sleepStep(ctx, vmiDeadline, grantExp); err != nil {
			return false, nil, err
		}
		return false, nil, nil
	}
	if err := r.trackMigration(ctx, u, vmiDeadline, grantExp, timeout, vmiTimeoutMsg, m, freshVMI.GetUID()); err != nil {
		return false, nil, err
	}
	return false, nil, nil
}

// trackMigration records m as the run's active migration without resetting
// the VMI's MigrationStartedAt or StepStartedAt.
func (r *Reconciler) trackMigration(ctx context.Context, u *v1alpha1.TalosUpgrade, deadline, grantExpiresAt time.Time, timeout time.Duration, timeoutMsg string, m *unstructured.Unstructured, vmiUID types.UID) error {
	return r.persistStepProgressBounded(ctx, u, deadline, grantExpiresAt,
		fmt.Sprintf("migrating VMI %s/%s with %s", m.GetNamespace(), vmimVMIName(m), m.GetName()),
		timeoutMsg,
		func(st *v1alpha1.TalosNodeMaintenanceNodeStatus) {
			entry := ensureMigrateVMI(st, m.GetNamespace(), vmimVMIName(m), vmiUID)
			if entry.MigrationStartedAt == nil {
				if st.StepStartedAt != nil {
					t := *st.StepStartedAt
					entry.MigrationStartedAt = &t
				} else {
					now := metav1.NewTime(r.now())
					entry.MigrationStartedAt = &now
				}
			}
			dl := metav1.NewTime(entry.MigrationStartedAt.Add(timeout))
			st.StepDeadline = &dl
			st.Migration = &v1alpha1.TalosNodeMaintenanceMigration{
				Namespace: m.GetNamespace(),
				Name:      m.GetName(),
				VMIName:   vmimVMIName(m),
				UID:       m.GetUID(),
			}
		})
}

// checkCordonPreconditions revalidates that it is safe to cordon nodeName:
// provider Pod off the node, no VMI or active virt-launcher Pod on the node,
// and every recorded VMI's migration proof still holds.
func (r *Reconciler) checkCordonPreconditions(ctx context.Context, u *v1alpha1.TalosUpgrade, st *v1alpha1.TalosNodeMaintenanceNodeStatus, nodeName string) error {
	if err := r.checkProviderOffNode(ctx, nodeName); err != nil {
		if errors.Is(err, errNodeMaintenanceStop) {
			return stopWithRecovery(
				"nothing was cordoned or drained; move jita-talos-provider off the node before retrying",
				"%s", strings.TrimPrefix(err.Error(), errNodeMaintenanceStop.Error()+": "),
			)
		}
		return err
	}
	if vmis, err := r.vmisOnNode(ctx, nodeName); err != nil {
		return err
	} else if len(vmis) > 0 {
		return stopWithRecovery(
			"nothing was cordoned or drained; migrate the VMI off the node before cordoning",
			"VMI %s/%s runs on %s before cordon", vmis[0].GetNamespace(), vmis[0].GetName(), nodeName,
		)
	}
	if launchers, err := r.activeLaunchersOnNode(ctx, nodeName); err != nil {
		return err
	} else if len(launchers) > 0 {
		return stopWithRecovery(
			"nothing was cordoned or drained; wait for or migrate the virt-launcher Pod off the node before cordoning",
			"virt-launcher Pods run on %s before cordon: %s", nodeName, strings.Join(launchers, ", "),
		)
	}
	runMigs, err := r.listRunMigrations(ctx, u)
	if err != nil {
		return err
	}
	for i := range runMigs {
		if !vmimFinished(&runMigs[i]) || vmimPhase(&runMigs[i]) == "Failed" {
			return stopWithRecovery(
				"nothing was cordoned or drained; inspect the VirtualMachineInstanceMigration before retrying",
				"VirtualMachineInstanceMigration %s/%s for VMI %s is %q before cordon",
				runMigs[i].GetNamespace(), runMigs[i].GetName(), vmimVMIName(&runMigs[i]), vmimPhase(&runMigs[i]),
			)
		}
	}
	pending, err := r.verifyMigratedVMIs(ctx, st, runMigs)
	if err != nil {
		if errors.Is(err, errNodeMaintenanceStop) {
			return stopWithRecovery(
				"nothing was cordoned or drained; verify the migrated VMI state before retrying",
				"%s", strings.TrimPrefix(err.Error(), errNodeMaintenanceStop.Error()+": "),
			)
		}
		return err
	}
	if pending != nil {
		return stopWithRecovery(
			"nothing was cordoned or drained; verify the migrated VMI state before retrying",
			"VMI %s/%s migration proof is no longer valid before cordon: %v",
			pending.req.Namespace, pending.req.Name, pending.err,
		)
	}
	return nil
}

// nmCordon is step 3.
func (r *Reconciler) nmCordon(ctx context.Context, u *v1alpha1.TalosUpgrade, auth *authorizedContext) error {
	st := nmNode(u)
	knownGrantExpiresAt := auth.expiresAt
	var lastErr error
	for attempt := 1; ; attempt++ {
		if err := ctx.Err(); err != nil {
			return err
		}
		iterCtx, cancelIter, err := r.stepCallContext(ctx, 0, time.Time{}, knownGrantExpiresAt)
		if err != nil {
			return err
		}
		n, err := r.getBoundNode(iterCtx, st)
		if err != nil {
			cancelIter()
			return r.classifyStepErr(ctx, iterCtx, time.Time{}, knownGrantExpiresAt, err, "")
		}
		// Inspect the Node's cordon and marker before running pre-cordon
		// checks so a resumed Cordon that already committed its own marker
		// advances to Drain instead of reporting "nothing was cordoned".
		marker, marked := cordonMarker(n)
		switch {
		case marked && marker == st.Marker && n.Spec.Unschedulable:
			cancelIter()
			return r.setStepBounded(ctx, u, time.Time{}, knownGrantExpiresAt, v1alpha1.TalosNodeMaintenanceStepDrain, auth.cfg.NodeMaintenance.EffectiveDrainTimeout(), "cordoned with marker "+st.Marker+"; draining", "", func(s *v1alpha1.TalosNodeMaintenanceNodeStatus) {
				now := metav1.NewTime(r.now())
				s.CordonedAt = &now
			})
		case marked && marker != st.Marker:
			cancelIter()
			return stopWithRecovery(
				fmt.Sprintf("the node carries another run's maintenance cordon marker; inspect that run and remove %s before another disruption", v1alpha1.TalosMaintenanceCordonAnnotation),
				"Node %s carries the maintenance cordon marker of TalosUpgrade UID %q", n.Name, marker,
			)
		case marked:
			cancelIter()
			return stopWithRecovery(
				fmt.Sprintf("the node is schedulable, not rebooted, but still carries %s; remove that annotation before another disruption", v1alpha1.TalosMaintenanceCordonAnnotation),
				"Node %s carries this run's marker but is schedulable: changed outside the run", n.Name,
			)
		case n.Spec.Unschedulable:
			cancelIter()
			return stopWithRecovery(
				"the node was cordoned outside this run and has no maintenance marker; inspect and uncordon it by hand",
				"Node %s was cordoned outside the run", n.Name,
			)
		}
		if err := r.checkCordonPreconditions(iterCtx, u, st, n.Name); err != nil {
			cancelIter()
			return r.classifyStepErr(ctx, iterCtx, time.Time{}, knownGrantExpiresAt, err, "")
		}
		if attempt > maxNodePatchAttempts {
			cancelIter()
			return stopWithRecovery(
				"nothing was cordoned or drained; the node is still schedulable",
				"Node %s kept changing; cordon gave up after %d attempts: %v", n.Name, maxNodePatchAttempts, lastErr,
			)
		}
		dc, err := r.mintNodeDrainClient(iterCtx, u, v1alpha1.TalosNodeMaintenanceStepCordon)
		cancelIter()
		if err != nil {
			if errors.Is(err, errNodeMaintenanceStop) {
				return stopWithRecovery(
					"nothing was cordoned or drained; the node is still schedulable",
					"%s", strings.TrimPrefix(err.Error(), errNodeMaintenanceStop.Error()+": "),
				)
			}
			return r.classifyStepErr(ctx, iterCtx, time.Time{}, knownGrantExpiresAt, err, "")
		}
		knownGrantExpiresAt = dc.grantExpiresAt

		// Re-read the Node and recheck migration proof and launchers after
		// minting, immediately before sending the cordon patch.
		postCtx, cancelPost, err := r.stepCallContext(ctx, 0, time.Time{}, dc.grantExpiresAt)
		if err != nil {
			return err
		}
		n, err = r.getBoundNode(postCtx, st)
		if err != nil {
			cancelPost()
			return r.classifyStepErr(ctx, postCtx, time.Time{}, dc.grantExpiresAt, err, "")
		}
		_, postMarked := cordonMarker(n)
		if postMarked || n.Spec.Unschedulable {
			cancelPost()
			continue
		}
		if err := r.checkCordonPreconditions(postCtx, u, st, n.Name); err != nil {
			cancelPost()
			return r.classifyStepErr(ctx, postCtx, time.Time{}, dc.grantExpiresAt, err, "")
		}
		cancelPost()

		patch, err := cordonPatch(n, st.Marker)
		if err != nil {
			return err
		}
		wctx, cancel, err := r.stepCallContext(ctx, kubeWriteTimeout, time.Time{}, dc.grantExpiresAt)
		if err != nil {
			return err
		}
		err = dc.Patch(wctx, &corev1.Node{ObjectMeta: metav1.ObjectMeta{Name: n.Name}}, patch)
		cancel()
		if err != nil {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			if !isPatchPreconditionFailure(err) {
				// Read back in case the patch committed before the response was lost.
				rctx, rcancel, rErr := r.stepCallContext(ctx, kubeWriteTimeout, time.Time{}, dc.grantExpiresAt)
				if rErr == nil {
					after, gErr := r.getBoundNode(rctx, st)
					rcancel()
					if gErr == nil {
						afterMarker, afterMarked := cordonMarker(after)
						if afterMarked && afterMarker == st.Marker && after.Spec.Unschedulable {
							return r.setStepBounded(ctx, u, time.Time{}, dc.grantExpiresAt, v1alpha1.TalosNodeMaintenanceStepDrain, auth.cfg.NodeMaintenance.EffectiveDrainTimeout(), "cordoned with marker "+st.Marker+"; draining", "", func(s *v1alpha1.TalosNodeMaintenanceNodeStatus) {
								now := metav1.NewTime(r.now())
								s.CordonedAt = &now
							})
						}
						if !afterMarked && !after.Spec.Unschedulable {
							return stopWithRecovery(
								"nothing was cordoned or drained; the node is still schedulable",
								"cordon Node %s: %v", n.Name, err,
							)
						}
					}
				}
				return stopWithRecovery(
					fmt.Sprintf("the cordon outcome is unknown; verify the node, uncordon it by hand if it is cordoned, and then remove annotation %s if present to unlock other disruptions", v1alpha1.TalosMaintenanceCordonAnnotation),
					"cordon Node %s: %v", n.Name, err,
				)
			}
			lastErr = err
		}
		// On success or a precondition conflict, read the Node again.
	}
}

// nmDrain is step 4a: evict, as kubectl drain does, every evictable Pod on
// the cordoned node until none is left.
func (r *Reconciler) nmDrain(ctx context.Context, u *v1alpha1.TalosUpgrade, auth *authorizedContext) error {
	timeout := auth.cfg.NodeMaintenance.EffectiveDrainTimeout()
	knownGrantExpiresAt := auth.expiresAt
	var dc *drainClient
	var lastPendingCount int
	var lastPendingPods string
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		st := nmNode(u)
		deadline := r.stepDeadline(st, timeout)
		timeoutMsg := fmt.Sprintf("drain did not finish within %s", timeout)
		if lastPendingCount > 0 {
			timeoutMsg = fmt.Sprintf("drain did not finish within %s; %d Pods left: %s", timeout, lastPendingCount, lastPendingPods)
		}
		if !r.now().Before(deadline) {
			return stopf("%s", timeoutMsg)
		}
		authCtx, cancelAuth, err := r.stepCallContext(ctx, 0, deadline, knownGrantExpiresAt)
		if err != nil {
			return r.classifyStepErr(ctx, nil, deadline, knownGrantExpiresAt, err, timeoutMsg)
		}
		live, err := r.verifyLiveAuthorization(authCtx, u)
		cancelAuth()
		if err != nil {
			return r.classifyStepErr(ctx, authCtx, deadline, knownGrantExpiresAt, err, timeoutMsg)
		}
		knownGrantExpiresAt = live.expiresAt
		stepCtx, cancelStep, err := r.stepCallContext(ctx, 0, deadline, live.expiresAt)
		if err != nil {
			return r.classifyStepErr(ctx, nil, deadline, live.expiresAt, err, timeoutMsg)
		}
		done, pendingCount, pendingPods, stepErr := r.nmDrainIter(ctx, stepCtx, u, st, live, deadline, timeout, timeoutMsg, &dc)
		cancelStep()
		if pendingCount > 0 {
			lastPendingCount = pendingCount
			lastPendingPods = pendingPods
		}
		if stepErr != nil {
			return stepErr
		}
		if done {
			return nil
		}
	}
}

func (r *Reconciler) nmDrainIter(
	ctx, stepCtx context.Context,
	u *v1alpha1.TalosUpgrade,
	st *v1alpha1.TalosNodeMaintenanceNodeStatus,
	live *authorizedContext,
	deadline time.Time,
	timeout time.Duration,
	timeoutMsg string,
	dc **drainClient,
) (bool, int, string, error) {
	if err := r.checkOwnCordon(stepCtx, st); err != nil {
		return false, 0, "", r.classifyStepErr(ctx, stepCtx, deadline, live.expiresAt, err, timeoutMsg)
	}
	if err := r.checkProviderOffNode(stepCtx, st.KubeNodeName); err != nil {
		return false, 0, "", r.classifyStepErr(ctx, stepCtx, deadline, live.expiresAt, err, timeoutMsg)
	}
	if vmis, err := r.vmisOnNode(stepCtx, st.KubeNodeName); err != nil {
		return false, 0, "", r.classifyStepErr(ctx, stepCtx, deadline, live.expiresAt, err, timeoutMsg)
	} else if len(vmis) > 0 {
		return false, 0, "", stopf("VMI %s/%s runs on the cordoned node; migrate it first", vmis[0].GetNamespace(), vmis[0].GetName())
	}
	plan, err := r.planDrain(stepCtx, st.KubeNodeName)
	if err != nil {
		return false, 0, "", r.classifyStepErr(ctx, stepCtx, deadline, live.expiresAt, err, timeoutMsg)
	}
	if len(plan.refused) > 0 {
		return false, 0, "", stopf("drain refused: %s", strings.Join(plan.refused, "; "))
	}
	if len(plan.launchers) > 0 {
		return false, 0, "", stopf("virt-launcher Pods run on the cordoned node: %s", strings.Join(launcherNames(plan.launchers), ", "))
	}
	pendingCount := plan.pending()
	pendingPods := ""
	if pendingCount > 0 {
		pendingPods = podNames(append(plan.evict, plan.terminating...))
	}
	if !r.now().Before(deadline) {
		if pendingCount > 0 {
			return false, pendingCount, pendingPods, stopf("drain did not finish within %s; %d Pods left: %s", timeout, pendingCount, pendingPods)
		}
		return false, 0, "", stopf("%s", timeoutMsg)
	}
	if pendingCount == 0 {
		return true, 0, "", r.setStepBounded(ctx, u, deadline, live.expiresAt, v1alpha1.TalosNodeMaintenanceStepWindow, live.cfg.NodeMaintenance.EffectiveWindowTimeout(), "drained; waiting for the Window predicate", timeoutMsg, nil)
	}
	var blocked []string
	timedOut := false
	for i := range plan.evict {
		if err := ctx.Err(); err != nil {
			return false, pendingCount, pendingPods, err
		}
		if !r.now().Before(live.expiresAt) {
			return false, pendingCount, pendingPods, fmt.Errorf("%w: AccessRequest grant expired", errRequestCancelled)
		}
		if !r.now().Before(deadline) {
			timedOut = true
			break
		}
		// Verify live authorization and the run's cordon before every eviction,
		// and recheck the exact cordon after minting or refreshing the drain client.
		evAuth, err := r.verifyLiveAuthorization(stepCtx, u)
		if err != nil {
			return false, pendingCount, pendingPods, r.classifyStepErr(ctx, stepCtx, deadline, live.expiresAt, err, timeoutMsg)
		}
		evCtx, cancelEv, err := r.stepCallContext(ctx, 0, deadline, evAuth.expiresAt)
		if err != nil {
			if errors.Is(err, context.DeadlineExceeded) {
				timedOut = true
				break
			}
			return false, pendingCount, pendingPods, err
		}
		if err := r.checkOwnCordon(evCtx, st); err != nil {
			cancelEv()
			return false, pendingCount, pendingPods, r.classifyStepErr(ctx, evCtx, deadline, evAuth.expiresAt, err, timeoutMsg)
		}
		if *dc, err = r.freshDrainClient(evCtx, u, v1alpha1.TalosNodeMaintenanceStepDrain, *dc); err != nil {
			cancelEv()
			return false, pendingCount, pendingPods, r.classifyStepErr(ctx, evCtx, deadline, evAuth.expiresAt, err, timeoutMsg)
		}
		grantExp := evAuth.expiresAt
		if *dc != nil && !(*dc).grantExpiresAt.IsZero() && (*dc).grantExpiresAt.Before(grantExp) {
			grantExp = (*dc).grantExpiresAt
		}
		if err := r.checkOwnCordon(evCtx, st); err != nil {
			cancelEv()
			return false, pendingCount, pendingPods, r.classifyStepErr(ctx, evCtx, deadline, grantExp, err, timeoutMsg)
		}
		cancelEv()
		p := &plan.evict[i]
		wctx, cancel, err := r.stepCallContext(ctx, kubeWriteTimeout, deadline, grantExp)
		if err != nil {
			if errors.Is(err, context.DeadlineExceeded) {
				timedOut = true
				break
			}
			return false, pendingCount, pendingPods, err
		}
		err = evictPod(wctx, *dc, p)
		wTimedOut := errors.Is(wctx.Err(), context.DeadlineExceeded)
		cancel()
		if err != nil && !r.now().Before(grantExp) && errors.Is(err, context.DeadlineExceeded) {
			return false, pendingCount, pendingPods, fmt.Errorf("%w: grant expired during eviction of %s/%s: %w", errRequestCancelled, p.Namespace, p.Name, err)
		}
		switch {
		case err == nil, apierrors.IsNotFound(err), apierrors.IsConflict(err):
			// Evicted, already gone, or replaced by a Pod with another UID.
		case apierrors.IsTooManyRequests(err):
			blocked = append(blocked, p.Namespace+"/"+p.Name)
		case apierrors.IsForbidden(err) || apierrors.IsInvalid(err):
			return false, pendingCount, pendingPods, stopf("evict %s/%s: %v", p.Namespace, p.Name, err)
		default:
			blocked = append(blocked, fmt.Sprintf("%s/%s (%v)", p.Namespace, p.Name, err))
		}
		if err := ctx.Err(); err != nil {
			return false, pendingCount, pendingPods, err
		}
		if !r.now().Before(grantExp) {
			return false, pendingCount, pendingPods, fmt.Errorf("%w: AccessRequest grant expired", errRequestCancelled)
		}
		if wTimedOut && !r.now().Before(deadline) {
			timedOut = true
			break
		}
	}
	if timedOut {
		return false, pendingCount, pendingPods, stopf("drain did not finish within %s; %d Pods left: %s", timeout, pendingCount, pendingPods)
	}
	msg := fmt.Sprintf("draining: %d Pods left, %d terminating", pendingCount, len(plan.terminating))
	if len(blocked) > 0 {
		msg += "; waiting on " + strings.Join(blocked, ", ")
	}
	if err := r.noteStepBounded(ctx, u, deadline, live.expiresAt, msg, timeoutMsg); err != nil {
		return false, pendingCount, pendingPods, err
	}
	if err := r.sleepStep(ctx, deadline, live.expiresAt); err != nil {
		return false, pendingCount, pendingPods, err
	}
	return false, pendingCount, pendingPods, nil
}

func podNames(pods []corev1.Pod) string {
	names := make([]string, 0, len(pods))
	for _, p := range pods {
		names = append(names, p.Namespace+"/"+p.Name)
	}
	if len(names) > 10 {
		names = append(names[:10], fmt.Sprintf("and %d more", len(names)-10))
	}
	return strings.Join(names, ", ")
}

// checkOwnCordon requires the node to still carry this run's cordon.
func (r *Reconciler) checkOwnCordon(ctx context.Context, st *v1alpha1.TalosNodeMaintenanceNodeStatus) error {
	n, err := r.getBoundNode(ctx, st)
	if err != nil {
		return err
	}
	if marker, _ := cordonMarker(n); marker != st.Marker || !n.Spec.Unschedulable {
		return stopf("Node %s no longer carries this run's cordon (unschedulable %v, marker %q)", n.Name, n.Spec.Unschedulable, marker)
	}
	return nil
}

// nmWaitPredicate evaluates a predicate until it passes or timeout runs out,
// then moves to next.
func (r *Reconciler) nmWaitPredicate(ctx context.Context, u *v1alpha1.TalosUpgrade, auth *authorizedContext, name v1alpha1.TalosMaintenancePredicateName, timeout time.Duration, next v1alpha1.TalosNodeMaintenanceStep) error {
	knownGrantExpiresAt := auth.expiresAt
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		st := nmNode(u)
		deadline := r.stepDeadline(st, timeout)
		timeoutMsg := fmt.Sprintf("%s did not pass within %s", name, timeout)
		if !r.now().Before(deadline) {
			return stopf("%s", timeoutMsg)
		}
		authCtx, cancelAuth, err := r.stepCallContext(ctx, 0, deadline, knownGrantExpiresAt)
		if err != nil {
			return r.classifyStepErr(ctx, nil, deadline, knownGrantExpiresAt, err, timeoutMsg)
		}
		live, err := r.verifyLiveAuthorization(authCtx, u)
		cancelAuth()
		if err != nil {
			return r.classifyStepErr(ctx, authCtx, deadline, knownGrantExpiresAt, err, timeoutMsg)
		}
		knownGrantExpiresAt = live.expiresAt
		stepCtx, cancelStep, err := r.stepCallContext(ctx, 0, deadline, live.expiresAt)
		if err != nil {
			return r.classifyStepErr(ctx, nil, deadline, live.expiresAt, err, timeoutMsg)
		}
		cordoned := name == v1alpha1.TalosMaintenanceWindow || name == v1alpha1.TalosMaintenanceSafeToUncordon
		if cordoned {
			if err := r.checkOwnCordon(stepCtx, st); err != nil {
				cancelStep()
				return r.classifyStepErr(ctx, stepCtx, deadline, live.expiresAt, err, timeoutMsg)
			}
		}
		bootProven := name == v1alpha1.TalosMaintenanceSafeToUncordon && bootVerified(&u.Status.Nodes[0])
		osImages, err := r.nmOSImages(stepCtx, u, st)
		if err != nil {
			cancelStep()
			return r.classifyStepErr(ctx, stepCtx, deadline, live.expiresAt, err, timeoutMsg)
		}
		v, err := r.evaluateNodeMaintenancePredicate(stepCtx, u, live, name, osImages, bootProven)
		if err != nil {
			if err = r.classifyDeadlineErr(u, live.expiresAt, err); errors.Is(err, errRequestCancelled) || errors.Is(err, context.Canceled) {
				cancelStep()
				return err
			}
			v = predicateVerdict{failing: []string{"evaluation"}, detail: err.Error()}
		}
		peers := ""
		if v.passed && name == v1alpha1.TalosMaintenanceRestored {
			if err := r.checkPeerServices(stepCtx, u, live); err != nil {
				if cErr := r.classifyDeadlineErr(u, live.expiresAt, err); errors.Is(cErr, errRequestCancelled) || errors.Is(cErr, context.Canceled) {
					cancelStep()
					return cErr
				}
				v.passed = false
				v.failing = append(v.failing, "peer-talos-services")
				peers = err.Error()
				v.detail = strings.TrimPrefix(v.detail+"; peer-talos-services: "+peers, "; ")
			}
		}
		stepTimedOut := errors.Is(stepCtx.Err(), context.DeadlineExceeded)
		cancelStep()
		r.recordGate(st, name, v)
		if !r.now().Before(deadline) || stepTimedOut {
			if v.detail != "" {
				return stopf("%s did not pass within %s: %s", name, timeout, v.detail)
			}
			return stopf("%s", timeoutMsg)
		}
		if v.passed {
			msg := string(name) + " passed"
			if len(v.attested) > 0 {
				msg += "; requester attests " + strings.Join(v.attested, ", ")
			}
			return r.setStepBounded(ctx, u, deadline, live.expiresAt, next, nmStepTimeout(live.cfg.NodeMaintenance, next), msg, timeoutMsg, func(s *v1alpha1.TalosNodeMaintenanceNodeStatus) {
				if next == v1alpha1.TalosNodeMaintenanceStepDone {
					now := metav1.NewTime(r.now())
					s.DoneAt = &now
				}
			})
		}
		if err := r.noteStepBounded(ctx, u, deadline, live.expiresAt, fmt.Sprintf("waiting for %s: failing %s", name, strings.Join(v.failing, ", ")), timeoutMsg); err != nil {
			return err
		}
		if err := r.sleepStep(ctx, deadline, live.expiresAt); err != nil {
			return err
		}
	}
}

// bootVerified reports whether the dispatch proved a new boot of the same
// machine: checkNodePostOp marks the node Succeeded only then.
func bootVerified(n *v1alpha1.TalosUpgradeNodeStatus) bool {
	return n.Phase == v1alpha1.TalosNodePhaseSucceeded && n.DispatchedAt != nil && n.PreBootID != "" && n.HardwareUUID != ""
}

// nmOSImages returns the OS image pair an UpgradeOS run lets gateNodes
// accept, derived from the target Node's current image.
func (r *Reconciler) nmOSImages(ctx context.Context, u *v1alpha1.TalosUpgrade, st *v1alpha1.TalosNodeMaintenanceNodeStatus) ([]string, error) {
	if u.Spec.NodeMaintenance.Action != v1alpha1.TalosNodeMaintenanceUpgradeOS || st.KubeNodeName == "" {
		return nil, nil
	}
	from, err1 := talos.ParseSemver(u.Status.Nodes[0].FromVersion)
	to, err2 := talos.ParseSemver(u.Status.Nodes[0].ToVersion)
	if err1 != nil || err2 != nil {
		return nil, nil
	}
	n, err := r.getBoundNode(ctx, st)
	if err != nil {
		return nil, err
	}
	image := n.Status.NodeInfo.OSImage
	if pair := osImagePair(image, to, from); pair != nil {
		return []string{pair[1], pair[0]}, nil
	}
	return osImagePair(image, from, to), nil
}

// checkPeerServices checks Talos services on every other node of the grant
// (os:reader, one endpoint per client).
func (r *Reconciler) checkPeerServices(ctx context.Context, u *v1alpha1.TalosUpgrade, auth *authorizedContext) error {
	target := u.Spec.Nodes[0]
	targetHost := talos.EndpointHost(auth.approvedEndpoints[target])
	opCtx, cancel, err := r.grantDeadlineContext(ctx, auth.expiresAt)
	if err != nil {
		return err
	}
	defer cancel()
	var bad []string
	for _, name := range talos.SortedEndpointNames(auth.cfg.Endpoints) {
		ep := auth.cfg.Endpoints[name]
		if name == target || talos.EndpointHost(ep) == targetHost {
			continue
		}
		cli, cleanup, err := r.ClientFactory.ForRole(opCtx, talos.RoleReader, r.commonName(u, auth.request.UID, "peer-services"), auth.expiresAt, []string{ep}, auth.cfg.ServerCAPEM())
		if err != nil {
			return err
		}
		err = cli.ServicesHealthy(opCtx, ep)
		cleanup()
		if err != nil {
			if ctx.Err() != nil || errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
				return fmt.Errorf("%s (%s): %w", name, ep, err)
			}
			bad = append(bad, fmt.Sprintf("%s (%s): %v", name, ep, err))
		}
	}
	if len(bad) > 0 {
		return errors.New(strings.Join(bad, "; "))
	}
	return nil
}

// nmDispatch is step 5: the existing fenced Reboot or UpgradeOS dispatch and
// boot proof, with beforeNodeMaintenanceDispatch run right before the fence.
func (r *Reconciler) nmDispatch(ctx context.Context, u *v1alpha1.TalosUpgrade, auth *authorizedContext) error {
	dispatchCtx, cancel, err := r.stepCallContext(ctx, 0, time.Time{}, auth.expiresAt)
	if err != nil {
		return err
	}
	defer cancel()
	spec := u.Spec.NodeMaintenance
	mode := nodeMaintenanceRebootMode(spec)
	switch spec.Action {
	case v1alpha1.TalosNodeMaintenanceReboot:
		err = r.rebootNode(dispatchCtx, u, 0, mode)
	case v1alpha1.TalosNodeMaintenanceUpgradeOS:
		targetVer, vErr := talos.ExtractInstallerImageVersion(spec.UpgradeOS.Image)
		if vErr != nil {
			return fmt.Errorf("%w: %w", errValidationFailed, vErr)
		}
		u.Status.TargetVersion = targetVer.String()
		err = r.upgradeOSNode(dispatchCtx, u, 0, spec.UpgradeOS.Image, targetVer, mode)
	default:
		return fmt.Errorf("%w: unsupported NodeMaintenance action %q", errValidationFailed, spec.Action)
	}
	if err != nil {
		return err
	}
	if !bootVerified(&u.Status.Nodes[0]) {
		return stopf("the dispatch returned without a verified boot")
	}
	return r.setStepBounded(ctx, u, time.Time{}, auth.expiresAt, v1alpha1.TalosNodeMaintenanceStepSafeToUncordon, safeToUncordonTimeout, "boot verified; waiting for SafeToUncordon", "", nil)
}

func nodeMaintenanceRebootMode(spec *v1alpha1.TalosNodeMaintenanceSpec) v1alpha1.TalosRebootMode {
	var mode v1alpha1.TalosRebootMode
	switch {
	case spec.UpgradeOS != nil:
		mode = spec.UpgradeOS.RebootMode
	case spec.Reboot != nil:
		mode = spec.Reboot.Mode
	}
	if mode == "" {
		return v1alpha1.TalosRebootModeDefault
	}
	return mode
}

// beforeNodeMaintenanceDispatch runs inside rebootNode and upgradeOSNode right
// before the dispatch fence (unfenced branch only): the kill switch, the run's
// cordon, the machine and boot bound at preflight, a fresh Pod list, and a
// fresh bounded Window verdict.
func (r *Reconciler) beforeNodeMaintenanceDispatch(ctx context.Context, u *v1alpha1.TalosUpgrade, i int, proof NodeBootProof, liveAuth *authorizedContext) error {
	if !r.NodeMaintenance {
		return stopf("%s", msgNodeMaintenanceDisabled)
	}
	st := nmNode(u)
	if err := r.checkOwnCordon(ctx, st); err != nil {
		return err
	}
	if err := r.checkProviderOffNode(ctx, st.KubeNodeName); err != nil {
		return err
	}
	bound := u.Status.Nodes[i]
	if proof.HardwareUUID != bound.HardwareUUID || proof.Identity != bound.NodeIdentity || proof.BootID != bound.PreBootID {
		return stopf("node %s changed since preflight (hardware UUID %q, identity %q, boot %q; preflight bound %q, %q, %q)",
			u.Spec.Nodes[i], proof.HardwareUUID, proof.Identity, proof.BootID, bound.HardwareUUID, bound.NodeIdentity, bound.PreBootID)
	}
	if vmis, err := r.vmisOnNode(ctx, st.KubeNodeName); err != nil {
		return err
	} else if len(vmis) > 0 {
		return stopf("VMI %s/%s runs on the cordoned node", vmis[0].GetNamespace(), vmis[0].GetName())
	}
	plan, err := r.planDrain(ctx, st.KubeNodeName)
	if err != nil {
		return err
	}
	if len(plan.refused) > 0 {
		return stopf("drain refused: %s", strings.Join(plan.refused, "; "))
	}
	if len(plan.launchers) > 0 {
		return stopf("virt-launcher Pods run on the cordoned node: %s", strings.Join(launcherNames(plan.launchers), ", "))
	}
	if plan.pending() > 0 {
		return fmt.Errorf("%w: %s", errNodeMaintenanceBounce, podNames(append(plan.evict, plan.terminating...)))
	}
	windowTimeout := liveAuth.cfg.NodeMaintenance.EffectiveWindowTimeout()
	windowDeadline := r.now().Add(windowTimeout)
	windowTimeoutMsg := fmt.Sprintf("Window check before dispatch timed out after %s", windowTimeout)
	wctx, cancelWindow, err := r.stepCallContext(ctx, 0, windowDeadline, liveAuth.expiresAt)
	if err != nil {
		return r.classifyStepErr(ctx, nil, windowDeadline, liveAuth.expiresAt, err, windowTimeoutMsg)
	}
	osImages, err := r.nmOSImages(wctx, u, st)
	if err != nil {
		cancelWindow()
		return r.classifyStepErr(ctx, wctx, windowDeadline, liveAuth.expiresAt, err, windowTimeoutMsg)
	}
	v, err := r.evaluateNodeMaintenancePredicate(wctx, u, liveAuth, v1alpha1.TalosMaintenanceWindow, osImages, false)
	wTimedOut := errors.Is(wctx.Err(), context.DeadlineExceeded)
	cancelWindow()
	if err != nil {
		if cErr := r.classifyStepErr(ctx, wctx, windowDeadline, liveAuth.expiresAt, err, windowTimeoutMsg); !errors.Is(cErr, err) {
			return cErr
		}
		v = predicateVerdict{failing: []string{"evaluation"}, detail: err.Error()}
	}
	r.recordGate(st, v1alpha1.TalosMaintenanceWindow, v)
	if wTimedOut || !r.now().Before(windowDeadline) {
		if v.detail != "" {
			return stopf("Window check before dispatch timed out: %s", v.detail)
		}
		return stopf("%s", windowTimeoutMsg)
	}
	if !v.passed {
		return stopf("Window no longer passes before dispatch: %s", v.detail)
	}
	return nil
}

// nmUncordon is step 7.
func (r *Reconciler) nmUncordon(ctx context.Context, u *v1alpha1.TalosUpgrade, auth *authorizedContext) error {
	st := nmNode(u)
	knownGrantExpiresAt := auth.expiresAt
	var lastErr error
	for attempt := 1; ; attempt++ {
		if err := ctx.Err(); err != nil {
			return err
		}
		iterCtx, cancelIter, err := r.stepCallContext(ctx, 0, time.Time{}, knownGrantExpiresAt)
		if err != nil {
			return err
		}
		n, err := r.getBoundNode(iterCtx, st)
		if err != nil {
			cancelIter()
			return r.classifyStepErr(ctx, iterCtx, time.Time{}, knownGrantExpiresAt, err, "")
		}
		marker, marked := cordonMarker(n)
		switch {
		case !marked && !n.Spec.Unschedulable:
			cancelIter()
			return r.setStepBounded(ctx, u, time.Time{}, knownGrantExpiresAt, v1alpha1.TalosNodeMaintenanceStepRestored, auth.cfg.NodeMaintenance.EffectiveRestoreTimeout(), "uncordoned; waiting for the Restored predicate", "", func(s *v1alpha1.TalosNodeMaintenanceNodeStatus) {
				now := metav1.NewTime(r.now())
				s.UncordonedAt = &now
			})
		case marked && marker != st.Marker:
			cancelIter()
			return stopf("Node %s carries the maintenance cordon marker of TalosUpgrade UID %q", n.Name, marker)
		case !marked:
			cancelIter()
			return stopf("Node %s lost this run's marker but stays cordoned: changed outside the run", n.Name)
		case !n.Spec.Unschedulable:
			cancelIter()
			return stopWithRecovery(
				fmt.Sprintf("the node rebooted and is already schedulable, but still carries %s; verify its health and remove that annotation before another disruption", v1alpha1.TalosMaintenanceCordonAnnotation),
				"Node %s was uncordoned outside the run but keeps its marker", n.Name,
			)
		}
		if attempt > maxNodePatchAttempts {
			cancelIter()
			return stopf("Node %s kept changing; uncordon gave up after %d attempts: %v", n.Name, maxNodePatchAttempts, lastErr)
		}
		dc, err := r.mintNodeDrainClient(iterCtx, u, v1alpha1.TalosNodeMaintenanceStepUncordon)
		cancelIter()
		if err != nil {
			if errors.Is(err, errNodeMaintenanceStop) {
				return stopWithRecovery(
					fmt.Sprintf("the node rebooted and is still cordoned; verify its health, then uncordon it by hand and remove annotation %s to unlock other disruptions", v1alpha1.TalosMaintenanceCordonAnnotation),
					"%s", strings.TrimPrefix(err.Error(), errNodeMaintenanceStop.Error()+": "),
				)
			}
			return r.classifyStepErr(ctx, iterCtx, time.Time{}, knownGrantExpiresAt, err, "")
		}
		knownGrantExpiresAt = dc.grantExpiresAt
		patch, err := uncordonPatch(n, st.Marker)
		if err != nil {
			return err
		}
		wctx, cancel, err := r.stepCallContext(ctx, kubeWriteTimeout, time.Time{}, dc.grantExpiresAt)
		if err != nil {
			return err
		}
		err = dc.Patch(wctx, &corev1.Node{ObjectMeta: metav1.ObjectMeta{Name: n.Name}}, patch)
		cancel()
		if err != nil {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			if !isPatchPreconditionFailure(err) {
				// Read back in case the uncordon committed before the response was lost.
				rctx, rcancel, rErr := r.stepCallContext(ctx, kubeWriteTimeout, time.Time{}, dc.grantExpiresAt)
				if rErr == nil {
					after, gErr := r.getBoundNode(rctx, st)
					rcancel()
					if gErr == nil {
						afterMarker, afterMarked := cordonMarker(after)
						if !afterMarked && !after.Spec.Unschedulable {
							return r.setStepBounded(ctx, u, time.Time{}, dc.grantExpiresAt, v1alpha1.TalosNodeMaintenanceStepRestored, auth.cfg.NodeMaintenance.EffectiveRestoreTimeout(), "uncordoned; waiting for the Restored predicate", "", func(s *v1alpha1.TalosNodeMaintenanceNodeStatus) {
								now := metav1.NewTime(r.now())
								s.UncordonedAt = &now
							})
						}
						if afterMarked && afterMarker == st.Marker && after.Spec.Unschedulable {
							return stopWithRecovery(
								fmt.Sprintf("the node rebooted and is still cordoned; verify its health, then uncordon it by hand and remove annotation %s to unlock other disruptions", v1alpha1.TalosMaintenanceCordonAnnotation),
								"uncordon Node %s: %v", n.Name, err,
							)
						}
					}
				}
				return stopWithRecovery(
					fmt.Sprintf("the node rebooted and the uncordon outcome is unknown; verify its health, uncordon it by hand if still cordoned, and then remove annotation %s if present to unlock other disruptions", v1alpha1.TalosMaintenanceCordonAnnotation),
					"uncordon Node %s: %v", n.Name, err,
				)
			}
			lastErr = err
		}
	}
}

// checkCordonMarkers refuses while any Node carries a maintenance cordon
// marker, except a NodeMaintenance run's own marker on its own Node.
func checkCordonMarkers(u *v1alpha1.TalosUpgrade, nodes []corev1.Node) error {
	for i := range nodes {
		if owner, ok := cordonMarker(&nodes[i]); ok && !ownsMaintenanceCordon(u, &nodes[i], owner) {
			return fmt.Errorf("%w: kubernetes node %q carries the maintenance cordon marker of TalosUpgrade UID %q", errMaintenanceCordonHeld, nodes[i].Name, owner)
		}
	}
	return nil
}

// checkProviderOffNode refuses a run on the node that hosts this provider: in
// v1 the provider never evicts itself.
func (r *Reconciler) checkProviderOffNode(ctx context.Context, nodeName string) error {
	id := r.ProviderPod
	if id == nil || id.Namespace == "" || id.Name == "" || id.UID == "" {
		return stopf("the provider Pod identity is not configured (POD_NAMESPACE, POD_NAME, POD_UID), so the run can't tell whether it would drain its own node")
	}
	var p corev1.Pod
	if err := r.reader().Get(ctx, client.ObjectKey{Namespace: id.Namespace, Name: id.Name}, &p); err != nil {
		return stopf("read provider Pod %s/%s: %v", id.Namespace, id.Name, err)
	}
	if string(p.UID) != id.UID {
		return stopf("provider Pod %s/%s has UID %s, want %s", id.Namespace, id.Name, p.UID, id.UID)
	}
	if p.Spec.NodeName == "" || p.Spec.NodeName == nodeName {
		return stopf("jita-talos-provider (%s/%s) runs on the target node %s; NodeMaintenance refuses the provider's own node", id.Namespace, id.Name, nodeName)
	}
	return nil
}
