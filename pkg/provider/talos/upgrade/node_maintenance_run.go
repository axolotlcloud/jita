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
	"github.com/axolotlcloud/jita/internal/redact"
	"github.com/axolotlcloud/jita/pkg/provider/talos"
)

// NodeMaintenance publishes its stop reasons and step messages in
// TalosUpgrade status the way the rest of this package does (see redact.go):
// a stop's reason keeps every Kubernetes and Talos error wrapped with %w (see
// nmStop), and that text leaves the process only through nmStopText,
// failureText, and nmNoteText, which keep jita's wording and reduce source
// errors and tainted remote values.
func init() {
	redact.Register(
		errNodeMaintenanceStop,
		errNodeMaintenanceBounce,
		errMigrationPending,
		errDrainWriterStopped,
		errDrainPodChanged,
	)
}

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
	// nodePatchStepTimeout bounds the Cordon and Uncordon steps.
	nodePatchStepTimeout = 2 * time.Minute
)

// nmStop stops a NodeMaintenance run. Its text is errNodeMaintenanceStop's
// and its reason's, and it unwraps only to errNodeMaintenanceStop, as a stop
// always has: an error in its reason never changes how callers classify the
// stop. reason keeps that error's chain for nmStopText alone. recovery, when
// set, replaces the step's default recovery guidance.
type nmStop struct {
	reason   error
	recovery string
}

func (e *nmStop) Error() string { return errNodeMaintenanceStop.Error() + ": " + e.reason.Error() }
func (e *nmStop) Unwrap() error { return errNodeMaintenanceStop }

// stopf returns a stop whose reason is fmt.Errorf(format, args...). Wrap
// every error argument with %w, never %v, so nmStopText can tell jita's text
// from a source error's. A stop passed as an argument contributes its
// reason, so a stop never nests inside another's reason, where a sink could
// read only its sentinel.
func stopf(format string, args ...any) error {
	return &nmStop{reason: fmt.Errorf(format, stopReasons(args)...)}
}

func stopWithRecovery(recovery, format string, args ...any) error {
	return &nmStop{reason: fmt.Errorf(format, stopReasons(args)...), recovery: recovery}
}

// stopReasons replaces each stop in args with its reason.
func stopReasons(args []any) []any {
	out := args
	for i, a := range args {
		if s, ok := a.(*nmStop); ok {
			if &out[0] == &args[0] {
				out = slices.Clone(args)
			}
			out[i] = s.reason
		}
	}
	return out
}

// stopReason returns err's reason when err is itself a stop, so it can be
// wrapped again with %w, or err.
func stopReason(err error) error {
	if s, ok := err.(*nmStop); ok { //nolint:errorlint // only a stop itself, as its text begins with the stop's
		return s.reason
	}
	return err
}

// nmStopText is the publishable reason of a stop on nodeName: failureText of
// its reason, so jita's text is kept and source errors and tainted remote
// values are reduced. Any other error is published whole by failureText.
func nmStopText(ctx context.Context, nodeName string, err error) string {
	return strings.TrimPrefix(failureText(ctx, "node maintenance", nodeName, stopReason(err)), errNodeMaintenanceStop.Error()+": ")
}

// nmNoteText is the publishable form of a step message jita built, with the
// remote values this Reconcile recorded as tainted removed. When the record
// can't vouch for that (see sourceErrors.scrub), the note is withheld.
func nmNoteText(ctx context.Context, msg string) string {
	clean, ok := sourceErrorsFrom(ctx).scrub(msg)
	if !ok {
		clean = redact.Withheld
	}
	return truncateNodeMessage(clean)
}

// stepCallContext bounds an in-flight call by the earliest of callCap (if > 0),
// stepDeadline (if non-zero), and grantExpiresAt (if non-zero) on r.now().
func (r *Reconciler) stepCallContext(parent context.Context, callCap time.Duration, stepDeadline, grantExpiresAt time.Time) (context.Context, context.CancelFunc, error) {
	now := r.now()
	if !grantExpiresAt.IsZero() && !now.Before(grantExpiresAt) {
		return nil, nil, &grantExpiredError{
			expiresAt: grantExpiresAt,
			msg:       "AccessRequest grant expired",
		}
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
		return stopf("%s: %w", timeoutMsg, err)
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
	msg = nmNoteText(ctx, msg)
	st.Message = msg
	u.Status.CurrentNode = st.Name
	u.Status.Message = truncateMessage(fmt.Sprintf("node %s: %s: %s", st.Name, step, msg))
	return r.persistBoundedStepStatus(ctx, u, prev, stepDeadline, grantExpiresAt, timeoutMsg)
}

func nmStepTimeout(cfg *talos.NodeMaintenanceConfig, step v1alpha1.TalosNodeMaintenanceStep) time.Duration {
	switch step {
	case v1alpha1.TalosNodeMaintenanceStepMigrateVMIs:
		return cfg.EffectiveMigrationTimeout()
	case v1alpha1.TalosNodeMaintenanceStepCordon, v1alpha1.TalosNodeMaintenanceStepUncordon:
		return nodePatchStepTimeout
	case v1alpha1.TalosNodeMaintenanceStepDrain:
		return cfg.EffectiveDrainTimeout()
	case v1alpha1.TalosNodeMaintenanceStepWindow, v1alpha1.TalosNodeMaintenanceStepDispatch:
		// An unsent Dispatch has one Window evaluation's budget; a sent one
		// is bounded by the node's persisted wait deadline instead.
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
	if st.Step == v1alpha1.TalosNodeMaintenanceStepDispatch && len(u.Status.Nodes) > 0 {
		switch n := &u.Status.Nodes[0]; {
		case n.Phase == v1alpha1.TalosNodePhaseSucceeded:
			return time.Time{}, ""
		case n.DispatchedAt != nil:
			d := r.resumeWaitDeadline(n)
			return d, fmt.Sprintf("the node was not verified by its wait deadline %s; the dispatch fence is held", d.UTC().Format(time.RFC3339))
		}
	}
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
	if st.Step == v1alpha1.TalosNodeMaintenanceStepDispatch && len(u.Status.Nodes) > 0 &&
		(u.Status.Nodes[0].Phase == v1alpha1.TalosNodePhaseSucceeded || u.Status.Nodes[0].DispatchedAt != nil) {
		// A sent Dispatch is past its unsent budget: a verified boot only
		// moves on, and an unverified one has its wait deadline.
		return time.Time{}, ""
	}
	timeout := nmStepTimeout(cfg, st.Step)
	if timeout <= 0 || st.StepStartedAt == nil {
		return time.Time{}, ""
	}
	return st.StepStartedAt.Add(timeout), nmStepTimeoutMessage(st.Step)
}

// noteStepBounded updates the current step's message within stepDeadline and
// grantExpiresAt, persisting only a change.
func (r *Reconciler) noteStepBounded(ctx context.Context, u *v1alpha1.TalosUpgrade, stepDeadline, grantExpiresAt time.Time, msg, timeoutMsg string) error {
	st := nmNode(u)
	msg = nmNoteText(ctx, msg)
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
	msg = nmNoteText(ctx, msg)
	st.Message = msg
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
		return &grantExpiredError{
			expiresAt: grantExpiresAt,
			msg:       fmt.Sprintf("AccessRequest grant expired: %v", err),
		}
	}
	if errors.Is(err, context.DeadlineExceeded) || (stepCtx != nil && errors.Is(stepCtx.Err(), context.DeadlineExceeded)) || (!deadline.IsZero() && !r.now().Before(deadline)) {
		return stopf("%s: %w", timeoutMsg, err)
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
	if st.StepDeadline != nil && !st.StepDeadline.IsZero() {
		return st.StepDeadline.Time
	}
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
					err = stopf("%w %d times before dispatch", err, nextBounces)
					break
				}
				err = r.setStepBounded(ctx, u, time.Time{}, auth.expiresAt, v1alpha1.TalosNodeMaintenanceStepDrain, auth.cfg.NodeMaintenance.EffectiveDrainTimeout(), "draining again: "+failureText(ctx, "dispatch", st.Name, err), "", func(s *v1alpha1.TalosNodeMaintenanceNodeStatus) {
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
	recovery := stopRecovery(st.Step, string(u.UID))
	var se *nmStop
	if errors.As(err, &se) && se.recovery != "" {
		recovery = se.recovery
	}
	reason := nmStopText(ctx, st.Name, err)
	// Recovery guidance can quote a Node's cordon marker. If the record can't
	// scrub it, give the step's own guidance, which quotes only this run's UID.
	rec := sourceErrorsFrom(ctx)
	if clean, ok := rec.scrub(recovery); ok {
		recovery = clean
	} else {
		recovery = stopRecovery(st.Step, string(u.UID))
	}
	// Put recovery guidance first so the 512-byte status summary limit can't
	// truncate what was left behind.
	msg := fmt.Sprintf("stopped at step %s: %s; reason: %s", st.Step, recovery, reason)
	if ctx.Err() != nil || errors.Is(err, errRequestCancelled) || errors.Is(err, context.Canceled) {
		// Revocation or expiry ends the run Cancelled; a shutdown leaves it
		// for the next leader. Either way this stop writes nothing.
		return fmt.Errorf("stopped at step %s: %s; %w", st.Step, recovery, err)
	}
	st.Message = truncateNodeMessage(msg)
	// msg is built from sanitized parts: terminalFailureText keeps it as it
	// is, even if the record overflows before the run finishes.
	rec.markPublished(msg)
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
	return fmt.Sprintf("stopped at step %s: %s; reason: %s", step, stopRecovery(step, string(u.UID)), msg)
}

// ownCordonRecovery tells an operator to undo only this run's cordon: the
// marker value is the run's TalosUpgrade UID.
func ownCordonRecovery(state, marker string) string {
	return fmt.Sprintf("%s; only if it carries %s=%s, uncordon it by hand and remove that annotation (leave any other cordon to its owner)",
		state, v1alpha1.TalosMaintenanceCordonAnnotation, marker)
}

// clearedFenceRecovery is what a ClearFence leaves to an operator for a
// NodeMaintenance target: the node, cordoned with the target's marker, stays
// as the run left it. jita never uncordons it.
func clearedFenceRecovery(target *v1alpha1.TalosUpgrade) string {
	node, nodeUID := "", ""
	if nm := target.Status.NodeMaintenance; nm != nil && len(nm.Nodes) > 0 {
		node, nodeUID = nm.Nodes[0].KubeNodeName, string(nm.Nodes[0].KubeNodeUID)
	}
	if node == "" && len(target.Spec.Nodes) > 0 {
		node = target.Spec.Nodes[0]
	}
	return ownCordonRecovery(fmt.Sprintf("jita will not touch Node %s (UID %s) again for this run: verify it booted on the same machine and is healthy", node, nodeUID), string(target.UID))
}

// stopRecovery says what a stop at step left behind (plan r2, stop table).
// marker is the run's cordon marker value.
func stopRecovery(step v1alpha1.TalosNodeMaintenanceStep, marker string) string {
	switch step {
	case v1alpha1.TalosNodeMaintenanceStepPending, v1alpha1.TalosNodeMaintenanceStepPreflight:
		return "nothing was changed"
	case v1alpha1.TalosNodeMaintenanceStepMigrateVMIs:
		return "the node is still uncordoned; inspect the VirtualMachineInstanceMigration"
	case v1alpha1.TalosNodeMaintenanceStepCordon:
		return ownCordonRecovery("the node may be cordoned, not drained or rebooted", marker)
	case v1alpha1.TalosNodeMaintenanceStepDrain:
		return ownCordonRecovery("the node may be cordoned and partly drained, not rebooted", marker)
	case v1alpha1.TalosNodeMaintenanceStepWindow:
		return ownCordonRecovery("the node may be cordoned and drained, not rebooted", marker)
	case v1alpha1.TalosNodeMaintenanceStepDispatch:
		return ownCordonRecovery("the node may be cordoned and rebooting; if the dispatch fence is held, approve a ClearFence first (or the runbook's out-of-band procedure if the node does not return)", marker)
	case v1alpha1.TalosNodeMaintenanceStepSafeToUncordon, v1alpha1.TalosNodeMaintenanceStepUncordon:
		return ownCordonRecovery("the node rebooted and may still be cordoned; verify its health first", marker)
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
	if err := r.checkNodeMaintenanceAdmission(stepCtx); err != nil {
		if err = r.classifyDeadlineErr(u, auth.expiresAt, err); errors.Is(err, errRequestCancelled) {
			return err
		}
		return stopf("%w", err)
	}
	// Wait out the previous run's post-uncordon hold before anything else
	// is read, so every check below observes the cluster after it.
	if err := r.nmPostUncordonHold(stepCtx, u, auth); err != nil {
		return r.classifyDeadlineErr(u, auth.expiresAt, err)
	}
	if rem, want := auth.expiresAt.Sub(r.now()), cfg.EffectiveMinGrantRemaining(); rem < want {
		return stopf("%s of the grant is left, less than minGrantRemaining %s", rem.Truncate(time.Second), want)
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
		return stopf("read boot proof of %s: %w", nodeName, err)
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
			return stopf("read Talos version of %s: %w", nodeName, err)
		}
		if currentVer, err = talos.ParseSemver(raw); err != nil {
			return stopf("parse Talos version %q of %s: %w", raw, nodeName, err)
		}
		if err := talos.ValidateVersionStep(currentVer, targetVer, auth.cfg.EffectiveMaxMinorStep(), auth.cfg.EffectiveMaxVersion()); err != nil {
			return stopf("%w", err)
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
		return stopf("%w", err)
	}
	if err := requireSchedulableNodes(stepCtx, all); err != nil {
		return err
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
	if len(vmis) > 1 {
		names := make([]string, len(vmis))
		for i := range vmis {
			names[i] = vmis[i].GetNamespace() + "/" + vmis[i].GetName()
		}
		return stopf("%d VMIs run on %s (%s); v1 migrates at most one per run", len(vmis), kn.Name, strings.Join(names, ", "))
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
			return stopf("%w", err)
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
	// The cluster must look restored as well as ready to disrupt: Restored
	// passing again is the other half of the post-uncordon hold.
	vs, err := r.evaluateNodeMaintenancePredicates(stepCtx, u, auth,
		[]v1alpha1.TalosMaintenancePredicateName{v1alpha1.TalosMaintenancePreDisruption, v1alpha1.TalosMaintenanceRestored}, osImages, false)
	if err != nil {
		return r.classifyDeadlineErr(u, auth.expiresAt, err)
	}
	v, restored := vs[0], vs[1]
	r.recordGate(st, v1alpha1.TalosMaintenancePreDisruption, v)
	if !v.passed {
		return stopf("PreDisruption did not pass: %s", v.detail)
	}
	if err := r.withPeerServices(stepCtx, u, auth, &restored); err != nil {
		return err
	}
	if !restored.passed {
		r.recordGate(st, v1alpha1.TalosMaintenanceRestored, restored)
		return stopf("Restored did not pass before the disruption: %s", restored.detail)
	}
	for _, a := range restored.attested {
		if !slices.Contains(v.attested, a) {
			v.attested = append(v.attested, a)
		}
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

// nmMigrationVMI returns the VMI preflight recorded for migration, or nil. v1
// migrates at most one VMI per run.
func nmMigrationVMI(st *v1alpha1.TalosNodeMaintenanceNodeStatus) *v1alpha1.TalosNodeMaintenanceVMI {
	if len(st.MigrateVMIs) == 0 {
		return nil
	}
	return &st.MigrateVMIs[0]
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

// nmLiveAuth verifies live authorization within deadline and grant.
func (r *Reconciler) nmLiveAuth(ctx context.Context, u *v1alpha1.TalosUpgrade, deadline, grant time.Time, timeoutMsg string) (*authorizedContext, error) {
	authCtx, cancel, err := r.stepCallContext(ctx, 0, deadline, grant)
	if err != nil {
		return nil, r.classifyStepErr(ctx, nil, deadline, grant, err, timeoutMsg)
	}
	defer cancel()
	live, err := r.verifyLiveAuthorization(authCtx, u)
	if err != nil {
		return nil, r.classifyStepErr(ctx, authCtx, deadline, grant, err, timeoutMsg)
	}
	return live, nil
}

// nmMigrateVMIs is step 2: live-migrate the VMI preflight found on the node
// with one VirtualMachineInstanceMigration, before the cordon. The step has
// one budget, migrationTimeout from its start. A resumed step adopts the run's
// own migration and never creates a second one.
func (r *Reconciler) nmMigrateVMIs(ctx context.Context, u *v1alpha1.TalosUpgrade, auth *authorizedContext) error {
	timeout := auth.cfg.NodeMaintenance.EffectiveMigrationTimeout()
	timeoutMsg := fmt.Sprintf("VMI migration did not finish within %s", timeout)
	grant := auth.expiresAt
	var lastPending error
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		deadline := r.stepDeadline(nmNode(u), timeout)
		if !r.now().Before(deadline) {
			if lastPending != nil {
				return stopf("%s: %w", timeoutMsg, lastPending)
			}
			return stopf("%s", timeoutMsg)
		}
		live, err := r.nmLiveAuth(ctx, u, deadline, grant, timeoutMsg)
		if err != nil {
			return err
		}
		grant = live.expiresAt
		stepCtx, cancel, err := r.stepCallContext(ctx, 0, deadline, grant)
		if err != nil {
			return r.classifyStepErr(ctx, nil, deadline, grant, err, timeoutMsg)
		}
		done, pending, err := r.nmMigrateIter(ctx, stepCtx, u, live, deadline, timeoutMsg)
		cancel()
		if err != nil || done {
			return err
		}
		if pending != nil {
			lastPending = pending
		}
	}
}

func (r *Reconciler) nmMigrateIter(ctx, stepCtx context.Context, u *v1alpha1.TalosUpgrade, live *authorizedContext, deadline time.Time, timeoutMsg string) (done bool, pending, err error) {
	st := nmNode(u)
	fail := func(err error) error {
		return r.classifyStepErr(ctx, stepCtx, deadline, live.expiresAt, err, timeoutMsg)
	}
	if _, err := r.getBoundNode(stepCtx, st); err != nil {
		return false, nil, fail(err)
	}
	if len(st.MigrateVMIs) > 1 {
		return false, nil, stopf("%d VMIs are recorded for migration; v1 migrates at most one per run", len(st.MigrateVMIs))
	}
	req := nmMigrationVMI(st)
	if req == nil {
		// Nothing ran on the node at preflight; a VMI that landed since is
		// not this run's to move, and the run has no migration of its own.
		if st.Migration != nil {
			return false, nil, stopf("migration %s/%s is recorded, but preflight recorded no VMI", st.Migration.Namespace, st.Migration.Name)
		}
		if runMigs, err := r.listRunMigrations(stepCtx, u); err != nil {
			return false, nil, fail(err)
		} else if len(runMigs) > 0 {
			return false, nil, stopf("VirtualMachineInstanceMigration %s/%s of this run exists, but preflight recorded no VMI", runMigs[0].GetNamespace(), runMigs[0].GetName())
		}
		vmis, err := r.vmisOnNode(stepCtx, st.KubeNodeName)
		if err != nil {
			return false, nil, fail(err)
		}
		if len(vmis) > 0 {
			return false, nil, stopf("VMI %s/%s landed on node %s after preflight", vmis[0].GetNamespace(), vmis[0].GetName(), st.KubeNodeName)
		}
		return true, nil, r.setStepBounded(ctx, u, deadline, live.expiresAt, v1alpha1.TalosNodeMaintenanceStepCordon, nodePatchStepTimeout, "no VMI on the node; cordoning", timeoutMsg, nil)
	}

	if st.Migration == nil {
		// Adopt the run's own migration (after a restart between create and
		// its status write) before ever creating one.
		runMigs, err := r.listRunMigrations(stepCtx, u)
		if err != nil {
			return false, nil, fail(err)
		}
		switch len(runMigs) {
		case 0:
			if req.MigrationStartedAt != nil {
				// The intent was recorded, so a create was or may have been
				// sent: it can still land, or it landed and was removed. Never
				// send a second one.
				return false, nil, stopWithRecovery(
					unknownMigrationRecovery(u, req),
					"a VirtualMachineInstanceMigration for VMI %s/%s was requested at %s, and no migration of this run is visible; refusing to create another",
					req.Namespace, req.Name, req.MigrationStartedAt.UTC().Format(time.RFC3339),
				)
			}
			return false, nil, r.createMigration(ctx, u, live, req, deadline, timeoutMsg)
		case 1:
			m := &runMigs[0]
			if m.GetNamespace() != req.Namespace || vmimVMIName(m) != req.Name {
				return false, nil, stopf("VirtualMachineInstanceMigration %s/%s of this run migrates VMI %s, not %s/%s",
					m.GetNamespace(), m.GetName(), vmimVMIName(m), req.Namespace, req.Name)
			}
			return false, nil, r.trackMigration(ctx, u, deadline, live.expiresAt, timeoutMsg, m)
		default:
			return false, nil, stopf("this run owns %d VirtualMachineInstanceMigrations; it creates at most one", len(runMigs))
		}
	}

	mig := *st.Migration
	err = r.checkMigrationDone(stepCtx, &mig, st.KubeNodeName, req.UID)
	switch {
	case err == nil:
		return true, nil, r.setStepBounded(ctx, u, deadline, live.expiresAt, v1alpha1.TalosNodeMaintenanceStepCordon, nodePatchStepTimeout,
			fmt.Sprintf("migrated VMI %s/%s with %s; cordoning", mig.Namespace, mig.VMIName, mig.Name), timeoutMsg,
			func(s *v1alpha1.TalosNodeMaintenanceNodeStatus) {
				now := metav1.NewTime(r.now())
				s.MigrateVMIs[0].MigratedAt = &now
			})
	case errors.Is(err, errMigrationPending):
		if nErr := r.noteStepBounded(ctx, u, deadline, live.expiresAt, fmt.Sprintf("waiting for migration %s/%s of VMI %s", mig.Namespace, mig.Name, mig.VMIName), timeoutMsg); nErr != nil {
			return false, nil, nErr
		}
		if sErr := r.sleepStep(ctx, deadline, live.expiresAt); sErr != nil {
			return false, nil, sErr
		}
		return false, err, nil
	default:
		return false, nil, fail(err)
	}
}

// createMigration creates the run's one VMIM for req. It checks the VMI before
// minting and again after: the bound Node, no migration in flight, and last,
// an uncached read of the VMI itself.
func (r *Reconciler) createMigration(ctx context.Context, u *v1alpha1.TalosUpgrade, live *authorizedContext, req *v1alpha1.TalosNodeMaintenanceVMI, deadline time.Time, timeoutMsg string) error {
	st := nmNode(u)
	allowed := live.cfg.NodeMaintenance.AllowedVMIs
	check := func(c context.Context) error {
		if _, err := r.getBoundNode(c, st); err != nil {
			return err
		}
		if err := r.checkNoInFlightVMIM(c, req.Namespace, req.Name); err != nil {
			return err
		}
		v, err := r.getVMI(c, req.Namespace, req.Name)
		if apierrors.IsNotFound(err) {
			return stopf("VMI %s/%s disappeared before its migration was created", req.Namespace, req.Name)
		}
		if err != nil {
			return err
		}
		if v.GetUID() != req.UID {
			return stopf("VMI %s/%s was replaced (UID %s, preflight bound %s)", req.Namespace, req.Name, v.GetUID(), req.UID)
		}
		if node, _, _ := unstructured.NestedString(v.Object, "status", "nodeName"); node != st.KubeNodeName {
			return stopf("VMI %s/%s left node %s (now on %q) without a migration of this run", req.Namespace, req.Name, st.KubeNodeName, node)
		}
		if err := checkVMIEligible(v, allowed); err != nil {
			return stopf("%w", err)
		}
		return nil
	}
	call := func(timeoutCap time.Duration, grant time.Time, fn func(context.Context) error) error {
		c, cancel, err := r.stepCallContext(ctx, timeoutCap, deadline, grant)
		if err != nil {
			return r.classifyStepErr(ctx, nil, deadline, grant, err, timeoutMsg)
		}
		defer cancel()
		if err := fn(c); err != nil {
			return r.classifyStepErr(ctx, c, deadline, grant, err, timeoutMsg)
		}
		return nil
	}

	if err := call(0, live.expiresAt, check); err != nil {
		return err
	}
	wctx, cancel, err := r.stepCallContext(ctx, 0, deadline, live.expiresAt)
	if err != nil {
		return r.classifyStepErr(ctx, nil, deadline, live.expiresAt, err, timeoutMsg)
	}
	defer cancel()
	dw, err := r.openDrainWriter(wctx, u, st.Name, v1alpha1.TalosNodeMaintenanceStepMigrateVMIs, live.expiresAt)
	if err != nil {
		return r.classifyStepErr(ctx, wctx, deadline, live.expiresAt, err, timeoutMsg)
	}
	if err := call(0, live.expiresAt, check); err != nil {
		return err
	}
	// Record the intent before the create, as DispatchedAt is recorded before
	// a Talos RPC. The writer refuses to create without it, and a resume that
	// finds it never creates again: it adopts the run's visible migration or
	// stops. The status CAS lets only one attempt record it.
	if err := r.persistStepProgressBounded(ctx, u, deadline, live.expiresAt,
		fmt.Sprintf("creating a migration for VMI %s/%s", req.Namespace, req.Name), timeoutMsg,
		func(s *v1alpha1.TalosNodeMaintenanceNodeStatus) {
			now := metav1.NewTime(r.now())
			s.MigrateVMIs[0].MigrationStartedAt = &now
		}); err != nil {
		return err
	}
	req = nmMigrationVMI(nmNode(u))
	m, err := dw.createMigration(client.ObjectKey{Namespace: req.Namespace, Name: req.Name}, req.UID)
	switch {
	case err == nil:
		return r.trackMigration(ctx, u, deadline, live.expiresAt, timeoutMsg, m)
	case ctx.Err() != nil:
		return ctx.Err()
	case errors.Is(err, errRequestCancelled):
		return err
	case !live.expiresAt.IsZero() && !r.now().Before(live.expiresAt):
		return r.classifyStepErr(ctx, wctx, deadline, live.expiresAt, err, timeoutMsg)
	case apierrors.IsForbidden(err) || apierrors.IsInvalid(err):
		return stopf("create VirtualMachineInstanceMigration for VMI %s/%s: %w", req.Namespace, req.Name, err)
	default:
		// The create was sent and not refused: a request timeout or an
		// elapsed step budget leaves its outcome unknown too.
		return stopWithRecovery(
			unknownMigrationRecovery(u, req),
			"create VirtualMachineInstanceMigration for VMI %s/%s: outcome unknown: %w", req.Namespace, req.Name, err,
		)
	}
}

// unknownMigrationRecovery says what a stop with a migration create of
// unknown outcome left behind.
func unknownMigrationRecovery(u *v1alpha1.TalosUpgrade, req *v1alpha1.TalosNodeMaintenanceVMI) string {
	return fmt.Sprintf("the node is still uncordoned; the migration may have been created: inspect `kubectl -n %s get vmim -l %s=%s` and VMI %s/%s before retrying",
		req.Namespace, NodeMaintenanceUIDLabel, u.UID, req.Namespace, req.Name)
}

// trackMigration records m as the run's migration within the step's budget.
func (r *Reconciler) trackMigration(ctx context.Context, u *v1alpha1.TalosUpgrade, deadline, grantExpiresAt time.Time, timeoutMsg string, m *unstructured.Unstructured) error {
	return r.persistStepProgressBounded(ctx, u, deadline, grantExpiresAt,
		fmt.Sprintf("migrating VMI %s/%s with %s", m.GetNamespace(), vmimVMIName(m), m.GetName()),
		timeoutMsg,
		func(st *v1alpha1.TalosNodeMaintenanceNodeStatus) {
			if st.MigrateVMIs[0].MigrationStartedAt == nil {
				now := metav1.NewTime(r.now())
				st.MigrateVMIs[0].MigrationStartedAt = &now
			}
			st.Migration = &v1alpha1.TalosNodeMaintenanceMigration{
				Namespace: m.GetNamespace(),
				Name:      m.GetName(),
				VMIName:   vmimVMIName(m),
				UID:       m.GetUID(),
			}
		})
}

// checkCordonPreconditions revalidates that it is safe to cordon nodeName:
// provider Pod off the node, no active virt-launcher Pod or VMI on the node,
// and the recorded migration still proven. The proof reads the VMI last, so it
// is the freshest observation before the cordon patch.
func (r *Reconciler) checkCordonPreconditions(ctx context.Context, st *v1alpha1.TalosNodeMaintenanceNodeStatus, nodeName string) error {
	nothing := "nothing was cordoned or drained; "
	if err := r.checkProviderOffNode(ctx, nodeName); err != nil {
		if errors.Is(err, errNodeMaintenanceStop) {
			return stopWithRecovery(nothing+"move jita-talos-provider off the node before retrying",
				"%w", stopReason(err))
		}
		return err
	}
	if launchers, err := r.activeLaunchersOnNode(ctx, nodeName); err != nil {
		return err
	} else if len(launchers) > 0 {
		return stopWithRecovery(nothing+"wait for or migrate the virt-launcher Pod off the node before cordoning",
			"virt-launcher Pods run on %s before cordon: %s", nodeName, strings.Join(launchers, ", "))
	}
	if vmis, err := r.vmisOnNode(ctx, nodeName); err != nil {
		return err
	} else if len(vmis) > 0 {
		return stopWithRecovery(nothing+"migrate the VMI off the node before cordoning",
			"VMI %s/%s runs on %s before cordon", vmis[0].GetNamespace(), vmis[0].GetName(), nodeName)
	}
	req := nmMigrationVMI(st)
	if req == nil {
		return nil
	}
	if st.Migration == nil {
		return stopWithRecovery(nothing+"verify the VMI's migration before retrying",
			"VMI %s/%s has no recorded migration before cordon", req.Namespace, req.Name)
	}
	if err := r.checkMigrationDone(ctx, st.Migration, nodeName, req.UID); err != nil {
		if errors.Is(err, errNodeMaintenanceStop) || errors.Is(err, errMigrationPending) {
			return stopWithRecovery(nothing+"verify the migrated VMI before retrying",
				"VMI %s/%s migration proof no longer holds before cordon: %w", req.Namespace, req.Name, stopReason(err))
		}
		return err
	}
	return nil
}

// nmCall runs fn under the earlier of deadline and grant, classifying its
// error against them.
func (r *Reconciler) nmCall(ctx context.Context, deadline, grant time.Time, timeoutMsg string, fn func(context.Context) error) error {
	c, cancel, err := r.stepCallContext(ctx, 0, deadline, grant)
	if err != nil {
		return r.classifyStepErr(ctx, nil, deadline, grant, err, timeoutMsg)
	}
	defer cancel()
	return r.classifyStepErr(ctx, c, deadline, grant, fn(c), timeoutMsg)
}

// preDisruptionNeedsRecheck reports whether the persisted PreDisruption verdict
// in st.LastGate is past its validUntil (or missing when verdicts carry a
// validUntil).
func (r *Reconciler) preDisruptionNeedsRecheck(st *v1alpha1.TalosNodeMaintenanceNodeStatus) bool {
	if st.LastGate != nil && st.LastGate.Predicate == v1alpha1.TalosMaintenancePreDisruption && st.LastGate.Passed {
		if st.LastGate.ValidUntil != nil {
			return !r.now().Before(st.LastGate.ValidUntil.Time)
		}
		// In unit tests using predicateHook without predicateValidFor, verdicts
		// carry no validUntil unless explicitly set.
		if r.predicateHook != nil && r.predicateValidFor == 0 {
			return false
		}
		return true
	}
	if r.predicateHook != nil && r.predicateValidFor == 0 {
		return false
	}
	return true
}

// ensureCordonedPreDisruptionFresh enforces the PreDisruption freshness bound
// after this run's cordon has landed and before the run's first eviction. When
// the recorded PreDisruption verdict is still within ValidUntil it returns nil;
// otherwise it re-evaluates PreDisruption (tolerating only this run's own
// cordon on the target node) and stops with own-cordon recovery if the recheck
// fails or is already expired.
func (r *Reconciler) ensureCordonedPreDisruptionFresh(
	ctx context.Context,
	u *v1alpha1.TalosUpgrade,
	st *v1alpha1.TalosNodeMaintenanceNodeStatus,
	live *authorizedContext,
	deadline time.Time,
	grant *time.Time,
	timeoutMsg string,
) error {
	if !r.preDisruptionNeedsRecheck(st) {
		return nil
	}
	if live == nil {
		var err error
		live, err = r.nmLiveAuth(ctx, u, deadline, *grant, timeoutMsg)
		if err != nil {
			return err
		}
		*grant = live.expiresAt
	}
	var v predicateVerdict
	if err := r.nmCall(ctx, deadline, *grant, timeoutMsg, func(c context.Context) error {
		osImages, err := r.nmOSImages(c, u, st)
		if err != nil {
			return err
		}
		v, err = r.evaluateNodeMaintenancePredicateWith(c, u, live, v1alpha1.TalosMaintenancePreDisruption, osImages, false, st.Marker)
		return err
	}); err != nil {
		return err
	}
	r.recordGate(st, v1alpha1.TalosMaintenancePreDisruption, v)
	state := "the node was cordoned, not drained or rebooted"
	if st.Step == v1alpha1.TalosNodeMaintenanceStepDrain {
		state = "the node was cordoned, maybe partly drained, not rebooted"
	}
	recovery := ownCordonRecovery(state, st.Marker)
	if !v.passed {
		return stopWithRecovery(recovery, "PreDisruption no longer passes before drain: %s", v.detail)
	}
	if !v.validUntil.IsZero() && !r.now().Before(v.validUntil) {
		return stopWithRecovery(recovery, "the PreDisruption verdict expired at %s before drain", v.validUntil.UTC().Format(time.RFC3339))
	}
	return nil
}

// nmCordon is step 3: within its deadline, re-evaluate PreDisruption and
// cordon the node with the run's marker once the pre-cordon checks pass,
// before the mint and again after it, requiring PreDisruption's validUntil to
// hold through the cordon write.
func (r *Reconciler) nmCordon(ctx context.Context, u *v1alpha1.TalosUpgrade, auth *authorizedContext) error {
	st := nmNode(u)
	deadline := r.stepDeadline(st, nodePatchStepTimeout)
	timeoutMsg := fmt.Sprintf("cordon did not finish within %s", nodePatchStepTimeout)
	grant := auth.expiresAt
	nothing := "nothing was cordoned or drained; the node is still schedulable"
	readNode := func(n **corev1.Node) func(context.Context) error {
		return func(c context.Context) error {
			var err error
			*n, err = r.getBoundNode(c, st)
			return err
		}
	}
	cordoned := func() error {
		return r.setStepBounded(ctx, u, deadline, grant, v1alpha1.TalosNodeMaintenanceStepDrain, auth.cfg.NodeMaintenance.EffectiveDrainTimeout(), "cordoned with marker "+st.Marker+"; draining", timeoutMsg, func(s *v1alpha1.TalosNodeMaintenanceNodeStatus) {
			now := metav1.NewTime(r.now())
			s.CordonedAt = &now
		})
	}
	verdictExpired := func(v *predicateVerdict) bool {
		return v != nil && !v.validUntil.IsZero() && !r.now().Before(v.validUntil)
	}
	preExpiryErr := func(v *predicateVerdict) error {
		return fmt.Errorf("the PreDisruption verdict expired at %s before cordon", v.validUntil.UTC().Format(time.RFC3339))
	}
	var lastErr error
	var lastErrPreExpiry bool
	var preVerdict *predicateVerdict
	for attempt := 1; ; attempt++ {
		if err := ctx.Err(); err != nil {
			return err
		}
		var n *corev1.Node
		if err := r.nmCall(ctx, deadline, grant, timeoutMsg, readNode(&n)); err != nil {
			return err
		}
		// Inspect the cordon before the pre-cordon checks so a resumed Cordon
		// whose patch already landed advances to Drain after enforcing the
		// PreDisruption freshness bound.
		marker, marked := cordonMarker(ctx, n)
		switch {
		case marked && marker == st.Marker && n.Spec.Unschedulable:
			if err := r.ensureCordonedPreDisruptionFresh(ctx, u, st, nil, deadline, &grant, timeoutMsg); err != nil {
				return err
			}
			return cordoned()
		case marked && marker != st.Marker:
			return stopWithRecovery(
				fmt.Sprintf("nothing was cordoned by this run; the node carries TalosUpgrade %q's maintenance cordon marker: resolve that run's disruption before another one", marker),
				"Node %s carries the maintenance cordon marker of TalosUpgrade UID %q", n.Name, marker,
			)
		case marked:
			return stopWithRecovery(
				fmt.Sprintf("the node is schedulable, not drained or rebooted, but still carries %s=%s (this run's marker); remove that annotation to unlock other disruptions", v1alpha1.TalosMaintenanceCordonAnnotation, st.Marker),
				"Node %s carries this run's marker but is schedulable: changed outside the run", n.Name,
			)
		case n.Spec.Unschedulable:
			return stopWithRecovery(
				"nothing was cordoned by this run; the node was cordoned outside it with no maintenance marker: inspect it and uncordon it by hand",
				"Node %s was cordoned outside the run", n.Name,
			)
		}
		if err := r.nmCall(ctx, deadline, grant, timeoutMsg, func(c context.Context) error { return r.checkCordonPreconditions(c, st, n.Name) }); err != nil {
			return err
		}
		if attempt > maxNodePatchAttempts {
			if lastErrPreExpiry {
				return stopWithRecovery(nothing, "cordon gave up after %d attempts: %w", maxNodePatchAttempts, lastErr)
			}
			return stopWithRecovery(nothing, "Node %s kept changing; cordon gave up after %d attempts: %w", n.Name, maxNodePatchAttempts, lastErr)
		}
		// Re-evaluate PreDisruption right before the first cordon write (after
		// MigrateVMIs, which may take up to migrationTimeout) so freshness
		// bounds hold when the node is actually disrupted.
		if preVerdict == nil {
			live, err := r.nmLiveAuth(ctx, u, deadline, grant, timeoutMsg)
			if err != nil {
				return err
			}
			grant = live.expiresAt
			var v predicateVerdict
			if err := r.nmCall(ctx, deadline, grant, timeoutMsg, func(c context.Context) error {
				osImages, err := r.nmOSImages(c, u, st)
				if err != nil {
					return err
				}
				v, err = r.evaluateNodeMaintenancePredicate(c, u, live, v1alpha1.TalosMaintenancePreDisruption, osImages, false)
				return err
			}); err != nil {
				return err
			}
			r.recordGate(st, v1alpha1.TalosMaintenancePreDisruption, v)
			if !v.passed {
				return stopWithRecovery(nothing, "PreDisruption no longer passes before cordon: %s", v.detail)
			}
			preVerdict = &v
		}
		if verdictExpired(preVerdict) {
			if !r.now().Before(grant) {
				return &grantExpiredError{expiresAt: grant, msg: "AccessRequest grant expired"}
			}
			if !r.now().Before(deadline) {
				return stopWithRecovery(nothing, "%s", timeoutMsg)
			}
			lastErr = preExpiryErr(preVerdict)
			lastErrPreExpiry = true
			preVerdict = nil
			continue
		}
		cordonDeadline := deadline
		cordonTimeoutMsg := timeoutMsg
		verdictCapped := false
		if !preVerdict.validUntil.IsZero() && preVerdict.validUntil.Before(cordonDeadline) {
			cordonDeadline = preVerdict.validUntil
			cordonTimeoutMsg = preExpiryErr(preVerdict).Error()
			verdictCapped = true
		}
		canRetryPreExpiry := func(callCtx context.Context, err error) bool {
			if !verdictCapped || ctx.Err() != nil || errors.Is(err, errRequestCancelled) {
				return false
			}
			if !r.now().Before(grant) || !r.now().Before(deadline) || !verdictExpired(preVerdict) {
				return false
			}
			return errors.Is(err, context.DeadlineExceeded) ||
				errors.Is(stopReason(err), context.DeadlineExceeded) ||
				(callCtx != nil && errors.Is(callCtx.Err(), context.DeadlineExceeded))
		}
		wctx, cancel, err := r.stepCallContext(ctx, 0, cordonDeadline, grant)
		if err != nil {
			if canRetryPreExpiry(nil, err) {
				lastErr = preExpiryErr(preVerdict)
				lastErrPreExpiry = true
				preVerdict = nil
				continue
			}
			cErr := r.classifyStepErr(ctx, nil, cordonDeadline, grant, err, cordonTimeoutMsg)
			if ctx.Err() != nil || errors.Is(cErr, errRequestCancelled) {
				return cErr
			}
			return stopWithRecovery(nothing, "%w", stopReason(cErr))
		}
		dw, err := r.openDrainWriter(wctx, u, st.Name, v1alpha1.TalosNodeMaintenanceStepCordon, grant)
		if err != nil {
			if canRetryPreExpiry(wctx, err) {
				cancel()
				lastErr = preExpiryErr(preVerdict)
				lastErrPreExpiry = true
				preVerdict = nil
				continue
			}
			cErr := r.classifyStepErr(ctx, wctx, cordonDeadline, grant, err, cordonTimeoutMsg)
			cancel()
			if ctx.Err() != nil || errors.Is(cErr, errRequestCancelled) {
				return cErr
			}
			return stopWithRecovery(nothing, "%w", stopReason(cErr))
		}
		if verdictExpired(preVerdict) {
			cancel()
			if !r.now().Before(grant) {
				return &grantExpiredError{expiresAt: grant, msg: "AccessRequest grant expired"}
			}
			if !r.now().Before(deadline) {
				return stopWithRecovery(nothing, "%s", timeoutMsg)
			}
			lastErr = preExpiryErr(preVerdict)
			lastErrPreExpiry = true
			preVerdict = nil
			continue
		}

		// Read the Node and check again after opening the writer, right before
		// the patch; the migration proof's VMI read is the last read, and the
		// PreDisruption verdict must still be valid.
		if err := r.nmCall(ctx, cordonDeadline, grant, cordonTimeoutMsg, readNode(&n)); err != nil {
			cancel()
			if canRetryPreExpiry(nil, err) {
				lastErr = preExpiryErr(preVerdict)
				lastErrPreExpiry = true
				preVerdict = nil
				continue
			}
			if ctx.Err() != nil || errors.Is(err, errRequestCancelled) {
				return err
			}
			return stopWithRecovery(nothing, "%w", stopReason(err))
		}
		if _, m := cordonMarker(ctx, n); m || n.Spec.Unschedulable {
			cancel()
			continue
		}
		if err := r.nmCall(ctx, cordonDeadline, grant, cordonTimeoutMsg, func(c context.Context) error { return r.checkCordonPreconditions(c, st, n.Name) }); err != nil {
			cancel()
			if canRetryPreExpiry(nil, err) {
				lastErr = preExpiryErr(preVerdict)
				lastErrPreExpiry = true
				preVerdict = nil
				continue
			}
			if ctx.Err() != nil || errors.Is(err, errRequestCancelled) {
				return err
			}
			var se *nmStop
			if errors.As(err, &se) && se.recovery != "" {
				return err
			}
			return stopWithRecovery(nothing, "%w", stopReason(err))
		}
		if verdictExpired(preVerdict) {
			cancel()
			if !r.now().Before(grant) {
				return &grantExpiredError{expiresAt: grant, msg: "AccessRequest grant expired"}
			}
			if !r.now().Before(deadline) {
				return stopWithRecovery(nothing, "%s", timeoutMsg)
			}
			lastErr = preExpiryErr(preVerdict)
			lastErrPreExpiry = true
			preVerdict = nil
			continue
		}
		err = dw.cordon()
		wTimedOut := errors.Is(wctx.Err(), context.DeadlineExceeded)
		cancel()
		if err == nil {
			if verdictExpired(preVerdict) {
				return stopWithRecovery(
					ownCordonRecovery("the node was cordoned, not drained or rebooted", st.Marker),
					"the PreDisruption verdict expired at %s during cordon", preVerdict.validUntil.UTC().Format(time.RFC3339),
				)
			}
			// Read the Node again: done.
			lastErr = nil
			lastErrPreExpiry = false
			continue
		}
		if isPatchPreconditionFailure(err) {
			// Read the Node again: lost a race.
			lastErr = err
			lastErrPreExpiry = false
			continue
		}
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if errors.Is(err, errRequestCancelled) {
			return err
		}
		if wTimedOut {
			return r.classifyStepErr(ctx, wctx, cordonDeadline, grant, err, cordonTimeoutMsg)
		}
		// Read back in case the patch committed before the response was lost.
		var after *corev1.Node
		if r.nmCall(ctx, deadline, grant, timeoutMsg, readNode(&after)) == nil {
			afterMarker, afterMarked := cordonMarker(ctx, after)
			if afterMarked && afterMarker == st.Marker && after.Spec.Unschedulable {
				if !preVerdict.validUntil.IsZero() && !r.now().Before(preVerdict.validUntil) {
					return stopWithRecovery(
						ownCordonRecovery("the node was cordoned, not drained or rebooted", st.Marker),
						"the PreDisruption verdict expired at %s during cordon", preVerdict.validUntil.UTC().Format(time.RFC3339),
					)
				}
				return cordoned()
			}
		}
		// An unchanged read-back doesn't prove the patch can't still commit.
		return stopWithRecovery(ownCordonRecovery("the cordon outcome is unknown", st.Marker), "cordon Node %s: %w", n.Name, err)
	}
}

// nmDrain is step 4a: evict, as kubectl drain does, every evictable Pod on
// the cordoned node until none is left.
func (r *Reconciler) nmDrain(ctx context.Context, u *v1alpha1.TalosUpgrade, auth *authorizedContext) error {
	timeout := auth.cfg.NodeMaintenance.EffectiveDrainTimeout()
	knownGrantExpiresAt := auth.expiresAt
	var dw drainWriter
	var drainCancel context.CancelFunc
	defer func() {
		if drainCancel != nil {
			drainCancel()
		}
	}()
	var lastPendingCount int
	var lastPendingPods string
	var evicted bool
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
		done, pendingCount, pendingPods, stepErr := r.nmDrainIter(ctx, stepCtx, u, st, live, deadline, timeout, timeoutMsg, &dw, &drainCancel, &evicted)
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
	dw *drainWriter,
	drainCancel *context.CancelFunc,
	evicted *bool,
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
	if len(plan.evict) > 0 && !*evicted && st.DispatchBounces == 0 && st.FirstEvictionAt == nil {
		drainGrant := live.expiresAt
		if err := r.ensureCordonedPreDisruptionFresh(ctx, u, st, live, deadline, &drainGrant, timeoutMsg); err != nil {
			return false, pendingCount, pendingPods, err
		}
	}
	openWriter := func(grantExp time.Time) error {
		wctx, cancel, err := r.stepCallContext(ctx, 0, deadline, grantExp)
		if err != nil {
			return err
		}
		w, err := r.openDrainWriter(wctx, u, st.Name, v1alpha1.TalosNodeMaintenanceStepDrain, grantExp)
		if err != nil {
			cErr := r.classifyStepErr(ctx, wctx, deadline, grantExp, err, timeoutMsg)
			cancel()
			return cErr
		}
		if *drainCancel != nil {
			(*drainCancel)()
		}
		*drainCancel = cancel
		*dw = w
		return nil
	}
	evictCap := func() time.Time {
		if !*evicted && st.DispatchBounces == 0 && st.FirstEvictionAt == nil &&
			st.LastGate != nil && st.LastGate.Predicate == v1alpha1.TalosMaintenancePreDisruption &&
			st.LastGate.Passed && st.LastGate.ValidUntil != nil {
			return st.LastGate.ValidUntil.Time
		}
		return time.Time{}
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
		// and recheck the exact cordon after opening or refreshing the drain writer.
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
		if *dw == nil {
			if err := openWriter(evAuth.expiresAt); err != nil {
				cancelEv()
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
		}
		cancelEv()
		if !*evicted && st.DispatchBounces == 0 && st.FirstEvictionAt == nil {
			evGrant := evAuth.expiresAt
			if err := r.ensureCordonedPreDisruptionFresh(ctx, u, st, evAuth, deadline, &evGrant, timeoutMsg); err != nil {
				return false, pendingCount, pendingPods, err
			}
		}
		p := &plan.evict[i]
		key := client.ObjectKey{Namespace: p.Namespace, Name: p.Name}
		err = (*dw).evict(key, p.UID, evictCap())
		if errors.Is(err, errDrainWriterExpired) {
			*dw = nil
			if openErr := openWriter(evAuth.expiresAt); openErr != nil {
				if errors.Is(openErr, context.DeadlineExceeded) {
					timedOut = true
					break
				}
				return false, pendingCount, pendingPods, openErr
			}
			if !*evicted && st.DispatchBounces == 0 && st.FirstEvictionAt == nil {
				evGrant := evAuth.expiresAt
				if freshErr := r.ensureCordonedPreDisruptionFresh(ctx, u, st, nil, deadline, &evGrant, timeoutMsg); freshErr != nil {
					return false, pendingCount, pendingPods, freshErr
				}
			}
			err = (*dw).evict(key, p.UID, evictCap())
		}
		if err != nil && !r.now().Before(evAuth.expiresAt) && errors.Is(err, context.DeadlineExceeded) {
			return false, pendingCount, pendingPods, fmt.Errorf("%w: grant expired during eviction of %s/%s: %w", errRequestCancelled, p.Namespace, p.Name, err)
		}
		switch {
		case err == nil:
			*evicted = true
		case apierrors.IsNotFound(err), apierrors.IsConflict(err), errors.Is(err, errDrainPodChanged):
			// Already gone or replaced by a Pod with another UID.
		case errors.Is(err, errRequestCancelled):
			return false, pendingCount, pendingPods, err
		case ctx.Err() != nil:
			return false, pendingCount, pendingPods, ctx.Err()
		case apierrors.IsTooManyRequests(err):
			blocked = append(blocked, p.Namespace+"/"+p.Name)
		case apierrors.IsForbidden(err) || apierrors.IsInvalid(err) || errors.Is(err, errDrainWriterStopped) || errors.Is(err, errNodeMaintenanceStop):
			return false, pendingCount, pendingPods, stopf("evict %s/%s: %w", p.Namespace, p.Name, err)
		case !r.NodeMaintenance:
			return false, pendingCount, pendingPods, stopf("%s", msgNodeMaintenanceDisabled)
		case errors.Is(err, context.DeadlineExceeded) && !r.now().Before(deadline):
			timedOut = true
		default:
			blocked = append(blocked, fmt.Sprintf("%s/%s (%s)", p.Namespace, p.Name, failureText(ctx, "eviction", "", err)))
		}
		if timedOut {
			break
		}
		if err := ctx.Err(); err != nil {
			return false, pendingCount, pendingPods, err
		}
		if !r.now().Before(evAuth.expiresAt) {
			return false, pendingCount, pendingPods, fmt.Errorf("%w: AccessRequest grant expired", errRequestCancelled)
		}
	}
	if timedOut {
		return false, pendingCount, pendingPods, stopf("drain did not finish within %s; %d Pods left: %s", timeout, pendingCount, pendingPods)
	}
	msg := fmt.Sprintf("draining: %d Pods left, %d terminating", pendingCount, len(plan.terminating))
	if len(blocked) > 0 {
		msg += "; waiting on " + strings.Join(blocked, ", ")
	}
	if *evicted && st.FirstEvictionAt == nil {
		if err := r.persistStepProgressBounded(ctx, u, deadline, live.expiresAt, msg, timeoutMsg, func(s *v1alpha1.TalosNodeMaintenanceNodeStatus) {
			now := metav1.NewTime(r.now())
			s.FirstEvictionAt = &now
		}); err != nil {
			return false, pendingCount, pendingPods, err
		}
	} else if err := r.noteStepBounded(ctx, u, deadline, live.expiresAt, msg, timeoutMsg); err != nil {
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
// checkEndpointBinding requires the approved endpoint's address to still
// identify the Node bound at preflight.
func (r *Reconciler) checkEndpointBinding(ctx context.Context, st *v1alpha1.TalosNodeMaintenanceNodeStatus, endpoint string) error {
	n, _, err := r.kubeNodeForEndpoint(ctx, endpoint)
	if ctx.Err() != nil {
		return ctx.Err()
	}
	if err != nil {
		return stopf("endpoint %s no longer identifies Node %s: %w", endpoint, st.KubeNodeName, err)
	}
	if n.Name != st.KubeNodeName || n.UID != st.KubeNodeUID {
		return stopf("endpoint %s now identifies Node %s (UID %s), but preflight bound %s (UID %s)", endpoint, n.Name, n.UID, st.KubeNodeName, st.KubeNodeUID)
	}
	return nil
}

func (r *Reconciler) checkOwnCordon(ctx context.Context, st *v1alpha1.TalosNodeMaintenanceNodeStatus) error {
	n, err := r.getBoundNode(ctx, st)
	if err != nil {
		return err
	}
	if marker, _ := cordonMarker(ctx, n); marker != st.Marker || !n.Spec.Unschedulable {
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
			v = predicateVerdict{failing: []string{"evaluation"}, detail: failureText(stepCtx, "evaluate "+string(name), "", err)}
		}
		if name == v1alpha1.TalosMaintenanceRestored {
			if err := r.withPeerServices(stepCtx, u, live, &v); err != nil {
				cancelStep()
				return err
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
// withPeerServices completes a passing Restored verdict: Restored also
// requires every peer's Talos services healthy. Preflight and step 8 judge
// Restored the same way. It returns only a cancellation.
func (r *Reconciler) withPeerServices(ctx context.Context, u *v1alpha1.TalosUpgrade, auth *authorizedContext, v *predicateVerdict) error {
	if !v.passed {
		return nil
	}
	err := r.checkPeerServices(ctx, u, auth)
	if err == nil {
		return nil
	}
	if cErr := r.classifyDeadlineErr(u, auth.expiresAt, err); errors.Is(cErr, errRequestCancelled) || errors.Is(cErr, context.Canceled) {
		return cErr
	}
	v.passed = false
	v.failing = append(v.failing, "peer-talos-services")
	v.detail = strings.TrimPrefix(v.detail+"; peer-talos-services: "+failureText(ctx, "peer Talos services check", "", err), "; ")
	return nil
}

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
		cli, cleanup, err := r.talosClients(opCtx).ForRole(opCtx, talos.RoleReader, r.commonName(u, auth.request.UID, "peer-services"), auth.expiresAt, []string{ep}, auth.cfg.ServerCAPEM())
		if err != nil {
			return err
		}
		err = cli.ServicesHealthy(opCtx, ep)
		cleanup()
		if err != nil {
			if ctx.Err() != nil || errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
				return fmt.Errorf("%s (%s): %w", name, ep, err)
			}
			bad = append(bad, fmt.Sprintf("%s (%s): %s", name, ep, failureText(ctx, "Talos services check", "", err)))
		}
	}
	if len(bad) > 0 {
		return errors.New(strings.Join(bad, "; "))
	}
	return nil
}

// nmDispatch is step 5. Unsent, it runs nmSend: its own bounded checks, then
// the shared fenced send. Sent, it only verifies read-only until the persisted
// wait deadline; it never sends again.
func (r *Reconciler) nmDispatch(ctx context.Context, u *v1alpha1.TalosUpgrade, auth *authorizedContext) error {
	spec := u.Spec.NodeMaintenance
	var target *talos.Semver
	if spec.Action == v1alpha1.TalosNodeMaintenanceUpgradeOS {
		v, err := talos.ExtractInstallerImageVersion(spec.UpgradeOS.Image)
		if err != nil {
			return fmt.Errorf("%w: %w", errValidationFailed, err)
		}
		u.Status.TargetVersion = v.String()
		target = &v
	}
	var err error
	switch n := &u.Status.Nodes[0]; {
	case n.Phase == v1alpha1.TalosNodePhaseSucceeded:
	case n.DispatchedAt != nil && n.Phase == v1alpha1.TalosNodePhaseWaitingForReady:
		err = r.nmFenced(ctx, auth.expiresAt, r.resumeWaitDeadline(n), func(c context.Context) error {
			return r.resumeOrFailDispatchedNode(c, u, 0, u.Spec.Nodes[0], target)
		})
	case n.DispatchedAt != nil:
		// Ambiguous dispatch relies directly on PR 1's resumeOrFailDispatchedNode
		// for wait-deadline vs grant-expiry cutoff priority and fail-closed fencing.
		err = r.resumeOrFailDispatchedNode(ctx, u, 0, u.Spec.Nodes[0], target)
	default:
		err = r.nmSend(ctx, u, auth, target)
	}
	if err != nil {
		return err
	}
	if u.Status.Phase == v1alpha1.TalosUpgradePhaseFailed {
		// PR 1's resumeOrFailDispatchedNode already persisted the fail-closed
		// failure with formatNodeMaintenanceTerminal.
		return nil
	}
	if !bootVerified(&u.Status.Nodes[0]) {
		return stopf("the dispatch returned without a verified boot")
	}
	return r.setStepBounded(ctx, u, time.Time{}, auth.expiresAt, v1alpha1.TalosNodeMaintenanceStepSafeToUncordon, safeToUncordonTimeout, "boot verified; waiting for SafeToUncordon", "", nil)
}

// nmFenced runs fn, a fenced send or its read-only verification, under the
// earlier of waitDeadline and the grant. Past the wait deadline the run stops
// with the fence held.
func (r *Reconciler) nmFenced(ctx context.Context, grant, waitDeadline time.Time, fn func(context.Context) error) error {
	msg := fmt.Sprintf("the node was not verified by its wait deadline %s; the dispatch fence is held", waitDeadline.UTC().Format(time.RFC3339))
	fctx, cancel, err := r.stepCallContext(ctx, 0, waitDeadline, grant)
	if err != nil {
		return r.classifyStepErr(ctx, nil, waitDeadline, grant, err, msg)
	}
	defer cancel()
	return r.classifyStepErr(ctx, fctx, waitDeadline, grant, fn(fctx), msg)
}

// nmSend is an unsent Dispatch, within the step's deadline: live
// authorization, exclusion, cluster health, the preflight boot binding, and a
// fresh Window first; then the placement and drain checks of nmSendGuard, last
// before the fence. The same guard runs again at the RPC boundary.
func (r *Reconciler) nmSend(ctx context.Context, u *v1alpha1.TalosUpgrade, auth *authorizedContext, target *talos.Semver) error {
	if !r.NodeMaintenance {
		return stopf("%s", msgNodeMaintenanceDisabled)
	}
	st := nmNode(u)
	timeout := auth.cfg.NodeMaintenance.EffectiveWindowTimeout()
	deadline := r.stepDeadline(st, timeout)
	timeoutMsg := fmt.Sprintf("the checks before dispatch did not finish within %s", timeout)
	pctx, cancel, err := r.stepCallContext(ctx, 0, deadline, auth.expiresAt)
	if err != nil {
		return r.classifyStepErr(ctx, nil, deadline, auth.expiresAt, err, timeoutMsg)
	}
	defer cancel()
	fail := func(err error) error {
		return r.classifyStepErr(ctx, pctx, deadline, auth.expiresAt, err, timeoutMsg)
	}

	nodeName := u.Spec.Nodes[0]
	live, err := r.verifyLiveAuthorization(pctx, u)
	if err != nil {
		return fail(err)
	}
	endpoint, err := resolvePinnedNodeEndpoint(u, 0, live, nodeName)
	if err != nil {
		return err
	}
	if err := r.checkMutualExclusion(pctx, u); err != nil {
		return fail(err)
	}
	if err := r.checkClusterHealth(pctx, u, live); err != nil {
		return fail(fmt.Errorf("cluster health before dispatch: %w", err))
	}
	proof, err := r.readNodeBootProof(pctx, u, live, endpoint)
	if err != nil {
		return fail(fmt.Errorf("read boot proof of %s: %w", nodeName, err))
	}
	bound := u.Status.Nodes[0]
	if err := checkBootBinding(nodeName, bound, proof); err != nil {
		return err
	}
	var current talos.Semver
	if target != nil {
		raw, err := r.readNodeVersion(pctx, u, live, endpoint)
		if err != nil {
			return fail(fmt.Errorf("read Talos version of %s: %w", nodeName, err))
		}
		if current, err = checkVersionBinding(nodeName, bound, raw); err != nil {
			return err
		}
	}

	// Window first: its checks take a while, and a Pod can land meanwhile.
	osImages, err := r.nmOSImages(pctx, u, st)
	if err != nil {
		return fail(err)
	}
	v, err := r.evaluateNodeMaintenancePredicate(pctx, u, live, v1alpha1.TalosMaintenanceWindow, osImages, false)
	if err != nil {
		return fail(fmt.Errorf("evaluate Window before dispatch: %w", err))
	}
	r.recordGate(st, v1alpha1.TalosMaintenanceWindow, v)
	if !v.passed {
		return stopf("Window no longer passes before dispatch: %s", v.detail)
	}
	guard := r.nmSendGuard(u, endpoint, v.validUntil)
	if err := guard(pctx, true); err != nil {
		return fail(err)
	}
	if !r.now().Before(deadline) {
		return stopf("%s", timeoutMsg)
	}

	// The persisted step deadline and Window validity stay in force up to and
	// through the mutating RPC; only read-only verification after a sent RPC
	// uses the wait deadline.
	sendBy := deadline
	sendTimeoutMsg := timeoutMsg
	if !v.validUntil.IsZero() && v.validUntil.Before(sendBy) {
		sendBy = v.validUntil
		sendTimeoutMsg = fmt.Sprintf("the Window verdict expired at %s before the send", v.validUntil.UTC().Format(time.RFC3339))
	}
	b := &sendBoundary{by: sendBy, timeoutMsg: sendTimeoutMsg, check: func(c context.Context, cli Client) error {
		if err := checkSendTarget(c, cli, endpoint, nodeName, bound, target != nil); err != nil {
			return err
		}
		return guard(c, false)
	}}
	dispatchedAt := metav1.NewTime(r.now())
	mode := nodeMaintenanceRebootMode(u.Spec.NodeMaintenance)
	return r.nmFenced(ctx, live.expiresAt, r.dispatchWaitDeadline(dispatchedAt).Time, func(c context.Context) error {
		if target == nil {
			return r.sendReboot(c, u, 0, mode, endpoint, proof, live, dispatchedAt, b)
		}
		return r.sendUpgradeOS(c, u, 0, u.Spec.NodeMaintenance.UpgradeOS.Image, current, *target, mode, endpoint, proof, live, dispatchedAt, b)
	})
}

func checkBootBinding(nodeName string, bound v1alpha1.TalosUpgradeNodeStatus, proof NodeBootProof) error {
	if proof.HardwareUUID != bound.HardwareUUID || proof.Identity != bound.NodeIdentity || proof.BootID != bound.PreBootID {
		return stopf("node %s changed since preflight (hardware UUID %q, identity %q, boot %q; preflight bound %q, %q, %q)",
			nodeName, proof.HardwareUUID, proof.Identity, proof.BootID, bound.HardwareUUID, bound.NodeIdentity, bound.PreBootID)
	}
	return nil
}

func checkVersionBinding(nodeName string, bound v1alpha1.TalosUpgradeNodeStatus, raw string) (talos.Semver, error) {
	current, err := talos.ParseSemver(raw)
	if err != nil || current.String() != bound.FromVersion {
		return talos.Semver{}, stopf("node %s reports Talos %q, but preflight saw %s", nodeName, raw, bound.FromVersion)
	}
	return current, nil
}

// checkSendTarget reads, on the sending client, the boot proof of the machine
// at endpoint and, for UpgradeOS, its Talos version, and requires the
// preflight binding: the machine and boot that preflight and the drain
// covered. It doesn't pin the connection to that machine: the RPC can still
// reach another machine if the address moves between this read and the send.
func checkSendTarget(ctx context.Context, cli Client, endpoint, nodeName string, bound v1alpha1.TalosUpgradeNodeStatus, upgrade bool) error {
	proof, err := cli.NodeBootProof(ctx, endpoint)
	if err != nil {
		return fmt.Errorf("read boot proof of %s at the RPC boundary: %w", nodeName, err)
	}
	if err := checkBootBinding(nodeName, bound, proof); err != nil {
		return err
	}
	if !upgrade {
		return nil
	}
	raw, err := cli.NodeVersion(ctx, endpoint)
	if err != nil {
		return fmt.Errorf("read Talos version of %s at the RPC boundary: %w", nodeName, err)
	}
	_, err = checkVersionBinding(nodeName, bound, raw)
	return err
}

// nmSendGuard returns the checks that run last before the dispatch fence and
// again at the RPC boundary: the kill switch, the provider off the node, the
// endpoint still on the bound Node, the run's cordon, no VMI, nothing left to
// drain, and an unexpired Window verdict. Before the fence a late evictable
// Pod sends the run back to Drain (bounce); at the RPC boundary it stops the
// run with the RPC unsent.
func (r *Reconciler) nmSendGuard(u *v1alpha1.TalosUpgrade, endpoint string, windowValidUntil time.Time) func(ctx context.Context, bounce bool) error {
	return func(ctx context.Context, bounce bool) error {
		if !r.NodeMaintenance {
			return stopf("%s", msgNodeMaintenanceDisabled)
		}
		st := nmNode(u)
		if err := r.checkProviderOffNode(ctx, st.KubeNodeName); err != nil {
			return err
		}
		if err := r.checkEndpointBinding(ctx, st, endpoint); err != nil {
			return err
		}
		if err := r.checkOwnCordon(ctx, st); err != nil {
			return err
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
			pods := podNames(append(plan.evict, plan.terminating...))
			if bounce {
				return fmt.Errorf("%w: %s", errNodeMaintenanceBounce, pods)
			}
			// Text only: a Pod that lands at the send boundary stops the run;
			// it does not bounce it back to Drain.
			return stopf("%s at the RPC boundary: %s", errNodeMaintenanceBounce.Error(), pods)
		}
		if !windowValidUntil.IsZero() && !r.now().Before(windowValidUntil) {
			return stopf("the Window verdict expired at %s before the send", windowValidUntil.UTC().Format(time.RFC3339))
		}
		return nil
	}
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

// nmUncordon is step 7: within its deadline, clear the run's cordon and
// marker.
func (r *Reconciler) nmUncordon(ctx context.Context, u *v1alpha1.TalosUpgrade, auth *authorizedContext) error {
	st := nmNode(u)
	deadline := r.stepDeadline(st, nodePatchStepTimeout)
	timeoutMsg := fmt.Sprintf("uncordon did not finish within %s", nodePatchStepTimeout)
	grant := auth.expiresAt
	stillCordoned := ownCordonRecovery("the node rebooted and is still cordoned; verify its health", st.Marker)
	readNode := func(n **corev1.Node) func(context.Context) error {
		return func(c context.Context) error {
			var err error
			*n, err = r.getBoundNode(c, st)
			return err
		}
	}
	uncordoned := func() error {
		return r.setStepBounded(ctx, u, deadline, grant, v1alpha1.TalosNodeMaintenanceStepRestored, auth.cfg.NodeMaintenance.EffectiveRestoreTimeout(), "uncordoned; waiting for the Restored predicate", timeoutMsg, func(s *v1alpha1.TalosNodeMaintenanceNodeStatus) {
			now := metav1.NewTime(r.now())
			s.UncordonedAt = &now
		})
	}
	var lastErr error
	for attempt := 1; ; attempt++ {
		if err := ctx.Err(); err != nil {
			return err
		}
		var n *corev1.Node
		if err := r.nmCall(ctx, deadline, grant, timeoutMsg, readNode(&n)); err != nil {
			return err
		}
		marker, marked := cordonMarker(ctx, n)
		switch {
		case !marked && !n.Spec.Unschedulable:
			return uncordoned()
		case marked && marker != st.Marker:
			return stopWithRecovery(
				fmt.Sprintf("the node rebooted; it carries TalosUpgrade %q's maintenance cordon marker, not this run's: resolve that run's disruption before uncordoning", marker),
				"Node %s carries the maintenance cordon marker of TalosUpgrade UID %q", n.Name, marker,
			)
		case !marked:
			return stopWithRecovery(
				"the node rebooted and was cordoned outside this run with no maintenance marker: verify its health and uncordon it by hand",
				"Node %s lost this run's marker but stays cordoned: changed outside the run", n.Name,
			)
		case !n.Spec.Unschedulable:
			return stopWithRecovery(
				fmt.Sprintf("the node rebooted and is already schedulable, but still carries %s=%s (this run's marker); verify its health and remove that annotation before another disruption", v1alpha1.TalosMaintenanceCordonAnnotation, st.Marker),
				"Node %s was uncordoned outside the run but keeps its marker", n.Name,
			)
		}
		if attempt > maxNodePatchAttempts {
			return stopWithRecovery(stillCordoned, "Node %s kept changing; uncordon gave up after %d attempts: %w", n.Name, maxNodePatchAttempts, lastErr)
		}
		wctx, cancel, err := r.stepCallContext(ctx, 0, deadline, grant)
		if err != nil {
			return r.classifyStepErr(ctx, nil, deadline, grant, err, timeoutMsg)
		}
		dw, err := r.openDrainWriter(wctx, u, st.Name, v1alpha1.TalosNodeMaintenanceStepUncordon, grant)
		if err != nil {
			cErr := r.classifyStepErr(ctx, wctx, deadline, grant, err, timeoutMsg)
			cancel()
			if ctx.Err() != nil || errors.Is(cErr, errRequestCancelled) {
				return cErr
			}
			return stopWithRecovery(stillCordoned, "%w", stopReason(cErr))
		}
		err = dw.uncordon()
		wTimedOut := errors.Is(wctx.Err(), context.DeadlineExceeded)
		cancel()
		if err == nil || isPatchPreconditionFailure(err) {
			lastErr = err
			continue
		}
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if errors.Is(err, errRequestCancelled) {
			return err
		}
		if wTimedOut {
			return r.classifyStepErr(ctx, wctx, deadline, grant, err, timeoutMsg)
		}
		// Read back in case the uncordon committed before the response was lost.
		var after *corev1.Node
		if r.nmCall(ctx, deadline, grant, timeoutMsg, readNode(&after)) == nil {
			if _, afterMarked := cordonMarker(ctx, after); !afterMarked && !after.Spec.Unschedulable {
				return uncordoned()
			}
			// An unchanged read-back doesn't prove the patch can't still
			// commit.
		}
		return stopWithRecovery(ownCordonRecovery("the node rebooted and the uncordon outcome is unknown; verify its health", st.Marker), "uncordon Node %s: %w", n.Name, err)
	}
}

// checkCordonMarkers refuses while any Node carries a maintenance cordon
// marker, except a NodeMaintenance run's own marker on its own Node.
func checkCordonMarkers(ctx context.Context, u *v1alpha1.TalosUpgrade, nodes []corev1.Node) error {
	for i := range nodes {
		if owner, ok := cordonMarker(ctx, &nodes[i]); ok && !ownsMaintenanceCordon(u, &nodes[i], owner) {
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
		return stopf("read provider Pod %s/%s: %w", id.Namespace, id.Name, err)
	}
	if string(p.UID) != id.UID {
		return stopf("provider Pod %s/%s has UID %s, want %s", id.Namespace, id.Name, p.UID, id.UID)
	}
	if p.Spec.NodeName == "" || p.Spec.NodeName == nodeName {
		return stopf("jita-talos-provider (%s/%s) runs on the target node %s; NodeMaintenance refuses the provider's own node", id.Namespace, id.Name, nodeName)
	}
	return nil
}
