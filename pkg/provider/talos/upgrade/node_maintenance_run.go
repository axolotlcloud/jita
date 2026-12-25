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
	// maxDispatchBounces bounds Dispatch -> Drain round trips in one reconcile.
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

// setStep moves the run to step and persists it.
func (r *Reconciler) setStep(ctx context.Context, u *v1alpha1.TalosUpgrade, step v1alpha1.TalosNodeMaintenanceStep, msg string) error {
	st := nmNode(u)
	now := metav1.NewTime(r.now())
	st.Step = step
	st.StepStartedAt = &now
	st.Message = truncateNodeMessage(msg)
	u.Status.CurrentNode = st.Name
	u.Status.Message = truncateMessage(fmt.Sprintf("node %s: %s: %s", st.Name, step, msg))
	return r.persistStatus(ctx, u)
}

// noteStep updates the current step's message, persisting only a change.
func (r *Reconciler) noteStep(ctx context.Context, u *v1alpha1.TalosUpgrade, msg string) error {
	st := nmNode(u)
	msg = truncateNodeMessage(msg)
	if st.Message == msg {
		return nil
	}
	st.Message = msg
	u.Status.Message = truncateMessage(fmt.Sprintf("node %s: %s: %s", st.Name, st.Step, msg))
	return r.persistStatus(ctx, u)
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
	bounces := 0
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		st := nmNode(u)
		var err error
		switch st.Step {
		case v1alpha1.TalosNodeMaintenanceStepPending, v1alpha1.TalosNodeMaintenanceStepPreflight:
			err = r.nmPreflight(ctx, u, auth)
		case v1alpha1.TalosNodeMaintenanceStepMigrateVMIs:
			err = r.nmMigrateVMIs(ctx, u, auth)
		case v1alpha1.TalosNodeMaintenanceStepCordon:
			err = r.nmCordon(ctx, u)
		case v1alpha1.TalosNodeMaintenanceStepDrain:
			err = r.nmDrain(ctx, u, auth)
		case v1alpha1.TalosNodeMaintenanceStepWindow:
			err = r.nmWaitPredicate(ctx, u, v1alpha1.TalosMaintenanceWindow, auth.cfg.NodeMaintenance.EffectiveWindowTimeout(), v1alpha1.TalosNodeMaintenanceStepDispatch)
		case v1alpha1.TalosNodeMaintenanceStepDispatch:
			err = r.nmDispatch(ctx, u)
			if errors.Is(err, errNodeMaintenanceBounce) {
				bounces++
				if bounces > maxDispatchBounces {
					err = stopf("%v %d times before dispatch", err, bounces)
					break
				}
				err = r.setStep(ctx, u, v1alpha1.TalosNodeMaintenanceStepDrain, "draining again: "+err.Error())
			}
		case v1alpha1.TalosNodeMaintenanceStepSafeToUncordon:
			err = r.nmWaitPredicate(ctx, u, v1alpha1.TalosMaintenanceSafeToUncordon, safeToUncordonTimeout, v1alpha1.TalosNodeMaintenanceStepUncordon)
		case v1alpha1.TalosNodeMaintenanceStepUncordon:
			err = r.nmUncordon(ctx, u)
		case v1alpha1.TalosNodeMaintenanceStepRestored:
			err = r.nmWaitPredicate(ctx, u, v1alpha1.TalosMaintenanceRestored, auth.cfg.NodeMaintenance.EffectiveRestoreTimeout(), v1alpha1.TalosNodeMaintenanceStepDone)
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

// stopRecovery says what a stop at step left behind (plan r2, stop table).
func stopRecovery(step v1alpha1.TalosNodeMaintenanceStep) string {
	switch step {
	case v1alpha1.TalosNodeMaintenanceStepPending, v1alpha1.TalosNodeMaintenanceStepPreflight:
		return "nothing was changed"
	case v1alpha1.TalosNodeMaintenanceStepMigrateVMIs:
		return "the node is still uncordoned; inspect the VirtualMachineInstanceMigration"
	case v1alpha1.TalosNodeMaintenanceStepCordon, v1alpha1.TalosNodeMaintenanceStepDrain, v1alpha1.TalosNodeMaintenanceStepWindow:
		return "the node may be cordoned and partly drained, not rebooted; uncordon it by hand, since other disruptions refuse while its marker stays"
	case v1alpha1.TalosNodeMaintenanceStepDispatch:
		return "the node is cordoned; if the dispatch fence is held, approve a ClearFence first, then uncordon by hand"
	case v1alpha1.TalosNodeMaintenanceStepSafeToUncordon, v1alpha1.TalosNodeMaintenanceStepUncordon:
		return "the node rebooted and is still cordoned; verify its health, then uncordon it by hand"
	case v1alpha1.TalosNodeMaintenanceStepRestored:
		return "the node is uncordoned, but recovery is unverified"
	}
	return "inspect the node"
}

// nmPreflight is step 1. It writes nothing outside this object's status.
func (r *Reconciler) nmPreflight(ctx context.Context, u *v1alpha1.TalosUpgrade, auth *authorizedContext) error {
	st := nmNode(u)
	if st.Step != v1alpha1.TalosNodeMaintenanceStepPreflight {
		if err := r.setStep(ctx, u, v1alpha1.TalosNodeMaintenanceStepPreflight, "running preflight checks"); err != nil {
			return err
		}
		st = nmNode(u)
	}
	cfg := auth.cfg.NodeMaintenance
	spec := u.Spec.NodeMaintenance
	if rem, want := auth.expiresAt.Sub(r.now()), cfg.EffectiveMinGrantRemaining(); rem < want {
		return stopf("%s of the grant is left, less than minGrantRemaining %s", rem.Truncate(time.Second), want)
	}
	if err := r.checkNodeMaintenanceAdmission(ctx); err != nil {
		return stopf("%v", err)
	}
	if err := r.checkMutualExclusion(ctx, u); err != nil {
		return err
	}

	nodeName := u.Spec.Nodes[0]
	endpoint, err := resolvePinnedNodeEndpoint(u, 0, auth, nodeName)
	if err != nil {
		return err
	}
	proof, err := r.readNodeBootProof(ctx, u, auth, endpoint)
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
		raw, err := r.readNodeVersion(ctx, u, auth, endpoint)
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

	kn, all, err := r.kubeNodeForEndpoint(ctx, endpoint)
	if err != nil {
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
	if err := r.checkProviderOffNode(ctx, kn.Name); err != nil {
		return err
	}
	plan, err := r.planDrain(ctx, kn.Name)
	if err != nil {
		return err
	}
	if len(plan.refused) > 0 {
		return stopf("a drain of %s would be refused: %s", kn.Name, strings.Join(plan.refused, "; "))
	}
	vmis, err := r.vmisOnNode(ctx, kn.Name)
	if err != nil {
		return err
	}
	vmiSet := make(map[talos.NamespacedName]bool, len(vmis))
	for i := range vmis {
		vmiSet[talos.NamespacedName{Namespace: vmis[i].GetNamespace(), Name: vmis[i].GetName()}] = true
		if err := r.checkVMIMigratable(ctx, &vmis[i], cfg.AllowedVMIs); err != nil {
			return stopf("%v", err)
		}
	}
	for _, lp := range plan.launchers {
		if !vmiSet[lp.vmi] {
			return stopf("virt-launcher Pod %s runs on %s, but its VMI %s/%s is not reported on that node",
				lp.pod, kn.Name, lp.vmi.Namespace, lp.vmi.Name)
		}
	}

	var osImages []string
	if spec.Action == v1alpha1.TalosNodeMaintenanceUpgradeOS {
		osImages = osImagePair(kn.Status.NodeInfo.OSImage, currentVer, targetVer)
	}
	v, err := r.evaluateNodeMaintenancePredicate(ctx, u, auth, v1alpha1.TalosMaintenancePreDisruption, osImages, false)
	if err != nil {
		return err
	}
	r.recordGate(st, v1alpha1.TalosMaintenancePreDisruption, v)
	if !v.passed {
		return stopf("PreDisruption did not pass: %s", v.detail)
	}

	st.KubeNodeName = kn.Name
	st.KubeNodeUID = kn.UID
	st.Marker = string(u.UID)
	u.Status.Nodes[0].Endpoint = endpoint
	u.Status.Nodes[0].PreBootID = proof.BootID
	u.Status.Nodes[0].NodeIdentity = proof.Identity
	u.Status.Nodes[0].HardwareUUID = proof.HardwareUUID
	msg := fmt.Sprintf("preflight passed for Kubernetes Node %s (%d Pods to drain, %d VMIs to migrate)", kn.Name, len(plan.evict)+len(plan.terminating), len(vmis))
	if len(v.attested) > 0 {
		msg += "; requester attests " + strings.Join(v.attested, ", ")
	}
	return r.setStep(ctx, u, v1alpha1.TalosNodeMaintenanceStepMigrateVMIs, msg)
}

// nmMigrateVMIs is step 2: live-migrate each allowlisted VMI off the node
// with a VirtualMachineInstanceMigration, before the cordon.
func (r *Reconciler) nmMigrateVMIs(ctx context.Context, u *v1alpha1.TalosUpgrade, auth *authorizedContext) error {
	timeout := auth.cfg.NodeMaintenance.EffectiveMigrationTimeout()
	allowed := auth.cfg.NodeMaintenance.AllowedVMIs
	var dc *drainClient
	var lastPending error
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		live, err := r.verifyLiveAuthorization(ctx, u)
		if err != nil {
			return err
		}
		st := nmNode(u)
		if st.Migration != nil {
			err := r.checkMigrationDone(ctx, st.Migration, st.KubeNodeName)
			switch {
			case err == nil:
				done := st.Migration
				st.Migration = nil
				if err := r.noteStep(ctx, u, fmt.Sprintf("migrated VMI %s/%s (%s)", done.Namespace, done.VMIName, done.Name)); err != nil {
					return err
				}
				continue
			case errors.Is(err, errNodeMaintenanceStop):
				return err
			}
			lastPending = err
			deadline := r.stepDeadline(st, timeout)
			if !r.now().Before(deadline) {
				return stopf("VMI %s/%s did not migrate within %s: %v", st.Migration.Namespace, st.Migration.VMIName, timeout, lastPending)
			}
			if err := r.noteStep(ctx, u, fmt.Sprintf("waiting for migration %s/%s of VMI %s", st.Migration.Namespace, st.Migration.Name, st.Migration.VMIName)); err != nil {
				return err
			}
			if err := r.sleepStep(ctx, deadline, live.expiresAt); err != nil {
				return err
			}
			continue
		}

		// Adopt any in-flight migration this run created before checking
		// vmisOnNode: KubeVirt may have moved vmi.status.nodeName off the
		// target before the migration finished and the VMI became healthy.
		runMigs, err := r.listRunMigrations(ctx, u)
		if err != nil {
			return err
		}
		var adopt *unstructured.Unstructured
		for i := range runMigs {
			if !vmimFinished(&runMigs[i]) {
				adopt = &runMigs[i]
				break
			}
		}
		if adopt != nil {
			if err := r.trackMigration(ctx, u, adopt); err != nil {
				return err
			}
			continue
		}

		vmis, err := r.vmisOnNode(ctx, st.KubeNodeName)
		if err != nil {
			return err
		}
		if len(vmis) == 0 {
			// If a finished run-labeled VMIM exists (e.g. from a crash before
			// trackMigration), verify its VMI completed cleanly and is healthy.
			latest := map[talos.NamespacedName]unstructured.Unstructured{}
			for _, m := range runMigs {
				key := talos.NamespacedName{Namespace: m.GetNamespace(), Name: vmimVMIName(&m)}
				prev, ok := latest[key]
				if !ok || m.GetCreationTimestamp().After(prev.GetCreationTimestamp().Time) ||
					(m.GetCreationTimestamp().Time.Equal(prev.GetCreationTimestamp().Time) && m.GetName() > prev.GetName()) {
					latest[key] = m
				}
			}
			keys := make([]talos.NamespacedName, 0, len(latest))
			for k := range latest {
				keys = append(keys, k)
			}
			slices.SortFunc(keys, func(a, b talos.NamespacedName) int {
				return strings.Compare(a.Namespace+"/"+a.Name, b.Namespace+"/"+b.Name)
			})
			adopted := false
			for _, k := range keys {
				m := latest[k]
				mig := &v1alpha1.TalosNodeMaintenanceMigration{
					Namespace: m.GetNamespace(),
					Name:      m.GetName(),
					VMIName:   vmimVMIName(&m),
					UID:       m.GetUID(),
				}
				err := r.checkMigrationDone(ctx, mig, st.KubeNodeName)
				switch {
				case err == nil:
				case errors.Is(err, errNodeMaintenanceStop):
					return err
				case errors.Is(err, errMigrationPending):
					if err := r.trackMigration(ctx, u, &m); err != nil {
						return err
					}
					adopted = true
				default:
					return err
				}
				if adopted {
					break
				}
			}
			if adopted {
				continue
			}
			return r.setStep(ctx, u, v1alpha1.TalosNodeMaintenanceStepCordon, "no VMI left on the node; cordoning")
		}
		vmi := &vmis[0]
		ns, name := vmi.GetNamespace(), vmi.GetName()
		if err := r.checkVMIMigratable(ctx, vmi, allowed); err != nil {
			return stopf("%v", err)
		}
		if dc, err = r.freshDrainClient(ctx, u, v1alpha1.TalosNodeMaintenanceStepMigrateVMIs, dc); err != nil {
			return err
		}
		deadline := r.stepDeadline(st, timeout)
		m := newMigration(u, ns, name)
		wctx, cancel, err := r.stepCallContext(ctx, kubeWriteTimeout, deadline, live.expiresAt)
		if err != nil {
			if errors.Is(err, context.DeadlineExceeded) {
				return stopf("create VirtualMachineInstanceMigration for VMI %s/%s: timed out after %s", ns, name, timeout)
			}
			return err
		}
		err = dc.Create(wctx, m)
		cancel()
		if err != nil {
			if apierrors.IsForbidden(err) || apierrors.IsInvalid(err) {
				return stopf("create VirtualMachineInstanceMigration for VMI %s/%s: %v", ns, name, err)
			}
			// The create may have landed; the next pass adopts it or tries
			// again until the step's deadline.
			if !r.now().Before(deadline) {
				return stopf("create VirtualMachineInstanceMigration for VMI %s/%s: %v", ns, name, err)
			}
			if err := r.sleepStep(ctx, deadline, live.expiresAt); err != nil {
				return err
			}
			continue
		}
		if err := r.trackMigration(ctx, u, m); err != nil {
			return err
		}
	}
}

// trackMigration records m as the run's active migration and restarts the
// step's clock for it.
func (r *Reconciler) trackMigration(ctx context.Context, u *v1alpha1.TalosUpgrade, m *unstructured.Unstructured) error {
	st := nmNode(u)
	st.Migration = &v1alpha1.TalosNodeMaintenanceMigration{
		Namespace: m.GetNamespace(),
		Name:      m.GetName(),
		VMIName:   vmimVMIName(m),
		UID:       m.GetUID(),
	}
	return r.setStep(ctx, u, v1alpha1.TalosNodeMaintenanceStepMigrateVMIs,
		fmt.Sprintf("migrating VMI %s/%s with %s", m.GetNamespace(), vmimVMIName(m), m.GetName()))
}

// nmCordon is step 3.
func (r *Reconciler) nmCordon(ctx context.Context, u *v1alpha1.TalosUpgrade) error {
	st := nmNode(u)
	var lastErr error
	for attempt := 1; ; attempt++ {
		if err := ctx.Err(); err != nil {
			return err
		}
		n, err := r.getBoundNode(ctx, st)
		if err != nil {
			return err
		}
		if err := r.checkProviderOffNode(ctx, n.Name); err != nil {
			return err
		}
		marker, marked := cordonMarker(n)
		switch {
		case marked && marker == st.Marker && n.Spec.Unschedulable:
			now := metav1.NewTime(r.now())
			st.CordonedAt = &now
			return r.setStep(ctx, u, v1alpha1.TalosNodeMaintenanceStepDrain, "cordoned with marker "+st.Marker+"; draining")
		case marked && marker != st.Marker:
			return stopf("Node %s carries the maintenance cordon marker of TalosUpgrade UID %q", n.Name, marker)
		case marked:
			return stopWithRecovery(
				fmt.Sprintf("the node is schedulable, not rebooted, but still carries %s; remove that annotation before another disruption", v1alpha1.TalosMaintenanceCordonAnnotation),
				"Node %s carries this run's marker but is schedulable: changed outside the run", n.Name,
			)
		case n.Spec.Unschedulable:
			return stopf("Node %s was cordoned outside the run", n.Name)
		}
		if attempt > maxNodePatchAttempts {
			return stopf("Node %s kept changing; cordon gave up after %d attempts: %v", n.Name, maxNodePatchAttempts, lastErr)
		}
		dc, err := r.mintNodeDrainClient(ctx, u, v1alpha1.TalosNodeMaintenanceStepCordon)
		if err != nil {
			return err
		}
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
				return stopf("cordon Node %s: %v", n.Name, err)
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
	var dc *drainClient
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		live, err := r.verifyLiveAuthorization(ctx, u)
		if err != nil {
			return err
		}
		st := nmNode(u)
		if err := r.checkOwnCordon(ctx, st); err != nil {
			return err
		}
		if err := r.checkProviderOffNode(ctx, st.KubeNodeName); err != nil {
			return err
		}
		if vmis, err := r.vmisOnNode(ctx, st.KubeNodeName); err != nil {
			return err
		} else if len(vmis) > 0 {
			return stopf("VMI %s/%s runs on the cordoned node; migrate it first", vmis[0].GetNamespace(), vmis[0].GetName())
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
		if plan.pending() == 0 {
			return r.setStep(ctx, u, v1alpha1.TalosNodeMaintenanceStepWindow, "drained; waiting for the Window predicate")
		}
		deadline := r.stepDeadline(st, timeout)
		if !r.now().Before(deadline) {
			return stopf("drain did not finish within %s; %d Pods left: %s", timeout, plan.pending(), podNames(append(plan.evict, plan.terminating...)))
		}
		var blocked []string
		timedOut := false
		for i := range plan.evict {
			if err := ctx.Err(); err != nil {
				return err
			}
			if !r.now().Before(live.expiresAt) {
				return fmt.Errorf("%w: AccessRequest grant expired", errRequestCancelled)
			}
			if !r.now().Before(deadline) {
				timedOut = true
				break
			}
			if dc, err = r.freshDrainClient(ctx, u, v1alpha1.TalosNodeMaintenanceStepDrain, dc); err != nil {
				return err
			}
			p := &plan.evict[i]
			wctx, cancel, err := r.stepCallContext(ctx, kubeWriteTimeout, deadline, live.expiresAt)
			if err != nil {
				if errors.Is(err, context.DeadlineExceeded) {
					timedOut = true
					break
				}
				return err
			}
			err = evictPod(wctx, dc, p)
			wTimedOut := errors.Is(wctx.Err(), context.DeadlineExceeded)
			cancel()
			if err != nil && !r.now().Before(live.expiresAt) && errors.Is(err, context.DeadlineExceeded) {
				return fmt.Errorf("%w: grant expired during eviction of %s/%s: %w", errRequestCancelled, p.Namespace, p.Name, err)
			}
			switch {
			case err == nil, apierrors.IsNotFound(err), apierrors.IsConflict(err):
				// Evicted, already gone, or replaced by a Pod with another UID.
			case apierrors.IsTooManyRequests(err):
				blocked = append(blocked, p.Namespace+"/"+p.Name)
			case apierrors.IsForbidden(err) || apierrors.IsInvalid(err):
				return stopf("evict %s/%s: %v", p.Namespace, p.Name, err)
			default:
				blocked = append(blocked, fmt.Sprintf("%s/%s (%v)", p.Namespace, p.Name, err))
			}
			if err := ctx.Err(); err != nil {
				return err
			}
			if wTimedOut && !r.now().Before(deadline) {
				timedOut = true
				break
			}
		}
		if timedOut {
			continue
		}
		msg := fmt.Sprintf("draining: %d Pods left, %d terminating", plan.pending(), len(plan.terminating))
		if len(blocked) > 0 {
			msg += "; waiting on " + strings.Join(blocked, ", ")
		}
		if err := r.noteStep(ctx, u, msg); err != nil {
			return err
		}
		if err := r.sleepStep(ctx, deadline, live.expiresAt); err != nil {
			return err
		}
	}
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
func (r *Reconciler) nmWaitPredicate(ctx context.Context, u *v1alpha1.TalosUpgrade, name v1alpha1.TalosMaintenancePredicateName, timeout time.Duration, next v1alpha1.TalosNodeMaintenanceStep) error {
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		live, err := r.verifyLiveAuthorization(ctx, u)
		if err != nil {
			return err
		}
		st := nmNode(u)
		cordoned := name == v1alpha1.TalosMaintenanceWindow || name == v1alpha1.TalosMaintenanceSafeToUncordon
		if cordoned {
			if err := r.checkOwnCordon(ctx, st); err != nil {
				return err
			}
		}
		bootProven := name == v1alpha1.TalosMaintenanceSafeToUncordon && bootVerified(&u.Status.Nodes[0])
		osImages, err := r.nmOSImages(ctx, u, st)
		if err != nil {
			return err
		}
		deadline := r.stepDeadline(st, timeout)
		stepCtx, cancelStep, err := r.stepCallContext(ctx, 0, deadline, live.expiresAt)
		if err != nil {
			if errors.Is(err, context.DeadlineExceeded) {
				return stopf("%s did not pass within %s", name, timeout)
			}
			return err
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
		if v.passed {
			msg := string(name) + " passed"
			if len(v.attested) > 0 {
				msg += "; requester attests " + strings.Join(v.attested, ", ")
			}
			if next == v1alpha1.TalosNodeMaintenanceStepDone {
				now := metav1.NewTime(r.now())
				st.DoneAt = &now
			}
			return r.setStep(ctx, u, next, msg)
		}
		if !r.now().Before(deadline) || stepTimedOut {
			return stopf("%s did not pass within %s: %s", name, timeout, v.detail)
		}
		if err := r.noteStep(ctx, u, fmt.Sprintf("waiting for %s: failing %s", name, strings.Join(v.failing, ", "))); err != nil {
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
func (r *Reconciler) nmDispatch(ctx context.Context, u *v1alpha1.TalosUpgrade) error {
	spec := u.Spec.NodeMaintenance
	mode := nodeMaintenanceRebootMode(spec)
	var err error
	switch spec.Action {
	case v1alpha1.TalosNodeMaintenanceReboot:
		err = r.rebootNode(ctx, u, 0, mode)
	case v1alpha1.TalosNodeMaintenanceUpgradeOS:
		targetVer, vErr := talos.ExtractInstallerImageVersion(spec.UpgradeOS.Image)
		if vErr != nil {
			return fmt.Errorf("%w: %w", errValidationFailed, vErr)
		}
		u.Status.TargetVersion = targetVer.String()
		err = r.upgradeOSNode(ctx, u, 0, spec.UpgradeOS.Image, targetVer, mode)
	default:
		return fmt.Errorf("%w: unsupported NodeMaintenance action %q", errValidationFailed, spec.Action)
	}
	if err != nil {
		return err
	}
	if !bootVerified(&u.Status.Nodes[0]) {
		return stopf("the dispatch returned without a verified boot")
	}
	return r.setStep(ctx, u, v1alpha1.TalosNodeMaintenanceStepSafeToUncordon, "boot verified; waiting for SafeToUncordon")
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
// before the dispatch fence: the kill switch, the run's cordon, the machine
// and boot bound at preflight, and a fresh Pod list.
func (r *Reconciler) beforeNodeMaintenanceDispatch(ctx context.Context, u *v1alpha1.TalosUpgrade, i int, proof NodeBootProof) error {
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
	return nil
}

// nmUncordon is step 7.
func (r *Reconciler) nmUncordon(ctx context.Context, u *v1alpha1.TalosUpgrade) error {
	st := nmNode(u)
	var lastErr error
	for attempt := 1; ; attempt++ {
		if err := ctx.Err(); err != nil {
			return err
		}
		n, err := r.getBoundNode(ctx, st)
		if err != nil {
			return err
		}
		marker, marked := cordonMarker(n)
		switch {
		case !marked && !n.Spec.Unschedulable:
			now := metav1.NewTime(r.now())
			st.UncordonedAt = &now
			return r.setStep(ctx, u, v1alpha1.TalosNodeMaintenanceStepRestored, "uncordoned; waiting for the Restored predicate")
		case marked && marker != st.Marker:
			return stopf("Node %s carries the maintenance cordon marker of TalosUpgrade UID %q", n.Name, marker)
		case !marked:
			return stopf("Node %s lost this run's marker but stays cordoned: changed outside the run", n.Name)
		case !n.Spec.Unschedulable:
			return stopWithRecovery(
				fmt.Sprintf("the node rebooted and is already schedulable, but still carries %s; verify its health and remove that annotation before another disruption", v1alpha1.TalosMaintenanceCordonAnnotation),
				"Node %s was uncordoned outside the run but keeps its marker", n.Name,
			)
		}
		if attempt > maxNodePatchAttempts {
			return stopf("Node %s kept changing; uncordon gave up after %d attempts: %v", n.Name, maxNodePatchAttempts, lastErr)
		}
		dc, err := r.mintNodeDrainClient(ctx, u, v1alpha1.TalosNodeMaintenanceStepUncordon)
		if err != nil {
			return err
		}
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
				return stopf("uncordon Node %s: %v", n.Name, err)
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
