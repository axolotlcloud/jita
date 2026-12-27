package upgrade

import (
	"context"
	"errors"
	"fmt"
	"time"

	admissionv1 "k8s.io/api/admissionregistration/v1"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/controller/controllerutil"
	"sigs.k8s.io/controller-runtime/pkg/log"

	"github.com/axolotlcloud/jita/api/v1alpha1"
	"github.com/axolotlcloud/jita/pkg/provider/talos"
)

// MaintenanceFinalizer retains a NodeMaintenance TalosUpgrade while it holds a
// dispatch fence or hasn't finished. It is distinct from TalosUpgradeFinalizer,
// which controllers predating node maintenance remove from any terminal
// TalosUpgrade without a fence they recognize. The jita-talosupgrade policy
// refuses its removal while the object is fenced or non-terminal.
const MaintenanceFinalizer = "jita.axolotl.cloud/talos-maintenance"

// TalosUpgradePolicyName is the admission policy that guards TalosUpgrade
// objects, including MaintenanceFinalizer.
const TalosUpgradePolicyName = "jita-talosupgrade"

const (
	msgNodeMaintenanceDisabled = "node maintenance is not enabled: the controller runs with --talos-node-maintenance=false"
	msgNodeMaintenanceMisused  = "spec.nodeMaintenance is only allowed with operation NodeMaintenance"
)

// finalizerFor names the finalizer the controller manages on u. NodeMaintenance
// uses only its own, so legacy code never adds or removes it.
func finalizerFor(u *v1alpha1.TalosUpgrade) string {
	if isNodeMaintenance(u) {
		return MaintenanceFinalizer
	}
	return TalosUpgradeFinalizer
}

func isNodeMaintenance(u *v1alpha1.TalosUpgrade) bool {
	return u.Spec.Operation == v1alpha1.TalosOperationNodeMaintenance || u.Spec.NodeMaintenance != nil
}

// nodeMaintenanceStarted reports whether an executor already began u's run.
func nodeMaintenanceStarted(u *v1alpha1.TalosUpgrade) bool {
	if u.Status.Phase == v1alpha1.TalosUpgradePhaseRunning || u.Status.NodeMaintenance != nil {
		return true
	}
	for i := range u.Status.Nodes {
		if u.Status.Nodes[i].DispatchedAt != nil {
			return true
		}
	}
	return false
}

// checkNodeMaintenanceAdmission requires the live jita-talosupgrade policy to
// match the shipped one, so the clause guarding MaintenanceFinalizer is
// enforced before a run can add it.
func (r *Reconciler) checkNodeMaintenanceAdmission(ctx context.Context) error {
	var policy admissionv1.ValidatingAdmissionPolicy
	if err := r.reader().Get(ctx, client.ObjectKey{Name: TalosUpgradePolicyName}, &policy); err != nil {
		return fmt.Errorf("required ValidatingAdmissionPolicy %q is unavailable: %w", TalosUpgradePolicyName, err)
	}
	var binding admissionv1.ValidatingAdmissionPolicyBinding
	if err := r.reader().Get(ctx, client.ObjectKey{Name: TalosUpgradePolicyName}, &binding); err != nil {
		return fmt.Errorf("required ValidatingAdmissionPolicyBinding %q is unavailable: %w", TalosUpgradePolicyName, err)
	}
	return matchShippedPolicy(TalosUpgradePolicyName, &policy, &binding)
}

// refuseNodeMaintenance ends a NodeMaintenance TalosUpgrade Failed while the
// kill switch is off, or when the object misuses spec.nodeMaintenance. Its only
// writes are to this object: a run already under way stops where it is, with
// no further Kubernetes or Talos write and its fence kept. It never adds a
// finalizer. A terminal, unfenced object loses MaintenanceFinalizer; a
// deleted, unfenced object that holds it ends Cancelled and loses it, so it
// can't stay Terminating. Terminal and fenced objects otherwise stay as they
// are.
func (r *Reconciler) refuseNodeMaintenance(ctx context.Context, u *v1alpha1.TalosUpgrade) (ctrl.Result, error) {
	if ctx.Err() != nil {
		return ctrl.Result{}, errControllerStopping
	}
	if u.Status.Phase.IsTerminal() {
		r.clearUpgradeState(u.UID, u.Status.AccessRequestUID)
		if controllerutil.ContainsFinalizer(u, MaintenanceFinalizer) && !talos.HasActiveFence(u) {
			if err := r.removeNamedFinalizer(ctx, u, MaintenanceFinalizer); err != nil {
				if errors.Is(err, errStaleStatusWrite) {
					return ctrl.Result{RequeueAfter: 100 * time.Millisecond}, nil
				}
				return ctrl.Result{}, err
			}
		}
		return ctrl.Result{}, nil
	}
	if !u.DeletionTimestamp.IsZero() {
		// A deleted run that holds its finalizer ends Cancelled (or Succeeded
		// if all work already finished), then drops the finalizer only when
		// unfenced: the policy keeps MaintenanceFinalizer while non-terminal
		// or fenced. Nothing is dispatched or undone; a fenced run keeps its
		// fence and finalizer and records ClearFence/cordon recovery instructions.
		if controllerutil.ContainsFinalizer(u, MaintenanceFinalizer) {
			log.FromContext(ctx).Info("ending a deleted NodeMaintenance run while node maintenance is disabled",
				"name", u.Name, "namespace", u.Namespace, "phase", u.Status.Phase, "fenced", talos.HasActiveFence(u))
			return r.reconcileDeleting(ctx, u)
		}
		r.clearUpgradeState(u.UID, u.Status.AccessRequestUID)
		return ctrl.Result{}, nil
	}
	if talos.HasDurableSuccess(u) {
		msg := u.Status.Message
		if msg == "" {
			msg = "node maintenance completed before node maintenance was disabled"
		}
		if err := r.finishTerminal(ctx, u, v1alpha1.TalosUpgradePhaseSucceeded, msg); err != nil {
			if errors.Is(err, errStaleStatusWrite) {
				return ctrl.Result{RequeueAfter: 100 * time.Millisecond}, nil
			}
			return ctrl.Result{}, err
		}
		return ctrl.Result{}, nil
	}

	msg := msgNodeMaintenanceDisabled
	switch {
	case r.NodeMaintenance:
		msg = msgNodeMaintenanceMisused
	case nodeMaintenanceStarted(u):
		step := v1alpha1.TalosNodeMaintenanceStepPending
		if nm := u.Status.NodeMaintenance; nm != nil && len(nm.Nodes) > 0 {
			step = nm.Nodes[0].Step
		}
		msg = formatNodeMaintenanceTerminal(u, msgNodeMaintenanceDisabled)
		log.FromContext(ctx).Info("stopping a NodeMaintenance run because node maintenance is disabled",
			"name", u.Name, "namespace", u.Namespace, "step", step)
	}
	if ctx.Err() != nil {
		return ctrl.Result{}, errControllerStopping
	}
	now := metav1.NewTime(r.now())
	u.Status.Phase = v1alpha1.TalosUpgradePhaseFailed
	u.Status.CompletedAt = &now
	u.Status.CurrentNode = ""
	u.Status.Message = truncateMessage(msg)
	meta.SetStatusCondition(&u.Status.Conditions, metav1.Condition{
		Type:               v1alpha1.ConditionTalosUpgradeComplete,
		Status:             metav1.ConditionFalse,
		ObservedGeneration: u.Generation,
		Reason:             string(v1alpha1.TalosUpgradePhaseFailed),
		Message:            u.Status.Message,
	})
	if err := r.persistStatusBounded(ctx, u); err != nil {
		if ctx.Err() != nil {
			return ctrl.Result{}, errControllerStopping
		}
		if errors.Is(err, errAlreadyTerminal) || errors.Is(err, errUpgradeReplaced) {
			return ctrl.Result{}, nil
		}
		if errors.Is(err, errStaleStatusWrite) {
			return ctrl.Result{RequeueAfter: 100 * time.Millisecond}, nil
		}
		return ctrl.Result{}, err
	}
	r.clearUpgradeState(u.UID, u.Status.AccessRequestUID)
	return ctrl.Result{}, nil
}
