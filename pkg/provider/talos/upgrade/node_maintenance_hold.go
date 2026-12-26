package upgrade

import (
	"context"
	"fmt"
	"slices"
	"time"

	corev1 "k8s.io/api/core/v1"
	"sigs.k8s.io/controller-runtime/pkg/client"

	"github.com/axolotlcloud/jita/api/v1alpha1"
)

// cordonedSteps are the steps at which a NodeMaintenance run may have
// cordoned its node: the cordon patch may have been sent.
var cordonedSteps = []v1alpha1.TalosNodeMaintenanceStep{
	v1alpha1.TalosNodeMaintenanceStepCordon,
	v1alpha1.TalosNodeMaintenanceStepDrain,
	v1alpha1.TalosNodeMaintenanceStepWindow,
	v1alpha1.TalosNodeMaintenanceStepDispatch,
	v1alpha1.TalosNodeMaintenanceStepSafeToUncordon,
	v1alpha1.TalosNodeMaintenanceStepUncordon,
	v1alpha1.TalosNodeMaintenanceStepRestored,
	v1alpha1.TalosNodeMaintenanceStepDone,
}

// previousCordon returns the most recently started terminal NodeMaintenance
// run other than u that may have cordoned its node, or nil.
func (r *Reconciler) previousCordon(ctx context.Context, u *v1alpha1.TalosUpgrade) (*v1alpha1.TalosUpgrade, error) {
	var list v1alpha1.TalosUpgradeList
	if err := r.reader().List(ctx, &list, client.InNamespace(u.Namespace)); err != nil {
		return nil, fmt.Errorf("list TalosUpgrades for the post-uncordon hold: %w", err)
	}
	var prev *v1alpha1.TalosUpgrade
	var prevStart time.Time
	for i := range list.Items {
		other := &list.Items[i]
		if other.UID == u.UID || other.Spec.Operation != v1alpha1.TalosOperationNodeMaintenance || !other.Status.Phase.IsTerminal() {
			continue
		}
		nm := other.Status.NodeMaintenance
		if nm == nil || len(nm.Nodes) == 0 || (nm.Nodes[0].CordonedAt == nil && !slices.Contains(cordonedSteps, nm.Nodes[0].Step)) {
			continue
		}
		start := other.CreationTimestamp.Time
		if other.Status.StartedAt != nil {
			start = other.Status.StartedAt.Time
		}
		if prev == nil || start.After(prevStart) {
			prev, prevStart = other, start
		}
	}
	return prev, nil
}

// nmPostUncordonHold waits out the post-uncordon hold of the previous run
// that cordoned a node, so preflight evaluates the gates only after the
// cluster has had the hold to settle. It counts from that run's recorded
// uncordon. When the run recorded none (it stopped with the node cordoned
// and an operator uncordoned it, or its uncordon landed without the step
// write), it counts from now, once every Node is schedulable and unmarked:
// the uncordon happened before that. A restart starts that count over.
func (r *Reconciler) nmPostUncordonHold(ctx context.Context, u *v1alpha1.TalosUpgrade, auth *authorizedContext) error {
	prev, err := r.previousCordon(ctx, u)
	if err != nil || prev == nil {
		return err
	}
	st := prev.Status.NodeMaintenance.Nodes[0]
	node := st.KubeNodeName
	if node == "" {
		node = st.Name
	}
	var anchor time.Time
	var since string
	if st.UncordonedAt != nil {
		anchor = st.UncordonedAt.Time
		since = fmt.Sprintf("TalosUpgrade %s uncordoned Node %s at %s", prev.Name, node, anchor.UTC().Format(time.RFC3339))
	} else {
		var nodes corev1.NodeList
		if err := r.reader().List(ctx, &nodes); err != nil {
			return fmt.Errorf("list Nodes for the post-uncordon hold: %w", err)
		}
		for i := range nodes.Items {
			if _, marked := cordonMarker(ctx, &nodes.Items[i]); marked || nodes.Items[i].Spec.Unschedulable {
				// Preflight's Node check stops the run.
				return nil
			}
		}
		anchor = r.now()
		since = fmt.Sprintf("TalosUpgrade %s recorded no uncordon of Node %s; every Node was schedulable at %s", prev.Name, node, anchor.UTC().Format(time.RFC3339))
	}
	cfg := auth.cfg.NodeMaintenance
	end := anchor.Add(cfg.EffectivePostUncordonHold())
	if !r.now().Before(end) {
		return nil
	}
	if want := cfg.EffectiveMinGrantRemaining(); auth.expiresAt.Sub(end) < want {
		return stopf("the post-uncordon hold lasts until %s (%s), and the grant ends at %s, leaving less than minGrantRemaining %s after it",
			end.UTC().Format(time.RFC3339), since, auth.expiresAt.UTC().Format(time.RFC3339), want)
	}
	if err := r.noteStepBounded(ctx, u, time.Time{}, auth.expiresAt,
		fmt.Sprintf("waiting until %s for the post-uncordon hold: %s", end.UTC().Format(time.RFC3339), since), ""); err != nil {
		return err
	}
	for r.now().Before(end) {
		if err := r.sleepStep(ctx, end, auth.expiresAt); err != nil {
			return err
		}
	}
	return nil
}
