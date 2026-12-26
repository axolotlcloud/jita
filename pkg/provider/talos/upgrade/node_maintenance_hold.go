package upgrade

import (
	"context"
	"fmt"
	"slices"
	"time"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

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

// holdRecord is a terminal run that may have left a node cordoned by a
// NodeMaintenance, and the uncordon it recorded, if any.
type holdRecord struct {
	name, node   string
	start        time.Time
	uncordonedAt *metav1.Time
}

// previousCordon returns the most recently started record, other than u,
// that may have left a node cordoned by a NodeMaintenance, or nil. It reads
// exactly the runs mutual exclusion doesn't wait for: terminal ones, and
// those it exempts in any phase (see exclusionExempt). Records are
// NodeMaintenance runs past MigrateVMIs and ClearFences of a NodeMaintenance:
// a cleared run's node is cordoned until an operator uncordons it, and the
// ClearFence outlives a cleared run that is deleted, even while it is still
// Running. It reads the TalosUpgrades this controller serves, as mutual
// exclusion does, since a run in any namespace can cordon any Node.
func (r *Reconciler) previousCordon(ctx context.Context, u *v1alpha1.TalosUpgrade) (*holdRecord, error) {
	var list v1alpha1.TalosUpgradeList
	if err := r.listUpgrades(ctx, &list); err != nil {
		return nil, fmt.Errorf("list TalosUpgrades for the post-uncordon hold: %w", err)
	}
	var prev *holdRecord
	for i := range list.Items {
		other := &list.Items[i]
		if other.UID == u.UID || (!other.Status.Phase.IsTerminal() && !exclusionExempt(other)) {
			continue
		}
		rec := holdRecord{name: other.Namespace + "/" + other.Name, start: other.CreationTimestamp.Time}
		if other.Status.StartedAt != nil {
			rec.start = other.Status.StartedAt.Time
		}
		switch other.Spec.Operation {
		case v1alpha1.TalosOperationNodeMaintenance:
			nm := other.Status.NodeMaintenance
			if nm == nil || len(nm.Nodes) == 0 || (nm.Nodes[0].CordonedAt == nil && !slices.Contains(cordonedSteps, nm.Nodes[0].Step)) {
				continue
			}
			rec.node, rec.uncordonedAt = nm.Nodes[0].KubeNodeName, nm.Nodes[0].UncordonedAt
			if rec.node == "" {
				rec.node = nm.Nodes[0].Name
			}
		case v1alpha1.TalosOperationClearFence:
			ev := other.Status.ClearFence
			if ev == nil || ev.TargetOperation != v1alpha1.TalosOperationNodeMaintenance {
				continue
			}
			rec.node = ev.TargetUpgrade
			if len(ev.Nodes) > 0 && ev.Nodes[0].KubeNodeName != "" {
				rec.node = ev.Nodes[0].KubeNodeName
			}
		default:
			continue
		}
		if prev == nil || rec.start.After(prev.start) {
			prev = &rec
		}
	}
	return prev, nil
}

// requireSchedulableNodes is preflight's rule that a NodeMaintenance starts
// only when every Node is schedulable and carries no cordon marker.
func requireSchedulableNodes(ctx context.Context, nodes []corev1.Node) error {
	for i := range nodes {
		n := &nodes[i]
		if owner, ok := cordonMarker(ctx, n); ok {
			return stopf("Node %s carries the maintenance cordon marker of TalosUpgrade UID %q", n.Name, owner)
		}
		if n.Spec.Unschedulable {
			return stopf("Node %s is cordoned; NodeMaintenance starts only when every Node is schedulable", n.Name)
		}
	}
	return nil
}

// nmPostUncordonHold waits out the post-uncordon hold of the previous record
// that may have left a node cordoned, so preflight evaluates the gates only
// after the cluster has had the hold to settle. It counts from the recorded
// uncordon. When none is recorded (the run stopped with the node cordoned
// and an operator uncordoned it, its uncordon landed without the step write,
// or its fence was cleared), it requires every Node schedulable and unmarked
// now, and counts from now: the uncordon happened before that. A restart
// starts that count over.
func (r *Reconciler) nmPostUncordonHold(ctx context.Context, u *v1alpha1.TalosUpgrade, auth *authorizedContext) error {
	prev, err := r.previousCordon(ctx, u)
	if err != nil || prev == nil {
		return err
	}
	var anchor time.Time
	var since string
	if prev.uncordonedAt != nil && !prev.uncordonedAt.IsZero() {
		anchor = prev.uncordonedAt.Time
		since = fmt.Sprintf("TalosUpgrade %s uncordoned Node %s at %s", prev.name, prev.node, anchor.UTC().Format(time.RFC3339))
	} else {
		var nodes corev1.NodeList
		if err := r.reader().List(ctx, &nodes); err != nil {
			return fmt.Errorf("list Nodes for the post-uncordon hold: %w", err)
		}
		// A Node still cordoned stops the run here: an uncordon during the
		// rest of preflight must not let it start without the hold.
		if err := requireSchedulableNodes(ctx, nodes.Items); err != nil {
			return err
		}
		anchor = r.now()
		since = fmt.Sprintf("TalosUpgrade %s recorded no uncordon of Node %s; every Node was schedulable at %s", prev.name, prev.node, anchor.UTC().Format(time.RFC3339))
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
