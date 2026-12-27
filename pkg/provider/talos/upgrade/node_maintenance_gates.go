package upgrade

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"time"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	"github.com/axolotlcloud/jita/api/v1alpha1"
	"github.com/axolotlcloud/jita/pkg/provider/talos"
	"github.com/axolotlcloud/jita/pkg/provider/talos/maintenance"
)

// gateBootProof is SafeToUncordon's manual boot-proof gate. Inside a run the
// executor supplies it from the dispatch's verified boot proof.
const gateBootProof = "boot-proof"

// manualGateAllowlist lists, per predicate, the manual gates a run accepts as
// the requester's attestation. Any other manual gate fails the step: an
// unconfigured block (`*-unconfigured`), or a gate that fell back to manual
// because its source was missing.
var manualGateAllowlist = map[v1alpha1.TalosMaintenancePredicateName][]string{
	v1alpha1.TalosMaintenancePreDisruption:  {"apiserver-readyz", "ceph-balancer", "mesh-live-traffic"},
	v1alpha1.TalosMaintenanceWindow:         {"ceph-noout-scope", "rgw-data-path"},
	v1alpha1.TalosMaintenanceSafeToUncordon: {"target-apiserver-readyz"},
	v1alpha1.TalosMaintenanceRestored:       {"rgw-data-path", "mesh-live-traffic"},
}

// predicateVerdict is a predicate result judged by the run's acceptance rule.
type predicateVerdict struct {
	passed bool
	// failing names each blocking gate that did not pass and isn't an
	// accepted manual gate.
	failing []string
	// attested names the accepted manual gates.
	attested []string
	detail   string
	// validUntil is when the evaluation's freshest input goes stale; zero
	// when unknown.
	validUntil time.Time
}

// judgePredicate applies the run's acceptance rule to pred: every blocking
// gate passes, except manual gates (Unknown with Manual set) named in the
// predicate's allowlist. bootProven supplies SafeToUncordon's boot-proof. It
// never reads ObservedSubsetPassed.
func judgePredicate(pred *v1alpha1.TalosMaintenancePredicate, expired, bootProven bool) predicateVerdict {
	if pred == nil {
		return predicateVerdict{failing: []string{"predicate-missing"}, detail: "predicate was not evaluated"}
	}
	if len(pred.Gates) == 0 {
		return predicateVerdict{failing: []string{"predicate-empty"}, detail: "predicate reported no gates"}
	}
	allowed := manualGateAllowlist[pred.Name]
	v := predicateVerdict{passed: true}
	var details []string
	for _, g := range pred.Gates {
		if !g.Blocking || g.Result == v1alpha1.TalosGatePass {
			continue
		}
		manualUnknown := g.Manual && g.Result == v1alpha1.TalosGateUnknown
		switch {
		case manualUnknown && pred.Name == v1alpha1.TalosMaintenanceSafeToUncordon && g.Name == gateBootProof && bootProven:
			v.attested = append(v.attested, g.Name+"(executor)")
		case manualUnknown && slices.Contains(allowed, g.Name):
			v.attested = append(v.attested, g.Name)
		default:
			v.passed = false
			v.failing = append(v.failing, g.Name)
			details = append(details, fmt.Sprintf("%s=%s: %s", g.Name, g.Result, g.Message))
		}
	}
	if expired {
		v.passed = false
		v.failing = append(v.failing, "expired")
		details = append(details, "the evaluation outlived its freshest input")
	}
	v.detail = strings.Join(details, "; ")
	return v
}

// evaluateNodeMaintenancePredicate evaluates one predicate for the run's node
// with read-only sources and judges it.
func (r *Reconciler) evaluateNodeMaintenancePredicate(ctx context.Context, u *v1alpha1.TalosUpgrade, auth *authorizedContext, name v1alpha1.TalosMaintenancePredicateName, osImages []string, bootProven bool) (predicateVerdict, error) {
	return r.evaluateNodeMaintenancePredicateWith(ctx, u, auth, name, osImages, bootProven, "")
}

// evaluateNodeMaintenancePredicateWith is evaluateNodeMaintenancePredicate with
// an optional ownCordonMarker that lets gateNodes tolerate the target carrying
// this run's own cordon.
func (r *Reconciler) evaluateNodeMaintenancePredicateWith(ctx context.Context, u *v1alpha1.TalosUpgrade, auth *authorizedContext, name v1alpha1.TalosMaintenancePredicateName, osImages []string, bootProven bool, ownCordonMarker string) (predicateVerdict, error) {
	vs, err := r.evaluateNodeMaintenancePredicatesWith(ctx, u, auth, []v1alpha1.TalosMaintenancePredicateName{name}, osImages, bootProven, ownCordonMarker)
	if err != nil {
		return predicateVerdict{}, err
	}
	return vs[0], nil
}

// evaluateNodeMaintenancePredicates judges several predicates from one
// evaluation of the cluster.
func (r *Reconciler) evaluateNodeMaintenancePredicates(ctx context.Context, u *v1alpha1.TalosUpgrade, auth *authorizedContext, names []v1alpha1.TalosMaintenancePredicateName, osImages []string, bootProven bool) ([]predicateVerdict, error) {
	return r.evaluateNodeMaintenancePredicatesWith(ctx, u, auth, names, osImages, bootProven, "")
}

// evaluateNodeMaintenancePredicatesWith is evaluateNodeMaintenancePredicates
// with an optional ownCordonMarker that lets gateNodes tolerate the target
// carrying this run's own cordon.
func (r *Reconciler) evaluateNodeMaintenancePredicatesWith(ctx context.Context, u *v1alpha1.TalosUpgrade, auth *authorizedContext, names []v1alpha1.TalosMaintenancePredicateName, osImages []string, bootProven bool, ownCordonMarker string) ([]predicateVerdict, error) {
	var st *v1alpha1.TalosMaintenanceStatus
	if r.predicateHook == nil {
		var err error
		if st, err = r.evaluateMaintenanceTarget(ctx, u, auth, osImages, ownCordonMarker); err != nil {
			return nil, err
		}
	}
	out := make([]predicateVerdict, 0, len(names))
	for _, name := range names {
		var (
			pred       *v1alpha1.TalosMaintenancePredicate
			expired    bool
			validUntil time.Time
		)
		if r.predicateHook != nil {
			p, err := r.predicateHook(ctx, u, name)
			if err != nil {
				return nil, err
			}
			pred = p
			if r.predicateValidFor > 0 {
				validUntil = r.now().Add(r.predicateValidFor)
			}
		} else {
			expired = st.Expired || st.ValidUntil == nil || !r.now().Before(st.ValidUntil.Time)
			if st.ValidUntil != nil {
				validUntil = st.ValidUntil.Time
			}
			for i := range st.Predicates {
				if st.Predicates[i].Name == name {
					pred = &st.Predicates[i]
				}
			}
		}
		v := judgePredicate(pred, expired, bootProven)
		v.validUntil = validUntil
		out = append(out, v)
	}
	return out, nil
}

// evaluateMaintenanceTarget is evaluateMaintenance with the run's OS image
// pair and optional own-cordon marker.
func (r *Reconciler) evaluateMaintenanceTarget(ctx context.Context, u *v1alpha1.TalosUpgrade, auth *authorizedContext, osImages []string, ownCordonMarker string) (*v1alpha1.TalosMaintenanceStatus, error) {
	if auth.cfg.Maintenance == nil {
		return nil, fmt.Errorf("%w: grant has no config.maintenance", errValidationFailed)
	}
	return r.evaluateMaintenanceWith(ctx, u, auth, func(t *maintenance.Target) {
		t.OSImages = osImages
		t.OwnCordonMarker = ownCordonMarker
	})
}

// recordGate stores a bounded summary of verdict on the run's node status.
func (r *Reconciler) recordGate(st *v1alpha1.TalosNodeMaintenanceNodeStatus, name v1alpha1.TalosMaintenancePredicateName, v predicateVerdict) {
	failing := v.failing
	if len(failing) > 16 {
		failing = failing[:16]
	}
	for i := range failing {
		if len(failing[i]) > 63 {
			failing[i] = failing[i][:63]
		}
	}
	var validUntil *metav1.Time
	if !v.validUntil.IsZero() {
		vu := metav1.NewTime(v.validUntil)
		validUntil = &vu
	}
	st.LastGate = &v1alpha1.TalosNodeMaintenanceGateSummary{
		Predicate:  name,
		Passed:     v.passed,
		ObservedAt: metav1.NewTime(r.now()),
		ValidUntil: validUntil,
		Failing:    slices.Clone(failing),
	}
}

// osImagePair derives the two Node osImage values of a rolling OS upgrade
// from one observed image and its version, by swapping the version. It
// returns nil when the observed image doesn't name the version exactly once,
// so the gate falls back to its single-image rule and fails closed.
func osImagePair(observed string, observedVer, otherVer talos.Semver) []string {
	from, to := observedVer.String(), otherVer.String()
	if observed == "" || from == to || strings.Count(observed, from) != 1 {
		return nil
	}
	return []string{observed, strings.Replace(observed, from, to, 1)}
}
