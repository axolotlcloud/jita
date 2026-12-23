package upgrade

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	corev1 "k8s.io/api/core/v1"
	policyv1 "k8s.io/api/policy/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"

	"github.com/axolotlcloud/jita/api/v1alpha1"
	"github.com/axolotlcloud/jita/pkg/maintenance"
	"github.com/axolotlcloud/jita/pkg/provider/talos"
)

const evictionConfirmSlack = 60 * time.Second

// sendSpec is one action the journal sends.
type sendSpec struct {
	action   v1alpha1.TalosMaintenanceAction
	target   v1alpha1.TalosMaintenanceTarget
	testedRV string
	// baseline lists the evicted Pod owner's Pods before the send.
	baseline []types.UID
	// precheck re-reads the action's own predicates at the send edge, after
	// the claim. A halt-class error holds the run; errSendStale makes the
	// step wait and build a fresh send.
	precheck func(ctx context.Context) error
	// do sends the request. A nil error means a definitive success response.
	do func(ctx context.Context, c client.Client) error
	// confirm reads the owned effect back.
	confirm func(ctx context.Context) (bool, error)
}

// sendOutcome is how one journaled send ended.
type sendOutcome struct {
	state v1alpha1.TalosMaintenanceIntentState
	msg   string
	// recheckErr is the send-edge refusal of a NotSent intent.
	recheckErr error
}

// moveIntent compare-and-swaps one intent between journal states.
func (r *Reconciler) moveIntent(ctx context.Context, u *v1alpha1.TalosUpgrade, key string, from, to v1alpha1.TalosMaintenanceIntentState, msg string) error {
	return r.casMaintenance(ctx, u, intentTransition(key, from, to, msg, r.incarnation(), r.now(), 0))
}

func intentTransition(key string, from, to v1alpha1.TalosMaintenanceIntentState, msg, incarnation string, now time.Time, storageEpoch int64) func(*v1alpha1.TalosUpgrade) error {
	return func(c *v1alpha1.TalosUpgrade) error {
		cr, err := requireRun(c)
		if err != nil {
			return err
		}
		for i := range cr.Intents {
			in := &cr.Intents[i]
			if in.Key != key {
				continue
			}
			if in.State != from || !maintenance.CanTransition(from, to) {
				return fmt.Errorf("%w: intent %d is %s, not %s", errStaleStatusWrite, in.Seq, in.State, from)
			}
			in.State = to
			in.Incarnation = incarnation
			in.UpdatedAt = metaTime(now)
			in.Message = truncateString(msg, 512)
			if storageEpoch > 0 {
				in.StorageEpoch = storageEpoch
			}
			return nil
		}
		return fmt.Errorf("intent %s is missing from the journal", key)
	}
}

// sendIntent journals and performs one send:
//
//	Intended -> Claimed -> (send-edge recheck) -> NotSent | Sending -> Observed | Unknown
//
// The recheck re-reads every predicate the action relies on after the claim.
// Claimed -> Sending is a single compare-and-swap on the resourceVersion the
// recheck read. The request uses the deadline of the freshly verified grant
// and a context a revocation cancels. A lost or ambiguous response is Unknown;
// nothing is replayed or inverted automatically.
func (r *Reconciler) sendIntent(ctx context.Context, u *v1alpha1.TalosUpgrade, mc *maintCtx, s sendSpec) (sendOutcome, error) {
	run := maintenanceRun(u)
	if len(run.Intents) >= maxIntents {
		return sendOutcome{}, fmt.Errorf("%w: the journal is full", errMaintenanceHalt)
	}
	key := maintenance.IntentKey(u.UID, run.Epoch, run.NextSeq)
	now := r.now()
	if err := r.casMaintenance(ctx, u, func(c *v1alpha1.TalosUpgrade) error {
		cr, err := requireRun(c)
		if err != nil {
			return err
		}
		if _, open := maintenance.NonTerminal(cr); open {
			return fmt.Errorf("%w: journal already has a non-terminal intent", errStaleStatusWrite)
		}
		if cr.RetiringAt != nil || cr.State.IsHeld() || cr.ReleaseAuthorized != nil {
			return fmt.Errorf("%w: send admission is closed", errStaleStatusWrite)
		}
		if maintenance.IntentKey(c.UID, cr.Epoch, cr.NextSeq) != key {
			return fmt.Errorf("%w: journal sequence moved", errStaleStatusWrite)
		}
		cr.Intents = append(cr.Intents, v1alpha1.TalosMaintenanceIntent{
			Seq: cr.NextSeq, Key: key, Action: s.action, Target: s.target, TestedResourceVersion: s.testedRV,
			BaselinePods: slices.Clone(s.baseline),
			State:        v1alpha1.TalosIntentIntended, Incarnation: r.incarnation(), UpdatedAt: metaTime(now),
		})
		cr.NextSeq++
		return nil
	}); err != nil {
		return sendOutcome{}, err
	}
	if err := r.moveIntent(ctx, u, key, v1alpha1.TalosIntentIntended, v1alpha1.TalosIntentClaimed, ""); err != nil {
		return sendOutcome{}, err
	}
	auth, epoch, recheckErr := r.recheckClaim(ctx, u, s)
	if recheckErr != nil {
		msg := "send-edge recheck refused the send: " + recheckErr.Error()
		if err := r.moveIntent(ctx, u, key, v1alpha1.TalosIntentClaimed, v1alpha1.TalosIntentNotSent, msg); err != nil {
			return sendOutcome{}, err
		}
		return sendOutcome{state: v1alpha1.TalosIntentNotSent, msg: msg, recheckErr: recheckErr}, nil
	}
	if r.sendHook != nil {
		_ = r.sendHook("before-sending", s.action)
	}
	// One attempt only: a conflict means the object changed after the
	// recheck, so the claim is abandoned.
	if err := r.casMaintenanceAttempts(ctx, u, 1,
		intentTransition(key, v1alpha1.TalosIntentClaimed, v1alpha1.TalosIntentSending, "", r.incarnation(), r.now(), epoch)); err != nil {
		if !errors.Is(err, errStaleStatusWrite) {
			return sendOutcome{}, err
		}
		var latest v1alpha1.TalosUpgrade
		if gErr := r.reader().Get(ctx, client.ObjectKeyFromObject(u), &latest); gErr != nil {
			return sendOutcome{}, fmt.Errorf("%w: %w", errStatusPersist, gErr)
		}
		*u = latest
		msg := "TalosUpgrade changed after the send-edge recheck"
		if mErr := r.moveIntent(ctx, u, key, v1alpha1.TalosIntentClaimed, v1alpha1.TalosIntentNotSent, msg); mErr != nil {
			return sendOutcome{}, mErr
		}
		return sendOutcome{state: v1alpha1.TalosIntentNotSent, msg: msg, recheckErr: errSendStale}, nil
	}

	activeCtx, release := r.registerActive(u.UID, auth.request.UID, ctx)
	defer release()
	state := v1alpha1.TalosIntentUnknown
	var msg string
	sendCtx, cancel, err := r.grantDeadlineContext(activeCtx, auth.expiresAt)
	if err == nil {
		err = s.do(sendCtx, r.maintenanceWriter())
		if err == nil {
			ok, cErr := s.confirm(sendCtx)
			switch {
			case cErr != nil:
				msg = fmt.Sprintf("%s %s: read-back failed: %s", s.action, s.target.Name, cErr.Error())
			case !ok:
				msg = fmt.Sprintf("%s %s: success response, but the owned effect was not read back", s.action, s.target.Name)
			default:
				state = v1alpha1.TalosIntentObserved
			}
		}
		cancel()
	}
	if err != nil {
		msg = fmt.Sprintf("%s %s: response was not a definitive success: %s", s.action, s.target.Name, err.Error())
	}
	if err := r.moveIntent(ctx, u, key, v1alpha1.TalosIntentSending, state, msg); err != nil {
		return sendOutcome{}, err
	}
	return sendOutcome{state: state, msg: msg}, nil
}

// recheckClaim is the send-edge recheck between Claimed and Sending: the
// controller flag; the TalosUpgrade and its journal; live authorization
// (rejecting AwaitingValidation and revocation) and the grant deadline; the
// Lease holder, epoch, and incarnation; the procedure allowlist and the pinned
// target identity; the drained catalog; the write admission policies; the
// storage baseline and epoch high-water mark; the placement on the target;
// and the action's own predicates. It returns the fresh authorization and the
// observed OSDMap epoch.
func (r *Reconciler) recheckClaim(ctx context.Context, u *v1alpha1.TalosUpgrade, s sendSpec) (*authorizedContext, int64, error) {
	if r.sendHook != nil {
		if err := r.sendHook("recheck", s.action); err != nil {
			return nil, 0, err
		}
	}
	if !r.MaintenanceWrites {
		return nil, 0, errors.New("maintenance writes are disabled on this controller")
	}
	var live v1alpha1.TalosUpgrade
	if err := r.reader().Get(ctx, client.ObjectKeyFromObject(u), &live); err != nil {
		return nil, 0, fmt.Errorf("read TalosUpgrade: %w", err)
	}
	if live.UID != u.UID || live.ResourceVersion != u.ResourceVersion {
		return nil, 0, fmt.Errorf("%w: TalosUpgrade changed after the claim", errSendStale)
	}
	if !live.DeletionTimestamp.IsZero() || live.Status.Phase.IsTerminal() {
		return nil, 0, fmt.Errorf("TalosUpgrade is %s or deleting", live.Status.Phase)
	}
	run := maintenanceRun(&live)
	if run == nil || run.RetiringAt != nil || run.ReleaseAuthorized != nil ||
		(run.State != v1alpha1.TalosMaintenanceRunning && run.State != v1alpha1.TalosMaintenanceAborting) {
		return nil, 0, errors.New("run does not admit sends")
	}
	auth, err := r.verifyLiveAuthorization(ctx, &live)
	if err != nil {
		return nil, 0, err
	}
	if !r.now().Add(sendMargin).Before(auth.expiresAt) {
		return nil, 0, errors.New("grant expires before the send could finish")
	}
	plan := maintenancePlan(&live)
	proc, ok := talos.LookupMaintenanceProcedure(plan.Procedure)
	if !ok || !proc.Allows(s.action) {
		return nil, 0, fmt.Errorf("action %s is not on the %s allowlist", s.action, plan.Procedure)
	}
	if err := allowedTarget(plan, s); err != nil {
		return nil, 0, err
	}
	holder := maintenance.Holder{UpgradeUID: live.UID, Epoch: run.Epoch, Incarnation: r.incarnation()}
	if err := maintenance.Verify(ctx, r.reader(), leaseRef(run.Lease), holder); err != nil {
		return nil, 0, fmt.Errorf("maintenance Lease: %w", err)
	}
	if err := r.checkDrainedCatalog(ctx, live.Namespace, plan, true); err != nil {
		return nil, 0, err
	}
	if err := r.verifyMaintenancePolicies(ctx); err != nil {
		return nil, 0, err
	}
	if err := r.probeWritePolicy(ctx, plan.KubeNodeName); err != nil {
		return nil, 0, err
	}
	if err := r.probeJournalPolicy(ctx, &live); err != nil {
		return nil, 0, err
	}
	epoch, err := r.checkStorage(ctx, plan, run)
	if err != nil {
		if !errors.Is(err, errMaintenanceHalt) {
			err = fmt.Errorf("%w: %w", errSendStale, err)
		}
		return nil, 0, err
	}
	if err := r.checkPlacement(ctx, plan); err != nil {
		if !errors.Is(err, errMaintenanceHalt) {
			err = fmt.Errorf("%w: %w", errSendStale, err)
		}
		return nil, 0, err
	}
	if s.precheck != nil {
		if err := s.precheck(ctx); err != nil {
			return nil, 0, err
		}
	}
	return auth, epoch, nil
}

// allowedTarget enforces the pinned identities: cordon and uncordon only the
// planned Node UID, evict only a Pod UID pinned in the plan.
func allowedTarget(plan *v1alpha1.TalosMaintenancePlan, s sendSpec) error {
	switch s.action {
	case v1alpha1.TalosMaintenanceCordon, v1alpha1.TalosMaintenanceUncordon:
		if s.target.Kind != "Node" || s.target.Name != plan.KubeNodeName || s.target.UID != plan.KubeNodeUID {
			return fmt.Errorf("node %s (%s) is not the planned Node", s.target.Name, s.target.UID)
		}
		return nil
	case v1alpha1.TalosMaintenanceEvict:
		if s.target.Kind != "Pod" {
			return errors.New("eviction target is not a Pod")
		}
		for _, p := range plan.Pinned {
			if p.UID == s.target.UID && p.Namespace == s.target.Namespace && p.Name == s.target.Name {
				return nil
			}
		}
		return fmt.Errorf("pod %s/%s (%s) is not pinned in the plan", s.target.Namespace, s.target.Name, s.target.UID)
	}
	return fmt.Errorf("unknown action %s", s.action)
}

func jsonPointerEscape(s string) string {
	return strings.ReplaceAll(strings.ReplaceAll(s, "~", "~0"), "/", "~1")
}

func jsonPatch(ops []map[string]any) client.Patch {
	raw, err := json.Marshal(ops)
	if err != nil {
		panic(fmt.Sprintf("marshal JSON patch: %v", err))
	}
	return client.RawPatch(types.JSONPatchType, raw)
}

// nodeAtRevision re-reads the planned Node and requires the exact revision
// the patch was built from, so the predicates checked here hold for the very
// object the patch tests.
func (r *Reconciler) nodeAtRevision(ctx context.Context, plan *v1alpha1.TalosMaintenancePlan, rv string) (*corev1.Node, error) {
	n, err := r.getPlannedNode(ctx, plan)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", errMaintenanceHalt, err)
	}
	if n.ResourceVersion != rv {
		return nil, fmt.Errorf("%w: node %s changed after the send was built", errSendStale, n.Name)
	}
	return n, nil
}

func (r *Reconciler) sameBootAtEdge(ctx context.Context, plan *v1alpha1.TalosMaintenancePlan) error {
	if _, err := r.checkSameBoot(ctx, plan); err != nil {
		if errors.Is(err, errMaintenanceHalt) {
			return err
		}
		return fmt.Errorf("%w: %w", errSendStale, err)
	}
	return nil
}

// cordonSend sets spec.unschedulable and the run's marker in one JSON Patch
// that tests the Node UID and the exact resourceVersion that was read. At the
// send edge it re-reads that revision: schedulable, unmarked, same boot,
// healthy kubelet.
func (r *Reconciler) cordonSend(plan *v1alpha1.TalosMaintenancePlan, n *corev1.Node, marker string) sendSpec {
	ops := []map[string]any{
		{"op": "test", "path": "/metadata/uid", "value": string(n.UID)},
		{"op": "test", "path": "/metadata/resourceVersion", "value": n.ResourceVersion},
		{"op": "add", "path": "/spec/unschedulable", "value": true},
	}
	if n.Annotations == nil {
		ops = append(ops, map[string]any{"op": "add", "path": "/metadata/annotations", "value": map[string]string{maintenanceMarker: marker}})
	} else {
		ops = append(ops, map[string]any{"op": "add", "path": "/metadata/annotations/" + jsonPointerEscape(maintenanceMarker), "value": marker})
	}
	name, uid, rv := n.Name, n.UID, n.ResourceVersion
	return sendSpec{
		action:   v1alpha1.TalosMaintenanceCordon,
		target:   v1alpha1.TalosMaintenanceTarget{Kind: "Node", Name: name, UID: uid},
		testedRV: rv,
		precheck: func(ctx context.Context) error {
			cur, err := r.nodeAtRevision(ctx, plan, rv)
			if err != nil {
				return err
			}
			if cur.Spec.Unschedulable || cur.Annotations[maintenanceMarker] != "" {
				return fmt.Errorf("node %s was cordoned outside the run", name)
			}
			return r.sameBootAtEdge(ctx, plan)
		},
		do: func(ctx context.Context, c client.Client) error {
			return c.Patch(ctx, &corev1.Node{ObjectMeta: metav1.ObjectMeta{Name: name}}, jsonPatch(ops))
		},
		confirm: func(ctx context.Context) (bool, error) {
			var got corev1.Node
			if err := r.reader().Get(ctx, types.NamespacedName{Name: name}, &got); err != nil {
				return false, err
			}
			return got.UID == uid && got.Spec.Unschedulable && got.Annotations[maintenanceMarker] == marker, nil
		},
	}
}

// uncordonSend reverses only the run's own cordon: it tests the UID, the
// exact resourceVersion, and the marker value. At the send edge it re-reads
// that revision: the run's marker, same boot, healthy kubelet.
func (r *Reconciler) uncordonSend(plan *v1alpha1.TalosMaintenancePlan, n *corev1.Node, marker string) sendSpec {
	ops := []map[string]any{
		{"op": "test", "path": "/metadata/uid", "value": string(n.UID)},
		{"op": "test", "path": "/metadata/resourceVersion", "value": n.ResourceVersion},
		{"op": "test", "path": "/metadata/annotations/" + jsonPointerEscape(maintenanceMarker), "value": marker},
		{"op": "replace", "path": "/spec/unschedulable", "value": false},
		{"op": "remove", "path": "/metadata/annotations/" + jsonPointerEscape(maintenanceMarker)},
	}
	name, uid, rv := n.Name, n.UID, n.ResourceVersion
	return sendSpec{
		action:   v1alpha1.TalosMaintenanceUncordon,
		target:   v1alpha1.TalosMaintenanceTarget{Kind: "Node", Name: name, UID: uid},
		testedRV: rv,
		precheck: func(ctx context.Context) error {
			cur, err := r.nodeAtRevision(ctx, plan, rv)
			if err != nil {
				return err
			}
			if !cur.Spec.Unschedulable || cur.Annotations[maintenanceMarker] != marker {
				return fmt.Errorf("%w: the run's cordon on node %s changed outside the run", errMaintenanceHalt, name)
			}
			return r.sameBootAtEdge(ctx, plan)
		},
		do: func(ctx context.Context, c client.Client) error {
			return c.Patch(ctx, &corev1.Node{ObjectMeta: metav1.ObjectMeta{Name: name}}, jsonPatch(ops))
		},
		confirm: func(ctx context.Context) (bool, error) {
			var got corev1.Node
			if err := r.reader().Get(ctx, types.NamespacedName{Name: name}, &got); err != nil {
				return false, err
			}
			_, marked := got.Annotations[maintenanceMarker]
			return got.UID == uid && !got.Spec.Unschedulable && !marked, nil
		},
	}
}

// evictSend evicts one pinned Pod with a UID precondition. At the send edge it
// re-reads the Pod and rechecks every eviction precondition. Observed needs
// the success response and the Pod UID gone.
func (r *Reconciler) evictSend(u *v1alpha1.TalosUpgrade, plan *v1alpha1.TalosMaintenancePlan, p v1alpha1.TalosMaintenancePinnedPod, pod *corev1.Pod, baseline []types.UID) sendSpec {
	name, ns, uid := pod.Name, pod.Namespace, pod.UID
	grace := int64(30)
	if pod.Spec.TerminationGracePeriodSeconds != nil {
		grace = *pod.Spec.TerminationGracePeriodSeconds
	}
	return sendSpec{
		action:   v1alpha1.TalosMaintenanceEvict,
		target:   v1alpha1.TalosMaintenanceTarget{Kind: "Pod", Namespace: ns, Name: name, UID: uid},
		baseline: baseline,
		precheck: func(ctx context.Context) error {
			cur, gone, err := r.getPinnedPod(ctx, p)
			if err != nil {
				return err
			}
			if gone {
				return fmt.Errorf("%w: pinned Pod %s/%s is already gone", errSendStale, ns, name)
			}
			if !cur.DeletionTimestamp.IsZero() {
				return fmt.Errorf("%w: pinned Pod %s/%s is already terminating", errSendStale, ns, name)
			}
			var live v1alpha1.TalosUpgrade
			if err := r.reader().Get(ctx, client.ObjectKeyFromObject(u), &live); err != nil {
				return err
			}
			if err := r.evictionReady(ctx, &live, plan, p, cur); err != nil {
				return err
			}
			// The journaled baseline must still be the owner's exact Pod set
			// here, after the claim and right before Sending, and the owner
			// must be settled: no rollout or scale in progress. A Pod that
			// appears from here to the eviction request is the remaining
			// snapshot race; the owner-settled check bounds it to controller
			// actions the eviction itself causes.
			now, err := r.replacementBaseline(ctx, p)
			if err != nil {
				return err
			}
			if !slices.Equal(now, baseline) {
				return fmt.Errorf("%w: %s %s/%s Pods changed since the replacement baseline", errSendStale, p.OwnerKind, p.Namespace, p.OwnerName)
			}
			if err := r.checkOwnerAvailable(ctx, p); err != nil {
				return fmt.Errorf("%w: owner not settled: %w", errSendStale, err)
			}
			return nil
		},
		do: func(ctx context.Context, c client.Client) error {
			ev := &policyv1.Eviction{
				ObjectMeta:    metav1.ObjectMeta{Name: name, Namespace: ns},
				DeleteOptions: &metav1.DeleteOptions{Preconditions: &metav1.Preconditions{UID: &uid}},
			}
			return c.SubResource("eviction").Create(ctx, &corev1.Pod{ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: ns}}, ev)
		},
		confirm: func(ctx context.Context) (bool, error) {
			deadline := time.Now().Add(time.Duration(grace)*time.Second + evictionConfirmSlack)
			for {
				var got corev1.Pod
				err := r.reader().Get(ctx, types.NamespacedName{Namespace: ns, Name: name}, &got)
				if apierrors.IsNotFound(err) || err == nil && got.UID != uid {
					return true, nil
				}
				if err != nil {
					return false, err
				}
				if time.Now().After(deadline) {
					return false, nil
				}
				select {
				case <-ctx.Done():
					return false, ctx.Err()
				case <-time.After(r.pollInterval()):
				}
			}
		},
	}
}

// getPinnedPod reads a pinned Pod uncached. gone is true when the pinned UID
// no longer exists.
func (r *Reconciler) getPinnedPod(ctx context.Context, p v1alpha1.TalosMaintenancePinnedPod) (*corev1.Pod, bool, error) {
	var pod corev1.Pod
	if err := r.reader().Get(ctx, podKey(p), &pod); err != nil {
		if apierrors.IsNotFound(err) {
			return nil, true, nil
		}
		return nil, false, fmt.Errorf("read pinned Pod %s/%s: %w", p.Namespace, p.Name, err)
	}
	if pod.UID != p.UID {
		return nil, true, nil
	}
	return &pod, false, nil
}
