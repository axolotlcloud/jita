package upgrade

import (
	"context"
	"errors"
	"reflect"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	coordinationv1 "k8s.io/api/coordination/v1"
	policyv1 "k8s.io/api/policy/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/apimachinery/pkg/util/intstr"
	"k8s.io/utils/ptr"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"

	"github.com/axolotlcloud/jita/api/v1alpha1"
	"github.com/axolotlcloud/jita/pkg/maintenance"
	"github.com/axolotlcloud/jita/pkg/provider/talos"
)

// TestMaintenanceLifecycleEnvtest covers the claim, send-edge, flag, and
// release-transaction transitions on top of the rehearsal scenarios.
func TestMaintenanceLifecycleEnvtest(t *testing.T) {
	ctx, admin, cfg, scheme := startMaintEnv(t)
	setMaintClients(t, ctx, cfg, scheme)
	succeeded := func(u *v1alpha1.TalosUpgrade) bool { return u.Status.Phase == v1alpha1.TalosUpgradePhaseSucceeded }

	t.Run("a claim whose response is lost is found and the run continues", func(t *testing.T) {
		s := newScenario(t, ctx, admin, "claimlost")
		r := s.reconciler()
		s.leaseC.loseClaim = true
		s.propose(r)
		s.approve()
		s.runUntil(r, "completion", succeeded)
		if run := maintenanceRun(s.tu); run.Epoch != 1 || run.LeaseReleasedAt == nil {
			t.Fatalf("run = %+v", run)
		}
	})

	t.Run("a claim that may still be in flight is fenced and the run ends in one write", func(t *testing.T) {
		s := newScenario(t, ctx, admin, "claimdrop")
		r := s.reconciler()
		s.leaseC.dropClaim = true
		// Crash between the fence write and the status write that ends the run.
		crashed := false
		r.retireCut = func(stage string) error {
			if stage == "fenced" && !crashed {
				crashed = true
				return errors.New("crash")
			}
			return nil
		}
		s.propose(r)
		s.approve()
		for i := 0; i < 20 && !crashed; i++ {
			s.heartbeat()
			_, _ = r.Reconcile(ctx, ctrl.Request{NamespacedName: client.ObjectKeyFromObject(s.tu)})
		}
		if !crashed {
			t.Fatal("never reached the fenced cut")
		}
		s.runUntil(r, "terminal", func(u *v1alpha1.TalosUpgrade) bool { return u.Status.Phase.IsTerminal() })
		run := maintenanceRun(s.tu)
		if s.tu.Status.Phase != v1alpha1.TalosUpgradePhaseFailed || run == nil || run.ClaimAbandoned == nil ||
			run.ClaimAbandoned.Outcome != v1alpha1.TalosMaintenanceClaimFenced || run.CompletedAt == nil ||
			run.State != v1alpha1.TalosMaintenanceCompleted || len(s.tu.Finalizers) != 0 {
			t.Fatalf("phase=%s run=%+v finalizers=%v", s.tu.Status.Phase, run, s.tu.Finalizers)
		}
		l := s.leaseObj()
		if l.Annotations[maintenance.AnnotationFence] == "" || run.ClaimAbandoned.LeaseResourceVersion == run.ClaimLeaseResourceVersion {
			t.Fatalf("the in-flight claim was not fenced: fence=%q abandoned=%+v", l.Annotations[maintenance.AnnotationFence], run.ClaimAbandoned)
		}
		// The delayed claim arrives after the run ended: it cannot commit.
		if err := s.prov.Update(ctx, s.leaseC.dropped); !apierrors.IsConflict(err) {
			t.Fatalf("the delayed claim after the fence: %v", err)
		}
		if _, held := holderOf(s.leaseObj()); held {
			t.Fatal("the dropped run left an orphan holder")
		}
		if n := s.node(); n.Spec.Unschedulable {
			t.Fatal("a dropped run cordoned the node")
		}
		// The ended run never arms again.
		rv := s.leaseObj().ResourceVersion
		for range 3 {
			s.reconcile(r)
		}
		if s.leaseObj().ResourceVersion != rv {
			t.Fatal("an ended run wrote the Lease again")
		}

		// On real storage, a second fence of the same holder and epoch still
		// moves the revision although the Lease carries the first fence.
		ref := leaseRef(run.Lease)
		for range 2 {
			before := s.leaseObj().ResourceVersion
			got, err := maintenance.Fence(ctx, s.prov, s.prov, ref, before, s.tu.UID, run.Epoch)
			if err != nil || got == before || got != s.leaseObj().ResourceVersion {
				t.Fatalf("repeat fence: rv %s -> %s, err %v", before, got, err)
			}
		}
	})

	t.Run("a closed window refuses to arm without any Lease write", func(t *testing.T) {
		s := newScenario(t, ctx, admin, "closedwin")
		r := s.reconciler()
		s.propose(r)
		l := s.leaseObj()
		delete(l.Annotations, maintenance.AnnotationWindow)
		if err := admin.Update(ctx, l); err != nil {
			t.Fatal(err)
		}
		rv := s.leaseObj().ResourceVersion
		s.approve()
		s.runUntil(r, "terminal", func(u *v1alpha1.TalosUpgrade) bool { return u.Status.Phase.IsTerminal() })
		if s.tu.Status.Phase != v1alpha1.TalosUpgradePhaseFailed || maintenanceRun(s.tu) != nil || len(s.tu.Finalizers) != 0 ||
			!strings.Contains(s.tu.Status.Message, "window is closed") {
			t.Fatalf("phase=%s run=%+v finalizers=%v message=%q", s.tu.Status.Phase, maintenanceRun(s.tu), s.tu.Finalizers, s.tu.Status.Message)
		}
		if s.leaseObj().ResourceVersion != rv {
			t.Fatal("a closed window still got a Lease write")
		}
	})

	revoke := func(s *scenario, _ *Reconciler) { s.verifier.revoked.Store(true) }
	expire := func(_ *scenario, r *Reconciler) {
		later := time.Now().Add(time.Hour)
		r.Clock = func() time.Time { return later }
	}
	for _, tc := range []struct {
		name   string
		cut    string
		inject func(s *scenario, r *Reconciler)
		want   string
	}{
		{"revocation", "journaled", revoke, "authorization recheck"},
		{"plan expiry", "journaled", expire, "expires before the claim"},
		{"window revision drift", "journaled", func(s *scenario, _ *Reconciler) {
			l := s.leaseObj()
			l.Annotations["example.com/touched"] = "yes"
			if err := admin.Update(ctx, l); err != nil {
				s.t.Fatal(err)
			}
		}, "refused"},
		{"revocation after the probes", "probed", revoke, "authorization recheck"},
		{"plan expiry after the probes", "probed", expire, "expires before the claim"},
		{"real expiry at submission", "submit", func(s *scenario, r *Reconciler) {
			s.expireAndRevoke(r, s.ar.Name, s.tu)
		}, "cancelled before it was sent"},
	} {
		t.Run("a claim known not to be submitted settles without a fence: "+tc.name, func(t *testing.T) {
			s := newScenario(t, ctx, admin, "nosub-"+strings.ReplaceAll(tc.name, " ", ""))
			r := s.reconciler()
			s.propose(r)
			s.approve()
			var rv string
			r.retireCut = func(stage string) error {
				if stage == tc.cut {
					tc.inject(s, r)
					rv = s.leaseObj().ResourceVersion
				}
				return nil
			}
			s.runUntil(r, "terminal", func(u *v1alpha1.TalosUpgrade) bool { return u.Status.Phase.IsTerminal() })
			run := maintenanceRun(s.tu)
			if run == nil || run.ClaimAbandoned == nil || run.ClaimAbandoned.Outcome != v1alpha1.TalosMaintenanceClaimNotSubmitted ||
				!strings.Contains(run.ClaimAbandoned.Reason, tc.want) || len(s.tu.Finalizers) != 0 {
				t.Fatalf("run=%+v finalizers=%v", run, s.tu.Finalizers)
			}
			l := s.leaseObj()
			if l.ResourceVersion != rv || l.Annotations[maintenance.AnnotationFence] != "" {
				t.Fatalf("a claim known not to be submitted wrote the Lease: rv %s -> %s, fence %q", rv, l.ResourceVersion, l.Annotations[maintenance.AnnotationFence])
			}
			if _, held := holderOf(l); held {
				t.Fatal("Lease held")
			}
		})
	}

	t.Run("deletion after the probes settles the claim without a Lease write", func(t *testing.T) {
		s := newScenario(t, ctx, admin, "nosub-delete")
		r := s.reconciler()
		s.propose(r)
		s.approve()
		var rv string
		r.retireCut = func(stage string) error {
			if stage == "probed" && rv == "" {
				rv = s.leaseObj().ResourceVersion
				if err := admin.Delete(ctx, s.tu.DeepCopy()); err != nil {
					t.Fatal(err)
				}
			}
			return nil
		}
		for range 5 {
			s.heartbeat()
			_, _ = r.Reconcile(ctx, ctrl.Request{NamespacedName: client.ObjectKeyFromObject(s.tu)})
		}
		if rv == "" {
			t.Fatal("never reached the probed cut")
		}
		var gone v1alpha1.TalosUpgrade
		if err := admin.Get(ctx, client.ObjectKeyFromObject(s.tu), &gone); !apierrors.IsNotFound(err) {
			t.Fatalf("deleting TalosUpgrade: %v run=%+v", err, maintenanceRun(&gone))
		}
		if l := s.leaseObj(); l.ResourceVersion != rv {
			t.Fatal("a deleting TalosUpgrade claimed or fenced the Lease")
		}
	})

	t.Run("an eviction's baseline is rechecked right before Sending", func(t *testing.T) {
		s := newScenario(t, ctx, admin, "baseline")
		r := s.reconciler()
		s.propose(r)
		s.approve()
		var added types.UID
		r.sendHook = func(stage string, a v1alpha1.TalosMaintenanceAction) error {
			if stage == "recheck" && a == v1alpha1.TalosMaintenanceEvict && added == "" {
				// A new replica of the owner appears after the baseline was
				// journaled and before the send.
				added = s.pod("web-x", s.survivor, s.rsOwner, nil).UID
			}
			return nil
		}
		s.runUntil(r, "completion", succeeded)
		ev := s.intents(v1alpha1.TalosMaintenanceEvict)
		if len(ev) != 2 || ev[0].State != v1alpha1.TalosIntentNotSent || !strings.Contains(ev[0].Message, "changed since the replacement baseline") ||
			ev[1].State != v1alpha1.TalosIntentObserved || !slices.Contains(ev[1].BaselinePods, added) || slices.Contains(ev[0].BaselinePods, added) {
			t.Fatalf("eviction intents = %+v", ev)
		}
	})

	t.Run("an acknowledged receipt needs no Lease after the release is durable", func(t *testing.T) {
		s := newScenario(t, ctx, admin, "ackgone")
		r := s.reconciler()
		crashed := false
		r.retireCut = func(stage string) error {
			if stage == "acked" && !crashed {
				crashed = true
				return errors.New("crash")
			}
			return nil
		}
		s.propose(r)
		s.approve()
		for i := 0; i < 60 && !crashed; i++ {
			s.heartbeat()
			_, _ = r.Reconcile(ctx, ctrl.Request{NamespacedName: client.ObjectKeyFromObject(s.tu)})
		}
		if !crashed {
			t.Fatal("never reached the acked cut")
		}
		// Free and without receipts, the Lease may now be deleted.
		if err := admin.Delete(ctx, s.leaseObj()); err != nil {
			t.Fatalf("delete the released Lease: %v", err)
		}
		s.runUntil(s.reconciler(), "completion", func(u *v1alpha1.TalosUpgrade) bool { return succeeded(u) && len(u.Finalizers) == 0 })
	})

	t.Run("an unenforced policy refuses a send and a release", func(t *testing.T) {
		s := newScenario(t, ctx, admin, "unenforced")
		r := s.reconciler()
		hc := &hookClient{Client: s.leaseC}
		r.Client = hc
		s.propose(r)
		s.approve()
		s.runUntil(r, "drain step", stepIs(talos.StepDrain))
		hc.allowDryRun.Store(true)
		for range 3 {
			s.reconcile(r)
		}
		s.refresh()
		ev := s.intents(v1alpha1.TalosMaintenanceEvict)
		if len(ev) == 0 || ev[0].State != v1alpha1.TalosIntentNotSent || !strings.Contains(ev[0].Message, "not enforced") {
			t.Fatalf("eviction intents = %+v", ev)
		}
		if !s.podExists(s.app, "web-a") {
			t.Fatal("the eviction was sent under an unenforced policy")
		}

		s2 := newScenario(t, ctx, admin, "unenforced2")
		r2 := s2.reconciler()
		hc2 := &hookClient{Client: s2.leaseC}
		r2.Client = hc2
		r2.retireCut = func(stage string) error {
			if stage == "epoch-retired" {
				hc2.allowDryRun.Store(true)
			}
			return nil
		}
		s2.propose(r2)
		s2.approve()
		s2.runUntil(r2, "epoch retired", func(u *v1alpha1.TalosUpgrade) bool {
			run := maintenanceRun(u)
			return run != nil && run.EpochRetiredAt != nil
		})
		for range 3 {
			s2.reconcile(r2)
		}
		s2.refresh()
		if _, held := holderOf(s2.leaseObj()); !held || maintenanceRun(s2.tu).LeaseReleasedAt != nil {
			t.Fatal("the Lease was released under an unenforced policy")
		}
		hc2.allowDryRun.Store(false)
		s2.runUntil(r2, "completion", succeeded)
	})

	t.Run("retirement waits with writes disabled and resumes", func(t *testing.T) {
		s := newScenario(t, ctx, admin, "flagretire")
		r := s.reconciler()
		crashed := false
		r.retireCut = func(stage string) error {
			if stage == "epoch-retired" && !crashed {
				crashed = true
				return errors.New("crash")
			}
			return nil
		}
		s.propose(r)
		s.approve()
		for i := 0; i < 60 && !crashed; i++ {
			s.heartbeat()
			_, _ = r.Reconcile(ctx, ctrl.Request{NamespacedName: client.ObjectKeyFromObject(s.tu)})
		}
		off := s.reconciler()
		off.MaintenanceWrites = false
		for range 3 {
			s.reconcile(off)
		}
		s.refresh()
		if _, held := holderOf(s.leaseObj()); !held || maintenanceRun(s.tu).LeaseReleasedAt != nil {
			t.Fatal("retirement wrote the Lease with writes disabled")
		}
		if !strings.Contains(maintenanceRun(s.tu).Message, "--talos-maintenance-writes") {
			t.Errorf("message = %q", maintenanceRun(s.tu).Message)
		}
		s.runUntil(s.reconciler(), "completion", succeeded)
	})

	t.Run("a completed run's finalizer waits for the write flag", func(t *testing.T) {
		s := newScenario(t, ctx, admin, "flagfinal")
		r := s.reconciler()
		crashed := false
		r.retireCut = func(stage string) error {
			if stage == "completed" && !crashed {
				crashed = true
				return errors.New("crash")
			}
			return nil
		}
		s.propose(r)
		s.approve()
		for i := 0; i < 60 && !crashed; i++ {
			s.heartbeat()
			_, _ = r.Reconcile(ctx, ctrl.Request{NamespacedName: client.ObjectKeyFromObject(s.tu)})
		}
		if !crashed {
			t.Fatal("never reached the completed cut")
		}
		off := s.reconciler()
		off.MaintenanceWrites = false
		for range 3 {
			s.reconcile(off)
		}
		s.refresh()
		if maintenanceRun(s.tu).CompletedAt == nil || len(s.tu.Finalizers) == 0 {
			t.Fatalf("finalizer removed with writes disabled: run=%+v finalizers=%v", maintenanceRun(s.tu), s.tu.Finalizers)
		}
		s.runUntil(s.reconciler(), "finalizer removal", func(u *v1alpha1.TalosUpgrade) bool { return len(u.Finalizers) == 0 })
	})

	t.Run("the send edge rechecks every predicate after the claim", func(t *testing.T) {
		// A namespace-wide budget ({} selector) appears between the pre-journal
		// checks and the send: the eviction is refused and the run held.
		s := newScenario(t, ctx, admin, "edgepdb")
		r := s.reconciler()
		s.propose(r)
		s.approve()
		s.runUntil(r, "drain step", stepIs(talos.StepDrain))
		var once atomic.Bool
		r.sendHook = func(stage string, a v1alpha1.TalosMaintenanceAction) error {
			if stage == "recheck" && a == v1alpha1.TalosMaintenanceEvict && once.CompareAndSwap(false, true) {
				pdb := &policyv1.PodDisruptionBudget{
					ObjectMeta: metav1.ObjectMeta{Name: "everything", Namespace: s.app},
					Spec:       policyv1.PodDisruptionBudgetSpec{MaxUnavailable: ptr.To(intstr.FromInt32(1)), Selector: &metav1.LabelSelector{}},
				}
				return admin.Create(ctx, pdb)
			}
			return nil
		}
		s.runUntil(r, "HeldDirty", func(u *v1alpha1.TalosUpgrade) bool { return runState(u) == v1alpha1.TalosMaintenanceHeldDirty })
		if ev := s.intents(v1alpha1.TalosMaintenanceEvict); len(ev) != 1 || ev[0].State != v1alpha1.TalosIntentNotSent {
			t.Fatalf("eviction intents = %+v", ev)
		}
		if !s.podExists(s.app, "web-a") {
			t.Fatal("web-a was evicted under an unplanned budget")
		}

		// The boot ID changes after the safe-to-uncordon check: the uncordon
		// is refused at its send edge.
		b := newScenario(t, ctx, admin, "edgeboot")
		rb := b.reconciler()
		b.propose(rb)
		b.approve()
		b.runUntil(rb, "uncordon step", stepIs(talos.StepUncordon))
		rb.sendHook = func(stage string, a v1alpha1.TalosMaintenanceAction) error {
			if stage == "recheck" && a == v1alpha1.TalosMaintenanceUncordon {
				n := b.node()
				n.Status.NodeInfo.BootID = "rebooted"
				return admin.Status().Update(ctx, n)
			}
			return nil
		}
		b.runUntil(rb, "HeldDirty", func(u *v1alpha1.TalosUpgrade) bool { return runState(u) == v1alpha1.TalosMaintenanceHeldDirty })
		if n := b.node(); !n.Spec.Unschedulable {
			t.Fatal("the node was uncordoned on a changed boot")
		}
	})

	t.Run("a stale Sending transition abandons the claim and retries", func(t *testing.T) {
		s := newScenario(t, ctx, admin, "stalecas")
		r := s.reconciler()
		s.propose(r)
		s.approve()
		var once atomic.Bool
		r.sendHook = func(stage string, a v1alpha1.TalosMaintenanceAction) error {
			if stage == "before-sending" && a == v1alpha1.TalosMaintenanceCordon && once.CompareAndSwap(false, true) {
				var live v1alpha1.TalosUpgrade
				if err := admin.Get(ctx, client.ObjectKeyFromObject(s.tu), &live); err != nil {
					return err
				}
				live.Status.Message = "touched between the recheck and the send"
				return s.prov.Status().Update(ctx, &live)
			}
			return nil
		}
		s.runUntil(r, "completion", succeeded)
		cord := s.intents(v1alpha1.TalosMaintenanceCordon)
		if len(cord) != 2 || cord[0].State != v1alpha1.TalosIntentNotSent || cord[1].State != v1alpha1.TalosIntentObserved {
			t.Fatalf("cordon intents = %+v", cord)
		}
	})

	t.Run("revocation cancels an eviction that was already authorized", func(t *testing.T) {
		s := newScenario(t, ctx, admin, "revokesend")
		r := s.reconciler()
		s.propose(r)
		s.approve()
		s.runUntil(r, "drain step", stepIs(talos.StepDrain))
		s.writer.beforeEvict = func() { r.CancelActiveOnly(s.tu.UID, s.tu.Status.AccessRequestUID) }
		s.runUntil(r, "HeldUnknown", func(u *v1alpha1.TalosUpgrade) bool { return runState(u) == v1alpha1.TalosMaintenanceHeldUnknown })
		if !s.podExists(s.app, "web-a") {
			t.Fatal("the cancelled eviction still evicted web-a")
		}
	})

	t.Run("a known-unsent abort uncordons, recovers, and retires", func(t *testing.T) {
		s := newScenario(t, ctx, admin, "abort")
		r := s.reconciler()
		s.propose(r)
		s.approve()
		s.runUntil(r, "drain step", stepIs(talos.StepDrain))
		var once atomic.Bool
		r.sendHook = func(stage string, a v1alpha1.TalosMaintenanceAction) error {
			if stage == "recheck" && a == v1alpha1.TalosMaintenanceEvict && once.CompareAndSwap(false, true) {
				return errors.New("injected refusal")
			}
			return nil
		}
		s.runUntil(r, "retired", func(u *v1alpha1.TalosUpgrade) bool { return maintenanceRun(u).CompletedAt != nil })
		if s.tu.Status.Phase != v1alpha1.TalosUpgradePhaseFailed {
			t.Errorf("phase = %s", s.tu.Status.Phase)
		}
		if n := s.node(); n.Spec.Unschedulable || n.Annotations[maintenanceMarker] != "" {
			t.Fatal("abort left the node cordoned")
		}
		if !s.podExists(s.app, "web-a") {
			t.Fatal("abort evicted web-a")
		}
		if _, held := holderOf(s.leaseObj()); held {
			t.Fatal("abort kept the Lease")
		}
		found := false
		for _, c := range s.gate.seen {
			found = found || c == talos.CheckpointRecovery
		}
		if !found {
			t.Error("abort never asked for the recovery checkpoint")
		}
	})

	t.Run("each supervised checkpoint refuses", func(t *testing.T) {
		s := newScenario(t, ctx, admin, "finalgate")
		r := s.reconciler()
		s.gate.setRefuse(talos.CheckpointFinal, true)
		s.propose(r)
		s.approve()
		s.runUntil(r, "restored step", stepIs(talos.StepRestored))
		for range 3 {
			s.reconcile(r)
		}
		s.refresh()
		if maintenanceRun(s.tu).Step != talos.StepRestored || !strings.Contains(maintenanceRun(s.tu).Message, "not defined and validated") {
			t.Fatalf("final gate: %+v", maintenanceRun(s.tu))
		}
		if _, held := holderOf(s.leaseObj()); !held {
			t.Fatal("a refused final checkpoint released the Lease")
		}

		q := newScenario(t, ctx, admin, "recoverygate")
		rq := q.reconciler()
		q.gate.setRefuse(talos.CheckpointRecovery, true)
		q.propose(rq)
		q.approve()
		q.runUntil(rq, "drain step", stepIs(talos.StepDrain))
		var once atomic.Bool
		rq.sendHook = func(stage string, a v1alpha1.TalosMaintenanceAction) error {
			if stage == "recheck" && a == v1alpha1.TalosMaintenanceEvict && once.CompareAndSwap(false, true) {
				return errors.New("injected refusal")
			}
			return nil
		}
		for range 12 {
			q.reconcile(rq)
		}
		q.refresh()
		if run := maintenanceRun(q.tu); run.CompletedAt != nil || run.Step != talos.StepAbort {
			t.Fatalf("recovery gate: %+v", run)
		}
	})

	t.Run("checks fail closed on storage, heartbeat, and budget identity", func(t *testing.T) {
		s := newScenario(t, ctx, admin, "osdflag")
		r := s.reconciler()
		s.propose(r)
		s.approve()
		s.runUntil(r, "drain step", stepIs(talos.StepDrain))
		s.storage.set(func(sn *StorageSnapshot) { sn.OSDs[0].Flags = []string{"noout"} })
		s.runUntil(r, "HeldDirty", func(u *v1alpha1.TalosUpgrade) bool { return runState(u) == v1alpha1.TalosMaintenanceHeldDirty })

		w := newScenario(t, ctx, admin, "highwater")
		rw := w.reconciler()
		w.propose(rw)
		w.storage.set(func(sn *StorageSnapshot) { sn.OSDMapEpoch = 140 })
		w.approve()
		w.runUntil(rw, "drain step", stepIs(talos.StepDrain))
		w.storage.set(func(sn *StorageSnapshot) { sn.OSDMapEpoch = 120 })
		w.runUntil(rw, "HeldDirty", func(u *v1alpha1.TalosUpgrade) bool { return runState(u) == v1alpha1.TalosMaintenanceHeldDirty })
		if !strings.Contains(strings.Join(maintenanceRun(w.tu).Dirty, ";"), "high-water") {
			t.Errorf("dirty = %v", maintenanceRun(w.tu).Dirty)
		}

		h := newScenario(t, ctx, admin, "heartbeat")
		var nl coordinationv1.Lease
		if err := admin.Get(ctx, types.NamespacedName{Namespace: nodeLeaseNamespace, Name: h.target}, &nl); err != nil {
			t.Fatal(err)
		}
		nl.OwnerReferences = nil
		if err := admin.Update(ctx, &nl); err != nil {
			t.Fatal(err)
		}
		rh := h.reconciler()
		h.propose(rh)
		h.approve()
		h.runUntil(rh, "terminal", func(u *v1alpha1.TalosUpgrade) bool { return u.Status.Phase.IsTerminal() })
		if !strings.Contains(h.tu.Status.Message, "not held by that Node") || maintenanceRun(h.tu) != nil {
			t.Fatalf("heartbeat identity: %q", h.tu.Status.Message)
		}

		p := newScenario(t, ctx, admin, "overlap")
		extra := &policyv1.PodDisruptionBudget{
			ObjectMeta: metav1.ObjectMeta{Name: "all", Namespace: p.app},
			Spec:       policyv1.PodDisruptionBudgetSpec{MaxUnavailable: ptr.To(intstr.FromInt32(1)), Selector: &metav1.LabelSelector{}},
		}
		if err := admin.Create(ctx, extra); err != nil {
			t.Fatal(err)
		}
		rp := p.reconciler()
		p.propose(rp)
		plan := maintenancePlan(p.tu)
		if len(plan.Pinned) != 0 {
			t.Fatalf("a Pod under two budgets (one with {} selector) was pinned: %+v", plan.Pinned)
		}
		reason := ""
		for _, x := range plan.Retained {
			if x.Name == "web-a" {
				reason = x.Reason
			}
		}
		if reason != retainOverlappingPDBs {
			t.Fatalf("web-a retained as %q", reason)
		}
	})

	t.Run("ClearMaintenanceLease resumes its release from every cut", func(t *testing.T) {
		ensureCatalog(t, ctx, admin, clearLeaseGrant(t, map[string]string{"w1": "10.0.0.1:50000"}))
		for _, stage := range []string{"authorized", "released", "recorded", "completed", "lost-release", "successor"} {
			name := "cf-" + stage
			s := newScenario(t, ctx, admin, name)
			r := s.reconciler()
			s.propose(r)
			s.approve()
			s.writer.losePatch.Store(true)
			s.runUntil(r, "HeldUnknown", func(u *v1alpha1.TalosUpgrade) bool { return runState(u) == v1alpha1.TalosMaintenanceHeldUnknown })
			n := s.node()
			n.Spec.Unschedulable = false
			delete(n.Annotations, maintenanceMarker)
			if err := admin.Update(ctx, n); err != nil {
				t.Fatal(err)
			}
			cf := s.clearFence(r)
			if b := cf.Status.ClearFence.Maintenance.Blockers; len(b) != 0 {
				t.Fatalf("%s: blockers %v", stage, b)
			}
			s.grantClearFence(cf)
			epoch := maintenanceRun(s.tu).Epoch
			crashed := false
			cutAt := stage
			switch stage {
			case "lost-release":
				s.leaseC.loseRelease = true
				cutAt = ""
			case "successor":
				cutAt = "released"
			}
			r.retireCut = func(got string) error {
				if got == cutAt && !crashed {
					crashed = true
					return errors.New("crash")
				}
				return nil
			}
			for i := 0; i < 3 && !crashed; i++ {
				s.heartbeat()
				_, _ = r.Reconcile(ctx, ctrl.Request{NamespacedName: client.ObjectKeyFromObject(cf)})
			}
			if cutAt != "" && !crashed {
				t.Fatalf("%s: never reached the cut", stage)
			}
			if stage == "successor" {
				l := s.leaseObj()
				l.Annotations[maintenance.AnnotationWindow] = maintenance.WindowOpen
				if err := admin.Update(ctx, l); err != nil {
					t.Fatal(err)
				}
				if _, err := maintenance.Claim(ctx, s.prov, s.leaseObj(), maintenance.Holder{UpgradeUID: "successor", Upgrade: "x/s", Incarnation: "s"}, time.Now()); err != nil {
					t.Fatalf("successor claim: %v", err)
				}
			}
			// The request's approval ends; the target's own reconcile, in a new
			// process, finishes the authorized release from Lease proof, and
			// keeps its finalizer until the request records the completion.
			s.verifier.revoked.Store(true)
			resumed := s.reconciler()
			s.runUntil(resumed, "completion after "+stage, func(u *v1alpha1.TalosUpgrade) bool {
				return maintenanceRun(u).CompletedAt != nil
			})
			if err := admin.Get(ctx, client.ObjectKeyFromObject(cf), cf); err != nil {
				t.Fatal(err)
			}
			if rec := leaseClearRecord(cf); (rec == nil || rec.CompletedAt == nil) && len(s.tu.Finalizers) == 0 {
				t.Fatalf("%s: the target dropped its finalizer before the request recorded the release", stage)
			}
			s.reconcileNamed(resumed, cf.Name)
			if err := admin.Get(ctx, client.ObjectKeyFromObject(cf), cf); err != nil {
				t.Fatal(err)
			}
			rec := leaseClearRecord(cf)
			if cf.Status.Phase != v1alpha1.TalosUpgradePhaseSucceeded || rec == nil || rec.CompletedAt == nil ||
				rec.TargetUpgradeUID != s.tu.UID || rec.Epoch != epoch {
				t.Fatalf("%s: request phase=%s message=%q record=%+v", stage, cf.Status.Phase, cf.Status.Message, rec)
			}
			s.runUntil(resumed, "finalizer removal after "+stage, func(u *v1alpha1.TalosUpgrade) bool { return len(u.Finalizers) == 0 })
			run := maintenanceRun(s.tu)
			if a := run.ReleaseAuthorized; a == nil || a.PlanDigest != cf.Status.ApprovedPlanDigest || a.EvidenceDigest == "" ||
				a.EvidenceDigest != rec.EvidenceDigest || a.JournalResourceVersion == "" {
				t.Fatalf("%s: authorization %+v does not bind the approved digest and evidence", stage, a)
			}
			if run.LeaseReleasedAt == nil || run.ReleaseAuthorized == nil || s.tu.Status.FenceCleared == nil || len(run.Dirty) == 0 {
				t.Fatalf("%s: run = %+v fenceCleared=%v", stage, run, s.tu.Status.FenceCleared)
			}
			l := s.leaseObj()
			h, held := holderOf(l)
			if stage == "successor" {
				if !held || h.UpgradeUID != "successor" || h.Epoch != epoch+1 {
					t.Fatalf("%s: successor disturbed: %+v held=%v", stage, h, held)
				}
			} else if held {
				t.Fatalf("%s: Lease still held by %+v", stage, h)
			}
			if _, ok := l.Annotations[maintenance.AnnotationReceiptPrefix+string(s.tu.UID)]; ok {
				t.Errorf("%s: receipt was not acknowledged", stage)
			}
		}
	})

	heldForClear := func(t *testing.T, name string) (*scenario, *Reconciler, *v1alpha1.TalosUpgrade) {
		ensureCatalog(t, ctx, admin, clearLeaseGrant(t, map[string]string{"w1": "10.0.0.1:50000"}))
		s := newScenario(t, ctx, admin, name)
		r := s.reconciler()
		s.propose(r)
		s.approve()
		s.writer.losePatch.Store(true)
		s.runUntil(r, "HeldUnknown", func(u *v1alpha1.TalosUpgrade) bool { return runState(u) == v1alpha1.TalosMaintenanceHeldUnknown })
		n := s.node()
		n.Spec.Unschedulable = false
		delete(n.Annotations, maintenanceMarker)
		if err := admin.Update(ctx, n); err != nil {
			t.Fatal(err)
		}
		cf := s.clearFence(r)
		s.grantClearFence(cf)
		return s, r, cf
	}

	t.Run("a target change between verification and commit is re-verified from fresh evidence", func(t *testing.T) {
		s, r, cf := heldForClear(t, "cfstale")
		// A status write that leaves the evidence unchanged makes the one-shot
		// commit conflict; the next reconcile re-verifies and commits on the
		// new revision.
		touched := false
		r.retireCut = func(stage string) error {
			if stage == "authorize-submit" && !touched {
				touched = true
				s.refresh()
				s.tu.Status.Message = "touched"
				if err := s.prov.Status().Update(ctx, s.tu); err != nil {
					t.Fatal(err)
				}
			}
			return nil
		}
		s.heartbeat()
		_, _ = r.Reconcile(ctx, ctrl.Request{NamespacedName: client.ObjectKeyFromObject(cf)})
		s.refresh()
		if maintenanceRun(s.tu).ReleaseAuthorized != nil {
			t.Fatal("the commit landed on a revision the evidence was not verified against")
		}
		touchedRV := s.tu.ResourceVersion
		s.reconcileNamed(r, cf.Name)
		s.refresh()
		a := maintenanceRun(s.tu).ReleaseAuthorized
		if a == nil || a.JournalResourceVersion != touchedRV {
			t.Fatalf("authorization = %+v, want it on revision %s", a, touchedRV)
		}

		// A change to the evidence itself is never committed.
		s2, r2, cf2 := heldForClear(t, "cfchanged")
		changed := false
		r2.retireCut = func(stage string) error {
			if stage == "before-authorize" && !changed {
				changed = true
				s2.refresh()
				run := maintenanceRun(s2.tu)
				run.Dirty = append(run.Dirty, "HeldDirty: a late observation")
				if err := s2.prov.Status().Update(ctx, s2.tu); err != nil {
					t.Fatal(err)
				}
			}
			return nil
		}
		s2.reconcileNamed(r2, cf2.Name)
		s2.refresh()
		if maintenanceRun(s2.tu).ReleaseAuthorized != nil {
			t.Fatal("a release was committed on changed evidence")
		}
		if err := admin.Get(ctx, client.ObjectKeyFromObject(cf2), cf2); err != nil {
			t.Fatal(err)
		}
		if cf2.Status.Phase != v1alpha1.TalosUpgradePhaseFailed || !strings.Contains(cf2.Status.Message, "evidence changed") {
			t.Fatalf("request phase=%s message=%q", cf2.Status.Phase, cf2.Status.Message)
		}
	})

	t.Run("a committed release keeps its record through target deletion", func(t *testing.T) {
		s, r, cf := heldForClear(t, "cfdelete")
		crashed := false
		r.retireCut = func(stage string) error {
			if stage == "authorized" && !crashed {
				crashed = true
				return errors.New("crash")
			}
			return nil
		}
		s.heartbeat()
		_, _ = r.Reconcile(ctx, ctrl.Request{NamespacedName: client.ObjectKeyFromObject(cf)})
		if !crashed {
			t.Fatal("never reached the authorized cut")
		}
		if err := admin.Delete(ctx, s.tu); err != nil {
			t.Fatal(err)
		}
		// The request's approval ends; the deleting target completes but stays
		// until the request has recorded the release.
		s.verifier.revoked.Store(true)
		resumed := s.reconciler()
		for range 10 {
			s.reconcile(resumed)
		}
		var still v1alpha1.TalosUpgrade
		if err := admin.Get(ctx, client.ObjectKeyFromObject(s.tu), &still); err != nil {
			t.Fatalf("the target went before the request recorded the release: %v", err)
		}
		if maintenanceRun(&still).CompletedAt == nil {
			t.Fatalf("target run = %+v", maintenanceRun(&still))
		}
		s.reconcileNamed(resumed, cf.Name)
		for range 3 {
			s.reconcile(resumed)
		}
		if err := admin.Get(ctx, client.ObjectKeyFromObject(s.tu), &still); !apierrors.IsNotFound(err) {
			t.Fatalf("target after the record: %v finalizers=%v", err, still.Finalizers)
		}
		s.reconcileNamed(resumed, cf.Name)
		if err := admin.Get(ctx, client.ObjectKeyFromObject(cf), cf); err != nil {
			t.Fatal(err)
		}
		if rec := leaseClearRecord(cf); cf.Status.Phase != v1alpha1.TalosUpgradePhaseSucceeded || rec == nil || rec.CompletedAt == nil {
			t.Fatalf("request phase=%s message=%q record=%+v", cf.Status.Phase, cf.Status.Message, rec)
		}
	})

	t.Run("a committed Lease clear survives real expiry at every cut", func(t *testing.T) {
		for _, cut := range []string{"authorized", "completed"} {
			s, r, cf := heldForClear(t, "cfexp-"+cut)
			crashed := false
			r.retireCut = func(stage string) error {
				if stage == cut && !crashed {
					crashed = true
					return errors.New("crash")
				}
				return nil
			}
			for i := 0; i < 5 && !crashed; i++ {
				s.heartbeat()
				_, _ = r.Reconcile(ctx, ctrl.Request{NamespacedName: client.ObjectKeyFromObject(cf)})
			}
			if !crashed {
				t.Fatalf("%s: never reached the cut", cut)
			}
			resumed := s.reconciler()
			s.expireAndRevoke(resumed, "ar-"+cf.Name, cf)
			if err := admin.Get(ctx, client.ObjectKeyFromObject(cf), cf); err != nil {
				t.Fatal(err)
			}
			if cf.Status.Phase.IsTerminal() {
				t.Fatalf("%s: revocation ended a committed Lease clear: %s %q", cut, cf.Status.Phase, cf.Status.Message)
			}
			s.runUntil(resumed, "target completion after "+cut, func(u *v1alpha1.TalosUpgrade) bool { return maintenanceRun(u).CompletedAt != nil })
			if len(s.tu.Finalizers) == 0 {
				t.Fatalf("%s: the target dropped its finalizer before the record", cut)
			}
			s.reconcileNamed(resumed, cf.Name)
			if err := admin.Get(ctx, client.ObjectKeyFromObject(cf), cf); err != nil {
				t.Fatal(err)
			}
			rec := leaseClearRecord(cf)
			a := maintenanceRun(s.tu).ReleaseAuthorized
			if cf.Status.Phase != v1alpha1.TalosUpgradePhaseSucceeded || rec == nil || rec.CompletedAt == nil ||
				a == nil || rec.JournalResourceVersion != a.JournalResourceVersion {
				t.Fatalf("%s: request phase=%s record=%+v authorization=%+v", cut, cf.Status.Phase, rec, a)
			}
			s.runUntil(resumed, "finalizer removal after "+cut, func(u *v1alpha1.TalosUpgrade) bool { return len(u.Finalizers) == 0 })
		}
	})

	t.Run("real expiry at the commit sends nothing and fences the target", func(t *testing.T) {
		s, r, cf := heldForClear(t, "cfexpcommit")
		done := false
		r.retireCut = func(stage string) error {
			if stage == "authorize-submit" && !done {
				done = true
				s.expireAndRevoke(r, "ar-"+cf.Name, cf)
			}
			return nil
		}
		s.reconcileNamed(r, cf.Name)
		s.refresh()
		if !done || maintenanceRun(s.tu).ReleaseAuthorized != nil {
			t.Fatalf("cut=%v authorization=%+v", done, maintenanceRun(s.tu).ReleaseAuthorized)
		}
		if err := admin.Get(ctx, client.ObjectKeyFromObject(cf), cf); err != nil {
			t.Fatal(err)
		}
		if cf.Status.Phase != v1alpha1.TalosUpgradePhaseCancelled || leaseClearRecord(cf) != nil {
			t.Fatalf("request phase=%s message=%q", cf.Status.Phase, cf.Status.Message)
		}
		if _, held := holderOf(s.leaseObj()); !held {
			t.Fatal("the Lease was released without a commit")
		}
	})

	t.Run("a lost authorization response is settled from durable status", func(t *testing.T) {
		for _, applied := range []bool{false, true} {
			name := "cflost-unapplied"
			if applied {
				name = "cflost-applied"
			}
			s, r, cf := heldForClear(t, name)
			hc := &hookClient{Client: s.leaseC}
			var once atomic.Bool
			hc.statusUpdate = func(ctx context.Context, w client.SubResourceWriter, obj client.Object, opts ...client.SubResourceUpdateOption) (bool, error) {
				tu, ok := obj.(*v1alpha1.TalosUpgrade)
				if !ok || tu.UID != s.tu.UID || maintenanceRun(tu).ReleaseAuthorized == nil || !once.CompareAndSwap(false, true) {
					return false, nil
				}
				if applied {
					if err := w.Update(ctx, obj, opts...); err != nil {
						return true, err
					}
				}
				return true, apierrors.NewTimeoutError("lost", 1)
			}
			r.Client = hc
			s.heartbeat()
			_, _ = r.Reconcile(ctx, ctrl.Request{NamespacedName: client.ObjectKeyFromObject(cf)})
			s.refresh()
			if !applied {
				if maintenanceRun(s.tu).ReleaseAuthorized != nil || !strings.Contains(maintenanceRun(s.tu).Message, "fenced") {
					t.Fatalf("unapplied: run = %+v", maintenanceRun(s.tu))
				}
				fencedRV := s.tu.ResourceVersion
				s.reconcileNamed(r, cf.Name)
				s.refresh()
				if a := maintenanceRun(s.tu).ReleaseAuthorized; a == nil || a.JournalResourceVersion != fencedRV {
					t.Fatalf("unapplied: authorization %+v, want it on the fenced revision %s", a, fencedRV)
				}
			}
			s.reconcileNamed(r, cf.Name)
			if err := admin.Get(ctx, client.ObjectKeyFromObject(cf), cf); err != nil {
				t.Fatal(err)
			}
			if cf.Status.Phase != v1alpha1.TalosUpgradePhaseSucceeded {
				t.Fatalf("%s: request phase=%s message=%q", name, cf.Status.Phase, cf.Status.Message)
			}
		}
	})

	t.Run("an older controller's terminal phase does not hide a committed clear", func(t *testing.T) {
		s, r, cf := heldForClear(t, "cfolder")
		crashed := false
		r.retireCut = func(stage string) error {
			if stage == "authorized" && !crashed {
				crashed = true
				return errors.New("crash")
			}
			return nil
		}
		s.heartbeat()
		_, _ = r.Reconcile(ctx, ctrl.Request{NamespacedName: client.ObjectKeyFromObject(cf)})
		if err := admin.Get(ctx, client.ObjectKeyFromObject(cf), cf); err != nil {
			t.Fatal(err)
		}
		cf.Status.Phase = v1alpha1.TalosUpgradePhaseCancelled
		cf.Status.Message = "authorization ended"
		if err := s.prov.Status().Update(ctx, cf); err != nil {
			t.Fatal(err)
		}
		resumed := s.reconciler()
		s.runUntil(resumed, "target completion", func(u *v1alpha1.TalosUpgrade) bool { return maintenanceRun(u).CompletedAt != nil })
		for range 3 {
			s.reconcile(resumed)
		}
		s.refresh()
		if len(s.tu.Finalizers) == 0 {
			t.Fatal("a terminal phase without the record let the target go")
		}
		s.reconcileNamed(resumed, cf.Name)
		if err := admin.Get(ctx, client.ObjectKeyFromObject(cf), cf); err != nil {
			t.Fatal(err)
		}
		if rec := leaseClearRecord(cf); cf.Status.Phase != v1alpha1.TalosUpgradePhaseSucceeded || rec == nil || rec.CompletedAt == nil {
			t.Fatalf("request phase=%s record=%+v", cf.Status.Phase, rec)
		}
		s.runUntil(resumed, "finalizer removal", func(u *v1alpha1.TalosUpgrade) bool { return len(u.Finalizers) == 0 })
	})

	t.Run("a committed clear writes no other TalosUpgrade with writes off after the receipt ack", func(t *testing.T) {
		s, r, cf := heldForClear(t, "cfackoff")
		crashed := false
		r.retireCut = func(stage string) error {
			if stage == "acked" && !crashed {
				crashed = true
				return errors.New("crash")
			}
			return nil
		}
		for i := 0; i < 5 && !crashed; i++ {
			s.heartbeat()
			_, _ = r.Reconcile(ctx, ctrl.Request{NamespacedName: client.ObjectKeyFromObject(cf)})
		}
		if !crashed {
			t.Fatal("never reached the acked cut")
		}
		s.refresh()
		before := s.tu.DeepCopy()
		if run := maintenanceRun(before); run.LeaseReleasedAt == nil || run.CompletedAt != nil {
			t.Fatalf("run at the cut = %+v", run)
		}
		// Restart with writes off and reconcile the clear first.
		off := s.reconciler()
		off.MaintenanceWrites = false
		for range 3 {
			s.heartbeat()
			if _, err := off.Reconcile(ctx, ctrl.Request{NamespacedName: client.ObjectKeyFromObject(cf)}); err != nil {
				t.Fatal(err)
			}
		}
		s.refresh()
		if s.tu.ResourceVersion != before.ResourceVersion || !reflect.DeepEqual(s.tu.Status, before.Status) {
			t.Fatalf("the clear wrote the target with writes off: rv %s -> %s", before.ResourceVersion, s.tu.ResourceVersion)
		}
		// The target finishes its own status without a Lease write, and keeps
		// its finalizer until writes are on and the request has its record.
		leaseRV := s.leaseObj().ResourceVersion
		s.runUntil(off, "target completes its own status", func(u *v1alpha1.TalosUpgrade) bool { return maintenanceRun(u).CompletedAt != nil })
		if len(s.tu.Finalizers) == 0 || s.leaseObj().ResourceVersion != leaseRV {
			t.Fatalf("writes off: finalizers=%v lease rv %s -> %s", s.tu.Finalizers, leaseRV, s.leaseObj().ResourceVersion)
		}
		on := s.reconciler()
		s.reconcileNamed(on, cf.Name)
		if err := admin.Get(ctx, client.ObjectKeyFromObject(cf), cf); err != nil {
			t.Fatal(err)
		}
		if rec := leaseClearRecord(cf); cf.Status.Phase != v1alpha1.TalosUpgradePhaseSucceeded || rec == nil || rec.CompletedAt == nil {
			t.Fatalf("request phase=%s record=%+v", cf.Status.Phase, rec)
		}
		s.runUntil(on, "finalizer removal", func(u *v1alpha1.TalosUpgrade) bool { return len(u.Finalizers) == 0 })
	})

	t.Run("ClearMaintenanceLease waits with writes disabled and for its checkpoint", func(t *testing.T) {
		ensureCatalog(t, ctx, admin, clearLeaseGrant(t, map[string]string{"w1": "10.0.0.1:50000"}))
		s := newScenario(t, ctx, admin, "cfgates")
		r := s.reconciler()
		s.propose(r)
		s.approve()
		s.writer.losePatch.Store(true)
		s.runUntil(r, "HeldUnknown", func(u *v1alpha1.TalosUpgrade) bool { return runState(u) == v1alpha1.TalosMaintenanceHeldUnknown })
		n := s.node()
		n.Spec.Unschedulable = false
		delete(n.Annotations, maintenanceMarker)
		if err := admin.Update(ctx, n); err != nil {
			t.Fatal(err)
		}
		cf := s.clearFence(r)
		s.grantClearFence(cf)

		off := s.reconciler()
		off.MaintenanceWrites = false
		s.reconcileNamed(off, cf.Name)
		s.refresh()
		if maintenanceRun(s.tu).ReleaseAuthorized != nil {
			t.Fatal("ClearFence authorized a release with writes disabled")
		}
		s.gate.setRefuse(talos.CheckpointClearLease, true)
		s.reconcileNamed(r, cf.Name)
		s.refresh()
		if maintenanceRun(s.tu).ReleaseAuthorized != nil {
			t.Fatal("ClearFence authorized a release without its checkpoint")
		}
		if err := admin.Get(ctx, client.ObjectKeyFromObject(cf), cf); err != nil {
			t.Fatal(err)
		}
		if cf.Status.Phase.IsTerminal() {
			t.Fatalf("ClearFence gave up instead of waiting: %s %q", cf.Status.Phase, cf.Status.Message)
		}
		if _, held := holderOf(s.leaseObj()); !held {
			t.Fatal("the Lease was released")
		}
		s.gate.setRefuse(talos.CheckpointClearLease, false)
		s.reconcileNamed(r, cf.Name)
		if err := admin.Get(ctx, client.ObjectKeyFromObject(cf), cf); err != nil {
			t.Fatal(err)
		}
		if cf.Status.Phase != v1alpha1.TalosUpgradePhaseSucceeded {
			t.Fatalf("ClearFence phase=%s message=%q", cf.Status.Phase, cf.Status.Message)
		}
	})

	t.Run("a held run's finalizer survives a refused deletion", func(t *testing.T) {
		s := newScenario(t, ctx, admin, "delheld")
		r := s.reconciler()
		s.propose(r)
		s.approve()
		s.writer.losePatch.Store(true)
		s.runUntil(r, "HeldUnknown", func(u *v1alpha1.TalosUpgrade) bool { return runState(u) == v1alpha1.TalosMaintenanceHeldUnknown })
		if err := admin.Delete(ctx, s.tu); err != nil {
			t.Fatal(err)
		}
		for range 3 {
			s.reconcile(r)
		}
		var still v1alpha1.TalosUpgrade
		if err := admin.Get(ctx, client.ObjectKeyFromObject(s.tu), &still); err != nil {
			t.Fatalf("deleting a held run dropped it: %v", err)
		}
		if len(still.Finalizers) != 1 || still.Finalizers[0] != MaintenanceFinalizer {
			t.Fatalf("deleting a held run changed its finalizers: %v", still.Finalizers)
		}
		if _, held := holderOf(s.leaseObj()); !held {
			t.Fatal("deleting a held run released the Lease")
		}
	})
}
