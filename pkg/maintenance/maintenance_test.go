package maintenance

import (
	"context"
	"errors"
	"testing"
	"time"

	coordinationv1 "k8s.io/api/coordination/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"

	"github.com/axolotlcloud/jita/api/v1alpha1"
)

func newLeaseClient(t *testing.T, annotations map[string]string) (client.Client, LeaseRef) {
	t.Helper()
	s := runtime.NewScheme()
	if err := coordinationv1.AddToScheme(s); err != nil {
		t.Fatal(err)
	}
	l := &coordinationv1.Lease{ObjectMeta: metav1.ObjectMeta{
		Name: DefaultLeaseName, Namespace: DefaultLeaseNamespace, UID: "lease-uid", Annotations: annotations,
	}}
	c := fake.NewClientBuilder().WithScheme(s).WithObjects(l).Build()
	return c, LeaseRef{Namespace: DefaultLeaseNamespace, Name: DefaultLeaseName, UID: "lease-uid"}
}

func getL(t *testing.T, c client.Client, ref LeaseRef) *coordinationv1.Lease {
	t.Helper()
	var l coordinationv1.Lease
	if err := c.Get(context.Background(), types.NamespacedName{Namespace: ref.Namespace, Name: ref.Name}, &l); err != nil {
		t.Fatal(err)
	}
	return &l
}

func TestClaimRequiresOpenWindowAndFreeLease(t *testing.T) {
	ctx := context.Background()
	now := time.Now()
	c, ref := newLeaseClient(t, nil)
	h := Holder{UpgradeUID: "tu-1", Upgrade: "jita/a", Incarnation: "inc-1"}
	if _, err := Claim(ctx, c, getL(t, c, ref), h, now); !errors.Is(err, ErrWindowClosed) {
		t.Fatalf("claim with closed window: %v", err)
	}

	c, ref = newLeaseClient(t, map[string]string{AnnotationWindow: WindowOpen})
	read := getL(t, c, ref)
	epoch, err := Claim(ctx, c, read, h, now)
	if err != nil || epoch != 1 {
		t.Fatalf("claim: epoch=%d err=%v", epoch, err)
	}
	// A second claim from the same stale read cannot commit.
	if _, err := Claim(ctx, c, read, Holder{UpgradeUID: "tu-2", Incarnation: "x"}, now); err == nil {
		t.Fatal("claim from a stale revision committed")
	}
	if _, err := Claim(ctx, c, getL(t, c, ref), Holder{UpgradeUID: "tu-2", Incarnation: "x"}, now); !errors.Is(err, ErrLeaseHeld) {
		t.Fatalf("second claim: %v", err)
	}
	h.Epoch = epoch
	if err := Verify(ctx, c, ref, h); err != nil {
		t.Fatalf("verify holder: %v", err)
	}
	other := h
	other.Incarnation = "inc-2"
	if err := Verify(ctx, c, ref, other); !errors.Is(err, ErrNotHolder) {
		t.Fatalf("verify with another incarnation: %v", err)
	}
	wrongUID := ref
	wrongUID.UID = "replaced"
	if err := Verify(ctx, c, wrongUID, h); !errors.Is(err, ErrLeaseReplaced) {
		t.Fatalf("verify replaced Lease: %v", err)
	}
}

func TestMalformedHolderIsNeverValid(t *testing.T) {
	ctx := context.Background()
	c, ref := newLeaseClient(t, map[string]string{AnnotationWindow: WindowOpen})
	l := getL(t, c, ref)
	id := "tu-1"
	tr := int32(3)
	l.Spec.HolderIdentity = &id
	l.Spec.LeaseTransitions = &tr
	l.Annotations[AnnotationEpoch] = "x3"
	l.Annotations[AnnotationIncarnation] = "i"
	if err := c.Update(ctx, l); err != nil {
		t.Fatal(err)
	}
	if _, held, err := HolderOf(getL(t, c, ref)); !held || !errors.Is(err, ErrMalformedHolder) {
		t.Fatalf("malformed epoch: held=%v err=%v", held, err)
	}
	if err := Verify(ctx, c, ref, Holder{UpgradeUID: "tu-1", Epoch: 0, Incarnation: "i"}); err == nil {
		t.Fatal("verify accepted a malformed holder")
	}
	if _, err := Claim(ctx, c, getL(t, c, ref), Holder{UpgradeUID: "tu-2", Incarnation: "j"}, time.Now()); err == nil {
		t.Fatal("claim over a malformed holder")
	}
	// An epoch that disagrees with the transition count is malformed too.
	l = getL(t, c, ref)
	l.Annotations[AnnotationEpoch] = "2"
	if err := c.Update(ctx, l); err != nil {
		t.Fatal(err)
	}
	if HeldBy(getL(t, c, ref), "tu-1", 2) {
		t.Fatal("HeldBy accepted an epoch that differs from the transition count")
	}
}

func TestReleaseReceiptIsExactAndSurvivesASuccessor(t *testing.T) {
	ctx := context.Background()
	now := time.Now()
	c, ref := newLeaseClient(t, map[string]string{AnnotationWindow: WindowOpen})
	epoch, err := Claim(ctx, c, getL(t, c, ref), Holder{UpgradeUID: "tu-1", Incarnation: "i"}, now)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Release(ctx, c, c, ref, "tu-other", epoch, now); !errors.Is(err, ErrNoReleaseProof) {
		t.Fatalf("release by a non-holder: %v", err)
	}
	res, err := Release(ctx, c, c, ref, "tu-1", epoch, now)
	if err != nil || res != Released {
		t.Fatalf("release: %v %v", res, err)
	}
	l := getL(t, c, ref)
	if _, held, _ := HolderOf(l); held || l.Annotations[AnnotationWindow] != "" || l.Annotations[receiptKey("tu-1")] != "1" {
		t.Fatalf("released Lease = %+v", l.Annotations)
	}
	if res, err := Release(ctx, c, c, ref, "tu-1", epoch, now); err != nil || res != AlreadyReleased {
		t.Fatalf("resumed release: %v %v", res, err)
	}
	l.Annotations[AnnotationWindow] = WindowOpen
	if err := c.Update(ctx, l); err != nil {
		t.Fatal(err)
	}
	if _, err := Claim(ctx, c, getL(t, c, ref), Holder{UpgradeUID: "tu-2", Incarnation: "j"}, now); err != nil {
		t.Fatal(err)
	}
	if res, err := Release(ctx, c, c, ref, "tu-1", epoch, now); err != nil || res != AlreadyReleased {
		t.Fatalf("release after successor: %v %v", res, err)
	}
	if h, held, _ := HolderOf(getL(t, c, ref)); !held || h.UpgradeUID != "tu-2" || h.Epoch != 2 {
		t.Fatalf("successor disturbed: %+v", h)
	}
	// A transition count past the epoch is not proof for a holder without a
	// receipt.
	if _, err := Release(ctx, c, c, ref, "tu-never", 1, now); !errors.Is(err, ErrNoReleaseProof) {
		t.Fatalf("transition count accepted as proof: %v", err)
	}
	if err := AckReceipt(ctx, c, c, ref, "tu-1", 7); err == nil {
		t.Fatal("ack removed a receipt for another epoch")
	}
	if err := AckReceipt(ctx, c, c, ref, "tu-1", epoch); err != nil {
		t.Fatal(err)
	}
	if err := AckReceipt(ctx, c, c, ref, "tu-1", epoch); err != nil {
		t.Fatalf("ack is not idempotent: %v", err)
	}
	if _, err := Release(ctx, c, c, ref, "tu-1", epoch, now); !errors.Is(err, ErrNoReleaseProof) {
		t.Fatalf("acknowledged receipt still proves: %v", err)
	}
}

func TestFenceSettlesAnInFlightClaim(t *testing.T) {
	ctx := context.Background()
	c, ref := newLeaseClient(t, map[string]string{AnnotationWindow: WindowOpen})
	read := getL(t, c, ref)
	if claimed, fenced := ClaimSettled(read, ref, read.ResourceVersion, "tu-1", 1); claimed || fenced {
		t.Fatal("an untouched revision is neither claimed nor fenced")
	}
	fencedRV, err := Fence(ctx, c, c, ref, read.ResourceVersion, "tu-1", 1)
	if err != nil {
		t.Fatal(err)
	}
	now := getL(t, c, ref)
	if fencedRV != now.ResourceVersion || fencedRV == read.ResourceVersion {
		t.Fatalf("fence returned revision %q; Lease is at %q, tested %q", fencedRV, now.ResourceVersion, read.ResourceVersion)
	}
	if _, fenced := ClaimSettled(now, ref, read.ResourceVersion, "tu-1", 1); !fenced {
		t.Fatal("fence did not move the revision")
	}
	// The delayed claim from the fenced revision can no longer commit.
	if _, err := Claim(ctx, c, read, Holder{UpgradeUID: "tu-1", Incarnation: "i"}, time.Now()); err == nil {
		t.Fatal("the fenced claim committed")
	}
	// A committed claim is reported as claimed and cannot be fenced.
	if _, err := Claim(ctx, c, now, Holder{UpgradeUID: "tu-2", Incarnation: "j"}, time.Now()); err != nil {
		t.Fatal(err)
	}
	held := getL(t, c, ref)
	if claimed, _ := ClaimSettled(held, ref, now.ResourceVersion, "tu-2", 1); !claimed {
		t.Fatal("committed claim not reported")
	}
	if _, err := Fence(ctx, c, c, ref, now.ResourceVersion, "tu-2", 1); !errors.Is(err, ErrLeaseHeld) {
		t.Fatalf("fence over a committed claim: %v", err)
	}
	if _, fenced := ClaimSettled(nil, ref, "1", "tu-3", 1); !fenced {
		t.Fatal("a missing Lease must fence a claim")
	}
}

// A second arming attempt of the same object and epoch must still move the
// revision even though the Lease carries the first attempt's fence, and an
// update the API server reports as successful without a new revision is not
// a fence.
func TestFenceProvesANewRevision(t *testing.T) {
	ctx := context.Background()
	c, ref := newLeaseClient(t, map[string]string{AnnotationWindow: WindowOpen})
	first := getL(t, c, ref)
	if _, err := Fence(ctx, c, c, ref, first.ResourceVersion, "tu-1", 1); err != nil {
		t.Fatal(err)
	}
	second := getL(t, c, ref)
	rv, err := Fence(ctx, c, c, ref, second.ResourceVersion, "tu-1", 1)
	if err != nil {
		t.Fatal(err)
	}
	if rv == second.ResourceVersion {
		t.Fatal("the second attempt's fence did not move the revision")
	}
	if _, err := Claim(ctx, c, second, Holder{UpgradeUID: "tu-1", Epoch: 1, Incarnation: "i"}, time.Now()); !errors.Is(err, ErrClaimNotApplied) {
		t.Fatalf("the second attempt's claim committed after its fence: %v", err)
	}

	noop := interceptor.NewClient(c.(client.WithWatch), interceptor.Funcs{
		Update: func(_ context.Context, _ client.WithWatch, _ client.Object, _ ...client.UpdateOption) error {
			return nil
		},
	})
	third := getL(t, c, ref)
	if _, err := Fence(ctx, noop, c, ref, third.ResourceVersion, "tu-1", 1); err == nil {
		t.Fatal("a successful update without a new revision was taken as a fence")
	}
}

func TestClaimClassifiesDefiniteRefusals(t *testing.T) {
	ctx := context.Background()
	c, ref := newLeaseClient(t, nil)
	h := Holder{UpgradeUID: "tu-1", Incarnation: "i"}
	if _, err := Claim(ctx, c, getL(t, c, ref), h, time.Now()); !errors.Is(err, ErrClaimNotApplied) || !errors.Is(err, ErrWindowClosed) {
		t.Fatalf("closed window: %v", err)
	}
	l := getL(t, c, ref)
	l.Annotations = map[string]string{AnnotationWindow: WindowOpen}
	if err := c.Update(ctx, l); err != nil {
		t.Fatal(err)
	}
	stale := l.DeepCopy()
	l.Annotations["unrelated"] = "x"
	if err := c.Update(ctx, l); err != nil {
		t.Fatal(err)
	}
	if _, err := Claim(ctx, c, stale, h, time.Now()); !errors.Is(err, ErrClaimNotApplied) {
		t.Fatalf("a conflict is a definite refusal: %v", err)
	}
	timeout := interceptor.NewClient(c.(client.WithWatch), interceptor.Funcs{
		Update: func(_ context.Context, _ client.WithWatch, _ client.Object, _ ...client.UpdateOption) error {
			return apierrors.NewTimeoutError("lost", 1)
		},
	})
	if _, err := Claim(ctx, timeout, getL(t, c, ref), h, time.Now()); err == nil || errors.Is(err, ErrClaimNotApplied) {
		t.Fatalf("a timeout is ambiguous: %v", err)
	}
}

func TestJournalTransitions(t *testing.T) {
	allowed := map[[2]v1alpha1.TalosMaintenanceIntentState]bool{
		{v1alpha1.TalosIntentIntended, v1alpha1.TalosIntentClaimed}: true,
		{v1alpha1.TalosIntentClaimed, v1alpha1.TalosIntentNotSent}:  true,
		{v1alpha1.TalosIntentClaimed, v1alpha1.TalosIntentSending}:  true,
		{v1alpha1.TalosIntentSending, v1alpha1.TalosIntentObserved}: true,
		{v1alpha1.TalosIntentSending, v1alpha1.TalosIntentUnknown}:  true,
	}
	states := []v1alpha1.TalosMaintenanceIntentState{
		v1alpha1.TalosIntentIntended, v1alpha1.TalosIntentClaimed, v1alpha1.TalosIntentNotSent,
		v1alpha1.TalosIntentSending, v1alpha1.TalosIntentObserved, v1alpha1.TalosIntentUnknown,
	}
	for _, from := range states {
		for _, to := range states {
			if got := CanTransition(from, to); got != allowed[[2]v1alpha1.TalosMaintenanceIntentState{from, to}] {
				t.Errorf("CanTransition(%s, %s) = %v", from, to, got)
			}
		}
	}
	k1, k1again, k2 := IntentKey("a", 1, 1), IntentKey("a", 1, 1), IntentKey("a", 1, 2)
	if k1 == k2 || k1 != k1again {
		t.Error("intent keys are not unique and stable")
	}
	if i1, i2 := NewIncarnation(), NewIncarnation(); i1 == i2 {
		t.Error("incarnations repeat")
	}
}

func TestRestartDisposition(t *testing.T) {
	now := metav1.Now()
	intent := func(state v1alpha1.TalosMaintenanceIntentState) v1alpha1.TalosMaintenanceIntent {
		return v1alpha1.TalosMaintenanceIntent{Seq: 1, State: state, Incarnation: "old"}
	}
	cases := []struct {
		name string
		run  v1alpha1.TalosMaintenanceRun
		want Disposition
	}{
		{"same process continues", v1alpha1.TalosMaintenanceRun{Incarnation: "me", Intents: []v1alpha1.TalosMaintenanceIntent{intent(v1alpha1.TalosIntentSending)}}, Continue},
		{"same Pod, new process, open intent", v1alpha1.TalosMaintenanceRun{Incarnation: "old", Intents: []v1alpha1.TalosMaintenanceIntent{intent(v1alpha1.TalosIntentClaimed)}}, Hold},
		{"new process before retirement", v1alpha1.TalosMaintenanceRun{Incarnation: "old", Intents: []v1alpha1.TalosMaintenanceIntent{intent(v1alpha1.TalosIntentObserved)}}, Hold},
		{"new process after admission closed", v1alpha1.TalosMaintenanceRun{Incarnation: "old", RetiringAt: &now, Intents: []v1alpha1.TalosMaintenanceIntent{intent(v1alpha1.TalosIntentObserved)}}, FinishRetirement},
		{"open intent even when retiring", v1alpha1.TalosMaintenanceRun{Incarnation: "old", RetiringAt: &now, Intents: []v1alpha1.TalosMaintenanceIntent{intent(v1alpha1.TalosIntentSending)}}, Hold},
	}
	for _, tc := range cases {
		if got, _ := RestartDisposition(&tc.run, "me"); got != tc.want {
			t.Errorf("%s: got %v, want %v", tc.name, got, tc.want)
		}
	}
}

func TestOwnedCordonOutstanding(t *testing.T) {
	run := &v1alpha1.TalosMaintenanceRun{Intents: []v1alpha1.TalosMaintenanceIntent{
		{Action: v1alpha1.TalosMaintenanceCordon, State: v1alpha1.TalosIntentObserved},
		{Action: v1alpha1.TalosMaintenanceUncordon, State: v1alpha1.TalosIntentNotSent},
	}}
	if !OwnedCordonOutstanding(run) || !HasObservedEffects(run) || HasUnknown(run) {
		t.Fatal("cordon with an unsent uncordon is outstanding")
	}
	run.Intents = append(run.Intents, v1alpha1.TalosMaintenanceIntent{Action: v1alpha1.TalosMaintenanceUncordon, State: v1alpha1.TalosIntentObserved})
	if OwnedCordonOutstanding(run) {
		t.Fatal("observed uncordon clears the owned cordon")
	}
}
