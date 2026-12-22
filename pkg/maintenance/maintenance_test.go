package maintenance

import (
	"context"
	"errors"
	"testing"
	"time"

	coordinationv1 "k8s.io/api/coordination/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"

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

func TestClaimRequiresOpenWindowAndFreeLease(t *testing.T) {
	ctx := context.Background()
	now := time.Now()
	c, ref := newLeaseClient(t, nil)
	h := Holder{UpgradeUID: "tu-1", Upgrade: "jita/a", Incarnation: "inc-1"}
	if _, err := Claim(ctx, c, c, ref, h, now); !errors.Is(err, ErrWindowClosed) {
		t.Fatalf("claim with closed window: %v", err)
	}

	c, ref = newLeaseClient(t, map[string]string{AnnotationWindow: WindowOpen})
	epoch, err := Claim(ctx, c, c, ref, h, now)
	if err != nil || epoch != 1 {
		t.Fatalf("claim: epoch=%d err=%v", epoch, err)
	}
	if _, err := Claim(ctx, c, c, ref, Holder{UpgradeUID: "tu-2"}, now); !errors.Is(err, ErrLeaseHeld) {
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

func TestReleaseWritesProofClosesWindowAndNeverClearsASuccessor(t *testing.T) {
	ctx := context.Background()
	now := time.Now()
	c, ref := newLeaseClient(t, map[string]string{AnnotationWindow: WindowOpen})
	epoch, err := Claim(ctx, c, c, ref, Holder{UpgradeUID: "tu-1", Incarnation: "i"}, now)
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
	var l coordinationv1.Lease
	if err := c.Get(ctx, types.NamespacedName{Namespace: ref.Namespace, Name: ref.Name}, &l); err != nil {
		t.Fatal(err)
	}
	if _, held := HolderOf(&l); held || l.Annotations[AnnotationWindow] != "" || l.Annotations[AnnotationReleased] != "tu-1/1" {
		t.Fatalf("released Lease = %+v", l)
	}
	// Resuming the release is idempotent with proof.
	if res, err := Release(ctx, c, c, ref, "tu-1", epoch, now); err != nil || res != AlreadyReleased {
		t.Fatalf("resumed release: %v %v", res, err)
	}
	// A successor claims; the old release still has proof and leaves the
	// successor alone.
	l.Annotations[AnnotationWindow] = WindowOpen
	if err := c.Update(ctx, &l); err != nil {
		t.Fatal(err)
	}
	if _, err := Claim(ctx, c, c, ref, Holder{UpgradeUID: "tu-2", Incarnation: "j"}, now); err != nil {
		t.Fatal(err)
	}
	if res, err := Release(ctx, c, c, ref, "tu-1", epoch, now); err != nil || res != AlreadyReleased {
		t.Fatalf("release after successor: %v %v", res, err)
	}
	if err := c.Get(ctx, types.NamespacedName{Namespace: ref.Namespace, Name: ref.Name}, &l); err != nil {
		t.Fatal(err)
	}
	if h, held := HolderOf(&l); !held || h.UpgradeUID != "tu-2" || h.Epoch != 2 {
		t.Fatalf("successor disturbed: %+v", h)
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
