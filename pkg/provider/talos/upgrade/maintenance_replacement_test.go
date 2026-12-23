package upgrade

import (
	"context"
	"errors"
	"testing"
	"time"

	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	policyv1 "k8s.io/api/policy/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/utils/ptr"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"

	"github.com/axolotlcloud/jita/api/v1alpha1"
)

type replFixture struct {
	t     *testing.T
	c     client.Client
	r     *Reconciler
	owner metav1.OwnerReference
	plan  *v1alpha1.TalosMaintenancePlan
}

func newReplFixture(t *testing.T) *replFixture {
	t.Helper()
	s := newTestScheme(t)
	if err := policyv1.AddToScheme(s); err != nil {
		t.Fatal(err)
	}
	d := &appsv1.Deployment{ObjectMeta: metav1.ObjectMeta{Name: "web", Namespace: "app", UID: "dep"}, Spec: appsv1.DeploymentSpec{Replicas: ptr.To[int32](3)}}
	rs := &appsv1.ReplicaSet{ObjectMeta: metav1.ObjectMeta{
		Name: "web-1", Namespace: "app", UID: "rs",
		OwnerReferences: []metav1.OwnerReference{{APIVersion: "apps/v1", Kind: "Deployment", Name: "web", UID: "dep", Controller: ptr.To(true)}},
	}}
	c := fake.NewClientBuilder().WithScheme(s).WithObjects(d, rs).Build()
	f := &replFixture{
		t: t, c: c, r: &Reconciler{Client: c, APIReader: c},
		owner: metav1.OwnerReference{APIVersion: "apps/v1", Kind: "ReplicaSet", Name: "web-1", UID: "rs", Controller: ptr.To(true)},
		plan: &v1alpha1.TalosMaintenancePlan{
			KubeNodeName: "w1",
			Pinned: []v1alpha1.TalosMaintenancePinnedPod{
				{Namespace: "app", Name: "web-a", UID: "a", OwnerKind: "Deployment", OwnerName: "web", OwnerUID: "dep"},
				{Namespace: "app", Name: "web-c", UID: "c", OwnerKind: "Deployment", OwnerName: "web", OwnerUID: "dep"},
			},
		},
	}
	return f
}

func (f *replFixture) pod(name string, uid types.UID, node string, ready, deleting bool) {
	f.t.Helper()
	p := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: "app", UID: uid, OwnerReferences: []metav1.OwnerReference{f.owner}},
		Spec:       corev1.PodSpec{NodeName: node},
		Status:     corev1.PodStatus{Phase: corev1.PodRunning},
	}
	if ready {
		p.Status.Conditions = []corev1.PodCondition{{Type: corev1.PodReady, Status: corev1.ConditionTrue}}
	}
	if deleting {
		p.Finalizers = []string{"example.com/hold"}
	}
	if err := f.c.Create(context.Background(), p); err != nil {
		f.t.Fatal(err)
	}
	if deleting {
		if err := f.c.Delete(context.Background(), p); err != nil {
			f.t.Fatal(err)
		}
	}
}

func evicted(seq int64, uid types.UID, at time.Time, baseline ...types.UID) v1alpha1.TalosMaintenanceIntent {
	return v1alpha1.TalosMaintenanceIntent{
		Seq: seq, Action: v1alpha1.TalosMaintenanceEvict, State: v1alpha1.TalosIntentObserved,
		Target: v1alpha1.TalosMaintenanceTarget{Kind: "Pod", Namespace: "app", UID: uid}, UpdatedAt: metav1.NewTime(at),
		BaselinePods: baseline,
	}
}

// A replacement that became Ready while the evicted Pod was still
// terminating, before the eviction was recorded Observed, counts.
func TestReplacementMayPrecedeTheObservedEviction(t *testing.T) {
	f := newReplFixture(t)
	f.pod("web-a", "a", "w1", true, true)
	f.pod("web-b", "b", "w2", true, false)
	f.pod("web-r1", "r1", "w2", true, false)
	run := &v1alpha1.TalosMaintenanceRun{Intents: []v1alpha1.TalosMaintenanceIntent{
		evicted(1, "a", time.Now().Add(time.Hour), "a", "b"),
	}}
	if err := f.r.checkReplacements(context.Background(), f.plan, run); err != nil {
		t.Fatalf("a replacement Ready before Observed was not counted: %v", err)
	}
}

// Every eviction needs its own replacement outside its baseline: a surge Pod
// that existed before the second eviction cannot satisfy it, and neither can
// the first eviction's replacement.
func TestEachEvictionNeedsADistinctReplacement(t *testing.T) {
	f := newReplFixture(t)
	f.pod("web-b", "b", "w2", true, false)
	f.pod("web-r1", "r1", "w2", true, false)
	f.pod("web-surge", "s", "w2", true, false)
	f.pod("web-target", "t", "w1", true, false)
	f.pod("web-gone", "g", "w2", true, true)
	f.pod("web-unready", "u", "w2", false, false)
	run := &v1alpha1.TalosMaintenanceRun{Intents: []v1alpha1.TalosMaintenanceIntent{
		evicted(1, "a", time.Now(), "a", "b", "c"),
		evicted(2, "c", time.Now(), "b", "c", "r1", "s"),
	}}
	err := f.r.checkReplacements(context.Background(), f.plan, run)
	if !errors.Is(err, errSendStale) {
		t.Fatalf("pre-existing Pods satisfied the second eviction: %v", err)
	}
	f.pod("web-r2", "r2", "w2", true, false)
	if err := f.r.checkReplacements(context.Background(), f.plan, run); err != nil {
		t.Fatalf("two distinct replacements: %v", err)
	}

	missing := &v1alpha1.TalosMaintenanceRun{Intents: []v1alpha1.TalosMaintenanceIntent{evicted(1, "a", time.Now())}}
	if err := f.r.checkReplacements(context.Background(), f.plan, missing); !errors.Is(err, errMaintenanceHalt) {
		t.Fatalf("an eviction without a baseline: %v", err)
	}
}

// A replacement must sit under exactly the planned budgets.
func TestReplacementMustMatchThePlannedBudgets(t *testing.T) {
	f := newReplFixture(t)
	ctx := context.Background()
	pdb := &policyv1.PodDisruptionBudget{
		ObjectMeta: metav1.ObjectMeta{Name: "web", Namespace: "app", UID: "pdb"},
		Spec:       policyv1.PodDisruptionBudgetSpec{Selector: &metav1.LabelSelector{MatchLabels: map[string]string{"app": "web"}}},
	}
	if err := f.c.Create(ctx, pdb); err != nil {
		t.Fatal(err)
	}
	f.plan.Pinned[0].PDBs = []v1alpha1.TalosMaintenancePDBRef{{Name: "web", UID: "pdb", Selector: "selector:app=web"}}
	f.pod("web-r1", "r1", "w2", true, false)
	run := &v1alpha1.TalosMaintenanceRun{Intents: []v1alpha1.TalosMaintenanceIntent{evicted(1, "a", time.Now(), "a")}}
	if err := f.r.checkReplacements(ctx, f.plan, run); !errors.Is(err, errSendStale) {
		t.Fatalf("a replacement outside the planned budget counted: %v", err)
	}
	var p corev1.Pod
	if err := f.c.Get(ctx, types.NamespacedName{Namespace: "app", Name: "web-r1"}, &p); err != nil {
		t.Fatal(err)
	}
	p.Labels = map[string]string{"app": "web"}
	if err := f.c.Update(ctx, &p); err != nil {
		t.Fatal(err)
	}
	if err := f.r.checkReplacements(ctx, f.plan, run); err != nil {
		t.Fatalf("a replacement under the planned budget: %v", err)
	}
}

// A namespace-wide budget ({} selector) and a budget with no selector both
// print as an empty selector; the plan must still tell them apart.
func TestBudgetSelectorKeyTellsNilFromEmpty(t *testing.T) {
	nilKey, nilSel, err := pdbSelector(nil)
	if err != nil {
		t.Fatal(err)
	}
	emptyKey, emptySel, err := pdbSelector(&metav1.LabelSelector{})
	if err != nil {
		t.Fatal(err)
	}
	if nilKey == emptyKey || nilSel.Matches(nil) || !emptySel.Matches(nil) {
		t.Fatalf("nil=%q empty=%q", nilKey, emptyKey)
	}

	f := newReplFixture(t)
	ctx := context.Background()
	pdb := &policyv1.PodDisruptionBudget{
		ObjectMeta: metav1.ObjectMeta{Name: "all", Namespace: "app", UID: "pdb"},
		Spec:       policyv1.PodDisruptionBudgetSpec{Selector: &metav1.LabelSelector{}},
		Status:     policyv1.PodDisruptionBudgetStatus{CurrentHealthy: 2, DesiredHealthy: 1},
	}
	if err := f.c.Create(ctx, pdb); err != nil {
		t.Fatal(err)
	}
	ref := v1alpha1.TalosMaintenancePDBRef{Name: "all", UID: "pdb", Selector: emptyKey}
	if err := f.r.checkPDBRecovered(ctx, "app", ref); err != nil {
		t.Fatalf("unchanged namespace-wide budget: %v", err)
	}
	pdb.Spec.Selector = nil
	if err := f.c.Update(ctx, pdb); err != nil {
		t.Fatal(err)
	}
	if err := f.r.checkPDBRecovered(ctx, "app", ref); !errors.Is(err, errMaintenanceHalt) {
		t.Fatalf("a namespace-wide budget that lost its selector was not a change: %v", err)
	}
}
