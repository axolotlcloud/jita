package controller

import (
	"context"
	"testing"
	"time"

	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"

	"github.com/axolotlcloud/jita/api/v1alpha1"
	"github.com/axolotlcloud/jita/pkg/provider"
)

func TestReconcileRefusesApprovalAfterPendingDeadline(t *testing.T) {
	now := time.Now().Truncate(time.Second)
	ac := &v1alpha1.AccessCatalog{
		ObjectMeta: metav1.ObjectMeta{Name: v1alpha1.DefaultAccessCatalogName},
		Spec: v1alpha1.AccessCatalogSpec{
			Subjects: []v1alpha1.ServiceAccountReference{testRequester},
			Grants: []v1alpha1.CatalogGrant{{
				Name:            "mock-deploy",
				Provider:        "mock-cloud",
				DefaultDuration: metav1.Duration{Duration: 15 * time.Minute},
				MaxDuration:     metav1.Duration{Duration: time.Hour},
			}},
		},
	}
	// The approval claims to be on time, but the controller first sees it
	// after the deadline.
	approvedAt := metav1.NewTime(now.Add(-61 * time.Minute))
	ar := &v1alpha1.AccessRequest{
		ObjectMeta: metav1.ObjectMeta{
			Name:              "late",
			Namespace:         "jita",
			UID:               "late-uid",
			CreationTimestamp: metav1.NewTime(now.Add(-2 * time.Hour)),
		},
		Spec: v1alpha1.AccessRequestSpec{Requester: testRequester, Grant: "mock-deploy", Reason: "test"},
		Status: v1alpha1.AccessRequestStatus{
			Phase:      v1alpha1.PhaseApproved,
			ApprovedBy: "alice",
			ApprovedAt: &approvedAt,
		},
	}
	c := fake.NewClientBuilder().
		WithScheme(testScheme(t)).
		WithObjects(ac, ar).
		WithStatusSubresource(&v1alpha1.AccessRequest{}).
		Build()
	mock := newMockProvider("mock-cloud")
	r := &AccessRequestReconciler{
		Client:         c,
		Providers:      []provider.Provider{mock},
		Namespace:      "jita",
		PendingTimeout: time.Hour,
		Clock:          func() time.Time { return now },
	}

	if _, err := r.Reconcile(context.Background(), ctrl.Request{NamespacedName: client.ObjectKeyFromObject(ar)}); err != nil {
		t.Fatalf("reconcile: %v", err)
	}

	var got v1alpha1.AccessRequest
	if err := c.Get(context.Background(), client.ObjectKeyFromObject(ar), &got); err != nil {
		t.Fatalf("get request: %v", err)
	}
	cond := meta.FindStatusCondition(got.Status.Conditions, v1alpha1.ConditionGranted)
	if got.Status.Phase != v1alpha1.PhaseExpired || cond == nil || cond.Reason != "ApprovalTimedOut" {
		t.Fatalf("got phase %q and condition %+v, want Expired with ApprovalTimedOut", got.Status.Phase, cond)
	}
	if _, granted, _ := mock.snapshot(); len(granted) != 0 {
		t.Fatalf("provider granted %v after the pending deadline", granted)
	}
}
