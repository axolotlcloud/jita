package controller

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	rbacv1 "k8s.io/api/rbac/v1"
	apiextensionsv1 "k8s.io/apiextensions-apiserver/pkg/apis/apiextensions/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/tools/events"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"

	"github.com/axolotlcloud/jita/api/v1alpha1"
	"github.com/axolotlcloud/jita/pkg/provider"
	k8sprovider "github.com/axolotlcloud/jita/pkg/provider/kubernetes"
)

const testRequesterUID = "00000000-0000-0000-0000-000000000001"

func testRequesterSA() *corev1.ServiceAccount {
	return &corev1.ServiceAccount{
		ObjectMeta: metav1.ObjectMeta{
			Name:      testRequester.Name,
			Namespace: testRequester.Namespace,
			UID:       types.UID(testRequesterUID),
		},
	}
}

func TestReconcileSweepsPriorRequestUIDs(t *testing.T) {
	for _, statusProvider := range []string{"", "other-provider"} {
		t.Run("recorded-provider="+statusProvider, func(t *testing.T) {
			ctx := context.Background()
			ar := &v1alpha1.AccessRequest{
				ObjectMeta: metav1.ObjectMeta{Name: "request", Namespace: "jita", UID: "current-uid"},
				Spec:       v1alpha1.AccessRequestSpec{Grant: "test-grant"},
				Status:     v1alpha1.AccessRequestStatus{Provider: statusProvider},
			}
			ac := &v1alpha1.AccessCatalog{
				ObjectMeta: metav1.ObjectMeta{Name: v1alpha1.DefaultAccessCatalogName},
				Spec: v1alpha1.AccessCatalogSpec{Grants: []v1alpha1.CatalogGrant{
					{Name: ar.Spec.Grant, Provider: "other-provider"},
				}},
			}
			binding := func(uid types.UID) *rbacv1.RoleBinding {
				return &rbacv1.RoleBinding{ObjectMeta: metav1.ObjectMeta{
					Name:      "binding-" + string(uid),
					Namespace: "app",
					UID:       "binding-" + uid,
					Labels: map[string]string{
						k8sprovider.LabelManagedBy:        k8sprovider.ManagedByValue,
						k8sprovider.LabelRequest:          ar.Name,
						k8sprovider.LabelRequestNamespace: ar.Namespace,
						k8sprovider.LabelRequestUID:       string(uid),
					},
				}}
			}
			old, current := binding("prior-uid"), binding(ar.UID)
			c := fake.NewClientBuilder().WithScheme(testScheme(t)).WithObjects(ar, ac, old, current).Build()
			p := &k8sprovider.Provider{Client: c, APIReader: c}
			r := &AccessRequestReconciler{Client: c, Providers: []provider.Provider{p}}
			if _, err := r.Reconcile(ctx, ctrl.Request{NamespacedName: client.ObjectKeyFromObject(ar)}); err != nil {
				t.Fatal(err)
			}
			if err := c.Get(ctx, client.ObjectKeyFromObject(old), &rbacv1.RoleBinding{}); !apierrors.IsNotFound(err) {
				t.Errorf("prior UID binding should be gone, got %v", err)
			}
			if err := c.Get(ctx, client.ObjectKeyFromObject(current), &rbacv1.RoleBinding{}); err != nil {
				t.Errorf("current UID binding should survive: %v", err)
			}
		})
	}
}

func TestReconcileRevokesDeletingProvisionedRequest(t *testing.T) {
	now := time.Now()
	for _, phase := range []v1alpha1.Phase{v1alpha1.PhaseApproved, v1alpha1.PhaseGranted} {
		t.Run(string(phase), func(t *testing.T) {
			ctx := context.Background()
			deleting, granted, expires := metav1.NewTime(now), metav1.NewTime(now.Add(-time.Minute)), metav1.NewTime(now.Add(15*time.Minute))
			p := newMockProvider("mock")
			ar := &v1alpha1.AccessRequest{
				ObjectMeta: metav1.ObjectMeta{
					Name: "request", Namespace: "jita", UID: "uid", DeletionTimestamp: &deleting, Finalizers: []string{"test.example/hold"},
				},
				Status: v1alpha1.AccessRequestStatus{Phase: phase, Provider: p.Name(), GrantRef: "test-ref", GrantedAt: &granted, ExpiresAt: &expires},
			}
			c := fake.NewClientBuilder().WithScheme(testScheme(t)).WithObjects(ar).WithStatusSubresource(ar).
				WithInterceptorFuncs(interceptor.Funcs{Get: func(ctx context.Context, c client.WithWatch, key client.ObjectKey, obj client.Object, opts ...client.GetOption) error {
					if _, ok := obj.(*v1alpha1.AccessCatalog); ok {
						t.Error("deleting request should revoke without reading the catalog")
						return errors.New("catalog unavailable")
					}
					return c.Get(ctx, key, obj, opts...)
				}}).Build()
			r := &AccessRequestReconciler{Client: c, Providers: []provider.Provider{p}, Clock: func() time.Time { return now }}
			key := client.ObjectKeyFromObject(ar)
			if _, err := r.Reconcile(ctx, ctrl.Request{NamespacedName: key}); err != nil {
				t.Fatal(err)
			}
			if _, granted, revoked := p.snapshot(); len(granted) != 0 || len(revoked) != 1 {
				t.Errorf("expected only a revocation, got grants %v and revocations %v", granted, revoked)
			}
			var got v1alpha1.AccessRequest
			if err := c.Get(ctx, key, &got); err != nil {
				t.Fatal(err)
			}
			if got.Status.Phase != v1alpha1.PhaseRevoked {
				t.Errorf("phase = %s, want Revoked", got.Status.Phase)
			}
		})
	}
}

func TestReconcileRefusesApprovalAfterPendingDeadline(t *testing.T) {
	now := time.Now().Truncate(time.Second)
	ac := &v1alpha1.AccessCatalog{
		ObjectMeta: metav1.ObjectMeta{Name: v1alpha1.DefaultAccessCatalogName, Generation: 1},
		Spec: v1alpha1.AccessCatalogSpec{
			Subjects:  []v1alpha1.Subject{saSubjectEntry("jita-requester", testRequester)},
			Approvers: testApprovers(),
			Grants: []v1alpha1.CatalogGrant{{
				Name:            "mock-deploy",
				Provider:        "mock-cloud",
				Target:          v1alpha1.TargetNone,
				DefaultDuration: metav1.Duration{Duration: 15 * time.Minute},
				MaxDuration:     metav1.Duration{Duration: time.Hour},
			}},
		},
	}
	ap := &v1alpha1.AccessProvider{
		ObjectMeta: metav1.ObjectMeta{Name: "mock-cloud"},
		Spec: v1alpha1.AccessProviderSpec{
			ServiceAccount: v1alpha1.ServiceAccountReference{Namespace: "jita-system", Name: "jita-controller"},
			Target:         v1alpha1.AccessProviderTarget{Modes: []v1alpha1.TargetMode{v1alpha1.TargetRequired, v1alpha1.TargetNone}},
		},
		Status: v1alpha1.AccessProviderStatus{
			ObservedCatalogGeneration: 1,
			Grants: []v1alpha1.GrantValidationStatus{{
				Name: "mock-deploy",
				Conditions: []metav1.Condition{{
					Type:               v1alpha1.ConditionAccepted,
					Status:             metav1.ConditionTrue,
					ObservedGeneration: 1,
					Reason:             "Accepted",
					Message:            "ok",
				}},
			}},
		},
	}
	// The approval claims to be on time, but the controller first sees it
	// after the deadline.
	approvedAt := now.Add(-61 * time.Minute)
	ar := &v1alpha1.AccessRequest{
		ObjectMeta: metav1.ObjectMeta{
			Name:              "late",
			Namespace:         "jita",
			UID:               "late-uid",
			CreationTimestamp: metav1.NewTime(now.Add(-2 * time.Hour)),
		},
		Spec: v1alpha1.AccessRequestSpec{
			Requester:    testRequester,
			RequesterUID: testRequesterUID,
			Subject:      testRequesterSubject(),
			Grant:        "mock-deploy",
			Reason:       "test",
		},
		Status: v1alpha1.AccessRequestStatus{
			Phase:     v1alpha1.PhasePending,
			Approvals: []v1alpha1.Approval{aliceApproval(approvedAt)},
		},
	}
	c := fake.NewClientBuilder().
		WithScheme(testScheme(t)).
		WithObjects(ac, ap, testRequesterSA(), ar).
		WithStatusSubresource(&v1alpha1.AccessRequest{}, &v1alpha1.AccessProvider{}).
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

type alwaysActiveMockProvider struct {
	*mockProvider
	revokeCalls int
}

func (p *alwaysActiveMockProvider) IsActive(context.Context, provider.GrantContext) (bool, error) {
	return true, nil
}

func (p *alwaysActiveMockProvider) Revoke(ctx context.Context, ar *v1alpha1.AccessRequest, grantRef string) error {
	p.revokeCalls++
	return p.mockProvider.Revoke(ctx, ar, grantRef)
}

func acceptedMockFixture(maxDuration time.Duration) (*v1alpha1.AccessCatalog, *v1alpha1.AccessProvider) {
	ac := &v1alpha1.AccessCatalog{
		ObjectMeta: metav1.ObjectMeta{Name: v1alpha1.DefaultAccessCatalogName, Generation: 1},
		Spec: v1alpha1.AccessCatalogSpec{
			Subjects:  []v1alpha1.Subject{saSubjectEntry("jita-requester", testRequester)},
			Approvers: testApprovers(),
			Grants: []v1alpha1.CatalogGrant{{
				Name:            "mock-deploy",
				Provider:        "mock-cloud",
				Target:          v1alpha1.TargetNone,
				DefaultDuration: metav1.Duration{Duration: 15 * time.Minute},
				MaxDuration:     metav1.Duration{Duration: maxDuration},
			}},
		},
	}
	ap := &v1alpha1.AccessProvider{
		ObjectMeta: metav1.ObjectMeta{Name: "mock-cloud"},
		Spec: v1alpha1.AccessProviderSpec{
			ServiceAccount: v1alpha1.ServiceAccountReference{Namespace: "jita-system", Name: "jita-controller"},
			Target:         v1alpha1.AccessProviderTarget{Modes: []v1alpha1.TargetMode{v1alpha1.TargetRequired, v1alpha1.TargetNone}},
		},
		Status: v1alpha1.AccessProviderStatus{
			ObservedCatalogGeneration: 1,
			Grants: []v1alpha1.GrantValidationStatus{{
				Name: "mock-deploy",
				Conditions: []metav1.Condition{{
					Type:               v1alpha1.ConditionAccepted,
					Status:             metav1.ConditionTrue,
					ObservedGeneration: 1,
					Reason:             "Accepted",
					Message:            "ok",
				}},
			}},
		},
	}
	return ac, ap
}

func TestReconcileRejectsApprovalWithInvalidAt(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	for _, tc := range []struct {
		name string
		at   time.Time
	}{
		{"approval after pending deadline", now.Add(2 * time.Hour)},
		{"approval with zero at", time.Time{}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ac, ap := acceptedMockFixture(time.Hour)
			ar := &v1alpha1.AccessRequest{
				ObjectMeta: metav1.ObjectMeta{
					Name:              "invalid-approval-at",
					Namespace:         "jita",
					UID:               "invalid-approval-at-uid",
					CreationTimestamp: metav1.NewTime(now.Add(-time.Minute)),
				},
				Spec: v1alpha1.AccessRequestSpec{
					Requester:    testRequester,
					RequesterUID: testRequesterUID,
					Subject:      testRequesterSubject(),
					Grant:        "mock-deploy",
					Reason:       "test",
				},
				Status: v1alpha1.AccessRequestStatus{
					Phase:     v1alpha1.PhasePending,
					Approvals: []v1alpha1.Approval{aliceApproval(tc.at)},
				},
			}
			c := fake.NewClientBuilder().
				WithScheme(testScheme(t)).
				WithObjects(ac, ap, testRequesterSA(), ar).
				WithStatusSubresource(&v1alpha1.AccessRequest{}, &v1alpha1.AccessProvider{}).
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
			if got.Status.Phase != v1alpha1.PhaseDenied || cond == nil || cond.Reason != "ApprovalTimedOut" {
				t.Fatalf("got phase %q and condition %+v, want Denied with ApprovalTimedOut", got.Status.Phase, cond)
			}
			if _, granted, _ := mock.snapshot(); len(granted) != 0 {
				t.Fatalf("provider granted %v despite invalid approval time", granted)
			}
		})
	}
}

func TestReconcileRejectsMissingOrDuplicateApproverIdentity(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	for _, tc := range []struct {
		name       string
		approvals  []v1alpha1.Approval
		wantReason string
	}{
		{
			name: "empty approver identity",
			approvals: []v1alpha1.Approval{{
				By:         "",
				RecordedBy: "alice",
				At:         metav1.NewTime(now.Add(-time.Minute)),
				Entry:      "alice",
				Claims:     map[string]v1alpha1.ClaimRecord{"username": matchedClaim("alice")},
			}},
			wantReason: "MissingApprover",
		},
		{
			name:       "duplicate approver identity",
			approvals:  []v1alpha1.Approval{aliceApproval(now.Add(-time.Minute)), aliceApproval(now.Add(-time.Minute))},
			wantReason: ReasonApproverNotListed,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ac, ap := acceptedMockFixture(time.Hour)
			ar := &v1alpha1.AccessRequest{
				ObjectMeta: metav1.ObjectMeta{
					Name:              "invalid-approver-identity",
					Namespace:         "jita",
					UID:               "invalid-approver-identity-uid",
					CreationTimestamp: metav1.NewTime(now.Add(-time.Minute)),
				},
				Spec: v1alpha1.AccessRequestSpec{
					Requester:    testRequester,
					RequesterUID: testRequesterUID,
					Subject:      testRequesterSubject(),
					Grant:        "mock-deploy",
					Reason:       "test",
				},
				Status: v1alpha1.AccessRequestStatus{
					Phase:     v1alpha1.PhasePending,
					Approvals: tc.approvals,
				},
			}
			c := fake.NewClientBuilder().
				WithScheme(testScheme(t)).
				WithObjects(ac, ap, testRequesterSA(), ar).
				WithStatusSubresource(&v1alpha1.AccessRequest{}, &v1alpha1.AccessProvider{}).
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
			if got.Status.Phase != v1alpha1.PhaseDenied || cond == nil || cond.Reason != tc.wantReason {
				t.Fatalf("got phase %q and condition %+v, want Denied with %s", got.Status.Phase, cond, tc.wantReason)
			}
			if _, granted, _ := mock.snapshot(); len(granted) != 0 {
				t.Fatalf("provider granted %v despite invalid approver identity", granted)
			}
		})
	}
}

func TestReconcileGrantedEmptyGrantRefRevokes(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	ac, ap := acceptedMockFixture(time.Hour)
	grantedAt := metav1.NewTime(now.Add(-time.Minute))
	expiresAt := metav1.NewTime(now.Add(14 * time.Minute))
	ar := &v1alpha1.AccessRequest{
		ObjectMeta: metav1.ObjectMeta{
			Name:              "empty-grant-ref",
			Namespace:         "jita",
			UID:               "empty-grant-ref-uid",
			CreationTimestamp: metav1.NewTime(now.Add(-2 * time.Minute)),
		},
		Spec: v1alpha1.AccessRequestSpec{
			Requester:    testRequester,
			RequesterUID: testRequesterUID,
			Subject:      testRequesterSubject(),
			Grant:        "mock-deploy",
			Reason:       "test",
		},
		Status: v1alpha1.AccessRequestStatus{
			Phase:     v1alpha1.PhaseGranted,
			Provider:  "mock-cloud",
			GrantRef:  "",
			GrantedAt: &grantedAt,
			ExpiresAt: &expiresAt,
			Approvals: []v1alpha1.Approval{aliceApproval(now.Add(-time.Minute))},
		},
	}
	c := fake.NewClientBuilder().
		WithScheme(testScheme(t)).
		WithObjects(ac, ap, testRequesterSA(), ar).
		WithStatusSubresource(&v1alpha1.AccessRequest{}, &v1alpha1.AccessProvider{}).
		Build()
	mock := &alwaysActiveMockProvider{mockProvider: newMockProvider("mock-cloud")}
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
	if got.Status.Phase != v1alpha1.PhaseExpired || cond == nil || cond.Reason != "GrantMissing" {
		t.Fatalf("got phase %q and condition %+v, want Expired with GrantMissing", got.Status.Phase, cond)
	}
	if mock.revokeCalls != 1 {
		t.Fatalf("revoke calls = %d, want 1", mock.revokeCalls)
	}
	if _, granted, _ := mock.snapshot(); len(granted) != 0 {
		t.Fatalf("provider granted %v despite empty grantRef", granted)
	}
}

func TestReconcileGrantedRejectsInvalidExpiryWindow(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	rDirect := &AccessRequestReconciler{Clock: func() time.Time { return now }}
	hardCapGrantedAt := metav1.NewTime(now.Add(-time.Minute))
	hardCapExpiresAt := metav1.NewTime(now.Add(24 * time.Hour))
	if msg, ok := rDirect.checkExpiry(&v1alpha1.AccessRequest{Status: v1alpha1.AccessRequestStatus{
		Phase:     v1alpha1.PhaseGranted,
		GrantedAt: &hardCapGrantedAt,
		ExpiresAt: &hardCapExpiresAt,
	}}, 48*time.Hour); ok || !strings.Contains(msg, "longer than the maximum 24h") {
		t.Fatalf("checkExpiry with a 24h+ window and 48h max = (%q, %v), want rejection at the 24h cap", msg, ok)
	}
	atCapGrantedAt := metav1.NewTime(now.Add(-time.Minute))
	atCapExpiresAt := metav1.NewTime(now.Add(23*time.Hour + 59*time.Minute))
	if msg, ok := rDirect.checkExpiry(&v1alpha1.AccessRequest{Status: v1alpha1.AccessRequestStatus{
		Phase:     v1alpha1.PhaseGranted,
		GrantedAt: &atCapGrantedAt,
		ExpiresAt: &atCapExpiresAt,
	}}, 48*time.Hour); !ok {
		t.Fatalf("checkExpiry at the 24h cap should be allowed, got %q", msg)
	}

	for _, tc := range []struct {
		name        string
		grantedAt   time.Time
		expiresAt   time.Time
		maxDuration time.Duration
		wantPhase   v1alpha1.Phase
		wantReason  string
		wantRevoke  int
	}{
		{
			name:        "future grantedAt revokes",
			grantedAt:   now.Add(time.Hour),
			expiresAt:   now.Add(time.Hour + 15*time.Minute),
			maxDuration: time.Hour,
			wantPhase:   v1alpha1.PhaseRevoked,
			wantReason:  ReasonMaxDurationExceeded,
			wantRevoke:  1,
		},
		{
			name:        "window longer than grant maxDuration revokes",
			grantedAt:   now.Add(-time.Minute),
			expiresAt:   now.Add(20 * time.Minute),
			maxDuration: 15 * time.Minute,
			wantPhase:   v1alpha1.PhaseRevoked,
			wantReason:  ReasonMaxDurationExceeded,
			wantRevoke:  1,
		},
		{
			name:        "window at boundary is allowed",
			grantedAt:   now.Add(-time.Minute),
			expiresAt:   now.Add(14 * time.Minute),
			maxDuration: 15 * time.Minute,
			wantPhase:   v1alpha1.PhaseGranted,
			wantRevoke:  0,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ac, ap := acceptedMockFixture(tc.maxDuration)
			grantedAt := metav1.NewTime(tc.grantedAt)
			expiresAt := metav1.NewTime(tc.expiresAt)
			ar := &v1alpha1.AccessRequest{
				ObjectMeta: metav1.ObjectMeta{
					Name:              "expiry-window",
					Namespace:         "jita",
					UID:               "expiry-window-uid",
					CreationTimestamp: metav1.NewTime(now.Add(-2 * time.Minute)),
				},
				Spec: v1alpha1.AccessRequestSpec{
					Requester:    testRequester,
					RequesterUID: testRequesterUID,
					Subject:      testRequesterSubject(),
					Grant:        "mock-deploy",
					Reason:       "test",
				},
				Status: v1alpha1.AccessRequestStatus{
					Phase:     v1alpha1.PhaseGranted,
					Provider:  "mock-cloud",
					GrantRef:  "ref-expiry-window",
					GrantedAt: &grantedAt,
					ExpiresAt: &expiresAt,
					Approvals: []v1alpha1.Approval{aliceApproval(now.Add(-time.Minute))},
				},
			}
			c := fake.NewClientBuilder().
				WithScheme(testScheme(t)).
				WithObjects(ac, ap, testRequesterSA(), ar).
				WithStatusSubresource(&v1alpha1.AccessRequest{}, &v1alpha1.AccessProvider{}).
				Build()
			mock := &alwaysActiveMockProvider{mockProvider: newMockProvider("mock-cloud")}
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
			if got.Status.Phase != tc.wantPhase {
				t.Fatalf("phase = %q, want %q", got.Status.Phase, tc.wantPhase)
			}
			if tc.wantReason != "" {
				cond := meta.FindStatusCondition(got.Status.Conditions, v1alpha1.ConditionGranted)
				if cond == nil || cond.Reason != tc.wantReason {
					t.Fatalf("condition = %+v, want reason %s", cond, tc.wantReason)
				}
			}
			if mock.revokeCalls != tc.wantRevoke {
				t.Fatalf("revoke calls = %d, want %d", mock.revokeCalls, tc.wantRevoke)
			}
			if _, granted, _ := mock.snapshot(); len(granted) != 0 {
				t.Fatalf("provider granted %v during expiry window check", granted)
			}
		})
	}
}

func TestReconcileRetriesTransientNamespaceGetError(t *testing.T) {
	now := time.Now().Truncate(time.Second)
	ac := &v1alpha1.AccessCatalog{
		ObjectMeta: metav1.ObjectMeta{Name: v1alpha1.DefaultAccessCatalogName, Generation: 1},
		Spec: v1alpha1.AccessCatalogSpec{
			Subjects:  []v1alpha1.Subject{saSubjectEntry("jita-requester", testRequester)},
			Approvers: testApprovers(),
			Grants: []v1alpha1.CatalogGrant{{
				Name:            "unprotected-admin",
				Provider:        k8sprovider.ProviderName,
				DefaultDuration: metav1.Duration{Duration: 15 * time.Minute},
				MaxDuration:     metav1.Duration{Duration: time.Hour},
				Target:          v1alpha1.TargetRequired,
				Config: &apiextensionsv1.JSON{
					Raw: []byte(`{"clusterRole":"admin","namespaceSelector":{"matchExpressions":[{"key":"jita.axolotl.cloud/protected","operator":"DoesNotExist"}]}}`),
				},
			}},
		},
	}
	ap := &v1alpha1.AccessProvider{
		ObjectMeta: metav1.ObjectMeta{Name: k8sprovider.ProviderName},
		Spec: v1alpha1.AccessProviderSpec{
			ServiceAccount: v1alpha1.ServiceAccountReference{Namespace: "jita-system", Name: "jita-controller"},
			Target:         v1alpha1.AccessProviderTarget{Modes: []v1alpha1.TargetMode{v1alpha1.TargetRequired, v1alpha1.TargetNone}},
		},
		Status: v1alpha1.AccessProviderStatus{
			ObservedCatalogGeneration: 1,
			Grants: []v1alpha1.GrantValidationStatus{{
				Name: "unprotected-admin",
				Conditions: []metav1.Condition{{
					Type:               v1alpha1.ConditionAccepted,
					Status:             metav1.ConditionTrue,
					ObservedGeneration: 1,
					Reason:             "Accepted",
					Message:            "ok",
				}},
			}},
		},
	}

	transientErr := apierrors.NewInternalError(errors.New("apiserver temporarily unavailable"))
	approvedAt := now.Add(-time.Minute)
	grantedAt := metav1.NewTime(now.Add(-time.Minute))
	expiresAt := metav1.NewTime(now.Add(14 * time.Minute))

	for _, tc := range []struct {
		name  string
		phase v1alpha1.Phase
		ar    *v1alpha1.AccessRequest
		rb    *rbacv1.RoleBinding
	}{
		{
			name:  "Pending stays Pending",
			phase: v1alpha1.PhasePending,
			ar: &v1alpha1.AccessRequest{
				ObjectMeta: metav1.ObjectMeta{Name: "req-pending", Namespace: "jita", UID: "uid-pending", CreationTimestamp: metav1.NewTime(now.Add(-2 * time.Minute))},
				Spec:       v1alpha1.AccessRequestSpec{Requester: testRequester, RequesterUID: testRequesterUID, Subject: testRequesterSubject(), Grant: "unprotected-admin", Target: "app", Reason: "test"},
				Status:     v1alpha1.AccessRequestStatus{Phase: v1alpha1.PhasePending},
			},
		},
		{
			name:  "Approved stays Approved",
			phase: v1alpha1.PhaseApproved,
			ar: &v1alpha1.AccessRequest{
				ObjectMeta: metav1.ObjectMeta{Name: "req-approved", Namespace: "jita", UID: "uid-approved", CreationTimestamp: metav1.NewTime(now.Add(-2 * time.Minute))},
				Spec:       v1alpha1.AccessRequestSpec{Requester: testRequester, RequesterUID: testRequesterUID, Subject: testRequesterSubject(), Grant: "unprotected-admin", Target: "app", Reason: "test"},
				Status:     v1alpha1.AccessRequestStatus{Phase: v1alpha1.PhaseApproved, Approvals: []v1alpha1.Approval{aliceApproval(approvedAt)}},
			},
		},
		{
			name:  "Granted stays Granted and keeps its RoleBinding",
			phase: v1alpha1.PhaseGranted,
			ar: &v1alpha1.AccessRequest{
				ObjectMeta: metav1.ObjectMeta{Name: "req-granted", Namespace: "jita", UID: "uid-granted", CreationTimestamp: metav1.NewTime(now.Add(-2 * time.Minute))},
				Spec:       v1alpha1.AccessRequestSpec{Requester: testRequester, RequesterUID: testRequesterUID, Subject: testRequesterSubject(), Grant: "unprotected-admin", Target: "app", Reason: "test"},
				Status: v1alpha1.AccessRequestStatus{
					Phase:     v1alpha1.PhaseGranted,
					Approvals: []v1alpha1.Approval{aliceApproval(approvedAt)},
					Provider:  k8sprovider.ProviderName,
					GrantRef:  k8sprovider.BindingName("unprotected-admin", "uid-granted"),
					GrantedAt: &grantedAt,
					ExpiresAt: &expiresAt,
				},
			},
			rb: &rbacv1.RoleBinding{
				ObjectMeta: metav1.ObjectMeta{
					Name:      k8sprovider.BindingName("unprotected-admin", "uid-granted"),
					Namespace: "app",
					Labels: map[string]string{
						k8sprovider.LabelManagedBy:        k8sprovider.ManagedByValue,
						k8sprovider.LabelRequest:          "req-granted",
						k8sprovider.LabelRequestNamespace: "jita",
						k8sprovider.LabelRequestUID:       "uid-granted",
					},
				},
				RoleRef:  rbacv1.RoleRef{APIGroup: rbacv1.GroupName, Kind: "ClusterRole", Name: "admin"},
				Subjects: []rbacv1.Subject{{Kind: rbacv1.ServiceAccountKind, Name: testRequester.Name, Namespace: testRequester.Namespace}},
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			objs := []client.Object{ac, ap, testRequesterSA(), tc.ar}
			if tc.rb != nil {
				objs = append(objs, tc.rb)
			}
			c := fake.NewClientBuilder().
				WithScheme(testScheme(t)).
				WithObjects(objs...).
				WithStatusSubresource(&v1alpha1.AccessRequest{}, &v1alpha1.AccessProvider{}).
				WithInterceptorFuncs(interceptor.Funcs{
					Get: func(ctx context.Context, cl client.WithWatch, key client.ObjectKey, obj client.Object, opts ...client.GetOption) error {
						if _, ok := obj.(*corev1.Namespace); ok {
							return transientErr
						}
						return cl.Get(ctx, key, obj, opts...)
					},
				}).
				Build()
			prov := &k8sprovider.Provider{Client: c, APIReader: c}
			r := &AccessRequestReconciler{
				Client:         c,
				APIReader:      c,
				Providers:      []provider.Provider{prov},
				Namespace:      "jita",
				PendingTimeout: time.Hour,
				Clock:          func() time.Time { return now },
			}

			res, err := r.Reconcile(context.Background(), ctrl.Request{NamespacedName: client.ObjectKeyFromObject(tc.ar)})
			if tc.phase == v1alpha1.PhaseGranted {
				// Active grants retry on a short interval so expiry isn't delayed by backoff.
				if err != nil || res.RequeueAfter <= 0 || res.RequeueAfter > catalogRetryInterval {
					t.Fatalf("Reconcile = %+v, %v; want a requeue within %s and no error", res, err, catalogRetryInterval)
				}
			} else if err == nil {
				t.Fatal("expected Reconcile to return an error to requeue with backoff, got nil")
			}

			var got v1alpha1.AccessRequest
			if err := c.Get(context.Background(), client.ObjectKeyFromObject(tc.ar), &got); err != nil {
				t.Fatalf("get request: %v", err)
			}
			if got.Status.Phase != tc.phase {
				t.Fatalf("phase = %q, want %q unchanged after transient error", got.Status.Phase, tc.phase)
			}
			if tc.rb != nil {
				var rb rbacv1.RoleBinding
				if err := c.Get(context.Background(), client.ObjectKeyFromObject(tc.rb), &rb); err != nil {
					t.Fatalf("RoleBinding must stay intact after transient error: %v", err)
				}
			}
		})
	}
}

func TestProviderSyncReconciler(t *testing.T) {
	ac := &v1alpha1.AccessCatalog{
		ObjectMeta: metav1.ObjectMeta{Name: v1alpha1.DefaultAccessCatalogName},
	}
	k8sAP := &v1alpha1.AccessProvider{
		ObjectMeta: metav1.ObjectMeta{Name: "kubernetes"},
		Spec: v1alpha1.AccessProviderSpec{
			ServiceAccount: v1alpha1.ServiceAccountReference{Namespace: "jita-system", Name: "jita-controller"},
			Target:         v1alpha1.AccessProviderTarget{Modes: []v1alpha1.TargetMode{v1alpha1.TargetNone, v1alpha1.TargetRequired}},
		},
	}
	ssoSrc := &v1alpha1.IdentitySource{
		ObjectMeta: metav1.ObjectMeta{Name: "sso"},
		Spec: v1alpha1.IdentitySourceSpec{
			ServiceAccount: v1alpha1.ServiceAccountReference{Namespace: "jita-system", Name: "jita-web"},
		},
	}
	reservedSrc := &v1alpha1.IdentitySource{
		ObjectMeta: metav1.ObjectMeta{Name: "kubernetes"},
		Spec: v1alpha1.IdentitySourceSpec{
			ServiceAccount: v1alpha1.ServiceAccountReference{Namespace: "evil", Name: "spoof"},
		},
	}

	c := fake.NewClientBuilder().
		WithScheme(testScheme(t)).
		WithObjects(ac, k8sAP, ssoSrc, reservedSrc).
		WithStatusSubresource(&v1alpha1.AccessCatalog{}).
		Build()
	rec := events.NewFakeRecorder(8)
	r := &ProviderSyncReconciler{Client: c, Recorder: rec}

	if _, err := r.Reconcile(context.Background(), ctrl.Request{NamespacedName: types.NamespacedName{Name: v1alpha1.DefaultAccessCatalogName}}); err != nil {
		t.Fatalf("reconcile: %v", err)
	}

	var got v1alpha1.AccessCatalog
	if err := c.Get(context.Background(), types.NamespacedName{Name: v1alpha1.DefaultAccessCatalogName}, &got); err != nil {
		t.Fatalf("get catalog: %v", err)
	}
	k8sBinding, ok := got.Status.Providers["kubernetes"]
	if !ok || k8sBinding.Username != "system:serviceaccount:jita-system:jita-controller" {
		t.Fatalf("unexpected providers status: %+v", got.Status.Providers)
	}
	if len(k8sBinding.TargetModes) != 2 || k8sBinding.TargetModes[0] != v1alpha1.TargetNone || k8sBinding.TargetModes[1] != v1alpha1.TargetRequired {
		t.Fatalf("unexpected sorted target modes: %+v", k8sBinding.TargetModes)
	}
	if got.Status.Sources["sso"] != "system:serviceaccount:jita-system:jita-web" {
		t.Fatalf("unexpected sources status: %+v", got.Status.Sources)
	}
	if _, leaked := got.Status.Sources["kubernetes"]; leaked {
		t.Fatalf("reserved kubernetes IdentitySource must not be copied into status.sources: %+v", got.Status.Sources)
	}
	select {
	case ev := <-rec.Events:
		if ev == "" || !containsAll(ev, corev1.EventTypeWarning, ReasonReservedSourceName) {
			t.Fatalf("unexpected warning event: %q", ev)
		}
	default:
		t.Fatal("expected Warning event for reserved kubernetes IdentitySource")
	}
}

type validatingMockProvider struct {
	*mockProvider
	failGrant string
}

func (v *validatingMockProvider) ValidateGrantConfig(_ context.Context, g v1alpha1.CatalogGrant) error {
	if g.Name == v.failGrant {
		return errors.New("bad config")
	}
	return nil
}

func TestGrantStatusReconciler(t *testing.T) {
	ac := &v1alpha1.AccessCatalog{
		ObjectMeta: metav1.ObjectMeta{Name: v1alpha1.DefaultAccessCatalogName, UID: "cat-uid-3", Generation: 3},
		Spec: v1alpha1.AccessCatalogSpec{
			Grants: []v1alpha1.CatalogGrant{
				{Name: "good", Provider: "mock", Target: v1alpha1.TargetRequired},
				{Name: "defaulted", Provider: "mock"},
				{Name: "bad-cfg", Provider: "mock", Target: v1alpha1.TargetRequired},
				{Name: "bad-mode", Provider: "mock", Target: v1alpha1.TargetNone},
				{Name: "multi-ok", Provider: "multi", Target: v1alpha1.TargetRequired},
				{Name: "multi-missing", Provider: "multi"},
				{Name: "other-prov", Provider: "other", Target: v1alpha1.TargetRequired},
			},
		},
	}
	ap := &v1alpha1.AccessProvider{
		ObjectMeta: metav1.ObjectMeta{Name: "mock"},
		Spec: v1alpha1.AccessProviderSpec{
			ServiceAccount: v1alpha1.ServiceAccountReference{Namespace: "jita-system", Name: "mock-ctrl"},
			Target:         v1alpha1.AccessProviderTarget{Modes: []v1alpha1.TargetMode{v1alpha1.TargetRequired}},
		},
	}
	multiAP := &v1alpha1.AccessProvider{
		ObjectMeta: metav1.ObjectMeta{Name: "multi"},
		Spec: v1alpha1.AccessProviderSpec{
			ServiceAccount: v1alpha1.ServiceAccountReference{Namespace: "jita-system", Name: "multi-ctrl"},
			Target:         v1alpha1.AccessProviderTarget{Modes: []v1alpha1.TargetMode{v1alpha1.TargetRequired, v1alpha1.TargetNone}},
		},
	}
	c := fake.NewClientBuilder().
		WithScheme(testScheme(t)).
		WithObjects(ac, ap, multiAP).
		WithStatusSubresource(&v1alpha1.AccessProvider{}).
		Build()
	r := &GrantStatusReconciler{
		Client:   c,
		Provider: &validatingMockProvider{mockProvider: newMockProvider("mock"), failGrant: "bad-cfg"},
	}
	if _, err := r.Reconcile(context.Background(), ctrl.Request{NamespacedName: types.NamespacedName{Name: "mock"}}); err != nil {
		t.Fatalf("reconcile mock: %v", err)
	}
	var got v1alpha1.AccessProvider
	if err := c.Get(context.Background(), types.NamespacedName{Name: "mock"}, &got); err != nil {
		t.Fatalf("get AccessProvider mock: %v", err)
	}
	if got.Status.ObservedCatalogGeneration != 3 || got.Status.ObservedCatalogUID != "cat-uid-3" || len(got.Status.Grants) != 4 {
		t.Fatalf("unexpected AccessProvider status: %+v", got.Status)
	}
	want := map[string]struct {
		status metav1.ConditionStatus
		reason string
	}{
		"good":      {metav1.ConditionTrue, "Accepted"},
		"defaulted": {metav1.ConditionTrue, "Accepted"},
		"bad-cfg":   {metav1.ConditionFalse, "InvalidConfig"},
		"bad-mode":  {metav1.ConditionFalse, "UnsupportedTargetMode"},
	}
	for _, g := range got.Status.Grants {
		cond := meta.FindStatusCondition(g.Conditions, v1alpha1.ConditionAccepted)
		w, ok := want[g.Name]
		if !ok || cond == nil || cond.Status != w.status || cond.Reason != w.reason || g.ObservedCatalogUID != "cat-uid-3" {
			t.Fatalf("grant %q status = %+v, want %+v with observedCatalogUID=cat-uid-3", g.Name, g, w)
		}
	}

	multiR := &GrantStatusReconciler{
		Client:   c,
		Provider: &validatingMockProvider{mockProvider: newMockProvider("multi")},
	}
	if _, err := multiR.Reconcile(context.Background(), ctrl.Request{NamespacedName: types.NamespacedName{Name: "multi"}}); err != nil {
		t.Fatalf("reconcile multi: %v", err)
	}
	var gotMulti v1alpha1.AccessProvider
	if err := c.Get(context.Background(), types.NamespacedName{Name: "multi"}, &gotMulti); err != nil {
		t.Fatalf("get AccessProvider multi: %v", err)
	}
	wantMulti := map[string]struct {
		status metav1.ConditionStatus
		reason string
	}{
		"multi-ok":      {metav1.ConditionTrue, "Accepted"},
		"multi-missing": {metav1.ConditionFalse, "TargetModeRequired"},
	}
	if len(gotMulti.Status.Grants) != len(wantMulti) {
		t.Fatalf("unexpected multi AccessProvider grants: %+v", gotMulti.Status.Grants)
	}
	for _, g := range gotMulti.Status.Grants {
		cond := meta.FindStatusCondition(g.Conditions, v1alpha1.ConditionAccepted)
		w, ok := wantMulti[g.Name]
		if !ok || cond == nil || cond.Status != w.status || cond.Reason != w.reason || g.ObservedCatalogUID != "cat-uid-3" {
			t.Fatalf("multi grant %q status = %+v, want %+v with observedCatalogUID=cat-uid-3", g.Name, g, w)
		}
	}
}

func TestReconcileDeniesUnacceptedGrantEarly(t *testing.T) {
	now := time.Now().Truncate(time.Second)
	ac := &v1alpha1.AccessCatalog{
		ObjectMeta: metav1.ObjectMeta{Name: v1alpha1.DefaultAccessCatalogName, Generation: 2},
		Spec: v1alpha1.AccessCatalogSpec{
			Subjects:  []v1alpha1.Subject{saSubjectEntry("jita-requester", testRequester)},
			Approvers: testApprovers(),
			Grants: []v1alpha1.CatalogGrant{{
				Name:            "broken",
				Provider:        "mock-cloud",
				Target:          v1alpha1.TargetRequired,
				DefaultDuration: metav1.Duration{Duration: 15 * time.Minute},
				MaxDuration:     metav1.Duration{Duration: time.Hour},
			}},
		},
	}
	ap := &v1alpha1.AccessProvider{
		ObjectMeta: metav1.ObjectMeta{Name: "mock-cloud"},
		Spec: v1alpha1.AccessProviderSpec{
			ServiceAccount: v1alpha1.ServiceAccountReference{Namespace: "jita-system", Name: "jita-controller"},
			Target:         v1alpha1.AccessProviderTarget{Modes: []v1alpha1.TargetMode{v1alpha1.TargetRequired}},
		},
		Status: v1alpha1.AccessProviderStatus{
			ObservedCatalogGeneration: 2,
			Grants: []v1alpha1.GrantValidationStatus{{
				Name: "broken",
				Conditions: []metav1.Condition{{
					Type:               v1alpha1.ConditionAccepted,
					Status:             metav1.ConditionFalse,
					ObservedGeneration: 2,
					Reason:             "InvalidConfig",
					Message:            "missing clusterRole",
				}},
			}},
		},
	}
	ar := &v1alpha1.AccessRequest{
		ObjectMeta: metav1.ObjectMeta{Name: "req-broken", Namespace: "jita", UID: "u1", CreationTimestamp: metav1.NewTime(now)},
		Spec: v1alpha1.AccessRequestSpec{
			Requester:    testRequester,
			RequesterUID: testRequesterUID,
			Subject:      testRequesterSubject(),
			Grant:        "broken",
			Target:       "app",
			Reason:       "test",
		},
	}
	c := fake.NewClientBuilder().
		WithScheme(testScheme(t)).
		WithObjects(ac, ap, testRequesterSA(), ar).
		WithStatusSubresource(&v1alpha1.AccessRequest{}, &v1alpha1.AccessProvider{}).
		Build()
	r := &AccessRequestReconciler{
		Client:         c,
		Providers:      []provider.Provider{newMockProvider("mock-cloud")},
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
	if got.Status.Phase != v1alpha1.PhaseDenied || cond == nil || cond.Reason != ReasonGrantNotAccepted {
		t.Fatalf("got phase %q condition %+v, want Denied with %s", got.Status.Phase, cond, ReasonGrantNotAccepted)
	}
}

func containsAll(s string, subs ...string) bool {
	for _, sub := range subs {
		found := false
		for i := 0; i+len(sub) <= len(s); i++ {
			if s[i:i+len(sub)] == sub {
				found = true
				break
			}
		}
		if !found {
			return false
		}
	}
	return true
}

func TestApprovedPresetProviderCannotSkipPendingDeadline(t *testing.T) {
	now := time.Now().Truncate(time.Second)
	ac := &v1alpha1.AccessCatalog{
		ObjectMeta: metav1.ObjectMeta{Name: v1alpha1.DefaultAccessCatalogName, Generation: 1},
		Spec: v1alpha1.AccessCatalogSpec{
			Subjects:  []v1alpha1.Subject{saSubjectEntry("jita-requester", testRequester)},
			Approvers: testApprovers(),
			Grants: []v1alpha1.CatalogGrant{{
				Name:            "mock-deploy",
				Provider:        "mock-cloud",
				Target:          v1alpha1.TargetNone,
				DefaultDuration: metav1.Duration{Duration: 15 * time.Minute},
				MaxDuration:     metav1.Duration{Duration: time.Hour},
			}},
		},
	}
	ap := &v1alpha1.AccessProvider{
		ObjectMeta: metav1.ObjectMeta{Name: "mock-cloud"},
		Spec: v1alpha1.AccessProviderSpec{
			ServiceAccount: v1alpha1.ServiceAccountReference{Namespace: "jita-system", Name: "jita-controller"},
			Target:         v1alpha1.AccessProviderTarget{Modes: []v1alpha1.TargetMode{v1alpha1.TargetNone}},
		},
		Status: v1alpha1.AccessProviderStatus{
			ObservedCatalogGeneration: 1,
			Grants: []v1alpha1.GrantValidationStatus{{
				Name: "mock-deploy",
				Conditions: []metav1.Condition{{
					Type:               v1alpha1.ConditionAccepted,
					Status:             metav1.ConditionTrue,
					ObservedGeneration: 1,
					Reason:             "Accepted",
				}},
			}},
		},
	}
	// Pre-set status.provider (and future grantedAt/expiresAt, as if a provider
	// wrote retry markers) after the pending deadline.
	grantedAt := metav1.NewTime(now)
	expiresAt := metav1.NewTime(now.Add(15 * time.Minute))
	ar := &v1alpha1.AccessRequest{
		ObjectMeta: metav1.ObjectMeta{
			Name:              "preset-late",
			Namespace:         "jita",
			UID:               "preset-late-uid",
			CreationTimestamp: metav1.NewTime(now.Add(-2 * time.Hour)),
		},
		Spec: v1alpha1.AccessRequestSpec{
			Requester:    testRequester,
			RequesterUID: testRequesterUID,
			Subject:      testRequesterSubject(),
			Grant:        "mock-deploy",
			Reason:       "test",
		},
		Status: v1alpha1.AccessRequestStatus{
			Phase:     v1alpha1.PhaseApproved,
			Provider:  "mock-cloud",
			GrantedAt: &grantedAt,
			ExpiresAt: &expiresAt,
			Approvals: []v1alpha1.Approval{aliceApproval(now.Add(-90 * time.Minute))},
		},
	}
	c := fake.NewClientBuilder().
		WithScheme(testScheme(t)).
		WithObjects(ac, ap, testRequesterSA(), ar).
		WithStatusSubresource(&v1alpha1.AccessRequest{}, &v1alpha1.AccessProvider{}).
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
		t.Fatalf("got phase %q condition %+v, want Expired/ApprovalTimedOut", got.Status.Phase, cond)
	}
	if _, granted, _ := mock.snapshot(); len(granted) != 0 {
		t.Fatalf("provider granted %v despite expired pending deadline", granted)
	}
}

func TestApprovedProviderMismatchRevokesRecordedProviderWithoutGranting(t *testing.T) {
	now := time.Now().Truncate(time.Second)
	ac := &v1alpha1.AccessCatalog{
		ObjectMeta: metav1.ObjectMeta{Name: v1alpha1.DefaultAccessCatalogName, Generation: 2},
		Spec: v1alpha1.AccessCatalogSpec{
			Subjects:  []v1alpha1.Subject{saSubjectEntry("jita-requester", testRequester)},
			Approvers: testApprovers(),
			Grants: []v1alpha1.CatalogGrant{{
				Name:            "deploy",
				Provider:        "provider-b",
				Target:          v1alpha1.TargetNone,
				DefaultDuration: metav1.Duration{Duration: 15 * time.Minute},
				MaxDuration:     metav1.Duration{Duration: time.Hour},
			}},
		},
	}
	apA := &v1alpha1.AccessProvider{
		ObjectMeta: metav1.ObjectMeta{Name: "provider-a"},
		Spec: v1alpha1.AccessProviderSpec{
			ServiceAccount: v1alpha1.ServiceAccountReference{Namespace: "jita-system", Name: "ctrl-a"},
			Target:         v1alpha1.AccessProviderTarget{Modes: []v1alpha1.TargetMode{v1alpha1.TargetNone}},
		},
		Status: v1alpha1.AccessProviderStatus{ObservedCatalogGeneration: 2},
	}
	apB := &v1alpha1.AccessProvider{
		ObjectMeta: metav1.ObjectMeta{Name: "provider-b"},
		Spec: v1alpha1.AccessProviderSpec{
			ServiceAccount: v1alpha1.ServiceAccountReference{Namespace: "jita-system", Name: "ctrl-b"},
			Target:         v1alpha1.AccessProviderTarget{Modes: []v1alpha1.TargetMode{v1alpha1.TargetNone}},
		},
		Status: v1alpha1.AccessProviderStatus{
			ObservedCatalogGeneration: 2,
			Grants: []v1alpha1.GrantValidationStatus{{
				Name: "deploy",
				Conditions: []metav1.Condition{{
					Type:               v1alpha1.ConditionAccepted,
					Status:             metav1.ConditionTrue,
					ObservedGeneration: 2,
					Reason:             "Accepted",
				}},
			}},
		},
	}
	// Request recorded provider-a (with grantedAt/expiresAt from prepareGrant)
	// before the catalog grant was repointed to provider-b.
	grantedAt := metav1.NewTime(now.Add(-30 * time.Second))
	expiresAt := metav1.NewTime(now.Add(14 * time.Minute))
	ar := &v1alpha1.AccessRequest{
		ObjectMeta: metav1.ObjectMeta{
			Name:              "switched-prov",
			Namespace:         "jita",
			UID:               "switched-uid",
			CreationTimestamp: metav1.NewTime(now.Add(-2 * time.Minute)),
		},
		Spec: v1alpha1.AccessRequestSpec{
			Requester:    testRequester,
			RequesterUID: testRequesterUID,
			Subject:      testRequesterSubject(),
			Grant:        "deploy",
			Reason:       "test",
		},
		Status: v1alpha1.AccessRequestStatus{
			Phase:     v1alpha1.PhaseApproved,
			Provider:  "provider-a",
			GrantRef:  "partial-ref",
			GrantedAt: &grantedAt,
			ExpiresAt: &expiresAt,
			Approvals: []v1alpha1.Approval{aliceApproval(now.Add(-time.Minute))},
		},
	}
	c := fake.NewClientBuilder().
		WithScheme(testScheme(t)).
		WithObjects(ac, apA, apB, testRequesterSA(), ar).
		WithStatusSubresource(&v1alpha1.AccessRequest{}, &v1alpha1.AccessProvider{}).
		Build()
	mockA := newMockProvider("provider-a")
	mockB := newMockProvider("provider-b")
	r := &AccessRequestReconciler{
		Client:         c,
		Providers:      []provider.Provider{mockA, mockB},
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
	if got.Status.Phase != v1alpha1.PhaseDenied || cond == nil || cond.Reason != ReasonCatalogChanged {
		t.Fatalf("got phase %q condition %+v, want Denied/%s", got.Status.Phase, cond, ReasonCatalogChanged)
	}
	_, grantedA, revokedA := mockA.snapshot()
	_, grantedB, revokedB := mockB.snapshot()
	if len(grantedA) != 0 || len(grantedB) != 0 {
		t.Fatalf("expected zero Grants on mismatch, got A=%v B=%v", grantedA, grantedB)
	}
	if len(revokedA) != 1 || revokedA[0] != "partial-ref" || len(revokedB) != 0 {
		t.Fatalf("expected Revoke on recorded provider-a only, got A=%v B=%v", revokedA, revokedB)
	}
}

func TestIdentitySourceRemovalAndRebindingRevokesApprovals(t *testing.T) {
	const webSA = "system:serviceaccount:jita-system:jita-web"
	now := time.Now().Truncate(time.Second)
	ssoApproval := v1alpha1.Approval{
		By:         "sso:sub-erin",
		RecordedBy: webSA,
		At:         metav1.NewTime(now.Add(-time.Minute)),
		Entry:      "sso-erin",
		Claims:     map[string]v1alpha1.ClaimRecord{"sub": matchedClaim("sub-erin")},
	}
	newCatalog := func(sources map[string]string) *v1alpha1.AccessCatalog {
		return &v1alpha1.AccessCatalog{
			ObjectMeta: metav1.ObjectMeta{Name: v1alpha1.DefaultAccessCatalogName, Generation: 1},
			Spec: v1alpha1.AccessCatalogSpec{
				Subjects:  []v1alpha1.Subject{saSubjectEntry("jita-requester", testRequester)},
				Approvers: testApprovers(),
				Grants: []v1alpha1.CatalogGrant{{
					Name:            "mock-deploy",
					Provider:        "mock-cloud",
					Target:          v1alpha1.TargetNone,
					DefaultDuration: metav1.Duration{Duration: 15 * time.Minute},
					MaxDuration:     metav1.Duration{Duration: time.Hour},
				}},
			},
			Status: v1alpha1.AccessCatalogStatus{Sources: sources},
		}
	}
	ap := &v1alpha1.AccessProvider{
		ObjectMeta: metav1.ObjectMeta{Name: "mock-cloud"},
		Spec: v1alpha1.AccessProviderSpec{
			ServiceAccount: v1alpha1.ServiceAccountReference{Namespace: "jita-system", Name: "jita-controller"},
			Target:         v1alpha1.AccessProviderTarget{Modes: []v1alpha1.TargetMode{v1alpha1.TargetNone}},
		},
		Status: v1alpha1.AccessProviderStatus{
			ObservedCatalogGeneration: 1,
			Grants: []v1alpha1.GrantValidationStatus{{
				Name: "mock-deploy",
				Conditions: []metav1.Condition{{
					Type:               v1alpha1.ConditionAccepted,
					Status:             metav1.ConditionTrue,
					ObservedGeneration: 1,
					Reason:             "Accepted",
				}},
			}},
		},
	}

	for _, tc := range []struct {
		name      string
		sources   map[string]string
		phase     v1alpha1.Phase
		wantPhase v1alpha1.Phase
	}{
		{
			name:      "removed source denies Approved request without granting",
			sources:   nil,
			phase:     v1alpha1.PhaseApproved,
			wantPhase: v1alpha1.PhaseDenied,
		},
		{
			name:      "rebound source denies Approved request without granting",
			sources:   map[string]string{"sso": "system:serviceaccount:jita-system:jita-web-v2"},
			phase:     v1alpha1.PhaseApproved,
			wantPhase: v1alpha1.PhaseDenied,
		},
		{
			name:      "removed source revokes Granted request",
			sources:   nil,
			phase:     v1alpha1.PhaseGranted,
			wantPhase: v1alpha1.PhaseRevoked,
		},
		{
			name:      "rebound source revokes Granted request",
			sources:   map[string]string{"sso": "system:serviceaccount:jita-system:jita-web-v2"},
			phase:     v1alpha1.PhaseGranted,
			wantPhase: v1alpha1.PhaseRevoked,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			grantedAt := metav1.NewTime(now.Add(-time.Minute))
			expiresAt := metav1.NewTime(now.Add(14 * time.Minute))
			ar := &v1alpha1.AccessRequest{
				ObjectMeta: metav1.ObjectMeta{
					Name:              "req-src",
					Namespace:         "jita",
					UID:               "req-src-uid",
					CreationTimestamp: metav1.NewTime(now.Add(-2 * time.Minute)),
				},
				Spec: v1alpha1.AccessRequestSpec{
					Requester:    testRequester,
					RequesterUID: testRequesterUID,
					Subject:      testRequesterSubject(),
					Grant:        "mock-deploy",
					Reason:       "test",
				},
				Status: v1alpha1.AccessRequestStatus{
					Phase:     tc.phase,
					Approvals: []v1alpha1.Approval{ssoApproval},
				},
			}
			if tc.phase == v1alpha1.PhaseGranted {
				ar.Status.Provider = "mock-cloud"
				ar.Status.GrantRef = "ref-1"
				ar.Status.GrantedAt = &grantedAt
				ar.Status.ExpiresAt = &expiresAt
			}
			c := fake.NewClientBuilder().
				WithScheme(testScheme(t)).
				WithObjects(newCatalog(tc.sources), ap, testRequesterSA(), ar).
				WithStatusSubresource(&v1alpha1.AccessRequest{}, &v1alpha1.AccessProvider{}).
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
			if got.Status.Phase != tc.wantPhase {
				t.Fatalf("phase = %q, want %q", got.Status.Phase, tc.wantPhase)
			}
			_, granted, revoked := mock.snapshot()
			if len(granted) != 0 {
				t.Fatalf("unexpected Grant calls: %v", granted)
			}
			if tc.phase == v1alpha1.PhaseGranted && (len(revoked) != 1 || revoked[0] != "ref-1") {
				t.Fatalf("expected Revoke(ref-1), got %v", revoked)
			}
		})
	}
}

func TestRequesterServiceAccountUIDCheck(t *testing.T) {
	now := time.Now().Truncate(time.Second)
	ac := &v1alpha1.AccessCatalog{
		ObjectMeta: metav1.ObjectMeta{Name: v1alpha1.DefaultAccessCatalogName, Generation: 1},
		Spec: v1alpha1.AccessCatalogSpec{
			Subjects:  []v1alpha1.Subject{saSubjectEntry("jita-requester", testRequester)},
			Approvers: testApprovers(),
			Grants: []v1alpha1.CatalogGrant{{
				Name:            "mock-deploy",
				Provider:        "mock-cloud",
				Target:          v1alpha1.TargetNone,
				DefaultDuration: metav1.Duration{Duration: 15 * time.Minute},
				MaxDuration:     metav1.Duration{Duration: time.Hour},
			}},
		},
	}
	ap := &v1alpha1.AccessProvider{
		ObjectMeta: metav1.ObjectMeta{Name: "mock-cloud"},
		Spec: v1alpha1.AccessProviderSpec{
			ServiceAccount: v1alpha1.ServiceAccountReference{Namespace: "jita-system", Name: "jita-controller"},
			Target:         v1alpha1.AccessProviderTarget{Modes: []v1alpha1.TargetMode{v1alpha1.TargetNone}},
		},
		Status: v1alpha1.AccessProviderStatus{
			ObservedCatalogGeneration: 1,
			Grants: []v1alpha1.GrantValidationStatus{{
				Name: "mock-deploy",
				Conditions: []metav1.Condition{{
					Type:               v1alpha1.ConditionAccepted,
					Status:             metav1.ConditionTrue,
					ObservedGeneration: 1,
					Reason:             "Accepted",
				}},
			}},
		},
	}
	replacedSA := &corev1.ServiceAccount{
		ObjectMeta: metav1.ObjectMeta{
			Name:      testRequester.Name,
			Namespace: testRequester.Namespace,
			UID:       "00000000-0000-0000-0000-000000000099",
		},
	}
	for _, tc := range []struct {
		name      string
		sa        *corev1.ServiceAccount
		phase     v1alpha1.Phase
		wantPhase v1alpha1.Phase
	}{
		{name: "replaced SA denies Approved without granting", sa: replacedSA, phase: v1alpha1.PhaseApproved, wantPhase: v1alpha1.PhaseDenied},
		{name: "deleted SA denies Pending", sa: nil, phase: v1alpha1.PhasePending, wantPhase: v1alpha1.PhaseDenied},
		{name: "replaced SA revokes Granted", sa: replacedSA, phase: v1alpha1.PhaseGranted, wantPhase: v1alpha1.PhaseRevoked},
		{name: "deleted SA revokes Granted", sa: nil, phase: v1alpha1.PhaseGranted, wantPhase: v1alpha1.PhaseRevoked},
	} {
		t.Run(tc.name, func(t *testing.T) {
			grantedAt := metav1.NewTime(now.Add(-time.Minute))
			expiresAt := metav1.NewTime(now.Add(14 * time.Minute))
			ar := &v1alpha1.AccessRequest{
				ObjectMeta: metav1.ObjectMeta{
					Name:              "req-uid",
					Namespace:         "jita",
					UID:               "req-uid-1",
					CreationTimestamp: metav1.NewTime(now.Add(-2 * time.Minute)),
				},
				Spec: v1alpha1.AccessRequestSpec{
					Requester:    testRequester,
					RequesterUID: testRequesterUID,
					Subject:      testRequesterSubject(),
					Grant:        "mock-deploy",
					Reason:       "test",
				},
				Status: v1alpha1.AccessRequestStatus{
					Phase:     tc.phase,
					Approvals: []v1alpha1.Approval{aliceApproval(now.Add(-time.Minute))},
				},
			}
			if tc.phase == v1alpha1.PhasePending {
				ar.Status.Approvals = nil
			}
			if tc.phase == v1alpha1.PhaseGranted {
				ar.Status.Provider = "mock-cloud"
				ar.Status.GrantRef = "ref-uid"
				ar.Status.GrantedAt = &grantedAt
				ar.Status.ExpiresAt = &expiresAt
			}
			objs := []client.Object{ac, ap, ar}
			if tc.sa != nil {
				objs = append(objs, tc.sa)
			}
			c := fake.NewClientBuilder().
				WithScheme(testScheme(t)).
				WithObjects(objs...).
				WithStatusSubresource(&v1alpha1.AccessRequest{}, &v1alpha1.AccessProvider{}).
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
			if got.Status.Phase != tc.wantPhase || cond == nil || cond.Reason != ReasonRequesterChanged {
				t.Fatalf("got phase %q condition %+v, want %q/%s", got.Status.Phase, cond, tc.wantPhase, ReasonRequesterChanged)
			}
			_, granted, revoked := mock.snapshot()
			if len(granted) != 0 {
				t.Fatalf("replaced/deleted SA received Grant: %v", granted)
			}
			if tc.phase == v1alpha1.PhaseGranted && (len(revoked) != 1 || revoked[0] != "ref-uid") {
				t.Fatalf("expected Revoke(ref-uid), got %v", revoked)
			}
		})
	}
}

func TestStaleAccessProviderObservedGenerationRequeuesWithoutGranting(t *testing.T) {
	now := time.Now().Truncate(time.Second)
	ac := &v1alpha1.AccessCatalog{
		ObjectMeta: metav1.ObjectMeta{Name: v1alpha1.DefaultAccessCatalogName, Generation: 5},
		Spec: v1alpha1.AccessCatalogSpec{
			Subjects:  []v1alpha1.Subject{saSubjectEntry("jita-requester", testRequester)},
			Approvers: testApprovers(),
			Grants: []v1alpha1.CatalogGrant{{
				Name:            "mock-deploy",
				Provider:        "mock-cloud",
				Target:          v1alpha1.TargetNone,
				DefaultDuration: metav1.Duration{Duration: 15 * time.Minute},
				MaxDuration:     metav1.Duration{Duration: time.Hour},
			}},
		},
	}
	// AccessProvider validated generation 4, while AccessCatalog is at generation 5.
	ap := &v1alpha1.AccessProvider{
		ObjectMeta: metav1.ObjectMeta{Name: "mock-cloud"},
		Spec: v1alpha1.AccessProviderSpec{
			ServiceAccount: v1alpha1.ServiceAccountReference{Namespace: "jita-system", Name: "jita-controller"},
			Target:         v1alpha1.AccessProviderTarget{Modes: []v1alpha1.TargetMode{v1alpha1.TargetNone}},
		},
		Status: v1alpha1.AccessProviderStatus{
			ObservedCatalogGeneration: 4,
			Grants: []v1alpha1.GrantValidationStatus{{
				Name: "mock-deploy",
				Conditions: []metav1.Condition{{
					Type:               v1alpha1.ConditionAccepted,
					Status:             metav1.ConditionTrue,
					ObservedGeneration: 4,
					Reason:             "Accepted",
				}},
			}},
		},
	}
	ar := &v1alpha1.AccessRequest{
		ObjectMeta: metav1.ObjectMeta{
			Name:              "req-stale",
			Namespace:         "jita",
			UID:               "req-stale-uid",
			CreationTimestamp: metav1.NewTime(now.Add(-2 * time.Minute)),
		},
		Spec: v1alpha1.AccessRequestSpec{
			Requester:    testRequester,
			RequesterUID: testRequesterUID,
			Subject:      testRequesterSubject(),
			Grant:        "mock-deploy",
			Reason:       "test",
		},
		Status: v1alpha1.AccessRequestStatus{
			Phase:     v1alpha1.PhaseApproved,
			Approvals: []v1alpha1.Approval{aliceApproval(now.Add(-time.Minute))},
		},
	}
	c := fake.NewClientBuilder().
		WithScheme(testScheme(t)).
		WithObjects(ac, ap, testRequesterSA(), ar).
		WithStatusSubresource(&v1alpha1.AccessRequest{}, &v1alpha1.AccessProvider{}).
		Build()
	mock := newMockProvider("mock-cloud")
	r := &AccessRequestReconciler{
		Client:         c,
		Providers:      []provider.Provider{mock},
		Namespace:      "jita",
		PendingTimeout: time.Hour,
		Clock:          func() time.Time { return now },
	}
	res, err := r.Reconcile(context.Background(), ctrl.Request{NamespacedName: client.ObjectKeyFromObject(ar)})
	if err != nil || res.RequeueAfter <= 0 {
		t.Fatalf("Reconcile with stale observedGeneration = %+v, %v; want requeue without error", res, err)
	}
	var got v1alpha1.AccessRequest
	if err := c.Get(context.Background(), client.ObjectKeyFromObject(ar), &got); err != nil {
		t.Fatalf("get request: %v", err)
	}
	if got.Status.Phase != v1alpha1.PhaseApproved {
		t.Fatalf("phase = %q, want Approved while waiting for fresh validation", got.Status.Phase)
	}
	if _, granted, _ := mock.snapshot(); len(granted) != 0 {
		t.Fatalf("provider granted %v before observedGeneration caught up", granted)
	}

	// Once AccessProvider catches up to generation 5, reconciling grants the request.
	ap.Status.ObservedCatalogGeneration = 5
	ap.Status.Grants[0].Conditions[0].ObservedGeneration = 5
	if err := c.Status().Update(context.Background(), ap); err != nil {
		t.Fatalf("update AccessProvider status: %v", err)
	}
	if _, err := r.Reconcile(context.Background(), ctrl.Request{NamespacedName: client.ObjectKeyFromObject(ar)}); err != nil {
		t.Fatalf("reconcile after catchup: %v", err)
	}
	if err := c.Get(context.Background(), client.ObjectKeyFromObject(ar), &got); err != nil {
		t.Fatalf("get request: %v", err)
	}
	if got.Status.Phase != v1alpha1.PhaseGranted {
		t.Fatalf("phase after catchup = %q, want Granted", got.Status.Phase)
	}
}

func TestStaleAccessProviderCatalogUIDAndSummaryGenerationRequeueWithoutGranting(t *testing.T) {
	now := time.Now().Truncate(time.Second)
	for _, tc := range []struct {
		name             string
		catUID           types.UID
		catGen           int64
		summaryGen       int64
		summaryUID       string
		grantUID         string
		grantObservedGen int64
	}{
		{
			name:             "recreated catalog same generation new UID",
			catUID:           "cat-uid-new",
			catGen:           1,
			summaryGen:       1,
			summaryUID:       "cat-uid-old",
			grantUID:         "cat-uid-old",
			grantObservedGen: 1,
		},
		{
			name:             "summary observedCatalogGeneration stale while per-grant matches",
			catUID:           "cat-uid-1",
			catGen:           5,
			summaryGen:       4,
			summaryUID:       "cat-uid-1",
			grantUID:         "cat-uid-1",
			grantObservedGen: 5,
		},
		{
			name:             "per-grant observedCatalogUID stale while summary matches",
			catUID:           "cat-uid-new",
			catGen:           2,
			summaryGen:       2,
			summaryUID:       "cat-uid-new",
			grantUID:         "cat-uid-old",
			grantObservedGen: 2,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ac := &v1alpha1.AccessCatalog{
				ObjectMeta: metav1.ObjectMeta{Name: v1alpha1.DefaultAccessCatalogName, UID: tc.catUID, Generation: tc.catGen},
				Spec: v1alpha1.AccessCatalogSpec{
					Subjects:  []v1alpha1.Subject{saSubjectEntry("jita-requester", testRequester)},
					Approvers: testApprovers(),
					Grants: []v1alpha1.CatalogGrant{{
						Name:            "mock-deploy",
						Provider:        "mock-cloud",
						Target:          v1alpha1.TargetNone,
						DefaultDuration: metav1.Duration{Duration: 15 * time.Minute},
						MaxDuration:     metav1.Duration{Duration: time.Hour},
					}},
				},
			}
			ap := &v1alpha1.AccessProvider{
				ObjectMeta: metav1.ObjectMeta{Name: "mock-cloud"},
				Spec: v1alpha1.AccessProviderSpec{
					ServiceAccount: v1alpha1.ServiceAccountReference{Namespace: "jita-system", Name: "jita-controller"},
					Target:         v1alpha1.AccessProviderTarget{Modes: []v1alpha1.TargetMode{v1alpha1.TargetNone}},
				},
				Status: v1alpha1.AccessProviderStatus{
					ObservedCatalogGeneration: tc.summaryGen,
					ObservedCatalogUID:        tc.summaryUID,
					Grants: []v1alpha1.GrantValidationStatus{{
						Name:               "mock-deploy",
						ObservedCatalogUID: tc.grantUID,
						Conditions: []metav1.Condition{{
							Type:               v1alpha1.ConditionAccepted,
							Status:             metav1.ConditionTrue,
							ObservedGeneration: tc.grantObservedGen,
							Reason:             "Accepted",
						}},
					}},
				},
			}
			ar := &v1alpha1.AccessRequest{
				ObjectMeta: metav1.ObjectMeta{
					Name:              "req-uid-stale",
					Namespace:         "jita",
					UID:               "req-uid-stale-uid",
					CreationTimestamp: metav1.NewTime(now.Add(-2 * time.Minute)),
				},
				Spec: v1alpha1.AccessRequestSpec{
					Requester:    testRequester,
					RequesterUID: testRequesterUID,
					Subject:      testRequesterSubject(),
					Grant:        "mock-deploy",
					Reason:       "test",
				},
				Status: v1alpha1.AccessRequestStatus{
					Phase:     v1alpha1.PhaseApproved,
					Approvals: []v1alpha1.Approval{aliceApproval(now.Add(-time.Minute))},
				},
			}
			c := fake.NewClientBuilder().
				WithScheme(testScheme(t)).
				WithObjects(ac, ap, testRequesterSA(), ar).
				WithStatusSubresource(&v1alpha1.AccessRequest{}, &v1alpha1.AccessProvider{}).
				Build()
			mock := newMockProvider("mock-cloud")
			r := &AccessRequestReconciler{
				Client:         c,
				Providers:      []provider.Provider{mock},
				Namespace:      "jita",
				PendingTimeout: time.Hour,
				Clock:          func() time.Time { return now },
			}
			res, err := r.Reconcile(context.Background(), ctrl.Request{NamespacedName: client.ObjectKeyFromObject(ar)})
			if err != nil || res.RequeueAfter <= 0 {
				t.Fatalf("Reconcile with %s = %+v, %v; want requeue", tc.name, res, err)
			}
			if _, granted, _ := mock.snapshot(); len(granted) != 0 {
				t.Fatalf("provider granted %v despite stale catalog UID/generation", granted)
			}
		})
	}
}

type flakyGrantMockProvider struct {
	*mockProvider
	failGrantCount int
	validateHook   func()
}

func (f *flakyGrantMockProvider) Validate(ctx context.Context, ar *v1alpha1.AccessRequest, g v1alpha1.CatalogGrant) error {
	if f.validateHook != nil {
		f.validateHook()
	}
	return f.mockProvider.Validate(ctx, ar, g)
}

func (f *flakyGrantMockProvider) Grant(ctx context.Context, req provider.GrantContext) error {
	if f.failGrantCount > 0 {
		f.failGrantCount--
		return errors.New("transient backend error")
	}
	return f.mockProvider.Grant(ctx, req)
}

func TestPendingApprovalRecordsApprovedAtAndRetriesPastDeadline(t *testing.T) {
	created := time.Now().UTC().Truncate(time.Second)
	now := created.Add(50 * time.Minute)
	ac := &v1alpha1.AccessCatalog{
		ObjectMeta: metav1.ObjectMeta{Name: v1alpha1.DefaultAccessCatalogName, UID: "cat-1", Generation: 1},
		Spec: v1alpha1.AccessCatalogSpec{
			Subjects:  []v1alpha1.Subject{saSubjectEntry("jita-requester", testRequester)},
			Approvers: testApprovers(),
			Grants: []v1alpha1.CatalogGrant{{
				Name:            "mock-deploy",
				Provider:        "mock-cloud",
				Target:          v1alpha1.TargetNone,
				DefaultDuration: metav1.Duration{Duration: 15 * time.Minute},
				MaxDuration:     metav1.Duration{Duration: time.Hour},
			}},
		},
	}
	ap := &v1alpha1.AccessProvider{
		ObjectMeta: metav1.ObjectMeta{Name: "mock-cloud"},
		Spec: v1alpha1.AccessProviderSpec{
			ServiceAccount: v1alpha1.ServiceAccountReference{Namespace: "jita-system", Name: "jita-controller"},
			Target:         v1alpha1.AccessProviderTarget{Modes: []v1alpha1.TargetMode{v1alpha1.TargetNone}},
		},
		Status: v1alpha1.AccessProviderStatus{
			ObservedCatalogGeneration: 1,
			ObservedCatalogUID:        "cat-1",
			Grants: []v1alpha1.GrantValidationStatus{{
				Name:               "mock-deploy",
				ObservedCatalogUID: "cat-1",
				Conditions: []metav1.Condition{{
					Type:               v1alpha1.ConditionAccepted,
					Status:             metav1.ConditionTrue,
					ObservedGeneration: 1,
					Reason:             "Accepted",
				}},
			}},
		},
	}
	ar := &v1alpha1.AccessRequest{
		ObjectMeta: metav1.ObjectMeta{
			Name:              "on-time-retry",
			Namespace:         "jita",
			UID:               "on-time-retry-uid",
			CreationTimestamp: metav1.NewTime(created),
		},
		Spec: v1alpha1.AccessRequestSpec{
			Requester:    testRequester,
			RequesterUID: testRequesterUID,
			Subject:      testRequesterSubject(),
			Grant:        "mock-deploy",
			Reason:       "test",
		},
		Status: v1alpha1.AccessRequestStatus{
			Phase:     v1alpha1.PhasePending,
			Approvals: []v1alpha1.Approval{aliceApproval(now.Add(-time.Minute))},
		},
	}
	c := fake.NewClientBuilder().
		WithScheme(testScheme(t)).
		WithObjects(ac, ap, testRequesterSA(), ar).
		WithStatusSubresource(&v1alpha1.AccessRequest{}, &v1alpha1.AccessProvider{}).
		Build()
	mock := &flakyGrantMockProvider{mockProvider: newMockProvider("mock-cloud"), failGrantCount: 1}
	r := &AccessRequestReconciler{
		Client:         c,
		Providers:      []provider.Provider{mock},
		Namespace:      "jita",
		PendingTimeout: time.Hour,
		Clock:          func() time.Time { return now },
	}

	// Reconcile 1 (before deadline): Pending -> Approved, stamps status.approvedAt.
	if _, err := r.Reconcile(context.Background(), ctrl.Request{NamespacedName: client.ObjectKeyFromObject(ar)}); err != nil {
		t.Fatalf("reconcile Pending->Approved: %v", err)
	}
	var got v1alpha1.AccessRequest
	if err := c.Get(context.Background(), client.ObjectKeyFromObject(ar), &got); err != nil {
		t.Fatalf("get request: %v", err)
	}
	if got.Status.Phase != v1alpha1.PhaseApproved || got.Status.ApprovedAt == nil || !got.Status.ApprovedAt.Time.Equal(now) {
		t.Fatalf("after Pending->Approved: phase=%q approvedAt=%v, want Approved and %v", got.Status.Phase, got.Status.ApprovedAt, now)
	}

	// Advance clock past the 1h pending deadline; first Grant attempt fails
	// transiently after prepareGrant set status.expiresAt, so it schedules an
	// expiry-capped requeue instead of returning a bare error.
	now = created.Add(65 * time.Minute)
	res, err := r.Reconcile(context.Background(), ctrl.Request{NamespacedName: client.ObjectKeyFromObject(ar)})
	if err != nil {
		t.Fatalf("expected expiry-capped requeue (nil error) on transient Grant failure, got %v", err)
	}
	if res.RequeueAfter <= 0 {
		t.Fatalf("expected positive RequeueAfter on transient Grant failure, got %s", res.RequeueAfter)
	}
	if err := c.Get(context.Background(), client.ObjectKeyFromObject(ar), &got); err != nil {
		t.Fatalf("get request after failed grant: %v", err)
	}
	if got.Status.Phase != v1alpha1.PhaseApproved {
		t.Fatalf("phase after transient grant failure = %q, want Approved", got.Status.Phase)
	}

	// Retry even further past the pending deadline: status.approvedAt proves on-time
	// approval so provisioning succeeds instead of expiring.
	now = created.Add(75 * time.Minute)
	if _, err := r.Reconcile(context.Background(), ctrl.Request{NamespacedName: client.ObjectKeyFromObject(ar)}); err != nil {
		t.Fatalf("reconcile retry past deadline: %v", err)
	}
	if err := c.Get(context.Background(), client.ObjectKeyFromObject(ar), &got); err != nil {
		t.Fatalf("get request after retry: %v", err)
	}
	if got.Status.Phase != v1alpha1.PhaseGranted {
		t.Fatalf("phase after retry past deadline = %q, want Granted", got.Status.Phase)
	}
	if _, granted, _ := mock.snapshot(); len(granted) != 1 {
		t.Fatalf("expected 1 successful Grant call, got %v", granted)
	}
}

func TestPendingRechecksDeadlineBeforeTransitioningToApproved(t *testing.T) {
	created := time.Now().UTC().Truncate(time.Second)
	now := created.Add(59*time.Minute + 59*time.Second)
	ac := &v1alpha1.AccessCatalog{
		ObjectMeta: metav1.ObjectMeta{Name: v1alpha1.DefaultAccessCatalogName, UID: "cat-1", Generation: 1},
		Spec: v1alpha1.AccessCatalogSpec{
			Subjects:  []v1alpha1.Subject{saSubjectEntry("jita-requester", testRequester)},
			Approvers: testApprovers(),
			Grants: []v1alpha1.CatalogGrant{{
				Name:            "mock-deploy",
				Provider:        "mock-cloud",
				Target:          v1alpha1.TargetNone,
				DefaultDuration: metav1.Duration{Duration: 15 * time.Minute},
				MaxDuration:     metav1.Duration{Duration: time.Hour},
			}},
		},
	}
	ap := &v1alpha1.AccessProvider{
		ObjectMeta: metav1.ObjectMeta{Name: "mock-cloud"},
		Spec: v1alpha1.AccessProviderSpec{
			ServiceAccount: v1alpha1.ServiceAccountReference{Namespace: "jita-system", Name: "jita-controller"},
			Target:         v1alpha1.AccessProviderTarget{Modes: []v1alpha1.TargetMode{v1alpha1.TargetNone}},
		},
		Status: v1alpha1.AccessProviderStatus{
			ObservedCatalogGeneration: 1,
			ObservedCatalogUID:        "cat-1",
			Grants: []v1alpha1.GrantValidationStatus{{
				Name:               "mock-deploy",
				ObservedCatalogUID: "cat-1",
				Conditions: []metav1.Condition{{
					Type:               v1alpha1.ConditionAccepted,
					Status:             metav1.ConditionTrue,
					ObservedGeneration: 1,
					Reason:             "Accepted",
				}},
			}},
		},
	}
	ar := &v1alpha1.AccessRequest{
		ObjectMeta: metav1.ObjectMeta{
			Name:              "raced-deadline",
			Namespace:         "jita",
			UID:               "raced-deadline-uid",
			CreationTimestamp: metav1.NewTime(created),
		},
		Spec: v1alpha1.AccessRequestSpec{
			Requester:    testRequester,
			RequesterUID: testRequesterUID,
			Subject:      testRequesterSubject(),
			Grant:        "mock-deploy",
			Reason:       "test",
		},
		Status: v1alpha1.AccessRequestStatus{
			Phase:     v1alpha1.PhasePending,
			Approvals: []v1alpha1.Approval{aliceApproval(now.Add(-time.Minute))},
		},
	}
	c := fake.NewClientBuilder().
		WithScheme(testScheme(t)).
		WithObjects(ac, ap, testRequesterSA(), ar).
		WithStatusSubresource(&v1alpha1.AccessRequest{}, &v1alpha1.AccessProvider{}).
		Build()
	// Advance clock across the deadline while Validate runs, right before Pending->Approved.
	mock := &flakyGrantMockProvider{
		mockProvider: newMockProvider("mock-cloud"),
		validateHook: func() { now = created.Add(time.Hour + time.Second) },
	}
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
	if got.Status.Phase != v1alpha1.PhaseExpired || got.Status.ApprovedAt != nil || cond == nil || cond.Reason != "ApprovalTimedOut" {
		t.Fatalf("got phase=%q approvedAt=%v cond=%+v, want Expired/nil/ApprovalTimedOut", got.Status.Phase, got.Status.ApprovedAt, cond)
	}
}

func TestLiveIdentitySourceCheckedEvenWhenMirrorStale(t *testing.T) {
	const webSA = "system:serviceaccount:jita-system:jita-web"
	now := time.Now().Truncate(time.Second)
	ssoApproval := v1alpha1.Approval{
		By:         "sso:sub-erin",
		RecordedBy: webSA,
		At:         metav1.NewTime(now.Add(-time.Minute)),
		Entry:      "sso-erin",
		Claims:     map[string]v1alpha1.ClaimRecord{"sub": matchedClaim("sub-erin")},
	}
	ac := &v1alpha1.AccessCatalog{
		ObjectMeta: metav1.ObjectMeta{Name: v1alpha1.DefaultAccessCatalogName, UID: "cat-1", Generation: 1},
		Spec: v1alpha1.AccessCatalogSpec{
			Subjects:  []v1alpha1.Subject{saSubjectEntry("jita-requester", testRequester)},
			Approvers: testApprovers(),
			Grants: []v1alpha1.CatalogGrant{{
				Name:            "mock-deploy",
				Provider:        "mock-cloud",
				Target:          v1alpha1.TargetNone,
				DefaultDuration: metav1.Duration{Duration: 15 * time.Minute},
				MaxDuration:     metav1.Duration{Duration: time.Hour},
			}},
		},
		// Deliberately keep the stale mirror pointing at jita-web.
		Status: v1alpha1.AccessCatalogStatus{
			Sources: map[string]string{"sso": webSA},
		},
	}
	ap := &v1alpha1.AccessProvider{
		ObjectMeta: metav1.ObjectMeta{Name: "mock-cloud"},
		Spec: v1alpha1.AccessProviderSpec{
			ServiceAccount: v1alpha1.ServiceAccountReference{Namespace: "jita-system", Name: "jita-controller"},
			Target:         v1alpha1.AccessProviderTarget{Modes: []v1alpha1.TargetMode{v1alpha1.TargetNone}},
		},
		Status: v1alpha1.AccessProviderStatus{
			ObservedCatalogGeneration: 1,
			ObservedCatalogUID:        "cat-1",
			Grants: []v1alpha1.GrantValidationStatus{{
				Name:               "mock-deploy",
				ObservedCatalogUID: "cat-1",
				Conditions: []metav1.Condition{{
					Type:               v1alpha1.ConditionAccepted,
					Status:             metav1.ConditionTrue,
					ObservedGeneration: 1,
					Reason:             "Accepted",
				}},
			}},
		},
	}
	delTime := metav1.NewTime(now.Add(-5 * time.Second))
	for _, tc := range []struct {
		name      string
		liveSrc   *v1alpha1.IdentitySource
		phase     v1alpha1.Phase
		wantPhase v1alpha1.Phase
	}{
		{
			name:      "missing live IdentitySource denies Approved despite stale mirror",
			liveSrc:   nil,
			phase:     v1alpha1.PhaseApproved,
			wantPhase: v1alpha1.PhaseDenied,
		},
		{
			name: "terminating live IdentitySource denies Approved despite stale mirror",
			liveSrc: &v1alpha1.IdentitySource{
				ObjectMeta: metav1.ObjectMeta{Name: "sso", DeletionTimestamp: &delTime, Finalizers: []string{"test/hold"}},
				Spec:       v1alpha1.IdentitySourceSpec{ServiceAccount: v1alpha1.ServiceAccountReference{Namespace: "jita-system", Name: "jita-web"}},
			},
			phase:     v1alpha1.PhaseApproved,
			wantPhase: v1alpha1.PhaseDenied,
		},
		{
			name: "rebound live IdentitySource denies Approved despite stale mirror",
			liveSrc: &v1alpha1.IdentitySource{
				ObjectMeta: metav1.ObjectMeta{Name: "sso"},
				Spec:       v1alpha1.IdentitySourceSpec{ServiceAccount: v1alpha1.ServiceAccountReference{Namespace: "jita-system", Name: "jita-web-v2"}},
			},
			phase:     v1alpha1.PhaseApproved,
			wantPhase: v1alpha1.PhaseDenied,
		},
		{
			name:      "missing live IdentitySource revokes Granted despite stale mirror",
			liveSrc:   nil,
			phase:     v1alpha1.PhaseGranted,
			wantPhase: v1alpha1.PhaseRevoked,
		},
		{
			name: "terminating live IdentitySource revokes Granted despite stale mirror",
			liveSrc: &v1alpha1.IdentitySource{
				ObjectMeta: metav1.ObjectMeta{Name: "sso", DeletionTimestamp: &delTime, Finalizers: []string{"test/hold"}},
				Spec:       v1alpha1.IdentitySourceSpec{ServiceAccount: v1alpha1.ServiceAccountReference{Namespace: "jita-system", Name: "jita-web"}},
			},
			phase:     v1alpha1.PhaseGranted,
			wantPhase: v1alpha1.PhaseRevoked,
		},
		{
			name: "rebound live IdentitySource revokes Granted despite stale mirror",
			liveSrc: &v1alpha1.IdentitySource{
				ObjectMeta: metav1.ObjectMeta{Name: "sso"},
				Spec:       v1alpha1.IdentitySourceSpec{ServiceAccount: v1alpha1.ServiceAccountReference{Namespace: "jita-system", Name: "jita-web-v2"}},
			},
			phase:     v1alpha1.PhaseGranted,
			wantPhase: v1alpha1.PhaseRevoked,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			grantedAt := metav1.NewTime(now.Add(-time.Minute))
			expiresAt := metav1.NewTime(now.Add(14 * time.Minute))
			ar := &v1alpha1.AccessRequest{
				ObjectMeta: metav1.ObjectMeta{
					Name:              "req-live-src",
					Namespace:         "jita",
					UID:               "req-live-src-uid",
					CreationTimestamp: metav1.NewTime(now.Add(-2 * time.Minute)),
				},
				Spec: v1alpha1.AccessRequestSpec{
					Requester:    testRequester,
					RequesterUID: testRequesterUID,
					Subject:      testRequesterSubject(),
					Grant:        "mock-deploy",
					Reason:       "test",
				},
				Status: v1alpha1.AccessRequestStatus{
					Phase:     tc.phase,
					Approvals: []v1alpha1.Approval{ssoApproval},
				},
			}
			if tc.phase == v1alpha1.PhaseGranted {
				ar.Status.Provider = "mock-cloud"
				ar.Status.GrantRef = "ref-live-1"
				ar.Status.GrantedAt = &grantedAt
				ar.Status.ExpiresAt = &expiresAt
			}
			objs := []client.Object{ac.DeepCopy(), ap.DeepCopy(), testRequesterSA(), ar}
			if tc.liveSrc != nil {
				objs = append(objs, tc.liveSrc.DeepCopy())
			}
			c := fake.NewClientBuilder().
				WithScheme(testScheme(t)).
				WithObjects(objs...).
				WithStatusSubresource(&v1alpha1.AccessRequest{}, &v1alpha1.AccessProvider{}).
				Build()
			mock := newMockProvider("mock-cloud")
			r := &AccessRequestReconciler{
				Client:         c,
				APIReader:      c,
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
			if got.Status.Phase != tc.wantPhase {
				t.Fatalf("phase = %q, want %q", got.Status.Phase, tc.wantPhase)
			}
			_, granted, revoked := mock.snapshot()
			if len(granted) != 0 {
				t.Fatalf("unexpected Grant calls: %v", granted)
			}
			if tc.phase == v1alpha1.PhaseGranted && (len(revoked) != 1 || revoked[0] != "ref-live-1") {
				t.Fatalf("expected Revoke(ref-live-1), got %v", revoked)
			}
		})
	}
}

func TestProviderSyncReconcilerIndependentFailClosedCap(t *testing.T) {
	ac := &v1alpha1.AccessCatalog{
		ObjectMeta: metav1.ObjectMeta{Name: v1alpha1.DefaultAccessCatalogName, Generation: 2},
		Status: v1alpha1.AccessCatalogStatus{
			Providers: map[string]v1alpha1.AccessProviderBinding{
				"stale-prov": {Username: "system:serviceaccount:jita-system:stale", TargetModes: []v1alpha1.TargetMode{v1alpha1.TargetNone}},
			},
			Sources: map[string]string{
				"sso":        "system:serviceaccount:jita-system:jita-web",
				"removed-is": "system:serviceaccount:jita-system:old-web",
			},
		},
	}

	// Create 65 active AccessProviders and 1 IdentitySource (sso).
	// Providers overflow must fail closed (clear status.providers, set ProvidersSynced=False,
	// emit Warning event) while still propagating the removal of removed-is in status.sources!
	objs := []client.Object{ac}
	for i := range v1alpha1.MaxCatalogStatusRegistrations + 1 {
		objs = append(objs, &v1alpha1.AccessProvider{
			ObjectMeta: metav1.ObjectMeta{Name: fmt.Sprintf("prov-%02d", i)},
			Spec: v1alpha1.AccessProviderSpec{
				ServiceAccount: v1alpha1.ServiceAccountReference{Namespace: "jita-system", Name: fmt.Sprintf("sa-%02d", i)},
				Target:         v1alpha1.AccessProviderTarget{Modes: []v1alpha1.TargetMode{v1alpha1.TargetNone}},
			},
		})
	}
	objs = append(objs, &v1alpha1.IdentitySource{
		ObjectMeta: metav1.ObjectMeta{Name: "sso"},
		Spec: v1alpha1.IdentitySourceSpec{
			ServiceAccount: v1alpha1.ServiceAccountReference{Namespace: "jita-system", Name: "jita-web-v2"},
		},
	})

	c := fake.NewClientBuilder().
		WithScheme(testScheme(t)).
		WithObjects(objs...).
		WithStatusSubresource(&v1alpha1.AccessCatalog{}).
		Build()
	rec := events.NewFakeRecorder(16)
	r := &ProviderSyncReconciler{Client: c, APIReader: c, Recorder: rec}

	if _, err := r.Reconcile(context.Background(), ctrl.Request{NamespacedName: types.NamespacedName{Name: v1alpha1.DefaultAccessCatalogName}}); err != nil {
		t.Fatalf("reconcile provider overflow: %v", err)
	}
	var got v1alpha1.AccessCatalog
	if err := c.Get(context.Background(), types.NamespacedName{Name: v1alpha1.DefaultAccessCatalogName}, &got); err != nil {
		t.Fatalf("get catalog: %v", err)
	}
	if len(got.Status.Providers) != 0 {
		t.Fatalf("expected empty status.providers on overflow (fail closed), got %d entries", len(got.Status.Providers))
	}
	if len(got.Status.Sources) != 1 || got.Status.Sources["sso"] != "system:serviceaccount:jita-system:jita-web-v2" {
		t.Fatalf("expected status.sources to propagate rebind and delete removed-is despite provider overflow, got %+v", got.Status.Sources)
	}
	provCond := meta.FindStatusCondition(got.Status.Conditions, v1alpha1.ConditionProvidersSynced)
	srcCond := meta.FindStatusCondition(got.Status.Conditions, v1alpha1.ConditionSourcesSynced)
	if provCond == nil || provCond.Status != metav1.ConditionFalse || provCond.Reason != ReasonProvidersCapExceeded {
		t.Fatalf("ProvidersSynced condition = %+v, want False/%s", provCond, ReasonProvidersCapExceeded)
	}
	if srcCond == nil || srcCond.Status != metav1.ConditionTrue {
		t.Fatalf("SourcesSynced condition = %+v, want True", srcCond)
	}
	select {
	case ev := <-rec.Events:
		if !containsAll(ev, corev1.EventTypeWarning, ReasonProvidersCapExceeded) {
			t.Fatalf("unexpected provider overflow event: %q", ev)
		}
	default:
		t.Fatal("expected Warning event for provider cap overflow")
	}

	// Now delete 2 providers (back to 63) and create 65 IdentitySources (64 + existing sso).
	// Sources overflow must fail closed (clear status.sources, set SourcesSynced=False,
	// emit Warning event) while providers recover and sync cleanly!
	for _, name := range []string{"prov-63", "prov-64"} {
		if err := c.Delete(context.Background(), &v1alpha1.AccessProvider{ObjectMeta: metav1.ObjectMeta{Name: name}}); err != nil {
			t.Fatalf("delete %s: %v", name, err)
		}
	}
	for i := range v1alpha1.MaxCatalogStatusRegistrations {
		if err := c.Create(context.Background(), &v1alpha1.IdentitySource{
			ObjectMeta: metav1.ObjectMeta{Name: fmt.Sprintf("src-%02d", i)},
			Spec: v1alpha1.IdentitySourceSpec{
				ServiceAccount: v1alpha1.ServiceAccountReference{Namespace: "jita-system", Name: fmt.Sprintf("src-sa-%02d", i)},
			},
		}); err != nil {
			t.Fatalf("create src-%02d: %v", i, err)
		}
	}
	if _, err := r.Reconcile(context.Background(), ctrl.Request{NamespacedName: types.NamespacedName{Name: v1alpha1.DefaultAccessCatalogName}}); err != nil {
		t.Fatalf("reconcile source overflow: %v", err)
	}
	if err := c.Get(context.Background(), types.NamespacedName{Name: v1alpha1.DefaultAccessCatalogName}, &got); err != nil {
		t.Fatalf("get catalog after source overflow: %v", err)
	}
	if len(got.Status.Providers) != v1alpha1.MaxCatalogStatusRegistrations-1 {
		t.Fatalf("expected %d providers synced after recovery, got %d", v1alpha1.MaxCatalogStatusRegistrations-1, len(got.Status.Providers))
	}
	if len(got.Status.Sources) != 0 {
		t.Fatalf("expected empty status.sources on overflow (fail closed), got %d entries", len(got.Status.Sources))
	}
	provCond = meta.FindStatusCondition(got.Status.Conditions, v1alpha1.ConditionProvidersSynced)
	srcCond = meta.FindStatusCondition(got.Status.Conditions, v1alpha1.ConditionSourcesSynced)
	if provCond == nil || provCond.Status != metav1.ConditionTrue {
		t.Fatalf("ProvidersSynced condition after recovery = %+v, want True", provCond)
	}
	if srcCond == nil || srcCond.Status != metav1.ConditionFalse || srcCond.Reason != ReasonSourcesCapExceeded {
		t.Fatalf("SourcesSynced condition = %+v, want False/%s", srcCond, ReasonSourcesCapExceeded)
	}
	select {
	case ev := <-rec.Events:
		if !containsAll(ev, corev1.EventTypeWarning, ReasonSourcesCapExceeded) {
			t.Fatalf("unexpected source overflow event: %q", ev)
		}
	default:
		t.Fatal("expected Warning event for source cap overflow")
	}
}
