package controller

import (
	"context"
	"errors"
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
			prov := &k8sprovider.Provider{Client: c, APIReader: c, ForbiddenNamespaces: []string{"jita", "jita-system"}}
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
		ObjectMeta: metav1.ObjectMeta{Name: v1alpha1.DefaultAccessCatalogName, Generation: 3},
		Spec: v1alpha1.AccessCatalogSpec{
			Grants: []v1alpha1.CatalogGrant{
				{Name: "good", Provider: "mock", Target: v1alpha1.TargetRequired},
				{Name: "bad-cfg", Provider: "mock", Target: v1alpha1.TargetRequired},
				{Name: "bad-mode", Provider: "mock", Target: v1alpha1.TargetNone},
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
	c := fake.NewClientBuilder().
		WithScheme(testScheme(t)).
		WithObjects(ac, ap).
		WithStatusSubresource(&v1alpha1.AccessProvider{}).
		Build()
	r := &GrantStatusReconciler{
		Client:   c,
		Provider: &validatingMockProvider{mockProvider: newMockProvider("mock"), failGrant: "bad-cfg"},
	}
	if _, err := r.Reconcile(context.Background(), ctrl.Request{NamespacedName: types.NamespacedName{Name: "mock"}}); err != nil {
		t.Fatalf("reconcile: %v", err)
	}
	var got v1alpha1.AccessProvider
	if err := c.Get(context.Background(), types.NamespacedName{Name: "mock"}, &got); err != nil {
		t.Fatalf("get AccessProvider: %v", err)
	}
	if got.Status.ObservedCatalogGeneration != 3 || len(got.Status.Grants) != 3 {
		t.Fatalf("unexpected AccessProvider status: %+v", got.Status)
	}
	want := map[string]struct {
		status metav1.ConditionStatus
		reason string
	}{
		"good":     {metav1.ConditionTrue, "Accepted"},
		"bad-cfg":  {metav1.ConditionFalse, "InvalidConfig"},
		"bad-mode": {metav1.ConditionFalse, "UnsupportedTargetMode"},
	}
	for _, g := range got.Status.Grants {
		cond := meta.FindStatusCondition(g.Conditions, v1alpha1.ConditionAccepted)
		w, ok := want[g.Name]
		if !ok || cond == nil || cond.Status != w.status || cond.Reason != w.reason {
			t.Fatalf("grant %q condition = %+v, want %+v", g.Name, cond, w)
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
