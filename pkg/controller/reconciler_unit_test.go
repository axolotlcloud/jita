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
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"

	"github.com/axolotlcloud/jita/api/v1alpha1"
	"github.com/axolotlcloud/jita/pkg/provider"
	k8sprovider "github.com/axolotlcloud/jita/pkg/provider/kubernetes"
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
				Target:          v1alpha1.TargetNone,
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
			ApprovedBy: "kubernetes:alice",
			Approver:   aliceApprover(),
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

func TestReconcileRetriesTransientNamespaceGetError(t *testing.T) {
	now := time.Now().Truncate(time.Second)
	ac := &v1alpha1.AccessCatalog{
		ObjectMeta: metav1.ObjectMeta{Name: v1alpha1.DefaultAccessCatalogName},
		Spec: v1alpha1.AccessCatalogSpec{
			Subjects:  []v1alpha1.ServiceAccountReference{testRequester},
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

	transientErr := apierrors.NewInternalError(errors.New("apiserver temporarily unavailable"))
	approvedAt := metav1.NewTime(now.Add(-time.Minute))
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
				Spec:       v1alpha1.AccessRequestSpec{Requester: testRequester, Grant: "unprotected-admin", Target: "app", Reason: "test"},
				Status:     v1alpha1.AccessRequestStatus{Phase: v1alpha1.PhasePending},
			},
		},
		{
			name:  "Approved stays Approved",
			phase: v1alpha1.PhaseApproved,
			ar: &v1alpha1.AccessRequest{
				ObjectMeta: metav1.ObjectMeta{Name: "req-approved", Namespace: "jita", UID: "uid-approved", CreationTimestamp: metav1.NewTime(now.Add(-2 * time.Minute))},
				Spec:       v1alpha1.AccessRequestSpec{Requester: testRequester, Grant: "unprotected-admin", Target: "app", Reason: "test"},
				Status:     v1alpha1.AccessRequestStatus{Phase: v1alpha1.PhaseApproved, ApprovedBy: "alice", ApprovedAt: &approvedAt},
			},
		},
		{
			name:  "Granted stays Granted and keeps its RoleBinding",
			phase: v1alpha1.PhaseGranted,
			ar: &v1alpha1.AccessRequest{
				ObjectMeta: metav1.ObjectMeta{Name: "req-granted", Namespace: "jita", UID: "uid-granted", CreationTimestamp: metav1.NewTime(now.Add(-2 * time.Minute))},
				Spec:       v1alpha1.AccessRequestSpec{Requester: testRequester, Grant: "unprotected-admin", Target: "app", Reason: "test"},
				Status: v1alpha1.AccessRequestStatus{
					Phase:      v1alpha1.PhaseGranted,
					ApprovedBy: "alice",
					ApprovedAt: &approvedAt,
					Provider:   k8sprovider.ProviderName,
					GrantRef:   k8sprovider.BindingName("unprotected-admin", "uid-granted"),
					GrantedAt:  &grantedAt,
					ExpiresAt:  &expiresAt,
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
			objs := []client.Object{ac, tc.ar}
			if tc.rb != nil {
				objs = append(objs, tc.rb)
			}
			c := fake.NewClientBuilder().
				WithScheme(testScheme(t)).
				WithObjects(objs...).
				WithStatusSubresource(&v1alpha1.AccessRequest{}).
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
