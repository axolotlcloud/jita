package controller

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/go-logr/logr/funcr"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime/schema"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"
	"sigs.k8s.io/controller-runtime/pkg/log"

	"github.com/axolotlcloud/jita/api/v1alpha1"
	"github.com/axolotlcloud/jita/internal/redact"
	"github.com/axolotlcloud/jita/pkg/provider"
	"github.com/axolotlcloud/jita/pkg/provider/credential"
)

const admissionCanary = "CANARY-ADMISSION-4b7e"

// TestCredentialSecretAdmissionDenialIsWithheldFromStatusAndLogs covers the
// round-2 High: an admission webhook denies the credential Secret with text
// that quotes the Secret's data. The provider wraps the Forbidden error in
// ErrPermanent, the controller denies the request with GrantFailed, and the
// AccessRequest status (which the approver UI shows) and the controller's
// logs keep the Kubernetes reason and code but none of the webhook's text.
func TestCredentialSecretAdmissionDenialIsWithheldFromStatusAndLogs(t *testing.T) {
	created := time.Now().UTC().Truncate(time.Second)
	now := created.Add(10 * time.Minute)
	ac := &v1alpha1.AccessCatalog{
		ObjectMeta: metav1.ObjectMeta{Name: v1alpha1.DefaultAccessCatalogName, UID: "cat-1", Generation: 1},
		Spec: v1alpha1.AccessCatalogSpec{
			Subjects:  []v1alpha1.Subject{saSubjectEntry("jita-requester", testRequester)},
			Approvers: testApprovers(),
			Grants: []v1alpha1.CatalogGrant{{
				Name:            "cred-grant",
				Provider:        "cred-test",
				Target:          v1alpha1.TargetNone,
				DefaultDuration: metav1.Duration{Duration: 15 * time.Minute},
				MaxDuration:     metav1.Duration{Duration: time.Hour},
			}},
		},
	}
	ap := &v1alpha1.AccessProvider{
		ObjectMeta: metav1.ObjectMeta{Name: "cred-test"},
		Spec: v1alpha1.AccessProviderSpec{
			ServiceAccount: v1alpha1.ServiceAccountReference{Namespace: "jita-system", Name: "jita-controller"},
			Target:         v1alpha1.AccessProviderTarget{Modes: []v1alpha1.TargetMode{v1alpha1.TargetNone}},
		},
		Status: v1alpha1.AccessProviderStatus{
			ObservedCatalogGeneration: 1,
			ObservedCatalogUID:        "cat-1",
			Grants: []v1alpha1.GrantValidationStatus{{
				Name:               "cred-grant",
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
			Name:              "admission-denied",
			Namespace:         "jita",
			UID:               "admission-denied-uid",
			CreationTimestamp: metav1.NewTime(created),
		},
		Spec: v1alpha1.AccessRequestSpec{
			Requester:    testRequester,
			RequesterUID: testRequesterUID,
			Subject:      testRequesterSubject(),
			Grant:        "cred-grant",
			Reason:       "test",
		},
		Status: v1alpha1.AccessRequestStatus{
			Phase:     v1alpha1.PhasePending,
			Approvals: []v1alpha1.Approval{aliceApproval(now.Add(-time.Minute))},
		},
	}
	var secretCreates int
	c := fake.NewClientBuilder().
		WithScheme(testScheme(t)).
		WithObjects(ac, ap, testRequesterSA(), ar).
		WithStatusSubresource(&v1alpha1.AccessRequest{}, &v1alpha1.AccessProvider{}).
		WithInterceptorFuncs(interceptor.Funcs{
			Create: func(ctx context.Context, c client.WithWatch, obj client.Object, opts ...client.CreateOption) error {
				if _, ok := obj.(*corev1.Secret); ok {
					secretCreates++
					return apierrors.NewForbidden(schema.GroupResource{Resource: "secrets"}, obj.GetName(),
						errors.New(`admission webhook "secrets.policy.example" denied the request: data.token=`+admissionCanary))
				}
				return c.Create(ctx, obj, opts...)
			},
		}).
		Build()
	p := &fakeCredProvider{
		name: "cred-test", key: "token", envVar: "TOKEN",
		store: credential.SecretStore{ProviderName: "cred-test", Client: c, APIReader: c},
	}
	r := &AccessRequestReconciler{
		Client:         c,
		Providers:      []provider.Provider{p},
		Namespace:      "jita",
		PendingTimeout: time.Hour,
		Clock:          func() time.Time { return now },
	}

	var logs bytes.Buffer
	ctx := log.IntoContext(context.Background(), redact.Logger(funcr.New(func(prefix, args string) {
		logs.WriteString(prefix + " " + args + "\n")
	}, funcr.Options{Verbosity: 10})))
	key := client.ObjectKeyFromObject(ar)
	var got v1alpha1.AccessRequest
	for i := 0; i < 4; i++ {
		if _, err := r.Reconcile(ctx, ctrl.Request{NamespacedName: key}); err != nil {
			// controller-runtime logs a returned error this way.
			log.FromContext(ctx).Error(err, "Reconciler error")
		}
		if err := c.Get(context.Background(), key, &got); err != nil {
			t.Fatal(err)
		}
		if got.Status.Phase == v1alpha1.PhaseDenied {
			break
		}
	}
	if secretCreates == 0 {
		t.Fatalf("the credential Secret was never created; phase %s", got.Status.Phase)
	}
	if got.Status.Phase != v1alpha1.PhaseDenied {
		t.Fatalf("phase = %s, want Denied after the permanent admission denial", got.Status.Phase)
	}
	cond := meta.FindStatusCondition(got.Status.Conditions, v1alpha1.ConditionGranted)
	if cond == nil || cond.Reason != "GrantFailed" {
		t.Fatalf("Granted condition = %+v, want GrantFailed", cond)
	}
	for _, want := range []string{"grant (cred-test)", "kubernetes Forbidden (403)"} {
		if !strings.Contains(cond.Message, want) {
			t.Fatalf("GrantFailed message %q lacks %q", cond.Message, want)
		}
	}
	t.Logf("GrantFailed message: %s", cond.Message)
	status, err := json.Marshal(got.Status)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(status), admissionCanary) || strings.Contains(string(status), "secrets.policy.example") {
		t.Fatalf("AccessRequest status publishes the admission text: %s", status)
	}
	if strings.Contains(logs.String(), admissionCanary) {
		t.Fatalf("controller logs publish the admission text:\n%s", logs.String())
	}
}
