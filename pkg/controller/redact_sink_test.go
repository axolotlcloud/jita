package controller

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/go-logr/logr/funcr"
	corev1 "k8s.io/api/core/v1"
	apiextensionsv1 "k8s.io/apiextensions-apiserver/pkg/apis/apiextensions/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"
	"sigs.k8s.io/controller-runtime/pkg/log"

	"github.com/axolotlcloud/jita/api/v1alpha1"
	"github.com/axolotlcloud/jita/internal/catalog"
	"github.com/axolotlcloud/jita/internal/redact"
	"github.com/axolotlcloud/jita/pkg/provider"
	"github.com/axolotlcloud/jita/pkg/provider/credential"
	"github.com/axolotlcloud/jita/pkg/provider/talos"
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

type failingGrantValidator struct {
	provider.Provider
	err error
}

func (f failingGrantValidator) ValidateGrantConfig(context.Context, v1alpha1.CatalogGrant) error {
	return f.err
}

// TestGrantStatusAndGrantNotAcceptedWithholdConfigAndPersistedConditionText
// covers Finding 5: AccessProvider grant validation uses strict Message (not
// Policy, which would quote rejected config input), and AccessRequest denial
// never echoes a persisted AccessProvider condition message.
func TestGrantStatusAndGrantNotAcceptedWithholdConfigAndPersistedConditionText(t *testing.T) {
	ac := &v1alpha1.AccessCatalog{
		ObjectMeta: metav1.ObjectMeta{Name: v1alpha1.DefaultAccessCatalogName, UID: "cat-1", Generation: 1},
		Spec: v1alpha1.AccessCatalogSpec{
			Subjects:  []v1alpha1.Subject{saSubjectEntry("jita-requester", testRequester)},
			Approvers: testApprovers(),
			Grants: []v1alpha1.CatalogGrant{{
				Name:            "bad-talos",
				Provider:        "talos-test",
				Target:          v1alpha1.TargetNone,
				DefaultDuration: metav1.Duration{Duration: 15 * time.Minute},
				MaxDuration:     metav1.Duration{Duration: time.Hour},
			}},
		},
	}
	ap := &v1alpha1.AccessProvider{
		ObjectMeta: metav1.ObjectMeta{Name: "talos-test"},
		Spec: v1alpha1.AccessProviderSpec{
			ServiceAccount: v1alpha1.ServiceAccountReference{Namespace: "jita-system", Name: "jita-controller"},
			Target:         v1alpha1.AccessProviderTarget{Modes: []v1alpha1.TargetMode{v1alpha1.TargetNone}},
		},
	}
	c := fake.NewClientBuilder().
		WithScheme(testScheme(t)).
		WithObjects(ac, ap, testRequesterSA()).
		WithStatusSubresource(&v1alpha1.AccessRequest{}, &v1alpha1.AccessProvider{}).
		Build()

	p := &fakeCredProvider{
		name:  "talos-test",
		store: credential.SecretStore{ProviderName: "talos-test", Client: c, APIReader: c},
	}
	gsr := &GrantStatusReconciler{
		Client: c,
		Provider: failingGrantValidator{
			Provider: p,
			err:      errors.New(`grant "bad-talos" has invalid endpoint "https://` + admissionCanary + `"`),
		},
	}
	if _, err := gsr.Reconcile(context.Background(), ctrl.Request{NamespacedName: client.ObjectKeyFromObject(ap)}); err != nil {
		t.Fatal(err)
	}
	var gotAP v1alpha1.AccessProvider
	if err := c.Get(context.Background(), client.ObjectKeyFromObject(ap), &gotAP); err != nil {
		t.Fatal(err)
	}
	if len(gotAP.Status.Grants) != 1 || len(gotAP.Status.Grants[0].Conditions) != 1 {
		t.Fatalf("unexpected grant validation status: %+v", gotAP.Status.Grants)
	}
	cond := gotAP.Status.Grants[0].Conditions[0]
	if cond.Reason != "InvalidConfig" {
		t.Fatalf("condition reason = %q, want InvalidConfig", cond.Reason)
	}
	if strings.Contains(cond.Message, admissionCanary) {
		t.Fatalf("AccessProvider condition leaked config input: %q", cond.Message)
	}
	if cond.Message != "grant configuration (bad-talos): "+redact.Withheld {
		t.Fatalf("condition message = %q, want strict redacted form", cond.Message)
	}

	// Now inject a persisted condition message containing the canary and
	// verify AccessRequest denial never copies it.
	gotAP.Status.Grants[0].Conditions[0].Message = "persisted " + admissionCanary
	if err := c.Status().Update(context.Background(), &gotAP); err != nil {
		t.Fatal(err)
	}
	ar := &v1alpha1.AccessRequest{
		ObjectMeta: metav1.ObjectMeta{
			Name:              "bad-talos-req",
			Namespace:         "jita",
			UID:               "bad-talos-uid",
			CreationTimestamp: metav1.NewTime(time.Now().UTC()),
		},
		Spec: v1alpha1.AccessRequestSpec{
			Requester:    testRequester,
			RequesterUID: testRequesterUID,
			Subject:      testRequesterSubject(),
			Grant:        "bad-talos",
			Reason:       "test",
		},
	}
	if err := c.Create(context.Background(), ar); err != nil {
		t.Fatal(err)
	}
	r := &AccessRequestReconciler{
		Client:         c,
		Providers:      []provider.Provider{p},
		Namespace:      "jita",
		PendingTimeout: time.Hour,
	}
	var logs bytes.Buffer
	ctx := log.IntoContext(context.Background(), redact.Logger(funcr.New(func(prefix, args string) {
		logs.WriteString(prefix + " " + args + "\n")
	}, funcr.Options{Verbosity: 10})))
	if _, err := r.Reconcile(ctx, ctrl.Request{NamespacedName: client.ObjectKeyFromObject(ar)}); err != nil {
		t.Fatal(err)
	}
	var gotAR v1alpha1.AccessRequest
	if err := c.Get(context.Background(), client.ObjectKeyFromObject(ar), &gotAR); err != nil {
		t.Fatal(err)
	}
	if gotAR.Status.Phase != v1alpha1.PhaseDenied {
		t.Fatalf("phase = %s, want Denied", gotAR.Status.Phase)
	}
	arStatus, err := json.Marshal(gotAR.Status)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(arStatus), admissionCanary) {
		t.Fatalf("AccessRequest status echoed persisted condition text: %s", arStatus)
	}
	if !strings.Contains(string(arStatus), "InvalidConfig") {
		t.Fatalf("AccessRequest status lacks condition reason: %s", arStatus)
	}
	if strings.Contains(logs.String(), admissionCanary) {
		t.Fatalf("controller logs echoed persisted condition text:\n%s", logs.String())
	}
}

type failingBreakGlassProvider struct {
	provider.Provider
	err error
}

func (f failingBreakGlassProvider) BreakGlassNodes(*v1alpha1.AccessRequest, v1alpha1.CatalogGrant) (bool, []string, error) {
	return true, nil, f.err
}

// TestBreakGlassPlanErrorAndStoredNotValidatedConditionWithheld covers R2
// Blockers 1 & 2: a BREAK-GLASS plan resolution error quoting an invalid
// endpoint is logged via strict Reason, and a stored NotValidated condition
// message on AccessProvider is never echoed to AccessRequest status.
func TestBreakGlassPlanErrorAndStoredNotValidatedConditionWithheld(t *testing.T) {
	ac := &v1alpha1.AccessCatalog{
		ObjectMeta: metav1.ObjectMeta{Name: v1alpha1.DefaultAccessCatalogName, UID: "cat-bg-1", Generation: 1},
		Spec: v1alpha1.AccessCatalogSpec{
			Subjects:  []v1alpha1.Subject{saSubjectEntry("jita-requester", testRequester)},
			Approvers: testApprovers(),
			Grants: []v1alpha1.CatalogGrant{{
				Name:            "bg-talos",
				Provider:        "talos-bg",
				Target:          v1alpha1.TargetNone,
				DefaultDuration: metav1.Duration{Duration: 15 * time.Minute},
				MaxDuration:     metav1.Duration{Duration: 30 * time.Minute},
			}},
		},
	}
	ap := &v1alpha1.AccessProvider{
		ObjectMeta: metav1.ObjectMeta{Name: "talos-bg"},
		Spec: v1alpha1.AccessProviderSpec{
			ServiceAccount: v1alpha1.ServiceAccountReference{Namespace: "jita-system", Name: "jita-controller"},
			Target:         v1alpha1.AccessProviderTarget{Modes: []v1alpha1.TargetMode{v1alpha1.TargetNone}},
		},
		Status: v1alpha1.AccessProviderStatus{
			ObservedCatalogUID:        "cat-bg-1",
			ObservedCatalogGeneration: 1,
			Grants: []v1alpha1.GrantValidationStatus{{
				Name:               "bg-talos",
				ObservedCatalogUID: "cat-bg-1",
				Conditions: []metav1.Condition{{
					Type:               v1alpha1.ConditionAccepted,
					Status:             metav1.ConditionFalse,
					ObservedGeneration: 1,
					Reason:             "NotValidated",
					Message:            "stored not-validated " + admissionCanary,
				}},
			}},
		},
	}
	ar := &v1alpha1.AccessRequest{
		ObjectMeta: metav1.ObjectMeta{
			Name:              "bg-talos-req",
			Namespace:         "jita",
			UID:               "bg-talos-uid",
			CreationTimestamp: metav1.NewTime(time.Now().UTC()),
		},
		Spec: v1alpha1.AccessRequestSpec{
			Requester:    testRequester,
			RequesterUID: testRequesterUID,
			Subject:      testRequesterSubject(),
			Grant:        "bg-talos",
			Reason:       "emergency",
		},
	}
	c := fake.NewClientBuilder().
		WithScheme(testScheme(t)).
		WithObjects(ac, ap, testRequesterSA(), ar).
		WithStatusSubresource(&v1alpha1.AccessRequest{}, &v1alpha1.AccessProvider{}).
		Build()

	p := failingBreakGlassProvider{
		Provider: &fakeCredProvider{
			name:  "talos-bg",
			store: credential.SecretStore{ProviderName: "talos-bg", Client: c, APIReader: c},
		},
		err: fmt.Errorf(`endpoints["cp-1"]: invalid endpoint %q`, "https://"+admissionCanary),
	}
	r := &AccessRequestReconciler{
		Client:         c,
		Providers:      []provider.Provider{p},
		Namespace:      "jita",
		PendingTimeout: time.Hour,
	}
	var logs bytes.Buffer
	ctx := log.IntoContext(context.Background(), redact.Logger(funcr.New(func(prefix, args string) {
		logs.WriteString(prefix + " " + args + "\n")
	}, funcr.Options{Verbosity: 10})))
	if _, err := r.Reconcile(ctx, ctrl.Request{NamespacedName: client.ObjectKeyFromObject(ar)}); err != nil {
		t.Fatal(err)
	}
	var gotAR v1alpha1.AccessRequest
	if err := c.Get(context.Background(), client.ObjectKeyFromObject(ar), &gotAR); err != nil {
		t.Fatal(err)
	}
	if !gotAR.Status.IsBreakGlass() {
		t.Fatalf("expected request to be marked BREAK-GLASS")
	}
	if gotAR.Status.Phase != v1alpha1.PhaseDenied {
		t.Fatalf("phase = %s, want Denied", gotAR.Status.Phase)
	}
	arStatus, err := json.Marshal(gotAR.Status)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(arStatus), admissionCanary) {
		t.Fatalf("AccessRequest status leaked stored NotValidated message: %s", arStatus)
	}
	if strings.Contains(logs.String(), admissionCanary) {
		t.Fatalf("controller logs leaked BREAK-GLASS invalid endpoint: %s", logs.String())
	}
	if !strings.Contains(logs.String(), redact.Withheld) {
		t.Fatalf("controller logs lack strict redacted reason:\n%s", logs.String())
	}
}

type rejectingValidateProvider struct {
	provider.Provider
	validateErr error
}

func (p rejectingValidateProvider) Validate(context.Context, *v1alpha1.AccessRequest, v1alpha1.CatalogGrant) error {
	return p.validateErr
}

// TestRollbackLineageProviderValidationWithheldAcrossPhases covers R3 Blocker 1:
// when provider validation rejects a Rollback AccessRequest with a malformed
// boot-lineage entry quoting an invalid operation, New/Pending/Approved denial,
// Granted revocation, and VerifyLiveGrant all publish strict redacted text
// without altering the underlying validator error or provider.ErrRejected.
func TestRollbackLineageProviderValidationWithheldAcrossPhases(t *testing.T) {
	created := time.Now().UTC().Truncate(time.Second)
	now := created.Add(5 * time.Minute)
	expires := metav1.NewTime(now.Add(15 * time.Minute))
	dispatched := metav1.NewTime(now.Add(-10 * time.Minute))

	target := &v1alpha1.TalosUpgrade{
		ObjectMeta: metav1.ObjectMeta{Name: "upg-1", Namespace: "jita", UID: "tu-upg-1"},
		Status: v1alpha1.TalosUpgradeStatus{
			Nodes: []v1alpha1.TalosUpgradeNodeStatus{{
				Name:         "cp-1",
				HardwareUUID: "uuid-cp-1",
				DispatchedAt: &dispatched,
			}},
		},
	}
	rb := &v1alpha1.TalosUpgrade{
		ObjectMeta: metav1.ObjectMeta{Name: "rb-1", Namespace: "jita", UID: "tu-rb-1"},
		Spec: v1alpha1.TalosUpgradeSpec{
			Operation: v1alpha1.TalosOperationRollback,
			Nodes:     []string{"cp-1"},
			Rollback:  &v1alpha1.TalosRollbackSpec{TargetUpgrade: target.Name},
		},
	}
	lineageCM := &corev1.ConfigMap{
		Data: map[string]string{
			talos.BootLineageDataKey("uuid-cp-1"): fmt.Sprintf(
				`{"hardwareUUID":"uuid-cp-1","talosUpgradeUID":"tu-upg-1","operation":%q,"dispatchedAt":"2026-04-01T11:00:00Z"}`,
				"bad-op-"+admissionCanary,
			),
		},
	}
	rawLineageErr := talos.ValidateRollbackBootLineage(rb, target, lineageCM)
	if rawLineageErr == nil || !strings.Contains(rawLineageErr.Error(), admissionCanary) {
		t.Fatalf("expected raw lineage error quoting canary, got %v", rawLineageErr)
	}
	wrappedErr := fmt.Errorf("%w: %w", provider.ErrRejected, rawLineageErr)
	if !errors.Is(wrappedErr, provider.ErrRejected) {
		t.Fatalf("wrapped error must preserve provider.ErrRejected")
	}

	for _, tc := range []struct {
		name      string
		phase     v1alpha1.Phase
		wantPhase v1alpha1.Phase
		wantMsg   string
	}{
		{"new", "", v1alpha1.PhaseDenied, "provider validation (talos): request rejected by provider"},
		{"pending", v1alpha1.PhasePending, v1alpha1.PhaseDenied, "provider validation (talos): request rejected by provider"},
		{"approved", v1alpha1.PhaseApproved, v1alpha1.PhaseDenied, "provider validation (talos): request rejected by provider"},
		{"granted", v1alpha1.PhaseGranted, v1alpha1.PhaseRevoked, "provider validation (talos): request rejected by provider"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ac := &v1alpha1.AccessCatalog{
				ObjectMeta: metav1.ObjectMeta{Name: v1alpha1.DefaultAccessCatalogName, UID: "cat-rb-1", Generation: 1},
				Spec: v1alpha1.AccessCatalogSpec{
					Subjects:  []v1alpha1.Subject{saSubjectEntry("jita-requester", testRequester)},
					Approvers: testApprovers(),
					Grants: []v1alpha1.CatalogGrant{{
						Name:            "talos-rollback",
						Provider:        talos.ProviderName,
						Target:          v1alpha1.TargetNone,
						DefaultDuration: metav1.Duration{Duration: 15 * time.Minute},
						MaxDuration:     metav1.Duration{Duration: time.Hour},
					}},
				},
			}
			ap := &v1alpha1.AccessProvider{
				ObjectMeta: metav1.ObjectMeta{Name: talos.ProviderName},
				Spec: v1alpha1.AccessProviderSpec{
					ServiceAccount: v1alpha1.ServiceAccountReference{Namespace: "jita-system", Name: "jita-controller"},
					Target:         v1alpha1.AccessProviderTarget{Modes: []v1alpha1.TargetMode{v1alpha1.TargetNone}},
				},
				Status: v1alpha1.AccessProviderStatus{
					ObservedCatalogUID:        "cat-rb-1",
					ObservedCatalogGeneration: 1,
					Grants: []v1alpha1.GrantValidationStatus{{
						Name:               "talos-rollback",
						ObservedCatalogUID: "cat-rb-1",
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
					Name:              "rb-req-" + tc.name,
					Namespace:         "jita",
					UID:               types.UID("rb-uid-" + tc.name),
					CreationTimestamp: metav1.NewTime(created),
				},
				Spec: v1alpha1.AccessRequestSpec{
					Requester:    testRequester,
					RequesterUID: testRequesterUID,
					Subject:      testRequesterSubject(),
					Grant:        "talos-rollback",
					Reason:       "rollback test",
				},
				Status: v1alpha1.AccessRequestStatus{
					Phase: tc.phase,
				},
			}
			if tc.phase == v1alpha1.PhaseApproved {
				ar.Status.Approvals = []v1alpha1.Approval{aliceApproval(now.Add(-time.Minute))}
			}
			if tc.phase == v1alpha1.PhaseGranted {
				grantedAt := metav1.NewTime(now.Add(-time.Minute))
				ar.Status.Approvals = []v1alpha1.Approval{aliceApproval(now.Add(-2 * time.Minute))}
				ar.Status.Provider = talos.ProviderName
				ar.Status.GrantRef = "talos/rb-1"
				ar.Status.GrantedAt = &grantedAt
				ar.Status.ExpiresAt = &expires
			}
			c := fake.NewClientBuilder().
				WithScheme(testScheme(t)).
				WithObjects(ac, ap, testRequesterSA(), ar).
				WithStatusSubresource(&v1alpha1.AccessRequest{}, &v1alpha1.AccessProvider{}).
				Build()
			p := rejectingValidateProvider{
				Provider: &fakeCredProvider{
					name:  talos.ProviderName,
					store: credential.SecretStore{ProviderName: talos.ProviderName, Client: c, APIReader: c},
				},
				validateErr: wrappedErr,
			}
			r := &AccessRequestReconciler{
				Client:         c,
				APIReader:      c,
				Providers:      []provider.Provider{p},
				Namespace:      "jita",
				PendingTimeout: time.Hour,
				Clock:          func() time.Time { return now },
			}

			var logs bytes.Buffer
			ctx := log.IntoContext(context.Background(), redact.Logger(funcr.New(func(prefix, args string) {
				logs.WriteString(prefix + " " + args + "\n")
			}, funcr.Options{Verbosity: 10})))

			if tc.phase == v1alpha1.PhaseGranted {
				ver, err := r.VerifyLiveGrant(ctx, client.ObjectKeyFromObject(ar), ar.UID, p)
				if err != nil {
					t.Fatal(err)
				}
				if !ver.Revoked || ver.RevokeMessage != tc.wantMsg {
					t.Fatalf("VerifyLiveGrant = %+v, want Revoked with %q", ver, tc.wantMsg)
				}
				if strings.Contains(ver.RevokeMessage, admissionCanary) {
					t.Fatalf("VerifyLiveGrant leaked lineage canary: %q", ver.RevokeMessage)
				}
			}

			if _, err := r.Reconcile(ctx, ctrl.Request{NamespacedName: client.ObjectKeyFromObject(ar)}); err != nil {
				t.Fatal(err)
			}
			var got v1alpha1.AccessRequest
			if err := c.Get(context.Background(), client.ObjectKeyFromObject(ar), &got); err != nil {
				t.Fatal(err)
			}
			if got.Status.Phase != tc.wantPhase {
				t.Fatalf("phase = %s, want %s", got.Status.Phase, tc.wantPhase)
			}
			cond := meta.FindStatusCondition(got.Status.Conditions, v1alpha1.ConditionGranted)
			if cond == nil || cond.Message != tc.wantMsg {
				t.Fatalf("Granted condition = %+v, want message %q", cond, tc.wantMsg)
			}
			rawStatus, err := json.Marshal(got.Status)
			if err != nil {
				t.Fatal(err)
			}
			if strings.Contains(string(rawStatus), admissionCanary) {
				t.Fatalf("AccessRequest status leaked lineage canary: %s", rawStatus)
			}
			if strings.Contains(logs.String(), admissionCanary) {
				t.Fatalf("controller logs leaked lineage canary:\n%s", logs.String())
			}
		})
	}
}

type failingAutoApproveValidator struct {
	provider.Provider
	err error
}

func (f failingAutoApproveValidator) ValidateAutoApprove(context.Context, v1alpha1.CatalogGrant) error {
	return f.err
}

// TestAutoApproveErrorsWithheldFromStatusAndLogs covers that both the
// AccessProvider AutoApprove condition and AccessRequest automatic-approval
// status and logs use redact.Message and error-typed log values: a validator
// error carrying a secret-looking config value or a raw API/TLS error never
// reaches either status or the controller logs, and persisted AccessProvider
// condition text is never echoed.
func TestAutoApproveErrorsWithheldFromStatusAndLogs(t *testing.T) {
	created := time.Now().UTC().Truncate(time.Second)
	now := created.Add(10 * time.Minute)
	grantCfg := &apiextensionsv1.JSON{Raw: []byte(`{"roles":["os:reader"],"token":"` + admissionCanary + `"}`)}
	autoApprove := &v1alpha1.AutoApprovePolicy{MaxDuration: metav1.Duration{Duration: 30 * time.Minute}}
	makeObjects := func(autoStatus metav1.ConditionStatus, autoMsg string) (*v1alpha1.AccessCatalog, *v1alpha1.AccessProvider, *v1alpha1.AccessRequest) {
		ac := &v1alpha1.AccessCatalog{
			ObjectMeta: metav1.ObjectMeta{Name: v1alpha1.DefaultAccessCatalogName, UID: "auto-cat", Generation: 1},
			Spec: v1alpha1.AccessCatalogSpec{
				Subjects:  []v1alpha1.Subject{saSubjectEntry("jita-requester", testRequester)},
				Approvers: testApprovers(),
				Grants: []v1alpha1.CatalogGrant{{
					Name:            "auto-grant",
					Provider:        "auto-test",
					Target:          v1alpha1.TargetNone,
					DefaultDuration: metav1.Duration{Duration: 15 * time.Minute},
					MaxDuration:     metav1.Duration{Duration: time.Hour},
					AutoApprove:     autoApprove.DeepCopy(),
					Config:          grantCfg.DeepCopy(),
				}},
			},
		}
		ap := &v1alpha1.AccessProvider{
			ObjectMeta: metav1.ObjectMeta{Name: "auto-test", UID: "auto-provider"},
			Spec: v1alpha1.AccessProviderSpec{
				ServiceAccount: v1alpha1.ServiceAccountReference{Namespace: "jita-system", Name: "jita-controller"},
				Target:         v1alpha1.AccessProviderTarget{Modes: []v1alpha1.TargetMode{v1alpha1.TargetNone}},
			},
			Status: v1alpha1.AccessProviderStatus{
				ObservedCatalogUID:        "auto-cat",
				ObservedCatalogGeneration: 1,
				Grants: []v1alpha1.GrantValidationStatus{{
					Name:               "auto-grant",
					ObservedCatalogUID: "auto-cat",
					Conditions: []metav1.Condition{
						{
							Type:               v1alpha1.ConditionAccepted,
							Status:             metav1.ConditionTrue,
							ObservedGeneration: 1,
							Reason:             "Accepted",
						},
						{
							Type:               v1alpha1.ConditionAutoApprove,
							Status:             autoStatus,
							ObservedGeneration: 1,
							Reason:             "AutoApproveAccepted",
							Message:            autoMsg,
						},
					},
				}},
			},
		}
		ar := &v1alpha1.AccessRequest{
			ObjectMeta: metav1.ObjectMeta{
				Name:              "auto-req",
				Namespace:         "jita",
				UID:               "auto-req-uid",
				CreationTimestamp: metav1.NewTime(created),
			},
			Spec: v1alpha1.AccessRequestSpec{
				Requester:    testRequester,
				RequesterUID: testRequesterUID,
				Subject:      testRequesterSubject(),
				Grant:        "auto-grant",
				Reason:       "test",
			},
			Status: v1alpha1.AccessRequestStatus{Phase: v1alpha1.PhasePending},
		}
		return ac, ap, ar
	}

	validatorErrs := []struct {
		name       string
		err        error
		wantReason string
	}{
		{name: "config value", err: errors.New(`invalid config value "` + admissionCanary + `"`), wantReason: redact.Withheld},
		{name: "raw api error", err: fmt.Errorf("load probe signing CA: %w", apierrors.NewForbidden(schema.GroupResource{Resource: "secrets"}, "jita-talos-ca", errors.New("admission denied "+admissionCanary))), wantReason: "kubernetes Forbidden (403)"},
		{name: "raw tls error", err: fmt.Errorf("probe endpoint: %w", &tls.CertificateVerificationError{Err: errors.New("certificate contains " + admissionCanary)}), wantReason: "TLS certificate error"},
	}

	for _, tc := range validatorErrs {
		t.Run("AccessProvider status with "+tc.name, func(t *testing.T) {
			ac, ap, _ := makeObjects(metav1.ConditionTrue, "")
			c := fake.NewClientBuilder().
				WithScheme(testScheme(t)).
				WithObjects(ac, ap, testRequesterSA()).
				WithStatusSubresource(&v1alpha1.AccessProvider{}).
				Build()
			p := &fakeCredProvider{name: "auto-test", store: credential.SecretStore{ProviderName: "auto-test", Client: c, APIReader: c}}
			r := &GrantStatusReconciler{
				Client:   c,
				Provider: failingAutoApproveValidator{Provider: p, err: tc.err},
			}
			var logs bytes.Buffer
			ctx := log.IntoContext(context.Background(), redact.Logger(funcr.New(func(prefix, args string) {
				logs.WriteString(prefix + " " + args + "\n")
			}, funcr.Options{Verbosity: 10})))
			if _, err := r.Reconcile(ctx, ctrl.Request{NamespacedName: client.ObjectKeyFromObject(ap)}); err != nil {
				t.Fatal(err)
			}
			var gotAP v1alpha1.AccessProvider
			if err := c.Get(context.Background(), client.ObjectKeyFromObject(ap), &gotAP); err != nil {
				t.Fatal(err)
			}
			if len(gotAP.Status.Grants) != 1 {
				t.Fatalf("unexpected grant validation status: %+v", gotAP.Status.Grants)
			}
			cond := meta.FindStatusCondition(gotAP.Status.Grants[0].Conditions, v1alpha1.ConditionAutoApprove)
			if cond == nil || cond.Reason != "AutoApproveRefused" {
				t.Fatalf("AutoApprove condition = %+v, want AutoApproveRefused", cond)
			}
			if !strings.Contains(cond.Message, "autoApprove refused") || !strings.Contains(cond.Message, tc.wantReason) {
				t.Fatalf("AutoApprove message = %q, want redacted reason %q", cond.Message, tc.wantReason)
			}
			if strings.Contains(cond.Message, admissionCanary) {
				t.Fatalf("AccessProvider condition leaked validator error: %q", cond.Message)
			}
			status, err := json.Marshal(gotAP.Status)
			if err != nil {
				t.Fatal(err)
			}
			if strings.Contains(string(status), admissionCanary) {
				t.Fatalf("AccessProvider status leaked validator error: %s", status)
			}
			if strings.Contains(logs.String(), admissionCanary) {
				t.Fatalf("controller logs leaked validator error:\n%s", logs.String())
			}
		})

		t.Run("AccessRequest autoApproval skip log with "+tc.name, func(t *testing.T) {
			ac, ap, ar := makeObjects(metav1.ConditionTrue, "")
			c := fake.NewClientBuilder().
				WithScheme(testScheme(t)).
				WithObjects(ac, ap, testRequesterSA(), ar).
				WithStatusSubresource(&v1alpha1.AccessRequest{}, &v1alpha1.AccessProvider{}).
				Build()
			p := &fakeCredProvider{name: "auto-test", store: credential.SecretStore{ProviderName: "auto-test", Client: c, APIReader: c}}
			r := &AccessRequestReconciler{
				Client:         c,
				APIReader:      c,
				Providers:      []provider.Provider{failingAutoApproveValidator{Provider: p, err: tc.err}},
				Namespace:      "jita",
				PendingTimeout: time.Hour,
				Clock:          func() time.Time { return now },
			}
			var logs bytes.Buffer
			ctx := log.IntoContext(context.Background(), redact.Logger(funcr.New(func(prefix, args string) {
				logs.WriteString(prefix + " " + args + "\n")
			}, funcr.Options{Verbosity: 10})))
			if _, err := r.Reconcile(ctx, ctrl.Request{NamespacedName: client.ObjectKeyFromObject(ar)}); err != nil {
				t.Fatal(err)
			}
			var gotAR v1alpha1.AccessRequest
			if err := c.Get(context.Background(), client.ObjectKeyFromObject(ar), &gotAR); err != nil {
				t.Fatal(err)
			}
			if gotAR.Status.Phase != v1alpha1.PhasePending || len(gotAR.Status.Approvals) != 0 {
				t.Fatalf("request status = %+v, want Pending without approvals", gotAR.Status)
			}
			arStatus, err := json.Marshal(gotAR.Status)
			if err != nil {
				t.Fatal(err)
			}
			if strings.Contains(string(arStatus), admissionCanary) {
				t.Fatalf("AccessRequest status leaked validator error: %s", arStatus)
			}
			if !strings.Contains(logs.String(), "not approving automatically") || !strings.Contains(logs.String(), tc.wantReason) {
				t.Fatalf("controller logs lack redacted validator reason %q:\n%s", tc.wantReason, logs.String())
			}
			if strings.Contains(logs.String(), admissionCanary) {
				t.Fatalf("controller logs leaked validator error:\n%s", logs.String())
			}
		})

		t.Run("AccessRequest autoApproval recheck condition with "+tc.name, func(t *testing.T) {
			ac, ap, ar := makeObjects(metav1.ConditionTrue, "read-only grant")
			binding, err := bindAutoApproval(ac, ap, ar, ac.Spec.Grants[0], ac.Spec.Grants[0].DefaultDuration.Duration)
			if err != nil {
				t.Fatal(err)
			}
			ar.Status.Approvals = []v1alpha1.Approval{{
				By:         v1alpha1.AutoApproveBy,
				At:         metav1.NewTime(now.Add(-time.Minute)),
				Entry:      v1alpha1.AutoApproveEntry,
				RecordedBy: catalog.ServiceAccountUsername(ap.Spec.ServiceAccount),
				Reason:     "read-only grant opts in to autoApprove",
				Automatic:  binding,
				Claims: map[string]v1alpha1.ClaimRecord{
					catalog.AutoApproveClaimGrant:   {Matched: ar.Spec.Grant},
					catalog.AutoApproveClaimSubject: {Matched: ar.Spec.Subject.Entry},
				},
			}}
			c := fake.NewClientBuilder().
				WithScheme(testScheme(t)).
				WithObjects(ac, ap, testRequesterSA(), ar).
				WithStatusSubresource(&v1alpha1.AccessRequest{}, &v1alpha1.AccessProvider{}).
				Build()
			p := &fakeCredProvider{name: "auto-test", store: credential.SecretStore{ProviderName: "auto-test", Client: c, APIReader: c}}
			r := &AccessRequestReconciler{
				Client:         c,
				APIReader:      c,
				Providers:      []provider.Provider{failingAutoApproveValidator{Provider: p, err: tc.err}},
				Namespace:      "jita",
				PendingTimeout: time.Hour,
				Clock:          func() time.Time { return now },
			}
			var logs bytes.Buffer
			ctx := log.IntoContext(context.Background(), redact.Logger(funcr.New(func(prefix, args string) {
				logs.WriteString(prefix + " " + args + "\n")
			}, funcr.Options{Verbosity: 10})))
			if _, err := r.Reconcile(ctx, ctrl.Request{NamespacedName: client.ObjectKeyFromObject(ar)}); err != nil {
				t.Fatal(err)
			}
			var gotAR v1alpha1.AccessRequest
			if err := c.Get(context.Background(), client.ObjectKeyFromObject(ar), &gotAR); err != nil {
				t.Fatal(err)
			}
			if gotAR.Status.Phase != v1alpha1.PhaseDenied {
				t.Fatalf("phase = %s, want Denied", gotAR.Status.Phase)
			}
			cond := meta.FindStatusCondition(gotAR.Status.Conditions, v1alpha1.ConditionGranted)
			if cond == nil || cond.Reason != ReasonAutoApprovalInvalid {
				t.Fatalf("Granted condition = %+v, want %s", cond, ReasonAutoApprovalInvalid)
			}
			if !strings.Contains(cond.Message, "autoApprove refused") || !strings.Contains(cond.Message, tc.wantReason) {
				t.Fatalf("Granted message = %q, want redacted reason %q", cond.Message, tc.wantReason)
			}
			if strings.Contains(cond.Message, admissionCanary) {
				t.Fatalf("AccessRequest condition leaked validator error: %q", cond.Message)
			}
			arStatus, err := json.Marshal(gotAR.Status)
			if err != nil {
				t.Fatal(err)
			}
			if strings.Contains(string(arStatus), admissionCanary) {
				t.Fatalf("AccessRequest status leaked validator error: %s", arStatus)
			}
			if strings.Contains(logs.String(), admissionCanary) {
				t.Fatalf("controller logs leaked validator error:\n%s", logs.String())
			}
		})
	}

	t.Run("persisted AccessProvider condition text is not echoed", func(t *testing.T) {
		ac, ap, ar := makeObjects(metav1.ConditionFalse, "persisted "+admissionCanary)
		ap.Status.Grants[0].Conditions[1].Reason = "AutoApproveRefused"
		c := fake.NewClientBuilder().
			WithScheme(testScheme(t)).
			WithObjects(ac, ap, testRequesterSA(), ar).
			WithStatusSubresource(&v1alpha1.AccessRequest{}, &v1alpha1.AccessProvider{}).
			Build()
		p := &fakeCredProvider{name: "auto-test", store: credential.SecretStore{ProviderName: "auto-test", Client: c, APIReader: c}}
		r := &AccessRequestReconciler{
			Client:         c,
			APIReader:      c,
			Providers:      []provider.Provider{failingAutoApproveValidator{Provider: p}},
			Namespace:      "jita",
			PendingTimeout: time.Hour,
			Clock:          func() time.Time { return now },
		}
		var logs bytes.Buffer
		ctx := log.IntoContext(context.Background(), redact.Logger(funcr.New(func(prefix, args string) {
			logs.WriteString(prefix + " " + args + "\n")
		}, funcr.Options{Verbosity: 10})))
		if _, err := r.Reconcile(ctx, ctrl.Request{NamespacedName: client.ObjectKeyFromObject(ar)}); err != nil {
			t.Fatal(err)
		}
		var gotAR v1alpha1.AccessRequest
		if err := c.Get(context.Background(), client.ObjectKeyFromObject(ar), &gotAR); err != nil {
			t.Fatal(err)
		}
		arStatus, err := json.Marshal(gotAR.Status)
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(string(arStatus), admissionCanary) {
			t.Fatalf("AccessRequest status echoed persisted condition text: %s", arStatus)
		}
		if !strings.Contains(logs.String(), "not approving automatically") {
			t.Fatalf("controller logs lack skip reason:\n%s", logs.String())
		}
		if strings.Contains(logs.String(), admissionCanary) {
			t.Fatalf("controller logs echoed persisted condition text:\n%s", logs.String())
		}
	})
}
