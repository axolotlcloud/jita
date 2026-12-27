package admissiontest

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	admissionv1 "k8s.io/api/admissionregistration/v1"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"

	"github.com/axolotlcloud/jita/api/v1alpha1"
)

func testScheme(t *testing.T) *runtime.Scheme {
	t.Helper()
	scheme := runtime.NewScheme()
	for _, add := range []func(*runtime.Scheme) error{corev1.AddToScheme, admissionv1.AddToScheme, v1alpha1.AddToScheme} {
		if err := add(scheme); err != nil {
			t.Fatal(err)
		}
	}
	return scheme
}

func forbidden(msg string) error {
	return apierrors.NewForbidden(schema.GroupResource{Resource: "configmaps"}, "", errors.New(msg))
}

// invalid is a policy denial without a reason set: the API server words it
// like a Forbidden one but sends reason Invalid.
func invalid(msg string) error {
	return &apierrors.StatusError{ErrStatus: metav1.Status{
		Status:  metav1.StatusFailure,
		Code:    422,
		Reason:  metav1.StatusReasonInvalid,
		Message: "configmaps is forbidden: " + msg,
	}}
}

func probeDenial(name, rv string) error {
	return forbidden(fmt.Sprintf("ValidatingAdmissionPolicy '%s' with binding '%s' denied request: %s%q", name, name, probeMarker, rv))
}

// assertNoProbe fails if any probe policy or binding is left.
func assertNoProbe(t *testing.T, c client.Reader) {
	t.Helper()
	var policies admissionv1.ValidatingAdmissionPolicyList
	if err := c.List(context.Background(), &policies); err != nil {
		t.Fatal(err)
	}
	var bindings admissionv1.ValidatingAdmissionPolicyBindingList
	if err := c.List(context.Background(), &bindings); err != nil {
		t.Fatal(err)
	}
	for _, p := range policies.Items {
		if strings.HasPrefix(p.Name, ProbePolicyPrefix) {
			t.Errorf("probe ValidatingAdmissionPolicy %s left behind", p.Name)
		}
	}
	for _, b := range bindings.Items {
		if strings.HasPrefix(b.Name, ProbePolicyPrefix) {
			t.Errorf("probe ValidatingAdmissionPolicyBinding %s left behind", b.Name)
		}
	}
}

func TestCaughtUp(t *testing.T) {
	for _, tc := range []struct {
		got  string
		want uint64
		ok   bool
	}{
		{"10", 10, true},
		{"11", 10, true},
		{"9", 10, false},
		// Numeric, not lexical: "9" < "10" as strings.
		{"100", 99, true},
		{"", 0, false},
		{"abc", 0, false},
		{"-1", 0, false},
	} {
		if got := caughtUp(tc.got, tc.want); got != tc.ok {
			t.Errorf("caughtUp(%q, %d) = %v, want %v", tc.got, tc.want, got, tc.ok)
		}
	}
}

func TestProbeDeniedRV(t *testing.T) {
	p := newProbe(nil)
	other := newProbe(nil)
	for _, tc := range []struct {
		name   string
		err    error
		wantRV string
		wantOK bool
	}{
		{"own denial", probeDenial(p.name, "42"), "42", true},
		{"another probe's denial", probeDenial(other.name, "42"), "", false},
		{"another policy with the same message", forbidden(fmt.Sprintf(
			"ValidatingAdmissionPolicy 'jita-accessrequest' with binding 'jita-accessrequest' denied request: %s%q", probeMarker, "42")), "", false},
		{"own policy, other binding", forbidden(fmt.Sprintf(
			"ValidatingAdmissionPolicy '%s' with binding 'x' denied request: %s%q", p.name, probeMarker, "42")), "", false},
		{"not forbidden", invalid(fmt.Sprintf(
			"ValidatingAdmissionPolicy '%s' with binding '%s' denied request: %s%q", p.name, p.name, probeMarker, "42")), "", false},
		{"no params", forbidden(fmt.Sprintf(
			"ValidatingAdmissionPolicy '%s' with binding '%s' denied request: failed to configure binding: no params found for policy binding with `Deny` parameterNotFoundAction", p.name, p.name)), "", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rv, ok := p.deniedRV(tc.err)
			if rv != tc.wantRV || ok != tc.wantOK {
				t.Errorf("deniedRV = (%q, %v), want (%q, %v)", rv, ok, tc.wantRV, tc.wantOK)
			}
		})
	}
}

func TestWaitForAccessCatalogParamRejectsArguments(t *testing.T) {
	var calls atomic.Int32
	c := fake.NewClientBuilder().WithScheme(testScheme(t)).WithInterceptorFuncs(interceptor.Funcs{
		Create: func(ctx context.Context, c client.WithWatch, obj client.Object, opts ...client.CreateOption) error {
			calls.Add(1)
			return c.Create(ctx, obj, opts...)
		},
	}).Build()
	for _, tc := range []struct {
		minRV   string
		timeout time.Duration
		want    string
	}{
		{"", time.Second, "not a numeric resourceVersion"},
		{"abc", time.Second, "not a numeric resourceVersion"},
		{"-1", time.Second, "not a numeric resourceVersion"},
		{"1", 0, "timeout must be positive"},
		{"1", -time.Second, "timeout must be positive"},
	} {
		err := WaitForAccessCatalogParam(context.Background(), c, tc.minRV, tc.timeout)
		if err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("WaitForAccessCatalogParam(%q, %s) = %v, want error containing %q", tc.minRV, tc.timeout, err, tc.want)
		}
	}
	if n := calls.Load(); n != 0 {
		t.Errorf("invalid arguments made %d API calls, want none", n)
	}
}

// fakeAdmission makes dry-run creates of a probe's ConfigMap behave like the
// API server with the probe enforced while its binding exists: denied with
// the next resourceVersion from rvs, then the last one.
func fakeAdmission(t *testing.T, rvs ...string) (client.Client, *atomic.Int32) {
	var probes atomic.Int32
	c := fake.NewClientBuilder().WithScheme(testScheme(t)).WithInterceptorFuncs(interceptor.Funcs{
		Create: func(ctx context.Context, c client.WithWatch, obj client.Object, opts ...client.CreateOption) error {
			cm, ok := obj.(*corev1.ConfigMap)
			if !ok {
				return c.Create(ctx, obj, opts...)
			}
			name := cm.Labels[probeLabel]
			var b admissionv1.ValidatingAdmissionPolicyBinding
			if err := c.Get(ctx, client.ObjectKey{Name: name}, &b); apierrors.IsNotFound(err) {
				return nil // admitted dry run
			} else if err != nil {
				return err
			}
			n := int(probes.Add(1)) - 1
			return probeDenial(name, rvs[min(n, len(rvs)-1)])
		},
	}).Build()
	return c, &probes
}

func TestWaitForAccessCatalogParamWaitsForResourceVersion(t *testing.T) {
	c, probes := fakeAdmission(t, "8", "9", "10", "12")
	if err := WaitForAccessCatalogParam(context.Background(), c, "10", 5*time.Second); err != nil {
		t.Fatal(err)
	}
	if n := probes.Load(); n != 3 {
		t.Errorf("probed %d times, want 3 (until resourceVersion 10)", n)
	}
	assertNoProbe(t, c)
}

func TestWaitForAccessCatalogParamTimesOutAndRemovesProbe(t *testing.T) {
	c, _ := fakeAdmission(t, "8")
	err := WaitForAccessCatalogParam(context.Background(), c, "10", 200*time.Millisecond)
	if err == nil {
		t.Fatal("want a timeout")
	}
	for _, want := range []string{"resourceVersion 10", "last: admission evaluates AccessCatalog resourceVersion 8"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("error %q does not contain %q", err, want)
		}
	}
	assertNoProbe(t, c)
}

func TestWaitForAccessCatalogParamCancelledContextRemovesProbe(t *testing.T) {
	c, _ := fakeAdmission(t, "8")
	ctx, cancel := context.WithCancel(context.Background())
	time.AfterFunc(100*time.Millisecond, cancel)
	if err := WaitForAccessCatalogParam(ctx, c, "10", time.Minute); !errors.Is(err, context.Canceled) {
		t.Fatalf("want context.Canceled, got %v", err)
	}
	assertNoProbe(t, c)
}

func TestWaitForAccessCatalogParamRemovesPolicyWhenBindingFails(t *testing.T) {
	c := fake.NewClientBuilder().WithScheme(testScheme(t)).WithInterceptorFuncs(interceptor.Funcs{
		Create: func(ctx context.Context, c client.WithWatch, obj client.Object, opts ...client.CreateOption) error {
			if _, ok := obj.(*admissionv1.ValidatingAdmissionPolicyBinding); ok {
				return errors.New("boom")
			}
			return c.Create(ctx, obj, opts...)
		},
	}).Build()
	err := WaitForAccessCatalogParam(context.Background(), c, "1", time.Second)
	if err == nil || !strings.Contains(err.Error(), "ValidatingAdmissionPolicyBinding") || !strings.Contains(err.Error(), "boom") {
		t.Fatalf("want the binding's create error, got %v", err)
	}
	assertNoProbe(t, c)
}

func TestWaitForAccessCatalogParamReportsStillEnforcedProbe(t *testing.T) {
	// Admission that never stops enforcing the probe, e.g. a stuck policy
	// refresh: the cleanup must not hang past its own timeout, and must say
	// so instead of passing silently.
	c := fake.NewClientBuilder().WithScheme(testScheme(t)).WithInterceptorFuncs(interceptor.Funcs{
		Create: func(ctx context.Context, c client.WithWatch, obj client.Object, opts ...client.CreateOption) error {
			if cm, ok := obj.(*corev1.ConfigMap); ok {
				return probeDenial(cm.Labels[probeLabel], "1")
			}
			return c.Create(ctx, obj, opts...)
		},
	}).Build()
	defer func(d time.Duration) { cleanupTimeout = d }(cleanupTimeout)
	cleanupTimeout = 300 * time.Millisecond
	start := time.Now()
	err := WaitForAccessCatalogParam(context.Background(), c, "1", time.Second)
	if err == nil || !strings.Contains(err.Error(), "still enforced after deletion") {
		t.Fatalf("want a still-enforced error, got %v", err)
	}
	if d := time.Since(start); d > 5*time.Second {
		t.Errorf("took %s, cleanup should give up after %s", d, cleanupTimeout)
	}
	assertNoProbe(t, c)
}

func TestWaitForPolicyEnforced(t *testing.T) {
	obj := &corev1.ConfigMap{ObjectMeta: metav1.ObjectMeta{Name: "x", Namespace: "default"}}
	denyBy := func(policy string, status func(string) error) client.Client {
		return fake.NewClientBuilder().WithScheme(testScheme(t)).WithInterceptorFuncs(interceptor.Funcs{
			Create: func(context.Context, client.WithWatch, client.Object, ...client.CreateOption) error {
				return status(fmt.Sprintf("ValidatingAdmissionPolicy '%s' with binding '%s' denied request: no", policy, policy))
			},
		}).Build()
	}
	if err := WaitForPolicyEnforced(context.Background(), denyBy("p", forbidden), "p", obj, time.Second); err != nil {
		t.Errorf("denied by p, Forbidden: %v", err)
	}
	if err := WaitForPolicyEnforced(context.Background(), denyBy("p", invalid), "p", obj, time.Second); err != nil {
		t.Errorf("denied by p, Invalid: %v", err)
	}
	err := WaitForPolicyEnforced(context.Background(), denyBy("other", invalid), "p", obj, 100*time.Millisecond)
	if err == nil || !strings.Contains(err.Error(), "ValidatingAdmissionPolicy 'other'") {
		t.Errorf("denied by another policy: want a timeout naming it, got %v", err)
	}
	admitted := fake.NewClientBuilder().WithScheme(testScheme(t)).Build()
	err = WaitForPolicyEnforced(context.Background(), admitted, "p", obj, 100*time.Millisecond)
	if err == nil || !strings.Contains(err.Error(), "last: admitted") {
		t.Errorf("admitted: want a timeout, got %v", err)
	}
	var stored corev1.ConfigMap
	if err := admitted.Get(context.Background(), client.ObjectKeyFromObject(obj), &stored); !apierrors.IsNotFound(err) {
		t.Errorf("the dry run stored the object: %v", err)
	}
	if obj.ResourceVersion != "" {
		t.Errorf("obj was changed: resourceVersion %q", obj.ResourceVersion)
	}
	schemaInvalid := fake.NewClientBuilder().WithScheme(testScheme(t)).WithInterceptorFuncs(interceptor.Funcs{
		Create: func(context.Context, client.WithWatch, client.Object, ...client.CreateOption) error {
			return apierrors.NewInvalid(schema.GroupKind{Kind: "ConfigMap"}, "x", nil)
		},
	}).Build()
	start := time.Now()
	err = WaitForPolicyEnforced(context.Background(), schemaInvalid, "p", obj, time.Minute)
	if err == nil || !strings.Contains(err.Error(), "rejected before admission") {
		t.Errorf("invalid object: want an error at once, got %v", err)
	}
	if d := time.Since(start); d > 5*time.Second {
		t.Errorf("invalid object: took %s, want an error at once", d)
	}
	for _, tc := range []struct {
		policy  string
		timeout time.Duration
	}{{"", time.Second}, {"p", 0}} {
		if err := WaitForPolicyEnforced(context.Background(), admitted, tc.policy, obj, tc.timeout); err == nil {
			t.Errorf("WaitForPolicyEnforced(%q, %s) accepted invalid arguments", tc.policy, tc.timeout)
		}
	}
}
