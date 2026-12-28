// Package admissiontest lets envtest tests wait for the API server's
// ValidatingAdmissionPolicy state instead of sleeping.
//
// The API server's ValidatingAdmissionPolicy plugin reads a binding's paramRef
// from one informer per paramKind, shared by every policy with that paramKind,
// so for a moment after a write to the default AccessCatalog the
// jita-accessrequest policy still evaluates the old catalog. Before the
// informer has seen the catalog at all, Kubernetes 1.33 evaluates no catalog
// ("no params found for policy binding"); from 1.34 on, a paramRef.name lookup
// that misses the informer falls back to a direct GET, but a stale copy in the
// informer is used as it is. A test that writes the catalog and then makes an
// admission decision depend on the write has to wait for the informer.
package admissiontest

import (
	"context"
	"errors"
	"fmt"
	"regexp"
	"strconv"
	"strings"
	"time"

	admissionv1 "k8s.io/api/admissionregistration/v1"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	utilrand "k8s.io/apimachinery/pkg/util/rand"
	"k8s.io/apimachinery/pkg/util/wait"
	"sigs.k8s.io/controller-runtime/pkg/client"

	"github.com/axolotlcloud/jita/api/v1alpha1"
)

// ProbePolicyPrefix starts the name of each test-only ValidatingAdmissionPolicy
// and binding that WaitForAccessCatalogParam creates. Each call adds a random
// suffix, so concurrent calls don't share a probe.
const ProbePolicyPrefix = "jita-test-accesscatalog-param-probe-"

const (
	probeLabel     = "jita.axolotl.cloud/test-accesscatalog-param-probe"
	probeNamespace = "default"
	probeMarker    = "admission sees AccessCatalog resourceVersion "

	pollInterval = 20 * time.Millisecond
)

// cleanupTimeout bounds removing a probe and waiting until admission no longer
// enforces it. The API server recompiles policies about once a second. A
// variable so tests can shorten it.
var cleanupTimeout = 15 * time.Second

// WaitForAccessCatalogParam blocks until the API server's AccessCatalog param
// informer, the one jita-accessrequest evaluates, holds the default catalog
// at resourceVersion minRV or later. timeout bounds the whole wait.
//
// It creates a probe policy and binding with paramKind AccessCatalog, then
// sends dry-run requests that the probe denies with the resourceVersion of the
// catalog it evaluated. The probe shares the param informer with every other
// policy of that paramKind. Before returning, also on failure, it deletes the
// probe and waits until admission no longer enforces it, so nothing is left
// for later tests to run into.
//
// It only tells that the informer has caught up. It does not tell that
// jita-accessrequest is compiled and enforced: a policy created just before
// the probe can be left out of the API server's compiled policy set for a
// refresh cycle while the probe is in it. Callers must have seen the deployed
// policy enforced first, for example with WaitForPolicyEnforced.
//
// resourceVersions are compared as numbers, which holds for the etcd-backed
// API server that envtest runs, so a later catalog write by a running
// controller does not stall the wait.
func WaitForAccessCatalogParam(ctx context.Context, c client.Client, minRV string, timeout time.Duration) (err error) {
	want, err := strconv.ParseUint(minRV, 10, 64)
	if err != nil {
		return fmt.Errorf("minRV %q is not a numeric resourceVersion: %w", minRV, err)
	}
	if timeout <= 0 {
		return fmt.Errorf("timeout must be positive, got %s", timeout)
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	p := newProbe(c)
	defer func() {
		// Detached from ctx so a wait that timed out or was cancelled still
		// removes its probe.
		cleanupCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), cleanupTimeout)
		defer cancel()
		err = errors.Join(err, p.remove(cleanupCtx))
	}()
	if err := p.create(ctx); err != nil {
		return err
	}

	var last string
	pollErr := wait.PollUntilContextCancel(ctx, pollInterval, true, func(ctx context.Context) (bool, error) {
		err := c.Create(ctx, p.configMap(), client.DryRunAll)
		if err == nil {
			last = "probe policy not enforced yet"
			return false, nil
		}
		rv, ok := p.deniedRV(err)
		if !ok {
			// Not yet compiled with its binding, informer not synced or
			// without the catalog yet ("no params found"), or a
			// transient error.
			last = err.Error()
			return false, nil
		}
		last = "admission evaluates AccessCatalog resourceVersion " + rv
		return caughtUp(rv, want), nil
	})
	if pollErr != nil {
		return fmt.Errorf("admission did not catch up with AccessCatalog %s resourceVersion %s: %w (last: %s)",
			v1alpha1.DefaultAccessCatalogName, minRV, pollErr, last)
	}
	return nil
}

// WaitForPolicyEnforced blocks until a dry-run create of obj is denied by the
// ValidatingAdmissionPolicy named policyName, whatever the denial's reason.
// obj must be one that the policy denies, and valid otherwise: if the API
// server rejects it as invalid, it fails at once. obj is never stored, and
// obj itself is not changed.
func WaitForPolicyEnforced(ctx context.Context, c client.Client, policyName string, obj client.Object, timeout time.Duration) error {
	if policyName == "" {
		return errors.New("policyName must not be empty")
	}
	if timeout <= 0 {
		return fmt.Errorf("timeout must be positive, got %s", timeout)
	}
	marker := "ValidatingAdmissionPolicy '" + policyName + "'"
	var last string
	err := wait.PollUntilContextTimeout(ctx, pollInterval, timeout, true, func(ctx context.Context) (bool, error) {
		err := c.Create(ctx, obj.DeepCopyObject().(client.Object), client.DryRunAll)
		switch {
		case err == nil:
			last = "admitted"
			return false, nil
		case strings.Contains(err.Error(), marker):
			return true, nil
		case apierrors.IsInvalid(err) && !strings.Contains(err.Error(), "ValidatingAdmissionPolicy '"):
			// The API server rejected obj itself, which waiting won't change.
			return false, fmt.Errorf("probe object rejected before admission: %w", err)
		default:
			last = err.Error()
			return false, nil
		}
	})
	if err != nil {
		return fmt.Errorf("ValidatingAdmissionPolicy %s not enforced: %w (last: %s)", policyName, err, last)
	}
	return nil
}

// caughtUp reports whether resourceVersion got is at least want. A
// resourceVersion that isn't a number never is.
func caughtUp(got string, want uint64) bool {
	g, err := strconv.ParseUint(got, 10, 64)
	return err == nil && g >= want
}

type probe struct {
	c    client.Client
	name string
	// denial matches the probe's own denial, so a denial by any other
	// policy is never mistaken for it.
	denial *regexp.Regexp

	policyCreated, bindingCreated bool
}

func newProbe(c client.Client) *probe {
	name := ProbePolicyPrefix + utilrand.String(5)
	return &probe{
		c:    c,
		name: name,
		denial: regexp.MustCompile(regexp.QuoteMeta(
			"ValidatingAdmissionPolicy '"+name+"' with binding '"+name+"' denied request: "+probeMarker,
		) + `"([^"]*)"`),
	}
}

// configMap returns the object the probe matches. The label value is the
// probe's name, so each probe only matches its own requests.
func (p *probe) configMap() *corev1.ConfigMap {
	return &corev1.ConfigMap{ObjectMeta: metav1.ObjectMeta{
		GenerateName: "accesscatalog-param-probe-",
		Namespace:    probeNamespace,
		Labels:       map[string]string{probeLabel: p.name},
	}}
}

// deniedRV returns the catalog resourceVersion in err if err is the probe's
// own denial: Forbidden, by the probe's policy and binding, with its marker.
func (p *probe) deniedRV(err error) (string, bool) {
	if !apierrors.IsForbidden(err) {
		return "", false
	}
	m := p.denial.FindStringSubmatch(err.Error())
	if m == nil {
		return "", false
	}
	return m[1], true
}

func (p *probe) create(ctx context.Context) error {
	fail := admissionv1.Fail
	policy := &admissionv1.ValidatingAdmissionPolicy{
		ObjectMeta: metav1.ObjectMeta{Name: p.name},
		Spec: admissionv1.ValidatingAdmissionPolicySpec{
			FailurePolicy: &fail,
			ParamKind: &admissionv1.ParamKind{
				APIVersion: v1alpha1.GroupVersion.String(),
				Kind:       "AccessCatalog",
			},
			MatchConstraints: &admissionv1.MatchResources{
				ObjectSelector: &metav1.LabelSelector{MatchLabels: map[string]string{probeLabel: p.name}},
				ResourceRules: []admissionv1.NamedRuleWithOperations{{
					RuleWithOperations: admissionv1.RuleWithOperations{
						Operations: []admissionv1.OperationType{admissionv1.Create},
						Rule: admissionv1.Rule{
							APIGroups:   []string{""},
							APIVersions: []string{"v1"},
							Resources:   []string{"configmaps"},
						},
					},
				}},
			},
			Validations: []admissionv1.Validation{{
				// Deny for the default catalog. The CRD only admits that
				// name, but other names would pass rather than report a
				// resourceVersion that isn't the default catalog's.
				Expression: `params.metadata.name != '` + v1alpha1.DefaultAccessCatalogName + `'`,
				// The default reason is Invalid; Forbidden tells the probe's
				// denial apart from the API server rejecting the request.
				Reason: ptr(metav1.StatusReasonForbidden),
				// dyn(): the CRD's CEL type only exposes metadata.name and
				// metadata.generateName, but the evaluated object has all of it.
				MessageExpression: `'` + probeMarker + `"' + string(dyn(params).metadata.resourceVersion) + '"'`,
			}},
		},
	}
	binding := &admissionv1.ValidatingAdmissionPolicyBinding{
		ObjectMeta: metav1.ObjectMeta{Name: p.name},
		Spec: admissionv1.ValidatingAdmissionPolicyBindingSpec{
			PolicyName: p.name,
			// The deployed jita-accessrequest binding names the default
			// catalog, but the probe selects it instead, because a name
			// lookup doesn't always read the informer: from Kubernetes 1.34
			// on, when the informer doesn't have the catalog yet, it GETs
			// the catalog directly from storage, and the probe would report
			// the latest catalog while the informer is still empty. Once
			// the informer then receives an older catalog, jita-accessrequest
			// evaluates that one. A selector lists only from the informer,
			// on every version, so the probe reports what the informer
			// holds. Once that is the default catalog at minRV or later,
			// jita-accessrequest's name lookup finds it there too (the
			// informer is shared per paramKind and never goes back to an
			// older resourceVersion).
			ParamRef: &admissionv1.ParamRef{
				Selector:                &metav1.LabelSelector{},
				ParameterNotFoundAction: ptr(admissionv1.DenyAction),
			},
			ValidationActions: []admissionv1.ValidationAction{admissionv1.Deny},
		},
	}
	if err := p.c.Create(ctx, policy); err != nil {
		return fmt.Errorf("create probe ValidatingAdmissionPolicy %s: %w", p.name, err)
	}
	p.policyCreated = true
	if err := p.c.Create(ctx, binding); err != nil {
		return fmt.Errorf("create probe ValidatingAdmissionPolicyBinding %s: %w", p.name, err)
	}
	p.bindingCreated = true
	return nil
}

// remove deletes whatever create made, then waits until admission no longer
// enforces the probe, which takes up to a policy refresh cycle.
func (p *probe) remove(ctx context.Context) error {
	var errs []error
	if p.bindingCreated {
		binding := &admissionv1.ValidatingAdmissionPolicyBinding{ObjectMeta: metav1.ObjectMeta{Name: p.name}}
		if err := client.IgnoreNotFound(p.c.Delete(ctx, binding)); err != nil {
			errs = append(errs, fmt.Errorf("delete probe ValidatingAdmissionPolicyBinding %s: %w", p.name, err))
		}
	}
	if p.policyCreated {
		policy := &admissionv1.ValidatingAdmissionPolicy{ObjectMeta: metav1.ObjectMeta{Name: p.name}}
		if err := client.IgnoreNotFound(p.c.Delete(ctx, policy)); err != nil {
			errs = append(errs, fmt.Errorf("delete probe ValidatingAdmissionPolicy %s: %w", p.name, err))
		}
	}
	if len(errs) > 0 || !p.bindingCreated {
		// Without a binding the policy was never enforced.
		return errors.Join(errs...)
	}
	var last string
	err := wait.PollUntilContextCancel(ctx, pollInterval, true, func(ctx context.Context) (bool, error) {
		err := p.c.Create(ctx, p.configMap(), client.DryRunAll)
		if err != nil {
			last = err.Error()
		}
		return err == nil, nil
	})
	if err != nil {
		return fmt.Errorf("probe %s still enforced after deletion: %w (last: %s)", p.name, err, last)
	}
	return nil
}

func ptr[T any](v T) *T { return &v }
