// Package admissiontest lets envtest tests wait for the API server's
// ValidatingAdmissionPolicy state instead of sleeping.
//
// The API server's ValidatingAdmissionPolicy plugin does not read a binding's
// paramRef from storage. It reads it from one informer per paramKind, shared
// by every policy with that paramKind, so for a moment after a write to the
// default AccessCatalog the jita-accessrequest policy still evaluates the old
// catalog, or none at all ("no params found for policy binding" on Kubernetes
// 1.33; later releases fall back to a direct GET only when the param is
// missing, not when it is stale). It also compiles new or changed policies and
// bindings in a loop that runs about once a second. A test that writes the
// catalog and then makes an admission decision depend on the write has to wait
// for both.
package admissiontest

import (
	"context"
	"fmt"
	"regexp"
	"strconv"
	"time"

	admissionv1 "k8s.io/api/admissionregistration/v1"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/util/wait"
	"sigs.k8s.io/controller-runtime/pkg/client"

	"github.com/axolotlcloud/jita/api/v1alpha1"
)

// ProbePolicyName names the test-only ValidatingAdmissionPolicy and binding
// that WaitForAccessCatalogParam creates. The policy only matches CREATE of a
// ConfigMap carrying probeLabel, which nothing but the probe sends, and the
// probe is a dry run, so it changes nothing that the tests observe.
const ProbePolicyName = "jita-test-accesscatalog-param-probe"

const (
	probeLabel     = "jita.axolotl.cloud/test-accesscatalog-param-probe"
	probeNamespace = "default"
	probeMarker    = "admission sees AccessCatalog resourceVersion "
)

var probeRV = regexp.MustCompile(regexp.QuoteMeta(probeMarker) + `"([^"]*)"`)

// WaitForAccessCatalogParam blocks until ValidatingAdmissionPolicies whose
// paramKind is AccessCatalog and whose paramRef names the default catalog are
// enforced and evaluate that catalog at resourceVersion minRV or later.
//
// It creates the probe policy and binding (once), then sends a dry-run
// request that the probe always denies, with the resourceVersion of the
// catalog the API server evaluated as the denial message. The probe shares
// the jita-accessrequest policy's param informer, and its policy and binding
// are created after the deployed ones, so once the probe reports minRV both
// that informer and the compiled policy set have caught up: the API server
// compiles every policy and binding from one snapshot of their informers, and
// an informer that has seen a later object has seen every earlier one.
//
// resourceVersions are compared as numbers, which holds for the etcd-backed
// API server envtest runs, so a later catalog write by a running controller
// does not stall the wait.
func WaitForAccessCatalogParam(ctx context.Context, c client.Client, minRV string, timeout time.Duration) error {
	if err := ensureProbe(ctx, c); err != nil {
		return err
	}
	var last string
	err := wait.PollUntilContextTimeout(ctx, 20*time.Millisecond, timeout, true, func(ctx context.Context) (bool, error) {
		cm := &corev1.ConfigMap{ObjectMeta: metav1.ObjectMeta{
			GenerateName: "accesscatalog-param-probe-",
			Namespace:    probeNamespace,
			Labels:       map[string]string{probeLabel: "true"},
		}}
		err := c.Create(ctx, cm, client.DryRunAll)
		if err == nil {
			last = "probe policy not enforced yet"
			return false, nil
		}
		m := probeRV.FindStringSubmatch(err.Error())
		if m == nil {
			// Not yet compiled with its binding, param not visible yet
			// ("no params found", "not yet synced"), or a transient error.
			last = err.Error()
			return false, nil
		}
		last = "admission evaluates AccessCatalog resourceVersion " + m[1]
		return rvAtLeast(m[1], minRV), nil
	})
	if err != nil {
		return fmt.Errorf("admission did not catch up with AccessCatalog %s resourceVersion %s: %w (last: %s)",
			v1alpha1.DefaultAccessCatalogName, minRV, err, last)
	}
	return nil
}

// CatalogResourceVersion returns the default AccessCatalog's current
// resourceVersion, for callers that wrote it through a helper that doesn't
// return the object.
func CatalogResourceVersion(ctx context.Context, c client.Reader) (string, error) {
	var ac v1alpha1.AccessCatalog
	if err := c.Get(ctx, client.ObjectKey{Name: v1alpha1.DefaultAccessCatalogName}, &ac); err != nil {
		return "", err
	}
	return ac.ResourceVersion, nil
}

func rvAtLeast(got, want string) bool {
	g, gErr := strconv.ParseUint(got, 10, 64)
	w, wErr := strconv.ParseUint(want, 10, 64)
	if gErr != nil || wErr != nil {
		return got == want
	}
	return g >= w
}

func ensureProbe(ctx context.Context, c client.Client) error {
	fail := admissionv1.Fail
	policy := &admissionv1.ValidatingAdmissionPolicy{
		ObjectMeta: metav1.ObjectMeta{Name: ProbePolicyName},
		Spec: admissionv1.ValidatingAdmissionPolicySpec{
			FailurePolicy: &fail,
			ParamKind: &admissionv1.ParamKind{
				APIVersion: v1alpha1.GroupVersion.String(),
				Kind:       "AccessCatalog",
			},
			MatchConstraints: &admissionv1.MatchResources{
				ObjectSelector: &metav1.LabelSelector{MatchLabels: map[string]string{probeLabel: "true"}},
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
				Expression: "false",
				// dyn(): the CRD's CEL type only exposes metadata.name and
				// metadata.generateName, but the evaluated object has all of it.
				MessageExpression: `'` + probeMarker + `"' + string(dyn(params).metadata.resourceVersion) + '"'`,
			}},
		},
	}
	binding := &admissionv1.ValidatingAdmissionPolicyBinding{
		ObjectMeta: metav1.ObjectMeta{Name: ProbePolicyName},
		Spec: admissionv1.ValidatingAdmissionPolicyBindingSpec{
			PolicyName: ProbePolicyName,
			ParamRef: &admissionv1.ParamRef{
				Name:                    v1alpha1.DefaultAccessCatalogName,
				ParameterNotFoundAction: ptr(admissionv1.DenyAction),
			},
			ValidationActions: []admissionv1.ValidationAction{admissionv1.Deny},
		},
	}
	for _, obj := range []client.Object{policy, binding} {
		if err := c.Create(ctx, obj); err != nil && !apierrors.IsAlreadyExists(err) {
			return fmt.Errorf("create %s probe %T: %w", ProbePolicyName, obj, err)
		}
	}
	return nil
}

func ptr[T any](v T) *T { return &v }
