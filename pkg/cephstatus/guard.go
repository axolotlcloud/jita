package cephstatus

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"reflect"
	"regexp"
	"sync"

	admissionv1 "k8s.io/api/admissionregistration/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	yamlutil "k8s.io/apimachinery/pkg/util/yaml"
	"sigs.k8s.io/controller-runtime/pkg/client"

	"github.com/axolotlcloud/jita/deploy"
)

// The guards whose live state decides whether Ceph status may be produced or
// trusted. Admission policies only bind while they and their bindings exist,
// and failurePolicy: Fail does not cover a policy that is gone, so both the
// actuator and the provider check them on every cycle and every fetch.
const (
	WritersPolicy      = "jita-ceph-actuator-writers"
	TemplatePolicy     = "jita-ceph-actuator-template"
	CertificatesPolicy = "jita-ceph-actuator-certificates"
	pinnedImageVar     = "pinnedImage"
	DefaultCephUser    = "jita-observe"
	CephClientNS       = "rook-ceph"
	cephClientVersion  = "ceph.rook.io/v1"
)

var cephUserRE = regexp.MustCompile(`^jita-observe(-[0-9]+)?$`)

var guardPolicies = []string{WritersPolicy, TemplatePolicy, CertificatesPolicy}

var pinnedImageExprRE = regexp.MustCompile(`^'ghcr\.io/axolotlcloud/jita-ceph-actuator@sha256:([0-9a-f]{64})'$`)

type shippedGuards struct {
	policies map[string]*admissionv1.ValidatingAdmissionPolicy
	bindings map[string]*admissionv1.ValidatingAdmissionPolicyBinding
	caps     map[string]any
}

var (
	shippedOnce sync.Once
	shipped     shippedGuards
	shippedErr  error
)

func loadShipped() (shippedGuards, error) {
	shippedOnce.Do(func() {
		shipped.policies = map[string]*admissionv1.ValidatingAdmissionPolicy{}
		shipped.bindings = map[string]*admissionv1.ValidatingAdmissionPolicyBinding{}
		dec := yamlutil.NewYAMLOrJSONDecoder(bytes.NewReader(deploy.CephActuatorAdmissionPolicyYAML), 4096)
		for {
			var raw map[string]any
			if err := dec.Decode(&raw); errors.Is(err, io.EOF) {
				break
			} else if err != nil {
				shippedErr = fmt.Errorf("decode the embedded admission policies: %w", err)
				return
			}
			switch raw["kind"] {
			case "ValidatingAdmissionPolicy":
				var p admissionv1.ValidatingAdmissionPolicy
				if shippedErr = runtime.DefaultUnstructuredConverter.FromUnstructured(raw, &p); shippedErr != nil {
					return
				}
				shipped.policies[p.Name] = &p
			case "ValidatingAdmissionPolicyBinding":
				var b admissionv1.ValidatingAdmissionPolicyBinding
				if shippedErr = runtime.DefaultUnstructuredConverter.FromUnstructured(raw, &b); shippedErr != nil {
					return
				}
				shipped.bindings[b.Name] = &b
			}
		}
		for _, n := range guardPolicies {
			if shipped.policies[n] == nil || shipped.bindings[n] == nil {
				shippedErr = fmt.Errorf("the embedded manifests lack policy or binding %s", n)
				return
			}
		}
		var cc map[string]any
		if err := yamlutil.NewYAMLOrJSONDecoder(bytes.NewReader(deploy.CephActuatorCephClientYAML), 4096).Decode(&cc); err != nil {
			shippedErr = fmt.Errorf("decode the embedded CephClient: %w", err)
			return
		}
		caps, _, _ := unstructured.NestedMap(cc, "spec", "caps")
		if len(caps) == 0 {
			shippedErr = errors.New("the embedded CephClient has no caps")
			return
		}
		shipped.caps = caps
	})
	return shipped, shippedErr
}

// ShippedCaps returns the CephX caps declared in the shipped CephClient.
func ShippedCaps() (map[string]any, error) {
	s, err := loadShipped()
	return s.caps, err
}

// VerifyGuards checks the live guard state:
//   - the three admission policies and their bindings exist, are not being
//     deleted, and match the shipped specs exactly, except that the template
//     policy's pinned image is an overlay pin;
//   - if image is set, that pin is exactly image; otherwise it must at least
//     be a non-zero digest;
//   - the CephClient for cephUser exists, is not being deleted, is Ready at
//     its current generation, keeps no Secret
//     in rook-ceph, and declares exactly the shipped caps.
//
// Any error, including an API error, means the guards are not verified.
// reader must be uncached.
func VerifyGuards(ctx context.Context, reader client.Reader, image, cephUser string) error {
	if !cephUserRE.MatchString(cephUser) {
		return fmt.Errorf("CephX user %q is not jita-observe or jita-observe-N", cephUser)
	}
	want, err := loadShipped()
	if err != nil {
		return err
	}
	for _, name := range guardPolicies {
		var p admissionv1.ValidatingAdmissionPolicy
		if err := reader.Get(ctx, types.NamespacedName{Name: name}, &p); err != nil {
			return fmt.Errorf("admission policy %s: %w", name, err)
		}
		if p.DeletionTimestamp != nil {
			return fmt.Errorf("admission policy %s is being deleted", name)
		}
		live := normalizePolicySpec(p.Spec)
		shippedSpec := normalizePolicySpec(want.policies[name].Spec)
		if name == TemplatePolicy {
			pin, err := takePinnedImage(&live)
			if err != nil {
				return fmt.Errorf("admission policy %s: %w", name, err)
			}
			m := pinnedImageExprRE.FindStringSubmatch(pin)
			if m == nil || m[1] == "0000000000000000000000000000000000000000000000000000000000000000" {
				return fmt.Errorf("admission policy %s pins no released image", name)
			}
			if image != "" && pin != "'"+image+"'" {
				return fmt.Errorf("admission policy %s pins %s, not %s", name, pin, image)
			}
			if _, err := takePinnedImage(&shippedSpec); err != nil {
				return err
			}
		}
		if !reflect.DeepEqual(live, shippedSpec) {
			return fmt.Errorf("admission policy %s does not match the shipped policy", name)
		}

		var b admissionv1.ValidatingAdmissionPolicyBinding
		if err := reader.Get(ctx, types.NamespacedName{Name: name}, &b); err != nil {
			return fmt.Errorf("admission policy binding %s: %w", name, err)
		}
		if b.DeletionTimestamp != nil {
			return fmt.Errorf("admission policy binding %s is being deleted", name)
		}
		if !reflect.DeepEqual(normalizeBindingSpec(b.Spec), normalizeBindingSpec(want.bindings[name].Spec)) {
			return fmt.Errorf("admission policy binding %s does not match the shipped binding", name)
		}
	}

	cc := &unstructured.Unstructured{}
	cc.SetAPIVersion(cephClientVersion)
	cc.SetKind("CephClient")
	if err := reader.Get(ctx, types.NamespacedName{Namespace: CephClientNS, Name: cephUser}, cc); err != nil {
		return fmt.Errorf("CephClient %s/%s: %w", CephClientNS, cephUser, err)
	}
	if cc.GetDeletionTimestamp() != nil {
		return fmt.Errorf("CephClient %s/%s is being deleted", CephClientNS, cephUser)
	}
	caps, _, _ := unstructured.NestedMap(cc.Object, "spec", "caps")
	if !reflect.DeepEqual(caps, want.caps) {
		return fmt.Errorf("CephClient %s/%s does not declare exactly the shipped caps", CephClientNS, cephUser)
	}
	if rs, _, _ := unstructured.NestedBool(cc.Object, "spec", "removeSecret"); !rs {
		return fmt.Errorf("CephClient %s/%s may keep its key in a Secret", CephClientNS, cephUser)
	}
	if phase, _, _ := unstructured.NestedString(cc.Object, "status", "phase"); phase != "Ready" {
		return fmt.Errorf("CephClient %s/%s is %q, not Ready", CephClientNS, cephUser, phase)
	}
	// Rook sets observedGeneration after it has applied the spec, so a Ready
	// phase from before the current spec doesn't vouch for its caps.
	if og, ok, _ := unstructured.NestedInt64(cc.Object, "status", "observedGeneration"); !ok || og != cc.GetGeneration() {
		return fmt.Errorf("CephClient %s/%s: Rook has not reconciled generation %d (observed %d)", CephClientNS, cephUser, cc.GetGeneration(), og)
	}
	return nil
}

func takePinnedImage(spec *admissionv1.ValidatingAdmissionPolicySpec) (string, error) {
	for i, v := range spec.Variables {
		if v.Name == pinnedImageVar {
			pin := v.Expression
			spec.Variables[i].Expression = ""
			return pin, nil
		}
	}
	return "", errors.New("no pinnedImage variable")
}

func normalizeSelector(sel *metav1.LabelSelector) *metav1.LabelSelector {
	if sel == nil || (len(sel.MatchLabels) == 0 && len(sel.MatchExpressions) == 0) {
		return nil
	}
	return sel.DeepCopy()
}

func normalizeMatch(mr *admissionv1.MatchResources) *admissionv1.MatchResources {
	if mr == nil {
		return nil
	}
	out := mr.DeepCopy()
	out.NamespaceSelector = normalizeSelector(out.NamespaceSelector)
	out.ObjectSelector = normalizeSelector(out.ObjectSelector)
	if out.MatchPolicy == nil {
		eq := admissionv1.Equivalent
		out.MatchPolicy = &eq
	}
	all := admissionv1.AllScopes
	for i := range out.ResourceRules {
		if out.ResourceRules[i].Scope == nil {
			out.ResourceRules[i].Scope = &all
		}
	}
	for i := range out.ExcludeResourceRules {
		if out.ExcludeResourceRules[i].Scope == nil {
			out.ExcludeResourceRules[i].Scope = &all
		}
	}
	return out
}

func normalizePolicySpec(spec admissionv1.ValidatingAdmissionPolicySpec) admissionv1.ValidatingAdmissionPolicySpec {
	out := *spec.DeepCopy()
	if out.FailurePolicy == nil {
		fail := admissionv1.Fail
		out.FailurePolicy = &fail
	}
	out.MatchConstraints = normalizeMatch(out.MatchConstraints)
	return out
}

func normalizeBindingSpec(spec admissionv1.ValidatingAdmissionPolicyBindingSpec) admissionv1.ValidatingAdmissionPolicyBindingSpec {
	out := *spec.DeepCopy()
	out.MatchResources = normalizeMatch(out.MatchResources)
	return out
}
