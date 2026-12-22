package talos

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	admissionv1 "k8s.io/api/admissionregistration/v1"
	corev1 "k8s.io/api/core/v1"
	apiequality "k8s.io/apimachinery/pkg/api/equality"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	utilnet "k8s.io/apimachinery/pkg/util/net"
	"k8s.io/apimachinery/pkg/util/yaml"
	"k8s.io/client-go/dynamic"
	"k8s.io/client-go/rest"
	"k8s.io/utils/ptr"
	"sigs.k8s.io/controller-runtime/pkg/client"

	"github.com/axolotlcloud/jita/api/v1alpha1"
	"github.com/axolotlcloud/jita/deploy"
)

type evidenceGuard struct {
	policy  admissionv1.ValidatingAdmissionPolicySpec
	binding admissionv1.ValidatingAdmissionPolicyBindingSpec
}

var ErrEvidenceAdmissionChanged = errors.New("evidence admission guard lost or changed")

type evidenceProbe struct {
	object   client.Object
	resource string
	policy   string
}

var evidenceGuards = sync.OnceValues(func() (map[string]evidenceGuard, error) {
	guards := map[string]evidenceGuard{
		"jita-accessrequest": {}, "jita-accesscatalog-status": {}, "jita-talosupgrade": {},
	}
	for _, manifest := range [][]byte{deploy.ValidatingAdmissionPolicyYAML, deploy.TalosValidatingAdmissionPolicyYAML} {
		dec := yaml.NewYAMLOrJSONDecoder(bytes.NewReader(manifest), 4096)
		for {
			var raw json.RawMessage
			if err := dec.Decode(&raw); err != nil {
				if errors.Is(err, io.EOF) {
					break
				}
				return nil, err
			}
			var p admissionv1.ValidatingAdmissionPolicy
			if err := json.Unmarshal(raw, &p); err != nil {
				return nil, err
			}
			g, ok := guards[p.Name]
			if !ok {
				continue
			}
			switch p.Kind {
			case "ValidatingAdmissionPolicy":
				p.Spec.MatchConstraints.MatchPolicy = ptr.To(admissionv1.Equivalent)
				p.Spec.MatchConstraints.NamespaceSelector = &metav1.LabelSelector{}
				p.Spec.MatchConstraints.ObjectSelector = &metav1.LabelSelector{}
				for i := range p.Spec.MatchConstraints.ResourceRules {
					p.Spec.MatchConstraints.ResourceRules[i].Scope = ptr.To(admissionv1.AllScopes)
				}
				g.policy = p.Spec
			case "ValidatingAdmissionPolicyBinding":
				var b admissionv1.ValidatingAdmissionPolicyBinding
				if err := json.Unmarshal(raw, &b); err != nil {
					return nil, err
				}
				g.binding = b.Spec
			}
			guards[p.Name] = g
		}
	}
	return guards, nil
})

// VerifyEvidenceAdmission checks the shipped guards and probes every API server
// published by Kubernetes. Probes cannot attest to uninterrupted enforcement.
func (p *Provider) VerifyEvidenceAdmission(ctx context.Context, ar *v1alpha1.AccessRequest, tu *v1alpha1.TalosUpgrade) (string, time.Duration, error) {
	reader := p.reader()
	guards, err := evidenceGuards()
	if err != nil {
		return "", 0, fmt.Errorf("load evidence admission guards: %w", err)
	}
	var identities strings.Builder
	var pendingTimeout time.Duration
	for _, name := range []string{"jita-accessrequest", "jita-accesscatalog-status", "jita-talosupgrade"} {
		expected := guards[name]
		if expected.policy.MatchConstraints == nil || expected.binding.PolicyName != name {
			return "", 0, fmt.Errorf("shipped evidence admission guard %q is incomplete", name)
		}
		var p admissionv1.ValidatingAdmissionPolicy
		if err := reader.Get(ctx, client.ObjectKey{Name: name}, &p); err != nil {
			return "", 0, evidenceGuardReadError("policy", name, err)
		}
		if name == "jita-accessrequest" {
			for i, v := range p.Spec.Variables {
				if v.Name != "pendingTimeout" || i >= len(expected.policy.Variables) || expected.policy.Variables[i].Name != v.Name {
					continue
				}
				const prefix, suffix = "duration('", "')"
				if !strings.HasPrefix(v.Expression, prefix) || !strings.HasSuffix(v.Expression, suffix) {
					break
				}
				pendingTimeout, err = time.ParseDuration(v.Expression[len(prefix) : len(v.Expression)-len(suffix)])
				if err == nil && pendingTimeout > 0 {
					p.Spec.Variables[i].Expression = expected.policy.Variables[i].Expression
				}
				break
			}
			if pendingTimeout <= 0 {
				return "", 0, fmt.Errorf("%w: invalid pending timeout", ErrEvidenceAdmissionChanged)
			}
		}
		if p.UID == "" || !p.DeletionTimestamp.IsZero() || !apiequality.Semantic.DeepEqual(p.Spec, expected.policy) {
			return "", 0, fmt.Errorf("%w: policy %q does not match the shipped guard", ErrEvidenceAdmissionChanged, name)
		}
		var b admissionv1.ValidatingAdmissionPolicyBinding
		if err := reader.Get(ctx, client.ObjectKey{Name: name}, &b); err != nil {
			return "", 0, evidenceGuardReadError("binding", name, err)
		}
		if b.UID == "" || !b.DeletionTimestamp.IsZero() || !apiequality.Semantic.DeepEqual(b.Spec, expected.binding) {
			return "", 0, fmt.Errorf("%w: binding %q does not match the shipped guard", ErrEvidenceAdmissionChanged, name)
		}
		fmt.Fprintf(&identities, "%s:%s:%s:%s:%s\n", name, p.UID, p.ResourceVersion, b.UID, b.ResourceVersion)
	}
	// A CRD status PUT requires a resourceVersion. A dry-run merge patch
	// exercises admission against the live object without an old version.
	body, err := json.Marshal(map[string]any{"status": map[string]any{"conditions": []metav1.Condition{{
		Type: "EvidenceAdmissionProbe", Status: metav1.ConditionTrue, Reason: "Probe", Message: "dry-run admission probe",
		LastTransitionTime: metav1.Now(),
	}}}})
	if err != nil {
		return "", 0, fmt.Errorf("encode evidence admission probe: %w", err)
	}
	probes := []evidenceProbe{
		{ar.DeepCopy(), "accessrequests", "jita-accessrequest"},
		{tu.DeepCopy(), "talosupgrades", "jita-talosupgrade"},
	}
	if p.APIServerConfig == nil {
		// In-process clients supplied without REST configuration (e.g. unit
		// tests) do not have a discoverable API server topology.
		for _, probe := range probes {
			if err := probe.denied(p.Client.Status().Patch(ctx, probe.object, client.RawPatch(types.MergePatchType, body), client.DryRunAll)); err != nil {
				return "", 0, err
			}
		}
	} else {
		if err := probeEvidenceAPIServers(ctx, reader, p.APIServerConfig, probes, body); err != nil {
			return "", 0, err
		}
	}
	fmt.Fprintln(&identities, pendingTimeout)
	return fmt.Sprintf("sha256:%x", sha256.Sum256([]byte(identities.String()))), pendingTimeout, nil
}

func evidenceGuardReadError(kind, name string, err error) error {
	if apierrors.IsNotFound(err) {
		return fmt.Errorf("%w: %s %q: %w", ErrEvidenceAdmissionChanged, kind, name, err)
	}
	return fmt.Errorf("read evidence admission %s %q: %w", kind, name, err)
}

func (p evidenceProbe) denied(err error) error {
	if err == nil {
		return fmt.Errorf("%w: probe for %s was not denied", ErrEvidenceAdmissionChanged, p.policy)
	}
	var se apierrors.APIStatus
	if !errors.As(err, &se) {
		return fmt.Errorf("probe for %s: %w", p.policy, err)
	}
	result := se.Status()
	if result.Reason != metav1.StatusReasonForbidden && result.Reason != metav1.StatusReasonInvalid {
		return fmt.Errorf("probe for %s: %w", p.policy, err)
	}
	denial := fmt.Sprintf("ValidatingAdmissionPolicy '%s' with binding '%s' denied request: evidence admission probe denied", p.policy, p.policy)
	want := apierrors.NewForbidden(v1alpha1.GroupVersion.WithResource(p.resource).GroupResource(), p.object.GetName(), errors.New(denial))
	if result.Message == want.ErrStatus.Message {
		if result.Details == nil || len(result.Details.Causes) == 0 ||
			(len(result.Details.Causes) == 1 && result.Details.Causes[0].Message == denial) {
			return nil
		}
	}
	return fmt.Errorf("%w: probe did not reach %s: %w", ErrEvidenceAdmissionChanged, p.policy, err)
}

func probeEvidenceAPIServers(ctx context.Context, reader client.Reader, cfg *rest.Config, probes []evidenceProbe, body []byte) error {
	origin, err := url.Parse(cfg.Host)
	if err != nil || origin.Scheme != "https" || origin.Hostname() == "" || cfg.Insecure || cfg.Transport != nil {
		return errors.New("verified HTTPS transport is required for admission probes")
	}
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	key := client.ObjectKey{Namespace: "default", Name: "kubernetes"}
	//nolint:staticcheck // The API servers maintain this named Endpoints directly; mirrored EndpointSlices may lag.
	var endpoints, live corev1.Endpoints
	if err := reader.Get(ctx, key, &endpoints); err != nil {
		return fmt.Errorf("read serving Kubernetes API endpoints: %w", err)
	}
	if endpoints.UID == "" || endpoints.ResourceVersion == "" || !endpoints.DeletionTimestamp.IsZero() {
		return errors.New("serving Kubernetes API endpoints are not established")
	}
	addresses, err := servingAPIAddresses(&endpoints)
	if err != nil {
		return err
	}
	for _, address := range addresses {
		if err := probeEvidenceAPIServer(ctx, cfg, probes, body, address); err != nil {
			return fmt.Errorf("evidence admission probe on API server %s: %w", address, err)
		}
	}
	if err := reader.Get(ctx, key, &live); err != nil {
		return fmt.Errorf("re-read serving Kubernetes API endpoints: %w", err)
	}
	if live.UID != endpoints.UID || live.ResourceVersion != endpoints.ResourceVersion {
		return errors.New("serving Kubernetes API endpoints changed during admission probes")
	}
	return nil
}

//nolint:staticcheck // Use the authoritative API server inventory, not its EndpointSlice mirror.
func servingAPIAddresses(endpoints *corev1.Endpoints) ([]string, error) {
	var addresses []string
	for _, subset := range endpoints.Subsets {
		if len(subset.NotReadyAddresses) > 0 || len(subset.Ports) != 1 {
			return nil, errors.New("serving Kubernetes API endpoints are ambiguous or not ready")
		}
		port := subset.Ports[0]
		if port.Name != "https" || port.Protocol != corev1.ProtocolTCP || port.Port < 1 || port.Port > 65535 {
			return nil, errors.New("serving Kubernetes API endpoints must specify an HTTPS port")
		}
		for _, address := range subset.Addresses {
			if _, err := netip.ParseAddr(address.IP); err != nil {
				return nil, errors.New("serving Kubernetes API endpoint is not an IP address")
			}
			addresses = append(addresses, net.JoinHostPort(address.IP, strconv.Itoa(int(port.Port))))
		}
	}
	slices.Sort(addresses)
	addresses = slices.Compact(addresses)
	if len(addresses) == 0 || len(addresses) > 32 {
		return nil, errors.New("serving Kubernetes API endpoint set is empty or too large to probe")
	}
	return addresses, nil
}

func probeEvidenceAPIServer(ctx context.Context, cfg *rest.Config, probes []evidenceProbe, body []byte, address string) error {
	pinned := rest.CopyConfig(cfg)
	// Change only the TCP destination. HTTPS still verifies the configured API
	// server identity before sending controller credentials.
	pinned.Proxy = http.ProxyURL(nil)
	pinned.Dial = func(ctx context.Context, _, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "tcp", address)
	}
	pinned.Timeout = 3 * time.Second
	hc, err := rest.HTTPClientFor(pinned)
	if err != nil {
		return err
	}
	hc.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	defer utilnet.CloseIdleConnectionsFor(hc.Transport)
	c, err := dynamic.NewForConfigAndClient(pinned, hc)
	if err != nil {
		return err
	}
	for _, probe := range probes {
		_, err = c.Resource(v1alpha1.GroupVersion.WithResource(probe.resource)).Namespace(probe.object.GetNamespace()).
			Patch(ctx, probe.object.GetName(), types.MergePatchType, body, metav1.PatchOptions{DryRun: []string{metav1.DryRunAll}}, "status")
		if err := probe.denied(err); err != nil {
			return err
		}
	}
	return nil
}
