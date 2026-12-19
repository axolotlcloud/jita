package upgrade

import (
	"bytes"
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"net/http"
	"path"
	"reflect"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/cosi-project/runtime/pkg/resource"
	"github.com/cosi-project/runtime/pkg/safe"
	"github.com/fluxcd/cli-utils/pkg/kstatus/polling"
	"github.com/fluxcd/cli-utils/pkg/kstatus/polling/clusterreader"
	"github.com/fluxcd/cli-utils/pkg/kstatus/polling/engine"
	"github.com/fluxcd/cli-utils/pkg/object"
	fluxssa "github.com/fluxcd/pkg/ssa"
	"github.com/go-logr/logr"
	"github.com/siderolabs/go-kubernetes/kubernetes/manifests"
	"github.com/siderolabs/go-kubernetes/kubernetes/ssa"
	ssacli "github.com/siderolabs/go-kubernetes/kubernetes/ssa/cli"
	ssaobject "github.com/siderolabs/go-kubernetes/kubernetes/ssa/object"
	talosclient "github.com/siderolabs/talos/pkg/machinery/client"
	"github.com/siderolabs/talos/pkg/machinery/constants"
	talosk8sres "github.com/siderolabs/talos/pkg/machinery/resources/k8s"
	admissionv1 "k8s.io/api/admissionregistration/v1"
	appsv1 "k8s.io/api/apps/v1"
	authenticationv1 "k8s.io/api/authentication/v1"
	authzv1 "k8s.io/api/authorization/v1"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/apimachinery/pkg/util/yaml"
	"k8s.io/client-go/discovery"
	"k8s.io/client-go/discovery/cached/memory"
	"k8s.io/client-go/dynamic"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/rest"
	"k8s.io/client-go/restmapper"
	"sigs.k8s.io/controller-runtime/pkg/client"
	ctrllog "sigs.k8s.io/controller-runtime/pkg/log"

	"github.com/axolotlcloud/jita/deploy"
)

const (
	// ManifestSyncServiceAccountNamespace is the fixed namespace of the
	// dedicated manifest-sync ServiceAccount.
	ManifestSyncServiceAccountNamespace = "jita-system"

	// ManifestSyncServiceAccountName is the fixed name of the dedicated
	// manifest-sync ServiceAccount holding standing narrow RBAC bounded by the
	// jita-talos-provider-manifest-sync ValidatingAdmissionPolicy.
	ManifestSyncServiceAccountName = "jita-talos-manifest-sync"

	// ManifestSyncUsername is the exact Kubernetes username matched by the
	// jita-talos-provider-manifest-sync ValidatingAdmissionPolicy.
	ManifestSyncUsername = "system:serviceaccount:" + ManifestSyncServiceAccountNamespace + ":" + ManifestSyncServiceAccountName

	// ManifestSyncPolicyName is the name of the shipped
	// ValidatingAdmissionPolicy and ValidatingAdmissionPolicyBinding guarding
	// manifest sync writes.
	ManifestSyncPolicyName = "jita-talos-provider-manifest-sync"

	//nolint:gosec // Talos manifest ID and Kubernetes Secret type identifier, not a credential.
	bootstrapTokenManifestID = "00-kubelet-bootstrapping-token"
	//nolint:gosec // Kubernetes bootstrap-token Secret name prefix, not a credential.
	bootstrapTokenSecretPrefix = "bootstrap-token-"
	//nolint:gosec // Kubernetes Secret type identifier, not a credential.
	bootstrapTokenSecretType = "bootstrap.kubernetes.io/token"

	// Talos (v1.10.9 through v1.14.8) renders kubeconfig-in-cluster under COSI
	// manifest ID 11-kube-config-in-cluster for stock kube-proxy/Flannel;
	// clusters using Cilium kube-proxy replacement do not consume it, so sync
	// skips it strictly under that COSI manifest ID and exact object identity.
	kubeconfigInClusterManifestID = "11-kube-config-in-cluster"
	kubeconfigInClusterName       = "kubeconfig-in-cluster"

	// Minimum remaining grant lifetime required before dispatching a live
	// UpgradeK8s so the rollout and manifest-sync token window have headroom.
	minLiveUpgradeK8sDispatchRemaining = 15 * time.Minute

	// Kubernetes TokenRequest enforces a minimum expirationSeconds of 600 (10m).
	// Clock skew and request latency are budgeted before issuing; tokens whose
	// returned expirationTimestamp exceeds grantExpiresAt are always rejected
	// with zero allowance.
	manifestSyncTokenDuration          = 10 * time.Minute
	manifestSyncTokenExpirationSeconds = int64(manifestSyncTokenDuration / time.Second)
	manifestSyncTokenSkewBudget        = 15 * time.Second

	manifestSyncReconcileTimeout = 5 * time.Minute
	defaultSSAWaitInterval       = 2 * time.Second
)

type k8sMutationTarget struct {
	Group     string
	Resource  string
	Namespace string
	Name      string
}

func (t k8sMutationTarget) String() string {
	gr := t.Resource
	if t.Group != "" {
		gr = t.Group + "/" + t.Resource
	}
	if t.Namespace != "" {
		return fmt.Sprintf("%s %s/%s", gr, t.Namespace, t.Name)
	}
	return fmt.Sprintf("%s %s", gr, t.Name)
}

type resolvedManifestTarget struct {
	obj        *unstructured.Unstructured
	gvr        schema.GroupVersionResource
	namespaced bool
	target     k8sMutationTarget
}

func isForbiddenK8sMutation(group, res, subresource string) bool {
	if subresource != "" {
		return true
	}
	switch group {
	case "jita.axolotl.cloud", "admissionregistration.k8s.io", "authentication.k8s.io":
		return true
	case "":
		return res == "secrets"
	}
	return false
}

// isBootstrapTokenSecret reports whether obj is Talos's static kubelet
// bootstrap-token Secret (kube-system/bootstrap-token-* of type
// bootstrap.kubernetes.io/token), which never changes during a Kubernetes
// upgrade and must never be written by jita-talos-provider.
func isBootstrapTokenSecret(obj *unstructured.Unstructured) bool {
	if obj == nil {
		return false
	}
	gvk := obj.GroupVersionKind()
	if gvk.Group != "" || gvk.Version != "v1" || gvk.Kind != "Secret" {
		return false
	}
	if obj.GetNamespace() != kubeSystemNamespace {
		return false
	}
	if !strings.HasPrefix(obj.GetName(), bootstrapTokenSecretPrefix) || len(obj.GetName()) <= len(bootstrapTokenSecretPrefix) {
		return false
	}
	secType, _, _ := unstructured.NestedString(obj.Object, "type")
	return secType == bootstrapTokenSecretType
}

// isKubeconfigInClusterConfigMap reports whether obj is Talos's
// kube-system/kubeconfig-in-cluster ConfigMap, which is skipped because
// supported clusters disable kube-proxy and nothing mounts it.
func isKubeconfigInClusterConfigMap(obj *unstructured.Unstructured) bool {
	if obj == nil {
		return false
	}
	gvk := obj.GroupVersionKind()
	return gvk.Group == "" &&
		gvk.Version == "v1" &&
		gvk.Kind == "ConfigMap" &&
		obj.GetNamespace() == kubeSystemNamespace &&
		obj.GetName() == kubeconfigInClusterName
}

// fetchFilteredBootstrapManifests lists Talos's rendered bootstrap manifests
// from controlPlaneNode and filters out ONLY:
//   - 00-kubelet-bootstrapping-token (v1/Secret kube-system/bootstrap-token-* of
//     type bootstrap.kubernetes.io/token), and
//   - 11-kube-config-in-cluster (v1/ConfigMap kube-system/kubeconfig-in-cluster).
//
// Any other Secret, kubeconfig-in-cluster under another manifest ID, or
// unexpected object is preserved so preflight fails closed on it.
func fetchFilteredBootstrapManifests(
	ctx context.Context,
	cpRaw *talosclient.Client,
	controlPlaneNode string,
) ([]*unstructured.Unstructured, error) {
	nodeCtx := talosclient.WithNode(ctx, controlPlaneNode)
	items, err := safe.StateList[*talosk8sres.Manifest](
		nodeCtx,
		cpRaw.COSI,
		resource.NewMetadata(talosk8sres.ControlPlaneNamespaceName, talosk8sres.ManifestType, "", resource.VersionUndefined),
	)
	if err != nil {
		return nil, fmt.Errorf("list Talos bootstrap manifests on %q: %w", controlPlaneNode, err)
	}

	list := make([]*talosk8sres.Manifest, 0, items.Len())
	for m := range items.All() {
		list = append(list, m)
	}
	slices.SortFunc(list, func(a, b *talosk8sres.Manifest) int {
		return cmp.Compare(a.Metadata().ID(), b.Metadata().ID())
	})

	objects := make([]*unstructured.Unstructured, 0, len(list)*2)
	for _, manifest := range list {
		manifestID := manifest.Metadata().ID()
		for _, item := range manifest.TypedSpec().Items {
			obj := (&unstructured.Unstructured{Object: item.Object}).DeepCopy()
			if manifestID == bootstrapTokenManifestID && isBootstrapTokenSecret(obj) {
				continue
			}
			if manifestID == kubeconfigInClusterManifestID && isKubeconfigInClusterConfigMap(obj) {
				continue
			}
			objects = append(objects, obj)
		}
	}
	return objects, nil
}

type manifestSyncObjectKey struct {
	GVK       schema.GroupVersionKind
	Namespace string
	Name      string
}

// allowedBootstrapManifestObjects is the exact set of Talos-rendered bootstrap
// objects permitted for manifest sync, checked strictly BEFORE discovery or
// SSAR so a rendered manifest can never target standing provider objects (such
// as jita-system/jita-talos-boot-lineage) or unexpected API versions/kinds even
// if SSAR would otherwise allow them. The SSA inventory ConfigMap is added
// separately only when useSSA is true.
var allowedBootstrapManifestObjects = map[manifestSyncObjectKey]struct{}{
	{GVK: schema.GroupVersionKind{Group: "", Version: "v1", Kind: "ServiceAccount"}, Namespace: kubeSystemNamespace, Name: "coredns"}:                                              {},
	{GVK: schema.GroupVersionKind{Group: "", Version: "v1", Kind: "ConfigMap"}, Namespace: kubeSystemNamespace, Name: "coredns"}:                                                   {},
	{GVK: schema.GroupVersionKind{Group: "", Version: "v1", Kind: "Service"}, Namespace: kubeSystemNamespace, Name: "kube-dns"}:                                                    {},
	{GVK: schema.GroupVersionKind{Group: "apps", Version: "v1", Kind: "Deployment"}, Namespace: kubeSystemNamespace, Name: "coredns"}:                                              {},
	{GVK: schema.GroupVersionKind{Group: "rbac.authorization.k8s.io", Version: "v1", Kind: "ClusterRole"}, Namespace: "", Name: "system:coredns"}:                                  {},
	{GVK: schema.GroupVersionKind{Group: "rbac.authorization.k8s.io", Version: "v1", Kind: "ClusterRole"}, Namespace: "", Name: "system:talos-nodes"}:                              {},
	{GVK: schema.GroupVersionKind{Group: "rbac.authorization.k8s.io", Version: "v1", Kind: "ClusterRoleBinding"}, Namespace: "", Name: "system:coredns"}:                           {},
	{GVK: schema.GroupVersionKind{Group: "rbac.authorization.k8s.io", Version: "v1", Kind: "ClusterRoleBinding"}, Namespace: "", Name: "system-bootstrap-node-bootstrapper"}:       {},
	{GVK: schema.GroupVersionKind{Group: "rbac.authorization.k8s.io", Version: "v1", Kind: "ClusterRoleBinding"}, Namespace: "", Name: "system-bootstrap-approve-node-client-csr"}: {},
	{GVK: schema.GroupVersionKind{Group: "rbac.authorization.k8s.io", Version: "v1", Kind: "ClusterRoleBinding"}, Namespace: "", Name: "system-bootstrap-node-renewal"}:            {},
	{GVK: schema.GroupVersionKind{Group: "rbac.authorization.k8s.io", Version: "v1", Kind: "ClusterRoleBinding"}, Namespace: "", Name: "system:talos-nodes"}:                       {},
}

// resolveGVKResourceStrict queries live cluster discovery for gvk and fails
// closed if the API version or kind is not actually served by kube-apiserver.
// Unlike a static fallback map, this rejects unserved API versions before any
// manifest write occurs.
func resolveGVKResourceStrict(cs kubernetes.Interface, gvk schema.GroupVersionKind) (string, bool, error) {
	if cs == nil || cs.Discovery() == nil {
		return "", false, fmt.Errorf("kubernetes discovery client is unavailable to verify %s", gvk)
	}
	resList, err := cs.Discovery().ServerResourcesForGroupVersion(gvk.GroupVersion().String())
	if err != nil {
		return "", false, fmt.Errorf("API version %s is not served by this cluster: %w", gvk.GroupVersion().String(), err)
	}
	if resList != nil {
		for _, r := range resList.APIResources {
			if r.Kind == gvk.Kind && !strings.Contains(r.Name, "/") {
				return r.Name, r.Namespaced, nil
			}
		}
	}
	return "", false, fmt.Errorf("API version %s kind %s is not served by this cluster", gvk.GroupVersion().String(), gvk.Kind)
}

// validateManifestSyncObjects validates every rendered object against the exact
// hardcoded (GVK, namespace, name) allowlist and live cluster discovery without
// requiring write credentials, so it can run both before UpgradeK8s dispatch
// and again at the sync boundary.
func validateManifestSyncObjects(
	cs kubernetes.Interface,
	objects []*unstructured.Unstructured,
) ([]resolvedManifestTarget, map[k8sMutationTarget]struct{}, error) {
	allowed := make(map[k8sMutationTarget]struct{}, len(objects)+1)
	resolved := make([]resolvedManifestTarget, 0, len(objects))

	for _, obj := range objects {
		gvk := obj.GroupVersionKind()
		if gvk.Version == "" || gvk.Kind == "" || strings.TrimSpace(obj.GetName()) == "" {
			return nil, nil, fmt.Errorf("bootstrap manifest %s has empty apiVersion, kind, or metadata.name", gvk)
		}
		if gvk.Group == "" && gvk.Kind == "Secret" {
			return nil, nil, fmt.Errorf("bootstrap manifest %s %s/%s targets a forbidden Kubernetes resource (/secrets)",
				gvk, obj.GetNamespace(), obj.GetName())
		}
		key := manifestSyncObjectKey{
			GVK:       gvk,
			Namespace: obj.GetNamespace(),
			Name:      obj.GetName(),
		}
		if _, ok := allowedBootstrapManifestObjects[key]; !ok {
			return nil, nil, fmt.Errorf("rendered Talos bootstrap manifest %s %s/%s is outside the supported manifest-sync allowlist",
				gvk, obj.GetNamespace(), obj.GetName())
		}

		res, namespaced, err := resolveGVKResourceStrict(cs, gvk)
		if err != nil {
			return nil, nil, fmt.Errorf("resolve bootstrap manifest %s %s/%s: %w", gvk, obj.GetNamespace(), obj.GetName(), err)
		}
		if isForbiddenK8sMutation(gvk.Group, res, "") {
			return nil, nil, fmt.Errorf("bootstrap manifest %s %s/%s targets a forbidden Kubernetes resource (%s/%s)",
				gvk, obj.GetNamespace(), obj.GetName(), gvk.Group, res)
		}
		ns := obj.GetNamespace()
		if !namespaced {
			if ns != "" {
				return nil, nil, fmt.Errorf("cluster-scoped bootstrap manifest %s %q unexpectedly sets namespace %q", gvk, obj.GetName(), ns)
			}
		} else if ns == "" {
			return nil, nil, fmt.Errorf("namespaced bootstrap manifest %s %q is missing metadata.namespace", gvk, obj.GetName())
		}
		target := k8sMutationTarget{
			Group:     gvk.Group,
			Resource:  res,
			Namespace: ns,
			Name:      obj.GetName(),
		}
		if _, dup := allowed[target]; !dup {
			allowed[target] = struct{}{}
		}
		resolved = append(resolved, resolvedManifestTarget{
			obj:        obj,
			gvr:        schema.GroupVersionResource{Group: gvk.Group, Version: gvk.Version, Resource: res},
			namespaced: namespaced,
			target:     target,
		})
	}
	return resolved, allowed, nil
}

// preflightManifestSyncRBAC validates every rendered manifest against the
// exact supported (GVK, namespace, name) allowlist independent of SSAR,
// verifies via live discovery that every API version/kind is served by the
// cluster, rejects any forbidden resource (including Secrets), derives the
// exact allowed Kubernetes mutation target set (adding the SSA inventory
// ConfigMap only when useSSA is true), and verifies the exact named RBAC verbs
// (get + update/patch only; zero collection create permissions) for the
// dedicated sync ServiceAccount via SelfSubjectAccessReview before any
// manifest write occurs.
func preflightManifestSyncRBAC(
	ctx context.Context,
	cs kubernetes.Interface,
	objects []*unstructured.Unstructured,
	useSSA bool,
) ([]resolvedManifestTarget, map[k8sMutationTarget]struct{}, error) {
	resolved, allowed, err := validateManifestSyncObjects(cs, objects)
	if err != nil {
		return nil, nil, err
	}

	checks := make([]authzv1.ResourceAttributes, 0, len(resolved)*2+4)
	seenChecks := map[authzv1.ResourceAttributes]struct{}{}
	addCheck := func(ra authzv1.ResourceAttributes) {
		if _, dup := seenChecks[ra]; dup {
			return
		}
		seenChecks[ra] = struct{}{}
		checks = append(checks, ra)
	}

	if useSSA {
		addCheck(authzv1.ResourceAttributes{
			Group:    "",
			Resource: "namespaces",
			Name:     constants.KubernetesInventoryNamespace,
			Verb:     "get",
		})
		invTarget := k8sMutationTarget{
			Group:     "",
			Resource:  "configmaps",
			Namespace: constants.KubernetesInventoryNamespace,
			Name:      constants.KubernetesBootstrapManifestsInventoryName,
		}
		allowed[invTarget] = struct{}{}
		addCheck(authzv1.ResourceAttributes{
			Group:     invTarget.Group,
			Resource:  invTarget.Resource,
			Namespace: invTarget.Namespace,
			Name:      invTarget.Name,
			Verb:      "get",
		})
		addCheck(authzv1.ResourceAttributes{
			Group:     invTarget.Group,
			Resource:  invTarget.Resource,
			Namespace: invTarget.Namespace,
			Name:      invTarget.Name,
			Verb:      "update",
		})
	}

	writeVerb := "update"
	if useSSA {
		writeVerb = "patch"
	}
	for _, r := range resolved {
		addCheck(authzv1.ResourceAttributes{
			Group:     r.target.Group,
			Resource:  r.target.Resource,
			Namespace: r.target.Namespace,
			Name:      r.target.Name,
			Verb:      "get",
		})
		addCheck(authzv1.ResourceAttributes{
			Group:     r.target.Group,
			Resource:  r.target.Resource,
			Namespace: r.target.Namespace,
			Name:      r.target.Name,
			Verb:      writeVerb,
		})
	}

	for _, ra := range checks {
		if err := requireSSAR(ctx, cs, ra); err != nil {
			return nil, nil, fmt.Errorf("rendered Talos bootstrap manifest target not permitted by manifest-sync RBAC: %w", err)
		}
	}
	return resolved, allowed, nil
}

var (
	shippedVAPOnce    sync.Once
	shippedVAPPolicy  *admissionv1.ValidatingAdmissionPolicy
	shippedVAPBinding *admissionv1.ValidatingAdmissionPolicyBinding
	shippedVAPErr     error
)

func loadShippedManifestSyncPolicy() (*admissionv1.ValidatingAdmissionPolicy, *admissionv1.ValidatingAdmissionPolicyBinding, error) {
	shippedVAPOnce.Do(func() {
		dec := yaml.NewYAMLOrJSONDecoder(bytes.NewReader(deploy.TalosValidatingAdmissionPolicyYAML), 4096)
		for {
			var raw map[string]any
			if err := dec.Decode(&raw); err != nil {
				if errors.Is(err, io.EOF) {
					break
				}
				shippedVAPErr = fmt.Errorf("decode embedded manifest-sync ValidatingAdmissionPolicy YAML: %w", err)
				return
			}
			if len(raw) == 0 {
				continue
			}
			kind, _ := raw["kind"].(string)
			switch kind {
			case "ValidatingAdmissionPolicy":
				var p admissionv1.ValidatingAdmissionPolicy
				if err := runtime.DefaultUnstructuredConverter.FromUnstructured(raw, &p); err != nil {
					shippedVAPErr = fmt.Errorf("convert embedded ValidatingAdmissionPolicy: %w", err)
					return
				}
				if p.Name == ManifestSyncPolicyName {
					shippedVAPPolicy = &p
				}
			case "ValidatingAdmissionPolicyBinding":
				var b admissionv1.ValidatingAdmissionPolicyBinding
				if err := runtime.DefaultUnstructuredConverter.FromUnstructured(raw, &b); err != nil {
					shippedVAPErr = fmt.Errorf("convert embedded ValidatingAdmissionPolicyBinding: %w", err)
					return
				}
				if b.Name == ManifestSyncPolicyName {
					shippedVAPBinding = &b
				}
			}
		}
		if shippedVAPPolicy == nil {
			shippedVAPErr = fmt.Errorf("embedded manifest does not contain ValidatingAdmissionPolicy %q", ManifestSyncPolicyName)
			return
		}
		if shippedVAPBinding == nil {
			shippedVAPErr = fmt.Errorf("embedded manifest does not contain ValidatingAdmissionPolicyBinding %q", ManifestSyncPolicyName)
			return
		}
	})
	return shippedVAPPolicy, shippedVAPBinding, shippedVAPErr
}

func normalizeLabelSelector(sel *metav1.LabelSelector) *metav1.LabelSelector {
	if sel == nil || (len(sel.MatchLabels) == 0 && len(sel.MatchExpressions) == 0) {
		return nil
	}
	return sel.DeepCopy()
}

func normalizeMatchResources(mr *admissionv1.MatchResources) *admissionv1.MatchResources {
	if mr == nil {
		return nil
	}
	out := mr.DeepCopy()
	out.NamespaceSelector = normalizeLabelSelector(out.NamespaceSelector)
	out.ObjectSelector = normalizeLabelSelector(out.ObjectSelector)
	if out.MatchPolicy == nil {
		eq := admissionv1.Equivalent
		out.MatchPolicy = &eq
	}
	allScopes := admissionv1.AllScopes
	for i := range out.ResourceRules {
		if out.ResourceRules[i].Scope == nil {
			out.ResourceRules[i].Scope = &allScopes
		}
	}
	for i := range out.ExcludeResourceRules {
		if out.ExcludeResourceRules[i].Scope == nil {
			out.ExcludeResourceRules[i].Scope = &allScopes
		}
	}
	return out
}

func normalizeVAPSpec(spec admissionv1.ValidatingAdmissionPolicySpec) admissionv1.ValidatingAdmissionPolicySpec {
	out := *spec.DeepCopy()
	if out.FailurePolicy == nil {
		fail := admissionv1.Fail
		out.FailurePolicy = &fail
	}
	out.MatchConstraints = normalizeMatchResources(out.MatchConstraints)
	return out
}

func normalizeVAPBindingSpec(spec admissionv1.ValidatingAdmissionPolicyBindingSpec) admissionv1.ValidatingAdmissionPolicyBindingSpec {
	out := *spec.DeepCopy()
	if out.MatchResources != nil {
		out.MatchResources = normalizeMatchResources(out.MatchResources)
	}
	return out
}

// verifyManifestSyncAdmissionPolicy checks that the live
// ValidatingAdmissionPolicy and ValidatingAdmissionPolicyBinding guarding
// jita-talos-manifest-sync exist, are not terminating, and match the exact
// shipped spec (failurePolicy, matchConditions, matchConstraints, variables,
// validations, validationActions, and unrestricted binding scope).
func verifyManifestSyncAdmissionPolicy(ctx context.Context, providerCfg *rest.Config) error {
	if providerCfg == nil {
		return errors.New("provider Kubernetes REST config is required to verify manifest-sync ValidatingAdmissionPolicy")
	}
	expectedPolicy, expectedBinding, err := loadShippedManifestSyncPolicy()
	if err != nil {
		return err
	}
	provCS, err := kubernetes.NewForConfig(providerCfg)
	if err != nil {
		return fmt.Errorf("create provider Kubernetes client for admission policy verification: %w", err)
	}

	policy, err := provCS.AdmissionregistrationV1().ValidatingAdmissionPolicies().Get(ctx, ManifestSyncPolicyName, metav1.GetOptions{})
	if err != nil {
		return fmt.Errorf("required ValidatingAdmissionPolicy %q is unavailable: %w", ManifestSyncPolicyName, err)
	}
	if policy.DeletionTimestamp != nil {
		return fmt.Errorf("required ValidatingAdmissionPolicy %q is terminating", ManifestSyncPolicyName)
	}
	if !reflect.DeepEqual(normalizeVAPSpec(policy.Spec), normalizeVAPSpec(expectedPolicy.Spec)) {
		return fmt.Errorf("ValidatingAdmissionPolicy %q spec does not match the shipped manifest-sync policy", ManifestSyncPolicyName)
	}

	binding, err := provCS.AdmissionregistrationV1().ValidatingAdmissionPolicyBindings().Get(ctx, ManifestSyncPolicyName, metav1.GetOptions{})
	if err != nil {
		return fmt.Errorf("required ValidatingAdmissionPolicyBinding %q is unavailable: %w", ManifestSyncPolicyName, err)
	}
	if binding.DeletionTimestamp != nil {
		return fmt.Errorf("required ValidatingAdmissionPolicyBinding %q is terminating", ManifestSyncPolicyName)
	}
	if binding.Spec.MatchResources != nil {
		return fmt.Errorf("ValidatingAdmissionPolicyBinding %q must not narrow scope with matchResources", ManifestSyncPolicyName)
	}
	if !reflect.DeepEqual(normalizeVAPBindingSpec(binding.Spec), normalizeVAPBindingSpec(expectedBinding.Spec)) {
		return fmt.Errorf("ValidatingAdmissionPolicyBinding %q spec does not match the shipped manifest-sync binding", ManifestSyncPolicyName)
	}
	return nil
}

// checkForeignFieldOwnership inspects current's metadata.managedFields and
// refuses field-ownership takeover ONLY when a write would change a field owned
// by a non-subresource manager other than Talos's field manager
// (constants.KubernetesFieldManagerName) — i.e. when the foreign-owned live
// value differs from the desired render, or (in legacy full-object PUT mode)
// when a foreign manager owns a key present in current that is omitted from
// desired and would be dropped by replacement (exempting only
// kube-controller-manager's deployment.kubernetes.io/revision annotation on
// Deployment). When a foreign-owned field already equals the desired render,
// sync proceeds: legacy diff writes nothing for that field and SSA takes
// ownership without altering the value.
func checkForeignFieldOwnership(current, desired *unstructured.Unstructured, isLegacy bool) error {
	if current == nil || desired == nil {
		return nil
	}
	return checkManagedFieldsOwnership(
		current.GetKind(),
		formatUnstructuredKey(current),
		current.GetManagedFields(),
		current.Object,
		desired.Object,
		isLegacy,
	)
}

func checkManagedFieldsOwnership(
	kind string,
	objKey string,
	managedFields []metav1.ManagedFieldsEntry,
	currentObj map[string]any,
	desiredObj map[string]any,
	isLegacy bool,
) error {
	contentKeys := []string{
		"data",
		"binaryData",
		"spec",
		"rules",
		"subjects",
		"roleRef",
		"automountServiceAccountToken",
		"secrets",
		"imagePullSecrets",
	}

	curMeta, _ := currentObj["metadata"].(map[string]any)
	desMeta, _ := desiredObj["metadata"].(map[string]any)

	// Collect Talos's own SSA Apply field trees. In Kubernetes
	// structured-merge-diff, when Talos SSA-applies a value identical to an
	// older foreign Update manager's value, Kubernetes grants Talos Apply
	// ownership while leaving the older Update entry intact until the value
	// changes; any subsequent modifying foreign Update strips the field from
	// Talos's Apply set. Therefore, in SSA mode, a field still owned by Talos
	// via Operation=Apply has not been modified by a foreign Update manager
	// since Talos took ownership.
	var talosApplyRoots []any
	if !isLegacy {
		for _, mf := range managedFields {
			if mf.Subresource != "" || mf.Manager != constants.KubernetesFieldManagerName || mf.Operation != metav1.ManagedFieldsOperationApply {
				continue
			}
			if mf.FieldsV1 == nil || len(mf.FieldsV1.GetRawBytes()) == 0 {
				continue
			}
			var tRoot map[string]any
			if err := json.Unmarshal(mf.FieldsV1.GetRawBytes(), &tRoot); err == nil {
				talosApplyRoots = append(talosApplyRoots, tRoot)
			}
		}
	}

	for _, mf := range managedFields {
		if mf.Subresource != "" || mf.Manager == "" || mf.Manager == constants.KubernetesFieldManagerName {
			continue
		}
		if mf.FieldsV1 == nil {
			continue
		}
		rawFields := mf.FieldsV1.GetRawBytes()
		if len(rawFields) == 0 {
			continue
		}
		var root map[string]any
		if err := json.Unmarshal(rawFields, &root); err != nil {
			return fmt.Errorf("refusing field-ownership takeover on %s %s: unreadable managedFields for manager %q: %w",
				kind, objKey, mf.Manager, err)
		}
		var sharedTalosRoots []any
		if !isLegacy && mf.Operation == metav1.ManagedFieldsOperationUpdate {
			sharedTalosRoots = talosApplyRoots
		}
		for _, k := range contentKeys {
			ownedField, owned := root["f:"+k]
			if !owned {
				continue
			}
			curVal, curExists := currentObj[k]
			desVal, desExists := desiredObj[k]
			if diffPath := findDifferingForeignField(k, ownedField, stepFieldsV1Nodes(sharedTalosRoots, "f:"+k), curVal, curExists, desVal, desExists, isLegacy, kind, mf.Manager); diffPath != "" {
				if isLegacy {
					return fmt.Errorf("refusing legacy replacement on %s %s: field %s owned by foreign manager %q differs from desired render (expected owner %q)",
						kind, objKey, diffPath, mf.Manager, constants.KubernetesFieldManagerName)
				}
				return fmt.Errorf("refusing field-ownership takeover on %s %s: field %s owned by foreign manager %q differs from desired render (expected owner %q)",
					kind, objKey, diffPath, mf.Manager, constants.KubernetesFieldManagerName)
			}
		}
		if metaField, ok := root["f:metadata"].(map[string]any); ok {
			talosMetaNodes := stepFieldsV1Nodes(sharedTalosRoots, "f:metadata")
			for _, mk := range []string{"labels", "annotations"} {
				ownedMap, ok := metaField["f:"+mk]
				if !ok {
					continue
				}
				var curVal, desVal any
				var curExists, desExists bool
				if curMeta != nil {
					curVal, curExists = curMeta[mk]
				}
				if desMeta != nil {
					desVal, desExists = desMeta[mk]
				}
				if diffPath := findDifferingForeignField("metadata."+mk, ownedMap, stepFieldsV1Nodes(talosMetaNodes, "f:"+mk), curVal, curExists, desVal, desExists, isLegacy, kind, mf.Manager); diffPath != "" {
					if isLegacy {
						return fmt.Errorf("refusing legacy replacement on %s %s: %s owned by foreign manager %q differs from desired render (expected owner %q)",
							kind, objKey, diffPath, mf.Manager, constants.KubernetesFieldManagerName)
					}
					return fmt.Errorf("refusing field-ownership takeover on %s %s: %s owned by foreign manager %q differs from desired render (expected owner %q)",
						kind, objKey, diffPath, mf.Manager, constants.KubernetesFieldManagerName)
				}
			}
		}
	}
	return nil
}

func stepFieldsV1Nodes(nodes []any, key string) []any {
	if len(nodes) == 0 {
		return nil
	}
	var next []any
	for _, n := range nodes {
		m, ok := n.(map[string]any)
		if !ok {
			continue
		}
		if child, found := m[key]; found {
			next = append(next, child)
			continue
		}
		// A leaf node ({} or {".": {}}) owns the entire subtree.
		if isFieldsV1Leaf(m) {
			next = append(next, m)
		}
	}
	return next
}

func isFieldsV1Leaf(m map[string]any) bool {
	for k := range m {
		if k != "." {
			return false
		}
	}
	return true
}

func hasFieldsV1LeafOwnership(nodes []any) bool {
	for _, n := range nodes {
		m, ok := n.(map[string]any)
		if ok && isFieldsV1Leaf(m) {
			return true
		}
	}
	return false
}

func isExemptForeignField(kind, manager, fieldPath string) bool {
	return kind == "Deployment" &&
		manager == "kube-controller-manager" &&
		fieldPath == "metadata.annotations.deployment.kubernetes.io/revision"
}

// findDifferingForeignField walks a Kubernetes FieldsV1 tree and returns the
// first field path owned by a foreign manager whose live value would be changed
// (or dropped in legacy full-object PUT mode) by applying desired.
func findDifferingForeignField(
	prefix string,
	ownedNode any,
	talosApplyNodes []any,
	curVal any,
	curExists bool,
	desVal any,
	desExists bool,
	isLegacy bool,
	kind string,
	manager string,
) string {
	if isExemptForeignField(kind, manager, prefix) {
		return ""
	}
	ownedMap, isMap := ownedNode.(map[string]any)
	var childKeys []string
	if isMap {
		for ck := range ownedMap {
			if ck == "." {
				continue
			}
			childKeys = append(childKeys, ck)
		}
		slices.Sort(childKeys)
	}
	if len(childKeys) == 0 {
		if !isLegacy && hasFieldsV1LeafOwnership(talosApplyNodes) {
			return ""
		}
		// Leaf ownership: the foreign manager owns this exact field (or whole map/slice).
		if desExists {
			if !curExists {
				return prefix
			}
			if !isLegacy {
				// In SSA mode, owning a whole map (e.g. {"f:data":{}}) only conflicts
				// on keys that desired actually sets with a differing value; extra
				// keys in current are left untouched by SSA.
				if curMap, cOK := curVal.(map[string]any); cOK {
					if desMap, dOK := desVal.(map[string]any); dOK {
						dKeys := make([]string, 0, len(desMap))
						for dk := range desMap {
							dKeys = append(dKeys, dk)
						}
						slices.Sort(dKeys)
						for _, dk := range dKeys {
							childPath := prefix + "." + dk
							if isExemptForeignField(kind, manager, childPath) {
								continue
							}
							if hasFieldsV1LeafOwnership(stepFieldsV1Nodes(talosApplyNodes, "f:"+dk)) {
								continue
							}
							cv, cvOK := curMap[dk]
							if !cvOK || !jsonValuesEqual(cv, desMap[dk]) {
								return childPath
							}
						}
						return ""
					}
				}
			}
			if !jsonValuesEqual(curVal, desVal) {
				return prefix
			}
			return ""
		}
		// Field omitted from desired: in legacy PUT mode, replacing the object
		// drops any field present in current; in SSA mode it is untouched.
		if isLegacy && curExists {
			return prefix
		}
		return ""
	}

	for _, ck := range childKeys {
		nextTalos := stepFieldsV1Nodes(talosApplyNodes, ck)
		switch {
		case strings.HasPrefix(ck, "f:"):
			name := strings.TrimPrefix(ck, "f:")
			childPath := name
			if prefix != "" {
				childPath = prefix + "." + name
			}
			var cChild, dChild any
			var cOK, dOK bool
			if curMap, ok := curVal.(map[string]any); ok {
				cChild, cOK = curMap[name]
			}
			if desMap, ok := desVal.(map[string]any); ok {
				dChild, dOK = desMap[name]
			}
			if diff := findDifferingForeignField(childPath, ownedMap[ck], nextTalos, cChild, cOK, dChild, dOK, isLegacy, kind, manager); diff != "" {
				return diff
			}
		case strings.HasPrefix(ck, "k:"):
			rawSel := strings.TrimPrefix(ck, "k:")
			var sel map[string]any
			if err := json.Unmarshal([]byte(rawSel), &sel); err != nil {
				if desExists && (!curExists || !jsonValuesEqual(curVal, desVal)) {
					return prefix
				}
				if !desExists && isLegacy && curExists {
					return prefix
				}
				continue
			}
			cItem, cOK := findAssociativeListItem(curVal, sel)
			dItem, dOK := findAssociativeListItem(desVal, sel)
			childPath := prefix + "[" + rawSel + "]"
			if diff := findDifferingForeignField(childPath, ownedMap[ck], nextTalos, cItem, cOK, dItem, dOK, isLegacy, kind, manager); diff != "" {
				return diff
			}
		default:
			if !isLegacy && hasFieldsV1LeafOwnership(nextTalos) {
				continue
			}
			// Set item (v:) or positional index (i:) — compare container conservatively.
			if desExists && (!curExists || !jsonValuesEqual(curVal, desVal)) {
				return prefix
			}
			if !desExists && isLegacy && curExists {
				return prefix
			}
		}
	}
	return ""
}

func findAssociativeListItem(listVal any, sel map[string]any) (any, bool) {
	items, ok := listVal.([]any)
	if !ok {
		return nil, false
	}
	for _, item := range items {
		m, ok := item.(map[string]any)
		if !ok {
			continue
		}
		matched := true
		for k, want := range sel {
			got, exists := m[k]
			if !exists || !jsonValuesEqual(got, want) {
				matched = false
				break
			}
		}
		if matched {
			return m, true
		}
	}
	return nil, false
}

// jsonValuesEqual compares two unstructured JSON values canonically so numeric
// representation differences (e.g. int64 vs float64) compare equal.
func jsonValuesEqual(a, b any) bool {
	ab, errA := json.Marshal(a)
	bb, errB := json.Marshal(b)
	if errA != nil || errB != nil {
		return reflect.DeepEqual(a, b)
	}
	return bytes.Equal(ab, bb)
}

// normalizeObjectIgnoringStatus returns a deep copy of obj.Object with status,
// metadata.resourceVersion, and metadata.managedFields removed so callers can
// verify that a refreshed live object has experienced only status-subresource
// updates since preflight.
func normalizeObjectIgnoringStatus(obj *unstructured.Unstructured) map[string]any {
	if obj == nil {
		return nil
	}
	cp := obj.DeepCopy().Object
	delete(cp, "status")
	if metaMap, ok := cp["metadata"].(map[string]any); ok {
		delete(metaMap, "resourceVersion")
		delete(metaMap, "managedFields")
	}
	return cp
}

func formatUnstructuredKey(obj *unstructured.Unstructured) string {
	if obj.GetNamespace() != "" {
		return obj.GetNamespace() + "/" + obj.GetName()
	}
	return obj.GetName()
}

type verifiedTargetSnapshot struct {
	target     k8sMutationTarget
	gvr        schema.GroupVersionResource
	namespaced bool
	isLegacy   bool
	rv         string
	uid        types.UID
	generation int64
	normalized map[string]any
	desired    *unstructured.Unstructured
}

// preflightManifestSyncExistenceAndOwnership performs read-only verification of
// live bootstrap objects (and SSA inventory when useSSA is true):
//  1. every rendered object (and the SSA inventory ConfigMap in SSA mode)
//     already exists in the cluster,
//  2. when useSSA is true, the SSA inventory ConfigMap is mutable, has valid
//     inventory entries, and has no foreign-owned fields that would be changed,
//  3. no foreign field manager owns a field whose live value differs from the
//     desired render (or an omitted key in legacy full-object PUT mode).
//
// It uses only read-only GET requests so it can run both before dispatch (under
// jita-talos-provider's read-only RBAC, before any Talos write or token mint)
// and again at the sync boundary (under the sync ServiceAccount).
func preflightManifestSyncExistenceAndOwnership(
	ctx context.Context,
	restCfg *rest.Config,
	cs kubernetes.Interface,
	resolved []resolvedManifestTarget,
	useSSA bool,
) ([]*unstructured.Unstructured, *corev1.ConfigMap, error) {
	var invCM *corev1.ConfigMap
	if useSSA {
		var err error
		invCM, err = cs.CoreV1().ConfigMaps(constants.KubernetesInventoryNamespace).Get(
			ctx,
			constants.KubernetesBootstrapManifestsInventoryName,
			metav1.GetOptions{},
		)
		if err != nil {
			if apierrors.IsNotFound(err) {
				return nil, nil, fmt.Errorf("SSA inventory ConfigMap %s/%s does not exist; refusing to create missing bootstrap objects automatically (create it in a supervised manual step first)",
					constants.KubernetesInventoryNamespace, constants.KubernetesBootstrapManifestsInventoryName)
			}
			return nil, nil, fmt.Errorf("get SSA inventory ConfigMap %s/%s: %w",
				constants.KubernetesInventoryNamespace, constants.KubernetesBootstrapManifestsInventoryName, err)
		}
		if invCM.Immutable != nil && *invCM.Immutable {
			return nil, nil, fmt.Errorf("SSA inventory ConfigMap %s/%s is immutable; refusing to run SSA manifest sync before any live write",
				constants.KubernetesInventoryNamespace, constants.KubernetesBootstrapManifestsInventoryName)
		}
		for k := range invCM.Data {
			if _, pErr := ssaobject.ParseObjMetadata(k); pErr != nil {
				return nil, nil, fmt.Errorf("SSA inventory ConfigMap %s/%s contains invalid inventory entry %q: %w",
					constants.KubernetesInventoryNamespace, constants.KubernetesBootstrapManifestsInventoryName, k, pErr)
			}
		}
		curInvData := make(map[string]any, len(invCM.Data))
		desInvData := make(map[string]any, len(invCM.Data)+len(resolved))
		for k, v := range invCM.Data {
			curInvData[k] = v
			desInvData[k] = v
		}
		for _, r := range resolved {
			metaEntry := object.UnstructuredToObjMetadata(r.obj)
			desInvData[metaEntry.String()] = ""
		}
		curInvObj := map[string]any{
			"metadata": map[string]any{
				"labels":      stringMapToAnyMap(invCM.Labels),
				"annotations": stringMapToAnyMap(invCM.Annotations),
			},
			"data": curInvData,
		}
		desInvObj := map[string]any{
			"metadata": map[string]any{},
			"data":     desInvData,
		}
		if err := checkManagedFieldsOwnership(
			"ConfigMap",
			constants.KubernetesInventoryNamespace+"/"+constants.KubernetesBootstrapManifestsInventoryName,
			invCM.ManagedFields,
			curInvObj,
			desInvObj,
			true,
		); err != nil {
			return nil, nil, err
		}
	}

	dynClient, err := dynamic.NewForConfig(restCfg)
	if err != nil {
		return nil, nil, fmt.Errorf("create dynamic manifest-sync client for preflight: %w", err)
	}

	var missing []string
	currents := make([]*unstructured.Unstructured, len(resolved))
	for i, r := range resolved {
		var dr dynamic.ResourceInterface
		if r.namespaced {
			dr = dynClient.Resource(r.gvr).Namespace(r.target.Namespace)
		} else {
			dr = dynClient.Resource(r.gvr)
		}
		cur, getErr := dr.Get(ctx, r.target.Name, metav1.GetOptions{})
		if getErr != nil {
			if apierrors.IsNotFound(getErr) {
				missing = append(missing, r.target.String())
				continue
			}
			return nil, nil, fmt.Errorf("preflight get %s: %w", r.target, getErr)
		}
		currents[i] = cur
	}
	if len(missing) > 0 {
		return nil, nil, fmt.Errorf("rendered Talos bootstrap object(s) do not exist [%s]; refusing to create missing bootstrap objects automatically (provision them in a supervised manual step first)",
			strings.Join(missing, ", "))
	}

	for i, r := range resolved {
		if err := checkForeignFieldOwnership(currents[i], r.obj, !useSSA); err != nil {
			return nil, nil, err
		}
	}
	return currents, invCM, nil
}

func stringMapToAnyMap(m map[string]string) map[string]any {
	if len(m) == 0 {
		return nil
	}
	out := make(map[string]any, len(m))
	for k, v := range m {
		out[k] = v
	}
	return out
}

// preflightManifestSyncBatch verifies BEFORE the first live write that:
//  1. every rendered object (and the SSA inventory ConfigMap when useSSA is
//     true) already exists in the cluster — creating a brand-new bootstrap
//     object requires a supervised manual step,
//  2. when useSSA is true, the SSA inventory ConfigMap is mutable, has valid
//     inventory entries, has no foreign owner on differing fields, and passes a
//     server-side dry-run Update with the merged inventory keys,
//  3. no foreign field manager owns a field whose live value differs from the
//     desired render (or an omitted key in legacy PUT mode), and
//  4. every rendered object in the entire batch passes server-side dry-run
//     validation.
//
// It returns verifiedSnapshots mapping each rendered target to the exact
// preflight snapshot so k8sMutationGuard can re-GET, re-check spec/data and
// ownership (ignoring status-only changes), and tie every live write to the
// fresh verified resourceVersion via Kubernetes optimistic concurrency.
func preflightManifestSyncBatch(
	ctx context.Context,
	syncRestCfg *rest.Config,
	syncCS kubernetes.Interface,
	resolved []resolvedManifestTarget,
	useSSA bool,
) (map[k8sMutationTarget]verifiedTargetSnapshot, error) {
	currents, invCM, err := preflightManifestSyncExistenceAndOwnership(ctx, syncRestCfg, syncCS, resolved, useSSA)
	if err != nil {
		return nil, err
	}
	if useSSA {
		dryInv := invCM.DeepCopy()
		if dryInv.Data == nil {
			dryInv.Data = map[string]string{}
		}
		for _, r := range resolved {
			metaEntry := object.UnstructuredToObjMetadata(r.obj)
			dryInv.Data[metaEntry.String()] = ""
		}
		if _, err := syncCS.CoreV1().ConfigMaps(constants.KubernetesInventoryNamespace).Update(
			ctx,
			dryInv,
			metav1.UpdateOptions{
				FieldManager: constants.KubernetesFieldManagerName,
				DryRun:       []string{metav1.DryRunAll},
			},
		); err != nil {
			return nil, fmt.Errorf("server-side dry-run update failed for SSA inventory ConfigMap %s/%s: %w",
				constants.KubernetesInventoryNamespace, constants.KubernetesBootstrapManifestsInventoryName, err)
		}
	}

	dynClient, err := dynamic.NewForConfig(syncRestCfg)
	if err != nil {
		return nil, fmt.Errorf("create dynamic manifest-sync client for batch preflight: %w", err)
	}

	snapshots := make(map[k8sMutationTarget]verifiedTargetSnapshot, len(resolved))
	// checkForeignFieldOwnership verifies that no non-Talos manager owns any
	// differing rendered field (or omitted keys in legacy PUT mode); Force: true
	// is required in SSA dry-run so objects originally created by Talos via
	// legacy Update (manager "talos", operation Update) or matching foreign
	// fields can migrate cleanly to SSA Apply without self-conflicting.
	forceTrue := true
	for i, r := range resolved {
		snapshots[r.target] = verifiedTargetSnapshot{
			target:     r.target,
			gvr:        r.gvr,
			namespaced: r.namespaced,
			isLegacy:   !useSSA,
			rv:         currents[i].GetResourceVersion(),
			uid:        currents[i].GetUID(),
			generation: currents[i].GetGeneration(),
			normalized: normalizeObjectIgnoringStatus(currents[i]),
			desired:    r.obj.DeepCopy(),
		}
		var dr dynamic.ResourceInterface
		if r.namespaced {
			dr = dynClient.Resource(r.gvr).Namespace(r.target.Namespace)
		} else {
			dr = dynClient.Resource(r.gvr)
		}
		if useSSA {
			dryObj := r.obj.DeepCopy()
			dryObj.SetResourceVersion(currents[i].GetResourceVersion())
			anns := dryObj.GetAnnotations()
			if anns == nil {
				anns = map[string]string{}
			}
			anns[ssa.InventoryAnnotationKey] = constants.KubernetesBootstrapManifestsInventoryName
			dryObj.SetAnnotations(anns)
			payload, mErr := json.Marshal(dryObj.Object)
			if mErr != nil {
				return nil, fmt.Errorf("marshal SSA dry-run payload for %s: %w", r.target, mErr)
			}
			if _, patchErr := dr.Patch(ctx, r.target.Name, types.ApplyPatchType, payload, metav1.PatchOptions{
				FieldManager: constants.KubernetesFieldManagerName,
				Force:        &forceTrue,
				DryRun:       []string{metav1.DryRunAll},
			}); patchErr != nil {
				return nil, fmt.Errorf("server-side dry-run SSA validation failed for %s: %w", r.target, patchErr)
			}
			continue
		}

		updateCopy := r.obj.DeepCopy()
		updateCopy.SetResourceVersion(currents[i].GetResourceVersion())
		if _, updErr := dr.Update(ctx, updateCopy, metav1.UpdateOptions{
			FieldManager: constants.KubernetesFieldManagerName,
			DryRun:       []string{metav1.DryRunAll},
		}); updErr != nil {
			return nil, fmt.Errorf("server-side dry-run update validation failed for %s: %w", r.target, updErr)
		}
	}
	return snapshots, nil
}

// k8sMutationGuard wraps the controller's Kubernetes HTTP transport strictly
// during the manifest-sync phase so:
//   - DELETE and POST (create) are unconditionally refused (no delete, no
//     prune, no collection create),
//   - subresources and forbidden resources (Secrets, jita CRDs, admission
//     policies, authentication APIs) are unconditionally refused independently
//     of allowedTargets,
//   - every PUT/PATCH target must match the exact preflight-derived
//     allowedTargets set,
//   - every live (non-dryRun=All) write invokes onMutate to re-verify live
//     authorization, grant expiry, and cluster health before sending the HTTP
//     request,
//   - every live write to a target in expectedRVs is tied to the exact
//     ownership-verified resourceVersion via Kubernetes optimistic concurrency,
//   - confirmed commits (2xx) and unknown outcomes (transport error or 5xx)
//     are tracked separately so partial or ambiguous failures preserve the
//     dispatch fence and report confirmed and unknown targets clearly.
type appliedMutationLog struct {
	mu            sync.Mutex
	confirmed     []k8sMutationTarget
	confirmedSeen map[k8sMutationTarget]struct{}
	unknown       []k8sMutationTarget
	unknownSeen   map[k8sMutationTarget]struct{}
}

func (l *appliedMutationLog) recordConfirmed(target k8sMutationTarget) {
	if l == nil {
		return
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.confirmedSeen == nil {
		l.confirmedSeen = map[k8sMutationTarget]struct{}{}
	}
	if _, dup := l.confirmedSeen[target]; !dup {
		l.confirmedSeen[target] = struct{}{}
		l.confirmed = append(l.confirmed, target)
	}
	if _, wasUnknown := l.unknownSeen[target]; wasUnknown {
		delete(l.unknownSeen, target)
		l.unknown = slices.DeleteFunc(l.unknown, func(t k8sMutationTarget) bool { return t == target })
	}
}

func (l *appliedMutationLog) recordUnknown(target k8sMutationTarget) {
	if l == nil {
		return
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.unknownSeen == nil {
		l.unknownSeen = map[k8sMutationTarget]struct{}{}
	}
	if _, dup := l.unknownSeen[target]; dup {
		return
	}
	l.unknownSeen[target] = struct{}{}
	l.unknown = append(l.unknown, target)
}

func (l *appliedMutationLog) outcomes() (confirmed, unknown []string) {
	if l == nil {
		return nil, nil
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	confirmed = make([]string, 0, len(l.confirmed))
	for _, t := range l.confirmed {
		confirmed = append(confirmed, t.String())
	}
	unknown = make([]string, 0, len(l.unknown))
	for _, t := range l.unknown {
		unknown = append(unknown, t.String())
	}
	return confirmed, unknown
}

func formatMutationOutcomeSummary(confirmed, unknown []string) string {
	var parts []string
	if len(confirmed) > 0 {
		parts = append(parts, fmt.Sprintf("confirmed: [%s]", strings.Join(confirmed, ", ")))
	}
	if len(unknown) > 0 {
		parts = append(parts, fmt.Sprintf("unknown outcome: [%s]", strings.Join(unknown, ", ")))
	}
	return strings.Join(parts, "; ")
}

type k8sMutationGuard struct {
	base              http.RoundTripper
	onMutate          func(context.Context) error
	allowedTargets    map[k8sMutationTarget]struct{}
	verifiedSnapshots map[k8sMutationTarget]verifiedTargetSnapshot
	reverifyTarget    func(context.Context, verifiedTargetSnapshot) (*unstructured.Unstructured, error)
	appliedLog        *appliedMutationLog
}

// reverifySnapshotForWrite re-GETs the live target right before a conditional
// write, verifies that UID, generation, all non-status fields, and foreign
// field ownership still match the preflight-verified snapshot, and returns the
// fresh resourceVersion to bind to the write. Status-only resourceVersion bumps
// (for example Deployment /status updates during rollout) are accepted; any
// non-status drift is refused before the write is sent.
func reverifySnapshotForWrite(
	ctx context.Context,
	method string,
	snap verifiedTargetSnapshot,
	getter func(context.Context, verifiedTargetSnapshot) (*unstructured.Unstructured, error),
) (string, error) {
	fresh, err := getter(ctx, snap)
	if err != nil {
		return "", fmt.Errorf("kubernetes %s %s rejected: re-GET live object before conditional write: %w", method, snap.target, err)
	}
	if fresh == nil {
		return "", fmt.Errorf("kubernetes %s %s rejected: re-GET returned nil object", method, snap.target)
	}
	freshRV := fresh.GetResourceVersion()
	if freshRV == "" {
		return "", fmt.Errorf("kubernetes %s %s rejected: live object has empty resourceVersion", method, snap.target)
	}
	if snap.uid != "" && fresh.GetUID() != snap.uid {
		return "", fmt.Errorf("kubernetes %s %s rejected: object UID changed from %q to %q since preflight (refusing unchecked write)",
			method, snap.target, snap.uid, fresh.GetUID())
	}
	if fresh.GetGeneration() != snap.generation {
		return "", fmt.Errorf("kubernetes %s %s rejected: object generation changed from %d to %d since preflight (refusing unchecked write)",
			method, snap.target, snap.generation, fresh.GetGeneration())
	}
	if !jsonValuesEqual(normalizeObjectIgnoringStatus(fresh), snap.normalized) {
		return "", fmt.Errorf("kubernetes %s %s rejected: live object changed outside status since preflight (refusing unchecked write)",
			method, snap.target)
	}
	if err := checkForeignFieldOwnership(fresh, snap.desired, snap.isLegacy); err != nil {
		return "", fmt.Errorf("kubernetes %s %s rejected after re-GET ownership check: %w", method, snap.target, err)
	}
	return freshRV, nil
}

// enforceRequestResourceVersion ties a live PUT or SSA PATCH request body to
// expectedRV so Kubernetes rejects any concurrent ownership/content drift with
// 409 Conflict. When allowRewritePutRV is true (after reverifySnapshotForWrite
// verified that only status advanced since preflight), PUT's resourceVersion is
// updated to the fresh verified expectedRV.
func enforceRequestResourceVersion(req *http.Request, method string, target k8sMutationTarget, expectedRV string, allowRewritePutRV bool) error {
	if req.Body == nil {
		return fmt.Errorf("kubernetes %s %s rejected: empty request body for resourceVersion precondition", method, target)
	}
	bodyBytes, err := io.ReadAll(req.Body)
	_ = req.Body.Close()
	if err != nil {
		return fmt.Errorf("read request body for %s %s: %w", method, target, err)
	}
	mediaType := "application/json"
	if ct := strings.TrimSpace(req.Header.Get("Content-Type")); ct != "" {
		if mt, _, pErr := mime.ParseMediaType(ct); pErr == nil && mt != "" {
			mediaType = mt
		}
	}
	// Both dynamic client PUT (manifests.Sync) and controller-runtime SSA PATCH
	// (fluxcd/pkg/ssa) send JSON bodies (even under application/apply-patch+yaml).
	isJSONLike := mediaType == "application/json" ||
		strings.HasSuffix(mediaType, "+json") ||
		mediaType == string(types.ApplyPatchType)
	if !isJSONLike {
		return fmt.Errorf("kubernetes %s %s rejected: unsupported Content-Type %q for resourceVersion precondition",
			method, target, req.Header.Get("Content-Type"))
	}
	var obj map[string]any
	if err := json.Unmarshal(bodyBytes, &obj); err != nil {
		return fmt.Errorf("kubernetes %s %s rejected: decode JSON body for resourceVersion precondition: %w", method, target, err)
	}
	metaMap, ok := obj["metadata"].(map[string]any)
	if !ok || metaMap == nil {
		return fmt.Errorf("kubernetes %s %s rejected: missing metadata for resourceVersion precondition", method, target)
	}
	bodyRV, _ := metaMap["resourceVersion"].(string)
	switch method {
	case http.MethodPut:
		if !allowRewritePutRV && bodyRV != expectedRV {
			return fmt.Errorf("kubernetes PUT %s rejected: resourceVersion %q drifted from ownership-verified snapshot %q",
				target, bodyRV, expectedRV)
		}
		if bodyRV != expectedRV {
			metaMap["resourceVersion"] = expectedRV
			outBytes, mErr := json.Marshal(obj)
			if mErr != nil {
				return fmt.Errorf("kubernetes PUT %s rejected: encode fresh resourceVersion precondition: %w", target, mErr)
			}
			bodyBytes = outBytes
		}
		req.Body = io.NopCloser(bytes.NewReader(bodyBytes))
		req.ContentLength = int64(len(bodyBytes))
		req.GetBody = func() (io.ReadCloser, error) {
			return io.NopCloser(bytes.NewReader(bodyBytes)), nil
		}
		return nil
	case http.MethodPatch:
		if bodyRV != "" && !allowRewritePutRV && bodyRV != expectedRV {
			return fmt.Errorf("kubernetes PATCH %s rejected: resourceVersion %q drifted from ownership-verified snapshot %q",
				target, bodyRV, expectedRV)
		}
		metaMap["resourceVersion"] = expectedRV
		outBytes, mErr := json.Marshal(obj)
		if mErr != nil {
			return fmt.Errorf("kubernetes PATCH %s rejected: encode resourceVersion precondition: %w", target, mErr)
		}
		req.Body = io.NopCloser(bytes.NewReader(outBytes))
		req.ContentLength = int64(len(outBytes))
		req.GetBody = func() (io.ReadCloser, error) {
			return io.NopCloser(bytes.NewReader(outBytes)), nil
		}
		return nil
	default:
		return fmt.Errorf("kubernetes %s %s rejected: unsupported method for resourceVersion precondition", method, target)
	}
}

func (g *k8sMutationGuard) RoundTrip(req *http.Request) (*http.Response, error) {
	method := strings.ToUpper(req.Method)
	isRead := method == http.MethodGet || method == http.MethodHead || method == http.MethodOptions
	var liveWriteTarget *k8sMutationTarget
	if !isRead {
		if method == http.MethodDelete {
			return nil, fmt.Errorf("kubernetes DELETE %s is forbidden: manifest sync never deletes or prunes objects", req.URL.Path)
		}
		group, res, ns, name, subres, ok := parseK8sAPIPath(req.URL.Path)
		if !ok {
			return nil, fmt.Errorf("kubernetes %s %s is forbidden: unrecognized Kubernetes API path", method, req.URL.Path)
		}
		if isForbiddenK8sMutation(group, res, subres) {
			return nil, fmt.Errorf("kubernetes %s %s is forbidden by controller guardrails (%s/%s subresource=%q)",
				method, req.URL.Path, group, res, subres)
		}
		if method == http.MethodPost {
			return nil, fmt.Errorf("kubernetes POST %s is forbidden: manifest sync updates existing named objects only and never creates new objects", req.URL.Path)
		}
		if name == "" {
			return nil, fmt.Errorf("kubernetes %s %s is forbidden: missing target object name", method, req.URL.Path)
		}
		target := k8sMutationTarget{
			Group:     group,
			Resource:  res,
			Namespace: ns,
			Name:      name,
		}
		if _, allowed := g.allowedTargets[target]; !allowed {
			return nil, fmt.Errorf("kubernetes %s %s targets unlisted object %s (outside preflight-verified Talos bootstrap manifests)",
				method, req.URL.Path, target)
		}
		if req.URL.Query().Get("dryRun") != metav1.DryRunAll {
			if g.onMutate != nil {
				if err := g.onMutate(req.Context()); err != nil {
					return nil, fmt.Errorf("mutation-boundary check failed before kubernetes %s %s: %w", method, req.URL.Path, err)
				}
			}
			if snap, pinned := g.verifiedSnapshots[target]; pinned {
				if g.reverifyTarget != nil {
					freshRV, err := reverifySnapshotForWrite(req.Context(), method, snap, g.reverifyTarget)
					if err != nil {
						return nil, err
					}
					if err := enforceRequestResourceVersion(req, method, target, freshRV, true); err != nil {
						return nil, err
					}
				} else if snap.rv != "" {
					if err := enforceRequestResourceVersion(req, method, target, snap.rv, false); err != nil {
						return nil, err
					}
				}
			}
			liveWriteTarget = &target
		}
	}

	resp, err := g.base.RoundTrip(req)
	if liveWriteTarget != nil {
		switch {
		case err == nil && resp != nil && resp.StatusCode >= http.StatusOK && resp.StatusCode < http.StatusMultipleChoices:
			g.appliedLog.recordConfirmed(*liveWriteTarget)
		case err == nil && resp != nil && resp.StatusCode >= http.StatusBadRequest && resp.StatusCode < http.StatusInternalServerError:
			// Definitive 4xx client/admission/conflict rejection from kube-apiserver;
			// the server did not commit this write.
		default:
			// Transport error, EOF, timeout, cancellation, or 5xx: the server may
			// have committed the write before the response was lost.
			g.appliedLog.recordUnknown(*liveWriteTarget)
		}
	}
	if err != nil {
		return nil, err
	}
	return resp, nil
}

// parseK8sAPIPath parses standard Kubernetes REST API paths:
//   - /api/v1/<resource>[/<name>[/<subresource>]]
//   - /api/v1/namespaces/<ns>/<resource>[/<name>[/<subresource>]]
//   - /apis/<group>/<version>/<resource>[/<name>[/<subresource>]]
//   - /apis/<group>/<version>/namespaces/<ns>/<resource>[/<name>[/<subresource>]]
func parseK8sAPIPath(rawPath string) (group, res, ns, name, subres string, ok bool) {
	cleaned := strings.TrimPrefix(path.Clean(rawPath), "/")
	parts := strings.Split(cleaned, "/")
	var rest []string
	switch {
	case len(parts) >= 3 && parts[0] == "api" && parts[1] == "v1":
		group = ""
		rest = parts[2:]
	case len(parts) >= 4 && parts[0] == "apis":
		group = parts[1]
		rest = parts[3:]
	default:
		return "", "", "", "", "", false
	}

	if len(rest) >= 3 && rest[0] == "namespaces" {
		ns = rest[1]
		rest = rest[2:]
	}
	if len(rest) == 0 || rest[0] == "" {
		return "", "", "", "", "", false
	}
	res = rest[0]
	if len(rest) >= 2 {
		name = rest[1]
	}
	if len(rest) >= 3 {
		subres = strings.Join(rest[2:], "/")
	}
	return group, res, ns, name, subres, true
}

// syncBootstrapManifestsSSA runs Talos >= 1.13 Server-Side Apply manifest sync
// using DirectClusterReader for staged ClusterRole waits so StatusPoller uses
// named GETs rather than cluster-wide LISTs, while enforcing NoPrune: true.
// CoreDNS Deployment readiness is verified unconditionally afterward by
// waitCoreDNSReady.
func syncBootstrapManifestsSSA(
	ctx context.Context,
	objects []*unstructured.Unstructured,
	guardedCfg *rest.Config,
	pollInterval time.Duration,
	logf func(string, ...any),
) error {
	logf("updating manifests (SSA)")
	mgr, err := newDirectSSAManager(
		guardedCfg,
		constants.KubernetesFieldManagerName,
		constants.KubernetesInventoryNamespace,
		constants.KubernetesBootstrapManifestsInventoryName,
	)
	if err != nil {
		return fmt.Errorf("create SSA manifest-sync manager: %w", err)
	}
	defer mgr.Close()

	waitInterval := defaultSSAWaitInterval
	if pollInterval > 0 && pollInterval < waitInterval {
		waitInterval = pollInterval
	}

	changes, err := mgr.Apply(ctx, objects, ssa.ApplyOptions{
		InventoryPolicy: ssa.InventoryPolicyAdoptIfNoInventory,
		WaitInterval:    waitInterval,
		WaitTimeout:     manifestSyncReconcileTimeout,
		NoPrune:         true,
		Force:           false,
		CustomStageKinds: map[schema.GroupKind]struct{}{
			schema.ParseGroupKind("ConfigMap"): {},
		},
	})
	if err != nil {
		return fmt.Errorf("apply bootstrap manifests via SSA: %w", err)
	}

	ssacli.LogApplyResults(ctx, changes, mgr, logf)
	return nil
}

// waitCoreDNSReady polls Deployment kube-system/coredns until all old replicas
// have drained and every updated replica is Ready and Available
// (status.replicas == updatedReplicas == readyReplicas == availableReplicas ==
// desired >= 1, unavailableReplicas == 0, observedGeneration >= generation, and
// Available == True), even when manifest sync made no changes.
func waitCoreDNSReady(ctx context.Context, syncCS kubernetes.Interface, pollInterval, timeout time.Duration) error {
	waitInterval := defaultSSAWaitInterval
	if pollInterval > 0 && pollInterval < waitInterval {
		waitInterval = pollInterval
	}
	if timeout <= 0 {
		timeout = manifestSyncReconcileTimeout
	}
	waitCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	var lastDiag string
	check := func() (bool, error) {
		dep, err := syncCS.AppsV1().Deployments(kubeSystemNamespace).Get(waitCtx, "coredns", metav1.GetOptions{})
		if err != nil {
			return false, fmt.Errorf("get Deployment %s/coredns for readiness check: %w", kubeSystemNamespace, err)
		}
		want := int32(1)
		if dep.Spec.Replicas != nil {
			want = *dep.Spec.Replicas
		}
		var availTrue bool
		for _, cond := range dep.Status.Conditions {
			if cond.Type == appsv1.DeploymentAvailable && cond.Status == corev1.ConditionTrue {
				availTrue = true
				break
			}
		}
		if want >= 1 &&
			dep.Status.ObservedGeneration >= dep.Generation &&
			dep.Status.Replicas == want &&
			dep.Status.UpdatedReplicas == want &&
			dep.Status.ReadyReplicas == want &&
			dep.Status.AvailableReplicas == want &&
			dep.Status.UnavailableReplicas == 0 &&
			availTrue {
			return true, nil
		}
		lastDiag = fmt.Sprintf("observedGeneration=%d/%d replicas=%d/%d updated=%d/%d ready=%d/%d available=%d/%d unavailable=%d Available=%v",
			dep.Status.ObservedGeneration, dep.Generation,
			dep.Status.Replicas, want,
			dep.Status.UpdatedReplicas, want,
			dep.Status.ReadyReplicas, want,
			dep.Status.AvailableReplicas, want,
			dep.Status.UnavailableReplicas,
			availTrue)
		return false, nil
	}

	if ok, err := check(); err != nil {
		return err
	} else if ok {
		return nil
	}

	ticker := time.NewTicker(waitInterval)
	defer ticker.Stop()
	for {
		select {
		case <-waitCtx.Done():
			if lastDiag != "" {
				return fmt.Errorf("deployment %s/coredns did not become Available with updated replicas (%s): %w",
					kubeSystemNamespace, lastDiag, waitCtx.Err())
			}
			return fmt.Errorf("deployment %s/coredns readiness check failed: %w", kubeSystemNamespace, waitCtx.Err())
		case <-ticker.C:
			ok, err := check()
			if err != nil {
				return err
			}
			if ok {
				return nil
			}
		}
	}
}

func newDirectSSAManager(
	kubeconfig *rest.Config,
	fieldManagerName string,
	inventoryNamespace string,
	inventoryName string,
) (*ssa.Manager, error) {
	httpClient, err := rest.HTTPClientFor(kubeconfig)
	if err != nil {
		return nil, err
	}
	dc, err := discovery.NewDiscoveryClientForConfigAndClient(kubeconfig, httpClient)
	if err != nil {
		return nil, err
	}
	mapper := restmapper.NewDeferredDiscoveryRESTMapper(memory.NewMemCacheClient(dc))
	kubeClient, err := client.New(kubeconfig, client.Options{
		HTTPClient: httpClient,
		Mapper:     mapper,
		Log:        logr.New(ctrllog.NullLogSink{}),
	})
	if err != nil {
		return nil, err
	}
	poller := polling.NewStatusPoller(kubeClient, mapper, polling.Options{
		ClusterReaderFactory: engine.ClusterReaderFactoryFunc(clusterreader.NewDirectClusterReader),
	})
	k8sClient, err := kubernetes.NewForConfigAndClient(kubeconfig, httpClient)
	if err != nil {
		return nil, err
	}
	inventoryFactory := func(ctx context.Context) (ssa.Inventory, error) {
		return ssa.GetInventory(ctx, k8sClient, inventoryNamespace, inventoryName)
	}
	rm := &directResourceManager{
		ResourceManager: *fluxssa.NewResourceManager(kubeClient, poller, fluxssa.Owner{
			Field: fieldManagerName,
		}),
		kubeClient: kubeClient,
		mapper:     mapper,
	}
	return ssa.NewCustomManager(rm, inventoryFactory, httpClient, mapper), nil
}

type directResourceManager struct {
	kubeClient client.Client
	mapper     meta.RESTMapper

	fluxssa.ResourceManager
}

func (r *directResourceManager) Get(ctx context.Context, objMeta object.ObjMetadata) (*unstructured.Unstructured, error) {
	obj := &unstructured.Unstructured{}
	mapping, err := r.mapper.RESTMapping(objMeta.GroupKind)
	if err != nil {
		return nil, fmt.Errorf("map kind %q to supported version: %w", objMeta.GroupKind, err)
	}
	obj.SetGroupVersionKind(mapping.GroupVersionKind)
	if err := r.kubeClient.Get(ctx, client.ObjectKey{
		Namespace: objMeta.Namespace,
		Name:      objMeta.Name,
	}, obj); err != nil {
		return nil, err
	}
	return obj, nil
}

// validateManifestSyncTokenResponse verifies that a returned TokenRequest
// carries a non-empty token and expirationTimestamp that neither exceeds the
// grant expiry (zero allowance) nor exceeds the 10-minute + skew budget cap.
func validateManifestSyncTokenResponse(tr *authenticationv1.TokenRequest, now, grantExpiresAt time.Time) error {
	if tr == nil || tr.Status.Token == "" {
		return fmt.Errorf("TokenRequest for %s/%s returned empty token", ManifestSyncServiceAccountNamespace, ManifestSyncServiceAccountName)
	}
	if tr.Status.ExpirationTimestamp.IsZero() {
		return fmt.Errorf("TokenRequest for %s/%s returned zero expirationTimestamp", ManifestSyncServiceAccountNamespace, ManifestSyncServiceAccountName)
	}
	if tr.Status.ExpirationTimestamp.After(grantExpiresAt) {
		return fmt.Errorf("TokenRequest for %s/%s returned expiration %s past grant expiry %s",
			ManifestSyncServiceAccountNamespace, ManifestSyncServiceAccountName,
			tr.Status.ExpirationTimestamp.UTC().Format(time.RFC3339), grantExpiresAt.UTC().Format(time.RFC3339))
	}
	maxAllowedExp := now.Add(manifestSyncTokenDuration + manifestSyncTokenSkewBudget)
	if tr.Status.ExpirationTimestamp.After(maxAllowedExp) {
		return fmt.Errorf("TokenRequest for %s/%s returned expiration %s exceeding %s cap",
			ManifestSyncServiceAccountNamespace, ManifestSyncServiceAccountName,
			tr.Status.ExpirationTimestamp.UTC().Format(time.RFC3339), manifestSyncTokenDuration)
	}
	return nil
}

// mintManifestSyncRestConfig mints a short-lived bound ServiceAccount token
// via TokenRequest strictly for the dedicated jita-system/jita-talos-manifest-sync
// ServiceAccount. It requests exactly 600s (Kubernetes's minimum), budgets
// clock skew before issuing (refusing if less than 10m15s remain on the grant),
// and rejects any returned expiration past grantExpiresAt with zero allowance.
// The returned *rest.Config is built from rest.AnonymousClientConfig so none of
// jita-talos-provider's own credentials or impersonation settings carry over.
func mintManifestSyncRestConfig(
	ctx context.Context,
	providerCfg *rest.Config,
	now time.Time,
	grantExpiresAt time.Time,
) (*rest.Config, error) {
	if providerCfg == nil {
		return nil, errors.New("provider Kubernetes REST config is required to mint manifest-sync token")
	}
	if grantExpiresAt.IsZero() {
		return nil, errors.New("grant expiry is required before minting manifest-sync token")
	}
	rem := grantExpiresAt.Sub(now)
	if rem <= 0 {
		return nil, fmt.Errorf("%w: grant expired before minting manifest-sync token", errRequestCancelled)
	}
	minRequired := manifestSyncTokenDuration + manifestSyncTokenSkewBudget
	if rem < minRequired {
		return nil, fmt.Errorf("remaining grant lifetime (%s) is shorter than Kubernetes minimum %s TokenRequest expiration plus %s skew budget; refusing to mint a manifest-sync token that could outlive the grant",
			rem.Truncate(time.Second), manifestSyncTokenDuration, manifestSyncTokenSkewBudget)
	}

	provCS, err := kubernetes.NewForConfig(providerCfg)
	if err != nil {
		return nil, fmt.Errorf("create provider Kubernetes client for TokenRequest: %w", err)
	}

	expSec := manifestSyncTokenExpirationSeconds
	tr, err := provCS.CoreV1().ServiceAccounts(ManifestSyncServiceAccountNamespace).CreateToken(
		ctx,
		ManifestSyncServiceAccountName,
		&authenticationv1.TokenRequest{
			Spec: authenticationv1.TokenRequestSpec{
				ExpirationSeconds: &expSec,
			},
		},
		metav1.CreateOptions{},
	)
	if err != nil {
		return nil, fmt.Errorf("mint TokenRequest for %s/%s: %w", ManifestSyncServiceAccountNamespace, ManifestSyncServiceAccountName, err)
	}
	if err := validateManifestSyncTokenResponse(tr, now, grantExpiresAt); err != nil {
		return nil, err
	}

	syncCfg := rest.AnonymousClientConfig(providerCfg)
	syncCfg.BearerToken = tr.Status.Token
	syncCfg.UserAgent = constants.KubernetesFieldManagerName
	return syncCfg, nil
}

// preflightManifestSyncBeforeDispatch lists COSI controlplane/Manifests from
// the first pinned control-plane node and validates every rendered object
// against the supported allowlist, live cluster discovery, object existence
// (including SSA inventory when useSSA), and differing-foreign-field-ownership
// BEFORE any control-plane or kubelet ApplyConfiguration mutation is dispatched
// (using jita-talos-provider's read-only RBAC, without minting a sync token).
func (c *liveClient) preflightManifestSyncBeforeDispatch(
	ctx context.Context,
	kubeClient kubernetes.Interface,
	cpRaw *talosclient.Client,
	payloadPolicy *upgradeK8sPayloadPolicy,
	controlPlaneNode string,
	useSSA bool,
) error {
	var objects []*unstructured.Unstructured
	if err := func() error {
		if c.guard != nil {
			defer c.guard.withOperationPolicy(rpcOpUpgradeK8sManifestSync, payloadPolicy, nil)()
		}
		var fetchErr error
		objects, fetchErr = fetchFilteredBootstrapManifests(ctx, cpRaw, controlPlaneNode)
		return fetchErr
	}(); err != nil {
		return err
	}
	resolved, _, err := validateManifestSyncObjects(kubeClient, objects)
	if err != nil {
		return err
	}
	_, _, err = preflightManifestSyncExistenceAndOwnership(ctx, c.kubeConfig, kubeClient, resolved, useSSA)
	return err
}

// syncBootstrapManifests executes the manifest-sync step strictly after all
// control-plane static pods and kubelets have converged:
//  1. re-verifies live authorization and the exact shipped manifest-sync
//     ValidatingAdmissionPolicy, and mints a 600s TokenRequest *rest.Config
//     for jita-system/jita-talos-manifest-sync via req.MintManifestSyncConfig,
//  2. lists COSI controlplane/Manifests under rpcOpUpgradeK8sManifestSync,
//     filtering out ONLY 00-kubelet-bootstrapping-token and
//     11-kube-config-in-cluster,
//  3. validates the exact supported (GVK, namespace, name) allowlist, strict
//     live discovery, and named SSAR as the sync SA (failing closed on any
//     Secret, unserved API version, or unlisted/new Talos manifest),
//  4. verifies before the first live write that every target object (and SSA
//     inventory when useSSA, including mutability/content/dry-run update)
//     already exists, that no foreign field manager owns a differing field (or
//     omitted key in legacy PUT mode), and that the whole batch passes
//     server-side dry-run validation,
//  5. executes legacy or SSA sync (NoPrune: true) through k8sMutationGuard
//     (re-GETting and re-verifying spec/data and ownership ignoring status
//     right before each conditional write to bind the fresh resourceVersion,
//     and reporting confirmed vs unknown-outcome targets separately while
//     preserving the dispatch fence on any confirmed or unknown outcome),
//  6. waits unconditionally for Deployment kube-system/coredns to drain old
//     replicas and reach full updated-ReplicaSet readiness, even when nothing
//     changed.
func (c *liveClient) syncBootstrapManifests(
	ctx context.Context,
	req UpgradeK8sRequest,
	cpRaw *talosclient.Client,
	payloadPolicy *upgradeK8sPayloadPolicy,
	controlPlaneNode string,
	useSSA bool,
	priorMutated bool,
	logf func(string, ...any),
) error {
	notDispatched := func(err error) error {
		if !priorMutated {
			return markNotDispatched(err)
		}
		return err
	}
	if req.MintManifestSyncConfig == nil {
		return notDispatched(errors.New("live UpgradeK8s requires MintManifestSyncConfig callback to mint manifest-sync token"))
	}

	syncRestCfg, err := req.MintManifestSyncConfig(ctx)
	if err != nil {
		return notDispatched(fmt.Errorf("mint manifest-sync token: %w", err))
	}
	if syncRestCfg == nil {
		return notDispatched(errors.New("MintManifestSyncConfig returned nil sync Kubernetes REST config"))
	}
	defer func() {
		syncRestCfg.BearerToken = ""
	}()

	var objects []*unstructured.Unstructured
	if err := func() error {
		if c.guard != nil {
			defer c.guard.withOperationPolicy(rpcOpUpgradeK8sManifestSync, payloadPolicy, nil)()
		}
		var fetchErr error
		objects, fetchErr = fetchFilteredBootstrapManifests(ctx, cpRaw, controlPlaneNode)
		return fetchErr
	}(); err != nil {
		return notDispatched(err)
	}

	syncCS, err := kubernetes.NewForConfig(syncRestCfg)
	if err != nil {
		return notDispatched(fmt.Errorf("create manifest-sync Kubernetes client: %w", err))
	}

	resolved, allowedTargets, err := preflightManifestSyncRBAC(ctx, syncCS, objects, useSSA)
	if err != nil {
		return notDispatched(err)
	}

	verifiedSnapshots, err := preflightManifestSyncBatch(ctx, syncRestCfg, syncCS, resolved, useSSA)
	if err != nil {
		return notDispatched(err)
	}

	reverifyDynClient, err := dynamic.NewForConfig(syncRestCfg)
	if err != nil {
		return notDispatched(fmt.Errorf("create dynamic manifest-sync client for write re-verification: %w", err))
	}

	appliedLog := &appliedMutationLog{}
	guardedCfg := rest.CopyConfig(syncRestCfg)
	defer func() {
		guardedCfg.BearerToken = ""
	}()
	guardedCfg.Wrap(func(rt http.RoundTripper) http.RoundTripper {
		return &k8sMutationGuard{
			base:              rt,
			onMutate:          req.AuthorizeMutation,
			allowedTargets:    allowedTargets,
			verifiedSnapshots: verifiedSnapshots,
			reverifyTarget: func(getCtx context.Context, snap verifiedTargetSnapshot) (*unstructured.Unstructured, error) {
				var dr dynamic.ResourceInterface
				if snap.namespaced {
					dr = reverifyDynClient.Resource(snap.gvr).Namespace(snap.target.Namespace)
				} else {
					dr = reverifyDynClient.Resource(snap.gvr)
				}
				return dr.Get(getCtx, snap.target.Name, metav1.GetOptions{})
			},
			appliedLog: appliedLog,
		}
	})

	var syncErr error
	if useSSA {
		syncErr = syncBootstrapManifestsSSA(ctx, objects, guardedCfg, c.convergencePollInterval, logf)
	} else {
		syncErr = manifests.SyncWithLog(ctx, objects, guardedCfg, false, logf)
	}
	if syncErr != nil {
		confirmed, unknown := appliedLog.outcomes()
		if len(confirmed) > 0 || len(unknown) > 0 {
			return fmt.Errorf("manifest sync failed (%s): %w", formatMutationOutcomeSummary(confirmed, unknown), syncErr)
		}
		return notDispatched(syncErr)
	}

	hasCoreDNSDep := false
	for _, r := range resolved {
		if r.target.Group == "apps" && r.target.Resource == "deployments" && r.target.Namespace == kubeSystemNamespace && r.target.Name == "coredns" {
			hasCoreDNSDep = true
			break
		}
	}
	if hasCoreDNSDep {
		if err := waitCoreDNSReady(ctx, syncCS, c.convergencePollInterval, c.manifestSyncReadinessTimeout); err != nil {
			confirmed, unknown := appliedLog.outcomes()
			if len(confirmed) > 0 || len(unknown) > 0 {
				return fmt.Errorf("manifest sync (%s) but CoreDNS readiness check failed: %w", formatMutationOutcomeSummary(confirmed, unknown), err)
			}
			return err
		}
	}
	return nil
}
