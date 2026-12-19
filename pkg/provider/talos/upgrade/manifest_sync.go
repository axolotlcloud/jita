package upgrade

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"path"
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
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/discovery"
	"k8s.io/client-go/discovery/cached/memory"
	"k8s.io/client-go/dynamic"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/rest"
	"k8s.io/client-go/restmapper"
	"sigs.k8s.io/controller-runtime/pkg/client"
	ctrllog "sigs.k8s.io/controller-runtime/pkg/log"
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

	// Talos renders 02-kubeconfig-in-cluster for stock kube-proxy/Flannel;
	// clusters using Cilium kube-proxy replacement do not consume it, so sync
	// skips it under its exact COSI manifest ID and object identity.
	kubeconfigInClusterManifestID = "02-kubeconfig-in-cluster"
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
//   - 02-kubeconfig-in-cluster (v1/ConfigMap kube-system/kubeconfig-in-cluster).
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

// verifyManifestSyncAdmissionPolicy checks that the shipped
// ValidatingAdmissionPolicy and ValidatingAdmissionPolicyBinding guarding
// jita-talos-manifest-sync exist, are not terminating, fail closed
// (failurePolicy: Fail), match the sync ServiceAccount, and enforce Deny
// without binding-level narrowing.
func verifyManifestSyncAdmissionPolicy(ctx context.Context, providerCfg *rest.Config) error {
	if providerCfg == nil {
		return errors.New("provider Kubernetes REST config is required to verify manifest-sync ValidatingAdmissionPolicy")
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
	if policy.Spec.FailurePolicy == nil || *policy.Spec.FailurePolicy != admissionv1.Fail {
		return fmt.Errorf("ValidatingAdmissionPolicy %q must set failurePolicy=Fail", ManifestSyncPolicyName)
	}
	if policy.Spec.MatchConstraints == nil || len(policy.Spec.MatchConstraints.ResourceRules) == 0 {
		return fmt.Errorf("ValidatingAdmissionPolicy %q has no matchConstraints resourceRules", ManifestSyncPolicyName)
	}
	if len(policy.Spec.Validations) == 0 {
		return fmt.Errorf("ValidatingAdmissionPolicy %q has no validation rules", ManifestSyncPolicyName)
	}
	var matchesSyncSA bool
	for _, mc := range policy.Spec.MatchConditions {
		if strings.Contains(mc.Expression, ManifestSyncUsername) {
			matchesSyncSA = true
			break
		}
	}
	if !matchesSyncSA {
		return fmt.Errorf("ValidatingAdmissionPolicy %q does not match %q in matchConditions", ManifestSyncPolicyName, ManifestSyncUsername)
	}

	binding, err := provCS.AdmissionregistrationV1().ValidatingAdmissionPolicyBindings().Get(ctx, ManifestSyncPolicyName, metav1.GetOptions{})
	if err != nil {
		return fmt.Errorf("required ValidatingAdmissionPolicyBinding %q is unavailable: %w", ManifestSyncPolicyName, err)
	}
	if binding.DeletionTimestamp != nil {
		return fmt.Errorf("required ValidatingAdmissionPolicyBinding %q is terminating", ManifestSyncPolicyName)
	}
	if binding.Spec.PolicyName != ManifestSyncPolicyName {
		return fmt.Errorf("ValidatingAdmissionPolicyBinding %q references policy %q, expected %q",
			ManifestSyncPolicyName, binding.Spec.PolicyName, ManifestSyncPolicyName)
	}
	if !slices.Contains(binding.Spec.ValidationActions, admissionv1.Deny) {
		return fmt.Errorf("ValidatingAdmissionPolicyBinding %q must include Deny in validationActions", ManifestSyncPolicyName)
	}
	if binding.Spec.MatchResources != nil {
		return fmt.Errorf("ValidatingAdmissionPolicyBinding %q must not narrow scope with matchResources", ManifestSyncPolicyName)
	}
	return nil
}

// checkForeignFieldOwnership inspects current's metadata.managedFields and
// refuses field-ownership takeover if any non-subresource field manager other
// than Talos's field manager (constants.KubernetesFieldManagerName) owns any
// content field or label/annotation key set by desired.
func checkForeignFieldOwnership(current, desired *unstructured.Unstructured) error {
	if current == nil || desired == nil {
		return nil
	}
	desiredLabels := desired.GetLabels()
	desiredAnnotations := desired.GetAnnotations()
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

	for _, mf := range current.GetManagedFields() {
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
				desired.GetKind(), formatUnstructuredKey(desired), mf.Manager, err)
		}
		for _, k := range contentKeys {
			desiredVal, exists := desired.Object[k]
			if !exists {
				continue
			}
			ownedField, owned := root["f:"+k]
			if !owned {
				continue
			}
			if k == "data" || k == "binaryData" {
				if sub := overlappingOwnedMapKey(ownedField, desiredVal); sub != "" {
					return fmt.Errorf("refusing field-ownership takeover on %s %s field %s.%s owned by manager %q (expected %q)",
						desired.GetKind(), formatUnstructuredKey(desired), k, sub, mf.Manager, constants.KubernetesFieldManagerName)
				}
				continue
			}
			return fmt.Errorf("refusing field-ownership takeover on %s %s field %s owned by manager %q (expected %q)",
				desired.GetKind(), formatUnstructuredKey(desired), k, mf.Manager, constants.KubernetesFieldManagerName)
		}
		if metaField, ok := root["f:metadata"].(map[string]any); ok {
			if len(desiredLabels) > 0 {
				if ownedLabels, ok := metaField["f:labels"]; ok {
					if sub := overlappingOwnedStringMapKey(ownedLabels, desiredLabels); sub != "" {
						return fmt.Errorf("refusing field-ownership takeover on %s %s label %q owned by manager %q (expected %q)",
							desired.GetKind(), formatUnstructuredKey(desired), sub, mf.Manager, constants.KubernetesFieldManagerName)
					}
				}
			}
			if len(desiredAnnotations) > 0 {
				if ownedAnns, ok := metaField["f:annotations"]; ok {
					if sub := overlappingOwnedStringMapKey(ownedAnns, desiredAnnotations); sub != "" {
						return fmt.Errorf("refusing field-ownership takeover on %s %s annotation %q owned by manager %q (expected %q)",
							desired.GetKind(), formatUnstructuredKey(desired), sub, mf.Manager, constants.KubernetesFieldManagerName)
					}
				}
			}
		}
	}
	return nil
}

func overlappingOwnedMapKey(ownedField, desiredVal any) string {
	desiredMap, ok := desiredVal.(map[string]any)
	if !ok || len(desiredMap) == 0 {
		return ""
	}
	ownedMap, ok := ownedField.(map[string]any)
	if !ok {
		return "*"
	}
	var hasSubkeys bool
	keys := make([]string, 0, len(desiredMap))
	for k := range desiredMap {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	for ownedK := range ownedMap {
		if strings.HasPrefix(ownedK, "f:") {
			hasSubkeys = true
			break
		}
	}
	if !hasSubkeys {
		// Whole map owned (e.g., {"f:data": {}}).
		return keys[0]
	}
	for _, k := range keys {
		if _, found := ownedMap["f:"+k]; found {
			return k
		}
	}
	return ""
}

func overlappingOwnedStringMapKey(ownedField any, desiredMap map[string]string) string {
	ownedMap, ok := ownedField.(map[string]any)
	if !ok {
		return "*"
	}
	keys := make([]string, 0, len(desiredMap))
	for k := range desiredMap {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	var hasSubkeys bool
	for ownedK := range ownedMap {
		if strings.HasPrefix(ownedK, "f:") {
			hasSubkeys = true
			break
		}
	}
	if !hasSubkeys {
		return keys[0]
	}
	for _, k := range keys {
		if _, found := ownedMap["f:"+k]; found {
			return k
		}
	}
	return ""
}

func formatUnstructuredKey(obj *unstructured.Unstructured) string {
	if obj.GetNamespace() != "" {
		return obj.GetNamespace() + "/" + obj.GetName()
	}
	return obj.GetName()
}

// preflightManifestSyncBatch verifies BEFORE the first live write that:
//  1. every rendered object (and the SSA inventory ConfigMap when useSSA is
//     true) already exists in the cluster — creating a brand-new bootstrap
//     object requires a supervised manual step,
//  2. no foreign field manager owns any field Talos would overwrite, and
//  3. every object in the entire batch passes server-side dry-run validation
//     (including schema, RBAC, ValidatingAdmissionPolicy, and non-forced SSA
//     conflict checks).
func preflightManifestSyncBatch(
	ctx context.Context,
	syncRestCfg *rest.Config,
	syncCS kubernetes.Interface,
	resolved []resolvedManifestTarget,
	useSSA bool,
) error {
	if useSSA {
		if _, err := syncCS.CoreV1().ConfigMaps(constants.KubernetesInventoryNamespace).Get(
			ctx,
			constants.KubernetesBootstrapManifestsInventoryName,
			metav1.GetOptions{},
		); err != nil {
			if apierrors.IsNotFound(err) {
				return fmt.Errorf("SSA inventory ConfigMap %s/%s does not exist; refusing to create missing bootstrap objects automatically (create it in a supervised manual step first)",
					constants.KubernetesInventoryNamespace, constants.KubernetesBootstrapManifestsInventoryName)
			}
			return fmt.Errorf("get SSA inventory ConfigMap %s/%s: %w",
				constants.KubernetesInventoryNamespace, constants.KubernetesBootstrapManifestsInventoryName, err)
		}
	}

	dynClient, err := dynamic.NewForConfig(syncRestCfg)
	if err != nil {
		return fmt.Errorf("create dynamic manifest-sync client for batch preflight: %w", err)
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
			return fmt.Errorf("preflight get %s: %w", r.target, getErr)
		}
		currents[i] = cur
	}
	if len(missing) > 0 {
		return fmt.Errorf("rendered Talos bootstrap object(s) do not exist [%s]; refusing to create missing bootstrap objects automatically (provision them in a supervised manual step first)",
			strings.Join(missing, ", "))
	}

	// checkForeignFieldOwnership has already verified that no non-Talos
	// manager owns any rendered field; Force: true is required in SSA dry-run
	// so objects originally created by Talos via legacy Update (manager
	// "talos", operation Update) can migrate cleanly to SSA Apply (manager
	// "talos", operation Apply) without self-conflicting.
	forceTrue := true
	for i, r := range resolved {
		if err := checkForeignFieldOwnership(currents[i], r.obj); err != nil {
			return err
		}
		var dr dynamic.ResourceInterface
		if r.namespaced {
			dr = dynClient.Resource(r.gvr).Namespace(r.target.Namespace)
		} else {
			dr = dynClient.Resource(r.gvr)
		}
		if useSSA {
			dryObj := r.obj.DeepCopy()
			anns := dryObj.GetAnnotations()
			if anns == nil {
				anns = map[string]string{}
			}
			anns[ssa.InventoryAnnotationKey] = constants.KubernetesBootstrapManifestsInventoryName
			dryObj.SetAnnotations(anns)
			payload, mErr := json.Marshal(dryObj.Object)
			if mErr != nil {
				return fmt.Errorf("marshal SSA dry-run payload for %s: %w", r.target, mErr)
			}
			if _, patchErr := dr.Patch(ctx, r.target.Name, types.ApplyPatchType, payload, metav1.PatchOptions{
				FieldManager: constants.KubernetesFieldManagerName,
				Force:        &forceTrue,
				DryRun:       []string{metav1.DryRunAll},
			}); patchErr != nil {
				return fmt.Errorf("server-side dry-run SSA validation failed for %s: %w", r.target, patchErr)
			}
			continue
		}

		updateCopy := r.obj.DeepCopy()
		updateCopy.SetResourceVersion(currents[i].GetResourceVersion())
		if _, updErr := dr.Update(ctx, updateCopy, metav1.UpdateOptions{
			FieldManager: constants.KubernetesFieldManagerName,
			DryRun:       []string{metav1.DryRunAll},
		}); updErr != nil {
			return fmt.Errorf("server-side dry-run update validation failed for %s: %w", r.target, updErr)
		}
	}
	return nil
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
//     request, and
//   - every committed live write (2xx response) is recorded so partial sync
//     failures report the exact list of objects already applied.
type appliedMutationLog struct {
	mu      sync.Mutex
	applied []k8sMutationTarget
	seen    map[k8sMutationTarget]struct{}
}

func (l *appliedMutationLog) record(target k8sMutationTarget) {
	if l == nil {
		return
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.seen == nil {
		l.seen = map[k8sMutationTarget]struct{}{}
	}
	if _, dup := l.seen[target]; dup {
		return
	}
	l.seen[target] = struct{}{}
	l.applied = append(l.applied, target)
}

func (l *appliedMutationLog) targets() []string {
	if l == nil {
		return nil
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	out := make([]string, 0, len(l.applied))
	for _, t := range l.applied {
		out = append(out, t.String())
	}
	return out
}

type k8sMutationGuard struct {
	base           http.RoundTripper
	onMutate       func(context.Context) error
	allowedTargets map[k8sMutationTarget]struct{}
	appliedLog     *appliedMutationLog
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
			liveWriteTarget = &target
		}
	}

	resp, err := g.base.RoundTrip(req)
	if err != nil {
		return nil, err
	}
	if liveWriteTarget != nil && resp != nil && resp.StatusCode >= http.StatusOK && resp.StatusCode < http.StatusMultipleChoices {
		g.appliedLog.record(*liveWriteTarget)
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

// waitCoreDNSReady polls Deployment kube-system/coredns until it is Available
// with all updated replicas ready (even when manifest sync made no changes).
func waitCoreDNSReady(ctx context.Context, syncCS kubernetes.Interface, pollInterval time.Duration) error {
	waitInterval := defaultSSAWaitInterval
	if pollInterval > 0 && pollInterval < waitInterval {
		waitInterval = pollInterval
	}
	waitCtx, cancel := context.WithTimeout(ctx, manifestSyncReconcileTimeout)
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
			dep.Status.UpdatedReplicas >= want &&
			dep.Status.ReadyReplicas >= want &&
			dep.Status.AvailableReplicas >= want &&
			availTrue {
			return true, nil
		}
		lastDiag = fmt.Sprintf("observedGeneration=%d/%d updated=%d/%d ready=%d/%d available=%d/%d Available=%v",
			dep.Status.ObservedGeneration, dep.Generation,
			dep.Status.UpdatedReplicas, want,
			dep.Status.ReadyReplicas, want,
			dep.Status.AvailableReplicas, want,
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
// against the supported allowlist and live cluster discovery BEFORE any
// control-plane or kubelet ApplyConfiguration mutation is dispatched.
func (c *liveClient) preflightManifestSyncBeforeDispatch(
	ctx context.Context,
	kubeClient kubernetes.Interface,
	cpRaw *talosclient.Client,
	payloadPolicy *upgradeK8sPayloadPolicy,
	controlPlaneNode string,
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
	_, _, err := validateManifestSyncObjects(kubeClient, objects)
	return err
}

// syncBootstrapManifests executes the manifest-sync step strictly after all
// control-plane static pods and kubelets have converged:
//  1. re-verifies live authorization and the manifest-sync
//     ValidatingAdmissionPolicy, and mints a 600s TokenRequest *rest.Config
//     for jita-system/jita-talos-manifest-sync via req.MintManifestSyncConfig,
//  2. lists COSI controlplane/Manifests under rpcOpUpgradeK8sManifestSync,
//     filtering out ONLY 00-kubelet-bootstrapping-token and
//     02-kubeconfig-in-cluster,
//  3. validates the exact supported (GVK, namespace, name) allowlist, strict
//     live discovery, and named SSAR as the sync SA (failing closed on any
//     Secret, unserved API version, or unlisted/new Talos manifest),
//  4. verifies before the first live write that every target object (and SSA
//     inventory when useSSA) already exists, that no foreign field manager
//     owns rendered fields, and that the whole batch passes server-side
//     dry-run validation,
//  5. executes legacy or SSA sync (NoPrune: true) through k8sMutationGuard
//     (reporting all already-applied targets on any post-first-write failure),
//  6. waits unconditionally for Deployment kube-system/coredns to be Available
//     with updated replicas, even when nothing changed.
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

	if err := preflightManifestSyncBatch(ctx, syncRestCfg, syncCS, resolved, useSSA); err != nil {
		return notDispatched(err)
	}

	appliedLog := &appliedMutationLog{}
	guardedCfg := rest.CopyConfig(syncRestCfg)
	defer func() {
		guardedCfg.BearerToken = ""
	}()
	guardedCfg.Wrap(func(rt http.RoundTripper) http.RoundTripper {
		return &k8sMutationGuard{
			base:           rt,
			onMutate:       req.AuthorizeMutation,
			allowedTargets: allowedTargets,
			appliedLog:     appliedLog,
		}
	})

	var syncErr error
	if useSSA {
		syncErr = syncBootstrapManifestsSSA(ctx, objects, guardedCfg, c.convergencePollInterval, logf)
	} else {
		syncErr = manifests.SyncWithLog(ctx, objects, guardedCfg, false, logf)
	}
	if syncErr != nil {
		applied := appliedLog.targets()
		if len(applied) > 0 {
			return fmt.Errorf("manifest sync failed after applying [%s]: %w", strings.Join(applied, ", "), syncErr)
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
		if err := waitCoreDNSReady(ctx, syncCS, c.convergencePollInterval); err != nil {
			applied := appliedLog.targets()
			if len(applied) > 0 {
				return fmt.Errorf("manifest sync applied [%s] but CoreDNS readiness check failed: %w", strings.Join(applied, ", "), err)
			}
			return err
		}
	}
	return nil
}
