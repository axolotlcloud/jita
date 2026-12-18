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
	"slices"
	"strings"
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
	authzv1 "k8s.io/api/authorization/v1"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/client-go/discovery"
	"k8s.io/client-go/discovery/cached/memory"
	"k8s.io/client-go/kubernetes"
	k8sscheme "k8s.io/client-go/kubernetes/scheme"
	"k8s.io/client-go/rest"
	"k8s.io/client-go/restmapper"
	"sigs.k8s.io/controller-runtime/pkg/client"
	ctrllog "sigs.k8s.io/controller-runtime/pkg/log"
)

const (
	//nolint:gosec // Talos manifest ID and Kubernetes Secret type identifier, not a credential.
	bootstrapTokenManifestID = "00-kubelet-bootstrapping-token"
	//nolint:gosec // Kubernetes bootstrap-token Secret name prefix, not a credential.
	bootstrapTokenSecretPrefix = "bootstrap-token-"
	//nolint:gosec // Kubernetes Secret type identifier, not a credential.
	bootstrapTokenSecretType = "bootstrap.kubernetes.io/token"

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

// fetchFilteredBootstrapManifests lists Talos's rendered bootstrap manifests
// from controlPlaneNode and filters out ONLY the static
// 00-kubelet-bootstrapping-token bootstrap-token Secret. Any other Secret or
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
			objects = append(objects, obj)
		}
	}
	return objects, nil
}

type gvkFallback struct {
	resource   string
	namespaced bool
}

var standardGVKResources = map[schema.GroupKind]gvkFallback{
	{Group: "", Kind: "ConfigMap"}:                                    {resource: "configmaps", namespaced: true},
	{Group: "", Kind: "Namespace"}:                                    {resource: "namespaces", namespaced: false},
	{Group: "", Kind: "Pod"}:                                          {resource: "pods", namespaced: true},
	{Group: "", Kind: "Secret"}:                                       {resource: "secrets", namespaced: true},
	{Group: "", Kind: "Service"}:                                      {resource: "services", namespaced: true},
	{Group: "", Kind: "ServiceAccount"}:                               {resource: "serviceaccounts", namespaced: true},
	{Group: "apps", Kind: "DaemonSet"}:                                {resource: "daemonsets", namespaced: true},
	{Group: "apps", Kind: "Deployment"}:                               {resource: "deployments", namespaced: true},
	{Group: "apps", Kind: "ReplicaSet"}:                               {resource: "replicasets", namespaced: true},
	{Group: "rbac.authorization.k8s.io", Kind: "ClusterRole"}:         {resource: "clusterroles", namespaced: false},
	{Group: "rbac.authorization.k8s.io", Kind: "ClusterRoleBinding"}:  {resource: "clusterrolebindings", namespaced: false},
	{Group: "rbac.authorization.k8s.io", Kind: "Role"}:                {resource: "roles", namespaced: true},
	{Group: "rbac.authorization.k8s.io", Kind: "RoleBinding"}:         {resource: "rolebindings", namespaced: true},
	{Group: "apiextensions.k8s.io", Kind: "CustomResourceDefinition"}: {resource: "customresourcedefinitions", namespaced: false},
}

func resolveGVKResource(cs kubernetes.Interface, gvk schema.GroupVersionKind) (string, bool, error) {
	if cs != nil && cs.Discovery() != nil {
		if resList, err := cs.Discovery().ServerResourcesForGroupVersion(gvk.GroupVersion().String()); err == nil && resList != nil {
			for _, r := range resList.APIResources {
				if r.Kind == gvk.Kind && !strings.Contains(r.Name, "/") {
					return r.Name, r.Namespaced, nil
				}
			}
		}
	}
	if fb, ok := standardGVKResources[gvk.GroupKind()]; ok {
		return fb.resource, fb.namespaced, nil
	}
	return "", false, fmt.Errorf("cannot resolve Kubernetes resource for %s", gvk)
}

// preflightManifestSyncRBAC derives the exact allowed Kubernetes mutation
// target set strictly from Talos's filtered rendered manifests (adding the SSA
// inventory ConfigMap only when useSSA is true), rejects any forbidden
// resource (including Secrets), and verifies every required RBAC verb via
// SelfSubjectAccessReview before any manifest write occurs. Any newly added or
// unexpected Talos manifest fails closed here with a clear error.
func preflightManifestSyncRBAC(
	ctx context.Context,
	cs kubernetes.Interface,
	objects []*unstructured.Unstructured,
	useSSA bool,
) (map[k8sMutationTarget]struct{}, error) {
	allowed := make(map[k8sMutationTarget]struct{}, len(objects)+1)
	renderedTargets := make([]k8sMutationTarget, 0, len(objects))
	deploymentNamespaces := map[string]struct{}{}

	for _, obj := range objects {
		gvk := obj.GroupVersionKind()
		if gvk.Kind == "" || strings.TrimSpace(obj.GetName()) == "" {
			return nil, fmt.Errorf("bootstrap manifest %s has empty kind or metadata.name", gvk)
		}
		res, namespaced, err := resolveGVKResource(cs, gvk)
		if err != nil {
			return nil, fmt.Errorf("resolve bootstrap manifest %s %s/%s: %w", gvk, obj.GetNamespace(), obj.GetName(), err)
		}
		if isForbiddenK8sMutation(gvk.Group, res, "") {
			return nil, fmt.Errorf("bootstrap manifest %s %s/%s targets a forbidden Kubernetes resource (%s/%s)",
				gvk, obj.GetNamespace(), obj.GetName(), gvk.Group, res)
		}
		ns := obj.GetNamespace()
		if !namespaced {
			ns = ""
		} else if ns == "" {
			ns = metav1.NamespaceDefault
		}
		target := k8sMutationTarget{
			Group:     gvk.Group,
			Resource:  res,
			Namespace: ns,
			Name:      obj.GetName(),
		}
		if _, dup := allowed[target]; !dup {
			allowed[target] = struct{}{}
			renderedTargets = append(renderedTargets, target)
		}
		if gvk.Group == "apps" && res == "deployments" && ns != "" {
			deploymentNamespaces[ns] = struct{}{}
		}
	}

	checks := make([]authzv1.ResourceAttributes, 0, len(renderedTargets)*3+6)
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
			Verb:      "create",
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
	for _, target := range renderedTargets {
		addCheck(authzv1.ResourceAttributes{
			Group:     target.Group,
			Resource:  target.Resource,
			Namespace: target.Namespace,
			Name:      target.Name,
			Verb:      "get",
		})
		addCheck(authzv1.ResourceAttributes{
			Group:     target.Group,
			Resource:  target.Resource,
			Namespace: target.Namespace,
			Verb:      "create",
		})
		addCheck(authzv1.ResourceAttributes{
			Group:     target.Group,
			Resource:  target.Resource,
			Namespace: target.Namespace,
			Name:      target.Name,
			Verb:      writeVerb,
		})
	}

	if useSSA {
		nsList := make([]string, 0, len(deploymentNamespaces))
		for ns := range deploymentNamespaces {
			nsList = append(nsList, ns)
		}
		slices.Sort(nsList)
		for _, ns := range nsList {
			addCheck(authzv1.ResourceAttributes{
				Group:     "apps",
				Resource:  "replicasets",
				Namespace: ns,
				Verb:      "list",
			})
		}
	}

	for _, ra := range checks {
		if err := requireSSAR(ctx, cs, ra); err != nil {
			return nil, fmt.Errorf("rendered Talos bootstrap manifest target not permitted by manifest-sync RBAC: %w", err)
		}
	}
	return allowed, nil
}

// k8sMutationGuard wraps the controller's Kubernetes HTTP transport strictly
// during the manifest-sync phase so:
//   - DELETE is unconditionally refused (no delete, no prune),
//   - subresources and forbidden resources (Secrets, jita CRDs, admission
//     policies, authentication APIs) are unconditionally refused,
//   - every POST/PUT/PATCH target (including collection POST body metadata for
//     both JSON and protobuf) must match the exact preflight-derived
//     allowedTargets set,
//   - every live (non-dryRun=All) write invokes onMutate to re-verify live
//     authorization, grant expiry, and cluster health, and
//   - GET /api/v1/nodes continues verifying the pinned cluster node set.
type k8sMutationGuard struct {
	base           http.RoundTripper
	onMutate       func(context.Context) error
	allowedTargets map[k8sMutationTarget]struct{}
	pinnedNodes    *pinnedClusterNodes
}

func (g *k8sMutationGuard) RoundTrip(req *http.Request) (*http.Response, error) {
	method := strings.ToUpper(req.Method)
	isRead := method == http.MethodGet || method == http.MethodHead || method == http.MethodOptions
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
		if method == http.MethodPost && name == "" {
			objName, objNS, err := extractRequestObjectIdentity(req)
			if err != nil {
				return nil, fmt.Errorf("kubernetes POST %s rejected: %w", req.URL.Path, err)
			}
			if objName == "" {
				return nil, fmt.Errorf("kubernetes POST %s rejected: missing metadata.name", req.URL.Path)
			}
			if ns != "" && objNS != "" && objNS != ns {
				return nil, fmt.Errorf("kubernetes POST %s rejected: body metadata.namespace %q does not match path namespace %q",
					req.URL.Path, objNS, ns)
			}
			name = objName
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
		if req.URL.Query().Get("dryRun") != "All" && g.onMutate != nil {
			if err := g.onMutate(req.Context()); err != nil {
				return nil, fmt.Errorf("mutation-boundary check failed before kubernetes %s %s: %w", method, req.URL.Path, err)
			}
		}
	}

	resp, err := g.base.RoundTrip(req)
	if err != nil {
		return nil, err
	}

	watchParam := strings.ToLower(req.URL.Query().Get("watch"))
	isNonWatchNodeList := path.Clean(req.URL.Path) == "/api/v1/nodes" &&
		(watchParam == "" || watchParam == "false" || watchParam == "0")
	if method == http.MethodGet &&
		isNonWatchNodeList &&
		g.pinnedNodes != nil &&
		resp.StatusCode == http.StatusOK &&
		resp.Body != nil {
		bodyBytes, readErr := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		if readErr != nil {
			return nil, fmt.Errorf("read Kubernetes node list for scope verification: %w", readErr)
		}
		list, decErr := decodeK8sNodeList(resp.Header.Get("Content-Type"), bodyBytes)
		if decErr != nil {
			return nil, fmt.Errorf("decode Kubernetes node list for scope verification: %w", decErr)
		}
		if vErr := g.pinnedNodes.verifyNodeList(list, req.URL.Query().Get("labelSelector")); vErr != nil {
			return nil, vErr
		}
		resp.Body = io.NopCloser(bytes.NewReader(bodyBytes))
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

func extractRequestObjectIdentity(req *http.Request) (name, namespace string, err error) {
	if req.Body == nil {
		return "", "", errors.New("empty request body")
	}
	bodyBytes, err := io.ReadAll(req.Body)
	_ = req.Body.Close()
	if err != nil {
		return "", "", fmt.Errorf("read request body: %w", err)
	}
	req.Body = io.NopCloser(bytes.NewReader(bodyBytes))
	req.GetBody = func() (io.ReadCloser, error) {
		return io.NopCloser(bytes.NewReader(bodyBytes)), nil
	}

	mediaType := "application/json"
	if ct := strings.TrimSpace(req.Header.Get("Content-Type")); ct != "" {
		if mt, _, pErr := mime.ParseMediaType(ct); pErr == nil && mt != "" {
			mediaType = mt
		}
	}

	if mediaType == "application/json" || strings.HasSuffix(mediaType, "+json") {
		var metaObj struct {
			Metadata struct {
				Name      string `json:"name"`
				Namespace string `json:"namespace"`
			} `json:"metadata"`
		}
		if err := json.Unmarshal(bodyBytes, &metaObj); err != nil {
			return "", "", fmt.Errorf("decode JSON object metadata: %w", err)
		}
		return metaObj.Metadata.Name, metaObj.Metadata.Namespace, nil
	}

	info, found := runtime.SerializerInfoForMediaType(k8sscheme.Codecs.SupportedMediaTypes(), mediaType)
	if !found {
		return "", "", fmt.Errorf("unsupported request Content-Type %q", req.Header.Get("Content-Type"))
	}
	obj, _, err := info.Serializer.Decode(bodyBytes, nil, nil)
	if err != nil {
		var partial metav1.PartialObjectMetadata
		if _, _, pErr := info.Serializer.Decode(bodyBytes, nil, &partial); pErr == nil {
			return partial.Name, partial.Namespace, nil
		}
		return "", "", fmt.Errorf("decode %s object metadata: %w", mediaType, err)
	}
	accessor, err := meta.Accessor(obj)
	if err != nil {
		return "", "", fmt.Errorf("extract metadata from decoded object: %w", err)
	}
	return accessor.GetName(), accessor.GetNamespace(), nil
}

// syncBootstrapManifestsSSA runs Talos >= 1.13 Server-Side Apply manifest sync
// using DirectClusterReader for kstatus waits so StatusPoller uses named GETs
// rather than cluster-wide LISTs on ClusterRoles, ClusterRoleBindings, and
// ConfigMaps, while enforcing NoPrune: true.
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

	return ssacli.Wait(ctx, changes, logf, mgr, ssa.WaitOptions{
		Interval: waitInterval,
		Timeout:  manifestSyncReconcileTimeout,
		FailFast: true,
	})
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

// syncBootstrapManifests executes the manifest-sync phase strictly after all
// control-plane static pods and kubelets have converged:
//  1. acquires transient RBAC bindings via req.BeginManifestSync (and always
//     releases them in a defer before returning),
//  2. lists COSI controlplane/Manifests under rpcOpUpgradeK8sManifestSync,
//     filtering out ONLY 00-kubelet-bootstrapping-token,
//  3. derives the exact allowed target set and runs SSAR preflight (failing
//     closed on any Secret or unlisted/new Talos manifest),
//  4. executes legacy or SSA sync (NoPrune: true) through k8sMutationGuard.
func (c *liveClient) syncBootstrapManifests(
	ctx context.Context,
	req UpgradeK8sRequest,
	inspectCS kubernetes.Interface,
	cpRaw *talosclient.Client,
	pinned *pinnedClusterNodes,
	payloadPolicy *upgradeK8sPayloadPolicy,
	controlPlaneNode string,
	useSSA bool,
	priorMutated bool,
	logf func(string, ...any),
) (retErr error) {
	notDispatched := func(err error) error {
		if !priorMutated {
			return markNotDispatched(err)
		}
		return err
	}
	if req.BeginManifestSync == nil {
		return notDispatched(errors.New("live UpgradeK8s requires BeginManifestSync callback to provision transient RBAC bindings"))
	}

	release, err := req.BeginManifestSync(ctx)
	if err != nil {
		return notDispatched(fmt.Errorf("acquire transient manifest-sync RBAC bindings: %w", err))
	}
	if release == nil {
		return notDispatched(errors.New("BeginManifestSync returned nil release callback"))
	}
	defer func() {
		if relErr := release(retErr); relErr != nil {
			if retErr == nil {
				retErr = fmt.Errorf("release transient manifest-sync RBAC bindings: %w", relErr)
			} else {
				retErr = fmt.Errorf("%w (also failed releasing manifest-sync bindings: %w)", retErr, relErr)
			}
		}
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

	allowedTargets, err := preflightManifestSyncRBAC(ctx, inspectCS, objects, useSSA)
	if err != nil {
		return notDispatched(err)
	}

	guardedCfg := rest.CopyConfig(c.kubeConfig)
	guardedCfg.Wrap(func(rt http.RoundTripper) http.RoundTripper {
		return &k8sMutationGuard{
			base:           rt,
			onMutate:       req.AuthorizeMutation,
			allowedTargets: allowedTargets,
			pinnedNodes:    pinned,
		}
	})

	if useSSA {
		return syncBootstrapManifestsSSA(ctx, objects, guardedCfg, c.convergencePollInterval, logf)
	}
	return manifests.SyncWithLog(ctx, objects, guardedCfg, false, logf)
}
