// Package kubernetes implements the built-in jita provider that provisions
// time-limited Kubernetes RoleBindings and ClusterRoleBindings.
package kubernetes

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"slices"

	rbacv1 "k8s.io/api/rbac/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/labels"
	"k8s.io/apimachinery/pkg/types"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/builder"
	"sigs.k8s.io/controller-runtime/pkg/cache"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/handler"
	"sigs.k8s.io/controller-runtime/pkg/predicate"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"

	"github.com/axolotlcloud/jita/api/v1alpha1"
	"github.com/axolotlcloud/jita/pkg/provider"
)

const (
	ProviderName = "kubernetes"

	LabelManagedBy        = "app.kubernetes.io/managed-by"
	ManagedByValue        = "jita"
	LabelRole             = "jita.axolotl.cloud/role"
	LabelRequest          = "jita.axolotl.cloud/request"
	LabelRequestNamespace = "jita.axolotl.cloud/request-namespace"
	LabelRequestUID       = "jita.axolotl.cloud/request-uid"

	AnnotationReason = "jita.axolotl.cloud/reason"
)

// AlwaysForbiddenNamespaces are refused regardless of the AccessCatalog and
// of Provider.ForbiddenNamespaces.
var AlwaysForbiddenNamespaces = []string{"kube-system"}

type grantConfig struct {
	ClusterRole string `json:"clusterRole"`
}

func parseConfig(grant v1alpha1.CatalogGrant) (grantConfig, error) {
	if grant.Config == nil || len(bytes.TrimSpace(grant.Config.Raw)) == 0 {
		return grantConfig{}, fmt.Errorf("grant %q requires config.clusterRole", grant.Name)
	}
	var cfg grantConfig
	dec := json.NewDecoder(bytes.NewReader(grant.Config.Raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&cfg); err != nil {
		return grantConfig{}, fmt.Errorf("grant %q has invalid kubernetes config: %w", grant.Name, err)
	}
	if err := dec.Decode(&struct{}{}); !errors.Is(err, io.EOF) {
		return grantConfig{}, fmt.Errorf("grant %q has trailing data in kubernetes config", grant.Name)
	}
	if cfg.ClusterRole == "" {
		return grantConfig{}, fmt.Errorf("grant %q has empty config.clusterRole", grant.Name)
	}
	return cfg, nil
}

// BindingName returns jita-<grant>-<short id> derived from the request UID so
// recreated requests with the same name never collide with prior bindings.
func BindingName(grant string, uid types.UID) string {
	sum := sha256.Sum256([]byte(uid))
	shortID := hex.EncodeToString(sum[:4])
	return fmt.Sprintf("jita-%s-%s", grant, shortID)
}

type Provider struct {
	Client    client.Client
	APIReader client.Reader

	// ForbiddenNamespaces are refused in addition to AlwaysForbiddenNamespaces,
	// regardless of the AccessCatalog: typically the controller's own
	// namespace and the namespace holding AccessRequests.
	ForbiddenNamespaces []string
}

// New returns a provider that refuses forbiddenNamespaces and
// AlwaysForbiddenNamespaces as targets.
func New(forbiddenNamespaces ...string) *Provider {
	return &Provider{ForbiddenNamespaces: forbiddenNamespaces}
}

func (p *Provider) forbidden(namespace string) bool {
	return slices.Contains(AlwaysForbiddenNamespaces, namespace) || slices.Contains(p.ForbiddenNamespaces, namespace)
}

func (p *Provider) Name() string {
	return ProviderName
}

func (p *Provider) reader() client.Reader {
	if p.APIReader != nil {
		return p.APIReader
	}
	return p.Client
}

func (p *Provider) Validate(_ context.Context, req *v1alpha1.AccessRequest, grant v1alpha1.CatalogGrant) error {
	if _, err := parseConfig(grant); err != nil {
		return err
	}
	switch grant.Scope {
	case v1alpha1.GrantScopeNamespace:
		if req.Spec.Target == "" {
			return fmt.Errorf("grant %q requires a target namespace", grant.Name)
		}
	case v1alpha1.GrantScopeCluster:
		if req.Spec.Target != "" {
			return fmt.Errorf("grant %q is cluster-scoped and forbids a target namespace", grant.Name)
		}
	default:
		return fmt.Errorf("grant %q has unknown scope %q", grant.Name, grant.Scope)
	}

	if req.Spec.Target != "" && p.forbidden(req.Spec.Target) {
		return fmt.Errorf("namespace %q is forbidden", req.Spec.Target)
	}
	return nil
}

func (p *Provider) NewGrantRef(req *v1alpha1.AccessRequest, _ v1alpha1.CatalogGrant) string {
	return BindingName(req.Spec.Grant, req.UID)
}

func (p *Provider) Grant(ctx context.Context, gctx provider.GrantContext) error {
	cfg, err := parseConfig(gctx.Grant)
	if err != nil {
		return fmt.Errorf("%w: %w", provider.ErrPermanent, err)
	}

	target := gctx.Request.Spec.Target
	switch {
	case gctx.Grant.Scope == v1alpha1.GrantScopeNamespace && target != "":
		if p.forbidden(target) {
			return fmt.Errorf("%w: namespace %q is forbidden", provider.ErrPermanent, target)
		}
		return p.ensureRoleBinding(ctx, gctx, cfg.ClusterRole)
	case gctx.Grant.Scope == v1alpha1.GrantScopeCluster && target == "":
		return p.ensureClusterRoleBinding(ctx, gctx, cfg.ClusterRole)
	default:
		return fmt.Errorf("%w: grant %q has scope %q, which doesn't fit target %q", provider.ErrPermanent, gctx.Grant.Name, gctx.Grant.Scope, target)
	}
}

// Revoke deletes only bindings this provider created for req: the one named
// grantRef, if its labels name req's UID, and any other binding labeled with
// req's UID.
func (p *Provider) Revoke(ctx context.Context, req *v1alpha1.AccessRequest, grantRef string) error {
	if grantRef != "" {
		obj, err := p.getOwnedBinding(ctx, req, grantRef)
		if err != nil {
			return err
		}
		if obj != nil {
			if err := p.deleteBinding(ctx, obj); err != nil {
				return err
			}
		}
	}
	return p.cleanupBindings(ctx, p.Client, requestSelector(req.Namespace, req.Name, req.UID), "")
}

func (p *Provider) IsActive(ctx context.Context, gctx provider.GrantContext) (bool, error) {
	if gctx.GrantRef == "" {
		return false, nil
	}
	obj, err := p.getOwnedBinding(ctx, gctx.Request, gctx.GrantRef)
	if err != nil || obj == nil {
		return false, err
	}
	cfg, err := parseConfig(gctx.Grant)
	if err != nil {
		return false, fmt.Errorf("%w: %w", provider.ErrGrantChanged, err)
	}
	var roleRef rbacv1.RoleRef
	var subjects []rbacv1.Subject
	switch b := obj.(type) {
	case *rbacv1.RoleBinding:
		roleRef, subjects = b.RoleRef, b.Subjects
	case *rbacv1.ClusterRoleBinding:
		roleRef, subjects = b.RoleRef, b.Subjects
	}
	if !matchesExistingBinding(gctx, cfg.ClusterRole, obj.GetLabels(), roleRef, subjects) {
		return false, fmt.Errorf("%w: binding %s binds ClusterRole %s, but the grant now names %s",
			provider.ErrGrantChanged, gctx.GrantRef, roleRef.Name, cfg.ClusterRole)
	}
	return true, nil
}

// CleanupOrphans deletes bindings labeled for the request namespace and name
// whose request UID isn't keep, such as bindings of a deleted request.
func (p *Provider) CleanupOrphans(ctx context.Context, request types.NamespacedName, keep types.UID) error {
	return p.cleanupBindings(ctx, p.reader(), requestSelector(request.Namespace, request.Name, ""), keep)
}

// getOwnedBinding reads the binding named grantRef uncached and returns it only
// if its labels show this provider created it for req.
func (p *Provider) getOwnedBinding(ctx context.Context, req *v1alpha1.AccessRequest, grantRef string) (client.Object, error) {
	var obj client.Object
	key := types.NamespacedName{Name: grantRef}
	if req.Spec.Target != "" {
		obj = &rbacv1.RoleBinding{}
		key.Namespace = req.Spec.Target
	} else {
		obj = &rbacv1.ClusterRoleBinding{}
	}
	if err := p.reader().Get(ctx, key, obj); err != nil {
		return nil, client.IgnoreNotFound(err)
	}
	if !ownedBy(obj.GetLabels(), req) {
		return nil, nil
	}
	return obj, nil
}

func ownedBy(lbls map[string]string, req *v1alpha1.AccessRequest) bool {
	return lbls[LabelManagedBy] == ManagedByValue &&
		lbls[LabelRequest] == req.Name &&
		lbls[LabelRequestNamespace] == req.Namespace &&
		req.UID != "" && lbls[LabelRequestUID] == string(req.UID)
}

func requestSelector(namespace, name string, uid types.UID) labels.Selector {
	set := labels.Set{
		LabelManagedBy:        ManagedByValue,
		LabelRequest:          name,
		LabelRequestNamespace: namespace,
	}
	if uid != "" {
		set[LabelRequestUID] = string(uid)
	}
	return labels.SelectorFromSet(set)
}

// deleteBinding deletes obj only if it is still the object that was read.
func (p *Provider) deleteBinding(ctx context.Context, obj client.Object) error {
	uid := obj.GetUID()
	err := p.Client.Delete(ctx, obj, client.Preconditions{UID: &uid})
	if apierrors.IsNotFound(err) || apierrors.IsConflict(err) {
		return nil
	}
	return err
}

func (p *Provider) ConfigureCache(opts *cache.Options) {
	if opts.ByObject == nil {
		opts.ByObject = map[client.Object]cache.ByObject{}
	}
	managedSelector := labels.SelectorFromSet(labels.Set{
		LabelManagedBy: ManagedByValue,
	})
	opts.ByObject[&rbacv1.RoleBinding{}] = cache.ByObject{Label: managedSelector}
	opts.ByObject[&rbacv1.ClusterRoleBinding{}] = cache.ByObject{Label: managedSelector}
}

func (p *Provider) SetupWatch(b *builder.Builder, mgr ctrl.Manager, enqueue func(request types.NamespacedName) reconcile.Request) error {
	if p.Client == nil {
		p.Client = mgr.GetClient()
	}
	if p.APIReader == nil {
		p.APIReader = mgr.GetAPIReader()
	}

	mapFn := func(_ context.Context, obj client.Object) []reconcile.Request {
		lbls := obj.GetLabels()
		if lbls[LabelManagedBy] != ManagedByValue {
			return nil
		}
		reqName := lbls[LabelRequest]
		if reqName == "" {
			return nil
		}
		return []reconcile.Request{enqueue(types.NamespacedName{Namespace: lbls[LabelRequestNamespace], Name: reqName})}
	}
	managed := predicate.NewPredicateFuncs(func(obj client.Object) bool {
		return obj.GetLabels()[LabelManagedBy] == ManagedByValue
	})

	b.Watches(&rbacv1.RoleBinding{}, handler.EnqueueRequestsFromMapFunc(mapFn), builder.WithPredicates(managed))
	b.Watches(&rbacv1.ClusterRoleBinding{}, handler.EnqueueRequestsFromMapFunc(mapFn), builder.WithPredicates(managed))
	return nil
}

func bindingMetadata(gctx provider.GrantContext) metav1.ObjectMeta {
	return metav1.ObjectMeta{
		Name: gctx.GrantRef,
		Labels: map[string]string{
			LabelManagedBy:        ManagedByValue,
			LabelRole:             gctx.Request.Spec.Grant,
			LabelRequest:          gctx.Request.Name,
			LabelRequestNamespace: gctx.Request.Namespace,
			LabelRequestUID:       string(gctx.Request.UID),
		},
		Annotations: map[string]string{
			AnnotationReason: gctx.Request.Spec.Reason,
		},
	}
}

func bindingRoleRef(clusterRole string) rbacv1.RoleRef {
	return rbacv1.RoleRef{
		APIGroup: rbacv1.GroupName,
		Kind:     "ClusterRole",
		Name:     clusterRole,
	}
}

func bindingSubjects(requester v1alpha1.ServiceAccountReference) []rbacv1.Subject {
	return []rbacv1.Subject{
		{
			Kind:      rbacv1.ServiceAccountKind,
			Name:      requester.Name,
			Namespace: requester.Namespace,
		},
	}
}

func matchesExistingBinding(
	gctx provider.GrantContext,
	clusterRole string,
	lbls map[string]string,
	roleRef rbacv1.RoleRef,
	subjects []rbacv1.Subject,
) bool {
	if !ownedBy(lbls, gctx.Request) {
		return false
	}
	if roleRef != bindingRoleRef(clusterRole) {
		return false
	}
	expected := bindingSubjects(gctx.Requester)
	if len(subjects) != len(expected) {
		return false
	}
	return subjects[0] == expected[0]
}

func (p *Provider) ensureRoleBinding(ctx context.Context, gctx provider.GrantContext, clusterRole string) error {
	ns := gctx.Request.Spec.Target
	key := types.NamespacedName{Namespace: ns, Name: gctx.GrantRef}

	var existing rbacv1.RoleBinding
	err := p.reader().Get(ctx, key, &existing)
	if err == nil {
		if !matchesExistingBinding(gctx, clusterRole, existing.Labels, existing.RoleRef, existing.Subjects) {
			return fmt.Errorf("existing RoleBinding %s/%s does not match AccessRequest %s", ns, gctx.GrantRef, gctx.Request.Name)
		}
		return nil
	}
	if !apierrors.IsNotFound(err) {
		return err
	}

	rb := &rbacv1.RoleBinding{
		ObjectMeta: bindingMetadata(gctx),
		RoleRef:    bindingRoleRef(clusterRole),
		Subjects:   bindingSubjects(gctx.Requester),
	}
	rb.Namespace = ns
	if err := p.Client.Create(ctx, rb); err != nil {
		if apierrors.IsNotFound(err) {
			return fmt.Errorf("%w: namespace %q does not exist", provider.ErrPermanent, ns)
		}
		if apierrors.IsForbidden(err) {
			return forbiddenBind(clusterRole, err)
		}
		if apierrors.IsAlreadyExists(err) {
			if getErr := p.reader().Get(ctx, key, &existing); getErr != nil {
				return getErr
			}
			if !matchesExistingBinding(gctx, clusterRole, existing.Labels, existing.RoleRef, existing.Subjects) {
				return fmt.Errorf("existing RoleBinding %s/%s does not match AccessRequest %s", ns, gctx.GrantRef, gctx.Request.Name)
			}
			return nil
		}
		return err
	}
	return nil
}

func (p *Provider) ensureClusterRoleBinding(ctx context.Context, gctx provider.GrantContext, clusterRole string) error {
	key := types.NamespacedName{Name: gctx.GrantRef}

	var existing rbacv1.ClusterRoleBinding
	err := p.reader().Get(ctx, key, &existing)
	if err == nil {
		if !matchesExistingBinding(gctx, clusterRole, existing.Labels, existing.RoleRef, existing.Subjects) {
			return fmt.Errorf("existing ClusterRoleBinding %s does not match AccessRequest %s", gctx.GrantRef, gctx.Request.Name)
		}
		return nil
	}
	if !apierrors.IsNotFound(err) {
		return err
	}

	crb := &rbacv1.ClusterRoleBinding{
		ObjectMeta: bindingMetadata(gctx),
		RoleRef:    bindingRoleRef(clusterRole),
		Subjects:   bindingSubjects(gctx.Requester),
	}
	if err := p.Client.Create(ctx, crb); err != nil {
		if apierrors.IsForbidden(err) {
			return forbiddenBind(clusterRole, err)
		}
		if apierrors.IsAlreadyExists(err) {
			if getErr := p.reader().Get(ctx, key, &existing); getErr != nil {
				return getErr
			}
			if !matchesExistingBinding(gctx, clusterRole, existing.Labels, existing.RoleRef, existing.Subjects) {
				return fmt.Errorf("existing ClusterRoleBinding %s does not match AccessRequest %s", gctx.GrantRef, gctx.Request.Name)
			}
			return nil
		}
		return err
	}
	return nil
}

// forbiddenBind reports a bind the controller's RBAC doesn't allow. Retrying
// won't help, so the request is denied.
func forbiddenBind(clusterRole string, err error) error {
	return fmt.Errorf("%w: the controller may not bind ClusterRole %q; add it to the bind resourceNames of the jita-controller ClusterRole: %w",
		provider.ErrPermanent, clusterRole, err)
}

func (p *Provider) cleanupBindings(ctx context.Context, listReader client.Reader, selector labels.Selector, keep types.UID) error {
	var rbList rbacv1.RoleBindingList
	if err := listReader.List(ctx, &rbList, &client.ListOptions{LabelSelector: selector}); err != nil {
		return err
	}
	var crbList rbacv1.ClusterRoleBindingList
	if err := listReader.List(ctx, &crbList, &client.ListOptions{LabelSelector: selector}); err != nil {
		return err
	}
	objs := make([]client.Object, 0, len(rbList.Items)+len(crbList.Items))
	for i := range rbList.Items {
		objs = append(objs, &rbList.Items[i])
	}
	for i := range crbList.Items {
		objs = append(objs, &crbList.Items[i])
	}
	for _, obj := range objs {
		if keep != "" && obj.GetLabels()[LabelRequestUID] == string(keep) {
			continue
		}
		if err := p.deleteBinding(ctx, obj); err != nil {
			return err
		}
	}
	return nil
}
