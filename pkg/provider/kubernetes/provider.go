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
	"maps"
	"reflect"

	corev1 "k8s.io/api/core/v1"
	rbacv1 "k8s.io/api/rbac/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/labels"
	"k8s.io/apimachinery/pkg/types"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/builder"
	"sigs.k8s.io/controller-runtime/pkg/cache"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/event"
	"sigs.k8s.io/controller-runtime/pkg/handler"
	"sigs.k8s.io/controller-runtime/pkg/log"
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

type grantConfig struct {
	ClusterRole       string                `json:"clusterRole"`
	NamespaceSelector *metav1.LabelSelector `json:"namespaceSelector,omitempty"`
}

type parsedConfig struct {
	clusterRole       string
	namespaceSelector labels.Selector
}

func parseConfig(grant v1alpha1.CatalogGrant) (parsedConfig, error) {
	if grant.Config == nil || len(bytes.TrimSpace(grant.Config.Raw)) == 0 {
		return parsedConfig{}, fmt.Errorf("grant %q requires config.clusterRole", grant.Name)
	}
	var cfg grantConfig
	dec := json.NewDecoder(bytes.NewReader(grant.Config.Raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&cfg); err != nil {
		return parsedConfig{}, fmt.Errorf("grant %q has invalid kubernetes config: %w", grant.Name, err)
	}
	if err := dec.Decode(&struct{}{}); !errors.Is(err, io.EOF) {
		return parsedConfig{}, fmt.Errorf("grant %q has trailing data in kubernetes config", grant.Name)
	}
	if cfg.ClusterRole == "" {
		return parsedConfig{}, fmt.Errorf("grant %q has empty config.clusterRole", grant.Name)
	}
	out := parsedConfig{clusterRole: cfg.ClusterRole}
	if cfg.NamespaceSelector != nil {
		if grant.Target != v1alpha1.TargetRequired {
			return parsedConfig{}, fmt.Errorf("grant %q: config.namespaceSelector applies only to grants with target Required", grant.Name)
		}
		sel, err := metav1.LabelSelectorAsSelector(cfg.NamespaceSelector)
		if err != nil {
			return parsedConfig{}, fmt.Errorf("grant %q has invalid config.namespaceSelector: %w", grant.Name, err)
		}
		out.namespaceSelector = sel
	}
	return out, nil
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
}

// New returns a kubernetes access provider.
func New() *Provider {
	return &Provider{}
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

// ValidateGrantConfig checks that grant's target mode and provider config are
// valid for the kubernetes provider.
func (p *Provider) ValidateGrantConfig(_ context.Context, grant v1alpha1.CatalogGrant) error {
	switch grant.Target {
	case v1alpha1.TargetRequired, v1alpha1.TargetNone:
	default:
		return fmt.Errorf("grant %q has unknown target mode %q", grant.Name, grant.Target)
	}
	_, err := parseConfig(grant)
	return err
}

// ValidateAutoApprove refuses every kubernetes grant. A grant binds a
// ClusterRole by name, whose rules can change or aggregate new rules after
// validation, and read verbs aren't always read-only (WebSocket pods/exec
// authorizes as get), so no kubernetes grant is provably read-only.
func (p *Provider) ValidateAutoApprove(_ context.Context, grant v1alpha1.CatalogGrant) error {
	role := "(invalid config)"
	if cfg, err := parseConfig(grant); err == nil {
		role = cfg.clusterRole
	}
	return fmt.Errorf("autoApprove refused: kubernetes grant %q binds ClusterRole %q, whose rules can change after validation and whose read verbs can still run commands (get on pods/exec), so it can't be proven read-only: %w",
		grant.Name, role, ErrAutoApproveRefused)
}

func (p *Provider) Validate(ctx context.Context, req *v1alpha1.AccessRequest, grant v1alpha1.CatalogGrant) error {
	switch grant.Target {
	case v1alpha1.TargetRequired:
		if req.Spec.Target == "" {
			return fmt.Errorf("%w: grant %q requires a target namespace", provider.ErrRejected, grant.Name)
		}
	case v1alpha1.TargetNone:
		if req.Spec.Target != "" {
			return fmt.Errorf("%w: grant %q has target None and forbids a target namespace", provider.ErrRejected, grant.Name)
		}
	default:
		return fmt.Errorf("%w: grant %q has unknown target mode %q", provider.ErrRejected, grant.Name, grant.Target)
	}

	cfg, err := parseConfig(grant)
	if err != nil {
		return fmt.Errorf("%w: %w", provider.ErrRejected, err)
	}

	if rejected, err := p.checkNamespace(ctx, req.Spec.Target, cfg.namespaceSelector); err != nil {
		if rejected {
			return fmt.Errorf("%w: %w", provider.ErrRejected, err)
		}
		return err
	}
	return nil
}

// checkNamespace verifies that target exists and its labels match sel. It
// reports rejected=true for missing namespaces and label mismatches.
func (p *Provider) checkNamespace(ctx context.Context, target string, sel labels.Selector) (rejected bool, err error) {
	if sel == nil {
		return false, nil
	}
	r := p.reader()
	if r == nil {
		return false, errors.New("kubernetes client is not configured")
	}
	var ns corev1.Namespace
	if err := r.Get(ctx, types.NamespacedName{Name: target}, &ns); err != nil {
		if apierrors.IsNotFound(err) {
			return true, fmt.Errorf("namespace %q does not exist", target)
		}
		return false, fmt.Errorf("get namespace %q: %w", target, err)
	}
	if !sel.Matches(labels.Set(ns.Labels)) {
		return true, fmt.Errorf("namespace %q does not match namespaceSelector %q", target, sel.String())
	}
	return false, nil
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
	switch gctx.Grant.Target {
	case v1alpha1.TargetRequired:
		if target == "" {
			return fmt.Errorf("%w: grant %q requires a target namespace", provider.ErrPermanent, gctx.Grant.Name)
		}
		if rejected, err := p.checkNamespace(ctx, target, cfg.namespaceSelector); err != nil {
			if rejected {
				return fmt.Errorf("%w: %w", provider.ErrPermanent, err)
			}
			return err
		}
		return p.ensureRoleBinding(ctx, gctx, cfg.clusterRole)
	case v1alpha1.TargetNone:
		if target != "" {
			return fmt.Errorf("%w: grant %q has target None and forbids target %q", provider.ErrPermanent, gctx.Grant.Name, target)
		}
		return p.ensureClusterRoleBinding(ctx, gctx, cfg.clusterRole)
	default:
		return fmt.Errorf("%w: grant %q has unknown target mode %q", provider.ErrPermanent, gctx.Grant.Name, gctx.Grant.Target)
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
		if gctx.Grant.Target != v1alpha1.TargetRequired {
			return false, fmt.Errorf("%w: binding %s is a RoleBinding, but grant %q has target %q",
				provider.ErrGrantChanged, gctx.GrantRef, gctx.Grant.Name, gctx.Grant.Target)
		}
		roleRef, subjects = b.RoleRef, b.Subjects
	case *rbacv1.ClusterRoleBinding:
		if gctx.Grant.Target != v1alpha1.TargetNone {
			return false, fmt.Errorf("%w: binding %s is a ClusterRoleBinding, but grant %q has target %q",
				provider.ErrGrantChanged, gctx.GrantRef, gctx.Grant.Name, gctx.Grant.Target)
		}
		roleRef, subjects = b.RoleRef, b.Subjects
	}
	if !matchesExistingBinding(gctx, cfg.clusterRole, obj.GetLabels(), roleRef, subjects) {
		return false, fmt.Errorf("%w: binding %s binds ClusterRole %s, but the grant now names %s",
			provider.ErrGrantChanged, gctx.GrantRef, roleRef.Name, cfg.clusterRole)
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
	setClusterWideByObject(opts.ByObject, &rbacv1.RoleBinding{}, cache.ByObject{Label: managedSelector})
	setClusterWideByObject(opts.ByObject, &rbacv1.ClusterRoleBinding{}, cache.ByObject{Label: managedSelector})
}

func setClusterWideByObject(m map[client.Object]cache.ByObject, target client.Object, val cache.ByObject) {
	wantType := reflect.TypeOf(target)
	for existingKey := range m {
		if reflect.TypeOf(existingKey) == wantType {
			m[existingKey] = val
			return
		}
	}
	m[target] = val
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

	nsMapFn := func(ctx context.Context, obj client.Object) []reconcile.Request {
		var list v1alpha1.AccessRequestList
		if err := p.Client.List(ctx, &list); err != nil {
			log.FromContext(ctx).Error(err, "list AccessRequests after Namespace change")
			return nil
		}
		nsName := obj.GetName()
		var reqs []reconcile.Request
		for i := range list.Items {
			ar := &list.Items[i]
			if ar.Spec.Target != nsName {
				continue
			}
			if ar.Status.Provider != "" && ar.Status.Provider != ProviderName {
				continue
			}
			if ar.Status.Phase.IsTerminal() {
				continue
			}
			reqs = append(reqs, enqueue(client.ObjectKeyFromObject(ar)))
		}
		return reqs
	}
	nsChanged := predicate.Funcs{
		CreateFunc: func(event.CreateEvent) bool { return false },
		UpdateFunc: func(e event.UpdateEvent) bool {
			if e.ObjectOld == nil || e.ObjectNew == nil {
				return false
			}
			return !maps.Equal(e.ObjectOld.GetLabels(), e.ObjectNew.GetLabels())
		},
		DeleteFunc:  func(event.DeleteEvent) bool { return true },
		GenericFunc: func(event.GenericEvent) bool { return false },
	}

	b.Watches(&rbacv1.RoleBinding{}, handler.EnqueueRequestsFromMapFunc(mapFn), builder.WithPredicates(managed))
	b.Watches(&rbacv1.ClusterRoleBinding{}, handler.EnqueueRequestsFromMapFunc(mapFn), builder.WithPredicates(managed))
	b.Watches(&corev1.Namespace{}, handler.EnqueueRequestsFromMapFunc(nsMapFn), builder.WithPredicates(nsChanged))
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
