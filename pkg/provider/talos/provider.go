package talos

import (
	"context"
	"crypto/x509"
	"errors"
	"fmt"
	"slices"
	"time"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/types"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/builder"
	"sigs.k8s.io/controller-runtime/pkg/cache"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"

	"github.com/axolotlcloud/jita/api/v1alpha1"
	"github.com/axolotlcloud/jita/pkg/provider"
	"github.com/axolotlcloud/jita/pkg/provider/credential"
)

// Options configures the Talos AccessProvider.
type Options struct {
	// CASecret locates the kubernetes.io/tls Secret containing the signing CA.
	// Defaults to jita-system/jita-talos-ca.
	CASecret types.NamespacedName

	// CredentialNamespaces restricts which requester namespaces this provider
	// will create credential Secrets in. Empty allows any requester namespace
	// permitted by RBAC.
	CredentialNamespaces []string

	// CredentialCleanupNamespaces lists namespaces removed from
	// CredentialNamespaces that must remain in watch/orphan-cleanup scope until
	// drained.
	CredentialCleanupNamespaces []string

	// Clock overrides the wall clock (for tests). Defaults to time.Now.
	Clock func() time.Time
}

// Provider mints short-lived Ed25519 Talos client certificates for non-admin
// roles and delivers them as talosconfig Secrets via credential.SecretStore.
type Provider struct {
	Client    client.Client
	APIReader client.Reader

	CASecret types.NamespacedName
	Store    credential.SecretStore
	Clock    func() time.Time
}

var (
	_ provider.Provider             = (*Provider)(nil)
	_ provider.GrantConfigValidator = (*Provider)(nil)
	_ provider.CredentialProvider   = (*Provider)(nil)
	_ provider.CredentialPublisher  = (*Provider)(nil)
	_ provider.OrphanCleaner        = (*Provider)(nil)
	_ provider.CacheConfigurer      = (*Provider)(nil)
	_ provider.WatchRegistrar       = (*Provider)(nil)
)

// ValidateOptions checks that provider deployment options respect the
// jita-system CA storage boundary: the signing Secret is pinned to
// jita-system/jita-talos-ca and jita-system cannot be used as a credential
// delivery or cleanup namespace.
func ValidateOptions(opts Options) error {
	if opts.CASecret.Namespace != "" && opts.CASecret.Namespace != DefaultCASecretNamespace {
		return fmt.Errorf("talos CA secret namespace %q is not allowed: signing CA must remain in %q",
			opts.CASecret.Namespace, DefaultCASecretNamespace)
	}
	if opts.CASecret.Name != "" && opts.CASecret.Name != DefaultCASecretName {
		return fmt.Errorf("talos CA secret name %q is not allowed: signing CA is pinned to %s/%s",
			opts.CASecret.Name, DefaultCASecretNamespace, DefaultCASecretName)
	}
	for _, ns := range opts.CredentialNamespaces {
		if ns == DefaultCASecretNamespace {
			return fmt.Errorf("namespace %q cannot be in talos credential delivery namespaces: reserved for CA storage", DefaultCASecretNamespace)
		}
	}
	for _, ns := range opts.CredentialCleanupNamespaces {
		if ns == DefaultCASecretNamespace {
			return fmt.Errorf("namespace %q cannot be in talos credential cleanup namespaces: reserved for CA storage", DefaultCASecretNamespace)
		}
	}
	return nil
}

// New returns a Talos access provider configured with opts.
func New(opts Options) *Provider {
	caSecret := opts.CASecret
	if caSecret.Namespace == "" {
		caSecret.Namespace = DefaultCASecretNamespace
	}
	if caSecret.Name == "" {
		caSecret.Name = DefaultCASecretName
	}
	return &Provider{
		CASecret: caSecret,
		Store: credential.SecretStore{
			ProviderName:      ProviderName,
			Namespaces:        slices.Clone(opts.CredentialNamespaces),
			CleanupNamespaces: slices.Clone(opts.CredentialCleanupNamespaces),
		},
		Clock: opts.Clock,
	}
}

func (p *Provider) Name() string {
	return ProviderName
}

func (p *Provider) now() time.Time {
	if p.Clock != nil {
		return p.Clock().UTC()
	}
	return time.Now().UTC()
}

func (p *Provider) caSecret() types.NamespacedName {
	out := p.CASecret
	if out.Namespace == "" {
		out.Namespace = DefaultCASecretNamespace
	}
	if out.Name == "" {
		out.Name = DefaultCASecretName
	}
	return out
}

func (p *Provider) reader() client.Reader {
	if p.APIReader != nil {
		return p.APIReader
	}
	return p.Client
}

func (p *Provider) store() *credential.SecretStore {
	if p.Store.ProviderName == "" {
		p.Store.ProviderName = ProviderName
	}
	if p.Store.Client == nil {
		p.Store.Client = p.Client
	}
	if p.Store.APIReader == nil {
		p.Store.APIReader = p.APIReader
	}
	return &p.Store
}

func (p *Provider) validateDeliveryNamespace(ns string) error {
	if ns == DefaultCASecretNamespace || ns == p.caSecret().Namespace {
		return fmt.Errorf("requester namespace %q is forbidden for talos credential delivery: reserved for signing CA storage", ns)
	}
	return p.store().ValidateNamespace(ns)
}

// ValidateGrantConfig checks that grant's target mode, roles, and allowed
// endpoints are valid for the talos provider.
func (p *Provider) ValidateGrantConfig(_ context.Context, grant v1alpha1.CatalogGrant) error {
	switch grant.Target {
	case v1alpha1.TargetRequired, v1alpha1.TargetNone:
	default:
		return fmt.Errorf("grant %q has unknown target mode %q", grant.Name, grant.Target)
	}
	_, err := parseConfig(grant)
	return err
}

// Validate checks that req is valid for grant before and during activation.
func (p *Provider) Validate(_ context.Context, req *v1alpha1.AccessRequest, grant v1alpha1.CatalogGrant) error {
	cfg, err := parseConfig(grant)
	if err != nil {
		return fmt.Errorf("%w: %w", provider.ErrRejected, err)
	}
	if _, err := resolveEndpoints(grant, cfg, req.Spec.Target); err != nil {
		return fmt.Errorf("%w: %w", provider.ErrRejected, err)
	}
	if err := p.validateDeliveryNamespace(req.Spec.Requester.Namespace); err != nil {
		return fmt.Errorf("%w: %w", provider.ErrRejected, err)
	}
	return nil
}

// NewGrantRef returns the deterministic Secret name for req.
func (p *Provider) NewGrantRef(req *v1alpha1.AccessRequest, _ v1alpha1.CatalogGrant) string {
	return credential.SecretName(ProviderName, req.UID)
}

// CredentialRef declares where the talosconfig Secret will be delivered.
func (p *Provider) CredentialRef(req *v1alpha1.AccessRequest, _ v1alpha1.CatalogGrant) *v1alpha1.CredentialRef {
	return p.store().CredentialRef(req, CredentialKey, CredentialEnvVar)
}

// Grant mints an Ed25519 Talos client certificate expiring at gctx.ExpiresAt
// and stages the rendered talosconfig Secret in the requester's namespace
// without granting requester read RBAC yet. Read access is published in Publish
// only after PhaseGranted commits and passes a live recheck.
func (p *Provider) Grant(ctx context.Context, gctx provider.GrantContext) error {
	cfg, err := parseConfig(gctx.Grant)
	if err != nil {
		return fmt.Errorf("%w: %w", provider.ErrPermanent, err)
	}
	endpoints, err := resolveEndpoints(gctx.Grant, cfg, gctx.Request.Spec.Target)
	if err != nil {
		return fmt.Errorf("%w: %w", provider.ErrPermanent, err)
	}
	if gctx.ExpiresAt.IsZero() {
		return fmt.Errorf("%w: grant expiry is zero", provider.ErrPermanent)
	}
	if err := p.validateDeliveryNamespace(gctx.Requester.Namespace); err != nil {
		return fmt.Errorf("%w: %w", provider.ErrPermanent, err)
	}
	store := p.store()

	nodes := endpointNodes(endpoints)
	contextName := cfg.ContextName
	if contextName == "" {
		contextName = "jita-" + gctx.Grant.Name
	}

	// Idempotent retry: if the immutable Secret for this request was already
	// staged and matches the current grant, reuse it without minting a second
	// key pair. SecretStore.Stage still enforces expiry/config hash binding and
	// fails closed on drift.
	var existing corev1.Secret
	secKey := types.NamespacedName{
		Namespace: gctx.Requester.Namespace,
		Name:      credential.SecretName(ProviderName, gctx.Request.UID),
	}
	if err := p.reader().Get(ctx, secKey, &existing); err == nil {
		if !credential.OwnedBy(existing.Labels, gctx.Request, ProviderName) {
			return fmt.Errorf("%w: secret %s/%s already exists and is not owned by request %s/%s",
				provider.ErrPermanent, secKey.Namespace, secKey.Name, gctx.Request.Namespace, gctx.Request.Name)
		}
		if !matchesTalosConfig(existing.Data[CredentialKey], contextName, cfg, endpoints, nodes, gctx.ExpiresAt) {
			if delErr := store.Delete(ctx, gctx.Request); delErr != nil {
				return delErr
			}
			return fmt.Errorf("%w: existing talosconfig secret %s/%s does not match grant %q",
				provider.ErrPermanent, secKey.Namespace, secKey.Name, gctx.Grant.Name)
		}
		return store.Stage(ctx, gctx, map[string][]byte{CredentialKey: existing.Data[CredentialKey]})
	} else if !apierrors.IsNotFound(err) {
		return err
	}

	ca, err := p.loadCA(ctx)
	if err != nil {
		return err
	}

	now := p.now()
	cert, err := ca.MintClientCert(MintOptions{
		Roles:      cfg.Roles,
		CommonName: fmt.Sprintf("jita:%s:%s", gctx.Request.Namespace, gctx.Request.Name),
		NotBefore:  now.Add(-time.Minute),
		NotAfter:   gctx.ExpiresAt,
		Now:        now,
	})
	if err != nil {
		return fmt.Errorf("mint Talos client certificate: %w", err)
	}
	defer clear(cert.KeyPEM)

	serverCAPEM := ca.ServerCAPEM
	if len(cfg.serverCAPEM) > 0 {
		serverCAPEM = cfg.serverCAPEM
	}

	talosCfg, err := RenderTalosConfig(contextName, endpoints, nodes, serverCAPEM, cert.CertPEM, cert.KeyPEM)
	if err != nil {
		return fmt.Errorf("%w: %w", provider.ErrPermanent, err)
	}
	defer clear(talosCfg)

	return store.Stage(ctx, gctx, map[string][]byte{
		CredentialKey: talosCfg,
	})
}

// PreparePublish verifies the staged talosconfig Secret and creates its
// single-secret Role before the controller's final live authorization check,
// without creating the RoleBinding.
func (p *Provider) PreparePublish(ctx context.Context, gctx provider.GrantContext) error {
	if err := p.validateDeliveryNamespace(gctx.Requester.Namespace); err != nil {
		return fmt.Errorf("%w: %w", provider.ErrPermanent, err)
	}
	return p.store().PreparePublish(ctx, gctx, CredentialKey)
}

// Publish grants the requester read access to the staged talosconfig Secret
// by creating only the single-secret RoleBinding immediately after live
// authorization.
func (p *Provider) Publish(ctx context.Context, gctx provider.GrantContext) error {
	if err := p.validateDeliveryNamespace(gctx.Requester.Namespace); err != nil {
		return fmt.Errorf("%w: %w: %w", provider.ErrPreBind, provider.ErrPermanent, err)
	}
	return p.store().Publish(ctx, gctx)
}

// Unpublish idempotently removes the owned RoleBinding to withdraw unverified
// read access while preserving the staged Secret and Role for safe retry.
func (p *Provider) Unpublish(ctx context.Context, req *v1alpha1.AccessRequest) error {
	return p.store().Unpublish(ctx, req)
}

func (p *Provider) loadCA(ctx context.Context) (*CASigner, error) {
	r := p.reader()
	if r == nil {
		return nil, errors.New("kubernetes client is not configured")
	}
	caKey := p.caSecret()
	var sec corev1.Secret
	if err := r.Get(ctx, caKey, &sec); err != nil {
		if apierrors.IsForbidden(err) {
			return nil, fmt.Errorf("%w: cannot read Talos CA secret %s/%s: %w",
				provider.ErrPermanent, caKey.Namespace, caKey.Name, err)
		}
		return nil, fmt.Errorf("get Talos CA secret %s/%s: %w", caKey.Namespace, caKey.Name, err)
	}
	return ParseCASecret(&sec)
}

// Revoke removes the delivered credential Secret, Role, and RoleBinding.
// Deleting Kubernetes objects prevents future retrieval only; Talos apid checks
// certificate NotAfter during TLS handshakes, not per-RPC on already-open gRPC
// connections or streams. Emergency revocation requires removing the signing CA
// from machine.acceptedCAs on every node and terminating existing apid sessions.
func (p *Provider) Revoke(ctx context.Context, req *v1alpha1.AccessRequest, grantRef string) error {
	store := p.store()
	// Skip out-of-allowlist cleanup for requests that have no persisted
	// provisioning markers so denying a rejected Pending/Approved request in a
	// namespace without provider RBAC does not loop on Forbidden. Previously
	// provisioned requests (or namespaces in CleanupNamespaces) still invoke
	// Delete so narrowing the allowlist never strands active credentials.
	provisioned := grantRef != "" || req.Status.GrantRef != "" || req.Status.Credential != nil || req.Status.GrantedAt != nil
	if !provisioned && p.validateDeliveryNamespace(req.Spec.Requester.Namespace) != nil && !slices.Contains(store.CleanupNamespaces, req.Spec.Requester.Namespace) {
		return nil
	}
	return store.Delete(ctx, req)
}

// IsActive verifies that the credential Secret, Role, and RoleBinding are still
// intact and that the delivered talosconfig still matches the live catalog.
func (p *Provider) IsActive(ctx context.Context, gctx provider.GrantContext) (bool, error) {
	if err := p.validateDeliveryNamespace(gctx.Requester.Namespace); err != nil {
		return false, fmt.Errorf("%w: %w", provider.ErrGrantChanged, err)
	}
	active, err := p.store().IsActive(ctx, gctx, CredentialKey)
	if err != nil || !active {
		return active, err
	}

	cfg, err := parseConfig(gctx.Grant)
	if err != nil {
		return false, fmt.Errorf("%w: %w", provider.ErrGrantChanged, err)
	}
	endpoints, err := resolveEndpoints(gctx.Grant, cfg, gctx.Request.Spec.Target)
	if err != nil {
		return false, fmt.Errorf("%w: %w", provider.ErrGrantChanged, err)
	}
	nodes := endpointNodes(endpoints)
	contextName := cfg.ContextName
	if contextName == "" {
		contextName = "jita-" + gctx.Grant.Name
	}

	var sec corev1.Secret
	if err := p.reader().Get(ctx, types.NamespacedName{
		Namespace: gctx.Requester.Namespace,
		Name:      credential.SecretName(ProviderName, gctx.Request.UID),
	}, &sec); err != nil {
		if apierrors.IsNotFound(err) {
			return false, nil
		}
		return false, err
	}
	if !matchesTalosConfig(sec.Data[CredentialKey], contextName, cfg, endpoints, nodes, gctx.ExpiresAt) {
		return false, fmt.Errorf("%w: delivered talosconfig no longer matches grant %q",
			provider.ErrGrantChanged, gctx.Grant.Name)
	}
	return true, nil
}

func matchesTalosConfig(raw []byte, wantContext string, cfg GrantConfig, wantEndpoints, wantNodes []string, wantExpiresAt time.Time) bool {
	parsed, err := ParseTalosConfig(raw)
	if err != nil {
		return false
	}
	if parsed.ContextName != wantContext {
		return false
	}
	if !slices.Equal(parsed.Endpoints, wantEndpoints) || !slices.Equal(parsed.Nodes, wantNodes) {
		return false
	}
	if !slices.Equal(parsed.Cert.Subject.Organization, cfg.Roles) {
		return false
	}
	if !slices.Equal(parsed.Cert.ExtKeyUsage, []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}) {
		return false
	}
	if !wantExpiresAt.IsZero() && !parsed.Cert.NotAfter.Equal(wantExpiresAt.UTC().Truncate(time.Second)) {
		return false
	}
	return true
}

func (p *Provider) CleanupOrphans(ctx context.Context, request types.NamespacedName, keep types.UID) error {
	return p.store().CleanupOrphans(ctx, request, keep)
}

func (p *Provider) ConfigureCache(opts *cache.Options) {
	p.store().ConfigureCache(opts)
}

func (p *Provider) SetupWatch(b *builder.Builder, mgr ctrl.Manager, enqueue func(request types.NamespacedName) reconcile.Request) error {
	if p.Client == nil {
		p.Client = mgr.GetClient()
	}
	if p.APIReader == nil {
		p.APIReader = mgr.GetAPIReader()
	}
	return p.store().SetupWatch(b, mgr, enqueue)
}
