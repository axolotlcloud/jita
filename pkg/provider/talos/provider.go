package talos

import (
	"context"
	"crypto/x509"
	"errors"
	"fmt"
	"maps"
	"path/filepath"
	"slices"
	"time"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/rest"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/builder"
	"sigs.k8s.io/controller-runtime/pkg/cache"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/handler"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"

	"github.com/axolotlcloud/jita/api/v1alpha1"
	"github.com/axolotlcloud/jita/internal/catalog"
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

	// UpgradeNamespace scopes the TalosUpgrade informer cache to the jita
	// request namespace (matching the controller's namespaced RBAC).
	UpgradeNamespace string

	// EtcdSnapshotDir is the operator-configured directory where the Tier 2
	// controller stores etcd snapshots. When empty, EtcdSnapshot requests fail
	// closed.
	EtcdSnapshotDir string

	// OnRevokeUpgrade is called when an AccessRequest authorizing a
	// non-terminal TalosUpgrade is revoked, released, or expires so an
	// in-flight execution for that exact (upgradeUID, accessRequestUID) binding
	// can be cancelled immediately without cancelling another AccessRequest's
	// authorized run.
	OnRevokeUpgrade func(upgradeUID, accessRequestUID types.UID)

	// OnCancelActiveUpgrade is an optional narrower hook invoked when the
	// target TalosUpgrade is already missing or replaced by a different UID.
	// It aborts any in-flight RPC for the exact pair without creating a
	// cancellation tombstone. When nil, OnRevokeUpgrade is used as fallback.
	OnCancelActiveUpgrade func(upgradeUID, accessRequestUID types.UID)

	// Clock overrides the wall clock (for tests). Defaults to time.Now.
	Clock func() time.Time
}

// Provider mints short-lived Ed25519 Talos client certificates
// (mode "cert") and authorizes bounded in-cluster TalosUpgrade objects (mode
// "controller").
type Provider struct {
	Client          client.Client
	APIReader       client.Reader
	APIServerConfig *rest.Config

	CASecret              types.NamespacedName
	Store                 credential.SecretStore
	UpgradeNamespace      string
	EtcdSnapshotDir       string
	OnRevokeUpgrade       func(upgradeUID, accessRequestUID types.UID)
	OnCancelActiveUpgrade func(upgradeUID, accessRequestUID types.UID)
	Clock                 func() time.Time
}

var (
	_ provider.Provider             = (*Provider)(nil)
	_ provider.GrantConfigValidator = (*Provider)(nil)
	_ provider.AutoApproveValidator = (*Provider)(nil)
	_ provider.CredentialProvider   = (*Provider)(nil)
	_ provider.BreakGlassProvider   = (*Provider)(nil)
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
	if opts.EtcdSnapshotDir != "" && !filepath.IsAbs(opts.EtcdSnapshotDir) {
		return fmt.Errorf("talos etcd snapshot directory %q must be an absolute path", opts.EtcdSnapshotDir)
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
		UpgradeNamespace:      opts.UpgradeNamespace,
		EtcdSnapshotDir:       opts.EtcdSnapshotDir,
		OnRevokeUpgrade:       opts.OnRevokeUpgrade,
		OnCancelActiveUpgrade: opts.OnCancelActiveUpgrade,
		Clock:                 opts.Clock,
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
func (p *Provider) Validate(ctx context.Context, req *v1alpha1.AccessRequest, grant v1alpha1.CatalogGrant) error {
	cfg, err := parseConfig(grant)
	if err != nil {
		return fmt.Errorf("%w: %w", provider.ErrRejected, err)
	}
	if !cfg.BreakGlass && req.Status.IsBreakGlass() {
		return fmt.Errorf("%w: grant is no longer marked BREAK-GLASS", provider.ErrRejected)
	}
	if cfg.EffectiveMode() == ModeController {
		return p.validateControllerRequest(ctx, req, cfg)
	}
	if cfg.BreakGlass {
		plan, err := resolveBreakGlass(req, grant, cfg)
		if err != nil {
			return fmt.Errorf("%w: %w", provider.ErrRejected, err)
		}
		if len(req.Status.Approvals) > 0 {
			if err := plan.validateApprovals(req, p.now()); err != nil {
				return fmt.Errorf("%w: %w", provider.ErrRejected, err)
			}
		}
	} else if _, err := resolveEndpoints(grant, cfg, req.Spec.Target); err != nil {
		return fmt.Errorf("%w: %w", provider.ErrRejected, err)
	}
	if err := p.validateDeliveryNamespace(req.Spec.Requester.Namespace); err != nil {
		return fmt.Errorf("%w: %w", provider.ErrRejected, err)
	}
	return nil
}

func (p *Provider) validateControllerRequest(ctx context.Context, req *v1alpha1.AccessRequest, cfg GrantConfig) error {
	name, uid, err := ParseControllerTarget(req.Spec.Target)
	if err != nil {
		return fmt.Errorf("%w: %w", provider.ErrRejected, err)
	}
	if p.reader() == nil {
		return errors.New("kubernetes client is not configured")
	}
	var tu v1alpha1.TalosUpgrade
	key := types.NamespacedName{Namespace: req.Namespace, Name: name}
	if err := p.reader().Get(ctx, key, &tu); err != nil {
		if apierrors.IsNotFound(err) {
			return fmt.Errorf("%w: TalosUpgrade %s/%s not found", provider.ErrRejected, key.Namespace, key.Name)
		}
		return err
	}
	if tu.UID != uid {
		return fmt.Errorf("%w: TalosUpgrade %s/%s UID %q does not match target UID %q",
			provider.ErrRejected, tu.Namespace, tu.Name, tu.UID, uid)
	}
	if err := ValidateUpgradeBinding(&tu, req, cfg, p.EtcdSnapshotDir); err != nil {
		return fmt.Errorf("%w: %w", provider.ErrRejected, err)
	}
	// Granted operations check evidence at the mutating boundary, not during
	// live-grant polling, when a dispatched node may be rebooting an apiserver.
	if RequiresEvidence(tu.Spec.Operation) && req.Status.Phase != v1alpha1.PhaseGranted &&
		(len(req.Status.Approvals) > 0 || req.Status.Phase == v1alpha1.PhaseApproved) {
		if err := p.VerifyEvidenceApproval(ctx, &tu, req); err != nil {
			return err
		}
	}
	if tu.Spec.Operation == v1alpha1.TalosOperationClearFence {
		if err := p.validateClearFenceTarget(ctx, &tu, provider.ErrRejected); err != nil {
			return err
		}
	}
	if tu.Spec.Operation == v1alpha1.TalosOperationRollback {
		if err := p.validateRollbackTarget(ctx, &tu, cfg, provider.ErrRejected); err != nil {
			return err
		}
	}
	return nil
}

func (p *Provider) validateRollbackTarget(ctx context.Context, tu *v1alpha1.TalosUpgrade, cfg GrantConfig, sentinel error) error {
	if tu.Status.Phase == v1alpha1.TalosUpgradePhaseSucceeded {
		return nil
	}
	if tu.Spec.Rollback == nil || tu.Spec.Rollback.TargetUpgrade == "" {
		return fmt.Errorf("%w: Rollback requires spec.rollback.targetUpgrade", sentinel)
	}
	var target v1alpha1.TalosUpgrade
	targetKey := types.NamespacedName{Namespace: tu.Namespace, Name: tu.Spec.Rollback.TargetUpgrade}
	if err := p.reader().Get(ctx, targetKey, &target); err != nil {
		if apierrors.IsNotFound(err) {
			return fmt.Errorf("%w: Rollback target TalosUpgrade %s/%s not found", sentinel, targetKey.Namespace, targetKey.Name)
		}
		return err
	}
	if _, err := ValidateRollbackTarget(tu, &target, cfg); err != nil {
		return fmt.Errorf("%w: %w", sentinel, err)
	}
	var lineageCM corev1.ConfigMap
	var lineagePtr *corev1.ConfigMap
	if err := p.reader().Get(ctx, BootLineageKey(), &lineageCM); err == nil {
		lineagePtr = &lineageCM
	} else if !apierrors.IsNotFound(err) {
		return err
	}
	if err := ValidateRollbackBootLineage(tu, &target, lineagePtr); err != nil {
		return fmt.Errorf("%w: %w", sentinel, err)
	}
	return nil
}

func (p *Provider) validateClearFenceTarget(ctx context.Context, tu *v1alpha1.TalosUpgrade, sentinel error) error {
	if tu.Status.Phase == v1alpha1.TalosUpgradePhaseSucceeded {
		return nil
	}
	if tu.Spec.ClearFence == nil || tu.Spec.ClearFence.TargetUpgrade == "" {
		return fmt.Errorf("%w: ClearFence requires spec.clearFence.targetUpgrade", sentinel)
	}
	var target v1alpha1.TalosUpgrade
	targetKey := types.NamespacedName{Namespace: tu.Namespace, Name: tu.Spec.ClearFence.TargetUpgrade}
	if err := p.reader().Get(ctx, targetKey, &target); err != nil {
		if apierrors.IsNotFound(err) {
			return fmt.Errorf("%w: ClearFence target TalosUpgrade %s/%s not found", sentinel, targetKey.Namespace, targetKey.Name)
		}
		return err
	}
	if tu.Status.ClearFence != nil && target.UID != tu.Status.ClearFence.TargetUpgradeUID {
		return fmt.Errorf("%w: ClearFence target TalosUpgrade %s/%s UID %q does not match gathered evidence UID %q",
			sentinel, target.Namespace, target.Name, target.UID, tu.Status.ClearFence.TargetUpgradeUID)
	}
	if target.Status.FenceCleared != nil && target.Status.FenceCleared.ClearedByUID == tu.UID {
		return nil
	}
	if !HasActiveFence(&target) {
		return fmt.Errorf("%w: ClearFence target TalosUpgrade %s/%s does not hold an active dispatch fence",
			sentinel, target.Namespace, target.Name)
	}
	if !IsFenceTargetEligible(&target) {
		return fmt.Errorf("%w: ClearFence target TalosUpgrade %s/%s must be terminal (Failed or Cancelled) or deleting before clearing its fence (current phase: %q)",
			sentinel, target.Namespace, target.Name, target.Status.Phase)
	}
	return nil
}

// ValidateUpgradeBinding checks that tu is validly bound to req (including
// exact "<name>@<uid>" identity) and satisfies all static guardrails of cfg.
func ValidateUpgradeBinding(tu *v1alpha1.TalosUpgrade, req *v1alpha1.AccessRequest, cfg GrantConfig, etcdSnapshotDir string) error {
	targetName, targetUID, err := ParseControllerTarget(req.Spec.Target)
	if err != nil {
		return err
	}
	if tu.Namespace != req.Namespace || tu.Name != targetName {
		return fmt.Errorf("TalosUpgrade %s/%s does not match target %s/%s",
			tu.Namespace, tu.Name, req.Namespace, targetName)
	}
	if tu.UID == "" || tu.UID != targetUID {
		return fmt.Errorf("TalosUpgrade %s/%s UID %q does not match target UID %q",
			tu.Namespace, tu.Name, tu.UID, targetUID)
	}
	if !tu.CreationTimestamp.IsZero() && !req.CreationTimestamp.IsZero() && tu.CreationTimestamp.After(req.CreationTimestamp.Time) {
		return fmt.Errorf("TalosUpgrade %s/%s was created after AccessRequest %s/%s",
			tu.Namespace, tu.Name, req.Namespace, req.Name)
	}
	if !tu.DeletionTimestamp.IsZero() {
		return fmt.Errorf("TalosUpgrade %s/%s is being deleted", tu.Namespace, tu.Name)
	}
	if tu.Spec.Requester != req.Spec.Requester {
		return fmt.Errorf("TalosUpgrade %s/%s belongs to requester %s/%s, not %s/%s",
			tu.Namespace, tu.Name,
			tu.Spec.Requester.Namespace, tu.Spec.Requester.Name,
			req.Spec.Requester.Namespace, req.Spec.Requester.Name)
	}
	if tu.Spec.RequesterUID == "" || req.Spec.RequesterUID == "" || tu.Spec.RequesterUID != req.Spec.RequesterUID {
		return fmt.Errorf("TalosUpgrade %s/%s requesterUID does not match AccessRequest requesterUID", tu.Namespace, tu.Name)
	}
	if tu.Status.AccessRequestUID != "" && tu.Status.AccessRequestUID != req.UID {
		return fmt.Errorf("TalosUpgrade %s/%s is already bound to another AccessRequest (%s)",
			tu.Namespace, tu.Name, tu.Status.AccessRequestName)
	}
	if tu.Status.AccessRequestUID == "" && tu.Status.Phase != "" && tu.Status.Phase != v1alpha1.TalosUpgradePhaseWaitingForApproval {
		return fmt.Errorf("TalosUpgrade %s/%s is already in phase %q", tu.Namespace, tu.Name, tu.Status.Phase)
	}
	if err := ValidateUpgradeAgainstConfig(tu, cfg, etcdSnapshotDir); err != nil {
		return err
	}
	// ConfigPatch is preview-only: a pending request may exist so the
	// controller can publish a preview, but nothing may approve or authorize it.
	if tu.Spec.Operation == v1alpha1.TalosOperationConfigPatch {
		if len(req.Status.Approvals) > 0 || tu.Status.AccessRequestUID != "" || tu.Status.ApprovedPlanDigest != "" {
			return ErrConfigPatchPreviewOnly
		}
		return nil
	}
	// A newly requested ClearFence or Rollback enters Pending before the
	// upgrade controller has gathered read-only evidence into status. Allow
	// initial pre-approval validation without a plan digest, while still
	// requiring full evidence and planDigest binding as soon as any approval
	// or authorization exists.
	if tu.Spec.Operation == v1alpha1.TalosOperationClearFence &&
		tu.Status.ClearFence == nil &&
		len(req.Status.Approvals) == 0 &&
		tu.Status.AccessRequestUID == "" {
		return nil
	}
	if tu.Spec.Operation == v1alpha1.TalosOperationRollback &&
		tu.Status.Rollback == nil &&
		len(req.Status.Approvals) == 0 &&
		tu.Status.AccessRequestUID == "" {
		return nil
	}
	plan, err := ComputeUpgradePlan(tu, cfg)
	if err != nil {
		return err
	}
	approvalDigest := plan.Digest
	if RequiresEvidence(tu.Spec.Operation) && req.Status.Plan != nil {
		approvalDigest = req.Status.Plan.Digest
	}
	for _, ap := range req.Status.Approvals {
		if ap.PlanDigest == "" {
			return errors.New("recorded approval is missing resolved TalosUpgrade planDigest; request fresh approval")
		}
		if ap.PlanDigest != approvalDigest {
			return fmt.Errorf("resolved TalosUpgrade plan changed since approval (%s != %s); request fresh approval",
				approvalDigest, ap.PlanDigest)
		}
	}
	if tu.Status.AccessRequestUID != "" && tu.Status.AccessRequestUID == req.UID {
		if tu.Status.ApprovedPlanDigest == "" || tu.Status.ApprovedPlanDigest != plan.Digest {
			return fmt.Errorf("resolved TalosUpgrade plan drifted from authorized plan (%s != %s); request fresh approval",
				plan.Digest, tu.Status.ApprovedPlanDigest)
		}
		if len(tu.Status.ApprovedEndpoints) == 0 || !maps.Equal(tu.Status.ApprovedEndpoints, plan.Endpoints) {
			return errors.New("resolved TalosUpgrade endpoints drifted from authorized endpoints; request fresh approval")
		}
		if len(tu.Status.ApprovedEtcdEndpoints) == 0 || !slices.Equal(tu.Status.ApprovedEtcdEndpoints, plan.EtcdEndpoints) {
			return errors.New("resolved TalosUpgrade etcd endpoints drifted from authorized endpoints; request fresh approval")
		}
	}
	return nil
}

// NewGrantRef returns the deterministic grant reference for req: a Secret name
// for mode "cert" or "talosupgrade/<ns>/<name>@<uid>" for mode "controller".
func (p *Provider) NewGrantRef(req *v1alpha1.AccessRequest, grant v1alpha1.CatalogGrant) string {
	if cfg, err := parseConfig(grant); err == nil && cfg.EffectiveMode() == ModeController {
		if name, uid, pErr := ParseControllerTarget(req.Spec.Target); pErr == nil {
			return ControllerGrantRef(req.Namespace, name, uid)
		}
		return ControllerGrantRefPrefix + req.Namespace + "/" + req.Spec.Target
	}
	return credential.SecretName(ProviderName, req.UID)
}

// CredentialRef declares where the talosconfig Secret will be delivered for
// mode "cert". For mode "controller" it returns nil so no Secret or RoleBinding
// is staged or published to the requester.
func (p *Provider) CredentialRef(req *v1alpha1.AccessRequest, grant v1alpha1.CatalogGrant) *v1alpha1.CredentialRef {
	if cfg, err := parseConfig(grant); err == nil && cfg.EffectiveMode() == ModeController {
		return nil
	}
	return p.store().CredentialRef(req, CredentialKey, CredentialEnvVar)
}

// Grant provisions the grant:
//   - mode "cert": mints an Ed25519 client certificate and stages the
//     talosconfig Secret without read RBAC (published in Publish).
//   - mode "controller": binds and authorizes the target TalosUpgrade object
//     in status without creating any Secret or RoleBinding.
func (p *Provider) Grant(ctx context.Context, gctx provider.GrantContext) error {
	automatic := slices.ContainsFunc(gctx.Request.Status.Approvals, catalog.IsAutoApproval)
	parse := parseConfig
	if automatic {
		parse = autoApproveConfig
	}
	cfg, err := parse(gctx.Grant)
	if err != nil {
		return fmt.Errorf("%w: %w", provider.ErrPermanent, err)
	}
	if gctx.ExpiresAt.IsZero() {
		return fmt.Errorf("%w: grant expiry is zero", provider.ErrPermanent)
	}
	if !cfg.BreakGlass && gctx.Request.Status.IsBreakGlass() {
		return fmt.Errorf("%w: grant is no longer marked BREAK-GLASS", provider.ErrPermanent)
	}
	if cfg.EffectiveMode() == ModeController {
		return p.grantController(ctx, gctx, cfg)
	}
	var endpoints []string
	var breakGlassDuration time.Duration
	if cfg.BreakGlass {
		plan, err := resolveBreakGlass(gctx.Request, gctx.Grant, cfg)
		if err != nil {
			return fmt.Errorf("%w: %w", provider.ErrPermanent, err)
		}
		if err := plan.validateApprovals(gctx.Request, p.now()); err != nil {
			return fmt.Errorf("%w: %w", provider.ErrPermanent, err)
		}
		breakGlassDuration = plan.Duration
		endpoints = plan.Endpoints
		if err := validateBreakGlassExpiry(gctx, breakGlassDuration, p.now()); err != nil {
			return err
		}
	} else {
		endpoints, err = resolveEndpoints(gctx.Grant, cfg, gctx.Request.Spec.Target)
		if err != nil {
			return fmt.Errorf("%w: %w", provider.ErrPermanent, err)
		}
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
	if automatic {
		if err := p.verifyReaderRBAC(ctx, gctx.Grant, cfg, ca); err != nil {
			return fmt.Errorf("%w: cannot verify reader authorization with the credential signing CA: %w", provider.ErrPermanent, err)
		}
	}

	now := p.now()
	notBefore := now.Add(-time.Minute)
	if cfg.BreakGlass {
		if err := validateBreakGlassExpiry(gctx, breakGlassDuration, now); err != nil {
			return err
		}
		notBefore = now
	}
	cert, err := ca.MintClientCert(MintOptions{
		Roles:      cfg.Roles,
		CommonName: fmt.Sprintf("jita:%s:%s", gctx.Request.Namespace, gctx.Request.Name),
		NotBefore:  notBefore,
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

func validateBreakGlassExpiry(gctx provider.GrantContext, duration time.Duration, now time.Time) error {
	start := gctx.Request.Status.GrantedAt
	if start == nil || !gctx.ExpiresAt.After(now) ||
		gctx.ExpiresAt.After(start.Add(duration)) || gctx.ExpiresAt.After(now.Add(duration)) {
		return fmt.Errorf("%w: BREAK-GLASS expiry must be within the original request duration", provider.ErrPermanent)
	}
	return nil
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

// LoadCASigner reads and validates the pinned signing CA Secret.
func LoadCASigner(ctx context.Context, r client.Reader, caKey types.NamespacedName) (*CASigner, error) {
	if r == nil {
		return nil, errors.New("kubernetes client is not configured")
	}
	if caKey.Namespace == "" {
		caKey.Namespace = DefaultCASecretNamespace
	}
	if caKey.Name == "" {
		caKey.Name = DefaultCASecretName
	}
	var sec corev1.Secret
	if err := r.Get(ctx, caKey, &sec); err != nil {
		if apierrors.IsForbidden(err) {
			return nil, fmt.Errorf("%w: cannot read Talos CA secret %s/%s: %w",
				provider.ErrPermanent, caKey.Namespace, caKey.Name, err)
		}
		return nil, fmt.Errorf("get Talos CA secret %s/%s: %w", caKey.Namespace, caKey.Name, err)
	}
	defer clear(sec.Data[corev1.TLSPrivateKeyKey])
	return ParseCASecret(&sec)
}

func (p *Provider) loadCA(ctx context.Context) (*CASigner, error) {
	return LoadCASigner(ctx, p.reader(), p.caSecret())
}

func (p *Provider) grantController(ctx context.Context, gctx provider.GrantContext, cfg GrantConfig) error {
	if p.Client == nil {
		return errors.New("kubernetes client is not configured")
	}
	name, uid, err := ParseControllerTarget(gctx.Request.Spec.Target)
	if err != nil {
		return fmt.Errorf("%w: %w", provider.ErrPermanent, err)
	}
	var tu v1alpha1.TalosUpgrade
	key := types.NamespacedName{Namespace: gctx.Request.Namespace, Name: name}
	if err := p.reader().Get(ctx, key, &tu); err != nil {
		if apierrors.IsNotFound(err) {
			return fmt.Errorf("%w: TalosUpgrade %s/%s not found", provider.ErrPermanent, key.Namespace, key.Name)
		}
		return err
	}
	if tu.UID != uid {
		return fmt.Errorf("%w: TalosUpgrade %s/%s UID %q does not match target UID %q",
			provider.ErrPermanent, tu.Namespace, tu.Name, tu.UID, uid)
	}
	if tu.Spec.Operation == v1alpha1.TalosOperationConfigPatch || cfg.Operation == v1alpha1.TalosOperationConfigPatch {
		return fmt.Errorf("%w: %w", provider.ErrPermanent, ErrConfigPatchPreviewOnly)
	}
	if err := ValidateUpgradeBinding(&tu, gctx.Request, cfg, p.EtcdSnapshotDir); err != nil {
		return fmt.Errorf("%w: %w", provider.ErrPermanent, err)
	}
	if RequiresEvidence(tu.Spec.Operation) {
		if err := p.VerifyEvidenceApproval(ctx, &tu, gctx.Request); err != nil {
			if errors.Is(err, provider.ErrRejected) {
				return fmt.Errorf("%w: %w", provider.ErrPermanent, err)
			}
			return err
		}
	}
	if tu.Spec.Operation == v1alpha1.TalosOperationClearFence {
		if err := p.validateClearFenceTarget(ctx, &tu, provider.ErrPermanent); err != nil {
			return err
		}
	}
	if tu.Spec.Operation == v1alpha1.TalosOperationRollback {
		if err := p.validateRollbackTarget(ctx, &tu, cfg, provider.ErrPermanent); err != nil {
			return err
		}
	}
	plan, err := ComputeUpgradePlan(&tu, cfg)
	if err != nil {
		return fmt.Errorf("%w: %w", provider.ErrPermanent, err)
	}
	// Idempotent retry: already bound to this exact AccessRequest.
	if tu.Status.AccessRequestUID == gctx.Request.UID && tu.Status.Phase != "" {
		return nil
	}
	// Monotonic transition guard: only authorize from "" or WaitingForApproval.
	if tu.Status.Phase != "" && tu.Status.Phase != v1alpha1.TalosUpgradePhaseWaitingForApproval {
		return fmt.Errorf("%w: TalosUpgrade %s/%s cannot be authorized from phase %q",
			provider.ErrPermanent, tu.Namespace, tu.Name, tu.Status.Phase)
	}

	now := metav1.NewTime(p.now())
	expiresAt := metav1.NewTime(gctx.ExpiresAt.UTC())
	tu.Status.Phase = v1alpha1.TalosUpgradePhaseAuthorized
	tu.Status.AccessRequestName = gctx.Request.Name
	tu.Status.AccessRequestUID = gctx.Request.UID
	tu.Status.Grant = gctx.Grant.Name
	tu.Status.ApprovedPlanDigest = plan.Digest
	tu.Status.ApprovedEndpoints = plan.Endpoints
	tu.Status.ApprovedEtcdEndpoints = plan.EtcdEndpoints
	tu.Status.AuthorizedAt = &now
	tu.Status.ExpiresAt = &expiresAt
	tu.Status.Message = fmt.Sprintf("authorized by AccessRequest %s/%s until %s",
		gctx.Request.Namespace, gctx.Request.Name, gctx.ExpiresAt.UTC().Format(time.RFC3339))
	meta.SetStatusCondition(&tu.Status.Conditions, metav1.Condition{
		Type:               v1alpha1.ConditionTalosUpgradeAuthorized,
		Status:             metav1.ConditionTrue,
		ObservedGeneration: tu.Generation,
		Reason:             "Approved",
		Message:            tu.Status.Message,
	})
	if err := p.Client.Status().Update(ctx, &tu); err != nil {
		return err
	}
	return nil
}

func (p *Provider) cancelActiveOnly(upgradeUID, accessRequestUID types.UID) {
	if upgradeUID == "" || accessRequestUID == "" {
		return
	}
	if p.OnCancelActiveUpgrade != nil {
		p.OnCancelActiveUpgrade(upgradeUID, accessRequestUID)
	}
}

func (p *Provider) revokeController(ctx context.Context, req *v1alpha1.AccessRequest, ns, name string, uid types.UID) error {
	if p.Client == nil {
		return nil
	}
	var tu v1alpha1.TalosUpgrade
	if err := p.reader().Get(ctx, types.NamespacedName{Namespace: ns, Name: name}, &tu); err != nil {
		if apierrors.IsNotFound(err) {
			p.cancelActiveOnly(uid, req.UID)
			return nil
		}
		return err
	}
	// Do not touch or cancel a TalosUpgrade bound to a different AccessRequest
	// (for example when a competing AccessRequest rolls back).
	if tu.UID != uid {
		p.cancelActiveOnly(uid, req.UID)
		return nil
	}
	if tu.Status.AccessRequestUID != req.UID {
		return nil
	}
	// A NodeMaintenance or ClearFence run owns its terminal outcome:
	// revocation cancels its in-flight work, and the serialized reconciler
	// (which watches AccessRequests) writes the result once that work has
	// stopped. A NodeMaintenance's cordon or fence isn't hidden by Cancelled,
	// and a ClearFence that already cleared its target records that, with the
	// recovery it leaves, instead of being overwritten mid-write.
	// Natural expiry while an ambiguous dispatch is awaiting read-only resume
	// verification defers the cutoff decision to the reconciler, matching
	// standalone per-node operations. Explicit revocation, release, or deletion
	// still cancels immediately.
	if tu.Spec.Operation == v1alpha1.TalosOperationNodeMaintenance || tu.Spec.Operation == v1alpha1.TalosOperationClearFence {
		if isNaturalExpiryRevoke(ctx, req) && DefersNaturalExpiry(&tu) {
			return nil
		}
		if p.OnRevokeUpgrade != nil && req.UID != "" {
			p.OnRevokeUpgrade(tu.UID, req.UID)
		}
		return nil
	}
	if tu.Status.Phase.IsTerminal() {
		return nil
	}

	now := metav1.NewTime(p.now())
	// If all durable child work already succeeded (for example the parent
	// terminal status write failed transiently before authorization ended),
	// finalize as Succeeded rather than misreporting completed work as Cancelled.
	if HasDurableSuccess(&tu) {
		tu.Status.Phase = v1alpha1.TalosUpgradePhaseSucceeded
		tu.Status.CompletedAt = &now
		tu.Status.CurrentNode = ""
		if tu.Status.Message == "" && len(tu.Status.Nodes) > 0 {
			tu.Status.Message = tu.Status.Nodes[len(tu.Status.Nodes)-1].Message
		}
		meta.SetStatusCondition(&tu.Status.Conditions, metav1.Condition{
			Type:               v1alpha1.ConditionTalosUpgradeComplete,
			Status:             metav1.ConditionTrue,
			ObservedGeneration: tu.Generation,
			Reason:             string(v1alpha1.TalosUpgradePhaseSucceeded),
			Message:            tu.Status.Message,
		})
		if err := p.Client.Status().Update(ctx, &tu); err != nil && !apierrors.IsNotFound(err) {
			return err
		}
		p.cancelActiveOnly(tu.UID, req.UID)
		return nil
	}

	// Natural expiry while a per-node operation is awaiting read-only resume
	// verification defers the terminal outcome to the TalosUpgrade reconciler,
	// which owns comparing waitDeadline against grant expiry. Explicit
	// revocation, release, or deletion still cancels immediately below.
	if isNaturalExpiryRevoke(ctx, req) && DefersNaturalExpiry(&tu) {
		return nil
	}

	if p.OnRevokeUpgrade != nil && req.UID != "" {
		p.OnRevokeUpgrade(tu.UID, req.UID)
	}

	tu.Status.Phase = v1alpha1.TalosUpgradePhaseCancelled
	tu.Status.CompletedAt = &now
	tu.Status.CurrentNode = ""
	tu.Status.Message = fmt.Sprintf("authorization from AccessRequest %s/%s ended", req.Namespace, req.Name)
	for i := range tu.Status.Nodes {
		if tu.Status.Nodes[i].Phase == v1alpha1.TalosNodePhasePending {
			tu.Status.Nodes[i].Phase = v1alpha1.TalosNodePhaseSkipped
			tu.Status.Nodes[i].Message = "skipped: authorization ended"
		}
	}
	meta.SetStatusCondition(&tu.Status.Conditions, metav1.Condition{
		Type:               v1alpha1.ConditionTalosUpgradeAuthorized,
		Status:             metav1.ConditionFalse,
		ObservedGeneration: tu.Generation,
		Reason:             "AccessEnded",
		Message:            tu.Status.Message,
	})
	meta.SetStatusCondition(&tu.Status.Conditions, metav1.Condition{
		Type:               v1alpha1.ConditionTalosUpgradeComplete,
		Status:             metav1.ConditionFalse,
		ObservedGeneration: tu.Generation,
		Reason:             "Cancelled",
		Message:            tu.Status.Message,
	})
	if err := p.Client.Status().Update(ctx, &tu); err != nil && !apierrors.IsNotFound(err) {
		return err
	}
	return nil
}

func isNaturalExpiryRevoke(ctx context.Context, req *v1alpha1.AccessRequest) bool {
	if phase, ok := provider.RevokePhase(ctx); ok {
		return phase == v1alpha1.PhaseExpired
	}
	return req != nil && req.Status.Phase == v1alpha1.PhaseExpired
}

func (p *Provider) isActiveController(ctx context.Context, gctx provider.GrantContext, cfg GrantConfig) (bool, error) {
	name, uid, err := ParseControllerTarget(gctx.Request.Spec.Target)
	if err != nil {
		return false, nil
	}
	if gctx.GrantRef != ControllerGrantRef(gctx.Request.Namespace, name, uid) {
		return false, fmt.Errorf("%w: grantRef %q does not match target %s/%s@%s",
			provider.ErrGrantChanged, gctx.GrantRef, gctx.Request.Namespace, name, uid)
	}
	var tu v1alpha1.TalosUpgrade
	key := types.NamespacedName{Namespace: gctx.Request.Namespace, Name: name}
	if err := p.reader().Get(ctx, key, &tu); err != nil {
		if apierrors.IsNotFound(err) {
			return false, nil
		}
		return false, err
	}
	if tu.UID != uid || tu.Status.AccessRequestUID != gctx.Request.UID {
		return false, nil
	}
	if err := ValidateUpgradeBinding(&tu, gctx.Request, cfg, p.EtcdSnapshotDir); err != nil {
		return false, fmt.Errorf("%w: %w", provider.ErrGrantChanged, err)
	}
	if tu.Spec.Operation == v1alpha1.TalosOperationRollback {
		if err := p.validateRollbackTarget(ctx, &tu, cfg, provider.ErrGrantChanged); err != nil {
			return false, err
		}
	}
	return true, nil
}

// Revoke removes the delivered credential Secret, Role, and RoleBinding for
// mode "cert", or cancels an authorized non-terminal TalosUpgrade for mode
// "controller".
//
// For mode "cert", deleting Kubernetes objects prevents future retrieval only;
// Talos apid checks certificate NotAfter during TLS handshakes, not per-RPC on
// already-open gRPC connections or streams. Emergency revocation requires
// removing the signing CA from machine.acceptedCAs on every node and
// terminating existing apid sessions.
func (p *Provider) Revoke(ctx context.Context, req *v1alpha1.AccessRequest, grantRef string) error {
	ref := grantRef
	if ref == "" {
		ref = req.Status.GrantRef
	}
	if ns, name, uid, ok := ParseControllerGrantRef(ref); ok {
		return p.revokeController(ctx, req, ns, name, uid)
	}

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

// IsActive verifies that the grant is still intact and matches the live catalog.
func (p *Provider) IsActive(ctx context.Context, gctx provider.GrantContext) (bool, error) {
	cfg, err := parseConfig(gctx.Grant)
	if err != nil {
		return false, fmt.Errorf("%w: %w", provider.ErrGrantChanged, err)
	}
	if cfg.EffectiveMode() == ModeController {
		return p.isActiveController(ctx, gctx, cfg)
	}
	if err := p.validateDeliveryNamespace(gctx.Requester.Namespace); err != nil {
		return false, fmt.Errorf("%w: %w", provider.ErrGrantChanged, err)
	}
	active, err := p.store().IsActive(ctx, gctx, CredentialKey)
	if err != nil || !active {
		return active, err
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
	if opts.ByObject == nil {
		opts.ByObject = make(map[client.Object]cache.ByObject)
	}
	if p.UpgradeNamespace != "" {
		opts.ByObject[&v1alpha1.TalosUpgrade{}] = cache.ByObject{
			Namespaces: map[string]cache.Config{
				p.UpgradeNamespace: {},
			},
		}
		return
	}
	for obj, cfg := range opts.ByObject {
		if _, ok := obj.(*v1alpha1.AccessRequest); ok && len(cfg.Namespaces) > 0 {
			ns := make(map[string]cache.Config, len(cfg.Namespaces))
			for k, v := range cfg.Namespaces {
				ns[k] = v
			}
			opts.ByObject[&v1alpha1.TalosUpgrade{}] = cache.ByObject{Namespaces: ns}
			return
		}
	}
}

func (p *Provider) SetupWatch(b *builder.Builder, mgr ctrl.Manager, enqueue func(request types.NamespacedName) reconcile.Request) error {
	if p.Client == nil {
		p.Client = mgr.GetClient()
	}
	if p.APIReader == nil {
		p.APIReader = mgr.GetAPIReader()
	}
	p.APIServerConfig = mgr.GetConfig()
	if err := p.store().SetupWatch(b, mgr, enqueue); err != nil {
		return err
	}
	b.Watches(&v1alpha1.TalosUpgrade{}, handler.EnqueueRequestsFromMapFunc(func(_ context.Context, obj client.Object) []reconcile.Request {
		tu, ok := obj.(*v1alpha1.TalosUpgrade)
		if !ok || tu.Status.AccessRequestName == "" {
			return nil
		}
		return []reconcile.Request{enqueue(types.NamespacedName{
			Namespace: tu.Namespace,
			Name:      tu.Status.AccessRequestName,
		})}
	}))
	return nil
}
