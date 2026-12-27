// Package talos implements the built-in jita AccessProvider that mints
// short-lived Ed25519 Talos client certificates.
package talos

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"k8s.io/apimachinery/pkg/api/meta"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/apimachinery/pkg/util/validation"

	"github.com/axolotlcloud/jita/api/v1alpha1"
	"github.com/axolotlcloud/jita/pkg/provider/talos/maintenance"
)

// ErrClearFenceEvidencePending indicates that a ClearFence TalosUpgrade is
// waiting for the in-cluster upgrade controller to gather read-only evidence
// before a plan digest can be computed and approved.
var ErrClearFenceEvidencePending = errors.New("ClearFence read-only evidence has not been gathered yet")

// ErrRollbackEvidencePending indicates that a Rollback TalosUpgrade is waiting
// for the in-cluster upgrade controller to verify preconditions and gather
// read-only evidence before a plan digest can be computed and approved.
var ErrRollbackEvidencePending = errors.New("rollback read-only evidence has not been gathered yet")

const (
	ProviderName = "talos"

	DefaultCASecretNamespace = "jita-system"
	DefaultCASecretName      = "jita-talos-ca" //nolint:gosec // Kubernetes Secret name, not a credential

	CredentialKey    = "talosconfig"
	CredentialEnvVar = "TALOSCONFIG" //nolint:gosec // environment variable name, not a credential

	RoleReader       = "os:reader"
	RoleEtcdBackup   = "os:etcd:backup"
	RoleOperator     = "os:operator"
	RoleAdmin        = "os:admin"
	RoleImpersonator = "os:impersonator"

	// ModeCert issues short-lived talosconfig credentials (default).
	ModeCert = "cert"
	// ModeController authorizes one bounded TalosUpgrade executed in-cluster
	// without delivering any client certificate to the requester.
	ModeController = "controller"

	// ControllerGrantRefPrefix prefixes AccessRequest.status.grantRef for
	// Tier 2 controller-executed TalosUpgrade grants.
	ControllerGrantRefPrefix = "talosupgrade/"

	// DefaultMaxSnapshotBytes caps streamed etcd snapshots at 2 GiB unless
	// overridden in grant config (up to MaxAllowedSnapshotBytes).
	DefaultMaxSnapshotBytes int64 = 2 << 30
	MaxAllowedSnapshotBytes int64 = 16 << 30
)

var (
	validNodeNameRe    = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9._-]{0,62}$`)
	validContextNameRe = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9._-]{0,62}$`)
	validHostLabelRe   = regexp.MustCompile(`^[a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?$`)
	validUIDRe         = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9-]{0,63}$`)
)

// GrantConfig is the JSON configuration decoded from CatalogGrant.spec.config
// for the talos provider.
type GrantConfig struct {
	// Mode selects "cert" (Tier 1 os:reader talosconfig delivery, the default)
	// or "controller" (Tier 2 in-cluster execution of one TalosUpgrade object).
	Mode string `json:"mode,omitempty"`

	// Roles are the Talos RBAC roles written to the minted certificate's
	// Subject.Organization (mode "cert" only). Defaults to allowing only
	// os:reader; a break-glass grant requires os:admin alone.
	Roles []string `json:"roles,omitempty"`

	BreakGlass bool `json:"breakGlass,omitempty"`

	// Endpoints maps logical node names to Talos apid addresses (IP, IP:port,
	// hostname, or hostname:port).
	Endpoints map[string]string `json:"endpoints"`

	// EtcdEndpoints optionally maps control-plane / etcd member node names to
	// Talos apid addresses used strictly with os:reader for etcd quorum health
	// checks (mode "controller" only). When omitted, Endpoints is used for
	// etcd checks. Set this explicitly for worker-only or mixed grants so
	// worker targets are separated from etcd health probes.
	EtcdEndpoints map[string]string `json:"etcdEndpoints,omitempty"`

	// ContextName optionally overrides the talosconfig context name (mode
	// "cert" only). Defaults to "jita-<grant>".
	ContextName string `json:"contextName,omitempty"`

	// ServerCA optionally provides the PEM-encoded CA certificate(s) used to
	// verify apid's server certificate (for example when the signing CA Secret
	// only contains a dedicated jita client CA without a ca.crt key).
	ServerCA string `json:"serverCA,omitempty"`

	// Operation selects which TalosUpgrade operation this controller grant
	// authorizes (mode "controller" only): UpgradeOS, UpgradeK8s, Reboot,
	// EtcdSnapshot, ClearFence, Rollback, or ConfigPatch.
	Operation v1alpha1.TalosUpgradeOperation `json:"operation,omitempty"`

	// AllowedImagePattern is an anchored regular expression (^...$) matching
	// permitted Talos installer images (required when operation is UpgradeOS).
	AllowedImagePattern string `json:"allowedImagePattern,omitempty"`

	// MaxMinorStep bounds the maximum forward minor-version jump for UpgradeOS
	// and UpgradeK8s. Defaults to 1; allowed values are 0 or 1.
	MaxMinorStep *int `json:"maxMinorStep,omitempty"`

	// MaxVersion optionally sets an upper semver bound for UpgradeOS or
	// UpgradeK8s (for example "1.11.99" or "1.34.99").
	MaxVersion string `json:"maxVersion,omitempty"`

	// AllowPowercycle allows rebootMode/mode "powercycle" for UpgradeOS or
	// Reboot. Defaults to false.
	AllowPowercycle bool `json:"allowPowercycle,omitempty"`

	// RequireFullQuorum requires every configured endpoint to be a healthy etcd
	// member and Ready Kubernetes node before executing an operation. Defaults
	// to true.
	RequireFullQuorum *bool `json:"requireFullQuorum,omitempty"`

	// MaxSnapshotBytes optionally overrides the maximum etcd snapshot size in
	// bytes (operation EtcdSnapshot only). Defaults to 2 GiB, max 16 GiB.
	MaxSnapshotBytes int64 `json:"maxSnapshotBytes,omitempty"`

	// Maintenance enables read-only node maintenance checks (operation Reboot
	// only). A grant with this block authorizes only TalosUpgrades that set
	// spec.maintenance, and a TalosUpgrade with spec.maintenance needs such a
	// grant. Every field is bound into the approved plan digest.
	Maintenance *maintenance.Config `json:"maintenance,omitempty"`

	// NodeMaintenance holds the allowed actions and step timeouts of a
	// NodeMaintenance grant (operation NodeMaintenance only). Its gates come
	// from Maintenance.
	NodeMaintenance *NodeMaintenanceConfig `json:"nodeMaintenance,omitempty"`

	// ConfigPatch lists the machine config leaves a ConfigPatch grant may
	// preview (operation ConfigPatch only).
	ConfigPatch *ConfigPatchPolicy `json:"configPatch,omitempty"`

	// serverCAPEM holds the parsed, re-encoded CERTIFICATE-only PEM bundle from
	// ServerCA so raw config bytes are never copied into credentials or clients.
	serverCAPEM    []byte
	allowedImageRe *regexp.Regexp
	maxSemver      *Semver
}

// EffectiveMode returns ModeCert when Mode is empty, otherwise Mode.
func (c GrantConfig) EffectiveMode() string {
	if c.Mode == "" {
		return ModeCert
	}
	return c.Mode
}

// ServerCAPEM returns a copy of the sanitized ServerCA PEM bundle, if configured.
func (c GrantConfig) ServerCAPEM() []byte {
	return slices.Clone(c.serverCAPEM)
}

// EffectiveMaxMinorStep returns the configured MaxMinorStep or 1 if unset.
func (c GrantConfig) EffectiveMaxMinorStep() int {
	if c.MaxMinorStep == nil {
		return 1
	}
	return *c.MaxMinorStep
}

// EffectiveMaxVersion returns the parsed MaxVersion ceiling, if configured.
func (c GrantConfig) EffectiveMaxVersion() *Semver {
	if c.maxSemver == nil {
		return nil
	}
	v := *c.maxSemver
	return &v
}

// EffectiveEtcdEndpoints returns EtcdEndpoints when configured, otherwise
// Endpoints.
func (c GrantConfig) EffectiveEtcdEndpoints() map[string]string {
	if len(c.EtcdEndpoints) > 0 {
		return c.EtcdEndpoints
	}
	return c.Endpoints
}

// EffectiveRequireFullQuorum reports whether full cluster quorum / readiness is
// required before executing controller operations (defaults to true).
func (c GrantConfig) EffectiveRequireFullQuorum() bool {
	if c.RequireFullQuorum == nil {
		return true
	}
	return *c.RequireFullQuorum
}

// EffectiveMaxSnapshotBytes returns the configured snapshot cap or the default.
func (c GrantConfig) EffectiveMaxSnapshotBytes() int64 {
	if c.MaxSnapshotBytes <= 0 {
		return DefaultMaxSnapshotBytes
	}
	return c.MaxSnapshotBytes
}

// ParseConfig decodes and validates a CatalogGrant's talos config.
func ParseConfig(grant v1alpha1.CatalogGrant) (GrantConfig, error) {
	return parseConfig(grant)
}

func parseConfig(grant v1alpha1.CatalogGrant) (GrantConfig, error) {
	if grant.Config == nil || len(bytes.TrimSpace(grant.Config.Raw)) == 0 {
		return GrantConfig{}, fmt.Errorf("grant %q requires talos config", grant.Name)
	}
	var cfg GrantConfig
	dec := json.NewDecoder(bytes.NewReader(grant.Config.Raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&cfg); err != nil {
		return GrantConfig{}, fmt.Errorf("grant %q has invalid talos config: %w", grant.Name, err)
	}
	if err := dec.Decode(&struct{}{}); !errors.Is(err, io.EOF) {
		return GrantConfig{}, fmt.Errorf("grant %q has trailing data in talos config", grant.Name)
	}
	// The catalog admission policy recognizes the exact JSON spelling.
	if cfg.BreakGlass != configHasBreakGlass(grant.Config.Raw) {
		return GrantConfig{}, fmt.Errorf("grant %q must use the exact config.breakGlass key", grant.Name)
	}

	if err := validateEndpoints(grant.Name, cfg.Endpoints); err != nil {
		return GrantConfig{}, err
	}
	if cfg.ServerCA != "" {
		_, sanitized, err := parseAndSanitizeCertBundlePEM([]byte(cfg.ServerCA))
		if err != nil {
			return GrantConfig{}, fmt.Errorf("grant %q has invalid config.serverCA: %w", grant.Name, err)
		}
		cfg.serverCAPEM = sanitized
	}

	switch cfg.EffectiveMode() {
	case ModeCert:
		if err := validateCertModeConfig(grant, &cfg); err != nil {
			return GrantConfig{}, err
		}
	case ModeController:
		if err := validateControllerModeConfig(grant, &cfg); err != nil {
			return GrantConfig{}, err
		}
	default:
		return GrantConfig{}, fmt.Errorf("grant %q has unsupported config.mode %q (allowed: %s, %s)",
			grant.Name, cfg.Mode, ModeCert, ModeController)
	}
	return cfg, nil
}

func validateCertModeConfig(grant v1alpha1.CatalogGrant, cfg *GrantConfig) error {
	grantName := grant.Name
	if cfg.Operation != "" || cfg.AllowedImagePattern != "" || cfg.MaxMinorStep != nil ||
		cfg.MaxVersion != "" || cfg.AllowPowercycle || cfg.RequireFullQuorum != nil ||
		cfg.MaxSnapshotBytes != 0 || len(cfg.EtcdEndpoints) > 0 || cfg.Maintenance != nil || cfg.NodeMaintenance != nil || cfg.ConfigPatch != nil {
		return fmt.Errorf("grant %q in mode %q forbids controller-mode fields (operation, allowedImagePattern, maxMinorStep, maxVersion, allowPowercycle, requireFullQuorum, maxSnapshotBytes, etcdEndpoints, maintenance, nodeMaintenance, configPatch)",
			grantName, ModeCert)
	}
	switch {
	case cfg.BreakGlass:
		if !slices.Equal(cfg.Roles, []string{RoleAdmin}) {
			return fmt.Errorf("grant %q with config.breakGlass requires config.roles to be exactly [%s]", grantName, RoleAdmin)
		}
		if grant.MaxDuration.Duration <= 0 || grant.MaxDuration.Duration > BreakGlassMaxDuration {
			return fmt.Errorf("grant %q with config.breakGlass requires maxDuration to be positive and at most %s", grantName, BreakGlassMaxDuration)
		}
	default:
		if err := validateRoles(grantName, cfg.Roles); err != nil {
			return err
		}
	}
	if cfg.ContextName != "" && !validContextNameRe.MatchString(cfg.ContextName) {
		return fmt.Errorf("grant %q has invalid config.contextName %q", grantName, cfg.ContextName)
	}
	return nil
}

func validateControllerModeConfig(grant v1alpha1.CatalogGrant, cfg *GrantConfig) error {
	if cfg.BreakGlass {
		return fmt.Errorf("grant %q in mode %q forbids config.breakGlass", grant.Name, ModeController)
	}
	if grant.Target != v1alpha1.TargetRequired {
		return fmt.Errorf("grant %q in mode %q must set target: Required (target pins \"<name>@<uid>\" of the TalosUpgrade object)",
			grant.Name, ModeController)
	}
	if len(cfg.Roles) > 0 {
		return fmt.Errorf("grant %q in mode %q forbids config.roles (controller selects least-privilege internal roles)",
			grant.Name, ModeController)
	}
	if cfg.ContextName != "" {
		return fmt.Errorf("grant %q in mode %q forbids config.contextName", grant.Name, ModeController)
	}
	if len(cfg.EtcdEndpoints) > 0 {
		if err := validateEndpointMap(grant.Name, "config.etcdEndpoints", cfg.EtcdEndpoints); err != nil {
			return err
		}
	}

	if cfg.Maintenance != nil {
		if cfg.Operation != v1alpha1.TalosOperationReboot && cfg.Operation != v1alpha1.TalosOperationNodeMaintenance {
			return fmt.Errorf("grant %q config.maintenance requires operation %s or %s", grant.Name, v1alpha1.TalosOperationReboot, v1alpha1.TalosOperationNodeMaintenance)
		}
		if err := cfg.Maintenance.Validate(); err != nil {
			return fmt.Errorf("grant %q has invalid config.maintenance: %w", grant.Name, err)
		}
	}
	if cfg.NodeMaintenance != nil && cfg.Operation != v1alpha1.TalosOperationNodeMaintenance {
		return fmt.Errorf("grant %q config.nodeMaintenance requires operation %s", grant.Name, v1alpha1.TalosOperationNodeMaintenance)
	}

	if cfg.ConfigPatch != nil && cfg.Operation != v1alpha1.TalosOperationConfigPatch {
		return fmt.Errorf("grant %q with operation %s forbids config.configPatch", grant.Name, cfg.Operation)
	}

	switch cfg.Operation {
	case v1alpha1.TalosOperationUpgradeOS:
		if err := compileAllowedImagePattern(grant.Name, cfg); err != nil {
			return err
		}
		if err := validateVersionBounds(grant.Name, cfg); err != nil {
			return err
		}
		if cfg.MaxSnapshotBytes != 0 {
			return fmt.Errorf("grant %q with operation %s forbids config.maxSnapshotBytes", grant.Name, cfg.Operation)
		}
	case v1alpha1.TalosOperationUpgradeK8s:
		if cfg.AllowedImagePattern != "" {
			return fmt.Errorf("grant %q with operation %s forbids config.allowedImagePattern (upstream registries are hardcoded)", grant.Name, cfg.Operation)
		}
		if cfg.AllowPowercycle {
			return fmt.Errorf("grant %q with operation %s forbids config.allowPowercycle", grant.Name, cfg.Operation)
		}
		if cfg.MaxSnapshotBytes != 0 {
			return fmt.Errorf("grant %q with operation %s forbids config.maxSnapshotBytes", grant.Name, cfg.Operation)
		}
		if err := validateVersionBounds(grant.Name, cfg); err != nil {
			return err
		}
	case v1alpha1.TalosOperationReboot:
		if cfg.AllowedImagePattern != "" || cfg.MaxMinorStep != nil || cfg.MaxVersion != "" || cfg.MaxSnapshotBytes != 0 {
			return fmt.Errorf("grant %q with operation %s forbids upgrade/snapshot config fields", grant.Name, cfg.Operation)
		}
	case v1alpha1.TalosOperationEtcdSnapshot:
		if cfg.AllowedImagePattern != "" || cfg.MaxMinorStep != nil || cfg.MaxVersion != "" || cfg.AllowPowercycle {
			return fmt.Errorf("grant %q with operation %s forbids upgrade/reboot config fields", grant.Name, cfg.Operation)
		}
		if cfg.MaxSnapshotBytes < 0 || cfg.MaxSnapshotBytes > MaxAllowedSnapshotBytes {
			return fmt.Errorf("grant %q config.maxSnapshotBytes must be between 1 and %d", grant.Name, MaxAllowedSnapshotBytes)
		}
	case v1alpha1.TalosOperationClearFence:
		if cfg.AllowedImagePattern != "" || cfg.MaxMinorStep != nil || cfg.MaxVersion != "" ||
			cfg.AllowPowercycle || cfg.RequireFullQuorum != nil || cfg.MaxSnapshotBytes != 0 {
			return fmt.Errorf("grant %q with operation %s forbids upgrade/reboot/snapshot config fields", grant.Name, cfg.Operation)
		}
	case v1alpha1.TalosOperationRollback:
		if cfg.AllowedImagePattern != "" || cfg.MaxMinorStep != nil || cfg.MaxVersion != "" ||
			cfg.AllowPowercycle || cfg.MaxSnapshotBytes != 0 {
			return fmt.Errorf("grant %q with operation %s forbids upgrade/reboot/snapshot config fields", grant.Name, cfg.Operation)
		}
	case v1alpha1.TalosOperationNodeMaintenance:
		if err := validateNodeMaintenanceGrant(grant.Name, cfg); err != nil {
			return err
		}
	case v1alpha1.TalosOperationConfigPatch:
		if cfg.AllowedImagePattern != "" || cfg.MaxMinorStep != nil || cfg.MaxVersion != "" || cfg.AllowPowercycle ||
			cfg.RequireFullQuorum != nil || cfg.MaxSnapshotBytes != 0 || len(cfg.EtcdEndpoints) > 0 {
			return fmt.Errorf("grant %q with operation %s forbids upgrade/reboot/snapshot/etcd config fields", grant.Name, cfg.Operation)
		}
		// The admission policy recognizes ConfigPatch grants by the exact
		// config.operation key, and Go's decoder matches keys case-insensitively.
		if !configHasExactOperation(grant.Config.Raw, v1alpha1.TalosOperationConfigPatch) {
			return fmt.Errorf("grant %q must use the exact config.operation key for %s", grant.Name, cfg.Operation)
		}
		for _, name := range SortedEndpointNames(cfg.Endpoints) {
			if _, err := ConfigPatchEndpoint(cfg.Endpoints[name]); err != nil {
				return fmt.Errorf("grant %q with operation %s: config.endpoints[%q]: %w", grant.Name, cfg.Operation, name, err)
			}
		}
		if err := validateConfigPatchPolicy(grant.Name, cfg.ConfigPatch); err != nil {
			return err
		}
	default:
		return fmt.Errorf("grant %q in mode %q requires config.operation in {UpgradeOS, UpgradeK8s, Reboot, EtcdSnapshot, ClearFence, Rollback, NodeMaintenance, ConfigPatch}, got %q",
			grant.Name, ModeController, cfg.Operation)
	}
	return nil
}

// compileAllowedImagePattern requires an anchored config.allowedImagePattern
// and compiles it into cfg.
func compileAllowedImagePattern(grantName string, cfg *GrantConfig) error {
	if cfg.AllowedImagePattern == "" {
		return fmt.Errorf("grant %q with operation %s requires config.allowedImagePattern", grantName, cfg.Operation)
	}
	if !strings.HasPrefix(cfg.AllowedImagePattern, "^") || !strings.HasSuffix(cfg.AllowedImagePattern, "$") {
		return fmt.Errorf("grant %q config.allowedImagePattern must be anchored with ^ and $", grantName)
	}
	re, err := regexp.Compile(cfg.AllowedImagePattern)
	if err != nil {
		return fmt.Errorf("grant %q has invalid config.allowedImagePattern: %w", grantName, err)
	}
	cfg.allowedImageRe = re
	return nil
}

// validateInstallerImage applies the grant's image guardrails to an UpgradeOS
// spec: no digest, allowedImagePattern, a semver tag within maxVersion, and the
// powercycle policy.
func validateInstallerImage(spec *v1alpha1.TalosUpgradeOSSpec, cfg GrantConfig) error {
	if strings.Contains(spec.Image, "@") {
		return fmt.Errorf("installer image %q must not contain a digest reference", spec.Image)
	}
	if cfg.allowedImageRe == nil || !cfg.allowedImageRe.MatchString(spec.Image) {
		return fmt.Errorf("installer image %q does not match grant allowedImagePattern", spec.Image)
	}
	ver, err := ExtractInstallerImageVersion(spec.Image)
	if err != nil {
		return err
	}
	if cfg.maxSemver != nil && ver.Compare(*cfg.maxSemver) > 0 {
		return fmt.Errorf("target Talos version %s exceeds grant maxVersion %s", ver, *cfg.maxSemver)
	}
	if spec.RebootMode == v1alpha1.TalosRebootModePowercycle && !cfg.AllowPowercycle {
		return errors.New("rebootMode powercycle requires allowPowercycle: true in grant config")
	}
	return nil
}

func validateVersionBounds(grantName string, cfg *GrantConfig) error {
	if cfg.MaxMinorStep != nil && (*cfg.MaxMinorStep < 0 || *cfg.MaxMinorStep > 1) {
		return fmt.Errorf("grant %q config.maxMinorStep must be 0 or 1, got %d", grantName, *cfg.MaxMinorStep)
	}
	if cfg.MaxVersion != "" {
		v, err := ParseSemver(cfg.MaxVersion)
		if err != nil {
			return fmt.Errorf("grant %q has invalid config.maxVersion %q: %w", grantName, cfg.MaxVersion, err)
		}
		cfg.maxSemver = &v
	}
	return nil
}

// ValidateUpgradeAgainstConfig verifies that tu satisfies the static guardrails
// of a mode:"controller" grant config (operation match, allowed nodes, no
// duplicate nodes, installer image regex and semver tag, reboot/powercycle
// policy, maxVersion ceiling, and configured snapshot storage for EtcdSnapshot).
func ValidateUpgradeAgainstConfig(tu *v1alpha1.TalosUpgrade, cfg GrantConfig, etcdSnapshotDir string) error {
	if tu == nil {
		return errors.New("TalosUpgrade is nil")
	}
	if cfg.EffectiveMode() != ModeController {
		return fmt.Errorf("grant is not in %q mode", ModeController)
	}
	if tu.Spec.Operation != cfg.Operation {
		return fmt.Errorf("TalosUpgrade operation %q does not match grant operation %q", tu.Spec.Operation, cfg.Operation)
	}
	if (tu.Spec.Operation == v1alpha1.TalosOperationNodeMaintenance) != (tu.Spec.NodeMaintenance != nil) {
		return errors.New("spec.nodeMaintenance is required for and only allowed with operation NodeMaintenance")
	}
	switch {
	case tu.Spec.Operation == v1alpha1.TalosOperationNodeMaintenance:
		// A NodeMaintenance grant's config.maintenance is its gate config, not
		// a read-only check.
	case tu.Spec.Maintenance != nil && cfg.Maintenance == nil:
		return errors.New("spec.maintenance requires a grant with config.maintenance")
	case tu.Spec.Maintenance == nil && cfg.Maintenance != nil:
		return errors.New("a grant with config.maintenance only authorizes TalosUpgrades with spec.maintenance")
	case tu.Spec.Maintenance != nil:
		if !tu.Spec.Maintenance.DryRun {
			return errors.New("spec.maintenance supports only dryRun: true")
		}
		if tu.Spec.Operation != v1alpha1.TalosOperationReboot || len(tu.Spec.Nodes) != 1 {
			return errors.New("spec.maintenance requires operation Reboot and exactly one node")
		}
	}

	seen := make(map[string]struct{}, len(tu.Spec.Nodes))
	for _, node := range tu.Spec.Nodes {
		if _, dup := seen[node]; dup {
			return fmt.Errorf("duplicate node %q in spec.nodes", node)
		}
		seen[node] = struct{}{}
		if _, ok := cfg.Endpoints[node]; !ok {
			return fmt.Errorf("node %q is not in grant config.endpoints", node)
		}
	}

	switch tu.Spec.Operation {
	case v1alpha1.TalosOperationUpgradeOS:
		if tu.Spec.UpgradeOS == nil || len(tu.Spec.Nodes) == 0 {
			return errors.New("UpgradeOS requires spec.upgradeOS and at least one node")
		}
		if err := validateInstallerImage(tu.Spec.UpgradeOS, cfg); err != nil {
			return err
		}
	case v1alpha1.TalosOperationUpgradeK8s:
		if tu.Spec.UpgradeK8s == nil {
			return errors.New("UpgradeK8s requires spec.upgradeK8s")
		}
		ver, err := ParseSemver(tu.Spec.UpgradeK8s.ToVersion)
		if err != nil {
			return err
		}
		if cfg.maxSemver != nil && ver.Compare(*cfg.maxSemver) > 0 {
			return fmt.Errorf("target Kubernetes version %s exceeds grant maxVersion %s", ver, *cfg.maxSemver)
		}
	case v1alpha1.TalosOperationReboot:
		if tu.Spec.Reboot == nil || len(tu.Spec.Nodes) == 0 {
			return errors.New("reboot requires spec.reboot and at least one node")
		}
		if tu.Spec.Reboot.Mode == v1alpha1.TalosRebootModePowercycle && !cfg.AllowPowercycle {
			return errors.New("reboot mode powercycle requires allowPowercycle: true in grant config")
		}
	case v1alpha1.TalosOperationEtcdSnapshot:
		if tu.Spec.EtcdSnapshot == nil || len(tu.Spec.Nodes) != 1 {
			return errors.New("EtcdSnapshot requires spec.etcdSnapshot and exactly one node")
		}
		if strings.TrimSpace(etcdSnapshotDir) == "" {
			return errors.New("EtcdSnapshot is disabled: controller --talos-etcd-snapshot-dir is not configured")
		}
	case v1alpha1.TalosOperationClearFence:
		if tu.Spec.ClearFence == nil || tu.Spec.ClearFence.TargetUpgrade == "" {
			return errors.New("ClearFence requires spec.clearFence.targetUpgrade")
		}
		if len(tu.Spec.Nodes) != 0 {
			return errors.New("ClearFence forbids spec.nodes")
		}
		if errs := validation.IsDNS1123Subdomain(tu.Spec.ClearFence.TargetUpgrade); len(errs) > 0 {
			return fmt.Errorf("invalid ClearFence targetUpgrade %q: %s", tu.Spec.ClearFence.TargetUpgrade, strings.Join(errs, "; "))
		}
		if tu.Spec.ClearFence.TargetUpgrade == tu.Name {
			return errors.New("ClearFence cannot target itself")
		}
	case v1alpha1.TalosOperationRollback:
		if tu.Spec.Rollback == nil || tu.Spec.Rollback.TargetUpgrade == "" || tu.Spec.Rollback.ToVersion == "" {
			return errors.New("rollback requires spec.rollback.targetUpgrade and spec.rollback.toVersion")
		}
		if len(tu.Spec.Nodes) != 1 {
			return errors.New("rollback requires exactly one node in spec.nodes")
		}
		if errs := validation.IsDNS1123Subdomain(tu.Spec.Rollback.TargetUpgrade); len(errs) > 0 {
			return fmt.Errorf("invalid Rollback targetUpgrade %q: %s", tu.Spec.Rollback.TargetUpgrade, strings.Join(errs, "; "))
		}
		if tu.Spec.Rollback.TargetUpgrade == tu.Name {
			return errors.New("rollback cannot target itself")
		}
		if _, err := ParseSemver(tu.Spec.Rollback.ToVersion); err != nil {
			return fmt.Errorf("invalid Rollback toVersion %q: %w", tu.Spec.Rollback.ToVersion, err)
		}
	case v1alpha1.TalosOperationNodeMaintenance:
		if err := validateNodeMaintenanceUpgrade(tu, cfg); err != nil {
			return err
		}
	case v1alpha1.TalosOperationConfigPatch:
		if len(tu.Spec.Nodes) != 1 {
			return errors.New("ConfigPatch requires exactly one node in spec.nodes")
		}
		if err := ValidateConfigPatchEdits(tu.Spec.ConfigPatch, cfg); err != nil {
			return err
		}
	default:
		return fmt.Errorf("unsupported TalosUpgrade operation %q", tu.Spec.Operation)
	}
	return nil
}

// RollbackTargetVersions holds the verified version transition, dispatch time,
// node identity (hostname and hardware UUID), and endpoint extracted from the
// target UpgradeOS TalosUpgrade for a single-node Rollback.
type RollbackTargetVersions struct {
	FromVersion   Semver    // recorded pre-upgrade version (rollback destination)
	TargetVersion Semver    // recorded upgrade target version (expected current version)
	NodeEndpoint  string    // resolved apid endpoint for the single target node
	NodeIdentity  string    // recorded machine hostname identity from the target UpgradeOS
	HardwareUUID  string    // recorded stable SMBIOS hardware UUID from the target UpgradeOS
	DispatchedAt  time.Time // recorded UpgradeOS dispatch timestamp for the target node
}

// ValidateRollbackTarget verifies that target is an eligible Succeeded or
// Failed UpgradeOS TalosUpgrade in the same namespace, that it dispatched an
// OS upgrade to tu.Spec.Nodes[0], that tu.Spec.Rollback.ToVersion equals the
// upgrade's recorded fromVersion for that node, and that endpoints, node
// identity, and any already-gathered status.rollback evidence agree with
// target and cfg.
// RollbackTargetImage returns the installer image of an operation Rollback
// can undo: UpgradeOS, or NodeMaintenance with action UpgradeOS.
func RollbackTargetImage(target *v1alpha1.TalosUpgrade) (string, bool) {
	switch target.Spec.Operation {
	case v1alpha1.TalosOperationUpgradeOS:
		if target.Spec.UpgradeOS != nil {
			return target.Spec.UpgradeOS.Image, true
		}
	case v1alpha1.TalosOperationNodeMaintenance:
		if nm := target.Spec.NodeMaintenance; nm != nil && nm.Action == v1alpha1.TalosNodeMaintenanceUpgradeOS && nm.UpgradeOS != nil {
			return nm.UpgradeOS.Image, true
		}
	}
	return "", false
}

func ValidateRollbackTarget(tu, target *v1alpha1.TalosUpgrade, cfg GrantConfig) (RollbackTargetVersions, error) {
	if tu == nil || tu.Spec.Operation != v1alpha1.TalosOperationRollback || tu.Spec.Rollback == nil {
		return RollbackTargetVersions{}, errors.New("TalosUpgrade is not a Rollback operation")
	}
	if len(tu.Spec.Nodes) != 1 {
		return RollbackTargetVersions{}, errors.New("rollback requires exactly one node in spec.nodes")
	}
	if target == nil {
		return RollbackTargetVersions{}, errors.New("rollback target TalosUpgrade is nil")
	}
	if target.Namespace != tu.Namespace || target.Name != tu.Spec.Rollback.TargetUpgrade {
		return RollbackTargetVersions{}, fmt.Errorf("rollback target %s/%s does not match spec.rollback.targetUpgrade %s/%s",
			target.Namespace, target.Name, tu.Namespace, tu.Spec.Rollback.TargetUpgrade)
	}
	if target.UID == "" {
		return RollbackTargetVersions{}, fmt.Errorf("rollback target %s/%s has empty UID", target.Namespace, target.Name)
	}
	if tu.UID != "" && target.UID == tu.UID {
		return RollbackTargetVersions{}, errors.New("rollback cannot target itself")
	}
	targetImage, ok := RollbackTargetImage(target)
	if !ok {
		return RollbackTargetVersions{}, fmt.Errorf("rollback target %s/%s has operation %q; only UpgradeOS and NodeMaintenance with action UpgradeOS can be rolled back (Kubernetes rollbacks are not supported)",
			target.Namespace, target.Name, target.Spec.Operation)
	}
	if target.Status.Phase != v1alpha1.TalosUpgradePhaseSucceeded && target.Status.Phase != v1alpha1.TalosUpgradePhaseFailed {
		return RollbackTargetVersions{}, fmt.Errorf("rollback target %s/%s must be Succeeded or Failed (current phase: %q)",
			target.Namespace, target.Name, target.Status.Phase)
	}
	if tu.Status.Rollback != nil && tu.Status.Rollback.TargetUpgradeUID != "" && target.UID != tu.Status.Rollback.TargetUpgradeUID {
		return RollbackTargetVersions{}, fmt.Errorf("rollback target %s/%s UID %q does not match gathered evidence UID %q",
			target.Namespace, target.Name, target.UID, tu.Status.Rollback.TargetUpgradeUID)
	}

	upgradeTargetVer, err := ExtractInstallerImageVersion(targetImage)
	if err != nil {
		return RollbackTargetVersions{}, fmt.Errorf("extract target version from UpgradeOS %s/%s: %w", target.Namespace, target.Name, err)
	}
	if target.Status.TargetVersion != "" {
		recordedTarget, err := ParseSemver(target.Status.TargetVersion)
		if err != nil {
			return RollbackTargetVersions{}, fmt.Errorf("parse UpgradeOS %s/%s status.targetVersion %q: %w",
				target.Namespace, target.Name, target.Status.TargetVersion, err)
		}
		if recordedTarget.Compare(upgradeTargetVer) != 0 {
			return RollbackTargetVersions{}, fmt.Errorf("UpgradeOS %s/%s status.targetVersion %s does not match installer image version %s",
				target.Namespace, target.Name, recordedTarget, upgradeTargetVer)
		}
	}

	nodeName := tu.Spec.Nodes[0]
	var nodeStatus *v1alpha1.TalosUpgradeNodeStatus
	for i := range target.Status.Nodes {
		if target.Status.Nodes[i].Name == nodeName {
			nodeStatus = &target.Status.Nodes[i]
			break
		}
	}
	if nodeStatus == nil {
		return RollbackTargetVersions{}, fmt.Errorf("node %q is not recorded in UpgradeOS %s/%s status.nodes",
			nodeName, target.Namespace, target.Name)
	}
	if nodeStatus.DispatchedAt == nil || nodeStatus.DispatchedAt.IsZero() {
		return RollbackTargetVersions{}, fmt.Errorf("UpgradeOS %s/%s never dispatched an OS upgrade to node %q",
			target.Namespace, target.Name, nodeName)
	}
	if nodeStatus.NodeIdentity == "" {
		return RollbackTargetVersions{}, fmt.Errorf("UpgradeOS %s/%s has no recorded nodeIdentity for node %q",
			target.Namespace, target.Name, nodeName)
	}
	if nodeStatus.HardwareUUID == "" {
		return RollbackTargetVersions{}, fmt.Errorf("UpgradeOS %s/%s has no recorded hardwareUUID for node %q",
			target.Namespace, target.Name, nodeName)
	}
	if nodeStatus.FromVersion == "" {
		return RollbackTargetVersions{}, fmt.Errorf("UpgradeOS %s/%s has no recorded fromVersion for node %q",
			target.Namespace, target.Name, nodeName)
	}
	fromVer, err := ParseSemver(nodeStatus.FromVersion)
	if err != nil {
		return RollbackTargetVersions{}, fmt.Errorf("parse UpgradeOS %s/%s fromVersion %q for node %q: %w",
			target.Namespace, target.Name, nodeStatus.FromVersion, nodeName, err)
	}
	if nodeStatus.ToVersion != "" {
		nodeToVer, err := ParseSemver(nodeStatus.ToVersion)
		if err != nil {
			return RollbackTargetVersions{}, fmt.Errorf("parse UpgradeOS %s/%s toVersion %q for node %q: %w",
				target.Namespace, target.Name, nodeStatus.ToVersion, nodeName, err)
		}
		if nodeToVer.Compare(upgradeTargetVer) != 0 {
			return RollbackTargetVersions{}, fmt.Errorf("UpgradeOS %s/%s recorded toVersion %s for node %q does not match installer target %s",
				target.Namespace, target.Name, nodeToVer, nodeName, upgradeTargetVer)
		}
	}
	if fromVer.Compare(upgradeTargetVer) >= 0 {
		return RollbackTargetVersions{}, fmt.Errorf("UpgradeOS %s/%s did not upgrade node %q forward (fromVersion=%s, targetVersion=%s)",
			target.Namespace, target.Name, nodeName, fromVer, upgradeTargetVer)
	}

	specToVer, err := ParseSemver(tu.Spec.Rollback.ToVersion)
	if err != nil {
		return RollbackTargetVersions{}, fmt.Errorf("invalid Rollback toVersion %q: %w", tu.Spec.Rollback.ToVersion, err)
	}
	if specToVer.Compare(fromVer) != 0 {
		return RollbackTargetVersions{}, fmt.Errorf("rollback toVersion %s does not equal UpgradeOS %s/%s recorded fromVersion %s for node %q",
			specToVer, target.Namespace, target.Name, fromVer, nodeName)
	}

	endpoint, ok := cfg.Endpoints[nodeName]
	if !ok || endpoint == "" {
		return RollbackTargetVersions{}, fmt.Errorf("node %q is not in grant config.endpoints", nodeName)
	}
	if nodeStatus.Endpoint != "" && nodeStatus.Endpoint != endpoint {
		return RollbackTargetVersions{}, fmt.Errorf("node %q endpoint %q does not match UpgradeOS %s/%s recorded endpoint %q",
			nodeName, endpoint, target.Namespace, target.Name, nodeStatus.Endpoint)
	}
	if approvedEP, ok := target.Status.ApprovedEndpoints[nodeName]; ok && approvedEP != "" && approvedEP != endpoint {
		return RollbackTargetVersions{}, fmt.Errorf("node %q endpoint %q does not match UpgradeOS %s/%s approved endpoint %q",
			nodeName, endpoint, target.Namespace, target.Name, approvedEP)
	}

	if ev := tu.Status.Rollback; ev != nil {
		if ev.TargetUpgrade != target.Name {
			return RollbackTargetVersions{}, fmt.Errorf("rollback evidence target %q does not match %q", ev.TargetUpgrade, target.Name)
		}
		if ev.Node != nodeName {
			return RollbackTargetVersions{}, fmt.Errorf("rollback evidence node %q does not match spec.nodes[0] %q", ev.Node, nodeName)
		}
		if ev.Endpoint != endpoint {
			return RollbackTargetVersions{}, fmt.Errorf("rollback evidence endpoint %q does not match resolved endpoint %q", ev.Endpoint, endpoint)
		}
		evCur, err := ParseSemver(ev.CurrentVersion)
		if err != nil || evCur.Compare(upgradeTargetVer) != 0 {
			return RollbackTargetVersions{}, fmt.Errorf("rollback evidence currentVersion %q does not match UpgradeOS targetVersion %s", ev.CurrentVersion, upgradeTargetVer)
		}
		evTo, err := ParseSemver(ev.RollbackVersion)
		if err != nil || evTo.Compare(fromVer) != 0 {
			return RollbackTargetVersions{}, fmt.Errorf("rollback evidence rollbackVersion %q does not match UpgradeOS fromVersion %s", ev.RollbackVersion, fromVer)
		}
		if ev.NodeIdentity == "" {
			return RollbackTargetVersions{}, fmt.Errorf("rollback evidence is missing nodeIdentity for node %q", nodeName)
		}
		if ev.NodeIdentity != nodeStatus.NodeIdentity {
			return RollbackTargetVersions{}, fmt.Errorf("rollback evidence nodeIdentity %q does not match UpgradeOS %s/%s recorded nodeIdentity %q for node %q",
				ev.NodeIdentity, target.Namespace, target.Name, nodeStatus.NodeIdentity, nodeName)
		}
		if ev.HardwareUUID == "" {
			return RollbackTargetVersions{}, fmt.Errorf("rollback evidence is missing hardwareUUID for node %q", nodeName)
		}
		if ev.HardwareUUID != nodeStatus.HardwareUUID {
			return RollbackTargetVersions{}, fmt.Errorf("rollback evidence hardwareUUID %q does not match UpgradeOS %s/%s recorded hardwareUUID %q for node %q",
				ev.HardwareUUID, target.Namespace, target.Name, nodeStatus.HardwareUUID, nodeName)
		}
	}

	return RollbackTargetVersions{
		FromVersion:   fromVer,
		TargetVersion: upgradeTargetVer,
		NodeEndpoint:  endpoint,
		NodeIdentity:  nodeStatus.NodeIdentity,
		HardwareUUID:  nodeStatus.HardwareUUID,
		DispatchedAt:  nodeStatus.DispatchedAt.Time,
	}, nil
}

// OperationRequiresFence reports whether op mutates node/cluster state and
// therefore holds a dispatch fence until normal-path completion or a
// human-approved ClearFence operation.
func OperationRequiresFence(op v1alpha1.TalosUpgradeOperation) bool {
	switch op {
	case v1alpha1.TalosOperationUpgradeOS, v1alpha1.TalosOperationUpgradeK8s, v1alpha1.TalosOperationReboot, v1alpha1.TalosOperationRollback,
		v1alpha1.TalosOperationNodeMaintenance:
		return true
	default:
		return false
	}
}

// HasActiveFence reports whether tu holds an uncleared dispatch fence on one
// or more nodes. Succeeded upgrades, non-fencing operations (EtcdSnapshot,
// ClearFence), and upgrades cleared by a human-approved ClearFence do not hold
// an active fence.
func HasActiveFence(tu *v1alpha1.TalosUpgrade) bool {
	if tu == nil || !OperationRequiresFence(tu.Spec.Operation) {
		return false
	}
	if tu.Spec.Operation == v1alpha1.TalosOperationUpgradeK8s && tu.Spec.UpgradeK8s != nil && tu.Spec.UpgradeK8s.DryRun {
		return false
	}
	if tu.Status.Phase == v1alpha1.TalosUpgradePhaseSucceeded || tu.Status.FenceCleared != nil {
		return false
	}
	for i := range tu.Status.Nodes {
		if tu.Status.Nodes[i].DispatchedAt != nil && tu.Status.Nodes[i].Phase != v1alpha1.TalosNodePhaseSucceeded {
			return true
		}
	}
	return false
}

// IsFenceTargetEligible reports whether target can be cleared by a ClearFence
// operation: it must hold an active dispatch fence and already be terminal
// (Failed or Cancelled) or marked for deletion.
func IsFenceTargetEligible(target *v1alpha1.TalosUpgrade) bool {
	if target == nil || !HasActiveFence(target) {
		return false
	}
	return target.Status.Phase == v1alpha1.TalosUpgradePhaseFailed ||
		target.Status.Phase == v1alpha1.TalosUpgradePhaseCancelled ||
		!target.DeletionTimestamp.IsZero()
}

// UpgradePlan captures the exact resolved Talos API endpoints, selected
// control-plane endpoint (for UpgradeK8s), etcd health endpoints (both the
// sorted address list and the verified member-name-to-endpoint map), and
// canonical SHA-256 plan digest for a TalosUpgrade evaluated against a
// GrantConfig.
type UpgradePlan struct {
	canonical            json.RawMessage
	Digest               string
	Endpoints            map[string]string
	ControlPlaneNode     string
	ControlPlaneEndpoint string
	EtcdEndpoints        []string
	EtcdMemberEndpoints  map[string]string
}

// HasDurableSuccess reports whether tu is still non-terminal (Running) but all
// durable child work for its operation has already been persisted as Succeeded
// (for example, when the parent terminal status write failed transiently).
// Finalizing such an upgrade is status-only and must never re-run mutations or
// misreport the already-completed operation as Cancelled.
func HasDurableSuccess(tu *v1alpha1.TalosUpgrade) bool {
	if tu == nil || tu.Status.Phase != v1alpha1.TalosUpgradePhaseRunning {
		return false
	}
	switch tu.Spec.Operation {
	case v1alpha1.TalosOperationUpgradeOS, v1alpha1.TalosOperationReboot, v1alpha1.TalosOperationRollback,
		v1alpha1.TalosOperationNodeMaintenance:
		if len(tu.Spec.Nodes) == 0 || len(tu.Status.Nodes) != len(tu.Spec.Nodes) {
			return false
		}
		for i := range tu.Status.Nodes {
			if tu.Status.Nodes[i].Phase != v1alpha1.TalosNodePhaseSucceeded {
				return false
			}
		}
		return tu.Spec.Operation != v1alpha1.TalosOperationNodeMaintenance || NodeMaintenanceDone(tu)
	case v1alpha1.TalosOperationUpgradeK8s:
		return len(tu.Status.Nodes) > 0 && tu.Status.Nodes[0].Phase == v1alpha1.TalosNodePhaseSucceeded
	case v1alpha1.TalosOperationEtcdSnapshot:
		return len(tu.Status.Nodes) > 0 &&
			tu.Status.Nodes[0].Phase == v1alpha1.TalosNodePhaseSucceeded &&
			tu.Status.EtcdSnapshot != nil
	case v1alpha1.TalosOperationClearFence:
		// Persisted once the target's fence is cleared, before its finalizer
		// is released and the target may be deleted.
		return meta.IsStatusConditionTrue(tu.Status.Conditions, v1alpha1.ConditionTalosTargetFenceCleared)
	default:
		return false
	}
}

// PendingResumeVerificationNode returns the index of a Running per-node
// operation's dispatched node that is awaiting read-only post-operation
// verification until its waitDeadline, or (-1, false) when none is active.
func PendingResumeVerificationNode(tu *v1alpha1.TalosUpgrade) (int, bool) {
	if tu == nil || tu.Status.Phase != v1alpha1.TalosUpgradePhaseRunning {
		return -1, false
	}
	switch tu.Spec.Operation {
	case v1alpha1.TalosOperationUpgradeOS, v1alpha1.TalosOperationReboot, v1alpha1.TalosOperationRollback, v1alpha1.TalosOperationNodeMaintenance:
	default:
		return -1, false
	}
	for i := range tu.Status.Nodes {
		n := &tu.Status.Nodes[i]
		if n.DispatchedAt == nil || n.PreBootID == "" {
			continue
		}
		switch n.Phase {
		case v1alpha1.TalosNodePhaseUpgrading, v1alpha1.TalosNodePhaseRebooting, v1alpha1.TalosNodePhaseRollingBack:
			return i, true
		}
	}
	return -1, false
}

// FailedResumeVerificationNode returns the index of a Running per-node
// operation's dispatched node whose verification has durably failed while
// the run's terminal status is not yet written, or (-1, false). That failure
// came first, so a later natural expiry must not relabel it Cancelled.
func FailedResumeVerificationNode(tu *v1alpha1.TalosUpgrade) (int, bool) {
	if tu == nil || tu.Status.Phase != v1alpha1.TalosUpgradePhaseRunning {
		return -1, false
	}
	switch tu.Spec.Operation {
	case v1alpha1.TalosOperationUpgradeOS, v1alpha1.TalosOperationReboot, v1alpha1.TalosOperationRollback, v1alpha1.TalosOperationNodeMaintenance:
	default:
		return -1, false
	}
	for i := range tu.Status.Nodes {
		if n := &tu.Status.Nodes[i]; n.DispatchedAt != nil && n.Phase == v1alpha1.TalosNodePhaseFailed {
			return i, true
		}
	}
	return -1, false
}

// DefersNaturalExpiry reports whether natural expiry of tu's grant must leave
// the terminal outcome to the TalosUpgrade reconciler: a dispatched node is
// awaiting read-only verification, or its verification already failed.
func DefersNaturalExpiry(tu *v1alpha1.TalosUpgrade) bool {
	if _, ok := PendingResumeVerificationNode(tu); ok {
		return true
	}
	_, ok := FailedResumeVerificationNode(tu)
	return ok
}

type canonicalPlanNode struct {
	Name     string `json:"name"`
	Endpoint string `json:"endpoint"`
}

type canonicalClearFenceNode struct {
	Name           string `json:"name"`
	Endpoint       string `json:"endpoint"`
	DispatchedAt   string `json:"dispatchedAt,omitempty"`
	TalosVersion   string `json:"talosVersion,omitempty"`
	PreBootID      string `json:"preBootID,omitempty"`
	PostBootID     string `json:"postBootID,omitempty"`
	Rebooted       *bool  `json:"rebooted,omitempty"`
	ServiceHealth  string `json:"serviceHealth,omitempty"`
	EtcdMembership string `json:"etcdMembership,omitempty"`
	EtcdHealth     string `json:"etcdHealth,omitempty"`
	KubeNodeName   string `json:"kubeNodeName,omitempty"`
	KubeNodeReady  string `json:"kubeNodeReady,omitempty"`
	KubeletVersion string `json:"kubeletVersion,omitempty"`
}

type canonicalClearFencePlan struct {
	TargetUpgrade    string                    `json:"targetUpgrade"`
	TargetUpgradeUID string                    `json:"targetUpgradeUID"`
	TargetOperation  string                    `json:"targetOperation"`
	TargetPhase      string                    `json:"targetPhase"`
	GatheredAt       string                    `json:"gatheredAt"`
	EtcdMembership   string                    `json:"etcdMembership,omitempty"`
	EtcdHealth       string                    `json:"etcdHealth,omitempty"`
	Nodes            []canonicalClearFenceNode `json:"nodes,omitempty"`
}

type canonicalRollbackPeer struct {
	Name          string `json:"name"`
	Endpoint      string `json:"endpoint"`
	TalosVersion  string `json:"talosVersion,omitempty"`
	ServiceHealth string `json:"serviceHealth,omitempty"`
	EtcdHealth    string `json:"etcdHealth,omitempty"`
	KubeNodeName  string `json:"kubeNodeName,omitempty"`
	KubeNodeReady string `json:"kubeNodeReady,omitempty"`
}

type canonicalRollbackPlan struct {
	TargetUpgrade     string                  `json:"targetUpgrade"`
	TargetUpgradeUID  string                  `json:"targetUpgradeUID"`
	TargetPhase       string                  `json:"targetPhase"`
	Node              string                  `json:"node"`
	Endpoint          string                  `json:"endpoint"`
	CurrentVersion    string                  `json:"currentVersion"`
	RollbackVersion   string                  `json:"rollbackVersion"`
	SpecToVersion     string                  `json:"specToVersion"`
	Reason            string                  `json:"reason,omitempty"`
	GatheredAt        string                  `json:"gatheredAt"`
	BootID            string                  `json:"bootID,omitempty"`
	NodeIdentity      string                  `json:"nodeIdentity,omitempty"`
	HardwareUUID      string                  `json:"hardwareUUID,omitempty"`
	ServiceHealth     string                  `json:"serviceHealth,omitempty"`
	KubeNodeName      string                  `json:"kubeNodeName,omitempty"`
	KubeNodeReady     string                  `json:"kubeNodeReady,omitempty"`
	EtcdMembership    string                  `json:"etcdMembership,omitempty"`
	EtcdHealth        string                  `json:"etcdHealth,omitempty"`
	PeerEndpoints     []canonicalPlanNode     `json:"peerEndpoints,omitempty"`
	EtcdNodeEndpoints []canonicalPlanNode     `json:"etcdNodeEndpoints,omitempty"`
	OtherNodes        []canonicalRollbackPeer `json:"otherNodes,omitempty"`
}

type canonicalUpgradePlan struct {
	Namespace           string                    `json:"namespace"`
	Name                string                    `json:"name"`
	UID                 string                    `json:"uid"`
	Operation           string                    `json:"operation"`
	Nodes               []canonicalPlanNode       `json:"nodes"`
	ControlPlaneNode    string                    `json:"controlPlaneNode,omitempty"`
	EtcdEndpoints       []string                  `json:"etcdEndpoints"`
	Image               string                    `json:"image,omitempty"`
	KubernetesVersion   string                    `json:"kubernetesVersion,omitempty"`
	RebootMode          string                    `json:"rebootMode,omitempty"`
	DryRun              bool                      `json:"dryRun,omitempty"`
	RequireFullQuorum   bool                      `json:"requireFullQuorum"`
	AllowPowercycle     bool                      `json:"allowPowercycle"`
	AllowedImagePattern string                    `json:"allowedImagePattern,omitempty"`
	MaxMinorStep        *int                      `json:"maxMinorStep,omitempty"`
	MaxVersion          string                    `json:"maxVersion,omitempty"`
	MaxSnapshotBytes    int64                     `json:"maxSnapshotBytes,omitempty"`
	ClearFence          *canonicalClearFencePlan  `json:"clearFence,omitempty"`
	Rollback            *canonicalRollbackPlan    `json:"rollback,omitempty"`
	Maintenance         *canonicalMaintenance     `json:"maintenance,omitempty"`
	NodeMaintenance     *canonicalNodeMaintenance `json:"nodeMaintenance,omitempty"`
}

// canonicalMaintenance binds a maintenance check's procedure, the sorted
// effective (member name, endpoint) etcd bindings, and the complete effective
// config.maintenance into the plan digest.
type canonicalMaintenance struct {
	Procedure     string              `json:"procedure"`
	DryRun        bool                `json:"dryRun"`
	EtcdEndpoints []canonicalPlanNode `json:"etcdEndpoints"`
	Config        maintenance.Config  `json:"config"`
}

// ComputeUpgradePlan resolves the exact target and etcd endpoints for tu under
// cfg and computes a deterministic SHA-256 digest ("sha256:<hex>") used to
// bind approver confirmation to the exact executed endpoints and parameters.
func ComputeUpgradePlan(tu *v1alpha1.TalosUpgrade, cfg GrantConfig) (*UpgradePlan, error) {
	if tu == nil {
		return nil, errors.New("TalosUpgrade is nil")
	}
	if tu.UID == "" {
		return nil, errors.New("TalosUpgrade has empty UID")
	}

	resolved := make(map[string]string)
	var nodes []canonicalPlanNode
	var cpNode string

	switch tu.Spec.Operation {
	case v1alpha1.TalosOperationUpgradeK8s:
		allNames := SortedEndpointNames(cfg.Endpoints)
		if len(allNames) == 0 {
			return nil, errors.New("UpgradeK8s requires at least one configured endpoint")
		}
		nodes = make([]canonicalPlanNode, 0, len(allNames))
		for _, n := range allNames {
			ep := cfg.Endpoints[n]
			resolved[n] = ep
			nodes = append(nodes, canonicalPlanNode{Name: n, Endpoint: ep})
		}
		if len(tu.Spec.Nodes) > 0 {
			cpNode = tu.Spec.Nodes[0]
			if _, ok := cfg.Endpoints[cpNode]; !ok {
				return nil, fmt.Errorf("node %q is not in grant config.endpoints", cpNode)
			}
		} else {
			cpNode = allNames[0]
		}
	case v1alpha1.TalosOperationConfigPatch:
		// There is no executable ConfigPatch plan to approve.
		return nil, ErrConfigPatchPreviewOnly
	case v1alpha1.TalosOperationClearFence:
		allNames := SortedEndpointNames(cfg.Endpoints)
		if len(allNames) == 0 {
			return nil, errors.New("ClearFence requires at least one configured endpoint")
		}
		nodes = make([]canonicalPlanNode, 0, len(allNames))
		for _, n := range allNames {
			ep := cfg.Endpoints[n]
			resolved[n] = ep
			nodes = append(nodes, canonicalPlanNode{Name: n, Endpoint: ep})
		}
	default:
		nodes = make([]canonicalPlanNode, 0, len(tu.Spec.Nodes))
		for _, n := range tu.Spec.Nodes {
			ep, ok := cfg.Endpoints[n]
			if !ok {
				return nil, fmt.Errorf("node %q is not in grant config.endpoints", n)
			}
			resolved[n] = ep
			nodes = append(nodes, canonicalPlanNode{Name: n, Endpoint: ep})
		}
	}

	etcdMap := cfg.EffectiveEtcdEndpoints()
	etcdMemberEndpoints := make(map[string]string, len(etcdMap))
	etcdNodes := make([]canonicalPlanNode, 0, len(etcdMap))
	etcdEps := make([]string, 0, len(etcdMap))
	for _, n := range SortedEndpointNames(etcdMap) {
		ep := etcdMap[n]
		etcdMemberEndpoints[n] = ep
		etcdNodes = append(etcdNodes, canonicalPlanNode{Name: n, Endpoint: ep})
		etcdEps = append(etcdEps, ep)
	}
	slices.Sort(etcdEps)

	canon := canonicalUpgradePlan{
		Namespace:         tu.Namespace,
		Name:              tu.Name,
		UID:               string(tu.UID),
		Operation:         string(tu.Spec.Operation),
		Nodes:             nodes,
		ControlPlaneNode:  cpNode,
		EtcdEndpoints:     etcdEps,
		RequireFullQuorum: cfg.EffectiveRequireFullQuorum(),
		AllowPowercycle:   cfg.AllowPowercycle,
	}
	if tu.Spec.Operation != v1alpha1.TalosOperationNodeMaintenance && (tu.Spec.Maintenance != nil || cfg.Maintenance != nil) {
		if tu.Spec.Maintenance == nil || cfg.Maintenance == nil {
			return nil, errors.New("spec.maintenance and grant config.maintenance must both be set")
		}
		canon.Maintenance = &canonicalMaintenance{
			Procedure:     maintenance.Procedure,
			DryRun:        tu.Spec.Maintenance.DryRun,
			EtcdEndpoints: etcdNodes,
			Config:        *cfg.Maintenance,
		}
	}
	switch tu.Spec.Operation {
	case v1alpha1.TalosOperationUpgradeOS:
		canon.AllowedImagePattern = cfg.AllowedImagePattern
		step := cfg.EffectiveMaxMinorStep()
		canon.MaxMinorStep = &step
		if mv := cfg.EffectiveMaxVersion(); mv != nil {
			canon.MaxVersion = mv.String()
		}
		if tu.Spec.UpgradeOS != nil {
			canon.Image = tu.Spec.UpgradeOS.Image
			mode := tu.Spec.UpgradeOS.RebootMode
			if mode == "" {
				mode = v1alpha1.TalosRebootModeDefault
			}
			canon.RebootMode = string(mode)
		}
	case v1alpha1.TalosOperationUpgradeK8s:
		step := cfg.EffectiveMaxMinorStep()
		canon.MaxMinorStep = &step
		if mv := cfg.EffectiveMaxVersion(); mv != nil {
			canon.MaxVersion = mv.String()
		}
		if tu.Spec.UpgradeK8s != nil {
			if ver, err := ParseSemver(tu.Spec.UpgradeK8s.ToVersion); err == nil {
				canon.KubernetesVersion = ver.String()
			} else {
				canon.KubernetesVersion = tu.Spec.UpgradeK8s.ToVersion
			}
			canon.DryRun = tu.Spec.UpgradeK8s.DryRun
		}
	case v1alpha1.TalosOperationReboot:
		if tu.Spec.Reboot != nil {
			mode := tu.Spec.Reboot.Mode
			if mode == "" {
				mode = v1alpha1.TalosRebootModeDefault
			}
			canon.RebootMode = string(mode)
		}
	case v1alpha1.TalosOperationEtcdSnapshot:
		canon.MaxSnapshotBytes = cfg.EffectiveMaxSnapshotBytes()
	case v1alpha1.TalosOperationNodeMaintenance:
		nm, err := canonicalizeNodeMaintenance(tu, cfg, etcdNodes)
		if err != nil {
			return nil, err
		}
		canon.NodeMaintenance = nm
	case v1alpha1.TalosOperationClearFence:
		if tu.Spec.ClearFence == nil || tu.Spec.ClearFence.TargetUpgrade == "" {
			return nil, errors.New("ClearFence requires spec.clearFence.targetUpgrade")
		}
		ev := tu.Status.ClearFence
		if ev == nil || ev.TargetUpgrade == "" || ev.TargetUpgradeUID == "" {
			return nil, ErrClearFenceEvidencePending
		}
		if ev.TargetUpgrade != tu.Spec.ClearFence.TargetUpgrade {
			return nil, fmt.Errorf("ClearFence evidence target %q does not match spec.clearFence.targetUpgrade %q",
				ev.TargetUpgrade, tu.Spec.ClearFence.TargetUpgrade)
		}
		evNodes := make([]canonicalClearFenceNode, 0, len(ev.Nodes))
		for _, n := range ev.Nodes {
			var dispatched string
			if n.DispatchedAt != nil && !n.DispatchedAt.IsZero() {
				dispatched = n.DispatchedAt.UTC().Truncate(time.Second).Format(time.RFC3339)
			}
			var rebooted *bool
			if n.Rebooted != nil {
				b := *n.Rebooted
				rebooted = &b
			}
			evNodes = append(evNodes, canonicalClearFenceNode{
				Name:           n.Name,
				Endpoint:       n.Endpoint,
				DispatchedAt:   dispatched,
				TalosVersion:   n.TalosVersion,
				PreBootID:      n.PreBootID,
				PostBootID:     n.PostBootID,
				Rebooted:       rebooted,
				ServiceHealth:  n.ServiceHealth,
				EtcdMembership: n.EtcdMembership,
				EtcdHealth:     n.EtcdHealth,
				KubeNodeName:   n.KubeNodeName,
				KubeNodeReady:  n.KubeNodeReady,
				KubeletVersion: n.KubeletVersion,
			})
		}
		canon.ClearFence = &canonicalClearFencePlan{
			TargetUpgrade:    ev.TargetUpgrade,
			TargetUpgradeUID: string(ev.TargetUpgradeUID),
			TargetOperation:  string(ev.TargetOperation),
			TargetPhase:      string(ev.TargetPhase),
			GatheredAt:       ev.GatheredAt.UTC().Truncate(time.Second).Format(time.RFC3339),
			EtcdMembership:   ev.EtcdMembership,
			EtcdHealth:       ev.EtcdHealth,
			Nodes:            evNodes,
		}
	case v1alpha1.TalosOperationRollback:
		if tu.Spec.Rollback == nil || tu.Spec.Rollback.TargetUpgrade == "" || tu.Spec.Rollback.ToVersion == "" {
			return nil, errors.New("rollback requires spec.rollback.targetUpgrade and spec.rollback.toVersion")
		}
		if len(tu.Spec.Nodes) != 1 {
			return nil, errors.New("rollback requires exactly one node in spec.nodes")
		}
		ev := tu.Status.Rollback
		if ev == nil || ev.TargetUpgrade == "" || ev.TargetUpgradeUID == "" {
			return nil, ErrRollbackEvidencePending
		}
		if ev.TargetUpgrade != tu.Spec.Rollback.TargetUpgrade {
			return nil, fmt.Errorf("rollback evidence target %q does not match spec.rollback.targetUpgrade %q",
				ev.TargetUpgrade, tu.Spec.Rollback.TargetUpgrade)
		}
		targetNode := tu.Spec.Nodes[0]
		targetEP := resolved[targetNode]
		if ev.Node != targetNode {
			return nil, fmt.Errorf("rollback evidence node %q does not match spec.nodes[0] %q", ev.Node, targetNode)
		}
		if ev.Endpoint != targetEP {
			return nil, fmt.Errorf("rollback evidence endpoint %q does not match resolved endpoint %q", ev.Endpoint, targetEP)
		}
		specToVer, err := ParseSemver(tu.Spec.Rollback.ToVersion)
		if err != nil {
			return nil, fmt.Errorf("invalid Rollback toVersion %q: %w", tu.Spec.Rollback.ToVersion, err)
		}
		evCurVer, err := ParseSemver(ev.CurrentVersion)
		if err != nil {
			return nil, fmt.Errorf("invalid Rollback evidence currentVersion %q: %w", ev.CurrentVersion, err)
		}
		evToVer, err := ParseSemver(ev.RollbackVersion)
		if err != nil {
			return nil, fmt.Errorf("invalid Rollback evidence rollbackVersion %q: %w", ev.RollbackVersion, err)
		}
		if evToVer.Compare(specToVer) != 0 {
			return nil, fmt.Errorf("rollback evidence rollbackVersion %s does not match spec.rollback.toVersion %s", evToVer, specToVer)
		}
		if ev.NodeIdentity == "" {
			return nil, fmt.Errorf("rollback evidence is missing nodeIdentity for node %q", targetNode)
		}
		if ev.HardwareUUID == "" {
			return nil, fmt.Errorf("rollback evidence is missing hardwareUUID for node %q", targetNode)
		}
		peerEndpoints := make([]canonicalPlanNode, 0, len(cfg.Endpoints))
		for _, n := range SortedEndpointNames(cfg.Endpoints) {
			if n == targetNode {
				continue
			}
			peerEndpoints = append(peerEndpoints, canonicalPlanNode{Name: n, Endpoint: cfg.Endpoints[n]})
		}
		etcdNodeEndpoints := make([]canonicalPlanNode, 0, len(etcdMap))
		for _, n := range SortedEndpointNames(etcdMap) {
			etcdNodeEndpoints = append(etcdNodeEndpoints, canonicalPlanNode{Name: n, Endpoint: etcdMap[n]})
		}
		otherNodes := make([]canonicalRollbackPeer, 0, len(ev.OtherNodes))
		for _, p := range ev.OtherNodes {
			otherNodes = append(otherNodes, canonicalRollbackPeer{
				Name:          p.Name,
				Endpoint:      p.Endpoint,
				TalosVersion:  p.TalosVersion,
				ServiceHealth: p.ServiceHealth,
				EtcdHealth:    p.EtcdHealth,
				KubeNodeName:  p.KubeNodeName,
				KubeNodeReady: p.KubeNodeReady,
			})
		}
		canon.Rollback = &canonicalRollbackPlan{
			TargetUpgrade:     ev.TargetUpgrade,
			TargetUpgradeUID:  string(ev.TargetUpgradeUID),
			TargetPhase:       string(ev.TargetPhase),
			Node:              ev.Node,
			Endpoint:          ev.Endpoint,
			CurrentVersion:    evCurVer.String(),
			RollbackVersion:   evToVer.String(),
			SpecToVersion:     specToVer.String(),
			Reason:            tu.Spec.Rollback.Reason,
			GatheredAt:        ev.GatheredAt.UTC().Truncate(time.Second).Format(time.RFC3339),
			BootID:            ev.BootID,
			NodeIdentity:      ev.NodeIdentity,
			HardwareUUID:      ev.HardwareUUID,
			ServiceHealth:     ev.ServiceHealth,
			KubeNodeName:      ev.KubeNodeName,
			KubeNodeReady:     ev.KubeNodeReady,
			EtcdMembership:    ev.EtcdMembership,
			EtcdHealth:        ev.EtcdHealth,
			PeerEndpoints:     peerEndpoints,
			EtcdNodeEndpoints: etcdNodeEndpoints,
			OtherNodes:        otherNodes,
		}
	}

	raw, err := json.Marshal(canon)
	if err != nil {
		return nil, fmt.Errorf("marshal canonical TalosUpgrade plan: %w", err)
	}
	sum := sha256.Sum256(raw)
	return &UpgradePlan{
		canonical:            raw,
		Digest:               "sha256:" + hex.EncodeToString(sum[:]),
		Endpoints:            resolved,
		ControlPlaneNode:     cpNode,
		ControlPlaneEndpoint: resolved[cpNode],
		EtcdEndpoints:        etcdEps,
		EtcdMemberEndpoints:  etcdMemberEndpoints,
	}, nil
}

// FormatControllerTarget formats the immutable "<name>@<uid>" target string
// required by Tier 2 controller-mode AccessRequests.
func FormatControllerTarget(name string, uid types.UID) string {
	return name + "@" + string(uid)
}

// ParseControllerTarget parses and validates a Tier 2 "<name>@<uid>" target.
func ParseControllerTarget(target string) (string, types.UID, error) {
	name, uidStr, ok := strings.Cut(target, "@")
	if !ok || name == "" || uidStr == "" || strings.Contains(uidStr, "@") {
		return "", "", fmt.Errorf("target %q must have format \"<talosupgrade-name>@<uid>\"", target)
	}
	if errs := validation.IsDNS1123Subdomain(name); len(errs) > 0 {
		return "", "", fmt.Errorf("target %q has invalid TalosUpgrade name %q: %s", target, name, strings.Join(errs, "; "))
	}
	if !validUIDRe.MatchString(uidStr) {
		return "", "", fmt.Errorf("target %q has invalid TalosUpgrade UID %q", target, uidStr)
	}
	return name, types.UID(uidStr), nil
}

// ControllerGrantRef returns the AccessRequest.status.grantRef value binding
// a Tier 2 AccessRequest to a specific TalosUpgrade object and UID.
func ControllerGrantRef(namespace, name string, uid types.UID) string {
	return ControllerGrantRefPrefix + namespace + "/" + FormatControllerTarget(name, uid)
}

// ParseControllerGrantRef parses a Tier 2 grantRef ("talosupgrade/<ns>/<name>@<uid>")
// into the TalosUpgrade's namespace, name, and UID.
func ParseControllerGrantRef(grantRef string) (namespace, name string, uid types.UID, ok bool) {
	rest, found := strings.CutPrefix(grantRef, ControllerGrantRefPrefix)
	if !found {
		return "", "", "", false
	}
	ns, target, found := strings.Cut(rest, "/")
	if !found || ns == "" || target == "" || strings.Contains(target, "/") {
		return "", "", "", false
	}
	n, u, err := ParseControllerTarget(target)
	if err != nil {
		return "", "", "", false
	}
	return ns, n, u, true
}

// EndpointHost strips any optional :port suffix (and IPv6 brackets) from a
// Talos apid endpoint string.
func EndpointHost(ep string) string {
	if h, _, err := net.SplitHostPort(ep); err == nil {
		return h
	}
	return strings.Trim(ep, "[]")
}

// CanonicalEndpointHost returns a normalized host key for comparing endpoints:
// IP addresses (including IPv6 forms like fd00::0011 and IPv4-mapped IPv6) are
// canonicalized via netip.ParseAddr, and DNS hostnames are lowercased without a
// trailing dot.
func CanonicalEndpointHost(ep string) string {
	h := EndpointHost(ep)
	if addr, err := netip.ParseAddr(h); err == nil {
		return addr.Unmap().String()
	}
	return strings.ToLower(strings.TrimSuffix(h, "."))
}

// SortedEndpointNames returns the sorted logical node names from endpoints.
func SortedEndpointNames(endpoints map[string]string) []string {
	names := make([]string, 0, len(endpoints))
	for name := range endpoints {
		names = append(names, name)
	}
	slices.Sort(names)
	return names
}

func validateRoles(grantName string, roles []string) error {
	if len(roles) == 0 {
		return fmt.Errorf("grant %q requires at least one role in config.roles", grantName)
	}
	seen := make(map[string]struct{}, len(roles))
	for _, r := range roles {
		switch r {
		case RoleReader:
		case RoleEtcdBackup, RoleOperator:
			return fmt.Errorf("grant %q forbids role %q: %s allows EtcdSnapshot, which reads raw etcd containing Kubernetes Secrets including %s/%s; reboots and etcd snapshots belong in the in-cluster Tier 2 controller",
				grantName, r, r, DefaultCASecretNamespace, DefaultCASecretName)
		case RoleAdmin:
			return fmt.Errorf("grant %q forbids role %q: os:admin certificates are never issued to requesters; use the in-cluster upgrade controller", grantName, RoleAdmin)
		case RoleImpersonator:
			return fmt.Errorf("grant %q forbids internal Talos role %q", grantName, RoleImpersonator)
		default:
			return fmt.Errorf("grant %q has unsupported Talos role %q (allowed: %s)",
				grantName, r, RoleReader)
		}
		if _, dup := seen[r]; dup {
			return fmt.Errorf("grant %q lists duplicate role %q in config.roles", grantName, r)
		}
		seen[r] = struct{}{}
	}
	return nil
}

func validateEndpoints(grantName string, endpoints map[string]string) error {
	return validateEndpointMap(grantName, "config.endpoints", endpoints)
}

func validateEndpointMap(grantName, field string, endpoints map[string]string) error {
	if len(endpoints) == 0 {
		return fmt.Errorf("grant %q requires at least one entry in %s", grantName, field)
	}
	for node, addr := range endpoints {
		if !validNodeNameRe.MatchString(node) {
			return fmt.Errorf("grant %q has invalid node name %q in %s", grantName, node, field)
		}
		if err := validateEndpointAddress(addr); err != nil {
			return fmt.Errorf("grant %q has invalid endpoint %q for node %q in %s: %w", grantName, addr, node, field, err)
		}
	}
	return nil
}

func validateEndpointAddress(raw string) error {
	if raw == "" || strings.TrimSpace(raw) != raw {
		return errors.New("endpoint must be non-empty without surrounding whitespace")
	}
	if strings.ContainsAny(raw, " \t\r\n/\\") || strings.Contains(raw, "://") {
		return errors.New("endpoint must be an IP, host, or host:port without scheme or path")
	}
	if _, err := netip.ParseAddr(raw); err == nil {
		return nil
	}
	if _, err := netip.ParseAddrPort(raw); err == nil {
		return nil
	}
	host := raw
	if h, portStr, err := net.SplitHostPort(raw); err == nil {
		port, pErr := strconv.Atoi(portStr)
		if pErr != nil || port < 1 || port > 65535 {
			return fmt.Errorf("invalid port %q", portStr)
		}
		host = h
		if _, err := netip.ParseAddr(host); err == nil {
			return nil
		}
	}
	if !isValidHostname(host) {
		return errors.New("must be a valid IP address or RFC 1123 hostname")
	}
	return nil
}

func isValidHostname(host string) bool {
	if len(host) == 0 || len(host) > 253 {
		return false
	}
	host = strings.TrimSuffix(host, ".")
	if host == "" {
		return false
	}
	for _, label := range strings.Split(host, ".") {
		if !validHostLabelRe.MatchString(label) {
			return false
		}
	}
	return true
}

func endpointNodes(endpoints []string) []string {
	seen := make(map[string]struct{}, len(endpoints))
	nodes := make([]string, 0, len(endpoints))
	for _, ep := range endpoints {
		host := ep
		if h, _, err := net.SplitHostPort(ep); err == nil {
			host = h
		}
		if _, dup := seen[host]; dup {
			continue
		}
		seen[host] = struct{}{}
		nodes = append(nodes, host)
	}
	return nodes
}

func resolveEndpoints(grant v1alpha1.CatalogGrant, cfg GrantConfig, target string) ([]string, error) {
	switch grant.Target {
	case v1alpha1.TargetRequired:
		if target == "" {
			return nil, fmt.Errorf("grant %q requires a target node", grant.Name)
		}
		addr, ok := cfg.Endpoints[target]
		if !ok {
			return nil, fmt.Errorf("target node %q is not in grant %q config.endpoints", target, grant.Name)
		}
		return []string{addr}, nil
	case v1alpha1.TargetNone:
		if target != "" {
			return nil, fmt.Errorf("grant %q has target None and forbids target %q", grant.Name, target)
		}
		names := make([]string, 0, len(cfg.Endpoints))
		for name := range cfg.Endpoints {
			names = append(names, name)
		}
		slices.Sort(names)

		seen := make(map[string]struct{}, len(names))
		endpoints := make([]string, 0, len(names))
		for _, name := range names {
			addr := cfg.Endpoints[name]
			if _, dup := seen[addr]; dup {
				continue
			}
			seen[addr] = struct{}{}
			endpoints = append(endpoints, addr)
		}
		return endpoints, nil
	default:
		return nil, fmt.Errorf("grant %q has unknown target mode %q", grant.Name, grant.Target)
	}
}
