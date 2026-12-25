package talos

import (
	"context"
	"fmt"
	"slices"

	"github.com/axolotlcloud/jita/api/v1alpha1"
)

// ValidateAutoApprove accepts a grant's autoApprove opt-in only for a
// cert-mode grant that issues an os:reader-only certificate without
// break-glass. Every other configuration, including controller mode and any
// other role, is refused.
func (p *Provider) ValidateAutoApprove(_ context.Context, grant v1alpha1.CatalogGrant) error {
	return ValidateAutoApprove(grant)
}

// ValidateAutoApprove is the provider-side read-only proof behind
// Provider.ValidateAutoApprove.
func ValidateAutoApprove(grant v1alpha1.CatalogGrant) error {
	if grant.AutoApprove == nil {
		return fmt.Errorf("autoApprove refused: grant %q does not set autoApprove", grant.Name)
	}
	switch grant.Target {
	case v1alpha1.TargetRequired, v1alpha1.TargetNone:
	default:
		return fmt.Errorf("autoApprove refused: grant %q has unknown target mode %q", grant.Name, grant.Target)
	}
	cfg, err := parseConfig(grant)
	if err != nil {
		return fmt.Errorf("autoApprove refused: %w", err)
	}
	return autoApproveRefusal(grant.Name, cfg)
}

// autoApproveRefusal checks a parsed config independently of parseConfig's
// role rules, so relaxing those rules can't widen auto-approval.
func autoApproveRefusal(grantName string, cfg GrantConfig) error {
	if mode := cfg.EffectiveMode(); mode != ModeCert {
		return fmt.Errorf("autoApprove refused: grant %q uses mode %q; only mode %q grants with roles [%s] are read-only",
			grantName, mode, ModeCert, RoleReader)
	}
	if cfg.BreakGlass {
		return fmt.Errorf("autoApprove refused: grant %q is BREAK-GLASS", grantName)
	}
	if !slices.Equal(cfg.Roles, []string{RoleReader}) {
		return fmt.Errorf("autoApprove refused: grant %q has roles %v; only exactly [%s] is read-only",
			grantName, cfg.Roles, RoleReader)
	}
	return nil
}
