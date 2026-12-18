package talos

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"slices"
	"time"

	"github.com/axolotlcloud/jita/api/v1alpha1"
	"github.com/axolotlcloud/jita/internal/catalog"
)

const (
	BreakGlassMaxDuration = 30 * time.Minute
	BreakGlassSignInAge   = 5 * time.Minute
)

type BreakGlassPlan struct {
	Endpoints []string
	Duration  time.Duration
	Digest    string
}

// ResolveBreakGlass returns the plan for a valid break-glass request, or nil
// for a grant that does not request break-glass access.
func ResolveBreakGlass(req *v1alpha1.AccessRequest, grant v1alpha1.CatalogGrant) (*BreakGlassPlan, error) {
	if grant.Provider != ProviderName {
		return nil, nil
	}
	cfg, err := parseConfig(grant)
	if err != nil || !cfg.BreakGlass {
		return nil, err
	}
	return resolveBreakGlass(req, grant, cfg)
}

func resolveBreakGlass(req *v1alpha1.AccessRequest, grant v1alpha1.CatalogGrant, cfg GrantConfig) (*BreakGlassPlan, error) {
	endpoints, err := resolveEndpoints(grant, cfg, req.Spec.Target)
	if err != nil {
		return nil, err
	}
	d := grant.DefaultDuration.Duration
	if req.Spec.Duration != nil {
		d = req.Spec.Duration.Duration
	}
	if d <= 0 || d > grant.MaxDuration.Duration || d > BreakGlassMaxDuration {
		return nil, fmt.Errorf("break-glass duration must be positive and within grant %q maxDuration", grant.Name)
	}
	// Keep this digest separate from controller-mode TalosUpgrade plans.
	encoded, err := json.Marshal(struct {
		Kind      string
		Endpoints []string
		Duration  time.Duration
	}{"talos-break-glass", endpoints, d})
	if err != nil {
		return nil, fmt.Errorf("encode break-glass plan: %w", err)
	}
	return &BreakGlassPlan{Endpoints: endpoints, Duration: d, Digest: fmt.Sprintf("sha256:%x", sha256.Sum256(encoded))}, nil
}

// BreakGlassNodes supplies lifecycle metadata to the request controller. Invalid
// grants and requests are handled separately by provider validation.
func (p *Provider) BreakGlassNodes(req *v1alpha1.AccessRequest, grant v1alpha1.CatalogGrant) []string {
	plan, err := ResolveBreakGlass(req, grant)
	if err != nil || plan == nil {
		return nil
	}
	return plan.Endpoints
}

func (plan *BreakGlassPlan) validateApprovals(req *v1alpha1.AccessRequest, now time.Time) error {
	if !slices.Equal(req.Status.BreakGlassNodes, plan.Endpoints) {
		return fmt.Errorf("BREAK-GLASS node endpoints changed or were not recorded; create a new request")
	}
	if len(req.Status.Approvals) == 0 {
		return fmt.Errorf("BREAK-GLASS requires an external approval with a sign-in within five minutes")
	}
	for _, ap := range req.Status.Approvals {
		if !catalog.ApprovalHasFreshSignIn(ap, BreakGlassSignInAge) ||
			ap.At.Before(&req.CreationTimestamp) || ap.At.After(now.Add(catalog.MaxAgeClockSkew)) {
			return fmt.Errorf("BREAK-GLASS requires an external approval with a sign-in within five minutes")
		}
		if ap.PlanDigest != plan.Digest {
			return fmt.Errorf("BREAK-GLASS approval does not match the confirmed plan")
		}
	}
	return nil
}
