// Package catalog defines shared conventions and provider-agnostic AccessCatalog
// validation rules.
package catalog

import (
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/axolotlcloud/jita/api/v1alpha1"
)

const (
	DefaultNamespace      = "jita"
	MaxDuration           = 24 * time.Hour
	DefaultPendingTimeout = time.Hour
)

func SubjectUsername(namespace, name string) string {
	return fmt.Sprintf("system:serviceaccount:%s:%s", namespace, name)
}

func FindGrant(ap *v1alpha1.AccessCatalog, name string) (v1alpha1.CatalogGrant, bool) {
	if ap == nil {
		return v1alpha1.CatalogGrant{}, false
	}
	for _, g := range ap.Spec.Grants {
		if g.Name == name {
			return g, true
		}
	}
	return v1alpha1.CatalogGrant{}, false
}

// EffectiveTargetMode returns grant.Target.Mode, defaulting to TargetModeNone
// when grant.Target is omitted.
func EffectiveTargetMode(grant v1alpha1.CatalogGrant) v1alpha1.TargetMode {
	if grant.Target == nil {
		return v1alpha1.TargetModeNone
	}
	return grant.Target.Mode
}

type ValidatedRequest struct {
	Grant    v1alpha1.CatalogGrant
	Subject  v1alpha1.CatalogSubject
	Duration time.Duration
}

func ValidateRequest(spec v1alpha1.AccessRequestSpec, ap *v1alpha1.AccessCatalog) (*ValidatedRequest, error) {
	if ap == nil {
		return nil, errors.New("access catalog is nil")
	}
	if ap.Spec.Subject.Name == "" || ap.Spec.Subject.Namespace == "" {
		return nil, errors.New("access catalog spec.subject must specify both name and namespace")
	}

	grant, found := FindGrant(ap, spec.Grant)
	if !found {
		return nil, fmt.Errorf("grant %q is not in the AccessCatalog", spec.Grant)
	}
	if grant.Provider == "" {
		return nil, fmt.Errorf("grant %q has an empty provider in the AccessCatalog", grant.Name)
	}

	mode := EffectiveTargetMode(grant)
	switch mode {
	case v1alpha1.TargetModeRequired:
		if spec.Target == "" {
			return nil, fmt.Errorf("grant %q requires spec.target", grant.Name)
		}
	case v1alpha1.TargetModeNone:
		if spec.Target != "" {
			return nil, fmt.Errorf("grant %q forbids spec.target", grant.Name)
		}
	case v1alpha1.TargetModeOptional:
	default:
		return nil, fmt.Errorf("grant %q has unknown target mode %q", grant.Name, mode)
	}

	if spec.Target != "" && grant.Target != nil {
		if slices.Contains(grant.Target.Forbidden, spec.Target) {
			return nil, fmt.Errorf("target %q is forbidden for grant %q", spec.Target, grant.Name)
		}
		if len(grant.Target.Allowed) > 0 && !slices.Contains(grant.Target.Allowed, spec.Target) {
			return nil, fmt.Errorf("target %q is not allowed for grant %q", spec.Target, grant.Name)
		}
	}

	if grant.MaxDuration.Duration <= 0 || grant.MaxDuration.Duration > MaxDuration {
		return nil, fmt.Errorf("grant %q has invalid maxDuration %s", grant.Name, grant.MaxDuration.Duration)
	}

	effective := grant.DefaultDuration.Duration
	if spec.Duration != nil {
		effective = spec.Duration.Duration
	}
	if effective <= 0 {
		return nil, fmt.Errorf("duration must be positive, got %s", effective)
	}
	if effective > grant.MaxDuration.Duration {
		return nil, fmt.Errorf("duration %s exceeds maxDuration %s for grant %q", effective, grant.MaxDuration.Duration, grant.Name)
	}
	if effective > MaxDuration {
		return nil, fmt.Errorf("duration %s exceeds hard maximum %s", effective, MaxDuration)
	}

	return &ValidatedRequest{
		Grant:    grant,
		Subject:  ap.Spec.Subject,
		Duration: effective,
	}, nil
}
