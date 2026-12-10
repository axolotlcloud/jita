// Package catalog defines shared conventions and provider-agnostic AccessCatalog
// validation rules.
package catalog

import (
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/axolotlcloud/jita/api/v1alpha1"
)

const (
	DefaultNamespace      = "jita"
	MaxDuration           = 24 * time.Hour
	DefaultPendingTimeout = time.Hour
)

const serviceAccountUsernamePrefix = "system:serviceaccount:"

// ServiceAccountUsername returns the username the API server assigns to ref.
func ServiceAccountUsername(ref v1alpha1.ServiceAccountReference) string {
	return serviceAccountUsernamePrefix + ref.Namespace + ":" + ref.Name
}

// ParseServiceAccountUsername parses system:serviceaccount:<namespace>:<name>.
func ParseServiceAccountUsername(username string) (v1alpha1.ServiceAccountReference, bool) {
	rest, ok := strings.CutPrefix(username, serviceAccountUsernamePrefix)
	if !ok {
		return v1alpha1.ServiceAccountReference{}, false
	}
	namespace, name, ok := strings.Cut(rest, ":")
	if !ok || namespace == "" || name == "" || strings.Contains(name, ":") {
		return v1alpha1.ServiceAccountReference{}, false
	}
	return v1alpha1.ServiceAccountReference{Namespace: namespace, Name: name}, true
}

// IsSubject reports whether ref is one of the catalog's subjects.
func IsSubject(ac *v1alpha1.AccessCatalog, ref v1alpha1.ServiceAccountReference) bool {
	return ac != nil && slices.Contains(ac.Spec.Subjects, ref)
}

// IsSubjectUsername reports whether username belongs to one of the catalog's subjects.
func IsSubjectUsername(ac *v1alpha1.AccessCatalog, username string) bool {
	ref, ok := ParseServiceAccountUsername(username)
	return ok && IsSubject(ac, ref)
}

func FindGrant(ac *v1alpha1.AccessCatalog, name string) (v1alpha1.CatalogGrant, bool) {
	if ac == nil {
		return v1alpha1.CatalogGrant{}, false
	}
	for _, g := range ac.Spec.Grants {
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
	Grant     v1alpha1.CatalogGrant
	Requester v1alpha1.ServiceAccountReference
	Duration  time.Duration
}

func ValidateRequest(spec v1alpha1.AccessRequestSpec, ac *v1alpha1.AccessCatalog) (*ValidatedRequest, error) {
	if ac == nil {
		return nil, errors.New("access catalog is nil")
	}
	if spec.Requester.Name == "" || spec.Requester.Namespace == "" {
		return nil, errors.New("spec.requester must specify both name and namespace")
	}
	if !IsSubject(ac, spec.Requester) {
		return nil, fmt.Errorf("requester %s/%s is not a subject of the AccessCatalog", spec.Requester.Namespace, spec.Requester.Name)
	}

	grant, found := FindGrant(ac, spec.Grant)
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
		Grant:     grant,
		Requester: spec.Requester,
		Duration:  effective,
	}, nil
}
