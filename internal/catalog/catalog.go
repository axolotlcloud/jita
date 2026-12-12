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

// GrantTargetMode returns g.Target when it is a recognized TargetMode.
func GrantTargetMode(g v1alpha1.CatalogGrant) (v1alpha1.TargetMode, bool) {
	switch g.Target {
	case v1alpha1.TargetRequired, v1alpha1.TargetNone:
		return g.Target, true
	default:
		return "", false
	}
}

// ResolveTargetMode returns the effective TargetMode for grant given the
// target modes supported by its AccessProvider. When grant.Target is omitted,
// a provider with a single supported mode supplies that mode; a provider with
// multiple modes requires grant.Target to be set.
func ResolveTargetMode(grant v1alpha1.CatalogGrant, supported []v1alpha1.TargetMode) (mode v1alpha1.TargetMode, reason, message string, ok bool) {
	if grant.Target == "" {
		switch len(supported) {
		case 1:
			if supported[0] == v1alpha1.TargetRequired || supported[0] == v1alpha1.TargetNone {
				return supported[0], "", "", true
			}
			return "", "UnsupportedTargetMode", fmt.Sprintf("access provider %q has unknown target mode %q", grant.Provider, supported[0]), false
		case 0:
			return "", "UnsupportedTargetMode", fmt.Sprintf("access provider %q declares no supported target modes", grant.Provider), false
		default:
			return "", "TargetModeRequired", fmt.Sprintf("grant %q must set target because access provider %q supports multiple target modes", grant.Name, grant.Provider), false
		}
	}
	mode, valid := GrantTargetMode(grant)
	if !valid || !slices.Contains(supported, mode) {
		return "", "UnsupportedTargetMode", fmt.Sprintf("access provider %q does not support target mode %q", grant.Provider, grant.Target), false
	}
	return mode, "", "", true
}

// EffectiveTargetMode resolves grant's effective target mode using ap when
// available, falling back to ac.Status.Providers and then grant.Target.
func EffectiveTargetMode(grant v1alpha1.CatalogGrant, ap *v1alpha1.AccessProvider, ac *v1alpha1.AccessCatalog) (v1alpha1.TargetMode, bool) {
	if ap != nil {
		mode, _, _, ok := ResolveTargetMode(grant, ap.Spec.Target.Modes)
		return mode, ok
	}
	if ac != nil {
		if binding, found := ac.Status.Providers[grant.Provider]; found {
			mode, _, _, ok := ResolveTargetMode(grant, binding.TargetModes)
			return mode, ok
		}
	}
	return GrantTargetMode(grant)
}

// TargetDisplayName returns the AccessProvider's target display label, or
// "target" when none is configured.
func TargetDisplayName(ap *v1alpha1.AccessProvider) string {
	if ap != nil && ap.Spec.Target.DisplayName != "" {
		return ap.Spec.Target.DisplayName
	}
	return "target"
}

// GrantAccepted reports whether ap is registered, supports grant's effective
// target mode, and reports a current Accepted=True condition for grant matching
// ac's UID and generation.
func GrantAccepted(ap *v1alpha1.AccessProvider, grant v1alpha1.CatalogGrant, ac *v1alpha1.AccessCatalog) (accepted bool, reason, message string) {
	if ap == nil {
		return false, "ProviderNotRegistered", fmt.Sprintf("access provider %q is not registered", grant.Provider)
	}
	if _, reason, msg, ok := ResolveTargetMode(grant, ap.Spec.Target.Modes); !ok {
		return false, reason, msg
	}
	if ac == nil {
		return false, "StaleValidation", "access catalog is missing"
	}
	if ac.UID != "" && ap.Status.ObservedCatalogUID != string(ac.UID) {
		return false, "StaleValidation", fmt.Sprintf("access provider %q validated catalog UID %q, waiting for UID %q", grant.Provider, ap.Status.ObservedCatalogUID, ac.UID)
	}
	if ac.Generation > 0 && ap.Status.ObservedCatalogGeneration != ac.Generation {
		return false, "StaleValidation", fmt.Sprintf("access provider %q validated catalog generation %d, waiting for generation %d", grant.Provider, ap.Status.ObservedCatalogGeneration, ac.Generation)
	}
	for _, gs := range ap.Status.Grants {
		if gs.Name != grant.Name {
			continue
		}
		if ac.UID != "" && gs.ObservedCatalogUID != string(ac.UID) {
			return false, "StaleValidation", fmt.Sprintf("access provider %q validated grant %q for catalog UID %q, waiting for UID %q", grant.Provider, grant.Name, gs.ObservedCatalogUID, ac.UID)
		}
		for _, c := range gs.Conditions {
			if c.Type != v1alpha1.ConditionAccepted {
				continue
			}
			if ac.Generation > 0 && c.ObservedGeneration != ac.Generation {
				return false, "StaleValidation", fmt.Sprintf("access provider %q validated catalog generation %d, waiting for generation %d", grant.Provider, c.ObservedGeneration, ac.Generation)
			}
			return c.Status == "True", c.Reason, c.Message
		}
	}
	return false, "NotValidated", fmt.Sprintf("access provider %q has not validated grant %q yet", grant.Provider, grant.Name)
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

type ValidatedRequest struct {
	Grant     v1alpha1.CatalogGrant
	Requester v1alpha1.ServiceAccountReference
	Duration  time.Duration
}

func ValidateRequest(spec v1alpha1.AccessRequestSpec, ac *v1alpha1.AccessCatalog, ap *v1alpha1.AccessProvider) (*ValidatedRequest, error) {
	if ac == nil {
		return nil, errors.New("access catalog is nil")
	}
	if spec.Requester.Name == "" || spec.Requester.Namespace == "" {
		return nil, errors.New("spec.requester must specify both name and namespace")
	}

	grant, found := FindGrant(ac, spec.Grant)
	if !found {
		return nil, fmt.Errorf("grant %q is not in the AccessCatalog", spec.Grant)
	}
	if grant.Provider == "" {
		return nil, fmt.Errorf("grant %q has an empty provider in the AccessCatalog", grant.Name)
	}
	if !IsSubject(ac, spec.Grant, spec.Requester, spec.Subject) {
		return nil, fmt.Errorf("requester %s/%s does not satisfy subject entry %q for grant %q in the AccessCatalog",
			spec.Requester.Namespace, spec.Requester.Name, spec.Subject.Entry, spec.Grant)
	}

	var mode v1alpha1.TargetMode
	switch {
	case ap != nil:
		m, _, msg, ok := ResolveTargetMode(grant, ap.Spec.Target.Modes)
		if !ok {
			return nil, errors.New(msg)
		}
		mode = m
	case ac.Status.Providers != nil:
		if binding, hasBinding := ac.Status.Providers[grant.Provider]; hasBinding {
			m, _, msg, ok := ResolveTargetMode(grant, binding.TargetModes)
			if !ok {
				return nil, errors.New(msg)
			}
			mode = m
		}
	}
	if mode == "" {
		if grant.Target == "" {
			return nil, fmt.Errorf("grant %q omits target and access provider %q target modes are unknown", grant.Name, grant.Provider)
		}
		m, ok := GrantTargetMode(grant)
		if !ok {
			return nil, fmt.Errorf("grant %q has unknown target mode %q", grant.Name, grant.Target)
		}
		mode = m
	}
	grant.Target = mode

	switch mode {
	case v1alpha1.TargetRequired:
		if spec.Target == "" {
			return nil, fmt.Errorf("grant %q requires spec.target", grant.Name)
		}
	case v1alpha1.TargetNone:
		if spec.Target != "" {
			return nil, fmt.Errorf("grant %q forbids spec.target", grant.Name)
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
