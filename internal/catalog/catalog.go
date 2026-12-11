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

// TargetDisplayName returns the AccessProvider's target display label, or
// "target" when none is configured.
func TargetDisplayName(ap *v1alpha1.AccessProvider) string {
	if ap != nil && ap.Spec.Target.DisplayName != "" {
		return ap.Spec.Target.DisplayName
	}
	return "target"
}

// GrantAccepted reports whether ap is registered, supports grant's target
// mode, and reports a current Accepted=True condition for grant matching
// ac's UID and generation.
func GrantAccepted(ap *v1alpha1.AccessProvider, grant v1alpha1.CatalogGrant, ac *v1alpha1.AccessCatalog) (accepted bool, reason, message string) {
	if ap == nil {
		return false, "ProviderNotRegistered", fmt.Sprintf("access provider %q is not registered", grant.Provider)
	}
	mode, ok := GrantTargetMode(grant)
	if !ok || !slices.Contains(ap.Spec.Target.Modes, mode) {
		return false, "UnsupportedTargetMode", fmt.Sprintf("access provider %q does not support target mode %q", grant.Provider, mode)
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

func ValidateRequest(spec v1alpha1.AccessRequestSpec, ac *v1alpha1.AccessCatalog) (*ValidatedRequest, error) {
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

	switch grant.Target {
	case v1alpha1.TargetRequired:
		if spec.Target == "" {
			return nil, fmt.Errorf("grant %q requires spec.target", grant.Name)
		}
	case v1alpha1.TargetNone:
		if spec.Target != "" {
			return nil, fmt.Errorf("grant %q forbids spec.target", grant.Name)
		}
	default:
		return nil, fmt.Errorf("grant %q has unknown target mode %q", grant.Name, grant.Target)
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
