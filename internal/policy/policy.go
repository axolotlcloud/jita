// Package policy defines the shared conventions and Catalog validation rules
// enforced by jita.
package policy

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"slices"
	"time"

	"k8s.io/apimachinery/pkg/types"

	"github.com/axolotlcloud/jita/api/v1alpha1"
)

const (
	// DefaultNamespace is the namespace where AccessRequests and the controller live.
	DefaultNamespace = "jita"

	// DefaultSubjectName is the ServiceAccount name that receives granted bindings.
	DefaultSubjectName = "devbox"

	// DefaultSubjectNamespace is the namespace of the ServiceAccount that receives granted bindings.
	DefaultSubjectNamespace = "devbox"

	// LabelManagedBy marks RBAC bindings created and managed by jita.
	LabelManagedBy = "app.kubernetes.io/managed-by"
	// ManagedByValue is the value of LabelManagedBy for jita-managed bindings.
	ManagedByValue = "jita"

	// LabelRole records the Catalog role name on a managed binding.
	LabelRole = "jita.axolotl.cloud/role"
	// LabelRequest records the AccessRequest name on a managed binding.
	LabelRequest = "jita.axolotl.cloud/request"
	// LabelKyvernoTTL tells Kyverno when to clean up a managed binding.
	LabelKyvernoTTL = "cleanup.kyverno.io/ttl"

	// AnnotationReason records the AccessRequest reason on a managed binding.
	AnnotationReason = "jita.axolotl.cloud/reason"

	// MaxDuration is the hard upper bound for any grant duration.
	MaxDuration = 24 * time.Hour

	// DefaultPendingTimeout is how long a Pending request may wait for approval before expiring.
	DefaultPendingTimeout = time.Hour
)

// AlwaysForbiddenNamespaces are refused by jita regardless of Catalog configuration.
var AlwaysForbiddenNamespaces = []string{"jita", "kyverno", "kube-system"}

// SubjectUsername returns the Kubernetes username for a ServiceAccount.
func SubjectUsername(namespace, name string) string {
	return fmt.Sprintf("system:serviceaccount:%s:%s", namespace, name)
}

// IsForbiddenNamespace reports whether ns is forbidden either unconditionally
// or by the Catalog's forbiddenNamespaces list.
func IsForbiddenNamespace(ns string, catalogForbidden []string) bool {
	return slices.Contains(AlwaysForbiddenNamespaces, ns) || slices.Contains(catalogForbidden, ns)
}

// ValidatedRequest holds the resolved CatalogRole and effective duration for a
// validated AccessRequestSpec.
type ValidatedRequest struct {
	Role     v1alpha1.CatalogRole
	Duration time.Duration
}

// ValidateRequest validates spec against catalog and jita's built-in security
// invariants.
func ValidateRequest(spec v1alpha1.AccessRequestSpec, catalog *v1alpha1.Catalog) (*ValidatedRequest, error) {
	if catalog == nil {
		return nil, errors.New("catalog is nil")
	}

	var role v1alpha1.CatalogRole
	found := false
	for _, r := range catalog.Spec.Roles {
		if r.Name == spec.Role {
			role = r
			found = true
			break
		}
	}
	if !found {
		return nil, fmt.Errorf("role %q is not in the Catalog", spec.Role)
	}
	if role.ClusterRole == "" {
		return nil, fmt.Errorf("role %q has an empty clusterRole in the Catalog", role.Name)
	}

	switch role.Scope {
	case v1alpha1.ScopeNamespace:
		if spec.Namespace == "" {
			return nil, fmt.Errorf("role %q is namespace-scoped and requires spec.namespace", role.Name)
		}
		if IsForbiddenNamespace(spec.Namespace, catalog.Spec.ForbiddenNamespaces) {
			return nil, fmt.Errorf("namespace %q is forbidden", spec.Namespace)
		}
	case v1alpha1.ScopeCluster:
		if spec.Namespace != "" {
			return nil, fmt.Errorf("role %q is cluster-scoped and forbids spec.namespace", role.Name)
		}
	default:
		return nil, fmt.Errorf("role %q has unknown scope %q", role.Name, role.Scope)
	}

	if role.MaxDuration.Duration <= 0 || role.MaxDuration.Duration > MaxDuration {
		return nil, fmt.Errorf("role %q has invalid maxDuration %s", role.Name, role.MaxDuration.Duration)
	}

	effective := role.DefaultDuration.Duration
	if spec.Duration != nil {
		effective = spec.Duration.Duration
	}
	if effective <= 0 {
		return nil, fmt.Errorf("duration must be positive, got %s", effective)
	}
	if effective > role.MaxDuration.Duration {
		return nil, fmt.Errorf("duration %s exceeds maxDuration %s for role %q", effective, role.MaxDuration.Duration, role.Name)
	}
	if effective > MaxDuration {
		return nil, fmt.Errorf("duration %s exceeds hard maximum %s", effective, MaxDuration)
	}

	return &ValidatedRequest{
		Role:     role,
		Duration: effective,
	}, nil
}

// BindingName returns the deterministic binding name jita-<role>-<short id>
// derived from the AccessRequest UID.
func BindingName(role string, uid types.UID) string {
	sum := sha256.Sum256([]byte(uid))
	shortID := hex.EncodeToString(sum[:4])
	return fmt.Sprintf("jita-%s-%s", role, shortID)
}

// FormatTTL formats a positive duration as a compact Go duration string
// suitable for the cleanup.kyverno.io/ttl label. Sub-second positive durations
// are rounded up to 1s; durations >= 1s are truncated to whole seconds so the
// TTL never exceeds the remaining grant time.
func FormatTTL(d time.Duration) string {
	if d < time.Second {
		return "1s"
	}
	d = d.Truncate(time.Second)
	h := d / time.Hour
	d -= h * time.Hour
	m := d / time.Minute
	d -= m * time.Minute
	s := d / time.Second

	switch {
	case h > 0 && m == 0 && s == 0:
		return fmt.Sprintf("%dh", h)
	case h > 0 && s == 0:
		return fmt.Sprintf("%dh%dm", h, m)
	case h > 0:
		return fmt.Sprintf("%dh%dm%ds", h, m, s)
	case m > 0 && s == 0:
		return fmt.Sprintf("%dm", m)
	case m > 0:
		return fmt.Sprintf("%dm%ds", m, s)
	default:
		return fmt.Sprintf("%ds", s)
	}
}
