// Package policy defines shared conventions and Catalog validation rules.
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
	DefaultNamespace = "jita"

	LabelManagedBy  = "app.kubernetes.io/managed-by"
	ManagedByValue  = "jita"
	LabelRole       = "jita.axolotl.cloud/role"
	LabelRequest    = "jita.axolotl.cloud/request"
	LabelKyvernoTTL = "cleanup.kyverno.io/ttl"

	AnnotationReason = "jita.axolotl.cloud/reason"

	MaxDuration           = 24 * time.Hour
	DefaultPendingTimeout = time.Hour
)

// AlwaysForbiddenNamespaces are refused regardless of Catalog configuration.
var AlwaysForbiddenNamespaces = []string{"jita", "kyverno", "kube-system"}

func SubjectUsername(namespace, name string) string {
	return fmt.Sprintf("system:serviceaccount:%s:%s", namespace, name)
}

func IsForbiddenNamespace(ns string, catalogForbidden []string) bool {
	return slices.Contains(AlwaysForbiddenNamespaces, ns) || slices.Contains(catalogForbidden, ns)
}

type ValidatedRequest struct {
	Role     v1alpha1.CatalogRole
	Subject  v1alpha1.CatalogSubject
	Duration time.Duration
}

func ValidateRequest(spec v1alpha1.AccessRequestSpec, catalog *v1alpha1.Catalog) (*ValidatedRequest, error) {
	if catalog == nil {
		return nil, errors.New("catalog is nil")
	}
	if catalog.Spec.Subject.Name == "" || catalog.Spec.Subject.Namespace == "" {
		return nil, errors.New("catalog spec.subject must specify both name and namespace")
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
		Subject:  catalog.Spec.Subject,
		Duration: effective,
	}, nil
}

// BindingName returns jita-<role>-<short id> derived from the request UID so
// recreated requests with the same name never collide with prior bindings.
func BindingName(role string, uid types.UID) string {
	sum := sha256.Sum256([]byte(uid))
	shortID := hex.EncodeToString(sum[:4])
	return fmt.Sprintf("jita-%s-%s", role, shortID)
}

// FormatTTL formats a positive duration for cleanup.kyverno.io/ttl. Durations
// >= 1s are truncated to whole seconds so the TTL never exceeds expiresAt.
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
