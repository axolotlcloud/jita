package talos

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/types"

	"github.com/axolotlcloud/jita/api/v1alpha1"
)

const (
	// DefaultBootLineageNamespace is the controller-owned namespace storing the
	// durable per-node boot lineage ConfigMap. Requesters have no RBAC in this
	// namespace.
	DefaultBootLineageNamespace = DefaultCASecretNamespace

	// DefaultBootLineageConfigMapName is the ConfigMap holding the latest
	// boot-entry-changing dispatch (UpgradeOS or Rollback) per verified Talos
	// node identity.
	DefaultBootLineageConfigMapName = "jita-talos-boot-lineage"
)

// BootLineageKey returns the NamespacedName of the controller-owned per-node
// boot lineage ConfigMap.
func BootLineageKey() types.NamespacedName {
	return types.NamespacedName{
		Namespace: DefaultBootLineageNamespace,
		Name:      DefaultBootLineageConfigMapName,
	}
}

// BootLineageLabels returns standard ownership labels attached to the
// controller-owned boot lineage ConfigMap.
func BootLineageLabels() map[string]string {
	return map[string]string{
		"app.kubernetes.io/managed-by": "jita",
		"app.kubernetes.io/part-of":    "jita",
		"jita.axolotl.cloud/component": "talos-boot-lineage",
	}
}

// BootLineageEntry records the most recent boot-entry-changing dispatch
// (UpgradeOS or Rollback) for a single machine identified by its stable SMBIOS
// hardware UUID (with the Talos hostname recorded alongside for display).
type BootLineageEntry struct {
	HardwareUUID    string                         `json:"hardwareUUID"`
	NodeIdentity    string                         `json:"nodeIdentity,omitempty"`
	TalosUpgradeUID types.UID                      `json:"talosUpgradeUID"`
	Operation       v1alpha1.TalosUpgradeOperation `json:"operation"`
	DispatchedAt    time.Time                      `json:"dispatchedAt"`
}

// BootLineageDataKey returns the deterministic, Kubernetes-safe ConfigMap data
// key for hardwareUUID.
func BootLineageDataKey(hardwareUUID string) string {
	sum := sha256.Sum256([]byte(hardwareUUID))
	return "sha256." + hex.EncodeToString(sum[:])
}

// ValidateBootLineageEntry checks that entry has all required fields for a
// boot-entry-changing dispatch.
func ValidateBootLineageEntry(entry BootLineageEntry) error {
	if entry.HardwareUUID == "" {
		return errors.New("boot lineage entry is missing hardwareUUID")
	}
	if entry.TalosUpgradeUID == "" {
		return errors.New("boot lineage entry is missing talosUpgradeUID")
	}
	switch entry.Operation {
	case v1alpha1.TalosOperationUpgradeOS, v1alpha1.TalosOperationRollback, v1alpha1.TalosOperationNodeMaintenance:
	default:
		return fmt.Errorf("boot lineage entry has unsupported operation %q", entry.Operation)
	}
	if entry.DispatchedAt.IsZero() {
		return errors.New("boot lineage entry is missing dispatchedAt")
	}
	return nil
}

// SetBootLineageEntry writes entry into cm keyed strictly by entry.HardwareUUID.
func SetBootLineageEntry(cm *corev1.ConfigMap, entry BootLineageEntry) error {
	if cm == nil {
		return errors.New("boot lineage ConfigMap is nil")
	}
	if err := ValidateBootLineageEntry(entry); err != nil {
		return err
	}
	entry.DispatchedAt = entry.DispatchedAt.UTC()
	raw, err := json.Marshal(entry)
	if err != nil {
		return fmt.Errorf("marshal boot lineage entry: %w", err)
	}
	if cm.Data == nil {
		cm.Data = make(map[string]string)
	}
	cm.Data[BootLineageDataKey(entry.HardwareUUID)] = string(raw)
	return nil
}

// GetBootLineageEntry decodes and validates the boot lineage entry for
// hardwareUUID from cm. It returns (zero, false, nil) when cm is nil or no
// entry exists for hardwareUUID.
func GetBootLineageEntry(cm *corev1.ConfigMap, hardwareUUID string) (BootLineageEntry, bool, error) {
	if hardwareUUID == "" {
		return BootLineageEntry{}, false, errors.New("hardwareUUID is empty")
	}
	if cm == nil || len(cm.Data) == 0 {
		return BootLineageEntry{}, false, nil
	}
	raw, ok := cm.Data[BootLineageDataKey(hardwareUUID)]
	if !ok {
		return BootLineageEntry{}, false, nil
	}
	var entry BootLineageEntry
	if err := json.Unmarshal([]byte(raw), &entry); err != nil {
		return BootLineageEntry{}, true, fmt.Errorf("parse boot lineage entry for hardware UUID %q: %w", hardwareUUID, err)
	}
	if err := ValidateBootLineageEntry(entry); err != nil {
		return BootLineageEntry{}, true, fmt.Errorf("invalid boot lineage entry for hardware UUID %q: %w", hardwareUUID, err)
	}
	if entry.HardwareUUID != hardwareUUID {
		return BootLineageEntry{}, true, fmt.Errorf("boot lineage entry hardwareUUID %q does not match key hardware UUID %q",
			entry.HardwareUUID, hardwareUUID)
	}
	return entry, true, nil
}

// ValidateRollbackBootLineage checks the controller-owned per-node boot lineage
// ConfigMap for tu against target, keyed strictly by the target machine's
// verified hardware UUID (never by hostname, grant-local endpoint name, or
// address).
//
// Before tu has recorded its own dispatch fence, the lineage entry for the
// verified hardware UUID must exist and match either target.UID (with the
// target's operation, UpgradeOS or NodeMaintenance) or tu.UID (with operation Rollback, so live
// authorization does not revoke tu while its own lineage write is in flight
// before status.nodes[0].dispatchedAt is persisted). Any other Rollback UID or
// later UpgradeOS UID is rejected, and missing lineage objects or missing
// entries fail closed. Once tu itself has recorded its dispatch fence, live
// authorization checks while tu is in flight require the lineage entry to
// equal tu.UID (operation Rollback).
func ValidateRollbackBootLineage(tu, target *v1alpha1.TalosUpgrade, cm *corev1.ConfigMap) error {
	if tu == nil || tu.Spec.Operation != v1alpha1.TalosOperationRollback || tu.Spec.Rollback == nil {
		return errors.New("TalosUpgrade is not a Rollback operation")
	}
	if len(tu.Spec.Nodes) != 1 {
		return errors.New("rollback requires exactly one node in spec.nodes")
	}
	if target == nil {
		return errors.New("rollback target TalosUpgrade is nil")
	}
	if target.UID == "" {
		return fmt.Errorf("rollback target %s/%s has empty UID", target.Namespace, target.Name)
	}

	nodeName := tu.Spec.Nodes[0]
	var targetNodeStatus *v1alpha1.TalosUpgradeNodeStatus
	for i := range target.Status.Nodes {
		if target.Status.Nodes[i].Name == nodeName {
			targetNodeStatus = &target.Status.Nodes[i]
			break
		}
	}
	if targetNodeStatus == nil || targetNodeStatus.DispatchedAt == nil || targetNodeStatus.DispatchedAt.IsZero() {
		return fmt.Errorf("UpgradeOS %s/%s never dispatched an OS upgrade to node %q", target.Namespace, target.Name, nodeName)
	}
	targetHardwareUUID := targetNodeStatus.HardwareUUID
	if targetHardwareUUID == "" {
		return fmt.Errorf("UpgradeOS %s/%s has no recorded hardwareUUID for node %q", target.Namespace, target.Name, nodeName)
	}
	if tu.Status.Rollback != nil && tu.Status.Rollback.HardwareUUID != "" && tu.Status.Rollback.HardwareUUID != targetHardwareUUID {
		return fmt.Errorf("rollback evidence hardwareUUID %q does not match UpgradeOS %s/%s recorded hardwareUUID %q",
			tu.Status.Rollback.HardwareUUID, target.Namespace, target.Name, targetHardwareUUID)
	}
	targetIdentity := targetNodeStatus.NodeIdentity
	if targetIdentity != "" && tu.Status.Rollback != nil && tu.Status.Rollback.NodeIdentity != "" && tu.Status.Rollback.NodeIdentity != targetIdentity {
		return fmt.Errorf("rollback evidence nodeIdentity %q does not match UpgradeOS %s/%s recorded nodeIdentity %q",
			tu.Status.Rollback.NodeIdentity, target.Namespace, target.Name, targetIdentity)
	}

	key := BootLineageKey()
	if cm == nil {
		return fmt.Errorf("boot lineage record %s/%s not found for hardware UUID %q; UpgradeOS runs before boot lineage tracking cannot be rolled back through jita",
			key.Namespace, key.Name, targetHardwareUUID)
	}
	entry, ok, err := GetBootLineageEntry(cm, targetHardwareUUID)
	if err != nil {
		return err
	}
	if !ok {
		return fmt.Errorf("no boot lineage entry recorded in %s/%s for hardware UUID %q; UpgradeOS runs before boot lineage tracking cannot be rolled back through jita",
			key.Namespace, key.Name, targetHardwareUUID)
	}

	tuDispatched := len(tu.Status.Nodes) > 0 && tu.Status.Nodes[0].DispatchedAt != nil && !tu.Status.Nodes[0].DispatchedAt.IsZero()
	if tuDispatched {
		if tu.UID == "" {
			return errors.New("dispatched Rollback TalosUpgrade has empty UID")
		}
		if entry.TalosUpgradeUID != tu.UID || entry.Operation != v1alpha1.TalosOperationRollback {
			return fmt.Errorf("hardware UUID %q boot lineage points to %s UID %q (dispatched %s), expected in-flight Rollback UID %q",
				targetHardwareUUID, entry.Operation, entry.TalosUpgradeUID, entry.DispatchedAt.UTC().Format(time.RFC3339), tu.UID)
		}
		return nil
	}

	if entry.TalosUpgradeUID == target.UID && entry.Operation == target.Spec.Operation {
		if _, ok := RollbackTargetImage(target); ok {
			return nil
		}
	}
	if tu.UID != "" && entry.TalosUpgradeUID == tu.UID && entry.Operation == v1alpha1.TalosOperationRollback {
		return nil
	}
	return fmt.Errorf("hardware UUID %q latest boot-entry dispatch is %s UID %q (dispatched %s), not target UpgradeOS %s/%s UID %q; bootloader alternate UKI may no longer match %s",
		targetHardwareUUID, entry.Operation, entry.TalosUpgradeUID, entry.DispatchedAt.UTC().Format(time.RFC3339),
		target.Namespace, target.Name, target.UID, targetNodeStatus.FromVersion)
}
