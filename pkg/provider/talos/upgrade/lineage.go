package upgrade

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/log"

	"github.com/axolotlcloud/jita/api/v1alpha1"
	"github.com/axolotlcloud/jita/pkg/provider/talos"
)

// The single upgrade worker has at most one unresolved boot lineage write.
// Keep its undo record in the same ConfigMap update as the new entry.
const pendingBootLineageKey = "pending-dispatch"

const bootLineageAttempts = 5

type pendingBootLineage struct {
	Namespace string                 `json:"namespace"`
	Upgrade   string                 `json:"upgrade"`
	Node      string                 `json:"node"`
	Entry     talos.BootLineageEntry `json:"entry"`
	Previous  string                 `json:"previous,omitempty"`
}

// changesBootLineage reports whether u's dispatch changes the node's boot
// entry: UpgradeOS, Rollback, and a NodeMaintenance whose action is UpgradeOS.
func changesBootLineage(u *v1alpha1.TalosUpgrade) bool {
	switch u.Spec.Operation {
	case v1alpha1.TalosOperationUpgradeOS, v1alpha1.TalosOperationRollback:
		return true
	case v1alpha1.TalosOperationNodeMaintenance:
		return u.Spec.NodeMaintenance != nil && u.Spec.NodeMaintenance.Action == v1alpha1.TalosNodeMaintenanceUpgradeOS
	}
	return false
}

func (r *Reconciler) recordBootLineage(ctx context.Context, u, target *v1alpha1.TalosUpgrade, node string, entry talos.BootLineageEntry) (lineageErr, apiErr error) {
	writeCtx, cancel := context.WithTimeout(ctx, statusPersistTimeout)
	defer cancel()

	key := talos.BootLineageKey()
	for range bootLineageAttempts {
		var cm corev1.ConfigMap
		err := r.reader().Get(writeCtx, key, &cm)
		create := apierrors.IsNotFound(err)
		if err != nil && !create {
			return nil, err
		}
		if target != nil {
			if create {
				return talos.ValidateRollbackBootLineage(u, target, nil), nil
			}
			if err := talos.ValidateRollbackBootLineage(u, target, &cm); err != nil {
				return err, nil
			}
		}
		if _, exists := cm.Data[pendingBootLineageKey]; exists {
			return nil, fmt.Errorf("unresolved boot lineage write in ConfigMap %s", key)
		}
		dataKey := talos.BootLineageDataKey(entry.HardwareUUID)
		previous, found, err := talos.GetBootLineageEntry(&cm, entry.HardwareUUID)
		if err != nil {
			return nil, err
		}
		if target != nil && (!found || previous.TalosUpgradeUID != target.UID) {
			return fmt.Errorf("boot lineage for hardware UUID %q does not match target UpgradeOS UID %q", entry.HardwareUUID, target.UID), nil
		}
		pending, err := json.Marshal(pendingBootLineage{
			Namespace: u.Namespace,
			Upgrade:   u.Name,
			Node:      node,
			Entry:     entry,
			Previous:  cm.Data[dataKey],
		})
		if err != nil {
			return nil, err
		}
		if create {
			cm.ObjectMeta = metav1.ObjectMeta{Namespace: key.Namespace, Name: key.Name}
		}
		if cm.Labels == nil {
			cm.Labels = make(map[string]string)
		}
		for k, v := range talos.BootLineageLabels() {
			cm.Labels[k] = v
		}
		if err := talos.SetBootLineageEntry(&cm, entry); err != nil {
			return nil, err
		}
		cm.Data[pendingBootLineageKey] = string(pending)
		if create {
			err = r.Create(writeCtx, &cm)
		} else {
			err = r.Update(writeCtx, &cm)
		}
		if apierrors.IsConflict(err) || apierrors.IsAlreadyExists(err) {
			continue
		}
		return nil, err
	}
	return nil, fmt.Errorf("conflict updating boot lineage ConfigMap %s after %d attempts", key, bootLineageAttempts)
}

// settleBootLineage commits an entry with a durable dispatch marker, or
// restores its predecessor if the marker was never written or was cleared as
// known unsent. An unreadable owner is not evidence that dispatch was unsent.
func (r *Reconciler) settleBootLineage(ctx context.Context) error {
	return r.resolveBootLineage(ctx, statusPersistTimeout, nil)
}

// settleOnResume settles boot lineage before a reconcile goes on. A Running
// operation settles only within its persisted step and grant deadlines: past
// either, it goes on without settling, so the run stops on that deadline with
// its fence held, and the pending entry waits for a later settle.
func (r *Reconciler) settleOnResume(ctx context.Context, u *v1alpha1.TalosUpgrade) error {
	if u.Status.Phase != v1alpha1.TalosUpgradePhaseRunning {
		return r.settleBootLineage(ctx)
	}
	deadline, _ := r.persistedStepDeadline(u)
	if exp := u.Status.ExpiresAt; exp != nil && (deadline.IsZero() || exp.Time.Before(deadline)) {
		deadline = exp.Time
	}
	if deadline.IsZero() {
		return r.settleBootLineage(ctx)
	}
	limit := min(deadline.Sub(r.now()), statusPersistTimeout)
	var err error
	if limit > 0 {
		err = r.resolveBootLineage(ctx, limit, nil)
		reached := !r.now().Before(deadline) || (limit < statusPersistTimeout && errors.Is(err, context.DeadlineExceeded))
		if err == nil || !reached {
			return err
		}
	}
	log.FromContext(ctx).Info("leaving boot lineage unsettled past the run's deadline", "deadline", deadline, "error", err)
	return nil
}

func (r *Reconciler) restoreUnsentBootLineage(ctx context.Context, u *v1alpha1.TalosUpgrade, idx int) error {
	if !changesBootLineage(u) || idx < 0 || idx >= len(u.Status.Nodes) {
		return nil
	}
	return r.resolveBootLineage(ctx, statusPersistTimeout, func(p pendingBootLineage) bool {
		return p.Namespace == u.Namespace && p.Upgrade == u.Name &&
			p.Entry.TalosUpgradeUID == u.UID && p.Entry.Operation == u.Spec.Operation &&
			p.matchesDispatch(u.Status.Nodes[idx])
	})
}

func (r *Reconciler) resolveBootLineage(ctx context.Context, limit time.Duration, knownUnsent func(pendingBootLineage) bool) error {
	parent := reconcileParentCtx(ctx)
	if parent.Err() != nil {
		return errControllerStopping
	}
	writeCtx, cancel := context.WithTimeout(parent, limit)
	defer cancel()

	key := talos.BootLineageKey()
	for range bootLineageAttempts {
		if parent.Err() != nil {
			return errControllerStopping
		}
		var cm corev1.ConfigMap
		if err := r.reader().Get(writeCtx, key, &cm); err != nil {
			if parent.Err() != nil {
				return errControllerStopping
			}
			if apierrors.IsNotFound(err) {
				return nil
			}
			return fmt.Errorf("%w: read boot lineage: %w", errStatusPersist, err)
		}
		raw, exists := cm.Data[pendingBootLineageKey]
		if !exists {
			return nil
		}
		var pending pendingBootLineage
		if err := json.Unmarshal([]byte(raw), &pending); err != nil {
			return fmt.Errorf("%w: decode pending boot lineage: %w", errStatusPersist, err)
		}
		if err := talos.ValidateBootLineageEntry(pending.Entry); err != nil {
			return fmt.Errorf("%w: invalid pending boot lineage: %w", errStatusPersist, err)
		}

		var restore bool
		if knownUnsent != nil {
			if !knownUnsent(pending) {
				return nil
			}
			restore = true
		} else {
			var owner v1alpha1.TalosUpgrade
			err := r.reader().Get(writeCtx, client.ObjectKey{Namespace: pending.Namespace, Name: pending.Upgrade}, &owner)
			if err != nil && !apierrors.IsNotFound(err) {
				return fmt.Errorf("%w: read pending boot lineage owner: %w", errStatusPersist, err)
			}
			if err != nil || owner.UID != pending.Entry.TalosUpgradeUID {
				log.FromContext(ctx).Info("retaining boot lineage because dispatch owner no longer exists", "upgrade", pending.Upgrade, "uid", pending.Entry.TalosUpgradeUID)
			} else {
				restore = !pending.wasDispatched(&owner)
			}
		}
		if restore {
			dataKey := talos.BootLineageDataKey(pending.Entry.HardwareUUID)
			current, found, err := talos.GetBootLineageEntry(&cm, pending.Entry.HardwareUUID)
			if err != nil {
				return fmt.Errorf("%w: read current boot lineage: %w", errStatusPersist, err)
			}
			if found && current == pending.Entry {
				if pending.Previous == "" {
					delete(cm.Data, dataKey)
				} else {
					cm.Data[dataKey] = pending.Previous
				}
			} else {
				log.FromContext(ctx).Info("leaving changed boot lineage untouched", "hardwareUUID", pending.Entry.HardwareUUID)
			}
		}
		delete(cm.Data, pendingBootLineageKey)
		if err := r.Update(writeCtx, &cm); err != nil {
			if apierrors.IsConflict(err) {
				continue
			}
			return fmt.Errorf("%w: settle boot lineage: %w", errStatusPersist, err)
		}
		return nil
	}
	return fmt.Errorf("%w: conflict settling boot lineage ConfigMap %s after %d attempts", errStatusPersist, key, bootLineageAttempts)
}

func (p pendingBootLineage) wasDispatched(u *v1alpha1.TalosUpgrade) bool {
	for _, n := range u.Status.Nodes {
		if p.matchesDispatch(n) {
			return true
		}
	}
	return false
}

func (p pendingBootLineage) matchesDispatch(n v1alpha1.TalosUpgradeNodeStatus) bool {
	// metav1.Time is stored with second precision in Kubernetes status.
	return n.Name == p.Node && n.HardwareUUID == p.Entry.HardwareUUID && n.DispatchedAt != nil &&
		n.DispatchedAt.Time.Truncate(time.Second).Equal(p.Entry.DispatchedAt.Truncate(time.Second))
}

func (r *Reconciler) persistBootDispatch(ctx context.Context, u *v1alpha1.TalosUpgrade) error {
	if err := r.persistStatus(ctx, u); err != nil {
		if settleErr := r.settleBootLineage(ctx); settleErr != nil {
			return fmt.Errorf("after failed dispatch status write (%w): %w", err, settleErr)
		}
		return err
	}
	return nil
}
