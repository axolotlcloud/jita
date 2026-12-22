// Package maintenance holds the provider-independent plumbing of a planned,
// approved maintenance run: the shared maintenance Lease that serializes runs
// and the intent journal that records every send.
package maintenance

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"math"
	"strconv"
	"strings"
	"time"

	coordinationv1 "k8s.io/api/coordination/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"
)

const (
	// DefaultLeaseNamespace and DefaultLeaseName locate the shared Lease.
	DefaultLeaseNamespace = "jita-system"
	DefaultLeaseName      = "jita-talos-maintenance"

	// AnnotationWindow opens the Lease to a claim when set to WindowOpen. A
	// maintainer sets it after the supervised drain; every release removes it,
	// so the window is closed to new claims before publication is restored.
	AnnotationWindow = "jita.axolotl.cloud/maintenance-window"
	WindowOpen       = "open"

	// AnnotationUpgrade, AnnotationEpoch, and AnnotationIncarnation describe
	// the current holder; spec.holderIdentity carries its object UID.
	AnnotationUpgrade     = "jita.axolotl.cloud/maintenance-upgrade"
	AnnotationEpoch       = "jita.axolotl.cloud/maintenance-epoch"
	AnnotationIncarnation = "jita.axolotl.cloud/maintenance-incarnation"

	// AnnotationReleased is the release proof "<holder UID>/<epoch>", written
	// in the same update that clears the holder.
	AnnotationReleased = "jita.axolotl.cloud/maintenance-released"
)

var (
	// ErrLeaseHeld means another holder owns the Lease.
	ErrLeaseHeld = errors.New("maintenance Lease is held")
	// ErrWindowClosed means no maintainer opened the window for a claim.
	ErrWindowClosed = errors.New("maintenance window is closed")
	// ErrLeaseReplaced means the Lease is missing or has a different UID.
	ErrLeaseReplaced = errors.New("maintenance Lease was deleted or replaced")
	// ErrNotHolder means the caller does not hold the Lease epoch it names.
	ErrNotHolder = errors.New("not the maintenance Lease holder")
	// ErrNoReleaseProof means the epoch is not held but nothing proves it was
	// released, so the caller must not treat it as released.
	ErrNoReleaseProof = errors.New("no proof that the maintenance Lease epoch was released")
)

// LeaseRef identifies the shared Lease by name and UID.
type LeaseRef struct {
	Namespace string
	Name      string
	UID       types.UID
}

// Holder is one claim on the Lease.
type Holder struct {
	UpgradeUID types.UID
	// Upgrade is "<namespace>/<name>" for display.
	Upgrade     string
	Epoch       int64
	Incarnation string
}

// HolderOf returns the Lease's current holder, or false when it is free.
func HolderOf(l *coordinationv1.Lease) (Holder, bool) {
	if l.Spec.HolderIdentity == nil || *l.Spec.HolderIdentity == "" {
		return Holder{}, false
	}
	h := Holder{
		UpgradeUID:  types.UID(*l.Spec.HolderIdentity),
		Upgrade:     l.Annotations[AnnotationUpgrade],
		Incarnation: l.Annotations[AnnotationIncarnation],
	}
	h.Epoch, _ = strconv.ParseInt(l.Annotations[AnnotationEpoch], 10, 64)
	return h, true
}

func releaseProof(uid types.UID, epoch int64) string {
	return string(uid) + "/" + strconv.FormatInt(epoch, 10)
}

func transitions(l *coordinationv1.Lease) int64 {
	if l.Spec.LeaseTransitions == nil {
		return 0
	}
	return int64(*l.Spec.LeaseTransitions)
}

func getLease(ctx context.Context, r client.Reader, ref LeaseRef) (*coordinationv1.Lease, error) {
	var l coordinationv1.Lease
	if err := r.Get(ctx, types.NamespacedName{Namespace: ref.Namespace, Name: ref.Name}, &l); err != nil {
		if apierrors.IsNotFound(err) {
			return nil, ErrLeaseReplaced
		}
		return nil, fmt.Errorf("read maintenance Lease %s/%s: %w", ref.Namespace, ref.Name, err)
	}
	if ref.UID != "" && l.UID != ref.UID {
		return nil, ErrLeaseReplaced
	}
	return &l, nil
}

// Get reads the Lease uncached and checks its UID.
func Get(ctx context.Context, r client.Reader, ref LeaseRef) (*coordinationv1.Lease, error) {
	return getLease(ctx, r, ref)
}

// Claim takes the free Lease for h in one compare-and-swap update and returns
// the claimed epoch: the Lease's new transition count. It fails when the
// Lease is held, the window is closed, or the Lease was replaced. The holder
// persists until Release; there is no duration, because expiry of the
// authorizing grant stops new writes but must not release a reservation.
func Claim(ctx context.Context, c client.Client, r client.Reader, ref LeaseRef, h Holder, now time.Time) (int64, error) {
	l, err := getLease(ctx, r, ref)
	if err != nil {
		return 0, err
	}
	if cur, held := HolderOf(l); held {
		return 0, fmt.Errorf("%w by %s (epoch %d)", ErrLeaseHeld, cur.Upgrade, cur.Epoch)
	}
	if l.Annotations[AnnotationWindow] != WindowOpen {
		return 0, ErrWindowClosed
	}
	epoch := transitions(l) + 1
	if epoch > math.MaxInt32 {
		return 0, errors.New("maintenance Lease transition count overflow")
	}
	if h.Epoch != 0 && h.Epoch != epoch {
		return 0, fmt.Errorf("%w: expected epoch %d, Lease is at %d", ErrLeaseHeld, h.Epoch, epoch)
	}
	id := string(h.UpgradeUID)
	tr := int32(epoch) //nolint:gosec // bounded by math.MaxInt32 above
	at := metav1.NewMicroTime(now)
	l.Spec.HolderIdentity = &id
	l.Spec.LeaseTransitions = &tr
	l.Spec.AcquireTime = &at
	l.Spec.RenewTime = &at
	l.Spec.LeaseDurationSeconds = nil
	ann := maps.Clone(l.Annotations)
	if ann == nil {
		ann = map[string]string{}
	}
	ann[AnnotationUpgrade] = h.Upgrade
	ann[AnnotationEpoch] = strconv.FormatInt(epoch, 10)
	ann[AnnotationIncarnation] = h.Incarnation
	l.Annotations = ann
	if err := c.Update(ctx, l); err != nil {
		return 0, fmt.Errorf("claim maintenance Lease: %w", err)
	}
	return epoch, nil
}

// Verify checks that the Lease is held by exactly h, including the
// incarnation, so a send from any other process or epoch is refused.
func Verify(ctx context.Context, r client.Reader, ref LeaseRef, h Holder) error {
	l, err := getLease(ctx, r, ref)
	if err != nil {
		return err
	}
	cur, held := HolderOf(l)
	if !held || cur.UpgradeUID != h.UpgradeUID || cur.Epoch != h.Epoch || cur.Incarnation != h.Incarnation {
		return ErrNotHolder
	}
	return nil
}

// HeldBy reports whether the Lease is held by the given object UID and epoch,
// regardless of incarnation.
func HeldBy(l *coordinationv1.Lease, uid types.UID, epoch int64) bool {
	cur, held := HolderOf(l)
	return held && cur.UpgradeUID == uid && cur.Epoch == epoch
}

// ReleaseResult says how Release proved the epoch released.
type ReleaseResult int

const (
	// Released means this call cleared the holder.
	Released ReleaseResult = iota + 1
	// AlreadyReleased means the epoch was released before, proven by the
	// release annotation or by a later claim.
	AlreadyReleased
)

// Release clears the holder if it is exactly (uid, epoch), writing the
// release proof and closing the window in the same update. If the epoch is no
// longer held, Release returns AlreadyReleased only with proof: the release
// annotation names this epoch, or the transition count moved past it (a later
// claim needs a free Lease). It never clears another holder.
func Release(ctx context.Context, c client.Client, r client.Reader, ref LeaseRef, uid types.UID, epoch int64, now time.Time) (ReleaseResult, error) {
	l, err := getLease(ctx, r, ref)
	if err != nil {
		return 0, err
	}
	if HeldBy(l, uid, epoch) {
		empty := ""
		at := metav1.NewMicroTime(now)
		l.Spec.HolderIdentity = &empty
		l.Spec.RenewTime = &at
		ann := maps.Clone(l.Annotations)
		for k := range ann {
			if k == AnnotationUpgrade || k == AnnotationEpoch || k == AnnotationIncarnation || k == AnnotationWindow {
				delete(ann, k)
			}
		}
		if ann == nil {
			ann = map[string]string{}
		}
		ann[AnnotationReleased] = releaseProof(uid, epoch)
		l.Annotations = ann
		if err := c.Update(ctx, l); err != nil {
			return 0, fmt.Errorf("release maintenance Lease: %w", err)
		}
		return Released, nil
	}
	if ReleasedProof(l, uid, epoch) {
		return AlreadyReleased, nil
	}
	return 0, ErrNoReleaseProof
}

// ReleasedProof reports whether the Lease proves (uid, epoch) was released.
func ReleasedProof(l *coordinationv1.Lease, uid types.UID, epoch int64) bool {
	if HeldBy(l, uid, epoch) {
		return false
	}
	if l.Annotations[AnnotationReleased] == releaseProof(uid, epoch) {
		return true
	}
	return transitions(l) > epoch
}

// DescribeHolder formats a holder for messages.
func DescribeHolder(h Holder) string {
	var b strings.Builder
	b.WriteString(h.Upgrade)
	if b.Len() == 0 {
		b.WriteString(string(h.UpgradeUID))
	}
	fmt.Fprintf(&b, " epoch %d", h.Epoch)
	return b.String()
}
