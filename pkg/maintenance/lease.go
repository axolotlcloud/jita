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

	// AnnotationReceiptPrefix starts the per-holder release receipt
	// "<prefix><holder UID>: <epoch>", written in the same update that clears
	// the holder and kept until that holder acknowledges it, so a successor's
	// claim never erases the proof.
	AnnotationReceiptPrefix = "jita.axolotl.cloud/released-"

	// AnnotationFence records a competing compare-and-swap on the exact Lease
	// revision a claim was submitted against, so that claim can no longer
	// commit.
	AnnotationFence = "jita.axolotl.cloud/maintenance-fence"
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
	// ErrMalformedHolder means the holder fields disagree with each other.
	ErrMalformedHolder = errors.New("maintenance Lease holder is malformed")
	// ErrClaimNotApplied means a claim definitely did not commit: it was
	// refused before submission, or the API server rejected it.
	ErrClaimNotApplied = errors.New("maintenance Lease claim was not applied")
)

// NotApplied reports whether an API error is a definitive refusal: the
// request did not change the object. Timeouts, transport errors, and server
// errors are ambiguous and return false.
func NotApplied(err error) bool {
	return apierrors.IsConflict(err) || apierrors.IsForbidden(err) || apierrors.IsInvalid(err) ||
		apierrors.IsBadRequest(err) || apierrors.IsNotFound(err) || apierrors.IsMethodNotSupported(err) ||
		apierrors.IsUnauthorized(err)
}

// CheckClaimable reports whether h could claim the Lease at revision l: it is
// free, its holder fields are well formed, the window is open, and the next
// epoch is h's. Every refusal wraps ErrClaimNotApplied.
func CheckClaimable(l *coordinationv1.Lease, h Holder) (int64, error) {
	if cur, held, err := HolderOf(l); held {
		if err != nil {
			return 0, fmt.Errorf("%w: %w", ErrClaimNotApplied, err)
		}
		return 0, fmt.Errorf("%w: %w by %s (epoch %d)", ErrClaimNotApplied, ErrLeaseHeld, cur.Upgrade, cur.Epoch)
	}
	if l.Annotations[AnnotationWindow] != WindowOpen {
		return 0, fmt.Errorf("%w: %w", ErrClaimNotApplied, ErrWindowClosed)
	}
	epoch := transitions(l) + 1
	if epoch > math.MaxInt32 {
		return 0, fmt.Errorf("%w: maintenance Lease transition count overflow", ErrClaimNotApplied)
	}
	if h.Epoch != 0 && h.Epoch != epoch {
		return 0, fmt.Errorf("%w: %w: expected epoch %d, Lease is at %d", ErrClaimNotApplied, ErrLeaseHeld, h.Epoch, epoch)
	}
	if h.Incarnation == "" {
		return 0, fmt.Errorf("%w: claim needs an incarnation", ErrClaimNotApplied)
	}
	return epoch, nil
}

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

// HolderOf returns the Lease's current holder, or false when it is free. A
// holder whose epoch is missing, malformed, or different from the transition
// count is ErrMalformedHolder: nothing may treat it as a valid claim.
func HolderOf(l *coordinationv1.Lease) (Holder, bool, error) {
	if l.Spec.HolderIdentity == nil || *l.Spec.HolderIdentity == "" {
		return Holder{}, false, nil
	}
	h := Holder{
		UpgradeUID:  types.UID(*l.Spec.HolderIdentity),
		Upgrade:     l.Annotations[AnnotationUpgrade],
		Incarnation: l.Annotations[AnnotationIncarnation],
	}
	epoch, err := strconv.ParseInt(l.Annotations[AnnotationEpoch], 10, 64)
	if err != nil || epoch <= 0 || epoch != transitions(l) || h.Incarnation == "" {
		return h, true, ErrMalformedHolder
	}
	h.Epoch = epoch
	return h, true, nil
}

func receiptKey(uid types.UID) string {
	return AnnotationReceiptPrefix + string(uid)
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

// Claim takes the free Lease for h in one compare-and-swap update on exactly
// the Lease revision l the caller read and journaled, and returns the claimed
// epoch: the Lease's new transition count. The holder persists until Release;
// there is no duration, because expiry of the authorizing grant stops new
// writes but must not release a reservation. An error wrapping
// ErrClaimNotApplied means the claim definitely did not commit; any other
// error leaves the outcome unknown.
func Claim(ctx context.Context, c client.Client, l *coordinationv1.Lease, h Holder, now time.Time) (int64, error) {
	l = l.DeepCopy()
	epoch, err := CheckClaimable(l, h)
	if err != nil {
		return 0, err
	}
	id := string(h.UpgradeUID)
	tr := int32(epoch) //nolint:gosec // bounded by math.MaxInt32 in CheckClaimable
	at := metav1.NewMicroTime(now)
	l.Spec.HolderIdentity = &id
	l.Spec.LeaseTransitions = &tr
	l.Spec.AcquireTime = &at
	l.Spec.RenewTime = &at
	l.Spec.LeaseDurationSeconds = nil
	ann := maps.Clone(l.Annotations)
	ann[AnnotationUpgrade] = h.Upgrade
	ann[AnnotationEpoch] = strconv.FormatInt(epoch, 10)
	ann[AnnotationIncarnation] = h.Incarnation
	l.Annotations = ann
	if err := c.Update(ctx, l); err != nil {
		if NotApplied(err) {
			return 0, fmt.Errorf("%w: %w", ErrClaimNotApplied, err)
		}
		return 0, fmt.Errorf("claim maintenance Lease: %w", err)
	}
	return epoch, nil
}

// ClaimSettled reports how a claim submitted against Lease revision testedRV
// ended. claimed means the Lease names (uid, epoch). fenced means the claim can
// no longer commit: the Lease is gone or replaced, or its revision moved
// without naming this holder. Otherwise the claim may still be in flight.
func ClaimSettled(l *coordinationv1.Lease, ref LeaseRef, testedRV string, uid types.UID, epoch int64) (claimed, fenced bool) {
	if l == nil || l.UID != ref.UID {
		return false, true
	}
	if HeldBy(l, uid, epoch) {
		return true, false
	}
	return false, l.ResourceVersion != testedRV
}

// Fence makes a claim submitted against revision testedRV impossible to
// commit by writing that same revision first, and returns the Lease revision
// that proves it. The fence value names the tested revision, so the write
// always changes the object; a successful update that left the revision at
// testedRV is not a fence and returns an error. A missing or replaced Lease
// fences the claim with an empty revision.
func Fence(ctx context.Context, c client.Client, r client.Reader, ref LeaseRef, testedRV string, uid types.UID, epoch int64) (string, error) {
	l, err := getLease(ctx, r, ref)
	if errors.Is(err, ErrLeaseReplaced) {
		return "", nil
	}
	if err != nil {
		return "", err
	}
	if HeldBy(l, uid, epoch) {
		return "", fmt.Errorf("%w: the claim committed", ErrLeaseHeld)
	}
	if l.ResourceVersion != testedRV {
		return l.ResourceVersion, nil
	}
	ann := maps.Clone(l.Annotations)
	if ann == nil {
		ann = map[string]string{}
	}
	ann[AnnotationFence] = fmt.Sprintf("%s/%d/%s", uid, epoch, testedRV)
	l.Annotations = ann
	if err := c.Update(ctx, l); err != nil {
		return "", fmt.Errorf("fence maintenance Lease claim: %w", err)
	}
	if l.ResourceVersion == "" || l.ResourceVersion == testedRV {
		return "", fmt.Errorf("fence maintenance Lease claim: the update on revision %s did not produce a new revision", testedRV)
	}
	return l.ResourceVersion, nil
}

// Verify checks that the Lease is held by exactly h, including the
// incarnation, so a send from any other process or epoch is refused.
func Verify(ctx context.Context, r client.Reader, ref LeaseRef, h Holder) error {
	l, err := getLease(ctx, r, ref)
	if err != nil {
		return err
	}
	cur, held, err := HolderOf(l)
	if err != nil {
		return err
	}
	if !held || cur.UpgradeUID != h.UpgradeUID || cur.Epoch != h.Epoch || cur.Incarnation != h.Incarnation {
		return ErrNotHolder
	}
	return nil
}

// HeldBy reports whether the Lease is held by the given object UID and epoch,
// regardless of incarnation.
func HeldBy(l *coordinationv1.Lease, uid types.UID, epoch int64) bool {
	cur, held, err := HolderOf(l)
	return held && err == nil && cur.UpgradeUID == uid && cur.Epoch == epoch
}

// ReleaseResult says how Release proved the epoch released.
type ReleaseResult int

const (
	// Released means this call cleared the holder.
	Released ReleaseResult = iota + 1
	// AlreadyReleased means the holder's own receipt proves the epoch was
	// released before.
	AlreadyReleased
)

// Release clears the holder if it is exactly (uid, epoch), writing that
// holder's receipt and closing the window in the same update. If the epoch is
// not held, Release returns AlreadyReleased only when the holder's receipt
// names exactly this epoch. It never clears another holder.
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
		for _, k := range []string{AnnotationUpgrade, AnnotationEpoch, AnnotationIncarnation, AnnotationWindow} {
			delete(ann, k)
		}
		ann[receiptKey(uid)] = strconv.FormatInt(epoch, 10)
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

// ReleasedProof reports whether the holder's receipt proves (uid, epoch) was
// released. A transition count alone is not proof.
func ReleasedProof(l *coordinationv1.Lease, uid types.UID, epoch int64) bool {
	return !HeldBy(l, uid, epoch) && l.Annotations[receiptKey(uid)] == strconv.FormatInt(epoch, 10)
}

// AckReceipt removes the holder's receipt once the holder has recorded the
// release. It is a no-op when the receipt is already gone, and it never
// removes a receipt for a different epoch.
func AckReceipt(ctx context.Context, c client.Client, r client.Reader, ref LeaseRef, uid types.UID, epoch int64) error {
	l, err := getLease(ctx, r, ref)
	if errors.Is(err, ErrLeaseReplaced) {
		return nil
	}
	if err != nil {
		return err
	}
	v, ok := l.Annotations[receiptKey(uid)]
	if !ok {
		return nil
	}
	if v != strconv.FormatInt(epoch, 10) {
		return fmt.Errorf("receipt for %s names epoch %s, not %d", uid, v, epoch)
	}
	ann := maps.Clone(l.Annotations)
	delete(ann, receiptKey(uid))
	l.Annotations = ann
	if err := c.Update(ctx, l); err != nil {
		return fmt.Errorf("acknowledge maintenance Lease receipt: %w", err)
	}
	return nil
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
