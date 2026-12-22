package maintenance

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"fmt"

	"k8s.io/apimachinery/pkg/types"

	"github.com/axolotlcloud/jita/api/v1alpha1"
)

// NewIncarnation returns a random identifier for one provider process. A
// process restart, even in the same Pod, gets a new incarnation.
func NewIncarnation() string {
	var b [12]byte
	if _, err := rand.Read(b[:]); err != nil {
		panic(fmt.Sprintf("read random incarnation: %v", err))
	}
	return hex.EncodeToString(b[:])
}

// IntentKey is the immutable key of one intent: hash(object UID, epoch, seq).
func IntentKey(uid types.UID, epoch, seq int64) string {
	sum := sha256.Sum256(fmt.Appendf(nil, "%s\x00%d\x00%d", uid, epoch, seq))
	return hex.EncodeToString(sum[:16])
}

// CanTransition reports whether the journal allows from -> to. Intended is
// claimed first; a claim either fails its recheck (NotSent) or moves to
// Sending; a send ends Observed or Unknown. Nothing leaves a terminal state.
func CanTransition(from, to v1alpha1.TalosMaintenanceIntentState) bool {
	switch from {
	case v1alpha1.TalosIntentIntended:
		return to == v1alpha1.TalosIntentClaimed
	case v1alpha1.TalosIntentClaimed:
		return to == v1alpha1.TalosIntentNotSent || to == v1alpha1.TalosIntentSending
	case v1alpha1.TalosIntentSending:
		return to == v1alpha1.TalosIntentObserved || to == v1alpha1.TalosIntentUnknown
	}
	return false
}

// NonTerminal returns the index of the run's non-terminal intent, if any. The
// journal allows at most one.
func NonTerminal(run *v1alpha1.TalosMaintenanceRun) (int, bool) {
	for i := range run.Intents {
		if !run.Intents[i].State.IsTerminal() {
			return i, true
		}
	}
	return -1, false
}

// Disposition is what a process may do with a run it finds.
type Disposition int

const (
	// Continue: the same process armed the run and may keep sending.
	Continue Disposition = iota + 1
	// FinishRetirement: send admission was closed and every intent is
	// terminal, so a new process may finish the status-only retirement.
	FinishRetirement
	// Hold: the run must be held as HeldUnknown.
	Hold
)

// RestartDisposition applies the restart rule: a process other than the one
// that armed the run never sends for it. It may only finish a retirement whose
// send admission was already closed with every intent terminal; anything else
// is HeldUnknown, even when the Pod is the same.
func RestartDisposition(run *v1alpha1.TalosMaintenanceRun, incarnation string) (Disposition, string) {
	if run.Incarnation == incarnation {
		return Continue, ""
	}
	if i, ok := NonTerminal(run); ok {
		return Hold, fmt.Sprintf("process %s found intent %d in state %s from process %s",
			incarnation, run.Intents[i].Seq, run.Intents[i].State, run.Intents[i].Incarnation)
	}
	if run.RetiringAt != nil {
		return FinishRetirement, ""
	}
	return Hold, fmt.Sprintf("process %s found the run armed by process %s before retirement", incarnation, run.Incarnation)
}

// OwnedCordonOutstanding reports whether the last observed cordon or uncordon
// was a cordon, so the run's own cordon may still be in place.
func OwnedCordonOutstanding(run *v1alpha1.TalosMaintenanceRun) bool {
	outstanding := false
	for _, in := range run.Intents {
		if in.State != v1alpha1.TalosIntentObserved {
			continue
		}
		switch in.Action {
		case v1alpha1.TalosMaintenanceCordon:
			outstanding = true
		case v1alpha1.TalosMaintenanceUncordon:
			outstanding = false
		}
	}
	return outstanding
}

// HasObservedEffects reports whether any send took effect.
func HasObservedEffects(run *v1alpha1.TalosMaintenanceRun) bool {
	for _, in := range run.Intents {
		if in.State == v1alpha1.TalosIntentObserved {
			return true
		}
	}
	return false
}

// HasUnknown reports whether any send has an unknown outcome.
func HasUnknown(run *v1alpha1.TalosMaintenanceRun) bool {
	for _, in := range run.Intents {
		if in.State == v1alpha1.TalosIntentUnknown {
			return true
		}
	}
	return false
}

// ObservedEviction reports whether an eviction of uid was observed.
func ObservedEviction(run *v1alpha1.TalosMaintenanceRun, uid types.UID) bool {
	for _, in := range run.Intents {
		if in.Action == v1alpha1.TalosMaintenanceEvict && in.Target.UID == uid && in.State == v1alpha1.TalosIntentObserved {
			return true
		}
	}
	return false
}
