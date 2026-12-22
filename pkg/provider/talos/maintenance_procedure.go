package talos

import (
	"errors"
	"fmt"
	"slices"
	"time"

	"k8s.io/apimachinery/pkg/util/validation"

	"github.com/axolotlcloud/jita/api/v1alpha1"
)

// ErrMaintenancePlanPending means a maintenance TalosUpgrade is waiting for
// the controller to gather its read-only plan, so no digest exists yet.
var ErrMaintenancePlanPending = errors.New("maintenance plan has not been gathered yet")

// Supervised facts. Each is a human attestation that jita has no validated
// evidence source for yet; the provider refuses every checkpoint that needs
// one until that evidence is defined and validated.
const (
	FactCatalogDrained  = "catalog-drained"
	FactAPIServerReadyz = "apiserver-readyz"
	FactMeshLiveTraffic = "mesh-live-traffic"
	// FactSenderStopped attests that the provider process with the recorded
	// incarnation exited and has no transport left to the node.
	FactSenderStopped = "sender-stopped"
	// FactInverseComplete attests that the human finished the remaining
	// inverse (uncordon only when the run's own marker is present).
	FactInverseComplete = "inverse-complete"
)

// Checkpoint names.
const (
	CheckpointPreflight = "preflight"
	CheckpointFinal     = "final"
	CheckpointRecovery  = "recovery"
	// CheckpointClearLease is the checkpoint of a ClearFence-for-Lease.
	CheckpointClearLease = "clear-lease"
)

// Rehearsal steps, in order.
const (
	StepPreflight      = "preflight"
	StepCordon         = "cordon"
	StepDrain          = "drain"
	StepSafeToUncordon = "safe-to-uncordon"
	StepUncordon       = "uncordon"
	StepRestored       = "restored"
	StepRetire         = "retire"
	// StepAbort is the known-unsent abort: uncordon if the run's marker is
	// present, then the Restored predicate and checkpoint recovery.
	StepAbort = "abort"
)

// MaintenanceProcedure is a frozen, versioned procedure. Its definition is
// bound into the plan digest, so changing a step, the allowlist, or a
// checkpoint changes the digest of every plan that names it.
type MaintenanceProcedure struct {
	Name        v1alpha1.TalosMaintenanceProcedure
	Steps       []string
	Allowlist   []v1alpha1.TalosMaintenanceAction
	Checkpoints []v1alpha1.TalosMaintenanceCheckpoint
	// PlanValidity bounds how long after gathering the plan the first write
	// may start.
	PlanValidity time.Duration
}

func fact(gate string, maxAge time.Duration) v1alpha1.TalosMaintenanceFact {
	return v1alpha1.TalosMaintenanceFact{Gate: gate, MaxAgeSeconds: int64(maxAge / time.Second)}
}

var rehearsalV1 = MaintenanceProcedure{
	Name: v1alpha1.TalosMaintenanceRehearsalV1,
	Steps: []string{
		StepPreflight, StepCordon, StepDrain, StepSafeToUncordon, StepUncordon, StepRestored, StepRetire,
	},
	Allowlist: []v1alpha1.TalosMaintenanceAction{
		v1alpha1.TalosMaintenanceCordon, v1alpha1.TalosMaintenanceUncordon, v1alpha1.TalosMaintenanceEvict,
	},
	Checkpoints: []v1alpha1.TalosMaintenanceCheckpoint{
		{Name: CheckpointPreflight, Facts: []v1alpha1.TalosMaintenanceFact{
			fact(FactCatalogDrained, 60*time.Minute),
			fact(FactAPIServerReadyz, 5*time.Minute),
			fact(FactMeshLiveTraffic, 10*time.Minute),
		}},
		{Name: CheckpointFinal, Facts: []v1alpha1.TalosMaintenanceFact{
			fact(FactAPIServerReadyz, 5*time.Minute),
			fact(FactMeshLiveTraffic, 10*time.Minute),
		}},
		// The rehearsal's recovery after a known-unsent abort has the same
		// supervised facts as final; the automated Restored predicate covers
		// the owned cordon, the pinned workloads, and the storage baseline.
		{Name: CheckpointRecovery, Facts: []v1alpha1.TalosMaintenanceFact{
			fact(FactAPIServerReadyz, 5*time.Minute),
			fact(FactMeshLiveTraffic, 10*time.Minute),
		}},
	},
	PlanValidity: 15 * time.Minute,
}

// ClearLeaseFacts are the supervised facts a ClearFence-for-Lease needs, in
// addition to automated per-intent settlement.
var ClearLeaseFacts = []v1alpha1.TalosMaintenanceFact{
	fact(FactSenderStopped, 10*time.Minute),
	fact(FactInverseComplete, 10*time.Minute),
	fact(FactAPIServerReadyz, 5*time.Minute),
	fact(FactMeshLiveTraffic, 10*time.Minute),
}

// LookupMaintenanceProcedure returns the frozen definition of name, or false
// when this executor does not implement it.
func LookupMaintenanceProcedure(name v1alpha1.TalosMaintenanceProcedure) (MaintenanceProcedure, bool) {
	if name == rehearsalV1.Name {
		return cloneProcedure(rehearsalV1), true
	}
	return MaintenanceProcedure{}, false
}

func cloneProcedure(p MaintenanceProcedure) MaintenanceProcedure {
	out := p
	out.Steps = slices.Clone(p.Steps)
	out.Allowlist = slices.Clone(p.Allowlist)
	out.Checkpoints = make([]v1alpha1.TalosMaintenanceCheckpoint, len(p.Checkpoints))
	for i, c := range p.Checkpoints {
		out.Checkpoints[i] = v1alpha1.TalosMaintenanceCheckpoint{Name: c.Name, Facts: slices.Clone(c.Facts)}
	}
	return out
}

// Checkpoint returns the named checkpoint of the procedure.
func (p MaintenanceProcedure) Checkpoint(name string) (v1alpha1.TalosMaintenanceCheckpoint, bool) {
	for _, c := range p.Checkpoints {
		if c.Name == name {
			return c, true
		}
	}
	return v1alpha1.TalosMaintenanceCheckpoint{}, false
}

// Allows reports whether action is on the procedure's allowlist.
func (p MaintenanceProcedure) Allows(action v1alpha1.TalosMaintenanceAction) bool {
	return slices.Contains(p.Allowlist, action)
}

// MaintenanceConfig is the config.maintenance block of a talos controller
// grant. A Reboot grant with it authorizes only maintenance runs of the listed
// procedures; a ClearFence grant with clearLease authorizes only
// ClearFence-for-Lease.
type MaintenanceConfig struct {
	// Execute must be true on a Reboot grant that authorizes maintenance runs.
	Execute bool `json:"execute,omitempty"`
	// Procedures lists the procedures the grant authorizes.
	Procedures []v1alpha1.TalosMaintenanceProcedure `json:"procedures,omitempty"`
	// ConflictingGrants lists the catalog grants the supervised drain removes
	// before a run; every send checks they are gone and hold no bindings.
	ConflictingGrants []string `json:"conflictingGrants,omitempty"`
	// ClearLease marks a ClearFence grant that retires held maintenance Leases.
	ClearLease bool `json:"clearLease,omitempty"`
}

const maxConflictingGrants = 64

func validateMaintenanceConfig(grantName string, cfg *GrantConfig) error {
	m := cfg.Maintenance
	if m == nil {
		return nil
	}
	switch cfg.Operation {
	case v1alpha1.TalosOperationReboot:
		if !m.Execute {
			return fmt.Errorf("grant %q config.maintenance requires execute: true", grantName)
		}
		if m.ClearLease {
			return fmt.Errorf("grant %q with operation %s forbids config.maintenance.clearLease", grantName, cfg.Operation)
		}
		if cfg.AllowPowercycle {
			return fmt.Errorf("grant %q with config.maintenance forbids config.allowPowercycle", grantName)
		}
		if len(m.Procedures) == 0 {
			return fmt.Errorf("grant %q config.maintenance.procedures must not be empty", grantName)
		}
		seen := map[v1alpha1.TalosMaintenanceProcedure]bool{}
		for _, p := range m.Procedures {
			if _, ok := LookupMaintenanceProcedure(p); !ok {
				return fmt.Errorf("grant %q config.maintenance.procedures has unsupported procedure %q", grantName, p)
			}
			if seen[p] {
				return fmt.Errorf("grant %q config.maintenance.procedures lists %q twice", grantName, p)
			}
			seen[p] = true
		}
		if len(m.ConflictingGrants) == 0 {
			return fmt.Errorf("grant %q config.maintenance.conflictingGrants must list the grants the drain removes", grantName)
		}
		if len(m.ConflictingGrants) > maxConflictingGrants {
			return fmt.Errorf("grant %q config.maintenance.conflictingGrants has more than %d entries", grantName, maxConflictingGrants)
		}
		names := map[string]bool{}
		for _, g := range m.ConflictingGrants {
			if errs := validation.IsDNS1123Subdomain(g); len(errs) > 0 {
				return fmt.Errorf("grant %q config.maintenance.conflictingGrants has invalid name %q", grantName, g)
			}
			if g == grantName {
				return fmt.Errorf("grant %q config.maintenance.conflictingGrants must not list itself", grantName)
			}
			if names[g] {
				return fmt.Errorf("grant %q config.maintenance.conflictingGrants lists %q twice", grantName, g)
			}
			names[g] = true
		}
	case v1alpha1.TalosOperationClearFence:
		if !m.ClearLease || m.Execute || len(m.Procedures) > 0 || len(m.ConflictingGrants) > 0 {
			return fmt.Errorf("grant %q with operation %s allows only config.maintenance.clearLease: true", grantName, cfg.Operation)
		}
	default:
		return fmt.Errorf("grant %q with operation %s forbids config.maintenance", grantName, cfg.Operation)
	}
	return nil
}

// validateMaintenanceBinding checks that tu and the grant agree on maintenance:
// a maintenance grant authorizes only maintenance runs of its procedures, and
// a plain grant never authorizes one.
func validateMaintenanceBinding(tu *v1alpha1.TalosUpgrade, cfg GrantConfig) error {
	switch tu.Spec.Operation {
	case v1alpha1.TalosOperationReboot:
		grantMaint := cfg.Maintenance != nil && cfg.Maintenance.Execute
		if tu.Spec.Maintenance == nil {
			if grantMaint {
				return errors.New("grant authorizes only maintenance runs; spec.maintenance is required")
			}
			return nil
		}
		if !grantMaint {
			return errors.New("spec.maintenance requires a grant with config.maintenance.execute: true")
		}
		if _, ok := LookupMaintenanceProcedure(tu.Spec.Maintenance.Procedure); !ok {
			return fmt.Errorf("maintenance procedure %q is not supported by this executor", tu.Spec.Maintenance.Procedure)
		}
		if !slices.Contains(cfg.Maintenance.Procedures, tu.Spec.Maintenance.Procedure) {
			return fmt.Errorf("grant does not authorize maintenance procedure %q", tu.Spec.Maintenance.Procedure)
		}
		if len(tu.Spec.Nodes) != 1 {
			return errors.New("maintenance requires exactly one node")
		}
		if tu.Spec.Reboot == nil || (tu.Spec.Reboot.Mode != "" && tu.Spec.Reboot.Mode != v1alpha1.TalosRebootModeDefault) {
			return errors.New("maintenance requires the default reboot mode")
		}
	case v1alpha1.TalosOperationClearFence:
		lease := tu.Spec.ClearFence != nil && tu.Spec.ClearFence.MaintenanceLease != nil
		grantLease := cfg.Maintenance != nil && cfg.Maintenance.ClearLease
		if lease != grantLease {
			if lease {
				return errors.New("spec.clearFence.maintenanceLease requires a ClearFence grant with config.maintenance.clearLease: true")
			}
			return errors.New("grant authorizes only ClearFence of a maintenance Lease; spec.clearFence.maintenanceLease is required")
		}
	default:
		if tu.Spec.Maintenance != nil {
			return fmt.Errorf("spec.maintenance is not allowed with operation %s", tu.Spec.Operation)
		}
	}
	return nil
}

// MaintenanceHoldsLease reports whether tu armed a maintenance run whose
// Lease epoch has not been proven released. Such a run keeps the TalosUpgrade
// finalizer and blocks every other TalosUpgrade like a dispatch fence.
func MaintenanceHoldsLease(tu *v1alpha1.TalosUpgrade) bool {
	if tu == nil || tu.Spec.Maintenance == nil || tu.Status.Maintenance == nil || tu.Status.Maintenance.Run == nil {
		return false
	}
	run := tu.Status.Maintenance.Run
	if run.LeaseReleasedAt != nil {
		return false
	}
	// Arming persists the run before the Lease claim, so an Arming run may
	// already hold the Lease.
	return run.ClaimedAt != nil || run.State == v1alpha1.TalosMaintenanceArming
}

type canonicalMaintenanceFact struct {
	Gate          string `json:"gate"`
	MaxAgeSeconds int64  `json:"maxAgeSeconds"`
}

type canonicalMaintenanceCheckpoint struct {
	Name  string                     `json:"name"`
	Facts []canonicalMaintenanceFact `json:"facts"`
}

type canonicalMaintenancePDB struct {
	Name     string `json:"name"`
	UID      string `json:"uid"`
	Selector string `json:"selector"`
}

type canonicalMaintenancePinned struct {
	Namespace string                    `json:"namespace"`
	Name      string                    `json:"name"`
	UID       string                    `json:"uid"`
	OwnerKind string                    `json:"ownerKind"`
	OwnerName string                    `json:"ownerName"`
	OwnerUID  string                    `json:"ownerUID"`
	PDBs      []canonicalMaintenancePDB `json:"pdbs"`
}

type canonicalMaintenanceRetained struct {
	Namespace string `json:"namespace"`
	Name      string `json:"name"`
	UID       string `json:"uid"`
	Reason    string `json:"reason"`
}

type canonicalMaintenanceStorage struct {
	FSID        string   `json:"fsid"`
	OSDMapEpoch int64    `json:"osdMapEpoch"`
	OSDs        []int32  `json:"osds"`
	QuorumNames []string `json:"quorumNames"`
	ObservedAt  string   `json:"observedAt"`
}

type canonicalMaintenancePlan struct {
	// Grant binding.
	Execute           bool                             `json:"execute"`
	GrantProcedures   []string                         `json:"grantProcedures"`
	GrantConflicting  []string                         `json:"grantConflictingGrants"`
	Procedure         string                           `json:"procedure"`
	Steps             []string                         `json:"steps"`
	Allowlist         []string                         `json:"allowlist"`
	Checkpoints       []canonicalMaintenanceCheckpoint `json:"checkpoints"`
	GatheredAt        string                           `json:"gatheredAt"`
	ValidUntil        string                           `json:"validUntil"`
	Node              string                           `json:"node"`
	Endpoint          string                           `json:"endpoint"`
	KubeNodeName      string                           `json:"kubeNodeName"`
	KubeNodeUID       string                           `json:"kubeNodeUID"`
	KubeNodeAddresses []string                         `json:"kubeNodeAddresses"`
	BootID            string                           `json:"bootID"`
	CatalogUID        string                           `json:"catalogUID"`
	CatalogRV         string                           `json:"catalogResourceVersion"`
	CatalogGeneration int64                            `json:"catalogGeneration"`
	ConflictingGrants []string                         `json:"conflictingGrants"`
	LeaseNamespace    string                           `json:"leaseNamespace"`
	LeaseName         string                           `json:"leaseName"`
	LeaseUID          string                           `json:"leaseUID"`
	Pinned            []canonicalMaintenancePinned     `json:"pinned"`
	Retained          []canonicalMaintenanceRetained   `json:"retained"`
	Storage           *canonicalMaintenanceStorage     `json:"storage,omitempty"`
	Blockers          []string                         `json:"blockers"`
}

func canonicalTime(t time.Time) string {
	return t.UTC().Truncate(time.Second).Format(time.RFC3339)
}

// canonicalizeMaintenancePlan returns the digest input of a maintenance plan.
// It checks that the plan names the TalosUpgrade's procedure and node and
// carries that procedure's exact frozen definition.
func canonicalizeMaintenancePlan(tu *v1alpha1.TalosUpgrade, cfg GrantConfig, endpoint string) (*canonicalMaintenancePlan, error) {
	if tu.Spec.Maintenance == nil {
		return nil, nil
	}
	if tu.Status.Maintenance == nil || tu.Status.Maintenance.Plan == nil {
		return nil, ErrMaintenancePlanPending
	}
	plan := tu.Status.Maintenance.Plan
	proc, ok := LookupMaintenanceProcedure(tu.Spec.Maintenance.Procedure)
	if !ok {
		return nil, fmt.Errorf("maintenance procedure %q is not supported by this executor", tu.Spec.Maintenance.Procedure)
	}
	if plan.Procedure != proc.Name {
		return nil, fmt.Errorf("maintenance plan procedure %q does not match spec %q", plan.Procedure, proc.Name)
	}
	if !slices.Equal(plan.Steps, proc.Steps) || !slices.Equal(plan.Allowlist, proc.Allowlist) {
		return nil, errors.New("maintenance plan steps or allowlist differ from the frozen procedure")
	}
	if len(plan.Checkpoints) != len(proc.Checkpoints) {
		return nil, errors.New("maintenance plan checkpoints differ from the frozen procedure")
	}
	for i := range proc.Checkpoints {
		if plan.Checkpoints[i].Name != proc.Checkpoints[i].Name || !slices.Equal(plan.Checkpoints[i].Facts, proc.Checkpoints[i].Facts) {
			return nil, errors.New("maintenance plan checkpoints differ from the frozen procedure")
		}
	}
	if len(tu.Spec.Nodes) != 1 || plan.Node != tu.Spec.Nodes[0] || plan.Endpoint != endpoint {
		return nil, errors.New("maintenance plan node or endpoint does not match the TalosUpgrade")
	}
	canon := &canonicalMaintenancePlan{
		Procedure:         string(plan.Procedure),
		Steps:             slices.Clone(plan.Steps),
		GatheredAt:        canonicalTime(plan.GatheredAt.Time),
		ValidUntil:        canonicalTime(plan.ValidUntil.Time),
		Node:              plan.Node,
		Endpoint:          plan.Endpoint,
		KubeNodeName:      plan.KubeNodeName,
		KubeNodeUID:       string(plan.KubeNodeUID),
		KubeNodeAddresses: slices.Clone(plan.KubeNodeAddresses),
		BootID:            plan.BootID,
		CatalogUID:        string(plan.Catalog.UID),
		CatalogRV:         plan.Catalog.ResourceVersion,
		CatalogGeneration: plan.Catalog.Generation,
		ConflictingGrants: slices.Clone(plan.ConflictingGrants),
		LeaseNamespace:    plan.Lease.Namespace,
		LeaseName:         plan.Lease.Name,
		LeaseUID:          string(plan.Lease.UID),
		Blockers:          slices.Clone(plan.Blockers),
	}
	if cfg.Maintenance != nil {
		canon.Execute = cfg.Maintenance.Execute
		for _, p := range cfg.Maintenance.Procedures {
			canon.GrantProcedures = append(canon.GrantProcedures, string(p))
		}
		canon.GrantConflicting = slices.Clone(cfg.Maintenance.ConflictingGrants)
		slices.Sort(canon.GrantProcedures)
		slices.Sort(canon.GrantConflicting)
	}
	for _, a := range plan.Allowlist {
		canon.Allowlist = append(canon.Allowlist, string(a))
	}
	for _, c := range plan.Checkpoints {
		cc := canonicalMaintenanceCheckpoint{Name: c.Name}
		for _, f := range c.Facts {
			cc.Facts = append(cc.Facts, canonicalMaintenanceFact(f))
		}
		canon.Checkpoints = append(canon.Checkpoints, cc)
	}
	for _, p := range plan.Pinned {
		cp := canonicalMaintenancePinned{
			Namespace: p.Namespace, Name: p.Name, UID: string(p.UID),
			OwnerKind: p.OwnerKind, OwnerName: p.OwnerName, OwnerUID: string(p.OwnerUID),
		}
		for _, b := range p.PDBs {
			cp.PDBs = append(cp.PDBs, canonicalMaintenancePDB{Name: b.Name, UID: string(b.UID), Selector: b.Selector})
		}
		canon.Pinned = append(canon.Pinned, cp)
	}
	for _, p := range plan.Retained {
		canon.Retained = append(canon.Retained, canonicalMaintenanceRetained{
			Namespace: p.Namespace, Name: p.Name, UID: string(p.UID), Reason: p.Reason,
		})
	}
	if s := plan.StorageBaseline; s != nil {
		canon.Storage = &canonicalMaintenanceStorage{
			FSID:        s.FSID,
			OSDMapEpoch: s.OSDMapEpoch,
			OSDs:        slices.Clone(s.OSDs),
			QuorumNames: slices.Clone(s.QuorumNames),
			ObservedAt:  canonicalTime(s.ObservedAt.Time),
		}
	}
	return canon, nil
}

type canonicalClearLeaseIntent struct {
	Seq     int64  `json:"seq"`
	Action  string `json:"action"`
	State   string `json:"state"`
	Settled bool   `json:"settled"`
	Reason  string `json:"reason"`
}

type canonicalClearLease struct {
	LeaseUID          string                      `json:"leaseUID"`
	LeaseName         string                      `json:"leaseName"`
	LeaseNamespace    string                      `json:"leaseNamespace"`
	Epoch             int64                       `json:"epoch"`
	Incarnation       string                      `json:"incarnation"`
	HolderLive        bool                        `json:"holderLive"`
	RunState          string                      `json:"runState"`
	Intents           []canonicalClearLeaseIntent `json:"intents"`
	KubeNodeUID       string                      `json:"kubeNodeUID"`
	NodeRV            string                      `json:"nodeResourceVersion"`
	OwnedCordon       bool                        `json:"ownedCordon"`
	NodeUnschedulable bool                        `json:"nodeUnschedulable"`
	Dirty             []string                    `json:"dirty"`
	Blockers          []string                    `json:"blockers"`
	Facts             []canonicalMaintenanceFact  `json:"facts"`
}

func canonicalizeClearLease(spec *v1alpha1.TalosMaintenanceLeaseTarget, ev *v1alpha1.TalosMaintenanceClearEvidence) (*canonicalClearLease, error) {
	if ev == nil {
		return nil, ErrClearFenceEvidencePending
	}
	if string(ev.Lease.UID) != spec.LeaseUID || ev.Epoch != spec.Epoch {
		return nil, errors.New("maintenance Lease evidence does not match spec.clearFence.maintenanceLease")
	}
	out := &canonicalClearLease{
		LeaseUID:          string(ev.Lease.UID),
		LeaseName:         ev.Lease.Name,
		LeaseNamespace:    ev.Lease.Namespace,
		Epoch:             ev.Epoch,
		Incarnation:       ev.Incarnation,
		HolderLive:        ev.HolderLive,
		RunState:          string(ev.RunState),
		KubeNodeUID:       string(ev.KubeNodeUID),
		NodeRV:            ev.NodeResourceVersion,
		OwnedCordon:       ev.OwnedCordon,
		NodeUnschedulable: ev.NodeUnschedulable,
		Dirty:             slices.Clone(ev.Dirty),
		Blockers:          slices.Clone(ev.Blockers),
	}
	for _, i := range ev.Intents {
		out.Intents = append(out.Intents, canonicalClearLeaseIntent{
			Seq: i.Seq, Action: string(i.Action), State: string(i.State), Settled: i.Settled, Reason: i.Reason,
		})
	}
	for _, f := range ClearLeaseFacts {
		out.Facts = append(out.Facts, canonicalMaintenanceFact(f))
	}
	return out, nil
}

// ValidateClearFenceTargetKind checks that a ClearFence and its target agree
// on what is cleared: a ClearFence-for-Lease clears only the exact held Lease
// epoch of a maintenance run, and a plain ClearFence never clears a
// maintenance run, because removing the finalizer would not release the Lease.
func ValidateClearFenceTargetKind(clearFence, target *v1alpha1.TalosUpgrade) error {
	if clearFence.Spec.ClearFence == nil {
		return errors.New("ClearFence requires spec.clearFence")
	}
	lease := clearFence.Spec.ClearFence.MaintenanceLease
	if lease == nil {
		if target.Spec.Maintenance != nil {
			return fmt.Errorf("TalosUpgrade %s/%s is a maintenance run; clear it with spec.clearFence.maintenanceLease", target.Namespace, target.Name)
		}
		return nil
	}
	if target.Spec.Maintenance == nil || target.Status.Maintenance == nil || target.Status.Maintenance.Run == nil {
		return fmt.Errorf("TalosUpgrade %s/%s has no maintenance run", target.Namespace, target.Name)
	}
	run := target.Status.Maintenance.Run
	if string(run.Lease.UID) != lease.LeaseUID || run.Epoch != lease.Epoch {
		return fmt.Errorf("TalosUpgrade %s/%s holds Lease %s epoch %d, not %s epoch %d",
			target.Namespace, target.Name, run.Lease.UID, run.Epoch, lease.LeaseUID, lease.Epoch)
	}
	if !run.State.IsHeld() {
		return fmt.Errorf("maintenance run of TalosUpgrade %s/%s is %s, not held", target.Namespace, target.Name, run.State)
	}
	return nil
}
