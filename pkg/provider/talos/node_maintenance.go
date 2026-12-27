package talos

import (
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/util/validation"

	"github.com/axolotlcloud/jita/api/v1alpha1"
	"github.com/axolotlcloud/jita/pkg/provider/talos/maintenance"
)

// NodeMaintenanceProcedure names the NodeMaintenance step sequence bound into
// the plan digest. Changing the steps a run takes changes this name.
const NodeMaintenanceProcedure = "node-maintenance/v1"

// NodeMaintenance budgets. Each step timeout is at most MaxStepTimeout.
const (
	DefaultMigrationTimeout  = 10 * time.Minute
	DefaultDrainTimeout      = 15 * time.Minute
	DefaultWindowTimeout     = 10 * time.Minute
	DefaultRestoreTimeout    = 20 * time.Minute
	MaxStepTimeout           = time.Hour
	DefaultMinGrantRemaining = time.Hour
	// MinGrantRemaining must leave the uncordon step its token floor.
	MinMinGrantRemaining = 15 * time.Minute
	MaxMinGrantRemaining = 2 * time.Hour
	MaxAllowedVMIs       = 16
	// DefaultPostUncordonHold is how long after the last run's uncordon the
	// next run waits before its preflight evaluates the gates.
	DefaultPostUncordonHold = 15 * time.Minute
	MinPostUncordonHold     = time.Minute
	MaxPostUncordonHold     = time.Hour
)

// NodeMaintenanceConfig is the `config.nodeMaintenance` block of a
// NodeMaintenance grant. Every effective field is bound into the plan digest.
type NodeMaintenanceConfig struct {
	// AllowedActions lists the actions a run may take: Reboot, UpgradeOS, or
	// both.
	AllowedActions []v1alpha1.TalosNodeMaintenanceAction `json:"allowedActions"`
	// AllowedVMIs lists the VMIs a run may live-migrate off the node before
	// the cordon. Any other VMI running on the node fails the preflight.
	AllowedVMIs []NamespacedName `json:"allowedVMIs,omitempty"`
	// MigrationTimeout bounds each VMI migration. Defaults to 10m.
	MigrationTimeout *metav1.Duration `json:"migrationTimeout,omitempty"`
	// DrainTimeout bounds the drain step. Defaults to 15m.
	DrainTimeout *metav1.Duration `json:"drainTimeout,omitempty"`
	// WindowTimeout bounds the wait for the Window predicate. Defaults to 10m.
	WindowTimeout *metav1.Duration `json:"windowTimeout,omitempty"`
	// RestoreTimeout bounds the wait for the Restored predicate after
	// uncordon. Defaults to 20m.
	RestoreTimeout *metav1.Duration `json:"restoreTimeout,omitempty"`
	// MinGrantRemaining is the grant lifetime a run needs left at preflight.
	// Defaults to 60m; between 15m and 2h.
	MinGrantRemaining *metav1.Duration `json:"minGrantRemaining,omitempty"`
	// PostUncordonHold is how long after the previous NodeMaintenance run's
	// uncordon a run waits in preflight before it evaluates the gates. When
	// that uncordon wasn't recorded (an operator uncordoned by hand), the
	// hold counts from when preflight first sees every Node schedulable.
	// Defaults to 15m; between 1m and 1h.
	PostUncordonHold *metav1.Duration `json:"postUncordonHold,omitempty"`
}

// NamespacedName names one namespaced object.
type NamespacedName struct {
	Namespace string `json:"namespace"`
	Name      string `json:"name"`
}

func effectiveDuration(d *metav1.Duration, def time.Duration) time.Duration {
	if d == nil {
		return def
	}
	return d.Duration
}

// EffectiveMigrationTimeout returns MigrationTimeout or its default.
func (c *NodeMaintenanceConfig) EffectiveMigrationTimeout() time.Duration {
	if c == nil {
		return DefaultMigrationTimeout
	}
	return effectiveDuration(c.MigrationTimeout, DefaultMigrationTimeout)
}

// EffectiveDrainTimeout returns DrainTimeout or its default.
func (c *NodeMaintenanceConfig) EffectiveDrainTimeout() time.Duration {
	if c == nil {
		return DefaultDrainTimeout
	}
	return effectiveDuration(c.DrainTimeout, DefaultDrainTimeout)
}

// EffectiveWindowTimeout returns WindowTimeout or its default.
func (c *NodeMaintenanceConfig) EffectiveWindowTimeout() time.Duration {
	if c == nil {
		return DefaultWindowTimeout
	}
	return effectiveDuration(c.WindowTimeout, DefaultWindowTimeout)
}

// EffectiveRestoreTimeout returns RestoreTimeout or its default.
func (c *NodeMaintenanceConfig) EffectiveRestoreTimeout() time.Duration {
	if c == nil {
		return DefaultRestoreTimeout
	}
	return effectiveDuration(c.RestoreTimeout, DefaultRestoreTimeout)
}

// EffectiveMinGrantRemaining returns MinGrantRemaining or its default.
func (c *NodeMaintenanceConfig) EffectiveMinGrantRemaining() time.Duration {
	if c == nil {
		return DefaultMinGrantRemaining
	}
	return effectiveDuration(c.MinGrantRemaining, DefaultMinGrantRemaining)
}

// EffectivePostUncordonHold returns PostUncordonHold or its default.
func (c *NodeMaintenanceConfig) EffectivePostUncordonHold() time.Duration {
	if c == nil {
		return DefaultPostUncordonHold
	}
	return effectiveDuration(c.PostUncordonHold, DefaultPostUncordonHold)
}

// Allows reports whether action is in AllowedActions.
func (c *NodeMaintenanceConfig) Allows(action v1alpha1.TalosNodeMaintenanceAction) bool {
	return c != nil && slices.Contains(c.AllowedActions, action)
}

// sortedAllowedVMIs returns AllowedVMIs as sorted "namespace/name" strings.
func (c *NodeMaintenanceConfig) sortedAllowedVMIs() []string {
	out := []string{}
	if c == nil {
		return out
	}
	for _, v := range c.AllowedVMIs {
		out = append(out, v.Namespace+"/"+v.Name)
	}
	slices.Sort(out)
	return out
}

func validateNodeMaintenanceGrant(grantName string, cfg *GrantConfig) error {
	nm := cfg.NodeMaintenance
	if nm == nil {
		return fmt.Errorf("grant %q with operation %s requires config.nodeMaintenance", grantName, cfg.Operation)
	}
	if cfg.Maintenance == nil {
		return fmt.Errorf("grant %q with operation %s requires config.maintenance (the gate config)", grantName, cfg.Operation)
	}
	if cfg.MaxSnapshotBytes != 0 {
		return fmt.Errorf("grant %q with operation %s forbids config.maxSnapshotBytes", grantName, cfg.Operation)
	}
	if len(nm.AllowedActions) == 0 {
		return fmt.Errorf("grant %q config.nodeMaintenance.allowedActions must list Reboot, UpgradeOS, or both", grantName)
	}
	seen := make(map[v1alpha1.TalosNodeMaintenanceAction]bool, len(nm.AllowedActions))
	for _, a := range nm.AllowedActions {
		if a != v1alpha1.TalosNodeMaintenanceReboot && a != v1alpha1.TalosNodeMaintenanceUpgradeOS {
			return fmt.Errorf("grant %q config.nodeMaintenance.allowedActions has unsupported action %q", grantName, a)
		}
		if seen[a] {
			return fmt.Errorf("grant %q config.nodeMaintenance.allowedActions lists %q twice", grantName, a)
		}
		seen[a] = true
	}
	if seen[v1alpha1.TalosNodeMaintenanceUpgradeOS] {
		if err := compileAllowedImagePattern(grantName, cfg); err != nil {
			return err
		}
		if err := validateVersionBounds(grantName, cfg); err != nil {
			return err
		}
	} else if cfg.AllowedImagePattern != "" || cfg.MaxMinorStep != nil || cfg.MaxVersion != "" {
		return fmt.Errorf("grant %q forbids allowedImagePattern, maxMinorStep, and maxVersion unless config.nodeMaintenance.allowedActions includes UpgradeOS", grantName)
	}
	if len(nm.AllowedVMIs) > MaxAllowedVMIs {
		return fmt.Errorf("grant %q config.nodeMaintenance.allowedVMIs lists more than %d VMIs", grantName, MaxAllowedVMIs)
	}
	vmis := make(map[NamespacedName]bool, len(nm.AllowedVMIs))
	for _, v := range nm.AllowedVMIs {
		if errs := validation.IsDNS1123Label(v.Namespace); len(errs) > 0 {
			return fmt.Errorf("grant %q config.nodeMaintenance.allowedVMIs namespace %q is invalid: %s", grantName, v.Namespace, strings.Join(errs, "; "))
		}
		if errs := validation.IsDNS1123Subdomain(v.Name); len(errs) > 0 {
			return fmt.Errorf("grant %q config.nodeMaintenance.allowedVMIs name %q is invalid: %s", grantName, v.Name, strings.Join(errs, "; "))
		}
		if vmis[v] {
			return fmt.Errorf("grant %q config.nodeMaintenance.allowedVMIs lists %s/%s twice", grantName, v.Namespace, v.Name)
		}
		vmis[v] = true
	}
	for _, f := range []struct {
		name string
		d    *metav1.Duration
	}{{"migrationTimeout", nm.MigrationTimeout}, {"drainTimeout", nm.DrainTimeout}, {"windowTimeout", nm.WindowTimeout}, {"restoreTimeout", nm.RestoreTimeout}} {
		if f.d != nil && (f.d.Duration <= 0 || f.d.Duration > MaxStepTimeout) {
			return fmt.Errorf("grant %q config.nodeMaintenance.%s must be positive and at most %s", grantName, f.name, MaxStepTimeout)
		}
	}
	if d := nm.MinGrantRemaining; d != nil && (d.Duration < MinMinGrantRemaining || d.Duration > MaxMinGrantRemaining) {
		return fmt.Errorf("grant %q config.nodeMaintenance.minGrantRemaining must be between %s and %s", grantName, MinMinGrantRemaining, MaxMinGrantRemaining)
	}
	if d := nm.PostUncordonHold; d != nil && (d.Duration < MinPostUncordonHold || d.Duration > MaxPostUncordonHold) {
		return fmt.Errorf("grant %q config.nodeMaintenance.postUncordonHold must be between %s and %s", grantName, MinPostUncordonHold, MaxPostUncordonHold)
	}
	return nil
}

func validateNodeMaintenanceUpgrade(tu *v1alpha1.TalosUpgrade, cfg GrantConfig) error {
	spec := tu.Spec.NodeMaintenance
	if spec == nil || len(tu.Spec.Nodes) != 1 {
		return errors.New("NodeMaintenance requires spec.nodeMaintenance and exactly one node")
	}
	if tu.Spec.UpgradeOS != nil || tu.Spec.Reboot != nil || tu.Spec.Maintenance != nil {
		return errors.New("NodeMaintenance forbids spec.upgradeOS, spec.reboot, and spec.maintenance; use spec.nodeMaintenance")
	}
	if !cfg.NodeMaintenance.Allows(spec.Action) {
		return fmt.Errorf("NodeMaintenance action %q is not in grant config.nodeMaintenance.allowedActions", spec.Action)
	}
	switch spec.Action {
	case v1alpha1.TalosNodeMaintenanceUpgradeOS:
		if spec.UpgradeOS == nil || spec.Reboot != nil {
			return errors.New("NodeMaintenance action UpgradeOS requires nodeMaintenance.upgradeOS and forbids nodeMaintenance.reboot")
		}
		return validateInstallerImage(spec.UpgradeOS, cfg)
	case v1alpha1.TalosNodeMaintenanceReboot:
		if spec.UpgradeOS != nil {
			return errors.New("NodeMaintenance action Reboot forbids nodeMaintenance.upgradeOS")
		}
		if nodeMaintenanceRebootMode(spec) == v1alpha1.TalosRebootModePowercycle && !cfg.AllowPowercycle {
			return errors.New("reboot mode powercycle requires allowPowercycle: true in grant config")
		}
		return nil
	default:
		return fmt.Errorf("unsupported NodeMaintenance action %q", spec.Action)
	}
}

func nodeMaintenanceRebootMode(spec *v1alpha1.TalosNodeMaintenanceSpec) v1alpha1.TalosRebootMode {
	var mode v1alpha1.TalosRebootMode
	switch {
	case spec.UpgradeOS != nil:
		mode = spec.UpgradeOS.RebootMode
	case spec.Reboot != nil:
		mode = spec.Reboot.Mode
	}
	if mode == "" {
		return v1alpha1.TalosRebootModeDefault
	}
	return mode
}

// canonicalNodeMaintenance binds a NodeMaintenance run's procedure, request,
// grant block, gate config, etcd member bindings, and every other endpoint the
// run may dial into the plan digest. It holds no live evidence: the preflight
// is the run's first step.
type canonicalNodeMaintenance struct {
	Procedure           string              `json:"procedure"`
	Action              string              `json:"action"`
	Image               string              `json:"image,omitempty"`
	RebootMode          string              `json:"rebootMode"`
	AllowedActions      []string            `json:"allowedActions"`
	AllowedImagePattern string              `json:"allowedImagePattern,omitempty"`
	MaxMinorStep        *int                `json:"maxMinorStep,omitempty"`
	MaxVersion          string              `json:"maxVersion,omitempty"`
	AllowedVMIs         []string            `json:"allowedVMIs"`
	MigrationTimeout    string              `json:"migrationTimeout"`
	DrainTimeout        string              `json:"drainTimeout"`
	WindowTimeout       string              `json:"windowTimeout"`
	RestoreTimeout      string              `json:"restoreTimeout"`
	MinGrantRemaining   string              `json:"minGrantRemaining"`
	PostUncordonHold    string              `json:"postUncordonHold"`
	EtcdEndpoints       []canonicalPlanNode `json:"etcdEndpoints"`
	// PeerEndpoints are the non-target config.endpoints, which the Restored
	// step probes for Talos service health, as for Rollback.
	PeerEndpoints []canonicalPlanNode `json:"peerEndpoints"`
	Gates         maintenance.Config  `json:"gates"`
}

func canonicalizeNodeMaintenance(tu *v1alpha1.TalosUpgrade, cfg GrantConfig, etcdNodes []canonicalPlanNode) (*canonicalNodeMaintenance, error) {
	spec := tu.Spec.NodeMaintenance
	if spec == nil || len(tu.Spec.Nodes) != 1 {
		return nil, errors.New("NodeMaintenance requires spec.nodeMaintenance and exactly one node")
	}
	if cfg.NodeMaintenance == nil || cfg.Maintenance == nil {
		return nil, errors.New("NodeMaintenance requires grant config.nodeMaintenance and config.maintenance")
	}
	actions := make([]string, 0, len(cfg.NodeMaintenance.AllowedActions))
	for _, a := range cfg.NodeMaintenance.AllowedActions {
		actions = append(actions, string(a))
	}
	slices.Sort(actions)
	peers := make([]canonicalPlanNode, 0, len(cfg.Endpoints))
	for _, n := range SortedEndpointNames(cfg.Endpoints) {
		if n != tu.Spec.Nodes[0] {
			peers = append(peers, canonicalPlanNode{Name: n, Endpoint: cfg.Endpoints[n]})
		}
	}
	c := &canonicalNodeMaintenance{
		Procedure:         NodeMaintenanceProcedure,
		Action:            string(spec.Action),
		RebootMode:        string(nodeMaintenanceRebootMode(spec)),
		AllowedActions:    actions,
		AllowedVMIs:       cfg.NodeMaintenance.sortedAllowedVMIs(),
		MigrationTimeout:  cfg.NodeMaintenance.EffectiveMigrationTimeout().String(),
		DrainTimeout:      cfg.NodeMaintenance.EffectiveDrainTimeout().String(),
		WindowTimeout:     cfg.NodeMaintenance.EffectiveWindowTimeout().String(),
		RestoreTimeout:    cfg.NodeMaintenance.EffectiveRestoreTimeout().String(),
		MinGrantRemaining: cfg.NodeMaintenance.EffectiveMinGrantRemaining().String(),
		PostUncordonHold:  cfg.NodeMaintenance.EffectivePostUncordonHold().String(),
		EtcdEndpoints:     etcdNodes,
		PeerEndpoints:     peers,
		Gates:             *cfg.Maintenance,
	}
	if spec.UpgradeOS != nil {
		c.Image = spec.UpgradeOS.Image
	}
	if cfg.NodeMaintenance.Allows(v1alpha1.TalosNodeMaintenanceUpgradeOS) {
		c.AllowedImagePattern = cfg.AllowedImagePattern
		step := cfg.EffectiveMaxMinorStep()
		c.MaxMinorStep = &step
		if mv := cfg.EffectiveMaxVersion(); mv != nil {
			c.MaxVersion = mv.String()
		}
	}
	return c, nil
}

// NodeMaintenanceDone reports whether every node of a NodeMaintenance run
// reached step Done. A verified boot alone is not completion: the node must
// also be uncordoned and the cluster restored.
func NodeMaintenanceDone(tu *v1alpha1.TalosUpgrade) bool {
	nm := tu.Status.NodeMaintenance
	if nm == nil || len(tu.Spec.Nodes) == 0 || len(nm.Nodes) != len(tu.Spec.Nodes) {
		return false
	}
	for i, n := range nm.Nodes {
		if n.Name != tu.Spec.Nodes[i] || n.Step != v1alpha1.TalosNodeMaintenanceStepDone {
			return false
		}
	}
	return true
}
