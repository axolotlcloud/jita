package maintenance

import (
	"slices"
	"strings"
)

// unconfiguredSuffix marks the gate coverageGates adds for an omitted
// config.maintenance block.
const unconfiguredSuffix = "-unconfigured"

// conditionalManual names the blocking gates that report a manual outcome in
// one known case, and that case. They are the dynamic manual gates a run's
// manual-gate allowlist accepts.
var conditionalManual = map[string]string{
	"ceph-noout-scope":        "when Ceph reports OSD_FLAGS",
	"target-apiserver-readyz": "unless a check verifies the target is a worker",
}

// ManualGate is a gate a person verifies because jita has no read-only
// source for it. When is empty for a gate that is always manual and names
// the case otherwise.
type ManualGate struct {
	Name string
	When string
}

// ManualGates lists, in predicate order and without duplicates, the manual
// gates of cfg's predicates: the runbook facts a person verifies, then the
// blocking gates that turn manual in a known case. It leaves out the
// <block>-unconfigured gates (see UnconfiguredGates) and the names in skip.
func ManualGates(cfg Config, skip ...string) []ManualGate {
	var out []ManualGate
	seen := map[string]bool{}
	for _, gates := range predicateGates(cfg) {
		for _, g := range gates {
			when, conditional := conditionalManual[g.name]
			if !g.manual && !conditional {
				continue
			}
			if seen[g.name] || slices.Contains(skip, g.name) || strings.HasSuffix(g.name, unconfiguredSuffix) {
				continue
			}
			seen[g.name] = true
			out = append(out, ManualGate{Name: g.name, When: when})
		}
	}
	return out
}

// UnconfiguredGates lists, in predicate order and without duplicates, the
// gates cfg leaves unchecked because it omits a config.maintenance block. A
// person can't attest these: a run refuses them.
func UnconfiguredGates(cfg Config) []string {
	var out []string
	for _, gates := range predicateGates(cfg) {
		for _, g := range gates {
			if strings.HasSuffix(g.name, unconfiguredSuffix) && !slices.Contains(out, g.name) {
				out = append(out, g.name)
			}
		}
	}
	return out
}

func predicateGates(cfg Config) [][]gate {
	return [][]gate{preDisruptionGates(cfg), windowGates(cfg), safeToUncordonGates(cfg), restoredGates(cfg)}
}
