package maintenance

import "slices"

// ManualGates lists, in predicate order and without duplicates, the manual
// gates that cfg's predicates contain: the runbook facts a person verifies
// because jita has no read-only source for them. Names in skip are left out.
func ManualGates(cfg Config, skip ...string) []string {
	var out []string
	for _, gates := range [][]gate{preDisruptionGates(cfg), windowGates(cfg), safeToUncordonGates(cfg), restoredGates(cfg)} {
		for _, g := range gates {
			if g.manual && !slices.Contains(out, g.name) && !slices.Contains(skip, g.name) {
				out = append(out, g.name)
			}
		}
	}
	return out
}
