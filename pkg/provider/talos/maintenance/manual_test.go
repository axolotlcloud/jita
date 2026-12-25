package maintenance

import (
	"slices"
	"strings"
	"testing"
)

func manualNames(gates []ManualGate) []string {
	out := make([]string, 0, len(gates))
	for _, g := range gates {
		out = append(out, g.Name)
	}
	return out
}

func TestManualGates(t *testing.T) {
	bareGates := ManualGates(Config{})
	bare := manualNames(bareGates)
	for _, want := range []string{"apiserver-readyz", "boot-proof", "target-apiserver-readyz"} {
		if !slices.Contains(bare, want) {
			t.Errorf("ManualGates(empty) = %v, missing %q", bare, want)
		}
	}
	seen := map[string]bool{}
	for _, g := range bareGates {
		if seen[g.Name] {
			t.Fatalf("ManualGates lists %q twice: %v", g.Name, bare)
		}
		seen[g.Name] = true
		// A person can't attest an omitted block: a run refuses it.
		if strings.HasSuffix(g.Name, "-unconfigured") {
			t.Errorf("ManualGates(empty) lists %q as attestable", g.Name)
		}
		if (g.Name == "target-apiserver-readyz") != (g.When != "") {
			t.Errorf("ManualGates(empty): %q has When %q", g.Name, g.When)
		}
	}
	if slices.Contains(bare, "ceph-noout-scope") {
		t.Errorf("ManualGates(empty) = %v lists a Ceph gate without Ceph", bare)
	}

	withCeph := manualNames(ManualGates(Config{Ceph: &CephConfig{}, Mesh: &MeshConfig{}}, "boot-proof"))
	for _, want := range []string{"ceph-balancer", "mesh-live-traffic", "rgw-data-path", "ceph-noout-scope", "target-apiserver-readyz"} {
		if !slices.Contains(withCeph, want) {
			t.Errorf("ManualGates(ceph, mesh) = %v, missing %q", withCeph, want)
		}
	}
	if slices.Contains(withCeph, "boot-proof") || slices.Contains(withCeph, "ceph-unconfigured") {
		t.Errorf("ManualGates(ceph, mesh, skip boot-proof) = %v", withCeph)
	}
}

func TestUnconfiguredGates(t *testing.T) {
	bare := UnconfiguredGates(Config{})
	for _, want := range []string{"ceph-unconfigured", "cnpg-unconfigured", "bgp-unconfigured", "nodeAgents-unconfigured"} {
		if !slices.Contains(bare, want) {
			t.Errorf("UnconfiguredGates(empty) = %v, missing %q", bare, want)
		}
	}
	for i, g := range bare {
		if !strings.HasSuffix(g, "-unconfigured") || slices.Contains(bare[i+1:], g) {
			t.Errorf("UnconfiguredGates(empty) = %v: bad or repeated %q", bare, g)
		}
	}
	if got := UnconfiguredGates(Config{Ceph: &CephConfig{}}); slices.Contains(got, "ceph-unconfigured") {
		t.Errorf("UnconfiguredGates(ceph) = %v", got)
	}
}

// Every conditional manual gate names a gate that exists, so a rename can't
// silently drop it from the approval view.
func TestConditionalManualGatesExist(t *testing.T) {
	var all []string
	for _, gates := range predicateGates(Config{Ceph: &CephConfig{}}) {
		for _, g := range gates {
			all = append(all, g.name)
		}
	}
	for name := range conditionalManual {
		if !slices.Contains(all, name) {
			t.Errorf("conditional manual gate %q is in no predicate", name)
		}
	}
}
