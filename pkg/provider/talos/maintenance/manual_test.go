package maintenance

import (
	"slices"
	"testing"
)

func TestManualGates(t *testing.T) {
	bare := ManualGates(Config{})
	for _, want := range []string{"apiserver-readyz", "boot-proof", "ceph-unconfigured"} {
		if !slices.Contains(bare, want) {
			t.Errorf("ManualGates(empty) = %v, missing %q", bare, want)
		}
	}
	seen := map[string]bool{}
	for _, g := range bare {
		if seen[g] {
			t.Fatalf("ManualGates lists %q twice: %v", g, bare)
		}
		seen[g] = true
	}
	withCeph := ManualGates(Config{Ceph: &CephConfig{}, Mesh: &MeshConfig{}}, "boot-proof")
	for _, want := range []string{"ceph-balancer", "mesh-live-traffic", "rgw-data-path"} {
		if !slices.Contains(withCeph, want) {
			t.Errorf("ManualGates(ceph, mesh) = %v, missing %q", withCeph, want)
		}
	}
	if slices.Contains(withCeph, "boot-proof") || slices.Contains(withCeph, "ceph-unconfigured") {
		t.Errorf("ManualGates(ceph, mesh, skip boot-proof) = %v", withCeph)
	}
}
