package web

import (
	"strings"
	"testing"

	"github.com/axolotlcloud/jita/pkg/provider/talos/maintenance"
)

func TestFormatMaintenanceConfigShowsPassFlags(t *testing.T) {
	c := &maintenance.Config{Ceph: &maintenance.CephConfig{Namespace: "rook-ceph", Cluster: "rook-ceph", PoolSize: 3}}
	if got := formatMaintenanceConfig(c); strings.Contains(got, "pass-wide") {
		t.Fatalf("no passFlags rendered %q", got)
	}

	c.Ceph.PassFlags = []string{"noout"}
	if got := formatMaintenanceConfig(c); !strings.Contains(got, "pool size 3, pass-wide flags noout)") {
		t.Fatalf("formatMaintenanceConfig = %q, want the pass-wide flags", got)
	}
}

func TestFormatMaintenanceConfigShowsAllowedOSImages(t *testing.T) {
	c := &maintenance.Config{OSImages: []string{"Talos (v1.11.5)", "Talos (v1.12.1)"}}
	if got := formatMaintenanceConfig(c); !strings.Contains(got, "allowed OS images=Talos (v1.11.5) or Talos (v1.12.1)") {
		t.Fatalf("formatMaintenanceConfig = %q, want both allowed OS images", got)
	}
}
