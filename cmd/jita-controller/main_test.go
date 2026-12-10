package main

import (
	"slices"
	"strings"
	"testing"

	k8sprovider "github.com/axolotlcloud/jita/pkg/provider/kubernetes"
)

func TestBuildProviders(t *testing.T) {
	provs, names, err := buildProviders("kubernetes, kubernetes ", []string{"requests", "controller"})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(provs) != 1 || !slices.Equal(names, []string{"kubernetes"}) {
		t.Fatalf("got provs=%d names=%v, want [kubernetes]", len(provs), names)
	}
	k8s, ok := provs[0].(*k8sprovider.Provider)
	if !ok || !slices.Equal(k8s.ForbiddenNamespaces, []string{"requests", "controller"}) {
		t.Fatalf("kubernetes provider should forbid the requests and controller namespaces, got %+v", provs[0])
	}
	if id := "jita-controller-" + strings.Join(names, "-"); id != "jita-controller-kubernetes" {
		t.Fatalf("default leaderElectionID = %q, want jita-controller-kubernetes", id)
	}

	if _, _, err := buildProviders("", nil); err == nil {
		t.Fatal("expected error for empty --provider")
	}
	if _, _, err := buildProviders("unknown", nil); err == nil {
		t.Fatal("expected error for unknown provider")
	}
}
