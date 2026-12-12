package main

import (
	"slices"
	"strings"
	"testing"

	k8sprovider "github.com/axolotlcloud/jita/pkg/provider/kubernetes"
)

func TestBuildProviders(t *testing.T) {
	provs, names, err := buildProviders("kubernetes, kubernetes ")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(provs) != 1 || !slices.Equal(names, []string{"kubernetes"}) {
		t.Fatalf("got provs=%d names=%v, want [kubernetes]", len(provs), names)
	}
	if _, ok := provs[0].(*k8sprovider.Provider); !ok {
		t.Fatalf("expected *kubernetes.Provider, got %T", provs[0])
	}
	if id := "jita-controller-" + strings.Join(names, "-"); id != "jita-controller-kubernetes" {
		t.Fatalf("default leaderElectionID = %q, want jita-controller-kubernetes", id)
	}

	if _, _, err := buildProviders(""); err == nil {
		t.Fatal("expected error for empty --provider")
	}
	if _, _, err := buildProviders("unknown"); err == nil {
		t.Fatal("expected error for unknown provider")
	}
}
