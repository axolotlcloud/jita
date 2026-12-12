package main

import (
	"slices"
	"strings"
	"testing"

	"k8s.io/apimachinery/pkg/types"

	k8sprovider "github.com/axolotlcloud/jita/pkg/provider/kubernetes"
	talosprovider "github.com/axolotlcloud/jita/pkg/provider/talos"
)

func TestBuildProviders(t *testing.T) {
	provs, names, err := buildProviders("kubernetes, kubernetes ", providerOptions{})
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

	talosOpts := providerOptions{
		talos: talosprovider.Options{
			CASecret:             types.NamespacedName{Namespace: talosprovider.DefaultCASecretNamespace, Name: talosprovider.DefaultCASecretName},
			CredentialNamespaces: []string{"devbox", "jita"},
		},
	}
	provs, names, err = buildProviders("talos,kubernetes", talosOpts)
	if err != nil {
		t.Fatalf("unexpected error for talos,kubernetes: %v", err)
	}
	if len(provs) != 2 || !slices.Equal(names, []string{"kubernetes", "talos"}) {
		t.Fatalf("got provs=%d names=%v, want [kubernetes talos]", len(provs), names)
	}
	tp, ok := provs[0].(*talosprovider.Provider)
	if !ok {
		t.Fatalf("expected *talos.Provider first, got %T", provs[0])
	}
	if tp.CASecret != (types.NamespacedName{Namespace: talosprovider.DefaultCASecretNamespace, Name: talosprovider.DefaultCASecretName}) {
		t.Fatalf("CASecret = %v, want %s/%s", tp.CASecret, talosprovider.DefaultCASecretNamespace, talosprovider.DefaultCASecretName)
	}
	if !slices.Equal(tp.Store.Namespaces, []string{"devbox", "jita"}) {
		t.Fatalf("Store.Namespaces = %v, want [devbox jita]", tp.Store.Namespaces)
	}

	for _, tc := range []struct {
		name string
		opts talosprovider.Options
	}{
		{
			name: "rejects CA secret outside jita-system",
			opts: talosprovider.Options{CASecret: types.NamespacedName{Namespace: "custom-ns", Name: talosprovider.DefaultCASecretName}},
		},
		{
			name: "rejects non-pinned CA secret name",
			opts: talosprovider.Options{CASecret: types.NamespacedName{Namespace: talosprovider.DefaultCASecretNamespace, Name: "other-ca"}},
		},
		{
			name: "rejects jita-system in CredentialNamespaces",
			opts: talosprovider.Options{CredentialNamespaces: []string{"jita", "jita-system"}},
		},
		{
			name: "rejects jita-system in CredentialCleanupNamespaces",
			opts: talosprovider.Options{CredentialCleanupNamespaces: []string{"jita-system"}},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if _, _, err := buildProviders("talos", providerOptions{talos: tc.opts}); err == nil {
				t.Fatalf("buildProviders(%s): expected error", tc.name)
			}
		})
	}

	if _, _, err := buildProviders("", providerOptions{}); err == nil {
		t.Fatal("expected error for empty --provider")
	}
	if _, _, err := buildProviders("unknown", providerOptions{}); err == nil {
		t.Fatal("expected error for unknown provider")
	}
}

func TestParseCSV(t *testing.T) {
	got := parseCSV(" devbox, ,jita,devbox ")
	want := []string{"devbox", "jita"}
	if !slices.Equal(got, want) {
		t.Fatalf("parseCSV = %v, want %v", got, want)
	}
}
