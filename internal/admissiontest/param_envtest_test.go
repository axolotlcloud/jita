package admissiontest

import (
	"context"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/envtest"

	"github.com/axolotlcloud/jita/api/v1alpha1"
)

// TestWaitForAccessCatalogParamEnvtest runs the helper against a real API
// server: it must return once admission evaluates the catalog write, fail
// with the resourceVersion admission does evaluate when that never catches
// up, and leave no probe behind either way.
func TestWaitForAccessCatalogParamEnvtest(t *testing.T) {
	env := &envtest.Environment{
		CRDDirectoryPaths:     []string{filepath.Join("..", "..", "deploy", "crd", "bases")},
		ErrorIfCRDPathMissing: true,
	}
	cfg, err := env.Start()
	if err != nil {
		t.Fatalf("start envtest: %v (set KUBEBUILDER_ASSETS via setup-envtest)", err)
	}
	t.Cleanup(func() {
		if err := env.Stop(); err != nil {
			t.Errorf("stop envtest: %v", err)
		}
	})
	c, err := client.New(cfg, client.Options{Scheme: testScheme(t)})
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()

	ac := &v1alpha1.AccessCatalog{
		ObjectMeta: metav1.ObjectMeta{Name: v1alpha1.DefaultAccessCatalogName},
		Spec: v1alpha1.AccessCatalogSpec{
			Grants: []v1alpha1.CatalogGrant{},
			Subjects: []v1alpha1.Subject{{
				Name:   "requester",
				Source: "kubernetes",
				When:   []v1alpha1.ClaimCondition{{Claim: "username", Values: []string{"requester"}}},
				Grants: []string{v1alpha1.WildcardAll},
			}},
			Approvers: []v1alpha1.Approver{{
				Name:     "approver",
				Source:   "kubernetes",
				When:     []v1alpha1.ClaimCondition{{Claim: "username", Values: []string{"approver"}}},
				Grants:   []string{v1alpha1.WildcardAll},
				Subjects: []string{v1alpha1.WildcardAll},
			}},
		},
	}
	if err := c.Create(ctx, ac); err != nil {
		t.Fatal(err)
	}
	if err := WaitForAccessCatalogParam(ctx, c, ac.ResourceVersion, 30*time.Second); err != nil {
		t.Fatalf("after create: %v", err)
	}
	assertNoProbe(t, c)

	// A later write, waited for by two callers at once: each has its own
	// probe.
	ac.Labels = map[string]string{"updated": "true"}
	if err := c.Update(ctx, ac); err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	errs := make([]error, 2)
	for i := range errs {
		wg.Add(1)
		go func() {
			defer wg.Done()
			errs[i] = WaitForAccessCatalogParam(ctx, c, ac.ResourceVersion, 30*time.Second)
		}()
	}
	wg.Wait()
	for i, err := range errs {
		if err != nil {
			t.Errorf("after update, caller %d: %v", i, err)
		}
	}
	assertNoProbe(t, c)

	// A resourceVersion that no catalog reaches: the error names the one
	// admission evaluates.
	rv, err := strconv.ParseUint(ac.ResourceVersion, 10, 64)
	if err != nil {
		t.Fatal(err)
	}
	err = WaitForAccessCatalogParam(ctx, c, strconv.FormatUint(rv+1_000_000, 10), 3*time.Second)
	if err == nil || !strings.Contains(err.Error(), "last: admission evaluates AccessCatalog resourceVersion "+ac.ResourceVersion) {
		t.Errorf("unreachable resourceVersion: want a timeout naming resourceVersion %s, got %v", ac.ResourceVersion, err)
	}
	assertNoProbe(t, c)
}
