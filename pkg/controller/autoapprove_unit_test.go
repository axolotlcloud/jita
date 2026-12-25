package controller

import (
	"context"
	"strings"
	"testing"
	"time"

	apiextensionsv1 "k8s.io/apiextensions-apiserver/pkg/apis/apiextensions/v1"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"

	"github.com/axolotlcloud/jita/api/v1alpha1"
	"github.com/axolotlcloud/jita/pkg/provider"
	k8sprovider "github.com/axolotlcloud/jita/pkg/provider/kubernetes"
	talosprovider "github.com/axolotlcloud/jita/pkg/provider/talos"
)

func optIn(g v1alpha1.CatalogGrant) v1alpha1.CatalogGrant {
	g.AutoApprove = &v1alpha1.AutoApprovePolicy{MaxDuration: metav1.Duration{Duration: 30 * time.Minute}}
	return g
}

func talosGrant(name, config string) v1alpha1.CatalogGrant {
	return v1alpha1.CatalogGrant{
		Name:            name,
		Provider:        talosprovider.ProviderName,
		Target:          v1alpha1.TargetRequired,
		DefaultDuration: metav1.Duration{Duration: 15 * time.Minute},
		MaxDuration:     metav1.Duration{Duration: 30 * time.Minute},
		Config:          &apiextensionsv1.JSON{Raw: []byte(config)},
	}
}

// TestGrantStatusReportsAutoApprove checks that each provider's grant status
// reports the autoApprove opt-in: accepted only for the Talos os:reader grant,
// refused with a clear message for every other kind, and absent when a grant
// doesn't opt in.
func TestGrantStatusReportsAutoApprove(t *testing.T) {
	const ep = `"endpoints":{"cp-1":"10.0.0.11"}`
	ac := &v1alpha1.AccessCatalog{
		ObjectMeta: metav1.ObjectMeta{Name: v1alpha1.DefaultAccessCatalogName, UID: "cat", Generation: 7},
		Spec: v1alpha1.AccessCatalogSpec{Grants: []v1alpha1.CatalogGrant{
			optIn(talosGrant("reader", `{"roles":["os:reader"],`+ep+`}`)),
			talosGrant("reader-manual", `{"roles":["os:reader"],`+ep+`}`),
			optIn(talosGrant("admin", `{"roles":["os:admin"],`+ep+`}`)),
			optIn(talosGrant("operator", `{"roles":["os:operator"],`+ep+`}`)),
			optIn(talosGrant("backup", `{"roles":["os:etcd:backup"],`+ep+`}`)),
			optIn(talosGrant("break-glass", `{"breakGlass":true,"roles":["os:admin"],`+ep+`}`)),
			optIn(talosGrant("controller", `{"mode":"controller","operation":"Reboot",`+ep+`}`)),
			optIn(v1alpha1.CatalogGrant{Name: "k8s-view", Provider: k8sprovider.ProviderName, Target: v1alpha1.TargetNone,
				DefaultDuration: metav1.Duration{Duration: 15 * time.Minute}, MaxDuration: metav1.Duration{Duration: time.Hour},
				Config: &apiextensionsv1.JSON{Raw: []byte(`{"clusterRole":"view"}`)}}),
			optIn(v1alpha1.CatalogGrant{Name: "k8s-edit", Provider: k8sprovider.ProviderName, Target: v1alpha1.TargetNone,
				DefaultDuration: metav1.Duration{Duration: 15 * time.Minute}, MaxDuration: metav1.Duration{Duration: time.Hour},
				Config: &apiextensionsv1.JSON{Raw: []byte(`{"clusterRole":"edit"}`)}}),
			optIn(v1alpha1.CatalogGrant{Name: "mock-grant", Provider: "mock", Target: v1alpha1.TargetRequired}),
		}},
	}
	register := func(name string, modes ...v1alpha1.TargetMode) *v1alpha1.AccessProvider {
		return &v1alpha1.AccessProvider{
			ObjectMeta: metav1.ObjectMeta{Name: name},
			Spec: v1alpha1.AccessProviderSpec{
				ServiceAccount: v1alpha1.ServiceAccountReference{Namespace: "jita-system", Name: name + "-ctrl"},
				Target:         v1alpha1.AccessProviderTarget{Modes: modes},
			},
		}
	}
	c := fake.NewClientBuilder().
		WithScheme(testScheme(t)).
		WithObjects(ac,
			register(talosprovider.ProviderName, v1alpha1.TargetRequired),
			register(k8sprovider.ProviderName, v1alpha1.TargetRequired, v1alpha1.TargetNone),
			register("mock", v1alpha1.TargetRequired)).
		WithStatusSubresource(&v1alpha1.AccessProvider{}).
		Build()

	type want struct {
		status  metav1.ConditionStatus
		reason  string
		message string
	}
	check := func(p provider.Provider, wants map[string]*want) {
		t.Helper()
		r := &GrantStatusReconciler{Client: c, Provider: p}
		if _, err := r.Reconcile(context.Background(), ctrl.Request{NamespacedName: types.NamespacedName{Name: p.Name()}}); err != nil {
			t.Fatalf("reconcile %s: %v", p.Name(), err)
		}
		var got v1alpha1.AccessProvider
		if err := c.Get(context.Background(), types.NamespacedName{Name: p.Name()}, &got); err != nil {
			t.Fatal(err)
		}
		seen := 0
		for _, g := range got.Status.Grants {
			w, ok := wants[g.Name]
			if !ok {
				continue
			}
			seen++
			cond := meta.FindStatusCondition(g.Conditions, v1alpha1.ConditionAutoApprove)
			if w == nil {
				if cond != nil {
					t.Errorf("grant %s: unexpected AutoApprove condition %+v", g.Name, cond)
				}
				continue
			}
			if cond == nil || cond.Status != w.status || cond.Reason != w.reason ||
				!strings.Contains(cond.Message, w.message) || cond.ObservedGeneration != ac.Generation {
				t.Errorf("grant %s: AutoApprove condition = %+v, want %+v", g.Name, cond, *w)
			}
		}
		if seen != len(wants) {
			t.Fatalf("provider %s reported %d of %d grants: %+v", p.Name(), seen, len(wants), got.Status.Grants)
		}
	}

	refused := func(msg string) *want {
		return &want{metav1.ConditionFalse, "AutoApproveRefused", msg}
	}
	check(talosprovider.New(talosprovider.Options{}), map[string]*want{
		"reader":        {metav1.ConditionTrue, "AutoApproveAccepted", "30m0s"},
		"reader-manual": nil,
		"admin":         refused("os:admin"),
		"operator":      refused("os:operator"),
		"backup":        refused("os:etcd:backup"),
		"break-glass":   refused("BREAK-GLASS"),
		"controller":    refused(`mode "controller"`),
	})
	check(k8sprovider.New(), map[string]*want{
		"k8s-view": refused(`ClusterRole "view"`),
		"k8s-edit": refused(`ClusterRole "edit"`),
	})
	check(newMockProvider("mock"), map[string]*want{
		"mock-grant": {metav1.ConditionFalse, "AutoApproveUnsupported", "can't prove grants read-only"},
	})

	// Removing the opt-in removes the condition.
	if err := c.Get(context.Background(), types.NamespacedName{Name: ac.Name}, ac); err != nil {
		t.Fatal(err)
	}
	ac.Spec.Grants[0].AutoApprove = nil
	if err := c.Update(context.Background(), ac); err != nil {
		t.Fatal(err)
	}
	check(talosprovider.New(talosprovider.Options{}), map[string]*want{"reader": nil})
}
