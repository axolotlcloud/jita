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
	"github.com/axolotlcloud/jita/internal/catalog"
	"github.com/axolotlcloud/jita/pkg/provider"
	k8sprovider "github.com/axolotlcloud/jita/pkg/provider/kubernetes"
	talosprovider "github.com/axolotlcloud/jita/pkg/provider/talos"
)

func optIn(g v1alpha1.CatalogGrant) v1alpha1.CatalogGrant {
	g.AutoApprove = &v1alpha1.AutoApprovePolicy{MaxDuration: metav1.Duration{Duration: 30 * time.Minute}}
	return g
}

type autoApprovalTestProvider struct{ *mockProvider }

func (autoApprovalTestProvider) ValidateAutoApprove(context.Context, v1alpha1.CatalogGrant) error {
	return nil
}

func TestAutomaticApprovalBindingRejectsDrift(t *testing.T) {
	const config = `{"roles":["os:reader"],"endpoints":{"cp-1":"10.0.0.11"}}`
	g := optIn(talosGrant("reader", config))
	g.Target = v1alpha1.TargetNone
	ac := &v1alpha1.AccessCatalog{
		ObjectMeta: metav1.ObjectMeta{Name: v1alpha1.DefaultAccessCatalogName, UID: "catalog"},
		Spec: v1alpha1.AccessCatalogSpec{
			Grants: []v1alpha1.CatalogGrant{g}, Subjects: []v1alpha1.Subject{saSubjectEntry(testRequesterSubject().Entry, testRequester)},
		},
	}
	ap := &v1alpha1.AccessProvider{
		ObjectMeta: metav1.ObjectMeta{Name: g.Provider, UID: "provider"},
		Spec: v1alpha1.AccessProviderSpec{
			ServiceAccount: v1alpha1.ServiceAccountReference{Namespace: "jita-system", Name: "talos"},
			Target:         v1alpha1.AccessProviderTarget{Modes: []v1alpha1.TargetMode{v1alpha1.TargetRequired, v1alpha1.TargetNone}},
		},
	}
	ar := &v1alpha1.AccessRequest{
		ObjectMeta: metav1.ObjectMeta{UID: "request"},
		Spec:       v1alpha1.AccessRequestSpec{Grant: g.Name, Requester: testRequester, Subject: testRequesterSubject()},
	}
	binding, err := bindAutoApproval(ac, ap, ar, g, g.DefaultDuration.Duration)
	if err != nil {
		t.Fatal(err)
	}
	approval := v1alpha1.Approval{
		By: v1alpha1.AutoApproveBy, Entry: v1alpha1.AutoApproveEntry, Reason: "read-only", Automatic: binding,
		RecordedBy: catalog.ServiceAccountUsername(ap.Spec.ServiceAccount),
		Claims: map[string]v1alpha1.ClaimRecord{
			catalog.AutoApproveClaimGrant: {Matched: g.Name}, catalog.AutoApproveClaimSubject: {Matched: ar.Spec.Subject.Entry},
		},
	}
	for _, tt := range []struct {
		name string
		edit func(*v1alpha1.AccessCatalog, *v1alpha1.AccessProvider, *v1alpha1.AccessRequest)
		want string
	}{
		{name: "unchanged"},
		{name: "unrelated catalog and JSON ordering change", edit: func(ac *v1alpha1.AccessCatalog, _ *v1alpha1.AccessProvider, _ *v1alpha1.AccessRequest) {
			ac.Generation++
			ac.Spec.Grants[0].Config.Raw = []byte(`{ "endpoints":{"cp-1":"10.0.0.11"}, "roles":["os:reader"] }`)
		}},
		{name: "changed default still within cap", want: "duration", edit: func(ac *v1alpha1.AccessCatalog, _ *v1alpha1.AccessProvider, _ *v1alpha1.AccessRequest) {
			ac.Spec.Grants[0].DefaultDuration.Duration = 20 * time.Minute
		}},
		{name: "changed endpoints still reader-only", want: "grant configuration", edit: func(ac *v1alpha1.AccessCatalog, _ *v1alpha1.AccessProvider, _ *v1alpha1.AccessRequest) {
			ac.Spec.Grants[0].Config.Raw = []byte(strings.Replace(config, "10.0.0.11", "10.0.0.12", 1))
		}},
		{name: "recreated provider with same username", want: "provider registration", edit: func(_ *v1alpha1.AccessCatalog, ap *v1alpha1.AccessProvider, _ *v1alpha1.AccessRequest) {
			ap.UID = "replacement"
		}},
		{name: "copied record", want: "request UID", edit: func(_ *v1alpha1.AccessCatalog, _ *v1alpha1.AccessProvider, ar *v1alpha1.AccessRequest) {
			ar.UID = "replacement"
		}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			ac, ap, ar := ac.DeepCopy(), ap.DeepCopy(), ar.DeepCopy()
			if tt.edit != nil {
				tt.edit(ac, ap, ar)
			}
			r := &AccessRequestReconciler{
				Client:    fake.NewClientBuilder().WithScheme(testScheme(t)).WithObjects(ap).Build(),
				Providers: []provider.Provider{autoApprovalTestProvider{newMockProvider(g.Provider)}},
			}
			for _, phase := range []v1alpha1.Phase{v1alpha1.PhasePending, v1alpha1.PhaseApproved, v1alpha1.PhaseGranted} {
				ar.Status.Phase = phase
				ok, msg, err := r.checkAutoApproval(context.Background(), ac, ar, approval)
				if err != nil || ok != (tt.want == "") || !strings.Contains(msg, tt.want) {
					t.Fatalf("%s: checkAutoApproval = %t, %q, %v; want %q", phase, ok, msg, err, tt.want)
				}
			}
		})
	}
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

// TestGrantStatusReportsAutoApprove checks how grant status reports refusals
// and absent opt-ins. The live reader proof is covered in envtest.
func TestGrantStatusReportsAutoApprove(t *testing.T) {
	const ep = `"endpoints":{"cp-1":"10.0.0.11"}`
	ac := &v1alpha1.AccessCatalog{
		ObjectMeta: metav1.ObjectMeta{Name: v1alpha1.DefaultAccessCatalogName, UID: "cat", Generation: 7},
		Spec: v1alpha1.AccessCatalogSpec{Grants: []v1alpha1.CatalogGrant{
			optIn(talosGrant("reader", `{"roles":["os:reader"],`+ep+`}`)),
			talosGrant("reader-manual", `{"roles":["os:reader"],`+ep+`}`),
			optIn(talosGrant("reader-per-node", `{"roles":["os:reader"],`+ep+`}`)),
			optIn(talosGrant("admin", `{"roles":["os:admin"],`+ep+`}`)),
			optIn(talosGrant("operator", `{"roles":["os:operator"],`+ep+`}`)),
			optIn(talosGrant("backup", `{"roles":["os:etcd:backup"],`+ep+`}`)),
			optIn(talosGrant("break-glass", `{"breakGlass":true,"roles":["os:admin"],`+ep+`}`)),
			optIn(talosGrant("controller", `{"mode":"controller","operation":"Reboot",`+ep+`}`)),
			optIn(talosGrant("node-maintenance", `{"mode":"controller","operation":"NodeMaintenance",`+ep+`,"maintenance":{"prometheus":{}},"nodeMaintenance":{"allowedActions":["Reboot"]}}`)),
			optIn(talosGrant("config-patch", `{"mode":"controller","operation":"ConfigPatch",`+ep+`,"configPatch":{"allowedEdits":[{"path":"/cluster/scheduler/extraArgs/v","valuePattern":"^[0-4]$"}]}}`)),
			optIn(v1alpha1.CatalogGrant{Name: "k8s-view", Provider: k8sprovider.ProviderName, Target: v1alpha1.TargetNone,
				DefaultDuration: metav1.Duration{Duration: 15 * time.Minute}, MaxDuration: metav1.Duration{Duration: time.Hour},
				Config: &apiextensionsv1.JSON{Raw: []byte(`{"clusterRole":"view"}`)}}),
			optIn(v1alpha1.CatalogGrant{Name: "k8s-edit", Provider: k8sprovider.ProviderName, Target: v1alpha1.TargetNone,
				DefaultDuration: metav1.Duration{Duration: 15 * time.Minute}, MaxDuration: metav1.Duration{Duration: time.Hour},
				Config: &apiextensionsv1.JSON{Raw: []byte(`{"clusterRole":"edit"}`)}}),
			optIn(v1alpha1.CatalogGrant{Name: "mock-grant", Provider: "mock", Target: v1alpha1.TargetRequired}),
		}},
	}
	ac.Spec.Grants[0].Target = v1alpha1.TargetNone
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
			register(talosprovider.ProviderName, v1alpha1.TargetRequired, v1alpha1.TargetNone),
			register(k8sprovider.ProviderName, v1alpha1.TargetRequired, v1alpha1.TargetNone),
			register("mock", v1alpha1.TargetRequired)).
		WithStatusSubresource(&v1alpha1.AccessProvider{}).
		Build()

	type want struct {
		status       metav1.ConditionStatus
		reason       string
		message      string
		acceptedTrue bool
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
			if w.acceptedTrue {
				if accepted := meta.FindStatusCondition(g.Conditions, v1alpha1.ConditionAccepted); accepted == nil || accepted.Status != metav1.ConditionTrue {
					t.Errorf("grant %s: Accepted condition = %+v, want True alongside AutoApproveRefused", g.Name, accepted)
				}
			}
		}
		if seen != len(wants) {
			t.Fatalf("provider %s reported %d of %d grants: %+v", p.Name(), seen, len(wants), got.Status.Grants)
		}
	}

	refused := func(msg string) *want {
		return &want{status: metav1.ConditionFalse, reason: "AutoApproveRefused", message: msg}
	}
	refusedValid := func(msg string) *want {
		w := refused(msg)
		w.acceptedTrue = true
		return w
	}
	check(talosprovider.New(talosprovider.Options{}), map[string]*want{
		"reader":           refused("no Kubernetes reader"),
		"reader-manual":    nil,
		"reader-per-node":  refusedValid("target: None"),
		"admin":            refused("grant configuration is invalid"),
		"operator":         refused("grant configuration is invalid"),
		"backup":           refused("grant configuration is invalid"),
		"break-glass":      refusedValid("break-glass grants are not read-only"),
		"controller":       refusedValid("grant must use cert mode"),
		"node-maintenance": refusedValid("grant must use cert mode"),
		"config-patch":     refusedValid("grant must use cert mode"),
	})
	check(k8sprovider.New(), map[string]*want{
		"k8s-view": refused("kubernetes grants cannot be proven read-only"),
		"k8s-edit": refused("kubernetes grants cannot be proven read-only"),
	})
	check(newMockProvider("mock"), map[string]*want{
		"mock-grant": {status: metav1.ConditionFalse, reason: "AutoApproveUnsupported", message: "can't prove grants read-only"},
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
