package upgrade

import (
	"context"
	"errors"
	"path/filepath"
	"testing"
	"time"

	admissionv1 "k8s.io/api/admissionregistration/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/utils/ptr"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"

	"github.com/axolotlcloud/jita/api/v1alpha1"
)

const evidenceWebUser = "system:serviceaccount:jita-system:jita-web"

func evidenceApprover() v1alpha1.Approver {
	return v1alpha1.Approver{
		Name: "web-alice", Source: "sso", Subjects: []string{"*"}, Grants: []string{"*"},
		When: []v1alpha1.ClaimCondition{{Claim: "sub", Values: []string{"alice"}}},
	}
}

func evidenceIdentitySource() *v1alpha1.IdentitySource {
	return &v1alpha1.IdentitySource{
		ObjectMeta: metav1.ObjectMeta{Name: "sso"},
		Spec: v1alpha1.IdentitySourceSpec{
			ServiceAccount: v1alpha1.ServiceAccountReference{Namespace: "jita-system", Name: "jita-web"},
		},
	}
}

func evidenceApproval(plan *v1alpha1.AccessRequestPlan) v1alpha1.Approval {
	return v1alpha1.Approval{
		By: "sso:alice", RecordedBy: evidenceWebUser, Entry: "web-alice",
		At: plan.GatheredAt, Claims: map[string]v1alpha1.ClaimRecord{"sub": {Matched: "alice"}},
		PlanDigest: plan.Digest, PlanRevision: plan.Revision,
	}
}

func confirmFixtureEvidence(t *testing.T, c client.Client, ar *v1alpha1.AccessRequest) {
	t.Helper()
	var live v1alpha1.AccessRequest
	if err := c.Get(context.Background(), client.ObjectKeyFromObject(ar), &live); err != nil {
		t.Fatal(err)
	}
	if live.Status.Plan == nil {
		t.Fatalf("%s has no published evidence plan", ar.Name)
	}
	ar.ResourceVersion = live.ResourceVersion
	ar.Status.Plan = live.Status.Plan
	ar.Status.Approvals = []v1alpha1.Approval{evidenceApproval(live.Status.Plan)}
}

func buildEvidenceTestClient(t *testing.T, b *fake.ClientBuilder, ac *v1alpha1.AccessCatalog, now time.Time) client.WithWatch {
	t.Helper()
	ac.Spec.Approvers = append(ac.Spec.Approvers, evidenceApprover())
	ac.Status.Sources = map[string]string{"sso": evidenceWebUser}
	c := b.WithObjects(evidenceIdentitySource()).WithInterceptorFuncs(interceptor.Funcs{
		Create: func(ctx context.Context, c client.WithWatch, obj client.Object, opts ...client.CreateOption) error {
			if ar, ok := obj.(*v1alpha1.AccessRequest); ok && ar.CreationTimestamp.IsZero() {
				ar.CreationTimestamp = metav1.NewTime(now)
			}
			return c.Create(ctx, obj, opts...)
		},
		SubResourceUpdate: func(ctx context.Context, c client.Client, sub string, obj client.Object, opts ...client.SubResourceUpdateOption) error {
			options := (&client.SubResourceUpdateOptions{}).ApplyOptions(opts)
			if ar, ok := obj.(*v1alpha1.AccessRequest); ok && sub == "status" && len(options.DryRun) > 0 &&
				meta.IsStatusConditionTrue(ar.Status.Conditions, "EvidenceAdmissionProbe") {
				return apierrors.NewForbidden(v1alpha1.GroupVersion.WithResource("accessrequests").GroupResource(), ar.Name,
					errors.New("ValidatingAdmissionPolicy 'jita-accessrequest' with binding 'jita-accessrequest' denied request: evidence admission probe denied"))
			}
			return c.SubResource(sub).Update(ctx, obj, opts...)
		},
	}).Build()
	ctx := context.Background()
	root := filepath.Join("..", "..", "..", "..", "deploy")
	applyYAMLManifests(t, ctx, c,
		filepath.Join(root, "policy", "validatingadmissionpolicy.yaml"),
		filepath.Join(root, "providers", "talos", "validatingadmissionpolicy.yaml"))
	for _, name := range []string{"jita-accessrequest", "jita-accesscatalog-status", "jita-talosupgrade"} {
		var p admissionv1.ValidatingAdmissionPolicy
		if err := c.Get(ctx, client.ObjectKey{Name: name}, &p); err != nil {
			t.Fatal(err)
		}
		p.UID = "fixture-policy"
		p.Spec.MatchConstraints.MatchPolicy = ptr.To(admissionv1.Equivalent)
		p.Spec.MatchConstraints.NamespaceSelector = &metav1.LabelSelector{}
		p.Spec.MatchConstraints.ObjectSelector = &metav1.LabelSelector{}
		for i := range p.Spec.MatchConstraints.ResourceRules {
			p.Spec.MatchConstraints.ResourceRules[i].Scope = ptr.To(admissionv1.AllScopes)
		}
		if err := c.Update(ctx, &p); err != nil {
			t.Fatal(err)
		}
		var binding admissionv1.ValidatingAdmissionPolicyBinding
		if err := c.Get(ctx, client.ObjectKey{Name: name}, &binding); err != nil {
			t.Fatal(err)
		}
		binding.UID = "fixture-binding"
		if err := c.Update(ctx, &binding); err != nil {
			t.Fatal(err)
		}
	}
	return c
}
