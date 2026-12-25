package upgrade

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	admissionv1 "k8s.io/api/admissionregistration/v1"
	authenticationv1 "k8s.io/api/authentication/v1"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/rest"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"

	"github.com/axolotlcloud/jita/api/v1alpha1"
	"github.com/axolotlcloud/jita/pkg/controller"
	"github.com/axolotlcloud/jita/pkg/provider"
	"github.com/axolotlcloud/jita/pkg/provider/talos"
	"github.com/axolotlcloud/jita/pkg/provider/talos/maintenance"
)

// drainAPI is a fake API server for the node-drain mint: it serves the
// shipped (or mutated) policies, answers SelfSubjectReview with a configured
// user, and records every other request's impersonation headers.
type drainAPI struct {
	mu           sync.Mutex
	policies     map[string]*admissionv1.ValidatingAdmissionPolicy
	bindings     map[string]*admissionv1.ValidatingAdmissionPolicyBinding
	user         authenticationv1.UserInfo
	onPolicy     func()
	onWrite      func(*http.Request)
	reviews      atomic.Int32
	admitting    bool
	impersona    []string
	writePath    string
	writeBody    []byte
	writeHeaders http.Header
}

func newDrainAPI(t *testing.T) *drainAPI {
	t.Helper()
	a := &drainAPI{}
	a.reset(t)
	return a
}

func (a *drainAPI) reset(t *testing.T) {
	t.Helper()
	a.mu.Lock()
	defer a.mu.Unlock()
	a.policies = map[string]*admissionv1.ValidatingAdmissionPolicy{}
	a.bindings = map[string]*admissionv1.ValidatingAdmissionPolicyBinding{}
	for _, name := range []string{NodeDrainPolicyName, TalosUpgradePolicyName} {
		p, b, err := loadShippedPolicy(name)
		if err != nil {
			t.Fatal(err)
		}
		a.policies[name], a.bindings[name] = p.DeepCopy(), b.DeepCopy()
	}
	a.user = authenticationv1.UserInfo{
		Username: "system:serviceaccount:jita-system:jita-talos-provider",
		Extra: map[string]authenticationv1.ExtraValue{
			podNameExtraKey: {"jita-talos-provider-abc"},
			podUIDExtraKey:  {"pod-uid-1"},
		},
	}
	a.onPolicy = nil
	a.onWrite = nil
	a.reviews.Store(0)
	a.admitting = true
	a.impersona = nil
	a.writePath, a.writeBody, a.writeHeaders = "", nil, nil
}

func (a *drainAPI) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	const vapPath = "/apis/admissionregistration.k8s.io/v1/validatingadmissionpolicies/"
	const vapbPath = "/apis/admissionregistration.k8s.io/v1/validatingadmissionpolicybindings/"
	a.mu.Lock()
	defer a.mu.Unlock()
	switch {
	case r.Method == http.MethodGet && strings.HasPrefix(r.URL.Path, vapPath):
		if a.onPolicy != nil {
			a.onPolicy()
		}
		name := strings.TrimPrefix(r.URL.Path, vapPath)
		if p := a.policies[name]; p != nil {
			_ = json.NewEncoder(w).Encode(p)
			return
		}
		w.WriteHeader(http.StatusNotFound)
		_ = json.NewEncoder(w).Encode(apierrors.NewNotFound(admissionv1.Resource("validatingadmissionpolicies"), name).Status())
	case r.Method == http.MethodGet && strings.HasPrefix(r.URL.Path, vapbPath):
		name := strings.TrimPrefix(r.URL.Path, vapbPath)
		if b := a.bindings[name]; b != nil {
			_ = json.NewEncoder(w).Encode(b)
			return
		}
		w.WriteHeader(http.StatusNotFound)
		_ = json.NewEncoder(w).Encode(apierrors.NewNotFound(admissionv1.Resource("validatingadmissionpolicybindings"), name).Status())
	case r.Method == http.MethodPost && r.URL.Path == "/apis/authentication.k8s.io/v1/selfsubjectreviews":
		a.reviews.Add(1)
		_ = json.NewEncoder(w).Encode(&authenticationv1.SelfSubjectReview{
			TypeMeta: metav1.TypeMeta{APIVersion: "authentication.k8s.io/v1", Kind: "SelfSubjectReview"},
			Status:   authenticationv1.SelfSubjectReviewStatus{UserInfo: a.user},
		})
	case r.Method == http.MethodPatch && r.URL.Query().Get("dryRun") == metav1.DryRunAll && a.admitting:
		w.WriteHeader(http.StatusForbidden)
		status := apierrors.NewForbidden(corev1.Resource("nodes"), "cp-1",
			errors.New(drainPolicyDenial+" may only cordon a schedulable, unmarked Node")).Status()
		status.TypeMeta = metav1.TypeMeta{APIVersion: "v1", Kind: "Status"}
		_ = json.NewEncoder(w).Encode(status)
	default:
		a.writePath, a.writeHeaders = r.URL.Path, r.Header.Clone()
		a.writeBody, _ = io.ReadAll(r.Body)
		a.impersona = append(a.impersona, r.Header.Get("Impersonate-User")+"|"+strings.Join(r.Header.Values("Impersonate-Group"), ",")+"|"+r.Header.Get("User-Agent"))
		if a.onWrite != nil {
			a.onWrite(r)
		}
		_ = json.NewEncoder(w).Encode(&corev1.Node{TypeMeta: metav1.TypeMeta{APIVersion: "v1", Kind: "Node"}, ObjectMeta: metav1.ObjectMeta{Name: "cp-1"}})
	}
}

func TestNodeDrainWriter(t *testing.T) {
	ctx := context.Background()
	now := time.Date(2026, 12, 25, 12, 0, 0, 0, time.UTC)
	api := newDrainAPI(t)
	srv := httptest.NewServer(api)
	defer srv.Close()

	var clockMu sync.Mutex
	curNow := now
	clock := func() time.Time {
		clockMu.Lock()
		defer clockMu.Unlock()
		return curNow
	}
	setClock := func(t time.Time) {
		clockMu.Lock()
		curNow = t
		clockMu.Unlock()
	}

	grant := v1alpha1.CatalogGrant{
		Name:            "talos-node-maintenance",
		Provider:        talos.ProviderName,
		DefaultDuration: metav1.Duration{Duration: 90 * time.Minute},
		MaxDuration:     metav1.Duration{Duration: 2 * time.Hour},
		Target:          v1alpha1.TargetRequired,
		Config: makeRawJSON(t, map[string]any{
			"mode":            "controller",
			"operation":       "NodeMaintenance",
			"endpoints":       map[string]string{"cp-1": "10.0.0.1:50000"},
			"maintenance":     map[string]any{"prometheus": map[string]any{}, "minMemAvailableGiB": 15},
			"nodeMaintenance": map[string]any{"allowedActions": []string{"Reboot"}},
		}),
	}
	parsed, err := talos.ParseConfig(grant)
	if err != nil {
		t.Fatal(err)
	}
	makeRun := func(step v1alpha1.TalosNodeMaintenanceStep) *v1alpha1.TalosUpgrade {
		tu := nodeMaintenanceTU("nm")
		plan, err := talos.ComputeUpgradePlan(tu, parsed)
		if err != nil {
			t.Fatal(err)
		}
		tu.Status = v1alpha1.TalosUpgradeStatus{
			Phase:                 v1alpha1.TalosUpgradePhaseRunning,
			AccessRequestName:     "ar-1",
			AccessRequestUID:      "ar-uid-1",
			ApprovedPlanDigest:    plan.Digest,
			ApprovedEndpoints:     plan.Endpoints,
			ApprovedEtcdEndpoints: plan.EtcdEndpoints,
			NodeMaintenance: &v1alpha1.TalosNodeMaintenanceStatus{Nodes: []v1alpha1.TalosNodeMaintenanceNodeStatus{
				{Name: "cp-1", Step: step, KubeNodeUID: "node-uid"},
			}},
		}
		return tu
	}
	verification := func(exp time.Time) controller.LiveGrantVerification {
		tu := makeRun(v1alpha1.TalosNodeMaintenanceStepCordon)
		return controller.LiveGrantVerification{
			Request: &v1alpha1.AccessRequest{
				ObjectMeta: metav1.ObjectMeta{Name: "ar-1", Namespace: "jita", UID: "ar-uid-1"},
				Spec: v1alpha1.AccessRequestSpec{
					Grant:        grant.Name,
					Target:       talos.FormatControllerTarget(tu.Name, tu.UID),
					Requester:    tu.Spec.Requester,
					RequesterUID: tu.Spec.RequesterUID,
				},
				Status: v1alpha1.AccessRequestStatus{
					Phase:     v1alpha1.PhaseGranted,
					Provider:  talos.ProviderName,
					GrantRef:  talos.ControllerGrantRef(tu.Namespace, tu.Name, tu.UID),
					ExpiresAt: &metav1.Time{Time: exp},
					Approvals: []v1alpha1.Approval{{PlanDigest: tu.Status.ApprovedPlanDigest}},
				},
			},
			Grant: grant,
		}
	}
	verifierUntil := func(exp time.Time) LiveGrantVerifier {
		return stubLiveGrantVerifier{fn: func(context.Context, client.ObjectKey, types.UID, provider.Provider) (controller.LiveGrantVerification, error) {
			return verification(exp), nil
		}}
	}
	grantExp := now.Add(60 * time.Minute)
	newRec := func(verifier LiveGrantVerifier) *Reconciler {
		return &Reconciler{
			KubeConfig: &rest.Config{
				Host:          srv.URL,
				BearerToken:   "provider-pod-bound-token",
				ContentConfig: rest.ContentConfig{ContentType: runtime.ContentTypeJSON},
			},
			UpgradeNamespace:      "jita",
			GrantVerifier:         verifier,
			Clock:                 clock,
			ValidationWaitTimeout: 50 * time.Millisecond,
			NodeMaintenance:       true,
			ProviderPod:           &maintenance.PodIdentity{Namespace: "jita-system", Name: "jita-talos-provider-abc", UID: "pod-uid-1"},
		}
	}
	fixtureNode := func() *corev1.Node {
		return &corev1.Node{ObjectMeta: metav1.ObjectMeta{Name: "cp-1", UID: "node-uid", Annotations: map[string]string{"keep": "me"}}}
	}
	fixtureReader := func(t *testing.T, objects ...client.Object) client.Client {
		t.Helper()
		return fake.NewClientBuilder().WithScheme(nodeMaintenanceScheme(t)).
			WithStatusSubresource(&v1alpha1.TalosUpgrade{}).WithObjects(objects...).Build()
	}
	mint := func(r *Reconciler, tu *v1alpha1.TalosUpgrade, step v1alpha1.TalosNodeMaintenanceStep) (*nodeDrainWriter, error) {
		if tu != nil && r.APIReader == nil {
			r.APIReader = fixtureReader(t, fixtureNode(), tu.DeepCopy())
		}
		return r.newNodeDrainWriter(ctx, tu, "cp-1", step, grantExp)
	}
	refused := func(t *testing.T, cfg *nodeDrainWriter, err error, want string) {
		t.Helper()
		if err == nil || cfg != nil {
			t.Fatalf("expected refusal containing %q, got cfg=%v err=%v", want, cfg != nil, err)
		}
		if !strings.Contains(err.Error(), want) {
			t.Fatalf("expected refusal containing %q, got %v", want, err)
		}
	}

	t.Run("mints at every write step", func(t *testing.T) {
		for _, step := range nodeDrainWriteSteps {
			api.reset(t)
			setClock(now)
			_, err := mint(newRec(verifierUntil(grantExp)), makeRun(step), step)
			if err != nil {
				t.Fatalf("step %s: %v", step, err)
			}
			if api.reviews.Load() != 1 {
				t.Fatalf("step %s: %d SelfSubjectReviews, want 1 per mint", step, api.reviews.Load())
			}
		}
	})

	t.Run("refuses a request that is not a running NodeMaintenance write step", func(t *testing.T) {
		api.reset(t)
		r := newRec(verifierUntil(grantExp))
		cfg, err := mint(r, nil, v1alpha1.TalosNodeMaintenanceStepCordon)
		refused(t, cfg, err, "without a TalosUpgrade")

		reboot := makeRun(v1alpha1.TalosNodeMaintenanceStepCordon)
		reboot.Spec.Operation = v1alpha1.TalosOperationReboot
		reboot.Spec.NodeMaintenance = nil
		cfg, err = mint(r, reboot, v1alpha1.TalosNodeMaintenanceStepCordon)
		refused(t, cfg, err, `operation "Reboot"`)

		for _, phase := range []v1alpha1.TalosUpgradePhase{
			"", v1alpha1.TalosUpgradePhaseWaitingForApproval, v1alpha1.TalosUpgradePhaseAuthorized,
			v1alpha1.TalosUpgradePhaseSucceeded, v1alpha1.TalosUpgradePhaseFailed, v1alpha1.TalosUpgradePhaseCancelled,
		} {
			tu := makeRun(v1alpha1.TalosNodeMaintenanceStepCordon)
			tu.Status.Phase = phase
			cfg, err = mint(r, tu, v1alpha1.TalosNodeMaintenanceStepCordon)
			refused(t, cfg, err, "phase is")
		}

		for _, step := range []v1alpha1.TalosNodeMaintenanceStep{
			v1alpha1.TalosNodeMaintenanceStepPending, v1alpha1.TalosNodeMaintenanceStepPreflight,
			v1alpha1.TalosNodeMaintenanceStepWindow, v1alpha1.TalosNodeMaintenanceStepDispatch,
			v1alpha1.TalosNodeMaintenanceStepSafeToUncordon, v1alpha1.TalosNodeMaintenanceStepRestored,
			v1alpha1.TalosNodeMaintenanceStepDone, "",
		} {
			cfg, err = mint(r, makeRun(step), step)
			refused(t, cfg, err, "writes nothing")
		}

		// The step the caller asks for must be the one the run records.
		cfg, err = mint(r, makeRun(v1alpha1.TalosNodeMaintenanceStepCordon), v1alpha1.TalosNodeMaintenanceStepUncordon)
		refused(t, cfg, err, `node cp-1 is at step "Cordon"`)

		cfg, err = r.newNodeDrainWriter(ctx, makeRun(v1alpha1.TalosNodeMaintenanceStepCordon), "cp-2", v1alpha1.TalosNodeMaintenanceStepCordon, grantExp)
		refused(t, cfg, err, "does not name")

		noStatus := makeRun(v1alpha1.TalosNodeMaintenanceStepCordon)
		noStatus.Status.NodeMaintenance = nil
		cfg, err = mint(r, noStatus, v1alpha1.TalosNodeMaintenanceStepCordon)
		refused(t, cfg, err, "before the run records")

		otherNode := makeRun(v1alpha1.TalosNodeMaintenanceStepCordon)
		otherNode.Status.NodeMaintenance.Nodes[0].Name = "cp-2"
		cfg, err = mint(r, otherNode, v1alpha1.TalosNodeMaintenanceStepCordon)
		refused(t, cfg, err, "no progress for node cp-1")

		if api.reviews.Load() != 0 {
			t.Fatalf("refused mints sent %d SelfSubjectReviews", api.reviews.Load())
		}
	})

	t.Run("refuses with the flag off", func(t *testing.T) {
		api.reset(t)
		r := newRec(verifierUntil(grantExp))
		r.NodeMaintenance = false
		cfg, err := mint(r, makeRun(v1alpha1.TalosNodeMaintenanceStepCordon), v1alpha1.TalosNodeMaintenanceStepCordon)
		refused(t, cfg, err, "--talos-node-maintenance=false")
	})

	t.Run("refuses without the provider Pod identity", func(t *testing.T) {
		for _, pod := range []*maintenance.PodIdentity{
			nil,
			{Namespace: "jita-system", Name: "jita-talos-provider-abc"},
			{Namespace: "jita-system", UID: "pod-uid-1"},
			{Name: "jita-talos-provider-abc", UID: "pod-uid-1"},
		} {
			api.reset(t)
			r := newRec(verifierUntil(grantExp))
			r.ProviderPod = pod
			cfg, err := mint(r, makeRun(v1alpha1.TalosNodeMaintenanceStepCordon), v1alpha1.TalosNodeMaintenanceStepCordon)
			refused(t, cfg, err, "POD_NAMESPACE, POD_NAME, POD_UID")
		}
	})

	t.Run("refuses after revocation or expiry", func(t *testing.T) {
		api.reset(t)
		setClock(now)
		revoked := stubLiveGrantVerifier{fn: func(context.Context, client.ObjectKey, types.UID, provider.Provider) (controller.LiveGrantVerification, error) {
			v := verification(grantExp)
			v.Revoked = true
			v.RevokeMessage = "released"
			return v, nil
		}}
		cfg, err := mint(newRec(revoked), makeRun(v1alpha1.TalosNodeMaintenanceStepDrain), v1alpha1.TalosNodeMaintenanceStepDrain)
		refused(t, cfg, err, "released")
		if !errors.Is(err, errRequestCancelled) {
			t.Fatalf("revocation: want errRequestCancelled, got %v", err)
		}

		// Provider.Revoke's tombstone refuses even while the grant still reads live.
		r := newRec(verifierUntil(grantExp))
		tu := makeRun(v1alpha1.TalosNodeMaintenanceStepDrain)
		r.Cancel(tu.UID, tu.Status.AccessRequestUID)
		cfg, err = mint(r, tu, v1alpha1.TalosNodeMaintenanceStepDrain)
		refused(t, cfg, err, "cancelled on revocation")

		setClock(grantExp)
		cfg, err = mint(newRec(verifierUntil(grantExp)), makeRun(v1alpha1.TalosNodeMaintenanceStepUncordon), v1alpha1.TalosNodeMaintenanceStepUncordon)
		if err == nil || cfg != nil || !errors.Is(err, errRequestCancelled) {
			t.Fatalf("expired grant: want errRequestCancelled, got %v", err)
		}
		if api.reviews.Load() != 0 {
			t.Fatalf("revoked or expired mints sent %d SelfSubjectReviews", api.reviews.Load())
		}
		setClock(now)
	})

	t.Run("refuses with less than 10m15s of grant left", func(t *testing.T) {
		api.reset(t)
		setClock(now)
		short := now.Add(nodeDrainConfigLifetime + nodeDrainConfigSkewFloor - time.Second)
		cfg, err := mint(newRec(verifierUntil(short)), makeRun(v1alpha1.TalosNodeMaintenanceStepUncordon), v1alpha1.TalosNodeMaintenanceStepUncordon)
		refused(t, cfg, err, "skew budget")

		// Policy round trips count against the budget.
		api.reset(t)
		edge := now.Add(nodeDrainConfigLifetime + nodeDrainConfigSkewFloor + time.Second)
		api.onPolicy = func() {
			clockMu.Lock()
			curNow = curNow.Add(time.Second)
			clockMu.Unlock()
		}
		cfg, err = mint(newRec(verifierUntil(edge)), makeRun(v1alpha1.TalosNodeMaintenanceStepUncordon), v1alpha1.TalosNodeMaintenanceStepUncordon)
		refused(t, cfg, err, "skew budget")
		setClock(now)
	})

	t.Run("refuses on policy drift", func(t *testing.T) {
		for name, mutate := range map[string]func(a *drainAPI){
			"drain policy missing":  func(a *drainAPI) { delete(a.policies, NodeDrainPolicyName) },
			"drain binding missing": func(a *drainAPI) { delete(a.bindings, NodeDrainPolicyName) },
			"drain policy Ignore": func(a *drainAPI) {
				ignore := admissionv1.Ignore
				a.policies[NodeDrainPolicyName].Spec.FailurePolicy = &ignore
			},
			"drain policy weakened": func(a *drainAPI) {
				a.policies[NodeDrainPolicyName].Spec.Validations[0].Expression = "true"
			},
			"drain policy rule dropped": func(a *drainAPI) {
				p := a.policies[NodeDrainPolicyName]
				p.Spec.Validations = p.Spec.Validations[:len(p.Spec.Validations)-1]
			},
			"drain policy narrowed to nodes": func(a *drainAPI) {
				a.policies[NodeDrainPolicyName].Spec.MatchConstraints.ResourceRules[0].Resources = []string{"nodes"}
			},
			"drain policy matches another user": func(a *drainAPI) {
				a.policies[NodeDrainPolicyName].Spec.MatchConditions[0].Expression = "request.userInfo.username == 'system:serviceaccount:jita-system:other'"
			},
			"drain binding warns": func(a *drainAPI) {
				a.bindings[NodeDrainPolicyName].Spec.ValidationActions = []admissionv1.ValidationAction{admissionv1.Warn}
			},
			"drain binding narrowed": func(a *drainAPI) {
				a.bindings[NodeDrainPolicyName].Spec.MatchResources = &admissionv1.MatchResources{NamespaceSelector: &metav1.LabelSelector{MatchLabels: map[string]string{"x": "y"}}}
			},
			"drain policy terminating": func(a *drainAPI) {
				ts := metav1.NewTime(now)
				a.policies[NodeDrainPolicyName].DeletionTimestamp = &ts
			},
			"talosupgrade policy missing": func(a *drainAPI) { delete(a.policies, TalosUpgradePolicyName) },
			"talosupgrade finalizer clause dropped": func(a *drainAPI) {
				p := a.policies[TalosUpgradePolicyName]
				p.Spec.Validations = p.Spec.Validations[:len(p.Spec.Validations)-1]
			},
		} {
			t.Run(name, func(t *testing.T) {
				api.reset(t)
				setClock(now)
				api.mu.Lock()
				mutate(api)
				api.mu.Unlock()
				cfg, err := mint(newRec(verifierUntil(grantExp)), makeRun(v1alpha1.TalosNodeMaintenanceStepCordon), v1alpha1.TalosNodeMaintenanceStepCordon)
				if err == nil || cfg != nil {
					t.Fatalf("expected refusal, got cfg=%v err=%v", cfg != nil, err)
				}
				if api.reviews.Load() != 0 {
					t.Fatalf("drifted policy still reached the SelfSubjectReview")
				}
			})
		}
	})

	t.Run("refuses unless the provider credential is bound to its Pod", func(t *testing.T) {
		for name, tc := range map[string]struct {
			user authenticationv1.UserInfo
			want string
		}{
			"unbound token": {
				user: authenticationv1.UserInfo{Username: "system:serviceaccount:jita-system:jita-talos-provider"},
				want: "not bound to Pod",
			},
			"another Pod's name": {
				user: authenticationv1.UserInfo{Username: "system:serviceaccount:jita-system:jita-talos-provider", Extra: map[string]authenticationv1.ExtraValue{
					podNameExtraKey: {"jita-talos-provider-old"}, podUIDExtraKey: {"pod-uid-1"},
				}},
				want: "not bound to Pod",
			},
			"replaced Pod's uid": {
				user: authenticationv1.UserInfo{Username: "system:serviceaccount:jita-system:jita-talos-provider", Extra: map[string]authenticationv1.ExtraValue{
					podNameExtraKey: {"jita-talos-provider-abc"}, podUIDExtraKey: {"pod-uid-0"},
				}},
				want: "uid pod-uid-1",
			},
			"two uids": {
				user: authenticationv1.UserInfo{Username: "system:serviceaccount:jita-system:jita-talos-provider", Extra: map[string]authenticationv1.ExtraValue{
					podNameExtraKey: {"jita-talos-provider-abc"}, podUIDExtraKey: {"pod-uid-1", "pod-uid-2"},
				}},
				want: "uid pod-uid-1",
			},
			"a user, not a ServiceAccount": {
				user: authenticationv1.UserInfo{Username: "admin", Extra: map[string]authenticationv1.ExtraValue{
					podNameExtraKey: {"jita-talos-provider-abc"}, podUIDExtraKey: {"pod-uid-1"},
				}},
				want: "not a ServiceAccount",
			},
			"a ServiceAccount in another namespace": {
				user: authenticationv1.UserInfo{Username: "system:serviceaccount:devbox:devbox", Extra: map[string]authenticationv1.ExtraValue{
					podNameExtraKey: {"jita-talos-provider-abc"}, podUIDExtraKey: {"pod-uid-1"},
				}},
				want: "not a ServiceAccount",
			},
		} {
			t.Run(name, func(t *testing.T) {
				api.reset(t)
				setClock(now)
				api.mu.Lock()
				api.user = tc.user
				api.mu.Unlock()
				cfg, err := mint(newRec(verifierUntil(grantExp)), makeRun(v1alpha1.TalosNodeMaintenanceStepCordon), v1alpha1.TalosNodeMaintenanceStepCordon)
				refused(t, cfg, err, tc.want)
			})
		}

		api.reset(t)
		r := newRec(verifierUntil(grantExp))
		r.KubeConfig.Impersonate = rest.ImpersonationConfig{UserName: "someone"}
		cfg, err := mint(r, makeRun(v1alpha1.TalosNodeMaintenanceStepCordon), v1alpha1.TalosNodeMaintenanceStepCordon)
		refused(t, cfg, err, "already impersonates")
	})

	t.Run("the writer sends only a fixed patch as the drain user and stops at its cutoff", func(t *testing.T) {
		api.reset(t)
		setClock(now)
		r := newRec(verifierUntil(grantExp))
		tu := makeRun(v1alpha1.TalosNodeMaintenanceStepCordon)
		writer, err := mint(r, tu, v1alpha1.TalosNodeMaintenanceStepCordon)
		if err != nil {
			t.Fatal(err)
		}
		if r.KubeConfig.Impersonate.UserName != "" || r.KubeConfig.WrapTransport != nil {
			t.Fatal("minting changed the provider's own config")
		}
		// Exact specs can be visible even when the API server's admission
		// cache is not enforcing. The writer still only sends its fixed patch.
		api.mu.Lock()
		api.admitting = false
		api.mu.Unlock()
		if err := writer.cordon(); err != nil {
			t.Fatalf("request before cutoff: %v", err)
		}
		api.mu.Lock()
		got := append([]string(nil), api.impersona...)
		path, body, hdr := api.writePath, string(api.writeBody), api.writeHeaders
		api.mu.Unlock()
		if len(got) != 1 || got[0] != NodeDrainUsername+"||"+NodeDrainServiceAccountName {
			t.Fatalf("drain request headers %q, want only Impersonate-User %s and User-Agent %s", got, NodeDrainUsername, NodeDrainServiceAccountName)
		}
		wantBody := `[{"op":"test","path":"/metadata/uid","value":"node-uid"},{"op":"test","path":"/metadata/resourceVersion","value":"999"},` +
			`{"op":"add","path":"/spec/unschedulable","value":true},{"op":"add","path":"/metadata/annotations/jita.axolotl.cloud~1maintenance-cordon","value":"uid-nm"}]`
		if path != "/api/v1/nodes/cp-1" || hdr.Get("Content-Type") != string(types.JSONPatchType) || body != wantBody {
			t.Fatalf("cordon request: %s %s %s", path, hdr.Get("Content-Type"), body)
		}

		setClock(now.Add(nodeDrainConfigLifetime - time.Second))
		if err := writer.cordon(); err != nil {
			t.Fatalf("request just before cutoff: %v", err)
		}
		setClock(now.Add(nodeDrainConfigLifetime))
		if err := writer.cordon(); !errors.Is(err, errDrainWriterExpired) {
			t.Fatalf("request at cutoff: want errDrainWriterExpired, got %v", err)
		}
		api.mu.Lock()
		sent := len(api.impersona)
		api.mu.Unlock()
		if sent != 2 {
			t.Fatalf("%d drain requests reached the server, want 2", sent)
		}
		setClock(now)
	})

	t.Run("requires admission readiness even when the policy objects match", func(t *testing.T) {
		api.reset(t)
		api.admitting = false
		writer, err := mint(newRec(verifierUntil(grantExp)), makeRun(v1alpha1.TalosNodeMaintenanceStepCordon), v1alpha1.TalosNodeMaintenanceStepCordon)
		refused(t, writer, err, "dry-run probe was not denied")
		api.mu.Lock()
		body := string(api.writeBody)
		api.mu.Unlock()
		if body != `[{"op":"test","path":"/metadata/name","value":"cp-1"}]` {
			t.Fatalf("readiness probe was not a dry-run name test: %s", body)
		}
	})

	t.Run("revocation cancels the dispatch context of an in-flight write", func(t *testing.T) {
		api.reset(t)
		tu := makeRun(v1alpha1.TalosNodeMaintenanceStepCordon)
		r := newRec(verifierUntil(grantExp))
		r.APIReader = fixtureReader(t, fixtureNode(), tu.DeepCopy())
		runCtx, cleanup := r.registerActive(tu.UID, tu.Status.AccessRequestUID, ctx)
		defer cleanup()
		writer, err := r.newNodeDrainWriter(runCtx, tu, "cp-1", v1alpha1.TalosNodeMaintenanceStepCordon, grantExp)
		if err != nil {
			t.Fatal(err)
		}

		started, cancelled := make(chan struct{}), make(chan struct{})
		api.mu.Lock()
		api.onWrite = func(req *http.Request) {
			close(started)
			<-req.Context().Done()
			close(cancelled)
		}
		api.mu.Unlock()
		result := make(chan error, 1)
		go func() { result <- writer.cordon() }()
		select {
		case <-started:
		case err := <-result:
			t.Fatalf("write failed before dispatch: %v", err)
		case <-time.After(5 * time.Second):
			t.Fatal("write never reached the server")
		}
		r.Cancel(tu.UID, tu.Status.AccessRequestUID)
		select {
		case err := <-result:
			if !errors.Is(err, context.Canceled) {
				t.Fatalf("want context cancellation, got %v", err)
			}
		case <-time.After(5 * time.Second):
			t.Fatal("revocation did not cancel the HTTP request")
		}
		select {
		case <-cancelled:
		case <-time.After(5 * time.Second):
			t.Fatal("server did not observe context cancellation")
		}
	})

	t.Run("refuses stale, out-of-step, cancelled, and drifted writes", func(t *testing.T) {
		step := v1alpha1.TalosNodeMaintenanceStepCordon
		for _, tc := range []struct {
			name, want string
			mutate     func(*testing.T, *Reconciler, client.Client, *v1alpha1.TalosUpgrade, context.CancelFunc)
			write      func(*nodeDrainWriter) error
		}{
			{name: "wrong method", want: "bound to Cordon", write: (*nodeDrainWriter).uncordon},
			{name: "moved step", want: `at step "Drain"`, mutate: func(t *testing.T, _ *Reconciler, c client.Client, live *v1alpha1.TalosUpgrade, _ context.CancelFunc) {
				live.Status.NodeMaintenance.Nodes[0].Step = v1alpha1.TalosNodeMaintenanceStepDrain
				if err := c.Status().Update(ctx, live); err != nil {
					t.Fatal(err)
				}
			}},
			{name: "ended run", want: `phase is "Failed"`, mutate: func(t *testing.T, _ *Reconciler, c client.Client, live *v1alpha1.TalosUpgrade, _ context.CancelFunc) {
				live.Status.Phase = v1alpha1.TalosUpgradePhaseFailed
				if err := c.Status().Update(ctx, live); err != nil {
					t.Fatal(err)
				}
			}},
			{name: "replacement run", want: "no longer matches the bound run", mutate: func(t *testing.T, _ *Reconciler, c client.Client, live *v1alpha1.TalosUpgrade, _ context.CancelFunc) {
				if err := c.Delete(ctx, live); err != nil {
					t.Fatal(err)
				}
				live.ResourceVersion, live.UID = "", "replacement"
				if err := c.Create(ctx, live); err != nil {
					t.Fatal(err)
				}
			}},
			{name: "replacement Node", want: "no longer the preflight Node", mutate: func(t *testing.T, _ *Reconciler, c client.Client, _ *v1alpha1.TalosUpgrade, _ context.CancelFunc) {
				var live corev1.Node
				if err := c.Get(ctx, client.ObjectKey{Name: "cp-1"}, &live); err != nil {
					t.Fatal(err)
				}
				if err := c.Delete(ctx, &live); err != nil {
					t.Fatal(err)
				}
				live.ResourceVersion, live.UID = "", "replacement"
				if err := c.Create(ctx, &live); err != nil {
					t.Fatal(err)
				}
			}},
			{name: "run context cancelled", want: "context canceled", mutate: func(_ *testing.T, _ *Reconciler, _ client.Client, _ *v1alpha1.TalosUpgrade, cancel context.CancelFunc) {
				cancel()
			}},
			{name: "live grant revoked", want: "released", mutate: func(_ *testing.T, r *Reconciler, _ client.Client, _ *v1alpha1.TalosUpgrade, _ context.CancelFunc) {
				r.GrantVerifier = stubLiveGrantVerifier{fn: func(context.Context, client.ObjectKey, types.UID, provider.Provider) (controller.LiveGrantVerification, error) {
					return controller.LiveGrantVerification{Revoked: true, RevokeMessage: "released"}, nil
				}}
			}},
			{name: "binding removed", want: "required ValidatingAdmissionPolicyBinding", mutate: func(_ *testing.T, _ *Reconciler, _ client.Client, _ *v1alpha1.TalosUpgrade, _ context.CancelFunc) {
				api.mu.Lock()
				delete(api.bindings, NodeDrainPolicyName)
				api.mu.Unlock()
			}},
		} {
			t.Run(tc.name, func(t *testing.T) {
				api.reset(t)
				runCtx, cancel := context.WithCancel(ctx)
				defer cancel()
				tu := makeRun(step)
				reader := fixtureReader(t, fixtureNode(), tu.DeepCopy())
				r := newRec(verifierUntil(grantExp))
				r.APIReader = reader
				writer, err := r.newNodeDrainWriter(runCtx, tu, "cp-1", step, grantExp)
				if err != nil {
					t.Fatal(err)
				}
				var live v1alpha1.TalosUpgrade
				if err := reader.Get(ctx, client.ObjectKeyFromObject(tu), &live); err != nil {
					t.Fatal(err)
				}
				if tc.mutate != nil {
					tc.mutate(t, r, reader, &live, cancel)
				}
				write := tc.write
				if write == nil {
					write = (*nodeDrainWriter).cordon
				}
				refused(t, nil, write(writer), tc.want)
				api.mu.Lock()
				sent, body := len(api.impersona), string(api.writeBody)
				api.mu.Unlock()
				if sent != 0 {
					t.Fatalf("refused write reached the server: %s", body)
				}
			})
		}
	})
}
