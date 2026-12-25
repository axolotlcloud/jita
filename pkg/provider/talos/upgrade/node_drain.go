package upgrade

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"time"

	authenticationv1 "k8s.io/api/authentication/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/rest"

	"github.com/axolotlcloud/jita/api/v1alpha1"
)

const (
	// NodeDrainServiceAccountNamespace and NodeDrainServiceAccountName name
	// the identity of every Kubernetes write a NodeMaintenance run makes.
	NodeDrainServiceAccountNamespace = "jita-system"
	NodeDrainServiceAccountName      = "jita-talos-node-drain"
	// NodeDrainUsername is the username the API server sees, and the drain
	// policy matches, while the provider impersonates the drain identity.
	NodeDrainUsername = "system:serviceaccount:" + NodeDrainServiceAccountNamespace + ":" + NodeDrainServiceAccountName
	// NodeDrainPolicyName names the ValidatingAdmissionPolicy and binding that
	// narrow the drain identity's writes.
	NodeDrainPolicyName = "jita-talos-node-drain"

	// A drain config refuses requests nodeDrainConfigLifetime after it is
	// made, or at grant expiry if that comes first. The floor keeps the rule
	// manifest-sync tokens follow, so Step 7 behaves the same either way.
	nodeDrainConfigLifetime  = 10 * time.Minute
	nodeDrainConfigSkewFloor = 15 * time.Second

	// Extra keys the API server sets for a ServiceAccount token bound to a Pod.
	podNameExtraKey = "authentication.kubernetes.io/pod-name"
	podUIDExtraKey  = "authentication.kubernetes.io/pod-uid"
)

// nodeDrainWriteSteps are the NodeMaintenance steps that write to Kubernetes.
var nodeDrainWriteSteps = []v1alpha1.TalosNodeMaintenanceStep{
	v1alpha1.TalosNodeMaintenanceStepMigrateVMIs,
	v1alpha1.TalosNodeMaintenanceStepCordon,
	v1alpha1.TalosNodeMaintenanceStepDrain,
	v1alpha1.TalosNodeMaintenanceStepUncordon,
}

// errDrainConfigExpired is returned for a request sent with a drain config
// past its cutoff.
var errDrainConfigExpired = errors.New("node-drain config expired")

// mintNodeDrainConfig returns a REST config that acts as jita-talos-node-drain
// for one NodeMaintenance write step. It refuses unless the node maintenance
// flag is on; u is a Running NodeMaintenance whose status records node at
// step, a write step; live authorization passes; the live drain policy and
// jita-talosupgrade policy match the shipped ones; the provider's own
// credential is bound to its Pod; and at least 10m15s of grant remain.
//
// The config impersonates the drain ServiceAccount with the provider Pod's own
// bound token, so it stops working once that Pod is deleted. Kubernetes
// refuses to bind a token for one ServiceAccount to a Pod that runs as
// another, so a TokenRequest for the drain identity can't be bound to the
// provider Pod. Its client side refuses requests 10m after the mint or at
// grant expiry, whichever comes first.
func (r *Reconciler) mintNodeDrainConfig(
	ctx context.Context,
	u *v1alpha1.TalosUpgrade,
	node string,
	step v1alpha1.TalosNodeMaintenanceStep,
	grantExpiresAt time.Time,
) (*rest.Config, error) {
	if err := checkNodeDrainRun(u, node, step); err != nil {
		return nil, err
	}
	if !r.NodeMaintenance {
		return nil, errors.New("refusing to act as the node-drain identity: the controller runs with --talos-node-maintenance=false")
	}
	pod := r.ProviderPod
	if pod == nil || pod.Namespace == "" || pod.Name == "" || pod.UID == "" {
		return nil, errors.New("refusing to act as the node-drain identity: the provider Pod identity (POD_NAMESPACE, POD_NAME, POD_UID) is not set")
	}
	providerCfg := r.kubeConfig()
	if providerCfg == nil {
		return nil, errors.New("provider Kubernetes REST config is required to act as the node-drain identity")
	}
	liveAuth, err := r.verifyLiveAuthorizationWithWait(ctx, u, grantExpiresAt)
	if err != nil {
		return nil, err
	}
	if !r.now().Before(liveAuth.expiresAt) {
		return nil, fmt.Errorf("%w: grant expired before acting as the node-drain identity", errRequestCancelled)
	}
	for _, name := range []string{NodeDrainPolicyName, TalosUpgradePolicyName} {
		if err := verifyShippedAdmissionPolicy(ctx, providerCfg, name); err != nil {
			return nil, err
		}
	}
	if err := verifyPodBoundCredential(ctx, providerCfg, pod.Namespace, pod.Name, pod.UID); err != nil {
		return nil, err
	}
	// Sample the clock after the API round trips so their latency counts.
	now := r.now()
	expiresAt := liveAuth.expiresAt
	if !now.Before(expiresAt) {
		return nil, fmt.Errorf("%w: grant expired before acting as the node-drain identity", errRequestCancelled)
	}
	if rem := expiresAt.Sub(now); rem < nodeDrainConfigLifetime+nodeDrainConfigSkewFloor {
		return nil, fmt.Errorf("remaining grant lifetime (%s) is shorter than %s plus %s skew budget; refusing to act as the node-drain identity",
			rem.Truncate(time.Second), nodeDrainConfigLifetime, nodeDrainConfigSkewFloor)
	}
	cutoff := now.Add(nodeDrainConfigLifetime)
	if expiresAt.Before(cutoff) {
		cutoff = expiresAt
	}
	return nodeDrainRestConfig(providerCfg, cutoff, r.now), nil
}

// checkNodeDrainRun requires u to be a Running NodeMaintenance whose status
// records node at step, and step to be a write step.
func checkNodeDrainRun(u *v1alpha1.TalosUpgrade, node string, step v1alpha1.TalosNodeMaintenanceStep) error {
	if u == nil {
		return errors.New("refusing to act as the node-drain identity without a TalosUpgrade")
	}
	if u.Spec.Operation != v1alpha1.TalosOperationNodeMaintenance || u.Spec.NodeMaintenance == nil {
		return fmt.Errorf("refusing to act as the node-drain identity for operation %q", u.Spec.Operation)
	}
	if u.Status.Phase != v1alpha1.TalosUpgradePhaseRunning {
		return fmt.Errorf("refusing to act as the node-drain identity while TalosUpgrade phase is %q", u.Status.Phase)
	}
	if !slices.Contains(nodeDrainWriteSteps, step) {
		return fmt.Errorf("refusing to act as the node-drain identity at step %q, which writes nothing to Kubernetes", step)
	}
	if node == "" || !slices.Contains(u.Spec.Nodes, node) {
		return fmt.Errorf("refusing to act as the node-drain identity for node %q, which the request does not name", node)
	}
	if u.Status.NodeMaintenance == nil {
		return errors.New("refusing to act as the node-drain identity before the run records its progress")
	}
	for _, n := range u.Status.NodeMaintenance.Nodes {
		if n.Name != node {
			continue
		}
		if n.Step != step {
			return fmt.Errorf("refusing to act as the node-drain identity at step %q: node %s is at step %q", step, node, n.Step)
		}
		return nil
	}
	return fmt.Errorf("refusing to act as the node-drain identity: the run records no progress for node %s", node)
}

// verifyPodBoundCredential asks the API server who the provider config
// authenticates as, and requires a ServiceAccount in namespace whose token is
// bound to the Pod name and uid.
func verifyPodBoundCredential(ctx context.Context, providerCfg *rest.Config, namespace, name, uid string) error {
	if providerCfg.Impersonate.UserName != "" || len(providerCfg.Impersonate.Groups) > 0 || providerCfg.Impersonate.UID != "" || len(providerCfg.Impersonate.Extra) > 0 {
		return errors.New("the provider Kubernetes REST config already impersonates; refusing to act as the node-drain identity")
	}
	cs, err := kubernetes.NewForConfig(providerCfg)
	if err != nil {
		return fmt.Errorf("create provider Kubernetes client for SelfSubjectReview: %w", err)
	}
	review, err := cs.AuthenticationV1().SelfSubjectReviews().Create(ctx, &authenticationv1.SelfSubjectReview{}, metav1.CreateOptions{})
	if err != nil {
		return fmt.Errorf("SelfSubjectReview for the provider credential: %w", err)
	}
	info := review.Status.UserInfo
	if !strings.HasPrefix(info.Username, "system:serviceaccount:"+namespace+":") {
		return fmt.Errorf("the provider credential authenticates as %q, not a ServiceAccount in %s; refusing to act as the node-drain identity", info.Username, namespace)
	}
	if got := info.Extra[podNameExtraKey]; len(got) != 1 || got[0] != name {
		return fmt.Errorf("the provider credential is not bound to Pod %s/%s (bound pod-name %q); refusing to act as the node-drain identity", namespace, name, []string(got))
	}
	if got := info.Extra[podUIDExtraKey]; len(got) != 1 || got[0] != uid {
		return fmt.Errorf("the provider credential is not bound to Pod %s/%s uid %s (bound pod-uid %q); refusing to act as the node-drain identity", namespace, name, uid, []string(got))
	}
	return nil
}

// nodeDrainRestConfig copies providerCfg, impersonates only the drain
// ServiceAccount, and refuses every request at or after cutoff.
func nodeDrainRestConfig(providerCfg *rest.Config, cutoff time.Time, now func() time.Time) *rest.Config {
	cfg := rest.CopyConfig(providerCfg)
	cfg.Impersonate = rest.ImpersonationConfig{UserName: NodeDrainUsername}
	cfg.UserAgent = NodeDrainServiceAccountName
	cfg.Wrap(func(rt http.RoundTripper) http.RoundTripper {
		return drainCutoffRoundTripper{next: rt, cutoff: cutoff, now: now}
	})
	return cfg
}

type drainCutoffRoundTripper struct {
	next   http.RoundTripper
	cutoff time.Time
	now    func() time.Time
}

func (d drainCutoffRoundTripper) RoundTrip(req *http.Request) (*http.Response, error) {
	if !d.now().Before(d.cutoff) {
		return nil, fmt.Errorf("%w at %s; mint a new one for the next write step", errDrainConfigExpired, d.cutoff.UTC().Format(time.RFC3339))
	}
	return d.next.RoundTrip(req)
}
