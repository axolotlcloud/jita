package upgrade

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"time"

	"k8s.io/client-go/rest"
	"sigs.k8s.io/controller-runtime/pkg/client"

	"github.com/axolotlcloud/jita/api/v1alpha1"
)

// nodeDrainTokenFloor is the grant lifetime a drain token mint needs left: the
// 600 s TokenRequest minimum plus a 15 s skew budget, so a token never
// outlives its grant.
const nodeDrainTokenFloor = manifestSyncTokenDuration + manifestSyncTokenSkewBudget

// nodeDrainTokenReuse is how long one minted drain client serves a step
// before the next write mints again.
const nodeDrainTokenReuse = 5 * time.Minute

// NodeDrainMinter mints the Kubernetes write identity of NodeMaintenance: a
// short-lived token of the jita-system/jita-talos-node-drain ServiceAccount,
// bound to the provider Pod. The implementation checks the drain admission
// policy and its binding against the shipped ones before every mint.
//
// The executor calls it only after its own guards pass (see
// mintNodeDrainClient). When no minter is configured, every mint is refused
// and a run stops before its first Kubernetes write.
type NodeDrainMinter interface {
	MintNodeDrainConfig(ctx context.Context, now, grantExpiresAt time.Time) (*rest.Config, error)
}

var errNoNodeDrainMinter = errors.New("the node-drain identity (jita-talos-node-drain) is not configured in this controller")

// nodeDrainWriteSteps are the steps that may write Kubernetes objects.
var nodeDrainWriteSteps = []v1alpha1.TalosNodeMaintenanceStep{
	v1alpha1.TalosNodeMaintenanceStepMigrateVMIs,
	v1alpha1.TalosNodeMaintenanceStepCordon,
	v1alpha1.TalosNodeMaintenanceStepDrain,
	v1alpha1.TalosNodeMaintenanceStepUncordon,
}

// drainClient is a minted drain identity and when it was minted.
type drainClient struct {
	client.Client
	mintedAt       time.Time
	grantExpiresAt time.Time
}

// mintNodeDrainClient is the single door to NodeMaintenance's Kubernetes
// writes. It refuses unless the run is a Running NodeMaintenance at a write
// step, the kill switch is on, live authorization passes, and the grant has at
// least nodeDrainTokenFloor left.
func (r *Reconciler) mintNodeDrainClient(ctx context.Context, u *v1alpha1.TalosUpgrade, step v1alpha1.TalosNodeMaintenanceStep) (*drainClient, error) {
	if !r.NodeMaintenance {
		return nil, fmt.Errorf("%w: %s", errNodeMaintenanceStop, msgNodeMaintenanceDisabled)
	}
	if !isNodeMaintenance(u) || u.Spec.Operation != v1alpha1.TalosOperationNodeMaintenance {
		return nil, fmt.Errorf("refusing to mint a node-drain token for operation %q", u.Spec.Operation)
	}
	if u.Status.Phase != v1alpha1.TalosUpgradePhaseRunning {
		return nil, fmt.Errorf("refusing to mint a node-drain token while the run is %q", u.Status.Phase)
	}
	if !slices.Contains(nodeDrainWriteSteps, step) {
		return nil, fmt.Errorf("refusing to mint a node-drain token at step %s", step)
	}
	auth, err := r.verifyLiveAuthorization(ctx, u)
	if err != nil {
		return nil, err
	}
	now := r.now()
	if rem := auth.expiresAt.Sub(now); rem < nodeDrainTokenFloor {
		return nil, fmt.Errorf("%w: %s of the grant is left, less than the %s a node-drain token needs; refusing to mint",
			errNodeMaintenanceStop, rem.Truncate(time.Second), nodeDrainTokenFloor)
	}
	if r.NodeDrainMinter == nil {
		return nil, fmt.Errorf("%w: %w", errNodeMaintenanceStop, errNoNodeDrainMinter)
	}
	mintCtx, cancel, err := r.stepCallContext(ctx, 0, time.Time{}, auth.expiresAt)
	if err != nil {
		return nil, err
	}
	defer cancel()
	cfg, err := r.NodeDrainMinter.MintNodeDrainConfig(mintCtx, now, auth.expiresAt)
	if err != nil {
		return nil, fmt.Errorf("mint node-drain token: %w", err)
	}
	c, err := r.newDrainClient(cfg)
	if err != nil {
		return nil, fmt.Errorf("node-drain client: %w", err)
	}
	return &drainClient{Client: c, mintedAt: now, grantExpiresAt: auth.expiresAt}, nil
}

func (r *Reconciler) newDrainClient(cfg *rest.Config) (client.Client, error) {
	if r.drainClientHook != nil {
		return r.drainClientHook(cfg)
	}
	if cfg == nil {
		return nil, errors.New("minted node-drain config is nil")
	}
	return client.New(cfg, client.Options{Scheme: r.Scheme()})
}

// freshDrainClient returns c while it is recent, otherwise mints again.
func (r *Reconciler) freshDrainClient(ctx context.Context, u *v1alpha1.TalosUpgrade, step v1alpha1.TalosNodeMaintenanceStep, c *drainClient) (*drainClient, error) {
	if c != nil && r.now().Sub(c.mintedAt) < nodeDrainTokenReuse {
		return c, nil
	}
	return r.mintNodeDrainClient(ctx, u, step)
}
