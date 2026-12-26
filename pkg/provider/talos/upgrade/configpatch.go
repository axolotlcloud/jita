package upgrade

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/siderolabs/talos/pkg/machinery/config/configloader"
	"github.com/siderolabs/talos/pkg/machinery/config/validation"
	"k8s.io/apimachinery/pkg/api/equality"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/apimachinery/pkg/util/uuid"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/log"

	"github.com/axolotlcloud/jita/api/v1alpha1"
	"github.com/axolotlcloud/jita/internal/catalog"
	"github.com/axolotlcloud/jita/internal/redact"
	"github.com/axolotlcloud/jita/pkg/controller"
	"github.com/axolotlcloud/jita/pkg/provider"
	"github.com/axolotlcloud/jita/pkg/provider/talos"
)

const (
	configPatchPreviewTimeout  = 30 * time.Second
	configPatchPreviewCertLife = 2 * time.Minute
	configPatchRetryDelay      = time.Minute
	// configPatchGateTimeout bounds the Kubernetes reads of each live
	// authorization check (pre-mint, send-time gate, pre-publication), so a
	// slow dependency read abandons the config Get or the publication instead
	// of approving it on old inputs much later.
	configPatchGateTimeout = 10 * time.Second
	// configPatchChurnRetry is how soon a preview rechecks after its
	// requester ServiceAccount, AccessCatalog, or AccessProvider changed
	// during a live check. The node's read rate limit still applies.
	configPatchChurnRetry = time.Second
	// configPatchMinReadInterval bounds how often any number of pending
	// ConfigPatch requests can make the controller read one node's machine
	// config with os:admin.
	configPatchMinReadInterval = 30 * time.Second
)

// isConfigPatchPreview reports whether u is a ConfigPatch, which jita only
// previews. The preview worker owns it; no other worker reads its node.
func isConfigPatchPreview(u *v1alpha1.TalosUpgrade) bool {
	return u != nil && u.Spec.Operation == v1alpha1.TalosOperationConfigPatch
}

// reconcileConfigPatch is the preview worker's entry point. It never takes
// part in mutual exclusion, never touches finalizers, and never
// reaches the write path's RPC code: a pending request drives the read-only
// preview, and an authorized one is failed before any Talos client.
func (r *Reconciler) reconcileConfigPatch(ctx context.Context, loaded *v1alpha1.TalosUpgrade) (ctrl.Result, error) {
	if upgradeWorkerFor(loaded) != workerConfigPatch {
		return ctrl.Result{}, nil
	}
	u := loaded.DeepCopy()
	if !u.DeletionTimestamp.IsZero() {
		r.CancelActiveOnly(u.UID, u.Status.AccessRequestUID)
		return ctrl.Result{}, nil
	}
	if u.Status.Phase.IsTerminal() {
		r.clearUpgradeState(u.UID, u.Status.AccessRequestUID)
		return ctrl.Result{}, nil
	}
	if _, err := r.verifyLiveAuthorization(ctx, u); err != nil {
		switch {
		case errors.Is(err, errWaitingApproval):
			return r.reconcileConfigPatchPreview(ctx, u)
		case errors.Is(err, errAwaitingValidation):
			return ctrl.Result{RequeueAfter: validationRetryDelay}, nil
		case errors.Is(err, errRequestCancelled):
			reason := policyText(ctx, "authorization", err)
			log.FromContext(ctx).Info("cancelling TalosUpgrade", "reason", reason)
			return r.finishReadOnly(ctx, u, v1alpha1.TalosUpgradePhaseCancelled, reason)
		case errors.Is(err, errValidationFailed):
			reason := policyText(ctx, "authorization", err)
			log.FromContext(ctx).Info("failing TalosUpgrade authorization", "reason", reason)
			return r.finishReadOnly(ctx, u, v1alpha1.TalosUpgradePhaseFailed, reason)
		default:
			return ctrl.Result{}, err
		}
	}
	return r.refuseConfigPatchExecution(ctx, u)
}

// refuseConfigPatchExecution fails an authorized ConfigPatch: jita has no
// apply path, so it never creates a Talos client for one.
func (r *Reconciler) refuseConfigPatchExecution(ctx context.Context, u *v1alpha1.TalosUpgrade) (ctrl.Result, error) {
	return r.finishReadOnly(ctx, u, v1alpha1.TalosUpgradePhaseFailed, talos.ErrConfigPatchPreviewOnly.Error())
}

// configPatchReadSlot is one endpoint's read state: a read in flight, or
// when the last one finished.
type configPatchReadSlot struct {
	inFlight bool
	finished time.Time
}

// reserveConfigPatchRead claims the node at endpoint for one read and
// returns zero and a release function, or how long to wait. The interval
// runs from when the previous read finished, not when it started, and no
// second read of the node starts while one is in flight, so a slow or
// stalled node can't be read back to back. Call release once the read is
// over, on every path; it is idempotent. Endpoints are keyed by their parsed
// IP address and port, so two spellings of one endpoint share a slot. The
// limit is per controller process.
func (r *Reconciler) reserveConfigPatchRead(endpoint string) (time.Duration, func()) {
	key := endpoint
	if ap, err := talos.ConfigPatchEndpoint(endpoint); err == nil {
		key = ap.String()
	}
	now := r.now()
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.configPatchReads == nil {
		r.configPatchReads = map[string]configPatchReadSlot{}
	}
	for ep, slot := range r.configPatchReads {
		if !slot.inFlight && now.Sub(slot.finished) >= configPatchMinReadInterval {
			delete(r.configPatchReads, ep)
		}
	}
	if slot, ok := r.configPatchReads[key]; ok {
		if slot.inFlight {
			// It can finish no sooner than now, so the next read is at
			// least a full interval away.
			return configPatchMinReadInterval, func() {}
		}
		return configPatchMinReadInterval - now.Sub(slot.finished), func() {}
	}
	r.configPatchReads[key] = configPatchReadSlot{inFlight: true}
	var once sync.Once
	return 0, func() {
		once.Do(func() {
			finished := r.now()
			r.mu.Lock()
			defer r.mu.Unlock()
			r.configPatchReads[key] = configPatchReadSlot{finished: finished}
		})
	}
}

// LivePendingVerifier runs the core uncached authorization check for a
// pending, unapproved AccessRequest that drives a read-only preview.
type LivePendingVerifier interface {
	VerifyLivePendingPreview(ctx context.Context, key client.ObjectKey, uid types.UID, p provider.Provider) (controller.LivePendingVerification, error)
}

func (r *Reconciler) pendingVerifier(namespace string) LivePendingVerifier {
	if v, ok := r.GrantVerifier.(LivePendingVerifier); ok {
		return v
	}
	return &controller.AccessRequestReconciler{
		Client:    r.Client,
		APIReader: r.reader(),
		Namespace: namespace,
		Providers: []provider.Provider{r.talosProvider()},
		Clock:     r.Clock,
	}
}

// configPatchAwaitRetry is how often a pending preview rechecks while the
// AccessProvider hasn't validated the current catalog generation. The
// AccessCatalog and AccessProvider watches usually wake it sooner; the retry
// stops once the request's pending deadline passes, because the live check
// then denies it outright.
const configPatchAwaitRetry = 15 * time.Second

// configPatchDenial explains why a request may not drive a preview now.
type configPatchDenial struct {
	reason string
	// awaiting means the provider hasn't validated the current catalog
	// generation yet; retry instead of settling.
	awaiting bool
	// churn means a policy input changed while the check ran; retry
	// promptly instead of settling.
	churn bool
}

func (d configPatchDenial) denied() bool { return d.reason != "" }

// errConfigPatchGate carries a denial from the send-time gate on the active
// machine config Get. The Get is never sent when the gate returns it.
type errConfigPatchGate struct{ denial configPatchDenial }

func (e *errConfigPatchGate) Error() string {
	return "the request is no longer authorized for a preview: " + e.denial.reason
}

// errConfigPatchAuthCheck replaces a transient Kubernetes error from a live
// authorization check. The preview is withdrawn and retried, not settled.
var errConfigPatchAuthCheck = errors.New("the live authorization check could not complete; retrying")

// errConfigPatchReadWait means the node's machine config was read too
// recently; the preview waits instead of reading.
type errConfigPatchReadWait struct{ wait time.Duration }

func (e *errConfigPatchReadWait) Error() string {
	return "waiting to read the node's machine config for a new ConfigPatch preview"
}

// configPatchAuth is a live authorization for one preview.
type configPatchAuth struct {
	ar       *v1alpha1.AccessRequest
	ac       *v1alpha1.AccessCatalog
	cfg      talos.GrantConfig
	deadline time.Time
}

// authorizeConfigPatchPreview runs the live pending check for one request
// and the ConfigPatch binding to u. A denial means the request may not drive
// a preview now; err is only for transient API failures.
func (r *Reconciler) authorizeConfigPatchPreview(ctx context.Context, u *v1alpha1.TalosUpgrade, key client.ObjectKey, uid types.UID) (*configPatchAuth, configPatchDenial, error) {
	ctx, cancel := context.WithTimeout(ctx, configPatchGateTimeout)
	defer cancel()
	v, err := r.pendingVerifier(u.Namespace).VerifyLivePendingPreview(ctx, key, uid, r.talosProvider())
	if err != nil {
		return nil, configPatchDenial{}, err
	}
	if v.Denied {
		return nil, configPatchDenial{reason: v.Reason, awaiting: v.AwaitingValidation, churn: v.Churned}, nil
	}
	ar := v.Request
	if ar.Spec.Target != talos.FormatControllerTarget(u.Name, u.UID) || ar.Spec.Requester != u.Spec.Requester ||
		u.Spec.RequesterUID == "" || ar.Spec.RequesterUID != u.Spec.RequesterUID {
		return nil, configPatchDenial{reason: "the AccessRequest does not target this TalosUpgrade for its requester"}, nil
	}
	cfg, err := talos.ParseConfig(v.Grant)
	if err != nil || cfg.EffectiveMode() != talos.ModeController || cfg.Operation != v1alpha1.TalosOperationConfigPatch {
		return nil, configPatchDenial{reason: "the grant is not a ConfigPatch controller grant"}, nil
	}
	if err := talos.ValidateUpgradeBinding(u, ar, cfg, r.EtcdSnapshotDir); err != nil {
		return nil, configPatchDenial{reason: "the TalosUpgrade does not match the grant: " + redact.Policy("validate TalosUpgrade binding", "", err)}, nil
	}
	return &configPatchAuth{ar: ar, ac: v.Catalog, cfg: cfg, deadline: v.PendingDeadline}, configPatchDenial{}, nil
}

// sameConfigPatchAuth reports whether two live authorizations of one request
// bind the same request spec, catalog, effective grant, and endpoint, so an
// already-open client isn't reused under different terms.
func sameConfigPatchAuth(a, b *configPatchAuth, node string) bool {
	if a == nil || b == nil || a.ar.UID != b.ar.UID || a.ac.UID != b.ac.UID ||
		!equality.Semantic.DeepEqual(a.ar.Spec, b.ar.Spec) ||
		a.cfg.Endpoints[node] == "" || a.cfg.Endpoints[node] != b.cfg.Endpoints[node] {
		return false
	}
	ga, okA := catalog.FindGrant(a.ac, a.ar.Spec.Grant)
	gb, okB := catalog.FindGrant(b.ac, b.ar.Spec.Grant)
	return okA && okB && equality.Semantic.DeepEqual(ga, gb)
}

// withdrawConfigPatchPreview removes any published preview.
func (r *Reconciler) withdrawConfigPatchPreview(ctx context.Context, u *v1alpha1.TalosUpgrade, msg string, requeue time.Duration) (ctrl.Result, error) {
	msg = truncateMessage(msg)
	if u.Status.Phase == v1alpha1.TalosUpgradePhaseWaitingForApproval && u.Status.ConfigPatch == nil && u.Status.Message == msg {
		return ctrl.Result{RequeueAfter: requeue}, nil
	}
	u.Status.Phase = v1alpha1.TalosUpgradePhaseWaitingForApproval
	u.Status.ConfigPatch = nil
	u.Status.Message = msg
	return r.persistConfigPatchStatus(ctx, u, requeue)
}

// reconcileConfigPatchPreview publishes, refreshes, or withdraws the
// read-only preview for the oldest live-authorized pending, unapproved
// AccessRequest bound to a ConfigPatch TalosUpgrade. Authorization is checked
// uncached on every pass, right before the privileged read, and again before
// publication. It never calls a mutating Talos RPC.
func (r *Reconciler) reconcileConfigPatchPreview(ctx context.Context, u *v1alpha1.TalosUpgrade) (ctrl.Result, error) {
	auth, denial, err := r.findPendingConfigPatchRequest(ctx, u)
	if err != nil {
		// Like the later checks: withdraw with a fixed message and retry,
		// never leave an old preview up or report the API error text.
		log.FromContext(ctx).Info("ConfigPatch preview authorization check failed", "reason", errConfigPatchAuthCheck.Error())
		return r.withdrawConfigPatchPreview(ctx, u, errConfigPatchAuthCheck.Error(), configPatchRetryDelay)
	}
	if auth == nil {
		return r.withdrawForDenial(ctx, u, denial)
	}

	now := r.now()
	if p := u.Status.ConfigPatch; p != nil && talos.ConfigPatchPreviewFresh(p, now) && talos.CheckConfigPatchPreview(u, auth.ar, auth.ac) == nil {
		return ctrl.Result{RequeueAfter: p.ValidUntil.Sub(now)}, nil
	}

	preview, denial, err := r.gatherConfigPatchPreview(ctx, u, auth)
	if err != nil {
		var wait *errConfigPatchReadWait
		if errors.As(err, &wait) {
			if u.Status.ConfigPatch == nil {
				return ctrl.Result{RequeueAfter: wait.wait}, nil
			}
			// Don't leave a stale or mismatched preview up while waiting.
			return r.withdrawConfigPatchPreview(ctx, u, wait.Error(), wait.wait)
		}
		// Every error here is a fixed step name plus a gRPC code, or built
		// from requester input and endpoint names; never from remote messages,
		// node-reported strings, or machine config contents. Route through
		// configPatchFailureText, which redacts external errors and tainted
		// node strings at the sink.
		reason := configPatchFailureText(ctx, err)
		log.FromContext(ctx).Info("ConfigPatch preview failed", "reason", reason)
		return r.withdrawConfigPatchPreview(ctx, u, "ConfigPatch preview failed: "+reason, configPatchRetryDelay)
	}
	if denial.denied() {
		return r.withdrawForDenial(ctx, u, denial)
	}
	u.Status.Phase = v1alpha1.TalosUpgradePhaseWaitingForApproval
	u.Status.ConfigPatch = preview
	u.Status.Message = "ConfigPatch preview ready for review; jita cannot apply ConfigPatch in this release"
	return r.publishConfigPatchStatus(ctx, u, max(time.Millisecond, preview.ValidUntil.Sub(r.now())))
}

// errConfigPatchNode is a preview failure on the node spec.nodes names.
type errConfigPatchNode struct {
	node string
	err  error
}

func (e *errConfigPatchNode) Error() string { return fmt.Sprintf("node %q: %v", e.node, e.err) }
func (e *errConfigPatchNode) Unwrap() error { return e.err }

// configPatchFailureText is the status form of a preview failure. A node
// failure is named by its spec.nodes label, added outside failureText: after
// a read, failureText withholds every value the node reported about itself,
// and the reported hostname usually equals that label.
func configPatchFailureText(ctx context.Context, err error) string {
	var nodeErr *errConfigPatchNode
	if errors.As(err, &nodeErr) {
		return fmt.Sprintf("node %q: %s", nodeErr.node, failureText(ctx, "", "", nodeErr.err))
	}
	return failureText(ctx, "ConfigPatch preview", "", err)
}

// publishConfigPatchStatus writes a new preview with one compare-and-swap
// on the TalosUpgrade read at the start of this pass. On a conflict it
// requeues so the next pass reruns every check, instead of rebasing a preview
// built from inputs that may have changed.
func (r *Reconciler) publishConfigPatchStatus(ctx context.Context, u *v1alpha1.TalosUpgrade, requeue time.Duration) (ctrl.Result, error) {
	if !u.DeletionTimestamp.IsZero() || u.ResourceVersion == "" {
		return ctrl.Result{}, nil
	}
	writeCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), statusPersistTimeout)
	defer cancel()
	candidate := u.DeepCopy()
	if err := r.Status().Update(writeCtx, candidate); err != nil {
		if apierrors.IsConflict(err) || apierrors.IsNotFound(err) {
			return ctrl.Result{RequeueAfter: 100 * time.Millisecond}, nil
		}
		return ctrl.Result{}, fmt.Errorf("%w: %w", errStatusPersist, err)
	}
	u.Status = candidate.Status
	u.ResourceVersion = candidate.ResourceVersion
	return ctrl.Result{RequeueAfter: requeue}, nil
}

// withdrawForDenial withdraws any preview with the denial's reason. A
// request that waits only for provider validation is retried, and one whose
// policy inputs changed during the check is retried promptly; any other
// denial settles until the request, catalog, or provider changes.
func (r *Reconciler) withdrawForDenial(ctx context.Context, u *v1alpha1.TalosUpgrade, denial configPatchDenial) (ctrl.Result, error) {
	switch {
	case !denial.denied():
		return r.withdrawConfigPatchPreview(ctx, u, "waiting for a pending ConfigPatch AccessRequest to preview the machine config change", 0)
	case denial.churn:
		return r.withdrawConfigPatchPreview(ctx, u, "rechecking authorization for the machine config preview: "+denial.reason, configPatchChurnRetry)
	case denial.awaiting:
		return r.withdrawConfigPatchPreview(ctx, u, "waiting to preview the machine config change: "+denial.reason, configPatchAwaitRetry)
	default:
		return r.withdrawConfigPatchPreview(ctx, u, "not previewing the machine config change: "+denial.reason, 0)
	}
}

func (r *Reconciler) persistConfigPatchStatus(ctx context.Context, u *v1alpha1.TalosUpgrade, requeue time.Duration) (ctrl.Result, error) {
	if err := r.persistStatus(ctx, u); err != nil {
		if errors.Is(err, errAlreadyTerminal) {
			return ctrl.Result{}, nil
		}
		if errors.Is(err, errStaleStatusWrite) {
			return ctrl.Result{RequeueAfter: 100 * time.Millisecond}, nil
		}
		return ctrl.Result{}, err
	}
	return ctrl.Result{RequeueAfter: requeue}, nil
}

// findPendingConfigPatchRequest returns the live authorization of the oldest
// pending, unreleased, unapproved AccessRequest for u that passes the live
// check, or the denial reason of the oldest candidate when none does.
func (r *Reconciler) findPendingConfigPatchRequest(ctx context.Context, u *v1alpha1.TalosUpgrade) (*configPatchAuth, configPatchDenial, error) {
	if len(u.Spec.Nodes) != 1 || u.Spec.ConfigPatch == nil {
		return nil, configPatchDenial{reason: "ConfigPatch requires exactly one node and spec.configPatch"}, nil
	}
	var arList v1alpha1.AccessRequestList
	if err := r.reader().List(ctx, &arList, client.InNamespace(u.Namespace)); err != nil {
		return nil, configPatchDenial{}, fmt.Errorf("list AccessRequests for ConfigPatch preview: %w", err)
	}
	wantTarget := talos.FormatControllerTarget(u.Name, u.UID)
	var candidates []*v1alpha1.AccessRequest
	for i := range arList.Items {
		ar := &arList.Items[i]
		if !ar.DeletionTimestamp.IsZero() || ar.Status.Phase != v1alpha1.PhasePending || ar.Spec.Released ||
			len(ar.Status.Approvals) > 0 || ar.Spec.Target != wantTarget {
			continue
		}
		candidates = append(candidates, ar)
	}
	slices.SortFunc(candidates, func(a, b *v1alpha1.AccessRequest) int {
		if c := a.CreationTimestamp.Compare(b.CreationTimestamp.Time); c != 0 {
			return c
		}
		return strings.Compare(string(a.UID), string(b.UID))
	})
	var first configPatchDenial
	awaiting := false
	for _, ar := range candidates {
		auth, denial, err := r.authorizeConfigPatchPreview(ctx, u, client.ObjectKeyFromObject(ar), ar.UID)
		if err != nil {
			return nil, configPatchDenial{}, err
		}
		if auth != nil {
			return auth, configPatchDenial{}, nil
		}
		if denial.churn {
			// Don't fall through to a newer request while the oldest one's
			// policy inputs are moving; recheck it promptly instead.
			return nil, denial, nil
		}
		if !first.denied() {
			first = denial
		}
		awaiting = awaiting || denial.awaiting
	}
	// Retry if any candidate may become previewable without changing.
	first.awaiting = awaiting
	return nil, first, nil
}

// gatherConfigPatchPreview reads the node's version, identity, and active
// machine config on one os:admin connection whose guard allows only those
// reads, builds the preview in memory, and rechecks authorization before
// returning it. Live authorization is checked before the client is created,
// at send time right before the active machine config Get (on the same
// connection, after the prelude's session check), and before publication. A
// denial means the request lost authorization; the preview must not be
// published. Owned copies of the config are cleared on every path; this is
// best-effort cleanup, not zeroization of every copy in memory.
func (r *Reconciler) gatherConfigPatchPreview(ctx context.Context, u *v1alpha1.TalosUpgrade, auth *configPatchAuth) (*v1alpha1.TalosConfigPatchPreview, configPatchDenial, error) {
	none := configPatchDenial{}
	factory, ok := r.ClientFactory.(ConfigPatchPreviewClientFactory)
	if !ok {
		return nil, none, errors.New("the Talos client factory can't create a single-connection preview client")
	}
	arKey, arUID := client.ObjectKeyFromObject(auth.ar), auth.ar.UID
	// Recheck before minting a client.
	auth, denial, err := r.authorizeConfigPatchPreview(ctx, u, arKey, arUID)
	if err != nil {
		return nil, none, errConfigPatchAuthCheck
	}
	if denial.denied() {
		return nil, denial, nil
	}
	node := u.Spec.Nodes[0]
	endpoint, ok := auth.cfg.Endpoints[node]
	if !ok {
		return nil, none, &errConfigPatchNode{node, errors.New("not in the grant's endpoints")}
	}
	if _, err := talos.ConfigPatchEndpoint(endpoint); err != nil {
		return nil, none, &errConfigPatchNode{node, err}
	}
	// Charge the read to the endpoint this authorization pins; the gate
	// below refuses any later change to it before the config Get. The
	// interval starts when the read ends, however long it took.
	wait, releaseRead := r.reserveConfigPatchRead(endpoint)
	if wait > 0 {
		return nil, none, &errConfigPatchReadWait{wait: wait}
	}
	defer releaseRead()
	gatherCtx, cancel := context.WithTimeout(ctx, configPatchPreviewTimeout)
	defer cancel()

	admin, cleanup, err := factory.ForConfigPatchPreview(gatherCtx,
		r.commonName(u, arUID, "configpatch-preview"), r.now().Add(configPatchPreviewCertLife), endpoint, auth.cfg.ServerCAPEM())
	if err != nil {
		return nil, none, errors.New("could not create the os:admin Talos client")
	}
	admin = recordingClient{inner: admin, rec: sourceErrorsFrom(ctx)}
	// The send-time gate: runs on the guarded connection immediately before
	// the active machine config Get, after the prelude's session check.
	gate := func(gctx context.Context) error {
		now, denial, err := r.authorizeConfigPatchPreview(gctx, u, arKey, arUID)
		if err != nil {
			return errConfigPatchAuthCheck
		}
		if denial.denied() {
			return &errConfigPatchGate{denial: denial}
		}
		if !sameConfigPatchAuth(auth, now, node) {
			return &errConfigPatchGate{denial: configPatchDenial{reason: "the AccessRequest or grant changed before the machine config was read"}}
		}
		return nil
	}
	ev, err := admin.ReadConfigPatchEvidence(gatherCtx, endpoint, gate)
	cleanup()
	releaseRead()
	if err != nil {
		var gateErr *errConfigPatchGate
		if errors.As(err, &gateErr) {
			return nil, gateErr.denial, nil
		}
		if errors.Is(err, errConfigPatchAuthCheck) {
			return nil, none, errConfigPatchAuthCheck
		}
		return nil, none, &errConfigPatchNode{node, err}
	}
	defer clear(ev.Config)
	// The reported version, hostname, hardware UUID, and boot proof are
	// compared and committed to, never published or logged.
	if ev.Before != ev.After || ev.Before.HardwareUUID == "" || ev.Before.Identity == "" {
		return nil, none, &errConfigPatchNode{node, errors.New("changed identity or rebooted while its machine config was read")}
	}
	// Only the provider-owned release-line literal is published; the full
	// reported version goes into the evidence commitment.
	releaseLine, err := talos.ConfigPatchTalosReleaseLine(ev.TalosVersion)
	if err != nil {
		return nil, none, &errConfigPatchNode{node, err}
	}

	result, err := talos.PreviewConfigPatch(ev.Config, u.Spec.ConfigPatch, auth.cfg)
	if err != nil {
		return nil, none, err
	}
	defer clear(result.Candidate)
	if err := validateMachineConfigCopy(ev.Config); err != nil {
		return nil, none, &errConfigPatchNode{node, fmt.Errorf("the current machine config %w", err)}
	}
	if err := validateMachineConfigCopy(result.Candidate); err != nil {
		return nil, none, &errConfigPatchNode{node, fmt.Errorf("the patched machine config %w", err)}
	}

	gatheredAt := r.now().UTC().Truncate(time.Second)
	// A preview is never shown as valid past the request's pending deadline.
	validUntil := gatheredAt.Add(talos.ConfigPatchPreviewTTL)
	if deadline := auth.deadline.UTC().Truncate(time.Second); deadline.Before(validUntil) {
		validUntil = deadline
	}
	if !validUntil.After(gatheredAt) {
		return nil, configPatchDenial{reason: "the AccessRequest's pending deadline has passed"}, nil
	}
	preview := &v1alpha1.TalosConfigPatchPreview{
		AccessRequestName: auth.ar.Name,
		AccessRequestUID:  arUID,
		Node:              node,
		Endpoint:          endpoint,
		TalosReleaseLine:  releaseLine,
		NodeEvidenceSHA256: talos.ConfigPatchNodeEvidenceSHA256(talos.ConfigPatchNodeEvidence{
			TalosVersion: ev.TalosVersion,
			Hostname:     ev.Before.Identity,
			HardwareUUID: ev.Before.HardwareUUID,
			BootProof:    ev.Before.BootID,
		}, ev.Config),
		BaselineSHA256:  result.BaselineSHA256,
		CandidateSHA256: result.CandidateSHA256,
		Changes:         result.Changes,
		Revision:        string(uuid.NewUUID()),
		GatheredAt:      metav1.NewTime(gatheredAt),
		ValidUntil:      metav1.NewTime(validUntil),
	}
	digest, err := talos.ConfigPatchPlanDigest(u, auth.ar, auth.ac, preview)
	if err != nil {
		return nil, none, err
	}
	preview.PlanDigest = digest

	// Recheck before publication: a release, approval, subject or grant
	// change, or catalog edit during the read withdraws the preview instead.
	// The check reads the request last and requires it unchanged.
	after, denial, err := r.authorizeConfigPatchPreview(ctx, u, arKey, arUID)
	if err != nil {
		return nil, none, errConfigPatchAuthCheck
	}
	if denial.denied() {
		return nil, denial, nil
	}
	if !sameConfigPatchAuth(auth, after, node) || !after.deadline.Equal(auth.deadline) {
		return nil, configPatchDenial{reason: "the AccessRequest or grant changed while the machine config was read"}, nil
	}
	if d, err := talos.ConfigPatchPlanDigest(u, after.ar, after.ac, preview); err != nil || d != digest {
		return nil, configPatchDenial{reason: "the AccessRequest or grant changed while the machine config was read"}, nil
	}
	return preview, none, nil
}

// previewValidationMode validates as an installed bare-metal node.
type previewValidationMode struct{}

func (previewValidationMode) String() string        { return "metal" }
func (previewValidationMode) RequiresInstall() bool { return false }
func (previewValidationMode) InContainer() bool     { return false }

// validateMachineConfigCopy loads a copy of b with Talos machinery and runs
// its local validation. Machinery output is never used to build bytes, and
// its errors are dropped because they can quote config values.
func validateMachineConfigCopy(b []byte) error {
	cp := bytes.Clone(b)
	defer clear(cp)
	prov, err := configloader.NewFromBytes(cp)
	if err != nil {
		return errors.New("does not load with Talos machinery")
	}
	if _, err := prov.ValidateAsClient(previewValidationMode{}, validation.WithLocal()); err != nil {
		return errors.New("does not pass Talos machinery validation")
	}
	return nil
}
