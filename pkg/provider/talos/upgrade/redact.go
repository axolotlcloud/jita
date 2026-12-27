package upgrade

import (
	"context"
	"fmt"
	"io"
	"reflect"
	"slices"
	"strings"
	"sync"
	"time"

	"k8s.io/client-go/rest"
	"sigs.k8s.io/controller-runtime/pkg/client"

	"github.com/axolotlcloud/jita/api/v1alpha1"
	"github.com/axolotlcloud/jita/internal/redact"
	"github.com/axolotlcloud/jita/pkg/provider/talos"
)

// Error text from Talos RPCs, COSI, the Kubernetes API, and admission can
// carry machine configuration, manifest content, or credentials. This
// package never changes an error to hide that: errors, wrap chains, retry
// classification, and parsing stay as they are. Each Reconcile instead
// records, unchanged, every error a Talos client returns (see
// recordingFactory), and every place that publishes text goes through the
// helpers below. They keep the text jita wrote and reduce each recorded
// client error, and each Kubernetes, gRPC, network, TLS, or file-system
// error, to redact.Reason (see redact.Describe). The record also holds the
// remote strings a client returned that are not plain names, such as an
// unparseable version tag or an etcd error string; jita formats some of
// them into its own errors, and failureText scrubs them (see redact.Scrub).
// UpgradeK8s formats manifest diffs and decoded COSI values into untyped
// errors inside the client, so its errors are withheld whole, except an
// error one of the reconciler's own callbacks returned.

func init() {
	redact.Register(
		errAlreadyTerminal,
		errStaleStatusWrite,
		errControllerStopping,
		errStatusPersist,
		errWaitingApproval,
		errAwaitingValidation,
		errAnotherUpgradeActive,
		errRequestCancelled,
		errGrantExpired,
		errNodeIdentityMismatch,
		errValidationFailed,
		errUpgradeReplaced,
		errMaintenanceCordonHeld,
		errDrainWriterExpired,
		errConfigPatchAuthCheck,
		errSessionChanged,
		errTransportLost,
		errNotDispatched,
		ErrSnapshotStorage,
		errConfigNotFound,
		errUpdateSkipped,
	)
}

// nodeTarget is the target label for a node named in the TalosUpgrade spec.
func nodeTarget(nodeName string) string {
	if nodeName == "" {
		return ""
	}
	return "node " + nodeName
}

// failureText is the status form of err for a failed step on nodeName (which
// may be empty). Text jita wrote is kept; recorded Talos client errors and
// external errors become redact.Reason, and when nothing of err's own text
// remains, op and the node label say what failed.
//
// A NodeMaintenance stop is rendered as its sentinel and its reason (see
// nmStop), not reduced to the sentinel alone.
func failureText(ctx context.Context, op, nodeName string, err error) string {
	if s, ok := err.(*nmStop); ok { //nolint:errorlint // only a stop itself; it never unwraps to its reason
		err = fmt.Errorf("%w: %w", errNodeMaintenanceStop, s.reason)
	}
	rec := sourceErrorsFrom(ctx)
	text := redact.Text(op, nodeTarget(nodeName), err, rec.opaque)
	clean, ok := rec.scrub(text)
	if !ok && err != nil {
		// The tainted values overflowed, possibly after Text kept jita's own
		// text: keep only the fixed operation, target, and reason.
		clean = redact.Message(op, nodeTarget(nodeName), err)
	}
	msg := truncateMessage(clean)
	rec.markPublished(msg)
	return msg
}

// policyText is the status form of an authorization outcome; it is
// failureText without a node.
func policyText(ctx context.Context, op string, err error) string {
	return failureText(ctx, op, "", err)
}

// evidenceErrorText is the evidence form of a failed read: "error: " and the
// redacted reason, never the error's own text.
func evidenceErrorText(err error) string {
	return "error: " + redact.Reason(err)
}

// etcdEndpointStatusText publishes an EtcdHealth.EndpointStatus value. The
// healthy form is built by EtcdHealth from fixed text and numeric IDs; every
// unhealthy form can quote an RPC error or etcd's own MemberStatus.Errors.
func etcdEndpointStatusText(status string) string {
	if status == "healthy" || strings.HasPrefix(status, "healthy (") {
		return status
	}
	return "unhealthy (details withheld)"
}

// etcdErrorsText publishes EtcdHealth.Errors, which quote RPC and etcd error
// text, as a count.
func etcdErrorsText(errs []string) string {
	return fmt.Sprintf("%d endpoint error(s), details withheld", len(errs))
}

// summaryLogf returns the printf-style progress logger whose output becomes
// the UpgradeK8s status summary. Error arguments are logged as redact.Reason,
// and the SDKs' bare "%s" lines, which carry manifest diffs, are withheld.
func summaryLogf(write func(string)) func(string, ...any) {
	return func(format string, args ...any) {
		if format == "%s" {
			write("(manifest diff withheld)\n")
			return
		}
		write(redact.Sprintf(format+"\n", args...))
	}
}

// cancelledText is the terminal message of a cancelled run.
func cancelledText(ctx context.Context, u *v1alpha1.TalosUpgrade, err error) string {
	return failureText(ctx, string(u.Spec.Operation), "", err)
}

// terminalFailureText is the terminal message of a failed run. It reuses a
// failed node's message only when that message was sanitized during the current
// Reconcile attempt; otherwise it renders the current attempt's error at the
// sink so a legacy stored failed-node message is never republished.
//
// A NodeMaintenance run's error is its stop, whose message already leads with
// the step's recovery guidance and gives the reason, so it is rendered as it
// is.
//
// nmStopped builds that message from sanitized parts and marks it published,
// so it is kept as it is even if the record overflowed after the stop's
// reason was rendered.
func terminalFailureText(ctx context.Context, u *v1alpha1.TalosUpgrade, err error) string {
	rec := sourceErrorsFrom(ctx)
	if isNodeMaintenance(u) {
		if err != nil && rec.wasPublished(err.Error()) {
			return truncateMessage(err.Error())
		}
		return failureText(ctx, string(u.Spec.Operation), u.Status.CurrentNode, err)
	}
	for i := range u.Status.Nodes {
		if n := &u.Status.Nodes[i]; n.Phase == v1alpha1.TalosNodePhaseFailed && n.Message != "" && rec.wasPublished(n.Message) {
			return truncateMessage(n.Message)
		}
	}
	return failureText(ctx, string(u.Spec.Operation), u.Status.CurrentNode, err)
}

// recordingReader wraps a Kubernetes client.Reader so every failed read is
// recorded in ctx's sourceErrors by identity, ensuring plain decode errors
// from client-go/apimachinery are treated as opaque at status sinks.
type recordingReader struct {
	inner client.Reader
}

func (r recordingReader) Get(ctx context.Context, key client.ObjectKey, obj client.Object, opts ...client.GetOption) error {
	return sourceErrorsFrom(ctx).record(r.inner.Get(ctx, key, obj, opts...))
}

func (r recordingReader) List(ctx context.Context, list client.ObjectList, opts ...client.ListOption) error {
	return sourceErrorsFrom(ctx).record(r.inner.List(ctx, list, opts...))
}

// maxSourceErrors bounds one Reconcile's record of distinct client error
// texts, and separately of distinct tainted values. Past either bound the
// record fails closed: every error is treated as a client error. Past the
// tainted bound, text that only scrub could clean is withheld too.
const maxSourceErrors = 4096

// sourceErrors records the errors Talos and Kubernetes clients returned
// during one Reconcile, by identity and by text, so sinks can tell them from
// errors jita built.
type sourceErrors struct {
	mu   sync.Mutex
	errs []error
	// texts holds the text of every recorded error. A retry loop returns a
	// new error with the same text each time; it is recorded once, and
	// opaque matches it by text, so a long wait cannot fill the record.
	texts    map[string]struct{}
	overflow bool
	// taintOverflow is set past the bound on tainted values: tainted no
	// longer holds every remote value, so scrub withholds whole texts.
	taintOverflow bool
	taintSet      map[string]struct{}
	// tainted holds remote values the clients returned that are not plain
	// names, such as a version string that does not parse or an etcd error
	// string. jita formats some into its own errors, which Describe keeps,
	// so failureText scrubs them.
	tainted []string
	// published holds sanitized messages produced during this Reconcile so
	// terminalFailureText can reuse a failed node's step-specific message
	// without ever republishing a legacy message persisted by a prior run.
	published map[string]struct{}
	// hook, when set, sees each recorded error; tests use it to check which
	// refusal fired without reading error text from status.
	hook func(error)
}

type sourceErrorsKey struct{}

// withSourceErrors returns ctx carrying a new, empty record.
func (r *Reconciler) withSourceErrors(ctx context.Context) context.Context {
	return context.WithValue(ctx, sourceErrorsKey{}, &sourceErrors{hook: r.sourceErrorHook})
}

// sourceErrorsFrom returns ctx's record, or nil.
func sourceErrorsFrom(ctx context.Context) *sourceErrors {
	rec, _ := ctx.Value(sourceErrorsKey{}).(*sourceErrors)
	return rec
}

func (r *sourceErrors) record(err error) error {
	if r == nil || err == nil {
		return err
	}
	if r.hook != nil {
		r.hook(err)
	}
	text := err.Error()
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.overflow {
		return err
	}
	if _, seen := r.texts[text]; seen {
		// opaque matches err by its text.
		return err
	}
	if len(r.errs) >= maxSourceErrors {
		r.overflow = true
		r.errs, r.texts = nil, nil
		return err
	}
	if r.texts == nil {
		r.texts = make(map[string]struct{})
	}
	r.texts[text] = struct{}{}
	r.errs = append(r.errs, err)
	return err
}

func (r *sourceErrors) markPublished(msg string) {
	if r == nil || msg == "" {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.published == nil {
		r.published = make(map[string]struct{})
	}
	if len(r.published) < maxSourceErrors {
		r.published[msg] = struct{}{}
	}
}

func (r *sourceErrors) wasPublished(msg string) bool {
	if r == nil || msg == "" {
		return false
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	_, ok := r.published[msg]
	return ok
}

// opaque reports whether e is a recorded client error, or has the text of
// one. Without a record, or past either bound, every error is opaque.
func (r *sourceErrors) opaque(e error) bool {
	if r == nil {
		return true
	}
	if !isComparable(e) {
		return true
	}
	text := e.Error()
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.overflow || r.taintOverflow {
		return true
	}
	if _, ok := r.texts[text]; ok {
		return true
	}
	for _, s := range r.errs {
		if isComparable(s) && s == e { //nolint:errorlint // identity: a wrapping error is jita's and keeps its own text
			return true
		}
	}
	return false
}

// taint records remote values that redact.Name does not accept.
func (r *sourceErrors) taint(values ...string) {
	for _, v := range values {
		if !redact.Name(v) {
			r.taintAlways(v)
		}
	}
}

// taintAlways records remote values whatever their form, for a value that
// failed jita's own stricter parse, such as a version. Each value is kept
// once. Tainting goes on after the error record overflows, since scrub still
// relies on it; past its own bound every error is opaque and scrub withholds.
func (r *sourceErrors) taintAlways(values ...string) {
	if r == nil {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, v := range values {
		if r.taintOverflow || v == "" {
			continue
		}
		if _, seen := r.taintSet[v]; seen {
			continue
		}
		if len(r.tainted) >= maxSourceErrors {
			r.taintOverflow = true
			r.tainted, r.taintSet = nil, nil
			return
		}
		if r.taintSet == nil {
			r.taintSet = make(map[string]struct{})
		}
		r.taintSet[v] = struct{}{}
		r.tainted = append(r.tainted, v)
	}
}

func (r *sourceErrors) taintedValues() []string {
	if r == nil {
		return nil
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	return slices.Clone(r.tainted)
}

// scrub removes every tainted value from msg, text jita built that can quote
// one. It reports false, and returns "", when it cannot: without a record, or
// past the tainted bound, where a remote value may be missing from the list.
// A caller then publishes fixed text instead. It reads the bound and the
// values under one lock, so a concurrent overflow can't leave it scrubbing
// with an emptied list. Every sink reads tainted values through it.
func (r *sourceErrors) scrub(msg string) (string, bool) {
	if r == nil {
		return "", false
	}
	r.mu.Lock()
	over, values := r.taintOverflow, slices.Clone(r.tainted)
	r.mu.Unlock()
	if over {
		return "", false
	}
	return redact.Scrub(msg, values), true
}

// taintEtcdHealth records the remote strings in h. Error fields are always
// tainted regardless of their characters; an endpoint status is jita's
// "healthy (...)" or "unhealthy: " and a remote reason, which is tainted.
func (r *sourceErrors) taintEtcdHealth(h EtcdHealth) {
	r.taintAlways(h.Errors...)
	r.taint(h.MemberDetails...)
	for _, st := range h.EndpointStatus {
		if reason, ok := strings.CutPrefix(st, "unhealthy: "); ok {
			r.taintAlways(reason)
		} else if st != "healthy" && !strings.HasPrefix(st, "healthy (") {
			r.taintAlways(st)
		}
	}
	for _, m := range []map[string]string{h.MemberListErrors, h.StatusErrors} {
		for _, v := range m {
			r.taintAlways(v)
		}
	}
	for _, v := range h.VoterHostnamesByID {
		r.taint(v)
	}
	for _, m := range []map[string]struct{}{h.VoterHostnames, h.HealthyHostnames} {
		for v := range m {
			r.taint(v)
		}
	}
}

func isComparable(e error) bool {
	return e != nil && reflect.TypeOf(e).Comparable()
}

// talosClients returns r.ClientFactory with each client it mints recording
// its errors in ctx's record. Clients and errors are otherwise unchanged.
func (r *Reconciler) talosClients(ctx context.Context) ClientFactory {
	if r.ClientFactory == nil {
		return nil
	}
	return recordingFactory{inner: r.ClientFactory, rec: sourceErrorsFrom(ctx)}
}

type recordingFactory struct {
	inner ClientFactory
	rec   *sourceErrors
}

func (f recordingFactory) ForRole(ctx context.Context, role, commonName string, expiresAt time.Time, endpoints []string, serverCAPEM []byte) (Client, func(), error) {
	c, cleanup, err := f.inner.ForRole(ctx, role, commonName, expiresAt, endpoints, serverCAPEM)
	if err != nil || c == nil {
		return c, cleanup, f.rec.record(err)
	}
	return recordingClient{inner: c, rec: f.rec}, cleanup, nil
}

type recordingClient struct {
	inner Client
	rec   *sourceErrors
}

var _ Client = recordingClient{}

func (c recordingClient) NodeVersion(ctx context.Context, endpoint string) (string, error) {
	v, err := c.inner.NodeVersion(ctx, endpoint)
	if _, pErr := talos.ParseSemver(v); err == nil && pErr != nil {
		c.rec.taintAlways(v)
	}
	return v, c.rec.record(err)
}

func (c recordingClient) NodeBootProof(ctx context.Context, endpoint string) (NodeBootProof, error) {
	p, err := c.inner.NodeBootProof(ctx, endpoint)
	c.rec.taint(p.BootID, p.Identity, p.HardwareUUID)
	return p, c.rec.record(err)
}

func (c recordingClient) EtcdHealth(ctx context.Context, endpoints []string) (EtcdHealth, error) {
	h, err := c.inner.EtcdHealth(ctx, endpoints)
	c.rec.taintEtcdHealth(h)
	return h, c.rec.record(err)
}

func (c recordingClient) EtcdAlarms(ctx context.Context, endpoints []string) ([]string, error) {
	a, err := c.inner.EtcdAlarms(ctx, endpoints)
	return a, c.rec.record(err)
}

func (c recordingClient) ServicesHealthy(ctx context.Context, endpoint string) error {
	return c.rec.record(c.inner.ServicesHealthy(ctx, endpoint))
}

func (c recordingClient) UpgradeOS(ctx context.Context, endpoint, image string, rebootMode v1alpha1.TalosRebootMode) error {
	return c.rec.record(c.inner.UpgradeOS(ctx, endpoint, image, rebootMode))
}

func (c recordingClient) Rollback(ctx context.Context, endpoint string) error {
	return c.rec.record(c.inner.Rollback(ctx, endpoint))
}

// UpgradeK8s records the client's error unless it is exactly an error one of
// the reconciler's own callbacks returned, which jita built.
func (c recordingClient) UpgradeK8s(ctx context.Context, req UpgradeK8sRequest) (string, string, error) {
	var mu sync.Mutex
	var callbackErrs []error
	note := func(err error) error {
		if err != nil {
			mu.Lock()
			callbackErrs = append(callbackErrs, err)
			mu.Unlock()
		}
		return err
	}
	if f := req.AuthorizeMutation; f != nil {
		req.AuthorizeMutation = func(ctx context.Context) error { return note(f(ctx)) }
	}
	if f := req.AuthorizeCertRefresh; f != nil {
		req.AuthorizeCertRefresh = func(ctx context.Context) error { return note(f(ctx)) }
	}
	if f := req.MintManifestSyncConfig; f != nil {
		req.MintManifestSyncConfig = func(ctx context.Context) (*rest.Config, error) {
			cfg, err := f(ctx)
			return cfg, note(err)
		}
	}
	from, summary, err := c.inner.UpgradeK8s(ctx, req)
	mu.Lock()
	own := isComparable(err) && slices.Contains(callbackErrs, err)
	mu.Unlock()
	if own {
		return from, summary, err
	}
	return from, summary, c.rec.record(err)
}

func (c recordingClient) Reboot(ctx context.Context, endpoint string, mode v1alpha1.TalosRebootMode) error {
	return c.rec.record(c.inner.Reboot(ctx, endpoint, mode))
}

func (c recordingClient) EtcdSnapshot(ctx context.Context, endpoint string, dst io.Writer, maxBytes int64) (int64, error) {
	n, err := c.inner.EtcdSnapshot(ctx, endpoint, dst, maxBytes)
	return n, c.rec.record(err)
}

// ReadConfigPatchEvidence doesn't record its error: the live client's errors
// are jita's fixed step and gRPC code, and recording one would withhold it.
func (c recordingClient) ReadConfigPatchEvidence(ctx context.Context, endpoint string, gate func(context.Context) error) (ConfigPatchEvidence, error) {
	ev, err := c.inner.ReadConfigPatchEvidence(ctx, endpoint, gate)
	if err == nil {
		c.rec.taintAlways(
			ev.TalosVersion,
			ev.Before.BootID, ev.Before.Identity, ev.Before.HardwareUUID,
			ev.After.BootID, ev.After.Identity, ev.After.HardwareUUID,
		)
	}
	return ev, err
}

func (c recordingClient) Close() error { return c.inner.Close() }
