package maintenance

import (
	"context"
	"fmt"
	"reflect"
	"regexp"
	"slices"
	"sync"
	"time"

	"sigs.k8s.io/controller-runtime/pkg/client"

	"github.com/axolotlcloud/jita/internal/redact"
	"github.com/axolotlcloud/jita/pkg/cephstatus"
)

// Gate messages are published in TalosUpgrade status. Their text is jita's
// own finding about the evidence, such as a stale sample or a missing pool,
// and is kept. Error text from a data source (the Kubernetes API, Prometheus,
// Talos, or the kubelet log probe) is not: every error a source returns is
// recorded as it enters the snapshot, unchanged, and when a gate message is
// built, each recorded source error and each external error type inside an
// error argument is published as redact.Reason, keeping the text jita wrote
// around it (see redact.Describe). Remote strings that a source returns as
// data and a gate formats into its message, such as an etcd member error or a
// version tag, are recorded as tainted unless they are plain names (or plain
// versions), and scrubbed from the message (see redact.Scrub).

func init() {
	redact.Register(errCephClusterNotFound)
}

// sourceErrors records the errors data sources returned during one snapshot.
type sourceErrors struct {
	mu      sync.Mutex
	errs    []error
	tainted []string
}

// plainVersion matches a release version such as v1.12.0.
var plainVersion = regexp.MustCompile(`^v?[0-9]{1,9}\.[0-9]{1,9}\.[0-9]{1,9}$`)

// taint records values that redact.Name does not accept.
func (r *sourceErrors) taint(values ...string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, v := range values {
		if v != "" && !redact.Name(v) {
			r.tainted = append(r.tainted, v)
		}
	}
}

// taintAlways records error strings regardless of their characters.
func (r *sourceErrors) taintAlways(values ...string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, v := range values {
		if v != "" {
			r.tainted = append(r.tainted, v)
		}
	}
}

func (r *sourceErrors) taintedValues() []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return slices.Clone(r.tainted)
}

func (r *sourceErrors) record(err error) error {
	if err != nil {
		r.mu.Lock()
		r.errs = append(r.errs, err)
		r.mu.Unlock()
	}
	return err
}

// opaque reports whether e is an error a source returned. A type that
// cannot be compared is treated as one.
func (r *sourceErrors) opaque(e error) bool {
	if e == nil || !reflect.TypeOf(e).Comparable() {
		return true
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, s := range r.errs {
		if reflect.TypeOf(s).Comparable() && s == e { //nolint:errorlint // identity: a wrapping error is jita's and keeps its own text
			return true
		}
	}
	return false
}

// recordingSources returns src with each non-nil source wrapped to record
// its errors in rec. Results and errors pass through unchanged.
func recordingSources(src Sources, rec *sourceErrors) Sources {
	if src.Kube != nil {
		src.Kube = recordingReader{inner: src.Kube, rec: rec}
	}
	if src.Prom != nil {
		src.Prom = recordingProm{inner: src.Prom, rec: rec}
	}
	if src.Talos != nil {
		src.Talos = recordingTalos{inner: src.Talos, rec: rec}
	}
	if src.Logs != nil {
		src.Logs = recordingLogs{inner: src.Logs, rec: rec}
	}
	if src.CephStatus != nil {
		src.CephStatus = recordingCephStatus{inner: src.CephStatus, rec: rec}
	}
	return src
}

type recordingReader struct {
	inner client.Reader
	rec   *sourceErrors
}

func (r recordingReader) Get(ctx context.Context, key client.ObjectKey, obj client.Object, opts ...client.GetOption) error {
	return r.rec.record(r.inner.Get(ctx, key, obj, opts...))
}

func (r recordingReader) List(ctx context.Context, list client.ObjectList, opts ...client.ListOption) error {
	return r.rec.record(r.inner.List(ctx, list, opts...))
}

type recordingProm struct {
	inner PromQuerier
	rec   *sourceErrors
}

func (r recordingProm) Query(ctx context.Context, query string, at time.Time) ([]Sample, error) {
	samples, err := r.inner.Query(ctx, query, at)
	return samples, r.rec.record(err)
}

type recordingTalos struct {
	inner TalosObserver
	rec   *sourceErrors
}

func (r recordingTalos) Etcd(ctx context.Context, endpoints []string) (EtcdObservation, error) {
	obs, err := r.inner.Etcd(ctx, endpoints)
	r.rec.taintAlways(obs.Errors...)
	for _, m := range obs.Roster {
		r.rec.taint(m.Hostname)
	}
	for _, e := range obs.Endpoints {
		r.rec.taintAlways(e.MemberError, e.StatusError)
	}
	return obs, r.rec.record(err)
}

func (r recordingTalos) EtcdAlarms(ctx context.Context, endpoints []string) ([]string, error) {
	alarms, err := r.inner.EtcdAlarms(ctx, endpoints)
	return alarms, r.rec.record(err)
}

func (r recordingTalos) NodeVersion(ctx context.Context, endpoint string) (string, error) {
	ver, err := r.inner.NodeVersion(ctx, endpoint)
	if ver != "" && !plainVersion.MatchString(ver) {
		r.rec.mu.Lock()
		r.rec.tainted = append(r.rec.tainted, ver)
		r.rec.mu.Unlock()
	}
	return ver, r.rec.record(err)
}

func (r recordingTalos) ServicesHealthy(ctx context.Context, endpoint string) error {
	return r.rec.record(r.inner.ServicesHealthy(ctx, endpoint))
}

type recordingLogs struct {
	inner LogProber
	rec   *sourceErrors
}

func (r recordingLogs) Probe(ctx context.Context, namespace, pod, container string) error {
	return r.rec.record(r.inner.Probe(ctx, namespace, pod, container))
}

type recordingCephStatus struct {
	inner CephStatusFetcher
	rec   *sourceErrors
}

func (r recordingCephStatus) Fetch(ctx context.Context) (*cephstatus.Status, error) {
	st, err := r.inner.Fetch(ctx)
	if st != nil {
		r.rec.taint(st.FSID)
		r.rec.taintAlways(
			st.Cycle.Error,
			st.Health.Error,
			st.Monitors.Error,
			st.OSDMap.Error,
			st.MgrMap.Error,
			st.PGs.Error,
			st.Balancer.Error,
			st.OKToStop.Error,
		)
		for _, p := range st.OSDMap.Pools {
			r.rec.taint(p.Name)
		}
		for _, h := range st.OKToStop.Hosts {
			r.rec.taint(h.Host)
			r.rec.taintAlways(h.Error)
		}
	}
	return st, r.rec.record(err)
}

// errText is the published form of err in a gate message.
func (s *snapshot) errText(err error) string {
	if err == nil {
		return ""
	}
	return redact.Text("", "", err, s.sourceErrs.opaque)
}

// sprintf formats a gate message with every error argument as errText.
func (s *snapshot) sprintf(format string, args ...any) string {
	var out []any
	for i, a := range args {
		e, ok := a.(error)
		if !ok {
			continue
		}
		if out == nil {
			out = append([]any(nil), args...)
		}
		out[i] = s.errText(e)
	}
	if out == nil {
		out = args
	}
	return fmt.Sprintf(format, out...)
}

// message is the published form of o.
func (s *snapshot) message(o outcome) string {
	var text string
	switch {
	case o.err != nil:
		text = s.errText(o.err)
	case o.format != "":
		text = s.sprintf(o.format, o.args...)
	default:
		text = o.msg
	}
	return redact.Scrub(text, s.sourceErrs.taintedValues())
}
