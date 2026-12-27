package maintenance

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"math"
	"strconv"
	"time"

	corev1 "k8s.io/api/core/v1"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/rest"
	"sigs.k8s.io/controller-runtime/pkg/client"

	"github.com/axolotlcloud/jita/pkg/cephstatus"
)

// Sample is one instant-vector sample from Prometheus.
type Sample struct {
	Labels map[string]string
	Value  float64
}

// PromQuerier runs a Prometheus instant query evaluated at the given common
// evaluation timestamp.
type PromQuerier interface {
	Query(ctx context.Context, query string, at time.Time) ([]Sample, error)
}

// EtcdMember is one voting etcd member observed via Talos os:reader.
type EtcdMember struct {
	ID       uint64
	Hostname string
}

// EtcdEndpointObservation is the local membership and status result observed
// from one approved etcd endpoint.
type EtcdEndpointObservation struct {
	Endpoint     string
	MemberListOK bool
	MemberError  string
	StatusOK     bool
	StatusError  string
	MemberID     uint64
	LeaderID     uint64
}

// EtcdObservation is the agreed voting roster, leader, and per-endpoint local
// etcd state seen through Talos os:reader.
type EtcdObservation struct {
	Roster    []EtcdMember
	LeaderID  uint64
	Endpoints []EtcdEndpointObservation
	Errors    []string
}

// TalosObserver performs read-only Talos calls (os:reader).
type TalosObserver interface {
	Etcd(ctx context.Context, endpoints []string) (EtcdObservation, error)
	EtcdAlarms(ctx context.Context, endpoints []string) ([]string, error)
	NodeVersion(ctx context.Context, endpoint string) (string, error)
	ServicesHealthy(ctx context.Context, endpoint string) error
}

// LogProber fetches a few bytes of a Pod's log through the API server, which
// proves the API server can reach that node's kubelet over serving TLS.
type LogProber interface {
	Probe(ctx context.Context, namespace, pod, container string) error
}

// CephStatusFetcher fetches a verified read-only status snapshot from
// jita-ceph-actuator.
type CephStatusFetcher interface {
	Fetch(ctx context.Context) (*cephstatus.Status, error)
}

// Sources are the read-only data sources a check uses. Kube should be an
// uncached reader so every check observes live API state.
type Sources struct {
	Kube       client.Reader
	Prom       PromQuerier
	Talos      TalosObserver
	Logs       LogProber
	CephStatus CephStatusFetcher
	// ProviderPod identifies the Pod running the check (from the downward
	// API). Without it, provider placement needs manual verification.
	ProviderPod *PodIdentity
	Now         func() time.Time
}

// PodIdentity names one Pod exactly.
type PodIdentity struct {
	Namespace string
	Name      string
	UID       string
}

func (s Sources) now() time.Time {
	if s.Now != nil {
		return s.Now().UTC()
	}
	return time.Now().UTC()
}

// maxProxyResponseBytes bounds a Prometheus response read through the proxy.
const maxProxyResponseBytes = 4 << 20

// ProxyPromQuerier queries Prometheus through the Kubernetes API server's
// service proxy (GET /api/v1/namespaces/<ns>/services/<service>/proxy/...),
// which needs only `get` on `services/proxy` for that Service name.
type ProxyPromQuerier struct {
	REST      rest.Interface
	Namespace string
	Service   string
}

type promResponse struct {
	Status    string `json:"status"`
	ErrorType string `json:"errorType"`
	Error     string `json:"error"`
	Data      struct {
		ResultType string `json:"resultType"`
		Result     []struct {
			Metric map[string]string `json:"metric"`
			Value  []any             `json:"value"`
		} `json:"result"`
	} `json:"data"`
}

// Query implements PromQuerier.
func (q *ProxyPromQuerier) Query(ctx context.Context, query string, at time.Time) ([]Sample, error) {
	path := fmt.Sprintf("/api/v1/namespaces/%s/services/%s/proxy/api/v1/query", q.Namespace, q.Service)
	req := q.REST.Get().AbsPath(path).Param("query", query)
	if !at.IsZero() {
		req = req.Param("time", at.UTC().Format(time.RFC3339Nano))
	}
	stream, err := req.Stream(ctx)
	if err != nil {
		return nil, fmt.Errorf("prometheus query %q: %w", query, err)
	}
	defer func() { _ = stream.Close() }()
	body, err := io.ReadAll(io.LimitReader(stream, maxProxyResponseBytes+1))
	if err != nil {
		return nil, fmt.Errorf("prometheus query %q: %w", query, err)
	}
	if len(body) > maxProxyResponseBytes {
		return nil, fmt.Errorf("prometheus query %q: response larger than %d bytes", query, maxProxyResponseBytes)
	}
	return parsePromResponse(query, body)
}

func parsePromResponse(query string, body []byte) ([]Sample, error) {
	var resp promResponse
	if err := json.Unmarshal(body, &resp); err != nil {
		return nil, fmt.Errorf("prometheus query %q: decode: %w", query, err)
	}
	if resp.Status != "success" {
		return nil, fmt.Errorf("prometheus query %q: %s: %s", query, resp.ErrorType, resp.Error)
	}
	if resp.Data.ResultType != "vector" {
		return nil, fmt.Errorf("prometheus query %q: expected a vector, got %q", query, resp.Data.ResultType)
	}
	out := make([]Sample, 0, len(resp.Data.Result))
	for _, r := range resp.Data.Result {
		if len(r.Value) != 2 {
			return nil, fmt.Errorf("prometheus query %q: malformed sample", query)
		}
		str, ok := r.Value[1].(string)
		if !ok {
			return nil, fmt.Errorf("prometheus query %q: malformed sample value", query)
		}
		v, err := strconv.ParseFloat(str, 64)
		if err != nil {
			return nil, fmt.Errorf("prometheus query %q: sample value %q: %w", query, str, err)
		}
		if math.IsNaN(v) || math.IsInf(v, 0) {
			return nil, fmt.Errorf("prometheus query %q: non-finite sample value %q", query, str)
		}
		out = append(out, Sample{Labels: r.Metric, Value: v})
	}
	return out, nil
}

// ClientsetLogProber implements LogProber with a Kubernetes clientset.
type ClientsetLogProber struct {
	Clientset kubernetes.Interface
}

// Probe implements LogProber.
func (p *ClientsetLogProber) Probe(ctx context.Context, namespace, pod, container string) error {
	tail := int64(1)
	limit := int64(256)
	_, err := p.Clientset.CoreV1().Pods(namespace).GetLogs(pod, &corev1.PodLogOptions{
		Container:  container,
		TailLines:  &tail,
		LimitBytes: &limit,
	}).DoRaw(ctx)
	return err
}
