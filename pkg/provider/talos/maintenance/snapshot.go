package maintenance

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"

	certificatesv1 "k8s.io/api/certificates/v1"
	corev1 "k8s.io/api/core/v1"
	discoveryv1 "k8s.io/api/discovery/v1"
	policyv1 "k8s.io/api/policy/v1"
	storagev1 "k8s.io/api/storage/v1"
	"k8s.io/apimachinery/pkg/api/meta"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"sigs.k8s.io/controller-runtime/pkg/client"
)

// Target identifies the node under maintenance.
type Target struct {
	// Name is the logical node name (the grant's config.endpoints key).
	Name string
	// Endpoint is the Talos apid endpoint of the node.
	Endpoint string
	// IP is the address the Kubernetes Node must report as InternalIP or
	// ExternalIP.
	IP string
	// EtcdEndpoints maps every etcd member's logical name to its Talos
	// endpoint, including the target when it is a control-plane node.
	EtcdEndpoints map[string]string
}

func (t Target) etcdNames() []string {
	names := make([]string, 0, len(t.EtcdEndpoints))
	for n := range t.EtcdEndpoints {
		names = append(names, n)
	}
	slices.Sort(names)
	return names
}

func (t Target) etcdEndpointList(skipTarget bool) []string {
	var eps []string
	for _, n := range t.etcdNames() {
		if skipTarget && n == t.Name {
			continue
		}
		eps = append(eps, t.EtcdEndpoints[n])
	}
	return eps
}

type loaded[T any] struct {
	done bool
	val  T
	err  error
}

func (l *loaded[T]) get(load func() (T, error)) (T, error) {
	if !l.done {
		l.val, l.err = load()
		l.done = true
	}
	return l.val, l.err
}

// snapshot memoizes every source read for one check so all predicates see the
// same observations and no source is queried twice.
type snapshot struct {
	ctx context.Context
	cfg Config
	src Sources
	t   Target

	nodes      loaded[[]corev1.Node]
	pods       loaded[[]corev1.Pod]
	pdbs       loaded[[]policyv1.PodDisruptionBudget]
	csrs       loaded[[]certificatesv1.CertificateSigningRequest]
	namespaces loaded[[]corev1.Namespace]
	vas        loaded[[]storagev1.VolumeAttachment]
	etcdAll    loaded[EtcdObservation]
	etcdSurv   loaded[EtcdObservation]
	alarms     loaded[[]string]
	prom       map[string]*loaded[[]Sample]
	lists      map[string]*loaded[[]unstructured.Unstructured]
}

func newSnapshot(ctx context.Context, cfg Config, src Sources, t Target) *snapshot {
	return &snapshot{
		ctx: ctx, cfg: cfg, src: src, t: t,
		prom:  map[string]*loaded[[]Sample]{},
		lists: map[string]*loaded[[]unstructured.Unstructured]{},
	}
}

func (s *snapshot) Nodes() ([]corev1.Node, error) {
	return s.nodes.get(func() ([]corev1.Node, error) {
		var l corev1.NodeList
		if err := s.src.Kube.List(s.ctx, &l); err != nil {
			return nil, fmt.Errorf("list nodes: %w", err)
		}
		if len(l.Items) == 0 {
			return nil, errors.New("list nodes: 0 nodes returned")
		}
		return l.Items, nil
	})
}

// TargetNode returns the Kubernetes Node whose InternalIP or ExternalIP equals
// the target's Talos endpoint address.
func (s *snapshot) TargetNode() (*corev1.Node, error) {
	nodes, err := s.Nodes()
	if err != nil {
		return nil, err
	}
	var match *corev1.Node
	for i := range nodes {
		for _, a := range nodes[i].Status.Addresses {
			if (a.Type == corev1.NodeInternalIP || a.Type == corev1.NodeExternalIP) && a.Address == s.t.IP {
				if match != nil && match.Name != nodes[i].Name {
					return nil, fmt.Errorf("nodes %q and %q both report address %s", match.Name, nodes[i].Name, s.t.IP)
				}
				match = &nodes[i]
			}
		}
	}
	if match == nil {
		return nil, fmt.Errorf("no Kubernetes node reports address %s for %s", s.t.IP, s.t.Name)
	}
	return match, nil
}

func (s *snapshot) Pods() ([]corev1.Pod, error) {
	return s.pods.get(func() ([]corev1.Pod, error) {
		var l corev1.PodList
		if err := s.src.Kube.List(s.ctx, &l); err != nil {
			return nil, fmt.Errorf("list pods: %w", err)
		}
		return l.Items, nil
	})
}

func (s *snapshot) PDBs() ([]policyv1.PodDisruptionBudget, error) {
	return s.pdbs.get(func() ([]policyv1.PodDisruptionBudget, error) {
		var l policyv1.PodDisruptionBudgetList
		if err := s.src.Kube.List(s.ctx, &l); err != nil {
			return nil, fmt.Errorf("list PodDisruptionBudgets: %w", err)
		}
		return l.Items, nil
	})
}

func (s *snapshot) CSRs() ([]certificatesv1.CertificateSigningRequest, error) {
	return s.csrs.get(func() ([]certificatesv1.CertificateSigningRequest, error) {
		var l certificatesv1.CertificateSigningRequestList
		if err := s.src.Kube.List(s.ctx, &l); err != nil {
			return nil, fmt.Errorf("list CertificateSigningRequests: %w", err)
		}
		return l.Items, nil
	})
}

func (s *snapshot) Namespaces() ([]corev1.Namespace, error) {
	return s.namespaces.get(func() ([]corev1.Namespace, error) {
		var l corev1.NamespaceList
		if err := s.src.Kube.List(s.ctx, &l); err != nil {
			return nil, fmt.Errorf("list namespaces: %w", err)
		}
		return l.Items, nil
	})
}

func (s *snapshot) VolumeAttachments() ([]storagev1.VolumeAttachment, error) {
	return s.vas.get(func() ([]storagev1.VolumeAttachment, error) {
		var l storagev1.VolumeAttachmentList
		if err := s.src.Kube.List(s.ctx, &l); err != nil {
			return nil, fmt.Errorf("list VolumeAttachments: %w", err)
		}
		return l.Items, nil
	})
}

// ReadyEndpoints counts ready endpoints across the EndpointSlices of a Service.
func (s *snapshot) ReadyEndpoints(ref ObjectRef) (int, error) {
	var l discoveryv1.EndpointSliceList
	if err := s.src.Kube.List(s.ctx, &l, client.InNamespace(ref.Namespace),
		client.MatchingLabels{discoveryv1.LabelServiceName: ref.Name}); err != nil {
		return 0, fmt.Errorf("list EndpointSlices for %s: %w", ref, err)
	}
	n := 0
	for _, sl := range l.Items {
		for _, ep := range sl.Endpoints {
			// A nil ready condition means ready (discovery.k8s.io/v1 API docs).
			if ep.Conditions.Ready == nil || *ep.Conditions.Ready {
				n++
			}
		}
	}
	return n, nil
}

func (s *snapshot) EtcdAll() (EtcdObservation, error) {
	return s.etcdAll.get(func() (EtcdObservation, error) {
		if s.src.Talos == nil {
			return EtcdObservation{}, errors.New("no Talos reader configured")
		}
		return s.src.Talos.Etcd(s.ctx, s.t.etcdEndpointList(false))
	})
}

func (s *snapshot) EtcdSurvivors() (EtcdObservation, error) {
	return s.etcdSurv.get(func() (EtcdObservation, error) {
		if s.src.Talos == nil {
			return EtcdObservation{}, errors.New("no Talos reader configured")
		}
		eps := s.t.etcdEndpointList(true)
		if len(eps) == 0 {
			return EtcdObservation{}, errors.New("no etcd endpoints besides the target")
		}
		return s.src.Talos.Etcd(s.ctx, eps)
	})
}

func (s *snapshot) EtcdAlarms() ([]string, error) {
	return s.alarms.get(func() ([]string, error) {
		if s.src.Talos == nil {
			return nil, errors.New("no Talos reader configured")
		}
		return s.src.Talos.EtcdAlarms(s.ctx, s.t.etcdEndpointList(false))
	})
}

// Query runs and memoizes a Prometheus instant query.
func (s *snapshot) Query(q string) ([]Sample, error) {
	l, ok := s.prom[q]
	if !ok {
		l = &loaded[[]Sample]{}
		s.prom[q] = l
	}
	return l.get(func() ([]Sample, error) {
		if s.src.Prom == nil {
			return nil, errors.New("no Prometheus source configured")
		}
		return s.src.Prom.Query(s.ctx, q)
	})
}

// Scalar runs a query that must return exactly one sample.
func (s *snapshot) Scalar(q string) (float64, error) {
	samples, err := s.Query(q)
	if err != nil {
		return 0, err
	}
	if len(samples) != 1 {
		return 0, fmt.Errorf("query %q returned %d samples, want 1", q, len(samples))
	}
	return samples[0].Value, nil
}

// Fresh reports an error unless the newest scrape of metric is younger than
// cfg.MaxSampleAge. A metric with no samples is never fresh.
func (s *snapshot) Fresh(metric string) error {
	age, err := s.Scalar(fmt.Sprintf("min(time() - timestamp(%s))", metric))
	if err != nil {
		return fmt.Errorf("freshness of %s: %w", metric, err)
	}
	if limit := s.cfg.MaxSampleAge.Seconds(); age > limit {
		return fmt.Errorf("%s is %.0fs old (limit %.0fs)", metric, age, limit)
	}
	return nil
}

// List lists unstructured objects of gvk (Kind without the List suffix),
// optionally in one namespace. ok is false when the API is not served.
func (s *snapshot) List(gvk schema.GroupVersionKind, namespace string) (items []unstructured.Unstructured, served bool, err error) {
	key := gvk.String() + "|" + namespace
	l, ok := s.lists[key]
	if !ok {
		l = &loaded[[]unstructured.Unstructured]{}
		s.lists[key] = l
	}
	items, err = l.get(func() ([]unstructured.Unstructured, error) {
		var ul unstructured.UnstructuredList
		ul.SetGroupVersionKind(schema.GroupVersionKind{Group: gvk.Group, Version: gvk.Version, Kind: gvk.Kind + "List"})
		var opts []client.ListOption
		if namespace != "" {
			opts = append(opts, client.InNamespace(namespace))
		}
		if err := s.src.Kube.List(s.ctx, &ul, opts...); err != nil {
			return nil, err
		}
		return ul.Items, nil
	})
	if err != nil {
		if meta.IsNoMatchError(err) {
			return nil, false, nil
		}
		return nil, true, fmt.Errorf("list %s: %w", gvk.Kind, err)
	}
	return items, true, nil
}

func isPodReady(p *corev1.Pod) bool {
	if p.Status.Phase != corev1.PodRunning {
		return false
	}
	for _, c := range p.Status.Conditions {
		if c.Type == corev1.PodReady {
			return c.Status == corev1.ConditionTrue
		}
	}
	return false
}

func isNodeReady(n *corev1.Node) bool {
	for _, c := range n.Status.Conditions {
		if c.Type == corev1.NodeReady {
			return c.Status == corev1.ConditionTrue
		}
	}
	return false
}

func isTerminated(p *corev1.Pod) bool {
	return p.Status.Phase == corev1.PodSucceeded || p.Status.Phase == corev1.PodFailed
}

func isMirror(p *corev1.Pod) bool {
	_, ok := p.Annotations[corev1.MirrorPodAnnotationKey]
	return ok
}

func ownerOfKind(p *corev1.Pod, kind string) string {
	for _, o := range p.OwnerReferences {
		if o.Kind == kind && o.Controller != nil && *o.Controller {
			return o.Name
		}
	}
	return ""
}

// summarize formats at most five items and a count of the rest.
func summarize(items []string) string {
	slices.Sort(items)
	if len(items) <= 5 {
		return strings.Join(items, ", ")
	}
	return fmt.Sprintf("%s and %d more", strings.Join(items[:5], ", "), len(items)-5)
}
