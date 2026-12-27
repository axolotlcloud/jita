package maintenance

import (
	"context"
	"errors"
	"fmt"
	"math"
	"net"
	"slices"
	"strings"
	"time"

	appsv1 "k8s.io/api/apps/v1"
	certificatesv1 "k8s.io/api/certificates/v1"
	corev1 "k8s.io/api/core/v1"
	discoveryv1 "k8s.io/api/discovery/v1"
	policyv1 "k8s.io/api/policy/v1"
	storagev1 "k8s.io/api/storage/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"sigs.k8s.io/controller-runtime/pkg/client"

	"github.com/axolotlcloud/jita/pkg/cephstatus"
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
	// OSImages overrides Config.OSImages with up to two allowed Node
	// status.nodeInfo.osImage values. If neither is set, all nodes must
	// run the same OS image.
	OSImages []string
	// OwnCordonMarker, when non-empty, lets gateNodes tolerate the target Node
	// carrying this run's own cordon (Unschedulable with
	// MaintenanceCordonAnnotation equal to OwnCordonMarker). Any other node
	// being cordoned or marked, or the target carrying a different marker,
	// still fails.
	OwnCordonMarker string
}

func (t Target) etcdNames() []string {
	names := make([]string, 0, len(t.EtcdEndpoints))
	for n := range t.EtcdEndpoints {
		names = append(names, n)
	}
	slices.Sort(names)
	return names
}

func (t Target) etcdEndpointList() []string {
	eps := make([]string, 0, len(t.EtcdEndpoints))
	for _, n := range t.etcdNames() {
		eps = append(eps, t.EtcdEndpoints[n])
	}
	return eps
}

// etcdPlacement maps the approved etcd members to Kubernetes Nodes. The
// target is identified by Node UID, never by logical name, so a member whose
// name differs from the target's grant-endpoint name, or whose endpoint uses
// another address of the same Node, is still recognised as the target.
type etcdPlacement struct {
	// targetMember is the etcd member name on the target Node, or "" when
	// the target is verified not to be an etcd member.
	targetMember string
	// survivors maps every other member name to its endpoint.
	survivors map[string]string
}

func (p etcdPlacement) survivorNames() []string {
	names := make([]string, 0, len(p.survivors))
	for n := range p.survivors {
		names = append(names, n)
	}
	slices.Sort(names)
	return names
}

func (p etcdPlacement) survivorEndpoints() []string {
	eps := make([]string, 0, len(p.survivors))
	for _, n := range p.survivorNames() {
		eps = append(eps, p.survivors[n])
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
	ctx      context.Context
	cfg      Config
	src      Sources
	t        Target
	evalTime time.Time
	abortErr error
	// sourceErrs records every error a data source returned, for gate
	// message publication.
	sourceErrs *sourceErrors
	// validUntil is when the oldest input read so far exceeds its freshness
	// limit. Kubernetes and Talos reads count as observed at evalTime.
	validUntil time.Time

	nodes      loaded[[]corev1.Node]
	pods       loaded[[]corev1.Pod]
	pdbs       loaded[[]policyv1.PodDisruptionBudget]
	csrs       loaded[[]certificatesv1.CertificateSigningRequest]
	namespaces loaded[[]corev1.Namespace]
	vas        loaded[[]storagev1.VolumeAttachment]
	etcdAll    loaded[EtcdObservation]
	etcdSurv   loaded[EtcdObservation]
	placement  loaded[etcdPlacement]
	alarms     loaded[[]string]
	cephStatus loaded[*cephstatus.Status]
	prom       map[string]*loaded[[]Sample]
	lists      map[string]*loaded[[]unstructured.Unstructured]
	rsByNS     map[string]*loaded[[]appsv1.ReplicaSet]
	esByRef    map[ObjectRef]*loaded[[]discoveryv1.EndpointSlice]
}

// noteInput lowers the result's validity deadline to observedAt+maxAge.
func (s *snapshot) noteInput(observedAt time.Time, maxAge time.Duration) {
	if deadline := observedAt.Add(maxAge); deadline.Before(s.validUntil) {
		s.validUntil = deadline
	}
}

func newSnapshot(ctx context.Context, cfg Config, src Sources, t Target) *snapshot {
	s := newSnapshotState(ctx, cfg, src, t)
	s.validUntil = s.evalTime.Add(cfg.MaxSampleAge.Duration)
	return s
}

func newSnapshotState(ctx context.Context, cfg Config, src Sources, t Target) *snapshot {
	rec := &sourceErrors{}
	return &snapshot{
		ctx:        ctx,
		cfg:        cfg,
		src:        recordingSources(src, rec),
		sourceErrs: rec,
		t:          t,
		evalTime:   src.now(),
		prom:       map[string]*loaded[[]Sample]{},
		lists:      map[string]*loaded[[]unstructured.Unstructured]{},
		rsByNS:     map[string]*loaded[[]appsv1.ReplicaSet]{},
		esByRef:    map[ObjectRef]*loaded[[]discoveryv1.EndpointSlice]{},
	}
}

func (s *snapshot) recordErr(err error) error {
	if err != nil && (errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded)) {
		if s.abortErr == nil {
			s.abortErr = err
		}
	}
	if s.abortErr == nil && s.ctx.Err() != nil {
		s.abortErr = s.ctx.Err()
	}
	return err
}

func (s *snapshot) ctxErr() error {
	if s.abortErr != nil {
		return s.abortErr
	}
	if err := s.ctx.Err(); err != nil {
		s.abortErr = err
		return err
	}
	return nil
}

func (s *snapshot) Nodes() ([]corev1.Node, error) {
	return s.nodes.get(func() ([]corev1.Node, error) {
		if err := s.ctxErr(); err != nil {
			return nil, err
		}
		var l corev1.NodeList
		if err := s.src.Kube.List(s.ctx, &l); err != nil {
			return nil, s.recordErr(fmt.Errorf("list nodes: %w", err))
		}
		if len(l.Items) == 0 {
			return nil, errors.New("list nodes: 0 nodes returned")
		}
		return l.Items, nil
	})
}

// NodeByIP returns the unique Kubernetes Node whose InternalIP or ExternalIP
// equals ip.
func (s *snapshot) NodeByIP(ip string) (*corev1.Node, error) {
	nodes, err := s.Nodes()
	if err != nil {
		return nil, err
	}
	var match *corev1.Node
	for i := range nodes {
		for _, a := range nodes[i].Status.Addresses {
			if (a.Type == corev1.NodeInternalIP || a.Type == corev1.NodeExternalIP) && a.Address == ip {
				if match != nil && match.Name != nodes[i].Name {
					return nil, fmt.Errorf("nodes %q and %q both report address %s", match.Name, nodes[i].Name, ip)
				}
				match = &nodes[i]
			}
		}
	}
	if match == nil {
		return nil, fmt.Errorf("no Kubernetes node reports address %s", ip)
	}
	return match, nil
}

// TargetNode returns the Kubernetes Node whose InternalIP or ExternalIP equals
// the target's Talos endpoint address.
func (s *snapshot) TargetNode() (*corev1.Node, error) {
	n, err := s.NodeByIP(s.t.IP)
	if err != nil {
		return nil, fmt.Errorf("%w for %s", err, s.t.Name)
	}
	return n, nil
}

func (s *snapshot) Pods() ([]corev1.Pod, error) {
	return s.pods.get(func() ([]corev1.Pod, error) {
		if err := s.ctxErr(); err != nil {
			return nil, err
		}
		var l corev1.PodList
		if err := s.src.Kube.List(s.ctx, &l); err != nil {
			return nil, s.recordErr(fmt.Errorf("list pods: %w", err))
		}
		return l.Items, nil
	})
}

func (s *snapshot) PDBs() ([]policyv1.PodDisruptionBudget, error) {
	return s.pdbs.get(func() ([]policyv1.PodDisruptionBudget, error) {
		if err := s.ctxErr(); err != nil {
			return nil, err
		}
		var l policyv1.PodDisruptionBudgetList
		if err := s.src.Kube.List(s.ctx, &l); err != nil {
			return nil, s.recordErr(fmt.Errorf("list PodDisruptionBudgets: %w", err))
		}
		return l.Items, nil
	})
}

func (s *snapshot) CSRs() ([]certificatesv1.CertificateSigningRequest, error) {
	return s.csrs.get(func() ([]certificatesv1.CertificateSigningRequest, error) {
		if err := s.ctxErr(); err != nil {
			return nil, err
		}
		var l certificatesv1.CertificateSigningRequestList
		if err := s.src.Kube.List(s.ctx, &l); err != nil {
			return nil, s.recordErr(fmt.Errorf("list CertificateSigningRequests: %w", err))
		}
		return l.Items, nil
	})
}

func (s *snapshot) Namespaces() ([]corev1.Namespace, error) {
	return s.namespaces.get(func() ([]corev1.Namespace, error) {
		if err := s.ctxErr(); err != nil {
			return nil, err
		}
		var l corev1.NamespaceList
		if err := s.src.Kube.List(s.ctx, &l); err != nil {
			return nil, s.recordErr(fmt.Errorf("list namespaces: %w", err))
		}
		return l.Items, nil
	})
}

func (s *snapshot) VolumeAttachments() ([]storagev1.VolumeAttachment, error) {
	return s.vas.get(func() ([]storagev1.VolumeAttachment, error) {
		if err := s.ctxErr(); err != nil {
			return nil, err
		}
		var l storagev1.VolumeAttachmentList
		if err := s.src.Kube.List(s.ctx, &l); err != nil {
			return nil, s.recordErr(fmt.Errorf("list VolumeAttachments: %w", err))
		}
		return l.Items, nil
	})
}

func (s *snapshot) ReplicaSets(namespace string) ([]appsv1.ReplicaSet, error) {
	l, ok := s.rsByNS[namespace]
	if !ok {
		l = &loaded[[]appsv1.ReplicaSet]{}
		s.rsByNS[namespace] = l
	}
	return l.get(func() ([]appsv1.ReplicaSet, error) {
		if err := s.ctxErr(); err != nil {
			return nil, err
		}
		var rsl appsv1.ReplicaSetList
		if err := s.src.Kube.List(s.ctx, &rsl, client.InNamespace(namespace)); err != nil {
			return nil, s.recordErr(fmt.Errorf("list ReplicaSets in %s: %w", namespace, err))
		}
		return rsl.Items, nil
	})
}

func (s *snapshot) EndpointSlices(ref ObjectRef) ([]discoveryv1.EndpointSlice, error) {
	l, ok := s.esByRef[ref]
	if !ok {
		l = &loaded[[]discoveryv1.EndpointSlice]{}
		s.esByRef[ref] = l
	}
	return l.get(func() ([]discoveryv1.EndpointSlice, error) {
		if err := s.ctxErr(); err != nil {
			return nil, err
		}
		var esl discoveryv1.EndpointSliceList
		if err := s.src.Kube.List(s.ctx, &esl, client.InNamespace(ref.Namespace),
			client.MatchingLabels{discoveryv1.LabelServiceName: ref.Name}); err != nil {
			return nil, s.recordErr(fmt.Errorf("list EndpointSlices for %s: %w", ref, err))
		}
		return esl.Items, nil
	})
}

type endpointSummary struct {
	// VerifiedOffTarget and VerifiedOnTarget count unique backend Pods (by
	// UID) whose placement and address were verified.
	VerifiedOffTarget   int
	VerifiedOnTarget    int
	UnprovablePlacement int
	UnprovableReasons   []string
}

// VerifiedTotal is the number of unique verified backends.
func (e endpointSummary) VerifiedTotal() int { return e.VerifiedOffTarget + e.VerifiedOnTarget }

// survivorNode reports whether nodeName is a live, Ready, non-target Node.
// reason explains why not.
func (s *snapshot) survivorNode(nodeName string, target *corev1.Node) (ok bool, reason string, err error) {
	nodes, err := s.Nodes()
	if err != nil {
		return false, "", err
	}
	if nodeName == target.Name {
		return false, "on the target node", nil
	}
	for i := range nodes {
		n := &nodes[i]
		if n.Name != nodeName {
			continue
		}
		switch {
		case !n.DeletionTimestamp.IsZero():
			return false, fmt.Sprintf("node %s is being deleted", nodeName), nil
		case !isNodeReady(n):
			return false, fmt.Sprintf("node %s is not Ready", nodeName), nil
		}
		for _, a := range n.Status.Addresses {
			if (a.Type == corev1.NodeInternalIP || a.Type == corev1.NodeExternalIP) && a.Address == s.t.IP {
				return false, fmt.Sprintf("node %s reports the target address %s", nodeName, s.t.IP), nil
			}
		}
		return true, "", nil
	}
	return false, fmt.Sprintf("node %s does not exist", nodeName), nil
}

// ownedByService reports whether the slice's controller owner is svc, by
// name and UID, as the EndpointSlice controller sets it.
func ownedByService(owners []metav1.OwnerReference, svc *corev1.Service) bool {
	for _, o := range owners {
		if o.Kind == "Service" && o.APIVersion == "v1" && o.Name == svc.Name && o.UID == svc.UID &&
			o.Controller != nil && *o.Controller {
			return true
		}
	}
	return false
}

func podHasIP(p *corev1.Pod, addr string) bool {
	if p.Status.PodIP == addr {
		return true
	}
	for _, ip := range p.Status.PodIPs {
		if ip.IP == addr {
			return true
		}
	}
	return false
}

// AnalyzeEndpoints classifies every Ready, non-terminating endpoint of ref.
// An endpoint counts as a verified backend only when it targets a live,
// Ready Pod by exact UID, every endpoint address is that Pod's IP, any
// endpoint nodeName agrees with the Pod, and the Pod's node is either the
// target or a live Ready survivor. Backends are counted once per Pod UID.
// Anything else is unprovable, so gates report Unknown rather than pass.
func (s *snapshot) AnalyzeEndpoints(ref ObjectRef) (endpointSummary, error) {
	target, err := s.TargetNode()
	if err != nil {
		return endpointSummary{}, err
	}
	slicesList, err := s.EndpointSlices(ref)
	if err != nil {
		return endpointSummary{}, err
	}
	pods, err := s.Pods()
	if err != nil {
		return endpointSummary{}, err
	}
	podByKey := make(map[ObjectRef]*corev1.Pod, len(pods))
	for i := range pods {
		p := &pods[i]
		podByKey[ObjectRef{Namespace: p.Namespace, Name: p.Name}] = p
	}

	var sum endpointSummary
	onTarget := map[string]bool{}
	offTarget := map[string]bool{}
	unprovable := func(reason string) {
		sum.UnprovablePlacement++
		sum.UnprovableReasons = append(sum.UnprovableReasons, reason)
	}
	var svc corev1.Service
	if err := s.src.Kube.Get(s.ctx, client.ObjectKey{Namespace: ref.Namespace, Name: ref.Name}, &svc); err != nil {
		if apierrors.IsNotFound(err) {
			unprovable(fmt.Sprintf("Service %s does not exist", ref))
			return sum, nil
		}
		return endpointSummary{}, s.recordErr(fmt.Errorf("get Service %s: %w", ref, err))
	}
	for _, sl := range slicesList {
		if !ownedByService(sl.OwnerReferences, &svc) {
			for range sl.Endpoints {
				unprovable(fmt.Sprintf("EndpointSlice %s/%s is not owned by Service %s (UID %s)", sl.Namespace, sl.Name, ref, svc.UID))
			}
			continue
		}
		for _, ep := range sl.Endpoints {
			// A nil ready condition means ready (discovery.k8s.io/v1 API docs).
			if ep.Conditions.Ready != nil && !*ep.Conditions.Ready {
				continue
			}
			if ep.Conditions.Terminating != nil && *ep.Conditions.Terminating {
				continue
			}
			if ep.TargetRef == nil || ep.TargetRef.Kind != "Pod" {
				unprovable(fmt.Sprintf("endpoint %v has no Pod targetRef", ep.Addresses))
				continue
			}
			ns := ep.TargetRef.Namespace
			if ns == "" {
				ns = ref.Namespace
			}
			podRef := ObjectRef{Namespace: ns, Name: ep.TargetRef.Name}
			if ns != ref.Namespace {
				unprovable(fmt.Sprintf("endpoint targetRef %s is outside the Service namespace %s", podRef, ref.Namespace))
				continue
			}
			if ep.TargetRef.UID == "" {
				unprovable(fmt.Sprintf("endpoint targetRef %s has no UID", podRef))
				continue
			}
			pod, found := podByKey[podRef]
			switch {
			case !found:
				unprovable(fmt.Sprintf("endpoint target Pod %s not found", podRef))
				continue
			case pod.UID != ep.TargetRef.UID:
				unprovable(fmt.Sprintf("endpoint target Pod %s was replaced (UID %s, endpoint %s)", podRef, pod.UID, ep.TargetRef.UID))
				continue
			case !pod.DeletionTimestamp.IsZero() || isTerminated(pod) || !isPodReady(pod):
				// Stale entry for a terminating or unready Pod: not a backend.
				continue
			case pod.Spec.NodeName == "":
				unprovable(fmt.Sprintf("endpoint target Pod %s has no node", podRef))
				continue
			}
			if len(ep.Addresses) == 0 {
				unprovable(fmt.Sprintf("endpoint for Pod %s has no address", podRef))
				continue
			}
			addrOK := true
			for _, a := range ep.Addresses {
				if !podHasIP(pod, a) {
					unprovable(fmt.Sprintf("endpoint address %s is not an IP of Pod %s", a, podRef))
					addrOK = false
					break
				}
			}
			if !addrOK {
				continue
			}
			if ep.NodeName != nil && strings.TrimSpace(*ep.NodeName) != "" && strings.TrimSpace(*ep.NodeName) != pod.Spec.NodeName {
				unprovable(fmt.Sprintf("endpoint nodeName %q disagrees with Pod %s on %q", *ep.NodeName, podRef, pod.Spec.NodeName))
				continue
			}
			uid := string(pod.UID)
			if pod.Spec.NodeName == target.Name {
				onTarget[uid] = true
				continue
			}
			ok, reason, err := s.survivorNode(pod.Spec.NodeName, target)
			if err != nil {
				return endpointSummary{}, err
			}
			if !ok {
				unprovable(fmt.Sprintf("Pod %s: %s", podRef, reason))
				continue
			}
			offTarget[uid] = true
		}
	}
	sum.VerifiedOnTarget = len(onTarget)
	sum.VerifiedOffTarget = len(offTarget)
	return sum, nil
}

func (s *snapshot) EtcdAll() (EtcdObservation, error) {
	return s.etcdAll.get(func() (EtcdObservation, error) {
		if err := s.ctxErr(); err != nil {
			return EtcdObservation{}, err
		}
		if s.src.Talos == nil {
			return EtcdObservation{}, errors.New("no Talos reader configured")
		}
		obs, err := s.src.Talos.Etcd(s.ctx, s.t.etcdEndpointList())
		return obs, s.recordErr(err)
	})
}

func (s *snapshot) EtcdSurvivors() (EtcdObservation, error) {
	return s.etcdSurv.get(func() (EtcdObservation, error) {
		if err := s.ctxErr(); err != nil {
			return EtcdObservation{}, err
		}
		if s.src.Talos == nil {
			return EtcdObservation{}, errors.New("no Talos reader configured")
		}
		placement, err := s.EtcdPlacement()
		if err != nil {
			return EtcdObservation{}, err
		}
		eps := placement.survivorEndpoints()
		if len(eps) == 0 {
			return EtcdObservation{}, errors.New("no etcd endpoints besides the target")
		}
		obs, err := s.src.Talos.Etcd(s.ctx, eps)
		return obs, s.recordErr(err)
	})
}

// EtcdPlacement resolves every approved etcd member endpoint and the target
// to Kubernetes Nodes by address. It fails closed when an address matches no
// Node or several, or when two members resolve to the same Node.
func (s *snapshot) EtcdPlacement() (etcdPlacement, error) {
	return s.placement.get(func() (etcdPlacement, error) {
		target, err := s.TargetNode()
		if err != nil {
			return etcdPlacement{}, err
		}
		p := etcdPlacement{survivors: map[string]string{}}
		byUID := map[string]string{}
		for _, name := range s.t.etcdNames() {
			ep := s.t.EtcdEndpoints[name]
			n, err := s.NodeByIP(endpointHost(ep))
			if err != nil {
				return etcdPlacement{}, fmt.Errorf("etcd member %s (%s): %w", name, ep, err)
			}
			if prev, dup := byUID[string(n.UID)]; dup {
				return etcdPlacement{}, fmt.Errorf("etcd members %s and %s both resolve to node %s", prev, name, n.Name)
			}
			byUID[string(n.UID)] = name
			if n.UID == target.UID {
				p.targetMember = name
				continue
			}
			p.survivors[name] = ep
		}
		return p, nil
	})
}

func (s *snapshot) EtcdAlarms() ([]string, error) {
	return s.alarms.get(func() ([]string, error) {
		if err := s.ctxErr(); err != nil {
			return nil, err
		}
		if s.src.Talos == nil {
			return nil, errors.New("no Talos reader configured")
		}
		alarms, err := s.src.Talos.EtcdAlarms(s.ctx, s.t.etcdEndpointList())
		return alarms, s.recordErr(err)
	})
}

// CephStatus fetches and memoizes one verified status snapshot from
// jita-ceph-actuator for this evaluation.
func (s *snapshot) CephStatus() (*cephstatus.Status, error) {
	return s.cephStatus.get(func() (*cephstatus.Status, error) {
		if err := s.ctxErr(); err != nil {
			return nil, err
		}
		if s.src.CephStatus == nil {
			return nil, errors.New("no Ceph status actuator configured")
		}
		st, err := s.src.CephStatus.Fetch(s.ctx)
		return st, s.recordErr(err)
	})
}

// Query runs and memoizes a Prometheus instant query evaluated at s.evalTime.
func (s *snapshot) Query(q string) ([]Sample, error) {
	l, ok := s.prom[q]
	if !ok {
		l = &loaded[[]Sample]{}
		s.prom[q] = l
	}
	return l.get(func() ([]Sample, error) {
		if err := s.ctxErr(); err != nil {
			return nil, err
		}
		if s.src.Prom == nil {
			return nil, errors.New("no Prometheus source configured")
		}
		samples, err := s.src.Prom.Query(s.ctx, q, s.evalTime)
		return samples, s.recordErr(err)
	})
}

// FreshVector evaluates expr and timestamp(expr) at s.evalTime, verifies a
// 1-to-1 full-label-identity match with no duplicates, rejects NaN/Inf and
// future or stale timestamps, and returns the verified samples.
func (s *snapshot) FreshVector(expr string, allowEmpty bool) ([]Sample, error) {
	vals, err := s.Query(expr)
	if err != nil {
		return nil, err
	}
	tsSamples, err := s.Query(fmt.Sprintf("timestamp(%s)", expr))
	if err != nil {
		return nil, fmt.Errorf("freshness of %s: %w", expr, err)
	}
	if len(vals) == 0 && len(tsSamples) == 0 {
		if !allowEmpty {
			return nil, fmt.Errorf("%s returned no samples", expr)
		}
		return nil, nil
	}
	if len(vals) != len(tsSamples) {
		return nil, fmt.Errorf("%s returned %d value samples but %d timestamp samples", expr, len(vals), len(tsSamples))
	}

	tsByID := make(map[string]float64, len(tsSamples))
	for _, ts := range tsSamples {
		if math.IsNaN(ts.Value) || math.IsInf(ts.Value, 0) {
			return nil, fmt.Errorf("%s has non-finite timestamp", expr)
		}
		id := seriesIdentity(ts.Labels)
		if _, dup := tsByID[id]; dup {
			return nil, fmt.Errorf("%s has duplicate timestamp series identity %s", expr, id)
		}
		tsByID[id] = ts.Value
	}

	evalUnix := float64(s.evalTime.UnixNano()) / 1e9
	maxAge := s.cfg.MaxSampleAge.Seconds()
	seen := make(map[string]struct{}, len(vals))
	for _, v := range vals {
		if math.IsNaN(v.Value) || math.IsInf(v.Value, 0) {
			return nil, fmt.Errorf("%s has non-finite sample value", expr)
		}
		id := seriesIdentity(v.Labels)
		if _, dup := seen[id]; dup {
			return nil, fmt.Errorf("%s has duplicate series identity %s", expr, id)
		}
		seen[id] = struct{}{}
		tsVal, ok := tsByID[id]
		if !ok {
			return nil, fmt.Errorf("%s value series %s is missing matching timestamp sample", expr, id)
		}
		age := evalUnix - tsVal
		s.noteInput(time.Unix(0, int64(tsVal*1e9)).UTC(), s.cfg.MaxSampleAge.Duration)
		if age < 0 {
			return nil, fmt.Errorf("%s has future sample timestamp (%.1fs ahead of evaluation time)", expr, -age)
		}
		if age > maxAge {
			return nil, fmt.Errorf("%s sample %s is %.0fs old (limit %.0fs)", expr, id, age, maxAge)
		}
	}
	return vals, nil
}

// FreshSingle evaluates expr with FreshVector and requires exactly one sample.
func (s *snapshot) FreshSingle(expr string) (Sample, error) {
	samples, err := s.FreshVector(expr, false)
	if err != nil {
		return Sample{}, err
	}
	if len(samples) != 1 {
		return Sample{}, fmt.Errorf("%s returned %d samples, want 1", expr, len(samples))
	}
	return samples[0], nil
}

// seriesIdentity builds a canonical key from every label except __name__.
func seriesIdentity(labels map[string]string) string {
	if len(labels) == 0 {
		return "{}"
	}
	keys := make([]string, 0, len(labels))
	for k := range labels {
		if k == "__name__" {
			continue
		}
		keys = append(keys, k)
	}
	slices.Sort(keys)
	parts := make([]string, 0, len(keys))
	for _, k := range keys {
		parts = append(parts, fmt.Sprintf("%q=%q", k, labels[k]))
	}
	return "{" + strings.Join(parts, ",") + "}"
}

// sourceIdentity extracts scrape-source labels used to verify companion
// singleton series originate from the same exporter/target.
func sourceIdentity(labels map[string]string) string {
	sourceKeys := []string{"cluster", "endpoint", "instance", "job", "namespace", "pod", "service"}
	var parts []string
	for _, k := range sourceKeys {
		if v, ok := labels[k]; ok {
			parts = append(parts, fmt.Sprintf("%q=%q", k, v))
		}
	}
	return "{" + strings.Join(parts, ",") + "}"
}

// List lists unstructured objects of gvk (Kind without the List suffix),
// optionally in one namespace. served is false when the API is not served.
func (s *snapshot) List(gvk schema.GroupVersionKind, namespace string) (items []unstructured.Unstructured, served bool, err error) {
	key := gvk.String() + "|" + namespace
	l, ok := s.lists[key]
	if !ok {
		l = &loaded[[]unstructured.Unstructured]{}
		s.lists[key] = l
	}
	items, err = l.get(func() ([]unstructured.Unstructured, error) {
		if err := s.ctxErr(); err != nil {
			return nil, err
		}
		var ul unstructured.UnstructuredList
		ul.SetGroupVersionKind(schema.GroupVersionKind{Group: gvk.Group, Version: gvk.Version, Kind: gvk.Kind + "List"})
		var opts []client.ListOption
		if namespace != "" {
			opts = append(opts, client.InNamespace(namespace))
		}
		if err := s.src.Kube.List(s.ctx, &ul, opts...); err != nil {
			return nil, s.recordErr(err)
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

func endpointHost(ep string) string {
	host, _, err := net.SplitHostPort(ep)
	if err == nil {
		return host
	}
	return strings.Trim(ep, "[]")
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
