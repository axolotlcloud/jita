// Package maintenance evaluates read-only node maintenance predicates for a
// single Talos node: whether it is safe to start disrupting it, whether the
// surviving nodes carry the cluster while it is down, whether it can take
// workloads again, and whether the cluster has fully recovered.
//
// Everything in this package observes. It never writes to Kubernetes, never
// execs into a Pod, and only uses read-only Talos RPCs through the caller's
// os:reader client.
package maintenance

import (
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/util/validation"
)

var promLabelNameRe = regexp.MustCompile(`^[a-zA-Z_][a-zA-Z0-9_]*$`)

// Defaults applied by Config.Validate.
const (
	DefaultPrometheusNamespace = "monitoring"
	DefaultPrometheusService   = "http:prometheus-k8s:web"
	DefaultNodeLabel           = "instance"
	DefaultMaxSampleAge        = 60 * time.Second
	DefaultCephNamespace       = "rook-ceph"
	DefaultCephCluster         = "rook-ceph"
	DefaultCephStatusMaxAge    = 2 * time.Minute
	// MaxSampleAgeLimit and CephStatusMaxAgeLimit are the design's upper
	// bounds; a grant cannot relax them.
	MaxSampleAgeLimit       = 60 * time.Second
	CephStatusMaxAgeLimit   = 2 * time.Minute
	DefaultPoolSize         = 3
	DefaultMaxBackupAge     = 26 * time.Hour
	DefaultArgoCDNamespace  = "argocd"
	DefaultMeshNamespace    = "istio-system"
	DefaultCNIDaemonSet     = "istio-cni-node"
	DefaultZtunnelDaemonSet = "ztunnel"

	maxListEntries = 64
)

// Config is the admin-owned `config.maintenance` block of a Talos controller
// grant. Every field is bound into the approved plan digest; the requester
// cannot change any of it. A nil sub-block disables the gates that need it.
type Config struct {
	// Prometheus is reached through the Kubernetes API server's service proxy
	// (GET services/proxy), so no network path from the provider Pod to
	// Prometheus is needed. Required by the Ceph and memory gates.
	Prometheus *PrometheusSource `json:"prometheus,omitempty"`
	// MaxSampleAge bounds how old a Prometheus sample may be before the gate
	// that reads it reports Unknown. Defaults to 60s, at most 60s.
	MaxSampleAge *metav1.Duration `json:"maxSampleAge,omitempty"`
	// MinMemAvailableGiB requires node_memory_MemAvailable_bytes on every
	// non-target node to be at least this many GiB. 0 disables the gate.
	MinMemAvailableGiB int `json:"minMemAvailableGiB,omitempty"`
	// OSImages lists up to two allowed Node status.nodeInfo.osImage values.
	// It is used only when the caller does not supply Target.OSImages.
	OSImages []string `json:"osImages,omitempty"`

	Ceph   *CephConfig   `json:"ceph,omitempty"`
	CNPG   *CNPGConfig   `json:"cnpg,omitempty"`
	ArgoCD *ArgoCDConfig `json:"argocd,omitempty"`
	Mesh   *MeshConfig   `json:"mesh,omitempty"`
	BGP    *BGPConfig    `json:"bgp,omitempty"`

	// Workloads must be fully Ready before and after maintenance and keep at
	// least MinAvailableDuringWindow Ready replicas while the node is down.
	Workloads []Workload `json:"workloads,omitempty"`
	// Webhooks are Services backing fail-closed admission webhooks. Each must
	// have a ready endpoint before, during, and after maintenance.
	Webhooks []ObjectRef `json:"webhooks,omitempty"`
	// NodeAgents are DaemonSets whose Pod on the target node must be Ready
	// before the node can be uncordoned (for example the CNI agent).
	NodeAgents []ObjectRef `json:"nodeAgents,omitempty"`
	// LiveMigrateVMIs are VirtualMachineInstances that must end Running,
	// Ready, AgentConnected and LiveMigratable.
	LiveMigrateVMIs []ObjectRef `json:"liveMigrateVMIs,omitempty"`
}

// PrometheusSource names the Prometheus Service reached through the API
// server's service proxy.
type PrometheusSource struct {
	Namespace string `json:"namespace,omitempty"`
	// Service is the proxy name, for example "http:prometheus-k8s:web".
	Service string `json:"service,omitempty"`
	// NodeLabel is the label carrying the Kubernetes node name on
	// node-exporter series. Defaults to "instance".
	NodeLabel string `json:"nodeLabel,omitempty"`
}

// CephConfig describes the expected Rook Ceph topology. OSD and mon identities
// are checked individually, not only as counts.
type CephConfig struct {
	Namespace string `json:"namespace,omitempty"`
	Cluster   string `json:"cluster,omitempty"`
	// OSDs maps each host (Kubernetes node name) to the OSD IDs it carries.
	OSDs map[string][]int `json:"osds"`
	// Mons maps each mon name (for example "a") to its host.
	Mons map[string]string `json:"mons"`
	// PoolSize is the replica count every Rook pool must use with a host
	// failure domain. Defaults to 3.
	PoolSize int `json:"poolSize,omitempty"`
	// MaxUsedPercent optionally bounds raw used capacity. 0 disables it.
	MaxUsedPercent int `json:"maxUsedPercent,omitempty"`
	// StatusMaxAge bounds the age of CephCluster status.ceph.lastChecked.
	// Defaults to 2m, at most 2m.
	StatusMaxAge *metav1.Duration `json:"statusMaxAge,omitempty"`
	// Pools lists every Ceph pool by name. ceph_pool_metadata must list
	// exactly these pools, and every PG vector must cover each of them.
	Pools []string `json:"pools"`
	// MetricSelector adds exact-match PromQL label matchers (in addition to
	// namespace="<ceph.namespace>") to every Ceph Prometheus query so telemetry
	// is bound to one explicitly configured cluster/exporter identity. It is
	// required: without it a replacement exporter in the same namespace could
	// silently stand in for the configured cluster.
	MetricSelector map[string]string `json:"metricSelector"`
	// PassFlags are the cluster-wide OSD flags the runbook holds for a whole
	// maintenance pass, for example [noout]. When set, PreDisruption and
	// Window require exactly these flags, and every predicate accepts the
	// OSDMAP_FLAGS health warning they raise. Empty keeps the per-host noout
	// behavior: any cluster flag fails.
	PassFlags []string `json:"passFlags,omitempty"`
}

// passFlagAllowlist are the cluster flags ceph.passFlags may name. Each has a
// ceph_osd_flag_* gauge, and none stops client I/O, recovery, or failure
// detection.
var passFlagAllowlist = []string{"nodeep-scrub", "noout", "norebalance", "noscrub"}

// CNPGConfig enables the CloudNativePG gates for every Cluster in the cluster.
type CNPGConfig struct {
	// MaxBackupAge bounds status.lastSuccessfulBackup. Defaults to 26h.
	MaxBackupAge *metav1.Duration `json:"maxBackupAge,omitempty"`
}

// ArgoCDConfig enables the Argo CD Application gates.
type ArgoCDConfig struct {
	Namespace string `json:"namespace,omitempty"`
}

// MeshConfig enables the Istio ambient mesh gates.
type MeshConfig struct {
	Namespace        string `json:"namespace,omitempty"`
	CNIDaemonSet     string `json:"cniDaemonSet,omitempty"`
	ZtunnelDaemonSet string `json:"ztunnelDaemonSet,omitempty"`
}

// BGPConfig enables the Cilium BGP gates.
type BGPConfig struct {
	// Peers are the BGP sessions every node must report, exactly once each,
	// in CiliumBGPNodeConfig status. A node reporting any other peer fails.
	Peers []BGPPeer `json:"peers"`
	// AdvertisedRoutesPerNode is the exact total of advertised routes each
	// node must report across the expected peers and families. It is checked
	// only when every expected family reports an advertised count.
	AdvertisedRoutesPerNode int `json:"advertisedRoutesPerNode"`
}

// BGPPeer identifies one expected BGP session.
type BGPPeer struct {
	// Instance is the bgpInstances[].name the peer belongs to.
	Instance    string `json:"instance"`
	Name        string `json:"name"`
	PeerAddress string `json:"peerAddress"`
	PeerASN     int64  `json:"peerASN"`
	// Families are the address families the peer must report in routeCount.
	Families []BGPFamily `json:"families"`
}

// BGPFamily is an AFI/SAFI pair, for example ipv4/unicast.
type BGPFamily struct {
	AFI  string `json:"afi"`
	SAFI string `json:"safi"`
}

// WorkloadKind is the kind of a Workload.
type WorkloadKind string

const (
	WorkloadDeployment  WorkloadKind = "Deployment"
	WorkloadStatefulSet WorkloadKind = "StatefulSet"
	WorkloadDaemonSet   WorkloadKind = "DaemonSet"
)

// Workload names a controller whose readiness is gated.
type Workload struct {
	Namespace string       `json:"namespace"`
	Kind      WorkloadKind `json:"kind"`
	Name      string       `json:"name"`
	// MinAvailableDuringWindow is the number of Ready replicas required while
	// the target node is down. Must be at least 1 for Deployments and
	// StatefulSets. Ignored for DaemonSets (all but the target's Pod).
	MinAvailableDuringWindow int32 `json:"minAvailableDuringWindow,omitempty"`
	// Advisory reports this workload without blocking any predicate.
	Advisory bool `json:"advisory,omitempty"`
}

// ObjectRef names a namespaced object.
type ObjectRef struct {
	Namespace string `json:"namespace"`
	Name      string `json:"name"`
}

func (r ObjectRef) String() string { return r.Namespace + "/" + r.Name }

// Validate checks c and fills in defaults. It is called while parsing the
// grant, so the digest always covers the effective values.
func (c *Config) Validate() error {
	if c.Prometheus != nil {
		if c.Prometheus.Namespace == "" {
			c.Prometheus.Namespace = DefaultPrometheusNamespace
		}
		if c.Prometheus.Service == "" {
			c.Prometheus.Service = DefaultPrometheusService
		}
		if c.Prometheus.NodeLabel == "" {
			c.Prometheus.NodeLabel = DefaultNodeLabel
		}
		if err := validateNamespace("prometheus.namespace", c.Prometheus.Namespace); err != nil {
			return err
		}
		if !validProxyName(c.Prometheus.Service) {
			return fmt.Errorf("prometheus.service %q must be [scheme:]name[:port] with DNS-label parts", c.Prometheus.Service)
		}
		if !promLabelNameRe.MatchString(c.Prometheus.NodeLabel) {
			return fmt.Errorf("prometheus.nodeLabel %q is not a valid Prometheus label name", c.Prometheus.NodeLabel)
		}
	}
	if c.MaxSampleAge == nil {
		c.MaxSampleAge = &metav1.Duration{Duration: DefaultMaxSampleAge}
	}
	if c.MaxSampleAge.Duration <= 0 || c.MaxSampleAge.Duration > MaxSampleAgeLimit {
		return errors.New("maxSampleAge must be positive and at most 60s")
	}
	if c.MinMemAvailableGiB < 0 {
		return errors.New("minMemAvailableGiB must not be negative")
	}
	if c.MinMemAvailableGiB > 0 && c.Prometheus == nil {
		return errors.New("minMemAvailableGiB requires prometheus")
	}
	if err := validateOSImages(c.OSImages); err != nil {
		return fmt.Errorf("osImages: %w", err)
	}
	if len(c.OSImages) > 1 {
		c.OSImages = slices.Clone(c.OSImages)
		slices.Sort(c.OSImages)
	}
	if c.Ceph != nil {
		if err := c.Ceph.validate(c.Prometheus != nil); err != nil {
			return err
		}
	}
	if c.CNPG != nil {
		if c.CNPG.MaxBackupAge == nil {
			c.CNPG.MaxBackupAge = &metav1.Duration{Duration: DefaultMaxBackupAge}
		}
		if c.CNPG.MaxBackupAge.Duration <= 0 {
			return errors.New("cnpg.maxBackupAge must be positive")
		}
	}
	if c.ArgoCD != nil {
		if c.ArgoCD.Namespace == "" {
			c.ArgoCD.Namespace = DefaultArgoCDNamespace
		}
		if err := validateNamespace("argocd.namespace", c.ArgoCD.Namespace); err != nil {
			return err
		}
	}
	if c.Mesh != nil {
		if c.Mesh.Namespace == "" {
			c.Mesh.Namespace = DefaultMeshNamespace
		}
		if c.Mesh.CNIDaemonSet == "" {
			c.Mesh.CNIDaemonSet = DefaultCNIDaemonSet
		}
		if c.Mesh.ZtunnelDaemonSet == "" {
			c.Mesh.ZtunnelDaemonSet = DefaultZtunnelDaemonSet
		}
		if err := validateNamespace("mesh.namespace", c.Mesh.Namespace); err != nil {
			return err
		}
		for _, n := range []string{c.Mesh.CNIDaemonSet, c.Mesh.ZtunnelDaemonSet} {
			if len(validation.IsDNS1123Subdomain(n)) > 0 {
				return fmt.Errorf("mesh DaemonSet name %q is invalid", n)
			}
		}
	}
	if c.BGP != nil {
		if err := c.BGP.validate(); err != nil {
			return err
		}
	}
	if len(c.Workloads) > maxListEntries || len(c.Webhooks) > maxListEntries || len(c.NodeAgents) > maxListEntries ||
		len(c.LiveMigrateVMIs) > maxListEntries {
		return fmt.Errorf("maintenance lists are limited to %d entries each", maxListEntries)
	}
	for i, w := range c.Workloads {
		if err := validateRef(fmt.Sprintf("workloads[%d]", i), ObjectRef{Namespace: w.Namespace, Name: w.Name}); err != nil {
			return err
		}
		switch w.Kind {
		case WorkloadDeployment, WorkloadStatefulSet:
			if w.MinAvailableDuringWindow < 1 {
				return fmt.Errorf("workloads[%d] (%s/%s) needs minAvailableDuringWindow >= 1", i, w.Namespace, w.Name)
			}
		case WorkloadDaemonSet:
			if w.MinAvailableDuringWindow != 0 {
				return fmt.Errorf("workloads[%d] is a DaemonSet and must not set minAvailableDuringWindow", i)
			}
		default:
			return fmt.Errorf("workloads[%d] kind %q must be Deployment, StatefulSet, or DaemonSet", i, w.Kind)
		}
	}
	for field, refs := range map[string][]ObjectRef{"webhooks": c.Webhooks, "nodeAgents": c.NodeAgents, "liveMigrateVMIs": c.LiveMigrateVMIs} {
		for i, r := range refs {
			if err := validateRef(fmt.Sprintf("%s[%d]", field, i), r); err != nil {
				return err
			}
		}
	}
	return nil
}

func validateOSImages(images []string) error {
	if len(images) > 2 || (len(images) == 2 && images[0] == images[1]) || slices.ContainsFunc(images, func(image string) bool {
		return image == "" || strings.TrimSpace(image) != image
	}) {
		return fmt.Errorf("%q must contain one or two distinct non-empty values without surrounding whitespace", images)
	}
	return nil
}

func (c *CephConfig) validate(hasPrometheus bool) error {
	if !hasPrometheus {
		return errors.New("ceph requires prometheus")
	}
	if c.Namespace == "" {
		c.Namespace = DefaultCephNamespace
	}
	if c.Cluster == "" {
		c.Cluster = DefaultCephCluster
	}
	if c.PoolSize == 0 {
		c.PoolSize = DefaultPoolSize
	}
	if c.StatusMaxAge == nil {
		c.StatusMaxAge = &metav1.Duration{Duration: DefaultCephStatusMaxAge}
	}
	if err := validateNamespace("ceph.namespace", c.Namespace); err != nil {
		return err
	}
	if len(validation.IsDNS1123Subdomain(c.Cluster)) > 0 {
		return fmt.Errorf("ceph.cluster %q is invalid", c.Cluster)
	}
	if c.PoolSize < 2 || c.PoolSize > 10 {
		return errors.New("ceph.poolSize must be between 2 and 10")
	}
	if c.MaxUsedPercent < 0 || c.MaxUsedPercent > 100 {
		return errors.New("ceph.maxUsedPercent must be between 0 and 100")
	}
	if c.StatusMaxAge.Duration <= 0 || c.StatusMaxAge.Duration > CephStatusMaxAgeLimit {
		return errors.New("ceph.statusMaxAge must be positive and at most 2m")
	}
	if len(c.OSDs) == 0 {
		return errors.New("ceph.osds must list the OSD IDs of every host")
	}
	seen := map[int]string{}
	for host, ids := range c.OSDs {
		if len(validation.IsDNS1123Subdomain(host)) > 0 || len(ids) == 0 {
			return fmt.Errorf("ceph.osds host %q must be a node name with at least one OSD ID", host)
		}
		for _, id := range ids {
			if id < 0 {
				return fmt.Errorf("ceph.osds host %q has negative OSD ID %d", host, id)
			}
			if other, dup := seen[id]; dup {
				return fmt.Errorf("ceph OSD %d is listed on both %q and %q", id, other, host)
			}
			seen[id] = host
		}
		sorted := slices.Clone(ids)
		slices.Sort(sorted)
		c.OSDs[host] = sorted
	}
	if len(c.Mons) == 0 {
		return errors.New("ceph.mons must map every mon name to its host")
	}
	for mon, host := range c.Mons {
		if len(validation.IsDNS1123Label(mon)) > 0 || len(validation.IsDNS1123Subdomain(host)) > 0 {
			return fmt.Errorf("ceph.mons entry %q -> %q is invalid", mon, host)
		}
	}
	if len(c.Pools) == 0 || len(c.Pools) > maxListEntries {
		return fmt.Errorf("ceph.pools must list between 1 and %d pool names", maxListEntries)
	}
	seenPools := map[string]bool{}
	for _, name := range c.Pools {
		if strings.TrimSpace(name) == "" || name != strings.TrimSpace(name) || len(name) > 253 || seenPools[name] {
			return fmt.Errorf("ceph.pools has an empty, padded, too long, or repeated name %q", name)
		}
		seenPools[name] = true
	}
	if len(c.PassFlags) > len(passFlagAllowlist) {
		return fmt.Errorf("ceph.passFlags lists more than %d flags", len(passFlagAllowlist))
	}
	for i, f := range c.PassFlags {
		if !slices.Contains(passFlagAllowlist, f) || slices.Contains(c.PassFlags[:i], f) {
			return fmt.Errorf("ceph.passFlags has an unsupported or repeated flag %q (allowed: %s)", f, strings.Join(passFlagAllowlist, ", "))
		}
	}
	if len(c.PassFlags) == 0 {
		c.PassFlags = nil
	} else {
		c.PassFlags = slices.Clone(c.PassFlags)
		slices.Sort(c.PassFlags)
	}
	sortedPools := slices.Clone(c.Pools)
	slices.Sort(sortedPools)
	c.Pools = sortedPools
	if len(c.MetricSelector) == 0 {
		return errors.New("ceph.metricSelector must select the single configured Ceph cluster/exporter (at least one exact label matcher is required)")
	}
	if len(c.MetricSelector) > maxListEntries {
		return fmt.Errorf("ceph.metricSelector is limited to %d entries", maxListEntries)
	}
	for k, v := range c.MetricSelector {
		if !promLabelNameRe.MatchString(k) || k == "__name__" || k == "namespace" {
			return fmt.Errorf("ceph.metricSelector label %q is invalid (must be a Prometheus label name other than __name__ or namespace)", k)
		}
		if v == "" {
			return fmt.Errorf("ceph.metricSelector[%q] must not be empty", k)
		}
	}
	return nil
}

// cephMetricExpr builds a deterministically scoped instant-vector selector for
// metric using ceph.namespace and any configured ceph.metricSelector labels.
func cephMetricExpr(metric string, cfg *CephConfig) string {
	labels := make(map[string]string, len(cfg.MetricSelector)+1)
	for k, v := range cfg.MetricSelector {
		labels[k] = v
	}
	ns := cfg.Namespace
	if ns == "" {
		ns = DefaultCephNamespace
	}
	labels["namespace"] = ns
	keys := make([]string, 0, len(labels))
	for k := range labels {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	parts := make([]string, 0, len(keys))
	for _, k := range keys {
		parts = append(parts, fmt.Sprintf("%s=%s", k, strconv.Quote(labels[k])))
	}
	return fmt.Sprintf("%s{%s}", metric, strings.Join(parts, ","))
}

func (b *BGPConfig) validate() error {
	if b.AdvertisedRoutesPerNode <= 0 {
		return errors.New("bgp.advertisedRoutesPerNode must be positive")
	}
	if len(b.Peers) == 0 || len(b.Peers) > maxListEntries {
		return fmt.Errorf("bgp.peers must list between 1 and %d expected peers", maxListEntries)
	}
	seen := map[string]bool{}
	for i, p := range b.Peers {
		if p.Instance == "" || p.Name == "" || p.PeerAddress == "" || p.PeerASN <= 0 {
			return fmt.Errorf("bgp.peers[%d] needs instance, name, peerAddress, and a positive peerASN", i)
		}
		key := p.Instance + "/" + p.Name
		if seen[key] {
			return fmt.Errorf("bgp.peers[%d] repeats peer %s", i, key)
		}
		seen[key] = true
		if len(p.Families) == 0 {
			return fmt.Errorf("bgp.peers[%d] needs at least one family", i)
		}
		fams := map[BGPFamily]bool{}
		for _, f := range p.Families {
			if f.AFI == "" || f.SAFI == "" || fams[f] {
				return fmt.Errorf("bgp.peers[%d] has an empty or repeated family %s/%s", i, f.AFI, f.SAFI)
			}
			fams[f] = true
		}
	}
	return nil
}

func validateNamespace(field, ns string) error {
	if len(validation.IsDNS1123Label(ns)) > 0 {
		return fmt.Errorf("%s %q is not a valid namespace", field, ns)
	}
	return nil
}

func validateRef(field string, r ObjectRef) error {
	if err := validateNamespace(field+".namespace", r.Namespace); err != nil {
		return err
	}
	if len(validation.IsDNS1123Subdomain(r.Name)) > 0 {
		return fmt.Errorf("%s.name %q is invalid", field, r.Name)
	}
	return nil
}

// validProxyName accepts the API server service proxy forms "name",
// "scheme:name", "name:port", and "scheme:name:port".
func validProxyName(s string) bool {
	parts := splitColon(s)
	if len(parts) == 0 || len(parts) > 3 {
		return false
	}
	for _, p := range parts {
		if p == "" || len(validation.IsDNS1123Label(p)) > 0 {
			return false
		}
	}
	return true
}

func splitColon(s string) []string {
	var out []string
	start := 0
	for i := 0; i < len(s); i++ {
		if s[i] == ':' {
			out = append(out, s[start:i])
			start = i + 1
		}
	}
	return append(out, s[start:])
}
