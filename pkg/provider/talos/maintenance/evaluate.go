package maintenance

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"unicode/utf8"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	"github.com/axolotlcloud/jita/api/v1alpha1"
)

const maxGateMessageBytes = 512

// Procedure identifies the predicate set evaluated by this package. It is
// bound into the approved plan digest.
const Procedure = "node-maintenance-check/v2"

type outcome struct {
	result v1alpha1.TalosMaintenanceGateResult
	msg    string
	// format and args, or err, hold a message that snapshot.message renders
	// at publication, so error text from a data source never reaches status.
	format string
	args   []any
	err    error
	// manual marks an Unknown that needs a person: the fact applies here but
	// jita has no read-only source for it.
	manual bool
}

func manualOutcome(what string) outcome {
	return outcome{result: v1alpha1.TalosGateUnknown, msg: "manual verification required: " + what, manual: true}
}

func pass(format string, args ...any) outcome {
	return outcome{result: v1alpha1.TalosGatePass, format: format, args: args}
}

func fail(format string, args ...any) outcome {
	return outcome{result: v1alpha1.TalosGateFail, format: format, args: args}
}

func unknown(err error) outcome {
	return outcome{result: v1alpha1.TalosGateUnknown, err: err}
}

type gate struct {
	name     string
	blocking bool
	manual   bool
	eval     func(*snapshot) outcome
}

// manual is a required runbook fact with no read-only source. It always
// blocks with Unknown, so its predicate can never report runbook readiness.
func manual(name, what string) gate {
	return gate{name: name, blocking: true, manual: true, eval: func(*snapshot) outcome {
		return manualOutcome(what)
	}}
}

func blocking(name string, eval func(*snapshot) outcome) gate {
	return gate{name: name, blocking: true, eval: eval}
}

func advisory(name string, eval func(*snapshot) outcome) gate {
	return gate{name: name, eval: eval}
}

// Evaluate runs every predicate against the live cluster for target t and
// returns the result. It only reads. If ctx is canceled or exceeds its
// deadline during evaluation, Evaluate aborts immediately and returns that
// context error instead of a partial status.
func Evaluate(ctx context.Context, cfg Config, src Sources, t Target) (*v1alpha1.TalosMaintenanceStatus, error) {
	s := newSnapshot(ctx, cfg, src, t)
	if err := s.ctxErr(); err != nil {
		return nil, err
	}
	st := &v1alpha1.TalosMaintenanceStatus{
		Node:       t.Name,
		ObservedAt: metav1.NewTime(s.evalTime),
	}
	if n, err := s.TargetNode(); err == nil {
		st.KubeNodeName = n.Name
		st.KubeNodeUID = n.UID
		st.KubeNodeIP = t.IP
		if sum, err := podSummary(s, n.Name); err == nil {
			st.Pods = sum
		}
	}
	if err := s.ctxErr(); err != nil {
		return nil, err
	}
	for _, p := range []struct {
		name  v1alpha1.TalosMaintenancePredicateName
		gates []gate
	}{
		{v1alpha1.TalosMaintenancePreDisruption, preDisruptionGates(cfg)},
		{v1alpha1.TalosMaintenanceWindow, windowGates(cfg)},
		{v1alpha1.TalosMaintenanceSafeToUncordon, safeToUncordonGates(cfg)},
		{v1alpha1.TalosMaintenanceRestored, restoredGates(cfg)},
	} {
		pred, err := runPredicate(s, p.name, p.gates)
		if err != nil {
			return nil, err
		}
		st.Predicates = append(st.Predicates, pred)
	}
	if err := s.ctxErr(); err != nil {
		return nil, err
	}
	finished := metav1.NewTime(src.now())
	st.ObservedFinishedAt = &finished
	validUntil := metav1.NewTime(s.validUntil)
	st.ValidUntil = &validUntil
	if !finished.Before(&validUntil) {
		Expire(st)
	}
	return st, nil
}

// Expire marks st as history: an input aged past its freshness limit before
// the result could be used, so no predicate may report passing.
func Expire(st *v1alpha1.TalosMaintenanceStatus) {
	st.Expired = true
	for i := range st.Predicates {
		st.Predicates[i].Passed = false
		st.Predicates[i].ObservedSubsetPassed = false
	}
}

func runPredicate(s *snapshot, name v1alpha1.TalosMaintenancePredicateName, gates []gate) (v1alpha1.TalosMaintenancePredicate, error) {
	pred := v1alpha1.TalosMaintenancePredicate{Name: name, Passed: true, ObservedSubsetPassed: true}
	for _, g := range gates {
		if err := s.ctxErr(); err != nil {
			return v1alpha1.TalosMaintenancePredicate{}, err
		}
		o := g.eval(s)
		if err := s.ctxErr(); err != nil {
			return v1alpha1.TalosMaintenancePredicate{}, err
		}
		isManual := g.manual || (o.manual && o.result == v1alpha1.TalosGateUnknown)
		// A skipped gate never stands in for a blocking pass.
		if g.blocking && o.result != v1alpha1.TalosGatePass {
			pred.Passed = false
			if !isManual {
				pred.ObservedSubsetPassed = false
			}
		}
		if isManual {
			pred.ManualVerification = append(pred.ManualVerification, g.name)
		}
		pred.Gates = append(pred.Gates, v1alpha1.TalosMaintenanceGate{
			Name:     g.name,
			Blocking: g.blocking,
			Result:   o.result,
			Message:  truncate(s.message(o)),
			Manual:   isManual,
		})
	}
	return pred, nil
}

func truncate(msg string) string {
	if len(msg) <= maxGateMessageBytes {
		return msg
	}
	cut := maxGateMessageBytes - 3
	for cut > 0 && !utf8.RuneStart(msg[cut]) {
		cut--
	}
	return msg[:cut] + "..."
}

// Summary returns a one-line verdict for status.message.
func Summary(st *v1alpha1.TalosMaintenanceStatus) string {
	parts := make([]string, 0, len(st.Predicates))
	for _, p := range st.Predicates {
		switch {
		case p.Passed:
			parts = append(parts, string(p.Name)+"=pass")
		case p.ObservedSubsetPassed:
			parts = append(parts, fmt.Sprintf("%s=observed-subset-pass(manual:%s)", p.Name, strings.Join(p.ManualVerification, ",")))
		default:
			var failing []string
			for _, g := range p.Gates {
				if g.Blocking && !g.Manual && g.Result != v1alpha1.TalosGatePass {
					failing = append(failing, g.Name)
				}
			}
			parts = append(parts, fmt.Sprintf("%s=fail(%s)", p.Name, strings.Join(failing, ",")))
		}
	}
	prefix := "maintenance check for " + st.Node
	if st.Expired {
		prefix += " (expired before publication, not current)"
	}
	return fmt.Sprintf("%s: %s", prefix, strings.Join(parts, " "))
}

func preDisruptionGates(cfg Config) []gate {
	g := []gate{
		blocking("etcd-members", gateEtcdMembers(true)),
		blocking("etcd-alarms", gateEtcdAlarms),
		blocking("nodes", gateNodes),
		blocking("apiserver-pods-ready", gateAPIServers),
		manual("apiserver-readyz", "jita does not dial each kube-apiserver's /readyz; run `kubectl get --raw /readyz?verbose` against every control-plane endpoint"),
		blocking("csrs", gateCSRs(false)),
		blocking("provider-placement", gateProviderPlacement),
	}
	if cfg.Ceph != nil {
		g = append(g,
			blocking("ceph-health", gateCephHealth),
			blocking("ceph-osds", gateCephOSDsAll),
			blocking("ceph-mons", gateCephMonsAll),
			blocking("ceph-pgs-clean", gateCephPGsClean),
			blocking("ceph-flags", gateCephFlags(true)),
			blocking("ceph-pools", gateCephPools),
			blocking("ceph-cluster-status", gateCephClusterStatus),
			blocking("rook-pdbs", gateRookPDBs),
		)
		if cfg.Ceph.MaxUsedPercent > 0 {
			g = append(g, blocking("ceph-capacity", gateCephCapacity))
		}
		g = append(g, manual("ceph-balancer", "no read-only source for the balancer state; confirm `ceph balancer status` reports active: false"))
	}
	if cfg.CNPG != nil {
		g = append(g, blocking("cnpg", gateCNPG), blocking("cnpg-backups", gateCNPGBackups))
	}
	if cfg.ArgoCD != nil {
		g = append(g, blocking("argocd-sync", gateArgoSync), blocking("argocd-health", gateArgoHealth))
	}
	if cfg.Mesh != nil {
		g = append(g,
			blocking("mesh-daemonsets", gateMeshDaemonSets),
			blocking("mesh-enrollment", gateMeshEnrollment),
			manual("mesh-live-traffic", "the redirection annotation does not prove live traffic; check istio-cni logs for unenrolled Pods and ztunnel logs for :15008 refusals (runbook section 3)"),
		)
	}
	if cfg.BGP != nil {
		g = append(g, blocking("bgp", gateBGP(false)))
	}
	if cfg.MinMemAvailableGiB > 0 {
		g = append(g, blocking("memory", gateMemory))
	}
	if len(cfg.Workloads) > 0 {
		g = append(g, blocking("workloads", gateWorkloadsFull(false)), advisory("workloads-advisory", gateWorkloadsFull(true)))
	}
	if len(cfg.Webhooks) > 0 {
		g = append(g, blocking("webhooks", gateWebhooks(false)))
	}
	g = append(g,
		blocking("target-pods", gateTargetPods),
		blocking("target-cnpg-handoff", gateCNPGHandOff),
		blocking("target-vmis", gateTargetVMIs),
		blocking("recent-crashes", gateRecentCrashes),
	)
	g = append(g, coverageGates(cfg, predPre)...)
	return g
}

func windowGates(cfg Config) []gate {
	g := []gate{
		blocking("etcd-survivors", gateEtcdSurvivors),
		blocking("other-nodes-ready", gateOtherNodesReady),
	}
	if cfg.Ceph != nil {
		g = append(g,
			blocking("ceph-pgs-active", gateCephPGsActive),
			blocking("ceph-osds-window", gateCephOSDsWindow),
			blocking("ceph-mons-window", gateCephMonsWindow),
			blocking("ceph-health-checks", gateCephWindowChecks),
			blocking("ceph-noout-scope", gateCephNooutScope),
			manual("rgw-data-path", "jita does not probe RGW; check in-mesh HTTP 200 from the RGW pod IPs on :8080 and the public S3 endpoint (runbook section 3)"),
		)
	}
	if len(cfg.Workloads) > 0 {
		g = append(g, blocking("workloads-window", gateWorkloadsWindow))
	}
	if len(cfg.Webhooks) > 0 {
		g = append(g, blocking("webhooks", gateWebhooks(true)))
	}
	if cfg.CNPG != nil {
		g = append(g, blocking("cnpg-rw-endpoints", gateCNPGRWEndpoints))
	}
	g = append(g, coverageGates(cfg, predWindow)...)
	return g
}

func safeToUncordonGates(cfg Config) []gate {
	g := []gate{
		manual("boot-proof", "a read-only check dispatches no reboot, so it cannot prove the target booted again; confirm the boot ID changed on the same machine"),
		blocking("target-ready", gateTargetReady),
		blocking("target-kubelet-tls", gateTargetKubeletTLS),
		blocking("target-talos", gateTargetTalos),
		blocking("target-apiserver-pod-ready", gateTargetAPIServer),
		blocking("target-apiserver-readyz", gateTargetAPIServerReadyz),
		blocking("etcd-members", gateEtcdMembers(false)),
		blocking("target-csrs", gateCSRs(true)),
	}
	if len(cfg.NodeAgents) > 0 {
		g = append(g, blocking("target-agents", gateTargetAgents))
	}
	if cfg.Mesh != nil {
		g = append(g, blocking("target-mesh-agents", gateTargetMeshAgents))
	}
	if cfg.BGP != nil {
		g = append(g, blocking("target-bgp", gateBGP(true)))
	}
	g = append(g, coverageGates(cfg, predSafe)...)
	return g
}

func restoredGates(cfg Config) []gate {
	var g []gate
	if cfg.Ceph != nil {
		g = append(g, manual("rgw-data-path", "jita does not probe RGW; check in-mesh HTTP 200 from the RGW pod IPs on :8080 and the public S3 endpoint, and the active mgr logs for RGW REST API errors (runbook section 3)"))
	}
	if cfg.Ceph != nil {
		g = append(g,
			blocking("ceph-health", gateCephHealth),
			blocking("ceph-osds", gateCephOSDsAll),
			blocking("ceph-mons", gateCephMonsAll),
			blocking("ceph-pgs-clean", gateCephPGsClean),
			blocking("ceph-flags", gateCephFlags(false)),
			blocking("ceph-cluster-status", gateCephClusterStatus),
			blocking("rook-pdbs", gateRookPDBs),
		)
	}
	g = append(g,
		blocking("nodes", gateNodes),
		blocking("pending-pods", gatePendingPods),
		blocking("volume-attachments", gateVolumeAttachments),
	)
	if cfg.Mesh != nil {
		g = append(g,
			blocking("mesh-daemonsets", gateMeshDaemonSets),
			blocking("mesh-enrollment", gateMeshEnrollment),
			manual("mesh-live-traffic", "the redirection annotation does not prove live traffic; check istio-cni logs for unenrolled Pods and ztunnel logs for :15008 refusals (runbook section 3)"),
		)
	}
	if cfg.CNPG != nil {
		g = append(g, blocking("cnpg", gateCNPG))
	}
	if len(cfg.Workloads) > 0 {
		g = append(g, blocking("workloads", gateWorkloadsFull(false)), advisory("workloads-advisory", gateWorkloadsFull(true)))
	}
	if cfg.BGP != nil {
		g = append(g, blocking("bgp", gateBGP(false)))
	}
	if cfg.ArgoCD != nil {
		g = append(g, blocking("argocd-health", gateArgoHealth), advisory("argocd-sync", gateArgoSync))
	}
	if len(cfg.LiveMigrateVMIs) > 0 {
		g = append(g, blocking("vmis", gateVMIsFinal))
	}
	g = append(g, blocking("recent-crashes", gateRecentCrashes))
	g = append(g, coverageGates(cfg, predRestored)...)
	return g
}

// podSummary classifies the non-terminated Pods on node.
func podSummary(s *snapshot, node string) (*v1alpha1.TalosMaintenancePodSummary, error) {
	pods, err := s.Pods()
	if err != nil {
		return nil, err
	}
	singletons, err := singletonCNPGClusters(s)
	if err != nil {
		return nil, err
	}
	sum := &v1alpha1.TalosMaintenancePodSummary{}
	for i := range pods {
		p := &pods[i]
		if p.Spec.NodeName != node || isTerminated(p) {
			continue
		}
		switch podClassOf(s, p, singletons) {
		case classMirror:
			sum.Mirror++
		case classDaemonSet:
			sum.DaemonSets++
		case classRook:
			sum.Rook++
		case classCNPGSingleton:
			sum.SingletonCNPGPrimaries = append(sum.SingletonCNPGPrimaries, p.Namespace+"/"+p.Name)
		case classBare:
			sum.Bare = append(sum.Bare, p.Namespace+"/"+p.Name)
		default:
			sum.Workloads++
		}
	}
	if vmis, served, err := s.List(gvkVMI, ""); err == nil && served {
		for _, v := range vmis {
			if nodeName, _, _ := nestedString(v.Object, "status", "nodeName"); nodeName == node {
				sum.VMIs = append(sum.VMIs, v.GetNamespace()+"/"+v.GetName())
			}
		}
	}
	return sum, nil
}

type podClass int

const (
	classWorkload podClass = iota
	classMirror
	classDaemonSet
	classRook
	classCNPGSingleton
	classBare
)

// rookHostDaemons are the Rook Pods pinned to a host by nodeSelector.
var rookHostDaemons = map[string]bool{
	"rook-ceph-osd": true, "rook-ceph-mon": true, "rook-ceph-crashcollector": true, "rook-ceph-exporter": true,
}

func podClassOf(s *snapshot, p *corev1.Pod, singletonClusters map[string]bool) podClass {
	switch {
	case isMirror(p):
		return classMirror
	case ownerOfKind(p, "DaemonSet") != "":
		return classDaemonSet
	case s.cfg.Ceph != nil && p.Namespace == s.cfg.Ceph.Namespace && rookHostDaemons[p.Labels["app"]]:
		return classRook
	case len(p.OwnerReferences) == 0:
		return classBare
	case isCNPGPrimary(p) && singletonClusters[p.Namespace+"/"+p.Labels["cnpg.io/cluster"]]:
		return classCNPGSingleton
	}
	return classWorkload
}

func isCNPGPrimary(p *corev1.Pod) bool {
	return p.Labels["cnpg.io/cluster"] != "" &&
		(p.Labels["cnpg.io/instanceRole"] == "primary" || p.Labels["role"] == "primary")
}

type predicateKind int

const (
	predPre predicateKind = iota
	predWindow
	predSafe
	predRestored
)

// coverageGates turns every omitted config block into a manual gate on the
// predicates that block would check. passed therefore always means the full
// runbook coverage, never only the configured part.
func coverageGates(cfg Config, pred predicateKind) []gate {
	type block struct {
		name    string
		omitted bool
		preds   []predicateKind
		what    string
	}
	blocks := []block{
		{"ceph", cfg.Ceph == nil, []predicateKind{predPre, predWindow, predRestored}, "Ceph health, OSDs, mons, placement groups, pools, and flags"},
		{"cnpg", cfg.CNPG == nil, []predicateKind{predPre, predWindow, predRestored}, "CloudNativePG health, archiving, backups, and read-write endpoints"},
		{"argocd", cfg.ArgoCD == nil, []predicateKind{predPre, predRestored}, "Argo CD sync and health"},
		{"mesh", cfg.Mesh == nil, []predicateKind{predPre, predSafe, predRestored}, "ambient mesh DaemonSets, enrollment, and live traffic"},
		{"bgp", cfg.BGP == nil, []predicateKind{predPre, predSafe, predRestored}, "Cilium BGP sessions and advertised routes"},
		{"workloads", len(cfg.Workloads) == 0, []predicateKind{predPre, predWindow, predRestored}, "core and three-replica workload readiness"},
		{"webhooks", len(cfg.Webhooks) == 0, []predicateKind{predPre, predWindow}, "fail-closed admission webhook endpoints"},
		{"nodeAgents", len(cfg.NodeAgents) == 0, []predicateKind{predSafe}, "node agent Pods on the target"},
		{"minMemAvailableGiB", cfg.MinMemAvailableGiB == 0, []predicateKind{predPre}, "available memory on the surviving nodes"},
	}
	var g []gate
	for _, b := range blocks {
		if b.omitted && slices.Contains(b.preds, pred) {
			g = append(g, manual(b.name+"-unconfigured",
				fmt.Sprintf("config.maintenance.%s is omitted, so jita does not check %s", b.name, b.what)))
		}
	}
	return g
}

// gateTargetAPIServerReadyz needs a person on control-plane targets: jita
// reads the mirror Pod's PodReady condition, not /readyz. A target that is
// verified not to be an etcd member runs no kube-apiserver.
func gateTargetAPIServerReadyz(s *snapshot) outcome {
	placement, err := s.EtcdPlacement()
	if err != nil {
		return unknown(err)
	}
	if placement.targetMember == "" {
		return pass("not applicable: %s is a verified worker (no approved etcd member resolves to its Node UID)", s.t.Name)
	}
	return manualOutcome("jita does not dial the target's kube-apiserver /readyz; check it directly")
}
