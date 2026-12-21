package maintenance

import (
	"context"
	"fmt"
	"strings"
	"unicode/utf8"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	"github.com/axolotlcloud/jita/api/v1alpha1"
)

const maxGateMessageBytes = 512

// Procedure identifies the predicate set evaluated by this package. It is
// bound into the approved plan digest.
const Procedure = "node-maintenance-check/v1"

type outcome struct {
	result v1alpha1.TalosMaintenanceGateResult
	msg    string
}

func pass(format string, args ...any) outcome {
	return outcome{v1alpha1.TalosGatePass, fmt.Sprintf(format, args...)}
}

func fail(format string, args ...any) outcome {
	return outcome{v1alpha1.TalosGateFail, fmt.Sprintf(format, args...)}
}

func unknown(err error) outcome {
	return outcome{v1alpha1.TalosGateUnknown, err.Error()}
}

func skipped(msg string) outcome {
	return outcome{v1alpha1.TalosGateSkipped, msg}
}

type gate struct {
	name     string
	blocking bool
	eval     func(*snapshot) outcome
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
	return st, nil
}

func runPredicate(s *snapshot, name v1alpha1.TalosMaintenancePredicateName, gates []gate) (v1alpha1.TalosMaintenancePredicate, error) {
	pred := v1alpha1.TalosMaintenancePredicate{Name: name, Passed: true}
	for _, g := range gates {
		if err := s.ctxErr(); err != nil {
			return v1alpha1.TalosMaintenancePredicate{}, err
		}
		o := g.eval(s)
		if err := s.ctxErr(); err != nil {
			return v1alpha1.TalosMaintenancePredicate{}, err
		}
		// A skipped gate never stands in for a blocking pass.
		if g.blocking && o.result != v1alpha1.TalosGatePass {
			pred.Passed = false
		}
		pred.Gates = append(pred.Gates, v1alpha1.TalosMaintenanceGate{
			Name:     g.name,
			Blocking: g.blocking,
			Result:   o.result,
			Message:  truncate(o.msg),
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
		if p.Passed {
			parts = append(parts, string(p.Name)+"=pass")
			continue
		}
		var failing []string
		for _, g := range p.Gates {
			if g.Blocking && g.Result != v1alpha1.TalosGatePass {
				failing = append(failing, g.Name)
			}
		}
		parts = append(parts, fmt.Sprintf("%s=fail(%s)", p.Name, strings.Join(failing, ",")))
	}
	return fmt.Sprintf("maintenance check for %s: %s", st.Node, strings.Join(parts, " "))
}

func preDisruptionGates(cfg Config) []gate {
	g := []gate{
		blocking("etcd-members", gateEtcdMembers(true)),
		blocking("etcd-alarms", gateEtcdAlarms),
		blocking("nodes", gateNodes),
		blocking("apiservers", gateAPIServers),
		blocking("csrs", gateCSRs(false)),
	}
	if cfg.Ceph != nil {
		g = append(g,
			blocking("ceph-health", gateCephHealth),
			blocking("ceph-osds", gateCephOSDsAll),
			blocking("ceph-mons", gateCephMonsAll),
			blocking("ceph-pgs-clean", gateCephPGsClean),
			blocking("ceph-flags", gateCephFlags),
			blocking("ceph-pools", gateCephPools),
			blocking("ceph-cluster-status", gateCephClusterStatus),
			blocking("rook-pdbs", gateRookPDBs),
		)
		if cfg.Ceph.MaxUsedPercent > 0 {
			g = append(g, blocking("ceph-capacity", gateCephCapacity))
		}
		g = append(g, advisory("ceph-balancer", func(*snapshot) outcome {
			return outcome{v1alpha1.TalosGateUnknown,
				"unverified (manual runbook check): no read-only source for the balancer state; confirm `ceph balancer status` reports active: false"}
		}))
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
			advisory("mesh-live-traffic", func(*snapshot) outcome {
				return skipped("unverified (manual runbook check): ambient redirection annotation does not verify live mesh data-plane traffic")
			}),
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
	return g
}

func safeToUncordonGates(cfg Config) []gate {
	g := []gate{
		advisory("boot-proof", func(*snapshot) outcome {
			return skipped("unverified (manual runbook check): read-only check dispatches no reboot, so boot proof rotation is not verified here")
		}),
		blocking("target-ready", gateTargetReady),
		blocking("target-kubelet-tls", gateTargetKubeletTLS),
		blocking("target-talos", gateTargetTalos),
		blocking("target-apiserver", gateTargetAPIServer),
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
	return g
}

func restoredGates(cfg Config) []gate {
	var g []gate
	if cfg.Ceph != nil {
		g = append(g,
			blocking("ceph-health", gateCephHealth),
			blocking("ceph-osds", gateCephOSDsAll),
			blocking("ceph-mons", gateCephMonsAll),
			blocking("ceph-pgs-clean", gateCephPGsClean),
			blocking("ceph-flags", gateCephFlags),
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
			advisory("mesh-live-traffic", func(*snapshot) outcome {
				return skipped("unverified (manual runbook check): ambient redirection annotation does not verify live mesh data-plane traffic")
			}),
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
	case isCNPGPrimary(p) && singletonClusters[p.Namespace+"/"+p.Labels["cnpg.io/cluster"]]:
		return classCNPGSingleton
	case len(p.OwnerReferences) == 0:
		return classBare
	}
	return classWorkload
}

func isCNPGPrimary(p *corev1.Pod) bool {
	return p.Labels["cnpg.io/cluster"] != "" &&
		(p.Labels["cnpg.io/instanceRole"] == "primary" || p.Labels["role"] == "primary")
}
