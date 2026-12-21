package maintenance

import (
	"strings"
	"testing"
	"time"
)

func TestConfigValidateDefaults(t *testing.T) {
	c := Config{
		Prometheus: &PrometheusSource{},
		Ceph:       &CephConfig{OSDs: map[string][]int{"a": {2, 1}}, Mons: map[string]string{"a": "a"}},
		CNPG:       &CNPGConfig{},
		ArgoCD:     &ArgoCDConfig{},
		Mesh:       &MeshConfig{},
		HTTPProbes: []HTTPProbe{{Name: "x", URL: "https://example.test/healthz"}},
	}
	if err := c.Validate(); err != nil {
		t.Fatal(err)
	}
	switch {
	case c.Prometheus.Namespace != "monitoring" || c.Prometheus.Service != "http:prometheus-k8s:web" || c.Prometheus.NodeLabel != "instance":
		t.Fatalf("prometheus defaults: %+v", c.Prometheus)
	case c.MaxSampleAge.Duration != time.Minute:
		t.Fatalf("maxSampleAge %s", c.MaxSampleAge.Duration)
	case c.Ceph.Namespace != "rook-ceph" || c.Ceph.Cluster != "rook-ceph" || c.Ceph.PoolSize != 3 || c.Ceph.StatusMaxAge.Duration != 3*time.Minute:
		t.Fatalf("ceph defaults: %+v", c.Ceph)
	case c.Ceph.OSDs["a"][0] != 1:
		t.Fatal("OSD IDs are not sorted")
	case c.CNPG.MaxBackupAge.Duration != 26*time.Hour || c.ArgoCD.Namespace != "argocd":
		t.Fatal("cnpg/argocd defaults")
	case c.Mesh.Namespace != "istio-system" || c.Mesh.CNIDaemonSet != "istio-cni-node" || c.Mesh.ZtunnelDaemonSet != "ztunnel":
		t.Fatalf("mesh defaults: %+v", c.Mesh)
	case c.HTTPProbes[0].ExpectStatus != 200:
		t.Fatal("http probe default status")
	}
}

func TestConfigValidateRejects(t *testing.T) {
	ceph := func() *CephConfig {
		return &CephConfig{OSDs: map[string][]int{"a": {0}}, Mons: map[string]string{"a": "a"}}
	}
	for name, tc := range map[string]struct {
		cfg  Config
		want string
	}{
		"ceph without prometheus":   {Config{Ceph: ceph()}, "ceph requires prometheus"},
		"memory without prometheus": {Config{MinMemAvailableGiB: 1}, "minMemAvailableGiB requires prometheus"},
		"duplicate OSD": {Config{Prometheus: &PrometheusSource{}, Ceph: &CephConfig{
			OSDs: map[string][]int{"a": {0}, "b": {0}}, Mons: map[string]string{"a": "a"}}}, "listed on both"},
		"no mons":         {Config{Prometheus: &PrometheusSource{}, Ceph: &CephConfig{OSDs: map[string][]int{"a": {0}}}}, "ceph.mons"},
		"bad proxy name":  {Config{Prometheus: &PrometheusSource{Service: "http://prom"}}, "prometheus.service"},
		"zero window min": {Config{Workloads: []Workload{{Namespace: "a", Kind: WorkloadDeployment, Name: "b"}}}, "minAvailableDuringWindow >= 1"},
		"daemonset min": {Config{Workloads: []Workload{{Namespace: "a", Kind: WorkloadDaemonSet, Name: "b",
			MinAvailableDuringWindow: 1}}}, "must not set"},
		"unknown kind":      {Config{Workloads: []Workload{{Namespace: "a", Kind: "Job", Name: "b", MinAvailableDuringWindow: 1}}}, "kind"},
		"probe credentials": {Config{HTTPProbes: []HTTPProbe{{Name: "x", URL: "https://u:p@example.test/"}}}, "without credentials"},
		"probe scheme":      {Config{HTTPProbes: []HTTPProbe{{Name: "x", URL: "file:///etc/passwd"}}}, "http(s) URL"},
		"bad bgp":           {Config{BGP: &BGPConfig{}}, "advertisedRoutesPerNode"},
		"bad ref":           {Config{Webhooks: []ObjectRef{{Namespace: "Bad_NS", Name: "x"}}}, "not a valid namespace"},
	} {
		t.Run(name, func(t *testing.T) {
			err := tc.cfg.Validate()
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("Validate() = %v, want error containing %q", err, tc.want)
			}
		})
	}
}

func TestParsePromResponse(t *testing.T) {
	got, err := parsePromResponse("up", []byte(`{"status":"success","data":{"resultType":"vector","result":[
		{"metric":{"instance":"a"},"value":[1700000000.1,"1"]},
		{"metric":{},"value":[1700000000.1,"NaN"]}]}}`))
	if err != nil || len(got) != 2 || got[0].Labels["instance"] != "a" || got[0].Value != 1 {
		t.Fatalf("got %+v, %v", got, err)
	}
	for name, body := range map[string]string{
		"error status": `{"status":"error","errorType":"bad_data","error":"parse error"}`,
		"matrix":       `{"status":"success","data":{"resultType":"matrix","result":[]}}`,
		"bad value":    `{"status":"success","data":{"resultType":"vector","result":[{"metric":{},"value":[1,"x"]}]}}`,
		"short value":  `{"status":"success","data":{"resultType":"vector","result":[{"metric":{},"value":[1]}]}}`,
		"not json":     `<html>`,
	} {
		if _, err := parsePromResponse("q", []byte(body)); err == nil {
			t.Errorf("%s: expected an error", name)
		}
	}
}
