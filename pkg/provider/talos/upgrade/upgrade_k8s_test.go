package upgrade

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	cosiapi "github.com/cosi-project/runtime/api/v1alpha1"
	cosires "github.com/cosi-project/runtime/pkg/resource"
	"github.com/cosi-project/runtime/pkg/state/impl/inmem"
	cosipbserver "github.com/cosi-project/runtime/pkg/state/protobuf/server"
	gok8s "github.com/siderolabs/go-kubernetes/kubernetes"
	talosk8sclient "github.com/siderolabs/talos/pkg/kubernetes"
	"github.com/siderolabs/talos/pkg/machinery/api/common"
	"github.com/siderolabs/talos/pkg/machinery/api/machine"
	talosclient "github.com/siderolabs/talos/pkg/machinery/client"
	talosconfig "github.com/siderolabs/talos/pkg/machinery/config"
	"github.com/siderolabs/talos/pkg/machinery/config/configloader"
	"github.com/siderolabs/talos/pkg/machinery/config/configpatcher"
	"github.com/siderolabs/talos/pkg/machinery/constants"
	taloscfg "github.com/siderolabs/talos/pkg/machinery/resources/config"
	talosk8sres "github.com/siderolabs/talos/pkg/machinery/resources/k8s"
	talosv1alpha1 "github.com/siderolabs/talos/pkg/machinery/resources/v1alpha1"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/watch"
	"k8s.io/client-go/rest"

	"github.com/axolotlcloud/jita/pkg/provider/talos"
)

func TestVerifyUpgradeK8sMachineConfigDiff(t *testing.T) {
	const baseV1Alpha1 = `version: v1alpha1
machine:
  type: controlplane
  kubelet:
    image: ghcr.io/siderolabs/kubelet:v1.33.1
cluster:
  controlPlane:
    endpoint: https://10.0.0.1:6443
  apiServer:
    image: registry.k8s.io/kube-apiserver:v1.33.1
  controllerManager:
    image: registry.k8s.io/kube-controller-manager:v1.33.1
  scheduler:
    image: registry.k8s.io/kube-scheduler:v1.33.1
  proxy:
    image: registry.k8s.io/kube-proxy:v1.33.1
`
	baseCfg, err := configloader.NewFromBytes([]byte(baseV1Alpha1))
	if err != nil {
		t.Fatalf("parse base v1alpha1 config: %v", err)
	}
	policy, err := newUpgradeK8sPayloadPolicy("1.34.0", []string{"10.0.0.1"})
	if err != nil {
		t.Fatal(err)
	}

	t.Run("accepts approved v1alpha1 image-only updates", func(t *testing.T) {
		for _, tc := range []struct {
			name    string
			replace string
			with    string
			host    string
		}{
			{"kube-apiserver", "registry.k8s.io/kube-apiserver:v1.33.1", "registry.k8s.io/kube-apiserver:v1.34.0", "10.0.0.1"},
			{"kube-controller-manager", "registry.k8s.io/kube-controller-manager:v1.33.1", "registry.k8s.io/kube-controller-manager:v1.34.0", "10.0.0.1"},
			{"kube-scheduler", "registry.k8s.io/kube-scheduler:v1.33.1", "registry.k8s.io/kube-scheduler:v1.34.0", "10.0.0.1"},
			{"kubelet", "ghcr.io/siderolabs/kubelet:v1.33.1", "ghcr.io/siderolabs/kubelet:v1.34.0", "10.0.0.2"},
			{"kubelet-fat", "ghcr.io/siderolabs/kubelet:v1.33.1", "ghcr.io/siderolabs/kubelet:v1.34.0-fat", "10.0.0.2"},
			{"kubelet-slim", "ghcr.io/siderolabs/kubelet:v1.33.1", "ghcr.io/siderolabs/kubelet:v1.34.0-slim", "10.0.0.2"},
		} {
			t.Run(tc.name, func(t *testing.T) {
				candidate := strings.Replace(baseV1Alpha1, tc.replace, tc.with, 1)
				if err := verifyUpgradeK8sMachineConfigDiff(baseCfg, []byte(candidate), policy, tc.host); err != nil {
					t.Fatalf("expected valid image-only update %s to pass, got %v", tc.name, err)
				}
			})
		}
	})

	t.Run("accepts adding machine.kubelet.image when previously omitted", func(t *testing.T) {
		const workerMinimal = `version: v1alpha1
machine:
  type: worker
cluster:
  controlPlane:
    endpoint: https://10.0.0.1:6443
`
		const workerUpdated = `version: v1alpha1
machine:
  type: worker
  kubelet:
    image: ghcr.io/siderolabs/kubelet:v1.34.0
cluster:
  controlPlane:
    endpoint: https://10.0.0.1:6443
`
		oldWorker, err := configloader.NewFromBytes([]byte(workerMinimal))
		if err != nil {
			t.Fatal(err)
		}
		if err := verifyUpgradeK8sMachineConfigDiff(oldWorker, []byte(workerUpdated), policy, "10.0.0.2"); err != nil {
			t.Fatalf("expected adding machine.kubelet.image to pass, got %v", err)
		}
	})

	t.Run("accepts approved multidoc KubeAPIServerConfig image-only update and rejects extra field", func(t *testing.T) {
		const baseMultidoc = `version: v1alpha1
machine:
  type: controlplane
cluster:
  controlPlane:
    endpoint: https://10.0.0.1:6443
---
apiVersion: v1alpha1
kind: KubeAPIServerConfig
image: registry.k8s.io/kube-apiserver:v1.33.1
`
		oldMulti, err := configloader.NewFromBytes([]byte(baseMultidoc))
		if err != nil {
			t.Fatalf("parse base multidoc config: %v", err)
		}
		validMulti := strings.Replace(baseMultidoc, "v1.33.1", "v1.34.0", 1)
		if err := verifyUpgradeK8sMachineConfigDiff(oldMulti, []byte(validMulti), policy, "10.0.0.1"); err != nil {
			t.Fatalf("expected valid multidoc image-only update to pass, got %v", err)
		}
		extraArgMulti := validMulti + "extraArgs:\n  anonymous-auth: \"true\"\n"
		if err := verifyUpgradeK8sMachineConfigDiff(oldMulti, []byte(extraArgMulti), policy, "10.0.0.1"); err == nil || !strings.Contains(err.Error(), "extraArgs") {
			t.Fatalf("expected multidoc extraArgs change to be rejected, got %v", err)
		}
	})

	t.Run("rejects extra fields, wrong images, worker CP changes, extra docs, and no-ops", func(t *testing.T) {
		cases := []struct {
			name      string
			candidate string
			host      string
			wantErr   string
		}{
			{
				name: "inline manifest added alongside valid image update",
				candidate: strings.Replace(baseV1Alpha1, "kube-apiserver:v1.33.1", "kube-apiserver:v1.34.0", 1) + `  inlineManifests:
    - name: rogue
      contents: |
        apiVersion: v1
        kind: ConfigMap
        metadata:
          name: rogue
          namespace: kube-system
`,
				host:    "10.0.0.1",
				wantErr: "cluster.inlineManifests",
			},
			{
				name:      "kube-proxy image change forbidden",
				candidate: strings.Replace(baseV1Alpha1, "kube-proxy:v1.33.1", "kube-proxy:v1.34.0", 1),
				host:      "10.0.0.1",
				wantErr:   "cluster.proxy.image",
			},
			{
				name:      "wrong target version tag",
				candidate: strings.Replace(baseV1Alpha1, "kube-apiserver:v1.33.1", "kube-apiserver:v1.35.0", 1),
				host:      "10.0.0.1",
				wantErr:   "does not match approved target image",
			},
			{
				name:      "wrong image repository",
				candidate: strings.Replace(baseV1Alpha1, "registry.k8s.io/kube-apiserver:v1.33.1", "evil.example/kube-apiserver:v1.34.0", 1),
				host:      "10.0.0.1",
				wantErr:   "does not match approved target image",
			},
			{
				name:      "control-plane image update targeting worker host",
				candidate: strings.Replace(baseV1Alpha1, "kube-apiserver:v1.33.1", "kube-apiserver:v1.34.0", 1),
				host:      "10.0.0.2",
				wantErr:   "cluster.apiServer.image",
			},
			{
				name: "extra multidoc KubeInlineManifestConfig appended",
				candidate: strings.Replace(baseV1Alpha1, "kube-apiserver:v1.33.1", "kube-apiserver:v1.34.0", 1) + `---
apiVersion: v1alpha1
kind: KubeInlineManifestConfig
name: rogue
manifest: |
  apiVersion: v1
  kind: ConfigMap
  metadata:
    name: rogue
`,
				host:    "10.0.0.1",
				wantErr: "document count changed",
			},
			{
				name:      "no-op identical config",
				candidate: baseV1Alpha1,
				host:      "10.0.0.1",
				wantErr:   "no approved component image change",
			},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				err := verifyUpgradeK8sMachineConfigDiff(baseCfg, []byte(tc.candidate), policy, tc.host)
				if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
					t.Fatalf("expected error containing %q, got %v", tc.wantErr, err)
				}
			})
		}
	})

	t.Run("patchTalosNodeConfig refuses extra inlineManifests before ApplyConfiguration RPC", func(t *testing.T) {
		ctx := context.Background()
		pki := newTestPKI(t)
		coreState := inmem.NewState()
		if err := coreState.Create(ctx, taloscfg.NewMachineConfig(baseCfg)); err != nil {
			t.Fatal(err)
		}
		var applyCalls int
		srv := &fakeMachineServer{
			version: "v1.14.8",
			onApplyConfig: func(context.Context, *machine.ApplyConfigurationRequest) (*machine.ApplyConfigurationResponse, error) {
				applyCalls++
				return &machine.ApplyConfigurationResponse{}, nil
			},
		}
		addr := startFakeTalosServerWithCOSI(t, pki, srv, cosipbserver.NewState(coreState))

		rawCli, err := talosclient.New(ctx,
			talosclient.WithTLSConfig(newClientTLSConfig(t, pki, talos.RoleAdmin)),
			talosclient.WithEndpoints(addr),
		)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = rawCli.Close() }()

		basePolicy, err := newUpgradeK8sPayloadPolicy("1.34.0", []string{"127.0.0.1"})
		if err != nil {
			t.Fatal(err)
		}
		nodeCtx := talosclient.WithNode(ctx, "127.0.0.1")
		step := upgradeK8sApply{host: "127.0.0.1", component: kubeAPIServer, exactImage: "registry.k8s.io/kube-apiserver:v1.34.0"}

		// A buggy patcher that sneaks in an inlineManifest alongside the image change must be blocked before RPC.
		err = patchTalosNodeConfig(nodeCtx, rawCli, basePolicy, step, func(talosconfig.Container) (configpatcher.Patch, error) {
			return configpatcher.LoadPatch([]byte(`cluster:
  apiServer:
    image: registry.k8s.io/kube-apiserver:v1.34.0
  inlineManifests:
    - name: rogue
      contents: "apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: rogue\n"
`))
		})
		if err == nil || !strings.Contains(err.Error(), "cluster.inlineManifests") {
			t.Fatalf("expected inlineManifests patch to be rejected, got %v", err)
		}
		if applyCalls != 0 {
			t.Fatalf("expected zero ApplyConfiguration calls for rejected diff, got %d", applyCalls)
		}

		// A valid image-only patch passes and calls ApplyConfiguration once.
		err = patchTalosNodeConfig(nodeCtx, rawCli, basePolicy, step, func(talosconfig.Container) (configpatcher.Patch, error) {
			return configpatcher.LoadPatch([]byte(`cluster:
  apiServer:
    image: registry.k8s.io/kube-apiserver:v1.34.0
`))
		})
		if err != nil {
			t.Fatalf("expected valid image-only patch to pass, got %v", err)
		}
		if applyCalls != 1 {
			t.Fatalf("expected 1 ApplyConfiguration call for valid diff, got %d", applyCalls)
		}
	})
}

func newClientTLSConfig(t *testing.T, pki testPKI, role string) *tls.Config {
	t.Helper()
	factory := newLiveFactory(t, pki, nil)
	cli, cleanup, err := factory.ForRole(context.Background(), role, "jita:test", time.Now().Add(time.Minute), []string{"127.0.0.1:50000"}, pki.caCertPEM)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(cleanup)
	return cli.(*liveClient).tlsCfg
}

func TestRPCGuardImagePull(t *testing.T) {
	ctx := context.Background()
	pki := newTestPKI(t)
	addr := startFakeTalosServer(t, pki, &fakeMachineServer{version: "v1.14.8"})
	factory := newLiveFactory(t, pki, nil)
	cli, cleanup, err := factory.ForRole(ctx, talos.RoleAdmin, "jita:imgpull-guard", time.Now().Add(time.Minute), []string{addr, "127.0.0.2:50000"}, pki.caCertPEM)
	if err != nil {
		t.Fatal(err)
	}
	defer cleanup()
	lc := cli.(*liveClient)

	policy, err := newUpgradeK8sPayloadPolicy("1.34.0", []string{"127.0.0.1"})
	if err != nil {
		t.Fatal(err)
	}
	var mutateCalls int
	defer lc.guard.withUpgradeK8sOperation(policy, func(context.Context) error {
		mutateCalls++
		return nil
	})()

	cpCtx := talosclient.WithNode(ctx, "127.0.0.1")
	workerCtx := talosclient.WithNode(ctx, "127.0.0.2")
	const apiImage = "registry.k8s.io/kube-apiserver:v1.34.0"
	const slimImage = "ghcr.io/siderolabs/kubelet:v1.34.0-slim"
	const fatImage = "ghcr.io/siderolabs/kubelet:v1.34.0-fat"
	apiStep := upgradeK8sImagePull{"127.0.0.1", common.ContainerdNamespace_NS_CRI, apiImage}
	workerStep := upgradeK8sImagePull{"127.0.0.2", common.ContainerdNamespace_NS_SYSTEM, slimImage}
	cpKubeletStep := upgradeK8sImagePull{"127.0.0.1", common.ContainerdNamespace_NS_SYSTEM, fatImage}
	cpPullCtx := context.WithValue(cpCtx, upgradeK8sImagePullKey{}, apiStep)
	workerPullCtx := context.WithValue(workerCtx, upgradeK8sImagePullKey{}, workerStep)

	for _, tc := range []struct {
		name string
		ctx  context.Context
		ns   common.ContainerdNamespace
		ref  string
	}{
		{"missing expectation", cpCtx, common.ContainerdNamespace_NS_CRI, apiImage},
		{"wrong component", cpPullCtx, common.ContainerdNamespace_NS_CRI, "registry.k8s.io/kube-scheduler:v1.34.0"},
		{"wrong kubelet flavor for node", workerPullCtx, common.ContainerdNamespace_NS_SYSTEM, fatImage},
		{"wrong node", context.WithValue(cpCtx, upgradeK8sImagePullKey{}, workerStep), common.ContainerdNamespace_NS_SYSTEM, slimImage},
	} {
		t.Run("reject "+tc.name, func(t *testing.T) {
			//nolint:staticcheck // testing guarded MachineClient.ImagePull boundary
			err := lc.raw.ImagePull(tc.ctx, tc.ns, tc.ref)
			if err == nil || !strings.Contains(err.Error(), "guardrails") {
				t.Fatalf("expected %s to be blocked by guardrails, got %v", tc.name, err)
			}
		})
	}

	for _, tc := range []struct {
		name string
		host string
		ns   common.ContainerdNamespace
		ref  string
	}{
		{"wrong version tag", "127.0.0.1", common.ContainerdNamespace_NS_CRI, "registry.k8s.io/kube-apiserver:v1.35.0"},
		{"kube-proxy image", "127.0.0.1", common.ContainerdNamespace_NS_CRI, "registry.k8s.io/kube-proxy:v1.34.0"},
		{"noncanonical image", "127.0.0.1", common.ContainerdNamespace_NS_CRI, "example.invalid/kube-apiserver:v1.34.0"},
		{"apiserver in NS_SYSTEM", "127.0.0.1", common.ContainerdNamespace_NS_SYSTEM, apiImage},
		{"kubelet in NS_CRI", "127.0.0.1", common.ContainerdNamespace_NS_CRI, slimImage},
		{"NS_UNKNOWN", "127.0.0.1", common.ContainerdNamespace_NS_UNKNOWN, apiImage},
		{"control-plane image on worker", "127.0.0.2", common.ContainerdNamespace_NS_CRI, apiImage},
	} {
		t.Run("reject matching expectation for "+tc.name, func(t *testing.T) {
			nodeCtx := talosclient.WithNode(ctx, tc.host)
			pullCtx := context.WithValue(nodeCtx, upgradeK8sImagePullKey{}, upgradeK8sImagePull{tc.host, tc.ns, tc.ref})
			//nolint:staticcheck // testing guarded MachineClient.ImagePull boundary
			if err := lc.raw.ImagePull(pullCtx, tc.ns, tc.ref); err == nil || !strings.Contains(err.Error(), "rejected by controller guardrails") {
				t.Fatalf("expected the upgrade policy to block the matching expectation, got %v", err)
			}
		})
	}
	if mutateCalls != 0 {
		t.Fatalf("expected zero onMutate calls for rejected ImagePull requests, got %d", mutateCalls)
	}

	for _, tc := range []struct {
		name string
		ctx  context.Context
		ns   common.ContainerdNamespace
		ref  string
	}{
		{"apiserver in NS_CRI on CP", cpPullCtx, common.ContainerdNamespace_NS_CRI, apiImage},
		{"kubelet-slim in NS_SYSTEM on worker", workerPullCtx, common.ContainerdNamespace_NS_SYSTEM, slimImage},
		{"kubelet-fat in NS_SYSTEM on CP", context.WithValue(cpCtx, upgradeK8sImagePullKey{}, cpKubeletStep), common.ContainerdNamespace_NS_SYSTEM, fatImage},
	} {
		//nolint:staticcheck // testing guarded MachineClient.ImagePull boundary
		err := lc.raw.ImagePull(tc.ctx, tc.ns, tc.ref)
		if err != nil {
			t.Fatalf("expected approved ImagePull %s to pass guardrails, got %v", tc.name, err)
		}
	}
	if mutateCalls != 3 {
		t.Fatalf("expected 3 onMutate calls for approved ImagePull requests, got %d", mutateCalls)
	}

	// COSI Get MachineConfig with non-active ID ("persistent") is blocked.
	cosiClient := cosiapi.NewStateClient(lc.raw.Conn())
	if _, err := cosiClient.Get(cpCtx, &cosiapi.GetRequest{
		Namespace: taloscfg.NamespaceName,
		Type:      taloscfg.MachineConfigType,
		Id:        taloscfg.PersistentID,
	}); err == nil || !strings.Contains(err.Error(), "guardrails") {
		t.Fatalf("expected COSI Get persistent MachineConfig to be blocked, got %v", err)
	}

}

func TestUpgradeK8sKubeProxySkewPreflight(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	pki := newTestPKI(t)

	kubeProxyPod := func(name, nodeName, image string) corev1.Pod {
		p := podOnNode(name, nodeName, "kube-proxy", image)
		p.Labels = map[string]string{"k8s-app": "kube-proxy"}
		return p
	}

	t.Run("refuses upgrade that leaves deployed kube-proxy four minors behind", func(t *testing.T) {
		coreState := inmem.NewState()
		seedHealthyCOSIRolloutResources(t, ctx, coreState, "v1.35.0")
		svc := &fakeMachineServer{version: "v1.14.8"}
		addr := startFakeTalosServerWithCOSI(t, pki, svc, cosipbserver.NewState(coreState))

		kubeCfg, _ := startFakeK8sAPIServerWithSSAR(t,
			[]corev1.Node{k8sNodeWithIP("cp-1", "127.0.0.1", "v1.35.0", true)},
			[]corev1.Pod{
				cpPod("kube-apiserver-cp-1", "kube-apiserver", "registry.k8s.io/kube-apiserver:v1.35.0"),
				cpPod("kube-controller-manager-cp-1", "kube-controller-manager", "registry.k8s.io/kube-controller-manager:v1.35.0"),
				cpPod("kube-scheduler-cp-1", "kube-scheduler", "registry.k8s.io/kube-scheduler:v1.35.0"),
				kubeProxyPod("kube-proxy-cp-1", "cp-1", "registry.k8s.io/kube-proxy:v1.32.0"),
			},
			nil,
		)
		factory := newLiveFactory(t, pki, kubeCfg)
		cli, cleanup, err := factory.ForRole(ctx, talos.RoleAdmin, "jita:proxy-skew", time.Now().Add(time.Minute), []string{addr}, pki.caCertPEM)
		if err != nil {
			t.Fatal(err)
		}
		defer cleanup()

		_, _, err = cli.UpgradeK8s(ctx, UpgradeK8sRequest{
			ControlPlaneEndpoint: addr,
			AllowedEndpoints:     map[string]string{"cp-1": addr},
			ToVersion:            "v1.36.0",
			DryRun:               false,
			MaxMinorStep:         1,
		})
		if err == nil || !errors.Is(err, errNotDispatched) {
			t.Fatalf("expected errNotDispatched rejection for skewed kube-proxy, got %v", err)
		}
		for _, want := range []string{"kube-proxy", "v1.32.0", "sync manifests first", "talosctl upgrade-k8s"} {
			if !strings.Contains(err.Error(), want) {
				t.Fatalf("error %q missing %q", err.Error(), want)
			}
		}
		if len(svc.calledMethods) != 0 {
			t.Fatalf("expected zero Talos RPCs when kube-proxy skew preflight fails, got %v", svc.calledMethods)
		}
	})

	t.Run("refuses upgrade when deployed kube-proxy would be two minors behind", func(t *testing.T) {
		coreState := inmem.NewState()
		seedHealthyCOSIRolloutResources(t, ctx, coreState, "v1.34.0")
		svc := &fakeMachineServer{version: "v1.14.8"}
		addr := startFakeTalosServerWithCOSI(t, pki, svc, cosipbserver.NewState(coreState))

		kubeCfg, _ := startFakeK8sAPIServerWithSSAR(t,
			[]corev1.Node{k8sNodeWithIP("cp-1", "127.0.0.1", "v1.34.0", true)},
			[]corev1.Pod{
				cpPod("kube-apiserver-cp-1", "kube-apiserver", "registry.k8s.io/kube-apiserver:v1.34.0"),
				cpPod("kube-controller-manager-cp-1", "kube-controller-manager", "registry.k8s.io/kube-controller-manager:v1.34.0"),
				cpPod("kube-scheduler-cp-1", "kube-scheduler", "registry.k8s.io/kube-scheduler:v1.34.0"),
				kubeProxyPod("kube-proxy-cp-1", "cp-1", "registry.k8s.io/kube-proxy:v1.33.1"),
			},
			nil,
		)
		factory := newLiveFactory(t, pki, kubeCfg)
		cli, cleanup, err := factory.ForRole(ctx, talos.RoleReader, "jita:proxy-skew-2", time.Now().Add(time.Minute), []string{addr}, pki.caCertPEM)
		if err != nil {
			t.Fatal(err)
		}
		defer cleanup()

		_, _, err = cli.UpgradeK8s(ctx, UpgradeK8sRequest{
			ControlPlaneEndpoint: addr,
			AllowedEndpoints:     map[string]string{"cp-1": addr},
			ToVersion:            "v1.35.0",
			DryRun:               true,
			MaxMinorStep:         1,
		})
		if err == nil || !errors.Is(err, errNotDispatched) || !strings.Contains(err.Error(), "sync manifests first") {
			t.Fatalf("expected kube-proxy skew rejection telling maintainer to sync manifests first, got %v", err)
		}
	})

	t.Run("allows cluster with kube-proxy disabled (Cilium kube-proxy replacement)", func(t *testing.T) {
		coreState := inmem.NewState()
		seedHealthyCOSIRolloutResources(t, ctx, coreState, "v1.35.0")
		svc := &fakeMachineServer{version: "v1.14.8"}
		addr := startFakeTalosServerWithCOSI(t, pki, svc, cosipbserver.NewState(coreState))

		// No kube-proxy pods in kube-system at all.
		kubeCfg, _ := startFakeK8sAPIServerWithSSAR(t,
			[]corev1.Node{k8sNodeWithIP("cp-1", "127.0.0.1", "v1.35.0", true)},
			[]corev1.Pod{
				cpPod("kube-apiserver-cp-1", "kube-apiserver", "registry.k8s.io/kube-apiserver:v1.35.0"),
				cpPod("kube-controller-manager-cp-1", "kube-controller-manager", "registry.k8s.io/kube-controller-manager:v1.35.0"),
				cpPod("kube-scheduler-cp-1", "kube-scheduler", "registry.k8s.io/kube-scheduler:v1.35.0"),
			},
			nil,
		)
		factory := newLiveFactory(t, pki, kubeCfg)
		cli, cleanup, err := factory.ForRole(ctx, talos.RoleReader, "jita:no-kube-proxy", time.Now().Add(time.Minute), []string{addr}, pki.caCertPEM)
		if err != nil {
			t.Fatal(err)
		}
		defer cleanup()

		fromVer, _, err := cli.UpgradeK8s(ctx, UpgradeK8sRequest{
			ControlPlaneEndpoint: addr,
			AllowedEndpoints:     map[string]string{"cp-1": addr},
			ToVersion:            "v1.36.0",
			DryRun:               true,
			MaxMinorStep:         1,
		})
		if err != nil {
			t.Fatalf("expected cluster without kube-proxy to pass preflight, got %v", err)
		}
		if fromVer != "v1.35.0" {
			t.Fatalf("fromVer = %q, want v1.35.0", fromVer)
		}
	})
}

func TestUpgradeStaticPodWaitsForExactTargetImageIgnoringUnrelatedRevisions(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	pki := newTestPKI(t)

	coreState := inmem.NewState()
	const baseYAML = `version: v1alpha1
machine:
  type: controlplane
cluster:
  controlPlane:
    endpoint: https://10.0.0.1:6443
  apiServer:
    image: registry.k8s.io/kube-apiserver:v1.33.1
`
	mcProvider, err := configloader.NewFromBytes([]byte(baseYAML))
	if err != nil {
		t.Fatal(err)
	}
	if err := coreState.Create(ctx, taloscfg.NewMachineConfig(mcProvider)); err != nil {
		t.Fatal(err)
	}
	apiCfg := talosk8sres.NewAPIServerConfig(talosk8sres.FinalPrefix + "kube-apiserver")
	apiCfg.TypedSpec().Image = "registry.k8s.io/kube-apiserver:v1.33.1"
	if err := coreState.Create(ctx, apiCfg); err != nil {
		t.Fatal(err)
	}

	makeMirrorPod := func(rv, cfgVer, image string) *corev1.Pod {
		return &corev1.Pod{
			TypeMeta: metav1.TypeMeta{APIVersion: "v1", Kind: "Pod"},
			ObjectMeta: metav1.ObjectMeta{
				Name:            "kube-apiserver-cp-1",
				Namespace:       "kube-system",
				ResourceVersion: rv,
				Labels:          map[string]string{"k8s-app": "kube-apiserver"},
				Annotations:     map[string]string{constants.AnnotationStaticPodConfigVersion: cfgVer},
			},
			Spec: corev1.PodSpec{
				NodeName:   "cp-1",
				Containers: []corev1.Container{{Name: "kube-apiserver", Image: image}},
			},
			Status: corev1.PodStatus{
				Phase:      corev1.PodRunning,
				HostIP:     "127.0.0.1",
				Conditions: []corev1.PodCondition{{Type: corev1.PodReady, Status: corev1.ConditionTrue}},
				ContainerStatuses: []corev1.ContainerStatus{{
					Name:  "kube-apiserver",
					Image: image,
					Ready: true,
					State: corev1.ContainerState{Running: &corev1.ContainerStateRunning{}},
				}},
			},
		}
	}

	var podMu sync.Mutex
	currentPod := makeMirrorPod("1", "1", "registry.k8s.io/kube-apiserver:v1.33.1")
	watchEvents := make(chan watch.Event, 8)
	watchReady := make(chan struct{})
	var watchReadyOnce sync.Once

	mux := http.NewServeMux()
	mux.HandleFunc("/api/v1/namespaces/kube-system/pods", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("watch") == "true" {
			w.Header().Set("Content-Type", "application/json")
			f, hasFlusher := w.(http.Flusher)
			enc := json.NewEncoder(w)
			sendEvent := func(evType watch.EventType, obj any) error {
				wire := struct {
					Type   watch.EventType `json:"type"`
					Object any             `json:"object"`
				}{Type: evType, Object: obj}
				if err := enc.Encode(wire); err != nil {
					return err
				}
				if hasFlusher {
					f.Flush()
				}
				return nil
			}
			if r.URL.Query().Get("sendInitialEvents") == "true" {
				podMu.Lock()
				p := currentPod.DeepCopy()
				podMu.Unlock()
				if err := sendEvent(watch.Added, p); err != nil {
					return
				}
				bookmark := &corev1.Pod{
					TypeMeta: metav1.TypeMeta{APIVersion: "v1", Kind: "Pod"},
					ObjectMeta: metav1.ObjectMeta{
						ResourceVersion: p.ResourceVersion,
						Annotations:     map[string]string{metav1.InitialEventsAnnotationKey: "true"},
					},
				}
				if err := sendEvent(watch.Bookmark, bookmark); err != nil {
					return
				}
			} else if hasFlusher {
				f.Flush()
			}
			watchReadyOnce.Do(func() { close(watchReady) })
			for {
				select {
				case <-r.Context().Done():
					return
				case ev := <-watchEvents:
					if err := sendEvent(ev.Type, ev.Object); err != nil {
						return
					}
				}
			}
		}
		podMu.Lock()
		p := currentPod.DeepCopy()
		podMu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(&corev1.PodList{
			TypeMeta: metav1.TypeMeta{APIVersion: "v1", Kind: "PodList"},
			ListMeta: metav1.ListMeta{ResourceVersion: p.ResourceVersion},
			Items:    []corev1.Pod{*p},
		})
	})
	k8sSrv := httptest.NewServer(mux)
	defer k8sSrv.Close()

	innerK8s, err := gok8s.NewForConfig(&rest.Config{Host: k8sSrv.URL, ContentType: "application/json"})
	if err != nil {
		t.Fatal(err)
	}
	k8sCli := &talosk8sclient.Client{Client: innerK8s}
	defer func() { _ = k8sCli.Close() }()

	applyStarted := make(chan struct{})
	srv := &fakeMachineServer{
		version: "v1.14.8",
		onApplyConfig: func(context.Context, *machine.ApplyConfigurationRequest) (*machine.ApplyConfigurationResponse, error) {
			close(applyStarted)
			return &machine.ApplyConfigurationResponse{}, nil
		},
	}
	addr := startFakeTalosServerWithCOSI(t, pki, srv, cosipbserver.NewState(coreState))
	rawCli, err := talosclient.New(ctx,
		talosclient.WithTLSConfig(newClientTLSConfig(t, pki, talos.RoleAdmin)),
		talosclient.WithEndpoints(addr),
	)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = rawCli.Close() }()

	policy, err := newUpgradeK8sPayloadPolicy("1.34.0", []string{"127.0.0.1"})
	if err != nil {
		t.Fatal(err)
	}
	doneCh := make(chan error, 1)
	go func() {
		doneCh <- upgradeStaticPodOnNode(ctx, k8sCli, rawCli, kubeAPIServer, "127.0.0.1", "1.33.1", policy, func(string, ...any) {})
	}()

	select {
	case <-applyStarted:
	case err := <-doneCh:
		t.Fatalf("upgradeStaticPodOnNode returned early before ApplyConfiguration: %v", err)
	case <-ctx.Done():
		t.Fatal("timed out waiting for ApplyConfiguration")
	}

	// 1. Emit an unrelated COSI reconciliation (version 2, STILL v1.33.1) AND
	// update the Ready mirror pod in K8s to annotation "2" STILL running v1.33.1.
	cur, err := coreState.Get(ctx, cosires.NewMetadata(talosk8sres.ControlPlaneNamespaceName, talosk8sres.APIServerConfigType, talosk8sres.FinalPrefix+"kube-apiserver", cosires.VersionUndefined))
	if err != nil {
		t.Fatal(err)
	}
	unrelated := cur.DeepCopy().(*talosk8sres.APIServerConfig)
	if err := coreState.Update(ctx, unrelated); err != nil {
		t.Fatal(err)
	}
	podV2Old := makeMirrorPod("2", unrelated.Metadata().Version().String(), "registry.k8s.io/kube-apiserver:v1.33.1")
	podMu.Lock()
	currentPod = podV2Old
	podMu.Unlock()

	// Must NOT advance on the unrelated revision.
	select {
	case err := <-doneCh:
		t.Fatalf("upgradeStaticPodOnNode advanced prematurely on unrelated v1.33.1 revision: err=%v", err)
	case <-time.After(150 * time.Millisecond):
	}

	// 2. Now emit the target COSI update (version 3, image v1.34.0), while the
	// Ready mirror pod carries annotation "3" STILL running v1.33.1.
	targetCfg := unrelated.DeepCopy().(*talosk8sres.APIServerConfig)
	targetCfg.TypedSpec().Image = "registry.k8s.io/kube-apiserver:v1.34.0"
	podV3WrongImg := makeMirrorPod("3", "3", "registry.k8s.io/kube-apiserver:v1.33.1")
	podMu.Lock()
	currentPod = podV3WrongImg
	podMu.Unlock()
	if err := coreState.Update(ctx, targetCfg); err != nil {
		t.Fatal(err)
	}
	select {
	case <-watchReady:
	case <-ctx.Done():
		t.Fatal("timed out waiting for K8s pod watch")
	}
	podV3WrongImgExact := makeMirrorPod("3", targetCfg.Metadata().Version().String(), "registry.k8s.io/kube-apiserver:v1.33.1")
	podMu.Lock()
	currentPod = podV3WrongImgExact
	podMu.Unlock()
	watchEvents <- watch.Event{Type: watch.Modified, Object: podV3WrongImgExact}

	// Must STILL NOT advance while the mirror pod is running v1.33.1.
	select {
	case err := <-doneCh:
		t.Fatalf("upgradeStaticPodOnNode advanced prematurely while mirror pod still ran v1.33.1: err=%v", err)
	case <-time.After(150 * time.Millisecond):
	}

	// 3. Finally emit the Ready mirror pod running exact target image v1.34.0.
	podV3Target := makeMirrorPod("4", targetCfg.Metadata().Version().String(), "registry.k8s.io/kube-apiserver:v1.34.0")
	podMu.Lock()
	currentPod = podV3Target
	podMu.Unlock()
	watchEvents <- watch.Event{Type: watch.Modified, Object: podV3Target}

	select {
	case err := <-doneCh:
		if err != nil {
			t.Fatalf("expected upgradeStaticPodOnNode to succeed once target image is Ready, got %v", err)
		}
	case <-ctx.Done():
		t.Fatal("timed out waiting for upgradeStaticPodOnNode to complete")
	}
}

type nodeRoutingCOSIServer struct {
	cosiapi.StateServer
	byNode map[string]cosiapi.StateServer
}

func (s *nodeRoutingCOSIServer) route(ctx context.Context) cosiapi.StateServer {
	if md, ok := metadata.FromIncomingContext(ctx); ok {
		for _, k := range []string{"node", "nodes"} {
			if vals := md.Get(k); len(vals) > 0 {
				if srv, found := s.byNode[talos.EndpointHost(vals[0])]; found {
					return srv
				}
			}
		}
	}
	for _, srv := range s.byNode {
		return srv
	}
	return nil
}

func (s *nodeRoutingCOSIServer) Get(ctx context.Context, req *cosiapi.GetRequest) (*cosiapi.GetResponse, error) {
	return s.route(ctx).Get(ctx, req)
}

func (s *nodeRoutingCOSIServer) List(req *cosiapi.ListRequest, stream cosiapi.State_ListServer) error {
	return s.route(stream.Context()).List(req, stream)
}

func (s *nodeRoutingCOSIServer) Watch(req *cosiapi.WatchRequest, stream cosiapi.State_WatchServer) error {
	return s.route(stream.Context()).Watch(req, stream)
}

func TestUpgradeK8sDryRunAndLiveReadinessPreflight(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	pki := newTestPKI(t)

	cpState := inmem.NewState()
	seedHealthyCOSIRolloutResources(t, ctx, cpState, "v1.33.1")

	workerState := inmem.NewState()
	unhealthyKubelet := talosv1alpha1.NewService("kubelet")
	unhealthyKubelet.TypedSpec().Running = true
	unhealthyKubelet.TypedSpec().Healthy = false
	if err := workerState.Create(ctx, unhealthyKubelet); err != nil {
		t.Fatal(err)
	}
	workerKubeletSpec := talosk8sres.NewKubeletSpec(talosk8sres.NamespaceName, "kubelet")
	workerKubeletSpec.TypedSpec().Image = "ghcr.io/siderolabs/kubelet:v1.33.1"
	if err := workerState.Create(ctx, workerKubeletSpec); err != nil {
		t.Fatal(err)
	}

	router := &nodeRoutingCOSIServer{
		byNode: map[string]cosiapi.StateServer{
			"127.0.0.1": cosipbserver.NewState(cpState),
			"127.0.0.2": cosipbserver.NewState(workerState),
		},
	}
	svc := &fakeMachineServer{version: "v1.14.8"}
	addr := startFakeTalosServerWithCOSI(t, pki, svc, router)

	// Both Kubernetes nodes report Ready even though worker-1's Talos kubelet
	// health probe is unhealthy.
	kubeCfg, _ := startFakeK8sAPIServerWithSSAR(t,
		[]corev1.Node{
			k8sNodeWithIP("cp-1", "127.0.0.1", "v1.33.1", true),
			k8sNodeWithIP("worker-1", "127.0.0.2", "v1.33.1", false),
		},
		[]corev1.Pod{
			cpPod("kube-apiserver-cp-1", "kube-apiserver", "registry.k8s.io/kube-apiserver:v1.33.1"),
			cpPod("kube-controller-manager-cp-1", "kube-controller-manager", "registry.k8s.io/kube-controller-manager:v1.33.1"),
			cpPod("kube-scheduler-cp-1", "kube-scheduler", "registry.k8s.io/kube-scheduler:v1.33.1"),
		},
		nil,
	)

	factory := newLiveFactory(t, pki, kubeCfg)
	req := UpgradeK8sRequest{
		ControlPlaneEndpoint: addr,
		AllowedEndpoints: map[string]string{
			"cp-1":     addr,
			"worker-1": "127.0.0.2:50000",
		},
		ToVersion:    "v1.34.0",
		MaxMinorStep: 1,
	}

	// 1. Dry-run MUST catch worker-1's unhealthy kubelet service.
	readerCli, readerCleanup, err := factory.ForRole(ctx, talos.RoleReader, "jita:dryrun-unhealthy", time.Now().Add(time.Minute), []string{addr, "127.0.0.2:50000"}, pki.caCertPEM)
	if err != nil {
		t.Fatal(err)
	}
	defer readerCleanup()

	dryReq := req
	dryReq.DryRun = true
	_, _, err = readerCli.UpgradeK8s(ctx, dryReq)
	if err == nil || !errors.Is(err, errNotDispatched) || !strings.Contains(err.Error(), "127.0.0.2") || !strings.Contains(err.Error(), "kubelet service") {
		t.Fatalf("expected dry-run to reject unhealthy worker-1 kubelet with errNotDispatched, got %v", err)
	}

	// 2. Live run MUST ALSO abort in preflight BEFORE any ImagePull or ApplyConfiguration.
	adminCli, adminCleanup, err := factory.ForRole(ctx, talos.RoleAdmin, "jita:live-unhealthy", time.Now().Add(time.Minute), []string{addr, "127.0.0.2:50000"}, pki.caCertPEM)
	if err != nil {
		t.Fatal(err)
	}
	defer adminCleanup()

	liveReq := req
	liveReq.DryRun = false
	_, _, err = adminCli.UpgradeK8s(ctx, liveReq)
	if err == nil || !errors.Is(err, errNotDispatched) || !strings.Contains(err.Error(), "kubelet service") {
		t.Fatalf("expected live preflight to reject unhealthy worker-1 kubelet with errNotDispatched, got %v", err)
	}
	for _, mut := range []string{"ImagePull", "ApplyConfiguration"} {
		if slices.Contains(svc.calledMethods, mut) {
			t.Fatalf("live preflight must abort before %s when worker kubelet is unhealthy (called: %v)", mut, svc.calledMethods)
		}
	}

	// Fix worker kubelet health, then check that dry-run can see a missing
	// StaticPod without reading the sensitive config used to render it.
	curSvc, err := workerState.Get(ctx, cosires.NewMetadata(talosv1alpha1.NamespaceName, talosv1alpha1.ServiceType, "kubelet", cosires.VersionUndefined))
	if err != nil {
		t.Fatal(err)
	}
	healthySvc := curSvc.DeepCopy().(*talosv1alpha1.Service)
	healthySvc.TypedSpec().Healthy = true
	if err := workerState.Update(ctx, healthySvc); err != nil {
		t.Fatal(err)
	}

	staticPod := talosk8sres.NewStaticPod(talosk8sres.NamespaceName, kubeAPIServer)
	if err := cpState.Destroy(ctx, staticPod.Metadata()); err != nil {
		t.Fatal(err)
	}
	_, _, err = readerCli.UpgradeK8s(ctx, dryReq)
	if err == nil || !errors.Is(err, errNotDispatched) || !strings.Contains(err.Error(), "kube-apiserver") {
		t.Fatalf("expected dry-run to reject missing StaticPod rollout resource, got %v", err)
	}

	if err := cpState.Create(ctx, staticPod); err != nil {
		t.Fatal(err)
	}
	fromVer, summary, err := readerCli.UpgradeK8s(ctx, dryReq)
	if err != nil {
		t.Fatalf("expected dry-run to succeed once kubelet is healthy and rollout resources exist, got %v", err)
	}
	if fromVer != "v1.33.1" || !strings.Contains(summary, "1 control-plane, 1 worker") {
		t.Fatalf("unexpected dry-run result: fromVer=%q summary=%q", fromVer, summary)
	}

	readerRaw, err := talosclient.New(ctx, talosclient.WithTLSConfig(newClientTLSConfig(t, pki, talos.RoleReader)), talosclient.WithEndpoints(addr))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = readerRaw.Close() })
	apiMD := talosk8sres.NewAPIServerConfig(talosk8sres.FinalAPIServerConfigID).Metadata()
	for _, md := range []*cosires.Metadata{apiMD, workerKubeletSpec.Metadata()} {
		if _, err := readerRaw.COSI.Get(talosclient.WithNode(ctx, "127.0.0.1"), md); status.Code(err) != codes.PermissionDenied {
			t.Fatalf("expected fake Talos to deny os:reader access to %s, got %v", md.Type(), err)
		}
	}
	if err := cpState.Destroy(ctx, apiMD); err != nil {
		t.Fatal(err)
	}
	_, _, err = adminCli.UpgradeK8s(ctx, liveReq)
	if err == nil || !errors.Is(err, errNotDispatched) || !strings.Contains(err.Error(), "configuration for service \"kube-apiserver\"") {
		t.Fatalf("expected live run to reject missing APIServerConfig before mutations, got %v", err)
	}
}
