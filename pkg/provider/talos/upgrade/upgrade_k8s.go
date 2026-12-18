package upgrade

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"reflect"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/cosi-project/runtime/pkg/resource"
	"github.com/cosi-project/runtime/pkg/safe"
	cosistate "github.com/cosi-project/runtime/pkg/state"
	talosk8sclient "github.com/siderolabs/talos/pkg/kubernetes"
	"github.com/siderolabs/talos/pkg/machinery/api/common"
	machineapi "github.com/siderolabs/talos/pkg/machinery/api/machine"
	talosclient "github.com/siderolabs/talos/pkg/machinery/client"
	talosconfig "github.com/siderolabs/talos/pkg/machinery/config"
	"github.com/siderolabs/talos/pkg/machinery/config/configloader"
	"github.com/siderolabs/talos/pkg/machinery/config/configpatcher"
	"github.com/siderolabs/talos/pkg/machinery/config/encoder"
	"github.com/siderolabs/talos/pkg/machinery/config/generate/stdpatches"
	"github.com/siderolabs/talos/pkg/machinery/constants"
	taloscfg "github.com/siderolabs/talos/pkg/machinery/resources/config"
	talosk8sres "github.com/siderolabs/talos/pkg/machinery/resources/k8s"
	talosv1alpha1 "github.com/siderolabs/talos/pkg/machinery/resources/v1alpha1"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	k8syaml "k8s.io/apimachinery/pkg/util/yaml"
	"k8s.io/client-go/informers"
	"k8s.io/client-go/tools/cache"
	sigsyaml "sigs.k8s.io/yaml"

	"github.com/axolotlcloud/jita/pkg/provider/talos"
)

const (
	kubeSystemNamespace   = "kube-system"
	kubeAPIServer         = "kube-apiserver"
	kubeControllerManager = "kube-controller-manager"
	kubeScheduler         = "kube-scheduler"
	kubeletServiceID      = "kubelet"

	staticPodRolloutTimeout = 5 * time.Minute
	kubeletNodeWaitTimeout  = 3 * time.Minute
	kubeletNodePollInterval = 10 * time.Second
)

var (
	errConfigNotFound = errors.New("service configuration not found")
	errUpdateSkipped  = errors.New("update skipped")
)

func prePullUpgradeK8sImages(
	ctx context.Context,
	cpRaw *talosclient.Client,
	controlPlaneNodes []string,
	workerNodes []string,
	toVersion string,
	logf func(string, ...any),
) error {
	for _, imageRef := range []string{
		fmt.Sprintf("%s:v%s", constants.KubernetesAPIServerImage, toVersion),
		fmt.Sprintf("%s:v%s", constants.KubernetesControllerManagerImage, toVersion),
		fmt.Sprintf("%s:v%s", constants.KubernetesSchedulerImage, toVersion),
	} {
		for _, node := range controlPlaneNodes {
			logf(" > %q: pre-pulling %s", node, imageRef)
			//nolint:staticcheck // MachineClient.ImagePull is required for compatibility with Talos < 1.14 nodes.
			if err := cpRaw.ImagePull(talosclient.WithNode(ctx, node), common.ContainerdNamespace_NS_CRI, imageRef); err != nil {
				if status.Code(err) == codes.Unimplemented {
					logf(" < %q: not implemented, skipping", node)
					continue
				}
				return fmt.Errorf("error pre-pulling %s on %s: %w", imageRef, node, err)
			}
		}
	}

	for _, node := range slices.Concat(controlPlaneNodes, workerNodes) {
		kubeletSpec, err := safe.StateGet[*talosk8sres.KubeletSpec](
			talosclient.WithNode(ctx, node),
			cpRaw.COSI,
			resource.NewMetadata(talosk8sres.NamespaceName, talosk8sres.KubeletSpecType, kubeletServiceID, resource.VersionUndefined),
		)
		if err != nil {
			return fmt.Errorf("error fetching kubelet spec on node %s: %w", node, err)
		}

		imageRef := targetKubeletImage(kubeletSpec.TypedSpec().Image, toVersion)

		logf(" > %q: pre-pulling %s", node, imageRef)
		//nolint:staticcheck // MachineClient.ImagePull is required for compatibility with Talos < 1.14 nodes.
		if err := cpRaw.ImagePull(talosclient.WithNode(ctx, node), common.ContainerdNamespace_NS_SYSTEM, imageRef); err != nil {
			if status.Code(err) == codes.Unimplemented {
				logf(" < %q: not implemented, skipping", node)
				continue
			}
			return fmt.Errorf("error pre-pulling %s on %s: %w", imageRef, node, err)
		}
	}

	return nil
}

func upgradeControlPlaneStaticPod(
	ctx context.Context,
	k8sClient *talosk8sclient.Client,
	cpRaw *talosclient.Client,
	service string,
	controlPlaneNodes []string,
	fromVersion string,
	toVersion string,
	logf func(string, ...any),
) error {
	logf("updating %q to version %q", service, toVersion)
	for _, node := range controlPlaneNodes {
		if err := upgradeStaticPodOnNode(ctx, k8sClient, cpRaw, service, node, fromVersion, toVersion, logf); err != nil {
			return fmt.Errorf("error updating node %q: %w", node, err)
		}
	}
	return nil
}

func controlPlaneConfigResourceType(service string) (resource.Type, error) {
	switch service {
	case kubeAPIServer:
		return talosk8sres.APIServerConfigType, nil
	case kubeControllerManager:
		return talosk8sres.ControllerManagerConfigType, nil
	case kubeScheduler:
		return talosk8sres.SchedulerConfigType, nil
	default:
		return "", fmt.Errorf("unsupported control-plane service %q", service)
	}
}

func watchControlPlaneConfigResource(
	ctx context.Context,
	cpRaw *talosclient.Client,
	md resource.Metadata,
) (<-chan cosistate.Event, resource.Resource, context.CancelFunc, error) {
	watchCtx, watchCancel := context.WithCancel(ctx)
	watchCh := make(chan cosistate.Event)
	if err := cpRaw.COSI.Watch(watchCtx, md, watchCh); err != nil {
		watchCancel()
		return nil, nil, nil, fmt.Errorf("error watching service configuration %q: %w", md.ID(), err)
	}

	var ev cosistate.Event
	select {
	case ev = <-watchCh:
	case <-ctx.Done():
		watchCancel()
		return nil, nil, nil, ctx.Err()
	}

	switch ev.Type {
	case cosistate.Created:
		return watchCh, ev.Resource, watchCancel, nil
	case cosistate.Destroyed:
		watchCancel()
		return nil, nil, nil, errConfigNotFound
	case cosistate.Errored:
		watchCancel()
		return nil, nil, nil, fmt.Errorf("error watching service configuration %q: %w", md.ID(), ev.Error)
	default:
		watchCancel()
		return nil, nil, nil, fmt.Errorf("unexpected event type %d watching %q", ev.Type, md.ID())
	}
}

// watchControlPlaneConfig watches the control-plane component configuration
// resource the node renders the static pod from: Talos 1.14+ uses the "final-"
// prefixed resource while older Talos versions use the non-prefixed resource.
func watchControlPlaneConfig(
	ctx context.Context,
	cpRaw *talosclient.Client,
	service string,
) (<-chan cosistate.Event, resource.Resource, context.CancelFunc, error) {
	resourceType, err := controlPlaneConfigResourceType(service)
	if err != nil {
		return nil, nil, nil, err
	}

	for _, id := range []resource.ID{talosk8sres.FinalPrefix + service, service} {
		watchCh, initialConfig, stopWatch, err := watchControlPlaneConfigResource(
			ctx,
			cpRaw,
			resource.NewMetadata(talosk8sres.ControlPlaneNamespaceName, resourceType, id, resource.VersionUndefined),
		)
		switch {
		case err == nil:
			return watchCh, initialConfig, stopWatch, nil
		case errors.Is(err, errConfigNotFound):
			continue
		default:
			return nil, nil, nil, err
		}
	}

	return nil, nil, nil, fmt.Errorf("configuration for service %q not found", service)
}

func controlPlaneComponentImage(service, toVersion string) (string, error) {
	v := strings.TrimPrefix(toVersion, "v")
	switch service {
	case kubeAPIServer:
		return fmt.Sprintf("%s:v%s", constants.KubernetesAPIServerImage, v), nil
	case kubeControllerManager:
		return fmt.Sprintf("%s:v%s", constants.KubernetesControllerManagerImage, v), nil
	case kubeScheduler:
		return fmt.Sprintf("%s:v%s", constants.KubernetesSchedulerImage, v), nil
	default:
		return "", fmt.Errorf("unsupported control-plane service %q", service)
	}
}

func controlPlaneConfigImage(res resource.Resource) (string, error) {
	switch r := res.(type) {
	case *talosk8sres.APIServerConfig:
		return r.TypedSpec().Image, nil
	case *talosk8sres.ControllerManagerConfig:
		return r.TypedSpec().Image, nil
	case *talosk8sres.SchedulerConfig:
		return r.TypedSpec().Image, nil
	default:
		return "", fmt.Errorf("unsupported service config %T", res)
	}
}

func isCOSINotFound(err error) bool {
	return cosistate.IsNotFoundError(err) || status.Code(err) == codes.NotFound
}

// preflightUpgradeK8sReadiness verifies the read-only Talos rollout
// prerequisites on every discovered node before dry-run reports success or
// live rollout sends any mutating RPC:
//   - kubelet service is Running and Healthy on every control-plane and worker node,
//   - KubeletSpec is readable on every control-plane and worker node, and
//   - each control-plane static-pod config resource (final-prefixed or legacy)
//     is readable on every control-plane node.
func preflightUpgradeK8sReadiness(
	ctx context.Context,
	cpRaw *talosclient.Client,
	controlPlaneNodes []string,
	workerNodes []string,
	logf func(string, ...any),
) error {
	for _, node := range slices.Concat(controlPlaneNodes, workerNodes) {
		nodeCtx := talosclient.WithNode(ctx, node)
		svc, err := safe.StateGet[*talosv1alpha1.Service](
			nodeCtx,
			cpRaw.COSI,
			resource.NewMetadata(talosv1alpha1.NamespaceName, talosv1alpha1.ServiceType, kubeletServiceID, resource.VersionUndefined),
		)
		if err != nil {
			return fmt.Errorf("preflight kubelet service on node %q: %w", node, err)
		}
		if !svc.TypedSpec().Running || !svc.TypedSpec().Healthy {
			return fmt.Errorf("preflight kubelet service on node %q is not healthy (running=%v, healthy=%v)",
				node, svc.TypedSpec().Running, svc.TypedSpec().Healthy)
		}

		kubeletSpec, err := safe.StateGet[*talosk8sres.KubeletSpec](
			nodeCtx,
			cpRaw.COSI,
			resource.NewMetadata(talosk8sres.NamespaceName, talosk8sres.KubeletSpecType, kubeletServiceID, resource.VersionUndefined),
		)
		if err != nil {
			return fmt.Errorf("preflight KubeletSpec on node %q: %w", node, err)
		}
		if strings.TrimSpace(kubeletSpec.TypedSpec().Image) == "" {
			return fmt.Errorf("preflight KubeletSpec on node %q has empty image", node)
		}
	}

	for _, node := range controlPlaneNodes {
		nodeCtx := talosclient.WithNode(ctx, node)
		for _, service := range requiredControlPlaneComponents {
			resType, err := controlPlaneConfigResourceType(service)
			if err != nil {
				return err
			}
			var found resource.Resource
			for _, id := range []resource.ID{talosk8sres.FinalPrefix + service, service} {
				res, getErr := cpRaw.COSI.Get(
					nodeCtx,
					resource.NewMetadata(talosk8sres.ControlPlaneNamespaceName, resType, id, resource.VersionUndefined),
				)
				if getErr == nil {
					found = res
					break
				}
				if isCOSINotFound(getErr) {
					continue
				}
				return fmt.Errorf("preflight %s configuration on control-plane node %q: %w", service, node, getErr)
			}
			if found == nil {
				return fmt.Errorf("preflight configuration for service %q on control-plane node %q not found", service, node)
			}
			img, imgErr := controlPlaneConfigImage(found)
			if imgErr != nil {
				return fmt.Errorf("preflight %s configuration on control-plane node %q: %w", service, node, imgErr)
			}
			if strings.TrimSpace(img) == "" {
				return fmt.Errorf("preflight %s configuration on control-plane node %q has empty image", service, node)
			}
		}
	}
	if logf != nil {
		logf("preflight verified kubelet service health and rollout resources across %d control-plane and %d worker nodes",
			len(controlPlaneNodes), len(workerNodes))
	}
	return nil
}

func upgradeStaticPodOnNode(
	ctx context.Context,
	k8sClient *talosk8sclient.Client,
	cpRaw *talosclient.Client,
	service string,
	node string,
	fromVersion string,
	toVersion string,
	logf func(string, ...any),
) error {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()

	expectedImage, err := controlPlaneComponentImage(service, toVersion)
	if err != nil {
		return err
	}
	patchPolicy, err := newUpgradeK8sComponentPolicy(toVersion, service, expectedImage, []string{node})
	if err != nil {
		return err
	}

	nodeCtx := talosclient.WithNode(ctx, node)
	logf(" > %q: starting update", node)

	watchCh, initialConfig, stopWatch, err := watchControlPlaneConfig(nodeCtx, cpRaw, service)
	if err != nil {
		return err
	}
	defer stopWatch()

	expectedConfigVersion := initialConfig.Metadata().Version()
	skipConfigWait := false

	err = patchTalosNodeConfig(nodeCtx, cpRaw, node, patchPolicy, upgradeStaticPodPatcher(service, initialConfig, fromVersion, toVersion, logf))
	if err != nil {
		if errors.Is(err, errUpdateSkipped) {
			skipConfigWait = true
		} else {
			return fmt.Errorf("error patching node config: %w", err)
		}
	}

	logf(" > %q: machine configuration patched", node)
	logf(" > %q: waiting for %s pod update", node, service)

	if !skipConfigWait {
		for {
			select {
			case ev := <-watchCh:
				switch ev.Type {
				case cosistate.Updated:
					updatedImg, imgErr := controlPlaneConfigImage(ev.Resource)
					if imgErr != nil {
						return fmt.Errorf("inspect updated %s configuration: %w", service, imgErr)
					}
					if updatedImg != expectedImage {
						logf(" > %q: ignoring unrelated %s config revision %s (image %q, want %q)",
							node, service, ev.Resource.Metadata().Version(), updatedImg, expectedImage)
						continue
					}
					expectedConfigVersion = ev.Resource.Metadata().Version()
				case cosistate.Errored:
					return fmt.Errorf("error watching service configuration: %w", ev.Error)
				default:
					return fmt.Errorf("unexpected event type %d waiting for %s config update", ev.Type, service)
				}
			case <-ctx.Done():
				return ctx.Err()
			}
			break
		}
	}

	if err := checkStaticPodStatus(ctx, k8sClient, service, node, expectedConfigVersion, expectedImage, logf); err != nil {
		return err
	}

	logf(" < %q: successfully updated", node)
	return nil
}

func upgradeStaticPodPatcher(
	service string,
	configResource resource.Resource,
	fromVersion string,
	toVersion string,
	logf func(string, ...any),
) func(talosconfig.Container) (configpatcher.Patch, error) {
	return func(cfg talosconfig.Container) (configpatcher.Patch, error) {
		configImage, err := controlPlaneConfigImage(configResource)
		if err != nil {
			return nil, err
		}

		logUpdate := func(oldImage string) {
			oldVersion, _ := talosk8sclient.VersionFromImageRef(oldImage)
			if oldVersion == "" {
				oldVersion = fromVersion
			}
			oldVersion = strings.TrimLeft(oldVersion, "v")
			logf(" > update %s: %s -> %s", service, oldVersion, toVersion)
		}

		image, err := controlPlaneComponentImage(service, toVersion)
		if err != nil {
			return nil, err
		}
		if configImage == image {
			return nil, errUpdateSkipped
		}
		logUpdate(configImage)

		switch service {
		case kubeAPIServer:
			return stdpatches.PreparePatch(stdpatches.WithKubeAPIServerImage(stdpatches.GuessVersionContractKubeAPIServer(cfg), image))
		case kubeControllerManager:
			return stdpatches.PreparePatch(stdpatches.WithKubeControllerManagerImage(stdpatches.GuessVersionContractKubeControllerManager(cfg), image))
		case kubeScheduler:
			return stdpatches.PreparePatch(stdpatches.WithKubeSchedulerImage(stdpatches.GuessVersionContractKubeScheduler(cfg), image))
		default:
			return nil, fmt.Errorf("unsupported service %q", service)
		}
	}
}

func podMatchesReadyComponentImage(pod *corev1.Pod, service, expectedImage string) (bool, string) {
	for _, c := range pod.Spec.Containers {
		if c.Name != service {
			continue
		}
		if c.Image != expectedImage {
			return false, fmt.Sprintf("spec image %q != %q", c.Image, expectedImage)
		}
		runningImg, err := runningContainerImage(pod, c)
		if err != nil {
			return false, err.Error()
		}
		if runningImg != expectedImage {
			return false, fmt.Sprintf("running image %q != %q", runningImg, expectedImage)
		}
		return true, ""
	}
	return false, fmt.Sprintf("container %q not found in pod %s", service, pod.Name)
}

func checkStaticPodStatus(
	ctx context.Context,
	k8sClient *talosk8sclient.Client,
	service string,
	node string,
	configVersion resource.Version,
	expectedImage string,
	logf func(string, ...any),
) error {
	watchCtx, cancel := context.WithTimeout(ctx, staticPodRolloutTimeout)
	defer cancel()

	informerFactory := informers.NewSharedInformerFactoryWithOptions(
		k8sClient,
		10*time.Second,
		informers.WithNamespace(kubeSystemNamespace),
		informers.WithTweakListOptions(func(opts *metav1.ListOptions) {
			opts.LabelSelector = fmt.Sprintf("k8s-app = %s", service)
		}),
	)

	notifyCh := make(chan *corev1.Pod)
	sendPod := func(obj any) {
		pod, ok := obj.(*corev1.Pod)
		if !ok {
			return
		}
		select {
		case notifyCh <- pod:
		case <-watchCtx.Done():
		}
	}

	informer := informerFactory.Core().V1().Pods().Informer()
	if err := informer.SetWatchErrorHandler(func(_ *cache.Reflector, err error) {
		logf("kubernetes endpoint watch error: %s", err)
	}); err != nil {
		return fmt.Errorf("error setting watch error handler: %w", err)
	}

	if _, err := informer.AddEventHandler(cache.ResourceEventHandlerFuncs{
		AddFunc:    sendPod,
		DeleteFunc: func(_ any) {},
		UpdateFunc: func(_, obj any) { sendPod(obj) },
	}); err != nil {
		return fmt.Errorf("error adding watch event handler: %w", err)
	}

	informerFactory.Start(watchCtx.Done())
	defer func() {
		cancel()
		informerFactory.Shutdown()
	}()

	for {
		select {
		case <-watchCtx.Done():
			return watchCtx.Err()
		case pod := <-notifyCh:
			if pod.Status.HostIP != node {
				continue
			}

			podConfigVersion, err := resource.ParseVersion(pod.Annotations[constants.AnnotationStaticPodConfigVersion])
			if err != nil || podConfigVersion.Value() < configVersion.Value() {
				logf(" > %q: %s: waiting, config version mismatch: got %q, expected %q",
					node, service, pod.Annotations[constants.AnnotationStaticPodConfigVersion], configVersion)
				continue
			}

			if !isPodReady(pod) {
				logf(" > %q: %s: pod is not ready, waiting", node, service)
				continue
			}

			if ok, reason := podMatchesReadyComponentImage(pod, service, expectedImage); !ok {
				logf(" > %q: %s: waiting for target image %q (%s)", node, service, expectedImage, reason)
				continue
			}

			return nil
		}
	}
}

func upgradeKubelets(
	ctx context.Context,
	k8sClient *talosk8sclient.Client,
	cpRaw *talosclient.Client,
	nodes []string,
	fromVersion string,
	toVersion string,
	pollInterval time.Duration,
	logf func(string, ...any),
) error {
	logf("updating kubelet to version %q", toVersion)
	for _, node := range nodes {
		if err := upgradeKubeletOnNode(ctx, k8sClient, cpRaw, node, fromVersion, toVersion, pollInterval, logf); err != nil {
			return fmt.Errorf("error updating node %q: %w", node, err)
		}
	}
	return nil
}

func upgradeKubeletOnNode(
	ctx context.Context,
	k8sClient *talosk8sclient.Client,
	cpRaw *talosclient.Client,
	node string,
	fromVersion string,
	toVersion string,
	pollInterval time.Duration,
	logf func(string, ...any),
) error {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()

	nodeCtx := talosclient.WithNode(ctx, node)
	logf(" > %q: starting update", node)

	watchCh := make(chan safe.WrappedStateEvent[*talosv1alpha1.Service])
	if err := safe.StateWatch(
		nodeCtx,
		cpRaw.COSI,
		resource.NewMetadata(talosv1alpha1.NamespaceName, talosv1alpha1.ServiceType, kubeletServiceID, resource.VersionUndefined),
		watchCh,
	); err != nil {
		return fmt.Errorf("error watching service: %w", err)
	}

	var ev safe.WrappedStateEvent[*talosv1alpha1.Service]
	select {
	case ev = <-watchCh:
	case <-ctx.Done():
		return ctx.Err()
	}

	if ev.Type() != cosistate.Created {
		return fmt.Errorf("unexpected event type: %s", ev.Type())
	}

	initialService, err := ev.Resource()
	if err != nil {
		return fmt.Errorf("error inspecting service: %w", err)
	}
	if !initialService.TypedSpec().Running || !initialService.TypedSpec().Healthy {
		return errors.New("kubelet is not healthy")
	}

	kubeletSpec, err := safe.StateGet[*talosk8sres.KubeletSpec](
		nodeCtx,
		cpRaw.COSI,
		resource.NewMetadata(talosk8sres.NamespaceName, talosk8sres.KubeletSpecType, kubeletServiceID, resource.VersionUndefined),
	)
	if err != nil {
		return fmt.Errorf("error fetching kubelet spec: %w", err)
	}

	expectedKubeletImg := targetKubeletImage(kubeletSpec.TypedSpec().Image, toVersion)
	patchPolicy, err := newUpgradeK8sComponentPolicy(toVersion, kubeletServiceID, expectedKubeletImg, nil)
	if err != nil {
		return err
	}

	skipWait := false
	err = patchTalosNodeConfig(nodeCtx, cpRaw, node, patchPolicy, upgradeKubeletPatcher(kubeletSpec, fromVersion, toVersion, logf))
	if err != nil {
		if errors.Is(err, errUpdateSkipped) {
			skipWait = true
		} else {
			return fmt.Errorf("error patching node config: %w", err)
		}
	}

	logf(" > %q: machine configuration patched", node)

	if !skipWait {
		logf(" > %q: waiting for kubelet restart", node)
		for {
			select {
			case ev = <-watchCh:
			case <-ctx.Done():
				return ctx.Err()
			}
			if ev.Type() == cosistate.Errored {
				return fmt.Errorf("error watching kubelet service: %w", ev.Error())
			}
			if ev.Type() == cosistate.Destroyed {
				break
			}
		}

		for {
			select {
			case ev = <-watchCh:
			case <-ctx.Done():
				return ctx.Err()
			}
			if ev.Type() == cosistate.Errored {
				return fmt.Errorf("error watching kubelet service: %w", ev.Error())
			}
			if ev.Type() == cosistate.Created || ev.Type() == cosistate.Updated {
				svc, err := ev.Resource()
				if err != nil {
					return fmt.Errorf("error inspecting service: %w", err)
				}
				if svc.TypedSpec().Running && svc.TypedSpec().Healthy {
					break
				}
			}
		}
	}

	logf(" > %q: waiting for node update", node)
	if err := waitForNodeKubeletVersion(ctx, k8sClient, node, "v"+toVersion, pollInterval); err != nil {
		return err
	}

	logf(" < %q: successfully updated", node)
	return nil
}

func extractKubeletVersionSuffix(imageRef string) string {
	for _, suffix := range []string{"-fat", "-slim"} {
		if strings.HasSuffix(imageRef, suffix) {
			return suffix
		}
	}
	return ""
}

func targetKubeletImage(currentImage, toVersion string) string {
	oldVersion, _ := talosk8sclient.VersionFromImageRef(currentImage)
	oldSuffix := extractKubeletVersionSuffix(oldVersion)
	if oldSuffix == "" {
		oldSuffix = extractKubeletVersionSuffix(currentImage)
	}
	return fmt.Sprintf("%s:v%s%s", constants.KubeletImage, strings.TrimPrefix(toVersion, "v"), oldSuffix)
}

func upgradeKubeletPatcher(
	kubeletSpec *talosk8sres.KubeletSpec,
	fromVersion string,
	toVersion string,
	logf func(string, ...any),
) func(talosconfig.Container) (configpatcher.Patch, error) {
	return func(cfg talosconfig.Container) (configpatcher.Patch, error) {
		oldImage := kubeletSpec.TypedSpec().Image
		oldVersion, _ := talosk8sclient.VersionFromImageRef(oldImage)
		oldSuffix := extractKubeletVersionSuffix(oldVersion)
		if oldSuffix == "" {
			oldSuffix = extractKubeletVersionSuffix(oldImage)
		}
		newVersion := strings.TrimPrefix(toVersion, "v") + oldSuffix
		image := fmt.Sprintf("%s:v%s", constants.KubeletImage, newVersion)

		if oldImage == image {
			return nil, errUpdateSkipped
		}

		if oldVersion == "" {
			oldVersion = fromVersion
		}
		oldVersion = strings.TrimLeft(oldVersion, "v")
		logf(" > update %s: %s -> %s", kubeletServiceID, oldVersion, newVersion)

		return stdpatches.PreparePatch(stdpatches.WithKubeletImage(stdpatches.GuessVersionContractKubelet(cfg), image))
	}
}

func waitForNodeKubeletVersion(
	ctx context.Context,
	k8sClient *talosk8sclient.Client,
	nodeToCheck string,
	expectedVersion string,
	pollInterval time.Duration,
) error {
	waitCtx, cancel := context.WithTimeout(ctx, kubeletNodeWaitTimeout)
	defer cancel()

	interval := kubeletNodePollInterval
	if pollInterval > 0 && pollInterval < interval {
		interval = pollInterval
	}

	retryable, lastErr := checkNodeKubeletVersion(waitCtx, k8sClient, nodeToCheck, expectedVersion)
	if lastErr == nil || !retryable {
		return lastErr
	}

	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-waitCtx.Done():
			return fmt.Errorf("%w (last kubelet check error: %w)", waitCtx.Err(), lastErr)
		case <-ticker.C:
			retryable, lastErr = checkNodeKubeletVersion(waitCtx, k8sClient, nodeToCheck, expectedVersion)
			if lastErr == nil || !retryable {
				return lastErr
			}
		}
	}
}

func checkNodeKubeletVersion(
	ctx context.Context,
	k8sClient *talosk8sclient.Client,
	nodeToCheck string,
	version string,
) (retryable bool, err error) {
	nodes, err := k8sClient.CoreV1().Nodes().List(ctx, metav1.ListOptions{})
	if err != nil {
		return talosk8sclient.IsRetryableError(err), err
	}

	for i := range nodes.Items {
		node := &nodes.Items[i]
		matchingNode := false
		for _, address := range node.Status.Addresses {
			if address.Address == nodeToCheck {
				matchingNode = true
				break
			}
		}
		if !matchingNode {
			continue
		}

		if node.Status.NodeInfo.KubeletVersion != version {
			return true, fmt.Errorf("node version mismatch: got %q, expected %q", node.Status.NodeInfo.KubeletVersion, version)
		}
		if !isK8sNodeReady(node) {
			return true, errors.New("node is not ready")
		}
		return false, nil
	}

	return true, fmt.Errorf("node %q not found", nodeToCheck)
}

func patchTalosNodeConfig(
	nodeCtx context.Context,
	cpRaw *talosclient.Client,
	node string,
	policy *upgradeK8sPayloadPolicy,
	patchFunc func(talosconfig.Container) (configpatcher.Patch, error),
) error {
	mc, err := safe.StateGetByID[*taloscfg.MachineConfig](nodeCtx, cpRaw.COSI, taloscfg.ActiveID)
	if err != nil {
		return fmt.Errorf("error fetching config resource: %w", err)
	}

	provider := mc.Provider()
	patch, err := patchFunc(provider)
	if err != nil {
		return fmt.Errorf("error generating patch: %w", err)
	}

	patched, err := configpatcher.Apply(configpatcher.WithConfig(provider), []configpatcher.Patch{patch})
	if err != nil {
		return fmt.Errorf("error applying patch: %w", err)
	}

	newCfg, err := patched.Config()
	if err != nil {
		return fmt.Errorf("error converting patched config: %w", err)
	}

	cfgBytes, err := newCfg.EncodeBytes(encoder.WithComments(encoder.CommentsDisabled))
	if err != nil {
		return fmt.Errorf("error serializing config: %w", err)
	}

	if err := verifyUpgradeK8sMachineConfigDiff(provider, cfgBytes, policy, talos.EndpointHost(node)); err != nil {
		return fmt.Errorf("machine configuration diff rejected before ApplyConfiguration: %w", err)
	}

	if _, err := cpRaw.ApplyConfiguration(nodeCtx, &machineapi.ApplyConfigurationRequest{
		Data: cfgBytes,
		Mode: machineapi.ApplyConfigurationRequest_NO_REBOOT,
	}); err != nil {
		return fmt.Errorf("error applying config: %w", err)
	}

	return nil
}

// upgradeK8sPayloadPolicy constrains live UpgradeK8s ImagePull and
// ApplyConfiguration payloads to the exact approved component images for a
// single target Kubernetes version.
type upgradeK8sPayloadPolicy struct {
	toVersion              string
	apiServerImage         string
	controllerManagerImage string
	schedulerImage         string
	allowedKubeletImages   map[string]struct{}
	allowedComponents      map[string]struct{}
	controlPlaneHosts      map[string]struct{}
}

func newUpgradeK8sPayloadPolicy(toVersion string, controlPlaneNodes []string) (*upgradeK8sPayloadPolicy, error) {
	parsed, err := talos.ParseSemver(toVersion)
	if err != nil {
		return nil, fmt.Errorf("invalid UpgradeK8s target version %q for payload policy: %w", toVersion, err)
	}
	v := strings.TrimPrefix(parsed.String(), "v")
	cpHosts := make(map[string]struct{}, len(controlPlaneNodes))
	for _, n := range controlPlaneNodes {
		if h := talos.EndpointHost(n); h != "" {
			cpHosts[h] = struct{}{}
		}
	}
	return &upgradeK8sPayloadPolicy{
		toVersion:              v,
		apiServerImage:         fmt.Sprintf("%s:v%s", constants.KubernetesAPIServerImage, v),
		controllerManagerImage: fmt.Sprintf("%s:v%s", constants.KubernetesControllerManagerImage, v),
		schedulerImage:         fmt.Sprintf("%s:v%s", constants.KubernetesSchedulerImage, v),
		allowedKubeletImages: map[string]struct{}{
			fmt.Sprintf("%s:v%s", constants.KubeletImage, v):      {},
			fmt.Sprintf("%s:v%s-fat", constants.KubeletImage, v):  {},
			fmt.Sprintf("%s:v%s-slim", constants.KubeletImage, v): {},
		},
		allowedComponents: map[string]struct{}{
			kubeAPIServer:         {},
			kubeControllerManager: {},
			kubeScheduler:         {},
			kubeletServiceID:      {},
		},
		controlPlaneHosts: cpHosts,
	}, nil
}

func newUpgradeK8sComponentPolicy(toVersion, component, exactImage string, controlPlaneNodes []string) (*upgradeK8sPayloadPolicy, error) {
	base, err := newUpgradeK8sPayloadPolicy(toVersion, controlPlaneNodes)
	if err != nil {
		return nil, err
	}
	switch component {
	case kubeAPIServer:
		if exactImage != base.apiServerImage {
			return nil, fmt.Errorf("unexpected %s target image %q (want %q)", component, exactImage, base.apiServerImage)
		}
	case kubeControllerManager:
		if exactImage != base.controllerManagerImage {
			return nil, fmt.Errorf("unexpected %s target image %q (want %q)", component, exactImage, base.controllerManagerImage)
		}
	case kubeScheduler:
		if exactImage != base.schedulerImage {
			return nil, fmt.Errorf("unexpected %s target image %q (want %q)", component, exactImage, base.schedulerImage)
		}
	case kubeletServiceID:
		if _, ok := base.allowedKubeletImages[exactImage]; !ok {
			return nil, fmt.Errorf("unexpected %s target image %q for target version v%s", component, exactImage, base.toVersion)
		}
		base.allowedKubeletImages = map[string]struct{}{exactImage: {}}
	default:
		return nil, fmt.Errorf("unsupported UpgradeK8s component %q", component)
	}
	base.allowedComponents = map[string]struct{}{component: {}}
	return base, nil
}

func (p *upgradeK8sPayloadPolicy) allowsControlPlaneHost(targetHost string) bool {
	if len(p.controlPlaneHosts) == 0 {
		return true
	}
	_, ok := p.controlPlaneHosts[talos.EndpointHost(targetHost)]
	return ok
}

func (p *upgradeK8sPayloadPolicy) checkImagePull(targetHost string, req *machineapi.ImagePullRequest) error {
	if p == nil {
		return errors.New("talos RPC /machine.MachineService/ImagePull is forbidden by controller guardrails (no UpgradeK8s payload policy configured)")
	}
	if req == nil {
		return errors.New("talos RPC /machine.MachineService/ImagePull requires *machine.ImagePullRequest")
	}
	ref := req.GetReference()
	ns := req.GetNamespace()
	switch ns {
	case common.ContainerdNamespace_NS_CRI:
		if !p.allowsControlPlaneHost(targetHost) {
			return fmt.Errorf("talos RPC /machine.MachineService/ImagePull for control-plane image %q targets non-control-plane node %q (forbidden by controller guardrails)", ref, targetHost)
		}
		if ref == p.apiServerImage || ref == p.controllerManagerImage || ref == p.schedulerImage {
			return nil
		}
		return fmt.Errorf("talos RPC /machine.MachineService/ImagePull image %q in namespace %s is forbidden by controller guardrails (only approved control-plane images for v%s are allowed)",
			ref, ns.String(), p.toVersion)
	case common.ContainerdNamespace_NS_SYSTEM:
		if _, ok := p.allowedKubeletImages[ref]; ok {
			return nil
		}
		return fmt.Errorf("talos RPC /machine.MachineService/ImagePull image %q in namespace %s is forbidden by controller guardrails (only approved kubelet image for v%s is allowed)",
			ref, ns.String(), p.toVersion)
	default:
		return fmt.Errorf("talos RPC /machine.MachineService/ImagePull containerd namespace %s is forbidden by controller guardrails", ns.String())
	}
}

type mapDiffEntry struct {
	path       string
	oldPresent bool
	newPresent bool
	newVal     any
}

// verifyUpgradeK8sMachineConfigDiff parses the candidate machine configuration
// bytes with strict YAML and Talos configloader validation, computes the exact
// document-by-document diff against oldCfg, and refuses unless every changed
// field is an approved component image field set to the exact approved target
// version image.
func verifyUpgradeK8sMachineConfigDiff(
	oldCfg talosconfig.Container,
	newCfgBytes []byte,
	policy *upgradeK8sPayloadPolicy,
	targetHost string,
) error {
	if oldCfg == nil {
		return errors.New("controller guardrails require current node MachineConfig before ApplyConfiguration")
	}
	if policy == nil {
		return errors.New("controller guardrails require an UpgradeK8s payload policy before ApplyConfiguration")
	}
	if len(bytes.TrimSpace(newCfgBytes)) == 0 {
		return errors.New("empty machine configuration payload is forbidden by controller guardrails")
	}

	rawNewDocs, err := parseStrictYAMLDocs(newCfgBytes)
	if err != nil {
		return fmt.Errorf("strict YAML check on candidate machine configuration failed (blocked by controller guardrails): %w", err)
	}

	newCfg, err := configloader.NewFromBytes(newCfgBytes)
	if err != nil {
		return fmt.Errorf("parse candidate machine configuration failed (blocked by controller guardrails): %w", err)
	}

	oldEncoded, err := oldCfg.EncodeBytes(encoder.WithComments(encoder.CommentsDisabled))
	if err != nil {
		return fmt.Errorf("encode current machine configuration: %w", err)
	}
	newEncoded, err := newCfg.EncodeBytes(encoder.WithComments(encoder.CommentsDisabled))
	if err != nil {
		return fmt.Errorf("encode candidate machine configuration: %w", err)
	}

	oldDocs, err := parseStrictYAMLDocs(oldEncoded)
	if err != nil {
		return fmt.Errorf("parse current machine configuration YAML: %w", err)
	}
	newDocs, err := parseStrictYAMLDocs(newEncoded)
	if err != nil {
		return fmt.Errorf("parse candidate machine configuration YAML: %w", err)
	}
	if len(rawNewDocs) != len(newDocs) {
		return fmt.Errorf("candidate machine configuration YAML document count %d differs from decoded Talos config document count %d (blocked by controller guardrails)",
			len(rawNewDocs), len(newDocs))
	}
	if len(oldDocs) == 0 || len(oldDocs) != len(newDocs) {
		return fmt.Errorf("machine configuration document count changed (%d -> %d); adding or removing documents is forbidden by controller guardrails",
			len(oldDocs), len(newDocs))
	}

	totalApprovedChanges := 0
	for i := range oldDocs {
		oldDoc := oldDocs[i]
		newDoc := newDocs[i]

		for _, metaKey := range []string{"version", "apiVersion", "kind", "name"} {
			if !reflect.DeepEqual(oldDoc[metaKey], newDoc[metaKey]) {
				return fmt.Errorf("machine configuration document %d changed identity field %q (%v -> %v), forbidden by controller guardrails",
					i, metaKey, oldDoc[metaKey], newDoc[metaKey])
			}
		}

		allowedFields := allowedMachineConfigFieldsForDoc(oldDoc, policy, targetHost)
		diffs := collectMapDiffs("", oldDoc, newDoc)
		for _, d := range diffs {
			validator, ok := allowedFields[d.path]
			if !ok {
				return fmt.Errorf("machine configuration change at %q (doc %d) is forbidden by controller guardrails", d.path, i)
			}
			if !d.newPresent {
				return fmt.Errorf("machine configuration removal at %q (doc %d) is forbidden by controller guardrails", d.path, i)
			}
			if err := validator(d.newVal); err != nil {
				return fmt.Errorf("machine configuration value at %q (doc %d) is forbidden by controller guardrails: %w", d.path, i, err)
			}
			totalApprovedChanges++
		}
	}

	if totalApprovedChanges == 0 {
		return errors.New("no approved component image change found in machine configuration (blocked by controller guardrails)")
	}
	return nil
}

func allowedMachineConfigFieldsForDoc(
	doc map[string]any,
	policy *upgradeK8sPayloadPolicy,
	targetHost string,
) map[string]func(any) error {
	allowed := map[string]func(any) error{}
	exactString := func(want string) func(any) error {
		return func(v any) error {
			s, ok := v.(string)
			if !ok {
				return fmt.Errorf("expected string image %q, got %T", want, v)
			}
			if s != want {
				return fmt.Errorf("image %q does not match approved target image %q", s, want)
			}
			return nil
		}
	}
	allowedKubelet := func(v any) error {
		s, ok := v.(string)
		if !ok {
			return fmt.Errorf("expected string kubelet image, got %T", v)
		}
		if _, ok := policy.allowedKubeletImages[s]; !ok {
			return fmt.Errorf("kubelet image %q is not an approved target image for v%s", s, policy.toVersion)
		}
		return nil
	}

	allowComp := func(comp string) bool {
		_, ok := policy.allowedComponents[comp]
		return ok
	}
	allowCPComp := func(comp string) bool {
		return allowComp(comp) && policy.allowsControlPlaneHost(targetHost)
	}

	if ver, _ := doc["version"].(string); ver == "v1alpha1" && doc["kind"] == nil {
		if allowCPComp(kubeAPIServer) {
			allowed["cluster.apiServer.image"] = exactString(policy.apiServerImage)
		}
		if allowCPComp(kubeControllerManager) {
			allowed["cluster.controllerManager.image"] = exactString(policy.controllerManagerImage)
		}
		if allowCPComp(kubeScheduler) {
			allowed["cluster.scheduler.image"] = exactString(policy.schedulerImage)
		}
		if allowComp(kubeletServiceID) {
			allowed["machine.kubelet.image"] = allowedKubelet
		}
		return allowed
	}

	if apiVer, _ := doc["apiVersion"].(string); apiVer == "v1alpha1" {
		kind, _ := doc["kind"].(string)
		switch kind {
		case "KubeAPIServerConfig":
			if allowCPComp(kubeAPIServer) {
				allowed["image"] = exactString(policy.apiServerImage)
			}
		case "KubeControllerManagerConfig":
			if allowCPComp(kubeControllerManager) {
				allowed["image"] = exactString(policy.controllerManagerImage)
			}
		case "KubeSchedulerConfig":
			if allowCPComp(kubeScheduler) {
				allowed["image"] = exactString(policy.schedulerImage)
			}
		case "KubeletConfig":
			if allowComp(kubeletServiceID) {
				allowed["image"] = allowedKubelet
			}
		}
	}
	return allowed
}

func parseStrictYAMLDocs(raw []byte) ([]map[string]any, error) {
	reader := k8syaml.NewYAMLReader(bufio.NewReader(bytes.NewReader(raw)))
	var docs []map[string]any
	for {
		chunk, err := reader.Read()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, fmt.Errorf("read YAML document: %w", err)
		}
		if len(bytes.TrimSpace(chunk)) == 0 {
			continue
		}
		jsonBytes, err := sigsyaml.YAMLToJSONStrict(chunk)
		if err != nil {
			return nil, fmt.Errorf("convert YAML document to JSON: %w", err)
		}
		dec := json.NewDecoder(bytes.NewReader(jsonBytes))
		dec.UseNumber()
		var val any
		if err := dec.Decode(&val); err != nil {
			return nil, fmt.Errorf("decode JSON document: %w", err)
		}
		if val == nil {
			continue
		}
		docMap, ok := val.(map[string]any)
		if !ok {
			return nil, fmt.Errorf("expected YAML mapping document, got %T", val)
		}
		docs = append(docs, docMap)
	}
	return docs, nil
}

func collectMapDiffs(prefix string, oldMap, newMap map[string]any) []mapDiffEntry {
	keySet := make(map[string]struct{}, len(oldMap)+len(newMap))
	for k := range oldMap {
		keySet[k] = struct{}{}
	}
	for k := range newMap {
		keySet[k] = struct{}{}
	}
	keys := make([]string, 0, len(keySet))
	for k := range keySet {
		keys = append(keys, k)
	}
	sort.Strings(keys)

	var diffs []mapDiffEntry
	for _, k := range keys {
		p := k
		if prefix != "" {
			p = prefix + "." + k
		}
		oldVal, oldOK := oldMap[k]
		newVal, newOK := newMap[k]
		if oldOK && newOK && reflect.DeepEqual(oldVal, newVal) {
			continue
		}
		oldSub, oldIsMap := oldVal.(map[string]any)
		newSub, newIsMap := newVal.(map[string]any)
		switch {
		case oldIsMap && newIsMap:
			diffs = append(diffs, collectMapDiffs(p, oldSub, newSub)...)
		case (!oldOK || oldVal == nil) && newIsMap && len(newSub) > 0:
			diffs = append(diffs, collectMapDiffs(p, map[string]any{}, newSub)...)
		case oldIsMap && (!newOK || newVal == nil) && len(oldSub) > 0:
			diffs = append(diffs, collectMapDiffs(p, oldSub, map[string]any{})...)
		default:
			diffs = append(diffs, mapDiffEntry{
				path:       p,
				oldPresent: oldOK,
				newPresent: newOK,
				newVal:     newVal,
			})
		}
	}
	return diffs
}
