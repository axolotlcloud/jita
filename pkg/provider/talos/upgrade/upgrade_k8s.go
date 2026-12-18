package upgrade

import (
	"context"
	"errors"
	"fmt"
	"slices"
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
	"k8s.io/client-go/informers"
	"k8s.io/client-go/tools/cache"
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

		imageSuffix := extractKubeletVersionSuffix(kubeletSpec.TypedSpec().Image)
		imageRef := fmt.Sprintf("%s:v%s%s", constants.KubeletImage, toVersion, imageSuffix)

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

	nodeCtx := talosclient.WithNode(ctx, node)
	logf(" > %q: starting update", node)

	watchCh, initialConfig, stopWatch, err := watchControlPlaneConfig(nodeCtx, cpRaw, service)
	if err != nil {
		return err
	}
	defer stopWatch()

	expectedConfigVersion := initialConfig.Metadata().Version()
	skipConfigWait := false

	err = patchTalosNodeConfig(nodeCtx, cpRaw, upgradeStaticPodPatcher(service, initialConfig, fromVersion, toVersion, logf))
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
		select {
		case ev := <-watchCh:
			switch ev.Type {
			case cosistate.Updated:
				expectedConfigVersion = ev.Resource.Metadata().Version()
			case cosistate.Errored:
				return fmt.Errorf("error watching service configuration: %w", ev.Error)
			default:
				return fmt.Errorf("unexpected event type %d waiting for %s config update", ev.Type, service)
			}
		case <-ctx.Done():
			return ctx.Err()
		}
	}

	if err := checkStaticPodStatus(ctx, k8sClient, service, node, expectedConfigVersion, logf); err != nil {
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
		var configImage string
		switch r := configResource.(type) {
		case *talosk8sres.APIServerConfig:
			configImage = r.TypedSpec().Image
		case *talosk8sres.ControllerManagerConfig:
			configImage = r.TypedSpec().Image
		case *talosk8sres.SchedulerConfig:
			configImage = r.TypedSpec().Image
		default:
			return nil, fmt.Errorf("unsupported service config %T", configResource)
		}

		logUpdate := func(oldImage string) {
			oldVersion, _ := talosk8sclient.VersionFromImageRef(oldImage)
			if oldVersion == "" {
				oldVersion = fromVersion
			}
			oldVersion = strings.TrimLeft(oldVersion, "v")
			logf(" > update %s: %s -> %s", service, oldVersion, toVersion)
		}

		var imageBase string
		switch service {
		case kubeAPIServer:
			imageBase = constants.KubernetesAPIServerImage
		case kubeControllerManager:
			imageBase = constants.KubernetesControllerManagerImage
		case kubeScheduler:
			imageBase = constants.KubernetesSchedulerImage
		default:
			return nil, fmt.Errorf("unsupported service %q", service)
		}

		image := fmt.Sprintf("%s:v%s", imageBase, toVersion)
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

func checkStaticPodStatus(
	ctx context.Context,
	k8sClient *talosk8sclient.Client,
	service string,
	node string,
	configVersion resource.Version,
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

	skipWait := false
	err = patchTalosNodeConfig(nodeCtx, cpRaw, upgradeKubeletPatcher(kubeletSpec, fromVersion, toVersion, logf))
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
		newVersion := toVersion + oldSuffix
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

	if _, err := cpRaw.ApplyConfiguration(nodeCtx, &machineapi.ApplyConfigurationRequest{
		Data: cfgBytes,
		Mode: machineapi.ApplyConfigurationRequest_NO_REBOOT,
	}); err != nil {
		return fmt.Errorf("error applying config: %w", err)
	}

	return nil
}
