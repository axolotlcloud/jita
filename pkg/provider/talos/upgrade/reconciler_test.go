package upgrade

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	admissionv1 "k8s.io/api/admissionregistration/v1"
	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	policyv1 "k8s.io/api/policy/v1"
	rbacv1 "k8s.io/api/rbac/v1"
	apiextensionsv1 "k8s.io/apiextensions-apiserver/pkg/apis/apiextensions/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"

	"github.com/axolotlcloud/jita/api/v1alpha1"
	"github.com/axolotlcloud/jita/internal/redact"
	"github.com/axolotlcloud/jita/pkg/controller"
	"github.com/axolotlcloud/jita/pkg/provider"
	"github.com/axolotlcloud/jita/pkg/provider/talos"
)

type mintRecord struct {
	role      string
	endpoints []string
	expiresAt time.Time
}

type fakeTalosCluster struct {
	mu sync.Mutex

	mints          []mintRecord
	events         []string
	versions       map[string]string
	bootIDs        map[string]string
	identities     map[string]string
	hardwareUUIDs  map[string]string
	etcdEndpoints  [][]string
	etcdHealth     EtcdHealth
	etcdAlarms     []string
	etcdAlarmsErr  error
	serviceErr     map[string]error
	skipBootRotate map[string]bool

	nodeVersionHook     func(ctx context.Context, endpoint string) (string, error)
	bootIDHook          func(ctx context.Context, endpoint string) (string, error)
	bootProofHook       func(ctx context.Context, endpoint string) (NodeBootProof, error)
	etcdHealthHook      func(ctx context.Context, endpoints []string) (EtcdHealth, error)
	servicesHealthyHook func(ctx context.Context, endpoint string) error
	upgradeOSHook       func(ctx context.Context, endpoint, image string, mode v1alpha1.TalosRebootMode) error
	rollbackHook        func(ctx context.Context, endpoint string) error
	rebootHook          func(ctx context.Context, endpoint string, mode v1alpha1.TalosRebootMode) error
	k8sHook             func(ctx context.Context, req UpgradeK8sRequest) (string, string, error)
	rollbackVersion     map[string]string
	snapshotHook        func()
	snapshotData        []byte
	machineConfigs      map[string][]byte
	// configReadHook runs while a ConfigPatch preview reads a machine config.
	configReadHook func(ctx context.Context, endpoint string)
}

func (f *fakeTalosCluster) ForRole(_ context.Context, role, _ string, expiresAt time.Time, endpoints []string, _ []byte) (Client, func(), error) {
	f.mu.Lock()
	f.mints = append(f.mints, mintRecord{
		role:      role,
		endpoints: slices.Clone(endpoints),
		expiresAt: expiresAt,
	})
	f.mu.Unlock()
	return &fakeTalosClient{cluster: f, role: role}, func() {}, nil
}

func (f *fakeTalosCluster) ForConfigPatchPreview(ctx context.Context, cn string, expiresAt time.Time, endpoint string, ca []byte) (Client, func(), error) {
	return f.ForRole(ctx, talos.RoleAdmin, cn, expiresAt, []string{endpoint}, ca)
}

func (f *fakeTalosCluster) rolesUsed() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := make([]string, len(f.mints))
	for i, m := range f.mints {
		out[i] = m.role
	}
	return out
}

func (f *fakeTalosCluster) recordEvent(ev string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.events = append(f.events, ev)
}

type fakeTalosClient struct {
	cluster *fakeTalosCluster
	role    string
}

func (c *fakeTalosClient) Close() error { return nil }

func (c *fakeTalosClient) NodeVersion(ctx context.Context, endpoint string) (string, error) {
	if c.cluster.nodeVersionHook != nil {
		return c.cluster.nodeVersionHook(ctx, endpoint)
	}
	c.cluster.mu.Lock()
	defer c.cluster.mu.Unlock()
	v, ok := c.cluster.versions[endpoint]
	if !ok {
		return "", errors.New("unknown endpoint")
	}
	return v, nil
}

func (c *fakeTalosClient) NodeBootProof(ctx context.Context, endpoint string) (NodeBootProof, error) {
	if c.cluster.bootProofHook != nil {
		return c.cluster.bootProofHook(ctx, endpoint)
	}
	bootID := "boot-1-" + endpoint
	if c.cluster.bootIDHook != nil {
		id, err := c.cluster.bootIDHook(ctx, endpoint)
		if err != nil {
			return NodeBootProof{}, err
		}
		bootID = id
	} else {
		c.cluster.mu.Lock()
		if id, ok := c.cluster.bootIDs[endpoint]; ok {
			bootID = id
		}
		c.cluster.mu.Unlock()
	}
	c.cluster.mu.Lock()
	identity := c.cluster.identities[endpoint]
	hwUUID, hasHWUUID := c.cluster.hardwareUUIDs[endpoint]
	c.cluster.mu.Unlock()
	if identity == "" {
		identity = "node-" + talos.EndpointHost(endpoint)
	}
	if !hasHWUUID {
		hwUUID = "uuid-" + talos.EndpointHost(endpoint)
	}
	return NodeBootProof{BootID: bootID, Identity: identity, HardwareUUID: hwUUID}, nil
}

func (c *fakeTalosClient) EtcdHealth(ctx context.Context, endpoints []string) (EtcdHealth, error) {
	c.cluster.mu.Lock()
	c.cluster.etcdEndpoints = append(c.cluster.etcdEndpoints, slices.Clone(endpoints))
	hook := c.cluster.etcdHealthHook
	health := c.cluster.etcdHealth
	c.cluster.mu.Unlock()
	if hook != nil {
		return hook(ctx, endpoints)
	}
	return health, nil
}

func (c *fakeTalosClient) EtcdAlarms(_ context.Context, endpoints []string) ([]string, error) {
	c.cluster.mu.Lock()
	defer c.cluster.mu.Unlock()
	if c.cluster.etcdAlarmsErr != nil {
		return nil, c.cluster.etcdAlarmsErr
	}
	return slices.Clone(c.cluster.etcdAlarms), nil
}

func (c *fakeTalosClient) ServicesHealthy(ctx context.Context, endpoint string) error {
	if c.cluster.servicesHealthyHook != nil {
		if err := c.cluster.servicesHealthyHook(ctx, endpoint); err != nil {
			return err
		}
	}
	c.cluster.mu.Lock()
	defer c.cluster.mu.Unlock()
	if err := c.cluster.serviceErr[endpoint]; err != nil {
		return err
	}
	return nil
}

func (c *fakeTalosClient) UpgradeOS(ctx context.Context, endpoint, image string, mode v1alpha1.TalosRebootMode) error {
	if c.role != talos.RoleAdmin {
		return errors.New("UpgradeOS called without os:admin")
	}
	c.cluster.recordEvent("upgrade:" + endpoint)
	if c.cluster.upgradeOSHook != nil {
		if err := c.cluster.upgradeOSHook(ctx, endpoint, image, mode); err != nil {
			return err
		}
	}
	c.cluster.mu.Lock()
	if ver, err := talos.ExtractImageVersion(image); err == nil {
		c.cluster.versions[endpoint] = ver.String()
	}
	if !c.cluster.skipBootRotate[endpoint] {
		if c.cluster.bootIDs == nil {
			c.cluster.bootIDs = map[string]string{}
		}
		c.cluster.bootIDs[endpoint] = fmt.Sprintf("boot-%d-%s", len(c.cluster.events)+1, endpoint)
	}
	c.cluster.mu.Unlock()
	return nil
}

func (c *fakeTalosClient) UpgradeK8s(ctx context.Context, req UpgradeK8sRequest) (string, string, error) {
	if req.DryRun {
		if c.role != talos.RoleReader {
			return "", "", errors.New("UpgradeK8s dry-run must use os:reader, not " + c.role)
		}
	} else if c.role != talos.RoleAdmin {
		return "", "", errors.New("UpgradeK8s live rollout called without os:admin")
	}
	c.cluster.recordEvent("upgradeK8s:" + req.ControlPlaneEndpoint)
	if c.cluster.k8sHook != nil {
		return c.cluster.k8sHook(ctx, req)
	}
	return "v1.33.1", "upgraded Kubernetes v1.33.1 -> " + req.ToVersion, nil
}

func (c *fakeTalosClient) Reboot(ctx context.Context, endpoint string, mode v1alpha1.TalosRebootMode) error {
	if c.role != talos.RoleOperator {
		return errors.New("Reboot called without os:operator")
	}
	c.cluster.recordEvent("reboot:" + endpoint + ":" + string(mode))
	if c.cluster.rebootHook != nil {
		if err := c.cluster.rebootHook(ctx, endpoint, mode); err != nil {
			return err
		}
	}
	c.cluster.mu.Lock()
	if !c.cluster.skipBootRotate[endpoint] {
		if c.cluster.bootIDs == nil {
			c.cluster.bootIDs = map[string]string{}
		}
		c.cluster.bootIDs[endpoint] = fmt.Sprintf("boot-%d-%s", len(c.cluster.events)+1, endpoint)
	}
	c.cluster.mu.Unlock()
	return nil
}

func (c *fakeTalosClient) Rollback(ctx context.Context, endpoint string) error {
	if c.role != talos.RoleAdmin {
		return errors.New("Rollback called without os:admin")
	}
	c.cluster.recordEvent("rollback:" + endpoint)
	if c.cluster.rollbackHook != nil {
		if err := c.cluster.rollbackHook(ctx, endpoint); err != nil {
			return err
		}
	}
	c.cluster.mu.Lock()
	if ver, ok := c.cluster.rollbackVersion[endpoint]; ok {
		c.cluster.versions[endpoint] = ver
	}
	if !c.cluster.skipBootRotate[endpoint] {
		if c.cluster.bootIDs == nil {
			c.cluster.bootIDs = map[string]string{}
		}
		c.cluster.bootIDs[endpoint] = "boot-rb-" + endpoint
	}
	delete(c.cluster.serviceErr, endpoint)
	c.cluster.mu.Unlock()
	return nil
}

func (c *fakeTalosClient) EtcdSnapshot(_ context.Context, endpoint string, dst io.Writer, maxBytes int64) (int64, error) {
	if c.role != talos.RoleEtcdBackup {
		return 0, errors.New("EtcdSnapshot called without os:etcd:backup")
	}
	c.cluster.recordEvent("snapshot:" + endpoint)
	if c.cluster.snapshotHook != nil {
		c.cluster.snapshotHook()
	}
	data := c.cluster.snapshotData
	if int64(len(data)) > maxBytes {
		return int64(len(data)), errors.New("exceeded maxBytes")
	}
	n, err := dst.Write(data)
	return int64(n), err
}

func (c *fakeTalosClient) ReadConfigPatchEvidence(ctx context.Context, endpoint string, gate func(context.Context) error) (ConfigPatchEvidence, error) {
	if c.role != talos.RoleAdmin {
		return ConfigPatchEvidence{}, errors.New("ReadConfigPatchEvidence called without os:admin")
	}
	var ev ConfigPatchEvidence
	var err error
	if ev.TalosVersion, err = c.NodeVersion(ctx, endpoint); err != nil {
		return ConfigPatchEvidence{}, configPatchStepError("reading the Talos version", err)
	}
	if ev.Before, err = c.NodeBootProof(ctx, endpoint); err != nil {
		return ConfigPatchEvidence{}, configPatchStepError("reading the node identity", err)
	}
	if err := gate(ctx); err != nil {
		return ConfigPatchEvidence{}, err
	}
	c.cluster.recordEvent("read-config:" + endpoint)
	if hook := c.cluster.configReadHook; hook != nil {
		hook(ctx, endpoint)
	}
	c.cluster.mu.Lock()
	raw, ok := c.cluster.machineConfigs[endpoint]
	c.cluster.mu.Unlock()
	if !ok {
		return ConfigPatchEvidence{}, errors.New("unknown endpoint")
	}
	ev.Config = slices.Clone(raw)
	if ev.After, err = c.NodeBootProof(ctx, endpoint); err != nil {
		clear(ev.Config)
		return ConfigPatchEvidence{}, configPatchStepError("reading the node identity again", err)
	}
	return ev, nil
}

func makeRawJSON(t *testing.T, v any) *apiextensionsv1.JSON {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return &apiextensionsv1.JSON{Raw: b}
}

func newTestScheme(t *testing.T) *runtime.Scheme {
	t.Helper()
	s := runtime.NewScheme()
	for _, add := range []func(*runtime.Scheme) error{corev1.AddToScheme, appsv1.AddToScheme, policyv1.AddToScheme, admissionv1.AddToScheme, v1alpha1.AddToScheme} {
		if err := add(s); err != nil {
			t.Fatal(err)
		}
	}
	return s
}

func readyNodeWithIP(name, ip string) *corev1.Node {
	n := &corev1.Node{
		ObjectMeta: metav1.ObjectMeta{Name: name},
		Status: corev1.NodeStatus{
			Conditions: []corev1.NodeCondition{
				{Type: corev1.NodeReady, Status: corev1.ConditionTrue},
			},
		},
	}
	if ip != "" {
		n.Status.Addresses = []corev1.NodeAddress{{Type: corev1.NodeInternalIP, Address: ip}}
	}
	return n
}

func readyNode(name string) *corev1.Node {
	return readyNodeWithIP(name, "")
}

type fixtureOpts struct {
	operation       v1alpha1.TalosUpgradeOperation
	nodes           []string
	upgradeOS       *v1alpha1.TalosUpgradeOSSpec
	upgradeK8s      *v1alpha1.TalosUpgradeK8sSpec
	reboot          *v1alpha1.TalosRebootSpec
	snapshot        *v1alpha1.TalosEtcdSnapshotSpec
	maintenance     *v1alpha1.TalosMaintenanceSpec
	grantCfg        map[string]any
	k8sNodes        []client.Object
	etcdSnapshotDir string
	nodeMaintenance *v1alpha1.TalosNodeMaintenanceSpec
	// extraObjs are added to the fake cluster as they are.
	extraObjs []client.Object
}

func setupFixture(t *testing.T, opts fixtureOpts) (client.Client, *v1alpha1.TalosUpgrade, *v1alpha1.AccessRequest, *v1alpha1.AccessCatalog, *corev1.ServiceAccount, *fakeTalosCluster, *Reconciler, time.Time) {
	t.Helper()
	scheme := newTestScheme(t)
	baseTime := time.Date(2026, 12, 12, 12, 0, 0, 0, time.UTC)
	expires := metav1.NewTime(baseTime.Add(30 * time.Minute))
	reqSA := v1alpha1.ServiceAccountReference{Namespace: "agents", Name: "upgrader"}

	sa := &corev1.ServiceAccount{
		ObjectMeta: metav1.ObjectMeta{Name: reqSA.Name, Namespace: reqSA.Namespace, UID: "sa-uid-1"},
	}
	grant := v1alpha1.CatalogGrant{
		Name:            "talos-op",
		Provider:        talos.ProviderName,
		Target:          v1alpha1.TargetRequired,
		DefaultDuration: metav1.Duration{Duration: 30 * time.Minute},
		MaxDuration:     metav1.Duration{Duration: time.Hour},
		Config:          makeRawJSON(t, opts.grantCfg),
	}
	ac := &v1alpha1.AccessCatalog{
		ObjectMeta: metav1.ObjectMeta{Name: v1alpha1.DefaultAccessCatalogName, UID: "cat-uid-1", Generation: 1},
		Spec: v1alpha1.AccessCatalogSpec{
			Subjects: []v1alpha1.Subject{{
				Name:   "upgrader-sub",
				Source: "kubernetes",
				When: []v1alpha1.ClaimCondition{{
					Claim:  "username",
					Values: []string{"system:serviceaccount:agents:upgrader"},
				}},
				Grants: []string{grant.Name},
			}},
			Approvers: []v1alpha1.Approver{{
				Name:     "alice",
				Source:   "kubernetes",
				When:     []v1alpha1.ClaimCondition{{Claim: "username", Values: []string{"alice"}}},
				Grants:   []string{"*"},
				Subjects: []string{"*"},
			}},
			Grants: []v1alpha1.CatalogGrant{grant},
		},
	}
	ap := &v1alpha1.AccessProvider{
		ObjectMeta: metav1.ObjectMeta{Name: talos.ProviderName},
		Spec: v1alpha1.AccessProviderSpec{
			ServiceAccount: v1alpha1.ServiceAccountReference{Namespace: "jita-system", Name: "jita-talos-provider"},
			Target:         v1alpha1.AccessProviderTarget{Modes: []v1alpha1.TargetMode{v1alpha1.TargetRequired, v1alpha1.TargetNone}},
		},
		Status: v1alpha1.AccessProviderStatus{
			ObservedCatalogUID:        string(ac.UID),
			ObservedCatalogGeneration: ac.Generation,
			Grants: []v1alpha1.GrantValidationStatus{{
				Name:               grant.Name,
				ObservedCatalogUID: string(ac.UID),
				Conditions: []metav1.Condition{{
					Type:               v1alpha1.ConditionAccepted,
					Status:             metav1.ConditionTrue,
					Reason:             "Accepted",
					ObservedGeneration: ac.Generation,
					LastTransitionTime: metav1.NewTime(baseTime),
				}},
			}},
		},
	}
	parsedCfg, err := talos.ParseConfig(grant)
	if err != nil {
		t.Fatalf("ParseConfig in setupFixture: %v", err)
	}
	tu := &v1alpha1.TalosUpgrade{
		ObjectMeta: metav1.ObjectMeta{
			Name:              "op-1",
			Namespace:         "jita",
			UID:               "tu-uid-1",
			CreationTimestamp: metav1.NewTime(baseTime.Add(-3 * time.Second)),
		},
		Spec: v1alpha1.TalosUpgradeSpec{
			Requester:    reqSA,
			RequesterUID: string(sa.UID),
			Operation:    opts.operation,
			Nodes:        opts.nodes,
			UpgradeOS:    opts.upgradeOS,
			UpgradeK8s:   opts.upgradeK8s,
			Reboot:       opts.reboot,
			EtcdSnapshot: opts.snapshot,
			Maintenance:  opts.maintenance,

			NodeMaintenance: opts.nodeMaintenance,
		},
		Status: v1alpha1.TalosUpgradeStatus{
			Phase:             v1alpha1.TalosUpgradePhaseAuthorized,
			AccessRequestName: "ar-1",
			AccessRequestUID:  "ar-uid-1",
			Grant:             grant.Name,
		},
	}
	plan, err := talos.ComputeUpgradePlan(tu, parsedCfg)
	if err != nil {
		t.Fatalf("ComputeUpgradePlan in setupFixture: %v", err)
	}
	tu.Status.ApprovedPlanDigest = plan.Digest
	tu.Status.ApprovedEndpoints = plan.Endpoints
	tu.Status.ApprovedEtcdEndpoints = plan.EtcdEndpoints

	granted := metav1.NewTime(baseTime)
	ar := &v1alpha1.AccessRequest{
		ObjectMeta: metav1.ObjectMeta{
			Name:              "ar-1",
			Namespace:         "jita",
			UID:               "ar-uid-1",
			CreationTimestamp: metav1.NewTime(baseTime.Add(-2 * time.Second)),
		},
		Spec: v1alpha1.AccessRequestSpec{
			Grant:        grant.Name,
			Target:       talos.FormatControllerTarget(tu.Name, tu.UID),
			Requester:    reqSA,
			RequesterUID: string(sa.UID),
			Subject: v1alpha1.SubjectDetails{
				Entry: "upgrader-sub",
				Claims: map[string]v1alpha1.ClaimRecord{
					"username": {Matched: "system:serviceaccount:agents:upgrader"},
				},
			},
		},
		Status: v1alpha1.AccessRequestStatus{
			Phase:     v1alpha1.PhaseGranted,
			Provider:  talos.ProviderName,
			GrantRef:  talos.ControllerGrantRef(tu.Namespace, tu.Name, tu.UID),
			GrantedAt: &granted,
			ExpiresAt: &expires,
			Approvals: []v1alpha1.Approval{{
				By:         "kubernetes:alice",
				RecordedBy: "alice",
				Entry:      "alice",
				At:         metav1.NewTime(baseTime.Add(-time.Second)),
				Claims:     map[string]v1alpha1.ClaimRecord{"username": {Matched: "alice"}},
				PlanDigest: plan.Digest,
			}},
		},
	}

	objs := []client.Object{sa, ac, ap, tu, ar}
	if opts.k8sNodes == nil {
		seen := map[string]bool{}
		for name, ep := range parsedCfg.Endpoints {
			if seen[name] {
				continue
			}
			seen[name] = true
			objs = append(objs, readyNodeWithIP(name, talos.EndpointHost(ep)))
		}
		for name, ep := range parsedCfg.EtcdEndpoints {
			if seen[name] {
				continue
			}
			seen[name] = true
			objs = append(objs, readyNodeWithIP(name, talos.EndpointHost(ep)))
		}
	} else {
		objs = append(objs, opts.k8sNodes...)
	}

	objs = append(objs, opts.extraObjs...)
	builder := fake.NewClientBuilder().WithScheme(scheme).WithStatusSubresource(tu, ar, ap).WithObjects(objs...).
		WithIndex(&corev1.Pod{}, "spec.nodeName", func(o client.Object) []string { return []string{o.(*corev1.Pod).Spec.NodeName} })
	fc := buildEvidenceTestClient(t, builder, ac, baseTime)
	cluster := &fakeTalosCluster{
		versions: map[string]string{
			"10.0.0.1:50000": "v1.11.5",
			"10.0.0.2:50000": "v1.11.5",
		},
		bootIDs: map[string]string{
			"10.0.0.1:50000": "boot-1-cp1",
			"10.0.0.2:50000": "boot-1-cp2",
		},
		etcdHealth:     EtcdHealth{Members: 3, HealthyMembers: 3},
		serviceErr:     map[string]error{},
		skipBootRotate: map[string]bool{},
	}
	rec := &Reconciler{
		Client:           fc,
		APIReader:        fc,
		UpgradeNamespace: "jita",
		EtcdSnapshotDir:  opts.etcdSnapshotDir,
		ClientFactory:    cluster,
		Clock:            func() time.Time { return baseTime },
		PollInterval:     time.Millisecond,
		NodeWaitTimeout:  2 * time.Second,
	}
	return fc, tu, ar, ac, sa, cluster, rec, baseTime
}

func TestReconcilerUpgradeOSSequentialAndGuardrails(t *testing.T) {
	baseGrantCfg := func() map[string]any {
		return map[string]any{
			"mode":                "controller",
			"operation":           "UpgradeOS",
			"endpoints":           map[string]string{"cp-1": "10.0.0.1:50000", "cp-2": "10.0.0.2:50000"},
			"allowedImagePattern": `^factory\.talos\.dev/installer/abc:v1\.[0-9]+\.[0-9]+$`,
			"maxMinorStep":        1,
			"maxVersion":          "v1.12.9",
		}
	}

	t.Run("multi-node sequential rollout succeeds with least-privilege roles", func(t *testing.T) {
		fc, tu, _, _, _, cluster, rec, _ := setupFixture(t, fixtureOpts{
			operation: v1alpha1.TalosOperationUpgradeOS,
			nodes:     []string{"cp-1", "cp-2"},
			upgradeOS: &v1alpha1.TalosUpgradeOSSpec{
				Image: "factory.talos.dev/installer/abc:v1.12.0",
			},
			grantCfg: baseGrantCfg(),
		})

		if _, err := rec.Reconcile(context.Background(), ctrl.Request{NamespacedName: client.ObjectKeyFromObject(tu)}); err != nil {
			t.Fatalf("Reconcile: %v", err)
		}

		var got v1alpha1.TalosUpgrade
		if err := fc.Get(context.Background(), client.ObjectKeyFromObject(tu), &got); err != nil {
			t.Fatal(err)
		}
		if got.Status.Phase != v1alpha1.TalosUpgradePhaseSucceeded {
			t.Fatalf("expected Succeeded, got %s (%s)", got.Status.Phase, got.Status.Message)
		}
		if len(got.Status.Nodes) != 2 || got.Status.Nodes[0].Phase != v1alpha1.TalosNodePhaseSucceeded || got.Status.Nodes[1].Phase != v1alpha1.TalosNodePhaseSucceeded {
			t.Fatalf("expected both nodes Succeeded, got %+v", got.Status.Nodes)
		}
		if !slices.Equal(cluster.events, []string{"upgrade:10.0.0.1:50000", "upgrade:10.0.0.2:50000"}) {
			t.Fatalf("expected strict sequential upgrade order, got %v", cluster.events)
		}
		roles := cluster.rolesUsed()
		if roles[0] != talos.RoleReader {
			t.Fatalf("expected pre-flight to start with os:reader, got %v", roles)
		}
		adminCount := 0
		for _, r := range roles {
			if r == talos.RoleAdmin {
				adminCount++
			}
		}
		if adminCount != 2 {
			t.Fatalf("expected exactly 2 os:admin mints (1 per upgraded node), got %d in %v", adminCount, roles)
		}
	})

	t.Run("already at target version never mints os:admin", func(t *testing.T) {
		fc, tu, _, _, _, cluster, rec, _ := setupFixture(t, fixtureOpts{
			operation: v1alpha1.TalosOperationUpgradeOS,
			nodes:     []string{"cp-1"},
			upgradeOS: &v1alpha1.TalosUpgradeOSSpec{
				Image: "factory.talos.dev/installer/abc:v1.11.5",
			},
			grantCfg: baseGrantCfg(),
		})

		if _, err := rec.Reconcile(context.Background(), ctrl.Request{NamespacedName: client.ObjectKeyFromObject(tu)}); err != nil {
			t.Fatalf("Reconcile: %v", err)
		}
		var got v1alpha1.TalosUpgrade
		if err := fc.Get(context.Background(), client.ObjectKeyFromObject(tu), &got); err != nil {
			t.Fatal(err)
		}
		if got.Status.Phase != v1alpha1.TalosUpgradePhaseSucceeded {
			t.Fatalf("expected Succeeded, got %s (%s)", got.Status.Phase, got.Status.Message)
		}
		if slices.Contains(cluster.rolesUsed(), talos.RoleAdmin) {
			t.Fatalf("expected zero os:admin mints when already at target version, got %v", cluster.rolesUsed())
		}
	})

	t.Run("downgrade rejected before minting os:admin", func(t *testing.T) {
		fc, tu, _, _, _, cluster, rec, _ := setupFixture(t, fixtureOpts{
			operation: v1alpha1.TalosOperationUpgradeOS,
			nodes:     []string{"cp-1"},
			upgradeOS: &v1alpha1.TalosUpgradeOSSpec{
				Image: "factory.talos.dev/installer/abc:v1.11.4",
			},
			grantCfg: baseGrantCfg(),
		})

		if _, err := rec.Reconcile(context.Background(), ctrl.Request{NamespacedName: client.ObjectKeyFromObject(tu)}); err != nil {
			t.Fatalf("Reconcile: %v", err)
		}
		var got v1alpha1.TalosUpgrade
		if err := fc.Get(context.Background(), client.ObjectKeyFromObject(tu), &got); err != nil {
			t.Fatal(err)
		}
		if got.Status.Phase != v1alpha1.TalosUpgradePhaseFailed || !strings.Contains(got.Status.Message, "downgrade") {
			t.Fatalf("expected Failed with downgrade message, got %s (%s)", got.Status.Phase, got.Status.Message)
		}
		if slices.Contains(cluster.rolesUsed(), talos.RoleAdmin) {
			t.Fatalf("downgrade must fail before minting os:admin, got roles %v", cluster.rolesUsed())
		}
	})

	t.Run("minor jump > 1 rejected before minting os:admin", func(t *testing.T) {
		fc, tu, _, _, _, cluster, rec, _ := setupFixture(t, fixtureOpts{
			operation: v1alpha1.TalosOperationUpgradeOS,
			nodes:     []string{"cp-1"},
			upgradeOS: &v1alpha1.TalosUpgradeOSSpec{
				Image: "factory.talos.dev/installer/abc:v1.12.0",
			},
			grantCfg: baseGrantCfg(),
		})
		cluster.versions["10.0.0.1:50000"] = "v1.10.0"

		if _, err := rec.Reconcile(context.Background(), ctrl.Request{NamespacedName: client.ObjectKeyFromObject(tu)}); err != nil {
			t.Fatalf("Reconcile: %v", err)
		}
		var got v1alpha1.TalosUpgrade
		if err := fc.Get(context.Background(), client.ObjectKeyFromObject(tu), &got); err != nil {
			t.Fatal(err)
		}
		if got.Status.Phase != v1alpha1.TalosUpgradePhaseFailed || !strings.Contains(got.Status.Message, "exceeds maxMinorStep") {
			t.Fatalf("expected Failed with maxMinorStep message, got %s (%s)", got.Status.Phase, got.Status.Message)
		}
		if slices.Contains(cluster.rolesUsed(), talos.RoleAdmin) {
			t.Fatalf("minor jump > 1 must fail before minting os:admin, got roles %v", cluster.rolesUsed())
		}
	})

	t.Run("unhealthy etcd blocks upgrade before minting os:admin", func(t *testing.T) {
		fc, tu, _, _, _, cluster, rec, _ := setupFixture(t, fixtureOpts{
			operation: v1alpha1.TalosOperationUpgradeOS,
			nodes:     []string{"cp-1"},
			upgradeOS: &v1alpha1.TalosUpgradeOSSpec{
				Image: "factory.talos.dev/installer/abc:v1.12.0",
			},
			grantCfg: baseGrantCfg(),
		})
		cluster.etcdHealth = EtcdHealth{Members: 3, HealthyMembers: 1}

		if _, err := rec.Reconcile(context.Background(), ctrl.Request{NamespacedName: client.ObjectKeyFromObject(tu)}); err != nil {
			t.Fatalf("Reconcile: %v", err)
		}
		var got v1alpha1.TalosUpgrade
		if err := fc.Get(context.Background(), client.ObjectKeyFromObject(tu), &got); err != nil {
			t.Fatal(err)
		}
		if got.Status.Phase != v1alpha1.TalosUpgradePhaseFailed || !strings.Contains(got.Status.Message, "etcd") {
			t.Fatalf("expected Failed with etcd health error, got %s (%s)", got.Status.Phase, got.Status.Message)
		}
		if slices.Contains(cluster.rolesUsed(), talos.RoleAdmin) {
			t.Fatalf("unhealthy etcd must block before minting os:admin, got roles %v", cluster.rolesUsed())
		}
	})

	t.Run("NotReady Kubernetes node blocks upgrade before minting os:admin", func(t *testing.T) {
		notReady := &corev1.Node{
			ObjectMeta: metav1.ObjectMeta{Name: "cp-2"},
			Status: corev1.NodeStatus{
				Addresses: []corev1.NodeAddress{{Type: corev1.NodeInternalIP, Address: "10.0.0.2"}},
				Conditions: []corev1.NodeCondition{
					{Type: corev1.NodeReady, Status: corev1.ConditionFalse},
				},
			},
		}
		fc, tu, _, _, _, cluster, rec, _ := setupFixture(t, fixtureOpts{
			operation: v1alpha1.TalosOperationUpgradeOS,
			nodes:     []string{"cp-1"},
			upgradeOS: &v1alpha1.TalosUpgradeOSSpec{
				Image: "factory.talos.dev/installer/abc:v1.12.0",
			},
			grantCfg: baseGrantCfg(),
			k8sNodes: []client.Object{readyNodeWithIP("cp-1", "10.0.0.1"), notReady},
		})

		if _, err := rec.Reconcile(context.Background(), ctrl.Request{NamespacedName: client.ObjectKeyFromObject(tu)}); err != nil {
			t.Fatalf("Reconcile: %v", err)
		}
		var got v1alpha1.TalosUpgrade
		if err := fc.Get(context.Background(), client.ObjectKeyFromObject(tu), &got); err != nil {
			t.Fatal(err)
		}
		if got.Status.Phase != v1alpha1.TalosUpgradePhaseFailed || !strings.Contains(got.Status.Message, "not Ready") {
			t.Fatalf("expected Failed with not Ready error, got %s (%s)", got.Status.Phase, got.Status.Message)
		}
		if slices.Contains(cluster.rolesUsed(), talos.RoleAdmin) {
			t.Fatalf("NotReady node must block before minting os:admin, got roles %v", cluster.rolesUsed())
		}
	})
}

func TestReconcilerUpgradeK8s(t *testing.T) {
	fc, tu, _, _, _, cluster, rec, _ := setupFixture(t, fixtureOpts{
		operation: v1alpha1.TalosOperationUpgradeK8s,
		nodes:     []string{"cp-1"},
		upgradeK8s: &v1alpha1.TalosUpgradeK8sSpec{
			ToVersion: "v1.34.0",
			DryRun:    true,
		},
		grantCfg: map[string]any{
			"mode":         "controller",
			"operation":    "UpgradeK8s",
			"endpoints":    map[string]string{"cp-1": "10.0.0.1:50000"},
			"maxMinorStep": 1,
			"maxVersion":   "v1.34.5",
		},
	})

	var gotDryRun bool
	var gotStep int
	var gotMax string
	cluster.k8sHook = func(_ context.Context, req UpgradeK8sRequest) (string, string, error) {
		gotDryRun = req.DryRun
		gotStep = req.MaxMinorStep
		if req.MaxVersion != nil {
			gotMax = req.MaxVersion.String()
		}
		return "v1.33.2", "dry-run verified Kubernetes v1.33.2 -> " + req.ToVersion, nil
	}

	if _, err := rec.Reconcile(context.Background(), ctrl.Request{NamespacedName: client.ObjectKeyFromObject(tu)}); err != nil {
		t.Fatalf("Reconcile: %v", err)
	}
	var got v1alpha1.TalosUpgrade
	if err := fc.Get(context.Background(), client.ObjectKeyFromObject(tu), &got); err != nil {
		t.Fatal(err)
	}
	if got.Status.Phase != v1alpha1.TalosUpgradePhaseSucceeded {
		t.Fatalf("expected Succeeded, got %s (%s)", got.Status.Phase, got.Status.Message)
	}
	if !gotDryRun || gotStep != 1 || gotMax != "v1.34.5" {
		t.Fatalf("unexpected UpgradeK8s args: dryRun=%v maxMinorStep=%d maxVersion=%q", gotDryRun, gotStep, gotMax)
	}
	if got.Status.CurrentVersion != "v1.33.2" || got.Status.TargetVersion != "v1.34.0" {
		t.Fatalf("unexpected version status: current=%q target=%q", got.Status.CurrentVersion, got.Status.TargetVersion)
	}
	if slices.Contains(cluster.rolesUsed(), talos.RoleAdmin) {
		t.Fatalf("UpgradeK8s dry-run must never mint os:admin, got roles %v", cluster.rolesUsed())
	}
}

func TestReconcilerRebootSequentialUsesOperatorOnly(t *testing.T) {
	fc, tu, _, _, _, cluster, rec, _ := setupFixture(t, fixtureOpts{
		operation: v1alpha1.TalosOperationReboot,
		nodes:     []string{"cp-1", "cp-2"},
		reboot: &v1alpha1.TalosRebootSpec{
			Mode: v1alpha1.TalosRebootModePowercycle,
		},
		grantCfg: map[string]any{
			"mode":            "controller",
			"operation":       "Reboot",
			"endpoints":       map[string]string{"cp-1": "10.0.0.1:50000", "cp-2": "10.0.0.2:50000"},
			"allowPowercycle": true,
		},
	})

	if _, err := rec.Reconcile(context.Background(), ctrl.Request{NamespacedName: client.ObjectKeyFromObject(tu)}); err != nil {
		t.Fatalf("Reconcile: %v", err)
	}
	var got v1alpha1.TalosUpgrade
	if err := fc.Get(context.Background(), client.ObjectKeyFromObject(tu), &got); err != nil {
		t.Fatal(err)
	}
	if got.Status.Phase != v1alpha1.TalosUpgradePhaseSucceeded {
		t.Fatalf("expected Succeeded, got %s (%s)", got.Status.Phase, got.Status.Message)
	}
	if !slices.Equal(cluster.events, []string{"reboot:10.0.0.1:50000:powercycle", "reboot:10.0.0.2:50000:powercycle"}) {
		t.Fatalf("unexpected reboot sequence: %v", cluster.events)
	}
	roles := cluster.rolesUsed()
	if slices.Contains(roles, talos.RoleAdmin) || slices.Contains(roles, talos.RoleEtcdBackup) {
		t.Fatalf("Reboot must use only os:reader and os:operator, got %v", roles)
	}
	if !slices.Contains(roles, talos.RoleOperator) {
		t.Fatalf("expected os:operator to be used for Reboot, got %v", roles)
	}
}

// Reboot and UpgradeOS must not make the target node's current Talos service
// state a mandatory pre-flight gate: a Ready node with a degraded service can
// still be repaired, and a same-version UpgradeOS is a no-op. Post-op
// verification must still wait for services to converge after a real mutation.
func TestReconcilerDegradedTargetServiceRecovery(t *testing.T) {
	baseRebootCfg := func() map[string]any {
		return map[string]any{
			"mode":      "controller",
			"operation": "Reboot",
			"endpoints": map[string]string{"cp-1": "10.0.0.1:50000"},
		}
	}
	baseOSCfg := func() map[string]any {
		return map[string]any{
			"mode":                "controller",
			"operation":           "UpgradeOS",
			"endpoints":           map[string]string{"cp-1": "10.0.0.1:50000"},
			"allowedImagePattern": `^factory\.talos\.dev/installer/abc:v1\.[0-9]+\.[0-9]+$`,
			"maxMinorStep":        1,
			"maxVersion":          "v1.12.9",
		}
	}
	const target = "10.0.0.1:50000"

	t.Run("Ready-but-degraded Reboot is allowed and waits for post-op recovery", func(t *testing.T) {
		fc, tu, _, _, _, cluster, rec, _ := setupFixture(t, fixtureOpts{
			operation: v1alpha1.TalosOperationReboot,
			nodes:     []string{"cp-1"},
			reboot:    &v1alpha1.TalosRebootSpec{Mode: v1alpha1.TalosRebootModeDefault},
			grantCfg:  baseRebootCfg(),
		})
		cluster.mu.Lock()
		cluster.serviceErr[target] = errors.New("unhealthy services on " + target + ": kubelet (Running, unhealthy)")
		cluster.mu.Unlock()
		cluster.rebootHook = func(_ context.Context, endpoint string, _ v1alpha1.TalosRebootMode) error {
			cluster.mu.Lock()
			delete(cluster.serviceErr, endpoint)
			cluster.mu.Unlock()
			return nil
		}

		if _, err := rec.Reconcile(context.Background(), ctrl.Request{NamespacedName: client.ObjectKeyFromObject(tu)}); err != nil {
			t.Fatalf("Reconcile: %v", err)
		}
		var got v1alpha1.TalosUpgrade
		if err := fc.Get(context.Background(), client.ObjectKeyFromObject(tu), &got); err != nil {
			t.Fatal(err)
		}
		if got.Status.Phase != v1alpha1.TalosUpgradePhaseSucceeded {
			t.Fatalf("expected Succeeded, got %s (%s)", got.Status.Phase, got.Status.Message)
		}
		if !slices.Equal(cluster.events, []string{"reboot:" + target + ":default"}) {
			t.Fatalf("expected Reboot dispatch despite degraded target service, got %v", cluster.events)
		}
	})

	t.Run("Ready-but-degraded UpgradeOS is allowed and waits for post-op recovery", func(t *testing.T) {
		fc, tu, _, _, _, cluster, rec, _ := setupFixture(t, fixtureOpts{
			operation: v1alpha1.TalosOperationUpgradeOS,
			nodes:     []string{"cp-1"},
			upgradeOS: &v1alpha1.TalosUpgradeOSSpec{Image: "factory.talos.dev/installer/abc:v1.12.0"},
			grantCfg:  baseOSCfg(),
		})
		cluster.mu.Lock()
		cluster.serviceErr[target] = errors.New("unhealthy services on " + target + ": kubelet (Running, unhealthy)")
		cluster.mu.Unlock()
		cluster.upgradeOSHook = func(_ context.Context, endpoint, _ string, _ v1alpha1.TalosRebootMode) error {
			cluster.mu.Lock()
			delete(cluster.serviceErr, endpoint)
			cluster.mu.Unlock()
			return nil
		}

		if _, err := rec.Reconcile(context.Background(), ctrl.Request{NamespacedName: client.ObjectKeyFromObject(tu)}); err != nil {
			t.Fatalf("Reconcile: %v", err)
		}
		var got v1alpha1.TalosUpgrade
		if err := fc.Get(context.Background(), client.ObjectKeyFromObject(tu), &got); err != nil {
			t.Fatal(err)
		}
		if got.Status.Phase != v1alpha1.TalosUpgradePhaseSucceeded {
			t.Fatalf("expected Succeeded, got %s (%s)", got.Status.Phase, got.Status.Message)
		}
		if !slices.Equal(cluster.events, []string{"upgrade:" + target}) {
			t.Fatalf("expected UpgradeOS dispatch despite degraded target service, got %v", cluster.events)
		}
	})

	t.Run("same-version UpgradeOS no-op succeeds with degraded target service", func(t *testing.T) {
		fc, tu, _, _, _, cluster, rec, _ := setupFixture(t, fixtureOpts{
			operation: v1alpha1.TalosOperationUpgradeOS,
			nodes:     []string{"cp-1"},
			upgradeOS: &v1alpha1.TalosUpgradeOSSpec{Image: "factory.talos.dev/installer/abc:v1.11.5"},
			grantCfg:  baseOSCfg(),
		})
		cluster.mu.Lock()
		cluster.serviceErr[target] = errors.New("unhealthy services on " + target + ": kubelet (Running, unhealthy)")
		cluster.mu.Unlock()

		if _, err := rec.Reconcile(context.Background(), ctrl.Request{NamespacedName: client.ObjectKeyFromObject(tu)}); err != nil {
			t.Fatalf("Reconcile: %v", err)
		}
		var got v1alpha1.TalosUpgrade
		if err := fc.Get(context.Background(), client.ObjectKeyFromObject(tu), &got); err != nil {
			t.Fatal(err)
		}
		if got.Status.Phase != v1alpha1.TalosUpgradePhaseSucceeded {
			t.Fatalf("expected Succeeded no-op, got %s (%s)", got.Status.Phase, got.Status.Message)
		}
		if len(got.Status.Nodes) != 1 || got.Status.Nodes[0].Message != "already at target version" {
			t.Fatalf("expected already-at-target node status, got %+v", got.Status.Nodes)
		}
		if len(cluster.events) != 0 {
			t.Fatalf("expected zero mutating RPCs for same-version no-op, got %v", cluster.events)
		}
		if slices.Contains(cluster.rolesUsed(), talos.RoleAdmin) {
			t.Fatalf("expected zero os:admin mints for same-version no-op, got %v", cluster.rolesUsed())
		}
	})
}

func TestReconcilerEtcdSnapshotUsesBackupRoleOnly(t *testing.T) {
	snapDir := t.TempDir()
	fc, tu, _, _, _, cluster, rec, _ := setupFixture(t, fixtureOpts{
		operation:       v1alpha1.TalosOperationEtcdSnapshot,
		nodes:           []string{"cp-1"},
		snapshot:        &v1alpha1.TalosEtcdSnapshotSpec{},
		etcdSnapshotDir: snapDir,
		grantCfg: map[string]any{
			"mode":             "controller",
			"operation":        "EtcdSnapshot",
			"endpoints":        map[string]string{"cp-1": "10.0.0.1:50000"},
			"maxSnapshotBytes": 4096,
		},
	})
	cluster.snapshotData = []byte("synthetic-etcd-snapshot-payload")

	if _, err := rec.Reconcile(context.Background(), ctrl.Request{NamespacedName: client.ObjectKeyFromObject(tu)}); err != nil {
		t.Fatalf("Reconcile: %v", err)
	}
	var got v1alpha1.TalosUpgrade
	if err := fc.Get(context.Background(), client.ObjectKeyFromObject(tu), &got); err != nil {
		t.Fatal(err)
	}
	if got.Status.Phase != v1alpha1.TalosUpgradePhaseSucceeded {
		t.Fatalf("expected Succeeded, got %s (%s)", got.Status.Phase, got.Status.Message)
	}
	if got.Status.EtcdSnapshot == nil {
		t.Fatal("expected status.etcdSnapshot metadata")
	}
	if got.Status.EtcdSnapshot.Node != "cp-1" || got.Status.EtcdSnapshot.SizeBytes != int64(len(cluster.snapshotData)) || len(got.Status.EtcdSnapshot.SHA256) != 64 {
		t.Fatalf("unexpected snapshot status: %+v", got.Status.EtcdSnapshot)
	}
	info, err := os.Stat(filepath.Join(snapDir, got.Status.EtcdSnapshot.FileName))
	if err != nil {
		t.Fatalf("stat written snapshot: %v", err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("expected 0600 snapshot permissions, got %#o", info.Mode().Perm())
	}
	roles := cluster.rolesUsed()
	if slices.Contains(roles, talos.RoleAdmin) || slices.Contains(roles, talos.RoleOperator) {
		t.Fatalf("EtcdSnapshot must use only os:reader and os:etcd:backup, got %v", roles)
	}
	if !slices.Contains(roles, talos.RoleEtcdBackup) {
		t.Fatalf("expected os:etcd:backup to be used, got %v", roles)
	}
}

func TestEtcdSnapshotDeletionRetainsMutualExclusionUntilStreamReturns(t *testing.T) {
	ctx := context.Background()
	fc, tu, _, _, _, cluster, rec, _ := setupFixture(t, fixtureOpts{
		operation:       v1alpha1.TalosOperationEtcdSnapshot,
		nodes:           []string{"cp-1"},
		snapshot:        &v1alpha1.TalosEtcdSnapshotSpec{},
		etcdSnapshotDir: t.TempDir(),
		grantCfg: map[string]any{
			"mode":      "controller",
			"operation": "EtcdSnapshot",
			"endpoints": map[string]string{"cp-1": "10.0.0.1:50000"},
		},
	})
	key := client.ObjectKeyFromObject(tu)
	peer := &v1alpha1.TalosUpgrade{ObjectMeta: metav1.ObjectMeta{UID: "peer"}}
	cluster.snapshotData = []byte("synthetic snapshot")
	cluster.snapshotHook = func() {
		var live v1alpha1.TalosUpgrade
		if err := fc.Get(ctx, key, &live); err != nil {
			t.Fatal(err)
		}
		if err := fc.Delete(ctx, &live); err != nil {
			t.Fatal(err)
		}
		if err := fc.Get(ctx, key, &live); err != nil {
			t.Fatalf("snapshot object disappeared before stream returned: %v", err)
		}
		if live.DeletionTimestamp.IsZero() || talos.HasActiveFence(&live) {
			t.Fatalf("expected deletion pending without a dispatch fence, got %+v", live.Status)
		}
		// Revocation can terminalize the object separately from the stream.
		live.Status.Phase = v1alpha1.TalosUpgradePhaseCancelled
		if err := fc.Status().Update(ctx, &live); err != nil {
			t.Fatal(err)
		}
		if err := rec.checkMutualExclusion(ctx, peer); !errors.Is(err, errAnotherUpgradeActive) {
			t.Fatalf("expected mutual exclusion while the stream is open, got %v", err)
		}
	}
	if _, err := rec.Reconcile(ctx, ctrl.Request{NamespacedName: key}); err != nil {
		t.Fatal(err)
	}
	var live v1alpha1.TalosUpgrade
	if err := fc.Get(ctx, key, &live); !apierrors.IsNotFound(err) {
		t.Fatalf("expected deletion after stream returned, got %v", err)
	}
	if err := rec.checkMutualExclusion(ctx, peer); err != nil {
		t.Fatalf("expected mutual exclusion released after the stream returned: %v", err)
	}
}

func TestReconcilerMidRolloutAuthorizationDriftAndCancel(t *testing.T) {
	baseGrantCfg := func() map[string]any {
		return map[string]any{
			"mode":                "controller",
			"operation":           "UpgradeOS",
			"endpoints":           map[string]string{"cp-1": "10.0.0.1:50000", "cp-2": "10.0.0.2:50000"},
			"allowedImagePattern": `^factory\.talos\.dev/installer/abc:v1\.[0-9]+\.[0-9]+$`,
		}
	}

	t.Run("revoking AccessRequest between node 1 and node 2 cancels before node 2", func(t *testing.T) {
		fc, tu, ar, _, _, cluster, rec, _ := setupFixture(t, fixtureOpts{
			operation: v1alpha1.TalosOperationUpgradeOS,
			nodes:     []string{"cp-1", "cp-2"},
			upgradeOS: &v1alpha1.TalosUpgradeOSSpec{Image: "factory.talos.dev/installer/abc:v1.12.0"},
			grantCfg:  baseGrantCfg(),
		})
		cluster.upgradeOSHook = func(ctx context.Context, endpoint, _ string, _ v1alpha1.TalosRebootMode) error {
			if endpoint == "10.0.0.1:50000" {
				var liveAR v1alpha1.AccessRequest
				if err := fc.Get(ctx, client.ObjectKeyFromObject(ar), &liveAR); err != nil {
					return err
				}
				liveAR.Status.Phase = v1alpha1.PhaseRevoked
				return fc.Status().Update(ctx, &liveAR)
			}
			return nil
		}

		if _, err := rec.Reconcile(context.Background(), ctrl.Request{NamespacedName: client.ObjectKeyFromObject(tu)}); err != nil {
			t.Fatalf("Reconcile: %v", err)
		}
		var got v1alpha1.TalosUpgrade
		if err := fc.Get(context.Background(), client.ObjectKeyFromObject(tu), &got); err != nil {
			t.Fatal(err)
		}
		if got.Status.Phase != v1alpha1.TalosUpgradePhaseCancelled {
			t.Fatalf("expected Cancelled after mid-rollout revocation, got %s (%s)", got.Status.Phase, got.Status.Message)
		}
		if !slices.Equal(cluster.events, []string{"upgrade:10.0.0.1:50000"}) {
			t.Fatalf("node 2 must not be upgraded after revocation, got events %v", cluster.events)
		}
	})

	t.Run("expiring AccessRequest between node 1 and node 2 cancels before node 2", func(t *testing.T) {
		fc, tu, _, _, _, cluster, rec, baseTime := setupFixture(t, fixtureOpts{
			operation: v1alpha1.TalosOperationUpgradeOS,
			nodes:     []string{"cp-1", "cp-2"},
			upgradeOS: &v1alpha1.TalosUpgradeOSSpec{Image: "factory.talos.dev/installer/abc:v1.12.0"},
			grantCfg:  baseGrantCfg(),
		})
		now := baseTime
		rec.Clock = func() time.Time { return now }
		cluster.upgradeOSHook = func(_ context.Context, endpoint, _ string, _ v1alpha1.TalosRebootMode) error {
			if endpoint == "10.0.0.1:50000" {
				now = baseTime.Add(time.Hour)
			}
			return nil
		}

		if _, err := rec.Reconcile(context.Background(), ctrl.Request{NamespacedName: client.ObjectKeyFromObject(tu)}); err != nil {
			t.Fatalf("Reconcile: %v", err)
		}
		var got v1alpha1.TalosUpgrade
		if err := fc.Get(context.Background(), client.ObjectKeyFromObject(tu), &got); err != nil {
			t.Fatal(err)
		}
		if got.Status.Phase != v1alpha1.TalosUpgradePhaseCancelled {
			t.Fatalf("expected Cancelled after expiry, got %s (%s)", got.Status.Phase, got.Status.Message)
		}
		if !slices.Equal(cluster.events, []string{"upgrade:10.0.0.1:50000"}) {
			t.Fatalf("node 2 must not be upgraded after expiry, got events %v", cluster.events)
		}
	})

	t.Run("narrowing AccessCatalog endpoints between node 1 and node 2 stops before node 2", func(t *testing.T) {
		fc, tu, _, ac, _, cluster, rec, _ := setupFixture(t, fixtureOpts{
			operation: v1alpha1.TalosOperationUpgradeOS,
			nodes:     []string{"cp-1", "cp-2"},
			upgradeOS: &v1alpha1.TalosUpgradeOSSpec{Image: "factory.talos.dev/installer/abc:v1.12.0"},
			grantCfg:  baseGrantCfg(),
		})
		cluster.upgradeOSHook = func(ctx context.Context, endpoint, _ string, _ v1alpha1.TalosRebootMode) error {
			if endpoint == "10.0.0.1:50000" {
				var liveAC v1alpha1.AccessCatalog
				if err := fc.Get(ctx, client.ObjectKeyFromObject(ac), &liveAC); err != nil {
					return err
				}
				narrowed := baseGrantCfg()
				narrowed["endpoints"] = map[string]string{"cp-1": "10.0.0.1:50000"}
				liveAC.Spec.Grants[0].Config = makeRawJSON(t, narrowed)
				return fc.Update(ctx, &liveAC)
			}
			return nil
		}

		if _, err := rec.Reconcile(context.Background(), ctrl.Request{NamespacedName: client.ObjectKeyFromObject(tu)}); err != nil {
			t.Fatalf("Reconcile: %v", err)
		}
		var got v1alpha1.TalosUpgrade
		if err := fc.Get(context.Background(), client.ObjectKeyFromObject(tu), &got); err != nil {
			t.Fatal(err)
		}
		if got.Status.Phase != v1alpha1.TalosUpgradePhaseCancelled {
			t.Fatalf("expected Cancelled after catalog endpoint removal, got %s (%s)", got.Status.Phase, got.Status.Message)
		}
		if !slices.Equal(cluster.events, []string{"upgrade:10.0.0.1:50000"}) {
			t.Fatalf("node 2 must not be upgraded after catalog narrowing, got events %v", cluster.events)
		}
	})

	t.Run("requester ServiceAccount UID change between nodes cancels before node 2", func(t *testing.T) {
		fc, tu, _, _, sa, cluster, rec, _ := setupFixture(t, fixtureOpts{
			operation: v1alpha1.TalosOperationUpgradeOS,
			nodes:     []string{"cp-1", "cp-2"},
			upgradeOS: &v1alpha1.TalosUpgradeOSSpec{Image: "factory.talos.dev/installer/abc:v1.12.0"},
			grantCfg:  baseGrantCfg(),
		})
		cluster.upgradeOSHook = func(ctx context.Context, endpoint, _ string, _ v1alpha1.TalosRebootMode) error {
			if endpoint == "10.0.0.1:50000" {
				if err := fc.Delete(ctx, sa); err != nil {
					return err
				}
				recreated := sa.DeepCopy()
				recreated.ResourceVersion = ""
				recreated.UID = "sa-uid-recreated"
				return fc.Create(ctx, recreated)
			}
			return nil
		}

		if _, err := rec.Reconcile(context.Background(), ctrl.Request{NamespacedName: client.ObjectKeyFromObject(tu)}); err != nil {
			t.Fatalf("Reconcile: %v", err)
		}
		var got v1alpha1.TalosUpgrade
		if err := fc.Get(context.Background(), client.ObjectKeyFromObject(tu), &got); err != nil {
			t.Fatal(err)
		}
		if got.Status.Phase != v1alpha1.TalosUpgradePhaseCancelled {
			t.Fatalf("expected Cancelled after SA UID change, got %s (%s)", got.Status.Phase, got.Status.Message)
		}
		if !slices.Equal(cluster.events, []string{"upgrade:10.0.0.1:50000"}) {
			t.Fatalf("node 2 must not be upgraded after SA recreation, got events %v", cluster.events)
		}
	})

	t.Run("Cancel aborts in-flight RPC only for matching AccessRequest UID", func(t *testing.T) {
		fc, tu, ar, _, _, cluster, rec, _ := setupFixture(t, fixtureOpts{
			operation: v1alpha1.TalosOperationUpgradeOS,
			nodes:     []string{"cp-1"},
			upgradeOS: &v1alpha1.TalosUpgradeOSSpec{Image: "factory.talos.dev/installer/abc:v1.12.0"},
			grantCfg:  baseGrantCfg(),
		})
		started := make(chan struct{})
		cluster.upgradeOSHook = func(ctx context.Context, _, _ string, _ v1alpha1.TalosRebootMode) error {
			close(started)
			<-ctx.Done()
			return ctx.Err()
		}

		done := make(chan error, 1)
		go func() {
			_, err := rec.Reconcile(context.Background(), ctrl.Request{NamespacedName: client.ObjectKeyFromObject(tu)})
			done <- err
		}()
		<-started
		// Mismatched AccessRequest UID must NOT cancel the active run.
		rec.Cancel(tu.UID, "other-ar-uid")
		select {
		case err := <-done:
			t.Fatalf("mismatched AccessRequest UID unexpectedly cancelled run (err=%v)", err)
		case <-time.After(30 * time.Millisecond):
		}
		// Matching (tu.UID, ar.UID) cancels the active run.
		rec.Cancel(tu.UID, ar.UID)
		if err := <-done; err != nil {
			t.Fatalf("Reconcile returned error after Cancel: %v", err)
		}
		var got v1alpha1.TalosUpgrade
		if err := fc.Get(context.Background(), client.ObjectKeyFromObject(tu), &got); err != nil {
			t.Fatal(err)
		}
		if got.Status.Phase != v1alpha1.TalosUpgradePhaseCancelled {
			t.Fatalf("expected Cancelled after in-flight Cancel, got %s (%s)", got.Status.Phase, got.Status.Message)
		}
	})
}

func TestReconcilerReviewRegressions(t *testing.T) {
	baseOSGrant := func() map[string]any {
		return map[string]any{
			"mode":                "controller",
			"operation":           "UpgradeOS",
			"endpoints":           map[string]string{"cp-1": "10.0.0.1:50000", "cp-2": "10.0.0.2:50000"},
			"allowedImagePattern": `^factory\.talos\.dev/installer/abc:v1\.[0-9]+\.[0-9]+$`,
			"maxMinorStep":        1,
			"maxVersion":          "v1.12.9",
		}
	}

	t.Run("delayed reboot blocks advancing until pre-boot ID changes", func(t *testing.T) {
		fc, tu, _, _, _, cluster, rec, _ := setupFixture(t, fixtureOpts{
			operation: v1alpha1.TalosOperationReboot,
			nodes:     []string{"cp-1", "cp-2"},
			reboot:    &v1alpha1.TalosRebootSpec{Mode: v1alpha1.TalosRebootModeDefault},
			grantCfg: map[string]any{
				"mode":      "controller",
				"operation": "Reboot",
				"endpoints": map[string]string{"cp-1": "10.0.0.1:50000", "cp-2": "10.0.0.2:50000"},
			},
		})
		cluster.skipBootRotate["10.0.0.1:50000"] = true
		polls := 0
		cluster.bootIDHook = func(_ context.Context, endpoint string) (string, error) {
			if endpoint == "10.0.0.1:50000" {
				polls++
				// Poll 1 is pre-flight capture; polls 2-3 still report old boot ID
				// (node has not rebooted yet); poll 4 reports new boot ID.
				if polls < 4 {
					return "boot-1-cp1", nil
				}
				return "boot-2-cp1", nil
			}
			cluster.mu.Lock()
			defer cluster.mu.Unlock()
			return cluster.bootIDs[endpoint], nil
		}
		cluster.rebootHook = func(_ context.Context, endpoint string, _ v1alpha1.TalosRebootMode) error {
			if endpoint == "10.0.0.2:50000" && polls < 4 {
				return errors.New("node 2 started rebooting before node 1 changed boot ID")
			}
			return nil
		}

		if _, err := rec.Reconcile(context.Background(), ctrl.Request{NamespacedName: client.ObjectKeyFromObject(tu)}); err != nil {
			t.Fatalf("Reconcile: %v", err)
		}
		var got v1alpha1.TalosUpgrade
		if err := fc.Get(context.Background(), client.ObjectKeyFromObject(tu), &got); err != nil {
			t.Fatal(err)
		}
		if got.Status.Phase != v1alpha1.TalosUpgradePhaseSucceeded {
			t.Fatalf("expected Succeeded after delayed boot ID change, got %s (%s)", got.Status.Phase, got.Status.Message)
		}
		if polls < 4 {
			t.Fatalf("expected at least 4 boot ID polls before advancing, got %d", polls)
		}
	})

	t.Run("restart after dispatch in WaitingForReady resumes without replaying Reboot", func(t *testing.T) {
		fc, tu, _, _, _, cluster, rec, baseTime := setupFixture(t, fixtureOpts{
			operation: v1alpha1.TalosOperationReboot,
			nodes:     []string{"cp-1", "cp-2"},
			reboot:    &v1alpha1.TalosRebootSpec{Mode: v1alpha1.TalosRebootModeDefault},
			grantCfg: map[string]any{
				"mode":      "controller",
				"operation": "Reboot",
				"endpoints": map[string]string{"cp-1": "10.0.0.1:50000", "cp-2": "10.0.0.2:50000"},
			},
		})
		dispatched := metav1.NewTime(baseTime.Add(5 * time.Second))
		tu.Status.Phase = v1alpha1.TalosUpgradePhaseRunning
		tu.Status.Nodes = []v1alpha1.TalosUpgradeNodeStatus{
			{
				Name:         "cp-1",
				Endpoint:     "10.0.0.1:50000",
				Phase:        v1alpha1.TalosNodePhaseWaitingForReady,
				PreBootID:    "boot-1-cp1",
				NodeIdentity: "node-10.0.0.1",
				HardwareUUID: "uuid-10.0.0.1",
				DispatchedAt: &dispatched,
			},
			{Name: "cp-2", Endpoint: "10.0.0.2:50000", Phase: v1alpha1.TalosNodePhasePending},
		}
		if err := fc.Status().Update(context.Background(), tu); err != nil {
			t.Fatal(err)
		}
		// cp-1 has already completed its reboot.
		cluster.bootIDs["10.0.0.1:50000"] = "boot-2-cp1"

		if _, err := rec.Reconcile(context.Background(), ctrl.Request{NamespacedName: client.ObjectKeyFromObject(tu)}); err != nil {
			t.Fatalf("Reconcile: %v", err)
		}
		var got v1alpha1.TalosUpgrade
		if err := fc.Get(context.Background(), client.ObjectKeyFromObject(tu), &got); err != nil {
			t.Fatal(err)
		}
		if got.Status.Phase != v1alpha1.TalosUpgradePhaseSucceeded {
			t.Fatalf("expected Succeeded on resume, got %s (%s)", got.Status.Phase, got.Status.Message)
		}
		// cp-1 MUST NOT be rebooted a second time; only cp-2 is dispatched.
		if !slices.Equal(cluster.events, []string{"reboot:10.0.0.2:50000:default"}) {
			t.Fatalf("expected cp-1 not replayed, got events %v", cluster.events)
		}
	})

	t.Run("restart after ambiguous dispatch in Rebooting fails closed without replay", func(t *testing.T) {
		fc, tu, _, _, _, cluster, rec, baseTime := setupFixture(t, fixtureOpts{
			operation: v1alpha1.TalosOperationReboot,
			nodes:     []string{"cp-1"},
			reboot:    &v1alpha1.TalosRebootSpec{Mode: v1alpha1.TalosRebootModeDefault},
			grantCfg: map[string]any{
				"mode":      "controller",
				"operation": "Reboot",
				"endpoints": map[string]string{"cp-1": "10.0.0.1:50000"},
			},
		})
		// A fence from before waitDeadline existed, dispatched long enough ago
		// that DispatchedAt plus NodeWaitTimeout has passed.
		dispatched := metav1.NewTime(baseTime.Add(-time.Hour))
		tu.Status.Phase = v1alpha1.TalosUpgradePhaseRunning
		tu.Status.Nodes = []v1alpha1.TalosUpgradeNodeStatus{{
			Name:         "cp-1",
			Endpoint:     "10.0.0.1:50000",
			Phase:        v1alpha1.TalosNodePhaseRebooting,
			PreBootID:    "boot-1-cp1",
			NodeIdentity: "node-10.0.0.1",
			HardwareUUID: "uuid-10.0.0.1",
			DispatchedAt: &dispatched,
		}}
		if err := fc.Status().Update(context.Background(), tu); err != nil {
			t.Fatal(err)
		}
		// Boot ID has not changed -> outcome is ambiguous; must fail closed, never replay!
		if _, err := rec.Reconcile(context.Background(), ctrl.Request{NamespacedName: client.ObjectKeyFromObject(tu)}); err != nil {
			t.Fatalf("Reconcile: %v", err)
		}
		var got v1alpha1.TalosUpgrade
		if err := fc.Get(context.Background(), client.ObjectKeyFromObject(tu), &got); err != nil {
			t.Fatal(err)
		}
		if got.Status.Phase != v1alpha1.TalosUpgradePhaseFailed || !strings.Contains(got.Status.Message, "ambiguous dispatch") {
			t.Fatalf("expected Failed with ambiguous dispatch error, got %s (%s)", got.Status.Phase, got.Status.Message)
		}
		if len(cluster.events) != 0 {
			t.Fatalf("ambiguous dispatch must never replay RPCs, got events %v", cluster.events)
		}
	})

	t.Run("subject rule drift revokes before node 2", func(t *testing.T) {
		fc, tu, _, ac, _, cluster, rec, _ := setupFixture(t, fixtureOpts{
			operation: v1alpha1.TalosOperationUpgradeOS,
			nodes:     []string{"cp-1", "cp-2"},
			upgradeOS: &v1alpha1.TalosUpgradeOSSpec{Image: "factory.talos.dev/installer/abc:v1.12.0"},
			grantCfg:  baseOSGrant(),
		})
		cluster.upgradeOSHook = func(ctx context.Context, endpoint, _ string, _ v1alpha1.TalosRebootMode) error {
			if endpoint == "10.0.0.1:50000" {
				var liveAC v1alpha1.AccessCatalog
				if err := fc.Get(ctx, client.ObjectKeyFromObject(ac), &liveAC); err != nil {
					return err
				}
				liveAC.Spec.Subjects = nil
				return fc.Update(ctx, &liveAC)
			}
			return nil
		}
		if _, err := rec.Reconcile(context.Background(), ctrl.Request{NamespacedName: client.ObjectKeyFromObject(tu)}); err != nil {
			t.Fatalf("Reconcile: %v", err)
		}
		var got v1alpha1.TalosUpgrade
		if err := fc.Get(context.Background(), client.ObjectKeyFromObject(tu), &got); err != nil {
			t.Fatal(err)
		}
		if got.Status.Phase != v1alpha1.TalosUpgradePhaseCancelled {
			t.Fatalf("expected Cancelled after subject rule removal, got %s (%s)", got.Status.Phase, got.Status.Message)
		}
		if !slices.Equal(cluster.events, []string{"upgrade:10.0.0.1:50000"}) {
			t.Fatalf("node 2 must not execute after subject rule removal, got %v", cluster.events)
		}
	})

	t.Run("approver rule drift revokes before node 2", func(t *testing.T) {
		fc, tu, _, ac, _, cluster, rec, _ := setupFixture(t, fixtureOpts{
			operation: v1alpha1.TalosOperationUpgradeOS,
			nodes:     []string{"cp-1", "cp-2"},
			upgradeOS: &v1alpha1.TalosUpgradeOSSpec{Image: "factory.talos.dev/installer/abc:v1.12.0"},
			grantCfg:  baseOSGrant(),
		})
		cluster.upgradeOSHook = func(ctx context.Context, endpoint, _ string, _ v1alpha1.TalosRebootMode) error {
			if endpoint == "10.0.0.1:50000" {
				var liveAC v1alpha1.AccessCatalog
				if err := fc.Get(ctx, client.ObjectKeyFromObject(ac), &liveAC); err != nil {
					return err
				}
				liveAC.Spec.Approvers = nil
				return fc.Update(ctx, &liveAC)
			}
			return nil
		}
		if _, err := rec.Reconcile(context.Background(), ctrl.Request{NamespacedName: client.ObjectKeyFromObject(tu)}); err != nil {
			t.Fatalf("Reconcile: %v", err)
		}
		var got v1alpha1.TalosUpgrade
		if err := fc.Get(context.Background(), client.ObjectKeyFromObject(tu), &got); err != nil {
			t.Fatal(err)
		}
		if got.Status.Phase != v1alpha1.TalosUpgradePhaseCancelled {
			t.Fatalf("expected Cancelled after approver rule removal, got %s (%s)", got.Status.Phase, got.Status.Message)
		}
		if !slices.Equal(cluster.events, []string{"upgrade:10.0.0.1:50000"}) {
			t.Fatalf("node 2 must not execute after approver rule removal, got %v", cluster.events)
		}
	})

	t.Run("stale AccessProvider acceptance pauses dispatch without minting os:admin", func(t *testing.T) {
		fc, tu, _, ac, _, cluster, rec, _ := setupFixture(t, fixtureOpts{
			operation: v1alpha1.TalosOperationUpgradeOS,
			nodes:     []string{"cp-1"},
			upgradeOS: &v1alpha1.TalosUpgradeOSSpec{Image: "factory.talos.dev/installer/abc:v1.12.0"},
			grantCfg:  baseOSGrant(),
		})
		ac.Generation = 2
		if err := fc.Update(context.Background(), ac); err != nil {
			t.Fatal(err)
		}
		res, err := rec.Reconcile(context.Background(), ctrl.Request{NamespacedName: client.ObjectKeyFromObject(tu)})
		if err != nil {
			t.Fatalf("Reconcile: %v", err)
		}
		if res.RequeueAfter == 0 {
			t.Fatalf("expected RequeueAfter while AccessProvider acceptance is stale, got %+v", res)
		}
		if len(cluster.events) != 0 || slices.Contains(cluster.rolesUsed(), talos.RoleAdmin) {
			t.Fatalf("must not dispatch while AccessProvider acceptance is stale: events=%v roles=%v", cluster.events, cluster.rolesUsed())
		}
	})

	t.Run("endpoint remapping after approval fails closed instead of dispatching", func(t *testing.T) {
		fc, tu, _, ac, _, cluster, rec, _ := setupFixture(t, fixtureOpts{
			operation: v1alpha1.TalosOperationUpgradeOS,
			nodes:     []string{"cp-1"},
			upgradeOS: &v1alpha1.TalosUpgradeOSSpec{Image: "factory.talos.dev/installer/abc:v1.12.0"},
			grantCfg:  baseOSGrant(),
		})
		cluster.versions["10.0.0.99:50000"] = "v1.11.5"
		cluster.bootIDs["10.0.0.99:50000"] = "boot-1-remapped"
		remapped := false
		cluster.bootIDHook = func(ctx context.Context, endpoint string) (string, error) {
			if !remapped && endpoint == "10.0.0.1:50000" {
				remapped = true
				var liveAC v1alpha1.AccessCatalog
				if err := fc.Get(ctx, client.ObjectKeyFromObject(ac), &liveAC); err != nil {
					return "", err
				}
				updatedCfg := baseOSGrant()
				updatedCfg["endpoints"] = map[string]string{"cp-1": "10.0.0.99:50000", "cp-2": "10.0.0.2:50000"}
				liveAC.Spec.Grants[0].Config = makeRawJSON(t, updatedCfg)
				if err := fc.Update(ctx, &liveAC); err != nil {
					return "", err
				}
				return "boot-1-cp1", nil
			}
			cluster.mu.Lock()
			defer cluster.mu.Unlock()
			return cluster.bootIDs[endpoint], nil
		}

		if _, err := rec.Reconcile(context.Background(), ctrl.Request{NamespacedName: client.ObjectKeyFromObject(tu)}); err != nil {
			t.Fatalf("Reconcile: %v", err)
		}
		var got v1alpha1.TalosUpgrade
		if err := fc.Get(context.Background(), client.ObjectKeyFromObject(tu), &got); err != nil {
			t.Fatal(err)
		}
		if got.Status.Phase != v1alpha1.TalosUpgradePhaseCancelled {
			t.Fatalf("expected Cancelled when endpoint drifted from approved plan, got %s (%s)", got.Status.Phase, got.Status.Message)
		}
		if len(cluster.events) != 0 {
			t.Fatalf("must NOT dispatch to remapped endpoint after approval drift, got %v", cluster.events)
		}
	})

	t.Run("grant expiry during blocked Talos RPC cancels operation via context deadline", func(t *testing.T) {
		fc, tu, ar, _, _, cluster, rec, _ := setupFixture(t, fixtureOpts{
			operation: v1alpha1.TalosOperationUpgradeOS,
			nodes:     []string{"cp-1"},
			upgradeOS: &v1alpha1.TalosUpgradeOSSpec{Image: "factory.talos.dev/installer/abc:v1.12.0"},
			grantCfg:  baseOSGrant(),
		})
		// Use real wall clock with a very short remaining grant lifetime.
		rec.Clock = time.Now
		shortExp := metav1.NewTime(time.Now().UTC().Add(150 * time.Millisecond))
		ar.Status.ExpiresAt = &shortExp
		if err := fc.Status().Update(context.Background(), ar); err != nil {
			t.Fatal(err)
		}
		cluster.upgradeOSHook = func(ctx context.Context, _, _ string, _ v1alpha1.TalosRebootMode) error {
			<-ctx.Done()
			return ctx.Err()
		}

		if _, err := rec.Reconcile(context.Background(), ctrl.Request{NamespacedName: client.ObjectKeyFromObject(tu)}); err != nil {
			t.Fatalf("Reconcile: %v", err)
		}
		var got v1alpha1.TalosUpgrade
		if err := fc.Get(context.Background(), client.ObjectKeyFromObject(tu), &got); err != nil {
			t.Fatal(err)
		}
		if got.Status.Phase != v1alpha1.TalosUpgradePhaseCancelled {
			t.Fatalf("expected Cancelled when grant expires during blocked RPC, got %s (%s)", got.Status.Phase, got.Status.Message)
		}
	})

	t.Run("separate etcdEndpoints probes control planes while rebooting a worker", func(t *testing.T) {
		fc, tu, _, _, _, cluster, rec, _ := setupFixture(t, fixtureOpts{
			operation: v1alpha1.TalosOperationReboot,
			nodes:     []string{"worker-1"},
			reboot:    &v1alpha1.TalosRebootSpec{Mode: v1alpha1.TalosRebootModeDefault},
			k8sNodes: []client.Object{
				readyNodeWithIP("cp-1", "10.0.0.1"),
				readyNodeWithIP("cp-2", "10.0.0.2"),
				readyNodeWithIP("cp-3", "10.0.0.3"),
				readyNodeWithIP("worker-1", "10.0.0.10"),
			},
			grantCfg: map[string]any{
				"mode":          "controller",
				"operation":     "Reboot",
				"endpoints":     map[string]string{"worker-1": "10.0.0.10:50000"},
				"etcdEndpoints": map[string]string{"cp-1": "10.0.0.1:50000", "cp-2": "10.0.0.2:50000", "cp-3": "10.0.0.3:50000"},
			},
		})
		cluster.bootIDs["10.0.0.10:50000"] = "boot-1-worker1"

		if _, err := rec.Reconcile(context.Background(), ctrl.Request{NamespacedName: client.ObjectKeyFromObject(tu)}); err != nil {
			t.Fatalf("Reconcile: %v", err)
		}
		var got v1alpha1.TalosUpgrade
		if err := fc.Get(context.Background(), client.ObjectKeyFromObject(tu), &got); err != nil {
			t.Fatal(err)
		}
		if got.Status.Phase != v1alpha1.TalosUpgradePhaseSucceeded {
			t.Fatalf("expected Succeeded rebooting worker with separate etcdEndpoints, got %s (%s)", got.Status.Phase, got.Status.Message)
		}
		wantEtcd := []string{"10.0.0.1:50000", "10.0.0.2:50000", "10.0.0.3:50000"}
		if len(cluster.etcdEndpoints) == 0 || !slices.Equal(cluster.etcdEndpoints[0], wantEtcd) {
			t.Fatalf("expected EtcdHealth probed on %v, got %v", wantEtcd, cluster.etcdEndpoints)
		}
		for _, m := range cluster.mints {
			if m.role == talos.RoleReader && slices.Contains(m.endpoints, "10.0.0.10:50000") && slices.Contains(m.endpoints, "10.0.0.1:50000") {
				t.Fatalf("expected no reader dial set mixing worker target and etcd endpoints, got %+v", m)
			}
		}
	})

	t.Run("missing Kubernetes node evidence fails closed", func(t *testing.T) {
		fc, tu, _, _, _, cluster, rec, _ := setupFixture(t, fixtureOpts{
			operation: v1alpha1.TalosOperationReboot,
			nodes:     []string{"cp-1"},
			reboot:    &v1alpha1.TalosRebootSpec{Mode: v1alpha1.TalosRebootModeDefault},
			k8sNodes:  []client.Object{},
			grantCfg: map[string]any{
				"mode":      "controller",
				"operation": "Reboot",
				"endpoints": map[string]string{"cp-1": "10.0.0.1:50000"},
			},
		})
		if _, err := rec.Reconcile(context.Background(), ctrl.Request{NamespacedName: client.ObjectKeyFromObject(tu)}); err != nil {
			t.Fatalf("Reconcile: %v", err)
		}
		var got v1alpha1.TalosUpgrade
		if err := fc.Get(context.Background(), client.ObjectKeyFromObject(tu), &got); err != nil {
			t.Fatal(err)
		}
		if got.Status.Phase != v1alpha1.TalosUpgradePhaseFailed || !strings.Contains(got.Status.Message, "0 nodes") {
			t.Fatalf("expected Failed on 0 K8s nodes, got %s (%s)", got.Status.Phase, got.Status.Message)
		}
		if len(cluster.events) != 0 {
			t.Fatalf("must not reboot when K8s node list is empty, got %v", cluster.events)
		}
	})

	t.Run("snapshot filesystem error is redacted in TalosUpgrade status", func(t *testing.T) {
		secretPath := "/nonexistent/internal-host-mount/etcd-snaps"
		fc, tu, _, _, _, _, rec, _ := setupFixture(t, fixtureOpts{
			operation:       v1alpha1.TalosOperationEtcdSnapshot,
			nodes:           []string{"cp-1"},
			snapshot:        &v1alpha1.TalosEtcdSnapshotSpec{},
			etcdSnapshotDir: secretPath,
			grantCfg: map[string]any{
				"mode":      "controller",
				"operation": "EtcdSnapshot",
				"endpoints": map[string]string{"cp-1": "10.0.0.1:50000"},
			},
		})
		if _, err := rec.Reconcile(context.Background(), ctrl.Request{NamespacedName: client.ObjectKeyFromObject(tu)}); err != nil {
			t.Fatalf("Reconcile: %v", err)
		}
		var got v1alpha1.TalosUpgrade
		if err := fc.Get(context.Background(), client.ObjectKeyFromObject(tu), &got); err != nil {
			t.Fatal(err)
		}
		if got.Status.Phase != v1alpha1.TalosUpgradePhaseFailed {
			t.Fatalf("expected Failed on bad snapshot dir, got %s", got.Status.Phase)
		}
		if strings.Contains(got.Status.Message, "internal-host-mount") || strings.Contains(got.Status.Nodes[0].Message, "internal-host-mount") {
			t.Fatalf("TalosUpgrade status leaked snapshot filesystem path: %q / %q", got.Status.Message, got.Status.Nodes[0].Message)
		}
	})

	t.Run("node identity mismatch on post-reboot proof fails closed", func(t *testing.T) {
		fc, tu, _, _, _, cluster, rec, _ := setupFixture(t, fixtureOpts{
			operation: v1alpha1.TalosOperationReboot,
			nodes:     []string{"cp-1", "cp-2"},
			reboot:    &v1alpha1.TalosRebootSpec{Mode: v1alpha1.TalosRebootModeDefault},
			grantCfg: map[string]any{
				"mode":      "controller",
				"operation": "Reboot",
				"endpoints": map[string]string{"cp-1": "10.0.0.1:50000", "cp-2": "10.0.0.2:50000"},
			},
		})
		rec.NodeWaitTimeout = 40 * time.Millisecond
		calls := 0
		cluster.bootProofHook = func(_ context.Context, endpoint string) (NodeBootProof, error) {
			if endpoint == "10.0.0.1:50000" {
				calls++
				if calls == 1 {
					return NodeBootProof{BootID: "boot-1-cp1", Identity: "cp-1-host", HardwareUUID: "uuid-10.0.0.1"}, nil
				}
				// Different node answers with a new boot ID and different hostname!
				return NodeBootProof{BootID: "boot-other-host", Identity: "wrong-host", HardwareUUID: "uuid-10.0.0.1"}, nil
			}
			return NodeBootProof{BootID: "boot-1-cp2", Identity: "cp-2-host", HardwareUUID: "uuid-10.0.0.2"}, nil
		}

		if _, err := rec.Reconcile(context.Background(), ctrl.Request{NamespacedName: client.ObjectKeyFromObject(tu)}); err != nil {
			t.Fatalf("Reconcile: %v", err)
		}
		var got v1alpha1.TalosUpgrade
		if err := fc.Get(context.Background(), client.ObjectKeyFromObject(tu), &got); err != nil {
			t.Fatal(err)
		}
		if got.Status.Phase != v1alpha1.TalosUpgradePhaseCancelled || !strings.Contains(got.Status.Message, "now identifies as") {
			t.Fatalf("expected Cancelled with identity mismatch message, got %s (%s)", got.Status.Phase, got.Status.Message)
		}
		if slices.Contains(cluster.events, "reboot:10.0.0.2:50000:default") {
			t.Fatalf("must NOT advance to cp-2 when cp-1 identity mismatched, got events %v", cluster.events)
		}
	})

	t.Run("UpgradeK8s with child Succeeded finalizes without replaying after failed terminal write", func(t *testing.T) {
		fc, tu, _, _, _, cluster, rec, baseTime := setupFixture(t, fixtureOpts{
			operation:  v1alpha1.TalosOperationUpgradeK8s,
			upgradeK8s: &v1alpha1.TalosUpgradeK8sSpec{ToVersion: "v1.34.0", DryRun: false},
			grantCfg: map[string]any{
				"mode":         "controller",
				"operation":    "UpgradeK8s",
				"endpoints":    map[string]string{"cp-1": "10.0.0.1:50000"},
				"maxMinorStep": 1,
				"maxVersion":   "v1.34.9",
			},
		})
		fin := metav1.NewTime(baseTime.Add(10 * time.Second))
		tu.Status.Phase = v1alpha1.TalosUpgradePhaseRunning
		tu.Status.Nodes = []v1alpha1.TalosUpgradeNodeStatus{{
			Name:        "cp-1",
			Endpoint:    "10.0.0.1:50000",
			Phase:       v1alpha1.TalosNodePhaseSucceeded,
			CompletedAt: &fin,
			Message:     "upgraded Kubernetes v1.33.1 -> v1.34.0",
		}}
		if err := fc.Status().Update(context.Background(), tu); err != nil {
			t.Fatal(err)
		}

		if _, err := rec.Reconcile(context.Background(), ctrl.Request{NamespacedName: client.ObjectKeyFromObject(tu)}); err != nil {
			t.Fatalf("Reconcile: %v", err)
		}
		var got v1alpha1.TalosUpgrade
		if err := fc.Get(context.Background(), client.ObjectKeyFromObject(tu), &got); err != nil {
			t.Fatal(err)
		}
		if got.Status.Phase != v1alpha1.TalosUpgradePhaseSucceeded {
			t.Fatalf("expected Succeeded finalized from recorded child status, got %s (%s)", got.Status.Phase, got.Status.Message)
		}
		if len(cluster.events) != 0 {
			t.Fatalf("must NOT replay UpgradeK8s when child already Succeeded, got events %v", cluster.events)
		}
	})

	t.Run("EtcdSnapshot with child Succeeded finalizes without replaying after failed terminal write", func(t *testing.T) {
		snapDir := t.TempDir()
		fc, tu, _, _, _, cluster, rec, baseTime := setupFixture(t, fixtureOpts{
			operation:       v1alpha1.TalosOperationEtcdSnapshot,
			nodes:           []string{"cp-1"},
			snapshot:        &v1alpha1.TalosEtcdSnapshotSpec{},
			etcdSnapshotDir: snapDir,
			grantCfg: map[string]any{
				"mode":      "controller",
				"operation": "EtcdSnapshot",
				"endpoints": map[string]string{"cp-1": "10.0.0.1:50000"},
			},
		})
		fin := metav1.NewTime(baseTime.Add(10 * time.Second))
		tu.Status.Phase = v1alpha1.TalosUpgradePhaseRunning
		tu.Status.EtcdSnapshot = &v1alpha1.TalosEtcdSnapshotStatus{
			FileName:  "etcd-cp-1-snap.db",
			SHA256:    "abc123",
			SizeBytes: 1024,
		}
		tu.Status.Nodes = []v1alpha1.TalosUpgradeNodeStatus{{
			Name:        "cp-1",
			Endpoint:    "10.0.0.1:50000",
			Phase:       v1alpha1.TalosNodePhaseSucceeded,
			CompletedAt: &fin,
			Message:     "snapshot saved",
		}}
		if err := fc.Status().Update(context.Background(), tu); err != nil {
			t.Fatal(err)
		}

		if _, err := rec.Reconcile(context.Background(), ctrl.Request{NamespacedName: client.ObjectKeyFromObject(tu)}); err != nil {
			t.Fatalf("Reconcile: %v", err)
		}
		var got v1alpha1.TalosUpgrade
		if err := fc.Get(context.Background(), client.ObjectKeyFromObject(tu), &got); err != nil {
			t.Fatal(err)
		}
		if got.Status.Phase != v1alpha1.TalosUpgradePhaseSucceeded {
			t.Fatalf("expected Succeeded finalized from recorded child status, got %s (%s)", got.Status.Phase, got.Status.Message)
		}
		if len(cluster.events) != 0 {
			t.Fatalf("must NOT replay EtcdSnapshot when child already Succeeded, got events %v", cluster.events)
		}
	})

	t.Run("stale WaitingForApproval status write cannot overwrite Authorized binding", func(t *testing.T) {
		fc, tu, _, _, _, _, rec, _ := setupFixture(t, fixtureOpts{
			operation: v1alpha1.TalosOperationReboot,
			nodes:     []string{"cp-1"},
			reboot:    &v1alpha1.TalosRebootSpec{Mode: v1alpha1.TalosRebootModeDefault},
			grantCfg: map[string]any{
				"mode":      "controller",
				"operation": "Reboot",
				"endpoints": map[string]string{"cp-1": "10.0.0.1:50000"},
			},
		})
		// Simulate a stale reconciler snapshot captured BEFORE talos.Provider.Grant
		// bumped ResourceVersion and wrote Authorized: older ResourceVersion + WaitingForApproval.
		stale := tu.DeepCopy()
		stale.ResourceVersion = "1"
		stale.Status = v1alpha1.TalosUpgradeStatus{
			Phase:   v1alpha1.TalosUpgradePhaseWaitingForApproval,
			Message: "stale write",
		}
		// Advance live ResourceVersion past "1" so optimistic concurrency triggers conflict check.
		tu.Status.Message = "authorized binding live"
		if err := fc.Status().Update(context.Background(), tu); err != nil {
			t.Fatal(err)
		}
		if err := rec.persistStatus(context.Background(), stale); !errors.Is(err, errStaleStatusWrite) {
			t.Fatalf("expected errStaleStatusWrite on phase regression, got %v", err)
		}
		var got v1alpha1.TalosUpgrade
		if err := fc.Get(context.Background(), client.ObjectKeyFromObject(tu), &got); err != nil {
			t.Fatal(err)
		}
		if got.Status.Phase != v1alpha1.TalosUpgradePhaseAuthorized || got.Status.AccessRequestUID != "ar-uid-1" {
			t.Fatalf("Authorized binding was corrupted by stale write: %+v", got.Status)
		}
	})

	t.Run("name-only Kubernetes node without matching IP fails closed in Ready check", func(t *testing.T) {
		fc, tu, _, _, _, cluster, rec, _ := setupFixture(t, fixtureOpts{
			operation: v1alpha1.TalosOperationReboot,
			nodes:     []string{"cp-1"},
			reboot:    &v1alpha1.TalosRebootSpec{Mode: v1alpha1.TalosRebootModeDefault},
			k8sNodes:  []client.Object{readyNode("cp-1")}, // matching name ONLY, no InternalIP/ExternalIP!
			grantCfg: map[string]any{
				"mode":      "controller",
				"operation": "Reboot",
				"endpoints": map[string]string{"cp-1": "10.0.0.1:50000"},
			},
		})
		if _, err := rec.Reconcile(context.Background(), ctrl.Request{NamespacedName: client.ObjectKeyFromObject(tu)}); err != nil {
			t.Fatalf("Reconcile: %v", err)
		}
		var got v1alpha1.TalosUpgrade
		if err := fc.Get(context.Background(), client.ObjectKeyFromObject(tu), &got); err != nil {
			t.Fatal(err)
		}
		if got.Status.Phase != v1alpha1.TalosUpgradePhaseFailed {
			t.Fatalf("expected Failed when Kubernetes node has no matching IP, got %s (%s)", got.Status.Phase, got.Status.Message)
		}
		if len(cluster.events) != 0 {
			t.Fatalf("must not reboot when Kubernetes Ready check lacked IP match, got %v", cluster.events)
		}
	})
}

func TestBootProofIndicatesReboot(t *testing.T) {
	cases := []struct {
		name      string
		pre, post string
		want      bool
		wantErr   bool
	}{
		{"same boot-id", "boot-id:aaa", "boot-id:aaa", false, false},
		{"different boot-id", "boot-id:aaa", "boot-id:bbb", true, false},
		{"same boot-time", "boot-time:100", "boot-time:100", false, false},
		{"different boot-time", "boot-time:100", "boot-time:200", true, false},
		{"1.13 to 1.14 upgrade compares boot-time", "boot-time:100", "boot-id:bbb;boot-time:200", true, false},
		{"1.13 to 1.14 unchanged boot-time", "boot-time:100", "boot-id:bbb;boot-time:100", false, false},
		{"COSI disappeared with same boot-time does not spoof reboot", "boot-id:aaa;boot-time:100", "boot-time:100", false, false},
		{"incomparable boot-id to boot-time fails closed", "boot-id:aaa", "boot-time:100", false, true},
		{"incomparable boot-time to boot-id fails closed", "boot-time:100", "boot-id:bbb", false, true},
		{"opaque unschemed proofs", "opaque-1", "opaque-2", true, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, err := bootProofIndicatesReboot(tc.pre, tc.post)
			if tc.wantErr {
				if err == nil {
					t.Fatalf("expected error for pre=%q post=%q, got %v", tc.pre, tc.post, got)
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if got != tc.want {
				t.Fatalf("bootProofIndicatesReboot(%q, %q) = %v, want %v", tc.pre, tc.post, got, tc.want)
			}
		})
	}
}

func TestReconcilerRound4Invariants(t *testing.T) {
	t.Run("Reboot fails closed when post-op switches from boot-id to boot-time (COSI vanished)", func(t *testing.T) {
		fc, tu, _, _, _, cluster, rec, _ := setupFixture(t, fixtureOpts{
			operation: v1alpha1.TalosOperationReboot,
			nodes:     []string{"cp-1"},
			reboot:    &v1alpha1.TalosRebootSpec{Mode: v1alpha1.TalosRebootModeDefault},
			grantCfg: map[string]any{
				"mode":      "controller",
				"operation": "Reboot",
				"endpoints": map[string]string{"cp-1": "10.0.0.1:50000"},
			},
		})
		rec.NodeWaitTimeout = 40 * time.Millisecond
		rec.PollInterval = 5 * time.Millisecond
		calls := 0
		curTime := time.Date(2026, 12, 12, 12, 0, 0, 0, time.UTC)
		rec.Clock = func() time.Time { return curTime }
		cluster.bootProofHook = func(_ context.Context, _ string) (NodeBootProof, error) {
			calls++
			if calls == 1 {
				return NodeBootProof{BootID: "boot-id:aaa", Identity: "cp-1-host", HardwareUUID: "uuid-10.0.0.1"}, nil
			}
			curTime = curTime.Add(25 * time.Millisecond)
			// COSI resource disappeared without boot-time in pre proof -> incomparable!
			return NodeBootProof{BootID: "boot-time:1700000000", Identity: "cp-1-host", HardwareUUID: "uuid-10.0.0.1"}, nil
		}
		if _, err := rec.Reconcile(context.Background(), ctrl.Request{NamespacedName: client.ObjectKeyFromObject(tu)}); err != nil {
			t.Fatalf("Reconcile: %v", err)
		}
		var got v1alpha1.TalosUpgrade
		if err := fc.Get(context.Background(), client.ObjectKeyFromObject(tu), &got); err != nil {
			t.Fatal(err)
		}
		if got.Status.Phase != v1alpha1.TalosUpgradePhaseFailed || !strings.Contains(got.Status.Message, "incomparable boot proof schemes") {
			t.Fatalf("expected Failed with incomparable boot proof schemes, got %s (%s)", got.Status.Phase, got.Status.Message)
		}
	})

	t.Run("RPC-boundary catalog endpoint remap aborts UpgradeOS, Reboot, and EtcdSnapshot before dispatch", func(t *testing.T) {
		for _, tc := range []struct {
			name      string
			op        v1alpha1.TalosUpgradeOperation
			upgradeOS *v1alpha1.TalosUpgradeOSSpec
			reboot    *v1alpha1.TalosRebootSpec
			snapshot  *v1alpha1.TalosEtcdSnapshotSpec
			grantCfg  map[string]any
			remapped  map[string]any
			forbidden string
		}{
			{
				name:      "UpgradeOS",
				op:        v1alpha1.TalosOperationUpgradeOS,
				upgradeOS: &v1alpha1.TalosUpgradeOSSpec{Image: "factory.talos.dev/installer/abc:v1.12.0", RebootMode: v1alpha1.TalosRebootModeDefault},
				grantCfg: map[string]any{
					"mode": "controller", "operation": "UpgradeOS",
					"endpoints":           map[string]string{"cp-1": "10.0.0.1:50000"},
					"allowedImagePattern": `^factory\.talos\.dev/installer/abc:v1\.[0-9]+\.[0-9]+$`,
					"maxMinorStep":        1, "maxVersion": "v1.12.9",
				},
				remapped: map[string]any{
					"mode": "controller", "operation": "UpgradeOS",
					"endpoints":           map[string]string{"cp-1": "10.0.0.99:50000"},
					"allowedImagePattern": `^factory\.talos\.dev/installer/abc:v1\.[0-9]+\.[0-9]+$`,
					"maxMinorStep":        1, "maxVersion": "v1.12.9",
				},
				forbidden: "upgrade:10.0.0.1:50000",
			},
			{
				name:   "Reboot",
				op:     v1alpha1.TalosOperationReboot,
				reboot: &v1alpha1.TalosRebootSpec{Mode: v1alpha1.TalosRebootModeDefault},
				grantCfg: map[string]any{
					"mode": "controller", "operation": "Reboot",
					"endpoints": map[string]string{"cp-1": "10.0.0.1:50000"},
				},
				remapped: map[string]any{
					"mode": "controller", "operation": "Reboot",
					"endpoints": map[string]string{"cp-1": "10.0.0.99:50000"},
				},
				forbidden: "reboot:10.0.0.1:50000",
			},
			{
				name:     "EtcdSnapshot",
				op:       v1alpha1.TalosOperationEtcdSnapshot,
				snapshot: &v1alpha1.TalosEtcdSnapshotSpec{},
				grantCfg: map[string]any{
					"mode": "controller", "operation": "EtcdSnapshot",
					"endpoints": map[string]string{"cp-1": "10.0.0.1:50000"},
				},
				remapped: map[string]any{
					"mode": "controller", "operation": "EtcdSnapshot",
					"endpoints": map[string]string{"cp-1": "10.0.0.99:50000"},
				},
				forbidden: "snapshot:10.0.0.1:50000",
			},
		} {
			t.Run(tc.name, func(t *testing.T) {
				fc, tu, _, _, _, cluster, rec, _ := setupFixture(t, fixtureOpts{
					operation:       tc.op,
					nodes:           []string{"cp-1"},
					upgradeOS:       tc.upgradeOS,
					reboot:          tc.reboot,
					snapshot:        tc.snapshot,
					etcdSnapshotDir: t.TempDir(),
					grantCfg:        tc.grantCfg,
				})
				// Mutate AccessCatalog endpoint mapping RIGHT when ForRole mints
				// the mutating credential (after the dispatch fence write, right
				// before the Talos RPC!).
				origFactory := rec.ClientFactory
				remapped := false
				rec.ClientFactory = &hookClientFactory{
					inner: origFactory,
					onForRole: func(role string) {
						if !remapped && (role == talos.RoleAdmin || role == talos.RoleOperator || role == talos.RoleEtcdBackup) {
							remapped = true
							var ac v1alpha1.AccessCatalog
							if err := fc.Get(context.Background(), types.NamespacedName{Name: v1alpha1.DefaultAccessCatalogName}, &ac); err == nil {
								raw, _ := json.Marshal(tc.remapped)
								ac.Spec.Grants[0].Config = &apiextensionsv1.JSON{Raw: raw}
								_ = fc.Update(context.Background(), &ac)
							}
						}
					},
				}

				if _, err := rec.Reconcile(context.Background(), ctrl.Request{NamespacedName: client.ObjectKeyFromObject(tu)}); err != nil {
					t.Fatalf("Reconcile: %v", err)
				}
				var got v1alpha1.TalosUpgrade
				if err := fc.Get(context.Background(), client.ObjectKeyFromObject(tu), &got); err != nil {
					t.Fatal(err)
				}
				if got.Status.Phase != v1alpha1.TalosUpgradePhaseCancelled || !strings.Contains(got.Status.Message, "plan changed since approval") {
					t.Fatalf("expected Cancelled on RPC-boundary plan drift, got %s (%s)", got.Status.Phase, got.Status.Message)
				}
				for _, ev := range cluster.events {
					if strings.HasPrefix(ev, tc.forbidden) {
						t.Fatalf("mutating RPC %q was dispatched despite RPC-boundary plan drift (events=%v)", ev, cluster.events)
					}
				}
			})
		}
	})

	t.Run("durable child Succeeded finalizes as Succeeded even after AccessRequest expiry/revocation", func(t *testing.T) {
		fc, tu, ar, _, _, cluster, rec, baseTime := setupFixture(t, fixtureOpts{
			operation:  v1alpha1.TalosOperationUpgradeK8s,
			upgradeK8s: &v1alpha1.TalosUpgradeK8sSpec{ToVersion: "v1.34.0"},
			grantCfg: map[string]any{
				"mode": "controller", "operation": "UpgradeK8s",
				"endpoints":    map[string]string{"cp-1": "10.0.0.1:50000"},
				"maxMinorStep": 1, "maxVersion": "v1.34.9",
			},
		})
		fin := metav1.NewTime(baseTime.Add(10 * time.Second))
		tu.Status.Phase = v1alpha1.TalosUpgradePhaseRunning
		tu.Status.Nodes = []v1alpha1.TalosUpgradeNodeStatus{{
			Name:        "cp-1",
			Endpoint:    "10.0.0.1:50000",
			Phase:       v1alpha1.TalosNodePhaseSucceeded,
			CompletedAt: &fin,
			Message:     "upgraded Kubernetes v1.33.1 -> v1.34.0",
		}}
		if err := fc.Status().Update(context.Background(), tu); err != nil {
			t.Fatal(err)
		}
		// Expire and revoke the AccessRequest BEFORE the retry reconcile runs.
		ar.Status.Phase = v1alpha1.PhaseExpired
		if err := fc.Status().Update(context.Background(), ar); err != nil {
			t.Fatal(err)
		}
		rec.Clock = func() time.Time { return baseTime.Add(2 * time.Hour) }

		if _, err := rec.Reconcile(context.Background(), ctrl.Request{NamespacedName: client.ObjectKeyFromObject(tu)}); err != nil {
			t.Fatalf("Reconcile: %v", err)
		}
		var got v1alpha1.TalosUpgrade
		if err := fc.Get(context.Background(), client.ObjectKeyFromObject(tu), &got); err != nil {
			t.Fatal(err)
		}
		if got.Status.Phase != v1alpha1.TalosUpgradePhaseSucceeded {
			t.Fatalf("expected Succeeded finalized without re-authorizing after expiry, got %s (%s)", got.Status.Phase, got.Status.Message)
		}
		if len(cluster.events) != 0 {
			t.Fatalf("expected zero Talos RPCs during status-only finalization, got %v", cluster.events)
		}
	})

	t.Run("persistStatus never overwrites terminal phase or rebases stale Running over fresher dispatch fence", func(t *testing.T) {
		fc, tu, _, _, _, _, rec, _ := setupFixture(t, fixtureOpts{
			operation: v1alpha1.TalosOperationReboot,
			nodes:     []string{"cp-1"},
			reboot:    &v1alpha1.TalosRebootSpec{Mode: v1alpha1.TalosRebootModeDefault},
			grantCfg: map[string]any{
				"mode": "controller", "operation": "Reboot",
				"endpoints": map[string]string{"cp-1": "10.0.0.1:50000"},
			},
		})
		// Capture stale copy before advancing server state to Running + fence.
		var stale v1alpha1.TalosUpgrade
		if err := fc.Get(context.Background(), client.ObjectKeyFromObject(tu), &stale); err != nil {
			t.Fatal(err)
		}
		var latest v1alpha1.TalosUpgrade
		if err := fc.Get(context.Background(), client.ObjectKeyFromObject(tu), &latest); err != nil {
			t.Fatal(err)
		}
		latest.Status.Phase = v1alpha1.TalosUpgradePhaseRunning
		latest.Status.Nodes = []v1alpha1.TalosUpgradeNodeStatus{{
			Name:      "cp-1",
			Endpoint:  "10.0.0.1:50000",
			Phase:     v1alpha1.TalosNodePhaseUpgrading,
			PreBootID: "boot-id:fenced",
		}}
		if err := fc.Status().Update(context.Background(), &latest); err != nil {
			t.Fatal(err)
		}

		// Stale Running write (missing PreBootID fence) must conflict and return errStaleStatusWrite.
		stale.Status.Phase = v1alpha1.TalosUpgradePhaseRunning
		stale.Status.Nodes = []v1alpha1.TalosUpgradeNodeStatus{{
			Name:     "cp-1",
			Endpoint: "10.0.0.1:50000",
			Phase:    v1alpha1.TalosNodePhasePending,
		}}
		if err := rec.persistStatus(context.Background(), &stale); !errors.Is(err, errStaleStatusWrite) {
			t.Fatalf("expected errStaleStatusWrite on conflicting Running status, got %v", err)
		}
		var afterFence v1alpha1.TalosUpgrade
		if err := fc.Get(context.Background(), client.ObjectKeyFromObject(tu), &afterFence); err != nil {
			t.Fatal(err)
		}
		if afterFence.Status.Nodes[0].Phase != v1alpha1.TalosNodePhaseUpgrading || afterFence.Status.Nodes[0].PreBootID != "boot-id:fenced" {
			t.Fatalf("fresher dispatch fence was clobbered: %+v", afterFence.Status.Nodes[0])
		}

		// Advance server to Succeeded, then attempt conflicting Failed write -> must NOT replace Succeeded.
		staleBeforeTerm := afterFence.DeepCopy()
		afterFence.Status.Phase = v1alpha1.TalosUpgradePhaseSucceeded
		if err := fc.Status().Update(context.Background(), &afterFence); err != nil {
			t.Fatal(err)
		}
		staleBeforeTerm.Status.Phase = v1alpha1.TalosUpgradePhaseFailed
		if err := rec.persistStatus(context.Background(), staleBeforeTerm); !errors.Is(err, errStaleStatusWrite) {
			t.Fatalf("expected errStaleStatusWrite replacing Succeeded with Failed, got %v", err)
		}
		var afterTerm v1alpha1.TalosUpgrade
		if err := fc.Get(context.Background(), client.ObjectKeyFromObject(tu), &afterTerm); err != nil {
			t.Fatal(err)
		}
		if afterTerm.Status.Phase != v1alpha1.TalosUpgradePhaseSucceeded {
			t.Fatalf("terminal Succeeded phase was overwritten with %s", afterTerm.Status.Phase)
		}
	})

	t.Run("CancelActiveOnly leaves zero tombstones and terminal Reconcile clears cancelled entry", func(t *testing.T) {
		fc, tu, ar, _, _, _, rec, _ := setupFixture(t, fixtureOpts{
			operation: v1alpha1.TalosOperationReboot,
			nodes:     []string{"cp-1"},
			reboot:    &v1alpha1.TalosRebootSpec{Mode: v1alpha1.TalosRebootModeDefault},
			grantCfg: map[string]any{
				"mode": "controller", "operation": "Reboot",
				"endpoints": map[string]string{"cp-1": "10.0.0.1:50000"},
			},
		})
		// CancelActiveOnly with no active worker must leave zero entries in cancelled map.
		rec.CancelActiveOnly("other-tu-uid", "other-ar-uid")
		rec.mu.Lock()
		if len(rec.cancelled) != 0 {
			rec.mu.Unlock()
			t.Fatalf("CancelActiveOnly leaked tombstone entries: %+v", rec.cancelled)
		}
		rec.mu.Unlock()

		// Cancel records tombstone; once upgrade is terminal, Reconcile clears it.
		rec.Cancel(tu.UID, ar.UID)
		tu.Status.Phase = v1alpha1.TalosUpgradePhaseSucceeded
		if err := fc.Status().Update(context.Background(), tu); err != nil {
			t.Fatal(err)
		}
		if _, err := rec.Reconcile(context.Background(), ctrl.Request{NamespacedName: client.ObjectKeyFromObject(tu)}); err != nil {
			t.Fatalf("Reconcile terminal: %v", err)
		}
		rec.mu.Lock()
		remaining := len(rec.cancelled)
		rec.mu.Unlock()
		if remaining != 0 {
			t.Fatalf("expected terminal Reconcile to clear cancelled tombstone, got %d entries", remaining)
		}
	})

	t.Run("policy drift on maxMinorStep and maxSnapshotBytes fails closed at RPC boundary", func(t *testing.T) {
		// UpgradeOS: tighten maxMinorStep (1 -> 0, patch-only) after approval while minting os:admin -> zero UpgradeOS RPCs.
		fc, tu, _, ac, _, cluster, rec, _ := setupFixture(t, fixtureOpts{
			operation: v1alpha1.TalosOperationUpgradeOS,
			nodes:     []string{"cp-1"},
			upgradeOS: &v1alpha1.TalosUpgradeOSSpec{
				Image: "factory.talos.dev/installer/abc:v1.12.0",
			},
			grantCfg: map[string]any{
				"mode":                "controller",
				"operation":           "UpgradeOS",
				"endpoints":           map[string]string{"cp-1": "10.0.0.1:50000"},
				"allowedImagePattern": `^factory\.talos\.dev/installer/abc:v1\.[0-9]+\.[0-9]+$`,
				"maxMinorStep":        1,
			},
		})
		cluster.versions["10.0.0.1:50000"] = "v1.11.5"
		rec.ClientFactory = &hookClientFactory{
			inner: cluster,
			onForRole: func(role string) {
				if role != talos.RoleAdmin {
					return
				}
				var cur v1alpha1.AccessCatalog
				if err := fc.Get(context.Background(), client.ObjectKeyFromObject(ac), &cur); err == nil {
					cur.Spec.Grants[0].Config = makeRawJSON(t, map[string]any{
						"mode":                "controller",
						"operation":           "UpgradeOS",
						"endpoints":           map[string]string{"cp-1": "10.0.0.1:50000"},
						"allowedImagePattern": `^factory\.talos\.dev/installer/abc:v1\.[0-9]+\.[0-9]+$`,
						"maxMinorStep":        0,
					})
					_ = fc.Update(context.Background(), &cur)
				}
			},
		}
		if _, err := rec.Reconcile(context.Background(), ctrl.Request{NamespacedName: client.ObjectKeyFromObject(tu)}); err != nil {
			t.Fatalf("Reconcile UpgradeOS policy drift: %v", err)
		}
		var gotOS v1alpha1.TalosUpgrade
		if err := fc.Get(context.Background(), client.ObjectKeyFromObject(tu), &gotOS); err != nil {
			t.Fatal(err)
		}
		if gotOS.Status.Phase != v1alpha1.TalosUpgradePhaseCancelled {
			t.Fatalf("expected Cancelled after maxMinorStep drift, got %s (%s)", gotOS.Status.Phase, gotOS.Status.Message)
		}
		if len(cluster.events) != 0 {
			t.Fatalf("expected zero UpgradeOS RPCs after maxMinorStep drift, got %v", cluster.events)
		}

		// EtcdSnapshot: tighten maxSnapshotBytes after ForRole (before fetch RPC
		// runs inside WriteEtcdSnapshot) -> aborts inside fetch with zero RPCs
		// and zero leaked files in EtcdSnapshotDir.
		snapDir := t.TempDir()
		fcS, tuS, _, acS, _, clusterS, recS, _ := setupFixture(t, fixtureOpts{
			operation: v1alpha1.TalosOperationEtcdSnapshot,
			nodes:     []string{"cp-1"},
			grantCfg: map[string]any{
				"mode":             "controller",
				"operation":        "EtcdSnapshot",
				"endpoints":        map[string]string{"cp-1": "10.0.0.1:50000"},
				"maxSnapshotBytes": 4096,
			},
		})
		recS.EtcdSnapshotDir = snapDir
		recS.ClientFactory = &hookClientFactory{
			inner: clusterS,
			onForRole: func(role string) {
				if role != talos.RoleEtcdBackup {
					return
				}
				var cur v1alpha1.AccessCatalog
				if err := fcS.Get(context.Background(), client.ObjectKeyFromObject(acS), &cur); err == nil {
					cur.Spec.Grants[0].Config = makeRawJSON(t, map[string]any{
						"mode":             "controller",
						"operation":        "EtcdSnapshot",
						"endpoints":        map[string]string{"cp-1": "10.0.0.1:50000"},
						"maxSnapshotBytes": 1024,
					})
					_ = fcS.Update(context.Background(), &cur)
				}
			},
		}
		if _, err := recS.Reconcile(context.Background(), ctrl.Request{NamespacedName: client.ObjectKeyFromObject(tuS)}); err != nil {
			t.Fatalf("Reconcile EtcdSnapshot policy drift: %v", err)
		}
		var gotSnap v1alpha1.TalosUpgrade
		if err := fcS.Get(context.Background(), client.ObjectKeyFromObject(tuS), &gotSnap); err != nil {
			t.Fatal(err)
		}
		if gotSnap.Status.Phase != v1alpha1.TalosUpgradePhaseCancelled {
			t.Fatalf("expected Cancelled after maxSnapshotBytes drift, got %s (%s)", gotSnap.Status.Phase, gotSnap.Status.Message)
		}
		if len(clusterS.events) != 0 {
			t.Fatalf("expected zero EtcdSnapshot RPCs after maxSnapshotBytes drift, got %v", clusterS.events)
		}
		entries, err := os.ReadDir(snapDir)
		if err != nil {
			t.Fatal(err)
		}
		if len(entries) != 0 {
			t.Fatalf("expected zero leftover files in snapshot dir after fetch abort, got %d", len(entries))
		}
	})

	t.Run("full Reconcile with stale DispatchedAt fence conflict against fresher durable success never writes Failed", func(t *testing.T) {
		runCase := func(t *testing.T, name string, opts fixtureOpts, mutateFresher func(live *v1alpha1.TalosUpgrade, now metav1.Time)) {
			t.Helper()
			t.Run(name, func(t *testing.T) {
				fc, tu, _, _, _, _, rec, clk := setupFixture(t, opts)
				if opts.operation == v1alpha1.TalosOperationEtcdSnapshot {
					rec.EtcdSnapshotDir = t.TempDir()
				}
				dispAt := metav1.NewTime(clk)
				tu.Status.Phase = v1alpha1.TalosUpgradePhaseRunning
				tu.Status.StartedAt = &dispAt
				tu.Status.Nodes = []v1alpha1.TalosUpgradeNodeStatus{{
					Name:         "cp-1",
					Endpoint:     "10.0.0.1:50000",
					Phase:        v1alpha1.TalosNodePhaseUpgrading,
					DispatchedAt: &dispAt,
				}}
				if err := fc.Status().Update(context.Background(), tu); err != nil {
					t.Fatal(err)
				}
				var staleCopy v1alpha1.TalosUpgrade
				if err := fc.Get(context.Background(), client.ObjectKeyFromObject(tu), &staleCopy); err != nil {
					t.Fatal(err)
				}
				// Advance live server object to Running with durable child Succeeded.
				var live v1alpha1.TalosUpgrade
				if err := fc.Get(context.Background(), client.ObjectKeyFromObject(tu), &live); err != nil {
					t.Fatal(err)
				}
				mutateFresher(&live, metav1.NewTime(clk.Add(time.Second)))
				if err := fc.Status().Update(context.Background(), &live); err != nil {
					t.Fatal(err)
				}

				// First Reconcile reads staleCopy (real DispatchedAt fence) while
				// Status().Update + conflict re-read see the fresher durable success.
				// Reconcile MUST propagate errStaleStatusWrite (requeue, never Failed).
				staleCli := &staleFirstGetClient{Client: fc, staleObj: &staleCopy}
				rec.Client = staleCli
				rec.APIReader = staleCli
				res, err := rec.Reconcile(context.Background(), ctrl.Request{NamespacedName: client.ObjectKeyFromObject(tu)})
				if err != nil {
					t.Fatalf("first Reconcile with stale DispatchedAt: %v", err)
				}
				if res.RequeueAfter == 0 {
					t.Fatalf("expected requeue after stale DispatchedAt conflict, got %+v", res)
				}
				var afterFirst v1alpha1.TalosUpgrade
				if err := fc.Get(context.Background(), client.ObjectKeyFromObject(tu), &afterFirst); err != nil {
					t.Fatal(err)
				}
				if afterFirst.Status.Phase == v1alpha1.TalosUpgradePhaseFailed {
					t.Fatalf("stale DispatchedAt reconcile turned durable success into Failed: %+v", afterFirst.Status)
				}
				if afterFirst.Status.Phase != v1alpha1.TalosUpgradePhaseRunning {
					t.Fatalf("expected Running preserved after stale conflict requeue, got %s", afterFirst.Status.Phase)
				}

				// Second Reconcile reads live state and finalizes Succeeded cleanly.
				res2, err := rec.Reconcile(context.Background(), ctrl.Request{NamespacedName: client.ObjectKeyFromObject(tu)})
				if err != nil {
					t.Fatalf("second Reconcile finalize: %v", err)
				}
				if res2.RequeueAfter != 0 {
					t.Fatalf("expected clean terminal completion on second Reconcile, got %+v", res2)
				}
				var final v1alpha1.TalosUpgrade
				if err := fc.Get(context.Background(), client.ObjectKeyFromObject(tu), &final); err != nil {
					t.Fatal(err)
				}
				if final.Status.Phase != v1alpha1.TalosUpgradePhaseSucceeded {
					t.Fatalf("expected Succeeded after requeue, got %s (%s)", final.Status.Phase, final.Status.Message)
				}
			})
		}

		runCase(t, "UpgradeK8s", fixtureOpts{
			operation:  v1alpha1.TalosOperationUpgradeK8s,
			nodes:      []string{"cp-1"},
			upgradeK8s: &v1alpha1.TalosUpgradeK8sSpec{ToVersion: "v1.34.0"},
			grantCfg: map[string]any{
				"mode":      "controller",
				"operation": "UpgradeK8s",
				"endpoints": map[string]string{"cp-1": "10.0.0.1:50000"},
			},
		}, func(live *v1alpha1.TalosUpgrade, now metav1.Time) {
			live.Status.Nodes[0].Phase = v1alpha1.TalosNodePhaseSucceeded
			live.Status.Nodes[0].CompletedAt = &now
			live.Status.Nodes[0].Message = "upgraded k8s to v1.34.0"
			live.Status.Message = "upgraded k8s to v1.34.0"
		})

		runCase(t, "EtcdSnapshot", fixtureOpts{
			operation: v1alpha1.TalosOperationEtcdSnapshot,
			nodes:     []string{"cp-1"},
			grantCfg: map[string]any{
				"mode":      "controller",
				"operation": "EtcdSnapshot",
				"endpoints": map[string]string{"cp-1": "10.0.0.1:50000"},
			},
		}, func(live *v1alpha1.TalosUpgrade, now metav1.Time) {
			live.Status.Nodes[0].Phase = v1alpha1.TalosNodePhaseSucceeded
			live.Status.Nodes[0].CompletedAt = &now
			live.Status.Nodes[0].Message = "saved snapshot.db (1024 bytes)"
			live.Status.EtcdSnapshot = &v1alpha1.TalosEtcdSnapshotStatus{
				Node:      "cp-1",
				SizeBytes: 1024,
				SHA256:    "abc123",
				FileName:  "snapshot.db",
			}
			live.Status.Message = "saved snapshot.db (1024 bytes)"
		})
	})

	t.Run("EtcdSnapshot fetch-boundary awaiting-validation clears fence and retries with zero RPC or temp files", func(t *testing.T) {
		fc, tu, _, ac, _, cluster, rec, _ := setupFixture(t, fixtureOpts{
			operation: v1alpha1.TalosOperationEtcdSnapshot,
			nodes:     []string{"cp-1"},
			snapshot:  &v1alpha1.TalosEtcdSnapshotSpec{},
			grantCfg: map[string]any{
				"mode":      "controller",
				"operation": "EtcdSnapshot",
				"endpoints": map[string]string{"cp-1": "10.0.0.1:50000"},
			},
		})
		cluster.snapshotData = []byte("fake-etcd-snapshot-bytes")
		rec.EtcdSnapshotDir = t.TempDir()

		// Bump AccessCatalog.Generation right after the dispatch fence is written
		// (when ForRole is called), leaving AccessProvider.Status.ObservedCatalogGeneration
		// behind so authorizeRPCBoundary inside WriteEtcdSnapshot's fetch callback
		// returns errAwaitingValidation.
		bumped := false
		rec.ClientFactory = &hookClientFactory{
			inner: rec.ClientFactory,
			onForRole: func(role string) {
				if role != talos.RoleEtcdBackup || bumped {
					return
				}
				bumped = true
				var curAC v1alpha1.AccessCatalog
				if err := fc.Get(context.Background(), client.ObjectKeyFromObject(ac), &curAC); err != nil {
					t.Errorf("get catalog in hook: %v", err)
					return
				}
				curAC.Generation++
				if err := fc.Update(context.Background(), &curAC); err != nil {
					t.Errorf("bump catalog generation in hook: %v", err)
				}
			},
		}

		res, err := rec.Reconcile(context.Background(), ctrl.Request{NamespacedName: client.ObjectKeyFromObject(tu)})
		if err != nil {
			t.Fatalf("first Reconcile with fetch-boundary awaiting validation: %v", err)
		}
		if res.RequeueAfter != validationRetryDelay {
			t.Fatalf("expected validation retry requeue (%v), got %+v", validationRetryDelay, res)
		}
		if len(cluster.events) != 0 {
			t.Fatalf("expected zero EtcdSnapshot RPCs while awaiting validation, got %v", cluster.events)
		}
		entries, err := os.ReadDir(rec.EtcdSnapshotDir)
		if err != nil {
			t.Fatal(err)
		}
		if len(entries) != 0 {
			t.Fatalf("expected zero temp or final files in EtcdSnapshotDir, got %d entries", len(entries))
		}
		var afterFirst v1alpha1.TalosUpgrade
		if err := fc.Get(context.Background(), client.ObjectKeyFromObject(tu), &afterFirst); err != nil {
			t.Fatal(err)
		}
		if afterFirst.Status.Phase != v1alpha1.TalosUpgradePhaseRunning {
			t.Fatalf("expected Running (not Failed) while awaiting validation, got %s (%s)", afterFirst.Status.Phase, afterFirst.Status.Message)
		}
		if len(afterFirst.Status.Nodes) != 1 || afterFirst.Status.Nodes[0].DispatchedAt != nil || afterFirst.Status.Nodes[0].Phase != v1alpha1.TalosNodePhasePending {
			t.Fatalf("expected known-not-dispatched fence cleared back to Pending, got %+v", afterFirst.Status.Nodes)
		}

		// Once AccessProvider catches up to the new catalog generation, retry succeeds.
		var curAC v1alpha1.AccessCatalog
		if err := fc.Get(context.Background(), client.ObjectKeyFromObject(ac), &curAC); err != nil {
			t.Fatal(err)
		}
		var curAP v1alpha1.AccessProvider
		if err := fc.Get(context.Background(), types.NamespacedName{Name: "talos"}, &curAP); err != nil {
			t.Fatal(err)
		}
		curAP.Status.ObservedCatalogGeneration = curAC.Generation
		curAP.Status.Grants[0].Conditions[0].ObservedGeneration = curAC.Generation
		if err := fc.Status().Update(context.Background(), &curAP); err != nil {
			t.Fatal(err)
		}

		res2, err := rec.Reconcile(context.Background(), ctrl.Request{NamespacedName: client.ObjectKeyFromObject(tu)})
		if err != nil {
			t.Fatalf("second Reconcile after validation caught up: %v", err)
		}
		if res2.RequeueAfter != 0 {
			t.Fatalf("expected terminal completion on retry, got %+v", res2)
		}
		if len(cluster.events) != 1 || !strings.HasPrefix(cluster.events[0], "snapshot:") {
			t.Fatalf("expected 1 EtcdSnapshot RPC on retry, got %v", cluster.events)
		}
		var final v1alpha1.TalosUpgrade
		if err := fc.Get(context.Background(), client.ObjectKeyFromObject(tu), &final); err != nil {
			t.Fatal(err)
		}
		if final.Status.Phase != v1alpha1.TalosUpgradePhaseSucceeded || final.Status.EtcdSnapshot == nil {
			t.Fatalf("expected Succeeded with EtcdSnapshot status, got %+v", final.Status)
		}
	})

	t.Run("EtcdSnapshot metadata-only conflict during awaiting-validation fence reset retries and succeeds", func(t *testing.T) {
		fc, tu, _, ac, _, cluster, rec, _ := setupFixture(t, fixtureOpts{
			operation: v1alpha1.TalosOperationEtcdSnapshot,
			nodes:     []string{"cp-1"},
			snapshot:  &v1alpha1.TalosEtcdSnapshotSpec{},
			grantCfg: map[string]any{
				"mode":      "controller",
				"operation": "EtcdSnapshot",
				"endpoints": map[string]string{"cp-1": "10.0.0.1:50000"},
			},
		})
		cluster.snapshotData = []byte("fake-etcd-snapshot-bytes")
		rec.EtcdSnapshotDir = t.TempDir()

		// Right after the dispatch fence is written (in ForRole), update ONLY
		// a TalosUpgrade annotation (bumping ResourceVersion without touching
		// status) AND bump AccessCatalog.Generation so authorizeRPCBoundary
		// returns errAwaitingValidation. clearNotDispatchedFence must hit 409,
		// verify the live fence/status is unchanged, and conditionally reset it.
		hooked := false
		rec.ClientFactory = &hookClientFactory{
			inner: rec.ClientFactory,
			onForRole: func(role string) {
				if role != talos.RoleEtcdBackup || hooked {
					return
				}
				hooked = true
				var curTU v1alpha1.TalosUpgrade
				if err := fc.Get(context.Background(), client.ObjectKeyFromObject(tu), &curTU); err != nil {
					t.Errorf("get TalosUpgrade in hook: %v", err)
					return
				}
				if curTU.Annotations == nil {
					curTU.Annotations = map[string]string{}
				}
				curTU.Annotations["example.com/metadata-only"] = "bumped-rv"
				if err := fc.Update(context.Background(), &curTU); err != nil {
					t.Errorf("annotate TalosUpgrade in hook: %v", err)
					return
				}
				var curAC v1alpha1.AccessCatalog
				if err := fc.Get(context.Background(), client.ObjectKeyFromObject(ac), &curAC); err != nil {
					t.Errorf("get catalog in hook: %v", err)
					return
				}
				curAC.Generation++
				if err := fc.Update(context.Background(), &curAC); err != nil {
					t.Errorf("bump catalog generation in hook: %v", err)
				}
			},
		}

		res, err := rec.Reconcile(context.Background(), ctrl.Request{NamespacedName: client.ObjectKeyFromObject(tu)})
		if err != nil {
			t.Fatalf("first Reconcile with metadata conflict + awaiting validation: %v", err)
		}
		if res.RequeueAfter != validationRetryDelay {
			t.Fatalf("expected validation retry requeue (%v), got %+v", validationRetryDelay, res)
		}
		if len(cluster.events) != 0 {
			t.Fatalf("expected zero RPCs while awaiting validation, got %v", cluster.events)
		}
		entries, err := os.ReadDir(rec.EtcdSnapshotDir)
		if err != nil {
			t.Fatal(err)
		}
		if len(entries) != 0 {
			t.Fatalf("expected zero temp or final files in EtcdSnapshotDir, got %d", len(entries))
		}
		var afterFirst v1alpha1.TalosUpgrade
		if err := fc.Get(context.Background(), client.ObjectKeyFromObject(tu), &afterFirst); err != nil {
			t.Fatal(err)
		}
		if afterFirst.Annotations["example.com/metadata-only"] != "bumped-rv" {
			t.Fatalf("expected metadata-only annotation preserved, got %v", afterFirst.Annotations)
		}
		if afterFirst.Status.Phase != v1alpha1.TalosUpgradePhaseRunning {
			t.Fatalf("expected Running after conditional fence clear, got %s (%s)", afterFirst.Status.Phase, afterFirst.Status.Message)
		}
		if len(afterFirst.Status.Nodes) != 1 || afterFirst.Status.Nodes[0].DispatchedAt != nil || afterFirst.Status.Nodes[0].Phase != v1alpha1.TalosNodePhasePending {
			t.Fatalf("expected fence cleared back to Pending across metadata-only 409, got %+v", afterFirst.Status.Nodes)
		}

		// Once AccessProvider catches up, the next reconcile must execute
		// cleanly instead of failing with ambiguous dispatch outcome.
		var curAC v1alpha1.AccessCatalog
		if err := fc.Get(context.Background(), client.ObjectKeyFromObject(ac), &curAC); err != nil {
			t.Fatal(err)
		}
		var curAP v1alpha1.AccessProvider
		if err := fc.Get(context.Background(), types.NamespacedName{Name: "talos"}, &curAP); err != nil {
			t.Fatal(err)
		}
		curAP.Status.ObservedCatalogGeneration = curAC.Generation
		curAP.Status.Grants[0].Conditions[0].ObservedGeneration = curAC.Generation
		if err := fc.Status().Update(context.Background(), &curAP); err != nil {
			t.Fatal(err)
		}

		res2, err := rec.Reconcile(context.Background(), ctrl.Request{NamespacedName: client.ObjectKeyFromObject(tu)})
		if err != nil {
			t.Fatalf("second Reconcile after validation caught up: %v", err)
		}
		if res2.RequeueAfter != 0 {
			t.Fatalf("expected terminal completion on retry, got %+v", res2)
		}
		if len(cluster.events) != 1 || !strings.HasPrefix(cluster.events[0], "snapshot:") {
			t.Fatalf("expected exactly 1 EtcdSnapshot RPC on retry, got %v", cluster.events)
		}
		var final v1alpha1.TalosUpgrade
		if err := fc.Get(context.Background(), client.ObjectKeyFromObject(tu), &final); err != nil {
			t.Fatal(err)
		}
		if final.Status.Phase != v1alpha1.TalosUpgradePhaseSucceeded || final.Status.EtcdSnapshot == nil {
			t.Fatalf("expected Succeeded with EtcdSnapshot status, got %+v", final.Status)
		}
	})

	t.Run("clearNotDispatchedFence never clobbers newer progress or terminal cancellation", func(t *testing.T) {
		fc, tu, ar, _, _, _, rec, clk := setupFixture(t, fixtureOpts{
			operation: v1alpha1.TalosOperationEtcdSnapshot,
			nodes:     []string{"cp-1"},
			snapshot:  &v1alpha1.TalosEtcdSnapshotSpec{},
			grantCfg: map[string]any{
				"mode":      "controller",
				"operation": "EtcdSnapshot",
				"endpoints": map[string]string{"cp-1": "10.0.0.1:50000"},
			},
		})
		t0 := metav1.NewTime(clk)
		tu.Status.Phase = v1alpha1.TalosUpgradePhaseRunning
		tu.Status.AccessRequestName = ar.Name
		tu.Status.AccessRequestUID = ar.UID
		tu.Status.CurrentNode = "cp-1"
		tu.Status.Nodes = []v1alpha1.TalosUpgradeNodeStatus{{
			Name:         "cp-1",
			Endpoint:     "10.0.0.1:50000",
			Phase:        v1alpha1.TalosNodePhaseSnapshotting,
			DispatchedAt: &t0,
			StartedAt:    &t0,
			Message:      "taking etcd snapshot",
		}}
		if err := fc.Status().Update(context.Background(), tu); err != nil {
			t.Fatal(err)
		}

		// Take a stale snapshot of the fenced object, then advance the live
		// object with completed snapshot progress before clearNotDispatchedFence runs.
		staleCopy := tu.DeepCopy()
		var live v1alpha1.TalosUpgrade
		if err := fc.Get(context.Background(), client.ObjectKeyFromObject(tu), &live); err != nil {
			t.Fatal(err)
		}
		t1 := metav1.NewTime(clk.Add(5 * time.Second))
		live.Status.Nodes[0].Phase = v1alpha1.TalosNodePhaseSucceeded
		live.Status.Nodes[0].CompletedAt = &t1
		live.Status.EtcdSnapshot = &v1alpha1.TalosEtcdSnapshotStatus{
			Node:      "cp-1",
			SizeBytes: 24,
			SHA256:    "abc123",
			FileName:  "etcd-snapshot-cp-1.db",
		}
		if err := fc.Status().Update(context.Background(), &live); err != nil {
			t.Fatal(err)
		}

		err := rec.clearNotDispatchedFence(context.Background(), staleCopy, 0, "should not overwrite")
		if !errors.Is(err, errStaleStatusWrite) {
			t.Fatalf("expected errStaleStatusWrite when live status progressed, got %v", err)
		}
		var afterProgress v1alpha1.TalosUpgrade
		if err := fc.Get(context.Background(), client.ObjectKeyFromObject(tu), &afterProgress); err != nil {
			t.Fatal(err)
		}
		if afterProgress.Status.Nodes[0].Phase != v1alpha1.TalosNodePhaseSucceeded || afterProgress.Status.EtcdSnapshot == nil {
			t.Fatalf("expected newer snapshot progress preserved, got %+v", afterProgress.Status)
		}

		// Now transition live object to Cancelled and verify clearNotDispatchedFence
		// returns errAlreadyTerminal without clobbering terminal state.
		staleCopy2 := afterProgress.DeepCopy()
		afterProgress.Status.Phase = v1alpha1.TalosUpgradePhaseCancelled
		afterProgress.Status.Message = "cancelled by operator"
		if err := fc.Status().Update(context.Background(), &afterProgress); err != nil {
			t.Fatal(err)
		}
		err = rec.clearNotDispatchedFence(context.Background(), staleCopy2, 0, "should not overwrite cancel")
		if !errors.Is(err, errAlreadyTerminal) {
			t.Fatalf("expected errAlreadyTerminal when live status is Cancelled, got %v", err)
		}
		var afterCancel v1alpha1.TalosUpgrade
		if err := fc.Get(context.Background(), client.ObjectKeyFromObject(tu), &afterCancel); err != nil {
			t.Fatal(err)
		}
		if afterCancel.Status.Phase != v1alpha1.TalosUpgradePhaseCancelled || afterCancel.Status.Message != "cancelled by operator" {
			t.Fatalf("expected Cancelled status preserved, got %+v", afterCancel.Status)
		}
	})

	t.Run("live terminal Cancelled during snapshot auth-boundary check is preserved unchanged end-to-end", func(t *testing.T) {
		fc, tu, _, ac, _, cluster, rec, clk := setupFixture(t, fixtureOpts{
			operation: v1alpha1.TalosOperationEtcdSnapshot,
			nodes:     []string{"cp-1"},
			snapshot:  &v1alpha1.TalosEtcdSnapshotSpec{},
			grantCfg: map[string]any{
				"mode":      "controller",
				"operation": "EtcdSnapshot",
				"endpoints": map[string]string{"cp-1": "10.0.0.1:50000"},
			},
		})
		cluster.snapshotData = []byte("fake-etcd-snapshot-bytes")
		rec.EtcdSnapshotDir = t.TempDir()

		cancelAt := metav1.NewTime(clk.Add(17 * time.Second))
		const cancelMsg = "cancelled externally with preserved details"
		var expectedStatus v1alpha1.TalosUpgradeStatus

		hooked := false
		rec.ClientFactory = &hookClientFactory{
			inner: rec.ClientFactory,
			onForRole: func(role string) {
				if role != talos.RoleEtcdBackup || hooked {
					return
				}
				hooked = true
				var curTU v1alpha1.TalosUpgrade
				if err := fc.Get(context.Background(), client.ObjectKeyFromObject(tu), &curTU); err != nil {
					t.Errorf("get TalosUpgrade in hook: %v", err)
					return
				}
				curTU.Status.Phase = v1alpha1.TalosUpgradePhaseCancelled
				curTU.Status.CurrentNode = ""
				curTU.Status.Message = cancelMsg
				curTU.Status.CompletedAt = &cancelAt
				meta.SetStatusCondition(&curTU.Status.Conditions, metav1.Condition{
					Type:               v1alpha1.ConditionTalosUpgradeComplete,
					Status:             metav1.ConditionFalse,
					ObservedGeneration: curTU.Generation,
					Reason:             string(v1alpha1.TalosUpgradePhaseCancelled),
					Message:            cancelMsg,
				})
				if err := fc.Status().Update(context.Background(), &curTU); err != nil {
					t.Errorf("cancel TalosUpgrade in hook: %v", err)
					return
				}
				expectedStatus = *curTU.Status.DeepCopy()

				var curAC v1alpha1.AccessCatalog
				if err := fc.Get(context.Background(), client.ObjectKeyFromObject(ac), &curAC); err != nil {
					t.Errorf("get catalog in hook: %v", err)
					return
				}
				curAC.Generation++
				if err := fc.Update(context.Background(), &curAC); err != nil {
					t.Errorf("bump catalog generation in hook: %v", err)
				}
			},
		}

		res, err := rec.Reconcile(context.Background(), ctrl.Request{NamespacedName: client.ObjectKeyFromObject(tu)})
		if err != nil {
			t.Fatalf("Reconcile with live terminal Cancelled: %v", err)
		}
		if res.RequeueAfter != 0 {
			t.Fatalf("expected no requeue when live object is already terminal, got %+v", res)
		}
		if len(cluster.events) != 0 {
			t.Fatalf("expected zero Talos RPCs, got %v", cluster.events)
		}
		entries, err := os.ReadDir(rec.EtcdSnapshotDir)
		if err != nil {
			t.Fatal(err)
		}
		if len(entries) != 0 {
			t.Fatalf("expected zero files in EtcdSnapshotDir, got %d", len(entries))
		}
		var after v1alpha1.TalosUpgrade
		if err := fc.Get(context.Background(), client.ObjectKeyFromObject(tu), &after); err != nil {
			t.Fatal(err)
		}
		if !reflect.DeepEqual(after.Status, expectedStatus) {
			t.Fatalf("live Cancelled status was mutated!\nwant: %+v\ngot:  %+v", expectedStatus, after.Status)
		}
	})

	t.Run("transient non-conflict status write failure retries without terminalizing Failed", func(t *testing.T) {
		t.Run("fenced UpgradeK8s resume persistFailure", func(t *testing.T) {
			fc, tu, _, _, _, cluster, rec, clk := setupFixture(t, fixtureOpts{
				operation:  v1alpha1.TalosOperationUpgradeK8s,
				nodes:      []string{"cp-1"},
				upgradeK8s: &v1alpha1.TalosUpgradeK8sSpec{ToVersion: "v1.34.0"},
				grantCfg: map[string]any{
					"mode":      "controller",
					"operation": "UpgradeK8s",
					"endpoints": map[string]string{"cp-1": "10.0.0.1:50000"},
				},
			})
			now := metav1.NewTime(clk)
			tu.Status.Phase = v1alpha1.TalosUpgradePhaseRunning
			tu.Status.StartedAt = &now
			tu.Status.Nodes = []v1alpha1.TalosUpgradeNodeStatus{{
				Name:         "cp-1",
				Endpoint:     "10.0.0.1:50000",
				Phase:        v1alpha1.TalosNodePhaseUpgrading,
				DispatchedAt: &now,
			}}
			if err := fc.Status().Update(context.Background(), tu); err != nil {
				t.Fatal(err)
			}

			// Fail the 1st Status().Update (inside persistFailure) with a transient
			// non-conflict timeout error. Reconcile MUST return the persistence error
			// for controller-runtime backoff instead of dropping it or calling finishTerminal(Failed).
			flakyCli := &failNthStatusUpdateClient{
				Client: fc,
				failOn: 1,
				err:    apierrors.NewTimeoutError("transient apiserver status timeout", 1),
			}
			rec.Client = flakyCli
			rec.APIReader = flakyCli

			_, err := rec.Reconcile(context.Background(), ctrl.Request{NamespacedName: client.ObjectKeyFromObject(tu)})
			if !errors.Is(err, errStatusPersist) {
				t.Fatalf("expected errStatusPersist on transient persistFailure timeout, got %v", err)
			}
			if len(cluster.events) != 0 {
				t.Fatalf("fenced UpgradeK8s must not re-dispatch RPC, got %v", cluster.events)
			}
			if flakyCli.calls != 1 {
				t.Fatalf("expected Reconcile to stop after failed persistFailure without calling finishTerminal(Failed), got %d status writes", flakyCli.calls)
			}
			var stored v1alpha1.TalosUpgrade
			if err := fc.Get(context.Background(), client.ObjectKeyFromObject(tu), &stored); err != nil {
				t.Fatal(err)
			}
			if stored.Status.Phase != v1alpha1.TalosUpgradePhaseRunning {
				t.Fatalf("expected Running preserved after transient status write timeout, got %s", stored.Status.Phase)
			}
		})

		t.Run("direct execution post-snapshot status write", func(t *testing.T) {
			fc, tu, _, _, _, cluster, rec, _ := setupFixture(t, fixtureOpts{
				operation: v1alpha1.TalosOperationEtcdSnapshot,
				nodes:     []string{"cp-1"},
				snapshot:  &v1alpha1.TalosEtcdSnapshotSpec{},
				grantCfg: map[string]any{
					"mode":      "controller",
					"operation": "EtcdSnapshot",
					"endpoints": map[string]string{"cp-1": "10.0.0.1:50000"},
				},
			})
			cluster.snapshotData = []byte("fake-etcd-snapshot-bytes")
			rec.EtcdSnapshotDir = t.TempDir()

			// Call 1: initialize Running + Pending node.
			// Call 2: pre-dispatch fence (DispatchedAt).
			// Call 3: post-snapshot persistStatus (Nodes[0].Phase = Succeeded + EtcdSnapshot).
			// Fail Call 3 with a transient non-conflict timeout; Reconcile MUST return
			// errStatusPersist and MUST NOT call finishTerminal(Failed).
			flakyCli := &failNthStatusUpdateClient{
				Client: fc,
				failOn: 3,
				err:    apierrors.NewTimeoutError("transient apiserver status timeout", 1),
			}
			rec.Client = flakyCli
			rec.APIReader = flakyCli

			_, err := rec.Reconcile(context.Background(), ctrl.Request{NamespacedName: client.ObjectKeyFromObject(tu)})
			if !errors.Is(err, errStatusPersist) {
				var cur v1alpha1.TalosUpgrade
				_ = fc.Get(context.Background(), client.ObjectKeyFromObject(tu), &cur)
				t.Fatalf("expected errStatusPersist on transient post-snapshot status write timeout, got %v (calls=%d, phase=%s, msg=%q)", err, flakyCli.calls, cur.Status.Phase, cur.Status.Message)
			}
			if len(cluster.events) != 1 || !strings.HasPrefix(cluster.events[0], "snapshot:") {
				t.Fatalf("expected 1 EtcdSnapshot RPC before post-write failure, got %v", cluster.events)
			}
			if flakyCli.calls != 3 {
				t.Fatalf("expected Reconcile to stop at failed status write #3 without calling finishTerminal(Failed), got %d writes", flakyCli.calls)
			}
			var stored v1alpha1.TalosUpgrade
			if err := fc.Get(context.Background(), client.ObjectKeyFromObject(tu), &stored); err != nil {
				t.Fatal(err)
			}
			if stored.Status.Phase != v1alpha1.TalosUpgradePhaseRunning {
				t.Fatalf("expected Running preserved (never Failed) after transient post-snapshot status write failure, got %s", stored.Status.Phase)
			}
			if stored.Status.EtcdSnapshot != nil {
				t.Fatalf("expected EtcdSnapshot not yet persisted after failed write #3, got %+v", stored.Status.EtcdSnapshot)
			}

			// Reconcile 2 against healthy API (failOn: 3 already fired): must
			// persist the known snapshot completion and finish Succeeded with
			// exact snapshot metadata and STILL exactly 1 RPC / 1 file on disk.
			res2, err := rec.Reconcile(context.Background(), ctrl.Request{NamespacedName: client.ObjectKeyFromObject(tu)})
			if err != nil {
				t.Fatalf("second Reconcile after transient post-snapshot write timeout: %v", err)
			}
			if res2.RequeueAfter != 0 {
				t.Fatalf("expected terminal completion on second Reconcile, got %+v", res2)
			}
			if len(cluster.events) != 1 || !strings.HasPrefix(cluster.events[0], "snapshot:") {
				t.Fatalf("expected NO replay (still 1 EtcdSnapshot RPC), got %v", cluster.events)
			}
			entries, err := os.ReadDir(rec.EtcdSnapshotDir)
			if err != nil {
				t.Fatal(err)
			}
			if len(entries) != 1 {
				t.Fatalf("expected exactly 1 snapshot file on disk, got %d", len(entries))
			}
			var final v1alpha1.TalosUpgrade
			if err := fc.Get(context.Background(), client.ObjectKeyFromObject(tu), &final); err != nil {
				t.Fatal(err)
			}
			if final.Status.Phase != v1alpha1.TalosUpgradePhaseSucceeded {
				t.Fatalf("expected eventual Succeeded after post-snapshot write retry, got %s (%s)", final.Status.Phase, final.Status.Message)
			}
			if final.Status.EtcdSnapshot == nil || final.Status.EtcdSnapshot.FileName != entries[0].Name() || final.Status.EtcdSnapshot.SizeBytes != int64(len(cluster.snapshotData)) || final.Status.EtcdSnapshot.SHA256 == "" {
				t.Fatalf("expected populated EtcdSnapshot metadata matching disk file, got %+v", final.Status.EtcdSnapshot)
			}
			if len(final.Status.Nodes) != 1 || final.Status.Nodes[0].Phase != v1alpha1.TalosNodePhaseSucceeded {
				t.Fatalf("expected node phase Succeeded, got %+v", final.Status.Nodes)
			}
		})

		t.Run("direct execution post-snapshot timeout preserves newer terminal state", func(t *testing.T) {
			fc, tu, _, _, _, cluster, rec, _ := setupFixture(t, fixtureOpts{
				operation: v1alpha1.TalosOperationEtcdSnapshot,
				nodes:     []string{"cp-1"},
				snapshot:  &v1alpha1.TalosEtcdSnapshotSpec{},
				grantCfg: map[string]any{
					"mode":      "controller",
					"operation": "EtcdSnapshot",
					"endpoints": map[string]string{"cp-1": "10.0.0.1:50000"},
				},
			})
			cluster.snapshotData = []byte("fake-etcd-snapshot-bytes")
			rec.EtcdSnapshotDir = t.TempDir()

			flakyCli := &failNthStatusUpdateClient{
				Client: fc,
				failOn: 3,
				err:    apierrors.NewTimeoutError("transient apiserver status timeout", 1),
			}
			rec.Client = flakyCli
			rec.APIReader = flakyCli

			_, err := rec.Reconcile(context.Background(), ctrl.Request{NamespacedName: client.ObjectKeyFromObject(tu)})
			if !errors.Is(err, errStatusPersist) {
				t.Fatalf("expected errStatusPersist on write #3, got %v", err)
			}

			// External writer moves TalosUpgrade to Cancelled before retry.
			var cur v1alpha1.TalosUpgrade
			if err := fc.Get(context.Background(), client.ObjectKeyFromObject(tu), &cur); err != nil {
				t.Fatal(err)
			}
			cur.Status.Phase = v1alpha1.TalosUpgradePhaseCancelled
			cur.Status.Message = "cancelled externally"
			if err := fc.Status().Update(context.Background(), &cur); err != nil {
				t.Fatal(err)
			}

			res2, err := rec.Reconcile(context.Background(), ctrl.Request{NamespacedName: client.ObjectKeyFromObject(tu)})
			if err != nil {
				t.Fatalf("second Reconcile after external cancellation: %v", err)
			}
			if res2.RequeueAfter != 0 {
				t.Fatalf("expected no requeue for terminal Cancelled, got %+v", res2)
			}
			if len(cluster.events) != 1 {
				t.Fatalf("expected no replay (still 1 RPC), got %v", cluster.events)
			}
			var final v1alpha1.TalosUpgrade
			if err := fc.Get(context.Background(), client.ObjectKeyFromObject(tu), &final); err != nil {
				t.Fatal(err)
			}
			if final.Status.Phase != v1alpha1.TalosUpgradePhaseCancelled {
				t.Fatalf("expected newer terminal Cancelled preserved, got %s", final.Status.Phase)
			}
		})

		t.Run("direct execution post-UpgradeK8s status write retries to Succeeded without replay", func(t *testing.T) {
			fc, tu, _, _, _, cluster, rec, _ := setupFixture(t, fixtureOpts{
				operation:  v1alpha1.TalosOperationUpgradeK8s,
				nodes:      []string{"cp-1"},
				upgradeK8s: &v1alpha1.TalosUpgradeK8sSpec{ToVersion: "v1.34.0"},
				grantCfg: map[string]any{
					"mode":      "controller",
					"operation": "UpgradeK8s",
					"endpoints": map[string]string{"cp-1": "10.0.0.1:50000"},
				},
			})

			// Call 1: Running + Pending node.
			// Call 2: pre-dispatch fence (DispatchedAt + Upgrading).
			// Call 3: post-UpgradeK8s HealthCheck status write.
			// Call 4: post-health-check completion persistStatus (Nodes[0].Phase = Succeeded).
			flakyCli := &failNthStatusUpdateClient{
				Client: fc,
				failOn: 4,
				err:    apierrors.NewTimeoutError("transient apiserver status timeout", 1),
			}
			rec.Client = flakyCli
			rec.APIReader = flakyCli

			_, err := rec.Reconcile(context.Background(), ctrl.Request{NamespacedName: client.ObjectKeyFromObject(tu)})
			if !errors.Is(err, errStatusPersist) {
				t.Fatalf("expected errStatusPersist on post-UpgradeK8s write #4, got %v", err)
			}
			k8sCalls := 0
			for _, ev := range cluster.events {
				if strings.HasPrefix(ev, "upgradeK8s:") {
					k8sCalls++
				}
			}
			if k8sCalls != 1 {
				t.Fatalf("expected 1 UpgradeK8s RPC before write #4 timeout, got %d (%v)", k8sCalls, cluster.events)
			}

			// Reconcile 2 against healthy API must finalize Succeeded without
			// replaying UpgradeK8s or failing as ambiguous.
			res2, err := rec.Reconcile(context.Background(), ctrl.Request{NamespacedName: client.ObjectKeyFromObject(tu)})
			if err != nil {
				t.Fatalf("second Reconcile after post-UpgradeK8s write timeout: %v", err)
			}
			if res2.RequeueAfter != 0 {
				t.Fatalf("expected terminal completion on second Reconcile, got %+v", res2)
			}
			k8sCalls = 0
			for _, ev := range cluster.events {
				if strings.HasPrefix(ev, "upgradeK8s:") {
					k8sCalls++
				}
			}
			if k8sCalls != 1 {
				t.Fatalf("expected NO replay (still 1 UpgradeK8s RPC), got %d (%v)", k8sCalls, cluster.events)
			}
			var final v1alpha1.TalosUpgrade
			if err := fc.Get(context.Background(), client.ObjectKeyFromObject(tu), &final); err != nil {
				t.Fatal(err)
			}
			if final.Status.Phase != v1alpha1.TalosUpgradePhaseSucceeded {
				t.Fatalf("expected eventual Succeeded after post-UpgradeK8s write retry, got %s (%s)", final.Status.Phase, final.Status.Message)
			}
			if len(final.Status.Nodes) != 1 || final.Status.Nodes[0].Phase != v1alpha1.TalosNodePhaseSucceeded || final.Status.Nodes[0].ToVersion != "v1.34.0" {
				t.Fatalf("expected completed UpgradeK8s node status, got %+v", final.Status.Nodes)
			}
		})

		t.Run("known-completion recovery rechecks exact fence on 409 and refuses to overwrite newer Running progress", func(t *testing.T) {
			fc, tu, _, _, _, cluster, rec, clk := setupFixture(t, fixtureOpts{
				operation: v1alpha1.TalosOperationEtcdSnapshot,
				nodes:     []string{"cp-1"},
				snapshot:  &v1alpha1.TalosEtcdSnapshotSpec{},
				grantCfg: map[string]any{
					"mode":      "controller",
					"operation": "EtcdSnapshot",
					"endpoints": map[string]string{"cp-1": "10.0.0.1:50000"},
				},
			})
			cluster.snapshotData = []byte("fake-etcd-snapshot-bytes")
			rec.EtcdSnapshotDir = t.TempDir()

			flakyCli := &failNthStatusUpdateClient{
				Client: fc,
				failOn: 3,
				err:    apierrors.NewTimeoutError("transient apiserver status timeout", 1),
			}
			rec.Client = flakyCli
			rec.APIReader = flakyCli

			_, err := rec.Reconcile(context.Background(), ctrl.Request{NamespacedName: client.ObjectKeyFromObject(tu)})
			if !errors.Is(err, errStatusPersist) {
				t.Fatalf("expected errStatusPersist on post-snapshot write #3, got %v", err)
			}

			// During Reconcile 2, AFTER the recovery GET reads the old fence
			// but BEFORE the recovery PUT runs, advance DispatchedAt on the
			// live object to simulate a concurrent newer Running fence.
			newerDispatched := metav1.NewTime(clk.Add(45 * time.Second))
			mutated := false
			hookCli := &beforeStatusUpdateClient{
				Client: fc,
				beforeUpdate: func(ctx context.Context, obj *v1alpha1.TalosUpgrade) {
					if mutated {
						return
					}
					mutated = true
					var live v1alpha1.TalosUpgrade
					if err := fc.Get(ctx, client.ObjectKeyFromObject(obj), &live); err != nil {
						t.Errorf("get live TalosUpgrade in hook: %v", err)
						return
					}
					live.Status.Nodes[0].DispatchedAt = &newerDispatched
					live.Status.Nodes[0].Message = "newer dispatch fence in progress"
					live.Status.Message = "newer dispatch fence in progress"
					if err := fc.Status().Update(ctx, &live); err != nil {
						t.Errorf("advance live fence in hook: %v", err)
					}
				},
			}
			rec.Client = hookCli
			rec.APIReader = hookCli

			res2, err := rec.Reconcile(context.Background(), ctrl.Request{NamespacedName: client.ObjectKeyFromObject(tu)})
			if err != nil {
				t.Fatalf("Reconcile 2 with concurrent fence change during recovery PUT: %v", err)
			}
			if res2.RequeueAfter == 0 {
				t.Fatalf("expected requeue after 409 fence mismatch during recovery, got %+v", res2)
			}
			var stored v1alpha1.TalosUpgrade
			if err := fc.Get(context.Background(), client.ObjectKeyFromObject(tu), &stored); err != nil {
				t.Fatal(err)
			}
			if stored.Status.Phase != v1alpha1.TalosUpgradePhaseRunning {
				t.Fatalf("expected newer Running progress preserved (never overwritten with Succeeded), got %s (%s)", stored.Status.Phase, stored.Status.Message)
			}
			if stored.Status.EtcdSnapshot != nil {
				t.Fatalf("stale snapshot metadata must not be written over newer Running fence, got %+v", stored.Status.EtcdSnapshot)
			}
			if len(stored.Status.Nodes) != 1 || !sameMetaTime(stored.Status.Nodes[0].DispatchedAt, &newerDispatched) {
				t.Fatalf("expected newer DispatchedAt (%v) preserved, got %+v", newerDispatched, stored.Status.Nodes)
			}
		})

		t.Run("known-completion recovery retains pendingCompletion across 4 annotation-only conflicts and succeeds once contention stops", func(t *testing.T) {
			fc, tu, _, _, _, cluster, rec, _ := setupFixture(t, fixtureOpts{
				operation: v1alpha1.TalosOperationEtcdSnapshot,
				nodes:     []string{"cp-1"},
				snapshot:  &v1alpha1.TalosEtcdSnapshotSpec{},
				grantCfg: map[string]any{
					"mode":      "controller",
					"operation": "EtcdSnapshot",
					"endpoints": map[string]string{"cp-1": "10.0.0.1:50000"},
				},
			})
			cluster.snapshotData = []byte("fake-etcd-snapshot-bytes")
			rec.EtcdSnapshotDir = t.TempDir()

			flakyCli := &failNthStatusUpdateClient{
				Client: fc,
				failOn: 3,
				err:    apierrors.NewTimeoutError("transient apiserver status timeout", 1),
			}
			rec.Client = flakyCli
			rec.APIReader = flakyCli

			_, err := rec.Reconcile(context.Background(), ctrl.Request{NamespacedName: client.ObjectKeyFromObject(tu)})
			if !errors.Is(err, errStatusPersist) {
				t.Fatalf("expected errStatusPersist on post-snapshot write #3, got %v", err)
			}

			// Inject 4 annotation-only conflicts (exhausting initial attempt + 3 retries).
			conflicts := 0
			hookCli := &beforeStatusUpdateClient{
				Client: fc,
				beforeUpdate: func(ctx context.Context, obj *v1alpha1.TalosUpgrade) {
					if conflicts >= 4 {
						return
					}
					conflicts++
					var live v1alpha1.TalosUpgrade
					if err := fc.Get(ctx, client.ObjectKeyFromObject(obj), &live); err != nil {
						t.Errorf("get live TalosUpgrade in conflict hook: %v", err)
						return
					}
					if live.Annotations == nil {
						live.Annotations = map[string]string{}
					}
					live.Annotations["example.com/churn"] = fmt.Sprintf("v%d", conflicts)
					if err := fc.Update(ctx, &live); err != nil {
						t.Errorf("annotate live TalosUpgrade in conflict hook: %v", err)
					}
				},
			}
			rec.Client = hookCli
			rec.APIReader = hookCli

			res2, err := rec.Reconcile(context.Background(), ctrl.Request{NamespacedName: client.ObjectKeyFromObject(tu)})
			if err != nil {
				t.Fatalf("Reconcile 2 with 4 annotation-only conflicts: %v", err)
			}
			if res2.RequeueAfter == 0 {
				t.Fatalf("expected requeue after conflict-retry exhaustion (not silent drop), got %+v", res2)
			}
			if conflicts != 4 {
				t.Fatalf("expected all 4 recovery PUT attempts to conflict, got %d", conflicts)
			}
			var afterExhaust v1alpha1.TalosUpgrade
			if err := fc.Get(context.Background(), client.ObjectKeyFromObject(tu), &afterExhaust); err != nil {
				t.Fatal(err)
			}
			if afterExhaust.Status.Phase != v1alpha1.TalosUpgradePhaseRunning {
				t.Fatalf("expected live object still Running after exhausted conflicts, got %s", afterExhaust.Status.Phase)
			}

			// Once contention stops, Reconcile 3 must STILL have pendingCompletions
			// and converge to Succeeded with full snapshot metadata and 1 RPC total.
			res3, err := rec.Reconcile(context.Background(), ctrl.Request{NamespacedName: client.ObjectKeyFromObject(tu)})
			if err != nil {
				t.Fatalf("Reconcile 3 after contention stopped: %v", err)
			}
			if res3.RequeueAfter != 0 {
				t.Fatalf("expected terminal completion on Reconcile 3, got %+v", res3)
			}
			if len(cluster.events) != 1 || !strings.HasPrefix(cluster.events[0], "snapshot:") {
				t.Fatalf("expected NO replay (still 1 EtcdSnapshot RPC), got %v", cluster.events)
			}
			entries, err := os.ReadDir(rec.EtcdSnapshotDir)
			if err != nil {
				t.Fatal(err)
			}
			if len(entries) != 1 {
				t.Fatalf("expected 1 snapshot file on disk, got %d", len(entries))
			}
			var final v1alpha1.TalosUpgrade
			if err := fc.Get(context.Background(), client.ObjectKeyFromObject(tu), &final); err != nil {
				t.Fatal(err)
			}
			if final.Status.Phase != v1alpha1.TalosUpgradePhaseSucceeded {
				t.Fatalf("expected eventual Succeeded after conflict exhaustion retry, got %s (%s)", final.Status.Phase, final.Status.Message)
			}
			sum := sha256.Sum256(cluster.snapshotData)
			wantSnap := v1alpha1.TalosEtcdSnapshotStatus{
				Node:      "cp-1",
				SizeBytes: int64(len(cluster.snapshotData)),
				SHA256:    hex.EncodeToString(sum[:]),
				FileName:  entries[0].Name(),
			}
			if final.Status.EtcdSnapshot == nil || *final.Status.EtcdSnapshot != wantSnap {
				t.Fatalf("expected exact EtcdSnapshot metadata %+v, got %+v", wantSnap, final.Status.EtcdSnapshot)
			}
		})

		for _, tc := range []struct {
			name   string
			mutate func(live *v1alpha1.TalosUpgrade)
			verify func(t *testing.T, stored *v1alpha1.TalosUpgrade)
		}{
			{
				name: "known-completion recovery rejects AccessRequestName drift on 409",
				mutate: func(live *v1alpha1.TalosUpgrade) {
					live.Status.AccessRequestName = "other-access-request"
				},
				verify: func(t *testing.T, stored *v1alpha1.TalosUpgrade) {
					if stored.Status.AccessRequestName != "other-access-request" {
						t.Fatalf("expected changed AccessRequestName preserved, got %q", stored.Status.AccessRequestName)
					}
				},
			},
			{
				name: "known-completion recovery rejects Grant drift on 409",
				mutate: func(live *v1alpha1.TalosUpgrade) {
					live.Status.Grant = "other-grant"
				},
				verify: func(t *testing.T, stored *v1alpha1.TalosUpgrade) {
					if stored.Status.Grant != "other-grant" {
						t.Fatalf("expected changed Grant preserved, got %q", stored.Status.Grant)
					}
				},
			},
		} {
			t.Run(tc.name, func(t *testing.T) {
				fc, tu, _, _, _, cluster, rec, _ := setupFixture(t, fixtureOpts{
					operation: v1alpha1.TalosOperationEtcdSnapshot,
					nodes:     []string{"cp-1"},
					snapshot:  &v1alpha1.TalosEtcdSnapshotSpec{},
					grantCfg: map[string]any{
						"mode":      "controller",
						"operation": "EtcdSnapshot",
						"endpoints": map[string]string{"cp-1": "10.0.0.1:50000"},
					},
				})
				cluster.snapshotData = []byte("fake-etcd-snapshot-bytes")
				rec.EtcdSnapshotDir = t.TempDir()

				flakyCli := &failNthStatusUpdateClient{
					Client: fc,
					failOn: 3,
					err:    apierrors.NewTimeoutError("transient apiserver status timeout", 1),
				}
				rec.Client = flakyCli
				rec.APIReader = flakyCli

				_, err := rec.Reconcile(context.Background(), ctrl.Request{NamespacedName: client.ObjectKeyFromObject(tu)})
				if !errors.Is(err, errStatusPersist) {
					t.Fatalf("expected errStatusPersist on post-snapshot write #3, got %v", err)
				}

				mutated := false
				hookCli := &beforeStatusUpdateClient{
					Client: fc,
					beforeUpdate: func(ctx context.Context, obj *v1alpha1.TalosUpgrade) {
						if mutated {
							return
						}
						mutated = true
						var live v1alpha1.TalosUpgrade
						if err := fc.Get(ctx, client.ObjectKeyFromObject(obj), &live); err != nil {
							t.Errorf("get live TalosUpgrade in hook: %v", err)
							return
						}
						tc.mutate(&live)
						if err := fc.Status().Update(ctx, &live); err != nil {
							t.Errorf("mutate live binding in hook: %v", err)
						}
					},
				}
				rec.Client = hookCli
				rec.APIReader = hookCli

				res2, err := rec.Reconcile(context.Background(), ctrl.Request{NamespacedName: client.ObjectKeyFromObject(tu)})
				if err != nil {
					t.Fatalf("Reconcile 2 with binding drift on 409: %v", err)
				}
				if res2.RequeueAfter == 0 {
					t.Fatalf("expected requeue after binding drift on 409, got %+v", res2)
				}
				var stored v1alpha1.TalosUpgrade
				if err := fc.Get(context.Background(), client.ObjectKeyFromObject(tu), &stored); err != nil {
					t.Fatal(err)
				}
				if stored.Status.Phase != v1alpha1.TalosUpgradePhaseRunning {
					t.Fatalf("expected Running preserved (never Succeeded under drifted binding), got %s (%s)", stored.Status.Phase, stored.Status.Message)
				}
				if stored.Status.EtcdSnapshot != nil {
					t.Fatalf("stale snapshot metadata must not be written under drifted binding, got %+v", stored.Status.EtcdSnapshot)
				}
				tc.verify(t, &stored)
			})
		}

		t.Run("known-completion recovery does not publish Succeeded on an already-deleting upgrade", func(t *testing.T) {
			fc, tu, _, _, _, cluster, rec, _ := setupFixture(t, fixtureOpts{
				operation: v1alpha1.TalosOperationEtcdSnapshot,
				nodes:     []string{"cp-1"},
				snapshot:  &v1alpha1.TalosEtcdSnapshotSpec{},
				grantCfg: map[string]any{
					"mode":      "controller",
					"operation": "EtcdSnapshot",
					"endpoints": map[string]string{"cp-1": "10.0.0.1:50000"},
				},
			})
			cluster.snapshotData = []byte("fake-etcd-snapshot-bytes")
			rec.EtcdSnapshotDir = t.TempDir()

			flakyCli := &failNthStatusUpdateClient{
				Client: fc,
				failOn: 3,
				err:    apierrors.NewTimeoutError("transient apiserver status timeout", 1),
			}
			rec.Client = flakyCli
			rec.APIReader = flakyCli

			_, err := rec.Reconcile(context.Background(), ctrl.Request{NamespacedName: client.ObjectKeyFromObject(tu)})
			if !errors.Is(err, errStatusPersist) {
				t.Fatalf("expected errStatusPersist on post-snapshot write #3, got %v", err)
			}

			// Add a finalizer and delete the object so DeletionTimestamp is set
			// before the recovery GET runs.
			var deleting v1alpha1.TalosUpgrade
			if err := fc.Get(context.Background(), client.ObjectKeyFromObject(tu), &deleting); err != nil {
				t.Fatal(err)
			}
			deleting.Finalizers = []string{"jita.axolotl.cloud/test-hold"}
			if err := fc.Update(context.Background(), &deleting); err != nil {
				t.Fatal(err)
			}
			if err := fc.Delete(context.Background(), &deleting); err != nil {
				t.Fatal(err)
			}

			statusUpdates := 0
			hookCli := &beforeStatusUpdateClient{
				Client: fc,
				beforeUpdate: func(_ context.Context, _ *v1alpha1.TalosUpgrade) {
					statusUpdates++
				},
			}
			rec.Client = hookCli
			rec.APIReader = hookCli

			res2, err := rec.Reconcile(context.Background(), ctrl.Request{NamespacedName: client.ObjectKeyFromObject(tu)})
			if err != nil {
				t.Fatalf("Reconcile 2 on already-deleting upgrade: %v", err)
			}
			if res2.RequeueAfter != 0 {
				t.Fatalf("expected clean no-op without requeue on deleting upgrade, got %+v", res2)
			}
			if statusUpdates != 0 {
				t.Fatalf("expected zero status PUTs on deleting upgrade, got %d", statusUpdates)
			}
			var stored v1alpha1.TalosUpgrade
			if err := fc.Get(context.Background(), client.ObjectKeyFromObject(tu), &stored); err != nil {
				t.Fatal(err)
			}
			if stored.Status.Phase != v1alpha1.TalosUpgradePhaseRunning {
				t.Fatalf("expected status left untouched (Running), got %s", stored.Status.Phase)
			}
			if stored.Status.EtcdSnapshot != nil {
				t.Fatalf("expected no snapshot metadata published on deleting upgrade, got %+v", stored.Status.EtcdSnapshot)
			}
			if _, ok := rec.getPendingCompletion(stored.UID, stored.Status.AccessRequestUID); ok {
				t.Fatalf("expected pendingCompletion cleared for deleting upgrade")
			}
		})
	})
}

func TestMutualExclusionAcrossTalosUpgrades(t *testing.T) {
	endpoints := map[string]string{
		"cp-1": "10.0.0.1:50000",
		"cp-2": "10.0.0.2:50000",
	}
	grantCfg := map[string]any{
		"mode":                "controller",
		"operation":           "UpgradeOS",
		"endpoints":           endpoints,
		"allowedImagePattern": `^factory\.talos\.dev/installer/abc:v1\.[0-9]+\.[0-9]+$`,
		"maxMinorStep":        1,
	}

	addSecondUpgrade := func(t *testing.T, fc client.Client, ac *v1alpha1.AccessCatalog, sa *corev1.ServiceAccount, clk time.Time, name string, uid, arUID types.UID, node string, phase v1alpha1.TalosUpgradePhase, authorizedAt *metav1.Time) *v1alpha1.TalosUpgrade {
		t.Helper()
		parsedCfg, err := talos.ParseConfig(ac.Spec.Grants[0])
		if err != nil {
			t.Fatal(err)
		}
		tu := &v1alpha1.TalosUpgrade{
			ObjectMeta: metav1.ObjectMeta{
				Name:              name,
				Namespace:         "jita",
				UID:               uid,
				CreationTimestamp: metav1.NewTime(clk.Add(-3 * time.Second)),
			},
			Spec: v1alpha1.TalosUpgradeSpec{
				Requester:    v1alpha1.ServiceAccountReference{Namespace: sa.Namespace, Name: sa.Name},
				RequesterUID: string(sa.UID),
				Operation:    v1alpha1.TalosOperationUpgradeOS,
				Nodes:        []string{node},
				UpgradeOS:    &v1alpha1.TalosUpgradeOSSpec{Image: "factory.talos.dev/installer/abc:v1.12.0"},
			},
		}
		plan, err := talos.ComputeUpgradePlan(tu, parsedCfg)
		if err != nil {
			t.Fatal(err)
		}
		if err := fc.Create(context.Background(), tu); err != nil {
			t.Fatal(err)
		}
		tu.Status = v1alpha1.TalosUpgradeStatus{
			Phase:                 phase,
			AccessRequestName:     "ar-" + name,
			AccessRequestUID:      arUID,
			Grant:                 ac.Spec.Grants[0].Name,
			ApprovedPlanDigest:    plan.Digest,
			ApprovedEndpoints:     plan.Endpoints,
			ApprovedEtcdEndpoints: plan.EtcdEndpoints,
			AuthorizedAt:          authorizedAt,
		}
		if err := fc.Status().Update(context.Background(), tu); err != nil {
			t.Fatal(err)
		}

		granted := metav1.NewTime(clk)
		expires := metav1.NewTime(clk.Add(30 * time.Minute))
		ar := &v1alpha1.AccessRequest{
			ObjectMeta: metav1.ObjectMeta{
				Name:              "ar-" + name,
				Namespace:         "jita",
				UID:               arUID,
				CreationTimestamp: metav1.NewTime(clk.Add(-2 * time.Second)),
			},
			Spec: v1alpha1.AccessRequestSpec{
				Grant:        ac.Spec.Grants[0].Name,
				Target:       talos.FormatControllerTarget(tu.Name, tu.UID),
				Requester:    v1alpha1.ServiceAccountReference{Namespace: sa.Namespace, Name: sa.Name},
				RequesterUID: string(sa.UID),
				Subject: v1alpha1.SubjectDetails{
					Entry: "upgrader-sub",
					Claims: map[string]v1alpha1.ClaimRecord{
						"username": {Matched: "system:serviceaccount:agents:upgrader"},
					},
				},
			},
		}
		if err := fc.Create(context.Background(), ar); err != nil {
			t.Fatal(err)
		}
		ar.Status = v1alpha1.AccessRequestStatus{
			Phase:     v1alpha1.PhaseGranted,
			Provider:  talos.ProviderName,
			GrantRef:  talos.ControllerGrantRef(tu.Namespace, tu.Name, tu.UID),
			GrantedAt: &granted,
			ExpiresAt: &expires,
			Approvals: []v1alpha1.Approval{{
				By:         "kubernetes:alice",
				RecordedBy: "alice",
				Entry:      "alice",
				At:         metav1.NewTime(clk.Add(-time.Second)),
				Claims:     map[string]v1alpha1.ClaimRecord{"username": {Matched: "alice"}},
				PlanDigest: plan.Digest,
			}},
		}
		if err := fc.Status().Update(context.Background(), ar); err != nil {
			t.Fatal(err)
		}
		return tu
	}

	t.Run("requeues when another TalosUpgrade is Running using uncached APIReader", func(t *testing.T) {
		fc, tuB, _, ac, sa, cluster, rec, clk := setupFixture(t, fixtureOpts{
			operation: v1alpha1.TalosOperationUpgradeOS,
			nodes:     []string{"cp-2"},
			upgradeOS: &v1alpha1.TalosUpgradeOSSpec{Image: "factory.talos.dev/installer/abc:v1.12.0"},
			grantCfg:  grantCfg,
		})
		t1 := metav1.NewTime(clk.Add(-10 * time.Second))
		addSecondUpgrade(t, fc, ac, sa, clk, "op-running", "tu-uid-running", "ar-uid-running", "cp-1", v1alpha1.TalosUpgradePhaseRunning, &t1)

		// Fail if mutual exclusion lists TalosUpgrades via the cached Client
		// instead of the uncached APIReader.
		var apiReaderLists int
		rec.Client = &noTalosUpgradeListClient{Client: fc, t: t}
		rec.APIReader = &countingListReader{Reader: fc, onTalosUpgradeList: func() { apiReaderLists++ }}

		res, err := rec.Reconcile(context.Background(), ctrl.Request{NamespacedName: client.ObjectKeyFromObject(tuB)})
		if err != nil {
			t.Fatalf("Reconcile: %v", err)
		}
		if apiReaderLists == 0 {
			t.Fatalf("expected mutual exclusion to list TalosUpgrades through APIReader")
		}
		if res.RequeueAfter == 0 {
			t.Fatalf("expected requeue while another TalosUpgrade is Running, got %+v", res)
		}
		if len(cluster.events) != 0 {
			t.Fatalf("expected zero Talos RPCs while blocked, got %v", cluster.events)
		}
		var gotB v1alpha1.TalosUpgrade
		if err := fc.Get(context.Background(), client.ObjectKeyFromObject(tuB), &gotB); err != nil {
			t.Fatal(err)
		}
		if gotB.Status.Phase != v1alpha1.TalosUpgradePhaseAuthorized {
			t.Fatalf("blocked upgrade must remain Authorized, got %s", gotB.Status.Phase)
		}
	})

	t.Run("serializes two concurrently Authorized upgrades deterministically", func(t *testing.T) {
		fc, tuB, _, ac, sa, cluster, rec, clk := setupFixture(t, fixtureOpts{
			operation: v1alpha1.TalosOperationUpgradeOS,
			nodes:     []string{"cp-2"},
			upgradeOS: &v1alpha1.TalosUpgradeOSSpec{Image: "factory.talos.dev/installer/abc:v1.12.0"},
			grantCfg:  grantCfg,
		})
		tEarlier := metav1.NewTime(clk.Add(-5 * time.Second))
		tLater := metav1.NewTime(clk)
		tuB.Status.AuthorizedAt = &tLater
		if err := fc.Status().Update(context.Background(), tuB); err != nil {
			t.Fatal(err)
		}
		tuA := addSecondUpgrade(t, fc, ac, sa, clk, "op-a", "tu-uid-a", "ar-uid-a", "cp-1", v1alpha1.TalosUpgradePhaseAuthorized, &tEarlier)

		// Later-authorized tuB must requeue while tuA is Authorized ahead of it.
		resB, err := rec.Reconcile(context.Background(), ctrl.Request{NamespacedName: client.ObjectKeyFromObject(tuB)})
		if err != nil {
			t.Fatalf("Reconcile(tuB): %v", err)
		}
		if resB.RequeueAfter == 0 {
			t.Fatalf("expected tuB to requeue while earlier Authorized tuA exists, got %+v", resB)
		}
		if len(cluster.events) != 0 {
			t.Fatalf("expected zero RPCs from blocked tuB, got %v", cluster.events)
		}

		// Earlier-authorized tuA proceeds and succeeds.
		resA, err := rec.Reconcile(context.Background(), ctrl.Request{NamespacedName: client.ObjectKeyFromObject(tuA)})
		if err != nil {
			t.Fatalf("Reconcile(tuA): %v", err)
		}
		if resA.RequeueAfter != 0 {
			t.Fatalf("expected tuA to finish without requeue, got %+v", resA)
		}
		var gotA v1alpha1.TalosUpgrade
		if err := fc.Get(context.Background(), client.ObjectKeyFromObject(tuA), &gotA); err != nil {
			t.Fatal(err)
		}
		if gotA.Status.Phase != v1alpha1.TalosUpgradePhaseSucceeded {
			t.Fatalf("expected tuA Succeeded, got %s (%s)", gotA.Status.Phase, gotA.Status.Message)
		}

		// Now tuB proceeds and succeeds.
		resB2, err := rec.Reconcile(context.Background(), ctrl.Request{NamespacedName: client.ObjectKeyFromObject(tuB)})
		if err != nil {
			t.Fatalf("second Reconcile(tuB): %v", err)
		}
		if resB2.RequeueAfter != 0 {
			t.Fatalf("expected tuB to finish once tuA succeeded, got %+v", resB2)
		}
		var gotB v1alpha1.TalosUpgrade
		if err := fc.Get(context.Background(), client.ObjectKeyFromObject(tuB), &gotB); err != nil {
			t.Fatal(err)
		}
		if gotB.Status.Phase != v1alpha1.TalosUpgradePhaseSucceeded {
			t.Fatalf("expected tuB Succeeded, got %s (%s)", gotB.Status.Phase, gotB.Status.Message)
		}
	})

	for _, terminalPhase := range []v1alpha1.TalosUpgradePhase{
		v1alpha1.TalosUpgradePhaseCancelled,
		v1alpha1.TalosUpgradePhaseFailed,
	} {
		t.Run("blocks after "+string(terminalPhase)+" dispatched node until node passes post-op health check", func(t *testing.T) {
			fc, tuB, _, ac, sa, cluster, rec, clk := setupFixture(t, fixtureOpts{
				operation: v1alpha1.TalosOperationUpgradeOS,
				nodes:     []string{"cp-2"},
				upgradeOS: &v1alpha1.TalosUpgradeOSSpec{Image: "factory.talos.dev/installer/abc:v1.12.0"},
				grantCfg:  grantCfg,
			})
			dispatchedAt := metav1.NewTime(clk.Add(-15 * time.Second))
			tuA := addSecondUpgrade(t, fc, ac, sa, clk, "op-prior", "tu-uid-prior", "ar-uid-prior", "cp-1", terminalPhase, &dispatchedAt)
			tuA.Status.Nodes = []v1alpha1.TalosUpgradeNodeStatus{{
				Name:         "cp-1",
				Endpoint:     "10.0.0.1:50000",
				Phase:        v1alpha1.TalosNodePhaseWaitingForReady,
				FromVersion:  "v1.11.5",
				ToVersion:    "v1.12.0",
				PreBootID:    "boot-1-10.0.0.1:50000",
				NodeIdentity: "node-10.0.0.1",
				HardwareUUID: "uuid-10.0.0.1",
				DispatchedAt: &dispatchedAt,
			}}
			if err := fc.Status().Update(context.Background(), tuA); err != nil {
				t.Fatal(err)
			}

			// Step 1: cp-1 is still on its pre-reboot BootID and old version
			// (e.g. downloading image or shutting down). tuB MUST requeue.
			res1, err := rec.Reconcile(context.Background(), ctrl.Request{NamespacedName: client.ObjectKeyFromObject(tuB)})
			if err != nil {
				t.Fatalf("Reconcile(tuB) while cp-1 not rebooted: %v", err)
			}
			if res1.RequeueAfter == 0 {
				t.Fatalf("expected tuB to requeue while cp-1 still on PreBootID, got %+v", res1)
			}
			if len(cluster.events) != 0 {
				t.Fatalf("expected zero mutating RPCs while cp-1 unverified, got %v", cluster.events)
			}

			// Step 2: cp-1 reboots with new BootID and target version, but services
			// are not yet healthy. tuB MUST still requeue.
			cluster.mu.Lock()
			cluster.bootIDs["10.0.0.1:50000"] = "boot-2-10.0.0.1:50000"
			cluster.versions["10.0.0.1:50000"] = "v1.12.0"
			cluster.serviceErr["10.0.0.1:50000"] = errors.New("etcd service starting")
			cluster.mu.Unlock()

			res2, err := rec.Reconcile(context.Background(), ctrl.Request{NamespacedName: client.ObjectKeyFromObject(tuB)})
			if err != nil {
				t.Fatalf("Reconcile(tuB) while cp-1 services unhealthy: %v", err)
			}
			if res2.RequeueAfter == 0 {
				t.Fatalf("expected tuB to requeue while cp-1 services unhealthy, got %+v", res2)
			}
			if len(cluster.events) != 0 {
				t.Fatalf("expected zero mutating RPCs while cp-1 services unhealthy, got %v", cluster.events)
			}

			// Step 3: even after cp-1 appears healthy and rebooted, the controller
			// MUST NOT release the fence automatically — tuB stays blocked until a
			// human-approved ClearFence operation clears tuA's fence.
			cluster.mu.Lock()
			delete(cluster.serviceErr, "10.0.0.1:50000")
			cluster.mu.Unlock()

			res3, err := rec.Reconcile(context.Background(), ctrl.Request{NamespacedName: client.ObjectKeyFromObject(tuB)})
			if err != nil {
				t.Fatalf("Reconcile(tuB) after cp-1 healthy: %v", err)
			}
			if res3.RequeueAfter == 0 {
				t.Fatalf("expected tuB to remain blocked without ClearFence even when cp-1 is healthy, got %+v", res3)
			}
			if len(cluster.events) != 0 {
				t.Fatalf("expected zero mutating RPCs before ClearFence, got %v", cluster.events)
			}

			// Step 4: human-approved ClearFence clears tuA's fence -> tuB unblocks and succeeds.
			runApprovedClearFence(t, fc, ac, sa, rec, clk, "clear-tu-a", "tu-uid-clear-a", "ar-uid-clear-a", tuA.Name, endpoints)

			res4, err := rec.Reconcile(context.Background(), ctrl.Request{NamespacedName: client.ObjectKeyFromObject(tuB)})
			if err != nil {
				t.Fatalf("Reconcile(tuB) after ClearFence: %v", err)
			}
			if res4.RequeueAfter != 0 {
				t.Fatalf("expected tuB to complete once ClearFence cleared tuA, got %+v", res4)
			}
			var gotB v1alpha1.TalosUpgrade
			if err := fc.Get(context.Background(), client.ObjectKeyFromObject(tuB), &gotB); err != nil {
				t.Fatal(err)
			}
			if gotB.Status.Phase != v1alpha1.TalosUpgradePhaseSucceeded {
				t.Fatalf("expected tuB Succeeded after ClearFence, got %s (%s)", gotB.Status.Phase, gotB.Status.Message)
			}
			if len(cluster.events) != 1 || cluster.events[0] != "upgrade:10.0.0.2:50000" {
				t.Fatalf("expected single upgrade on cp-2, got %v", cluster.events)
			}
		})
	}

	t.Run("cancelled upgrade with no dispatched nodes does not block next upgrade", func(t *testing.T) {
		fc, tuB, _, ac, sa, cluster, rec, clk := setupFixture(t, fixtureOpts{
			operation: v1alpha1.TalosOperationUpgradeOS,
			nodes:     []string{"cp-2"},
			upgradeOS: &v1alpha1.TalosUpgradeOSSpec{Image: "factory.talos.dev/installer/abc:v1.12.0"},
			grantCfg:  grantCfg,
		})
		t1 := metav1.NewTime(clk.Add(-10 * time.Second))
		tuA := addSecondUpgrade(t, fc, ac, sa, clk, "op-cancelled-clean", "tu-uid-clean", "ar-uid-clean", "cp-1", v1alpha1.TalosUpgradePhaseCancelled, &t1)
		tuA.Status.Nodes = []v1alpha1.TalosUpgradeNodeStatus{{
			Name:  "cp-1",
			Phase: v1alpha1.TalosNodePhaseSkipped,
		}}
		if err := fc.Status().Update(context.Background(), tuA); err != nil {
			t.Fatal(err)
		}

		res, err := rec.Reconcile(context.Background(), ctrl.Request{NamespacedName: client.ObjectKeyFromObject(tuB)})
		if err != nil {
			t.Fatalf("Reconcile(tuB): %v", err)
		}
		if res.RequeueAfter != 0 {
			t.Fatalf("expected tuB to run without requeue when cancelled upgrade had no dispatched nodes, got %+v", res)
		}
		if len(cluster.events) != 1 || cluster.events[0] != "upgrade:10.0.0.2:50000" {
			t.Fatalf("expected cp-2 upgrade to execute, got %v", cluster.events)
		}
	})
}

type noTalosUpgradeListClient struct {
	client.Client
	t *testing.T
}

func (c *noTalosUpgradeListClient) List(ctx context.Context, list client.ObjectList, opts ...client.ListOption) error {
	if _, ok := list.(*v1alpha1.TalosUpgradeList); ok {
		c.t.Fatalf("unexpected TalosUpgradeList via cached Client; must use APIReader")
	}
	return c.Client.List(ctx, list, opts...)
}

type countingListReader struct {
	client.Reader
	onTalosUpgradeList func()
}

func (r *countingListReader) List(ctx context.Context, list client.ObjectList, opts ...client.ListOption) error {
	if _, ok := list.(*v1alpha1.TalosUpgradeList); ok && r.onTalosUpgradeList != nil {
		r.onTalosUpgradeList()
	}
	return r.Reader.List(ctx, list, opts...)
}

func TestAwaitingValidationBoundedWait(t *testing.T) {
	t.Run("executeUpgradeK8s waits through transient errAwaitingValidation during AuthorizeMutation and AuthorizeCertRefresh", func(t *testing.T) {
		fc, tu, _, ac, _, cluster, rec, _ := setupFixture(t, fixtureOpts{
			operation:  v1alpha1.TalosOperationUpgradeK8s,
			nodes:      []string{"cp-1"},
			upgradeK8s: &v1alpha1.TalosUpgradeK8sSpec{ToVersion: "v1.34.0"},
			grantCfg: map[string]any{
				"mode":         "controller",
				"operation":    "UpgradeK8s",
				"endpoints":    map[string]string{"cp-1": "10.0.0.1:50000"},
				"maxMinorStep": 1,
			},
		})
		rec.ValidationWaitTimeout = 2 * time.Second
		rec.PollInterval = 5 * time.Millisecond

		cluster.k8sHook = func(ctx context.Context, req UpgradeK8sRequest) (string, string, error) {
			if req.AuthorizeMutation == nil || req.AuthorizeCertRefresh == nil {
				return "", "", errors.New("expected both AuthorizeMutation and AuthorizeCertRefresh callbacks")
			}
			// Simulate an unrelated AccessCatalog generation bump leaving
			// AccessProvider transiently awaiting validation.
			var curAC v1alpha1.AccessCatalog
			if err := fc.Get(ctx, client.ObjectKeyFromObject(ac), &curAC); err != nil {
				return "", "", err
			}
			curAC.Generation++
			if err := fc.Update(ctx, &curAC); err != nil {
				return "", "", err
			}

			// Mark AccessProvider validated after 25ms in the background.
			errCh := make(chan error, 1)
			go func() {
				time.Sleep(25 * time.Millisecond)
				var ap v1alpha1.AccessProvider
				if err := fc.Get(context.Background(), types.NamespacedName{Name: talos.ProviderName}, &ap); err != nil {
					errCh <- err
					return
				}
				ap.Status.ObservedCatalogGeneration = curAC.Generation
				ap.Status.Grants[0].Conditions[0].ObservedGeneration = curAC.Generation
				errCh <- fc.Status().Update(context.Background(), &ap)
			}()

			if err := req.AuthorizeCertRefresh(ctx); err != nil {
				return "", "", fmt.Errorf("AuthorizeCertRefresh failed: %w", err)
			}
			if err := <-errCh; err != nil {
				return "", "", err
			}
			if err := req.AuthorizeMutation(ctx); err != nil {
				return "", "", fmt.Errorf("AuthorizeMutation failed: %w", err)
			}
			return "v1.33.1", "upgraded to v1.34.0", nil
		}

		res, err := rec.Reconcile(context.Background(), ctrl.Request{NamespacedName: client.ObjectKeyFromObject(tu)})
		if err != nil {
			t.Fatalf("Reconcile: %v", err)
		}
		if res.RequeueAfter != 0 {
			t.Fatalf("expected completion without requeue, got %+v", res)
		}
		var got v1alpha1.TalosUpgrade
		if err := fc.Get(context.Background(), client.ObjectKeyFromObject(tu), &got); err != nil {
			t.Fatal(err)
		}
		if got.Status.Phase != v1alpha1.TalosUpgradePhaseSucceeded {
			t.Fatalf("expected Succeeded after transient errAwaitingValidation, got %s (%s)", got.Status.Phase, got.Status.Message)
		}
	})

	t.Run("executeUpgradeK8s fails cleanly when errAwaitingValidation exceeds bounded wait", func(t *testing.T) {
		fc, tu, _, ac, _, cluster, rec, _ := setupFixture(t, fixtureOpts{
			operation:  v1alpha1.TalosOperationUpgradeK8s,
			nodes:      []string{"cp-1"},
			upgradeK8s: &v1alpha1.TalosUpgradeK8sSpec{ToVersion: "v1.34.0"},
			grantCfg: map[string]any{
				"mode":         "controller",
				"operation":    "UpgradeK8s",
				"endpoints":    map[string]string{"cp-1": "10.0.0.1:50000"},
				"maxMinorStep": 1,
			},
		})
		rec.ValidationWaitTimeout = 40 * time.Millisecond
		rec.PollInterval = 5 * time.Millisecond

		cluster.k8sHook = func(ctx context.Context, req UpgradeK8sRequest) (string, string, error) {
			var curAC v1alpha1.AccessCatalog
			if err := fc.Get(ctx, client.ObjectKeyFromObject(ac), &curAC); err != nil {
				return "", "", err
			}
			curAC.Generation++
			if err := fc.Update(ctx, &curAC); err != nil {
				return "", "", err
			}
			if err := req.AuthorizeMutation(ctx); err != nil {
				return "v1.33.1", "", err
			}
			return "v1.33.1", "unexpected success", nil
		}

		res, err := rec.Reconcile(context.Background(), ctrl.Request{NamespacedName: client.ObjectKeyFromObject(tu)})
		if err != nil {
			t.Fatalf("Reconcile: %v", err)
		}
		if res.RequeueAfter != 0 {
			t.Fatalf("expected terminal failure after bounded wait timeout, got %+v", res)
		}
		var got v1alpha1.TalosUpgrade
		if err := fc.Get(context.Background(), client.ObjectKeyFromObject(tu), &got); err != nil {
			t.Fatal(err)
		}
		if got.Status.Phase != v1alpha1.TalosUpgradePhaseFailed {
			t.Fatalf("expected Failed after bounded wait timeout, got %s (%s)", got.Status.Phase, got.Status.Message)
		}
		if !strings.Contains(got.Status.Message, "timed out waiting for AccessProvider catalog validation") {
			t.Fatalf("expected bounded validation timeout message, got %q", got.Status.Message)
		}
	})

	t.Run("resumeOrFailDispatchedNode requeues on errAwaitingValidation instead of failing terminally", func(t *testing.T) {
		fc, tu, _, ac, _, cluster, rec, clk := setupFixture(t, fixtureOpts{
			operation: v1alpha1.TalosOperationUpgradeOS,
			nodes:     []string{"cp-1"},
			upgradeOS: &v1alpha1.TalosUpgradeOSSpec{Image: "factory.talos.dev/installer/abc:v1.12.0"},
			grantCfg: map[string]any{
				"mode":                "controller",
				"operation":           "UpgradeOS",
				"endpoints":           map[string]string{"cp-1": "10.0.0.1:50000"},
				"allowedImagePattern": `^factory\.talos\.dev/installer/abc:v1\.[0-9]+\.[0-9]+$`,
				"maxMinorStep":        1,
			},
		})
		// Place tu in Running with cp-1 already dispatched and WaitingForReady,
		// and simulate an AccessCatalog generation bump awaiting validation.
		dispatched := metav1.NewTime(clk.Add(-5 * time.Second))
		tu.Status.Phase = v1alpha1.TalosUpgradePhaseRunning
		tu.Status.CurrentNode = "cp-1"
		tu.Status.Nodes = []v1alpha1.TalosUpgradeNodeStatus{{
			Name:         "cp-1",
			Endpoint:     "10.0.0.1:50000",
			Phase:        v1alpha1.TalosNodePhaseWaitingForReady,
			FromVersion:  "v1.11.5",
			ToVersion:    "v1.12.0",
			PreBootID:    "boot-1-cp1",
			NodeIdentity: "node-10.0.0.1",
			HardwareUUID: "uuid-10.0.0.1",
			DispatchedAt: &dispatched,
		}}
		if err := fc.Status().Update(context.Background(), tu); err != nil {
			t.Fatal(err)
		}
		cluster.mu.Lock()
		cluster.bootIDs["10.0.0.1:50000"] = "boot-2-cp1"
		cluster.versions["10.0.0.1:50000"] = "v1.12.0"
		cluster.mu.Unlock()

		var curAC v1alpha1.AccessCatalog
		if err := fc.Get(context.Background(), client.ObjectKeyFromObject(ac), &curAC); err != nil {
			t.Fatal(err)
		}
		curAC.Generation++
		if err := fc.Update(context.Background(), &curAC); err != nil {
			t.Fatal(err)
		}

		res1, err := rec.Reconcile(context.Background(), ctrl.Request{NamespacedName: client.ObjectKeyFromObject(tu)})
		if err != nil {
			t.Fatalf("first Reconcile: %v", err)
		}
		if res1.RequeueAfter != validationRetryDelay {
			t.Fatalf("expected validationRetryDelay requeue (%v), got %+v", validationRetryDelay, res1)
		}
		var mid v1alpha1.TalosUpgrade
		if err := fc.Get(context.Background(), client.ObjectKeyFromObject(tu), &mid); err != nil {
			t.Fatal(err)
		}
		if mid.Status.Phase != v1alpha1.TalosUpgradePhaseRunning || mid.Status.Nodes[0].Phase != v1alpha1.TalosNodePhaseWaitingForReady {
			t.Fatalf("expected Running/WaitingForReady during errAwaitingValidation, got %s/%s", mid.Status.Phase, mid.Status.Nodes[0].Phase)
		}

		// Once AccessProvider catches up, the next reconcile resumes and succeeds
		// without replaying UpgradeOS.
		var ap v1alpha1.AccessProvider
		if err := fc.Get(context.Background(), types.NamespacedName{Name: talos.ProviderName}, &ap); err != nil {
			t.Fatal(err)
		}
		ap.Status.ObservedCatalogGeneration = curAC.Generation
		ap.Status.Grants[0].Conditions[0].ObservedGeneration = curAC.Generation
		if err := fc.Status().Update(context.Background(), &ap); err != nil {
			t.Fatal(err)
		}

		res2, err := rec.Reconcile(context.Background(), ctrl.Request{NamespacedName: client.ObjectKeyFromObject(tu)})
		if err != nil {
			t.Fatalf("second Reconcile: %v", err)
		}
		if res2.RequeueAfter != 0 {
			t.Fatalf("expected completion without requeue, got %+v", res2)
		}
		var got v1alpha1.TalosUpgrade
		if err := fc.Get(context.Background(), client.ObjectKeyFromObject(tu), &got); err != nil {
			t.Fatal(err)
		}
		if got.Status.Phase != v1alpha1.TalosUpgradePhaseSucceeded {
			t.Fatalf("expected Succeeded after resume, got %s (%s)", got.Status.Phase, got.Status.Message)
		}
		if len(cluster.events) != 0 {
			t.Fatalf("expected zero replayed mutating RPCs on resume, got %v", cluster.events)
		}
	})
}

type beforeStatusUpdateClient struct {
	client.Client
	beforeUpdate func(ctx context.Context, obj *v1alpha1.TalosUpgrade)
	rejectUpdate func(obj *v1alpha1.TalosUpgrade) error
}

func (c *beforeStatusUpdateClient) Status() client.SubResourceWriter {
	return &beforeStatusUpdateWriter{SubResourceWriter: c.Client.Status(), parent: c}
}

type beforeStatusUpdateWriter struct {
	client.SubResourceWriter
	parent *beforeStatusUpdateClient
}

func (w *beforeStatusUpdateWriter) Update(ctx context.Context, obj client.Object, opts ...client.SubResourceUpdateOption) error {
	if tu, ok := obj.(*v1alpha1.TalosUpgrade); ok {
		if w.parent.beforeUpdate != nil {
			w.parent.beforeUpdate(ctx, tu)
		}
		if w.parent.rejectUpdate != nil {
			if err := w.parent.rejectUpdate(tu); err != nil {
				return err
			}
		}
	}
	return w.SubResourceWriter.Update(ctx, obj, opts...)
}

type failNthStatusUpdateClient struct {
	client.Client
	failOn int
	calls  int
	err    error
}

func (f *failNthStatusUpdateClient) Status() client.SubResourceWriter {
	return &failNthStatusWriter{SubResourceWriter: f.Client.Status(), parent: f}
}

type failNthStatusWriter struct {
	client.SubResourceWriter
	parent *failNthStatusUpdateClient
}

func (w *failNthStatusWriter) Update(ctx context.Context, obj client.Object, opts ...client.SubResourceUpdateOption) error {
	if _, ok := obj.(*v1alpha1.TalosUpgrade); ok {
		w.parent.calls++
		if w.parent.calls == w.parent.failOn {
			return w.parent.err
		}
	}
	return w.SubResourceWriter.Update(ctx, obj, opts...)
}

type staleFirstGetClient struct {
	client.Client
	staleObj *v1alpha1.TalosUpgrade
	served   bool
}

func (s *staleFirstGetClient) Get(ctx context.Context, key client.ObjectKey, obj client.Object, opts ...client.GetOption) error {
	if tu, ok := obj.(*v1alpha1.TalosUpgrade); ok && !s.served && key == client.ObjectKeyFromObject(s.staleObj) {
		s.served = true
		s.staleObj.DeepCopyInto(tu)
		return nil
	}
	return s.Client.Get(ctx, key, obj, opts...)
}

type hookClientFactory struct {
	inner     ClientFactory
	onForRole func(role string)
}

func (h *hookClientFactory) ForRole(ctx context.Context, role, cn string, expiresAt time.Time, endpoints []string, trustedCA []byte) (Client, func(), error) {
	if h.onForRole != nil {
		h.onForRole(role)
	}
	return h.inner.ForRole(ctx, role, cn, expiresAt, endpoints, trustedCA)
}

func addAuthorizedPeerUpgradeK8s(
	t *testing.T,
	fc client.Client,
	ac *v1alpha1.AccessCatalog,
	sa *corev1.ServiceAccount,
	clk time.Time,
	name string,
	uid, arUID types.UID,
) *v1alpha1.TalosUpgrade {
	t.Helper()
	parsedCfg, err := talos.ParseConfig(ac.Spec.Grants[0])
	if err != nil {
		t.Fatal(err)
	}
	tu := &v1alpha1.TalosUpgrade{
		ObjectMeta: metav1.ObjectMeta{
			Name:              name,
			Namespace:         "jita",
			UID:               uid,
			CreationTimestamp: metav1.NewTime(clk),
		},
		Spec: v1alpha1.TalosUpgradeSpec{
			Requester:    v1alpha1.ServiceAccountReference{Namespace: sa.Namespace, Name: sa.Name},
			RequesterUID: string(sa.UID),
			Operation:    v1alpha1.TalosOperationUpgradeK8s,
			UpgradeK8s:   &v1alpha1.TalosUpgradeK8sSpec{ToVersion: "v1.34.0"},
		},
	}
	plan, err := talos.ComputeUpgradePlan(tu, parsedCfg)
	if err != nil {
		t.Fatal(err)
	}
	if err := fc.Create(context.Background(), tu); err != nil {
		t.Fatal(err)
	}
	granted := metav1.NewTime(clk)
	expires := metav1.NewTime(clk.Add(30 * time.Minute))
	tu.Status = v1alpha1.TalosUpgradeStatus{
		Phase:                 v1alpha1.TalosUpgradePhaseAuthorized,
		AccessRequestName:     "ar-" + name,
		AccessRequestUID:      arUID,
		Grant:                 ac.Spec.Grants[0].Name,
		ApprovedPlanDigest:    plan.Digest,
		ApprovedEndpoints:     plan.Endpoints,
		ApprovedEtcdEndpoints: plan.EtcdEndpoints,
		AuthorizedAt:          &granted,
		ExpiresAt:             &expires,
	}
	if err := fc.Status().Update(context.Background(), tu); err != nil {
		t.Fatal(err)
	}
	ar := &v1alpha1.AccessRequest{
		ObjectMeta: metav1.ObjectMeta{
			Name:              "ar-" + name,
			Namespace:         "jita",
			UID:               arUID,
			CreationTimestamp: metav1.NewTime(clk),
		},
		Spec: v1alpha1.AccessRequestSpec{
			Grant:        ac.Spec.Grants[0].Name,
			Target:       talos.FormatControllerTarget(tu.Name, tu.UID),
			Requester:    v1alpha1.ServiceAccountReference{Namespace: sa.Namespace, Name: sa.Name},
			RequesterUID: string(sa.UID),
			Subject: v1alpha1.SubjectDetails{
				Entry: "upgrader-sub",
				Claims: map[string]v1alpha1.ClaimRecord{
					"username": {Matched: "system:serviceaccount:agents:upgrader"},
				},
			},
		},
	}
	if err := fc.Create(context.Background(), ar); err != nil {
		t.Fatal(err)
	}
	ar.Status = v1alpha1.AccessRequestStatus{
		Phase:     v1alpha1.PhaseGranted,
		Provider:  talos.ProviderName,
		GrantRef:  talos.ControllerGrantRef(tu.Namespace, tu.Name, tu.UID),
		GrantedAt: &granted,
		ExpiresAt: &expires,
		Approvals: []v1alpha1.Approval{{
			By:         "kubernetes:alice",
			RecordedBy: "alice",
			Entry:      "alice",
			At:         metav1.NewTime(clk),
			Claims:     map[string]v1alpha1.ClaimRecord{"username": {Matched: "alice"}},
			PlanDigest: plan.Digest,
		}},
	}
	if err := fc.Status().Update(context.Background(), ar); err != nil {
		t.Fatal(err)
	}
	return tu
}

func addAuthorizedPeerUpgradeOS(
	t *testing.T,
	fc client.Client,
	ac *v1alpha1.AccessCatalog,
	sa *corev1.ServiceAccount,
	clk time.Time,
	name string,
	uid, arUID types.UID,
	node string,
) *v1alpha1.TalosUpgrade {
	t.Helper()
	parsedCfg, err := talos.ParseConfig(ac.Spec.Grants[0])
	if err != nil {
		t.Fatal(err)
	}
	tu := &v1alpha1.TalosUpgrade{
		ObjectMeta: metav1.ObjectMeta{
			Name:              name,
			Namespace:         "jita",
			UID:               uid,
			CreationTimestamp: metav1.NewTime(clk),
		},
		Spec: v1alpha1.TalosUpgradeSpec{
			Requester:    v1alpha1.ServiceAccountReference{Namespace: sa.Namespace, Name: sa.Name},
			RequesterUID: string(sa.UID),
			Operation:    v1alpha1.TalosOperationUpgradeOS,
			Nodes:        []string{node},
			UpgradeOS:    &v1alpha1.TalosUpgradeOSSpec{Image: "factory.talos.dev/installer/abc:v1.12.0"},
		},
	}
	plan, err := talos.ComputeUpgradePlan(tu, parsedCfg)
	if err != nil {
		t.Fatal(err)
	}
	if err := fc.Create(context.Background(), tu); err != nil {
		t.Fatal(err)
	}
	granted := metav1.NewTime(clk)
	expires := metav1.NewTime(clk.Add(30 * time.Minute))
	tu.Status = v1alpha1.TalosUpgradeStatus{
		Phase:                 v1alpha1.TalosUpgradePhaseAuthorized,
		AccessRequestName:     "ar-" + name,
		AccessRequestUID:      arUID,
		Grant:                 ac.Spec.Grants[0].Name,
		ApprovedPlanDigest:    plan.Digest,
		ApprovedEndpoints:     plan.Endpoints,
		ApprovedEtcdEndpoints: plan.EtcdEndpoints,
		AuthorizedAt:          &granted,
		ExpiresAt:             &expires,
	}
	if err := fc.Status().Update(context.Background(), tu); err != nil {
		t.Fatal(err)
	}
	ar := &v1alpha1.AccessRequest{
		ObjectMeta: metav1.ObjectMeta{
			Name:              "ar-" + name,
			Namespace:         "jita",
			UID:               arUID,
			CreationTimestamp: metav1.NewTime(clk),
		},
		Spec: v1alpha1.AccessRequestSpec{
			Grant:        ac.Spec.Grants[0].Name,
			Target:       talos.FormatControllerTarget(tu.Name, tu.UID),
			Requester:    v1alpha1.ServiceAccountReference{Namespace: sa.Namespace, Name: sa.Name},
			RequesterUID: string(sa.UID),
			Subject: v1alpha1.SubjectDetails{
				Entry: "upgrader-sub",
				Claims: map[string]v1alpha1.ClaimRecord{
					"username": {Matched: "system:serviceaccount:agents:upgrader"},
				},
			},
		},
	}
	if err := fc.Create(context.Background(), ar); err != nil {
		t.Fatal(err)
	}
	ar.Status = v1alpha1.AccessRequestStatus{
		Phase:     v1alpha1.PhaseGranted,
		Provider:  talos.ProviderName,
		GrantRef:  talos.ControllerGrantRef(tu.Namespace, tu.Name, tu.UID),
		GrantedAt: &granted,
		ExpiresAt: &expires,
		Approvals: []v1alpha1.Approval{{
			By:         "kubernetes:alice",
			RecordedBy: "alice",
			Entry:      "alice",
			At:         metav1.NewTime(clk),
			Claims:     map[string]v1alpha1.ClaimRecord{"username": {Matched: "alice"}},
			PlanDigest: plan.Digest,
		}},
	}
	if err := fc.Status().Update(context.Background(), ar); err != nil {
		t.Fatal(err)
	}
	return tu
}

func TestReconcilerRollbackEvidencePreconditionsAndExecution(t *testing.T) {
	clk := time.Date(2026, 12, 16, 12, 0, 0, 0, time.UTC)
	sa := &corev1.ServiceAccount{
		ObjectMeta: metav1.ObjectMeta{Name: "upgrader", Namespace: "agents", UID: "sa-uid-1"},
	}
	grantCfg := map[string]any{
		"mode":      "controller",
		"operation": "Rollback",
		"endpoints": map[string]string{
			"cp-1": "10.0.0.1:50000",
			"cp-2": "10.0.0.2:50000",
			"cp-3": "10.0.0.3:50000",
		},
		"etcdEndpoints": map[string]string{
			"cp-1": "10.0.0.1:50000",
			"cp-2": "10.0.0.2:50000",
			"cp-3": "10.0.0.3:50000",
		},
	}
	ac := &v1alpha1.AccessCatalog{
		ObjectMeta: metav1.ObjectMeta{Name: v1alpha1.DefaultAccessCatalogName, UID: "cat-uid-1", Generation: 1},
		Spec: v1alpha1.AccessCatalogSpec{
			Grants: []v1alpha1.CatalogGrant{{
				Name:            "talos-rollback",
				Provider:        talos.ProviderName,
				DefaultDuration: metav1.Duration{Duration: 30 * time.Minute},
				MaxDuration:     metav1.Duration{Duration: time.Hour},
				Target:          v1alpha1.TargetRequired,
				Config:          makeRawJSON(t, grantCfg),
			}},
			Subjects: []v1alpha1.Subject{{
				Name:   "upgrader-sub",
				Source: "kubernetes",
				When:   []v1alpha1.ClaimCondition{{Claim: "username", Values: []string{"system:serviceaccount:agents:upgrader"}}},
				Grants: []string{"*"},
			}},
			Approvers: []v1alpha1.Approver{{
				Name:     "alice",
				Source:   "kubernetes",
				When:     []v1alpha1.ClaimCondition{{Claim: "username", Values: []string{"alice"}}},
				Grants:   []string{"*"},
				Subjects: []string{"*"},
			}},
		},
	}
	ap := &v1alpha1.AccessProvider{
		ObjectMeta: metav1.ObjectMeta{Name: talos.ProviderName},
		Spec: v1alpha1.AccessProviderSpec{
			ServiceAccount: v1alpha1.ServiceAccountReference{Namespace: "jita-system", Name: "jita-talos-provider"},
			Target:         v1alpha1.AccessProviderTarget{Modes: []v1alpha1.TargetMode{v1alpha1.TargetRequired, v1alpha1.TargetNone}},
		},
		Status: v1alpha1.AccessProviderStatus{
			ObservedCatalogUID:        string(ac.UID),
			ObservedCatalogGeneration: ac.Generation,
			Grants: []v1alpha1.GrantValidationStatus{{
				Name:               "talos-rollback",
				ObservedCatalogUID: string(ac.UID),
				Conditions: []metav1.Condition{{
					Type:               v1alpha1.ConditionAccepted,
					Status:             metav1.ConditionTrue,
					ObservedGeneration: ac.Generation,
				}},
			}},
		},
	}

	dispatched := metav1.NewTime(clk.Add(-10 * time.Minute))
	targetUpg := &v1alpha1.TalosUpgrade{
		ObjectMeta: metav1.ObjectMeta{Name: "upg-os-1", Namespace: "jita", UID: "tu-uid-upg-1"},
		Spec: v1alpha1.TalosUpgradeSpec{
			Requester:    v1alpha1.ServiceAccountReference{Namespace: "agents", Name: "upgrader"},
			RequesterUID: string(sa.UID),
			Operation:    v1alpha1.TalosOperationUpgradeOS,
			Nodes:        []string{"cp-1"},
			UpgradeOS:    &v1alpha1.TalosUpgradeOSSpec{Image: "factory.talos.dev/installer/abc:v1.11.0"},
		},
		Status: v1alpha1.TalosUpgradeStatus{
			Phase: v1alpha1.TalosUpgradePhaseSucceeded,
			Nodes: []v1alpha1.TalosUpgradeNodeStatus{{
				Name:         "cp-1",
				Endpoint:     "10.0.0.1:50000",
				Phase:        v1alpha1.TalosNodePhaseSucceeded,
				FromVersion:  "v1.10.9",
				ToVersion:    "v1.11.0",
				NodeIdentity: "node-10.0.0.1",
				HardwareUUID: "uuid-10.0.0.1",
				DispatchedAt: &dispatched,
			}},
		},
	}

	newRollbackEnv := func(t *testing.T, target *v1alpha1.TalosUpgrade, cp1Ready bool) (client.WithWatch, *v1alpha1.TalosUpgrade, *v1alpha1.AccessRequest, *fakeTalosCluster, *Reconciler) {
		t.Helper()
		rbTU := &v1alpha1.TalosUpgrade{
			ObjectMeta: metav1.ObjectMeta{Name: "rb-cp-1", Namespace: "jita", UID: "tu-uid-rb-1"},
			Spec: v1alpha1.TalosUpgradeSpec{
				Requester:    v1alpha1.ServiceAccountReference{Namespace: "agents", Name: "upgrader"},
				RequesterUID: string(sa.UID),
				Operation:    v1alpha1.TalosOperationRollback,
				Nodes:        []string{"cp-1"},
				Rollback: &v1alpha1.TalosRollbackSpec{
					TargetUpgrade: target.Name,
					ToVersion:     "v1.10.9",
					Reason:        "regression after v1.11.0",
				},
			},
		}
		ar := &v1alpha1.AccessRequest{
			ObjectMeta: metav1.ObjectMeta{Name: "ar-rb-1", Namespace: "jita", UID: "ar-uid-rb-1", CreationTimestamp: metav1.NewTime(clk)},
			Spec: v1alpha1.AccessRequestSpec{
				Grant:        "talos-rollback",
				Target:       talos.FormatControllerTarget(rbTU.Name, rbTU.UID),
				Requester:    v1alpha1.ServiceAccountReference{Namespace: "agents", Name: "upgrader"},
				RequesterUID: string(sa.UID),
				Subject: v1alpha1.SubjectDetails{
					Entry:  "upgrader-sub",
					Claims: map[string]v1alpha1.ClaimRecord{"username": {Matched: "system:serviceaccount:agents:upgrader"}},
				},
			},
			Status: v1alpha1.AccessRequestStatus{
				Phase:    v1alpha1.PhasePending,
				Provider: talos.ProviderName,
			},
		}
		cp1Node := readyNodeWithIP("cp-1", "10.0.0.1")
		if !cp1Ready {
			cp1Node.Status.Conditions[0].Status = corev1.ConditionFalse
		}
		initObjs := []client.Object{
			sa.DeepCopy(),
			ac.DeepCopy(),
			ap.DeepCopy(),
			target.DeepCopy(),
			rbTU,
			ar,
			cp1Node,
			readyNodeWithIP("cp-2", "10.0.0.2"),
			readyNodeWithIP("cp-3", "10.0.0.3"),
		}
		if len(target.Status.Nodes) > 0 && target.Status.Nodes[0].HardwareUUID != "" && target.Status.Nodes[0].DispatchedAt != nil {
			lineageCM := &corev1.ConfigMap{
				ObjectMeta: metav1.ObjectMeta{
					Namespace: talos.BootLineageKey().Namespace,
					Name:      talos.BootLineageKey().Name,
					Labels:    talos.BootLineageLabels(),
				},
			}
			if err := talos.SetBootLineageEntry(lineageCM, talos.BootLineageEntry{
				HardwareUUID:    target.Status.Nodes[0].HardwareUUID,
				NodeIdentity:    target.Status.Nodes[0].NodeIdentity,
				TalosUpgradeUID: target.UID,
				Operation:       v1alpha1.TalosOperationUpgradeOS,
				DispatchedAt:    target.Status.Nodes[0].DispatchedAt.Time,
			}); err != nil {
				t.Fatal(err)
			}
			initObjs = append(initObjs, lineageCM)
		}
		scheme := newTestScheme(t)
		if err := rbacv1.AddToScheme(scheme); err != nil {
			t.Fatal(err)
		}
		fc := buildEvidenceTestClient(t, fake.NewClientBuilder().WithScheme(scheme).
			WithStatusSubresource(&v1alpha1.TalosUpgrade{}, &v1alpha1.AccessRequest{}, &v1alpha1.AccessProvider{}).
			WithObjects(initObjs...), initObjs[1].(*v1alpha1.AccessCatalog), clk)

		cluster := &fakeTalosCluster{
			versions: map[string]string{
				"10.0.0.1:50000": "v1.11.0",
				"10.0.0.2:50000": "v1.10.9",
				"10.0.0.3:50000": "v1.10.9",
			},
			bootIDs: map[string]string{
				"10.0.0.1:50000": "boot-1-cp1",
				"10.0.0.2:50000": "boot-1-cp2",
				"10.0.0.3:50000": "boot-1-cp3",
			},
			serviceErr: map[string]error{
				// Target node may itself be unhealthy prior to rollback.
				"10.0.0.1:50000": errors.New("service kubelet unhealthy"),
			},
			rollbackVersion: map[string]string{
				"10.0.0.1:50000": "v1.10.9",
			},
			etcdHealthHook: func(_ context.Context, endpoints []string) (EtcdHealth, error) {
				if len(endpoints) == 2 {
					return EtcdHealth{
						Members:        3,
						HealthyMembers: 2,
						MemberDetails:  []string{"cp-1", "cp-2", "cp-3"},
						EndpointStatus: map[string]string{"10.0.0.2:50000": "healthy", "10.0.0.3:50000": "healthy"},
					}, nil
				}
				return EtcdHealth{
					Members:        3,
					HealthyMembers: 3,
					MemberDetails:  []string{"cp-1", "cp-2", "cp-3"},
					EndpointStatus: map[string]string{"10.0.0.1:50000": "healthy", "10.0.0.2:50000": "healthy", "10.0.0.3:50000": "healthy"},
				}, nil
			},
		}
		checkNodes := true
		startReal := time.Now()
		rec := &Reconciler{
			Client:           fc,
			APIReader:        fc,
			ClientFactory:    cluster,
			UpgradeNamespace: "jita",
			CheckK8sNodes:    &checkNodes,
			PollInterval:     time.Millisecond,
			NodeWaitTimeout:  200 * time.Millisecond,
			Clock:            func() time.Time { return clk.Add(time.Since(startReal)) },
		}
		return fc, rbTU, ar, cluster, rec
	}

	t.Run("transient evidence errors do not quarantine, deny or cancel", func(t *testing.T) {
		for _, kind := range []string{"policy read", "dry-run conflict"} {
			t.Run(kind, func(t *testing.T) {
				ctx := context.Background()
				fc, rbTU, ar, cluster, rec := newRollbackEnv(t, targetUpg, true)
				armed := true
				skipProbes := 0
				shouldFail := func() bool {
					if !armed {
						return false
					}
					if skipProbes > 0 {
						skipProbes--
						return false
					}
					armed = false
					return true
				}
				c := interceptor.NewClient(fc, interceptor.Funcs{
					Get: func(ctx context.Context, c client.WithWatch, key client.ObjectKey, obj client.Object, opts ...client.GetOption) error {
						if _, policy := obj.(*admissionv1.ValidatingAdmissionPolicy); policy && key.Name == "jita-accessrequest" &&
							kind == "policy read" && shouldFail() {
							return apierrors.NewTimeoutError("temporary API read timeout", 0)
						}
						return c.Get(ctx, key, obj, opts...)
					},
					SubResourcePatch: func(ctx context.Context, c client.Client, sub string, obj client.Object, patch client.Patch, opts ...client.SubResourcePatchOption) error {
						if _, request := obj.(*v1alpha1.AccessRequest); request && kind == "dry-run conflict" &&
							len((&client.SubResourcePatchOptions{}).ApplyOptions(opts).DryRun) > 0 && shouldFail() {
							return apierrors.NewConflict(v1alpha1.GroupVersion.WithResource("accessrequests").GroupResource(), obj.GetName(), errors.New("competing status write"))
						}
						return c.SubResource(sub).Patch(ctx, obj, patch, opts...)
					},
				})
				p := &talos.Provider{Client: c, APIReader: c, Clock: rec.Clock}
				rec.TalosProvider = p
				arRec := &controller.AccessRequestReconciler{Client: c, APIReader: c, Namespace: "jita", Providers: []provider.Provider{p}, Clock: rec.Clock}
				upgradeKey := client.ObjectKeyFromObject(rbTU)
				requestKey := client.ObjectKeyFromObject(ar)
				if _, err := rec.Reconcile(ctx, ctrl.Request{NamespacedName: upgradeKey}); err == nil || armed {
					t.Fatalf("expected the injected probe error to remain retryable, got %v", err)
				}
				if err := fc.Get(ctx, upgradeKey, rbTU); err != nil || rbTU.Status.Phase.IsTerminal() {
					t.Fatalf("uncertain admission quarantined the target: %s (%v)", rbTU.Status.Phase, err)
				}
				if _, err := rec.Reconcile(ctx, ctrl.Request{NamespacedName: upgradeKey}); err != nil {
					t.Fatal(err)
				}
				confirmFixtureEvidence(t, fc, ar)
				ar.Status.Provider = ""
				if err := fc.Status().Update(ctx, ar); err != nil {
					t.Fatal(err)
				}
				armed = true
				if _, err := arRec.Reconcile(ctx, ctrl.Request{NamespacedName: requestKey}); errors.Is(err, provider.ErrRejected) || armed {
					t.Fatalf("approval validation did not treat the probe error as transient: %v", err)
				}
				if err := fc.Get(ctx, requestKey, ar); err != nil || ar.Status.Phase != v1alpha1.PhasePending {
					t.Fatalf("transient approval validation did not leave the request pending: %s (%v)", ar.Status.Phase, err)
				}
				if _, err := arRec.Reconcile(ctx, ctrl.Request{NamespacedName: requestKey}); err != nil {
					t.Fatal(err)
				}
				armed = true
				skipProbes = 1 // Pass Approved validation; fail the provisioning probe.
				if _, err := arRec.Reconcile(ctx, ctrl.Request{NamespacedName: requestKey}); errors.Is(err, provider.ErrPermanent) || armed {
					t.Fatalf("grant validation did not treat the probe error as transient: %v", err)
				}
				if err := fc.Get(ctx, requestKey, ar); err != nil || ar.Status.Phase != v1alpha1.PhaseApproved {
					t.Fatalf("transient grant validation did not leave the request approved: %s (%v)", ar.Status.Phase, err)
				}
				if _, err := arRec.Reconcile(ctx, ctrl.Request{NamespacedName: requestKey}); err != nil {
					t.Fatal(err)
				}
				armed = true
				if _, err := arRec.Reconcile(ctx, ctrl.Request{NamespacedName: requestKey}); err != nil || !armed {
					t.Fatalf("the granted-state check must not probe: %v", err)
				}
				if err := fc.Get(ctx, requestKey, ar); err != nil || ar.Status.Phase != v1alpha1.PhaseGranted {
					t.Fatalf("expected the grant to remain granted: %s (%v)", ar.Status.Phase, err)
				}
				result, err := rec.Reconcile(ctx, ctrl.Request{NamespacedName: upgradeKey})
				if err != nil || result.RequeueAfter == 0 || armed {
					t.Fatalf("expected a retry for an uncertain dispatch probe: %+v (%v)", result, err)
				}
				if err := fc.Get(ctx, upgradeKey, rbTU); err != nil || rbTU.Status.Phase.IsTerminal() || talos.HasActiveFence(rbTU) || len(cluster.events) != 0 {
					t.Fatalf("transient dispatch probe sent an RPC or left a terminal/fenced target: %+v (%v)", rbTU.Status, err)
				}
			})
		}
	})

	t.Run("evidence gathering succeeds with unhealthy target node and executes Rollback to Succeeded", func(t *testing.T) {
		fc, rbTU, ar, cluster, rec := newRollbackEnv(t, targetUpg, false)
		cluster.rollbackHook = func(ctx context.Context, _ string) error {
			var n corev1.Node
			if err := fc.Get(ctx, types.NamespacedName{Name: "cp-1"}, &n); err != nil {
				return err
			}
			n.Status.Conditions[0].Status = corev1.ConditionTrue
			return fc.Status().Update(ctx, &n)
		}

		// Step 1: Pending AccessRequest -> gathers read-only Rollback evidence using os:reader only.
		if _, err := rec.Reconcile(context.Background(), ctrl.Request{NamespacedName: client.ObjectKeyFromObject(rbTU)}); err != nil {
			t.Fatalf("Reconcile(evidence): %v", err)
		}
		for _, r := range cluster.rolesUsed() {
			if r != talos.RoleReader {
				t.Fatalf("expected only os:reader during evidence gathering, got %v", cluster.rolesUsed())
			}
		}
		var withEv v1alpha1.TalosUpgrade
		if err := fc.Get(context.Background(), client.ObjectKeyFromObject(rbTU), &withEv); err != nil {
			t.Fatal(err)
		}
		if withEv.Status.Rollback == nil {
			t.Fatalf("expected status.rollback populated, got nil (msg=%q)", withEv.Status.Message)
		}
		ev := withEv.Status.Rollback
		if ev.TargetUpgradeUID != targetUpg.UID || ev.CurrentVersion != "v1.11.0" || ev.RollbackVersion != "v1.10.9" ||
			ev.KubeNodeReady != "False" || !strings.Contains(ev.ServiceHealth, "unhealthy") || len(ev.OtherNodes) != 2 {
			t.Fatalf("unexpected gathered rollback evidence: %+v", ev)
		}

		// Step 2: Approve with evidence-bound planDigest and mark Authorized/Granted.
		parsedCfg, err := talos.ParseConfig(ac.Spec.Grants[0])
		if err != nil {
			t.Fatal(err)
		}
		plan, err := talos.ComputeUpgradePlan(&withEv, parsedCfg)
		if err != nil {
			t.Fatalf("ComputeUpgradePlan: %v", err)
		}
		granted := metav1.NewTime(clk)
		expires := metav1.NewTime(clk.Add(30 * time.Minute))
		ar.Status.Phase = v1alpha1.PhaseGranted
		ar.Status.GrantRef = talos.ControllerGrantRef("jita", rbTU.Name, rbTU.UID)
		ar.Status.GrantedAt = &granted
		ar.Status.ExpiresAt = &expires
		confirmFixtureEvidence(t, fc, ar)
		if err := fc.Status().Update(context.Background(), ar); err != nil {
			t.Fatal(err)
		}
		withEv.Status.Phase = v1alpha1.TalosUpgradePhaseAuthorized
		withEv.Status.AccessRequestName = ar.Name
		withEv.Status.AccessRequestUID = ar.UID
		withEv.Status.Grant = "talos-rollback"
		withEv.Status.ApprovedPlanDigest = plan.Digest
		withEv.Status.ApprovedEndpoints = plan.Endpoints
		withEv.Status.ApprovedEtcdEndpoints = plan.EtcdEndpoints
		withEv.Status.AuthorizedAt = &granted
		withEv.Status.ExpiresAt = &expires
		if err := fc.Status().Update(context.Background(), &withEv); err != nil {
			t.Fatal(err)
		}

		// Step 3: Reconcile executes Rollback and verifies post-op proof.
		if _, err := rec.Reconcile(context.Background(), ctrl.Request{NamespacedName: client.ObjectKeyFromObject(rbTU)}); err != nil {
			t.Fatalf("Reconcile(execute): %v", err)
		}
		var done v1alpha1.TalosUpgrade
		if err := fc.Get(context.Background(), client.ObjectKeyFromObject(rbTU), &done); err != nil {
			t.Fatal(err)
		}
		if done.Status.Phase != v1alpha1.TalosUpgradePhaseSucceeded {
			t.Fatalf("expected Rollback Succeeded, got %s (%s)", done.Status.Phase, done.Status.Message)
		}
		if slices.Contains(done.Finalizers, TalosUpgradeFinalizer) {
			t.Fatalf("expected finalizer removed on Succeeded, got %v", done.Finalizers)
		}
		if !slices.Equal(cluster.events, []string{"rollback:10.0.0.1:50000"}) {
			t.Fatalf("expected single rollback RPC event, got %v", cluster.events)
		}
		if len(done.Status.Nodes) != 1 || done.Status.Nodes[0].FromVersion != "v1.11.0" || done.Status.Nodes[0].ToVersion != "v1.10.9" ||
			done.Status.Nodes[0].PreBootID != "boot-1-cp1" || done.Status.Nodes[0].DispatchedAt == nil {
			t.Fatalf("unexpected node status: %+v", done.Status.Nodes)
		}
		if gotBoot := cluster.bootIDs["10.0.0.1:50000"]; gotBoot != "boot-rb-10.0.0.1:50000" {
			t.Fatalf("expected post-rollback boot ID updated, got %q", gotBoot)
		}
		var adminMints []mintRecord
		cluster.mu.Lock()
		for _, m := range cluster.mints {
			if m.role == talos.RoleAdmin {
				adminMints = append(adminMints, m)
			}
		}
		cluster.mu.Unlock()
		if len(adminMints) != 1 || !slices.Equal(adminMints[0].endpoints, []string{"10.0.0.1:50000"}) {
			t.Fatalf("expected exactly one os:admin mint scoped to [10.0.0.1:50000], got %+v", adminMints)
		}
	})

	t.Run("precondition fails when target node does not run upgrade target version", func(t *testing.T) {
		fc, rbTU, _, cluster, rec := newRollbackEnv(t, targetUpg, false)
		cluster.versions["10.0.0.1:50000"] = "v1.10.9"

		if _, err := rec.Reconcile(context.Background(), ctrl.Request{NamespacedName: client.ObjectKeyFromObject(rbTU)}); err != nil {
			t.Fatalf("Reconcile: %v", err)
		}
		var got v1alpha1.TalosUpgrade
		if err := fc.Get(context.Background(), client.ObjectKeyFromObject(rbTU), &got); err != nil {
			t.Fatal(err)
		}
		if got.Status.Rollback != nil {
			t.Fatalf("expected status.rollback to remain nil when version precondition fails, got %+v", got.Status.Rollback)
		}
		// The approver UI keys "Waiting for Rollback preconditions" on this prefix.
		if !strings.Contains(got.Status.Message, "target version v1.11.0") || !strings.HasPrefix(got.Status.Message, "rollback precondition not met: ") {
			t.Fatalf("expected version precondition message, got %q", got.Status.Message)
		}
	})

	t.Run("precondition fails when peer node is unhealthy or etcd lacks quorum without target", func(t *testing.T) {
		fc, rbTU, _, cluster, rec := newRollbackEnv(t, targetUpg, false)
		cluster.serviceErr["10.0.0.2:50000"] = errors.New("apid degraded")

		if _, err := rec.Reconcile(context.Background(), ctrl.Request{NamespacedName: client.ObjectKeyFromObject(rbTU)}); err != nil {
			t.Fatalf("Reconcile(peer unhealthy): %v", err)
		}
		var got v1alpha1.TalosUpgrade
		if err := fc.Get(context.Background(), client.ObjectKeyFromObject(rbTU), &got); err != nil {
			t.Fatal(err)
		}
		if got.Status.Rollback != nil || !strings.Contains(got.Status.Message, "other node cp-2") {
			t.Fatalf("expected peer service precondition failure, got ev=%+v msg=%q", got.Status.Rollback, got.Status.Message)
		}

		delete(cluster.serviceErr, "10.0.0.2:50000")
		cluster.etcdHealthHook = func(_ context.Context, _ []string) (EtcdHealth, error) {
			return EtcdHealth{
				Members:        3,
				HealthyMembers: 1,
				MemberDetails:  []string{"cp-1", "cp-2", "cp-3"},
				EndpointStatus: map[string]string{"10.0.0.2:50000": "healthy", "10.0.0.3:50000": "unhealthy: unreachable"},
				Errors:         []string{"10.0.0.3:50000: unreachable"},
			}, nil
		}
		if _, err := rec.Reconcile(context.Background(), ctrl.Request{NamespacedName: client.ObjectKeyFromObject(rbTU)}); err != nil {
			t.Fatalf("Reconcile(no quorum): %v", err)
		}
		if err := fc.Get(context.Background(), client.ObjectKeyFromObject(rbTU), &got); err != nil {
			t.Fatal(err)
		}
		if got.Status.Rollback != nil || !strings.Contains(got.Status.Message, "other etcd members unhealthy") {
			t.Fatalf("expected unhealthy peer etcd precondition failure, got ev=%+v msg=%q", got.Status.Rollback, got.Status.Message)
		}

		// Even when all configured peers respond healthy, if total voting members
		// exceed what the remaining peers can cover (e.g. 2/5), quorum fails closed.
		cluster.etcdHealthHook = func(_ context.Context, _ []string) (EtcdHealth, error) {
			return EtcdHealth{
				Members:        5,
				HealthyMembers: 2,
				MemberDetails:  []string{"cp-1", "cp-2", "cp-3", "cp-4", "cp-5"},
				EndpointStatus: map[string]string{"10.0.0.2:50000": "healthy", "10.0.0.3:50000": "healthy"},
			}, nil
		}
		if _, err := rec.Reconcile(context.Background(), ctrl.Request{NamespacedName: client.ObjectKeyFromObject(rbTU)}); err != nil {
			t.Fatalf("Reconcile(quorum loss): %v", err)
		}
		if err := fc.Get(context.Background(), client.ObjectKeyFromObject(rbTU), &got); err != nil {
			t.Fatal(err)
		}
		if got.Status.Rollback != nil || !strings.Contains(got.Status.Message, "would lose quorum") {
			t.Fatalf("expected etcd quorum loss precondition failure, got ev=%+v msg=%q", got.Status.Rollback, got.Status.Message)
		}
	})

	t.Run("evidence expires while queued behind an active upgrade", func(t *testing.T) {
		fc, rollback, ar, cluster, rec := newRollbackEnv(t, targetUpg, true)
		ctx := context.Background()
		now := clk
		rec.Clock = func() time.Time { return now }
		key := ctrl.Request{NamespacedName: client.ObjectKeyFromObject(rollback)}
		if _, err := rec.Reconcile(ctx, key); err != nil {
			t.Fatal(err)
		}
		confirmFixtureEvidence(t, fc, ar)
		granted := metav1.NewTime(now)
		expires := metav1.NewTime(now.Add(30 * time.Minute))
		ar.Status.Phase = v1alpha1.PhaseApproved
		if err := fc.Status().Update(ctx, ar); err != nil {
			t.Fatal(err)
		}
		if err := rec.talosProvider().Grant(ctx, provider.GrantContext{Request: ar, Grant: ac.Spec.Grants[0], ExpiresAt: expires.Time}); err != nil {
			t.Fatal(err)
		}
		ar.Status.Phase = v1alpha1.PhaseGranted
		ar.Status.GrantedAt, ar.Status.ExpiresAt = &granted, &expires
		ar.Status.GrantRef = talos.ControllerGrantRef(rollback.Namespace, rollback.Name, rollback.UID)
		if err := fc.Status().Update(ctx, ar); err != nil {
			t.Fatal(err)
		}
		peer := targetUpg.DeepCopy()
		peer.Name, peer.UID = "active-peer-upgrade", "active-peer-uid"
		peerStatus := peer.Status.DeepCopy()
		peerStatus.Phase = v1alpha1.TalosUpgradePhaseRunning
		if err := fc.Create(ctx, peer); err != nil {
			t.Fatal(err)
		}
		peer.Status = *peerStatus
		if err := fc.Status().Update(ctx, peer); err != nil {
			t.Fatal(err)
		}
		if result, err := rec.Reconcile(ctx, key); err != nil || result.RequeueAfter == 0 || len(cluster.events) != 0 {
			t.Fatalf("expected valid rollback to wait behind active peer, got %v, %v, calls=%v", result, err, cluster.events)
		}
		now = ar.Status.Plan.ValidUntil.Time
		if err := fc.Delete(ctx, peer); err != nil {
			t.Fatal(err)
		}
		if _, err := rec.Reconcile(ctx, key); err != nil {
			t.Fatal(err)
		}
		if err := fc.Get(ctx, key.NamespacedName, rollback); err != nil {
			t.Fatal(err)
		}
		if rollback.Status.Phase != v1alpha1.TalosUpgradePhaseCancelled ||
			!strings.Contains(rollback.Status.Message, "evidence expired") || len(cluster.events) != 0 ||
			slices.Contains(rollback.Finalizers, TalosUpgradeFinalizer) || slices.Contains(cluster.rolesUsed(), talos.RoleAdmin) {
			t.Fatalf("expired rollback did not stop cleanly: %+v, calls=%v", rollback.Status, cluster.events)
		}
	})

	t.Run("dispatched Rollback does not replay RPC on restart and retains fence until ClearFence", func(t *testing.T) {
		fc, rbTU, ar, cluster, rec := newRollbackEnv(t, targetUpg, true)
		if _, err := rec.Reconcile(context.Background(), ctrl.Request{NamespacedName: client.ObjectKeyFromObject(rbTU)}); err != nil {
			t.Fatal(err)
		}
		var withEv v1alpha1.TalosUpgrade
		if err := fc.Get(context.Background(), client.ObjectKeyFromObject(rbTU), &withEv); err != nil {
			t.Fatal(err)
		}
		parsedCfg, err := talos.ParseConfig(ac.Spec.Grants[0])
		if err != nil {
			t.Fatal(err)
		}
		plan, err := talos.ComputeUpgradePlan(&withEv, parsedCfg)
		if err != nil {
			t.Fatal(err)
		}
		granted := metav1.NewTime(clk)
		expires := metav1.NewTime(clk.Add(30 * time.Minute))
		ar.Status.Phase = v1alpha1.PhaseGranted
		ar.Status.GrantRef = talos.ControllerGrantRef("jita", rbTU.Name, rbTU.UID)
		ar.Status.GrantedAt = &granted
		ar.Status.ExpiresAt = &expires
		confirmFixtureEvidence(t, fc, ar)
		if err := fc.Status().Update(context.Background(), ar); err != nil {
			t.Fatal(err)
		}

		withEv.Finalizers = []string{TalosUpgradeFinalizer}
		if err := fc.Update(context.Background(), &withEv); err != nil {
			t.Fatal(err)
		}
		disp := metav1.NewTime(clk.Add(-30 * time.Second))
		withEv.Status.Phase = v1alpha1.TalosUpgradePhaseRunning
		withEv.Status.AccessRequestName = ar.Name
		withEv.Status.AccessRequestUID = ar.UID
		withEv.Status.Grant = "talos-rollback"
		withEv.Status.ApprovedPlanDigest = plan.Digest
		withEv.Status.ApprovedEndpoints = plan.Endpoints
		withEv.Status.ApprovedEtcdEndpoints = plan.EtcdEndpoints
		withEv.Status.AuthorizedAt = &granted
		withEv.Status.ExpiresAt = &expires
		withEv.Status.CurrentNode = "cp-1"
		withEv.Status.Nodes = []v1alpha1.TalosUpgradeNodeStatus{{
			Name:         "cp-1",
			Endpoint:     "10.0.0.1:50000",
			Phase:        v1alpha1.TalosNodePhaseRollingBack,
			FromVersion:  "v1.11.0",
			ToVersion:    "v1.10.9",
			PreBootID:    "boot-1-cp1",
			NodeIdentity: "node-10.0.0.1",
			HardwareUUID: "uuid-10.0.0.1",
			DispatchedAt: &disp,
		}}
		if err := fc.Status().Update(context.Background(), &withEv); err != nil {
			t.Fatal(err)
		}
		// Match the durable boot lineage write performed immediately before
		// persisting the Rollback dispatch fence.
		var lineageCM corev1.ConfigMap
		if err := fc.Get(context.Background(), talos.BootLineageKey(), &lineageCM); err != nil {
			t.Fatal(err)
		}
		if err := talos.SetBootLineageEntry(&lineageCM, talos.BootLineageEntry{
			HardwareUUID:    "uuid-10.0.0.1",
			NodeIdentity:    "node-10.0.0.1",
			TalosUpgradeUID: withEv.UID,
			Operation:       v1alpha1.TalosOperationRollback,
			DispatchedAt:    disp.Time,
		}); err != nil {
			t.Fatal(err)
		}
		if err := fc.Update(context.Background(), &lineageCM); err != nil {
			t.Fatal(err)
		}

		if _, err := rec.Reconcile(context.Background(), ctrl.Request{NamespacedName: client.ObjectKeyFromObject(rbTU)}); err != nil {
			t.Fatalf("Reconcile(resume dispatched Rollback): %v", err)
		}
		if len(cluster.events) != 0 {
			t.Fatalf("expected ZERO replayed Rollback RPCs on restart, got %v", cluster.events)
		}
		var failed v1alpha1.TalosUpgrade
		if err := fc.Get(context.Background(), client.ObjectKeyFromObject(rbTU), &failed); err != nil {
			t.Fatal(err)
		}
		if failed.Status.Phase != v1alpha1.TalosUpgradePhaseFailed {
			t.Fatalf("expected Failed after interrupted RollingBack, got %s (%s)", failed.Status.Phase, failed.Status.Message)
		}
		if !slices.Contains(failed.Finalizers, TalosUpgradeFinalizer) {
			t.Fatalf("expected fence finalizer retained on failed Rollback, got %v", failed.Finalizers)
		}
		if !talos.HasActiveFence(&failed) || !talos.IsFenceTargetEligible(&failed) {
			t.Fatalf("expected failed Rollback to hold an active fence eligible for ClearFence")
		}
	})

	t.Run("Failed UpgradeOS with active fence blocks Rollback until fenceCleared", func(t *testing.T) {
		failedTarget := targetUpg.DeepCopy()
		failedTarget.Name = "upg-os-failed"
		failedTarget.UID = "tu-uid-upg-failed"
		failedTarget.Status.Phase = v1alpha1.TalosUpgradePhaseFailed
		failedTarget.Status.Nodes[0].Phase = v1alpha1.TalosNodePhaseFailed

		fc, rbTU, ar, cluster, rec := newRollbackEnv(t, failedTarget, false)
		if _, err := rec.Reconcile(context.Background(), ctrl.Request{NamespacedName: client.ObjectKeyFromObject(rbTU)}); err != nil {
			t.Fatal(err)
		}
		var withEv v1alpha1.TalosUpgrade
		if err := fc.Get(context.Background(), client.ObjectKeyFromObject(rbTU), &withEv); err != nil {
			t.Fatal(err)
		}
		parsedCfg, err := talos.ParseConfig(ac.Spec.Grants[0])
		if err != nil {
			t.Fatal(err)
		}
		plan, err := talos.ComputeUpgradePlan(&withEv, parsedCfg)
		if err != nil {
			t.Fatal(err)
		}
		granted := metav1.NewTime(clk)
		expires := metav1.NewTime(clk.Add(30 * time.Minute))
		ar.Status.Phase = v1alpha1.PhaseGranted
		ar.Status.GrantRef = talos.ControllerGrantRef("jita", rbTU.Name, rbTU.UID)
		ar.Status.GrantedAt = &granted
		ar.Status.ExpiresAt = &expires
		confirmFixtureEvidence(t, fc, ar)
		if err := fc.Status().Update(context.Background(), ar); err != nil {
			t.Fatal(err)
		}
		withEv.Status.Phase = v1alpha1.TalosUpgradePhaseAuthorized
		withEv.Status.AccessRequestName = ar.Name
		withEv.Status.AccessRequestUID = ar.UID
		withEv.Status.Grant = "talos-rollback"
		withEv.Status.ApprovedPlanDigest = plan.Digest
		withEv.Status.ApprovedEndpoints = plan.Endpoints
		withEv.Status.ApprovedEtcdEndpoints = plan.EtcdEndpoints
		withEv.Status.AuthorizedAt = &granted
		withEv.Status.ExpiresAt = &expires
		if err := fc.Status().Update(context.Background(), &withEv); err != nil {
			t.Fatal(err)
		}

		res, err := rec.Reconcile(context.Background(), ctrl.Request{NamespacedName: client.ObjectKeyFromObject(rbTU)})
		if err != nil {
			t.Fatalf("Reconcile(blocked by fence): %v", err)
		}
		if res.RequeueAfter == 0 {
			t.Fatalf("expected requeue while target UpgradeOS fence is active")
		}
		var blocked v1alpha1.TalosUpgrade
		if err := fc.Get(context.Background(), client.ObjectKeyFromObject(rbTU), &blocked); err != nil {
			t.Fatal(err)
		}
		if blocked.Status.Phase != v1alpha1.TalosUpgradePhaseAuthorized {
			t.Fatalf("expected Authorized waiting on fence, got %s (%s)", blocked.Status.Phase, blocked.Status.Message)
		}
		if len(cluster.events) != 0 {
			t.Fatalf("expected zero mutating RPCs while target UpgradeOS fence is active, got %v", cluster.events)
		}
		if slices.Contains(cluster.rolesUsed(), talos.RoleAdmin) {
			t.Fatalf("expected zero os:admin mints while blocked by fence, got %v", cluster.rolesUsed())
		}

		// Once ClearFence clears the Failed UpgradeOS fence, Rollback proceeds and succeeds.
		var ft v1alpha1.TalosUpgrade
		if err := fc.Get(context.Background(), client.ObjectKeyFromObject(failedTarget), &ft); err != nil {
			t.Fatal(err)
		}
		ft.Status.FenceCleared = &v1alpha1.TalosFenceClearedStatus{
			ClearedBy:         "cf-1",
			ClearedByUID:      "cf-uid-1",
			AccessRequestName: "ar-cf-1",
			AccessRequestUID:  "ar-cf-uid-1",
			ClearedAt:         granted,
		}
		if err := fc.Status().Update(context.Background(), &ft); err != nil {
			t.Fatal(err)
		}
		cluster.rollbackHook = func(ctx context.Context, _ string) error {
			var n corev1.Node
			if err := fc.Get(ctx, types.NamespacedName{Name: "cp-1"}, &n); err != nil {
				return err
			}
			n.Status.Conditions[0].Status = corev1.ConditionTrue
			return fc.Status().Update(ctx, &n)
		}
		if _, err := rec.Reconcile(context.Background(), ctrl.Request{NamespacedName: client.ObjectKeyFromObject(rbTU)}); err != nil {
			t.Fatalf("Reconcile(after fence cleared): %v", err)
		}
		var unblocked v1alpha1.TalosUpgrade
		if err := fc.Get(context.Background(), client.ObjectKeyFromObject(rbTU), &unblocked); err != nil {
			t.Fatal(err)
		}
		if unblocked.Status.Phase != v1alpha1.TalosUpgradePhaseSucceeded {
			t.Fatalf("expected Rollback Succeeded after fence cleared, got %s (%s)", unblocked.Status.Phase, unblocked.Status.Message)
		}
	})

	t.Run("boot lineage blocks missing entry, deleted superseding UpgradeOS, and second rollback at evidence time", func(t *testing.T) {
		later1 := metav1.NewTime(clk.Add(-5 * time.Minute))

		cases := []struct {
			name    string
			mutate  func(t *testing.T, fc client.Client)
			wantMsg string
		}{
			{
				name: "missing boot lineage ConfigMap refuses fail-closed",
				mutate: func(t *testing.T, fc client.Client) {
					var cm corev1.ConfigMap
					if err := fc.Get(context.Background(), talos.BootLineageKey(), &cm); err != nil {
						t.Fatal(err)
					}
					if err := fc.Delete(context.Background(), &cm); err != nil {
						t.Fatal(err)
					}
				},
				wantMsg: "not found",
			},
			{
				name: "missing hardware UUID entry refuses fail-closed",
				mutate: func(t *testing.T, fc client.Client) {
					var cm corev1.ConfigMap
					if err := fc.Get(context.Background(), talos.BootLineageKey(), &cm); err != nil {
						t.Fatal(err)
					}
					cm.Data = map[string]string{}
					if err := talos.SetBootLineageEntry(&cm, talos.BootLineageEntry{
						HardwareUUID:    "uuid-10.0.0.2",
						NodeIdentity:    "node-10.0.0.2",
						TalosUpgradeUID: "tu-uid-other-node",
						Operation:       v1alpha1.TalosOperationUpgradeOS,
						DispatchedAt:    later1.Time,
					}); err != nil {
						t.Fatal(err)
					}
					if err := fc.Update(context.Background(), &cm); err != nil {
						t.Fatal(err)
					}
				},
				wantMsg: "no boot lineage entry",
			},
			{
				name: "deleted superseding UpgradeOS still blocks rollback",
				mutate: func(t *testing.T, fc client.Client) {
					var cm corev1.ConfigMap
					if err := fc.Get(context.Background(), talos.BootLineageKey(), &cm); err != nil {
						t.Fatal(err)
					}
					if err := talos.SetBootLineageEntry(&cm, talos.BootLineageEntry{
						HardwareUUID:    "uuid-10.0.0.1",
						NodeIdentity:    "node-10.0.0.1",
						TalosUpgradeUID: "tu-uid-upg-c-deleted",
						Operation:       v1alpha1.TalosOperationUpgradeOS,
						DispatchedAt:    later1.Time,
					}); err != nil {
						t.Fatal(err)
					}
					if err := fc.Update(context.Background(), &cm); err != nil {
						t.Fatal(err)
					}
				},
				wantMsg: "tu-uid-upg-c-deleted",
			},
			{
				name: "second rollback refused after first rollback replaced lineage (even if deleted)",
				mutate: func(t *testing.T, fc client.Client) {
					var cm corev1.ConfigMap
					if err := fc.Get(context.Background(), talos.BootLineageKey(), &cm); err != nil {
						t.Fatal(err)
					}
					if err := talos.SetBootLineageEntry(&cm, talos.BootLineageEntry{
						HardwareUUID:    "uuid-10.0.0.1",
						NodeIdentity:    "node-10.0.0.1",
						TalosUpgradeUID: "tu-uid-rb-first-deleted",
						Operation:       v1alpha1.TalosOperationRollback,
						DispatchedAt:    later1.Time,
					}); err != nil {
						t.Fatal(err)
					}
					if err := fc.Update(context.Background(), &cm); err != nil {
						t.Fatal(err)
					}
				},
				wantMsg: "Rollback UID",
			},
		}

		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				fc, rbTU, _, cluster, rec := newRollbackEnv(t, targetUpg, true)
				tc.mutate(t, fc)
				res, err := rec.Reconcile(context.Background(), ctrl.Request{NamespacedName: client.ObjectKeyFromObject(rbTU)})
				if err != nil {
					t.Fatalf("Reconcile: %v", err)
				}
				if res.RequeueAfter != 0 {
					t.Fatalf("expected no busy requeue on lineage violation, got %+v", res)
				}
				var got v1alpha1.TalosUpgrade
				if err := fc.Get(context.Background(), client.ObjectKeyFromObject(rbTU), &got); err != nil {
					t.Fatal(err)
				}
				if got.Status.Rollback != nil {
					t.Fatalf("expected status.rollback nil on lineage violation, got %+v", got.Status.Rollback)
				}
				if got.Status.Message != "rollback precondition not met: check Rollback boot lineage: details withheld" {
					t.Fatalf("expected redacted lineage precondition message, got %q", got.Status.Message)
				}
				if tc.wantMsg != "" && strings.Contains(got.Status.Message, tc.wantMsg) {
					t.Fatalf("status message leaked raw lineage detail %q: %q", tc.wantMsg, got.Status.Message)
				}
				if len(cluster.events) != 0 {
					t.Fatalf("expected zero mutating RPCs, got %v", cluster.events)
				}
			})
		}
	})

	t.Run("lineage re-checked immediately before writing dispatch fence", func(t *testing.T) {
		fc, rbTU, ar, cluster, rec := newRollbackEnv(t, targetUpg, true)
		if _, err := rec.Reconcile(context.Background(), ctrl.Request{NamespacedName: client.ObjectKeyFromObject(rbTU)}); err != nil {
			t.Fatalf("Reconcile(evidence): %v", err)
		}
		var withEv v1alpha1.TalosUpgrade
		if err := fc.Get(context.Background(), client.ObjectKeyFromObject(rbTU), &withEv); err != nil {
			t.Fatal(err)
		}
		parsedCfg, err := talos.ParseConfig(ac.Spec.Grants[0])
		if err != nil {
			t.Fatal(err)
		}
		plan, err := talos.ComputeUpgradePlan(&withEv, parsedCfg)
		if err != nil {
			t.Fatal(err)
		}
		granted := metav1.NewTime(clk)
		expires := metav1.NewTime(clk.Add(30 * time.Minute))
		ar.Status.Phase = v1alpha1.PhaseGranted
		ar.Status.GrantRef = talos.ControllerGrantRef("jita", rbTU.Name, rbTU.UID)
		ar.Status.GrantedAt = &granted
		ar.Status.ExpiresAt = &expires
		confirmFixtureEvidence(t, fc, ar)
		if err := fc.Status().Update(context.Background(), ar); err != nil {
			t.Fatal(err)
		}
		withEv.Status.Phase = v1alpha1.TalosUpgradePhaseAuthorized
		withEv.Status.AccessRequestName = ar.Name
		withEv.Status.AccessRequestUID = ar.UID
		withEv.Status.Grant = "talos-rollback"
		withEv.Status.ApprovedPlanDigest = plan.Digest
		withEv.Status.ApprovedEndpoints = plan.Endpoints
		withEv.Status.ApprovedEtcdEndpoints = plan.EtcdEndpoints
		withEv.Status.AuthorizedAt = &granted
		withEv.Status.ExpiresAt = &expires
		if err := fc.Status().Update(context.Background(), &withEv); err != nil {
			t.Fatal(err)
		}

		// Replace the node's boot lineage entry (simulating a superseding
		// dispatch whose TalosUpgrade object is already deleted) right after
		// pre-flight bootProof read and before the pre-fence write.
		laterDisp := metav1.NewTime(clk.Add(-1 * time.Minute))
		injected := false
		cluster.bootProofHook = func(ctx context.Context, ep string) (NodeBootProof, error) {
			if !injected {
				injected = true
				var cm corev1.ConfigMap
				if err := fc.Get(ctx, talos.BootLineageKey(), &cm); err != nil {
					return NodeBootProof{}, err
				}
				if err := talos.SetBootLineageEntry(&cm, talos.BootLineageEntry{
					HardwareUUID:    "uuid-10.0.0.1",
					NodeIdentity:    "node-10.0.0.1",
					TalosUpgradeUID: "tu-uid-upg-race-deleted",
					Operation:       v1alpha1.TalosOperationUpgradeOS,
					DispatchedAt:    laterDisp.Time,
				}); err != nil {
					return NodeBootProof{}, err
				}
				if err := fc.Update(ctx, &cm); err != nil {
					return NodeBootProof{}, err
				}
			}
			return NodeBootProof{BootID: "boot-1-cp1", Identity: "node-10.0.0.1", HardwareUUID: "uuid-10.0.0.1"}, nil
		}

		if _, err := rec.Reconcile(context.Background(), ctrl.Request{NamespacedName: client.ObjectKeyFromObject(rbTU)}); err != nil {
			t.Fatalf("Reconcile(race): %v", err)
		}
		var got v1alpha1.TalosUpgrade
		if err := fc.Get(context.Background(), client.ObjectKeyFromObject(rbTU), &got); err != nil {
			t.Fatal(err)
		}
		if got.Status.Phase != v1alpha1.TalosUpgradePhaseFailed && got.Status.Phase != v1alpha1.TalosUpgradePhaseCancelled {
			t.Fatalf("expected Failed or Cancelled when boot lineage changed before fence, got %s (%s)", got.Status.Phase, got.Status.Message)
		}
		if len(got.Status.Nodes) > 0 && got.Status.Nodes[0].DispatchedAt != nil {
			t.Fatalf("expected no dispatch fence written, got DispatchedAt=%v", got.Status.Nodes[0].DispatchedAt)
		}
		if len(cluster.events) != 0 {
			t.Fatalf("expected zero Rollback RPCs when lineage broke before fence, got %v", cluster.events)
		}
	})

	t.Run("quorum precheck excludes target by node name for differently-spelled endpoints and honors requireFullQuorum", func(t *testing.T) {
		// Differently-spelled target endpoint: endpoints.cp-1 is hostname cp-1.lan:50000,
		// while etcdEndpoints.cp-1 is IP 10.0.0.11:50000. cp-3 is absent and down.
		otherNodes, otherEtcd, targetIsEtcd, targetEtcdEP := rollbackPeerAndEtcdTargets(
			"cp-1",
			"cp-1.lan:50000",
			map[string]string{"cp-1": "cp-1.lan:50000", "cp-2": "10.0.0.12:50000"},
			map[string]string{"cp-1": "10.0.0.11:50000", "cp-2": "10.0.0.12:50000"},
		)
		if !targetIsEtcd || targetEtcdEP != "10.0.0.11:50000" {
			t.Fatalf("expected targetIsEtcd=true targetEtcdEP=10.0.0.11:50000, got %v %q", targetIsEtcd, targetEtcdEP)
		}
		if !slices.Equal(otherEtcd, []string{"10.0.0.12:50000"}) {
			t.Fatalf("expected target 10.0.0.11:50000 excluded by node name, got otherEtcd=%v", otherEtcd)
		}
		if len(otherNodes) != 1 || otherNodes["cp-2"] != "10.0.0.12:50000" {
			t.Fatalf("expected only cp-2 in otherNodes, got %v", otherNodes)
		}
		// With only cp-2 probed (1 healthy out of 3 voting members), quorum fails.
		if err := validateOtherEtcdQuorum("cp-1", "cp-1", targetIsEtcd, otherEtcd, EtcdHealth{
			Members:        3,
			HealthyMembers: 1,
			EndpointStatus: map[string]string{"10.0.0.12:50000": "healthy"},
		}, true); err == nil {
			t.Fatal("expected quorum check to fail when only 1/3 non-target voter is healthy")
		}

		// Non-canonical IPv6 form ([fd00::0011]:50000 vs [fd00::11]:50000) is also excluded.
		_, otherEtcdV6, isEtcdV6, _ := rollbackPeerAndEtcdTargets(
			"cp-1",
			"[fd00::0011]:50000",
			map[string]string{"cp-1": "[fd00::0011]:50000", "cp-2": "[fd00::12]:50000"},
			map[string]string{"etcd-alias": "[fd00::11]:50000", "cp-2": "[fd00::12]:50000"},
		)
		if !isEtcdV6 || !slices.Equal(otherEtcdV6, []string{"[fd00::12]:50000"}) {
			t.Fatalf("expected canonical IPv6 target excluded, got isEtcd=%v otherEtcd=%v", isEtcdV6, otherEtcdV6)
		}

		// Reported target hostname in HealthyHostnames fails closed even if aliased.
		if err := validateOtherEtcdQuorum("cp-1", "cp-1", true, []string{"10.0.0.11:50000", "10.0.0.12:50000"}, EtcdHealth{
			Members:          3,
			HealthyMembers:   2,
			HealthyHostnames: map[string]struct{}{"cp-1": {}, "cp-2": {}},
			EndpointStatus:   map[string]string{"10.0.0.11:50000": "healthy", "10.0.0.12:50000": "healthy"},
		}, true); err == nil || !strings.Contains(err.Error(), "included target node") {
			t.Fatalf("expected target hostname in HealthyHostnames rejected, got %v", err)
		}

		// requireFullQuorum=true rejects degraded 5-node cluster (3/4 peers healthy, 5 total);
		// requireFullQuorum=false allows it because 3 > 5/2 preserves majority without target.
		fiveNodeDegraded := EtcdHealth{
			Members:        5,
			HealthyMembers: 3,
			EndpointStatus: map[string]string{
				"10.0.0.2:50000": "healthy",
				"10.0.0.3:50000": "healthy",
				"10.0.0.4:50000": "healthy",
			},
		}
		peers3 := []string{"10.0.0.2:50000", "10.0.0.3:50000", "10.0.0.4:50000"}
		if err := validateOtherEtcdQuorum("cp-1", "cp-1", true, peers3, fiveNodeDegraded, true); err == nil || !strings.Contains(err.Error(), "degraded") {
			t.Fatalf("expected requireFullQuorum=true to reject 3/4 healthy peers in 5-node cluster, got %v", err)
		}
		if err := validateOtherEtcdQuorum("cp-1", "cp-1", true, peers3, fiveNodeDegraded, false); err != nil {
			t.Fatalf("expected requireFullQuorum=false to allow 3/5 healthy peers without target, got %v", err)
		}

		// Worker rollback (targetIsEtcdMember=false) requires all 3/3 voters when requireFullQuorum=true,
		// and allows 2/3 when requireFullQuorum=false.
		workerDegraded := EtcdHealth{
			Members:        3,
			HealthyMembers: 2,
			EndpointStatus: map[string]string{"10.0.0.1:50000": "healthy", "10.0.0.2:50000": "healthy"},
		}
		if err := validateOtherEtcdQuorum("wk-1", "wk-1", false, []string{"10.0.0.1:50000", "10.0.0.2:50000"}, workerDegraded, true); err == nil || !strings.Contains(err.Error(), "degraded") {
			t.Fatalf("expected requireFullQuorum=true on worker rollback to require 3/3 voters, got %v", err)
		}
		if err := validateOtherEtcdQuorum("wk-1", "wk-1", false, []string{"10.0.0.1:50000", "10.0.0.2:50000"}, workerDegraded, false); err != nil {
			t.Fatalf("expected requireFullQuorum=false on worker rollback to allow 2/3 voters, got %v", err)
		}

		// End-to-end reconciler check with differently-spelled endpoints: cp-1 is
		// cp-1.lan:50000 in endpoints and 10.0.0.11:50000 in etcdEndpoints; cp-3 is
		// missing from config and down -> reconciler probes only cp-2 and fails.
		diffCfgRaw, err := json.Marshal(map[string]any{
			"mode":          "controller",
			"operation":     "Rollback",
			"endpoints":     map[string]string{"cp-1": "cp-1.lan:50000", "cp-2": "10.0.0.12:50000"},
			"etcdEndpoints": map[string]string{"cp-1": "10.0.0.11:50000", "cp-2": "10.0.0.12:50000"},
		})
		if err != nil {
			t.Fatal(err)
		}
		diffTarget := targetUpg.DeepCopy()
		diffTarget.Status.Nodes[0].Endpoint = "cp-1.lan:50000"
		diffTarget.Status.Nodes[0].NodeIdentity = "node-cp-1.lan"
		diffTarget.Status.Nodes[0].HardwareUUID = "uuid-cp-1.lan"
		fc, rbTU, _, cluster, rec := newRollbackEnv(t, diffTarget, false)
		var curAC v1alpha1.AccessCatalog
		if err := fc.Get(context.Background(), types.NamespacedName{Name: v1alpha1.DefaultAccessCatalogName}, &curAC); err != nil {
			t.Fatal(err)
		}
		curAC.Spec.Grants[0].Config = &apiextensionsv1.JSON{Raw: diffCfgRaw}
		if err := fc.Update(context.Background(), &curAC); err != nil {
			t.Fatal(err)
		}
		cluster.versions["cp-1.lan:50000"] = "v1.11.0"
		cluster.versions["10.0.0.12:50000"] = "v1.10.9"
		var probedEtcd []string
		cluster.etcdHealthHook = func(_ context.Context, eps []string) (EtcdHealth, error) {
			probedEtcd = slices.Clone(eps)
			return EtcdHealth{
				Members:        3,
				HealthyMembers: len(eps),
				EndpointStatus: map[string]string{"10.0.0.12:50000": "healthy"},
			}, nil
		}
		if _, err := rec.Reconcile(context.Background(), ctrl.Request{NamespacedName: client.ObjectKeyFromObject(rbTU)}); err != nil {
			t.Fatalf("Reconcile(differently-spelled): %v", err)
		}
		if !slices.Equal(probedEtcd, []string{"10.0.0.12:50000"}) {
			t.Fatalf("expected only cp-2 probed in EtcdHealth (never cp-1's 10.0.0.11:50000), got %v", probedEtcd)
		}
		var got v1alpha1.TalosUpgrade
		if err := fc.Get(context.Background(), client.ObjectKeyFromObject(rbTU), &got); err != nil {
			t.Fatal(err)
		}
		if got.Status.Rollback != nil || !strings.Contains(got.Status.Message, "would lose quorum") {
			t.Fatalf("expected quorum failure with only 1/3 non-target voter healthy, got ev=%+v msg=%q", got.Status.Rollback, got.Status.Message)
		}
	})

	t.Run("node identity mismatch rejected at evidence time and at dispatch time", func(t *testing.T) {
		// Evidence time: endpoint 10.0.0.1:50000 now belongs to wk-1, while target
		// UpgradeOS recorded node-10.0.0.1 -> refused before writing evidence.
		fc, rbTU, _, cluster, rec := newRollbackEnv(t, targetUpg, true)
		cluster.identities = map[string]string{"10.0.0.1:50000": "wk-1"}
		if _, err := rec.Reconcile(context.Background(), ctrl.Request{NamespacedName: client.ObjectKeyFromObject(rbTU)}); err != nil {
			t.Fatalf("Reconcile(evidence mismatch): %v", err)
		}
		var got v1alpha1.TalosUpgrade
		if err := fc.Get(context.Background(), client.ObjectKeyFromObject(rbTU), &got); err != nil {
			t.Fatal(err)
		}
		if got.Status.Rollback != nil {
			t.Fatalf("expected status.rollback nil on nodeIdentity mismatch, got %+v", got.Status.Rollback)
		}
		if !strings.Contains(got.Status.Message, "identifies as \"wk-1\"") {
			t.Fatalf("expected nodeIdentity mismatch message, got %q", got.Status.Message)
		}

		// Dispatch time: evidence matched node-10.0.0.1, then endpoint remaps to
		// wk-1 before dispatch -> refused without fence or RPC.
		fc2, rbTU2, ar2, cluster2, rec2 := newRollbackEnv(t, targetUpg, true)
		if _, err := rec2.Reconcile(context.Background(), ctrl.Request{NamespacedName: client.ObjectKeyFromObject(rbTU2)}); err != nil {
			t.Fatalf("Reconcile(evidence ok): %v", err)
		}
		var withEv v1alpha1.TalosUpgrade
		if err := fc2.Get(context.Background(), client.ObjectKeyFromObject(rbTU2), &withEv); err != nil {
			t.Fatal(err)
		}
		parsedCfg, err := talos.ParseConfig(ac.Spec.Grants[0])
		if err != nil {
			t.Fatal(err)
		}
		plan, err := talos.ComputeUpgradePlan(&withEv, parsedCfg)
		if err != nil {
			t.Fatal(err)
		}
		granted := metav1.NewTime(clk)
		expires := metav1.NewTime(clk.Add(30 * time.Minute))
		ar2.Status.Phase = v1alpha1.PhaseGranted
		ar2.Status.GrantRef = talos.ControllerGrantRef("jita", rbTU2.Name, rbTU2.UID)
		ar2.Status.GrantedAt = &granted
		ar2.Status.ExpiresAt = &expires
		confirmFixtureEvidence(t, fc2, ar2)
		if err := fc2.Status().Update(context.Background(), ar2); err != nil {
			t.Fatal(err)
		}
		withEv.Status.Phase = v1alpha1.TalosUpgradePhaseAuthorized
		withEv.Status.AccessRequestName = ar2.Name
		withEv.Status.AccessRequestUID = ar2.UID
		withEv.Status.Grant = "talos-rollback"
		withEv.Status.ApprovedPlanDigest = plan.Digest
		withEv.Status.ApprovedEndpoints = plan.Endpoints
		withEv.Status.ApprovedEtcdEndpoints = plan.EtcdEndpoints
		withEv.Status.AuthorizedAt = &granted
		withEv.Status.ExpiresAt = &expires
		if err := fc2.Status().Update(context.Background(), &withEv); err != nil {
			t.Fatal(err)
		}

		cluster2.identities = map[string]string{"10.0.0.1:50000": "wk-1"}
		if _, err := rec2.Reconcile(context.Background(), ctrl.Request{NamespacedName: client.ObjectKeyFromObject(rbTU2)}); err != nil {
			t.Fatalf("Reconcile(dispatch identity mismatch): %v", err)
		}
		var failed v1alpha1.TalosUpgrade
		if err := fc2.Get(context.Background(), client.ObjectKeyFromObject(rbTU2), &failed); err != nil {
			t.Fatal(err)
		}
		if failed.Status.Phase != v1alpha1.TalosUpgradePhaseFailed {
			t.Fatalf("expected Failed on dispatch identity mismatch, got %s (%s)", failed.Status.Phase, failed.Status.Message)
		}
		if !strings.Contains(failed.Status.Message, "identifies as \"wk-1\"") {
			t.Fatalf("expected identity mismatch failure message, got %q", failed.Status.Message)
		}
		if len(failed.Status.Nodes) > 0 && failed.Status.Nodes[0].DispatchedAt != nil {
			t.Fatalf("expected no dispatch fence written on identity mismatch, got %v", failed.Status.Nodes[0].DispatchedAt)
		}
		if len(cluster2.events) != 0 {
			t.Fatalf("expected zero Rollback RPCs on identity mismatch, got %v", cluster2.events)
		}
	})
}

type statusHookClient struct {
	client.Client
	onStatusUpdate func(ctx context.Context, obj client.Object)
}

func (c *statusHookClient) Status() client.SubResourceWriter {
	return &statusHookWriter{SubResourceWriter: c.Client.Status(), onUpdate: c.onStatusUpdate}
}

type statusHookWriter struct {
	client.SubResourceWriter
	onUpdate func(ctx context.Context, obj client.Object)
}

func (w *statusHookWriter) Update(ctx context.Context, obj client.Object, opts ...client.SubResourceUpdateOption) error {
	if w.onUpdate != nil {
		w.onUpdate(ctx, obj)
	}
	return w.SubResourceWriter.Update(ctx, obj, opts...)
}

type failingBootLineageClient struct {
	client.Client
	failWrites bool
}

func (c *failingBootLineageClient) Create(ctx context.Context, obj client.Object, opts ...client.CreateOption) error {
	if c.failWrites {
		if cm, ok := obj.(*corev1.ConfigMap); ok && cm.Namespace == talos.DefaultBootLineageNamespace && cm.Name == talos.DefaultBootLineageConfigMapName {
			return errors.New("simulated boot lineage create failure")
		}
	}
	return c.Client.Create(ctx, obj, opts...)
}

func (c *failingBootLineageClient) Update(ctx context.Context, obj client.Object, opts ...client.UpdateOption) error {
	if c.failWrites {
		if cm, ok := obj.(*corev1.ConfigMap); ok && cm.Namespace == talos.DefaultBootLineageNamespace && cm.Name == talos.DefaultBootLineageConfigMapName {
			return errors.New("simulated boot lineage update failure")
		}
	}
	return c.Client.Update(ctx, obj, opts...)
}

func TestRollbackBootLineageAndK8sNodeExemption(t *testing.T) {
	ctx := context.Background()
	clk := time.Date(2026, 12, 16, 12, 0, 0, 0, time.UTC)

	authorize := func(
		t *testing.T,
		fc client.Client,
		ac *v1alpha1.AccessCatalog,
		grantName string,
		tu *v1alpha1.TalosUpgrade,
		ar *v1alpha1.AccessRequest,
	) {
		t.Helper()
		var grant v1alpha1.CatalogGrant
		found := false
		for _, g := range ac.Spec.Grants {
			if g.Name == grantName {
				grant = g
				found = true
				break
			}
		}
		if !found {
			t.Fatalf("grant %q not found in catalog", grantName)
		}
		parsedCfg, err := talos.ParseConfig(grant)
		if err != nil {
			t.Fatal(err)
		}
		var liveTU v1alpha1.TalosUpgrade
		if err := fc.Get(ctx, client.ObjectKeyFromObject(tu), &liveTU); err != nil {
			t.Fatal(err)
		}
		plan, err := talos.ComputeUpgradePlan(&liveTU, parsedCfg)
		if err != nil {
			t.Fatalf("ComputeUpgradePlan(%s): %v", tu.Name, err)
		}
		granted := metav1.NewTime(clk)
		expires := metav1.NewTime(clk.Add(30 * time.Minute))
		var liveAR v1alpha1.AccessRequest
		if err := fc.Get(ctx, client.ObjectKeyFromObject(ar), &liveAR); err != nil {
			t.Fatal(err)
		}
		liveAR.Status.Phase = v1alpha1.PhaseGranted
		liveAR.Status.Provider = talos.ProviderName
		liveAR.Status.GrantRef = talos.ControllerGrantRef(tu.Namespace, tu.Name, tu.UID)
		liveAR.Status.GrantedAt = &granted
		liveAR.Status.ExpiresAt = &expires
		liveAR.Status.Approvals = []v1alpha1.Approval{{
			By:         "kubernetes:alice",
			RecordedBy: "alice",
			Entry:      "alice",
			At:         granted,
			Claims:     map[string]v1alpha1.ClaimRecord{"username": {Matched: "alice"}},
			PlanDigest: plan.Digest,
		}}
		if talos.RequiresEvidence(tu.Spec.Operation) {
			confirmFixtureEvidence(t, fc, &liveAR)
		}
		if err := fc.Status().Update(ctx, &liveAR); err != nil {
			t.Fatal(err)
		}
		liveTU.Status.Phase = v1alpha1.TalosUpgradePhaseAuthorized
		liveTU.Status.AccessRequestName = liveAR.Name
		liveTU.Status.AccessRequestUID = liveAR.UID
		liveTU.Status.Grant = grantName
		liveTU.Status.ApprovedPlanDigest = plan.Digest
		liveTU.Status.ApprovedEndpoints = plan.Endpoints
		liveTU.Status.ApprovedEtcdEndpoints = plan.EtcdEndpoints
		liveTU.Status.AuthorizedAt = &granted
		liveTU.Status.ExpiresAt = &expires
		if err := fc.Status().Update(ctx, &liveTU); err != nil {
			t.Fatal(err)
		}
	}
	authorizeAndRun := func(t *testing.T, fc client.Client, rec *Reconciler, ac *v1alpha1.AccessCatalog, grantName string, tu *v1alpha1.TalosUpgrade, ar *v1alpha1.AccessRequest) *v1alpha1.TalosUpgrade {
		t.Helper()
		authorize(t, fc, ac, grantName, tu, ar)
		if _, err := rec.Reconcile(ctx, ctrl.Request{NamespacedName: client.ObjectKeyFromObject(tu)}); err != nil {
			t.Fatalf("Reconcile(%s): %v", tu.Name, err)
		}
		var out v1alpha1.TalosUpgrade
		if err := fc.Get(ctx, client.ObjectKeyFromObject(tu), &out); err != nil {
			t.Fatal(err)
		}
		return &out
	}

	buildEnv := func(t *testing.T, grants []v1alpha1.CatalogGrant, nodes []*corev1.Node) (client.Client, *corev1.ServiceAccount, *v1alpha1.AccessCatalog, *fakeTalosCluster, *Reconciler) {
		t.Helper()
		sa := &corev1.ServiceAccount{
			ObjectMeta: metav1.ObjectMeta{Name: "upgrader", Namespace: "agents", UID: "sa-uid-1"},
		}
		ac := &v1alpha1.AccessCatalog{
			ObjectMeta: metav1.ObjectMeta{Name: v1alpha1.DefaultAccessCatalogName, UID: "ac-uid-lineage", Generation: 1},
			Spec: v1alpha1.AccessCatalogSpec{
				Subjects: []v1alpha1.Subject{{
					Name:   "upgrader-sub",
					Source: "kubernetes",
					Grants: []string{v1alpha1.WildcardAll},
					When:   []v1alpha1.ClaimCondition{{Claim: "username", Values: []string{"system:serviceaccount:agents:upgrader"}}},
				}},
				Approvers: []v1alpha1.Approver{{
					Name:     "alice",
					Source:   "kubernetes",
					Grants:   []string{v1alpha1.WildcardAll},
					Subjects: []string{v1alpha1.WildcardAll},
					When:     []v1alpha1.ClaimCondition{{Claim: "username", Values: []string{"alice"}}},
				}},
				Grants: grants,
			},
		}
		apGrants := make([]v1alpha1.GrantValidationStatus, 0, len(grants))
		for _, g := range grants {
			apGrants = append(apGrants, v1alpha1.GrantValidationStatus{
				Name:               g.Name,
				ObservedCatalogUID: string(ac.UID),
				Conditions: []metav1.Condition{{
					Type:               v1alpha1.ConditionAccepted,
					Status:             metav1.ConditionTrue,
					ObservedGeneration: ac.Generation,
				}},
			})
		}
		ap := &v1alpha1.AccessProvider{
			ObjectMeta: metav1.ObjectMeta{Name: talos.ProviderName},
			Spec: v1alpha1.AccessProviderSpec{
				ServiceAccount: v1alpha1.ServiceAccountReference{Namespace: "jita-system", Name: "jita-talos-provider"},
				Target:         v1alpha1.AccessProviderTarget{Modes: []v1alpha1.TargetMode{v1alpha1.TargetRequired}},
			},
			Status: v1alpha1.AccessProviderStatus{
				ObservedCatalogUID:        string(ac.UID),
				ObservedCatalogGeneration: ac.Generation,
				Grants:                    apGrants,
			},
		}
		objs := []client.Object{sa, ac, ap}
		for _, n := range nodes {
			objs = append(objs, n)
		}
		fc := buildEvidenceTestClient(t, fake.NewClientBuilder().WithScheme(newTestScheme(t)).
			WithStatusSubresource(&v1alpha1.TalosUpgrade{}, &v1alpha1.AccessRequest{}, &v1alpha1.AccessProvider{}).
			WithObjects(objs...), ac, clk)

		cluster := &fakeTalosCluster{
			versions: map[string]string{
				"10.0.0.1:50000": "v1.10.9",
				"10.0.0.2:50000": "v1.10.9",
				"10.0.0.3:50000": "v1.10.9",
			},
			bootIDs: map[string]string{
				"10.0.0.1:50000": "boot-1-cp1",
				"10.0.0.2:50000": "boot-1-cp2",
				"10.0.0.3:50000": "boot-1-cp3",
			},
			identities: map[string]string{
				"10.0.0.1:50000": "cp-1",
				"10.0.0.2:50000": "cp-2",
				"10.0.0.3:50000": "cp-3",
			},
			etcdHealthHook: func(_ context.Context, endpoints []string) (EtcdHealth, error) {
				st := make(map[string]string, len(endpoints))
				for _, ep := range endpoints {
					st[ep] = "healthy"
				}
				return EtcdHealth{
					Members:        3,
					HealthyMembers: len(endpoints),
					MemberDetails:  []string{"cp-1", "cp-2", "cp-3"},
					EndpointStatus: st,
				}, nil
			},
		}
		checkNodes := true
		startReal := time.Now()
		rec := &Reconciler{
			Client:           fc,
			APIReader:        fc,
			ClientFactory:    cluster,
			UpgradeNamespace: "jita",
			CheckK8sNodes:    &checkNodes,
			PollInterval:     time.Millisecond,
			NodeWaitTimeout:  200 * time.Millisecond,
			Clock:            func() time.Time { return clk.Add(time.Since(startReal)) },
		}
		return fc, sa, ac, cluster, rec
	}

	makeGrant := func(name string, cfg map[string]any) v1alpha1.CatalogGrant {
		raw, err := json.Marshal(cfg)
		if err != nil {
			t.Fatal(err)
		}
		return v1alpha1.CatalogGrant{
			Name:            name,
			Provider:        talos.ProviderName,
			Target:          v1alpha1.TargetRequired,
			DefaultDuration: metav1.Duration{Duration: 30 * time.Minute},
			MaxDuration:     metav1.Duration{Duration: time.Hour},
			Config:          &apiextensionsv1.JSON{Raw: raw},
		}
	}

	newAR := func(name, grantName string, tu *v1alpha1.TalosUpgrade, sa *corev1.ServiceAccount) *v1alpha1.AccessRequest {
		return &v1alpha1.AccessRequest{
			ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: "jita", UID: types.UID("ar-uid-" + name)},
			Spec: v1alpha1.AccessRequestSpec{
				Grant:        grantName,
				Target:       talos.FormatControllerTarget(tu.Name, tu.UID),
				Requester:    v1alpha1.ServiceAccountReference{Namespace: "agents", Name: "upgrader"},
				RequesterUID: string(sa.UID),
				Subject: v1alpha1.SubjectDetails{
					Entry:  "upgrader-sub",
					Claims: map[string]v1alpha1.ClaimRecord{"username": {Matched: "system:serviceaccount:agents:upgrader"}},
				},
			},
			Status: v1alpha1.AccessRequestStatus{
				Phase:    v1alpha1.PhasePending,
				Provider: talos.ProviderName,
			},
		}
	}

	t.Run("first rollback after real UpgradeOS succeeds and second rollback of same target is refused even after deletion", func(t *testing.T) {
		eps := map[string]string{"cp-1": "10.0.0.1:50000", "cp-2": "10.0.0.2:50000", "cp-3": "10.0.0.3:50000"}
		grants := []v1alpha1.CatalogGrant{
			makeGrant("talos-os", map[string]any{
				"mode":                "controller",
				"operation":           "UpgradeOS",
				"endpoints":           eps,
				"etcdEndpoints":       eps,
				"allowedImagePattern": `^factory\.talos\.dev/installer/abc:v1\.[0-9]+\.[0-9]+$`,
			}),
			makeGrant("talos-rollback", map[string]any{
				"mode":          "controller",
				"operation":     "Rollback",
				"endpoints":     eps,
				"etcdEndpoints": eps,
			}),
		}
		fc, sa, ac, cluster, rec := buildEnv(t, grants, []*corev1.Node{
			readyNodeWithIP("cp-1", "10.0.0.1"),
			readyNodeWithIP("cp-2", "10.0.0.2"),
			readyNodeWithIP("cp-3", "10.0.0.3"),
		})

		// 1. Run a real UpgradeOS on cp-1 (v1.10.9 -> v1.11.0).
		upgA := &v1alpha1.TalosUpgrade{
			ObjectMeta: metav1.ObjectMeta{Name: "upg-a", Namespace: "jita", UID: "uid-upg-a"},
			Spec: v1alpha1.TalosUpgradeSpec{
				Requester:    v1alpha1.ServiceAccountReference{Namespace: "agents", Name: "upgrader"},
				RequesterUID: string(sa.UID),
				Operation:    v1alpha1.TalosOperationUpgradeOS,
				Nodes:        []string{"cp-1"},
				UpgradeOS:    &v1alpha1.TalosUpgradeOSSpec{Image: "factory.talos.dev/installer/abc:v1.11.0"},
			},
		}
		arA := newAR("ar-upg-a", "talos-os", upgA, sa)
		if err := fc.Create(ctx, upgA); err != nil {
			t.Fatal(err)
		}
		if err := fc.Create(ctx, arA); err != nil {
			t.Fatal(err)
		}
		gotA := authorizeAndRun(t, fc, rec, ac, "talos-os", upgA, arA)
		if gotA.Status.Phase != v1alpha1.TalosUpgradePhaseSucceeded {
			t.Fatalf("expected UpgradeOS A Succeeded, got %s (%s)", gotA.Status.Phase, gotA.Status.Message)
		}

		// Verify controller recorded cp-1 boot lineage keyed by hardware UUID pointing to upgA.UID.
		var cm corev1.ConfigMap
		if err := fc.Get(ctx, talos.BootLineageKey(), &cm); err != nil {
			t.Fatalf("expected boot lineage ConfigMap created by UpgradeOS: %v", err)
		}
		entry, ok, err := talos.GetBootLineageEntry(&cm, "uuid-10.0.0.1")
		if err != nil || !ok || entry.TalosUpgradeUID != upgA.UID || entry.Operation != v1alpha1.TalosOperationUpgradeOS || entry.NodeIdentity != "cp-1" {
			t.Fatalf("unexpected boot lineage after UpgradeOS: entry=%+v ok=%v err=%v", entry, ok, err)
		}

		// 2. First Rollback targeting upgA succeeds.
		cluster.rollbackVersion = map[string]string{"10.0.0.1:50000": "v1.10.9"}
		rb1 := &v1alpha1.TalosUpgrade{
			ObjectMeta: metav1.ObjectMeta{Name: "rb-1", Namespace: "jita", UID: "uid-rb-1"},
			Spec: v1alpha1.TalosUpgradeSpec{
				Requester:    v1alpha1.ServiceAccountReference{Namespace: "agents", Name: "upgrader"},
				RequesterUID: string(sa.UID),
				Operation:    v1alpha1.TalosOperationRollback,
				Nodes:        []string{"cp-1"},
				Rollback:     &v1alpha1.TalosRollbackSpec{TargetUpgrade: upgA.Name, ToVersion: "v1.10.9"},
			},
		}
		arRB1 := newAR("ar-rb-1", "talos-rollback", rb1, sa)
		if err := fc.Create(ctx, rb1); err != nil {
			t.Fatal(err)
		}
		if err := fc.Create(ctx, arRB1); err != nil {
			t.Fatal(err)
		}
		if _, err := rec.Reconcile(ctx, ctrl.Request{NamespacedName: client.ObjectKeyFromObject(rb1)}); err != nil {
			t.Fatalf("Reconcile(rb1 evidence): %v", err)
		}
		gotRB1 := authorizeAndRun(t, fc, rec, ac, "talos-rollback", rb1, arRB1)
		if gotRB1.Status.Phase != v1alpha1.TalosUpgradePhaseSucceeded {
			t.Fatalf("expected first Rollback Succeeded, got %s (%s)", gotRB1.Status.Phase, gotRB1.Status.Message)
		}

		// Verify lineage ConfigMap now points to rb1.UID (Rollback).
		if err := fc.Get(ctx, talos.BootLineageKey(), &cm); err != nil {
			t.Fatal(err)
		}
		entry, ok, err = talos.GetBootLineageEntry(&cm, "uuid-10.0.0.1")
		if err != nil || !ok || entry.TalosUpgradeUID != rb1.UID || entry.Operation != v1alpha1.TalosOperationRollback || entry.NodeIdentity != "cp-1" {
			t.Fatalf("unexpected boot lineage after Rollback: entry=%+v ok=%v err=%v", entry, ok, err)
		}

		// 3. Delete rb1 and simulate cp-1 still reporting v1.11.0 (ambiguous first rollback):
		// a second rollback of upgA MUST still be refused because rb1 replaced the lineage entry.
		if err := fc.Delete(ctx, gotRB1); err != nil {
			t.Fatal(err)
		}
		cluster.versions["10.0.0.1:50000"] = "v1.11.0"
		eventsBefore := len(cluster.events)

		rb2 := &v1alpha1.TalosUpgrade{
			ObjectMeta: metav1.ObjectMeta{Name: "rb-2", Namespace: "jita", UID: "uid-rb-2"},
			Spec: v1alpha1.TalosUpgradeSpec{
				Requester:    v1alpha1.ServiceAccountReference{Namespace: "agents", Name: "upgrader"},
				RequesterUID: string(sa.UID),
				Operation:    v1alpha1.TalosOperationRollback,
				Nodes:        []string{"cp-1"},
				Rollback:     &v1alpha1.TalosRollbackSpec{TargetUpgrade: upgA.Name, ToVersion: "v1.10.9"},
			},
		}
		arRB2 := newAR("ar-rb-2", "talos-rollback", rb2, sa)
		if err := fc.Create(ctx, rb2); err != nil {
			t.Fatal(err)
		}
		if err := fc.Create(ctx, arRB2); err != nil {
			t.Fatal(err)
		}
		if _, err := rec.Reconcile(ctx, ctrl.Request{NamespacedName: client.ObjectKeyFromObject(rb2)}); err != nil {
			t.Fatalf("Reconcile(rb2 evidence): %v", err)
		}
		var gotRB2 v1alpha1.TalosUpgrade
		if err := fc.Get(ctx, client.ObjectKeyFromObject(rb2), &gotRB2); err != nil {
			t.Fatal(err)
		}
		if gotRB2.Status.Rollback != nil || gotRB2.Status.Message != "rollback precondition not met: check Rollback boot lineage: details withheld" {
			t.Fatalf("expected second rollback refused by boot lineage, got ev=%+v msg=%q", gotRB2.Status.Rollback, gotRB2.Status.Message)
		}
		if len(cluster.events) != eventsBefore {
			t.Fatalf("expected zero additional RPCs on refused second rollback, got %v", cluster.events[eventsBefore:])
		}
	})

	t.Run("deleted superseding UpgradeOS still blocks rollback of earlier UpgradeOS", func(t *testing.T) {
		eps := map[string]string{"cp-1": "10.0.0.1:50000", "cp-2": "10.0.0.2:50000", "cp-3": "10.0.0.3:50000"}
		grants := []v1alpha1.CatalogGrant{
			makeGrant("talos-os", map[string]any{
				"mode":                "controller",
				"operation":           "UpgradeOS",
				"endpoints":           eps,
				"etcdEndpoints":       eps,
				"allowedImagePattern": `^factory\.talos\.dev/installer/abc:v1\.[0-9]+\.[0-9]+$`,
			}),
			makeGrant("talos-rollback", map[string]any{
				"mode":          "controller",
				"operation":     "Rollback",
				"endpoints":     eps,
				"etcdEndpoints": eps,
			}),
		}
		fc, sa, ac, cluster, rec := buildEnv(t, grants, []*corev1.Node{
			readyNodeWithIP("cp-1", "10.0.0.1"),
			readyNodeWithIP("cp-2", "10.0.0.2"),
			readyNodeWithIP("cp-3", "10.0.0.3"),
		})

		// UpgradeOS A: v1.10.9 -> v1.11.0 (Succeeded).
		upgA := &v1alpha1.TalosUpgrade{
			ObjectMeta: metav1.ObjectMeta{Name: "upg-a", Namespace: "jita", UID: "uid-upg-a"},
			Spec: v1alpha1.TalosUpgradeSpec{
				Requester:    v1alpha1.ServiceAccountReference{Namespace: "agents", Name: "upgrader"},
				RequesterUID: string(sa.UID),
				Operation:    v1alpha1.TalosOperationUpgradeOS,
				Nodes:        []string{"cp-1"},
				UpgradeOS:    &v1alpha1.TalosUpgradeOSSpec{Image: "factory.talos.dev/installer/abc:v1.11.0"},
			},
		}
		arA := newAR("ar-upg-a", "talos-os", upgA, sa)
		if err := fc.Create(ctx, upgA); err != nil {
			t.Fatal(err)
		}
		if err := fc.Create(ctx, arA); err != nil {
			t.Fatal(err)
		}
		if got := authorizeAndRun(t, fc, rec, ac, "talos-os", upgA, arA); got.Status.Phase != v1alpha1.TalosUpgradePhaseSucceeded {
			t.Fatalf("expected UpgradeOS A Succeeded, got %s (%s)", got.Status.Phase, got.Status.Message)
		}

		// UpgradeOS B: v1.11.0 -> v1.12.0 (Succeeded), then DELETED from the cluster.
		upgB := &v1alpha1.TalosUpgrade{
			ObjectMeta: metav1.ObjectMeta{Name: "upg-b", Namespace: "jita", UID: "uid-upg-b"},
			Spec: v1alpha1.TalosUpgradeSpec{
				Requester:    v1alpha1.ServiceAccountReference{Namespace: "agents", Name: "upgrader"},
				RequesterUID: string(sa.UID),
				Operation:    v1alpha1.TalosOperationUpgradeOS,
				Nodes:        []string{"cp-1"},
				UpgradeOS:    &v1alpha1.TalosUpgradeOSSpec{Image: "factory.talos.dev/installer/abc:v1.12.0"},
			},
		}
		arB := newAR("ar-upg-b", "talos-os", upgB, sa)
		if err := fc.Create(ctx, upgB); err != nil {
			t.Fatal(err)
		}
		if err := fc.Create(ctx, arB); err != nil {
			t.Fatal(err)
		}
		gotB := authorizeAndRun(t, fc, rec, ac, "talos-os", upgB, arB)
		if gotB.Status.Phase != v1alpha1.TalosUpgradePhaseSucceeded {
			t.Fatalf("expected UpgradeOS B Succeeded, got %s (%s)", gotB.Status.Phase, gotB.Status.Message)
		}
		if err := fc.Delete(ctx, gotB); err != nil {
			t.Fatal(err)
		}

		// Simulate node falling back to v1.11.0 while bad v1.12.0 UKI remains on ESP.
		cluster.versions["10.0.0.1:50000"] = "v1.11.0"
		eventsBefore := len(cluster.events)

		// Rollback targeting A must STILL be blocked even though B was deleted.
		rb := &v1alpha1.TalosUpgrade{
			ObjectMeta: metav1.ObjectMeta{Name: "rb-a", Namespace: "jita", UID: "uid-rb-a"},
			Spec: v1alpha1.TalosUpgradeSpec{
				Requester:    v1alpha1.ServiceAccountReference{Namespace: "agents", Name: "upgrader"},
				RequesterUID: string(sa.UID),
				Operation:    v1alpha1.TalosOperationRollback,
				Nodes:        []string{"cp-1"},
				Rollback:     &v1alpha1.TalosRollbackSpec{TargetUpgrade: upgA.Name, ToVersion: "v1.10.9"},
			},
		}
		arRB := newAR("ar-rb-a", "talos-rollback", rb, sa)
		if err := fc.Create(ctx, rb); err != nil {
			t.Fatal(err)
		}
		if err := fc.Create(ctx, arRB); err != nil {
			t.Fatal(err)
		}
		if _, err := rec.Reconcile(ctx, ctrl.Request{NamespacedName: client.ObjectKeyFromObject(rb)}); err != nil {
			t.Fatalf("Reconcile(rb-a): %v", err)
		}
		var gotRB v1alpha1.TalosUpgrade
		if err := fc.Get(ctx, client.ObjectKeyFromObject(rb), &gotRB); err != nil {
			t.Fatal(err)
		}
		if gotRB.Status.Rollback != nil || gotRB.Status.Message != "rollback precondition not met: check Rollback boot lineage: details withheld" {
			t.Fatalf("expected deleted superseding UpgradeOS to still block rollback, got ev=%+v msg=%q", gotRB.Status.Rollback, gotRB.Status.Message)
		}
		if len(cluster.events) != eventsBefore {
			t.Fatalf("expected zero additional RPCs, got %v", cluster.events[eventsBefore:])
		}
	})

	t.Run("two grants reusing the same endpoint name for different machines do not block each other's first rollback", func(t *testing.T) {
		etcdAll := map[string]string{"cp-1": "10.0.0.1:50000", "cp-2": "10.0.0.2:50000", "cp-3": "10.0.0.3:50000"}
		grants := []v1alpha1.CatalogGrant{
			makeGrant("os-canary-1", map[string]any{
				"mode":                "controller",
				"operation":           "UpgradeOS",
				"endpoints":           map[string]string{"canary": "10.0.0.1:50000"},
				"etcdEndpoints":       etcdAll,
				"allowedImagePattern": `^factory\.talos\.dev/installer/abc:v1\.[0-9]+\.[0-9]+$`,
			}),
			makeGrant("os-canary-2", map[string]any{
				"mode":                "controller",
				"operation":           "UpgradeOS",
				"endpoints":           map[string]string{"canary": "10.0.0.2:50000"},
				"etcdEndpoints":       etcdAll,
				"allowedImagePattern": `^factory\.talos\.dev/installer/abc:v1\.[0-9]+\.[0-9]+$`,
			}),
			makeGrant("rb-canary-1", map[string]any{
				"mode":          "controller",
				"operation":     "Rollback",
				"endpoints":     map[string]string{"canary": "10.0.0.1:50000", "cp-2": "10.0.0.2:50000", "cp-3": "10.0.0.3:50000"},
				"etcdEndpoints": etcdAll,
			}),
			makeGrant("rb-canary-2", map[string]any{
				"mode":          "controller",
				"operation":     "Rollback",
				"endpoints":     map[string]string{"canary": "10.0.0.2:50000", "cp-1": "10.0.0.1:50000", "cp-3": "10.0.0.3:50000"},
				"etcdEndpoints": etcdAll,
			}),
		}
		fc, sa, ac, cluster, rec := buildEnv(t, grants, []*corev1.Node{
			readyNodeWithIP("cp-1", "10.0.0.1"),
			readyNodeWithIP("cp-2", "10.0.0.2"),
			readyNodeWithIP("cp-3", "10.0.0.3"),
		})
		cluster.rollbackVersion = map[string]string{
			"10.0.0.1:50000": "v1.10.9",
			"10.0.0.2:50000": "v1.10.9",
		}

		// UpgradeOS A uses grant-local name "canary" for cp-1.
		upgA := &v1alpha1.TalosUpgrade{
			ObjectMeta: metav1.ObjectMeta{Name: "upg-canary-1", Namespace: "jita", UID: "uid-upg-canary-1"},
			Spec: v1alpha1.TalosUpgradeSpec{
				Requester:    v1alpha1.ServiceAccountReference{Namespace: "agents", Name: "upgrader"},
				RequesterUID: string(sa.UID),
				Operation:    v1alpha1.TalosOperationUpgradeOS,
				Nodes:        []string{"canary"},
				UpgradeOS:    &v1alpha1.TalosUpgradeOSSpec{Image: "factory.talos.dev/installer/abc:v1.11.0"},
			},
		}
		arA := newAR("ar-upg-canary-1", "os-canary-1", upgA, sa)
		if err := fc.Create(ctx, upgA); err != nil {
			t.Fatal(err)
		}
		if err := fc.Create(ctx, arA); err != nil {
			t.Fatal(err)
		}
		if got := authorizeAndRun(t, fc, rec, ac, "os-canary-1", upgA, arA); got.Status.Phase != v1alpha1.TalosUpgradePhaseSucceeded {
			t.Fatalf("expected upgA Succeeded, got %s (%s)", got.Status.Phase, got.Status.Message)
		}

		// UpgradeOS B later uses the SAME grant-local name "canary" for cp-2.
		upgB := &v1alpha1.TalosUpgrade{
			ObjectMeta: metav1.ObjectMeta{Name: "upg-canary-2", Namespace: "jita", UID: "uid-upg-canary-2"},
			Spec: v1alpha1.TalosUpgradeSpec{
				Requester:    v1alpha1.ServiceAccountReference{Namespace: "agents", Name: "upgrader"},
				RequesterUID: string(sa.UID),
				Operation:    v1alpha1.TalosOperationUpgradeOS,
				Nodes:        []string{"canary"},
				UpgradeOS:    &v1alpha1.TalosUpgradeOSSpec{Image: "factory.talos.dev/installer/abc:v1.11.0"},
			},
		}
		arB := newAR("ar-upg-canary-2", "os-canary-2", upgB, sa)
		if err := fc.Create(ctx, upgB); err != nil {
			t.Fatal(err)
		}
		if err := fc.Create(ctx, arB); err != nil {
			t.Fatal(err)
		}
		if got := authorizeAndRun(t, fc, rec, ac, "os-canary-2", upgB, arB); got.Status.Phase != v1alpha1.TalosUpgradePhaseSucceeded {
			t.Fatalf("expected upgB Succeeded, got %s (%s)", got.Status.Phase, got.Status.Message)
		}

		// First rollback of cp-1 ("canary" -> upgA) MUST NOT be blocked by cp-2's later dispatch under "canary".
		rb1 := &v1alpha1.TalosUpgrade{
			ObjectMeta: metav1.ObjectMeta{Name: "rb-canary-1", Namespace: "jita", UID: "uid-rb-canary-1"},
			Spec: v1alpha1.TalosUpgradeSpec{
				Requester:    v1alpha1.ServiceAccountReference{Namespace: "agents", Name: "upgrader"},
				RequesterUID: string(sa.UID),
				Operation:    v1alpha1.TalosOperationRollback,
				Nodes:        []string{"canary"},
				Rollback:     &v1alpha1.TalosRollbackSpec{TargetUpgrade: upgA.Name, ToVersion: "v1.10.9"},
			},
		}
		arRB1 := newAR("ar-rb-canary-1", "rb-canary-1", rb1, sa)
		if err := fc.Create(ctx, rb1); err != nil {
			t.Fatal(err)
		}
		if err := fc.Create(ctx, arRB1); err != nil {
			t.Fatal(err)
		}
		if _, err := rec.Reconcile(ctx, ctrl.Request{NamespacedName: client.ObjectKeyFromObject(rb1)}); err != nil {
			t.Fatalf("Reconcile(rb1 evidence): %v", err)
		}
		if got := authorizeAndRun(t, fc, rec, ac, "rb-canary-1", rb1, arRB1); got.Status.Phase != v1alpha1.TalosUpgradePhaseSucceeded {
			t.Fatalf("expected cp-1 first rollback to succeed despite cp-2 sharing grant key 'canary', got %s (%s)", got.Status.Phase, got.Status.Message)
		}

		// First rollback of cp-2 ("canary" -> upgB) ALSO succeeds independently.
		rb2 := &v1alpha1.TalosUpgrade{
			ObjectMeta: metav1.ObjectMeta{Name: "rb-canary-2", Namespace: "jita", UID: "uid-rb-canary-2"},
			Spec: v1alpha1.TalosUpgradeSpec{
				Requester:    v1alpha1.ServiceAccountReference{Namespace: "agents", Name: "upgrader"},
				RequesterUID: string(sa.UID),
				Operation:    v1alpha1.TalosOperationRollback,
				Nodes:        []string{"canary"},
				Rollback:     &v1alpha1.TalosRollbackSpec{TargetUpgrade: upgB.Name, ToVersion: "v1.10.9"},
			},
		}
		arRB2 := newAR("ar-rb-canary-2", "rb-canary-2", rb2, sa)
		if err := fc.Create(ctx, rb2); err != nil {
			t.Fatal(err)
		}
		if err := fc.Create(ctx, arRB2); err != nil {
			t.Fatal(err)
		}
		if _, err := rec.Reconcile(ctx, ctrl.Request{NamespacedName: client.ObjectKeyFromObject(rb2)}); err != nil {
			t.Fatalf("Reconcile(rb2 evidence): %v", err)
		}
		if got := authorizeAndRun(t, fc, rec, ac, "rb-canary-2", rb2, arRB2); got.Status.Phase != v1alpha1.TalosUpgradePhaseSucceeded {
			t.Fatalf("expected cp-2 first rollback to succeed, got %s (%s)", got.Status.Phase, got.Status.Message)
		}
	})

	t.Run("failed boot lineage ConfigMap write prevents dispatch for UpgradeOS and Rollback", func(t *testing.T) {
		eps := map[string]string{"cp-1": "10.0.0.1:50000", "cp-2": "10.0.0.2:50000", "cp-3": "10.0.0.3:50000"}
		grants := []v1alpha1.CatalogGrant{
			makeGrant("talos-os", map[string]any{
				"mode":                "controller",
				"operation":           "UpgradeOS",
				"endpoints":           eps,
				"etcdEndpoints":       eps,
				"allowedImagePattern": `^factory\.talos\.dev/installer/abc:v1\.[0-9]+\.[0-9]+$`,
			}),
			makeGrant("talos-rollback", map[string]any{
				"mode":          "controller",
				"operation":     "Rollback",
				"endpoints":     eps,
				"etcdEndpoints": eps,
			}),
		}
		fc, sa, _, cluster, rec := buildEnv(t, grants, []*corev1.Node{
			readyNodeWithIP("cp-1", "10.0.0.1"),
			readyNodeWithIP("cp-2", "10.0.0.2"),
			readyNodeWithIP("cp-3", "10.0.0.3"),
		})
		failClient := &failingBootLineageClient{Client: fc, failWrites: true}
		rec.Client = failClient

		// UpgradeOS fails before writing dispatch fence or calling UpgradeOS RPC.
		upg := &v1alpha1.TalosUpgrade{
			ObjectMeta: metav1.ObjectMeta{Name: "upg-fail-lineage", Namespace: "jita", UID: "uid-upg-fail"},
			Spec: v1alpha1.TalosUpgradeSpec{
				Requester:    v1alpha1.ServiceAccountReference{Namespace: "agents", Name: "upgrader"},
				RequesterUID: string(sa.UID),
				Operation:    v1alpha1.TalosOperationUpgradeOS,
				Nodes:        []string{"cp-1"},
				UpgradeOS:    &v1alpha1.TalosUpgradeOSSpec{Image: "factory.talos.dev/installer/abc:v1.11.0"},
			},
		}
		arUpg := newAR("ar-upg-fail", "talos-os", upg, sa)
		if err := fc.Create(ctx, upg); err != nil {
			t.Fatal(err)
		}
		if err := fc.Create(ctx, arUpg); err != nil {
			t.Fatal(err)
		}
		parsedOS, _ := talos.ParseConfig(grants[0])
		osPlan, err := talos.ComputeUpgradePlan(upg, parsedOS)
		if err != nil {
			t.Fatal(err)
		}
		granted := metav1.NewTime(clk)
		expires := metav1.NewTime(clk.Add(30 * time.Minute))
		arUpg.Status.Phase = v1alpha1.PhaseGranted
		arUpg.Status.GrantRef = talos.ControllerGrantRef("jita", upg.Name, upg.UID)
		arUpg.Status.GrantedAt = &granted
		arUpg.Status.ExpiresAt = &expires
		arUpg.Status.Approvals = []v1alpha1.Approval{{
			By: "kubernetes:alice", RecordedBy: "alice", Entry: "alice", At: granted,
			Claims: map[string]v1alpha1.ClaimRecord{"username": {Matched: "alice"}}, PlanDigest: osPlan.Digest,
		}}
		if err := fc.Status().Update(ctx, arUpg); err != nil {
			t.Fatal(err)
		}
		upg.Status.Phase = v1alpha1.TalosUpgradePhaseAuthorized
		upg.Status.AccessRequestName = arUpg.Name
		upg.Status.AccessRequestUID = arUpg.UID
		upg.Status.Grant = "talos-os"
		upg.Status.ApprovedPlanDigest = osPlan.Digest
		upg.Status.ApprovedEndpoints = osPlan.Endpoints
		upg.Status.ApprovedEtcdEndpoints = osPlan.EtcdEndpoints
		upg.Status.AuthorizedAt = &granted
		upg.Status.ExpiresAt = &expires
		if err := fc.Status().Update(ctx, upg); err != nil {
			t.Fatal(err)
		}
		if _, err := rec.Reconcile(ctx, ctrl.Request{NamespacedName: client.ObjectKeyFromObject(upg)}); err == nil || !strings.Contains(err.Error(), "boot lineage") {
			t.Fatalf("expected boot lineage write error from UpgradeOS reconcile, got %v", err)
		}
		var gotUpg v1alpha1.TalosUpgrade
		if err := fc.Get(ctx, client.ObjectKeyFromObject(upg), &gotUpg); err != nil {
			t.Fatal(err)
		}
		if len(gotUpg.Status.Nodes) > 0 && gotUpg.Status.Nodes[0].DispatchedAt != nil {
			t.Fatalf("expected no UpgradeOS dispatch fence written on lineage write failure, got %v", gotUpg.Status.Nodes[0].DispatchedAt)
		}
		if len(cluster.events) != 0 {
			t.Fatalf("expected zero RPCs on UpgradeOS lineage write failure, got %v", cluster.events)
		}

		// Now allow UpgradeOS to succeed, then fail the lineage ConfigMap update during Rollback.
		failClient.failWrites = false
		if _, err := rec.Reconcile(ctx, ctrl.Request{NamespacedName: client.ObjectKeyFromObject(upg)}); err != nil {
			t.Fatalf("Reconcile(UpgradeOS after healing): %v", err)
		}

		rb := &v1alpha1.TalosUpgrade{
			ObjectMeta: metav1.ObjectMeta{Name: "rb-fail-lineage", Namespace: "jita", UID: "uid-rb-fail"},
			Spec: v1alpha1.TalosUpgradeSpec{
				Requester:    v1alpha1.ServiceAccountReference{Namespace: "agents", Name: "upgrader"},
				RequesterUID: string(sa.UID),
				Operation:    v1alpha1.TalosOperationRollback,
				Nodes:        []string{"cp-1"},
				Rollback:     &v1alpha1.TalosRollbackSpec{TargetUpgrade: upg.Name, ToVersion: "v1.10.9"},
			},
		}
		arRB := newAR("ar-rb-fail", "talos-rollback", rb, sa)
		if err := fc.Create(ctx, rb); err != nil {
			t.Fatal(err)
		}
		if err := fc.Create(ctx, arRB); err != nil {
			t.Fatal(err)
		}
		if _, err := rec.Reconcile(ctx, ctrl.Request{NamespacedName: client.ObjectKeyFromObject(rb)}); err != nil {
			t.Fatalf("Reconcile(rb evidence): %v", err)
		}
		var rbWithEv v1alpha1.TalosUpgrade
		if err := fc.Get(ctx, client.ObjectKeyFromObject(rb), &rbWithEv); err != nil {
			t.Fatal(err)
		}
		parsedRB, _ := talos.ParseConfig(grants[1])
		rbPlan, err := talos.ComputeUpgradePlan(&rbWithEv, parsedRB)
		if err != nil {
			t.Fatal(err)
		}
		arRB.Status.Phase = v1alpha1.PhaseGranted
		arRB.Status.GrantRef = talos.ControllerGrantRef("jita", rb.Name, rb.UID)
		arRB.Status.GrantedAt = &granted
		arRB.Status.ExpiresAt = &expires
		confirmFixtureEvidence(t, fc, arRB)
		if err := fc.Status().Update(ctx, arRB); err != nil {
			t.Fatal(err)
		}
		rbWithEv.Status.Phase = v1alpha1.TalosUpgradePhaseAuthorized
		rbWithEv.Status.AccessRequestName = arRB.Name
		rbWithEv.Status.AccessRequestUID = arRB.UID
		rbWithEv.Status.Grant = "talos-rollback"
		rbWithEv.Status.ApprovedPlanDigest = rbPlan.Digest
		rbWithEv.Status.ApprovedEndpoints = rbPlan.Endpoints
		rbWithEv.Status.ApprovedEtcdEndpoints = rbPlan.EtcdEndpoints
		rbWithEv.Status.AuthorizedAt = &granted
		rbWithEv.Status.ExpiresAt = &expires
		if err := fc.Status().Update(ctx, &rbWithEv); err != nil {
			t.Fatal(err)
		}

		failClient.failWrites = true
		eventsBefore := len(cluster.events)
		if _, err := rec.Reconcile(ctx, ctrl.Request{NamespacedName: client.ObjectKeyFromObject(rb)}); err == nil || !strings.Contains(err.Error(), "boot lineage") {
			t.Fatalf("expected boot lineage write error from Rollback reconcile, got %v", err)
		}
		var gotRB v1alpha1.TalosUpgrade
		if err := fc.Get(ctx, client.ObjectKeyFromObject(rb), &gotRB); err != nil {
			t.Fatal(err)
		}
		if len(gotRB.Status.Nodes) > 0 && gotRB.Status.Nodes[0].DispatchedAt != nil {
			t.Fatalf("expected no Rollback dispatch fence written on lineage write failure, got %v", gotRB.Status.Nodes[0].DispatchedAt)
		}
		if len(cluster.events) != eventsBefore {
			t.Fatalf("expected zero Rollback RPCs on lineage write failure, got %v", cluster.events[eventsBefore:])
		}
	})

	t.Run("unrelated NotReady Kubernetes node fails precheck when a grant key names it", func(t *testing.T) {
		etcdAll := map[string]string{"cp-1": "10.0.0.1:50000", "cp-2": "10.0.0.2:50000", "cp-3": "10.0.0.3:50000"}
		// Grant key "wk-1" points to 10.0.0.22:50000 (whose verified Talos identity is "wk-2").
		// Unrelated Kubernetes node "wk-1" (10.0.0.21) is NOT a configured Talos peer and is NotReady.
		grants := []v1alpha1.CatalogGrant{
			makeGrant("talos-rollback", map[string]any{
				"mode":          "controller",
				"operation":     "Rollback",
				"endpoints":     map[string]string{"wk-1": "10.0.0.22:50000", "cp-1": "10.0.0.1:50000", "cp-2": "10.0.0.2:50000", "cp-3": "10.0.0.3:50000"},
				"etcdEndpoints": etcdAll,
			}),
		}
		wk1Unrelated := readyNodeWithIP("wk-1", "10.0.0.21")
		wk1Unrelated.Status.Conditions[0].Status = corev1.ConditionFalse
		wk2Target := readyNodeWithIP("wk-2", "10.0.0.22")
		wk2Target.Status.Conditions[0].Status = corev1.ConditionFalse

		fc, sa, ac, cluster, rec := buildEnv(t, grants, []*corev1.Node{
			readyNodeWithIP("cp-1", "10.0.0.1"),
			readyNodeWithIP("cp-2", "10.0.0.2"),
			readyNodeWithIP("cp-3", "10.0.0.3"),
			wk1Unrelated,
			wk2Target,
		})
		cluster.versions["10.0.0.22:50000"] = "v1.11.0"
		cluster.bootIDs["10.0.0.22:50000"] = "boot-1-wk2"
		cluster.identities["10.0.0.22:50000"] = "wk-2"
		cluster.rollbackVersion = map[string]string{"10.0.0.22:50000": "v1.10.9"}

		disp := metav1.NewTime(clk.Add(-10 * time.Minute))
		targetUpg := &v1alpha1.TalosUpgrade{
			ObjectMeta: metav1.ObjectMeta{Name: "upg-wk2", Namespace: "jita", UID: "uid-upg-wk2"},
			Spec: v1alpha1.TalosUpgradeSpec{
				Requester:    v1alpha1.ServiceAccountReference{Namespace: "agents", Name: "upgrader"},
				RequesterUID: string(sa.UID),
				Operation:    v1alpha1.TalosOperationUpgradeOS,
				Nodes:        []string{"wk-1"},
				UpgradeOS:    &v1alpha1.TalosUpgradeOSSpec{Image: "factory.talos.dev/installer/abc:v1.11.0"},
			},
			Status: v1alpha1.TalosUpgradeStatus{
				Phase: v1alpha1.TalosUpgradePhaseSucceeded,
				Nodes: []v1alpha1.TalosUpgradeNodeStatus{{
					Name:         "wk-1",
					Endpoint:     "10.0.0.22:50000",
					Phase:        v1alpha1.TalosNodePhaseSucceeded,
					FromVersion:  "v1.10.9",
					ToVersion:    "v1.11.0",
					NodeIdentity: "wk-2",
					HardwareUUID: "uuid-10.0.0.22",
					DispatchedAt: &disp,
				}},
			},
		}
		lineageCM := &corev1.ConfigMap{
			ObjectMeta: metav1.ObjectMeta{Namespace: talos.BootLineageKey().Namespace, Name: talos.BootLineageKey().Name},
		}
		if err := talos.SetBootLineageEntry(lineageCM, talos.BootLineageEntry{
			HardwareUUID: "uuid-10.0.0.22", NodeIdentity: "wk-2", TalosUpgradeUID: targetUpg.UID, Operation: v1alpha1.TalosOperationUpgradeOS, DispatchedAt: disp.Time,
		}); err != nil {
			t.Fatal(err)
		}
		rb := &v1alpha1.TalosUpgrade{
			ObjectMeta: metav1.ObjectMeta{Name: "rb-wk2", Namespace: "jita", UID: "uid-rb-wk2"},
			Spec: v1alpha1.TalosUpgradeSpec{
				Requester:    v1alpha1.ServiceAccountReference{Namespace: "agents", Name: "upgrader"},
				RequesterUID: string(sa.UID),
				Operation:    v1alpha1.TalosOperationRollback,
				Nodes:        []string{"wk-1"},
				Rollback:     &v1alpha1.TalosRollbackSpec{TargetUpgrade: targetUpg.Name, ToVersion: "v1.10.9"},
			},
		}
		arRB := newAR("ar-rb-wk2", "talos-rollback", rb, sa)
		for _, obj := range []client.Object{targetUpg, lineageCM, rb, arRB} {
			if err := fc.Create(ctx, obj); err != nil {
				t.Fatal(err)
			}
		}

		// Evidence gathering MUST fail because unrelated node wk-1 (10.0.0.21) is NotReady.
		if _, err := rec.Reconcile(ctx, ctrl.Request{NamespacedName: client.ObjectKeyFromObject(rb)}); err != nil {
			t.Fatalf("Reconcile(evidence wk-1 NotReady): %v", err)
		}
		var gotEv v1alpha1.TalosUpgrade
		if err := fc.Get(ctx, client.ObjectKeyFromObject(rb), &gotEv); err != nil {
			t.Fatal(err)
		}
		if gotEv.Status.Rollback != nil || !strings.Contains(gotEv.Status.Message, `other kubernetes node "wk-1" is not Ready`) {
			t.Fatalf("expected unrelated NotReady node wk-1 to fail evidence precheck, got ev=%+v msg=%q", gotEv.Status.Rollback, gotEv.Status.Message)
		}

		// Mark unrelated wk-1 Ready while verified target wk-2 stays NotReady -> evidence succeeds and identifies wk-2.
		var n corev1.Node
		if err := fc.Get(ctx, types.NamespacedName{Name: "wk-1"}, &n); err != nil {
			t.Fatal(err)
		}
		n.Status.Conditions[0].Status = corev1.ConditionTrue
		if err := fc.Status().Update(ctx, &n); err != nil {
			t.Fatal(err)
		}
		if _, err := rec.Reconcile(ctx, ctrl.Request{NamespacedName: client.ObjectKeyFromObject(rb)}); err != nil {
			t.Fatalf("Reconcile(evidence wk-1 Ready): %v", err)
		}
		if err := fc.Get(ctx, client.ObjectKeyFromObject(rb), &gotEv); err != nil {
			t.Fatal(err)
		}
		if gotEv.Status.Rollback == nil || gotEv.Status.Rollback.KubeNodeName != "wk-2" || gotEv.Status.Rollback.KubeNodeReady != "False" {
			t.Fatalf("expected evidence targeting wk-2 (False), got %+v (msg=%q)", gotEv.Status.Rollback, gotEv.Status.Message)
		}

		// Mark unrelated wk-1 NotReady again right before dispatch -> execution pre-flight fails without fence or RPC.
		n.Status.Conditions[0].Status = corev1.ConditionFalse
		if err := fc.Status().Update(ctx, &n); err != nil {
			t.Fatal(err)
		}
		gotDisp := authorizeAndRun(t, fc, rec, ac, "talos-rollback", rb, arRB)
		if gotDisp.Status.Phase != v1alpha1.TalosUpgradePhaseFailed || !strings.Contains(gotDisp.Status.Message, `other kubernetes node "wk-1" is not Ready`) {
			t.Fatalf("expected dispatch precheck to fail on unrelated NotReady wk-1, got phase=%s msg=%q", gotDisp.Status.Phase, gotDisp.Status.Message)
		}
		if len(gotDisp.Status.Nodes) > 0 && gotDisp.Status.Nodes[0].DispatchedAt != nil {
			t.Fatalf("expected no dispatch fence written, got %v", gotDisp.Status.Nodes[0].DispatchedAt)
		}
		if len(cluster.events) != 0 {
			t.Fatalf("expected zero Rollback RPCs when unrelated wk-1 is NotReady, got %v", cluster.events)
		}
	})

	defaultCPEps := map[string]string{"cp-1": "10.0.0.1:50000", "cp-2": "10.0.0.2:50000", "cp-3": "10.0.0.3:50000"}
	osGrant := makeGrant("talos-os", map[string]any{
		"mode":                "controller",
		"operation":           "UpgradeOS",
		"endpoints":           defaultCPEps,
		"etcdEndpoints":       defaultCPEps,
		"allowedImagePattern": `^factory\.talos\.dev/installer/abc:v1\.[0-9]+\.[0-9]+$`,
	})
	rbGrant := makeGrant("talos-rollback", map[string]any{
		"mode":          "controller",
		"operation":     "Rollback",
		"endpoints":     defaultCPEps,
		"etcdEndpoints": defaultCPEps,
	})
	setupLineageEnv := func(t *testing.T, grants []v1alpha1.CatalogGrant, nodes ...*corev1.Node) (client.Client, *corev1.ServiceAccount, *v1alpha1.AccessCatalog, *fakeTalosCluster, *Reconciler) {
		t.Helper()
		return buildEnv(t, grants, nodes)
	}

	t.Run("hostname rename between operations cannot bypass boot lineage", func(t *testing.T) {
		fc, sa, ac, cluster, rec := setupLineageEnv(t,
			[]v1alpha1.CatalogGrant{osGrant, rbGrant},
			readyNodeWithIP("cp-1", "10.0.0.1"),
			readyNodeWithIP("cp-2", "10.0.0.2"),
			readyNodeWithIP("cp-3", "10.0.0.3"),
		)
		cluster.hardwareUUIDs = map[string]string{
			"10.0.0.1:50000": "550e8400-e29b-41d4-a716-446655440001",
			"10.0.0.2:50000": "550e8400-e29b-41d4-a716-446655440002",
			"10.0.0.3:50000": "550e8400-e29b-41d4-a716-446655440003",
		}

		// 1. UpgradeOS A: v1.10.9 -> v1.11.0 while hostname is "cp-1".
		upgA := &v1alpha1.TalosUpgrade{
			ObjectMeta: metav1.ObjectMeta{Name: "upg-a-rename", Namespace: "jita", UID: "uid-upg-a-rename"},
			Spec: v1alpha1.TalosUpgradeSpec{
				Requester:    v1alpha1.ServiceAccountReference{Namespace: "agents", Name: "upgrader"},
				RequesterUID: string(sa.UID),
				Operation:    v1alpha1.TalosOperationUpgradeOS,
				Nodes:        []string{"cp-1"},
				UpgradeOS:    &v1alpha1.TalosUpgradeOSSpec{Image: "factory.talos.dev/installer/abc:v1.11.0"},
			},
		}
		arA := newAR("ar-upg-a-rename", "talos-os", upgA, sa)
		if err := fc.Create(ctx, upgA); err != nil {
			t.Fatal(err)
		}
		if err := fc.Create(ctx, arA); err != nil {
			t.Fatal(err)
		}
		if gotA := authorizeAndRun(t, fc, rec, ac, "talos-os", upgA, arA); gotA.Status.Phase != v1alpha1.TalosUpgradePhaseSucceeded {
			t.Fatalf("expected UpgradeOS A Succeeded, got %s (%s)", gotA.Status.Phase, gotA.Status.Message)
		}

		// 2. Rename the node's hostname (same hardware UUID) and run UpgradeOS B (v1.11.0 -> v1.11.1).
		cluster.identities["10.0.0.1:50000"] = "cp-1-renamed"
		upgB := &v1alpha1.TalosUpgrade{
			ObjectMeta: metav1.ObjectMeta{Name: "upg-b-rename", Namespace: "jita", UID: "uid-upg-b-rename"},
			Spec: v1alpha1.TalosUpgradeSpec{
				Requester:    v1alpha1.ServiceAccountReference{Namespace: "agents", Name: "upgrader"},
				RequesterUID: string(sa.UID),
				Operation:    v1alpha1.TalosOperationUpgradeOS,
				Nodes:        []string{"cp-1"},
				UpgradeOS:    &v1alpha1.TalosUpgradeOSSpec{Image: "factory.talos.dev/installer/abc:v1.11.1"},
			},
		}
		arB := newAR("ar-upg-b-rename", "talos-os", upgB, sa)
		if err := fc.Create(ctx, upgB); err != nil {
			t.Fatal(err)
		}
		if err := fc.Create(ctx, arB); err != nil {
			t.Fatal(err)
		}
		if gotB := authorizeAndRun(t, fc, rec, ac, "talos-os", upgB, arB); gotB.Status.Phase != v1alpha1.TalosUpgradePhaseSucceeded {
			t.Fatalf("expected UpgradeOS B Succeeded, got %s (%s)", gotB.Status.Phase, gotB.Status.Message)
		}

		// 3. Rollback B (v1.11.1 -> v1.11.0) while still renamed, so node reports v1.11.0 again.
		cluster.rollbackVersion = map[string]string{"10.0.0.1:50000": "v1.11.0"}
		rbB := &v1alpha1.TalosUpgrade{
			ObjectMeta: metav1.ObjectMeta{Name: "rb-b-rename", Namespace: "jita", UID: "uid-rb-b-rename"},
			Spec: v1alpha1.TalosUpgradeSpec{
				Requester:    v1alpha1.ServiceAccountReference{Namespace: "agents", Name: "upgrader"},
				RequesterUID: string(sa.UID),
				Operation:    v1alpha1.TalosOperationRollback,
				Nodes:        []string{"cp-1"},
				Rollback:     &v1alpha1.TalosRollbackSpec{TargetUpgrade: upgB.Name, ToVersion: "v1.11.0"},
			},
		}
		arRBB := newAR("ar-rb-b-rename", "talos-rollback", rbB, sa)
		if err := fc.Create(ctx, rbB); err != nil {
			t.Fatal(err)
		}
		if err := fc.Create(ctx, arRBB); err != nil {
			t.Fatal(err)
		}
		if _, err := rec.Reconcile(ctx, ctrl.Request{NamespacedName: client.ObjectKeyFromObject(rbB)}); err != nil {
			t.Fatalf("Reconcile(rbB evidence): %v", err)
		}
		if gotRBB := authorizeAndRun(t, fc, rec, ac, "talos-rollback", rbB, arRBB); gotRBB.Status.Phase != v1alpha1.TalosUpgradePhaseSucceeded {
			t.Fatalf("expected Rollback B Succeeded, got %s (%s)", gotRBB.Status.Phase, gotRBB.Status.Message)
		}

		// 4. Rename the hostname back to "cp-1" and delete upgB + rbB, then try to roll back upgA.
		// Because lineage is keyed by stable hardware UUID, the entry now points to rbB.UID and
		// Rollback targeting upgA MUST be refused!
		cluster.identities["10.0.0.1:50000"] = "cp-1"
		if err := fc.Delete(ctx, upgB); err != nil {
			t.Fatal(err)
		}
		if err := fc.Delete(ctx, rbB); err != nil {
			t.Fatal(err)
		}
		eventsBefore := len(cluster.events)

		rbA := &v1alpha1.TalosUpgrade{
			ObjectMeta: metav1.ObjectMeta{Name: "rb-a-after-rename", Namespace: "jita", UID: "uid-rb-a-after-rename"},
			Spec: v1alpha1.TalosUpgradeSpec{
				Requester:    v1alpha1.ServiceAccountReference{Namespace: "agents", Name: "upgrader"},
				RequesterUID: string(sa.UID),
				Operation:    v1alpha1.TalosOperationRollback,
				Nodes:        []string{"cp-1"},
				Rollback:     &v1alpha1.TalosRollbackSpec{TargetUpgrade: upgA.Name, ToVersion: "v1.10.9"},
			},
		}
		arRBA := newAR("ar-rb-a-after-rename", "talos-rollback", rbA, sa)
		if err := fc.Create(ctx, rbA); err != nil {
			t.Fatal(err)
		}
		if err := fc.Create(ctx, arRBA); err != nil {
			t.Fatal(err)
		}
		if _, err := rec.Reconcile(ctx, ctrl.Request{NamespacedName: client.ObjectKeyFromObject(rbA)}); err != nil {
			t.Fatalf("Reconcile(rbA evidence): %v", err)
		}
		var gotRBA v1alpha1.TalosUpgrade
		if err := fc.Get(ctx, client.ObjectKeyFromObject(rbA), &gotRBA); err != nil {
			t.Fatal(err)
		}
		if gotRBA.Status.Rollback != nil || gotRBA.Status.Message != "rollback precondition not met: check Rollback boot lineage: details withheld" {
			t.Fatalf("expected rollback targeting upgA refused by hardware-UUID lineage, got ev=%+v msg=%q", gotRBA.Status.Rollback, gotRBA.Status.Message)
		}
		if len(cluster.events) != eventsBefore {
			t.Fatalf("expected zero new RPCs after rename-bypass attempt, got %v", cluster.events[eventsBefore:])
		}
	})

	t.Run("hardware UUID mismatch rejected at evidence, dispatch, and post-op; empty UUID fails closed", func(t *testing.T) {
		fc, sa, ac, cluster, rec := setupLineageEnv(t,
			[]v1alpha1.CatalogGrant{osGrant, rbGrant},
			readyNodeWithIP("cp-1", "10.0.0.1"),
			readyNodeWithIP("cp-2", "10.0.0.2"),
			readyNodeWithIP("cp-3", "10.0.0.3"),
		)

		// Empty hardware UUID fails closed before UpgradeOS dispatch.
		cluster.hardwareUUIDs = map[string]string{"10.0.0.1:50000": ""}
		upgEmpty := &v1alpha1.TalosUpgrade{
			ObjectMeta: metav1.ObjectMeta{Name: "upg-empty-uuid", Namespace: "jita", UID: "uid-upg-empty"},
			Spec: v1alpha1.TalosUpgradeSpec{
				Requester:    v1alpha1.ServiceAccountReference{Namespace: "agents", Name: "upgrader"},
				RequesterUID: string(sa.UID),
				Operation:    v1alpha1.TalosOperationUpgradeOS,
				Nodes:        []string{"cp-1"},
				UpgradeOS:    &v1alpha1.TalosUpgradeOSSpec{Image: "factory.talos.dev/installer/abc:v1.11.0"},
			},
		}
		arEmpty := newAR("ar-upg-empty", "talos-os", upgEmpty, sa)
		if err := fc.Create(ctx, upgEmpty); err != nil {
			t.Fatal(err)
		}
		if err := fc.Create(ctx, arEmpty); err != nil {
			t.Fatal(err)
		}
		gotEmpty := authorizeAndRun(t, fc, rec, ac, "talos-os", upgEmpty, arEmpty)
		if gotEmpty.Status.Phase != v1alpha1.TalosUpgradePhaseFailed || !strings.Contains(gotEmpty.Status.Message, "empty hardware UUID") {
			t.Fatalf("expected Failed on empty hardware UUID, got %s (%s)", gotEmpty.Status.Phase, gotEmpty.Status.Message)
		}
		if len(cluster.events) != 0 {
			t.Fatalf("expected zero RPCs on empty hardware UUID, got %v", cluster.events)
		}

		// Run a valid UpgradeOS with hw-cp1.
		cluster.hardwareUUIDs = map[string]string{"10.0.0.1:50000": "hw-cp1"}
		upgA := &v1alpha1.TalosUpgrade{
			ObjectMeta: metav1.ObjectMeta{Name: "upg-uuid-check", Namespace: "jita", UID: "uid-upg-uuid-check"},
			Spec: v1alpha1.TalosUpgradeSpec{
				Requester:    v1alpha1.ServiceAccountReference{Namespace: "agents", Name: "upgrader"},
				RequesterUID: string(sa.UID),
				Operation:    v1alpha1.TalosOperationUpgradeOS,
				Nodes:        []string{"cp-1"},
				UpgradeOS:    &v1alpha1.TalosUpgradeOSSpec{Image: "factory.talos.dev/installer/abc:v1.11.0"},
			},
		}
		arA := newAR("ar-upg-uuid-check", "talos-os", upgA, sa)
		if err := fc.Create(ctx, upgA); err != nil {
			t.Fatal(err)
		}
		if err := fc.Create(ctx, arA); err != nil {
			t.Fatal(err)
		}
		if gotA := authorizeAndRun(t, fc, rec, ac, "talos-os", upgA, arA); gotA.Status.Phase != v1alpha1.TalosUpgradePhaseSucceeded {
			t.Fatalf("expected UpgradeOS Succeeded, got %s (%s)", gotA.Status.Phase, gotA.Status.Message)
		}

		// 1. Evidence check rejects mismatched hardware UUID even when hostname still matches.
		cluster.hardwareUUIDs["10.0.0.1:50000"] = "hw-different-box"
		rbEv := &v1alpha1.TalosUpgrade{
			ObjectMeta: metav1.ObjectMeta{Name: "rb-uuid-ev", Namespace: "jita", UID: "uid-rb-uuid-ev"},
			Spec: v1alpha1.TalosUpgradeSpec{
				Requester:    v1alpha1.ServiceAccountReference{Namespace: "agents", Name: "upgrader"},
				RequesterUID: string(sa.UID),
				Operation:    v1alpha1.TalosOperationRollback,
				Nodes:        []string{"cp-1"},
				Rollback:     &v1alpha1.TalosRollbackSpec{TargetUpgrade: upgA.Name, ToVersion: "v1.10.9"},
			},
		}
		arEv := newAR("ar-rb-uuid-ev", "talos-rollback", rbEv, sa)
		for _, obj := range []client.Object{rbEv, arEv} {
			if err := fc.Create(ctx, obj); err != nil {
				t.Fatal(err)
			}
		}
		if _, err := rec.Reconcile(ctx, ctrl.Request{NamespacedName: client.ObjectKeyFromObject(rbEv)}); err != nil {
			t.Fatal(err)
		}
		var gotEv v1alpha1.TalosUpgrade
		if err := fc.Get(ctx, client.ObjectKeyFromObject(rbEv), &gotEv); err != nil {
			t.Fatal(err)
		}
		if gotEv.Status.Rollback != nil || !strings.Contains(gotEv.Status.Message, "hardware UUID") {
			t.Fatalf("expected evidence rejected on hardware UUID mismatch, got ev=%+v msg=%q", gotEv.Status.Rollback, gotEv.Status.Message)
		}

		// 2. Dispatch pre-flight rejects hardware UUID change between evidence and dispatch.
		cluster.hardwareUUIDs["10.0.0.1:50000"] = "hw-cp1"
		if _, err := rec.Reconcile(ctx, ctrl.Request{NamespacedName: client.ObjectKeyFromObject(rbEv)}); err != nil {
			t.Fatal(err)
		}
		cluster.hardwareUUIDs["10.0.0.1:50000"] = "hw-swapped-before-dispatch"
		eventsBefore := len(cluster.events)
		gotDisp := authorizeAndRun(t, fc, rec, ac, "talos-rollback", rbEv, arEv)
		if gotDisp.Status.Phase != v1alpha1.TalosUpgradePhaseFailed || !strings.Contains(gotDisp.Status.Message, "hardware UUID") {
			t.Fatalf("expected dispatch precheck Failed on hardware UUID swap, got %s (%s)", gotDisp.Status.Phase, gotDisp.Status.Message)
		}
		if len(cluster.events) != eventsBefore {
			t.Fatalf("expected zero Rollback RPCs on dispatch UUID mismatch, got %v", cluster.events[eventsBefore:])
		}

		// 3. Post-op rejects hardware UUID change after reboot even when hostname still matches.
		cluster.hardwareUUIDs["10.0.0.1:50000"] = "hw-cp1"
		cluster.rollbackVersion = map[string]string{"10.0.0.1:50000": "v1.10.9"}
		rbPost := &v1alpha1.TalosUpgrade{
			ObjectMeta: metav1.ObjectMeta{Name: "rb-uuid-post", Namespace: "jita", UID: "uid-rb-uuid-post"},
			Spec: v1alpha1.TalosUpgradeSpec{
				Requester:    v1alpha1.ServiceAccountReference{Namespace: "agents", Name: "upgrader"},
				RequesterUID: string(sa.UID),
				Operation:    v1alpha1.TalosOperationRollback,
				Nodes:        []string{"cp-1"},
				Rollback:     &v1alpha1.TalosRollbackSpec{TargetUpgrade: upgA.Name, ToVersion: "v1.10.9"},
			},
		}
		arPost := newAR("ar-rb-uuid-post", "talos-rollback", rbPost, sa)
		for _, obj := range []client.Object{rbPost, arPost} {
			if err := fc.Create(ctx, obj); err != nil {
				t.Fatal(err)
			}
		}
		if _, err := rec.Reconcile(ctx, ctrl.Request{NamespacedName: client.ObjectKeyFromObject(rbPost)}); err != nil {
			t.Fatal(err)
		}
		cluster.rollbackHook = func(_ context.Context, ep string) error {
			cluster.mu.Lock()
			cluster.bootIDs[ep] = "boot-after-rb"
			cluster.versions[ep] = "v1.10.9"
			cluster.hardwareUUIDs[ep] = "hw-different-after-reboot"
			cluster.mu.Unlock()
			return nil
		}
		gotPost := authorizeAndRun(t, fc, rec, ac, "talos-rollback", rbPost, arPost)
		if gotPost.Status.Phase != v1alpha1.TalosUpgradePhaseCancelled || !strings.Contains(gotPost.Status.Message, "hardware UUID") {
			t.Fatalf("expected post-op hardware UUID mismatch to cancel/fail, got %s (%s)", gotPost.Status.Phase, gotPost.Status.Message)
		}
	})

	t.Run("live validation accepts own rollback UID during lineage write and rejects sibling rollback", func(t *testing.T) {
		fc, sa, ac, cluster, rec := setupLineageEnv(t,
			[]v1alpha1.CatalogGrant{osGrant, rbGrant},
			readyNodeWithIP("cp-1", "10.0.0.1"),
			readyNodeWithIP("cp-2", "10.0.0.2"),
			readyNodeWithIP("cp-3", "10.0.0.3"),
		)
		upgA := &v1alpha1.TalosUpgrade{
			ObjectMeta: metav1.ObjectMeta{Name: "upg-live-val", Namespace: "jita", UID: "uid-upg-live-val"},
			Spec: v1alpha1.TalosUpgradeSpec{
				Requester:    v1alpha1.ServiceAccountReference{Namespace: "agents", Name: "upgrader"},
				RequesterUID: string(sa.UID),
				Operation:    v1alpha1.TalosOperationUpgradeOS,
				Nodes:        []string{"cp-1"},
				UpgradeOS:    &v1alpha1.TalosUpgradeOSSpec{Image: "factory.talos.dev/installer/abc:v1.11.0"},
			},
		}
		arA := newAR("ar-upg-live-val", "talos-os", upgA, sa)
		for _, obj := range []client.Object{upgA, arA} {
			if err := fc.Create(ctx, obj); err != nil {
				t.Fatal(err)
			}
		}
		if gotA := authorizeAndRun(t, fc, rec, ac, "talos-os", upgA, arA); gotA.Status.Phase != v1alpha1.TalosUpgradePhaseSucceeded {
			t.Fatalf("expected UpgradeOS Succeeded, got %s (%s)", gotA.Status.Phase, gotA.Status.Message)
		}

		// Create rb1 (the active rollback) and rbOther (a second rollback targeting the same upgA).
		cluster.rollbackVersion = map[string]string{"10.0.0.1:50000": "v1.10.9"}
		rb1 := &v1alpha1.TalosUpgrade{
			ObjectMeta: metav1.ObjectMeta{Name: "rb-live-own", Namespace: "jita", UID: "uid-rb-live-own"},
			Spec: v1alpha1.TalosUpgradeSpec{
				Requester:    v1alpha1.ServiceAccountReference{Namespace: "agents", Name: "upgrader"},
				RequesterUID: string(sa.UID),
				Operation:    v1alpha1.TalosOperationRollback,
				Nodes:        []string{"cp-1"},
				Rollback:     &v1alpha1.TalosRollbackSpec{TargetUpgrade: upgA.Name, ToVersion: "v1.10.9"},
			},
		}
		arRB1 := newAR("ar-rb-live-own", "talos-rollback", rb1, sa)
		rbOther := &v1alpha1.TalosUpgrade{
			ObjectMeta: metav1.ObjectMeta{Name: "rb-live-other", Namespace: "jita", UID: "uid-rb-live-other"},
			Spec: v1alpha1.TalosUpgradeSpec{
				Requester:    v1alpha1.ServiceAccountReference{Namespace: "agents", Name: "upgrader"},
				RequesterUID: string(sa.UID),
				Operation:    v1alpha1.TalosOperationRollback,
				Nodes:        []string{"cp-1"},
				Rollback:     &v1alpha1.TalosRollbackSpec{TargetUpgrade: upgA.Name, ToVersion: "v1.10.9"},
			},
		}
		arOther := newAR("ar-rb-live-other", "talos-rollback", rbOther, sa)
		for _, obj := range []client.Object{rb1, arRB1, rbOther, arOther} {
			if err := fc.Create(ctx, obj); err != nil {
				t.Fatal(err)
			}
		}
		// Gather evidence for both while lineage still points to upgA.
		if _, err := rec.Reconcile(ctx, ctrl.Request{NamespacedName: client.ObjectKeyFromObject(rb1)}); err != nil {
			t.Fatal(err)
		}
		if _, err := rec.Reconcile(ctx, ctrl.Request{NamespacedName: client.ObjectKeyFromObject(rbOther)}); err != nil {
			t.Fatal(err)
		}

		// Intercept the exact Status().Update call that writes DispatchedAt for rb1:
		// at this instant, jita-talos-boot-lineage ALREADY holds rb1.UID while
		// rb1 in the API server still has DispatchedAt == nil.
		prov := &talos.Provider{Client: fc, APIReader: fc, UpgradeNamespace: "jita"}
		var checkedWindow bool
		var ownValErr, otherValErr error
		wrapped := &statusHookClient{
			Client: fc,
			onStatusUpdate: func(hctx context.Context, obj client.Object) {
				tu, ok := obj.(*v1alpha1.TalosUpgrade)
				if !ok || tu.UID != rb1.UID || checkedWindow {
					return
				}
				if len(tu.Status.Nodes) == 0 || tu.Status.Nodes[0].DispatchedAt == nil {
					return
				}
				checkedWindow = true
				// Confirm persisted rb1 still has DispatchedAt == nil and lineage == rb1.UID.
				var persisted v1alpha1.TalosUpgrade
				if err := fc.Get(hctx, client.ObjectKeyFromObject(rb1), &persisted); err != nil {
					ownValErr = err
					return
				}
				if len(persisted.Status.Nodes) > 0 && persisted.Status.Nodes[0].DispatchedAt != nil {
					ownValErr = errors.New("expected persisted rb1 DispatchedAt == nil during pre-fence window")
					return
				}
				var cm corev1.ConfigMap
				if err := fc.Get(hctx, talos.BootLineageKey(), &cm); err != nil {
					ownValErr = err
					return
				}
				ent, ok, err := talos.GetBootLineageEntry(&cm, "uuid-10.0.0.1")
				if err != nil || !ok || ent.TalosUpgradeUID != rb1.UID {
					ownValErr = fmt.Errorf("expected lineage to already equal rb1.UID, got %+v ok=%v err=%w", ent, ok, err)
					return
				}
				var liveAR1, liveAROther v1alpha1.AccessRequest
				_ = fc.Get(hctx, client.ObjectKeyFromObject(arRB1), &liveAR1)
				_ = fc.Get(hctx, client.ObjectKeyFromObject(arOther), &liveAROther)
				ownValErr = prov.Validate(hctx, &liveAR1, rbGrant)
				otherValErr = prov.Validate(hctx, &liveAROther, rbGrant)
			},
		}
		rec.Client = wrapped
		rec.APIReader = wrapped

		gotRB1 := authorizeAndRun(t, fc, rec, ac, "talos-rollback", rb1, arRB1)
		if !checkedWindow {
			t.Fatal("expected pre-fence live-validation window to be exercised")
		}
		if ownValErr != nil {
			t.Fatalf("expected live validation to accept rb1's own UID during lineage write window, got %v", ownValErr)
		}
		if otherValErr == nil || !strings.Contains(otherValErr.Error(), string(rb1.UID)) {
			t.Fatalf("expected live validation to reject sibling rollback against rb1's lineage, got %v", otherValErr)
		}
		if gotRB1.Status.Phase != v1alpha1.TalosUpgradePhaseSucceeded {
			t.Fatalf("expected rb1 to complete Succeeded, got %s (%s)", gotRB1.Status.Phase, gotRB1.Status.Message)
		}
	})

	t.Run("rollback ended before RPC restores boot lineage via CAS and allows fresh rollback", func(t *testing.T) {
		fc, sa, ac, cluster, rec := setupLineageEnv(t,
			[]v1alpha1.CatalogGrant{osGrant, rbGrant},
			readyNodeWithIP("cp-1", "10.0.0.1"),
			readyNodeWithIP("cp-2", "10.0.0.2"),
			readyNodeWithIP("cp-3", "10.0.0.3"),
		)
		upgA := &v1alpha1.TalosUpgrade{
			ObjectMeta: metav1.ObjectMeta{Name: "upg-cas-restore", Namespace: "jita", UID: "uid-upg-cas-restore"},
			Spec: v1alpha1.TalosUpgradeSpec{
				Requester:    v1alpha1.ServiceAccountReference{Namespace: "agents", Name: "upgrader"},
				RequesterUID: string(sa.UID),
				Operation:    v1alpha1.TalosOperationUpgradeOS,
				Nodes:        []string{"cp-1"},
				UpgradeOS:    &v1alpha1.TalosUpgradeOSSpec{Image: "factory.talos.dev/installer/abc:v1.11.0"},
			},
		}
		arA := newAR("ar-upg-cas-restore", "talos-os", upgA, sa)
		for _, obj := range []client.Object{upgA, arA} {
			if err := fc.Create(ctx, obj); err != nil {
				t.Fatal(err)
			}
		}
		if gotA := authorizeAndRun(t, fc, rec, ac, "talos-os", upgA, arA); gotA.Status.Phase != v1alpha1.TalosUpgradePhaseSucceeded {
			t.Fatalf("expected UpgradeOS Succeeded, got %s (%s)", gotA.Status.Phase, gotA.Status.Message)
		}

		// Start rb1, then release its grant right after DispatchedAt is persisted
		// and before callRollback dispatches the RPC (so dispatched == false).
		cluster.rollbackVersion = map[string]string{"10.0.0.1:50000": "v1.10.9"}
		rb1 := &v1alpha1.TalosUpgrade{
			ObjectMeta: metav1.ObjectMeta{Name: "rb-unsent-1", Namespace: "jita", UID: "uid-rb-unsent-1"},
			Spec: v1alpha1.TalosUpgradeSpec{
				Requester:    v1alpha1.ServiceAccountReference{Namespace: "agents", Name: "upgrader"},
				RequesterUID: string(sa.UID),
				Operation:    v1alpha1.TalosOperationRollback,
				Nodes:        []string{"cp-1"},
				Rollback:     &v1alpha1.TalosRollbackSpec{TargetUpgrade: upgA.Name, ToVersion: "v1.10.9"},
			},
		}
		arRB1 := newAR("ar-rb-unsent-1", "talos-rollback", rb1, sa)
		for _, obj := range []client.Object{rb1, arRB1} {
			if err := fc.Create(ctx, obj); err != nil {
				t.Fatal(err)
			}
		}
		if _, err := rec.Reconcile(ctx, ctrl.Request{NamespacedName: client.ObjectKeyFromObject(rb1)}); err != nil {
			t.Fatal(err)
		}

		eventsBefore := len(cluster.events)
		rec.ClientFactory = &hookClientFactory{
			inner: cluster,
			onForRole: func(role string) {
				if role != talos.RoleAdmin {
					return
				}
				var curAR v1alpha1.AccessRequest
				if err := fc.Get(ctx, client.ObjectKeyFromObject(arRB1), &curAR); err != nil {
					t.Fatal(err)
				}
				curAR.Status.Phase = v1alpha1.PhaseReleased
				if err := fc.Status().Update(ctx, &curAR); err != nil {
					t.Fatal(err)
				}
			},
		}
		gotRB1 := authorizeAndRun(t, fc, rec, ac, "talos-rollback", rb1, arRB1)
		if gotRB1.Status.Phase != v1alpha1.TalosUpgradePhaseCancelled {
			t.Fatalf("expected rb1 Cancelled when released before RPC, got %s (%s)", gotRB1.Status.Phase, gotRB1.Status.Message)
		}
		if talos.HasActiveFence(gotRB1) {
			t.Fatalf("expected rb1 fence released when RPC not sent, got nodes=%+v", gotRB1.Status.Nodes)
		}
		if len(cluster.events) != eventsBefore {
			t.Fatalf("expected zero Rollback RPCs when grant released pre-RPC, got %v", cluster.events[eventsBefore:])
		}
		// Lineage ConfigMap MUST be CAS-restored to upgA.UID (UpgradeOS).
		var cm corev1.ConfigMap
		if err := fc.Get(ctx, talos.BootLineageKey(), &cm); err != nil {
			t.Fatal(err)
		}
		entry, ok, err := talos.GetBootLineageEntry(&cm, "uuid-10.0.0.1")
		if err != nil || !ok || entry.TalosUpgradeUID != upgA.UID || entry.Operation != v1alpha1.TalosOperationUpgradeOS {
			t.Fatalf("expected boot lineage CAS-restored to %s (UpgradeOS), got entry=%+v ok=%v err=%v", upgA.UID, entry, ok, err)
		}

		// A fresh Rollback targeting upgA now succeeds end-to-end!
		rec.ClientFactory = cluster
		rb2 := &v1alpha1.TalosUpgrade{
			ObjectMeta: metav1.ObjectMeta{Name: "rb-retry-after-restore", Namespace: "jita", UID: "uid-rb-retry-2"},
			Spec: v1alpha1.TalosUpgradeSpec{
				Requester:    v1alpha1.ServiceAccountReference{Namespace: "agents", Name: "upgrader"},
				RequesterUID: string(sa.UID),
				Operation:    v1alpha1.TalosOperationRollback,
				Nodes:        []string{"cp-1"},
				Rollback:     &v1alpha1.TalosRollbackSpec{TargetUpgrade: upgA.Name, ToVersion: "v1.10.9"},
			},
		}
		arRB2 := newAR("ar-rb-retry-2", "talos-rollback", rb2, sa)
		for _, obj := range []client.Object{rb2, arRB2} {
			if err := fc.Create(ctx, obj); err != nil {
				t.Fatal(err)
			}
		}
		if _, err := rec.Reconcile(ctx, ctrl.Request{NamespacedName: client.ObjectKeyFromObject(rb2)}); err != nil {
			t.Fatal(err)
		}
		gotRB2 := authorizeAndRun(t, fc, rec, ac, "talos-rollback", rb2, arRB2)
		if gotRB2.Status.Phase != v1alpha1.TalosUpgradePhaseSucceeded {
			t.Fatalf("expected fresh Rollback after CAS restore to Succeed, got %s (%s)", gotRB2.Status.Phase, gotRB2.Status.Message)
		}
	})

	t.Run("boot lineage recovers across dispatch status writes", func(t *testing.T) {
		for _, operation := range []v1alpha1.TalosUpgradeOperation{v1alpha1.TalosOperationUpgradeOS, v1alpha1.TalosOperationRollback} {
			for _, outcome := range []string{"write-error", "crash", "lost-ack", "clear-error"} {
				t.Run(string(operation)+"/"+outcome, func(t *testing.T) {
					fc, sa, ac, cluster, rec := setupLineageEnv(t, []v1alpha1.CatalogGrant{osGrant, rbGrant},
						readyNodeWithIP("cp-1", "10.0.0.1"), readyNodeWithIP("cp-2", "10.0.0.2"), readyNodeWithIP("cp-3", "10.0.0.3"))
					prior := &v1alpha1.TalosUpgrade{
						ObjectMeta: metav1.ObjectMeta{Name: "prior", Namespace: "jita", UID: "prior-uid"},
						Spec: v1alpha1.TalosUpgradeSpec{
							Requester:    v1alpha1.ServiceAccountReference{Namespace: sa.Namespace, Name: sa.Name},
							RequesterUID: string(sa.UID),
							Operation:    v1alpha1.TalosOperationUpgradeOS,
							Nodes:        []string{"cp-1"},
							UpgradeOS:    &v1alpha1.TalosUpgradeOSSpec{Image: "factory.talos.dev/installer/abc:v1.11.0"},
						},
					}
					priorAR := newAR("prior-ar", "talos-os", prior, sa)
					for _, obj := range []client.Object{prior, priorAR} {
						if err := fc.Create(ctx, obj); err != nil {
							t.Fatal(err)
						}
					}
					if got := authorizeAndRun(t, fc, rec, ac, "talos-os", prior, priorAR); got.Status.Phase != v1alpha1.TalosUpgradePhaseSucceeded {
						t.Fatalf("prior UpgradeOS did not succeed: %s", got.Status.Message)
					}
					readEntry := func() talos.BootLineageEntry {
						t.Helper()
						var cm corev1.ConfigMap
						if err := fc.Get(ctx, talos.BootLineageKey(), &cm); err != nil {
							t.Fatal(err)
						}
						entry, found, err := talos.GetBootLineageEntry(&cm, "uuid-10.0.0.1")
						if err != nil || !found {
							t.Fatalf("expected boot lineage entry, got found=%v err=%v", found, err)
						}
						return entry
					}
					previous := readEntry()
					tu := &v1alpha1.TalosUpgrade{
						ObjectMeta: metav1.ObjectMeta{Name: "next", Namespace: "jita", UID: "next-uid"},
						Spec:       *prior.Spec.DeepCopy(),
					}
					grant := "talos-os"
					if operation == v1alpha1.TalosOperationRollback {
						grant = "talos-rollback"
						tu.Spec.Operation = operation
						tu.Spec.UpgradeOS = nil
						tu.Spec.Rollback = &v1alpha1.TalosRollbackSpec{TargetUpgrade: prior.Name, ToVersion: "v1.10.9"}
					} else {
						tu.Spec.UpgradeOS.Image = "factory.talos.dev/installer/abc:v1.12.0"
					}
					ar := newAR("next-ar", grant, tu, sa)
					for _, obj := range []client.Object{tu, ar} {
						if err := fc.Create(ctx, obj); err != nil {
							t.Fatal(err)
						}
					}
					req := ctrl.Request{NamespacedName: client.ObjectKeyFromObject(tu)}
					if operation == v1alpha1.TalosOperationRollback {
						if _, err := rec.Reconcile(ctx, req); err != nil {
							t.Fatalf("gather rollback evidence: %v", err)
						}
					}
					authorize(t, fc, ac, grant, tu, ar)
					injected := errors.New("interrupted dispatch status write")
					release := func() {
						t.Helper()
						if err := fc.Get(ctx, client.ObjectKeyFromObject(ar), ar); err != nil {
							t.Fatal(err)
						}
						ar.Status.Phase = v1alpha1.PhaseReleased
						if err := fc.Status().Update(ctx, ar); err != nil {
							t.Fatal(err)
						}
					}
					rejectClear := false
					if outcome == "clear-error" {
						rec.ClientFactory = &hookClientFactory{
							inner: cluster,
							onForRole: func(role string) {
								if role == talos.RoleAdmin {
									release()
									rejectClear = true
								}
							},
						}
					}
					rec.Client = &beforeStatusUpdateClient{
						Client: fc,
						rejectUpdate: func(candidate *v1alpha1.TalosUpgrade) error {
							if candidate.UID != tu.UID || len(candidate.Status.Nodes) == 0 {
								return nil
							}
							if candidate.Status.Nodes[0].DispatchedAt == nil {
								if rejectClear {
									return injected
								}
								return nil
							}
							if got := readEntry(); got.TalosUpgradeUID != tu.UID {
								t.Fatalf("expected lineage already recorded before dispatch status, got %+v", got)
							}
							switch outcome {
							case "crash":
								panic(injected)
							case "lost-ack":
								if err := fc.Status().Update(ctx, candidate); err != nil {
									t.Fatal(err)
								}
							case "clear-error":
								return nil
							}
							return injected
						},
					}
					eventsBefore := len(cluster.events)
					if outcome == "crash" {
						func() {
							defer func() {
								if got, _ := recover().(error); !errors.Is(got, injected) {
									t.Fatalf("expected simulated stop at dispatch status write, got %v", got)
								}
							}()
							_, _ = rec.Reconcile(ctx, req)
						}()
						if got := readEntry(); got.TalosUpgradeUID != tu.UID {
							t.Fatalf("expected attempted entry to survive crash, got %+v", got)
						}
					} else if _, err := rec.Reconcile(ctx, req); !errors.Is(err, injected) {
						t.Fatalf("expected interrupted status write, got %v", err)
					}
					if outcome == "write-error" || outcome == "clear-error" {
						if got := readEntry(); got != previous {
							t.Fatalf("expected immediate restoration to %+v, got %+v", previous, got)
						}
					}
					if outcome != "clear-error" {
						release()
					}
					restarted := &Reconciler{Client: fc, APIReader: fc, UpgradeNamespace: "jita", ClientFactory: cluster, Clock: rec.Clock}
					if _, err := restarted.Reconcile(ctx, req); err != nil {
						t.Fatal(err)
					}
					if err := fc.Get(ctx, req.NamespacedName, tu); err != nil {
						t.Fatal(err)
					}
					if len(cluster.events) != eventsBefore || tu.Status.Phase != v1alpha1.TalosUpgradePhaseCancelled {
						t.Fatalf("expected cancellation without RPC, got %s (%s), events %v", tu.Status.Phase, tu.Status.Message, cluster.events[eventsBefore:])
					}
					got := readEntry()
					switch outcome {
					case "lost-ack":
						if got.TalosUpgradeUID != tu.UID || !talos.HasActiveFence(tu) {
							t.Fatalf("expected durable dispatch fence and lineage preserved, got %+v, status %+v", got, tu.Status)
						}
					case "clear-error":
						if got != previous || !talos.HasActiveFence(tu) {
							t.Fatalf("expected prior lineage %+v despite the retained fence, got %+v, status %+v", previous, got, tu.Status)
						}
					default:
						if got != previous || talos.HasActiveFence(tu) {
							t.Fatalf("expected prior lineage %+v and no fence, got %+v, status %+v", previous, got, tu.Status)
						}
					}
				})
			}
		}
	})

	t.Run("boot lineage restoration retries errors and preserves concurrent changes", func(t *testing.T) {
		for _, mode := range []string{"update-error", "concurrent-change"} {
			t.Run(mode, func(t *testing.T) {
				fc, sa, ac, cluster, rec := setupLineageEnv(t,
					[]v1alpha1.CatalogGrant{osGrant, rbGrant},
					readyNodeWithIP("cp-1", "10.0.0.1"),
					readyNodeWithIP("cp-2", "10.0.0.2"),
					readyNodeWithIP("cp-3", "10.0.0.3"),
				)
				failCli := &failingBootLineageClient{Client: fc}
				rec.Client = failCli
				rec.APIReader = failCli

				upgA := &v1alpha1.TalosUpgrade{
					ObjectMeta: metav1.ObjectMeta{Name: "upg-restore-fail", Namespace: "jita", UID: "uid-upg-restore-fail"},
					Spec: v1alpha1.TalosUpgradeSpec{
						Requester:    v1alpha1.ServiceAccountReference{Namespace: "agents", Name: "upgrader"},
						RequesterUID: string(sa.UID),
						Operation:    v1alpha1.TalosOperationUpgradeOS,
						Nodes:        []string{"cp-1"},
						UpgradeOS:    &v1alpha1.TalosUpgradeOSSpec{Image: "factory.talos.dev/installer/abc:v1.11.0"},
					},
				}
				arA := newAR("ar-upg-restore-fail", "talos-os", upgA, sa)
				for _, obj := range []client.Object{upgA, arA} {
					if err := fc.Create(ctx, obj); err != nil {
						t.Fatal(err)
					}
				}
				if gotA := authorizeAndRun(t, fc, rec, ac, "talos-os", upgA, arA); gotA.Status.Phase != v1alpha1.TalosUpgradePhaseSucceeded {
					t.Fatalf("expected UpgradeOS Succeeded, got %s (%s)", gotA.Status.Phase, gotA.Status.Message)
				}

				rb1 := &v1alpha1.TalosUpgrade{
					ObjectMeta: metav1.ObjectMeta{Name: "rb-restore-fail", Namespace: "jita", UID: "uid-rb-restore-fail"},
					Spec: v1alpha1.TalosUpgradeSpec{
						Requester:    v1alpha1.ServiceAccountReference{Namespace: "agents", Name: "upgrader"},
						RequesterUID: string(sa.UID),
						Operation:    v1alpha1.TalosOperationRollback,
						Nodes:        []string{"cp-1"},
						Rollback:     &v1alpha1.TalosRollbackSpec{TargetUpgrade: upgA.Name, ToVersion: "v1.10.9"},
					},
				}
				arRB1 := newAR("ar-rb-restore-fail", "talos-rollback", rb1, sa)
				for _, obj := range []client.Object{rb1, arRB1} {
					if err := fc.Create(ctx, obj); err != nil {
						t.Fatal(err)
					}
				}
				if _, err := rec.Reconcile(ctx, ctrl.Request{NamespacedName: client.ObjectKeyFromObject(rb1)}); err != nil {
					t.Fatal(err)
				}

				rec.ClientFactory = &hookClientFactory{
					inner: cluster,
					onForRole: func(role string) {
						if role != talos.RoleAdmin {
							return
						}
						switch mode {
						case "update-error":
							failCli.failWrites = true
						case "concurrent-change":
							var cm corev1.ConfigMap
							if err := fc.Get(ctx, talos.BootLineageKey(), &cm); err != nil {
								t.Fatal(err)
							}
							if err := talos.SetBootLineageEntry(&cm, talos.BootLineageEntry{
								HardwareUUID:    "uuid-10.0.0.1",
								NodeIdentity:    "cp-1",
								TalosUpgradeUID: "uid-concurrent-other",
								Operation:       v1alpha1.TalosOperationUpgradeOS,
								DispatchedAt:    clk.Add(time.Minute),
							}); err != nil {
								t.Fatal(err)
							}
							if err := fc.Update(ctx, &cm); err != nil {
								t.Fatal(err)
							}
						}
						var curAR v1alpha1.AccessRequest
						if err := fc.Get(ctx, client.ObjectKeyFromObject(arRB1), &curAR); err != nil {
							t.Fatal(err)
						}
						curAR.Status.Phase = v1alpha1.PhaseReleased
						if err := fc.Status().Update(ctx, &curAR); err != nil {
							t.Fatal(err)
						}
					},
				}
				authorize(t, fc, ac, "talos-rollback", rb1, arRB1)
				req := ctrl.Request{NamespacedName: client.ObjectKeyFromObject(rb1)}
				_, err := rec.Reconcile(ctx, req)
				if mode == "update-error" {
					if !errors.Is(err, errStatusPersist) || !strings.Contains(err.Error(), "settle boot lineage") {
						t.Fatalf("expected a retryable boot lineage restore error, got %v", err)
					}
					failCli.failWrites = false
					if _, err := rec.Reconcile(ctx, req); err != nil {
						t.Fatalf("Reconcile after restore error: %v", err)
					}
				} else if err != nil {
					t.Fatal(err)
				}
				var gotRB1 v1alpha1.TalosUpgrade
				if err := fc.Get(ctx, req.NamespacedName, &gotRB1); err != nil {
					t.Fatal(err)
				}
				if gotRB1.Status.Phase != v1alpha1.TalosUpgradePhaseCancelled {
					t.Fatalf("expected Cancelled, got %s (%s)", gotRB1.Status.Phase, gotRB1.Status.Message)
				}
				if talos.HasActiveFence(&gotRB1) {
					t.Fatalf("expected fence cleared when RPC not sent, got %+v", gotRB1.Status.Nodes)
				}

				var cm corev1.ConfigMap
				if err := fc.Get(ctx, talos.BootLineageKey(), &cm); err != nil {
					t.Fatal(err)
				}
				entry, ok, err := talos.GetBootLineageEntry(&cm, "uuid-10.0.0.1")
				if err != nil || !ok {
					t.Fatalf("expected boot lineage entry preserved, got ok=%v err=%v", ok, err)
				}
				wantUID := upgA.UID
				if mode == "concurrent-change" {
					wantUID = "uid-concurrent-other"
				}
				if entry.TalosUpgradeUID != wantUID {
					t.Fatalf("expected boot lineage to point to %s, got %+v", wantUID, entry)
				}
			})
		}
	})
}

func TestDispatchFenceClearedOnlyWhenNotDispatched(t *testing.T) {
	t.Run("UpgradeOS released after fence write and before RPC clears fence and unblocks peer", func(t *testing.T) {
		fc, tu, ar, ac, sa, cluster, rec, clk := setupFixture(t, fixtureOpts{
			operation: v1alpha1.TalosOperationUpgradeOS,
			nodes:     []string{"cp-1"},
			upgradeOS: &v1alpha1.TalosUpgradeOSSpec{Image: "factory.talos.dev/installer/abc:v1.12.0"},
			grantCfg: map[string]any{
				"mode":                "controller",
				"operation":           "UpgradeOS",
				"endpoints":           map[string]string{"cp-1": "10.0.0.1:50000"},
				"allowedImagePattern": `^factory\.talos\.dev/installer/abc:v1\.[0-9]+\.[0-9]+$`,
				"maxMinorStep":        1,
			},
		})
		rec.ClientFactory = &hookClientFactory{
			inner: cluster,
			onForRole: func(role string) {
				if role != talos.RoleAdmin {
					return
				}
				// Release the grant right after DispatchedAt was written and before
				// authorizeRPCBoundary / cli.UpgradeOS runs.
				var curAR v1alpha1.AccessRequest
				if err := fc.Get(context.Background(), client.ObjectKeyFromObject(ar), &curAR); err == nil {
					curAR.Status.Phase = v1alpha1.PhaseRevoked
					_ = fc.Status().Update(context.Background(), &curAR)
				}
			},
		}

		res, err := rec.Reconcile(context.Background(), ctrl.Request{NamespacedName: client.ObjectKeyFromObject(tu)})
		if err != nil {
			t.Fatalf("Reconcile: %v", err)
		}
		if res.RequeueAfter != 0 {
			t.Fatalf("expected terminal Cancelled without requeue, got %+v", res)
		}
		if len(cluster.events) != 0 {
			t.Fatalf("expected zero mutating RPCs, got %v", cluster.events)
		}

		var got v1alpha1.TalosUpgrade
		if err := fc.Get(context.Background(), client.ObjectKeyFromObject(tu), &got); err != nil {
			t.Fatal(err)
		}
		if got.Status.Phase != v1alpha1.TalosUpgradePhaseCancelled {
			t.Fatalf("expected Cancelled, got %s (%s)", got.Status.Phase, got.Status.Message)
		}
		if got.Status.Nodes[0].DispatchedAt != nil {
			t.Fatalf("expected DispatchedAt cleared when RPC was not dispatched, got %v", got.Status.Nodes[0].DispatchedAt)
		}
		var cm corev1.ConfigMap
		if err := fc.Get(context.Background(), talos.BootLineageKey(), &cm); err != nil {
			t.Fatal(err)
		}
		if entry, found, err := talos.GetBootLineageEntry(&cm, "uuid-10.0.0.1"); err != nil || found {
			t.Fatalf("expected no boot lineage after unsent RPC with no predecessor, got %+v (found=%v, err=%v)", entry, found, err)
		}

		// Peer TalosUpgrade on the still-unrebooted node must NOT be blocked.
		rec.ClientFactory = cluster
		tu2 := addAuthorizedPeerUpgradeOS(t, fc, ac, sa, clk, "upgrade-peer", "tu-peer-uid", "ar-peer-uid", "cp-1")
		res2, err := rec.Reconcile(context.Background(), ctrl.Request{NamespacedName: client.ObjectKeyFromObject(tu2)})
		if err != nil {
			t.Fatalf("peer Reconcile: %v", err)
		}
		if res2.RequeueAfter != 0 {
			t.Fatalf("expected peer upgrade to succeed without mutual-exclusion requeue, got %+v", res2)
		}
		var got2 v1alpha1.TalosUpgrade
		if err := fc.Get(context.Background(), client.ObjectKeyFromObject(tu2), &got2); err != nil {
			t.Fatal(err)
		}
		if got2.Status.Phase != v1alpha1.TalosUpgradePhaseSucceeded {
			t.Fatalf("expected peer upgrade Succeeded, got %s (%s)", got2.Status.Phase, got2.Status.Message)
		}
	})

	t.Run("Reboot expired after fence write and before RPC clears fence", func(t *testing.T) {
		fc, tu, _, _, _, cluster, rec, clk := setupFixture(t, fixtureOpts{
			operation: v1alpha1.TalosOperationReboot,
			nodes:     []string{"cp-1"},
			reboot:    &v1alpha1.TalosRebootSpec{Mode: v1alpha1.TalosRebootModeDefault},
			grantCfg: map[string]any{
				"mode":      "controller",
				"operation": "Reboot",
				"endpoints": map[string]string{"cp-1": "10.0.0.1:50000"},
			},
		})
		now := clk
		rec.Clock = func() time.Time { return now }
		rec.ClientFactory = &hookClientFactory{
			inner: cluster,
			onForRole: func(role string) {
				if role == talos.RoleOperator {
					// Advance clock past grant expiry right before authorizeRPCBoundary.
					now = clk.Add(30 * time.Minute)
				}
			},
		}

		res, err := rec.Reconcile(context.Background(), ctrl.Request{NamespacedName: client.ObjectKeyFromObject(tu)})
		if err != nil {
			t.Fatalf("Reconcile: %v", err)
		}
		if res.RequeueAfter != 0 {
			t.Fatalf("expected Cancelled without requeue, got %+v", res)
		}
		if len(cluster.events) != 0 {
			t.Fatalf("expected zero Reboot RPCs, got %v", cluster.events)
		}
		var got v1alpha1.TalosUpgrade
		if err := fc.Get(context.Background(), client.ObjectKeyFromObject(tu), &got); err != nil {
			t.Fatal(err)
		}
		if got.Status.Phase != v1alpha1.TalosUpgradePhaseCancelled {
			t.Fatalf("expected Cancelled, got %s (%s)", got.Status.Phase, got.Status.Message)
		}
		if got.Status.Nodes[0].DispatchedAt != nil {
			t.Fatalf("expected DispatchedAt cleared on pre-RPC expiry, got %v", got.Status.Nodes[0].DispatchedAt)
		}
	})

	t.Run("UpgradeK8s revoked after fence write and before RPC clears fence", func(t *testing.T) {
		fc, tu, ar, _, _, cluster, rec, _ := setupFixture(t, fixtureOpts{
			operation:  v1alpha1.TalosOperationUpgradeK8s,
			upgradeK8s: &v1alpha1.TalosUpgradeK8sSpec{ToVersion: "v1.34.0"},
			grantCfg: map[string]any{
				"mode":         "controller",
				"operation":    "UpgradeK8s",
				"endpoints":    map[string]string{"cp-1": "10.0.0.1:50000"},
				"maxMinorStep": 1,
			},
		})
		rec.ClientFactory = &hookClientFactory{
			inner: cluster,
			onForRole: func(role string) {
				if role != talos.RoleAdmin {
					return
				}
				var curAR v1alpha1.AccessRequest
				if err := fc.Get(context.Background(), client.ObjectKeyFromObject(ar), &curAR); err == nil {
					curAR.Status.Phase = v1alpha1.PhaseRevoked
					_ = fc.Status().Update(context.Background(), &curAR)
				}
			},
		}

		res, err := rec.Reconcile(context.Background(), ctrl.Request{NamespacedName: client.ObjectKeyFromObject(tu)})
		if err != nil {
			t.Fatalf("Reconcile: %v", err)
		}
		if res.RequeueAfter != 0 {
			t.Fatalf("expected Cancelled without requeue, got %+v", res)
		}
		if len(cluster.events) != 0 {
			t.Fatalf("expected zero UpgradeK8s RPCs, got %v", cluster.events)
		}
		var got v1alpha1.TalosUpgrade
		if err := fc.Get(context.Background(), client.ObjectKeyFromObject(tu), &got); err != nil {
			t.Fatal(err)
		}
		if got.Status.Phase != v1alpha1.TalosUpgradePhaseCancelled {
			t.Fatalf("expected Cancelled, got %s (%s)", got.Status.Phase, got.Status.Message)
		}
		if got.Status.Nodes[0].DispatchedAt != nil {
			t.Fatalf("expected DispatchedAt cleared when UpgradeK8s RPC was not sent, got %v", got.Status.Nodes[0].DispatchedAt)
		}
	})

	t.Run("UpgradeK8s read-only preflight failure clears fence, removes finalizer, and unblocks peer", func(t *testing.T) {
		fc, tu, _, ac, sa, cluster, rec, clk := setupFixture(t, fixtureOpts{
			operation:  v1alpha1.TalosOperationUpgradeK8s,
			upgradeK8s: &v1alpha1.TalosUpgradeK8sSpec{ToVersion: "v1.34.0"},
			grantCfg: map[string]any{
				"mode":         "controller",
				"operation":    "UpgradeK8s",
				"endpoints":    map[string]string{"cp-1": "10.0.0.1:50000"},
				"maxMinorStep": 1,
			},
		})
		cluster.k8sHook = func(context.Context, UpgradeK8sRequest) (string, string, error) {
			return "v1.33.1", "", markNotDispatched(errors.New("UpgradeK8s RBAC preflight failed before any mutation"))
		}

		res, err := rec.Reconcile(context.Background(), ctrl.Request{NamespacedName: client.ObjectKeyFromObject(tu)})
		if err != nil {
			t.Fatalf("Reconcile: %v", err)
		}
		if res.RequeueAfter != 0 {
			t.Fatalf("expected Failed without requeue, got %+v", res)
		}
		var got v1alpha1.TalosUpgrade
		if err := fc.Get(context.Background(), client.ObjectKeyFromObject(tu), &got); err != nil {
			t.Fatal(err)
		}
		if got.Status.Phase != v1alpha1.TalosUpgradePhaseFailed {
			t.Fatalf("expected Failed, got %s (%s)", got.Status.Phase, got.Status.Message)
		}
		if got.Status.Nodes[0].DispatchedAt != nil {
			t.Fatalf("expected DispatchedAt cleared on read-only preflight failure, got %v", got.Status.Nodes[0].DispatchedAt)
		}
		if slices.Contains(got.Finalizers, TalosUpgradeFinalizer) {
			t.Fatalf("expected %s finalizer removed when preflight failed before dispatch", TalosUpgradeFinalizer)
		}

		// A subsequent UpgradeK8s must not be blocked by the failed read-only preflight.
		cluster.k8sHook = nil
		tu2 := addAuthorizedPeerUpgradeK8s(t, fc, ac, sa, clk, "upgrade-k8s-peer", "tu-k8s-peer-uid", "ar-k8s-peer-uid")
		res2, err := rec.Reconcile(context.Background(), ctrl.Request{NamespacedName: client.ObjectKeyFromObject(tu2)})
		if err != nil {
			t.Fatalf("peer Reconcile: %v", err)
		}
		if res2.RequeueAfter != 0 {
			t.Fatalf("expected peer UpgradeK8s to succeed without mutual-exclusion requeue, got %+v", res2)
		}
		var got2 v1alpha1.TalosUpgrade
		if err := fc.Get(context.Background(), client.ObjectKeyFromObject(tu2), &got2); err != nil {
			t.Fatal(err)
		}
		if got2.Status.Phase != v1alpha1.TalosUpgradePhaseSucceeded {
			t.Fatalf("expected peer UpgradeK8s Succeeded, got %s (%s)", got2.Status.Phase, got2.Status.Message)
		}
	})

	t.Run("ambiguous post-RPC UpgradeOS failure keeps fence intact and blocks peer", func(t *testing.T) {
		fc, tu, _, ac, sa, cluster, rec, clk := setupFixture(t, fixtureOpts{
			operation: v1alpha1.TalosOperationUpgradeOS,
			nodes:     []string{"cp-1"},
			upgradeOS: &v1alpha1.TalosUpgradeOSSpec{Image: "factory.talos.dev/installer/abc:v1.12.0"},
			grantCfg: map[string]any{
				"mode":                "controller",
				"operation":           "UpgradeOS",
				"endpoints":           map[string]string{"cp-1": "10.0.0.1:50000"},
				"allowedImagePattern": `^factory\.talos\.dev/installer/abc:v1\.[0-9]+\.[0-9]+$`,
				"maxMinorStep":        1,
			},
		})
		cluster.upgradeOSHook = func(_ context.Context, _, _ string, _ v1alpha1.TalosRebootMode) error {
			return errors.New("connection reset after write")
		}

		res, err := rec.Reconcile(context.Background(), ctrl.Request{NamespacedName: client.ObjectKeyFromObject(tu)})
		if err != nil {
			t.Fatalf("Reconcile: %v", err)
		}
		if res.RequeueAfter != 0 {
			t.Fatalf("expected terminal Failed, got %+v", res)
		}
		var got v1alpha1.TalosUpgrade
		if err := fc.Get(context.Background(), client.ObjectKeyFromObject(tu), &got); err != nil {
			t.Fatal(err)
		}
		if got.Status.Phase != v1alpha1.TalosUpgradePhaseFailed {
			t.Fatalf("expected Failed, got %s", got.Status.Phase)
		}
		if got.Status.Nodes[0].DispatchedAt == nil {
			t.Fatal("expected DispatchedAt preserved after ambiguous post-RPC failure")
		}

		// Peer upgrade must remain blocked because the node has not shown a new boot epoch.
		cluster.upgradeOSHook = nil
		tu2 := addAuthorizedPeerUpgradeOS(t, fc, ac, sa, clk, "upgrade-peer-blocked", "tu-peer-blocked-uid", "ar-peer-blocked-uid", "cp-1")
		res2, err := rec.Reconcile(context.Background(), ctrl.Request{NamespacedName: client.ObjectKeyFromObject(tu2)})
		if err != nil {
			t.Fatalf("peer Reconcile: %v", err)
		}
		if res2.RequeueAfter == 0 {
			t.Fatalf("expected peer upgrade to requeue while ambiguous post-RPC fence is unresolved, got %+v", res2)
		}
	})

	t.Run("concurrently Cancelled upgrade still clears unsent dispatch fence and releases finalizer", func(t *testing.T) {
		fc, tu, ar, ac, sa, cluster, rec, clk := setupFixture(t, fixtureOpts{
			operation: v1alpha1.TalosOperationUpgradeOS,
			nodes:     []string{"cp-1"},
			upgradeOS: &v1alpha1.TalosUpgradeOSSpec{Image: "factory.talos.dev/installer/abc:v1.12.0"},
			grantCfg: map[string]any{
				"mode":                "controller",
				"operation":           "UpgradeOS",
				"endpoints":           map[string]string{"cp-1": "10.0.0.1:50000"},
				"allowedImagePattern": `^factory\.talos\.dev/installer/abc:v1\.[0-9]+\.[0-9]+$`,
				"maxMinorStep":        1,
			},
		})
		cancelTime := metav1.NewTime(clk.Add(5 * time.Second))
		const cancelMsg = "authorization from AccessRequest jita/ar-1 ended"
		// Simulate revokeController concurrently revoking the AccessRequest AND
		// transitioning TalosUpgrade to Cancelled between fence persistence and
		// authorizeRPCBoundary.
		rec.ClientFactory = &hookClientFactory{
			inner: cluster,
			onForRole: func(role string) {
				if role != talos.RoleAdmin {
					return
				}
				var curAR v1alpha1.AccessRequest
				if err := fc.Get(context.Background(), client.ObjectKeyFromObject(ar), &curAR); err == nil {
					curAR.Status.Phase = v1alpha1.PhaseRevoked
					_ = fc.Status().Update(context.Background(), &curAR)
				}
				var curTU v1alpha1.TalosUpgrade
				if err := fc.Get(context.Background(), client.ObjectKeyFromObject(tu), &curTU); err == nil {
					curTU.Status.Phase = v1alpha1.TalosUpgradePhaseCancelled
					curTU.Status.CompletedAt = &cancelTime
					curTU.Status.CurrentNode = ""
					curTU.Status.Message = cancelMsg
					_ = fc.Status().Update(context.Background(), &curTU)
				}
			},
		}

		res, err := rec.Reconcile(context.Background(), ctrl.Request{NamespacedName: client.ObjectKeyFromObject(tu)})
		if err != nil {
			t.Fatalf("Reconcile: %v", err)
		}
		if res.RequeueAfter != 0 {
			t.Fatalf("expected clean return on already-terminal Cancelled upgrade, got %+v", res)
		}
		if len(cluster.events) != 0 {
			t.Fatalf("expected zero mutating RPCs, got %v", cluster.events)
		}

		var got v1alpha1.TalosUpgrade
		if err := fc.Get(context.Background(), client.ObjectKeyFromObject(tu), &got); err != nil {
			t.Fatal(err)
		}
		if got.Status.Phase != v1alpha1.TalosUpgradePhaseCancelled {
			t.Fatalf("expected Cancelled phase preserved, got %s", got.Status.Phase)
		}
		if got.Status.Message != cancelMsg {
			t.Fatalf("expected terminal message %q preserved, got %q", cancelMsg, got.Status.Message)
		}
		if got.Status.CompletedAt == nil || !got.Status.CompletedAt.Equal(&cancelTime) {
			t.Fatalf("expected CompletedAt %v preserved, got %v", cancelTime, got.Status.CompletedAt)
		}
		if got.Status.Nodes[0].DispatchedAt != nil {
			t.Fatalf("expected unsent DispatchedAt cleared even though upgrade was already Cancelled, got %v", got.Status.Nodes[0].DispatchedAt)
		}
		if got.Status.Nodes[0].Phase != v1alpha1.TalosNodePhaseSkipped {
			t.Fatalf("expected unsent node phase Skipped on Cancelled upgrade, got %s", got.Status.Nodes[0].Phase)
		}
		if slices.Contains(got.Finalizers, TalosUpgradeFinalizer) {
			t.Fatalf("expected %s finalizer removed after clearing unsent fence", TalosUpgradeFinalizer)
		}

		// Peer TalosUpgrade must proceed immediately without being blocked.
		rec.ClientFactory = cluster
		tu2 := addAuthorizedPeerUpgradeOS(t, fc, ac, sa, clk, "upgrade-peer-after-r2-3", "tu-peer-r2-3-uid", "ar-peer-r2-3-uid", "cp-1")
		res2, err := rec.Reconcile(context.Background(), ctrl.Request{NamespacedName: client.ObjectKeyFromObject(tu2)})
		if err != nil {
			t.Fatalf("peer Reconcile: %v", err)
		}
		if res2.RequeueAfter != 0 {
			t.Fatalf("expected peer upgrade to succeed without mutual-exclusion requeue, got %+v", res2)
		}
		var got2 v1alpha1.TalosUpgrade
		if err := fc.Get(context.Background(), client.ObjectKeyFromObject(tu2), &got2); err != nil {
			t.Fatal(err)
		}
		if got2.Status.Phase != v1alpha1.TalosUpgradePhaseSucceeded {
			t.Fatalf("expected peer upgrade Succeeded, got %s (%s)", got2.Status.Phase, got2.Status.Message)
		}
	})
}

func TestUpgradeK8sPeerFenceRequiresFullConvergence(t *testing.T) {
	endpoints := map[string]string{
		"cp-1": "10.0.0.1:50000",
		"cp-2": "10.0.0.2:50000",
	}
	grantCfg := map[string]any{
		"mode":                "controller",
		"operation":           "UpgradeOS",
		"endpoints":           endpoints,
		"allowedImagePattern": `^factory\.talos\.dev/installer/abc:v1\.[0-9]+\.[0-9]+$`,
		"maxMinorStep":        1,
	}

	makeStaticPod := func(comp, node, ver string) *corev1.Pod {
		img := fmt.Sprintf("registry.k8s.io/%s:%s", comp, ver)
		return &corev1.Pod{
			ObjectMeta: metav1.ObjectMeta{
				Name:      comp + "-" + node,
				Namespace: "kube-system",
			},
			Spec: corev1.PodSpec{
				NodeName:   node,
				Containers: []corev1.Container{{Name: comp, Image: img}},
			},
			Status: corev1.PodStatus{
				Phase:      corev1.PodRunning,
				Conditions: []corev1.PodCondition{{Type: corev1.PodReady, Status: corev1.ConditionTrue}},
				ContainerStatuses: []corev1.ContainerStatus{{
					Name:  comp,
					Image: img,
					Ready: true,
					State: corev1.ContainerState{Running: &corev1.ContainerStateRunning{}},
				}},
			},
		}
	}

	for _, terminalPhase := range []v1alpha1.TalosUpgradePhase{
		v1alpha1.TalosUpgradePhaseCancelled,
		v1alpha1.TalosUpgradePhaseFailed,
	} {
		t.Run("prior "+string(terminalPhase)+" UpgradeK8s fence stays closed until all nodes and components converge", func(t *testing.T) {
			fc, tuPeer, _, ac, sa, cluster, rec, clk := setupFixture(t, fixtureOpts{
				operation: v1alpha1.TalosOperationUpgradeOS,
				nodes:     []string{"cp-1"},
				upgradeOS: &v1alpha1.TalosUpgradeOSSpec{Image: "factory.talos.dev/installer/abc:v1.12.0"},
				grantCfg:  grantCfg,
			})

			// Mark both cp-1 and cp-2 as Ready control-plane nodes; start with cp-1 at v1.34.0
			// and cp-2 still at v1.33.5.
			updateNode := func(name, kubeletVer string) {
				var n corev1.Node
				if err := fc.Get(context.Background(), types.NamespacedName{Name: name}, &n); err != nil {
					t.Fatal(err)
				}
				if n.Labels == nil {
					n.Labels = map[string]string{}
				}
				n.Labels["node-role.kubernetes.io/control-plane"] = ""
				if err := fc.Update(context.Background(), &n); err != nil {
					t.Fatal(err)
				}
				n.Status.NodeInfo.KubeletVersion = kubeletVer
				if err := fc.Status().Update(context.Background(), &n); err != nil {
					t.Fatal(err)
				}
			}
			updateNode("cp-1", "v1.34.0")
			updateNode("cp-2", "v1.33.5")

			// Seed all 3 CP static pods on cp-1 at v1.34.0 and on cp-2 with kube-apiserver still at v1.33.5.
			for _, comp := range []string{"kube-apiserver", "kube-controller-manager", "kube-scheduler"} {
				if err := fc.Create(context.Background(), makeStaticPod(comp, "cp-1", "v1.34.0")); err != nil {
					t.Fatal(err)
				}
				ver := "v1.34.0"
				if comp == "kube-apiserver" {
					ver = "v1.33.5"
				}
				if err := fc.Create(context.Background(), makeStaticPod(comp, "cp-2", ver)); err != nil {
					t.Fatal(err)
				}
			}

			// Seed kube-proxy DaemonSet + owned pods, with cp-2 pod still at v1.33.5.
			ds := &appsv1.DaemonSet{
				ObjectMeta: metav1.ObjectMeta{
					Name:       "kube-proxy",
					Namespace:  "kube-system",
					UID:        "proxy-ds-uid",
					Generation: 2,
				},
				Spec: appsv1.DaemonSetSpec{
					Selector: &metav1.LabelSelector{MatchLabels: map[string]string{"k8s-app": "kube-proxy"}},
					Template: corev1.PodTemplateSpec{
						ObjectMeta: metav1.ObjectMeta{Labels: map[string]string{"k8s-app": "kube-proxy"}},
						Spec:       corev1.PodSpec{Containers: []corev1.Container{{Name: "kube-proxy", Image: "registry.k8s.io/kube-proxy:v1.34.0"}}},
					},
				},
				Status: appsv1.DaemonSetStatus{
					ObservedGeneration:     2,
					DesiredNumberScheduled: 2,
					NumberReady:            2,
					UpdatedNumberScheduled: 2,
				},
			}
			if err := fc.Create(context.Background(), ds); err != nil {
				t.Fatal(err)
			}
			isController := true
			makeProxyPod := func(name, node, ver string) *corev1.Pod {
				img := "registry.k8s.io/kube-proxy:" + ver
				return &corev1.Pod{
					ObjectMeta: metav1.ObjectMeta{
						Name:      name,
						Namespace: "kube-system",
						Labels:    map[string]string{"k8s-app": "kube-proxy"},
						OwnerReferences: []metav1.OwnerReference{{
							APIVersion: "apps/v1",
							Kind:       "DaemonSet",
							Name:       ds.Name,
							UID:        ds.UID,
							Controller: &isController,
						}},
					},
					Spec: corev1.PodSpec{
						NodeName:   node,
						Containers: []corev1.Container{{Name: "kube-proxy", Image: img}},
					},
					Status: corev1.PodStatus{
						Phase:      corev1.PodRunning,
						Conditions: []corev1.PodCondition{{Type: corev1.PodReady, Status: corev1.ConditionTrue}},
						ContainerStatuses: []corev1.ContainerStatus{{
							Name:  "kube-proxy",
							Image: img,
							Ready: true,
							State: corev1.ContainerState{Running: &corev1.ContainerStateRunning{}},
						}},
					},
				}
			}
			if err := fc.Create(context.Background(), makeProxyPod("kube-proxy-cp1", "cp-1", "v1.34.0")); err != nil {
				t.Fatal(err)
			}
			if err := fc.Create(context.Background(), makeProxyPod("kube-proxy-cp2", "cp-2", "v1.33.5")); err != nil {
				t.Fatal(err)
			}

			// Create prior terminal UpgradeK8s object with DispatchedAt set on cp-1.
			dispatchedAt := metav1.NewTime(clk.Add(-30 * time.Second))
			prior := &v1alpha1.TalosUpgrade{
				ObjectMeta: metav1.ObjectMeta{
					Name:              "prior-k8s-upgrade",
					Namespace:         "jita",
					UID:               "prior-k8s-uid",
					CreationTimestamp: metav1.NewTime(clk.Add(-1 * time.Minute)),
				},
				Spec: v1alpha1.TalosUpgradeSpec{
					Requester:    v1alpha1.ServiceAccountReference{Namespace: sa.Namespace, Name: sa.Name},
					RequesterUID: string(sa.UID),
					Operation:    v1alpha1.TalosOperationUpgradeK8s,
					UpgradeK8s:   &v1alpha1.TalosUpgradeK8sSpec{ToVersion: "v1.34.0"},
				},
			}
			if err := fc.Create(context.Background(), prior); err != nil {
				t.Fatal(err)
			}
			prior.Status = v1alpha1.TalosUpgradeStatus{
				Phase:                 terminalPhase,
				TargetVersion:         "v1.34.0",
				ApprovedEndpoints:     endpoints,
				ApprovedEtcdEndpoints: []string{"10.0.0.1:50000", "10.0.0.2:50000"},
				Nodes: []v1alpha1.TalosUpgradeNodeStatus{{
					Name:         "cp-1",
					Endpoint:     "10.0.0.1:50000",
					Phase:        v1alpha1.TalosNodePhaseUpgrading,
					ToVersion:    "v1.34.0",
					DispatchedAt: &dispatchedAt,
				}},
			}
			if err := fc.Status().Update(context.Background(), prior); err != nil {
				t.Fatal(err)
			}

			assertPeerBlocked := func(step string) {
				t.Helper()
				res, err := rec.Reconcile(context.Background(), ctrl.Request{NamespacedName: client.ObjectKeyFromObject(tuPeer)})
				if err != nil {
					t.Fatalf("%s: Reconcile: %v", step, err)
				}
				if res.RequeueAfter == 0 {
					t.Fatalf("%s: expected peer upgrade to requeue, got %+v", step, res)
				}
				if len(cluster.events) != 0 {
					t.Fatalf("%s: expected zero mutating RPCs while blocked, got %v", step, cluster.events)
				}
			}

			// 1. Blocked while cp-2 Talos services are unhealthy (even though cp-1 is healthy).
			cluster.mu.Lock()
			if cluster.serviceErr == nil {
				cluster.serviceErr = map[string]error{}
			}
			cluster.serviceErr["10.0.0.2:50000"] = errors.New("kubelet restarting")
			cluster.mu.Unlock()
			assertPeerBlocked("cp-2 Talos services unhealthy")

			// 2. Clear cp-2 Talos service error; still blocked because cp-2 kubelet is v1.33.5.
			cluster.mu.Lock()
			delete(cluster.serviceErr, "10.0.0.2:50000")
			cluster.mu.Unlock()
			assertPeerBlocked("cp-2 kubelet still v1.33.5")

			// 3. Upgrade cp-2 kubelet to v1.34.0; still blocked because cp-2 kube-apiserver pod is v1.33.5.
			updateNode("cp-2", "v1.34.0")
			assertPeerBlocked("cp-2 kube-apiserver static pod still v1.33.5")

			// 4. Upgrade cp-2 kube-apiserver pod to v1.34.0; still blocked because cp-2 kube-proxy pod is v1.33.5.
			var apiPod corev1.Pod
			if err := fc.Get(context.Background(), types.NamespacedName{Namespace: "kube-system", Name: "kube-apiserver-cp-2"}, &apiPod); err != nil {
				t.Fatal(err)
			}
			apiPod.Spec.Containers[0].Image = "registry.k8s.io/kube-apiserver:v1.34.0"
			if err := fc.Update(context.Background(), &apiPod); err != nil {
				t.Fatal(err)
			}
			apiPod.Status.ContainerStatuses[0].Image = "registry.k8s.io/kube-apiserver:v1.34.0"
			if err := fc.Status().Update(context.Background(), &apiPod); err != nil {
				t.Fatal(err)
			}
			assertPeerBlocked("cp-2 kube-proxy pod still v1.33.5")

			// 5. Even after all nodes/components match v1.34.0, a Failed/Cancelled
			// UpgradeK8s fence stays closed until a human-approved ClearFence runs!
			var proxyPod corev1.Pod
			if err := fc.Get(context.Background(), types.NamespacedName{Namespace: "kube-system", Name: "kube-proxy-cp2"}, &proxyPod); err != nil {
				t.Fatal(err)
			}
			proxyPod.Spec.Containers[0].Image = "registry.k8s.io/kube-proxy:v1.34.0"
			if err := fc.Update(context.Background(), &proxyPod); err != nil {
				t.Fatal(err)
			}
			proxyPod.Status.ContainerStatuses[0].Image = "registry.k8s.io/kube-proxy:v1.34.0"
			if err := fc.Status().Update(context.Background(), &proxyPod); err != nil {
				t.Fatal(err)
			}

			assertPeerBlocked("all nodes converged, waiting for human-approved ClearFence")

			// 6. Approve and execute ClearFence for prior -> gathers evidence across
			// both cp-1 and cp-2, clears fence, and unblocks tuPeer.
			cf := runApprovedClearFence(t, fc, ac, sa, rec, clk, "clear-k8s-fence", "tu-uid-clear-k8s", "ar-uid-clear-k8s", prior.Name, endpoints)
			if cf.Status.ClearFence == nil || len(cf.Status.ClearFence.Nodes) != 2 {
				t.Fatalf("expected ClearFence evidence for both UpgradeK8s nodes, got %+v", cf.Status.ClearFence)
			}

			res, err := rec.Reconcile(context.Background(), ctrl.Request{NamespacedName: client.ObjectKeyFromObject(tuPeer)})
			if err != nil {
				t.Fatalf("after ClearFence: Reconcile: %v", err)
			}
			var gotPeer v1alpha1.TalosUpgrade
			if err := fc.Get(context.Background(), client.ObjectKeyFromObject(tuPeer), &gotPeer); err != nil {
				t.Fatal(err)
			}
			if res.RequeueAfter != 0 {
				t.Fatalf("after ClearFence: expected peer to complete without requeue, got %+v (phase=%s msg=%q)", res, gotPeer.Status.Phase, gotPeer.Status.Message)
			}
			if gotPeer.Status.Phase != v1alpha1.TalosUpgradePhaseSucceeded {
				t.Fatalf("expected peer upgrade Succeeded after ClearFence, got %s (%s)", gotPeer.Status.Phase, gotPeer.Status.Message)
			}
		})
	}
}

func TestFinalizerRetainsFenceAcrossDeletion(t *testing.T) {
	endpoints := map[string]string{
		"cp-1": "10.0.0.1:50000",
		"cp-2": "10.0.0.2:50000",
	}
	grantCfg := map[string]any{
		"mode":                "controller",
		"operation":           "UpgradeOS",
		"endpoints":           endpoints,
		"allowedImagePattern": `^factory\.talos\.dev/installer/abc:v1\.[0-9]+\.[0-9]+$`,
		"maxMinorStep":        1,
	}

	t.Run("finalizer added before running and removed on Succeeded", func(t *testing.T) {
		fc, tu, _, _, _, cluster, rec, _ := setupFixture(t, fixtureOpts{
			operation: v1alpha1.TalosOperationUpgradeOS,
			nodes:     []string{"cp-1"},
			upgradeOS: &v1alpha1.TalosUpgradeOSSpec{Image: "factory.talos.dev/installer/abc:v1.12.0"},
			grantCfg:  grantCfg,
		})
		var sawFinalizerDuringRPC bool
		cluster.upgradeOSHook = func(ctx context.Context, _, _ string, _ v1alpha1.TalosRebootMode) error {
			var live v1alpha1.TalosUpgrade
			if err := fc.Get(ctx, client.ObjectKeyFromObject(tu), &live); err != nil {
				return err
			}
			sawFinalizerDuringRPC = slices.Contains(live.Finalizers, TalosUpgradeFinalizer)
			return nil
		}

		res, err := rec.Reconcile(context.Background(), ctrl.Request{NamespacedName: client.ObjectKeyFromObject(tu)})
		if err != nil {
			t.Fatalf("Reconcile: %v", err)
		}
		if res.RequeueAfter != 0 {
			t.Fatalf("expected no requeue, got %+v", res)
		}
		if !sawFinalizerDuringRPC {
			t.Fatalf("expected %s finalizer to be persisted before mutating RPC dispatch", TalosUpgradeFinalizer)
		}
		var got v1alpha1.TalosUpgrade
		if err := fc.Get(context.Background(), client.ObjectKeyFromObject(tu), &got); err != nil {
			t.Fatal(err)
		}
		if got.Status.Phase != v1alpha1.TalosUpgradePhaseSucceeded {
			t.Fatalf("expected Succeeded, got %s (%s)", got.Status.Phase, got.Status.Message)
		}
		if slices.Contains(got.Finalizers, TalosUpgradeFinalizer) {
			t.Fatalf("expected %s finalizer removed on Succeeded, got %v", TalosUpgradeFinalizer, got.Finalizers)
		}
	})

	t.Run("finalizer removed immediately when failed before any node dispatch", func(t *testing.T) {
		fc, tu, ar, _, _, _, rec, _ := setupFixture(t, fixtureOpts{
			operation: v1alpha1.TalosOperationUpgradeOS,
			nodes:     []string{"cp-1"},
			upgradeOS: &v1alpha1.TalosUpgradeOSSpec{Image: "factory.talos.dev/installer/abc:v1.12.0"},
			grantCfg:  grantCfg,
		})
		// Revoke right after finalizer/Running when pre-RPC verifyLiveAuthorization runs by
		// hooking client factory on RoleAdmin (which is called after authorizeRPCBoundary) or
		// by revoking before dispatch via pre-RPC hook on NodeBootProof.
		var revoked bool
		rec.ClientFactory = &hookClientFactory{
			inner: rec.ClientFactory,
			onForRole: func(role string) {
				if role == talos.RoleReader && !revoked {
					revoked = true
					var liveAR v1alpha1.AccessRequest
					if err := fc.Get(context.Background(), client.ObjectKeyFromObject(ar), &liveAR); err == nil {
						liveAR.Status.Phase = v1alpha1.PhaseRevoked
						_ = fc.Status().Update(context.Background(), &liveAR)
					}
				}
			},
		}

		if _, err := rec.Reconcile(context.Background(), ctrl.Request{NamespacedName: client.ObjectKeyFromObject(tu)}); err != nil {
			t.Fatalf("Reconcile: %v", err)
		}
		var got v1alpha1.TalosUpgrade
		if err := fc.Get(context.Background(), client.ObjectKeyFromObject(tu), &got); err != nil {
			t.Fatal(err)
		}
		if got.Status.Phase != v1alpha1.TalosUpgradePhaseCancelled {
			t.Fatalf("expected Cancelled, got %s (%s)", got.Status.Phase, got.Status.Message)
		}
		if got.Status.Nodes[0].DispatchedAt != nil {
			t.Fatalf("expected DispatchedAt cleared when cancelled before RPC, got %v", got.Status.Nodes[0].DispatchedAt)
		}
		if slices.Contains(got.Finalizers, TalosUpgradeFinalizer) {
			t.Fatalf("expected %s finalizer removed when no dispatched node remains, got %v", TalosUpgradeFinalizer, got.Finalizers)
		}
	})

	for _, terminalPhase := range []v1alpha1.TalosUpgradePhase{
		v1alpha1.TalosUpgradePhaseCancelled,
		v1alpha1.TalosUpgradePhaseFailed,
	} {
		t.Run("deleting "+string(terminalPhase)+" upgrade retains finalizer and blocks peer until dispatched node passes post-op check", func(t *testing.T) {
			fc, tu1, ar1, ac, sa, cluster, rec, clk := setupFixture(t, fixtureOpts{
				operation: v1alpha1.TalosOperationUpgradeOS,
				nodes:     []string{"cp-1"},
				upgradeOS: &v1alpha1.TalosUpgradeOSSpec{Image: "factory.talos.dev/installer/abc:v1.12.0"},
				grantCfg:  grantCfg,
			})
			// Keep cp-1 on its pre-reboot boot ID and old version after RPC dispatch so
			// it remains unverified when tu1 terminates.
			cluster.skipBootRotate["10.0.0.1:50000"] = true
			cluster.upgradeOSHook = func(ctx context.Context, ep, _ string, _ v1alpha1.TalosRebootMode) error {
				if terminalPhase == v1alpha1.TalosUpgradePhaseCancelled {
					var liveAR v1alpha1.AccessRequest
					if err := fc.Get(ctx, client.ObjectKeyFromObject(ar1), &liveAR); err == nil {
						liveAR.Status.Phase = v1alpha1.PhaseRevoked
						_ = fc.Status().Update(ctx, &liveAR)
					}
					return errRequestCancelled
				}
				return errors.New("rpc transport timeout after dispatch")
			}

			if _, err := rec.Reconcile(context.Background(), ctrl.Request{NamespacedName: client.ObjectKeyFromObject(tu1)}); err != nil {
				t.Fatalf("Reconcile(tu1): %v", err)
			}
			// Reset cp-1 version back to v1.11.5 (node is still rebooting / applying image).
			cluster.mu.Lock()
			cluster.versions["10.0.0.1:50000"] = "v1.11.5"
			cluster.mu.Unlock()

			var got1 v1alpha1.TalosUpgrade
			if err := fc.Get(context.Background(), client.ObjectKeyFromObject(tu1), &got1); err != nil {
				t.Fatal(err)
			}
			if got1.Status.Phase != terminalPhase {
				t.Fatalf("expected tu1 %s, got %s (%s)", terminalPhase, got1.Status.Phase, got1.Status.Message)
			}
			if !slices.Contains(got1.Finalizers, TalosUpgradeFinalizer) {
				t.Fatalf("expected tu1 to retain %s finalizer while dispatched node is unverified, got %v", TalosUpgradeFinalizer, got1.Finalizers)
			}

			// Attempt to delete tu1 (simulating an operator or cleanup deleting the
			// cancelled/failed object to bypass the fence).
			if err := fc.Delete(context.Background(), &got1); err != nil {
				t.Fatalf("Delete(tu1): %v", err)
			}

			// Reconciling deleting tu1 retains the finalizer without polling or
			// issuing Talos RPCs — fences are only released by ClearFence.
			resDel1, err := rec.Reconcile(context.Background(), ctrl.Request{NamespacedName: client.ObjectKeyFromObject(tu1)})
			if err != nil {
				t.Fatalf("Reconcile(deleting tu1) while fenced: %v", err)
			}
			if resDel1.RequeueAfter != 0 {
				t.Fatalf("expected deleting tu1 to wait quietly for ClearFence without requeue, got %+v", resDel1)
			}
			var stillAlive v1alpha1.TalosUpgrade
			if err := fc.Get(context.Background(), client.ObjectKeyFromObject(tu1), &stillAlive); err != nil {
				t.Fatalf("expected tu1 to remain in API server while fenced, got %v", err)
			}
			if stillAlive.DeletionTimestamp.IsZero() || !slices.Contains(stillAlive.Finalizers, TalosUpgradeFinalizer) {
				t.Fatalf("expected Deleting tu1 with %s finalizer, got ts=%v finalizers=%v",
					TalosUpgradeFinalizer, stillAlive.DeletionTimestamp, stillAlive.Finalizers)
			}

			// Add an authorized peer upgrade targeting cp-2; it MUST stay blocked because
			// tu1's finalizer kept its fence alive!
			tu2 := addAuthorizedPeerUpgradeOS(t, fc, ac, sa, clk, "op-peer-after-del", "tu-uid-peer-del", "ar-uid-peer-del", "cp-2")
			cluster.upgradeOSHook = nil
			cluster.mu.Lock()
			eventsBefore := len(cluster.events)
			cluster.mu.Unlock()

			resPeer1, err := rec.Reconcile(context.Background(), ctrl.Request{NamespacedName: client.ObjectKeyFromObject(tu2)})
			if err != nil {
				t.Fatalf("Reconcile(tu2) while tu1 deleting & fenced: %v", err)
			}
			if resPeer1.RequeueAfter == 0 {
				t.Fatalf("expected tu2 to requeue while deleting tu1 fence is unresolved, got %+v", resPeer1)
			}
			cluster.mu.Lock()
			eventsAfterBlocked := len(cluster.events)
			cluster.mu.Unlock()
			if eventsAfterBlocked != eventsBefore {
				t.Fatalf("expected zero mutating RPCs for tu2 while deleting tu1 is fenced, got %v", cluster.events[eventsBefore:])
			}

			// Even after cp-1 finishes rebooting with a new BootID and target version v1.12.0,
			// reconciling deleting tu1 MUST NOT automatically drop the finalizer.
			cluster.mu.Lock()
			cluster.bootIDs["10.0.0.1:50000"] = "boot-2-cp1"
			cluster.versions["10.0.0.1:50000"] = "v1.12.0"
			cluster.mu.Unlock()

			resDel2, err := rec.Reconcile(context.Background(), ctrl.Request{NamespacedName: client.ObjectKeyFromObject(tu1)})
			if err != nil {
				t.Fatalf("Reconcile(deleting tu1) after cp-1 healthy: %v", err)
			}
			if resDel2.RequeueAfter != 0 {
				t.Fatalf("expected deleting tu1 to wait for ClearFence without requeue, got %+v", resDel2)
			}
			if err := fc.Get(context.Background(), client.ObjectKeyFromObject(tu1), &stillAlive); err != nil {
				t.Fatalf("expected tu1 to still exist until ClearFence runs, got %v", err)
			}
			if !slices.Contains(stillAlive.Finalizers, TalosUpgradeFinalizer) {
				t.Fatalf("expected %s finalizer retained until ClearFence, got %v", TalosUpgradeFinalizer, stillAlive.Finalizers)
			}

			// Approve and run ClearFence targeting the deleting tu1 -> clears fence,
			// removes finalizer, and lets Kubernetes delete tu1.
			runApprovedClearFence(t, fc, ac, sa, rec, clk, "clear-del-tu1", "tu-uid-clear-del", "ar-uid-clear-del", tu1.Name, endpoints)

			if err := fc.Get(context.Background(), client.ObjectKeyFromObject(tu1), &stillAlive); !apierrors.IsNotFound(err) {
				t.Fatalf("expected tu1 to be deleted after ClearFence removed finalizer, got err=%v finalizers=%v", err, stillAlive.Finalizers)
			}

			// Now peer tu2 proceeds and succeeds.
			resPeer2, err := rec.Reconcile(context.Background(), ctrl.Request{NamespacedName: client.ObjectKeyFromObject(tu2)})
			if err != nil {
				t.Fatalf("Reconcile(tu2) after tu1 deleted: %v", err)
			}
			if resPeer2.RequeueAfter != 0 {
				t.Fatalf("expected tu2 to complete without requeue, got %+v", resPeer2)
			}
			var got2 v1alpha1.TalosUpgrade
			if err := fc.Get(context.Background(), client.ObjectKeyFromObject(tu2), &got2); err != nil {
				t.Fatal(err)
			}
			if got2.Status.Phase != v1alpha1.TalosUpgradePhaseSucceeded {
				t.Fatalf("expected tu2 Succeeded, got %s (%s)", got2.Status.Phase, got2.Status.Message)
			}
		})
	}
}

func ensureClearFenceCatalogGrant(
	t *testing.T,
	fc client.Client,
	ac *v1alpha1.AccessCatalog,
	endpoints map[string]string,
) (string, talos.GrantConfig) {
	t.Helper()
	const grantName = "talos-clear-fence"
	var liveAC v1alpha1.AccessCatalog
	if err := fc.Get(context.Background(), client.ObjectKeyFromObject(ac), &liveAC); err != nil {
		t.Fatal(err)
	}
	for _, g := range liveAC.Spec.Grants {
		if g.Name == grantName {
			cfg, err := talos.ParseConfig(g)
			if err != nil {
				t.Fatal(err)
			}
			return grantName, cfg
		}
	}
	cfgJSON, err := json.Marshal(map[string]any{
		"mode":      "controller",
		"operation": "ClearFence",
		"endpoints": endpoints,
	})
	if err != nil {
		t.Fatal(err)
	}
	liveAC.Spec.Grants = append(liveAC.Spec.Grants, v1alpha1.CatalogGrant{
		Name:            grantName,
		Provider:        talos.ProviderName,
		DefaultDuration: metav1.Duration{Duration: 15 * time.Minute},
		MaxDuration:     metav1.Duration{Duration: 30 * time.Minute},
		Target:          v1alpha1.TargetRequired,
		Config:          &apiextensionsv1.JSON{Raw: cfgJSON},
	})
	for i := range liveAC.Spec.Subjects {
		if !slices.Contains(liveAC.Spec.Subjects[i].Grants, "*") && !slices.Contains(liveAC.Spec.Subjects[i].Grants, grantName) {
			liveAC.Spec.Subjects[i].Grants = append(liveAC.Spec.Subjects[i].Grants, grantName)
		}
	}
	for i := range liveAC.Spec.Approvers {
		if !slices.Contains(liveAC.Spec.Approvers[i].Grants, "*") && !slices.Contains(liveAC.Spec.Approvers[i].Grants, grantName) {
			liveAC.Spec.Approvers[i].Grants = append(liveAC.Spec.Approvers[i].Grants, grantName)
		}
	}
	if err := fc.Update(context.Background(), &liveAC); err != nil {
		t.Fatal(err)
	}
	var liveAP v1alpha1.AccessProvider
	if err := fc.Get(context.Background(), types.NamespacedName{Name: talos.ProviderName}, &liveAP); err != nil {
		t.Fatal(err)
	}
	liveAP.Status.ObservedCatalogUID = string(liveAC.UID)
	liveAP.Status.ObservedCatalogGeneration = liveAC.Generation
	liveAP.Status.Grants = append(liveAP.Status.Grants, v1alpha1.GrantValidationStatus{
		Name:               grantName,
		ObservedCatalogUID: string(liveAC.UID),
		Conditions: []metav1.Condition{{
			Type:               v1alpha1.ConditionAccepted,
			Status:             metav1.ConditionTrue,
			ObservedGeneration: liveAC.Generation,
		}},
	})
	if err := fc.Status().Update(context.Background(), &liveAP); err != nil {
		t.Fatal(err)
	}
	*ac = liveAC
	cfg, err := talos.ParseConfig(liveAC.Spec.Grants[len(liveAC.Spec.Grants)-1])
	if err != nil {
		t.Fatal(err)
	}
	return grantName, cfg
}

func runApprovedClearFence(
	t *testing.T,
	fc client.Client,
	ac *v1alpha1.AccessCatalog,
	sa *corev1.ServiceAccount,
	rec *Reconciler,
	clk time.Time,
	name string,
	uid, arUID types.UID,
	targetUpgrade string,
	endpoints map[string]string,
) *v1alpha1.TalosUpgrade {
	t.Helper()
	grantName, cfg := ensureClearFenceCatalogGrant(t, fc, ac, endpoints)

	cf := &v1alpha1.TalosUpgrade{
		ObjectMeta: metav1.ObjectMeta{
			Name:              name,
			Namespace:         "jita",
			UID:               uid,
			CreationTimestamp: metav1.NewTime(clk),
		},
		Spec: v1alpha1.TalosUpgradeSpec{
			Requester:    v1alpha1.ServiceAccountReference{Namespace: sa.Namespace, Name: sa.Name},
			RequesterUID: string(sa.UID),
			Operation:    v1alpha1.TalosOperationClearFence,
			ClearFence:   &v1alpha1.TalosClearFenceSpec{TargetUpgrade: targetUpgrade},
		},
	}
	if err := fc.Create(context.Background(), cf); err != nil {
		t.Fatal(err)
	}

	ar := &v1alpha1.AccessRequest{
		ObjectMeta: metav1.ObjectMeta{
			Name:      "ar-" + name,
			Namespace: "jita",
			UID:       arUID,
		},
		Spec: v1alpha1.AccessRequestSpec{
			Requester:    v1alpha1.ServiceAccountReference{Namespace: sa.Namespace, Name: sa.Name},
			RequesterUID: string(sa.UID),
			Grant:        grantName,
			Target:       talos.FormatControllerTarget(cf.Name, cf.UID),
			Subject: v1alpha1.SubjectDetails{
				Entry: "upgrader-sub",
				Claims: map[string]v1alpha1.ClaimRecord{
					"username": {Matched: "system:serviceaccount:agents:upgrader"},
				},
			},
			Reason: "clear verified dispatch fence",
		},
	}
	if err := fc.Create(context.Background(), ar); err != nil {
		t.Fatal(err)
	}
	ar.Status.Phase = v1alpha1.PhasePending
	if err := fc.Status().Update(context.Background(), ar); err != nil {
		t.Fatal(err)
	}

	// Step 1: reconcile while Pending gathers read-only os:reader evidence.
	if _, err := rec.Reconcile(context.Background(), ctrl.Request{NamespacedName: client.ObjectKeyFromObject(cf)}); err != nil {
		t.Fatalf("Reconcile(ClearFence evidence): %v", err)
	}
	var cfWithEv v1alpha1.TalosUpgrade
	if err := fc.Get(context.Background(), client.ObjectKeyFromObject(cf), &cfWithEv); err != nil {
		t.Fatal(err)
	}
	if cfWithEv.Status.ClearFence == nil {
		t.Fatalf("expected ClearFence evidence gathered, got nil (phase=%s msg=%q)", cfWithEv.Status.Phase, cfWithEv.Status.Message)
	}
	plan, err := talos.ComputeUpgradePlan(&cfWithEv, cfg)
	if err != nil {
		t.Fatalf("ComputeUpgradePlan(ClearFence): %v", err)
	}

	// Step 2: approve with exact planDigest and transition through talos.Provider.Grant.
	authAt := metav1.NewTime(clk)
	exp := metav1.NewTime(clk.Add(15 * time.Minute))
	ar.Status.Phase = v1alpha1.PhaseGranted
	ar.Status.Provider = talos.ProviderName
	ar.Status.GrantRef = talos.ControllerGrantRef("jita", cf.Name, cf.UID)
	ar.Status.GrantedAt = &authAt
	ar.Status.ExpiresAt = &exp
	confirmFixtureEvidence(t, fc, ar)
	if err := fc.Status().Update(context.Background(), ar); err != nil {
		t.Fatal(err)
	}
	cfWithEv.Status.Phase = v1alpha1.TalosUpgradePhaseAuthorized
	cfWithEv.Status.AccessRequestName = ar.Name
	cfWithEv.Status.AccessRequestUID = ar.UID
	cfWithEv.Status.Grant = grantName
	cfWithEv.Status.ApprovedPlanDigest = plan.Digest
	cfWithEv.Status.ApprovedEndpoints = plan.Endpoints
	cfWithEv.Status.ApprovedEtcdEndpoints = plan.EtcdEndpoints
	cfWithEv.Status.AuthorizedAt = &authAt
	cfWithEv.Status.ExpiresAt = &exp
	if err := fc.Status().Update(context.Background(), &cfWithEv); err != nil {
		t.Fatal(err)
	}

	// Step 3: reconcile executes ClearFence without any Talos RPCs.
	if _, err := rec.Reconcile(context.Background(), ctrl.Request{NamespacedName: client.ObjectKeyFromObject(cf)}); err != nil {
		t.Fatalf("Reconcile(ClearFence execute): %v", err)
	}
	var doneCF v1alpha1.TalosUpgrade
	if err := fc.Get(context.Background(), client.ObjectKeyFromObject(cf), &doneCF); err != nil {
		t.Fatal(err)
	}
	if doneCF.Status.Phase != v1alpha1.TalosUpgradePhaseSucceeded {
		t.Fatalf("expected ClearFence Succeeded, got %s (%s)", doneCF.Status.Phase, doneCF.Status.Message)
	}
	return &doneCF
}

func TestClearFenceOperation(t *testing.T) {
	endpoints := map[string]string{
		"cp-1": "10.0.0.1:50000",
		"cp-2": "10.0.0.2:50000",
	}
	grantCfg := map[string]any{
		"mode":                "controller",
		"operation":           "UpgradeOS",
		"endpoints":           endpoints,
		"allowedImagePattern": `^factory\.talos\.dev/installer/abc:v1\.[0-9]+\.[0-9]+$`,
		"maxMinorStep":        1,
	}

	t.Run("gathers read-only os:reader evidence and executes without any Talos RPCs", func(t *testing.T) {
		fc, tu1, _, ac, sa, cluster, rec, clk := setupFixture(t, fixtureOpts{
			operation: v1alpha1.TalosOperationUpgradeOS,
			nodes:     []string{"cp-1"},
			upgradeOS: &v1alpha1.TalosUpgradeOSSpec{Image: "factory.talos.dev/installer/abc:v1.12.0"},
			grantCfg:  grantCfg,
		})

		// Fail tu1 after UpgradeOS dispatch so it retains an active fence and finalizer.
		cluster.upgradeOSHook = func(_ context.Context, _, _ string, _ v1alpha1.TalosRebootMode) error {
			return errors.New("rpc transport reset mid-upgrade")
		}
		if _, err := rec.Reconcile(context.Background(), ctrl.Request{NamespacedName: client.ObjectKeyFromObject(tu1)}); err != nil {
			t.Fatalf("Reconcile(tu1): %v", err)
		}
		cluster.upgradeOSHook = nil

		// Simulate cp-1 rebooting to v1.12.0 with a new boot ID, healthy services, and kubelet v1.33.5.
		cluster.mu.Lock()
		cluster.bootIDs["10.0.0.1:50000"] = "boot-after-1"
		cluster.versions["10.0.0.1:50000"] = "v1.12.0"
		cluster.events = nil
		cluster.mu.Unlock()
		var k8sNode corev1.Node
		if err := fc.Get(context.Background(), types.NamespacedName{Name: "cp-1"}, &k8sNode); err != nil {
			t.Fatal(err)
		}
		k8sNode.Status.NodeInfo.KubeletVersion = "v1.33.5"
		if err := fc.Status().Update(context.Background(), &k8sNode); err != nil {
			t.Fatal(err)
		}

		// Wrap ClientFactory to record every role requested during evidence gathering and execution.
		var rolesMu sync.Mutex
		var requestedRoles []string
		baseFactory := rec.ClientFactory
		rec.ClientFactory = &hookClientFactory{
			inner: baseFactory,
			onForRole: func(role string) {
				rolesMu.Lock()
				requestedRoles = append(requestedRoles, role)
				rolesMu.Unlock()
			},
		}

		grantName, cfg := ensureClearFenceCatalogGrant(t, fc, ac, endpoints)
		cf := &v1alpha1.TalosUpgrade{
			ObjectMeta: metav1.ObjectMeta{
				Name:              "clear-fence-1",
				Namespace:         "jita",
				UID:               "tu-uid-cf-1",
				CreationTimestamp: metav1.NewTime(clk),
			},
			Spec: v1alpha1.TalosUpgradeSpec{
				Requester:    v1alpha1.ServiceAccountReference{Namespace: sa.Namespace, Name: sa.Name},
				RequesterUID: string(sa.UID),
				Operation:    v1alpha1.TalosOperationClearFence,
				ClearFence:   &v1alpha1.TalosClearFenceSpec{TargetUpgrade: tu1.Name},
			},
		}
		if err := fc.Create(context.Background(), cf); err != nil {
			t.Fatal(err)
		}
		ar := &v1alpha1.AccessRequest{
			ObjectMeta: metav1.ObjectMeta{
				Name:      "ar-clear-fence-1",
				Namespace: "jita",
				UID:       "ar-uid-cf-1",
			},
			Spec: v1alpha1.AccessRequestSpec{
				Requester:    v1alpha1.ServiceAccountReference{Namespace: sa.Namespace, Name: sa.Name},
				RequesterUID: string(sa.UID),
				Grant:        grantName,
				Target:       talos.FormatControllerTarget(cf.Name, cf.UID),
				Subject: v1alpha1.SubjectDetails{
					Entry: "upgrader-sub",
					Claims: map[string]v1alpha1.ClaimRecord{
						"username": {Matched: "system:serviceaccount:agents:upgrader"},
					},
				},
				Reason: "verify cp-1 and clear fence",
			},
		}
		if err := fc.Create(context.Background(), ar); err != nil {
			t.Fatal(err)
		}
		ar.Status.Phase = v1alpha1.PhasePending
		if err := fc.Status().Update(context.Background(), ar); err != nil {
			t.Fatal(err)
		}

		// Reconcile gathers evidence using strictly os:reader.
		if _, err := rec.Reconcile(context.Background(), ctrl.Request{NamespacedName: client.ObjectKeyFromObject(cf)}); err != nil {
			t.Fatalf("Reconcile(evidence): %v", err)
		}
		rolesMu.Lock()
		evRoles := slices.Clone(requestedRoles)
		requestedRoles = nil
		rolesMu.Unlock()
		if len(evRoles) == 0 {
			t.Fatalf("expected os:reader clients for evidence gathering, got %v", evRoles)
		}
		for _, role := range evRoles {
			if role != talos.RoleReader {
				t.Fatalf("expected only os:reader clients during evidence gathering, got %v", evRoles)
			}
		}
		if len(cluster.events) != 0 {
			t.Fatalf("expected zero mutating RPCs during evidence gathering, got %v", cluster.events)
		}

		var cfWithEv v1alpha1.TalosUpgrade
		if err := fc.Get(context.Background(), client.ObjectKeyFromObject(cf), &cfWithEv); err != nil {
			t.Fatal(err)
		}
		ev := cfWithEv.Status.ClearFence
		if ev == nil {
			t.Fatalf("expected status.clearFence populated")
		}
		if ev.TargetUpgrade != tu1.Name || ev.TargetUpgradeUID != tu1.UID || ev.TargetOperation != v1alpha1.TalosOperationUpgradeOS || ev.TargetPhase != v1alpha1.TalosUpgradePhaseFailed {
			t.Fatalf("unexpected ClearFence target metadata: %+v", ev)
		}
		if len(ev.Nodes) != 1 {
			t.Fatalf("expected 1 fenced node in evidence, got %+v", ev.Nodes)
		}
		ne := ev.Nodes[0]
		if ne.Name != "cp-1" || ne.Endpoint != "10.0.0.1:50000" || ne.TalosVersion != "v1.12.0" {
			t.Fatalf("unexpected node evidence version/endpoint: %+v", ne)
		}
		if ne.PreBootID != "boot-1-cp1" || ne.PostBootID != "boot-after-1" || ne.Rebooted == nil || !*ne.Rebooted {
			t.Fatalf("unexpected node evidence boot IDs: %+v", ne)
		}
		if ne.ServiceHealth != "healthy" || ne.KubeNodeReady != "True" || ne.KubeletVersion != "v1.33.5" {
			t.Fatalf("unexpected node evidence service/k8s health: %+v", ne)
		}
		if ev.EtcdMembership == "" || ev.EtcdHealth == "" || ne.EtcdMembership == "" || ne.EtcdHealth == "" {
			t.Fatalf("expected etcd membership & health evidence, got ev=%+v node=%+v", ev, ne)
		}

		// Approval with tampered planDigest must fail validation; matching planDigest succeeds.
		arBad := ar.DeepCopy()
		arBad.Status.Approvals = []v1alpha1.Approval{{
			By:         "kubernetes:alice",
			RecordedBy: "alice",
			Entry:      "alice",
			Claims:     map[string]v1alpha1.ClaimRecord{"username": {Matched: "alice"}},
			PlanDigest: "sha256:0000",
		}}
		if err := talos.ValidateUpgradeBinding(&cfWithEv, arBad, cfg, ""); err == nil {
			t.Fatalf("expected mismatched planDigest to fail validation")
		}

		// Approve with exact planDigest and run ClearFence via Provider.Grant + Reconcile.
		grantedAt := metav1.NewTime(clk)
		ar.Status.Phase = v1alpha1.PhaseApproved
		exp := metav1.NewTime(clk.Add(15 * time.Minute))
		ar.Status.GrantedAt = &grantedAt
		ar.Status.ExpiresAt = &exp
		confirmFixtureEvidence(t, fc, ar)
		if err := fc.Status().Update(context.Background(), ar); err != nil {
			t.Fatal(err)
		}
		grantIdx := len(ac.Spec.Grants) - 1
		if err := rec.talosProvider().Grant(context.Background(), provider.GrantContext{
			Request:   ar,
			Grant:     ac.Spec.Grants[grantIdx],
			ExpiresAt: exp.Time,
		}); err != nil {
			t.Fatalf("talos.Provider.Grant(ClearFence): %v", err)
		}
		ar.Status.Phase = v1alpha1.PhaseGranted
		ar.Status.Provider = talos.ProviderName
		ar.Status.GrantRef = talos.ControllerGrantRef("jita", cf.Name, cf.UID)
		if err := fc.Status().Update(context.Background(), ar); err != nil {
			t.Fatal(err)
		}

		// Execute ClearFence — MUST make zero Talos client calls (not even os:reader)!
		if _, err := rec.Reconcile(context.Background(), ctrl.Request{NamespacedName: client.ObjectKeyFromObject(cf)}); err != nil {
			t.Fatalf("Reconcile(execute ClearFence): %v", err)
		}
		rolesMu.Lock()
		execRoles := slices.Clone(requestedRoles)
		rolesMu.Unlock()
		if len(execRoles) != 0 {
			t.Fatalf("ClearFence execution must not create any Talos client, got roles=%v", execRoles)
		}
		if len(cluster.events) != 0 {
			t.Fatalf("ClearFence execution must not invoke any mutating Talos RPC, got %v", cluster.events)
		}

		var gotCF, gotTarget v1alpha1.TalosUpgrade
		if err := fc.Get(context.Background(), client.ObjectKeyFromObject(cf), &gotCF); err != nil {
			t.Fatal(err)
		}
		if gotCF.Status.Phase != v1alpha1.TalosUpgradePhaseSucceeded {
			t.Fatalf("expected ClearFence Succeeded, got %s (%s)", gotCF.Status.Phase, gotCF.Status.Message)
		}
		if err := fc.Get(context.Background(), client.ObjectKeyFromObject(tu1), &gotTarget); err != nil {
			t.Fatal(err)
		}
		if gotTarget.Status.FenceCleared == nil || gotTarget.Status.FenceCleared.ClearedBy != cf.Name || gotTarget.Status.FenceCleared.ClearedByUID != cf.UID {
			t.Fatalf("expected target FenceCleared recorded, got %+v", gotTarget.Status.FenceCleared)
		}
		if slices.Contains(gotTarget.Finalizers, TalosUpgradeFinalizer) {
			t.Fatalf("expected target finalizer removed after ClearFence, got %v", gotTarget.Finalizers)
		}
		if talos.HasActiveFence(&gotTarget) {
			t.Fatalf("expected target HasActiveFence=false after ClearFence")
		}
	})

	t.Run("records probe errors cleanly when fenced node is unreachable so human can still review", func(t *testing.T) {
		fc, tu1, _, ac, sa, cluster, rec, clk := setupFixture(t, fixtureOpts{
			operation: v1alpha1.TalosOperationUpgradeOS,
			nodes:     []string{"cp-1"},
			upgradeOS: &v1alpha1.TalosUpgradeOSSpec{Image: "factory.talos.dev/installer/abc:v1.12.0"},
			grantCfg:  grantCfg,
		})
		cluster.upgradeOSHook = func(_ context.Context, _, _ string, _ v1alpha1.TalosRebootMode) error {
			return errors.New("node powered off")
		}
		if _, err := rec.Reconcile(context.Background(), ctrl.Request{NamespacedName: client.ObjectKeyFromObject(tu1)}); err != nil {
			t.Fatalf("Reconcile(tu1): %v", err)
		}
		cluster.upgradeOSHook = nil

		cluster.mu.Lock()
		cluster.nodeVersionHook = func(_ context.Context, _ string) (string, error) { return "", errors.New("connection refused") }
		cluster.bootIDHook = func(_ context.Context, _ string) (string, error) { return "", errors.New("connection refused") }
		cluster.serviceErr["10.0.0.1:50000"] = errors.New("connection refused")
		cluster.etcdHealth = EtcdHealth{
			Members:        3,
			HealthyMembers: 2,
			Errors:         []string{"10.0.0.1:50000: etcd endpoint unreachable"},
		}
		cluster.mu.Unlock()

		doneCF := runApprovedClearFence(t, fc, ac, sa, rec, clk, "clear-dead-node", "tu-uid-cf-dead", "ar-uid-cf-dead", tu1.Name, endpoints)
		ev := doneCF.Status.ClearFence
		if ev == nil || len(ev.Nodes) != 1 {
			t.Fatalf("expected 1 node evidence entry, got %+v", ev)
		}
		// Probe failures are recorded as failures, without the probe's
		// error text.
		if ev.Nodes[0].TalosVersion != "error: "+redact.Withheld ||
			ev.Nodes[0].PostBootID != "error: "+redact.Withheld ||
			ev.Nodes[0].ServiceHealth != "unhealthy: "+redact.Withheld ||
			!strings.Contains(ev.EtcdHealth, "2/3 healthy; errors: 1 endpoint error(s)") {
			t.Fatalf("expected probe errors recorded in evidence, got %+v", ev)
		}
		for _, text := range []string{ev.Nodes[0].TalosVersion, ev.Nodes[0].PostBootID, ev.Nodes[0].ServiceHealth, ev.EtcdHealth, ev.Nodes[0].EtcdHealth} {
			if strings.Contains(text, "connection refused") || strings.Contains(text, "unreachable") {
				t.Fatalf("evidence %q publishes probe error text", text)
			}
		}
		var gotTarget v1alpha1.TalosUpgrade
		if err := fc.Get(context.Background(), client.ObjectKeyFromObject(tu1), &gotTarget); err != nil {
			t.Fatal(err)
		}
		if gotTarget.Status.FenceCleared == nil || talos.HasActiveFence(&gotTarget) {
			t.Fatalf("expected fence cleared after human approval despite degraded evidence, got %+v", gotTarget.Status.FenceCleared)
		}
	})

	t.Run("rechecks live authorization after target read and refuses fence write when revoked", func(t *testing.T) {
		fc, tu1, _, ac, sa, cluster, rec, clk := setupFixture(t, fixtureOpts{
			operation: v1alpha1.TalosOperationUpgradeOS,
			nodes:     []string{"cp-1"},
			upgradeOS: &v1alpha1.TalosUpgradeOSSpec{Image: "factory.talos.dev/installer/abc:v1.12.0"},
			grantCfg:  grantCfg,
		})
		cluster.upgradeOSHook = func(_ context.Context, _, _ string, _ v1alpha1.TalosRebootMode) error {
			return errors.New("rpc dropped mid-flight")
		}
		if _, err := rec.Reconcile(context.Background(), ctrl.Request{NamespacedName: client.ObjectKeyFromObject(tu1)}); err != nil {
			t.Fatalf("Reconcile(tu1): %v", err)
		}
		cluster.upgradeOSHook = nil

		grantName, cfg := ensureClearFenceCatalogGrant(t, fc, ac, endpoints)
		cf := &v1alpha1.TalosUpgrade{
			ObjectMeta: metav1.ObjectMeta{
				Name:              "cf-revoke-after-read",
				Namespace:         "jita",
				UID:               "tu-uid-cf-r3-1a",
				CreationTimestamp: metav1.NewTime(clk),
			},
			Spec: v1alpha1.TalosUpgradeSpec{
				Requester:    v1alpha1.ServiceAccountReference{Namespace: sa.Namespace, Name: sa.Name},
				RequesterUID: string(sa.UID),
				Operation:    v1alpha1.TalosOperationClearFence,
				ClearFence:   &v1alpha1.TalosClearFenceSpec{TargetUpgrade: tu1.Name},
			},
		}
		if err := fc.Create(context.Background(), cf); err != nil {
			t.Fatal(err)
		}
		ar := &v1alpha1.AccessRequest{
			ObjectMeta: metav1.ObjectMeta{
				Name:      "ar-cf-revoke-after-read",
				Namespace: "jita",
				UID:       "ar-uid-cf-r3-1a",
			},
			Spec: v1alpha1.AccessRequestSpec{
				Requester:    v1alpha1.ServiceAccountReference{Namespace: sa.Namespace, Name: sa.Name},
				RequesterUID: string(sa.UID),
				Grant:        grantName,
				Target:       talos.FormatControllerTarget(cf.Name, cf.UID),
				Subject: v1alpha1.SubjectDetails{
					Entry:  "upgrader-sub",
					Claims: map[string]v1alpha1.ClaimRecord{"username": {Matched: "system:serviceaccount:agents:upgrader"}},
				},
				Reason: "test live auth recheck after target read",
			},
		}
		if err := fc.Create(context.Background(), ar); err != nil {
			t.Fatal(err)
		}
		ar.Status.Phase = v1alpha1.PhasePending
		if err := fc.Status().Update(context.Background(), ar); err != nil {
			t.Fatal(err)
		}

		// Gather evidence while Pending.
		if _, err := rec.Reconcile(context.Background(), ctrl.Request{NamespacedName: client.ObjectKeyFromObject(cf)}); err != nil {
			t.Fatalf("Reconcile(evidence): %v", err)
		}
		var cfWithEv v1alpha1.TalosUpgrade
		if err := fc.Get(context.Background(), client.ObjectKeyFromObject(cf), &cfWithEv); err != nil {
			t.Fatal(err)
		}
		plan, err := talos.ComputeUpgradePlan(&cfWithEv, cfg)
		if err != nil {
			t.Fatal(err)
		}

		// Authorize ClearFence.
		authAt := metav1.NewTime(clk)
		exp := metav1.NewTime(clk.Add(15 * time.Minute))
		ar.Status.Phase = v1alpha1.PhaseGranted
		ar.Status.Provider = talos.ProviderName
		ar.Status.GrantRef = talos.ControllerGrantRef("jita", cf.Name, cf.UID)
		ar.Status.GrantedAt = &authAt
		ar.Status.ExpiresAt = &exp
		confirmFixtureEvidence(t, fc, ar)
		if err := fc.Status().Update(context.Background(), ar); err != nil {
			t.Fatal(err)
		}
		cfWithEv.Status.Phase = v1alpha1.TalosUpgradePhaseAuthorized
		cfWithEv.Status.AccessRequestName = ar.Name
		cfWithEv.Status.AccessRequestUID = ar.UID
		cfWithEv.Status.Grant = grantName
		cfWithEv.Status.ApprovedPlanDigest = plan.Digest
		cfWithEv.Status.ApprovedEndpoints = plan.Endpoints
		cfWithEv.Status.ApprovedEtcdEndpoints = plan.EtcdEndpoints
		cfWithEv.Status.AuthorizedAt = &authAt
		cfWithEv.Status.ExpiresAt = &exp
		if err := fc.Status().Update(context.Background(), &cfWithEv); err != nil {
			t.Fatal(err)
		}

		// Revoke the AccessRequest right when executeClearFence reads tu1.
		var targetStatusWrites int
		var revokedOnTargetRead bool
		ic := &clearFenceInterceptClient{
			Client: fc,
			onGet: func(ctx context.Context, key client.ObjectKey, obj client.Object) error {
				if err := fc.Get(ctx, key, obj); err != nil {
					return err
				}
				if _, ok := obj.(*v1alpha1.TalosUpgrade); ok && key.Name == tu1.Name && !revokedOnTargetRead {
					revokedOnTargetRead = true
					var liveAR v1alpha1.AccessRequest
					if err := fc.Get(context.Background(), client.ObjectKeyFromObject(ar), &liveAR); err != nil {
						t.Fatalf("get live AR: %v", err)
					}
					liveAR.Status.Phase = v1alpha1.PhaseRevoked
					if err := fc.Status().Update(context.Background(), &liveAR); err != nil {
						t.Fatalf("revoke live AR: %v", err)
					}
				}
				return nil
			},
			onStatusUpdate: func(ctx context.Context, obj client.Object, opts ...client.SubResourceUpdateOption) error {
				if tu, ok := obj.(*v1alpha1.TalosUpgrade); ok && tu.Name == tu1.Name {
					targetStatusWrites++
				}
				return fc.Status().Update(ctx, obj, opts...)
			},
		}
		rec.Client = ic
		rec.APIReader = ic

		if _, err := rec.Reconcile(context.Background(), ctrl.Request{NamespacedName: client.ObjectKeyFromObject(cf)}); err != nil {
			t.Fatalf("Reconcile(execute ClearFence): %v", err)
		}
		if !revokedOnTargetRead {
			t.Fatalf("expected interceptor to observe target read during executeClearFence")
		}
		if targetStatusWrites != 0 {
			t.Fatalf("expected zero target status writes after revocation during target read, got %d", targetStatusWrites)
		}
		var gotCF, gotTarget v1alpha1.TalosUpgrade
		if err := fc.Get(context.Background(), client.ObjectKeyFromObject(cf), &gotCF); err != nil {
			t.Fatal(err)
		}
		if gotCF.Status.Phase != v1alpha1.TalosUpgradePhaseCancelled {
			t.Fatalf("expected ClearFence Cancelled after revocation, got %s (%s)", gotCF.Status.Phase, gotCF.Status.Message)
		}
		if err := fc.Get(context.Background(), client.ObjectKeyFromObject(tu1), &gotTarget); err != nil {
			t.Fatal(err)
		}
		if gotTarget.Status.FenceCleared != nil || !talos.HasActiveFence(&gotTarget) {
			t.Fatalf("expected target fence to remain intact after revoked ClearFence, got FenceCleared=%+v", gotTarget.Status.FenceCleared)
		}
		if !slices.Contains(gotTarget.Finalizers, TalosUpgradeFinalizer) {
			t.Fatalf("expected target finalizer retained after revoked ClearFence, got %v", gotTarget.Finalizers)
		}
	})

	t.Run("rechecks live authorization on conflict retry and bounds write context by grant expiry", func(t *testing.T) {
		fc, tu1, _, ac, sa, cluster, rec, clk := setupFixture(t, fixtureOpts{
			operation: v1alpha1.TalosOperationUpgradeOS,
			nodes:     []string{"cp-1"},
			upgradeOS: &v1alpha1.TalosUpgradeOSSpec{Image: "factory.talos.dev/installer/abc:v1.12.0"},
			grantCfg:  grantCfg,
		})
		cluster.upgradeOSHook = func(_ context.Context, _, _ string, _ v1alpha1.TalosRebootMode) error {
			return errors.New("rpc dropped mid-flight")
		}
		if _, err := rec.Reconcile(context.Background(), ctrl.Request{NamespacedName: client.ObjectKeyFromObject(tu1)}); err != nil {
			t.Fatalf("Reconcile(tu1): %v", err)
		}
		cluster.upgradeOSHook = nil

		grantName, cfg := ensureClearFenceCatalogGrant(t, fc, ac, endpoints)
		cf := &v1alpha1.TalosUpgrade{
			ObjectMeta: metav1.ObjectMeta{
				Name:              "cf-conflict-expire",
				Namespace:         "jita",
				UID:               "tu-uid-cf-r3-1b",
				CreationTimestamp: metav1.NewTime(clk),
			},
			Spec: v1alpha1.TalosUpgradeSpec{
				Requester:    v1alpha1.ServiceAccountReference{Namespace: sa.Namespace, Name: sa.Name},
				RequesterUID: string(sa.UID),
				Operation:    v1alpha1.TalosOperationClearFence,
				ClearFence:   &v1alpha1.TalosClearFenceSpec{TargetUpgrade: tu1.Name},
			},
		}
		if err := fc.Create(context.Background(), cf); err != nil {
			t.Fatal(err)
		}
		ar := &v1alpha1.AccessRequest{
			ObjectMeta: metav1.ObjectMeta{
				Name:      "ar-cf-conflict-expire",
				Namespace: "jita",
				UID:       "ar-uid-cf-r3-1b",
			},
			Spec: v1alpha1.AccessRequestSpec{
				Requester:    v1alpha1.ServiceAccountReference{Namespace: sa.Namespace, Name: sa.Name},
				RequesterUID: string(sa.UID),
				Grant:        grantName,
				Target:       talos.FormatControllerTarget(cf.Name, cf.UID),
				Subject: v1alpha1.SubjectDetails{
					Entry:  "upgrader-sub",
					Claims: map[string]v1alpha1.ClaimRecord{"username": {Matched: "system:serviceaccount:agents:upgrader"}},
				},
				Reason: "test conflict retry auth recheck and expiry-bounded write ctx",
			},
		}
		if err := fc.Create(context.Background(), ar); err != nil {
			t.Fatal(err)
		}
		ar.Status.Phase = v1alpha1.PhasePending
		if err := fc.Status().Update(context.Background(), ar); err != nil {
			t.Fatal(err)
		}

		if _, err := rec.Reconcile(context.Background(), ctrl.Request{NamespacedName: client.ObjectKeyFromObject(cf)}); err != nil {
			t.Fatalf("Reconcile(evidence): %v", err)
		}
		var cfWithEv v1alpha1.TalosUpgrade
		if err := fc.Get(context.Background(), client.ObjectKeyFromObject(cf), &cfWithEv); err != nil {
			t.Fatal(err)
		}
		plan, err := talos.ComputeUpgradePlan(&cfWithEv, cfg)
		if err != nil {
			t.Fatal(err)
		}

		// Use a mutable clock with only 2s remaining (< statusPersistTimeout=10s)
		// so we can assert the writeCtx deadline is bounded by the grant's expiry,
		// and advance past expiry on the first conflict before retry.
		now := clk
		rec.Clock = func() time.Time { return now }
		authAt := metav1.NewTime(now)
		exp := metav1.NewTime(now.Add(2 * time.Second))
		ar.Status.Phase = v1alpha1.PhaseGranted
		ar.Status.Provider = talos.ProviderName
		ar.Status.GrantRef = talos.ControllerGrantRef("jita", cf.Name, cf.UID)
		ar.Status.GrantedAt = &authAt
		ar.Status.ExpiresAt = &exp
		confirmFixtureEvidence(t, fc, ar)
		if err := fc.Status().Update(context.Background(), ar); err != nil {
			t.Fatal(err)
		}
		cfWithEv.Status.Phase = v1alpha1.TalosUpgradePhaseAuthorized
		cfWithEv.Status.AccessRequestName = ar.Name
		cfWithEv.Status.AccessRequestUID = ar.UID
		cfWithEv.Status.Grant = grantName
		cfWithEv.Status.ApprovedPlanDigest = plan.Digest
		cfWithEv.Status.ApprovedEndpoints = plan.Endpoints
		cfWithEv.Status.ApprovedEtcdEndpoints = plan.EtcdEndpoints
		cfWithEv.Status.AuthorizedAt = &authAt
		cfWithEv.Status.ExpiresAt = &exp
		if err := fc.Status().Update(context.Background(), &cfWithEv); err != nil {
			t.Fatal(err)
		}

		var targetReadsAfterConflict, targetWriteAttempts int
		ic := &clearFenceInterceptClient{
			Client: fc,
			onGet: func(ctx context.Context, key client.ObjectKey, obj client.Object) error {
				if _, ok := obj.(*v1alpha1.TalosUpgrade); ok && key.Name == tu1.Name && targetWriteAttempts > 0 {
					targetReadsAfterConflict++
				}
				return fc.Get(ctx, key, obj)
			},
			onStatusUpdate: func(ctx context.Context, obj client.Object, opts ...client.SubResourceUpdateOption) error {
				if tu, ok := obj.(*v1alpha1.TalosUpgrade); ok && tu.Name == tu1.Name {
					targetWriteAttempts++
					deadline, ok := ctx.Deadline()
					if !ok {
						t.Fatalf("expected ClearFence target status update context to have a deadline")
					}
					if rem := time.Until(deadline); rem > 3*time.Second {
						t.Fatalf("expected ClearFence write context bounded by grant expiry (2s), got remaining=%v", rem)
					}
					// Simulate 409 Conflict and revoke the AccessRequest before the retry so
					// attempt 1 re-reads target and rechecks live authorization before writing.
					var liveAR v1alpha1.AccessRequest
					if err := fc.Get(context.Background(), client.ObjectKeyFromObject(ar), &liveAR); err != nil {
						t.Fatalf("get live AR: %v", err)
					}
					liveAR.Status.Phase = v1alpha1.PhaseRevoked
					if err := fc.Status().Update(context.Background(), &liveAR); err != nil {
						t.Fatalf("revoke live AR: %v", err)
					}
					return apierrors.NewConflict(v1alpha1.GroupVersion.WithResource("talosupgrades").GroupResource(), tu.Name, errors.New("stale resourceVersion"))
				}
				return fc.Status().Update(ctx, obj, opts...)
			},
		}
		rec.Client = ic
		rec.APIReader = ic

		if _, err := rec.Reconcile(context.Background(), ctrl.Request{NamespacedName: client.ObjectKeyFromObject(cf)}); err != nil {
			t.Fatalf("Reconcile(execute ClearFence): %v", err)
		}
		if targetReadsAfterConflict < 1 {
			t.Fatalf("expected conflict retry to re-read target before rechecking auth, got %d", targetReadsAfterConflict)
		}
		if targetWriteAttempts != 1 {
			t.Fatalf("expected exactly 1 target status write attempt before conflict+revocation stopped retry, got %d", targetWriteAttempts)
		}
		var gotCF, gotTarget v1alpha1.TalosUpgrade
		if err := fc.Get(context.Background(), client.ObjectKeyFromObject(cf), &gotCF); err != nil {
			t.Fatal(err)
		}
		if gotCF.Status.Phase != v1alpha1.TalosUpgradePhaseCancelled {
			t.Fatalf("expected ClearFence Cancelled after expiry on conflict retry, got %s (%s)", gotCF.Status.Phase, gotCF.Status.Message)
		}
		if err := fc.Get(context.Background(), client.ObjectKeyFromObject(tu1), &gotTarget); err != nil {
			t.Fatal(err)
		}
		if gotTarget.Status.FenceCleared != nil || !talos.HasActiveFence(&gotTarget) {
			t.Fatalf("expected target fence intact after conflict+expiry, got FenceCleared=%+v", gotTarget.Status.FenceCleared)
		}
	})

	t.Run("marks deleting Running target Cancelled in the same status update so peers unblock", func(t *testing.T) {
		fc, tu2, _, ac, sa, _, rec, clk := setupFixture(t, fixtureOpts{
			operation: v1alpha1.TalosOperationUpgradeOS,
			nodes:     []string{"cp-2"},
			upgradeOS: &v1alpha1.TalosUpgradeOSSpec{Image: "factory.talos.dev/installer/abc:v1.12.0"},
			grantCfg:  grantCfg,
		})

		// Create a deleting Running target holding both jita's fence finalizer and an
		// unrelated third-party finalizer (simulating foregroundDeletion or another
		// controller keeping the object present after jita removes its finalizer).
		const otherFinalizer = "example.com/hold-deletion"
		dispatchedAt := metav1.NewTime(clk.Add(-30 * time.Second))
		tu1 := &v1alpha1.TalosUpgrade{
			ObjectMeta: metav1.ObjectMeta{
				Name:              "deleting-running-target",
				Namespace:         "jita",
				UID:               "tu-uid-del-running",
				CreationTimestamp: metav1.NewTime(clk.Add(-time.Minute)),
				Finalizers:        []string{TalosUpgradeFinalizer, otherFinalizer},
			},
			Spec: v1alpha1.TalosUpgradeSpec{
				Requester:    v1alpha1.ServiceAccountReference{Namespace: sa.Namespace, Name: sa.Name},
				RequesterUID: string(sa.UID),
				Operation:    v1alpha1.TalosOperationUpgradeOS,
				Nodes:        []string{"cp-1", "cp-2"},
				UpgradeOS:    &v1alpha1.TalosUpgradeOSSpec{Image: "factory.talos.dev/installer/abc:v1.12.0"},
			},
		}
		if err := fc.Create(context.Background(), tu1); err != nil {
			t.Fatal(err)
		}
		tu1.Status.Phase = v1alpha1.TalosUpgradePhaseRunning
		tu1.Status.CurrentNode = "cp-1"
		tu1.Status.Nodes = []v1alpha1.TalosUpgradeNodeStatus{
			{
				Name:         "cp-1",
				Endpoint:     "10.0.0.1:50000",
				Phase:        v1alpha1.TalosNodePhaseWaitingForReady,
				PreBootID:    "boot-1-cp1",
				NodeIdentity: "node-10.0.0.1",
				HardwareUUID: "uuid-10.0.0.1",
				DispatchedAt: &dispatchedAt,
			},
			{
				Name:     "cp-2",
				Endpoint: "10.0.0.2:50000",
				Phase:    v1alpha1.TalosNodePhasePending,
			},
		}
		if err := fc.Status().Update(context.Background(), tu1); err != nil {
			t.Fatal(err)
		}
		// Mark tu1 for deletion WITHOUT reconciling tu1 first (so its phase is still Running).
		if err := fc.Delete(context.Background(), tu1); err != nil {
			t.Fatal(err)
		}

		// Peer tu2 is blocked while tu1 is Running and fenced.
		resBlocked, err := rec.Reconcile(context.Background(), ctrl.Request{NamespacedName: client.ObjectKeyFromObject(tu2)})
		if err != nil {
			t.Fatalf("Reconcile(tu2 while blocked): %v", err)
		}
		if resBlocked.RequeueAfter == 0 {
			t.Fatalf("expected peer tu2 blocked by deleting Running tu1")
		}

		// Approve and execute ClearFence targeting tu1.
		doneCF := runApprovedClearFence(t, fc, ac, sa, rec, clk, "clear-deleting-running", "tu-uid-cf-del-run", "ar-uid-cf-del-run", tu1.Name, endpoints)
		if doneCF.Status.Phase != v1alpha1.TalosUpgradePhaseSucceeded {
			t.Fatalf("expected ClearFence Succeeded, got %s", doneCF.Status.Phase)
		}

		// Verify tu1 is still in the API (held by otherFinalizer), marked Cancelled with
		// a message naming the ClearFence, has FenceCleared set, pending node Skipped,
		// and jita's finalizer removed.
		var gotTarget v1alpha1.TalosUpgrade
		if err := fc.Get(context.Background(), client.ObjectKeyFromObject(tu1), &gotTarget); err != nil {
			t.Fatalf("expected deleting target still present due to unrelated finalizer: %v", err)
		}
		if gotTarget.Status.FenceCleared == nil || gotTarget.Status.FenceCleared.ClearedBy != doneCF.Name {
			t.Fatalf("expected FenceCleared set by %s, got %+v", doneCF.Name, gotTarget.Status.FenceCleared)
		}
		if gotTarget.Status.Phase != v1alpha1.TalosUpgradePhaseCancelled {
			t.Fatalf("expected deleting Running target terminalized to Cancelled, got %s", gotTarget.Status.Phase)
		}
		if gotTarget.Status.CompletedAt == nil || !strings.Contains(gotTarget.Status.Message, doneCF.Name) {
			t.Fatalf("expected CompletedAt set and message naming ClearFence %q, got CompletedAt=%v Message=%q",
				doneCF.Name, gotTarget.Status.CompletedAt, gotTarget.Status.Message)
		}
		if gotTarget.Status.Nodes[1].Phase != v1alpha1.TalosNodePhaseSkipped {
			t.Fatalf("expected pending node skipped when ClearFence terminalizes target, got %+v", gotTarget.Status.Nodes[1])
		}
		if slices.Contains(gotTarget.Finalizers, TalosUpgradeFinalizer) || !slices.Contains(gotTarget.Finalizers, otherFinalizer) {
			t.Fatalf("expected only jita finalizer removed, got %v", gotTarget.Finalizers)
		}

		// Peer tu2 is now unblocked even though tu1 still remains in the API!
		resUnblocked, err := rec.Reconcile(context.Background(), ctrl.Request{NamespacedName: client.ObjectKeyFromObject(tu2)})
		if err != nil {
			t.Fatalf("Reconcile(tu2 after ClearFence): %v", err)
		}
		if resUnblocked.RequeueAfter != 0 {
			t.Fatalf("expected peer tu2 unblocked immediately after ClearFence, got %+v", resUnblocked)
		}
		var gotPeer v1alpha1.TalosUpgrade
		if err := fc.Get(context.Background(), client.ObjectKeyFromObject(tu2), &gotPeer); err != nil {
			t.Fatal(err)
		}
		if gotPeer.Status.Phase != v1alpha1.TalosUpgradePhaseSucceeded {
			t.Fatalf("expected peer tu2 Succeeded, got %s (%s)", gotPeer.Status.Phase, gotPeer.Status.Message)
		}
	})
}

type clearFenceInterceptClient struct {
	client.Client
	onGet          func(ctx context.Context, key client.ObjectKey, obj client.Object) error
	onStatusUpdate func(ctx context.Context, obj client.Object, opts ...client.SubResourceUpdateOption) error
}

func (c *clearFenceInterceptClient) Get(ctx context.Context, key client.ObjectKey, obj client.Object, opts ...client.GetOption) error {
	if c.onGet != nil {
		return c.onGet(ctx, key, obj)
	}
	return c.Client.Get(ctx, key, obj, opts...)
}

func (c *clearFenceInterceptClient) Status() client.SubResourceWriter {
	if c.onStatusUpdate == nil {
		return c.Client.Status()
	}
	return &clearFenceInterceptStatusWriter{SubResourceWriter: c.Client.Status(), onUpdate: c.onStatusUpdate}
}

type clearFenceInterceptStatusWriter struct {
	client.SubResourceWriter
	onUpdate func(ctx context.Context, obj client.Object, opts ...client.SubResourceUpdateOption) error
}

func (w *clearFenceInterceptStatusWriter) Update(ctx context.Context, obj client.Object, opts ...client.SubResourceUpdateOption) error {
	return w.onUpdate(ctx, obj, opts...)
}
