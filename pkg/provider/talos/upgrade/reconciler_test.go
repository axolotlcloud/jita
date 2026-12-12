package upgrade

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	apiextensionsv1 "k8s.io/apiextensions-apiserver/pkg/apis/apiextensions/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"

	"github.com/axolotlcloud/jita/api/v1alpha1"
	"github.com/axolotlcloud/jita/pkg/provider/talos"
)

type mintRecord struct {
	role      string
	endpoints []string
	expiresAt time.Time
}

type fakeTalosCluster struct {
	mu sync.Mutex

	mints      []mintRecord
	events     []string
	versions   map[string]string
	etcdHealth EtcdHealth
	serviceErr map[string]error

	upgradeOSHook func(ctx context.Context, endpoint, image string, mode v1alpha1.TalosRebootMode) error
	rebootHook    func(ctx context.Context, endpoint string, mode v1alpha1.TalosRebootMode) error
	k8sHook       func(ctx context.Context, endpoint, toVersion string, dryRun bool, maxMinorStep int, maxVersion *talos.Semver) (string, string, error)
	snapshotData  []byte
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

func (c *fakeTalosClient) NodeVersion(_ context.Context, endpoint string) (string, error) {
	c.cluster.mu.Lock()
	defer c.cluster.mu.Unlock()
	v, ok := c.cluster.versions[endpoint]
	if !ok {
		return "", errors.New("unknown endpoint")
	}
	return v, nil
}

func (c *fakeTalosClient) EtcdHealth(_ context.Context, _ []string) (EtcdHealth, error) {
	c.cluster.mu.Lock()
	defer c.cluster.mu.Unlock()
	return c.cluster.etcdHealth, nil
}

func (c *fakeTalosClient) ServicesHealthy(_ context.Context, endpoint string) error {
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
	if ver, err := talos.ExtractImageVersion(image); err == nil {
		c.cluster.mu.Lock()
		c.cluster.versions[endpoint] = ver.String()
		c.cluster.mu.Unlock()
	}
	return nil
}

func (c *fakeTalosClient) UpgradeK8s(ctx context.Context, endpoint, toVersion string, dryRun bool, maxMinorStep int, maxVersion *talos.Semver) (string, string, error) {
	if c.role != talos.RoleAdmin {
		return "", "", errors.New("UpgradeK8s called without os:admin")
	}
	c.cluster.recordEvent("upgradeK8s:" + endpoint)
	if c.cluster.k8sHook != nil {
		return c.cluster.k8sHook(ctx, endpoint, toVersion, dryRun, maxMinorStep, maxVersion)
	}
	return "v1.33.1", "upgraded Kubernetes v1.33.1 -> " + toVersion, nil
}

func (c *fakeTalosClient) Reboot(ctx context.Context, endpoint string, mode v1alpha1.TalosRebootMode) error {
	if c.role != talos.RoleOperator {
		return errors.New("Reboot called without os:operator")
	}
	c.cluster.recordEvent("reboot:" + endpoint + ":" + string(mode))
	if c.cluster.rebootHook != nil {
		return c.cluster.rebootHook(ctx, endpoint, mode)
	}
	return nil
}

func (c *fakeTalosClient) EtcdSnapshot(_ context.Context, endpoint string, dst io.Writer, maxBytes int64) (int64, error) {
	if c.role != talos.RoleEtcdBackup {
		return 0, errors.New("EtcdSnapshot called without os:etcd:backup")
	}
	c.cluster.recordEvent("snapshot:" + endpoint)
	data := c.cluster.snapshotData
	if int64(len(data)) > maxBytes {
		return int64(len(data)), errors.New("exceeded maxBytes")
	}
	n, err := dst.Write(data)
	return int64(n), err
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
	for _, add := range []func(*runtime.Scheme) error{corev1.AddToScheme, v1alpha1.AddToScheme} {
		if err := add(s); err != nil {
			t.Fatal(err)
		}
	}
	return s
}

func readyNode(name string) *corev1.Node {
	return &corev1.Node{
		ObjectMeta: metav1.ObjectMeta{Name: name},
		Status: corev1.NodeStatus{
			Conditions: []corev1.NodeCondition{
				{Type: corev1.NodeReady, Status: corev1.ConditionTrue},
			},
		},
	}
}

type fixtureOpts struct {
	operation       v1alpha1.TalosUpgradeOperation
	nodes           []string
	upgradeOS       *v1alpha1.TalosUpgradeOSSpec
	upgradeK8s      *v1alpha1.TalosUpgradeK8sSpec
	reboot          *v1alpha1.TalosRebootSpec
	snapshot        *v1alpha1.TalosEtcdSnapshotSpec
	grantCfg        map[string]any
	k8sNodes        []client.Object
	etcdSnapshotDir string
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
			Grants: []v1alpha1.CatalogGrant{grant},
		},
	}
	tu := &v1alpha1.TalosUpgrade{
		ObjectMeta: metav1.ObjectMeta{
			Name:              "op-1",
			Namespace:         "jita",
			UID:               "tu-uid-1",
			CreationTimestamp: metav1.NewTime(baseTime),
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
		},
		Status: v1alpha1.TalosUpgradeStatus{
			Phase:             v1alpha1.TalosUpgradePhaseAuthorized,
			AccessRequestName: "ar-1",
			AccessRequestUID:  "ar-uid-1",
			Grant:             grant.Name,
		},
	}
	ar := &v1alpha1.AccessRequest{
		ObjectMeta: metav1.ObjectMeta{
			Name:              "ar-1",
			Namespace:         "jita",
			UID:               "ar-uid-1",
			CreationTimestamp: metav1.NewTime(baseTime.Add(time.Second)),
		},
		Spec: v1alpha1.AccessRequestSpec{
			Grant:        grant.Name,
			Target:       tu.Name,
			Requester:    reqSA,
			RequesterUID: string(sa.UID),
		},
		Status: v1alpha1.AccessRequestStatus{
			Phase:     v1alpha1.PhaseGranted,
			Provider:  talos.ProviderName,
			GrantRef:  talos.ControllerGrantRef(tu.Namespace, tu.Name),
			ExpiresAt: &expires,
		},
	}

	objs := []client.Object{sa, ac, tu, ar}
	if opts.k8sNodes == nil {
		objs = append(objs, readyNode("cp-1"), readyNode("cp-2"))
	} else {
		objs = append(objs, opts.k8sNodes...)
	}

	fc := fake.NewClientBuilder().WithScheme(scheme).WithStatusSubresource(tu, ar).WithObjects(objs...).Build()
	cluster := &fakeTalosCluster{
		versions: map[string]string{
			"10.0.0.1:50000": "v1.11.5",
			"10.0.0.2:50000": "v1.11.5",
		},
		etcdHealth: EtcdHealth{Members: 3, HealthyMembers: 3},
		serviceErr: map[string]error{},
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
			k8sNodes: []client.Object{readyNode("cp-1"), notReady},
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
	cluster.k8sHook = func(_ context.Context, _ string, toVersion string, dryRun bool, maxMinorStep int, maxVersion *talos.Semver) (string, string, error) {
		gotDryRun = dryRun
		gotStep = maxMinorStep
		if maxVersion != nil {
			gotMax = maxVersion.String()
		}
		return "v1.33.2", "dry-run verified Kubernetes v1.33.2 -> " + toVersion, nil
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
		if got.Status.Phase != v1alpha1.TalosUpgradePhaseFailed {
			t.Fatalf("expected Failed after catalog endpoint removal, got %s (%s)", got.Status.Phase, got.Status.Message)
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

	t.Run("Cancel aborts in-flight RPC and preserves Cancelled terminal status", func(t *testing.T) {
		fc, tu, _, _, _, cluster, rec, _ := setupFixture(t, fixtureOpts{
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
		rec.Cancel(tu.UID)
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
