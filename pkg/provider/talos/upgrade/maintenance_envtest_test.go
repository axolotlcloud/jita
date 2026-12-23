package upgrade

import (
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	admissionregistrationv1 "k8s.io/api/admissionregistration/v1"
	appsv1 "k8s.io/api/apps/v1"
	coordinationv1 "k8s.io/api/coordination/v1"
	corev1 "k8s.io/api/core/v1"
	discoveryv1 "k8s.io/api/discovery/v1"
	policyv1 "k8s.io/api/policy/v1"
	rbacv1 "k8s.io/api/rbac/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/apimachinery/pkg/util/intstr"
	"k8s.io/client-go/rest"
	"k8s.io/utils/ptr"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/envtest"

	"github.com/axolotlcloud/jita/api/v1alpha1"
	"github.com/axolotlcloud/jita/pkg/controller"
	"github.com/axolotlcloud/jita/pkg/maintenance"
	"github.com/axolotlcloud/jita/pkg/provider"
	"github.com/axolotlcloud/jita/pkg/provider/talos"
)

// acceptAllCheckpoints stands in for validated supervised evidence. No
// production code can construct one.
type acceptAllCheckpoints struct {
	mu     sync.Mutex
	seen   []string
	refuse map[string]bool
}

func (a *acceptAllCheckpoints) Acknowledge(_ context.Context, b CheckpointBinding) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.seen = append(a.seen, b.Checkpoint)
	if a.refuse[b.Checkpoint] {
		return errSupervisedEvidenceNotValidated
	}
	return nil
}

func (a *acceptAllCheckpoints) setRefuse(name string, v bool) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.refuse == nil {
		a.refuse = map[string]bool{}
	}
	a.refuse[name] = v
}

type fakeStorage struct {
	mu   sync.Mutex
	snap StorageSnapshot
	err  error
}

func (f *fakeStorage) Observe(context.Context) (StorageSnapshot, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	s := f.snap
	s.ObservedAt = time.Now()
	return s, f.err
}

func (f *fakeStorage) set(fn func(*StorageSnapshot)) {
	f.mu.Lock()
	defer f.mu.Unlock()
	fn(&f.snap)
}

func healthyStorage() StorageSnapshot {
	return StorageSnapshot{
		FSID:            "fsid-1",
		OSDMapEpoch:     100,
		OSDs:            []OSDState{{ID: 0, Up: true, In: true}, {ID: 1, Up: true, In: true}, {ID: 2, Up: true, In: true}},
		QuorumNames:     []string{"a", "b", "c"},
		Flags:           []string{"sortbitwise", "recovery_deletes", "purged_snapdirs", "pglog_hardlimit"},
		PDBStateMapIdle: true,
	}
}

// noTalos fails the test on any Talos client: the rehearsal makes zero Talos
// RPCs.
type noTalos struct{ calls atomic.Int32 }

func (n *noTalos) ForRole(context.Context, string, string, time.Time, []string, []byte) (Client, func(), error) {
	n.calls.Add(1)
	return nil, nil, errors.New("the maintenance rehearsal must not create a Talos client")
}

// liveVerifier reads the AccessRequest and catalog live and reports
// revocation when the test says so or the request is not Granted.
type liveVerifier struct {
	c       client.Client
	revoked atomic.Bool
}

func (v *liveVerifier) VerifyLiveGrant(ctx context.Context, key client.ObjectKey, uid types.UID, _ provider.Provider) (controller.LiveGrantVerification, error) {
	var ar v1alpha1.AccessRequest
	if err := v.c.Get(ctx, key, &ar); err != nil {
		if apierrors.IsNotFound(err) {
			return controller.LiveGrantVerification{Revoked: true, RevokeMessage: "request gone"}, nil
		}
		return controller.LiveGrantVerification{}, err
	}
	var ac v1alpha1.AccessCatalog
	if err := v.c.Get(ctx, types.NamespacedName{Name: v1alpha1.DefaultAccessCatalogName}, &ac); err != nil {
		return controller.LiveGrantVerification{}, err
	}
	out := controller.LiveGrantVerification{Request: &ar, Catalog: &ac}
	for _, g := range ac.Spec.Grants {
		if g.Name == ar.Spec.Grant {
			out.Grant = g
		}
	}
	if ar.UID != uid || out.Grant.Name == "" || v.revoked.Load() || ar.Status.Phase != v1alpha1.PhaseGranted {
		out.Revoked = true
		out.RevokeMessage = "access ended"
		out.RevokeReason = "Test"
	}
	return out, nil
}

// lossyClient performs a write and then reports a lost response, the way a
// timeout after the API server applied the request looks to the sender.
type lossyClient struct {
	client.Client
	loseEvict  atomic.Bool
	dropEvict  atomic.Bool
	losePatch  atomic.Bool
	failPatch  atomic.Bool
	evictCalls atomic.Int32
	// beforeEvict runs before an eviction is sent, with its context.
	beforeEvict func()
}

var errLostResponse = errors.New("response lost")

func (l *lossyClient) Patch(ctx context.Context, obj client.Object, patch client.Patch, opts ...client.PatchOption) error {
	if l.failPatch.Load() {
		return errLostResponse
	}
	err := l.Client.Patch(ctx, obj, patch, opts...)
	if err == nil && l.losePatch.Load() {
		return errLostResponse
	}
	return err
}

func (l *lossyClient) SubResource(sub string) client.SubResourceClient {
	return &lossySub{SubResourceClient: l.Client.SubResource(sub), l: l}
}

type lossySub struct {
	client.SubResourceClient
	l *lossyClient
}

func (s *lossySub) Create(ctx context.Context, obj, sub client.Object, opts ...client.SubResourceCreateOption) error {
	s.l.evictCalls.Add(1)
	if s.l.beforeEvict != nil {
		s.l.beforeEvict()
	}
	if s.l.dropEvict.Load() {
		return errLostResponse
	}
	err := s.SubResourceClient.Create(ctx, obj, sub, opts...)
	if err == nil && s.l.loseEvict.Load() {
		return errLostResponse
	}
	return err
}

// leaseClient intercepts maintenance Lease writes from the reconciler.
type leaseClient struct {
	client.Client
	mu sync.Mutex
	// loseClaim applies the next claim and reports a lost response.
	loseClaim bool
	// dropClaim reports a lost response without applying the next claim and
	// keeps the request so the test can replay it late.
	dropClaim bool
	dropped   *coordinationv1.Lease
	// loseRelease applies the next release and reports a lost response.
	loseRelease bool
}

func (c *leaseClient) Update(ctx context.Context, obj client.Object, opts ...client.UpdateOption) error {
	l, ok := obj.(*coordinationv1.Lease)
	if !ok {
		return c.Client.Update(ctx, obj, opts...)
	}
	claiming := l.Spec.HolderIdentity != nil && *l.Spec.HolderIdentity != "" && l.Annotations[maintenance.AnnotationFence] == ""
	releasing := l.Spec.HolderIdentity != nil && *l.Spec.HolderIdentity == ""
	c.mu.Lock()
	drop := claiming && c.dropClaim
	loseC := claiming && c.loseClaim
	loseR := releasing && c.loseRelease
	if drop {
		c.dropClaim = false
		c.dropped = l.DeepCopy()
	}
	if loseC {
		c.loseClaim = false
	}
	if loseR {
		c.loseRelease = false
	}
	c.mu.Unlock()
	if drop {
		return errLostResponse
	}
	if err := c.Client.Update(ctx, obj, opts...); err != nil {
		return err
	}
	if loseC || loseR {
		return errLostResponse
	}
	return nil
}

func startMaintEnv(t *testing.T) (context.Context, client.Client, *rest.Config, *runtime.Scheme) {
	t.Helper()
	scheme := runtime.NewScheme()
	for _, add := range []func(*runtime.Scheme) error{
		corev1.AddToScheme, appsv1.AddToScheme, policyv1.AddToScheme, coordinationv1.AddToScheme,
		rbacv1.AddToScheme, v1alpha1.AddToScheme, admissionregistrationv1.AddToScheme, discoveryv1.AddToScheme,
	} {
		if err := add(scheme); err != nil {
			t.Fatal(err)
		}
	}
	env := &envtest.Environment{
		CRDDirectoryPaths: []string{filepath.Join("..", "..", "..", "..", "deploy", "crd", "bases")},
	}
	cfg, err := env.Start()
	if err != nil {
		t.Fatalf("start envtest: %v", err)
	}
	t.Cleanup(func() { _ = env.Stop() })
	admin, err := client.New(cfg, client.Options{Scheme: scheme})
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	for _, ns := range []string{"jita", "jita-system", "kube-node-lease", "rook-ceph"} {
		if err := admin.Create(ctx, &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: ns}}); err != nil && !apierrors.IsAlreadyExists(err) {
			t.Fatal(err)
		}
	}
	// The reconciler runs as jita-talos-provider with the shipped base and
	// opt-in RBAC, under the shipped maintenance admission policies.
	deployRoot := filepath.Join("..", "..", "..", "..", "deploy", "providers", "talos")
	applyYAMLManifests(t, ctx, admin,
		filepath.Join(deployRoot, "rbac.yaml"),
		filepath.Join(deployRoot, "validatingadmissionpolicy.yaml"),
		filepath.Join(deployRoot, "maintenance-rehearsal", "rbac.yaml"),
		filepath.Join(deployRoot, "maintenance-rehearsal", "validatingadmissionpolicy.yaml"),
	)
	// The requester creates TalosUpgrades under jita-talosupgrade.
	for _, obj := range []client.Object{
		&rbacv1.ClusterRole{
			ObjectMeta: metav1.ObjectMeta{Name: "maint-test-requester"},
			Rules: []rbacv1.PolicyRule{{
				APIGroups: []string{v1alpha1.GroupVersion.Group}, Resources: []string{"talosupgrades"},
				Verbs: []string{"create", "get", "list"},
			}},
		},
		&rbacv1.ClusterRoleBinding{
			ObjectMeta: metav1.ObjectMeta{Name: "maint-test-requester"},
			RoleRef:    rbacv1.RoleRef{APIGroup: rbacv1.GroupName, Kind: "ClusterRole", Name: "maint-test-requester"},
			Subjects:   []rbacv1.Subject{{Kind: rbacv1.ServiceAccountKind, Name: "upgrader", Namespace: "agents"}},
		},
	} {
		if err := admin.Create(ctx, obj); err != nil && !apierrors.IsAlreadyExists(err) {
			t.Fatal(err)
		}
	}
	if err := admin.Create(ctx, &corev1.ServiceAccount{ObjectMeta: metav1.ObjectMeta{Name: "jita-talos-provider", Namespace: "jita-system"}}); err != nil && !apierrors.IsAlreadyExists(err) {
		t.Fatal(err)
	}
	return ctx, admin, cfg, scheme
}

// scenario is one isolated rehearsal: its own namespaces, Lease, Nodes, and
// workload, sharing the cluster-wide AccessCatalog.
type scenario struct {
	t        *testing.T
	ctx      context.Context
	admin    client.Client
	name     string
	ns       string
	app      string
	target   string
	survivor string
	lease    types.NamespacedName
	grant    v1alpha1.CatalogGrant
	storage  *fakeStorage
	verifier *liveVerifier
	talosF   *noTalos
	gate     *acceptAllCheckpoints
	writer   *lossyClient
	prov     client.Client
	leaseC   *leaseClient
	tu       *v1alpha1.TalosUpgrade
	ar       *v1alpha1.AccessRequest
	// req is the requester client that creates TalosUpgrades.
	req     client.Client
	rsOwner *metav1.OwnerReference
	// noReplace stops the replacement simulation.
	noReplace bool
}

const maintGrantName = "node-rehearsal"

// maintenanceLeaseLabel puts a scenario Lease under the shipped Lease policy.
const maintenanceLeaseLabel = "jita.axolotl.cloud/maintenance-lease"

func maintGrantFor(t *testing.T, endpoints map[string]string) v1alpha1.CatalogGrant {
	return v1alpha1.CatalogGrant{
		Name:            maintGrantName,
		Provider:        talos.ProviderName,
		Target:          v1alpha1.TargetRequired,
		DefaultDuration: metav1.Duration{Duration: 30 * time.Minute},
		MaxDuration:     metav1.Duration{Duration: time.Hour},
		Config: makeRawJSON(t, map[string]any{
			"mode":      "controller",
			"operation": "NodeMaintenance",
			"endpoints": endpoints,
			"nodeMaintenance": map[string]any{
				"procedures":        []string{string(v1alpha1.TalosMaintenanceRehearsalV1)},
				"conflictingGrants": []string{"pod-evict", "node-maintainer"},
			},
		}),
	}
}

func clearLeaseGrant(t *testing.T, endpoints map[string]string) v1alpha1.CatalogGrant {
	return v1alpha1.CatalogGrant{
		Name:            "clear-maintenance-lease",
		Provider:        talos.ProviderName,
		Target:          v1alpha1.TargetRequired,
		DefaultDuration: metav1.Duration{Duration: 15 * time.Minute},
		MaxDuration:     metav1.Duration{Duration: 30 * time.Minute},
		Config: makeRawJSON(t, map[string]any{
			"mode":      "controller",
			"operation": "ClearMaintenanceLease",
			"endpoints": endpoints,
		}),
	}
}

// ensureCatalog writes the catalog with the scenario grants.
func ensureCatalog(t *testing.T, ctx context.Context, admin client.Client, grants ...v1alpha1.CatalogGrant) {
	t.Helper()
	var ac v1alpha1.AccessCatalog
	err := admin.Get(ctx, types.NamespacedName{Name: v1alpha1.DefaultAccessCatalogName}, &ac)
	if apierrors.IsNotFound(err) {
		ac = v1alpha1.AccessCatalog{
			ObjectMeta: metav1.ObjectMeta{Name: v1alpha1.DefaultAccessCatalogName},
			Spec: v1alpha1.AccessCatalogSpec{
				Subjects: []v1alpha1.Subject{{
					Name: "agents", Source: "kubernetes", Grants: []string{"*"},
					When: []v1alpha1.ClaimCondition{{Claim: "username", Values: []string{"system:serviceaccount:agents:upgrader"}}},
				}},
				Approvers: []v1alpha1.Approver{{
					Name: "alice", Source: "kubernetes", Grants: []string{"*"}, Subjects: []string{"*"},
					When: []v1alpha1.ClaimCondition{{Claim: "username", Values: []string{"alice"}}},
				}},
			},
		}
		ac.Spec.Grants = grants
		if err := admin.Create(ctx, &ac); err != nil {
			t.Fatalf("create catalog: %v", err)
		}
		return
	}
	if err != nil {
		t.Fatal(err)
	}
	for _, g := range grants {
		found := false
		for i := range ac.Spec.Grants {
			if ac.Spec.Grants[i].Name == g.Name {
				ac.Spec.Grants[i] = g
				found = true
			}
		}
		if !found {
			ac.Spec.Grants = append(ac.Spec.Grants, g)
		}
	}
	if err := admin.Update(ctx, &ac); err != nil {
		t.Fatalf("update catalog: %v", err)
	}
}

var scenarioIP atomic.Int32

var (
	provMu     sync.Mutex
	provClient client.Client
	reqClient  client.Client
)

// setMaintClients records the impersonated provider and requester clients
// scenarios use, and waits until jita-talosupgrade enforces.
func setMaintClients(t *testing.T, ctx context.Context, cfg *rest.Config, scheme *runtime.Scheme) {
	t.Helper()
	prov := clientAs(t, cfg, scheme, "system:serviceaccount:jita-system:jita-talos-provider", "prov-uid",
		"system:serviceaccounts", "system:serviceaccounts:jita-system")
	req := clientAs(t, cfg, scheme, "system:serviceaccount:agents:upgrader", "sa-uid",
		"system:serviceaccounts", "system:serviceaccounts:agents")
	provMu.Lock()
	provClient, reqClient = prov, req
	provMu.Unlock()
	deadline := time.Now().Add(30 * time.Second)
	for {
		probe := &v1alpha1.TalosUpgrade{
			ObjectMeta: metav1.ObjectMeta{Name: "vap-probe", Namespace: "jita"},
			Spec: v1alpha1.TalosUpgradeSpec{
				Requester: v1alpha1.ServiceAccountReference{Namespace: "agents", Name: "upgrader"}, RequesterUID: "forged",
				Operation: v1alpha1.TalosOperationNodeMaintenance, Nodes: []string{"w1"},
				NodeMaintenance: &v1alpha1.TalosNodeMaintenanceSpec{Procedure: v1alpha1.TalosMaintenanceRehearsalV1},
			},
		}
		err := req.Create(ctx, probe)
		if err != nil && strings.Contains(err.Error(), "ValidatingAdmissionPolicy 'jita-talosupgrade'") {
			return
		}
		if err == nil {
			_ = req.Delete(ctx, probe)
		}
		if time.Now().After(deadline) {
			t.Fatalf("jita-talosupgrade never enforced: %v", err)
		}
		time.Sleep(200 * time.Millisecond)
	}
}

func newScenario(t *testing.T, ctx context.Context, admin client.Client, name string) *scenario {
	t.Helper()
	n := scenarioIP.Add(1)
	provMu.Lock()
	prov, req := provClient, reqClient
	provMu.Unlock()
	s := &scenario{
		prov:   prov,
		req:    req,
		leaseC: &leaseClient{Client: prov},
		t:      t, ctx: ctx, admin: admin, name: name,
		ns: "m-" + name, app: "app-" + name,
		target: name + "-w1", survivor: name + "-w2",
		lease:    types.NamespacedName{Namespace: "jita-system", Name: "lease-" + name},
		storage:  &fakeStorage{snap: healthyStorage()},
		verifier: &liveVerifier{c: admin},
		talosF:   &noTalos{},
		gate:     &acceptAllCheckpoints{},
		writer:   &lossyClient{Client: prov},
	}
	targetIP := fmt.Sprintf("10.9.%d.1", n)
	survivorIP := fmt.Sprintf("10.9.%d.2", n)
	s.grant = maintGrantFor(t, map[string]string{"w1": targetIP + ":50000"})
	ensureCatalog(t, ctx, admin, s.grant)
	for _, ns := range []string{s.ns, s.app} {
		if err := admin.Create(ctx, &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: ns}}); err != nil {
			t.Fatal(err)
		}
	}
	// Each scenario's request namespace gets the shipped provider Role from
	// the jita namespace, so runs stay isolated but use the deployed rules.
	var shipped rbacv1.Role
	if err := admin.Get(ctx, types.NamespacedName{Namespace: "jita", Name: "jita-talos-provider"}, &shipped); err != nil {
		t.Fatal(err)
	}
	if err := admin.Create(ctx, &rbacv1.Role{ObjectMeta: metav1.ObjectMeta{Name: shipped.Name, Namespace: s.ns}, Rules: shipped.Rules}); err != nil {
		t.Fatal(err)
	}
	if err := admin.Create(ctx, &rbacv1.RoleBinding{
		ObjectMeta: metav1.ObjectMeta{Name: shipped.Name, Namespace: s.ns},
		RoleRef:    rbacv1.RoleRef{APIGroup: rbacv1.GroupName, Kind: "Role", Name: shipped.Name},
		Subjects:   []rbacv1.Subject{{Kind: rbacv1.ServiceAccountKind, Name: "jita-talos-provider", Namespace: "jita-system"}},
	}); err != nil {
		t.Fatal(err)
	}
	s.createNode(s.target, targetIP, "boot-"+name)
	s.createNode(s.survivor, survivorIP, "boot2-"+name)
	if err := admin.Create(ctx, &coordinationv1.Lease{
		ObjectMeta: metav1.ObjectMeta{
			Name: s.lease.Name, Namespace: s.lease.Namespace,
			Labels:      map[string]string{maintenanceLeaseLabel: "true"},
			Annotations: map[string]string{maintenance.AnnotationWindow: maintenance.WindowOpen},
		},
	}); err != nil {
		t.Fatal(err)
	}
	s.createWorkload()
	return s
}

func (s *scenario) createNode(name, ip, boot string) {
	s.t.Helper()
	node := &corev1.Node{ObjectMeta: metav1.ObjectMeta{Name: name}}
	if err := s.admin.Create(s.ctx, node); err != nil {
		s.t.Fatal(err)
	}
	node.Status = corev1.NodeStatus{
		Conditions: []corev1.NodeCondition{{Type: corev1.NodeReady, Status: corev1.ConditionTrue}},
		Addresses:  []corev1.NodeAddress{{Type: corev1.NodeInternalIP, Address: ip}},
		NodeInfo:   corev1.NodeSystemInfo{BootID: boot},
	}
	if err := s.admin.Status().Update(s.ctx, node); err != nil {
		s.t.Fatal(err)
	}
	now := metav1.NewMicroTime(time.Now())
	if err := s.admin.Create(s.ctx, &coordinationv1.Lease{
		ObjectMeta: metav1.ObjectMeta{
			Name: name, Namespace: nodeLeaseNamespace,
			OwnerReferences: []metav1.OwnerReference{{APIVersion: "v1", Kind: "Node", Name: name, UID: node.UID}},
		},
		Spec: coordinationv1.LeaseSpec{HolderIdentity: ptr.To(name), RenewTime: &now},
	}); err != nil {
		s.t.Fatal(err)
	}
}

// heartbeat renews the kubelet Leases of both Nodes.
func (s *scenario) heartbeat() {
	s.t.Helper()
	for _, n := range []string{s.target, s.survivor} {
		var l coordinationv1.Lease
		if err := s.admin.Get(s.ctx, types.NamespacedName{Namespace: nodeLeaseNamespace, Name: n}, &l); err != nil {
			s.t.Fatal(err)
		}
		now := metav1.NewMicroTime(time.Now())
		l.Spec.RenewTime = &now
		if err := s.admin.Update(s.ctx, &l); err != nil {
			s.t.Fatal(err)
		}
	}
	// Stand in for the ReplicaSet controller: replace an evicted web-a on the
	// survivor.
	if !s.noReplace && s.rsOwner != nil && !s.podExists(s.app, "web-a") && !s.podExists(s.app, "web-a-r") {
		s.pod("web-a-r", s.survivor, s.rsOwner, nil)
	}
}

func (s *scenario) pod(name, node string, owner *metav1.OwnerReference, mutate func(*corev1.Pod)) *corev1.Pod {
	s.t.Helper()
	p := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: s.app, Labels: map[string]string{"app": "web"}},
		Spec: corev1.PodSpec{
			NodeName:                      node,
			TerminationGracePeriodSeconds: ptr.To[int64](0),
			Containers:                    []corev1.Container{{Name: "c", Image: "example.invalid/web:1"}},
		},
	}
	if owner != nil {
		p.OwnerReferences = []metav1.OwnerReference{*owner}
	}
	if mutate != nil {
		mutate(p)
	}
	if err := s.admin.Create(s.ctx, p); err != nil {
		s.t.Fatalf("create Pod %s: %v", name, err)
	}
	p.Status = corev1.PodStatus{
		Phase:      corev1.PodRunning,
		Conditions: []corev1.PodCondition{{Type: corev1.PodReady, Status: corev1.ConditionTrue}},
	}
	if err := s.admin.Status().Update(s.ctx, p); err != nil {
		s.t.Fatal(err)
	}
	return p
}

// createWorkload makes a two-replica Deployment with one Pod on each Node, a
// PodDisruptionBudget allowing one disruption, and Pods the rehearsal must
// retain on the target: DaemonSet, mirror, Rook, CloudNativePG, and VMI.
func (s *scenario) createWorkload() {
	s.t.Helper()
	ctx, admin := s.ctx, s.admin
	labels := map[string]string{"app": "web"}
	d := &appsv1.Deployment{
		ObjectMeta: metav1.ObjectMeta{Name: "web", Namespace: s.app},
		Spec: appsv1.DeploymentSpec{
			Replicas: ptr.To[int32](2),
			Selector: &metav1.LabelSelector{MatchLabels: labels},
			Template: corev1.PodTemplateSpec{
				ObjectMeta: metav1.ObjectMeta{Labels: labels},
				Spec:       corev1.PodSpec{Containers: []corev1.Container{{Name: "c", Image: "example.invalid/web:1"}}},
			},
		},
	}
	if err := admin.Create(ctx, d); err != nil {
		s.t.Fatal(err)
	}
	d.Status = appsv1.DeploymentStatus{ObservedGeneration: d.Generation, Replicas: 2, UpdatedReplicas: 2, ReadyReplicas: 2, AvailableReplicas: 2}
	if err := admin.Status().Update(ctx, d); err != nil {
		s.t.Fatal(err)
	}
	rs := &appsv1.ReplicaSet{
		ObjectMeta: metav1.ObjectMeta{
			Name: "web-1", Namespace: s.app, Labels: labels,
			OwnerReferences: []metav1.OwnerReference{{APIVersion: "apps/v1", Kind: "Deployment", Name: d.Name, UID: d.UID, Controller: ptr.To(true)}},
		},
		Spec: appsv1.ReplicaSetSpec{Replicas: ptr.To[int32](2), Selector: d.Spec.Selector, Template: d.Spec.Template},
	}
	if err := admin.Create(ctx, rs); err != nil {
		s.t.Fatal(err)
	}
	rsOwner := &metav1.OwnerReference{APIVersion: "apps/v1", Kind: "ReplicaSet", Name: rs.Name, UID: rs.UID, Controller: ptr.To(true)}
	s.rsOwner = rsOwner
	s.pod("web-a", s.target, rsOwner, nil)
	s.pod("web-b", s.survivor, rsOwner, nil)

	pdb := &policyv1.PodDisruptionBudget{
		ObjectMeta: metav1.ObjectMeta{Name: "web", Namespace: s.app},
		Spec:       policyv1.PodDisruptionBudgetSpec{MaxUnavailable: ptr.To(intstr.FromInt32(1)), Selector: &metav1.LabelSelector{MatchLabels: labels}},
	}
	if err := admin.Create(ctx, pdb); err != nil {
		s.t.Fatal(err)
	}
	pdb.Status = policyv1.PodDisruptionBudgetStatus{
		ObservedGeneration: pdb.Generation, DisruptionsAllowed: 1, CurrentHealthy: 2, DesiredHealthy: 1, ExpectedPods: 2,
	}
	if err := admin.Status().Update(ctx, pdb); err != nil {
		s.t.Fatal(err)
	}

	other := func(kind string) *metav1.OwnerReference {
		return &metav1.OwnerReference{APIVersion: "x/v1", Kind: kind, Name: "o", UID: types.UID("uid-" + kind + "-" + s.name), Controller: ptr.To(true)}
	}
	setLabels := func(l map[string]string) func(*corev1.Pod) {
		return func(p *corev1.Pod) { p.Labels = l }
	}
	s.pod("ds", s.target, other("DaemonSet"), setLabels(map[string]string{"app": "ds"}))
	s.pod("mirror", s.target, nil, func(p *corev1.Pod) {
		p.Labels = map[string]string{"app": "static"}
		p.Annotations = map[string]string{corev1.MirrorPodAnnotationKey: "x"}
	})
	s.pod("pg-1", s.target, other("Cluster"), setLabels(map[string]string{"cnpg.io/cluster": "pg", "cnpg.io/instanceRole": "primary"}))
	s.pod("virt-launcher-vm", s.target, other("VirtualMachineInstance"), setLabels(map[string]string{"kubevirt.io": "virt-launcher"}))
	s.pod("osd-"+s.name, s.target, other("ReplicaSet"), func(p *corev1.Pod) {
		p.Namespace = "rook-ceph"
		p.Labels = map[string]string{"app": "rook-ceph-osd"}
	})
}

func (s *scenario) reconciler() *Reconciler {
	return &Reconciler{
		Client:            s.leaseC,
		APIReader:         s.prov,
		UpgradeNamespace:  s.ns,
		GrantVerifier:     s.verifier,
		ClientFactory:     s.talosF,
		PollInterval:      10 * time.Millisecond,
		MaintenanceWrites: true,
		MaintenanceLease:  s.lease,
		StorageObserver:   s.storage,
		MaintenanceClient: s.writer,
		supervised:        s.gate,
	}
}

// propose creates the maintenance TalosUpgrade and its Pending request and
// lets r gather the plan.
func (s *scenario) propose(r *Reconciler) {
	s.t.Helper()
	s.tu = &v1alpha1.TalosUpgrade{
		ObjectMeta: metav1.ObjectMeta{Name: "rehearse", Namespace: s.ns},
		Spec: v1alpha1.TalosUpgradeSpec{
			Requester:       v1alpha1.ServiceAccountReference{Namespace: "agents", Name: "upgrader"},
			RequesterUID:    "sa-uid",
			Operation:       v1alpha1.TalosOperationNodeMaintenance,
			Nodes:           []string{"w1"},
			NodeMaintenance: &v1alpha1.TalosNodeMaintenanceSpec{Procedure: v1alpha1.TalosMaintenanceRehearsalV1},
		},
	}
	if err := s.req.Create(s.ctx, s.tu); err != nil {
		s.t.Fatalf("create TalosUpgrade: %v", err)
	}
	s.ar = &v1alpha1.AccessRequest{
		ObjectMeta: metav1.ObjectMeta{Name: "ar-rehearse", Namespace: s.ns},
		Spec: v1alpha1.AccessRequestSpec{
			Requester:    v1alpha1.ServiceAccountReference{Namespace: "agents", Name: "upgrader"},
			RequesterUID: "sa-uid",
			Subject:      v1alpha1.SubjectDetails{Entry: "agents", Claims: map[string]v1alpha1.ClaimRecord{"username": {Matched: "system:serviceaccount:agents:upgrader"}}},
			Grant:        s.grant.Name,
			Target:       talos.FormatControllerTarget(s.tu.Name, s.tu.UID),
			Duration:     &metav1.Duration{Duration: 30 * time.Minute},
			Reason:       "rehearse node maintenance",
		},
	}
	if err := s.admin.Create(s.ctx, s.ar); err != nil {
		s.t.Fatalf("create AccessRequest: %v", err)
	}
	s.ar.Status.Phase = v1alpha1.PhasePending
	if err := s.admin.Status().Update(s.ctx, s.ar); err != nil {
		s.t.Fatal(err)
	}
	s.reconcile(r)
	s.refresh()
	if maintenancePlan(s.tu) == nil {
		s.t.Fatalf("no plan gathered: %s", s.tu.Status.Message)
	}
}

// approve records an approval bound to the plan digest and grants the
// request through the talos provider, as jita-controller would.
func (s *scenario) approve() {
	s.t.Helper()
	s.refresh()
	cfg, err := talos.ParseConfig(s.grant)
	if err != nil {
		s.t.Fatal(err)
	}
	plan, err := talos.ComputeUpgradePlan(s.tu, cfg)
	if err != nil {
		s.t.Fatalf("ComputeUpgradePlan: %v", err)
	}
	expires := metav1.NewTime(time.Now().Add(30 * time.Minute))
	if err := s.admin.Get(s.ctx, client.ObjectKeyFromObject(s.ar), s.ar); err != nil {
		s.t.Fatal(err)
	}
	s.ar.Status.Approvals = []v1alpha1.Approval{{
		By: "kubernetes:alice", RecordedBy: "alice", Entry: "alice", At: metav1.Now(),
		Claims: map[string]v1alpha1.ClaimRecord{"username": {Matched: "alice"}}, PlanDigest: plan.Digest,
	}}
	s.ar.Status.Phase = v1alpha1.PhaseGranted
	s.ar.Status.Provider = talos.ProviderName
	s.ar.Status.GrantRef = talos.ControllerGrantRef(s.ns, s.tu.Name, s.tu.UID)
	s.ar.Status.ExpiresAt = &expires
	if err := s.admin.Status().Update(s.ctx, s.ar); err != nil {
		s.t.Fatalf("grant AccessRequest: %v", err)
	}
	p := &talos.Provider{Client: s.prov, APIReader: s.prov}
	if err := p.Grant(s.ctx, provider.GrantContext{Request: s.ar, Grant: s.grant, ExpiresAt: expires.Time}); err != nil {
		s.t.Fatalf("talos provider Grant: %v", err)
	}
}

func (s *scenario) refresh() {
	s.t.Helper()
	if err := s.admin.Get(s.ctx, client.ObjectKeyFromObject(s.tu), s.tu); err != nil {
		s.t.Fatal(err)
	}
}

func (s *scenario) reconcile(r *Reconciler) ctrl.Result {
	s.t.Helper()
	s.heartbeat()
	res, err := r.Reconcile(s.ctx, ctrl.Request{NamespacedName: types.NamespacedName{Namespace: s.ns, Name: "rehearse"}})
	if err != nil {
		s.t.Fatalf("Reconcile: %v", err)
	}
	return res
}

// runUntil reconciles until done holds or the budget runs out.
func (s *scenario) runUntil(r *Reconciler, what string, done func(*v1alpha1.TalosUpgrade) bool) {
	s.t.Helper()
	for i := 0; i < 60; i++ {
		s.reconcile(r)
		s.refresh()
		if done(s.tu) {
			return
		}
	}
	run := maintenanceRun(s.tu)
	s.t.Fatalf("%s did not happen; phase=%s message=%q run=%+v", what, s.tu.Status.Phase, s.tu.Status.Message, run)
}

func runState(u *v1alpha1.TalosUpgrade) v1alpha1.TalosMaintenanceRunState {
	if r := maintenanceRun(u); r != nil {
		return r.State
	}
	return ""
}

func stepIs(step string) func(*v1alpha1.TalosUpgrade) bool {
	return func(u *v1alpha1.TalosUpgrade) bool {
		r := maintenanceRun(u)
		return r != nil && r.Step == step && r.ClaimedAt != nil
	}
}

func (s *scenario) node() *corev1.Node {
	s.t.Helper()
	var n corev1.Node
	if err := s.admin.Get(s.ctx, types.NamespacedName{Name: s.target}, &n); err != nil {
		s.t.Fatal(err)
	}
	return &n
}

func (s *scenario) leaseObj() *coordinationv1.Lease {
	s.t.Helper()
	var l coordinationv1.Lease
	if err := s.admin.Get(s.ctx, s.lease, &l); err != nil {
		s.t.Fatal(err)
	}
	return &l
}

func (s *scenario) podExists(ns, name string) bool {
	s.t.Helper()
	var p corev1.Pod
	err := s.admin.Get(s.ctx, types.NamespacedName{Namespace: ns, Name: name}, &p)
	if apierrors.IsNotFound(err) {
		return false
	}
	if err != nil {
		s.t.Fatal(err)
	}
	return p.DeletionTimestamp.IsZero()
}

func (s *scenario) intents(action v1alpha1.TalosMaintenanceAction) []v1alpha1.TalosMaintenanceIntent {
	var out []v1alpha1.TalosMaintenanceIntent
	if r := maintenanceRun(s.tu); r != nil {
		for _, in := range r.Intents {
			if in.Action == action {
				out = append(out, in)
			}
		}
	}
	return out
}

func (s *scenario) assertRetainedPods() {
	s.t.Helper()
	for _, p := range [][2]string{{s.app, "ds"}, {s.app, "mirror"}, {s.app, "pg-1"}, {s.app, "virt-launcher-vm"}, {"rook-ceph", "osd-" + s.name}, {s.app, "web-b"}} {
		if !s.podExists(p[0], p[1]) {
			s.t.Errorf("retained Pod %s/%s was removed", p[0], p[1])
		}
	}
}

func (s *scenario) assertNoTalos() {
	s.t.Helper()
	if n := s.talosF.calls.Load(); n != 0 {
		s.t.Errorf("rehearsal created %d Talos clients, want 0", n)
	}
}

func TestMaintenanceRehearsalEnvtest(t *testing.T) {
	ctx, admin, cfg, scheme := startMaintEnv(t)
	setMaintClients(t, ctx, cfg, scheme)

	t.Run("complete rehearsal with retained Pods and no Talos call", func(t *testing.T) {
		s := newScenario(t, ctx, admin, "complete")
		r := s.reconciler()
		s.propose(r)
		plan := maintenancePlan(s.tu)
		if len(plan.Blockers) != 0 {
			t.Fatalf("plan blockers: %v", plan.Blockers)
		}
		if len(plan.Pinned) != 1 || plan.Pinned[0].Name != "web-a" || plan.Pinned[0].OwnerKind != "Deployment" || len(plan.Pinned[0].PDBs) != 1 {
			t.Fatalf("pinned = %+v", plan.Pinned)
		}
		reasons := map[string]string{}
		for _, p := range plan.Retained {
			reasons[p.Name] = p.Reason
		}
		for name, want := range map[string]string{"ds": retainDaemonSet, "mirror": retainMirror, "pg-1": retainCNPG, "virt-launcher-vm": retainVMI, "osd-complete": retainRook} {
			if reasons[name] != want {
				t.Errorf("retained %s reason = %q, want %q (all: %v)", name, reasons[name], want, reasons)
			}
		}
		if plan.BootID != "boot-complete" || plan.StorageBaseline == nil || plan.Lease.UID == "" {
			t.Fatalf("plan identity: %+v", plan)
		}
		s.approve()
		s.runUntil(r, "completion", func(u *v1alpha1.TalosUpgrade) bool { return u.Status.Phase == v1alpha1.TalosUpgradePhaseSucceeded })

		run := maintenanceRun(s.tu)
		if run.State != v1alpha1.TalosMaintenanceCompleted || run.LeaseReleasedAt == nil || run.EpochRetiredAt == nil || run.RetiringAt == nil {
			t.Fatalf("run not retired: %+v", run)
		}
		for _, a := range []v1alpha1.TalosMaintenanceAction{v1alpha1.TalosMaintenanceCordon, v1alpha1.TalosMaintenanceEvict, v1alpha1.TalosMaintenanceUncordon} {
			got := s.intents(a)
			if len(got) != 1 || got[0].State != v1alpha1.TalosIntentObserved {
				t.Errorf("%s intents = %+v", a, got)
			}
		}
		if s.podExists(s.app, "web-a") {
			t.Error("pinned Pod web-a was not evicted")
		}
		s.assertRetainedPods()
		n := s.node()
		if n.Spec.Unschedulable || n.Annotations[maintenanceMarker] != "" {
			t.Errorf("node left cordoned: unschedulable=%v marker=%q", n.Spec.Unschedulable, n.Annotations[maintenanceMarker])
		}
		l := s.leaseObj()
		if _, held := holderOf(l); held {
			t.Error("Lease still held")
		}
		if l.Annotations[maintenance.AnnotationWindow] != "" {
			t.Error("release did not close the window")
		}
		if _, ok := l.Annotations[maintenance.AnnotationReceiptPrefix+string(s.tu.UID)]; ok {
			t.Error("the run never acknowledged its release receipt")
		}
		if len(s.tu.Finalizers) != 0 {
			t.Errorf("finalizers = %v", s.tu.Finalizers)
		}
		s.assertNoTalos()
		for _, want := range []string{talos.CheckpointPreflight, talos.CheckpointFinal} {
			found := false
			for _, got := range s.gate.seen {
				found = found || got == want
			}
			if !found {
				t.Errorf("checkpoint %s was never asked for (asked: %v)", want, s.gate.seen)
			}
		}
	})

	t.Run("excluded actions are refused at the send boundary", func(t *testing.T) {
		s := newScenario(t, ctx, admin, "excluded")
		r := s.reconciler()
		s.propose(r)
		s.approve()
		s.runUntil(r, "drain step", stepIs(talos.StepDrain))
		plan := maintenancePlan(s.tu)
		mc := &maintCtx{plan: plan}
		mc.proc, _ = talos.LookupMaintenanceProcedure(plan.Procedure)
		auth, err := r.verifyLiveAuthorization(ctx, s.tu)
		if err != nil {
			t.Fatal(err)
		}
		mc.auth = auth
		for _, p := range [][2]string{{"rook-ceph", "osd-excluded"}, {s.app, "pg-1"}, {s.app, "virt-launcher-vm"}, {s.app, "web-b"}, {s.app, "ds"}} {
			var pod corev1.Pod
			if err := admin.Get(ctx, types.NamespacedName{Namespace: p[0], Name: p[1]}, &pod); err != nil {
				t.Fatal(err)
			}
			before := s.writer.evictCalls.Load()
			fake := v1alpha1.TalosMaintenancePinnedPod{Namespace: pod.Namespace, Name: pod.Name, UID: pod.UID}
			out, err := r.sendIntent(ctx, s.tu, mc, r.evictSend(s.tu, plan, fake, &pod, []types.UID{pod.UID}))
			if err != nil {
				t.Fatal(err)
			}
			if out.state != v1alpha1.TalosIntentNotSent || !strings.Contains(out.msg, "not pinned") {
				t.Errorf("evicting %s/%s: state=%s msg=%q", p[0], p[1], out.state, out.msg)
			}
			if s.writer.evictCalls.Load() != before {
				t.Errorf("eviction of %s/%s reached the API server", p[0], p[1])
			}
		}
		// A node the plan does not pin is refused as well.
		var other corev1.Node
		if err := admin.Get(ctx, types.NamespacedName{Name: s.survivor}, &other); err != nil {
			t.Fatal(err)
		}
		out, err := r.sendIntent(ctx, s.tu, mc, r.cordonSend(plan, &other, "x"))
		if err != nil || out.state != v1alpha1.TalosIntentNotSent {
			t.Fatalf("cordon of an unplanned node: state=%s err=%v", out.state, err)
		}
		if err := admin.Get(ctx, types.NamespacedName{Name: s.survivor}, &other); err != nil || other.Spec.Unschedulable {
			t.Fatalf("unplanned node was cordoned: %v", err)
		}
		s.assertRetainedPods()
		s.assertNoTalos()
	})

	t.Run("unexpected placement halts the run", func(t *testing.T) {
		s := newScenario(t, ctx, admin, "placement")
		r := s.reconciler()
		s.propose(r)
		s.approve()
		s.runUntil(r, "drain step", stepIs(talos.StepDrain))
		s.pod("intruder", s.target, &metav1.OwnerReference{APIVersion: "apps/v1", Kind: "ReplicaSet", Name: "x", UID: "x-uid", Controller: ptr.To(true)},
			func(p *corev1.Pod) { p.Labels = map[string]string{"app": "intruder"} })
		s.runUntil(r, "HeldDirty", func(u *v1alpha1.TalosUpgrade) bool { return runState(u) == v1alpha1.TalosMaintenanceHeldDirty })
		if !strings.Contains(strings.Join(maintenanceRun(s.tu).Dirty, ";"), "unexpected Pod") {
			t.Errorf("dirty = %v", maintenanceRun(s.tu).Dirty)
		}
		if !s.podExists(s.app, "web-a") {
			t.Error("halted run still evicted web-a")
		}
		if s.tu.Status.Phase != v1alpha1.TalosUpgradePhaseFailed || !talos.HasActiveFence(s.tu) {
			t.Errorf("held run: phase=%s fenced=%v", s.tu.Status.Phase, talos.HasActiveFence(s.tu))
		}
	})

	t.Run("loss of the storage baseline halts the run", func(t *testing.T) {
		s := newScenario(t, ctx, admin, "storage")
		r := s.reconciler()
		s.propose(r)
		s.approve()
		s.runUntil(r, "drain step", stepIs(talos.StepDrain))
		s.storage.set(func(sn *StorageSnapshot) {
			sn.OSDMapEpoch = 101
			sn.OSDs[1].Up = false
			sn.Flags = append(sn.Flags, "noout")
		})
		s.runUntil(r, "HeldDirty", func(u *v1alpha1.TalosUpgrade) bool { return runState(u) == v1alpha1.TalosMaintenanceHeldDirty })
		if !s.podExists(s.app, "web-a") {
			t.Error("halted run still evicted web-a")
		}
	})

	t.Run("an advancing OSDMap epoch with the same healthy state does not halt", func(t *testing.T) {
		s := newScenario(t, ctx, admin, "epoch")
		r := s.reconciler()
		s.propose(r)
		s.approve()
		s.runUntil(r, "drain step", stepIs(talos.StepDrain))
		s.storage.set(func(sn *StorageSnapshot) { sn.OSDMapEpoch = 140 })
		s.runUntil(r, "completion", func(u *v1alpha1.TalosUpgrade) bool { return u.Status.Phase == v1alpha1.TalosUpgradePhaseSucceeded })
	})

	t.Run("a same-Pod process restart holds the run as HeldUnknown", func(t *testing.T) {
		s := newScenario(t, ctx, admin, "restart")
		r := s.reconciler()
		s.propose(r)
		s.approve()
		s.runUntil(r, "drain step", stepIs(talos.StepDrain))
		restarted := s.reconciler()
		s.runUntil(restarted, "HeldUnknown", func(u *v1alpha1.TalosUpgrade) bool { return runState(u) == v1alpha1.TalosMaintenanceHeldUnknown })
		if !s.podExists(s.app, "web-a") {
			t.Error("restarted process evicted web-a")
		}
		if n := s.node(); !n.Spec.Unschedulable {
			t.Error("restart undid the cordon automatically")
		}
		if _, held := holderOf(s.leaseObj()); !held {
			t.Error("restart released the Lease")
		}
	})

	t.Run("a catalog change between sends stops the run", func(t *testing.T) {
		s := newScenario(t, ctx, admin, "catalog")
		r := s.reconciler()
		s.propose(r)
		s.approve()
		s.runUntil(r, "drain step", stepIs(talos.StepDrain))
		var ac v1alpha1.AccessCatalog
		if err := admin.Get(ctx, types.NamespacedName{Name: v1alpha1.DefaultAccessCatalogName}, &ac); err != nil {
			t.Fatal(err)
		}
		ac.Annotations = map[string]string{"touched": s.name}
		if err := admin.Update(ctx, &ac); err != nil {
			t.Fatal(err)
		}
		s.runUntil(r, "held run", func(u *v1alpha1.TalosUpgrade) bool { return runState(u).IsHeld() })
		ev := s.intents(v1alpha1.TalosMaintenanceEvict)
		if len(ev) != 1 || ev[0].State != v1alpha1.TalosIntentNotSent || !strings.Contains(ev[0].Message, "AccessCatalog changed") {
			t.Fatalf("eviction intent = %+v", ev)
		}
		if runState(s.tu) != v1alpha1.TalosMaintenanceHeldDirty {
			t.Errorf("state = %s, want HeldDirty (the abort's uncordon is refused too)", runState(s.tu))
		}
		if !s.podExists(s.app, "web-a") {
			t.Error("web-a was evicted after the catalog changed")
		}
	})

	t.Run("revocation with effects holds; without effects retires", func(t *testing.T) {
		s := newScenario(t, ctx, admin, "revoke")
		r := s.reconciler()
		s.propose(r)
		s.approve()
		s.runUntil(r, "drain step", stepIs(talos.StepDrain))
		s.verifier.revoked.Store(true)
		s.runUntil(r, "HeldDirty", func(u *v1alpha1.TalosUpgrade) bool { return runState(u) == v1alpha1.TalosMaintenanceHeldDirty })
		if _, held := holderOf(s.leaseObj()); !held {
			t.Error("expiry released the reservation of a dirty run")
		}

		// Revoked before any effect: an armed run with nothing observed retires
		// and releases the Lease.
		q := newScenario(t, ctx, admin, "revokeclean")
		rq := q.reconciler()
		q.propose(rq)
		q.approve()
		q.runUntil(rq, "claimed", stepIs(talos.StepCordon))
		q.storage.set(func(sn *StorageSnapshot) {})
		q.storage.mu.Lock()
		q.storage.err = errors.New("observer down")
		q.storage.mu.Unlock()
		q.reconcile(rq)
		q.verifier.revoked.Store(true)
		q.runUntil(rq, "retired", func(u *v1alpha1.TalosUpgrade) bool { return runState(u) == v1alpha1.TalosMaintenanceCompleted })
		if len(maintenanceRun(q.tu).Intents) != 0 || q.tu.Status.Phase != v1alpha1.TalosUpgradePhaseFailed {
			t.Fatalf("clean revoke: phase=%s run=%+v", q.tu.Status.Phase, maintenanceRun(q.tu))
		}
		if _, held := holderOf(q.leaseObj()); held {
			t.Error("clean revoke kept the Lease")
		}
	})

	t.Run("retirement resumes at every cut without touching a successor", func(t *testing.T) {
		for _, stage := range []string{"retiring", "epoch-retired", "released"} {
			s := newScenario(t, ctx, admin, "cut-"+stage)
			r := s.reconciler()
			crashed := false
			r.retireCut = func(got string) error {
				if got == stage && !crashed {
					crashed = true
					return fmt.Errorf("crash at %s", got)
				}
				return nil
			}
			s.propose(r)
			s.approve()
			for i := 0; i < 60 && !crashed; i++ {
				s.heartbeat()
				_, _ = r.Reconcile(ctx, ctrl.Request{NamespacedName: client.ObjectKeyFromObject(s.tu)})
			}
			if !crashed {
				t.Fatalf("%s: never reached the cut", stage)
			}
			s.refresh()
			epoch := maintenanceRun(s.tu).Epoch
			if stage == "released" {
				// A successor claims the Lease before the old run resumes.
				l := s.leaseObj()
				l.Annotations[maintenance.AnnotationWindow] = maintenance.WindowOpen
				if err := admin.Update(ctx, l); err != nil {
					t.Fatal(err)
				}
				if _, err := maintenance.Claim(ctx, s.prov, s.leaseObj(),
					maintenance.Holder{UpgradeUID: "successor", Upgrade: "x/successor", Incarnation: "s"}, time.Now()); err != nil {
					t.Fatalf("successor claim: %v", err)
				}
			}
			// Expiry during status-only finalization does not stop it.
			s.verifier.revoked.Store(true)
			resumed := s.reconciler()
			s.runUntil(resumed, "completion after "+stage, func(u *v1alpha1.TalosUpgrade) bool {
				return runState(u) == v1alpha1.TalosMaintenanceCompleted
			})
			if s.tu.Status.Phase != v1alpha1.TalosUpgradePhaseSucceeded {
				t.Errorf("%s: phase = %s", stage, s.tu.Status.Phase)
			}
			l := s.leaseObj()
			h, held := holderOf(l)
			if stage == "released" {
				if !held || h.UpgradeUID != "successor" || h.Epoch != epoch+1 {
					t.Errorf("successor holder was disturbed: %+v held=%v", h, held)
				}
			} else if held {
				t.Errorf("%s: Lease still held by %+v", stage, h)
			}
		}
	})

	t.Run("lost responses hold the run and ClearMaintenanceLease settles them", func(t *testing.T) {
		s := newScenario(t, ctx, admin, "lost")
		ensureCatalog(t, ctx, admin, clearLeaseGrant(t, map[string]string{"w1": "10.0.0.1:50000"}))
		r := s.reconciler()
		s.propose(r)
		s.approve()
		s.writer.losePatch.Store(true)
		s.runUntil(r, "HeldUnknown", func(u *v1alpha1.TalosUpgrade) bool { return runState(u) == v1alpha1.TalosMaintenanceHeldUnknown })
		cord := s.intents(v1alpha1.TalosMaintenanceCordon)
		if len(cord) != 1 || cord[0].State != v1alpha1.TalosIntentUnknown {
			t.Fatalf("cordon intent = %+v", cord)
		}
		if n := s.node(); !n.Spec.Unschedulable {
			t.Fatal("the lost cordon did not apply in this test")
		}

		cf := s.clearFence(r)
		ev := cf.Status.ClearFence.Maintenance
		if !ev.HolderLive || !ev.OwnedCordon || len(ev.Intents) != 1 || !ev.Intents[0].Settled {
			t.Fatalf("evidence = %+v", ev)
		}
		if !strings.Contains(strings.Join(ev.Blockers, ";"), "still carries this run's cordon") {
			t.Fatalf("blockers = %v", ev.Blockers)
		}

		// The human finishes the inverse with admin access; a fresh
		// ClearFence then has clean evidence and releases the exact epoch.
		n := s.node()
		n.Spec.Unschedulable = false
		delete(n.Annotations, maintenanceMarker)
		if err := admin.Update(ctx, n); err != nil {
			t.Fatal(err)
		}
		cf2 := s.clearFenceNamed(r, "clear-2")
		if b := cf2.Status.ClearFence.Maintenance.Blockers; len(b) != 0 {
			t.Fatalf("blockers after inverse: %v", b)
		}
		s.grantClearFence(cf2)
		s.reconcileNamed(r, cf2.Name)
		if err := admin.Get(ctx, client.ObjectKeyFromObject(cf2), cf2); err != nil {
			t.Fatal(err)
		}
		if cf2.Status.Phase != v1alpha1.TalosUpgradePhaseSucceeded {
			t.Fatalf("ClearFence phase=%s message=%q", cf2.Status.Phase, cf2.Status.Message)
		}
		s.refresh()
		run := maintenanceRun(s.tu)
		if run.LeaseReleasedAt == nil || s.tu.Status.FenceCleared == nil || len(s.tu.Finalizers) != 0 || talos.HasActiveFence(s.tu) {
			t.Fatalf("target not released: run=%+v finalizers=%v", run, s.tu.Finalizers)
		}
		if len(run.Dirty) == 0 {
			t.Error("dirty record was erased")
		}
		if _, held := holderOf(s.leaseObj()); held {
			t.Error("Lease still held after ClearFence")
		}
	})

	t.Run("a late eviction effect keeps the Lease held", func(t *testing.T) {
		s := newScenario(t, ctx, admin, "late")
		r := s.reconciler()
		s.propose(r)
		s.approve()
		s.writer.loseEvict.Store(true)
		s.runUntil(r, "HeldUnknown", func(u *v1alpha1.TalosUpgrade) bool { return runState(u) == v1alpha1.TalosMaintenanceHeldUnknown })
		ensureCatalog(t, ctx, admin, clearLeaseGrant(t, map[string]string{"w1": "10.0.0.1:50000"}))
		cf := s.clearFence(r)
		ev := cf.Status.ClearFence.Maintenance
		joined := strings.Join(ev.Blockers, ";")
		if !strings.Contains(joined, "ambiguous eviction") {
			t.Fatalf("blockers = %v", ev.Blockers)
		}
		s.grantClearFence(cf)
		s.reconcileNamed(r, cf.Name)
		if err := admin.Get(ctx, client.ObjectKeyFromObject(cf), cf); err != nil {
			t.Fatal(err)
		}
		if cf.Status.Phase != v1alpha1.TalosUpgradePhaseFailed {
			t.Fatalf("ClearFence with an unsettled eviction: phase=%s", cf.Status.Phase)
		}
		if _, held := holderOf(s.leaseObj()); !held {
			t.Error("unsettled eviction released the Lease")
		}
	})

	t.Run("closed gates refuse to arm", func(t *testing.T) {
		s := newScenario(t, ctx, admin, "closed")
		r := s.reconciler()
		r.MaintenanceWrites = false
		s.propose(r)
		s.approve()
		s.runUntil(r, "terminal", func(u *v1alpha1.TalosUpgrade) bool { return u.Status.Phase.IsTerminal() })
		if !strings.Contains(s.tu.Status.Message, "--talos-maintenance-writes") || maintenanceRun(s.tu) != nil {
			t.Errorf("flag gate: phase=%s message=%q", s.tu.Status.Phase, s.tu.Status.Message)
		}

		q := newScenario(t, ctx, admin, "nogate")
		rq := q.reconciler()
		rq.supervised = nil
		q.propose(rq)
		q.approve()
		q.reconcile(rq)
		q.refresh()
		if maintenanceRun(q.tu) != nil || !strings.Contains(q.tu.Status.Message, "not defined and validated") {
			t.Errorf("checkpoint gate: run=%v message=%q", maintenanceRun(q.tu), q.tu.Status.Message)
		}
		if _, held := holderOf(q.leaseObj()); held {
			t.Error("closed checkpoint gate still claimed the Lease")
		}

		o := newScenario(t, ctx, admin, "noceph")
		ro := o.reconciler()
		ro.StorageObserver = nil
		o.propose(ro)
		if b := maintenancePlan(o.tu).Blockers; len(b) == 0 || !strings.Contains(b[0], "storage") {
			t.Fatalf("blockers = %v", b)
		}
		o.approve()
		o.runUntil(ro, "terminal", func(u *v1alpha1.TalosUpgrade) bool { return u.Status.Phase.IsTerminal() })
		if o.tu.Status.Phase != v1alpha1.TalosUpgradePhaseFailed || maintenanceRun(o.tu) != nil {
			t.Errorf("storage gate: phase=%s run=%v", o.tu.Status.Phase, maintenanceRun(o.tu))
		}
		for _, sc := range []*scenario{s, q, o} {
			if n := sc.node(); n.Spec.Unschedulable {
				t.Errorf("%s: closed gate cordoned the node", sc.name)
			}
		}
	})

	t.Run("the opt-in admission policies narrow writes independently of RBAC", func(t *testing.T) {
		s := newScenario(t, ctx, admin, "vap")
		// Give the provider broad RBAC so every denial below comes from the
		// admission policies, not from missing permissions.
		for _, obj := range []client.Object{
			&rbacv1.ClusterRole{
				ObjectMeta: metav1.ObjectMeta{Name: "test-provider-broad"},
				Rules: []rbacv1.PolicyRule{
					{APIGroups: []string{""}, Resources: []string{"nodes", "nodes/status", "pods", "pods/eviction"}, Verbs: []string{"*"}},
					{APIGroups: []string{"coordination.k8s.io"}, Resources: []string{"leases"}, Verbs: []string{"*"}},
				},
			},
			&rbacv1.ClusterRoleBinding{
				ObjectMeta: metav1.ObjectMeta{Name: "test-provider-broad"},
				RoleRef:    rbacv1.RoleRef{APIGroup: rbacv1.GroupName, Kind: "ClusterRole", Name: "test-provider-broad"},
				Subjects:   []rbacv1.Subject{{Kind: rbacv1.ServiceAccountKind, Name: "jita-talos-provider", Namespace: "jita-system"}},
			},
		} {
			if err := admin.Create(ctx, obj); err != nil {
				t.Fatal(err)
			}
		}
		t.Cleanup(func() {
			_ = admin.Delete(ctx, &rbacv1.ClusterRoleBinding{ObjectMeta: metav1.ObjectMeta{Name: "test-provider-broad"}})
			_ = admin.Delete(ctx, &rbacv1.ClusterRole{ObjectMeta: metav1.ObjectMeta{Name: "test-provider-broad"}})
		})
		prov := s.prov
		denied := func(policy string, err error) bool {
			return err != nil && strings.Contains(err.Error(), policy)
		}
		const writes, leaseP = "jita-talos-maintenance-writes", "jita-talos-maintenance-lease"
		deadline := time.Now().Add(15 * time.Second)
		for i := 0; ; i++ {
			labelPatch := jsonPatch([]map[string]any{{"op": "add", "path": "/metadata/labels", "value": map[string]string{"x": fmt.Sprint(i)}}})
			err := prov.Patch(ctx, &corev1.Node{ObjectMeta: metav1.ObjectMeta{Name: s.target}}, labelPatch)
			if denied(writes, err) {
				break
			}
			if time.Now().After(deadline) {
				t.Fatalf("policy never enforced: %v", err)
			}
			time.Sleep(100 * time.Millisecond)
		}
		nodePatches := map[string][]map[string]any{
			"taints":     {{"op": "add", "path": "/spec/taints", "value": []map[string]string{{"key": "k", "effect": "NoSchedule"}}}},
			"finalizers": {{"op": "add", "path": "/metadata/finalizers", "value": []string{"example.com/x"}}},
			"owner":      {{"op": "add", "path": "/metadata/ownerReferences", "value": []map[string]any{{"apiVersion": "v1", "kind": "ConfigMap", "name": "x", "uid": "u"}}}},
			"annotation": {{"op": "add", "path": "/metadata/annotations", "value": map[string]string{"other": "x"}}},
			"providerID": {{"op": "add", "path": "/spec/providerID", "value": "x://y"}},
		}
		for name, ops := range nodePatches {
			if err := prov.Patch(ctx, &corev1.Node{ObjectMeta: metav1.ObjectMeta{Name: s.target}}, jsonPatch(ops)); !denied(writes, err) {
				t.Errorf("Node %s change: %v", name, err)
			}
		}
		n := s.node()
		plan := &v1alpha1.TalosMaintenancePlan{KubeNodeName: n.Name, KubeNodeUID: n.UID}
		if err := s.reconciler().cordonSend(plan, n, "uid/1").do(ctx, prov); err != nil {
			t.Fatalf("cordon as the provider: %v", err)
		}
		n = s.node()
		n.Status.Phase = corev1.NodeRunning
		if err := prov.Status().Update(ctx, n); !denied(writes, err) {
			t.Fatalf("Node status write: %v", err)
		}
		var osd corev1.Pod
		if err := admin.Get(ctx, types.NamespacedName{Namespace: "rook-ceph", Name: "osd-vap"}, &osd); err != nil {
			t.Fatal(err)
		}
		ev := &policyv1.Eviction{ObjectMeta: metav1.ObjectMeta{Name: osd.Name, Namespace: osd.Namespace}}
		if err := prov.SubResource("eviction").Create(ctx, &osd, ev); !denied(writes, err) {
			t.Fatalf("eviction in rook-ceph: %v", err)
		}
		if err := prov.Delete(ctx, &osd); !denied(writes, err) {
			t.Fatalf("Pod delete: %v", err)
		}
		if !s.podExists("rook-ceph", "osd-vap") {
			t.Fatal("the Rook Pod is gone")
		}

		// The maintenance Lease: the provider can't create it or open the
		// window; others can't touch the holder, receipts, or fence.
		mlease := &coordinationv1.Lease{ObjectMeta: metav1.ObjectMeta{Name: maintenance.DefaultLeaseName, Namespace: maintenance.DefaultLeaseNamespace}}
		if err := admin.Create(ctx, mlease.DeepCopy()); !denied(leaseP, err) {
			t.Fatalf("the maintenance Lease was created without its label: %v", err)
		}
		mlease.Labels = map[string]string{maintenanceLeaseLabel: "true"}
		if err := prov.Create(ctx, mlease.DeepCopy()); !denied(leaseP, err) {
			t.Fatalf("provider created the maintenance Lease: %v", err)
		}
		owned := mlease.DeepCopy()
		owned.OwnerReferences = []metav1.OwnerReference{{APIVersion: "v1", Kind: "ConfigMap", Name: "x", UID: "00000000-0000-0000-0000-000000000001"}}
		if err := admin.Create(ctx, owned); !denied(leaseP, err) {
			t.Fatalf("the maintenance Lease was created with an owner: %v", err)
		}
		if err := admin.Create(ctx, mlease); err != nil {
			t.Fatal(err)
		}
		var l coordinationv1.Lease
		get := func() *coordinationv1.Lease {
			if err := admin.Get(ctx, client.ObjectKeyFromObject(mlease), &l); err != nil {
				t.Fatal(err)
			}
			return &l
		}
		open := get()
		open.Annotations = map[string]string{maintenance.AnnotationWindow: maintenance.WindowOpen}
		if err := prov.Update(ctx, open.DeepCopy()); !denied(leaseP, err) {
			t.Fatalf("provider opened the window: %v", err)
		}
		if err := admin.Update(ctx, open); err != nil {
			t.Fatalf("maintainer could not open the window: %v", err)
		}
		forged := get().DeepCopy()
		forged.Spec.HolderIdentity = ptr.To("someone")
		if err := admin.Update(ctx, forged); !denied(leaseP, err) {
			t.Fatalf("a non-provider set the holder: %v", err)
		}
		receipt := get().DeepCopy()
		receipt.Annotations[maintenance.AnnotationReceiptPrefix+"x"] = "1"
		if err := admin.Update(ctx, receipt); !denied(leaseP, err) {
			t.Fatalf("a non-provider forged a receipt: %v", err)
		}
		for name, mutate := range map[string]func(*coordinationv1.Lease){
			"ownerReferences": func(l *coordinationv1.Lease) {
				l.OwnerReferences = []metav1.OwnerReference{{APIVersion: "v1", Kind: "ConfigMap", Name: "x", UID: "00000000-0000-0000-0000-000000000001"}}
			},
			"finalizers": func(l *coordinationv1.Lease) { l.Finalizers = []string{"example.com/keep"} },
			"label":      func(l *coordinationv1.Lease) { l.Labels = nil },
		} {
			for who, c := range map[string]client.Client{"admin": admin, "provider": prov} {
				m := get().DeepCopy()
				mutate(m)
				if err := c.Update(ctx, m); !denied(leaseP, err) {
					t.Errorf("%s changed the Lease %s: %v", who, name, err)
				}
			}
		}
		spec := get().DeepCopy()
		spec.Spec.LeaseDurationSeconds = ptr.To[int32](15)
		if err := admin.Update(ctx, spec); !denied(leaseP, err) {
			t.Fatalf("a non-provider changed the Lease spec: %v", err)
		}

		// The enforcement probe sees the denial on the protected Lease, and
		// fails closed on a Lease the policy does not cover.
		probe := &Reconciler{Client: prov, APIReader: prov}
		if err := probe.probeLeasePolicy(ctx); err != nil {
			t.Fatalf("probe on the protected Lease: %v", err)
		}
		if err := admin.Create(ctx, &coordinationv1.Lease{ObjectMeta: metav1.ObjectMeta{Name: "unprotected", Namespace: "jita-system"}}); err != nil {
			t.Fatal(err)
		}
		probe.MaintenanceLease = types.NamespacedName{Namespace: "jita-system", Name: "unprotected"}
		if err := probe.probeLeasePolicy(ctx); err == nil {
			t.Fatal("the probe accepted a Lease the policy does not protect")
		}

		if _, err := maintenance.Claim(ctx, prov, get(), maintenance.Holder{UpgradeUID: "tu-vap", Upgrade: "x/y", Incarnation: "i"}, time.Now()); err != nil {
			t.Fatalf("provider claim: %v", err)
		}
		if err := admin.Delete(ctx, get().DeepCopy()); !denied(leaseP, err) {
			t.Fatalf("the held Lease was deleted: %v", err)
		}
		ref := maintenance.LeaseRef{Namespace: mlease.Namespace, Name: mlease.Name, UID: get().UID}
		if _, err := maintenance.Release(ctx, prov, prov, ref, "tu-vap", 1, time.Now()); err != nil {
			t.Fatalf("provider release: %v", err)
		}
		if _, ok := get().Annotations[maintenance.AnnotationWindow]; ok {
			t.Fatal("release left the window open")
		}
		if err := admin.Delete(ctx, get().DeepCopy()); !denied(leaseP, err) {
			t.Fatalf("the Lease was deleted with an outstanding receipt: %v", err)
		}
		if err := maintenance.AckReceipt(ctx, prov, prov, ref, "tu-vap", 1); err != nil {
			t.Fatal(err)
		}
		if err := admin.Delete(ctx, get().DeepCopy()); err != nil {
			t.Fatalf("a free Lease without receipts could not be deleted: %v", err)
		}
	})

	t.Run("a bare Pod refuses the target", func(t *testing.T) {
		s := newScenario(t, ctx, admin, "bare")
		s.pod("bare", s.target, nil, func(p *corev1.Pod) { p.Labels = map[string]string{"app": "bare"} })
		r := s.reconciler()
		s.tu = nil
		s.proposeExpectNoPlan(r)
		if !strings.Contains(s.tu.Status.Message, "bare Pod") {
			t.Errorf("message = %q", s.tu.Status.Message)
		}
	})
}

func (s *scenario) proposeExpectNoPlan(r *Reconciler) {
	s.t.Helper()
	defer func() { _ = recover() }()
	tu := &v1alpha1.TalosUpgrade{
		ObjectMeta: metav1.ObjectMeta{Name: "rehearse", Namespace: s.ns},
		Spec: v1alpha1.TalosUpgradeSpec{
			Requester: v1alpha1.ServiceAccountReference{Namespace: "agents", Name: "upgrader"}, RequesterUID: "sa-uid",
			Operation: v1alpha1.TalosOperationNodeMaintenance, Nodes: []string{"w1"},
			NodeMaintenance: &v1alpha1.TalosNodeMaintenanceSpec{Procedure: v1alpha1.TalosMaintenanceRehearsalV1},
		},
	}
	if err := s.req.Create(s.ctx, tu); err != nil {
		s.t.Fatal(err)
	}
	s.tu = tu
	ar := &v1alpha1.AccessRequest{
		ObjectMeta: metav1.ObjectMeta{Name: "ar-rehearse", Namespace: s.ns},
		Spec: v1alpha1.AccessRequestSpec{
			Requester: tu.Spec.Requester, RequesterUID: "sa-uid", Grant: s.grant.Name,
			Subject: v1alpha1.SubjectDetails{Entry: "agents", Claims: map[string]v1alpha1.ClaimRecord{"username": {Matched: "system:serviceaccount:agents:upgrader"}}},
			Target:  talos.FormatControllerTarget(tu.Name, tu.UID), Duration: &metav1.Duration{Duration: 30 * time.Minute}, Reason: "x",
		},
	}
	if err := s.admin.Create(s.ctx, ar); err != nil {
		s.t.Fatal(err)
	}
	ar.Status.Phase = v1alpha1.PhasePending
	if err := s.admin.Status().Update(s.ctx, ar); err != nil {
		s.t.Fatal(err)
	}
	s.reconcile(r)
	s.refresh()
	if maintenancePlan(s.tu) != nil {
		s.t.Fatalf("plan gathered for a node with a bare Pod")
	}
}

// clearFence proposes a ClearMaintenanceLease of the held run and lets r
// gather its evidence.
func (s *scenario) clearFence(r *Reconciler) *v1alpha1.TalosUpgrade {
	return s.clearFenceNamed(r, "clear-1")
}

func (s *scenario) clearFenceNamed(r *Reconciler, name string) *v1alpha1.TalosUpgrade {
	s.t.Helper()
	s.refresh()
	run := maintenanceRun(s.tu)
	cf := &v1alpha1.TalosUpgrade{
		ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: s.ns},
		Spec: v1alpha1.TalosUpgradeSpec{
			Requester: v1alpha1.ServiceAccountReference{Namespace: "agents", Name: "upgrader"}, RequesterUID: "sa-uid",
			Operation: v1alpha1.TalosOperationClearMaintenanceLease,
			ClearMaintenanceLease: &v1alpha1.TalosClearMaintenanceLeaseSpec{
				TargetUpgrade: s.tu.Name,
				LeaseUID:      string(run.Lease.UID), Epoch: run.Epoch,
			},
		},
	}
	if err := s.req.Create(s.ctx, cf); err != nil {
		s.t.Fatal(err)
	}
	ar := &v1alpha1.AccessRequest{
		ObjectMeta: metav1.ObjectMeta{Name: "ar-" + name, Namespace: s.ns},
		Spec: v1alpha1.AccessRequestSpec{
			Requester: cf.Spec.Requester, RequesterUID: "sa-uid", Grant: "clear-maintenance-lease",
			Subject: v1alpha1.SubjectDetails{Entry: "agents", Claims: map[string]v1alpha1.ClaimRecord{"username": {Matched: "system:serviceaccount:agents:upgrader"}}},
			Target:  talos.FormatControllerTarget(cf.Name, cf.UID), Duration: &metav1.Duration{Duration: 15 * time.Minute}, Reason: "clear",
		},
	}
	if err := s.admin.Create(s.ctx, ar); err != nil {
		s.t.Fatal(err)
	}
	ar.Status.Phase = v1alpha1.PhasePending
	if err := s.admin.Status().Update(s.ctx, ar); err != nil {
		s.t.Fatal(err)
	}
	s.reconcileNamed(r, name)
	if err := s.admin.Get(s.ctx, client.ObjectKeyFromObject(cf), cf); err != nil {
		s.t.Fatal(err)
	}
	if cf.Status.ClearFence == nil || cf.Status.ClearFence.Maintenance == nil {
		s.t.Fatalf("no ClearFence evidence: %q", cf.Status.Message)
	}
	return cf
}

func (s *scenario) grantClearFence(cf *v1alpha1.TalosUpgrade) {
	s.t.Helper()
	var ac v1alpha1.AccessCatalog
	if err := s.admin.Get(s.ctx, types.NamespacedName{Name: v1alpha1.DefaultAccessCatalogName}, &ac); err != nil {
		s.t.Fatal(err)
	}
	var grant v1alpha1.CatalogGrant
	for _, g := range ac.Spec.Grants {
		if g.Name == "clear-maintenance-lease" {
			grant = g
		}
	}
	cfg, err := talos.ParseConfig(grant)
	if err != nil {
		s.t.Fatal(err)
	}
	plan, err := talos.ComputeUpgradePlan(cf, cfg)
	if err != nil {
		s.t.Fatalf("ClearFence plan: %v", err)
	}
	var ar v1alpha1.AccessRequest
	if err := s.admin.Get(s.ctx, types.NamespacedName{Namespace: s.ns, Name: "ar-" + cf.Name}, &ar); err != nil {
		s.t.Fatal(err)
	}
	expires := metav1.NewTime(time.Now().Add(15 * time.Minute))
	ar.Status.Approvals = []v1alpha1.Approval{{
		By: "kubernetes:alice", RecordedBy: "alice", Entry: "alice", At: metav1.Now(),
		Claims: map[string]v1alpha1.ClaimRecord{"username": {Matched: "alice"}}, PlanDigest: plan.Digest,
	}}
	ar.Status.Phase = v1alpha1.PhaseGranted
	ar.Status.Provider = talos.ProviderName
	ar.Status.GrantRef = talos.ControllerGrantRef(s.ns, cf.Name, cf.UID)
	ar.Status.ExpiresAt = &expires
	if err := s.admin.Status().Update(s.ctx, &ar); err != nil {
		s.t.Fatal(err)
	}
	s.verifier.revoked.Store(false)
	p := &talos.Provider{Client: s.prov, APIReader: s.prov}
	if err := p.Grant(s.ctx, provider.GrantContext{Request: &ar, Grant: grant, ExpiresAt: expires.Time}); err != nil {
		s.t.Fatalf("grant ClearFence: %v", err)
	}
}

func (s *scenario) reconcileNamed(r *Reconciler, name string) {
	s.t.Helper()
	for i := 0; i < 5; i++ {
		s.heartbeat()
		res, err := r.Reconcile(s.ctx, ctrl.Request{NamespacedName: types.NamespacedName{Namespace: s.ns, Name: name}})
		if err != nil {
			s.t.Fatalf("Reconcile %s: %v", name, err)
		}
		if res.RequeueAfter == 0 {
			return
		}
	}
}

func holderOf(l *coordinationv1.Lease) (maintenance.Holder, bool) {
	h, held, _ := maintenance.HolderOf(l)
	return h, held
}

// expireAndRevoke runs the production end-of-authorization path for the
// request named ar bound to tu: the AccessRequest becomes Expired and the
// Talos provider's Revoke runs, with r's cancellation hook wired as in the
// controller.
func (s *scenario) expireAndRevoke(r *Reconciler, arName string, tu *v1alpha1.TalosUpgrade) {
	s.t.Helper()
	var ar v1alpha1.AccessRequest
	if err := s.admin.Get(s.ctx, types.NamespacedName{Namespace: s.ns, Name: arName}, &ar); err != nil {
		s.t.Fatal(err)
	}
	ar.Status.Phase = v1alpha1.PhaseExpired
	if err := s.admin.Status().Update(s.ctx, &ar); err != nil {
		s.t.Fatal(err)
	}
	p := &talos.Provider{Client: s.prov, APIReader: s.prov, OnRevokeUpgrade: r.Cancel}
	if err := p.Revoke(s.ctx, &ar, talos.ControllerGrantRef(s.ns, tu.Name, tu.UID)); err != nil {
		s.t.Fatalf("Revoke: %v", err)
	}
}

// hookClient lets a test change how one status update or dry-run patch
// behaves, standing in for a lost response or an API server that does not
// enforce a policy.
type hookClient struct {
	client.Client
	// statusUpdate, when set, runs instead of a status update; handled false
	// passes the update through.
	statusUpdate func(ctx context.Context, w client.SubResourceWriter, obj client.Object, opts ...client.SubResourceUpdateOption) (bool, error)
	// allowDryRun answers every dry-run patch and eviction with success.
	allowDryRun atomic.Bool
}

func (c *hookClient) Status() client.SubResourceWriter {
	return &hookStatus{SubResourceWriter: c.Client.Status(), c: c}
}

func isDryRun(opts []client.PatchOption) bool {
	o := &client.PatchOptions{}
	o.ApplyOptions(opts)
	return len(o.DryRun) > 0
}

func (c *hookClient) Patch(ctx context.Context, obj client.Object, patch client.Patch, opts ...client.PatchOption) error {
	if c.allowDryRun.Load() && isDryRun(opts) {
		return nil
	}
	return c.Client.Patch(ctx, obj, patch, opts...)
}

func (c *hookClient) SubResource(sub string) client.SubResourceClient {
	return &hookSub{SubResourceClient: c.Client.SubResource(sub), c: c}
}

type hookSub struct {
	client.SubResourceClient
	c *hookClient
}

func (h *hookSub) Create(ctx context.Context, obj, sub client.Object, opts ...client.SubResourceCreateOption) error {
	o := &client.SubResourceCreateOptions{}
	o.ApplyOptions(opts)
	if h.c.allowDryRun.Load() && len(o.DryRun) > 0 {
		return nil
	}
	return h.SubResourceClient.Create(ctx, obj, sub, opts...)
}

type hookStatus struct {
	client.SubResourceWriter
	c *hookClient
}

func (h *hookStatus) Update(ctx context.Context, obj client.Object, opts ...client.SubResourceUpdateOption) error {
	if h.c.statusUpdate != nil {
		if handled, err := h.c.statusUpdate(ctx, h.SubResourceWriter, obj, opts...); handled {
			return err
		}
	}
	return h.SubResourceWriter.Update(ctx, obj, opts...)
}

func (h *hookStatus) Patch(ctx context.Context, obj client.Object, patch client.Patch, opts ...client.SubResourcePatchOption) error {
	o := &client.SubResourcePatchOptions{}
	o.ApplyOptions(opts)
	if h.c.allowDryRun.Load() && len(o.DryRun) > 0 {
		return nil
	}
	return h.SubResourceWriter.Patch(ctx, obj, patch, opts...)
}
