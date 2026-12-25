package talos

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	rbacv1 "k8s.io/api/rbac/v1"
	apiextensionsv1 "k8s.io/apiextensions-apiserver/pkg/apis/apiextensions/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"

	"github.com/axolotlcloud/jita/api/v1alpha1"
	"github.com/axolotlcloud/jita/pkg/provider"
)

func rawJSON(t *testing.T, v any) *apiextensionsv1.JSON {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return &apiextensionsv1.JSON{Raw: b}
}

func TestControllerModeGrantConfigValidation(t *testing.T) {
	endpoints := map[string]string{
		"cp-1": "10.0.0.1:50000",
		"cp-2": "10.0.0.2:50000",
	}
	p := &Provider{}

	validGrants := []struct {
		name  string
		grant v1alpha1.CatalogGrant
	}{
		{
			name: "UpgradeOS",
			grant: v1alpha1.CatalogGrant{
				Name:   "talos-upgrade-os",
				Target: v1alpha1.TargetRequired,
				Config: rawJSON(t, map[string]any{
					"mode":                "controller",
					"operation":           "UpgradeOS",
					"endpoints":           endpoints,
					"allowedImagePattern": `^factory\.talos\.dev/installer/[a-f0-9]{64}:v1\.(11|12)\.[0-9]+$`,
					"maxMinorStep":        1,
					"maxVersion":          "v1.12.9",
					"allowPowercycle":     true,
				}),
			},
		},
		{
			name: "UpgradeK8s",
			grant: v1alpha1.CatalogGrant{
				Name:   "talos-upgrade-k8s",
				Target: v1alpha1.TargetRequired,
				Config: rawJSON(t, map[string]any{
					"mode":         "controller",
					"operation":    "UpgradeK8s",
					"endpoints":    endpoints,
					"maxMinorStep": 1,
					"maxVersion":   "v1.34.9",
				}),
			},
		},
		{
			name: "Reboot",
			grant: v1alpha1.CatalogGrant{
				Name:   "talos-reboot",
				Target: v1alpha1.TargetRequired,
				Config: rawJSON(t, map[string]any{
					"mode":            "controller",
					"operation":       "Reboot",
					"endpoints":       map[string]string{"worker-1": "10.0.0.10:50000"},
					"etcdEndpoints":   endpoints,
					"allowPowercycle": true,
				}),
			},
		},
		{
			name: "EtcdSnapshot",
			grant: v1alpha1.CatalogGrant{
				Name:   "talos-etcd-snapshot",
				Target: v1alpha1.TargetRequired,
				Config: rawJSON(t, map[string]any{
					"mode":             "controller",
					"operation":        "EtcdSnapshot",
					"endpoints":        endpoints,
					"maxSnapshotBytes": 64 * 1024 * 1024,
				}),
			},
		},
	}

	for _, tc := range validGrants {
		t.Run("valid/"+tc.name, func(t *testing.T) {
			if err := p.ValidateGrantConfig(context.Background(), tc.grant); err != nil {
				t.Fatalf("ValidateGrantConfig(%s): %v", tc.name, err)
			}
		})
	}

	invalidGrants := []struct {
		name    string
		grant   v1alpha1.CatalogGrant
		wantErr string
	}{
		{
			name: "TargetNone rejected in controller mode",
			grant: v1alpha1.CatalogGrant{
				Name:   "bad-target",
				Target: v1alpha1.TargetNone,
				Config: rawJSON(t, map[string]any{
					"mode":      "controller",
					"operation": "Reboot",
					"endpoints": endpoints,
				}),
			},
			wantErr: "target: Required",
		},
		{
			name: "roles rejected in controller mode",
			grant: v1alpha1.CatalogGrant{
				Name:   "bad-roles",
				Target: v1alpha1.TargetRequired,
				Config: rawJSON(t, map[string]any{
					"mode":      "controller",
					"operation": "Reboot",
					"roles":     []string{"os:operator"},
					"endpoints": endpoints,
				}),
			},
			wantErr: "forbids config.roles",
		},
		{
			name: "unknown operation rejected",
			grant: v1alpha1.CatalogGrant{
				Name:   "bad-op",
				Target: v1alpha1.TargetRequired,
				Config: rawJSON(t, map[string]any{
					"mode":      "controller",
					"operation": "Reset",
					"endpoints": endpoints,
				}),
			},
			wantErr: "requires config.operation",
		},
		{
			name: "UpgradeOS requires anchored allowedImagePattern",
			grant: v1alpha1.CatalogGrant{
				Name:   "unanchored-image",
				Target: v1alpha1.TargetRequired,
				Config: rawJSON(t, map[string]any{
					"mode":                "controller",
					"operation":           "UpgradeOS",
					"endpoints":           endpoints,
					"allowedImagePattern": `factory\.talos\.dev/installer/.*`,
				}),
			},
			wantErr: "anchored with ^ and $",
		},
		{
			name: "UpgradeOS rejects maxMinorStep > 1",
			grant: v1alpha1.CatalogGrant{
				Name:   "bad-step",
				Target: v1alpha1.TargetRequired,
				Config: rawJSON(t, map[string]any{
					"mode":                "controller",
					"operation":           "UpgradeOS",
					"endpoints":           endpoints,
					"allowedImagePattern": `^factory\.talos\.dev/installer/abc:v1\.[0-9]+\.[0-9]+$`,
					"maxMinorStep":        2,
				}),
			},
			wantErr: "maxMinorStep must be 0 or 1",
		},
		{
			name: "UpgradeK8s forbids allowedImagePattern",
			grant: v1alpha1.CatalogGrant{
				Name:   "k8s-custom-image",
				Target: v1alpha1.TargetRequired,
				Config: rawJSON(t, map[string]any{
					"mode":                "controller",
					"operation":           "UpgradeK8s",
					"endpoints":           endpoints,
					"allowedImagePattern": `^evil\.example/.*$`,
				}),
			},
			wantErr: "forbids config.allowedImagePattern",
		},
		{
			name: "EtcdSnapshot rejects excessive maxSnapshotBytes",
			grant: v1alpha1.CatalogGrant{
				Name:   "huge-snap",
				Target: v1alpha1.TargetRequired,
				Config: rawJSON(t, map[string]any{
					"mode":             "controller",
					"operation":        "EtcdSnapshot",
					"endpoints":        endpoints,
					"maxSnapshotBytes": MaxAllowedSnapshotBytes + 1,
				}),
			},
			wantErr: "maxSnapshotBytes",
		},
		{
			name: "invalid etcdEndpoints rejected",
			grant: v1alpha1.CatalogGrant{
				Name:   "bad-etcd-ep",
				Target: v1alpha1.TargetRequired,
				Config: rawJSON(t, map[string]any{
					"mode":          "controller",
					"operation":     "Reboot",
					"endpoints":     endpoints,
					"etcdEndpoints": map[string]string{"cp-1": "http://bad-scheme:50000"},
				}),
			},
			wantErr: "config.etcdEndpoints",
		},
		{
			name: "cert mode rejects controller fields",
			grant: v1alpha1.CatalogGrant{
				Name:   "cert-with-op",
				Target: v1alpha1.TargetNone,
				Config: rawJSON(t, map[string]any{
					"roles":     []string{"os:reader"},
					"operation": "Reboot",
					"endpoints": endpoints,
				}),
			},
			wantErr: "forbids controller-mode fields",
		},
	}

	for _, tc := range invalidGrants {
		t.Run("invalid/"+tc.name, func(t *testing.T) {
			err := p.ValidateGrantConfig(context.Background(), tc.grant)
			if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("expected error containing %q, got %v", tc.wantErr, err)
			}
		})
	}
}

func TestValidateUpgradeBindingAndGuardrails(t *testing.T) {
	baseTime := time.Date(2026, 12, 12, 12, 0, 0, 0, time.UTC)
	reqSA := v1alpha1.ServiceAccountReference{Namespace: "agents", Name: "upgrader"}
	endpoints := map[string]string{
		"cp-1": "10.0.0.1:50000",
		"cp-2": "10.0.0.2:50000",
	}

	makeGrant := func(cfgMap map[string]any) GrantConfig {
		t.Helper()
		g := v1alpha1.CatalogGrant{
			Name:   "g",
			Target: v1alpha1.TargetRequired,
			Config: rawJSON(t, cfgMap),
		}
		cfg, err := ParseConfig(g)
		if err != nil {
			t.Fatalf("ParseConfig: %v", err)
		}
		return cfg
	}

	osCfg := makeGrant(map[string]any{
		"mode":                "controller",
		"operation":           "UpgradeOS",
		"endpoints":           endpoints,
		"allowedImagePattern": `^factory\.talos\.dev/installer/abc:v1\.(11|12)\.[0-9]+$`,
		"maxVersion":          "v1.12.2",
	})
	rebootCfg := makeGrant(map[string]any{
		"mode":      "controller",
		"operation": "Reboot",
		"endpoints": endpoints,
	})
	snapCfg := makeGrant(map[string]any{
		"mode":      "controller",
		"operation": "EtcdSnapshot",
		"endpoints": endpoints,
	})

	baseAR := &v1alpha1.AccessRequest{
		ObjectMeta: metav1.ObjectMeta{
			Name:              "ar-1",
			Namespace:         "jita",
			UID:               "ar-uid-1",
			CreationTimestamp: metav1.NewTime(baseTime.Add(5 * time.Second)),
		},
		Spec: v1alpha1.AccessRequestSpec{
			Grant:        "g",
			Target:       FormatControllerTarget("upg-1", "tu-uid-1"),
			Requester:    reqSA,
			RequesterUID: "sa-uid-1",
		},
	}

	baseTU := func() *v1alpha1.TalosUpgrade {
		return &v1alpha1.TalosUpgrade{
			ObjectMeta: metav1.ObjectMeta{
				Name:              "upg-1",
				Namespace:         "jita",
				UID:               "tu-uid-1",
				CreationTimestamp: metav1.NewTime(baseTime),
			},
			Spec: v1alpha1.TalosUpgradeSpec{
				Requester:    reqSA,
				RequesterUID: "sa-uid-1",
				Operation:    v1alpha1.TalosOperationUpgradeOS,
				Nodes:        []string{"cp-1", "cp-2"},
				UpgradeOS: &v1alpha1.TalosUpgradeOSSpec{
					Image:      "factory.talos.dev/installer/abc:v1.12.0",
					RebootMode: v1alpha1.TalosRebootModeDefault,
				},
			},
		}
	}

	if err := ValidateUpgradeBinding(baseTU(), baseAR, osCfg, ""); err != nil {
		t.Fatalf("expected valid binding, got: %v", err)
	}

	t.Run("requester mismatch rejected", func(t *testing.T) {
		tu := baseTU()
		tu.Spec.Requester.Name = "other"
		if err := ValidateUpgradeBinding(tu, baseAR, osCfg, ""); err == nil || !strings.Contains(err.Error(), "belongs to requester") {
			t.Fatalf("expected requester mismatch error, got %v", err)
		}
	})

	t.Run("requesterUID mismatch rejected", func(t *testing.T) {
		tu := baseTU()
		tu.Spec.RequesterUID = "sa-uid-2"
		if err := ValidateUpgradeBinding(tu, baseAR, osCfg, ""); err == nil || !strings.Contains(err.Error(), "requesterUID") {
			t.Fatalf("expected requesterUID mismatch error, got %v", err)
		}
	})

	t.Run("same-second replacement with different UID rejected", func(t *testing.T) {
		tu := baseTU()
		tu.UID = "tu-uid-replaced"
		tu.CreationTimestamp = baseAR.CreationTimestamp
		if err := ValidateUpgradeBinding(tu, baseAR, osCfg, ""); err == nil || !strings.Contains(err.Error(), "UID") {
			t.Fatalf("expected UID mismatch error on same-second replacement, got %v", err)
		}
	})

	t.Run("bare name without @uid rejected", func(t *testing.T) {
		arBare := baseAR.DeepCopy()
		arBare.Spec.Target = "upg-1"
		if err := ValidateUpgradeBinding(baseTU(), arBare, osCfg, ""); err == nil || !strings.Contains(err.Error(), "<talosupgrade-name>@<uid>") {
			t.Fatalf("expected <talosupgrade-name>@<uid> format error, got %v", err)
		}
	})

	t.Run("anti-swap rejects TalosUpgrade created after AccessRequest", func(t *testing.T) {
		tu := baseTU()
		tu.CreationTimestamp = metav1.NewTime(baseAR.CreationTimestamp.Add(time.Second))
		if err := ValidateUpgradeBinding(tu, baseAR, osCfg, ""); err == nil || !strings.Contains(err.Error(), "created after AccessRequest") {
			t.Fatalf("expected anti-swap error, got %v", err)
		}
	})

	t.Run("already bound to another AccessRequest rejected", func(t *testing.T) {
		tu := baseTU()
		tu.Status.AccessRequestUID = "ar-uid-other"
		tu.Status.AccessRequestName = "ar-other"
		if err := ValidateUpgradeBinding(tu, baseAR, osCfg, ""); err == nil || !strings.Contains(err.Error(), "already bound") {
			t.Fatalf("expected already-bound error, got %v", err)
		}
	})

	t.Run("disallowed image rejected", func(t *testing.T) {
		tu := baseTU()
		tu.Spec.UpgradeOS.Image = "evil.example/installer/abc:v1.12.0"
		if err := ValidateUpgradeBinding(tu, baseAR, osCfg, ""); err == nil || !strings.Contains(err.Error(), "allowedImagePattern") {
			t.Fatalf("expected image pattern error, got %v", err)
		}
	})

	t.Run("digest-pinned image rejected even when allowedImagePattern permits digests", func(t *testing.T) {
		digestCfg := makeGrant(map[string]any{
			"mode":                "controller",
			"operation":           "UpgradeOS",
			"endpoints":           endpoints,
			"allowedImagePattern": `^factory\.talos\.dev/installer/abc:v1\.(11|12)\.[0-9]+(@sha256:[0-9a-f]{64})?$`,
			"maxVersion":          "v1.12.4",
		})
		tu := baseTU()
		tu.Spec.UpgradeOS.Image = "factory.talos.dev/installer/abc:v1.12.0@sha256:" + strings.Repeat("a", 64)
		if err := ValidateUpgradeAgainstConfig(tu, digestCfg, ""); err == nil || !strings.Contains(err.Error(), "digest") {
			t.Fatalf("expected digest rejection, got %v", err)
		}
	})

	t.Run("version above maxVersion rejected", func(t *testing.T) {
		tu := baseTU()
		tu.Spec.UpgradeOS.Image = "factory.talos.dev/installer/abc:v1.12.5"
		if err := ValidateUpgradeBinding(tu, baseAR, osCfg, ""); err == nil || !strings.Contains(err.Error(), "exceeds grant maxVersion") {
			t.Fatalf("expected maxVersion error, got %v", err)
		}
	})

	t.Run("UpgradeK8s maxVersion, invalid version, and nil spec", func(t *testing.T) {
		k8sCfg := makeGrant(map[string]any{
			"mode":       "controller",
			"operation":  "UpgradeK8s",
			"endpoints":  endpoints,
			"maxVersion": "v1.34.5",
		})
		upgradeK8s := func(to string) *v1alpha1.TalosUpgrade {
			tu := baseTU()
			tu.Spec.Operation = v1alpha1.TalosOperationUpgradeK8s
			tu.Spec.UpgradeOS = nil
			tu.Spec.UpgradeK8s = &v1alpha1.TalosUpgradeK8sSpec{ToVersion: to}
			return tu
		}
		if err := ValidateUpgradeAgainstConfig(upgradeK8s("v1.35.0"), k8sCfg, ""); err == nil || !strings.Contains(err.Error(), "exceeds grant maxVersion") {
			t.Fatalf("expected UpgradeK8s target above maxVersion rejected, got %v", err)
		}
		if err := ValidateUpgradeAgainstConfig(upgradeK8s("v1.34.5"), k8sCfg, ""); err != nil {
			t.Fatalf("expected UpgradeK8s target at maxVersion accepted, got %v", err)
		}
		if err := ValidateUpgradeAgainstConfig(upgradeK8s("not-a-version"), k8sCfg, ""); err == nil || !strings.Contains(err.Error(), "MAJOR.MINOR.PATCH") {
			t.Fatalf("expected invalid UpgradeK8s target version rejected, got %v", err)
		}
		nilSpec := baseTU()
		nilSpec.Spec.Operation = v1alpha1.TalosOperationUpgradeK8s
		nilSpec.Spec.UpgradeOS = nil
		nilSpec.Spec.UpgradeK8s = nil
		if err := ValidateUpgradeAgainstConfig(nilSpec, k8sCfg, ""); err == nil || !strings.Contains(err.Error(), "requires spec.upgradeK8s") {
			t.Fatalf("expected UpgradeK8s without spec.upgradeK8s rejected, got %v", err)
		}
	})

	t.Run("powercycle rejected unless allowed", func(t *testing.T) {
		tu := baseTU()
		tu.Spec.UpgradeOS.RebootMode = v1alpha1.TalosRebootModePowercycle
		if err := ValidateUpgradeBinding(tu, baseAR, osCfg, ""); err == nil || !strings.Contains(err.Error(), "allowPowercycle") {
			t.Fatalf("expected powercycle error, got %v", err)
		}
		rtu := baseTU()
		rtu.Spec.Operation = v1alpha1.TalosOperationReboot
		rtu.Spec.UpgradeOS = nil
		rtu.Spec.Reboot = &v1alpha1.TalosRebootSpec{Mode: v1alpha1.TalosRebootModePowercycle}
		if err := ValidateUpgradeBinding(rtu, baseAR, rebootCfg, ""); err == nil || !strings.Contains(err.Error(), "allowPowercycle") {
			t.Fatalf("expected reboot powercycle error, got %v", err)
		}
	})

	t.Run("unknown and duplicate nodes rejected", func(t *testing.T) {
		tu := baseTU()
		tu.Spec.Nodes = []string{"cp-1", "cp-9"}
		if err := ValidateUpgradeBinding(tu, baseAR, osCfg, ""); err == nil || !strings.Contains(err.Error(), "not in grant config.endpoints") {
			t.Fatalf("expected unknown node error, got %v", err)
		}
		tu2 := baseTU()
		tu2.Spec.Nodes = []string{"cp-1", "cp-1"}
		if err := ValidateUpgradeBinding(tu2, baseAR, osCfg, ""); err == nil || !strings.Contains(err.Error(), "duplicate node") {
			t.Fatalf("expected duplicate node error, got %v", err)
		}
	})

	t.Run("EtcdSnapshot requires configured snapshot dir", func(t *testing.T) {
		stu := baseTU()
		stu.Spec.Operation = v1alpha1.TalosOperationEtcdSnapshot
		stu.Spec.Nodes = []string{"cp-1"}
		stu.Spec.UpgradeOS = nil
		stu.Spec.EtcdSnapshot = &v1alpha1.TalosEtcdSnapshotSpec{}
		if err := ValidateUpgradeBinding(stu, baseAR, snapCfg, ""); err == nil || !strings.Contains(err.Error(), "talos-etcd-snapshot-dir") {
			t.Fatalf("expected disabled snapshot dir error, got %v", err)
		}
		if err := ValidateUpgradeBinding(stu, baseAR, snapCfg, "/var/lib/jita/snapshots"); err != nil {
			t.Fatalf("expected valid EtcdSnapshot with snapshot dir, got %v", err)
		}
	})
}

func TestProviderControllerModeLifecycle(t *testing.T) {
	scheme := runtime.NewScheme()
	for _, add := range []func(*runtime.Scheme) error{corev1.AddToScheme, rbacv1.AddToScheme, v1alpha1.AddToScheme} {
		if err := add(scheme); err != nil {
			t.Fatal(err)
		}
	}

	baseTime := time.Date(2026, 12, 12, 12, 0, 0, 0, time.UTC)
	reqSA := v1alpha1.ServiceAccountReference{Namespace: "agents", Name: "upgrader"}
	ctrlGrant := v1alpha1.CatalogGrant{
		Name:     "talos-reboot",
		Provider: ProviderName,
		Target:   v1alpha1.TargetRequired,
		Config: rawJSON(t, map[string]any{
			"mode":      "controller",
			"operation": "Reboot",
			"endpoints": map[string]string{"cp-1": "10.0.0.1:50000"},
		}),
	}
	certGrant := v1alpha1.CatalogGrant{
		Name:     "talos-reader",
		Provider: ProviderName,
		Target:   v1alpha1.TargetNone,
		Config: rawJSON(t, map[string]any{
			"roles":     []string{"os:reader"},
			"endpoints": map[string]string{"cp-1": "10.0.0.1:50000"},
		}),
	}

	tu := &v1alpha1.TalosUpgrade{
		ObjectMeta: metav1.ObjectMeta{
			Name:              "reboot-cp1",
			Namespace:         "jita",
			UID:               "tu-uid-1",
			CreationTimestamp: metav1.NewTime(baseTime),
		},
		Spec: v1alpha1.TalosUpgradeSpec{
			Requester:    reqSA,
			RequesterUID: "sa-uid-1",
			Operation:    v1alpha1.TalosOperationReboot,
			Nodes:        []string{"cp-1"},
			Reboot:       &v1alpha1.TalosRebootSpec{Mode: v1alpha1.TalosRebootModeDefault},
		},
	}
	ar := &v1alpha1.AccessRequest{
		ObjectMeta: metav1.ObjectMeta{
			Name:              "ar-reboot",
			Namespace:         "jita",
			UID:               "ar-uid-1",
			CreationTimestamp: metav1.NewTime(baseTime.Add(time.Second)),
		},
		Spec: v1alpha1.AccessRequestSpec{
			Grant:        ctrlGrant.Name,
			Target:       FormatControllerTarget(tu.Name, tu.UID),
			Requester:    reqSA,
			RequesterUID: "sa-uid-1",
		},
	}

	fc := fake.NewClientBuilder().WithScheme(scheme).WithStatusSubresource(tu, ar).WithObjects(tu, ar).Build()
	type revokeCall struct {
		upgradeUID types.UID
		arUID      types.UID
	}
	var revokedCalls []revokeCall
	p := &Provider{
		Client:    fc,
		APIReader: fc,
		Clock:     func() time.Time { return baseTime },
		OnRevokeUpgrade: func(upgradeUID, arUID types.UID) {
			revokedCalls = append(revokedCalls, revokeCall{upgradeUID: upgradeUID, arUID: arUID})
		},
	}

	// Controller mode returns nil CredentialRef; cert mode returns non-nil.
	if got := p.CredentialRef(ar, ctrlGrant); got != nil {
		t.Fatalf("expected nil CredentialRef for controller mode, got %+v", got)
	}
	if got := p.CredentialRef(ar, certGrant); got == nil {
		t.Fatal("expected non-nil CredentialRef for cert mode")
	}
	grantRef := p.NewGrantRef(ar, ctrlGrant)
	if grantRef != "talosupgrade/jita/reboot-cp1@tu-uid-1" {
		t.Fatalf("unexpected controller grantRef %q", grantRef)
	}

	if err := p.Validate(context.Background(), ar, ctrlGrant); err != nil {
		t.Fatalf("Validate: %v", err)
	}

	// Record approval with matching resolved PlanDigest.
	parsedCfg, err := ParseConfig(ctrlGrant)
	if err != nil {
		t.Fatalf("ParseConfig: %v", err)
	}
	plan, err := ComputeUpgradePlan(tu, parsedCfg)
	if err != nil {
		t.Fatalf("ComputeUpgradePlan: %v", err)
	}
	ar.Status.Approvals = []v1alpha1.Approval{{
		By:         "kubernetes:alice",
		RecordedBy: "alice",
		Entry:      "alice",
		At:         metav1.NewTime(baseTime),
		PlanDigest: plan.Digest,
	}}
	if err := fc.Status().Update(context.Background(), ar); err != nil {
		t.Fatalf("update approval with PlanDigest: %v", err)
	}

	// An approval missing PlanDigest MUST be rejected fail-closed.
	arMissingDigest := ar.DeepCopy()
	arMissingDigest.Status.Approvals = []v1alpha1.Approval{{
		By:         "kubernetes:alice",
		RecordedBy: "alice",
		Entry:      "alice",
		At:         metav1.NewTime(baseTime),
	}}
	if err := p.Grant(context.Background(), provider.GrantContext{
		Request:   arMissingDigest,
		Grant:     ctrlGrant,
		Requester: reqSA,
		ExpiresAt: baseTime.Add(15 * time.Minute),
	}); !errors.Is(err, provider.ErrPermanent) || !strings.Contains(err.Error(), "missing resolved TalosUpgrade planDigest") {
		t.Fatalf("expected ErrPermanent missing-planDigest rejection, got %v", err)
	}

	// Drifted endpoint in grant config mismatches the approved PlanDigest and
	// MUST be rejected before Grant binds the TalosUpgrade.
	driftedGrant := ctrlGrant.DeepCopy()
	driftedGrant.Config = &apiextensionsv1.JSON{Raw: []byte(`{"mode":"controller","operation":"Reboot","endpoints":{"cp-1":"10.0.0.99:50000"}}`)}
	if err := p.Grant(context.Background(), provider.GrantContext{
		Request:   ar,
		Grant:     *driftedGrant,
		Requester: reqSA,
		ExpiresAt: baseTime.Add(15 * time.Minute),
	}); !errors.Is(err, provider.ErrPermanent) || !strings.Contains(err.Error(), "plan changed since approval") {
		t.Fatalf("expected ErrPermanent plan-changed rejection on PlanDigest drift, got %v", err)
	}

	gctx := provider.GrantContext{
		Request:   ar,
		Grant:     ctrlGrant,
		Requester: reqSA,
		ExpiresAt: baseTime.Add(15 * time.Minute),
	}
	if err := p.Grant(context.Background(), gctx); err != nil {
		t.Fatalf("Grant: %v", err)
	}

	// Verify zero Secrets or RoleBindings were created in requester namespace.
	var secs corev1.SecretList
	if err := fc.List(context.Background(), &secs); err != nil {
		t.Fatal(err)
	}
	if len(secs.Items) != 0 {
		t.Fatalf("expected zero Secrets created in controller mode, got %d", len(secs.Items))
	}
	var rbs rbacv1.RoleBindingList
	if err := fc.List(context.Background(), &rbs); err != nil {
		t.Fatal(err)
	}
	if len(rbs.Items) != 0 {
		t.Fatalf("expected zero RoleBindings created in controller mode, got %d", len(rbs.Items))
	}

	var updated v1alpha1.TalosUpgrade
	if err := fc.Get(context.Background(), client.ObjectKeyFromObject(tu), &updated); err != nil {
		t.Fatal(err)
	}
	if updated.Status.Phase != v1alpha1.TalosUpgradePhaseAuthorized {
		t.Fatalf("expected TalosUpgrade Authorized, got %s", updated.Status.Phase)
	}
	if updated.Status.AccessRequestName != ar.Name || updated.Status.AccessRequestUID != ar.UID || updated.Status.Grant != ctrlGrant.Name {
		t.Fatalf("unexpected TalosUpgrade binding status: %+v", updated.Status)
	}
	if updated.Status.ApprovedPlanDigest != plan.Digest || updated.Status.ApprovedEndpoints["cp-1"] != "10.0.0.1:50000" {
		t.Fatalf("expected ApprovedPlanDigest and ApprovedEndpoints bound, got digest=%q endpoints=%v", updated.Status.ApprovedPlanDigest, updated.Status.ApprovedEndpoints)
	}

	gctx.GrantRef = grantRef
	active, err := p.IsActive(context.Background(), gctx)
	if err != nil || !active {
		t.Fatalf("expected IsActive=true, got active=%v err=%v", active, err)
	}

	// A competing AccessRequest with a DIFFERENT UID revoking the same grantRef
	// MUST NOT cancel the active TalosUpgrade or cancel the active owner's run.
	competingAR := ar.DeepCopy()
	competingAR.Name = "ar-competing"
	competingAR.UID = "ar-uid-competing"
	if err := p.Revoke(context.Background(), competingAR, grantRef); err != nil {
		t.Fatalf("competing Revoke: %v", err)
	}
	if len(revokedCalls) != 0 {
		t.Fatalf("competing AccessRequest Revoke must not invoke OnRevokeUpgrade, got %+v", revokedCalls)
	}
	if err := fc.Get(context.Background(), client.ObjectKeyFromObject(tu), &updated); err != nil {
		t.Fatal(err)
	}
	if updated.Status.Phase != v1alpha1.TalosUpgradePhaseAuthorized {
		t.Fatalf("competing AccessRequest Revoke must not alter active TalosUpgrade phase, got %s", updated.Status.Phase)
	}

	// Owner Revoke must invoke OnRevokeUpgrade(tu.UID, ar.UID) and mark TalosUpgrade Cancelled.
	ar.Status.GrantRef = grantRef
	if err := p.Revoke(context.Background(), ar, grantRef); err != nil {
		t.Fatalf("Revoke: %v", err)
	}
	if len(revokedCalls) != 1 || revokedCalls[0].upgradeUID != tu.UID || revokedCalls[0].arUID != ar.UID {
		t.Fatalf("expected OnRevokeUpgrade(%s, %s), got %+v", tu.UID, ar.UID, revokedCalls)
	}
	if err := fc.Get(context.Background(), client.ObjectKeyFromObject(tu), &updated); err != nil {
		t.Fatal(err)
	}
	if updated.Status.Phase != v1alpha1.TalosUpgradePhaseCancelled {
		t.Fatalf("expected TalosUpgrade Cancelled after Revoke, got %s", updated.Status.Phase)
	}

	// Missing TalosUpgrade fails Validate with ErrRejected.
	missingAR := ar.DeepCopy()
	missingAR.Spec.Target = FormatControllerTarget("does-not-exist", "tu-uid-999")
	if err := p.Validate(context.Background(), missingAR, ctrlGrant); !errors.Is(err, provider.ErrRejected) {
		t.Fatalf("expected ErrRejected for missing TalosUpgrade, got %v", err)
	}

	// Same-second replacement with mismatched UID fails Validate with ErrRejected.
	wrongUIDAR := ar.DeepCopy()
	wrongUIDAR.Spec.Target = FormatControllerTarget(tu.Name, "tu-uid-other")
	if err := p.Validate(context.Background(), wrongUIDAR, ctrlGrant); !errors.Is(err, provider.ErrRejected) {
		t.Fatalf("expected ErrRejected for UID mismatch, got %v", err)
	}
}

func TestProviderControllerModeIsActiveDrift(t *testing.T) {
	scheme := runtime.NewScheme()
	for _, add := range []func(*runtime.Scheme) error{corev1.AddToScheme, v1alpha1.AddToScheme} {
		if err := add(scheme); err != nil {
			t.Fatal(err)
		}
	}
	baseTime := time.Date(2026, 12, 13, 12, 0, 0, 0, time.UTC)
	reqSA := v1alpha1.ServiceAccountReference{Namespace: "agents", Name: "upgrader"}
	grant := v1alpha1.CatalogGrant{
		Name:     "talos-reboot",
		Provider: ProviderName,
		Target:   v1alpha1.TargetRequired,
		Config: rawJSON(t, map[string]any{
			"mode":      "controller",
			"operation": "Reboot",
			"endpoints": map[string]string{"cp-1": "10.0.0.1:50000"},
		}),
	}
	ar := &v1alpha1.AccessRequest{
		ObjectMeta: metav1.ObjectMeta{
			Name:              "ar-reboot",
			Namespace:         "jita",
			UID:               "ar-uid-1",
			CreationTimestamp: metav1.NewTime(baseTime.Add(time.Second)),
		},
		Spec: v1alpha1.AccessRequestSpec{
			Grant:        grant.Name,
			Target:       FormatControllerTarget("reboot-cp1", "tu-uid-1"),
			Requester:    reqSA,
			RequesterUID: "sa-uid-1",
		},
	}
	tu := &v1alpha1.TalosUpgrade{
		ObjectMeta: metav1.ObjectMeta{
			Name:              "reboot-cp1",
			Namespace:         "jita",
			UID:               "tu-uid-1",
			CreationTimestamp: metav1.NewTime(baseTime),
		},
		Spec: v1alpha1.TalosUpgradeSpec{
			Requester:    reqSA,
			RequesterUID: "sa-uid-1",
			Operation:    v1alpha1.TalosOperationReboot,
			Nodes:        []string{"cp-1"},
			Reboot:       &v1alpha1.TalosRebootSpec{Mode: v1alpha1.TalosRebootModeDefault},
		},
	}
	ar.Status.GrantRef = ControllerGrantRef(tu.Namespace, tu.Name, tu.UID)
	tu.Status = v1alpha1.TalosUpgradeStatus{
		Phase:             v1alpha1.TalosUpgradePhaseAuthorized,
		AccessRequestName: ar.Name,
		AccessRequestUID:  ar.UID,
		Grant:             grant.Name,
	}
	parsedCfg, err := ParseConfig(grant)
	if err != nil {
		t.Fatalf("ParseConfig: %v", err)
	}
	plan, err := ComputeUpgradePlan(tu, parsedCfg)
	if err != nil {
		t.Fatalf("ComputeUpgradePlan: %v", err)
	}
	tu.Status.ApprovedPlanDigest = plan.Digest
	tu.Status.ApprovedEndpoints = plan.Endpoints
	tu.Status.ApprovedEtcdEndpoints = plan.EtcdEndpoints
	ar.Status.Approvals = []v1alpha1.Approval{{
		By:         "kubernetes:alice",
		RecordedBy: "alice",
		Entry:      "alice",
		At:         metav1.NewTime(baseTime),
		Claims:     map[string]v1alpha1.ClaimRecord{"username": {Matched: "alice"}},
		PlanDigest: plan.Digest,
	}}
	driftedGrant := grant.DeepCopy()
	driftedGrant.Config = rawJSON(t, map[string]any{
		"mode":      "controller",
		"operation": "Reboot",
		"endpoints": map[string]string{"cp-1": "10.0.0.99:50000"},
	})

	baseGctx := func(arCopy *v1alpha1.AccessRequest, grantCopy *v1alpha1.CatalogGrant) provider.GrantContext {
		return provider.GrantContext{
			Request:   arCopy,
			Grant:     *grantCopy,
			Requester: reqSA,
			GrantRef:  arCopy.Status.GrantRef,
			ExpiresAt: baseTime.Add(15 * time.Minute),
		}
	}
	providerFor := func(objs ...client.Object) *Provider {
		fc := fake.NewClientBuilder().WithScheme(scheme).WithObjects(objs...).WithStatusSubresource(&v1alpha1.TalosUpgrade{}, &v1alpha1.AccessRequest{}).Build()
		return &Provider{Client: fc, APIReader: fc, Clock: func() time.Time { return baseTime }}
	}
	{
		arCopy := ar.DeepCopy()
		grantCopy := grant.DeepCopy()
		active, err := providerFor(tu.DeepCopy(), arCopy).IsActive(context.Background(), baseGctx(arCopy, grantCopy))
		if err != nil || !active {
			t.Fatalf("baseline IsActive = (%v, %v), want (true, nil)", active, err)
		}
	}

	for _, tc := range []struct {
		name         string
		mutate       func(*v1alpha1.AccessRequest, *v1alpha1.TalosUpgrade, *provider.GrantContext, *v1alpha1.CatalogGrant)
		wantErr      string
		wantGrantErr bool
		wantErrIsNil bool
	}{
		{
			name: "wrong grantRef",
			mutate: func(_ *v1alpha1.AccessRequest, _ *v1alpha1.TalosUpgrade, gctx *provider.GrantContext, _ *v1alpha1.CatalogGrant) {
				gctx.GrantRef = "talosupgrade/jita/reboot-cp1@tu-uid-other"
			},
			wantErr:      "grantRef",
			wantGrantErr: true,
		},
		{
			name: "replaced TalosUpgrade UID",
			mutate: func(_ *v1alpha1.AccessRequest, tu *v1alpha1.TalosUpgrade, _ *provider.GrantContext, _ *v1alpha1.CatalogGrant) {
				tu.UID = "tu-uid-replaced"
			},
			wantErrIsNil: true,
		},
		{
			name: "AccessRequestUID mismatch",
			mutate: func(_ *v1alpha1.AccessRequest, tu *v1alpha1.TalosUpgrade, _ *provider.GrantContext, _ *v1alpha1.CatalogGrant) {
				tu.Status.AccessRequestUID = "ar-uid-other"
			},
			wantErrIsNil: true,
		},
		{
			name: "approval plan digest change",
			mutate: func(ar *v1alpha1.AccessRequest, _ *v1alpha1.TalosUpgrade, _ *provider.GrantContext, _ *v1alpha1.CatalogGrant) {
				ar.Status.Approvals[0].PlanDigest = "sha256:stale"
			},
			wantErr:      "plan changed since approval",
			wantGrantErr: true,
		},
		{
			name: "authorized plan digest change",
			mutate: func(_ *v1alpha1.AccessRequest, tu *v1alpha1.TalosUpgrade, _ *provider.GrantContext, _ *v1alpha1.CatalogGrant) {
				tu.Status.ApprovedPlanDigest = "sha256:stale"
			},
			wantErr:      "drifted from authorized plan",
			wantGrantErr: true,
		},
		{
			name: "authorized endpoint change",
			mutate: func(_ *v1alpha1.AccessRequest, tu *v1alpha1.TalosUpgrade, _ *provider.GrantContext, _ *v1alpha1.CatalogGrant) {
				tu.Status.ApprovedEndpoints = map[string]string{"cp-1": "10.0.0.99:50000"}
			},
			wantErr:      "endpoints drifted",
			wantGrantErr: true,
		},
		{
			name: "grant endpoint change",
			mutate: func(_ *v1alpha1.AccessRequest, _ *v1alpha1.TalosUpgrade, gctx *provider.GrantContext, _ *v1alpha1.CatalogGrant) {
				gctx.Grant.Config = driftedGrant.Config
			},
			wantErr:      "plan changed since approval",
			wantGrantErr: true,
		},
		{
			name: "requester subject change",
			mutate: func(ar *v1alpha1.AccessRequest, _ *v1alpha1.TalosUpgrade, _ *provider.GrantContext, _ *v1alpha1.CatalogGrant) {
				ar.Spec.Requester.Name = "other-upgrader"
			},
			wantErr:      "belongs to requester",
			wantGrantErr: true,
		},
		{
			name: "requester UID change",
			mutate: func(ar *v1alpha1.AccessRequest, _ *v1alpha1.TalosUpgrade, _ *provider.GrantContext, _ *v1alpha1.CatalogGrant) {
				ar.Spec.RequesterUID = "sa-uid-other"
			},
			wantErr:      "requesterUID",
			wantGrantErr: true,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			arCopy := ar.DeepCopy()
			tuCopy := tu.DeepCopy()
			grantCopy := grant.DeepCopy()
			gctx := baseGctx(arCopy, grantCopy)
			tc.mutate(arCopy, tuCopy, &gctx, grantCopy)
			active, err := providerFor(tuCopy, arCopy).IsActive(context.Background(), gctx)
			if active {
				t.Fatalf("IsActive = true, want drift rejected")
			}
			if tc.wantErrIsNil {
				if err != nil {
					t.Fatalf("IsActive error = %v, want nil", err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("IsActive error = %v, want containing %q", err, tc.wantErr)
			}
			if tc.wantGrantErr && !errors.Is(err, provider.ErrGrantChanged) {
				t.Fatalf("IsActive error = %v, want errors.Is(ErrGrantChanged)", err)
			}
		})
	}

	t.Run("rollback lineage drift", func(t *testing.T) {
		rbGrant := v1alpha1.CatalogGrant{
			Name:     "talos-rollback",
			Provider: ProviderName,
			Target:   v1alpha1.TargetRequired,
			Config: rawJSON(t, map[string]any{
				"mode":      "controller",
				"operation": "Rollback",
				"endpoints": map[string]string{"cp-1": "10.0.0.1:50000"},
			}),
		}
		dispatched := metav1.NewTime(baseTime)
		target := &v1alpha1.TalosUpgrade{
			ObjectMeta: metav1.ObjectMeta{Name: "upg-os-1", Namespace: "jita", UID: "tu-uid-upg-1", CreationTimestamp: metav1.NewTime(baseTime)},
			Spec: v1alpha1.TalosUpgradeSpec{
				Requester:    reqSA,
				RequesterUID: "sa-uid-1",
				Operation:    v1alpha1.TalosOperationUpgradeOS,
				Nodes:        []string{"cp-1"},
				UpgradeOS:    &v1alpha1.TalosUpgradeOSSpec{Image: "factory.talos.dev/installer/abc:v1.11.0"},
			},
			Status: v1alpha1.TalosUpgradeStatus{
				Phase:         v1alpha1.TalosUpgradePhaseSucceeded,
				TargetVersion: "v1.11.0",
				Nodes: []v1alpha1.TalosUpgradeNodeStatus{{
					Name:         "cp-1",
					Endpoint:     "10.0.0.1:50000",
					Phase:        v1alpha1.TalosNodePhaseSucceeded,
					FromVersion:  "v1.10.9",
					ToVersion:    "v1.11.0",
					NodeIdentity: "cp-1",
					HardwareUUID: "uuid-cp-1",
					DispatchedAt: &dispatched,
				}},
			},
		}
		rbAR := &v1alpha1.AccessRequest{
			ObjectMeta: metav1.ObjectMeta{Name: "ar-rb-1", Namespace: "jita", UID: "ar-uid-rb-1", CreationTimestamp: metav1.NewTime(baseTime.Add(time.Second))},
			Spec: v1alpha1.AccessRequestSpec{
				Grant:        rbGrant.Name,
				Target:       FormatControllerTarget("rb-cp-1", "tu-uid-rb-1"),
				Requester:    reqSA,
				RequesterUID: "sa-uid-1",
			},
		}
		rb := &v1alpha1.TalosUpgrade{
			ObjectMeta: metav1.ObjectMeta{Name: "rb-cp-1", Namespace: "jita", UID: "tu-uid-rb-1", CreationTimestamp: metav1.NewTime(baseTime)},
			Spec: v1alpha1.TalosUpgradeSpec{
				Requester:    reqSA,
				RequesterUID: "sa-uid-1",
				Operation:    v1alpha1.TalosOperationRollback,
				Nodes:        []string{"cp-1"},
				Rollback: &v1alpha1.TalosRollbackSpec{
					TargetUpgrade: target.Name,
					ToVersion:     "v1.10.9",
					Reason:        "test rollback",
				},
			},
			Status: v1alpha1.TalosUpgradeStatus{
				Phase:             v1alpha1.TalosUpgradePhaseAuthorized,
				AccessRequestName: rbAR.Name,
				AccessRequestUID:  rbAR.UID,
				Grant:             rbGrant.Name,
				Rollback: &v1alpha1.TalosRollbackEvidence{
					TargetUpgrade:    target.Name,
					TargetUpgradeUID: target.UID,
					TargetPhase:      v1alpha1.TalosUpgradePhaseSucceeded,
					Node:             "cp-1",
					Endpoint:         "10.0.0.1:50000",
					CurrentVersion:   "v1.11.0",
					RollbackVersion:  "v1.10.9",
					GatheredAt:       metav1.NewTime(baseTime),
					NodeIdentity:     "cp-1",
					HardwareUUID:     "uuid-cp-1",
				},
			},
		}
		rbAR.Status.GrantRef = ControllerGrantRef(rb.Namespace, rb.Name, rb.UID)
		parsedRbCfg, err := ParseConfig(rbGrant)
		if err != nil {
			t.Fatalf("ParseConfig rollback: %v", err)
		}
		rbPlan, err := ComputeUpgradePlan(rb, parsedRbCfg)
		if err != nil {
			t.Fatalf("ComputeUpgradePlan rollback: %v", err)
		}
		rb.Status.ApprovedPlanDigest = rbPlan.Digest
		rb.Status.ApprovedEndpoints = rbPlan.Endpoints
		rb.Status.ApprovedEtcdEndpoints = rbPlan.EtcdEndpoints
		rbAR.Status.Approvals = []v1alpha1.Approval{{
			By:         "kubernetes:alice",
			RecordedBy: "alice",
			Entry:      "alice",
			At:         metav1.NewTime(baseTime),
			Claims:     map[string]v1alpha1.ClaimRecord{"username": {Matched: "alice"}},
			PlanDigest: rbPlan.Digest,
		}}
		validLineage := &corev1.ConfigMap{ObjectMeta: metav1.ObjectMeta{Namespace: BootLineageKey().Namespace, Name: BootLineageKey().Name}}
		if err := SetBootLineageEntry(validLineage, BootLineageEntry{
			HardwareUUID:    "uuid-cp-1",
			NodeIdentity:    "cp-1",
			TalosUpgradeUID: target.UID,
			Operation:       v1alpha1.TalosOperationUpgradeOS,
			DispatchedAt:    baseTime,
		}); err != nil {
			t.Fatal(err)
		}
		rbGctx := func() provider.GrantContext {
			return provider.GrantContext{
				Request:   rbAR.DeepCopy(),
				Grant:     rbGrant,
				Requester: reqSA,
				GrantRef:  rbAR.Status.GrantRef,
				ExpiresAt: baseTime.Add(15 * time.Minute),
			}
		}
		active, err := providerFor(rb.DeepCopy(), target.DeepCopy(), rbAR.DeepCopy(), validLineage.DeepCopy()).IsActive(context.Background(), rbGctx())
		if err != nil || !active {
			t.Fatalf("baseline rollback IsActive = (%v, %v), want (true, nil)", active, err)
		}
		for _, tc := range []struct {
			name    string
			lineage *corev1.ConfigMap
			wantErr string
		}{
			{name: "missing boot lineage", lineage: nil, wantErr: "boot lineage record"},
			{name: "wrong boot lineage UID", lineage: func() *corev1.ConfigMap {
				cm := &corev1.ConfigMap{ObjectMeta: metav1.ObjectMeta{Namespace: BootLineageKey().Namespace, Name: BootLineageKey().Name}}
				if err := SetBootLineageEntry(cm, BootLineageEntry{
					HardwareUUID:    "uuid-cp-1",
					NodeIdentity:    "cp-1",
					TalosUpgradeUID: "tu-uid-upg-other",
					Operation:       v1alpha1.TalosOperationUpgradeOS,
					DispatchedAt:    baseTime.Add(time.Minute),
				}); err != nil {
					t.Fatal(err)
				}
				return cm
			}(), wantErr: "latest boot-entry dispatch"},
		} {
			t.Run(tc.name, func(t *testing.T) {
				objs := []client.Object{rb.DeepCopy(), target.DeepCopy(), rbAR.DeepCopy()}
				if tc.lineage != nil {
					objs = append(objs, tc.lineage)
				}
				active, err := providerFor(objs...).IsActive(context.Background(), rbGctx())
				if active || err == nil || !errors.Is(err, provider.ErrGrantChanged) || !strings.Contains(err.Error(), tc.wantErr) {
					t.Fatalf("IsActive = (%v, %v), want false ErrGrantChanged containing %q", active, err, tc.wantErr)
				}
			})
		}
	})
}

func TestRevokeControllerMonotonicDurableSuccessAndTerminalSkip(t *testing.T) {
	scheme := runtime.NewScheme()
	if err := corev1.AddToScheme(scheme); err != nil {
		t.Fatal(err)
	}
	if err := v1alpha1.AddToScheme(scheme); err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 12, 12, 12, 0, 0, 0, time.UTC)

	t.Run("Revoke finalizes durable child Succeeded as Succeeded instead of Cancelled", func(t *testing.T) {
		fin := metav1.NewTime(now)
		tu := &v1alpha1.TalosUpgrade{
			ObjectMeta: metav1.ObjectMeta{Name: "upg-durable", Namespace: "jita", UID: "tu-uid-durable"},
			Spec: v1alpha1.TalosUpgradeSpec{
				Requester:    v1alpha1.ServiceAccountReference{Namespace: "agents", Name: "upgrader"},
				RequesterUID: "sa-uid-1",
				Operation:    v1alpha1.TalosOperationReboot,
				Nodes:        []string{"cp-1"},
				Reboot:       &v1alpha1.TalosRebootSpec{Mode: v1alpha1.TalosRebootModeDefault},
			},
			Status: v1alpha1.TalosUpgradeStatus{
				Phase:             v1alpha1.TalosUpgradePhaseRunning,
				AccessRequestName: "ar-durable",
				AccessRequestUID:  "ar-uid-durable",
				Nodes: []v1alpha1.TalosUpgradeNodeStatus{{
					Name:        "cp-1",
					Endpoint:    "10.0.0.1:50000",
					Phase:       v1alpha1.TalosNodePhaseSucceeded,
					CompletedAt: &fin,
					Message:     "reboot verified",
				}},
			},
		}
		fc := fake.NewClientBuilder().WithScheme(scheme).
			WithStatusSubresource(&v1alpha1.TalosUpgrade{}).
			WithObjects(tu).Build()
		var revokeCalls, cancelActiveCalls int
		p := New(Options{
			UpgradeNamespace: "jita",
			Clock:            func() time.Time { return now },
		})
		p.Client = fc
		p.APIReader = fc
		p.OnRevokeUpgrade = func(types.UID, types.UID) {
			revokeCalls++
		}
		p.OnCancelActiveUpgrade = func(types.UID, types.UID) {
			cancelActiveCalls++
		}
		ar := &v1alpha1.AccessRequest{
			ObjectMeta: metav1.ObjectMeta{Name: "ar-durable", Namespace: "jita", UID: "ar-uid-durable"},
		}
		ref := ControllerGrantRef("jita", tu.Name, tu.UID)
		if err := p.Revoke(context.Background(), ar, ref); err != nil {
			t.Fatalf("Revoke: %v", err)
		}
		if revokeCalls != 0 {
			t.Fatalf("expected OnRevokeUpgrade NOT called on durable success, got %d", revokeCalls)
		}
		if cancelActiveCalls != 1 {
			t.Fatalf("expected OnCancelActiveUpgrade called once, got %d", cancelActiveCalls)
		}
		var got v1alpha1.TalosUpgrade
		if err := fc.Get(context.Background(), client.ObjectKeyFromObject(tu), &got); err != nil {
			t.Fatal(err)
		}
		if got.Status.Phase != v1alpha1.TalosUpgradePhaseSucceeded {
			t.Fatalf("expected Succeeded finalized from durable child completion, got %s (%s)", got.Status.Phase, got.Status.Message)
		}
	})

	t.Run("Revoke on already-terminal upgrade skips OnRevokeUpgrade, and NotFound/UID-mismatch uses OnCancelActiveUpgrade", func(t *testing.T) {
		tuTerm := &v1alpha1.TalosUpgrade{
			ObjectMeta: metav1.ObjectMeta{Name: "upg-term", Namespace: "jita", UID: "tu-uid-term"},
			Spec: v1alpha1.TalosUpgradeSpec{
				Requester:    v1alpha1.ServiceAccountReference{Namespace: "agents", Name: "upgrader"},
				RequesterUID: "sa-uid-1",
				Operation:    v1alpha1.TalosOperationReboot,
				Nodes:        []string{"cp-1"},
				Reboot:       &v1alpha1.TalosRebootSpec{Mode: v1alpha1.TalosRebootModeDefault},
			},
			Status: v1alpha1.TalosUpgradeStatus{
				Phase:             v1alpha1.TalosUpgradePhaseSucceeded,
				AccessRequestName: "ar-term",
				AccessRequestUID:  "ar-uid-term",
			},
		}
		fc := fake.NewClientBuilder().WithScheme(scheme).
			WithStatusSubresource(&v1alpha1.TalosUpgrade{}).
			WithObjects(tuTerm).Build()
		var revokeCalls, cancelActiveCalls int
		p := New(Options{
			UpgradeNamespace: "jita",
			Clock:            func() time.Time { return now },
		})
		p.Client = fc
		p.APIReader = fc
		p.OnRevokeUpgrade = func(types.UID, types.UID) {
			revokeCalls++
		}
		p.OnCancelActiveUpgrade = func(types.UID, types.UID) {
			cancelActiveCalls++
		}
		ar := &v1alpha1.AccessRequest{
			ObjectMeta: metav1.ObjectMeta{Name: "ar-term", Namespace: "jita", UID: "ar-uid-term"},
		}
		// Terminal upgrade -> zero OnRevokeUpgrade calls, zero OnCancelActiveUpgrade calls.
		if err := p.Revoke(context.Background(), ar, ControllerGrantRef("jita", tuTerm.Name, tuTerm.UID)); err != nil {
			t.Fatalf("Revoke terminal: %v", err)
		}
		if revokeCalls != 0 || cancelActiveCalls != 0 {
			t.Fatalf("expected zero cancel hooks for terminal upgrade, got revoke=%d active=%d", revokeCalls, cancelActiveCalls)
		}

		// Missing upgrade -> OnCancelActiveUpgrade only (no tombstone leak).
		if err := p.Revoke(context.Background(), ar, ControllerGrantRef("jita", "missing-upg", "tu-uid-missing")); err != nil {
			t.Fatalf("Revoke missing: %v", err)
		}
		if revokeCalls != 0 || cancelActiveCalls != 1 {
			t.Fatalf("expected OnCancelActiveUpgrade only for missing upgrade, got revoke=%d active=%d", revokeCalls, cancelActiveCalls)
		}

		// Replaced upgrade (UID mismatch) -> OnCancelActiveUpgrade only (no tombstone leak).
		if err := p.Revoke(context.Background(), ar, ControllerGrantRef("jita", tuTerm.Name, "tu-uid-old")); err != nil {
			t.Fatalf("Revoke UID mismatch: %v", err)
		}
		if revokeCalls != 0 || cancelActiveCalls != 2 {
			t.Fatalf("expected OnCancelActiveUpgrade only for UID mismatch, got revoke=%d active=%d", revokeCalls, cancelActiveCalls)
		}

		// Even when only OnRevokeUpgrade is wired (OnCancelActiveUpgrade == nil),
		// NotFound / UID-mismatch must NOT fall back to OnRevokeUpgrade (no tombstone).
		p.OnCancelActiveUpgrade = nil
		if err := p.Revoke(context.Background(), ar, ControllerGrantRef("jita", "missing-upg-2", "tu-uid-missing-2")); err != nil {
			t.Fatalf("Revoke missing without OnCancelActiveUpgrade: %v", err)
		}
		if err := p.Revoke(context.Background(), ar, ControllerGrantRef("jita", tuTerm.Name, "tu-uid-old-2")); err != nil {
			t.Fatalf("Revoke UID mismatch without OnCancelActiveUpgrade: %v", err)
		}
		if revokeCalls != 0 {
			t.Fatalf("expected OnRevokeUpgrade NOT invoked as fallback when OnCancelActiveUpgrade is nil, got %d", revokeCalls)
		}
	})
}

func TestClearFenceValidationAndPlanDigest(t *testing.T) {
	scheme := runtime.NewScheme()
	if err := corev1.AddToScheme(scheme); err != nil {
		t.Fatal(err)
	}
	if err := v1alpha1.AddToScheme(scheme); err != nil {
		t.Fatal(err)
	}

	cfGrant := v1alpha1.CatalogGrant{
		Name:            "talos-clear-fence",
		Provider:        ProviderName,
		Target:          v1alpha1.TargetRequired,
		DefaultDuration: metav1.Duration{Duration: 15 * time.Minute},
		MaxDuration:     metav1.Duration{Duration: 30 * time.Minute},
		Config: &apiextensionsv1.JSON{Raw: []byte(`{
			"mode":"controller",
			"operation":"ClearFence",
			"endpoints":{"cp-1":"10.0.0.1:50000","cp-2":"10.0.0.2:50000"}
		}`)},
	}
	cfg, err := ParseConfig(cfGrant)
	if err != nil {
		t.Fatalf("ParseConfig(ClearFence): %v", err)
	}
	if cfg.Operation != v1alpha1.TalosOperationClearFence {
		t.Fatalf("expected ClearFence operation, got %q", cfg.Operation)
	}

	// Reject forbidden fields on ClearFence grant config (e.g. allowedImagePattern).
	badGrant := cfGrant
	badGrant.Config = &apiextensionsv1.JSON{Raw: []byte(`{
		"mode":"controller",
		"operation":"ClearFence",
		"endpoints":{"cp-1":"10.0.0.1:50000"},
		"allowedImagePattern":"^foo$"
	}`)}
	if _, err := ParseConfig(badGrant); err == nil {
		t.Fatalf("expected ClearFence config with allowedImagePattern rejected")
	}

	now := time.Date(2026, 12, 15, 12, 0, 0, 500_000_000, time.UTC)
	dispatched := metav1.NewTime(now)
	fencedTarget := &v1alpha1.TalosUpgrade{
		ObjectMeta: metav1.ObjectMeta{Name: "fenced-op", Namespace: "jita", UID: "tu-uid-fenced"},
		Spec: v1alpha1.TalosUpgradeSpec{
			Requester:    v1alpha1.ServiceAccountReference{Namespace: "agents", Name: "upgrader"},
			RequesterUID: "sa-uid-1",
			Operation:    v1alpha1.TalosOperationUpgradeOS,
			Nodes:        []string{"cp-1"},
			UpgradeOS:    &v1alpha1.TalosUpgradeOSSpec{Image: "factory.talos.dev/installer/abc:v1.12.0"},
		},
		Status: v1alpha1.TalosUpgradeStatus{
			Phase: v1alpha1.TalosUpgradePhaseFailed,
			Nodes: []v1alpha1.TalosUpgradeNodeStatus{{
				Name:         "cp-1",
				Endpoint:     "10.0.0.1:50000",
				Phase:        v1alpha1.TalosNodePhaseFailed,
				PreBootID:    "boot-1",
				DispatchedAt: &dispatched,
			}},
		},
	}
	if !HasActiveFence(fencedTarget) || !IsFenceTargetEligible(fencedTarget) {
		t.Fatalf("expected Failed upgrade with DispatchedAt to be fenced and eligible")
	}

	runningTarget := fencedTarget.DeepCopy()
	runningTarget.Name = "running-op"
	runningTarget.UID = "tu-uid-running"
	runningTarget.Status.Phase = v1alpha1.TalosUpgradePhaseRunning
	if !HasActiveFence(runningTarget) || IsFenceTargetEligible(runningTarget) {
		t.Fatalf("expected Running upgrade to be fenced but NOT eligible for ClearFence")
	}

	cfTU := &v1alpha1.TalosUpgrade{
		ObjectMeta: metav1.ObjectMeta{Name: "clear-1", Namespace: "jita", UID: "tu-uid-cf-1"},
		Spec: v1alpha1.TalosUpgradeSpec{
			Requester:    v1alpha1.ServiceAccountReference{Namespace: "agents", Name: "upgrader"},
			RequesterUID: "sa-uid-1",
			Operation:    v1alpha1.TalosOperationClearFence,
			ClearFence:   &v1alpha1.TalosClearFenceSpec{TargetUpgrade: fencedTarget.Name},
		},
	}
	ar := &v1alpha1.AccessRequest{
		ObjectMeta: metav1.ObjectMeta{Name: "ar-cf-1", Namespace: "jita", UID: "ar-uid-cf-1"},
		Spec: v1alpha1.AccessRequestSpec{
			Requester:    v1alpha1.ServiceAccountReference{Namespace: "agents", Name: "upgrader"},
			RequesterUID: "sa-uid-1",
			Grant:        cfGrant.Name,
			Target:       FormatControllerTarget(cfTU.Name, cfTU.UID),
		},
	}

	// Before evidence is gathered: ComputeUpgradePlan returns ErrClearFenceEvidencePending,
	// Pending Validate succeeds, but any approval fails closed.
	if _, err := ComputeUpgradePlan(cfTU, cfg); !errors.Is(err, ErrClearFenceEvidencePending) {
		t.Fatalf("expected ErrClearFenceEvidencePending before evidence gathered, got %v", err)
	}
	fc := fake.NewClientBuilder().WithScheme(scheme).
		WithStatusSubresource(&v1alpha1.TalosUpgrade{}).
		WithObjects(fencedTarget, runningTarget, cfTU).Build()
	p := New(Options{UpgradeNamespace: "jita"})
	p.Client = fc
	p.APIReader = fc

	if err := p.Validate(context.Background(), ar, cfGrant); err != nil {
		t.Fatalf("expected unapproved Pending ClearFence to pass initial Validate before evidence gathered, got %v", err)
	}
	arPrematureApproval := ar.DeepCopy()
	arPrematureApproval.Status.Approvals = []v1alpha1.Approval{{By: "alice", PlanDigest: "sha256:deadbeef"}}
	if err := p.Validate(context.Background(), arPrematureApproval, cfGrant); !errors.Is(err, provider.ErrRejected) {
		t.Fatalf("expected approval before ClearFence evidence rejected, got %v", err)
	}

	// Targeting a Running upgrade must fail Validate.
	cfRunning := cfTU.DeepCopy()
	cfRunning.Name = "clear-running"
	cfRunning.UID = "tu-uid-cf-run"
	cfRunning.ResourceVersion = ""
	cfRunning.Spec.ClearFence.TargetUpgrade = runningTarget.Name
	if err := fc.Create(context.Background(), cfRunning); err != nil {
		t.Fatal(err)
	}
	arRunning := ar.DeepCopy()
	arRunning.Spec.Target = FormatControllerTarget(cfRunning.Name, cfRunning.UID)
	if err := p.Validate(context.Background(), arRunning, cfGrant); !errors.Is(err, provider.ErrRejected) {
		t.Fatalf("expected ClearFence targeting Running upgrade rejected, got %v", err)
	}

	// Once evidence is gathered: planDigest is deterministic across sub-second truncation
	// and changes if any evidence field changes.
	rbTrue := true
	cfTU.Status.ClearFence = &v1alpha1.TalosClearFenceEvidence{
		TargetUpgrade:    fencedTarget.Name,
		TargetUpgradeUID: fencedTarget.UID,
		TargetOperation:  v1alpha1.TalosOperationUpgradeOS,
		TargetPhase:      v1alpha1.TalosUpgradePhaseFailed,
		GatheredAt:       metav1.NewTime(now), // includes 500ms sub-second precision
		EtcdMembership:   "3 voting members",
		EtcdHealth:       "3/3 healthy",
		Nodes: []v1alpha1.TalosFenceNodeEvidence{{
			Name:           "cp-1",
			Endpoint:       "10.0.0.1:50000",
			DispatchedAt:   &dispatched,
			TalosVersion:   "v1.12.0",
			PreBootID:      "boot-1",
			PostBootID:     "boot-2",
			Rebooted:       &rbTrue,
			ServiceHealth:  "healthy",
			EtcdMembership: "3 voting members",
			EtcdHealth:     "healthy",
			KubeNodeName:   "cp-1",
			KubeNodeReady:  "True",
			KubeletVersion: "v1.33.5",
		}},
	}
	plan1, err := ComputeUpgradePlan(cfTU, cfg)
	if err != nil {
		t.Fatalf("ComputeUpgradePlan(with evidence): %v", err)
	}
	cfTrunc := cfTU.DeepCopy()
	truncT := metav1.NewTime(now.UTC().Truncate(time.Second))
	cfTrunc.Status.ClearFence.GatheredAt = truncT
	cfTrunc.Status.ClearFence.Nodes[0].DispatchedAt = &truncT
	planTrunc, err := ComputeUpgradePlan(cfTrunc, cfg)
	if err != nil {
		t.Fatal(err)
	}
	if plan1.Digest != planTrunc.Digest {
		t.Fatalf("planDigest must be invariant to sub-second RFC3339 truncation: %s != %s", plan1.Digest, planTrunc.Digest)
	}

	cfMutated := cfTrunc.DeepCopy()
	cfMutated.Status.ClearFence.Nodes[0].ServiceHealth = "unhealthy"
	planMutated, err := ComputeUpgradePlan(cfMutated, cfg)
	if err != nil {
		t.Fatal(err)
	}
	if planMutated.Digest == plan1.Digest {
		t.Fatalf("expected planDigest to change when ClearFence evidence changes")
	}

	if err := fc.Status().Update(context.Background(), cfTrunc); err != nil {
		t.Fatal(err)
	}
	arApproved := ar.DeepCopy()
	arApproved.Status.Approvals = []v1alpha1.Approval{{By: "alice", PlanDigest: plan1.Digest}}
	if err := p.Validate(context.Background(), arApproved, cfGrant); !errors.Is(err, provider.ErrRejected) {
		t.Fatalf("expected ClearFence with only a legacy digest to be rejected, got %v", err)
	}
}

func TestRollbackConfigValidationAndTargetBinding(t *testing.T) {
	scheme := runtime.NewScheme()
	if err := corev1.AddToScheme(scheme); err != nil {
		t.Fatal(err)
	}
	if err := v1alpha1.AddToScheme(scheme); err != nil {
		t.Fatal(err)
	}

	rbGrant := v1alpha1.CatalogGrant{
		Name:            "talos-rollback",
		Provider:        ProviderName,
		Target:          v1alpha1.TargetRequired,
		DefaultDuration: metav1.Duration{Duration: 30 * time.Minute},
		MaxDuration:     metav1.Duration{Duration: time.Hour},
		Config: &apiextensionsv1.JSON{Raw: []byte(`{
			"mode":"controller",
			"operation":"Rollback",
			"endpoints":{"cp-1":"10.0.0.1:50000","cp-2":"10.0.0.2:50000","cp-3":"10.0.0.3:50000"},
			"etcdEndpoints":{"cp-1":"10.0.0.1:50000","cp-2":"10.0.0.2:50000","cp-3":"10.0.0.3:50000"}
		}`)},
	}
	cfg, err := ParseConfig(rbGrant)
	if err != nil {
		t.Fatalf("ParseConfig(Rollback): %v", err)
	}
	if cfg.Operation != v1alpha1.TalosOperationRollback {
		t.Fatalf("expected Rollback operation, got %q", cfg.Operation)
	}
	if !OperationRequiresFence(v1alpha1.TalosOperationRollback) {
		t.Fatal("expected OperationRequiresFence(Rollback) == true")
	}

	// Reject forbidden config fields on Rollback grant config.
	for name, raw := range map[string]string{
		"allowedImagePattern": `{"mode":"controller","operation":"Rollback","endpoints":{"cp-1":"10.0.0.1:50000"},"allowedImagePattern":"^foo$"}`,
		"maxMinorStep":        `{"mode":"controller","operation":"Rollback","endpoints":{"cp-1":"10.0.0.1:50000"},"maxMinorStep":1}`,
		"maxVersion":          `{"mode":"controller","operation":"Rollback","endpoints":{"cp-1":"10.0.0.1:50000"},"maxVersion":"v1.12.0"}`,
		"maxSnapshotBytes":    `{"mode":"controller","operation":"Rollback","endpoints":{"cp-1":"10.0.0.1:50000"},"maxSnapshotBytes":1024}`,
	} {
		bad := rbGrant
		bad.Config = &apiextensionsv1.JSON{Raw: []byte(raw)}
		if _, err := ParseConfig(bad); err == nil {
			t.Fatalf("expected Rollback config with %s rejected", name)
		}
	}

	now := time.Date(2026, 12, 16, 12, 0, 0, 500_000_000, time.UTC)
	dispatched := metav1.NewTime(now)
	succeededUpgrade := &v1alpha1.TalosUpgrade{
		ObjectMeta: metav1.ObjectMeta{Name: "upg-os-1", Namespace: "jita", UID: "tu-uid-upg-1"},
		Spec: v1alpha1.TalosUpgradeSpec{
			Requester:    v1alpha1.ServiceAccountReference{Namespace: "agents", Name: "upgrader"},
			RequesterUID: "sa-uid-1",
			Operation:    v1alpha1.TalosOperationUpgradeOS,
			Nodes:        []string{"cp-1", "cp-2"},
			UpgradeOS:    &v1alpha1.TalosUpgradeOSSpec{Image: "factory.talos.dev/installer/abc:v1.11.0"},
		},
		Status: v1alpha1.TalosUpgradeStatus{
			Phase: v1alpha1.TalosUpgradePhaseSucceeded,
			Nodes: []v1alpha1.TalosUpgradeNodeStatus{
				{
					Name:         "cp-1",
					Endpoint:     "10.0.0.1:50000",
					Phase:        v1alpha1.TalosNodePhaseSucceeded,
					FromVersion:  "v1.10.9",
					ToVersion:    "v1.11.0",
					NodeIdentity: "cp-1",
					HardwareUUID: "uuid-cp-1",
					DispatchedAt: &dispatched,
				},
				{
					Name:        "cp-2",
					Endpoint:    "10.0.0.2:50000",
					Phase:       v1alpha1.TalosNodePhasePending,
					FromVersion: "v1.10.9",
					ToVersion:   "v1.11.0",
				},
			},
		},
	}

	failedUpgrade := succeededUpgrade.DeepCopy()
	failedUpgrade.Name = "upg-os-failed"
	failedUpgrade.UID = "tu-uid-upg-failed"
	failedUpgrade.Status.Phase = v1alpha1.TalosUpgradePhaseFailed
	failedUpgrade.Status.Nodes[0].Phase = v1alpha1.TalosNodePhaseFailed

	k8sUpgrade := &v1alpha1.TalosUpgrade{
		ObjectMeta: metav1.ObjectMeta{Name: "upg-k8s-1", Namespace: "jita", UID: "tu-uid-k8s-1"},
		Spec: v1alpha1.TalosUpgradeSpec{
			Requester:    v1alpha1.ServiceAccountReference{Namespace: "agents", Name: "upgrader"},
			RequesterUID: "sa-uid-1",
			Operation:    v1alpha1.TalosOperationUpgradeK8s,
			UpgradeK8s:   &v1alpha1.TalosUpgradeK8sSpec{ToVersion: "v1.34.0"},
		},
		Status: v1alpha1.TalosUpgradeStatus{Phase: v1alpha1.TalosUpgradePhaseSucceeded},
	}

	runningUpgrade := succeededUpgrade.DeepCopy()
	runningUpgrade.Name = "upg-os-running"
	runningUpgrade.UID = "tu-uid-upg-running"
	runningUpgrade.Status.Phase = v1alpha1.TalosUpgradePhaseRunning

	rbTU := &v1alpha1.TalosUpgrade{
		ObjectMeta: metav1.ObjectMeta{Name: "rb-cp-1", Namespace: "jita", UID: "tu-uid-rb-1"},
		Spec: v1alpha1.TalosUpgradeSpec{
			Requester:    v1alpha1.ServiceAccountReference{Namespace: "agents", Name: "upgrader"},
			RequesterUID: "sa-uid-1",
			Operation:    v1alpha1.TalosOperationRollback,
			Nodes:        []string{"cp-1"},
			Rollback: &v1alpha1.TalosRollbackSpec{
				TargetUpgrade: succeededUpgrade.Name,
				ToVersion:     "v1.10.9",
				Reason:        "regression after v1.11.0 upgrade",
			},
		},
	}

	// Valid against Succeeded and Failed UpgradeOS targets.
	info, err := ValidateRollbackTarget(rbTU, succeededUpgrade, cfg)
	if err != nil {
		t.Fatalf("ValidateRollbackTarget(Succeeded): %v", err)
	}
	if info.FromVersion.String() != "v1.10.9" || info.TargetVersion.String() != "v1.11.0" {
		t.Fatalf("unexpected RollbackTargetVersions: %+v", info)
	}
	rbFailed := rbTU.DeepCopy()
	rbFailed.Spec.Rollback.TargetUpgrade = failedUpgrade.Name
	if _, err := ValidateRollbackTarget(rbFailed, failedUpgrade, cfg); err != nil {
		t.Fatalf("ValidateRollbackTarget(Failed): %v", err)
	}

	// Reject UpgradeK8s (no Kubernetes rollback).
	rbK8s := rbTU.DeepCopy()
	rbK8s.Spec.Rollback.TargetUpgrade = k8sUpgrade.Name
	if _, err := ValidateRollbackTarget(rbK8s, k8sUpgrade, cfg); err == nil || !strings.Contains(err.Error(), "only UpgradeOS") {
		t.Fatalf("expected UpgradeK8s rollback rejected, got %v", err)
	}

	// Reject Running UpgradeOS target.
	rbRunning := rbTU.DeepCopy()
	rbRunning.Spec.Rollback.TargetUpgrade = runningUpgrade.Name
	if _, err := ValidateRollbackTarget(rbRunning, runningUpgrade, cfg); err == nil || !strings.Contains(err.Error(), "Succeeded or Failed") {
		t.Fatalf("expected Running UpgradeOS rollback rejected, got %v", err)
	}

	// Reject node that was never dispatched in target UpgradeOS.
	rbUndispatched := rbTU.DeepCopy()
	rbUndispatched.Spec.Nodes = []string{"cp-2"}
	if _, err := ValidateRollbackTarget(rbUndispatched, succeededUpgrade, cfg); err == nil || !strings.Contains(err.Error(), "never dispatched") {
		t.Fatalf("expected undispatched node rejected, got %v", err)
	}

	// Reject wrong toVersion (must equal target's recorded fromVersion).
	rbWrongVer := rbTU.DeepCopy()
	rbWrongVer.Spec.Rollback.ToVersion = "v1.10.8"
	if _, err := ValidateRollbackTarget(rbWrongVer, succeededUpgrade, cfg); err == nil || !strings.Contains(err.Error(), "does not equal") {
		t.Fatalf("expected wrong toVersion rejected, got %v", err)
	}

	// Reject endpoint mismatch between target UpgradeOS and current config.
	cfgRemapped := cfg
	cfgRemapped.Endpoints = map[string]string{
		"cp-1": "10.0.0.99:50000",
		"cp-2": "10.0.0.2:50000",
		"cp-3": "10.0.0.3:50000",
	}
	if _, err := ValidateRollbackTarget(rbTU, succeededUpgrade, cfgRemapped); err == nil || !strings.Contains(err.Error(), "does not match UpgradeOS") {
		t.Fatalf("expected endpoint mismatch rejected, got %v", err)
	}

	// Reject recorded-version inconsistencies in the target UpgradeOS and its node status.
	for _, tc := range []struct {
		name    string
		mutate  func(*v1alpha1.TalosUpgrade)
		wantErr string
	}{
		{"invalid status.targetVersion", func(tu *v1alpha1.TalosUpgrade) { tu.Status.TargetVersion = "not-semver" }, "status.targetVersion"},
		{"status.targetVersion mismatches image tag", func(tu *v1alpha1.TalosUpgrade) { tu.Status.TargetVersion = "v1.11.1" }, "does not match installer image version"},
		{"invalid node toVersion", func(tu *v1alpha1.TalosUpgrade) { tu.Status.Nodes[0].ToVersion = "not-semver" }, `toVersion "not-semver"`},
		{"node toVersion mismatches image tag", func(tu *v1alpha1.TalosUpgrade) { tu.Status.Nodes[0].ToVersion = "v1.11.1" }, "does not match installer target"},
		{"empty fromVersion", func(tu *v1alpha1.TalosUpgrade) { tu.Status.Nodes[0].FromVersion = "" }, "no recorded fromVersion"},
		{"non-semver fromVersion", func(tu *v1alpha1.TalosUpgrade) { tu.Status.Nodes[0].FromVersion = "not-semver" }, `fromVersion "not-semver"`},
		{"equal fromVersion", func(tu *v1alpha1.TalosUpgrade) { tu.Status.Nodes[0].FromVersion = "v1.11.0" }, "did not upgrade node"},
		{"newer fromVersion", func(tu *v1alpha1.TalosUpgrade) { tu.Status.Nodes[0].FromVersion = "v1.12.0" }, "did not upgrade node"},
	} {
		t.Run("recorded versions/"+tc.name, func(t *testing.T) {
			target := succeededUpgrade.DeepCopy()
			tc.mutate(target)
			if _, err := ValidateRollbackTarget(rbTU, target, cfg); err == nil || !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("expected error containing %q, got %v", tc.wantErr, err)
			}
		})
	}

	// Reject target UpgradeOS missing recorded NodeIdentity or HardwareUUID.
	missingIDTarget := succeededUpgrade.DeepCopy()
	missingIDTarget.Status.Nodes[0].NodeIdentity = ""
	if _, err := ValidateRollbackTarget(rbTU, missingIDTarget, cfg); err == nil || !strings.Contains(err.Error(), "no recorded nodeIdentity") {
		t.Fatalf("expected target missing nodeIdentity rejected, got %v", err)
	}
	missingUUIDTarget := succeededUpgrade.DeepCopy()
	missingUUIDTarget.Status.Nodes[0].HardwareUUID = ""
	if _, err := ValidateRollbackTarget(rbTU, missingUUIDTarget, cfg); err == nil || !strings.Contains(err.Error(), "no recorded hardwareUUID") {
		t.Fatalf("expected target missing hardwareUUID rejected, got %v", err)
	}

	// Before evidence is gathered: ComputeUpgradePlan returns ErrRollbackEvidencePending,
	// unapproved Pending Validate succeeds, premature approval fails closed.
	if _, err := ComputeUpgradePlan(rbTU, cfg); !errors.Is(err, ErrRollbackEvidencePending) {
		t.Fatalf("expected ErrRollbackEvidencePending before evidence gathered, got %v", err)
	}
	fc := fake.NewClientBuilder().WithScheme(scheme).
		WithStatusSubresource(&v1alpha1.TalosUpgrade{}).
		WithObjects(succeededUpgrade, k8sUpgrade, rbTU).Build()
	p := New(Options{UpgradeNamespace: "jita"})
	p.Client = fc
	p.APIReader = fc

	ar := &v1alpha1.AccessRequest{
		ObjectMeta: metav1.ObjectMeta{Name: "ar-rb-1", Namespace: "jita", UID: "ar-uid-rb-1"},
		Spec: v1alpha1.AccessRequestSpec{
			Requester:    v1alpha1.ServiceAccountReference{Namespace: "agents", Name: "upgrader"},
			RequesterUID: "sa-uid-1",
			Grant:        rbGrant.Name,
			Target:       FormatControllerTarget(rbTU.Name, rbTU.UID),
		},
	}
	// Missing boot lineage ConfigMap rejects fail-closed even before evidence is gathered.
	if err := p.Validate(context.Background(), ar, rbGrant); !errors.Is(err, provider.ErrRejected) {
		t.Fatalf("expected Pending Rollback without boot lineage rejected, got %v", err)
	}
	// Seed controller-owned boot lineage for succeededUpgrade -> unapproved Pending Rollback passes initial Validate.
	seedCM := &corev1.ConfigMap{
		ObjectMeta: metav1.ObjectMeta{
			Namespace: BootLineageKey().Namespace,
			Name:      BootLineageKey().Name,
		},
	}
	if err := SetBootLineageEntry(seedCM, BootLineageEntry{
		HardwareUUID:    "uuid-cp-1",
		NodeIdentity:    "cp-1",
		TalosUpgradeUID: succeededUpgrade.UID,
		Operation:       v1alpha1.TalosOperationUpgradeOS,
		DispatchedAt:    now,
	}); err != nil {
		t.Fatal(err)
	}
	if err := fc.Create(context.Background(), seedCM); err != nil {
		t.Fatal(err)
	}
	if err := p.Validate(context.Background(), ar, rbGrant); err != nil {
		t.Fatalf("expected unapproved Pending Rollback to pass initial Validate before evidence gathered, got %v", err)
	}
	arPremature := ar.DeepCopy()
	arPremature.Status.Approvals = []v1alpha1.Approval{{By: "alice", PlanDigest: "sha256:deadbeef"}}
	if err := p.Validate(context.Background(), arPremature, rbGrant); !errors.Is(err, provider.ErrRejected) {
		t.Fatalf("expected approval before Rollback evidence rejected, got %v", err)
	}

	// Populate read-only evidence and verify planDigest determinism and binding.
	rbTU.Status.Rollback = &v1alpha1.TalosRollbackEvidence{
		TargetUpgrade:    succeededUpgrade.Name,
		TargetUpgradeUID: succeededUpgrade.UID,
		TargetPhase:      v1alpha1.TalosUpgradePhaseSucceeded,
		GatheredAt:       metav1.NewTime(now),
		Node:             "cp-1",
		Endpoint:         "10.0.0.1:50000",
		CurrentVersion:   "v1.11.0",
		RollbackVersion:  "v1.10.9",
		BootID:           "boot-time:1700000001",
		NodeIdentity:     "cp-1",
		HardwareUUID:     "uuid-cp-1",
		ServiceHealth:    "unhealthy: kubelet failed",
		KubeNodeName:     "cp-1",
		KubeNodeReady:    "False",
		EtcdMembership:   "3 voting members: cp-1, cp-2, cp-3",
		EtcdHealth:       "2/3 voting members healthy without cp-1",
		OtherNodes: []v1alpha1.TalosRollbackPeerEvidence{
			{Name: "cp-2", Endpoint: "10.0.0.2:50000", TalosVersion: "v1.10.9", ServiceHealth: "healthy", EtcdHealth: "healthy", KubeNodeName: "cp-2", KubeNodeReady: "True"},
			{Name: "cp-3", Endpoint: "10.0.0.3:50000", TalosVersion: "v1.10.9", ServiceHealth: "healthy", EtcdHealth: "healthy", KubeNodeName: "cp-3", KubeNodeReady: "True"},
		},
	}
	plan1, err := ComputeUpgradePlan(rbTU, cfg)
	if err != nil {
		t.Fatalf("ComputeUpgradePlan(Rollback): %v", err)
	}
	rbTrunc := rbTU.DeepCopy()
	rbTrunc.Status.Rollback.GatheredAt = metav1.NewTime(now.UTC().Truncate(time.Second))
	planTrunc, err := ComputeUpgradePlan(rbTrunc, cfg)
	if err != nil {
		t.Fatal(err)
	}
	if plan1.Digest != planTrunc.Digest {
		t.Fatalf("Rollback planDigest must be invariant to sub-second RFC3339 truncation: %s != %s", plan1.Digest, planTrunc.Digest)
	}

	// Any change to target UID, node, version, reason, or evidence changes planDigest.
	for name, mutate := range map[string]func(*v1alpha1.TalosUpgrade){
		"targetUpgradeUID": func(u *v1alpha1.TalosUpgrade) { u.Status.Rollback.TargetUpgradeUID = "tu-uid-replaced" },
		"node": func(u *v1alpha1.TalosUpgrade) {
			u.Spec.Nodes = []string{"cp-2"}
			u.Status.Rollback.Node = "cp-2"
			u.Status.Rollback.Endpoint = "10.0.0.2:50000"
		},
		"rollbackVersion": func(u *v1alpha1.TalosUpgrade) {
			u.Spec.Rollback.ToVersion = "v1.10.8"
			u.Status.Rollback.RollbackVersion = "v1.10.8"
		},
		"reason":       func(u *v1alpha1.TalosUpgrade) { u.Spec.Rollback.Reason = "different reason" },
		"hardwareUUID": func(u *v1alpha1.TalosUpgrade) { u.Status.Rollback.HardwareUUID = "uuid-other" },
		"evidence":     func(u *v1alpha1.TalosUpgrade) { u.Status.Rollback.EtcdHealth = "1/3 unhealthy" },
	} {
		mut := rbTrunc.DeepCopy()
		mutate(mut)
		pMut, err := ComputeUpgradePlan(mut, cfg)
		if err != nil {
			t.Fatalf("ComputeUpgradePlan(%s): %v", name, err)
		}
		if pMut.Digest == plan1.Digest {
			t.Fatalf("expected Rollback planDigest to change when %s changes", name)
		}
	}

	// Replaced target UpgradeOS (different UID) fails ValidateRollbackTarget.
	replacedTarget := succeededUpgrade.DeepCopy()
	replacedTarget.UID = "tu-uid-replaced"
	if _, err := ValidateRollbackTarget(rbTrunc, replacedTarget, cfg); err == nil || !strings.Contains(err.Error(), "does not match gathered evidence UID") {
		t.Fatalf("expected replaced target UID mismatch rejected, got %v", err)
	}

	// Evidence NodeIdentity / HardwareUUID mismatch against target UpgradeOS fails ValidateRollbackTarget.
	wrongIDRB := rbTrunc.DeepCopy()
	wrongIDRB.Status.Rollback.NodeIdentity = "wk-1"
	if _, err := ValidateRollbackTarget(wrongIDRB, succeededUpgrade, cfg); err == nil || !strings.Contains(err.Error(), "nodeIdentity") {
		t.Fatalf("expected evidence nodeIdentity mismatch rejected, got %v", err)
	}
	emptyIDRB := rbTrunc.DeepCopy()
	emptyIDRB.Status.Rollback.NodeIdentity = ""
	if _, err := ComputeUpgradePlan(emptyIDRB, cfg); err == nil || !strings.Contains(err.Error(), "nodeIdentity") {
		t.Fatalf("expected missing evidence nodeIdentity rejected by ComputeUpgradePlan, got %v", err)
	}
	wrongUUIDRB := rbTrunc.DeepCopy()
	wrongUUIDRB.Status.Rollback.HardwareUUID = "uuid-other"
	if _, err := ValidateRollbackTarget(wrongUUIDRB, succeededUpgrade, cfg); err == nil || !strings.Contains(err.Error(), "hardwareUUID") {
		t.Fatalf("expected evidence hardwareUUID mismatch rejected, got %v", err)
	}
	emptyUUIDRB := rbTrunc.DeepCopy()
	emptyUUIDRB.Status.Rollback.HardwareUUID = ""
	if _, err := ComputeUpgradePlan(emptyUUIDRB, cfg); err == nil || !strings.Contains(err.Error(), "hardwareUUID") {
		t.Fatalf("expected missing evidence hardwareUUID rejected by ComputeUpgradePlan, got %v", err)
	}

	// CanonicalEndpointHost normalizes IPv6 forms and hostnames.
	if got, want := CanonicalEndpointHost("[fd00::0011]:50000"), "fd00::11"; got != want {
		t.Fatalf("CanonicalEndpointHost IPv6 = %q, want %q", got, want)
	}
	if got, want := CanonicalEndpointHost("CP-1.LAN.:50000"), "cp-1.lan"; got != want {
		t.Fatalf("CanonicalEndpointHost hostname = %q, want %q", got, want)
	}

	// Controller-owned per-node boot lineage validation (ConfigMap keyed by hardware UUID).
	laterDisp := metav1.NewTime(now.Add(5 * time.Minute))

	// Missing lineage ConfigMap fails closed (pre-release UpgradeOS cannot be rolled back).
	if err := ValidateRollbackBootLineage(rbTrunc, succeededUpgrade, nil); err == nil || !strings.Contains(err.Error(), "not found") {
		t.Fatalf("expected missing lineage ConfigMap to fail closed, got %v", err)
	}

	// Empty lineage ConfigMap (missing hardware UUID entry) fails closed.
	emptyCM := &corev1.ConfigMap{}
	if err := ValidateRollbackBootLineage(rbTrunc, succeededUpgrade, emptyCM); err == nil || !strings.Contains(err.Error(), "no boot lineage entry") {
		t.Fatalf("expected missing lineage entry to fail closed, got %v", err)
	}

	// Lineage ConfigMap containing an entry only for another machine fails closed.
	otherMachineCM := &corev1.ConfigMap{}
	if err := SetBootLineageEntry(otherMachineCM, BootLineageEntry{
		HardwareUUID:    "uuid-cp-2",
		NodeIdentity:    "cp-2",
		TalosUpgradeUID: "tu-uid-upg-cp2",
		Operation:       v1alpha1.TalosOperationUpgradeOS,
		DispatchedAt:    laterDisp.Time,
	}); err != nil {
		t.Fatal(err)
	}
	if err := ValidateRollbackBootLineage(rbTrunc, succeededUpgrade, otherMachineCM); err == nil || !strings.Contains(err.Error(), "no boot lineage entry") {
		t.Fatalf("expected missing uuid-cp-1 entry to fail closed, got %v", err)
	}

	// Corrupt lineage entry fails closed.
	corruptCM := &corev1.ConfigMap{Data: map[string]string{BootLineageDataKey("uuid-cp-1"): "{not-json"}}
	if err := ValidateRollbackBootLineage(rbTrunc, succeededUpgrade, corruptCM); err == nil || !strings.Contains(err.Error(), "parse boot lineage") {
		t.Fatalf("expected corrupt lineage entry to fail closed, got %v", err)
	}

	// Valid entry matching target UpgradeOS UID passes (even when another machine has a later dispatch).
	validCM := otherMachineCM.DeepCopy()
	if err := SetBootLineageEntry(validCM, BootLineageEntry{
		HardwareUUID:    "uuid-cp-1",
		NodeIdentity:    "cp-1",
		TalosUpgradeUID: succeededUpgrade.UID,
		Operation:       v1alpha1.TalosOperationUpgradeOS,
		DispatchedAt:    now,
	}); err != nil {
		t.Fatal(err)
	}
	if err := ValidateRollbackBootLineage(rbTrunc, succeededUpgrade, validCM); err != nil {
		t.Fatalf("expected matching UpgradeOS lineage entry to pass, got %v", err)
	}

	// Two grants reusing the same logical endpoint name ("canary") for different machines
	// (uuid-cp-1 and uuid-cp-2) do not block each other's first rollback because lineage is keyed by hardware UUID.
	canaryA := succeededUpgrade.DeepCopy()
	canaryA.Name = "upg-canary-a"
	canaryA.UID = "tu-uid-canary-a"
	canaryA.Spec.Nodes = []string{"canary"}
	canaryA.Status.Nodes[0].Name = "canary"
	canaryA.Status.Nodes[0].NodeIdentity = "cp-1"
	canaryA.Status.Nodes[0].HardwareUUID = "uuid-cp-1"
	canaryB := succeededUpgrade.DeepCopy()
	canaryB.Name = "upg-canary-b"
	canaryB.UID = "tu-uid-canary-b"
	canaryB.Spec.Nodes = []string{"canary"}
	canaryB.Status.Nodes[0].Name = "canary"
	canaryB.Status.Nodes[0].NodeIdentity = "cp-2"
	canaryB.Status.Nodes[0].HardwareUUID = "uuid-cp-2"
	canaryB.Status.Nodes[0].DispatchedAt = &laterDisp
	canaryCM := &corev1.ConfigMap{}
	if err := SetBootLineageEntry(canaryCM, BootLineageEntry{
		HardwareUUID: "uuid-cp-1", NodeIdentity: "cp-1", TalosUpgradeUID: canaryA.UID, Operation: v1alpha1.TalosOperationUpgradeOS, DispatchedAt: now,
	}); err != nil {
		t.Fatal(err)
	}
	if err := SetBootLineageEntry(canaryCM, BootLineageEntry{
		HardwareUUID: "uuid-cp-2", NodeIdentity: "cp-2", TalosUpgradeUID: canaryB.UID, Operation: v1alpha1.TalosOperationUpgradeOS, DispatchedAt: laterDisp.Time,
	}); err != nil {
		t.Fatal(err)
	}
	rbCanaryA := rbTrunc.DeepCopy()
	rbCanaryA.Spec.Nodes = []string{"canary"}
	rbCanaryA.Spec.Rollback.TargetUpgrade = canaryA.Name
	rbCanaryA.Status.Rollback.Node = "canary"
	rbCanaryA.Status.Rollback.TargetUpgrade = canaryA.Name
	rbCanaryA.Status.Rollback.TargetUpgradeUID = canaryA.UID
	rbCanaryA.Status.Rollback.NodeIdentity = "cp-1"
	rbCanaryA.Status.Rollback.HardwareUUID = "uuid-cp-1"
	if err := ValidateRollbackBootLineage(rbCanaryA, canaryA, canaryCM); err != nil {
		t.Fatalf("expected canary grant A rollback on uuid-cp-1 not blocked by uuid-cp-2, got %v", err)
	}

	// Superseded by later UpgradeOS UID on the same hardware UUID (even under a renamed hostname
	// and even after that UpgradeOS object is deleted) -> refused.
	supersededCM := &corev1.ConfigMap{}
	if err := SetBootLineageEntry(supersededCM, BootLineageEntry{
		HardwareUUID:    "uuid-cp-1",
		NodeIdentity:    "cp-1-renamed",
		TalosUpgradeUID: "tu-uid-upg-later-deleted",
		Operation:       v1alpha1.TalosOperationUpgradeOS,
		DispatchedAt:    laterDisp.Time,
	}); err != nil {
		t.Fatal(err)
	}
	if err := ValidateRollbackBootLineage(rbTrunc, succeededUpgrade, supersededCM); err == nil || !strings.Contains(err.Error(), "tu-uid-upg-later-deleted") {
		t.Fatalf("expected superseded lineage entry to refuse rollback, got %v", err)
	}

	// Second rollback of same target refused because first rollback replaced the lineage entry.
	afterFirstRBCM := &corev1.ConfigMap{}
	if err := SetBootLineageEntry(afterFirstRBCM, BootLineageEntry{
		HardwareUUID:    "uuid-cp-1",
		NodeIdentity:    "cp-1",
		TalosUpgradeUID: "tu-uid-rb-first",
		Operation:       v1alpha1.TalosOperationRollback,
		DispatchedAt:    laterDisp.Time,
	}); err != nil {
		t.Fatal(err)
	}
	if err := ValidateRollbackBootLineage(rbTrunc, succeededUpgrade, afterFirstRBCM); err == nil || !strings.Contains(err.Error(), "Rollback") {
		t.Fatalf("expected second rollback refused after first rollback replaced lineage, got %v", err)
	}

	// Pre-dispatch window: during this Rollback's own lineage write (before DispatchedAt is persisted),
	// live validation MUST accept this Rollback's own UID for this Rollback, and ONLY for this Rollback.
	ownPreDispatchCM := &corev1.ConfigMap{}
	if err := SetBootLineageEntry(ownPreDispatchCM, BootLineageEntry{
		HardwareUUID:    "uuid-cp-1",
		NodeIdentity:    "cp-1",
		TalosUpgradeUID: rbTrunc.UID,
		Operation:       v1alpha1.TalosOperationRollback,
		DispatchedAt:    laterDisp.Time,
	}); err != nil {
		t.Fatal(err)
	}
	if err := ValidateRollbackBootLineage(rbTrunc, succeededUpgrade, ownPreDispatchCM); err != nil {
		t.Fatalf("expected pre-dispatch Rollback matching its own lineage UID to pass live validation, got %v", err)
	}
	otherRB := rbTrunc.DeepCopy()
	otherRB.UID = "tu-uid-rb-other"
	if err := ValidateRollbackBootLineage(otherRB, succeededUpgrade, ownPreDispatchCM); err == nil || !strings.Contains(err.Error(), string(rbTrunc.UID)) {
		t.Fatalf("expected another Rollback to be rejected by rbTrunc's lineage entry, got %v", err)
	}

	// Already-dispatched in-flight Rollback passes live validation only when lineage matches its own UID.
	inFlightRB := rbTrunc.DeepCopy()
	inFlightRB.Status.Nodes = []v1alpha1.TalosUpgradeNodeStatus{{
		Name:         "cp-1",
		NodeIdentity: "cp-1",
		HardwareUUID: "uuid-cp-1",
		DispatchedAt: &laterDisp,
	}}
	inFlightCM := &corev1.ConfigMap{}
	if err := SetBootLineageEntry(inFlightCM, BootLineageEntry{
		HardwareUUID:    "uuid-cp-1",
		NodeIdentity:    "cp-1",
		TalosUpgradeUID: inFlightRB.UID,
		Operation:       v1alpha1.TalosOperationRollback,
		DispatchedAt:    laterDisp.Time,
	}); err != nil {
		t.Fatal(err)
	}
	if err := ValidateRollbackBootLineage(inFlightRB, succeededUpgrade, inFlightCM); err != nil {
		t.Fatalf("expected in-flight dispatched Rollback matching own lineage UID to pass, got %v", err)
	}
	if err := ValidateRollbackBootLineage(inFlightRB, succeededUpgrade, supersededCM); err == nil {
		t.Fatal("expected in-flight dispatched Rollback with mismatched lineage UID to fail")
	}

	// HasDurableSuccess recognizes Rollback node completion while Running.
	rbDone := rbTrunc.DeepCopy()
	rbDone.Status.Phase = v1alpha1.TalosUpgradePhaseRunning
	fin := metav1.NewTime(now)
	rbDone.Status.Nodes = []v1alpha1.TalosUpgradeNodeStatus{{
		Name:        "cp-1",
		Endpoint:    "10.0.0.1:50000",
		Phase:       v1alpha1.TalosNodePhaseSucceeded,
		CompletedAt: &fin,
	}}
	if !HasDurableSuccess(rbDone) {
		t.Fatal("expected HasDurableSuccess(Rollback) == true when node succeeded")
	}
}
