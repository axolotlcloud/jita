package talos

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	machine "github.com/siderolabs/talos/pkg/machinery/api/machine"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/types/known/emptypb"
	apiextensionsv1 "k8s.io/apiextensions-apiserver/pkg/apis/apiextensions/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	"github.com/axolotlcloud/jita/api/v1alpha1"
	"github.com/axolotlcloud/jita/pkg/provider"
)

func autoApproveGrant(target v1alpha1.TargetMode, config string) v1alpha1.CatalogGrant {
	return v1alpha1.CatalogGrant{
		Name:            "talos-cluster-reader",
		Provider:        ProviderName,
		Target:          target,
		DefaultDuration: metav1.Duration{Duration: 15 * time.Minute},
		MaxDuration:     metav1.Duration{Duration: 30 * time.Minute},
		AutoApprove:     &v1alpha1.AutoApprovePolicy{MaxDuration: metav1.Duration{Duration: 30 * time.Minute}},
		Config:          &apiextensionsv1.JSON{Raw: []byte(config)},
	}
}

func TestValidateAutoApprove(t *testing.T) {
	var _ provider.AutoApproveValidator = (*Provider)(nil)
	const controllerCfg = `{"mode":"controller","operation":"Reboot","endpoints":{"cp-1":"10.0.0.11"}}`
	for _, tc := range []struct {
		name        string
		grant       v1alpha1.CatalogGrant
		validConfig bool
		wantErr     string
	}{
		{name: "reader cluster-wide", grant: autoApproveGrant(v1alpha1.TargetNone, `{"roles":["os:reader"],"endpoints":{"cp-1":"10.0.0.11","cp-2":"10.0.0.12"}}`), validConfig: true, wantErr: "no Kubernetes reader"},
		{name: "reader per node", grant: autoApproveGrant(v1alpha1.TargetRequired, `{"mode":"cert","roles":["os:reader"],"endpoints":{"cp-1":"10.0.0.11"}}`), validConfig: true, wantErr: "target: None"},
		{name: "admin", grant: autoApproveGrant(v1alpha1.TargetNone, `{"roles":["os:admin"],"endpoints":{"cp-1":"10.0.0.11"}}`), wantErr: "os:admin"},
		{name: "operator", grant: autoApproveGrant(v1alpha1.TargetNone, `{"roles":["os:operator"],"endpoints":{"cp-1":"10.0.0.11"}}`), wantErr: "os:operator"},
		{name: "etcd backup", grant: autoApproveGrant(v1alpha1.TargetNone, `{"roles":["os:etcd:backup"],"endpoints":{"cp-1":"10.0.0.11"}}`), wantErr: "os:etcd:backup"},
		{name: "reader plus operator", grant: autoApproveGrant(v1alpha1.TargetNone, `{"roles":["os:reader","os:operator"],"endpoints":{"cp-1":"10.0.0.11"}}`), wantErr: "os:operator"},
		{name: "impersonator", grant: autoApproveGrant(v1alpha1.TargetNone, `{"roles":["os:impersonator"],"endpoints":{"cp-1":"10.0.0.11"}}`), wantErr: "os:impersonator"},
		{name: "unknown role", grant: autoApproveGrant(v1alpha1.TargetNone, `{"roles":["os:future"],"endpoints":{"cp-1":"10.0.0.11"}}`), wantErr: "os:future"},
		{name: "break-glass", grant: autoApproveGrant(v1alpha1.TargetNone, `{"breakGlass":true,"roles":["os:admin"],"endpoints":{"cp-1":"10.0.0.11"}}`), validConfig: true, wantErr: "BREAK-GLASS"},
		{name: "controller mode", grant: autoApproveGrant(v1alpha1.TargetRequired, controllerCfg), validConfig: true, wantErr: "controller"},
		{name: "clear fence", grant: autoApproveGrant(v1alpha1.TargetRequired, strings.ReplaceAll(controllerCfg, "Reboot", "ClearFence")), validConfig: true, wantErr: "controller"},
		{name: "rollback", grant: autoApproveGrant(v1alpha1.TargetRequired, strings.ReplaceAll(controllerCfg, "Reboot", "Rollback")), validConfig: true, wantErr: "controller"},
		{name: "node maintenance", grant: autoApproveGrant(v1alpha1.TargetRequired, `{"mode":"controller","operation":"NodeMaintenance","endpoints":{"cp-1":"10.0.0.11"},"maintenance":{"prometheus":{}},"nodeMaintenance":{"allowedActions":["Reboot"]}}`), validConfig: true, wantErr: "controller"},
		{name: "config patch", grant: autoApproveGrant(v1alpha1.TargetRequired, `{"mode":"controller","operation":"ConfigPatch","endpoints":{"cp-1":"10.0.0.11"},"configPatch":{"allowedEdits":[{"path":"/cluster/scheduler/extraArgs/v","valuePattern":"^[0-4]$"}]}}`), validConfig: true, wantErr: "controller"},
		{name: "unknown mode", grant: autoApproveGrant(v1alpha1.TargetNone, `{"mode":"shell","roles":["os:reader"],"endpoints":{"cp-1":"10.0.0.11"}}`), wantErr: "unsupported config.mode"},
		{name: "unknown field", grant: autoApproveGrant(v1alpha1.TargetNone, `{"roles":["os:reader"],"endpoints":{"cp-1":"10.0.0.11"},"extraRoles":["os:admin"]}`), wantErr: "unknown field"},
		{name: "no config", grant: func() v1alpha1.CatalogGrant { g := autoApproveGrant(v1alpha1.TargetNone, ""); g.Config = nil; return g }(), wantErr: "requires talos config"},
		{name: "unresolved target", grant: autoApproveGrant("", `{"roles":["os:reader"],"endpoints":{"cp-1":"10.0.0.11"}}`), wantErr: "target: None"},
		{name: "case alias", grant: autoApproveGrant(v1alpha1.TargetNone, `{"Mode":"cert","roles":["os:reader"],"endpoints":{"cp-1":"10.0.0.11"}}`), wantErr: `key "Mode"`},
		{name: "role alias", grant: autoApproveGrant(v1alpha1.TargetNone, `{"Roles":["os:reader"],"endpoints":{"cp-1":"10.0.0.11"}}`), wantErr: `key "Roles"`},
		{name: "conflicting spellings", grant: autoApproveGrant(v1alpha1.TargetNone, `{"mode":"cert","Mode":"controller","roles":["os:reader"],"endpoints":{"cp-1":"10.0.0.11"}}`), wantErr: "controller"},
		{name: "duplicate keys", grant: autoApproveGrant(v1alpha1.TargetNone, `{"mode":"controller","mode":"cert","roles":["os:reader"],"endpoints":{"cp-1":"10.0.0.11"}}`), wantErr: "duplicate"},
		{name: "duplicate endpoint", grant: autoApproveGrant(v1alpha1.TargetNone, `{"roles":["os:reader"],"endpoints":{"cp-1":"10.0.0.11","cp-1":"10.0.0.12"}}`), wantErr: "duplicate"},
		{name: "empty mode", grant: autoApproveGrant(v1alpha1.TargetNone, `{"mode":"","roles":["os:reader"],"endpoints":{"cp-1":"10.0.0.11"}}`), wantErr: "omit config.mode"},
		{name: "null mode", grant: autoApproveGrant(v1alpha1.TargetNone, `{"mode":null,"roles":["os:reader"],"endpoints":{"cp-1":"10.0.0.11"}}`), wantErr: "null"},
		{name: "explicit break glass false", grant: autoApproveGrant(v1alpha1.TargetNone, `{"breakGlass":false,"roles":["os:reader"],"endpoints":{"cp-1":"10.0.0.11"}}`), wantErr: `key "breakGlass"`},
		{name: "no opt-in", grant: func() v1alpha1.CatalogGrant {
			g := autoApproveGrant(v1alpha1.TargetNone, `{"roles":["os:reader"],"endpoints":{"cp-1":"10.0.0.11"}}`)
			g.AutoApprove = nil
			return g
		}(), wantErr: "does not set autoApprove"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if tc.validConfig {
				if _, err := ParseConfig(tc.grant); err != nil {
					t.Fatalf("fixture should pass ParseConfig: %v", err)
				}
			}
			err := (&Provider{}).ValidateAutoApprove(context.Background(), tc.grant)
			if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("ValidateAutoApprove = %v, want an autoApprove refusal containing %q", err, tc.wantErr)
			}
		})
	}
}

type probeMachineClient struct {
	machine.MachineServiceClient
	tag                  string
	rbac                 bool
	versionErr, applyErr error
	applyCalled          bool
}

func (c *probeMachineClient) Version(context.Context, *emptypb.Empty, ...grpc.CallOption) (*machine.VersionResponse, error) {
	return &machine.VersionResponse{Messages: []*machine.Version{{
		Version: &machine.VersionInfo{Tag: c.tag}, Features: &machine.FeaturesInfo{Rbac: c.rbac},
	}}}, c.versionErr
}

func (c *probeMachineClient) ApplyConfiguration(_ context.Context, req *machine.ApplyConfigurationRequest, _ ...grpc.CallOption) (*machine.ApplyConfigurationResponse, error) {
	c.applyCalled = true
	if req.GetMode() != machine.ApplyConfigurationRequest_TRY || !req.GetDryRun() || string(req.GetData()) != "[" {
		return nil, errors.New("unsafe probe request")
	}
	return &machine.ApplyConfigurationResponse{}, c.applyErr
}

func TestReaderProbeRequiresExpectedDenial(t *testing.T) {
	denied := status.Error(codes.PermissionDenied, "not authorized")
	noForwarding := status.Error(codes.PermissionDenied, "no request forwarding")
	for _, tt := range []struct {
		name                 string
		tag                  string
		rbac, forwarded      bool
		versionErr, applyErr error
		wantOK, wantApply    bool
	}{
		{name: "reader denied", tag: "v1.11.6", rbac: true, applyErr: denied, wantOK: true, wantApply: true},
		{name: "RBAC off", tag: "v1.11.6", applyErr: denied},
		{name: "unreviewed version", tag: "v1.11.7", rbac: true, applyErr: denied},
		{name: "missing read result", versionErr: status.Error(codes.Unavailable, "unreachable"), applyErr: denied},
		{name: "request reached validation", tag: "v1.11.6", rbac: true, applyErr: status.Error(codes.InvalidArgument, "invalid config"), wantApply: true},
		{name: "unexpected write success", tag: "v1.11.6", rbac: true, wantApply: true},
		{name: "unexpected denial", tag: "v1.11.6", rbac: true, applyErr: noForwarding, wantApply: true},
		{name: "forwarding disabled", forwarded: true, versionErr: noForwarding, applyErr: noForwarding, wantOK: true, wantApply: true},
		{name: "forwarding inconsistently disabled", forwarded: true, versionErr: noForwarding, applyErr: denied, wantApply: true},
		{name: "forwarded reader denied", forwarded: true, tag: "v1.11.6", rbac: true, applyErr: denied, wantOK: true, wantApply: true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			c := &probeMachineClient{tag: tt.tag, rbac: tt.rbac, versionErr: tt.versionErr, applyErr: tt.applyErr}
			if err := probeReaderPath(context.Background(), c, tt.forwarded); (err == nil) != tt.wantOK || c.applyCalled != tt.wantApply {
				t.Fatalf("probe result = %v, ApplyConfiguration called = %t", err, c.applyCalled)
			}
		})
	}
}

// The read-only check doesn't rely on parseConfig's role rules: a parsed
// config with any role set other than exactly [os:reader] is refused.
func TestAutoApproveRefusalIndependentOfParse(t *testing.T) {
	for _, tc := range []struct {
		name string
		cfg  GrantConfig
	}{
		{name: "admin", cfg: GrantConfig{Roles: []string{RoleAdmin}}},
		{name: "operator", cfg: GrantConfig{Roles: []string{RoleOperator}}},
		{name: "etcd backup", cfg: GrantConfig{Roles: []string{RoleEtcdBackup}}},
		{name: "reader and backup", cfg: GrantConfig{Roles: []string{RoleReader, RoleEtcdBackup}}},
		{name: "duplicate reader", cfg: GrantConfig{Roles: []string{RoleReader, RoleReader}}},
		{name: "no roles", cfg: GrantConfig{}},
		{name: "break-glass reader", cfg: GrantConfig{Roles: []string{RoleReader}, BreakGlass: true}},
		{name: "controller", cfg: GrantConfig{Mode: ModeController, Roles: []string{RoleReader}}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if err := autoApproveRefusal("g", tc.cfg); err == nil {
				t.Fatalf("autoApproveRefusal(%+v) = nil, want a refusal", tc.cfg)
			}
		})
	}
	if err := autoApproveRefusal("g", GrantConfig{Mode: ModeCert, Roles: []string{RoleReader}}); err != nil {
		t.Fatalf("autoApproveRefusal(reader) = %v, want nil", err)
	}
}
