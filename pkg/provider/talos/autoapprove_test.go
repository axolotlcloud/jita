package talos

import (
	"context"
	"strings"
	"testing"
	"time"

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
		name    string
		grant   v1alpha1.CatalogGrant
		wantErr string
	}{
		{name: "reader cluster-wide", grant: autoApproveGrant(v1alpha1.TargetNone, `{"roles":["os:reader"],"endpoints":{"cp-1":"10.0.0.11","cp-2":"10.0.0.12"}}`)},
		{name: "reader per node", grant: autoApproveGrant(v1alpha1.TargetRequired, `{"mode":"cert","roles":["os:reader"],"endpoints":{"cp-1":"10.0.0.11"}}`)},
		{name: "admin", grant: autoApproveGrant(v1alpha1.TargetNone, `{"roles":["os:admin"],"endpoints":{"cp-1":"10.0.0.11"}}`), wantErr: "os:admin"},
		{name: "operator", grant: autoApproveGrant(v1alpha1.TargetNone, `{"roles":["os:operator"],"endpoints":{"cp-1":"10.0.0.11"}}`), wantErr: "os:operator"},
		{name: "etcd backup", grant: autoApproveGrant(v1alpha1.TargetNone, `{"roles":["os:etcd:backup"],"endpoints":{"cp-1":"10.0.0.11"}}`), wantErr: "os:etcd:backup"},
		{name: "reader plus operator", grant: autoApproveGrant(v1alpha1.TargetNone, `{"roles":["os:reader","os:operator"],"endpoints":{"cp-1":"10.0.0.11"}}`), wantErr: "os:operator"},
		{name: "impersonator", grant: autoApproveGrant(v1alpha1.TargetNone, `{"roles":["os:impersonator"],"endpoints":{"cp-1":"10.0.0.11"}}`), wantErr: "os:impersonator"},
		{name: "unknown role", grant: autoApproveGrant(v1alpha1.TargetNone, `{"roles":["os:future"],"endpoints":{"cp-1":"10.0.0.11"}}`), wantErr: "os:future"},
		{name: "break-glass", grant: autoApproveGrant(v1alpha1.TargetNone, `{"breakGlass":true,"roles":["os:admin"],"endpoints":{"cp-1":"10.0.0.11"}}`), wantErr: "autoApprove refused"},
		{name: "controller mode", grant: autoApproveGrant(v1alpha1.TargetRequired, controllerCfg), wantErr: "autoApprove refused"},
		{name: "unknown mode", grant: autoApproveGrant(v1alpha1.TargetNone, `{"mode":"shell","roles":["os:reader"],"endpoints":{"cp-1":"10.0.0.11"}}`), wantErr: "unsupported config.mode"},
		{name: "unknown field", grant: autoApproveGrant(v1alpha1.TargetNone, `{"roles":["os:reader"],"endpoints":{"cp-1":"10.0.0.11"},"extraRoles":["os:admin"]}`), wantErr: "unknown field"},
		{name: "no config", grant: func() v1alpha1.CatalogGrant { g := autoApproveGrant(v1alpha1.TargetNone, ""); g.Config = nil; return g }(), wantErr: "requires talos config"},
		{name: "unresolved target", grant: autoApproveGrant("", `{"roles":["os:reader"],"endpoints":{"cp-1":"10.0.0.11"}}`), wantErr: "unknown target mode"},
		{name: "no opt-in", grant: func() v1alpha1.CatalogGrant {
			g := autoApproveGrant(v1alpha1.TargetNone, `{"roles":["os:reader"],"endpoints":{"cp-1":"10.0.0.11"}}`)
			g.AutoApprove = nil
			return g
		}(), wantErr: "does not set autoApprove"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := New(Options{}).ValidateAutoApprove(context.Background(), tc.grant)
			if tc.wantErr == "" {
				if err != nil {
					t.Fatalf("ValidateAutoApprove = %v, want nil", err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tc.wantErr) || !strings.HasPrefix(err.Error(), "autoApprove refused") {
				t.Fatalf("ValidateAutoApprove = %v, want an autoApprove refusal containing %q", err, tc.wantErr)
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
