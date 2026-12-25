package talos

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"slices"
	"time"

	machine "github.com/siderolabs/talos/pkg/machinery/api/machine"
	talosclient "github.com/siderolabs/talos/pkg/machinery/client"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/types/known/emptypb"
	kjson "sigs.k8s.io/json"

	"github.com/axolotlcloud/jita/api/v1alpha1"
)

const (
	readerProbeTimeout = 3 * time.Second
	readerProbeVersion = "v1.11.6"
)

func (p *Provider) ValidateAutoApprove(ctx context.Context, grant v1alpha1.CatalogGrant) error {
	cfg, err := autoApproveConfig(grant)
	if err != nil {
		return fmt.Errorf("autoApprove refused: %w", err)
	}
	if p.reader() == nil {
		return fmt.Errorf("autoApprove refused: no Kubernetes reader for the probe signing CA")
	}
	ctx, cancel := context.WithTimeout(ctx, readerProbeTimeout)
	defer cancel()
	ca, err := p.loadCA(ctx)
	if err != nil {
		return fmt.Errorf("autoApprove refused: load probe signing CA: %w", err)
	}
	if err := p.verifyReaderRBAC(ctx, grant, cfg, ca); err != nil {
		return fmt.Errorf("autoApprove refused: %w", err)
	}
	return nil
}

func autoApproveConfig(grant v1alpha1.CatalogGrant) (GrantConfig, error) {
	if grant.AutoApprove == nil {
		return GrantConfig{}, fmt.Errorf("grant %q does not set autoApprove", grant.Name)
	}
	cfg, err := parseConfig(grant)
	if err != nil {
		return GrantConfig{}, err
	}
	if err := autoApproveRefusal(grant.Name, cfg); err != nil {
		return GrantConfig{}, err
	}
	if grant.Target != v1alpha1.TargetNone {
		return GrantConfig{}, fmt.Errorf("grant %q must explicitly set target: None for cluster-wide auto-approval", grant.Name)
	}
	var raw map[string]any
	if strict, err := kjson.UnmarshalStrict(grant.Config.Raw, &raw); err != nil || len(strict) != 0 {
		return GrantConfig{}, fmt.Errorf("grant %q has invalid or duplicate auto-approval config keys", grant.Name)
	}
	// Keep this exact key set in sync with autoApproveGrantOK in the VAP.
	for key, val := range raw {
		switch key {
		case "mode", "roles", "endpoints", "contextName", "serverCA":
		default:
			return GrantConfig{}, fmt.Errorf("grant %q has unsupported auto-approval config key %q", grant.Name, key)
		}
		if val == nil {
			return GrantConfig{}, fmt.Errorf("grant %q has null auto-approval config key %q", grant.Name, key)
		}
	}
	if _, explicit := raw["mode"]; explicit && cfg.Mode != ModeCert {
		return GrantConfig{}, fmt.Errorf("grant %q must omit config.mode or set it to %q", grant.Name, ModeCert)
	}
	return cfg, nil
}

// autoApproveRefusal checks a parsed config independently of parseConfig's
// role rules, so relaxing those rules can't widen auto-approval.
func autoApproveRefusal(grantName string, cfg GrantConfig) error {
	if mode := cfg.EffectiveMode(); mode != ModeCert {
		return fmt.Errorf("autoApprove refused: grant %q uses mode %q; only mode %q grants with roles [%s] are read-only",
			grantName, mode, ModeCert, RoleReader)
	}
	if cfg.BreakGlass {
		return fmt.Errorf("autoApprove refused: grant %q is BREAK-GLASS", grantName)
	}
	if !slices.Equal(cfg.Roles, []string{RoleReader}) {
		return fmt.Errorf("autoApprove refused: grant %q has roles %v; only exactly [%s] is read-only",
			grantName, cfg.Roles, RoleReader)
	}
	return nil
}

// verifyReaderRBAC never reuses a positive result, including one previously
// reported in AccessProvider.status. The caller supplies the issuance CA;
// this probe's private key is never persisted or put in a credential Secret.
func (p *Provider) verifyReaderRBAC(ctx context.Context, grant v1alpha1.CatalogGrant, cfg GrantConfig, ca *CASigner) error {
	ctx, cancel := context.WithTimeout(metadata.NewOutgoingContext(ctx, nil), readerProbeTimeout)
	defer cancel()
	endpoints, err := resolveEndpoints(grant, cfg, "")
	if err != nil {
		return err
	}
	nodes := endpointNodes(endpoints)
	now := p.now()
	cert, err := ca.MintClientCert(MintOptions{
		Roles: []string{RoleReader}, CommonName: "jita:reader-rbac-check",
		NotBefore: now.Add(-time.Minute), NotAfter: now.Add(time.Minute), Now: now,
	})
	if err != nil {
		return fmt.Errorf("mint reader probe certificate: %w", err)
	}
	defer clear(cert.KeyPEM)
	keyPair, err := tls.X509KeyPair(cert.CertPEM, cert.KeyPEM)
	if err != nil {
		return fmt.Errorf("load reader probe key pair: %w", err)
	}
	serverCA := cfg.serverCAPEM
	if len(serverCA) == 0 {
		serverCA = ca.ServerCAPEM
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(serverCA) {
		return fmt.Errorf("invalid reader probe server CA")
	}
	tlsConfig := &tls.Config{MinVersion: tls.VersionTLS13, RootCAs: roots, Certificates: []tls.Certificate{keyPair}}
	for _, ep := range endpoints {
		if err := probeReaderEndpoint(ctx, tlsConfig, ep, nodes); err != nil {
			return fmt.Errorf("verify reader authorization at %q: %w", ep, err)
		}
	}
	return ctx.Err()
}

func probeReaderEndpoint(ctx context.Context, tlsConfig *tls.Config, endpoint string, nodes []string) error {
	c, err := talosclient.New(ctx, talosclient.WithEndpoints(endpoint), talosclient.WithTLSConfig(tlsConfig))
	if err != nil {
		return err
	}
	defer func() { _ = c.Close() }()

	if err := probeReaderPath(ctx, c.MachineClient, false); err != nil {
		return err
	}
	for _, node := range nodes {
		if err := probeReaderPath(talosclient.WithNode(ctx, node), c.MachineClient, true); err != nil {
			return fmt.Errorf("forwarding to %q: %w", node, err)
		}
	}
	return nil
}

func probeReaderPath(ctx context.Context, c machine.MachineServiceClient, forwarded bool) error {
	version, err := c.Version(ctx, &emptypb.Empty{})
	noForwarding := forwarded && expectedDenial(err, "no request forwarding")
	if !noForwarding {
		if err != nil {
			return fmt.Errorf("reader Version RPC returned %s", status.Code(err))
		}
		messages := version.GetMessages()
		if len(messages) != 1 || messages[0].GetMetadata() != nil ||
			messages[0].GetVersion().GetTag() != readerProbeVersion || !messages[0].GetFeatures().GetRbac() {
			return fmt.Errorf("reader Version RPC did not report Talos %s with RBAC enabled", readerProbeVersion)
		}
	}

	// Talos v1.11.6 authorizes ApplyConfiguration before entering the handler.
	// TRY avoids canceling an existing rollback timeout; malformed YAML fails
	// before validation or changes, and DryRun prevents applying even valid data.
	_, err = c.ApplyConfiguration(ctx, &machine.ApplyConfigurationRequest{
		Mode: machine.ApplyConfigurationRequest_TRY, DryRun: true, Data: []byte("["),
	})
	if noForwarding && expectedDenial(err, "no request forwarding") ||
		!noForwarding && expectedDenial(err, "not authorized") {
		return nil
	}
	return fmt.Errorf("reader ApplyConfiguration RPC did not return the expected authorization denial (code %s)", status.Code(err))
}

func expectedDenial(err error, message string) bool {
	s := status.Convert(err)
	return s.Code() == codes.PermissionDenied && s.Message() == message
}
