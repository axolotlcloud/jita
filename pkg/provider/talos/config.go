// Package talos implements the built-in jita AccessProvider that mints
// short-lived Ed25519 Talos client certificates for non-admin roles.
package talos

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/axolotlcloud/jita/api/v1alpha1"
)

const (
	ProviderName = "talos"

	DefaultCASecretNamespace = "jita-system"
	DefaultCASecretName      = "jita-talos-ca" //nolint:gosec // Kubernetes Secret name, not a credential

	CredentialKey    = "talosconfig"
	CredentialEnvVar = "TALOSCONFIG" //nolint:gosec // environment variable name, not a credential

	RoleReader       = "os:reader"
	RoleEtcdBackup   = "os:etcd:backup"
	RoleOperator     = "os:operator"
	RoleAdmin        = "os:admin"
	RoleImpersonator = "os:impersonator"
)

var (
	validNodeNameRe    = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9._-]{0,62}$`)
	validContextNameRe = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9._-]{0,62}$`)
	validHostLabelRe   = regexp.MustCompile(`^[a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?$`)
)

// GrantConfig is the JSON configuration decoded from CatalogGrant.spec.config
// for the talos provider.
type GrantConfig struct {
	// Roles are the Talos RBAC roles written to the minted certificate's
	// Subject.Organization. Only os:reader is permitted for requester-held
	// certificates; os:admin, os:impersonator, os:etcd:backup, and os:operator
	// are rejected.
	Roles []string `json:"roles"`

	// Endpoints maps logical node names (used as AccessRequest.spec.target
	// when target is Required) to Talos apid addresses (IP, IP:port, hostname,
	// or hostname:port).
	Endpoints map[string]string `json:"endpoints"`

	// ContextName optionally overrides the talosconfig context name.
	// Defaults to "jita-<grant>".
	ContextName string `json:"contextName,omitempty"`

	// ServerCA optionally provides the PEM-encoded CA certificate(s) used by
	// talosctl to verify apid's server certificate (for example when the
	// signing CA Secret only contains a dedicated jita client CA without a
	// ca.crt key).
	ServerCA string `json:"serverCA,omitempty"`

	// serverCAPEM holds the parsed, re-encoded CERTIFICATE-only PEM bundle from
	// ServerCA so raw config bytes are never copied into requester credentials.
	serverCAPEM []byte
}

func parseConfig(grant v1alpha1.CatalogGrant) (GrantConfig, error) {
	if grant.Config == nil || len(bytes.TrimSpace(grant.Config.Raw)) == 0 {
		return GrantConfig{}, fmt.Errorf("grant %q requires talos config with roles and endpoints", grant.Name)
	}
	var cfg GrantConfig
	dec := json.NewDecoder(bytes.NewReader(grant.Config.Raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&cfg); err != nil {
		return GrantConfig{}, fmt.Errorf("grant %q has invalid talos config: %w", grant.Name, err)
	}
	if err := dec.Decode(&struct{}{}); !errors.Is(err, io.EOF) {
		return GrantConfig{}, fmt.Errorf("grant %q has trailing data in talos config", grant.Name)
	}

	if err := validateRoles(grant.Name, cfg.Roles); err != nil {
		return GrantConfig{}, err
	}
	if err := validateEndpoints(grant.Name, cfg.Endpoints); err != nil {
		return GrantConfig{}, err
	}
	if cfg.ContextName != "" && !validContextNameRe.MatchString(cfg.ContextName) {
		return GrantConfig{}, fmt.Errorf("grant %q has invalid config.contextName %q", grant.Name, cfg.ContextName)
	}
	if cfg.ServerCA != "" {
		_, sanitized, err := parseAndSanitizeCertBundlePEM([]byte(cfg.ServerCA))
		if err != nil {
			return GrantConfig{}, fmt.Errorf("grant %q has invalid config.serverCA: %w", grant.Name, err)
		}
		cfg.serverCAPEM = sanitized
	}
	return cfg, nil
}

func validateRoles(grantName string, roles []string) error {
	if len(roles) == 0 {
		return fmt.Errorf("grant %q requires at least one role in config.roles", grantName)
	}
	seen := make(map[string]struct{}, len(roles))
	for _, r := range roles {
		switch r {
		case RoleReader:
		case RoleEtcdBackup, RoleOperator:
			return fmt.Errorf("grant %q forbids role %q: %s allows EtcdSnapshot, which reads raw etcd containing Kubernetes Secrets including %s/%s; reboots and etcd snapshots belong in the in-cluster Tier 2 controller",
				grantName, r, r, DefaultCASecretNamespace, DefaultCASecretName)
		case RoleAdmin:
			return fmt.Errorf("grant %q forbids role %q: os:admin certificates are never issued to requesters; use the in-cluster upgrade controller", grantName, RoleAdmin)
		case RoleImpersonator:
			return fmt.Errorf("grant %q forbids internal Talos role %q", grantName, RoleImpersonator)
		default:
			return fmt.Errorf("grant %q has unsupported Talos role %q (allowed: %s)",
				grantName, r, RoleReader)
		}
		if _, dup := seen[r]; dup {
			return fmt.Errorf("grant %q lists duplicate role %q in config.roles", grantName, r)
		}
		seen[r] = struct{}{}
	}
	return nil
}

func validateEndpoints(grantName string, endpoints map[string]string) error {
	if len(endpoints) == 0 {
		return fmt.Errorf("grant %q requires at least one entry in config.endpoints", grantName)
	}
	for node, addr := range endpoints {
		if !validNodeNameRe.MatchString(node) {
			return fmt.Errorf("grant %q has invalid node name %q in config.endpoints", grantName, node)
		}
		if err := validateEndpointAddress(addr); err != nil {
			return fmt.Errorf("grant %q has invalid endpoint %q for node %q: %w", grantName, addr, node, err)
		}
	}
	return nil
}

func validateEndpointAddress(raw string) error {
	if raw == "" || strings.TrimSpace(raw) != raw {
		return errors.New("endpoint must be non-empty without surrounding whitespace")
	}
	if strings.ContainsAny(raw, " \t\r\n/\\") || strings.Contains(raw, "://") {
		return errors.New("endpoint must be an IP, host, or host:port without scheme or path")
	}
	if _, err := netip.ParseAddr(raw); err == nil {
		return nil
	}
	if _, err := netip.ParseAddrPort(raw); err == nil {
		return nil
	}
	host := raw
	if h, portStr, err := net.SplitHostPort(raw); err == nil {
		port, pErr := strconv.Atoi(portStr)
		if pErr != nil || port < 1 || port > 65535 {
			return fmt.Errorf("invalid port %q", portStr)
		}
		host = h
		if _, err := netip.ParseAddr(host); err == nil {
			return nil
		}
	}
	if !isValidHostname(host) {
		return errors.New("must be a valid IP address or RFC 1123 hostname")
	}
	return nil
}

func isValidHostname(host string) bool {
	if len(host) == 0 || len(host) > 253 {
		return false
	}
	host = strings.TrimSuffix(host, ".")
	if host == "" {
		return false
	}
	for _, label := range strings.Split(host, ".") {
		if !validHostLabelRe.MatchString(label) {
			return false
		}
	}
	return true
}

func endpointNodes(endpoints []string) []string {
	seen := make(map[string]struct{}, len(endpoints))
	nodes := make([]string, 0, len(endpoints))
	for _, ep := range endpoints {
		host := ep
		if h, _, err := net.SplitHostPort(ep); err == nil {
			host = h
		}
		if _, dup := seen[host]; dup {
			continue
		}
		seen[host] = struct{}{}
		nodes = append(nodes, host)
	}
	return nodes
}

func resolveEndpoints(grant v1alpha1.CatalogGrant, cfg GrantConfig, target string) ([]string, error) {
	switch grant.Target {
	case v1alpha1.TargetRequired:
		if target == "" {
			return nil, fmt.Errorf("grant %q requires a target node", grant.Name)
		}
		addr, ok := cfg.Endpoints[target]
		if !ok {
			return nil, fmt.Errorf("target node %q is not in grant %q config.endpoints", target, grant.Name)
		}
		return []string{addr}, nil
	case v1alpha1.TargetNone:
		if target != "" {
			return nil, fmt.Errorf("grant %q has target None and forbids target %q", grant.Name, target)
		}
		names := make([]string, 0, len(cfg.Endpoints))
		for name := range cfg.Endpoints {
			names = append(names, name)
		}
		slices.Sort(names)

		seen := make(map[string]struct{}, len(names))
		endpoints := make([]string, 0, len(names))
		for _, name := range names {
			addr := cfg.Endpoints[name]
			if _, dup := seen[addr]; dup {
				continue
			}
			seen[addr] = struct{}{}
			endpoints = append(endpoints, addr)
		}
		return endpoints, nil
	default:
		return nil, fmt.Errorf("grant %q has unknown target mode %q", grant.Name, grant.Target)
	}
}
