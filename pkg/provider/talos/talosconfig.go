package talos

import (
	"crypto/x509"
	"encoding/base64"
	"errors"
	"fmt"
	"slices"

	"sigs.k8s.io/yaml"
)

// TalosConfig mirrors the talosctl client configuration YAML schema
// (github.com/siderolabs/talos/pkg/machinery/client/config).
type TalosConfig struct {
	Context  string                   `json:"context"`
	Contexts map[string]*TalosContext `json:"contexts"`
}

// TalosContext holds the endpoints, default nodes, and base64-encoded PEM TLS
// material for a single talosctl context.
type TalosContext struct {
	Endpoints []string `json:"endpoints"`
	Nodes     []string `json:"nodes,omitempty"`
	CA        string   `json:"ca"`
	Crt       string   `json:"crt"`
	Key       string   `json:"key"`
}

// ParsedTalosConfig is the decoded representation of a rendered talosconfig.
type ParsedTalosConfig struct {
	ContextName string
	Endpoints   []string
	Nodes       []string
	CAPEM       []byte
	CertPEM     []byte
	KeyPEM      []byte
	Cert        *x509.Certificate
}

// RenderTalosConfig renders a talosconfig YAML document with base64-encoded PEM
// TLS material for the given context, endpoints, and default nodes.
func RenderTalosConfig(contextName string, endpoints, nodes []string, caPEM, certPEM, keyPEM []byte) ([]byte, error) {
	if contextName == "" {
		return nil, errors.New("talosconfig context name is empty")
	}
	if len(endpoints) == 0 {
		return nil, errors.New("talosconfig requires at least one endpoint")
	}
	if len(caPEM) == 0 || len(certPEM) == 0 || len(keyPEM) == 0 {
		return nil, errors.New("talosconfig requires ca, crt, and key PEM material")
	}

	cfg := TalosConfig{
		Context: contextName,
		Contexts: map[string]*TalosContext{
			contextName: {
				Endpoints: slices.Clone(endpoints),
				Nodes:     slices.Clone(nodes),
				CA:        base64.StdEncoding.EncodeToString(caPEM),
				Crt:       base64.StdEncoding.EncodeToString(certPEM),
				Key:       base64.StdEncoding.EncodeToString(keyPEM),
			},
		},
	}
	out, err := yaml.Marshal(cfg)
	if err != nil {
		return nil, fmt.Errorf("marshal talosconfig: %w", err)
	}
	return out, nil
}

// ParseTalosConfig parses a talosconfig YAML document and decodes its active
// context's client certificate.
func ParseTalosConfig(data []byte) (*ParsedTalosConfig, error) {
	var cfg TalosConfig
	if err := yaml.Unmarshal(data, &cfg); err != nil {
		return nil, fmt.Errorf("unmarshal talosconfig: %w", err)
	}
	if cfg.Context == "" {
		return nil, errors.New("talosconfig has empty context")
	}
	tctx, ok := cfg.Contexts[cfg.Context]
	if !ok || tctx == nil {
		return nil, fmt.Errorf("talosconfig context %q not found", cfg.Context)
	}
	caPEM, err := base64.StdEncoding.DecodeString(tctx.CA)
	if err != nil {
		return nil, fmt.Errorf("decode talosconfig ca: %w", err)
	}
	certPEM, err := base64.StdEncoding.DecodeString(tctx.Crt)
	if err != nil {
		return nil, fmt.Errorf("decode talosconfig crt: %w", err)
	}
	keyPEM, err := base64.StdEncoding.DecodeString(tctx.Key)
	if err != nil {
		return nil, fmt.Errorf("decode talosconfig key: %w", err)
	}
	certs, _, err := parseAndSanitizeCertBundlePEM(certPEM)
	if err != nil {
		return nil, fmt.Errorf("parse talosconfig client certificate: %w", err)
	}
	return &ParsedTalosConfig{
		ContextName: cfg.Context,
		Endpoints:   tctx.Endpoints,
		Nodes:       tctx.Nodes,
		CAPEM:       caPEM,
		CertPEM:     certPEM,
		KeyPEM:      keyPEM,
		Cert:        certs[0],
	}, nil
}
