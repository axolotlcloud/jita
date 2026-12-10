package web

import (
	"bytes"
	"errors"
	"fmt"
	"net/netip"
	"net/url"
	"os"
	"strings"
	"time"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"sigs.k8s.io/yaml"

	"github.com/axolotlcloud/jita/internal/catalog"
)

// Config is the jita-web configuration file. Secrets are read from files,
// usually a mounted Secret, and never appear in the file itself.
type Config struct {
	// BaseURL is the external URL of the web interface, for example
	// https://jita.example.com. It's used for redirects, the Origin check,
	// and links in notifications.
	BaseURL string `json:"baseURL"`

	// Namespace holds the AccessRequests. Defaults to jita.
	Namespace string `json:"namespace,omitempty"`

	OIDC    OIDCConfig    `json:"oidc"`
	Session SessionConfig `json:"session"`

	// StepUpMaxAge is how recently an approver must have signed in to
	// approve a high-impact grant. Defaults to 5m.
	StepUpMaxAge metav1.Duration `json:"stepUpMaxAge,omitempty"`

	// ClientIPHeader names a header set by a trusted reverse proxy, such as
	// X-Forwarded-For or X-Real-IP, used to rate-limit sign-ins per client.
	// The rightmost address that isn't a trusted proxy is the client. Leave
	// it empty when clients connect directly.
	ClientIPHeader string `json:"clientIPHeader,omitempty"`

	// TrustedProxies lists the CIDRs of the reverse proxies allowed to set
	// ClientIPHeader. Required with ClientIPHeader.
	TrustedProxies []string `json:"trustedProxies,omitempty"`

	trustedPrefixes []netip.Prefix

	Notifications []NotifierConfig `json:"notifications,omitempty"`
}

// OIDCConfig configures sign-in.
type OIDCConfig struct {
	// Issuer is the OpenID Connect issuer URL.
	Issuer string `json:"issuer"`
	// ClientID is the OAuth client ID. Set this or ClientIDFile.
	ClientID string `json:"clientID,omitempty"`
	// ClientIDFile holds the OAuth client ID, so it can come from a Secret.
	ClientIDFile string `json:"clientIDFile,omitempty"`
	// ClientSecretFile holds the OAuth client secret. Optional for public
	// clients, which rely on PKCE alone.
	ClientSecretFile string `json:"clientSecretFile,omitempty"`
	// Scopes to request. Defaults to openid, profile, and email. openid is
	// always added.
	Scopes []string `json:"scopes,omitempty"`
	// ProviderName is shown on the sign-in button, for example Microsoft.
	ProviderName string `json:"providerName,omitempty"`
	// Claims names the ID token claims to read.
	Claims ClaimsConfig `json:"claims,omitempty"`
	// RequireVerifiedEmail ignores the email claim unless email_verified is
	// true. Defaults to true. email_verified only applies to the standard
	// email claim, so with another Claims.Email, email approvers match only
	// if this is false. Only disable it for a claim the provider guarantees
	// the user can't choose.
	RequireVerifiedEmail *bool `json:"requireVerifiedEmail,omitempty"`
}

// ClaimsConfig names ID token claims.
type ClaimsConfig struct {
	// Email defaults to email.
	Email string `json:"email,omitempty"`
	// Groups defaults to groups.
	Groups string `json:"groups,omitempty"`
	// Name defaults to name, falling back to preferred_username and email.
	Name string `json:"name,omitempty"`
}

// SessionConfig configures session cookies.
type SessionConfig struct {
	// KeyFile holds one or more keys, one per line, each at least 32 bytes.
	// The first key seals new cookies; all keys open existing ones, so keys
	// can be rotated without signing everyone out.
	KeyFile string `json:"keyFile"`
	// MaxAge is how long a session lasts. Defaults to 1h. Group membership
	// and email are read at sign-in, so changes at the identity provider
	// apply within MaxAge.
	MaxAge metav1.Duration `json:"maxAge,omitempty"`
}

// NotifierConfig configures one notification destination.
type NotifierConfig struct {
	// Type is discord or webhook.
	Type string `json:"type"`
	// Name identifies the notifier in logs and metrics.
	Name string `json:"name,omitempty"`
	// URLFile holds the webhook URL.
	URLFile string `json:"urlFile"`
	// SecretFile optionally holds an HMAC key for webhook signatures.
	SecretFile string `json:"secretFile,omitempty"`
}

const (
	defaultStepUpMaxAge  = 5 * time.Minute
	defaultSessionMaxAge = time.Hour
)

// LoadConfig reads and validates the configuration file at path.
func LoadConfig(path string) (*Config, error) {
	data, err := os.ReadFile(path) //nolint:gosec // The path comes from a flag set by the operator.
	if err != nil {
		return nil, fmt.Errorf("read config: %w", err)
	}
	var cfg Config
	if err := yaml.UnmarshalStrict(data, &cfg); err != nil {
		return nil, fmt.Errorf("parse config: %w", err)
	}
	if cfg.OIDC.ClientIDFile != "" {
		if cfg.OIDC.ClientID != "" {
			return nil, errors.New("set only one of oidc.clientID and oidc.clientIDFile")
		}
		id, err := readSecretFile(cfg.OIDC.ClientIDFile)
		if err != nil {
			return nil, err
		}
		cfg.OIDC.ClientID = string(id)
	}
	if err := cfg.setDefaultsAndValidate(); err != nil {
		return nil, err
	}
	return &cfg, nil
}

func (c *Config) setDefaultsAndValidate() error {
	var errs []error
	u, err := url.Parse(c.BaseURL)
	switch {
	case err != nil || u.Host == "" || (u.Scheme != "https" && u.Scheme != "http"):
		errs = append(errs, errors.New("baseURL must be an absolute http or https URL"))
	case u.Path != "" && u.Path != "/":
		errs = append(errs, errors.New("baseURL must not have a path; serve jita-web at the root of its host"))
	case u.RawQuery != "" || u.Fragment != "" || u.User != nil:
		errs = append(errs, errors.New("baseURL must not have a query, fragment, or user info"))
	}
	if err == nil && u.Host != "" {
		// Session cookies are Secure, so they never work over plain HTTP
		// except on localhost, which browsers treat as secure.
		if host := u.Hostname(); u.Scheme == "http" && host != "localhost" && host != "127.0.0.1" && host != "::1" {
			errs = append(errs, errors.New("baseURL must use https (http only works for localhost)"))
		}
		// Browsers leave default ports out of the Origin header.
		if (u.Scheme == "https" && u.Port() == "443") || (u.Scheme == "http" && u.Port() == "80") {
			u.Host = u.Hostname()
			if strings.Contains(u.Host, ":") {
				u.Host = "[" + u.Host + "]"
			}
			c.BaseURL = u.String()
		}
	}
	c.BaseURL = strings.TrimSuffix(c.BaseURL, "/")
	if c.Namespace == "" {
		c.Namespace = catalog.DefaultNamespace
	}
	if c.OIDC.Issuer == "" {
		errs = append(errs, errors.New("oidc.issuer is required"))
	}
	if c.OIDC.ClientID == "" {
		errs = append(errs, errors.New("oidc.clientID or oidc.clientIDFile is required"))
	}
	if len(c.OIDC.Scopes) == 0 {
		c.OIDC.Scopes = []string{"openid", "profile", "email"}
	}
	hasOpenID := false
	for _, s := range c.OIDC.Scopes {
		hasOpenID = hasOpenID || s == "openid"
	}
	if !hasOpenID {
		c.OIDC.Scopes = append([]string{"openid"}, c.OIDC.Scopes...)
	}
	if c.OIDC.ProviderName == "" {
		c.OIDC.ProviderName = "your identity provider"
	}
	if c.OIDC.Claims.Email == "" {
		c.OIDC.Claims.Email = "email"
	}
	if c.OIDC.Claims.Groups == "" {
		c.OIDC.Claims.Groups = "groups"
	}
	if c.OIDC.Claims.Name == "" {
		c.OIDC.Claims.Name = "name"
	}
	if c.OIDC.RequireVerifiedEmail == nil {
		t := true
		c.OIDC.RequireVerifiedEmail = &t
	}
	if c.Session.KeyFile == "" {
		errs = append(errs, errors.New("session.keyFile is required"))
	}
	if c.Session.MaxAge.Duration == 0 {
		c.Session.MaxAge.Duration = defaultSessionMaxAge
	}
	if c.Session.MaxAge.Duration < time.Minute || c.Session.MaxAge.Duration > 24*time.Hour {
		errs = append(errs, errors.New("session.maxAge must be between 1m and 24h"))
	}
	if c.StepUpMaxAge.Duration == 0 {
		c.StepUpMaxAge.Duration = defaultStepUpMaxAge
	}
	if c.StepUpMaxAge.Duration < 0 || c.StepUpMaxAge.Duration > time.Hour {
		errs = append(errs, errors.New("stepUpMaxAge must be at most 1h"))
	}
	if c.ClientIPHeader != "" && len(c.TrustedProxies) == 0 {
		errs = append(errs, errors.New("clientIPHeader needs trustedProxies, the CIDRs of the proxies allowed to set it"))
	}
	c.trustedPrefixes = nil
	for _, cidr := range c.TrustedProxies {
		p, err := netip.ParsePrefix(cidr)
		if err != nil {
			errs = append(errs, fmt.Errorf("trustedProxies: %q isn't a CIDR", cidr))
			continue
		}
		c.trustedPrefixes = append(c.trustedPrefixes, p.Masked())
	}
	for i, n := range c.Notifications {
		if n.Type != "discord" && n.Type != "webhook" {
			errs = append(errs, fmt.Errorf("notifications[%d].type must be discord or webhook", i))
		}
		if n.URLFile == "" {
			errs = append(errs, fmt.Errorf("notifications[%d].urlFile is required", i))
		}
		if n.Type == "discord" && n.SecretFile != "" {
			errs = append(errs, fmt.Errorf("notifications[%d].secretFile is only supported for webhook", i))
		}
	}
	return errors.Join(errs...)
}

func (c *Config) trusted(a netip.Addr) bool {
	a = a.Unmap()
	for _, p := range c.trustedPrefixes {
		if p.Contains(a) {
			return true
		}
	}
	return false
}

// readSecretFile reads a secret and trims surrounding whitespace.
func readSecretFile(path string) ([]byte, error) {
	data, err := os.ReadFile(path) //nolint:gosec // The path comes from the operator's configuration.
	if err != nil {
		return nil, fmt.Errorf("read secret file %s: %w", path, err)
	}
	data = bytes.TrimSpace(data)
	if len(data) == 0 {
		return nil, fmt.Errorf("secret file %s is empty", path)
	}
	return data, nil
}
