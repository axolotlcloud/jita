package web

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func writeConfig(t *testing.T, dir, body string) string {
	t.Helper()
	p := filepath.Join(dir, "config.yaml")
	if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestLoadConfig(t *testing.T) {
	dir := t.TempDir()
	idFile := filepath.Join(dir, "client-id")
	if err := os.WriteFile(idFile, []byte("jita-from-secret\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	base := "baseURL: https://jita.example.com/\nsources:\n  - name: sso\n    oidc:\n      issuer: https://idp.example.com\n"
	session := "session:\n  keyFile: /keys\n"

	cfg, err := LoadConfig(writeConfig(t, dir, base+"      clientIDFile: "+idFile+"\n"+session))
	if err != nil {
		t.Fatal(err)
	}
	if len(cfg.Sources) != 1 || cfg.Sources[0].Name != "sso" || cfg.Sources[0].DisplayName != "sso" {
		t.Fatalf("sources = %+v", cfg.Sources)
	}
	oidcCfg := cfg.Sources[0].OIDC
	if oidcCfg.ClientID != "jita-from-secret" {
		t.Fatalf("clientID = %q, want it read from the file", oidcCfg.ClientID)
	}
	if cfg.BaseURL != "https://jita.example.com" || cfg.Namespace != "jita" || cfg.Session.MaxAge.Hours() != 1 ||
		oidcCfg.DisplayNameClaim != "name" || !*oidcCfg.RequireVerifiedEmail || oidcCfg.Scopes[0] != "openid" {
		t.Fatalf("defaults not applied: %+v", cfg)
	}

	// Custom displayNameClaim and acrValues are accepted.
	cfg2, err := LoadConfig(writeConfig(t, dir, base+"      clientID: jita\n      displayNameClaim: nickname\n      acrValues:\n        - phr\n        - urn:mace:incommon:iap:silver\n"+session))
	if err != nil {
		t.Fatalf("custom displayNameClaim/acrValues: %v", err)
	}
	if cfg2.Sources[0].OIDC.DisplayNameClaim != "nickname" || len(cfg2.Sources[0].OIDC.ACRValues) != 2 {
		t.Fatalf("got %+v", cfg2.Sources[0].OIDC)
	}

	// Fingerprint changes whenever any security-relevant OIDC field changes.
	baseFP := oidcCfg.fingerprint()
	f := false
	for name, mutate := range map[string]func(*OIDCConfig){
		"issuer":               func(o *OIDCConfig) { o.Issuer = "https://other.example.com" },
		"clientID":             func(o *OIDCConfig) { o.ClientID = "other" },
		"displayNameClaim":     func(o *OIDCConfig) { o.DisplayNameClaim = "nickname" },
		"requireVerifiedEmail": func(o *OIDCConfig) { o.RequireVerifiedEmail = &f },
		"acrValues":            func(o *OIDCConfig) { o.ACRValues = []string{"phr"} },
		"scopes":               func(o *OIDCConfig) { o.Scopes = []string{"openid", "profile", "email", "groups"} },
	} {
		cp := *oidcCfg
		mutate(&cp)
		if cp.fingerprint() == baseFP {
			t.Errorf("fingerprint unchanged after mutating %s", name)
		}
	}

	for in, want := range map[string]string{
		"https://jita.example.com:443/": "https://jita.example.com",
		"https://jita.example.com:8443": "https://jita.example.com:8443",
		"http://localhost:8080":         "http://localhost:8080",
	} {
		cfg, err := LoadConfig(writeConfig(t, t.TempDir(), "baseURL: "+in+"\nsources:\n  - name: sso\n    oidc:\n      issuer: https://idp.example.com\n      clientID: jita\n"+session))
		if err != nil || cfg.BaseURL != want {
			t.Errorf("baseURL %s = %q, %v; want %s", in, cfg.BaseURL, err, want)
		}
	}

	for name, tc := range map[string]struct{ body, want string }{
		"no sources":              {"baseURL: https://jita.example.com\n" + session, "at least one entry in sources"},
		"reserved kubernetes":     {"baseURL: https://jita.example.com\nsources:\n  - name: kubernetes\n    oidc:\n      issuer: https://idp.example.com\n      clientID: jita\n" + session, "reserved"},
		"invalid source name":     {"baseURL: https://jita.example.com\nsources:\n  - name: bad:name\n    oidc:\n      issuer: https://idp.example.com\n      clientID: jita\n" + session, "must match"},
		"duplicate source name":   {"baseURL: https://jita.example.com\nsources:\n  - name: sso\n    oidc:\n      issuer: https://idp.example.com\n      clientID: jita\n  - name: sso\n    oidc:\n      issuer: https://idp2.example.com\n      clientID: jita\n" + session, "duplicated"},
		"missing oidc":            {"baseURL: https://jita.example.com\nsources:\n  - name: sso\n" + session, "oidc is required"},
		"both client ID sources":  {base + "      clientID: jita\n      clientIDFile: " + idFile + "\n" + session, "only one of"},
		"no client ID":            {base + session, "clientID or oidc.clientIDFile is required"},
		"missing client ID file":  {base + "      clientIDFile: " + filepath.Join(dir, "nope") + "\n" + session, "read secret file"},
		"plain HTTP base URL":     {"baseURL: http://jita.example.com\nsources:\n  - name: sso\n    oidc:\n      issuer: https://idp.example.com\n      clientID: jita\n" + session, "must use https"},
		"base URL with a path":    {"baseURL: https://jita.example.com/jita\nsources:\n  - name: sso\n    oidc:\n      issuer: https://idp.example.com\n      clientID: jita\n" + session, "must not have a path"},
		"unknown field":           {base + "      clientID: jita\n      clientSecret: oops\n" + session, "unknown field"},
		"removed providers field": {"baseURL: https://jita.example.com\nproviders:\n  - name: sso\n    oidc:\n      issuer: https://idp.example.com\n      clientID: jita\n" + session, "unknown field"},
		"removed stepUpMaxAge":    {base + "      clientID: jita\n" + session + "stepUpMaxAge: 5m\n", "unknown field"},
		"removed oidc.claims":     {base + "      clientID: jita\n      claims:\n        email: upn\n" + session, "unknown field"},
		"empty acrValue":          {base + "      clientID: jita\n      acrValues:\n        - \"\"\n" + session, "acrValues[0]"},
		"whitespace acrValue":     {base + "      clientID: jita\n      acrValues:\n        - \"a b\"\n" + session, "acrValues[0]"},
		"bad notifier":            {base + "      clientID: jita\n" + session + "notifications:\n  - type: email\n    urlFile: /x\n", "discord or webhook"},
	} {
		t.Run(name, func(t *testing.T) {
			_, err := LoadConfig(writeConfig(t, t.TempDir(), tc.body))
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("err = %v, want it to mention %q", err, tc.want)
			}
		})
	}
}
