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
	base := "baseURL: https://jita.example.com/\noidc:\n  issuer: https://idp.example.com\n"
	session := "session:\n  keyFile: /keys\n"

	cfg, err := LoadConfig(writeConfig(t, dir, base+"  clientIDFile: "+idFile+"\n"+session))
	if err != nil {
		t.Fatal(err)
	}
	if cfg.OIDC.ClientID != "jita-from-secret" {
		t.Fatalf("clientID = %q, want it read from the file", cfg.OIDC.ClientID)
	}
	if cfg.BaseURL != "https://jita.example.com" || cfg.Namespace != "jita" || cfg.Session.MaxAge.Hours() != 1 ||
		cfg.StepUpMaxAge.Minutes() != 5 || !*cfg.OIDC.RequireVerifiedEmail || cfg.OIDC.Scopes[0] != "openid" {
		t.Fatalf("defaults not applied: %+v", cfg)
	}

	for name, tc := range map[string]struct{ body, want string }{
		"both client ID sources": {base + "  clientID: jita\n  clientIDFile: " + idFile + "\n" + session, "only one of"},
		"no client ID":           {base + session, "clientID or oidc.clientIDFile is required"},
		"missing client ID file": {base + "  clientIDFile: " + filepath.Join(dir, "nope") + "\n" + session, "read secret file"},
		"base URL with a path":   {"baseURL: https://jita.example.com/jita\noidc:\n  issuer: https://idp.example.com\n  clientID: jita\n" + session, "must not have a path"},
		"unknown field":          {base + "  clientID: jita\n  clientSecret: oops\n" + session, "unknown field"},
		"bad notifier":           {base + "  clientID: jita\n" + session + "notifications:\n  - type: email\n    urlFile: /x\n", "discord or webhook"},
	} {
		t.Run(name, func(t *testing.T) {
			_, err := LoadConfig(writeConfig(t, t.TempDir(), tc.body))
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("err = %v, want it to mention %q", err, tc.want)
			}
		})
	}
}
