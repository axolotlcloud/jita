package web

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	"github.com/axolotlcloud/jita/api/v1alpha1"
	"github.com/axolotlcloud/jita/internal/catalog"
)

// testIdP is an OpenID provider with discovery, JWKS, and token endpoints.
// The token endpoint checks the PKCE verifier and returns an ID token built
// from the test's claims and signing choice.
type testIdP struct {
	srv          *httptest.Server
	rsa          *rsa.PrivateKey
	ec           *ecdsa.PrivateKey
	algs         []string
	issSupported bool

	mu        sync.Mutex
	challenge string
	claims    map[string]any
	sign      func(t *testing.T, payload []byte) string
	t         *testing.T
}

func newTestIdP(t *testing.T) *testIdP {
	t.Helper()
	rk, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	ek, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	idp := &testIdP{rsa: rk, ec: ek, algs: []string{"RS256"}, t: t}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /.well-known/openid-configuration", func(w http.ResponseWriter, _ *http.Request) {
		doc := map[string]any{
			"issuer":                                idp.srv.URL,
			"authorization_endpoint":                idp.srv.URL + "/authorize",
			"token_endpoint":                        idp.srv.URL + "/token",
			"jwks_uri":                              idp.srv.URL + "/jwks",
			"id_token_signing_alg_values_supported": idp.algs,
		}
		if idp.issSupported {
			doc["authorization_response_iss_parameter_supported"] = true
		}
		_ = json.NewEncoder(w).Encode(doc)
	})
	mux.HandleFunc("GET /jwks", func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(jose.JSONWebKeySet{Keys: []jose.JSONWebKey{
			{Key: &rk.PublicKey, KeyID: "rsa", Algorithm: "RS256", Use: "sig"},
			{Key: &ek.PublicKey, KeyID: "ec", Algorithm: "ES256", Use: "sig"},
		}})
	})
	mux.HandleFunc("POST /token", func(w http.ResponseWriter, r *http.Request) {
		idp.mu.Lock()
		defer idp.mu.Unlock()
		sum := sha256.Sum256([]byte(r.PostFormValue("code_verifier")))
		if r.PostFormValue("code") != "good-code" || base64.RawURLEncoding.EncodeToString(sum[:]) != idp.challenge {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusBadRequest)
			_, _ = w.Write([]byte(`{"error":"invalid_grant"}`))
			return
		}
		payload, _ := json.Marshal(idp.claims)
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"access_token": "at",
			"token_type":   "Bearer",
			"id_token":     idp.sign(idp.t, payload),
		})
	})
	idp.srv = httptest.NewServer(mux)
	t.Cleanup(idp.srv.Close)
	idp.sign = idp.signWith(jose.RS256, jose.JSONWebKey{Key: rk, KeyID: "rsa"})
	return idp
}

func (idp *testIdP) signWith(alg jose.SignatureAlgorithm, key any) func(*testing.T, []byte) string {
	return func(t *testing.T, payload []byte) string {
		s, err := jose.NewSigner(jose.SigningKey{Algorithm: alg, Key: key}, (&jose.SignerOptions{}).WithType("JWT"))
		if err != nil {
			t.Fatal(err)
		}
		jws, err := s.Sign(payload)
		if err != nil {
			t.Fatal(err)
		}
		out, err := jws.CompactSerialize()
		if err != nil {
			t.Fatal(err)
		}
		return out
	}
}

func (idp *testIdP) authenticator(t *testing.T, mutate func(*Config)) *oidcAuthenticator {
	t.Helper()
	cfg := &Config{
		BaseURL: testBaseURL,
		Sources: []SourceConfig{{
			Name: testSource,
			OIDC: &OIDCConfig{Issuer: idp.srv.URL, ClientID: "jita"},
		}},
		Session: SessionConfig{KeyFile: "unused"},
	}
	if mutate != nil {
		mutate(cfg)
	}
	if err := cfg.setDefaultsAndValidate(); err != nil {
		t.Fatal(err)
	}
	a, err := NewOIDCAuthenticator(cfg.BaseURL, cfg.Sources[0])
	if err != nil {
		t.Fatal(err)
	}
	if err := a.discoverOnce(context.Background()); err != nil {
		t.Fatal(err)
	}
	return a
}

// signIn runs the code flow and returns the verified claims. claims
// override or, with a nil value, remove the defaults.
func (idp *testIdP) signIn(t *testing.T, a *oidcAuthenticator, claims map[string]any) (*idClaims, error) {
	t.Helper()
	const nonce = "n-123"
	verifier := "verifier-0123456789-0123456789-0123456789-0123456789"
	authURL, err := a.AuthCodeURL("state-1", nonce, verifier, false)
	if err != nil {
		t.Fatal(err)
	}
	u, _ := url.Parse(authURL)
	now := time.Now()
	c := map[string]any{
		"iss":       idp.srv.URL,
		"sub":       "sub-erin",
		"aud":       "jita",
		"exp":       now.Add(5 * time.Minute).Unix(),
		"iat":       now.Unix(),
		"nonce":     nonce,
		"auth_time": now.Unix(),
	}
	for k, v := range claims {
		if v == nil {
			delete(c, k)
		} else {
			c[k] = v
		}
	}
	idp.mu.Lock()
	idp.challenge = u.Query().Get("code_challenge")
	idp.claims = c
	idp.mu.Unlock()
	return a.Exchange(context.Background(), "good-code", verifier)
}

func TestOIDCAuthCodeURL(t *testing.T) {
	idp := newTestIdP(t)
	a := idp.authenticator(t, nil)
	for _, stepUp := range []bool{false, true} {
		raw, err := a.AuthCodeURL("st", "nn", "verifier-0123456789-0123456789-0123456789-0123456789", stepUp)
		if err != nil {
			t.Fatal(err)
		}
		u, _ := url.Parse(raw)
		q := u.Query()
		if !strings.HasPrefix(raw, idp.srv.URL+"/authorize?") || q.Get("response_type") != "code" || q.Get("client_id") != "jita" ||
			q.Get("redirect_uri") != testBaseURL+"/callback/"+testSource || q.Get("state") != "st" || q.Get("nonce") != "nn" ||
			q.Get("code_challenge_method") != "S256" || q.Get("code_challenge") == "" || !strings.Contains(q.Get("scope"), "openid") ||
			q.Get("acr_values") != "" {
			t.Fatalf("AuthCodeURL(stepUp=%v) = %s", stepUp, raw)
		}
		if got := q.Get("prompt") == "login"; got != stepUp {
			t.Fatalf("AuthCodeURL(stepUp=%v) prompt=%q", stepUp, q.Get("prompt"))
		}
		if got := q.Get("max_age"); got != "" {
			t.Fatalf("AuthCodeURL(stepUp=%v) max_age=%q, want empty", stepUp, got)
		}
	}

	// Configured acrValues are sent as space-separated acr_values.
	aACR := idp.authenticator(t, func(c *Config) {
		c.Sources[0].OIDC.ACRValues = []string{"phr", "phrh"}
	})
	raw, err := aACR.AuthCodeURL("st", "nn", "verifier-0123456789-0123456789-0123456789-0123456789", true)
	if err != nil {
		t.Fatal(err)
	}
	u, _ := url.Parse(raw)
	if got := u.Query().Get("acr_values"); got != "phr phrh" {
		t.Fatalf("acr_values = %q, want %q", got, "phr phrh")
	}
}

func TestOIDCExchange(t *testing.T) {
	idp := newTestIdP(t)
	a := idp.authenticator(t, nil)

	c, err := idp.signIn(t, a, map[string]any{
		"name": "Erin Example", "email": "Erin@Example.COM", "email_verified": true,
		"groups": []string{"approvers", "dev"}, "amr": []string{"pwd", "mfa"}, "auth_time": 1700000000,
	})
	if err != nil {
		t.Fatalf("valid sign-in: %v", err)
	}
	if c.Issuer != idp.srv.URL || c.Subject != "sub-erin" || c.Nonce != "n-123" || c.Name != "Erin Example" ||
		c.Email != "Erin@Example.COM" || !c.Claims["email"].Complete || len(c.Claims["email"].Values) != 1 || c.Claims["email"].Values[0] != "erin@example.com" ||
		!c.Claims["groups"].Complete || len(c.Claims["groups"].Values) != 2 || !c.Claims["amr"].Complete || len(c.Claims["amr"].Values) != 2 ||
		c.AuthTime != 1700000000 || !c.Claims["auth_time"].Complete || len(c.Claims["auth_time"].Values) != 1 || c.Claims["auth_time"].Values[0] != "2023-11-14T22:13:20Z" {
		t.Fatalf("claims = %+v", c)
	}

	for name, tc := range map[string]struct {
		claims map[string]any
		check  func(*idClaims) bool
	}{
		"string auth_time": {map[string]any{"auth_time": "1700000001"}, func(c *idClaims) bool {
			return c.AuthTime == 1700000001 && len(c.Claims["auth_time"].Values) == 1 && c.Claims["auth_time"].Values[0] == "2023-11-14T22:13:21Z"
		}},
		"missing auth_time": {map[string]any{"auth_time": nil}, func(c *idClaims) bool {
			_, has := c.Claims["auth_time"]
			return c.AuthTime == 0 && !has
		}},
		"string email_verified": {map[string]any{"email": "E@Example.com", "email_verified": "true"}, func(c *idClaims) bool {
			return c.Claims["email"].Complete && len(c.Claims["email"].Values) == 1 && c.Claims["email"].Values[0] == "e@example.com"
		}},
		"false email_verified": {map[string]any{"email": "e@example.com", "email_verified": false}, func(c *idClaims) bool {
			return !c.Claims["email"].Complete && len(c.Claims["email"].Values) == 0 && c.Claims["email"].Unknown == catalog.ClaimUnknownUnverified
		}},
		"missing email_verified": {map[string]any{"email": "e@example.com"}, func(c *idClaims) bool {
			return !c.Claims["email"].Complete && len(c.Claims["email"].Values) == 0 && c.Claims["email"].Unknown == catalog.ClaimUnknownUnverified
		}},
		"groups as a string": {map[string]any{"groups": "approvers"}, func(c *idClaims) bool {
			return c.Claims["groups"].Complete && len(c.Claims["groups"].Values) == 1 && c.Claims["groups"].Values[0] == "approvers"
		}},
		"empty groups array":      {map[string]any{"groups": []string{}}, func(c *idClaims) bool { return c.Claims["groups"].Complete && len(c.Claims["groups"].Values) == 0 }},
		"preferred_username name": {map[string]any{"preferred_username": "erin"}, func(c *idClaims) bool { return c.Name == "erin" }},
		"email fallback name":     {map[string]any{"email": "erin@example.com"}, func(c *idClaims) bool { return c.Name == "erin@example.com" }},
		"several audiences, azp":  {map[string]any{"aud": []string{"jita", "other"}, "azp": "jita"}, func(c *idClaims) bool { return true }},
		"non-string group skipped": {map[string]any{"groups": []any{"a", 7}}, func(c *idClaims) bool {
			return !c.Claims["groups"].Complete && len(c.Claims["groups"].Values) == 1 && c.Claims["groups"].Values[0] == "a"
		}},
		"groups overage": {map[string]any{"_claim_names": map[string]any{"groups": "src1"}, "_claim_sources": map[string]any{"src1": map[string]any{"endpoint": "https://graph.example.com/groups"}}}, func(c *idClaims) bool {
			return c.GroupsOverage && !c.Claims["groups"].Complete && len(c.Claims["groups"].Values) == 0 && c.Claims["groups"].Unknown == catalog.ClaimUnknownOverage
		}},
		"generic distributed claim overage": {map[string]any{"roles": []string{"partial"}, "_claim_names": map[string]any{"roles": "src1"}, "_claim_sources": map[string]any{"src1": map[string]any{"endpoint": "https://graph.example.com/roles"}}}, func(c *idClaims) bool {
			return !c.GroupsOverage && !c.Claims["roles"].Complete && len(c.Claims["roles"].Values) == 0 && c.Claims["roles"].Unknown == catalog.ClaimUnknownOverage
		}},
		"hasgroups": {map[string]any{"hasgroups": true}, func(c *idClaims) bool {
			return c.GroupsOverage && c.Claims["groups"].Unknown == catalog.ClaimUnknownOverage
		}},
		"no overage": {nil, func(c *idClaims) bool { return !c.GroupsOverage }},
	} {
		t.Run(name, func(t *testing.T) {
			c, err := idp.signIn(t, a, tc.claims)
			if err != nil {
				t.Fatalf("sign-in failed: %v", err)
			}
			if !tc.check(c) {
				t.Fatalf("claims = %+v", c)
			}
		})
	}

	pubDER, _ := x509.MarshalPKIXPublicKey(&idp.rsa.PublicKey)
	pubPEM := pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: pubDER})
	header := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"none","typ":"JWT"}`))
	otherKey, _ := rsa.GenerateKey(rand.Reader, 2048)
	for name, tc := range map[string]struct {
		claims map[string]any
		sign   func(*testing.T, []byte) string
	}{
		"wrong audience":                {claims: map[string]any{"aud": "someone-else"}},
		"several audiences without azp": {claims: map[string]any{"aud": []string{"jita", "other"}}},
		"several audiences, wrong azp":  {claims: map[string]any{"aud": []string{"jita", "other"}, "azp": "other"}},
		"wrong issuer":                  {claims: map[string]any{"iss": "https://evil.example.com"}},
		"expired":                       {claims: map[string]any{"exp": time.Now().Add(-10 * time.Minute).Unix(), "iat": time.Now().Add(-20 * time.Minute).Unix()}},
		"alg none": {sign: func(_ *testing.T, payload []byte) string {
			return header + "." + base64.RawURLEncoding.EncodeToString(payload) + "."
		}},
		"HS256 with the public key": {sign: idp.signWith(jose.HS256, pubPEM)},
		"unknown signing key":       {sign: idp.signWith(jose.RS256, jose.JSONWebKey{Key: otherKey, KeyID: "rsa"})},
	} {
		t.Run(name, func(t *testing.T) {
			if tc.sign != nil {
				defer func(orig func(*testing.T, []byte) string) { idp.sign = orig }(idp.sign)
				idp.sign = tc.sign
			}
			if c, err := idp.signIn(t, a, tc.claims); err == nil {
				t.Fatalf("accepted an ID token that should be refused: %+v", c)
			}
		})
	}

	t.Run("wrong PKCE verifier", func(t *testing.T) {
		if _, err := a.AuthCodeURL("s", "n", "verifier-0123456789-0123456789-0123456789-0123456789", false); err != nil {
			t.Fatal(err)
		}
		idp.mu.Lock()
		idp.challenge = "not-the-challenge"
		idp.mu.Unlock()
		if _, err := a.Exchange(context.Background(), "good-code", "verifier-0123456789-0123456789-0123456789-0123456789"); err == nil {
			t.Fatal("exchange succeeded with a verifier that doesn't match the challenge")
		}
	})
}

func TestOIDCDisplayNameAndVerifiedEmail(t *testing.T) {
	idp := newTestIdP(t)
	a := idp.authenticator(t, func(c *Config) { c.Sources[0].OIDC.DisplayNameClaim = "nickname" })

	// displayNameClaim selects the informational display name; email_verified
	// gates only the standard email claim while other claims (like upn) pass
	// through with their real names and exact values.
	c, err := idp.signIn(t, a, map[string]any{"nickname": "Erin", "upn": "Erin@Example.com", "email": "Admin@Example.com", "email_verified": true})
	if err != nil {
		t.Fatal(err)
	}
	if c.Name != "Erin" || !c.Claims["email"].Complete || len(c.Claims["email"].Values) != 1 || c.Claims["email"].Values[0] != "admin@example.com" ||
		!c.Claims["upn"].Complete || len(c.Claims["upn"].Values) != 1 || c.Claims["upn"].Values[0] != "Erin@Example.com" {
		t.Fatalf("claims = %+v", c)
	}

	// Unverified standard email is marked unknown.
	c2, err := idp.signIn(t, a, map[string]any{"email": "Admin@Example.com", "email_verified": false})
	if err != nil {
		t.Fatal(err)
	}
	if len(c2.Claims["email"].Values) != 0 || c2.Claims["email"].Complete || c2.Claims["email"].Unknown != catalog.ClaimUnknownUnverified {
		t.Fatalf("unverified standard email leaked: %+v", c2.Claims["email"])
	}

	// requireVerifiedEmail: false trusts and lowercases standard email.
	optOut := func(c *Config) {
		f := false
		c.Sources[0].OIDC.RequireVerifiedEmail = &f
	}
	c3, err := idp.signIn(t, idp.authenticator(t, optOut), map[string]any{"email": "Other@Example.com"})
	if err != nil || !c3.Claims["email"].Complete || len(c3.Claims["email"].Values) != 1 || c3.Claims["email"].Values[0] != "other@example.com" {
		t.Fatalf("requireVerifiedEmail: false should trust and lowercase email: %+v, %v", c3, err)
	}
}

func TestOIDCSigningAlgorithms(t *testing.T) {
	idp := newTestIdP(t)
	idp.algs = []string{"ES256", "RS256"}
	a := idp.authenticator(t, nil)
	idp.sign = idp.signWith(jose.ES256, jose.JSONWebKey{Key: idp.ec, KeyID: "ec"})
	if _, err := idp.signIn(t, a, nil); err != nil {
		t.Fatalf("ES256 ID token from a provider that advertises ES256: %v", err)
	}

	idp2 := newTestIdP(t)
	idp2.algs = []string{"none", "HS256"}
	a2 := idp2.authenticator(t, nil)
	if _, err := idp2.signIn(t, a2, nil); err != nil {
		t.Fatalf("RS256 fallback: %v", err)
	}
	pubDER, _ := x509.MarshalPKIXPublicKey(&idp2.rsa.PublicKey)
	idp2.sign = idp2.signWith(jose.HS256, pubDER)
	if _, err := idp2.signIn(t, a2, nil); err == nil {
		t.Fatal("accepted HS256 because the provider advertised it")
	}

	if got := signingAlgs([]string{"none", "HS512", "EdDSA", "PS256", "EdDSA"}); strings.Join(got, ",") != "EdDSA,PS256" {
		t.Fatalf("signingAlgs = %v", got)
	}
}

func TestOIDCSignInEndToEnd(t *testing.T) {
	idp := newTestIdP(t)
	a := idp.authenticator(t, nil)
	ac := testCatalog()
	e := newTestEnv(t, ac, testAccessProvider())
	e.srv.auths[testSource] = a
	e.srv.cfg.Sources[0].OIDC.Issuer = idp.srv.URL

	rr := e.get("/login?source="+testSource+"&next=%2Factive", nil)
	u, _ := url.Parse(rr.Header().Get("Location"))
	q := u.Query()
	now := time.Now()
	payload := map[string]any{
		"iss": idp.srv.URL, "sub": "sub-erin", "aud": "jita", "exp": now.Add(5 * time.Minute).Unix(), "iat": now.Unix(),
		"nonce": q.Get("nonce"), "auth_time": now.Unix(), "name": "Erin Example",
	}
	idp.mu.Lock()
	idp.challenge = q.Get("code_challenge")
	idp.claims = payload
	idp.mu.Unlock()
	req := httptest.NewRequest(http.MethodGet, "/callback/"+testSource+"?code=good-code&state="+url.QueryEscape(q.Get("state"))+"&iss="+url.QueryEscape(idp.srv.URL), nil)
	for _, c := range rr.Result().Cookies() {
		req.AddCookie(c)
	}
	rr = e.do(req)
	if rr.Code != http.StatusSeeOther || rr.Header().Get("Location") != "/active" {
		t.Fatalf("callback = %d %q: %s", rr.Code, rr.Header().Get("Location"), rr.Body.String())
	}
}

func TestOIDCIssuerParameterEnforcement(t *testing.T) {
	idp := newTestIdP(t)
	idp.issSupported = true
	a := idp.authenticator(t, nil)
	if !a.IssuerParamSupported() {
		t.Fatal("IssuerParamSupported() = false, want true when advertised in discovery")
	}

	ac := testCatalog()
	e := newTestEnv(t, ac, testAccessProvider())
	e.srv.auths[testSource] = a
	e.srv.cfg.Sources[0].OIDC.Issuer = idp.srv.URL

	startLogin := func() ([]*http.Cookie, string) {
		rr := e.get("/login?source="+testSource+"&next=%2Factive", nil)
		u, _ := url.Parse(rr.Header().Get("Location"))
		q := u.Query()
		now := time.Now()
		idp.mu.Lock()
		idp.challenge = q.Get("code_challenge")
		idp.claims = map[string]any{
			"iss": idp.srv.URL, "sub": "sub-erin", "aud": "jita", "exp": now.Add(5 * time.Minute).Unix(), "iat": now.Unix(),
			"nonce": q.Get("nonce"), "auth_time": now.Unix(), "name": "Erin Example",
		}
		idp.mu.Unlock()
		return rr.Result().Cookies(), q.Get("state")
	}

	// Missing iss is rejected when discovery advertises support.
	cookies, state := startLogin()
	req := httptest.NewRequest(http.MethodGet, "/callback/"+testSource+"?code=good-code&state="+url.QueryEscape(state), nil)
	for _, c := range cookies {
		req.AddCookie(c)
	}
	if rr := e.do(req); rr.Code != http.StatusBadRequest {
		t.Fatalf("missing iss when supported = %d, want 400", rr.Code)
	}

	// Duplicate iss parameters are rejected (including empty first value).
	cookies, state = startLogin()
	req = httptest.NewRequest(http.MethodGet, "/callback/"+testSource+"?code=good-code&state="+url.QueryEscape(state)+"&iss=&iss="+url.QueryEscape(idp.srv.URL), nil)
	for _, c := range cookies {
		req.AddCookie(c)
	}
	if rr := e.do(req); rr.Code != http.StatusBadRequest {
		t.Fatalf("duplicate iss = %d, want 400", rr.Code)
	}

	// Two matching iss parameters are still rejected.
	cookies, state = startLogin()
	req = httptest.NewRequest(http.MethodGet, "/callback/"+testSource+"?code=good-code&state="+url.QueryEscape(state)+"&iss="+url.QueryEscape(idp.srv.URL)+"&iss="+url.QueryEscape(idp.srv.URL), nil)
	for _, c := range cookies {
		req.AddCookie(c)
	}
	if rr := e.do(req); rr.Code != http.StatusBadRequest {
		t.Fatalf("repeated matching iss = %d, want 400", rr.Code)
	}

	// Single matching iss succeeds.
	cookies, state = startLogin()
	req = httptest.NewRequest(http.MethodGet, "/callback/"+testSource+"?code=good-code&state="+url.QueryEscape(state)+"&iss="+url.QueryEscape(idp.srv.URL), nil)
	for _, c := range cookies {
		req.AddCookie(c)
	}
	if rr := e.do(req); rr.Code != http.StatusSeeOther {
		t.Fatalf("valid single iss = %d, want 303", rr.Code)
	}
}

// TestOIDCStepUpFlowAndVerification exercises the OIDC step-up sign-in flow and
// ID token verification checks: prompt=login without max_age, a completed
// post-step-up sign-in missing auth_time (denied with an actionable message and
// no repeated step-up link), stale auth_time, fresh auth_time, callback replay
// without the cleared login cookie, and strict exp enforcement.
func TestOIDCStepUpFlowAndVerification(t *testing.T) {
	idp := newTestIdP(t)
	a := idp.authenticator(t, nil)

	fiveMin := &metav1.Duration{Duration: 5 * time.Minute}
	ac := testCatalog()
	ac.Spec.Approvers = []v1alpha1.Approver{
		{
			Name:     "approvers",
			Source:   testSource,
			When:     []v1alpha1.ClaimCondition{{Claim: "groups", Values: []string{"approvers"}}},
			Grants:   []string{"pod-exec"},
			Subjects: []string{v1alpha1.WildcardAll},
		},
		{
			Name:   "admin-approvers",
			Source: testSource,
			When: []v1alpha1.ClaimCondition{
				{Claim: "groups", Values: []string{"approvers"}},
				{Claim: "auth_time", MaxAge: fiveMin},
			},
			Grants:   []string{"cluster-admin"},
			Subjects: []string{v1alpha1.WildcardAll},
		},
	}
	e := newTestEnv(t, ac, testAccessProvider(), testRequest("cluster-admin-b2", "cluster-admin", "", v1alpha1.PhasePending, "emergency"))
	e.srv.now = time.Now
	e.srv.auths[testSource] = a
	e.srv.cfg.Sources[0].OIDC.Issuer = idp.srv.URL

	// completeStepUp runs /login?stepup=1 -> IdP -> /callback/<source> with the
	// given auth_time (nil omits auth_time from the ID token) and returns the
	// callback response, saved session, and OAuth state.
	completeStepUp := func(loginPath string, authTime any) (*httptest.ResponseRecorder, *session, string) {
		t.Helper()
		loginRR := e.get(loginPath, nil)
		if loginRR.Code != http.StatusFound {
			t.Fatalf("step-up login = %d, want 302", loginRR.Code)
		}
		u, err := url.Parse(loginRR.Header().Get("Location"))
		if err != nil {
			t.Fatal(err)
		}
		q := u.Query()
		if q.Get("prompt") != "login" || q.Get("max_age") != "" {
			t.Fatalf("step-up authorize params: prompt=%q max_age=%q", q.Get("prompt"), q.Get("max_age"))
		}
		now := time.Now().UTC()
		claims := map[string]any{
			"iss":    idp.srv.URL,
			"sub":    "sub-erin",
			"aud":    "jita",
			"exp":    now.Add(time.Hour).Unix(),
			"iat":    now.Unix(),
			"nonce":  q.Get("nonce"),
			"groups": []string{"approvers"},
			"name":   "Erin Example",
		}
		if authTime != nil {
			claims["auth_time"] = authTime
		}
		idp.mu.Lock()
		idp.challenge = q.Get("code_challenge")
		idp.claims = claims
		idp.mu.Unlock()

		state := q.Get("state")
		cbReq := httptest.NewRequest(http.MethodGet, "/callback/"+testSource+"?code=good-code&state="+url.QueryEscape(state), nil)
		for _, c := range loginRR.Result().Cookies() {
			cbReq.AddCookie(c)
		}
		cbRR := e.do(cbReq)
		if cbRR.Code != http.StatusSeeOther {
			t.Fatalf("step-up callback = %d: %s", cbRR.Code, cbRR.Body.String())
		}
		var sess session
		sessReq := httptest.NewRequest(http.MethodGet, "/", nil)
		for _, c := range cbRR.Result().Cookies() {
			if c.Name == sessionCookie {
				sessReq.AddCookie(c)
			}
		}
		if !readCookie(sessReq, e.srv.sessions, sessionCookie, &sess) {
			t.Fatal("failed to read session cookie after callback")
		}
		return cbRR, &sess, state
	}

	// Start with a valid session whose auth_time is older than 5m.
	now := time.Now().UTC()
	staleSess := &session{
		Version:           sessionFormatVersion,
		Source:            testSource,
		ConfigFingerprint: e.srv.cfg.Sources[0].OIDC.fingerprint(),
		Issuer:            idp.srv.URL,
		Subject:           "sub-erin",
		Name:              "Erin Example",
		Claims: map[string]catalog.ClaimData{
			"groups":    {Values: []string{"approvers"}, Complete: true},
			"auth_time": {Timestamps: []string{now.Add(-30 * time.Minute).Format(time.RFC3339)}, Unknown: catalog.ClaimUnknownStale},
		},
		AuthTime:  now.Add(-30 * time.Minute).Unix(),
		ID:        "sess-stale",
		CreatedAt: now.Add(-30 * time.Minute).Unix(),
		ExpiresAt: now.Add(30 * time.Minute).Unix(),
		CSRF:      "csrf-stale",
	}
	rr := e.post("/requests/cluster-admin-b2/approve", staleSess, confirmed(staleSess, "ack", "1"))
	loc := stepUpLink(rr.Body.String())
	if rr.Code != http.StatusForbidden || !strings.HasPrefix(loc, "/login?source="+testSource+"&stepup=1&next=") {
		t.Fatalf("stale approve = %d, step-up link %q", rr.Code, loc)
	}

	// 1. An otherwise valid post-step-up token without auth_time completes
	// sign-in, but approval is denied with an actionable message and no
	// repeated step-up link.
	cbRR, noAuthTimeSess, _ := completeStepUp(loc, nil)
	if cbRR.Header().Get("Location") != "/requests/cluster-admin-b2?reauth=1" {
		t.Fatalf("callback location = %q, want /requests/cluster-admin-b2?reauth=1", cbRR.Header().Get("Location"))
	}
	detailRR := e.get("/requests/cluster-admin-b2?reauth=1", noAuthTimeSess)
	detailBody := detailRR.Body.String()
	if detailRR.Code != http.StatusOK ||
		!strings.Contains(detailBody, "auth_time") ||
		!strings.Contains(detailBody, "optional claim") ||
		!strings.Contains(detailBody, "docs/web.md") ||
		strings.Contains(detailBody, "/login?source=") ||
		strings.Contains(detailBody, "You can approve this request now") {
		t.Fatalf("detail after missing auth_time = %d, body: %s", detailRR.Code, detailBody)
	}
	postRR := e.post("/requests/cluster-admin-b2/approve", noAuthTimeSess, confirmed(noAuthTimeSess, "ack", "1"))
	postBody := postRR.Body.String()
	if postRR.Code != http.StatusForbidden ||
		!strings.Contains(postBody, "auth_time") ||
		!strings.Contains(postBody, "optional claim") ||
		!strings.Contains(postBody, "docs/web.md") ||
		stepUpLink(postBody) != "" ||
		strings.Contains(postBody, "/login?source=") {
		t.Fatalf("approve after missing auth_time = %d, body: %s", postRR.Code, postBody)
	}
	if got := e.request(t, "cluster-admin-b2").Status.Approvals; len(got) != 0 {
		t.Fatalf("missing auth_time recorded approvals: %+v", got)
	}

	// 2. If the IdP ignores prompt=login and returns a stale auth_time,
	// approval is still refused and offers step-up.
	_, refreshedStale, _ := completeStepUp(loc, time.Now().UTC().Add(-10*time.Minute).Unix())
	stalePostRR := e.post("/requests/cluster-admin-b2/approve", refreshedStale, confirmed(refreshedStale, "ack", "1"))
	if stalePostRR.Code != http.StatusForbidden || !strings.HasPrefix(stepUpLink(stalePostRR.Body.String()), "/login?source="+testSource+"&stepup=1&next=") {
		t.Fatalf("approve with stale auth_time after step-up = %d, link %q", stalePostRR.Code, stepUpLink(stalePostRR.Body.String()))
	}

	// 3. Step-up returning a valid ID token with fresh auth_time unlocks
	// approval and records auth_time.
	freshAuthTime := time.Now().UTC().Unix()
	cbRR, freshSess, state := completeStepUp(loc, freshAuthTime)
	if cbRR.Header().Get("Location") != "/requests/cluster-admin-b2?reauth=1" {
		t.Fatalf("step-up callback location = %q", cbRR.Header().Get("Location"))
	}
	// Login cookie is cleared on callback, so replaying the callback without
	// the cleared login cookie is rejected.
	replayReq := httptest.NewRequest(http.MethodGet, "/callback/"+testSource+"?code=good-code&state="+url.QueryEscape(state), nil)
	if rr := e.do(replayReq); rr.Code != http.StatusBadRequest {
		t.Fatalf("replayed callback without login cookie = %d, want 400", rr.Code)
	}
	if rr := e.post("/requests/cluster-admin-b2/approve", freshSess, confirmed(freshSess, "ack", "1")); rr.Code != http.StatusSeeOther {
		t.Fatalf("approve after step-up = %d: %s", rr.Code, rr.Body.String())
	}
	ar := e.request(t, "cluster-admin-b2")
	wantAuthTime := time.Unix(freshAuthTime, 0).UTC().Format(time.RFC3339)
	if len(ar.Status.Approvals) != 1 || ar.Status.Approvals[0].Claims["auth_time"].Matched != wantAuthTime {
		t.Fatalf("approval = %+v, want auth_time=%s", ar.Status.Approvals, wantAuthTime)
	}

	// 4. Already-expired ID tokens (including one expiring in its issuance
	// second) are strictly rejected.
	if _, err := idp.signIn(t, a, map[string]any{"exp": time.Now().Add(-time.Second).Unix()}); err == nil || !strings.Contains(err.Error(), "token is expired") {
		t.Fatalf("expired ID token error = %v, want token is expired", err)
	}
	// Truncate to whole seconds; the token exchange + RSA signing takes >0ns,
	// so Expiry.Before(now) rejects an issuance-second exp.
	if _, err := idp.signIn(t, a, map[string]any{"exp": time.Now().Unix()}); err == nil || !strings.Contains(err.Error(), "token is expired") {
		t.Fatalf("issuance-second exp error = %v, want token is expired", err)
	}
}

// callbackFromLogin runs GET /login and submits the sealed login state to the
// callback with an authorization code, returning the callback response.
func callbackFromLogin(t *testing.T, e *testEnv) *httptest.ResponseRecorder {
	t.Helper()
	loginRR := e.get("/login", nil)
	if loginRR.Code != http.StatusFound {
		t.Fatalf("GET /login = %d, want 302", loginRR.Code)
	}
	u, err := url.Parse(loginRR.Header().Get("Location"))
	if err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest(http.MethodGet, "/callback/"+testSource+"?code=good-code&state="+url.QueryEscape(u.Query().Get("state")), nil)
	for _, c := range loginRR.Result().Cookies() {
		req.AddCookie(c)
	}
	return e.do(req)
}

func TestOIDCCallbackRejectsIDTokenIssuerAndEmptySubject(t *testing.T) {
	for _, tc := range []struct {
		name   string
		issuer string
		sub    string
	}{
		{name: "mismatched issuer", issuer: "https://other-idp.example.com", sub: "sub-erin"},
		{name: "empty subject", issuer: testIssuer, sub: ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e := newTestEnv(t)
			e.auth.claims = idClaims{Issuer: tc.issuer, Subject: tc.sub, AuthTime: testNow.Unix()}
			rr := callbackFromLogin(t, e)
			if rr.Code != http.StatusBadRequest {
				t.Fatalf("callback = %d, want 400", rr.Code)
			}
			if !strings.Contains(rr.Body.String(), "The ID token came from an unexpected issuer.") {
				t.Fatalf("callback body doesn't explain the rejected ID token: %s", rr.Body.String())
			}
			if e.auth.exchangeCalls != 1 {
				t.Fatalf("Exchange calls = %d, want 1", e.auth.exchangeCalls)
			}
			for _, c := range rr.Result().Cookies() {
				if c.Name == sessionCookie {
					t.Fatalf("rejected ID token still set a session cookie: %+v", c)
				}
			}
		})
	}
}

func TestCallbackSessionCookieTrimmingAndOversize(t *testing.T) {
	t.Run("trims checked values to fit", func(t *testing.T) {
		all := []string{v1alpha1.WildcardAll}
		ac := testCatalog()
		ac.Spec.Approvers = []v1alpha1.Approver{{
			Name:   "sso-large-claims",
			Source: testSource,
			When: []v1alpha1.ClaimCondition{
				{Claim: "groups", Values: []string{"staff", strings.Repeat("g", 3500)}, NotValues: []string{"contractors"}},
				{Claim: "dept", Values: []string{"eng", strings.Repeat("d", 3500)}},
			},
			Grants:   all,
			Subjects: all,
		}}
		e := newTestEnv(t, ac, testAccessProvider())
		e.auth.claims = idClaims{
			Issuer:   testIssuer,
			Subject:  "sub-erin",
			AuthTime: testNow.Unix(),
			Claims: map[string]catalog.ClaimData{
				"sub":    {Values: []string{"sub-erin"}, Complete: true},
				"groups": {Values: []string{"staff"}, Complete: true},
				"dept":   {Values: []string{"eng"}, Complete: true},
			},
		}
		rr := callbackFromLogin(t, e)
		if rr.Code != http.StatusSeeOther {
			t.Fatalf("callback = %d: %s", rr.Code, rr.Body.String())
		}
		var sc *http.Cookie
		for _, c := range rr.Result().Cookies() {
			if c.Name == sessionCookie {
				sc = c
			}
		}
		if sc == nil || len(sc.Value) > maxCookieBytes {
			t.Fatalf("session cookie = %+v, want a sealed cookie within %d bytes", sc, maxCookieBytes)
		}
		req := httptest.NewRequest(http.MethodGet, "/", nil)
		req.AddCookie(sc)
		var sess session
		if !readCookie(req, e.srv.sessions, sessionCookie, &sess) {
			t.Fatal("failed to read trimmed session cookie")
		}
		groups := sess.Claims["groups"]
		if len(groups.Values) != 1 || groups.Values[0] != "staff" || len(groups.Checked) != 1 || groups.Checked[0] != "contractors" || groups.Unknown != "" {
			t.Fatalf("trimmed groups claim = %+v, want values [staff], checked [contractors]", groups)
		}
		dept := sess.Claims["dept"]
		if len(dept.Values) != 1 || dept.Values[0] != "eng" || len(dept.Checked) != 0 || dept.Unknown != catalog.ClaimUnknownStale {
			t.Fatalf("trimmed dept claim = %+v, want values [eng] and stale unknown", dept)
		}
	})

	t.Run("returns 503 when still oversized", func(t *testing.T) {
		e := newTestEnv(t)
		hugeSub := strings.Repeat("s", 5000)
		e.auth.claims = idClaims{
			Issuer:   testIssuer,
			Subject:  hugeSub,
			AuthTime: testNow.Unix(),
			Claims:   map[string]catalog.ClaimData{"sub": {Values: []string{hugeSub}, Complete: true}},
		}
		rr := callbackFromLogin(t, e)
		if rr.Code != http.StatusServiceUnavailable {
			t.Fatalf("callback = %d, want 503", rr.Code)
		}
		if !strings.Contains(rr.Body.String(), "too large for a session cookie") {
			t.Fatalf("callback body doesn't explain the oversized session cookie: %s", rr.Body.String())
		}
		for _, c := range rr.Result().Cookies() {
			if c.Name == sessionCookie {
				t.Fatalf("oversized callback still set a session cookie: %+v", c)
			}
		}
	})
}
