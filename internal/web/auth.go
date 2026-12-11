package web

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/coreos/go-oidc/v3/oidc"
	"golang.org/x/oauth2"

	"github.com/axolotlcloud/jita/internal/catalog"
	"github.com/axolotlcloud/jita/internal/notify"
)

// idClaims are the verified claims jita-web uses from an ID token.
type idClaims struct {
	Issuer  string
	Subject string
	Name    string
	Email   string
	// Claims holds top-level string and []string ID token claims eligible for
	// catalog matching. The configured email claim is lowercased and included
	// only when verified (or requireVerifiedEmail is false).
	Claims map[string][]string
	// GroupsOverage is set when the provider left groups out of the token
	// because the user has too many (Microsoft Entra ID does this).
	GroupsOverage bool
	AuthTime      int64
	Nonce         string
}

// Authenticator runs the OIDC authorization code flow.
type Authenticator interface {
	// Ready reports whether the provider's discovery document is loaded.
	Ready() bool
	// AuthCodeURL returns the provider URL to send the browser to. With
	// stepUp, it asks the provider to authenticate the user again.
	AuthCodeURL(state, nonce, verifier string, stepUp bool) (string, error)
	// Exchange redeems code and returns the verified ID token claims.
	Exchange(ctx context.Context, code, verifier string) (*idClaims, error)
}

type oidcAuthenticator struct {
	cfg          OIDCConfig
	clientSecret string
	redirectURL  string
	httpClient   *http.Client

	mu       sync.RWMutex
	oauth    *oauth2.Config
	verifier *oidc.IDTokenVerifier
}

// NewOIDCAuthenticator returns an Authenticator for one configured OIDC source.
// Call Discover to load the provider's metadata before use.
func NewOIDCAuthenticator(baseURL string, src SourceConfig) (*oidcAuthenticator, error) {
	if src.OIDC == nil {
		return nil, fmt.Errorf("source %q has no oidc configuration", src.Name)
	}
	a := &oidcAuthenticator{
		cfg:         *src.OIDC,
		redirectURL: strings.TrimSuffix(baseURL, "/") + "/callback/" + src.Name,
		httpClient:  &http.Client{Timeout: 15 * time.Second},
	}
	if src.OIDC.ClientSecretFile != "" {
		secret, err := readSecretFile(src.OIDC.ClientSecretFile)
		if err != nil {
			return nil, err
		}
		a.clientSecret = string(secret)
	}
	return a, nil
}

// NewOIDCAuthenticators builds one OIDC Authenticator per configured source.
func NewOIDCAuthenticators(cfg *Config) (map[string]*oidcAuthenticator, error) {
	out := make(map[string]*oidcAuthenticator, len(cfg.Sources))
	for _, src := range cfg.Sources {
		a, err := NewOIDCAuthenticator(cfg.BaseURL, src)
		if err != nil {
			return nil, err
		}
		out[src.Name] = a
	}
	return out, nil
}

// Discover loads the provider metadata, retrying until it succeeds or ctx
// ends. The provider's keys are fetched later with a background context.
func (a *oidcAuthenticator) Discover(ctx context.Context, onError func(error)) error {
	backoff := time.Second
	for {
		err := a.discoverOnce(ctx)
		if err == nil {
			return nil
		}
		onError(err)
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(backoff):
		}
		backoff = min(backoff*2, 30*time.Second)
	}
}

func (a *oidcAuthenticator) discoverOnce(ctx context.Context) error {
	dctx, cancel := context.WithTimeout(oidc.ClientContext(ctx, a.httpClient), 15*time.Second)
	defer cancel()
	p, err := oidc.NewProvider(dctx, a.cfg.Issuer)
	if err != nil {
		return fmt.Errorf("discover OIDC provider: %w", err)
	}
	var meta struct {
		AuthURL string   `json:"authorization_endpoint"`
		JWKSURL string   `json:"jwks_uri"`
		Algs    []string `json:"id_token_signing_alg_values_supported"`
	}
	if err := p.Claims(&meta); err != nil {
		return fmt.Errorf("read OIDC discovery document: %w", err)
	}
	authURL, err := url.Parse(meta.AuthURL)
	if err != nil || authURL.Host == "" {
		return errors.New("OIDC discovery document has no valid authorization_endpoint")
	}
	keys := oidc.NewRemoteKeySet(oidc.ClientContext(context.Background(), a.httpClient), meta.JWKSURL)
	verifier := oidc.NewVerifier(a.cfg.Issuer, keys, &oidc.Config{ClientID: a.cfg.ClientID, SupportedSigningAlgs: signingAlgs(meta.Algs)})
	a.mu.Lock()
	defer a.mu.Unlock()
	a.oauth = &oauth2.Config{
		ClientID:     a.cfg.ClientID,
		ClientSecret: a.clientSecret,
		Endpoint:     p.Endpoint(),
		RedirectURL:  a.redirectURL,
		Scopes:       a.cfg.Scopes,
	}
	a.verifier = verifier
	return nil
}

func (a *oidcAuthenticator) Ready() bool {
	a.mu.RLock()
	defer a.mu.RUnlock()
	return a.oauth != nil
}

func (a *oidcAuthenticator) AuthCodeURL(state, nonce, verifier string, stepUp bool) (string, error) {
	a.mu.RLock()
	defer a.mu.RUnlock()
	if a.oauth == nil {
		return "", errors.New("identity provider isn't available yet")
	}
	opts := []oauth2.AuthCodeOption{oidc.Nonce(nonce), oauth2.S256ChallengeOption(verifier)}
	if stepUp {
		opts = append(opts, oauth2.SetAuthURLParam("max_age", "0"), oauth2.SetAuthURLParam("prompt", "login"))
	}
	return a.oauth.AuthCodeURL(state, opts...), nil
}

func (a *oidcAuthenticator) Exchange(ctx context.Context, code, verifier string) (*idClaims, error) {
	a.mu.RLock()
	oc, v := a.oauth, a.verifier
	a.mu.RUnlock()
	if oc == nil {
		return nil, errors.New("identity provider isn't available yet")
	}
	ctx = context.WithValue(ctx, oauth2.HTTPClient, a.httpClient)
	tok, err := oc.Exchange(ctx, code, oauth2.VerifierOption(verifier))
	if err != nil {
		return nil, fmt.Errorf("exchange authorization code: %w", err)
	}
	raw, ok := tok.Extra("id_token").(string)
	if !ok || raw == "" {
		return nil, errors.New("token response has no id_token")
	}
	idt, err := v.Verify(ctx, raw)
	if err != nil {
		return nil, fmt.Errorf("verify ID token: %w", err)
	}
	var claims map[string]any
	if err := idt.Claims(&claims); err != nil {
		return nil, fmt.Errorf("decode ID token claims: %w", err)
	}
	// With several audiences, the token must have been issued to us.
	if len(idt.Audience) > 1 {
		if azp, _ := claims["azp"].(string); azp != a.cfg.ClientID {
			return nil, errors.New("ID token azp doesn't match the client ID")
		}
	}
	out := &idClaims{
		Issuer:   idt.Issuer,
		Subject:  idt.Subject,
		Nonce:    idt.Nonce,
		AuthTime: numberClaim(claims["auth_time"]),
		Claims:   map[string][]string{},
	}
	out.Email = stringClaim(claims[a.cfg.Claims.Email])
	// email_verified only vouches for the standard email claim.
	emailVerified := (a.cfg.Claims.Email == "email" && boolClaim(claims["email_verified"])) || !*a.cfg.RequireVerifiedEmail
	out.Name = stringClaim(claims[a.cfg.Claims.Name])
	if out.Name == "" {
		out.Name = stringClaim(claims["preferred_username"])
	}
	for k, v := range claims {
		vals := stringsClaim(v)
		if len(vals) == 0 {
			continue
		}
		if k == a.cfg.Claims.Email {
			if !emailVerified {
				continue
			}
			for i := range vals {
				vals[i] = catalog.LowerASCII(vals[i])
			}
		}
		out.Claims[k] = vals
	}
	if idt.Subject != "" {
		out.Claims["sub"] = []string{idt.Subject}
	}
	if names, ok := claims["_claim_names"].(map[string]any); ok {
		_, out.GroupsOverage = names[a.cfg.Claims.Groups]
	}
	out.GroupsOverage = out.GroupsOverage || boolClaim(claims["hasgroups"])
	return out, nil
}

// signingAlgs returns the asymmetric algorithms the provider advertises for
// ID tokens, or RS256 when it advertises none. none and the HMAC algorithms
// are never accepted: an HMAC key would be the client secret or, worse, a
// public key.
func signingAlgs(advertised []string) []string {
	asymmetric := map[string]bool{
		oidc.RS256: true, oidc.RS384: true, oidc.RS512: true,
		oidc.ES256: true, oidc.ES384: true, oidc.ES512: true,
		oidc.PS256: true, oidc.PS384: true, oidc.PS512: true,
		oidc.EdDSA: true,
	}
	var out []string
	for _, alg := range advertised {
		if asymmetric[alg] && !slices.Contains(out, alg) {
			out = append(out, alg)
		}
	}
	if len(out) == 0 {
		return []string{oidc.RS256}
	}
	return out
}

func stringClaim(v any) string {
	s, _ := v.(string)
	return s
}

func boolClaim(v any) bool {
	switch b := v.(type) {
	case bool:
		return b
	case string:
		return strings.EqualFold(b, "true")
	}
	return false
}

func numberClaim(v any) int64 {
	switch n := v.(type) {
	case float64:
		return int64(n)
	case string:
		i, _ := strconv.ParseInt(n, 10, 64)
		return i
	}
	return 0
}

func stringsClaim(v any) []string {
	switch g := v.(type) {
	case string:
		if g == "" {
			return nil
		}
		return []string{g}
	case []any:
		out := make([]string, 0, len(g))
		for _, x := range g {
			if s, ok := x.(string); ok && s != "" {
				out = append(out, s)
			}
		}
		return out
	}
	return nil
}

// safeNext returns next if it's a path on this site, or /.
func safeNext(next string) string {
	if next == "" || len(next) > 512 || !strings.HasPrefix(next, "/") ||
		strings.HasPrefix(next, "//") || strings.HasPrefix(next, "/\\") || strings.ContainsAny(next, "\r\n\t") {
		return "/"
	}
	u, err := url.Parse(next)
	if err != nil || u.Scheme != "" || u.Host != "" || u.User != nil {
		return "/"
	}
	return u.RequestURI()
}

func (s *Server) handleSignIn(w http.ResponseWriter, r *http.Request) {
	if s.currentSession(r) != nil && r.URL.Query().Get("error") == "" {
		http.Redirect(w, r, safeNext(r.URL.Query().Get("next")), http.StatusSeeOther) //nolint:gosec // safeNext allows only local paths.
		return
	}
	data := s.page(r, nil, "Sign in")
	data.Next = safeNext(r.URL.Query().Get("next"))
	data.Sources = s.cfg.Sources
	switch r.URL.Query().Get("m") {
	case "signed-out":
		data.Notice = "You signed out."
	case "expired":
		data.Notice = "Your session ended. Sign in again to continue."
	}
	s.render(w, r, http.StatusOK, "signin", data)
}

// handleLogin isn't rate-limited: it's cheap and only sets a sealed cookie.
// Callbacks that redeem a code are limited instead.
func (s *Server) handleLogin(w http.ResponseWriter, r *http.Request) {
	source := r.URL.Query().Get("source")
	if source == "" && len(s.cfg.Sources) == 1 {
		source = s.cfg.Sources[0].Name
	}
	auth, ok := s.auths[source]
	if !ok {
		s.renderError(w, r, http.StatusBadRequest, "Unknown sign-in source", "Choose a sign-in option from the sign-in page.")
		return
	}
	st := loginState{
		Source:    source,
		State:     randomToken(),
		Nonce:     randomToken(),
		Verifier:  oauth2.GenerateVerifier(),
		Next:      safeNext(r.URL.Query().Get("next")),
		StepUp:    r.URL.Query().Get("stepup") == "1",
		ExpiresAt: s.now().Add(loginMaxAge).Unix(),
	}
	target, err := auth.AuthCodeURL(st.State, st.Nonce, st.Verifier, st.StepUp)
	if err != nil {
		s.renderError(w, r, http.StatusServiceUnavailable, "Sign-in is unavailable", "jita can't reach the identity provider right now. Try again in a minute.")
		return
	}
	s.setCookie(w, s.logins, loginCookie, &st, loginMaxAge)
	s.metrics.signIns.WithLabelValues("started").Inc()
	http.Redirect(w, r, target, http.StatusFound)
}

func (s *Server) handleCallback(w http.ResponseWriter, r *http.Request) {
	var st loginState
	ok := readCookie(r, s.logins, loginCookie, &st)
	clearCookie(w, loginCookie)
	q := r.URL.Query()
	fail := func(reason, title, msg string) {
		s.metrics.signIns.WithLabelValues(reason).Inc()
		s.log.Info("sign-in failed", "reason", reason)
		s.renderError(w, r, http.StatusBadRequest, title, msg)
	}
	if !ok || st.ExpiresAt < s.now().Unix() {
		fail("missing_state", "Sign-in expired", "The sign-in took too long or started in another tab. Start again.")
		return
	}
	pathSource := r.PathValue("source")
	srcCfg, okCfg := s.cfg.Source(pathSource)
	auth, okAuth := s.auths[pathSource]
	if !okCfg || !okAuth || srcCfg.OIDC == nil || !tokensEqual(pathSource, st.Source) {
		fail("bad_source", "Sign-in failed", "The sign-in returned to an unexpected source. Start again.")
		return
	}
	// Check state first, so only the browser that started this sign-in can
	// end it, with an error or otherwise.
	if !tokensEqual(q.Get("state"), st.State) {
		fail("bad_state", "Sign-in expired", "The sign-in took too long or started in another tab. Start again.")
		return
	}
	// Check the RFC 9207 iss parameter when the provider sends it.
	if iss := q.Get("iss"); iss != "" && iss != srcCfg.OIDC.Issuer {
		fail("bad_issuer", "Sign-in failed", "The authorization response came from an unexpected issuer.")
		return
	}
	if e := q.Get("error"); e != "" {
		fail("provider_error", "Sign-in didn't finish", "The identity provider returned: "+notify.Clean(e, 64)+".")
		return
	}
	// Only failed code exchanges take tokens, so successful sign-ins are
	// never limited by someone else's failures.
	key := s.clientKey(r)
	if s.callbackLimiter.exhausted(key) {
		s.metrics.signIns.WithLabelValues("rate_limited").Inc()
		s.tooManyRequests(w, r)
		return
	}
	claims, err := auth.Exchange(r.Context(), q.Get("code"), st.Verifier)
	if err != nil {
		s.callbackLimiter.allow(key)
		s.log.Warn("ID token exchange failed", "source", pathSource, "error", err.Error())
		fail("exchange_failed", "Sign-in failed", "jita couldn't verify your sign-in with the identity provider. Start again.")
		return
	}
	if !tokensEqual(claims.Nonce, st.Nonce) {
		fail("bad_nonce", "Sign-in failed", "jita couldn't verify your sign-in with the identity provider. Start again.")
		return
	}
	if claims.Issuer != srcCfg.OIDC.Issuer || claims.Subject == "" {
		fail("bad_issuer", "Sign-in failed", "The ID token came from an unexpected issuer.")
		return
	}

	now := s.now()
	sess := &session{
		Source:        pathSource,
		Issuer:        claims.Issuer,
		Subject:       claims.Subject,
		Name:          notify.Clean(claims.Name, 128),
		Email:         notify.Clean(claims.Email, 320),
		Claims:        map[string][]string{"sub": {claims.Subject}},
		AuthTime:      claims.AuthTime,
		GroupsOverage: claims.GroupsOverage,
		ID:            randomToken(),
		CreatedAt:     now.Unix(),
		ExpiresAt:     now.Add(s.cfg.Session.MaxAge.Duration).Unix(),
		CSRF:          randomToken(),
	}
	// Keep only the claim values the catalog references (in values or
	// notValues) for this source, so the cookie stays small. Fail closed if the
	// catalog can't be read so notValues conditions are never evaluated against
	// an incomplete claim snapshot.
	ac, err := s.catalog(r.Context())
	if err != nil {
		s.log.Warn("read AccessCatalog on sign-in", "source", pathSource, "error", err.Error())
		s.metrics.signIns.WithLabelValues("catalog_unavailable").Inc()
		s.renderError(w, r, http.StatusServiceUnavailable, "Sign-in is unavailable", "jita can't read the access catalog right now. Try again shortly.")
		return
	}
	for claimName, tracked := range catalog.ApproverClaimValues(ac, pathSource) {
		if claimName == "sub" {
			continue
		}
		for _, v := range claims.Claims[claimName] {
			if slices.Contains(tracked, v) && !slices.Contains(sess.Claims[claimName], v) {
				sess.Claims[claimName] = append(sess.Claims[claimName], v)
			}
		}
	}
	s.saveSession(w, sess)
	s.metrics.signIns.WithLabelValues("success").Inc()
	s.log.Info("signed in", "source", sess.Source, "approvedBy", sess.approvedBy(), "name", sess.Name, "email", sess.Email, "stepUp", st.StepUp)

	if st.StepUp && !sess.recentAuth(now, s.cfg.StepUpMaxAge.Duration) {
		s.renderError(w, r, http.StatusForbidden, "Couldn't confirm a fresh sign-in",
			"This approval needs a sign-in from the last few minutes, but the identity provider didn't report a recent auth_time. Ask an administrator to include the auth_time claim in ID tokens.")
		return
	}
	http.Redirect(w, r, st.Next, http.StatusSeeOther)
}

func (s *Server) handleLogout(w http.ResponseWriter, r *http.Request) {
	if sess := s.currentSession(r); sess != nil {
		s.revoked.add(sess.ID, sess.ExpiresAt, s.now().Unix())
		s.log.Info("signed out", "approvedBy", sess.approvedBy())
	}
	clearCookie(w, sessionCookie)
	http.Redirect(w, r, "/signin?m=signed-out", http.StatusSeeOther)
}
