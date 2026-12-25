package web

import (
	"context"
	"errors"
	"fmt"
	"math"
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
	"github.com/axolotlcloud/jita/internal/redact"
)

// idClaims are the verified claims jita-web uses from an ID token.
type idClaims struct {
	Issuer  string
	Subject string
	Name    string
	Email   string
	// Claims holds top-level ID token claims eligible for catalog matching,
	// tracking whether each claim is known complete or unknown (such as groups
	// overage or an unverified email).
	Claims map[string]catalog.ClaimData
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
	// IssuerParamSupported reports whether discovery advertises RFC 9207
	// authorization_response_iss_parameter_supported.
	IssuerParamSupported() bool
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

	mu           sync.RWMutex
	oauth        *oauth2.Config
	verifier     *oidc.IDTokenVerifier
	issSupported bool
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
		AuthURL      string   `json:"authorization_endpoint"`
		JWKSURL      string   `json:"jwks_uri"`
		Algs         []string `json:"id_token_signing_alg_values_supported"`
		IssSupported bool     `json:"authorization_response_iss_parameter_supported"`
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
	a.issSupported = meta.IssSupported
	return nil
}

func (a *oidcAuthenticator) Ready() bool {
	a.mu.RLock()
	defer a.mu.RUnlock()
	return a.oauth != nil
}

func (a *oidcAuthenticator) IssuerParamSupported() bool {
	a.mu.RLock()
	defer a.mu.RUnlock()
	return a.issSupported
}

func (a *oidcAuthenticator) AuthCodeURL(state, nonce, verifier string, stepUp bool) (string, error) {
	a.mu.RLock()
	defer a.mu.RUnlock()
	if a.oauth == nil {
		return "", errors.New("identity provider isn't available yet")
	}
	opts := []oauth2.AuthCodeOption{oidc.Nonce(nonce), oauth2.S256ChallengeOption(verifier)}
	if len(a.cfg.ACRValues) > 0 {
		opts = append(opts, oauth2.SetAuthURLParam("acr_values", strings.Join(a.cfg.ACRValues, " ")))
	}
	if stepUp {
		// Send prompt=login without max_age=0: Microsoft Entra ID has been
		// observed to return an ID token that expires at issuance when
		// max_age=0 is sent (not documented Microsoft behavior), causing
		// verification to reject it as expired. Providers must emit auth_time
		// without max_age (for Entra ID, via the auth_time ID-token optional
		// claim), and jita enforces freshness from the verified auth_time claim.
		opts = append(opts, oauth2.SetAuthURLParam("prompt", "login"))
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
	authTimeSec, authTimeRFC3339, hasAuthTime := parseAuthTime(claims["auth_time"])
	out := &idClaims{
		Issuer:   idt.Issuer,
		Subject:  idt.Subject,
		Nonce:    idt.Nonce,
		AuthTime: authTimeSec,
		Claims:   map[string]catalog.ClaimData{},
	}
	out.Email = stringClaim(claims["email"])
	out.Name = stringClaim(claims[a.cfg.DisplayNameClaim])
	if out.Name == "" {
		out.Name = stringClaim(claims["preferred_username"])
	}
	if out.Name == "" {
		out.Name = out.Email
	}
	requireVerified := *a.cfg.RequireVerifiedEmail
	emailVerified := boolClaim(claims["email_verified"]) || !requireVerified
	for k, v := range claims {
		if k == "auth_time" {
			if hasAuthTime {
				out.Claims[k] = catalog.ClaimData{Values: []string{authTimeRFC3339}, Complete: true}
			}
			continue
		}
		if k == "email" {
			if !emailVerified {
				out.Claims[k] = catalog.ClaimData{Unknown: catalog.ClaimUnknownUnverified}
				continue
			}
			vals, complete := parseStringClaim(v)
			for i := range vals {
				vals[i] = catalog.LowerASCII(vals[i])
			}
			if complete {
				out.Claims[k] = catalog.ClaimData{Values: vals, Complete: true}
			} else {
				out.Claims[k] = catalog.ClaimData{Values: vals, Unknown: catalog.ClaimUnknownMissing}
			}
			continue
		}
		vals, complete := parseStringClaim(v)
		if complete {
			out.Claims[k] = catalog.ClaimData{Values: vals, Complete: true}
		} else if len(vals) > 0 {
			out.Claims[k] = catalog.ClaimData{Values: vals, Unknown: catalog.ClaimUnknownMissing}
		}
	}
	if idt.Subject != "" {
		out.Claims["sub"] = catalog.ClaimData{Values: []string{idt.Subject}, Complete: true}
	}
	// Any distributed claim listed in _claim_names was omitted from the token
	// (such as Entra's groups overage), so mark it unknown.
	if names, ok := claims["_claim_names"].(map[string]any); ok {
		for claimName := range names {
			if claimName == "" || claimName == "sub" {
				continue
			}
			out.Claims[claimName] = catalog.ClaimData{Unknown: catalog.ClaimUnknownOverage}
			if claimName == "groups" {
				out.GroupsOverage = true
			}
		}
	}
	if boolClaim(claims["hasgroups"]) {
		out.GroupsOverage = true
		out.Claims["groups"] = catalog.ClaimData{Unknown: catalog.ClaimUnknownOverage}
	}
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

// parseAuthTime normalizes an OIDC auth_time claim (NumericDate number/string
// or RFC 3339 UTC string) to Unix seconds and an RFC 3339 UTC string.
func parseAuthTime(v any) (int64, string, bool) {
	switch n := v.(type) {
	case float64:
		if math.IsNaN(n) || math.IsInf(n, 0) || n <= 0 {
			return 0, "", false
		}
		sec := int64(n)
		return sec, time.Unix(sec, 0).UTC().Format(time.RFC3339), true
	case string:
		if i, err := strconv.ParseInt(n, 10, 64); err == nil && i > 0 {
			return i, time.Unix(i, 0).UTC().Format(time.RFC3339), true
		}
		if t, ok := catalog.ParseRFC3339UTC(n); ok {
			return t.Unix(), n, true
		}
	}
	return 0, "", false
}

// parseStringClaim extracts string values from a JSON claim value. complete is
// true when v is a non-empty string or a JSON array containing only strings
// (including an empty array).
func parseStringClaim(v any) (vals []string, complete bool) {
	switch g := v.(type) {
	case string:
		if g == "" {
			return nil, false
		}
		return []string{g}, true
	case []any:
		out := make([]string, 0, len(g))
		allStrings := true
		for _, x := range g {
			s, ok := x.(string)
			if !ok {
				allStrings = false
				continue
			}
			if s != "" {
				out = append(out, s)
			}
		}
		return out, allStrings
	}
	return nil, false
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
	srcCfg, okCfg := s.cfg.Source(source)
	auth, okAuth := s.auths[source]
	if !okCfg || !okAuth || srcCfg.OIDC == nil {
		s.renderError(w, r, http.StatusBadRequest, "Unknown sign-in source", "Choose a sign-in option from the sign-in page.")
		return
	}
	st := loginState{
		Source:            source,
		ConfigFingerprint: srcCfg.OIDC.fingerprint(),
		State:             randomToken(),
		Nonce:             randomToken(),
		Verifier:          oauth2.GenerateVerifier(),
		Next:              safeNext(r.URL.Query().Get("next")),
		StepUp:            r.URL.Query().Get("stepup") == "1",
		ExpiresAt:         s.now().Add(loginMaxAge).Unix(),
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
	// Reject logins started before the source's config changed, before sending
	// the authorization code and PKCE verifier to the token endpoint.
	if !tokensEqual(st.ConfigFingerprint, srcCfg.OIDC.fingerprint()) {
		fail("config_changed", "Sign-in expired", "The sign-in configuration changed while you were signing in. Start again.")
		return
	}
	// Check the RFC 9207 iss parameter: reject duplicates or mismatches, and
	// require it when the provider advertises support in discovery.
	if issVals, hasIss := q["iss"]; hasIss {
		if len(issVals) != 1 || issVals[0] != srcCfg.OIDC.Issuer {
			fail("bad_issuer", "Sign-in failed", "The authorization response came from an unexpected issuer.")
			return
		}
	} else if auth.IssuerParamSupported() {
		fail("bad_issuer", "Sign-in failed", "The authorization response is missing the expected issuer parameter.")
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
		s.log.Warn("ID token exchange failed", "source", pathSource, "error", redact.Reason(err))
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
		Version:           sessionFormatVersion,
		Source:            pathSource,
		Issuer:            claims.Issuer,
		ConfigFingerprint: srcCfg.OIDC.fingerprint(),
		Subject:           claims.Subject,
		Name:              notify.Clean(claims.Name, 128),
		Email:             notify.Clean(claims.Email, 320),
		Claims:            map[string]catalog.ClaimData{"sub": {Values: []string{claims.Subject}, Complete: true}},
		AuthTime:          claims.AuthTime,
		GroupsOverage:     claims.GroupsOverage,
		ID:                randomToken(),
		CreatedAt:         now.Unix(),
		ExpiresAt:         now.Add(s.cfg.Session.MaxAge.Duration).Unix(),
		CSRF:              randomToken(),
	}
	// Read the catalog uncached so claim snapshotting reflects current values,
	// notValues, and maxAge claims. Fail closed if the catalog can't be read.
	ac, err := s.catalogAPI(r.Context())
	if err != nil {
		s.log.Warn("read AccessCatalog on sign-in", "source", pathSource, "error", redact.Reason(err))
		s.metrics.signIns.WithLabelValues("catalog_unavailable").Inc()
		s.renderError(w, r, http.StatusServiceUnavailable, "Sign-in is unavailable", "jita can't read the access catalog right now. Try again shortly.")
		return
	}
	for claimName, tracked := range catalog.ApproverTrackedClaims(ac, pathSource) {
		if claimName == "sub" {
			continue
		}
		cd, exists := claims.Claims[claimName]
		if !exists {
			if claimName == "auth_time" && claims.AuthTime > 0 {
				cd = catalog.ClaimData{
					Values:   []string{time.Unix(claims.AuthTime, 0).UTC().Format(time.RFC3339)},
					Complete: true,
				}
				exists = true
			}
		}
		if !exists {
			sess.Claims[claimName] = catalog.ClaimData{Unknown: catalog.ClaimUnknownMissing}
			continue
		}
		var present []string
		for _, v := range cd.Values {
			if slices.Contains(tracked.Values, v) && !slices.Contains(present, v) {
				present = append(present, v)
			}
		}
		var timestamps []string
		if tracked.MaxAge {
			for _, v := range cd.Values {
				if _, valid := catalog.ParseRFC3339UTC(v); valid && !slices.Contains(timestamps, v) {
					timestamps = append(timestamps, v)
				}
			}
		}
		if !cd.Complete {
			reason := cd.Unknown
			if reason == "" {
				reason = catalog.ClaimUnknownMissing
			}
			sess.Claims[claimName] = catalog.ClaimData{Values: present, Timestamps: timestamps, Unknown: reason}
			continue
		}
		if tracked.MaxAge && len(tracked.Values) == 0 {
			// Kept strictly for maxAge recency; never counts as complete value
			// or absence evidence if values or notValues are added later.
			sess.Claims[claimName] = catalog.ClaimData{Timestamps: timestamps, Unknown: catalog.ClaimUnknownStale}
			continue
		}
		sess.Claims[claimName] = catalog.ClaimData{Values: present, Checked: tracked.Values, Timestamps: timestamps}
	}
	if !s.fitSessionCookie(sess, ac) {
		s.log.Warn("session cookie exceeds size limit", "source", pathSource)
		s.metrics.signIns.WithLabelValues("session_too_large").Inc()
		s.renderError(w, r, http.StatusServiceUnavailable, "Sign-in is unavailable", "Your sign-in claims are too large for a session cookie. Ask an administrator to reduce the number of catalog claim values for this source.")
		return
	}
	s.saveSession(w, sess)
	s.metrics.signIns.WithLabelValues("success").Inc()
	s.log.Info("signed in", "source", sess.Source, "approvedBy", sess.approvedBy(), "name", sess.Name, "email", sess.Email, "stepUp", st.StepUp)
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
