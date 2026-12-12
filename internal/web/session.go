package web

import (
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"sync"
	"time"

	"github.com/axolotlcloud/jita/api/v1alpha1"
	"github.com/axolotlcloud/jita/internal/catalog"
)

const (
	sessionCookie        = "__Host-jita-session"
	loginCookie          = "__Host-jita-login"
	sessionFormatVersion = 2
	loginMaxAge          = 10 * time.Minute
	maxCookieBytes       = 4096
)

// session is the signed-in approver, stored in a sealed cookie.
type session struct {
	Version           int                          `json:"v"`
	Source            string                       `json:"src"`
	Issuer            string                       `json:"iss"`
	ConfigFingerprint string                       `json:"cfg"`
	Subject           string                       `json:"sub"`
	Name              string                       `json:"name,omitempty"`
	Email             string                       `json:"email,omitempty"`
	Claims            map[string]catalog.ClaimData `json:"claims,omitempty"`
	GroupsOverage     bool                         `json:"go,omitempty"`
	// AuthTime is when the identity provider last authenticated the user,
	// in Unix seconds, or 0 when it didn't say.
	AuthTime int64 `json:"at,omitempty"`
	// ID identifies the session so sign-out can revoke it.
	ID        string `json:"id"`
	CreatedAt int64  `json:"ct"`
	ExpiresAt int64  `json:"exp"`
	CSRF      string `json:"csrf"`
}

func (s *session) claimData(ac *v1alpha1.AccessCatalog) map[string]catalog.ClaimData {
	out := make(map[string]catalog.ClaimData, len(s.Claims)+1)
	for k, v := range s.Claims {
		out[k] = v
	}
	if s.Subject != "" {
		out["sub"] = catalog.ClaimData{Values: []string{s.Subject}, Complete: true}
	}
	for claimName := range catalog.ApproverTrackedClaims(ac, s.Source) {
		if _, ok := out[claimName]; ok {
			continue
		}
		if claimName == "auth_time" && s.AuthTime > 0 {
			out[claimName] = catalog.ClaimData{
				Timestamps: []string{time.Unix(s.AuthTime, 0).UTC().Format(time.RFC3339)},
				Unknown:    catalog.ClaimUnknownStale,
			}
			continue
		}
		out[claimName] = catalog.ClaimData{Unknown: catalog.ClaimUnknownStale}
	}
	return out
}

func (s *session) approvedBy() string { return catalog.ApprovedBy(s.Source, s.Subject) }

// displayName is how the approver appears in the UI and notifications.
func (s *session) displayName() string {
	switch {
	case s.Name != "":
		return s.Name
	case s.Email != "":
		return s.Email
	default:
		return s.Subject
	}
}

// approverDisplayName returns the optional display name to record in
// status.approvals[].displayName, omitting it when only the subject is known.
func (s *session) approverDisplayName() string {
	if s.Name != "" {
		return s.Name
	}
	return s.Email
}

// loginState carries the identity source, config fingerprint, OAuth state,
// nonce, and PKCE verifier from the sign-in redirect to the callback.
type loginState struct {
	Source            string `json:"src"`
	ConfigFingerprint string `json:"cfg"`
	State             string `json:"state"`
	Nonce             string `json:"nonce"`
	Verifier          string `json:"verifier"`
	Next              string `json:"next"`
	StepUp            bool   `json:"stepUp,omitempty"`
	ExpiresAt         int64  `json:"exp"`
}

func randomToken() string {
	b := make([]byte, 32)
	_, _ = rand.Read(b)
	return base64.RawURLEncoding.EncodeToString(b)
}

func tokensEqual(a, b string) bool {
	return a != "" && subtle.ConstantTimeCompare([]byte(a), []byte(b)) == 1
}

func (s *Server) setCookie(w http.ResponseWriter, sl *sealer, name string, v any, maxAge time.Duration) {
	data, _ := json.Marshal(v)
	http.SetCookie(w, &http.Cookie{
		Name:     name,
		Value:    sl.seal(name, data),
		Path:     "/",
		MaxAge:   int(maxAge / time.Second),
		HttpOnly: true,
		Secure:   true,
		SameSite: http.SameSiteLaxMode,
	})
}

func clearCookie(w http.ResponseWriter, name string) {
	http.SetCookie(w, &http.Cookie{
		Name:     name,
		Value:    "",
		Path:     "/",
		MaxAge:   -1,
		HttpOnly: true,
		Secure:   true,
		SameSite: http.SameSiteLaxMode,
	})
}

func readCookie(r *http.Request, sl *sealer, name string, v any) bool {
	c, err := r.Cookie(name)
	if err != nil || c.Value == "" || len(c.Value) > maxCookieBytes {
		return false
	}
	data, err := sl.open(name, c.Value)
	if err != nil {
		return false
	}
	return json.Unmarshal(data, v) == nil
}

// currentSession returns the valid session on r, if any.
func (s *Server) currentSession(r *http.Request) *session {
	var sess session
	if !readCookie(r, s.sessions, sessionCookie, &sess) {
		return nil
	}
	if sess.Version != sessionFormatVersion {
		return nil
	}
	srcCfg, ok := s.cfg.Source(sess.Source)
	if !ok || srcCfg.OIDC == nil || sess.Issuer != srcCfg.OIDC.Issuer || !tokensEqual(sess.ConfigFingerprint, srcCfg.OIDC.fingerprint()) {
		return nil
	}
	now := s.now().Unix()
	// The creation time bounds the session too, so lowering maxAge also
	// shortens sessions that already exist.
	if sess.Subject == "" || sess.ExpiresAt <= now || sess.CSRF == "" || sess.ID == "" ||
		sess.CreatedAt+int64(s.cfg.Session.MaxAge.Seconds()) <= now || s.revoked.has(sess.ID) {
		return nil
	}
	return &sess
}

// revocations holds the IDs of signed-out sessions until they'd have
// expired anyway. It lives in memory, so it covers one replica and doesn't
// survive a restart; rotating the session keys ends every session.
type revocations struct {
	mu  sync.Mutex
	ids map[string]int64
}

func newRevocations() *revocations { return &revocations{ids: map[string]int64{}} }

func (rv *revocations) add(id string, expiresAt, now int64) {
	rv.mu.Lock()
	defer rv.mu.Unlock()
	for k, exp := range rv.ids {
		if exp <= now {
			delete(rv.ids, k)
		}
	}
	rv.ids[id] = expiresAt
}

func (rv *revocations) has(id string) bool {
	rv.mu.Lock()
	defer rv.mu.Unlock()
	_, ok := rv.ids[id]
	return ok
}

// fitSessionCookie checks that sess fits in the sealed session cookie limit.
// If recording all tracked values exceeds maxCookieBytes, it trims Checked down
// to only notValues (leaving values still fail-closed on refresh) and re-checks.
func (s *Server) fitSessionCookie(sess *session, ac *v1alpha1.AccessCatalog) bool {
	fits := func() bool {
		data, err := json.Marshal(sess)
		return err == nil && len(s.sessions.seal(sessionCookie, data)) <= maxCookieBytes
	}
	if fits() {
		return true
	}
	notVals := catalog.ApproverNotValues(ac, sess.Source)
	for k, cd := range sess.Claims {
		if k == "sub" || cd.Complete || cd.Unknown != "" {
			continue
		}
		cd.Checked = notVals[k]
		if len(cd.Checked) == 0 {
			cd.Unknown = catalog.ClaimUnknownStale
		}
		sess.Claims[k] = cd
	}
	return fits()
}

func (s *Server) saveSession(w http.ResponseWriter, sess *session) {
	s.setCookie(w, s.sessions, sessionCookie, sess, time.Unix(sess.ExpiresAt, 0).Sub(s.now()))
}
