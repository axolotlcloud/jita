package web

import (
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"time"

	"github.com/axolotlcloud/jita/internal/catalog"
)

const (
	sessionCookie = "__Host-jita-session"
	loginCookie   = "__Host-jita-login"
	loginMaxAge   = 10 * time.Minute
)

// session is the signed-in approver, stored in a sealed cookie.
type session struct {
	Issuer        string   `json:"iss"`
	Subject       string   `json:"sub"`
	Name          string   `json:"name,omitempty"`
	Email         string   `json:"email,omitempty"`
	EmailVerified bool     `json:"ev,omitempty"`
	Groups        []string `json:"groups,omitempty"`
	// AuthTime is when the identity provider last authenticated the user,
	// in Unix seconds, or 0 when it didn't say.
	AuthTime  int64  `json:"at,omitempty"`
	CreatedAt int64  `json:"ct"`
	ExpiresAt int64  `json:"exp"`
	CSRF      string `json:"csrf"`
}

func (s *session) identity() catalog.OIDCIdentity {
	return catalog.OIDCIdentity{
		Issuer:        s.Issuer,
		Subject:       s.Subject,
		Email:         s.Email,
		EmailVerified: s.EmailVerified,
		Groups:        s.Groups,
	}
}

func (s *session) approvedBy() string { return catalog.OIDCApprovedBy(s.Issuer, s.Subject) }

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

func (s *session) recentAuth(now time.Time, maxAge time.Duration) bool {
	if s.AuthTime == 0 {
		return false
	}
	at := time.Unix(s.AuthTime, 0)
	return now.Sub(at) <= maxAge && at.Before(now.Add(time.Minute))
}

// loginState carries the OAuth state, nonce, and PKCE verifier from the
// sign-in redirect to the callback.
type loginState struct {
	State     string `json:"state"`
	Nonce     string `json:"nonce"`
	Verifier  string `json:"verifier"`
	Next      string `json:"next"`
	StepUp    bool   `json:"stepUp,omitempty"`
	ExpiresAt int64  `json:"exp"`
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
	if err != nil || c.Value == "" || len(c.Value) > 4096 {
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
	now := s.now().Unix()
	if sess.Subject == "" || sess.Issuer != s.cfg.OIDC.Issuer || sess.ExpiresAt <= now || sess.CSRF == "" {
		return nil
	}
	return &sess
}

func (s *Server) saveSession(w http.ResponseWriter, sess *session) {
	s.setCookie(w, s.sessions, sessionCookie, sess, time.Unix(sess.ExpiresAt, 0).Sub(s.now()))
}
