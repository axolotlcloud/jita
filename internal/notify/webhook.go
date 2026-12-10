package notify

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"time"
)

// Webhook posts events as JSON. When a secret is set, it signs the body with
// HMAC-SHA256 in the X-Jita-Signature-256 header as sha256=<hex>.
type Webhook struct {
	name     string
	endpoint string
	secret   []byte
	client   *http.Client
}

// NewWebhook returns a generic JSON webhook notifier.
func NewWebhook(name, endpoint string, secret []byte) *Webhook {
	if name == "" {
		name = "webhook"
	}
	return &Webhook{name: name, endpoint: endpoint, secret: secret, client: newHTTPClient()}
}

func (w *Webhook) Name() string { return w.name }

// WebhookPayload is the JSON body of a generic webhook. Request fields are
// requester-controlled; receivers must not render them as markup.
type WebhookPayload struct {
	Event    EventKind        `json:"event"`
	Time     time.Time        `json:"time"`
	Request  WebhookRequest   `json:"request"`
	Decision *WebhookDecision `json:"decision,omitempty"`
}

// WebhookRequest describes the request in a webhook payload.
type WebhookRequest struct {
	Name            string `json:"name"`
	Requester       string `json:"requester"`
	Grant           string `json:"grant"`
	Target          string `json:"target"`
	DurationSeconds int64  `json:"durationSeconds"`
	Reason          string `json:"reason"`
	HighImpact      bool   `json:"highImpact"`
	URL             string `json:"url"`
}

// WebhookDecision describes a decision in a webhook payload.
type WebhookDecision struct {
	Outcome       string `json:"outcome"`
	DecidedBy     string `json:"decidedBy,omitempty"`
	DecidedByName string `json:"decidedByName,omitempty"`
}

// WebhookBody builds the webhook body for ev.
func WebhookBody(ev Event) ([]byte, error) {
	p := WebhookPayload{
		Event: ev.Kind,
		Time:  ev.Time.UTC(),
		Request: WebhookRequest{
			Name:            ev.Name,
			Requester:       ev.Requester,
			Grant:           ev.Grant,
			Target:          ev.Target,
			DurationSeconds: int64(ev.Duration / time.Second),
			Reason:          Clean(ev.Reason, 1024),
			HighImpact:      ev.HighImpact,
			URL:             ev.URL,
		},
	}
	if ev.Kind == EventDecided {
		p.Decision = &WebhookDecision{Outcome: ev.Outcome, DecidedBy: ev.DecidedBy, DecidedByName: ev.DecidedByName}
	}
	return json.Marshal(p)
}

// Sign returns the X-Jita-Signature-256 value for body.
func Sign(secret, body []byte) string {
	mac := hmac.New(sha256.New, secret)
	mac.Write(body)
	return "sha256=" + hex.EncodeToString(mac.Sum(nil))
}

func (w *Webhook) Notify(ctx context.Context, ev Event) error {
	body, err := WebhookBody(ev)
	if err != nil {
		return err
	}
	h := http.Header{
		"Content-Type": {"application/json"},
		"X-Jita-Event": {string(ev.Kind)},
	}
	if len(w.secret) > 0 {
		h.Set("X-Jita-Signature-256", Sign(w.secret, body))
	}
	return post(ctx, w.client, w.endpoint, body, h)
}
