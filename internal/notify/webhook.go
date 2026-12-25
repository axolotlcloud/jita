package notify

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"strconv"
	"time"
)

// Webhook posts events as JSON with X-Jita-Event, X-Jita-Delivery (a random
// ID), and X-Jita-Timestamp (Unix seconds) headers. When a secret is set, it
// signs "<timestamp>.<body>" with HMAC-SHA256 in X-Jita-Signature-256 as
// sha256=<hex>, so receivers can reject old or replayed deliveries.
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
	Name            string     `json:"name"`
	Requester       string     `json:"requester"`
	Grant           string     `json:"grant"`
	Target          string     `json:"target"`
	DurationSeconds int64      `json:"durationSeconds"`
	Reason          string     `json:"reason"`
	HighImpact      bool       `json:"highImpact"`
	BreakGlass      bool       `json:"breakGlass,omitempty"`
	Nodes           []string   `json:"nodes,omitempty"`
	ExpiresAt       *time.Time `json:"expiresAt,omitempty"`
	Approver        string     `json:"approver,omitempty"`
	URL             string     `json:"url"`
}

// WebhookDecision describes a decision in a webhook payload.
type WebhookDecision struct {
	Outcome       string `json:"outcome"`
	DecidedBy     string `json:"decidedBy,omitempty"`
	DecidedByName string `json:"decidedByName,omitempty"`
	// Automatic is true for an approval recorded by the grant's provider
	// controller under the grant's autoApprove opt-in; Reason is its reason.
	Automatic bool   `json:"automatic,omitempty"`
	Reason    string `json:"reason,omitempty"`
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
			BreakGlass:      ev.BreakGlass,
			Nodes:           ev.Nodes,
			ExpiresAt:       ev.ExpiresAt,
			Approver:        ev.Approver,
			URL:             ev.URL,
		},
	}
	if ev.Kind == EventDecided {
		p.Decision = &WebhookDecision{Outcome: ev.Outcome, DecidedBy: ev.DecidedBy, DecidedByName: ev.DecidedByName}
		if ev.Automatic {
			p.Decision.Automatic = true
			p.Decision.Reason = Clean(ev.AutoReason, 256)
		}
	}
	return json.Marshal(p)
}

// Sign returns the X-Jita-Signature-256 value for a delivery sent at
// timestamp (Unix seconds) with body.
func Sign(secret []byte, timestamp string, body []byte) string {
	mac := hmac.New(sha256.New, secret)
	mac.Write([]byte(timestamp + "."))
	mac.Write(body)
	return "sha256=" + hex.EncodeToString(mac.Sum(nil))
}

func (w *Webhook) Notify(ctx context.Context, ev Event) error {
	body, err := WebhookBody(ev)
	if err != nil {
		return err
	}
	deliveryID := ev.DeliveryID
	if deliveryID == "" {
		deliveryID = newDeliveryID()
	}
	ts := strconv.FormatInt(time.Now().Unix(), 10)
	h := http.Header{
		"Content-Type":     {"application/json"},
		"X-Jita-Event":     {string(ev.Kind)},
		"X-Jita-Delivery":  {deliveryID},
		"X-Jita-Timestamp": {ts},
	}
	if len(w.secret) > 0 {
		h.Set("X-Jita-Signature-256", Sign(w.secret, ts, body))
	}
	return post(ctx, w.client, w.endpoint, body, h)
}
