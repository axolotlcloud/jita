package notify

import (
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

const hostileReason = "<script>alert(1)</script> @everyone **bold** [click](https://evil.example) ```\n@here `x` \u202Egnp.exe"

func testEvent(kind EventKind) Event {
	return Event{
		Kind:          kind,
		Name:          "cluster-admin-abc12",
		Requester:     "agents/build-agent",
		Grant:         "cluster-admin",
		Target:        "",
		Duration:      15 * time.Minute,
		Reason:        hostileReason,
		HighImpact:    true,
		Outcome:       "Approved",
		DecidedBy:     "oidc:https://idp.example.com#sub-erin",
		DecidedByName: "Erin Example",
		URL:           "https://jita.example.com/requests/cluster-admin-abc12",
		Time:          time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC),
	}
}

func TestDiscordPayloadEscapesRequesterText(t *testing.T) {
	body, err := DiscordPayload(testEvent(EventCreated))
	if err != nil {
		t.Fatal(err)
	}
	var p struct {
		Content         string `json:"content"`
		AllowedMentions struct {
			Parse []string `json:"parse"`
		} `json:"allowed_mentions"`
		Embeds []struct {
			Title       string `json:"title"`
			URL         string `json:"url"`
			Description string `json:"description"`
			Fields      []struct {
				Name  string `json:"name"`
				Value string `json:"value"`
			} `json:"fields"`
		} `json:"embeds"`
	}
	if err := json.Unmarshal(body, &p); err != nil {
		t.Fatal(err)
	}
	if p.AllowedMentions.Parse == nil || len(p.AllowedMentions.Parse) != 0 {
		t.Fatalf("allowed_mentions.parse = %v, want an empty list", p.AllowedMentions.Parse)
	}
	if !strings.Contains(string(body), `"parse":[]`) {
		t.Fatalf("allowed_mentions must serialize as an empty list: %s", body)
	}
	if p.Content != "" {
		t.Fatalf("content = %q, want empty", p.Content)
	}
	e := p.Embeds[0]
	if e.URL != "https://jita.example.com/requests/cluster-admin-abc12" {
		t.Fatalf("url = %q", e.URL)
	}
	if !strings.Contains(e.Title, "high-impact") {
		t.Fatalf("title = %q, want it to flag a high-impact request", e.Title)
	}
	// The reason must sit in exactly one fenced block that it can't close.
	desc := e.Description
	start := strings.Index(desc, "```\n")
	if start < 0 || !strings.HasSuffix(desc, "\n```") {
		t.Fatalf("reason isn't in a code block: %q", desc)
	}
	inner := desc[start+4 : len(desc)-4]
	if strings.Contains(inner, "`") {
		t.Fatalf("reason can break out of its code block: %q", inner)
	}
	for _, want := range []string{"<script>alert(1)</script>", "@everyone", "[click](https://evil.example)"} {
		if !strings.Contains(inner, want) {
			t.Fatalf("reason should be shown literally inside the block; missing %q in %q", want, inner)
		}
	}
	if strings.ContainsRune(inner, '\u202E') {
		t.Fatal("bidirectional override survived")
	}
	for _, f := range e.Fields {
		v := f.Value
		if !strings.HasPrefix(v, "`") || !strings.HasSuffix(v, "`") || strings.Count(v, "`") != 2 {
			t.Fatalf("field %s isn't a single code span: %q", f.Name, v)
		}
	}
}

func TestDiscordDecisionPayload(t *testing.T) {
	body, err := DiscordPayload(testEvent(EventDecided))
	if err != nil {
		t.Fatal(err)
	}
	s := string(body)
	if !strings.Contains(s, "Request approved") || !strings.Contains(s, "oidc:https://idp.example.com#sub-erin") || !strings.Contains(s, "Erin Example") {
		t.Fatalf("decision payload missing outcome or approver: %s", s)
	}
	if strings.Contains(s, "script") {
		t.Fatalf("decision payload shouldn't include the reason: %s", s)
	}
}

func TestWebhookPayloadAndSignature(t *testing.T) {
	var (
		mu   sync.Mutex
		got  []byte
		hdrs http.Header
	)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		mu.Lock()
		got, hdrs = b, r.Header.Clone()
		mu.Unlock()
	}))
	defer srv.Close()

	w := NewWebhook("ops", srv.URL, []byte("s3cret"))
	if err := w.Notify(context.Background(), testEvent(EventCreated)); err != nil {
		t.Fatal(err)
	}
	mu.Lock()
	defer mu.Unlock()
	ts := hdrs.Get("X-Jita-Timestamp")
	if hdrs.Get("X-Jita-Signature-256") != Sign([]byte("s3cret"), ts, got) {
		t.Fatal("signature doesn't match the timestamp and body")
	}
	if n, err := strconv.ParseInt(ts, 10, 64); err != nil || time.Since(time.Unix(n, 0)) > time.Minute {
		t.Fatalf("X-Jita-Timestamp = %q", ts)
	}
	if len(hdrs.Get("X-Jita-Delivery")) != 32 {
		t.Fatalf("X-Jita-Delivery = %q", hdrs.Get("X-Jita-Delivery"))
	}
	if Sign([]byte("s3cret"), "1", got) == hdrs.Get("X-Jita-Signature-256") {
		t.Fatal("the signature doesn't depend on the timestamp")
	}
	if strings.Contains(string(got), "s3cret") {
		t.Fatal("payload contains the signing secret")
	}
	var p WebhookPayload
	if err := json.Unmarshal(got, &p); err != nil {
		t.Fatal(err)
	}
	if p.Event != EventCreated || p.Request.Grant != "cluster-admin" || p.Request.DurationSeconds != 900 || !p.Request.HighImpact {
		t.Fatalf("unexpected payload: %+v", p)
	}
	if !strings.Contains(p.Request.Reason, "<script>") || strings.ContainsRune(p.Request.Reason, '\u202E') {
		t.Fatalf("reason should be raw JSON text without bidi controls: %q", p.Request.Reason)
	}
	if p.Decision != nil {
		t.Fatal("created event shouldn't carry a decision")
	}
}

func TestErrorsDontLeakWebhookURL(t *testing.T) {
	secretURL := "http://127.0.0.1:1/api/webhooks/123/very-secret-token"
	d := NewDiscord("discord", secretURL)
	err := d.Notify(context.Background(), testEvent(EventCreated))
	if err == nil {
		t.Fatal("expected an error")
	}
	if strings.Contains(err.Error(), "very-secret-token") {
		t.Fatalf("error leaks the webhook URL: %v", err)
	}
}

type recordingNotifier struct {
	mu     sync.Mutex
	events []Event
	fail   int
}

func (r *recordingNotifier) Name() string { return "recorder" }

func (r *recordingNotifier) Notify(_ context.Context, ev Event) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.fail > 0 {
		r.fail--
		return &retryableError{err: io.ErrUnexpectedEOF}
	}
	r.events = append(r.events, ev)
	return nil
}

func TestDispatcherRetriesAndDrains(t *testing.T) {
	rec := &recordingNotifier{fail: 1}
	var results []error
	var mu sync.Mutex
	d := NewDispatcher(slog.New(slog.DiscardHandler), func(_ string, _ EventKind, err error) {
		mu.Lock()
		results = append(results, err)
		mu.Unlock()
	}, rec)
	d.backoff = time.Millisecond
	d.Send(testEvent(EventCreated))
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	d.Close(ctx)
	if len(rec.events) != 1 {
		t.Fatalf("delivered %d events, want 1", len(rec.events))
	}
	if len(results) != 1 || results[0] != nil {
		t.Fatalf("results = %v, want one success", results)
	}
}

func TestSendAfterCloseIsDropped(t *testing.T) {
	rec := &recordingNotifier{}
	d := NewDispatcher(slog.New(slog.DiscardHandler), nil, rec)
	d.Close(context.Background())
	d.Close(context.Background())
	d.Send(testEvent(EventCreated))
	if len(rec.events) != 0 {
		t.Fatal("an event sent after Close was delivered")
	}
}

func TestWebhookDeliveryIDStableAcrossRetries(t *testing.T) {
	type attempt struct {
		delivery string
		ts       string
		sig      string
		body     []byte
		reqName  string
	}
	var (
		mu       sync.Mutex
		attempts []attempt
		first    = true
	)
	secret := []byte("s3cret")
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		var p WebhookPayload
		_ = json.Unmarshal(b, &p)
		mu.Lock()
		attempts = append(attempts, attempt{
			delivery: r.Header.Get("X-Jita-Delivery"),
			ts:       r.Header.Get("X-Jita-Timestamp"),
			sig:      r.Header.Get("X-Jita-Signature-256"),
			body:     b,
			reqName:  p.Request.Name,
		})
		failNow := first
		first = false
		mu.Unlock()
		if failNow {
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	d := NewDispatcher(slog.New(slog.DiscardHandler), nil, NewWebhook("ops", srv.URL, secret))
	d.backoff = time.Millisecond

	ev1 := testEvent(EventCreated)
	ev1.Name = "req-1"
	ev2 := testEvent(EventCreated)
	ev2.Name = "req-2"
	d.Send(ev1)
	d.Send(ev2)

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	d.Close(ctx)

	mu.Lock()
	defer mu.Unlock()
	if len(attempts) != 3 {
		t.Fatalf("got %d attempts, want 3 (2 for req-1, 1 for req-2)", len(attempts))
	}
	if len(attempts[0].delivery) != 32 || attempts[0].delivery != attempts[1].delivery {
		t.Fatalf("retry changed X-Jita-Delivery: attempt1=%q attempt2=%q", attempts[0].delivery, attempts[1].delivery)
	}
	if len(attempts[2].delivery) != 32 || attempts[2].delivery == attempts[0].delivery {
		t.Fatalf("distinct events reused X-Jita-Delivery: req1=%q req2=%q", attempts[0].delivery, attempts[2].delivery)
	}
	for i, a := range attempts {
		if a.sig != Sign(secret, a.ts, a.body) {
			t.Fatalf("attempt %d signature mismatch", i)
		}
	}
}

type blockingRetryNotifier struct {
	mu          sync.Mutex
	calls       []string
	after1st    chan struct{}
	liveArrived chan struct{}
	once1st     sync.Once
	onceLive    sync.Once
}

func (b *blockingRetryNotifier) Name() string { return "blocking-retry" }

func (b *blockingRetryNotifier) Notify(_ context.Context, ev Event) error {
	b.mu.Lock()
	b.calls = append(b.calls, ev.Name)
	b.mu.Unlock()
	if ev.Name == "req-live" {
		b.onceLive.Do(func() { close(b.liveArrived) })
		return nil
	}
	b.once1st.Do(func() { close(b.after1st) })
	return &retryableError{err: io.ErrUnexpectedEOF, after: 30 * time.Second}
}

func TestDispatcherContextCancelAbortsRetryAndDropsQueued(t *testing.T) {
	n := &blockingRetryNotifier{
		after1st:    make(chan struct{}),
		liveArrived: make(chan struct{}),
	}
	d := NewDispatcher(slog.New(slog.DiscardHandler), nil, n)
	defer d.Close(context.Background())

	leadCtx, cancelLead := context.WithCancel(context.Background())
	ev1 := testEvent(EventCreated)
	ev1.Name = "req-1"
	ev2 := testEvent(EventCreated)
	ev2.Name = "req-2"
	d.SendContext(leadCtx, ev1)
	d.SendContext(leadCtx, ev2)

	select {
	case <-n.after1st:
	case <-time.After(2 * time.Second):
		t.Fatal("first attempt did not run")
	}
	cancelLead()

	// Before calling Close, send a live-context event to prove leadCtx
	// cancellation immediately aborted req-1's 30s retry wait and dropped req-2.
	evLive := testEvent(EventCreated)
	evLive.Name = "req-live"
	d.SendContext(context.Background(), evLive)
	select {
	case <-n.liveArrived:
	case <-time.After(2 * time.Second):
		t.Fatal("live-context event did not run after cancelling leadership context")
	}

	n.mu.Lock()
	defer n.mu.Unlock()
	if len(n.calls) != 2 || n.calls[0] != "req-1" || n.calls[1] != "req-live" {
		t.Fatalf("notifier calls = %v, want [req-1 req-live] (req-1 not retried and req-2 dropped)", n.calls)
	}
}

func TestClean(t *testing.T) {
	if got := Clean("a\u202Eb\x00c\r\nd", 100); got != "a\uFFFDbc\nd" {
		t.Fatalf("Clean = %q", got)
	}
	if got := Clean("abcdef", 3); got != "abc\u2026" {
		t.Fatalf("Clean truncation = %q", got)
	}
}

func TestAutomaticDecisionPayloads(t *testing.T) {
	ev := testEvent(EventDecided)
	ev.DecidedBy = "system:jita:auto"
	ev.DecidedByName = ""
	ev.Automatic = true
	ev.AutoReason = "read-only grant talos-cluster-reader opts in to autoApprove"
	body, err := DiscordPayload(ev)
	if err != nil {
		t.Fatal(err)
	}
	s := string(body)
	if !strings.Contains(s, "Request approved automatically") || !strings.Contains(s, "system:jita:auto") || !strings.Contains(s, "opts in to autoApprove") {
		t.Fatalf("automatic decision payload missing details: %s", s)
	}
	body, err = WebhookBody(ev)
	if err != nil {
		t.Fatal(err)
	}
	var p WebhookPayload
	if err := json.Unmarshal(body, &p); err != nil {
		t.Fatal(err)
	}
	if p.Decision == nil || !p.Decision.Automatic || p.Decision.DecidedBy != "system:jita:auto" || p.Decision.Reason != ev.AutoReason {
		t.Fatalf("automatic webhook decision = %+v", p.Decision)
	}
	human, err := WebhookBody(testEvent(EventDecided))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(human), `"automatic"`) {
		t.Fatalf("human decision marked automatic: %s", human)
	}
}
