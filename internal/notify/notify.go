// Package notify posts AccessRequest events to chat and webhook endpoints.
package notify

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"strconv"
	"sync"
	"time"
	"unicode"
	"unicode/utf8"
)

// EventKind says what happened to a request.
type EventKind string

const (
	// EventCreated is sent when a new request arrives.
	EventCreated EventKind = "request.created"
	// EventDecided is sent when a request is approved, denied, or revoked.
	EventDecided EventKind = "request.decided"
)

// Event describes one request event. Every field except URL and Kind comes
// from the request and must be treated as untrusted text by notifiers.
type Event struct {
	Kind       EventKind
	Name       string
	Requester  string
	Grant      string
	Target     string
	Duration   time.Duration
	Reason     string
	HighImpact bool
	// Outcome is the new phase for EventDecided: Approved, Denied, or Revoked.
	Outcome string
	// DecidedBy is the identity that made the decision, when known.
	DecidedBy string
	// DecidedByName is the display name the identity provider reported for
	// DecidedBy. It's untrusted and only shown next to DecidedBy.
	DecidedByName string
	URL           string
	Time          time.Time
}

// Notifier delivers an event to one destination.
type Notifier interface {
	Name() string
	Notify(ctx context.Context, ev Event) error
}

// Result reports the outcome of one delivery, for metrics.
type Result func(notifier string, kind EventKind, err error)

// Dispatcher delivers events asynchronously so a slow endpoint never blocks
// the caller. Events are dropped when the queue is full.
type Dispatcher struct {
	notifiers []Notifier
	queue     chan Event
	log       *slog.Logger
	result    Result
	attempts  int
	backoff   time.Duration
	wg        sync.WaitGroup

	// mu guards closed so Send never writes to the closed queue.
	mu     sync.RWMutex
	closed bool
}

// NewDispatcher starts a dispatcher for notifiers.
func NewDispatcher(log *slog.Logger, result Result, notifiers ...Notifier) *Dispatcher {
	d := &Dispatcher{
		notifiers: notifiers,
		queue:     make(chan Event, 256),
		log:       log,
		result:    result,
		attempts:  3,
		backoff:   time.Second,
	}
	d.wg.Add(1)
	go d.run()
	return d
}

// Enabled reports whether any notifier is configured.
func (d *Dispatcher) Enabled() bool { return d != nil && len(d.notifiers) > 0 }

// Send queues ev for delivery.
func (d *Dispatcher) Send(ev Event) {
	if !d.Enabled() {
		return
	}
	d.mu.RLock()
	defer d.mu.RUnlock()
	if d.closed {
		d.log.Warn("dropping an event sent after shutdown", "event", ev.Kind, "request", ev.Name)
		return
	}
	select {
	case d.queue <- ev:
	default:
		d.log.Warn("notification queue is full; dropping event", "event", ev.Kind, "request", ev.Name)
		for _, n := range d.notifiers {
			d.report(n.Name(), ev.Kind, errors.New("queue full"))
		}
	}
}

// Close stops accepting events and waits up to ctx's deadline for queued
// events to be delivered.
func (d *Dispatcher) Close(ctx context.Context) {
	d.mu.Lock()
	if !d.closed {
		d.closed = true
		close(d.queue)
	}
	d.mu.Unlock()
	done := make(chan struct{})
	go func() { d.wg.Wait(); close(done) }()
	select {
	case <-done:
	case <-ctx.Done():
		d.log.Warn("stopped before delivering all notifications")
	}
}

func (d *Dispatcher) run() {
	defer d.wg.Done()
	for ev := range d.queue {
		for _, n := range d.notifiers {
			err := d.deliver(n, ev)
			d.report(n.Name(), ev.Kind, err)
			if err != nil {
				d.log.Error("notification failed", "notifier", n.Name(), "event", ev.Kind, "request", ev.Name, "error", err.Error())
			}
		}
	}
}

func (d *Dispatcher) deliver(n Notifier, ev Event) error {
	var err error
	for attempt := 1; attempt <= d.attempts; attempt++ {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		err = n.Notify(ctx, ev)
		cancel()
		if err == nil {
			return nil
		}
		var re *retryableError
		if !errors.As(err, &re) || attempt == d.attempts {
			return err
		}
		wait := d.backoff * time.Duration(1<<(attempt-1))
		if re.after > 0 {
			wait = min(re.after, 30*time.Second)
		}
		time.Sleep(wait)
	}
	return err
}

func (d *Dispatcher) report(name string, kind EventKind, err error) {
	if d.result != nil {
		d.result(name, kind, err)
	}
}

type retryableError struct {
	err   error
	after time.Duration
}

func (e *retryableError) Error() string { return e.err.Error() }
func (e *retryableError) Unwrap() error { return e.err }

// newHTTPClient returns a client that doesn't follow redirects, so a webhook
// endpoint can't bounce the payload elsewhere.
func newHTTPClient() *http.Client {
	return &http.Client{
		Timeout: 10 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
}

// post sends body to endpoint. Errors never include the endpoint URL, since
// webhook URLs usually embed a secret token.
func post(ctx context.Context, c *http.Client, endpoint string, body []byte, header http.Header) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytesReader(body))
	if err != nil {
		return errors.New("build request: invalid webhook URL")
	}
	for k, v := range header {
		req.Header[k] = v
	}
	resp, err := c.Do(req)
	if err != nil {
		var ue *url.Error
		if errors.As(err, &ue) {
			err = ue.Err
		}
		return &retryableError{err: fmt.Errorf("send: %w", err)}
	}
	defer func() { _ = resp.Body.Close() }()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 64<<10))
	switch {
	case resp.StatusCode >= 200 && resp.StatusCode < 300:
		return nil
	case resp.StatusCode == http.StatusTooManyRequests || resp.StatusCode >= 500:
		return &retryableError{err: fmt.Errorf("endpoint returned %s", resp.Status), after: retryAfter(resp.Header.Get("Retry-After"))}
	default:
		return fmt.Errorf("endpoint returned %s", resp.Status)
	}
}

func retryAfter(v string) time.Duration {
	if v == "" {
		return 0
	}
	if secs, err := strconv.ParseFloat(v, 64); err == nil && secs > 0 {
		return time.Duration(secs * float64(time.Second))
	}
	return 0
}

// Clean removes control and bidirectional formatting characters, which could
// make text display differently from what it says, and truncates s to max
// runes.
func Clean(s string, maxRunes int) string {
	out := make([]rune, 0, min(len(s), maxRunes+1))
	n := 0
	for _, r := range s {
		if r == utf8.RuneError {
			r = '\uFFFD'
		}
		switch {
		case r == '\n' || r == '\t':
		case r == '\r':
			continue
		case unicode.IsControl(r):
			continue
		case isBidiControl(r):
			r = '\uFFFD'
		}
		if n == maxRunes {
			out = append(out, '\u2026')
			break
		}
		out = append(out, r)
		n++
	}
	return string(out)
}

func isBidiControl(r rune) bool {
	switch {
	case r == '\u061C', r == '\u200E', r == '\u200F':
		return true
	case r >= '\u202A' && r <= '\u202E':
		return true
	case r >= '\u2066' && r <= '\u2069':
		return true
	}
	return false
}

// FormatDuration renders d compactly, for example 1h30m or 15m.
func FormatDuration(d time.Duration) string {
	if d <= 0 {
		return "0m"
	}
	d = d.Round(time.Minute)
	h := int(d / time.Hour)
	m := int((d % time.Hour) / time.Minute)
	switch {
	case h > 0 && m > 0:
		return fmt.Sprintf("%dh%dm", h, m)
	case h > 0:
		return fmt.Sprintf("%dh", h)
	default:
		return fmt.Sprintf("%dm", max(m, 1))
	}
}
