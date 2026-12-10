package web

import (
	"fmt"
	"net/http"
	"sync"
	"time"
)

// hub fans out change signals to live-update streams. Streams carry no
// request data; clients refetch the page they're on.
type hub struct {
	mu        sync.Mutex
	subs      map[chan struct{}]string
	perUser   map[string]int
	maxTotal  int
	maxPerKey int
}

func newHub() *hub {
	return &hub{subs: map[chan struct{}]string{}, perUser: map[string]int{}, maxTotal: 1000, maxPerKey: 10}
}

func (h *hub) subscribe(key string) (chan struct{}, bool) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if len(h.subs) >= h.maxTotal || h.perUser[key] >= h.maxPerKey {
		return nil, false
	}
	ch := make(chan struct{}, 1)
	h.subs[ch] = key
	h.perUser[key]++
	return ch, true
}

func (h *hub) unsubscribe(ch chan struct{}) {
	h.mu.Lock()
	defer h.mu.Unlock()
	key, ok := h.subs[ch]
	if !ok {
		return
	}
	delete(h.subs, ch)
	if h.perUser[key]--; h.perUser[key] <= 0 {
		delete(h.perUser, key)
	}
}

func (h *hub) broadcast() {
	h.mu.Lock()
	defer h.mu.Unlock()
	for ch := range h.subs {
		select {
		case ch <- struct{}{}:
		default:
		}
	}
}

func (h *hub) count() int {
	h.mu.Lock()
	defer h.mu.Unlock()
	return len(h.subs)
}

const keepAliveInterval = 20 * time.Second

func (s *Server) handleEvents(w http.ResponseWriter, r *http.Request, v *viewer) {
	ch, ok := s.hub.subscribe(v.sess.approvedBy())
	if !ok {
		http.Error(w, "too many live connections", http.StatusTooManyRequests)
		return
	}
	defer s.hub.unsubscribe(ch)

	rc := http.NewResponseController(w)
	_ = rc.SetWriteDeadline(time.Time{})
	h := w.Header()
	h.Set("Content-Type", "text/event-stream")
	h.Set("Cache-Control", "no-store")
	h.Set("X-Accel-Buffering", "no")
	w.WriteHeader(http.StatusOK)
	if _, err := fmt.Fprint(w, "retry: 3000\n\n"); err != nil {
		return
	}
	_ = rc.Flush()

	ping := time.NewTicker(keepAliveInterval)
	defer ping.Stop()
	expiry := time.NewTimer(time.Unix(v.sess.ExpiresAt, 0).Sub(s.now()))
	defer expiry.Stop()
	for {
		var msg string
		select {
		case <-r.Context().Done():
			return
		case <-expiry.C:
			// Tell the page its session ended, then close.
			_, _ = fmt.Fprint(w, "event: signed-out\ndata: {}\n\n")
			_ = rc.Flush()
			return
		case <-ch:
			msg = "event: change\ndata: {}\n\n"
		case <-ping.C:
			msg = ": keep-alive\n\n"
		}
		if _, err := fmt.Fprint(w, msg); err != nil {
			return
		}
		if err := rc.Flush(); err != nil {
			return
		}
	}
}
