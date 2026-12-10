package web

import (
	"container/list"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"sync"

	"golang.org/x/time/rate"
)

// limiter is a per-key token bucket, for example per client address. It
// keeps at most maxKeys keys and evicts the least recently used one, so a
// flood of distinct keys can't exhaust memory or lock everyone out.
type limiter struct {
	mu      sync.Mutex
	limit   rate.Limit
	burst   int
	maxKeys int
	order   *list.List
	entries map[string]*list.Element
}

type limiterEntry struct {
	key string
	l   *rate.Limiter
}

func newLimiter(limit rate.Limit, burst int) *limiter {
	return &limiter{limit: limit, burst: burst, maxKeys: 10000, order: list.New(), entries: map[string]*list.Element{}}
}

func (l *limiter) get(key string) *rate.Limiter {
	if el, ok := l.entries[key]; ok {
		l.order.MoveToFront(el)
		return el.Value.(*limiterEntry).l
	}
	if l.order.Len() >= l.maxKeys {
		oldest := l.order.Back()
		l.order.Remove(oldest)
		delete(l.entries, oldest.Value.(*limiterEntry).key)
	}
	e := &limiterEntry{key: key, l: rate.NewLimiter(l.limit, l.burst)}
	l.entries[key] = l.order.PushFront(e)
	return e.l
}

// allow takes a token for key and reports whether one was available.
func (l *limiter) allow(key string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.get(key).Allow()
}

// exhausted reports whether key has no tokens left, without taking one.
func (l *limiter) exhausted(key string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.get(key).Tokens() < 1
}

// clientKey returns the rate-limiting key for r: the client address, with
// IPv6 addresses grouped by /64 since one client usually holds a whole /64.
// The configured client IP header is used only when the connection comes
// from a trusted proxy; the rightmost untrusted address in it is the client.
func (s *Server) clientKey(r *http.Request) string {
	remote := parseAddr(r.RemoteAddr)
	addr := remote
	if h := s.cfg.ClientIPHeader; h != "" && remote.IsValid() && s.cfg.trusted(remote) {
		if v := r.Header.Get(h); v != "" {
			parts := strings.Split(v, ",")
			for i := len(parts) - 1; i >= 0; i-- {
				a := parseAddr(strings.TrimSpace(parts[i]))
				if !a.IsValid() {
					break
				}
				addr = a
				if !s.cfg.trusted(a) {
					break
				}
			}
		}
	}
	if !addr.IsValid() {
		return r.RemoteAddr
	}
	addr = addr.Unmap()
	if addr.Is6() {
		p, _ := addr.Prefix(64)
		return p.String()
	}
	return addr.String()
}

func parseAddr(s string) netip.Addr {
	if host, _, err := net.SplitHostPort(s); err == nil {
		s = host
	}
	a, _ := netip.ParseAddr(s)
	return a
}
