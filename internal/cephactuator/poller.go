package cephactuator

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"sync"
	"time"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes"

	"github.com/axolotlcloud/jita/pkg/cephstatus"
)

// MinPollInterval is the shortest interval between observation cycles.
const MinPollInterval = 5 * time.Second

// MaxServedAge is the oldest observation ever served.
const MaxServedAge = 30 * time.Second

// Poller runs one observation cycle at a time, never more often than
// Interval, and keeps the latest result. Requests never start Ceph commands.
type Poller struct {
	Runner *Runner
	// Kube reads Rook's monitor endpoints ConfigMap, uncached, each cycle.
	Kube               kubernetes.Interface
	EndpointsNamespace string
	EndpointsName      string
	MonPort            int
	// FSID is the configured cluster fsid every session must report.
	FSID string
	// Guard verifies the admission policies, their bindings, and the
	// CephClient before every cycle. While it fails, no Ceph session is
	// opened and every component carries its error. Required.
	Guard    func(context.Context) error
	Interval time.Duration
	Log      *slog.Logger
	Now      func() time.Time

	mu         sync.RWMutex
	latest     *cephstatus.Status
	lastStart  time.Time
	lastFinish time.Time
}

func (p *Poller) now() time.Time {
	if p.Now != nil {
		return p.Now().UTC()
	}
	return time.Now().UTC()
}

// Run polls until ctx ends.
func (p *Poller) Run(ctx context.Context) error {
	if p.Interval < MinPollInterval {
		return fmt.Errorf("poll interval %s is shorter than %s", p.Interval, MinPollInterval)
	}
	if !uuidRE.MatchString(p.FSID) || p.FSID == zeroUUID {
		return errors.New("the configured fsid is not a lowercase, non-zero UUID")
	}
	for {
		start := time.Now()
		p.Cycle(ctx)
		if ctx.Err() != nil {
			return ctx.Err()
		}
		t := time.NewTimer(time.Until(start.Add(p.Interval)))
		select {
		case <-ctx.Done():
			t.Stop()
			return ctx.Err()
		case <-t.C:
		}
	}
}

// Cycle runs one observation and stores its result.
func (p *Poller) Cycle(ctx context.Context) cephstatus.Status {
	start := p.now()
	p.mu.Lock()
	p.lastStart = start
	p.mu.Unlock()

	st := p.observe(ctx, start)
	// Recheck before publishing, so a guard lost during the poll withdraws
	// its result. A guard lost after this is caught by the server's
	// request-time check and the next cycle.
	if st.Cycle.Error == "" {
		if err := p.Guard(ctx); err != nil {
			st = failAll(cephstatus.Status{Cycle: st.Cycle}, fmt.Errorf("guards not verified after the poll, so its result is withdrawn: %w", err))
		}
	}

	p.mu.Lock()
	p.latest = &st
	p.lastFinish = st.Cycle.FinishedAt
	p.mu.Unlock()
	if st.Cycle.Error != "" {
		p.Log.Warn("observation cycle failed", "error", st.Cycle.Error)
	} else {
		for name, o := range st.Components() {
			if o.Error != "" {
				p.Log.Warn("component unavailable", "component", name, "error", o.Error)
			}
		}
	}
	return st
}

func (p *Poller) observe(ctx context.Context, start time.Time) cephstatus.Status {
	fail := func(err error) cephstatus.Status {
		return failAll(cephstatus.Status{Cycle: cephstatus.Cycle{StartedAt: start, FinishedAt: p.now()}}, err)
	}
	if p.Guard == nil {
		return fail(errors.New("no guard check is configured"))
	}
	if err := p.Guard(ctx); err != nil {
		return fail(fmt.Errorf("guards not verified, so no Ceph session was opened: %w", err))
	}
	cm, err := p.Kube.CoreV1().ConfigMaps(p.EndpointsNamespace).Get(ctx, p.EndpointsName, metav1.GetOptions{})
	if err != nil {
		return fail(fmt.Errorf("read monitor endpoints: %w", err))
	}
	monHost, err := monHostFromEndpoints(cm.Data["data"], p.MonPort)
	if err != nil {
		return fail(fmt.Errorf("monitor endpoints %s/%s: %w", p.EndpointsNamespace, p.EndpointsName, err))
	}
	procStart := p.now()
	env, stderr, err := p.Runner.Observe(ctx, monHost)
	procEnd := p.now()
	if stderr != "" {
		p.Log.Debug("observer stderr", "stderr", clean(stderr))
	}
	if err != nil {
		st := fail(err)
		st.Cycle.StartedAt = start
		return st
	}
	st := buildStatus(env, procStart, procEnd, p.FSID)
	st.Cycle.StartedAt = start
	return st
}

// Latest returns the most recent cycle's result, if any.
func (p *Poller) Latest() (cephstatus.Status, bool) {
	p.mu.RLock()
	defer p.mu.RUnlock()
	if p.latest == nil {
		return cephstatus.Status{}, false
	}
	return *p.latest, true
}

// Alive reports whether a cycle started within limit, for the liveness probe.
func (p *Poller) Alive(limit time.Duration) bool {
	p.mu.RLock()
	defer p.mu.RUnlock()
	return !p.lastStart.IsZero() && p.now().Sub(p.lastStart) <= limit
}
