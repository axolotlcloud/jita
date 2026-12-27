package cephstatus

import (
	"errors"
	"fmt"
	"regexp"
)

var healthStatusRE = regexp.MustCompile(`^HEALTH_(OK|WARN|ERR)$`)

// Validate checks that every component without an error carries all of its
// data: required lists and maps present (empty ones as [] or {}, never
// omitted), epochs and identities set, and counts that add up. A response
// that fails is no evidence. The client calls it on every response, and the
// evaluations call it on the components they use.
func (s *Status) Validate() error {
	for _, c := range []struct {
		name string
		err  error
	}{
		{"health", s.Health.validate()},
		{"monitors", s.Monitors.validate()},
		{"osdMap", s.OSDMap.validate()},
		{"mgrMap", s.MgrMap.validate()},
		{"pgs", s.PGs.validate()},
		{"balancer", s.Balancer.validate()},
		{"okToStop", s.OKToStop.validate()},
	} {
		if c.err != nil {
			return fmt.Errorf("%s: %w", c.name, c.err)
		}
	}
	return nil
}

func (o Observation) hasData() bool { return o.Error == "" }

func (h *Health) validate() error {
	if !h.hasData() {
		return nil
	}
	if !healthStatusRE.MatchString(h.Status) || h.Checks == nil {
		return errors.New("missing status or checks")
	}
	for _, c := range h.Checks {
		if c.Code == "" || !healthStatusRE.MatchString(c.Severity) {
			return errors.New("malformed check")
		}
	}
	return nil
}

func (m *Monitors) validate() error {
	if !m.hasData() {
		return nil
	}
	if m.NumMons < 1 || m.MonmapEpoch == 0 || m.OSDMapEpoch == 0 || m.QuorumNames == nil || len(m.QuorumNames) > m.NumMons {
		return errors.New("missing or inconsistent monitor data")
	}
	return nil
}

func (m *OSDMap) validate() error {
	if !m.hasData() {
		return nil
	}
	switch {
	case m.Epoch == 0:
		return errors.New("no epoch")
	case m.Flags == nil || m.CrushNodeFlags == nil || m.DeviceClassFlags == nil:
		return errors.New("flags omitted")
	case len(m.OSDs) == 0:
		return errors.New("no OSDs")
	case len(m.Buckets) == 0:
		return errors.New("no CRUSH buckets")
	case len(m.Pools) == 0:
		return errors.New("no pools")
	}
	osds := map[int64]bool{}
	for _, o := range m.OSDs {
		if o.State == nil || o.ID < 0 || osds[o.ID] {
			return fmt.Errorf("malformed or repeated osd.%d", o.ID)
		}
		if o.Up && o.UpFrom == 0 {
			return fmt.Errorf("osd.%d is up with no up_from epoch", o.ID)
		}
		osds[o.ID] = true
	}
	buckets := map[string]bool{}
	for _, b := range m.Buckets {
		if b.Children == nil || b.Name == "" || b.Type == "" || b.ID >= 0 || buckets[b.Name] {
			return fmt.Errorf("malformed or repeated bucket %q", b.Name)
		}
		buckets[b.Name] = true
	}
	pools := map[int64]bool{}
	for _, p := range m.Pools {
		if p.PGNum < 1 || p.Name == "" || pools[p.ID] {
			return fmt.Errorf("malformed or repeated pool %d", p.ID)
		}
		pools[p.ID] = true
	}
	return nil
}

func (m *MgrMap) validate() error {
	if !m.hasData() {
		return nil
	}
	if m.Epoch == 0 || m.Standbys == nil || (m.Available && (m.ActiveGID == 0 || m.ActiveName == "")) {
		return errors.New("missing mgr map data")
	}
	return nil
}

func (p *PGs) validate() error {
	if !p.hasData() {
		return nil
	}
	switch {
	case p.ServedBy == nil || p.ServedBy.MgrEpoch == 0 || p.ServedBy.ActiveGID == 0:
		return errors.New("no stable serving mgr")
	case p.PGMapVersion == 0 || p.PGMapStamp.IsZero():
		return errors.New("no PG map version or stamp")
	case len(p.Pools) == 0:
		return errors.New("no pools")
	case p.MinReportedEpoch == 0:
		return errors.New("no reported epoch")
	}
	seen := map[int64]bool{}
	for _, pool := range p.Pools {
		if seen[pool.PoolID] || pool.Total < 1 || pool.States == nil || len(pool.Groups) == 0 {
			return fmt.Errorf("pool %d: malformed or repeated", pool.PoolID)
		}
		seen[pool.PoolID] = true
		var byState, byGroup int64
		for _, n := range pool.States {
			if n < 1 {
				return fmt.Errorf("pool %d: non-positive state count", pool.PoolID)
			}
			byState += n
		}
		for _, g := range pool.Groups {
			if len(g.Acting) == 0 || g.Count < 1 || g.MinReportedEpoch == 0 || g.MaxReportedEpoch < g.MinReportedEpoch {
				return fmt.Errorf("pool %d: malformed acting-set group", pool.PoolID)
			}
			byGroup += g.Count
		}
		if byState != pool.Total || byGroup != pool.Total {
			return fmt.Errorf("pool %d: %d PGs, but %d by state and %d by acting set", pool.PoolID, pool.Total, byState, byGroup)
		}
	}
	return nil
}

func (b *Balancer) validate() error {
	if !b.hasData() {
		return nil
	}
	if b.ServedBy == nil || b.ServedBy.MgrEpoch == 0 || b.ServedBy.ActiveGID == 0 || b.Mode == "" {
		return errors.New("missing balancer data")
	}
	return nil
}

func (o *OKToStop) validate() error {
	if !o.hasData() {
		return nil
	}
	if o.ServedBy == nil || o.ServedBy.MgrEpoch == 0 || o.ServedBy.ActiveGID == 0 {
		return errors.New("no stable serving mgr")
	}
	if len(o.Hosts) == 0 || len(o.Hosts) > MaxHosts {
		return errors.New("no hosts or too many hosts")
	}
	seen := make(map[string]bool, len(o.Hosts))
	for _, h := range o.Hosts {
		if h.Host == "" || seen[h.Host] {
			return fmt.Errorf("malformed or repeated host %q", h.Host)
		}
		seen[h.Host] = true
		if h.OSDs == nil || h.AffectedPGs == nil {
			return fmt.Errorf("host %s: omitted osds or affectedPGs", h.Host)
		}
		if len(h.AffectedPGs) > MaxAffectedPGs {
			return fmt.Errorf("host %s: too many affected PGs", h.Host)
		}
		if h.Error != "" {
			if h.OKToStop {
				return fmt.Errorf("host %s: okToStop is true despite error", h.Host)
			}
			continue
		}
		if h.StartedAt.IsZero() || h.ObservedAt.IsZero() || h.StartedAt.After(h.ObservedAt) {
			return fmt.Errorf("host %s: missing or invalid observation times", h.Host)
		}
		if len(h.OSDs) == 0 {
			return fmt.Errorf("host %s: no OSDs", h.Host)
		}
		osdSeen := make(map[int64]bool, len(h.OSDs))
		for _, id := range h.OSDs {
			if id < 0 || osdSeen[id] {
				return fmt.Errorf("host %s: malformed or repeated osd.%d", h.Host, id)
			}
			osdSeen[id] = true
		}
		if h.NumOKPGs < 0 || h.NumNotOKPGs < 0 {
			return fmt.Errorf("host %s: negative PG count", h.Host)
		}
		if h.OKToStop && (h.NumNotOKPGs != 0 || len(h.AffectedPGs) != 0) {
			return fmt.Errorf("host %s: okToStop is true with %d not-ok PGs", h.Host, h.NumNotOKPGs)
		}
		if !h.OKToStop && h.NumNotOKPGs == 0 && len(h.AffectedPGs) == 0 {
			return fmt.Errorf("host %s: okToStop is false with no not-ok PGs", h.Host)
		}
	}
	return nil
}
