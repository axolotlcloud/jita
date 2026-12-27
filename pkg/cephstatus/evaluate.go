package cephstatus

import (
	"fmt"
	"slices"
	"sort"
	"strings"
	"time"
)

// Result is a gate result. Unknown means the evidence was missing, stale,
// or inconsistent; it never passes.
type Result string

// Gate results.
const (
	Pass    Result = "Pass"
	Fail    Result = "Fail"
	Unknown Result = "Unknown"
)

// Outcome is a gate result with a reason.
type Outcome struct {
	Result  Result
	Message string
}

func pass(format string, a ...any) Outcome {
	return Outcome{Result: Pass, Message: fmt.Sprintf(format, a...)}
}

func fail(format string, a ...any) Outcome {
	return Outcome{Result: Fail, Message: fmt.Sprintf(format, a...)}
}

func unknown(format string, a ...any) Outcome {
	return Outcome{Result: Unknown, Message: fmt.Sprintf(format, a...)}
}

// Limits are the consumer's freshness rules, such as #41's per-gate limits.
type Limits struct {
	Now    time.Time
	MaxAge time.Duration
	// Skew tolerates clock differences between the actuator and the
	// consumer for observations that appear to be in the future.
	Skew time.Duration
	// MaxPGMapLag is how much older than its pg dump the mgr's PG map
	// stamp may be. Zero means 30 seconds.
	MaxPGMapLag time.Duration
}

func (l Limits) fresh(name string, o Observation) error {
	if err := o.Fresh(l.Now, l.MaxAge, l.Skew); err != nil {
		return fmt.Errorf("%s: %w", name, err)
	}
	return nil
}

// NooutScope is where the noout flag is set.
type NooutScope string

// Noout scopes.
const (
	// NooutNone: no noout anywhere.
	NooutNone NooutScope = "None"
	// NooutTargetHost: noout only on the target's CRUSH host bucket, as
	// Rook sets it while draining that host.
	NooutTargetHost NooutScope = "TargetHost"
	// NooutOther: noout cluster-wide, on another bucket, on a device
	// class, or on an individual OSD.
	NooutOther NooutScope = "Other"
	// NooutUnknown: the evidence can't say.
	NooutUnknown NooutScope = "Unknown"
)

// EvaluateNoout finds the noout scope relative to targetHost, the target's
// CRUSH host bucket name. It checks all four places Squid keeps noout:
// cluster flags, CRUSH bucket flags, device class flags, and each OSD's
// state, against the live CRUSH tree read at the same epoch.
//
// With allowTargetHost false only NooutNone passes; with it true,
// NooutTargetHost passes too. NooutOther fails, and anything inconsistent is
// Unknown.
func EvaluateNoout(st *Status, targetHost string, allowTargetHost bool, l Limits) (NooutScope, Outcome) {
	m := &st.OSDMap
	if err := l.fresh("osd map", m.Observation); err != nil {
		return NooutUnknown, unknown("%v", err)
	}
	if err := m.validate(); err != nil {
		return NooutUnknown, unknown("osd map: %v", err)
	}
	if targetHost == "" {
		return NooutUnknown, unknown("no target CRUSH host")
	}
	buckets := map[string]Bucket{}
	for _, b := range m.Buckets {
		buckets[b.Name] = b
	}
	target, ok := buckets[targetHost]
	if !ok || target.Type != "host" {
		return NooutUnknown, unknown("CRUSH host %q is not in the OSD tree at epoch %d", targetHost, m.Epoch)
	}
	classes := map[string]bool{}
	for _, o := range m.OSDs {
		if o.DeviceClass != "" {
			classes[o.DeviceClass] = true
		}
	}

	var other []string
	targetFlagged := false
	if slices.Contains(m.Flags, "noout") {
		other = append(other, "cluster-wide")
	}
	names := make([]string, 0, len(m.CrushNodeFlags))
	for name := range m.CrushNodeFlags {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		if _, ok := buckets[name]; !ok {
			return NooutUnknown, unknown("flags are set on CRUSH bucket %q, which is not in the OSD tree at epoch %d", name, m.Epoch)
		}
		if !slices.Contains(m.CrushNodeFlags[name], "noout") {
			continue
		}
		if name == targetHost {
			targetFlagged = true
		} else {
			other = append(other, "bucket "+name)
		}
	}
	for class, flags := range m.DeviceClassFlags {
		if !classes[class] {
			return NooutUnknown, unknown("flags are set on device class %q, which no OSD has", class)
		}
		if slices.Contains(flags, "noout") {
			other = append(other, "device class "+class)
		}
	}
	for _, o := range m.OSDs {
		if slices.Contains(o.State, "noout") {
			other = append(other, fmt.Sprintf("osd.%d", o.ID))
		}
	}
	sort.Strings(other)
	switch {
	case len(other) > 0:
		return NooutOther, fail("noout is set beyond the target host at epoch %d: %s", m.Epoch, strings.Join(other, ", "))
	case targetFlagged && allowTargetHost:
		return NooutTargetHost, pass("noout is set only on target host %s at epoch %d", targetHost, m.Epoch)
	case targetFlagged:
		return NooutTargetHost, fail("noout is set on target host %s at epoch %d", targetHost, m.Epoch)
	}
	return NooutNone, pass("noout is not set at any scope at epoch %d", m.Epoch)
}

// PG state tokens. A PG counts as active only if it has "active" and every
// other token is in activeTokens; as clean only if it also has "clean" and
// every token is in cleanTokens. Unlisted tokens, including ones a later
// Ceph adds, count as neither.
var (
	activeTokens = []string{
		"active", "clean", "scrubbing", "deep", "snaptrim", "snaptrim_wait",
		"degraded", "undersized", "remapped", "recovering", "recovery_wait",
		"recovery_toofull", "backfilling", "backfill_wait", "backfill_toofull",
		"forced_recovery", "forced_backfill",
	}
	cleanTokens = []string{"active", "clean", "scrubbing", "deep", "snaptrim", "snaptrim_wait"}
)

// PGStateActive reports whether a PG state string is active by the rule above.
func PGStateActive(state string) bool { return stateWithin(state, activeTokens, "active") }

// PGStateClean reports whether a PG state string is active and clean.
func PGStateClean(state string) bool {
	return stateWithin(state, cleanTokens, "active") && stateWithin(state, cleanTokens, "clean")
}

func stateWithin(state string, allowed []string, required string) bool {
	tokens := strings.Split(state, "+")
	if !slices.Contains(tokens, required) {
		return false
	}
	for _, t := range tokens {
		if !slices.Contains(allowed, t) {
			return false
		}
	}
	return true
}

// EvaluatePGs checks every pool's PGs are all active (or, with wantClean,
// active and clean). Coverage must be exact: the pools in the PG map are the
// pools in the OSD map, and each pool's PG count equals its pg_num at the
// OSD map's epoch. Anything else is Unknown.
func EvaluatePGs(st *Status, wantClean bool, l Limits) Outcome {
	if err := l.fresh("osd map", st.OSDMap.Observation); err != nil {
		return unknown("%v", err)
	}
	if err := l.fresh("pg dump", st.PGs.Observation); err != nil {
		return unknown("%v", err)
	}
	if err := st.OSDMap.validate(); err != nil {
		return unknown("osd map: %v", err)
	}
	p := &st.PGs
	if err := p.validate(); err != nil {
		return unknown("pg dump: %v", err)
	}
	byPool, err := pgMapCoversOSDMap(st, l)
	if err != nil {
		return unknown("%v", err)
	}
	var bad []string
	var total int64
	for _, pool := range st.OSDMap.Pools {
		pp := byPool[pool.ID]
		total += pp.Total
		states := make([]string, 0, len(pp.States))
		for s := range pp.States {
			states = append(states, s)
		}
		sort.Strings(states)
		for _, s := range states {
			ok := PGStateActive(s)
			if wantClean {
				ok = PGStateClean(s)
			}
			if !ok {
				bad = append(bad, fmt.Sprintf("%s: %d %s", pool.Name, pp.States[s], s))
			}
		}
	}
	want := "active"
	if wantClean {
		want = "active+clean"
	}
	if len(bad) > 0 {
		if len(bad) > 8 {
			bad = append(bad[:8], fmt.Sprintf("and %d more", len(bad)-8))
		}
		return fail("PGs not %s: %s", want, strings.Join(bad, "; "))
	}
	return pass("all %d PGs in %d pools are %s (PG map v%d, mgr gid %d)", total, len(st.OSDMap.Pools), want, p.PGMapVersion, p.ServedBy.ActiveGID)
}

// pgMapCoversOSDMap checks that st.PGs has a fresh PG map stamp, every PG row
// matches st.OSDMap at its exact epoch, the PG map covers the exact pool set
// of st.OSDMap, and each pool's PG count equals its pg_num.
func pgMapCoversOSDMap(st *Status, l Limits) (map[int64]PoolPGs, error) {
	p := &st.PGs
	lag := l.MaxPGMapLag
	if lag == 0 {
		lag = 30 * time.Second
	}
	if p.ObservedAt.Sub(p.PGMapStamp) > lag || p.PGMapStamp.After(p.ObservedAt.Add(l.Skew)) {
		return nil, fmt.Errorf("the mgr's PG map was last updated at %s, not within %s of the pg dump at %s",
			p.PGMapStamp.UTC().Format(time.RFC3339), lag, p.ObservedAt.UTC().Format(time.RFC3339))
	}
	if err := pgRowsMatchOSDMap(st); err != nil {
		return nil, err
	}
	byPool := make(map[int64]PoolPGs, len(p.Pools))
	for _, pp := range p.Pools {
		byPool[pp.PoolID] = pp
	}
	if len(byPool) != len(st.OSDMap.Pools) {
		return nil, fmt.Errorf("the PG map has %d pools, the OSD map at epoch %d has %d", len(byPool), st.OSDMap.Epoch, len(st.OSDMap.Pools))
	}
	for _, pool := range st.OSDMap.Pools {
		pp, ok := byPool[pool.ID]
		if !ok {
			return nil, fmt.Errorf("pool %s (%d) has no PGs in the PG map", pool.Name, pool.ID)
		}
		var sum int64
		for _, n := range pp.States {
			sum += n
		}
		if sum != pp.Total || pp.Total != pool.PGNum {
			return nil, fmt.Errorf("pool %s (%d): the PG map has %d PGs, pg_num at OSD map epoch %d is %d", pool.Name, pool.ID, pp.Total, st.OSDMap.Epoch, pool.PGNum)
		}
	}
	return byPool, nil
}

// crushItemNone is CRUSH_ITEM_NONE, a missing shard in an erasure-coded
// acting set.
const crushItemNone = 2147483647

// pgRowsMatchOSDMap ties every PG row to the OSDMap read in the same cycle.
// Squid's mgr leaves pg_map.last_osdmap_epoch at 0 and refreshes the PG map
// stamp without refreshing every row, so a fresh stamp can carry rows from
// before an OSD went down or a placement change, with pool counts and every
// old acting OSD unchanged. A row is usable only if it was reported at
// exactly the OSDMap's epoch, so its acting set is that map's, and every
// OSD in it exists and is up in that map. Each acting-set group carries its
// oldest and newest row, so one row reported at another epoch makes the
// whole result Unknown. On Squid 19.2.3, idle primaries re-report at a new
// epoch within seconds of an OSDMap change, so this costs only a short
// Unknown after each change.
func pgRowsMatchOSDMap(st *Status) error {
	m := &st.OSDMap
	osds := make(map[int64]OSD, len(m.OSDs))
	for _, o := range m.OSDs {
		osds[o.ID] = o
	}
	for _, pool := range st.PGs.Pools {
		for _, g := range pool.Groups {
			if g.MinReportedEpoch != m.Epoch || g.MaxReportedEpoch != m.Epoch {
				return fmt.Errorf("pool %d: PG rows acting on %v were reported at epochs %d to %d, not at the OSD map's epoch %d",
					pool.PoolID, g.Acting, g.MinReportedEpoch, g.MaxReportedEpoch, m.Epoch)
			}
			for _, id := range g.Acting {
				if id == crushItemNone {
					continue
				}
				o, ok := osds[id]
				if !ok {
					return fmt.Errorf("pool %d: PG rows name osd.%d, which is not in the OSD map at epoch %d", pool.PoolID, id, m.Epoch)
				}
				if !o.Up {
					return fmt.Errorf("pool %d: %d PG rows act on osd.%d, which is down at OSD map epoch %d", pool.PoolID, g.Count, id, m.Epoch)
				}
			}
		}
	}
	return nil
}

// EvaluateQuorum passes when every monitor in the monmap is in quorum.
func EvaluateQuorum(st *Status, l Limits) Outcome {
	m := &st.Monitors
	if err := l.fresh("status", m.Observation); err != nil {
		return unknown("%v", err)
	}
	if err := m.validate(); err != nil {
		return unknown("status: %v", err)
	}
	if m.NumMons < 1 {
		return unknown("status reported no monitors")
	}
	if len(m.QuorumNames) != m.NumMons {
		return fail("%d of %d monitors in quorum (%s) at monmap epoch %d", len(m.QuorumNames), m.NumMons, strings.Join(m.QuorumNames, ", "), m.MonmapEpoch)
	}
	return pass("all %d monitors in quorum (%s) at monmap epoch %d", m.NumMons, strings.Join(m.QuorumNames, ", "), m.MonmapEpoch)
}

// ObserveBalancer returns the balancer's runtime state, or an error if it is
// missing or stale. It is an observation only: `active` false does not show
// that no balancer pass is executing or that none will start, so callers
// must not turn it into a quiescence pass.
func ObserveBalancer(st *Status, l Limits) (*Balancer, error) {
	if err := l.fresh("balancer status", st.Balancer.Observation); err != nil {
		return nil, err
	}
	if err := st.Balancer.validate(); err != nil {
		return nil, fmt.Errorf("balancer status: %w", err)
	}
	b := st.Balancer
	return &b, nil
}

// HostOSDs returns the sorted OSD IDs beneath CRUSH host bucket targetHost in
// m, or an error if targetHost is absent, is not a host bucket, references an
// unknown OSD, or has zero OSDs.
func HostOSDs(m *OSDMap, targetHost string) ([]int64, error) {
	if targetHost == "" {
		return nil, fmt.Errorf("no target CRUSH host")
	}
	byID := make(map[int64]Bucket, len(m.Buckets))
	var target *Bucket
	for i := range m.Buckets {
		b := &m.Buckets[i]
		byID[b.ID] = *b
		if b.Name == targetHost && b.Type == "host" {
			target = b
		}
	}
	if target == nil {
		return nil, fmt.Errorf("CRUSH host %q is not in the OSD tree at epoch %d", targetHost, m.Epoch)
	}
	knownOSDs := make(map[int64]bool, len(m.OSDs))
	for _, o := range m.OSDs {
		knownOSDs[o.ID] = true
	}
	var out []int64
	seen := map[int64]bool{}
	var collect func(id int64) error
	collect = func(id int64) error {
		if seen[id] {
			return nil
		}
		seen[id] = true
		b, ok := byID[id]
		if !ok {
			return fmt.Errorf("CRUSH bucket %d under host %q is missing at epoch %d", id, targetHost, m.Epoch)
		}
		for _, c := range b.Children {
			if c >= 0 {
				if !knownOSDs[c] {
					return fmt.Errorf("CRUSH host %q lists osd.%d, which is not in the OSD map at epoch %d", targetHost, c, m.Epoch)
				}
				if !slices.Contains(out, c) {
					out = append(out, c)
				}
			} else {
				if err := collect(c); err != nil {
					return err
				}
			}
		}
		return nil
	}
	if err := collect(target.ID); err != nil {
		return nil, err
	}
	slices.Sort(out)
	if len(out) == 0 {
		return nil, fmt.Errorf("CRUSH host %q has zero OSDs in the OSD tree at epoch %d", targetHost, m.Epoch)
	}
	return out, nil
}

// EvaluatePools verifies live pool redundancy invariants from `osd dump`
// (size == poolSize, 2 <= min_size < size when size >= 3, or 1 <= min_size < size
// when size == 2, for every pool including internal pools such as .mgr and
// default.rgw.*) and Ceph's `osd ok-to-stop` answer for all OSDs on targetHost.
//
// Before returning Pass, it ties ok-to-stop to the validated `pg dump` from the
// same active-mgr and OSDMap-epoch bracket: exact pool coverage (`Total == pg_num`
// for every pool in `osd dump`), every PG row reported at `osd dump`'s epoch,
// every PG clean, and `NumOKPGs + NumNotOKPGs` equal to the number of PGs whose
// acting set intersects targetHost's OSDs.
//
// It fails closed (Unknown) on any missing, stale, or invalid component,
// empty expectedPools, unknown host, zero OSDs on the host, OSD-set mismatch,
// non-clean PGs, PG coverage/count mismatch, or stale PG rows when ok-to-stop
// reports ok.
func EvaluatePools(st *Status, targetHost string, expectedPools []string, poolSize int64, l Limits) Outcome {
	if st == nil {
		return unknown("no Ceph status")
	}
	if targetHost == "" {
		return unknown("no target CRUSH host")
	}
	if len(expectedPools) == 0 {
		return unknown("no expected pools configured")
	}
	if poolSize < 2 {
		return unknown("invalid expected pool size %d", poolSize)
	}
	if err := l.fresh("osd map", st.OSDMap.Observation); err != nil {
		return unknown("%v", err)
	}
	if err := st.OSDMap.validate(); err != nil {
		return unknown("osd map: %v", err)
	}
	if err := l.fresh("ok-to-stop", st.OKToStop.Observation); err != nil {
		return unknown("%v", err)
	}
	if err := st.OKToStop.validate(); err != nil {
		return unknown("ok-to-stop: %v", err)
	}

	liveNames := make(map[string]bool, len(st.OSDMap.Pools))
	for _, p := range st.OSDMap.Pools {
		liveNames[p.Name] = true
	}
	var missing, extra []string
	for _, want := range expectedPools {
		if !liveNames[want] {
			missing = append(missing, want)
		}
	}
	for name := range liveNames {
		if !slices.Contains(expectedPools, name) {
			extra = append(extra, name)
		}
	}
	sort.Strings(missing)
	sort.Strings(extra)
	if len(missing) > 0 || len(extra) > 0 {
		return unknown("OSD map at epoch %d does not cover exactly the expected pools: missing %v, unexpected %v", st.OSDMap.Epoch, missing, extra)
	}

	var bad []string
	for _, p := range st.OSDMap.Pools {
		if p.Size != poolSize {
			bad = append(bad, fmt.Sprintf("live pool %s size=%d, want %d", p.Name, p.Size, poolSize))
		}
		if p.MinSize < 1 || p.MinSize >= p.Size || (p.Size >= 3 && p.MinSize < 2) {
			bad = append(bad, fmt.Sprintf("live pool %s min_size=%d invalid for size=%d", p.Name, p.MinSize, p.Size))
		}
	}

	hostOSDs, err := HostOSDs(&st.OSDMap, targetHost)
	if err != nil {
		return unknown("%v", err)
	}
	var hostEntry *HostOKToStop
	for i := range st.OKToStop.Hosts {
		if st.OKToStop.Hosts[i].Host == targetHost {
			hostEntry = &st.OKToStop.Hosts[i]
			break
		}
	}
	if hostEntry == nil {
		return unknown("ok-to-stop has no entry for host %q", targetHost)
	}
	if err := l.fresh("ok-to-stop for host "+targetHost, hostEntry.Observation); err != nil {
		return unknown("%v", err)
	}
	if !slices.Equal(hostEntry.OSDs, hostOSDs) {
		return unknown("ok-to-stop for host %s checked OSDs %v, but OSD tree at epoch %d has %v", targetHost, hostEntry.OSDs, st.OSDMap.Epoch, hostOSDs)
	}

	if !hostEntry.OKToStop {
		detail := fmt.Sprintf("ceph osd ok-to-stop refused host %s (osds %v): %d PG(s) not ok", targetHost, hostOSDs, hostEntry.NumNotOKPGs)
		if len(hostEntry.AffectedPGs) > 0 {
			pgs := strings.Join(hostEntry.AffectedPGs, ", ")
			if hostEntry.AffectedPGsTruncated {
				pgs += ", ..."
			}
			detail += fmt.Sprintf(" (%s)", pgs)
		}
		bad = append(bad, detail)
	}
	if len(bad) > 0 {
		if len(bad) > 8 {
			bad = append(bad[:8], fmt.Sprintf("and %d more", len(bad)-8))
		}
		return fail("%s", strings.Join(bad, "; "))
	}

	// Tie ok-to-stop's answer to the `pg dump` taken in the same active-mgr
	// and OSDMap-epoch bracket: verify `pg dump` is fresh, covers every pool
	// in `osd dump` with Total == pg_num and exact epoch, has only clean PGs
	// (so Ceph's avail_no_missing matches acting), and has the same number of
	// PGs acting on targetHost's OSDs as ok-to-stop checked.
	if err := l.fresh("pg dump", st.PGs.Observation); err != nil {
		return unknown("%v", err)
	}
	if err := st.PGs.validate(); err != nil {
		return unknown("pg dump: %v", err)
	}
	if st.PGs.ServedBy == nil || *st.PGs.ServedBy != *st.OKToStop.ServedBy {
		return unknown("pg dump and ok-to-stop were not served by the same active mgr")
	}
	byPool, err := pgMapCoversOSDMap(st, l)
	if err != nil {
		return unknown("%v", err)
	}
	hostOSDSet := make(map[int64]bool, len(hostOSDs))
	for _, id := range hostOSDs {
		hostOSDSet[id] = true
	}
	var actingPGs int64
	for _, pool := range st.OSDMap.Pools {
		pp := byPool[pool.ID]
		states := make([]string, 0, len(pp.States))
		for s := range pp.States {
			states = append(states, s)
		}
		sort.Strings(states)
		for _, s := range states {
			if !PGStateClean(s) {
				return unknown("pool %s (%d) has non-clean PGs (%s); cannot cross-check ok-to-stop PG count against acting sets", pool.Name, pool.ID, s)
			}
		}
		for _, g := range pp.Groups {
			if slices.ContainsFunc(g.Acting, func(id int64) bool { return hostOSDSet[id] }) {
				actingPGs += g.Count
			}
		}
	}
	if checked := hostEntry.NumOKPGs + hostEntry.NumNotOKPGs; checked != actingPGs {
		return unknown("ok-to-stop for host %s checked %d PGs, but PG map at epoch %d has %d PGs acting on %v",
			targetHost, checked, st.OSDMap.Epoch, actingPGs, hostOSDs)
	}
	return pass("all %d live pools match size %d with valid min_size and osd ok-to-stop passed for host %s (osds %v, %d PGs checked, epoch %d)",
		len(st.OSDMap.Pools), poolSize, targetHost, hostOSDs, hostEntry.NumOKPGs, st.OSDMap.Epoch)
}
