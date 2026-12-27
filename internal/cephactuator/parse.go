package cephactuator

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/axolotlcloud/jita/pkg/cephstatus"
)

// The observer's fixed command list, in order. Anything else in an envelope
// fails the whole cycle.
var commandOrder = []string{
	"status",
	"health",
	"osd-dump",
	"osd-tree",
	"mgr-dump-before",
	"pg-dump",
	"balancer-status",
	"osd-dump-after",
	"mgr-dump-after",
}

// envelope is what observe.py writes on stdout.
type envelope struct {
	Version       int               `json:"version"`
	Started       float64           `json:"started"`
	Connected     float64           `json:"connected"`
	Finished      float64           `json:"finished"`
	SessionFSID   string            `json:"sessionFSID"`
	EndFSID       string            `json:"endFSID"`
	Results       []rawResult       `json:"results"`
	OKToStop      []rawHostOKToStop `json:"okToStop"`
	OKToStopError string            `json:"okToStopError,omitempty"`
}

type rawHostOKToStop struct {
	rawResult
	Host string  `json:"host"`
	OSDs []int64 `json:"osds"`
}

type rawResult struct {
	Name     string   `json:"name"`
	Started  *float64 `json:"started"`
	Finished *float64 `json:"finished"`
	Ret      *int     `json:"ret"`
	Outs     string   `json:"outs"`
	Out      *string  `json:"out"`
	Error    string   `json:"error"`
}

var (
	uuidRE   = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)
	tokenRE  = regexp.MustCompile(`^[a-z0-9_]{1,64}$`)
	stateRE  = regexp.MustCompile(`^[a-z_]+(\+[a-z_]+)*$`)
	pgidRE   = regexp.MustCompile(`^([0-9]{1,10})\.[0-9a-f]{1,8}$`)
	codeRE   = regexp.MustCompile(`^[A-Z0-9_]{1,128}$`)
	healthRE = regexp.MustCompile(`^HEALTH_(OK|WARN|ERR)$`)
)

const zeroUUID = "00000000-0000-0000-0000-000000000000"

// pgMapStampLayout is how Squid's mgr formats pg_map.stamp.
const pgMapStampLayout = "2006-01-02T15:04:05.000000-0700"

// clockSlack is how far a command's own timestamps may fall outside the
// observer process's lifetime before the result is rejected.
const clockSlack = 2 * time.Second

// buildStatus turns one observer run into a status. procStart and procEnd
// bracket the observer process; wantFSID is the configured cluster fsid.
// It never returns partial data for a component: a component either parsed
// and validated completely, or carries an error and nothing else.
func buildStatus(env *envelope, procStart, procEnd time.Time, wantFSID string) cephstatus.Status {
	st := cephstatus.Status{Cycle: cephstatus.Cycle{StartedAt: procStart, FinishedAt: procEnd}}
	results, okResults, err := checkEnvelope(env, procStart, procEnd)
	if err != nil {
		return failAll(st, err)
	}
	fsid, err := checkSessionFSID(env, wantFSID)
	if err != nil {
		return failAll(st, err)
	}

	status, statusErr := decodeResult[rawStatus](results["status"])
	if statusErr == nil && status.FSID != fsid {
		return failAll(st, fmt.Errorf("status reported fsid %q, not the session's %q", status.FSID, fsid))
	}
	dump, dumpErr := decodeResult[rawOSDDump](results["osd-dump"])
	if dumpErr == nil && dump.FSID != fsid {
		return failAll(st, fmt.Errorf("osd dump reported fsid %q, not the session's %q", dump.FSID, fsid))
	}
	osdAfter, osdAfterErr := decodeResult[rawOSDDumpAfter](results["osd-dump-after"])
	if osdAfterErr == nil && osdAfter.FSID != fsid {
		return failAll(st, fmt.Errorf("osd dump after reported fsid %q, not the session's %q", osdAfter.FSID, fsid))
	}
	st.FSID = fsid

	st.Monitors = buildMonitors(results["status"], status, statusErr)
	st.Health = buildHealth(results["health"])
	st.OSDMap = buildOSDMap(results["osd-dump"], dump, dumpErr, results["osd-tree"])
	st.MgrMap, st.PGs, st.Balancer, st.OKToStop = buildMgrServed(
		results["mgr-dump-before"], results["pg-dump"], results["balancer-status"], results["mgr-dump-after"],
		okResults, env.OKToStopError, &st.OSDMap, osdAfter, osdAfterErr,
	)
	// What the provider will check, checked before serving.
	if err := st.Validate(); err != nil {
		return failAll(st, fmt.Errorf("built status is incomplete: %w", err))
	}
	return st
}

// failAll marks every component unusable because of a cycle-level error.
func failAll(st cephstatus.Status, err error) cephstatus.Status {
	msg := clean(err.Error())
	st.FSID = ""
	st.Cycle.Error = msg
	o := cephstatus.Observation{Error: "observation cycle failed: " + msg}
	st.Health = cephstatus.Health{Observation: o}
	st.Monitors = cephstatus.Monitors{Observation: o}
	st.OSDMap = cephstatus.OSDMap{Observation: o}
	st.MgrMap = cephstatus.MgrMap{Observation: o}
	st.PGs = cephstatus.PGs{Observation: o}
	st.Balancer = cephstatus.Balancer{Observation: o}
	st.OKToStop = cephstatus.OKToStop{Observation: o}
	return st
}

type result struct {
	raw        rawResult
	started    time.Time
	observedAt time.Time
}

type hostOKResult struct {
	result
	host string
	osds []int64
}

func (r result) observation() cephstatus.Observation {
	return cephstatus.Observation{StartedAt: r.started, ObservedAt: r.observedAt}
}

func failed(r result, err error) cephstatus.Observation {
	o := r.observation()
	o.Error = clean(err.Error())
	return o
}

func checkEnvelope(env *envelope, procStart, procEnd time.Time) (map[string]result, []hostOKResult, error) {
	if env == nil {
		return nil, nil, errors.New("no observer output")
	}
	if env.Version != 1 {
		return nil, nil, fmt.Errorf("observer output version %d, want 1", env.Version)
	}
	if len(env.Results) != len(commandOrder) {
		return nil, nil, fmt.Errorf("observer returned %d results, want %d", len(env.Results), len(commandOrder))
	}
	if len(env.OKToStop) > cephstatus.MaxHosts {
		return nil, nil, fmt.Errorf("observer returned %d ok-to-stop results, more than %d", len(env.OKToStop), cephstatus.MaxHosts)
	}
	lo, hi := procStart.Add(-clockSlack), procEnd.Add(clockSlack)
	out := make(map[string]result, len(commandOrder))
	var prev time.Time
	for i, r := range env.Results {
		if r.Name != commandOrder[i] {
			return nil, nil, fmt.Errorf("observer result %d is %q, want %q", i, r.Name, commandOrder[i])
		}
		res := result{raw: r}
		if r.Started != nil && r.Finished != nil {
			s, err := unixTime(*r.Started)
			if err != nil {
				return nil, nil, fmt.Errorf("%s: start time: %w", r.Name, err)
			}
			f, err := unixTime(*r.Finished)
			if err != nil {
				return nil, nil, fmt.Errorf("%s: finish time: %w", r.Name, err)
			}
			if s.Before(lo) || f.After(hi) || f.Before(s) || s.Before(prev.Add(-clockSlack)) {
				return nil, nil, fmt.Errorf("%s: implausible command times %s to %s", r.Name, s.Format(time.RFC3339Nano), f.Format(time.RFC3339Nano))
			}
			res.started, res.observedAt = s, f
			prev = f
		} else if r.Error == "" {
			return nil, nil, fmt.Errorf("%s: no command times", r.Name)
		}
		out[r.Name] = res
	}
	mgrBefore := out["mgr-dump-before"]
	osdAfter := out["osd-dump-after"]
	mgrAfter := out["mgr-dump-after"]
	okOut := make([]hostOKResult, 0, len(env.OKToStop))
	var prevHost time.Time
	for i, h := range env.OKToStop {
		if h.Name != "osd-ok-to-stop" {
			return nil, nil, fmt.Errorf("ok-to-stop result %d is %q, want %q", i, h.Name, "osd-ok-to-stop")
		}
		res := hostOKResult{result: result{raw: h.rawResult}, host: h.Host, osds: h.OSDs}
		if h.Started != nil && h.Finished != nil {
			s, err := unixTime(*h.Started)
			if err != nil {
				return nil, nil, fmt.Errorf("osd-ok-to-stop[%d]: start time: %w", i, err)
			}
			f, err := unixTime(*h.Finished)
			if err != nil {
				return nil, nil, fmt.Errorf("osd-ok-to-stop[%d]: finish time: %w", i, err)
			}
			if s.Before(lo) || f.After(hi) || f.Before(s) || s.Before(prevHost.Add(-clockSlack)) {
				return nil, nil, fmt.Errorf("osd-ok-to-stop[%d]: implausible command times %s to %s", i, s.Format(time.RFC3339Nano), f.Format(time.RFC3339Nano))
			}
			if !mgrBefore.observedAt.IsZero() && s.Before(mgrBefore.observedAt.Add(-clockSlack)) {
				return nil, nil, fmt.Errorf("osd-ok-to-stop[%d]: ran before mgr-dump-before", i)
			}
			if !osdAfter.started.IsZero() && f.After(osdAfter.started.Add(clockSlack)) {
				return nil, nil, fmt.Errorf("osd-ok-to-stop[%d]: ran after osd-dump-after", i)
			}
			if !mgrAfter.started.IsZero() && f.After(mgrAfter.started.Add(clockSlack)) {
				return nil, nil, fmt.Errorf("osd-ok-to-stop[%d]: ran after mgr-dump-after", i)
			}
			res.started, res.observedAt = s, f
			prevHost = f
		} else if h.Error == "" {
			return nil, nil, fmt.Errorf("osd-ok-to-stop[%d]: no command times", i)
		}
		okOut = append(okOut, res)
	}
	return out, okOut, nil
}

func unixTime(f float64) (time.Time, error) {
	if math.IsNaN(f) || math.IsInf(f, 0) || f <= 0 || f > 1e11 {
		return time.Time{}, fmt.Errorf("invalid timestamp %v", f)
	}
	sec, frac := math.Modf(f)
	return time.Unix(int64(sec), int64(frac*1e9)).UTC().Truncate(time.Microsecond), nil
}

func checkSessionFSID(env *envelope, want string) (string, error) {
	for _, f := range []struct{ name, v string }{{"session", env.SessionFSID}, {"end of session", env.EndFSID}} {
		if !uuidRE.MatchString(f.v) {
			return "", fmt.Errorf("%s fsid %q is not a lowercase UUID", f.name, clip(f.v, 64))
		}
		if f.v == zeroUUID {
			return "", fmt.Errorf("%s fsid is zero: no monmap was received", f.name)
		}
		if f.v != want {
			return "", fmt.Errorf("%s fsid %s is not the configured %s", f.name, f.v, want)
		}
	}
	return want, nil
}

// decodeResult checks a command succeeded and strictly decodes its output:
// one JSON document and nothing after it.
func decodeResult[T any](r result) (*T, error) {
	if r.raw.Error != "" {
		return nil, fmt.Errorf("%s failed: %s", r.raw.Name, r.raw.Error)
	}
	if r.raw.Ret == nil {
		return nil, fmt.Errorf("%s: no return code", r.raw.Name)
	}
	if *r.raw.Ret != 0 {
		return nil, fmt.Errorf("%s returned %d: %s", r.raw.Name, *r.raw.Ret, clip(r.raw.Outs, 200))
	}
	if r.raw.Out == nil {
		return nil, fmt.Errorf("%s: no output", r.raw.Name)
	}
	dec := json.NewDecoder(strings.NewReader(*r.raw.Out))
	var v T
	if err := dec.Decode(&v); err != nil {
		return nil, fmt.Errorf("%s: decode: %w", r.raw.Name, err)
	}
	var extra json.RawMessage
	if err := dec.Decode(&extra); !errors.Is(err, io.EOF) {
		return nil, fmt.Errorf("%s: trailing data after the JSON document", r.raw.Name)
	}
	return &v, nil
}

// --- status ---

type rawStatus struct {
	FSID          string   `json:"fsid"`
	ElectionEpoch *uint64  `json:"election_epoch"`
	Quorum        []int64  `json:"quorum"`
	QuorumNames   []string `json:"quorum_names"`
	QuorumAge     *int64   `json:"quorum_age"`
	Monmap        *struct {
		Epoch   *uint64 `json:"epoch"`
		NumMons *int    `json:"num_mons"`
	} `json:"monmap"`
	OSDMap *struct {
		Epoch *uint64 `json:"epoch"`
	} `json:"osdmap"`
}

func buildMonitors(r result, s *rawStatus, err error) cephstatus.Monitors {
	if err != nil {
		return cephstatus.Monitors{Observation: failed(r, err)}
	}
	switch {
	case s.ElectionEpoch == nil, s.QuorumAge == nil, s.Monmap == nil, s.Monmap.Epoch == nil, s.Monmap.NumMons == nil,
		s.OSDMap == nil, s.OSDMap.Epoch == nil, s.QuorumNames == nil:
		return cephstatus.Monitors{Observation: failed(r, errors.New("status: missing monitor or osdmap fields"))}
	}
	n := *s.Monmap.NumMons
	if n < 1 || n > cephstatus.MaxMons || len(s.QuorumNames) > n || len(s.QuorumNames) != len(s.Quorum) {
		return cephstatus.Monitors{Observation: failed(r, fmt.Errorf("status: inconsistent monitor counts (%d mons, %d quorum names, %d ranks)", n, len(s.QuorumNames), len(s.Quorum)))}
	}
	names := make([]string, 0, len(s.QuorumNames))
	for _, q := range s.QuorumNames {
		if err := checkName(q); err != nil {
			return cephstatus.Monitors{Observation: failed(r, fmt.Errorf("status: quorum name: %w", err))}
		}
		if slices.Contains(names, q) {
			return cephstatus.Monitors{Observation: failed(r, fmt.Errorf("status: quorum name %q repeated", q))}
		}
		names = append(names, q)
	}
	sort.Strings(names)
	return cephstatus.Monitors{
		Observation:   r.observation(),
		MonmapEpoch:   *s.Monmap.Epoch,
		ElectionEpoch: *s.ElectionEpoch,
		NumMons:       n,
		QuorumNames:   names,
		QuorumAge:     *s.QuorumAge,
		OSDMapEpoch:   *s.OSDMap.Epoch,
	}
}

// --- health detail ---

type rawHealth struct {
	Status *string `json:"status"`
	Checks *map[string]struct {
		Severity string `json:"severity"`
		Summary  struct {
			Message string `json:"message"`
			Count   int64  `json:"count"`
		} `json:"summary"`
		Detail []struct {
			Message string `json:"message"`
		} `json:"detail"`
		Muted bool `json:"muted"`
	} `json:"checks"`
}

func buildHealth(r result) cephstatus.Health {
	h, err := decodeResult[rawHealth](r)
	if err != nil {
		return cephstatus.Health{Observation: failed(r, err)}
	}
	if h.Status == nil || !healthRE.MatchString(*h.Status) || h.Checks == nil {
		return cephstatus.Health{Observation: failed(r, errors.New("health: missing or unknown status or checks"))}
	}
	if len(*h.Checks) > cephstatus.MaxHealthChecks {
		return cephstatus.Health{Observation: failed(r, fmt.Errorf("health: %d checks, more than %d", len(*h.Checks), cephstatus.MaxHealthChecks))}
	}
	out := cephstatus.Health{Observation: r.observation(), Status: *h.Status, Checks: []cephstatus.HealthCheck{}}
	for code, c := range *h.Checks {
		if !codeRE.MatchString(code) || !healthRE.MatchString(c.Severity) {
			return cephstatus.Health{Observation: failed(r, fmt.Errorf("health: malformed check %q", clip(code, 64)))}
		}
		hc := cephstatus.HealthCheck{Code: code, Severity: c.Severity, Summary: clean(c.Summary.Message), Count: c.Summary.Count, Muted: c.Muted}
		for i, d := range c.Detail {
			if i == cephstatus.MaxHealthDetail {
				hc.DetailTruncated = true
				break
			}
			hc.Detail = append(hc.Detail, clean(d.Message))
		}
		out.Checks = append(out.Checks, hc)
	}
	sort.Slice(out.Checks, func(i, j int) bool { return out.Checks[i].Code < out.Checks[j].Code })
	return out
}

// --- osd dump and osd tree ---

type rawOSDDump struct {
	Epoch            *uint64              `json:"epoch"`
	FSID             string               `json:"fsid"`
	FlagsSet         *[]string            `json:"flags_set"`
	CrushNodeFlags   *map[string][]string `json:"crush_node_flags"`
	DeviceClassFlags *map[string][]string `json:"device_class_flags"`
	OSDs             *[]struct {
		OSD    *int64   `json:"osd"`
		Up     *int     `json:"up"`
		In     *int     `json:"in"`
		State  []string `json:"state"`
		UpFrom *uint64  `json:"up_from"`
		DownAt *uint64  `json:"down_at"`
	} `json:"osds"`
	Pools *[]struct {
		Pool     *int64 `json:"pool"`
		PoolName string `json:"pool_name"`
		PGNum    *int64 `json:"pg_num"`
		Size     *int64 `json:"size"`
		MinSize  *int64 `json:"min_size"`
	} `json:"pools"`
}

type rawTreeNode struct {
	ID          *int64  `json:"id"`
	Name        string  `json:"name"`
	Type        string  `json:"type"`
	Children    []int64 `json:"children"`
	DeviceClass string  `json:"device_class"`
}

type rawTree struct {
	Nodes *[]rawTreeNode `json:"nodes"`
	Stray *[]rawTreeNode `json:"stray"`
}

func buildOSDMap(dr result, d *rawOSDDump, dumpErr error, tr result) cephstatus.OSDMap {
	if dumpErr != nil {
		return cephstatus.OSDMap{Observation: failed(dr, dumpErr)}
	}
	out, err := osdMapFrom(d)
	if err != nil {
		return cephstatus.OSDMap{Observation: failed(dr, fmt.Errorf("osd dump: %w", err))}
	}
	t, err := decodeResult[rawTree](tr)
	if err != nil {
		return cephstatus.OSDMap{Observation: failed(dr, err)}
	}
	if err := addTree(&out, t); err != nil {
		return cephstatus.OSDMap{Observation: failed(dr, fmt.Errorf("osd tree at epoch %d: %w", out.Epoch, err))}
	}
	// The tree was read at the dump's epoch, so the dump's time is when the
	// whole map was known current.
	out.Observation = dr.observation()
	return out
}

func osdMapFrom(d *rawOSDDump) (cephstatus.OSDMap, error) {
	var out cephstatus.OSDMap
	if d.Epoch == nil || *d.Epoch == 0 || d.FlagsSet == nil || d.CrushNodeFlags == nil || d.DeviceClassFlags == nil || d.OSDs == nil || d.Pools == nil {
		return out, errors.New("missing epoch, flags, osds, or pools")
	}
	out.Epoch = *d.Epoch
	out.OSDs = []cephstatus.OSD{}
	out.Pools = []cephstatus.Pool{}
	flags, err := checkFlags(*d.FlagsSet)
	if err != nil {
		return out, fmt.Errorf("flags: %w", err)
	}
	out.Flags = flags
	if out.CrushNodeFlags, err = checkFlagMap(*d.CrushNodeFlags, cephstatus.MaxBuckets); err != nil {
		return out, fmt.Errorf("crush_node_flags: %w", err)
	}
	if out.DeviceClassFlags, err = checkFlagMap(*d.DeviceClassFlags, 256); err != nil {
		return out, fmt.Errorf("device_class_flags: %w", err)
	}
	if len(*d.OSDs) > cephstatus.MaxOSDs {
		return out, fmt.Errorf("%d OSDs, more than %d", len(*d.OSDs), cephstatus.MaxOSDs)
	}
	seen := map[int64]bool{}
	for _, o := range *d.OSDs {
		if o.OSD == nil || *o.OSD < 0 || o.Up == nil || o.In == nil || o.State == nil || o.UpFrom == nil || o.DownAt == nil {
			return out, errors.New("malformed OSD entry")
		}
		if seen[*o.OSD] {
			return out, fmt.Errorf("osd.%d listed twice", *o.OSD)
		}
		seen[*o.OSD] = true
		if (*o.Up != 0 && *o.Up != 1) || (*o.In != 0 && *o.In != 1) {
			return out, fmt.Errorf("osd.%d: up/in not 0 or 1", *o.OSD)
		}
		state, err := checkFlags(o.State)
		if err != nil {
			return out, fmt.Errorf("osd.%d state: %w", *o.OSD, err)
		}
		if slices.Contains(state, "up") != (*o.Up == 1) {
			return out, fmt.Errorf("osd.%d: up=%d disagrees with its state %v", *o.OSD, *o.Up, state)
		}
		if *o.UpFrom > out.Epoch || *o.DownAt > out.Epoch || (*o.Up == 1 && *o.UpFrom == 0) {
			return out, fmt.Errorf("osd.%d: up_from %d or down_at %d inconsistent with epoch %d", *o.OSD, *o.UpFrom, *o.DownAt, out.Epoch)
		}
		out.OSDs = append(out.OSDs, cephstatus.OSD{ID: *o.OSD, Up: *o.Up == 1, In: *o.In == 1, State: state, UpFrom: *o.UpFrom, DownAt: *o.DownAt})
	}
	sort.Slice(out.OSDs, func(i, j int) bool { return out.OSDs[i].ID < out.OSDs[j].ID })
	if len(*d.Pools) > cephstatus.MaxPools {
		return out, fmt.Errorf("%d pools, more than %d", len(*d.Pools), cephstatus.MaxPools)
	}
	poolSeen := map[int64]bool{}
	for _, p := range *d.Pools {
		if p.Pool == nil || *p.Pool < 0 || p.PGNum == nil || *p.PGNum < 1 || p.Size == nil || p.MinSize == nil {
			return out, errors.New("malformed pool entry")
		}
		if poolSeen[*p.Pool] {
			return out, fmt.Errorf("pool %d listed twice", *p.Pool)
		}
		poolSeen[*p.Pool] = true
		if !utf8.ValidString(p.PoolName) || p.PoolName == "" || len(p.PoolName) > cephstatus.MaxStringBytes || strings.IndexFunc(p.PoolName, unicode.IsControl) >= 0 {
			return out, fmt.Errorf("pool %d: malformed name", *p.Pool)
		}
		out.Pools = append(out.Pools, cephstatus.Pool{ID: *p.Pool, Name: p.PoolName, PGNum: *p.PGNum, Size: *p.Size, MinSize: *p.MinSize})
	}
	sort.Slice(out.Pools, func(i, j int) bool { return out.Pools[i].ID < out.Pools[j].ID })
	return out, nil
}

func addTree(out *cephstatus.OSDMap, t *rawTree) error {
	if t.Nodes == nil || t.Stray == nil {
		return errors.New("missing nodes or stray")
	}
	if len(*t.Nodes) > cephstatus.MaxOSDs+cephstatus.MaxBuckets {
		return errors.New("too many nodes")
	}
	out.Buckets = []cephstatus.Bucket{}
	osdIndex := map[int64]int{}
	for i, o := range out.OSDs {
		osdIndex[o.ID] = i
	}
	ids := map[int64]bool{}
	names := map[string]bool{}
	for _, n := range *t.Nodes {
		if n.ID == nil {
			return errors.New("node without an id")
		}
		if ids[*n.ID] {
			return fmt.Errorf("node %d listed twice", *n.ID)
		}
		ids[*n.ID] = true
		if err := checkName(n.Name); err != nil {
			return fmt.Errorf("node %d: %w", *n.ID, err)
		}
		if names[n.Name] {
			return fmt.Errorf("node name %q listed twice", n.Name)
		}
		names[n.Name] = true
		if *n.ID >= 0 {
			i, ok := osdIndex[*n.ID]
			if !ok {
				return fmt.Errorf("osd.%d is in the tree but not in the dump", *n.ID)
			}
			if n.Type != "osd" || n.Name != "osd."+strconv.FormatInt(*n.ID, 10) || len(n.Children) != 0 {
				return fmt.Errorf("osd.%d: malformed tree node", *n.ID)
			}
			if n.DeviceClass != "" {
				if err := checkName(n.DeviceClass); err != nil {
					return fmt.Errorf("osd.%d device class: %w", *n.ID, err)
				}
			}
			out.OSDs[i].InTree = true
			out.OSDs[i].DeviceClass = n.DeviceClass
			continue
		}
		if !tokenRE.MatchString(n.Type) {
			return fmt.Errorf("bucket %d: malformed type", *n.ID)
		}
		if len(n.Children) > cephstatus.MaxOSDs+cephstatus.MaxBuckets {
			return fmt.Errorf("bucket %d: too many children", *n.ID)
		}
		children := append([]int64{}, n.Children...)
		slices.Sort(children)
		out.Buckets = append(out.Buckets, cephstatus.Bucket{ID: *n.ID, Name: n.Name, Type: n.Type, Children: children})
	}
	if len(out.Buckets) > cephstatus.MaxBuckets {
		return fmt.Errorf("%d buckets, more than %d", len(out.Buckets), cephstatus.MaxBuckets)
	}
	parents := map[int64]int{}
	for _, b := range out.Buckets {
		for _, c := range b.Children {
			if !ids[c] {
				return fmt.Errorf("bucket %s lists unknown child %d", b.Name, c)
			}
			parents[c]++
		}
	}
	for _, o := range out.OSDs {
		if o.InTree && parents[o.ID] == 0 {
			return fmt.Errorf("osd.%d is in the tree under no bucket", o.ID)
		}
	}
	for _, s := range *t.Stray {
		if s.ID == nil || *s.ID < 0 {
			return errors.New("malformed stray entry")
		}
		if _, ok := osdIndex[*s.ID]; !ok {
			return fmt.Errorf("stray osd.%d is not in the dump", *s.ID)
		}
		if ids[*s.ID] {
			return fmt.Errorf("osd.%d is both in the tree and stray", *s.ID)
		}
	}
	sort.Slice(out.Buckets, func(i, j int) bool { return out.Buckets[i].ID > out.Buckets[j].ID })
	return nil
}

func checkFlags(in []string) ([]string, error) {
	if len(in) > 64 {
		return nil, errors.New("too many flags")
	}
	out := make([]string, 0, len(in))
	for _, f := range in {
		if !tokenRE.MatchString(f) {
			return nil, fmt.Errorf("malformed flag %q", clip(f, 64))
		}
		if !slices.Contains(out, f) {
			out = append(out, f)
		}
	}
	sort.Strings(out)
	return out, nil
}

func checkFlagMap(in map[string][]string, maxKeys int) (map[string][]string, error) {
	if len(in) > maxKeys {
		return nil, fmt.Errorf("%d entries, more than %d", len(in), maxKeys)
	}
	out := make(map[string][]string, len(in))
	for k, v := range in {
		if err := checkName(k); err != nil {
			return nil, err
		}
		flags, err := checkFlags(v)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", k, err)
		}
		out[k] = flags
	}
	return out, nil
}

// checkName accepts a CRUSH, monitor, mgr, or device class name: printable,
// no spaces, bounded.
func checkName(s string) error {
	if s == "" || len(s) > 256 || !utf8.ValidString(s) {
		return fmt.Errorf("malformed name %q", clip(s, 64))
	}
	for _, r := range s {
		if !unicode.IsPrint(r) || unicode.IsSpace(r) {
			return fmt.Errorf("malformed name %q", clip(s, 64))
		}
	}
	return nil
}

// --- mgr dump, pg dump, balancer status ---

type rawMgrDump struct {
	Epoch      *uint64 `json:"epoch"`
	ActiveGID  *uint64 `json:"active_gid"`
	ActiveName *string `json:"active_name"`
	Available  *bool   `json:"available"`
	Standbys   *[]struct {
		GID  *uint64 `json:"gid"`
		Name string  `json:"name"`
	} `json:"standbys"`
}

func parseMgrMap(r result) (cephstatus.MgrMap, error) {
	m, err := decodeResult[rawMgrDump](r)
	if err != nil {
		return cephstatus.MgrMap{}, err
	}
	if m.Epoch == nil || m.ActiveGID == nil || m.ActiveName == nil || m.Available == nil || m.Standbys == nil {
		return cephstatus.MgrMap{}, errors.New("mgr dump: missing fields")
	}
	out := cephstatus.MgrMap{Observation: r.observation(), Epoch: *m.Epoch, Available: *m.Available, ActiveGID: *m.ActiveGID, Standbys: []cephstatus.MgrDaemon{}}
	if *m.ActiveName != "" || *m.ActiveGID != 0 {
		if err := checkName(*m.ActiveName); err != nil {
			return cephstatus.MgrMap{}, fmt.Errorf("mgr dump: active name: %w", err)
		}
		out.ActiveName = *m.ActiveName
	}
	if len(*m.Standbys) > cephstatus.MaxMgrStandbys {
		return cephstatus.MgrMap{}, errors.New("mgr dump: too many standbys")
	}
	for _, s := range *m.Standbys {
		if s.GID == nil || checkName(s.Name) != nil {
			return cephstatus.MgrMap{}, errors.New("mgr dump: malformed standby")
		}
		out.Standbys = append(out.Standbys, cephstatus.MgrDaemon{Name: s.Name, GID: *s.GID})
	}
	sort.Slice(out.Standbys, func(i, j int) bool { return out.Standbys[i].GID < out.Standbys[j].GID })
	return out, nil
}

type rawPGDump struct {
	PGReady *bool `json:"pg_ready"`
	PGMap   *struct {
		Version *uint64 `json:"version"`
		Stamp   string  `json:"stamp"`
		PGStats *[]struct {
			PGID          string  `json:"pgid"`
			State         string  `json:"state"`
			ReportedEpoch *uint64 `json:"reported_epoch"`
			Acting        []int64 `json:"acting"`
		} `json:"pg_stats"`
	} `json:"pg_map"`
}

type rawBalancer struct {
	Active               *bool     `json:"active"`
	Mode                 *string   `json:"mode"`
	LastOptimizeStarted  *string   `json:"last_optimize_started"`
	LastOptimizeDuration *string   `json:"last_optimize_duration"`
	NoOptimizationNeeded *bool     `json:"no_optimization_needed"`
	OptimizeResult       *string   `json:"optimize_result"`
	Plans                *[]string `json:"plans"`
}

type rawOSDDumpAfter struct {
	Epoch *uint64 `json:"epoch"`
	FSID  string  `json:"fsid"`
}

// buildMgrServed builds the mgr map and the components the monitors proxy to
// the active mgr (pg dump, balancer status, and per-host osd ok-to-stop).
// Those components are usable only if the mgr map read before and after them
// is the same map with the same available active mgr.
func buildMgrServed(before, pg, bal, after result, okResults []hostOKResult, okErr string, osdMap *cephstatus.OSDMap, osdAfter *rawOSDDumpAfter, osdAfterErr error) (cephstatus.MgrMap, cephstatus.PGs, cephstatus.Balancer, cephstatus.OKToStop) {
	mgrAfter, errAfter := parseMgrMap(after)
	mgrMap := mgrAfter
	if errAfter != nil {
		mgrMap = cephstatus.MgrMap{Observation: failed(after, errAfter)}
	}
	mgrBefore, errBefore := parseMgrMap(before)
	var servedBy *cephstatus.ServedBy
	var servedErr error
	switch {
	case errBefore != nil:
		servedErr = fmt.Errorf("mgr map before the command: %w", errBefore)
	case errAfter != nil:
		servedErr = fmt.Errorf("mgr map after the command: %w", errAfter)
	case mgrBefore.Epoch != mgrAfter.Epoch || mgrBefore.ActiveGID != mgrAfter.ActiveGID:
		servedErr = fmt.Errorf("the mgr map changed while the command ran (epoch %d gid %d, then epoch %d gid %d)",
			mgrBefore.Epoch, mgrBefore.ActiveGID, mgrAfter.Epoch, mgrAfter.ActiveGID)
	case !mgrAfter.Available || mgrAfter.ActiveGID == 0:
		servedErr = errors.New("no available active mgr")
	default:
		servedBy = &cephstatus.ServedBy{MgrEpoch: mgrAfter.Epoch, ActiveGID: mgrAfter.ActiveGID}
	}

	pgs := cephstatus.PGs{Observation: pg.observation(), ServedBy: servedBy}
	if servedErr != nil {
		pgs = cephstatus.PGs{Observation: failed(pg, servedErr)}
	} else if err := fillPGs(&pgs, pg); err != nil {
		pgs = cephstatus.PGs{Observation: failed(pg, err)}
	}

	b := cephstatus.Balancer{Observation: bal.observation(), ServedBy: servedBy}
	if servedErr != nil {
		b = cephstatus.Balancer{Observation: failed(bal, servedErr)}
	} else if err := fillBalancer(&b, bal); err != nil {
		b = cephstatus.Balancer{Observation: failed(bal, err)}
	}

	ok := buildOKToStop(before, after, servedBy, servedErr, okResults, okErr, osdMap, osdAfter, osdAfterErr)
	return mgrMap, pgs, b, ok
}

const (
	cephErrnoEAGAIN = -11
	cephErrnoEBUSY  = -16
)

type rawOKToStop struct {
	OKToStop            *bool    `json:"ok_to_stop"`
	OSDs                *[]int64 `json:"osds"`
	NumOKPGs            *int64   `json:"num_ok_pgs"`
	NumNotOKPGs         *int64   `json:"num_not_ok_pgs"`
	UnknownPGs          []string `json:"unknown_pgs"`
	BadNoPoolPGs        []string `json:"bad_no_pool_pgs"`
	BadAlreadyInactive  []string `json:"bad_already_inactive"`
	BadBecomeInactive   []string `json:"bad_become_inactive"`
	OKBecomeDegraded    []string `json:"ok_become_degraded"`
	OKBecomeMoreDegraded []string `json:"ok_become_more_degraded"`
}

func buildOKToStop(before, after result, servedBy *cephstatus.ServedBy, servedErr error, okResults []hostOKResult, okErr string, osdMap *cephstatus.OSDMap, osdAfter *rawOSDDumpAfter, osdAfterErr error) cephstatus.OKToStop {
	obs := okToStopObservation(before, after, okResults)
	failComp := func(err error) cephstatus.OKToStop {
		o := obs
		o.Error = clean(err.Error())
		return cephstatus.OKToStop{Observation: o}
	}
	if servedErr != nil {
		return failComp(servedErr)
	}
	if okErr != "" {
		return failComp(fmt.Errorf("osd ok-to-stop: %s", okErr))
	}
	if osdMap.Error != "" {
		return failComp(errors.New("osd ok-to-stop: osd map unavailable to verify host OSDs"))
	}
	if osdAfterErr != nil {
		return failComp(fmt.Errorf("osd ok-to-stop: osd map after loop: %w", osdAfterErr))
	}
	if osdAfter == nil || osdAfter.Epoch == nil || *osdAfter.Epoch == 0 {
		return failComp(errors.New("osd ok-to-stop: osd-dump-after missing epoch"))
	}
	if *osdAfter.Epoch != osdMap.Epoch {
		return failComp(fmt.Errorf("osd ok-to-stop: OSD map epoch changed during cycle (%d before, %d after)", osdMap.Epoch, *osdAfter.Epoch))
	}
	expectedHosts := hostOSDsFromOSDMap(osdMap)
	if len(expectedHosts) == 0 {
		return failComp(errors.New("osd ok-to-stop: no CRUSH host buckets in OSD map"))
	}
	if len(expectedHosts) > cephstatus.MaxHosts {
		return failComp(fmt.Errorf("osd ok-to-stop: %d CRUSH host buckets, more than %d", len(expectedHosts), cephstatus.MaxHosts))
	}
	if len(okResults) != len(expectedHosts) {
		return failComp(fmt.Errorf("osd ok-to-stop: got %d host results, want %d", len(okResults), len(expectedHosts)))
	}
	seen := make(map[string]bool, len(okResults))
	hosts := make([]cephstatus.HostOKToStop, 0, len(okResults))
	for _, hr := range okResults {
		if err := checkName(hr.host); err != nil {
			return failComp(fmt.Errorf("osd ok-to-stop: host name: %w", err))
		}
		if seen[hr.host] {
			return failComp(fmt.Errorf("osd ok-to-stop: host %q listed twice", hr.host))
		}
		seen[hr.host] = true
		wantOSDs, ok := expectedHosts[hr.host]
		if !ok {
			return failComp(fmt.Errorf("osd ok-to-stop: unexpected host %q not in OSD tree", hr.host))
		}
		hosts = append(hosts, parseHostOKToStop(hr.host, wantOSDs, hr.osds, hr.observation(), hr.raw))
	}
	sort.Slice(hosts, func(i, j int) bool { return hosts[i].Host < hosts[j].Host })
	return cephstatus.OKToStop{
		Observation: obs,
		ServedBy:    servedBy,
		Hosts:       hosts,
	}
}

func okToStopObservation(before, after result, okResults []hostOKResult) cephstatus.Observation {
	var start, end time.Time
	for _, hr := range okResults {
		if hr.started.IsZero() || hr.observedAt.IsZero() {
			continue
		}
		if start.IsZero() || hr.started.Before(start) {
			start = hr.started
		}
		if end.IsZero() || hr.observedAt.After(end) {
			end = hr.observedAt
		}
	}
	if !start.IsZero() && !end.IsZero() {
		return cephstatus.Observation{StartedAt: start, ObservedAt: end}
	}
	if !after.started.IsZero() && !after.observedAt.IsZero() {
		return after.observation()
	}
	return before.observation()
}

func hostOSDsFromOSDMap(m *cephstatus.OSDMap) map[string][]int64 {
	byID := make(map[int64]cephstatus.Bucket, len(m.Buckets))
	for _, b := range m.Buckets {
		byID[b.ID] = b
	}
	var collect func(id int64, seen map[int64]bool, out *[]int64)
	collect = func(id int64, seen map[int64]bool, out *[]int64) {
		if seen[id] {
			return
		}
		seen[id] = true
		b, ok := byID[id]
		if !ok {
			return
		}
		for _, c := range b.Children {
			if c >= 0 {
				if !slices.Contains(*out, c) {
					*out = append(*out, c)
				}
			} else {
				collect(c, seen, out)
			}
		}
	}
	out := map[string][]int64{}
	for _, b := range m.Buckets {
		if b.Type != "host" {
			continue
		}
		osds := []int64{}
		collect(b.ID, map[int64]bool{}, &osds)
		slices.Sort(osds)
		out[b.Name] = osds
	}
	return out
}

func parseHostOKToStop(host string, wantOSDs, sentOSDs []int64, obs cephstatus.Observation, raw rawResult) cephstatus.HostOKToStop {
	hostFail := func(err error) cephstatus.HostOKToStop {
		osds := slices.Clone(wantOSDs)
		if osds == nil {
			osds = []int64{}
		}
		o := obs
		o.Error = clean(err.Error())
		return cephstatus.HostOKToStop{
			Observation: o,
			Host:        host,
			OSDs:        osds,
			AffectedPGs: []string{},
		}
	}
	if len(wantOSDs) == 0 {
		return hostFail(errors.New("host has no OSDs"))
	}
	gotSent := slices.Clone(sentOSDs)
	slices.Sort(gotSent)
	if !slices.Equal(gotSent, wantOSDs) {
		return hostFail(fmt.Errorf("osd ok-to-stop sent OSDs %v, want %v", gotSent, wantOSDs))
	}
	if raw.Error != "" {
		return hostFail(fmt.Errorf("osd ok-to-stop failed: %s", raw.Error))
	}
	if raw.Ret == nil {
		return hostFail(errors.New("osd ok-to-stop: no return code"))
	}
	ret := *raw.Ret
	if ret != 0 && ret != cephErrnoEBUSY && ret != cephErrnoEAGAIN {
		return hostFail(fmt.Errorf("osd ok-to-stop returned %d: %s", ret, clip(raw.Outs, 200)))
	}
	if raw.Out == nil {
		return hostFail(errors.New("osd ok-to-stop: no output"))
	}
	if strings.TrimSpace(*raw.Out) == "" {
		if ret == cephErrnoEAGAIN {
			return hostFail(fmt.Errorf("osd ok-to-stop returned -EAGAIN with empty body: %s", clip(raw.Outs, 200)))
		}
		return hostFail(errors.New("osd ok-to-stop: empty output"))
	}
	dec := json.NewDecoder(strings.NewReader(*raw.Out))
	var d rawOKToStop
	if err := dec.Decode(&d); err != nil {
		return hostFail(fmt.Errorf("osd ok-to-stop: decode: %w", err))
	}
	var extra json.RawMessage
	if err := dec.Decode(&extra); !errors.Is(err, io.EOF) {
		return hostFail(errors.New("osd ok-to-stop: trailing data after the JSON document"))
	}
	if d.OKToStop == nil || d.OSDs == nil || d.NumOKPGs == nil || d.NumNotOKPGs == nil {
		return hostFail(errors.New("osd ok-to-stop: missing required fields"))
	}
	if *d.NumOKPGs < 0 || *d.NumNotOKPGs < 0 {
		return hostFail(errors.New("osd ok-to-stop: negative PG count"))
	}
	echoed := make([]int64, 0, len(*d.OSDs))
	for _, id := range *d.OSDs {
		if id < 0 || slices.Contains(echoed, id) {
			return hostFail(fmt.Errorf("osd ok-to-stop: malformed or repeated osd.%d", id))
		}
		echoed = append(echoed, id)
	}
	slices.Sort(echoed)
	if !slices.Equal(echoed, wantOSDs) {
		return hostFail(fmt.Errorf("osd ok-to-stop echoed OSDs %v, want %v", echoed, wantOSDs))
	}
	for _, list := range [][]string{d.UnknownPGs, d.BadNoPoolPGs, d.BadAlreadyInactive, d.BadBecomeInactive} {
		for _, pg := range list {
			if !pgidRE.MatchString(pg) {
				return hostFail(fmt.Errorf("osd ok-to-stop: malformed pgid %q", clip(pg, 32)))
			}
		}
	}
	if ret == cephErrnoEAGAIN || len(d.UnknownPGs) > 0 {
		return hostFail(fmt.Errorf("osd ok-to-stop: %d PGs have unknown state", len(d.UnknownPGs)))
	}
	var badPGs []string
	for _, list := range [][]string{d.BadNoPoolPGs, d.BadAlreadyInactive, d.BadBecomeInactive} {
		for _, pg := range list {
			if !slices.Contains(badPGs, pg) {
				badPGs = append(badPGs, pg)
			}
		}
	}
	sort.Strings(badPGs)
	switch ret {
	case 0:
		if !*d.OKToStop || *d.NumNotOKPGs != 0 || len(badPGs) != 0 {
			return hostFail(errors.New("osd ok-to-stop: return code 0 disagrees with JSON payload"))
		}
		return cephstatus.HostOKToStop{
			Observation: obs,
			Host:        host,
			OSDs:        echoed,
			OKToStop:    true,
			NumOKPGs:    *d.NumOKPGs,
			NumNotOKPGs: 0,
			AffectedPGs: []string{},
		}
	case cephErrnoEBUSY:
		if *d.OKToStop || (*d.NumNotOKPGs == 0 && len(badPGs) == 0) {
			return hostFail(errors.New("osd ok-to-stop: EBUSY disagrees with JSON payload"))
		}
		affected := []string{}
		truncated := false
		if len(badPGs) > cephstatus.MaxAffectedPGs {
			affected = append(affected, badPGs[:cephstatus.MaxAffectedPGs]...)
			truncated = true
		} else {
			affected = append(affected, badPGs...)
		}
		return cephstatus.HostOKToStop{
			Observation:          obs,
			Host:                 host,
			OSDs:                 echoed,
			OKToStop:             false,
			NumOKPGs:             *d.NumOKPGs,
			NumNotOKPGs:          *d.NumNotOKPGs,
			AffectedPGs:          affected,
			AffectedPGsTruncated: truncated,
		}
	default:
		return hostFail(fmt.Errorf("osd ok-to-stop returned %d", ret))
	}
}

func fillPGs(out *cephstatus.PGs, r result) error {
	d, err := decodeResult[rawPGDump](r)
	if err != nil {
		return err
	}
	if d.PGReady == nil || d.PGMap == nil || d.PGMap.Version == nil || d.PGMap.PGStats == nil {
		return errors.New("pg dump: missing pg_ready, version, or pg_stats")
	}
	if !*d.PGReady {
		return errors.New("pg dump: pg_ready is false; the mgr has not rebuilt its PG map since it started")
	}
	stamp, err := time.Parse(pgMapStampLayout, d.PGMap.Stamp)
	if err != nil {
		return fmt.Errorf("pg dump: stamp %q: %w", clip(d.PGMap.Stamp, 64), err)
	}
	if len(*d.PGMap.PGStats) > cephstatus.MaxPGs {
		return fmt.Errorf("pg dump: more than %d PGs", cephstatus.MaxPGs)
	}
	out.PGMapVersion = *d.PGMap.Version
	out.PGMapStamp = stamp.UTC()
	pools := map[int64]*cephstatus.PoolPGs{}
	groupIndex := map[int64]map[string]int{}
	seen := make(map[string]bool, len(*d.PGMap.PGStats))
	var minEpoch uint64
	for _, p := range *d.PGMap.PGStats {
		m := pgidRE.FindStringSubmatch(p.PGID)
		if m == nil {
			return fmt.Errorf("pg dump: malformed pgid %q", clip(p.PGID, 32))
		}
		if seen[p.PGID] {
			return fmt.Errorf("pg dump: pg %s listed twice", p.PGID)
		}
		seen[p.PGID] = true
		if !stateRE.MatchString(p.State) || len(p.State) > 256 {
			return fmt.Errorf("pg dump: pg %s: malformed state %q", p.PGID, clip(p.State, 64))
		}
		if p.ReportedEpoch == nil || *p.ReportedEpoch == 0 {
			return fmt.Errorf("pg dump: pg %s: no reported_epoch", p.PGID)
		}
		if len(p.Acting) == 0 || len(p.Acting) > 32 {
			return fmt.Errorf("pg dump: pg %s: no acting set", p.PGID)
		}
		if minEpoch == 0 || *p.ReportedEpoch < minEpoch {
			minEpoch = *p.ReportedEpoch
		}
		id, err := strconv.ParseInt(m[1], 10, 64)
		if err != nil {
			return fmt.Errorf("pg dump: pgid %q: %w", p.PGID, err)
		}
		pp := pools[id]
		if pp == nil {
			if len(pools) == cephstatus.MaxPools {
				return errors.New("pg dump: too many pools")
			}
			pp = &cephstatus.PoolPGs{PoolID: id, States: map[string]int64{}, Groups: []cephstatus.PGGroup{}}
			pools[id] = pp
		}
		if _, ok := pp.States[p.State]; !ok && len(pp.States) == cephstatus.MaxPGStates {
			return fmt.Errorf("pg dump: pool %d has more than %d distinct states", id, cephstatus.MaxPGStates)
		}
		pp.Total++
		pp.States[p.State]++
		key := fmt.Sprint(p.Acting)
		gi, ok := groupIndex[id][key]
		if !ok {
			if groupIndex[id] == nil {
				groupIndex[id] = map[string]int{}
			}
			gi = len(pp.Groups)
			groupIndex[id][key] = gi
			pp.Groups = append(pp.Groups, cephstatus.PGGroup{Acting: slices.Clone(p.Acting), MinReportedEpoch: *p.ReportedEpoch, MaxReportedEpoch: *p.ReportedEpoch})
		}
		g := &pp.Groups[gi]
		g.Count++
		g.MinReportedEpoch = min(g.MinReportedEpoch, *p.ReportedEpoch)
		g.MaxReportedEpoch = max(g.MaxReportedEpoch, *p.ReportedEpoch)
	}
	if len(pools) == 0 {
		return errors.New("pg dump: no PGs")
	}
	out.MinReportedEpoch = minEpoch
	out.Pools = []cephstatus.PoolPGs{}
	for _, pp := range pools {
		sort.Slice(pp.Groups, func(i, j int) bool { return slices.Compare(pp.Groups[i].Acting, pp.Groups[j].Acting) < 0 })
		out.Pools = append(out.Pools, *pp)
	}
	sort.Slice(out.Pools, func(i, j int) bool { return out.Pools[i].PoolID < out.Pools[j].PoolID })
	return nil
}

func fillBalancer(out *cephstatus.Balancer, r result) error {
	d, err := decodeResult[rawBalancer](r)
	if err != nil {
		return err
	}
	if d.Active == nil || d.Mode == nil || d.LastOptimizeStarted == nil || d.LastOptimizeDuration == nil ||
		d.NoOptimizationNeeded == nil || d.OptimizeResult == nil || d.Plans == nil {
		return errors.New("balancer status: missing fields")
	}
	out.Active = *d.Active
	out.Mode = clean(*d.Mode)
	out.LastOptimizeStarted = clean(*d.LastOptimizeStarted)
	out.LastOptimizeDuration = clean(*d.LastOptimizeDuration)
	out.NoOptimizationNeeded = *d.NoOptimizationNeeded
	out.OptimizeResult = clean(*d.OptimizeResult)
	out.Plans = int64(len(*d.Plans))
	return nil
}

// clean makes free text safe to serve and log: valid UTF-8, no control
// characters, at most MaxStringBytes.
func clean(s string) string {
	var b bytes.Buffer
	for _, r := range strings.ToValidUTF8(s, "�") {
		if unicode.IsControl(r) {
			r = ' '
		}
		if b.Len()+utf8.RuneLen(r) > cephstatus.MaxStringBytes {
			break
		}
		b.WriteRune(r)
	}
	return b.String()
}

func clip(s string, n int) string {
	s = clean(s)
	if len(s) <= n {
		return s
	}
	for n > 0 && !utf8.RuneStart(s[n]) {
		n--
	}
	return s[:n]
}
