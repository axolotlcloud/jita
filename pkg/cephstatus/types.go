// Package cephstatus defines the read-only Ceph status served by
// jita-ceph-actuator, a client that fetches and verifies it, and gate
// evaluations that turn it into pass, fail, or unknown.
//
// Every component carries its own observation interval. A component with an
// Error carries no data, and consumers must treat it as unknown.
package cephstatus

import (
	"errors"
	"fmt"
	"time"
)

// Schema identifies the response format. The client rejects any other value.
const Schema = "jita.axolotl.cloud/ceph-status/v1"

// Status is the body of GET /v1/status.
type Status struct {
	Schema string `json:"schema"`
	// FSID is the cluster fsid seen on the authenticated session. The
	// actuator sets it only when the session's monmap, `status`, and
	// `osd dump` all reported the configured fsid; otherwise every component
	// carries an error.
	FSID     string    `json:"fsid,omitempty"`
	ServedAt time.Time `json:"servedAt"`
	// PollIntervalSeconds is the minimum time between observation cycles.
	PollIntervalSeconds int64 `json:"pollIntervalSeconds"`
	// MaxAgeSeconds is the oldest observation the actuator serves; older
	// components are replaced by an error.
	MaxAgeSeconds int64 `json:"maxAgeSeconds"`
	// Cycle is the observation cycle every component below comes from.
	Cycle    Cycle    `json:"cycle"`
	Health   Health   `json:"health"`
	Monitors Monitors `json:"monitors"`
	OSDMap   OSDMap   `json:"osdMap"`
	MgrMap   MgrMap   `json:"mgrMap"`
	PGs      PGs      `json:"pgs"`
	Balancer Balancer `json:"balancer"`
	OKToStop OKToStop `json:"okToStop"`
}

// Cycle is one run of the fixed command list in one CephX session.
type Cycle struct {
	StartedAt  time.Time `json:"startedAt,omitzero"`
	FinishedAt time.Time `json:"finishedAt,omitzero"`
	Error      string    `json:"error,omitempty"`
}

// Observation is when one component's command ran, or why it has no data.
// A component without an Error carries every one of its data fields, with
// empty lists and maps sent as [] and {}, never omitted; Validate rejects
// anything else.
type Observation struct {
	StartedAt  time.Time `json:"startedAt,omitzero"`
	ObservedAt time.Time `json:"observedAt,omitzero"`
	Error      string    `json:"error,omitempty"`
}

// Fresh returns an error unless the observation has data and was observed
// no more than maxAge before now (and not after it, beyond skew).
func (o Observation) Fresh(now time.Time, maxAge, skew time.Duration) error {
	if o.Error != "" {
		return errors.New(o.Error)
	}
	if o.ObservedAt.IsZero() || o.StartedAt.IsZero() {
		return errors.New("no observation time")
	}
	if o.StartedAt.After(o.ObservedAt) {
		return errors.New("observation started after it finished")
	}
	if o.ObservedAt.After(now.Add(skew)) {
		return fmt.Errorf("observed at %s, after now", o.ObservedAt.UTC().Format(time.RFC3339))
	}
	if age := now.Sub(o.ObservedAt); age > maxAge {
		return fmt.Errorf("observed %s ago, older than %s", age.Truncate(time.Second), maxAge)
	}
	return nil
}

// Health is `health detail`.
type Health struct {
	Observation
	// Status is HEALTH_OK, HEALTH_WARN, or HEALTH_ERR.
	Status string        `json:"status,omitempty"`
	Checks []HealthCheck `json:"checks"`
}

// HealthCheck is one raised health check.
type HealthCheck struct {
	Code     string `json:"code"`
	Severity string `json:"severity"`
	Summary  string `json:"summary"`
	Count    int64  `json:"count"`
	Muted    bool   `json:"muted,omitempty"`
	// Detail holds at most MaxHealthDetail lines; DetailTruncated says more
	// existed.
	Detail          []string `json:"detail,omitempty"`
	DetailTruncated bool     `json:"detailTruncated,omitempty"`
}

// Monitors is the monitor part of `status`.
type Monitors struct {
	Observation
	MonmapEpoch   uint64   `json:"monmapEpoch,omitempty"`
	ElectionEpoch uint64   `json:"electionEpoch,omitempty"`
	NumMons       int      `json:"numMons,omitempty"`
	QuorumNames   []string `json:"quorumNames"`
	QuorumAge     int64    `json:"quorumAgeSeconds,omitempty"`
	// OSDMapEpoch is the OSDMap epoch `status` reported; the OSDMap
	// component has its own.
	OSDMapEpoch uint64 `json:"osdMapEpoch,omitempty"`
}

// OSDMap is `osd dump` and `osd tree` read at the same epoch.
type OSDMap struct {
	Observation
	Epoch uint64 `json:"epoch,omitempty"`
	// Flags are the cluster-wide flags (`flags_set`).
	Flags []string `json:"flags"`
	// CrushNodeFlags are per-bucket flags, by CRUSH bucket name.
	CrushNodeFlags map[string][]string `json:"crushNodeFlags"`
	// DeviceClassFlags are per-device-class flags, by class name.
	DeviceClassFlags map[string][]string `json:"deviceClassFlags"`
	OSDs             []OSD               `json:"osds"`
	Buckets          []Bucket            `json:"buckets"`
	Pools            []Pool              `json:"pools"`
}

// OSD is one OSD from `osd dump`, with its CRUSH placement from `osd tree`.
type OSD struct {
	ID int64 `json:"id"`
	Up bool  `json:"up"`
	In bool  `json:"in"`
	// State is the OSD's state set, including per-OSD flags such as noout.
	State       []string `json:"state"`
	DeviceClass string   `json:"deviceClass,omitempty"`
	// InTree is false for an OSD that `osd tree` lists as stray.
	InTree bool `json:"inTree"`
	// UpFrom is the OSDMap epoch the OSD's current up interval began;
	// DownAt the epoch it was last marked down (0 if never).
	UpFrom uint64 `json:"upFrom"`
	DownAt uint64 `json:"downAt"`
}

// Bucket is one CRUSH bucket from `osd tree`.
type Bucket struct {
	ID       int64   `json:"id"`
	Name     string  `json:"name"`
	Type     string  `json:"type"`
	Children []int64 `json:"children"`
}

// Pool is one pool from `osd dump`.
type Pool struct {
	ID      int64  `json:"id"`
	Name    string `json:"name"`
	PGNum   int64  `json:"pgNum"`
	Size    int64  `json:"size"`
	MinSize int64  `json:"minSize"`
}

// MgrMap is `mgr dump`, without addresses, modules, or services.
type MgrMap struct {
	Observation
	Epoch      uint64      `json:"epoch,omitempty"`
	Available  bool        `json:"available"`
	ActiveName string      `json:"activeName,omitempty"`
	ActiveGID  uint64      `json:"activeGID,omitempty"`
	Standbys   []MgrDaemon `json:"standbys"`
}

// MgrDaemon is one mgr daemon.
type MgrDaemon struct {
	Name string `json:"name"`
	GID  uint64 `json:"gid"`
}

// ServedBy is the mgr map that was current, unchanged, before and after a
// command the monitors proxy to the active mgr.
type ServedBy struct {
	MgrEpoch  uint64 `json:"mgrEpoch"`
	ActiveGID uint64 `json:"activeGID"`
}

// PGs is `pg dump`, reduced to per-pool state counts.
type PGs struct {
	Observation
	ServedBy     *ServedBy `json:"servedBy,omitempty"`
	PGMapVersion uint64    `json:"pgMapVersion,omitempty"`
	// PGMapStamp is when the mgr last updated its PG map.
	PGMapStamp time.Time `json:"pgMapStamp,omitzero"`
	// MinReportedEpoch is the oldest OSDMap epoch any PG's stats were
	// reported at.
	MinReportedEpoch uint64    `json:"minReportedEpoch,omitempty"`
	Pools            []PoolPGs `json:"pools"`
}

// PoolPGs counts one pool's PGs by state string, such as "active+clean",
// and by acting set, so each row can be tied to the OSDMap.
type PoolPGs struct {
	PoolID int64            `json:"poolID"`
	Total  int64            `json:"total"`
	States map[string]int64 `json:"states"`
	Groups []PGGroup        `json:"groups"`
}

// PGGroup is the PGs of one pool that share an acting set.
type PGGroup struct {
	// Acting is the acting set, primary first.
	Acting []int64 `json:"acting"`
	Count  int64   `json:"count"`
	// MinReportedEpoch and MaxReportedEpoch are the oldest and newest
	// OSDMap epochs any of these PGs' stats were reported at.
	MinReportedEpoch uint64 `json:"minReportedEpoch"`
	MaxReportedEpoch uint64 `json:"maxReportedEpoch"`
}

// Balancer is `balancer status`. It is an observation only: nothing here
// proves a balancer pass has finished or will not start.
type Balancer struct {
	Observation
	ServedBy             *ServedBy `json:"servedBy,omitempty"`
	Active               bool      `json:"active"`
	Mode                 string    `json:"mode,omitempty"`
	LastOptimizeStarted  string    `json:"lastOptimizeStarted,omitempty"`
	LastOptimizeDuration string    `json:"lastOptimizeDuration,omitempty"`
	NoOptimizationNeeded bool      `json:"noOptimizationNeeded"`
	OptimizeResult       string    `json:"optimizeResult,omitempty"`
	Plans                int64     `json:"plans"`
}

// OKToStop is `ceph osd ok-to-stop` evaluated for each CRUSH host bucket's
// OSDs in the same observation cycle and mgr-map bracket as PGs.
type OKToStop struct {
	Observation
	ServedBy *ServedBy      `json:"servedBy,omitempty"`
	Hosts    []HostOKToStop `json:"hosts"`
}

// HostOKToStop is Ceph's `osd ok-to-stop` answer for stopping all OSDs on one
// CRUSH host bucket simultaneously. It carries its own Observation interval
// (startedAt, observedAt, error) so freshness checks apply to this host's own
// answer rather than the end of the whole host loop.
type HostOKToStop struct {
	Observation
	Host string `json:"host"`
	// OSDs are the sorted non-negative OSD IDs evaluated for Host.
	OSDs []int64 `json:"osds"`
	// OKToStop is true only when Ceph returned 0 with ok_to_stop=true and no
	// not-ok or unknown PGs.
	OKToStop    bool  `json:"okToStop"`
	NumOKPGs    int64 `json:"numOKPGs"`
	NumNotOKPGs int64 `json:"numNotOKPGs"`
	// AffectedPGs lists up to MaxAffectedPGs PG IDs from Ceph's bad_* arrays
	// when OKToStop is false.
	AffectedPGs          []string `json:"affectedPGs"`
	AffectedPGsTruncated bool     `json:"affectedPGsTruncated,omitempty"`
}

// Limits on what the actuator serves. Larger inputs fail the component
// instead of being cut.
const (
	MaxHealthChecks = 128
	MaxHealthDetail = 32
	MaxStringBytes  = 512
	MaxOSDs         = 4096
	MaxBuckets      = 4096
	MaxPools        = 1024
	MaxPGs          = 1 << 20
	MaxPGStates     = 256
	MaxMgrStandbys  = 64
	MaxMons         = 64
	MaxHosts        = 64
	MaxAffectedPGs  = 32
)

// Components returns every component's observation by name.
func (s *Status) Components() map[string]*Observation {
	return map[string]*Observation{
		"health":   &s.Health.Observation,
		"monitors": &s.Monitors.Observation,
		"osdMap":   &s.OSDMap.Observation,
		"mgrMap":   &s.MgrMap.Observation,
		"pgs":      &s.PGs.Observation,
		"balancer": &s.Balancer.Observation,
		"okToStop": &s.OKToStop.Observation,
	}
}
