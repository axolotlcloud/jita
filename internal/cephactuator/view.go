package cephactuator

import (
	"time"

	"github.com/axolotlcloud/jita/pkg/cephstatus"
)

// futureSkew is how far in the future an observation may appear before it
// is treated as unusable.
const futureSkew = 2 * time.Second

// servable returns the status as it may be served at now: every component
// older than maxAge, or with no observation, loses its data and carries an
// error instead. The response gives the poll interval and maximum age.
func servable(latest *cephstatus.Status, now time.Time, interval, maxAge time.Duration) cephstatus.Status {
	maxAge = min(maxAge, MaxServedAge)
	var st cephstatus.Status
	if latest == nil {
		st = failAll(cephstatus.Status{}, errNoObservation)
		st.Cycle.Error = errNoObservation.Error()
	} else {
		st = *latest
	}
	st.Schema = cephstatus.Schema
	st.ServedAt = now
	st.PollIntervalSeconds = int64(interval / time.Second)
	st.MaxAgeSeconds = int64(maxAge / time.Second)

	stale := func(o cephstatus.Observation) (cephstatus.Observation, bool) {
		if o.Error != "" {
			return o, false
		}
		if err := o.Fresh(now, maxAge, futureSkew); err != nil {
			return cephstatus.Observation{StartedAt: o.StartedAt, ObservedAt: o.ObservedAt, Error: "not served: " + err.Error()}, true
		}
		return o, false
	}
	if o, ok := stale(st.Health.Observation); ok {
		st.Health = cephstatus.Health{Observation: o}
	}
	if o, ok := stale(st.Monitors.Observation); ok {
		st.Monitors = cephstatus.Monitors{Observation: o}
	}
	if o, ok := stale(st.OSDMap.Observation); ok {
		st.OSDMap = cephstatus.OSDMap{Observation: o}
	}
	if o, ok := stale(st.MgrMap.Observation); ok {
		st.MgrMap = cephstatus.MgrMap{Observation: o}
	}
	if o, ok := stale(st.PGs.Observation); ok {
		st.PGs = cephstatus.PGs{Observation: o}
	}
	if o, ok := stale(st.Balancer.Observation); ok {
		st.Balancer = cephstatus.Balancer{Observation: o}
	}
	if o, ok := stale(st.OKToStop.Observation); ok {
		st.OKToStop = cephstatus.OKToStop{Observation: o}
	} else if st.OKToStop.Error == "" && len(st.OKToStop.Hosts) > 0 {
		var hosts []cephstatus.HostOKToStop
		for i, h := range st.OKToStop.Hosts {
			if o, ok := stale(h.Observation); ok {
				if hosts == nil {
					hosts = append([]cephstatus.HostOKToStop(nil), st.OKToStop.Hosts...)
				}
				hosts[i] = cephstatus.HostOKToStop{
					Observation: o,
					Host:        h.Host,
					OSDs:        h.OSDs,
					AffectedPGs: []string{},
				}
			}
		}
		if hosts != nil {
			st.OKToStop.Hosts = hosts
		}
	}
	return st
}

type constError string

func (e constError) Error() string { return string(e) }

const errNoObservation = constError("no observation yet")
