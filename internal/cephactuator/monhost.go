package cephactuator

import (
	"errors"
	"fmt"
	"net/netip"
	"regexp"
	"slices"
	"strings"
)

var monNameRE = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,62}$`)

// maxMonEndpoints bounds the monitors taken from Rook's ConfigMap.
const maxMonEndpoints = 9

// monHostFromEndpoints builds a msgr2-only mon_host from the data key of
// Rook's rook-ceph-mon-endpoints ConfigMap ("a=10.0.0.1:6789,b=...").
//
// The addresses are locators only: CephX mutual authentication proves the
// monitor holds the cluster's keys, and the session fsid is checked against
// the configured one. Only literal IP addresses are accepted, so no DNS is
// involved, and every monitor is dialed on port (msgr2, normally 3300)
// whatever port the ConfigMap names, since the session runs in msgr2 secure
// mode.
func monHostFromEndpoints(data string, port int) (string, error) {
	if port < 1 || port > 65535 {
		return "", fmt.Errorf("invalid monitor port %d", port)
	}
	data = strings.TrimSpace(data)
	if data == "" {
		return "", errors.New("no monitor endpoints")
	}
	entries := strings.Split(data, ",")
	if len(entries) > maxMonEndpoints {
		return "", fmt.Errorf("%d monitor endpoints, more than %d", len(entries), maxMonEndpoints)
	}
	var names []string
	var addrs []netip.Addr
	for _, e := range entries {
		name, hostport, ok := strings.Cut(strings.TrimSpace(e), "=")
		if !ok || !monNameRE.MatchString(name) {
			return "", fmt.Errorf("malformed monitor endpoint %q", clip(e, 80))
		}
		if slices.Contains(names, name) {
			return "", fmt.Errorf("monitor %q listed twice", name)
		}
		ap, err := netip.ParseAddrPort(hostport)
		if err != nil {
			return "", fmt.Errorf("monitor %s: %q is not an IP address and port", name, clip(hostport, 80))
		}
		addr := ap.Addr().Unmap()
		// Loopback is accepted for the caps harness, which runs its
		// monitor on 127.0.0.1; it reaches nothing in the actuator's Pod.
		if !addr.IsGlobalUnicast() && !addr.IsLoopback() {
			return "", fmt.Errorf("monitor %s: %s is not a unicast address", name, addr)
		}
		if addr.Zone() != "" {
			return "", fmt.Errorf("monitor %s: zoned addresses are not accepted", name)
		}
		if slices.Contains(addrs, addr) {
			return "", fmt.Errorf("monitor address %s listed twice", addr)
		}
		names = append(names, name)
		addrs = append(addrs, addr)
	}
	parts := make([]string, 0, len(addrs))
	for _, a := range addrs {
		parts = append(parts, "[v2:"+netip.AddrPortFrom(a, uint16(port)).String()+"]") // #nosec G115 -- port checked above
	}
	return strings.Join(parts, ","), nil
}
