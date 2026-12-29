package rule

import (
	"net"
	"net/netip"
	"strings"
	"sync/atomic"
)

// family is the address family of a destination or of a forwarder capability.
type family uint8

const (
	familyAny family = iota
	familyV4
	familyV6
)

// familySlots is the number of concrete families tracked per forwarder.
const familySlots = 2

const (
	familyStatusUnknown uint32 = iota
	familyStatusOK
	familyStatusBad
)

func (f family) String() string {
	switch f {
	case familyV4:
		return "IPv4"
	case familyV6:
		return "IPv6"
	}
	return "any"
}

func familyIndex(f family) int {
	switch f {
	case familyV4:
		return 0
	case familyV6:
		return 1
	}
	return -1
}

func familyStatusString(status uint32) string {
	switch status {
	case familyStatusOK:
		return "available"
	case familyStatusBad:
		return "unavailable"
	}
	return "unknown"
}

// familyState records the probe result, latency and failure count of one family.
type familyState struct {
	status   atomic.Uint32
	latency  atomic.Int64
	failures atomic.Uint32

	udpStatus   atomic.Uint32
	udpLatency  atomic.Int64
	udpFailures atomic.Uint32

	// probed is a bitmask (familyProbeTCP / familyProbeUDP) of the probe kinds
	// actually configured for this family. It is what separates "unavailable
	// because a probe says so" from "unavailable because a few dials failed":
	// only the former has a writer that can lift the verdict again.
	probed atomic.Uint32

	// badUntil is a UnixNano deadline for a verdict learned purely from real
	// dial/relay failures (EXPERIMENTAL fast-fallback). With no probe to lift
	// it, the verdict must expire on its own or a short upstream outage would
	// disable the family until restart. Zero means "not a learned verdict".
	badUntil atomic.Int64

	// relayFailures counts failures observed AFTER the dial itself succeeded
	// (an upstream that answered CONNECT 200 and then closed the tunnel). It is
	// kept separate from failures on purpose: Forwarder.Dial clears failures on
	// every successful dial, so a counter living there could never reach the
	// threshold for exactly the "optimistic success" case we want to learn.
	relayFailures atomic.Uint32
}

const (
	familyProbeTCP uint32 = 1 << 0
	familyProbeUDP uint32 = 1 << 1
)

// targetFamily returns the address family of a canonical host:port target.
// Domains are reported as familyAny because their family is decided by the
// resolver, which may happen at the upstream proxy or in the direct dialer.
func targetFamily(addr string) family {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		host = addr
	}
	host = strings.TrimSuffix(strings.TrimPrefix(host, "["), "]")

	ip, err := netip.ParseAddr(host)
	if err != nil {
		return familyAny
	}

	ip = ip.Unmap()
	if ip.Is4() {
		return familyV4
	}
	if ip.Is6() {
		return familyV6
	}
	return familyAny
}
