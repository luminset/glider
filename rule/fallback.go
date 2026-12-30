package rule

import (
	"context"
	"errors"
	"fmt"
	"net"
	"strings"
	"sync"
	"time"

	"github.com/nadoo/glider/pkg/log"
)

// ErrFamilyUnavailable marks a fast negative answer produced by the
// EXPERIMENTAL family fallback feature. A caller can distinguish "this family
// is known to be unusable, try your next address now" from a generic dial
// error with errors.Is, which is what lets a Happy Eyeballs client fall back
// to IPv4 immediately instead of waiting for a TCP/TLS timeout.
var ErrFamilyUnavailable = errors.New("address family unavailable")

// familyUnavailable builds the error returned for a failed family. The text
// is shown verbatim in the HTTP error page, so it names the target, the family
// and the reason the verdict was reached.
func familyUnavailable(addr string, fam family, reason string) error {
	return fmt.Errorf("%w: %s (%s, %s)", ErrFamilyUnavailable, addr, fam, reason)
}

// learnedBadCooldown is how long a verdict learned purely from dial/relay
// failures survives when no health check exists for that family. Without an
// expiry a short outage would park the family in "unavailable" until restart.
const learnedBadCooldown = 60 * time.Second

// familyFailFastOn reports whether the EXPERIMENTAL fast-fallback feature was
// explicitly enabled. It is off by default and only has an effect inside
// family mode (familyroute=on plus at least one check* key), so enabling it
// alone cannot change any routing decision.
func (c *Strategy) familyFailFastOn() bool {
	return strings.EqualFold(strings.TrimSpace(c.FamilyFailFast), "on")
}

// familyFailFast reports whether this group learns from connection failures
// and answers a known-unusable family immediately.
func (c *Strategy) familyFailFast() bool {
	return c.familyMode() && c.familyFailFastOn()
}

// domainFamilyHint caches whether a name resolves to IPv6 addresses only.
// The lookup is deliberately advisory: any error, timeout or empty answer
// means "do not know", and the request is allowed through unchanged.
type domainFamilyHint struct {
	onlyV6  bool
	expires time.Time
}

type familyResolver struct {
	mu      sync.Mutex
	hints   map[string]domainFamilyHint
	ttl     time.Duration
	timeout time.Duration
	lookup  func(ctx context.Context, host string) ([]net.IPAddr, error)
}

func newFamilyResolver() *familyResolver {
	return &familyResolver{
		hints:   make(map[string]domainFamilyHint),
		ttl:     30 * time.Second,
		timeout: 2 * time.Second,
		lookup: func(ctx context.Context, host string) ([]net.IPAddr, error) {
			return net.DefaultResolver.LookupIPAddr(ctx, host)
		},
	}
}

// familyHintCacheLimit is the point at which expired domain hints are swept.
// Entries expire by TTL but a map never shrinks on expiration alone, so a
// long-running proxy resolving many distinct names would otherwise retain one
// entry per name for the lifetime of the process.
const familyHintCacheLimit = 256

// onlyAAAA reports whether host has AAAA answers but no usable A answer.
// It never blocks a request: resolution failures and mixed/dual-stack answers
// both return false, leaving normal dialing untouched.
func (r *familyResolver) onlyAAAA(host string) bool {
	host = strings.ToLower(strings.TrimSuffix(host, "."))

	r.mu.Lock()
	if hint, ok := r.hints[host]; ok && time.Now().Before(hint.expires) {
		r.mu.Unlock()
		return hint.onlyV6
	}
	r.mu.Unlock()

	ctx, cancel := context.WithTimeout(context.Background(), r.timeout)
	defer cancel()

	addrs, err := r.lookup(ctx, host)
	if err != nil {
		log.F("[rule] family fallback: resolve %s failed, keeping normal routing: %v", host, err)
		return false
	}

	var v4, v6 int
	for _, a := range addrs {
		if a.IP.To4() != nil {
			v4++
		} else if a.IP.To16() != nil {
			v6++
		}
	}
	onlyV6 := v6 > 0 && v4 == 0

	r.mu.Lock()
	if len(r.hints) >= familyHintCacheLimit {
		now := time.Now()
		for k, h := range r.hints {
			if !now.Before(h.expires) {
				delete(r.hints, k)
			}
		}
	}
	r.hints[host] = domainFamilyHint{onlyV6: onlyV6, expires: time.Now().Add(r.ttl)}
	r.mu.Unlock()

	if onlyV6 {
		log.F("[rule] family fallback: %s resolves to AAAA only (%d AAAA, 0 A)", host, v6)
	}
	return onlyV6
}

// upstreamClosed reports whether a freshly dialed upstream connection has
// already been closed by the peer. Some upstream proxies answer CONNECT with
// "200 Connection established" and only then discover they have no route to
// the IPv6 target; they close the tunnel a moment later. Answering the client
// with 200 before noticing turns that into a 5-6 second stall on the client
// side and, worse, suppresses its Happy Eyeballs fallback.
//
// Only connections exposing a non-consuming Peek are inspected. A read timeout
// means "no bytes yet", which is the normal state of a fresh tunnel, and is
// explicitly NOT treated as a failure. The deadline is always cleared so it
// can never cut a long-lived connection.
func upstreamClosed(c net.Conn, wait time.Duration) bool {
	peeker, ok := c.(interface{ Peek(int) ([]byte, error) })
	if !ok || wait <= 0 {
		return false
	}
	setDeadline := c.SetReadDeadline(time.Now().Add(wait)) == nil
	if setDeadline {
		defer c.SetReadDeadline(time.Time{})
	}
	// A just-closed net.Pipe refuses a new deadline ("read/write on closed
	// pipe") but its Peek returns EOF immediately. Do not treat that refusal
	// as "cannot inspect": it is itself evidence the peer is gone.
	_, err := peeker.Peek(1)
	if err == nil {
		return false
	}
	if ne, ok := err.(net.Error); ok && ne.Timeout() {
		return false
	}
	return true
}

// upstreamProbeWait bounds the pre-answer peek. It is short enough to be
// invisible next to a normal TLS handshake and long enough for a FIN/RST from
// a local upstream proxy to arrive.
const upstreamProbeWait = 120 * time.Millisecond
