package rule

import (
	"errors"
	"net"
	"net/url"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"github.com/nadoo/glider/pkg/log"
	"github.com/nadoo/glider/proxy"
)

// StatusHandler function will be called when the forwarder's status changed.
type StatusHandler func(*Forwarder)

// Forwarder associates with a `-forward` command, usually a dialer or a chain of dialers.
type Forwarder struct {
	proxy.Dialer
	url         string
	addr        string
	priority    atomic.Uint32
	maxFailures atomic.Uint32 // maxfailures to set to Disabled
	disabled    atomic.Uint32
	failures    atomic.Uint32
	latency     atomic.Int64
	intface     string // local interface or ip address
	group       string // name of the forwarder group (rule) this forwarder belongs to, log-only
	handlers    []StatusHandler

	families       [familySlots]familyState
	familyMode     atomic.Bool
	// learnMode enables verdicts learned from real dial/relay failures without
	// a probe (EXPERIMENTAL fast-fallback). Off by default.
	learnMode      atomic.Bool
	familyHandlers []func(*Forwarder, family)

	familyUDPHandlers []func(*Forwarder, family)
}

// ForwarderFromURL parses `forward=` command value and returns a new forwarder.
func ForwarderFromURL(s, intface string, dialTimeout, relayTimeout time.Duration) (f *Forwarder, err error) {
	f = &Forwarder{url: s}

	chain, option, found := strings.Cut(s, "#")
	if found {
		err = f.parseOption(option)
	}

	iface := intface
	if f.intface != "" && f.intface != intface {
		iface = f.intface
	}

	var d proxy.Dialer
	d, err = proxy.NewDirect(iface, dialTimeout, relayTimeout)
	if err != nil {
		return nil, err
	}

	var addrs []string
	for url := range strings.SplitSeq(chain, ",") {
		d, err = proxy.DialerFromURL(url, d)
		if err != nil {
			return nil, err
		}
		cnt := len(addrs)
		if cnt == 0 ||
			(cnt > 0 && d.Addr() != addrs[cnt-1]) {
			addrs = append(addrs, d.Addr())
		}
	}

	f.Dialer = d
	f.addr = d.Addr()

	if len(addrs) > 0 {
		f.addr = strings.Join(addrs, ",")
	}

	// set forwarder to disabled by default
	f.Disable()

	return f, err
}

// DirectForwarder returns a direct forwarder.
func DirectForwarder(intface string, dialTimeout, relayTimeout time.Duration) (*Forwarder, error) {
	d, err := proxy.NewDirect(intface, dialTimeout, relayTimeout)
	if err != nil {
		return nil, err
	}
	return &Forwarder{Dialer: d, addr: d.Addr()}, nil
}

func (f *Forwarder) parseOption(option string) error {
	query, err := url.ParseQuery(option)
	if err != nil {
		return err
	}

	var priority uint64
	p := query.Get("priority")
	if p != "" {
		priority, err = strconv.ParseUint(p, 10, 32)
	}
	f.SetPriority(uint32(priority))

	f.intface = query.Get("interface")

	return err
}

// Addr returns the forwarder's addr.
// NOTE: addr returns for chained dialers: dialer1Addr,dialer2Addr,...
func (f *Forwarder) Addr() string {
	return f.addr
}

// GroupName returns the name of the forwarder group (rule file) this forwarder
// belongs to, or "" when it was never attached to a named group. It exists so
// that proxy.Describe can put the rule name on a connection log.
func (f *Forwarder) GroupName() string {
	return f.group
}

// SetGroup records which forwarder group the forwarder belongs to.
func (f *Forwarder) SetGroup(name string) {
	f.group = name
}

// URL returns the forwarder's full url.
func (f *Forwarder) URL() string {
	return f.url
}

// AbsoluteURI reports whether the underlying dialer expects proxy-style
// (absolute-URI) requests instead of origin-form ones. It forwards the
// (optional) capability of the wrapped dialer, so the http server can pick the
// right request form when a rule routes traffic through it
// (e.g. `forward=privoxy://host:port`).
func (f *Forwarder) AbsoluteURI() bool {
	if a, ok := f.Dialer.(interface{ AbsoluteURI() bool }); ok {
		return a.AbsoluteURI()
	}
	return false
}

// DialProbe connects like Dial but leaves the traffic failure counters alone.
// Health checkers use it: they apply their own thresholds and status handling,
// and a probe that fails because the check target is temporarily unreachable is
// not a traffic failure. Counting it here (a domain target is familyAny, so it
// landed in the global counter) let an unstable probe reach maxfailures and
// Disable() the whole forwarder for every protocol and family.
func (f *Forwarder) DialProbe(network, addr string) (net.Conn, error) {
	return f.Dialer.Dial(network, addr)
}

// DialUDPProbe is DialProbe for UDP.
func (f *Forwarder) DialUDPProbe(network, addr string) (net.PacketConn, error) {
	return f.Dialer.DialUDP(network, addr)
}

// Dial dials to addr and returns conn.
func (f *Forwarder) Dial(network, addr string) (c net.Conn, err error) {
	fam := targetFamily(addr)
	c, err = f.Dialer.Dial(network, addr)
	if err != nil && !errors.Is(err, proxy.ErrNotSupported) {
		if f.familyMode.Load() {
			f.IncFailuresFor(fam)
		} else {
			f.IncFailures()
		}
	} else if err == nil && f.familyMode.Load() {
		f.ResetFailuresFor(fam)
	}
	return c, err
}

// DialUDP connects to the given address.
func (f *Forwarder) DialUDP(network, addr string) (pc net.PacketConn, err error) {
	fam := targetFamily(addr)
	pc, err = f.Dialer.DialUDP(network, addr)
	if err != nil {
		if errors.Is(err, proxy.ErrNotSupported) {
			// The dialer itself says it cannot carry UDP. That is a capability
			// verdict rather than a transient failure, so it is recorded even
			// with familyroute off - and deliberately not cleared by later
			// successes, because the missing capability will not come back.
			f.SetFamilyStatusUDP(fam, familyStatusBad)
		} else {
			// Never IncFailures() here. A UDP dial failure says nothing about the
			// TCP path, and the global counter is what disables a forwarder for
			// every protocol - three flaky UDP ASSOCIATEs used to take a healthy
			// TCP forwarder out of service.
			f.IncFailuresForUDP(fam)
		}
	} else {
		f.ResetFailuresForUDP(fam)
	}
	return pc, err
}

// Failures returns the failuer count of forwarder.
func (f *Forwarder) Failures() uint32 {
	return f.failures.Load()
}

// IncFailures increase the failuer count by 1.
func (f *Forwarder) IncFailures() {
	failures := f.failures.Add(1)
	if f.MaxFailures() == 0 {
		return
	}

	// log.F("[forwarder] %s(%d) recorded %d failures, maxfailures: %d", f.addr, f.Priority(), failures, f.MaxFailures())

	if failures == f.MaxFailures() && f.Enabled() {
		log.F("[forwarder] %s(%d) reaches maxfailures: %d", f.addr, f.Priority(), f.MaxFailures())
		f.Disable()
	}
}

// AddHandler adds a custom handler to handle the status change event.
func (f *Forwarder) AddHandler(h StatusHandler) {
	f.handlers = append(f.handlers, h)
}

// AddFamilyHandler adds a custom handler to handle an address-family change.
func (f *Forwarder) AddFamilyHandler(h func(*Forwarder, family)) {
	f.familyHandlers = append(f.familyHandlers, h)
}

// SetFamilyMode reports whether per-family state is used for failures.
func (f *Forwarder) SetFamilyMode(mode bool) {
	f.familyMode.Store(mode)
}

// SetLearnMode enables verdicts learned from real connection failures. It is
// only set by the EXPERIMENTAL fast-fallback path; with it off, a family that
// nobody probes can never be marked unavailable (the upstream behaviour).
func (f *Forwarder) SetLearnMode(mode bool) {
	f.learnMode.Store(mode)
}

// LearnMode reports whether learned family verdicts are enabled.
func (f *Forwarder) LearnMode() bool {
	return f.learnMode.Load()
}

// SetFamilyProbed records whether a probe of the given kind is configured for
// the family. Dialogue failures may only push a family to "unavailable" when a
// probe exists, because the probe loop is the only writer that can lift the
// verdict again (see checkFamily).
func (f *Forwarder) SetFamilyProbed(fam family, udp, probed bool) {
	idx := familyIndex(fam)
	if idx < 0 {
		return
	}

	bit := familyProbeTCP
	if udp {
		bit = familyProbeUDP
	}

	if probed {
		f.families[idx].probed.Or(bit)
		return
	}
	f.families[idx].probed.And(^bit)
}

// FamilyProbed reports whether a probe of the given kind is configured for the
// family.
func (f *Forwarder) FamilyProbed(fam family, udp bool) bool {
	idx := familyIndex(fam)
	if idx < 0 {
		return false
	}

	bit := familyProbeTCP
	if udp {
		bit = familyProbeUDP
	}
	return f.families[idx].probed.Load()&bit != 0
}

// FamilyMode returns whether per-family state is used for failures.
func (f *Forwarder) FamilyMode() bool {
	return f.familyMode.Load()
}

// FamilyStatus returns the probe status of the given family.
func (f *Forwarder) FamilyStatus(fam family) uint32 {
	idx := familyIndex(fam)
	if idx < 0 {
		return familyStatusUnknown
	}
	return f.families[idx].status.Load()
}

// FamilyUsable reports whether the given family is not known to be broken.
func (f *Forwarder) FamilyUsable(fam family) bool {
	if fam == familyAny {
		return f.FamilyStatus(familyV4) != familyStatusBad ||
			f.FamilyStatus(familyV6) != familyStatusBad
	}
	return f.FamilyStatus(fam) != familyStatusBad
}

// usableFor is FamilyUsable / FamilyUsableUDP selected by transport, so the
// group can build its TCP and UDP available lists with one code path.
func (f *Forwarder) usableFor(fam family, udp bool) bool {
	if udp {
		return f.FamilyUsableUDP(fam)
	}
	return f.FamilyUsable(fam)
}

// statusFor is FamilyStatus / FamilyStatusUDP selected by transport.
func (f *Forwarder) statusFor(fam family, udp bool) uint32 {
	if udp {
		return f.FamilyStatusUDP(fam)
	}
	return f.FamilyStatus(fam)
}

// SetFamilyStatus records a probe result and notifies the group.
func (f *Forwarder) SetFamilyStatus(fam family, status uint32) {
	idx := familyIndex(fam)
	if idx < 0 {
		return
	}

	old := f.families[idx].status.Swap(status)

	if status == familyStatusBad {
		// A verdict recorded through this setter comes from a configured probe
		// or from the dial-failure threshold; neither expires on its own. Drop
		// any cooldown marker left by learn mode, or ExpireLearnedBad would
		// later lift a verdict that a probe still insists on.
		other := &f.families[1-idx]
		otherLearned := other.status.Load() == familyStatusBad && other.badUntil.Load() != 0
		f.families[idx].badUntil.Store(0)

		if old == status {
			return
		}
		if f.FamilyStatus(familyV4) == familyStatusBad &&
			f.FamilyStatus(familyV6) == familyStatusBad &&
			f.FamilyProbed(familyV4, false) && f.FamilyProbed(familyV6, false) &&
			!otherLearned {
			// Disabling the forwarder takes its TCP traffic down as well, so it needs
			// two verdicts that can actually be trusted: a family that was never
			// probed must not contribute one of them, and neither may an expiring
			// verdict learned from connection failures.
			f.Disable()
		}
	} else if old != status {
		if status == familyStatusOK {
			f.families[idx].failures.Store(0)
			f.families[idx].relayFailures.Store(0)
			f.families[idx].badUntil.Store(0)
			f.Enable()
		} else if status == familyStatusUnknown {
			f.families[idx].badUntil.Store(0)
			f.families[idx].relayFailures.Store(0)
		}
	} else {
		return
	}

	for _, h := range f.familyHandlers {
		h(f, fam)
	}
}

// IncRelayFailuresFor records a failure that happened after the dial itself
// succeeded, and learns the family once the threshold is reached. It is only
// active in the EXPERIMENTAL fast-fallback mode. See familyState.relayFailures
// for why this uses its own counter instead of IncFailuresFor.
func (f *Forwarder) IncRelayFailuresFor(fam family) {
	if !f.learnMode.Load() || fam == familyAny {
		return
	}
	idx := familyIndex(fam)
	if idx < 0 {
		return
	}
	st := &f.families[idx]
	n := st.relayFailures.Add(1)
	limit := f.MaxFailures()
	if limit == 0 {
		return
	}
	if n < uint32(limit) {
		log.F("[forwarder] %s(%d) %s upstream-closed failure (%d/%d), keeping capability",
			f.addr, f.Priority(), fam, n, limit)
		return
	}
	st.relayFailures.Store(0)
	f.SetLearnedFamilyBad(fam)
}

// SetLearnedFamilyBad marks a family unusable based on real dial/relay
// failures, even when no health check exists for that family. The verdict
// carries a cooldown so a transient upstream outage cannot disable the family
// until restart. Only reachable from the EXPERIMENTAL fast-fallback path.
func (f *Forwarder) SetLearnedFamilyBad(fam family) {
	idx := familyIndex(fam)
	if idx < 0 {
		return
	}
	st := &f.families[idx]
	st.badUntil.Store(time.Now().Add(learnedBadCooldown).UnixNano())

	old := st.status.Swap(familyStatusBad)
	if old == familyStatusBad {
		return
	}
	log.F("[forwarder] %s(%d) learned %s unavailable from connection failures (cooldown %s)",
		f.addr, f.Priority(), fam, learnedBadCooldown)
	for _, h := range f.familyHandlers {
		h(f, fam)
	}
}

// ExpireLearnedBad lifts an expired learned verdict. The group calls this
// before consulting family state and then rebuilds its available lists, which
// keeps recovery out of the lock held by init().
func (f *Forwarder) ExpireLearnedBad(fam family) bool {
	idx := familyIndex(fam)
	if idx < 0 {
		return false
	}
	st := &f.families[idx]
	until := st.badUntil.Load()
	if until == 0 || time.Now().UnixNano() < until {
		return false
	}
	// Claim the expiry on the marker itself: only the goroutine that moves this
	// exact expired value to zero lifts the verdict. A concurrent re-learn
	// stores a fresh future deadline, and CAS refuses to overwrite it. (Storing
	// zero unconditionally after the status CAS could otherwise leave status
	// Bad with no cooldown left to ever lift it.)
	if !st.badUntil.CompareAndSwap(until, 0) {
		return false
	}
	if !st.status.CompareAndSwap(familyStatusBad, familyStatusUnknown) {
		return false
	}
	st.relayFailures.Store(0)
	log.F("[forwarder] %s(%d) %s learned verdict expired, capability is unknown again",
		f.addr, f.Priority(), fam)
	return true
}

// SetFamilyLatency records the latency measured for the given family.
func (f *Forwarder) SetFamilyLatency(fam family, latency int64) {
	idx := familyIndex(fam)
	if idx < 0 {
		return
	}
	f.families[idx].latency.Store(latency)
}

// LatencyFor returns the latency measured for the given family.
func (f *Forwarder) LatencyFor(fam family) int64 {
	idx := familyIndex(fam)
	if idx < 0 {
		return f.Latency()
	}
	return f.families[idx].latency.Load()
}

// IncFailuresFor increases the failure count of the given family by 1.
func (f *Forwarder) IncFailuresFor(fam family) {
	if !f.familyMode.Load() || fam == familyAny {
		f.IncFailures()
		return
	}

	idx := familyIndex(fam)
	if idx < 0 {
		f.IncFailures()
		return
	}

	failures := f.families[idx].failures.Add(1)
	if f.MaxFailures() == 0 {
		return
	}

	if failures == f.MaxFailures() {
		if !f.FamilyProbed(fam, false) {
			// No probe for this family: nothing would ever lift the verdict, so
			// a transient streak of dial failures must not create one. The count
			// is still kept and logged, which is what the operator can act on.
			// The EXPERIMENTAL fast-fallback mode is the exception: there the
			// verdict is learned from real connections and expires on its own.
			if !f.learnMode.Load() {
				log.F("[forwarder] %s(%d) reaches %s maxfailures: %d (no %s probe configured, capability kept)",
					f.addr, f.Priority(), fam, f.MaxFailures(), fam)
				return
			}
			log.F("[forwarder] %s(%d) reaches %s maxfailures: %d (learned from connections, no %s probe)",
				f.addr, f.Priority(), fam, f.MaxFailures(), fam)
			f.SetLearnedFamilyBad(fam)
			// The counter that just fired must be able to reach the threshold
			// again after the cooldown expires: leaving it at maxfailures makes
			// every later increment maxfailures+1 and the equality check below
			// never fires a second time.
			f.families[idx].failures.Store(0)
			return
		}
		log.F("[forwarder] %s(%d) reaches %s maxfailures: %d",
			f.addr, f.Priority(), fam, f.MaxFailures())
		f.SetFamilyStatus(fam, familyStatusBad)
	}
}

// ResetFailuresFor clears the failure count of the given family.
func (f *Forwarder) ResetFailuresFor(fam family) {
	idx := familyIndex(fam)
	if idx < 0 {
		f.failures.Store(0)
		return
	}
	f.families[idx].failures.Store(0)
}

// AddFamilyUDPHandler adds a handler for an address-family UDP change.
func (f *Forwarder) AddFamilyUDPHandler(h func(*Forwarder, family)) {
	f.familyUDPHandlers = append(f.familyUDPHandlers, h)
}

// FamilyStatusUDP returns the UDP probe status of the given family.
func (f *Forwarder) FamilyStatusUDP(fam family) uint32 {
	idx := familyIndex(fam)
	if idx < 0 {
		return familyStatusUnknown
	}
	return f.families[idx].udpStatus.Load()
}

// FamilyUsableUDP reports whether the given family is not known to be broken for UDP.
func (f *Forwarder) FamilyUsableUDP(fam family) bool {
	if fam == familyAny {
		return f.FamilyStatusUDP(familyV4) != familyStatusBad ||
			f.FamilyStatusUDP(familyV6) != familyStatusBad
	}
	return f.FamilyStatusUDP(fam) != familyStatusBad
}

// SetFamilyStatusUDP records a UDP probe result and notifies the group.
//
// Unlike SetFamilyStatus it never touches Enabled(): a forwarder with no UDP
// path is still a perfectly good TCP forwarder, and disabling it here would
// take TCP traffic down with it.
func (f *Forwarder) SetFamilyStatusUDP(fam family, status uint32) {
	idx := familyIndex(fam)
	if idx < 0 {
		return
	}

	old := f.families[idx].udpStatus.Swap(status)
	if old == status {
		return
	}

	if status == familyStatusOK {
		f.families[idx].udpFailures.Store(0)
	}

	for _, h := range f.familyUDPHandlers {
		h(f, fam)
	}
}

// SetFamilyLatencyUDP records the latency measured for the given family.
func (f *Forwarder) SetFamilyLatencyUDP(fam family, latency int64) {
	idx := familyIndex(fam)
	if idx < 0 {
		return
	}
	f.families[idx].udpLatency.Store(latency)
}

// LatencyForUDP returns the UDP latency measured for the given family.
func (f *Forwarder) LatencyForUDP(fam family) int64 {
	idx := familyIndex(fam)
	if idx < 0 {
		return f.Latency()
	}
	return f.families[idx].udpLatency.Load()
}

// IncFailuresForUDP increases the UDP failure count of the given family by 1.
//
// It is deliberately independent of familyMode: even a group with no family
// check configured must not let UDP failures reach the global counter that
// disables a forwarder for TCP. It also never marks a family unavailable on its
// own: with no UDP probe for that family nothing could ever clear the verdict,
// so a transient streak would silently remove the forwarder from the UDP lists
// until the process restarts.
func (f *Forwarder) IncFailuresForUDP(fam family) {
	idx := familyIndex(fam)
	if idx < 0 {
		// A domain target has no family to attribute the failure to; counting it
		// against a family would be a guess.
		return
	}

	failures := f.families[idx].udpFailures.Add(1)
	if f.MaxFailures() == 0 {
		return
	}

	if failures == f.MaxFailures() {
		if !f.FamilyProbed(fam, true) {
			log.F("[forwarder] %s(%d) reaches %s UDP maxfailures: %d (no %s UDP probe configured, capability kept)",
				f.addr, f.Priority(), fam, f.MaxFailures(), fam)
			return
		}
		log.F("[forwarder] %s(%d) reaches %s UDP maxfailures: %d",
			f.addr, f.Priority(), fam, f.MaxFailures())
		f.SetFamilyStatusUDP(fam, familyStatusBad)
	}
}

// ResetFailuresForUDP clears the UDP failure count of the given family.
func (f *Forwarder) ResetFailuresForUDP(fam family) {
	idx := familyIndex(fam)
	if idx < 0 {
		return
	}
	f.families[idx].udpFailures.Store(0)
}

// Enable the forwarder.
func (f *Forwarder) Enable() {
	if f.disabled.CompareAndSwap(1, 0) {
		for _, h := range f.handlers {
			h(f)
		}
	}
	f.failures.Store(0)
}

// Disable the forwarder.
func (f *Forwarder) Disable() {
	if f.disabled.CompareAndSwap(0, 1) {
		for _, h := range f.handlers {
			h(f)
		}
	}
}

// Enabled returns the status of forwarder.
func (f *Forwarder) Enabled() bool {
	return !isTrue(f.disabled.Load())
}

func isTrue(n uint32) bool {
	return n&1 == 1
}

// Priority returns the priority of forwarder.
func (f *Forwarder) Priority() uint32 {
	return f.priority.Load()
}

// SetPriority sets the priority of forwarder.
func (f *Forwarder) SetPriority(l uint32) {
	f.priority.Store(l)
}

// MaxFailures returns the maxFailures of forwarder.
func (f *Forwarder) MaxFailures() uint32 {
	return f.maxFailures.Load()
}

// SetMaxFailures sets the maxFailures of forwarder.
func (f *Forwarder) SetMaxFailures(l uint32) {
	f.maxFailures.Store(l)
}

// Latency returns the latency of forwarder.
func (f *Forwarder) Latency() int64 {
	return f.latency.Load()
}

// SetLatency sets the latency of forwarder.
func (f *Forwarder) SetLatency(l int64) {
	f.latency.Store(l)
}
