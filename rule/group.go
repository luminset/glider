package rule

import (
	"errors"
	"hash/fnv"
	"net"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/nadoo/glider/pkg/log"
	"github.com/nadoo/glider/proxy"
)

// FwdrGroup is a forwarder group.
type FwdrGroup struct {
	name      string
	config    *Strategy
	fwdrs     []*Forwarder
	avail     []*Forwarder // available forwarders for any destination
	avail4    []*Forwarder // available forwarders for IPv4 destinations
	avail6    []*Forwarder // available forwarders for IPv6 destinations
	availUDP  []*Forwarder // UDP-capable forwarders for any destination
	avail4UDP []*Forwarder // UDP-capable forwarders for IPv4 destinations
	avail6UDP []*Forwarder // UDP-capable forwarders for IPv6 destinations
	mu        sync.RWMutex
	index     atomic.Uint32
	index4    atomic.Uint32
	index6    atomic.Uint32
	indexUDP  atomic.Uint32
	index4UDP atomic.Uint32
	index6UDP atomic.Uint32
	priority  atomic.Uint32
	priority4 atomic.Uint32
	priority6 atomic.Uint32

	// famMode records whether experimental family-aware routing is active. When
	// it is false the group dispatches from the single `avail` list with the
	// single `index` counter, exactly like the upstream code, so "familyroute
	// off" really means the old path and not just "probes are ignored".
	famMode bool

	// failFast selects the EXPERIMENTAL fast-fallback behaviour: learn family
	// verdicts from real connection failures and let Proxy.Dial answer a known
	// unusable family immediately, so the client can move on to its next
	// address (IPv4) instead of waiting for a timeout. Off by default.
	failFast bool

	// probe4/probe6/probe4UDP/probe6UDP record whether a health check actually
	// runs for that family. They are fixed at construction time, because a
	// family nobody probes can only be marked broken by dial failures and can
	// never be marked healthy again - see SupportsFamily.
	probe4    bool
	probe6    bool
	probe4UDP bool
	probe6UDP bool

	// checkOff mirrors the conditions under which Check() refuses to run any
	// health check. Every forwarder then stays disabled by design, so the
	// "no available forwarder" log has to stay quiet - see nextDialer.
	checkOff bool
}

// NewFwdrGroup returns a new forward group.
func NewFwdrGroup(rulePath string, s []string, c *Strategy) *FwdrGroup {
	var fwdrs []*Forwarder
	for _, chain := range s {
		fwdr, err := ForwarderFromURL(chain, c.IntFace,
			time.Duration(c.DialTimeout)*time.Second, time.Duration(c.RelayTimeout)*time.Second)
		if err != nil {
			log.Fatal(err)
		}
		fwdr.SetMaxFailures(uint32(c.MaxFailures))
		fwdrs = append(fwdrs, fwdr)
	}

	if len(fwdrs) == 0 {
		// direct forwarder
		direct, err := DirectForwarder(c.IntFace,
			time.Duration(c.DialTimeout)*time.Second, time.Duration(c.RelayTimeout)*time.Second)
		if err != nil {
			log.Fatal(err)
		}
		fwdrs = append(fwdrs, direct)
		c.Strategy = "rr"
	}

	name := strings.TrimSuffix(filepath.Base(rulePath), filepath.Ext(rulePath))
	return newFwdrGroup(name, fwdrs, c)
}

// newFwdrGroup returns a new FwdrGroup.
func newFwdrGroup(name string, fwdrs []*Forwarder, c *Strategy) *FwdrGroup {
	p := &FwdrGroup{name: name, fwdrs: fwdrs, config: c}
	slices.SortFunc(p.fwdrs, func(a, b *Forwarder) int {
		switch {
		case a.Priority() > b.Priority():
			return -1
		case a.Priority() < b.Priority():
			return 1
		default:
			return 0
		}
	})

	p.init()

	// if there're more than 1 forwarders, we care about the strategy.
	if count := len(fwdrs); count > 1 {
		switch c.Strategy {
		case "rr":
			log.F("[strategy] %s: %d forwarders forward in round robin mode.", name, count)
		case "ha":
			log.F("[strategy] %s: %d forwarders forward in high availability mode.", name, count)
		case "lha":
			log.F("[strategy] %s: %d forwarders forward in latency based high availability mode.", name, count)
		case "dh":
			log.F("[strategy] %s: %d forwarders forward in destination hashing mode.", name, count)
		default:
			log.F("[strategy] %s: not supported forward mode '%s', use round robin mode for %d forwarders.", name, c.Strategy, count)
		}
	}

	familyMode := c.familyMode()
	failFast := c.familyFailFast()
	p.famMode = familyMode
	p.failFast = failFast
	p.probe4 = familyMode && c.v4CheckTarget() != ""
	p.probe6 = familyMode && familyCheckEnabled(c.Check6)
	p.probe4UDP = familyMode && familyCheckEnabled(c.Check4UDP)
	p.probe6UDP = familyMode && familyCheckEnabled(c.Check6UDP)

	if familyMode {
		log.F("[group] %s: EXPERIMENTAL family-aware routing ENABLED (familyroute=on); probe results may affect route selection, UDP gating and AAAA suppression", name)
		if failFast {
			log.F("[group] %s: EXPERIMENTAL family fast-fallback ENABLED (familyfailfast=on); learned %s cooldown, upstream pre-answer peek %s",
				name, learnedBadCooldown, upstreamProbeWait)
		}
	} else if c.familyCheckConfigured() {
		log.F("[group] %s: EXPERIMENTAL family-aware routing is DISABLED by default; check4/check6/check4udp/check6udp ignored until familyroute=on is set", name)
	}
	if c.familyFailFastOn() && !familyMode {
		log.F("[group] %s: familyfailfast=on ignored (requires familyroute=on and at least one check* key)", name)
	}

	// Same two conditions Check() bails out on in the non-family path.
	p.checkOff = !familyMode && (len(fwdrs) == 1 || !familyCheckEnabled(c.Check))

	for _, f := range fwdrs {
		f.SetGroup(name)
		f.SetFamilyMode(familyMode)
		f.SetLearnMode(failFast)
		f.AddHandler(p.onStatusChanged)
		f.AddFamilyHandler(p.onFamilyChanged)
		f.AddFamilyUDPHandler(p.onFamilyUDPChanged)
	}

	return p
}

// familyCheckEnabled reports whether a family check value asks for probing.
// "disable" is the documented way to turn a check off, and it must not switch
// the group into family mode on its own.
func familyCheckEnabled(v string) bool {
	v = strings.TrimSpace(v)
	return v != "" && !strings.EqualFold(v, "disable")
}

// familyRouteOn reports whether the EXPERIMENTAL family-aware routing feature
// was explicitly enabled. It is off by default; configuring check4/check6/
// check4udp/check6udp alone must never change routing behaviour.
func (c *Strategy) familyRouteOn() bool {
	return strings.EqualFold(strings.TrimSpace(c.FamilyRoute), "on")
}

// familyCheckConfigured reports whether any per-family probe key is present.
func (c *Strategy) familyCheckConfigured() bool {
	return familyCheckEnabled(c.Check4) || familyCheckEnabled(c.Check6) ||
		familyCheckEnabled(c.Check4UDP) || familyCheckEnabled(c.Check6UDP)
}

// familyMode reports whether this group routes by address family. EXPERIMENTAL:
// requires both the master switch (familyroute=on) and at least one probe.
func (c *Strategy) familyMode() bool {
	return c.familyRouteOn() && c.familyCheckConfigured()
}

// v4CheckTarget returns the check config used for IPv4 TCP probes: check4 when
// it is set, otherwise the generic check only if it is an explicit IPv4
// literal. A domain check is not a valid IPv4 probe: the resolver may choose
// AAAA and make a working IPv4 path look broken.
func (c *Strategy) v4CheckTarget() string {
	if v := strings.TrimSpace(c.Check4); v != "" {
		if familyCheckEnabled(v) {
			return v
		}
		return ""
	}
	if familyCheckEnabled(c.Check) && checkTargetIsIPv4Literal(c.Check) {
		return c.Check
	}
	return ""
}

// Dial connects to the address addr on the network net.
func (p *FwdrGroup) Dial(network, addr string) (net.Conn, proxy.Dialer, error) {
	nd := p.NextDialer(addr)
	c, err := nd.Dial(network, addr)
	return c, nd, err
}

// DialUDP connects to the given address.
func (p *FwdrGroup) DialUDP(network, addr string) (pc net.PacketConn, dialer proxy.UDPDialer, err error) {
	nd := p.NextDialerUDP(addr)
	pc, err = nd.DialUDP(network, addr)
	return pc, nd, err
}

// NextDialer returns the next dialer.
func (p *FwdrGroup) NextDialer(dstAddr string) proxy.Dialer {
	return p.nextDialer(dstAddr, false)
}

// NextDialerUDP returns the next dialer for UDP traffic.
//
// UDP gets its own answer on purpose: a forwarder that carries TCP perfectly
// well may have no UDP path at all (a plain http/socks4/tcp upstream returns
// ErrNotSupported, and a socks5 upstream may refuse UDP ASSOCIATE). Picking a
// TCP-capable forwarder for UDP is how a working proxy turns into a black hole
// for DNS-over-UDP and game traffic, so the UDP probe results are what select
// here, not the TCP ones.
func (p *FwdrGroup) NextDialerUDP(dstAddr string) proxy.Dialer {
	return p.nextDialer(dstAddr, true)
}

func (p *FwdrGroup) nextDialer(dstAddr string, udp bool) *Forwarder {
	p.mu.RLock()
	defer p.mu.RUnlock()

	fam := targetFamily(dstAddr)
	avail, index := p.avail, &p.index
	fallback := &p.index
	if udp {
		// UDP keeps its per-family lists even with familyroute off: this is about
		// transport capability ("can this forwarder carry UDP at all"), not about
		// probing, and it is what stops one flaky UDP path from black-holing DNS.
		avail, index, fallback = p.availUDP, &p.indexUDP, &p.indexUDP
		switch fam {
		case familyV4:
			avail, index = p.avail4UDP, &p.index4UDP
		case familyV6:
			avail, index = p.avail6UDP, &p.index6UDP
		}
	} else if p.famMode {
		switch fam {
		case familyV4:
			avail, index = p.avail4, &p.index4
		case familyV6:
			avail, index = p.avail6, &p.index6
		}
	}

	if len(avail) == 0 {
		// Every forwarder of this group is disabled, and traffic is about to be
		// sent to one anyway. Silent before, which made "all my proxies are down"
		// indistinguishable from a slow network - but equally misleading the
		// other way round when health checking is switched off, where "disabled"
		// is the configured state and saying so on every connection is a flood.
		fwdr := p.fwdrs[fallback.Add(1)%uint32(len(p.fwdrs))]
		if !p.checkOff {
			logFam := fam
			if !udp && !p.famMode {
				logFam = familyAny
			}
			if logFam == familyAny && !udp {
				log.F("[group] %s: no available forwarder, using disabled one %s", p.name, fwdr.Addr())
			} else {
				log.F("[group] %s: no available %s forwarder, using disabled one %s",
					p.name, kindOf(logFam, udp), fwdr.Addr())
			}
		}
		return fwdr
	}

	return p.schedule(avail, dstAddr, fam, index, udp)
}

// kindOf names a family/transport combination for log lines.
func kindOf(fam family, udp bool) string {
	if udp {
		return fam.String() + " UDP"
	}
	return fam.String()
}

// Priority returns the active priority of dialer.
func (p *FwdrGroup) Priority() uint32 { return p.priority.Load() }

// SetPriority sets the active priority of daler.
func (p *FwdrGroup) SetPriority(pri uint32) { p.priority.Store(pri) }

// init traverses p.fwdrs and rebuilds the per-family available slices.
func (p *FwdrGroup) init() {
	var priority uint32
	p.avail, priority = p.buildAvail(familyAny, false)
	p.SetPriority(priority)

	p.avail4, priority = p.buildAvail(familyV4, false)
	p.priority4.Store(priority)

	p.avail6, priority = p.buildAvail(familyV6, false)
	p.priority6.Store(priority)

	// The UDP lists carry no priority of their own: nothing in the UDP path
	// reads a group priority back (the family checkers iterate every forwarder),
	// so only membership matters here.
	p.availUDP, _ = p.buildAvail(familyAny, true)
	p.avail4UDP, _ = p.buildAvail(familyV4, true)
	p.avail6UDP, _ = p.buildAvail(familyV6, true)
}

// buildAvail returns the forwarders that can serve the given family, keeping
// the same priority tiering as the original single-list implementation.
func (p *FwdrGroup) buildAvail(fam family, udp bool) ([]*Forwarder, uint32) {
	var priority uint32
	for _, f := range p.fwdrs {
		if f.Enabled() && f.usableFor(fam, udp) {
			priority = f.Priority()
			break
		}
	}

	var avail []*Forwarder
	for _, f := range p.fwdrs {
		if f.Enabled() && f.usableFor(fam, udp) && f.Priority() >= priority {
			avail = append(avail, f)
		}
	}

	if len(avail) == 0 {
		// no available forwarders, set priority to 0 to check all forwarders in check func
		priority = 0
	}

	return avail, priority
}

// SupportsFamily reports whether the group may still serve the given family.
// Unknown probe results count as usable so that the first request is not
// blocked before the initial health check completes.
func (p *FwdrGroup) SupportsFamily(fam family) bool {
	return p.supportsFamily(fam, false)
}

// SupportsFamilyUDP reports whether the group may still serve UDP traffic for
// the given family.
func (p *FwdrGroup) SupportsFamilyUDP(fam family) bool {
	return p.supportsFamily(fam, true)
}

func (p *FwdrGroup) supportsFamily(fam family, udp bool) bool {
	p.mu.RLock()
	defer p.mu.RUnlock()

	if fam == familyAny {
		return len(p.fwdrs) > 0
	}

	// Nobody probes this family, so its status can only ever be moved to
	// "unavailable" by dial failures, and nothing can ever move it back. Saying
	// "no" here would turn three unlucky dials into a permanent verdict - and
	// for IPv6 that verdict also suppresses AAAA answers in the dns server,
	// which takes the whole family offline instead of one forwarder.
	//
	// The EXPERIMENTAL fast-fallback mode is the exception: learned verdicts
	// carry a cooldown, so they can safely take part in the check below.
	if !p.probed(fam, udp) && !p.failFast {
		return len(p.fwdrs) > 0
	}

	var avail []*Forwarder
	switch {
	case udp && fam == familyV4:
		avail = p.avail4UDP
	case udp && fam == familyV6:
		avail = p.avail6UDP
	case fam == familyV4:
		avail = p.avail4
	default:
		avail = p.avail6
	}
	if len(avail) > 0 {
		return true
	}

	for _, f := range p.fwdrs {
		if f.statusFor(fam, udp) == familyStatusUnknown {
			return true
		}
	}
	return false
}

// refreshLearned lifts expired learned verdicts and rebuilds the available
// lists. It is called before a routing decision, outside init(), so the group
// lock is never re-entered from a member lookup.
func (p *FwdrGroup) refreshLearned() {
	if !p.failFast {
		return
	}
	for _, f := range p.fwdrs {
		for _, fam := range []family{familyV4, familyV6} {
			if f.ExpireLearnedBad(fam) {
				p.onFamilyChanged(f, fam)
			}
		}
	}
}

// ReportFailure attributes a real relay failure to the destination's address
// family. It is a no-op outside the EXPERIMENTAL fast-fallback mode, so the
// established Record behaviour is untouched. A domain target has no family to
// attribute the failure to and is deliberately ignored.
func (p *FwdrGroup) ReportFailure(dialer proxy.Dialer, addr string) {
	if !p.failFast {
		return
	}
	fwdr, ok := dialer.(*Forwarder)
	if !ok {
		return
	}
	if fam := targetFamily(addr); fam != familyAny {
		fwdr.IncRelayFailuresFor(fam)
	}
}

// probed reports whether a health check runs for the given family.
func (p *FwdrGroup) probed(fam family, udp bool) bool {
	switch {
	case udp && fam == familyV4:
		return p.probe4UDP
	case udp && fam == familyV6:
		return p.probe6UDP
	case fam == familyV4:
		return p.probe4
	case fam == familyV6:
		return p.probe6
	}
	return true
}

// onStatusChanged will be called when fwdr's status changed.
func (p *FwdrGroup) onStatusChanged(fwdr *Forwarder) {
	p.mu.Lock()
	defer p.mu.Unlock()

	enabled := fwdr.Enabled()
	p.init()

	nEnabled := 0
	for _, f := range p.fwdrs {
		if f.Enabled() {
			nEnabled++
		}
	}

	from, to := "DISABLED", "ENABLED"
	if !enabled {
		from, to = "ENABLED", "DISABLED"
	}
	log.F("[group] %s: %s(%d) changed status from %s to %s (%d of %d forwarders enabled, %d available)",
		p.name, fwdr.Addr(), fwdr.Priority(), from, to, nEnabled, len(p.fwdrs), len(p.avail))
}

// onFamilyChanged will be called when a forwarder's family capability changes.
func (p *FwdrGroup) onFamilyChanged(fwdr *Forwarder, fam family) {
	p.mu.Lock()
	defer p.mu.Unlock()

	p.init()

	log.F("[group] %s: %s(%d) %s capability: %s",
		p.name, fwdr.Addr(), fwdr.Priority(), fam, familyStatusString(fwdr.FamilyStatus(fam)))
}

// onFamilyUDPChanged will be called when a forwarder's UDP capability for a
// family changes. It rebuilds the UDP available lists; the TCP ones are left
// untouched on purpose, because a UDP verdict says nothing about TCP.
func (p *FwdrGroup) onFamilyUDPChanged(fwdr *Forwarder, fam family) {
	p.mu.Lock()
	defer p.mu.Unlock()

	p.init()

	log.F("[group] %s: %s(%d) %s UDP capability: %s",
		p.name, fwdr.Addr(), fwdr.Priority(), fam, familyStatusString(fwdr.FamilyStatusUDP(fam)))
}

// Check runs the forwarder checks.
func (p *FwdrGroup) Check() {
	timeout := time.Duration(p.config.CheckTimeout) * time.Second

	if !p.config.familyMode() {
		if len(p.fwdrs) == 1 {
			log.F("[group] %s: only 1 forwarder found, disable health checking", p.name)
			return
		}

		checker, err := newChecker(p.config.Check, timeout)
		if err != nil {
			log.F("[group] %s: parse check config error: %s, disable health checking", p.name, err)
			return
		}

		log.F("[group] %s: using check config: %s", p.name, p.config.Check)
		for i := range p.fwdrs {
			go proxy.Guard("group-check", func() { p.check(p.fwdrs[i], checker) })
		}
		return
	}

	var checker4, checker6, checker4UDP, checker6UDP Checker

	check4 := p.config.v4CheckTarget()
	if check4 != "" {
		var err error
		if checker4, err = newChecker(check4, timeout); err != nil {
			log.F("[group] %s: parse check4 config error: %s", p.name, err)
			checker4 = nil
		}
	}

	if familyCheckEnabled(p.config.Check6) {
		var err error
		if checker6, err = newChecker(p.config.Check6, timeout); err != nil {
			log.F("[group] %s: parse check6 config error: %s", p.name, err)
			checker6 = nil
		}
	}

	if familyCheckEnabled(p.config.Check4UDP) {
		var err error
		if checker4UDP, err = newUDPCheckerFromConfig(p.config.Check4UDP, timeout); err != nil {
			log.F("[group] %s: parse check4udp config error: %s", p.name, err)
			checker4UDP = nil
		}
	}

	if familyCheckEnabled(p.config.Check6UDP) {
		var err error
		if checker6UDP, err = newUDPCheckerFromConfig(p.config.Check6UDP, timeout); err != nil {
			log.F("[group] %s: parse check6udp config error: %s", p.name, err)
			checker6UDP = nil
		}
	}

	if checker4 == nil && checker6 == nil && checker4UDP == nil && checker6UDP == nil {
		log.F("[group] %s: no usable family check config, disable health checking", p.name)
		return
	}

	log.F("[group] %s: EXPERIMENTAL family checks: check4=%s, check6=%s, check4udp=%s, check6udp=%s",
		p.name, check4, p.config.Check6, p.config.Check4UDP, p.config.Check6UDP)

	if checker4 != nil && !strings.HasPrefix(strings.TrimSpace(check4), "file://") && !checkTargetIsIPv4Literal(check4) {
		log.Printf("[group] %s: WARNING: check4=%q is not an IPv4 literal; the upstream resolves it, so the probe may test IPv6 or a mixed path and does not prove IPv4 works",
			p.name, check4)
	}
	if checker6 != nil && !strings.HasPrefix(strings.TrimSpace(p.config.Check6), "file://") && !checkTargetIsIPv6Literal(p.config.Check6) {
		log.Printf("[group] %s: WARNING: check6=%q is not an IPv6 literal; it can succeed over IPv4 and mark IPv6 available without ever testing it",
			p.name, p.config.Check6)
	}

	// A family in family mode with no checker of its own is a trap worth naming:
	// its status can only be pushed to "unavailable" by dial failures and
	// nothing will ever push it back.
	for _, w := range []struct {
		on     bool
		kind   string
		hinted bool
	}{
		{checker4 != nil, "IPv4", false},
		{checker6 != nil, "IPv6", true},
		{checker4UDP != nil, "IPv4 UDP", true},
		{checker6UDP != nil, "IPv6 UDP", true},
	} {
		if !w.on && w.hinted {
			log.F("[group] %s: no %s check configured, its capability is only learned from dial failures and never re-probed",
				p.name, w.kind)
		}
	}

	for i := range p.fwdrs {
		// Tell the forwarder which verdicts a probe will ever revisit. Without
		// this it would treat "three dials failed" as if it were a probe result
		// and park a family in "unavailable" forever.
		p.fwdrs[i].SetFamilyProbed(familyV4, false, checker4 != nil)
		p.fwdrs[i].SetFamilyProbed(familyV6, false, checker6 != nil)
		p.fwdrs[i].SetFamilyProbed(familyV4, true, checker4UDP != nil)
		p.fwdrs[i].SetFamilyProbed(familyV6, true, checker6UDP != nil)

		if checker4 != nil {
			go proxy.Guard("group-check4", func() { p.checkFamily(p.fwdrs[i], checker4, familyV4, false) })
		}
		if checker6 != nil {
			go proxy.Guard("group-check6", func() { p.checkFamily(p.fwdrs[i], checker6, familyV6, false) })
		}
		if checker4UDP != nil {
			go proxy.Guard("group-check4udp", func() { p.checkFamily(p.fwdrs[i], checker4UDP, familyV4, true) })
		}
		if checker6UDP != nil {
			go proxy.Guard("group-check6udp", func() { p.checkFamily(p.fwdrs[i], checker6UDP, familyV6, true) })
		}
	}
}

func (p *FwdrGroup) check(fwdr *Forwarder, checker Checker) {
	wait := uint8(0)
	intval := time.Duration(p.config.CheckInterval) * time.Second

	for {
		time.Sleep(intval * time.Duration(wait))

		// check all forwarders at least one time
		if wait > 0 && (fwdr.Priority() < p.Priority()) {
			continue
		}

		if fwdr.Enabled() && p.config.CheckDisabledOnly {
			continue
		}

		elapsed, err := checker.Check(fwdr)
		if err != nil {
			if errors.Is(err, proxy.ErrNotSupported) {
				fwdr.SetMaxFailures(0)
				log.F("[check] %s: %s(%d), %s, stop checking", p.name, fwdr.Addr(), fwdr.Priority(), err)
				fwdr.Enable()
				break
			}

			wait++
			if wait > 16 {
				wait = 16
			}

			log.F("[check] %s: %s(%d), FAILED. error: %s", p.name, fwdr.Addr(), fwdr.Priority(), err)
			fwdr.Disable()
			continue
		}

		wait = 1
		p.setLatency(fwdr, elapsed)
		log.F("[check] %s: %s(%d), SUCCESS. Elapsed: %dms, Latency: %dms.",
			p.name, fwdr.Addr(), fwdr.Priority(), elapsed.Milliseconds(), time.Duration(fwdr.Latency()).Milliseconds())
		fwdr.Enable()
	}
}

func (p *FwdrGroup) setLatency(fwdr *Forwarder, elapsed time.Duration) {
	newLatency := int64(elapsed)
	if cnt := p.config.CheckLatencySamples; cnt > 1 {
		if lastLatency := fwdr.Latency(); lastLatency > 0 {
			newLatency = (lastLatency*(int64(cnt)-1) + int64(elapsed)) / int64(cnt)
		}
	}
	fwdr.SetLatency(newLatency)
}

// schedule selects a forwarder from the given available slice.
func (p *FwdrGroup) schedule(avail []*Forwarder, dstAddr string, fam family, index *atomic.Uint32, udp bool) *Forwarder {
	switch p.config.Strategy {
	case "ha":
		return avail[0]
	case "lha":
		return p.scheduleLHA(avail, fam, udp)
	case "dh":
		return p.scheduleDH(avail, dstAddr)
	default:
		return avail[index.Add(1)%uint32(len(avail))]
	}
}

// Latency based High Availability.
func (p *FwdrGroup) scheduleLHA(avail []*Forwarder, fam family, udp bool) *Forwarder {
	// Outside family mode only the generic check runs, and it records its
	// measurement in the forwarder's global slot; the per-family slots are never
	// written. Reading them unconditionally made lha compare 0 against 0 for
	// every literal-IP destination, so it always returned avail[0] - a silent
	// downgrade to "first forwarder" for exactly the traffic that skips DNS.
	latency := func(f *Forwarder) int64 {
		var l int64
		if udp {
			l = f.LatencyForUDP(fam)
		} else {
			l = f.LatencyFor(fam)
		}
		if l == 0 && !f.FamilyMode() {
			return f.Latency()
		}
		return l
	}

	oldfwdr, newfwdr := avail[0], avail[0]
	lowest := latency(oldfwdr)
	for _, f := range avail {
		if l := latency(f); l < lowest {
			lowest = l
			newfwdr = f
		}
	}
	tolerance := int64(p.config.CheckTolerance) * int64(time.Millisecond)
	if lowest < (latency(oldfwdr) - tolerance) {
		return newfwdr
	}
	return oldfwdr
}

// Destination Hashing.
func (p *FwdrGroup) scheduleDH(avail []*Forwarder, dstAddr string) *Forwarder {
	fnv1a := fnv.New32a()
	fnv1a.Write([]byte(dstAddr))
	return avail[fnv1a.Sum32()%uint32(len(avail))]
}
