package rule

import (
	"cmp"
	"net"
	"net/netip"
	"slices"
	"strings"
	"sync"

	"github.com/nadoo/glider/pkg/log"
	"github.com/nadoo/glider/proxy"
)

type cidrRule struct {
	prefix netip.Prefix
	group  *FwdrGroup
}

// Proxy implements the proxy.Proxy interface with rule support.
type Proxy struct {
	main      *FwdrGroup
	all       []*FwdrGroup
	domainMap sync.Map
	ipMap     sync.Map
	cidrs     []cidrRule

	// resolver is only consulted by the EXPERIMENTAL fast-fallback path, to
	// recognise a domain that has AAAA answers and no A answer.
	resolver *familyResolver
}

// NewProxy returns a new rule proxy.
func NewProxy(mainForwarders []string, mainStrategy *Strategy, rules []*Config) *Proxy {
	rd := &Proxy{main: NewFwdrGroup("main", mainForwarders, mainStrategy), resolver: newFamilyResolver()}
	cidrGroups := make(map[netip.Prefix]*FwdrGroup)

	for _, r := range rules {
		group := NewFwdrGroup(r.RulePath, r.Forward, &r.Strategy)
		rd.all = append(rd.all, group)

		for _, domain := range r.Domain {
			rd.domainMap.Store(normalizeDomain(domain), group)
		}

		for _, s := range r.IP {
			ip, err := netip.ParseAddr(s)
			if err != nil {
				log.F("[rule] parse ip error: %s", err)
				continue
			}
			rd.ipMap.Store(ip.Unmap(), group)
		}

		for _, s := range r.CIDR {
			cidr, err := netip.ParsePrefix(s)
			if err != nil {
				log.F("[rule] parse cidr error: %s", err)
				continue
			}
			cidrGroups[normalizePrefix(cidr)] = group
		}
	}

	rd.cidrs = make([]cidrRule, 0, len(cidrGroups))
	for prefix, group := range cidrGroups {
		rd.cidrs = append(rd.cidrs, cidrRule{prefix: prefix, group: group})
	}
	slices.SortFunc(rd.cidrs, func(a, b cidrRule) int {
		if c := cmp.Compare(b.prefix.Bits(), a.prefix.Bits()); c != 0 {
			return c
		}
		return a.prefix.Addr().Compare(b.prefix.Addr())
	})

	// Named "direct" (the same key it is stored under below) so that logs can
	// tell this fallback group apart from the main one.
	direct := NewFwdrGroup("direct", nil, mainStrategy)
	rd.domainMap.Store("direct", direct)

	// if there's any forwarder defined in main config, make sure they will be accessed directly.
	if len(mainForwarders) > 0 {
		for _, f := range rd.main.fwdrs {
			addr, _, _ := strings.Cut(f.addr, ",")
			host, _, _ := net.SplitHostPort(addr)
			if host == "" {
				// f.addr carries no port, so there is no domain to map.
				continue
			}
			if _, err := netip.ParseAddr(host); err != nil {
				rd.domainMap.Store(normalizeDomain(host), direct)
			}
		}
	}

	return rd
}

// Dial dials to targer addr and return a conn.
//
// EXPERIMENTAL family-aware routing: a probe verdict is advisory only. When a
// probed family has no available forwarder we log and continue; returning an
// error here used to make a literal-IP connection fail before any dial was
// attempted, even though the disabled fallback would have worked.
//
// EXPERIMENTAL fast-fallback (familyfailfast=on, off by default) adds the
// opposite answer for a family whose unusability was learned from *real*
// connection failures: a fast negative reply instead of an optimistic success
// that only fails seconds later. That is what lets a client with an address
// list (Happy Eyeballs) move on to IPv4 immediately.
func (p *Proxy) Dial(network, addr string) (net.Conn, proxy.Dialer, error) {
	group := p.findDialer(addr)
	group.refreshLearned()
	fam := targetFamily(addr)

	if !group.failFast {
		// Established behaviour: advisory gate, always dial.
		if fam != familyAny && !group.SupportsFamily(fam) {
			log.F("[rule] %s %s: no %s-capable forwarder (EXPERIMENTAL family routing, fail-open); trying group anyway",
				group.name, addr, fam)
		}
		return group.Dial(network, addr)
	}

	// Fast negative answers. These only fire on a learned (cooldown-backed)
	// verdict, never on a bare probe miss, so a temporarily unreachable check
	// target cannot black-hole a working family.
	if fam == familyV6 && !group.SupportsFamily(familyV6) {
		log.F("[rule] %s %s: no IPv6-capable forwarder (EXPERIMENTAL fast-fallback); answering immediately so the client can try IPv4",
			group.name, addr)
		return nil, group.NextDialer(addr), familyUnavailable(addr, fam,
			"no IPv6-capable forwarder, learned from connection failures")
	}
	if fam == familyAny && p.aaaaOnlyUnroutable(group, addr) {
		log.F("[rule] %s %s: AAAA-only destination and no IPv6-capable forwarder (EXPERIMENTAL fast-fallback); answering immediately",
			group.name, addr)
		return nil, group.NextDialer(addr), familyUnavailable(addr, familyV6,
			"AAAA-only destination and no IPv6-capable forwarder")
	}

	c, nd, err := group.Dial(network, addr)
	if err != nil {
		return c, nd, err
	}

	// Some upstream proxies answer CONNECT with 200 before discovering they
	// have no route to an IPv6 target, then close the tunnel. Peek before we
	// tell the client "success": if the upstream is already gone, fail now and
	// record the family, instead of letting the client wait 5-6 seconds.
	if p.probeNeeded(group, addr, fam) {
		// Dialers that do not buffer their reads (direct, socks5, ...) still
		// need a non-consuming peek. Wrapping is safe: proxy.Relay unwraps
		// *proxy.Conn in underlyingWriter, and Peek never consumes bytes.
		if _, ok := c.(interface{ Peek(int) ([]byte, error) }); !ok {
			c = proxy.NewConn(c)
		}
		if upstreamClosed(c, upstreamProbeWait) {
			c.Close()
			group.ReportFailure(nd, addr)
			log.F("[rule] %s %s: upstream closed the %s connection before any data (EXPERIMENTAL fast-fallback); answering immediately",
				group.name, addr, fam)
			return nil, nd, familyUnavailable(addr, fam, "upstream closed the connection before any data")
		}
	}
	return c, nd, nil
}

// aaaaOnlyUnroutable reports whether addr is a domain with only AAAA answers
// while its group has no usable IPv6 forwarder. Resolution is advisory: any
// error or a dual-stack answer leaves routing unchanged.
func (p *Proxy) aaaaOnlyUnroutable(group *FwdrGroup, addr string) bool {
	if group.SupportsFamily(familyV6) {
		return false
	}
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		host = addr
	}
	return p.resolver.onlyAAAA(host)
}

// probeNeeded decides whether a fresh upstream connection should be peeked
// before the optimistic success reply. Only IPv6-shaped traffic is inspected,
// so ordinary IPv4 requests pay no extra latency.
func (p *Proxy) probeNeeded(group *FwdrGroup, addr string, fam family) bool {
	if fam == familyV6 {
		return true
	}
	if fam != familyAny {
		return false
	}
	// A domain that resolves to AAAA only is IPv6-shaped even though
	// targetFamily calls it "any": the upstream, not glider, resolves it.
	return p.aaaaOnlyUnroutable(group, addr)
}

// ReportFailure implements proxy.FailureReporter. It attributes a real relay
// failure to the destination's address family so the group can learn that an
// upstream has no usable IPv6 path.
func (p *Proxy) ReportFailure(dialer proxy.Dialer, addr string) {
	p.findDialer(addr).ReportFailure(dialer, addr)
}

// FastFallbackEnabled implements proxy.FastFallbackAware so tunnel servers
// switch to RelayTunnel, which notices a silent upstream close that Copy
// would otherwise report as a clean EOF.
func (p *Proxy) FastFallbackEnabled() bool {
	if p.main.failFast {
		return true
	}
	for _, g := range p.all {
		if g.failFast {
			return true
		}
	}
	return false
}

// DialUDP connects to the given address via the proxy.
//
// EXPERIMENTAL family-aware routing: same advisory gate as Dial. A UDP probe
// failure must not turn a working literal-IP UDP destination into an immediate
// error before the group gets a chance to use its disabled fallback.
func (p *Proxy) DialUDP(network, addr string) (pc net.PacketConn, dialer proxy.UDPDialer, err error) {
	group := p.findDialer(addr)
	group.refreshLearned()
	// Gate on the UDP capability, not the TCP one: a forwarder that carries TCP
	// can still be a black hole for UDP.
	if fam := targetFamily(addr); fam != familyAny && !group.SupportsFamilyUDP(fam) {
		if group.failFast {
			log.F("[rule] %s %s: no %s UDP-capable forwarder (EXPERIMENTAL fast-fallback); answering immediately",
				group.name, addr, fam)
			var ud proxy.UDPDialer
			if d, ok := group.NextDialerUDP(addr).(proxy.UDPDialer); ok {
				ud = d
			}
			return nil, ud, familyUnavailable(addr, fam,
				"no UDP-capable forwarder for this family")
		}
		log.F("[rule] %s %s: no %s UDP-capable forwarder (EXPERIMENTAL family routing, fail-open); trying group anyway",
			group.name, addr, fam)
	}
	return group.DialUDP(network, addr)
}

// SupportsIPv6For reports whether the group selected for dst has any usable
// IPv6 forwarder. It is used by the DNS server to suppress AAAA answers when
// there is no way to carry IPv6 traffic.
func (p *Proxy) SupportsIPv6For(dst string) bool {
	group := p.findDialer(dst)
	group.refreshLearned()
	return group.SupportsFamily(familyV6)
}

// findDialer returns a dialer by dstAddr according to rule.
func (p *Proxy) findDialer(dstAddr string) *FwdrGroup {
	host, _, err := net.SplitHostPort(dstAddr)
	if err != nil {
		return p.main
	}

	if ip, err := netip.ParseAddr(host); err == nil {
		ip = ip.Unmap()
		// A link-local destination always carries a zone ("fe80::1%12"): the
		// zone is an interface selector, not part of the address. netip's
		// Prefix.Contains refuses zoned addresses outright, so a cidr rule such
		// as fe80::/10 would silently never match until the zone is dropped.
		if ip.Zone() != "" {
			ip = ip.WithZone("")
		}

		// check ip
		if proxy, ok := p.ipMap.Load(ip); ok {
			return proxy.(*FwdrGroup)
		}

		// check cidr (longest prefix match)
		for _, rule := range p.cidrs {
			if rule.prefix.Contains(ip) {
				return rule.group
			}
		}
	}

	// Check the full host before its parent domains so the most specific
	// matching rule wins (for example, a.example.com before example.com).
	if group, ok := p.findDomainGroup(host); ok {
		return group
	}

	return p.main
}

func normalizePrefix(p netip.Prefix) netip.Prefix {
	if p.Addr().Is4In6() && p.Bits() >= 96 {
		return netip.PrefixFrom(p.Addr().Unmap(), p.Bits()-96).Masked()
	}
	return p.Masked()
}

func normalizeDomain(domain string) string {
	return strings.TrimSuffix(strings.ToLower(domain), ".")
}

// findDomainGroup finds the most specific group matching domain.
func (p *Proxy) findDomainGroup(domain string) (*FwdrGroup, bool) {
	domain = normalizeDomain(domain)
	for {
		if group, ok := p.domainMap.Load(domain); ok {
			return group.(*FwdrGroup), true
		}

		dot := strings.IndexByte(domain, '.')
		if dot == -1 {
			return nil, false
		}
		domain = domain[dot+1:]
	}
}

// NextDialer returns next dialer according to rule.
func (p *Proxy) NextDialer(dstAddr string) proxy.Dialer {
	return p.findDialer(dstAddr).NextDialer(dstAddr)
}

// Record records result while using the dialer from proxy.
func (p *Proxy) Record(dialer proxy.Dialer, success bool) {
	if fwdr, ok := dialer.(*Forwarder); ok {
		if !success {
			// Relay errors cannot be attributed to one address family; the
			// per-family dial path already accounts for dial failures.
			if fwdr.FamilyMode() {
				return
			}
			fwdr.IncFailures()
			return
		}
		fwdr.Enable()
	}
}

// AddDomainIP used to update ipMap rules according to domainMap rule.
func (p *Proxy) AddDomainIP(domain string, ip netip.Addr) error {
	if group, ok := p.findDomainGroup(domain); ok {
		p.ipMap.Store(ip.Unmap(), group)
	}
	return nil
}

// Check checks availability of forwarders inside proxy.
func (p *Proxy) Check() {
	p.main.Check()

	for _, fwdrGroup := range p.all {
		fwdrGroup.Check()
	}
}
