package rule

import (
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"net/url"
	"os"
	"os/exec"
	"regexp"
	"strings"
	"time"

	"github.com/nadoo/glider/pkg/log"
	"github.com/nadoo/glider/pkg/pool"
	"github.com/nadoo/glider/proxy"
)

// Checker is a forwarder health checker.
type Checker interface {
	Check(fwdr *Forwarder) (elap time.Duration, err error)
}

// newChecker returns a checker for the given check config.
func newChecker(check string, timeout time.Duration) (Checker, error) {
	if !strings.Contains(check, "://") {
		check += "://"
	}

	u, err := url.Parse(check)
	if err != nil {
		return nil, err
	}

	addr := u.Host
	switch u.Scheme {
	case "tcp":
		return newTcpChecker(addr, timeout), nil
	case "http", "https":
		expect := "HTTP" // default: check the first 4 chars in response
		params, _ := url.ParseQuery(u.Fragment)
		if ex := params.Get("expect"); ex != "" {
			expect = ex
		}
		return newHttpChecker(addr, u.RequestURI(), expect, timeout, u.Scheme == "https"), nil
	case "udp":
		return newUDPChecker(addr, timeout), nil
	case "file":
		return newFileChecker(u.Host + u.Path), nil
	}

	return nil, fmt.Errorf("unknown scheme in check config `%s`", check)
}

// checkTargetIsIPv4Literal reports whether a check target names an IPv4
// literal rather than a host name. The generic check is often a domain such as
// cp.cloudflare.com; using it as the IPv4 probe lets the resolver pick AAAA and
// makes a working IPv4 path look broken when the host/upstream has no IPv6.
func checkTargetIsIPv4Literal(check string) bool {
	if !strings.Contains(check, "://") {
		check += "://"
	}

	u, err := url.Parse(check)
	if err != nil || u.Scheme == "file" {
		return false
	}

	ip, err := netip.ParseAddr(u.Hostname())
	if err != nil {
		return false
	}
	return ip.Unmap().Is4()
}

// checkTargetIsIPv6Literal reports whether a check target names an IPv6
// literal rather than a host name. A domain "IPv6" probe is resolved by the
// upstream, so it may succeed over IPv4 and mark IPv6 available without ever
// testing an IPv6 path.
func checkTargetIsIPv6Literal(check string) bool {
	if !strings.Contains(check, "://") {
		check += "://"
	}

	u, err := url.Parse(check)
	if err != nil || u.Scheme == "file" {
		return false
	}

	ip, err := netip.ParseAddr(u.Hostname())
	if err != nil {
		return false
	}
	ip = ip.Unmap()
	return ip.Is6()
}

// newUDPCheckerFromConfig returns a UDP checker for a check4udp / check6udp
// value.
//
// It deliberately does not go through newChecker: a UDP probe only needs a
// service that answers, so the natural way to write it is a bare
// "HOST[:PORT]" ("1.1.1.1:53"). Handing that to url.Parse yields no scheme and
// an empty Host, which would silently produce a probe against ":53". Both
// "udp://HOST[:PORT]" and the bare form are accepted; anything else is a
// configuration error, because probing UDP with a TCP checker would report a
// perfectly good UDP path as broken.
func newUDPCheckerFromConfig(check string, timeout time.Duration) (Checker, error) {
	addr := strings.TrimSpace(check)
	if addr == "" {
		return nil, errors.New("empty udp check config")
	}

	if i := strings.Index(addr, "://"); i >= 0 {
		scheme := strings.ToLower(addr[:i])
		if scheme != "udp" {
			return nil, fmt.Errorf("unknown scheme `%s` in udp check config `%s`, expected udp://HOST[:PORT]", scheme, check)
		}
		u, err := url.Parse(addr)
		if err != nil {
			return nil, err
		}
		addr = u.Host
	} else if j := strings.IndexAny(addr, "/?#"); j >= 0 {
		// A path/query can only have been copied from a URL by mistake; drop it
		// rather than turning it into an unresolvable host.
		addr = addr[:j]
	}

	if addr == "" {
		return nil, fmt.Errorf("no host in udp check config `%s`", check)
	}

	return newUDPChecker(addr, timeout), nil
}

type tcpChecker struct {
	addr    string
	timeout time.Duration
}

func newTcpChecker(addr string, timeout time.Duration) *tcpChecker {
	return &tcpChecker{proxy.SetDefaultPort(addr, "80"), timeout}
}

// Check implements the Checker interface.
func (c *tcpChecker) Check(fwdr *Forwarder) (time.Duration, error) {
	startTime := time.Now()
	rc, err := fwdr.DialProbe("tcp", c.addr)
	if err != nil {
		return 0, err
	}
	rc.Close()
	return time.Since(startTime), nil
}

type httpChecker struct {
	addr    string
	uri     string
	expect  string
	timeout time.Duration

	tlsConfig  *tls.Config
	serverName string

	regex *regexp.Regexp
}

func newHttpChecker(addr, uri, expect string, timeout time.Duration, withTLS bool) *httpChecker {
	c := &httpChecker{
		addr:    addr,
		uri:     uri,
		expect:  expect,
		timeout: timeout,
		regex:   regexp.MustCompile(expect),
	}

	if withTLS {
		c.addr = proxy.SetDefaultPort(addr, "443")
	} else {
		c.addr = proxy.SetDefaultPort(addr, "80")
	}
	// serverName keeps the bracketed IPv6 form for the Host header, while the
	// TLS server name must be bracket-free to allow IP SAN verification.
	c.serverName = c.addr[:strings.LastIndex(c.addr, ":")]
	if withTLS {
		c.tlsConfig = &tls.Config{ServerName: proxy.Hostname(c.addr)}
	}
	return c
}

// Check implements the Checker interface.
func (c *httpChecker) Check(fwdr *Forwarder) (time.Duration, error) {
	startTime := time.Now()
	rc, err := fwdr.DialProbe("tcp", c.addr)
	if err != nil {
		return 0, err
	}

	if c.tlsConfig != nil {
		tlsConn := tls.Client(rc, c.tlsConfig)
		if err := tlsConn.Handshake(); err != nil {
			tlsConn.Close()
			return 0, err
		}
		rc = tlsConn
	}
	defer rc.Close()

	if c.timeout > 0 {
		rc.SetDeadline(time.Now().Add(c.timeout))
	}

	if _, err = io.WriteString(rc,
		"GET "+c.uri+" HTTP/1.1\r\nHost:"+c.serverName+"\r\n\r\n"); err != nil {
		return 0, err
	}

	r := pool.GetBufReader(rc)
	defer pool.PutBufReader(r)

	line, err := r.ReadString('\n')
	if err != nil {
		return 0, err
	}

	if !c.regex.MatchString(line) {
		return 0, fmt.Errorf("expect: %s, got: %s", c.expect, line)
	}

	elapsed := time.Since(startTime)
	// A zero checktimeout means "no timeout" (the deadline above is not set
	// either); comparing against it unconditionally made every successful check
	// fail as a timeout.
	if c.timeout > 0 && elapsed > c.timeout {
		return elapsed, errors.New("timeout")
	}

	return elapsed, nil
}

// udpProbeQuery is a minimal DNS A query used to verify that a UDP path
// actually carries a packet and receives a reply. The target of check4udp /
// check6udp must be a UDP service that answers (a DNS resolver is ideal).
var udpProbeQuery = []byte{
	0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
	7, 'e', 'x', 'a', 'm', 'p', 'l', 'e', 3, 'c', 'o', 'm', 0,
	0x00, 0x01, 0x00, 0x01,
}

type udpChecker struct {
	addr    string
	timeout time.Duration
}

func newUDPChecker(addr string, timeout time.Duration) *udpChecker {
	return &udpChecker{proxy.SetDefaultPort(addr, "53"), timeout}
}

// Check implements the Checker interface using a UDP round trip.
func (c *udpChecker) Check(fwdr *Forwarder) (time.Duration, error) {
	startTime := time.Now()

	pc, err := fwdr.DialUDPProbe("udp", c.addr)
	if err != nil {
		return 0, err
	}
	defer pc.Close()

	if c.timeout > 0 {
		pc.SetDeadline(time.Now().Add(c.timeout))
	}

	target, err := net.ResolveUDPAddr("udp", c.addr)
	if err != nil {
		return 0, err
	}

	if _, err := pc.WriteTo(udpProbeQuery, target); err != nil {
		return 0, err
	}

	buf := make([]byte, 512)
	n, _, err := pc.ReadFrom(buf)
	if err != nil {
		return 0, err
	}
	if n == 0 {
		return 0, errors.New("empty UDP probe response")
	}

	elapsed := time.Since(startTime)
	if c.timeout > 0 && elapsed > c.timeout {
		return elapsed, errors.New("timeout")
	}

	return elapsed, nil
}

type fileChecker struct{ path string }

func newFileChecker(path string) *fileChecker { return &fileChecker{path} }

// Check implements the Checker interface.
func (c *fileChecker) Check(fwdr *Forwarder) (time.Duration, error) {
	cmd := exec.Command(c.path)
	cmd.Stdout = os.Stdout
	cmd.Env = os.Environ()
	cmd.Env = append(cmd.Env, "FORWARDER_ADDR="+fwdr.Addr())
	cmd.Env = append(cmd.Env, "FORWARDER_URL="+fwdr.URL())
	return 0, cmd.Run()
}

// checkFamily checks a forwarder for the given address family.
//
// EXPERIMENTAL family-aware routing: an ordinary probe miss is soft. It takes
// MaxFailures consecutive misses to mark the family unavailable; a single
// transient failure no longer removes a working forwarder from the family list.
// ErrNotSupported is different: the transport genuinely cannot carry this
// family, so it is terminal for this family and stops the checker.
func (p *FwdrGroup) checkFamily(fwdr *Forwarder, checker Checker, fam family, udp bool) {
	wait := uint8(0)
	intval := time.Duration(p.config.CheckInterval) * time.Second
	threshold := p.config.MaxFailures
	if threshold < 1 {
		threshold = 1
	}
	softFailures := 0

	kind := fam.String()
	if udp {
		kind += " UDP"
	}

	for {
		time.Sleep(intval * time.Duration(wait))

		status := fwdr.FamilyStatus(fam)
		if udp {
			status = fwdr.FamilyStatusUDP(fam)
		}
		if status == familyStatusOK && p.config.CheckDisabledOnly {
			continue
		}

		elapsed, err := checker.Check(fwdr)
		if err != nil {
			if errors.Is(err, proxy.ErrNotSupported) {
				log.F("[check] %s: %s(%d), %s, not supported; stop checking", p.name, fwdr.Addr(), fwdr.Priority(), kind)
				if udp {
					fwdr.SetFamilyStatusUDP(fam, familyStatusBad)
				} else {
					fwdr.SetFamilyStatus(fam, familyStatusBad)
				}
				break
			}

			softFailures++
			if softFailures < threshold {
				// Keep retrying at the normal interval. Backing off here used to
				// turn one startup miss into minutes of a falsely bad family.
				wait = 1
				log.F("[check] %s: %s(%d), %s probe failed (%d/%d), keeping current capability. error: %s",
					p.name, fwdr.Addr(), fwdr.Priority(), kind, softFailures, threshold, err)
				continue
			}

			wait++
			if wait > 16 {
				wait = 16
			}

			log.F("[check] %s: %s(%d), %s FAILED (%d/%d). error: %s",
				p.name, fwdr.Addr(), fwdr.Priority(), kind, softFailures, threshold, err)
			if udp {
				fwdr.SetFamilyStatusUDP(fam, familyStatusBad)
			} else {
				fwdr.SetFamilyStatus(fam, familyStatusBad)
			}
			continue
		}

		wait = 1
		softFailures = 0
		if udp {
			p.setLatencyForUDP(fwdr, elapsed, fam)
			log.F("[check] %s: %s(%d), %s SUCCESS. Elapsed: %dms, Latency: %dms.",
				p.name, fwdr.Addr(), fwdr.Priority(), kind, elapsed.Milliseconds(),
				time.Duration(fwdr.LatencyForUDP(fam)).Milliseconds())
			fwdr.SetFamilyStatusUDP(fam, familyStatusOK)
			continue
		}

		p.setLatencyFor(fwdr, elapsed, fam)
		log.F("[check] %s: %s(%d), %s SUCCESS. Elapsed: %dms, Latency: %dms.",
			p.name, fwdr.Addr(), fwdr.Priority(), kind, elapsed.Milliseconds(),
			time.Duration(fwdr.LatencyFor(fam)).Milliseconds())
		fwdr.SetFamilyStatus(fam, familyStatusOK)
		fwdr.Enable()
	}
}

func (p *FwdrGroup) setLatencyFor(fwdr *Forwarder, elapsed time.Duration, fam family) {
	newLatency := int64(elapsed)
	if cnt := p.config.CheckLatencySamples; cnt > 1 {
		if lastLatency := fwdr.LatencyFor(fam); lastLatency > 0 {
			newLatency = (lastLatency*(int64(cnt)-1) + int64(elapsed)) / int64(cnt)
		}
	}
	fwdr.SetFamilyLatency(fam, newLatency)
}

func (p *FwdrGroup) setLatencyForUDP(fwdr *Forwarder, elapsed time.Duration, fam family) {
	newLatency := int64(elapsed)
	if cnt := p.config.CheckLatencySamples; cnt > 1 {
		if lastLatency := fwdr.LatencyForUDP(fam); lastLatency > 0 {
			newLatency = (lastLatency*(int64(cnt)-1) + int64(elapsed)) / int64(cnt)
		}
	}
	fwdr.SetFamilyLatencyUDP(fam, newLatency)
}
