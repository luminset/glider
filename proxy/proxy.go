package proxy

import (
	"net"
	"net/netip"
	"runtime/debug"
	"strings"
	"time"

	"github.com/nadoo/glider/pkg/log"
)

// Proxy is a dialer manager.
type Proxy interface {
	// Dial connects to the given address via the proxy.
	Dial(network, addr string) (c net.Conn, dialer Dialer, err error)

	// DialUDP connects to the given address via the proxy.
	DialUDP(network, addr string) (pc net.PacketConn, dialer UDPDialer, err error)

	// Get the dialer by dstAddr.
	NextDialer(dstAddr string) Dialer

	// Record records result while using the dialer from proxy.
	Record(dialer Dialer, success bool)
}

// GroupNamer is implemented by dialers that know which forwarder group (rule)
// they belong to. rule.Forwarder provides it; plain dialers do not.
type GroupNamer interface {
	GroupName() string
}

// FailureReporter is an optional interface for proxies that can attribute a
// relay failure to the destination address (and therefore its address family).
// Servers should call it in addition to Record when a relay error came from
// the remote side; a proxy that does not implement it simply keeps the old
// behaviour. Defined here so protocol packages need not import rule.
type FailureReporter interface {
	ReportFailure(dialer Dialer, addr string)
}

// ReportFailure reports a remote-side relay failure to proxies that implement
// FailureReporter. It is a no-op for every other proxy.
func ReportFailure(p Proxy, dialer Dialer, addr string) {
	if r, ok := p.(FailureReporter); ok {
		r.ReportFailure(dialer, addr)
	}
}

// FastFallbackAware is implemented by proxies with the EXPERIMENTAL family
// fast-fallback learning enabled. Tunnel servers check it to decide whether to
// use RelayTunnel, which notices an upstream that accepts a connection and
// then closes without a single byte in reply.
type FastFallbackAware interface {
	FastFallbackEnabled() bool
}

// FastFallbackEnabled reports whether any group in p is learning family
// failures from real relay outcomes.
func FastFallbackEnabled(p Proxy) bool {
	if a, ok := p.(FastFallbackAware); ok {
		return a.FastFallbackEnabled()
	}
	return false
}

// Describe renders a dialer for logging: "addr", or "addr (group)" when the
// dialer can say which forwarder group served it.
//
// Addr() alone is not enough to read a log back: "via DIRECT" is the same string
// whether the main group, a matched rule or the implicit direct fallback picked
// it, and a chained forwarder's comma-joined address list carries no label at
// all. Use it only for human-readable output - comparisons against "DIRECT" or
// "REJECT" must keep using Addr().
//
// The parameter is the Addr() method alone on purpose: TCP and UDP call sites
// hold a proxy.Dialer, a TCPDialer or a UDPDialer interchangeably, and all three
// can answer Addr().
func Describe(d interface{ Addr() string }) string {
	if d == nil {
		return "<nil>"
	}

	addr := d.Addr()
	if n, ok := d.(GroupNamer); ok {
		if group := n.GroupName(); group != "" {
			return addr + " (" + group + ")"
		}
	}
	return addr
}

// DialerAddr returns d.Addr() and tolerates a nil dialer.
//
// Use this, not Describe, when the value feeds a decision such as
// `addr == "DIRECT"` or `addr == "REJECT"`: Describe appends the rule group
// name, which is useful in logs but changes the comparison.
func DialerAddr(d interface{ Addr() string }) string {
	if d == nil {
		return ""
	}
	return d.Addr()
}

// IsIPLiteral reports whether addr's host is a literal IPv4 or IPv6 address.
// A domain name is resolved by the upstream proxy, so glider cannot attribute a
// relay failure to an address family for it; callers use this to avoid claiming
// that a family verdict was learned when it was not.
func IsIPLiteral(addr string) bool {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		host = addr
	}
	host = strings.TrimSuffix(strings.TrimPrefix(host, "["), "]")
	_, err = netip.ParseAddr(host)
	return err == nil
}

// FallbackLearningNote is the accurate suffix for a fast-fallback silent-close
// log: family verdicts are only learned for literal-IP destinations, never for
// domain names whose address family is decided by the upstream.
func FallbackLearningNote(addr string) string {
	if IsIPLiteral(addr) {
		return "; learning family failure"
	}
	return "; domain target, no family verdict learned"
}

const (
	// HandshakeTimeout is the default read deadline for a listener's protocol
	// handshake phase. A client that connects and then stays silent must not pin
	// a goroutine and a file descriptor forever. It is cleared as soon as the
	// handshake completes, so relayed traffic is never subject to it.
	HandshakeTimeout = 30 * time.Second

	// KeepAlivePeriod is the idle time before the first TCP keep-alive probe, so
	// a peer that vanished without closing the socket is noticed instead of
	// leaving the relay blocked on a dead connection.
	KeepAlivePeriod = 30 * time.Second
)

// KeepAlive enables TCP keep-alive with a bounded probe period. It is a no-op
// for non-TCP connections (unix sockets, vsock, KCP, TLS wrappers), so callers
// can use it on every accepted connection without type switches.
func KeepAlive(c net.Conn) {
	tc, ok := c.(*net.TCPConn)
	if !ok {
		return
	}
	tc.SetKeepAlive(true)
	if err := tc.SetKeepAlivePeriod(KeepAlivePeriod); err != nil {
		log.F("[proxy] set keepalive period error: %v", err)
	}
}

// HandshakeDeadline arms a read deadline for the handshake phase and returns
// the function that clears it. Callers must call it on every exit path (usually
// via defer) and in particular before entering the relay loop. A non-positive
// timeout is a no-op, so a config value can be passed without extra guards.
func HandshakeDeadline(c net.Conn, timeout time.Duration) func() {
	if timeout <= 0 {
		return func() {}
	}
	if err := c.SetReadDeadline(time.Now().Add(timeout)); err != nil {
		log.F("[proxy] set handshake deadline error: %v", err)
		return func() {}
	}
	return func() {
		if err := c.SetReadDeadline(time.Time{}); err != nil {
			log.F("[proxy] clear handshake deadline error: %v", err)
		}
	}
}

// ServeSafe runs fn for one accepted connection and contains any panic.
//
// Without this, a panic on a single malformed connection unwinds its goroutine
// to the top and crashes the process, taking every other client with it. The
// connection is closed on panic even when fn installed its own defer, because
// the panic may have happened before that point.
func ServeSafe(name string, c net.Conn, fn func(net.Conn)) {
	defer func() {
		if r := recover(); r != nil {
			log.Printf("[%s] panic while serving %s: %v\n%s", name, c.RemoteAddr(), r, debug.Stack())
			c.Close()
		}
	}()
	fn(c)
}

// Guard contains a panic in a per-session/per-stream goroutine that does not
// own a single net.Conn. Unlike ServeSafe it cannot close a connection on
// behalf of the caller, so fn is responsible for its own cleanup.
func Guard(name string, fn func()) {
	defer func() {
		if r := recover(); r != nil {
			log.Printf("[%s] panic: %v\n%s", name, r, debug.Stack())
		}
	}()
	fn()
}

// ServeLoop runs an accept loop (or a long-lived server loop) in its own
// goroutine and keeps a panic in the loop itself fatal.
//
// Every per-connection panic is already contained by ServeSafe, so a panic that
// escapes the loop is a programming error. Swallowing it leaves that listener
// dead while the process keeps serving everything else and reporting healthy -
// clients just time out with no trace. Crash-and-restart is the better failure
// mode, so the stack is logged and the panic is re-raised.
func ServeLoop(name string, fn func()) {
	defer func() {
		if r := recover(); r != nil {
			log.Printf("[%s] panic in accept loop: %v\n%s", name, r, debug.Stack())
			panic(r)
		}
	}()
	fn()
}

// Hostname returns the host part of a "host:port" address, without the
// brackets that wrap an IPv6 literal, so the result can be used as a TLS
// server name or a Host header value. addr is returned unchanged when it
// carries no port.
func Hostname(addr string) string {
	if host, _, err := net.SplitHostPort(addr); err == nil {
		return host
	}
	return addr
}

// SetDefaultPort returns addr with defaultPort appended when addr carries no
// port.
//
// It also normalizes an IPv6 literal so that it ends up bracketed exactly once.
// The obvious "if SplitHostPort fails, JoinHostPort it" idiom silently breaks
// the bracketed-but-portless form: JoinHostPort adds brackets on its own, so
// "[::1]" would become the unusable "[[::1]]:443". The unbracketed "::1" keeps
// working, which makes the failure look like an IPv6 problem instead of a
// missing port.
func SetDefaultPort(addr, defaultPort string) string {
	if host, port, err := net.SplitHostPort(addr); err == nil {
		if port == "" {
			port = defaultPort
		}
		return net.JoinHostPort(host, port)
	}

	// SplitHostPort failed: either there is no port at all, or addr is a bare
	// or bracketed IPv6 literal (it has colons, but none introduces a port).
	host := strings.TrimSuffix(strings.TrimPrefix(addr, "["), "]")
	return net.JoinHostPort(host, defaultPort)
}

var (
	msg    strings.Builder
	usages = make(map[string]string)
)

// AddUsage adds help message for the named proxy.
func AddUsage(name, usage string) {
	usages[name] = usage
	msg.WriteString(usage)
	msg.WriteString("\n--")
}

// Usage returns help message of the named proxy.
func Usage(name string) string {
	if name == "all" {
		return msg.String()
	}

	if usage, ok := usages[name]; ok {
		return usage
	}

	return "can not find usage for: " + name
}
