package http

import (
	"bufio"
	"bytes"
	"fmt"
	"net/netip"
	"net/textproto"
	"net/url"
	"strconv"
	"strings"

	"github.com/nadoo/glider/pkg/log"
	"github.com/nadoo/glider/proxy"
)

// Methods are http methods from rfc.
// https://www.rfc-editor.org/rfc/rfc2616, http methods must be uppercase
var Methods = [...][]byte{
	[]byte("GET"),
	[]byte("POST"),
	[]byte("PUT"),
	[]byte("DELETE"),
	[]byte("CONNECT"),
	[]byte("HEAD"),
	[]byte("OPTIONS"),
	[]byte("TRACE"),
	[]byte("PATCH"),
}

type request struct {
	method string
	uri    string
	proto  string
	auth   string
	header textproto.MIMEHeader

	rawHeader textproto.MIMEHeader // original headers as received from the client, before cleaning

	target string // target host with port
	ruri   string // relative uri
	absuri string // absolute uri
}

func parseRequest(r *bufio.Reader) (*request, error) {
	tpr := textproto.NewReader(r)
	line, err := tpr.ReadLine()
	if err != nil {
		return nil, err
	}

	method, uri, proto, ok := parseStartLine(line)
	if !ok {
		return nil, fmt.Errorf("error in parseStartLine: %s", line)
	}

	header, err := tpr.ReadMIMEHeader()
	if err != nil {
		log.F("[http] read header error:%s", err)
		return nil, err
	}

	auth := header.Get("Proxy-Authorization")

	// keep a deep copy of the original headers as received, for header logging
	rawHeader := make(textproto.MIMEHeader, len(header))
	for k, vv := range header {
		rawHeader[k] = append([]string(nil), vv...)
	}

	cleanHeaders(header)
	header.Set("Connection", "close")

	// https://github.com/golang/go/blob/dcf0929de6a12103a8fd7097abd6e797188c366d/src/net/http/request.go#L1047
	justAuthority := method == "CONNECT" && !strings.HasPrefix(uri, "/")
	if justAuthority {
		uri = "http://" + uri
	}

	u, err := url.ParseRequestURI(uri)
	if err != nil {
		// RFC 3986, section 3.2.2 requires an IPv6 literal in a URI to be
		// bracketed, but some clients send it bare. Such a literal is accepted
		// here only when it has exactly one legal reading: with two readings the
		// address/port split would be a guess, and guessing wrong would send the
		// request to another host. Ambiguous literals stay rejected.
		if bracketed, ok := bracketBareIPv6URI(uri); ok {
			if fixed, ferr := url.ParseRequestURI(bracketed); ferr == nil {
				log.F("[http] bare IPv6 literal in request URI: %s -> %s", uri, bracketed)
				u, err, uri = fixed, nil, bracketed
			}
		}
	}

	if err != nil {
		if readings := bareIPv6Readings(uri); len(readings) > 1 {
			// Naming the case and listing both readings makes the rejection
			// self-explanatory wherever this error surfaces: in the log, and on
			// the 400 error page the client itself sees.
			err = fmt.Errorf("request URI %q uses an IPv6 literal without brackets, "+
				"which has %d legal readings (%s), so the address/port split would be a guess; "+
				"RFC 3986 requires http://[addr]:port/", uri, len(readings), strings.Join(readings, ", "))
			log.F("[http] %s, ua: %q", err, header.Get("User-Agent"))
			return nil, err
		}

		log.F("[http] parse request url error: %s, uri: %s, ua: %q", err, uri, header.Get("User-Agent"))
		return nil, err
	}

	if justAuthority {
		// Strip the bogus "http://" back off.
		u.Scheme = ""
		uri = uri[7:]
	}

	// a bracketed IPv6 literal already contains ':' without carrying a port, so
	// the port must be taken from the parsed URL instead of looking for ':'.
	tgt := u.Host
	if tgt == "" {
		// origin-form request ("GET /path HTTP/1.1"): the authority is not in the
		// request URI at all, it is in the Host header. Without this fallback the
		// target became ":80" and every such request failed with 502.
		tgt = header.Get("Host")
		if tgt == "" {
			return nil, fmt.Errorf("origin-form request %q carries no Host header, "+
				"so the target host is unknown", uri)
		}
	}
	// SetDefaultPort appends the default port only when it is missing and keeps
	// an IPv6 literal bracketed exactly once, so "example.com", "example.com:8080",
	// "[::1]" and "[::1]:8080" all come out usable.
	tgt = proxy.SetDefaultPort(tgt, "80")

	req := &request{
		method:    method,
		uri:       uri,
		proto:     proto,
		auth:      auth,
		header:    header,
		rawHeader: rawHeader,
		target:    tgt,
	}

	if u.IsAbs() {
		req.absuri = u.String()
		u.Scheme, u.Host = "", ""
		req.ruri = u.String()
	} else {
		req.ruri = u.String()
		base, err := url.Parse("http://" + header.Get("Host"))
		if err != nil {
			return nil, err
		}
		u = base.ResolveReference(u)
		req.absuri = u.String()
	}

	return req, nil
}

// bracketBareIPv6URI returns uri with an unbracketed IPv6 literal in its
// authority wrapped in brackets, and reports whether it changed the uri. Only a
// literal with exactly one legal reading is rewritten, so the split between
// address and port is never a guess; anything else is returned unchanged and
// keeps failing the caller's url.ParseRequestURI.
func bracketBareIPv6URI(uri string) (string, bool) {
	scheme, authority, tail, ok := splitBareIPv6URI(uri)
	if !ok {
		return uri, false
	}

	addr, port, ok := onlyIPv6Reading(authority)
	if !ok {
		return uri, false
	}

	if port == "" {
		return scheme + "[" + addr + "]" + tail, true
	}
	return scheme + "[" + addr + "]:" + port + tail, true
}

// splitBareIPv6URI cuts uri at its authority and reports whether that authority
// is a plain, unbracketed literal worth testing for an IPv6 reading at all. A
// host carrying a port has at most one colon, and a userinfo form
// ("user:pass@host") is left alone so that only a plain authority is rewritten.
func splitBareIPv6URI(uri string) (scheme, authority, tail string, ok bool) {
	i := strings.Index(uri, "://")
	if i < 0 {
		return "", "", "", false
	}

	scheme, rest := uri[:i+3], uri[i+3:]
	authority, tail = rest, ""
	if j := strings.IndexAny(rest, "/?#"); j >= 0 {
		authority, tail = rest[:j], rest[j:]
	}

	if strings.ContainsAny(authority, "[]") || strings.Count(authority, ":") < 2 {
		return "", "", "", false
	}
	return scheme, authority, tail, true
}

// bareIPv6Readings lists every legal way to read the unbracketed IPv6 literal in
// uri, formatted as "[addr]:port". More than one entry means the literal is
// ambiguous, so there is nothing to repair and the request has to be refused.
func bareIPv6Readings(uri string) []string {
	_, authority, _, ok := splitBareIPv6URI(uri)
	if !ok {
		return nil
	}

	readings := ipv6Readings(authority)
	out := make([]string, 0, len(readings))
	for _, rd := range readings {
		if rd.port == "" {
			out = append(out, "["+rd.addr+"] (no port)")
			continue
		}
		out = append(out, "["+rd.addr+"]:"+rd.port)
	}
	return out
}

// ipv6Reading is one legal way to read a bare "IPv6-literal[:port]" string.
type ipv6Reading struct {
	addr string
	port string // empty when the whole string is the address and carries no port
}

// ipv6Readings returns every legal reading of s, an unbracketed
// "IPv6-literal[:port]" authority.
//
// Two readings are common because "::" may stand for one or more groups of
// zeros: "2001:db8::5e:443" reads both as the address "2001:db8::5e" with port
// 443 and as the eight-group address "2001:db8::5e:443" with no port. The
// second reading exists only when the trailing group is a valid IPv6 group,
// which holds four hex digits at most: a five-digit tail such as "14000"
// cannot be a group, so the port reading is the only one left.
func ipv6Readings(s string) []ipv6Reading {
	var out []ipv6Reading

	if isIPv6Literal(s) {
		out = append(out, ipv6Reading{addr: s})
	}

	for i := len(s) - 1; i > 0; i-- {
		if s[i] != ':' {
			continue
		}
		head, p := s[:i], s[i+1:]
		if isPortNumber(p) && isIPv6Literal(head) {
			out = append(out, ipv6Reading{addr: head, port: p})
		}
	}

	return out
}

// onlyIPv6Reading returns the single legal reading of a bare
// "IPv6-literal[:port]" string as an address and an optional port. It reports
// ok == false when the string has no reading at all, or more than one.
func onlyIPv6Reading(s string) (addr, port string, ok bool) {
	readings := ipv6Readings(s)
	if len(readings) != 1 {
		return "", "", false
	}
	return readings[0].addr, readings[0].port, true
}

// isIPv6Literal reports whether s is an unbracketed IPv6 address.
func isIPv6Literal(s string) bool {
	ip, err := netip.ParseAddr(s)
	return err == nil && ip.Is6()
}

// isPortNumber reports whether s is a decimal TCP/UDP port number.
func isPortNumber(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	n, err := strconv.Atoi(s)
	return err == nil && n > 0 && n <= 65535
}

func (r *request) WriteBuf(buf *bytes.Buffer) {
	writeStartLine(buf, r.method, r.ruri, r.proto)
	writeHeaders(buf, r.header)
}

func (r *request) WriteAbsBuf(buf *bytes.Buffer) {
	writeStartLine(buf, r.method, r.absuri, r.proto)
	writeHeaders(buf, r.header)
}
