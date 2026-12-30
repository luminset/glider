package http

import (
	"errors"
	"fmt"
	"io"
	"net"
	"net/textproto"
	"os"
	"strings"
	"time"

	"github.com/nadoo/glider/pkg/log"
	"github.com/nadoo/glider/pkg/pool"
	"github.com/nadoo/glider/proxy"
)

// NewHTTPServer returns a http proxy server.
func NewHTTPServer(s string, p proxy.Proxy) (proxy.Server, error) {
	return NewHTTP(s, nil, p)
}

// ListenAndServe listens on server's addr and serves connections.
func (s *HTTP) ListenAndServe() {
	l, err := net.Listen("tcp", s.addr)
	if err != nil {
		log.Fatalf("[http] failed to listen on %s: %v", s.addr, err)
		return
	}
	defer l.Close()

	log.F("[http] listening TCP on %s", s.addr)

	for {
		c, err := l.Accept()
		if err != nil {
			log.F("[http] failed to accept: %v", err)
			continue
		}

		proxy.KeepAlive(c)
		go proxy.ServeSafe("http", c, s.Serve)
	}
}

// Serve serves a connection.
func (s *HTTP) Serve(cc net.Conn) {
	c := proxy.NewConn(cc)
	defer c.Close()

	// Bound the request-head read, then drop the deadline again so neither the
	// body relay nor the CONNECT tunnel below is cut short by it.
	clearDeadline := proxy.HandshakeDeadline(c, proxy.HandshakeTimeout)
	req, err := parseRequest(c.Reader())
	clearDeadline()

	if err != nil {
		log.F("[http] can not parse request from %s, error: %v", c.RemoteAddr(), err)
		texts := enTexts
		if errorPageEnabled() {
			sendErrorPage(c, "HTTP/1.1", "400 Bad Request", errorPage{
				status:    "400 Bad Request",
				version:   Version,
				listen:    s.addr,
				title:     texts.titleBadRequest,
				desc:      texts.descBadRequest,
				request:   "",
				target:    "",
				client:    c.RemoteAddr().String(),
				via:       "",
				stage:     texts.stageRequest,
				reason:    err.Error(),
				condition: texts.condBadRequest,
				severity:  severityWarning,
				hint:      texts.hintBadRequest,
				texts:     texts,
			})
		}
		return
	}

	if s.pretend {
		fmt.Fprintf(c, "%s 404 Not Found\r\nServer: nginx\r\n\r\n404 Not Found\r\n", req.proto)
		log.F("[http] %s <-> %s, pretend as web server", c.RemoteAddr().String(), s.Addr())
		return
	}

	s.servRequest(req, c)
}

func (s *HTTP) servRequest(req *request, c *proxy.Conn) {
	// Auth
	if s.user != "" && s.password != "" {
		if user, pass, ok := extractUserPass(req.auth); !ok || user != s.user || pass != s.password {
			io.WriteString(c, "HTTP/1.1 407 Proxy Authentication Required\r\nProxy-Authenticate: Basic\r\n\r\n")
			log.F("[http] auth failed from %s, auth info: %s:%s", c.RemoteAddr(), user, pass)
			return
		}
	}

	if req.method == "CONNECT" {
		s.servHTTPS(req, c)
		return
	}

	s.servHTTP(req, c)
}

// dialerAddr returns the upstream address of the dialer chosen for a request,
// used to fill the "Route" row of the error page. It tolerates a nil dialer
// (the failure may have happened before any dialer existed).
func dialerAddr(d proxy.Dialer) string {
	if d == nil {
		return ""
	}
	return proxy.Describe(d)
}

func (s *HTTP) servHTTPS(r *request, c net.Conn) {
	rc, dialer, err := s.proxy.Dial("tcp", r.uri)
	if err != nil {
		if errorPageEnabled() {
			texts := textsFor(r.rawHeader.Get("Accept-Language"))
			if isReject(err) {
				sendErrorPage(c, r.proto, "502 Bad Gateway", errorPage{
					status:    "502 Bad Gateway",
					version:   Version,
					listen:    s.addr,
					title:     texts.titleBlock,
					desc:      texts.descBlock,
					request:   r.uri,
					target:    r.uri,
					client:    c.RemoteAddr().String(),
					via:       dialerAddr(dialer),
					stage:     texts.stageDial,
					reason:    err.Error(),
					condition: texts.condBlock,
					severity:  severityInfo,
					hint:      "",
					texts:     texts,
				})
			} else {
				sendErrorPage(c, r.proto, "502 Bad Gateway", errorPage{
					status:    "502 Bad Gateway",
					version:   Version,
					listen:    s.addr,
					title:     texts.titleConnectFail,
					desc:      texts.descConnectFail,
					request:   r.uri,
					target:    r.uri,
					client:    c.RemoteAddr().String(),
					via:       dialerAddr(dialer),
					stage:     texts.stageDial,
					reason:    err.Error(),
					condition: texts.condConnectFail,
					severity:  severityError,
					hint:      texts.hintConnectFail,
					texts:     texts,
				})
			}
		} else {
			sendPlainError(c, r.proto, "502 ERROR")
		}
		log.F("[https] %s <-> %s via %s, error in dial: %v", c.RemoteAddr(), r.uri, proxy.Describe(dialer), err)
		return
	}
	defer rc.Close()

	io.WriteString(c, "HTTP/1.1 200 Connection established\r\n\r\n")

	log.F("[https] %s <-> %s via %s", c.RemoteAddr(), r.uri, proxy.Describe(dialer))

	if proxy.FastFallbackEnabled(s.proxy) {
		cBytes, uBytes, upstreamEOF, err := proxy.RelayTunnel(c, rc)
		silentClose := upstreamEOF && cBytes > 0 && uBytes == 0
		if err != nil {
			log.F("[https] %s <-> %s via %s, relay error: %v", c.RemoteAddr(), r.uri, proxy.Describe(dialer), err)
			// record remote conn failure only
			if !strings.Contains(err.Error(), s.addr) {
				s.proxy.Record(dialer, false)
				proxy.ReportFailure(s.proxy, dialer, r.uri)
			}
		} else if silentClose {
			// Copy swallows io.EOF, so Relay returns nil when the upstream
			// accepts CONNECT and then gracefully closes after the client's
			// first bytes. Without this check the family is never learned and
			// every IPv6 request rediscovers the same 5-6s failure.
			log.F("[https] %s <-> %s via %s, upstream closed tunnel without a byte after %d client bytes (EXPERIMENTAL fast-fallback)%s",
				c.RemoteAddr(), r.uri, proxy.Describe(dialer), cBytes, proxy.FallbackLearningNote(r.uri))
			// Only the fast-fallback group's per-family counter learns from
			// this; the classic per-forwarder failure counter must not be
			// touched, or a non-family group sharing this process would disable
			// a healthy forwarder after a few silent closes.
			proxy.ReportFailure(s.proxy, dialer, r.uri)
		}
		return
	}

	if err = proxy.Relay(c, rc); err != nil {
		log.F("[https] %s <-> %s via %s, relay error: %v", c.RemoteAddr(), r.uri, proxy.Describe(dialer), err)
		// record remote conn failure only
		if !strings.Contains(err.Error(), s.addr) {
			s.proxy.Record(dialer, false)
			// EXPERIMENTAL fast-fallback: attribute the failure to the
			// destination's address family so an upstream with no IPv6 path is
			// learned fast instead of rediscovered on every request.
			proxy.ReportFailure(s.proxy, dialer, r.uri)
		}
	}
}

func (s *HTTP) servHTTP(req *request, c *proxy.Conn) {
	// privoxy global passthrough: independent, opt-in and handled before the
	// rule chain. See privoxy.go for why CONNECT cannot work here. Per-rule
	// routing uses the privoxy:// dialer in a rule file instead.
	if privoxyPassthroughEnabled() && isPrivoxyDomain(req.target) {
		s.servPrivoxy(req, c)
		return
	}

	rc, dialer, err := s.proxy.Dial("tcp", req.target)

	if headerLogEnabled("request") {
		log.F("[http] %s <-> %s via %s", c.RemoteAddr(), req.target, proxy.Describe(dialer))
		log.F("%s", formatHeaders("REQUEST header (client -> proxy)",
			c.RemoteAddr().String(),
			req.method+" "+req.uri+" "+req.proto, req.rawHeader))
	}

	if err != nil {
		texts := textsFor(req.rawHeader.Get("Accept-Language"))
		if errorPageEnabled() {
			if isReject(err) {
				sendErrorPage(c, req.proto, "502 Bad Gateway", errorPage{
					status:    "502 Bad Gateway",
					version:   Version,
					listen:    s.addr,
					title:     texts.titleBlock,
					desc:      texts.descBlock,
					request:   req.absuri,
					target:    req.target,
					client:    c.RemoteAddr().String(),
					via:       dialerAddr(dialer),
					stage:     texts.stageDial,
					reason:    err.Error(),
					condition: texts.condBlock,
					severity:  severityInfo,
					hint:      "",
					texts:     texts,
				})
			} else {
				sendErrorPage(c, req.proto, "502 Bad Gateway", errorPage{
					status:    "502 Bad Gateway",
					version:   Version,
					listen:    s.addr,
					title:     texts.titleConnectFail,
					desc:      texts.descConnectFail,
					request:   req.absuri,
					target:    req.target,
					client:    c.RemoteAddr().String(),
					via:       dialerAddr(dialer),
					stage:     texts.stageDial,
					reason:    err.Error(),
					condition: texts.condConnectFail,
					severity:  severityError,
					hint:      texts.hintConnectFail,
					texts:     texts,
				})
			}
		} else {
			sendPlainError(c, req.proto, "502 ERROR")
		}
		log.F("[http] %s <-> %s via %s, error in dial: %v", c.RemoteAddr(), req.target, proxy.Describe(dialer), err)
		return
	}
	defer rc.Close()

	buf := pool.GetBytesBuffer()
	defer pool.PutBytesBuffer(buf)

	// send request to remote server
	if usesAbsoluteURI(dialer) {
		// proxy-style upstream (e.g. privoxy via `forward=privoxy://...`): the
		// request line must carry the absolute URI, which is the only form
		// such an upstream applies its own actions to.
		req.WriteAbsBuf(buf)
	} else {
		req.WriteBuf(buf)
	}
	_, err = rc.Write(buf.Bytes())
	if err != nil {
		// EXPERIMENTAL fast-fallback: the upstream is already gone before it
		// could take the request. Attribute it to the destination family.
		proxy.ReportFailure(s.proxy, dialer, req.target)
		if errorPageEnabled() {
			texts := textsFor(req.rawHeader.Get("Accept-Language"))
			sendErrorPage(c, req.proto, "502 Bad Gateway", errorPage{
				status:    "502 Bad Gateway",
				version:   Version,
				listen:    s.addr,
				title:     texts.titleWriteFail,
				desc:      texts.descWriteFail,
				request:   req.absuri,
				target:    req.target,
				client:    c.RemoteAddr().String(),
				via:       dialerAddr(dialer),
				stage:     texts.stageWrite,
				reason:    err.Error(),
				condition: texts.condInternalError,
				severity:  severityError,
				hint:      "",
				texts:     texts,
			})
		}
		return
	}

	// copy the left request bytes to remote server. eg. length specificed or chunked body.
	//
	// c 的缓冲读取器在 servHTTP 返回后会被归还到连接池，因此这个协程必须在归还前结束，
	// 否则另一个连接的读会复用同一块缓冲区，造成跨连接的数据串扰。
	bodyDone := make(chan struct{})
	go proxy.Guard("http-body", func() {
		defer close(bodyDone)
		if _, err := c.Reader().Peek(1); err == nil {
			proxy.Copy(rc, c)
			rc.SetDeadline(time.Now())
		}
	})
	defer func() {
		// 给两侧都设期限，才能保证协程一定退出：它可能阻塞在读 c，
		// 也可能阻塞在写 rc（远端已不再读取请求体）——只解一侧会死等。
		c.SetDeadline(time.Now())
		rc.SetDeadline(time.Now())
		<-bodyDone
	}()

	r := pool.GetBufReader(rc)
	defer pool.PutBufReader(r)

	tpr := textproto.NewReader(r)
	line, err := tpr.ReadLine()
	if err != nil {
		// EXPERIMENTAL fast-fallback: "Upstream closed connection" is the
		// clearest evidence that this upstream cannot serve the destination's
		// address family. Learn it instead of rediscovering it per request.
		// A deadline here is NOT that evidence: the request-body goroutine above
		// arms rc.SetDeadline(time.Now()) once the client finishes its body, so
		// the read fails locally. Counting that would let a client that
		// half-closes after its request mark a healthy family unavailable.
		if !isLocalDeadline(err) {
			proxy.ReportFailure(s.proxy, dialer, req.target)
		}
		if errorPageEnabled() {
			texts := textsFor(req.rawHeader.Get("Accept-Language"))
			sendErrorPage(c, req.proto, "502 Bad Gateway", errorPage{
				status:    "502 Bad Gateway",
				version:   Version,
				listen:    s.addr,
				title:     texts.titleUpstreamEOF,
				desc:      texts.descUpstreamEOF,
				request:   req.absuri,
				target:    req.target,
				client:    c.RemoteAddr().String(),
				via:       dialerAddr(dialer),
				stage:     texts.stageRead,
				reason:    err.Error(),
				condition: texts.condUpstreamError,
				severity:  severityWarning,
				hint:      "",
				texts:     texts,
			})
		}
		return
	}

	proto, code, status, ok := parseStartLine(line)
	if !ok {
		if errorPageEnabled() {
			texts := textsFor(req.rawHeader.Get("Accept-Language"))
			sendErrorPage(c, req.proto, "502 Bad Gateway", errorPage{
				status:    "502 Bad Gateway",
				version:   Version,
				listen:    s.addr,
				title:     texts.titleBadStart,
				desc:      texts.descBadStart,
				request:   req.absuri,
				target:    req.target,
				client:    c.RemoteAddr().String(),
				via:       dialerAddr(dialer),
				stage:     texts.stageRead,
				reason:    line,
				condition: texts.condUpstreamError,
				severity:  severityWarning,
				hint:      "",
				texts:     texts,
			})
		}
		return
	}

	header, err := tpr.ReadMIMEHeader()
	if err != nil {
		log.F("[http] read header error:%s", err)
		if errorPageEnabled() {
			texts := textsFor(req.rawHeader.Get("Accept-Language"))
			sendErrorPage(c, req.proto, "502 Bad Gateway", errorPage{
				status:    "502 Bad Gateway",
				version:   Version,
				listen:    s.addr,
				title:     texts.titleBadStart,
				desc:      texts.descBadHeader,
				request:   req.absuri,
				target:    req.target,
				client:    c.RemoteAddr().String(),
				via:       dialerAddr(dialer),
				stage:     texts.stageReadHeader,
				reason:    err.Error(),
				condition: texts.condUpstreamError,
				severity:  severityWarning,
				hint:      "",
				texts:     texts,
			})
		}
		return
	}

	if headerLogEnabled("response") {
		log.F("[http] %s <-> %s via %s", c.RemoteAddr(), req.target, proxy.Describe(dialer))
		log.F("%s", formatHeaders("RESPONSE header (server -> proxy)",
			c.RemoteAddr().String(),
			proto+" "+code+" "+status, header))
	}

	header.Set("Proxy-Connection", "close")
	header.Set("Connection", "close")

	buf.Reset()
	writeStartLine(buf, proto, code, status)
	writeHeaders(buf, header)

	log.F("[http] %s <-> %s via %s", c.RemoteAddr(), req.target, proxy.Describe(dialer))
	c.Write(buf.Bytes())

	proxy.Copy(c, r)
}

// isLocalDeadline reports whether err is a deadline/time-out armed by this
// process rather than a failure reported by the upstream peer.
func isLocalDeadline(err error) bool {
	if errors.Is(err, os.ErrDeadlineExceeded) {
		return true
	}
	var ne net.Error
	return errors.As(err, &ne) && ne.Timeout()
}
