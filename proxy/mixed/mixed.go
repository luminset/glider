package mixed

import (
	"net"
	"net/url"

	"github.com/nadoo/glider/pkg/log"
	"github.com/nadoo/glider/proxy"
	"github.com/nadoo/glider/proxy/http"
	"github.com/nadoo/glider/proxy/socks5"
)

// Mixed struct.
type Mixed struct {
	proxy proxy.Proxy
	addr  string

	httpServer   *http.HTTP
	socks5Server *socks5.Socks5
}

func init() {
	proxy.RegisterServer("mixed", NewMixedServer)
}

// NewMixed returns a mixed proxy.
func NewMixed(s string, p proxy.Proxy) (*Mixed, error) {
	u, err := url.Parse(s)
	if err != nil {
		log.F("parse err: %s", err)
		return nil, err
	}

	m := &Mixed{
		proxy: p,
		addr:  u.Host,
	}

	m.httpServer, err = http.NewHTTP(s, nil, p)
	if err != nil {
		return nil, err
	}

	m.socks5Server, err = socks5.NewSocks5(s, nil, p)
	if err != nil {
		return nil, err
	}

	return m, nil
}

// NewMixedServer returns a mixed server.
func NewMixedServer(s string, p proxy.Proxy) (proxy.Server, error) {
	return NewMixed(s, p)
}

// ListenAndServe listens on server's addr and serves connections.
func (m *Mixed) ListenAndServe() {
	go proxy.ServeLoop("mixed-u-listen", func() { m.socks5Server.ListenAndServeUDP() })

	l, err := net.Listen("tcp", m.addr)
	if err != nil {
		log.Fatalf("[mixed] failed to listen on %s: %v", m.addr, err)
		return
	}

	log.F("[mixed] http & socks5 server listening TCP on %s", m.addr)

	for {
		c, err := l.Accept()
		if err != nil {
			log.F("[mixed] failed to accept: %v", err)
			continue
		}

		proxy.KeepAlive(c)
		go proxy.ServeSafe("mixed", c, m.Serve)
	}
}

// Serve serves connections.
func (m *Mixed) Serve(c net.Conn) {
	conn := proxy.NewConn(c)

	// The first byte decides which protocol parser gets the connection. Bound
	// this peek as a handshake step: a client that connects and never sends a
	// byte must not pin the goroutine. Clear it before delegating, since the
	// chosen parser arms its own handshake deadline.
	clearDeadline := proxy.HandshakeDeadline(conn, proxy.HandshakeTimeout)
	head, err := conn.Peek(1)
	clearDeadline()
	if err != nil {
		// No first byte within the handshake window: close here instead of
		// handing the connection to the HTTP parser for a second 30s wait.
		conn.Close()
		return
	}

	if head[0] == socks5.Version {
		m.socks5Server.Serve(conn)
		return
	}
	m.httpServer.Serve(conn)
}
