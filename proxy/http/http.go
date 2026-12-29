// https://developer.mozilla.org/en-US/docs/Web/HTTP/Messages
// NOTE: never keep-alive so the implementation can be much easier.

// Package http implements a http proxy.
package http

import (
	"encoding/base64"
	"io"
	"net/textproto"
	"net/url"
	"strings"

	"github.com/nadoo/glider/pkg/log"
	"github.com/nadoo/glider/proxy"
)

// HTTP struct.
type HTTP struct {
	dialer   proxy.Dialer
	proxy    proxy.Proxy
	addr     string
	user     string
	password string
	pretend  bool
}

func init() {
	proxy.RegisterDialer("http", NewHTTPDialer)
	proxy.RegisterServer("http", NewHTTPServer)
}

// NewHTTP returns a http proxy.
func NewHTTP(s string, d proxy.Dialer, p proxy.Proxy) (*HTTP, error) {
	u, err := url.Parse(s)
	if err != nil {
		log.F("parse err: %s", err)
		return nil, err
	}

	addr := u.Host
	user := u.User.Username()
	pass, _ := u.User.Password()

	h := &HTTP{
		dialer:   d,
		proxy:    p,
		addr:     addr,
		user:     user,
		password: pass,
		pretend:  false,
	}

	if u.Query().Get("pretend") == "true" {
		h.pretend = true
	}

	return h, nil
}

// parseStartLine parses "GET /foo HTTP/1.1" OR "HTTP/1.1 200 OK" into its three parts.
func parseStartLine(line string) (r1, r2, r3 string, ok bool) {
	r1, rest, ok := strings.Cut(line, " ")
	if !ok {
		return
	}
	r2, r3, ok = strings.Cut(rest, " ")
	if !ok {
		return "", "", "", false
	}
	return
}

func cleanHeaders(header textproto.MIMEHeader) {
	if len(header.Values("Transfer-Encoding")) > 0 {
		header.Del("Content-Length")
	}
	header.Del("Proxy-Connection")
	header.Del("Connection")
	header.Del("Keep-Alive")
	header.Del("Proxy-Authenticate")
	header.Del("Proxy-Authorization")
	header.Del("TE")
	header.Del("Trailers")
	header.Del("Upgrade")

	// Transfer-Encoding must be preserved. glider relays the request body bytes
	// verbatim -- server.go copies the client stream straight to the upstream
	// without decoding it -- so the chunked framing on the wire only means
	// anything to the upstream if the header that announces it arrives too.
	// Deleting it made the upstream see a body-less request (cl=0, te=-) while
	// the client still got a 200, so every chunked upload was silently dropped.
	//
	// Content-Length is removed whenever a transfer coding is present: RFC 7230
	// 3.3.3 gives Transfer-Encoding precedence, and forwarding both leaves the
	// two framings free to disagree, which is the classic request smuggling setup.
	//
	// The presence test must look at the field itself, not at Get(): textproto
	// keeps an empty value as "" and Get returns the first one, so
	// "Transfer-Encoding:\r\nTransfer-Encoding: chunked" reads as absent through
	// Get and both framings would reach the upstream.
	if te, ok := header["Transfer-Encoding"]; ok {
		header.Del("Content-Length")

		joined := strings.TrimSpace(strings.Join(te, ", "))
		if !strings.EqualFold(joined, "chunked") {
			// glider can neither decode nor re-encode a transfer coding, so the
			// value is passed through untouched and the upstream decides.
			log.F("[http] relaying non-chunked Transfer-Encoding %q as-is", joined)
		}
	}
}

func writeStartLine(w io.Writer, s1, s2, s3 string) {
	io.WriteString(w, s1+" "+s2+" "+s3+"\r\n")
}

func writeHeaders(w io.Writer, header textproto.MIMEHeader) {
	for key, values := range header {
		for _, v := range values {
			io.WriteString(w, key+": "+v+"\r\n")
		}
	}
	io.WriteString(w, "\r\n")
}

func extractUserPass(auth string) (username, password string, ok bool) {
	token, ok := strings.CutPrefix(auth, "Basic ")
	if !ok {
		return
	}

	b, err := base64.StdEncoding.DecodeString(token)
	if err != nil {
		return
	}

	s := string(b)
	username, password, ok = strings.Cut(s, ":")
	if !ok {
		return
	}

	return username, password, true
}

func init() {
	proxy.AddUsage("http", `
Http scheme:
  http://[user:pass@]host:port
`)
}
