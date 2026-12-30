package proxy

import (
	"bufio"
	"errors"
	"io"
	"net"
	"os"
	"runtime"
	"sync"
	"sync/atomic"
	"time"

	"github.com/nadoo/glider/pkg/pool"
)

var (
	// TCPBufSize is the size of tcp buffer.
	TCPBufSize = 32 << 10

	// UDPBufSize is the size of udp buffer.
	UDPBufSize = 2 << 10
)

// Conn is a connection with buffered reader.
type Conn struct {
	r *bufio.Reader
	net.Conn
}

// NewConn returns a new conn.
func NewConn(c net.Conn) *Conn {
	if conn, ok := c.(*Conn); ok {
		return conn
	}
	return &Conn{pool.GetBufReader(c), c}
}

// Reader returns the internal bufio.Reader.
func (c *Conn) Reader() *bufio.Reader      { return c.r }
func (c *Conn) Read(p []byte) (int, error) { return c.r.Read(p) }

// Peek returns the next n bytes without advancing the reader.
func (c *Conn) Peek(n int) ([]byte, error) { return c.r.Peek(n) }

// WriteTo implements io.WriterTo.
func (c *Conn) WriteTo(w io.Writer) (n int64, err error) { return c.r.WriteTo(w) }

// Close closes the Conn.
func (c *Conn) Close() error {
	pool.PutBufReader(c.r)
	return c.Conn.Close()
}

// Relay relays between left and right.
func Relay(left, right net.Conn) error {
	var err, err1 error
	var wg sync.WaitGroup
	var wait = 5 * time.Second

	wg.Go(func() {
		_, err1 = Copy(right, left)
		right.SetReadDeadline(time.Now().Add(wait)) // unblock read on right
	})

	_, err = Copy(left, right)
	left.SetReadDeadline(time.Now().Add(wait)) // unblock read on left
	wg.Wait()

	if err1 != nil && !errors.Is(err1, os.ErrDeadlineExceeded) {
		return err1
	}

	if err != nil && !errors.Is(err, os.ErrDeadlineExceeded) {
		return err
	}

	return nil
}

// countingConn counts bytes read from a connection without altering its
// identity as a net.Conn. Used by RelayTunnel to tell "upstream accepted the
// tunnel and answered nothing" apart from a normal teardown.
type countingConn struct {
	net.Conn
	read atomic.Int64

	// readErr remembers the error the reading goroutine saw last. It is only
	// written by the single goroutine that reads this connection and only read
	// by RelayTunnel after its WaitGroup has joined that goroutine.
	readErr error
}

func (c *countingConn) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	if n > 0 {
		c.read.Add(int64(n))
	}
	if err != nil {
		c.readErr = err
	}
	return n, err
}

// RelayTunnel relays a client/upstream tunnel and returns the number of bytes
// read from each side plus the relay error. It is used only when the
// EXPERIMENTAL family fast-fallback learning is on; ordinary tunnels keep
// Relay and its zero-copy fast path.
//
// Two differences from Relay matter here:
//
//   - When the upstream side finishes first, the client read is unblocked
//     immediately instead of waiting out the 5s drain deadline. An upstream
//     that answers CONNECT with 200 and closes a moment later would otherwise
//     hold the client for five extra seconds before the EOF is delivered.
//   - Byte counts let the caller recognise "client spoke, upstream answered
//     nothing, then closed" - a reliable sign that this upstream has no route
//     to the destination family, even though Copy swallows io.EOF and Relay
//     therefore returns nil.
func RelayTunnel(left, right net.Conn) (clientBytes, upstreamBytes int64, upstreamEOF bool, err error) {
	cl := &countingConn{Conn: left}
	cr := &countingConn{Conn: right}
	var err1, err2 error
	var wg sync.WaitGroup
	var wait = 5 * time.Second

	wg.Go(func() {
		_, err1 = Copy(cr, cl)
		// Client finished first: still give the upstream a window to flush
		// whatever response it may already be sending.
		cr.SetReadDeadline(time.Now().Add(wait))
	})

	_, err2 = Copy(cl, cr)
	// Upstream finished first: no more bytes can arrive for the client, so do
	// not make it wait for the drain timeout.
	cl.SetReadDeadline(time.Now())
	wg.Wait()

	// "The upstream closed first" needs more than err2 == nil. A nil err2 only
	// says the read on the upstream side reached EOF; the client may simply
	// have finished its own side first (browser cancel, CloseWrite after an
	// upload) and the upstream then closed without a reply within the drain
	// window. That is not evidence the upstream cannot reach the destination
	// family. The client let go first when its Copy returned nil (clean FIN) or
	// when its reader saw a non-timeout error (reset).
	clientLetGo := err1 == nil || (cl.readErr != nil && !isTimeoutErr(cl.readErr))
	upstreamEOF = err2 == nil && !clientLetGo

	if err1 != nil && !isTimeoutErr(err1) {
		err = err1
	} else if err2 != nil && !isTimeoutErr(err2) {
		err = err2
	}
	return cl.read.Load(), cr.read.Load(), upstreamEOF, err
}

// isTimeoutErr reports whether err is a deadline that was armed locally (ours
// or the caller's), which says nothing about the peer.
func isTimeoutErr(err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, os.ErrDeadlineExceeded) {
		return true
	}
	var ne net.Error
	return errors.As(err, &ne) && ne.Timeout()
}

// Copy copies from src to dst.
func Copy(dst io.Writer, src io.Reader) (written int64, err error) {
	dst = underlyingWriter(dst)
	switch runtime.GOOS {
	case "linux", "windows", "dragonfly", "freebsd", "solaris":
		if _, ok := dst.(*net.TCPConn); ok && worthTry(src) {
			if wt, ok := src.(io.WriterTo); ok {
				return wt.WriteTo(dst)
			}
			if rt, ok := dst.(io.ReaderFrom); ok {
				return rt.ReadFrom(src)
			}
		}
	}
	return CopyBuffer(dst, src)
}

func underlyingWriter(c io.Writer) io.Writer {
	if wrap, ok := c.(*Conn); ok {
		return wrap.Conn
	}
	return c
}

func worthTry(src io.Reader) bool {
	switch v := src.(type) {
	case *net.TCPConn, *net.UnixConn:
		return true
	case *io.LimitedReader:
		return worthTry(v.R)
	case *Conn:
		return worthTry(v.Conn)
	case *os.File:
		fi, err := v.Stat()
		if err != nil {
			return false
		}
		return fi.Mode().IsRegular()
	default:
		return false
	}
}

// CopyN copies n bytes (or until an error) from src to dst.
func CopyN(dst io.Writer, src io.Reader, n int64) (written int64, err error) {
	written, err = Copy(dst, io.LimitReader(src, n))
	if written == n {
		return n, nil
	}
	if written < n && err == nil {
		// src stopped early; must have been EOF.
		err = io.EOF
	}
	return
}

// CopyBuffer copies from src to dst with a userspace buffer.
func CopyBuffer(dst io.Writer, src io.Reader) (written int64, err error) {
	size := TCPBufSize
	if l, ok := src.(*io.LimitedReader); ok && int64(size) > l.N {
		if l.N < 1 {
			size = 1
		} else {
			size = int(l.N)
		}
	}

	buf := pool.GetBuffer(size)
	defer pool.PutBuffer(buf)

	for {
		nr, er := src.Read(buf)
		if nr > 0 {
			nw, ew := dst.Write(buf[0:nr])
			if nw > 0 {
				written += int64(nw)
			}
			if ew != nil {
				err = ew
				break
			}
			if nr != nw {
				err = io.ErrShortWrite
				break
			}
		}
		if er != nil {
			if er != io.EOF {
				err = er
			}
			break
		}
	}
	return written, err
}

// CopyUDP copys from src to dst at target with read timeout.
// if step sets to non-zero value,
// the read timeout will be increased from 0 to timeout by step in every read operation.
func CopyUDP(dst net.PacketConn, writeTo net.Addr, src net.PacketConn, timeout time.Duration, step time.Duration) error {
	buf := pool.GetBuffer(UDPBufSize)
	defer pool.PutBuffer(buf)

	var t time.Duration
	for {
		if t += step; t == 0 || t > timeout {
			t = timeout
		}

		src.SetReadDeadline(time.Now().Add(t))
		n, addr, err := src.ReadFrom(buf)
		if err != nil {
			return err
		}

		if writeTo != nil {
			addr = writeTo
		}

		_, err = dst.WriteTo(buf[:n], addr)
		if err != nil {
			return err
		}
	}
}
