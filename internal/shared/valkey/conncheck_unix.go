//go:build unix

package valkey

import (
	"crypto/tls"
	"errors"
	"io"
	"net"
	"syscall"
)

// errUnexpectedRead: an idle connection's socket holds bytes nobody asked for (a stray reply, a TLS close_notify).
var errUnexpectedRead = errors.New("valkey: unexpected bytes on an idle connection")

// connCheck reads one byte from the idle connection's socket without waiting (the descriptor is non-blocking and
// the callback returns true, so the runtime never parks): EAGAIN means alive and empty; a read of 0 bytes means the
// server closed it; any byte means the stream is out of step. A TLS connection is checked on its TCP socket, whose
// bytes nothing else will read once the connection is discarded. A zero-wait Peek through bufio cannot do this: an
// expired deadline fails the read before it reaches the socket, so a closed connection reads as alive.
func connCheck(c net.Conn) error {
	if tc, ok := c.(*tls.Conn); ok {
		c = tc.NetConn()
	}
	sc, ok := c.(syscall.Conn)
	if !ok {
		return nil
	}
	rc, err := sc.SyscallConn()
	if err != nil {
		return err
	}
	var checkErr error
	err = rc.Read(func(fd uintptr) bool {
		var buf [1]byte
		n, rerr := syscall.Read(int(fd), buf[:])
		switch {
		case n == 0 && rerr == nil:
			checkErr = io.EOF
		case n > 0:
			checkErr = errUnexpectedRead
		case errors.Is(rerr, syscall.EAGAIN) || errors.Is(rerr, syscall.EWOULDBLOCK):
			checkErr = nil
		default:
			checkErr = rerr
		}
		return true
	})
	if err != nil {
		return err
	}
	return checkErr
}
