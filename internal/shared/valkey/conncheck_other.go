//go:build !unix

package valkey

import "net"

// connCheck has no non-blocking socket read off unix; the binaries run on linux, so an idle connection is reused
// unchecked here (a failure then drops every idle connection, as on any platform).
func connCheck(net.Conn) error { return nil }
