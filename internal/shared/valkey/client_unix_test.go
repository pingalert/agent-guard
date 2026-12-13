//go:build unix

package valkey

import (
	"context"
	"testing"
	"time"
)

// TestReuseSkipsClosedIdle (F22): a pooled idle connection that the server closed
// (plain TCP, and TLS, whose close_notify connCheck reads on the unwrapped socket) or that received a stray reply
// while idle is never reused. The fake acts only on the test's signal, once the connection is pooled; the test then
// polls connCheck on that idle connection until it reports (2 s limit), and the next command must succeed with its
// own reply on a new connection.
func TestReuseSkipsClosedIdle(t *testing.T) {
	ca := newCA(t, "valkey test CA")
	caFile := writePEM(t, "ca.pem", ca.pem)
	for _, c := range []struct {
		name  string
		tls   bool
		stray bool
	}{
		{"plain close", false, false},
		{"TLS close", true, false},
		{"late stray reply", false, true},
	} {
		var f *fake
		cfg := Config{CommandTimeout: 5 * time.Second}
		if c.tls {
			f = startFake(t, ca.serverTLS(t), respond(""))
			cfg.TLS = TLSConfig{Enabled: true, CAFile: caFile}
		} else {
			f = newFake(t, respond(""))
		}
		cfg.Addr = f.addr()
		cl := newClient(t, cfg)
		if v, err := cl.Do(context.Background(), "PING"); err != nil || v.Str != "PONG" {
			t.Fatalf("%s: first command %+v %v", c.name, v, err)
		}
		if n := idleCount(cl); n != 1 {
			t.Fatalf("%s: %d idle connections after the first command, want 1", c.name, n)
		}
		// The test's signal: only now does the fake close its connection or send the stray.
		if c.stray {
			if !f.conn(0).write("+STRAY\r\n") {
				t.Fatalf("%s: the stray was not written", c.name)
			}
		} else {
			f.closeAll()
		}
		waitFor(t, c.name+": connCheck to report the idle connection", func() bool {
			cl.mu.Lock()
			defer cl.mu.Unlock()
			return len(cl.idle) == 1 && connCheck(cl.idle[0].nc) != nil
		})
		if v, err := cl.Do(context.Background(), "PING"); err != nil || v.Str != "PONG" {
			t.Fatalf("%s: the next command got %+v %v", c.name, v, err)
		}
		if n := f.accepts(); n != 2 {
			t.Fatalf("%s: accepts %d, want 2 (a new connection)", c.name, n)
		}
	}
}
