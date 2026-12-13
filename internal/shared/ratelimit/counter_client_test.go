package ratelimit

import (
	"bufio"
	"context"
	"errors"
	"io"
	"net"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/pingalert/agent-guard/internal/shared/valkey"
)

// TestValkeyCounterOnSharedClient (F16): INCR, EXPIRE ... NX and TTL integers give the count and the TTL, on one
// pooled connection; a nil client is refused and an error reply is unavailable.
func TestValkeyCounterOnSharedClient(t *testing.T) {
	if _, err := NewValkeyCounterWithClient(nil); err == nil {
		t.Fatal("nil client accepted")
	}
	f := startStoreFake(t, func(args []string) string {
		switch strings.ToUpper(args[0]) {
		case "INCR", "EXPIRE":
			return ":1\r\n"
		case "TTL":
			return ":60\r\n"
		}
		return "-ERR unknown command\r\n"
	})
	counter, err := NewValkeyCounterWithClient(testClient(t, f.addr(), ""))
	if err != nil {
		t.Fatal(err)
	}
	count, ttl, err := counter.IncrWindow(context.Background(), "rl/k", time.Minute)
	if err != nil || count != 1 || ttl != time.Minute {
		t.Fatalf("IncrWindow = %d %v %v", count, ttl, err)
	}
	if exp := f.named("EXPIRE"); len(exp) != 1 || strings.Join(exp[0], " ") != "EXPIRE rl/k 60 NX" {
		t.Fatalf("EXPIRE %q", exp)
	}
	if n := f.acceptCount(); n != 1 {
		t.Fatalf("%d connections, want 1", n)
	}
	bad := startStoreFake(t, func([]string) string { return "-WRONGTYPE wrong kind of value\r\n" })
	cb, _ := NewValkeyCounterWithClient(testClient(t, bad.addr(), ""))
	if _, _, err := cb.IncrWindow(context.Background(), "rl/k", time.Minute); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("error reply: %v", err)
	}
}

// storeFake is a RESP listener for the shared client (the pattern of propagate_test.go's fakeValkey): AUTH is
// answered +OK, every other command by reply ("" closes the connection without a reply); it records the commands
// and counts accepted connections.
type storeFake struct {
	ln      net.Listener
	reply   func(args []string) string
	mu      sync.Mutex
	cmds    [][]string
	accepts int
}

func startStoreFake(t *testing.T, reply func(args []string) string) *storeFake {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	f := &storeFake{ln: ln, reply: reply}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			f.mu.Lock()
			f.accepts++
			f.mu.Unlock()
			go f.serve(conn)
		}
	}()
	return f
}

func (f *storeFake) addr() string { return f.ln.Addr().String() }

func (f *storeFake) serve(conn net.Conn) {
	defer func() { _ = conn.Close() }()
	r := bufio.NewReader(conn)
	for {
		args, err := readStoreCommand(r)
		if err != nil {
			return
		}
		f.mu.Lock()
		f.cmds = append(f.cmds, args)
		f.mu.Unlock()
		out := "+OK\r\n"
		if !strings.EqualFold(args[0], "AUTH") {
			out = f.reply(args)
		}
		if out == "" {
			return
		}
		if _, err := io.WriteString(conn, out); err != nil {
			return
		}
	}
}

// named returns the recorded commands named name.
func (f *storeFake) named(name string) [][]string {
	f.mu.Lock()
	defer f.mu.Unlock()
	var out [][]string
	for _, c := range f.cmds {
		if strings.EqualFold(c[0], name) {
			out = append(out, c)
		}
	}
	return out
}

func (f *storeFake) acceptCount() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.accepts
}

func readStoreCommand(r *bufio.Reader) ([]string, error) {
	line, err := r.ReadString('\n')
	if err != nil || !strings.HasPrefix(line, "*") {
		return nil, errors.New("bad command")
	}
	n, _ := strconv.Atoi(strings.TrimSpace(line[1:]))
	args := make([]string, 0, n)
	for range n {
		head, err := r.ReadString('\n')
		if err != nil {
			return nil, err
		}
		size, _ := strconv.Atoi(strings.TrimSpace(head[1:]))
		buf := make([]byte, size+2)
		if _, err = io.ReadFull(r, buf); err != nil {
			return nil, err
		}
		args = append(args, string(buf[:size]))
	}
	return args, nil
}

// testClient builds a client on addr (tests may call valkey.New; binaries use valkey.Shared).
func testClient(t *testing.T, addr, password string) *valkey.Client {
	t.Helper()
	c, err := valkey.New(valkey.Config{Addr: addr, Password: password})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = c.Close() })
	return c
}
