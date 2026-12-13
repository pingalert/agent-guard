package kill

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

	"github.com/pingalert/agent-guard/internal/shared/valkey"
)

const clientTestTenant = "01999999-0000-7000-8000-0000000000b1"

// TestKillValkeyStoreWithClientRequiresAuth (F5): the kill store refuses a nil client and one without AUTH.
func TestKillValkeyStoreWithClientRequiresAuth(t *testing.T) {
	if _, err := NewValkeyStoreWithClient(nil); err == nil {
		t.Fatal("nil client accepted")
	}
	if _, err := NewValkeyStoreWithClient(testClient(t, "127.0.0.1:6390", "")); err == nil {
		t.Fatal("client without AUTH accepted")
	}
	if _, err := NewValkeyStoreWithClient(testClient(t, "127.0.0.1:6390", "pw")); err != nil {
		t.Fatal(err)
	}
	if _, err := NewValkeyStore("127.0.0.1:6390", ""); err == nil {
		t.Fatal("plain-TCP store without a password accepted")
	}
}

// TestKillValkeyStoreSnapshotBound (F14): a 4 MiB snapshot is read whole; one byte more is unavailable; a nil reply
// is not published; Store SETs without expiry.
func TestKillValkeyStoreSnapshotBound(t *testing.T) {
	ctx := context.Background()
	for _, c := range []struct {
		size int
		ok   bool
	}{{maxSnapshotBytes, true}, {maxSnapshotBytes + 1, false}} {
		body := strings.Repeat("k", c.size)
		f := startStoreFake(t, func([]string) string { return "$" + strconv.Itoa(len(body)) + "\r\n" + body + "\r\n" })
		store, err := NewValkeyStoreWithClient(testClient(t, f.addr(), "pw"))
		if err != nil {
			t.Fatal(err)
		}
		raw, err := store.Fetch(ctx, clientTestTenant)
		if c.ok && (err != nil || len(raw) != c.size) {
			t.Fatalf("%d-byte snapshot: %d bytes, %v", c.size, len(raw), err)
		}
		if !c.ok && !errors.Is(err, ErrStoreUnavailable) {
			t.Fatalf("%d-byte snapshot: %d bytes, %v; want ErrStoreUnavailable", c.size, len(raw), err)
		}
	}
	f := startStoreFake(t, func(args []string) string {
		if strings.EqualFold(args[0], "GET") {
			return "$-1\r\n"
		}
		return "+OK\r\n"
	})
	store, _ := NewValkeyStoreWithClient(testClient(t, f.addr(), "pw"))
	if _, err := store.Fetch(ctx, clientTestTenant); !errors.Is(err, ErrNotPublished) {
		t.Fatalf("nil reply: %v", err)
	}
	if err := store.Store(ctx, clientTestTenant, []byte("snap")); err != nil {
		t.Fatal(err)
	}
	if set := f.named("SET"); len(set) != 1 || len(set[0]) != 3 || set[0][1] != SnapshotKey(clientTestTenant) {
		t.Fatalf("SET %q", set)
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
