package taint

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

// TestValkeyRunStoreWithClientRequiresAuth (F5): the run-taint store refuses a nil client and one without AUTH.
func TestValkeyRunStoreWithClientRequiresAuth(t *testing.T) {
	if _, err := NewValkeyRunStoreWithClient(nil); err == nil {
		t.Fatal("nil client accepted")
	}
	if _, err := NewValkeyRunStoreWithClient(testClient(t, "127.0.0.1:6390", "")); err == nil {
		t.Fatal("client without AUTH accepted")
	}
	if _, err := NewValkeyRunStoreWithClient(testClient(t, "127.0.0.1:6390", "pw")); err != nil {
		t.Fatal(err)
	}
}

// TestValkeyRunStoreRepliesBounded (F15): a reply of 129 members, or with one 513-byte member, is unavailable, never
// decoded; 128 members within the bounds still decode as before.
func TestValkeyRunStoreRepliesBounded(t *testing.T) {
	ctx := context.Background()
	members := []string{"o:" + tenantA, "s:started", "c:secret"}
	for len(members) < 129 {
		members = append(members, "l:pii")
	}
	run := Run{ID: runA, LeaseUntil: time.Now().Add(time.Minute)}
	for name, reply := range map[string]string{
		"129 members":     bulkArray(members...),
		"513-byte member": bulkArray("o:"+tenantA, "s:started", "c:secret", "l:"+strings.Repeat("x", 511)),
		"513-byte status": "+" + strings.Repeat("x", 513) + "\r\n",
	} {
		f := startFakeValkey(t, reply)
		store, err := NewValkeyRunStoreWithClient(testClient(t, f.ln.Addr().String(), "pw"))
		if err != nil {
			t.Fatal(err)
		}
		if got, err := store.Get(ctx, tenantA, runA); !errors.Is(err, ErrRunStoreUnavailable) {
			t.Fatalf("%s: Get = %+v %v, want ErrRunStoreUnavailable", name, got, err)
		}
		if name != "513-byte status" {
			continue
		}
		if err := store.Start(ctx, tenantA, run); !errors.Is(err, ErrRunStoreUnavailable) {
			t.Fatalf("%s: Start = %v", name, err)
		}
	}
	f := startFakeValkey(t, bulkArray(members[:128]...))
	store, _ := NewValkeyRunStoreWithClient(testClient(t, f.ln.Addr().String(), "pw"))
	if got, err := store.Get(ctx, tenantA, runA); err != nil || got.Level() != Secret {
		t.Fatalf("128 members: %+v %v", got, err)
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
