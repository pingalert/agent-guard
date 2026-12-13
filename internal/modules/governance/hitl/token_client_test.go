package hitl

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

const clientTestJTI = "01999999-0000-7000-8000-0000000000a1"

// TestValkeyTokenStoreWithClientRequiresAuth (F5): the HITL token store refuses a nil client and one without AUTH.
func TestValkeyTokenStoreWithClientRequiresAuth(t *testing.T) {
	if _, err := NewValkeyTokenStoreWithClient(nil); err == nil {
		t.Fatal("nil client accepted")
	}
	if _, err := NewValkeyTokenStoreWithClient(testClient(t, "127.0.0.1:6390", "")); err == nil {
		t.Fatal("client without AUTH accepted")
	}
	if _, err := NewValkeyTokenStoreWithClient(testClient(t, "127.0.0.1:6390", "pw")); err != nil {
		t.Fatal(err)
	}
	if _, err := NewValkeyTokenStore("127.0.0.1:6390", ""); err == nil {
		t.Fatal("plain-TCP store without a password accepted")
	}
}

// TestValkeyTokenStoreNeverRetries (F12): Put sends SET ... PX ms NX; a Consume whose connection drops after the
// EVAL was written fails, and the EVAL is sent exactly once.
func TestValkeyTokenStoreNeverRetries(t *testing.T) {
	digest := strings.Repeat("ab", 32)
	f := startStoreFake(t, func(args []string) string {
		if strings.EqualFold(args[0], "EVAL") {
			return ""
		}
		return "+OK\r\n"
	})
	store, err := NewValkeyTokenStoreWithClient(testClient(t, f.addr(), "pw"))
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	if err := store.Put(ctx, clientTestJTI, digest, time.Minute); err != nil {
		t.Fatal(err)
	}
	if set := f.named("SET"); len(set) != 1 || set[0][3] != "PX" || set[0][4] != "60000" || set[0][5] != "NX" {
		t.Fatalf("SET %q", set)
	}
	if got, err := store.Consume(ctx, clientTestJTI, digest); !errors.Is(err, ErrTokenUnavailable) || got != Unknown {
		t.Fatalf("Consume after a lost reply = %v %v", got, err)
	}
	if evals := f.named("EVAL"); len(evals) != 1 || evals[0][1] != consumeScript {
		t.Fatalf("EVAL sent %d times, want once", len(evals))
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
