package identity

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

// TestValkeyStoreWithClientRequiresAuth (F5): the session store refuses a nil client and one without AUTH.
func TestValkeyStoreWithClientRequiresAuth(t *testing.T) {
	if _, err := NewValkeyStoreWithClient(nil, "ns:"); err == nil {
		t.Fatal("nil client accepted")
	}
	if _, err := NewValkeyStoreWithClient(testClient(t, "127.0.0.1:6390", ""), "ns:"); err == nil {
		t.Fatal("client without AUTH accepted")
	}
	if _, err := NewValkeyStoreWithClient(testClient(t, "127.0.0.1:6390", "pw"), "ns:"); err != nil {
		t.Fatal(err)
	}
	if _, err := NewValkeyStore("127.0.0.1:6390", "", "ns:"); err == nil {
		t.Fatal("plain-TCP store without a password accepted")
	}
}

// TestValkeyStoreOnSharedClient (F16): sessions and opaque values round-trip on one pooled connection (one AUTH);
// a missing key is not found, never an empty value.
func TestValkeyStoreOnSharedClient(t *testing.T) {
	var mu sync.Mutex
	data := map[string]string{}
	f := startStoreFake(t, func(args []string) string {
		mu.Lock()
		defer mu.Unlock()
		switch strings.ToUpper(args[0]) {
		case "SET":
			data[args[1]] = args[2]
			return "+OK\r\n"
		case "GET":
			v, ok := data[args[1]]
			if !ok {
				return "$-1\r\n"
			}
			return "$" + strconv.Itoa(len(v)) + "\r\n" + v + "\r\n"
		case "DEL":
			delete(data, args[1])
			return ":1\r\n"
		case "SADD", "SREM", "EXPIRE":
			// Console P0-2's set index; this test checks only the string keys.
			return ":1\r\n"
		}
		return "-ERR unknown command\r\n"
	})
	store, err := NewValkeyStoreWithClient(testClient(t, f.addr(), "pw"), "ns:")
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	session := Session{ID: "s1", TenantID: "t1", PrincipalID: "p1", CSRF: "c"}
	if err := store.PutSession(ctx, session, time.Minute); err != nil {
		t.Fatal(err)
	}
	if got, err := store.GetSession(ctx, "s1"); err != nil || got.ID != "s1" || got.PrincipalID != "p1" {
		t.Fatalf("GetSession: %+v %v", got, err)
	}
	if err := store.DeleteSession(ctx, "s1"); err != nil {
		t.Fatal(err)
	}
	if _, err := store.GetSession(ctx, "s1"); !errors.Is(err, errNotFound) {
		t.Fatalf("deleted session: %v", err)
	}
	if v, err := store.GetOpaque(ctx, "missing"); !errors.Is(err, errNotFound) || v != "" {
		t.Fatalf("missing key read as %q, %v", v, err)
	}
	if set := f.named("SET"); len(set) != 2 || set[0][3] != "EX" || set[0][4] != "60" {
		t.Fatalf("SET commands %q", set)
	}
	if n, auths := f.acceptCount(), len(f.named("AUTH")); n != 1 || auths != 1 {
		t.Fatalf("%d connections and %d AUTHs, want one each", n, auths)
	}
	f2 := startStoreFake(t, func([]string) string { return "-ERR boom\r\n" })
	broken, _ := NewValkeyStoreWithClient(testClient(t, f2.addr(), "pw"), "ns:")
	if _, err := broken.GetOpaque(ctx, "k"); !errors.Is(err, ErrUnavailable) {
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
