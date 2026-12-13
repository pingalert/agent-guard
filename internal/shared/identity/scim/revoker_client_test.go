package scim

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

// TestValkeyRevokerWithClientRequiresAuth (F5): the SCIM revoker refuses a nil client and one without AUTH.
func TestValkeyRevokerWithClientRequiresAuth(t *testing.T) {
	if _, err := NewValkeyRevokerWithClient(nil, "ns:"); err == nil {
		t.Fatal("nil client accepted")
	}
	if _, err := NewValkeyRevokerWithClient(testClient(t, "127.0.0.1:6390", ""), "ns:"); err == nil {
		t.Fatal("client without AUTH accepted")
	}
	if _, err := NewValkeyRevokerWithClient(testClient(t, "127.0.0.1:6390", "pw"), "ns:"); err != nil {
		t.Fatal(err)
	}
	if _, err := NewValkeyRevoker("127.0.0.1:6390", "", "ns:"); err == nil {
		t.Fatal("plain-TCP revoker without a password accepted")
	}
}

// TestValkeyRevokerOnSharedClient (F16): every indexed session and its index key are deleted and counted; without a
// context deadline a pass is still bounded by 5 s, so an endless SCAN ends in ErrUnavailable within 2 x 5 s + 1 s.
func TestValkeyRevokerOnSharedClient(t *testing.T) {
	const index = "ns:session:t/t1/p/p1/"
	f := startStoreFake(t, func(args []string) string {
		switch strings.ToUpper(args[0]) {
		case "SCAN":
			return "*2\r\n$1\r\n0\r\n*2\r\n$" + strconv.Itoa(len(index)+2) + "\r\n" + index + "s1\r\n$" + strconv.Itoa(len(index)+2) + "\r\n" + index + "s2\r\n"
		case "GET":
			id := args[1][len(index):]
			return "$2\r\n" + id + "\r\n"
		case "DEL":
			return ":1\r\n"
		}
		return "-ERR unknown command\r\n"
	})
	rev, err := NewValkeyRevokerWithClient(testClient(t, f.addr(), "pw"), "ns:")
	if err != nil {
		t.Fatal(err)
	}
	n, err := rev.Revoke(context.Background(), "t1", "p1")
	if err != nil || n != 2 {
		t.Fatalf("Revoke = %d %v, want 2", n, err)
	}
	var deleted []string
	for _, c := range f.named("DEL") {
		deleted = append(deleted, c[1])
	}
	want := []string{"ns:session:id:s1", index + "s1", "ns:session:id:s2", index + "s2"}
	if strings.Join(deleted, " ") != strings.Join(want, " ") {
		t.Fatalf("DEL %q, want %q", deleted, want)
	}
	if scan := f.named("SCAN"); len(scan) != 1 || scan[0][3] != "ns:session:t/t1/p/p1/*" {
		t.Fatalf("SCAN %q", scan)
	}

	slow := startStoreFake(t, func(args []string) string {
		time.Sleep(300 * time.Millisecond)
		return "*2\r\n$1\r\n1\r\n*0\r\n"
	})
	rs, _ := NewValkeyRevokerWithClient(testClient(t, slow.addr(), "pw"), "ns:")
	result := make(chan error, 1)
	start := time.Now()
	go func() {
		_, err := rs.Revoke(context.Background(), "t1", "p1")
		result <- err
	}()
	select {
	case err := <-result:
		if !errors.Is(err, ErrUnavailable) {
			t.Fatalf("endless SCAN: %v", err)
		}
		if d := time.Since(start); d > 11*time.Second {
			t.Fatalf("endless SCAN ended after %v, past 2 x 5 s + 1 s", d)
		}
	case <-time.After(30 * time.Second):
		t.Fatal("endless SCAN not bounded within 30 s")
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
