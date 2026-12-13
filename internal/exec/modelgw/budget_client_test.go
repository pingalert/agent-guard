package modelgw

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
	"github.com/prometheus/client_golang/prometheus"
)

const clientTestTenant = "01999999-0000-7000-8000-0000000000c1"

// dialErrors reads the shared client's dial_error counter through its metrics.
func dialErrors(t *testing.T, reg *prometheus.Registry) float64 {
	t.Helper()
	families, err := reg.Gather()
	if err != nil {
		t.Fatal(err)
	}
	for _, mf := range families {
		if mf.GetName() != "valkey_client_connections_total" {
			continue
		}
		for _, m := range mf.GetMetric() {
			for _, l := range m.GetLabel() {
				if l.GetName() == "result" && l.GetValue() == "dial_error" {
					return m.GetCounter().GetValue()
				}
			}
		}
	}
	t.Fatal("no dial_error series")
	return 0
}

// TestBudgetRetriesOnlyUnsent (F12): a debit whose reply was lost after INCRBY was written is sent once and fails;
// a refused dial (nothing sent) is retried once; a nil client is refused.
func TestBudgetRetriesOnlyUnsent(t *testing.T) {
	if _, err := NewValkeyBudgetWithClient(nil, ""); err == nil {
		t.Fatal("nil client accepted")
	}
	ctx := context.Background()
	f := startStoreFake(t, func(args []string) string {
		if strings.EqualFold(args[0], "INCRBY") {
			return ""
		}
		return ":0\r\n"
	})
	budget, err := NewValkeyBudgetWithClient(testClient(t, f.addr(), "pw"), "")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := budget.Reserve(ctx, clientTestTenant, 10, 100); !errors.Is(err, ErrBudgetUnavailable) {
		t.Fatalf("lost reply: %v", err)
	}
	if n := len(f.named("INCRBY")); n != 1 {
		t.Fatalf("INCRBY sent %d times after a lost reply, want 1", n)
	}

	reg := prometheus.NewRegistry()
	if err := valkey.RegisterMetrics(reg); err != nil {
		t.Fatal(err)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	closed := ln.Addr().String()
	_ = ln.Close()
	refused, _ := NewValkeyBudgetWithClient(testClient(t, closed, ""), "")
	before := dialErrors(t, reg)
	if _, err := refused.Reserve(ctx, clientTestTenant, 10, 100); !errors.Is(err, ErrBudgetUnavailable) {
		t.Fatalf("refused dial: %v", err)
	}
	if d := dialErrors(t, reg) - before; d != 2 {
		t.Fatalf("%v dial attempts on a closed port, want 2 (one retry of an unsent INCRBY)", d)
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
