package replay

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
	"github.com/prometheus/client_golang/prometheus"
	dto "github.com/prometheus/client_model/go"
)

// the Valkey replay cache over a RESP listener (the storeFake pattern of
// internal/shared/kill/store_client_test.go). The listener keeps SET NX keys in memory; its
// reply can be replaced to answer an error, an unexpected value or nothing.

const (
	tokKey  = "tok:0000000000000000000000000000000000000000000000000000000000000001"
	dpopKey = "dpop:00000000000000000000000000000000000000000000000000000000000000ff"
)

type respFake struct {
	ln    net.Listener
	mu    sync.Mutex
	cmds  [][]string
	keys  map[string]bool
	reply func(args []string) string // nil: SET NX semantics
}

func startRespFake(t *testing.T) *respFake {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	f := &respFake{ln: ln, keys: map[string]bool{}}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go f.serve(conn)
		}
	}()
	return f
}

func (f *respFake) serve(conn net.Conn) {
	defer func() { _ = conn.Close() }()
	r := bufio.NewReader(conn)
	for {
		args, err := readCommand(r)
		if err != nil {
			return
		}
		f.mu.Lock()
		f.cmds = append(f.cmds, args)
		out := "+OK\r\n"
		switch {
		case strings.EqualFold(args[0], "AUTH"):
		case f.reply != nil:
			out = f.reply(args)
		case f.keys[args[1]]:
			out = "$-1\r\n"
		default:
			f.keys[args[1]] = true
		}
		f.mu.Unlock()
		if out == "" {
			return
		}
		if _, err := io.WriteString(conn, out); err != nil {
			return
		}
	}
}

func (f *respFake) sets() [][]string {
	f.mu.Lock()
	defer f.mu.Unlock()
	var out [][]string
	for _, c := range f.cmds {
		if strings.EqualFold(c[0], "SET") {
			out = append(out, c)
		}
	}
	return out
}

func (f *respFake) setReply(reply func(args []string) string) {
	f.mu.Lock()
	f.reply = reply
	f.mu.Unlock()
}

func readCommand(r *bufio.Reader) ([]string, error) {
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

// counterValue reads a counter without prometheus/testutil (whose diff dependency is not in go.mod).
func counterValue(t testing.TB, c prometheus.Metric) float64 {
	t.Helper()
	var m dto.Metric
	if err := c.Write(&m); err != nil {
		t.Fatal(err)
	}
	return m.GetCounter().GetValue()
}

func newStore(t *testing.T, addr string, reg prometheus.Registerer) *Store {
	t.Helper()
	client, err := valkey.New(valkey.Config{Addr: addr, Password: "fixture-password", CommandTimeout: time.Second})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = client.Close() })
	store, err := New(Config{Client: client, Registerer: reg})
	if err != nil {
		t.Fatal(err)
	}
	return store
}

// TestClaimSetsOnce: a fresh key is one SET wim:replay:<key> 1 PX <ms> NX answered OK (true); the
// same key again is the nil reply (false); every claim is counted by kind and result.
func TestClaimSetsOnce(t *testing.T) {
	f := startRespFake(t)
	reg := prometheus.NewRegistry()
	store := newStore(t, f.ln.Addr().String(), reg)
	families, err := reg.Gather()
	if err != nil {
		t.Fatal(err)
	}
	if len(families) != 1 || families[0].GetName() != "wim_replay_claims_total" || len(families[0].GetMetric()) != 6 {
		t.Fatalf("registered families %v, want wim_replay_claims_total with all 6 series from zero", families)
	}
	ctx := context.Background()
	if fresh, err := store.Claim(ctx, tokKey, 121*time.Second); err != nil || !fresh {
		t.Fatalf("first claim = %t %v, want fresh", fresh, err)
	}
	if fresh, err := store.Claim(ctx, tokKey, 121*time.Second); err != nil || fresh {
		t.Fatalf("second claim = %t %v, want replayed", fresh, err)
	}
	if fresh, err := store.Claim(ctx, dpopKey, 120*time.Second); err != nil || !fresh {
		t.Fatalf("proof claim = %t %v, want fresh", fresh, err)
	}
	sets := f.sets()
	want := []string{"SET", "wim:replay:" + tokKey, "1", "PX", "121000", "NX"}
	if len(sets) != 3 || strings.Join(sets[0], " ") != strings.Join(want, " ") || sets[2][1] != "wim:replay:"+dpopKey || sets[2][4] != "120000" {
		t.Fatalf("commands %q", sets)
	}
	for _, c := range []struct {
		kind, result string
		want         float64
	}{{"tok", "fresh", 1}, {"tok", "replayed", 1}, {"tok", "unavailable", 0}, {"dpop", "fresh", 1}, {"dpop", "replayed", 0}, {"dpop", "unavailable", 0}} {
		if got := counterValue(t, store.claims.WithLabelValues(c.kind, c.result)); got != c.want {
			t.Fatalf("wim_replay_claims_total{kind=%q,result=%q} = %v, want %v", c.kind, c.result, got, c.want)
		}
	}
}

// TestClaimFailsClosed: an error reply, an unexpected reply, a dropped connection and an
// unreachable server are errors (never a fresh claim), counted unavailable; a key that is not a
// verifier digest or a ttl outside 1 ms..MaxTTL is ErrKey with nothing sent.
func TestClaimFailsClosed(t *testing.T) {
	f := startRespFake(t)
	store := newStore(t, f.ln.Addr().String(), nil)
	ctx := context.Background()
	for name, reply := range map[string]string{
		"error reply":   "-READONLY You can't write against a read only replica.\r\n",
		"integer reply": ":1\r\n",
		"other string":  "+QUEUED\r\n",
		"no reply":      "",
	} {
		f.setReply(func([]string) string { return reply })
		if fresh, err := store.Claim(ctx, tokKey, time.Minute); err == nil || fresh {
			t.Fatalf("%s: %t %v, want an error", name, fresh, err)
		}
	}
	if got := counterValue(t, store.claims.WithLabelValues("tok", "unavailable")); got != 4 {
		t.Fatalf("unavailable = %v, want 4", got)
	}
	f.setReply(nil)
	before := len(f.sets())
	for name, c := range map[string]struct {
		key string
		ttl time.Duration
	}{
		"raw jti":         {"tok:jti-0001", time.Minute},
		"no kind":         {strings.Repeat("0", 64), time.Minute},
		"other kind":      {"run:" + strings.Repeat("0", 64), time.Minute},
		"upper-case hex":  {"tok:" + strings.Repeat("A", 64), time.Minute},
		"zero ttl":        {tokKey, 0},
		"ttl over MaxTTL": {tokKey, MaxTTL + time.Millisecond},
	} {
		if fresh, err := store.Claim(ctx, c.key, c.ttl); !errors.Is(err, ErrKey) || fresh {
			t.Fatalf("%s: %t %v, want ErrKey", name, fresh, err)
		}
	}
	if len(f.sets()) != before {
		t.Fatal("a refused key was sent")
	}
	if fresh, err := store.Claim(ctx, tokKey, MaxTTL); err != nil || !fresh {
		t.Fatalf("ttl MaxTTL: %t %v", fresh, err)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	closed := ln.Addr().String()
	_ = ln.Close()
	if fresh, err := newStore(t, closed, nil).Claim(ctx, dpopKey, time.Minute); !errors.Is(err, valkey.ErrUnavailable) || fresh {
		t.Fatalf("unreachable: %t %v", fresh, err)
	}
}

// TestNewNeedsAuthenticatedClient: a nil client or one without AUTH is refused.
func TestNewNeedsAuthenticatedClient(t *testing.T) {
	if _, err := New(Config{}); err == nil {
		t.Fatal("nil client accepted")
	}
	client, err := valkey.New(valkey.Config{Addr: "127.0.0.1:6379"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err = New(Config{Client: client}); err == nil {
		t.Fatal("a client without AUTH accepted")
	}
}
