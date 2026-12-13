package valkey

import (
	"context"
	"maps"
	"slices"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus"
)

// TestRegisterMetrics (F20): the nine collectors gather under fixed names and closed label sets; each of the eight
// counters rises by exactly one when its outcome is caused once; a second registration fails.
func TestRegisterMetrics(t *testing.T) {
	reg := prometheus.NewRegistry()
	if err := RegisterMetrics(reg); err != nil {
		t.Fatal(err)
	}
	read := func() map[string]float64 {
		t.Helper()
		families, err := reg.Gather()
		if err != nil {
			t.Fatal(err)
		}
		out := map[string]float64{}
		for _, mf := range families {
			for _, m := range mf.GetMetric() {
				key := mf.GetName()
				for _, l := range m.GetLabel() {
					if l.GetName() != "result" {
						t.Fatalf("%s has label %s", key, l.GetName())
					}
					key += "/" + l.GetValue()
				}
				if m.GetCounter() != nil {
					out[key] = m.GetCounter().GetValue()
				} else {
					out[key] = m.GetGauge().GetValue()
				}
			}
		}
		return out
	}
	const conns, cmds = "valkey_client_connections_total/", "valkey_client_commands_total/"
	counters := []string{cmds + "io_error", cmds + "ok", cmds + "pool_timeout", cmds + "reply_error", conns + "auth_error",
		conns + "dial_error", conns + "ok", conns + "tls_error"}
	wantKeys := slices.Sorted(slices.Values(append(slices.Clone(counters), "valkey_client_connections_open")))
	if keys := slices.Sorted(maps.Keys(read())); !slices.Equal(keys, wantKeys) {
		t.Fatalf("series %q, want %q", keys, wantKeys)
	}

	ctx := context.Background()
	f := newFake(t, func(fc *fakeConn, args []string) bool {
		switch args[0] {
		case "ERR":
			return fc.write("-ERR boom\r\n")
		case "GONE":
			return false
		}
		return fc.standard(args, "")
	})
	warm := newClient(t, Config{Addr: f.addr(), Options: Options{PoolSize: 1}})
	ca, other := newCA(t, "valkey test CA"), newCA(t, "unrelated CA")
	ft := startFake(t, ca.serverTLS(t), respond(""))
	fa := newFake(t, respond("right"))
	for _, c := range []struct {
		name  string
		cause func()
		rises []string
	}{
		{"dial and command", func() { _, _ = warm.Do(ctx, "PING") }, []string{conns + "ok", cmds + "ok"}},
		{"error reply", func() { _, _ = warm.Do(ctx, "ERR") }, []string{cmds + "reply_error"}},
		{"I/O failure", func() { _, _ = warm.Do(ctx, "GONE") }, []string{cmds + "io_error"}},
		{"refused dial", func() { _, _ = newClient(t, Config{Addr: closedPort(t)}).Do(ctx, "PING") },
			[]string{conns + "dial_error", cmds + "io_error"}},
		{"TLS failure", func() {
			cfg := Config{Addr: ft.addr(), Options: Options{TLS: TLSConfig{Enabled: true, CAFile: writePEM(t, "o.pem", other.pem)}}}
			_, _ = newClient(t, cfg).Do(ctx, "PING")
		}, []string{conns + "tls_error", cmds + "io_error"}},
		{"AUTH refusal", func() { _, _ = newClient(t, Config{Addr: fa.addr(), Password: "wrong"}).Do(ctx, "PING") },
			[]string{conns + "auth_error", cmds + "io_error"}},
		{"pool timeout", func() {
			c := newClient(t, Config{Addr: f.addr(), Options: Options{PoolSize: 1}})
			c.slots <- struct{}{}
			defer func() { <-c.slots }()
			wctx, cancel := context.WithTimeout(ctx, 50*time.Millisecond)
			defer cancel()
			_, _ = c.Do(wctx, "PING")
		}, []string{cmds + "pool_timeout"}},
	} {
		before := read()
		c.cause()
		after := read()
		for _, key := range counters {
			want := 0.0
			if slices.Contains(c.rises, key) {
				want = 1
			}
			if d := after[key] - before[key]; d != want {
				t.Fatalf("%s: %s rose by %v, want %v", c.name, key, d, want)
			}
		}
	}
	if err := RegisterMetrics(reg); err == nil {
		t.Fatal("a second registration on one registry succeeded")
	}
}
