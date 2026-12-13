package main

import (
	"bytes"
	"context"
	"errors"
	"log"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

const tenant = "01999999-0000-7000-8000-000000000001"

// probe is a TCP listener that records every connection and tells a test's own sentinel
// connection (first byte 'S') apart from any other.
type probe struct {
	net.Listener
	mu       sync.Mutex
	others   int
	sentinel chan struct{}
}

func newProbe(t *testing.T) *probe {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	p := &probe{Listener: l, sentinel: make(chan struct{}, 1)}
	t.Cleanup(func() { _ = l.Close() })
	go func() {
		for {
			conn, err := l.Accept()
			if err != nil {
				return
			}
			// Connections are handled in arrival order, so anything that connected before the
			// sentinel is counted before the sentinel is reported.
			_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))
			first := make([]byte, 1)
			n, _ := conn.Read(first)
			_ = conn.Close()
			if n == 1 && first[0] == 'S' {
				p.sentinel <- struct{}{}
				continue
			}
			p.mu.Lock()
			p.others++
			p.mu.Unlock()
		}
	}()
	return p
}

// connections reports how many non-sentinel connections arrived up to now.
func (p *probe) connections(t *testing.T) int {
	t.Helper()
	conn, err := net.Dial("tcp", p.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := conn.Write([]byte("S")); err != nil {
		t.Fatal(err)
	}
	_ = conn.Close()
	select {
	case <-p.sentinel:
	case <-time.After(10 * time.Second):
		t.Fatal("probe did not see the sentinel")
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.others
}

func environment(t *testing.T, database, broker *probe, overrides map[string]string) func(string) string {
	t.Helper()
	dir := t.TempDir()
	dsn := "postgres://publisher:" + "pw-" + "fixture" + "@" + database.Addr().String() + "/platform?sslmode=disable&connect_timeout=2"
	if err := os.WriteFile(filepath.Join(dir, "database-url"), []byte(dsn+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	env := map[string]string{
		"KAFKA_PUBLISHER_ENABLED":    "true",
		"KAFKA_PUBLISHER_TENANT_ID":  tenant,
		"KAFKA_PUBLISHER_BROKERS":    broker.Addr().String(),
		"KAFKA_PUBLISHER_PLAINTEXT":  "true",
		"KAFKA_PUBLISHER_SECRET_DIR": dir,
	}
	for key, value := range overrides {
		env[key] = value
	}
	return func(key string) string { return env[key] }
}

// F2: with the pack flag off the process returns before it opens any socket: no connection to
// the database and none to the broker. The positive control (flag on) does reach the database.
func TestPublisherDisabledOpensNoSocket(t *testing.T) {
	// F18: whatever path run takes, the process log never holds the database URL or its password.
	var logged bytes.Buffer
	previous := log.Writer()
	log.SetOutput(&logged)
	defer func() {
		log.SetOutput(previous)
		if text := logged.String(); strings.Contains(text, "postgres://") || strings.Contains(text, "pw-"+"fixture") {
			t.Errorf("the publisher logged the database URL")
		}
	}()
	for _, flag := range []string{"", "false", "TRUE", "1", "on", " true"} {
		database, broker := newProbe(t), newProbe(t)
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		err := run(ctx, environment(t, database, broker, map[string]string{"KAFKA_PUBLISHER_ENABLED": flag}))
		cancel()
		if !errors.Is(err, errDisabled) {
			t.Fatalf("flag %q: %v", flag, err)
		}
		if d, b := database.connections(t), broker.connections(t); d != 0 || b != 0 {
			t.Fatalf("flag %q: pack off opened sockets (database %d, broker %d)", flag, d, b)
		}
	}
	// Enabled but misconfigured: refused before any socket as well.
	database, broker := newProbe(t), newProbe(t)
	for name, overrides := range map[string]map[string]string{
		"no brokers":       {"KAFKA_PUBLISHER_BROKERS": ""},
		"bad tenant":       {"KAFKA_PUBLISHER_TENANT_ID": "tenant"},
		"SASL, no secret":  {"KAFKA_PUBLISHER_SASL_MECHANISM": "PLAIN"},
		"no secret dir":    {"KAFKA_PUBLISHER_SECRET_DIR": ""},
		"bad health addr":  {"KAFKA_PUBLISHER_HEALTH_ADDR": "not an address"},
		"bad topic prefix": {"KAFKA_PUBLISHER_TOPIC_PREFIX": "Bad Prefix"},
	} {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		err := run(ctx, environment(t, database, broker, overrides))
		cancel()
		if err == nil || errors.Is(err, errDisabled) {
			t.Fatalf("%s: %v", name, err)
		}
	}
	if d, b := database.connections(t), broker.connections(t); d != 0 || b != 0 {
		t.Fatalf("misconfigured publisher opened sockets (database %d, broker %d)", d, b)
	}
	// Positive control: the same environment with the flag on dials the database.
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	err := run(ctx, environment(t, database, broker, nil))
	if err == nil || errors.Is(err, errDisabled) || err.Error() != "database unavailable" {
		t.Fatalf("enabled publisher against a non-database listener: %v", err)
	}
	if database.connections(t) == 0 {
		t.Fatal("positive control failed: the enabled publisher never dialed the database")
	}
	if broker.connections(t) != 0 {
		t.Fatal("the broker must not be dialed before the database is reachable")
	}
}

// F17: the projected Secret directory is a fixed allowlist of names; nothing else is read,
// empty files are refused, and no error names a path or a value.
func TestProjectedSecretsAllowlist(t *testing.T) {
	dir := t.TempDir()
	write := func(name, value string) {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(value), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write("database-url", "postgres://example\n")
	write("sasl-username", "publisher")
	write("sasl-password", "")
	write("other", "x")
	// A projected Kubernetes Secret volume exposes each key as a symlink into ..data; that
	// layout must stay readable.
	if err := os.Mkdir(filepath.Join(dir, "..data"), 0o700); err != nil {
		t.Fatal(err)
	}
	write(filepath.Join("..data", "ca.crt"), "pem")
	if err := os.Symlink(filepath.Join("..data", "ca.crt"), filepath.Join(dir, "ca.crt")); err != nil {
		t.Fatal(err)
	}
	secrets := projectedSecrets{dir: dir}
	ctx := context.Background()
	if value, err := secrets.Get(ctx, "database-url"); err != nil || string(value) != "postgres://example" {
		t.Fatalf("database-url: %q %v", value, err)
	}
	if value, err := secrets.Get(ctx, "sasl-username"); err != nil || string(value) != "publisher" {
		t.Fatalf("sasl-username: %q %v", value, err)
	}
	if value, err := secrets.Get(ctx, "ca.crt"); err != nil || string(value) != "pem" {
		t.Fatalf("projected symlink layout: %q %v", value, err)
	}
	for _, name := range []string{"sasl-password", "other", "../other", "..data/ca.crt", "database-url/..", "", "tenant-id", "DATABASE-URL"} {
		value, err := secrets.Get(ctx, name)
		if err == nil || value != nil || err.Error() != "secret unavailable" {
			t.Fatalf("%q: %q %v", name, value, err)
		}
		if strings.Contains(err.Error(), dir) {
			t.Fatalf("error names the directory: %v", err)
		}
	}
	if _, err := (projectedSecrets{}).Get(ctx, "database-url"); err == nil {
		t.Fatal("unset secret directory accepted")
	}
}
