package main

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"log/slog"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/pingalert/agent-guard/internal/shared/valkey"
)

// valkeyTestCAFile writes a runtime-generated CA certificate (public material only) to a temporary file.
func valkeyTestCAFile(t *testing.T) string {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "valkey test CA"}, IsCA: true,
		BasicConstraintsValid: true, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), KeyUsage: x509.KeyUsageCertSign}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "valkey-ca.crt")
	if err := os.WriteFile(path, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

// closedValkeyAddr returns an address nothing listens on.
func closedValkeyAddr(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	_ = ln.Close()
	return addr
}

// TestValkeyTLSConfig (F18): CONTROL_API_VALKEY_USERNAME, _TLS, _TLS_CA_FILE, _TLS_SERVER_NAME and _POOL_SIZE reach
// the shared client every store is built on; they are refused without CONTROL_API_VALKEY_ADDR and when invalid.
func TestValkeyTLSConfig(t *testing.T) {
	dir := t.TempDir()
	caFile := valkeyTestCAFile(t)
	password := writeFile(t, dir, "valkey-password", "pw-"+strings.Repeat("x", 8))
	env := map[string]string{"CONTROL_API_VALKEY_ADDR": "127.0.0.1:6390", "CONTROL_API_VALKEY_PASSWORD_FILE": password,
		"CONTROL_API_VALKEY_USERNAME": "control-api", "CONTROL_API_VALKEY_TLS": "enabled", "CONTROL_API_VALKEY_TLS_CA_FILE": caFile,
		"CONTROL_API_VALKEY_TLS_SERVER_NAME": "valkey.test", "CONTROL_API_VALKEY_POOL_SIZE": "4"}
	cfg, err := loadConfig(envMap(env))
	if err != nil {
		t.Fatal(err)
	}
	client, err := cfg.valkeyClient()
	if err != nil {
		t.Fatal(err)
	}
	if got := client.TLS(); got != (valkey.TLSConfig{Enabled: true, CAFile: caFile, ServerName: "valkey.test"}) || !client.Authenticated() {
		t.Fatalf("client TLS %+v, authenticated %t", got, client.Authenticated())
	}
	if again, _ := cfg.valkeyClient(); again != client {
		t.Fatal("a second store got another pool")
	}
	plain, err := loadConfig(envMap(map[string]string{"CONTROL_API_VALKEY_ADDR": "127.0.0.1:6390", "CONTROL_API_VALKEY_PASSWORD_FILE": password}))
	if err != nil {
		t.Fatal(err)
	}
	if c, err := plain.valkeyClient(); err != nil || c.TLS().Enabled {
		t.Fatalf("default client: TLS %+v %v", c.TLS(), err)
	}
	for name, c := range map[string]struct {
		env    map[string]string
		naming string
	}{
		"TLS without an address":      {map[string]string{"CONTROL_API_VALKEY_TLS": "enabled"}, "CONTROL_API_VALKEY_ADDR"},
		"pool without an address":     {map[string]string{"CONTROL_API_VALKEY_POOL_SIZE": "4"}, "CONTROL_API_VALKEY_ADDR"},
		"username without an address": {map[string]string{"CONTROL_API_VALKEY_USERNAME": "u"}, "CONTROL_API_VALKEY_ADDR"},
		"TLS mistyped":                {map[string]string{"CONTROL_API_VALKEY_ADDR": "127.0.0.1:6390", "CONTROL_API_VALKEY_TLS": "on"}, "CONTROL_API_VALKEY_TLS"},
		"CA file without TLS": {map[string]string{"CONTROL_API_VALKEY_ADDR": "127.0.0.1:6390", "CONTROL_API_VALKEY_TLS_CA_FILE": caFile},
			"CONTROL_API_VALKEY_TLS_CA_FILE"},
		"CA file not PEM": {map[string]string{"CONTROL_API_VALKEY_ADDR": "127.0.0.1:6390", "CONTROL_API_VALKEY_TLS": "enabled",
			"CONTROL_API_VALKEY_TLS_CA_FILE": password}, "CONTROL_API_VALKEY_TLS_CA_FILE"},
	} {
		if _, err := loadConfig(envMap(c.env)); err == nil || !strings.Contains(err.Error(), c.naming) {
			t.Fatalf("%s: %v, want an error naming %s", name, err, c.naming)
		}
	}
}

// TestValkeyBootPingWarns (F24): with an unreachable Valkey control-api still composes, and its boot check logs one
// WARN valkey.boot_ping_failed with the prefix and the class only; without an address it logs nothing.
func TestValkeyBootPingWarns(t *testing.T) {
	var buf bytes.Buffer
	logger := slog.New(slog.NewJSONHandler(&buf, nil))
	closed := closedValkeyAddr(t)
	secret := "pw-" + strings.Repeat("y", 8)
	config{valkeyAddr: closed, valkeyPassword: secret}.pingValkeyAtBoot(context.Background(), logger)
	out := buf.String()
	if strings.Count(out, "valkey.boot_ping_failed") != 1 || !strings.Contains(out, `"prefix":"CONTROL_API_"`) ||
		!strings.Contains(out, `"class":"unavailable"`) || !strings.Contains(out, `"level":"WARN"`) {
		t.Fatalf("boot check log %q", out)
	}
	if strings.Contains(out, closed) || strings.Contains(out, secret) {
		t.Fatalf("boot check log holds the address or the password: %q", out)
	}
	buf.Reset()
	config{}.pingValkeyAtBoot(context.Background(), logger)
	if buf.Len() != 0 {
		t.Fatalf("no Valkey configured, yet logged %q", buf.String())
	}

	var composed bytes.Buffer
	previous := slog.Default()
	slog.SetDefault(slog.New(slog.NewJSONHandler(&composed, nil)))
	t.Cleanup(func() { slog.SetDefault(previous) })
	password := writeFile(t, t.TempDir(), "valkey-password", secret)
	b, err := newBoot(context.Background(), envMap(map[string]string{"CONTROL_API_VALKEY_ADDR": closed, "CONTROL_API_VALKEY_PASSWORD_FILE": password}))
	if err != nil {
		t.Fatalf("control-api refused to compose with Valkey down: %v", err)
	}
	b.close()
	if n := strings.Count(composed.String(), "valkey.boot_ping_failed"); n != 1 {
		t.Fatalf("composition logged valkey.boot_ping_failed %d times, want once", n)
	}
}
