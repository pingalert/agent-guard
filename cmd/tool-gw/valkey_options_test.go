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

// toolgwValkeyCAFile writes a runtime-generated CA certificate (public material only) to a temporary file.
func toolgwValkeyCAFile(t *testing.T) string {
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

func mapGetenv(m map[string]string) func(string) string { return func(k string) string { return m[k] } }

// TestValkeyOptionsApplyToEveryEndpoint (F18): TOOLGW_VALKEY_USERNAME, _TLS, _TLS_CA_FILE, _TLS_SERVER_NAME and
// _POOL_SIZE reach every Valkey endpoint of tool-gw (limiter, kill poller, HITL tokens, run taint); endpoints with one
// address and password share one client; the options are refused without any Valkey address and when invalid.
func TestValkeyOptionsApplyToEveryEndpoint(t *testing.T) {
	caFile := toolgwValkeyCAFile(t)
	const addr, password = "127.0.0.1:6391", "fixture-password"
	env := map[string]string{
		"TOOLGW_VALKEY_ADDR": addr, "TOOLGW_VALKEY_PASSWORD": password,
		"TOOLGW_KILL_VALKEY_ADDR": addr, "TOOLGW_KILL_VALKEY_PASSWORD": password,
		"TOOLGW_HITL_VALKEY_ADDR": addr, "TOOLGW_HITL_VALKEY_PASSWORD": password,
		"TOOLGW_RUN_TAINT_VALKEY_ADDR": addr, "TOOLGW_RUN_TAINT_VALKEY_PASSWORD": password,
		"TOOLGW_VALKEY_USERNAME": "tool-gw", "TOOLGW_VALKEY_TLS": "enabled", "TOOLGW_VALKEY_TLS_CA_FILE": caFile,
		"TOOLGW_VALKEY_TLS_SERVER_NAME": "valkey.test", "TOOLGW_VALKEY_POOL_SIZE": "8",
	}
	cfg, err := loadBootConfig(mapGetenv(env))
	if err != nil {
		t.Fatal(err)
	}
	want := valkey.Options{Username: "tool-gw", TLS: valkey.TLSConfig{Enabled: true, CAFile: caFile, ServerName: "valkey.test"}, PoolSize: 8}
	if cfg.Gates.Valkey != want {
		t.Fatalf("gate options %+v, want %+v", cfg.Gates.Valkey, want)
	}
	g := cfg.Gates
	var first *valkey.Client
	for name, ep := range map[string][2]string{"limiter": {g.ValkeyAddr, g.ValkeyPassword}, "hitl": {g.HITLValkeyAddr, g.HITLValkeyPassword},
		"run taint": {g.RunTaintValkeyAddr, g.RunTaintValkeyPassword}, "kill": {env["TOOLGW_KILL_VALKEY_ADDR"], env["TOOLGW_KILL_VALKEY_PASSWORD"]}} {
		client, err := sharedValkey(g.Valkey, ep[0], ep[1])
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if client.TLS() != want.TLS || !client.Authenticated() {
			t.Fatalf("%s: TLS %+v", name, client.TLS())
		}
		if first == nil {
			first = client
		} else if client != first {
			t.Fatalf("%s: a second pool for the same address and password", name)
		}
	}
	for name, c := range map[string]struct {
		env    map[string]string
		naming string
	}{
		"TLS without any address":  {map[string]string{"TOOLGW_VALKEY_TLS": "enabled"}, "TOOLGW_*VALKEY_ADDR"},
		"pool without any address": {map[string]string{"TOOLGW_VALKEY_POOL_SIZE": "2"}, "TOOLGW_*VALKEY_ADDR"},
		"TLS mistyped":             {map[string]string{"TOOLGW_VALKEY_ADDR": addr, "TOOLGW_VALKEY_TLS": "true"}, "TOOLGW_VALKEY_TLS"},
		"server name without TLS":  {map[string]string{"TOOLGW_VALKEY_ADDR": addr, "TOOLGW_VALKEY_TLS_SERVER_NAME": "v"}, "TOOLGW_VALKEY_TLS_SERVER_NAME"},
		"pool size 0":              {map[string]string{"TOOLGW_VALKEY_ADDR": addr, "TOOLGW_VALKEY_POOL_SIZE": "0"}, "TOOLGW_VALKEY_POOL_SIZE"},
	} {
		if _, err := loadBootConfig(mapGetenv(c.env)); err == nil || !strings.Contains(err.Error(), c.naming) {
			t.Fatalf("%s: %v, want an error naming %s", name, err, c.naming)
		}
	}
	if opts, err := loadValkeyOptions(mapGetenv(map[string]string{"TOOLGW_KILL_VALKEY_ADDR": addr, "TOOLGW_VALKEY_TLS": "enabled"})); err != nil || !opts.TLS.Enabled {
		t.Fatalf("the kill address alone carries the options: %+v %v", opts, err)
	}
}

// TestToolGwValkeyBootPing (F24): with an unreachable Valkey the boot check logs one WARN per distinct client of the
// limiter, HITL and run-taint endpoints, with the prefix and the class only, and returns.
func TestToolGwValkeyBootPing(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	closed := ln.Addr().String()
	_ = ln.Close()
	const secret = "boot-ping-password"
	for name, c := range map[string]struct {
		cfg  gateConfig
		want int
	}{
		"one client for three endpoints": {gateConfig{ValkeyAddr: closed, ValkeyPassword: secret, HITLValkeyAddr: closed, HITLValkeyPassword: secret,
			RunTaintValkeyAddr: closed, RunTaintValkeyPassword: secret}, 1},
		"two clients": {gateConfig{ValkeyAddr: closed, HITLValkeyAddr: closed, HITLValkeyPassword: secret}, 2},
		"no Valkey":   {gateConfig{}, 0},
	} {
		var buf bytes.Buffer
		pingValkeysAtBoot(context.Background(), c.cfg, slog.New(slog.NewJSONHandler(&buf, nil)))
		out := buf.String()
		if n := strings.Count(out, `"msg":"valkey.boot_ping_failed"`); n != c.want {
			t.Fatalf("%s: %d WARNs, want %d: %q", name, n, c.want, out)
		}
		if c.want > 0 && (strings.Count(out, `"prefix":"TOOLGW_"`) != c.want || strings.Count(out, `"class":"unavailable"`) != c.want) {
			t.Fatalf("%s: log %q", name, out)
		}
		if strings.Contains(out, closed) || strings.Contains(out, secret) {
			t.Fatalf("%s: log holds the address or the password: %q", name, out)
		}
	}
}
