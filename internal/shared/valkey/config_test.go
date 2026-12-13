package valkey

import (
	"bytes"
	"context"
	"encoding/hex"
	"fmt"
	"log/slog"
	"path/filepath"
	"strings"
	"testing"
)

// TestOptionsFromEnv (F1): every invalid value, every companion without TLS, a relative, missing, empty or non-PEM
// CA file and a pool size outside 1..256 is an error naming its variable and holding no byte of the file.
func TestOptionsFromEnv(t *testing.T) {
	ca := newCA(t, "valkey test CA")
	caFile := writePEM(t, "ca.pem", ca.pem)
	marker := "not-a-certificate-" + randomHex(t, 6)
	notPEM := writePEM(t, "junk.pem", []byte(marker))
	empty := writePEM(t, "empty.pem")
	missing := filepath.Join(t.TempDir(), "missing.pem")
	const p = "CONTROL_API_"
	env := func(kv ...string) func(string) string {
		m := map[string]string{}
		for i := 0; i < len(kv); i += 2 {
			m[p+kv[i]] = kv[i+1]
		}
		return func(k string) string { return m[k] }
	}
	got, err := OptionsFromEnv(env(), p)
	if err != nil || !got.IsZero() {
		t.Fatalf("empty environment: %+v %v", got, err)
	}
	got, err = OptionsFromEnv(env("VALKEY_USERNAME", "app", "VALKEY_TLS", "enabled", "VALKEY_TLS_CA_FILE", caFile,
		"VALKEY_TLS_SERVER_NAME", "valkey.test", "VALKEY_POOL_SIZE", "8"), p)
	want := Options{Username: "app", TLS: TLSConfig{Enabled: true, CAFile: caFile, ServerName: "valkey.test"}, PoolSize: 8}
	if err != nil || got != want || got.IsZero() {
		t.Fatalf("full options: %+v %v", got, err)
	}
	for _, size := range []string{"1", "256"} {
		if got, err := OptionsFromEnv(env("VALKEY_POOL_SIZE", size), p); err != nil || fmt.Sprint(got.PoolSize) != size {
			t.Fatalf("pool size %s: %+v %v", size, got, err)
		}
	}
	if got, err := OptionsFromEnv(env("VALKEY_TLS", "disabled"), p); err != nil || got.TLS.Enabled {
		t.Fatalf("TLS disabled: %+v %v", got, err)
	}
	if got, err := OptionsFromEnv(env("VALKEY_TLS", "enabled"), p); err != nil || !got.TLS.Enabled || got.TLS.CAFile != "" {
		t.Fatalf("TLS on system roots: %+v %v", got, err)
	}
	for _, c := range []struct {
		name    string
		env     []string
		naming  string
		content string
	}{
		{"TLS mistyped", []string{"VALKEY_TLS", "yes"}, p + "VALKEY_TLS", ""},
		{"CA file without TLS", []string{"VALKEY_TLS_CA_FILE", caFile}, p + "VALKEY_TLS_CA_FILE", ""},
		{"server name without TLS", []string{"VALKEY_TLS_SERVER_NAME", "valkey.test"}, p + "VALKEY_TLS_SERVER_NAME", ""},
		{"CA file with TLS disabled", []string{"VALKEY_TLS", "disabled", "VALKEY_TLS_CA_FILE", caFile}, p + "VALKEY_TLS_CA_FILE", ""},
		{"relative CA file", []string{"VALKEY_TLS", "enabled", "VALKEY_TLS_CA_FILE", "ca.pem"}, p + "VALKEY_TLS_CA_FILE", ""},
		{"missing CA file", []string{"VALKEY_TLS", "enabled", "VALKEY_TLS_CA_FILE", missing}, p + "VALKEY_TLS_CA_FILE", ""},
		{"empty CA file", []string{"VALKEY_TLS", "enabled", "VALKEY_TLS_CA_FILE", empty}, p + "VALKEY_TLS_CA_FILE", ""},
		{"non-PEM CA file", []string{"VALKEY_TLS", "enabled", "VALKEY_TLS_CA_FILE", notPEM}, p + "VALKEY_TLS_CA_FILE", marker},
		{"pool size 0", []string{"VALKEY_POOL_SIZE", "0"}, p + "VALKEY_POOL_SIZE", ""},
		{"pool size 257", []string{"VALKEY_POOL_SIZE", "257"}, p + "VALKEY_POOL_SIZE", ""},
		{"pool size not a number", []string{"VALKEY_POOL_SIZE", "many"}, p + "VALKEY_POOL_SIZE", ""},
	} {
		got, err := OptionsFromEnv(env(c.env...), p)
		if err == nil {
			t.Fatalf("%s: accepted as %+v", c.name, got)
		}
		if !strings.Contains(err.Error(), c.naming) {
			t.Fatalf("%s: error %q does not name %s", c.name, err, c.naming)
		}
		if c.content != "" && strings.Contains(err.Error(), c.content) {
			t.Fatalf("%s: error %q holds the file's bytes", c.name, err)
		}
	}
}

// TestConfigNeverPrintsPassword (F2): no fmt verb, slog handler or error shows the password, through a Config, a
// *Client or a struct holding one; a *ReplyError shows only its reply's first word.
func TestConfigNeverPrintsPassword(t *testing.T) {
	secret := sentinel(t)
	leaks := func(s string) bool {
		return strings.Contains(s, secret) || strings.Contains(s, hex.EncodeToString([]byte(secret)))
	}
	cfg := Config{Addr: "valkey:6379", Password: secret, Options: Options{Username: "app"}}
	for _, verb := range []string{"%v", "%+v", "%#v", "%s", "%d", "%x"} {
		for _, v := range []any{cfg, &cfg} {
			if s := fmt.Sprintf(verb, v); leaks(s) {
				t.Fatalf("%s of %T printed the password: %s", verb, v, s)
			}
		}
	}
	client, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	holder := struct{ C *Client }{client}
	for _, verb := range []string{"%v", "%+v", "%#v"} {
		for _, v := range []any{client, holder, &holder} {
			if s := fmt.Sprintf(verb, v); leaks(s) {
				t.Fatalf("%s of %T printed the password: %s", verb, v, s)
			}
		}
	}
	var buf bytes.Buffer
	for _, h := range []slog.Handler{slog.NewJSONHandler(&buf, nil), slog.NewTextHandler(&buf, nil)} {
		slog.New(h).Info("valkey", "config", cfg, "client", client)
	}
	if leaks(buf.String()) || !strings.Contains(buf.String(), "[REDACTED]") {
		t.Fatalf("slog output: %s", buf.String())
	}
	f := newFake(t, respond("right"))
	if _, err := newClient(t, Config{Addr: f.addr(), Password: secret}).Do(context.Background(), "PING"); err == nil || leaks(err.Error()) {
		t.Fatalf("refused AUTH error: %v", err)
	}
	if _, err := newClient(t, Config{Addr: closedPort(t), Password: secret}).Do(context.Background(), "PING"); err == nil || leaks(err.Error()) {
		t.Fatalf("dial error: %v", err)
	}
	reply := &ReplyError{Msg: "ERR unknown command '" + secret + "', with args beginning with: " + secret}
	if reply.Error() != "valkey: error reply ERR" || leaks(reply.Error()) {
		t.Fatalf("ReplyError.Error() = %q", reply.Error())
	}
}
