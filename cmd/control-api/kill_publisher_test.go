package main

// unit tests: the kill publisher configuration (refusals and defaults), the
// install-pack condition of the composition, the process-wide recovery-route guard and the
// heartbeat lifecycle. Every key is generated at run time.

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/pingalert/agent-guard/internal/shared/kernel"
	"github.com/pingalert/agent-guard/internal/shared/kill"
)

// killPEMType is the PKCS#8 block type, built by concatenation so no literal private-key
// header sits in the source.
var killPEMType = "PRIVATE " + "KEY"

// killKeyPEM is a fresh P-256 key as PKCS#8 (sec1 false) or SEC1 (sec1 true) PEM.
func killKeyPEM(t *testing.T, curve elliptic.Curve, sec1 bool) (*ecdsa.PrivateKey, []byte) {
	t.Helper()
	key, err := ecdsa.GenerateKey(curve, rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	if sec1 {
		der, err := x509.MarshalECPrivateKey(key)
		if err != nil {
			t.Fatal(err)
		}
		return key, pem.EncodeToMemory(&pem.Block{Type: "EC " + killPEMType, Bytes: der})
	}
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	return key, pem.EncodeToMemory(&pem.Block{Type: killPEMType, Bytes: der})
}

// killEnv is a complete, valid kill configuration (files in dir); over replaces keys and an
// empty value deletes one.
func killEnv(t *testing.T, dir string, keyPEM []byte, over map[string]string) map[string]string {
	t.Helper()
	fallback := filepath.Join(dir, "kill-fallback")
	if err := os.MkdirAll(fallback, 0o700); err != nil {
		t.Fatal(err)
	}
	env := map[string]string{
		"CONTROL_API_DATABASE_URL_FILE":     writeFile(t, dir, "database-url", "postgres://u@127.0.0.1:1/db?sslmode=disable"),
		"CONTROL_API_VALKEY_ADDR":           "127.0.0.1:1",
		"CONTROL_API_VALKEY_PASSWORD_FILE":  writeFile(t, dir, "valkey-password", "valkey-pass\n"),
		"CONTROL_API_KILL_SIGNING_KEY_FILE": writeFile(t, dir, "private-key.pem", string(keyPEM)),
		"CONTROL_API_KILL_KEY_ID":           "kill-key-1",
		"CONTROL_API_KILL_FALLBACK_DIR":     fallback,
	}
	for k, v := range over {
		if v == "" {
			delete(env, k)
			continue
		}
		env[k] = v
	}
	return env
}

// TestKillConfigRefused (F2-F6, F8): every partial, malformed or out-of-range kill
// configuration refuses boot with an error naming the variable, never the key file's bytes.
func TestKillConfigRefused(t *testing.T) {
	dir := t.TempDir()
	_, good := killKeyPEM(t, elliptic.P256(), false)
	sentinel := "kill-sentinel-" + cxToken(t, 8)
	_, p384 := killKeyPEM(t, elliptic.P384(), false)
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	rsaDER, err := x509.MarshalPKCS8PrivateKey(rsaKey)
	if err != nil {
		t.Fatal(err)
	}
	rsaPEM := pem.EncodeToMemory(&pem.Block{Type: killPEMType, Bytes: rsaDER})
	notDir := writeFile(t, dir, "not-a-dir", "x")
	key := func(name string, body []byte) map[string]string {
		return map[string]string{"CONTROL_API_KILL_SIGNING_KEY_FILE": writeFile(t, dir, name, string(body))}
	}
	set := func(k, v string) map[string]string { return map[string]string{k: v} }
	const (
		required = " is required when any CONTROL_API_KILL_ variable is set"
		notKey   = " must hold one PKCS#8 or SEC1 P-256 private key PEM block"
		ttlRange = " must be whole seconds 1..30"
		keyVar   = "CONTROL_API_KILL_SIGNING_KEY_FILE"
		idVar    = "CONTROL_API_KILL_KEY_ID"
		dirVar   = "CONTROL_API_KILL_FALLBACK_DIR"
		ttlVar   = "CONTROL_API_KILL_TTL_SECONDS"
	)
	cases := map[string]struct {
		over map[string]string
		only map[string]string // replaces the whole environment when set
		name string            // a substring the refusal must carry: the variable and its rule
	}{
		"missing_key_file":     {over: set(keyVar, ""), name: keyVar + required},
		"missing_key_id":       {over: set(idVar, ""), name: idVar + required},
		"missing_fallback_dir": {over: set(dirVar, ""), name: dirVar + required},
		"only_ttl":             {only: map[string]string{ttlVar: "30"}, name: keyVar + required},
		"key_unreadable":       {over: set(keyVar, filepath.Join(dir, "absent.pem")), name: keyVar + " unreadable"},
		"key_too_large":        {over: key("large.pem", []byte(sentinel+strings.Repeat("A", maxConfigFile+1))), name: keyVar + " unreadable"},
		"key_not_pem":          {over: key("not-pem.pem", []byte(sentinel+" is not a PEM key")), name: keyVar + notKey},
		"key_two_blocks":       {over: key("two.pem", append(append([]byte{}, good...), good...)), name: keyVar + notKey},
		"key_rsa":              {over: key("rsa.pem", rsaPEM), name: keyVar + notKey},
		"key_p384":             {over: key("p384.pem", p384), name: keyVar + notKey},
		"key_id_space":         {over: set(idVar, "kill key"), name: idVar + " must match"},
		"key_id_65":            {over: set(idVar, strings.Repeat("k", 65)), name: idVar + " must match"},
		"dir_relative":         {over: set(dirVar, "kill-fallback"), name: dirVar + " must be an absolute clean path"},
		"dir_unclean":          {over: set(dirVar, filepath.Join(dir, "kill-fallback")+"/../kill-fallback"), name: dirVar + " must be an absolute clean path"},
		"dir_missing":          {over: set(dirVar, filepath.Join(dir, "absent")), name: dirVar + " must be an existing directory"},
		"dir_is_file":          {over: set(dirVar, notDir), name: dirVar + " must be an existing directory"},
		"ttl_0":                {over: set(ttlVar, "0"), name: ttlVar + ttlRange},
		"ttl_31":               {over: set(ttlVar, "31"), name: ttlVar + ttlRange},
		"ttl_plus":             {over: set(ttlVar, "+5"), name: ttlVar + ttlRange},
		"ttl_unit":             {over: set(ttlVar, "30s"), name: ttlVar + ttlRange},
		"ttl_fraction":         {over: set(ttlVar, "1.5"), name: ttlVar + ttlRange},
		"ttl_space":            {over: set(ttlVar, " 30"), name: ttlVar + ttlRange},
		"ttl_leading_zero":     {over: set(ttlVar, "05"), name: ttlVar + ttlRange},
		"no_valkey_addr":       {over: set("CONTROL_API_VALKEY_ADDR", ""), name: "requires CONTROL_API_VALKEY_ADDR"},
		"no_valkey_password":   {over: set("CONTROL_API_VALKEY_PASSWORD_FILE", ""), name: "requires a non-empty CONTROL_API_VALKEY_PASSWORD_FILE"},
		"empty_valkey_password": {over: set("CONTROL_API_VALKEY_PASSWORD_FILE", writeFile(t, dir, "empty-password", " \n")),
			name: "requires a non-empty CONTROL_API_VALKEY_PASSWORD_FILE"},
		"no_database": {over: set("CONTROL_API_DATABASE_URL_FILE", ""), name: "requires CONTROL_API_DATABASE_URL_FILE"},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			env := tc.only
			if env == nil {
				env = killEnv(t, dir, good, tc.over)
			}
			b, err := newBoot(context.Background(), envMap(env))
			if err == nil {
				b.close()
				t.Fatalf("%s accepted", name)
			}
			msg := err.Error()
			if !strings.Contains(msg, tc.name) {
				t.Fatalf("%s: error %q does not name %s", name, msg, tc.name)
			}
			if strings.Contains(msg, sentinel) || strings.Contains(msg, "BEGIN") || strings.Contains(msg, "AAAA") {
				t.Fatalf("%s: error echoes key file bytes: %q", name, msg)
			}
		})
	}
}

// TestKillConfigAccepted (F7): TTL unset is 30s, 1 and 30 are accepted; SEC1 and PKCS#8
// keys are accepted, and the signer and verifier carry the configured key ID and key.
func TestKillConfigAccepted(t *testing.T) {
	dir := t.TempDir()
	off, err := loadConfig(envMap(nil))
	if err != nil || off.kill.enabled || off.kill.signer != nil || off.kill.ttl != 0 {
		t.Fatalf("unset kill config = %+v %v", off.kill, err)
	}
	for _, tc := range []struct {
		name string
		ttl  string
		sec1 bool
		want time.Duration
	}{
		{"pkcs8_default_ttl", "", false, 30 * time.Second},
		{"sec1_ttl_1", "1", true, time.Second},
		{"pkcs8_ttl_30", "30", false, 30 * time.Second},
		{"sec1_ttl_9", "9", true, 9 * time.Second},
	} {
		t.Run(tc.name, func(t *testing.T) {
			key, raw := killKeyPEM(t, elliptic.P256(), tc.sec1)
			sub := filepath.Join(dir, tc.name)
			if err := os.MkdirAll(sub, 0o700); err != nil {
				t.Fatal(err)
			}
			c, err := loadConfig(envMap(killEnv(t, sub, raw, map[string]string{"CONTROL_API_KILL_TTL_SECONDS": tc.ttl})))
			if err != nil {
				t.Fatal(err)
			}
			k := c.kill
			if !k.enabled || k.keyID != "kill-key-1" || k.fallbackDir != filepath.Join(sub, "kill-fallback") || k.ttl != tc.want {
				t.Fatalf("kill config = enabled:%v key_id:%q dir:%q ttl:%v", k.enabled, k.keyID, k.fallbackDir, k.ttl)
			}
			snap, err := k.signer.Sign(kill.KillSnapshotV1{Schema: kill.SnapshotSchema, TenantID: tenantA, Version: 1, IssuedAt: time.Now().UTC(), TTLSeconds: 30})
			if err != nil || snap.KeyID != "kill-key-1" {
				t.Fatalf("sign = %+v %v", snap.KeyID, err)
			}
			raw2, _ := kill.Encode(snap)
			if _, err := k.verifier.Verify(raw2, tenantA); err != nil {
				t.Fatalf("configured verifier refuses the configured signer: %v", err)
			}
			pub, _ := kill.NewVerifier(map[string]*ecdsa.PublicKey{"kill-key-1": &key.PublicKey})
			if _, err := pub.Verify(raw2, tenantA); err != nil {
				t.Fatalf("snapshot not signed by the configured key: %v", err)
			}
		})
	}
}

// TestKillBootExitsNonZero (F9): the binary refuses a partial kill configuration with a
// non-zero exit naming CONTROL_API_KILL_.
func TestKillBootExitsNonZero(t *testing.T) {
	if os.Getenv("C1_BOOT_CHILD") == "1" {
		return
	}
	cmd := exec.Command(os.Args[0], "-test.run=^TestBootChild$")
	var env []string
	for _, kv := range os.Environ() {
		if !strings.HasPrefix(kv, "CONTROL_API_") && !strings.HasPrefix(kv, "PLATFORM_ENTITLEMENTS_FILE=") {
			env = append(env, kv)
		}
	}
	cmd.Env = append(env, "C1_BOOT_CHILD=1", "CONTROL_API_KILL_KEY_ID=kill-key-1")
	out, err := cmd.CombinedOutput()
	if exitErr, ok := err.(*exec.ExitError); !ok || exitErr.ExitCode() == 0 {
		t.Fatalf("binary did not exit non-zero: %v %s", err, out)
	}
	if !strings.Contains(string(out), "CONTROL_API_KILL_") {
		t.Fatalf("exit reason missing: %s", out)
	}
}

// TestKillComposedOnlyWithPack (F1, F10): the publisher is composed only with a complete
// configuration and agp.tools or agp.hybrid enabled at install; the data-plane snapshot route
// is then served from the publisher's own Valkey store.
func TestKillComposedOnlyWithPack(t *testing.T) {
	dir := t.TempDir()
	_, raw := killKeyPEM(t, elliptic.P256(), false)
	on, err := loadConfig(envMap(killEnv(t, dir, raw, nil)))
	if err != nil {
		t.Fatal(err)
	}
	// All four variables unset: the loaded configuration is off (no error).
	off, err := loadConfig(envMap(nil))
	if err != nil {
		t.Fatalf("unset kill configuration refused: %v", err)
	}
	db, _ := fakeEntDB(t)
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	for _, tc := range []struct {
		name     string
		cfg      killConfig
		packs    []kernel.PackID
		composed bool
	}{
		{"unset", off.kill, []kernel.PackID{packAgpTools, packAgpHybrid}, false},
		{"packs_off", on.kill, nil, false},
		{"tools_only", on.kill, []kernel.PackID{packAgpTools}, true},
		{"hybrid_only", on.kill, []kernel.PackID{packAgpHybrid}, true},
		{"both", on.kill, []kernel.PackID{packAgpTools, packAgpHybrid}, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			install := kernel.Entitlements{}
			for _, id := range tc.packs {
				install[id] = kernel.PackEnabled
			}
			resolved, _, err := resolveInstall(install, false, envMap(nil))
			if err != nil {
				t.Fatal(err)
			}
			kc, err := newKillComposition(tc.cfg, db, resolved, config{valkeyAddr: "127.0.0.1:1", valkeyPassword: "valkey-pass"}.valkeyClient, logger)
			if err != nil {
				t.Fatal(err)
			}
			if (kc != nil) != tc.composed {
				t.Fatalf("composed = %v, want %v", kc != nil, tc.composed)
			}
			h := map[string]http.Handler{}
			if err := mountDataplane(&deps{kill: kc}, h); err != nil {
				t.Fatal(err)
			}
			if (h["shared/kill.NewSnapshotHandler"] != nil) != tc.composed {
				t.Fatalf("snapshot handler mounted = %v, want %v", h["shared/kill.NewSnapshotHandler"] != nil, tc.composed)
			}
			if kc != nil && (kc.pub == nil || kc.svc == nil || kc.primary == nil || kc.pub.HeartbeatInterval() != 10*time.Second || kc.coverage == nil || !kc.svc.CoverageConfigured()) {
				t.Fatalf("composition = %+v", kc)
			}
		})
	}
}

// TestKillRecoveryGuard (F11): the recovery routes are registered once per process; the same
// service is a no-op, another service is refused, and a failed registration leaves it unbound.
func TestKillRecoveryGuard(t *testing.T) {
	svc1, svc2 := kill.NewService(nil, nil), kill.NewService(nil, nil)
	t.Run("same_service", func(t *testing.T) {
		calls := 0
		g := &killRecoveryGuard{register: func(*kill.Service) error { calls++; return nil }}
		if err := g.bind(svc1); err != nil {
			t.Fatal(err)
		}
		if err := g.bind(svc1); err != nil || calls != 1 {
			t.Fatalf("second bind of the same service = %v (register calls %d)", err, calls)
		}
	})
	t.Run("different_service", func(t *testing.T) {
		calls := 0
		g := &killRecoveryGuard{register: func(*kill.Service) error { calls++; return nil }}
		if err := g.bind(svc1); err != nil {
			t.Fatal(err)
		}
		err := g.bind(svc2)
		if err == nil || !strings.Contains(err.Error(), "bound to another service") || calls != 1 {
			t.Fatalf("bind of another service = %v (register calls %d)", err, calls)
		}
	})
	t.Run("register_error", func(t *testing.T) {
		fail := true
		var got []*kill.Service
		g := &killRecoveryGuard{register: func(s *kill.Service) error {
			got = append(got, s)
			if fail {
				return errors.New("register failed")
			}
			return nil
		}}
		if err := g.bind(svc1); err == nil {
			t.Fatal("a failed registration was reported as bound")
		}
		fail = false
		if err := g.bind(svc2); err != nil || len(got) != 2 || got[1] != svc2 {
			t.Fatalf("guard stayed bound after a failed registration: %v %d", err, len(got))
		}
	})
}

// TestKillHeartbeatStopsOnClose (F12): close cancels the heartbeat's context and waits for the
// goroutine to return before it returns.
func TestKillHeartbeatStopsOnClose(t *testing.T) {
	var started, stopped atomic.Bool
	b := &boot{}
	startKillHeartbeat(b, func(ctx context.Context) error {
		started.Store(true)
		<-ctx.Done()
		time.Sleep(50 * time.Millisecond)
		stopped.Store(true)
		return ctx.Err()
	})
	deadline := time.Now().Add(2 * time.Second)
	for !started.Load() && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	if !started.Load() {
		t.Fatal("heartbeat never started")
	}
	done := make(chan struct{})
	go func() { b.close(); close(done) }()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("close did not return within 2s (heartbeat not cancelled)")
	}
	if !stopped.Load() {
		t.Fatal("close returned before the heartbeat goroutine exited")
	}
}

// TestKillHeartbeatExitsBeforeDBClose: the heartbeat cleanup runs before the cleanup
// registered earlier for db.Close, so a reordering (heartbeat started before the database
// cleanup was registered) is caught. A recorder stands in for db.Close.
func TestKillHeartbeatExitsBeforeDBClose(t *testing.T) {
	var started, exited, dbClosed atomic.Bool
	var exitedAtClose atomic.Bool
	b := &boot{}
	b.cleanup = append(b.cleanup, func() {
		exitedAtClose.Store(exited.Load())
		dbClosed.Store(true)
	})
	startKillHeartbeat(b, func(ctx context.Context) error {
		started.Store(true)
		<-ctx.Done()
		time.Sleep(50 * time.Millisecond)
		exited.Store(true)
		return ctx.Err()
	})
	deadline := time.Now().Add(2 * time.Second)
	for !started.Load() && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	if !started.Load() {
		t.Fatal("heartbeat never started")
	}
	b.close()
	if !dbClosed.Load() {
		t.Fatal("the db.Close stand-in never ran")
	}
	if !exitedAtClose.Load() {
		t.Fatal("db.Close ran before the kill heartbeat goroutine exited")
	}
}
