package main

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"log"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/pingalert/agent-guard/internal/exec/toolgw"
	"github.com/prometheus/client_golang/prometheus"
)

// boot wiring: the policy signing keys and the cache time are validated before
// anything is assembled, the gateway is always composed with a tenant policy, and capped
// pre-approvals are counted in the limiter's Valkey.

func publicKeyPEM(t testing.TB, curve elliptic.Curve) []byte {
	t.Helper()
	key, err := ecdsa.GenerateKey(curve, rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKIXPublicKey(&key.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der})
}

func privateKeyPEM(t testing.TB) []byte {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})
}

func env(values map[string]string) func(string) string {
	return func(name string) string { return values[name] }
}

func TestPolicyVersionConfig(t *testing.T) {
	one := publicKeyPEM(t, elliptic.P256())
	var two, nine []byte
	two = append(append(two, one...), publicKeyPEM(t, elliptic.P256())...)
	for i := 0; i < 9; i++ {
		nine = append(nine, publicKeyPEM(t, elliptic.P256())...)
	}

	t.Run("unset: no key, the default cache time", func(t *testing.T) {
		cfg, err := loadPolicyVersionConfig(env(nil))
		if err != nil || cfg.Verifier != nil || cfg.Keys != 0 || cfg.TTL != 10*time.Second {
			t.Fatalf("unset = %+v, %v", cfg, err)
		}
	})
	t.Run("one key, two keys", func(t *testing.T) {
		for want, content := range map[int][]byte{1: one, 2: two} {
			cfg, err := loadPolicyVersionConfig(env(map[string]string{envPolicyPublicKeyFile: writeTemp(t, "policy.pem", content)}))
			if err != nil || cfg.Verifier == nil || cfg.Keys != want || len(cfg.Verifier.KeyIDs()) != want {
				t.Fatalf("%d keys = %+v, %v", want, cfg, err)
			}
		}
	})
	t.Run("a malformed key file is an error that names the variable and not the content", func(t *testing.T) {
		private := privateKeyPEM(t)
		for name, content := range map[string][]byte{
			"empty":             {},
			"not PEM":           []byte("ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIPolicyKeyMaterial operator@host\n"),
			"a private key":     private,
			"nine keys":         nine,
			"a P-384 key":       publicKeyPEM(t, elliptic.P384()),
			"trailing text":     append(append([]byte{}, one...), []byte("trailing-material\n")...),
			"key then a secret": append(append([]byte{}, one...), private...),
		} {
			_, err := loadPolicyVersionConfig(env(map[string]string{envPolicyPublicKeyFile: writeTemp(t, "policy.pem", content)}))
			if err == nil || !strings.Contains(err.Error(), envPolicyPublicKeyFile) {
				t.Fatalf("%s: err = %v", name, err)
			}
			for _, line := range bytes.Split(content, []byte("\n")) {
				if len(line) > 16 && !bytes.HasPrefix(line, []byte("-----")) && strings.Contains(err.Error(), string(line)) {
					t.Fatalf("%s: the error carries file content: %v", name, err)
				}
			}
		}
		missing := filepath.Join(t.TempDir(), "absent.pem")
		if _, err := loadPolicyVersionConfig(env(map[string]string{envPolicyPublicKeyFile: missing})); err == nil ||
			!strings.Contains(err.Error(), envPolicyPublicKeyFile) || strings.Contains(err.Error(), missing) {
			t.Fatalf("unreadable file: err = %v", err)
		}
	})
	t.Run("the cache time is greater than zero and at most 10s", func(t *testing.T) {
		for raw, want := range map[string]time.Duration{"10s": 10 * time.Second, "2s": 2 * time.Second, "250ms": 250 * time.Millisecond, "1ns": time.Nanosecond} {
			cfg, err := loadPolicyVersionConfig(env(map[string]string{envPolicyVersionTTL: raw}))
			if err != nil || cfg.TTL != want {
				t.Fatalf("%s = %s, %v", raw, cfg.TTL, err)
			}
		}
		for _, raw := range []string{"0", "0s", "-1s", "10.001s", "11s", "1m", "10", "ten seconds", " 5s"} {
			if _, err := loadPolicyVersionConfig(env(map[string]string{envPolicyVersionTTL: raw})); err == nil || !strings.Contains(err.Error(), envPolicyVersionTTL) {
				t.Fatalf("cache time %q: err = %v", raw, err)
			}
		}
	})
	t.Run("the run history length is 32 by default, from 1 to 128", func(t *testing.T) {
		if cfg, err := loadPolicyVersionConfig(env(nil)); err != nil || cfg.HistoryLimit != 32 {
			t.Fatalf("unset = %d, %v", cfg.HistoryLimit, err)
		}
		for raw, want := range map[string]int{"1": 1, "32": 32, "64": 64, "128": 128} {
			cfg, err := loadPolicyVersionConfig(env(map[string]string{envPolicyHistoryLimit: raw}))
			if err != nil || cfg.HistoryLimit != want {
				t.Fatalf("%s = %d, %v", raw, cfg.HistoryLimit, err)
			}
		}
		for _, raw := range []string{"0", "-1", "129", "1000", "32.5", "thirty", " 32", "0x20"} {
			if _, err := loadPolicyVersionConfig(env(map[string]string{envPolicyHistoryLimit: raw})); err == nil || !strings.Contains(err.Error(), envPolicyHistoryLimit) {
				t.Fatalf("history length %q: err = %v", raw, err)
			}
		}
	})
	t.Run("the history window is 24h by default, from 1m to 744h", func(t *testing.T) {
		if cfg, err := loadPolicyVersionConfig(env(nil)); err != nil || cfg.HistoryWindow != 24*time.Hour {
			t.Fatalf("unset = %s, %v", cfg.HistoryWindow, err)
		}
		for raw, want := range map[string]time.Duration{"1m": time.Minute, "90m": 90 * time.Minute, "24h": 24 * time.Hour, "744h": 744 * time.Hour} {
			cfg, err := loadPolicyVersionConfig(env(map[string]string{envPolicyHistoryWindow: raw}))
			if err != nil || cfg.HistoryWindow != want {
				t.Fatalf("%s = %s, %v", raw, cfg.HistoryWindow, err)
			}
		}
		for _, raw := range []string{"0", "0s", "-1h", "59s", "745h", "24", "a day", " 24h"} {
			if _, err := loadPolicyVersionConfig(env(map[string]string{envPolicyHistoryWindow: raw})); err == nil || !strings.Contains(err.Error(), envPolicyHistoryWindow) {
				t.Fatalf("history window %q: err = %v", raw, err)
			}
		}
	})
}

// TestPolicyVersionBoot: a malformed key file or cache time stops the process before anything
// is assembled, with the tools pack on or off; a valid key file and no key file both boot, and
// the process says once which of the two it is.
func TestPolicyVersionBoot(t *testing.T) {
	t.Run("malformed is a boot error", func(t *testing.T) {
		for name, set := range map[string]func(*testing.T){
			"key file":   func(t *testing.T) { t.Setenv(envPolicyPublicKeyFile, writeTemp(t, "policy.pem", privateKeyPEM(t))) },
			"cache time": func(t *testing.T) { t.Setenv(envPolicyVersionTTL, "30s") },
		} {
			for _, tools := range []string{"true", ""} {
				validBaseEnv(t)
				t.Setenv("AGP_TOOLS_ENABLED", tools)
				set(t)
				if _, err := loadBootConfig(getenvFromOS); err == nil {
					t.Fatalf("%s with AGP_TOOLS_ENABLED=%q: boot accepted", name, tools)
				}
				if tools == "true" {
					if _, _, err := build(prometheus.NewRegistry(), toolgw.RejectAll{}); err == nil {
						t.Fatalf("%s: build accepted", name)
					}
				}
			}
		}
	})
	logged := func(t *testing.T) string {
		t.Helper()
		var out bytes.Buffer
		previous := log.Writer()
		log.SetOutput(&out)
		defer log.SetOutput(previous)
		if _, err := loadBootConfig(getenvFromOS); err != nil {
			t.Fatal(err)
		}
		gw, db, err := build(prometheus.NewRegistry(), toolgw.RejectAll{})
		if err != nil || gw == nil {
			t.Fatalf("build: %v", err)
		}
		_ = db.Close()
		return out.String()
	}
	t.Run("no key: says so once, and what it means", func(t *testing.T) {
		validBaseEnv(t)
		out := logged(t)
		if strings.Count(out, envPolicyPublicKeyFile+" is not set") != 1 || !strings.Contains(out, "policy_version_invalid") || !strings.Contains(out, "platform default") {
			t.Fatalf("boot log = %q", out)
		}
	})
	t.Run("a key file", func(t *testing.T) {
		validBaseEnv(t)
		content := publicKeyPEM(t, elliptic.P256())
		t.Setenv(envPolicyPublicKeyFile, writeTemp(t, "policy.pem", content))
		t.Setenv(envPolicyVersionTTL, "3s")
		out := logged(t)
		if !strings.Contains(out, "verified with 1 trusted key(s), cached for at most 3s") || strings.Contains(out, "is not set") {
			t.Fatalf("boot log = %q", out)
		}
		if strings.Contains(out, string(bytes.Split(content, []byte("\n"))[1])) {
			t.Fatal("the boot log carries key material")
		}
	})
}

// TestPreApprovalCounterWiring: with identity on and the limiter's Valkey configured the risk
// gate gets a pre-approval counter; without the address it gets none (the approve band always
// holds). The password comes from TOOLGW_VALKEY_PASSWORD or its _FILE form.
func TestPreApprovalCounterWiring(t *testing.T) {
	base := gateConfig{Identity: true, RiskMapFile: riskMapPath(t)}
	without := &recordingRegistrars{}
	states, err := installGates(context.Background(), base, unreachableDB(t), nil, gateOptions{Registrars: without.registrars()})
	if err != nil || len(without.risk) != 1 || without.risk[0].PreApprovals != nil || states["pre_approval"] != gateOff {
		t.Fatalf("without Valkey: states %v, hooks %d, err %v", states, len(without.risk), err)
	}
	with := &recordingRegistrars{}
	cfg := base
	cfg.ValkeyAddr, cfg.ValkeyPassword = closedAddr(t), "valkey-test-password"
	if states, err = installGates(context.Background(), cfg, unreachableDB(t), nil, gateOptions{Registrars: with.registrars()}); err != nil ||
		len(with.risk) != 1 || with.risk[0].PreApprovals == nil || states["pre_approval"] != gateInstalled {
		t.Fatalf("with Valkey: states %v, hooks %d, err %v", states, len(with.risk), err)
	}
	// Identity off: no risk gate, so no counter either.
	off := &recordingRegistrars{}
	cfg.Identity = false
	if states, err = installGates(context.Background(), cfg, unreachableDB(t), nil, gateOptions{Registrars: off.registrars()}); err != nil ||
		len(off.risk) != 0 || states["pre_approval"] != gateOff {
		t.Fatalf("identity off: states %v, hooks %d, err %v", states, len(off.risk), err)
	}

	validBaseEnv(t)
	t.Setenv("TOOLGW_VALKEY_ADDR", "127.0.0.1:1")
	t.Setenv("TOOLGW_GATEWAY_PER_MINUTE", "60")
	t.Setenv("TOOLGW_VALKEY_PASSWORD_FILE", writeTemp(t, "valkey", []byte("from-a-file\n")))
	boot, err := loadBootConfig(getenvFromOS)
	if err != nil || boot.Gates.ValkeyAddr != "127.0.0.1:1" || boot.Gates.ValkeyPassword != "from-a-file" {
		t.Fatalf("gate config from the environment = %+v, %v", boot.Gates, err)
	}
	if err = os.Unsetenv("TOOLGW_VALKEY_PASSWORD_FILE"); err != nil {
		t.Fatal(err)
	}
	t.Setenv("TOOLGW_VALKEY_PASSWORD", "plain")
	if got := loadGateConfig(getenvFromOS); got.ValkeyAddr != "127.0.0.1:1" || got.ValkeyPassword != "plain" {
		t.Fatalf("gate config = %+v", got)
	}
}
