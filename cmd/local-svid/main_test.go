package main

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/pingalert/agent-guard/internal/shared/wim"
	"github.com/spiffe/go-spiffe/v2/spiffeid"
)

// The mint command against the verifier the Tool Gateway builds for the local issuer
// (wim.LocalIssuerBundles + wim.NewVerifier with the gateway's policy). Keys are generated
// per test and live only in t.TempDir().

const (
	testTD     = "platform.local"
	testIssuer = "https://local-issuer.platform.local"
	testTenant = "01999999-0000-7000-8000-000000000a01"
	testAgent  = "01999999-0000-7000-8000-000000000a02"
)

type fixture struct {
	key     *ecdsa.PrivateKey
	keyFile string
	dir     string
	sec1PEM []byte
}

func newFixture(t *testing.T) *fixture {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	f := &fixture{key: key, dir: t.TempDir(), sec1PEM: pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: der})}
	f.keyFile = f.write(t, "issuer-key.pem", f.sec1PEM)
	return f
}

func (f *fixture) write(t *testing.T, name string, content []byte) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(path, content, 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

// env is the complete environment configuration (no flags needed).
func (f *fixture) env(over map[string]string) func(string) string {
	base := map[string]string{
		envEnvironment: "local", envKeyFile: f.keyFile, envTrustDomain: testTD, envIssuer: testIssuer,
		envTenantID: testTenant, envAgentID: testAgent, envOutFile: filepath.Join(f.dir, "token"),
	}
	for k, v := range over {
		base[k] = v
	}
	return func(k string) string { return base[k] }
}

// gatewayVerifier is the verifier cmd/tool-gw builds from the public half of the key.
func (f *fixture) gatewayVerifier(t *testing.T, now func() time.Time) *wim.Verifier {
	t.Helper()
	td := spiffeid.RequireTrustDomainFromString(testTD)
	bundles, err := wim.LocalIssuerBundles("local", td, &f.key.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	v, err := wim.NewVerifier(wim.Policy{Environment: "local", TrustDomain: td, Audience: "tool-gw", Issuer: testIssuer,
		MaxLifetime: wim.MaxTokenLifetime, ClockSkew: wim.DefaultClockSkew, Now: now}, bundles)
	if err != nil {
		t.Fatal(err)
	}
	return v
}

type output struct {
	stdout, stderr bytes.Buffer
}

func (o *output) host(now func() time.Time, sleep func(context.Context, time.Duration) error) host {
	if now == nil {
		now = time.Now
	}
	if sleep == nil {
		sleep = func(context.Context, time.Duration) error { return context.Canceled }
	}
	return host{stdout: &o.stdout, stderr: &o.stderr, now: now, sleep: sleep}
}

// assertNoSecrets: nothing printed holds the private key or (unless allowed) a token.
func (f *fixture) assertNoSecrets(t *testing.T, text string, tokens ...string) {
	t.Helper()
	body := strings.Join(strings.Split(strings.TrimSpace(string(f.sec1PEM)), "\n")[1:3], "")
	if strings.Contains(text, "PRIVATE KEY") || strings.Contains(text, body) || strings.Contains(text, base64.StdEncoding.EncodeToString(f.key.D.Bytes())) {
		t.Fatalf("output holds key material: %q", text)
	}
	for _, token := range tokens {
		if token != "" && strings.Contains(text, token) {
			t.Fatalf("output holds the token: %q", text)
		}
	}
}

func readToken(t *testing.T, path string) string {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return string(raw)
}

func claimsOf(t *testing.T, token string) map[string]any {
	t.Helper()
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		t.Fatalf("not a compact JWS: %d parts", len(parts))
	}
	raw, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		t.Fatal(err)
	}
	var claims map[string]any
	if err = json.Unmarshal(raw, &claims); err != nil {
		t.Fatal(err)
	}
	return claims
}

// TestRefusesOutsideLocal: without LOCAL_SVID_ENVIRONMENT exactly "local" the command exits
// 2 before reading the key or writing anything, for every other environment name.
func TestRefusesOutsideLocal(t *testing.T) {
	f := newFixture(t)
	for _, environment := range []string{"ci", "staging", "prod-saas", "dedicated", "hybrid-control", "hybrid-dp", "airgap",
		"", "prod", "Local", "LOCAL", " local", "local ", "dev"} {
		for _, args := range [][]string{{"--once"}, {"--once", "--stdout"}, nil} {
			t.Run("env_"+environment+"_"+strings.Join(args, ""), func(t *testing.T) {
				var out output
				slept := false
				// The key file does not exist: the refusal must come before any read.
				getenv := f.env(map[string]string{envEnvironment: environment, envKeyFile: filepath.Join(f.dir, "absent.pem")})
				code := realMain(context.Background(), args, getenv, out.host(nil, func(context.Context, time.Duration) error {
					slept = true
					return context.Canceled
				}))
				if code != 2 {
					t.Fatalf("exit = %d, want 2 (stderr %q)", code, out.stderr.String())
				}
				if !strings.Contains(out.stderr.String(), envEnvironment) || !strings.Contains(out.stderr.String(), "local") {
					t.Fatalf("stderr does not name %s: %q", envEnvironment, out.stderr.String())
				}
				if strings.Contains(out.stderr.String(), "key-file") {
					t.Fatalf("the key file was looked at before the environment check: %q", out.stderr.String())
				}
				if out.stdout.Len() != 0 || slept {
					t.Fatalf("output or a loop outside local: stdout %q", out.stdout.String())
				}
				if entries, err := os.ReadDir(f.dir); err != nil || len(entries) != 0 {
					t.Fatalf("a file was written outside local: %v %v", entries, err)
				}
			})
		}
	}
}

// TestOnceWritesATokenTheGatewayAccepts: --once writes the token file (mode 0600, the token
// only) and the gateway's verifier accepts it as the named agent; nothing is printed on
// standard output and nothing logged holds the token or the key.
func TestOnceWritesATokenTheGatewayAccepts(t *testing.T) {
	f := newFixture(t)
	var out output
	if code := realMain(context.Background(), []string{"--once"}, f.env(nil), out.host(nil, nil)); code != 0 {
		t.Fatalf("exit = %d: %s", code, out.stderr.String())
	}
	path := filepath.Join(f.dir, "token")
	token := readToken(t, path)
	if strings.TrimSpace(token) != token || strings.Count(token, ".") != 2 {
		t.Fatalf("token file is not exactly one compact JWS")
	}
	info, err := os.Stat(path)
	if err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("token file mode = %v (%v), want 0600", info.Mode().Perm(), err)
	}
	id, err := f.gatewayVerifier(t, nil).VerifyJWT(token)
	if err != nil {
		t.Fatalf("the gateway verifier rejected the token: %v", err)
	}
	if id.Workload != (wim.WorkloadID{TenantID: testTenant, AgentID: testAgent}) || id.Issuer != testIssuer ||
		id.ExpiresAt.Sub(id.IssuedAt) != 600*time.Second || id.Kind != wim.KindJWT {
		t.Fatalf("identity = %+v", id)
	}
	claims := claimsOf(t, token)
	if claims["sub"] != "spiffe://"+testTD+"/tenant/"+testTenant+"/agent/"+testAgent || len(claims) != 5 {
		t.Fatalf("claims = %v", claims)
	}
	if aud, _ := claims["aud"].([]any); len(aud) != 1 || aud[0] != "tool-gw" {
		t.Fatalf("aud = %v", claims["aud"])
	}
	if out.stdout.Len() != 0 {
		t.Fatalf("--once without --stdout printed %q", out.stdout.String())
	}
	f.assertNoSecrets(t, out.stderr.String(), token)
	if entries, err := os.ReadDir(f.dir); err != nil || len(entries) != 1 {
		t.Fatalf("directory after --once: %v %v, want the token file only", entries, err)
	}

	// A PKCS#8 key file is accepted as well, and flags win over the environment.
	pkcs8, err := x509.MarshalPKCS8PrivateKey(f.key)
	if err != nil {
		t.Fatal(err)
	}
	other := filepath.Join(f.dir, "other-token")
	out = output{}
	code := realMain(context.Background(), []string{"--once", "--key-file", f.write(t, "pkcs8.pem", pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: pkcs8})),
		"--out", other, "--ttl-seconds", "900", "--agent-id", "01999999-0000-7000-8000-000000000a03"}, f.env(map[string]string{envTTLSeconds: "30"}), out.host(nil, nil))
	if code != 0 {
		t.Fatalf("exit = %d: %s", code, out.stderr.String())
	}
	id, err = f.gatewayVerifier(t, nil).VerifyJWT(readToken(t, other))
	if err != nil || id.Workload.AgentID != "01999999-0000-7000-8000-000000000a03" || id.ExpiresAt.Sub(id.IssuedAt) != 900*time.Second {
		t.Fatalf("flag-configured token: id=%+v err=%v", id, err)
	}

	// A gateway holding another key, issuer or trust domain rejects the token.
	stranger := newFixture(t)
	if _, err = stranger.gatewayVerifier(t, nil).VerifyJWT(token); err == nil {
		t.Fatal("a verifier with another key accepted the token")
	}
}

// TestOnceReplacesAnExistingFile: the write is a rename over the target, which ends up with
// mode 0600 whatever it was, and no temporary file is left behind.
func TestOnceReplacesAnExistingFile(t *testing.T) {
	f := newFixture(t)
	path := filepath.Join(f.dir, "token")
	if err := os.WriteFile(path, []byte("stale"), 0o644); err != nil {
		t.Fatal(err)
	}
	var out output
	if code := realMain(context.Background(), []string{"--once"}, f.env(nil), out.host(nil, nil)); code != 0 {
		t.Fatalf("exit = %d: %s", code, out.stderr.String())
	}
	info, err := os.Stat(path)
	if err != nil || info.Mode().Perm() != 0o600 || readToken(t, path) == "stale" {
		t.Fatalf("existing file not replaced with a 0600 token: %v %v", info.Mode().Perm(), err)
	}
	entries, err := os.ReadDir(f.dir)
	if err != nil || len(entries) != 1 {
		t.Fatalf("temporary files left behind: %v %v", entries, err)
	}
}

// TestStdoutOnlyWithOnce: --once --stdout prints the token and nothing else on standard
// output (no file needed); --stdout in loop mode is a usage error.
func TestStdoutOnlyWithOnce(t *testing.T) {
	f := newFixture(t)
	var out output
	if code := realMain(context.Background(), []string{"--once", "--stdout"}, f.env(map[string]string{envOutFile: ""}), out.host(nil, nil)); code != 0 {
		t.Fatalf("exit = %d: %s", code, out.stderr.String())
	}
	token := strings.TrimSuffix(out.stdout.String(), "\n")
	if strings.ContainsAny(token, " \n") {
		t.Fatalf("standard output holds more than the token")
	}
	if _, err := f.gatewayVerifier(t, nil).VerifyJWT(token); err != nil {
		t.Fatalf("the gateway verifier rejected the printed token: %v", err)
	}
	f.assertNoSecrets(t, out.stderr.String(), token)
	f.assertNoSecrets(t, out.stdout.String())
	if entries, err := os.ReadDir(f.dir); err != nil || len(entries) != 0 {
		t.Fatalf("--once --stdout without --out wrote a file: %v %v", entries, err)
	}

	// With --out as well, both are written and agree.
	out = output{}
	if code := realMain(context.Background(), []string{"--once", "--stdout"}, f.env(nil), out.host(nil, nil)); code != 0 {
		t.Fatalf("exit = %d: %s", code, out.stderr.String())
	}
	if got := readToken(t, filepath.Join(f.dir, "token")); got != strings.TrimSuffix(out.stdout.String(), "\n") {
		t.Fatal("the file and standard output hold different tokens")
	}

	out = output{}
	if code := realMain(context.Background(), []string{"--stdout"}, f.env(nil), out.host(nil, nil)); code != 2 || out.stdout.Len() != 0 {
		t.Fatalf("--stdout without --once: exit %d stdout %q, want 2 and nothing printed", code, out.stdout.String())
	}
}

// TestConfigurationErrors: every unusable setting is exit 2 with a message naming it, and
// nothing is written or printed.
func TestConfigurationErrors(t *testing.T) {
	f := newFixture(t)
	p384, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	p384DER, _ := x509.MarshalECPrivateKey(p384)
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	rsaDER, _ := x509.MarshalPKCS8PrivateKey(rsaKey)
	pubDER, _ := x509.MarshalPKIXPublicKey(&f.key.PublicKey)
	block := func(kind string, der []byte) []byte { return pem.EncodeToMemory(&pem.Block{Type: kind, Bytes: der}) }

	for _, tc := range []struct {
		name string
		args []string
		env  map[string]string
		want string
	}{
		{"key_file_missing", nil, map[string]string{envKeyFile: ""}, "--key-file"},
		{"trust_domain_missing", nil, map[string]string{envTrustDomain: ""}, "--trust-domain"},
		{"issuer_missing", nil, map[string]string{envIssuer: ""}, "--issuer"},
		{"tenant_missing", nil, map[string]string{envTenantID: ""}, "--tenant-id"},
		{"agent_missing", nil, map[string]string{envAgentID: ""}, "--agent-id"},
		{"out_missing", nil, map[string]string{envOutFile: ""}, "--out"},
		{"out_missing_loop", []string{}, map[string]string{envOutFile: ""}, "--out"},
		{"ttl_zero", nil, map[string]string{envTTLSeconds: "0"}, "--ttl-seconds"},
		{"ttl_negative", nil, map[string]string{envTTLSeconds: "-5"}, "--ttl-seconds"},
		{"ttl_901", nil, map[string]string{envTTLSeconds: "901"}, "--ttl-seconds"},
		{"ttl_flag_901", []string{"--once", "--ttl-seconds", "901"}, nil, "--ttl-seconds"},
		{"ttl_not_a_number", nil, map[string]string{envTTLSeconds: "10m"}, "--ttl-seconds"},
		{"trust_domain_invalid", nil, map[string]string{envTrustDomain: "Not A Domain"}, "--trust-domain"},
		{"tenant_not_uuid", nil, map[string]string{envTenantID: "acme"}, "--tenant-id"},
		{"agent_not_uuidv7", nil, map[string]string{envAgentID: "018f6b2a-7c3e-4a11-8b4d-9e0f1a2b3c4d"}, "--agent-id"},
		{"issuer_is_the_fake_issuer", nil, map[string]string{envIssuer: wim.FakeIssuerURI}, "FakeIssuer"},
		{"key_unreadable", nil, map[string]string{envKeyFile: filepath.Join(f.dir, "absent.pem")}, "--key-file"},
		{"key_is_public", nil, map[string]string{envKeyFile: f.write(t, "k.pem", block("PUBLIC KEY", pubDER))}, "--key-file"},
		{"key_p384", nil, map[string]string{envKeyFile: f.write(t, "k.pem", block("EC PRIVATE KEY", p384DER))}, "--key-file"},
		{"key_rsa", nil, map[string]string{envKeyFile: f.write(t, "k.pem", block("PRIVATE KEY", rsaDER))}, "--key-file"},
		{"key_garbage", nil, map[string]string{envKeyFile: f.write(t, "k.pem", []byte("not a key"))}, "--key-file"},
		// --audience became a flag with (audience_test.go); a flag that would set the
		// subject or the claims directly still does not exist.
		{"unknown_flag", []string{"--once", "--subject", "spiffe://platform.local/tenant/x/agent/y"}, nil, "subject"},
		{"unknown_flag_claims", []string{"--once", "--claims", `{"aud":"control-api"}`}, nil, "claims"},
		{"positional_argument", []string{"--once", "extra"}, nil, "extra"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			args := tc.args
			if args == nil {
				args = []string{"--once"}
			}
			var out output
			code := realMain(context.Background(), args, f.env(tc.env), out.host(nil, nil))
			if code != 2 {
				t.Fatalf("exit = %d, want 2 (stderr %q)", code, out.stderr.String())
			}
			if !strings.Contains(out.stderr.String(), tc.want) {
				t.Fatalf("stderr %q does not name %q", out.stderr.String(), tc.want)
			}
			if out.stdout.Len() != 0 {
				t.Fatalf("standard output: %q", out.stdout.String())
			}
			f.assertNoSecrets(t, out.stderr.String())
			if entries, err := os.ReadDir(f.dir); err != nil || len(entries) != 0 {
				t.Fatalf("a file was written on a configuration error: %v %v", entries, err)
			}
		})
	}

	// A token file that cannot be written is a runtime failure (exit 1), not a usage error.
	var out output
	code := realMain(context.Background(), []string{"--once"}, f.env(map[string]string{envOutFile: filepath.Join(f.dir, "no-such-dir", "token")}), out.host(nil, nil))
	if code != 1 {
		t.Fatalf("unwritable token file: exit %d, want 1 (%q)", code, out.stderr.String())
	}
}

// verifyOffline checks a token's ES256 signature against the fixture key and its key id,
// and returns its iat and exp.
func (f *fixture) verifyOffline(t *testing.T, token string) (issuedAt, expiresAt time.Time) {
	t.Helper()
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		t.Fatalf("not a compact JWS: %d parts", len(parts))
	}
	rawHeader, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		t.Fatal(err)
	}
	var header map[string]string
	if err = json.Unmarshal(rawHeader, &header); err != nil {
		t.Fatal(err)
	}
	kid, err := wim.LocalIssuerKeyID(&f.key.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	if header["alg"] != "ES256" || header["kid"] != kid {
		t.Fatalf("header = %v, want ES256 and kid %s", header, kid)
	}
	sig, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil || len(sig) != 64 {
		t.Fatalf("signature: %v (%d bytes)", err, len(sig))
	}
	digest := sha256.Sum256([]byte(parts[0] + "." + parts[1]))
	if !ecdsa.Verify(&f.key.PublicKey, digest[:], new(big.Int).SetBytes(sig[:32]), new(big.Int).SetBytes(sig[32:])) {
		t.Fatal("the token signature does not verify against the issuer key")
	}
	claims := claimsOf(t, token)
	iat, _ := claims["iat"].(float64)
	exp, _ := claims["exp"].(float64)
	return time.Unix(int64(iat), 0).UTC(), time.Unix(int64(exp), 0).UTC()
}

// loopRecorder drives loop mode on a fake clock: each sleep records its duration, advances
// the clock by it and inspects the token file as a reader would see it at that moment.
type loopRecorder struct {
	mu     sync.Mutex
	now    time.Time
	sleeps []time.Duration
	tokens []string
	stopAt int
}

func (l *loopRecorder) clock() time.Time {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.now
}

// TestLoopRewritesAtTwoThirdsOfTheTTL: loop mode writes at once, then rewrites every 2/3 of
// the ttl with a fresh token; at every moment the file holds one whole token the gateway
// accepts with at least a third of its lifetime left; an interrupt ends it with status 0.
func TestLoopRewritesAtTwoThirdsOfTheTTL(t *testing.T) {
	f := newFixture(t)
	path := filepath.Join(f.dir, "token")
	rec := &loopRecorder{now: time.Unix(1_800_000_000, 0).UTC(), stopAt: 4}
	sleep := func(_ context.Context, d time.Duration) error {
		// Just before the next rewrite: the token on disk is still valid with a third of
		// its lifetime left.
		token := readToken(t, path)
		rec.mu.Lock()
		rec.sleeps = append(rec.sleeps, d)
		rec.tokens = append(rec.tokens, token)
		rec.now = rec.now.Add(d)
		n := len(rec.sleeps)
		rec.mu.Unlock()
		// The JOSE library under the gateway verifier checks exp and iat against the real
		// clock, so a token minted on this fake clock is checked by hand here (signature,
		// key id, lifetime); TestOnceWritesATokenTheGatewayAccepts covers the verifier.
		issuedAt, expiresAt := f.verifyOffline(t, token)
		if expiresAt.Sub(issuedAt) != 900*time.Second {
			t.Errorf("sleep %d: lifetime %s, want 900s", n, expiresAt.Sub(issuedAt))
		}
		if left := expiresAt.Sub(rec.clock()); left != 300*time.Second {
			t.Errorf("sleep %d: %s of lifetime left at the next rewrite, want 300s (a third of 900s)", n, left)
		}
		if info, err := os.Stat(path); err != nil || info.Mode().Perm() != 0o600 {
			t.Errorf("sleep %d: token file mode %v (%v)", n, info.Mode().Perm(), err)
		}
		if entries, err := os.ReadDir(f.dir); err != nil || len(entries) != 1 {
			t.Errorf("sleep %d: directory holds %v, want the token file only", n, entries)
		}
		if n == rec.stopAt {
			return context.Canceled
		}
		return nil
	}
	var out output
	code := realMain(context.Background(), nil, f.env(map[string]string{envTTLSeconds: "900"}), out.host(rec.clock, sleep))
	if code != 0 {
		t.Fatalf("interrupted loop exit = %d: %s", code, out.stderr.String())
	}
	if len(rec.sleeps) != 4 {
		t.Fatalf("sleeps = %v, want 4", rec.sleeps)
	}
	seen := map[string]bool{}
	for i, d := range rec.sleeps {
		if d != 600*time.Second {
			t.Fatalf("sleep %d = %s, want 600s (2/3 of 900s)", i, d)
		}
		if seen[rec.tokens[i]] {
			t.Fatalf("rewrite %d reused a token", i)
		}
		seen[rec.tokens[i]] = true
	}
	if out.stdout.Len() != 0 {
		t.Fatalf("loop mode printed on standard output: %q", out.stdout.String())
	}
	f.assertNoSecrets(t, out.stderr.String(), rec.tokens...)
	if strings.Count(out.stderr.String(), "wrote a token") != 4 {
		t.Fatalf("log lines: %q", out.stderr.String())
	}
}

// TestLoopRetriesAFailedRefresh: when a refresh cannot be written the last good token stays
// in place, the failure is logged without the token, and the next attempt comes after five
// seconds; the first write failing ends the command with status 1.
func TestLoopRetriesAFailedRefresh(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root ignores directory permissions")
	}
	f := newFixture(t)
	path := filepath.Join(f.dir, "token")
	var sleeps []time.Duration
	var first string
	sleep := func(_ context.Context, d time.Duration) error {
		sleeps = append(sleeps, d)
		switch len(sleeps) {
		case 1:
			first = readToken(t, path)
			// Make the directory unwritable for the next refresh.
			if err := os.Chmod(f.dir, 0o500); err != nil {
				t.Fatal(err)
			}
		case 2:
			if got := readToken(t, path); got != first {
				t.Error("a failed refresh changed the token file")
			}
			if err := os.Chmod(f.dir, 0o700); err != nil {
				t.Fatal(err)
			}
		case 3:
			if got := readToken(t, path); got == first {
				t.Error("the retry did not write a fresh token")
			}
			return context.Canceled
		}
		return nil
	}
	t.Cleanup(func() { _ = os.Chmod(f.dir, 0o700) })
	now := time.Unix(1_800_000_000, 0).UTC()
	clock := func() time.Time { now = now.Add(time.Second); return now }
	var out output
	if code := realMain(context.Background(), nil, f.env(nil), out.host(clock, sleep)); code != 0 {
		t.Fatalf("exit = %d: %s", code, out.stderr.String())
	}
	if len(sleeps) != 3 || sleeps[0] != 400*time.Second || sleeps[1] != 5*time.Second || sleeps[2] != 400*time.Second {
		t.Fatalf("sleeps = %v, want [400s 5s 400s]", sleeps)
	}
	if !strings.Contains(out.stderr.String(), "refresh failed") {
		t.Fatalf("the failed refresh was not logged: %q", out.stderr.String())
	}
	f.assertNoSecrets(t, out.stderr.String(), first, readToken(t, path))

	out = output{}
	code := realMain(context.Background(), nil, f.env(map[string]string{envOutFile: filepath.Join(f.dir, "no-such-dir", "token")}), out.host(nil, func(context.Context, time.Duration) error {
		t.Error("the loop slept after its first write failed")
		return context.Canceled
	}))
	if code != 1 {
		t.Fatalf("first write failing: exit %d, want 1", code)
	}
}

// TestTTLBounds: the lifetime is an integer in 1..900, checked as an integer before it is
// turned into a duration, from the flag and from LOCAL_SVID_TTL_SECONDS alike. A value that
// overflows the conversion (2^55+600 seconds wraps to exactly 600 s) is a configuration
// error like any other out-of-range value: exit 2 and nothing written.
func TestTTLBounds(t *testing.T) {
	sources := []struct {
		name string
		with func(value string) ([]string, map[string]string)
	}{
		{"flag", func(value string) ([]string, map[string]string) {
			return []string{"--once", "--ttl-seconds=" + value}, nil
		}},
		{"env", func(value string) ([]string, map[string]string) {
			return []string{"--once"}, map[string]string{envTTLSeconds: value}
		}},
	}
	for _, value := range []string{
		"36028797018964568",    // 2^55+600: times a second it wraps to 600 s
		"9223372037",           // times a second it wraps negative
		"9223372036854775807",  // the largest int64
		"99999999999999999999", // not an int64 at all
		"901", "0", "-1", "-900", "1.5", "900.0", "10m", "abc", " 900",
	} {
		for _, source := range sources {
			t.Run("refused_"+source.name+"_"+value, func(t *testing.T) {
				f := newFixture(t)
				args, env := source.with(value)
				var out output
				code := realMain(context.Background(), args, f.env(env), out.host(nil, nil))
				if code != 2 {
					t.Fatalf("ttl %q: exit = %d, want 2 (stderr %q)", value, code, out.stderr.String())
				}
				if !strings.Contains(out.stderr.String(), "--ttl-seconds") || !strings.Contains(out.stderr.String(), envTTLSeconds) {
					t.Fatalf("stderr %q does not name the setting", out.stderr.String())
				}
				if out.stdout.Len() != 0 {
					t.Fatalf("standard output: %q", out.stdout.String())
				}
				f.assertNoSecrets(t, out.stderr.String())
				if entries, err := os.ReadDir(f.dir); err != nil || len(entries) != 0 {
					t.Fatalf("ttl %q: a file was written: %v %v", value, entries, err)
				}
			})
		}
	}
	for value, want := range map[string]time.Duration{"1": time.Second, "900": 900 * time.Second} {
		for _, source := range sources {
			t.Run("accepted_"+source.name+"_"+value, func(t *testing.T) {
				f := newFixture(t)
				args, env := source.with(value)
				var out output
				if code := realMain(context.Background(), args, f.env(env), out.host(nil, nil)); code != 0 {
					t.Fatalf("ttl %q: exit = %d: %s", value, code, out.stderr.String())
				}
				// Checked by hand, not by the verifier: a one-second token may be expired already.
				issuedAt, expiresAt := f.verifyOffline(t, readToken(t, filepath.Join(f.dir, "token")))
				if got := expiresAt.Sub(issuedAt); got != want {
					t.Fatalf("ttl %q: token lifetime %s, want %s", value, got, want)
				}
			})
		}
	}
}

// warnLines are the WARN lines in a log.
func warnLines(log string) []string {
	var lines []string
	for _, line := range strings.Split(log, "\n") {
		if strings.Contains(line, "WARN") {
			lines = append(lines, line)
		}
	}
	return lines
}

// TestKeyFileModeWarning: a private key file open to group or others is reported with one
// WARN line that names the setting (never the key) and the command carries on (compose
// mounts secret files with wider modes); a key file open to its owner only is not reported.
func TestKeyFileModeWarning(t *testing.T) {
	keyWithMode := func(t *testing.T, f *fixture, mode os.FileMode) string {
		t.Helper()
		path := f.write(t, "issuer-key.pem", f.sec1PEM)
		// Chmod, because the mode given to WriteFile is subject to the umask.
		if err := os.Chmod(path, mode); err != nil {
			t.Fatal(err)
		}
		return path
	}
	for _, mode := range []os.FileMode{0o600, 0o400} {
		t.Run("owner_only_"+mode.String(), func(t *testing.T) {
			f := newFixture(t)
			var out output
			code := realMain(context.Background(), []string{"--once"}, f.env(map[string]string{envKeyFile: keyWithMode(t, f, mode)}), out.host(nil, nil))
			if code != 0 {
				t.Fatalf("exit = %d: %s", code, out.stderr.String())
			}
			if lines := warnLines(out.stderr.String()); len(lines) != 0 {
				t.Fatalf("a key file with mode %s was reported: %q", mode, lines)
			}
		})
	}
	for _, mode := range []os.FileMode{0o644, 0o640, 0o604, 0o660, 0o666, 0o444, 0o610, 0o601} {
		t.Run("wider_"+mode.String(), func(t *testing.T) {
			f := newFixture(t)
			var out output
			code := realMain(context.Background(), []string{"--once"}, f.env(map[string]string{envKeyFile: keyWithMode(t, f, mode)}), out.host(nil, nil))
			if code != 0 {
				t.Fatalf("a key file with mode %s was refused: exit %d: %s", mode, code, out.stderr.String())
			}
			lines := warnLines(out.stderr.String())
			if len(lines) != 1 {
				t.Fatalf("mode %s: WARN lines = %q, want exactly one", mode, lines)
			}
			if !strings.Contains(lines[0], envKeyFile) || !strings.Contains(lines[0], "--key-file") {
				t.Fatalf("the WARN line does not name the setting: %q", lines[0])
			}
			token := readToken(t, filepath.Join(f.dir, "token"))
			if _, err := f.gatewayVerifier(t, nil).VerifyJWT(token); err != nil {
				t.Fatalf("the gateway verifier rejected the token minted after the warning: %v", err)
			}
			f.assertNoSecrets(t, out.stderr.String(), token)
		})
	}

	// Loop mode reads the key once, so it warns once however often it rewrites the token.
	t.Run("loop_warns_once", func(t *testing.T) {
		f := newFixture(t)
		sleeps := 0
		sleep := func(context.Context, time.Duration) error {
			if sleeps++; sleeps == 3 {
				return context.Canceled
			}
			return nil
		}
		var out output
		code := realMain(context.Background(), nil, f.env(map[string]string{envKeyFile: keyWithMode(t, f, 0o644)}), out.host(nil, sleep))
		if code != 0 {
			t.Fatalf("exit = %d: %s", code, out.stderr.String())
		}
		if strings.Count(out.stderr.String(), "wrote a token") != 3 {
			t.Fatalf("log lines: %q", out.stderr.String())
		}
		if lines := warnLines(out.stderr.String()); len(lines) != 1 {
			t.Fatalf("WARN lines over three rewrites = %q, want exactly one", lines)
		}
	})

	// The warning does not replace the key checks: an unusable key is still exit 2.
	t.Run("wider_and_unusable", func(t *testing.T) {
		f := newFixture(t)
		path := f.write(t, "k.pem", []byte("not a key"))
		if err := os.Chmod(path, 0o644); err != nil {
			t.Fatal(err)
		}
		var out output
		if code := realMain(context.Background(), []string{"--once"}, f.env(map[string]string{envKeyFile: path}), out.host(nil, nil)); code != 2 {
			t.Fatalf("exit = %d, want 2 (%q)", code, out.stderr.String())
		}
		if entries, err := os.ReadDir(f.dir); err != nil || len(entries) != 0 {
			t.Fatalf("a file was written: %v %v", entries, err)
		}
	})
}
