package main

import (
	"bufio"
	"bytes"
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

// TOOLGW_REPLAY_GUARD. The configuration tests read the environment the way
// main() does; the composition tests boot the staging-shaped process (identity_test.go's test
// authority in place of SPIRE) with its shared Valkey on a RESP listener that keeps SET NX keys.

// replayValkey is a RESP listener: AUTH and PING are +OK/+PONG, SET ... NX is +OK once per key and
// nil after; down makes it drop every connection.
type replayValkey struct {
	ln   net.Listener
	mu   sync.Mutex
	keys map[string]bool
	sets []string
	down bool
}

func startReplayValkey(t *testing.T) *replayValkey {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	v := &replayValkey{ln: ln, keys: map[string]bool{}}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go v.serve(conn)
		}
	}()
	return v
}

func (v *replayValkey) serve(conn net.Conn) {
	defer func() { _ = conn.Close() }()
	r := bufio.NewReader(conn)
	for {
		args, err := readRESP(r)
		if err != nil {
			return
		}
		v.mu.Lock()
		out := "+OK\r\n"
		switch {
		case v.down:
			out = ""
		case strings.EqualFold(args[0], "PING"):
			out = "+PONG\r\n"
		case strings.EqualFold(args[0], "SET") && len(args) > 1:
			v.sets = append(v.sets, args[1])
			if v.keys[args[1]] {
				out = "$-1\r\n"
			}
			v.keys[args[1]] = true
		}
		v.mu.Unlock()
		if out == "" {
			return
		}
		if _, err = io.WriteString(conn, out); err != nil {
			return
		}
	}
}

func (v *replayValkey) setKeys() []string {
	v.mu.Lock()
	defer v.mu.Unlock()
	return append([]string(nil), v.sets...)
}

func (v *replayValkey) setDown(down bool) {
	v.mu.Lock()
	v.down = down
	v.mu.Unlock()
}

func readRESP(r *bufio.Reader) ([]string, error) {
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

func rawB64(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }

// signES256 is a compact ES256 JWS over header and claims.
func signES256(t testing.TB, key *ecdsa.PrivateKey, header, claims map[string]any) string {
	t.Helper()
	rawHeader, _ := json.Marshal(header)
	rawClaims, _ := json.Marshal(claims)
	signing := rawB64(rawHeader) + "." + rawB64(rawClaims)
	sum := sha256.Sum256([]byte(signing))
	r, s, err := ecdsa.Sign(rand.Reader, key, sum[:])
	if err != nil {
		t.Fatal(err)
	}
	sig := make([]byte, 64)
	r.FillBytes(sig[:32])
	s.FillBytes(sig[32:])
	return signing + "." + rawB64(sig)
}

// svid is a JWT-SVID of the test agent living ttl, with the extra claims (jti, cnf).
func (a *testAuthority) svidWith(t testing.TB, ttl time.Duration, extra map[string]any) string {
	t.Helper()
	now := time.Now()
	claims := map[string]any{"sub": a.agentID(t).String(), "aud": []string{"tool-gw"}, "iss": testIssuer,
		"iat": now.Unix(), "exp": now.Add(ttl).Unix()}
	for k, v := range extra {
		claims[k] = v
	}
	return signES256(t, a.jwtKey, map[string]any{"alg": "ES256", "kid": a.kid, "typ": "JWT"}, claims)
}

// proofKey is an agent's DPoP key and its RFC 7638 thumbprint.
type proofKey struct {
	key        *ecdsa.PrivateKey
	jwk        map[string]any
	thumbprint string
}

func newProofKey(t *testing.T) *proofKey {
	t.Helper()
	a := newTestAuthority(t, testTD) // any fresh P-256 key
	key := a.jwtKey
	x, y := make([]byte, 32), make([]byte, 32)
	key.X.FillBytes(x)
	key.Y.FillBytes(y)
	sum := sha256.Sum256([]byte(`{"crv":"P-256","kty":"EC","x":"` + rawB64(x) + `","y":"` + rawB64(y) + `"}`))
	return &proofKey{key: key, jwk: map[string]any{"kty": "EC", "crv": "P-256", "x": rawB64(x), "y": rawB64(y)}, thumbprint: rawB64(sum[:])}
}

// dpopHeaders are the headers of a DPoP request for token at GET identityPath (served without
// TLS, so the URI the gateway sees is http://example.com/...).
func (k *proofKey) dpopHeaders(t *testing.T, token string) map[string]string {
	t.Helper()
	ath := sha256.Sum256([]byte(token))
	jti := make([]byte, 16)
	if _, err := rand.Read(jti); err != nil {
		t.Fatal(err)
	}
	proof := signES256(t, k.key, map[string]any{"typ": "dpop+jwt", "alg": "ES256", "jwk": k.jwk}, map[string]any{"jti": rawB64(jti),
		"htm": http.MethodGet, "htu": "http://example.com" + identityPath, "iat": time.Now().Unix(), "ath": rawB64(ath[:])})
	return map[string]string{"Authorization": "DPoP " + token, "DPoP": proof}
}

// replayDigest matches a hex SHA-256 digest, the shape of a replay key.
var replayDigest = regexp.MustCompile(`[0-9a-f]{64}`)

// assertNoCredential fails when log holds credential material (: a refusal logs a fixed
// reason only): any of values, the jti or htu of a JWS among them, a composed-jti value, or a
// hex SHA-256 digest.
func assertNoCredential(t *testing.T, name, log string, values ...string) {
	t.Helper()
	values = append(values, "composed-jti")
	for _, value := range values {
		if parts := strings.Split(value, "."); len(parts) == 3 {
			raw, _ := base64.RawURLEncoding.DecodeString(parts[1])
			var claims map[string]any
			_ = json.Unmarshal(raw, &claims)
			for _, member := range []string{"jti", "htu"} {
				if s, ok := claims[member].(string); ok {
					values = append(values, s)
				}
			}
		}
	}
	for _, value := range values {
		if value != "" && strings.Contains(log, value) {
			t.Fatalf("%s: the log holds credential material: %q", name, log)
		}
	}
	if replayDigest.MatchString(log) {
		t.Fatalf("%s: the log holds a hex digest: %q", name, log)
	}
}

// replayEnv is the staging identity environment with the shared Valkey at addr and the guard.
func replayEnv(t *testing.T, addr, guard string) {
	t.Helper()
	identityEnv(t)
	t.Setenv("TOOLGW_VALKEY_ADDR", addr)
	t.Setenv("TOOLGW_VALKEY_PASSWORD", "replay-fixture-password")
	t.Setenv("TOOLGW_GATEWAY_PER_MINUTE", "600")
	if guard != "" {
		t.Setenv(envReplayGuard, guard)
	}
}

// TestReplayGuardConfig: TOOLGW_REPLAY_GUARD is off, dpop or enforce; dpop and enforce need
// identity on and TOOLGW_VALKEY_ADDR, and boot needs the Valkey password; anything else is a boot
// error naming the variable.
func TestReplayGuardConfig(t *testing.T) {
	for _, value := range []string{"", "off", "dpop", "enforce"} {
		replayEnv(t, "127.0.0.1:6390", value)
		cfg, err := loadBootConfig(getenvFromOS)
		want := map[string]string{"": "", "off": "", "dpop": replayGuardDPoP, "enforce": replayGuardEnforce}[value]
		if err != nil || cfg.Identity.ReplayGuard != want {
			t.Fatalf("%s=%q: %q %v, want %q", envReplayGuard, value, cfg.Identity.ReplayGuard, err, want)
		}
	}
	for name, env := range map[string]map[string]string{
		"unknown value":      {envReplayGuard: "on"},
		"upper case":         {envReplayGuard: "ENFORCE"},
		"without Valkey":     {envReplayGuard: "dpop", "TOOLGW_VALKEY_ADDR": ""},
		"with identity off":  {envReplayGuard: "enforce", "AGP_IDENTITY_ENABLED": ""},
		"dpop, identity off": {envReplayGuard: "dpop", "AGP_IDENTITY_ENABLED": "false"},
	} {
		replayEnv(t, "127.0.0.1:6390", "")
		for k, v := range env {
			t.Setenv(k, v)
		}
		if _, err := loadBootConfig(getenvFromOS); err == nil || !strings.Contains(err.Error(), envReplayGuard) {
			t.Fatalf("%s: %v, want a boot error naming %s", name, err, envReplayGuard)
		}
	}
	replayEnv(t, "127.0.0.1:6390", "")
	t.Setenv("AGP_IDENTITY_ENABLED", "")
	t.Setenv(envReplayGuard, "off")
	if _, err := loadBootConfig(getenvFromOS); err != nil {
		t.Fatalf("off with identity off: %v", err)
	}
	replayEnv(t, "127.0.0.1:6390", "dpop")
	t.Setenv("TOOLGW_VALKEY_PASSWORD", "")
	authority := newTestAuthority(t, testTD)
	if _, err := boot(t, bootOptions{Identity: identityOptions{Open: authority.opener(authority.serverSVID(t))}}); err == nil ||
		!strings.Contains(err.Error(), envReplayGuard) {
		t.Fatalf("dpop without the Valkey password: %v, want a boot error", err)
	}
}

// TestReplayGuardComposed: the booted gateway applies the guard at the identity route. enforce: a
// 5-minute SVID without jti is refused, one with a jti is accepted once, a 60 s SVID is reusable, a
// DPoP-bound SVID verifies with a proof and not as Bearer, and a Valkey that drops connections
// refuses; dpop: long SVIDs stay reusable; off: DPoP is refused. Keys reach Valkey as
// wim:replay:<digest> and the claims counter is registered. No refusal logs a token, proof,
// jti, htu, thumbprint or digest.
func TestReplayGuardComposed(t *testing.T) {
	authority := newTestAuthority(t, testTD)
	key := newProofKey(t)
	get := func(p *testProcess, headers map[string]string) int {
		return serve(p.Handler, http.MethodGet, identityPath, headers).Code
	}
	bootGuard := func(guard string) (*testProcess, *replayValkey, *bytes.Buffer) {
		valkey := startReplayValkey(t)
		replayEnv(t, valkey.ln.Addr().String(), guard)
		logs := &bytes.Buffer{}
		p := mustBoot(t, bootOptions{Identity: identityOptions{Open: authority.opener(authority.serverSVID(t)),
			Logger: slog.New(slog.NewTextHandler(logs, nil))}})
		waitReady(t, p)
		return p, valkey, logs
	}

	p, valkey, logs := bootGuard("enforce")
	if !hasFamily(t, p.metrics, "wim_replay_claims_total") {
		t.Fatal("wim_replay_claims_total not registered")
	}
	noJTI := authority.svidWith(t, 5*time.Minute, nil)
	if code := get(p, bearerHeader(noJTI)); code != http.StatusUnauthorized || !strings.Contains(logs.String(), "reason=jti_required") {
		t.Fatalf("enforce, 5-minute SVID without jti = %d, log %q", code, logs.String())
	}
	assertNoCredential(t, "enforce, jti_required", logs.String(), noJTI)
	once := authority.svidWith(t, 5*time.Minute, map[string]any{"jti": "composed-jti-1"})
	if code := get(p, bearerHeader(once)); code != http.StatusOK {
		t.Fatalf("enforce, first use = %d", code)
	}
	logs.Reset()
	if code := get(p, bearerHeader(once)); code != http.StatusUnauthorized || !strings.Contains(logs.String(), "reason=replayed") {
		t.Fatalf("enforce, second use = %d, log %q", code, logs.String())
	}
	assertNoCredential(t, "enforce, replayed", logs.String(), once)
	short := authority.svidWith(t, 60*time.Second, nil)
	for i := 0; i < 2; i++ {
		if code := get(p, bearerHeader(short)); code != http.StatusOK {
			t.Fatalf("enforce, 60 s SVID use %d = %d", i+1, code)
		}
	}
	bound := authority.svidWith(t, 5*time.Minute, map[string]any{"cnf": map[string]any{"jkt": key.thumbprint}})
	for i := 0; i < 2; i++ {
		if code := get(p, key.dpopHeaders(t, bound)); code != http.StatusOK {
			t.Fatalf("enforce, DPoP use %d = %d", i+1, code)
		}
	}
	logs.Reset()
	if code := get(p, bearerHeader(bound)); code != http.StatusUnauthorized {
		t.Fatalf("enforce, bound SVID as Bearer = %d", code)
	}
	assertNoCredential(t, "enforce, bound SVID as Bearer", logs.String(), bound, key.thumbprint)
	keys := valkey.setKeys()
	if len(keys) != 4 {
		t.Fatalf("SET keys %q, want 4 (two token jtis, two proofs)", keys)
	}
	for _, k := range keys {
		if !strings.HasPrefix(k, "wim:replay:tok:") && !strings.HasPrefix(k, "wim:replay:dpop:") || strings.Contains(k, "composed-jti") {
			t.Fatalf("replay key %q", k)
		}
	}
	valkey.setDown(true)
	logs.Reset()
	down := authority.svidWith(t, 5*time.Minute, map[string]any{"jti": "composed-jti-2"})
	if code := get(p, bearerHeader(down)); code != http.StatusUnauthorized || !strings.Contains(logs.String(), "reason=replay_unavailable") {
		t.Fatalf("enforce, Valkey down = %d, log %q", code, logs.String())
	}
	assertNoCredential(t, "enforce, Valkey down", logs.String(), down)

	p, _, _ = bootGuard("dpop")
	long := authority.svidWith(t, 5*time.Minute, map[string]any{"jti": "composed-jti-3"})
	for i := 0; i < 2; i++ {
		if code := get(p, bearerHeader(long)); code != http.StatusOK {
			t.Fatalf("dpop, long SVID use %d = %d", i+1, code)
		}
	}
	if code := get(p, key.dpopHeaders(t, bound)); code != http.StatusOK {
		t.Fatalf("dpop, DPoP = %d", code)
	}

	p, _, logs = bootGuard("")
	offHeaders := key.dpopHeaders(t, bound)
	if code := get(p, offHeaders); code != http.StatusUnauthorized || !strings.Contains(logs.String(), "reason=dpop_unavailable") {
		t.Fatalf("off, DPoP = %d, log %q", code, logs.String())
	}
	assertNoCredential(t, "off, DPoP", logs.String(), bound, offHeaders["DPoP"], key.thumbprint)
	if hasFamily(t, p.metrics, "wim_replay_claims_total") {
		t.Fatal("off registered the claims counter")
	}
}
