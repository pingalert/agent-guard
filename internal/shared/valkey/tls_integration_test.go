//go:build integration

package valkey_test

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/pingalert/agent-guard/internal/shared/identity"
	"github.com/pingalert/agent-guard/internal/shared/identity/scim"
	"github.com/pingalert/agent-guard/internal/shared/kill"
	"github.com/pingalert/agent-guard/internal/shared/ratelimit"
	"github.com/pingalert/agent-guard/internal/shared/taint"
	"github.com/pingalert/agent-guard/internal/shared/valkey"

	"github.com/testcontainers/testcontainers-go"
	"github.com/testcontainers/testcontainers-go/wait"
)

// valkeyImage is the pinned image docker-compose.test.yml uses (served from the local cache).
const valkeyImage = "docker.io/valkey/valkey:9.1.2@sha256:c123e3715db63d06d4ad6964884037aa0d5d4d703939b9929954112889708e1d"

func randomHex(t *testing.T, n int) string {
	t.Helper()
	buf := make([]byte, n)
	if _, err := rand.Read(buf); err != nil {
		t.Fatal(err)
	}
	return hex.EncodeToString(buf)
}

// testCA is a CA generated at run time (ECDSA P-256); no key is ever written to the repository.
type testCA struct {
	cert *x509.Certificate
	key  *ecdsa.PrivateKey
	pem  []byte
}

func newCA(t *testing.T, name string) *testCA {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(time.Now().UnixNano()), Subject: pkix.Name{CommonName: name},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(2 * time.Hour), IsCA: true, BasicConstraintsValid: true,
		KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return &testCA{cert: cert, key: key, pem: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})}
}

// serverPEM returns a server certificate (SANs valkey.test and 127.0.0.1) the CA signed, and its key, as PEM bytes.
func (ca *testCA) serverPEM(t *testing.T) (certPEM, keyPEM []byte) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(time.Now().UnixNano()), Subject: pkix.Name{CommonName: "valkey.test"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(2 * time.Hour),
		DNSNames: []string{"valkey.test"}, IPAddresses: []net.IP{net.ParseIP("127.0.0.1")},
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, ca.cert, &key.PublicKey, ca.key)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: raw})
}

type tlsValkey struct {
	addr, password    string
	caFile, otherFile string
}

func (v *tlsValkey) tls() valkey.TLSConfig { return valkey.TLSConfig{Enabled: true, CAFile: v.caFile} }

// config is a TLS client config on this server with its password (TLS on with the CA file unless opts sets TLS).
func (v *tlsValkey) config(opts valkey.Options) valkey.Config {
	if !opts.TLS.Enabled {
		opts.TLS = v.tls()
	}
	return valkey.Config{Addr: v.addr, Password: v.password, Options: opts}
}

// startTLSValkey runs the pinned Valkey with TLS only (port 0, TLS port 6379), its CA, server certificate and key and
// an unrelated CA copied in with ContainerRequest.Files from memory; the password goes through the container
// environment and sh -c (the docker-compose.test.yml pattern), never the argv. Cleanup terminates that container.
func startTLSValkey(t *testing.T) *tlsValkey {
	t.Helper()
	ctx := context.Background()
	ca, other := newCA(t, "valkey integration CA"), newCA(t, "unrelated CA")
	certPEM, keyPEM := ca.serverPEM(t)
	password := randomHex(t, 16)
	file := func(data []byte, path string, mode int64) testcontainers.ContainerFile {
		return testcontainers.ContainerFile{Reader: bytes.NewReader(data), ContainerFilePath: path, FileMode: mode}
	}
	c, err := testcontainers.GenericContainer(ctx, testcontainers.GenericContainerRequest{ContainerRequest: testcontainers.ContainerRequest{
		Name: "ah0114-valkey-tls-" + randomHex(t, 4), Image: valkeyImage, ExposedPorts: []string{"6379/tcp"},
		Env: map[string]string{"VALKEY_PASSWORD": password},
		Cmd: []string{"sh", "-c", `exec valkey-server --requirepass "$VALKEY_PASSWORD" --port 0 --tls-port 6379 ` +
			`--tls-cert-file /tmp/server.crt --tls-key-file /tmp/server.key --tls-ca-cert-file /tmp/ca.crt --tls-auth-clients no ` +
			`--bind 0.0.0.0 --protected-mode no`},
		Files: []testcontainers.ContainerFile{file(ca.pem, "/tmp/ca.crt", 0o644), file(certPEM, "/tmp/server.crt", 0o644),
			file(keyPEM, "/tmp/server.key", 0o600), file(other.pem, "/tmp/other-ca.crt", 0o644)},
		WaitingFor: wait.ForLog("Ready to accept connections").WithStartupTimeout(45 * time.Second),
	}, Started: true})
	if c != nil {
		t.Cleanup(func() { _ = c.Terminate(context.Background()) })
	}
	if err != nil {
		t.Fatal(err)
	}
	port, err := c.MappedPort(ctx, "6379/tcp")
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	v := &tlsValkey{addr: net.JoinHostPort("127.0.0.1", port.Port()), password: password,
		caFile: filepath.Join(dir, "ca.crt"), otherFile: filepath.Join(dir, "other-ca.crt")}
	if err := os.WriteFile(v.caFile, ca.pem, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(v.otherFile, other.pem, 0o600); err != nil {
		t.Fatal(err)
	}
	// The port is mapped before TLS listens: wait until a TLS PING answers.
	probe := newClient(t, v.config(valkey.Options{}))
	deadline := time.Now().Add(15 * time.Second)
	for {
		if _, err := probe.Do(ctx, "PING"); err == nil {
			break
		} else if time.Now().After(deadline) {
			t.Fatalf("valkey never answered over TLS: %v", err)
		}
		time.Sleep(100 * time.Millisecond)
	}
	_ = probe.Close()
	return v
}

func newClient(t *testing.T, cfg valkey.Config) *valkey.Client {
	t.Helper()
	c, err := valkey.New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = c.Close() })
	return c
}

// connectedClients reads connected_clients from INFO clients.
func connectedClients(t *testing.T, c *valkey.Client) int {
	t.Helper()
	info, err := c.Do(context.Background(), "INFO", "clients")
	if err != nil {
		t.Fatal(err)
	}
	for _, line := range strings.Split(info.Str, "\r\n") {
		if v, ok := strings.CutPrefix(line, "connected_clients:"); ok {
			n, err := strconv.Atoi(v)
			if err != nil {
				t.Fatal(err)
			}
			return n
		}
	}
	t.Fatalf("INFO clients without connected_clients: %q", info.Str)
	return 0
}

// TestTLSValkeyEndToEnd (F3, F6): PING over TLS with the CA file; an unrelated CA, a wrong server name and a client
// with TLS off fail within the command timeout; a wrong password and a wrong ACL user are ErrAuth, an ACL user
// authenticates; 64 concurrent commands on a pool of 4 all succeed and the server sees at most 5 clients.
func TestTLSValkeyEndToEnd(t *testing.T) {
	v := startTLSValkey(t)
	ctx := context.Background()
	pool := newClient(t, v.config(valkey.Options{TLS: v.tls(), PoolSize: 4}))
	probe := newClient(t, v.config(valkey.Options{TLS: v.tls(), PoolSize: 1}))
	var wg sync.WaitGroup
	errs := make(chan error, 64)
	for range 64 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if r, err := pool.Do(ctx, "PING"); err != nil || r.Str != "PONG" {
				errs <- errors.Join(err, errors.New("reply "+r.Str))
			}
		}()
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Fatal(err)
	}
	if n := connectedClients(t, probe); n > 5 {
		t.Fatalf("connected_clients %d with a pool of 4 and the probe, want at most 5", n)
	}
	if r, err := newClient(t, v.config(valkey.Options{TLS: valkey.TLSConfig{Enabled: true, CAFile: v.caFile, ServerName: "valkey.test"}})).Do(ctx, "PING"); err != nil || r.Str != "PONG" {
		t.Fatalf("server name valkey.test: %+v %v", r, err)
	}
	for _, c := range []struct {
		name string
		opts valkey.Options
		want error
	}{
		{"unrelated CA", valkey.Options{TLS: valkey.TLSConfig{Enabled: true, CAFile: v.otherFile}}, valkey.ErrTLS},
		{"wrong server name", valkey.Options{TLS: valkey.TLSConfig{Enabled: true, CAFile: v.caFile, ServerName: "other.test"}}, valkey.ErrTLS},
		{"TLS off", valkey.Options{PoolSize: 1}, valkey.ErrUnavailable},
	} {
		cfg := valkey.Config{Addr: v.addr, Password: v.password, Options: c.opts}
		start := time.Now()
		_, err := newClient(t, cfg).Do(ctx, "PING")
		if !errors.Is(err, c.want) || time.Since(start) > valkey.DefaultCommandTimeout+time.Second {
			t.Fatalf("%s: %v after %v, want %v within the command timeout", c.name, err, time.Since(start), c.want)
		}
	}
	wrong := v.config(valkey.Options{TLS: v.tls()})
	wrong.Password = "not-" + v.password
	if _, err := newClient(t, wrong).Do(ctx, "PING"); !errors.Is(err, valkey.ErrAuth) {
		t.Fatalf("wrong password: %v", err)
	}
	userPassword := randomHex(t, 12)
	if r, err := pool.Do(ctx, "ACL", "SETUSER", "ah0114", "on", ">"+userPassword, "~*", "+@all"); err != nil || r.Str != "OK" {
		t.Fatalf("ACL SETUSER: %+v %v", r, err)
	}
	user := valkey.Config{Addr: v.addr, Password: userPassword, Options: valkey.Options{Username: "ah0114", TLS: v.tls()}}
	if r, err := newClient(t, user).Do(ctx, "PING"); err != nil || r.Str != "PONG" {
		t.Fatalf("ACL user: %+v %v", r, err)
	}
	user.Username = "nobody"
	if _, err := newClient(t, user).Do(ctx, "PING"); !errors.Is(err, valkey.ErrAuth) {
		t.Fatalf("wrong ACL user: %v", err)
	}
}

// consumeKeepTTL is the KEEPTTL form of internal/modules/governance/hitl/token.go's consumeScript (copied: a shared
// package's tests may not import a module).
const consumeKeepTTL = `local v = redis.call('GET', KEYS[1])
if not v then return 0 end
if v == '0:' .. ARGV[1] then redis.call('SET', KEYS[1], '1:' .. ARGV[1], 'KEEPTTL') return 1 end
if v == '1:' .. ARGV[1] then return 2 end
return 0`

// TestCallerCommandSetOverTLS (F3, F16): every command form the seven stores send works over TLS.
func TestCallerCommandSetOverTLS(t *testing.T) {
	v := startTLSValkey(t)
	c := newClient(t, v.config(valkey.Options{}))
	ctx := context.Background()
	p := "it-" + randomHex(t, 4) + ":"
	do := func(args ...string) valkey.Value {
		t.Helper()
		r, err := c.Do(ctx, args...)
		if err != nil {
			t.Fatalf("%s: %v", args[0], err)
		}
		return r
	}
	expect := func(what string, ok bool, r valkey.Value) {
		t.Helper()
		if !ok {
			t.Fatalf("%s: %+v", what, r)
		}
	}
	r := do("SET", p+"k", "v", "EX", "60")
	expect("SET EX", r.Kind == valkey.KindSimple && r.Str == "OK", r)
	r = do("SET", p+"nx", "v", "PX", "60000", "NX")
	expect("SET PX NX", r.Str == "OK", r)
	r = do("SET", p+"nx", "v", "PX", "60000", "NX")
	expect("SET PX NX again", r.Kind == valkey.KindBulk && r.Null, r)
	r = do("SET", p+"plain", "v")
	expect("SET", r.Str == "OK", r)
	r = do("GET", p+"k")
	expect("GET", r.Kind == valkey.KindBulk && !r.Null && r.Str == "v", r)
	r = do("GET", p+"missing")
	expect("GET missing", r.Kind == valkey.KindBulk && r.Null, r)
	r = do("DEL", p+"plain")
	expect("DEL", r.Kind == valkey.KindInt && r.Str == "1", r)
	r = do("INCR", p+"c")
	expect("INCR", r.Kind == valkey.KindInt && r.Str == "1", r)
	r = do("INCRBY", p+"c", "5")
	expect("INCRBY", r.Str == "6", r)
	r = do("DECRBY", p+"c", "2")
	expect("DECRBY", r.Str == "4", r)
	r = do("EXPIRE", p+"c", "60", "NX")
	expect("EXPIRE NX", r.Str == "1", r)
	r = do("EXPIRE", p+"c", "120")
	expect("EXPIRE", r.Str == "1", r)
	r = do("TTL", p+"c")
	if n, ok := r.Int(); !ok || n < 1 || n > 120 {
		t.Fatalf("TTL %+v", r)
	}
	var keys []string
	cursor := "0"
	for range 100 {
		r = do("SCAN", cursor, "MATCH", p+"*", "COUNT", "100")
		if r.Kind != valkey.KindArray || len(r.Items) != 2 || r.Items[1].Kind != valkey.KindArray {
			t.Fatalf("SCAN %+v", r)
		}
		for _, k := range r.Items[1].Items {
			keys = append(keys, k.Str)
		}
		if cursor = r.Items[0].Str; cursor == "0" {
			break
		}
	}
	if len(keys) != 3 { // k, nx, c
		t.Fatalf("SCAN keys %q", keys)
	}
	r = do("EVAL", "return 7", "0")
	expect("EVAL integer", r.Kind == valkey.KindInt && r.Str == "7", r)
	r = do("EVAL", "return redis.status_reply('OK')", "0")
	expect("EVAL status", r.Kind == valkey.KindSimple && r.Str == "OK", r)
	r = do("EVAL", "return {'a','b'}", "0")
	expect("EVAL array", r.Kind == valkey.KindArray && len(r.Items) == 2 && r.Items[1].Kind == valkey.KindBulk && r.Items[1].Str == "b", r)
	_, err := c.Do(ctx, "EVAL", "return redis.error_reply('TAINT_LOST run taint key missing')", "0")
	var reply *valkey.ReplyError
	if !errors.As(err, &reply) || reply.Msg != "TAINT_LOST run taint key missing" || err.Error() != "valkey: error reply TAINT_LOST" {
		t.Fatalf("EVAL error_reply: %v", err)
	}
	do("SET", p+"tok", "0:d", "PX", "60000")
	r = do("EVAL", consumeKeepTTL, "1", p+"tok", "d")
	expect("consume", r.Str == "1", r)
	if pttl, _ := do("PTTL", p+"tok").Int(); pttl <= 0 || pttl > 60000 {
		t.Fatalf("KEEPTTL lost the expiry: PTTL %d", pttl)
	}
	r = do("GET", p+"tok")
	expect("consumed token", r.Str == "1:d", r)
	r = do("EVAL", consumeKeepTTL, "1", p+"tok", "d")
	expect("reuse", r.Str == "2", r)
}

// TestSharedStoresOverTLS (F15, F16): run taint, kill snapshots, sessions, SCIM revocation and the limiter work on
// one shared TLS client through their WithClient constructors.
func TestSharedStoresOverTLS(t *testing.T) {
	v := startTLSValkey(t)
	ctx := context.Background()
	client, err := valkey.Shared(v.config(valkey.Options{}))
	if err != nil {
		t.Fatal(err)
	}
	pttl := func(key string) int64 {
		t.Helper()
		r, err := client.Do(ctx, "PTTL", key)
		n, ok := r.Int()
		if err != nil || !ok {
			t.Fatalf("PTTL %s: %+v %v", key, r, err)
		}
		return n
	}
	const tenantA, tenantB = "01999999-0000-7000-8000-0000000000a1", "01999999-0000-7000-8000-0000000000b2"
	const runID = "01999999-0000-7000-8000-0000000000e1"

	runs, err := taint.NewValkeyRunStoreWithClient(client)
	if err != nil {
		t.Fatal(err)
	}
	run := taint.Run{ID: runID, LeaseUntil: time.Now().Add(10 * time.Minute)}
	if err := runs.Start(ctx, tenantA, run); err != nil {
		t.Fatal(err)
	}
	add, err := taint.NewTaint([]string{"secret"}, []string{"pii"})
	if err != nil {
		t.Fatal(err)
	}
	if got, err := runs.Merge(ctx, tenantA, run, add); err != nil || got.Level() != taint.Secret {
		t.Fatalf("Merge: %+v %v", got, err)
	}
	before := pttl(taint.RunKey(runID))
	if got, err := runs.Get(ctx, tenantA, runID); err != nil || got.Level() != taint.Secret {
		t.Fatalf("Get: %+v %v", got, err)
	}
	if after := pttl(taint.RunKey(runID)); after > before || before-after > 2000 {
		t.Fatalf("Get changed the PTTL: %d then %d", before, after)
	}
	if err := runs.Renew(ctx, tenantA, taint.Run{ID: runID, LeaseUntil: time.Now().Add(time.Second)}); err != nil {
		t.Fatal(err)
	}
	if after := pttl(taint.RunKey(runID)); after < before-2000 {
		t.Fatalf("Renew shortened the PTTL: %d then %d", before, after)
	}
	if _, err := runs.Get(ctx, tenantB, runID); !errors.Is(err, taint.ErrRunTenantMismatch) {
		t.Fatalf("foreign tenant: %v", err)
	}
	if _, err := client.Do(ctx, "DEL", taint.RunKey(runID)); err != nil {
		t.Fatal(err)
	}
	if _, err := runs.Get(ctx, tenantA, runID); !errors.Is(err, taint.ErrRunTaintLost) {
		t.Fatalf("deleted key: %v", err)
	}

	snapshots, err := kill.NewValkeyStoreWithClient(client)
	if err != nil {
		t.Fatal(err)
	}
	raw := bytes.Repeat([]byte("k"), 4<<20)
	if err := snapshots.Store(ctx, tenantA, raw); err != nil {
		t.Fatal(err)
	}
	if got, err := snapshots.Fetch(ctx, tenantA); err != nil || !bytes.Equal(got, raw) {
		t.Fatalf("4 MiB snapshot: %d bytes, %v", len(got), err)
	}

	ns := "it-" + randomHex(t, 4) + ":"
	sessions, err := identity.NewValkeyStoreWithClient(client, ns)
	if err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{"s1", "s2", "s3"} {
		if err := sessions.PutSession(ctx, identity.Session{ID: id, TenantID: tenantA, PrincipalID: "p1", CSRF: "c"}, time.Minute); err != nil {
			t.Fatal(err)
		}
	}
	if got, err := sessions.GetSession(ctx, "s1"); err != nil || got.PrincipalID != "p1" {
		t.Fatalf("GetSession: %+v %v", got, err)
	}
	if err := sessions.DeleteSession(ctx, "s1"); err != nil {
		t.Fatal(err)
	}
	if _, err := sessions.GetSession(ctx, "s1"); err == nil {
		t.Fatal("deleted session still read")
	}
	revoker, err := scim.NewValkeyRevokerWithClient(client, ns)
	if err != nil {
		t.Fatal(err)
	}
	live, err := revoker.Find(ctx, tenantA, func(s scim.LiveSession) bool { return s.PrincipalID == "p1" })
	if err != nil || len(live) != 2 {
		t.Fatalf("Find = %+v %v, want 2 sessions", live, err)
	}
	if n, err := revoker.End(ctx, tenantA, live); err != nil || n != 2 {
		t.Fatalf("End = %d %v, want 2", n, err)
	}
	for _, id := range []string{"s2", "s3"} {
		if _, err := sessions.GetSession(ctx, id); err == nil {
			t.Fatalf("revoked session %s still read", id)
		}
	}

	counter, err := ratelimit.NewValkeyCounterWithClient(client)
	if err != nil {
		t.Fatal(err)
	}
	key := ns + "rl/" + tenantA
	for want := int64(1); want <= 2; want++ {
		count, ttl, err := counter.IncrWindow(ctx, key, time.Minute)
		if err != nil || count != want || ttl <= 0 || ttl > time.Minute {
			t.Fatalf("IncrWindow %d: %d %v %v", want, count, ttl, err)
		}
	}
}
