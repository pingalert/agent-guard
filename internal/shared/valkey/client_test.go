package valkey

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"log/slog"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

// The client tests never call t.Parallel: TestRegisterMetrics reads the process-wide counters before and after.

// waitFor polls cond every 5 ms and fails after 2 s (counts and closes are polled, never read after a
// fixed sleep).
func waitFor(t *testing.T, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out after 2s waiting for %s", what)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

func randomHex(t *testing.T, n int) string {
	t.Helper()
	buf := make([]byte, n)
	if _, err := rand.Read(buf); err != nil {
		t.Fatal(err)
	}
	return hex.EncodeToString(buf)
}

// sentinel is a password built at run time, so no literal secret sits in the tests.
func sentinel(t *testing.T) string { return "sentinel-" + randomHex(t, 8) }

// --- runtime certificates (ECDSA P-256, never committed) ---------------------------------------------------------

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
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(time.Now().UnixNano()), Subject: pkix.Name{CommonName: name},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
	}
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

// serverTLS returns a server config whose certificate (SANs valkey.test and 127.0.0.1) the CA signed.
func (ca *testCA) serverTLS(t *testing.T) *tls.Config {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(time.Now().UnixNano()), Subject: pkix.Name{CommonName: "valkey.test"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		DNSNames: []string{"valkey.test"}, IPAddresses: []net.IP{net.ParseIP("127.0.0.1")},
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, ca.cert, &key.PublicKey, ca.key)
	if err != nil {
		t.Fatal(err)
	}
	return &tls.Config{MinVersion: tls.VersionTLS12, Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}}}
}

// writePEM writes the CA certificates (public material only) to a file in t.TempDir().
func writePEM(t *testing.T, name string, pems ...[]byte) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(path, bytes.Join(pems, nil), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

// --- the fake RESP server -----------------------------------------------------------------------------------------

// fake is a scripted RESP server. It records each connection's commands and answers each through handle; handle
// returns false to close the connection.
type fake struct {
	ln     net.Listener
	tls    *tls.Config
	handle func(fc *fakeConn, args []string) bool
	mu     sync.Mutex
	conns  []*fakeConn
	holdMu sync.Mutex
	held   int
	cond   *sync.Cond
}

type fakeConn struct {
	f    *fake
	nc   net.Conn
	hold *holdConn // TLS only: holds the TLS side's writes while set
	done chan struct{}
	mu   sync.Mutex
	cmds [][]string
	rest string
	auth bool
}

// holdConn buffers writes while hold is set, so several TLS records leave in one TCP write.
type holdConn struct {
	net.Conn
	mu   sync.Mutex
	hold bool
	buf  []byte
}

func (h *holdConn) Write(p []byte) (int, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.hold {
		h.buf = append(h.buf, p...)
		return len(p), nil
	}
	return h.Conn.Write(p)
}

func (h *holdConn) start() { h.mu.Lock(); h.hold = true; h.mu.Unlock() }

func (h *holdConn) release() bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.hold = false
	_, err := h.Conn.Write(h.buf)
	h.buf = nil
	return err == nil
}

func newFake(t *testing.T, handle func(*fakeConn, []string) bool) *fake {
	return startFake(t, nil, handle)
}

func startFake(t *testing.T, cfg *tls.Config, handle func(*fakeConn, []string) bool) *fake {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	f := &fake{ln: ln, tls: cfg, handle: handle}
	f.cond = sync.NewCond(&f.holdMu)
	t.Cleanup(func() {
		_ = ln.Close()
		f.closeAll()
	})
	go f.accept()
	return f
}

func (f *fake) addr() string { return f.ln.Addr().String() }

func (f *fake) accept() {
	for {
		raw, err := f.ln.Accept()
		if err != nil {
			return
		}
		fc := &fakeConn{f: f, nc: raw, done: make(chan struct{})}
		if f.tls != nil {
			fc.hold = &holdConn{Conn: raw}
			fc.nc = tls.Server(fc.hold, f.tls)
		}
		f.mu.Lock()
		f.conns = append(f.conns, fc)
		f.mu.Unlock()
		go f.serve(fc)
	}
}

func (f *fake) serve(fc *fakeConn) {
	defer close(fc.done)
	defer func() { _ = fc.nc.Close() }()
	r := bufio.NewReader(fc.nc)
	for {
		args, err := readCommand(r)
		if err != nil {
			return
		}
		fc.mu.Lock()
		fc.cmds = append(fc.cmds, args)
		fc.mu.Unlock()
		if !f.handle(fc, args) {
			return
		}
	}
}

func (f *fake) accepts() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.conns)
}

func (f *fake) conn(i int) *fakeConn {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.conns[i]
}

// commandCount counts the commands every connection received.
func (f *fake) commandCount() int {
	f.mu.Lock()
	conns := append([]*fakeConn(nil), f.conns...)
	f.mu.Unlock()
	n := 0
	for _, fc := range conns {
		n += len(fc.commands())
	}
	return n
}

// connWith returns the first connection that received a command named name.
func (f *fake) connWith(name string) *fakeConn {
	f.mu.Lock()
	conns := append([]*fakeConn(nil), f.conns...)
	f.mu.Unlock()
	for _, fc := range conns {
		for _, c := range fc.commands() {
			if c[0] == name {
				return fc
			}
		}
	}
	return nil
}

// closeAll closes every server-side connection (over TLS, with a close_notify).
func (f *fake) closeAll() {
	f.mu.Lock()
	conns := append([]*fakeConn(nil), f.conns...)
	f.mu.Unlock()
	for _, fc := range conns {
		_ = fc.nc.Close()
	}
}

func (fc *fakeConn) write(s string) bool {
	_, err := io.WriteString(fc.nc, s)
	return err == nil
}

func (fc *fakeConn) commands() [][]string {
	fc.mu.Lock()
	defer fc.mu.Unlock()
	return append([][]string(nil), fc.cmds...)
}

func (fc *fakeConn) closed() bool {
	select {
	case <-fc.done:
		return true
	default:
		return false
	}
}

// waitEOF blocks until the client closes the connection; the handler then ends it.
func (fc *fakeConn) waitEOF() bool {
	_, _ = io.Copy(io.Discard, fc.nc)
	return false
}

// standard answers like Valkey: AUTH against password (any command before it is -NOAUTH when one is set), PING,
// HOLD n (answered once n HOLDs have arrived), BLOCK (never answered: held until the client closes), and anything
// else echoed as a simple string. Bytes owed by an earlier reply (rest) go first.
func (fc *fakeConn) standard(args []string, password string) bool {
	fc.mu.Lock()
	rest := fc.rest
	fc.rest = ""
	authed := fc.auth
	fc.mu.Unlock()
	reply := ""
	switch strings.ToUpper(args[0]) {
	case "AUTH":
		if args[len(args)-1] == password && (len(args) == 2 || len(args) == 3) {
			fc.mu.Lock()
			fc.auth = true
			fc.mu.Unlock()
			reply = "+OK\r\n"
		} else {
			reply = "-WRONGPASS invalid username-password pair or user is disabled.\r\n"
		}
	case "BLOCK":
		return fc.waitEOF()
	case "HOLD":
		n, _ := strconv.Atoi(args[1])
		f := fc.f
		f.holdMu.Lock()
		f.held++
		f.cond.Broadcast()
		for f.held < n {
			f.cond.Wait()
		}
		f.holdMu.Unlock()
		reply = "+OK\r\n"
	default:
		switch {
		case password != "" && !authed:
			reply = "-NOAUTH Authentication required.\r\n"
		case strings.ToUpper(args[0]) == "PING":
			reply = "+PONG\r\n"
		default:
			reply = "+" + strings.Join(args, " ") + "\r\n"
		}
	}
	return fc.write(rest + reply)
}

func respond(password string) func(*fakeConn, []string) bool {
	return func(fc *fakeConn, args []string) bool { return fc.standard(args, password) }
}

func readCommand(r *bufio.Reader) ([]string, error) {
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

// --- client helpers -----------------------------------------------------------------------------------------------

func newClient(t *testing.T, cfg Config) *Client {
	t.Helper()
	c, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = c.Close() })
	return c
}

func idleCount(c *Client) int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return len(c.idle)
}

// openIdle leaves n idle connections in c's pool: n concurrent HOLD commands, answered once all n reached the fake
// (once per fake).
func openIdle(t *testing.T, c *Client, f *fake, n int) {
	t.Helper()
	var wg sync.WaitGroup
	errs := make(chan error, n)
	for range n {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if _, err := c.Do(context.Background(), "HOLD", strconv.Itoa(n)); err != nil {
				errs <- err
			}
		}()
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Fatal(err)
	}
	if f.accepts() != n || idleCount(c) != n {
		t.Fatalf("accepts %d, idle %d, want %d each", f.accepts(), idleCount(c), n)
	}
}

// closedPort returns an address nothing listens on.
func closedPort(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	_ = ln.Close()
	return addr
}

// silentListener accepts connections and never writes; it closes them at cleanup.
func silentListener(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	var mu sync.Mutex
	var held []net.Conn
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			mu.Lock()
			held = append(held, c)
			mu.Unlock()
		}
	}()
	t.Cleanup(func() {
		_ = ln.Close()
		mu.Lock()
		defer mu.Unlock()
		for _, c := range held {
			_ = c.Close()
		}
	})
	return ln.Addr().String()
}

// --- F3 ------------------------------------------------------------------------------------------------------------

// TestTLSVerifiesServer (F3): the server's chain is verified against the CA file (a rollover bundle's second CA
// included) and its name against the address's IP or the server name; an unknown CA, another name and the system
// roots fail with ErrTLS before any command reaches the server.
func TestTLSVerifiesServer(t *testing.T) {
	ca, other := newCA(t, "valkey test CA"), newCA(t, "unrelated CA")
	f := startFake(t, ca.serverTLS(t), respond(""))
	caFile := writePEM(t, "ca.pem", ca.pem)
	bundle := writePEM(t, "bundle.pem", other.pem, ca.pem)
	otherFile := writePEM(t, "other.pem", other.pem)
	for _, c := range []struct {
		name string
		tls  TLSConfig
		ok   bool
	}{
		{"CA file and IP SAN", TLSConfig{Enabled: true, CAFile: caFile}, true},
		{"CA file and server name", TLSConfig{Enabled: true, CAFile: caFile, ServerName: "valkey.test"}, true},
		{"rollover bundle, signing CA second", TLSConfig{Enabled: true, CAFile: bundle}, true},
		{"system roots", TLSConfig{Enabled: true}, false},
		{"unknown CA", TLSConfig{Enabled: true, CAFile: otherFile}, false},
		{"other server name", TLSConfig{Enabled: true, CAFile: caFile, ServerName: "other.test"}, false},
	} {
		before := f.commandCount()
		cl := newClient(t, Config{Addr: f.addr(), Options: Options{TLS: c.tls}, CommandTimeout: 5 * time.Second})
		v, err := cl.Do(context.Background(), "PING")
		if c.ok {
			if err != nil || v.Str != "PONG" {
				t.Fatalf("%s: %+v %v", c.name, v, err)
			}
			continue
		}
		if !errors.Is(err, ErrTLS) || !errors.Is(err, ErrNotSent) {
			t.Fatalf("%s: %+v %v, want ErrTLS", c.name, v, err)
		}
		if n := f.commandCount(); n != before {
			t.Fatalf("%s: %d commands reached the server", c.name, n-before)
		}
	}
}

// --- F4 ------------------------------------------------------------------------------------------------------------

// TestAuthOnEveryNewConnection (F4): AUTH is the first command of every new connection (with the ACL user when one
// is set, none without a password); a refused AUTH is ErrAuth and ErrNotSent, closes the connection, sends nothing
// more, and its error holds neither the password nor the server's text.
func TestAuthOnEveryNewConnection(t *testing.T) {
	ctx := context.Background()
	f := newFake(t, respond("pw"))
	c := newClient(t, Config{Addr: f.addr(), Password: "pw"})
	for range 2 {
		if v, err := c.Do(ctx, "PING"); err != nil || v.Str != "PONG" {
			t.Fatalf("PING: %+v %v", v, err)
		}
		_ = c.Close() // the next command dials a new connection
	}
	waitFor(t, "two connections", func() bool { return f.accepts() == 2 })
	for i := range 2 {
		cmds := f.conn(i).commands()
		if len(cmds) != 2 || strings.Join(cmds[0], " ") != "AUTH pw" || cmds[1][0] != "PING" {
			t.Fatalf("connection %d: %q", i, cmds)
		}
	}

	fu := newFake(t, func(fc *fakeConn, args []string) bool {
		if args[0] == "AUTH" && (len(args) != 3 || args[1] != "user") {
			return fc.write("-WRONGPASS invalid username-password pair or user is disabled.\r\n")
		}
		return fc.standard(args, "pw")
	})
	cu := newClient(t, Config{Addr: fu.addr(), Password: "pw", Options: Options{Username: "user"}})
	if v, err := cu.Do(ctx, "PING"); err != nil || v.Str != "PONG" {
		t.Fatalf("ACL user: %+v %v", v, err)
	}
	if cmds := fu.conn(0).commands(); strings.Join(cmds[0], " ") != "AUTH user pw" {
		t.Fatalf("ACL user commands %q", cmds)
	}

	fn := newFake(t, respond(""))
	if v, err := newClient(t, Config{Addr: fn.addr()}).Do(ctx, "PING"); err != nil || v.Str != "PONG" {
		t.Fatalf("no password: %+v %v", v, err)
	}
	if cmds := fn.conn(0).commands(); len(cmds) != 1 || cmds[0][0] != "PING" {
		t.Fatalf("no password sent %q", cmds)
	}

	secret := sentinel(t)
	fw := newFake(t, respond("right"))
	_, err := newClient(t, Config{Addr: fw.addr(), Password: secret}).Do(ctx, "PING")
	if !errors.Is(err, ErrAuth) || !errors.Is(err, ErrNotSent) {
		t.Fatalf("refused AUTH: %v", err)
	}
	for _, leak := range []string{secret, "WRONGPASS", "invalid"} {
		if strings.Contains(err.Error(), leak) {
			t.Fatalf("refused AUTH error %q holds %q", err, leak)
		}
	}
	waitFor(t, "the refused connection to close", func() bool { return fw.accepts() == 1 && fw.conn(0).closed() })
	if cmds := fw.conn(0).commands(); len(cmds) != 1 || cmds[0][0] != "AUTH" {
		t.Fatalf("after a refused AUTH: %d commands", len(cmds))
	}
}

// --- F6, F7 --------------------------------------------------------------------------------------------------------

// TestPoolBoundsConnections (F6): PoolSize 2 and 20 concurrent commands on a slow server open at most 2
// connections; 10 sequential commands then open none.
func TestPoolBoundsConnections(t *testing.T) {
	f := newFake(t, func(fc *fakeConn, args []string) bool {
		time.Sleep(20 * time.Millisecond)
		return fc.standard(args, "")
	})
	c := newClient(t, Config{Addr: f.addr(), Options: Options{PoolSize: 2}, CommandTimeout: 5 * time.Second})
	var wg sync.WaitGroup
	errs := make(chan error, 20)
	for range 20 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if v, err := c.Do(context.Background(), "PING"); err != nil || v.Str != "PONG" {
				errs <- errors.Join(err, errors.New("reply "+v.Str))
			}
		}()
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Fatal(err)
	}
	if n := f.accepts(); n < 1 || n > 2 {
		t.Fatalf("20 concurrent commands opened %d connections, want at most 2", n)
	}
	opened := f.accepts()
	for range 10 {
		if _, err := c.Do(context.Background(), "PING"); err != nil {
			t.Fatal(err)
		}
	}
	if n := f.accepts(); n != opened {
		t.Fatalf("10 sequential commands opened %d more connections", n-opened)
	}
}

// TestPoolWaitIsBounded (F7): with the one connection busy, a waiting command fails ErrPoolTimeout and ErrNotSent by
// its context deadline, and without one by CommandTimeout.
func TestPoolWaitIsBounded(t *testing.T) {
	f := newFake(t, respond(""))
	c := newClient(t, Config{Addr: f.addr(), Options: Options{PoolSize: 1}, CommandTimeout: 5 * time.Second})
	blockCtx, unblock := context.WithCancel(context.Background())
	blocked := make(chan error, 1)
	go func() {
		_, err := c.Do(blockCtx, "BLOCK")
		blocked <- err
	}()
	waitFor(t, "the blocked command", func() bool { return f.connWith("BLOCK") != nil })
	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	start := time.Now()
	_, err := c.Do(ctx, "PING")
	cancel()
	if !errors.Is(err, ErrPoolTimeout) || !errors.Is(err, ErrNotSent) || time.Since(start) > time.Second {
		t.Fatalf("pool wait with a context deadline: %v after %v", err, time.Since(start))
	}
	unblock()
	if err := <-blocked; err == nil {
		t.Fatal("the cancelled BLOCK succeeded")
	}

	// Without a context deadline: the slot is held past the waiter's deadline (a command on one client cannot outlast
	// another's CommandTimeout, so the test holds the slot itself).
	cw := newClient(t, Config{Addr: f.addr(), Options: Options{PoolSize: 1}, CommandTimeout: time.Second})
	cw.slots <- struct{}{}
	result := make(chan error, 1)
	start = time.Now()
	go func() {
		_, err := cw.Do(context.Background(), "PING")
		result <- err
	}()
	select {
	case err := <-result:
		<-cw.slots
		if !errors.Is(err, ErrPoolTimeout) || !errors.Is(err, ErrNotSent) {
			t.Fatalf("pool wait without a context deadline: %v", err)
		}
		if d := time.Since(start); d < 900*time.Millisecond || d > 3*time.Second {
			t.Fatalf("pool wait ended after %v, want CommandTimeout (1s)", d)
		}
	case <-time.After(3 * time.Second):
		<-cw.slots
		err := <-result
		t.Fatalf("the waiting command waited past CommandTimeout and then ran: %v", err)
	}
}

// --- F8, F9, F10, F11, F12 -----------------------------------------------------------------------------------------

// TestDiscardsBrokenConnections (F8): after a timeout whose reply arrives late, a malformed reply and a short read,
// the next command gets its own reply on a new connection; an ordinary error reply keeps the connection.
func TestDiscardsBrokenConnections(t *testing.T) {
	f := newFake(t, func(fc *fakeConn, args []string) bool {
		switch args[0] {
		case "SLOW":
			time.Sleep(1500 * time.Millisecond)
			return fc.write("+SLOW\r\n")
		case "MAL": // a malformed element; the array's second element is owed to the next command on this connection
			fc.mu.Lock()
			fc.rest = "+REST\r\n"
			fc.mu.Unlock()
			return fc.write("*2\r\n?x\r\n")
		case "SHORT":
			fc.write("$10\r\nabc")
			return false
		case "ERR":
			return fc.write("-ERR boom\r\n")
		}
		return fc.standard(args, "")
	})
	c := newClient(t, Config{Addr: f.addr(), CommandTimeout: time.Second})
	ctx := context.Background()
	ping := func(step string, accepts int) {
		t.Helper()
		if v, err := c.Do(ctx, "PING"); err != nil || v.Str != "PONG" {
			t.Fatalf("%s: next command got %+v %v", step, v, err)
		}
		waitFor(t, step+": accepts "+strconv.Itoa(accepts), func() bool { return f.accepts() == accepts })
	}
	if _, err := c.Do(ctx, "SLOW"); !errors.Is(err, ErrUnavailable) || errors.Is(err, ErrNotSent) {
		t.Fatalf("late reply: %v", err)
	}
	ping("after a timeout", 2)
	if _, err := c.Do(ctx, "MAL"); !errors.Is(err, ErrProtocol) {
		t.Fatalf("malformed reply: %v", err)
	}
	ping("after a malformed reply", 3)
	if _, err := c.Do(ctx, "SHORT"); !errors.Is(err, ErrUnavailable) || errors.Is(err, ErrProtocol) {
		t.Fatalf("short read: %v", err)
	}
	ping("after a short read", 4)
	var reply *ReplyError
	if _, err := c.Do(ctx, "ERR"); !errors.As(err, &reply) || reply.Msg != "ERR boom" {
		t.Fatalf("error reply: %v", err)
	}
	ping("after an error reply", 4)
}

// TestDropsIdleAfterFailure (F9): a connection that breaks mid-command takes the idle ones with it.
func TestDropsIdleAfterFailure(t *testing.T) {
	f := newFake(t, func(fc *fakeConn, args []string) bool {
		if args[0] == "DIE" {
			return false
		}
		return fc.standard(args, "")
	})
	c := newClient(t, Config{Addr: f.addr(), Options: Options{PoolSize: 4}, CommandTimeout: 5 * time.Second})
	openIdle(t, c, f, 3)
	var reply *ReplyError
	if _, err := c.Do(context.Background(), "DIE"); !errors.Is(err, ErrUnavailable) || errors.As(err, &reply) {
		t.Fatalf("broken connection: %v", err)
	}
	if n := idleCount(c); n != 0 {
		t.Fatalf("%d idle connections kept after a failure", n)
	}
	if v, err := c.Do(context.Background(), "PING"); err != nil || v.Str != "PONG" {
		t.Fatalf("next command: %+v %v", v, err)
	}
	if n := f.accepts(); n != 4 {
		t.Fatalf("the next command reused an idle connection (accepts %d, want 4)", n)
	}
}

// TestIdleConnectionsExpire (F10): a connection idle past IdleTimeout is not reused.
func TestIdleConnectionsExpire(t *testing.T) {
	f := newFake(t, respond(""))
	c := newClient(t, Config{Addr: f.addr(), IdleTimeout: 200 * time.Millisecond})
	if _, err := c.Do(context.Background(), "PING"); err != nil {
		t.Fatal(err)
	}
	time.Sleep(time.Second) // the condition under test: idle for 1 s
	if _, err := c.Do(context.Background(), "PING"); err != nil {
		t.Fatal(err)
	}
	waitFor(t, "a new connection after the idle timeout", func() bool { return f.accepts() == 2 })
}

// TestCancelAbortsCommand (F11): a cancel aborts a blocked command within 1 s and discards its connection; a cancel
// and a command deadline each leave the two other idle connections in the pool.
func TestCancelAbortsCommand(t *testing.T) {
	for _, name := range []string{"cancel", "deadline"} {
		f := newFake(t, respond(""))
		c := newClient(t, Config{Addr: f.addr(), Options: Options{PoolSize: 4}, CommandTimeout: 5 * time.Second})
		openIdle(t, c, f, 3)
		ctx, cancel := context.WithCancel(context.Background())
		if name == "cancel" {
			time.AfterFunc(30*time.Millisecond, cancel)
		} else {
			ctx, cancel = context.WithTimeout(context.Background(), 100*time.Millisecond)
		}
		start := time.Now()
		_, err := c.Do(ctx, "BLOCK")
		cancel()
		if err == nil || time.Since(start) > time.Second {
			t.Fatalf("%s: %v after %v", name, err, time.Since(start))
		}
		waitFor(t, name+": the blocked connection closed", func() bool {
			fc := f.connWith("BLOCK")
			return fc != nil && fc.closed()
		})
		if n := idleCount(c); n != 2 {
			t.Fatalf("%s: %d idle connections left, want 2", name, n)
		}
		var wg sync.WaitGroup
		for range 2 {
			wg.Add(1)
			go func() {
				defer wg.Done()
				if _, err := c.Do(context.Background(), "HOLD", "5"); err != nil {
					t.Error(err)
				}
			}()
		}
		wg.Wait()
		if n := f.accepts(); n != 3 {
			t.Fatalf("%s: the next two commands opened %d connections", name, n-3)
		}
	}
}

// TestNotSentOnlyBeforeWrite (F12): ErrNotSent only when no byte of the command left: a dial, an AUTH refusal, or a
// write on a connection the client had closed; a command written before its connection closed is sent.
func TestNotSentOnlyBeforeWrite(t *testing.T) {
	f := newFake(t, func(fc *fakeConn, args []string) bool {
		if args[0] == "GONE" {
			return false
		}
		return fc.standard(args, "pw")
	})
	nc, err := net.Dial("tcp", f.addr())
	if err != nil {
		t.Fatal(err)
	}
	_ = nc.Close()
	if _, err := exchange(&conn{nc: nc, r: bufio.NewReader(nc)}, []string{"PING"}); !errors.Is(err, ErrNotSent) || !errors.Is(err, ErrUnavailable) {
		t.Fatalf("write on a closed connection: %v", err)
	}
	c := newClient(t, Config{Addr: f.addr(), Password: "pw"})
	_, err = c.Do(context.Background(), "GONE")
	if !errors.Is(err, ErrUnavailable) || errors.Is(err, ErrNotSent) {
		t.Fatalf("written command: %v", err)
	}
	if _, err := newClient(t, Config{Addr: closedPort(t)}).Do(context.Background(), "PING"); !errors.Is(err, ErrNotSent) {
		t.Fatalf("refused dial: %v", err)
	}
	if _, err := newClient(t, Config{Addr: f.addr(), Password: "other"}).Do(context.Background(), "PING"); !errors.Is(err, ErrNotSent) {
		t.Fatalf("refused AUTH: %v", err)
	}
	if _, err := c.Do(context.Background()); !errors.Is(err, ErrNotSent) {
		t.Fatalf("empty command: %v", err)
	}
}

// --- F21 -----------------------------------------------------------------------------------------------------------

// TestConnectionsAgeOut (F21): a command still running at MaxConnAge discards its connection on return, and a
// connection idle past its age is not reused.
func TestConnectionsAgeOut(t *testing.T) {
	f := newFake(t, func(fc *fakeConn, args []string) bool {
		if args[0] == "SLOW" {
			time.Sleep(150 * time.Millisecond)
		}
		return fc.standard(args, "")
	})
	c := newClient(t, Config{Addr: f.addr(), MaxConnAge: 50 * time.Millisecond, CommandTimeout: 5 * time.Second})
	if _, err := c.Do(context.Background(), "SLOW"); err != nil {
		t.Fatal(err)
	}
	waitFor(t, "the aged connection to close", func() bool { return f.conn(0).closed() })
	if cmds := f.conn(0).commands(); len(cmds) != 1 {
		t.Fatalf("aged connection carried %q", cmds)
	}

	fi := newFake(t, respond(""))
	ci := newClient(t, Config{Addr: fi.addr(), MaxConnAge: 50 * time.Millisecond, CommandTimeout: 5 * time.Second})
	pooled := false
	for range 5 { // the first command must finish within the age, so its connection is pooled
		if _, err := ci.Do(context.Background(), "PING"); err != nil {
			t.Fatal(err)
		}
		if idleCount(ci) == 1 {
			pooled = true
			break
		}
	}
	if !pooled {
		t.Fatal("no command finished within MaxConnAge")
	}
	opened := fi.accepts()
	time.Sleep(100 * time.Millisecond) // the condition under test: idle past the age, within IdleTimeout
	if _, err := ci.Do(context.Background(), "PING"); err != nil {
		t.Fatal(err)
	}
	if n := fi.accepts(); n != opened+1 {
		t.Fatalf("a connection idle past MaxConnAge was reused (accepts %d, want %d)", n, opened+1)
	}
}

// TestFailoverRepliesDropConnection (F21): READONLY, LOADING, MASTERDOWN and NOAUTH replies come back as a
// *ReplyError, discard their connection and drop the idle ones; an AUTH answered LOADING is unavailable, not ErrAuth.
func TestFailoverRepliesDropConnection(t *testing.T) {
	for _, code := range []string{"READONLY", "LOADING", "MASTERDOWN", "NOAUTH"} {
		f := newFake(t, func(fc *fakeConn, args []string) bool {
			if args[0] == "WRITE" {
				return fc.write("-" + code + " the server cannot serve this now\r\n")
			}
			return fc.standard(args, "")
		})
		c := newClient(t, Config{Addr: f.addr(), Options: Options{PoolSize: 4}, CommandTimeout: 5 * time.Second})
		openIdle(t, c, f, 3)
		var reply *ReplyError
		_, err := c.Do(context.Background(), "WRITE", "k")
		if !errors.As(err, &reply) || err.Error() != "valkey: error reply "+code || !strings.HasPrefix(reply.Msg, code+" ") {
			t.Fatalf("%s: %v", code, err)
		}
		if n := idleCount(c); n != 0 {
			t.Fatalf("%s: %d idle connections kept", code, n)
		}
		if _, err := c.Do(context.Background(), "PING"); err != nil {
			t.Fatal(err)
		}
		if n := f.accepts(); n != 4 {
			t.Fatalf("%s: the next command did not dial afresh (accepts %d)", code, n)
		}
		waitFor(t, code+": the connection closed", func() bool { return f.connWith("WRITE").closed() })
	}
	fl := newFake(t, func(fc *fakeConn, args []string) bool {
		return fc.write("-LOADING Valkey is loading the dataset in memory\r\n")
	})
	_, err := newClient(t, Config{Addr: fl.addr(), Password: "pw"}).Do(context.Background(), "PING")
	if !errors.Is(err, ErrUnavailable) || !errors.Is(err, ErrNotSent) || errors.Is(err, ErrAuth) {
		t.Fatalf("AUTH answered LOADING: %v", err)
	}
}

// --- F22, F28 ------------------------------------------------------------------------------------------------------

// TestPutDiscardsLeftoverBytes (F22, F28): two replies to one command, over plain TCP and over TLS as two records in
// one TCP write, discard the connection; an ordinary TLS reply keeps it, and two commands take under 500 ms.
func TestPutDiscardsLeftoverBytes(t *testing.T) {
	ctx := context.Background()
	f := newFake(t, func(fc *fakeConn, args []string) bool {
		if args[0] == "TWICE" {
			return fc.write("+ONE\r\n+TWO\r\n")
		}
		return fc.standard(args, "")
	})
	c := newClient(t, Config{Addr: f.addr(), CommandTimeout: 5 * time.Second})
	if v, err := c.Do(ctx, "TWICE"); err != nil || v.Str != "ONE" {
		t.Fatalf("TWICE: %+v %v", v, err)
	}
	if v, err := c.Do(ctx, "PING"); err != nil || v.Str != "PONG" {
		t.Fatalf("plain: the next command got %+v %v", v, err)
	}
	if n := f.accepts(); n != 2 {
		t.Fatalf("plain: accepts %d, want 2", n)
	}

	ca := newCA(t, "valkey test CA")
	caFile := writePEM(t, "ca.pem", ca.pem)
	ft := startFake(t, ca.serverTLS(t), func(fc *fakeConn, args []string) bool {
		if args[0] == "TWICE" { // two TLS records, one TCP write
			fc.hold.start()
			fc.write("+OK\r\n")
			fc.write("+STRAY\r\n")
			return fc.hold.release()
		}
		return fc.standard(args, "")
	})
	tlsCfg := Options{TLS: TLSConfig{Enabled: true, CAFile: caFile}}
	ct := newClient(t, Config{Addr: ft.addr(), Options: tlsCfg, CommandTimeout: 5 * time.Second})
	if v, err := ct.Do(ctx, "TWICE"); err != nil || v.Str != "OK" {
		t.Fatalf("TLS TWICE: %+v %v", v, err)
	}
	if v, err := ct.Do(ctx, "PING"); err != nil || v.Str != "PONG" {
		t.Fatalf("TLS: the next command got %+v %v", v, err)
	}
	if n := ft.accepts(); n != 2 {
		t.Fatalf("TLS: accepts %d, want 2", n)
	}

	fo := startFake(t, ca.serverTLS(t), respond(""))
	co := newClient(t, Config{Addr: fo.addr(), Options: tlsCfg, CommandTimeout: 5 * time.Second})
	start := time.Now()
	for range 2 {
		if v, err := co.Do(ctx, "PING"); err != nil || v.Str != "PONG" {
			t.Fatalf("TLS ordinary reply: %+v %v", v, err)
		}
	}
	if d := time.Since(start); d > 500*time.Millisecond {
		t.Fatalf("two commands on a reused TLS connection took %v (put waited)", d)
	}
	if n := fo.accepts(); n != 1 {
		t.Fatalf("TLS ordinary reply: accepts %d, want 1 (reused)", n)
	}
}

// --- F23 -----------------------------------------------------------------------------------------------------------

// TestCloseReleasesConnections (F23): a command in flight during Close closes its connection when it ends.
func TestCloseReleasesConnections(t *testing.T) {
	release := make(chan struct{})
	f := newFake(t, func(fc *fakeConn, args []string) bool {
		if args[0] == "WAIT" {
			<-release
		}
		return fc.standard(args, "")
	})
	c := newClient(t, Config{Addr: f.addr(), CommandTimeout: 5 * time.Second})
	result := make(chan error, 1)
	go func() {
		_, err := c.Do(context.Background(), "WAIT")
		result <- err
	}()
	waitFor(t, "the in-flight command", func() bool { return f.connWith("WAIT") != nil })
	_ = c.Close()
	close(release)
	if err := <-result; err != nil {
		t.Fatal(err)
	}
	waitFor(t, "the in-flight connection to close", func() bool { return f.conn(0).closed() })
	if _, err := c.Do(context.Background(), "PING"); err != nil {
		t.Fatal(err)
	}
	if n := f.accepts(); n != 2 {
		t.Fatalf("accepts %d after Close, want 2", n)
	}
}

// --- F24 -----------------------------------------------------------------------------------------------------------

// TestPingAtBootLogsClass (F24): a failed boot PING logs one WARN with the prefix and the class only; success logs
// nothing.
func TestPingAtBootLogsClass(t *testing.T) {
	ca, other := newCA(t, "valkey test CA"), newCA(t, "unrelated CA")
	ft := startFake(t, ca.serverTLS(t), respond(""))
	secret := sentinel(t)
	fa := newFake(t, respond("right"))
	fok := newFake(t, respond(""))
	closed := closedPort(t)
	for _, c := range []struct {
		name, class string
		cfg         Config
	}{
		{"tls", "tls", Config{Addr: ft.addr(), Options: Options{TLS: TLSConfig{Enabled: true, CAFile: writePEM(t, "o.pem", other.pem)}}}},
		{"auth", "auth", Config{Addr: fa.addr(), Password: secret}},
		{"closed port", "unavailable", Config{Addr: closed, Password: secret}},
		{"success", "", Config{Addr: fok.addr()}},
	} {
		var buf bytes.Buffer
		logger := slog.New(slog.NewJSONHandler(&buf, nil))
		if got := PingAtBoot(context.Background(), newClient(t, c.cfg), logger, "TEST_"); got != c.class {
			t.Fatalf("%s: class %q, want %q", c.name, got, c.class)
		}
		out := buf.String()
		if c.class == "" {
			if out != "" {
				t.Fatalf("success logged %q", out)
			}
			continue
		}
		lines := strings.Split(strings.TrimSpace(out), "\n")
		if len(lines) != 1 {
			t.Fatalf("%s: %d log lines", c.name, len(lines))
		}
		var rec map[string]any
		if err := json.Unmarshal([]byte(lines[0]), &rec); err != nil {
			t.Fatal(err)
		}
		if rec["level"] != "WARN" || rec["msg"] != "valkey.boot_ping_failed" || rec["prefix"] != "TEST_" || rec["class"] != c.class || len(rec) != 5 {
			t.Fatalf("%s: log %v", c.name, rec)
		}
		for _, leak := range []string{secret, c.cfg.Addr, "refused", "certificate"} {
			if strings.Contains(out, leak) {
				t.Fatalf("%s: log holds %q", c.name, leak)
			}
		}
	}
}

// --- F25 -----------------------------------------------------------------------------------------------------------

// TestDialTimeoutBounded (F25): a silent listener holds a dial, a TLS handshake or AUTH for DialTimeout only.
func TestDialTimeoutBounded(t *testing.T) {
	ca := newCA(t, "valkey test CA")
	caFile := writePEM(t, "ca.pem", ca.pem)
	silent := silentListener(t)
	noAuth := startFake(t, ca.serverTLS(t), func(fc *fakeConn, args []string) bool { return fc.waitEOF() })
	tlsOn := Options{TLS: TLSConfig{Enabled: true, CAFile: caFile}}
	for _, c := range []struct {
		name string
		cfg  Config
		tls  bool
	}{
		{"accept only, AUTH unanswered", Config{Addr: silent, Password: "pw"}, false},
		{"TLS never handshakes", Config{Addr: silent, Options: tlsOn}, true},
		{"TLS, AUTH unanswered", Config{Addr: noAuth.addr(), Password: "pw", Options: tlsOn}, false},
	} {
		c.cfg.DialTimeout, c.cfg.CommandTimeout = 500*time.Millisecond, 5*time.Second
		start := time.Now()
		_, err := newClient(t, c.cfg).Do(context.Background(), "PING")
		if d := time.Since(start); d > 1500*time.Millisecond {
			t.Fatalf("%s: returned after %v, past DialTimeout + 1s", c.name, d)
		}
		if !errors.Is(err, ErrNotSent) || (c.tls && !errors.Is(err, ErrTLS)) {
			t.Fatalf("%s: %v", c.name, err)
		}
	}
}

// --- F26 -----------------------------------------------------------------------------------------------------------

// TestSharedReturnsOnePoolPerConfig (F26): equal configurations share one client; another password, CA file or
// username gets its own.
func TestSharedReturnsOnePoolPerConfig(t *testing.T) {
	addr := "127.0.0.1:6390"
	ca1, ca2 := writePEM(t, "a.pem", newCA(t, "one").pem), writePEM(t, "b.pem", newCA(t, "two").pem)
	shared := func(cfg Config) *Client {
		t.Helper()
		c, err := Shared(cfg)
		if err != nil {
			t.Fatal(err)
		}
		return c
	}
	a := shared(Config{Addr: addr, Password: "pw-a"})
	if b := shared(Config{Addr: addr, Password: "pw-a", Options: Options{PoolSize: DefaultPoolSize}}); a != b {
		t.Fatal("equal configurations (pool size 0 and 16) gave two clients")
	}
	if shared(Config{Addr: addr, Password: "pw-b"}) == a {
		t.Fatal("another password shared the pool")
	}
	if shared(Config{Addr: addr, Password: "pw-a", Options: Options{Username: "u"}}) == a {
		t.Fatal("another username shared the pool")
	}
	t1 := shared(Config{Addr: addr, Password: "pw-a", Options: Options{TLS: TLSConfig{Enabled: true, CAFile: ca1}}})
	if t2 := shared(Config{Addr: addr, Password: "pw-a", Options: Options{TLS: TLSConfig{Enabled: true, CAFile: ca2}}}); t1 == t2 || t1 == a {
		t.Fatal("another CA file shared the pool")
	}
	if shared(Config{Addr: addr, Password: "pw-a", Options: Options{TLS: TLSConfig{Enabled: true, CAFile: ca1}}}) != t1 {
		t.Fatal("equal TLS configurations gave two clients")
	}
	if _, err := Shared(Config{Addr: "no-port"}); err == nil {
		t.Fatal("an invalid configuration was shared")
	}
}
