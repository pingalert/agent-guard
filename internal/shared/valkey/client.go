package valkey

import (
	"bufio"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"strings"
	"sync"
	"time"
)

var (
	// ErrUnavailable matches every error Do returns except a *ReplyError: dial, TLS, AUTH, I/O, protocol, pool.
	ErrUnavailable = errors.New("valkey: unavailable")
	// ErrNotSent matches an error raised before any byte of the command was written: the server never saw it,
	// so even a non-idempotent command may be retried.
	ErrNotSent = errors.New("valkey: command not sent")
	// ErrAuth: the server refused AUTH.
	ErrAuth = errors.New("valkey: authentication refused")
	// ErrTLS: the TLS handshake or the server's certificate failed.
	ErrTLS = errors.New("valkey: tls handshake failed")
	// ErrProtocol: a malformed or oversized reply.
	ErrProtocol = errors.New("valkey: malformed reply")
	// ErrPoolTimeout: every pooled connection stayed busy until the command's deadline.
	ErrPoolTimeout = errors.New("valkey: no free connection")
)

// ReplyError is a server error reply (for example a script's redis.error_reply). Msg keeps the server's text for
// the caller to map (taint's scriptErr); Error() shows only its first word, since the text can echo arguments.
type ReplyError struct{ Msg string }

// code is the reply's first word (WRONGTYPE, READONLY, TAINT_LOST, ...).
func (e *ReplyError) code() string {
	code, _, _ := strings.Cut(e.Msg, " ")
	return code
}

func (e *ReplyError) Error() string { return "valkey: error reply " + e.code() }

// failover reports a reply that means this connection reaches a server that cannot serve it now: a demoted primary
// (READONLY), a server still loading (LOADING), a replica without its primary (MASTERDOWN), or a password revoked
// on the server (NOAUTH). The next command must dial afresh (still holds: the same address, no discovery).
func (e *ReplyError) failover() bool {
	code := e.code()
	return code == "READONLY" || code == "LOADING" || code == "MASTERDOWN" || code == "NOAUTH"
}

type opError struct {
	kind  error
	cause error
	sent  bool
}

func (e *opError) Error() string {
	if e.cause == nil {
		return e.kind.Error()
	}
	return e.kind.Error() + ": " + e.cause.Error()
}

func (e *opError) Unwrap() error { return e.cause }

func (e *opError) Is(target error) bool {
	return target == ErrUnavailable || target == e.kind || (target == ErrNotSent && !e.sent)
}

func notSentError(kind, cause error) error { return &opError{kind: kind, cause: cause} }

func sentError(kind, cause error) error { return &opError{kind: kind, cause: cause, sent: true} }

// timedOut reports a failure caused by the command's own deadline or its caller's cancel.
func timedOut(err error) bool {
	var ne net.Error
	return errors.As(err, &ne) && ne.Timeout()
}

// Client is a pool of at most PoolSize connections to one endpoint. Each new connection completes TLS (when
// enabled) and AUTH (when a password is set) before its first command. A connection is reused only after a complete
// reply with nothing left unread, while younger than MaxConnAge and idle for less than IdleTimeout, and only if its
// socket shows neither a close nor unexpected bytes (connCheck, no wait). Do never retries: that is the caller's call.
type Client struct {
	cfg    Config
	tls    *tls.Config
	slots  chan struct{}
	mu     sync.Mutex
	idle   []*conn
	closed bool
}

type conn struct {
	nc   net.Conn
	r    *bufio.Reader
	born time.Time
	used time.Time
}

// New builds a client; it dials nothing until the first command.
func New(cfg Config) (*Client, error) {
	if err := cfg.validate(); err != nil {
		return nil, err
	}
	cfg = cfg.withDefaults()
	c := &Client{cfg: cfg, slots: make(chan struct{}, cfg.PoolSize)}
	if cfg.TLS.Enabled {
		host, _, _ := net.SplitHostPort(cfg.Addr)
		name := cfg.TLS.ServerName
		if name == "" {
			name = host
		}
		c.tls = &tls.Config{MinVersion: tls.VersionTLS12, ServerName: name}
		if cfg.TLS.CAFile != "" {
			roots, err := loadRoots(cfg.TLS.CAFile)
			if err != nil {
				return nil, fmt.Errorf("valkey: TLS CA file %w", err)
			}
			c.tls.RootCAs = roots
		}
	}
	return c, nil
}

var shared struct {
	mu      sync.Mutex
	clients map[Config]*Client
}

// Shared returns the process's one client for cfg: every store of a binary configured with the same endpoint,
// credentials and options shares one pool.
func Shared(cfg Config) (*Client, error) {
	if err := cfg.validate(); err != nil {
		return nil, err
	}
	key := cfg.withDefaults()
	shared.mu.Lock()
	defer shared.mu.Unlock()
	if c, ok := shared.clients[key]; ok {
		return c, nil
	}
	c, err := New(key)
	if err != nil {
		return nil, err
	}
	if shared.clients == nil {
		shared.clients = map[Config]*Client{}
	}
	shared.clients[key] = c
	return c, nil
}

// String, Format (every verb) and LogValue show the client's Config with the password redacted; fmt cannot reach
// Config's own methods through the unexported field.
func (c *Client) String() string {
	if c == nil {
		return "valkey.Client(nil)"
	}
	return "valkey.Client{" + c.cfg.String() + "}"
}

func (c *Client) Format(f fmt.State, _ rune) { _, _ = io.WriteString(f, c.String()) }

func (c *Client) LogValue() slog.Value { return slog.StringValue(c.String()) }

// TLS returns the client's TLS settings (composition tests read it).
func (c *Client) TLS() TLSConfig { return c.cfg.TLS }

// Authenticated reports whether the client sends AUTH on every new connection (false for a nil client).
func (c *Client) Authenticated() bool { return c != nil && c.cfg.Password != "" }

// Do sends one command and returns its reply. A top-level error reply is a *ReplyError; every other failure
// matches ErrUnavailable, and ErrNotSent as well when the command was never written. The command's deadline is
// the earlier of ctx's and CommandTimeout, and cancelling ctx aborts it.
func (c *Client) Do(ctx context.Context, args ...string) (Value, error) {
	if len(args) == 0 {
		return Value{}, notSentError(ErrProtocol, errors.New("empty command"))
	}
	deadline := time.Now().Add(c.cfg.CommandTimeout)
	if d, ok := ctx.Deadline(); ok && d.Before(deadline) {
		deadline = d
	}
	wait := time.NewTimer(time.Until(deadline))
	defer wait.Stop()
	select {
	case c.slots <- struct{}{}:
	case <-ctx.Done():
		stats.poolTimeout.Add(1)
		return Value{}, notSentError(ErrPoolTimeout, ctx.Err())
	case <-wait.C:
		stats.poolTimeout.Add(1)
		return Value{}, notSentError(ErrPoolTimeout, nil)
	}
	defer func() { <-c.slots }()
	cn, err := c.get(ctx, deadline)
	if err != nil {
		stats.ioError.Add(1)
		return Value{}, err
	}
	v, err := c.roundTrip(ctx, cn, deadline, args)
	var reply *ReplyError
	switch {
	case err == nil:
		stats.ok.Add(1)
	case errors.As(err, &reply):
		stats.replyError.Add(1)
	default:
		stats.ioError.Add(1)
	}
	return v, err
}

// roundTrip writes the command and reads its reply on cn, then returns cn to the pool or discards it.
func (c *Client) roundTrip(ctx context.Context, cn *conn, deadline time.Time, args []string) (Value, error) {
	if err := cn.nc.SetDeadline(deadline); err != nil {
		c.discard(cn)
		return Value{}, notSentError(ErrUnavailable, err)
	}
	stop := context.AfterFunc(ctx, func() { _ = cn.nc.SetDeadline(time.Unix(1, 0)) })
	v, err := exchange(cn, args)
	cancelled := !stop()
	var reply *ReplyError
	switch {
	case err == nil && !cancelled:
		c.put(cn)
	case errors.As(err, &reply) && !cancelled && !reply.failover():
		c.put(cn) // an error reply leaves the stream in step
	case cancelled || timedOut(err):
		c.discard(cn) // its own deadline or its caller's cancel: the other connections are fine
	default:
		c.discard(cn)
		c.dropIdle() // the others likely share its fate
	}
	return v, err
}

// exchange writes one command and reads its reply within a fresh reply budget; a top-level error reply is a
// *ReplyError. A write that put no byte on the wire is ErrNotSent.
func exchange(cn *conn, args []string) (Value, error) {
	if n, err := cn.nc.Write(encode(args)); err != nil {
		if n == 0 {
			return Value{}, notSentError(ErrUnavailable, err)
		}
		return Value{}, sentError(ErrUnavailable, err)
	}
	v, err := readValue(cn.r, 0, newReplyBudget())
	if err != nil {
		return Value{}, err
	}
	if v.Kind == KindError {
		return Value{}, &ReplyError{Msg: v.Str}
	}
	return v, nil
}

// get returns the most recently used reusable idle connection, discarding the others it meets, or dials.
func (c *Client) get(ctx context.Context, deadline time.Time) (*conn, error) {
	for {
		cn := c.popIdle()
		if cn == nil {
			return c.dial(ctx, deadline)
		}
		if c.reusable(cn) {
			return cn, nil
		}
		c.discard(cn)
	}
}

func (c *Client) popIdle() *conn {
	c.mu.Lock()
	defer c.mu.Unlock()
	if len(c.idle) == 0 {
		return nil
	}
	cn := c.idle[len(c.idle)-1]
	c.idle = c.idle[:len(c.idle)-1]
	return cn
}

// reusable reports whether an idle connection may carry the next command: idle briefly enough, young enough, and
// its socket neither closed by the server nor holding bytes nobody asked for (a restart, a proxy's idle cut, a stray
// reply). connCheck reads the socket without waiting, so a healthy connection costs no latency.
func (c *Client) reusable(cn *conn) bool {
	now := time.Now()
	if now.Sub(cn.used) >= c.cfg.IdleTimeout {
		return false
	}
	if now.Sub(cn.born) >= c.cfg.MaxConnAge {
		return false
	}
	return connCheck(cn.nc) == nil
}

// dial connects, completes TLS and AUTH within DialTimeout (and the command's deadline), and returns a fresh
// connection. Every failure here is ErrNotSent: the command has not been written.
func (c *Client) dial(ctx context.Context, deadline time.Time) (*conn, error) {
	if d := time.Now().Add(c.cfg.DialTimeout); d.Before(deadline) {
		deadline = d
	}
	dctx, cancel := context.WithDeadline(ctx, deadline)
	defer cancel()
	var dialer net.Dialer
	nc, err := dialer.DialContext(dctx, "tcp", c.cfg.Addr)
	if err != nil {
		stats.dialError.Add(1)
		return nil, notSentError(ErrUnavailable, err)
	}
	if c.tls != nil {
		tc := tls.Client(nc, c.tls)
		if err := tc.HandshakeContext(dctx); err != nil {
			_ = nc.Close()
			stats.tlsError.Add(1)
			return nil, notSentError(ErrTLS, err)
		}
		nc = tc
	}
	now := time.Now()
	cn := &conn{nc: nc, r: bufio.NewReader(nc), born: now, used: now}
	if c.cfg.Password != "" {
		auth := []string{"AUTH", c.cfg.Password}
		if c.cfg.Username != "" {
			auth = []string{"AUTH", c.cfg.Username, c.cfg.Password}
		}
		_ = nc.SetDeadline(deadline)
		v, err := exchange(cn, auth)
		var refused *ReplyError
		if err != nil && !errors.As(err, &refused) {
			_ = nc.Close()
			stats.dialError.Add(1)
			return nil, notSentError(ErrUnavailable, err)
		}
		if refused != nil && refused.code() == "LOADING" {
			_ = nc.Close()
			stats.dialError.Add(1)
			return nil, notSentError(ErrUnavailable, nil) // still loading its data: not an AUTH refusal
		}
		if err != nil || v.Kind != KindSimple || v.Str != "OK" {
			_ = nc.Close()
			stats.authError.Add(1)
			return nil, notSentError(ErrAuth, nil) // the server's reply is not echoed
		}
	}
	stats.dialOK.Add(1)
	stats.open.Add(1)
	return cn, nil
}

// put returns a connection to the pool, unless the reply left bytes unread (in the reader, or over TLS in a record
// crypto/tls already holds), the connection is too old, or the client is closed.
func (c *Client) put(cn *conn) {
	if cn.r.Buffered() > 0 { // a stray reply must never answer the next command
		c.discard(cn)
		return
	}
	// A TLS record that arrived with the reply sits inside crypto/tls, where neither Buffered() nor connCheck sees
	// it. A Peek under an expired deadline returns it without a syscall, and on a healthy connection times out at
	// once without harming it (a timeout is temporary in crypto/tls). It runs after the Buffered() check so that each
	// check owns its case (the Peek pulls such a record into the reader). The deadline is cleared below.
	_ = cn.nc.SetReadDeadline(time.Now())
	if _, err := cn.r.Peek(1); !timedOut(err) {
		c.discard(cn)
		return
	}
	if time.Since(cn.born) >= c.cfg.MaxConnAge {
		c.discard(cn)
		return
	}
	cn.used = time.Now()
	_ = cn.nc.SetDeadline(time.Time{})
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		c.discard(cn)
		return
	}
	c.idle = append(c.idle, cn)
	c.mu.Unlock()
}

func (c *Client) discard(cn *conn) {
	_ = cn.nc.SetDeadline(time.Now().Add(100 * time.Millisecond))
	_ = cn.nc.Close()
	stats.open.Add(-1)
}

// dropIdle closes every idle connection: after one connection broke, the others likely share its fate (a
// restarted or failed-over server), so the next command dials afresh.
func (c *Client) dropIdle() {
	c.mu.Lock()
	idle := c.idle
	c.idle = nil
	c.mu.Unlock()
	for _, cn := range idle {
		c.discard(cn)
	}
}

// Close closes the idle connections now and every in-flight one when its command ends; the client stays usable
// (a later command dials). Shared clients live for the process and are never closed.
func (c *Client) Close() error {
	c.mu.Lock()
	c.closed = true
	c.mu.Unlock()
	c.dropIdle()
	return nil
}

// PingAtBoot sends one PING with a 2 s limit. A failure logs one WARN, valkey.boot_ping_failed, with the binary's
// variable prefix and the failure class (tls, auth or unavailable), never the error text, the address or the
// password; boot goes on (Valkey is not a readiness dependency). It returns the class, "" on success.
func PingAtBoot(ctx context.Context, c *Client, logger *slog.Logger, prefix string) string {
	ctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	if _, err := c.Do(ctx, "PING"); err != nil {
		class := "unavailable"
		switch {
		case errors.Is(err, ErrTLS):
			class = "tls"
		case errors.Is(err, ErrAuth):
			class = "auth"
		}
		logger.WarnContext(ctx, "valkey.boot_ping_failed", "prefix", prefix, "class", class)
		return class
	}
	return ""
}
