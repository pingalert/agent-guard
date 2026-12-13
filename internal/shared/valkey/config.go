// Package valkey is the one Valkey client of agent-guard: a dependency-free RESP2 client with TLS,
// AUTH and a bounded connection pool. Sentinel and cluster mode are out of scope. It never logs, and no error it
// returns carries a password, a command argument or a reply payload.
package valkey

import (
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"time"
)

// Defaults and bounds.
const (
	DefaultPoolSize       = 16
	MaxPoolSize           = 256
	DefaultDialTimeout    = 2 * time.Second
	DefaultCommandTimeout = 3 * time.Second
	DefaultIdleTimeout    = 60 * time.Second
	// DefaultMaxConnAge bounds a connection's life however busy it is, so a failed-over endpoint, a rotated
	// password or a rotated server certificate is met again by a fresh dial within this time.
	DefaultMaxConnAge = 5 * time.Minute
	// MaxBulkBytes is the largest bulk reply read: the largest caller bound (kill snapshots, 4 MiB).
	MaxBulkBytes = 4 << 20
	// MaxArrayLen is the largest array reply read (the SCIM revoker's SCAN pages).
	MaxArrayLen = 10000
	// MaxReplyBytes bounds one whole reply, every line and bulk at every depth: one kill snapshot plus framing.
	MaxReplyBytes = MaxBulkBytes + 1<<20
	// MaxReplyItems bounds the array elements of one whole reply, summed over every nesting level.
	MaxReplyItems = MaxArrayLen
	// maxDepth: SCAN's reply (an array holding an array of bulks) is the deepest any caller reads.
	maxDepth  = 2
	maxCAFile = 1 << 20
)

// The variables OptionsFromEnv reads; a binary's names are its prefix plus these.
const (
	EnvUsername      = "VALKEY_USERNAME"
	EnvTLS           = "VALKEY_TLS"
	EnvTLSCAFile     = "VALKEY_TLS_CA_FILE"
	EnvTLSServerName = "VALKEY_TLS_SERVER_NAME"
	EnvPoolSize      = "VALKEY_POOL_SIZE"
)

// TLSConfig turns on TLS to the server. CAFile is an absolute path to a PEM bundle (empty: the system roots, for
// tests and local tools; the control-api release image has none, so the charts always set it); ServerName overrides
// the verified name (empty: the host of the address). Verification is never skipped.
type TLSConfig struct {
	Enabled    bool
	CAFile     string
	ServerName string
}

// Options are a binary's Valkey settings other than the address and the password.
type Options struct {
	Username string
	TLS      TLSConfig
	PoolSize int
}

// Config is one Valkey endpoint. A zero timeout or pool size takes its default.
type Config struct {
	Addr     string
	Password string
	Options
	DialTimeout    time.Duration
	CommandTimeout time.Duration
	IdleTimeout    time.Duration
	MaxConnAge     time.Duration
}

// String, Format (every verb, %d and %x included), GoString and LogValue never show the password.
func (c Config) String() string {
	password := ""
	if c.Password != "" {
		password = "[REDACTED]"
	}
	return fmt.Sprintf("valkey.Config{Addr:%q Username:%q Password:%q TLS:%t CAFile:%q ServerName:%q PoolSize:%d}",
		c.Addr, c.Username, password, c.TLS.Enabled, c.TLS.CAFile, c.TLS.ServerName, c.PoolSize)
}

func (c Config) Format(f fmt.State, _ rune) { _, _ = io.WriteString(f, c.String()) }

func (c Config) GoString() string { return c.String() }

func (c Config) LogValue() slog.Value { return slog.StringValue(c.String()) }

// OptionsFromEnv reads <prefix>VALKEY_USERNAME, _TLS (enabled or disabled), _TLS_CA_FILE, _TLS_SERVER_NAME and
// _POOL_SIZE. A CA file or server name without TLS enabled, an unreadable CA file or one without a PEM certificate,
// and a pool size outside 1..MaxPoolSize are errors naming the variable.
func OptionsFromEnv(getenv func(string) string, prefix string) (Options, error) {
	var o Options
	o.Username = getenv(prefix + EnvUsername)
	switch getenv(prefix + EnvTLS) {
	case "", "disabled":
	case "enabled":
		o.TLS.Enabled = true
	default:
		return Options{}, fmt.Errorf("%s%s must be enabled or disabled", prefix, EnvTLS)
	}
	o.TLS.CAFile = getenv(prefix + EnvTLSCAFile)
	o.TLS.ServerName = getenv(prefix + EnvTLSServerName)
	if !o.TLS.Enabled && (o.TLS.CAFile != "" || o.TLS.ServerName != "") {
		return Options{}, fmt.Errorf("%s%s and %s%s need %s%s=enabled", prefix, EnvTLSCAFile, prefix, EnvTLSServerName, prefix, EnvTLS)
	}
	if o.TLS.CAFile != "" {
		if _, err := loadRoots(o.TLS.CAFile); err != nil {
			return Options{}, fmt.Errorf("%s%s %w", prefix, EnvTLSCAFile, err)
		}
	}
	if raw := getenv(prefix + EnvPoolSize); raw != "" {
		n, err := strconv.Atoi(raw)
		if err != nil || n < 1 || n > MaxPoolSize {
			return Options{}, fmt.Errorf("%s%s must be an integer in 1..%d", prefix, EnvPoolSize, MaxPoolSize)
		}
		o.PoolSize = n
	}
	return o, nil
}

// IsZero reports whether no option is set; a binary that configures no Valkey refuses set options.
func (o Options) IsZero() bool { return o == Options{} }

// Config returns the endpoint at addr with password and these options, validated.
func (o Options) Config(addr, password string) (Config, error) {
	c := Config{Addr: addr, Password: password, Options: o}
	return c, c.validate()
}

func (c Config) validate() error {
	host, port, err := net.SplitHostPort(c.Addr)
	if err != nil || host == "" {
		return errors.New("valkey: address must be host:port")
	}
	if p, err := strconv.Atoi(port); err != nil || p < 1 || p > 65535 {
		return errors.New("valkey: address port must be 1..65535")
	}
	if c.Username != "" && c.Password == "" {
		return errors.New("valkey: a username needs a password")
	}
	if c.PoolSize < 0 || c.PoolSize > MaxPoolSize {
		return fmt.Errorf("valkey: pool size must be 0..%d", MaxPoolSize)
	}
	if !c.TLS.Enabled && (c.TLS.CAFile != "" || c.TLS.ServerName != "") {
		return errors.New("valkey: TLS settings without TLS enabled")
	}
	return nil
}

func (c Config) withDefaults() Config {
	if c.PoolSize == 0 {
		c.PoolSize = DefaultPoolSize
	}
	if c.DialTimeout <= 0 {
		c.DialTimeout = DefaultDialTimeout
	}
	if c.CommandTimeout <= 0 {
		c.CommandTimeout = DefaultCommandTimeout
	}
	if c.IdleTimeout <= 0 {
		c.IdleTimeout = DefaultIdleTimeout
	}
	if c.MaxConnAge <= 0 {
		c.MaxConnAge = DefaultMaxConnAge
	}
	return c
}

// loadRoots reads a PEM bundle; its errors name no file content.
func loadRoots(path string) (*x509.CertPool, error) {
	if !filepath.IsAbs(path) {
		return nil, errors.New("must be an absolute path")
	}
	f, err := os.Open(path) // #nosec G304 -- operator-set *_VALKEY_TLS_CA_FILE path from the pod spec, not request input
	if err != nil {
		return nil, errors.New("is unreadable")
	}
	defer func() { _ = f.Close() }()
	raw, err := io.ReadAll(io.LimitReader(f, maxCAFile+1))
	if err != nil || len(raw) > maxCAFile {
		return nil, errors.New("is unreadable or larger than 1 MiB")
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(raw) {
		return nil, errors.New("holds no PEM certificate")
	}
	return pool, nil
}
