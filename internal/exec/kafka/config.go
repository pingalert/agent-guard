package kafka

import (
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"regexp"
	"strconv"
	"strings"
)

// ErrInvalidConfig wraps every configuration refusal. The message names the setting, never
// its value.
var ErrInvalidConfig = errors.New("kafka: invalid configuration")

const (
	defaultTopicPrefix = "platform.events"
	maxBrokers         = 32
)

var brokerHost = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)*$`)

// Settings are the raw values the composition root read from its environment and from the
// projected Secret. This package reads neither.
type Settings struct {
	TenantID      string
	Brokers       string // comma-separated host:port, every broker the cluster advertises
	TopicPrefix   string // "" means platform.events
	Plaintext     string // "" or "false": TLS; "true": no TLS (with SASL only when every broker is a loopback address)
	SASLMechanism string // "", PLAIN, SCRAM-SHA-256, SCRAM-SHA-512
	SASLUsername  []byte
	SASLPassword  []byte
	CACertPEM     []byte // optional CA bundle for the brokers; system roots otherwise
}

// Config is a validated publisher configuration. Credentials are unexported and never
// formatted.
type Config struct {
	TenantID      string
	Brokers       []string
	TopicPrefix   string
	TLS           bool
	SASLMechanism string

	username []byte
	password []byte
	roots    *x509.CertPool
}

// Format keeps every fmt verb from rendering credentials (fmt would otherwise print the
// unexported fields of a struct).
func (c Config) Format(f fmt.State, _ rune) {
	credentials := "none"
	if c.SASLMechanism != "" {
		credentials = "[redacted]"
	}
	fmt.Fprintf(f, "kafka.Config{brokers:%v topicPrefix:%s tls:%t sasl:%q credentials:%s}", c.Brokers, c.TopicPrefix, c.TLS, c.SASLMechanism, credentials)
}

func invalid(setting string) error { return fmt.Errorf("%w: %s", ErrInvalidConfig, setting) }

// NewConfig validates settings and fails closed: anything it cannot classify is refused.
func NewConfig(s Settings) (Config, error) {
	if !tenantPattern.MatchString(s.TenantID) {
		return Config{}, invalid("tenant")
	}
	brokers, err := parseBrokers(s.Brokers)
	if err != nil {
		return Config{}, err
	}
	prefix := s.TopicPrefix
	if prefix == "" {
		prefix = defaultTopicPrefix
	}
	if !ValidTopicPrefix(prefix) {
		return Config{}, invalid("topic prefix")
	}
	var useTLS bool
	switch s.Plaintext {
	case "", "false":
		useTLS = true
	case "true":
	default:
		return Config{}, invalid("plaintext flag")
	}
	cfg := Config{TenantID: s.TenantID, Brokers: brokers, TopicPrefix: prefix, TLS: useTLS}
	switch s.SASLMechanism {
	case "":
		if len(s.SASLUsername) != 0 || len(s.SASLPassword) != 0 {
			return Config{}, invalid("credentials without a SASL mechanism")
		}
	case "PLAIN", "SCRAM-SHA-256", "SCRAM-SHA-512":
		// Credentials never cross an unencrypted network connection. Without TLS, SASL is
		// admitted only when every broker is a loopback address literal: the local broker of
		// the kafka Compose profile, which requires SASL and has no TLS listener.
		if !useTLS && !loopbackOnly(brokers) {
			return Config{}, invalid("SASL requires TLS")
		}
		if len(s.SASLUsername) == 0 || len(s.SASLPassword) == 0 {
			return Config{}, invalid("SASL credentials")
		}
		cfg.SASLMechanism = s.SASLMechanism
		cfg.username = append([]byte(nil), s.SASLUsername...)
		cfg.password = append([]byte(nil), s.SASLPassword...)
	default:
		return Config{}, invalid("SASL mechanism")
	}
	if len(s.CACertPEM) != 0 {
		if !useTLS {
			return Config{}, invalid("CA bundle without TLS")
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(s.CACertPEM) {
			return Config{}, invalid("CA bundle")
		}
		cfg.roots = pool
	}
	return cfg, nil
}

// loopbackOnly reports whether every broker host is a loopback IP literal (127.0.0.0/8 or
// ::1). A name such as localhost is not one: it is resolved, and may resolve elsewhere.
func loopbackOnly(brokers []string) bool {
	for _, broker := range brokers {
		host, _, err := net.SplitHostPort(broker)
		if err != nil {
			return false
		}
		address, err := netip.ParseAddr(host)
		if err != nil || !address.IsLoopback() {
			return false
		}
	}
	return len(brokers) > 0
}

func parseBrokers(raw string) ([]string, error) {
	if raw == "" {
		return nil, invalid("brokers")
	}
	parts := strings.Split(raw, ",")
	if len(parts) > maxBrokers {
		return nil, invalid("brokers")
	}
	seen := map[string]bool{}
	for _, broker := range parts {
		host, port, err := net.SplitHostPort(broker)
		if err != nil || seen[broker] {
			return nil, invalid("brokers")
		}
		number, err := strconv.Atoi(port)
		if err != nil || number < 1 || number > 65535 || strconv.Itoa(number) != port {
			return nil, invalid("brokers")
		}
		if _, err := netip.ParseAddr(host); err != nil && !brokerHost.MatchString(host) {
			return nil, invalid("brokers")
		}
		seen[broker] = true
	}
	return parts, nil
}
