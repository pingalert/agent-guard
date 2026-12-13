package kafka

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"sync"
	"time"

	"github.com/twmb/franz-go/pkg/kerr"
	"github.com/twmb/franz-go/pkg/kgo"
	"github.com/twmb/franz-go/pkg/sasl"
	"github.com/twmb/franz-go/pkg/sasl/plain"
	"github.com/twmb/franz-go/pkg/sasl/scram"
)

var (
	// ErrBrokerUnavailable is every produce failure that may succeed later. It carries no
	// broker text: that may hold addresses, credentials or payload.
	ErrBrokerUnavailable = errors.New("kafka: broker unavailable")
	// ErrRecordTooLarge is a record the broker can never accept.
	ErrRecordTooLarge = errors.New("kafka: record too large")
	// ErrDialDenied is a dial to an address outside the configured brokers.
	ErrDialDenied = errors.New("kafka: dial denied")
)

// Producer delivers one record and returns only after the broker acknowledged it.
type Producer interface {
	Produce(ctx context.Context, record Record) error
	Close()
}

// DialFunc opens the transport connection to an already allowlisted broker address.
type DialFunc func(ctx context.Context, network, address string) (net.Conn, error)

// ProducerOption customises a KafkaProducer.
type ProducerOption func(*KafkaProducer)

// WithDial replaces the TCP dialer (tests count dials with it). The allowlist and TLS still
// wrap it.
func WithDial(dial DialFunc) ProducerOption { return func(p *KafkaProducer) { p.dial = dial } }

// KafkaProducer is the franz-go backed Producer. It opens no socket until Produce is called.
type KafkaProducer struct {
	cfg  Config
	dial DialFunc

	mu     sync.Mutex
	client *kgo.Client
	closed bool
}

// Format keeps fmt from walking into the configuration's credentials.
func (p *KafkaProducer) Format(f fmt.State, _ rune) {
	if p == nil {
		fmt.Fprint(f, "kafka.Producer{}")
		return
	}
	fmt.Fprintf(f, "kafka.Producer{brokers:%v}", p.cfg.Brokers)
}

// NewProducer builds a producer for a validated configuration.
func NewProducer(cfg Config, options ...ProducerOption) (*KafkaProducer, error) {
	if len(cfg.Brokers) == 0 || !tenantPattern.MatchString(cfg.TenantID) || !ValidTopicPrefix(cfg.TopicPrefix) {
		return nil, ErrInvalidConfig
	}
	if _, err := saslMechanism(cfg); err != nil {
		return nil, err
	}
	p := &KafkaProducer{cfg: cfg}
	for _, option := range options {
		option(p)
	}
	return p, nil
}

func saslMechanism(cfg Config) (sasl.Mechanism, error) {
	switch cfg.SASLMechanism {
	case "":
		return nil, nil
	case "PLAIN":
		return plain.Auth{User: string(cfg.username), Pass: string(cfg.password)}.AsMechanism(), nil
	case "SCRAM-SHA-256":
		return scram.Auth{User: string(cfg.username), Pass: string(cfg.password)}.AsSha256Mechanism(), nil
	case "SCRAM-SHA-512":
		return scram.Auth{User: string(cfg.username), Pass: string(cfg.password)}.AsSha512Mechanism(), nil
	}
	return nil, ErrInvalidConfig
}

// newDialer is the single place a broker connection is opened. Every dial, for a seed
// broker or one discovered from cluster metadata, must target a configured host:port; any
// other address is refused before a socket opens. TLS (1.2 or newer, verified against the
// configured CA or the system roots, for the dialed host name) is applied unless the
// configuration is explicitly plaintext.
func newDialer(cfg Config, dial DialFunc) func(ctx context.Context, network, address string) (net.Conn, error) {
	allowed := make(map[string]bool, len(cfg.Brokers))
	for _, broker := range cfg.Brokers {
		allowed[broker] = true
	}
	if dial == nil {
		dial = (&net.Dialer{Timeout: 10 * time.Second}).DialContext
	}
	return func(ctx context.Context, network, address string) (net.Conn, error) {
		if network != "tcp" || !allowed[address] {
			return nil, ErrDialDenied
		}
		conn, err := dial(ctx, network, address)
		if err != nil {
			return nil, ErrBrokerUnavailable
		}
		if !cfg.TLS {
			return conn, nil
		}
		host, _, err := net.SplitHostPort(address)
		if err != nil {
			_ = conn.Close()
			return nil, ErrDialDenied
		}
		secured := tls.Client(conn, &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: cfg.roots, ServerName: host})
		if err := secured.HandshakeContext(ctx); err != nil {
			_ = conn.Close()
			return nil, ErrBrokerUnavailable
		}
		return secured, nil
	}
}

func (p *KafkaProducer) connect() (*kgo.Client, error) {
	if p.closed {
		return nil, ErrBrokerUnavailable
	}
	if p.client != nil {
		return p.client, nil
	}
	options := []kgo.Opt{
		kgo.SeedBrokers(p.cfg.Brokers...),
		kgo.Dialer(newDialer(p.cfg, p.dial)),
		kgo.ClientID(WorkloadName),
		kgo.RequiredAcks(kgo.AllISRAcks()), // with the idempotent producer (the client default)
		kgo.ProducerLinger(0),
		kgo.MaxBufferedRecords(16),
		kgo.UnknownTopicRetries(2), // a missing topic is a failure; the publisher never creates topics
		kgo.DisableClientMetrics(), // no client telemetry is pushed to the broker
	}
	mechanism, err := saslMechanism(p.cfg)
	if err != nil {
		return nil, err
	}
	if mechanism != nil {
		options = append(options, kgo.SASL(mechanism))
	}
	// No kgo.WithLogger: the client's default logger discards everything, so no broker text,
	// address or credential reaches the process log.
	client, err := kgo.NewClient(options...)
	if err != nil {
		return nil, ErrInvalidConfig
	}
	p.client = client
	return client, nil
}

// Produce sends one record and waits for the acknowledgement of all in-sync replicas. After
// any failure the client is discarded, so a record this call reported as failed is not
// delivered later from a client-side buffer; the next call reconnects.
func (p *KafkaProducer) Produce(ctx context.Context, record Record) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	client, err := p.connect()
	if err != nil {
		return err
	}
	out := &kgo.Record{Topic: record.Topic, Key: record.Key, Value: record.Value}
	for _, h := range record.Headers {
		out.Headers = append(out.Headers, kgo.RecordHeader{Key: h.Key, Value: h.Value})
	}
	err = client.ProduceSync(ctx, out).FirstErr()
	if err == nil {
		return nil
	}
	client.Close()
	p.client = nil
	if errors.Is(err, kerr.MessageTooLarge) || errors.Is(err, kerr.RecordListTooLarge) {
		return ErrRecordTooLarge
	}
	return ErrBrokerUnavailable
}

// Close releases the client. A closed producer refuses further records.
func (p *KafkaProducer) Close() {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.closed = true
	if p.client != nil {
		p.client.Close()
		p.client = nil
	}
}
