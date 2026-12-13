package kafka

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"io"
	"log"
	"math/big"
	"net"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/twmb/franz-go/pkg/kgo"
)

// countingListener accepts connections, counts them and closes them.
type countingListener struct {
	net.Listener
	accepted atomic.Int64
}

func listen(t *testing.T) *countingListener {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	c := &countingListener{Listener: l}
	t.Cleanup(func() { _ = l.Close() })
	go func() {
		for {
			conn, err := l.Accept()
			if err != nil {
				return
			}
			c.accepted.Add(1)
			_ = conn.Close()
		}
	}()
	return c
}

func plaintextConfig(t *testing.T, brokers ...string) Config {
	t.Helper()
	cfg, err := NewConfig(Settings{TenantID: tenantA, Brokers: strings.Join(brokers, ","), Plaintext: "true"})
	if err != nil {
		t.Fatal(err)
	}
	return cfg
}

// F19: every dial, seed or metadata-discovered, must target a configured broker; any other
// address is refused before a socket opens.
func TestProducerDialsOnlyAllowlistedBrokers(t *testing.T) {
	broker, decoy := listen(t), listen(t)
	cfg := plaintextConfig(t, broker.Addr().String())
	var attempts atomic.Int64
	counting := func(ctx context.Context, network, address string) (net.Conn, error) {
		attempts.Add(1)
		return (&net.Dialer{}).DialContext(ctx, network, address)
	}
	dial := newDialer(cfg, counting)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	conn, err := dial(ctx, "tcp", broker.Addr().String())
	if err != nil {
		t.Fatalf("configured broker refused: %v", err)
	}
	_ = conn.Close()
	if attempts.Load() != 1 {
		t.Fatalf("positive control: the guard must dial a configured broker, attempts=%d", attempts.Load())
	}
	_, decoyPort, _ := net.SplitHostPort(decoy.Addr().String())
	_, brokerPort, _ := net.SplitHostPort(broker.Addr().String())
	for _, address := range []string{decoy.Addr().String(), "localhost:" + brokerPort, "127.0.0.1:" + decoyPort, "169.254.169.254:80", "example.org:9092", "", "127.0.0.1"} {
		if conn, err := dial(ctx, "tcp", address); !errors.Is(err, ErrDialDenied) || conn != nil {
			t.Fatalf("dial to %q was not denied: %v", address, err)
		}
	}
	if conn, err := dial(ctx, "udp", broker.Addr().String()); !errors.Is(err, ErrDialDenied) || conn != nil {
		t.Fatalf("non-TCP dial was not denied: %v", err)
	}
	if attempts.Load() != 1 || decoy.accepted.Load() != 0 {
		t.Fatalf("a denied dial reached the network: attempts=%d decoy=%d", attempts.Load(), decoy.accepted.Load())
	}

	// The real client goes through the same guard: producing to a listener that is not Kafka
	// fails as broker-unavailable, connects to the configured address and nowhere else.
	producer, err := NewProducer(cfg, WithDial(counting))
	if err != nil {
		t.Fatal(err)
	}
	defer producer.Close()
	produceCtx, stop := context.WithTimeout(context.Background(), 2*time.Second)
	defer stop()
	err = producer.Produce(produceCtx, parityRecord(t))
	if !errors.Is(err, ErrBrokerUnavailable) || err.Error() != ErrBrokerUnavailable.Error() {
		t.Fatalf("produce to a non-Kafka listener: %v", err)
	}
	if attempts.Load() < 2 || broker.accepted.Load() < 2 || decoy.accepted.Load() != 0 {
		t.Fatalf("client dials: attempts=%d broker=%d decoy=%d", attempts.Load(), broker.accepted.Load(), decoy.accepted.Load())
	}
}

func testCA(t *testing.T) (*x509.Certificate, *ecdsa.PrivateKey, []byte) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "kafka pack test CA"}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return cert, key, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
}

func tlsListener(t *testing.T, ca *x509.Certificate, caKey *ecdsa.PrivateKey) (net.Listener, *atomic.Int64) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: "broker"}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		IPAddresses: []net.IP{net.ParseIP("127.0.0.1")}, KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	der, err := x509.CreateCertificate(rand.Reader, template, ca, &key.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	l, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{MinVersion: tls.VersionTLS12, Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = l.Close() })
	handshakes := new(atomic.Int64)
	go func() {
		for {
			conn, err := l.Accept()
			if err != nil {
				return
			}
			go func() {
				defer conn.Close()
				_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
				if conn.(*tls.Conn).Handshake() == nil {
					handshakes.Add(1)
					_, _ = conn.Read(make([]byte, 1))
				}
			}()
		}
	}()
	return l, handshakes
}

// F20: TLS is the default; the broker certificate must chain to the configured CA and match
// the dialed host, otherwise the handshake fails and nothing is sent.
func TestProducerTLSVerifiesBroker(t *testing.T) {
	ca, caKey, caPEM := testCA(t)
	l, handshakes := tlsListener(t, ca, caKey)
	address := l.Addr().String()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	trusted, err := NewConfig(Settings{TenantID: tenantA, Brokers: address, CACertPEM: caPEM})
	if err != nil {
		t.Fatal(err)
	}
	conn, err := newDialer(trusted, nil)(ctx, "tcp", address)
	if err != nil {
		t.Fatalf("broker signed by the configured CA refused: %v", err)
	}
	state, ok := conn.(*tls.Conn)
	if !ok || !state.ConnectionState().HandshakeComplete || state.ConnectionState().Version < tls.VersionTLS12 {
		t.Fatalf("the default connection must be TLS 1.2 or newer: %T", conn)
	}
	_ = conn.Close()

	_, _, otherPEM := testCA(t)
	for name, settings := range map[string]Settings{
		"system roots": {TenantID: tenantA, Brokers: address},
		"another CA":   {TenantID: tenantA, Brokers: address, CACertPEM: otherPEM},
	} {
		cfg, err := NewConfig(settings)
		if err != nil {
			t.Fatal(err)
		}
		if conn, err := newDialer(cfg, nil)(ctx, "tcp", address); !errors.Is(err, ErrBrokerUnavailable) || conn != nil {
			t.Fatalf("%s: untrusted broker accepted: %v", name, err)
		}
	}
	// A certificate valid for 127.0.0.1 is not valid for another name of the same listener.
	_, port, _ := net.SplitHostPort(address)
	byName, err := NewConfig(Settings{TenantID: tenantA, Brokers: "localhost:" + port, CACertPEM: caPEM})
	if err != nil {
		t.Fatal(err)
	}
	if conn, err := newDialer(byName, nil)(ctx, "tcp", "localhost:"+port); !errors.Is(err, ErrBrokerUnavailable) || conn != nil {
		t.Fatalf("hostname mismatch accepted: %v", err)
	}
	if handshakes.Load() != 1 {
		t.Fatalf("exactly the trusted dial may complete a handshake, got %d", handshakes.Load())
	}
}

// Dial allowlist with TLS: the allowlist holds when TLS is on (the
// default) as well. The decoy is signed by the same trusted CA, so a guard applied only to
// plaintext configurations would dial it and complete a handshake.
func TestProducerDialAllowlistHoldsWithTLS(t *testing.T) {
	ca, caKey, caPEM := testCA(t)
	broker, brokerHandshakes := tlsListener(t, ca, caKey)
	decoy, decoyHandshakes := tlsListener(t, ca, caKey)
	cfg, err := NewConfig(Settings{TenantID: tenantA, Brokers: broker.Addr().String(), CACertPEM: caPEM})
	if err != nil || !cfg.TLS {
		t.Fatalf("TLS configuration: %v", err)
	}
	var attempts atomic.Int64
	counting := func(ctx context.Context, network, address string) (net.Conn, error) {
		attempts.Add(1)
		return (&net.Dialer{}).DialContext(ctx, network, address)
	}
	dial := newDialer(cfg, counting)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	// Positive control: the configured broker is dialed and the handshake completes.
	conn, err := dial(ctx, "tcp", broker.Addr().String())
	if err != nil {
		t.Fatalf("configured TLS broker refused: %v", err)
	}
	if secured, ok := conn.(*tls.Conn); !ok || !secured.ConnectionState().HandshakeComplete {
		t.Fatalf("the configured broker was not dialed over TLS: %T", conn)
	}
	_ = conn.Close()
	if attempts.Load() != 1 {
		t.Fatalf("positive control: attempts=%d", attempts.Load())
	}

	_, brokerPort, _ := net.SplitHostPort(broker.Addr().String())
	_, decoyPort, _ := net.SplitHostPort(decoy.Addr().String())
	for _, address := range []string{decoy.Addr().String(), "localhost:" + brokerPort, "127.0.0.1:" + decoyPort, "169.254.169.254:443", "example.org:9093", "", "127.0.0.1"} {
		if conn, err := dial(ctx, "tcp", address); !errors.Is(err, ErrDialDenied) || conn != nil {
			t.Fatalf("TLS on: dial to %q was not denied: %v", address, err)
		}
	}
	if conn, err := dial(ctx, "udp", broker.Addr().String()); !errors.Is(err, ErrDialDenied) || conn != nil {
		t.Fatalf("TLS on: non-TCP dial was not denied: %v", err)
	}
	if attempts.Load() != 1 {
		t.Fatalf("TLS on: a denied dial reached the network: attempts=%d", attempts.Load())
	}

	// The real client with TLS on goes through the same guard: the listener is not Kafka, so
	// the produce fails, after dialing the configured broker and nothing else.
	producer, err := NewProducer(cfg, WithDial(counting))
	if err != nil {
		t.Fatal(err)
	}
	defer producer.Close()
	produceCtx, stop := context.WithTimeout(context.Background(), 2*time.Second)
	defer stop()
	if err := producer.Produce(produceCtx, parityRecord(t)); !errors.Is(err, ErrBrokerUnavailable) {
		t.Fatalf("produce to a non-Kafka TLS listener: %v", err)
	}
	if attempts.Load() < 2 {
		t.Fatalf("the client did not dial through the guard: attempts=%d", attempts.Load())
	}
	deadline := time.Now().Add(2 * time.Second)
	for brokerHandshakes.Load() < 2 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if brokerHandshakes.Load() < 2 || decoyHandshakes.Load() != 0 {
		t.Fatalf("TLS handshakes: broker=%d decoy=%d", brokerHandshakes.Load(), decoyHandshakes.Load())
	}
}

// captureProcessLog runs fn with the process's stdout, stderr and standard logger redirected
// and returns what was written to them. Nothing may be logged by the test itself meanwhile.
func captureProcessLog(t *testing.T, fn func()) string {
	t.Helper()
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	var captured strings.Builder
	var done sync.WaitGroup
	done.Add(1)
	go func() {
		defer done.Done()
		_, _ = io.Copy(&captured, r)
	}()
	stdout, stderr, logged := os.Stdout, os.Stderr, log.Writer()
	os.Stdout, os.Stderr = w, w
	log.SetOutput(w)
	func() {
		defer func() {
			os.Stdout, os.Stderr = stdout, stderr
			log.SetOutput(logged)
		}()
		fn()
	}()
	_ = w.Close()
	done.Wait()
	_ = r.Close()
	return captured.String()
}

// Client debug logger: the franz-go client logger stays disabled
// (spec). The client a KafkaProducer builds has no logger, and one produce through it writes
// nothing to the process's stdout, stderr or standard logger (where cmd/kafka-publisher logs).
// A logger with no credential word on its line passes the credential allowlist; this does not.
func TestProducerClientLoggerDisabled(t *testing.T) {
	broker := listen(t)
	cfg := plaintextConfig(t, broker.Addr().String())

	// Positive control: OptValue reports a logger set with kgo.WithLogger.
	probe, err := kgo.NewClient(kgo.SeedBrokers(broker.Addr().String()), kgo.WithLogger(kgo.BasicLogger(io.Discard, kgo.LogLevelDebug, nil)))
	if err != nil {
		t.Fatal(err)
	}
	if probe.OptValue(kgo.WithLogger) == nil {
		t.Fatal("positive control: OptValue does not report a configured logger")
	}
	probe.Close()

	producer, err := NewProducer(cfg)
	if err != nil {
		t.Fatal(err)
	}
	producer.mu.Lock()
	client, err := producer.connect()
	producer.mu.Unlock()
	if err != nil {
		t.Fatal(err)
	}
	if logger := client.OptValue(kgo.WithLogger); logger != nil {
		t.Fatalf("the producer's client has a logger: %T", logger)
	}
	producer.Close()

	// Positive control: the capture sees a debug logger that writes to the process log.
	if out := captureProcessLog(t, func() {
		c, err := kgo.NewClient(kgo.SeedBrokers(broker.Addr().String()), kgo.WithLogger(kgo.BasicLogger(os.Stderr, kgo.LogLevelDebug, nil)))
		if err == nil {
			ctx, cancel := context.WithTimeout(context.Background(), time.Second)
			_ = c.Ping(ctx)
			cancel()
			c.Close()
		}
	}); out == "" {
		t.Fatal("positive control: a debug logger on stderr wrote nothing the capture saw")
	}

	var produceErr error
	out := captureProcessLog(t, func() {
		p, err := NewProducer(cfg)
		if err != nil {
			produceErr = err
			return
		}
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		produceErr = p.Produce(ctx, parityRecord(t))
		cancel()
		p.Close()
	})
	if !errors.Is(produceErr, ErrBrokerUnavailable) {
		t.Fatalf("produce to a non-Kafka listener: %v", produceErr)
	}
	if out != "" {
		t.Fatalf("one produce wrote %d bytes to the process log; the client logger must stay disabled", len(out))
	}
	if broker.accepted.Load() == 0 {
		t.Fatal("the produce never reached the listener, so the client had nothing to log")
	}
}

// F17: the configured mechanism is the one offered, and the SASL exchange carries exactly the
// configured user and password: PLAIN's initial response is NUL user NUL password, a SCRAM
// client-first message names the user and never holds the password.
func TestProducerSelectsSASLMechanism(t *testing.T) {
	for _, mechanism := range []string{"PLAIN", "SCRAM-SHA-256", "SCRAM-SHA-512"} {
		s := validSettings()
		s.SASLMechanism = mechanism
		cfg, err := NewConfig(s)
		if err != nil {
			t.Fatal(err)
		}
		m, err := saslMechanism(cfg)
		if err != nil || m == nil || m.Name() != mechanism {
			t.Fatalf("%s: %v %v", mechanism, m, err)
		}
		session, first, err := m.Authenticate(context.Background(), "kafka-0.kafka.svc")
		if err != nil || session == nil {
			t.Fatalf("%s: authenticate: %v", mechanism, err)
		}
		user, password := string(s.SASLUsername), sentinelPassword()
		if mechanism == "PLAIN" {
			if want := "\x00" + user + "\x00" + password; string(first) != want {
				t.Fatalf("PLAIN initial response is not NUL user NUL password (%d bytes, want %d)", len(first), len(want))
			}
			continue
		}
		if !strings.HasPrefix(string(first), "n,,n="+user+",r=") {
			t.Fatalf("%s client-first message does not name the configured user", mechanism)
		}
		if strings.Contains(string(first), password) {
			t.Fatalf("%s client-first message holds the password", mechanism)
		}
	}
	none := plaintextConfig(t, "127.0.0.1:9092")
	if m, err := saslMechanism(none); err != nil || m != nil {
		t.Fatalf("no mechanism configured: %v %v", m, err)
	}
	if _, err := NewProducer(Config{}); !errors.Is(err, ErrInvalidConfig) {
		t.Fatalf("zero configuration built a producer: %v", err)
	}
}
