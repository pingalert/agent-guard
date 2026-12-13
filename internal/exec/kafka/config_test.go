package kafka

import (
	"bytes"
	"errors"
	"fmt"
	"log"
	"strings"
	"testing"
)

// The sentinel is assembled at run time so the source holds no credential-shaped literal.
func sentinelPassword() string { return "kp" + strings.Repeat("-s3nt", 3) + "-pw" }

func validSettings() Settings {
	return Settings{TenantID: tenantA, Brokers: "kafka-0.kafka.svc:9093,kafka-1.kafka.svc:9093", TopicPrefix: prefix,
		SASLMechanism: "SCRAM-SHA-512", SASLUsername: []byte("publisher"), SASLPassword: []byte(sentinelPassword())}
}

// F17: unsafe or incomplete configuration is refused at boot, fail closed.
func TestConfigRejectsUnsafeSettings(t *testing.T) {
	cfg, err := NewConfig(validSettings())
	if err != nil {
		t.Fatalf("valid settings rejected: %v", err)
	}
	if !cfg.TLS || cfg.SASLMechanism != "SCRAM-SHA-512" || len(cfg.Brokers) != 2 || cfg.Brokers[0] != "kafka-0.kafka.svc:9093" || cfg.TopicPrefix != prefix || cfg.TenantID != tenantA {
		t.Fatalf("config: %v", cfg)
	}
	plain := Settings{TenantID: tenantA, Brokers: "127.0.0.1:9092", Plaintext: "true"}
	cfg, err = NewConfig(plain)
	if err != nil || cfg.TLS || cfg.TopicPrefix != "platform.events" || cfg.SASLMechanism != "" {
		t.Fatalf("plaintext without SASL rejected: %v %v", cfg, err)
	}
	if cfg, err = NewConfig(Settings{TenantID: tenantA, Brokers: "[::1]:9092,10.0.0.7:9092", Plaintext: "false"}); err != nil || !cfg.TLS {
		t.Fatalf("IP brokers with TLS rejected: %v", err)
	}
	// SASL without TLS is admitted for loopback address literals only (the local broker
	// of the kafka Compose profile requires SASL and has no TLS listener).
	for _, brokers := range []string{"127.0.0.1:19092", "[::1]:19092,127.0.0.1:19092", "127.8.9.10:9092"} {
		local := Settings{TenantID: tenantA, Brokers: brokers, Plaintext: "true", SASLMechanism: "PLAIN", SASLUsername: []byte("publisher"), SASLPassword: []byte(sentinelPassword())}
		if cfg, err = NewConfig(local); err != nil || cfg.TLS || cfg.SASLMechanism != "PLAIN" || string(cfg.password) != sentinelPassword() || string(cfg.username) != "publisher" {
			t.Fatalf("SASL over plaintext to loopback brokers %s rejected: %v %v", brokers, cfg, err)
		}
	}
	// Control for the 127.-prefix refusals below: the same names are valid brokers with TLS, so
	// their refusal without TLS is the loopback rule's, not the broker syntax check's.
	for _, brokers := range []string{"127.attacker.example:9092", "127.0.0.1.attacker.example:9092"} {
		s := validSettings()
		s.Brokers = brokers
		if cfg, err = NewConfig(s); err != nil || !cfg.TLS {
			t.Fatalf("broker %s with TLS rejected: %v", brokers, err)
		}
	}
	mutate := func(edit func(*Settings)) Settings {
		s := validSettings()
		edit(&s)
		return s
	}
	cases := map[string]Settings{
		"no tenant":                mutate(func(s *Settings) { s.TenantID = "" }),
		"malformed tenant":         mutate(func(s *Settings) { s.TenantID = "tenant-a" }),
		"no brokers":               mutate(func(s *Settings) { s.Brokers = "" }),
		"blank broker":             mutate(func(s *Settings) { s.Brokers = "kafka-0:9093,," }),
		"broker without port":      mutate(func(s *Settings) { s.Brokers = "kafka-0" }),
		"broker port zero":         mutate(func(s *Settings) { s.Brokers = "kafka-0:0" }),
		"broker port too large":    mutate(func(s *Settings) { s.Brokers = "kafka-0:65536" }),
		"broker port not a number": mutate(func(s *Settings) { s.Brokers = "kafka-0:kafka" }),
		"broker with scheme":       mutate(func(s *Settings) { s.Brokers = "kafka://kafka-0:9093" }),
		"broker with credentials":  mutate(func(s *Settings) { s.Brokers = "user:pw@kafka-0:9093" }),
		"broker with path":         mutate(func(s *Settings) { s.Brokers = "kafka-0:9093/x" }),
		"broker with space":        mutate(func(s *Settings) { s.Brokers = "kafka-0:9093, kafka-1:9093" }),
		"broker upper case":        mutate(func(s *Settings) { s.Brokers = "Kafka-0:9093" }),
		"duplicate broker":         mutate(func(s *Settings) { s.Brokers = "kafka-0:9093,kafka-0:9093" }),
		"too many brokers": mutate(func(s *Settings) {
			s.Brokers = strings.TrimSuffix(strings.Repeat("kafka-0:9093,", 1)+manyBrokers(64), ",")
		}),
		"bad topic prefix":                                mutate(func(s *Settings) { s.TopicPrefix = "Platform Events" }),
		"plaintext not a boolean":                         mutate(func(s *Settings) { s.Plaintext = "yes" }),
		"unknown mechanism":                               mutate(func(s *Settings) { s.SASLMechanism = "GSSAPI" }),
		"lower-case mechanism":                            mutate(func(s *Settings) { s.SASLMechanism = "plain" }),
		"SASL without TLS":                                mutate(func(s *Settings) { s.Plaintext = "true" }),
		"SASL without TLS, private address":               mutate(func(s *Settings) { s.Plaintext, s.Brokers = "true", "10.0.0.7:9092" }),
		"SASL without TLS, first broker only is loopback": mutate(func(s *Settings) { s.Plaintext, s.Brokers = "true", "127.0.0.1:9092,10.0.0.7:9092" }),
		"SASL without TLS, last broker only is loopback":  mutate(func(s *Settings) { s.Plaintext, s.Brokers = "true", "10.0.0.7:9092,127.0.0.1:9092" }),
		"SASL without TLS, localhost by name":             mutate(func(s *Settings) { s.Plaintext, s.Brokers = "true", "localhost:9092" }),
		"SASL without TLS, unspecified address":           mutate(func(s *Settings) { s.Plaintext, s.Brokers = "true", "0.0.0.0:9092" }),
		"SASL without TLS, link-local metadata address":   mutate(func(s *Settings) { s.Plaintext, s.Brokers = "true", "169.254.169.254:9092" }),
		// Loopback by prefix: a host name that only begins like a loopback
		// address is a name, resolved like any other, not a loopback literal.
		"SASL without TLS, host name with a 127. prefix":    mutate(func(s *Settings) { s.Plaintext, s.Brokers = "true", "127.attacker.example:9092" }),
		"SASL without TLS, loopback literal as a subdomain": mutate(func(s *Settings) { s.Plaintext, s.Brokers = "true", "127.0.0.1.attacker.example:9092" }),
		"SASL without username":                             mutate(func(s *Settings) { s.SASLUsername = nil }),
		"SASL without password":                             mutate(func(s *Settings) { s.SASLPassword = nil }),
		"credentials, no mechanism":                         mutate(func(s *Settings) { s.SASLMechanism = "" }),
		"CA is not PEM":                                     mutate(func(s *Settings) { s.CACertPEM = []byte("not a certificate") }),
		"CA without TLS":                                    {TenantID: tenantA, Brokers: "127.0.0.1:9092", Plaintext: "true", CACertPEM: []byte("x")},
	}
	for name, settings := range cases {
		t.Run(name, func(t *testing.T) {
			cfg, err := NewConfig(settings)
			if !errors.Is(err, ErrInvalidConfig) {
				t.Fatalf("accepted: %v %v", cfg, err)
			}
			if len(cfg.Brokers) != 0 || cfg.TenantID != "" {
				t.Fatalf("a rejected configuration must be empty: %v", cfg)
			}
			if strings.Contains(err.Error(), sentinelPassword()) || strings.Contains(err.Error(), "user:pw") {
				t.Fatalf("error echoes a configured value: %v", err)
			}
		})
	}
}

// loopbackOnly is exact: loopback IP literals only, never a host name, whatever it begins with.
func TestLoopbackOnlyIsExact(t *testing.T) {
	for _, brokers := range [][]string{{"127.0.0.1:9092"}, {"127.0.0.2:9092"}, {"127.255.255.254:9092"}, {"[::1]:9092"}, {"[::ffff:127.0.0.1]:9092"}, {"127.0.0.1:9092", "[::1]:9093"}} {
		if !loopbackOnly(brokers) {
			t.Fatalf("loopback literals %v refused", brokers)
		}
	}
	for _, brokers := range [][]string{nil, {}, {"localhost:9092"}, {"127.attacker.example:9092"}, {"127.0.0.1.attacker.example:9092"}, {"127.1:9092"},
		{"127.0.0.1"}, {"128.0.0.1:9092"}, {"10.0.0.7:9092"}, {"[::]:9092"}, {"0.0.0.0:9092"}, {"127.0.0.1:9092", "127.attacker.example:9092"}} {
		if loopbackOnly(brokers) {
			t.Fatalf("%v accepted as loopback only", brokers)
		}
	}
}

func manyBrokers(n int) string {
	var b strings.Builder
	for i := 0; i < n; i++ {
		fmt.Fprintf(&b, "kafka-%d:9093,", i+1)
	}
	return b.String()
}

// F18: no formatting verb, error or log line carries a secret value.
func TestSecretsNeverLogged(t *testing.T) {
	var logged bytes.Buffer
	previous := log.Writer()
	log.SetOutput(&logged)
	defer log.SetOutput(previous)
	cfg, err := NewConfig(validSettings())
	if err != nil {
		t.Fatal(err)
	}
	rendered := fmt.Sprintf("%v|%+v|%#v|%s|%v|%+v|%#v|%s|%q", cfg, cfg, cfg, cfg, &cfg, &cfg, &cfg, &cfg, cfg)
	log.Printf("config %v %+v", cfg, &cfg)
	// The producer is built (no socket is opened until it is used) and closed again.
	producer, err := NewProducer(cfg)
	if err != nil {
		t.Fatal(err)
	}
	rendered += fmt.Sprintf("|%v|%+v", producer, producer)
	producer.Close()
	for _, text := range []string{rendered, logged.String()} {
		if strings.Contains(text, sentinelPassword()) || strings.Contains(text, fmt.Sprint([]byte(sentinelPassword()))) {
			t.Fatalf("secret rendered: %s", text)
		}
		if strings.Contains(text, "publisher") && strings.Contains(text, "SASLUsername") {
			t.Fatalf("username rendered: %s", text)
		}
	}
	if !strings.Contains(rendered, "kafka-0.kafka.svc:9093") {
		t.Fatalf("the redacted form should still name the brokers: %s", rendered)
	}
}
