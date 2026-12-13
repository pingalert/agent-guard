// Command kafka-publisher is the workload of the optional exec.events.kafka pack
//: it fans the committed outbox events of one tenant out to Kafka.
//
// The pack is off by default. Unless KAFKA_PUBLISHER_ENABLED is exactly "true" the process
// returns before it opens any socket. The transactional outbox stays canonical: this process
// only reads outbox_events and keeps its own delivery ledger (see internal/exec/kafka).
package main

import (
	"bytes"
	"context"
	"database/sql"
	"errors"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"syscall"
	"time"

	"github.com/pingalert/agent-guard/internal/adapters/secrets"
	"github.com/pingalert/agent-guard/internal/exec/kafka"
	"github.com/pingalert/agent-guard/internal/shared/tenancy"
	_ "github.com/lib/pq"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/promhttp"
)

var errDisabled = errors.New("publisher disabled")

const (
	discoverBatch = 100
	pollInterval  = time.Second
)

// Projected Kubernetes Secret files are the publisher's SecretProvider boundary. Only the
// names below are ever read.
type projectedSecrets struct{ dir string }

var _ secrets.SecretProvider = projectedSecrets{}

var secretNames = map[string]bool{"database-url": true, "sasl-username": true, "sasl-password": true, "ca.crt": true}

func (s projectedSecrets) Get(_ context.Context, name string) ([]byte, error) {
	if s.dir == "" || !secretNames[name] {
		return nil, errors.New("secret unavailable")
	}
	b, err := os.ReadFile(filepath.Join(s.dir, name)) // #nosec G304 -- name is one of the four constants in secretNames (checked above) under the configured secret dir
	if err != nil || len(bytes.TrimSpace(b)) == 0 {
		return nil, errors.New("secret unavailable")
	}
	return bytes.TrimSpace(b), nil
}

// present reports whether an optional secret file exists; a file that exists must be readable.
func (s projectedSecrets) present(name string) bool {
	if s.dir == "" || !secretNames[name] {
		return false
	}
	_, err := os.Stat(filepath.Join(s.dir, name))
	return err == nil
}

func validListenAddress(address string) bool {
	_, port, err := net.SplitHostPort(address)
	if err != nil {
		return false
	}
	number, err := strconv.Atoi(port)
	return err == nil && number >= 1 && number <= 65535
}

// run validates everything it can before it opens a socket: the pack flag, the configuration
// and the health address come first, then the database, then (on the first delivery) Kafka.
func run(ctx context.Context, getenv func(string) string) error {
	if getenv("KAFKA_PUBLISHER_ENABLED") != "true" {
		return errDisabled
	}
	provider := projectedSecrets{dir: getenv("KAFKA_PUBLISHER_SECRET_DIR")}
	if provider.dir == "" {
		return errors.New("secret directory not configured")
	}
	settings := kafka.Settings{
		TenantID:      getenv("KAFKA_PUBLISHER_TENANT_ID"),
		Brokers:       getenv("KAFKA_PUBLISHER_BROKERS"),
		TopicPrefix:   getenv("KAFKA_PUBLISHER_TOPIC_PREFIX"),
		Plaintext:     getenv("KAFKA_PUBLISHER_PLAINTEXT"),
		SASLMechanism: getenv("KAFKA_PUBLISHER_SASL_MECHANISM"),
	}
	if settings.SASLMechanism != "" {
		var err error
		if settings.SASLUsername, err = provider.Get(ctx, "sasl-username"); err != nil {
			return errors.New("broker credential unavailable")
		}
		if settings.SASLPassword, err = provider.Get(ctx, "sasl-password"); err != nil {
			return errors.New("broker credential unavailable")
		}
	}
	if provider.present("ca.crt") {
		ca, err := provider.Get(ctx, "ca.crt")
		if err != nil {
			return errors.New("broker CA unavailable")
		}
		settings.CACertPEM = ca
	}
	cfg, err := kafka.NewConfig(settings)
	if err != nil {
		return errors.New("invalid publisher configuration")
	}
	healthAddr := getenv("KAFKA_PUBLISHER_HEALTH_ADDR")
	if healthAddr != "" && !validListenAddress(healthAddr) {
		return errors.New("invalid health address")
	}
	ctx, err = tenancy.WithTenant(ctx, cfg.TenantID)
	if err != nil {
		return errors.New("invalid tenant scope")
	}
	dsn, err := provider.Get(ctx, "database-url")
	if err != nil {
		return errors.New("database credential unavailable")
	}
	db, err := sql.Open("postgres", string(dsn))
	if err != nil {
		return errors.New("database unavailable")
	}
	defer db.Close()
	if err := db.PingContext(ctx); err != nil {
		return errors.New("database unavailable")
	}
	producer, err := kafka.NewProducer(cfg)
	if err != nil {
		return errors.New("invalid publisher configuration")
	}
	defer producer.Close()
	registry := prometheus.NewRegistry()
	relay := kafka.Relay{Ledger: kafka.SQLLedger{DB: db}, Producer: producer, TopicPrefix: cfg.TopicPrefix, Metrics: kafka.NewMetrics(registry)}
	if healthAddr != "" {
		listener, err := net.Listen("tcp", healthAddr)
		if err != nil {
			return errors.New("health listener unavailable")
		}
		mux := http.NewServeMux()
		mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusOK) })
		mux.Handle("GET /metrics", promhttp.HandlerFor(registry, promhttp.HandlerOpts{}))
		server := &http.Server{Handler: mux, ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 10 * time.Second, WriteTimeout: 10 * time.Second, IdleTimeout: 30 * time.Second}
		go func() { _ = server.Serve(listener) }()
		defer server.Close()
	}
	ticker := time.NewTicker(pollInterval)
	defer ticker.Stop()
	for {
		if ctx.Err() != nil {
			return nil
		}
		// Fixed text only: a broker or database error may carry addresses or credentials.
		if _, err := relay.Cycle(ctx, discoverBatch); err != nil && ctx.Err() == nil {
			log.Print("kafka publisher cycle failed")
		}
		select {
		case <-ctx.Done():
			return nil
		case <-ticker.C:
		}
	}
}

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	if err := run(ctx, os.Getenv); err != nil {
		log.Fatal("kafka publisher unavailable")
	}
}
