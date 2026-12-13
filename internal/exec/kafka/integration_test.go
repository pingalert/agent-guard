//go:build integration

package kafka

import (
	"bytes"
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	platformv1 "github.com/pingalert/agent-guard/gen/go/platform/v1"
	"github.com/pingalert/agent-guard/internal/shared/audit"
	"github.com/pingalert/agent-guard/internal/shared/contracts"
	"github.com/pingalert/agent-guard/internal/shared/events"
	"github.com/pingalert/agent-guard/internal/shared/tenancy"
	"github.com/pingalert/agent-guard/internal/shared/testkit"
	"github.com/lib/pq"
	"github.com/testcontainers/testcontainers-go"
	"github.com/testcontainers/testcontainers-go/wait"
	"github.com/twmb/franz-go/pkg/kerr"
	"github.com/twmb/franz-go/pkg/kgo"
	"github.com/twmb/franz-go/pkg/sasl/plain"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/structpb"
)

const postgresImage = "docker.io/library/postgres:18.6@sha256:4ef4dbc939d61acea57712655ddb4b4ab27419c913f94cca0cd57cb3ea3c2280"

var (
	baseMigrations = []string{"0001_tenancy.up.sql", "0003_audit_events.up.sql", "0004_outbox.up.sql"}
	ledgerFile     = "0015_outbox_sink_deliveries.up.sql"
)

type database struct{ admin, app *sql.DB }

var (
	sharedMu       sync.Mutex
	sharedDB       *database
	sharedBroker   string
	sharedKafka    *localBroker
	sharedKafkaErr error // a broker that failed to start is not started again for the next test
	sharedCleanup  []func()
)

func TestMain(m *testing.M) {
	code := m.Run()
	for i := len(sharedCleanup) - 1; i >= 0; i-- {
		sharedCleanup[i]()
	}
	os.Exit(code)
}

// startPostgres runs PostgreSQL 18.6 with the P0 tenancy, audit and outbox migrations and,
// when withLedger, the pack's unregistered ledger migration applied directly.
func startPostgres(withLedger bool) (*database, func(), error) {
	ctx := context.Background()
	password := randomHex(16) // generated per run: no fixture password is committed
	c, err := testcontainers.GenericContainer(ctx, testcontainers.GenericContainerRequest{ContainerRequest: testcontainers.ContainerRequest{
		Image: postgresImage, ExposedPorts: []string{"5432/tcp"}, Env: map[string]string{"POSTGRES_PASSWORD": password, "POSTGRES_DB": "outbox"},
		WaitingFor: wait.ForLog("database system is ready to accept connections").WithOccurrence(2).WithStartupTimeout(120 * time.Second)}, Started: true})
	if err != nil {
		return nil, nil, err
	}
	var handles []*sql.DB
	stop := func() {
		for _, db := range handles {
			_ = db.Close()
		}
		_ = c.Terminate(context.Background())
	}
	host, err := c.Host(ctx)
	if err != nil {
		stop()
		return nil, nil, err
	}
	if host == "localhost" {
		host = "127.0.0.1"
	}
	port, err := c.MappedPort(ctx, "5432/tcp")
	if err != nil {
		stop()
		return nil, nil, err
	}
	open := func(user, pass string) (*sql.DB, error) {
		u := &url.URL{Scheme: "postgres", User: url.UserPassword(user, pass), Host: net.JoinHostPort(host, port.Port()), Path: "/outbox", RawQuery: "sslmode=disable"}
		db, err := sql.Open("postgres", u.String())
		if err != nil {
			return nil, err
		}
		handles = append(handles, db)
		deadline := time.Now().Add(30 * time.Second)
		for {
			if err = db.Ping(); err == nil || time.Now().After(deadline) {
				return db, err
			}
			time.Sleep(200 * time.Millisecond)
		}
	}
	admin, err := open("postgres", password)
	if err != nil {
		stop()
		return nil, nil, err
	}
	files := append([]string(nil), baseMigrations...)
	if withLedger {
		files = append(files, ledgerFile)
	}
	for _, file := range files {
		body, err := os.ReadFile("../../../migrations/" + file)
		if err == nil {
			_, err = admin.Exec(string(body))
		}
		if err != nil {
			stop()
			return nil, nil, fmt.Errorf("migration %s: %w", file, err)
		}
	}
	appPassword := randomHex(16)
	for _, statement := range []string{"ALTER ROLE tenancy_app WITH LOGIN PASSWORD '" + appPassword + "'", "GRANT CONNECT ON DATABASE outbox TO tenancy_app"} {
		if _, err := admin.Exec(statement); err != nil {
			stop()
			return nil, nil, err
		}
	}
	app, err := open("tenancy_app", appPassword)
	if err != nil {
		stop()
		return nil, nil, err
	}
	var bypass, super bool
	if err := app.QueryRow("SELECT rolbypassrls, rolsuper FROM pg_roles WHERE rolname = current_user").Scan(&bypass, &super); err != nil || bypass || super {
		stop()
		return nil, nil, fmt.Errorf("application role bypasses RLS: %v", err)
	}
	return &database{admin: admin, app: app}, stop, nil
}

func freePort() (string, error) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return "", err
	}
	defer l.Close()
	_, port, err := net.SplitHostPort(l.Addr().String())
	return port, err
}

// The broker of these tests is the `kafka` profile of the committed local Compose file itself
// (deploy/local/docker-compose.yml), started with `docker compose` under a random project name:
// the service's own start command, its SASL listener and its healthcheck are what runs. The
// password is generated per run and the port is a free one, so parallel runs do
// not collide.
const (
	composeFile = "../../../deploy/local/docker-compose.yml"
	kafkaUser   = "publisher" // the one user of the local broker (deploy/local/docker-compose.yml)
	clientFile  = "/tmp/kafka-client.properties"
)

func randomHex(n int) string {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	return hex.EncodeToString(b)
}

// localBroker is one Compose project running the kafka profile.
type localBroker struct {
	project, port, password string
	env                     []string
	files                   []string
}

// newLocalBroker prepares a project: the process environment without any inherited
// LOCAL_KAFKA_* value, throwaway values for the variables of services these tests never start
// (Compose interpolates every service), and the given password setting. A test-only override
// adds the dockertest.sh session label, so the wrapper removes the container even when the run
// is killed; it changes nothing the broker reads.
func newLocalBroker(dir string, password ...string) (*localBroker, error) {
	base, err := filepath.Abs(composeFile)
	if err != nil {
		return nil, err
	}
	port, err := freePort()
	if err != nil {
		return nil, err
	}
	b := &localBroker{project: "p6kafka-" + randomHex(4), port: port, files: []string{"-f", base}}
	if session := os.Getenv("TESTCONTAINERS_SESSION_ID"); session != "" {
		override := filepath.Join(dir, b.project+"-labels.yml")
		if err := os.WriteFile(override, []byte("services:\n  kafka:\n    labels:\n      org.testcontainers.sessionId: \""+session+"\"\n"), 0o600); err != nil {
			return nil, err
		}
		b.files = append(b.files, "-f", override)
	}
	for _, kv := range os.Environ() {
		if !strings.HasPrefix(kv, "LOCAL_KAFKA_") && !strings.HasPrefix(kv, "COMPOSE_") {
			b.env = append(b.env, kv)
		}
	}
	b.env = append(b.env, "LOCAL_POSTGRES_PASSWORD="+randomHex(16), "LOCAL_VALKEY_PASSWORD="+randomHex(16), "LOCAL_CLICKHOUSE_PASSWORD="+randomHex(16),
		"LOCAL_GO_SOURCE_SHA256="+strings.Repeat("0", 64), "LOCAL_UI_SOURCE_SHA256="+strings.Repeat("0", 64), "LOCAL_KAFKA_PORT="+port)
	if len(password) == 1 {
		b.password = password[0]
		b.env = append(b.env, "LOCAL_KAFKA_PASSWORD="+password[0])
	}
	return b, nil
}

func (b *localBroker) address() string { return "127.0.0.1:" + b.port }

func (b *localBroker) compose(timeout time.Duration, args ...string) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, "docker", append(append(append([]string{"compose", "-p", b.project}, b.files...), "--profile", "kafka"), args...)...)
	cmd.Env = b.env
	out, err := cmd.CombinedOutput()
	return strings.TrimSpace(string(out)), err
}

// up starts the service and waits until its own healthcheck passes: the healthcheck
// authenticates with the client file the start command wrote, so healthy means SASL works.
func (b *localBroker) up() (string, error) { return b.upWithin(200) }

// upWithin bounds the wait for a healthy service (seconds). A broker that must refuse to start
// needs no long wait: it has exited, or it is still running and the refusal failed.
func (b *localBroker) upWithin(seconds int) (string, error) {
	return b.compose(5*time.Minute, "up", "-d", "--wait", "--wait-timeout", fmt.Sprint(seconds), "kafka")
}

// down removes exactly this project (containers, networks, volumes).
func (b *localBroker) down() {
	_, _ = b.compose(2*time.Minute, "down", "-v", "--timeout", "5")
}

// state returns "<state>|<exit code>" of the project's kafka container.
func (b *localBroker) state() (string, error) {
	return b.compose(time.Minute, "ps", "-a", "--format", "{{.Service}}|{{.State}}|{{.ExitCode}}")
}

func (b *localBroker) logs() (string, error) {
	return b.compose(time.Minute, "logs", "--no-color", "kafka")
}

// startKafka runs the pinned Apache Kafka 4.3.1 image as the Compose profile defines it, with
// a generated password. Topics are never auto-created: the publisher must not depend on it.
func startKafka(dir string) (*localBroker, error) {
	var last error
	for attempt := 0; attempt < 3; attempt++ { // a free port can be taken between the probe and the bind
		b, err := newLocalBroker(dir, randomHex(16))
		if err != nil {
			return nil, err
		}
		out, err := b.up()
		if err == nil {
			return b, nil
		}
		last = fmt.Errorf("docker compose up kafka: %w: %s", err, out)
		b.down()
		if !strings.Contains(out, "port is already allocated") && !strings.Contains(out, "address already in use") {
			break
		}
	}
	return nil, last
}

// dbFixture is the shared PostgreSQL with the pack's ledger applied; it starts no broker.
func dbFixture(t *testing.T) *database {
	t.Helper()
	sharedMu.Lock()
	defer sharedMu.Unlock()
	if sharedDB == nil {
		db, stop, err := startPostgres(true)
		if err != nil {
			t.Fatal(err)
		}
		sharedDB = db
		sharedCleanup = append(sharedCleanup, stop)
	}
	return sharedDB
}

// fixture is the shared PostgreSQL plus the shared Kafka 4.3.1 broker.
func fixture(t *testing.T) (*database, string) {
	t.Helper()
	db := dbFixture(t)
	sharedMu.Lock()
	defer sharedMu.Unlock()
	if sharedKafkaErr != nil {
		t.Fatalf("the local broker did not start: %v", sharedKafkaErr)
	}
	if sharedKafka == nil {
		dir, err := os.MkdirTemp("", "p6kafka-compose-")
		if err != nil {
			t.Fatal(err)
		}
		sharedCleanup = append(sharedCleanup, func() { _ = os.RemoveAll(dir) })
		b, err := startKafka(dir)
		if err != nil {
			sharedKafkaErr = err
			t.Fatalf("the local broker did not start: %v", err)
		}
		sharedKafka, sharedBroker = b, b.address()
		sharedCleanup = append(sharedCleanup, b.down)
		out, err := kafkaExec("/opt/kafka/bin/kafka-topics.sh", "--version")
		if err != nil || !strings.HasPrefix(strings.TrimSpace(out), "4.3.1") {
			t.Fatalf("broker is not Kafka 4.3.1: %q %v", out, err)
		}
		image, err := b.compose(time.Minute, "ps", "--format", "{{.Image}}")
		if err != nil || image != kafkaImage {
			t.Fatalf("the Compose profile does not run the pinned image: %q %v", image, err)
		}
		t.Logf("Kafka fixture: Compose profile kafka, %s (%s) at %s, SASL/PLAIN with a generated password", kafkaImage, strings.TrimSpace(out), sharedBroker)
	}
	return db, sharedBroker
}

// kafkaExec runs a command inside the shared broker's container.
func kafkaExec(cmd ...string) (string, error) {
	return sharedKafka.compose(90*time.Second, append([]string{"exec", "-T", "kafka"}, cmd...)...)
}

// kafkaTopics runs the admin CLI inside the container, authenticated with the client file the
// broker's start command wrote.
func kafkaTopics(args ...string) (string, error) {
	return kafkaExec(append([]string{"/opt/kafka/bin/kafka-topics.sh", "--bootstrap-server", sharedBroker, "--command-config", clientFile}, args...)...)
}

func createTopic(t *testing.T, topic string) {
	t.Helper()
	if out, err := kafkaTopics("--create", "--topic", topic, "--partitions", "3", "--replication-factor", "1"); err != nil {
		t.Fatalf("create topic: %v %s", err, out)
	}
}

// Every test uses its own tenants and topic prefix, so the shared broker and database carry
// no state from one test into another.
var tenantSeq int

func newTenant() string {
	sharedMu.Lock()
	defer sharedMu.Unlock()
	tenantSeq++
	return fmt.Sprintf("01999999-0000-7000-8000-0000%08d", tenantSeq)
}

var eventSeq int

func newEventID() string {
	sharedMu.Lock()
	defer sharedMu.Unlock()
	eventSeq++
	return fmt.Sprintf("01999999-1111-7000-8000-0000%08d", eventSeq)
}

func boundTx(t *testing.T, db *sql.DB, tenant string) (context.Context, *sql.Tx) {
	t.Helper()
	ctx := scoped(t, tenant)
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = tx.Rollback() })
	if err := tenancy.BindTx(ctx, tx); err != nil {
		t.Fatal(err)
	}
	return ctx, tx
}

func outboxEvent(t *testing.T, tenant, id string) *platformv1.PlatformCloudEventV1 {
	t.Helper()
	data, err := structpb.NewStruct(map[string]any{"name": "a<b&c", "state": "created", "nested": map[string]any{"z": "1", "a": "2"}})
	if err != nil {
		t.Fatal(err)
	}
	return &platformv1.PlatformCloudEventV1{Specversion: "1.0", Id: id, Tenantid: tenant, Source: "urn:pingalert:agentguard:kafka-pack-test", Type: "platform.event.created",
		Subject: "dataset/" + id, Time: "2026-09-27T00:00:00Z", Datacontenttype: "application/json", Dataschema: "https://schemas.agentguard.pingalert.io/v1/event.json",
		Idempotencykey: "key-" + id, Traceparent: "00-11111111111111111111111111111111-2222222222222222-01", Data: data}
}

// addOutbox writes the audit row and the outbox event in one tenant-bound transaction, as
// every product write path does, and leaves the commit to the caller.
func addOutbox(t *testing.T, db *sql.DB, tenant, id string) *sql.Tx {
	t.Helper()
	ctx, tx := boundTx(t, db, tenant)
	if _, err := (audit.AuditWriter{}).AppendTx(ctx, tx, audit.Event{Actor: "kafka-pack-test", Action: "event.create", Resource: "object", Outcome: "allowed"}); err != nil {
		t.Fatal(err)
	}
	if err := (events.OutboxWriter{}).AddTx(ctx, tx, outboxEvent(t, tenant, id)); err != nil {
		t.Fatal(err)
	}
	return tx
}

// enqueueSubject commits one outbox event of the given subject (the record key is tenant/subject).
func enqueueSubject(t *testing.T, db *sql.DB, tenant, subject string) string {
	t.Helper()
	id := newEventID()
	ctx, tx := boundTx(t, db, tenant)
	if _, err := (audit.AuditWriter{}).AppendTx(ctx, tx, audit.Event{Actor: "kafka-pack-test", Action: "event.create", Resource: "object", Outcome: "allowed"}); err != nil {
		t.Fatal(err)
	}
	event := outboxEvent(t, tenant, id)
	event.Subject = subject
	if err := (events.OutboxWriter{}).AddTx(ctx, tx, event); err != nil {
		t.Fatal(err)
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
	return id
}

func enqueue(t *testing.T, db *sql.DB, tenant string) string {
	t.Helper()
	id := newEventID()
	if err := addOutbox(t, db, tenant, id).Commit(); err != nil {
		t.Fatal(err)
	}
	return id
}

// storedEventOf reads the canonical outbox payload back (admin connection, test only).
func storedEventOf(t *testing.T, db *database, id string) *platformv1.PlatformCloudEventV1 {
	t.Helper()
	var payload string
	if err := db.admin.QueryRow("SELECT payload::text FROM outbox_events WHERE id=$1", id).Scan(&payload); err != nil {
		t.Fatal(err)
	}
	event, err := contracts.ParseCloudEventJSON([]byte(payload))
	if err != nil {
		t.Fatal(err)
	}
	return event
}

type ledgerRow struct {
	State, Reason string
	Attempts      int
	Settled       bool
}

func ledgerOf(t *testing.T, db *database, id string) (ledgerRow, bool) {
	t.Helper()
	var row ledgerRow
	err := db.admin.QueryRow("SELECT state, reason, attempts, settled_at IS NOT NULL FROM outbox_sink_deliveries WHERE sink='kafka' AND outbox_id=$1", id).Scan(&row.State, &row.Reason, &row.Attempts, &row.Settled)
	if errors.Is(err, sql.ErrNoRows) {
		return row, false
	}
	if err != nil {
		t.Fatal(err)
	}
	return row, true
}

// ledgerOfTenant reads one tenant's delivery row (the same outbox id may exist under two tenants).
func ledgerOfTenant(t *testing.T, db *database, tenant, id string) (ledgerRow, bool) {
	t.Helper()
	var row ledgerRow
	err := db.admin.QueryRow("SELECT state, reason, attempts, settled_at IS NOT NULL FROM outbox_sink_deliveries WHERE tenant_id=$1 AND sink='kafka' AND outbox_id=$2", tenant, id).Scan(&row.State, &row.Reason, &row.Attempts, &row.Settled)
	if errors.Is(err, sql.ErrNoRows) {
		return row, false
	}
	if err != nil {
		t.Fatal(err)
	}
	return row, true
}

// makeDue clears the retry delay of a tenant's pending deliveries (the tests do not wait out
// the backoff). It runs as the application role under the tenant's own scope.
func makeDue(t *testing.T, db *database, tenant string) {
	t.Helper()
	ctx, tx := boundTx(t, db.app, tenant)
	if _, err := tx.ExecContext(ctx, "UPDATE outbox_sink_deliveries SET available_at = now() - interval '1 second' WHERE sink='kafka' AND state='pending'"); err != nil {
		t.Fatal(err)
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
}

// realProducer is the publisher's own producer, authenticating to the local broker with the
// run's generated credential (SASL/PLAIN over the loopback listener).
func realProducer(t *testing.T, tenant, topicPrefix string, brokers ...string) *KafkaProducer {
	t.Helper()
	return producerWith(t, Settings{TenantID: tenant, Brokers: strings.Join(brokers, ","), TopicPrefix: topicPrefix, Plaintext: "true",
		SASLMechanism: "PLAIN", SASLUsername: []byte(kafkaUser), SASLPassword: []byte(sharedKafka.password)})
}

func producerWith(t *testing.T, settings Settings) *KafkaProducer {
	t.Helper()
	cfg, err := NewConfig(settings)
	if err != nil {
		t.Fatal(err)
	}
	producer, err := NewProducer(cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(producer.Close)
	return producer
}

func relayFor(db *database, producer Producer, topicPrefix string) Relay {
	return Relay{Ledger: SQLLedger{DB: db.app}, Producer: producer, TopicPrefix: topicPrefix, Timeout: 10 * time.Second, Metrics: testMetrics()}
}

// consume reads a topic from its start until it has want records or the timeout passes, then
// keeps reading briefly so an unexpected extra record is seen too.
func consume(t *testing.T, topic string, want int) []Record {
	t.Helper()
	client, err := kgo.NewClient(kgo.SeedBrokers(sharedBroker), kgo.SASL(plain.Auth{User: kafkaUser, Pass: sharedKafka.password}.AsMechanism()),
		kgo.ConsumeTopics(topic), kgo.ConsumeResetOffset(kgo.NewOffset().AtStart()))
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	var records []Record
	deadline := time.Now().Add(60 * time.Second)
	for time.Now().Before(deadline) {
		wait := 2 * time.Second
		if len(records) < want {
			wait = 10 * time.Second
		}
		ctx, cancel := context.WithTimeout(context.Background(), wait)
		fetches := client.PollFetches(ctx)
		cancel()
		got := 0
		fetches.EachRecord(func(r *kgo.Record) {
			record := Record{Topic: r.Topic, Key: r.Key, Value: r.Value}
			for _, h := range r.Headers {
				record.Headers = append(record.Headers, Header{Key: h.Key, Value: h.Value})
			}
			records = append(records, record)
			got++
		})
		if len(records) >= want && got == 0 {
			break
		}
	}
	if len(records) != want {
		t.Fatalf("topic %s holds %d records, want %d", topic, len(records), want)
	}
	return records
}

// consumerLedger is the durable consumer-side deduper: the P0 consumer_events table, unique
// on (tenant_id, idempotency_key), written under the consumer's own tenant scope.
type consumerLedger struct{ db *sql.DB }

func (c consumerLedger) FirstSeen(ctx context.Context, tenant, key, eventID string) (bool, error) {
	ctx, err := tenancy.WithTenant(ctx, tenant)
	if err != nil {
		return false, err
	}
	tx, err := c.db.BeginTx(ctx, nil)
	if err != nil {
		return false, err
	}
	defer tx.Rollback()
	if err := tenancy.BindTx(ctx, tx); err != nil {
		return false, err
	}
	result, err := tx.ExecContext(ctx, "INSERT INTO consumer_events (tenant_id,idempotency_key,event_id) VALUES ($1,$2,$3) ON CONFLICT (tenant_id,idempotency_key) DO NOTHING", tenant, key, eventID)
	if err != nil {
		return false, err
	}
	n, err := result.RowsAffected()
	if err != nil {
		return false, err
	}
	return n == 1, tx.Commit()
}

// F13: a committed outbox event reaches a Kafka 4.3.1 consumer with payload parity.
func TestCommittedOutboxEventReachesKafkaConsumerWithParity(t *testing.T) {
	testkit.RequireLocalCompose(t)
	db, broker := fixture(t)
	tenant, topicPrefix := newTenant(), "parity.events"
	createTopic(t, Topic(topicPrefix, tenant))
	id := enqueue(t, db.app, tenant)
	stored := storedEventOf(t, db, id)
	relay := relayFor(db, realProducer(t, tenant, topicPrefix, broker), topicPrefix)
	ctx := scoped(t, tenant)
	if settled, err := relay.Cycle(ctx, 10); err != nil || settled != 1 {
		t.Fatalf("cycle: %d %v", settled, err)
	}
	records := consume(t, Topic(topicPrefix, tenant), 1)
	record := records[0]
	want, err := Encode(topicPrefix, tenant, stored)
	if err != nil {
		t.Fatal(err)
	}
	if record.Topic != want.Topic || !bytes.Equal(record.Key, want.Key) || !bytes.Equal(record.Value, want.Value) || len(record.Headers) != len(want.Headers) {
		t.Fatalf("consumed record differs from the outbox event:\n key %s\n value %s", record.Key, record.Value)
	}
	headers := map[string]string{}
	for i, h := range record.Headers {
		if h.Key != want.Headers[i].Key || !bytes.Equal(h.Value, want.Headers[i].Value) {
			t.Fatalf("header %s differs", h.Key)
		}
		headers[h.Key] = string(h.Value)
	}
	if headers[HeaderTenant] != tenant || headers[HeaderIdempotencyKey] != "outbox:"+id || headers[HeaderID] != id || string(record.Key) != tenant+"/dataset/"+id {
		t.Fatalf("tenant, key and idempotency key: %v %s", headers, record.Key)
	}
	parsed, err := contracts.ParseCloudEventJSON(record.Value)
	if err != nil || !proto.Equal(parsed, stored) {
		t.Fatalf("the Kafka value is not the committed outbox payload: %v", err)
	}
	if got := parsed.Data.AsMap()["name"]; got != "a<b&c" {
		t.Fatalf("payload data: %v", got)
	}
	receiver := Receiver{TopicPrefix: topicPrefix, TenantID: tenant, Dedup: consumerLedger{db.app}}
	event, first, err := receiver.Handle(context.Background(), record)
	if err != nil || !first || !proto.Equal(event, stored) {
		t.Fatalf("consumer: %v %v", first, err)
	}
	row, ok := ledgerOf(t, db, id)
	if !ok || row.State != "delivered" || !row.Settled || row.Attempts != 0 || row.Reason != "" {
		t.Fatalf("ledger: %+v %v", row, ok)
	}
	// The outbox stays canonical: Kafka delivery does not move the outbox's own cursor.
	var published sql.NullTime
	var attempts int
	if err := db.admin.QueryRow("SELECT published_at, attempts FROM outbox_events WHERE id=$1", id).Scan(&published, &attempts); err != nil || published.Valid || attempts != 0 {
		t.Fatalf("the relay moved the outbox cursor: %v %d %v", published, attempts, err)
	}
	// Idle afterwards: nothing is produced twice.
	if settled, err := relay.Cycle(ctx, 10); err != nil || settled != 0 {
		t.Fatalf("second cycle: %d %v", settled, err)
	}
	consume(t, Topic(topicPrefix, tenant), 1)
	if sample(t, relay.Metrics, "exec_events_kafka_deliveries_total", "outcome", "delivered") != 1 {
		t.Fatal("delivery not counted")
	}
}

// F12: only committed outbox rows are discovered and produced.
func TestUncommittedOutboxRowIsNotDelivered(t *testing.T) {
	testkit.RequireLocalCompose(t)
	db, broker := fixture(t)
	tenant, topicPrefix := newTenant(), "committed.events"
	createTopic(t, Topic(topicPrefix, tenant))
	relay := relayFor(db, realProducer(t, tenant, topicPrefix, broker), topicPrefix)
	ctx := scoped(t, tenant)
	// A rolled-back write leaves nothing behind. (The audit chain serialises a tenant's
	// writers, so the two transactions of this test run one after the other.)
	rolledBack := newEventID()
	if err := addOutbox(t, db.app, tenant, rolledBack).Rollback(); err != nil {
		t.Fatal(err)
	}
	id := newEventID()
	tx := addOutbox(t, db.app, tenant, id)
	if settled, err := relay.Cycle(ctx, 10); err != nil || settled != 0 {
		t.Fatalf("an uncommitted row was handled: %d %v", settled, err)
	}
	if _, ok := ledgerOf(t, db, id); ok {
		t.Fatal("an uncommitted row was discovered")
	}
	consume(t, Topic(topicPrefix, tenant), 0)
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
	if settled, err := relay.Cycle(ctx, 10); err != nil || settled != 1 {
		t.Fatalf("committed row: %d %v", settled, err)
	}
	records := consume(t, Topic(topicPrefix, tenant), 1)
	if event, _, err := Decode(topicPrefix, tenant, records[0]); err != nil || event.Id != id {
		t.Fatalf("delivered event: %v", err)
	}
	if _, ok := ledgerOf(t, db, rolledBack); ok {
		t.Fatal("a rolled-back event was discovered")
	}
}

// ackLost produces to the broker and then reports a failure, as a crash between the broker
// acknowledgement and the ledger commit would.
type ackLost struct {
	inner Producer
	lose  int
}

func (p *ackLost) Produce(ctx context.Context, r Record) error {
	if err := p.inner.Produce(ctx, r); err != nil {
		return err
	}
	if p.lose > 0 {
		p.lose--
		return ErrBrokerUnavailable
	}
	return nil
}
func (p *ackLost) Close() {}

// F7: at-least-once delivery really duplicates a record, and the consumer deduplicates it on
// the idempotency key derived from the outbox event id, durably.
func TestDuplicateDeliveryIsDeduplicated(t *testing.T) {
	testkit.RequireLocalCompose(t)
	db, broker := fixture(t)
	tenant, topicPrefix := newTenant(), "duplicate.events"
	createTopic(t, Topic(topicPrefix, tenant))
	id := enqueue(t, db.app, tenant)
	relay := relayFor(db, &ackLost{inner: realProducer(t, tenant, topicPrefix, broker), lose: 1}, topicPrefix)
	ctx := scoped(t, tenant)
	if _, err := relay.Cycle(ctx, 10); !errors.Is(err, ErrBrokerUnavailable) {
		t.Fatalf("lost acknowledgement: %v", err)
	}
	if row, _ := ledgerOf(t, db, id); row.State != "pending" || row.Attempts != 1 || row.Reason != ReasonBrokerUnavailable {
		t.Fatalf("after the lost acknowledgement: %+v", row)
	}
	// Not due yet: the retry waits for its backoff.
	if settled, err := relay.Cycle(ctx, 10); err != nil || settled != 0 {
		t.Fatalf("retry before its backoff: %d %v", settled, err)
	}
	makeDue(t, db, tenant)
	if settled, err := relay.Cycle(ctx, 10); err != nil || settled != 1 {
		t.Fatalf("redelivery: %d %v", settled, err)
	}
	records := consume(t, Topic(topicPrefix, tenant), 2)
	if !bytes.Equal(records[0].Key, records[1].Key) || !bytes.Equal(records[0].Value, records[1].Value) {
		t.Fatal("a redelivery must be byte-identical")
	}
	receiver := Receiver{TopicPrefix: topicPrefix, TenantID: tenant, Dedup: consumerLedger{db.app}}
	var visible int
	for _, record := range records {
		event, first, err := receiver.Handle(context.Background(), record)
		if err != nil || event.Id != id {
			t.Fatal(err)
		}
		if first {
			visible++
		}
	}
	// A restarted consumer has no memory; only the durable row counts.
	restarted := Receiver{TopicPrefix: topicPrefix, TenantID: tenant, Dedup: consumerLedger{db.app}}
	if _, first, err := restarted.Handle(context.Background(), records[0]); err != nil || first {
		t.Fatalf("restarted consumer saw the event again: %v %v", first, err)
	}
	var rows int
	if err := db.admin.QueryRow("SELECT count(*) FROM consumer_events WHERE tenant_id=$1 AND idempotency_key=$2 AND event_id=$3", tenant, "outbox:"+id, id).Scan(&rows); err != nil {
		t.Fatal(err)
	}
	if visible != 1 || rows != 1 {
		t.Fatalf("duplicate visible: visible=%d rows=%d", visible, rows)
	}
	if row, _ := ledgerOf(t, db, id); row.State != "delivered" || row.Attempts != 1 {
		t.Fatalf("ledger after redelivery: %+v", row)
	}
}

type outboxRow struct {
	ID, Payload, LastError string
	Attempts               int
	Available              time.Time
	Published              sql.NullTime
	Poisoned               bool
}

func outboxRows(t *testing.T, db *database, tenant string) []outboxRow {
	t.Helper()
	rows, err := db.admin.Query("SELECT id::text, payload::text, last_error, attempts, available_at, published_at, poisoned FROM outbox_events WHERE tenant_id=$1 ORDER BY id", tenant)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	var out []outboxRow
	for rows.Next() {
		var r outboxRow
		if err := rows.Scan(&r.ID, &r.Payload, &r.LastError, &r.Attempts, &r.Available, &r.Published, &r.Poisoned); err != nil {
			t.Fatal(err)
		}
		out = append(out, r)
	}
	return out
}

func sameRows(a, b []outboxRow) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i].ID != b[i].ID || a[i].Payload != b[i].Payload || a[i].LastError != b[i].LastError || a[i].Attempts != b[i].Attempts ||
			!a[i].Available.Equal(b[i].Available) || a[i].Published.Valid != b[i].Published.Valid || !a[i].Published.Time.Equal(b[i].Published.Time) || a[i].Poisoned != b[i].Poisoned {
			return false
		}
	}
	return true
}

// blockingProducer signals when its first produce starts and holds it until released; it
// stands in for a broker that is slow to acknowledge.
type blockingProducer struct {
	once             *sync.Once
	entered, release chan struct{}
}

func (p blockingProducer) Produce(context.Context, Record) error {
	p.once.Do(func() { close(p.entered) })
	<-p.release
	return nil
}
func (blockingProducer) Close() {}

// F8/F9: a Kafka outage neither delays HTTPS delivery nor moves the outbox's
// published_at cursor, the relay never writes or locks outbox_events, and Kafka catches up
// once the broker is back.
func TestKafkaOutageDoesNotDelayHTTPSDelivery(t *testing.T) {
	testkit.RequireLocalCompose(t)
	db, broker := fixture(t)
	tenant, topicPrefix := newTenant(), "outage.events"
	createTopic(t, Topic(topicPrefix, tenant))
	first, second := enqueue(t, db.app, tenant), enqueue(t, db.app, tenant)
	ctx := scoped(t, tenant)

	// The broker is down: nothing listens on this address.
	deadPort, err := freePort()
	if err != nil {
		t.Fatal(err)
	}
	down := relayFor(db, realProducer(t, tenant, topicPrefix, "127.0.0.1:"+deadPort), topicPrefix)
	down.Timeout = 2 * time.Second
	before := outboxRows(t, db, tenant)
	if settled, err := down.Cycle(ctx, 10); !errors.Is(err, ErrBrokerUnavailable) || settled != 0 {
		t.Fatalf("outage cycle: %d %v", settled, err)
	}
	if !sameRows(before, outboxRows(t, db, tenant)) {
		t.Fatal("the relay wrote outbox_events during the outage")
	}
	pending := 0
	for _, id := range []string{first, second} {
		row, ok := ledgerOf(t, db, id)
		if !ok || row.State != "pending" || row.Settled {
			t.Fatalf("delivery %s after the outage: %+v %v", id, row, ok)
		}
		pending += row.Attempts
	}
	if pending != 1 {
		t.Fatalf("exactly one produce attempt was made and rescheduled, got %d", pending)
	}
	if sample(t, down.Metrics, "exec_events_kafka_deliveries_total", "outcome", "retry") != 1 || sample(t, down.Metrics, "exec_events_kafka_pending") != 2 {
		t.Fatal("outage not visible in the metrics")
	}

	// The HTTPS publisher (the unchanged P0 dispatch) delivers both events during the outage,
	// immediately and in order, and records its own cursor.
	var mu sync.Mutex
	var delivered []string
	https := events.Publisher{DB: db.app, SinkTimeout: 2 * time.Second, MaxAttempts: 5, Sink: events.SinkFunc(func(_ context.Context, e *platformv1.PlatformCloudEventV1) error {
		mu.Lock()
		delivered = append(delivered, e.Id)
		mu.Unlock()
		return nil
	})}
	started := time.Now()
	for i := 0; i < 2; i++ {
		if err := https.PollOnce(ctx); err != nil {
			t.Fatalf("HTTPS delivery during the Kafka outage: %v", err)
		}
	}
	if len(delivered) != 2 || time.Since(started) > 5*time.Second {
		t.Fatalf("HTTPS delivery was delayed or incomplete: %v in %s", delivered, time.Since(started))
	}
	published := outboxRows(t, db, tenant)
	for _, row := range published {
		if !row.Published.Valid || row.Attempts != 0 || row.Poisoned || row.LastError != "" {
			t.Fatalf("outbox row %s after HTTPS delivery: %+v", row.ID, row)
		}
	}

	// The broker is back: Kafka catches up without touching the outbox rows.
	makeDue(t, db, tenant)
	beforeCatchUp := outboxRows(t, db, tenant)
	up := relayFor(db, realProducer(t, tenant, topicPrefix, broker), topicPrefix)
	if settled, err := up.Cycle(ctx, 10); err != nil || settled != 2 {
		t.Fatalf("catch-up: %d %v", settled, err)
	}
	if !sameRows(beforeCatchUp, outboxRows(t, db, tenant)) {
		t.Fatal("the relay wrote outbox_events while catching up")
	}
	receiver := Receiver{TopicPrefix: topicPrefix, TenantID: tenant, Dedup: NewMemoryDeduper()}
	seen := map[string]bool{}
	for _, record := range consume(t, Topic(topicPrefix, tenant), 2) {
		event, _, err := receiver.Handle(context.Background(), record)
		if err != nil {
			t.Fatal(err)
		}
		seen[event.Id] = true
	}
	if !seen[first] || !seen[second] {
		t.Fatalf("Kafka did not catch up: %v", seen)
	}
	for _, id := range []string{first, second} {
		if row, _ := ledgerOf(t, db, id); row.State != "delivered" || row.Attempts > 1 {
			t.Fatalf("delivery %s: %+v", id, row)
		}
	}

	// While the relay holds a claim in the middle of a produce, the HTTPS publisher can still
	// claim and publish that very outbox row: the relay holds no lock on outbox_events.
	third := enqueue(t, db.app, tenant)
	blocked := blockingProducer{once: new(sync.Once), entered: make(chan struct{}), release: make(chan struct{})}
	holding := relayFor(db, blocked, topicPrefix)
	done := make(chan error, 1)
	go func() {
		_, err := holding.Cycle(ctx, 10)
		done <- err
	}()
	select {
	case <-blocked.entered:
	case err := <-done:
		t.Fatalf("the relay never reached the produce: %v", err)
	case <-time.After(30 * time.Second):
		t.Fatal("the relay never reached the produce")
	}
	if err := https.PollOnce(ctx); err != nil {
		t.Fatalf("HTTPS publisher blocked by a relay claim: %v", err)
	}
	mu.Lock()
	got := append([]string(nil), delivered...)
	mu.Unlock()
	if len(got) != 3 || got[2] != third {
		t.Fatalf("HTTPS publisher did not deliver the third event while the relay was mid-produce: %v", got)
	}
	close(blocked.release)
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if row, _ := ledgerOf(t, db, third); row.State != "delivered" {
		t.Fatalf("third delivery: %+v", row)
	}
}

// F8: the publisher never creates topics; a missing topic is a broker failure that is
// retried and delivered once the operator provisions the topic.
func TestMissingTopicIsRetriedNotLost(t *testing.T) {
	testkit.RequireLocalCompose(t)
	db, broker := fixture(t)
	tenant, topicPrefix := newTenant(), "missing.events"
	id := enqueue(t, db.app, tenant)
	relay := relayFor(db, realProducer(t, tenant, topicPrefix, broker), topicPrefix)
	relay.Timeout = 5 * time.Second
	ctx := scoped(t, tenant)
	if settled, err := relay.Cycle(ctx, 10); !errors.Is(err, ErrBrokerUnavailable) || settled != 0 {
		t.Fatalf("missing topic: %d %v", settled, err)
	}
	if row, _ := ledgerOf(t, db, id); row.State != "pending" || row.Attempts != 1 {
		t.Fatalf("missing topic ledger: %+v", row)
	}
	if out, err := kafkaTopics("--list"); err != nil || strings.Contains(out, Topic(topicPrefix, tenant)) {
		t.Fatalf("the publisher created a topic: %v %s", err, out)
	}
	createTopic(t, Topic(topicPrefix, tenant))
	makeDue(t, db, tenant)
	relay = relayFor(db, realProducer(t, tenant, topicPrefix, broker), topicPrefix)
	if settled, err := relay.Cycle(ctx, 10); err != nil || settled != 1 {
		t.Fatalf("after provisioning: %d %v", settled, err)
	}
	consume(t, Topic(topicPrefix, tenant), 1)
}

// F10: an outbox row removed before its Kafka delivery is recorded as skipped with a
// metric and never blocks; the ledger does not stop the removal either.
func TestPurgedOutboxRowIsSkippedNotBlocking(t *testing.T) {
	testkit.RequireLocalCompose(t)
	db, broker := fixture(t)
	tenant, topicPrefix := newTenant(), "purged.events"
	createTopic(t, Topic(topicPrefix, tenant))
	purged, kept := enqueue(t, db.app, tenant), enqueue(t, db.app, tenant)
	relay := relayFor(db, realProducer(t, tenant, topicPrefix, broker), topicPrefix)
	ctx := scoped(t, tenant)
	if n, err := relay.Ledger.Discover(ctx, 10); err != nil || n != 2 {
		t.Fatalf("discover: %d %v", n, err)
	}
	// Only a privileged operator can remove an outbox row: the application role has no DELETE.
	appCtx, appTx := boundTx(t, db.app, tenant)
	var denied *pq.Error
	if _, err := appTx.ExecContext(appCtx, "DELETE FROM outbox_events WHERE id=$1", purged); !errors.As(err, &denied) || denied.Code != "42501" {
		t.Fatalf("the application role could delete an outbox row: %v", err)
	}
	_ = appTx.Rollback()
	result, err := db.admin.Exec("DELETE FROM outbox_events WHERE id=$1", purged)
	if err != nil {
		t.Fatalf("the ledger blocked a purge of the canonical table: %v", err)
	}
	if n, _ := result.RowsAffected(); n != 1 {
		t.Fatalf("purge removed %d rows", n)
	}
	if settled, err := relay.Cycle(ctx, 10); err != nil || settled != 2 {
		t.Fatalf("cycle after the purge: %d %v", settled, err)
	}
	if row, _ := ledgerOf(t, db, purged); row.State != "skipped" || row.Reason != ReasonOutboxRowMissing || !row.Settled {
		t.Fatalf("purged delivery: %+v", row)
	}
	if row, _ := ledgerOf(t, db, kept); row.State != "delivered" {
		t.Fatalf("the row behind the purged one was blocked: %+v", row)
	}
	if sample(t, relay.Metrics, "exec_events_kafka_skipped_total", "reason", ReasonOutboxRowMissing) != 1 {
		t.Fatal("skip metric not incremented")
	}
	records := consume(t, Topic(topicPrefix, tenant), 1)
	if event, _, err := Decode(topicPrefix, tenant, records[0]); err != nil || event.Id != kept {
		t.Fatalf("delivered event: %v", err)
	}
}

// F14: with the pack off the outbox path works with no Kafka and without the pack's table.
func TestPackOffOutboxPathWithoutKafka(t *testing.T) {
	db, stop, err := startPostgres(false)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(stop)
	var ledger sql.NullString
	if err := db.admin.QueryRow("SELECT to_regclass('public.outbox_sink_deliveries')::text").Scan(&ledger); err != nil || ledger.Valid {
		t.Fatalf("pack-off database carries the pack's table: %v %v", ledger, err)
	}
	tenant := newTenant()
	id := enqueue(t, db.app, tenant)
	ctx := scoped(t, tenant)
	consumer := testkit.ConsumerHarness{DB: db.app}
	visible, calls := 0, 0
	sink := events.SinkFunc(func(ctx context.Context, e *platformv1.PlatformCloudEventV1) error {
		calls++
		first, err := consumer.Consume(ctx, e)
		if first {
			visible++
		}
		return err
	})
	publisher := events.Publisher{DB: db.app, Sink: sink, SinkTimeout: 2 * time.Second, MaxAttempts: 5}
	if err := publisher.PollOnce(ctx); err != nil {
		t.Fatalf("outbox path with the pack off: %v", err)
	}
	if err := publisher.PollOnce(ctx); err != nil {
		t.Fatal(err)
	}
	var published sql.NullTime
	if err := db.admin.QueryRow("SELECT published_at FROM outbox_events WHERE id=$1", id).Scan(&published); err != nil || !published.Valid {
		t.Fatalf("not published: %v", err)
	}
	if first, err := consumer.Consume(ctx, storedEventOf(t, db, id)); err != nil || first {
		t.Fatalf("a duplicate delivery was visible again: %v %v", first, err)
	}
	if calls != 1 || visible != 1 {
		t.Fatalf("outbox delivery: calls=%d visible=%d", calls, visible)
	}
	// The pack's kernel registration is the only switch: off registers nothing (F1); and the
	// relay cannot run here at all, since its table does not exist.
	if _, err := (SQLLedger{DB: db.app}).Discover(ctx, 10); err == nil {
		t.Fatal("the relay ran without its ledger table")
	}
}

// F15: tenant isolation of the delivery ledger.
func TestDeliveryLedgerTenantIsolation(t *testing.T) {
	db := dbFixture(t)
	owner, foreign := newTenant(), newTenant()
	id := enqueue(t, db.app, owner)
	if n, err := (SQLLedger{DB: db.app}).Discover(scoped(t, owner), 10); err != nil || n != 1 {
		t.Fatalf("discover: %d %v", n, err)
	}
	const settle = "UPDATE outbox_sink_deliveries SET state='delivered', settled_at=now() WHERE sink='kafka' AND outbox_id=$1 AND state='pending'"
	count := func(ctx context.Context, tx *sql.Tx, query string, args ...any) int {
		var n int
		if err := tx.QueryRowContext(ctx, query, args...).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	// Positive control: the owner sees its row, the row matches the exact UPDATE predicate
	// and the transition is legal. The transaction is rolled back, so the row stays eligible.
	ownerCtx, ownerTx := boundTx(t, db.app, owner)
	if count(ownerCtx, ownerTx, "SELECT count(*) FROM outbox_sink_deliveries WHERE outbox_id=$1 AND state='pending'", id) != 1 {
		t.Fatal("owner does not see its pending delivery")
	}
	result, err := ownerTx.ExecContext(ownerCtx, settle, id)
	if err != nil {
		t.Fatal(err)
	}
	if n, _ := result.RowsAffected(); n != 1 {
		t.Fatalf("owner control UPDATE affected %d rows", n)
	}
	if err := ownerTx.Rollback(); err != nil {
		t.Fatal(err)
	}
	// Column grant: the application role may update the five mutable columns only. The owner's
	// row is eligible: the control below updates it through the very predicate the
	// refused statements use, so each refusal is the column grant's, not the row policy's.
	const eligible = " WHERE sink='kafka' AND outbox_id=$1 AND state='pending'"
	ownerCtx, ownerTx = boundTx(t, db.app, owner)
	result, err = ownerTx.ExecContext(ownerCtx, "UPDATE outbox_sink_deliveries SET attempts = attempts, available_at = available_at, reason = reason"+eligible, id)
	if err != nil {
		t.Fatalf("owner control UPDATE of mutable columns: %v", err)
	}
	if n, _ := result.RowsAffected(); n != 1 {
		t.Fatalf("owner control UPDATE of mutable columns affected %d rows", n)
	}
	_ = ownerTx.Rollback()
	var denied *pq.Error
	for column, statement := range map[string]struct {
		set string
		arg any
	}{
		"outbox_id": {"outbox_id = $2", newEventID()},
		"tenant_id": {"tenant_id = $2", owner}, // the same tenant: legal for the row policy, refused by the grant
		"sink":      {"sink = $2", "kafka"},
	} {
		ownerCtx, ownerTx = boundTx(t, db.app, owner)
		_, err := ownerTx.ExecContext(ownerCtx, "UPDATE outbox_sink_deliveries SET "+statement.set+eligible, id, statement.arg)
		if !errors.As(err, &denied) || denied.Code != "42501" {
			t.Fatalf("the application role updated the immutable column %s of its own delivery: %v", column, err)
		}
		_ = ownerTx.Rollback()
	}
	if row, ok := ledgerOf(t, db, id); !ok || row.State != "pending" || row.Attempts != 0 {
		t.Fatalf("owner's delivery changed by the grant checks: %+v %v", row, ok)
	}

	foreignCtx, foreignTx := boundTx(t, db.app, foreign)
	if count(foreignCtx, foreignTx, "SELECT count(*) FROM outbox_sink_deliveries") != 0 || count(foreignCtx, foreignTx, "SELECT count(*) FROM outbox_sink_deliveries WHERE outbox_id=$1", id) != 0 {
		t.Fatal("a foreign tenant sees the owner's delivery")
	}
	result, err = foreignTx.ExecContext(foreignCtx, settle, id)
	if err != nil {
		t.Fatal(err)
	}
	if n, _ := result.RowsAffected(); n != 0 {
		t.Fatalf("a foreign tenant settled the owner's delivery (%d rows)", n)
	}
	// Own-tenant INSERT works (control), so the refusal below is the tenant check.
	if _, err := foreignTx.ExecContext(foreignCtx, "INSERT INTO outbox_sink_deliveries (tenant_id, sink, outbox_id) VALUES ($1,'kafka',$2)", foreign, newEventID()); err != nil {
		t.Fatalf("own-tenant insert: %v", err)
	}
	_ = foreignTx.Rollback()
	foreignCtx, foreignTx = boundTx(t, db.app, foreign)
	var rls *pq.Error
	if _, err := foreignTx.ExecContext(foreignCtx, "INSERT INTO outbox_sink_deliveries (tenant_id, sink, outbox_id) VALUES ($1,'kafka',$2)", owner, newEventID()); !errors.As(err, &rls) || rls.Code != "42501" {
		t.Fatalf("a foreign tenant inserted a delivery for the owner: %v", err)
	}
	_ = foreignTx.Rollback()
	foreignCtx, foreignTx = boundTx(t, db.app, foreign)
	if _, err := foreignTx.ExecContext(foreignCtx, "DELETE FROM outbox_sink_deliveries WHERE outbox_id=$1", id); !errors.As(err, &rls) || rls.Code != "42501" {
		t.Fatalf("DELETE is not granted to the application role: %v", err)
	}
	_ = foreignTx.Rollback()

	// The relay of a foreign tenant neither discovers nor claims the owner's rows.
	foreignLedger := SQLLedger{DB: db.app}
	if n, err := foreignLedger.Discover(scoped(t, foreign), 10); err != nil || n != 0 {
		t.Fatalf("foreign discover: %d %v", n, err)
	}
	if claim, err := foreignLedger.Claim(scoped(t, foreign)); err != nil || claim != nil {
		t.Fatalf("foreign claim: %v %v", claim, err)
	}
	if n, err := foreignLedger.Pending(scoped(t, foreign)); err != nil || n != 0 {
		t.Fatalf("foreign pending: %d %v", n, err)
	}
	// Without a tenant scope nothing is visible and nothing can be written.
	var unscoped int
	if err := db.app.QueryRow("SELECT count(*) FROM outbox_sink_deliveries").Scan(&unscoped); err != nil || unscoped != 0 {
		t.Fatalf("unscoped read: %d %v", unscoped, err)
	}
	if _, err := db.app.Exec("INSERT INTO outbox_sink_deliveries (tenant_id, sink, outbox_id) VALUES ($1,'kafka',$2)", owner, newEventID()); !errors.As(err, &rls) || rls.Code != "42501" {
		t.Fatalf("unscoped insert: %v", err)
	}
	if _, err := foreignLedger.Discover(context.Background(), 10); !errors.Is(err, tenancy.ErrTenantContextRequired) {
		t.Fatalf("unscoped discover: %v", err)
	}
	// The owner's row is untouched and still claimable by the owner.
	if row, ok := ledgerOf(t, db, id); !ok || row.State != "pending" || row.Attempts != 0 {
		t.Fatalf("owner's delivery changed: %+v %v", row, ok)
	}
	claim, err := (SQLLedger{DB: db.app}).Claim(scoped(t, owner))
	if err != nil || claim == nil || claim.OutboxID != id || !claim.Found {
		t.Fatalf("owner claim: %+v %v", claim, err)
	}
	claim.Release()
}

// F15 (defence in depth): every ledger statement names the bound tenant itself. Even on a
// connection that bypasses row-level security (here the superuser, which the publisher must
// never be given) a relay bound to one tenant discovers, counts, claims and settles only that
// tenant's rows.
func TestLedgerScopesByTenantWithoutRLS(t *testing.T) {
	db := dbFixture(t)
	a, b := newTenant(), newTenant()
	mine, theirs := enqueue(t, db.app, a), enqueue(t, db.app, b)
	var bypass bool
	if err := db.admin.QueryRow("SELECT rolsuper OR rolbypassrls FROM pg_roles WHERE rolname = current_user").Scan(&bypass); err != nil || !bypass {
		t.Fatalf("the control connection must bypass RLS for this test: %v", err)
	}
	unprotected := SQLLedger{DB: db.admin}
	ctx := scoped(t, a)
	if n, err := unprotected.Discover(ctx, 1000); err != nil || n != 1 {
		t.Fatalf("discover without RLS added %d rows: %v", n, err)
	}
	if _, ok := ledgerOf(t, db, theirs); ok {
		t.Fatal("tenant A's relay discovered tenant B's event")
	}
	// Tenant B has a pending delivery of its own, due before tenant A's.
	if n, err := (SQLLedger{DB: db.app}).Discover(scoped(t, b), 10); err != nil || n != 1 {
		t.Fatalf("tenant B discover: %d %v", n, err)
	}
	if _, err := db.admin.Exec("UPDATE outbox_sink_deliveries SET available_at = now() - interval '1 hour' WHERE outbox_id = $1", theirs); err != nil {
		t.Fatal(err)
	}
	if n, err := unprotected.Pending(ctx); err != nil || n != 1 {
		t.Fatalf("pending without RLS counted %d rows: %v", n, err)
	}
	claim, err := unprotected.Claim(ctx)
	if err != nil || claim == nil || claim.OutboxID != mine || !claim.Found {
		t.Fatalf("claim without RLS: %+v %v", claim, err)
	}
	if err := claim.Skip(ctx, ReasonInvalidEvent); err != nil {
		t.Fatal(err)
	}
	claim.Release()
	if next, err := unprotected.Claim(ctx); err != nil || next != nil {
		t.Fatalf("tenant A's relay claimed another tenant's delivery: %+v %v", next, err)
	}
	if row, _ := ledgerOf(t, db, theirs); row.State != "pending" || row.Attempts != 0 {
		t.Fatalf("tenant B's delivery was touched: %+v", row)
	}
	if row, _ := ledgerOf(t, db, mine); row.State != "skipped" {
		t.Fatalf("tenant A's delivery: %+v", row)
	}

	// The payload read names the tenant. A ledger row of tenant A that points at tenant B's
	// outbox event (forged here by the administrator connection) never yields B's payload:
	// for tenant A that outbox row does not exist, so the relay records outbox_row_missing
	// and produces nothing.
	forged := enqueue(t, db.app, b)
	if _, err := db.admin.Exec("INSERT INTO outbox_sink_deliveries (tenant_id, sink, outbox_id) VALUES ($1,'kafka',$2)", a, forged); err != nil {
		t.Fatal(err)
	}
	recorder := &fakeProducer{}
	relay := Relay{Ledger: unprotected, Producer: recorder, TopicPrefix: "scoped.events", Timeout: 5 * time.Second, Metrics: testMetrics()}
	if worked, err := relay.DeliverOnce(ctx); err != nil || !worked {
		t.Fatalf("forged delivery: %v %v", worked, err)
	}
	if row, ok := ledgerOfTenant(t, db, a, forged); !ok || row.State != "skipped" || row.Reason != ReasonOutboxRowMissing {
		t.Fatalf("tenant A's relay read tenant B's outbox row: %+v %v", row, ok)
	}
	if len(recorder.produced) != 0 {
		t.Fatalf("tenant A's relay produced tenant B's event: %d records", len(recorder.produced))
	}

	// Each settling statement names the tenant. The same outbox id is in the ledger under both
	// tenants; settling tenant A's claim succeeds (exactly one row) and leaves tenant B's row
	// as it was.
	for _, op := range []struct {
		name          string
		settle        func(*Claim) error
		state, reason string
		attempts      int
	}{
		{"delivered", func(c *Claim) error { return c.Delivered(ctx) }, "delivered", "", 0},
		{"skip", func(c *Claim) error { return c.Skip(ctx, ReasonRecordTooLarge) }, "skipped", ReasonRecordTooLarge, 0},
		{"retry", func(c *Claim) error { return c.Retry(ctx, 3, time.Hour) }, "pending", ReasonBrokerUnavailable, 3},
	} {
		shared := enqueue(t, db.app, a)
		if n, err := unprotected.Discover(ctx, 1000); err != nil || n != 1 {
			t.Fatalf("%s: discover %d %v", op.name, n, err)
		}
		if _, err := db.admin.Exec("INSERT INTO outbox_sink_deliveries (tenant_id, sink, outbox_id) VALUES ($1,'kafka',$2)", b, shared); err != nil {
			t.Fatal(err)
		}
		claim, err := unprotected.Claim(ctx)
		if err != nil || claim == nil || claim.OutboxID != shared || !claim.Found {
			t.Fatalf("%s: claim %+v %v", op.name, claim, err)
		}
		if err := op.settle(claim); err != nil {
			t.Fatalf("%s: settling tenant A's claim must touch exactly tenant A's row: %v", op.name, err)
		}
		claim.Release()
		if row, ok := ledgerOfTenant(t, db, a, shared); !ok || row.State != op.state || row.Reason != op.reason || row.Attempts != op.attempts {
			t.Fatalf("%s: tenant A's delivery %+v %v", op.name, row, ok)
		}
		if row, ok := ledgerOfTenant(t, db, b, shared); !ok || row.State != "pending" || row.Reason != "" || row.Attempts != 0 || row.Settled {
			t.Fatalf("%s: tenant B's delivery of the same outbox id was touched: %+v %v", op.name, row, ok)
		}
	}
}

// F16: one topic per tenant; a relay bound to one tenant produces only that tenant's events.
func TestTenantTopicsAreIsolated(t *testing.T) {
	testkit.RequireLocalCompose(t)
	db, broker := fixture(t)
	a, b, topicPrefix := newTenant(), newTenant(), "isolated.events"
	createTopic(t, Topic(topicPrefix, a))
	createTopic(t, Topic(topicPrefix, b))
	want := map[string][]string{a: {enqueue(t, db.app, a), enqueue(t, db.app, a)}, b: {enqueue(t, db.app, b)}}
	// Only tenant A's relay runs first: tenant B's committed events stay untouched.
	relayA := relayFor(db, realProducer(t, a, topicPrefix, broker), topicPrefix)
	if settled, err := relayA.Cycle(scoped(t, a), 10); err != nil || settled != 2 {
		t.Fatalf("tenant A cycle: %d %v", settled, err)
	}
	if _, ok := ledgerOf(t, db, want[b][0]); ok {
		t.Fatal("tenant A's relay discovered tenant B's event")
	}
	consume(t, Topic(topicPrefix, b), 0)
	relayB := relayFor(db, realProducer(t, b, topicPrefix, broker), topicPrefix)
	if settled, err := relayB.Cycle(scoped(t, b), 10); err != nil || settled != 1 {
		t.Fatalf("tenant B cycle: %d %v", settled, err)
	}
	for tenant, ids := range want {
		other := a
		if tenant == a {
			other = b
		}
		records := consume(t, Topic(topicPrefix, tenant), len(ids))
		seen := map[string]bool{}
		for _, record := range records {
			event, _, err := Decode(topicPrefix, tenant, record)
			if err != nil || event.Tenantid != tenant || !strings.HasPrefix(string(record.Key), tenant+"/") {
				t.Fatalf("topic of %s holds a foreign or malformed record: %v", tenant, err)
			}
			seen[event.Id] = true
			if _, first, err := (Receiver{TopicPrefix: topicPrefix, TenantID: other, Dedup: NewMemoryDeduper()}).Handle(context.Background(), record); !errors.Is(err, ErrInvalidRecord) || first {
				t.Fatalf("a consumer of %s accepted a record of %s: %v", other, tenant, err)
			}
		}
		for _, id := range ids {
			if !seen[id] {
				t.Fatalf("event %s missing from its tenant's topic", id)
			}
		}
	}
	// A relay whose producer is configured for one tenant refuses to run under another scope.
	if _, err := Encode(topicPrefix, a, storedEventOf(t, db, want[b][0])); !errors.Is(err, ErrTenantMismatch) {
		t.Fatalf("cross-tenant encode: %v", err)
	}
}

// F29: order within a key. On first delivery (nothing fails) the events of one subject reach
// the consumer in outbox order: discovery and claims follow the outbox id, and one key is one
// partition. Across retries the order is not guaranteed (spec, record contract).
func TestDeliveryOrderWithinKeyOnFirstDelivery(t *testing.T) {
	testkit.RequireLocalCompose(t)
	db, broker := fixture(t)
	tenant, topicPrefix := newTenant(), "order.events"
	createTopic(t, Topic(topicPrefix, tenant))
	const subject = "dataset/one-aggregate"
	var want []string
	for i := 0; i < 6; i++ {
		want = append(want, enqueueSubject(t, db.app, tenant, subject))
	}
	relay := relayFor(db, realProducer(t, tenant, topicPrefix, broker), topicPrefix)
	if settled, err := relay.Cycle(scoped(t, tenant), 100); err != nil || settled != len(want) {
		t.Fatalf("cycle: %d %v", settled, err)
	}
	var got []string
	for _, record := range consume(t, Topic(topicPrefix, tenant), len(want)) {
		event, _, err := Decode(topicPrefix, tenant, record)
		if err != nil || string(record.Key) != tenant+"/"+subject {
			t.Fatalf("record of another key or malformed: %q %v", record.Key, err)
		}
		got = append(got, event.Id)
	}
	if strings.Join(got, ",") != strings.Join(want, ",") {
		t.Fatalf("order within a key differs from outbox order on first delivery:\n got  %v\n want %v", got, want)
	}
}

// F28: the local broker never starts without a credential. The kafka profile
// of the committed Compose file, started with LOCAL_KAFKA_PASSWORD unset, empty, or holding a
// character that cannot be quoted into its JAAS line, exits 64 from its own start command
// naming the variable, before the image entrypoint runs. Each case is its own project, removed
// before the next. The control is the shared fixture: the same file with a password starts.
func TestLocalBrokerRefusesToStartWithoutPassword(t *testing.T) {
	testkit.RequireLocalCompose(t)
	dir := t.TempDir()
	for _, c := range []struct {
		name     string
		password []string
		message  string
	}{
		{"unset", nil, "LOCAL_KAFKA_PASSWORD is unset or empty"},
		{"empty", []string{""}, "LOCAL_KAFKA_PASSWORD is unset or empty"},
		{"not quotable", []string{`a"b`}, "LOCAL_KAFKA_PASSWORD may hold only"},
	} {
		b, err := newLocalBroker(dir, c.password...)
		if err != nil {
			t.Fatal(err)
		}
		func() {
			defer b.down()
			if out, err := b.upWithin(45); err == nil {
				t.Fatalf("%s password: the broker started: %s", c.name, out)
			}
			if state, err := b.state(); err != nil || state != "kafka|exited|64" {
				t.Fatalf("%s password: kafka service|state|exit = %q (%v), want kafka|exited|64", c.name, state, err)
			}
			logs, err := b.logs()
			if err != nil || !strings.Contains(logs, c.message) {
				t.Fatalf("%s password: the refusal does not name the variable (%v): %s", c.name, err, logs)
			}
			if strings.Contains(logs, "===>") || strings.Contains(logs, "Kafka Server started") {
				t.Fatalf("%s password: the image entrypoint ran: %s", c.name, logs)
			}
		}()
	}
	if _, broker := fixture(t); broker == "" {
		t.Fatal("control: the same profile with a password did not start")
	}
}

// F28, F17: the client listener of the local broker requires SASL, and the publisher
// authenticates to it with the configured credential. An unauthenticated client and a wrong
// password or user are refused by the broker; the publisher then leaves the delivery pending
// behind its fixed error and delivers once the credential is right. The broker never logs the
// password.
func TestLocalBrokerRequiresAuthentication(t *testing.T) {
	testkit.RequireLocalCompose(t)
	db, broker := fixture(t)
	tenant, topicPrefix := newTenant(), "sasl.events"
	createTopic(t, Topic(topicPrefix, tenant))
	id := enqueue(t, db.app, tenant)
	ctx := scoped(t, tenant)
	password, wrong := sharedKafka.password, randomHex(16)

	ping := func(options ...kgo.Opt) error {
		client, err := kgo.NewClient(append([]kgo.Opt{kgo.SeedBrokers(broker), kgo.RequestRetries(1)}, options...)...)
		if err != nil {
			t.Fatal(err)
		}
		defer client.Close()
		pingCtx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()
		return client.Ping(pingCtx)
	}
	if err := ping(kgo.SASL(plain.Auth{User: kafkaUser, Pass: password}.AsMechanism())); err != nil {
		t.Fatalf("control: the configured credential was refused: %v", err)
	}
	if err := ping(kgo.SASL(plain.Auth{User: kafkaUser, Pass: wrong}.AsMechanism())); !errors.Is(err, kerr.SaslAuthenticationFailed) {
		t.Fatalf("a wrong password must fail SASL authentication: %v", err)
	}
	if err := ping(kgo.SASL(plain.Auth{User: "intruder", Pass: password}.AsMechanism())); !errors.Is(err, kerr.SaslAuthenticationFailed) {
		t.Fatalf("an unknown user must fail SASL authentication: %v", err)
	}
	if err := ping(); err == nil {
		t.Fatal("an unauthenticated client was served by the local broker")
	}

	// The publisher's own producer, through the relay.
	base := Settings{TenantID: tenant, Brokers: broker, TopicPrefix: topicPrefix, Plaintext: "true"}
	refused := []struct {
		name     string
		settings Settings
	}{{"no credential", base}, {"wrong password", base}, {"wrong user", base}}
	refused[1].settings.SASLMechanism, refused[1].settings.SASLUsername, refused[1].settings.SASLPassword = "PLAIN", []byte(kafkaUser), []byte(wrong)
	refused[2].settings.SASLMechanism, refused[2].settings.SASLUsername, refused[2].settings.SASLPassword = "PLAIN", []byte("intruder"), []byte(password)
	for attempt, c := range refused {
		relay := relayFor(db, producerWith(t, c.settings), topicPrefix)
		relay.Timeout = 5 * time.Second
		makeDue(t, db, tenant)
		settled, err := relay.Cycle(ctx, 10)
		if !errors.Is(err, ErrBrokerUnavailable) || err.Error() != ErrBrokerUnavailable.Error() || settled != 0 {
			t.Fatalf("%s: cycle %d %v", c.name, settled, err)
		}
		if row, ok := ledgerOf(t, db, id); !ok || row.State != "pending" || row.Attempts != attempt+1 || row.Reason != ReasonBrokerUnavailable {
			t.Fatalf("%s: delivery %+v %v", c.name, row, ok)
		}
	}
	consume(t, Topic(topicPrefix, tenant), 0)
	makeDue(t, db, tenant)
	if settled, err := relayFor(db, realProducer(t, tenant, topicPrefix, broker), topicPrefix).Cycle(ctx, 10); err != nil || settled != 1 {
		t.Fatalf("with the configured credential: %d %v", settled, err)
	}
	if row, _ := ledgerOf(t, db, id); row.State != "delivered" {
		t.Fatalf("with the configured credential: %+v", row)
	}
	consume(t, Topic(topicPrefix, tenant), 1)
	logs, err := sharedKafka.logs()
	if err != nil || !strings.Contains(logs, "Kafka Server started") {
		t.Fatalf("broker log: %v", err)
	}
	if strings.Contains(logs, password) {
		t.Fatal("the broker log holds the password")
	}
}
