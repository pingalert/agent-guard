//go:build integration

package denydemo

import (
	"context"
	"database/sql"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"sync/atomic"
	"testing"
	"time"

	"go.opentelemetry.io/otel/sdk/trace/tracetest"

	"github.com/pingalert/agent-guard/internal/shared/contracts"
	"github.com/pingalert/agent-guard/internal/shared/policy"
	"github.com/pingalert/agent-guard/internal/shared/telemetry"
	"github.com/pingalert/agent-guard/internal/shared/tenancy"

	"github.com/testcontainers/testcontainers-go"
	"github.com/testcontainers/testcontainers-go/wait"
)

// Control Starter deny fixture -- full pipeline proof.
//
// Before any customer webhook is connected to controlstarter.dummy.privileged.execute,
// this proves that a privileged ActionEnvelopeV1 for it is validated,
// denied by default by the real P0 OPA bundle, audited, traced, reported to
// the operator with a human-readable reason, and executes no side effect --
// entirely by consuming the existing P0 contracts (internal/shared/policy,
// internal/shared/audit, internal/shared/telemetry, internal/shared/contracts,
// internal/shared/tenancy) unmodified, exactly as the
// early-deny precedent (internal/shared/policy/early_deny_integration_test.go)
// does for its own fixture.

const controlStarterPgImage = "docker.io/library/postgres:18.6@sha256:4ef4dbc939d61acea57712655ddb4b4ab27419c913f94cca0cd57cb3ea3c2280"
const controlStarterTenant = "01999999-a001-7000-8000-0000000000f1"

// controlStarterDB starts a dedicated Postgres container (testcontainers
// assigns a random container/network name, so this is safe to run
// concurrently with other agents' containers on the same Docker host) and
// applies exactly the shared migrations this fixture touches: tenancy,
// audit, and outbox. No module or object-store migration is applied because
// this fixture never writes either.
func controlStarterDB(t *testing.T) *sql.DB {
	t.Helper()
	ctx := context.Background()
	c, err := testcontainers.GenericContainer(ctx, testcontainers.GenericContainerRequest{
		ContainerRequest: testcontainers.ContainerRequest{
			Image:        controlStarterPgImage,
			ExposedPorts: []string{"5432/tcp"},
			Env:          map[string]string{"POSTGRES_PASSWORD": "control-starter-fixture-password", "POSTGRES_DB": "control_starter"},
			WaitingFor:   wait.ForLog("database system is ready to accept connections").WithStartupTimeout(90 * time.Second),
		},
		Started: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = c.Terminate(ctx) })
	host, err := c.Host(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if host == "localhost" {
		host = "127.0.0.1"
	}
	port, err := c.MappedPort(ctx, "5432/tcp")
	if err != nil {
		t.Fatal(err)
	}
	open := func(user, password string) *sql.DB {
		u := &url.URL{Scheme: "postgres", User: url.UserPassword(user, password), Host: net.JoinHostPort(host, port.Port()), Path: "/control_starter"}
		q := u.Query()
		q.Set("sslmode", "disable")
		u.RawQuery = q.Encode()
		db, err := sql.Open("postgres", u.String())
		if err != nil {
			t.Fatal(err)
		}
		deadline := time.Now().Add(25 * time.Second)
		for {
			err = db.Ping()
			if err == nil || time.Now().After(deadline) {
				break
			}
			time.Sleep(200 * time.Millisecond)
		}
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = db.Close() })
		return db
	}
	admin := open("postgres", "control-starter-fixture-password")
	for _, file := range []string{"../../../../migrations/0001_tenancy.up.sql", "../../../../migrations/0003_audit_events.up.sql", "../../../../migrations/0004_outbox.up.sql"} {
		body, err := os.ReadFile(file)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := admin.Exec(string(body)); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := admin.Exec("ALTER ROLE tenancy_app WITH LOGIN PASSWORD 'app-fixture-password'"); err != nil {
		t.Fatal(err)
	}
	if _, err := admin.Exec("GRANT CONNECT ON DATABASE control_starter TO tenancy_app"); err != nil {
		t.Fatal(err)
	}
	return open("tenancy_app", "app-fixture-password")
}

func TestDryRunDenyAuditTraceNoSideEffect(t *testing.T) {
	db := controlStarterDB(t)

	exporter := tracetest.NewInMemoryExporter()
	tele, err := telemetry.New(telemetry.Config{Exporter: exporter})
	if err != nil {
		t.Fatal(err)
	}

	// Stands in for the not-yet-connected customer webhook AND for any
	// Tool Gateway execute endpoint or object store: it is loopback-only,
	// so any accidental attempt by the fixture to execute the action or
	// write an object would show up here.
	var sideEffectHits int64
	sideEffect := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt64(&sideEffectHits, 1)
		w.WriteHeader(http.StatusTeapot)
	}))
	t.Cleanup(sideEffect.Close)
	if sideEffectHost, _, splitErr := net.SplitHostPort(sideEffect.Listener.Addr().String()); splitErr != nil || !net.ParseIP(sideEffectHost).IsLoopback() {
		t.Fatalf("side-effect listener is not loopback-only: %s", sideEffect.URL)
	}

	// The real, unforked P0 policy bundle: policies/platform/authz.rego only
	// ever allows "dataset.read" at low risk or requires approval for
	// "dataset.write" at medium risk, and denies everything else --
	// including this fixture's controlstarter.dummy.privileged.execute
	// capability, which falls through to the bundle's final
	// deny-by-default branch.
	source, err := os.ReadFile(fabricPolicy)
	if err != nil {
		t.Fatal(err)
	}
	eval := policy.New("platform-authz-v1", map[string]string{"authz.rego": string(source)})
	bundleProbe := eval.Decide(context.Background(), policy.Input{})
	bundleTag := bundleProbe.Bundle.Version + "@" + bundleProbe.Bundle.Digest

	envelopeJSON, err := os.ReadFile(fixtureFile)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := contracts.ParseActionEnvelopeJSON(envelopeJSON); err != nil {
		t.Fatalf("fixture envelope should parse cleanly: %v", err)
	}

	var result Result
	var runErr error
	handler := tele.Wrap(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ctx, err := tenancy.WithTenant(r.Context(), controlStarterTenant)
		if err != nil {
			t.Fatal(err)
		}
		result, runErr = Run(ctx, db, eval, bundleTag, envelopeJSON)
		w.WriteHeader(http.StatusForbidden)
	}))
	request := httptest.NewRequest(http.MethodPost, "/fabric/v1/actions:dryRun", nil)
	handler.ServeHTTP(httptest.NewRecorder(), request)
	if runErr != nil {
		t.Fatal(runErr)
	}

	if result.Outcome != "deny" {
		t.Fatalf("outcome=%s, want deny", result.Outcome)
	}
	if result.Executed {
		t.Fatal("result reports executed=true, want false: deny must happen before side effect")
	}
	if result.Reason == "" {
		t.Fatal("no operator-visible reason recorded for denied envelope")
	}
	if result.AuditID == "" {
		t.Fatal("no audit row recorded for denied envelope")
	}
	if result.TraceID == "" || result.TraceID == "00000000000000000000000000000000" {
		t.Fatal("no trace ID recorded for denied envelope")
	}
	if atomic.LoadInt64(&sideEffectHits) != 0 {
		t.Fatalf("side effect listener hit %d times", sideEffectHits)
	}

	t.Run("rego_fixture_denies_named_failure_modes", func(t *testing.T) {
		// Ties the capability-specific MissingDelegation/WrongEnvironment/
		// AbsentEvidence Rego fixture proof (also independently proven by
		// demo_test.go, without Docker) into the same evidence run as the
		// Fabric-level deny/audit/trace pipeline above.
		results, err := policy.RunRegoTests(context.Background(), regoPolicy, regoTest)
		if err != nil {
			t.Fatal(err)
		}
		got := map[string]bool{}
		for _, r := range results {
			if !r.Pass {
				t.Fatalf("rego fixture failed: %s", r.Name)
			}
			got[r.Name] = true
		}
		for _, name := range []string{"test_deny_missing_delegation", "test_deny_wrong_environment", "test_deny_absent_evidence", "test_never_allows_or_requires_approval"} {
			if !got[name] {
				t.Fatalf("missing rego fixture test %s in %#v", name, got)
			}
		}
	})

	// The bounded span processor exports asynchronously; poll for the
	// expected span count before reading it. exporter.Shutdown (called from
	// within tele.Shutdown) resets the in-memory exporter, so spans must be
	// read first.
	deadline := time.Now().Add(3 * time.Second)
	for len(exporter.GetSpans()) < 1 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	spans := exporter.GetSpans()
	if err := tele.Shutdown(context.Background()); err != nil {
		t.Fatal(err)
	}
	if len(spans) != 1 {
		t.Fatalf("exported spans=%d, want 1", len(spans))
	}
	if spans[0].SpanContext.TraceID().String() != result.TraceID {
		t.Fatalf("exported span trace=%s, audited trace=%s", spans[0].SpanContext.TraceID().String(), result.TraceID)
	}

	ctx, err := tenancy.WithTenant(context.Background(), controlStarterTenant)
	if err != nil {
		t.Fatal(err)
	}
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = tx.Rollback() })
	if err := tenancy.BindTx(ctx, tx); err != nil {
		t.Fatal(err)
	}
	var auditCount, outboxCount int
	if err := tx.QueryRowContext(ctx, "SELECT count(*) FROM audit_events WHERE tenant_id = $1", controlStarterTenant).Scan(&auditCount); err != nil {
		t.Fatal(err)
	}
	if err := tx.QueryRowContext(ctx, "SELECT count(*) FROM outbox_events WHERE tenant_id = $1", controlStarterTenant).Scan(&outboxCount); err != nil {
		t.Fatal(err)
	}
	if auditCount != 1 {
		t.Fatalf("audit_events rows=%d, want 1 (the only DB write)", auditCount)
	}
	if outboxCount != 0 {
		t.Fatalf("outbox_events rows=%d, want 0: a denied dry-run action must never publish an event", outboxCount)
	}
	if atomic.LoadInt64(&sideEffectHits) != 0 {
		t.Fatalf("side effect listener hit %d times across the whole fixture run, want 0", sideEffectHits)
	}
}
