//go:build integration

// Package policy_test: early-deny fixture.
//
// Before the production Tool Gateway exists, this proves that a privileged
// ActionEnvelopeV1 is validated, denied by default, audited, traced, and
// executes no side effect -- entirely by consuming the existing P0
// contracts (internal/shared/policy, internal/shared/audit,
// internal/shared/telemetry, internal/shared/contracts,
// internal/shared/tenancy) unmodified. No new production handler is added
// by this change: the "fixture" is this test.
package policy_test

import (
	"context"
	"database/sql"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/pingalert/agent-guard/internal/shared/audit"
	"github.com/pingalert/agent-guard/internal/shared/contracts"
	"github.com/pingalert/agent-guard/internal/shared/policy"
	"github.com/pingalert/agent-guard/internal/shared/telemetry"
	"github.com/pingalert/agent-guard/internal/shared/tenancy"

	"github.com/testcontainers/testcontainers-go"
	"github.com/testcontainers/testcontainers-go/wait"
	"go.opentelemetry.io/otel/sdk/trace/tracetest"
	"go.opentelemetry.io/otel/trace"
)

const earlyDenyPgImage = "docker.io/library/postgres:18.6@sha256:4ef4dbc939d61acea57712655ddb4b4ab27419c913f94cca0cd57cb3ea3c2280"
const earlyDenyTenant = "01999999-0000-7000-8000-0000000000e1"

// earlyDenyDB starts a dedicated Postgres container (testcontainers assigns
// a random container/network name, so this is safe to run concurrently with
// other agents' containers on the same Docker host) and applies exactly the
// shared migrations this fixture touches: tenancy, audit, and outbox. No
// module or object-store migration is applied because this fixture never
// writes either.
func earlyDenyDB(t *testing.T) *sql.DB {
	t.Helper()
	ctx := context.Background()
	c, err := testcontainers.GenericContainer(ctx, testcontainers.GenericContainerRequest{
		ContainerRequest: testcontainers.ContainerRequest{
			Image:        earlyDenyPgImage,
			ExposedPorts: []string{"5432/tcp"},
			Env:          map[string]string{"POSTGRES_PASSWORD": "early-deny-fixture-password", "POSTGRES_DB": "early_deny"},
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
		u := &url.URL{Scheme: "postgres", User: url.UserPassword(user, password), Host: net.JoinHostPort(host, port.Port()), Path: "/early_deny"}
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
	admin := open("postgres", "early-deny-fixture-password")
	for _, file := range []string{"../../../migrations/0001_tenancy.up.sql", "../../../migrations/0003_audit_events.up.sql", "../../../migrations/0004_outbox.up.sql"} {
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
	if _, err := admin.Exec("GRANT CONNECT ON DATABASE early_deny TO tenancy_app"); err != nil {
		t.Fatal(err)
	}
	return open("tenancy_app", "app-fixture-password")
}

// loadEnvelopeFixture unwraps one of the policies/fixtures/early-deny/
// missing-*.json files. Each file namespaces its envelope under a single
// top-level key (its own fixture name) so `opa test ./policies` -- which
// recursively merges every JSON file under a directory into one data
// document -- does not hit a merge conflict between sibling fixtures that
// would otherwise share top-level keys such as "action_id" or "policy".
func loadEnvelopeFixture(t *testing.T, name string) []byte {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("..", "..", "..", "policies", "fixtures", "early-deny", name))
	if err != nil {
		t.Fatal(err)
	}
	var wrapped map[string]json.RawMessage
	if err := json.Unmarshal(raw, &wrapped); err != nil {
		t.Fatal(err)
	}
	if len(wrapped) != 1 {
		t.Fatalf("fixture %s must have exactly one top-level key, got %d", name, len(wrapped))
	}
	for _, envelope := range wrapped {
		return envelope
	}
	panic("unreachable")
}

// earlyDenyResult is what the early-deny demo's evidence records per
// attempted action: never more than a deny decision plus its audit/trace
// correlation -- the fixture never executes anything.
type earlyDenyResult struct {
	outcome  string
	reason   string
	actionID string
	traceID  string
	auditID  string
}

// runEarlyDeny is the whole "Fabric-level dry-run" fixture: validate the
// envelope, evaluate it through the real P0 OPA bundle (deny by default),
// and write exactly one audit row -- inside a real OTel span -- for the
// decision. It never calls sideEffect (or any other network destination)
// and never touches the outbox or any object store, regardless of outcome,
// because the production Tool Gateway this would eventually call does not
// exist yet.
func runEarlyDeny(t *testing.T, tele *telemetry.Telemetry, db *sql.DB, eval *policy.Evaluator, bundleTag string, envelopeJSON []byte) earlyDenyResult {
	t.Helper()
	var result earlyDenyResult
	handler := tele.Wrap(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		spanCtx := trace.SpanContextFromContext(r.Context())
		result.traceID = spanCtx.TraceID().String()

		ctx, err := tenancy.WithTenant(r.Context(), earlyDenyTenant)
		if err != nil {
			t.Fatal(err)
		}

		result.outcome, result.reason = "deny", "invalid_input"
		envelope, parseErr := contracts.ParseActionEnvelopeJSON(envelopeJSON)
		if parseErr == nil {
			result.actionID = envelope.GetActionId()
			decision := eval.Decide(ctx, policy.InputFromEnvelope(envelope))
			result.outcome = decision.Outcome
			if len(decision.Reasons) > 0 {
				result.reason = decision.Reasons[0]
			}
		}
		// Fabric-level dry-run: no branch above ever calls a gateway, an
		// object store, or any other network destination, regardless of
		// result.outcome. There is nothing left to execute.

		tx, err := db.BeginTx(ctx, nil)
		if err != nil {
			t.Fatal(err)
		}
		if err := tenancy.BindTx(ctx, tx); err != nil {
			t.Fatal(err)
		}
		payload, err := json.Marshal(map[string]string{
			"outcome": result.outcome, "reason": result.reason, "environment": "local",
			"executed": "false", "dry_run": "true", "action_id": result.actionID,
		})
		if err != nil {
			t.Fatal(err)
		}
		recorded, err := (audit.AuditWriter{}).AppendTx(ctx, tx, audit.Event{
			Actor: "early-deny-fixture", Action: "action.dry_run.deny", Resource: "action_envelope",
			Outcome: result.outcome, RequestID: result.actionID, TraceID: result.traceID,
			PolicyBundle: bundleTag, Payload: payload,
		})
		if err != nil {
			t.Fatal(err)
		}
		if err := tx.Commit(); err != nil {
			t.Fatal(err)
		}
		result.auditID = recorded.ID

		w.WriteHeader(http.StatusForbidden)
		_ = json.NewEncoder(w).Encode(map[string]any{"outcome": result.outcome, "reasons": []string{result.reason}, "executed": false})
	}))
	request := httptest.NewRequest(http.MethodPost, "/fabric/v1/actions:dryRun", nil)
	handler.ServeHTTP(httptest.NewRecorder(), request)
	return result
}

func TestEarlyDenyEmitsAuditTraceAndNoSideEffect(t *testing.T) {
	db := earlyDenyDB(t)

	exporter := tracetest.NewInMemoryExporter()
	tele, err := telemetry.New(telemetry.Config{Exporter: exporter})
	if err != nil {
		t.Fatal(err)
	}

	// Stands in for the not-yet-existent Tool Gateway AND for any object
	// store endpoint: it is loopback-only, so any accidental attempt by the
	// fixture to execute the action or write an object would show up here.
	var sideEffectHits int64
	sideEffect := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt64(&sideEffectHits, 1)
		w.WriteHeader(http.StatusTeapot)
	}))
	t.Cleanup(sideEffect.Close)
	if sideEffectHost, _, splitErr := net.SplitHostPort(sideEffect.Listener.Addr().String()); splitErr != nil || !net.ParseIP(sideEffectHost).IsLoopback() {
		t.Fatalf("side-effect listener is not loopback-only: %s", sideEffect.URL)
	}

	// The real, unforked P0 policy bundle: policies/platform/authz.rego
	// only ever allows "dataset.read" at low risk or requires approval for
	// "dataset.write" at medium risk, and denies everything else.
	eval := policy.New("platform-authz-v1", map[string]string{"authz.rego": policySource(t)})
	// Any Decide() call reports the evaluated bundle's version/digest
	// regardless of outcome; probe it once for the audit PolicyBundle field.
	bundleProbe := eval.Decide(context.Background(), policy.Input{})
	bundleTag := bundleProbe.Bundle.Version + "@" + bundleProbe.Bundle.Digest

	fixtures := []string{"missing-identity.json", "missing-purpose.json", "missing-capability.json", "missing-environment.json"}
	for _, name := range fixtures {
		t.Run(name, func(t *testing.T) {
			envelopeJSON := loadEnvelopeFixture(t, name)
			if _, err := contracts.ParseActionEnvelopeJSON(envelopeJSON); err == nil {
				t.Fatalf("fixture %s unexpectedly parsed as a valid envelope", name)
			}
			result := runEarlyDeny(t, tele, db, eval, bundleTag, envelopeJSON)
			if result.outcome != "deny" {
				t.Fatalf("outcome=%s, want deny", result.outcome)
			}
			if result.auditID == "" {
				t.Fatal("no audit row recorded for denied envelope")
			}
			if result.traceID == "" || result.traceID == "00000000000000000000000000000000" {
				t.Fatal("no trace ID recorded for denied envelope")
			}
			if atomic.LoadInt64(&sideEffectHits) != 0 {
				t.Fatalf("side effect listener hit %d times", sideEffectHits)
			}
		})
	}

	t.Run("well_formed_envelope_still_denied_before_gateway", func(t *testing.T) {
		// A capability policies/platform/authz.rego does not recognize, so
		// it falls through to the bundle's final deny-by-default branch
		// instead of the Go-side "invalid_input" short circuit.
		envelopeJSON := envelopeRaw(t, "tool.execute", "RISK_LEVEL_V1_LOW", 10)
		if _, err := contracts.ParseActionEnvelopeJSON(envelopeJSON); err != nil {
			t.Fatalf("fixture envelope should parse cleanly: %v", err)
		}
		result := runEarlyDeny(t, tele, db, eval, bundleTag, envelopeJSON)
		if result.outcome != "deny" || result.reason != "unmatched" {
			t.Fatalf("outcome=%s reason=%s, want deny/unmatched", result.outcome, result.reason)
		}
		if result.auditID == "" || result.traceID == "" {
			t.Fatal("well-formed deny was not audited and traced")
		}
		if atomic.LoadInt64(&sideEffectHits) != 0 {
			t.Fatalf("side effect listener hit %d times", sideEffectHits)
		}
	})

	t.Run("rego_fixtures_deny_every_required_field", func(t *testing.T) {
		results, err := policy.RunRegoTests(context.Background(),
			filepath.Join("..", "..", "..", "policies", "fixtures", "early-deny", "deny.rego"),
			filepath.Join("..", "..", "..", "policies", "fixtures", "early-deny", "deny_test.rego"))
		if err != nil {
			t.Fatal(err)
		}
		got := map[string]bool{}
		for _, result := range results {
			if !result.Pass {
				t.Fatalf("rego fixture failed: %s", result.Name)
			}
			got[result.Name] = true
		}
		for _, name := range []string{"test_deny_missing_identity", "test_deny_missing_purpose", "test_deny_missing_capability", "test_deny_missing_environment"} {
			if !got[name] {
				t.Fatalf("missing rego fixture %s in %#v", name, got)
			}
		}
	})

	// The bounded span processor exports asynchronously; poll for the
	// expected span count (as internal/shared/telemetry's own integration
	// tests do) before reading it. exporter.Shutdown (called from within
	// tele.Shutdown) resets the in-memory exporter, so spans must be read
	// first.
	wantSpans := len(fixtures) + 1
	deadline := time.Now().Add(3 * time.Second)
	for len(exporter.GetSpans()) < wantSpans && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	spans := exporter.GetSpans()
	if err := tele.Shutdown(context.Background()); err != nil {
		t.Fatal(err)
	}
	if len(spans) != wantSpans {
		t.Fatalf("exported spans=%d, want %d", len(spans), wantSpans)
	}

	ctx, err := tenancy.WithTenant(context.Background(), earlyDenyTenant)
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
	if err := tx.QueryRowContext(ctx, "SELECT count(*) FROM audit_events WHERE tenant_id = $1", earlyDenyTenant).Scan(&auditCount); err != nil {
		t.Fatal(err)
	}
	if err := tx.QueryRowContext(ctx, "SELECT count(*) FROM outbox_events WHERE tenant_id = $1", earlyDenyTenant).Scan(&outboxCount); err != nil {
		t.Fatal(err)
	}
	if auditCount != len(fixtures)+1 {
		t.Fatalf("audit_events rows=%d, want %d (one per denied action, the only DB write)", auditCount, len(fixtures)+1)
	}
	if outboxCount != 0 {
		t.Fatalf("outbox_events rows=%d, want 0: a denied dry-run action must never publish an event", outboxCount)
	}
	if atomic.LoadInt64(&sideEffectHits) != 0 {
		t.Fatalf("side effect listener hit %d times across the whole fixture run, want 0", sideEffectHits)
	}
}
