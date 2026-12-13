//go:build integration

package invoke

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/pingalert/agent-guard/internal/modules/governance/agent"
	"github.com/pingalert/agent-guard/internal/shared/qualification"
)

const (
	attAgent   = "01999999-0000-7000-8000-0000000a70a1"
	attVersion = "01999999-0000-7000-8000-0000000a70c1"
)

// TestAttestationPublicClientNoDEPSQL is the cross-pack test: a real run start (agent registry,
// Postgres, RLS) whose qualification list and attested evidence come only from the public DEP
// HTTP contract, read by the public qualification client through the production cache, while no
// DEP table exists in the database (asserted by `to_regclass`). Valid evidence starts the run
// atomically and starts its taint once; missing, stale, revoked, unverifiable and
// fingerprint-mismatched evidence is 412 before anything is written, with one committed,
// tenant-bound denial audit row each; an outage is 503; dep.promotion off skips the check. The
// invoke package neither imports dataeval nor holds DEP SQL.
func TestAttestationPublicClientNoDEPSQL(t *testing.T) {
	fx := mustFixture(t)
	assertNoDEPImportOrSQL(t)
	assertNoDEPTables(t, fx.admin)
	t.Cleanup(func() { RegisterAttestationChecker(nil) })

	now := time.Now().UTC().Truncate(time.Second)
	server, srv := newAttServer(t)
	client, err := qualification.NewClient(qualification.Config{BaseURL: srv.URL, HTTPClient: srv.Client(), Keyring: attRing(t),
		Authorize: func(_ context.Context, r *http.Request) error {
			r.Header.Set("Authorization", "Bearer forwarded-caller")
			return nil
		}})
	if err != nil {
		t.Fatal(err)
	}
	subjects := SubjectResolverFunc(func(_ context.Context, req StartRequest) (qualification.Subject, error) {
		if req.AgentVersionID != attVersion || req.TenantID != tenantA {
			return qualification.Subject{}, errors.New("unexpected subject request")
		}
		return attSubject(), nil
	})
	if err = InstallAttestation(AttestationConfig{Verifier: client, Subjects: subjects, DB: fx.app}); err != nil {
		t.Fatal(err)
	}
	store := &fakeRunStore{}
	runTaint, err := NewRunTaint(store, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	promotion := true
	gate := NewGate(WithPromotion(func(context.Context) (bool, error) { return promotion, nil }),
		WithQualificationReader(HTTPReader{BaseURL: srv.URL, Authorize: func(_ context.Context, r *http.Request) error {
			r.Header.Set("Authorization", "Bearer forwarded-caller")
			return nil
		}}))
	var mu sync.Mutex
	ids := []string{attAgent, attVersion}
	for i := 1; i <= 20; i++ {
		ids = append(ids, fmt.Sprintf("01999999-0000-7000-8000-0000000a7e%02d", i))
	}
	next := 0
	svc := agent.NewService(fx.app, agent.WithPack(func(context.Context) bool { return true }), agent.WithIDs(func() (string, error) {
		mu.Lock()
		defer mu.Unlock()
		if next >= len(ids) {
			return "", agent.ErrUnavailable
		}
		next++
		return ids[next-1], nil
	}), gate.StartGuard(), runTaint.StartHook())
	h := agent.NewHandler(svc)
	if rec := do(t, h, http.MethodPost, "/v1/agents", tenantA, "admin", "att-seed-agent",
		`{"name":"attested-agent","origin":"hosted","attachment_mode":"hosted","control_mode":"observe","observation_traces":"required","sponsor_principal_id":"`+unitCaller+`"}`); rec.Code != 201 {
		t.Fatalf("seed agent: %d %s", rec.Code, rec.Body)
	}
	if rec := do(t, h, http.MethodPost, "/v1/agents/"+attAgent+"/versions", tenantA, "admin", "att-seed-version",
		`{"artifact_digest":"sha256:`+strings.Repeat("1", 64)+`","config_digest":"sha256:`+strings.Repeat("2", 64)+`"}`); rec.Code != 201 {
		t.Fatalf("seed version: %d %s", rec.Code, rec.Body)
	}
	runPath := "/v1/agents/" + attAgent + "/runs"
	body := `{"agent_version_id":"` + attVersion + `","purpose":"evaluate","environment":"local"}`
	statement := func(qid string, ev attEvidence) []byte {
		raw := attResponse(t, qid, now, ev)
		// attResponse attests the unit-test version and tenant; re-sign for this agent version.
		var resp qualification.AttestationResponseV1
		if err := json.Unmarshal(raw, &resp); err != nil {
			t.Fatal(err)
		}
		st, err := qualification.ParseStatement(resp.Statement)
		if err != nil {
			t.Fatal(err)
		}
		version := attVersion
		if ev.Version == "other" {
			version = otherVersion
		}
		rebuilt, err := qualification.BuildStatement(qid, st.TenantID, version, st.State, st.Envelope)
		if err != nil {
			t.Fatal(err)
		}
		att, err := qualification.Sign(rebuilt, attTrusted)
		if err != nil {
			t.Fatal(err)
		}
		resp.Statement, resp.KeyID, resp.Signature = json.RawMessage(att.Statement), att.KeyID, att.Signature
		if ev.FlipSignature {
			resp.Signature = resp.Signature[:len(resp.Signature)-1] + map[bool]string{true: "1", false: "0"}[strings.HasSuffix(resp.Signature, "0")]
		}
		out, _ := json.Marshal(resp)
		return out
	}
	list := func(qid string) []byte {
		return []byte(`{"items":[{"id":"` + qid + `","agent_version_id":"` + attVersion + `","benchmark_version_id":"` + attBenchmark +
			`","state":"QUALIFIED","expires_at":"` + now.Add(240*time.Hour).Format(time.RFC3339) + `","current":true}]}`)
	}
	denials := func(reason string) int {
		return scalar(t, fx.admin, `SELECT count(*) FROM audit_events WHERE tenant_id = $1 AND action = $2 AND payload_redacted->>'reason' = $3`,
			tenantA, DeniedAction, reason)
	}
	f := false
	cases := []struct {
		name, serve, reason string
		evidence            attEvidence
		status              int
	}{
		{"missing", "not_found", ReasonMissing, attEvidence{}, 412},
		{"stale", "ok", ReasonStale, attEvidence{Current: &f}, 412},
		{"revoked", "ok", ReasonRevoked, attEvidence{Revoked: true}, 412},
		{"unverifiable", "ok", ReasonUnverifiable, attEvidence{FlipSignature: true}, 412},
		{"fingerprint_mismatched", "ok", ReasonFingerprintMismatch, attEvidence{Subject: "model"}, 412},
		{"other_version", "ok", ReasonFingerprintMismatch, attEvidence{Version: "other"}, 412},
		{"outage", "server_error", ReasonUnavailable, attEvidence{}, 503},
	}
	for i, c := range cases {
		qid := fmt.Sprintf("01999999-0000-7000-8000-0000000a7f%02d", i+1)
		server.mu.Lock()
		server.list = list(qid)
		server.mu.Unlock()
		server.set(qid, c.serve, statement(qid, c.evidence))
		before := denials(c.reason)
		key := "att-run-" + c.name
		code := map[int]string{412: "ERROR_CODE_V1_FAILED_PRECONDITION", 503: "ERROR_CODE_V1_UNAVAILABLE"}[c.status]
		assertErr(t, do(t, h, http.MethodPost, runPath, tenantA, "operator", key, body), c.status, code)
		assertNothingStarted(t, fx.admin, key)
		if server.count(qid) == 0 {
			t.Fatalf("%s: evidence never fetched through the public client", c.name)
		}
		if got := denials(c.reason); got != before+1 {
			t.Fatalf("%s: denial audit rows %d -> %d", c.name, before, got)
		}
	}
	if len(store.starts) != 0 {
		t.Fatalf("denied starts started run taint: %+v", store.starts)
	}
	var payload string
	if err = fx.admin.QueryRow(`SELECT payload_redacted::text FROM audit_events WHERE action = $1 AND payload_redacted->>'reason' = 'revoked'`,
		DeniedAction).Scan(&payload); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(payload, attVersion) || !strings.Contains(payload, qualification.AttestationRefPrefix) {
		t.Fatalf("denial payload = %s", payload)
	}
	// Tenant B never sees tenant A's denials (RLS on audit_events, app role).
	if n := tenantCount(t, fx.app, tenantB, `SELECT count(*) FROM audit_events WHERE action = $1`, DeniedAction); n != 0 {
		t.Fatalf("tenant B sees %d of tenant A's denials", n)
	}

	// Valid evidence: the run starts atomically and its taint starts exactly once.
	valid := "01999999-0000-7000-8000-0000000a7f99"
	server.mu.Lock()
	server.list = list(valid)
	server.mu.Unlock()
	server.set(valid, "ok", statement(valid, attEvidence{}))
	rec := do(t, h, http.MethodPost, runPath, tenantA, "operator", "att-run-valid", body)
	if rec.Code != 201 {
		t.Fatalf("valid: %d %s", rec.Code, rec.Body)
	}
	var run agent.AgentRun
	if err = json.Unmarshal(rec.Body.Bytes(), &run); err != nil {
		t.Fatal(err)
	}
	assertStartedAtomically(t, fx.admin, string(run.ID), "att-run-valid", false)
	if len(store.starts) != 1 || store.starts[0].ID != string(run.ID) || store.tenant[0] != tenantA ||
		!store.starts[0].LeaseUntil.Equal(run.StartedAt.Add(time.Hour)) {
		t.Fatalf("taint starts = %+v", store.starts)
	}
	// An idempotent replay creates nothing and starts no second taint.
	if replay := do(t, h, http.MethodPost, runPath, tenantA, "operator", "att-run-valid", body); replay.Code != 201 || len(store.starts) != 1 {
		t.Fatalf("replay: %d starts %d", replay.Code, len(store.starts))
	}
	// A taint store failure aborts an otherwise admitted start.
	store.mu.Lock()
	store.err = errors.New("valkey down")
	store.mu.Unlock()
	assertErr(t, do(t, h, http.MethodPost, runPath, tenantA, "operator", "att-run-taint-down", body), 503, "ERROR_CODE_V1_UNAVAILABLE")
	assertNothingStarted(t, fx.admin, "att-run-taint-down")
	store.mu.Lock()
	store.err = nil
	store.mu.Unlock()

	// dep.promotion off: no evidence fetched and the run starts.
	promotion = false
	hits := server.total()
	if rec = do(t, h, http.MethodPost, runPath, tenantA, "operator", "att-run-pack-off", body); rec.Code != 201 || server.total() != hits {
		t.Fatalf("pack off: %d %s fetches %d->%d", rec.Code, rec.Body, hits, server.total())
	}
}

// tenantCount runs a count as the application role bound to tenant.
func tenantCount(t *testing.T, db *sql.DB, tenant, query string, args ...any) int {
	t.Helper()
	tx, err := db.Begin()
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	if _, err = tx.Exec("SELECT set_config('app.tenant_id', $1, true)", tenant); err != nil {
		t.Fatal(err)
	}
	var n int
	if err = tx.QueryRow(query, args...).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}
