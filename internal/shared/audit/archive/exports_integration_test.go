//go:build integration

package archive

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/pingalert/agent-guard/internal/adapters/secrets"
	"github.com/pingalert/agent-guard/internal/shared/audit"
	"github.com/pingalert/agent-guard/internal/shared/tenancy"
	"github.com/lib/pq"
)

// the SIEM export operations against Postgres 18.6 as tenancy_app and an in-process TLS HEC.

// hecEvent is the part of one HEC event the tests read.
type hecEvent struct {
	ID           string `json:"id"`
	Sequence     int64  `json:"sequence"`
	PreviousHash string `json:"previous_hash"`
	EventHash    string `json:"event_hash"`
	HashVerified bool   `json:"hash_verified"`
}

// hecRequest is one accepted HEC request.
type hecRequest struct {
	key, auth, signature string
	events               []hecEvent
}

// exportReceiver is the in-process TLS HEC: it checks Authorization: Splunk <token> and the X-Ent-* signature,
// deduplicates by Idempotency-Key, records each accepted request's key and event ids in arrival order, and can answer
// 503 to the next N requests (or to every request) and delay each request.
type exportReceiver struct {
	server     *httptest.Server
	secret     []byte
	mu         sync.Mutex
	seenKeys   map[string]bool
	seenNonces map[string]bool
	failNext   int
	failAll    bool
	delay      time.Duration
	requests   []hecRequest
}

func newExportReceiver(t *testing.T, secret []byte) *exportReceiver {
	t.Helper()
	rx := &exportReceiver{secret: secret, seenKeys: map[string]bool{}, seenNonces: map[string]bool{}}
	rx.server = httptest.NewTLSServer(http.HandlerFunc(rx.serve))
	t.Cleanup(rx.server.Close)
	return rx
}

func (rx *exportReceiver) serve(w http.ResponseWriter, r *http.Request) {
	body, _ := io.ReadAll(r.Body)
	rx.mu.Lock()
	delay := rx.delay
	rx.mu.Unlock()
	if delay > 0 {
		time.Sleep(delay)
	}
	rx.mu.Lock()
	defer rx.mu.Unlock()
	if r.URL.Path != hecPath || r.Header.Get("Authorization") != "Splunk "+testHECToken {
		w.WriteHeader(http.StatusUnauthorized)
		return
	}
	if err := VerifySignature(rx.secret, r.Header, body, time.Now(), 5*time.Minute, func(n string) bool { return rx.seenNonces[n] }); err != nil {
		w.WriteHeader(http.StatusUnauthorized)
		return
	}
	rx.seenNonces[r.Header.Get(HeaderNonce)] = true
	if rx.failAll || rx.failNext > 0 {
		if rx.failNext > 0 {
			rx.failNext--
		}
		w.WriteHeader(http.StatusServiceUnavailable)
		return
	}
	key := r.Header.Get("Idempotency-Key")
	if !rx.seenKeys[key] {
		rx.seenKeys[key] = true
		req := hecRequest{key: key, auth: r.Header.Get("Authorization"), signature: r.Header.Get(HeaderSignature)}
		for _, line := range strings.Split(strings.TrimSpace(string(body)), "\n") {
			var ev struct {
				Event hecEvent `json:"event"`
			}
			if err := json.Unmarshal([]byte(line), &ev); err != nil {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			req.events = append(req.events, ev.Event)
		}
		rx.requests = append(rx.requests, req)
	}
	w.WriteHeader(http.StatusOK)
}

func (rx *exportReceiver) set(failNext int, failAll bool, delay time.Duration) {
	rx.mu.Lock()
	defer rx.mu.Unlock()
	rx.failNext, rx.failAll, rx.delay = failNext, failAll, delay
}

func (rx *exportReceiver) accepted() []hecRequest {
	rx.mu.Lock()
	defer rx.mu.Unlock()
	return append([]hecRequest(nil), rx.requests...)
}

// forOperation is the accepted requests whose aex:<operation>:<cursor> key names id.
func (rx *exportReceiver) forOperation(id string) []hecRequest {
	var out []hecRequest
	for _, r := range rx.accepted() {
		if strings.HasPrefix(r.key, "aex:"+id+":") {
			out = append(out, r)
		}
	}
	return out
}

func eventsOf(reqs []hecRequest) []hecEvent {
	var out []hecEvent
	for _, r := range reqs {
		out = append(out, r.events...)
	}
	return out
}

// observedResults records what a worker reports through Observe.
type observedResults struct {
	mu   sync.Mutex
	list []string
}

func (o *observedResults) add(r string) {
	o.mu.Lock()
	defer o.mu.Unlock()
	o.list = append(o.list, r)
}

func (o *observedResults) take() []string {
	o.mu.Lock()
	defer o.mu.Unlock()
	out := o.list
	o.list = nil
	return out
}

func sameResults(got []string, want ...string) bool {
	if len(got) != len(want) {
		return false
	}
	for i := range got {
		if got[i] != want[i] {
			return false
		}
	}
	return true
}

// countedSecrets answers the first ok Gets and fails every later one.
type countedSecrets struct {
	mu    sync.Mutex
	inner secrets.SecretProvider
	ok, n int
}

func (c *countedSecrets) Get(ctx context.Context, name string) ([]byte, error) {
	c.mu.Lock()
	c.n++
	n := c.n
	c.mu.Unlock()
	if n > c.ok {
		return nil, errors.New("secret removed")
	}
	return c.inner.Get(ctx, name)
}

type exEnv struct {
	env
	rx             *exportReceiver
	host           string
	svc            *ExportService
	adminA, adminB context.Context
}

// exSetup is setup(t, false) (Postgres 18.6, the trail fixture of two tenants, the memory store, no MinIO) plus the
// HEC receiver and an ExportService on tenancy_app with the receiver's host and the clock e.now.
func exSetup(t *testing.T) *exEnv {
	t.Helper()
	e := setup(t, false)
	rx := newExportReceiver(t, testSecret)
	u, err := url.Parse(rx.server.URL)
	if err != nil {
		t.Fatal(err)
	}
	x := &exEnv{env: e, rx: rx, host: u.Hostname()}
	x.svc = &ExportService{DB: e.app, AllowedHosts: []string{x.host}, Now: func() time.Time { return e.now }}
	x.adminA = tenantCtx(t, e.tenant, "admin", e.f.PrincipalID)
	x.adminB = tenantCtx(t, e.foreign, "admin", e.f.PrincipalID)
	return x
}

func (x *exEnv) input(index string) StartInput {
	s := func(v string) *string { return &v }
	return StartInput{Kind: s("splunk_hec"), Endpoint: s(x.rx.server.URL + hecPath), Index: s(index), HECTokenSecret: s("hec"),
		SigningSecret: s("hmac"), From: s(x.f.windowStart().Format(time.RFC3339)), To: s(x.f.WindowEnd.Format(time.RFC3339))}
}

func (x *exEnv) start(t *testing.T, ctx context.Context, key, index string) ExportOperation {
	t.Helper()
	op, err := x.svc.Start(ctx, key, x.input(index))
	if err != nil {
		t.Fatalf("start %s: %v", key, err)
	}
	return op
}

// secretValues maps both tenants' hec and hmac references to hec and testSecret.
func (x *exEnv) secretValues(hec string) map[string][]byte {
	m := map[string][]byte{}
	for _, tn := range []string{x.tenant, x.foreign} {
		m[exportSecretPrefix(tn)+"hec"] = []byte(hec)
		m[exportSecretPrefix(tn)+"hmac"] = testSecret
	}
	return m
}

func exWorkerID(t *testing.T) string {
	t.Helper()
	id, err := newUUIDv7(time.Now())
	if err != nil {
		t.Fatal(err)
	}
	return id
}

// worker is the receiver's exporter (MaxAttempts 3, 1 ms backoff) over PostgresExportLedger on tenancy_app, a
// LocalStub of the tenants' references (values, or both tenants' hec and hmac), BatchSize 4, SliceBatches 100 and
// the clock e.now.
func (x *exEnv) worker(t *testing.T, id string, values map[string][]byte) *ExportWorker {
	t.Helper()
	if values == nil {
		values = x.secretValues(testHECToken)
	}
	return &ExportWorker{DB: x.app, WorkerID: id, Now: func() time.Time { return x.now }, BatchSize: 4, SliceBatches: 100,
		Exporter: &SIEMExporter{Ledger: PostgresExportLedger{DB: x.app}, Secrets: secrets.NewLocalStub(values), Client: x.rx.server.Client(),
			AllowedHosts: []string{x.host}, MaxAttempts: 3, Backoff: func(int) time.Duration { return time.Millisecond }}}
}

// op reads an operation as the superuser.
func (x *exEnv) op(t *testing.T, id string) ExportOperation {
	t.Helper()
	op, err := scanExport(x.admin.QueryRow("SELECT "+exportColumns+" FROM audit_siem_exports WHERE id = $1", id))
	if err != nil {
		t.Fatalf("read operation %s: %v", id, err)
	}
	return op
}

// expected is the SQL count of the tenant's events with sequence <= the head in the window.
func (x *exEnv) expected(t *testing.T, op ExportOperation) int64 {
	t.Helper()
	var n int64
	if err := x.admin.QueryRow(`SELECT count(*) FROM audit_events WHERE tenant_id = $1 AND sequence <= $2 AND occurred_at >= $3 AND occurred_at <= $4`,
		op.tenantID, op.HeadSequence, op.From, op.To).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

// appendEvent appends one plain audit event of tenant at the given time.
func (x *exEnv) appendEvent(t *testing.T, tenant string, at time.Time) {
	t.Helper()
	ctx := tenantCtx(t, tenant, "", "")
	tx, err := x.app.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	if err := tenancy.BindTx(ctx, tx); err != nil {
		t.Fatal(err)
	}
	if _, err := (audit.AuditWriter{}).AppendTx(ctx, tx, audit.Event{OccurredAt: at, Actor: "system:fixture", Action: "dataset.sync",
		Resource: "dataset", Outcome: "success", Payload: json.RawMessage(`{"kind":"plain"}`)}); err != nil {
		t.Fatal(err)
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
}

func (x *exEnv) exec(t *testing.T, query string, args ...any) {
	t.Helper()
	if _, err := x.admin.Exec(query, args...); err != nil {
		t.Fatalf("%s: %v", query, err)
	}
}

// lapse ends an operation's lease now (the guard lets the lease columns change).
func (x *exEnv) lapse(t *testing.T, id string) {
	t.Helper()
	x.exec(t, "UPDATE audit_siem_exports SET lease_expires_at = now() - interval '1 second' WHERE id = $1 AND lease_expires_at IS NOT NULL", id)
}

// expire moves an operation's deadline into the past under session_replication_role = replica (the guard would
// refuse it), and lapses its lease when lapse is set.
func (x *exEnv) expire(t *testing.T, id string, lapse bool) {
	t.Helper()
	tx, err := x.admin.Begin()
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	stmts := []string{"SET LOCAL session_replication_role = replica", "UPDATE audit_siem_exports SET deadline_at = now() - interval '1 second' WHERE id = $1"}
	if lapse {
		stmts = append(stmts, "UPDATE audit_siem_exports SET lease_expires_at = now() - interval '1 second' WHERE id = $1 AND lease_expires_at IS NOT NULL")
	}
	for _, s := range stmts {
		var args []any
		if strings.Contains(s, "$1") {
			args = []any{id}
		}
		if _, err := tx.Exec(s, args...); err != nil {
			t.Fatalf("%s: %v", s, err)
		}
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
}

func (x *exEnv) tick(t *testing.T, w *ExportWorker) int {
	t.Helper()
	n, err := w.Tick(context.Background())
	if err != nil {
		t.Fatalf("tick: %v", err)
	}
	return n
}

func ceilDiv(a, b int64) int64 { return (a + b - 1) / b }

func TestSIEMExportOperationLifecycle(t *testing.T) {
	x := exSetup(t)
	x.appendEvent(t, x.tenant, x.f.windowStart().Add(-time.Hour)) // before the window: never exported
	var maxSeq int64
	if err := x.admin.QueryRow("SELECT max(sequence) FROM audit_events WHERE tenant_id = $1", x.tenant).Scan(&maxSeq); err != nil {
		t.Fatal(err)
	}
	op := x.start(t, x.adminA, "op-1", "ent_audit")
	if op.State != ExportQueued || op.CursorSequence != 0 || op.HeadSequence != maxSeq || !op.DeadlineAt.Equal(op.CreatedAt.Add(4*time.Hour)) {
		t.Fatalf("started: %+v (chain max %d)", op, maxSeq)
	}
	if again := x.start(t, x.adminA, "op-1", "ent_audit"); again.ID != op.ID {
		t.Fatalf("replay id %s, want %s", again.ID, op.ID)
	}
	if _, err := x.svc.Start(x.adminA, "op-1", x.input("other")); !errors.Is(err, ErrConflict) {
		t.Fatalf("same key, other body: %v", err)
	}
	x.appendEvent(t, x.tenant, x.f.windowStart().Add(time.Hour)) // in the window, after the head: never exported

	w := x.worker(t, exWorkerID(t), nil)
	if n := x.tick(t, w); n != 1 {
		t.Fatalf("tick ran %d operations", n)
	}
	done := x.op(t, op.ID)
	want := x.expected(t, done)
	if want != int64(len(x.f.Events)*3/2) {
		t.Fatalf("expected %d, want the fixture's %d in-window events", want, len(x.f.Events)*3/2)
	}
	if done.State != ExportSucceeded || done.Truncated || done.FinishedAt == nil || done.EventsExported != want ||
		int64(done.BatchesDelivered) != ceilDiv(want, 4) || done.CursorSequence <= 0 {
		t.Fatalf("finished: %+v (expected %d)", done, want)
	}
	reqs := x.rx.accepted()
	events := eventsOf(reqs)
	if len(reqs) != done.BatchesDelivered || int64(len(events)) != want {
		t.Fatalf("receiver holds %d events in %d requests, want %d in %d", len(events), len(reqs), want, done.BatchesDelivered)
	}
	last := int64(0)
	for _, ev := range events {
		if ev.Sequence <= last || ev.Sequence > done.HeadSequence || ev.EventHash == "" || ev.PreviousHash == "" || !ev.HashVerified {
			t.Fatalf("event %+v after sequence %d (head %d)", ev, last, done.HeadSequence)
		}
		last = ev.Sequence
	}
	for _, r := range reqs {
		if r.auth != "Splunk "+testHECToken || r.signature == "" {
			t.Fatalf("request %s without the HEC token or a signature", r.key)
		}
	}
	if n := count(t, x.admin, "SELECT count(*) FROM audit_events WHERE action = $1", ActionSIEMExportStart); n != 1 {
		t.Fatalf("start audit rows = %d", n)
	}
	if n := count(t, x.admin, "SELECT count(*) FROM audit_events WHERE action = $1", ActionSIEMExportFinish); n != 1 {
		t.Fatalf("finish audit rows = %d", n)
	}
	if n := count(t, x.admin, "SELECT count(*) FROM outbox_events WHERE event_type IN ($1, $2)", EventSIEMExportStarted, EventSIEMExportFinished); n != 2 {
		t.Fatalf("export events = %d", n)
	}
	rows, err := x.admin.Query(`SELECT payload_redacted::text FROM audit_events WHERE action IN ($1, $2)
        UNION ALL SELECT payload::text FROM outbox_events WHERE event_type IN ($3, $4)`,
		ActionSIEMExportStart, ActionSIEMExportFinish, EventSIEMExportStarted, EventSIEMExportFinished)
	if err != nil {
		t.Fatal(err)
	}
	for rows.Next() {
		var payload string
		if err := rows.Scan(&payload); err != nil {
			t.Fatal(err)
		}
		if strings.Contains(payload, x.rx.server.URL) || strings.Contains(payload, x.host) || strings.Contains(payload, "siem-export/") {
			t.Fatalf("payload carries the endpoint or a reference: %s", payload)
		}
	}
	rows.Close()
	if n := count(t, x.admin, "SELECT count(*) FROM audit_siem_exports WHERE id = $1 AND abs(extract(epoch FROM deadline_at - (started_at + interval '1 hour'))) < 60", op.ID); n != 1 {
		t.Fatal("deadline_at is not started_at + 1 hour")
	}
	if n := x.tick(t, w); n != 0 {
		t.Fatalf("second tick ran %d operations", n)
	}

	// A start whose audit append fails leaves no row.
	t.Cleanup(func() { _, _ = x.admin.Exec("GRANT INSERT ON outbox_events TO tenancy_app") })
	x.exec(t, "REVOKE INSERT ON outbox_events FROM tenancy_app")
	_, err = x.svc.Start(x.adminA, "op-rollback", x.input("ent_audit"))
	x.exec(t, "GRANT INSERT ON outbox_events TO tenancy_app")
	if !errors.Is(err, ErrUnavailable) {
		t.Fatalf("start with the outbox revoked: %v", err)
	}
	if n := count(t, x.admin, "SELECT count(*) FROM audit_siem_exports WHERE idempotency_key = 'op-rollback'"); n != 0 {
		t.Fatalf("rolled-back start left %d rows", n)
	}
	if n := count(t, x.admin, "SELECT count(*) FROM audit_events WHERE action = $1", ActionSIEMExportStart); n != 1 {
		t.Fatalf("rolled-back start wrote an audit row (%d)", n)
	}

	// Sparse window: the install-wide sequence aligned to X, 50 of B's events before the window, 7 in it.
	var lastValue sql.NullInt64
	if err := x.admin.QueryRow(`SELECT last_value FROM pg_sequences
        WHERE schemaname || '.' || sequencename = pg_get_serial_sequence('public.audit_events', 'sequence')`).Scan(&lastValue); err != nil {
		t.Fatal(err)
	}
	aligned := (lastValue.Int64/10 + 1) * 10
	x.exec(t, "SELECT setval(pg_get_serial_sequence('public.audit_events', 'sequence'), $1)", aligned)
	for i := 0; i < 50; i++ {
		x.appendEvent(t, x.foreign, x.f.windowStart().Add(-24*time.Hour+time.Duration(i)*time.Minute))
	}
	for i := 0; i < 7; i++ {
		x.appendEvent(t, x.foreign, x.f.windowStart().Add(time.Duration(i+1)*time.Hour))
	}
	sparse := x.start(t, x.adminB, "sparse-1", "ent_audit")
	if sparse.HeadSequence != aligned+57 {
		t.Fatalf("B's head %d, want X+57 = %d", sparse.HeadSequence, aligned+57)
	}
	sw := x.worker(t, exWorkerID(t), nil)
	sw.ScanRange, sw.BatchSize, sw.SliceDuration = 10, 4, time.Second
	for i := 0; i < 20 && x.op(t, sparse.ID).FinishedAt == nil; i++ {
		x.tick(t, sw)
	}
	got := x.op(t, sparse.ID)
	if got.State != ExportSucceeded || got.Truncated || got.EventsExported != 7 || got.BatchesDelivered != 2 || got.CursorSequence != got.HeadSequence {
		t.Fatalf("sparse window: %+v", got)
	}
	breqs := x.rx.forOperation(sparse.ID)
	wantKeys := []string{fmt.Sprintf("aex:%s:%d", sparse.ID, aligned+50), fmt.Sprintf("aex:%s:%d", sparse.ID, aligned+54)}
	if len(breqs) != 2 || breqs[0].key != wantKeys[0] || breqs[1].key != wantKeys[1] {
		var keys []string
		for _, r := range breqs {
			keys = append(keys, r.key)
		}
		t.Fatalf("B's keys %v, want %v", keys, wantKeys)
	}
	var wantIDs []string
	idRows, err := x.admin.Query("SELECT id::text FROM audit_events WHERE tenant_id = $1 AND sequence > $2 AND sequence <= $3 ORDER BY sequence",
		x.foreign, aligned+50, aligned+57)
	if err != nil {
		t.Fatal(err)
	}
	for idRows.Next() {
		var id string
		if err := idRows.Scan(&id); err != nil {
			t.Fatal(err)
		}
		wantIDs = append(wantIDs, id)
	}
	idRows.Close()
	bevents := eventsOf(breqs)
	if len(bevents) != 7 || len(wantIDs) != 7 {
		t.Fatalf("B's receiver events %d, in-window ids %d", len(bevents), len(wantIDs))
	}
	for i, ev := range bevents {
		if ev.ID != wantIDs[i] {
			t.Fatalf("B's event %d is %s, want %s", i, ev.ID, wantIDs[i])
		}
	}
}

func TestSIEMExportIsolation(t *testing.T) {
	x := exSetup(t)
	seedTrail(t, x.app, x.f, x.foreign, x.agent, func(m int) time.Time { return x.f.windowStart().Add(time.Duration(m) * time.Minute) })
	opA := x.start(t, x.adminA, "iso-1", "ent_audit")
	if _, err := x.svc.Get(x.adminB, opA.ID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("B reads A's operation: %v", err)
	}
	if list, err := x.svc.List(x.adminB); err != nil || len(list) != 0 {
		t.Fatalf("B's list: %d %v", len(list), err)
	}
	opB := x.start(t, x.adminB, "iso-1", "ent_audit")
	if opB.ID == opA.ID || opB.HECTokenRef != exportSecretPrefix(x.foreign)+"hec" || opB.SigningSecretRef != exportSecretPrefix(x.foreign)+"hmac" {
		t.Fatalf("B's start under A's key: %+v", opB)
	}
	boundTx := func(tenant string) *sql.Tx {
		ctx := tenantCtx(t, tenant, "", "")
		tx, err := x.app.BeginTx(ctx, nil)
		if err != nil {
			t.Fatal(err)
		}
		if err := tenancy.BindTx(ctx, tx); err != nil {
			t.Fatal(err)
		}
		return tx
	}
	tx := boundTx(x.foreign)
	var visible int
	if err := tx.QueryRow("SELECT count(*) FROM audit_siem_exports WHERE id = $1", opA.ID).Scan(&visible); err != nil || visible != 0 {
		t.Fatalf("B sees A's operation: %d %v", visible, err)
	}
	res, err := tx.Exec("UPDATE audit_siem_exports SET cursor_sequence = cursor_sequence WHERE id = $1", opA.ID)
	if err != nil {
		t.Fatal(err)
	}
	if n, _ := res.RowsAffected(); n != 0 {
		t.Fatalf("B's update of A's row affected %d rows", n)
	}
	_ = tx.Rollback()
	tx = boundTx(x.tenant)
	_, err = tx.Exec(`INSERT INTO audit_siem_exports (id, tenant_id, idempotency_key, request_sha256, requested_by, kind, endpoint, hec_index,
        hec_token_ref, signing_secret_ref, window_from, window_to, head_sequence)
        VALUES ('0199bbbb-0000-7000-8000-000000000001', $1, 'cross', $2, $3, 'splunk_hec', 'https://splunk.example.com/services/collector/event',
        'ent_audit', $4, $5, now() - interval '1 day', now(), 0)`,
		x.foreign, strings.Repeat("ab", 32), x.f.PrincipalID, exportSecretPrefix(x.foreign)+"hec", exportSecretPrefix(x.foreign)+"hmac")
	_ = tx.Rollback()
	var pqErr *pq.Error
	if !errors.As(err, &pqErr) || pqErr.Code != "42501" {
		t.Fatalf("insert for B bound to A: %v", err)
	}
	// A BYPASSRLS connection bound to B: every statement's own tenant filter holds.
	if _, err := (&ExportService{DB: x.admin, AllowedHosts: []string{x.host}, Now: func() time.Time { return x.now }}).Get(x.adminB, opA.ID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("superuser Get bound to B: %v", err)
	}
	bctx, err := tenancy.WithTenant(context.Background(), x.foreign)
	if err != nil {
		t.Fatal(err)
	}
	su := x.worker(t, exWorkerID(t), nil)
	su.DB = x.admin
	if _, err := su.claim(bctx, x.foreign, opA.ID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("superuser claim bound to B: %v", err)
	}
	if a := x.op(t, opA.ID); a.State != ExportQueued || count(t, x.admin, "SELECT lease_epoch FROM audit_siem_exports WHERE id = $1", opA.ID) != 0 {
		t.Fatalf("A's operation after B's claim: %+v", a)
	}
	if n := x.tick(t, x.worker(t, exWorkerID(t), nil)); n != 2 {
		t.Fatalf("tick ran %d operations", n)
	}
	for _, id := range []string{opA.ID, opB.ID} {
		if op := x.op(t, id); op.State != ExportSucceeded {
			t.Fatalf("operation %s: %+v", id, op)
		}
	}
	tenantOf := map[string]string{opA.ID: x.tenant, opB.ID: x.foreign}
	for _, r := range x.rx.accepted() {
		parts := strings.Split(r.key, ":")
		want, ok := tenantOf[parts[1]]
		if len(parts) != 3 || parts[0] != "aex" || !ok {
			t.Fatalf("request key %q", r.key)
		}
		var ids []string
		for _, ev := range r.events {
			ids = append(ids, ev.ID)
		}
		if n := count(t, x.admin, "SELECT count(*) FROM audit_events WHERE id::text = ANY($1) AND tenant_id = $2", pq.Array(ids), want); n != len(ids) {
			t.Fatalf("request %s: %d of %d events belong to tenant %s", r.key, n, len(ids), want)
		}
	}
}

func TestSIEMExportRoleChecks(t *testing.T) {
	x := exSetup(t)
	for _, role := range []string{"auditor", "operator", "agent-owner", "change-approver"} {
		if _, err := x.svc.Start(tenantCtx(t, x.tenant, role, x.f.PrincipalID), "role-"+role, x.input("ent_audit")); !errors.Is(err, ErrForbidden) {
			t.Fatalf("%s start: %v", role, err)
		}
	}
	if n := count(t, x.admin, "SELECT count(*) FROM audit_siem_exports"); n != 0 {
		t.Fatalf("refused starts wrote %d rows", n)
	}
	op := x.start(t, x.adminA, "role-admin", "ent_audit")
	auditor := tenantCtx(t, x.tenant, "auditor", x.f.PrincipalID)
	if got, err := x.svc.Get(auditor, op.ID); err != nil || got.ID != op.ID {
		t.Fatalf("auditor Get: %v", err)
	}
	if list, err := x.svc.List(auditor); err != nil || len(list) != 1 || list[0].ID != op.ID {
		t.Fatalf("auditor List: %d %v", len(list), err)
	}
	operator := tenantCtx(t, x.tenant, "operator", x.f.PrincipalID)
	if _, err := x.svc.Get(operator, op.ID); !errors.Is(err, ErrForbidden) {
		t.Fatalf("operator Get: %v", err)
	}
	if _, err := x.svc.List(operator); !errors.Is(err, ErrForbidden) {
		t.Fatalf("operator List: %v", err)
	}
}

func TestSIEMExportResume(t *testing.T) {
	x := exSetup(t)
	op := x.start(t, x.adminA, "res-1", "ent_audit")
	tctx, err := tenancy.WithTenant(context.Background(), x.tenant)
	if err != nil {
		t.Fatal(err)
	}
	id1 := exWorkerID(t)
	o1 := &observedResults{}
	w1 := x.worker(t, id1, nil)
	w1.Observe = o1.add
	c1, err := w1.claim(tctx, x.tenant, op.ID)
	if err != nil || c1.epoch != 1 || c1.op.State != ExportRunning || c1.op.StartedAt == nil || !c1.live || !c1.active {
		t.Fatalf("worker 1 claim: %+v %v", c1, err)
	}
	w2 := x.worker(t, exWorkerID(t), nil)
	if _, err := w2.claim(tctx, x.tenant, op.ID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("worker 2 claim during the lease: %v", err)
	}
	// Worker 1 delivers the first batch, then crashes before its advance.
	wctx := withCallMeta(audit.WithVerifiedIdentity(tctx, exportWorkerRole, c1.op.RequestedBy), callMetaFrom(context.Background()))
	end := c1.op.CursorSequence + w1.scanRange()
	if end > c1.op.HeadSequence {
		end = c1.op.HeadSequence
	}
	items, err := w1.events(wctx, c1.op, end, 4)
	if err != nil || len(items) != 4 {
		t.Fatalf("first batch: %d %v", len(items), err)
	}
	sink := TrailExportSink{Kind: SinkSplunkHEC, Endpoint: c1.op.Endpoint, SecretRef: c1.op.SigningSecretRef, ObserveOnly: true, Index: c1.op.Index, HECTokenRef: c1.op.HECTokenRef}
	scope, _ := tenancy.FromContext(tctx)
	if res, err := w1.Exporter.export(wctx, scope, ExportRequest{IdempotencyKey: fmt.Sprintf("aex:%s:0", op.ID), Sink: sink,
		Trail: Trail{TenantID: x.tenant, From: c1.op.From, To: c1.op.To, RetentionClass: string(ClassAuditEvents), Items: items}}); err != nil || res.Result != ResultDelivered {
		t.Fatalf("first batch delivery: %+v %v", res, err)
	}
	x.lapse(t, op.ID)
	// The same process claims again: a new epoch, the cursor where it was.
	c2, err := x.worker(t, id1, nil).claim(tctx, x.tenant, op.ID)
	if err != nil || c2.epoch != 2 || c2.op.CursorSequence != 0 {
		t.Fatalf("reclaim: %+v %v", c2, err)
	}
	if _, _, err := w1.advance(wctx, c1.op, c1.epoch, items[len(items)-1].Sequence, len(items)); !errors.Is(err, ErrLeaseLost) {
		t.Fatalf("stale advance: %v", err)
	}
	o1.take()
	w1.finish(wctx, c1.op, c1.epoch, ExportSucceeded, "", false)
	if got := o1.take(); !sameResults(got, RunLeaseLost) {
		t.Fatalf("stale finish observed %v", got)
	}
	if got := x.op(t, op.ID); got.State != ExportRunning || got.CursorSequence != 0 {
		t.Fatalf("after the stale finish: %+v", got)
	}
	x.lapse(t, op.ID)
	x.tick(t, w2)
	done := x.op(t, op.ID)
	want := x.expected(t, done)
	reqs := x.rx.forOperation(op.ID)
	if done.State != ExportSucceeded || done.EventsExported != want || len(reqs) != done.BatchesDelivered || int64(len(eventsOf(reqs))) != want {
		t.Fatalf("resumed: %+v; receiver %d events in %d requests (expected %d)", done, len(eventsOf(reqs)), len(reqs), want)
	}
	if n := count(t, x.admin, "SELECT count(*) FROM audit_events WHERE action = $1 AND outcome = 'replayed'", ActionTrailExport); n != 1 {
		t.Fatalf("replayed rows = %d", n)
	}
	w1.finish(wctx, c1.op, c1.epoch, ExportFailed, ReasonDeadlineExceeded, false)
	if got := o1.take(); !sameResults(got, RunLeaseLost) {
		t.Fatalf("late finish observed %v", got)
	}
	if got := x.op(t, op.ID); got.State != ExportSucceeded {
		t.Fatalf("after the late finish: %+v", got)
	}

	// A stale retry delay leaves the lease alone: the same process reclaimed under a new epoch, so only the epoch
	// fences the stale worker.
	op2 := x.start(t, x.adminA, "res-2", "ent_audit")
	s1, err := w1.claim(tctx, x.tenant, op2.ID)
	if err != nil || s1.epoch != 1 {
		t.Fatalf("second operation claim: %+v %v", s1, err)
	}
	x.lapse(t, op2.ID)
	if s2, err := x.worker(t, id1, nil).claim(tctx, x.tenant, op2.ID); err != nil || s2.epoch != 2 {
		t.Fatalf("second operation reclaim: %+v %v", s2, err)
	}
	var before, after time.Time
	if err := x.admin.QueryRow("SELECT lease_expires_at FROM audit_siem_exports WHERE id = $1", op2.ID).Scan(&before); err != nil {
		t.Fatal(err)
	}
	w1.relet(wctx, RunRetrying, exportRetryLater, op2.ID, w1.WorkerID, s1.op.tenantID, s1.epoch, w1.retryDelay().Seconds())
	if got := o1.take(); !sameResults(got, RunLeaseLost) {
		t.Fatalf("stale retry observed %v", got)
	}
	if err := x.admin.QueryRow("SELECT lease_expires_at FROM audit_siem_exports WHERE id = $1", op2.ID).Scan(&after); err != nil || !after.Equal(before) {
		t.Fatalf("stale retry moved the lease from %v to %v (%v)", before, after, err)
	}
}

func TestSIEMExportFailures(t *testing.T) {
	x := exSetup(t)
	tctx, err := tenancy.WithTenant(context.Background(), x.tenant)
	if err != nil {
		t.Fatal(err)
	}
	n := 0
	startCase := func() ExportOperation {
		n++
		return x.start(t, x.adminA, fmt.Sprintf("fail-%d", n), "ent_audit")
	}
	o := &observedResults{}
	good := x.worker(t, exWorkerID(t), nil)
	good.Observe = o.add
	wantEnd := func(name string, op ExportOperation, state, reason string, delivered bool) ExportOperation {
		t.Helper()
		got := x.op(t, op.ID)
		if got.State != state || got.FailureReason != reason || got.FinishedAt == nil {
			t.Fatalf("%s: %+v, want %s %q", name, got, state, reason)
		}
		if reqs := x.rx.forOperation(op.ID); !delivered && len(reqs) != 0 {
			t.Fatalf("%s: %d requests delivered", name, len(reqs))
		}
		return got
	}
	failed := 0

	// A wrong HEC token: the receiver answers 401.
	op := startCase()
	x.tick(t, x.worker(t, exWorkerID(t), x.secretValues("wrong-hec-value")))
	wantEnd("wrong HEC token", op, ExportFailed, ReasonDeliveryRejected, false)
	failed++

	// An outage of 2*MaxAttempts requests: retried later under the same ledger key, then delivered once.
	op = startCase()
	x.rx.set(6, false, 0)
	o.take()
	x.tick(t, good)
	if got := o.take(); !sameResults(got, RunRetrying) {
		t.Fatalf("outage tick 1 observed %v", got)
	}
	if got := x.op(t, op.ID); got.State != ExportRunning || got.EventsExported != 0 ||
		count(t, x.admin, "SELECT count(*) FROM audit_siem_exports WHERE id = $1 AND lease_expires_at > now() + interval '20 seconds'", op.ID) != 1 {
		t.Fatalf("after the first outage tick: %+v", got)
	}
	x.lapse(t, op.ID)
	x.tick(t, good)
	if got := o.take(); !sameResults(got, RunRetrying) {
		t.Fatalf("outage tick 2 observed %v", got)
	}
	x.lapse(t, op.ID)
	x.tick(t, good)
	o.take()
	done := wantEnd("outage", op, ExportSucceeded, "", true)
	events := eventsOf(x.rx.forOperation(op.ID))
	seen := map[string]bool{}
	for _, ev := range events {
		if seen[ev.ID] {
			t.Fatalf("outage: event %s delivered twice", ev.ID)
		}
		seen[ev.ID] = true
	}
	if int64(len(events)) != x.expected(t, done) {
		t.Fatalf("outage: %d events delivered, want %d", len(events), x.expected(t, done))
	}
	key := fmt.Sprintf("aex:%s:0", op.ID)
	var attempts int
	var state string
	if err := x.admin.QueryRow("SELECT attempts, state FROM audit_trail_exports WHERE tenant_id = $1 AND idempotency_key = $2", x.tenant, key).Scan(&attempts, &state); err != nil ||
		attempts != 7 || state != StateDelivered {
		t.Fatalf("ledger row of %s: %d %s %v", key, attempts, state, err)
	}
	for outcome, want := range map[string]int{ResultFailed: 2, ResultRetrying: 4, ResultDelivered: 1} {
		if got := count(t, x.admin, "SELECT count(*) FROM audit_events WHERE action = $1 AND outcome = $2 AND payload_redacted::jsonb ->> 'export_id' = $3",
			ActionTrailExport, outcome, ExportIDFor(x.tenant, key)); got != want {
			t.Fatalf("trail_export %s rows for %s = %d, want %d", outcome, key, got, want)
		}
	}

	// An outage past the deadline.
	op = startCase()
	x.rx.set(0, true, 0)
	x.tick(t, good)
	if got := o.take(); !sameResults(got, RunRetrying) {
		t.Fatalf("endless outage tick 1 observed %v", got)
	}
	x.expire(t, op.ID, true)
	x.tick(t, good)
	o.take()
	x.rx.set(0, false, 0)
	wantEnd("outage past the deadline", op, ExportFailed, ReasonDeadlineExceeded, false)
	failed++

	// A missing HEC secret.
	op = startCase()
	values := x.secretValues(testHECToken)
	delete(values, exportSecretPrefix(x.tenant)+"hec")
	x.tick(t, x.worker(t, exWorkerID(t), values))
	wantEnd("missing HEC secret", op, ExportFailed, ReasonSecretUnavailable, false)
	failed++

	// A secret removed mid-run: the run's own check resolves both, the delivery finds them gone.
	op = startCase()
	flaky := x.worker(t, exWorkerID(t), nil)
	flaky.Exporter.Secrets = &countedSecrets{inner: secrets.NewLocalStub(x.secretValues(testHECToken)), ok: 2}
	x.tick(t, flaky)
	wantEnd("secret removed mid-run", op, ExportFailed, ReasonSecretUnavailable, false)
	failed++

	// The host left the allow-list.
	op = startCase()
	moved := x.worker(t, exWorkerID(t), nil)
	moved.Exporter.AllowedHosts = []string{"splunk.example.com"}
	x.tick(t, moved)
	wantEnd("host not on the list", op, ExportFailed, ReasonEndpointNotAllowed, false)
	failed++

	// A deadline already past before the first claim.
	op = startCase()
	x.expire(t, op.ID, false)
	x.tick(t, good)
	o.take()
	wantEnd("deadline already past", op, ExportFailed, ReasonDeadlineExceeded, false)
	failed++

	// The deadline boundary on the database's clock.
	op = startCase()
	bw := x.worker(t, exWorkerID(t), nil)
	if _, err := bw.claim(tctx, x.tenant, op.ID); err != nil {
		t.Fatal(err)
	}
	x.lapse(t, op.ID)
	boundary := func(deadline string) bool {
		t.Helper()
		tx, err := x.admin.Begin()
		if err != nil {
			t.Fatal(err)
		}
		defer tx.Rollback()
		for _, s := range []string{"SET LOCAL session_replication_role = replica", "SELECT set_config('app.tenant_id', '" + x.tenant + "', true)",
			"UPDATE audit_siem_exports SET deadline_at = " + deadline + " WHERE id = '" + op.ID + "'"} {
			if _, err := tx.Exec(s); err != nil {
				t.Fatalf("%s: %v", s, err)
			}
		}
		var epoch int64
		var live bool
		if _, err := scanExport(tx.QueryRow(exportClaim, op.ID, bw.WorkerID, 120.0, x.tenant), &epoch, &live); err != nil {
			t.Fatalf("claim at %s: %v", deadline, err)
		}
		return live
	}
	if !boundary("now() + interval '1 microsecond'") {
		t.Fatal("a deadline one microsecond ahead is not live")
	}
	if boundary("now()") {
		t.Fatal("a deadline at now() is live")
	}
	x.tick(t, good)
	o.take()
	wantEnd("boundary operation", op, ExportSucceeded, "", true)

	// advance past the deadline reports it.
	op = startCase()
	aw := x.worker(t, exWorkerID(t), nil)
	c, err := aw.claim(tctx, x.tenant, op.ID)
	if err != nil || !c.live {
		t.Fatalf("claim: %+v %v", c, err)
	}
	x.expire(t, op.ID, false)
	wctx := withCallMeta(audit.WithVerifiedIdentity(tctx, exportWorkerRole, c.op.RequestedBy), callMetaFrom(context.Background()))
	if _, ahead, err := aw.advance(wctx, c.op, c.epoch, c.op.HeadSequence, 1); err != nil || ahead {
		t.Fatalf("advance past the deadline: ahead %v, %v", ahead, err)
	}
	x.lapse(t, op.ID)
	x.tick(t, good)
	o.take()
	wantEnd("advance past the deadline", op, ExportFailed, ReasonDeadlineExceeded, false)
	failed++

	// A bounded read: a lock on audit_events ends the read within its timeout.
	op = startCase()
	lock, err := x.admin.Begin()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := lock.Exec("LOCK TABLE audit_events IN ACCESS EXCLUSIVE MODE"); err != nil {
		t.Fatal(err)
	}
	released := make(chan struct{})
	go func() {
		time.Sleep(3 * time.Second)
		_ = lock.Rollback()
		close(released)
	}()
	rw := x.worker(t, exWorkerID(t), nil)
	rw.ReadTimeout = 200 * time.Millisecond
	ro := &observedResults{}
	rw.Observe = ro.add
	began := time.Now()
	x.tick(t, rw)
	took := time.Since(began)
	<-released
	if took > 2*time.Second {
		t.Fatalf("a locked read held the tick for %v", took)
	}
	if got := ro.take(); !sameResults(got, RunError) {
		t.Fatalf("locked read observed %v", got)
	}
	if got := x.op(t, op.ID); got.State != ExportRunning || got.CursorSequence != 0 {
		t.Fatalf("after the locked read: %+v", got)
	}
	x.lapse(t, op.ID)
	x.tick(t, good)
	o.take()
	wantEnd("after the lock", op, ExportSucceeded, "", true)

	if got := count(t, x.admin, "SELECT count(*) FROM audit_events WHERE action = $1 AND outcome = 'failed'", ActionSIEMExportFinish); got != failed ||
		count(t, x.admin, "SELECT count(*) FROM audit_siem_exports WHERE state = 'failed'") != failed {
		t.Fatalf("siem_export_finish failed rows = %d, want %d", got, failed)
	}

	// A pending ledger key of another digest: busy, nothing delivered, still running.
	op = startCase()
	key = fmt.Sprintf("aex:%s:0", op.ID)
	x.exec(t, `INSERT INTO audit_trail_exports (tenant_id, idempotency_key, export_id, destination_kind, body_sha256, state)
        VALUES ($1, $2, $3, 'splunk_hec', $4, 'pending')`, x.tenant, key, ExportIDFor(x.tenant, key), strings.Repeat("ef", 32))
	o.take()
	x.tick(t, good)
	if got := o.take(); !sameResults(got, RunBusy) {
		t.Fatalf("pending ledger key observed %v", got)
	}
	if got := x.op(t, op.ID); got.State != ExportRunning || got.EventsExported != 0 || len(x.rx.forOperation(op.ID)) != 0 {
		t.Fatalf("after the busy key: %+v", got)
	}
}

func TestSIEMExportLimits(t *testing.T) {
	x := exSetup(t)
	first := x.start(t, x.adminA, "lim-1", "ent_audit")
	x.start(t, x.adminA, "lim-2", "ent_audit")
	x.start(t, x.adminA, "lim-3", "ent_audit")
	if _, err := x.svc.Start(x.adminA, "lim-4", x.input("ent_audit")); !errors.Is(err, ErrExportLimit) {
		t.Fatalf("fourth start: %v", err)
	}
	if again := x.start(t, x.adminA, "lim-1", "ent_audit"); again.ID != first.ID {
		t.Fatalf("replay at the cap: %s", again.ID)
	}
	w := x.worker(t, exWorkerID(t), nil)
	w.MaxEvents = 5
	x.tick(t, w)
	if got := x.op(t, first.ID); got.State != ExportSucceeded || got.EventsExported != 5 || !got.Truncated {
		t.Fatalf("truncated operation: %+v", got)
	}
	x.start(t, x.adminA, "lim-4", "ent_audit")

	// Concurrent first starts under one key: one inserts, the other replays it.
	race := func(key string) {
		t.Helper()
		tx, err := x.admin.Begin()
		if err != nil {
			t.Fatal(err)
		}
		defer tx.Rollback()
		if _, err := tx.Exec("SELECT pg_advisory_xact_lock(hashtextextended($1::uuid::text, 63))", x.foreign); err != nil {
			t.Fatal(err)
		}
		type result struct {
			op  ExportOperation
			err error
		}
		results := make(chan result, 2)
		for i := 0; i < 2; i++ {
			go func() {
				op, err := x.svc.Start(x.adminB, key, x.input("ent_audit"))
				results <- result{op, err}
			}()
		}
		deadline := time.Now().Add(10 * time.Second)
		for count(t, x.admin, "SELECT count(*) FROM pg_locks WHERE locktype = 'advisory' AND NOT granted") < 2 {
			if time.Now().After(deadline) {
				t.Fatal("the two starts never waited on the tenant lock")
			}
			time.Sleep(20 * time.Millisecond)
		}
		_ = tx.Rollback()
		r1, r2 := <-results, <-results
		if r1.err != nil || r2.err != nil || r1.op.ID != r2.op.ID {
			t.Fatalf("%s: %v %v, ids %s %s", key, r1.err, r2.err, r1.op.ID, r2.op.ID)
		}
		if n := count(t, x.admin, "SELECT count(*) FROM audit_siem_exports WHERE tenant_id = $1 AND idempotency_key = $2", x.foreign, key); n != 1 {
			t.Fatalf("%s: %d rows", key, n)
		}
	}
	race("race-0")
	x.start(t, x.adminB, "b-1", "ent_audit")
	if n := count(t, x.admin, "SELECT count(*) FROM audit_siem_exports WHERE tenant_id = $1 AND state IN ('queued', 'running')", x.foreign); n != 2 {
		t.Fatalf("B holds %d active rows, want 2", n)
	}
	race("race-2")
}

func TestSIEMExportFairness(t *testing.T) {
	x := exSetup(t)
	for i := 0; i < 5; i++ {
		x.appendEvent(t, x.foreign, x.f.windowStart().Add(time.Duration(i+1)*time.Hour))
	}
	x.rx.set(0, false, 20*time.Millisecond)
	a := []ExportOperation{x.start(t, x.adminA, "a-1", "idx_a1"), x.start(t, x.adminA, "a-2", "idx_a2"), x.start(t, x.adminA, "a-3", "idx_a3")}
	b := x.start(t, x.adminB, "b-1", "ent_audit")
	for _, op := range a {
		if need := ceilDiv(x.expected(t, x.op(t, op.ID)), 4); need < 23 {
			t.Fatalf("A's operation needs only %d batches", need)
		}
	}
	if need := ceilDiv(x.expected(t, x.op(t, b.ID)), 4); need != 2 {
		t.Fatalf("B's operation needs %d batches", need)
	}
	w := x.worker(t, exWorkerID(t), nil)
	w.SliceBatches = 2
	ended := func() bool {
		return count(t, x.admin, "SELECT count(*) FROM audit_siem_exports WHERE finished_at IS NULL") == 0
	}
	for i := 0; i < 20 && !ended(); i++ {
		x.tick(t, w)
	}
	if !ended() {
		t.Fatal("operations still running after 20 ticks")
	}
	reqs := x.rx.accepted()
	firstB := -1
	for i, r := range reqs {
		if strings.HasPrefix(r.key, "aex:"+b.ID+":") {
			firstB = i
			break
		}
	}
	if firstB < 0 || firstB > 2 {
		t.Fatalf("B's first request at position %d", firstB)
	}
	bDone := x.op(t, b.ID)
	for _, op := range append(a, b) {
		got := x.op(t, op.ID)
		if got.State != ExportSucceeded || got.FailureReason != "" {
			t.Fatalf("operation %s: %+v", op.ID, got)
		}
		if op.ID != b.ID && !bDone.FinishedAt.Before(*got.FinishedAt) {
			t.Fatalf("B finished at %v, A's %s at %v", bDone.FinishedAt, op.ID, got.FinishedAt)
		}
		events := eventsOf(x.rx.forOperation(op.ID))
		seen := map[string]bool{}
		for _, ev := range events {
			if seen[ev.ID] {
				t.Fatalf("operation %s: event %s twice", op.ID, ev.ID)
			}
			seen[ev.ID] = true
		}
		if int64(len(events)) != x.expected(t, got) {
			t.Fatalf("operation %s: %d events, want %d", op.ID, len(events), x.expected(t, got))
		}
	}
}

func TestSIEMExportTenantLifecycle(t *testing.T) {
	x := exSetup(t)
	op := x.start(t, x.adminA, "tl-1", "ent_audit")
	x.exec(t, "UPDATE tenants SET state = 'suspended' WHERE id = $1", x.tenant)
	_, err := x.svc.Start(x.adminA, "tl-2", x.input("ent_audit"))
	if status, _, _ := exportStatusOf(err); !errors.Is(err, tenancy.ErrTenantNotActive) || status != http.StatusPreconditionFailed {
		t.Fatalf("start while suspended: %v (%d)", err, status)
	}
	if n := count(t, x.admin, "SELECT count(*) FROM audit_siem_exports WHERE idempotency_key = 'tl-2'"); n != 0 {
		t.Fatalf("refused start wrote %d rows", n)
	}
	w := x.worker(t, exWorkerID(t), nil)
	x.tick(t, w)
	if got := x.op(t, op.ID); got.State != ExportFailed || got.FailureReason != ReasonTenantNotActive || len(x.rx.forOperation(op.ID)) != 0 {
		t.Fatalf("operation of a suspended tenant: %+v", got)
	}
	if n := count(t, x.admin, "SELECT count(*) FROM audit_events WHERE action = $1 AND outcome = 'failed'", ActionSIEMExportFinish); n != 1 {
		t.Fatalf("finish rows = %d", n)
	}
	x.exec(t, "UPDATE tenants SET state = 'active' WHERE id = $1", x.tenant)
	op2 := x.start(t, x.adminA, "tl-3", "ent_audit")
	x.tick(t, w)
	if got := x.op(t, op2.ID); got.State != ExportSucceeded {
		t.Fatalf("after the resume: %+v", got)
	}
}
