//go:build integration

package archive

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/pingalert/agent-guard/internal/adapters/secrets"
	"github.com/pingalert/agent-guard/internal/shared/audit"
	"github.com/pingalert/agent-guard/internal/shared/migrate"
	"github.com/pingalert/agent-guard/internal/shared/storage/object"
	"github.com/pingalert/agent-guard/internal/shared/tenancy"
	"github.com/testcontainers/testcontainers-go"
	"github.com/testcontainers/testcontainers-go/wait"
)

const (
	pgImage      = "docker.io/library/postgres:18.6@sha256:4ef4dbc939d61acea57712655ddb4b4ab27419c913f94cca0cd57cb3ea3c2280"
	taskLabel    = "agent-guard.task"
	taskLabelVal = "cx-m05-s03-t01"
)

func token(t *testing.T, n int) string {
	t.Helper()
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		t.Fatal(err)
	}
	return hex.EncodeToString(b)
}

// archiveDB starts Postgres 18.6, applies every embedded migration (shared 1-7 plus
// modules) through the P0 runner, and returns (superuser, tenancy_app) handles.
func archiveDB(t *testing.T) (*sql.DB, *sql.DB) {
	t.Helper()
	admin, app, _ := archiveDBOpen(t)
	return admin, app
}

// archiveDBOpen is archiveDB plus open, which logs in to the same database as another
// role (the archive job login a fleet test creates).
func archiveDBOpen(t *testing.T) (*sql.DB, *sql.DB, func(user, password string) *sql.DB) {
	t.Helper()
	ctx := context.Background()
	password := token(t, 12)
	c, err := testcontainers.GenericContainer(ctx, testcontainers.GenericContainerRequest{ContainerRequest: testcontainers.ContainerRequest{
		Image: pgImage, Name: "cx-audit-trail-pg-" + token(t, 6), Labels: map[string]string{taskLabel: taskLabelVal},
		ExposedPorts: []string{"5432/tcp"}, Env: map[string]string{"POSTGRES_PASSWORD": password, "POSTGRES_DB": "archive"},
		WaitingFor: wait.ForLog("database system is ready to accept connections").WithOccurrence(2).WithStartupTimeout(90 * time.Second)}, Started: true})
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
	open := func(user, pw string) *sql.DB {
		u := &url.URL{Scheme: "postgres", User: url.UserPassword(user, pw), Host: net.JoinHostPort(host, port.Port()), Path: "/archive", RawQuery: "sslmode=disable"}
		db, err := sql.Open("postgres", u.String())
		if err != nil {
			t.Fatal(err)
		}
		deadline := time.Now().Add(30 * time.Second)
		for err = db.Ping(); err != nil && time.Now().Before(deadline); err = db.Ping() {
			time.Sleep(200 * time.Millisecond)
		}
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = db.Close() })
		return db
	}
	admin := open("postgres", password)
	if err := (migrate.Runner{DB: admin, LockTimeout: 30 * time.Second}).Up(ctx); err != nil {
		t.Fatalf("migrations: %v", err)
	}
	appPassword := token(t, 12)
	for _, stmt := range []string{"ALTER ROLE tenancy_app WITH LOGIN PASSWORD '" + appPassword + "'", "GRANT CONNECT ON DATABASE archive TO tenancy_app"} {
		if _, err := admin.Exec(stmt); err != nil {
			t.Fatal(err)
		}
	}
	return admin, open("tenancy_app", appPassword), open
}

// minioStore runs the source-built MinIO fixture (SSE via KMS) with a host data dir
// and returns a P0 Store plus that directory.
func minioStore(t *testing.T) (*object.Store, string) {
	t.Helper()
	image := loadMinIOImage(t)
	name := "cx-audit-trail-minio-" + token(t, 6)
	access, secret := "fixture"+token(t, 6), token(t, 20)
	kms := make([]byte, 32)
	_, _ = rand.Read(kms)
	data := t.TempDir()
	out, err := exec.Command("docker", "run", "-d", "--rm", "--name", name, "--label", taskLabel+"="+taskLabelVal, "-p", "127.0.0.1::9000", "-v", data+":/data",
		"-e", "MINIO_ROOT_USER="+access, "-e", "MINIO_ROOT_PASSWORD="+secret, "-e", "MINIO_KMS_SECRET_KEY=archive:"+base64.StdEncoding.EncodeToString(kms),
		image, "server", "/data", "--address", ":9000").CombinedOutput()
	if err != nil {
		t.Fatalf("start minio: %v: %s", err, out)
	}
	t.Cleanup(func() { _ = exec.Command("docker", "rm", "-f", name).Run() })
	mapping, err := exec.Command("docker", "port", name, "9000/tcp").Output()
	if err != nil {
		t.Fatal(err)
	}
	port := strings.TrimSpace(string(mapping))
	port = port[strings.LastIndex(port, ":")+1:]
	deadline := time.Now().Add(60 * time.Second)
	for {
		resp, err := http.Get("http://127.0.0.1:" + port + "/minio/health/live")
		if err == nil {
			resp.Body.Close()
			if resp.StatusCode == http.StatusOK {
				break
			}
		}
		if time.Now().After(deadline) {
			t.Fatal("minio not ready")
		}
		time.Sleep(250 * time.Millisecond)
	}
	store, err := object.New("http://127.0.0.1:"+port, "audit-archive", access, secret)
	if err != nil {
		t.Fatal(err)
	}
	if err := store.EnsurePrivateBucket(); err != nil {
		t.Fatal(err)
	}
	return store, data
}

// loadMinIOImage loads the quickstart's source-built MinIO OCI archive (python3 scripts/local_compose.py
// build-minio), after checking it against source.lock, under a private tag with the repository's
// own loader, so a shared tag removed by another run on the same Docker host cannot break this
// test. The private tag is removed on cleanup.
func loadMinIOImage(t *testing.T) string {
	t.Helper()
	root, err := filepath.Abs("../../../..")
	if err != nil {
		t.Fatal(err)
	}
	tag := "ent-harness/minio-fixture:cx-audit-" + token(t, 6)
	script := `import hashlib, json, sys
sys.path.insert(0, "scripts/fixtures")
import verify_minio_fixture as v
archive = "deploy/local/generated/minio/oci-layout.tar"
lock = json.load(open("deploy/fixtures/minio/source.lock"))
if hashlib.sha256(open(archive, "rb").read()).hexdigest() != lock["oci_archive_sha256"]:
    sys.exit("MinIO OCI archive does not match source.lock")
entry = v.platform_map(lock["platforms"])[sys.argv[2]]
v.docker_image(archive, sys.argv[2].split("/")[1], entry["oci_manifest_sha256"], sys.argv[1])`
	platform := "linux/" + runtime.GOARCH
	cmd := exec.Command("python3", "-c", script, tag, platform)
	cmd.Dir = root
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("load MinIO fixture from OCI archive (build it with python3 scripts/local_compose.py build-minio, or hard-link deploy/local/generated/minio/oci-layout.tar from the main checkout): %v %s", err, out)
	}
	t.Cleanup(func() { _ = exec.Command("docker", "image", "rm", "-f", tag).Run() })
	return tag
}

func seedTenant(t *testing.T, admin *sql.DB, tenant string) {
	t.Helper()
	org := "01999999-0000-7000-8000-0f0f" + tenant[len(tenant)-8:]
	if _, err := admin.Exec("INSERT INTO organizations (id, name, tenant_id) VALUES ($1, 'org', $2)", org, tenant); err != nil {
		t.Fatal(err)
	}
	if _, err := admin.Exec("INSERT INTO tenants (id, organization_id, slug, state, tenant_id) VALUES ($1, $2, $3, 'active', $1)", tenant, org, "t"+tenant[len(tenant)-6:]); err != nil {
		t.Fatal(err)
	}
}

// seedTrail appends the fixture through AuditWriter + agent link, interleaving one
// unrelated audit event per day so the agent trail is a subsequence of the tenant chain.
func seedTrail(t *testing.T, app *sql.DB, f trailFixture, tenant, agent string, at func(int) time.Time) {
	t.Helper()
	ctx := tenantCtx(t, tenant, "", "")
	for i, fe := range f.Events {
		tx, err := app.BeginTx(ctx, nil)
		if err != nil {
			t.Fatal(err)
		}
		if err := tenancy.BindTx(ctx, tx); err != nil {
			t.Fatal(err)
		}
		payload, _ := json.Marshal(fe.Payload)
		occurred := at(fe.OffsetMinutes)
		if _, err := AppendAgentTrailTx(ctx, tx, agent, audit.Event{OccurredAt: occurred, Actor: "principal:fixture", Action: fe.Action,
			Resource: fe.Resource, Outcome: fe.Outcome, RequestID: "req-fixture", TraceID: "0af7651916cd43dd8448eb211c80319c", PolicyBundle: "fixture", Payload: payload}); err != nil {
			t.Fatalf("seed %d: %v", i, err)
		}
		if i%2 == 1 {
			if _, err := (audit.AuditWriter{}).AppendTx(ctx, tx, audit.Event{OccurredAt: occurred.Add(time.Minute), Actor: "system:scheduler", Action: "dataset.sync",
				Resource: "dataset", Outcome: "success", Payload: json.RawMessage(`{"kind":"unrelated"}`)}); err != nil {
				t.Fatal(err)
			}
		}
		if err := tx.Commit(); err != nil {
			t.Fatal(err)
		}
	}
}

type env struct {
	admin, app *sql.DB
	store      object.ObjectStore
	minioData  string
	f          trailFixture
	tenant     string
	foreign    string
	agent      string
	auditor    context.Context
	now        time.Time
}

func setup(t *testing.T, withMinIO bool) env {
	t.Helper()
	f := loadTrail(t)
	admin, app := archiveDB(t)
	e := env{admin: admin, app: app, f: f, tenant: f.TenantID, foreign: f.ForeignTenantID, agent: f.AgentID, now: f.WindowEnd}
	if withMinIO {
		e.store, e.minioData = minioStore(t)
	} else {
		e.store = newMemoryStore()
	}
	seedTenant(t, admin, e.tenant)
	seedTenant(t, admin, e.foreign)
	seedTrail(t, app, f, e.tenant, e.agent, func(m int) time.Time { return f.windowStart().Add(time.Duration(m) * time.Minute) })
	e.auditor = tenantCtx(t, e.tenant, "auditor", f.PrincipalID)
	return e
}

func (e env) export(t *testing.T) ExportSummary {
	t.Helper()
	summary, err := (&Exporter{DB: e.app, Store: e.store, Now: func() time.Time { return e.now }, SegmentSize: e.f.SegmentSize}).Export(e.auditor)
	if err != nil {
		t.Fatalf("export: %v", err)
	}
	return summary
}

func (e env) verify(t *testing.T) Result {
	t.Helper()
	result, err := (Verifier{Index: PostgresSegmentIndex{DB: e.app}, Store: e.store}).Verify(e.auditor, e.tenant, e.f.windowStart(), e.f.WindowEnd)
	if err != nil {
		t.Fatalf("verify: %v", err)
	}
	return result
}

func count(t *testing.T, db *sql.DB, query string, args ...any) int {
	t.Helper()
	var n int
	if err := db.QueryRow(query, args...).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

func TestExportVerify30DayTrail(t *testing.T) {
	e := setup(t, true)
	summary := e.export(t)
	// 60 agent events + 30 unrelated events, split by size 16 and by month.
	if summary.Events != 90 || len(summary.Segments) < 6 {
		t.Fatalf("summary = %d events, %d segments", summary.Events, len(summary.Segments))
	}
	for _, s := range summary.Segments {
		if !strings.HasPrefix(s.ObjectKey, "tenants/"+e.tenant+"/audit-archive/2026/0") || s.RetentionClass != "audit_events" || !s.RetainUntil.Equal(e.now.Add(365*24*time.Hour)) {
			t.Fatalf("segment record = %+v", s)
		}
	}
	result := e.verify(t)
	if !result.OK || result.Events != 90 || result.Segments != len(summary.Segments) {
		t.Fatalf("verify = %+v", result)
	}
	// Re-running archives only the export's own audit rows (idempotent, no rewrite).
	again := e.export(t)
	if again.Events != len(summary.Segments) || len(again.Segments) != 1 || again.Segments[0].Index != int64(len(summary.Segments)) {
		t.Fatalf("second export = %+v", again)
	}
	if n := count(t, e.admin, "SELECT count(*) FROM audit_events WHERE action = $1", ActionArchiveExport); n != len(summary.Segments)+1 {
		t.Fatalf("archive export audit rows = %d", n)
	}
	if n := count(t, e.admin, "SELECT count(*) FROM outbox_events WHERE event_type = $1", EventArchiveExport); n != len(summary.Segments)+1 {
		t.Fatalf("archive export events = %d", n)
	}

	// The bounded trail: 60 agent events, each hash-verified, linked to archive segments.
	svc := &TrailService{DB: e.app, Now: func() time.Time { return e.now }}
	trail, err := svc.Trail(e.auditor, e.agent, e.f.windowStart(), e.f.WindowEnd)
	if err != nil {
		t.Fatal(err)
	}
	if len(trail.Items) != 60 || trail.Truncated || len(trail.Segments) < 5 || trail.RetentionDays != 30 {
		t.Fatalf("trail items=%d segments=%d", len(trail.Items), len(trail.Segments))
	}
	for _, it := range trail.Items {
		if !it.HashVerified {
			t.Fatalf("unverified item %+v", it)
		}
	}
	if _, err := svc.Trail(e.auditor, e.agent, e.f.windowStart().Add(-24*time.Hour), e.f.WindowEnd); !errors.Is(err, ErrInvalid) {
		t.Fatalf("31-day trail: %v", err)
	}
	if n := count(t, e.admin, "SELECT count(*) FROM audit_events WHERE action = $1", ActionTrailRead); n != 1 {
		t.Fatalf("trail read audit rows = %d", n)
	}
	// Over HTTP: the registered handler returns the same bounded trail.
	mux := http.NewServeMux()
	mux.Handle(TrailRoute, NewTrailHandler(svc))
	w := httptest.NewRecorder()
	mux.ServeHTTP(w, trailRequest(e.auditor, e.agent, e.f.windowStart(), e.f.WindowEnd))
	var body Trail
	if w.Code != http.StatusOK || json.Unmarshal(w.Body.Bytes(), &body) != nil || len(body.Items) != 60 || body.AgentID != e.agent {
		t.Fatalf("http trail = %d %.200s", w.Code, w.Body.String())
	}
}

func TestMutatedSegmentDetected(t *testing.T) {
	e := setup(t, false)
	summary := e.export(t)
	var m mutationFixture
	loadJSON(t, "mutated-segment.json", &m)
	store := e.store.(*memoryStore)
	key := summary.Segments[m.SegmentIndex].ObjectKey
	var raw map[string]any
	if err := json.Unmarshal(store.objects[key], &raw); err != nil {
		t.Fatal(err)
	}
	raw["events"].([]any)[m.EventOffset].(map[string]any)[m.Field] = m.Value
	store.objects[key], _ = json.Marshal(raw)
	result := e.verify(t)
	if result.OK || result.BrokenAt != "segment:1" || result.Reason != "segment digest mismatch" {
		t.Fatalf("mutated object = %+v", result)
	}
	// The index and the live chain are WORM for the application role.
	for _, stmt := range []string{
		"UPDATE audit_archive_segments SET segment_sha256 = repeat('a', 64) WHERE segment_index = 1",
		"DELETE FROM audit_archive_segments WHERE segment_index = 1",
		"UPDATE audit_events SET outcome = 'tampered'",
	} {
		tx, _ := e.app.BeginTx(e.auditor, nil)
		_ = tenancy.BindTx(e.auditor, tx)
		if _, err := tx.Exec(stmt); err == nil {
			t.Fatalf("mutation accepted: %s", stmt)
		}
		_ = tx.Rollback()
	}
}

func TestMissingSegmentDetected(t *testing.T) {
	e := setup(t, true)
	summary := e.export(t)
	var m mutationFixture
	loadJSON(t, "missing-segment.json", &m)
	if !e.verify(t).OK {
		t.Fatal("intact archive did not verify")
	}
	// Remove the object from MinIO with the root credentials (outside the app path).
	key := summary.Segments[m.SegmentIndex].ObjectKey
	target := filepath.Join(e.minioData, "audit-archive", filepath.FromSlash(key))
	if _, err := os.Stat(target); err != nil {
		t.Fatalf("archived object not on disk: %v", err)
	}
	if err := os.RemoveAll(target); err != nil {
		t.Fatalf("remove object: %v", err)
	}
	result := e.verify(t)
	if result.OK || result.BrokenAt != m.ExpectBrokenAt || result.Reason != m.ExpectReason {
		t.Fatalf("missing segment = %+v", result)
	}
}

func exporterFor(e env, rx *receiver) *SIEMExporter {
	u, _ := url.Parse(rx.server.URL)
	return &SIEMExporter{Ledger: PostgresExportLedger{DB: e.app},
		Secrets: secrets.NewLocalStub(map[string][]byte{"siem/hmac": testSecret, "siem/hec": []byte(testHECToken)}),
		Client:  rx.server.Client(), AllowedHosts: []string{u.Hostname()}, MaxAttempts: 3, Backoff: func(int) time.Duration { return time.Millisecond }}
}

func (e env) trail(t *testing.T) Trail {
	t.Helper()
	trail, err := (&TrailService{DB: e.app, Now: func() time.Time { return e.now }}).Trail(e.auditor, e.agent, e.f.windowStart(), e.f.WindowEnd)
	if err != nil {
		t.Fatal(err)
	}
	return trail
}

func TestSignedHTTPSAndHECDelivery(t *testing.T) {
	e := setup(t, false)
	trail := e.trail(t)
	rx := newReceiver(t, testSecret)
	x := exporterFor(e, rx)
	for _, kind := range []SinkKind{SinkHTTPS, SinkSplunkHEC} {
		result, err := x.Export(e.auditor, ExportRequest{IdempotencyKey: "it-" + string(kind), Sink: rx.sink(kind), Trail: trail})
		if err != nil || result.Result != ResultDelivered {
			t.Fatalf("%s: %+v %v", kind, result, err)
		}
		var state string
		var attempts int
		if err := e.admin.QueryRow("SELECT state, attempts FROM audit_trail_exports WHERE export_id = $1", result.ExportID).Scan(&state, &attempts); err != nil || state != StateDelivered || attempts != 1 {
			t.Fatalf("%s ledger: %s %d %v", kind, state, attempts, err)
		}
	}
	if rx.accepted() != 2 {
		t.Fatalf("accepted = %d", rx.accepted())
	}
	if n := count(t, e.admin, "SELECT count(*) FROM audit_events WHERE action = $1 AND outcome = 'delivered'", ActionTrailExport); n != 2 {
		t.Fatalf("export audit rows = %d", n)
	}
	if n := count(t, e.admin, "SELECT count(*) FROM outbox_events WHERE event_type = $1", EventTrailExport); n != 2 {
		t.Fatalf("export events = %d", n)
	}
	// Bad signature: receiver holds another key, delivery rejected and audited.
	bad := newReceiver(t, []byte("different-receiver-key"))
	result, err := exporterFor(e, bad).Export(e.auditor, ExportRequest{IdempotencyKey: "it-bad-signature", Sink: bad.sink(SinkHTTPS), Trail: trail})
	if !errors.Is(err, ErrDeliveryRejected) || bad.accepted() != 0 || result.Result != ResultRejected {
		t.Fatalf("bad signature: %+v %v", result, err)
	}
	if n := count(t, e.admin, "SELECT count(*) FROM audit_events WHERE action = $1 AND outcome = 'rejected'", ActionTrailExport); n != 1 {
		t.Fatalf("rejected audit rows = %d", n)
	}
}

func TestReplayDeduplicated(t *testing.T) {
	e := setup(t, false)
	trail := e.trail(t)
	rx := newReceiver(t, testSecret)
	x := exporterFor(e, rx)
	req := ExportRequest{IdempotencyKey: "it-replay", Sink: rx.sink(SinkHTTPS), Trail: trail}
	first, err := x.Export(e.auditor, req)
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 2; i++ {
		again, err := x.Export(e.auditor, req)
		if err != nil || !again.Replayed || again.ExportID != first.ExportID {
			t.Fatalf("replay: %+v %v", again, err)
		}
	}
	if rx.received() != 1 {
		t.Fatalf("redelivered: %d", rx.received())
	}
	if n := count(t, e.admin, "SELECT count(*) FROM audit_events WHERE action = $1 AND outcome = 'replayed'", ActionTrailExport); n != 2 {
		t.Fatalf("replay audit rows = %d", n)
	}
	changed := trail
	changed.Items = trail.Items[:5]
	if _, err := x.Export(e.auditor, ExportRequest{IdempotencyKey: "it-replay", Sink: req.Sink, Trail: changed}); !errors.Is(err, ErrConflict) {
		t.Fatalf("conflict: %v", err)
	}
	// Delivered is terminal in the database too.
	tx, _ := e.app.BeginTx(e.auditor, nil)
	_ = tenancy.BindTx(e.auditor, tx)
	if _, err := tx.Exec("UPDATE audit_trail_exports SET state = 'pending' WHERE export_id = $1", first.ExportID); err == nil {
		t.Fatal("delivered export reopened")
	}
	_ = tx.Rollback()
}

func TestCrossTenantRejected(t *testing.T) {
	e := setup(t, false)
	e.export(t)
	trail := e.trail(t)
	foreign := tenantCtx(t, e.foreign, "auditor", e.f.PrincipalID)
	svc := &TrailService{DB: e.app, Now: func() time.Time { return e.now }}
	if _, err := svc.Trail(foreign, e.agent, e.f.windowStart(), e.f.WindowEnd); !errors.Is(err, ErrNotFound) {
		t.Fatalf("foreign trail: %v", err)
	}
	// Foreign and never-seen agents answer the same 404 body.
	h := NewTrailHandler(svc)
	s1, b1 := serveTrail(t, h, trailRequest(foreign, e.agent, e.f.windowStart(), e.f.WindowEnd))
	s2, b2 := serveTrail(t, h, trailRequest(e.auditor, "01999999-0000-7000-8000-0000000fffff", e.f.windowStart(), e.f.WindowEnd))
	if s1 != http.StatusNotFound || s2 != http.StatusNotFound || b1.Code != b2.Code || b1.Message != b2.Message {
		t.Fatalf("404s differ: %d %+v / %d %+v", s1, b1, s2, b2)
	}
	if _, err := (Verifier{Index: PostgresSegmentIndex{DB: e.app}, Store: e.store}).Verify(foreign, e.tenant, e.f.windowStart(), e.f.WindowEnd); !errors.Is(err, ErrNotFound) {
		t.Fatalf("foreign verify: %v", err)
	}
	if records, err := (PostgresSegmentIndex{DB: e.app}).Segments(foreign, e.foreign); err != nil || len(records) != 0 {
		t.Fatalf("foreign index sees %d rows: %v", len(records), err)
	}
	rx := newReceiver(t, testSecret)
	if _, err := exporterFor(e, rx).Export(foreign, ExportRequest{IdempotencyKey: "it-cross", Sink: rx.sink(SinkHTTPS), Trail: trail}); !errors.Is(err, ErrNotFound) || rx.received() != 0 {
		t.Fatalf("cross-tenant export: %v received=%d", err, rx.received())
	}
	// RLS plus the link trigger: tenant B cannot link or read tenant A's audit events.
	tx, _ := e.app.BeginTx(foreign, nil)
	_ = tenancy.BindTx(foreign, tx)
	var visible int
	_ = tx.QueryRow("SELECT count(*) FROM agent_trail_events").Scan(&visible)
	_, linkErr := tx.Exec("INSERT INTO agent_trail_events (tenant_id, agent_id, audit_event_id, occurred_at) VALUES ($1, $2, $3, now())", e.foreign, e.agent, trail.Items[0].ID)
	_ = tx.Rollback()
	if visible != 0 || linkErr == nil {
		t.Fatalf("foreign tenant sees %d links; cross link err=%v", visible, linkErr)
	}
}

// TestAgentRunTrailLink (shared migration 0017): a link can also name the run, the
// version and the action of its audit row; a link written without them is unchanged (NULLs);
// a malformed id writes neither the audit row nor a link; and the linked row is part of the
// agent's evidence trail like any other.
func TestAgentRunTrailLink(t *testing.T) {
	e := setup(t, false)
	const (
		run     = "01999999-0000-7000-8000-0000000000e1"
		version = "01999999-0000-7000-8000-0000000000c1"
		action  = "01999999-0000-7000-8000-0000000000d1"
	)
	ctx := tenantCtx(t, e.tenant, "", "")
	appendLinked := func(link RunLink, action string) (audit.Event, error) {
		tx, err := e.app.BeginTx(ctx, nil)
		if err != nil {
			t.Fatal(err)
		}
		defer tx.Rollback()
		if err = tenancy.BindTx(ctx, tx); err != nil {
			t.Fatal(err)
		}
		written, err := AppendAgentRunTrailTx(ctx, tx, link, audit.Event{OccurredAt: e.f.windowStart().Add(90 * time.Second), Actor: "principal:fixture",
			Action: action, Resource: "agp.tool", Outcome: "allowed", Payload: json.RawMessage(`{"reason":"policy_allow"}`)})
		if err != nil {
			return audit.Event{}, err
		}
		return written, tx.Commit()
	}
	before := count(t, e.admin, "SELECT count(*) FROM audit_events WHERE tenant_id = $1", e.tenant)
	full, err := appendLinked(RunLink{AgentID: e.agent, AgentRunID: run, AgentVersionID: version, ActionID: action}, "agp.tool.invoke")
	if err != nil {
		t.Fatal(err)
	}
	plain, err := appendLinked(RunLink{AgentID: e.agent}, "agp.tool.execute")
	if err != nil {
		t.Fatal(err)
	}
	if _, err = appendLinked(RunLink{AgentID: e.agent, AgentRunID: "run-1"}, "agp.tool.invoke"); !errors.Is(err, ErrInvalid) {
		t.Fatalf("malformed run id: %v", err)
	}
	if after := count(t, e.admin, "SELECT count(*) FROM audit_events WHERE tenant_id = $1", e.tenant); after != before+2 {
		t.Fatalf("audit rows = %d, want %d (a refused link writes no audit row)", after, before+2)
	}
	if n := count(t, e.admin, `SELECT count(*) FROM agent_trail_events WHERE audit_event_id = $1 AND agent_id = $2 AND agent_run_id = $3
		AND agent_version_id = $4 AND action_id = $5`, full.ID, e.agent, run, version, action); n != 1 {
		t.Fatalf("full link rows = %d", n)
	}
	if n := count(t, e.admin, `SELECT count(*) FROM agent_trail_events WHERE audit_event_id = $1 AND agent_id = $2 AND agent_run_id IS NULL
		AND agent_version_id IS NULL AND action_id IS NULL`, plain.ID, e.agent); n != 1 {
		t.Fatalf("plain link rows = %d", n)
	}
	// A link is immutable: the run of a row cannot be rewritten afterwards.
	if _, err = e.admin.Exec(`UPDATE agent_trail_events SET agent_run_id = NULL WHERE audit_event_id = $1`, full.ID); err == nil {
		t.Fatal("trail link was rewritten")
	}
	linked := 0
	for _, item := range e.trail(t).Items {
		if item.ID == full.ID || item.ID == plain.ID {
			linked++
		}
	}
	if linked != 2 {
		t.Fatalf("evidence trail holds %d of the 2 linked rows", linked)
	}
}

func TestRetentionSweepHonorsLegalHold(t *testing.T) {
	e := setup(t, false)
	// One link older than the 30-day agent_trail retention relative to the real clock.
	ctx := tenantCtx(t, e.tenant, "", "")
	tx, _ := e.app.BeginTx(ctx, nil)
	_ = tenancy.BindTx(ctx, tx)
	if _, err := AppendAgentTrailTx(ctx, tx, e.agent, audit.Event{OccurredAt: time.Now().UTC().Add(-40 * 24 * time.Hour), Actor: "principal:fixture",
		Action: "agent.run.start", Resource: "agent_run", Outcome: "success", Payload: json.RawMessage(`{}`)}); err != nil {
		t.Fatal(err)
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
	sweeper := &RetentionSweeper{DB: e.app}
	if _, err := e.admin.Exec(`UPDATE tenants SET legal_hold = true, legal_hold_reason = 'litigation', legal_hold_at = now(), legal_hold_actor_id = $2 WHERE id = $1`, e.tenant, e.f.PrincipalID); err != nil {
		t.Fatal(err)
	}
	held, err := sweeper.Sweep(e.auditor)
	if err != nil || !held.Held || held.Deleted != 0 {
		t.Fatalf("held sweep = %+v %v", held, err)
	}
	// Defense in depth: the trigger refuses even a raw delete while held.
	tx, _ = e.app.BeginTx(ctx, nil)
	_ = tenancy.BindTx(ctx, tx)
	if _, err := tx.Exec("DELETE FROM agent_trail_events WHERE occurred_at < now() - interval '35 days'"); err == nil {
		t.Fatal("held link deleted")
	}
	_ = tx.Rollback()
	if _, err := e.admin.Exec(`UPDATE tenants SET legal_hold = false, legal_hold_reason = '', legal_hold_at = NULL, legal_hold_actor_id = NULL WHERE id = $1`, e.tenant); err != nil {
		t.Fatal(err)
	}
	swept, err := sweeper.Sweep(e.auditor)
	if err != nil || swept.Held || swept.Deleted < 1 {
		t.Fatalf("sweep = %+v %v", swept, err)
	}
	// Links younger than 30 days are protected by the trigger regardless of the caller. The
	// fixture's own links are anchored at a fixed date and age out of the 10-day window, so the
	// test appends a young link relative to the real clock.
	tx, _ = e.app.BeginTx(ctx, nil)
	_ = tenancy.BindTx(ctx, tx)
	if _, err := AppendAgentTrailTx(ctx, tx, e.agent, audit.Event{OccurredAt: time.Now().UTC().Add(-24 * time.Hour), Actor: "principal:fixture",
		Action: "agent.run.start", Resource: "agent_run", Outcome: "success", Payload: json.RawMessage(`{}`)}); err != nil {
		t.Fatal(err)
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
	tx, _ = e.app.BeginTx(ctx, nil)
	_ = tenancy.BindTx(ctx, tx)
	if _, err := tx.Exec("DELETE FROM agent_trail_events WHERE occurred_at > now() - interval '10 days'"); err == nil {
		t.Fatal("young link deleted")
	}
	_ = tx.Rollback()
	if n := count(t, e.admin, "SELECT count(*) FROM audit_events WHERE action = $1", ActionRetentionSweep); n != 2 {
		t.Fatalf("sweep audit rows = %d", n)
	}
}

func TestPrivilegedReadAlertPersisted(t *testing.T) {
	e := setup(t, false)
	h := RegisterPrivilegedReadAlert(e.app, audit.NewHandler(e.app))
	r := httptest.NewRequest(http.MethodGet, "/api/v1/audit-events?limit=5", nil).WithContext(e.auditor)
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `"items"`) {
		t.Fatalf("auditor read = %d %s", w.Code, w.Body.String())
	}
	if n := count(t, e.admin, "SELECT count(*) FROM audit_events WHERE action = $1 AND outcome = 'allowed'", ActionPrivilegedRead); n != 1 {
		t.Fatalf("alert audit rows = %d", n)
	}
	if n := count(t, e.admin, "SELECT count(*) FROM outbox_events WHERE event_type = $1", EventPrivilegedRead); n != 1 {
		t.Fatalf("alert events = %d", n)
	}
}

// TestSIEMWebhookStubDriver is driven by scripts/e2e/siem_webhook_stub.sh against the
// external TLS stub; it is skipped unless the script provides its environment.
func TestSIEMWebhookStubDriver(t *testing.T) {
	base := os.Getenv("SIEM_STUB_BASE")
	if base == "" {
		t.Skip("run via scripts/e2e/siem_webhook_stub.sh")
	}
	read := func(name string) []byte {
		b, err := os.ReadFile(os.Getenv(name))
		if err != nil || len(b) == 0 {
			t.Fatalf("%s: %v", name, err)
		}
		return []byte(strings.TrimSpace(string(b)))
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(read("SIEM_STUB_CA_FILE")) {
		t.Fatal("stub CA")
	}
	u, _ := url.Parse(base)
	e := setup(t, false)
	trail := e.trail(t)
	x := &SIEMExporter{Ledger: PostgresExportLedger{DB: e.app},
		Secrets:      secrets.NewLocalStub(map[string][]byte{"siem/hmac": read("SIEM_STUB_HMAC_FILE"), "siem/hec": read("SIEM_STUB_HEC_TOKEN_FILE"), "siem/wrong": []byte("not-the-stub-key-" + token(t, 8))}),
		Client:       &http.Client{Timeout: 15 * time.Second, Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12}}},
		AllowedHosts: []string{u.Hostname()}, MaxAttempts: 3, Backoff: func(int) time.Duration { return 50 * time.Millisecond }}
	httpsSink := TrailExportSink{Kind: SinkHTTPS, Endpoint: base + "/webhook", SecretRef: "siem/hmac", ObserveOnly: true}
	hecSink := TrailExportSink{Kind: SinkSplunkHEC, Endpoint: base + "/services/collector/event", SecretRef: "siem/hmac", HECTokenRef: "siem/hec", Index: "ent_audit", ObserveOnly: true}
	type step struct {
		Name     string `json:"name"`
		Result   string `json:"result"`
		Replayed bool   `json:"replayed"`
		ExportID string `json:"export_id,omitempty"`
		Digest   string `json:"body_sha256,omitempty"`
		Status   int    `json:"status_code"`
		Error    string `json:"error,omitempty"`
	}
	var steps []step
	run := func(name string, ctx context.Context, sink TrailExportSink, key string, tr Trail) {
		res, err := x.Export(ctx, ExportRequest{IdempotencyKey: key, Sink: sink, Trail: tr})
		s := step{Name: name, Result: res.Result, Replayed: res.Replayed, ExportID: res.ExportID, Digest: res.BodySHA256, Status: res.StatusCode}
		if err != nil {
			s.Error = err.Error()
		}
		steps = append(steps, s)
	}
	run("signed_https", e.auditor, httpsSink, "stub-https-1", trail)
	run("splunk_hec", e.auditor, hecSink, "stub-hec-1", trail)
	run("replay_1", e.auditor, httpsSink, "stub-https-1", trail)
	run("replay_2", e.auditor, httpsSink, "stub-https-1", trail)
	wrong := httpsSink
	wrong.SecretRef = "siem/wrong"
	run("bad_signature", e.auditor, wrong, "stub-bad-signature", trail)
	foreign := tenantCtx(t, e.foreign, "auditor", e.f.PrincipalID)
	run("cross_tenant_export", foreign, httpsSink, "stub-cross-tenant", trail)
	_, trailErr := (&TrailService{DB: e.app, Now: func() time.Time { return e.now }}).Trail(foreign, e.agent, e.f.windowStart(), e.f.WindowEnd)
	rows, err := e.admin.Query(`SELECT outcome, payload_redacted::text, tenant_id::text FROM audit_events WHERE action = $1 ORDER BY sequence`, ActionTrailExport)
	if err != nil {
		t.Fatal(err)
	}
	type auditRow struct {
		Outcome string            `json:"outcome"`
		Tenant  string            `json:"tenant_id"`
		Payload map[string]string `json:"payload"`
	}
	var audited []auditRow
	for rows.Next() {
		var r auditRow
		var payload string
		if err := rows.Scan(&r.Outcome, &payload, &r.Tenant); err != nil {
			t.Fatal(err)
		}
		_ = json.Unmarshal([]byte(payload), &r.Payload)
		audited = append(audited, r)
	}
	rows.Close()
	out, _ := json.MarshalIndent(map[string]any{"steps": steps, "cross_tenant_trail_error": errString(trailErr), "export_audit": audited,
		"trail_items": len(trail.Items), "tenant_id": e.tenant, "foreign_tenant_id": e.foreign}, "", "  ")
	if err := os.WriteFile(os.Getenv("SIEM_STUB_RESULT_FILE"), out, 0o600); err != nil {
		t.Fatal(err)
	}
	want := map[string]string{"signed_https": ResultDelivered, "splunk_hec": ResultDelivered, "replay_1": ResultDelivered, "replay_2": ResultDelivered, "bad_signature": ResultRejected}
	for _, s := range steps {
		if w, ok := want[s.Name]; ok && s.Result != w {
			t.Errorf("%s = %+v", s.Name, s)
		}
	}
	if steps[5].Error != ErrNotFound.Error() || !errors.Is(trailErr, ErrNotFound) {
		t.Errorf("cross-tenant not rejected: %+v %v", steps[5], trailErr)
	}
}

func errString(err error) string {
	if err == nil {
		return ""
	}
	return err.Error()
}
