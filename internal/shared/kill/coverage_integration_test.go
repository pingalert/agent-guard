//go:build integration

package kill

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"
)

// integration (PostgreSQL 18.6 and Valkey 9.1.2, the fabric harness of integration_test.go):
// GET /v1/kill/{id} carries the tenant's enforcement coverage per point, written by a gateway poller and a
// control-api style recorder to Valkey and read back with one MGET. No test sleeps for coverage: the
// service and recorder clocks start at the real time and are stepped.

// detailOf reads GET /v1/kill/{id} and decodes it; the body must carry enforced_at.
func detailOf(t *testing.T, h http.Handler, ctx context.Context, id string) KillDetailV1 {
	t.Helper()
	w := doRequest(h, httptest.NewRequest(http.MethodGet, "/v1/kill/"+id, nil).WithContext(ctx))
	if w.Code != http.StatusOK {
		t.Fatalf("GET /v1/kill/%s = %d: %s", id, w.Code, w.Body.String())
	}
	var raw map[string]json.RawMessage
	if err := json.Unmarshal(w.Body.Bytes(), &raw); err != nil || raw["enforced_at"] == nil {
		t.Fatalf("GET /v1/kill/%s has no enforced_at: %s (%v)", id, w.Body.String(), err)
	}
	var detail KillDetailV1
	if err := json.Unmarshal(w.Body.Bytes(), &detail); err != nil {
		t.Fatal(err)
	}
	if detail.ID != id || len(detail.EnforcedAt) != len(EnforcementPoints()) {
		t.Fatalf("detail = %s", w.Body.String())
	}
	for i, entry := range detail.EnforcedAt {
		if entry.Point != EnforcementPoints()[i] || entry.Applies != CoverageApplies(detail.Scope, entry.Point) {
			t.Fatalf("entry %d = %+v for a %s kill", i, entry, detail.Scope)
		}
	}
	return detail
}

// statuses maps each point to its status, and to its last_poll_at when it has one.
func statuses(detail KillDetailV1) (map[string]string, map[string]time.Time) {
	status, at := map[string]string{}, map[string]time.Time{}
	for _, entry := range detail.EnforcedAt {
		status[entry.Point] = entry.Status
		if entry.LastPollAt != nil {
			at[entry.Point] = *entry.LastPollAt
		}
	}
	return status, at
}

func engageTool(t *testing.T, h http.Handler, tenant, tool, key string) string {
	t.Helper()
	w := engage(t, h, operatorCtx(t, tenant, operatorID, "operator", key), `{"scope":"tool","scope_id":"`+tool+`","reason":"coverage drill"}`)
	if w.Code != http.StatusCreated {
		t.Fatalf("engage %s = %d: %s", tool, w.Code, w.Body.String())
	}
	var record KillRecord
	if err := json.Unmarshal(w.Body.Bytes(), &record); err != nil {
		t.Fatal(err)
	}
	return record.ID
}

func drainIn(t *testing.T, r *CoverageRecorder) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := r.Drain(ctx); err != nil {
		t.Fatalf("drain: %v", err)
	}
}

// TestKillViewEnforcedAt (F10, F11, F15): a kill viewed before any report lists seven never_reported
// points; after a gateway poller decides and a control-api recorder notes modelgw, both read current with
// the reported time; another tenant sees none of them; 61 s later on the service clock they read stale; a
// flushed Valkey reads never_reported again.
func TestKillViewEnforcedAt(t *testing.T) {
	resetHTTP()
	t.Cleanup(resetHTTP)
	f := newFabric(t, 5*time.Second)
	for _, tenant := range []string{tenantA, tenantB} {
		f.seedTenant(t, tenant)
	}
	store, err := NewValkeyStore(f.valkey.addr, f.valkey.password)
	if err != nil {
		t.Fatal(err)
	}
	clock := newClock(time.Now().UTC().Truncate(time.Millisecond))
	toNow := func() { clock.mu.Lock(); clock.now = time.Now().UTC().Truncate(time.Millisecond); clock.mu.Unlock() }
	svc := NewService(f.pg.app, f.publisher, WithLogger(quiet()), WithCoverage(store), WithClock(clock.Now))
	if err := RegisterRecoveryRoutes(svc); err != nil {
		t.Fatal(err)
	}
	h := NewHandler(svc)
	f.startHeartbeat(t)

	killA := engageTool(t, h, tenantA, "dataset.write", "coverage-engage-a")
	killB := engageTool(t, h, tenantB, "dataset.write", "coverage-engage-b")
	opA := operatorCtx(t, tenantA, operatorID, "operator", "coverage-view-a")
	opB := operatorCtx(t, tenantB, operatorID, "operator", "coverage-view-b")

	status, _ := statuses(detailOf(t, h, opA, killA))
	for point, s := range status {
		if s != CoverageNever {
			t.Fatalf("before any report %s = %s", point, s)
		}
	}

	// The gateway: its own Valkey store, a fallback directory and the public key, on the stepped clock.
	primary, err := NewValkeyStore(f.valkey.addr, f.valkey.password)
	if err != nil {
		t.Fatal(err)
	}
	files, err := NewFileStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	gw, err := NewPoller(PollerConfig{Primary: primary, Fallback: files, Verifier: f.verifier, TTL: f.ttl, Skew: time.Second, Now: clock.Now})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(gw.Close)
	subject := Subject{TenantID: tenantA, AgentID: agentA, AgentVersionID: agentVersionA, Tool: "dataset.write", Purpose: "support.triage"}
	ctx := context.Background()
	waitFor(t, 10*time.Second, "the gateway to deny the tool kill", func() bool {
		toNow()
		d, err := gw.Check(ctx, subject)
		return err == nil && d.Denied && d.KillID == killA
	})
	drainIn(t, gw.coverage)
	reportedAt := clock.Now()
	control := NewCoverageRecorder(store, clock.Now, quiet())
	control.Note(PointModelGW, tenantA)
	drainIn(t, control)
	if control.Failures() != 0 || gw.coverage.Failures() != 0 {
		t.Fatalf("report failures: control %d, gateway %d", control.Failures(), gw.coverage.Failures())
	}

	detail := detailOf(t, h, opA, killA)
	status, at := statuses(detail)
	want := map[string]string{PointToolGW: CoverageCurrent, PointModelGW: CoverageCurrent, PointContextFW: CoverageNever,
		PointA2A: CoverageNever, PointRunStart: CoverageNever, PointRuntime: CoverageNever, PointHITL: CoverageNever}
	for point, s := range want {
		if status[point] != s {
			t.Fatalf("after the reports %s = %s, want %s (%+v)", point, status[point], s, detail.EnforcedAt)
		}
	}
	if !at[PointModelGW].Equal(reportedAt) || at[PointToolGW].After(reportedAt) || reportedAt.Sub(at[PointToolGW]) > 10*time.Second {
		t.Fatalf("last_poll_at = %v, reported at %v", at, reportedAt)
	}
	if detail.EnforcedAt[1].Applies { // a tool kill is not enforced at the model gateway; its entry keeps its coverage
		t.Fatalf("modelgw applies to a tool kill: %+v", detail.EnforcedAt[1])
	}

	statusB, _ := statuses(detailOf(t, h, opB, killB))
	for point, s := range statusB {
		if s != CoverageNever {
			t.Fatalf("tenant B sees tenant A's %s report: %s", point, s)
		}
	}

	clock.Advance(CoverageFreshness + time.Second)
	status, staleAt := statuses(detailOf(t, h, opA, killA))
	if status[PointToolGW] != CoverageStale || status[PointModelGW] != CoverageStale || !staleAt[PointToolGW].Equal(at[PointToolGW]) {
		t.Fatalf("61 s later: %v %v", status, staleAt)
	}

	f.flushValkey(t)
	status, _ = statuses(detailOf(t, h, opA, killA))
	for point, s := range status {
		if s != CoverageNever {
			t.Fatalf("after a flush %s = %s", point, s)
		}
	}
}

// countingSource counts reads and answers its reports or its error.
type countingSource struct {
	calls atomic.Int64
	read  map[string]time.Time
	err   error
}

func (c *countingSource) Coverage(context.Context, string) (map[string]time.Time, error) {
	c.calls.Add(1)
	return c.read, c.err
}

// TestKillViewCoverageUnreadable (F6, F7, F14): a 401, a 403 and both 404s never read coverage; an unreadable
// coverage still answers 200 with seven unknown entries and one kill.coverage_read_failed line; a working
// source logs none; no source configured answers unknown and says so.
func TestKillViewCoverageUnreadable(t *testing.T) {
	resetHTTP()
	t.Cleanup(resetHTTP)
	f := newFabric(t, 5*time.Second)
	for _, tenant := range []string{tenantA, tenantB} {
		f.seedTenant(t, tenant)
	}
	serve := func(opts ...Option) (*Service, http.Handler, *bytes.Buffer) {
		t.Helper()
		resetHTTP()
		buf := &bytes.Buffer{}
		svc := NewService(f.pg.app, f.publisher, append([]Option{WithLogger(slog.New(slog.NewJSONHandler(buf, nil)))}, opts...)...)
		if err := RegisterRecoveryRoutes(svc); err != nil {
			t.Fatal(err)
		}
		return svc, NewHandler(svc), buf
	}
	readFailed := func(buf *bytes.Buffer) int {
		n := 0
		for _, line := range bytes.Split(bytes.TrimSpace(buf.Bytes()), []byte("\n")) {
			var m map[string]any
			if len(line) > 0 && json.Unmarshal(line, &m) == nil && m["msg"] == "kill.coverage_read_failed" {
				n++
			}
		}
		return n
	}

	failing := &countingSource{err: errors.New("coverage unreadable")}
	svc, h, buf := serve(WithCoverage(failing))
	if !svc.CoverageConfigured() {
		t.Fatal("a service with a source is not configured")
	}
	killA := engageTool(t, h, tenantA, "dataset.write", "unreadable-engage-a")
	killB := engageTool(t, h, tenantB, "dataset.write", "unreadable-engage-b")
	opA := operatorCtx(t, tenantA, operatorID, "operator", "unreadable-view-a")
	unknownID, err := NewID()
	if err != nil {
		t.Fatal(err)
	}
	for name, c := range map[string]struct {
		ctx    context.Context
		id     string
		status int
	}{
		"no_identity":  {context.Background(), killA, http.StatusUnauthorized},
		"auditor":      {operatorCtx(t, tenantA, operatorID, "auditor", "unreadable-auditor"), killA, http.StatusForbidden},
		"unknown_id":   {opA, unknownID, http.StatusNotFound},
		"other_tenant": {opA, killB, http.StatusNotFound},
	} {
		if w := doRequest(h, httptest.NewRequest(http.MethodGet, "/v1/kill/"+c.id, nil).WithContext(c.ctx)); w.Code != c.status {
			t.Fatalf("%s = %d: %s", name, w.Code, w.Body.String())
		}
	}
	if n := failing.calls.Load(); n != 0 {
		t.Fatalf("refused reads read coverage %d times", n)
	}

	detail := detailOf(t, h, opA, killA)
	for _, entry := range detail.EnforcedAt {
		if entry.Status != CoverageUnknown || entry.LastPollAt != nil {
			t.Fatalf("unreadable coverage: %+v", entry)
		}
	}
	if failing.calls.Load() != 1 || readFailed(buf) != 1 {
		t.Fatalf("reads %d, kill.coverage_read_failed lines %d: %s", failing.calls.Load(), readFailed(buf), buf.String())
	}

	working := &countingSource{read: map[string]time.Time{PointToolGW: time.Now().UTC().Truncate(time.Millisecond)}}
	_, h, buf = serve(WithCoverage(working))
	status, _ := statuses(detailOf(t, h, opA, killA))
	if status[PointToolGW] != CoverageCurrent || status[PointHITL] != CoverageNever || working.calls.Load() != 1 || readFailed(buf) != 0 {
		t.Fatalf("working source: %v, reads %d, log %s", status, working.calls.Load(), buf.String())
	}

	svc, h, _ = serve()
	if svc.CoverageConfigured() {
		t.Fatal("a service without a source says it reads coverage")
	}
	status, _ = statuses(detailOf(t, h, opA, killA))
	for point, s := range status {
		if s != CoverageUnknown {
			t.Fatalf("no source: %s = %s", point, s)
		}
	}
}
