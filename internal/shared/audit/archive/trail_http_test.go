package archive

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"
	"time"

	"github.com/pingalert/agent-guard/internal/shared/audit"
	"github.com/pingalert/agent-guard/internal/shared/storage/object"
)

func trailRequest(ctx context.Context, agent string, from, to time.Time) *http.Request {
	q := url.Values{}
	if !from.IsZero() {
		q.Set("from", from.Format(time.RFC3339))
	}
	if !to.IsZero() {
		q.Set("to", to.Format(time.RFC3339))
	}
	r := httptest.NewRequest(http.MethodGet, "/api/v1/agents/"+agent+"/evidence-trail?"+q.Encode(), nil)
	return r.WithContext(ctx)
}

type errorBody struct {
	Code      string `json:"code"`
	Message   string `json:"message"`
	RequestID string `json:"request_id"`
	Details   []any  `json:"details"`
}

func serveTrail(t *testing.T, h http.Handler, r *http.Request) (int, errorBody) {
	t.Helper()
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	var body errorBody
	_ = json.Unmarshal(w.Body.Bytes(), &body)
	if w.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("trail response cacheable: %q", w.Header().Get("Cache-Control"))
	}
	return w.Code, body
}

func TestTrailWindowBound(t *testing.T) {
	now := time.Date(2026, 9, 28, 0, 0, 0, 0, time.UTC)
	day := 24 * time.Hour
	for _, tc := range []struct {
		name     string
		from, to time.Time
		ok       bool
	}{
		{"exactly 30 days", now.Add(-30 * day), now, true},
		{"one day", now.Add(-day), now, true},
		{"30 days plus one second", now.Add(-30*day - time.Second), now, false},
		{"31 days ending in the past", now.Add(-31 * day), now.Add(-day), false},
		{"from after to", now, now.Add(-day), false},
		{"empty window", now, now, false},
		{"older than retention", now.Add(-40 * day), now.Add(-35 * day), false},
		{"future end", now.Add(-day), now.Add(time.Hour), false},
		{"zero from", time.Time{}, now, false},
	} {
		err := ValidateWindow(tc.from, tc.to, now)
		if tc.ok != (err == nil) || (!tc.ok && !errors.Is(err, ErrInvalid)) {
			t.Fatalf("%s: err=%v", tc.name, err)
		}
	}
	// Within retention and skew but wider than 30 days: only the width bound rejects it.
	if err := ValidateWindow(now.Add(-30*day+time.Minute), now.Add(4*time.Minute), now); !errors.Is(err, ErrWindowTooLarge) {
		t.Fatalf("30d+3m window inside retention: %v", err)
	}
	if err := ValidateWindow(now.Add(-31*day), now, now); !errors.Is(err, ErrWindowTooLarge) {
		t.Fatalf("31d window: %v", err)
	}
	if MaxTrailWindow != 30*day {
		t.Fatalf("MaxTrailWindow = %v", MaxTrailWindow)
	}

	f := loadTrail(t)
	h := NewTrailHandler(&TrailService{Now: func() time.Time { return f.WindowEnd }})
	auditor := tenantCtx(t, f.TenantID, "auditor", f.PrincipalID)
	status, body := serveTrail(t, h, trailRequest(auditor, f.AgentID, f.WindowEnd.Add(-31*day), f.WindowEnd))
	if status != http.StatusBadRequest || body.Code != "ERROR_CODE_V1_INVALID_ARGUMENT" || body.Message != "trail window exceeds 30 days" || body.RequestID == "" || body.Details == nil {
		t.Fatalf(">30d window: %d %+v", status, body)
	}
	status, _ = serveTrail(t, h, trailRequest(auditor, f.AgentID, time.Time{}, f.WindowEnd))
	if status != http.StatusBadRequest {
		t.Fatalf("missing from: %d", status)
	}
	bad := httptest.NewRequest(http.MethodGet, "/api/v1/agents/"+f.AgentID+"/evidence-trail?from=yesterday&to=today", nil).WithContext(auditor)
	if status, _ = serveTrail(t, h, bad); status != http.StatusBadRequest {
		t.Fatalf("unparseable window: %d", status)
	}
	// Authentication and authorization precede window validation.
	status, body = serveTrail(t, h, trailRequest(tenantCtx(t, f.TenantID, "", ""), f.AgentID, f.WindowEnd.Add(-31*day), f.WindowEnd))
	if status != http.StatusUnauthorized || body.Code != "ERROR_CODE_V1_UNAUTHENTICATED" {
		t.Fatalf("unauthenticated: %d %+v", status, body)
	}
	status, body = serveTrail(t, h, trailRequest(tenantCtx(t, f.TenantID, "operator", f.PrincipalID), f.AgentID, f.windowStart(), f.WindowEnd))
	if status != http.StatusForbidden || body.Code != "ERROR_CODE_V1_PERMISSION_DENIED" {
		t.Fatalf("operator: %d %+v", status, body)
	}
	// A valid bounded request without a database is a retryable dependency failure.
	status, body = serveTrail(t, h, trailRequest(auditor, f.AgentID, f.windowStart(), f.WindowEnd))
	if status != http.StatusServiceUnavailable || body.Code != "ERROR_CODE_V1_UNAVAILABLE" {
		t.Fatalf("no database: %d %+v", status, body)
	}
}

func TestTenantIsolation(t *testing.T) {
	f := loadTrail(t)
	foreign := tenantCtx(t, f.ForeignTenantID, "auditor", f.PrincipalID)

	t.Run("verifier refuses another tenant", func(t *testing.T) {
		store, index, segments := archiveFixture(t, f)
		if _, err := (Verifier{Index: index, Store: store}).Verify(foreign, f.TenantID, f.windowStart(), f.WindowEnd); !errors.Is(err, ErrNotFound) {
			t.Fatalf("cross-tenant verify err = %v", err)
		}
		key, _ := segments[0].ObjectKey()
		if _, _, err := store.Get(f.ForeignTenantID, key); !errors.Is(err, object.ErrNotFound) {
			t.Fatalf("foreign segment read: %v", err)
		}
	})

	t.Run("export refuses another tenant's trail", func(t *testing.T) {
		rx := newReceiver(t, testSecret)
		x := rx.exporter(t, newMemoryLedger())
		trail := fixtureTrail(t, f)
		_, err := x.Export(foreign, ExportRequest{IdempotencyKey: "export-cross-tenant", Sink: rx.sink(SinkHTTPS), Trail: trail})
		if !errors.Is(err, ErrNotFound) || rx.accepted() != 0 || rx.received() != 0 {
			t.Fatalf("cross-tenant export err=%v accepted=%d received=%d", err, rx.accepted(), rx.received())
		}
	})

	t.Run("missing and malformed agents are indistinguishable 404s", func(t *testing.T) {
		h := NewTrailHandler(&TrailService{Now: func() time.Time { return f.WindowEnd }})
		auditor := tenantCtx(t, f.TenantID, "auditor", f.PrincipalID)
		s1, b1 := serveTrail(t, h, trailRequest(auditor, "not-an-agent", f.windowStart(), f.WindowEnd))
		s2, b2 := serveTrail(t, h, trailRequest(auditor, "01999999-0000-4000-8000-000000000001", f.windowStart(), f.WindowEnd))
		if s1 != http.StatusNotFound || s2 != http.StatusNotFound || b1.Code != b2.Code || b1.Message != b2.Message || b1.Code != "ERROR_CODE_V1_NOT_FOUND" {
			t.Fatalf("404s differ: %d %+v / %d %+v", s1, b1, s2, b2)
		}
	})

	t.Run("tenant comes only from context", func(t *testing.T) {
		h := NewTrailHandler(&TrailService{Now: func() time.Time { return f.WindowEnd }})
		r := trailRequest(context.Background(), f.AgentID, f.windowStart(), f.WindowEnd)
		r.Header.Set("X-Tenant-ID", f.TenantID)
		if status, _ := serveTrail(t, h, r); status != http.StatusUnauthorized {
			t.Fatalf("header tenant honored: %d", status)
		}
	})
}

// TestRunLinkValid: a trail link needs a UUIDv7 agent; the run, the version and the
// action are optional, and a present one must be a UUIDv7 too.
func TestRunLinkValid(t *testing.T) {
	const id = "01999999-0000-7000-8000-0000000000a1"
	for name, tc := range map[string]struct {
		link RunLink
		want bool
	}{
		"agent only":        {RunLink{AgentID: id}, true},
		"every id":          {RunLink{AgentID: id, AgentRunID: id, AgentVersionID: id, ActionID: id}, true},
		"no agent":          {RunLink{AgentRunID: id}, false},
		"malformed agent":   {RunLink{AgentID: "agent-1"}, false},
		"malformed run":     {RunLink{AgentID: id, AgentRunID: "run-1"}, false},
		"uuid v4 version":   {RunLink{AgentID: id, AgentVersionID: "01999999-0000-4000-8000-0000000000a1"}, false},
		"uppercase action":  {RunLink{AgentID: id, ActionID: "01999999-0000-7000-8000-0000000000A1"}, false},
		"action with space": {RunLink{AgentID: id, ActionID: id + " "}, false},
	} {
		if got := tc.link.Valid(); got != tc.want {
			t.Errorf("%s: Valid() = %t, want %t", name, got, tc.want)
		}
	}
	// A nil transaction is refused before anything is validated or written.
	if _, err := AppendAgentRunTrailTx(context.Background(), nil, RunLink{AgentID: id}, audit.Event{}); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("nil tx: %v", err)
	}
}
