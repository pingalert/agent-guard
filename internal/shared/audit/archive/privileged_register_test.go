package archive

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/pingalert/agent-guard/internal/shared/audit"
	"github.com/pingalert/agent-guard/internal/shared/tenancy"
)

type recordingSink struct {
	mu     sync.Mutex
	alerts []PrivilegedRead
	fail   bool
}

func (s *recordingSink) Alert(ctx context.Context, read PrivilegedRead) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.fail {
		return ErrUnavailable
	}
	scope, ok := tenancy.FromContext(ctx)
	if !ok {
		return ErrUnauthenticated
	}
	if _, ce, err := privilegedReadRecord(scope, read); err != nil {
		return err
	} else if err := validCloudEvent(ce); err != nil {
		return err
	}
	s.alerts = append(s.alerts, read)
	return nil
}

// privilegedData stands in for the P0 auditor-only list; the real handler is exercised by
// the cmd/control-api registrar test and the running control-api integration test.
var privilegedData = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
	role, _, _ := audit.VerifiedIdentityFrom(r.Context())
	w.Header().Set("Content-Type", "application/json")
	if role != "auditor" {
		w.WriteHeader(http.StatusForbidden)
		_, _ = w.Write([]byte(`{"code":"ERROR_CODE_V1_PERMISSION_DENIED"}`))
		return
	}
	_, _ = w.Write([]byte(`{"items":[{"id":"privileged-row"}]}`))
})

func TestPrivilegedAccessAlert(t *testing.T) {
	f := loadTrail(t)
	get := func(ctx context.Context) *http.Request {
		r := httptest.NewRequest(http.MethodGet, "/api/v1/audit-events?limit=5", nil).WithContext(ctx)
		r.Header.Set("traceparent", "00-0af7651916cd43dd8448eb211c80319c-b7ad6b7169203331-01")
		return r
	}

	t.Run("auditor read raises an alert before data is released", func(t *testing.T) {
		sink := &recordingSink{}
		w := httptest.NewRecorder()
		NewPrivilegedReadAlert(sink, privilegedData).ServeHTTP(w, get(tenantCtx(t, f.TenantID, "auditor", f.PrincipalID)))
		if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), "privileged-row") || w.Header().Get("Content-Type") != "application/json" {
			t.Fatalf("response = %d %s", w.Code, w.Body.String())
		}
		if len(sink.alerts) != 1 {
			t.Fatalf("alerts = %+v", sink.alerts)
		}
		a := sink.alerts[0]
		if a.Route != audit.AuditEventsRoute || a.Status != http.StatusOK || a.Role != "auditor" || a.PrincipalID != f.PrincipalID || a.TraceID != "0af7651916cd43dd8448eb211c80319c" || a.RequestID == "" {
			t.Fatalf("alert = %+v", a)
		}
	})

	t.Run("denied attempt is also alerted", func(t *testing.T) {
		sink := &recordingSink{}
		w := httptest.NewRecorder()
		NewPrivilegedReadAlert(sink, privilegedData).ServeHTTP(w, get(tenantCtx(t, f.TenantID, "operator", f.PrincipalID)))
		if w.Code != http.StatusForbidden || len(sink.alerts) != 1 || sink.alerts[0].Status != http.StatusForbidden {
			t.Fatalf("denied: %d %+v", w.Code, sink.alerts)
		}
	})

	t.Run("unauthenticated request passes through without alert", func(t *testing.T) {
		sink := &recordingSink{}
		w := httptest.NewRecorder()
		NewPrivilegedReadAlert(sink, audit.NewHandler(nil)).ServeHTTP(w, get(context.Background()))
		if w.Code != http.StatusUnauthorized || len(sink.alerts) != 0 {
			t.Fatalf("unauthenticated: %d %+v", w.Code, sink.alerts)
		}
	})

	t.Run("alert failure withholds privileged data", func(t *testing.T) {
		sink := &recordingSink{fail: true}
		w := httptest.NewRecorder()
		NewPrivilegedReadAlert(sink, privilegedData).ServeHTTP(w, get(tenantCtx(t, f.TenantID, "auditor", f.PrincipalID)))
		if w.Code != http.StatusServiceUnavailable || strings.Contains(w.Body.String(), "privileged-row") {
			t.Fatalf("fail-open: %d %s", w.Code, w.Body.String())
		}
		var body errorBody
		if err := json.Unmarshal(w.Body.Bytes(), &body); err != nil || body.Code != "ERROR_CODE_V1_UNAVAILABLE" {
			t.Fatalf("error body = %s", w.Body.String())
		}
	})

	t.Run("registered alert without a database fails closed", func(t *testing.T) {
		w := httptest.NewRecorder()
		RegisterPrivilegedReadAlert(nil, privilegedData).ServeHTTP(w, get(tenantCtx(t, f.TenantID, "auditor", f.PrincipalID)))
		if w.Code != http.StatusServiceUnavailable || strings.Contains(w.Body.String(), "privileged-row") {
			t.Fatalf("nil db: %d %s", w.Code, w.Body.String())
		}
	})

	t.Run("alert audit record is redacted and typed", func(t *testing.T) {
		scope := tenancy.Scope{TenantID: f.TenantID}
		event, cloud, err := privilegedReadRecord(scope, PrivilegedRead{Route: audit.AuditEventsRoute, Status: 200, Role: "auditor", PrincipalID: f.PrincipalID,
			RequestID: "req-1", TraceID: "0af7651916cd43dd8448eb211c80319c", SpanID: "b7ad6b7169203331"})
		if err != nil {
			t.Fatal(err)
		}
		if event.Action != ActionPrivilegedRead || event.Resource != "audit_events" || event.Outcome != "allowed" || strings.Contains(event.Actor, f.PrincipalID) || !strings.HasPrefix(event.Actor, "principal:") {
			t.Fatalf("event = %+v", event)
		}
		var payload map[string]any
		_ = json.Unmarshal(event.Payload, &payload)
		if payload["route"] != audit.AuditEventsRoute || payload["http_status"] != "200" || payload["role"] != "auditor" || payload["retention_class"] != string(ClassPrivilegedReadAlert) {
			t.Fatalf("payload = %v", payload)
		}
		clean, err := audit.Redact(payload)
		if err != nil || audit.ScanSecrets(clean) != nil {
			t.Fatalf("payload not P0-safe: %v", err)
		}
		if err := validCloudEvent(cloud); err != nil || cloud.Type != EventPrivilegedRead || cloud.Tenantid != f.TenantID || cloud.Subject != "audit_events" || cloud.Traceparent != "00-0af7651916cd43dd8448eb211c80319c-b7ad6b7169203331-01" {
			t.Fatalf("cloud event = %+v", cloud)
		}
		denied, _, _ := privilegedReadRecord(scope, PrivilegedRead{Route: audit.AuditEventsRoute, Status: 403, Role: "operator", PrincipalID: f.PrincipalID, RequestID: "r", TraceID: "0af7651916cd43dd8448eb211c80319c", SpanID: "b7ad6b7169203331"})
		if denied.Outcome != "denied" {
			t.Fatalf("denied outcome = %s", denied.Outcome)
		}
	})
}
