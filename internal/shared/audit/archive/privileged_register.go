package archive

import (
	"bytes"
	"context"
	"database/sql"
	"fmt"
	"net/http"
	"time"

	platformv1 "github.com/pingalert/agent-guard/gen/go/platform/v1"
	"github.com/pingalert/agent-guard/internal/shared/audit"
	"github.com/pingalert/agent-guard/internal/shared/rbac"
	"github.com/pingalert/agent-guard/internal/shared/tenancy"
)

// ActionPrivilegedRead is the audit action of the alert (spec name). The P0 CloudEvent
// type grammar forbids "_", so the outbox event type is EventPrivilegedRead.
const (
	ActionPrivilegedRead = "platform.audit.privileged_read"
	EventPrivilegedRead  = "platform.audit.privileged-read"
)

// maxPrivilegedBody bounds the buffered privileged response (the P0 list caps at 100 rows).
const maxPrivilegedBody = 4 << 20

// PrivilegedRead describes one authenticated read of the privileged audit-events list.
type PrivilegedRead struct {
	Route       string
	Status      int
	Role        string
	PrincipalID string
	RequestID   string
	TraceID     string
	SpanID      string
}

// AlertSink durably records a privileged-read alert.
type AlertSink interface {
	Alert(ctx context.Context, read PrivilegedRead) error
}

// RegisterPrivilegedReadAlert wraps the GET /api/v1/audit-events handler (audit.NewHandler,
// left unaware of the alert) so every authenticated read emits platform.audit.privileged_read.
func RegisterPrivilegedReadAlert(db *sql.DB, next http.Handler) http.Handler {
	return NewPrivilegedReadAlert(PostgresAlertSink{DB: db}, next)
}

// NewPrivilegedReadAlert buffers the privileged response, records the alert, and only then
// releases the response. If the alert cannot be recorded the caller gets 503 and no data.
// Requests without a verified tenant identity pass through untouched (the P0 handler
// answers 401 and nothing privileged is read).
func NewPrivilegedReadAlert(sink AlertSink, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, tenantOK := tenancy.FromContext(r.Context())
		role, principal, identityOK := audit.VerifiedIdentityFrom(r.Context())
		if !tenantOK || !identityOK || next == nil {
			if next != nil {
				next.ServeHTTP(w, r)
			}
			return
		}
		meta := requestMeta(r)
		ctx := withCallMeta(r.Context(), meta)
		buffered := &bufferedResponse{header: http.Header{}, status: http.StatusOK}
		next.ServeHTTP(buffered, r.WithContext(ctx))
		if buffered.overflow || sink == nil {
			writeError(w, ctx, ErrUnavailable)
			return
		}
		read := PrivilegedRead{Route: audit.AuditEventsRoute, Status: buffered.status, Role: role, PrincipalID: principal,
			RequestID: meta.requestID, TraceID: meta.traceID, SpanID: meta.spanID}
		if err := sink.Alert(ctx, read); err != nil {
			writeError(w, ctx, ErrUnavailable)
			return
		}
		for k, v := range buffered.header {
			w.Header()[k] = v
		}
		w.WriteHeader(buffered.status)
		_, _ = w.Write(buffered.body.Bytes())
	})
}

type bufferedResponse struct {
	header      http.Header
	status      int
	wroteHeader bool
	body        bytes.Buffer
	overflow    bool
}

func (b *bufferedResponse) Header() http.Header { return b.header }

func (b *bufferedResponse) WriteHeader(status int) {
	if !b.wroteHeader {
		b.status, b.wroteHeader = status, true
	}
}

func (b *bufferedResponse) Write(p []byte) (int, error) {
	b.wroteHeader = true
	if b.body.Len()+len(p) > maxPrivilegedBody {
		b.overflow = true
		return 0, fmt.Errorf("privileged response exceeds buffer")
	}
	return b.body.Write(p)
}

// privilegedReadRecord derives the redacted audit row and CloudEvent for one alert.
func privilegedReadRecord(scope tenancy.Scope, read PrivilegedRead) (audit.Event, *platformv1.PlatformCloudEventV1, error) {
	outcome := "allowed"
	switch {
	case read.Status == http.StatusForbidden:
		outcome = "denied"
	case read.Status < 200 || read.Status > 299:
		outcome = fmt.Sprintf("status_%d", read.Status)
	}
	now := time.Now().UTC().Truncate(time.Microsecond)
	meta := callMeta{requestID: read.RequestID, traceID: read.TraceID, spanID: read.SpanID}
	data := map[string]string{"route": read.Route, "http_status": fmt.Sprint(read.Status), "role": read.Role,
		"retention_class": string(ClassPrivilegedReadAlert)}
	ce, err := cloudEvent(scope.TenantID, EventPrivilegedRead, "audit_events", "privileged-read", meta, now, data)
	if err != nil {
		return audit.Event{}, nil, err
	}
	// One alert per read: the key derives from the fresh event ID, never from request input.
	ce.Idempotencykey = "privileged-read:" + ce.Id
	e := audit.Event{TenantID: scope.TenantID, OccurredAt: now, Actor: actorName(scope.TenantID, read.PrincipalID), Action: ActionPrivilegedRead,
		Resource: "audit_events", Outcome: outcome, RequestID: read.RequestID, TraceID: read.TraceID, PolicyBundle: rbac.BundleID(),
		Payload: stringPayload(data)}
	return e, ce, nil
}

// PostgresAlertSink writes the alert audit row and its outbox CloudEvent atomically.
type PostgresAlertSink struct{ DB *sql.DB }

func (p PostgresAlertSink) Alert(ctx context.Context, read PrivilegedRead) error {
	scope, ok := tenancy.FromContext(ctx)
	if !ok {
		return ErrUnauthenticated
	}
	if p.DB == nil {
		return ErrUnavailable
	}
	e, ce, err := privilegedReadRecord(scope, read)
	if err != nil {
		return err
	}
	tx, err := p.DB.BeginTx(ctx, nil)
	if err != nil {
		return ErrUnavailable
	}
	defer tx.Rollback()
	if err := tenancy.BindTx(ctx, tx); err != nil {
		return ErrUnavailable
	}
	if err := appendAuditAndEvent(ctx, tx, e, ce); err != nil {
		return err
	}
	if err := tx.Commit(); err != nil {
		return ErrUnavailable
	}
	return nil
}
