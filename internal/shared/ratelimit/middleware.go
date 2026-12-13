package ratelimit

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"strconv"
	"time"

	platformv1 "github.com/pingalert/agent-guard/gen/go/platform/v1"
	"github.com/pingalert/agent-guard/internal/shared/audit"
	"github.com/pingalert/agent-guard/internal/shared/events"
	"github.com/pingalert/agent-guard/internal/shared/rbac"
	"github.com/pingalert/agent-guard/internal/shared/tenancy"
	"go.opentelemetry.io/otel/trace"
	"google.golang.org/protobuf/types/known/structpb"
)

const (
	deniedAction      = "platform.ratelimit.denied"
	deniedEventType   = "platform.ratelimit.denied"
	deniedEventSource = "urn:pingalert:agentguard:shared:ratelimit"
	deniedEventSchema = "https://schemas.agentguard.pingalert.io/v1/ratelimit-denied.json"
)

// DenyRecorder records a rate-limit denial as a redacted audit row plus a
// PlatformCloudEventV1 outbox event, matching the P0 contract that every
// outbox event has a preceding audit row in the same transaction.
type DenyRecorder interface {
	RecordDenied(ctx context.Context, tenantID string, dim Dimension, decision Decision, requestID string) error
}

// AuditDenyRecorder is the production DenyRecorder: it opens one tenant-bound
// transaction per denial and writes audit.AuditWriter then events.OutboxWriter,
// mirroring the worked pattern in internal/modules/dataeval/datasets.Service.emit.
type AuditDenyRecorder struct {
	DB *sql.DB
}

// RecordDenied writes the audit row and outbox event for one 429 decision.
func (r AuditDenyRecorder) RecordDenied(ctx context.Context, tenantID string, dim Dimension, decision Decision, requestID string) error {
	if r.DB == nil {
		return ErrUnavailable
	}
	scopedCtx, err := tenancy.WithTenant(ctx, tenantID)
	if err != nil {
		return err
	}
	tx, err := r.DB.BeginTx(scopedCtx, nil)
	if err != nil {
		return ErrUnavailable
	}
	committed := false
	defer func() {
		if !committed {
			_ = tx.Rollback()
		}
	}()
	if err := tenancy.BindTx(scopedCtx, tx); err != nil {
		return ErrUnavailable
	}
	traceHex, spanHex := traceIDs(ctx)
	sum := sha256.Sum256([]byte("ent-harness/ratelimit/tenant/v1:" + tenantID))
	actor := "tenant:" + hex.EncodeToString(sum[:])
	now := time.Now().UTC()
	payload, err := json.Marshal(map[string]string{
		"dimension":   string(dim),
		"retry_after": decision.RetryAfter.String(),
	})
	if err != nil {
		return ErrUnavailable
	}
	if _, err := (audit.AuditWriter{}).AppendTx(scopedCtx, tx, audit.Event{
		TenantID: tenantID, OccurredAt: now, Actor: actor,
		Action: deniedAction, Resource: "ratelimit/" + string(dim), Outcome: "denied",
		RequestID: requestID, TraceID: traceHex, PolicyBundle: rbac.BundleID(), Payload: payload,
	}); err != nil {
		return ErrUnavailable
	}
	id, err := newUUIDv7(now)
	if err != nil {
		return ErrUnavailable
	}
	data, err := structpb.NewStruct(map[string]any{"dimension": string(dim)})
	if err != nil {
		return ErrUnavailable
	}
	event := &platformv1.PlatformCloudEventV1{
		Specversion: "1.0", Id: id, Source: deniedEventSource, Type: deniedEventType,
		Subject: "ratelimit/" + string(dim), Time: now.Format(time.RFC3339Nano),
		Datacontenttype: "application/json", Dataschema: deniedEventSchema,
		Tenantid: tenantID, Idempotencykey: requestID,
		Traceparent: "00-" + traceHex + "-" + spanHex + "-01", Data: data,
	}
	if err := (events.OutboxWriter{}).AddTx(scopedCtx, tx, event); err != nil {
		return ErrUnavailable
	}
	if err := tx.Commit(); err != nil {
		return ErrUnavailable
	}
	committed = true
	return nil
}

// Middleware wraps next with a quota check for dimension dim. Tenant identity
// comes only from tenancy.FromContext (never request input). A measured
// denial returns HTTP 429 with ErrorV1 RESOURCE_EXHAUSTED and a Retry-After
// header; an unreachable counter store returns 503 UNAVAILABLE rather than
// allowing the request through unmeasured. Because a rate-limit denial is a
// compliance-relevant event, a failure to durably record it (deny != nil and
// RecordDenied errors) is itself treated as a dependency failure (503): the
// response never claims 429 without the audit/outbox row actually committed.
func Middleware(dim Dimension, checker Checker, deny DenyRecorder) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			scope, ok := tenancy.FromContext(r.Context())
			if !ok {
				writeErrorV1(w, http.StatusUnauthorized, "ERROR_CODE_V1_UNAUTHENTICATED", "authentication required", "")
				return
			}
			requestID, err := newUUIDv7(time.Now().UTC())
			if err != nil {
				writeErrorV1(w, http.StatusServiceUnavailable, "ERROR_CODE_V1_UNAVAILABLE", "unavailable", "")
				return
			}
			decision, err := checker.Allow(r.Context(), scope.TenantID, dim)
			if err != nil {
				writeErrorV1(w, http.StatusServiceUnavailable, "ERROR_CODE_V1_UNAVAILABLE", "rate limit store unavailable", requestID)
				return
			}
			if !decision.Allowed {
				if deny != nil {
					if err := deny.RecordDenied(r.Context(), scope.TenantID, dim, decision, requestID); err != nil {
						writeErrorV1(w, http.StatusServiceUnavailable, "ERROR_CODE_V1_UNAVAILABLE", "unavailable", requestID)
						return
					}
				}
				w.Header().Set("Retry-After", strconv.Itoa(secondsCeil(decision.RetryAfter)))
				writeErrorV1(w, http.StatusTooManyRequests, "ERROR_CODE_V1_RESOURCE_EXHAUSTED", "rate limit exceeded", requestID)
				return
			}
			next.ServeHTTP(w, r)
		})
	}
}

func writeErrorV1(w http.ResponseWriter, status int, code, message, requestID string) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]any{"code": code, "message": message, "request_id": requestID, "details": []string{}})
}

// traceIDs returns the request's otel trace/span ids if the context carries a
// sampled span context, otherwise fresh random ids. platform.v1 CloudEvent
// validation rejects an all-zero trace or span id, so a deliberately zeroed
// placeholder is never used.
func traceIDs(ctx context.Context) (string, string) {
	if sc := trace.SpanContextFromContext(ctx); sc.HasTraceID() && sc.HasSpanID() {
		return sc.TraceID().String(), sc.SpanID().String()
	}
	return randomHex(16), randomHex(8)
}

func randomHex(n int) string {
	buf := make([]byte, n)
	if _, err := rand.Read(buf); err != nil {
		// crypto/rand failure is fatal-grade already; fall back to a value
		// that is still well-formed (non-zero) rather than panicking here.
		for i := range buf {
			buf[i] = byte(i + 1)
		}
	}
	return hex.EncodeToString(buf)
}

// newUUIDv7 mirrors the small dependency-free generator already duplicated in
// tenancy, audit, and datasets (no shared uuid package exists in this repo).
func newUUIDv7(now time.Time) (string, error) {
	buf := make([]byte, 16)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	millis := uint64(now.UnixMilli())
	for i := 5; i >= 0; i-- {
		buf[i] = byte(millis)
		millis >>= 8
	}
	buf[6] = (buf[6] & 0x0f) | 0x70
	buf[8] = (buf[8] & 0x3f) | 0x80
	return fmt.Sprintf("%x-%x-%x-%x-%x", buf[:4], buf[4:6], buf[6:8], buf[8:10], buf[10:]), nil
}
