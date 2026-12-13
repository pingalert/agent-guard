package archive

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"

	"github.com/pingalert/agent-guard/internal/shared/tenancy"
)

const maxExportBody = 64 << 10

// ExportRoutes are the patterns NewExportsHandler serves; cmd/control-api mounts them only when the
// SIEM export is configured.
var ExportRoutes = []string{"POST /v1/audit/exports", "GET /v1/audit/exports", "GET /v1/audit/exports/{id}"}

// NewExportsHandler serves the SIEM export operations. Tenant and identity come only from context.
//
//	POST /v1/audit/exports        start (entitlement.manage and audit.read; Idempotency-Key) -> 202
//	GET  /v1/audit/exports        the newest 50 (audit.read or entitlement.manage)
//	GET  /v1/audit/exports/{id}   one operation
func NewExportsHandler(svc *ExportService) http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("POST /v1/audit/exports", func(w http.ResponseWriter, r *http.Request) {
		ctx := withCallMeta(r.Context(), requestMeta(r))
		// Authentication and the capability precede input validation, so a caller without them
		// learns nothing about the body rules.
		if _, _, err := authorizeExports(ctx, true); err != nil {
			writeExportError(w, ctx, err)
			return
		}
		if len(r.URL.Query()) != 0 {
			writeExportError(w, ctx, ErrInvalid)
			return
		}
		var in StartInput
		if err := decodeExport(r, &in); err != nil {
			writeExportError(w, ctx, err)
			return
		}
		op, err := svc.Start(ctx, r.Header.Get("Idempotency-Key"), in)
		if err != nil {
			writeExportError(w, ctx, err)
			return
		}
		w.Header().Set("Location", "/v1/audit/exports/"+op.ID)
		writeExportJSON(w, http.StatusAccepted, op)
	})
	mux.HandleFunc("GET /v1/audit/exports", func(w http.ResponseWriter, r *http.Request) {
		ctx := withCallMeta(r.Context(), requestMeta(r))
		if _, _, err := authorizeExports(ctx, false); err != nil {
			writeExportError(w, ctx, err)
			return
		}
		if len(r.URL.Query()) != 0 {
			writeExportError(w, ctx, ErrInvalid)
			return
		}
		ops, err := svc.List(ctx)
		if err != nil {
			writeExportError(w, ctx, err)
			return
		}
		writeExportJSON(w, http.StatusOK, map[string]any{"items": ops})
	})
	mux.HandleFunc("GET /v1/audit/exports/{id}", func(w http.ResponseWriter, r *http.Request) {
		ctx := withCallMeta(r.Context(), requestMeta(r))
		if _, _, err := authorizeExports(ctx, false); err != nil {
			writeExportError(w, ctx, err)
			return
		}
		if len(r.URL.Query()) != 0 {
			writeExportError(w, ctx, ErrInvalid)
			return
		}
		op, err := svc.Get(ctx, r.PathValue("id"))
		if err != nil {
			writeExportError(w, ctx, err)
			return
		}
		writeExportJSON(w, http.StatusOK, op)
	})
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		writeExportError(w, r.Context(), ErrNotFound)
	})
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if svc == nil {
			writeExportError(w, r.Context(), ErrUnavailable)
			return
		}
		mux.ServeHTTP(w, r)
	})
}

// decodeExport is strict: one JSON object, no unknown fields, no trailing data, at most 64 KiB.
func decodeExport(r *http.Request, into any) error {
	dec := json.NewDecoder(http.MaxBytesReader(nil, r.Body, maxExportBody))
	dec.DisallowUnknownFields()
	if err := dec.Decode(into); err != nil {
		return ErrInvalid
	}
	if err := dec.Decode(new(any)); !errors.Is(err, io.EOF) {
		return ErrInvalid
	}
	return nil
}

func writeExportJSON(w http.ResponseWriter, status int, body any) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(body)
}

// exportStatusOf maps a domain error to its HTTP status and ErrorV1 code.
func exportStatusOf(err error) (int, string, string) {
	switch {
	case errors.Is(err, ErrUnauthenticated):
		return http.StatusUnauthorized, "ERROR_CODE_V1_UNAUTHENTICATED", "authentication required"
	case errors.Is(err, ErrForbidden):
		return http.StatusForbidden, "ERROR_CODE_V1_PERMISSION_DENIED", "permission denied"
	case errors.Is(err, ErrNotFound):
		return http.StatusNotFound, "ERROR_CODE_V1_NOT_FOUND", "not found"
	case errors.Is(err, ErrInvalid):
		return http.StatusBadRequest, "ERROR_CODE_V1_INVALID_ARGUMENT", "invalid request"
	case errors.Is(err, ErrConflict):
		return http.StatusConflict, "ERROR_CODE_V1_ALREADY_EXISTS", "conflict"
	case errors.Is(err, tenancy.ErrTenantNotActive): // as tenancy.WriteLifecycleError renders it
		return http.StatusPreconditionFailed, "ERROR_CODE_V1_FAILED_PRECONDITION", "tenant is not active"
	case errors.Is(err, ErrExportLimit):
		return http.StatusTooManyRequests, "ERROR_CODE_V1_RESOURCE_EXHAUSTED", "export limit reached"
	default:
		return http.StatusServiceUnavailable, "ERROR_CODE_V1_UNAVAILABLE", "unavailable"
	}
}

// writeExportError renders ErrorV1; an endpoint refused by the allow-list rules carries
// endpoint_not_allowed as its only detail, and nothing else is ever detailed.
func writeExportError(w http.ResponseWriter, ctx context.Context, err error) {
	status, code, message := exportStatusOf(err)
	details := []string{}
	if errors.Is(err, ErrEndpointNotAllowed) {
		details = []string{ReasonEndpointNotAllowed}
	}
	writeExportJSON(w, status, map[string]any{"code": code, "message": message, "request_id": callMetaFrom(ctx).requestID, "details": details})
}
