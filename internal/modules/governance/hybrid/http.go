package hybrid

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"slices"
	"time"

	"github.com/pingalert/agent-guard/internal/shared/types"
)

const maxBody = 64 << 10

var (
	registerFields  = []string{"dataplane_id", "display_name"}
	pullFields      = []string{"tenant_id", "dataplane_id", "cursor"}
	heartbeatFields = []string{"dataplane_id", "sent_at", "bundle_digest", "kill_snapshot_digest"}
)

// decodeFields accepts exactly one flat JSON object whose keys are exactly fields (exact case,
// each once, all present), each a JSON string (never null), with no trailing data. Go's
// decoder alone would match keys case-insensitively and keep the last duplicate.
func decodeFields(r *http.Request, fields []string) (map[string]string, error) {
	if r.Body == nil {
		return nil, ErrInvalid
	}
	raw, err := io.ReadAll(http.MaxBytesReader(nil, r.Body, maxBody))
	if err != nil {
		return nil, ErrInvalid
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	if tok, err := dec.Token(); err != nil || tok != json.Delim('{') {
		return nil, ErrInvalid
	}
	out := make(map[string]string, len(fields))
	for dec.More() {
		tok, err := dec.Token()
		key, ok := tok.(string)
		if err != nil || !ok || !slices.Contains(fields, key) {
			return nil, ErrInvalid
		}
		if _, dup := out[key]; dup {
			return nil, ErrInvalid
		}
		var value json.RawMessage
		if err = dec.Decode(&value); err != nil || len(value) == 0 || value[0] != '"' {
			return nil, ErrInvalid
		}
		var s string
		if err = json.Unmarshal(value, &s); err != nil {
			return nil, ErrInvalid
		}
		out[key] = s
	}
	if tok, err := dec.Token(); err != nil || tok != json.Delim('}') {
		return nil, ErrInvalid
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return nil, ErrInvalid
	}
	if len(out) != len(fields) {
		return nil, ErrInvalid
	}
	return out, nil
}

// emptyBody accepts an absent body or exactly an empty JSON object.
func emptyBody(r *http.Request) bool {
	if r.Body == nil {
		return true
	}
	raw, err := io.ReadAll(http.MaxBytesReader(nil, r.Body, maxBody))
	if err != nil {
		return false
	}
	trimmed := bytes.TrimSpace(raw)
	return len(trimmed) == 0 || string(trimmed) == "{}"
}

func writeJSON(w http.ResponseWriter, status int, body any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(body)
}

func newRequestID() string {
	if id, err := types.NewUUIDv7(); err == nil {
		return id
	}
	return ""
}

// writeRegistryError emits ErrorV1{code,message,request_id,details}.
func writeRegistryError(w http.ResponseWriter, r *http.Request, err error) {
	status, code := StatusOf(err)
	requestID := newRequestID()
	if actor, ok := actorFrom(r.Context()); ok {
		requestID = actor.RequestID
	}
	writeJSON(w, status, map[string]any{"code": code, "message": publicMessage(err), "request_id": requestID, "details": []string{}})
}

// writeDataplaneError uses exactly the control API data-plane listener's error shape, so a
// 404 from this module is byte-identical (apart from request_id) to the listener's own
// identity-mismatch 404.
func writeDataplaneError(w http.ResponseWriter, err error) {
	status, code := StatusOf(err)
	writeJSON(w, status, map[string]string{"code": code, "message": publicMessage(err), "request_id": newRequestID()})
}

// NewRegistryHandler mounts the admin data-plane registry (human listener;
// api/openapi/fragments/p5-hybrid.yaml):
//
//	POST /v1/hybrid/dataplanes               register a data plane (201; Idempotency-Key)
//	GET  /v1/hybrid/dataplanes               keyset page (?limit=1..100&cursor=<last id>)
//	POST /v1/hybrid/dataplanes/{id}/retire   retire it (200; Idempotency-Key; idempotent)
//
// With agp.hybrid off every path, known or not, is an indistinguishable 404.
func NewRegistryHandler(svc *Service) http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("POST /v1/hybrid/dataplanes", func(w http.ResponseWriter, r *http.Request) {
		if _, _, err := svc.authorizeAdmin(r.Context()); err != nil {
			writeRegistryError(w, r, err)
			return
		}
		if len(r.URL.Query()) != 0 {
			writeRegistryError(w, r, ErrInvalid)
			return
		}
		f, err := decodeFields(r, registerFields)
		if err != nil {
			writeRegistryError(w, r, err)
			return
		}
		d, err := svc.Register(r.Context(), RegisterInput{DataplaneID: f["dataplane_id"], DisplayName: f["display_name"]})
		if err != nil {
			writeRegistryError(w, r, err)
			return
		}
		writeJSON(w, http.StatusCreated, d)
	})
	mux.HandleFunc("GET /v1/hybrid/dataplanes", func(w http.ResponseWriter, r *http.Request) {
		if _, _, err := svc.authorizeAdmin(r.Context()); err != nil {
			writeRegistryError(w, r, err)
			return
		}
		q := r.URL.Query()
		for key := range q {
			if key != "limit" && key != "cursor" {
				writeRegistryError(w, r, ErrInvalid)
				return
			}
		}
		limit, ok := parseLimit(q["limit"])
		if !ok || len(q["cursor"]) > 1 {
			writeRegistryError(w, r, ErrInvalid)
			return
		}
		page, err := svc.List(r.Context(), q.Get("cursor"), limit)
		if err != nil {
			writeRegistryError(w, r, err)
			return
		}
		writeJSON(w, http.StatusOK, page)
	})
	mux.HandleFunc("POST /v1/hybrid/dataplanes/{id}/retire", func(w http.ResponseWriter, r *http.Request) {
		if _, _, err := svc.authorizeAdmin(r.Context()); err != nil {
			writeRegistryError(w, r, err)
			return
		}
		if len(r.URL.Query()) != 0 || !emptyBody(r) {
			writeRegistryError(w, r, ErrInvalid)
			return
		}
		d, err := svc.Retire(r.Context(), r.PathValue("id"))
		if err != nil {
			writeRegistryError(w, r, err)
			return
		}
		writeJSON(w, http.StatusOK, d)
	})
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) { writeRegistryError(w, r, ErrNotFound) })
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !svc.enabled(r.Context()) {
			writeRegistryError(w, r, ErrNotFound)
			return
		}
		mux.ServeHTTP(w, r)
	})
}

// NewDataplaneHandler mounts the two data-plane routes (data-plane mTLS listener only):
//
//	POST /v1/hybrid/work-pull   200 {items, next_cursor}
//	POST /v1/hybrid/heartbeat   204
//
// The composition root binds the verified certificate identity with WithDataplane; without it,
// with agp.hybrid off, or for an identity mismatch, unknown or retired data plane, the answer
// is one indistinguishable 404.
func NewDataplaneHandler(svc *Service) http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("POST /v1/hybrid/work-pull", func(w http.ResponseWriter, r *http.Request) {
		if len(r.URL.Query()) != 0 {
			writeDataplaneError(w, ErrInvalid)
			return
		}
		f, err := decodeFields(r, pullFields)
		if err != nil {
			writeDataplaneError(w, err)
			return
		}
		res, err := svc.Pull(r.Context(), PullInput{TenantID: f["tenant_id"], DataplaneID: f["dataplane_id"], Cursor: f["cursor"]},
			r.Header.Get("Idempotency-Key"))
		if err != nil {
			writeDataplaneError(w, err)
			return
		}
		writeJSON(w, http.StatusOK, res)
	})
	mux.HandleFunc("POST /v1/hybrid/heartbeat", func(w http.ResponseWriter, r *http.Request) {
		if len(r.URL.Query()) != 0 {
			writeDataplaneError(w, ErrInvalid)
			return
		}
		f, err := decodeFields(r, heartbeatFields)
		if err != nil {
			writeDataplaneError(w, err)
			return
		}
		sentAt, err := time.Parse(time.RFC3339Nano, f["sent_at"])
		if err != nil {
			writeDataplaneError(w, ErrInvalid)
			return
		}
		in := HeartbeatInput{DataplaneID: f["dataplane_id"], SentAt: sentAt, BundleDigest: f["bundle_digest"], KillSnapshotDigest: f["kill_snapshot_digest"]}
		if err = svc.Heartbeat(r.Context(), in, r.Header.Get("Idempotency-Key")); err != nil {
			writeDataplaneError(w, err)
			return
		}
		w.Header().Set("Cache-Control", "no-store")
		w.WriteHeader(http.StatusNoContent)
	})
	mux.HandleFunc("/", func(w http.ResponseWriter, _ *http.Request) { writeDataplaneError(w, ErrNotFound) })
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if _, err := svc.identity(r.Context()); err != nil {
			writeDataplaneError(w, ErrNotFound)
			return
		}
		mux.ServeHTTP(w, r)
	})
}
