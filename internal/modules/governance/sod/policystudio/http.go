package policystudio

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strconv"

	"github.com/pingalert/agent-guard/internal/shared/types"
)

// Routes is the Policy Studio API (mounted in cmd/control-api behind the full human chain).
var Routes = []string{
	"GET /v1/policy/templates", "GET /v1/policy/templates/{id}",
	"POST /v1/policy/drafts", "GET /v1/policy/drafts", "GET /v1/policy/drafts/{id}", "PUT /v1/policy/drafts/{id}", "DELETE /v1/policy/drafts/{id}",
	"GET /v1/policy/drafts/{id}/diff", "POST /v1/policy/drafts/{id}/test", "POST /v1/policy/drafts/{id}/propose", "POST /v1/policy/drafts/{id}/reopen",
	"GET /v1/policy/versions", "GET /v1/policy/versions/current", "GET /v1/policy/versions/{n}", "GET /v1/policy/versions/{a}/diff/{b}",
	"POST /v1/policy/versions/{n}/rollback",
	"POST /v1/policy/drafts/from-document",
	"POST /v1/policy/drafts/{id}/testruns",
}

// NewHandler mounts the Policy Studio API (pack agp.policy). With the pack off every path,
// known or not, is an indistinguishable 404. Reads need agent.manage, audit.read or
// change_request.decide; writes need agent.manage, a human principal and an Idempotency-Key;
// proposing and rolling back also need a maker role of the maker-checker matrix (admin or
// operator).
//
//	GET    /v1/policy/templates                 the shipped templates: source, tests, schema, digest
//	GET    /v1/policy/templates/{id}            one template
//	POST   /v1/policy/drafts                    start a draft (from a template, the current or an earlier version)
//	GET    /v1/policy/drafts[?state=]           the tenant's drafts
//	GET    /v1/policy/drafts/{id}               one draft with its last test run
//	PUT    /v1/policy/drafts/{id}               replace the overlay and the test cases
//	DELETE /v1/policy/drafts/{id}               delete an unproposed draft
//	GET    /v1/policy/drafts/{id}/diff          the draft against the current version
//	POST   /v1/policy/drafts/{id}/test          run the template's tests and the cases on the server
//	POST   /v1/policy/drafts/{id}/propose       file the change request that publishes the draft
//	POST   /v1/policy/drafts/{id}/reopen        edit again after the change request was closed
//	GET    /v1/policy/versions                  published versions, newest first
//	GET    /v1/policy/versions/current          the policy in force (or the platform default)
//	GET    /v1/policy/versions/{n}              one version with its overlay and signature
//	GET    /v1/policy/versions/{a}/diff/{b}     structured diff of two versions' overlays
//	POST   /v1/policy/versions/{n}/rollback     file the change request that republishes version n
//	POST   /v1/policy/drafts/from-document      draft an overlay and test cases from prose into a new draft (document.go)
//	POST   /v1/policy/drafts/{id}/testruns      the test run with a recorded run's decisions replayed ({"source":"run","run_id"}; runreplay.go)
func NewHandler(svc *Service) http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /v1/policy/templates", func(w http.ResponseWriter, r *http.Request) {
		items, err := svc.Templates(r.Context())
		respond(w, r, http.StatusOK, map[string]any{"items": items}, err)
	})
	mux.HandleFunc("GET /v1/policy/templates/{id}", func(w http.ResponseWriter, r *http.Request) {
		view, err := svc.Template(r.Context(), r.PathValue("id"))
		respond(w, r, http.StatusOK, view, err)
	})
	mux.HandleFunc("POST /v1/policy/drafts", func(w http.ResponseWriter, r *http.Request) {
		// Identity, pack and RBAC refuse before the body is parsed.
		if _, _, err := svc.authorize(r.Context(), true); err != nil {
			writeError(w, r, err)
			return
		}
		var in CreateInput
		if err := decode(r, &in); err != nil {
			writeError(w, r, err)
			return
		}
		view, err := svc.CreateDraft(r.Context(), in)
		respond(w, r, http.StatusCreated, view, err)
	})
	mux.HandleFunc("POST /v1/policy/drafts/from-document", func(w http.ResponseWriter, r *http.Request) {
		// Identity, pack and RBAC refuse before the body is parsed, as for any new draft.
		if _, _, err := svc.authorize(r.Context(), true); err != nil {
			writeError(w, r, err)
			return
		}
		var in DocumentInput
		if err := decode(r, &in); err != nil {
			writeError(w, r, err)
			return
		}
		view, err := svc.DraftFromDocument(r.Context(), in)
		respond(w, r, http.StatusCreated, view, err)
	})
	mux.HandleFunc("GET /v1/policy/drafts", func(w http.ResponseWriter, r *http.Request) {
		query := r.URL.Query()
		for key, values := range query {
			if key != "state" || len(values) != 1 || values[0] == "" {
				writeError(w, r, ErrInvalid)
				return
			}
		}
		items, err := svc.Drafts(r.Context(), query.Get("state"))
		respond(w, r, http.StatusOK, map[string]any{"items": items}, err)
	})
	mux.HandleFunc("GET /v1/policy/drafts/{id}", func(w http.ResponseWriter, r *http.Request) {
		view, err := svc.Draft(r.Context(), pathID(r))
		respond(w, r, http.StatusOK, view, err)
	})
	mux.HandleFunc("PUT /v1/policy/drafts/{id}", func(w http.ResponseWriter, r *http.Request) {
		if _, _, err := svc.authorize(r.Context(), true); err != nil {
			writeError(w, r, err)
			return
		}
		var in UpdateInput
		if err := decode(r, &in); err != nil {
			writeError(w, r, err)
			return
		}
		view, err := svc.UpdateDraft(r.Context(), pathID(r), in)
		respond(w, r, http.StatusOK, view, err)
	})
	mux.HandleFunc("DELETE /v1/policy/drafts/{id}", func(w http.ResponseWriter, r *http.Request) {
		if err := emptyBody(r); err != nil {
			writeError(w, r, err)
			return
		}
		if err := svc.DeleteDraft(r.Context(), pathID(r)); err != nil {
			writeError(w, r, err)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	})
	mux.HandleFunc("GET /v1/policy/drafts/{id}/diff", func(w http.ResponseWriter, r *http.Request) {
		view, err := svc.DiffDraft(r.Context(), pathID(r))
		respond(w, r, http.StatusOK, view, err)
	})
	// The three draft actions take no body and answer the draft as it is afterwards.
	action := func(run func(*http.Request, string) (Draft, error)) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) {
			if err := emptyBody(r); err != nil {
				writeError(w, r, err)
				return
			}
			view, err := run(r, pathID(r))
			respond(w, r, http.StatusOK, view, err)
		}
	}
	mux.HandleFunc("POST /v1/policy/drafts/{id}/test", action(func(r *http.Request, id string) (Draft, error) { return svc.TestDraft(r.Context(), id) }))
	mux.HandleFunc("POST /v1/policy/drafts/{id}/testruns", func(w http.ResponseWriter, r *http.Request) {
		if _, _, err := svc.authorize(r.Context(), true); err != nil {
			writeError(w, r, err)
			return
		}
		var in TestRunInput
		if err := decode(r, &in); err != nil {
			writeError(w, r, err)
			return
		}
		view, err := svc.TestRunDraft(r.Context(), pathID(r), in)
		respond(w, r, http.StatusOK, view, err)
	})
	mux.HandleFunc("POST /v1/policy/drafts/{id}/propose", action(func(r *http.Request, id string) (Draft, error) { return svc.ProposeDraft(r.Context(), id) }))
	mux.HandleFunc("POST /v1/policy/drafts/{id}/reopen", action(func(r *http.Request, id string) (Draft, error) { return svc.ReopenDraft(r.Context(), id) }))
	mux.HandleFunc("GET /v1/policy/versions", func(w http.ResponseWriter, r *http.Request) {
		items, err := svc.Versions(r.Context())
		respond(w, r, http.StatusOK, map[string]any{"items": items}, err)
	})
	mux.HandleFunc("GET /v1/policy/versions/current", func(w http.ResponseWriter, r *http.Request) {
		view, err := svc.CurrentVersion(r.Context())
		respond(w, r, http.StatusOK, view, err)
	})
	mux.HandleFunc("GET /v1/policy/versions/{n}", func(w http.ResponseWriter, r *http.Request) {
		view, err := svc.Version(r.Context(), pathNumber(r, "n"))
		respond(w, r, http.StatusOK, view, err)
	})
	mux.HandleFunc("GET /v1/policy/versions/{a}/diff/{b}", func(w http.ResponseWriter, r *http.Request) {
		view, err := svc.DiffVersions(r.Context(), pathNumber(r, "a"), pathNumber(r, "b"))
		respond(w, r, http.StatusOK, view, err)
	})
	mux.HandleFunc("POST /v1/policy/versions/{n}/rollback", func(w http.ResponseWriter, r *http.Request) {
		if err := emptyBody(r); err != nil {
			writeError(w, r, err)
			return
		}
		view, err := svc.Rollback(r.Context(), pathNumber(r, "n"))
		respond(w, r, http.StatusCreated, view, err)
	})
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		writeError(w, r, ErrNotFound)
	})
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		if !svc.enabled(r.Context()) {
			writeError(w, r, ErrNotFound)
			return
		}
		mux.ServeHTTP(w, r)
	})
}

// unmatchable is a canonical UUIDv7 no row uses: a malformed path ID becomes a plain 404.
const unmatchable = "00000000-0000-7000-8000-000000000000"

func pathID(r *http.Request) string {
	id, err := types.Parse[types.PrincipalID](r.PathValue("id"))
	if err != nil {
		return unmatchable
	}
	return string(id)
}

// pathNumber reads a decimal version number; anything else is -1, which no route accepts
// (the same 404 as a missing version).
func pathNumber(r *http.Request, name string) int {
	raw := r.PathValue(name)
	n, err := strconv.Atoi(raw)
	if err != nil || n < 0 || strconv.Itoa(n) != raw {
		return -1
	}
	return n
}

// decode is strict: one JSON object, no unknown fields, no trailing data, numbers kept exact.
func decode(r *http.Request, into any) error {
	dec := json.NewDecoder(http.MaxBytesReader(nil, r.Body, MaxBodyBytes))
	dec.DisallowUnknownFields()
	dec.UseNumber()
	if err := dec.Decode(into); err != nil {
		return ErrInvalid
	}
	if err := dec.Decode(new(any)); !errors.Is(err, io.EOF) {
		return ErrInvalid
	}
	return nil
}

// emptyBody accepts no body or exactly {}.
func emptyBody(r *http.Request) error {
	raw, err := io.ReadAll(http.MaxBytesReader(nil, r.Body, 64))
	if err != nil {
		return ErrInvalid
	}
	if trimmed := bytes.TrimSpace(raw); len(trimmed) != 0 && string(trimmed) != "{}" {
		return ErrInvalid
	}
	return nil
}

func respond(w http.ResponseWriter, r *http.Request, status int, body any, err error) {
	if err != nil {
		writeError(w, r, err)
		return
	}
	writeJSON(w, status, body)
}

func writeJSON(w http.ResponseWriter, status int, body any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(body)
}

// publicMessage never echoes request data, tenant identity or storage detail.
func publicMessage(err error) string {
	switch {
	case errors.Is(err, ErrInvalid):
		return "invalid request"
	case errors.Is(err, ErrUnauthenticated):
		return "unauthenticated"
	case errors.Is(err, ErrForbidden):
		return "permission denied"
	case errors.Is(err, ErrNotFound):
		return "not found"
	case errors.Is(err, ErrConflict):
		return "conflict"
	case errors.Is(err, ErrPrecondition):
		return "failed precondition"
	default:
		return "unavailable"
	}
}

// writeError emits ErrorV1{code,message,request_id,details}. A ReasonError's fixed reason is
// the first detail; for an invalid overlay or test case the JSON pointers of what is wrong
// follow it (property names and indices only, never a value).
func writeError(w http.ResponseWriter, r *http.Request, err error) {
	status, code := StatusOf(err)
	requestID := ""
	if actor, ok := actorFrom(r.Context()); ok {
		requestID = actor.RequestID
	} else if id, idErr := types.NewUUIDv7(); idErr == nil {
		requestID = id
	}
	details := []string{}
	var reason *ReasonError
	if errors.As(err, &reason) {
		details = append(details, reason.Reason)
		details = append(details, reason.Pointers...)
	}
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, status, map[string]any{"code": code, "message": publicMessage(err), "request_id": requestID, "details": details})
}
