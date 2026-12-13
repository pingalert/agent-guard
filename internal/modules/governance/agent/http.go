package agent

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strconv"
	"strings"

	"github.com/pingalert/agent-guard/internal/shared/types"
)

const maxBody = 1 << 20

// unmatchable is a canonical UUIDv7 no row uses: a malformed path ID becomes a plain 404.
const unmatchable = "00000000-0000-7000-8000-000000000000"

// NewHandler mounts the agp.core agent registry API. With the pack off every path,
// known or not, is an indistinguishable 404. It is not mounted in cmd/control-api
// by this change.
func NewHandler(svc *Service) http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /v1/agents", func(w http.ResponseWriter, r *http.Request) {
		filter, err := listFilter(r)
		if err != nil {
			writeError(w, r, err)
			return
		}
		items, err := svc.List(r.Context(), filter)
		respond(w, r, http.StatusOK, map[string]any{"items": items}, err)
	})
	mux.HandleFunc("POST /v1/agents", func(w http.ResponseWriter, r *http.Request) {
		var in AgentInput
		if err := decode(r, &in); err != nil {
			writeError(w, r, err)
			return
		}
		agent, err := svc.Create(r.Context(), in)
		respond(w, r, http.StatusCreated, agent, err)
	})
	mux.HandleFunc("GET /v1/agents/{id}", func(w http.ResponseWriter, r *http.Request) {
		agent, err := svc.Get(r.Context(), pathID[types.AgentID](r, "id"))
		respond(w, r, http.StatusOK, agent, err)
	})
	mux.HandleFunc("PATCH /v1/agents/{id}", func(w http.ResponseWriter, r *http.Request) {
		expected, err := ifMatch(r)
		if err != nil {
			writeError(w, r, err)
			return
		}
		var in AgentUpdate
		if err = decode(r, &in); err != nil {
			writeError(w, r, err)
			return
		}
		agent, err := svc.Update(r.Context(), pathID[types.AgentID](r, "id"), expected, in)
		respond(w, r, http.StatusOK, agent, err)
	})
	mux.HandleFunc("DELETE /v1/agents/{id}", func(w http.ResponseWriter, r *http.Request) {
		expected, err := ifMatch(r)
		if err == nil {
			err = svc.Delete(r.Context(), pathID[types.AgentID](r, "id"), expected)
		}
		if err != nil {
			writeError(w, r, err)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	})
	mux.HandleFunc("POST /v1/agents/{id}/versions", func(w http.ResponseWriter, r *http.Request) {
		var in VersionInput
		if err := decode(r, &in); err != nil {
			writeError(w, r, err)
			return
		}
		version, err := svc.CreateVersion(r.Context(), pathID[types.AgentID](r, "id"), in)
		respond(w, r, http.StatusCreated, version, err)
	})
	mux.HandleFunc("GET /v1/agents/{id}/versions", func(w http.ResponseWriter, r *http.Request) {
		items, err := svc.ListVersions(r.Context(), pathID[types.AgentID](r, "id"))
		respond(w, r, http.StatusOK, map[string]any{"items": items}, err)
	})
	mux.HandleFunc("GET /v1/agents/{id}/versions/{version}", func(w http.ResponseWriter, r *http.Request) {
		version, err := svc.GetVersion(r.Context(), pathID[types.AgentID](r, "id"), pathID[types.AgentVersionID](r, "version"))
		respond(w, r, http.StatusOK, version, err)
	})
	mux.HandleFunc("POST /v1/agents/{id}/runs", func(w http.ResponseWriter, r *http.Request) {
		var in RunInput
		if err := decode(r, &in); err != nil {
			writeError(w, r, err)
			return
		}
		run, err := svc.StartRun(r.Context(), pathID[types.AgentID](r, "id"), in)
		respond(w, r, http.StatusCreated, run, err)
	})
	mux.HandleFunc("GET /v1/agents/{id}/runs/{run}", func(w http.ResponseWriter, r *http.Request) {
		run, err := svc.GetRun(r.Context(), pathID[types.AgentID](r, "id"), pathID[types.AgentRunID](r, "run"))
		respond(w, r, http.StatusOK, run, err)
	})
	// the end of an attached run, the run list across agents and the run timeline.
	mux.HandleFunc("POST /v1/agents/{id}/runs/{run}/end", func(w http.ResponseWriter, r *http.Request) {
		var in RunEndInput
		if err := decode(r, &in); err != nil {
			writeError(w, r, err)
			return
		}
		run, err := svc.EndRun(r.Context(), pathID[types.AgentID](r, "id"), pathID[types.AgentRunID](r, "run"), in)
		respond(w, r, http.StatusOK, run, err)
	})
	// the resume of a run whose run taint was lost.
	mux.HandleFunc("POST /v1/agents/{id}/runs/{run}/taint-resume", func(w http.ResponseWriter, r *http.Request) {
		var in TaintResumeInput
		if err := decode(r, &in); err != nil {
			writeError(w, r, err)
			return
		}
		run, err := svc.ResumeTaintLostRun(r.Context(), pathID[types.AgentID](r, "id"), pathID[types.AgentRunID](r, "run"), in)
		respond(w, r, http.StatusOK, run, err)
	})
	mux.HandleFunc("GET /v1/agent-runs", func(w http.ResponseWriter, r *http.Request) {
		filter, err := runListFilter(r)
		if err != nil {
			writeError(w, r, err)
			return
		}
		page, err := svc.ListRuns(r.Context(), filter)
		respond(w, r, http.StatusOK, page, err)
	})
	mux.HandleFunc("GET /v1/agent-runs/{run}/timeline", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.RawQuery != "" {
			writeError(w, r, ErrInvalid)
			return
		}
		timeline, err := svc.RunTimeline(r.Context(), pathID[types.AgentRunID](r, "run"))
		respond(w, r, http.StatusOK, timeline, err)
	})
	// a root run and its descendants.
	mux.HandleFunc("GET /v1/agent-runs/{root}/tree", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.RawQuery != "" { // no query parameter is accepted
			writeError(w, r, ErrInvalid)
			return
		}
		tree, err := svc.RunTree(r.Context(), pathID[types.AgentRunID](r, "root"))
		respond(w, r, http.StatusOK, tree, err)
	})
	// the tenant's sponsor grace period; PUT is admin only.
	mux.HandleFunc("GET /v1/agent-sponsor-policy", func(w http.ResponseWriter, r *http.Request) {
		policy, err := svc.SponsorPolicy(r.Context())
		respond(w, r, http.StatusOK, policy, err)
	})
	mux.HandleFunc("PUT /v1/agent-sponsor-policy", func(w http.ResponseWriter, r *http.Request) {
		var in SponsorPolicyInput
		if err := decode(r, &in); err != nil {
			writeError(w, r, err)
			return
		}
		policy, err := svc.SetSponsorPolicy(r.Context(), in)
		respond(w, r, http.StatusOK, policy, err)
	})
	// Everything else, including edits of immutable versions, is an indistinguishable 404.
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

// listFilter accepts only a single, known origin query parameter.
func listFilter(r *http.Request) (ListFilter, error) {
	query := r.URL.Query()
	for key := range query {
		if key != "origin" {
			return ListFilter{}, ErrInvalid
		}
	}
	values, ok := query["origin"]
	if !ok {
		return ListFilter{}, nil
	}
	if len(values) != 1 || !oneOf(values[0], attachmentModes) {
		return ListFilter{}, ErrInvalid
	}
	return ListFilter{Origin: values[0]}, nil
}

func pathID[T types.ID](r *http.Request, name string) T {
	id, err := types.Parse[T](r.PathValue(name))
	if err != nil {
		return T(unmatchable)
	}
	return id
}

func ifMatch(r *http.Request) (int, error) {
	raw := strings.Trim(strings.TrimSpace(r.Header.Get("If-Match")), `"`)
	if raw == "" {
		return 0, errIfMatchRequired
	}
	version, err := strconv.Atoi(raw)
	if err != nil || version < 1 {
		return 0, ErrInvalid
	}
	return version, nil
}

func decode(r *http.Request, into any) error {
	dec := json.NewDecoder(http.MaxBytesReader(nil, r.Body, maxBody))
	dec.DisallowUnknownFields()
	if err := dec.Decode(into); err != nil {
		return ErrInvalid
	}
	if err := dec.Decode(new(any)); !errors.Is(err, io.EOF) {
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
	case errors.Is(err, ErrDiscoveredCannotQualify):
		return "discovered agents cannot qualify"
	case errors.Is(err, ErrNotQualifyEligible):
		return "agent is not qualify-eligible"
	case errors.Is(err, errIfMatchRequired):
		return "if-match required"
	case errors.Is(err, ErrRunNotAttached):
		return "run is not attached"
	case errors.Is(err, ErrRunTaintNotLost):
		return "run taint is not lost"
	case errors.Is(err, ErrTaintNotRestorable):
		return "run taint cannot be restored"
	case errors.Is(err, ErrAgentSuspended):
		return "agent is suspended pending a sponsor"
	case errors.Is(err, ErrSponsorDeparted):
		return "sponsor is a deprovisioned user"
	case errors.Is(err, ErrParentNotRunning):
		return "parent run is not running"
	case errors.Is(err, ErrParentAgentInactive):
		return "parent agent is not active"
	case errors.Is(err, ErrParentEnvironment):
		return "parent run is in another environment"
	case errors.Is(err, ErrPeerCallRequired):
		return "peer call required"
	case errors.Is(err, ErrPeerCallRefused):
		return "peer call does not authorize this run"
	case errors.Is(err, ErrNotRootRun):
		return "run is not a root run"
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

// writeError emits ErrorV1{code,message,request_id}.
func writeError(w http.ResponseWriter, r *http.Request, err error) {
	status, code := StatusOf(err)
	requestID := ""
	if actor, ok := actorFrom(r.Context()); ok {
		requestID = actor.RequestID
	} else if id, idErr := types.NewUUIDv7(); idErr == nil {
		requestID = id
	}
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, status, map[string]string{"code": code, "message": publicMessage(err), "request_id": requestID})
}
