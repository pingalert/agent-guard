package riskcontext

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strconv"

	"github.com/pingalert/agent-guard/internal/shared/types"
)

const maxBody = 16 << 10

// NewHandler mounts the risk-context API (pack agp.identity, capability agent.manage, human
// principals only). With the pack off every path, known or not, is an indistinguishable 404.
//
//	POST /v1/risk/context/proposals                       propose (Idempotency-Key required)
//	GET  /v1/risk/context/proposals                       list, newest first (state, limit, cursor)
//	POST /v1/risk/context/proposals/{id}/approve          approve (a second human)
//	POST /v1/risk/context/proposals/{id}/reject           reject
//	GET  /v1/risk/context/agents/{agent_id}               current trust
//	GET  /v1/risk/context/tools/{name}/versions/{version} current blast radius
func NewHandler(svc *Service) http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("POST /v1/risk/context/proposals", func(w http.ResponseWriter, r *http.Request) {
		// Identity, pack and RBAC refuse before the body is parsed.
		if _, _, err := svc.authorize(r.Context(), capability, false); err != nil {
			writeError(w, r, err)
			return
		}
		in, err := decodeProposal(r)
		if err != nil {
			writeError(w, r, err)
			return
		}
		view, err := svc.Propose(r.Context(), in)
		respond(w, r, http.StatusCreated, view, err)
	})
	mux.HandleFunc("GET /v1/risk/context/proposals", func(w http.ResponseWriter, r *http.Request) {
		// Identity, pack and RBAC refuse before the parameters are read.
		if _, _, err := svc.authorize(r.Context(), capability, false); err != nil {
			writeError(w, r, err)
			return
		}
		filter, err := parseProposalQuery(r.URL.RawQuery)
		if err != nil {
			writeError(w, r, err)
			return
		}
		page, err := svc.ListProposals(r.Context(), filter)
		respond(w, r, http.StatusOK, page, err)
	})
	mux.HandleFunc("POST /v1/risk/context/proposals/{id}/approve", func(w http.ResponseWriter, r *http.Request) {
		if err := emptyBody(r); err != nil {
			writeError(w, r, err)
			return
		}
		view, err := svc.Approve(r.Context(), r.PathValue("id"))
		respond(w, r, http.StatusOK, view, err)
	})
	mux.HandleFunc("POST /v1/risk/context/proposals/{id}/reject", func(w http.ResponseWriter, r *http.Request) {
		if err := emptyBody(r); err != nil {
			writeError(w, r, err)
			return
		}
		view, err := svc.Reject(r.Context(), r.PathValue("id"))
		respond(w, r, http.StatusOK, view, err)
	})
	mux.HandleFunc("GET /v1/risk/context/agents/{agent_id}", func(w http.ResponseWriter, r *http.Request) {
		view, err := svc.AgentTrust(r.Context(), r.PathValue("agent_id"))
		respond(w, r, http.StatusOK, view, err)
	})
	mux.HandleFunc("GET /v1/risk/context/tools/{name}/versions/{version}", func(w http.ResponseWriter, r *http.Request) {
		version, err := strconv.Atoi(r.PathValue("version"))
		if err != nil || strconv.Itoa(version) != r.PathValue("version") {
			version = 0 // malformed: the service answers the same 404 as a missing value
		}
		view, err := svc.ToolBlast(r.Context(), r.PathValue("name"), version)
		respond(w, r, http.StatusOK, view, err)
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

// decodeProposal strictly decodes {kind, subject, value, base_revision}. Go's decoder alone
// would keep the last of duplicate keys and match keys case-insensitively, so both are
// refused here (400) at every object level, as are unknown, missing and null fields,
// non-integer numbers and trailing data.
func decodeProposal(r *http.Request) (ProposalInput, error) {
	raw, err := io.ReadAll(http.MaxBytesReader(nil, r.Body, maxBody))
	if err != nil {
		return ProposalInput{}, ErrInvalid
	}
	top, err := strictObject(raw, []string{"kind", "subject", "value", "base_revision"})
	if err != nil {
		return ProposalInput{}, err
	}
	var in ProposalInput
	if json.Unmarshal(top["kind"], &in.Kind) != nil {
		return ProposalInput{}, ErrInvalid
	}
	if in.Value, err = strictInt(top["value"]); err != nil {
		return ProposalInput{}, err
	}
	if in.BaseRevision, err = strictInt(top["base_revision"]); err != nil {
		return ProposalInput{}, err
	}
	switch in.Kind {
	case KindTrust:
		if json.Unmarshal(top["subject"], &in.Subject.AgentID) != nil {
			return ProposalInput{}, ErrInvalid
		}
	case KindBlast:
		sub, err := strictObject(top["subject"], []string{"tool_name", "tool_version"})
		if err != nil {
			return ProposalInput{}, err
		}
		if json.Unmarshal(sub["tool_name"], &in.Subject.Tool.ToolName) != nil {
			return ProposalInput{}, ErrInvalid
		}
		if in.Subject.Tool.ToolVersion, err = strictInt(sub["tool_version"]); err != nil {
			return ProposalInput{}, err
		}
	default:
		return ProposalInput{}, ErrInvalid
	}
	return in, nil
}

// strictObject returns the raw values of exactly the required exact-case keys of one JSON
// object, with no duplicates, unknown keys, nulls or trailing data.
func strictObject(raw []byte, required []string) (map[string]json.RawMessage, error) {
	dec := json.NewDecoder(bytes.NewReader(raw))
	if tok, err := dec.Token(); err != nil || tok != json.Delim('{') {
		return nil, ErrInvalid
	}
	known := map[string]bool{}
	for _, f := range required {
		known[f] = true
	}
	out := map[string]json.RawMessage{}
	for dec.More() {
		tok, err := dec.Token()
		if err != nil {
			return nil, ErrInvalid
		}
		key, ok := tok.(string)
		if !ok || !known[key] {
			return nil, ErrInvalid
		}
		if _, dup := out[key]; dup {
			return nil, ErrInvalid
		}
		var value json.RawMessage
		if err = dec.Decode(&value); err != nil || bytes.Equal(bytes.TrimSpace(value), []byte("null")) {
			return nil, ErrInvalid
		}
		out[key] = value
	}
	if tok, err := dec.Token(); err != nil || tok != json.Delim('}') {
		return nil, ErrInvalid
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return nil, ErrInvalid
	}
	if len(out) != len(required) {
		return nil, ErrInvalid
	}
	return out, nil
}

// strictInt accepts a JSON integer literal only (no fraction, exponent or string).
func strictInt(raw json.RawMessage) (int, error) {
	text := string(bytes.TrimSpace(raw))
	v, err := strconv.Atoi(text)
	if err != nil || strconv.Itoa(v) != text || v < -1<<31 || v > 1<<31-1 {
		return 0, ErrInvalid
	}
	return v, nil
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

// writeError emits ErrorV1{code,message,request_id,details}; a ReasonError's fixed reason
// is the only detail.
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
	}
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, status, map[string]any{"code": code, "message": publicMessage(err), "request_id": requestID, "details": details})
}
