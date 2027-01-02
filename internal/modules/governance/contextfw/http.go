package contextfw

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"

	"github.com/pingalert/agent-guard/internal/shared/types"
)

const maxBody = 1 << 20

// NewHandler mounts the agp.context API. With the pack off every path, known or not, is
// an indistinguishable 404 (before authentication). It is not mounted in cmd/control-api
// by this change (the control-API composition root is outside its boundary).
//
//	GET  /v1/context/sources                   list source ACLs (limit, cursor), source_id order
//	GET  /v1/context/sources/{source_id}/acl   read a source ACL
//	PUT  /v1/context/sources/{source_id}/acl   create or replace (version + 1); injection terms optional (70, deny);
//	                                           optional If-Match: "<version>" (412 acl_version_conflict when stale),
//	                                           or If-None-Match: * to create only (412 acl_exists when one is stored)
//	POST /v1/context/retrievals                authorize a RetrievalRequest (201 allow, 403 deny)
func NewHandler(svc *Service) http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /v1/context/sources", func(w http.ResponseWriter, r *http.Request) {
		// Access before parameters: a caller without agent.manage learns nothing from a 400.
		if _, _, err := svc.authorize(r.Context(), false); err != nil {
			writeError(w, r, err)
			return
		}
		q, err := listQuery(r, false)
		if err != nil {
			writeError(w, r, err)
			return
		}
		page, err := svc.ListACLs(r.Context(), q)
		respond(w, r, http.StatusOK, page, err)
	})
	mux.HandleFunc("GET /v1/context/sources/{source_id}/acl", func(w http.ResponseWriter, r *http.Request) {
		if len(r.URL.Query()) != 0 {
			writeError(w, r, ErrInvalid)
			return
		}
		acl, err := svc.GetACL(r.Context(), pathID(r))
		respond(w, r, http.StatusOK, acl, err)
	})
	mux.HandleFunc("PUT /v1/context/sources/{source_id}/acl", func(w http.ResponseWriter, r *http.Request) {
		var in ACLInput
		if err := decode(r, &in); err != nil {
			writeError(w, r, err)
			return
		}
		// The body decode stays first (today's behaviour); access comes before the source, and the source before
		// the shape of either precondition.
		if _, _, err := svc.authorize(r.Context(), true); err != nil {
			writeError(w, r, err)
			return
		}
		sourceID := pathID(r)
		if sourceID == "" {
			writeError(w, r, ErrNotFound)
			return
		}
		onlyNew, err := createOnly(r)
		if err != nil {
			writeError(w, r, err)
			return
		}
		if onlyNew {
			acl, err := svc.PutACLCreateOnly(r.Context(), sourceID, in)
			respond(w, r, http.StatusOK, acl, err)
			return
		}
		version, err := ifMatch(r)
		if err != nil {
			writeError(w, r, err)
			return
		}
		acl, err := svc.PutACLIfMatch(r.Context(), sourceID, in, version)
		respond(w, r, http.StatusOK, acl, err)
	})
	mux.HandleFunc("POST /v1/context/retrievals", func(w http.ResponseWriter, r *http.Request) {
		var in RetrievalInput
		if err := decode(r, &in); err != nil {
			writeError(w, r, err)
			return
		}
		retrieval, err := svc.Authorize(r.Context(), in)
		respond(w, r, http.StatusCreated, retrieval, err)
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

var (
	limitShape   = regexp.MustCompile(`^[1-9][0-9]{0,2}$`)
	versionShape = regexp.MustCompile(`^[1-9][0-9]{0,8}$`)
)

// listQuery reads the list parameters: limit (digits, default DefaultPageLimit), cursor
// and, when withKind, kind. An unknown, repeated or empty parameter, a limit that is not
// digits, or a query string that does not parse is ErrInvalid; the service checks the
// limit range, the cursor shape and the kind.
func listQuery(r *http.Request, withKind bool) (ListQuery, error) {
	values, err := url.ParseQuery(r.URL.RawQuery)
	if err != nil {
		return ListQuery{}, ErrInvalid
	}
	q := ListQuery{Limit: DefaultPageLimit}
	for name, got := range values {
		if len(got) != 1 || got[0] == "" {
			return ListQuery{}, ErrInvalid
		}
		switch v := got[0]; {
		case name == "limit":
			n, err := strconv.Atoi(v)
			if !limitShape.MatchString(v) || err != nil {
				return ListQuery{}, ErrInvalid
			}
			q.Limit = n
		case name == "cursor":
			q.Cursor = v
		case name == "kind" && withKind:
			q.Kind = v
		default:
			return ListQuery{}, ErrInvalid
		}
	}
	return q, nil
}

// ifMatch reads the optional If-Match of an ACL replacement: absent is 0 (no
// precondition); one value, "<version>" or <version> with version >= 1, is the version
// the caller last read; anything else (a list, *, a weak tag, empty) is ErrInvalid.
func ifMatch(r *http.Request) (int, error) {
	got := r.Header.Values("If-Match")
	if len(got) == 0 {
		return 0, nil
	}
	raw := strings.TrimSpace(got[0])
	if len(raw) >= 2 && strings.HasPrefix(raw, `"`) && strings.HasSuffix(raw, `"`) {
		raw = raw[1 : len(raw)-1]
	}
	version, err := strconv.Atoi(raw)
	if len(got) != 1 || !versionShape.MatchString(raw) || err != nil {
		return 0, ErrInvalid
	}
	return version, nil
}

// createOnly reads the optional If-None-Match of an ACL write: absent is false; exactly one
// value * with no If-Match beside it is true; anything else (a version, a list, "*" in
// quotes, empty) is ErrInvalid.
func createOnly(r *http.Request) (bool, error) {
	got := r.Header.Values("If-None-Match")
	if len(got) == 0 {
		return false, nil
	}
	if len(got) != 1 || strings.TrimSpace(got[0]) != "*" || len(r.Header.Values("If-Match")) != 0 {
		return false, ErrInvalid
	}
	return true, nil
}

// pathID is the source_id path value, or "" when it is no id: the service answers that 404
// before it opens a transaction, so nothing is ever stored under a stand-in id.
func pathID(r *http.Request) string {
	id, err := types.Parse[types.PrincipalID](r.PathValue("source_id"))
	if err != nil {
		return ""
	}
	return string(id)
}

// decode is strict: one JSON object, no unknown fields, no trailing data. Presence of
// required fields is checked by the service (pointer fields), so null or absent is 400.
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
		return "precondition failed"
	default:
		return "unavailable"
	}
}

// writeError emits ErrorV1{code,message,request_id,details}. An ACL deny carries its
// fixed reason as the only detail; a stale If-Match carries ReasonACLVersionConflict and a
// refused create ReasonACLExists; nothing else is ever detailed.
func writeError(w http.ResponseWriter, r *http.Request, err error) {
	status, code := StatusOf(err)
	requestID := ""
	if actor, ok := actorFrom(r.Context()); ok {
		requestID = actor.RequestID
	} else if id, idErr := types.NewUUIDv7(); idErr == nil {
		requestID = id
	}
	details := []string{}
	var denied *DeniedError
	if errors.As(err, &denied) {
		details = []string{denied.Reason}
	} else if errors.Is(err, ErrACLExists) {
		details = []string{ReasonACLExists}
	} else if errors.Is(err, ErrPrecondition) {
		details = []string{ReasonACLVersionConflict}
	}
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, status, map[string]any{"code": code, "message": publicMessage(err), "request_id": requestID, "details": details})
}
