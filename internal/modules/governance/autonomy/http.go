package autonomy

import (
	"context"
	"encoding/json"
	"net/http"

	"github.com/pingalert/agent-guard/internal/shared/rbac"
	"github.com/pingalert/agent-guard/internal/shared/tenancy"
	"github.com/pingalert/agent-guard/internal/shared/types"
)

// Actor is the authenticated caller, bound by the composition root's auth middleware.
type Actor struct {
	PrincipalID string
	Role        string
	RequestID   string
}

type actorKey struct{}

// WithActor binds the authenticated caller to the request context.
func WithActor(ctx context.Context, actor Actor) context.Context {
	return context.WithValue(ctx, actorKey{}, actor)
}

func actorFrom(ctx context.Context) (Actor, bool) {
	actor, ok := ctx.Value(actorKey{}).(Actor)
	if !ok || actor.Role == "" || !types.Valid(types.PrincipalID(actor.PrincipalID)) || !types.Valid(types.PrincipalID(actor.RequestID)) {
		return Actor{}, false
	}
	return actor, true
}

// readCapabilities may read the published pack: operators (agent.manage) and auditors.
var readCapabilities = []string{"agent.manage", "audit.read"}

// NewHandler serves the read-only pack definition:
//
//	GET /api/v1/policy/autonomy-pack   l4-autonomy-v1 table, threshold and controls
//
// enabled reports whether agp.autonomy.l4 is enabled for the request's tenant. With the pack
// off (or no gate or pack wired) every path, known or not, is the same 404. The route never
// evaluates or authorizes a call; it is not mounted in cmd/control-api by this change.
func NewHandler(pack *Pack, enabled func(context.Context) bool) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		if pack == nil || enabled == nil || !enabled(r.Context()) {
			writeError(w, r, http.StatusNotFound)
			return
		}
		if r.URL.Path != Route || r.Method != http.MethodGet {
			writeError(w, r, http.StatusNotFound)
			return
		}
		if _, ok := tenancy.FromContext(r.Context()); !ok {
			writeError(w, r, http.StatusUnauthorized)
			return
		}
		actor, ok := actorFrom(r.Context())
		if !ok {
			writeError(w, r, http.StatusUnauthorized)
			return
		}
		if !rbac.Allowed(actor.Role, readCapabilities[0]) && !rbac.Allowed(actor.Role, readCapabilities[1]) {
			writeError(w, r, http.StatusForbidden)
			return
		}
		if r.URL.RawQuery != "" || r.ContentLength > 0 {
			writeError(w, r, http.StatusBadRequest)
			return
		}
		writeJSON(w, http.StatusOK, pack.Definition())
	})
}

func writeJSON(w http.ResponseWriter, status int, body any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(body)
}

// writeError emits ErrorV1{code,message,request_id,details}; it never echoes request data.
func writeError(w http.ResponseWriter, r *http.Request, status int) {
	code, message := "ERROR_CODE_V1_UNAVAILABLE", "unavailable"
	switch status {
	case http.StatusBadRequest:
		code, message = "ERROR_CODE_V1_INVALID_ARGUMENT", "invalid request"
	case http.StatusUnauthorized:
		code, message = "ERROR_CODE_V1_UNAUTHENTICATED", "unauthenticated"
	case http.StatusForbidden:
		code, message = "ERROR_CODE_V1_PERMISSION_DENIED", "permission denied"
	case http.StatusNotFound:
		code, message = "ERROR_CODE_V1_NOT_FOUND", "not found"
	}
	requestID := ""
	if actor, ok := actorFrom(r.Context()); ok {
		requestID = actor.RequestID
	} else if id, err := types.NewUUIDv7(); err == nil {
		requestID = id
	}
	writeJSON(w, status, map[string]any{"code": code, "message": message, "request_id": requestID, "details": []string{}})
}
