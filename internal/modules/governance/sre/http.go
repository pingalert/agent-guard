package sre

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"

	"github.com/pingalert/agent-guard/internal/shared/kernel"
	"github.com/pingalert/agent-guard/internal/shared/rbac"
	"github.com/pingalert/agent-guard/internal/shared/tenancy"
	"github.com/pingalert/agent-guard/internal/shared/types"
)

// Pack is the agent SRE pack every route here is gated on.
const Pack kernel.PackID = "agp.sre"

// CostRollupRoute is the read-only cost roll-up route (api/openapi/fragments/p5-sre.yaml).
const CostRollupRoute = "GET /v1/sre/cost-rollups/{run_id}"

// Actor is the authenticated caller, bound by the composition root's bridge.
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

// rollupCapabilities may read a run's cost: operators and agent owners (agent.manage) and
// auditors (audit.read).
var rollupCapabilities = []string{"agent.manage", "audit.read"}

// costRollupJSON is the 200 body (CostRollup{org_id,agent_id,run_id,micros}).
type costRollupJSON struct {
	OrgID   string `json:"org_id"`
	AgentID string `json:"agent_id"`
	RunID   string `json:"run_id"`
	Micros  int64  `json:"micros"`
}

func rollupBody(c CostRollup) costRollupJSON {
	return costRollupJSON{OrgID: c.OrgID, AgentID: c.AgentID, RunID: c.RunID, Micros: c.Micros}
}

// NewCostRollupHandler serves GET /v1/sre/cost-rollups/{run_id} over store.DB. enabled reports
// whether agp.sre is on for the request's tenant; with no gate or the pack off every path is the
// same 404. An unknown, foreign or malformed run is 404; a query string is 400; a run the
// ledger attributes to more than one agent, or any storage failure, is 503.
func NewCostRollupHandler(store Store, enabled func(context.Context) bool) http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc(CostRollupRoute, func(w http.ResponseWriter, r *http.Request) {
		scope, ok := tenancy.FromContext(r.Context())
		if !ok {
			writeError(w, r, http.StatusUnauthorized)
			return
		}
		actor, ok := actorFrom(r.Context())
		if !ok {
			writeError(w, r, http.StatusUnauthorized)
			return
		}
		if !rbac.Allowed(actor.Role, rollupCapabilities[0]) && !rbac.Allowed(actor.Role, rollupCapabilities[1]) {
			writeError(w, r, http.StatusForbidden)
			return
		}
		if r.URL.RawQuery != "" || r.ContentLength > 0 {
			writeError(w, r, http.StatusBadRequest)
			return
		}
		rollup, err := store.Rollup(r.Context(), store.DB, scope.TenantID, r.PathValue("run_id"))
		switch {
		case errors.Is(err, ErrNotFound):
			writeError(w, r, http.StatusNotFound)
		case err != nil:
			writeError(w, r, http.StatusServiceUnavailable)
		default:
			writeJSON(w, http.StatusOK, rollupBody(rollup))
		}
	})
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) { writeError(w, r, http.StatusNotFound) })
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		if enabled == nil || !enabled(r.Context()) {
			writeError(w, r, http.StatusNotFound)
			return
		}
		mux.ServeHTTP(w, r)
	})
}

func writeJSON(w http.ResponseWriter, status int, body any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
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
