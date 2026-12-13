package main

// The hosted run relay's control-api half (the user's answer, option (c)).
//
// A hosted agent holds no control-api credential ((iii)). It starts and ends its own attached run
// through the Tool Gateway (internal/exec/toolgw/runrelay.go), which verified its SVID and calls this
// service listener with its own X.509-SVID:
//
//	POST /v1/agents/{agent}/runs              X-Ent-Service-Tenant: <tenant>  X-Ent-Service-Agent: <agent>
//	POST /v1/agents/{agent}/runs/{run}/end    (the same headers)
//
// Only the one caller whose allowlist entry holds the reserved group agent-run-relay may relay, and
// the group names exactly these two routes (config.go): no other group may name either, at most one
// caller holds it, and the role agent-run-relay holds no other group. The two routes are kept out of
// the caller's service routes (serviceGrant.relay), so serviceGuard never admits them on either
// listener; only relayGuard reads them. A relayed request is the agent principal the local agent
// bearer gives (agent_identity.go): the tenant from X-Ent-Service-Tenant, the agent from
// X-Ent-Service-Agent, PrincipalType AGENT, role agent (no RBAC capability). The agent module then
// applies unchanged (agent/selfrun.go): the path agent must be that agent (another agent's is
// 404), attached is forced, every run-start guard applies, and RLS binds the tenant.
//
// X-Ent-Service-Agent is honoured nowhere else: on this listener's other routes a request carrying
// it is 401 (serviceAuth), and the human listener refuses every request carrying it (authenticate).
// Each relayed call writes one control_api.agent_run_relay audit row naming the relay's SPIFFE ID
// digest (never the ID) before the module runs; a failed write refuses the call (503). That row is
// the record of the attempt (outcome attempted); the module's agp.agent.run.* row is the
// record of the effect, so a refused call leaves a relay row and no module row.
//
// Stated residual: the relay's caller is trusted to have verified the agent. A compromised
// relay could start and end attached runs (a person's attached runs included), with their audit rows
// and agp.agent.run.* outbox events, of any agent of any tenant with agp.core, agp.tools and
// agp.identity on; it already writes every taint:run:* key, so its compromise already defeats run
// taint.

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"time"

	platformv1 "github.com/pingalert/agent-guard/gen/go/platform/v1"
	"github.com/pingalert/agent-guard/internal/modules/governance/tool"
	"github.com/pingalert/agent-guard/internal/shared/audit"
	"github.com/pingalert/agent-guard/internal/shared/kernel"
	"github.com/pingalert/agent-guard/internal/shared/rbac"
	"github.com/pingalert/agent-guard/internal/shared/tenancy"

	"github.com/prometheus/client_golang/prometheus"
)

const (
	// serviceAgentHeader names the agent a relayed call is for (with serviceTenantHeader).
	serviceAgentHeader = "X-Ent-Service-Agent"
	// agentRunRelayGroup is the reserved allowlist group of the relay; agentRunRelayRole is the role of a
	// caller that holds only it.
	agentRunRelayGroup = "agent-run-relay"
	agentRunRelayRole  = "agent-run-relay"
	relayAuditAction   = "control_api.agent_run_relay"
	relayAuditResource = "agent_run"
	// relayAuditOutcome: the relay row records the attempt; the module's row records the effect.
	relayAuditOutcome = "attempted"
)

// agentRunRelayRoutes are the two routes of agentRunRelayGroup, exactly.
var agentRunRelayRoutes = map[string]bool{
	"POST /v1/agents/{id}/runs":           true,
	"POST /v1/agents/{id}/runs/{run}/end": true,
}

// relayGroupRoutes checks one allowlist group against the reserved group: agent-run-relay names exactly
// the two run routes, and no other group names either.
func relayGroupRoutes(name string, routes []string) error {
	relayed := 0
	for _, r := range routes {
		if agentRunRelayRoutes[r] {
			relayed++
		}
	}
	switch {
	case name == agentRunRelayGroup && (len(routes) != len(agentRunRelayRoutes) || relayed != len(agentRunRelayRoutes)):
		return errors.New(`group "agent-run-relay" must name exactly POST /v1/agents/{id}/runs and POST /v1/agents/{id}/runs/{run}/end`)
	case name != agentRunRelayGroup && relayed > 0:
		return errors.New(`group "` + name + `": the agent run routes are granted only by group "agent-run-relay"`)
	}
	return nil
}

// relayIdentity is the agent principal of a relayed call: exactly one canonical UUIDv7 tenant and agent.
func relayIdentity(r *http.Request, id string, grant serviceGrant) (verified, bool) {
	tenants, agents := r.Header.Values(serviceTenantHeader), r.Header.Values(serviceAgentHeader)
	if len(tenants) != 1 || !uuidV7.MatchString(tenants[0]) || len(agents) != 1 || !uuidV7.MatchString(agents[0]) {
		return verified{}, false
	}
	digest := sha256.Sum256([]byte(id))
	return verified{TenantID: tenants[0], PrincipalID: agents[0], Role: agentRole,
		PrincipalType: platformv1.PrincipalTypeV1_PRINCIPAL_TYPE_V1_AGENT, Agent: true,
		Relay: &serviceCaller{IDDigest: hex.EncodeToString(digest[:]), Role: grant.role, routes: grant.relay}}, true
}

// relayAuth is the relay routes' first link on the service listener: the connection's X.509-SVID must be
// an allowlisted caller, no Authorization header, and the tenant and agent headers each exactly one
// UUIDv7; anything else is 401. Whether the caller may relay is relayGuard's (403 after Pack).
type relayAuth struct{ serviceAuth }

func (a relayAuth) wrap(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if len(r.Header.Values("Authorization")) > 0 {
			writeError(w, r, http.StatusUnauthorized, "ERROR_CODE_V1_UNAUTHENTICATED", "authentication required")
			return
		}
		id, err := a.allow.policy.Verify(r.TLS, a.clock())
		if err != nil {
			writeError(w, r, http.StatusUnauthorized, "ERROR_CODE_V1_UNAUTHENTICATED", "authentication required")
			return
		}
		grant, ok := a.allow.callers[id.ID.String()]
		if !ok {
			writeError(w, r, http.StatusUnauthorized, "ERROR_CODE_V1_UNAUTHENTICATED", "authentication required")
			return
		}
		v, ok := relayIdentity(r, id.ID.String(), grant)
		if !ok {
			writeError(w, r, http.StatusUnauthorized, "ERROR_CODE_V1_UNAUTHENTICATED", "authentication required")
			return
		}
		next.ServeHTTP(w, r.WithContext(withVerified(r.Context(), v)))
	})
}

// relayGuard runs after Pack: the caller must hold the reserved group for this route (403 otherwise),
// and the call is audited before the module runs (a failed write is 503).
type relayGuard struct {
	db    *sql.DB
	reads *prometheus.CounterVec
}

func (g relayGuard) wrap(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		v, _ := verifiedFrom(r.Context())
		if v.Relay == nil || v.Service != nil || !v.isAgent() || !agentRunRelayRoutes[r.Pattern] || v.Relay.routes[r.Pattern] != agentRunRelayGroup {
			writeError(w, r, http.StatusForbidden, "ERROR_CODE_V1_PERMISSION_DENIED", "forbidden")
			return
		}
		if err := g.audit(r.Context(), v, r.Pattern); err != nil {
			writeError(w, r, http.StatusServiceUnavailable, "ERROR_CODE_V1_UNAVAILABLE", "unavailable")
			return
		}
		if g.reads != nil {
			g.reads.WithLabelValues(r.Pattern).Inc()
		}
		next.ServeHTTP(w, r)
	})
}

// audit writes the relay row in the tenant of the call, under RLS.
func (g relayGuard) audit(ctx context.Context, v verified, route string) error {
	if g.db == nil {
		return errors.New("audit unavailable")
	}
	if _, ok := tenancy.FromContext(ctx); !ok {
		return tenancy.ErrTenantContextRequired
	}
	tx, err := g.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if err = tenancy.BindTx(ctx, tx); err != nil {
		return err
	}
	payload, err := json.Marshal(map[string]string{"service_digest": v.Relay.IDDigest, "service_role": v.Relay.Role, "group": agentRunRelayGroup, "route": route, "agent_id": v.PrincipalID})
	if err != nil {
		return err
	}
	b, _ := bridgedFrom(ctx)
	if _, err = (audit.AuditWriter{}).AppendTx(ctx, tx, audit.Event{
		TenantID: v.TenantID, OccurredAt: time.Now().UTC(), Actor: "service:" + v.Relay.IDDigest,
		Action: relayAuditAction, Resource: relayAuditResource, Outcome: relayAuditOutcome,
		RequestID: b.RequestID, TraceID: b.TraceID, PolicyBundle: rbac.BundleID(), Payload: payload,
	}); err != nil {
		return err
	}
	return tx.Commit()
}

// relayChain is a relay route's chain on the service listener: relayAuth, bridge, Pack, relayGuard,
// the agent module (whose selfrun.go binds the path agent to the relayed one). Pack checks agp.tools
// and agp.identity too: a tenant without them has no hosted SVID agent that could relay.
func (d *deps) relayChain(e inventoryEntry, allow *serviceAllowlist, now func() time.Time, h http.Handler) http.Handler {
	guard := relayGuard{db: d.db}
	if d.metrics != nil {
		guard.reads = d.metrics.serviceReads
	}
	relayPacks := append(append([]kernel.PackID{}, e.Packs...), tool.Pack, "agp.identity")
	inner := packGate(d.ents, relayPacks, guard.wrap(h))
	auth := relayAuth{serviceAuth{allow: allow, now: now}}
	return d.counted(e.Plane, d.serviceCounted(agentRunRelayGroup, auth.wrap(bridge(d.cfg.environment, inner))))
}
