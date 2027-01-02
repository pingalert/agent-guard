package main

// The bridge (spec §1) turns the one verified identity into every mounted module's own actor
// context, once per request. Tenant and principal come only from authenticate (session, SVID
// or local mock); RequestID is minted here (UUIDv7) (F25); TraceID/SpanID come from
// the request span;
// IdempotencyKey is the Idempotency-Key header verbatim; Environment is boot configuration.
// No module ever reads tenant or principal from a body or header.

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"net/http"

	"github.com/pingalert/agent-guard/internal/modules/governance/a2a"
	"github.com/pingalert/agent-guard/internal/modules/governance/agent"
	"github.com/pingalert/agent-guard/internal/modules/governance/autonomy"
	"github.com/pingalert/agent-guard/internal/modules/governance/bundle"
	"github.com/pingalert/agent-guard/internal/modules/governance/compliance"
	"github.com/pingalert/agent-guard/internal/modules/governance/contextfw"
	"github.com/pingalert/agent-guard/internal/modules/governance/delegation"
	"github.com/pingalert/agent-guard/internal/modules/governance/eventsub"
	"github.com/pingalert/agent-guard/internal/modules/governance/graph"
	"github.com/pingalert/agent-guard/internal/modules/governance/hitl"
	"github.com/pingalert/agent-guard/internal/modules/governance/marketplace"
	"github.com/pingalert/agent-guard/internal/modules/governance/riskcontext"
	"github.com/pingalert/agent-guard/internal/modules/governance/shadow"
	"github.com/pingalert/agent-guard/internal/modules/governance/sod"
	"github.com/pingalert/agent-guard/internal/modules/governance/sod/policyadvisor"
	"github.com/pingalert/agent-guard/internal/modules/governance/sod/policystudio"
	"github.com/pingalert/agent-guard/internal/modules/governance/sre"
	"github.com/pingalert/agent-guard/internal/modules/governance/tool"
	"github.com/pingalert/agent-guard/internal/modules/governance/trustedissuer"
	"github.com/pingalert/agent-guard/internal/modules/governance/verdicts"
	"github.com/pingalert/agent-guard/internal/shared/audit"
	"github.com/pingalert/agent-guard/internal/shared/audit/decisionlog"
	"github.com/pingalert/agent-guard/internal/shared/identity/setup"
	"github.com/pingalert/agent-guard/internal/shared/kill"
	"github.com/pingalert/agent-guard/internal/shared/rbac/binding"
	"github.com/pingalert/agent-guard/internal/shared/tenancy"
	"github.com/pingalert/agent-guard/internal/shared/types"

	"go.opentelemetry.io/otel/trace"
)

// bridged is the per-request actor value every module receives.
type bridged struct {
	verified
	RequestID      string
	TraceID        string
	SpanID         string
	IdempotencyKey string
	Environment    string
}

type bridgedKey struct{}

func bridgedFrom(ctx context.Context) (bridged, bool) {
	b, ok := ctx.Value(bridgedKey{}).(bridged)
	return b, ok
}

// newBridged mints the per-request values for a verified identity.
func newBridged(ctx context.Context, v verified, r *http.Request, environment string) (bridged, error) {
	requestID, err := types.NewUUIDv7()
	if err != nil {
		return bridged{}, err
	}
	traceID, spanID := traceIDs(ctx)
	return bridged{verified: v, RequestID: requestID, TraceID: traceID, SpanID: spanID,
		IdempotencyKey: r.Header.Get("Idempotency-Key"), Environment: environment}, nil
}

// traceIDs returns the request span's IDs, or fresh random ones (never all-zero).
func traceIDs(ctx context.Context) (string, string) {
	if sc := trace.SpanContextFromContext(ctx); sc.HasTraceID() && sc.HasSpanID() {
		return sc.TraceID().String(), sc.SpanID().String()
	}
	return randomHex(16), randomHex(8)
}

func randomHex(n int) string {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		b[0] = 1
	}
	b[0] |= 1
	return hex.EncodeToString(b)
}

// bindActors returns ctx carrying the tenant and every module actor for b.
func bindActors(ctx context.Context, b bridged) (context.Context, error) {
	ctx, err := tenancy.WithTenant(ctx, b.TenantID)
	if err != nil {
		return nil, err
	}
	ctx = context.WithValue(ctx, bridgedKey{}, b)
	p, role, req, tr, sp, key, env := b.PrincipalID, b.Role, b.RequestID, b.TraceID, b.SpanID, b.IdempotencyKey, b.Environment

	// governance
	ctx = contextfw.WithActor(ctx, contextfw.Actor{PrincipalID: p, Role: role, RequestID: req, TraceID: tr, SpanID: sp, IdempotencyKey: key, Environment: env})
	ctx = a2a.WithActor(ctx, a2a.Actor{PrincipalID: p, Role: role, RequestID: req, TraceID: tr, SpanID: sp, IdempotencyKey: key, Environment: env})
	ctx = shadow.WithActor(ctx, shadow.Actor{PrincipalID: p, Role: role, RequestID: req, TraceID: tr, SpanID: sp, IdempotencyKey: key, Environment: env})
	ctx = marketplace.WithActor(ctx, marketplace.Actor{PrincipalID: p, Role: role, RequestID: req, TraceID: tr, SpanID: sp, IdempotencyKey: key, Environment: env})
	ctx = graph.WithActor(ctx, graph.Actor{PrincipalID: p, Role: role, RequestID: req, TraceID: tr, SpanID: sp, Environment: env})
	ctx = hitl.WithActor(ctx, hitl.Actor{PrincipalID: p, Role: role, RequestID: req, TraceID: tr, SpanID: sp, IdempotencyKey: key, Environment: env, PrincipalType: b.PrincipalType,
		Subject: b.Subject, UserName: b.UserName})
	ctx = bundle.WithActor(ctx, bundle.Actor{PrincipalID: p, Role: role, RequestID: req, TraceID: tr, SpanID: sp, IdempotencyKey: key, Environment: env})
	ctx = delegation.WithActor(ctx, delegation.Actor{PrincipalID: p, Role: role, RequestID: req, TraceID: tr, SpanID: sp, IdempotencyKey: key, Environment: env})
	ctx = agent.WithActor(ctx, agent.Actor{PrincipalID: p, Role: role, RequestID: req, TraceID: tr, SpanID: sp, IdempotencyKey: key, Environment: env, PrincipalType: b.PrincipalType})
	ctx = autonomy.WithActor(ctx, autonomy.Actor{PrincipalID: p, Role: role, RequestID: req})
	ctx = riskcontext.WithActor(ctx, riskcontext.Actor{PrincipalID: p, Role: role, RequestID: req, TraceID: tr, SpanID: sp, IdempotencyKey: key, Environment: env, PrincipalType: b.PrincipalType})
	ctx = tool.WithActor(ctx, tool.Actor{PrincipalID: p, Role: role, RequestID: req, TraceID: tr, SpanID: sp, IdempotencyKey: key, Environment: env})
	ctx = sod.WithActor(ctx, sod.Actor{PrincipalID: p, Role: role, RequestID: req, TraceID: tr, SpanID: sp, IdempotencyKey: key, Environment: env})
	ctx = policystudio.WithActor(ctx, policystudio.Actor{PrincipalID: p, Role: role, RequestID: req, TraceID: tr, SpanID: sp, IdempotencyKey: key, Environment: env, PrincipalType: b.PrincipalType})
	ctx = policyadvisor.WithActor(ctx, policyadvisor.Actor{PrincipalID: p, Role: role, RequestID: req, TraceID: tr, PrincipalType: b.PrincipalType})
	ctx = sre.WithActor(ctx, sre.Actor{PrincipalID: p, Role: role, RequestID: req})
	ctx = verdicts.WithActor(ctx, verdicts.Actor{PrincipalID: p, Role: role, RequestID: req, TraceID: tr})
	ctx = compliance.WithActor(ctx, compliance.Actor{PrincipalID: p, Role: role, RequestID: req, TraceID: tr})
	ctx = eventsub.WithActor(ctx, eventsub.Actor{PrincipalID: p, Role: role, RequestID: req, TraceID: tr, SpanID: sp, IdempotencyKey: key, Environment: env})
	ctx = trustedissuer.WithActor(ctx, trustedissuer.Actor{PrincipalID: p, Role: role, RequestID: req})

	// shared
	ctx = kill.WithActor(ctx, kill.Actor{PrincipalID: p, Role: role, RequestID: req, TraceID: tr, SpanID: sp, IdempotencyKey: key})
	ctx = tenancy.WithLifecycleActor(ctx, tenancy.LifecycleActor{PrincipalID: p, Role: role, RequestID: req, TraceID: tr, SpanID: sp, IdempotencyKey: key})
	ctx = audit.WithVerifiedIdentity(ctx, role, p)
	ctx = setup.WithActor(ctx, setup.Actor{PrincipalID: p, Role: role, RequestID: req, IdempotencyKey: key, BootstrapAdmin: b.BootstrapAdmin})
	ctx = decisionlog.WithActor(ctx, decisionlog.Actor{PrincipalID: p, Role: role, RequestID: req, TraceID: tr})
	// role bindings and binding.Covers, which alone reads Subject (the session's IdP subject).
	ctx = binding.WithActor(ctx, binding.Actor{PrincipalID: p, Role: role, Subject: b.Subject, RequestID: req, TraceID: tr, SpanID: sp, IdempotencyKey: key, Environment: env})
	return ctx, nil
}

// bridge is the second link of the chain: it requires authenticate's identity.
func bridge(environment string, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		v, ok := verifiedFrom(r.Context())
		if !ok {
			writeError(w, r, http.StatusUnauthorized, "ERROR_CODE_V1_UNAUTHENTICATED", "authentication required")
			return
		}
		b, err := newBridged(r.Context(), v, r, environment)
		if err != nil {
			writeError(w, r, http.StatusServiceUnavailable, "ERROR_CODE_V1_UNAVAILABLE", "unavailable")
			return
		}
		ctx, err := bindActors(r.Context(), b)
		if err != nil {
			writeError(w, r, http.StatusUnauthorized, "ERROR_CODE_V1_UNAUTHENTICATED", "authentication required")
			return
		}
		next.ServeHTTP(w, r.WithContext(ctx))
	})
}
