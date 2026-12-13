// Package toolgw is the Tool Gateway v0: the extractable Go process
// (cmd/tool-gw) that is the sole privileged side-effect owner for registered tools.
//
// Every invocation runs strictly in this order and denies by default:
//
//	authn (P0 policy.Authenticator + ActionEnvelopeV1 parser)
//	  -> rate limit guard -> identity binding
//	  -> capability lookup (tool registry tables under tenant RLS) + argument schema
//	  -> kill switch (kill_register.go runKill: the shared kill.Guard)
//	  -> run token (runtoken_register.go)
//	  -> run taint (runtaint_register.go) -> taint flow (output_taint.go)
//	  -> OPA decide (internal/shared/policy, platform authz.rego; with Options.TenantPolicy the
//	     tenant's signed policy version instead, policy_version.go)
//	  -> agp.identity on only: delegation -> identity -> risk -> approval (P4, p4hooks.go)
//	  -> peer-call guard (P6) -> bundle guard (hybrid) -> kill re-check (runKill again)
//	  -> observe gate -> pre-execute audit
//	  -> execute (registered Executor; default in-process stub, dry-run only; bounded
//	     retry with a tool.retry CloudEvent, retry_event.go)
//	  -> sanitize + SecretScanner (model-visible response)
//	  -> output score, taint stamp and spotlight (output_taint.go)
//	  -> completion audit + agp.tool.invoked outbox event, OTel span and metrics.
//
// Missing policy, a non-allow outcome, an evaluator error and every hook error deny
// before the executor runs. Status mapping (ErrorV1): missing/invalid envelope fields
// 400, unauthenticated 401, no capability or policy deny 403, wrong tenant or pack off
// 404, replayed idempotency key 409, P4 precondition (delegation depth) and policy steer
// (steer.go) 412, quota 429, dependency failure 503.
//
// Later tasks extend the gateway only through register.go and (P4) p4register.go; this
// file and cmd/tool-gw/main.go are not edited by later PRs. made the one
// sanctioned P4 insertion (runP4 + withRetry below).
package toolgw

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"slices"
	"strconv"
	"time"

	platformv1 "github.com/pingalert/agent-guard/gen/go/platform/v1"
	"github.com/pingalert/agent-guard/internal/adapters/secrets"
	"github.com/pingalert/agent-guard/internal/shared/guardrail"
	"github.com/pingalert/agent-guard/internal/shared/kernel"
	"github.com/pingalert/agent-guard/internal/shared/policy"
	"github.com/pingalert/agent-guard/internal/shared/telemetry"
	"github.com/pingalert/agent-guard/internal/shared/tenancy"
	"github.com/pingalert/agent-guard/internal/shared/types"
	"github.com/prometheus/client_golang/prometheus"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/codes"
	"go.opentelemetry.io/otel/trace"
)

// PackID gates the gateway workload and invoke route (the same agp.tools pack as the
// tool registry). Pack off: no route, no workload, and every call is 404.
const PackID kernel.PackID = "agp.tools"

// RoutePattern is the single public route.
const RoutePattern = "POST /v1/tool-gateway/invoke"

// Pack declares the gateway to the kernel registry of cmd/tool-gw.
type Pack struct{}

func (Pack) ID() kernel.PackID             { return PackID }
func (Pack) Dependencies() []kernel.PackID { return nil }
func (Pack) Register(r *kernel.Registration) {
	r.Routes = append(r.Routes, RoutePattern)
	r.Workloads = append(r.Workloads, kernel.Workload{Name: "tool-gw"})
}

// Errors map onto the P0 ErrorV1 contract in statusFor.
var (
	ErrUnauthenticated = errors.New("toolgw: authentication required")
	ErrInvalidRequest  = errors.New("toolgw: invalid request")
	ErrNotFound        = errors.New("toolgw: not found")
	ErrForbidden       = errors.New("toolgw: permission denied")
	ErrConflict        = errors.New("toolgw: idempotency key already executed")
	ErrRateLimited     = errors.New("toolgw: rate limit exceeded")
	ErrDependency      = errors.New("toolgw: dependency unavailable")
)

// DeniedError is a 403 deny with a safe, fixed reason recorded in audit only.
type DeniedError struct{ Reason string }

func (e *DeniedError) Error() string        { return "toolgw: denied: " + e.Reason }
func (e *DeniedError) Is(target error) bool { return target == ErrForbidden }

func deny(reason string) error { return &DeniedError{Reason: reason} }

// reasonUnclassified is the decision-row reason of a deny whose cause carries none (Gateway.denied).
const reasonUnclassified = "deny_unclassified"

// RateLimitedError is a measured quota denial (429) carrying Retry-After.
type RateLimitedError struct{ RetryAfter time.Duration }

func (e *RateLimitedError) Error() string        { return ErrRateLimited.Error() }
func (e *RateLimitedError) Is(target error) bool { return target == ErrRateLimited }

// Options configures a Gateway. Authenticator, Capabilities, Policy and Recorder are
// required; there is no permissive default for any of them.
type Options struct {
	Authenticator policy.Authenticator
	Capabilities  CapabilityLookup
	Policy        *policy.Evaluator
	Recorder      Recorder
	// PackEnabled reports whether agp.tools is enabled for the tenant bound to ctx.
	// nil means off: every call is 404.
	PackEnabled func(context.Context) bool
	// Secrets backs Call.Secret; nil makes every secret unavailable.
	Secrets    secrets.SecretProvider
	Scanner    *SecretScanner
	Logger     *slog.Logger
	Tracer     trace.Tracer
	Registerer prometheus.Registerer

	// IdentityPackEnabled reports whether agp.identity is enabled for the tenant bound to
	// ctx. nil means off: the P4 checks are skipped.
	IdentityPackEnabled func(context.Context) bool

	// TenantPolicy makes the first gate enforce each tenant's signed policy version (
	// policy_version.go). nil: every tenant is decided by Policy, the platform default, and
	// policy_versions is never read.
	TenantPolicy *TenantPolicy

	// History gives the first gate the last actions of the calling agent (history.go),
	// read from the decision log; HistoryLimit is how many (policy.HistoryLimit: 0 is 32, at
	// most 128) and HistoryWindow how far back (policy.HistoryWindow: 0 is 24 hours). nil: the
	// policy input has no history (tool-history then denies an agent's egress).
	History       HistorySource
	HistoryLimit  int
	HistoryWindow time.Duration
	// Guardrail scores the untrusted message segments of a call with a model classifier besides the heuristic
	// detector (S3, instruction.go): one inspection per kind of text (tool_output; retrieval for web and
	// file). nil: heuristic only. InjectionTimeout is the deployment deadline of every kind (0 is
	// DefaultInjectionTimeout, at most MaxInjectionTimeout). GuardrailStages is each tenant's and kind's deadline and
	// fail mode, normalised by GuardrailStage; nil: every tenant and kind is InjectionTimeout and closed.
	Guardrail        guardrail.Guardrail
	InjectionTimeout time.Duration
	GuardrailStages  func(tenantID string, kind guardrail.Kind) guardrail.StageConfig
	// Clock reads the time for the per-stage latency histogram; nil is time.Now. Tests inject one.
	Clock func() time.Time
	// ExplainToAgent is each tenant's explain_to_agent level (error_explain.go), asked with the
	// authenticated caller's tenant ("" for a call that failed authentication). nil means safe for every
	// tenant; a value that is not one of the three levels is applied as none.
	ExplainToAgent func(tenantID string) ExplainLevel
}

// Gateway serves RoutePattern.
type Gateway struct {
	auth       policy.Authenticator
	caps       CapabilityLookup
	policy     *policy.Evaluator
	recorder   Recorder
	pack       func(context.Context) bool
	identity   func(context.Context) bool
	secrets    secrets.SecretProvider
	sanitizer  Sanitizer
	logger     *slog.Logger
	tracer     trace.Tracer
	metrics    *metrics
	bundleName string
	// tenantPolicy is Options.TenantPolicy; nil leaves the first gate to policy alone.
	tenantPolicy *TenantPolicy
	// history, historyLimit and historyWindow are Options.History, Options.HistoryLimit and
	// Options.HistoryWindow.
	history       HistorySource
	historyLimit  int
	historyWindow time.Duration
	// guardrail, injectionTimeout and stages are Options.Guardrail, Options.InjectionTimeout and
	// Options.GuardrailStages; returned remembers what the gateway returned in each run (S3,
	// instruction.go).
	guardrail        guardrail.Guardrail
	injectionTimeout time.Duration
	stages           func(tenantID string, kind guardrail.Kind) guardrail.StageConfig
	returned         *returnedOutputs
	now              func() time.Time // Options.Clock: the stage timer's clock
	// explain is Options.ExplainToAgent.
	explain func(tenantID string) ExplainLevel
}

// New validates options and builds a Gateway.
func New(opts Options) (*Gateway, error) {
	if opts.Authenticator == nil || opts.Capabilities == nil || opts.Policy == nil || opts.Recorder == nil {
		return nil, errors.New("toolgw: authenticator, capabilities, policy and recorder are required")
	}
	scanner := opts.Scanner
	if scanner == nil {
		scanner = NewSecretScanner()
	}
	logger := opts.Logger
	if logger == nil {
		logger = slog.Default()
	}
	m, err := newMetrics(opts.Registerer)
	if err != nil {
		return nil, err
	}
	now := opts.Clock
	if now == nil {
		now = time.Now
	}
	return &Gateway{
		auth: opts.Authenticator, caps: opts.Capabilities, policy: opts.Policy, recorder: opts.Recorder,
		pack: opts.PackEnabled, identity: opts.IdentityPackEnabled, secrets: opts.Secrets, sanitizer: Sanitizer{Scanner: scanner},
		logger: logger, tracer: opts.Tracer, metrics: m, bundleName: bundleLabel(opts.Policy), tenantPolicy: opts.TenantPolicy,
		history: opts.History, historyLimit: policy.HistoryLimit(opts.HistoryLimit), historyWindow: policy.HistoryWindow(opts.HistoryWindow),
		guardrail: opts.Guardrail, injectionTimeout: injectionTimeout(opts.InjectionTimeout), stages: opts.GuardrailStages, returned: newReturnedOutputs(), now: now,
		explain: opts.ExplainToAgent,
	}, nil
}

// GuardrailStage is the deadline and fail mode of tenantID's inspections of kind:
// Options.GuardrailStages' answer, or the zero config without one, normalised with the deployment
// deadline: a fail mode other than closed or open is closed, a timeout of 0 is InjectionTimeout and
// none is above MaxInjectionTimeout.
func (g *Gateway) GuardrailStage(tenantID string, kind guardrail.Kind) guardrail.StageConfig {
	var cfg guardrail.StageConfig
	if g.stages != nil {
		cfg = g.stages(tenantID, kind)
	}
	return cfg.Normalize(g.injectionTimeout)
}

// ExplainLevel is the explain_to_agent level of tenantID's calls: Options.ExplainToAgent's answer,
// safe without one, none for an answer that is not a level.
func (g *Gateway) ExplainLevel(tenantID string) ExplainLevel {
	if g.explain == nil {
		return ExplainSafe // the default
	}
	if level, ok := ParseExplainLevel(string(g.explain(tenantID))); ok {
		return level
	}
	return ExplainNone // fail toward less disclosure
}

// Register mounts RoutePattern only when the kernel resolution enabled agp.tools;
// otherwise the route is absent (404) and it reports false.
func Register(mux *http.ServeMux, resolved kernel.Resolution, gw *Gateway) (bool, error) {
	if mux == nil {
		return false, errors.New("toolgw: mux required")
	}
	if !slices.Contains(resolved.Enabled, PackID) {
		return false, nil
	}
	if gw == nil {
		return false, errors.New("toolgw: agp.tools enabled without a gateway")
	}
	mux.Handle(RoutePattern, gw)
	return true, nil
}

// InvokeResponse is the model-visible result. Output passed the sanitizer and scanner.
type InvokeResponse struct {
	RequestID   string          `json:"request_id"`
	ActionID    string          `json:"action_id"`
	Capability  string          `json:"capability"`
	ToolVersion int             `json:"tool_version"`
	DryRun      bool            `json:"dry_run"`
	Decision    string          `json:"decision"`
	Output      json.RawMessage `json:"output"`
	Redactions  int             `json:"redactions"`
	// scored is the output stage's result: its score and signals become the 200's headers.
	scored scoredOutput
}

type requestIDKey struct{}

// RequestIDFrom returns the gateway request id bound to ctx (for hooks and limiter audit).
func RequestIDFrom(ctx context.Context) string {
	id, _ := ctx.Value(requestIDKey{}).(string)
	return id
}

func (g *Gateway) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	started := time.Now()
	requestID, err := types.NewUUIDv7()
	if err != nil {
		writeError(w, http.StatusServiceUnavailable, "ERROR_CODE_V1_UNAVAILABLE", "unavailable", "", 0)
		return
	}
	tracer := g.tracer
	if tracer == nil {
		tracer = trace.SpanFromContext(r.Context()).TracerProvider().Tracer("github.com/pingalert/agent-guard/internal/exec/toolgw")
	}
	ctx, span := tracer.Start(context.WithValue(r.Context(), requestIDKey{}, requestID), "toolgw.invoke", trace.WithSpanKind(trace.SpanKindServer))
	ctx, decided := withDecisionIDHolder(ctx)
	ctx, caller := withCallerTenant(ctx) // the authenticated tenant, whose explain level the error body uses
	span.SetAttributes(attribute.String("toolgw.request_id", requestID))
	timer := newStageTimer(g.metrics, g.now)
	resp, stage, err := g.invoke(withStageTimer(ctx, timer), r, requestID, span)
	timer.finish()
	result := resultLabel(err)
	span.SetAttributes(attribute.String("toolgw.result", result), attribute.String("toolgw.stage", stage))
	if err != nil {
		span.SetStatus(codes.Error, result)
	}
	span.End()
	g.metrics.observe(result, stage, time.Since(started))
	var steer *SteeredError
	if errors.As(err, &steer) {
		level := g.ExplainLevel(caller.get())
		writeSteer(w, requestID, steer, explainError(http.StatusPreconditionFailed, err, decided.get(), level)) // the 412 whose details name an alternative
		return
	}
	if err != nil {
		level := g.ExplainLevel(caller.get())
		status, code, message := statusFor(err)
		retry := time.Duration(0)
		var limited *RateLimitedError
		if errors.As(err, &limited) {
			retry = limited.RetryAfter
		}
		writeErrorExplained(w, status, code, message, requestID, retry, preconditionDetails(status, err), explainError(status, err, decided.get(), level))
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	setOutputHeaders(w.Header(), resp.scored) // x-agent-guard-output-injection-score and -signals
	w.WriteHeader(http.StatusOK)
	_ = json.NewEncoder(w).Encode(resp)
}

// invoke runs the pipeline and returns the stage that decided the outcome.
func (g *Gateway) invoke(ctx context.Context, r *http.Request, requestID string, span trace.Span) (InvokeResponse, string, error) {
	tm := stageTimerFrom(ctx)
	tm.enter(latAuthn)
	trusted, err := authenticate(r, g.auth)
	if err != nil {
		return InvokeResponse{}, "authn", err
	}
	ctx, err = tenancy.WithTenant(ctx, trusted.TenantID)
	if err != nil {
		return InvokeResponse{}, "authn", ErrUnauthenticated
	}
	recordCallerTenant(ctx, trusted.TenantID) // the explain level is this tenant's
	ctx = telemetry.WithPack(telemetry.WithPrincipal(ctx, trusted.PrincipalID), string(PackID))
	tm.enter(latPack)
	if g.pack == nil || !g.pack(ctx) {
		return InvokeResponse{}, "pack", ErrNotFound
	}
	telemetry.EnrichSpan(ctx)
	tm.enter(latEnvelope)
	inv, envelope, err := parseInvocation(r)
	if err != nil {
		return InvokeResponse{}, "envelope", err
	}
	environment := canonicalEnvironment(envelope.GetEnvironment())
	rec := AuditRecord{
		RequestID: requestID, ActionID: envelope.GetActionId(), PrincipalID: trusted.PrincipalID,
		TraceID: envelope.GetTrace().GetTraceId(), SpanID: envelope.GetTrace().GetSpanId(),
		IdempotencyKey: envelope.GetIdempotencyKey(), Capability: envelope.GetCapability(), ToolVersion: *inv.ToolVersion,
		Environment: environment, DryRun: inv.DryRun, PolicyBundle: g.bundleName,
		EnvelopeSHA256: digest(inv.Envelope),
	}
	rec.AgentID, rec.AgentRunID, rec.AgentVersionID = auditLink(trusted.PrincipalID, trusted.PrincipalType, envelope) // additive plumb
	rec.TaintLabels = recordedTaint(envelope)                                                                         // the history of later calls (history.go)
	ctx = withDecisionState(ctx, trusted.PrincipalType)                                                               // the facts of this call's decision rows (decision.go)
	span.SetAttributes(
		attribute.String("toolgw.action_id", rec.ActionID), attribute.String("toolgw.capability", rec.Capability),
		attribute.Int("toolgw.tool_version", rec.ToolVersion), attribute.Bool("toolgw.dry_run", rec.DryRun),
		attribute.String("toolgw.trace_id", rec.TraceID),
	)
	if agent := envelope.GetPrincipal(); agent.GetType() == platformv1.PrincipalTypeV1_PRINCIPAL_TYPE_V1_AGENT {
		span.SetAttributes(attribute.String("toolgw.agent_id", agent.GetId()))
	}
	if run := envelope.GetLabels()["agent_run_id"]; run != "" {
		span.SetAttributes(attribute.String("toolgw.agent_run_id", run))
	}

	// the limiter runs before any decision row of the call is written. Every
	// row is an action of the agent's history (history.go), a denied identity or capability
	// attempt included, so filling the history window costs the tenant's gateway quota.
	tm.enter(latLimiter)
	hooks := current()
	if err = hooks.limiter.Allow(ctx, envelope); err != nil {
		if errors.Is(err, ErrRateLimited) {
			return InvokeResponse{}, "limiter", err
		}
		return InvokeResponse{}, "limiter", ErrDependency
	}
	tm.enter(latIdentity)
	if err = bindIdentity(trusted, envelope); err != nil {
		return InvokeResponse{}, "identity", g.denied(ctx, rec, err)
	}
	tm.enter(latCapability)
	capability, err := g.caps.Lookup(ctx, envelope.GetCapability(), *inv.ToolVersion)
	if errors.Is(err, ErrCapabilityNotFound) {
		return InvokeResponse{}, "capability", g.denied(atStage(ctx, StageCapability), rec, deny("no_capability"))
	}
	if err != nil {
		return InvokeResponse{}, "capability", ErrDependency
	}
	if !slices.Contains(capability.Environments, environment) {
		return InvokeResponse{}, "capability", g.denied(atStage(ctx, StageCapability), rec, deny("environment_not_allowed"))
	}
	// a version whose upstream MCP definition changed is refused 409 until a new version re-pins it.
	if capability.Quarantined {
		return InvokeResponse{}, "capability", g.denied(atStage(ctx, StageCapability), rec, definitionChanged())
	}
	// a version that pins an upstream MCP definition is refused 409 while it is held for a change-approver.
	if capability.Pending && capability.Upstream.Bound() {
		return InvokeResponse{}, "capability", g.denied(atStage(ctx, StageCapability), rec, definitionPending())
	}
	tm.enter(latArguments)
	if err = ValidateArguments(capability, inv.Arguments); err != nil {
		if errors.Is(err, ErrInvalidArguments) {
			return InvokeResponse{}, "arguments", ErrInvalidRequest
		}
		return InvokeResponse{}, "arguments", g.denied(atStage(ctx, StageArguments), rec, deny("schema_unusable"))
	}
	binder := &secretBinder{provider: g.secrets}
	call := Call{
		TenantID: trusted.TenantID, ActionID: rec.ActionID, RequestID: requestID, Capability: capability.Name,
		ToolVersion: capability.ToolVersion, BaseRisk: capability.BaseRisk, Reversibility: capability.Reversibility,
		Environment: environment, IdempotencyKey: rec.IdempotencyKey, Arguments: append(json.RawMessage(nil), inv.Arguments...),
		DryRun: inv.DryRun, secrets: binder,
	}
	call.AgentID, call.AgentVersionID, call.Purpose = killSubjectFields(envelope) // additive plumb
	call.DelegationChain = delegationChainIDs(envelope)                           // additive plumb: the links the kill hook checks
	call.Upstream = capability.Upstream                                           // additive plumb: the pinned upstream MCP definition
	call.OutputSchema = capability.OutputSchema                                   // additive plumb: the approved output_schema
	// the kill switch decides right after the call is authenticated, bound to its caller and
	// resolved in the registry, before the run taint, the first gate and every later guard: a killed
	// caller is refused 403 and never held for approval (kill_register.go runKill).
	tm.enter(latKill)
	if err = g.runKill(atStage(ctx, StageKill), hooks.kill, call, rec); err != nil {
		return InvokeResponse{}, "kill", err
	}
	// the holder-bound run token, after the kill switch and before the run taint
	// (runtoken_register.go). From here on a verified token's run and version are the call's run and
	// version labels, and the call's rows name them.
	tm.enter(latRunToken)
	if err = runTokenStage(atStage(ctx, StageRunToken), trusted, envelope, &rec); err != nil {
		return InvokeResponse{}, "run_token", g.denied(ctx, rec, err)
	}
	// the server-side run taint, after the registry lookup and before the first
	// gate (runtaint_register.go). From here on the envelope carries the effective taint, the run's
	// joined with its own, and so does every decision row of the call. An agent call is decided by
	// the authenticated principal type.
	tm.enter(latRunTaint)
	if err = runTaintStage(atStage(ctx, StageRunTaint), trusted.TenantID, trusted.PrincipalType == platformv1.PrincipalTypeV1_PRINCIPAL_TYPE_V1_AGENT, envelope, &rec); err != nil {
		if errors.Is(err, ErrDependency) {
			return InvokeResponse{}, "run_taint", ErrDependency
		}
		return InvokeResponse{}, "run_taint", g.denied(ctx, rec, err)
	}
	// the taint flow rule on the effective taint, against the tool version's egress
	// (output_taint.go); a tenant that does not enforce it is only counted and logged.
	if err = g.taintFlow(ctx, trusted.TenantID, capability, envelope); err != nil {
		return InvokeResponse{}, "run_taint", g.denied(atStage(ctx, StageRunTaint), rec, err)
	}
	// S3: the instruction source and intent of the call, for the first gate.: the guardrail's
	// fail mode, per tenant and kind, decides before the policy runs; a caller that went away during the
	// inspection ends the call as any cancelled call does (no row, as run_taint's ErrDependency).
	tm.enter(latPolicy)
	agent := agentKey(trusted.TenantID, rec.AgentID)
	ctx, err = g.withInstruction(ctx, inv, agent, trusted.TenantID, rec.Capability)
	if errors.Is(err, ErrDependency) {
		return InvokeResponse{}, "guardrail", ErrDependency
	}
	if err != nil {
		return InvokeResponse{}, "guardrail", g.denied(atStage(ctx, StageGuardrail), rec, err)
	}
	// the first gate is the tenant's verified policy version when it has one, the
	// platform default otherwise; from here on the audit label names the policy that decided.
	// A version that cannot be read is a 503 with no row; one that cannot be enforced is a deny.
	ctx, decision, bundle, err := g.authorizeTenant(atStage(ctx, StagePolicy), envelope, trusted, capability)
	if errors.Is(err, ErrDependency) {
		return InvokeResponse{}, "policy", ErrDependency
	}
	rec.PolicyBundle = bundle
	span.SetAttributes(attribute.String("toolgw.policy_outcome", decision.Outcome))
	recordPolicyReasons(ctx, decision.Reasons)
	var steer *SteeredError
	if errors.As(err, &steer) {
		return InvokeResponse{}, "policy", g.steered(ctx, rec, steer) // recorded, never invoked
	}
	if err != nil {
		return InvokeResponse{}, "policy", g.denied(ctx, rec, err)
	}

	// agp.identity checks run after OPA allow and before the observe/
	// pre-execute/execute chain; the executor gains the bounded tool.retry path.
	tm.enter(latP4)
	p4 := currentP4()
	if err = g.runP4(ctx, p4, call, envelope, rec); err != nil {
		return InvokeResponse{}, "p4", err
	}
	// agp.a2a PeerCallGuard, after the P4 checks and before observe/execute.
	tm.enter(latP6)
	if err = g.runP6(ctx, envelope, call, rec); err != nil {
		return InvokeResponse{}, "p6", err
	}
	// agp.hybrid BundleGuard, the last guard before observe/execute.
	tm.enter(latHybrid)
	if err = g.runHybrid(ctx, envelope, call, rec); err != nil {
		return InvokeResponse{}, "hybrid", err
	}
	// the kill re-check. A kill the gateway sees while the call was in the later gates (the
	// injection model, OPA, P4, P6, hybrid) still stops it before observe and execute, as before
	//. The poller answers from its cached snapshot.
	if recheck := g.runKill(atStage(ctx, StageKill), hooks.kill, call, rec); recheck != nil {
		return InvokeResponse{}, "kill", recheck
	}
	hooks.executor = withRetry(hooks.executor, p4.retry, rec)
	result, err := g.runHooks(ctx, hooks, call, rec)
	var denied *DeniedError
	if errors.As(err, &denied) {
		return InvokeResponse{}, "hooks", g.denied(ctx, rec, err)
	}
	var failed *executionError
	var changed *DefinitionChangedError
	if errors.As(err, &failed) && errors.As(failed.cause, &changed) {
		// the upstream's definition is not the pinned one and nothing was sent; quarantine the version.
		g.quarantine(ctx, call, changed.Observed)
		rec.Outcome, rec.Reason = outcomeFailed, ReasonDefinitionChanged
		g.bestEffort(atStage(ctx, StageExecutor), rec)
		return InvokeResponse{}, "execute", ErrDefinitionChanged
	}
	if errors.As(err, &failed) && errors.Is(failed.cause, ErrOutputSchemaMismatch) {
		// the upstream's result does not conform to the pinned outputSchema; the tool ran, the result is withheld.
		rec.Outcome, rec.Reason = outcomeFailed, ReasonOutputSchemaMismatch
		g.bestEffort(atStage(ctx, StageExecutor), rec)
		return InvokeResponse{}, "execute", ErrDependency
	}
	if errors.As(err, &failed) {
		rec.Outcome, rec.Reason = outcomeFailed, "executor_error"
		g.bestEffort(atStage(ctx, StageExecutor), rec)
		g.logger.WarnContext(ctx, "toolgw.execute_failed", "capability", rec.Capability, "no_live_executor", errors.Is(failed.cause, ErrNoLiveExecutor))
		return InvokeResponse{}, "execute", ErrDependency
	}
	if err != nil {
		return InvokeResponse{}, "hooks", err
	}

	tm.enter(latSanitize)
	output, redactions, err := g.sanitizer.Sanitize(result.Output, binder.resolved())
	if err != nil {
		rec.Outcome, rec.Reason = outcomeFailed, "output_withheld"
		g.bestEffort(atStage(ctx, StageSanitize), rec)
		return InvokeResponse{}, "sanitize", ErrDependency
	}
	span.SetAttributes(attribute.Int("toolgw.redactions", redactions))
	g.returned.remember(agent, output) // S3: what this agent was handed is tool output from now on
	// score, label and stamp the output, and spotlight it (output_taint.go). An output whose taint
	// cannot be joined into its run is withheld: the side effect happened, the agent gets no output.
	scored, err := g.outputStage(ctx, inv, capability, trusted.TenantID, rec, output)
	if err != nil {
		rec.Outcome, rec.Reason = outcomeFailed, ReasonOutputTaintUnavailable
		g.bestEffort(atStage(ctx, StageRunTaint), rec)
		return InvokeResponse{}, "output_taint", ErrDependency
	}
	output = scored.output
	if scored.spotlit {
		g.returned.remember(agent, output) // S3: the spotlit form, forwarded, is tool output too
	}
	if !inv.DryRun {
		tm.enter(latCompletion)
		rec.Outcome, rec.Reason, rec.OutputSHA256 = outcomeExecuted, "executed", digest(output)
		rec.OutputInjectionScore, rec.OutputTaint = strconv.Itoa(scored.score), &scored.taint
		if err = g.withAuditLock(ctx, lockWriteExecute, func(ctx context.Context) error { return g.recorder.RecordExecuted(ctx, rec) }); err != nil {
			// The side effect already happened; the pre-execute audit row stands and the
			// result is still returned so the caller does not blindly retry it. The completion
			// row and its agp.tool.invoked event are lost: counted, and logged with the
			// request id that finds the call's agp.tool.invoke row.
			g.metrics.completionRecordFailed()
			g.logger.ErrorContext(ctx, "toolgw.completion_record_failed", "capability", rec.Capability, "request_id", rec.RequestID)
		}
	}
	g.logger.InfoContext(ctx, "toolgw.invoke", "capability", rec.Capability, "tool_version", rec.ToolVersion,
		"dry_run", rec.DryRun, "redactions", redactions, "output_injection_score", scored.score, "output_attributes", scored.state,
		"output_spotlit", scored.spotlit)
	return InvokeResponse{
		RequestID: requestID, ActionID: rec.ActionID, Capability: capability.Name, ToolVersion: capability.ToolVersion,
		DryRun: inv.DryRun, Decision: decision.Outcome, Output: output, Redactions: redactions, scored: scored,
	}, "execute", nil
}

// denied audits a deny in the caller's own tenant and returns the deny error. A deny
// that cannot be audited is a 503, never a silent pass.
//
// The reason is the cause's own: a DeniedError's, or tenant_mismatch for the tenant mismatch
// (tenantMismatchError). Any other cause is recorded reasonUnclassified. It was once
// tenant_mismatch by default, and the decision log reads tenant_mismatch as "decided before the
// capability was resolved in the registry" (decisionlog unregisteredReasons), so a deny added after
// the lookup would have turned a registered tool into tool-invalid in the agent's history. The
// unclassified reason is not in that set: such a row keeps its capability name.
func (g *Gateway) denied(ctx context.Context, rec AuditRecord, cause error) error {
	reason := auditedReason(cause) // error_explain.go: the reason_code of a full-level body is this one
	rec.Outcome, rec.Reason = outcomeDenied, reason
	if err := g.record(ctx, rec); err != nil {
		return ErrDependency
	}
	g.logger.InfoContext(ctx, "toolgw.denied", "capability", rec.Capability, "reason", reason)
	return cause
}

func (g *Gateway) bestEffort(ctx context.Context, rec AuditRecord) {
	if err := g.record(ctx, rec); err != nil {
		g.logger.ErrorContext(ctx, "toolgw.audit_failed", "capability", rec.Capability, "reason", rec.Reason)
	}
}

// bundleLabel names the loaded policy bundle for audit rows. An empty input is rejected
// by the evaluator before any rego runs, but the decision still carries the bundle.
func bundleLabel(eval *policy.Evaluator) string {
	decision := eval.Decide(context.Background(), policy.Input{})
	return decision.Bundle.Version + "@" + decision.Bundle.Digest
}

// statusFor maps errors to ErrorV1. Messages are fixed strings; wrapped detail never
// reaches a client.
func statusFor(err error) (int, string, string) {
	switch {
	case errors.Is(err, ErrUnauthenticated):
		return http.StatusUnauthorized, "ERROR_CODE_V1_UNAUTHENTICATED", "authentication required"
	case errors.Is(err, ErrInvalidRequest):
		return http.StatusBadRequest, "ERROR_CODE_V1_INVALID_ARGUMENT", "invalid request"
	case errors.Is(err, ErrNotFound):
		return http.StatusNotFound, "ERROR_CODE_V1_NOT_FOUND", "not found"
	case errors.Is(err, ErrFailedPrecondition):
		return http.StatusPreconditionFailed, "ERROR_CODE_V1_FAILED_PRECONDITION", "failed precondition"
	case errors.Is(err, ErrDefinitionChanged): // before the 403, whose DeniedError the refusal also carries
		return http.StatusConflict, "ERROR_CODE_V1_FAILED_PRECONDITION", "tool definition changed"
	case errors.Is(err, ErrDefinitionPending): // before the 403, whose DeniedError the refusal also carries
		return http.StatusConflict, "ERROR_CODE_V1_FAILED_PRECONDITION", "tool definition pending approval"
	case errors.Is(err, ErrForbidden):
		return http.StatusForbidden, "ERROR_CODE_V1_PERMISSION_DENIED", "permission denied"
	case errors.Is(err, ErrConflict):
		return http.StatusConflict, "ERROR_CODE_V1_ALREADY_EXISTS", "conflict"
	case errors.Is(err, ErrRateLimited):
		return http.StatusTooManyRequests, "ERROR_CODE_V1_RESOURCE_EXHAUSTED", "rate limit exceeded"
	default:
		return http.StatusServiceUnavailable, "ERROR_CODE_V1_UNAVAILABLE", "unavailable"
	}
}

func writeError(w http.ResponseWriter, status int, code, message, requestID string, retryAfter time.Duration) {
	writeErrorDetails(w, status, code, message, requestID, retryAfter, nil)
}

// writeErrorDetails is writeError with ErrorV1.details; only a 412 has any (preconditionDetails).
func writeErrorDetails(w http.ResponseWriter, status int, code, message, requestID string, retryAfter time.Duration, details []string) {
	writeErrorExplained(w, status, code, message, requestID, retryAfter, details, errorExplanation{})
}

// writeErrorExplained is writeErrorDetails with the optional decision_id and reason_class (
// error_explain.go) and reason_family and reason_code; an empty field is left out of the body.
func writeErrorExplained(w http.ResponseWriter, status int, code, message, requestID string, retryAfter time.Duration, details []string, why errorExplanation) {
	if details == nil {
		details = []string{}
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	if retryAfter > 0 {
		w.Header().Set("Retry-After", strconv.Itoa(int((retryAfter+time.Second-1)/time.Second)))
	}
	w.WriteHeader(status)
	body := map[string]any{"code": code, "message": message, "request_id": requestID, "details": details}
	if why.DecisionID != "" {
		body["decision_id"] = why.DecisionID
	}
	if why.ReasonClass != "" {
		body["reason_class"] = why.ReasonClass
	}
	if why.ReasonFamily != "" {
		body["reason_family"] = why.ReasonFamily
	}
	if why.ReasonCode != "" {
		body["reason_code"] = why.ReasonCode
	}
	_ = json.NewEncoder(w).Encode(body)
}

func resultLabel(err error) string {
	switch {
	case err == nil:
		return "ok"
	case errors.Is(err, ErrSteered):
		return "steered"
	case errors.Is(err, ErrUnauthenticated):
		return "unauthenticated"
	case errors.Is(err, ErrInvalidRequest):
		return "invalid"
	case errors.Is(err, ErrNotFound):
		return "not_found"
	case errors.Is(err, ErrDefinitionChanged): // before "denied", whose DeniedError the refusal also carries
		return "definition_changed"
	case errors.Is(err, ErrDefinitionPending): // before "denied", whose DeniedError the refusal also carries
		return "definition_pending"
	case errors.Is(err, ErrFailedPrecondition):
		return "precondition"
	case errors.Is(err, ErrForbidden):
		return "denied"
	case errors.Is(err, ErrConflict):
		return "conflict"
	case errors.Is(err, ErrRateLimited):
		return "rate_limited"
	default:
		return "unavailable"
	}
}

type metrics struct {
	invocations *prometheus.CounterVec
	killHits    prometheus.Counter
	latency     prometheus.Histogram
	stages      *prometheus.HistogramVec
	// auditLockSeconds, auditLockRefused and completionFailed are toolgw_audit_lock_seconds,
	// toolgw_audit_lock_refused_total and toolgw_completion_record_failed_total (audit_lock.go).
	auditLockSeconds *prometheus.HistogramVec
	auditLockRefused *prometheus.CounterVec
	completionFailed prometheus.Counter
}

// newMetrics registers tenant-free, payload-free metrics: labels are the fixed result
// and stage sets only.
func newMetrics(reg prometheus.Registerer) (*metrics, error) {
	if reg == nil {
		return nil, nil
	}
	m := &metrics{
		invocations: prometheus.NewCounterVec(prometheus.CounterOpts{Name: "toolgw_invocations_total", Help: "Tool gateway invocations by result and deciding stage."}, []string{"result", "stage"}),
		killHits:    prometheus.NewCounter(prometheus.CounterOpts{Name: "toolgw_kill_hits_total", Help: "Tool calls denied by the kill poller."}),
		latency:     prometheus.NewHistogram(prometheus.HistogramOpts{Name: "toolgw_invocation_duration_seconds", Help: "Tool gateway invocation latency.", Buckets: prometheus.DefBuckets}),
		stages: prometheus.NewHistogramVec(prometheus.HistogramOpts{
			Name: "toolgw_stage_duration_seconds", Help: "Tool gateway time per stage of a call; only the stages the call entered.",
			Buckets: stageBuckets}, []string{"stage"}),
		auditLockSeconds: prometheus.NewHistogramVec(prometheus.HistogramOpts{
			Name: "toolgw_audit_lock_seconds", Help: "Tool gateway time waiting for, then holding, the tenant's audit hash-chain lock per write.",
			Buckets: auditLockBuckets}, []string{"phase", "write"}),
		auditLockRefused: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "toolgw_audit_lock_refused_total", Help: "Tool gateway writes whose request for the tenant's audit hash-chain lock was refused: lock timeout, deadlock or cancellation."},
			[]string{"write"}),
		completionFailed: prometheus.NewCounter(prometheus.CounterOpts{
			Name: "toolgw_completion_record_failed_total", Help: "Executed tool calls whose completion audit row and agp.tool.invoked event were not written."}),
	}
	for _, c := range []prometheus.Collector{m.invocations, m.killHits, m.latency, m.stages, m.auditLockSeconds, m.auditLockRefused, m.completionFailed} {
		if err := reg.Register(c); err != nil {
			return nil, err
		}
	}
	return m, nil
}

func (m *metrics) observe(result, stage string, elapsed time.Duration) {
	if m == nil {
		return
	}
	m.invocations.WithLabelValues(result, stage).Inc()
	m.latency.Observe(elapsed.Seconds())
}

// stageBuckets run from 0.5 ms to 5 s: the gateway's own stages are milliseconds, an upstream call seconds.
var stageBuckets = []float64{0.0005, 0.001, 0.0025, 0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1, 2.5, 5}

// stage records the time one call spent in one stage. A name outside latencyStages is dropped, so the
// stage label stays a closed set.
func (m *metrics) stage(name string, elapsed time.Duration) {
	if m == nil || !slices.Contains(latencyStages, name) {
		return
	}
	m.stages.WithLabelValues(name).Observe(max(elapsed, 0).Seconds())
}

func (m *metrics) kill() {
	if m == nil {
		return
	}
	m.killHits.Inc()
}
