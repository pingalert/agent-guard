package ssf

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"mime"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/pingalert/agent-guard/internal/adapters/idp/oidc/jwks"
	"github.com/pingalert/agent-guard/internal/shared/audit"
	"github.com/pingalert/agent-guard/internal/shared/kill"
	"github.com/pingalert/agent-guard/internal/shared/rbac"
	"github.com/pingalert/agent-guard/internal/shared/tenancy"
	"github.com/pingalert/agent-guard/internal/shared/types"
	"github.com/pingalert/agent-guard/internal/shared/wim"

	"github.com/prometheus/client_golang/prometheus"
)

// Route is the receiver's push route (RFC 8935). The SET is its only credential: the route is served
// without session, pack or CSRF (control-api's public chain).
const Route = "POST /v1/ssf/events"

// ReceiverPrincipal is the fixed service principal the receiver engages kills as (beside hitl's ...4171,
// sod's ...4172, the sod executor's ...4173, the deprovision cascade's ...4174, reclaim's ...4175, the
// archive's ...4176, the kill containment's ...4177, the taint watch's ...4178 and the tenant lifecycle's
// ...4179).
const ReceiverPrincipal = "00000000-0000-7000-8000-000000004180"

const (
	// receiverRole is the kill service role of ReceiverPrincipal (kill.engage: operator).
	receiverRole = "operator"
	// receiptActor, actionReceive and receiptResource name the receipt's audit row.
	receiptActor    = "service:ssf-receiver"
	actionReceive   = "ssf.receive"
	receiptResource = "trusted_issuer"
	// heldTimeout bounds the read of the agent's live receiver kill.
	heldTimeout = 5 * time.Second
	// engageTimeout bounds one kill engage (its transaction and the snapshot publish).
	engageTimeout = 10 * time.Second
	// receiptTimeout bounds one receipt row.
	receiptTimeout = 5 * time.Second
	// secEventType is the request media type (RFC 8935 section 2).
	secEventType = "application/secevent+jwt"
)

// Rate limits (per second and burst), per process. A verified SET draws only on its registration's
// bucket (429 beyond it): nothing a caller that cannot sign sends delays it. The global bucket budgets
// the ssf.set_refused log line only; a refusal beyond it is counted, not logged.
const (
	GlobalRate  = 100
	GlobalBurst = 200
	IssuerRate  = 20
	IssuerBurst = 100
)

// MaxInFlight bounds the verified SETs acted on at once (the held read, the engage and the receipt each
// hold a database connection of the shared pool); one more answers 503 (stage busy) and is retried.
const MaxInFlight = 16

// Result is the outcome of one request (the metric label and the receipt's result).
type Result string

const (
	ResultEngaged        Result = "engaged"
	ResultReplayed       Result = "replayed"
	ResultHeld           Result = "held"
	ResultIgnored        Result = "ignored"
	ResultUnmapped       Result = "unmapped"
	ResultVerification   Result = "verification"
	ResultInvalidRequest Result = "invalid_request"
	ResultInvalidKey     Result = "invalid_key"
	ResultRateLimited    Result = "rate_limited"
	ResultUnavailable    Result = "unavailable"
)

// Results are every Result, pre-registered at zero.
var Results = []Result{ResultEngaged, ResultReplayed, ResultHeld, ResultIgnored, ResultUnmapped, ResultVerification,
	ResultInvalidRequest, ResultInvalidKey, ResultRateLimited, ResultUnavailable}

// refusal is a request the receiver does not accept; result picks the status (400, 429, 503), reason is
// the fixed code the refusal log names, and description is the fixed RFC 8935 description (never request
// text).
type refusal struct {
	result      Result
	reason      string
	description string
}

func (r *refusal) Error() string { return "ssf: " + string(r.result) + ": " + r.reason }

// keyDescription answers both an unregistered (iss, aud) and a bad signature: the body never tells them apart.
const keyDescription = "the SET is not signed by a registered issuer's key"

var (
	errContentType    = &refusal{ResultInvalidRequest, "content_type", "the request body is not application/secevent+jwt"}
	errBody           = &refusal{ResultInvalidRequest, "body", "the request body is empty or larger than 16 KiB"}
	errMalformed      = &refusal{ResultInvalidRequest, "malformed", "the SET is not a compact JWS"}
	errType           = &refusal{ResultInvalidRequest, "typ", "the SET's typ is not secevent+jwt"}
	errClaims         = &refusal{ResultInvalidRequest, "claims", "the SET lacks iss, one aud, iat, jti or exactly one event"}
	errStale          = &refusal{ResultInvalidRequest, "stale", "the SET's iat is in the future or older than 24 hours"}
	errNoSubject      = &refusal{ResultInvalidRequest, "no_subject", "the revoking event names no subject"}
	errAlg            = &refusal{ResultInvalidKey, "alg", "the SET is not signed with an accepted algorithm and key id"}
	errNoRegistration = &refusal{ResultInvalidKey, "no_registration", keyDescription}
	errSignature      = &refusal{ResultInvalidKey, "signature", keyDescription}
	errLimited        = &refusal{ResultRateLimited, "rate_limited", "too many requests"}
	errUnavailable    = &refusal{ResultUnavailable, "unavailable", "the receiver cannot decide now"}
)

// Issuers is the trusted-issuer directory (internal/shared/wim/trustedissuers.Directory, composed with
// Signals so a suspended or offboarding tenant's registrations still answer).
type Issuers interface {
	// Lookup returns the registration of (issuer, audience): wim.ErrIssuerUnavailable when the
	// directory cannot answer, any other error when there is none.
	Lookup(issuer, audience string) (wim.TrustedIssuer, error)
	// Keys returns the registration's current key set (which may not hold kid);
	// wim.ErrIssuerUnavailable when none can be had.
	Keys(reg wim.TrustedIssuer, kid string) (jwks.Set, error)
}

// Kills engages a kill in tenantID as actor and reads the agent's live receiver kill (KillService over
// kill.Service).
type Kills interface {
	Engage(ctx context.Context, tenantID string, actor kill.Actor, in kill.EngageInput) (kill.KillRecord, bool, error)
	// Held returns the id of a live (neither re-enabled nor expired) agent-scope kill that
	// ReceiverPrincipal engaged on agentID in tenantID, if there is one; kill.ErrUnavailable when it
	// cannot be read.
	Held(ctx context.Context, tenantID, agentID string) (killID string, held bool, err error)
}

// Receipts appends the receipt audit row of a verified SET in its registration's tenant
// (PostgresReceipts).
type Receipts interface {
	Append(ctx context.Context, tenantID string, payload map[string]string, at time.Time) error
}

// Config builds a Receiver. Issuers, Kills and Receipts are required.
type Config struct {
	Issuers    Issuers
	Kills      Kills
	Receipts   Receipts
	Logger     *slog.Logger
	Registerer prometheus.Registerer
	// Now overrides time.Now (tests).
	Now func() time.Time
}

// Receiver verifies pushed SETs and engages the kills they ask for. It is safe for concurrent use.
type Receiver struct {
	issuers  Issuers
	kills    Kills
	receipts Receipts
	logger   *slog.Logger
	now      func() time.Time
	limits   *limiter
	inflight chan struct{}
	sets     *prometheus.CounterVec
}

// New validates cfg and registers ssf_receiver_sets_total.
func New(cfg Config) (*Receiver, error) {
	if cfg.Issuers == nil || cfg.Kills == nil || cfg.Receipts == nil {
		return nil, errors.New("ssf: issuers, kills and receipts are required")
	}
	r := &Receiver{issuers: cfg.Issuers, kills: cfg.Kills, receipts: cfg.Receipts, logger: cfg.Logger, now: cfg.Now,
		limits: newLimiter(), inflight: make(chan struct{}, MaxInFlight)}
	if r.logger == nil {
		r.logger = slog.Default()
	}
	if r.now == nil {
		r.now = time.Now
	}
	r.sets = prometheus.NewCounterVec(prometheus.CounterOpts{Name: "ssf_receiver_sets_total",
		Help: "SSF receiver requests by result (engaged, replayed, held, ignored, unmapped, verification, invalid_request, invalid_key, rate_limited, unavailable)."},
		[]string{"result"})
	for _, result := range Results {
		r.sets.WithLabelValues(string(result))
	}
	if cfg.Registerer != nil {
		if err := cfg.Registerer.Register(r.sets); err != nil {
			return nil, err
		}
	}
	return r, nil
}

// NewHandler serves Route: 202 with no body for a SET it verified and acted on (engaged, replayed, held,
// ignored, unmapped, verification); 400 with the RFC 8935 error body for an invalid request or key
// (the transmitter must not retry); 429 or 503 with Retry-After and no body (the transmitter retries).
func NewHandler(r *Receiver) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		result, err := r.serve(req)
		r.sets.WithLabelValues(string(result)).Inc()
		var refused *refusal
		switch {
		case err == nil:
			w.WriteHeader(http.StatusAccepted)
		case errors.As(err, &refused) && refused.result == ResultRateLimited:
			w.Header().Set("Retry-After", "1")
			w.WriteHeader(http.StatusTooManyRequests)
		case errors.As(err, &refused) && (refused.result == ResultInvalidRequest || refused.result == ResultInvalidKey):
			if r.limits.allow("", r.now()) { // the log budget: beyond it a refusal is counted, not logged
				r.logger.WarnContext(req.Context(), "ssf.set_refused", "result", string(refused.result), "reason", refused.reason)
			}
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusBadRequest)
			_ = json.NewEncoder(w).Encode(map[string]string{"err": string(refused.result), "description": refused.description})
		default:
			w.Header().Set("Retry-After", "5")
			w.WriteHeader(http.StatusServiceUnavailable)
		}
	})
}

// serve reads and decides one request. Every step before the signature is bounded (16 KiB, one parse,
// in-memory maps, the directory's one JWKS fetch per 30 s per registration), so no bucket gates it.
func (r *Receiver) serve(req *http.Request) (Result, error) {
	now := r.now()
	media, _, err := mime.ParseMediaType(req.Header.Get("Content-Type"))
	if err != nil || media != secEventType {
		return ResultInvalidRequest, errContentType
	}
	body, err := io.ReadAll(io.LimitReader(req.Body, MaxBody+1))
	raw := strings.TrimSpace(string(body))
	if err != nil || raw == "" || len(body) > MaxBody {
		return ResultInvalidRequest, errBody
	}
	return r.Receive(context.WithoutCancel(req.Context()), raw, now)
}

// Receive verifies one compact SET and acts on it at now.
func (r *Receiver) Receive(ctx context.Context, raw string, now time.Time) (Result, error) {
	set, err := Parse(raw)
	if err != nil {
		return resultOf(err), err
	}
	if !set.fresh(now) {
		return ResultInvalidRequest, errStale
	}
	reg, err := r.issuers.Lookup(set.Issuer, set.Audience)
	if errors.Is(err, wim.ErrIssuerUnavailable) {
		return r.unavailable(ctx, "directory", "")
	}
	if err != nil {
		return ResultInvalidKey, errNoRegistration // answered like a bad signature
	}
	keys, err := r.issuers.Keys(reg, set.kid)
	if err != nil {
		return r.unavailable(ctx, "keys", reg.ID)
	}
	if !keys.Has(set.kid) {
		// A key published after the directory's last fetch: the transmitter retries until the next
		// fetch (at most one per 30 s) brings it in. Says the pair is registered, never the tenant.
		return r.unavailable(ctx, "kid", reg.ID)
	}
	if keys.Verify(set.alg, set.kid, set.signingInput, set.signature, jwks.VerifyOptions{Algs: algs}) != nil {
		return ResultInvalidKey, errSignature
	}
	if !r.limits.allow(reg.ID, now) {
		return ResultRateLimited, errLimited
	}
	return r.act(ctx, reg, set, now)
}

// act decides a verified SET: a verification event is receipted; a revoking event on a mapped agent
// engages the agent's kill, unless the agent holds a live kill of the receiver (receipted as held), and
// is receipted; another event on a mapped agent is receipted as ignored; an event whose subject maps to
// no agent of the registration is counted only (it names none of the tenant's agents). A revoking event
// without a subject is invalid. At most MaxInFlight SETs are acted on at once.
func (r *Receiver) act(ctx context.Context, reg wim.TrustedIssuer, set SET, now time.Time) (Result, error) {
	select {
	case r.inflight <- struct{}{}:
		defer func() { <-r.inflight }()
	default:
		return r.unavailable(ctx, "busy", reg.ID)
	}
	event, revokes := set.Classify()
	if set.EventType == EventVerification {
		return r.receipt(ctx, reg, set, event, ResultVerification, "", now)
	}
	value, present := set.Subject(reg.Issuer)
	if !present && revokes {
		return ResultInvalidRequest, errNoSubject
	}
	agentID := ""
	if value != "" {
		agentID = reg.Subjects[value]
	}
	if agentID == "" {
		return ResultUnmapped, nil
	}
	if !revokes {
		return r.receipt(ctx, reg, set, event, ResultIgnored, "", now)
	}
	hctx, hcancel := context.WithTimeout(ctx, heldTimeout)
	heldID, held, err := r.kills.Held(hctx, reg.TenantID, agentID)
	hcancel()
	if err != nil {
		return r.unavailable(ctx, "held_read", reg.ID)
	}
	if held {
		// One live receiver kill per agent: the further events of one IdP disable (session, account,
		// credential) are receipted against it, so one disable needs one recovery.
		return r.receipt(ctx, reg, set, event, ResultHeld, heldID, now)
	}
	key := Key(reg.ID, set.signingInput)
	actor, err := receiverActor(key)
	if err != nil {
		return r.unavailable(ctx, "actor", reg.ID)
	}
	ectx, cancel := context.WithTimeout(ctx, engageTimeout)
	defer cancel()
	scope, scopeID, reason := string(kill.ScopeAgent), agentID, "ssf:"+event
	record, created, err := r.kills.Engage(ectx, reg.TenantID, actor, kill.EngageInput{Scope: &scope, ScopeID: &scopeID, Reason: &reason})
	result := ResultEngaged
	switch {
	case errors.Is(err, kill.ErrConflict):
		// The key is this SET's own: the same SET was acted on before, while the registration mapped
		// the subject to another agent. That kill stands.
		result = ResultReplayed
	case err != nil:
		return r.unavailable(ctx, "engage", reg.ID)
	case !created:
		result = ResultReplayed
	case record.Scope != kill.ScopeAgent || record.ScopeID != agentID:
		return r.unavailable(ctx, "engaged_scope", reg.ID)
	}
	killID := kill.KillID(reg.TenantID, key)
	r.logger.InfoContext(ctx, "ssf.kill_engaged", "trusted_issuer_id", reg.ID, "event", event,
		"kill_id_sha256", kill.IDDigest(killID), "replayed", result == ResultReplayed)
	return r.receipt(ctx, reg, set, event, result, killID, now)
}

// receipt appends the SET's receipt row in the registration's tenant and answers result. A row that
// cannot be written is unavailable (503): the transmitter retries, and a retried kill replays or is held.
func (r *Receiver) receipt(ctx context.Context, reg wim.TrustedIssuer, set SET, event string, result Result, killID string, now time.Time) (Result, error) {
	payload := map[string]string{"event": event, "result": string(result), "trusted_issuer_id_sha256": digest(reg.ID),
		"jti_sha256": digest(set.JTI), "set_sha256": digest(set.signingInput)}
	if killID != "" {
		payload["kill_id_sha256"] = kill.IDDigest(killID)
	}
	rctx, cancel := context.WithTimeout(ctx, receiptTimeout)
	defer cancel()
	if err := r.receipts.Append(rctx, reg.TenantID, payload, now); err != nil {
		return r.unavailable(ctx, "receipt", reg.ID)
	}
	return result, nil
}

// unverifiedStages are the unavailable stages reached before the signature: anyone who knows a registered
// (iss, aud) pair can reach them (any unknown kid answers kid), so their log line draws on the global log
// budget, as a refusal's does. The later stages need a verified SET and are always
// logged.
var unverifiedStages = map[string]bool{"directory": true, "keys": true, "kid": true}

// unavailable logs the stage that could not decide (and the registration id, never a token, claim or
// subject) and answers 503. The line of a stage before the signature is within the log budget; beyond it
// the request is counted, not logged.
func (r *Receiver) unavailable(ctx context.Context, stage, registrationID string) (Result, error) {
	if !unverifiedStages[stage] || r.limits.allow("", r.now()) {
		r.logger.ErrorContext(ctx, "ssf.receiver_unavailable", "stage", stage, "trusted_issuer_id", registrationID)
	}
	return ResultUnavailable, errUnavailable
}

// resultOf is a refusal's result (unavailable for any other error).
func resultOf(err error) Result {
	var refused *refusal
	if errors.As(err, &refused) {
		return refused.result
	}
	return ResultUnavailable
}

// receiverActor is the receiver's kill service actor for one kill: ReceiverPrincipal with role
// operator, a fresh request id, trace and span, and the kill's idempotency key.
func receiverActor(key string) (kill.Actor, error) {
	requestID, err := types.NewUUIDv7()
	if err != nil {
		return kill.Actor{}, err
	}
	var ids [24]byte
	if _, err = rand.Read(ids[:]); err != nil {
		return kill.Actor{}, err
	}
	ids[15], ids[23] = ids[15]|1, ids[23]|1 // never the all-zero trace or span id
	return kill.Actor{PrincipalID: ReceiverPrincipal, Role: receiverRole, RequestID: requestID,
		TraceID: hex.EncodeToString(ids[:16]), SpanID: hex.EncodeToString(ids[16:]), IdempotencyKey: key}, nil
}

// KillService adapts the kill service to Kills: Engage binds tenantID and actor to ctx and engages; Held
// reads kill_records over DB in a read-only transaction bound to tenantID.
type KillService struct {
	Service *kill.Service
	DB      *sql.DB
}

// heldQuery selects one live agent-scope kill of ReceiverPrincipal on an agent. RLS binds the rows to the
// transaction's tenant; the query names the tenant too.
const heldQuery = `SELECT id::text FROM kill_records WHERE tenant_id = $1::uuid AND scope = 'agent' AND scope_id = $2
	AND actor_principal_id = $3::uuid AND reenabled_at IS NULL AND (expires_at IS NULL OR expires_at > now()) ORDER BY id LIMIT 1`

// Engage implements Kills. A tenant id that cannot be bound is kill.ErrUnavailable.
func (k KillService) Engage(ctx context.Context, tenantID string, actor kill.Actor, in kill.EngageInput) (kill.KillRecord, bool, error) {
	bound, err := tenancy.WithTenant(ctx, tenantID)
	if err != nil || k.Service == nil {
		return kill.KillRecord{}, false, kill.ErrUnavailable
	}
	return k.Service.Engage(kill.WithActor(bound, actor), in)
}

// Held implements Kills. Any failure to read is kill.ErrUnavailable.
func (k KillService) Held(ctx context.Context, tenantID, agentID string) (string, bool, error) {
	bound, err := tenancy.WithTenant(ctx, tenantID)
	if err != nil || k.DB == nil {
		return "", false, kill.ErrUnavailable
	}
	tx, err := k.DB.BeginTx(bound, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return "", false, kill.ErrUnavailable
	}
	defer func() { _ = tx.Rollback() }()
	if err = tenancy.BindTx(bound, tx); err != nil {
		return "", false, kill.ErrUnavailable
	}
	var id string
	switch err = tx.QueryRowContext(bound, heldQuery, tenantID, agentID, ReceiverPrincipal).Scan(&id); {
	case errors.Is(err, sql.ErrNoRows):
		return "", false, nil
	case err != nil:
		return "", false, kill.ErrUnavailable
	}
	return id, true, nil
}

// PostgresReceipts writes receipt rows to audit_events under tenant RLS.
type PostgresReceipts struct{ DB *sql.DB }

// Append implements Receipts: one ssf.receive row (actor service:ssf-receiver, resource trusted_issuer,
// outcome success) in its own transaction bound to tenantID. Payload values are strings without raw
// ids (audit_crypto.payload_safe).
func (p PostgresReceipts) Append(ctx context.Context, tenantID string, payload map[string]string, at time.Time) error {
	ctx, err := tenancy.WithTenant(ctx, tenantID)
	if p.DB == nil || err != nil {
		return errUnavailable
	}
	raw, err := json.Marshal(payload)
	if err != nil {
		return errUnavailable
	}
	requestID, err := types.NewUUIDv7()
	if err != nil {
		return errUnavailable
	}
	var trace [16]byte
	if _, err = rand.Read(trace[:]); err != nil {
		return errUnavailable
	}
	trace[15] |= 1
	tx, err := p.DB.BeginTx(ctx, nil)
	if err != nil {
		return errUnavailable
	}
	defer func() { _ = tx.Rollback() }()
	if err = tenancy.BindTx(ctx, tx); err != nil {
		return errUnavailable
	}
	if _, err = (audit.AuditWriter{}).AppendTx(ctx, tx, audit.Event{TenantID: tenantID, OccurredAt: at.UTC(),
		Actor: receiptActor, Action: actionReceive, Resource: receiptResource, Outcome: "success", RequestID: requestID,
		TraceID: hex.EncodeToString(trace[:]), PolicyBundle: rbac.BundleID(), Payload: raw}); err != nil {
		return errUnavailable
	}
	if err = tx.Commit(); err != nil {
		return errUnavailable
	}
	return nil
}

// limiter is the receiver's token buckets: "" is the global bucket (the refusal log budget), any other
// key a registration's.
type limiter struct {
	mu      sync.Mutex
	buckets map[string]*bucket
}

type bucket struct {
	tokens float64
	last   time.Time
}

func newLimiter() *limiter { return &limiter{buckets: map[string]*bucket{}} }

// allow takes one token from key's bucket at now.
func (l *limiter) allow(key string, now time.Time) bool {
	rate, burst := float64(IssuerRate), float64(IssuerBurst)
	if key == "" {
		rate, burst = GlobalRate, GlobalBurst
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	b, ok := l.buckets[key]
	if !ok {
		b = &bucket{tokens: burst, last: now}
		l.buckets[key] = b
	}
	if elapsed := now.Sub(b.last).Seconds(); elapsed > 0 {
		b.tokens = min(burst, b.tokens+elapsed*rate)
		b.last = now
	}
	if b.tokens < 1 {
		return false
	}
	b.tokens--
	return true
}
