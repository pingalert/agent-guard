package sod

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	platformv1 "github.com/pingalert/agent-guard/gen/go/platform/v1"
	"github.com/pingalert/agent-guard/internal/shared/audit"
	"github.com/pingalert/agent-guard/internal/shared/contracts"
	"github.com/pingalert/agent-guard/internal/shared/edition"
	"github.com/pingalert/agent-guard/internal/shared/events"
	"github.com/pingalert/agent-guard/internal/shared/rbac"
	"github.com/pingalert/agent-guard/internal/shared/storage/object"
	"github.com/pingalert/agent-guard/internal/shared/tenancy"
	"github.com/pingalert/agent-guard/internal/shared/types"
	"github.com/lib/pq"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/types/known/structpb"
)

const (
	eventSource = "urn:pingalert:agentguard:agp:change-requests"
	eventSchema = "https://schemas.agentguard.pingalert.io/v1/change-request-event.json"

	EventRequested = "agp.change.requested"
	EventApproved  = "agp.change.approved"
	EventRejected  = "agp.change.rejected"
	EventExpired   = "agp.change.expired"
	EventExecuted  = "agp.change.executed"

	// ActionChainReset audits a security-lead approval that starts a new break-glass chain.
	ActionChainReset = "break_glass.chain_reset"

	resourceKind    = "change_request"
	envelopePurpose = "agp.maker-checker"
	// envelopeCapability is the reviewed RBAC capability the audit envelope names (SoD reuses
	// the P0 matrix rather than forking it; the role-pair matrix is the authorization).
	envelopeCapability = "agent.manage"

	// DefaultTimeout is the decision window of a ChangeRequest.
	DefaultTimeout = 72 * time.Hour
	// MaxGrantWindow bounds one break-glass grant.
	MaxGrantWindow = 7 * 24 * time.Hour
	maxReasonBytes = 1024
	listLimit      = 200

	// servicePrincipal is the fixed principal of workflow-originated transitions.
	servicePrincipal = "00000000-0000-7000-8000-000000004172"
)

// readActions may read change requests: whoever manages agents or reads the audit record,
// the change-approver (what it decides) and the security lead (the break-glass grants it may approve
// beyond the cap). reviewer and adjudicator hold none of them.
var readActions = []string{rbac.AgentManage, rbac.AuditRead, rbac.ChangeRequestDecide, rbac.BreakGlassApproveBeyondCap}

// mayRead reports whether role holds one of readActions.
func mayRead(role string) bool {
	for _, action := range readActions {
		if rbac.Allowed(role, action) {
			return true
		}
	}
	return false
}

// Workflows starts and signals the MakerCheckerWorkflow (internal/exec/temporal/sod Client).
type Workflows interface {
	StartChange(ctx context.Context, tenantID, changeID string, timeout time.Duration) error
	SignalChange(ctx context.Context, tenantID, changeID, decision string) error
}

// Executor applies one approved change through the target's public contract (P3 kill
// recovery HTTP). It never executes a tool.
type Executor interface {
	Execute(ctx context.Context, change ChangeRequest) error
}

// Option configures a Service.
type Option func(*Service)

func WithClock(now func() time.Time) Option { return func(s *Service) { s.now = now } }

func WithIDs(ids func() (string, error)) Option { return func(s *Service) { s.ids = ids } }

// WithPack supplies the agp.identity AND exec.temporal check; without it every call is 404.
func WithPack(enabled func(context.Context) bool) Option {
	return func(s *Service) { s.pack = enabled }
}

// WithObjects supplies the P0 ObjectStore for the immutable evidence objects (required for
// decisions: without it a decision is 503).
func WithObjects(store object.ObjectStore) Option { return func(s *Service) { s.objects = store } }

// WithKindAllowed supplies the licence seam: Create refuses a kind it does not allow with
// edition.Required(edition.OversightMakerChecker), after the kind check and before payload validation and the
// database. Without it (nil) every kind is allowed.
func WithKindAllowed(allowed func(Kind) bool) Option {
	return func(s *Service) { s.kindAllowed = allowed }
}

// WithWorkflows supplies the Temporal wait (required for writes).
func WithWorkflows(w Workflows) Option { return func(s *Service) { s.workflows = w } }

// WithCapConfig supplies the break-glass cap (values-fragments/maker-checker.yaml). Without
// it the configuration is invalid and every grant on an active chain needs security-lead.
func WithCapConfig(cfg CapConfig) Option { return func(s *Service) { s.cap = cfg } }

// WithPolicy supplies policies/governance/maker_checker.rego; both it and the Go matrix must
// allow a decision. Without it decisions are 503 (fail closed).
func WithPolicy(p *Policy) Option { return func(s *Service) { s.policy = p } }

// WithExecutor supplies the executor of one kind (kill_recovery).
func WithExecutor(kind Kind, e Executor) Option {
	return func(s *Service) {
		if s.executors == nil {
			s.executors = map[Kind]Executor{}
		}
		s.executors[kind] = e
	}
}

// OverlayPublisher publishes the policy version an approved policy_change with target
// policy_overlay names (internal/modules/governance/sod/policystudio implements it; this package
// imports nothing of it). It runs inside the execute transaction, before the change request's
// own execution update, and reports:
//
//   - published true: the version row is written; the change ends executed, in the same
//     transaction;
//   - published false, no error: the change was refused (the draft changed, no signing key,
//     ...). The publisher wrote nothing but its own refusal record, which is kept; the change
//     ends failed, in the same transaction;
//   - an error: the whole transaction is rolled back, so nothing the publisher wrote is kept,
//     and the change is recorded as failed in a transaction of its own.
//
// No outcome leaves a half-published version. (A savepoint would be the smaller mechanism,
// but an outbox event needs an audit row of the same top-level transaction id, which a row
// written inside a savepoint does not have.)
type OverlayPublisher interface {
	PublishOverlay(ctx context.Context, tx *sql.Tx, change ChangeRequest, at time.Time) (published bool, err error)
}

// OverlayDraftChecker is the optional second interface of an OverlayPublisher: it reports,
// inside the decision transaction, whether the draft a policy_overlay change request names
// exists. Approving a request whose draft is gone is refused (412 draft_missing) instead
// of approving a change that can only fail at execution.
type OverlayDraftChecker interface {
	DraftExists(ctx context.Context, tx *sql.Tx, change ChangeRequest) (bool, error)
}

// WithOverlayDraftChecker supplies the draft check to a service that decides change requests
// without executing them (control-api). A service with an OverlayPublisher that implements
// OverlayDraftChecker needs no separate checker.
func WithOverlayDraftChecker(c OverlayDraftChecker) Option { return func(s *Service) { s.drafts = c } }

// DraftCheckerConfigured reports whether approving a policy_overlay request is checked for its
// draft. A composition that serves the decision routes refuses to start without it.
func (s *Service) DraftCheckerConfigured() bool {
	if s.drafts != nil {
		return true
	}
	_, ok := s.overlays.(OverlayDraftChecker)
	return ok
}

// WithOverlayPublisher supplies the executor of policy_change target policy_overlay. Without
// it such a change ends execution_state=failed (fail closed) with its audit row.
func WithOverlayPublisher(p OverlayPublisher) Option { return func(s *Service) { s.overlays = p } }

// WithTimeout sets the decision window (1s..7d, whole seconds).
func WithTimeout(d time.Duration) Option { return func(s *Service) { s.timeout = d } }

func WithLogger(l *slog.Logger) Option { return func(s *Service) { s.logger = l } }

// Service owns ChangeRequest state. HTTP handlers never wait on humans.
type Service struct {
	db        *sql.DB
	now       func() time.Time
	ids       func() (string, error)
	pack      func(context.Context) bool
	objects   object.ObjectStore
	workflows Workflows
	cap       CapConfig
	policy    *Policy
	executors map[Kind]Executor
	overlays  OverlayPublisher
	drafts    OverlayDraftChecker
	timeout   time.Duration
	logger    *slog.Logger
	audit     audit.AuditWriter
	outbox    events.OutboxWriter
	// kindAllowed is the licence seam of the enterprise kinds; nil allows every kind.
	kindAllowed func(Kind) bool
	// roleMappings and bootstrapGroup serve the role_mapping kind (WithRoleMappings; role_mapping.go).
	roleMappings   RoleMappings
	bootstrapGroup string
}

func NewService(db *sql.DB, opts ...Option) *Service {
	s := &Service{db: db, now: time.Now, ids: types.NewUUIDv7, timeout: DefaultTimeout, logger: slog.Default(),
		cap: CapConfig{ChainGapDays: DefaultChainGapDays}}
	for _, opt := range opts {
		opt(s)
	}
	return s
}

func (s *Service) enabled(ctx context.Context) bool { return s != nil && s.pack != nil && s.pack(ctx) }

func (s *Service) clock() time.Time { return s.now().UTC().Truncate(time.Microsecond) }

func validTimeout(d time.Duration) bool {
	return d >= time.Second && d <= 7*24*time.Hour && d%time.Second == 0
}

// authorize denies before any side effect: pack, identity, read action and key checks run
// before the database is reached. Role-pair rules are checked per operation.
func (s *Service) authorize(ctx context.Context, write bool) (tenancy.Scope, Actor, error) {
	if !s.enabled(ctx) {
		return tenancy.Scope{}, Actor{}, ErrNotFound
	}
	scope, ok := tenancy.FromContext(ctx)
	if !ok {
		return tenancy.Scope{}, Actor{}, ErrUnauthenticated
	}
	actor, ok := actorFrom(ctx)
	if !ok {
		return tenancy.Scope{}, Actor{}, ErrUnauthenticated
	}
	if !mayRead(actor.Role) {
		return tenancy.Scope{}, Actor{}, ErrForbidden
	}
	if write && (!safeKey.MatchString(actor.IdempotencyKey) || keyLeak.MatchString(actor.IdempotencyKey) || strings.HasPrefix(actor.IdempotencyKey, "sod-")) {
		return tenancy.Scope{}, Actor{}, ErrInvalid
	}
	if write && (s.workflows == nil || !validTimeout(s.timeout)) {
		return tenancy.Scope{}, Actor{}, ErrUnavailable
	}
	return scope, actor, nil
}

func (s *Service) begin(ctx context.Context, write bool, lockKeys ...string) (*sql.Tx, error) {
	if s.db == nil {
		return nil, ErrUnavailable
	}
	tx, err := s.db.BeginTx(ctx, &sql.TxOptions{ReadOnly: !write})
	if err != nil {
		return nil, ErrUnavailable
	}
	if err = tenancy.BindTx(ctx, tx); err != nil {
		_ = tx.Rollback()
		return nil, ErrUnavailable
	}
	for _, key := range lockKeys {
		if _, err = tx.ExecContext(ctx, "SELECT pg_advisory_xact_lock(hashtextextended($1, 0))", key); err != nil {
			_ = tx.Rollback()
			return nil, ErrUnavailable
		}
	}
	return tx, nil
}

// ---- payload validation --------------------------------------------------------------------

var (
	toolName    = regexp.MustCompile(`^[a-z][a-z0-9_-]*(\.[a-z][a-z0-9_-]*)+$`)
	shortToken  = regexp.MustCompile(`^[a-z][a-z0-9_.-]{0,63}$`)
	packName    = regexp.MustCompile(`^[a-z][a-z0-9_.-]{0,63}$`)
	killScopeRe = regexp.MustCompile(`^[a-z][a-z0-9_]{0,31}$`)
	scopeIDRe   = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9._:@/-]{0,127}$`)
	// summaryRe is a generated, closed-alphabet summary (counts and section names; never a
	// tenant's own text).
	summaryRe = regexp.MustCompile(`^[a-z0-9][a-z0-9 _.,:;+~-]{0,511}$`)
)

// Targets of a policy_change (the payload's "target").
const (
	// TargetHighConsequence is the operator-declared high_consequence flag of one tool version.
	TargetHighConsequence = "tool_high_consequence"
	// TargetPolicyOverlay is one Policy Studio draft, published as the tenant's next signed
	// policy version. The payload references the draft by digest and never
	// embeds it (the payload is at most 16 KiB).
	TargetPolicyOverlay = "policy_overlay"
)

// Actions of a policy_overlay change.
const (
	OverlayPublish  = "publish"
	OverlayRollback = "rollback"
)

// createRequest is the validated create input. renewal_of is reduced to its presence: the
// chain is always derived from the subject.
type createRequest struct {
	kind             Kind
	payload          map[string]any
	renewalOfPresent bool
	renewalOf        string // always empty: never read
}

func normalizeCreate(in CreateInput) createRequest {
	r := createRequest{renewalOfPresent: in.RenewalOf != nil}
	if in.Kind != nil {
		r.kind = *in.Kind
	}
	if in.Payload != nil {
		r.payload = *in.Payload
	}
	return r
}

type validated struct {
	subject   string
	payload   map[string]any
	digest    string
	grantEnds *time.Time
}

type fieldSpec map[string]string

// fields checks that p has exactly the keys of spec, each of its type, and returns the
// normalized values.
func fields(p map[string]any, spec fieldSpec) (map[string]any, bool) {
	if len(p) != len(spec) {
		return nil, false
	}
	out := map[string]any{}
	for key, kind := range spec {
		raw, ok := p[key]
		if !ok {
			return nil, false
		}
		switch kind {
		case "uuid":
			v, ok := raw.(string)
			if !ok || !types.Valid(types.PrincipalID(v)) {
				return nil, false
			}
			out[key] = v
		case "bool":
			v, ok := raw.(bool)
			if !ok {
				return nil, false
			}
			out[key] = v
		case "version":
			v, ok := raw.(float64)
			if !ok || v != float64(int64(v)) || v < 1 || v > 1<<30 {
				if n, isNum := raw.(json.Number); isNum {
					parsed, err := strconv.ParseInt(string(n), 10, 64)
					if err != nil || parsed < 1 || parsed > 1<<30 {
						return nil, false
					}
					out[key] = int(parsed)
					continue
				}
				if n, isInt := raw.(int); isInt && n >= 1 && n <= 1<<30 {
					out[key] = n
					continue
				}
				return nil, false
			}
			out[key] = int(v)
		case "count":
			// A whole number 0..2^30 (a version number that may be "none").
			n, ok := wholeNumber(raw)
			if !ok || n < 0 || n > 1<<30 {
				return nil, false
			}
			out[key] = n
		case "summary":
			v, ok := raw.(string)
			if !ok || !summaryRe.MatchString(v) || keyLeak.MatchString(v) {
				return nil, false
			}
			out[key] = v
		case "time":
			v, ok := raw.(string)
			if !ok {
				return nil, false
			}
			at, err := time.Parse(time.RFC3339Nano, v)
			if err != nil || at.Nanosecond()%1000 != 0 {
				return nil, false
			}
			out[key] = at.UTC().Format(time.RFC3339Nano)
		case "reason":
			v, ok := raw.(string)
			if !ok || strings.TrimSpace(v) == "" || len(v) > maxReasonBytes || keyLeak.MatchString(v) || audit.ScanSecrets(map[string]any{"v": v}) != nil {
				return nil, false
			}
			out[key] = v
		case "tool":
			v, ok := raw.(string)
			if !ok || len(v) > 128 || !toolName.MatchString(v) {
				return nil, false
			}
			out[key] = v
		case "token":
			v, ok := raw.(string)
			if !ok || !shortToken.MatchString(v) {
				return nil, false
			}
			out[key] = v
		case "pack":
			v, ok := raw.(string)
			if !ok || !packName.MatchString(v) {
				return nil, false
			}
			out[key] = v
		case "sha256":
			v, ok := raw.(string)
			if !ok || len(v) != 64 || strings.Trim(v, "0123456789abcdef") != "" {
				return nil, false
			}
			out[key] = v
		case "kill_scope":
			v, ok := raw.(string)
			if !ok || !killScopeRe.MatchString(v) {
				return nil, false
			}
			out[key] = v
		case "scope_id":
			v, ok := raw.(string)
			if !ok || !scopeIDRe.MatchString(v) || keyLeak.MatchString(v) {
				return nil, false
			}
			out[key] = v
		case "output_schema":
			v, ok := outputSchemaValue(raw)
			if !ok {
				return nil, false
			}
			out[key] = v
		case "sod_matrix":
			v, ok := tenantMatrixValue(raw)
			if !ok {
				return nil, false
			}
			out[key] = v
		case "role_mapping":
			v, ok := roleMappingDocumentValue(raw)
			if !ok {
				return nil, false
			}
			out[key] = v
		default:
			if v, ok, handled := trustedIssuerField(kind, raw); handled {
				if !ok {
					return nil, false
				}
				out[key] = v
				continue
			}
			if values, isEnum := strings.CutPrefix(kind, "enum:"); isEnum {
				v, ok := raw.(string)
				if !ok || !slices.Contains(strings.Split(values, "|"), v) {
					return nil, false
				}
				out[key] = v
				continue
			}
			return nil, false
		}
	}
	return out, true
}

// wholeNumber reads a JSON integer however the payload was decoded (float64 from the stored
// row, json.Number from the strict HTTP decoder, int from Go callers).
func wholeNumber(raw any) (int, bool) {
	switch v := raw.(type) {
	case float64:
		if v != float64(int64(v)) || v < -(1<<31) || v > 1<<31 {
			return 0, false
		}
		return int(v), true
	case json.Number:
		parsed, err := strconv.ParseInt(string(v), 10, 32)
		if err != nil || strconv.FormatInt(parsed, 10) != string(v) {
			return 0, false
		}
		return int(parsed), true
	case int:
		return v, true
	}
	return 0, false
}

// payloadDigest binds kind, subject and the canonical payload (json.Marshal sorts keys).
func payloadDigest(kind Kind, subject string, payload map[string]any) string {
	raw, _ := json.Marshal(payload)
	sum := sha256.Sum256([]byte("ent-harness/sod/payload/v1\n" + string(kind) + "\n" + subject + "\n" + string(raw)))
	return hex.EncodeToString(sum[:])
}

// validatePayload checks the kind's closed payload, derives the subject (the chain key for
// break-glass) and the digest.
func validatePayload(kind Kind, p map[string]any, now time.Time) (validated, error) {
	var (
		spec    fieldSpec
		subject func(map[string]any) string
	)
	switch kind {
	case KindPolicyChange:
		// Two closed targets. The payload's own target picks the spec; any other value, and
		// any mix of the two specs' fields, matches neither.
		if target, _ := p["target"].(string); target == TargetPolicyOverlay {
			spec = fieldSpec{"target": "enum:" + TargetPolicyOverlay, "action": "enum:" + OverlayPublish + "|" + OverlayRollback,
				"template_id": "token", "template_digest": "sha256", "draft_id": "uuid", "content_digest": "sha256",
				"base_version": "count", "source_version": "count", "summary": "summary"}
			subject = func(v map[string]any) string { return "policy-overlay:" + v["draft_id"].(string) }
			break
		}
		spec = fieldSpec{"target": "enum:" + TargetHighConsequence, "tool_name": "tool", "tool_version": "version", "high_consequence": "bool"}
		subject = func(v map[string]any) string {
			return "tool:" + v["tool_name"].(string) + "@" + strconv.Itoa(v["tool_version"].(int))
		}
	case KindBreakGlass:
		spec = fieldSpec{"target_type": "enum:agent|agent_version|tool", "target_id": "uuid", "reason": "reason", "expires_at": "time"}
		subject = func(v map[string]any) string { return v["target_type"].(string) + ":" + v["target_id"].(string) }
	case KindEntitlementProd:
		spec = fieldSpec{"pack": "pack", "enabled": "bool", "environment": "enum:prod-saas|dedicated|hybrid-control"}
		subject = func(v map[string]any) string {
			return "entitlement:" + v["pack"].(string) + "@" + v["environment"].(string)
		}
	case KindKillRecovery:
		spec = fieldSpec{"kill_id": "uuid", "scope": "kill_scope", "scope_id": "scope_id"}
		subject = func(v map[string]any) string { return "kill:" + v["kill_id"].(string) }
	case KindAuditAdmin:
		spec = fieldSpec{"action": "enum:retention_change|legal_hold_release|archive_export", "target": "token"}
		subject = func(v map[string]any) string { return "audit:" + v["action"].(string) + ":" + v["target"].(string) }
	case KindToolClassification:
		spec = fieldSpec{"tool_name": "tool", "tool_version": "version", "base_risk": "enum:low|medium|high",
			"reversibility": "enum:reversible|compensable|irreversible"}
		subject = func(v map[string]any) string {
			return "tool-class:" + v["tool_name"].(string) + "@" + strconv.Itoa(v["tool_version"].(int))
		}
	case KindTrustedIssuer:
		spec, subject = trustedIssuerSpec(p)
	case KindToolAttributes:
		spec = toolAttributesSpec
		subject = func(v map[string]any) string {
			return "tool-attrs:" + v["tool_name"].(string) + "@" + strconv.Itoa(v["tool_version"].(int))
		}
	case KindSoDMatrix:
		spec = sodMatrixSpec
		subject = func(map[string]any) string { return SoDMatrixSubject }
	case KindRoleMapping:
		spec = roleMappingSpec
		subject = func(map[string]any) string { return RoleMappingSubject }
	default:
		return validated{}, ErrInvalid
	}
	values, ok := fields(p, spec)
	if !ok {
		return validated{}, ErrInvalid
	}
	v := validated{subject: subject(values), payload: values}
	if len(v.subject) > 160 {
		return validated{}, ErrInvalid
	}
	if kind == KindPolicyChange && values["target"] == TargetPolicyOverlay {
		// A rollback names the earlier version it republishes; a publish names none.
		if source := values["source_version"].(int); (values["action"] == OverlayRollback) != (source >= 1) {
			return validated{}, ErrInvalid
		}
	}
	switch kind {
	case KindBreakGlass:
		expires, _ := time.Parse(time.RFC3339Nano, values["expires_at"].(string))
		if !expires.After(now) || expires.After(now.Add(MaxGrantWindow)) {
			return validated{}, ErrInvalid
		}
		v.grantEnds = &expires
		v.digest = payloadDigest(kind, v.subject, values)
	default:
		v.digest = payloadDigest(kind, v.subject, values)
	}
	return v, nil
}

// requestHash binds an idempotency key to the exact request by one principal.
func requestHash(operation, principalID string, body any) string {
	raw, _ := json.Marshal(map[string]any{"domain": "ent-harness/sod/request/v1", "op": operation,
		"principal": strings.ToLower(principalID), "body": body})
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}

func principalDigest(tenantID, principalID string) string {
	sum := sha256.Sum256([]byte("ent-harness/actor/v1:" + tenantID + ":" + strings.ToLower(principalID)))
	return "principal:" + hex.EncodeToString(sum[:])
}

// ---- store ---------------------------------------------------------------------------------

const selectColumns = `SELECT id::text, tenant_id::text, kind, subject, payload::text, payload_digest, maker_principal_id::text, maker_role,
	coalesce(checker_principal_id::text, ''), coalesce(checker_role, ''), state, execution_state, grant_expires_at, chain_reset,
	coalesce(evidence_ref, ''), coalesce(evidence_sha256, ''), created_at, expires_at, decided_at, executed_at FROM sod_change_requests`

type scanner interface{ Scan(...any) error }

func scanRow(sc scanner) (ChangeRequest, error) {
	var (
		r                             ChangeRequest
		payload, checker, checkerRole string
		evidenceRef, evidenceSHA      string
		grant, decided, executed      sql.NullTime
	)
	err := sc.Scan(&r.ID, &r.TenantID, &r.Kind, &r.Subject, &payload, &r.PayloadDigest, &r.MakerPrincipalID, &r.MakerRole,
		&checker, &checkerRole, &r.State, &r.ExecutionState, &grant, &r.ChainReset, &evidenceRef, &evidenceSHA, &r.CreatedAt,
		&r.ExpiresAt, &decided, &executed)
	if errors.Is(err, sql.ErrNoRows) {
		return ChangeRequest{}, ErrNotFound
	}
	if err != nil {
		return ChangeRequest{}, err
	}
	if err = json.Unmarshal([]byte(payload), &r.Payload); err != nil {
		return ChangeRequest{}, err
	}
	if checker != "" {
		r.CheckerPrincipalID, r.CheckerRole = &checker, &checkerRole
	}
	if evidenceRef != "" {
		r.EvidenceRef, r.EvidenceSHA256 = &evidenceRef, &evidenceSHA
	}
	r.CreatedAt, r.ExpiresAt = r.CreatedAt.UTC(), r.ExpiresAt.UTC()
	for _, pair := range []struct {
		in  sql.NullTime
		out **time.Time
	}{{grant, &r.GrantExpiresAt}, {decided, &r.DecidedAt}, {executed, &r.ExecutedAt}} {
		if pair.in.Valid {
			at := pair.in.Time.UTC()
			*pair.out = &at
		}
	}
	return r, nil
}

func rowByID(ctx context.Context, tx *sql.Tx, id string, lock bool) (ChangeRequest, error) {
	if !types.Valid(types.PrincipalID(id)) {
		return ChangeRequest{}, ErrNotFound
	}
	query := selectColumns + ` WHERE id = $1::uuid`
	if lock {
		query += ` FOR UPDATE`
	}
	return scanRow(tx.QueryRowContext(ctx, query, id))
}

func rowByKey(ctx context.Context, tx *sql.Tx, key string) (ChangeRequest, error) {
	return scanRow(tx.QueryRowContext(ctx, selectColumns+` WHERE idempotency_key = $1`, key))
}

// subjectGrants are the earlier approved break-glass grants of one subject (the chain is
// derived from these alone).
func subjectGrants(ctx context.Context, tx *sql.Tx, subject, exclude string) ([]Grant, error) {
	rows, err := tx.QueryContext(ctx, `SELECT decided_at, grant_expires_at, chain_reset FROM sod_change_requests
		WHERE kind = 'break_glass' AND subject = $1 AND state = 'approved' AND id <> $2::uuid ORDER BY decided_at, id`, subject, exclude)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Grant
	for rows.Next() {
		var g Grant
		if err = rows.Scan(&g.Start, &g.End, &g.Reset); err != nil {
			return nil, err
		}
		out = append(out, g)
	}
	return out, rows.Err()
}

func exactlyOne(result sql.Result, err error) error {
	if err != nil {
		return err
	}
	n, err := result.RowsAffected()
	if err != nil {
		return err
	}
	if n != 1 {
		return ErrPrecondition
	}
	return nil
}

func eventForKey(ctx context.Context, tx *sql.Tx, key string) (eventType, hash string, found bool, err error) {
	var gotHash sql.NullString
	err = tx.QueryRowContext(ctx, `SELECT event_type, payload->'data'->>'request_sha256' FROM outbox_events WHERE idempotency_key = $1`, key).
		Scan(&eventType, &gotHash)
	if errors.Is(err, sql.ErrNoRows) {
		return "", "", false, nil
	}
	if err != nil {
		return "", "", false, err
	}
	return eventType, gotHash.String, true, nil
}

func replay(ctx context.Context, tx *sql.Tx, key, eventType, hash string) (bool, error) {
	gotType, gotHash, found, err := eventForKey(ctx, tx, key)
	if err != nil {
		return false, ErrUnavailable
	}
	if !found {
		return false, nil
	}
	if gotType != eventType || gotHash != hash {
		return false, ErrConflict
	}
	return true, nil
}

// ---- HTTP operations -----------------------------------------------------------------------

// Create records a pending ChangeRequest by its maker and starts the Temporal wait.
func (s *Service) Create(ctx context.Context, in CreateInput) (ChangeRequest, error) {
	scope, actor, err := s.authorize(ctx, true)
	if err != nil {
		return ChangeRequest{}, err
	}
	req := normalizeCreate(in)
	if !validKind(req.kind) || req.payload == nil {
		return ChangeRequest{}, ErrInvalid
	}
	if s.kindAllowed != nil && !s.kindAllowed(req.kind) {
		return ChangeRequest{}, edition.Required(edition.OversightMakerChecker)
	}
	now := s.clock()
	v, err := validatePayload(req.kind, req.payload, now)
	if err != nil {
		return ChangeRequest{}, err
	}
	hash := requestHash("create", actor.PrincipalID, map[string]any{"kind": req.kind, "payload": v.payload})
	tx, err := s.begin(ctx, true, scope.TenantID+":sod:"+actor.IdempotencyKey)
	if err != nil {
		return ChangeRequest{}, err
	}
	defer tx.Rollback()
	if done, err := replay(ctx, tx, actor.IdempotencyKey, EventRequested, hash); err != nil || done {
		if err != nil {
			return ChangeRequest{}, err
		}
		stored, err := rowByKey(ctx, tx, actor.IdempotencyKey)
		if err != nil {
			return ChangeRequest{}, storeErr(err)
		}
		return s.viewAndCommit(ctx, tx, scope.TenantID, nil, stored)
	}
	// a key already recorded as a checker's approval is never reused to file (409).
	if _, found, kerr := s.approvalByKey(ctx, tx, scope.TenantID, actor.IdempotencyKey); kerr != nil {
		return ChangeRequest{}, kerr
	} else if found {
		return ChangeRequest{}, ErrConflict
	}
	// the tenant's effective matrix (the floor when it has none); an unreadable one refuses.
	m, err := s.tenantMatrix(ctx, tx, scope.TenantID)
	if err != nil {
		return ChangeRequest{}, err
	}
	// The maker's role must be in the kind's floor allowlist (auditor and security-lead never make), then in
	// the tenant's row.
	if err = CheckMaker(req.kind, Party{PrincipalID: actor.PrincipalID, Role: actor.Role}); err == nil {
		err = m.AllowMaker(req.kind, actor.Role)
	}
	if err != nil {
		return ChangeRequest{}, s.deny(ctx, tx, scope, actor, now, m, req.kind, err)
	}
	if req.kind == KindSoDMatrix {
		if err = sodMatrixOpen(m, v.payload); err != nil {
			return ChangeRequest{}, s.deny(ctx, tx, scope, actor, now, m, req.kind, err)
		}
	}
	// a role_mapping change must pass the lockout guard and name the tenant's latest revision.
	if req.kind == KindRoleMapping {
		if err = s.checkRoleMapping(ctx, tx, scope.TenantID, v.payload); err != nil {
			return ChangeRequest{}, s.deny(ctx, tx, scope, actor, now, m, req.kind, err)
		}
	}
	if req.kind == KindToolClassification {
		if _, err = classificationOpen(ctx, tx, v.payload); err != nil {
			return ChangeRequest{}, s.deny(ctx, tx, scope, actor, now, m, req.kind, err)
		}
	}
	if req.kind == KindTrustedIssuer {
		if !trustedIssuerAudienceOwn(scope.TenantID, v.payload) {
			return ChangeRequest{}, ErrInvalid
		}
		if err = trustedIssuerOpen(ctx, tx, scope.TenantID, v.payload); err != nil {
			return ChangeRequest{}, s.deny(ctx, tx, scope, actor, now, m, req.kind, err)
		}
	}
	if req.kind == KindToolAttributes {
		if _, err = toolAttributesOpen(ctx, tx, scope.TenantID, v.payload); err != nil {
			return ChangeRequest{}, s.deny(ctx, tx, scope, actor, now, m, req.kind, err)
		}
	}
	id, err := s.ids()
	if err != nil || !types.Valid(types.PrincipalID(id)) {
		return ChangeRequest{}, ErrUnavailable
	}
	r := ChangeRequest{ID: id, TenantID: scope.TenantID, Kind: req.kind, Subject: v.subject, Payload: v.payload, PayloadDigest: v.digest,
		MakerPrincipalID: actor.PrincipalID, MakerRole: actor.Role, State: StatePending, ExecutionState: ExecWaiting,
		GrantExpiresAt: v.grantEnds, CreatedAt: now, ExpiresAt: now.Add(s.timeout)}
	payload, _ := json.Marshal(r.Payload)
	if _, err = tx.ExecContext(ctx, `INSERT INTO sod_change_requests (id, tenant_id, kind, subject, payload, payload_digest, maker_principal_id,
		maker_role, state, execution_state, grant_expires_at, created_at, expires_at, idempotency_key, request_sha256)
		VALUES ($1,$2,$3,$4,$5::jsonb,$6,$7,$8,'pending','waiting',$9,$10,$11,$12,$13)`,
		r.ID, r.TenantID, string(r.Kind), r.Subject, string(payload), r.PayloadDigest, r.MakerPrincipalID, r.MakerRole, r.GrantExpiresAt,
		r.CreatedAt, r.ExpiresAt, actor.IdempotencyKey, hash); err != nil {
		return ChangeRequest{}, storeErr(err)
	}
	data := bindMatrix(changeData(r), m, req.kind)
	data["request_sha256"] = hash
	// renewal_of is never read: only its presence is audited.
	data["renewal_of_present"] = strconv.FormatBool(req.renewalOfPresent)
	if err = s.emit(ctx, tx, scope, actor, now, "agp.change.request", id, id, EventRequested, data); err != nil {
		return ChangeRequest{}, err
	}
	// The view's facts are read before the workflow starts, so a refused read starts nothing. A request filed in
	// this transaction has no recorded approvals: only its base document is read.
	facts, err := s.readViewFacts(ctx, tx, scope.TenantID, []ChangeRequest{r}, false)
	if err != nil {
		return ChangeRequest{}, err
	}
	if err = s.workflows.StartChange(ctx, scope.TenantID, id, s.timeout); err != nil {
		return ChangeRequest{}, ErrUnavailable
	}
	created := []ChangeRequest{r}
	applyViews(created, m, facts)
	return created[0], commit(tx)
}

// Get is one request's view, for callers inside the platform; the API's single read is Detail.
func (s *Service) Get(ctx context.Context, id string) (ChangeRequest, error) {
	scope, _, err := s.authorize(ctx, false)
	if err != nil {
		return ChangeRequest{}, err
	}
	tx, err := s.begin(ctx, false)
	if err != nil {
		return ChangeRequest{}, err
	}
	defer tx.Rollback()
	r, err := rowByID(ctx, tx, id, false)
	if err != nil {
		return ChangeRequest{}, storeErr(err)
	}
	return s.viewAndCommit(ctx, tx, scope.TenantID, nil, r)
}

// Detail is the single read: the view, what the change replaces and the names of who and what it names
// (review.go), read in one tenant-bound transaction after the same authorization as Get. Any read error refuses
// (ErrUnavailable).
func (s *Service) Detail(ctx context.Context, id string) (ChangeRequestDetail, error) {
	scope, _, err := s.authorize(ctx, false)
	if err != nil {
		return ChangeRequestDetail{}, err
	}
	tx, err := s.begin(ctx, false)
	if err != nil {
		return ChangeRequestDetail{}, err
	}
	defer tx.Rollback()
	r, err := rowByID(ctx, tx, id, false)
	if err != nil {
		return ChangeRequestDetail{}, storeErr(err)
	}
	rs := []ChangeRequest{r}
	if err = s.withViews(ctx, tx, scope.TenantID, nil, rs); err != nil {
		return ChangeRequestDetail{}, err
	}
	out := ChangeRequestDetail{ChangeRequest: rs[0]}
	if out.Review, err = s.review(ctx, tx, scope.TenantID, rs[0]); err != nil {
		return ChangeRequestDetail{}, err
	}
	if out.Names, err = s.names(ctx, tx, scope.TenantID, rs, out.Review); err != nil {
		return ChangeRequestDetail{}, err
	}
	return out, commit(tx)
}

// viewFacts are the reads behind the view fields of a set of change requests: the checkers recorded per
// request and the stored role mappings per base revision.
type viewFacts struct {
	approvers map[string][]string
	bases     map[int64]json.RawMessage
}

// readViewFacts reads the view facts of rs in the caller's tenant-bound transaction: one read of the recorded
// approvals of every request in rs (skipped when recorded is false: a request filed in this transaction has none)
// and at most one read of the tenant's stored mappings at the role_mapping requests' base revisions. Any read
// error refuses (ErrUnavailable).
func (s *Service) readViewFacts(ctx context.Context, tx *sql.Tx, tenantID string, rs []ChangeRequest, recorded bool) (viewFacts, error) {
	facts := viewFacts{approvers: map[string][]string{}}
	ids, revisions := make([]string, 0, len(rs)), []int64{}
	for _, r := range rs {
		ids = append(ids, r.ID)
		if base, ok := roleMappingBase(r); ok && base > 0 && !slices.Contains(revisions, base) {
			revisions = append(revisions, base)
		}
	}
	var err error
	if recorded && len(ids) > 0 {
		if facts.approvers, err = s.approversOf(ctx, tx, tenantID, ids); err != nil {
			return viewFacts{}, err
		}
	}
	if facts.bases, err = s.baseDocuments(ctx, tx, tenantID, revisions); err != nil {
		return viewFacts{}, err
	}
	return facts, nil
}

// applyViews sets the view fields of rs from facts and m (the tenant's effective matrix): approvals_required,
// approver_principal_ids (never null) and, on role_mapping only, base_document (null when the base revision is 0
// or not the tenant's). It reads nothing.
func applyViews(rs []ChangeRequest, m Matrix, facts viewFacts) {
	for i := range rs {
		r := &rs[i]
		r.ApproverPrincipalIDs = append([]string{}, facts.approvers[r.ID]...)
		r.ApprovalsRequired = m.Required(r.Kind)
		r.BaseDocument = nil
		if r.Kind == KindRoleMapping {
			r.BaseDocument = json.RawMessage("null")
			if base, ok := roleMappingBase(*r); ok && facts.bases[base] != nil {
				r.BaseDocument = facts.bases[base]
			}
		}
	}
}

// withViews reads the view facts of rs and applies them under m (the tenant's effective matrix, read here when m
// is nil). Any read error refuses (ErrUnavailable).
func (s *Service) withViews(ctx context.Context, tx *sql.Tx, tenantID string, m *Matrix, rs []ChangeRequest) error {
	if len(rs) == 0 {
		return nil
	}
	if m == nil {
		read, err := s.tenantMatrix(ctx, tx, tenantID)
		if err != nil {
			return err
		}
		m = &read
	}
	facts, err := s.readViewFacts(ctx, tx, tenantID, rs, true)
	if err != nil {
		return err
	}
	applyViews(rs, *m, facts)
	return nil
}

// viewAndCommit fills r's view fields (withViews) and commits the transaction.
func (s *Service) viewAndCommit(ctx context.Context, tx *sql.Tx, tenantID string, m *Matrix, r ChangeRequest) (ChangeRequest, error) {
	rs := []ChangeRequest{r}
	if err := s.withViews(ctx, tx, tenantID, m, rs); err != nil {
		return ChangeRequest{}, err
	}
	return rs[0], commit(tx)
}

// List is the auditor-visible inbox: every request of the tenant (optionally one state and
// kind), oldest first, with the names of who and what the page names (review.go).
func (s *Service) List(ctx context.Context, state string, kind Kind) (ChangeRequestPage, error) {
	scope, _, err := s.authorize(ctx, false)
	if err != nil {
		return ChangeRequestPage{}, err
	}
	if !slices.Contains([]string{"", StatePending, StateApproved, StateRejected, StateExpired}, state) || (kind != "" && !validKind(kind)) {
		return ChangeRequestPage{}, ErrInvalid
	}
	tx, err := s.begin(ctx, false)
	if err != nil {
		return ChangeRequestPage{}, err
	}
	defer tx.Rollback()
	items, err := func() ([]ChangeRequest, error) {
		rows, err := tx.QueryContext(ctx, selectColumns+` WHERE ($2 = '' OR state = $2) AND ($3 = '' OR kind = $3) ORDER BY created_at, id LIMIT $1`,
			listLimit, state, string(kind))
		if err != nil {
			return nil, ErrUnavailable
		}
		defer rows.Close()
		items := []ChangeRequest{}
		for rows.Next() {
			r, err := scanRow(rows)
			if err != nil {
				return nil, ErrUnavailable
			}
			items = append(items, r)
		}
		if rows.Err() != nil {
			return nil, ErrUnavailable
		}
		return items, nil
	}()
	if err != nil {
		return ChangeRequestPage{}, err
	}
	// The page's view fields: one matrix read, one approvals read and at most one base-document read; then at most
	// one read of principals and one of agents for its names.
	if err = s.withViews(ctx, tx, scope.TenantID, nil, items); err != nil {
		return ChangeRequestPage{}, err
	}
	names, err := s.names(ctx, tx, scope.TenantID, items, nil)
	if err != nil {
		return ChangeRequestPage{}, err
	}
	return ChangeRequestPage{Items: items, Names: names}, commit(tx)
}

// Approve records an independent checker's approval (pending -> approved), writes the
// immutable evidence object and signals the wait, which executes the change.
func (s *Service) Approve(ctx context.Context, id string) (ChangeRequest, error) {
	return s.decideHTTP(ctx, id, DecisionApprove)
}

// Reject records an independent checker's rejection (pending -> rejected).
func (s *Service) Reject(ctx context.Context, id string) (ChangeRequest, error) {
	return s.decideHTTP(ctx, id, DecisionReject)
}

func (s *Service) decideHTTP(ctx context.Context, id, decision string) (ChangeRequest, error) {
	scope, actor, err := s.authorize(ctx, true)
	if err != nil {
		return ChangeRequest{}, err
	}
	if s.objects == nil || s.policy == nil {
		return ChangeRequest{}, ErrUnavailable
	}
	state, eventType, action := StateApproved, EventApproved, "agp.change.approve"
	if decision == DecisionReject {
		state, eventType, action = StateRejected, EventRejected, "agp.change.reject"
	}
	hash := requestHash(decision, actor.PrincipalID, id)
	tx, err := s.begin(ctx, true, scope.TenantID+":sod:"+actor.IdempotencyKey)
	if err != nil {
		return ChangeRequest{}, err
	}
	defer tx.Rollback()
	done, err := replay(ctx, tx, actor.IdempotencyKey, eventType, hash)
	if err != nil {
		return ChangeRequest{}, err
	}
	if !done {
		// a key recorded as a checker's approval replays that approval (the same request and
		// operation) and is refused for anything else, rejection included (409).
		prior, found, perr := s.approvalByKey(ctx, tx, scope.TenantID, actor.IdempotencyKey)
		if perr != nil {
			return ChangeRequest{}, perr
		}
		if found && (prior.ChangeID != id || prior.RequestSHA256 != hash) {
			return ChangeRequest{}, ErrConflict
		}
		done = found
	}
	r, err := rowByID(ctx, tx, id, false)
	if err != nil {
		return ChangeRequest{}, storeErr(err)
	}
	if done {
		return s.viewAndCommit(ctx, tx, scope.TenantID, nil, r)
	}
	// Serialize every decision on one break-glass subject so two concurrent grants cannot
	// both count as the same renewal, then re-read the row under its lock.
	if _, err = tx.ExecContext(ctx, "SELECT pg_advisory_xact_lock(hashtextextended($1, 0))", scope.TenantID+":sod-subject:"+string(r.Kind)+":"+r.Subject); err != nil {
		return ChangeRequest{}, ErrUnavailable
	}
	if r, err = rowByID(ctx, tx, id, true); err != nil {
		return ChangeRequest{}, storeErr(err)
	}
	now := s.clock()
	checker := Party{PrincipalID: actor.PrincipalID, Role: actor.Role}
	maker := Party{PrincipalID: r.MakerPrincipalID, Role: r.MakerRole}
	if r.State != StatePending || !now.Before(r.ExpiresAt) {
		return ChangeRequest{}, ErrPrecondition
	}
	// the decision is taken under the tenant's effective matrix now (for a sod_matrix change, the
	// matrix it would replace); an unreadable one refuses.
	m, err := s.tenantMatrix(ctx, tx, scope.TenantID)
	if err != nil {
		return ChangeRequest{}, err
	}
	in := PolicyInput{Kind: r.Kind, Maker: maker, Checker: checker, Now: now}
	beyondCap, check := false, CapCheck{}
	if r.Kind == KindBreakGlass {
		if r.GrantExpiresAt == nil || !r.GrantExpiresAt.After(now) {
			return ChangeRequest{}, ErrPrecondition
		}
		// The chain is derived from the subject's approved grants alone, never from the request.
		grants, gerr := subjectGrants(ctx, tx, r.Subject, r.ID)
		if gerr != nil {
			return ChangeRequest{}, ErrUnavailable
		}
		check = EvaluateCap(s.cap, grants, now, *r.GrantExpiresAt)
		beyondCap = check.RequiresSecurityLead
		in.Grants, in.RequestedEnd, in.Reject = grants, *r.GrantExpiresAt, decision == DecisionReject
	}
	capFlag := beyondCap
	if decision == DecisionReject && r.Kind == KindBreakGlass {
		// Refusing a grant is never beyond the cap: a change-approver or a security lead may reject.
		capFlag = checker.Role == "security-lead"
	}
	// Separation of duties: the Go matrix first, then the second, independent evaluation of the
	// reviewed OPA policy (which derives the cap itself from the same grants); both must allow.
	if err = CheckPair(r.Kind, maker, checker, capFlag); err != nil {
		return ChangeRequest{}, s.deny(ctx, tx, scope, actor, now, m, r.Kind, err)
	}
	if reason, perr := s.policy.Decide(ctx, s.cap, in); perr != nil {
		return ChangeRequest{}, ErrUnavailable
	} else if reason != "" {
		return ChangeRequest{}, s.deny(ctx, tx, scope, actor, now, m, r.Kind, policyDenial(reason))
	}
	// the tenant's matrix may only narrow the floor's makers; approving needs the maker's role still in
	// its row now (the checkers are the floor's, checked above). Rejecting does not, so a request filed before
	// a narrowing can still be rejected.
	if merr := m.AllowMaker(r.Kind, maker.Role); merr != nil && decision == DecisionApprove {
		return ChangeRequest{}, s.deny(ctx, tx, scope, actor, now, m, r.Kind, merr)
	}
	// a policy_overlay request whose draft is gone cannot be published; approving it is
	// refused. After the separation-of-duties decision, so an SoD violation is audited as itself.
	if decision == DecisionApprove && r.Kind == KindPolicyChange {
		if target, _ := r.Payload["target"].(string); target == TargetPolicyOverlay {
			dc := s.drafts
			if dc == nil {
				dc, _ = s.overlays.(OverlayDraftChecker)
			}
			if dc != nil {
				exists, cerr := dc.DraftExists(ctx, tx, r)
				if cerr != nil {
					return ChangeRequest{}, ErrUnavailable
				}
				if !exists {
					return ChangeRequest{}, s.deny(ctx, tx, scope, actor, now, m, r.Kind, ErrDraftMissing)
				}
			}
		}
	}
	// approving a tool_classification needs its version still pending with exactly that
	// class, and a checker who is not the version's author.
	if decision == DecisionApprove && r.Kind == KindToolClassification {
		author, cerr := classificationOpen(ctx, tx, r.Payload)
		if cerr == nil && strings.EqualFold(author, actor.PrincipalID) {
			// The version's author never approves its class, whatever role it resolves to now.
			cerr = ErrSelfApproval
		}
		if cerr != nil {
			return ChangeRequest{}, s.deny(ctx, tx, scope, actor, now, m, r.Kind, cerr)
		}
	}
	// approving a trusted_issuer needs the change still applicable.
	if decision == DecisionApprove && r.Kind == KindTrustedIssuer {
		terr := trustedIssuerOpen(ctx, tx, scope.TenantID, r.Payload)
		if terr == nil {
			terr = trustedIssuerSame(ctx, tx, r)
		}
		if terr != nil {
			return ChangeRequest{}, s.deny(ctx, tx, scope, actor, now, m, r.Kind, terr)
		}
	}
	// approving tool_attributes needs the version live at the payload's base revision, and a checker
	// who is not the version's author.
	if decision == DecisionApprove && r.Kind == KindToolAttributes {
		author, aerr := toolAttributesOpen(ctx, tx, scope.TenantID, r.Payload)
		if aerr == nil && strings.EqualFold(author, actor.PrincipalID) {
			aerr = ErrSelfApproval
		}
		if aerr != nil {
			return ChangeRequest{}, s.deny(ctx, tx, scope, actor, now, m, r.Kind, aerr)
		}
	}
	// approving a sod_matrix change needs its base_version still the tenant's current version.
	if decision == DecisionApprove && r.Kind == KindSoDMatrix {
		if serr := sodMatrixOpen(m, r.Payload); serr != nil {
			return ChangeRequest{}, s.deny(ctx, tx, scope, actor, now, m, r.Kind, serr)
		}
	}
	// approving a role_mapping change needs it to pass the lockout guard with the install's
	// bootstrap group now and to name the tenant's latest revision.
	if decision == DecisionApprove && r.Kind == KindRoleMapping {
		if rerr := s.checkRoleMapping(ctx, tx, scope.TenantID, r.Payload); rerr != nil {
			return ChangeRequest{}, s.deny(ctx, tx, scope, actor, now, m, r.Kind, rerr)
		}
	}
	// a kind the tenant's matrix requires more than one checker for is approved only by the
	// required number of distinct checkers. Each earlier approval is recorded while the request stays
	// pending; the last one decides it, counting only earlier approvals that still qualify now.
	var coCheckers []CoChecker
	if required := m.Required(r.Kind); decision == DecisionApprove && required > FloorRequiredCheckers {
		recorded, aerr := s.recordedApprovals(ctx, tx, scope.TenantID, r.ID)
		if aerr != nil {
			return ChangeRequest{}, aerr
		}
		coCheckers = qualifyingApprovals(r.Kind, maker, checker, capFlag, recorded)
		if len(coCheckers)+1 < required {
			return s.recordApproval(ctx, tx, scope, actor, now, m, r, hash, len(coCheckers)+1)
		}
	}
	reset := decision == DecisionApprove && r.Kind == KindBreakGlass && beyondCap
	ev := Evidence{Schema: EvidenceSchema, ChangeID: r.ID, TenantID: r.TenantID, Kind: r.Kind, Subject: r.Subject, PayloadDigest: r.PayloadDigest,
		MakerPrincipalID: r.MakerPrincipalID, MakerRole: r.MakerRole, CheckerPrincipalID: actor.PrincipalID, CheckerRole: actor.Role,
		Decision: state, ChainReset: reset, DecidedAt: now, CoCheckers: coCheckers, SoDMatrixDigest: m.Digest(), SoDMatrixVersion: m.Version}
	// The view's facts are read before the evidence object is written, so a refused read writes nothing.
	facts, err := s.readViewFacts(ctx, tx, scope.TenantID, []ChangeRequest{r}, true)
	if err != nil {
		return ChangeRequest{}, err
	}
	ref, sum, err := s.writeEvidence(scope.TenantID, ev)
	if err != nil {
		return ChangeRequest{}, err
	}
	if err = exactlyOne(tx.ExecContext(ctx, `UPDATE sod_change_requests SET state = $1, checker_principal_id = $2, checker_role = $3,
		decided_at = $4, chain_reset = $5, evidence_ref = $6, evidence_sha256 = $7 WHERE id = $8::uuid AND state = 'pending'`,
		state, actor.PrincipalID, actor.Role, now, reset, ref, sum, r.ID)); err != nil {
		return ChangeRequest{}, storeErr(err)
	}
	r.State, r.CheckerPrincipalID, r.CheckerRole, r.DecidedAt, r.ChainReset = state, &actor.PrincipalID, &actor.Role, &now, reset
	r.EvidenceRef, r.EvidenceSHA256 = &ref, &sum
	data := bindMatrix(changeData(r), m, r.Kind)
	data["request_sha256"] = hash
	data["checker"], data["evidence_sha256"] = principalDigest(scope.TenantID, actor.PrincipalID), sum
	if decision == DecisionApprove {
		data["approvals"] = strconv.Itoa(len(coCheckers) + 1)
	}
	if r.Kind == KindBreakGlass {
		data["chain_renewal"] = strconv.Itoa(check.Renewal)
	}
	if err = s.emit(ctx, tx, scope, actor, now, action, r.ID, r.ID, eventType, data); err != nil {
		return ChangeRequest{}, err
	}
	if reset {
		if err = s.auditOnly(ctx, tx, scope, actor, now, ActionChainReset, "success", map[string]string{"kind": string(r.Kind),
			"subject_sha256": digestOf(r.Subject), "payload_digest": r.PayloadDigest, "chain_renewal": strconv.Itoa(check.Renewal)}); err != nil {
			return ChangeRequest{}, err
		}
	}
	// an approved role_mapping change is applied in this transaction (role_mapping.go).
	applyRoleMapping := decision == DecisionApprove && r.Kind == KindRoleMapping
	if applyRoleMapping {
		if r, err = s.applyRoleMapping(ctx, tx, scope, actor, now, r); err != nil {
			return ChangeRequest{}, err
		}
	}
	decided := []ChangeRequest{r}
	applyViews(decided, m, facts)
	r = decided[0]
	if err = commit(tx); err != nil {
		return ChangeRequest{}, err
	}
	if applyRoleMapping {
		s.roleMappings.Invalidate(scope.TenantID) // this replica resolves the new mapping at once
	}
	if err = s.workflows.SignalChange(ctx, scope.TenantID, r.ID, decision); err != nil {
		s.logger.WarnContext(ctx, "sod.signal_failed", "kind", string(r.Kind), "decision", decision)
	}
	return r, nil
}

func policyDenial(reason string) error {
	switch reason {
	case ReasonSelfApproval:
		return ErrSelfApproval
	case ReasonRenewalCap:
		return ErrRenewalCap
	}
	return ErrConflictingRoles
}

func digestOf(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:])
}

// deny audits a separation-of-duties deny (reason and the matrix the decision used, no ids) and returns
// err. Nothing else is written.
func (s *Service) deny(ctx context.Context, tx *sql.Tx, scope tenancy.Scope, actor Actor, now time.Time, m Matrix, kind Kind, err error) error {
	reason, ok := reasonFrom(err)
	if !ok {
		return err
	}
	data := bindMatrix(map[string]string{"kind": string(kind), "reason": reason}, m, kind)
	if aerr := s.auditOnly(ctx, tx, scope, actor, now, "agp.change.deny", "deny", data); aerr != nil {
		return aerr
	}
	if cerr := commit(tx); cerr != nil {
		return cerr
	}
	return err
}

// writeEvidence stores the immutable evidence object sod/{tenant_id}/{change_id}.json under
// the tenant prefix and returns its full key and SHA-256 (bound in the row).
func (s *Service) writeEvidence(tenantID string, ev Evidence) (string, string, error) {
	raw, err := json.Marshal(ev)
	if err != nil {
		return "", "", ErrUnavailable
	}
	relative := "sod/" + tenantID + "/" + ev.ChangeID + ".json"
	key, err := object.TenantKey(tenantID, relative)
	if err != nil {
		return "", "", ErrUnavailable
	}
	sum := sha256.Sum256(raw)
	digest := hex.EncodeToString(sum[:])
	if err = s.objects.Put(object.ObjectRef{TenantID: tenantID, Key: relative, SHA256: digest, Size: int64(len(raw)),
		Classification: "internal", Encryption: "AES256"}, raw); err != nil {
		return "", "", ErrUnavailable
	}
	return key, digest, nil
}

// changeData is the redacted audit/event payload: strings only, never ids or free text.
func changeData(r ChangeRequest) map[string]string {
	data := map[string]string{
		"kind": string(r.Kind), "state": r.State, "execution_state": r.ExecutionState, "payload_digest": r.PayloadDigest,
		"subject_sha256": digestOf(r.Subject), "maker": principalDigest(r.TenantID, r.MakerPrincipalID), "maker_role": r.MakerRole,
		"expires_at": r.ExpiresAt.Format(time.RFC3339Nano), "chain_reset": strconv.FormatBool(r.ChainReset),
	}
	if r.CheckerRole != nil {
		data["checker_role"] = *r.CheckerRole
	}
	if r.GrantExpiresAt != nil {
		data["grant_expires_at"] = r.GrantExpiresAt.Format(time.RFC3339Nano)
	}
	return data
}

// envelope derives and validates the ActionEnvelopeV1 of a mutation; its digest binds the
// audit row and event to the authorization input.
func (s *Service) envelope(scope tenancy.Scope, actor Actor, principalType platformv1.PrincipalTypeV1, now time.Time, resourceID string) (string, error) {
	actionID, err := types.NewUUIDv7()
	if err != nil {
		return "", ErrUnavailable
	}
	bundle, policyDigest, _ := strings.Cut(rbac.BundleID(), ":sha256:")
	score := uint32(0)
	environment := actor.Environment
	if environment == "airgap" || environment == "" {
		environment = "local"
	}
	if resourceID == "" {
		resourceID = actionID
	}
	message := &platformv1.ActionEnvelopeV1{
		Version: "1", ActionId: actionID, TenantId: scope.TenantID,
		Principal:   &platformv1.PrincipalRefV1{Id: actor.PrincipalID, Type: principalType},
		Purpose:     envelopePurpose,
		Capability:  envelopeCapability,
		Resource:    &platformv1.ResourceRefV1{Type: resourceKind, Id: resourceID},
		Environment: environment, Classification: []string{"internal"},
		Risk:           &platformv1.RiskRefV1{Level: platformv1.RiskLevelV1_RISK_LEVEL_V1_LOW, Score: &score},
		Policy:         &platformv1.PolicyRefV1{BundleId: bundle, Version: "1", Digest: "sha256:" + policyDigest},
		Trace:          &platformv1.TraceContextV1{TraceId: actor.TraceID, SpanId: actor.SpanID},
		OccurredAt:     now.Format(time.RFC3339Nano),
		IdempotencyKey: actor.IdempotencyKey,
	}
	raw, err := (protojson.MarshalOptions{UseProtoNames: true}).Marshal(message)
	if err != nil {
		return "", ErrUnavailable
	}
	if _, err = contracts.ParseActionEnvelopeJSON(raw); err != nil {
		return "", ErrUnavailable
	}
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:]), nil
}

func (s *Service) auditActor(scope tenancy.Scope, actor Actor) (platformv1.PrincipalTypeV1, string) {
	if actor.PrincipalID == servicePrincipal {
		return platformv1.PrincipalTypeV1_PRINCIPAL_TYPE_V1_SERVICE, "service:sod-workflow"
	}
	return platformv1.PrincipalTypeV1_PRINCIPAL_TYPE_V1_USER, principalDigest(scope.TenantID, actor.PrincipalID)
}

// auditOnly writes one redacted audit row in the caller's transaction (no event).
func (s *Service) auditOnly(ctx context.Context, tx *sql.Tx, scope tenancy.Scope, actor Actor, now time.Time, action, outcome string, data map[string]string) error {
	principalType, auditActor := s.auditActor(scope, actor)
	envelopeDigest, err := s.envelope(scope, actor, principalType, now, "")
	if err != nil {
		return err
	}
	data["envelope_sha256"] = envelopeDigest
	payload, err := json.Marshal(data)
	if err != nil {
		return ErrUnavailable
	}
	if _, err = s.audit.AppendTx(ctx, tx, audit.Event{TenantID: scope.TenantID, OccurredAt: now, Actor: auditActor, Action: action,
		Resource: resourceKind, Outcome: outcome, RequestID: actor.RequestID, TraceID: actor.TraceID, PolicyBundle: rbac.BundleID(),
		Payload: payload}); err != nil {
		return ErrUnavailable
	}
	return nil
}

// emit writes the redacted audit row and its CloudEvent in the caller's transaction.
func (s *Service) emit(ctx context.Context, tx *sql.Tx, scope tenancy.Scope, actor Actor, now time.Time, action, resourceID, subject, eventType string, data map[string]string) error {
	return s.emitOutcome(ctx, tx, scope, actor, now, action, "success", resourceID, subject, eventType, data)
}

// emitOutcome is emit with the audit row's real outcome ("success", or "failed" for an execution
// that did not run:, the trail must not show a failed publish as a success).
func (s *Service) emitOutcome(ctx context.Context, tx *sql.Tx, scope tenancy.Scope, actor Actor, now time.Time, action, outcome, resourceID, subject, eventType string, data map[string]string) error {
	principalType, auditActor := s.auditActor(scope, actor)
	envelopeDigest, err := s.envelope(scope, actor, principalType, now, resourceID)
	if err != nil {
		return err
	}
	data["envelope_sha256"] = envelopeDigest
	payload, err := json.Marshal(data)
	if err != nil {
		return ErrUnavailable
	}
	if _, err = s.audit.AppendTx(ctx, tx, audit.Event{
		TenantID: scope.TenantID, OccurredAt: now, Actor: auditActor, Action: action, Resource: resourceKind, Outcome: outcome,
		RequestID: actor.RequestID, TraceID: actor.TraceID, PolicyBundle: rbac.BundleID(), Payload: payload,
	}); err != nil {
		return ErrUnavailable
	}
	id, err := types.NewUUIDv7()
	if err != nil {
		return ErrUnavailable
	}
	fields := make(map[string]any, len(data))
	for key, value := range data {
		fields[key] = value
	}
	body, err := structpb.NewStruct(fields)
	if err != nil {
		return ErrUnavailable
	}
	event := &platformv1.PlatformCloudEventV1{
		Specversion: "1.0", Id: id, Source: eventSource, Type: eventType, Subject: subject,
		Time: now.Format(time.RFC3339Nano), Datacontenttype: "application/json", Dataschema: eventSchema,
		Tenantid: scope.TenantID, Idempotencykey: actor.IdempotencyKey,
		Traceparent: "00-" + actor.TraceID + "-" + actor.SpanID + "-01", Data: body,
	}
	if err = s.outbox.AddTx(ctx, tx, event); err != nil {
		return ErrUnavailable
	}
	return nil
}

// storeErr keeps domain sentinels and hides every database detail behind ErrUnavailable.
func storeErr(err error) error {
	for _, known := range []error{ErrNotFound, ErrConflict, ErrPrecondition, ErrInvalid, ErrForbidden, ErrUnauthenticated} {
		if errors.Is(err, known) {
			return err
		}
	}
	var pqErr *pq.Error
	if errors.As(err, &pqErr) {
		switch pqErr.Code {
		case "23505":
			return ErrConflict
		case "23514", "23503":
			return ErrInvalid
		case "42501":
			return ErrForbidden
		}
	}
	return ErrUnavailable
}

func commit(tx *sql.Tx) error {
	if err := tx.Commit(); err != nil {
		return ErrUnavailable
	}
	return nil
}

// ---- workflow activities -------------------------------------------------------------------

// WorkflowActivities is what internal/exec/temporal/sod MakerCheckerWorkflow runs (its
// Activities interface has this method set). The tenant is the one the workflow verified
// against its TenantID search attribute.
type WorkflowActivities struct {
	Service *Service
}

func randomHex(n int) (string, error) {
	buf := make([]byte, n)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	return hex.EncodeToString(buf), nil
}

// systemScope binds the tenant and the fixed workflow service actor with a fresh,
// unguessable idempotency key for one transition.
func systemScope(ctx context.Context, tenantID, op string) (context.Context, tenancy.Scope, Actor, error) {
	ctx, err := tenancy.WithTenant(ctx, tenantID)
	if err != nil {
		return nil, tenancy.Scope{}, Actor{}, ErrInvalid
	}
	nonce, err := randomHex(16)
	if err != nil {
		return nil, tenancy.Scope{}, Actor{}, ErrUnavailable
	}
	scope, _ := tenancy.FromContext(ctx)
	requestID, err := types.NewUUIDv7()
	if err != nil {
		return nil, tenancy.Scope{}, Actor{}, ErrUnavailable
	}
	trace, err1 := randomHex(16)
	span, err2 := randomHex(8)
	if err1 != nil || err2 != nil || strings.Trim(trace, "0") == "" || strings.Trim(span, "0") == "" {
		return nil, tenancy.Scope{}, Actor{}, ErrUnavailable
	}
	return ctx, scope, Actor{PrincipalID: servicePrincipal, Role: "system", RequestID: requestID, TraceID: trace, SpanID: span,
		IdempotencyKey: "sod-" + op + ":" + nonce, Environment: "local"}, nil
}

// ChangeState reads the canonical state; a request the tenant cannot see is missing.
func (a WorkflowActivities) ChangeState(ctx context.Context, tenantID, changeID string) (string, error) {
	s := a.Service
	ctx, _, _, err := systemScope(ctx, tenantID, "state")
	if err != nil {
		return "", err
	}
	tx, err := s.begin(ctx, false)
	if err != nil {
		return "", err
	}
	defer tx.Rollback()
	r, err := rowByID(ctx, tx, changeID, false)
	if errors.Is(err, ErrNotFound) {
		return StateMissing, commit(tx)
	}
	if err != nil {
		return "", ErrUnavailable
	}
	return r.State, commit(tx)
}

// ExpireChange moves pending -> expired at the deadline (never approves).
func (a WorkflowActivities) ExpireChange(ctx context.Context, tenantID, changeID string) (string, error) {
	s := a.Service
	ctx, scope, actor, err := systemScope(ctx, tenantID, "expire")
	if err != nil {
		return "", err
	}
	tx, err := s.begin(ctx, true)
	if err != nil {
		return "", err
	}
	defer tx.Rollback()
	r, err := rowByID(ctx, tx, changeID, true)
	if errors.Is(err, ErrNotFound) {
		return StateMissing, commit(tx)
	}
	if err != nil {
		return "", ErrUnavailable
	}
	if r.State != StatePending {
		return r.State, commit(tx)
	}
	// the expire row binds the matrix in force and how many approvals were recorded, so a request
	// that expired short of its required checkers shows it; an unreadable table refuses (the workflow retries).
	m, err := s.tenantMatrix(ctx, tx, scope.TenantID)
	if err != nil {
		return "", err
	}
	recorded, err := s.recordedApprovals(ctx, tx, scope.TenantID, changeID)
	if err != nil {
		return "", err
	}
	now := s.clock()
	if err = exactlyOne(tx.ExecContext(ctx, `UPDATE sod_change_requests SET state = 'expired', decided_at = $1 WHERE id = $2::uuid AND state = 'pending'`,
		now, changeID)); err != nil {
		return "", storeErr(err)
	}
	r.State, r.DecidedAt = StateExpired, &now
	expired := bindMatrix(changeData(r), m, r.Kind)
	expired["approvals"] = strconv.Itoa(len(recorded))
	if err = s.emit(ctx, tx, scope, actor, now, "agp.change.expire", changeID, changeID, EventExpired, expired); err != nil {
		return "", err
	}
	return StateExpired, commit(tx)
}

// ExecuteChange runs an approved change exactly once: policy_change is applied here in the
// same transaction as its audit row (target tool_high_consequence writes the flag; target
// policy_overlay publishes the draft's signed version through the OverlayPublisher);
// tool_classification records the approval of its held tool version (applyClassification, under
// the registry's per-tool lock; governance 0034's guard re-checks it);
// trusted_issuer puts or removes the tenant's registration (applyTrustedIssuer; governance 0041's
// guard re-checks it), and a trusted_issuer change governance 0041 refuses at execute is recorded
// failed, never retried or stranded;
// tool_attributes writes the output attributes of its tool version (applyToolAttributes; governance 0043's
// guard re-checks it), and a write it refuses is retried, logged with its cause class and recorded failed;
// sod_matrix writes the tenant's next maker-checker matrix version (applySoDMatrix; governance 0045's guard
// re-checks it), and a write it refuses is retried, logged with its cause class and recorded failed;
// kill_recovery goes through its injected public-contract executor; every other kind
// (including an approved row of a removed data-plane kind) is recorded (the approval is the evidence the target reads).
// Never a tool call.
//
// a transient failure must neither burn the approval nor strand the change approved
// and waiting. The execute transaction is retried up to executeAttempts times: that is safe
// because it is all or nothing (the overlay publish and the execution_state compare-and-set
// commit together, so a retry finds an executed change executed) and the two HTTP executors
// send the fixed Idempotency-Key sod-exec:<change id>. When every attempt failed, the change is
// recorded as failed in a transaction of its own, which runs nothing and is retried the same
// bounded number of times. Only if that too fails does the activity return an error and leave
// the change approved and waiting; the studio then lets its draft be reopened once
// StrandedAfter has passed since the decision (policystudio.ReopenDraft).
func (a WorkflowActivities) ExecuteChange(ctx context.Context, tenantID, changeID string) (string, error) {
	outcome, err := retryExecute(ctx, func() (string, bool, error) { return a.Service.execute(ctx, tenantID, changeID, false) })
	if err == nil {
		return outcome, nil
	}
	if errors.Is(err, ErrInvalid) {
		return "", err
	}
	// Every attempt failed or was abandoned by the overlay publisher, and its transaction is
	// gone: record the change as failed, so that it is not left approved and waiting. For the
	// executor kinds (which may have applied the change outside this transaction) execute
	// refuses to record failed and the change stays approved and waiting (L-2).
	return retryExecute(ctx, func() (string, bool, error) { return a.Service.execute(ctx, tenantID, changeID, true) })
}

// executeAttempts bounds the attempts of one execute step; executeBackoff is the pause before
// the second attempt (doubled before each later one). Together they stay well inside the
// workflow's two-minute local-activity budget.
var (
	executeAttempts = 3
	executeBackoff  = 250 * time.Millisecond
)

// errAbandoned is an attempt the overlay publisher abandoned (its transaction rolled back).
var errAbandoned = errors.New("sod: overlay publish abandoned")

// retryExecute runs one execute step up to executeAttempts times, until it neither fails nor is
// abandoned. An invalid tenant is not retried.
func retryExecute(ctx context.Context, step func() (string, bool, error)) (string, error) {
	pause := executeBackoff
	var err error
	for attempt := 1; ; attempt++ {
		var outcome string
		var abandoned bool
		outcome, abandoned, err = step()
		if err == nil && !abandoned {
			return outcome, nil
		}
		if err == nil {
			err = errAbandoned
		}
		if errors.Is(err, ErrInvalid) || attempt >= executeAttempts {
			return "", err
		}
		timer := time.NewTimer(pause)
		select {
		case <-ctx.Done():
			timer.Stop()
			return "", err
		case <-timer.C:
		}
		pause *= 2
	}
}

// execute is one execute transaction. With failed set it runs nothing and records the change
// as failed. abandoned reports that the transaction was rolled back because the overlay
// publisher returned an error.
//
// Executions of one change are serialized by a transaction-scoped advisory lock on the change,
// not by a row lock: an executor's target may write this same approved row in a
// transaction of its own before it answers, and a row lock held across the executor call
// would block that write until the HTTP timeout. Only execute writes an approved row here
// (decide and expire act on pending rows only), so the advisory lock and the compare-and-set
// on execution_state = 'waiting' keep exactly-once execution.
func (s *Service) execute(ctx context.Context, tenantID, changeID string, failed bool) (outcome string, abandoned bool, err error) {
	ctx, scope, actor, err := systemScope(ctx, tenantID, "execute")
	if err != nil {
		return "", false, err
	}
	tx, err := s.begin(ctx, true)
	if err != nil {
		return "", false, err
	}
	defer tx.Rollback()
	if _, err = tx.ExecContext(ctx, "SELECT pg_advisory_xact_lock(hashtextextended($1, 0))", scope.TenantID+":sod-execute:"+strings.ToLower(changeID)); err != nil {
		return "", false, ErrUnavailable
	}
	r, err := rowByID(ctx, tx, changeID, false)
	if errors.Is(err, ErrNotFound) {
		return ExecFailed, false, commit(tx)
	}
	if err != nil {
		return "", false, ErrUnavailable
	}
	if r.State != StateApproved {
		return ExecFailed, false, commit(tx)
	}
	if r.ExecutionState != ExecWaiting {
		return r.ExecutionState, false, commit(tx)
	}
	outcome = ExecRecorded
	var applied Matrix
	switch {
	case failed:
		// L-2: the kill_recovery executor applies the change over HTTP, so a failed execute
		// attempt proves nothing about it (the executor may have applied it before this
		// transaction failed). Never record such a change failed here: leave it approved and
		// waiting, where the fixed Idempotency-Key sod-exec:<id> lets the next execute re-run
		// the executor safely.
		if r.Kind == KindKillRecovery {
			return "", false, ErrUnavailable
		}
		outcome = ExecFailed
	case r.Kind == KindPolicyChange:
		switch target, _ := r.Payload["target"].(string); target {
		case TargetHighConsequence:
			if err = applyHighConsequence(ctx, tx, r, s.clock()); err != nil {
				return "", false, storeErr(err)
			}
			outcome = ExecExecuted
		case TargetPolicyOverlay:
			outcome = ExecFailed
			if s.overlays != nil {
				published, perr := s.overlays.PublishOverlay(ctx, tx, r, s.clock())
				if perr != nil {
					s.logger.WarnContext(ctx, "sod.policy_overlay_publish_failed", "kind", string(r.Kind))
					return "", true, nil
				}
				if published {
					outcome = ExecExecuted
				}
			}
		default:
			outcome = ExecFailed
		}
	case r.Kind == KindToolClassification:
		if err = applyClassification(ctx, tx, r, s.clock()); err != nil {
			return "", false, storeErr(err)
		}
		outcome = ExecExecuted
	case r.Kind == KindToolAttributes:
		// a refused write (the guard, a CHECK, a stale revision, a deleted tool) is retried and then
		// recorded failed; storeErr would turn a CHECK violation into ErrInvalid, which is never recorded failed.
		// Each refused attempt logs its cause class, never an id or the payload.
		if err = applyToolAttributes(ctx, tx, r, s.clock()); err != nil {
			s.logger.WarnContext(ctx, "sod.tool_attributes_apply_refused", "cause", toolAttributesApplyCause(err))
			return "", false, errToolAttributesApply
		}
		outcome = ExecExecuted
	case r.Kind == KindSoDMatrix:
		// a refused write (the guard, a stale base_version, a duplicate version, the document CHECK) is
		// logged with its cause class and the version it would have written, retried and then recorded failed,
		// never stranded; the tenant keeps its current matrix.
		if err = applySoDMatrix(ctx, tx, r, s.clock()); err != nil {
			base, _ := wholeNumber(r.Payload["base_version"])
			s.logger.WarnContext(ctx, "sod.tenant_matrix_apply_refused", "kind", string(r.Kind), "cause", sodMatrixApplyCause(err), "version", base+1)
			return "", false, errSoDMatrixApply
		}
		// The execute row names the version written and the digest of the matrix now in force.
		if applied, err = s.tenantMatrix(ctx, tx, scope.TenantID); err != nil {
			return "", false, err
		}
		outcome = ExecExecuted
	case r.Kind == KindRoleMapping:
		// a role_mapping change is applied by its approve transaction, which records it executed or
		// failed. One still waiting here was never applied and the worker cannot apply it (no bootstrap group):
		// failed, never recorded.
		s.logger.WarnContext(ctx, "sod.role_mapping_unavailable", "cause", "not_applied")
		outcome = ExecFailed
	case r.Kind == KindTrustedIssuer:
		// a refused INSERT aborts the transaction, so the apply runs under a savepoint; a change
		// governance 0041 refuses (trustedIssuerInapplicable) is rolled back to it and recorded failed
		// with its audit row here. Any other error is retried.
		if _, err = tx.ExecContext(ctx, `SAVEPOINT trusted_issuer_apply`); err != nil {
			return "", false, ErrUnavailable
		}
		outcome = ExecExecuted
		if err = applyTrustedIssuer(ctx, tx, r, s.clock(), s.ids); err != nil {
			if !trustedIssuerInapplicable(err) {
				return "", false, storeErr(err)
			}
			s.logger.WarnContext(ctx, "sod.trusted_issuer_apply_refused", "cause", trustedIssuerApplyCause(err))
			if _, err = tx.ExecContext(ctx, `ROLLBACK TO SAVEPOINT trusted_issuer_apply`); err != nil {
				return "", false, ErrUnavailable
			}
			outcome = ExecFailed
		}
		// release the savepoint on both paths, so the audit row below is written by the top-level
		// transaction; outbox_require_audit (shared 0004) needs an audit row with the top-level xid.
		if _, err = tx.ExecContext(ctx, `RELEASE SAVEPOINT trusted_issuer_apply`); err != nil {
			return "", false, ErrUnavailable
		}
	case r.Kind == KindKillRecovery:
		executor := s.executors[r.Kind]
		outcome = ExecExecuted
		if executor == nil {
			outcome = ExecFailed
		} else if xerr := executor.Execute(ctx, r); xerr != nil {
			outcome = ExecFailed
		}
	}
	now := s.clock()
	if err = exactlyOne(tx.ExecContext(ctx, `UPDATE sod_change_requests SET execution_state = $1, executed_at = $2
		WHERE id = $3::uuid AND state = 'approved' AND execution_state = 'waiting'`, outcome, now, changeID)); err != nil {
		return "", false, storeErr(err)
	}
	r.ExecutionState, r.ExecutedAt = outcome, &now
	auditOutcome := "success"
	if outcome == ExecFailed {
		auditOutcome = "failed"
	}
	executed := changeData(r)
	if applied.Version > 0 {
		executed["sod_matrix_version"], executed["sod_matrix_digest"] = strconv.Itoa(applied.Version), applied.Digest()
	}
	if err = s.emitOutcome(ctx, tx, scope, actor, now, "agp.change.execute", auditOutcome, changeID, changeID, EventExecuted, executed); err != nil {
		return "", false, err
	}
	return outcome, false, commit(tx)
}

// applyHighConsequence writes the operator-declared flag named by an approved policy_change
// (the table trigger re-checks the approval, so no other path can write it).
func applyHighConsequence(ctx context.Context, tx *sql.Tx, r ChangeRequest, now time.Time) error {
	tool, _ := r.Payload["tool_name"].(string)
	version, _ := r.Payload["tool_version"].(float64)
	flag, _ := r.Payload["high_consequence"].(bool)
	_, err := tx.ExecContext(ctx, `INSERT INTO tool_high_consequence (tenant_id, tool_name, tool_version, high_consequence, revision, change_request_id, updated_at)
		VALUES ($1, $2, $3, $4, 1, $5, $6)
		ON CONFLICT (tenant_id, tool_name, tool_version) DO UPDATE SET high_consequence = EXCLUDED.high_consequence,
			revision = tool_high_consequence.revision + 1, change_request_id = EXCLUDED.change_request_id, updated_at = EXCLUDED.updated_at`,
		r.TenantID, tool, int(version), flag, r.ID, now)
	return err
}

// applyClassification records the approval of an approved tool_classification change.
// Governance 0034's guard re-checks the change, the version and the class, so no other path can clear a
// held version. A missing or deleted tool affects no row and fails the execution.
func applyClassification(ctx context.Context, tx *sql.Tx, r ChangeRequest, now time.Time) error {
	if r.CheckerPrincipalID == nil {
		return ErrPrecondition
	}
	// The registry's per-tool lock, the key tool.Service.CreateVersion takes ("tool-version:<tool id>"): an
	// approval and a version create of one tool serialize, so the create's hold decision and governance
	// 0034's insert guard see the same approvals.
	if _, err := tx.ExecContext(ctx, `SELECT pg_advisory_xact_lock(hashtextextended('tool-version:' || t.id::text, 0))
		FROM tools t WHERE t.name = $1 AND t.deleted_at IS NULL`, r.Payload["tool_name"]); err != nil {
		return err
	}
	version, _ := wholeNumber(r.Payload["tool_version"])
	return exactlyOne(tx.ExecContext(ctx, `INSERT INTO tool_version_classifications (tenant_id, tool_id, ordinal, base_risk, reversibility,
		change_request_id, approved_by, approved_at)
		SELECT v.tenant_id, v.tool_id, v.ordinal, $3::agp_tool_base_risk, $4::agp_tool_reversibility, $5::uuid, $6::uuid, $7
		FROM tools t JOIN tool_versions v ON v.tool_id = t.id AND v.tenant_id = t.tenant_id
		WHERE t.name = $1 AND v.ordinal = $2 AND t.deleted_at IS NULL`,
		r.Payload["tool_name"], version, r.Payload["base_risk"], r.Payload["reversibility"], r.ID, *r.CheckerPrincipalID, now))
}

// classificationOpen returns the author (classified_by) of the tool version a tool_classification change
// names when that version is pending classification (held, no approval recorded) with exactly the
// payload's class, else ErrClassificationNotPending. It reads the registry's tables in the
// caller's tenant-bound transaction; governance 0034's guard re-checks the same at execution.
func classificationOpen(ctx context.Context, tx *sql.Tx, payload map[string]any) (string, error) {
	version, _ := wholeNumber(payload["tool_version"])
	var author string
	err := tx.QueryRowContext(ctx, `SELECT v.classified_by::text FROM tools t JOIN tool_versions v ON v.tool_id = t.id AND v.tenant_id = t.tenant_id
		LEFT JOIN tool_version_classifications c ON c.tenant_id = v.tenant_id AND c.tool_id = v.tool_id AND c.ordinal = v.ordinal
		WHERE t.name = $1 AND v.ordinal = $2 AND t.deleted_at IS NULL AND v.classification = 'held' AND c.ordinal IS NULL
		AND v.base_risk::text = $3 AND v.reversibility::text = $4`,
		payload["tool_name"], version, payload["base_risk"], payload["reversibility"]).Scan(&author)
	if errors.Is(err, sql.ErrNoRows) {
		return "", ErrClassificationNotPending
	}
	if err != nil {
		return "", ErrUnavailable
	}
	return author, nil
}

// ---- trusted reads for other planes (composed in cmd/, never imported by them) --------------

// ConsequenceSource is the invoke-time high_consequence read of the Tool Gateway (
// source (i)): the operator-declared flag of one tool version. A miss, an invalid input, a
// timeout or any error is true (worst case). There is no cache.
type ConsequenceSource struct {
	db      *sql.DB
	timeout time.Duration
}

// ConsequenceTimeout bounds one read.
const ConsequenceTimeout = 250 * time.Millisecond

func NewConsequenceSource(db *sql.DB) *ConsequenceSource {
	return &ConsequenceSource{db: db, timeout: ConsequenceTimeout}
}

// HighConsequence reports the flag of (capability, toolVersion) in tenantID.
// It is true when Read cannot tell.
func (c *ConsequenceSource) HighConsequence(ctx context.Context, tenantID, capability string, toolVersion int) bool {
	high, err := c.Read(ctx, tenantID, capability, toolVersion)
	return high || err != nil
}

// Read is HighConsequence for a caller that must tell a version without a flag (true, no error: the worst case) from a
// flag that could not be read (ErrUnavailable: the database, the timeout, or no valid tenant or tool).
func (c *ConsequenceSource) Read(ctx context.Context, tenantID, capability string, toolVersion int) (bool, error) {
	if c == nil || c.db == nil || ctx == nil || !types.Valid(types.TenantID(tenantID)) || !toolName.MatchString(capability) || len(capability) > 128 || toolVersion < 1 {
		return true, ErrUnavailable
	}
	if scope, ok := tenancy.FromContext(ctx); ok && scope.TenantID != tenantID {
		return true, ErrUnavailable
	}
	bound, err := tenancy.WithTenant(ctx, tenantID)
	if err != nil {
		return true, ErrUnavailable
	}
	bound, cancel := context.WithTimeout(bound, c.timeout)
	defer cancel()
	tx, err := c.db.BeginTx(bound, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return true, ErrUnavailable
	}
	defer tx.Rollback()
	if err = tenancy.BindTx(bound, tx); err != nil {
		return true, ErrUnavailable
	}
	var flag bool
	err = tx.QueryRowContext(bound, `SELECT high_consequence FROM tool_high_consequence WHERE tool_name = $1 AND tool_version = $2`,
		capability, toolVersion).Scan(&flag)
	if errors.Is(err, sql.ErrNoRows) {
		return true, nil
	}
	if err != nil {
		return true, ErrUnavailable
	}
	return flag, nil
}

// ---- public-contract executors -------------------------------------------------------------

// HTTPExecutor runs an approved kill_recovery (P3 POST /v1/kill/{id}/ack then /reenable)
// through the target's public HTTP API. The base URL is fixed configuration (never request
// data); Authorize attaches the workload credentials the target authenticates (required). It
// never touches kill tables and never executes a tool.
type HTTPExecutor struct {
	kind      Kind
	base      string
	client    *http.Client
	authorize func(*http.Request) error
}

// NewHTTPExecutor accepts only an absolute http(s) base URL without user info, query,
// fragment or path, and only kill_recovery, the one kind with a public target API.
func NewHTTPExecutor(kind Kind, baseURL string, client *http.Client, authorize func(*http.Request) error) (*HTTPExecutor, error) {
	u, err := url.Parse(baseURL)
	if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" ||
		(u.Path != "" && u.Path != "/") || authorize == nil || kind != KindKillRecovery {
		return nil, errors.New("sod: invalid executor configuration")
	}
	if client == nil {
		client = &http.Client{Timeout: 30 * time.Second}
	}
	return &HTTPExecutor{kind: kind, base: strings.TrimSuffix(u.String(), "/"), client: client, authorize: authorize}, nil
}

func (e *HTTPExecutor) post(ctx context.Context, path, key string, body any) error {
	raw, err := json.Marshal(body)
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, e.base+path, bytes.NewReader(raw))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Idempotency-Key", key)
	if err = e.authorize(req); err != nil {
		return err
	}
	resp, err := e.client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		return fmt.Errorf("sod: target answered %d", resp.StatusCode)
	}
	return nil
}

// Execute applies one approved change of the executor's kind.
func (e *HTTPExecutor) Execute(ctx context.Context, change ChangeRequest) error {
	if change.Kind != e.kind || change.State != StateApproved || change.CheckerPrincipalID == nil {
		return ErrPrecondition
	}
	str := func(key string) string { v, _ := change.Payload[key].(string); return v }
	key := "sod-exec:" + change.ID
	switch e.kind {
	case KindKillRecovery:
		id := str("kill_id")
		if !types.Valid(types.PrincipalID(id)) {
			return ErrInvalid
		}
		if err := e.post(ctx, "/v1/kill/"+id+"/ack", key+":ack", map[string]any{}); err != nil {
			return err
		}
		return e.post(ctx, "/v1/kill/"+id+"/reenable", key+":reenable", map[string]string{"scope": str("scope"), "scope_id": str("scope_id")})
	}
	return ErrInvalid
}
