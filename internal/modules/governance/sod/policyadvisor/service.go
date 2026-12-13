package policyadvisor

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	platformv1 "github.com/pingalert/agent-guard/gen/go/platform/v1"
	"github.com/pingalert/agent-guard/internal/modules/governance/sod/policystudio"
	"github.com/pingalert/agent-guard/internal/shared/audit"
	"github.com/pingalert/agent-guard/internal/shared/rbac"
	"github.com/pingalert/agent-guard/internal/shared/tenancy"
	"github.com/pingalert/agent-guard/internal/shared/types"
)

const (
	// manageCapability and readCapability read proposals; draftAction runs the advisor and dismisses
	// and converts proposals (rbac.matrix.v2 policy.draft).
	manageCapability = rbac.AgentManage
	readCapability   = rbac.AuditRead
	draftAction      = rbac.PolicyDraft

	// convertKey prefixes the idempotency key of the draft store's event for a conversion. A
	// proposal converts at most once, so the key is unique in the tenant; the prefix is not one
	// the studio's own keys ("policy:" + the caller's Idempotency-Key) can produce.
	convertKey = "policy-advisor:convert:"
)

// Drafts is the Policy Studio's draft store as the advisor uses it (*policystudio.Service):
// one call that adds to the tenant's policy draft inside the advisor's own transaction.
type Drafts interface {
	AmendDraftTx(ctx context.Context, tx *sql.Tx, key, templateID string,
		amend func(templateID string, overlay json.RawMessage) (json.RawMessage, error)) (string, error)
}

// Option configures a Service.
type Option func(*Service)

// WithPack supplies the agp.policy entitlement check; without it every route is 404 and no
// tenant is run.
func WithPack(enabled func(context.Context) bool) Option {
	return func(s *Service) { s.pack = enabled }
}

// WithConfig sets the window, the thresholds and whether the periodic runner is on. A config
// outside its bounds is ignored (the defaults stay).
func WithConfig(cfg Config) Option {
	return func(s *Service) {
		if cfg.Valid() {
			s.cfg = cfg
		}
	}
}

// WithDrafts supplies the Policy Studio's draft store. Without it converting is 503
// policy_drafts_unavailable; everything else works.
func WithDrafts(drafts Drafts) Option { return func(s *Service) { s.drafts = drafts } }

// WithRunInterval sets the shortest time between the tenant's last run and a "run now"
// (MinRunInterval by default; 0 turns the throttle off, for tests that run back to back).
func WithRunInterval(d time.Duration) Option {
	return func(s *Service) {
		if d >= 0 {
			s.runInterval = d
		}
	}
}

// WithClock overrides the clock (tests).
func WithClock(now func() time.Time) Option { return func(s *Service) { s.now = now } }

// WithIDs overrides the proposal ID source (tests).
func WithIDs(ids func() (string, error)) Option { return func(s *Service) { s.ids = ids } }

// Service is the Policy Advisor: the runs and the API.
type Service struct {
	db     *sql.DB
	now    func() time.Time
	ids    func() (string, error)
	pack   func(context.Context) bool
	cfg    Config
	drafts Drafts
	// perDay is the overlay schema's maximum of a pre-approval's daily cap.
	perDay int
	// limits are MaxPerRule and MaxNewPerAgent (a test lowers them).
	limits limits
	audit  audit.AuditWriter
	// runInterval throttles "run now" (WithRunInterval).
	runInterval time.Duration
}

// NewService serves the advisor over db (the tenant-bound application role).
func NewService(db *sql.DB, opts ...Option) *Service {
	s := &Service{db: db, now: time.Now, ids: types.NewUUIDv7, cfg: DefaultConfig(), perDay: maxPerDay(),
		limits: limits{perRule: MaxPerRule, perAgent: MaxNewPerAgent}, runInterval: MinRunInterval}
	for _, opt := range opts {
		opt(s)
	}
	return s
}

func (s *Service) enabled(ctx context.Context) bool {
	return s != nil && s.pack != nil && s.pack(ctx)
}

func (s *Service) clock() time.Time { return s.now().UTC().Truncate(time.Microsecond) }

// authorize refuses before any database access: pack (404), identity (401), RBAC (403) and,
// for a write, a human principal (403). A read needs agent.manage or audit.read; a write
// (dismiss, convert, run) needs policy.draft (rbac.matrix.v2).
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
	if !write {
		if !rbac.Allowed(actor.Role, manageCapability) && !rbac.Allowed(actor.Role, readCapability) {
			return tenancy.Scope{}, Actor{}, ErrForbidden
		}
		return scope, actor, nil
	}
	if !rbac.Allowed(actor.Role, draftAction) {
		return tenancy.Scope{}, Actor{}, ErrForbidden
	}
	if actor.PrincipalType != platformv1.PrincipalTypeV1_PRINCIPAL_TYPE_V1_USER {
		return tenancy.Scope{}, Actor{}, reasonErr(ErrForbidden, ReasonHumanOnly)
	}
	return scope, actor, nil
}

// inTx runs fn in one tenant-bound transaction. Any error rolls back; a domain error is
// returned as it is and every database detail is hidden behind ErrUnavailable.
func (s *Service) inTx(ctx context.Context, write bool, fn func(*sql.Tx) error) error {
	if s.db == nil {
		return ErrUnavailable
	}
	tx, err := s.db.BeginTx(ctx, &sql.TxOptions{ReadOnly: !write})
	if err != nil {
		return ErrUnavailable
	}
	defer func() { _ = tx.Rollback() }()
	if err = tenancy.BindTx(ctx, tx); err != nil {
		return ErrUnavailable
	}
	if err = fn(tx); err != nil {
		return storeErr(err)
	}
	if err = tx.Commit(); err != nil {
		return ErrUnavailable
	}
	return nil
}

func storeErr(err error) error {
	for _, known := range []error{ErrNotFound, ErrConflict, ErrPrecondition, ErrInvalid, ErrForbidden, ErrUnauthenticated, ErrUnavailable, ErrRateLimited} {
		if errors.Is(err, known) {
			return err
		}
	}
	return ErrUnavailable
}

// ---- reads ---------------------------------------------------------------------------------

// List returns one page of the tenant's proposals of one status (open unless the filter says
// otherwise), newest first.
func (s *Service) List(ctx context.Context, f ListFilter) (Page, error) {
	scope, _, err := s.authorize(ctx, false)
	if err != nil {
		return Page{}, err
	}
	if f.Status == "" {
		f.Status = StatusOpen
	}
	if !statuses[f.Status] || (f.Rule != "" && !rules[f.Rule]) || f.Limit < 0 || f.Limit > MaxPage {
		return Page{}, ErrInvalid
	}
	limit := f.Limit
	if limit == 0 {
		limit = DefaultPage
	}
	if f.Cursor != "" {
		if _, _, err = decodeCursor(f.Cursor); err != nil {
			return Page{}, err
		}
	}
	var page Page
	err = s.inTx(ctx, false, func(tx *sql.Tx) error {
		var err error
		page, err = listRows(ctx, tx, scope.TenantID, f, limit)
		return err
	})
	return page, err
}

// Get reads one proposal; another tenant's is the same 404 as a missing one.
func (s *Service) Get(ctx context.Context, id string) (Proposal, error) {
	if _, _, err := s.authorize(ctx, false); err != nil {
		return Proposal{}, err
	}
	var out Proposal
	err := s.inTx(ctx, false, func(tx *sql.Tx) error {
		r, err := rowByID(ctx, tx, id, false)
		if err != nil {
			return err
		}
		out = r.view()
		return nil
	})
	return out, err
}

// Status reports whether the periodic runner is on, the window, the tenant's last run and how
// many of its proposals are open.
func (s *Service) Status(ctx context.Context) (Status, error) {
	scope, _, err := s.authorize(ctx, false)
	if err != nil {
		return Status{}, err
	}
	out := Status{Enabled: s.cfg.Enabled, WindowDays: s.cfg.WindowDays}
	err = s.inTx(ctx, false, func(tx *sql.Tx) error {
		var err error
		if out.LastRunAt, err = lastRun(ctx, tx); err != nil {
			return err
		}
		out.Open, err = countOpen(ctx, tx, scope.TenantID)
		return err
	})
	return out, err
}

// ---- runs ----------------------------------------------------------------------------------

// Run evaluates the rules for the caller's tenant now (the "run now" route). It works whether
// or not the periodic runner is on. It waits for a run of the same tenant that is in progress
// and then runs: two runs of one tenant never overlap.: it is refused (429
// run_throttled) when the tenant's last run, periodic or not, ended less than the run interval
// (MinRunInterval) before, and a run writes one audit row with the person as actor.
func (s *Service) Run(ctx context.Context) (RunResult, error) {
	scope, actor, err := s.authorize(ctx, true)
	if err != nil {
		return RunResult{}, err
	}
	result, _, err := s.run(ctx, scope, true, &actor)
	return result, err
}

// RunTenant is one periodic run of the tenant bound to ctx (tenancy.WithTenant), for the
// runner in cmd/control-api. It has no caller: it only reads the tenant's decisions,
// delegations, tool registry and approval requests and writes proposals. ran is false, with no
// error, when the tenant is not entitled to the pack or another run of the tenant is in
// progress. left is how many candidates the run found and did not raise because of MaxPerRule
// or MaxNewPerAgent (a later run raises them once the ones before them are decided); the
// runner logs it.
func (s *Service) RunTenant(ctx context.Context) (ran bool, left int, err error) {
	if !s.enabled(ctx) {
		return false, 0, nil
	}
	scope, ok := tenancy.FromContext(ctx)
	if !ok {
		return false, 0, ErrUnauthenticated
	}
	result, ran, err := s.run(ctx, scope, false, nil)
	return ran, result.left, err
}

// run is one run in one transaction, under the tenant's advisory lock: the three rules, one
// upsert per candidate, and the record of the run. Everything it writes is in the advisor's two
// tables, and, for a "run now" (by is the person), its audit row.
func (s *Service) run(ctx context.Context, scope tenancy.Scope, wait bool, by *Actor) (RunResult, bool, error) {
	var (
		result RunResult
		ran    bool
	)
	err := s.inTx(ctx, true, func(tx *sql.Tx) error {
		name := scope.TenantID + ":policy-advisor:run"
		if wait {
			if _, err := tx.ExecContext(ctx, "SELECT pg_advisory_xact_lock(hashtextextended($1, 0))", name); err != nil {
				return err
			}
		} else {
			var locked bool
			if err := tx.QueryRowContext(ctx, "SELECT pg_try_advisory_xact_lock(hashtextextended($1, 0))", name).Scan(&locked); err != nil || !locked {
				return err
			}
		}
		// The window ends when the lock is held, so a run that waited sees what the run before it wrote.
		now := s.clock()
		if by != nil && s.runInterval > 0 {
			last, err := lastRun(ctx, tx)
			if err != nil {
				return err
			}
			if last != nil && now.Before(last.Add(s.runInterval)) {
				return reasonErr(ErrRateLimited, ReasonRunThrottled)
			}
		}
		from := now.Add(-time.Duration(s.cfg.WindowDays) * 24 * time.Hour)
		found, left, err := evaluate(ctx, tx, scope.TenantID, s.cfg, s.perDay, s.limits, from, now)
		if err != nil {
			return err
		}
		result = RunResult{RanAt: now, left: left}
		for _, c := range found {
			id, err := s.ids()
			if err != nil || !validUUID(id) {
				return ErrUnavailable
			}
			inserted, written, err := upsert(ctx, tx, id, c, from, now, now)
			if err != nil {
				return err
			}
			switch {
			case inserted:
				result.Created++
			case written:
				result.Unchanged++
			}
		}
		if result.Open, err = countOpen(ctx, tx, scope.TenantID); err != nil {
			return err
		}
		ran = true
		if err = recordRun(ctx, tx, s.cfg.WindowDays, result); err != nil {
			return err
		}
		if by == nil {
			return nil
		}
		return s.recordRunNow(ctx, tx, scope, *by, now, result)
	})
	if err != nil {
		return RunResult{}, false, err
	}
	return result, ran, nil
}

// ---- decisions of a person -----------------------------------------------------------------

func principalDigest(tenantID, principalID string) string {
	sum := sha256.Sum256([]byte("ent-harness/actor/v1:" + tenantID + ":" + strings.ToLower(principalID)))
	return "principal:" + hex.EncodeToString(sum[:])
}

func digestOf(v string) string {
	sum := sha256.Sum256([]byte("ent-harness/policy-advisor/subject/v1:" + v))
	return hex.EncodeToString(sum[:])
}

// record appends the audit row of a person's decision in the decision's transaction, with the
// person as actor. The payload carries no identifier (the audit writer refuses any UUID) and
// none of the person's words: the proposal is named by a digest of its id.
func (s *Service) record(ctx context.Context, tx *sql.Tx, scope tenancy.Scope, actor Actor, at time.Time, action string, r row, extra map[string]string) error {
	data := map[string]string{"rule": r.Rule, "action_kind": r.ActionKind, "capability": r.Capability, "proposal_sha256": digestOf(r.ID)}
	for k, v := range extra {
		data[k] = v
	}
	payload, err := json.Marshal(data)
	if err != nil {
		return ErrUnavailable
	}
	if _, err = s.audit.AppendTx(ctx, tx, audit.Event{TenantID: scope.TenantID, OccurredAt: at, Actor: principalDigest(scope.TenantID, actor.PrincipalID),
		Action: action, Resource: resourceProposal, Outcome: "success", RequestID: actor.RequestID, TraceID: actor.TraceID,
		PolicyBundle: rbac.BundleID(), Payload: payload}); err != nil {
		return ErrUnavailable
	}
	return nil
}

// recordRunNow appends the audit row of a "run now": the person, the window and the counts.
func (s *Service) recordRunNow(ctx context.Context, tx *sql.Tx, scope tenancy.Scope, actor Actor, at time.Time, result RunResult) error {
	payload, err := json.Marshal(map[string]string{"window_days": strconv.Itoa(s.cfg.WindowDays), "created": strconv.Itoa(result.Created),
		"unchanged": strconv.Itoa(result.Unchanged), "open": strconv.Itoa(result.Open)})
	if err != nil {
		return ErrUnavailable
	}
	if _, err = s.audit.AppendTx(ctx, tx, audit.Event{TenantID: scope.TenantID, OccurredAt: at, Actor: principalDigest(scope.TenantID, actor.PrincipalID),
		Action: ActionRun, Resource: resourceRun, Outcome: "success", RequestID: actor.RequestID, TraceID: actor.TraceID,
		PolicyBundle: rbac.BundleID(), Payload: payload}); err != nil {
		return ErrUnavailable
	}
	return nil
}

// validReason accepts a dismissal reason of 1 to MaxDismissReason characters that says
// something: valid UTF-8, not only white space, no control character but a line break or a tab.
func validReason(reason string) bool {
	if !utf8.ValidString(reason) || strings.TrimSpace(reason) == "" || utf8.RuneCountInString(reason) > MaxDismissReason {
		return false
	}
	return !strings.ContainsFunc(reason, func(r rune) bool { return unicode.IsControl(r) && r != '\n' && r != '\r' && r != '\t' })
}

// Dismiss closes an open proposal with the person's reason (200). The same proposal (same
// rule, agent, capability, reason and action) is not raised again. A proposal that is not open
// is 409 not_open.
func (s *Service) Dismiss(ctx context.Context, id, reason string) (Proposal, error) {
	scope, actor, err := s.authorize(ctx, true)
	if err != nil {
		return Proposal{}, err
	}
	if !validReason(reason) {
		return Proposal{}, ErrInvalid
	}
	var out Proposal
	err = s.inTx(ctx, true, func(tx *sql.Tx) error {
		r, err := rowByID(ctx, tx, id, true)
		if err != nil {
			return err
		}
		if r.Status != StatusOpen {
			return reasonErr(ErrConflict, ReasonNotOpen)
		}
		now := s.clock()
		if err = markDismissed(ctx, tx, r.ID, actor.PrincipalID, reason, now); err != nil {
			return err
		}
		if err = s.record(ctx, tx, scope, actor, now, ActionDismiss, r, map[string]string{"reason_characters": strconv.Itoa(utf8.RuneCountInString(reason))}); err != nil {
			return err
		}
		if r, err = rowByID(ctx, tx, id, false); err != nil {
			return err
		}
		out = r.view()
		return nil
	})
	return out, err
}

// draftErr maps a refusal of the draft store onto the advisor's errors, keeping the store's
// fixed reason and pointers.
func draftErr(err error) error {
	var own *ReasonError
	if errors.As(err, &own) {
		return err
	}
	kind := ErrUnavailable
	switch status, _ := policystudio.StatusOf(err); status {
	case 400:
		kind = ErrInvalid
	case 401:
		kind = ErrUnauthenticated
	case 403:
		kind = ErrForbidden
	case 404:
		kind = ErrNotFound
	case 409:
		kind = ErrConflict
	case 412:
		kind = ErrPrecondition
	}
	var reason *policystudio.ReasonError
	if errors.As(err, &reason) {
		return reasonErr(kind, reason.Reason, reason.Pointers...)
	}
	return kind
}

// staleSince reports whether an always_approved proposal no longer holds: since its
// evidence window began a person denied, or let expire, an approval request of its agent and
// capability (the run's own test), or the gateway denied that pair, outside a dry run, for a
// reason other than the hold. The other rules are not re-read here: their proposals restrict.
func staleSince(ctx context.Context, tx *sql.Tx, r row) (bool, error) {
	if r.Rule != RuleAlwaysApproved || !r.AgentID.Valid {
		return false, nil
	}
	var stale bool
	err := tx.QueryRowContext(ctx, `SELECT EXISTS (
		SELECT 1 FROM hitl_approval_requests q
		WHERE q.tenant_id = `+boundTenant+` AND q.capability = $2 AND q.state IN ('denied', 'expired') AND q.decided_at >= $3
		  AND (q.requester_principal_id = $1::uuid OR EXISTS (
			SELECT 1 FROM agent_runs ar JOIN agent_versions av ON av.id = ar.agent_version_id AND av.tenant_id = ar.tenant_id
			WHERE ar.id = q.agent_run_id AND ar.tenant_id = q.tenant_id AND av.agent_id = $1::uuid))
	) OR EXISTS (
		SELECT 1 FROM policy_decisions d
		WHERE d.tenant_id = `+boundTenant+` AND d.agent_id = $1::uuid AND d.capability = $2 AND d.occurred_at >= $3
		  AND NOT d.dry_run AND d.outcome = 'denied' AND d.reason <> '`+HoldReason+`'
	)`, r.AgentID.String, r.Capability, r.From).Scan(&stale)
	return stale, err
}

// Convert adds an open proposal's change to the tenant's policy draft and marks the proposal
// converted, in one transaction (200). The draft is the tenant's most recently changed draft
// in state 'draft', or a new one started from the current version (from the template's default
// overlay when nothing is published); the change goes through the Policy Studio's own draft
// store, which validates it against the template and audits it. Nothing is published and no
// change request is filed: the draft still needs its test run and a second person. A change
// that is already in the draft adds nothing to it. A proposal that is not open is 409 not_open;
// a delegation kind is 409 not_convertible (a person applies it on the delegations page).
func (s *Service) Convert(ctx context.Context, id string) (Converted, error) {
	scope, actor, err := s.authorize(ctx, true)
	if err != nil {
		return Converted{}, err
	}
	if !validUUID(id) {
		return Converted{}, ErrNotFound
	}
	var out Converted
	err = s.inTx(ctx, true, func(tx *sql.Tx) error {
		r, err := rowByID(ctx, tx, id, true)
		if err != nil {
			return err
		}
		if r.Status != StatusOpen {
			return reasonErr(ErrConflict, ReasonNotOpen)
		}
		if !convertible(r.ActionKind) {
			return reasonErr(ErrConflict, ReasonNotConvertible)
		}
		if s.drafts == nil {
			return reasonErr(ErrUnavailable, ReasonNoDrafts)
		}
		// what the proposal rests on is checked again now, not only at its last run.
		if stale, err := staleSince(ctx, tx, r); err != nil {
			return ErrUnavailable
		} else if stale {
			return reasonErr(ErrPrecondition, ReasonStale)
		}
		draftID, err := s.drafts.AmendDraftTx(ctx, tx, convertKey+r.ID, OverlayTemplate, func(templateID string, overlay json.RawMessage) (json.RawMessage, error) {
			return amendOverlay(templateID, overlay, r)
		})
		if err != nil {
			return draftErr(err)
		}
		if !validUUID(draftID) {
			return ErrUnavailable
		}
		now := s.clock()
		if err = markConverted(ctx, tx, r.ID, actor.PrincipalID, draftID, now); err != nil {
			return err
		}
		// The draft store's audit row of this edit carries the same key digest and names the
		// advisor as its origin, so the two rows are joined.
		if err = s.record(ctx, tx, scope, actor, now, ActionConvert, r, map[string]string{"origin_key_sha256": policystudio.AmendKeyDigest(convertKey + r.ID)}); err != nil {
			return err
		}
		if r, err = rowByID(ctx, tx, id, false); err != nil {
			return err
		}
		out = Converted{Proposal: r.view(), DraftID: draftID}
		return nil
	})
	return out, err
}
