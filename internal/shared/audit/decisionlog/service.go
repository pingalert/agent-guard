package decisionlog

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/pingalert/agent-guard/internal/shared/audit"
	"github.com/pingalert/agent-guard/internal/shared/rbac"
	"github.com/pingalert/agent-guard/internal/shared/tenancy"
	"github.com/pingalert/agent-guard/internal/shared/types"
)

// Capabilities that may read the log: auditors and admins (audit.read) and whoever manages
// agents (agent.manage), the same pair the run timeline accepts.
const (
	auditCapability  = "audit.read"
	manageCapability = "agent.manage"
)

// The audit row a read appends, like every other audit read.
const (
	actionRead      = "audit.read"
	resourceList    = "policy_decisions"
	resourceSummary = "policy_decisions_summary"
)

// Actor is the authenticated caller, bound by the composition root's bridge.
type Actor struct {
	PrincipalID string
	Role        string
	RequestID   string
	TraceID     string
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

// Service reads the log in the tenant bound to the request context.
type Service struct {
	db      *sql.DB
	audit   audit.AuditWriter
	enabled func(context.Context) bool
	clock   func() time.Time
}

// Option configures a Service.
type Option func(*Service)

// WithPack sets the per-tenant gate of Pack. Without it every read is ErrNotFound.
func WithPack(enabled func(context.Context) bool) Option {
	return func(s *Service) { s.enabled = enabled }
}

// WithClock replaces the clock (tests).
func WithClock(clock func() time.Time) Option {
	return func(s *Service) {
		if clock != nil {
			s.clock = clock
		}
	}
}

// NewService builds the read service over db, the tenancy_app pool. A nil db answers
// ErrUnavailable.
func NewService(db *sql.DB, opts ...Option) *Service {
	s := &Service{db: db, clock: func() time.Time { return time.Now().UTC() }}
	for _, opt := range opts {
		opt(s)
	}
	return s
}

// authorize is the order every read follows: pack off is an indistinguishable 404, then the
// caller must be authenticated, then hold one of the two capabilities.
func (s *Service) authorize(ctx context.Context) (tenancy.Scope, Actor, error) {
	if s == nil || s.enabled == nil || !s.enabled(ctx) {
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
	if !rbac.Allowed(actor.Role, auditCapability) && !rbac.Allowed(actor.Role, manageCapability) {
		return tenancy.Scope{}, Actor{}, ErrForbidden
	}
	return scope, actor, nil
}

// window resolves the time range of a filter: both ends given, one end given (the other is
// DefaultRange away, To never after now) or neither (the last DefaultRange). A range that
// ends before it starts is ErrInvalid; one wider than MaxRange is ErrRangeTooLarge.
func window(f Filter, now time.Time) (time.Time, time.Time, error) {
	from, to := f.From, f.To
	switch {
	case from.IsZero() && to.IsZero():
		to = now
		from = to.Add(-DefaultRange)
	case from.IsZero():
		from = to.Add(-DefaultRange)
	case to.IsZero():
		to = now
	}
	from, to = from.UTC(), to.UTC()
	if to.Before(from) {
		return time.Time{}, time.Time{}, ErrInvalid
	}
	if to.Sub(from) > MaxRange {
		return time.Time{}, time.Time{}, ErrRangeTooLarge
	}
	return from, to, nil
}

// printable reports a value that can be compared with a text column: valid UTF-8 of at most
// max characters with no control characters.
func printable(s string, max int) bool {
	if !utf8.ValidString(s) || utf8.RuneCountInString(s) > max {
		return false
	}
	return !strings.ContainsFunc(s, unicode.IsControl)
}

// validate checks every filter value against the grammar of its column, so a value that could
// never match is a 400 and nothing unvalidated reaches a query parameter.
func validate(f Filter) error {
	switch {
	case f.Outcome != "" && !outcomes[f.Outcome],
		f.Reason != "" && !reasonName.MatchString(f.Reason),
		f.Stage != "" && !stageName.MatchString(f.Stage),
		f.Capability != "" && !printable(f.Capability, maxCapability),
		f.PolicyBundle != "" && !printable(f.PolicyBundle, maxPolicyBundle),
		f.AgentID != "" && !types.Valid(types.AgentID(f.AgentID)),
		f.RunID != "" && !types.Valid(types.AgentRunID(f.RunID)),
		f.Limit < 0 || f.Limit > MaxPage:
		return ErrInvalid
	}
	return nil
}

// filterNames lists the filters a read used, by name only: an audit payload never carries
// their values (ids are refused there, and a value is the caller's, not evidence).
func filterNames(f Filter) string {
	var names []string
	for _, filter := range []struct{ name, value string }{
		{"outcome", f.Outcome}, {"reason", f.Reason}, {"capability", f.Capability}, {"agent_id", f.AgentID}, {"run_id", f.RunID},
		{"stage", f.Stage}, {"policy_bundle", f.PolicyBundle},
	} {
		if filter.value != "" {
			names = append(names, filter.name)
		}
	}
	if len(names) == 0 {
		return "none"
	}
	return strings.Join(names, ",")
}

// begin opens the tenant-bound transaction of one read. It is not read-only: the read's
// audit row is appended in it.
func (s *Service) begin(ctx context.Context) (*sql.Tx, error) {
	if s.db == nil {
		return nil, ErrUnavailable
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, ErrUnavailable
	}
	if err = tenancy.BindTx(ctx, tx); err != nil {
		_ = tx.Rollback()
		return nil, ErrUnavailable
	}
	return tx, nil
}

// appendRead appends the audit.read row of a read and commits. A read that cannot be audited
// is ErrUnavailable and returns nothing.
func (s *Service) appendRead(ctx context.Context, tx *sql.Tx, scope tenancy.Scope, actor Actor, now time.Time, resource string, payload map[string]string) error {
	raw, err := json.Marshal(payload)
	if err != nil {
		return ErrUnavailable
	}
	sum := sha256.Sum256([]byte("ent-harness/actor/v1:" + scope.TenantID + ":" + actor.PrincipalID))
	if _, err = s.audit.AppendTx(ctx, tx, audit.Event{
		TenantID: scope.TenantID, OccurredAt: now, Actor: "principal:" + hex.EncodeToString(sum[:]), Action: actionRead, Resource: resource,
		Outcome: "allowed", RequestID: actor.RequestID, TraceID: actor.TraceID, PolicyBundle: rbac.BundleID(), Payload: raw,
	}); err != nil {
		return ErrUnavailable
	}
	if err = tx.Commit(); err != nil {
		return ErrUnavailable
	}
	return nil
}

// List returns one page of the tenant's decisions in the window, newest first (occurred_at,
// then id, descending). The read appends an audit.read row in the same transaction.
func (s *Service) List(ctx context.Context, f Filter) (Page, error) {
	scope, actor, err := s.authorize(ctx)
	if err != nil {
		return Page{}, err
	}
	if err = validate(f); err != nil {
		return Page{}, err
	}
	now := s.clock().UTC()
	if f.From, f.To, err = window(f, now); err != nil {
		return Page{}, err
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
	tx, err := s.begin(ctx)
	if err != nil {
		return Page{}, err
	}
	defer func() { _ = tx.Rollback() }()
	page, err := listRows(ctx, tx, scope.TenantID, f, limit)
	if err != nil {
		return Page{}, err
	}
	if err = s.appendRead(ctx, tx, scope, actor, now, resourceList, map[string]string{
		"items": strconv.Itoa(len(page.Items)), "more": strconv.FormatBool(page.NextCursor != nil), "filters": filterNames(f),
		"window_from": f.From.Format(time.RFC3339), "window_to": f.To.Format(time.RFC3339),
	}); err != nil {
		return Page{}, err
	}
	return page, nil
}

// Summarize counts the tenant's decisions in the window, grouped by one or two of the group
// keys. Limit and Cursor do not apply. The read appends an audit.read row in the same
// transaction.
func (s *Service) Summarize(ctx context.Context, f Filter, groupBy []string) (Summary, error) {
	scope, actor, err := s.authorize(ctx)
	if err != nil {
		return Summary{}, err
	}
	if len(groupBy) < 1 || len(groupBy) > 2 || (len(groupBy) == 2 && groupBy[0] == groupBy[1]) || f.Limit != 0 || f.Cursor != "" {
		return Summary{}, ErrInvalid
	}
	for _, key := range groupBy {
		if _, ok := groupColumns[key]; !ok {
			return Summary{}, ErrInvalid
		}
	}
	if err = validate(f); err != nil {
		return Summary{}, err
	}
	now := s.clock().UTC()
	if f.From, f.To, err = window(f, now); err != nil {
		return Summary{}, err
	}
	tx, err := s.begin(ctx)
	if err != nil {
		return Summary{}, err
	}
	defer func() { _ = tx.Rollback() }()
	summary := Summary{From: f.From, To: f.To, GroupBy: slices.Clone(groupBy)}
	if summary.Groups, summary.Total, summary.Truncated, err = summaryRows(ctx, tx, scope.TenantID, f, groupBy); err != nil {
		return Summary{}, err
	}
	if err = s.appendRead(ctx, tx, scope, actor, now, resourceSummary, map[string]string{
		"groups": strconv.Itoa(len(summary.Groups)), "truncated": strconv.FormatBool(summary.Truncated), "group_by": strings.Join(groupBy, ","),
		"filters": filterNames(f), "window_from": f.From.Format(time.RFC3339), "window_to": f.To.Format(time.RFC3339),
	}); err != nil {
		return Summary{}, err
	}
	return summary, nil
}
