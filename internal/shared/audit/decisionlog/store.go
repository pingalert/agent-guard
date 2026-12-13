package decisionlog

import (
	"context"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"errors"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/pingalert/agent-guard/internal/shared/guardrail"
	"github.com/pingalert/agent-guard/internal/shared/tenancy"
	"github.com/pingalert/agent-guard/internal/shared/types"
	"github.com/lib/pq"
)

// insertDecision writes one row in the tenant the transaction is bound to: tenant_id is the
// bound setting itself, never a value from the caller.
const insertDecision = `INSERT INTO policy_decisions (id, tenant_id, audit_event_id, occurred_at, outcome, stage, reason, reasons,
	capability, tool_version, environment, dry_run, principal_type, agent_id, agent_version_id, agent_run_id, action_id,
	risk_score, risk_decision, policy_bundle, delegation_id, approval_id, kill_id, request_id, trace_id,
	input_json, policy_outcome, signature, key_id, alternative_tool, taint_labels, alternative_args, alternative_reason, chain_diagnostics,
	classifier, classifier_score, segments_source, credential_mode, standing)
	VALUES ($1, nullif(current_setting('app.tenant_id', true), '')::uuid, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16,
	$17, $18, $19, $20, $21, $22, $23, $24, $25::jsonb, $26, $27, $28, $29, $30, $31, $32, $33::jsonb, $34, $35, $36, $37, $38)`

// InsertTx records e in tx, which must be the tenant-bound transaction that appended e's audit
// row: the table's trigger refuses a row whose audit event is not an agp.tool.invoke row of
// the bound tenant with the same timestamp and outcome. It returns the new row's id. It never
// commits or rolls back tx; on error the caller rolls back, so the audit row and the decision
// row are written together or not at all.
func InsertTx(ctx context.Context, tx *sql.Tx, e Entry) (string, error) {
	return InsertSignedTx(ctx, tx, e, nil)
}

// InsertSignedTx is InsertTx that also signs the row with signer (verdict.go) over the
// tenant bound to ctx, as a v2 verdict (its stage signed). A nil signer writes the row
// unsigned.
func InsertSignedTx(ctx context.Context, tx *sql.Tx, e Entry, signer *VerdictSigner) (string, error) {
	if tx == nil {
		return "", ErrUnavailable
	}
	row, err := normalize(e)
	if err != nil {
		return "", err
	}
	// the guard's chain_diagnostics, NULL when there are none. They are not part of the verdict.
	var chain []byte
	if len(row.ChainDiagnostics) > 0 {
		if chain, err = json.Marshal(row.ChainDiagnostics); err != nil {
			return "", ErrInvalid
		}
	}
	id, err := types.NewUUIDv7()
	if err != nil {
		return "", ErrUnavailable
	}
	var signature, keyID any
	if signer != nil {
		scope, ok := tenancy.FromContext(ctx)
		if !ok {
			return "", ErrUnavailable
		}
		// Every row is signed as a v2 verdict, over its stage too.
		sig, err := signer.Sign(NewVerdictWithAlternative(id, scope.TenantID, row.OccurredAt, row.Input, row.PolicyBundle, row.Outcome, row.PolicyOutcome,
			Alternative{Tool: row.AlternativeTool, Args: row.AlternativeArgs, Reason: row.AlternativeReason}).WithStage(row.Stage))
		if err != nil {
			return "", err
		}
		signature, keyID = sig, signer.KeyID()
	}
	if _, err = tx.ExecContext(ctx, insertDecision, id, row.AuditEventID, row.OccurredAt, row.Outcome, row.Stage, row.Reason, pq.Array(row.Reasons),
		row.Capability, positive(row.ToolVersion), row.Environment, row.DryRun, row.PrincipalType, optional(row.AgentID), optional(row.AgentVersionID),
		optional(row.AgentRunID), optional(row.ActionID), score(row.RiskScore), optional(row.RiskDecision), row.PolicyBundle,
		optional(row.DelegationID), optional(row.ApprovalID), optional(row.KillID), row.RequestID, optional(row.TraceID),
		optional(string(row.Input)), optional(row.PolicyOutcome), signature, keyID, optional(row.AlternativeTool), pq.Array(row.TaintLabels), optional(string(row.AlternativeArgs)), optional(row.AlternativeReason),
		optional(string(chain)), optional(row.Classifier), score(row.ClassifierScore), optional(row.SegmentsSource),
		optional(row.CredentialMode), standing(row.CredentialMode)); err != nil {
		return "", err
	}
	return id, nil
}

// normalize validates an entry against the table's constraints before the insert, so a
// malformed fact is refused here with ErrInvalid rather than by a constraint, and applies the
// two documented cuts (capability, environment).
func normalize(e Entry) (Entry, error) {
	e.Capability, e.Environment = clip(e.Capability, maxCapability), clip(e.Environment, maxEnvironment)
	if !uuidText.MatchString(e.AuditEventID) || e.OccurredAt.IsZero() || !outcomes[e.Outcome] || !stageName.MatchString(e.Stage) ||
		!reasonName.MatchString(e.Reason) || e.Capability == "" || e.Environment == "" || !principalTypes[e.PrincipalType] ||
		utf8.RuneCountInString(e.PolicyBundle) > maxPolicyBundle || e.RequestID == "" || len(e.RequestID) > 256 || len(e.TraceID) > 256 {
		return Entry{}, ErrInvalid
	}
	if len(e.Reasons) == 0 {
		e.Reasons = []string{e.Reason}
	}
	if len(e.Reasons) > maxReasons {
		e.Reasons = e.Reasons[:maxReasons]
	}
	e.Reasons = append([]string(nil), e.Reasons...)
	for _, reason := range e.Reasons {
		if !reasonName.MatchString(reason) {
			return Entry{}, ErrInvalid
		}
	}
	for _, id := range []string{e.AgentID, e.AgentVersionID, e.AgentRunID, e.ActionID, e.DelegationID, e.ApprovalID, e.KillID} {
		if id != "" && !uuidText.MatchString(id) {
			return Entry{}, ErrInvalid
		}
	}
	// Only an agent caller has an agent, a version or a run (the trail link's rule).
	if (e.AgentID == "" && (e.AgentVersionID != "" || e.AgentRunID != "")) || (e.AgentID != "" && e.PrincipalType != PrincipalAgent) {
		return Entry{}, ErrInvalid
	}
	if e.RiskScore != nil && (*e.RiskScore < 0 || *e.RiskScore > 100 || e.RiskDecision == "") {
		return Entry{}, ErrInvalid
	}
	if e.RiskDecision != "" && !riskDecisions[e.RiskDecision] {
		return Entry{}, ErrInvalid
	}
	// The policy input is kept only as one canonical JSON object within MaxInputBytes, and only
	// with the policy's own outcome: a row has both or neither. An input that does not fit is
	// dropped (the decision then replays as input_unavailable), never a reason to refuse the row.
	if len(e.Input) > 0 || e.PolicyOutcome != "" {
		canonical, ok := CanonicalInput(e.Input)
		if !ok || !policyOutcomes[e.PolicyOutcome] {
			e.Input, e.PolicyOutcome = nil, ""
		} else {
			e.Input = canonical
		}
	}
	// A steered row names its alternative tool, and only a steered row has one (governance 0021).
	if (e.Outcome == OutcomeSteered) != (e.AlternativeTool != "") ||
		e.AlternativeTool != "" && (len(e.AlternativeTool) > maxAlternativeTool || !toolName.MatchString(e.AlternativeTool)) {
		return Entry{}, ErrInvalid
	}
	// A steer's replacement arguments and reason belong to a steered row only: the
	// arguments are stored canonical, the reason as given within its bound.
	if (len(e.AlternativeArgs) > 0 || e.AlternativeReason != "") && e.AlternativeTool == "" {
		return Entry{}, ErrInvalid
	}
	if len(e.AlternativeArgs) > 0 {
		canonical, ok := CanonicalArgs(e.AlternativeArgs)
		if !ok {
			return Entry{}, ErrInvalid
		}
		e.AlternativeArgs = canonical
	}
	if e.AlternativeReason != "" && (utf8.RuneCountInString(e.AlternativeReason) > MaxAlternativeReasonRunes || !utf8.ValidString(e.AlternativeReason) ||
		strings.ContainsRune(e.AlternativeReason, 0)) {
		return Entry{}, ErrInvalid
	}
	// Taint labels: each a taint label, at most MaxTaintLabels, stored sorted and
	// deduplicated, never NULL.
	if len(e.TaintLabels) > MaxTaintLabels {
		return Entry{}, ErrInvalid
	}
	labels := make([]string, 0, len(e.TaintLabels))
	for _, label := range e.TaintLabels {
		if !taintLabel.MatchString(label) {
			return Entry{}, ErrInvalid
		}
		labels = append(labels, label)
	}
	slices.Sort(labels)
	e.TaintLabels = slices.Compact(labels)
	// chain_diagnostics belong to a peer-call deny only, in the shape ValidChainDiagnostics accepts
	// (the column's CHECK binds the stage and outcome too). The row keeps its own copy.
	if len(e.ChainDiagnostics) > 0 {
		if e.Stage != stagePeerCall || e.Outcome != OutcomeDenied || !ValidChainDiagnostics(e.ChainDiagnostics) {
			return Entry{}, ErrInvalid
		}
		e.ChainDiagnostics = append([]ChainLink(nil), e.ChainDiagnostics...)
	} else {
		e.ChainDiagnostics = nil
	}
	// the guardrail's identity in its grammar, its score 0..100 and only with it.
	if e.Classifier != "" {
		if _, ok := guardrail.ParseIdentity(e.Classifier); !ok {
			return Entry{}, ErrInvalid
		}
	}
	if e.ClassifierScore != nil && e.Classifier == "" {
		return Entry{}, ErrInvalid
	}
	if e.ClassifierScore != nil && (*e.ClassifierScore < 0 || *e.ClassifierScore > 100) {
		return Entry{}, ErrInvalid
	}
	// segments_source is one of its three values, or empty (NULL).
	if e.SegmentsSource != "" && !ValidSegmentsSource(e.SegmentsSource) {
		return Entry{}, ErrInvalid
	}
	// credential_mode is one of its three modes, or empty (NULL).
	if e.CredentialMode != "" && !ValidCredentialMode(e.CredentialMode) {
		return Entry{}, ErrInvalid
	}
	e.OccurredAt = e.OccurredAt.UTC().Truncate(time.Microsecond)
	return e, nil
}

// stagePeerCall is the gateway's PeerCall guard stage (internal/exec/toolgw StagePeerCall), the only stage
// whose deny carries chain_diagnostics.
const stagePeerCall = "peer_call"

// injectionOf returns the untrusted segment of a stored policy input's instruction source with the
// highest injection score, when that score reaches the row's threshold (the first such segment on
// a tie). The row's threshold is its policy's: a row the policy decided on prompt_injection
// (reasons) had a segment at or above the tenant's own threshold, whatever it is, so its
// strongest untrusted segment is named; any other row is named from InjectionThreshold, the
// platform default. Only a segment in the input's own shape counts: an untrusted origin, an
// integer score in 0..100; its top signal is kept only in the reason grammar. Anything else shows
// nothing.
func injectionOf(segments sql.NullString, reasons []string) *Injection {
	if !segments.Valid {
		return nil
	}
	threshold := InjectionThreshold
	if slices.Contains(reasons, reasonPromptInjection) {
		threshold = 0
	}
	var list []struct {
		Origin         string          `json:"origin"`
		Authority      string          `json:"authority"`
		InjectionScore json.RawMessage `json:"injection_score"`
		Signals        []string        `json:"signals"`
	}
	if json.Unmarshal([]byte(segments.String), &list) != nil {
		return nil
	}
	var best *Injection
	for _, seg := range list {
		score, err := strconv.Atoi(string(seg.InjectionScore))
		if err != nil || score < threshold || score > 100 || seg.Authority != "untrusted" || !untrustedOrigins[seg.Origin] {
			continue
		}
		if best != nil && score <= best.Score {
			continue
		}
		best = &Injection{Score: score, Origin: seg.Origin}
		if len(seg.Signals) > 0 && reasonName.MatchString(seg.Signals[0]) {
			signal := seg.Signals[0]
			best.Signal = &signal
		}
	}
	return best
}

// reasonPromptInjection is the policy reason of a tripped injection check
// (internal/shared/policy ReasonPromptInjection).
const reasonPromptInjection = "prompt_injection"

var untrustedOrigins = map[string]bool{"tool_output": true, "web": true, "file": true}

// clip drops NUL bytes and invalid UTF-8 (neither can be stored as text) and cuts s to max
// characters.
func clip(s string, max int) string {
	s = strings.ReplaceAll(strings.ToValidUTF8(s, ""), "\x00", "")
	if utf8.RuneCountInString(s) <= max {
		return s
	}
	return string([]rune(s)[:max])
}

func optional(v string) any {
	if v == "" {
		return nil
	}
	return v
}

func positive(v int) any {
	if v < 1 {
		return nil
	}
	return v
}

// standing is the standing column of a row (shared 0029): NULL without a credential mode, true for
// the static mode alone.
func standing(mode string) any {
	if mode == "" {
		return nil
	}
	return StandingCredential(mode)
}

func score(v *int) any {
	if v == nil {
		return nil
	}
	return *v
}

// query builds a statement with numbered parameters.
type query struct {
	text strings.Builder
	args []any
}

func (q *query) arg(value any) string {
	q.args = append(q.args, value)
	return "$" + strconv.Itoa(len(q.args))
}

// where writes the predicates of a filter over policy_decisions d. The tenant predicate
// repeats what RLS already enforces so every index (all lead with tenant_id) is usable; the
// window is closed on both ends, like the evidence trail's.
func (q *query) where(tenantID string, f Filter) {
	q.text.WriteString(` WHERE d.tenant_id = ` + q.arg(tenantID) + `::uuid AND d.occurred_at >= ` + q.arg(f.From) + ` AND d.occurred_at <= ` + q.arg(f.To))
	for _, filter := range []struct{ column, value, cast string }{
		{"d.outcome", f.Outcome, ""}, {"d.reason", f.Reason, ""}, {"d.capability", f.Capability, ""}, {"d.agent_id", f.AgentID, "::uuid"},
		{"d.agent_run_id", f.RunID, "::uuid"}, {"d.stage", f.Stage, ""}, {"d.policy_bundle", f.PolicyBundle, ""},
	} {
		if filter.value != "" {
			q.text.WriteString(` AND ` + filter.column + ` = ` + q.arg(filter.value) + filter.cast)
		}
	}
}

// listColumns resolves the agent's name from the governance registry (a soft-deleted agent
// keeps its name; an agent the registry does not know is null).
const listColumns = `SELECT d.id::text, d.occurred_at, d.outcome, d.stage, d.reason, d.reasons, d.capability, d.tool_version, d.environment, d.dry_run,
	d.principal_type, d.agent_id::text, a.name, d.agent_version_id::text, d.agent_run_id::text, d.action_id::text, d.risk_score, d.risk_decision,
	d.policy_bundle, d.delegation_id::text, d.approval_id::text, d.kill_id::text, d.request_id, d.trace_id, d.audit_event_id::text,
	d.alternative_tool, d.input_json->'instruction_source'->'segments'`

const listFrom = ` FROM policy_decisions d LEFT JOIN agents a ON a.id = d.agent_id AND a.tenant_id = d.tenant_id`

// listQuery is the statement of one page: the filter, the keyset after the cursor's row, and
// one row more than the page to know whether another follows.
func listQuery(tenantID string, f Filter, limit int) (*query, error) {
	q := &query{}
	q.text.WriteString(listColumns + listFrom)
	q.where(tenantID, f)
	if f.Cursor != "" {
		at, id, err := decodeCursor(f.Cursor)
		if err != nil {
			return nil, err
		}
		q.text.WriteString(` AND (d.occurred_at, d.id) < (` + q.arg(at) + `, ` + q.arg(id) + `::uuid)`)
	}
	q.text.WriteString(` ORDER BY d.occurred_at DESC, d.id DESC LIMIT ` + q.arg(limit+1))
	return q, nil
}

// scanDecision reads one row of listColumns (plus the trailing destinations, if any).
func scanDecision(rows interface{ Scan(...any) error }, extra ...any) (Decision, error) {
	var (
		d                                                               Decision
		version, risk                                                   sql.NullInt64
		agent, name, agentVersion, run, action, band, grant, appr, kill sql.NullString
		trace, alternative, segments                                    sql.NullString
	)
	dest := append([]any{&d.ID, &d.At, &d.Outcome, &d.Stage, &d.Reason, pq.Array(&d.Reasons), &d.Capability, &version, &d.Environment, &d.DryRun,
		&d.PrincipalType, &agent, &name, &agentVersion, &run, &action, &risk, &band, &d.PolicyBundle, &grant, &appr, &kill, &d.RequestID,
		&trace, &d.AuditEventID, &alternative, &segments}, extra...)
	if err := rows.Scan(dest...); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return Decision{}, ErrNotFound
		}
		return Decision{}, ErrUnavailable
	}
	d.At = d.At.UTC()
	if d.Reasons == nil {
		d.Reasons = []string{}
	}
	d.ToolVersion, d.RiskScore = nullInt(version), nullInt(risk)
	d.AgentID, d.AgentName, d.AgentVersionID, d.AgentRunID, d.ActionID = nullString(agent), nullString(name), nullString(agentVersion), nullString(run), nullString(action)
	d.RiskDecision, d.DelegationID, d.ApprovalID, d.KillID, d.TraceID = nullString(band), nullString(grant), nullString(appr), nullString(kill), nullString(trace)
	d.AlternativeTool = nullString(alternative)
	d.Injection = injectionOf(segments, d.Reasons)
	return d, nil
}

// listRows reads one page, newest first.
func listRows(ctx context.Context, tx *sql.Tx, tenantID string, f Filter, limit int) (Page, error) {
	q, err := listQuery(tenantID, f, limit)
	if err != nil {
		return Page{}, err
	}
	rows, err := tx.QueryContext(ctx, q.text.String(), q.args...)
	if err != nil {
		return Page{}, ErrUnavailable
	}
	defer rows.Close()
	page := Page{Items: []Decision{}}
	for rows.Next() {
		d, err := scanDecision(rows)
		if err != nil {
			return Page{}, err
		}
		page.Items = append(page.Items, d)
	}
	if err = rows.Err(); err != nil {
		return Page{}, ErrUnavailable
	}
	if len(page.Items) > limit {
		page.Items = page.Items[:limit]
		last := page.Items[limit-1]
		next := encodeCursor(last.At, last.ID)
		page.NextCursor = &next
	}
	return page, nil
}

// summaryQuery counts the window's rows grouped by one or two keys. The window function totals
// every group before the cap, so the total is exact when the groups are truncated.
func summaryQuery(tenantID string, f Filter, groupBy []string) *query {
	first, second := groupColumns[groupBy[0]], "NULL::text"
	if len(groupBy) == 2 {
		second = groupColumns[groupBy[1]]
	}
	q := &query{}
	q.text.WriteString(`SELECT g.k1, g.k2, g.n, g.allowed, g.denied, g.first_at, g.last_at, g.total`)
	// The name is resolved after the cap, for at most MaxGroups+1 groups.
	// $1 is the tenant (the first argument where() binds): the join names it as the list's join
	// does, so the name never rests on RLS alone.
	join := ""
	switch {
	case groupBy[0] == GroupAgentID:
		join = ` LEFT JOIN agents a ON a.id = g.k1::uuid AND a.tenant_id = $1::uuid`
	case len(groupBy) == 2 && groupBy[1] == GroupAgentID:
		join = ` LEFT JOIN agents a ON a.id = g.k2::uuid AND a.tenant_id = $1::uuid`
	}
	if join == "" {
		q.text.WriteString(`, NULL::text`)
	} else {
		q.text.WriteString(`, a.name`)
	}
	q.text.WriteString(` FROM (SELECT ` + first + ` AS k1, ` + second + ` AS k2, count(*) AS n,
		count(*) FILTER (WHERE d.outcome = 'allowed') AS allowed, count(*) FILTER (WHERE d.outcome = 'denied') AS denied,
		min(d.occurred_at) AS first_at, max(d.occurred_at) AS last_at, (sum(count(*)) OVER ())::bigint AS total
		FROM policy_decisions d`)
	q.where(tenantID, f)
	q.text.WriteString(` GROUP BY 1, 2 ORDER BY n DESC, k1 NULLS LAST, k2 NULLS LAST LIMIT ` + q.arg(MaxGroups+1) + `) g` + join +
		` ORDER BY g.n DESC, g.k1 NULLS LAST, g.k2 NULLS LAST`)
	return q
}

// summaryRows reads the groups of a summary, its total and whether the groups were capped.
func summaryRows(ctx context.Context, tx *sql.Tx, tenantID string, f Filter, groupBy []string) ([]Group, int64, bool, error) {
	q := summaryQuery(tenantID, f, groupBy)
	rows, err := tx.QueryContext(ctx, q.text.String(), q.args...)
	if err != nil {
		return nil, 0, false, ErrUnavailable
	}
	defer rows.Close()
	groups := []Group{}
	var total int64
	for rows.Next() {
		var (
			g            Group
			k1, k2, name sql.NullString
		)
		if err = rows.Scan(&k1, &k2, &g.Count, &g.Allowed, &g.Denied, &g.FirstAt, &g.LastAt, &total, &name); err != nil {
			return nil, 0, false, ErrUnavailable
		}
		g.FirstAt, g.LastAt, g.AgentName = g.FirstAt.UTC(), g.LastAt.UTC(), nullString(name)
		g.Keys = map[string]*string{groupBy[0]: nullString(k1)}
		if len(groupBy) == 2 {
			g.Keys[groupBy[1]] = nullString(k2)
		}
		groups = append(groups, g)
	}
	if err = rows.Err(); err != nil {
		return nil, 0, false, ErrUnavailable
	}
	truncated := len(groups) > MaxGroups
	if truncated {
		groups = groups[:MaxGroups]
	}
	return groups, total, truncated, nil
}

func nullString(v sql.NullString) *string {
	if !v.Valid {
		return nil
	}
	return &v.String
}

func nullInt(v sql.NullInt64) *int {
	if !v.Valid {
		return nil
	}
	n := int(v.Int64)
	return &n
}

// A cursor names the last row of a page: its timestamp (microseconds, the column's
// precision) and its id. It is opaque to callers and carries nothing else.
const cursorVersion = "v1"

func encodeCursor(at time.Time, id string) string {
	return base64.RawURLEncoding.EncodeToString([]byte(cursorVersion + "." + strconv.FormatInt(at.UnixMicro(), 10) + "." + id))
}

func decodeCursor(cursor string) (time.Time, string, error) {
	if len(cursor) > 128 {
		return time.Time{}, "", ErrInvalid
	}
	raw, err := base64.RawURLEncoding.Strict().DecodeString(cursor)
	if err != nil {
		return time.Time{}, "", ErrInvalid
	}
	parts := strings.Split(string(raw), ".")
	if len(parts) != 3 || parts[0] != cursorVersion || !uuidText.MatchString(parts[2]) {
		return time.Time{}, "", ErrInvalid
	}
	micros, err := strconv.ParseInt(parts[1], 10, 64)
	if err != nil || micros <= 0 || strconv.FormatInt(micros, 10) != parts[1] {
		return time.Time{}, "", ErrInvalid
	}
	return time.UnixMicro(micros).UTC(), parts[2], nil
}
