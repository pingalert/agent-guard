package hitl

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"time"

	"github.com/pingalert/agent-guard/internal/shared/types"
)

// Every query runs in a tenant-bound transaction (tenancy.BindTx); RLS on app.tenant_id
// is the isolation boundary, so no query takes a tenant predicate from the caller.

const selectColumns = `SELECT id::text, tenant_id::text, kind, agent_run_id::text, capability, tool_version, resource_type, resource_id::text,
	environment, args_ref, args_sha256, risk_score, risk_breakdown::text, state, requester_principal_id::text,
	coalesce(decider_principal_id::text, ''), created_at, expires_at, decided_at, token_state, coalesce(token_jti::text, ''),
	resume_state, resumed_at, coalesce(requester_principal_type, ''), run_bound FROM hitl_approval_requests`

// listLimit bounds GET /v1/approvals.
const listLimit = 200

// requestsPageQuery locks one keyset page of the requests $1 filed that are pending, approved and not yet
// resumed with no token, or carry this cascade's key ($2 is the cascade id), after the cursor $3, at most $4.
// RLS confines it to the bound tenant.
const requestsPageQuery = `SELECT id::text FROM hitl_approval_requests h
		WHERE h.requester_principal_id = $1::uuid AND h.id > $3::uuid
		AND (h.state = 'pending' OR (h.state = 'approved' AND h.resume_state = 'waiting' AND h.token_state = 'none')
			OR EXISTS (SELECT 1 FROM outbox_events o
				WHERE o.idempotency_key = 'deprovision:' || encode(sha256(convert_to($2::text || ':' || h.id::text, 'UTF8')), 'hex')))
		ORDER BY h.id LIMIT $4 FOR UPDATE`

// requestsByCascadeQuery reads one keyset page of $1's requests that carry this cascade's settlement (the
// event under the row's cascade key, $2 the cascade id, is its expiry or resume, its subject the row and its
// request_sha256 the cascade hash $4: cancelled or resume_cancelled), and of $1's approved requests whose
// resume holds an issued token (in_flight); after the cursor $3, at most $5.
const requestsByCascadeQuery = `SELECT q.id::text, CASE o.event_type WHEN 'agp.approval.expired' THEN 'cancelled'
			WHEN 'agp.approval.resumed' THEN 'resume_cancelled' ELSE 'in_flight' END
		FROM hitl_approval_requests q LEFT JOIN outbox_events o
			ON o.idempotency_key = 'deprovision:' || encode(sha256(convert_to($2::text || ':' || q.id::text, 'UTF8')), 'hex')
			AND o.event_type IN ('agp.approval.expired', 'agp.approval.resumed') AND o.aggregate_id = q.id::text
			AND o.payload->'data'->>'request_sha256' = $4
		WHERE q.requester_principal_id = $1::uuid AND q.id > $3::uuid
			AND (o.idempotency_key IS NOT NULL OR (q.state = 'approved' AND q.resume_state = 'waiting' AND q.token_state = 'issued'))
		ORDER BY q.id LIMIT $5`

// row is one stored ApprovalRequest plus the fields the public view never shows.
type row struct {
	ApprovalRequest
	tokenJTI string
	// requesterType is the recorded principal type of the requester ("" for a row filed before
	// governance 0029).
	requesterType string
	// runBound is true when the agent run existed at creation (governance 0030).
	runBound bool
}

type scanner interface{ Scan(...any) error }

func scanRow(s scanner) (row, error) {
	var r row
	var breakdown, decider string
	var decided, resumed sql.NullTime
	err := s.Scan(&r.ID, &r.TenantID, &r.Kind, &r.AgentRunID, &r.Capability, &r.ToolVersion, &r.Resource.Type, &r.Resource.ID,
		&r.Environment, &r.ArgsRef, &r.ArgsSHA256, &r.RiskScore, &breakdown, &r.State, &r.RequesterPrincipalID,
		&decider, &r.CreatedAt, &r.ExpiresAt, &decided, &r.TokenState, &r.tokenJTI, &r.ResumeState, &resumed, &r.requesterType, &r.runBound)
	if errors.Is(err, sql.ErrNoRows) {
		return row{}, ErrNotFound
	}
	if err != nil {
		return row{}, err
	}
	if err = json.Unmarshal([]byte(breakdown), &r.RiskBreakdown); err != nil {
		return row{}, err
	}
	if r.RiskBreakdown == nil {
		r.RiskBreakdown = []RiskFactor{}
	}
	if decider != "" {
		r.DeciderPrincipalID = &decider
	}
	r.CreatedAt, r.ExpiresAt = r.CreatedAt.UTC(), r.ExpiresAt.UTC()
	if decided.Valid {
		at := decided.Time.UTC()
		r.DecidedAt = &at
	}
	if resumed.Valid {
		at := resumed.Time.UTC()
		r.ResumedAt = &at
	}
	return r, nil
}

func insertRow(ctx context.Context, tx *sql.Tx, r row, key, requestSHA string) error {
	breakdown, err := json.Marshal(r.RiskBreakdown)
	if err != nil {
		return err
	}
	_, err = tx.ExecContext(ctx, `INSERT INTO hitl_approval_requests (id, tenant_id, kind, agent_run_id, capability, tool_version, resource_type,
		resource_id, environment, args_ref, args_sha256, risk_score, risk_breakdown, state, requester_principal_id, created_at, expires_at,
		idempotency_key, request_sha256, requester_principal_type, run_bound)
		VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13::jsonb,$14,$15,$16,$17,$18,$19,$20,$21)`,
		r.ID, r.TenantID, r.Kind, r.AgentRunID, r.Capability, r.ToolVersion, r.Resource.Type, r.Resource.ID, r.Environment, r.ArgsRef,
		r.ArgsSHA256, r.RiskScore, string(breakdown), r.State, r.RequesterPrincipalID, r.CreatedAt, r.ExpiresAt, key, requestSHA, r.requesterType, r.runBound)
	return err
}

// rowByID reads one request; lock takes the row lock so decisions serialize.
func rowByID(ctx context.Context, tx *sql.Tx, id string, lock bool) (row, error) {
	if !types.Valid(types.PrincipalID(id)) {
		return row{}, ErrNotFound
	}
	query := selectColumns + ` WHERE id = $1::uuid`
	if lock {
		query += ` FOR UPDATE`
	}
	return scanRow(tx.QueryRowContext(ctx, query, id))
}

func rowByKey(ctx context.Context, tx *sql.Tx, key string) (row, error) {
	return scanRow(tx.QueryRowContext(ctx, selectColumns+` WHERE idempotency_key = $1`, key))
}

func listRows(ctx context.Context, tx *sql.Tx, state string) ([]ApprovalRequest, error) {
	query, args := selectColumns+` ORDER BY created_at, id LIMIT $1`, []any{listLimit}
	if state != "" {
		query, args = selectColumns+` WHERE state = $2 ORDER BY created_at, id LIMIT $1`, []any{listLimit, state}
	}
	rows, err := tx.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	items := []ApprovalRequest{}
	for rows.Next() {
		r, err := scanRow(rows)
		if err != nil {
			return nil, err
		}
		items = append(items, r.ApprovalRequest)
	}
	return items, rows.Err()
}

// exactlyOne turns a compare-and-set UPDATE that matched no row into ErrPrecondition.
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

// decide is the compare-and-set pending -> approved|denied|expired.
func decide(ctx context.Context, tx *sql.Tx, id, state, decider string, at time.Time) error {
	var who any
	if decider != "" {
		who = decider
	}
	return exactlyOne(tx.ExecContext(ctx, `UPDATE hitl_approval_requests SET state = $1, decider_principal_id = $2, decided_at = $3
		WHERE id = $4::uuid AND state = 'pending'`, state, who, at, id))
}

// issueToken records the one token of an approved, not yet resumed request.
func issueToken(ctx context.Context, tx *sql.Tx, id, jti string) error {
	return exactlyOne(tx.ExecContext(ctx, `UPDATE hitl_approval_requests SET token_state = 'issued', token_jti = $1
		WHERE id = $2::uuid AND state = 'approved' AND token_state = 'none' AND resume_state = 'waiting'`, jti, id))
}

// finishResume records the terminal resume outcome and the token's final state.
func finishResume(ctx context.Context, tx *sql.Tx, id, resume, token string, at time.Time) error {
	return exactlyOne(tx.ExecContext(ctx, `UPDATE hitl_approval_requests SET resume_state = $1, resumed_at = $2, token_state = $3
		WHERE id = $4::uuid AND state = 'approved' AND resume_state = 'waiting' AND token_state = 'issued'`, resume, at, token, id))
}

// failResume records a resume that failed before any token was issued.
func failResume(ctx context.Context, tx *sql.Tx, id string, at time.Time) error {
	return exactlyOne(tx.ExecContext(ctx, `UPDATE hitl_approval_requests SET resume_state = 'failed', resumed_at = $1
		WHERE id = $2::uuid AND state = 'approved' AND resume_state = 'waiting' AND token_state = 'none'`, at, id))
}

// eventForKey returns the committed mutation for an idempotency key, if any.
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

// insertCoApproval records one co-approver of a pending request (0016 trigger: never the
// requester, only while pending and unexpired; append-only).
func insertCoApproval(ctx context.Context, tx *sql.Tx, tenantID, approvalID, approver, callDigest, key string, at time.Time) error {
	_, err := tx.ExecContext(ctx, `INSERT INTO hitl_approval_co_approvals (tenant_id, approval_id, approver_principal_id, call_digest, decided_at, idempotency_key)
		VALUES ($1, $2, $3, $4, $5, $6)`, tenantID, approvalID, approver, callDigest, at, key)
	return err
}

// agentOwners are the sponsors of the requesting agent: the agent the requester principal
// is, and the agent of the request's run.
func agentOwners(ctx context.Context, tx *sql.Tx, requester, agentRun string) ([]string, error) {
	rows, err := tx.QueryContext(ctx, `SELECT a.sponsor_principal_id::text FROM agents a WHERE a.id = $1::uuid
		UNION SELECT a.sponsor_principal_id::text FROM agent_runs ar JOIN agent_versions av ON av.id = ar.agent_version_id AND av.tenant_id = ar.tenant_id
			JOIN agents a ON a.id = av.agent_id AND a.tenant_id = av.tenant_id WHERE ar.id = $2::uuid`, requester, agentRun)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var owner string
		if err = rows.Scan(&owner); err != nil {
			return nil, err
		}
		out = append(out, owner)
	}
	return out, rows.Err()
}

// coApprovers are the recorded co-approvers of one request for exactly this call digest.
func coApprovers(ctx context.Context, tx *sql.Tx, approvalID, callDigest string) ([]string, error) {
	rows, err := tx.QueryContext(ctx, `SELECT approver_principal_id::text FROM hitl_approval_co_approvals WHERE approval_id = $1::uuid AND call_digest = $2`,
		approvalID, callDigest)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var id string
		if err = rows.Scan(&id); err != nil {
			return nil, err
		}
		out = append(out, id)
	}
	return out, rows.Err()
}

// runEnded reports whether the agent run is no longer running (cancelled, failed, succeeded or
// orphaned). A run with no row ends nothing, unless the approval was bound to the run
// at creation: then the run existed when the request was filed, and a missing row is a
// run that is gone, which counts as ended.
func runEnded(ctx context.Context, tx *sql.Tx, runID string, bound bool) (bool, error) {
	var state string
	err := tx.QueryRowContext(ctx, `SELECT state::text FROM agent_runs WHERE id = $1::uuid`, runID).Scan(&state)
	if errors.Is(err, sql.ErrNoRows) {
		return bound, nil
	}
	if err != nil {
		return false, err
	}
	return state != "running", nil
}

// runExists reports whether the agent run named by a new approval exists now (tenant RLS applies).
func runExists(ctx context.Context, tx *sql.Tx, runID string) (bool, error) {
	var one int
	err := tx.QueryRowContext(ctx, `SELECT 1 FROM agent_runs WHERE id = $1::uuid`, runID).Scan(&one)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	return err == nil, err
}

// cascadeEvent returns the event type, aggregate id (the event's subject) and request_sha256 of the
// committed event under an outbox key, if any (the cascade's exact-match check, ownsCascadeEvent).
func cascadeEvent(ctx context.Context, tx *sql.Tx, key string) (eventType, subject, hash string, found bool, err error) {
	var gotHash sql.NullString
	err = tx.QueryRowContext(ctx, `SELECT event_type, aggregate_id, payload->'data'->>'request_sha256' FROM outbox_events WHERE idempotency_key = $1`, key).
		Scan(&eventType, &subject, &gotHash)
	if errors.Is(err, sql.ErrNoRows) {
		return "", "", "", false, nil
	}
	if err != nil {
		return "", "", "", false, err
	}
	return eventType, subject, gotHash.String, true, nil
}

// requestsPage locks one page of the requester's open requests (requestsPageQuery).
func requestsPage(ctx context.Context, tx *sql.Tx, principalID, cascadeID, cursor string, limit int) ([]string, error) {
	rows, err := tx.QueryContext(ctx, requestsPageQuery, principalID, cascadeID, cursor, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var ids []string
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		ids = append(ids, id)
	}
	return ids, rows.Err()
}

// requestsByCascade reads one page of this cascade's settlements (requestsByCascadeQuery).
func requestsByCascade(ctx context.Context, tx *sql.Tx, principalID, cascadeID, cursor, hash string, limit int) ([]Settlement, error) {
	rows, err := tx.QueryContext(ctx, requestsByCascadeQuery, principalID, cascadeID, cursor, hash, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Settlement
	for rows.Next() {
		var st Settlement
		if err := rows.Scan(&st.ApprovalID, &st.Result); err != nil {
			return nil, err
		}
		out = append(out, st)
	}
	return out, rows.Err()
}
