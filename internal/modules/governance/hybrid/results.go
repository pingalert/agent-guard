package hybrid

// The control-side hybrid work-result route (NT7). A data plane
// reports the outcome of each item of work it was leased over the control API's data-plane mTLS
// listener:
//
//	POST /v1/hybrid/work-results   200 {item_id, accepted_at, run_state}
//
// The only kinds that reported here (dep.eval.run and dep.eval.grade) left with the data plane
//, so the route stays mounted and refuses every item: a body is decoded and
// shape-checked as before, and then only a replay of a result stored before the split is
// answered (the stored response, no write); every other item is one byte-identical 404 before
// any write or audit. Identity (tenant and data plane) comes only from the verified client
// certificate (WithDataplane); a body dataplane_id that differs is 404; Idempotency-Key must
// equal item_id; a replay with another body is 409.
//
// RunCompleter and NewResults(db, completer, ...) stay as the port a future result kind uses.

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"regexp"
	"sort"
	"time"
)

const (
	// ResultRoute is the data-plane result route.
	ResultRoute = "POST /v1/hybrid/work-results"
	// MaxResultBody bounds a result body.
	MaxResultBody = 256 << 10
	// MaxScoreRows bounds a result's score rows.
	MaxScoreRows = 10000
	// maxScoreDimensions bounds one score row's dimensions.
	maxScoreDimensions = 64

	OutcomeCompleted = "completed"
	OutcomeFailed    = "failed"
)

var (
	// ErrPrecondition is 412 FAILED_PRECONDITION; PreconditionError names the precondition.
	ErrPrecondition = errors.New("failed precondition")

	failureReasons = map[string]bool{"sandbox_unavailable": true, "grader_error": true, "case_unavailable": true,
		"lease_expired_local": true, "invalid_item": true}
	resultFields         = []string{"dataplane_id", "item_id", "outcome", "scores"}
	resultOptionalFields = []string{"failure_reason", "sandbox_audit_digest"}
	scoreFields          = []string{"record_id", "grader", "score", "passed", "dimensions"}

	// decimalScore is a score in [0, 1] with at most 6 fractional digits (millionths).
	decimalScore = regexp.MustCompile(`^(0(\.[0-9]{1,6})?|1(\.0{1,6})?)$`)
	// numberToken is a bounded plain JSON number (no exponent).
	numberToken = regexp.MustCompile(`^-?(0|[1-9][0-9]{0,11})(\.[0-9]{1,9})?$`)
	// graderNameRe, dimensionKeyRe and enumValueRe keep a score row free of free text.
	graderNameRe   = regexp.MustCompile(`^[a-z][a-z0-9_]{0,62}$`)
	dimensionKeyRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$`)
	enumValueRe    = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:-]{0,63}$`)
)

// PreconditionError is a named 412.
type PreconditionError struct{ Reason string }

func (e PreconditionError) Error() string { return "hybrid: " + e.Reason }
func (e PreconditionError) Unwrap() error { return ErrPrecondition }

// ScoreDimension is one keyed dimension value: a canonical JSON number, true/false, or a JSON
// string holding an enum member.
type ScoreDimension struct {
	Key   string
	Value json.RawMessage
}

// PlacedScore is one validated, payload-free (record, grader) score of a result.
type PlacedScore struct {
	RecordID        string
	Grader          string
	ScoreMillionths int64
	Passed          bool
	Dimensions      []ScoreDimension
}

// RunCompleter is the port a result kind's owner implements to receive accepted results (the
// composition root adapts it; governance never imports the owner). No kind is composed in this
// build: cmd/control-api passes a completer that refuses everything. Errors are this package's
// sentinels: ErrNotFound for an unknown run, a PreconditionError for a run in the wrong state,
// ErrUnavailable otherwise.
type RunCompleter interface {
	// PlacedRunPins returns the run's pins digest.
	PlacedRunPins(ctx context.Context, tenantID, evaluationRunID string) (string, error)
	// WritePlacedScores inserts the scores into the run (idempotent).
	WritePlacedScores(ctx context.Context, tenantID, evaluationRunID string, scores []PlacedScore) (int, error)
	// FinishPlaced moves the run to a terminal state (compare-and-set) and returns its state.
	FinishPlaced(ctx context.Context, tenantID, evaluationRunID, state string) (string, error)
}

// ResultOption configures Results.
type ResultOption func(*Results)

// WithResultPack supplies the agp.hybrid entitlement check; without it every call is 404.
func WithResultPack(enabled func(context.Context) bool) ResultOption {
	return func(r *Results) { r.pack = enabled }
}

// WithResultClock overrides the clock (tests).
func WithResultClock(now func() time.Time) ResultOption { return func(r *Results) { r.now = now } }

// Results answers data-plane work results: replays of stored results only.
type Results struct {
	st        resultStore
	completer RunCompleter
	pack      func(context.Context) bool
	now       func() time.Time
}

// NewResults binds the RLS-bound tenancy_app pool and the result port.
func NewResults(db *sql.DB, completer RunCompleter, opts ...ResultOption) *Results {
	return newResultsWithStore(&pgResultStore{db: db}, completer, opts...)
}

func newResultsWithStore(st resultStore, completer RunCompleter, opts ...ResultOption) *Results {
	r := &Results{st: st, completer: completer, now: time.Now}
	for _, opt := range opts {
		opt(r)
	}
	return r
}

func (r *Results) enabled(ctx context.Context) bool { return r != nil && r.pack != nil && r.pack(ctx) }

// identity is the certificate identity of a data-plane request (pack on), else ErrNotFound.
func (r *Results) identity(ctx context.Context) (dataplaneIdentity, error) {
	if !r.enabled(ctx) {
		return dataplaneIdentity{}, ErrNotFound
	}
	return (&Service{pack: r.pack}).identity(ctx)
}

// ResultResponse is the 200 body (stored verbatim and returned on replay).
type ResultResponse struct {
	ItemID     string `json:"item_id"`
	AcceptedAt string `json:"accepted_at"`
	RunState   string `json:"run_state"`
}

// ---- request body (pure) ----------------------------------------------------------------

// ResultInput is a decoded, shape-checked result body.
type ResultInput struct {
	DataplaneID        string
	ItemID             string
	Outcome            string
	FailureReason      string
	SandboxAuditDigest string
	Scores             []ScoreInput
}

// ScoreInput is one decoded score row (dimension values still raw, shape-checked).
type ScoreInput struct {
	RecordID   string
	Grader     string
	Score      string
	Passed     bool
	Dimensions []ScoreDimension
}

// DecodeResult strictly decodes a result body: exactly one JSON object with the required fields
// (dataplane_id, item_id, outcome, scores) and only the optional failure_reason and
// sandbox_audit_digest; exact-case keys, each once, never null, no trailing data, at most
// MaxResultBody bytes (which also bounds the rows far below MaxScoreRows). Every field is shape-checked here; anything
// else is ErrInvalid. The decoded body only keys the replay of a stored result (resultHash).
func DecodeResult(raw []byte) (ResultInput, error) {
	bad := ResultInput{}
	if len(raw) == 0 || len(raw) > MaxResultBody || exactObject(raw, resultFields, resultOptionalFields) != nil {
		return bad, ErrInvalid
	}
	var fields map[string]json.RawMessage
	if json.Unmarshal(raw, &fields) != nil {
		return bad, ErrInvalid
	}
	str := func(name string) (string, bool) {
		v, ok := fields[name]
		if !ok {
			return "", true
		}
		var s string
		if len(v) == 0 || v[0] != '"' || json.Unmarshal(v, &s) != nil {
			return "", false
		}
		return s, true
	}
	var in ResultInput
	var ok [5]bool
	in.DataplaneID, ok[0] = str("dataplane_id")
	in.ItemID, ok[1] = str("item_id")
	in.Outcome, ok[2] = str("outcome")
	in.FailureReason, ok[3] = str("failure_reason")
	in.SandboxAuditDigest, ok[4] = str("sandbox_audit_digest")
	for _, o := range ok {
		if !o {
			return bad, ErrInvalid
		}
	}
	_, hasReason := fields["failure_reason"]
	_, hasDigest := fields["sandbox_audit_digest"]
	switch {
	case !ValidDataplaneID(in.DataplaneID), !itemUUID.MatchString(in.ItemID):
		return bad, ErrInvalid
	case in.Outcome == OutcomeCompleted && hasReason:
		return bad, ErrInvalid
	case in.Outcome == OutcomeFailed && (!hasReason || !failureReasons[in.FailureReason]):
		return bad, ErrInvalid
	case in.Outcome != OutcomeCompleted && in.Outcome != OutcomeFailed:
		return bad, ErrInvalid
	case hasDigest && !digest.MatchString(in.SandboxAuditDigest):
		return bad, ErrInvalid
	}
	scores := fields["scores"]
	if len(scores) == 0 || scores[0] != '[' {
		return bad, ErrInvalid
	}
	var rows []json.RawMessage
	// At most MaxScoreRows rows: the MaxResultBody bound already enforces it (the smallest valid
	// row is ~90 bytes, so fewer than 3,000 rows fit), so no separate count check is needed.
	if json.Unmarshal(scores, &rows) != nil {
		return bad, ErrInvalid
	}
	in.Scores = make([]ScoreInput, 0, len(rows))
	for _, row := range rows {
		s, err := decodeScore(row)
		if err != nil {
			return bad, ErrInvalid
		}
		in.Scores = append(in.Scores, s)
	}
	return in, nil
}

func decodeScore(raw json.RawMessage) (ScoreInput, error) {
	bad := ScoreInput{}
	if exactObject(raw, scoreFields, nil) != nil {
		return bad, ErrInvalid
	}
	var f map[string]json.RawMessage
	if json.Unmarshal(raw, &f) != nil {
		return bad, ErrInvalid
	}
	var s ScoreInput
	for name, into := range map[string]*string{"record_id": &s.RecordID, "grader": &s.Grader, "score": &s.Score} {
		v := f[name]
		if len(v) == 0 || v[0] != '"' || json.Unmarshal(v, into) != nil {
			return bad, ErrInvalid
		}
	}
	switch string(f["passed"]) {
	case "true":
		s.Passed = true
	case "false":
	default:
		return bad, ErrInvalid
	}
	if !uuidV7.MatchString(s.RecordID) || !graderNameRe.MatchString(s.Grader) || !decimalScore.MatchString(s.Score) {
		return bad, ErrInvalid
	}
	dims := f["dimensions"]
	if len(dims) == 0 || dims[0] != '{' {
		return bad, ErrInvalid
	}
	dec := json.NewDecoder(bytes.NewReader(dims))
	if _, err := dec.Token(); err != nil {
		return bad, ErrInvalid
	}
	seen := map[string]bool{}
	for dec.More() {
		tok, err := dec.Token()
		key, ok := tok.(string)
		if err != nil || !ok || seen[key] || !dimensionKeyRe.MatchString(key) || len(seen) >= maxScoreDimensions {
			return bad, ErrInvalid
		}
		seen[key] = true
		var v json.RawMessage
		if err = dec.Decode(&v); err != nil || !dimensionValueShape(v) {
			return bad, ErrInvalid
		}
		s.Dimensions = append(s.Dimensions, ScoreDimension{Key: key, Value: append(json.RawMessage(nil), v...)})
	}
	if _, err := dec.Token(); err != nil {
		return bad, ErrInvalid
	}
	sort.Slice(s.Dimensions, func(i, j int) bool { return s.Dimensions[i].Key < s.Dimensions[j].Key })
	return s, nil
}

// dimensionValueShape accepts a bounded plain number, true, false, or a JSON string shaped like
// an enum member; objects, arrays, null and any other string are refused.
func dimensionValueShape(v json.RawMessage) bool {
	switch {
	case string(v) == "true" || string(v) == "false":
		return true
	case len(v) > 0 && v[0] == '"':
		var s string
		return json.Unmarshal(v, &s) == nil && enumValueRe.MatchString(s) && string(v) == `"`+s+`"`
	default:
		return numberToken.MatchString(string(v))
	}
}

// resultHash binds the tenant, data plane and the normalized body (key order and whitespace do
// not change it; any field value does).
func resultHash(tenant string, in ResultInput) string {
	canonical, _ := json.Marshal(struct {
		D, I, O, F, S string
		Scores        []ScoreInput
	}{in.DataplaneID, in.ItemID, in.Outcome, in.FailureReason, in.SandboxAuditDigest, in.Scores})
	return hashOf("work-result", tenant, string(canonical))
}

// ---- persistence port -------------------------------------------------------------------

// storedResult is the part of one hybrid_work_results row a replay reads.
type storedResult struct {
	DataplaneID, RequestHash string
	Response                 json.RawMessage
}

// resultStore opens tenant-bound, read-only transactions.
type resultStore interface {
	begin(ctx context.Context, tenant string) (resultTx, error)
}

// resultTx is one tenant-bound, read-only transaction. Locks are held until commit or
// rollback. It has no write: the route stores nothing.
type resultTx interface {
	lockItem(itemID string) error
	result(itemID string) (storedResult, bool, error)
	commit() error
	rollback()
}

// ---- submit -----------------------------------------------------------------------------

// Submit answers one result. key is the Idempotency-Key header.
func (r *Results) Submit(ctx context.Context, raw []byte, key string) (ResultResponse, error) {
	id, err := r.identity(ctx)
	if err != nil {
		return ResultResponse{}, err
	}
	in, err := DecodeResult(raw)
	if err != nil {
		return ResultResponse{}, err
	}
	if in.DataplaneID != id.DataplaneID {
		return ResultResponse{}, ErrNotFound
	}
	if key != in.ItemID {
		return ResultResponse{}, ErrInvalid
	}
	return r.record(ctx, id, in)
}

// record answers a replay of a stored result with its stored response (the first accepted
// result stays final; another body is 409) and every other item with ErrNotFound, before any
// write or audit: no result kind is accepted in this build.
func (r *Results) record(ctx context.Context, id dataplaneIdentity, in ResultInput) (ResultResponse, error) {
	if r.st == nil {
		return ResultResponse{}, ErrUnavailable
	}
	tx, err := r.st.begin(ctx, id.TenantID)
	if err != nil {
		return ResultResponse{}, err
	}
	defer tx.rollback()
	if err = tx.lockItem(in.ItemID); err != nil {
		return ResultResponse{}, err
	}
	prior, ok, err := tx.result(in.ItemID)
	if err != nil {
		return ResultResponse{}, err
	}
	if !ok || prior.DataplaneID != id.DataplaneID {
		return ResultResponse{}, ErrNotFound
	}
	if prior.RequestHash != resultHash(id.TenantID, in) {
		return ResultResponse{}, ErrConflict
	}
	var resp ResultResponse
	if json.Unmarshal(prior.Response, &resp) != nil {
		return ResultResponse{}, ErrUnavailable
	}
	if err = tx.commit(); err != nil {
		return ResultResponse{}, err
	}
	return resp, nil
}

// ---- HTTP -------------------------------------------------------------------------------

// writeResultError answers a data-plane error: a precondition is 412 with its reason as the
// message; everything else uses the data-plane listener's own error shape (writeDataplaneError).
func writeResultError(w http.ResponseWriter, err error) {
	var pre PreconditionError
	if errors.As(err, &pre) {
		writeJSON(w, http.StatusPreconditionFailed, map[string]string{"code": "ERROR_CODE_V1_FAILED_PRECONDITION", "message": pre.Reason,
			"request_id": newRequestID()})
		return
	}
	writeDataplaneError(w, err)
}

// NewResultHandler mounts the result route (data-plane mTLS listener only):
//
//	POST /v1/hybrid/work-results   200 {item_id, accepted_at, run_state}
//
// The composition root binds the verified certificate identity with WithDataplane; without it,
// with agp.hybrid off, or for an identity mismatch, the answer is one indistinguishable 404.
func NewResultHandler(r *Results) http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc(ResultRoute, func(w http.ResponseWriter, req *http.Request) {
		if len(req.URL.Query()) != 0 || req.Body == nil {
			writeResultError(w, ErrInvalid)
			return
		}
		raw, err := io.ReadAll(http.MaxBytesReader(nil, req.Body, MaxResultBody))
		if err != nil {
			writeResultError(w, ErrInvalid)
			return
		}
		resp, err := r.Submit(req.Context(), raw, req.Header.Get("Idempotency-Key"))
		if err != nil {
			writeResultError(w, err)
			return
		}
		writeJSON(w, http.StatusOK, resp)
	})
	mux.HandleFunc("/", func(w http.ResponseWriter, _ *http.Request) { writeDataplaneError(w, ErrNotFound) })
	return http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		if _, err := r.identity(req.Context()); err != nil {
			writeDataplaneError(w, ErrNotFound)
			return
		}
		mux.ServeHTTP(w, req)
	})
}

// ---- Postgres ---------------------------------------------------------------------------

type pgResultStore struct{ db *sql.DB }

type pgResultTx struct {
	ctx    context.Context
	tx     *sql.Tx
	tenant string
}

func (p *pgResultStore) begin(ctx context.Context, tenant string) (resultTx, error) {
	tx, err := (&pgStore{db: p.db}).begin(ctx, tenant, false)
	if err != nil {
		return nil, err
	}
	return &pgResultTx{ctx: ctx, tx: tx, tenant: tenant}, nil
}

func (t *pgResultTx) lockItem(itemID string) error {
	if _, err := t.tx.ExecContext(t.ctx, "SELECT pg_advisory_xact_lock(hashtextextended($1, 0))", t.tenant+":hybrid:result:"+itemID); err != nil {
		return ErrUnavailable
	}
	return nil
}

func (t *pgResultTx) result(itemID string) (storedResult, bool, error) {
	var r storedResult
	var resp []byte
	err := t.tx.QueryRowContext(t.ctx, `SELECT dataplane_id, request_hash, response FROM hybrid_work_results WHERE tenant_id = $1 AND item_id = $2`,
		t.tenant, itemID).Scan(&r.DataplaneID, &r.RequestHash, &resp)
	if errors.Is(err, sql.ErrNoRows) {
		return storedResult{}, false, nil
	}
	if err != nil {
		return storedResult{}, false, ErrUnavailable
	}
	r.Response = json.RawMessage(resp)
	return r, true, nil
}

func (t *pgResultTx) commit() error { return commit(t.tx) }
func (t *pgResultTx) rollback()     { _ = t.tx.Rollback() }
