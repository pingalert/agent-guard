package invoke

import (
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/pingalert/agent-guard/internal/modules/governance/agent"
	"github.com/pingalert/agent-guard/internal/shared/audit"
	"github.com/pingalert/agent-guard/internal/shared/entitlement"
	"github.com/pingalert/agent-guard/internal/shared/kernel"
	"github.com/pingalert/agent-guard/internal/shared/rbac"
	"github.com/pingalert/agent-guard/internal/shared/types"
)

// Public qualification states.
const (
	StateQualified = "QUALIFIED"
	StateBlocked   = "BLOCKED"
	StateExpired   = "EXPIRED"
)

const (
	// PackPromotion entitles the QUALIFIED requirement at run start.
	PackPromotion = "dep.promotion"
	// ListCap is the most rows the public list returns. A response that reaches it may have
	// cut off a BLOCKED head, so the gate fails closed (503) instead of deciding.
	ListCap = 500
	// MaxBreakGlass bounds a break-glass expiry, mirroring the P2 override cap.
	MaxBreakGlass = 7 * 24 * time.Hour
	// MaxReason bounds the break-glass reason, mirroring the P2 override reason.
	MaxReason = 2000

	breakGlassAction = "agp.agent.run.break_glass"
	maxListBody      = 4 << 20
	maxRequestBody   = 64 << 10
)

var (
	// ErrQualificationBlocked: a current head for the agent version is BLOCKED.
	ErrQualificationBlocked = fmt.Errorf("agent version qualification is blocked: %w", agent.ErrPrecondition)
	// ErrNotQualified: no current, unexpired QUALIFIED head (missing, EXPIRED or clock-expired).
	ErrNotQualified = fmt.Errorf("agent version has no current qualification: %w", agent.ErrPrecondition)
	// ErrQualificationUnavailable: the qualification read or entitlement could not be trusted.
	ErrQualificationUnavailable = fmt.Errorf("qualification unavailable: %w", agent.ErrUnavailable)
)

// Qualification is one row of the public qualification list (GET /v1/qualifications), reduced
// to the fields the run-start decision uses.
type Qualification struct {
	ID                 string
	AgentVersionID     types.AgentVersionID
	BenchmarkVersionID string
	State              string
	ExpiresAt          time.Time
	// Current marks the chain head; the public API already reports a clock-expired head as
	// not current, and the gate re-checks ExpiresAt itself.
	Current bool
}

// QualificationReader returns every qualification row of one agent version in the caller's
// tenant, exactly as the public list does (newest first, at most ListCap rows). It is the
// only way this package learns qualification state: the production
// implementation is an in-process adapter over the DEP qualification service wired by the
// control-API composition root; HTTPReader is the public HTTP client. Implementations must
// never be backed by SQL from governance.
type QualificationReader interface {
	List(ctx context.Context, agentVersionID types.AgentVersionID) ([]Qualification, error)
}

// PromotionResolver reports whether dep.promotion is entitled for the tenant in ctx.
type PromotionResolver func(ctx context.Context) (bool, error)

// EntitlementPromotion resolves dep.promotion from the P0 entitlement store.
func EntitlementPromotion(store *entitlement.Store) PromotionResolver {
	return func(ctx context.Context) (bool, error) {
		if store == nil {
			return false, ErrQualificationUnavailable
		}
		state, err := store.State(ctx, kernel.PackID(PackPromotion))
		if err != nil {
			return false, ErrQualificationUnavailable
		}
		return state == kernel.PackEnabled, nil
	}
}

// Gate is the run-start qualification check. Install it with Gate.StartGuard.
type Gate struct {
	reader    QualificationReader
	promotion PromotionResolver
	now       func() time.Time
	audit     audit.AuditWriter
}

type GateOption func(*Gate)

// WithQualificationReader wires the reader. Without one, an entitled run start fails closed.
func WithQualificationReader(reader QualificationReader) GateOption {
	return func(g *Gate) { g.reader = reader }
}

// WithPromotion wires the dep.promotion resolver. Without one, every run start fails closed.
func WithPromotion(resolver PromotionResolver) GateOption {
	return func(g *Gate) { g.promotion = resolver }
}

func WithClock(now func() time.Time) GateOption { return func(g *Gate) { g.now = now } }

func NewGate(opts ...GateOption) *Gate {
	g := &Gate{now: time.Now}
	for _, opt := range opts {
		opt(g)
	}
	return g
}

func (g *Gate) clock() time.Time { return g.now().UTC() }

func (g *Gate) promoted(ctx context.Context) (bool, error) {
	if g == nil || g.promotion == nil {
		return false, ErrQualificationUnavailable
	}
	on, err := g.promotion(ctx)
	if err != nil {
		return false, ErrQualificationUnavailable
	}
	return on, nil
}

// check is the agent.StartGuard. It runs inside StartRun's transaction after the agent and
// version are resolved in the caller's tenant and before anything is written.
func (g *Gate) check(ctx context.Context, tx *sql.Tx, in agent.StartGuardInput) error {
	glass, isGlass := ctx.Value(breakGlassKey{}).(BreakGlass)
	entitled, err := g.promoted(ctx)
	if err != nil {
		return err
	}
	if !entitled {
		if isGlass {
			// Break-glass exists only while dep.promotion is entitled.
			return agent.ErrNotFound
		}
		return nil
	}
	now := g.clock()
	req := StartRequest{TenantID: in.TenantID, AgentID: in.AgentID, AgentVersionID: in.AgentVersionID, Purpose: in.Purpose,
		Environment: in.Environment, PrincipalID: types.PrincipalID(in.Actor.PrincipalID)}
	if isGlass {
		if err = g.breakGlass(ctx, tx, in, glass, now); err != nil {
			return err
		}
		req.BreakGlass = true
		return attest(ctx, req)
	}
	if g.reader == nil {
		return ErrQualificationUnavailable
	}
	items, err := g.reader.List(ctx, in.AgentVersionID)
	if err != nil {
		return ErrQualificationUnavailable
	}
	heads, err := decide(items, in.AgentVersionID, now)
	if err != nil {
		return err
	}
	req.Qualifications = heads
	return attest(ctx, req)
}

func attest(ctx context.Context, req StartRequest) error {
	checker := registeredAttestationChecker()
	if checker == nil {
		return nil
	}
	return checker.Check(ctx, req)
}

// decide applies the spec's literal rule: any current BLOCKED head rejects; with none,
// at least one current QUALIFIED head that has not expired by now is required (EXPIRED heads
// and an empty list count as missing). It fails closed on a list that may be truncated or on
// any row it cannot classify.
func decide(items []Qualification, version types.AgentVersionID, now time.Time) ([]Qualification, error) {
	if len(items) >= ListCap {
		return nil, ErrQualificationUnavailable
	}
	var qualified []Qualification
	blocked := false
	for _, item := range items {
		if item.AgentVersionID != version || item.ExpiresAt.IsZero() {
			return nil, ErrQualificationUnavailable
		}
		switch item.State {
		case StateQualified, StateBlocked, StateExpired:
		default:
			return nil, ErrQualificationUnavailable
		}
		if !item.Current {
			continue
		}
		switch item.State {
		case StateBlocked:
			blocked = true
		case StateQualified:
			if item.ExpiresAt.After(now) {
				qualified = append(qualified, item)
			}
		}
	}
	if blocked {
		return nil, ErrQualificationBlocked
	}
	if len(qualified) == 0 {
		return nil, ErrNotQualified
	}
	return qualified, nil
}

// BreakGlass is an audited, one-run exemption from the QUALIFIED requirement. Only
// NewBreakGlassHandler places it on a context (the key is unexported), after strict decoding.
type BreakGlass struct {
	Reason    string
	Auditor   types.PrincipalID
	ExpiresAt time.Time
}

type breakGlassKey struct{}

// breakGlass authorizes and audits one break-glass start inside the run's transaction, so the
// audit row commits with the run or not at all. It never reads or changes qualifications.
func (g *Gate) breakGlass(ctx context.Context, tx *sql.Tx, in agent.StartGuardInput, glass BreakGlass, now time.Time) error {
	if !rbac.Allowed(in.Actor.Role, rbac.AgentManage) || !rbac.Allowed(in.Actor.Role, rbac.ApprovalDecide) {
		return agent.ErrForbidden
	}
	if !validReason(glass.Reason) || !canonicalPrincipal(string(glass.Auditor)) || string(glass.Auditor) == in.Actor.PrincipalID ||
		!glass.ExpiresAt.After(now) || glass.ExpiresAt.After(now.Add(MaxBreakGlass)) {
		return agent.ErrInvalid
	}
	tenant := string(in.TenantID)
	payload, err := json.Marshal(map[string]string{
		"auditor":                principalDigest(tenant, string(glass.Auditor)),
		"override_reason_sha256": sha256Hex(glass.Reason),
		"expires_at":             glass.ExpiresAt.UTC().Format(time.RFC3339Nano),
		"purpose":                in.Purpose,
		"environment":            in.Environment,
	})
	if err != nil {
		return ErrQualificationUnavailable
	}
	if _, err = g.audit.AppendTx(ctx, tx, audit.Event{
		TenantID: tenant, OccurredAt: now, Actor: principalDigest(tenant, in.Actor.PrincipalID), Action: breakGlassAction,
		Resource: "agent_run", Outcome: "success", RequestID: in.Actor.RequestID, TraceID: in.Actor.TraceID,
		PolicyBundle: rbac.BundleID(), Payload: payload,
	}); err != nil {
		return ErrQualificationUnavailable
	}
	return nil
}

// principalDigest is the audit principal digest the agent registry and DEP override use.
func principalDigest(tenant, principal string) string {
	return "principal:" + sha256Hex("ent-harness/actor/v1:"+tenant+":"+principal)
}

func sha256Hex(text string) string {
	sum := sha256.Sum256([]byte(text))
	return hex.EncodeToString(sum[:])
}

func validReason(reason string) bool {
	return strings.TrimSpace(reason) != "" && utf8.ValidString(reason) && utf8.RuneCountInString(reason) <= MaxReason
}

func canonicalPrincipal(id string) bool {
	return types.Valid(types.PrincipalID(id)) && id == strings.ToLower(id)
}

// ---- public HTTP client

// HTTPReader reads GET {BaseURL}/v1/qualifications?agent_version_id= (the P2 public list). The
// caller's credentials come from Authorize, which the composition root supplies; without it
// the reader fails closed and never sends a request.
type HTTPReader struct {
	BaseURL   string
	Client    *http.Client
	Authorize func(ctx context.Context, req *http.Request) error
}

func (r HTTPReader) List(ctx context.Context, version types.AgentVersionID) ([]Qualification, error) {
	if r.Authorize == nil || !types.Valid(version) {
		return nil, ErrQualificationUnavailable
	}
	base, err := url.Parse(r.BaseURL)
	if err != nil || (base.Scheme != "http" && base.Scheme != "https") || base.Host == "" || base.RawQuery != "" || base.Fragment != "" || base.User != nil {
		return nil, ErrQualificationUnavailable
	}
	target := base.JoinPath("v1", "qualifications")
	target.RawQuery = url.Values{"agent_version_id": {string(version)}}.Encode()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, target.String(), nil)
	if err != nil {
		return nil, ErrQualificationUnavailable
	}
	req.Header.Set("Accept", "application/json")
	if err = r.Authorize(ctx, req); err != nil {
		return nil, ErrQualificationUnavailable
	}
	client := r.Client
	if client == nil {
		client = http.DefaultClient
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, ErrQualificationUnavailable
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, ErrQualificationUnavailable
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxListBody+1))
	if err != nil || len(body) > maxListBody {
		return nil, ErrQualificationUnavailable
	}
	return DecodeQualificationList(body)
}

// DecodeQualificationList parses a public list response. Unknown (additive) fields are
// tolerated; a missing or mistyped field the decision uses, a duplicate key, or a key that
// differs only in case from one of those fields fails closed.
func DecodeQualificationList(body []byte) ([]Qualification, error) {
	dec := json.NewDecoder(bytes.NewReader(body))
	fields, err := readObject(dec, map[string]bool{"items": true})
	if err != nil {
		return nil, ErrQualificationUnavailable
	}
	if _, err = dec.Token(); !errors.Is(err, io.EOF) {
		return nil, ErrQualificationUnavailable
	}
	var raw []json.RawMessage
	itemsRaw, ok := fields["items"]
	if !ok || string(itemsRaw) == "null" || json.Unmarshal(itemsRaw, &raw) != nil || raw == nil {
		return nil, ErrQualificationUnavailable
	}
	items := make([]Qualification, 0, len(raw))
	known := map[string]bool{"id": true, "agent_version_id": true, "benchmark_version_id": true, "state": true, "expires_at": true, "current": true}
	for _, entry := range raw {
		row, err := readObject(json.NewDecoder(bytes.NewReader(entry)), known)
		if err != nil {
			return nil, ErrQualificationUnavailable
		}
		var q Qualification
		var version, expires string
		for key, into := range map[string]any{"id": &q.ID, "agent_version_id": &version, "benchmark_version_id": &q.BenchmarkVersionID,
			"state": &q.State, "expires_at": &expires, "current": &q.Current} {
			value, present := row[key]
			if !present || string(value) == "null" || json.Unmarshal(value, into) != nil {
				return nil, ErrQualificationUnavailable
			}
		}
		at, err := time.Parse(time.RFC3339Nano, expires)
		if err != nil || !types.Valid(types.AgentVersionID(version)) || q.ID == "" || q.BenchmarkVersionID == "" {
			return nil, ErrQualificationUnavailable
		}
		q.AgentVersionID, q.ExpiresAt = types.AgentVersionID(version), at.UTC()
		items = append(items, q)
	}
	return items, nil
}

// readObject reads one JSON object and returns its members. It rejects a non-object, a
// duplicate key, and a key that case-folds to one of known without matching it exactly.
func readObject(dec *json.Decoder, known map[string]bool) (map[string]json.RawMessage, error) {
	tok, err := dec.Token()
	if err != nil || tok != json.Delim('{') {
		return nil, errors.New("not an object")
	}
	out := map[string]json.RawMessage{}
	for dec.More() {
		tok, err = dec.Token()
		if err != nil {
			return nil, err
		}
		key, ok := tok.(string)
		if !ok {
			return nil, errors.New("bad key")
		}
		if _, dup := out[key]; dup {
			return nil, errors.New("duplicate key")
		}
		if !known[key] {
			for name := range known {
				if strings.EqualFold(name, key) {
					return nil, errors.New("case-variant key")
				}
			}
		}
		var value json.RawMessage
		if err = dec.Decode(&value); err != nil {
			return nil, err
		}
		out[key] = value
	}
	if tok, err = dec.Token(); err != nil || tok != json.Delim('}') {
		return nil, errors.New("unterminated object")
	}
	return out, nil
}

// ---- break-glass route

var breakGlassFields = []string{"agent_version_id", "purpose", "environment", "override_reason", "auditor_principal_id", "expires_at"}

// NewBreakGlassHandler serves POST /v1/agents/{id}/runs/break-glass. It exists only
// while agp.core (core) and dep.promotion are on; every other request is a 404. The body is
// strict: exactly the six string fields, no duplicate, case-variant, null or unknown key and
// no trailing data. The start goes through the same agent.Service.StartRun as every other
// run start; the gate then requires dataset.write AND agent.manage, an auditor other than the
// caller and an expiry in (now, now+7d], and writes the break-glass audit row in the run's
// transaction. The composition root mounts it next to the agent registry handler.
func NewBreakGlassHandler(svc *agent.Service, gate *Gate, core func(context.Context) bool) http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("POST /v1/agents/{id}/runs/break-glass", func(w http.ResponseWriter, r *http.Request) {
		entitled, err := gate.promoted(r.Context())
		if err != nil {
			writeError(w, r, err)
			return
		}
		if !entitled {
			writeError(w, r, agent.ErrNotFound)
			return
		}
		in, glass, err := decodeBreakGlass(r)
		if err != nil {
			writeError(w, r, err)
			return
		}
		agentID, err := types.Parse[types.AgentID](r.PathValue("id"))
		if err != nil {
			writeError(w, r, agent.ErrNotFound)
			return
		}
		run, err := svc.StartRun(context.WithValue(r.Context(), breakGlassKey{}, glass), agentID, in)
		if err != nil {
			writeError(w, r, err)
			return
		}
		writeJSON(w, http.StatusCreated, run)
	})
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) { writeError(w, r, agent.ErrNotFound) })
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		if svc == nil || gate == nil || core == nil || !core(r.Context()) {
			writeError(w, r, agent.ErrNotFound)
			return
		}
		mux.ServeHTTP(w, r)
	})
}

func decodeBreakGlass(r *http.Request) (agent.RunInput, BreakGlass, error) {
	body, err := io.ReadAll(http.MaxBytesReader(nil, r.Body, maxRequestBody))
	if err != nil {
		return agent.RunInput{}, BreakGlass{}, agent.ErrInvalid
	}
	allowed := map[string]bool{}
	for _, name := range breakGlassFields {
		allowed[name] = true
	}
	dec := json.NewDecoder(bytes.NewReader(body))
	members, err := readObject(dec, allowed)
	if err != nil {
		return agent.RunInput{}, BreakGlass{}, agent.ErrInvalid
	}
	if _, err = dec.Token(); !errors.Is(err, io.EOF) || len(members) != len(breakGlassFields) {
		return agent.RunInput{}, BreakGlass{}, agent.ErrInvalid
	}
	values := map[string]string{}
	for _, name := range breakGlassFields {
		value, ok := members[name]
		if !ok || len(value) == 0 || value[0] != '"' || json.Unmarshal(value, new(string)) != nil {
			return agent.RunInput{}, BreakGlass{}, agent.ErrInvalid
		}
		var s string
		_ = json.Unmarshal(value, &s)
		values[name] = s
	}
	expires, err := time.Parse(time.RFC3339Nano, values["expires_at"])
	if err != nil || !validReason(values["override_reason"]) || !canonicalPrincipal(values["auditor_principal_id"]) {
		return agent.RunInput{}, BreakGlass{}, agent.ErrInvalid
	}
	in := agent.RunInput{AgentVersionID: types.AgentVersionID(values["agent_version_id"]), Purpose: values["purpose"], Environment: values["environment"]}
	return in, BreakGlass{Reason: values["override_reason"], Auditor: types.PrincipalID(values["auditor_principal_id"]), ExpiresAt: expires.UTC()}, nil
}

func writeJSON(w http.ResponseWriter, status int, body any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(body)
}

// writeError emits ErrorV1{code,message,request_id} with the agent registry's status mapping;
// messages never echo request data.
func writeError(w http.ResponseWriter, r *http.Request, err error) {
	status, code := agent.StatusOf(err)
	message := map[int]string{400: "invalid request", 401: "unauthenticated", 403: "permission denied", 404: "not found",
		409: "conflict", 412: "failed precondition"}[status]
	if message == "" {
		message = "unavailable"
	}
	requestID := ""
	if actor, ok := agent.ActorFromContext(r.Context()); ok {
		requestID = actor.RequestID
	} else if id, idErr := types.NewUUIDv7(); idErr == nil {
		requestID = id
	}
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, status, map[string]string{"code": code, "message": message, "request_id": requestID})
}
