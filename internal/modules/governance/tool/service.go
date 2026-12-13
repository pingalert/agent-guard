package tool

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	platformv1 "github.com/pingalert/agent-guard/gen/go/platform/v1"
	"github.com/pingalert/agent-guard/internal/shared/audit"
	"github.com/pingalert/agent-guard/internal/shared/contracts"
	"github.com/pingalert/agent-guard/internal/shared/events"
	"github.com/pingalert/agent-guard/internal/shared/mcpdef"
	"github.com/pingalert/agent-guard/internal/shared/rbac"
	"github.com/pingalert/agent-guard/internal/shared/tenancy"
	"github.com/pingalert/agent-guard/internal/shared/types"
	"github.com/lib/pq"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/types/known/structpb"
)

const (
	eventSource = "urn:pingalert:agentguard:agp:tools"
	eventSchema = "https://schemas.agentguard.pingalert.io/v1/tool-event.json"

	eventToolCreated    = "agp.tool.created"
	eventToolUpdated    = "agp.tool.updated"
	eventToolDeleted    = "agp.tool.deleted"
	eventVersionCreated = "agp.tool.version.created"
	eventMCPRegistered  = "agp.mcp-server.registered"

	// capability is the base action of the registry: every read (rbac.matrix.v2 agent.manage).
	capability = rbac.AgentManage
	// actionRegister creates, changes and deletes tools and adds versions; actionMCP records MCP servers.
	actionRegister = rbac.ToolRegister
	actionMCP      = rbac.MCPRegister
	// envelopePurpose is the ActionEnvelopeV1 purpose derived for registry mutations.
	envelopePurpose = "tool.registry"
)

var errIfMatchRequired = fmt.Errorf("if-match required: %w", ErrPrecondition)

var (
	traceHex = regexp.MustCompile(`^[0-9a-f]{32}$`)
	spanHex  = regexp.MustCompile(`^[0-9a-f]{16}$`)
	safeKey  = regexp.MustCompile(`^[a-zA-Z0-9._:/-]{1,256}$`)
	rowID    = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-7[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$`)
	keyLeak  = regexp.MustCompile(`(?i)(password|secret|token|authorization|credential|bearer|sk_live_|ghp_|AKIA)`)
	// actorEnvironments is where the control API runs; it is not the tool environment set.
	actorEnvironments = append(Environments(), "airgap")
)

// Actor must originate from trusted upstream authentication and tracing, never from a
// request body or an unchecked header.
type Actor struct {
	PrincipalID, Role, RequestID, TraceID, SpanID, IdempotencyKey, Environment string
}

type actorKey struct{}

func WithActor(ctx context.Context, actor Actor) context.Context {
	return context.WithValue(ctx, actorKey{}, actor)
}

func actorFrom(ctx context.Context) (Actor, bool) {
	actor, ok := ctx.Value(actorKey{}).(Actor)
	if !ok || actor.Role == "" || !types.Valid(types.PrincipalID(actor.PrincipalID)) || !types.Valid(types.PrincipalID(actor.RequestID)) ||
		!traceHex.MatchString(actor.TraceID) || !spanHex.MatchString(actor.SpanID) ||
		strings.Trim(actor.TraceID, "0") == "" || strings.Trim(actor.SpanID, "0") == "" || !oneOf(actor.Environment, actorEnvironments) {
		return Actor{}, false
	}
	return actor, true
}

// ToolInput registers a capability name. MCPServerRef optionally names an MCP server
// inventory entry in the same tenant.
type ToolInput struct {
	Name         string  `json:"name"`
	Description  string  `json:"description"`
	MCPServerRef *string `json:"mcp_server_ref,omitempty"`
}

// Optional distinguishes an omitted JSON field (Set false) from an explicit null
// (Set true, Value nil) so a PATCH never resets a field it did not mention.
type Optional struct {
	Set   bool
	Value *string
}

func (o *Optional) UnmarshalJSON(raw []byte) error {
	o.Set = true
	if string(raw) == "null" {
		o.Value = nil
		return nil
	}
	var value string
	if err := json.Unmarshal(raw, &value); err != nil {
		return err
	}
	o.Value = &value
	return nil
}

// ToolUpdate changes only the fields present. The name is the immutable identity, and the description
// is immutable since (each version carries its own): both are rejected as unknown fields (400).
// mcp_server_ref null clears it.
type ToolUpdate struct {
	MCPServerRef Optional `json:"mcp_server_ref"`
}

// VersionInput appends immutable capability metadata. Description is the version's own
// immutable description; absent, the version takes the tool's. MCPDefinition is the
// tool object the tool's MCP server lists (its tools/list entry, members other than name, title, description,
// inputSchema, outputSchema and annotations ignored): the version then pins it, takes its json_schema from the
// inputSchema and its description from the definition's, so JSONSchema and Description must be absent.
type VersionInput struct {
	JSONSchema    json.RawMessage `json:"json_schema"`
	BaseRisk      string          `json:"base_risk"`
	Reversibility string          `json:"reversibility"`
	Environments  []string        `json:"environments"`
	Description   *string         `json:"description,omitempty"`
	MCPDefinition json.RawMessage `json:"mcp_definition,omitempty"`
}

// MCPServerInput registers an upstream MCP server. It names no URL and no credential: the Tool Gateway
// resolves both through its own SecretProvider.
type MCPServerInput struct {
	Name          string   `json:"name"`
	EndpointRef   string   `json:"endpoint_ref"`
	DeclaredTools []string `json:"declared_tools"`
}

type Option func(*Service)

func WithClock(now func() time.Time) Option { return func(s *Service) { s.now = now } }

func WithIDs(ids func() (string, error)) Option { return func(s *Service) { s.ids = ids } }

// WithPack supplies the agp.tools entitlement check; without it every call is 404.
func WithPack(enabled func(context.Context) bool) Option {
	return func(s *Service) { s.pack = enabled }
}

// DefinitionClassifier scores a pinned definition's text with a model classifier (model): the
// tenant is the one bound to ctx. ErrClassifierNotEntitled means nothing was asked (the tenant's model pack is off),
// ErrClassifierUnusable that the model gave no usable score; any other error is a failure.
type DefinitionClassifier interface {
	ClassifyDefinition(ctx context.Context, text string) (ModelScore, error)
}

// WithDefinitionClassifier scores every pinned definition with c at pin time as well as with the injection detector
//; nil (the default) scores with the detector only.
func WithDefinitionClassifier(c DefinitionClassifier) Option {
	return func(s *Service) { s.classifier = c }
}

type Service struct {
	db     *sql.DB
	now    func() time.Time
	ids    func() (string, error)
	pack   func(context.Context) bool
	audit  audit.AuditWriter
	outbox events.OutboxWriter

	// classifier scores pinned definitions with a model at pin time; nil: the detector only.
	classifier DefinitionClassifier
}

func NewService(db *sql.DB, opts ...Option) *Service {
	s := &Service{db: db, now: time.Now, ids: types.NewUUIDv7}
	for _, opt := range opts {
		opt(s)
	}
	return s
}

func (s *Service) enabled(ctx context.Context) bool {
	return s != nil && s.pack != nil && s.pack(ctx)
}

func (s *Service) clock() time.Time {
	return s.now().UTC().Truncate(time.Microsecond)
}

func (s *Service) newID() (string, error) {
	// Row keys are UUIDv7 (the P0 envelope/event resource id format) but not a public ID type.
	id, err := s.ids()
	if err != nil || !rowID.MatchString(id) {
		return "", ErrUnavailable
	}
	return id, nil
}

// authorize denies before any side effect: pack, identity, RBAC and key checks all run
// before the database is reached.
func (s *Service) authorize(ctx context.Context, action string, write bool) (tenancy.Scope, Actor, error) {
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
	if !rbac.Allowed(actor.Role, action) {
		return tenancy.Scope{}, Actor{}, ErrForbidden
	}
	if write && (!safeKey.MatchString(actor.IdempotencyKey) || keyLeak.MatchString(actor.IdempotencyKey)) {
		return tenancy.Scope{}, Actor{}, ErrInvalid
	}
	return scope, actor, nil
}

func (s *Service) begin(ctx context.Context, scope tenancy.Scope, actor Actor, write bool) (*sql.Tx, error) {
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
	if write {
		// Serialize retries of one idempotency key within the tenant.
		if _, err = tx.ExecContext(ctx, "SELECT pg_advisory_xact_lock(hashtextextended($1, 0))", scope.TenantID+":"+actor.IdempotencyKey); err != nil {
			_ = tx.Rollback()
			return nil, ErrUnavailable
		}
	}
	return tx, nil
}

// requestHash binds an idempotency key to one operation, target and request body.
func requestHash(operation, target string, body any) string {
	raw, _ := json.Marshal(body)
	sum := sha256.Sum256([]byte(operation + "\x00" + target + "\x00" + string(raw)))
	return hex.EncodeToString(sum[:])
}

// replayed reports a committed mutation for this key. The same key with another event
// type, or with a different operation/target/body (request hash), is a 409 conflict.
func replayed(ctx context.Context, tx *sql.Tx, key, eventType, hash string) (bool, error) {
	var gotType string
	var gotHash sql.NullString
	err := tx.QueryRowContext(ctx, "SELECT event_type, payload->'data'->>'request_sha256' FROM outbox_events WHERE idempotency_key = $1", key).Scan(&gotType, &gotHash)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, ErrUnavailable
	}
	if gotType != eventType || !gotHash.Valid || gotHash.String != hash {
		return false, ErrConflict
	}
	return true, nil
}

// envelope derives and validates the ActionEnvelopeV1 for a mutation; its digest binds
// the audit row and event to the authorization input. P0 requires a UUIDv7 resource id,
// so the resource is {type, row id}; the capability name travels in the event data.
func (s *Service) envelope(scope tenancy.Scope, actor Actor, now time.Time, resourceType, resourceID string) (string, error) {
	actionID, err := types.NewUUIDv7()
	if err != nil {
		return "", ErrUnavailable
	}
	bundle, policyDigest, _ := strings.Cut(rbac.BundleID(), ":sha256:")
	score := uint32(0)
	message := &platformv1.ActionEnvelopeV1{
		Version: "1", ActionId: actionID, TenantId: scope.TenantID,
		Principal:   &platformv1.PrincipalRefV1{Id: actor.PrincipalID, Type: platformv1.PrincipalTypeV1_PRINCIPAL_TYPE_V1_USER},
		Purpose:     envelopePurpose,
		Capability:  capability,
		Resource:    &platformv1.ResourceRefV1{Type: resourceType, Id: resourceID},
		Environment: actor.Environment, Classification: []string{"internal"},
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

// emit writes the redacted audit row and its CloudEvent in the caller's transaction.
// Payload values are strings and never UUIDs, descriptions, schemas or endpoint refs:
// audit_crypto.payload_safe rejects JSON numbers/booleans and UUID-shaped strings.
func (s *Service) emit(ctx context.Context, tx *sql.Tx, scope tenancy.Scope, actor Actor, now time.Time, action, resourceType, resourceID, eventType string, data map[string]string) error {
	envelopeDigest, err := s.envelope(scope, actor, now, resourceType, resourceID)
	if err != nil {
		return err
	}
	data["envelope_sha256"] = envelopeDigest
	payload, err := json.Marshal(data)
	if err != nil {
		return ErrUnavailable
	}
	sum := sha256.Sum256([]byte("ent-harness/actor/v1:" + scope.TenantID + ":" + actor.PrincipalID))
	if _, err = s.audit.AppendTx(ctx, tx, audit.Event{
		TenantID: scope.TenantID, OccurredAt: now, Actor: "principal:" + hex.EncodeToString(sum[:]),
		Action: action, Resource: resourceType, Outcome: "success", RequestID: actor.RequestID,
		TraceID: actor.TraceID, PolicyBundle: rbac.BundleID(), Payload: payload,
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
		Specversion: "1.0", Id: id, Source: eventSource, Type: eventType, Subject: resourceID,
		Time: now.Format(time.RFC3339Nano), Datacontenttype: "application/json", Dataschema: eventSchema,
		Tenantid: scope.TenantID, Idempotencykey: actor.IdempotencyKey,
		Traceparent: "00-" + actor.TraceID + "-" + actor.SpanID + "-01", Data: body,
	}
	if err = s.outbox.AddTx(ctx, tx, event); err != nil {
		return ErrUnavailable
	}
	return nil
}

func digestOf(raw []byte) string {
	sum := sha256.Sum256(raw)
	return "sha256:" + hex.EncodeToString(sum[:])
}

func toolData(tool Tool, hash string) map[string]string {
	ref := ""
	if tool.MCPServerRef != nil {
		ref = *tool.MCPServerRef
	}
	return map[string]string{"name": tool.Name, "mcp_server_ref": ref, "version": strconv.Itoa(tool.Version), "request_sha256": hash}
}

func validDescription(description string) bool {
	return utf8.ValidString(description) && utf8.RuneCountInString(description) <= maxDescription
}

func validateToolInput(in ToolInput) error {
	if !ValidName(in.Name) || !validDescription(in.Description) || (in.MCPServerRef != nil && !ValidName(*in.MCPServerRef)) {
		return ErrInvalid
	}
	return nil
}

// validateToolUpdate requires mcp_server_ref, the only updatable field since.
func validateToolUpdate(in ToolUpdate) error {
	if !in.MCPServerRef.Set {
		return ErrInvalid
	}
	if in.MCPServerRef.Set && in.MCPServerRef.Value != nil && !ValidName(*in.MCPServerRef.Value) {
		return ErrInvalid
	}
	return nil
}

// validateVersionInput checks environments first so an unknown environment is always
// reported as such, then the enums and the description, then the schema.
func validateVersionInput(in VersionInput) error {
	if err := ValidateEnvironments(in.Environments); err != nil {
		return err
	}
	if !oneOf(in.BaseRisk, baseRisks) || !oneOf(in.Reversibility, reversibility) {
		return ErrInvalid
	}
	if in.Description != nil && !validDescription(*in.Description) {
		return ErrInvalid
	}
	return ValidateSchema(in.JSONSchema)
}

func validateMCPServerInput(in MCPServerInput) error {
	if !ValidName(in.Name) || !endpointRef.MatchString(in.EndpointRef) || strings.Contains(in.EndpointRef, "..") || len(in.DeclaredTools) > maxDeclared {
		return ErrInvalid
	}
	seen := map[string]bool{}
	for _, name := range in.DeclaredTools {
		if !ValidName(name) || seen[name] {
			return ErrInvalid
		}
		seen[name] = true
	}
	return nil
}

// storeErr keeps domain sentinels and hides every database detail behind ErrUnavailable.
func storeErr(err error) error {
	if err == nil {
		return nil
	}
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
		case "23503":
			return ErrNotFound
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

func liveTool(ctx context.Context, tx *sql.Tx, name string) (Tool, error) {
	tool, err := toolByName(ctx, tx, name)
	if err != nil {
		return Tool{}, storeErr(err)
	}
	if tool.deletedAt != nil {
		return Tool{}, ErrNotFound
	}
	return tool, nil
}

// requireMCP proves a referenced MCP server exists in the caller's tenant (foreign is 404).
func requireMCP(ctx context.Context, tx *sql.Tx, ref *string) error {
	if ref == nil {
		return nil
	}
	_, err := mcpByName(ctx, tx, *ref)
	return storeErr(err)
}

// read runs fn in a tenant-bound read-only transaction after authorization.
func read[T any](s *Service, ctx context.Context, fn func(*sql.Tx) (T, error)) (T, error) {
	var zero T
	scope, actor, err := s.authorize(ctx, capability, false)
	if err != nil {
		return zero, err
	}
	tx, err := s.begin(ctx, scope, actor, false)
	if err != nil {
		return zero, err
	}
	defer tx.Rollback()
	value, err := fn(tx)
	if err != nil {
		return zero, err
	}
	return value, commit(tx)
}

func (s *Service) ListTools(ctx context.Context) ([]Tool, error) {
	return read(s, ctx, func(tx *sql.Tx) ([]Tool, error) {
		items, err := listTools(ctx, tx)
		if err != nil {
			return nil, ErrUnavailable
		}
		return items, nil
	})
}

func (s *Service) Get(ctx context.Context, name string) (Tool, error) {
	if _, _, err := s.authorize(ctx, capability, false); err != nil {
		return Tool{}, err
	}
	if !ValidName(name) {
		return Tool{}, ErrNotFound
	}
	return read(s, ctx, func(tx *sql.Tx) (Tool, error) { return liveTool(ctx, tx, name) })
}

func (s *Service) Create(ctx context.Context, in ToolInput) (Tool, error) {
	scope, actor, err := s.authorize(ctx, actionRegister, true)
	if err != nil {
		return Tool{}, err
	}
	if err = validateToolInput(in); err != nil {
		return Tool{}, err
	}
	hash := requestHash("tool.create", "", in)
	tx, err := s.begin(ctx, scope, actor, true)
	if err != nil {
		return Tool{}, err
	}
	defer tx.Rollback()
	if done, err := replayed(ctx, tx, actor.IdempotencyKey, eventToolCreated, hash); err != nil || done {
		if err != nil {
			return Tool{}, err
		}
		tool, err := toolByKey(ctx, tx, actor.IdempotencyKey)
		if err != nil {
			return Tool{}, storeErr(err)
		}
		return tool, commit(tx)
	}
	if err = requireMCP(ctx, tx, in.MCPServerRef); err != nil {
		return Tool{}, err
	}
	id, err := s.newID()
	if err != nil {
		return Tool{}, err
	}
	now := s.clock()
	tool := Tool{id: id, TenantID: scope.TenantID, Name: in.Name, Description: in.Description, MCPServerRef: in.MCPServerRef, Version: 1, CreatedAt: now, UpdatedAt: now}
	if err = insertTool(ctx, tx, tool, actor.IdempotencyKey); err != nil {
		return Tool{}, storeErr(err)
	}
	if err = s.emit(ctx, tx, scope, actor, now, "agp.tool.create", "tool", id, eventToolCreated, toolData(tool, hash)); err != nil {
		return Tool{}, err
	}
	return tool, commit(tx)
}

// Update applies only the fields present in the request (see ToolUpdate).
func (s *Service) Update(ctx context.Context, name string, expected int, in ToolUpdate) (Tool, error) {
	scope, actor, err := s.authorize(ctx, actionRegister, true)
	if err != nil {
		return Tool{}, err
	}
	if err = validateToolUpdate(in); err != nil {
		return Tool{}, err
	}
	if !ValidName(name) {
		return Tool{}, ErrNotFound
	}
	hash := requestHash("tool.update", name+"@"+strconv.Itoa(expected), map[string]any{
		"mcp_server_ref_set": in.MCPServerRef.Set, "mcp_server_ref": in.MCPServerRef.Value,
	})
	tx, err := s.begin(ctx, scope, actor, true)
	if err != nil {
		return Tool{}, err
	}
	defer tx.Rollback()
	done, err := replayed(ctx, tx, actor.IdempotencyKey, eventToolUpdated, hash)
	if err != nil {
		return Tool{}, err
	}
	tool, err := liveTool(ctx, tx, name)
	if err != nil || done {
		if err != nil {
			return Tool{}, err
		}
		return tool, commit(tx)
	}
	if tool.Version != expected {
		return Tool{}, ErrConflict
	}
	if in.MCPServerRef.Set {
		if err = requireMCP(ctx, tx, in.MCPServerRef.Value); err != nil {
			return Tool{}, err
		}
		tool.MCPServerRef = in.MCPServerRef.Value
	}
	now := s.clock()
	tool.UpdatedAt = now
	if err = updateTool(ctx, tx, tool, expected); err != nil {
		return Tool{}, storeErr(err)
	}
	tool.Version = expected + 1
	if err = s.emit(ctx, tx, scope, actor, now, "agp.tool.update", "tool", tool.id, eventToolUpdated, toolData(tool, hash)); err != nil {
		return Tool{}, err
	}
	return tool, commit(tx)
}

// Delete soft-deletes the tool; versions, audit and events are retained and the name is
// never reused in the tenant.
func (s *Service) Delete(ctx context.Context, name string, expected int) error {
	scope, actor, err := s.authorize(ctx, actionRegister, true)
	if err != nil {
		return err
	}
	if !ValidName(name) {
		return ErrNotFound
	}
	hash := requestHash("tool.delete", name+"@"+strconv.Itoa(expected), nil)
	tx, err := s.begin(ctx, scope, actor, true)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if done, err := replayed(ctx, tx, actor.IdempotencyKey, eventToolDeleted, hash); err != nil || done {
		if err != nil {
			return err
		}
		return commit(tx)
	}
	tool, err := liveTool(ctx, tx, name)
	if err != nil {
		return err
	}
	if tool.Version != expected {
		return ErrConflict
	}
	now := s.clock()
	if err = softDeleteTool(ctx, tx, tool.id, expected, now); err != nil {
		return storeErr(err)
	}
	tool.Version = expected + 1
	data := toolData(tool, hash)
	data["state"] = "deleted"
	if err = s.emit(ctx, tx, scope, actor, now, "agp.tool.delete", "tool", tool.id, eventToolDeleted, data); err != nil {
		return err
	}
	return commit(tx)
}

// versionHash binds an idempotency key to one version create: the target tool and the body,
// including whether a description was given and its digest.
func versionHash(name string, in VersionInput) string {
	given := ""
	if in.Description != nil {
		given = *in.Description
	}
	body := map[string]any{
		"json_schema": digestOf(in.JSONSchema), "base_risk": in.BaseRisk, "reversibility": in.Reversibility, "environments": in.Environments,
		"description_set": in.Description != nil, "description": digestOf([]byte(given)),
	}
	if len(in.MCPDefinition) != 0 {
		body["mcp_definition"] = digestOf(in.MCPDefinition) // only a pinning request names it
	}
	return requestHash("tool.version.create", name, body)
}

// pinDefinition reads a version's mcp_definition (internal/shared/mcpdef). The version takes its argument
// schema from the definition's inputSchema and its description from the definition's (the tool's when it has
// none), so json_schema and description must be absent; an outputSchema must be a schema ValidateSchema accepts.
// Without a definition the version pins nothing and in is returned as it is.
func pinDefinition(in VersionInput) (VersionInput, *mcpdef.Definition, error) {
	if len(in.MCPDefinition) == 0 {
		return in, nil, nil
	}
	if len(in.JSONSchema) != 0 || in.Description != nil {
		return VersionInput{}, nil, ErrInvalid
	}
	def, err := mcpdef.Parse(in.MCPDefinition)
	if err != nil {
		return VersionInput{}, nil, ErrInvalid
	}
	if def.OutputSchema != nil {
		if err = ValidateSchema(def.OutputSchema); err != nil {
			return VersionInput{}, nil, err
		}
	}
	in.JSONSchema, in.Description = def.InputSchema, def.Description
	return in, &def, nil
}

// CreateVersion appends immutable capability metadata; ordinals are assigned per tool. A version
// that lowers the previous version's effective class, and every version that pins an MCP definition
//, is held until its tool_classification change request is approved; while
// another version of the tool is under such a review, a version that would be held is refused with
// *PendingError (412) and nothing is written. A pinned definition is scored before the transaction
// (the injection detector, and the model classifier when one is composed) and its scores are kept
// with the pin; no score refuses it.
func (s *Service) CreateVersion(ctx context.Context, name string, in VersionInput) (ToolVersion, error) {
	scope, actor, err := s.authorize(ctx, actionRegister, true)
	if err != nil {
		return ToolVersion{}, err
	}
	in, pinned, err := pinDefinition(in)
	if err != nil {
		return ToolVersion{}, err
	}
	if err = validateVersionInput(in); err != nil {
		return ToolVersion{}, err
	}
	if !ValidName(name) {
		return ToolVersion{}, ErrNotFound
	}
	var found mcpdef.Injection
	var model *MCPModelScore
	if pinned != nil {
		// scored before the transaction, so the model's answer never holds the registry's locks.
		found, model = mcpdef.ScoreInjection(pinned.Canonical), s.modelScore(ctx, *pinned)
	}
	hash := versionHash(name, in)
	tx, err := s.begin(ctx, scope, actor, true)
	if err != nil {
		return ToolVersion{}, err
	}
	defer tx.Rollback()
	if done, err := replayed(ctx, tx, actor.IdempotencyKey, eventVersionCreated, hash); err != nil || done {
		if err != nil {
			return ToolVersion{}, err
		}
		version, err := versionByKey(ctx, tx, actor.IdempotencyKey)
		if err != nil {
			return ToolVersion{}, storeErr(err)
		}
		return version, commit(tx)
	}
	tool, err := liveTool(ctx, tx, name)
	if err != nil {
		return ToolVersion{}, err
	}
	if pinned != nil && tool.MCPServerRef == nil {
		return ToolVersion{}, ErrInvalid // a definition is pinned only on a tool bound to an MCP server
	}
	// Serialize ordinal assignment per tool. sod's applyClassification takes the same key
	// ("tool-version:<tool id>"), so an approval and a version create of one tool serialize.
	if _, err = tx.ExecContext(ctx, "SELECT pg_advisory_xact_lock(hashtextextended($1, 0))", "tool-version:"+tool.id); err != nil {
		return ToolVersion{}, ErrUnavailable
	}
	ordinal, err := nextOrdinal(ctx, tx, tool.id)
	if err != nil {
		return ToolVersion{}, ErrUnavailable
	}
	previous, err := previousClass(ctx, tx, tool.id)
	if err != nil {
		return ToolVersion{}, ErrUnavailable
	}
	stored := ClassDeclared
	if pinned != nil || HoldRequired(previous, Class{BaseRisk: in.BaseRisk, Reversibility: in.Reversibility}) {
		// One classification review per tool at a time: a version that needs one waits while
		// another version of the tool has a pending tool_classification change request.
		// The ordinal lock above ("tool-version:<tool id>") is also taken by sod's applyClassification, so
		// previousClass and governance 0034's insert guard see the same approvals.
		open, oerr := openClassification(ctx, tx, tool.Name, s.clock())
		if oerr != nil {
			return ToolVersion{}, ErrUnavailable
		}
		if open != "" {
			return ToolVersion{}, &PendingError{ChangeRequestID: open}
		}
		stored = ClassHeld
	}
	description := tool.Description
	if in.Description != nil {
		description = *in.Description
	}
	id, err := s.newID()
	if err != nil {
		return ToolVersion{}, err
	}
	now := s.clock()
	version := ToolVersion{id: id, TenantID: scope.TenantID, Name: tool.Name, Ordinal: ordinal, Description: &description, JSONSchema: in.JSONSchema,
		BaseRisk: in.BaseRisk, Reversibility: in.Reversibility, Environments: append([]string(nil), in.Environments...), CreatedAt: now}
	if err = insertVersion(ctx, tx, tool.id, version, stored, actor.PrincipalID, actor.IdempotencyKey); err != nil {
		return ToolVersion{}, storeErr(err)
	}
	data := map[string]string{
		"name": tool.Name, "ordinal": strconv.Itoa(ordinal), "base_risk": in.BaseRisk, "reversibility": in.Reversibility,
		"environments": strings.Join(in.Environments, ","), "json_schema_sha256": digestOf(in.JSONSchema), "request_sha256": hash,
		"description_sha256": digestOf([]byte(description)), "classification": classificationState(stored, false),
	}
	if pinned != nil {
		// the pinned definition, in the version's own transaction, on the server the tool is bound to.
		if err = insertMCPDefinition(ctx, tx, tool.id, version, *tool.MCPServerRef, *pinned); err != nil {
			return ToolVersion{}, storeErr(err)
		}
		if err = insertMCPScores(ctx, tx, tool.id, version, found, model); err != nil {
			return ToolVersion{}, storeErr(err)
		}
		data["mcp_server"], data["mcp_definition_sha256"] = *tool.MCPServerRef, pinned.Digest
	}
	if err = s.emit(ctx, tx, scope, actor, now, "agp.tool.version.create", "tool_version", id, eventVersionCreated, data); err != nil {
		return ToolVersion{}, err
	}
	// Return the stored (jsonb-normalized) schema so create, replay and read agree.
	created, err := versionByKey(ctx, tx, actor.IdempotencyKey)
	if err != nil {
		return ToolVersion{}, storeErr(err)
	}
	return created, commit(tx)
}

// modelScore asks the composed model classifier to score a pinned definition's text, within
// DefinitionClassifyTimeout; nil when none is composed. It never fails the pin: the version is held for a
// change-approver whatever the model answers, and the status says what happened.
func (s *Service) modelScore(ctx context.Context, def mcpdef.Definition) *MCPModelScore {
	if s.classifier == nil {
		return nil
	}
	ctx, cancel := context.WithTimeout(ctx, DefinitionClassifyTimeout)
	defer cancel()
	got, err := s.classifier.ClassifyDefinition(ctx, mcpdef.Text(def.Canonical))
	switch {
	case errors.Is(err, ErrClassifierNotEntitled):
		return &MCPModelScore{Status: ModelNotEntitled}
	case errors.Is(err, ErrClassifierUnusable):
		return &MCPModelScore{Status: ModelUnusable}
	case err != nil || got.Classifier == "" || len(got.Classifier) > 128 || got.Score < 0 || got.Score > 100:
		return &MCPModelScore{Status: ModelUnavailable}
	}
	return &MCPModelScore{Status: ModelScored, Classifier: &got.Classifier, Score: &got.Score}
}

func (s *Service) ListVersions(ctx context.Context, name string) ([]ToolVersion, error) {
	if _, _, err := s.authorize(ctx, capability, false); err != nil {
		return nil, err
	}
	if !ValidName(name) {
		return nil, ErrNotFound
	}
	return read(s, ctx, func(tx *sql.Tx) ([]ToolVersion, error) {
		tool, err := liveTool(ctx, tx, name)
		if err != nil {
			return nil, err
		}
		items, err := listVersions(ctx, tx, tool.id)
		if err != nil {
			return nil, ErrUnavailable
		}
		return items, nil
	})
}

func (s *Service) GetVersion(ctx context.Context, name string, ordinal int) (ToolVersion, error) {
	if _, _, err := s.authorize(ctx, capability, false); err != nil {
		return ToolVersion{}, err
	}
	if !ValidName(name) || ordinal < 1 {
		return ToolVersion{}, ErrNotFound
	}
	return read(s, ctx, func(tx *sql.Tx) (ToolVersion, error) {
		tool, err := liveTool(ctx, tx, name)
		if err != nil {
			return ToolVersion{}, err
		}
		version, err := versionByOrdinal(ctx, tx, tool.id, ordinal)
		return version, storeErr(err)
	})
}

// ValidateCallArgs validates tool-call arguments against a stored version's JSON schema:
// the check the Tool Gateway performs before any execute. It writes nothing.
func (s *Service) ValidateCallArgs(ctx context.Context, name string, ordinal int, args json.RawMessage) error {
	version, err := s.GetVersion(ctx, name, ordinal)
	if err != nil {
		return err
	}
	return ValidateArgs(version.JSONSchema, args)
}

// CreateMCPServer registers an upstream MCP server. The registry never resolves the endpoint reference or
// connects to the server; the Tool Gateway does, for a version that pins a definition on it.
func (s *Service) CreateMCPServer(ctx context.Context, in MCPServerInput) (MCPServer, error) {
	scope, actor, err := s.authorize(ctx, actionMCP, true)
	if err != nil {
		return MCPServer{}, err
	}
	if err = validateMCPServerInput(in); err != nil {
		return MCPServer{}, err
	}
	if in.DeclaredTools == nil {
		in.DeclaredTools = []string{}
	}
	hash := requestHash("mcp_server.create", "", in)
	tx, err := s.begin(ctx, scope, actor, true)
	if err != nil {
		return MCPServer{}, err
	}
	defer tx.Rollback()
	if done, err := replayed(ctx, tx, actor.IdempotencyKey, eventMCPRegistered, hash); err != nil || done {
		if err != nil {
			return MCPServer{}, err
		}
		server, err := mcpByKey(ctx, tx, actor.IdempotencyKey)
		if err != nil {
			return MCPServer{}, storeErr(err)
		}
		return server, commit(tx)
	}
	id, err := s.newID()
	if err != nil {
		return MCPServer{}, err
	}
	now := s.clock()
	server := MCPServer{id: id, TenantID: scope.TenantID, Name: in.Name, EndpointRef: in.EndpointRef, DeclaredTools: in.DeclaredTools, CreatedAt: now}
	if err = insertMCP(ctx, tx, server, actor.IdempotencyKey); err != nil {
		return MCPServer{}, storeErr(err)
	}
	if err = s.emit(ctx, tx, scope, actor, now, "agp.mcp-server.register", "mcp_server", id, eventMCPRegistered, map[string]string{
		"name": in.Name, "endpoint_ref_sha256": digestOf([]byte(in.EndpointRef)), "declared_tools": strings.Join(in.DeclaredTools, ","),
		"connected": "false", "request_sha256": hash,
	}); err != nil {
		return MCPServer{}, err
	}
	return server, commit(tx)
}

func (s *Service) ListMCPServers(ctx context.Context) ([]MCPServer, error) {
	return read(s, ctx, func(tx *sql.Tx) ([]MCPServer, error) {
		items, err := listMCP(ctx, tx)
		if err != nil {
			return nil, ErrUnavailable
		}
		return items, nil
	})
}

func (s *Service) GetMCPServer(ctx context.Context, name string) (MCPServer, error) {
	if _, _, err := s.authorize(ctx, capability, false); err != nil {
		return MCPServer{}, err
	}
	if !ValidName(name) {
		return MCPServer{}, ErrNotFound
	}
	return read(s, ctx, func(tx *sql.Tx) (MCPServer, error) {
		server, err := mcpByName(ctx, tx, name)
		return server, storeErr(err)
	})
}
