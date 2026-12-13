// Package delegation is the agp.identity Delegation resource: a
// tenant-scoped, immutable grant from a grantor to a grantee with capabilities,
// environment constraints, an expiry window, a sponsor and a recorded chain depth. Only
// revocation mutates a grant. The model and the chain checker the Tool Gateway runs on
// every call live in internal/shared/delegation; other planes consume this package only
// through its public HTTP API and events.
package delegation

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	platformv1 "github.com/pingalert/agent-guard/gen/go/platform/v1"
	"github.com/pingalert/agent-guard/internal/modules/governance/agent"
	"github.com/pingalert/agent-guard/internal/shared/audit"
	"github.com/pingalert/agent-guard/internal/shared/contracts"
	shared "github.com/pingalert/agent-guard/internal/shared/delegation"
	"github.com/pingalert/agent-guard/internal/shared/events"
	"github.com/pingalert/agent-guard/internal/shared/rbac"
	"github.com/pingalert/agent-guard/internal/shared/rbac/binding"
	"github.com/pingalert/agent-guard/internal/shared/tenancy"
	"github.com/pingalert/agent-guard/internal/shared/types"
	"github.com/lib/pq"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/types/known/structpb"
)

const (
	eventSource = "urn:pingalert:agentguard:agp:delegations"
	eventSchema = "https://schemas.agentguard.pingalert.io/v1/delegation-event.json"

	eventCreated = "agp.delegation.created"
	eventRevoked = "agp.delegation.revoked"

	// capability is the base action of delegations: reads; the envelopes name it.
	capability = rbac.AgentManage
	// actionGrant creates delegations (agent-owner does not hold it).
	actionGrant = rbac.DelegationGrant
	// actionRevoke revokes: admin and operator anywhere in the tenant; an agent-owner only a
	// delegation whose grantee agent binding.Covers admits (Revoke).
	actionRevoke    = rbac.DelegationRevoke
	envelopePurpose = "agp.delegation"
	resourceType    = "delegation"

	// maxLifetime bounds a grant window.
	maxLifetime = 366 * 24 * time.Hour

	SponsorOK     = "ok"
	SponsorOrphan = "orphan"
)

var (
	ErrNotFound        = errors.New("not found")
	ErrConflict        = errors.New("conflict")
	ErrPrecondition    = errors.New("failed precondition")
	ErrUnauthenticated = errors.New("unauthenticated")
	ErrForbidden       = errors.New("forbidden")
	ErrUnavailable     = errors.New("unavailable")
	ErrInvalid         = errors.New("invalid request")

	// ErrDepthExceeded is FAILED_PRECONDITION: the grant would sit deeper than the cap.
	ErrDepthExceeded = fmt.Errorf("delegation depth exceeded: %w", ErrPrecondition)
	// ErrGrantLimit is RESOURCE_EXHAUSTED (429): the grant's window meets shared.MaxLiveGrantsPerPair active, unexpired
	// grants of its (grantor, grantee) pair (governance 0052's insert trigger, SQLSTATE 54000).
	ErrGrantLimit = errors.New("delegation limit reached")
)

var (
	traceHex     = regexp.MustCompile(`^[0-9a-f]{32}$`)
	spanHex      = regexp.MustCompile(`^[0-9a-f]{16}$`)
	safeKey      = regexp.MustCompile(`^[a-zA-Z0-9._:/-]{1,256}$`)
	keyLeak      = regexp.MustCompile(`(?i)(password|secret|token|authorization|credential|bearer|sk_live_|ghp_|AKIA)`)
	environments = []string{"local", "ci", "staging", "prod-saas", "dedicated", "hybrid-control", "hybrid-dp", "airgap"}
)

// StatusOf maps a domain error to its HTTP status and ErrorV1 code.
func StatusOf(err error) (int, string) {
	switch {
	case errors.Is(err, ErrGrantLimit):
		return 429, "ERROR_CODE_V1_RESOURCE_EXHAUSTED"
	case errors.Is(err, ErrInvalid):
		return 400, "ERROR_CODE_V1_INVALID_ARGUMENT"
	case errors.Is(err, ErrUnauthenticated):
		return 401, "ERROR_CODE_V1_UNAUTHENTICATED"
	case errors.Is(err, ErrForbidden):
		return 403, "ERROR_CODE_V1_PERMISSION_DENIED"
	case errors.Is(err, ErrNotFound):
		return 404, "ERROR_CODE_V1_NOT_FOUND"
	case errors.Is(err, ErrConflict):
		return 409, "ERROR_CODE_V1_ALREADY_EXISTS"
	case errors.Is(err, ErrPrecondition):
		return 412, "ERROR_CODE_V1_FAILED_PRECONDITION"
	default:
		return 503, "ERROR_CODE_V1_UNAVAILABLE"
	}
}

// Actor must originate from trusted upstream authentication and tracing.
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
		strings.Trim(actor.TraceID, "0") == "" || strings.Trim(actor.SpanID, "0") == "" || !slices.Contains(environments, actor.Environment) {
		return Actor{}, false
	}
	return actor, true
}

// CreateInput is presence-checked: every field except parent_delegation_id and
// not_before is required; a missing or null required field is 400.
type CreateInput struct {
	GrantorPrincipalID *string    `json:"grantor_principal_id"`
	GranteePrincipalID *string    `json:"grantee_principal_id"`
	ParentDelegationID *string    `json:"parent_delegation_id"`
	Capabilities       *[]string  `json:"capabilities"`
	Environments       *[]string  `json:"environments"`
	NotBefore          *time.Time `json:"not_before"`
	ExpiresAt          *time.Time `json:"expires_at"`
	SponsorPrincipalID *string    `json:"sponsor_principal_id"`
}

// View is the public representation: the stored grant plus the live sponsor status
// (orphan when the grantee agent is missing, deleted or sponsored by someone else).
type View struct {
	shared.Delegation
	SponsorStatus string `json:"sponsor_status"`
}

// Sponsors resolves the registry sponsor of a live agent in the tenant bound to ctx.
type Sponsors interface {
	AgentSponsor(ctx context.Context, agentID string) (sponsor string, ok bool, err error)
}

// AgentRegistry reads Agent.sponsor_principal_id through the P3 agent registry's public
// service API, never its tables. agp.core off or a missing/deleted
// agent is "not found", which makes the grant orphan-sponsored.
type AgentRegistry struct {
	Agents *agent.Service
}

func (a AgentRegistry) AgentSponsor(ctx context.Context, agentID string) (string, bool, error) {
	actor, ok := actorFrom(ctx)
	if !ok || a.Agents == nil {
		return "", false, ErrUnavailable
	}
	id, err := types.Parse[types.AgentID](agentID)
	if err != nil {
		return "", false, nil
	}
	got, err := a.Agents.Get(agent.WithActor(ctx, agent.Actor{PrincipalID: actor.PrincipalID, Role: actor.Role, RequestID: actor.RequestID, TraceID: actor.TraceID, SpanID: actor.SpanID, IdempotencyKey: actor.IdempotencyKey, Environment: actor.Environment}), id)
	if errors.Is(err, agent.ErrNotFound) {
		return "", false, nil
	}
	if err != nil {
		return "", false, ErrUnavailable
	}
	return string(got.SponsorPrincipalID), true, nil
}

type Option func(*Service)

func WithClock(now func() time.Time) Option { return func(s *Service) { s.now = now } }

func WithIDs(ids func() (string, error)) Option { return func(s *Service) { s.ids = ids } }

// WithPack supplies the agp.identity entitlement check; without it every call is 404.
func WithPack(enabled func(context.Context) bool) Option {
	return func(s *Service) { s.pack = enabled }
}

// WithSponsors supplies the registry sponsor source; without it every call is 503.
func WithSponsors(sponsors Sponsors) Option { return func(s *Service) { s.sponsors = sponsors } }

type Service struct {
	db       *sql.DB
	now      func() time.Time
	ids      func() (string, error)
	pack     func(context.Context) bool
	sponsors Sponsors
	audit    audit.AuditWriter
	outbox   events.OutboxWriter
	// cascadePage overrides cascadePageSize for this service (WithCascadePageSize; 0: the default).
	cascadePage int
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

func (s *Service) clock() time.Time { return s.now().UTC().Truncate(time.Microsecond) }

// authorize denies before any side effect: pack, identity, RBAC and key checks run before
// the database is reached.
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
	if !rbac.Allowed(actor.Role, action) && !rbac.AllowedScoped(actor.Role, action) {
		return tenancy.Scope{}, Actor{}, ErrForbidden
	}
	if write && (!safeKey.MatchString(actor.IdempotencyKey) || keyLeak.MatchString(actor.IdempotencyKey)) {
		return tenancy.Scope{}, Actor{}, ErrInvalid
	}
	if s.sponsors == nil {
		return tenancy.Scope{}, Actor{}, ErrUnavailable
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
		if _, err = tx.ExecContext(ctx, "SELECT pg_advisory_xact_lock(hashtextextended($1, 0))", scope.TenantID+":delegation:"+actor.IdempotencyKey); err != nil {
			_ = tx.Rollback()
			return nil, ErrUnavailable
		}
	}
	return tx, nil
}

// normalized is the validated create request.
type normalized struct {
	grantor, grantee, parent, sponsor string
	capabilities, environments        []string
	notBefore                         *time.Time
	expiresAt                         time.Time
}

func validateCreate(in CreateInput) (normalized, error) {
	if in.GrantorPrincipalID == nil || in.GranteePrincipalID == nil || in.Capabilities == nil || in.Environments == nil ||
		in.ExpiresAt == nil || in.SponsorPrincipalID == nil {
		return normalized{}, ErrInvalid
	}
	n := normalized{grantor: *in.GrantorPrincipalID, grantee: *in.GranteePrincipalID, sponsor: *in.SponsorPrincipalID,
		capabilities: *in.Capabilities, environments: *in.Environments, expiresAt: in.ExpiresAt.UTC()}
	if in.ParentDelegationID != nil {
		n.parent = *in.ParentDelegationID
		if !types.Valid(types.PrincipalID(n.parent)) {
			return normalized{}, ErrInvalid
		}
	}
	if in.NotBefore != nil {
		at := in.NotBefore.UTC()
		n.notBefore = &at
	}
	for _, id := range []string{n.grantor, n.grantee, n.sponsor} {
		if !types.Valid(types.PrincipalID(id)) {
			return normalized{}, ErrInvalid
		}
	}
	if n.grantor == n.grantee || len(n.capabilities) == 0 || len(n.capabilities) > 64 || len(n.environments) == 0 {
		return normalized{}, ErrInvalid
	}
	for i, c := range n.capabilities {
		if !shared.ValidCapability(c) || slices.Contains(n.capabilities[:i], c) {
			return normalized{}, ErrInvalid
		}
	}
	for i, e := range n.environments {
		if !shared.ValidEnvironment(e) || slices.Contains(n.environments[:i], e) {
			return normalized{}, ErrInvalid
		}
	}
	return n, nil
}

// requestHash binds an idempotency key to the exact request (a replay with a different
// body is 409).
func requestHash(operation string, body any) string {
	raw, _ := json.Marshal(map[string]any{"op": operation, "body": body})
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}

// replay resolves a committed mutation for the actor's key: (true, nil) replays, a key
// used for another operation or body conflicts.
func replay(ctx context.Context, tx *sql.Tx, key, eventType, subject, hash string) (bool, error) {
	gotType, gotSubject, gotHash, found, err := eventForKey(ctx, tx, key)
	if err != nil {
		return false, ErrUnavailable
	}
	if !found {
		return false, nil
	}
	if gotType != eventType || gotHash != hash || (subject != "" && gotSubject != subject) {
		return false, ErrConflict
	}
	return true, nil
}

func (s *Service) sponsorStatus(ctx context.Context, d shared.Delegation) (string, error) {
	sponsor, ok, err := s.sponsors.AgentSponsor(ctx, string(d.GranteePrincipalID))
	if err != nil {
		return "", ErrUnavailable
	}
	if !ok || sponsor == "" || sponsor != string(d.SponsorPrincipalID) {
		return SponsorOrphan, nil
	}
	return SponsorOK, nil
}

func (s *Service) view(ctx context.Context, d shared.Delegation) (View, error) {
	status, err := s.sponsorStatus(ctx, d)
	if err != nil {
		return View{}, err
	}
	return View{Delegation: d, SponsorStatus: status}, nil
}

// Create persists a grant. Depth 1 grants are the actor's own authority (grantor must be
// the authenticated principal); a sub-delegation extends a live parent, may only be made
// by the human at the root of that chain, and never widens it. Depth beyond the cap is
// 412. A grant whose window meets shared.MaxLiveGrantsPerPair active, unexpired grants of
// its pair is 429 (governance 0052, ErrGrantLimit). An orphan sponsor is recorded and
// flagged, not rejected (the gateway denies privileged tools on it).
func (s *Service) Create(ctx context.Context, in CreateInput) (View, error) {
	scope, actor, err := s.authorize(ctx, actionGrant, true)
	if err != nil {
		return View{}, err
	}
	n, err := validateCreate(in)
	if err != nil {
		return View{}, err
	}
	hash := requestHash("create", in)
	tx, err := s.begin(ctx, scope, actor, true)
	if err != nil {
		return View{}, err
	}
	defer tx.Rollback()
	if done, err := replay(ctx, tx, actor.IdempotencyKey, eventCreated, "", hash); err != nil || done {
		if err != nil {
			return View{}, err
		}
		stored, err := delegationByKey(ctx, tx, actor.IdempotencyKey)
		if err != nil {
			return View{}, storeErr(err)
		}
		v, err := s.view(ctx, stored)
		if err != nil {
			return View{}, err
		}
		return v, commit(tx)
	}
	now := s.clock()
	d := shared.Delegation{
		TenantID: types.TenantID(scope.TenantID), GrantorPrincipalID: types.PrincipalID(n.grantor), GranteePrincipalID: types.PrincipalID(n.grantee),
		ParentID: n.parent, Capabilities: n.capabilities, Environments: n.environments, NotBefore: now, ExpiresAt: n.expiresAt,
		ChainDepth: 1, SponsorPrincipalID: types.PrincipalID(n.sponsor), State: shared.StateActive, CreatedAt: now,
	}
	if n.notBefore != nil {
		d.NotBefore = n.notBefore.Truncate(time.Microsecond)
	}
	d.ExpiresAt = d.ExpiresAt.Truncate(time.Microsecond)
	if !d.ExpiresAt.After(d.NotBefore) || !d.ExpiresAt.After(now) || d.ExpiresAt.Sub(d.NotBefore) > maxLifetime {
		return View{}, ErrInvalid
	}
	if n.parent == "" {
		if n.grantor != actor.PrincipalID {
			return View{}, ErrForbidden
		}
	} else if err = s.extend(ctx, tx, actor, &d, now); err != nil {
		return View{}, err
	}
	id, err := s.ids()
	if err != nil || !types.Valid(types.PrincipalID(id)) {
		return View{}, ErrUnavailable
	}
	d.ID = id
	status, err := s.sponsorStatus(ctx, d)
	if err != nil {
		return View{}, err
	}
	if err = insertDelegation(ctx, tx, d, actor.IdempotencyKey); err != nil {
		return View{}, storeErr(err)
	}
	data := grantData(d)
	data["sponsor_status"], data["request_sha256"] = status, hash
	if err = s.emit(ctx, tx, scope, actor, now, "agp.delegation.create", id, eventCreated, data); err != nil {
		return View{}, err
	}
	return View{Delegation: d, SponsorStatus: status}, commit(tx)
}

// extend validates a sub-delegation against its parent chain.
func (s *Service) extend(ctx context.Context, tx *sql.Tx, actor Actor, d *shared.Delegation, now time.Time) error {
	parent, err := delegationByID(ctx, tx, d.ParentID)
	if err != nil {
		return storeErr(err)
	}
	d.ChainDepth = parent.ChainDepth + 1
	if d.ChainDepth > shared.MaxChainDepth {
		return ErrDepthExceeded
	}
	root := parent
	for hops := 0; root.ParentID != "" && hops < shared.MaxChainDepth; hops++ {
		if root, err = delegationByID(ctx, tx, root.ParentID); err != nil {
			return storeErr(err)
		}
	}
	if root.ParentID != "" || string(root.GrantorPrincipalID) != actor.PrincipalID {
		return ErrForbidden
	}
	switch err = shared.Attenuates(parent, *d, now); {
	case err == nil:
		return nil
	case errors.Is(err, shared.ErrDepthExceeded):
		return ErrDepthExceeded
	case errors.Is(err, shared.ErrRevoked), errors.Is(err, shared.ErrNotYetValid):
		return ErrPrecondition
	case errors.Is(err, shared.ErrExpired) && !parent.ExpiresAt.After(now):
		return ErrPrecondition
	default: // widening capabilities, environments or window, or a grantor that is not the parent's grantee
		return ErrInvalid
	}
}

func (s *Service) Get(ctx context.Context, id string) (View, error) {
	scope, actor, err := s.authorize(ctx, capability, false)
	if err != nil {
		return View{}, err
	}
	tx, err := s.begin(ctx, scope, actor, false)
	if err != nil {
		return View{}, err
	}
	defer tx.Rollback()
	d, err := delegationByID(ctx, tx, id)
	if err != nil {
		return View{}, storeErr(err)
	}
	v, err := s.view(ctx, d)
	if err != nil {
		return View{}, err
	}
	return v, commit(tx)
}

func (s *Service) List(ctx context.Context) ([]View, error) {
	scope, actor, err := s.authorize(ctx, capability, false)
	if err != nil {
		return nil, err
	}
	tx, err := s.begin(ctx, scope, actor, false)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	items, err := listDelegations(ctx, tx)
	if err != nil {
		return nil, ErrUnavailable
	}
	out := make([]View, 0, len(items))
	for _, d := range items {
		v, err := s.view(ctx, d)
		if err != nil {
			return nil, err
		}
		out = append(out, v)
	}
	return out, commit(tx)
}

// Revoke is the only mutation of a grant: active -> revoked (terminal, compare-and-set).
// Revoking a parent invalidates every sub-delegation at the gateway (the chain check
// requires each parent to be usable).
func (s *Service) Revoke(ctx context.Context, id string) (View, error) {
	scope, actor, err := s.authorize(ctx, actionRevoke, true)
	if err != nil {
		return View{}, err
	}
	hash := requestHash("revoke", id)
	tx, err := s.begin(ctx, scope, actor, true)
	if err != nil {
		return View{}, err
	}
	defer tx.Rollback()
	done, err := replay(ctx, tx, actor.IdempotencyKey, eventRevoked, id, hash)
	if err != nil {
		return View{}, err
	}
	d, err := delegationByID(ctx, tx, id)
	if err != nil {
		return View{}, storeErr(err)
	}
	// a scoped revoker (rbac.AllowedScoped) acts only on a delegation to an agent it covers, by the
	// grantee agent's live sponsor; a grantee not found has no owner and is covered by no one.
	if !rbac.Allowed(actor.Role, actionRevoke) {
		var owners []string
		sponsor, found, serr := s.sponsors.AgentSponsor(ctx, string(d.GranteePrincipalID))
		if serr != nil {
			return View{}, ErrUnavailable
		}
		if found {
			owners = append(owners, sponsor)
		}
		covered, cerr := binding.Covers(ctx, tx, scope.TenantID, actor.PrincipalID, actor.Role, owners)
		if cerr != nil {
			return View{}, ErrUnavailable
		}
		if !covered {
			return View{}, ErrForbidden
		}
	}
	if done {
		v, err := s.view(ctx, d)
		if err != nil {
			return View{}, err
		}
		return v, commit(tx)
	}
	if d.State != shared.StateActive {
		return View{}, ErrPrecondition
	}
	now := s.clock()
	if err = revokeDelegation(ctx, tx, id, now); err != nil {
		return View{}, storeErr(err)
	}
	d.State = shared.StateRevoked
	data := grantData(d)
	data["request_sha256"] = hash
	if err = s.emit(ctx, tx, scope, actor, now, "agp.delegation.revoke", id, eventRevoked, data); err != nil {
		return View{}, err
	}
	v, err := s.view(ctx, d)
	if err != nil {
		return View{}, err
	}
	return v, commit(tx)
}

// grantData is the redacted audit/event payload: strings only, never principal ids.
func grantData(d shared.Delegation) map[string]string {
	return map[string]string{
		"state": d.State, "chain_depth": strconv.Itoa(d.ChainDepth), "capabilities": strings.Join(d.Capabilities, ","),
		"environments": strings.Join(d.Environments, ","), "not_before": d.NotBefore.Format(time.RFC3339Nano),
		"expires_at": d.ExpiresAt.Format(time.RFC3339Nano),
	}
}

// envelope derives and validates the ActionEnvelopeV1 for a mutation; its digest binds
// the audit row and event to the authorization input.
func (s *Service) envelope(scope tenancy.Scope, actor Actor, now time.Time, resourceID string) (string, error) {
	actionID, err := types.NewUUIDv7()
	if err != nil {
		return "", ErrUnavailable
	}
	bundle, policyDigest, _ := strings.Cut(rbac.BundleID(), ":sha256:")
	score := uint32(0)
	principalType := platformv1.PrincipalTypeV1_PRINCIPAL_TYPE_V1_USER
	if actor.PrincipalID == cascadePrincipal {
		principalType = platformv1.PrincipalTypeV1_PRINCIPAL_TYPE_V1_SERVICE
	}
	message := &platformv1.ActionEnvelopeV1{
		Version: "1", ActionId: actionID, TenantId: scope.TenantID,
		Principal:   &platformv1.PrincipalRefV1{Id: actor.PrincipalID, Type: principalType},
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
func (s *Service) emit(ctx context.Context, tx *sql.Tx, scope tenancy.Scope, actor Actor, now time.Time, action, resourceID, eventType string, data map[string]string) error {
	envelopeDigest, err := s.envelope(scope, actor, now, resourceID)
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
		case "54000":
			return ErrGrantLimit // governance 0052: the pair is at shared.MaxLiveGrantsPerPair live grants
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

// ----: the deprovision cascade's grant step --------------------------------
//
// The worker's deprovision activities (internal/modules/governance/deprovision) call
// RevokeGrantsPage and CascadeRevocations as the fixed service actor cascadePrincipal. They skip
// authorize (no pack, sponsor or RBAC check, revocation is fail-safe) and check their own
// arguments before any database call. The HTTP paths are unchanged.

const (
	// cascadePrincipal is the deprovision cascade's fixed service actor (a SERVICE principal in
	// every envelope), distinct from the HITL …4171, maker-checker …4172 and executor …4173 actors.
	cascadePrincipal = "00000000-0000-7000-8000-000000004174"
	// cascadeReason is the audit and event reason of a cascade revocation.
	cascadeReason = "grantor_deprovisioned"
	// nilCursor binds the empty first-page cursor: below every UUIDv7 (Postgres refuses ''::uuid).
	nilCursor = "00000000-0000-0000-0000-000000000000"
)

// cascadePageSize bounds one page (one transaction, one local activity call); tests lower it.
var cascadePageSize = 500

// WithCascadePageSize lowers the deprovision cascade's page size for this service (tests of the
// cascade module, which cannot reach cascadePageSize); n < 1 keeps cascadePageSize.
func WithCascadePageSize(n int) Option { return func(s *Service) { s.cascadePage = n } }

func (s *Service) pageSize() int {
	if s.cascadePage > 0 {
		return s.cascadePage
	}
	return cascadePageSize
}

// CascadePage is one page of the grant step: how many rows of the page carry this cascade's
// revocation, the last id (the next page's cursor) and whether the page was short (done).
type CascadePage struct {
	Revoked int
	Last    string
	Done    bool
}

// cascadeKey is a row's outbox key in one cascade: "deprovision:" and the lowercase hex SHA-256
// of "<cascade id>:<row id>" (grantsPageQuery computes the same value). One key reveals no other
// row's key and not the cascade id.
func cascadeKey(cascadeID, rowID string) string {
	sum := sha256.Sum256([]byte(cascadeID + ":" + rowID))
	return "deprovision:" + hex.EncodeToString(sum[:])
}

func validCascadeIDs(tenantID, principalID, cascadeID string) bool {
	return types.Valid(types.TenantID(tenantID)) && types.Valid(types.PrincipalID(principalID)) && types.Valid(types.PrincipalID(cascadeID))
}

// validCascadeArgs: the tenant, principal and cascade ids are UUIDv7 and the environment is one
// of the module's.
func validCascadeArgs(tenantID, principalID, cascadeID, environment string) bool {
	return validCascadeIDs(tenantID, principalID, cascadeID) && slices.Contains(environments, environment)
}

// validCursor: "" (the first page) or a UUIDv7.
func validCursor(after string) bool {
	return after == "" || types.Valid(types.PrincipalID(after))
}

// cascadeTx opens the tenant-bound transaction of one cascade call.
func (s *Service) cascadeTx(ctx context.Context, tenantID string, write bool) (context.Context, tenancy.Scope, *sql.Tx, error) {
	ctx, err := tenancy.WithTenant(ctx, tenantID)
	if err != nil {
		return nil, tenancy.Scope{}, nil, ErrInvalid
	}
	scope, _ := tenancy.FromContext(ctx)
	if s == nil || s.db == nil {
		return nil, tenancy.Scope{}, nil, ErrUnavailable
	}
	tx, err := s.db.BeginTx(ctx, &sql.TxOptions{ReadOnly: !write})
	if err != nil {
		return nil, tenancy.Scope{}, nil, ErrUnavailable
	}
	if err = tenancy.BindTx(ctx, tx); err != nil {
		_ = tx.Rollback()
		return nil, tenancy.Scope{}, nil, ErrUnavailable
	}
	return ctx, scope, tx, nil
}

// cascadeActor is the service actor of one revocation, with the row's cascade key.
func cascadeActor(environment, key string) (Actor, error) {
	requestID, err := types.NewUUIDv7()
	if err != nil {
		return Actor{}, ErrUnavailable
	}
	trace, span := make([]byte, 16), make([]byte, 8)
	if _, err = rand.Read(trace); err != nil {
		return Actor{}, ErrUnavailable
	}
	if _, err = rand.Read(span); err != nil {
		return Actor{}, ErrUnavailable
	}
	trace[0], span[0] = trace[0]|1, span[0]|1
	return Actor{PrincipalID: cascadePrincipal, Role: "system", RequestID: requestID, TraceID: hex.EncodeToString(trace),
		SpanID: hex.EncodeToString(span), IdempotencyKey: key, Environment: environment}, nil
}

// RevokeGrantsPage revokes one keyset page of the chain of principalID's grants for one
// deprovision cascade, in its own tenant-bound transaction under the advisory lock
// <tenant>:deprovision:<principal>. Every active selected row is revoked with the existing
// compare-and-set, audit row and event under its cascade key; a row whose key already holds this
// cascade's revocation (exact match: event type, subject and cascade hash) counts as done; any
// other event under the key, or a selected row that is neither, is an error and nothing of the
// page commits.
func (s *Service) RevokeGrantsPage(ctx context.Context, tenantID, principalID, cascadeID, environment, after string) (CascadePage, error) {
	if !validCascadeArgs(tenantID, principalID, cascadeID, environment) {
		return CascadePage{}, ErrInvalid
	}
	if !validCursor(after) {
		return CascadePage{}, ErrInvalid
	}
	ctx, scope, tx, err := s.cascadeTx(ctx, tenantID, true)
	if err != nil {
		return CascadePage{}, err
	}
	defer tx.Rollback()
	if _, err = tx.ExecContext(ctx, "SELECT pg_advisory_xact_lock(hashtextextended($1, 0))", tenantID+":deprovision:"+principalID); err != nil {
		return CascadePage{}, ErrUnavailable
	}
	cursor := after
	if cursor == "" {
		cursor = nilCursor
	}
	items, err := grantsPage(ctx, tx, principalID, cascadeID, cursor, s.pageSize())
	if err != nil {
		return CascadePage{}, ErrUnavailable
	}
	cascadeHash := requestHash("deprovision", cascadeID)
	now := s.clock()
	var page CascadePage
	for _, d := range items {
		key := cascadeKey(cascadeID, d.ID)
		done, err := replay(ctx, tx, key, eventRevoked, d.ID, cascadeHash)
		if err != nil {
			return CascadePage{}, err
		}
		if !done {
			if d.State != shared.StateActive {
				return CascadePage{}, ErrPrecondition
			}
			actor, err := cascadeActor(environment, key)
			if err != nil {
				return CascadePage{}, err
			}
			if err = revokeDelegation(ctx, tx, d.ID, now); err != nil {
				return CascadePage{}, storeErr(err)
			}
			d.State = shared.StateRevoked
			data := grantData(d)
			data["request_sha256"], data["reason"] = cascadeHash, cascadeReason
			if err = s.emit(ctx, tx, scope, actor, now, "agp.delegation.revoke", d.ID, eventRevoked, data); err != nil {
				return CascadePage{}, err
			}
		}
		page.Revoked++
		page.Last = d.ID
	}
	page.Done = len(items) < s.pageSize()
	return page, commit(tx)
}

// CascadeRevocations lists, read-only and in pages, every row of principalID's chain that carries
// this cascade's revocation event, ordered by id (the evidence's delegation step).
func (s *Service) CascadeRevocations(ctx context.Context, tenantID, principalID, cascadeID string) ([]string, error) {
	if !validCascadeIDs(tenantID, principalID, cascadeID) {
		return nil, ErrInvalid
	}
	ctx, _, tx, err := s.cascadeTx(ctx, tenantID, false)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	hash := requestHash("deprovision", cascadeID)
	out := []string{}
	cursor := nilCursor
	for {
		ids, err := grantsByCascade(ctx, tx, principalID, cascadeID, cursor, hash, s.pageSize())
		if err != nil {
			return nil, ErrUnavailable
		}
		out = append(out, ids...)
		if len(ids) < s.pageSize() {
			break
		}
		cursor = ids[len(ids)-1]
	}
	return out, commit(tx)
}
