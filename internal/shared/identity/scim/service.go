package scim

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/pingalert/agent-guard/internal/shared/contracts"
	"github.com/pingalert/agent-guard/internal/shared/directory"
	"github.com/pingalert/agent-guard/internal/shared/valkey"
)

var (
	ErrConflict        = errors.New("duplicate external id")
	ErrNotFound        = errors.New("not found")
	ErrUnauthenticated = errors.New("unauthenticated")
	ErrUnavailable     = errors.New("unavailable")
	ErrDisabled        = errors.New("disabled")
	uuidV7             = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-7[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$`)
)

type Principal struct {
	ID          string
	TenantID    string
	ExternalID  string
	Kind        string
	UserName    string
	DisplayName string
	Active      bool
	Members     []string
	Audited     bool
}

func (p Principal) sameNames(q Principal) bool {
	return p.ExternalID == q.ExternalID && p.UserName == q.UserName
}

type PrincipalStore interface {
	Create(ctx context.Context, principal Principal) error
	// Update stores next over read, the row as the request read it. When the row's state, audit mark, user name or
	// external id is another one by now, nothing is stored and the error is ErrUnavailable: the provider tries again.
	Update(ctx context.Context, read, next Principal) error
	Get(ctx context.Context, tenantID, id string) (Principal, error)
	// FindByExternalID returns the tenant's principal of kind with externalID (ErrNotFound when
	// there is none): the row a POST conflicts with.
	FindByExternalID(ctx context.Context, tenantID, kind, externalID string) (Principal, error)
	Disable(ctx context.Context, tenantID, id string) error
	MarkAudited(ctx context.Context, tenantID, id string) error
}

type MemoryStore struct {
	mu    sync.Mutex
	byID  map[string]Principal
	byExt map[string]string
}

func NewMemoryStore() *MemoryStore {
	return &MemoryStore{byID: map[string]Principal{}, byExt: map[string]string{}}
}

func (s *MemoryStore) Create(_ context.Context, principal Principal) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.byExt[extKey(principal)]; ok {
		return ErrConflict
	}
	if _, ok := s.byID[idKey(principal.TenantID, principal.ID)]; ok {
		return ErrConflict
	}
	s.byID[idKey(principal.TenantID, principal.ID)] = principal
	s.byExt[extKey(principal)] = principal.ID
	return nil
}

func (s *MemoryStore) Update(_ context.Context, read, next Principal) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	current, ok := s.byID[idKey(next.TenantID, next.ID)]
	if !ok || current.Active != read.Active || current.Audited != read.Audited || !current.sameNames(read) || current.DisplayName != read.DisplayName {
		return ErrUnavailable
	}
	if current.ExternalID != next.ExternalID {
		if owner, exists := s.byExt[extKey(next)]; exists && owner != next.ID {
			return ErrConflict
		}
		delete(s.byExt, extKey(current))
		s.byExt[extKey(next)] = next.ID
	}
	next.Audited = current.Audited
	s.byID[idKey(next.TenantID, next.ID)] = next
	return nil
}

func (s *MemoryStore) Get(_ context.Context, tenantID, id string) (Principal, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	principal, ok := s.byID[idKey(tenantID, id)]
	if !ok {
		return Principal{}, ErrNotFound
	}
	return principal, nil
}

func (s *MemoryStore) FindByExternalID(_ context.Context, tenantID, kind, externalID string) (Principal, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	id, ok := s.byExt[extKey(Principal{TenantID: tenantID, Kind: kind, ExternalID: externalID})]
	if !ok {
		return Principal{}, ErrNotFound
	}
	return s.byID[idKey(tenantID, id)], nil
}

func (s *MemoryStore) Disable(_ context.Context, tenantID, id string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	principal, ok := s.byID[idKey(tenantID, id)]
	if !ok {
		return ErrNotFound
	}
	principal.Audited = principal.Audited && !principal.Active // a new deactivation is not audited yet
	principal.Active = false
	s.byID[idKey(tenantID, id)] = principal
	return nil
}

func (s *MemoryStore) MarkAudited(_ context.Context, tenantID, id string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	principal, ok := s.byID[idKey(tenantID, id)]
	if !ok {
		return ErrNotFound
	}
	principal.Audited = true
	s.byID[idKey(tenantID, id)] = principal
	return nil
}

func idKey(tenantID, id string) string { return tenantID + "\x00" + id }

func extKey(principal Principal) string {
	return principal.TenantID + "\x00" + principal.Kind + "\x00" + principal.ExternalID
}

func BearerSecretName(token string) string {
	sum := sha256.Sum256([]byte(token))
	return "scim/token/" + hex.EncodeToString(sum[:])
}

type AuditRecord struct {
	Action         string
	TenantID       string
	PrincipalID    string
	Revoked        int
	Result         string
	ActionID       string
	EventID        string
	IdempotencyKey string
	Envelope       []byte
	Event          []byte
	// Logins are the deprovisioned user's login principals, which the cascade settles; none for a group.
	Logins EntryLogins
	// User is true for a user's deprovision (the cascade row is recorded only for a user).
	User bool
}

// LoginResolver resolves a SCIM user's login principal: the id the login path minted for the
// configured OIDC issuer and the user's external id as subject. "" when none is
// recorded; an error only when the session store cannot answer.
type LoginResolver interface {
	LoginPrincipal(ctx context.Context, tenantID, externalID string) (string, error)
	// EntryLogins resolves every login recorded for the directory entry: those of externalIDs, the first of them first,
	// and those that signed in as the entry under another subject. An error when a store cannot answer.
	EntryLogins(ctx context.Context, tenantID, entryID string, externalIDs []string) (EntryLogins, error)
}

// EntryLogins are the login principals of a directory entry, each once. Theirs are proven to be the person's: the
// provider gave the sign-in's subject to the entry as its external id. Unclear ones signed in as the entry, but the entry
// may have been another person's then: a deactivation leaves them alone and says so.
type EntryLogins struct{ Theirs, Unclear []string }

// CascadeStarter starts the deprovision cascade of a SCIM user whose deprovision committed
// (cmd/control-api). An error answers 503 so the IdP retries the idempotent deprovision.
type CascadeStarter interface {
	StartCascade(ctx context.Context, tenantID, principalID string) error
}

// find is the tenant's principal of kind with id. ErrNotFound means that there is none; a store that cannot tell is
// ErrUnavailable, so that the provider tries again instead of taking the person for gone.
func find(ctx context.Context, deps Deps, tenant, id, kind string) (Principal, error) {
	principal, err := deps.Store.Get(ctx, tenant, id)
	if err != nil && !errors.Is(err, ErrNotFound) {
		return Principal{}, ErrUnavailable
	}
	if err != nil || principal.Kind != kind {
		return Principal{}, ErrNotFound
	}
	return principal, nil
}

// request is one SCIM request, for the tenant of its bearer.
type request struct {
	deps   Deps
	cfg    Config
	tenant string
	idem   string   // the client's Idempotency-Key, or ""
	body   [32]byte // the digest of the body
	off    bool     // it says that the person is inactive
	ended  int      // the sessions it has ended and not counted yet
}

// done counts a step that succeeded, with the sessions that ended up to it.
func (q *request) done(kind, result string) {
	observe(q.deps, kind, result, q.ended)
	q.ended = 0
}

// change brings a user from current, as the request read it, to next. A change that would be refused is refused before
// anything happens. A deactivation comes before the new names are stored, because it finds the person's sessions by the
// stored ones. A deprovision that is still pending is completed first (it has no audit row yet), before a new name or a
// reactivation could bury it. An inactive person who is given another external id is deactivated again: it can lead to a
// login that the deactivation did not reach.
func (q *request) change(ctx context.Context, current, next Principal) (Principal, error) {
	renamed := !next.sameNames(current)
	named := next.DisplayName != current.DisplayName
	if next.ExternalID != current.ExternalID {
		holder, err := q.deps.Store.FindByExternalID(ctx, q.tenant, "user", next.ExternalID)
		if err == nil && holder.ID == current.ID {
			return Principal{}, ErrUnavailable // another request gave it to this person since the read
		} else if err == nil {
			return Principal{}, ErrConflict
		} else if !errors.Is(err, ErrNotFound) {
			return Principal{}, ErrUnavailable
		}
	}
	searched := false
	pending := !current.Active && !current.Audited
	given := !current.Active && !next.Active && next.ExternalID != current.ExternalID
	if q.off || given || pending && (renamed || next.Active) {
		searched = current.Active || pending
		with := current
		if !next.Active {
			with = next
		}
		stored, err := q.deprovision(ctx, current, with)
		if err != nil {
			return Principal{}, err
		}
		if q.off && !renamed && !named {
			return stored, nil
		}
		current.Active, current.Audited = false, true
	}
	if renamed && !searched {
		if err := q.leaveNames(ctx, current, next); err != nil {
			return Principal{}, err
		}
	}
	if renamed || named || next.Active != current.Active {
		if err := q.deps.Store.Update(ctx, current, next); err != nil {
			return Principal{}, err
		}
	}
	q.done("sync", "ok")
	return next, nil
}

// leaveNames ends the sessions that only current's names lead to: once next is stored, no deactivation would find them.
// For a person who stays inactive it ends those of next's names too. The audit row is written first, so that no session
// ends without one.
func (q *request) leaveNames(ctx context.Context, current, next Principal) error {
	was, is := person{}.named(current), person{}.named(next)
	if was.sameAs(is) {
		return nil
	}
	if !next.Active {
		was, is = was.named(next), person{}
	}
	lost, err := q.sessions(ctx, was, is)
	if err != nil || len(lost) == 0 {
		return err
	}
	if q.deps.Audit != nil {
		if err := q.deps.Audit.RecordSessionsEnded(ctx, q.tenant, current.ID, len(lost)); err != nil {
			return ErrUnavailable
		}
	}
	return q.end(ctx, lost)
}

// person is what leads from a directory entry to login sessions: the ids they are kept under and, as in the login gate,
// the external id (the session's subject) and the user name in any case.
type person struct{ ids, externalIDs, userNames []string }

// named adds the names of entry.
func (p person) named(entry Principal) person {
	p.externalIDs = append(p.externalIDs, entry.ExternalID)
	p.userNames = append(p.userNames, strings.ToLower(entry.UserName))
	return p
}

func (p person) sameAs(q person) bool {
	return slices.Equal(p.externalIDs, q.externalIDs) && slices.Equal(p.userNames, q.userNames)
}

func (p person) byID(s LiveSession) bool {
	return slices.Contains(p.ids, s.PrincipalID) || s.Subject != "" && slices.Contains(p.externalIDs, s.Subject)
}

func (p person) has(s LiveSession) bool {
	return p.byID(s) || s.UserName != "" && slices.Contains(p.userNames, strings.ToLower(s.UserName))
}

// sessions lists the tenant's live sessions of who that are not also besides's. A user name counts only while no entry
// holds the session's subject as its external id: that entry decides then, as in the login gate.
func (q *request) sessions(ctx context.Context, who, besides person) ([]LiveSession, error) {
	if q.deps.Sessions == nil {
		return nil, ErrUnavailable
	}
	found, err := q.deps.Sessions.Find(ctx, q.tenant, func(s LiveSession) bool { return who.has(s) && !besides.has(s) })
	if err != nil {
		return nil, ErrUnavailable
	}
	var theirs []LiveSession
	for _, s := range found {
		if !who.byID(s) {
			_, err := q.deps.Store.FindByExternalID(ctx, q.tenant, "user", s.Subject)
			if err == nil {
				continue
			}
			if !errors.Is(err, ErrNotFound) {
				return nil, ErrUnavailable
			}
		}
		theirs = append(theirs, s)
	}
	return theirs, nil
}

func (q *request) end(ctx context.Context, sessions []LiveSession) error {
	if len(sessions) == 0 {
		return nil
	}
	ended, err := q.deps.Sessions.End(ctx, q.tenant, sessions)
	q.ended += ended
	if err != nil {
		return fmt.Errorf("%w: session revoke", ErrUnavailable)
	}
	return nil
}

// syncedName is the display name a sync leaves on the entry that goes from current to next: the name the client sent,
// else the real name the entry already holds, else "". A copy of its old or new user name is not a name. When the
// external id and the user name both change, the entry may be another person's from now on, so the old name goes.
func syncedName(current, next Principal, sent string) string {
	real := func(name string) string {
		return directory.RealName(directory.RealName(name, current.UserName), next.UserName)
	}
	if name := real(sent); name != "" {
		return name
	}
	if next.ExternalID != current.ExternalID && !strings.EqualFold(next.UserName, current.UserName) {
		return ""
	}
	return real(current.DisplayName)
}

func (q *request) syncUser(ctx context.Context, user User, pathID string) (Principal, error) {
	if pathID != "" {
		current, err := find(ctx, q.deps, q.tenant, pathID, "user")
		if err != nil {
			return Principal{}, err
		}
		next := current
		next.UserName, next.Active = user.UserName, user.Active
		if user.ExternalIDSet {
			next.ExternalID = user.ExternalID
		}
		next.DisplayName = syncedName(current, next, user.DisplayName)
		return q.change(ctx, current, next)
	}
	id, err := newUUIDv7(time.Now().UTC())
	if err != nil {
		return Principal{}, ErrUnavailable
	}
	principal := Principal{
		ID: id, TenantID: q.tenant, ExternalID: user.ExternalID, Kind: "user",
		UserName: user.UserName, DisplayName: user.DisplayName, Active: user.Active,
	}
	if err := q.deps.Store.Create(ctx, principal); err != nil {
		if errors.Is(err, ErrConflict) {
			if again, ok, rerr := q.reprovision(ctx, user); ok || rerr != nil {
				return again, rerr
			}
		}
		return Principal{}, err
	}
	if q.off {
		return q.deprovision(ctx, principal, principal)
	}
	q.done("sync", "ok")
	return principal, nil
}

// reprovision handles a POST whose externalId is already held. A deprovisioned
// (inactive) user keeps its row, so an IdP that re-creates the user after a DELETE would get 409
// forever; instead the inactive row is provisioned again under its existing id with the
// request's userName and active state (a POST that is itself inactive completes, or replays, the
// deprovision). An active holder is a real duplicate: ok is false and the caller answers 409.
func (q *request) reprovision(ctx context.Context, user User) (Principal, bool, error) {
	current, err := q.deps.Store.FindByExternalID(ctx, q.tenant, "user", user.ExternalID)
	if errors.Is(err, ErrNotFound) {
		return Principal{}, false, nil
	}
	if err != nil {
		return Principal{}, false, ErrUnavailable
	}
	if current.Kind != "user" || current.Active {
		return Principal{}, false, nil
	}
	next := current
	next.UserName, next.Active = user.UserName, user.Active
	next.DisplayName = syncedName(current, next, user.DisplayName)
	next, err = q.change(ctx, current, next)
	return next, err == nil, err
}

func (q *request) syncGroup(ctx context.Context, group Group) (Principal, error) {
	id, err := newUUIDv7(time.Now().UTC())
	if err != nil {
		return Principal{}, ErrUnavailable
	}
	members := make([]string, len(group.Members))
	for i, member := range group.Members {
		members[i] = member.Value
	}
	principal := Principal{
		ID: id, TenantID: q.tenant, ExternalID: group.ExternalID, Kind: "group",
		DisplayName: group.DisplayName, Active: true, Members: members,
	}
	if err := q.deps.Store.Create(ctx, principal); err != nil {
		return Principal{}, err
	}
	q.done("sync", "ok")
	return principal, nil
}

// deprovision ends a principal's access and returns the entry as stored. The row is marked inactive first: from then on
// the login gate refuses every session its names lead to, one that begins meanwhile too, so a request that stops half-way
// leaves nobody with access for longer than the gate's cache. Then the sessions end, the audit record is emitted
// (control-api records the cascade row in the same transaction) and the row is marked audited. For a user the sessions
// are those of the names as stored after that first step and of with, the entry with the names of the same request.
// Every step is idempotent: a failure answers 503 and the retry goes through them again. The cascade is started after
// every committed deprovision and on every replay; a start failure answers 503 (the IdP retries, which replays and
// starts again).
//
// A deactivation that is repeated looks for the logins again. When one is proven now that no cascade covers yet, because
// the entry has the login's external id only now, it goes through the same steps for those logins alone.
func (q *request) deprovision(ctx context.Context, current, with Principal) (Principal, error) {
	user := current.Kind == "user"
	replay := !current.Active && current.Audited
	if !replay {
		if err := q.deps.Store.Disable(ctx, q.tenant, current.ID); err != nil {
			return Principal{}, ErrUnavailable
		}
		stored, err := q.deps.Store.Get(ctx, q.tenant, current.ID)
		if err != nil {
			return Principal{}, ErrUnavailable
		}
		current = stored
	}
	logins, err := entryLogins(ctx, q.deps, q.tenant, current, with)
	if err != nil {
		return Principal{}, err
	}
	if replay {
		var uncovered []string
		if len(logins.Theirs) > 0 && q.deps.Audit != nil {
			if uncovered, err = q.deps.Audit.Uncovered(ctx, q.tenant, current.ID, logins.Theirs); err != nil {
				return Principal{}, fmt.Errorf("%w: covered logins", ErrUnavailable)
			}
		}
		if logins.Theirs = uncovered; len(uncovered) == 0 {
			q.done("deprovision", "replay")
			return current, startCascade(ctx, q.deps, q.tenant, current.ID, user)
		}
	}
	who := person{ids: append([]string{current.ID}, logins.Theirs...)}
	if user {
		who = who.named(current).named(with)
	}
	sessions, err := q.sessions(ctx, who, person{})
	if err != nil {
		return Principal{}, err
	}
	if err := q.end(ctx, sessions); err != nil {
		return Principal{}, err
	}
	idem := q.idem
	if idem == "" || !q.off {
		idem = "delete:" + q.tenant + ":" + current.ID
	}
	if err := emit(ctx, q.deps, q.cfg, current, q.ended, idem, logins, user); err != nil {
		return Principal{}, ErrUnavailable
	}
	if err := q.deps.Store.MarkAudited(ctx, q.tenant, current.ID); err != nil {
		return Principal{}, ErrUnavailable
	}
	q.done("deprovision", "ok")
	current.Audited = true
	return current, startCascade(ctx, q.deps, q.tenant, current.ID, user)
}

// entryLogins are the logins of current, by its external id and by the one the same request gives it. None, with no lookup,
// for a group and without a resolver (no OIDC login is configured); a lookup failure is 503.
func entryLogins(ctx context.Context, deps Deps, tenant string, current, with Principal) (EntryLogins, error) {
	if current.Kind != "user" || deps.Logins == nil {
		return EntryLogins{}, nil
	}
	externalIDs := []string{}
	for _, id := range []string{current.ExternalID, with.ExternalID} {
		if id != "" && !slices.Contains(externalIDs, id) {
			externalIDs = append(externalIDs, id)
		}
	}
	logins, err := deps.Logins.EntryLogins(ctx, tenant, current.ID, externalIDs)
	if err != nil {
		return EntryLogins{}, fmt.Errorf("%w: login principal lookup", ErrUnavailable)
	}
	return logins, nil
}

// startCascade starts a user's deprovision cascade; a group, or a nil starter, starts
// nothing.
func startCascade(ctx context.Context, deps Deps, tenant, id string, user bool) error {
	if !user || deps.Cascade == nil {
		return nil
	}
	if err := deps.Cascade.StartCascade(ctx, tenant, id); err != nil {
		return fmt.Errorf("%w: deprovision cascade start", ErrUnavailable)
	}
	return nil
}

func observe(deps Deps, kind, result string, revoked int) {
	if deps.Metrics != nil {
		deps.Metrics.Observe(kind, result, revoked)
	}
	if deps.Log != nil {
		deps.Log.Sync(kind, result, revoked)
	}
}

func emit(ctx context.Context, deps Deps, cfg Config, principal Principal, revoked int, idem string, logins EntryLogins, user bool) error {
	if deps.Audit == nil {
		return nil
	}
	now := time.Now().UTC()
	actionID, err := newUUIDv7(now)
	if err != nil {
		return err
	}
	eventID, err := newUUIDv7(now)
	if err != nil {
		return err
	}
	actorID, err := newUUIDv7(now)
	if err != nil {
		return err
	}
	traceID, err := randomHex(16)
	if err != nil {
		return err
	}
	spanID, err := randomHex(8)
	if err != nil {
		return err
	}
	environment := cfg.Environment
	if environment == "" {
		environment = "staging"
	}
	occurred := now.Format(time.RFC3339Nano)
	envelope := map[string]any{
		"version": "1", "action_id": actionID, "tenant_id": principal.TenantID,
		"principal":       map[string]string{"id": actorID, "type": "PRINCIPAL_TYPE_V1_SERVICE"},
		"purpose":         "identity.principal.deprovisioned",
		"capability":      "principal.disable",
		"resource":        map[string]string{"type": "principal", "id": principal.ID},
		"environment":     environment,
		"risk":            map[string]any{"level": "RISK_LEVEL_V1_LOW", "score": 1},
		"policy":          map[string]string{"bundle_id": "unbound", "version": "0", "digest": "none"},
		"trace":           map[string]string{"trace_id": traceID, "span_id": spanID},
		"occurred_at":     occurred,
		"idempotency_key": idem,
	}
	rawEnvelope, err := json.Marshal(envelope)
	if err != nil {
		return err
	}
	if _, err := contracts.ParseActionEnvelopeJSON(rawEnvelope); err != nil {
		return err
	}
	event := map[string]any{
		"specversion": "1.0", "id": eventID, "source": "urn:pingalert:agentguard:identity",
		"type": "identity.principal.deprovisioned", "subject": "principal", "time": occurred,
		"datacontenttype": "application/json",
		"dataschema":      "https://schemas.agentguard.pingalert.io/v1/identity-principal-v1.json",
		"tenantid":        principal.TenantID, "idempotencykey": idem,
		"traceparent": fmt.Sprintf("00-%s-%s-01", traceID, spanID),
		"data":        map[string]string{"result": "disabled", "revoked_sessions": strconv.Itoa(revoked)},
	}
	rawEvent, err := json.Marshal(event)
	if err != nil {
		return err
	}
	if _, err := contracts.ParseCloudEventJSON(rawEvent); err != nil {
		return err
	}
	return deps.Audit.Record(ctx, AuditRecord{
		Action: "identity.principal.deprovisioned", Result: "disabled", TenantID: principal.TenantID,
		PrincipalID: principal.ID, Revoked: revoked, ActionID: actionID, EventID: eventID, IdempotencyKey: idem,
		Envelope: rawEnvelope, Event: rawEvent,
		Logins: logins, User: user,
	})
}

func newUUIDv7(now time.Time) (string, error) {
	buf := make([]byte, 16)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	millis := uint64(now.UnixMilli())
	for i := 5; i >= 0; i-- {
		buf[i] = byte(millis)
		millis >>= 8
	}
	buf[6] = (buf[6] & 0x0f) | 0x70
	buf[8] = (buf[8] & 0x3f) | 0x80
	return fmt.Sprintf("%x-%x-%x-%x-%x", buf[0:4], buf[4:6], buf[6:8], buf[8:10], buf[10:]), nil
}

func randomHex(n int) (string, error) {
	buf := make([]byte, n)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	if n > 0 {
		buf[0] |= 1
	}
	return hex.EncodeToString(buf), nil
}

// ValkeyRevoker revokes a principal's sessions on the shared Valkey client.
type ValkeyRevoker struct {
	client    *valkey.Client
	namespace string
}

// NewValkeyRevoker requires an address and the AUTH password; it builds a plain-TCP client (tests
// and local tools). Binaries use NewValkeyRevokerWithClient.
func NewValkeyRevoker(addr, password, namespace string) (*ValkeyRevoker, error) {
	if addr == "" || password == "" {
		return nil, fmt.Errorf("valkey address and password are required")
	}
	client, err := valkey.New(valkey.Config{Addr: addr, Password: password})
	if err != nil {
		return nil, fmt.Errorf("valkey address and password are required")
	}
	return NewValkeyRevokerWithClient(client, namespace)
}

// NewValkeyRevokerWithClient requires a client that authenticates.
func NewValkeyRevokerWithClient(client *valkey.Client, namespace string) (*ValkeyRevoker, error) {
	if !client.Authenticated() {
		return nil, fmt.Errorf("valkey client with AUTH is required")
	}
	return &ValkeyRevoker{client: client, namespace: namespace}, nil
}

// The bounds of one pass over the session store. A pass reads the whole key space: SCAN looks at scanCount keys a round,
// whatever tenant they belong to, and the records of the tenant's sessions are read readBatch at a time.
const (
	passTimeout = 5 * time.Second
	scanRounds  = 1000
	scanCount   = 1000
	readBatch   = 100
)

// LiveSession is what a stored session says about who it belongs to. Subject and UserName are "" for a session whose
// record is gone or cannot be read; no request gets in with one.
type LiveSession struct {
	ID          string `json:"id"`
	TenantID    string `json:"tenant_id"`
	PrincipalID string `json:"principal_id"`
	Subject     string `json:"subject"`
	UserName    string `json:"user_name"`
}

// Find lists the tenant's sessions that match picks, from the session index and each session's record. A session that is
// there for the whole pass is found, and one whose record names another tenant is not. It changes nothing.
func (v *ValkeyRevoker) Find(ctx context.Context, tenantID string, match func(LiveSession) bool) ([]LiveSession, error) {
	if tenantID == "" || strings.ContainsAny(tenantID, `*?[]\`) {
		return nil, ErrUnavailable
	}
	var found []LiveSession
	if err := twice(ctx, func(ctx context.Context) error {
		found = nil
		return v.findOnce(ctx, tenantID, func(s LiveSession) {
			if match(s) {
				found = append(found, s)
			}
		})
	}); err != nil {
		return nil, err
	}
	return found, nil
}

// End deletes the sessions, each with its index key, and returns how many were still there.
func (v *ValkeyRevoker) End(ctx context.Context, tenantID string, sessions []LiveSession) (int, error) {
	ended := 0
	err := twice(ctx, func(ctx context.Context) error {
		for _, s := range sessions {
			if deleted, err := v.client.Do(ctx, "DEL", v.namespace+"session:id:"+s.ID); err != nil {
				return ErrUnavailable
			} else if n, ok := deleted.Int(); ok {
				ended += int(n)
			}
			if _, err := v.client.Do(ctx, "DEL", v.namespace+"session:t/"+tenantID+"/p/"+s.PrincipalID+"/"+s.ID); err != nil {
				return ErrUnavailable
			}
		}
		return nil
	})
	return ended, err
}

// twice runs a pass, which can be repeated, and runs it again when it fails. Without a context deadline each run is
// bounded by passTimeout.
func twice(ctx context.Context, pass func(context.Context) error) error {
	bounded := func() error {
		if _, ok := ctx.Deadline(); ok {
			return pass(ctx)
		}
		limited, cancel := context.WithTimeout(ctx, passTimeout)
		defer cancel()
		return pass(limited)
	}
	err := bounded()
	if err != nil && ctx.Err() == nil {
		err = bounded()
	}
	return err
}

// findOnce calls each with every session of the tenant.
func (v *ValkeyRevoker) findOnce(ctx context.Context, tenantID string, each func(LiveSession)) error {
	prefix := v.namespace + "session:t/" + tenantID + "/p/"
	seen := map[string]bool{} // SCAN may return a key twice
	var batch []LiveSession
	read := func() error {
		if len(batch) == 0 {
			return nil
		}
		command := []string{"MGET"}
		for _, s := range batch {
			command = append(command, v.namespace+"session:id:"+s.ID)
		}
		records, err := v.client.Do(ctx, command...)
		if err != nil || records.Kind != valkey.KindArray || len(records.Items) != len(batch) {
			return ErrUnavailable
		}
		for i, s := range batch {
			var stored LiveSession
			if json.Unmarshal([]byte(records.Items[i].Str), &stored) == nil {
				if stored.TenantID != tenantID {
					continue
				}
				s.Subject, s.UserName = stored.Subject, stored.UserName
			}
			each(s)
		}
		batch = batch[:0]
		return nil
	}
	cursor := "0"
	for range scanRounds {
		reply, err := v.client.Do(ctx, "SCAN", cursor, "MATCH", prefix+"*", "COUNT", strconv.Itoa(scanCount))
		if err != nil || reply.Kind != valkey.KindArray || len(reply.Items) != 2 || reply.Items[1].Kind != valkey.KindArray {
			return ErrUnavailable
		}
		for _, key := range reply.Items[1].Items {
			principal, id, ok := strings.Cut(strings.TrimPrefix(key.Str, prefix), "/")
			if !ok || seen[id] {
				continue
			}
			seen[id] = true
			batch = append(batch, LiveSession{ID: id, TenantID: tenantID, PrincipalID: principal})
			if len(batch) == readBatch {
				if err := read(); err != nil {
					return err
				}
			}
		}
		if cursor = reply.Items[0].Str; cursor == "0" {
			return read()
		}
	}
	return ErrUnavailable
}
