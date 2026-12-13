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
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/pingalert/agent-guard/internal/shared/contracts"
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

type PrincipalStore interface {
	Create(ctx context.Context, principal Principal) error
	Update(ctx context.Context, principal Principal) error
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

func (s *MemoryStore) Update(_ context.Context, principal Principal) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	current, ok := s.byID[idKey(principal.TenantID, principal.ID)]
	if !ok {
		return ErrNotFound
	}
	if current.ExternalID != principal.ExternalID {
		if owner, exists := s.byExt[extKey(principal)]; exists && owner != principal.ID {
			return ErrConflict
		}
		delete(s.byExt, extKey(current))
		s.byExt[extKey(principal)] = principal.ID
	}
	principal.Audited = current.Audited
	s.byID[idKey(principal.TenantID, principal.ID)] = principal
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
	// LoginPrincipalID is the deprovisioned user's login principal (minted from the OIDC issuer
	// and the user's external id), "" when none is recorded or for a group.
	LoginPrincipalID string
	// User is true for a user's deprovision (the cascade row is recorded only for a user).
	User bool
}

// LoginResolver resolves a SCIM user's login principal: the id the login path minted for the
// configured OIDC issuer and the user's external id as subject. "" when none is
// recorded; an error only when the session store cannot answer.
type LoginResolver interface {
	LoginPrincipal(ctx context.Context, tenantID, externalID string) (string, error)
}

// CascadeStarter starts the deprovision cascade of a SCIM user whose deprovision committed
// (cmd/control-api). An error answers 503 so the IdP retries the idempotent deprovision.
type CascadeStarter interface {
	StartCascade(ctx context.Context, tenantID, principalID string) error
}

func syncUser(ctx context.Context, deps Deps, cfg Config, tenant string, user User, pathID, idem string) (Principal, error) {
	if pathID != "" {
		current, err := deps.Store.Get(ctx, tenant, pathID)
		if err != nil || current.Kind != "user" {
			return Principal{}, ErrNotFound
		}
		current.UserName = user.UserName
		if user.ExternalID != "" {
			current.ExternalID = user.ExternalID
		}
		if user.ActiveSet && !user.Active {
			if err := deps.Store.Update(ctx, current); err != nil {
				return Principal{}, err
			}
			if err := deprovision(ctx, deps, cfg, tenant, current.ID, idem); err != nil {
				return Principal{}, err
			}
			current.Active = false
			return current, nil
		}
		if err := completePendingDeprovision(ctx, deps, cfg, tenant, current); err != nil {
			return Principal{}, err
		}
		current.Active = true
		if err := deps.Store.Update(ctx, current); err != nil {
			return Principal{}, err
		}
		observe(deps, "sync", "ok", 0)
		return current, nil
	}
	id, err := newUUIDv7(time.Now().UTC())
	if err != nil {
		return Principal{}, ErrUnavailable
	}
	principal := Principal{
		ID: id, TenantID: tenant, ExternalID: user.ExternalID, Kind: "user",
		UserName: user.UserName, DisplayName: user.UserName, Active: !user.ActiveSet || user.Active,
	}
	if err := deps.Store.Create(ctx, principal); err != nil {
		if errors.Is(err, ErrConflict) {
			if again, ok, rerr := reprovision(ctx, deps, cfg, tenant, user, idem); ok || rerr != nil {
				return again, rerr
			}
			observe(deps, "sync", "conflict", 0)
		}
		return Principal{}, err
	}
	if user.ActiveSet && !user.Active {
		if err := deprovision(ctx, deps, cfg, tenant, principal.ID, idem); err != nil {
			return Principal{}, err
		}
		principal.Active = false
		return principal, nil
	}
	observe(deps, "sync", "ok", 0)
	return principal, nil
}

// reprovision handles a POST whose externalId is already held. A deprovisioned
// (inactive) user keeps its row, so an IdP that re-creates the user after a DELETE would get 409
// forever; instead the inactive row is provisioned again under its existing id with the
// request's userName and active state (a POST that is itself inactive completes, or replays, the
// deprovision). An active holder is a real duplicate: ok is false and the caller answers 409.
func reprovision(ctx context.Context, deps Deps, cfg Config, tenant string, user User, idem string) (Principal, bool, error) {
	current, err := deps.Store.FindByExternalID(ctx, tenant, "user", user.ExternalID)
	if errors.Is(err, ErrNotFound) {
		return Principal{}, false, nil
	}
	if err != nil {
		return Principal{}, false, ErrUnavailable
	}
	if current.Kind != "user" || current.Active {
		return Principal{}, false, nil
	}
	current.UserName = user.UserName
	current.DisplayName = user.UserName
	if user.ActiveSet && !user.Active {
		if err := deps.Store.Update(ctx, current); err != nil {
			return Principal{}, false, err
		}
		if err := deprovision(ctx, deps, cfg, tenant, current.ID, idem); err != nil {
			return Principal{}, false, err
		}
		return current, true, nil
	}
	if err := completePendingDeprovision(ctx, deps, cfg, tenant, current); err != nil {
		return Principal{}, false, err
	}
	current.Active = true
	if err := deps.Store.Update(ctx, current); err != nil {
		return Principal{}, false, err
	}
	observe(deps, "sync", "ok", 0)
	return current, true, nil
}

func syncGroup(ctx context.Context, deps Deps, tenant string, group Group) (Principal, error) {
	id, err := newUUIDv7(time.Now().UTC())
	if err != nil {
		return Principal{}, ErrUnavailable
	}
	members := make([]string, len(group.Members))
	for i, member := range group.Members {
		members[i] = member.Value
	}
	principal := Principal{
		ID: id, TenantID: tenant, ExternalID: group.ExternalID, Kind: "group",
		DisplayName: group.DisplayName, Active: true, Members: members,
	}
	if err := deps.Store.Create(ctx, principal); err != nil {
		if errors.Is(err, ErrConflict) {
			observe(deps, "sync", "conflict", 0)
		}
		return Principal{}, err
	}
	observe(deps, "sync", "ok", 0)
	return principal, nil
}

// completePendingDeprovision (L-1): a deprovision that failed part-way (sessions revoked, row
// disabled, audit not emitted) leaves the row inactive and unaudited. Reviving the user must not
// bury that: the pending deprovision is completed (it is idempotent on the disabled row) before
// the revive proceeds, and if it cannot complete the revive is refused with 503 and the row is
// untouched, so the IdP retries.
func completePendingDeprovision(ctx context.Context, deps Deps, cfg Config, tenant string, current Principal) error {
	if current.Active || current.Audited {
		return nil
	}
	return deprovision(ctx, deps, cfg, tenant, current.ID, "")
}

// deprovision disables a principal: its sessions are revoked (for a user also the sessions of
// its login principal), the row is disabled, the audit record is emitted (control-api
// records the cascade row in the same transaction) and the row is marked audited. For a user the
// cascade is then started, after every committed deprovision and on every replay; a start
// failure answers 503 (the IdP retries, which replays and starts again).
func deprovision(ctx context.Context, deps Deps, cfg Config, tenant, id, idem string) error {
	current, err := deps.Store.Get(ctx, tenant, id)
	if err != nil {
		return err
	}
	user := current.Kind == "user"
	if !current.Active && current.Audited {
		observe(deps, "deprovision", "replay", 0)
		return startCascade(ctx, deps, tenant, id, user)
	}
	if deps.Sessions == nil {
		observe(deps, "deprovision", "unavailable", 0)
		return ErrUnavailable
	}
	login, err := resolveLogin(ctx, deps, tenant, current, user)
	if err != nil {
		observe(deps, "deprovision", "unavailable", 0)
		return err
	}
	revoked, err := deps.Sessions.Revoke(ctx, tenant, id)
	if err != nil {
		observe(deps, "deprovision", "unavailable", 0)
		return ErrUnavailable
	}
	if login != "" {
		extra, err := deps.Sessions.Revoke(ctx, tenant, login)
		if err != nil {
			observe(deps, "deprovision", "unavailable", 0)
			return fmt.Errorf("%w: login session revoke", ErrUnavailable)
		}
		revoked += extra
	}
	if err := deps.Store.Disable(ctx, tenant, id); err != nil {
		return ErrUnavailable
	}
	if idem == "" {
		idem = "delete:" + tenant + ":" + id
	}
	if err := emit(ctx, deps, cfg, current, revoked, idem, login, user); err != nil {
		return ErrUnavailable
	}
	if err := deps.Store.MarkAudited(ctx, tenant, id); err != nil {
		return ErrUnavailable
	}
	observe(deps, "deprovision", "ok", revoked)
	if err := startCascade(ctx, deps, tenant, id, user); err != nil {
		return err
	}
	return nil
}

// resolveLogin is the user's login principal: "" for a group, without a resolver (no OIDC
// login is configured) or without an external id, with no lookup; a lookup failure is 503
// before anything changes.
func resolveLogin(ctx context.Context, deps Deps, tenant string, current Principal, user bool) (string, error) {
	if !user || deps.Logins == nil || current.ExternalID == "" {
		return "", nil
	}
	login, err := deps.Logins.LoginPrincipal(ctx, tenant, current.ExternalID)
	if err != nil {
		return "", fmt.Errorf("%w: login principal lookup", ErrUnavailable)
	}
	return login, nil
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

func emit(ctx context.Context, deps Deps, cfg Config, principal Principal, revoked int, idem, login string, user bool) error {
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
		LoginPrincipalID: login, User: user,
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

func (v *ValkeyRevoker) Revoke(ctx context.Context, tenantID, principalID string) (int, error) {
	if tenantID == "" || principalID == "" || strings.ContainsAny(tenantID+principalID, "*?[]") {
		return 0, ErrUnavailable
	}
	var last error
	for attempt := 0; attempt < 2; attempt++ {
		revoked, err := v.revokeOnce(ctx, tenantID, principalID)
		if err == nil {
			return revoked, nil
		}
		last = err
		if ctx.Err() != nil {
			return 0, ErrUnavailable
		}
	}
	if last == nil {
		last = ErrUnavailable
	}
	return 0, last
}

// revokeOnce SCANs the principal's session index, DELs each indexed session and its index key; any
// failure is an error and Revoke retries the whole pass once (every step is idempotent). Without a context
// deadline the whole pass is bounded by 5 s, as before.
func (v *ValkeyRevoker) revokeOnce(ctx context.Context, tenantID, principalID string) (int, error) {
	if _, ok := ctx.Deadline(); !ok {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, 5*time.Second)
		defer cancel()
	}
	pattern := v.namespace + "session:t/" + tenantID + "/p/" + principalID + "/*"
	cursor := "0"
	var keys []string
	for range 1000 {
		reply, err := v.client.Do(ctx, "SCAN", cursor, "MATCH", pattern, "COUNT", "100")
		if err != nil || reply.Kind != valkey.KindArray || len(reply.Items) != 2 || reply.Items[1].Kind != valkey.KindArray {
			return 0, ErrUnavailable
		}
		cursor = reply.Items[0].Str
		for _, key := range reply.Items[1].Items {
			if key.Str != "" {
				keys = append(keys, key.Str)
			}
		}
		if cursor == "0" {
			break
		}
	}
	if cursor != "0" {
		return 0, ErrUnavailable
	}
	seen := map[string]struct{}{}
	for _, key := range keys {
		value, err := v.client.Do(ctx, "GET", key)
		if err != nil {
			return 0, ErrUnavailable
		}
		if value.Kind == valkey.KindBulk && !value.Null && value.Str != "" {
			if _, err := v.client.Do(ctx, "DEL", v.namespace+"session:id:"+value.Str); err != nil {
				return 0, ErrUnavailable
			}
			seen[value.Str] = struct{}{}
		}
		if _, err := v.client.Do(ctx, "DEL", key); err != nil {
			return 0, ErrUnavailable
		}
	}
	return len(seen), nil
}
