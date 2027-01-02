package shadow

// the connector registry's service and routes (NewHandler mounts them). Writes need entitlement.manage and
// an Idempotency-Key; each one writes its audit row and CloudEvent in the row's own transaction. A replay of the key
// answers the first call's connector in its current state; the key with another request is 409.

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"time"

	"github.com/pingalert/agent-guard/internal/shared/rbac"
	"github.com/pingalert/agent-guard/internal/shared/tenancy"
	"github.com/pingalert/agent-guard/internal/shared/types"
	"github.com/lib/pq"
)

const (
	connectorResource = "shadow_connector"

	actionConnectorCreate = "agp.shadow.connector.create"
	actionConnectorUpdate = "agp.shadow.connector.update"
	actionConnectorDelete = "agp.shadow.connector.delete"

	eventConnectorCreated = "agp.shadow.connector.created"
	eventConnectorUpdated = "agp.shadow.connector.updated"
	eventConnectorDeleted = "agp.shadow.connector.deleted"

	maxRegistryBody = 16 << 10
)

// WithRegistryKinds supplies the vendor kinds this installation builds: a create of a vendor kind not listed is
// refused (400 invalid request). The same list goes into RegistryRuntime.Kinds for Build.
func WithRegistryKinds(kinds []KindBuilder) Option {
	return func(s *Service) { s.kinds = append([]KindBuilder(nil), kinds...) }
}

// kindAvailable reports whether a vendor kind is listed by WithRegistryKinds.
func (s *Service) kindAvailable(kind string) bool {
	for _, k := range s.kinds {
		if k.Kind == kind && VendorOf(kind) != "" {
			return true
		}
	}
	return false
}

// authorizeRegistry denies before any side effect: the pack, the tenant, the actor, the role and, for a write, the
// idempotency key are checked before the database.
func (s *Service) authorizeRegistry(ctx context.Context, write bool) (tenancy.Scope, Actor, error) {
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
	if !registryPermitted(actor.Role, write) {
		return tenancy.Scope{}, Actor{}, ErrForbidden
	}
	if write && (!safeKey.MatchString(actor.IdempotencyKey) || keyLeak.MatchString(actor.IdempotencyKey)) {
		return tenancy.Scope{}, Actor{}, ErrInvalid
	}
	return scope, actor, nil
}

// registryTx opens a transaction bound to the caller's tenant; a write first holds the advisory lock of its key.
func (s *Service) registryTx(ctx context.Context, scope tenancy.Scope, actor Actor, write bool) (*sql.Tx, error) {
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
		if _, err = tx.ExecContext(ctx, "SELECT pg_advisory_xact_lock(hashtextextended($1, 0))",
			"shadow:connector-key:"+scope.TenantID+":"+actor.IdempotencyKey); err != nil {
			_ = tx.Rollback()
			return nil, ErrUnavailable
		}
	}
	return tx, nil
}

// connectorRequestHash binds an idempotency key to the operation, the connector and the body.
func connectorRequestHash(operation string, body any) string {
	raw, _ := json.Marshal(map[string]any{"op": operation, "body": body})
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}

// replayKey resolves the mutation committed under key (outbox_events is unique on tenant and key): found returns its
// subject; the key used for another request is ErrConflict.
func replayKey(ctx context.Context, tx *sql.Tx, key, hash string) (string, bool, error) {
	var subject string
	var got sql.NullString
	err := tx.QueryRowContext(ctx, `SELECT aggregate_id, payload->'data'->>'request_sha256' FROM outbox_events
		WHERE idempotency_key = $1`, key).Scan(&subject, &got)
	if errors.Is(err, sql.ErrNoRows) {
		return "", false, nil
	}
	if err != nil {
		return "", false, ErrUnavailable
	}
	if got.String != hash {
		return "", false, ErrConflict // the key was used for another operation, connector or body
	}
	return subject, true, nil
}

// registryErr keeps the domain sentinels and hides every database detail behind ErrUnavailable.
func registryErr(err error) error {
	for _, known := range []error{ErrNotFound, ErrConflict, ErrInvalid} {
		if errors.Is(err, known) {
			return err
		}
	}
	var pqErr *pq.Error
	if errors.As(err, &pqErr) {
		switch pqErr.Code {
		case "54000":
			return ErrConnectorLimit // governance 0050: the tenant is at MaxConnectorsPerTenant live connectors
		case "23514":
			return ErrInvalid
		}
	}
	return ErrUnavailable
}

// registryStatus is StatusOf plus the cap: ErrConnectorLimit is 429 RESOURCE_EXHAUSTED, as eventsub's ErrLimit and
// the SIEM export's ErrExportLimit answer. StatusOf (agent.StatusOf) has no such code.
func registryStatus(err error) (int, string) {
	if errors.Is(err, ErrConnectorLimit) {
		return http.StatusTooManyRequests, "ERROR_CODE_V1_RESOURCE_EXHAUSTED"
	}
	return StatusOf(err)
}

// writeRegistryError is writeError with registryStatus: the cap is 429 "connector limit reached"; every other error
// is writeError's.
func writeRegistryError(w http.ResponseWriter, r *http.Request, err error) {
	status, code := registryStatus(err)
	if status != http.StatusTooManyRequests {
		writeError(w, r, err)
		return
	}
	actor, _ := actorFrom(r.Context()) // the cap is reached only after authorizeRegistry, so an actor is present
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, status, map[string]any{"code": code, "message": "connector limit reached", "request_id": actor.RequestID, "details": []string{}})
}

func commitRegistry(tx *sql.Tx) error {
	if err := tx.Commit(); err != nil {
		return ErrUnavailable
	}
	return nil
}

// emitConnector writes the change's audit row and CloudEvent in tx. The payload carries the kind, the state and
// digests only: never the name, the endpoint, the credential reference, an id or a tenant.
func (s *Service) emitConnector(ctx context.Context, tx *sql.Tx, scope tenancy.Scope, actor Actor, now time.Time, action, eventType string,
	c ConnectorConfig, hash string) error {
	return (&sqlTx{ctx: ctx, tx: tx, store: &sqlStore{db: s.db}}).emit(ctx, record{scope: scope, actor: actor, now: now,
		action: action, resourceType: connectorResource, resourceID: c.ID, eventType: eventType, capability: rbac.EntitlementManage,
		data: map[string]string{"kind": c.Kind, "enabled": strconv.FormatBool(c.Enabled), "deleted": strconv.FormatBool(c.DeletedAt != nil),
			"endpoint_sha256": "sha256:" + digest([]byte(c.Config.Endpoint)), "auth_ref_sha256": "sha256:" + digest([]byte(c.AuthRef)),
			"request_sha256": hash}})
}

// CreateConnector records a connector in the caller's tenant (201), disabled unless the body enables it. Nothing
// touches the network.
func (s *Service) CreateConnector(ctx context.Context, in ConnectorInput) (ConnectorConfig, error) {
	scope, actor, err := s.authorizeRegistry(ctx, true)
	if err != nil {
		return ConnectorConfig{}, err
	}
	c, err := validateConnectorKinds(scope.TenantID, s.egress, s.kindAvailable, in)
	if err != nil {
		return ConnectorConfig{}, err
	}
	hash := connectorRequestHash("create", c)
	tx, err := s.registryTx(ctx, scope, actor, true)
	if err != nil {
		return ConnectorConfig{}, err
	}
	defer func() { _ = tx.Rollback() }()
	if subject, done, err := replayKey(ctx, tx, actor.IdempotencyKey, hash); err != nil || done {
		if err != nil {
			return ConnectorConfig{}, err
		}
		prior, err := connectorByID(ctx, tx, subject)
		if err != nil {
			return ConnectorConfig{}, registryErr(err)
		}
		return prior, commitRegistry(tx)
	}
	id, err := s.ids()
	if err != nil || !types.Valid(types.PrincipalID(id)) {
		return ConnectorConfig{}, ErrUnavailable
	}
	now := s.clock()
	c.ID, c.CreatedBy, c.CreatedAt, c.UpdatedBy, c.UpdatedAt = id, actor.PrincipalID, now, actor.PrincipalID, now
	if err = insertConnector(ctx, tx, scope.TenantID, c); err != nil {
		return ConnectorConfig{}, registryErr(err)
	}
	if err = s.emitConnector(ctx, tx, scope, actor, now, actionConnectorCreate, eventConnectorCreated, c, hash); err != nil {
		return ConnectorConfig{}, err
	}
	return c, commitRegistry(tx)
}

// ListConnectors returns one page of the tenant's live connectors by id.
func (s *Service) ListConnectors(ctx context.Context, limit int, cursor string) (ConnectorPage, error) {
	scope, actor, err := s.authorizeRegistry(ctx, false)
	if err != nil {
		return ConnectorPage{}, err
	}
	if limit < 1 || limit > MaxConnectorPage || (cursor != "" && !types.Valid(types.PrincipalID(cursor))) {
		return ConnectorPage{}, ErrInvalid
	}
	tx, err := s.registryTx(ctx, scope, actor, false)
	if err != nil {
		return ConnectorPage{}, err
	}
	defer func() { _ = tx.Rollback() }()
	items, err := liveConnectors(ctx, tx, cursor, limit)
	if err != nil {
		return ConnectorPage{}, registryErr(err)
	}
	page := ConnectorPage{Items: items}
	if len(page.Items) > limit {
		page.Items = page.Items[:limit]
		last := page.Items[limit-1].ID
		page.NextCursor = &last
	}
	return page, commitRegistry(tx)
}

// GetConnector returns one connector of the tenant, live or deleted; an unknown, foreign or malformed id is 404.
func (s *Service) GetConnector(ctx context.Context, id string) (ConnectorConfig, error) {
	scope, actor, err := s.authorizeRegistry(ctx, false)
	if err != nil {
		return ConnectorConfig{}, err
	}
	if !types.Valid(types.PrincipalID(id)) {
		return ConnectorConfig{}, ErrNotFound
	}
	tx, err := s.registryTx(ctx, scope, actor, false)
	if err != nil {
		return ConnectorConfig{}, err
	}
	defer func() { _ = tx.Rollback() }()
	c, err := connectorByID(ctx, tx, id)
	if err != nil {
		return ConnectorConfig{}, registryErr(err)
	}
	return c, commitRegistry(tx)
}

// UpdateConnector renames, enables or disables a live connector; a deleted, unknown or foreign id is 404.
func (s *Service) UpdateConnector(ctx context.Context, id string, p ConnectorPatch) (ConnectorConfig, error) {
	scope, actor, err := s.authorizeRegistry(ctx, true)
	if err != nil {
		return ConnectorConfig{}, err
	}
	if err = validatePatch(p); err != nil {
		return ConnectorConfig{}, err
	}
	if !types.Valid(types.PrincipalID(id)) {
		return ConnectorConfig{}, ErrNotFound
	}
	hash := connectorRequestHash("update", map[string]any{"id": id, "patch": p})
	tx, err := s.registryTx(ctx, scope, actor, true)
	if err != nil {
		return ConnectorConfig{}, err
	}
	defer func() { _ = tx.Rollback() }()
	if _, done, err := replayKey(ctx, tx, actor.IdempotencyKey, hash); err != nil || done {
		if err != nil {
			return ConnectorConfig{}, err
		}
		current, err := connectorByID(ctx, tx, id)
		if err != nil {
			return ConnectorConfig{}, registryErr(err)
		}
		return current, commitRegistry(tx)
	}
	now := s.clock()
	c, err := updateConnector(ctx, tx, id, p, actor.PrincipalID, now)
	if err != nil {
		return ConnectorConfig{}, registryErr(err)
	}
	if err = s.emitConnector(ctx, tx, scope, actor, now, actionConnectorUpdate, eventConnectorUpdated, c, hash); err != nil {
		return ConnectorConfig{}, err
	}
	return c, commitRegistry(tx)
}

// DeleteConnector ends a live connector (204): it is disabled and kept as the record, and never resolves again. A
// replay of the key is 204 again; an unknown, foreign or deleted id is 404.
func (s *Service) DeleteConnector(ctx context.Context, id string) error {
	scope, actor, err := s.authorizeRegistry(ctx, true)
	if err != nil {
		return err
	}
	if !types.Valid(types.PrincipalID(id)) {
		return ErrNotFound
	}
	hash := connectorRequestHash("delete", id)
	tx, err := s.registryTx(ctx, scope, actor, true)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	if _, done, err := replayKey(ctx, tx, actor.IdempotencyKey, hash); err != nil || done {
		if err != nil {
			return err
		}
		return commitRegistry(tx)
	}
	now := s.clock()
	c, err := deleteConnector(ctx, tx, id, actor.PrincipalID, now)
	if err != nil {
		return registryErr(err)
	}
	if err = s.emitConnector(ctx, tx, scope, actor, now, actionConnectorDelete, eventConnectorDeleted, c, hash); err != nil {
		return err
	}
	return commitRegistry(tx)
}

// --- routes (registered by NewHandler) ------------------------------------------------------------------------

// registryRequest authorizes first (a caller without the role gets 401 or 403 whatever it sent), then refuses any
// query string and decodes the body strictly into into; nil into means no body is allowed.
func (s *Service) registryRequest(w http.ResponseWriter, r *http.Request, write bool, into any) bool {
	if _, _, err := s.authorizeRegistry(r.Context(), write); err != nil {
		writeError(w, r, err)
		return false
	}
	if r.URL.RawQuery != "" {
		writeError(w, r, ErrInvalid)
		return false
	}
	if into == nil {
		if r.Body != nil {
			if n, _ := io.Copy(io.Discard, io.LimitReader(r.Body, 1)); n > 0 {
				writeError(w, r, ErrInvalid)
				return false
			}
		}
		return true
	}
	if err := decodeRegistryBody(r, into); err != nil {
		writeError(w, r, err)
		return false
	}
	return true
}

// decodeRegistryBody is strict: one JSON object, no unknown field at any depth, nothing after it, at most 16 KiB.
func decodeRegistryBody(r *http.Request, into any) error {
	if r.Body == nil {
		return ErrInvalid
	}
	dec := json.NewDecoder(http.MaxBytesReader(nil, r.Body, maxRegistryBody))
	dec.DisallowUnknownFields()
	if err := dec.Decode(into); err != nil {
		return ErrInvalid
	}
	if err := dec.Decode(new(any)); !errors.Is(err, io.EOF) {
		return ErrInvalid
	}
	return nil
}

// parseConnectorQuery accepts only limit (1..MaxConnectorPage, canonical decimal) and cursor (a connector id), each at
// most once; anything else is ErrInvalid. An empty value is absent.
func parseConnectorQuery(q url.Values) (int, string, error) {
	limit, cursor := DefaultConnectorPage, ""
	for key, given := range q {
		if (key != "limit" && key != "cursor") || len(given) != 1 {
			return 0, "", ErrInvalid
		}
	}
	if raw := q.Get("limit"); raw != "" {
		n, err := strconv.Atoi(raw)
		if err != nil || n < 1 || n > MaxConnectorPage || strconv.Itoa(n) != raw {
			return 0, "", ErrInvalid
		}
		limit = n
	}
	if raw := q.Get("cursor"); raw != "" {
		if !types.Valid(types.PrincipalID(raw)) {
			return 0, "", ErrInvalid
		}
		cursor = raw
	}
	return limit, cursor, nil
}

func (s *Service) serveCreateConnector(w http.ResponseWriter, r *http.Request) {
	var in ConnectorInput
	if !s.registryRequest(w, r, true, &in) {
		return
	}
	c, err := s.CreateConnector(r.Context(), in)
	if err != nil {
		writeRegistryError(w, r, err) // the cap is 429
		return
	}
	writeJSON(w, http.StatusCreated, c)
}

func (s *Service) serveListConnectors(w http.ResponseWriter, r *http.Request) {
	if _, _, err := s.authorizeRegistry(r.Context(), false); err != nil {
		writeError(w, r, err)
		return
	}
	limit, cursor, err := parseConnectorQuery(r.URL.Query())
	if err == nil && r.Body != nil {
		if n, _ := io.Copy(io.Discard, io.LimitReader(r.Body, 1)); n > 0 {
			err = ErrInvalid // a list takes a query, never a body (as registryRequest refuses one)
		}
	}
	if err != nil {
		writeError(w, r, err)
		return
	}
	page, err := s.ListConnectors(r.Context(), limit, cursor)
	respond(w, r, http.StatusOK, page, err)
}

func (s *Service) serveGetConnector(w http.ResponseWriter, r *http.Request) {
	if !s.registryRequest(w, r, false, nil) {
		return
	}
	c, err := s.GetConnector(r.Context(), r.PathValue("id"))
	respond(w, r, http.StatusOK, c, err)
}

func (s *Service) serveUpdateConnector(w http.ResponseWriter, r *http.Request) {
	var p ConnectorPatch
	if !s.registryRequest(w, r, true, &p) {
		return
	}
	c, err := s.UpdateConnector(r.Context(), r.PathValue("id"), p)
	respond(w, r, http.StatusOK, c, err)
}

func (s *Service) serveDeleteConnector(w http.ResponseWriter, r *http.Request) {
	if !s.registryRequest(w, r, true, nil) {
		return
	}
	if err := s.DeleteConnector(r.Context(), r.PathValue("id")); err != nil {
		writeError(w, r, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}
