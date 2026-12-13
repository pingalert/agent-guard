package hybrid

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"strings"
	"time"

	platformv1 "github.com/pingalert/agent-guard/gen/go/platform/v1"
	"github.com/pingalert/agent-guard/internal/shared/audit"
	"github.com/pingalert/agent-guard/internal/shared/contracts"
	"github.com/pingalert/agent-guard/internal/shared/events"
	"github.com/pingalert/agent-guard/internal/shared/rbac"
	"github.com/pingalert/agent-guard/internal/shared/tenancy"
	"github.com/pingalert/agent-guard/internal/shared/types"

	"github.com/lib/pq"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/types/known/structpb"
)

const (
	eventSource = "urn:pingalert:agentguard:agp:hybrid"
	eventSchema = "https://schemas.agentguard.pingalert.io/v1/hybrid-dataplane-event.json"

	eventRegistered = "agp.hybrid.dataplane.registered"
	eventRetired    = "agp.hybrid.dataplane.retired"
	actionRegister  = "agp.hybrid.dataplane.register"
	actionRetire    = "agp.hybrid.dataplane.retire"
	resourceType    = "hybrid_dataplane"
	// envelopeResource is the ActionEnvelopeV1 resource type: one registry change.
	envelopeResource = "hybrid_dataplane_change"
	envelopePurpose  = "agp.hybrid"
)

// event is one audited registry change: its audit row and CloudEvent are written in the same
// transaction as the change.
type event struct {
	Action, Type, ResourceID string
	Data                     map[string]string
}

// store is the persistence port. Every method runs in one transaction bound to tenant; the
// Postgres implementation relies on forced RLS as well as the explicit tenant predicate.
type store interface {
	// register inserts an active data plane and its request record, or replays: the same key and
	// hash returns the stored row (replayed true); a different hash or an existing data plane is
	// ErrConflict.
	register(ctx context.Context, tenant string, d Dataplane, key, hash string, now time.Time, ev event) (Dataplane, bool, error)
	list(ctx context.Context, tenant, after string, limit int) ([]Dataplane, error)
	// retire moves the data plane to retired (an already retired one is returned unchanged and
	// emits nothing); unknown is ErrNotFound.
	retire(ctx context.Context, tenant, id string, now time.Time, ev event) (Dataplane, error)
	// pull requires an active data plane, records the key's hash (a different hash under the
	// same key is ErrConflict) and reads up to limit items with id > after whose lease has not
	// passed at now (expires_at > now), ordered by id.
	pull(ctx context.Context, tenant, dataplane, key, hash, after string, limit int, now time.Time) ([]WorkItem, error)
	// heartbeat locks the active data plane; a known key replays (same hash: written false) or
	// conflicts; a new key must respect the rate bound (ErrRateLimited), then the request record
	// and the liveness columns are written.
	heartbeat(ctx context.Context, tenant string, hb HeartbeatInput, key, hash string, now time.Time, minInterval time.Duration) (Dataplane, bool, error)
	markRetentionEnsured(ctx context.Context, tenant, dataplane string, now time.Time) error
	// prune deletes the data plane's items issued before itemsBefore and its request records
	// created before requestsBefore, and moves the data plane's production-ledger rows whose
	// lease ended at or before now to expired, once each, with their audit row and event
	//. It returns the deleted items, deleted requests and expired rows.
	prune(ctx context.Context, tenant, dataplane string, itemsBefore, requestsBefore, now time.Time) (int, int, int, error)
}

type pgStore struct {
	db     *sql.DB
	audit  audit.AuditWriter
	outbox events.OutboxWriter
}

func (p *pgStore) begin(ctx context.Context, tenant string, write bool) (*sql.Tx, error) {
	if p == nil || p.db == nil {
		return nil, ErrUnavailable
	}
	scope, ok := tenancy.FromContext(ctx)
	if !ok || scope.TenantID != tenant {
		return nil, ErrUnavailable
	}
	tx, err := p.db.BeginTx(ctx, &sql.TxOptions{ReadOnly: !write})
	if err != nil {
		return nil, ErrUnavailable
	}
	if err = tenancy.BindTx(ctx, tx); err != nil {
		_ = tx.Rollback()
		return nil, ErrUnavailable
	}
	return tx, nil
}

func commit(tx *sql.Tx) error {
	if err := tx.Commit(); err != nil {
		return ErrUnavailable
	}
	return nil
}

// storeErr keeps domain sentinels and hides every database detail behind ErrUnavailable.
func storeErr(err error) error {
	for _, sentinel := range []error{ErrNotFound, ErrConflict, ErrInvalid, ErrRateLimited} {
		if errors.Is(err, sentinel) {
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
		}
	}
	return ErrUnavailable
}

const selectDataplane = `SELECT dataplane_id, display_name, state, last_heartbeat_at, bundle_digest, kill_snapshot_digest,
	retention_ensured_at IS NOT NULL, created_at FROM hybrid_dataplanes`

type rowScanner interface{ Scan(...any) error }

func scanDataplane(row rowScanner) (Dataplane, error) {
	var d Dataplane
	var last sql.NullTime
	var bundle, kill sql.NullString
	if err := row.Scan(&d.DataplaneID, &d.DisplayName, &d.State, &last, &bundle, &kill, &d.retentionEnsured, &d.createdAt); err != nil {
		return Dataplane{}, err
	}
	if last.Valid {
		t := last.Time.UTC()
		d.LastHeartbeatAt = &t
	}
	if bundle.Valid {
		d.BundleDigest = &bundle.String
	}
	if kill.Valid {
		d.KillSnapshotDigest = &kill.String
	}
	d.createdAt = d.createdAt.UTC()
	return d, nil
}

// recordRequest inserts the key's hash, or compares it with the stored one. It reports whether
// the key was new; a different stored hash is ErrConflict.
func recordRequest(ctx context.Context, tx *sql.Tx, tenant, route, key, hash string, now time.Time) (bool, error) {
	res, err := tx.ExecContext(ctx, `INSERT INTO hybrid_requests (tenant_id, route, idempotency_key, request_hash, created_at)
		VALUES ($1, $2, $3, $4, $5) ON CONFLICT (tenant_id, route, idempotency_key) DO NOTHING`, tenant, route, key, hash, now)
	if err != nil {
		return false, err
	}
	if n, err := res.RowsAffected(); err != nil {
		return false, err
	} else if n == 1 {
		return true, nil
	}
	var stored string
	if err = tx.QueryRowContext(ctx, `SELECT request_hash FROM hybrid_requests WHERE tenant_id = $1 AND route = $2 AND idempotency_key = $3`,
		tenant, route, key).Scan(&stored); err != nil {
		return false, err
	}
	if stored != hash {
		return false, ErrConflict
	}
	return false, nil
}

func (p *pgStore) register(ctx context.Context, tenant string, d Dataplane, key, hash string, now time.Time, ev event) (Dataplane, bool, error) {
	tx, err := p.begin(ctx, tenant, true)
	if err != nil {
		return Dataplane{}, false, err
	}
	defer func() { _ = tx.Rollback() }()
	// Serialise registrations of one key so a concurrent replay never sees a half-written row.
	if _, err = tx.ExecContext(ctx, "SELECT pg_advisory_xact_lock(hashtextextended($1, 0))", tenant+":hybrid:register:"+key); err != nil {
		return Dataplane{}, false, ErrUnavailable
	}
	fresh, err := recordRequest(ctx, tx, tenant, RouteRegister, key, hash, now)
	if err != nil {
		return Dataplane{}, false, storeErr(err)
	}
	if !fresh {
		stored, err := scanDataplane(tx.QueryRowContext(ctx, selectDataplane+` WHERE tenant_id = $1 AND dataplane_id = $2`, tenant, d.DataplaneID))
		if err != nil {
			return Dataplane{}, false, ErrUnavailable
		}
		return stored, true, commit(tx)
	}
	if _, err = tx.ExecContext(ctx, `INSERT INTO hybrid_dataplanes (tenant_id, dataplane_id, display_name, state, created_at)
		VALUES ($1, $2, $3, $4, $5)`, tenant, d.DataplaneID, d.DisplayName, StateActive, now); err != nil {
		return Dataplane{}, false, storeErr(err)
	}
	if err = p.emit(ctx, tx, tenant, now, ev); err != nil {
		return Dataplane{}, false, err
	}
	if err = commit(tx); err != nil {
		return Dataplane{}, false, err
	}
	d.State, d.createdAt = StateActive, now
	return d, false, nil
}

func (p *pgStore) list(ctx context.Context, tenant, after string, limit int) ([]Dataplane, error) {
	tx, err := p.begin(ctx, tenant, false)
	if err != nil {
		return nil, err
	}
	defer func() { _ = tx.Rollback() }()
	rows, err := tx.QueryContext(ctx, selectDataplane+` WHERE tenant_id = $1 AND dataplane_id COLLATE "C" > $2 ORDER BY dataplane_id COLLATE "C" LIMIT $3`,
		tenant, after, limit)
	if err != nil {
		return nil, ErrUnavailable
	}
	defer rows.Close()
	out := []Dataplane{}
	for rows.Next() {
		d, err := scanDataplane(rows)
		if err != nil {
			return nil, ErrUnavailable
		}
		out = append(out, d)
	}
	if rows.Err() != nil {
		return nil, ErrUnavailable
	}
	return out, commit(tx)
}

func (p *pgStore) retire(ctx context.Context, tenant, id string, now time.Time, ev event) (Dataplane, error) {
	tx, err := p.begin(ctx, tenant, true)
	if err != nil {
		return Dataplane{}, err
	}
	defer func() { _ = tx.Rollback() }()
	d, err := scanDataplane(tx.QueryRowContext(ctx, selectDataplane+` WHERE tenant_id = $1 AND dataplane_id = $2 FOR UPDATE`, tenant, id))
	if errors.Is(err, sql.ErrNoRows) {
		return Dataplane{}, ErrNotFound
	}
	if err != nil {
		return Dataplane{}, ErrUnavailable
	}
	if d.State == StateRetired {
		return d, commit(tx)
	}
	if _, err = tx.ExecContext(ctx, `UPDATE hybrid_dataplanes SET state = $3 WHERE tenant_id = $1 AND dataplane_id = $2`, tenant, id, StateRetired); err != nil {
		return Dataplane{}, storeErr(err)
	}
	if err = p.emit(ctx, tx, tenant, now, ev); err != nil {
		return Dataplane{}, err
	}
	if err = commit(tx); err != nil {
		return Dataplane{}, err
	}
	d.State = StateRetired
	return d, nil
}

// activeForUpdate locks an active data plane row; unknown and retired are ErrNotFound.
func activeForUpdate(ctx context.Context, tx *sql.Tx, tenant, dataplane string) (Dataplane, error) {
	d, err := scanDataplane(tx.QueryRowContext(ctx, selectDataplane+` WHERE tenant_id = $1 AND dataplane_id = $2 FOR UPDATE`, tenant, dataplane))
	if errors.Is(err, sql.ErrNoRows) {
		return Dataplane{}, ErrNotFound
	}
	if err != nil {
		return Dataplane{}, ErrUnavailable
	}
	if d.State != StateActive {
		return Dataplane{}, ErrNotFound
	}
	return d, nil
}

func (p *pgStore) pull(ctx context.Context, tenant, dataplane, key, hash, after string, limit int, now time.Time) ([]WorkItem, error) {
	tx, err := p.begin(ctx, tenant, true)
	if err != nil {
		return nil, err
	}
	defer func() { _ = tx.Rollback() }()
	var state string
	err = tx.QueryRowContext(ctx, `SELECT state FROM hybrid_dataplanes WHERE tenant_id = $1 AND dataplane_id = $2`, tenant, dataplane).Scan(&state)
	if errors.Is(err, sql.ErrNoRows) || (err == nil && state != StateActive) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, ErrUnavailable
	}
	if _, err = recordRequest(ctx, tx, tenant, RouteWorkPull, key, hash, now); err != nil {
		return nil, storeErr(err)
	}
	// Always a fresh read at request time (N1-1): no response is ever stored or replayed. An
	// item whose lease has passed is never delivered; 'infinity' (no lease)
	// reads back as NULL. An item that already has a result is never delivered again
	// so a lost data-plane journal re-executes only unresulted items.
	const columns = `SELECT id, capability, environment, issued_at, coalesce(payload_ref, ''), descriptor,
		CASE WHEN expires_at = 'infinity' THEN NULL ELSE expires_at END FROM hybrid_work_items i`
	const unresulted = ` AND NOT EXISTS (SELECT 1 FROM hybrid_work_results r WHERE r.tenant_id = i.tenant_id AND r.item_id = i.id)`
	query := columns + ` WHERE tenant_id = $1 AND dataplane_id = $2 AND expires_at > $4` + unresulted + ` ORDER BY id LIMIT $3`
	args := []any{tenant, dataplane, limit, now}
	if after != "" {
		query = columns + ` WHERE tenant_id = $1 AND dataplane_id = $2 AND expires_at > $4 AND id > $5` + unresulted + ` ORDER BY id LIMIT $3`
		args = append(args, after)
	}
	rows, err := tx.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, ErrUnavailable
	}
	defer rows.Close()
	out := []WorkItem{}
	for rows.Next() {
		it := WorkItem{TenantID: tenant, DataplaneID: dataplane}
		var descriptor []byte
		var expires sql.NullTime
		if err = rows.Scan(&it.ID, &it.Capability, &it.Environment, &it.IssuedAt, &it.PayloadRef, &descriptor, &expires); err != nil {
			return nil, ErrUnavailable
		}
		it.IssuedAt = it.IssuedAt.UTC()
		if descriptor != nil {
			it.Descriptor = json.RawMessage(descriptor)
		}
		if expires.Valid {
			it.ExpiresAt = expires.Time.UTC()
		}
		out = append(out, it)
	}
	if rows.Err() != nil {
		return nil, ErrUnavailable
	}
	return out, commit(tx)
}

func (p *pgStore) heartbeat(ctx context.Context, tenant string, hb HeartbeatInput, key, hash string, now time.Time, minInterval time.Duration) (Dataplane, bool, error) {
	tx, err := p.begin(ctx, tenant, true)
	if err != nil {
		return Dataplane{}, false, err
	}
	defer func() { _ = tx.Rollback() }()
	d, err := activeForUpdate(ctx, tx, tenant, hb.DataplaneID)
	if err != nil {
		return Dataplane{}, false, err
	}
	// Replay check before the rate bound (N1-1): a client retry is never 429.
	var stored string
	err = tx.QueryRowContext(ctx, `SELECT request_hash FROM hybrid_requests WHERE tenant_id = $1 AND route = $2 AND idempotency_key = $3`,
		tenant, RouteHeartbeat, key).Scan(&stored)
	switch {
	case err == nil && stored != hash:
		return Dataplane{}, false, ErrConflict
	case err == nil:
		return d, false, commit(tx)
	case !errors.Is(err, sql.ErrNoRows):
		return Dataplane{}, false, ErrUnavailable
	}
	if !rateAllowed(d.LastHeartbeatAt, now, minInterval) {
		return Dataplane{}, false, ErrRateLimited
	}
	if _, err = recordRequest(ctx, tx, tenant, RouteHeartbeat, key, hash, now); err != nil {
		return Dataplane{}, false, storeErr(err)
	}
	if _, err = tx.ExecContext(ctx, `UPDATE hybrid_dataplanes SET last_heartbeat_at = $3, bundle_digest = $4, kill_snapshot_digest = $5
		WHERE tenant_id = $1 AND dataplane_id = $2`, tenant, hb.DataplaneID, now, hb.BundleDigest, hb.KillSnapshotDigest); err != nil {
		return Dataplane{}, false, storeErr(err)
	}
	if err = commit(tx); err != nil {
		return Dataplane{}, false, err
	}
	at, b, k := now, hb.BundleDigest, hb.KillSnapshotDigest
	d.LastHeartbeatAt, d.BundleDigest, d.KillSnapshotDigest = &at, &b, &k
	return d, true, nil
}

func (p *pgStore) markRetentionEnsured(ctx context.Context, tenant, dataplane string, now time.Time) error {
	tx, err := p.begin(ctx, tenant, true)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	if _, err = tx.ExecContext(ctx, `UPDATE hybrid_dataplanes SET retention_ensured_at = $3
		WHERE tenant_id = $1 AND dataplane_id = $2 AND retention_ensured_at IS NULL`, tenant, dataplane, now); err != nil {
		return storeErr(err)
	}
	return commit(tx)
}

func (p *pgStore) prune(ctx context.Context, tenant, dataplane string, itemsBefore, requestsBefore, now time.Time) (int, int, int, error) {
	tx, err := p.begin(ctx, tenant, true)
	if err != nil {
		return 0, 0, 0, err
	}
	defer func() { _ = tx.Rollback() }()
	var display string
	err = tx.QueryRowContext(ctx, `SELECT display_name FROM hybrid_dataplanes WHERE tenant_id = $1 AND dataplane_id = $2`, tenant, dataplane).Scan(&display)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, 0, 0, commit(tx)
	}
	if err != nil {
		return 0, 0, 0, ErrUnavailable
	}
	expired, err := expireProduction(ctx, tx, tenant, dataplane, now)
	if err != nil {
		return 0, 0, 0, err
	}
	res, err := tx.ExecContext(ctx, `DELETE FROM hybrid_work_items WHERE tenant_id = $1 AND dataplane_id = $2 AND issued_at < $3`,
		tenant, dataplane, itemsBefore)
	if err != nil {
		return 0, 0, 0, ErrUnavailable
	}
	items, _ := res.RowsAffected()
	// Request records are attributed to this data plane only: data-plane keys carry the
	// "<dataplane_id>:" prefix (a data-plane id has no ':'), and its registration record carries
	// the hash of its immutable (dataplane_id, display_name).
	res, err = tx.ExecContext(ctx, `DELETE FROM hybrid_requests WHERE tenant_id = $1 AND created_at < $2 AND (
		(route IN ('work-pull', 'heartbeat') AND left(idempotency_key, $3) = $4)
		OR (route = 'register' AND request_hash = $5))`,
		tenant, requestsBefore, len(dataplane)+1, dataplane+":", registerHash(dataplane, display))
	if err != nil {
		return 0, 0, 0, ErrUnavailable
	}
	requests, _ := res.RowsAffected()
	return int(items), int(requests), expired, commit(tx)
}

// emit writes the redacted audit row and its CloudEvent in the caller's transaction. The
// payload carries strings only, never tenant identity.
func (p *pgStore) emit(ctx context.Context, tx *sql.Tx, tenant string, now time.Time, ev event) error {
	actor, ok := actorFrom(ctx)
	if !ok {
		return ErrUnavailable
	}
	// A data plane is keyed by its chart dataplane_id (no UUID), so the envelope's UUIDv7
	// resource is this registry change, whose id is also the CloudEvent id; the data plane
	// travels as the event subject and in the data.
	changeID, err := types.NewUUIDv7()
	if err != nil {
		return ErrUnavailable
	}
	envelopeDigest, err := envelope(tenant, actor, now, changeID)
	if err != nil {
		return err
	}
	data := map[string]string{"envelope_sha256": envelopeDigest}
	for k, v := range ev.Data {
		data[k] = v
	}
	payload, err := json.Marshal(data)
	if err != nil {
		return ErrUnavailable
	}
	sum := sha256.Sum256([]byte("ent-harness/actor/v1:" + tenant + ":" + actor.PrincipalID))
	if _, err = p.audit.AppendTx(ctx, tx, audit.Event{
		TenantID: tenant, OccurredAt: now, Actor: "principal:" + hex.EncodeToString(sum[:]),
		Action: ev.Action, Resource: resourceType, Outcome: "success", RequestID: actor.RequestID,
		TraceID: actor.TraceID, PolicyBundle: rbac.BundleID(), Payload: payload,
	}); err != nil {
		return ErrUnavailable
	}
	fields := make(map[string]any, len(data))
	for k, v := range data {
		fields[k] = v
	}
	body, err := structpb.NewStruct(fields)
	if err != nil {
		return ErrUnavailable
	}
	if err = p.outbox.AddTx(ctx, tx, &platformv1.PlatformCloudEventV1{
		Specversion: "1.0", Id: changeID, Source: eventSource, Type: ev.Type, Subject: ev.ResourceID,
		Time: now.Format(time.RFC3339Nano), Datacontenttype: "application/json", Dataschema: eventSchema,
		Tenantid: tenant, Idempotencykey: actor.IdempotencyKey,
		Traceparent: "00-" + actor.TraceID + "-" + actor.SpanID + "-01", Data: body,
	}); err != nil {
		return ErrUnavailable
	}
	return nil
}

// envelope derives and validates the ActionEnvelopeV1 for a registry change; its digest binds
// the audit row and event to the authorization input.
func envelope(tenant string, actor Actor, now time.Time, changeID string) (string, error) {
	actionID, err := types.NewUUIDv7()
	if err != nil {
		return "", ErrUnavailable
	}
	bundleID, policyDigest, _ := strings.Cut(rbac.BundleID(), ":sha256:")
	score := uint32(0)
	message := &platformv1.ActionEnvelopeV1{
		Version: "1", ActionId: actionID, TenantId: tenant,
		Principal:   &platformv1.PrincipalRefV1{Id: actor.PrincipalID, Type: platformv1.PrincipalTypeV1_PRINCIPAL_TYPE_V1_USER},
		Purpose:     envelopePurpose,
		Capability:  capabilityManage,
		Resource:    &platformv1.ResourceRefV1{Type: envelopeResource, Id: changeID},
		Environment: actor.Environment, Classification: []string{"internal"},
		Risk:           &platformv1.RiskRefV1{Level: platformv1.RiskLevelV1_RISK_LEVEL_V1_LOW, Score: &score},
		Policy:         &platformv1.PolicyRefV1{BundleId: bundleID, Version: "1", Digest: "sha256:" + policyDigest},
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
