package runtime

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"time"

	"github.com/pingalert/agent-guard/internal/shared/tenancy"
	"github.com/pingalert/agent-guard/internal/shared/types"
	"github.com/lib/pq"
)

// PostgresRunEventStore records runtime events in agent_run_events (governance migration 0031)
// through the tenancy_app role. Every call runs in its own tenant-bound transaction, so RLS is the
// isolation boundary.
type PostgresRunEventStore struct {
	db *sql.DB
}

func NewPostgresRunEventStore(db *sql.DB) *PostgresRunEventStore {
	return &PostgresRunEventStore{db: db}
}

var _ RunEventStore = (*PostgresRunEventStore)(nil)

const (
	eventRunVisible = `SELECT true FROM agent_runs WHERE id = $1`
	eventInsert     = `INSERT INTO agent_run_events (tenant_id, agent_run_id, seq, event_type, data, data_withheld, occurred_at)
		VALUES ($1, $2, $3, $4, $5::jsonb, $6, $7) ON CONFLICT (tenant_id, agent_run_id, seq) DO NOTHING`
	eventStored = `SELECT event_type, data::text, data_withheld FROM agent_run_events WHERE agent_run_id = $1 AND seq = $2`
	eventList   = `SELECT seq, event_type, data::text, occurred_at FROM agent_run_events WHERE agent_run_id = $1 ORDER BY seq LIMIT $2`
)

func (s *PostgresRunEventStore) begin(ctx context.Context, write bool) (*sql.Tx, tenancy.Scope, error) {
	scope, ok := tenancy.FromContext(ctx)
	if !ok {
		return nil, tenancy.Scope{}, ErrUnauthenticated
	}
	if s == nil || s.db == nil {
		return nil, tenancy.Scope{}, ErrUnavailable
	}
	tx, err := s.db.BeginTx(ctx, &sql.TxOptions{ReadOnly: !write})
	if err != nil {
		return nil, tenancy.Scope{}, ErrUnavailable
	}
	if err = tenancy.BindTx(ctx, tx); err != nil {
		_ = tx.Rollback()
		return nil, tenancy.Scope{}, ErrUnavailable
	}
	return tx, scope, nil
}

// Append records one event of a run of the caller's tenant (RunEventStore).
func (s *PostgresRunEventStore) Append(ctx context.Context, event RuntimeEvent) (string, error) {
	if !types.Valid(event.RunID) || !event.Type.Valid() || event.Seq < 1 || event.Seq > MaxRunEventSeq || event.At.IsZero() {
		return "", ErrInvalid
	}
	data, ok := recordableData(event.Data)
	var raw any // SQL NULL: no data, or data withheld
	if data != nil {
		encoded, err := json.Marshal(data)
		if err != nil {
			return "", ErrUnavailable
		}
		raw = string(encoded)
	}
	tx, scope, err := s.begin(ctx, true)
	if err != nil {
		return "", err
	}
	defer tx.Rollback()
	// The run must be a run of this tenant (RLS hides every other); the insert trigger checks again.
	var visible bool
	err = tx.QueryRowContext(ctx, eventRunVisible, string(event.RunID)).Scan(&visible)
	if errors.Is(err, sql.ErrNoRows) {
		return "", ErrNotFound
	}
	if err != nil {
		return "", ErrUnavailable
	}
	inserted, err := tx.ExecContext(ctx, eventInsert, scope.TenantID, string(event.RunID), event.Seq, string(event.Type), raw, !ok,
		event.At.UTC().Truncate(time.Microsecond))
	if err != nil {
		return "", insertErr(err)
	}
	n, err := inserted.RowsAffected()
	if err != nil {
		return "", ErrUnavailable
	}
	result := RecordOK
	if !ok {
		result = RecordWithheld
	}
	if n == 0 {
		// Already recorded: the same content is a replay and writes nothing; other content is a conflict.
		var (
			typ      string
			stored   sql.NullString
			withheld bool
		)
		if err = tx.QueryRowContext(ctx, eventStored, string(event.RunID), event.Seq).Scan(&typ, &stored, &withheld); err != nil {
			return "", ErrUnavailable
		}
		same := typ == string(event.Type) && withheld == !ok && sameData(stored, data)
		if !same {
			return "", ErrConflict
		}
		result = RecordReplayed
	}
	return result, commit(tx)
}

// insertErr maps a refused insert (SQLSTATE class 22 data exception, class 23 integrity constraint,
// 42501 insufficient privilege) to ErrInvalid: retrying cannot succeed. Anything else is an outage.
func insertErr(err error) error {
	var pqErr *pq.Error
	if errors.As(err, &pqErr) {
		switch {
		case pqErr.Code.Class() == "22", pqErr.Code.Class() == "23", pqErr.Code == "42501":
			return ErrInvalid
		}
	}
	return ErrUnavailable
}

// sameData reports whether the stored data (jsonb text, NULL for none) holds exactly data.
func sameData(stored sql.NullString, data map[string]string) bool {
	got := map[string]string{}
	if stored.Valid {
		if err := json.Unmarshal([]byte(stored.String), &got); err != nil {
			return false
		}
	}
	if len(got) != len(data) {
		return false
	}
	for key, value := range data {
		if have, found := got[key]; !found || have != value {
			return false
		}
	}
	return true
}

// List returns at most limit recorded events of a run of the caller's tenant in seq order; a run
// the tenant cannot see has none.
func (s *PostgresRunEventStore) List(ctx context.Context, id types.AgentRunID, limit int) ([]RuntimeEvent, error) {
	if !types.Valid(id) || limit < 1 || limit > MaxReplayEvents {
		return nil, ErrInvalid
	}
	tx, _, err := s.begin(ctx, false)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	rows, err := tx.QueryContext(ctx, eventList, string(id), limit)
	if err != nil {
		return nil, ErrUnavailable
	}
	defer rows.Close()
	var events []RuntimeEvent
	for rows.Next() {
		var (
			event RuntimeEvent
			typ   string
			raw   sql.NullString
		)
		if err = rows.Scan(&event.Seq, &typ, &raw, &event.At); err != nil {
			return nil, ErrUnavailable
		}
		event.RunID, event.Type, event.At = id, EventType(typ), event.At.UTC()
		if raw.Valid {
			if err = json.Unmarshal([]byte(raw.String), &event.Data); err != nil {
				return nil, ErrUnavailable
			}
		}
		events = append(events, event)
	}
	if err = rows.Err(); err != nil {
		return nil, ErrUnavailable
	}
	return events, commit(tx)
}
