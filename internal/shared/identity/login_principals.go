package identity

// The recorded sign-in principals (shared 0036, login_principals): which principal a provider identity acts as in a
// tenant. The session store alone held it before, for 365 days: when the key expired or the store was lost the same
// person came back under another id, and two first sign-ins at once made two. The table keeps the first id for good
// (the application role cannot change it), so checks that two people differ compare one id per person. A row also keeps
// the directory entry the sign-in belonged to, as of its latest sign-in that had one (directoryEntryQuery).

import (
	"context"
	"database/sql"
	"errors"
	"log/slog"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/pingalert/agent-guard/internal/shared/tenancy"

	"github.com/lib/pq"
)

// loginRecordTimeout bounds one Record or Recorded, commit included: a stalled database is an answer, not a wait.
const loginRecordTimeout = 2 * time.Second

// maxLoginIdentity is the longest issuer or subject in bytes, as the table bounds them.
const maxLoginIdentity = 1024

// LoginIdentity is who signed in: the provider's own identifier of the person (OIDC sub, SAML NameID) at its issuer,
// in the tenant the sign-in resolved to. Protocol is "oidc" or "saml". UserName is the session's, "" when it has none.
type LoginIdentity struct {
	TenantID string
	Protocol string
	Issuer   string
	Subject  string
	UserName string
}

// recordable reports whether the identity fits the table; one that does not cannot sign in.
func (l LoginIdentity) recordable() bool {
	for _, v := range []string{l.Issuer, l.Subject} {
		if v == "" || len(v) > maxLoginIdentity || !utf8.ValidString(v) || strings.ContainsRune(v, 0) {
			return false
		}
	}
	return true
}

// LoginRecords keeps the principal of each sign-in identity. *PostgresLogins implements it.
type LoginRecords interface {
	// Record keeps candidate as the identity's principal unless one is recorded, and returns the recorded one. It also
	// records the directory entry the sign-in belongs to now.
	Record(ctx context.Context, login LoginIdentity, candidate string) (string, error)
	// Recorded returns the principal recorded for (issuer, subject) in the tenant; found is false for none.
	Recorded(ctx context.Context, tenantID, issuer, subject string) (id string, found bool, err error)
	// OfEntry returns the principals of the recorded sign-ins that belonged to the directory entry, whatever their
	// issuer: those whose subject is one of externalIDs, and those that nothing proves to be the entry's person. issuer
	// is the configured one, whose subjects are the directory's external ids.
	OfEntry(ctx context.Context, tenantID, entryID, issuer string, externalIDs []string) (EntryLogins, error)
}

// EntryLogins are the principals of a directory entry's recorded sign-ins, each once. Theirs are proven: the provider
// gave the sign-in's subject to the entry as its external id. Unclear ones signed in as the entry, by the user name of
// that day; the entry may have been another person's then, so nothing may be ended on their account.
type EntryLogins struct{ Theirs, Unclear []string }

// maxEntryLogins bounds each list of EntryLogins; a deprovision records no more (governance 0056).
const maxEntryLogins = 100

// PostgresLogins is LoginRecords over login_principals through the tenancy_app pool. Every statement is bound to the
// tenant twice: forced row-level security (tenancy.BindTx) and an explicit tenant predicate.
type PostgresLogins struct {
	db   *sql.DB
	wait time.Duration
}

// loginRecordError is ErrUnavailable with the kind of cause, one of a fixed list and never a value of the statement:
// "schema" (the table is not there: the migration has not run), "privilege", "read_only", "timeout" or "unavailable".
type loginRecordError struct{ cause string }

func (e loginRecordError) Error() string {
	return ErrUnavailable.Error() + ": login record: " + e.cause
}
func (e loginRecordError) Is(target error) bool { return target == ErrUnavailable }

// loginRecordFailure is err of a statement under ctx as a loginRecordError.
func loginRecordFailure(ctx context.Context, err error) error {
	return loginRecordError{DatabaseCause(ctx, err)}
}

// DatabaseCause names the kind of a failed statement's err under ctx for a log line: one of loginRecordError's causes.
func DatabaseCause(ctx context.Context, err error) string {
	cause := "unavailable"
	var state *pq.Error
	switch {
	case errors.Is(ctx.Err(), context.DeadlineExceeded):
		cause = "timeout"
	case errors.As(err, &state):
		switch state.Code {
		case "42P01", "42703": // no such table, no such column
			cause = "schema"
		case "42501":
			cause = "privilege"
		case "25006", "0A000": // a write in a read-only transaction; a write transaction that a standby refuses to start
			cause = "read_only"
		case "57014", "55P03": // a statement_timeout or lock_timeout of the server
			cause = "timeout"
		}
	}
	return cause
}

// loginRecordCause is the cause err carries, "unavailable" for any other error.
func loginRecordCause(err error) string {
	var failure loginRecordError
	if errors.As(err, &failure) {
		return failure.cause
	}
	return "unavailable"
}

var _ LoginRecords = (*PostgresLogins)(nil)

// NewPostgresLogins binds the pool.
func NewPostgresLogins(db *sql.DB) *PostgresLogins {
	return &PostgresLogins{db: db, wait: loginRecordTimeout}
}

const recordedLoginQuery = `SELECT principal_id::text, directory_id::text FROM login_principals
	WHERE tenant_id = $1::uuid AND issuer = $2 AND subject = $3`

// directoryEntryQuery finds the entry the login gate (scim.PostgresStore.LoginState) decides a sign-in by: the user whose
// external id is the subject; without one the user whose name is the sign-in's, in any case. It is stricter than the
// gate, which refuses a sign-in when any entry of the name is inactive: two entries with the name, or an entry whose
// external id is the subject of another recorded sign-in, are no answer. No user has an empty name. It reads
// only and takes no lock on an entry.
const directoryEntryQuery = `SELECT coalesce(
	(SELECT p.id FROM principals p WHERE p.tenant_id = $1::uuid AND p.kind = 'user' AND p.external_id = $3),
	(SELECT CASE WHEN count(*) = 1 THEN min(p.id::text)::uuid END FROM principals p
		WHERE p.tenant_id = $1::uuid AND p.kind = 'user' AND lower(p.user_name) = lower($4)
		HAVING NOT bool_or(EXISTS (SELECT 1 FROM login_principals o
			WHERE o.tenant_id = $1::uuid AND o.issuer = $2 AND o.subject = p.external_id))))::text`

// Record inserts candidate and reads the row back in one transaction. Of two first sign-ins at once the second waits
// for the first on the primary key, inserts nothing and reads the first one's id. A sign-in whose entry nobody can tell
// leaves the recorded one: a provider often renames a person before SCIM says so.
func (p *PostgresLogins) Record(ctx context.Context, login LoginIdentity, candidate string) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, p.bound())
	defer cancel()
	tx, err := p.begin(ctx, login.TenantID, false)
	if err != nil {
		return "", err
	}
	defer func() { _ = tx.Rollback() }()
	userName := login.UserName
	if strings.ContainsRune(userName, 0) || !utf8.ValidString(userName) { // no entry holds it, and Postgres would refuse it
		userName = ""
	}
	var entry, recorded sql.NullString
	if err = tx.QueryRowContext(ctx, directoryEntryQuery, login.TenantID, login.Issuer, login.Subject, userName).Scan(&entry); err != nil {
		return "", loginRecordFailure(ctx, err)
	}
	if _, err = tx.ExecContext(ctx, `INSERT INTO login_principals (tenant_id, issuer, subject, protocol, principal_id, directory_id)
		VALUES ($1::uuid, $2, $3, $4, $5::uuid, $6::uuid) ON CONFLICT (tenant_id, issuer, subject) DO NOTHING`,
		login.TenantID, login.Issuer, login.Subject, login.Protocol, candidate, entry); err != nil {
		return "", loginRecordFailure(ctx, err)
	}
	var id string
	if err = tx.QueryRowContext(ctx, recordedLoginQuery, login.TenantID, login.Issuer, login.Subject).Scan(&id, &recorded); err != nil {
		return "", loginRecordFailure(ctx, err)
	}
	if entry.Valid && recorded != entry { // most sign-ins change nothing and write nothing
		if _, err = tx.ExecContext(ctx, `UPDATE login_principals SET directory_id = $4::uuid
			WHERE tenant_id = $1::uuid AND issuer = $2 AND subject = $3`, login.TenantID, login.Issuer, login.Subject, entry); err != nil {
			return "", loginRecordFailure(ctx, err)
		}
	}
	if err = tx.Commit(); err != nil {
		return "", loginRecordFailure(ctx, err)
	}
	return id, nil
}

// Recorded reads one row; any failure is ErrUnavailable, never "none recorded", and is logged with its cause.
func (p *PostgresLogins) Recorded(ctx context.Context, tenantID, issuer, subject string) (string, bool, error) {
	id, found, err := p.recorded(ctx, tenantID, issuer, subject)
	if err != nil {
		slog.Warn("identity.login_record_unavailable", "op", "read", "cause", loginRecordCause(err))
	}
	return id, found, err
}

func (p *PostgresLogins) recorded(ctx context.Context, tenantID, issuer, subject string) (string, bool, error) {
	ctx, cancel := context.WithTimeout(ctx, p.bound())
	defer cancel()
	tx, err := p.begin(ctx, tenantID, true)
	if err != nil {
		return "", false, err
	}
	defer func() { _ = tx.Rollback() }()
	var (
		id    string
		entry sql.NullString // not asked for here
	)
	switch err = tx.QueryRowContext(ctx, recordedLoginQuery, tenantID, issuer, subject).Scan(&id, &entry); {
	case errors.Is(err, sql.ErrNoRows):
		return "", false, nil
	case err != nil:
		return "", false, loginRecordFailure(ctx, err)
	}
	return id, true, nil
}

// entryLoginsQuery reads the sign-ins recorded for entry $2 through their index; $3 holds the entry's external ids. Only
// an OIDC subject is an external id. A sign-in at the configured issuer $5 whose subject is the external id of another
// user is that person's, and no question for this entry; at another issuer the same subject can be somebody else.
const entryLoginsQuery = `SELECT l.principal_id::text, bool_or(l.protocol = 'oidc' AND l.subject = ANY($3)) AS theirs FROM login_principals l
	WHERE l.tenant_id = $1::uuid AND l.directory_id = $2::uuid
		AND (l.subject = ANY($3) OR l.issuer <> $5 OR NOT EXISTS (SELECT 1 FROM principals p
			WHERE p.tenant_id = $1::uuid AND p.kind = 'user' AND p.external_id = l.subject AND p.id <> $2::uuid))
	GROUP BY l.principal_id ORDER BY theirs DESC, l.principal_id LIMIT $4`

// OfEntry reads at most maxEntryLogins of each kind, the proven ones first; any failure is ErrUnavailable, never "none",
// and is logged with its cause.
func (p *PostgresLogins) OfEntry(ctx context.Context, tenantID, entryID, issuer string, externalIDs []string) (EntryLogins, error) {
	logins, err := p.ofEntry(ctx, tenantID, entryID, issuer, externalIDs)
	if err != nil {
		slog.Warn("identity.login_record_unavailable", "op", "entry", "cause", loginRecordCause(err))
	}
	return logins, err
}

func (p *PostgresLogins) ofEntry(ctx context.Context, tenantID, entryID, issuer string, externalIDs []string) (EntryLogins, error) {
	ctx, cancel := context.WithTimeout(ctx, p.bound())
	defer cancel()
	tx, err := p.begin(ctx, tenantID, true)
	if err != nil {
		return EntryLogins{}, err
	}
	defer func() { _ = tx.Rollback() }()
	rows, err := tx.QueryContext(ctx, entryLoginsQuery, tenantID, entryID, pq.Array(append([]string{}, externalIDs...)), 2*maxEntryLogins, issuer)
	if err != nil {
		return EntryLogins{}, loginRecordFailure(ctx, err)
	}
	defer rows.Close()
	var logins EntryLogins
	for rows.Next() {
		var (
			id     string
			theirs bool
		)
		if err = rows.Scan(&id, &theirs); err != nil {
			return EntryLogins{}, loginRecordFailure(ctx, err)
		}
		list := &logins.Unclear
		if theirs {
			list = &logins.Theirs
		}
		if len(*list) < maxEntryLogins {
			*list = append(*list, id)
		}
	}
	if err = rows.Err(); err != nil {
		return EntryLogins{}, loginRecordFailure(ctx, err)
	}
	return logins, nil
}

func (p *PostgresLogins) bound() time.Duration {
	if p == nil || p.wait <= 0 {
		return loginRecordTimeout
	}
	return p.wait
}

func (p *PostgresLogins) begin(ctx context.Context, tenantID string, readOnly bool) (*sql.Tx, error) {
	if p == nil || p.db == nil {
		return nil, ErrUnavailable
	}
	ctx, err := tenancy.WithTenant(ctx, tenantID)
	if err != nil {
		return nil, ErrUnavailable
	}
	tx, err := p.db.BeginTx(ctx, &sql.TxOptions{ReadOnly: readOnly})
	if err != nil {
		return nil, loginRecordFailure(ctx, err)
	}
	if err = tenancy.BindTx(ctx, tx); err != nil {
		_ = tx.Rollback()
		return nil, loginRecordFailure(ctx, err)
	}
	return tx, nil
}
