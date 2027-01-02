package main

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"errors"
	"io"
	"strings"
	"sync"
	"testing"
)

// consequenceTenant is a valid tenant id for the consequence source's input checks.
const consequenceTenant = "01999999-0000-7000-8000-000000000001"

// consequenceDriver is a test-local SQL driver for the gateway's consequence source. In mode
// "false" it answers the tenancy bind and returns false for the tool_high_consequence read; in
// mode "fail" every BeginTx fails.
type consequenceDriver struct{}

type consequenceConn struct{ mode string }

type consequenceTx struct{}

type consequenceRows struct{ done bool }

func (consequenceTx) Commit() error   { return nil }
func (consequenceTx) Rollback() error { return nil }

func (consequenceDriver) Open(mode string) (driver.Conn, error) {
	return consequenceConn{mode: mode}, nil
}

func (consequenceConn) Prepare(string) (driver.Stmt, error) {
	return nil, errors.New("prepare unsupported")
}
func (consequenceConn) Close() error              { return nil }
func (consequenceConn) Begin() (driver.Tx, error) { return nil, errors.New("begin unsupported") }

func (c consequenceConn) BeginTx(context.Context, driver.TxOptions) (driver.Tx, error) {
	if c.mode == "fail" {
		return nil, errors.New("begin refused")
	}
	return consequenceTx{}, nil
}

func (consequenceConn) ExecContext(context.Context, string, []driver.NamedValue) (driver.Result, error) {
	return driver.RowsAffected(0), nil
}

func (consequenceConn) QueryContext(_ context.Context, query string, _ []driver.NamedValue) (driver.Rows, error) {
	if !strings.Contains(query, "FROM tool_high_consequence") {
		return nil, errors.New("unexpected query")
	}
	return &consequenceRows{}, nil
}

func (*consequenceRows) Columns() []string { return []string{"high_consequence"} }
func (*consequenceRows) Close() error      { return nil }
func (r *consequenceRows) Next(dest []driver.Value) error {
	if r.done {
		return io.EOF
	}
	r.done = true
	dest[0] = false
	return nil
}

var consequenceOnce sync.Once

func consequenceDB(t *testing.T, mode string) *sql.DB {
	t.Helper()
	consequenceOnce.Do(func() { sql.Register("control-api-consequence", consequenceDriver{}) })
	db, err := sql.Open("control-api-consequence", mode)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	return db
}

// TestHITLConsequenceIsTheGatewaySource: the held-call views read the Tool Gateway's own
// high_consequence source over the control API's database. Without a database there is no source
// (the views say null); with one, the source answers as the gateway's does: an input it cannot
// judge counts as high-consequence and is an error before any read, and a stored false reads false.
func TestHITLConsequenceIsTheGatewaySource(t *testing.T) {
	if got := (&deps{}).hitlConsequence(); got != nil {
		t.Fatal("no database: a consequence source was wired, want none (high_consequence null)")
	}
	source := (&deps{db: runSpyDB(t)}).hitlConsequence()
	if source == nil {
		t.Fatal("with a database: no consequence source wired, want the gateway's")
	}
	if high, err := source(context.Background(), "not-a-tenant", "payments.refund.execute", 1); !high || err == nil {
		t.Fatal("an invalid tenant: want the gateway's worst case (true) and an error")
	}
	if high, err := source(context.Background(), consequenceTenant, "payments.refund.execute", 0); !high || err == nil {
		t.Fatal("tool version 0: want the gateway's worst case (true) and an error")
	}
	stored := (&deps{db: consequenceDB(t, "false")}).hitlConsequence()
	if high, err := stored(context.Background(), consequenceTenant, "payments.refund.execute", 1); high || err != nil {
		t.Fatal("the stored flag is false but the wired source answers true, want the gateway's read (false)")
	}
}

// TestViewConsequenceReadFailsWorstCase: when the consequence read cannot open its transaction,
// the wired source answers true (high-consequence), the conservative direction, and says that it
// could not read: a decision must not take that for a flag.
func TestViewConsequenceReadFailsWorstCase(t *testing.T) {
	source := (&deps{db: consequenceDB(t, "fail")}).hitlConsequence()
	high, err := source(context.Background(), consequenceTenant, "payments.refund.execute", 1)
	if !high {
		t.Fatal("a failed consequence read answers false, want true (a failed read counts as high-consequence)")
	}
	if err == nil {
		t.Fatal("a failed consequence read is no error, want one (a decision answers 503)")
	}
}
