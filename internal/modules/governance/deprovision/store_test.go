package deprovision

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"errors"
	"io"
	"strings"
	"testing"
)

// scriptedStore is a database/sql driver that answers every query with one row of one id and then, when cut is set, breaks
// off. asked counts what reaches the database, the start of a transaction included.
type scriptedStore struct {
	id    string
	cut   error
	asked int
}

type scriptedConn struct{ s *scriptedStore }

func (s *scriptedStore) Connect(context.Context) (driver.Conn, error) { return scriptedConn{s}, nil }
func (s *scriptedStore) Driver() driver.Driver                        { return nil }
func (c scriptedConn) Prepare(string) (driver.Stmt, error)            { return nil, errors.New("not prepared") }
func (c scriptedConn) Close() error                                   { return nil }
func (c scriptedConn) Begin() (driver.Tx, error)                      { return c, nil }
func (c scriptedConn) Commit() error                                  { return nil }
func (c scriptedConn) Rollback() error                                { return nil }

func (c scriptedConn) BeginTx(context.Context, driver.TxOptions) (driver.Tx, error) {
	c.s.asked++
	return c, nil
}

func (c scriptedConn) ExecContext(_ context.Context, q string, _ []driver.NamedValue) (driver.Result, error) {
	c.s.asked++
	if !strings.Contains(q, "set_config('app.tenant_id'") {
		return nil, errors.New("not a statement of a read")
	}
	return driver.RowsAffected(1), nil
}

func (c scriptedConn) QueryContext(context.Context, string, []driver.NamedValue) (driver.Rows, error) {
	c.s.asked++
	return &scriptedRows{id: c.s.id, cut: c.s.cut}, nil
}

type scriptedRows struct {
	id   string
	cut  error
	read bool
}

func (r *scriptedRows) Columns() []string { return []string{"id"} }
func (r *scriptedRows) Close() error      { return nil }
func (r *scriptedRows) Next(dest []driver.Value) error {
	switch {
	case !r.read:
		r.read, dest[0] = true, r.id
		return nil
	case r.cut != nil:
		return r.cut
	}
	return io.EOF
}

// TestHalfReadUncoveredLoginsRefuse: a read of the uncovered logins that breaks off after its first row is an error. A login
// that it did not reach would else be taken for covered, and nobody would settle it.
func TestHalfReadUncoveredLoginsRefuse(t *testing.T) {
	store := &scriptedStore{id: unitLogin1}
	db := sql.OpenDB(store)
	defer db.Close()
	ask := func() ([]string, error) {
		return Uncovered(context.Background(), db, unitRow1, unitRow2, []string{unitLogin1, unitLogin2})
	}
	if left, err := ask(); err != nil || len(left) != 1 || left[0] != unitLogin1 {
		t.Fatalf("a whole read: %v (%v), want the login %s", left, err, unitLogin1)
	}
	store.cut = errors.New("connection reset")
	if left, err := ask(); !errors.Is(err, store.cut) {
		t.Fatalf("a read that breaks off: %v (%v), want its error", left, err)
	}
}

// TestSettledOfNoID: an id that no cascade can name is not settled. That is an answer and no failure, and the database,
// which would refuse the text as a uuid, is not asked.
func TestSettledOfNoID(t *testing.T) {
	store := &scriptedStore{id: unitLogin1}
	db := sql.OpenDB(store)
	defer db.Close()
	for _, login := range []string{"not-an-id", ""} {
		if settled, err := Settled(context.Background(), db, unitRow1, login); settled || err != nil || store.asked != 0 {
			t.Fatalf("the login %q is settled: %t (%v) after %d calls of the database, want false, no error and none", login, settled, err, store.asked)
		}
	}
}
