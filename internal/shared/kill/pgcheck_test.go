package kill

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"errors"
	"io"
	"sync"
	"testing"

	_ "github.com/lib/pq" // the closed-DB case opens a postgres *sql.DB; nothing dials
)

// emptyDriver ("kill-empty-test") is a test-only database/sql driver whose transactions answer every
// query with no rows: a TxChecker over it reads successfully, so only its tenant comparison can refuse.
type emptyDriver struct{}

type emptyConn struct{}

type emptyStmt struct{}

type emptyRows struct{}

func (emptyDriver) Open(string) (driver.Conn, error)         { return emptyConn{}, nil }
func (emptyConn) Prepare(string) (driver.Stmt, error)        { return emptyStmt{}, nil }
func (emptyConn) Close() error                               { return nil }
func (emptyConn) Begin() (driver.Tx, error)                  { return emptyConn{}, nil }
func (emptyConn) Commit() error                              { return nil }
func (emptyConn) Rollback() error                            { return nil }
func (emptyStmt) Close() error                               { return nil }
func (emptyStmt) NumInput() int                              { return -1 }
func (emptyStmt) Exec([]driver.Value) (driver.Result, error) { return driver.RowsAffected(0), nil }
func (emptyStmt) Query([]driver.Value) (driver.Rows, error)  { return emptyRows{}, nil }
func (emptyRows) Columns() []string                          { return make([]string, 15) }
func (emptyRows) Close() error                               { return nil }
func (emptyRows) Next([]driver.Value) error                  { return io.EOF }

var registerEmptyDriver sync.Once

func emptyTx(t *testing.T) *sql.Tx {
	t.Helper()
	registerEmptyDriver.Do(func() { sql.Register("kill-empty-test", emptyDriver{}) })
	db, err := sql.Open("kill-empty-test", "")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	tx, err := db.Begin()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = tx.Rollback() })
	return tx
}

// TestPostgresCheckerFailsClosed: control-api's checkers answer ErrUnavailable and a
// zero Decision, never "no kill", when there is no database or transaction, ctx binds no tenant, the
// subject has no tenant or another one than ctx, or the kills cannot be read.
func TestPostgresCheckerFailsClosed(t *testing.T) {
	closed, err := sql.Open("postgres", "postgres://nobody:nothing@127.0.0.1:1/none?sslmode=disable")
	if err != nil {
		t.Fatal(err)
	}
	if err = closed.Close(); err != nil {
		t.Fatal(err)
	}
	ctxA := boundTo(t, tenantA)
	subjectA := Subject{TenantID: tenantA, AgentID: agentA}
	subjectB := Subject{TenantID: tenantB, AgentID: agentA}
	tx := emptyTx(t)
	cases := []struct {
		name    string
		checker Checker
		ctx     context.Context
		subject Subject
	}{
		{"nil DB", PostgresChecker{}, ctxA, subjectA},
		{"ctx without a tenant", PostgresChecker{DB: closed}, context.Background(), subjectA},
		{"subject without a tenant", PostgresChecker{DB: closed}, ctxA, Subject{AgentID: agentA}},
		{"subject of tenant B under ctx A", PostgresChecker{DB: closed}, ctxA, subjectB},
		{"closed DB", PostgresChecker{DB: closed}, ctxA, subjectA},
		{"TxChecker nil Tx", TxChecker{}, ctxA, subjectA},
		{"TxChecker subject of tenant B under ctx A", TxChecker{Tx: tx}, ctxA, subjectB},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			d, err := tc.checker.Check(tc.ctx, tc.subject)
			if !errors.Is(err, ErrUnavailable) || d != (Decision{}) {
				t.Fatalf("Check = %+v, %v; want a zero Decision and ErrUnavailable", d, err)
			}
		})
	}
	d, err := TxChecker{Tx: tx}.Check(ctxA, subjectA)
	if err != nil || d.Denied {
		t.Fatalf("TxChecker over the empty transaction, tenant A = %+v, %v; want no kill and no error", d, err)
	}
}
