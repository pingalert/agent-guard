package sod

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"errors"
	"io"
	"strings"
	"testing"
	"time"

	"github.com/pingalert/agent-guard/internal/shared/tenancy"
)

// flagDB answers the consequence read by mode: "true" and "false" (the stored flag), "none" (no row), "fail" (the
// read fails), "stall" (it waits for the end of its context) and "begin" (no transaction).
type flagDB struct{ mode string }

func (d flagDB) Connect(context.Context) (driver.Conn, error) { return flagConn(d), nil }
func (d flagDB) Driver() driver.Driver                        { return nil }

type flagConn struct{ mode string }

func (flagConn) Prepare(string) (driver.Stmt, error) { return nil, errors.New("prepare unsupported") }
func (flagConn) Close() error                        { return nil }
func (flagConn) Begin() (driver.Tx, error)           { return nil, errors.New("begin unsupported") }
func (c flagConn) BeginTx(context.Context, driver.TxOptions) (driver.Tx, error) {
	if c.mode == "begin" {
		return nil, errors.New("begin refused")
	}
	return flagTx{}, nil
}
func (flagConn) ExecContext(context.Context, string, []driver.NamedValue) (driver.Result, error) {
	return driver.RowsAffected(0), nil
}
func (c flagConn) QueryContext(ctx context.Context, query string, _ []driver.NamedValue) (driver.Rows, error) {
	switch {
	case !strings.Contains(query, "FROM tool_high_consequence"):
		return nil, errors.New("unexpected query")
	case c.mode == "fail":
		return nil, errors.New("read refused")
	case c.mode == "stall":
		<-ctx.Done()
		return nil, ctx.Err()
	}
	return &flagRows{left: c.mode != "none", high: c.mode == "true"}, nil
}

type flagTx struct{}

func (flagTx) Commit() error   { return nil }
func (flagTx) Rollback() error { return nil }

type flagRows struct{ left, high bool }

func (*flagRows) Columns() []string { return []string{"high_consequence"} }
func (*flagRows) Close() error      { return nil }
func (r *flagRows) Next(dest []driver.Value) error {
	if !r.left {
		return io.EOF
	}
	r.left, dest[0] = false, r.high
	return nil
}

// TestConsequenceReadTellsAMissFromAFailure: Read says true without an error for a version nobody declared, and an
// error for a flag it could not read, within its time limit; HighConsequence is true for both.
func TestConsequenceReadTellsAMissFromAFailure(t *testing.T) {
	ctx, _ := tenancy.WithTenant(context.Background(), tenantA)
	for mode, want := range map[string]struct{ high, unread bool }{
		"true": {true, false}, "false": {false, false}, "none": {true, false}, "fail": {true, true}, "stall": {true, true}, "begin": {true, true},
	} {
		source := NewConsequenceSource(sql.OpenDB(flagDB{mode}))
		started := time.Now()
		high, err := source.Read(ctx, tenantA, "dataset.purge", 1)
		if high != want.high || (err != nil) != want.unread || (err != nil && !errors.Is(err, ErrUnavailable)) {
			t.Errorf("%s: Read = %t %v, want %t and an error %t", mode, high, err, want.high, want.unread)
		}
		if took := time.Since(started); took > 5*time.Second {
			t.Errorf("%s: Read took %s, want at most %s", mode, took, ConsequenceTimeout)
		}
		if got := source.HighConsequence(ctx, tenantA, "dataset.purge", 1); got != want.high {
			t.Errorf("%s: HighConsequence = %t, want %t", mode, got, want.high)
		}
	}
	if high, err := (*ConsequenceSource)(nil).Read(ctx, tenantA, "dataset.purge", 1); !high || err == nil {
		t.Errorf("no source: Read = %t %v, want true and an error", high, err)
	}
}
