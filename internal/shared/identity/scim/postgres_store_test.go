package scim

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/pingalert/agent-guard/internal/adapters/secrets"

	"github.com/lib/pq"
)

// fakePG is a database/sql driver that records every statement and answers the store's
// statements from a scripted state, so the store's error mapping and input validation are
// exercised without a database (F7, F8).
type fakePG struct {
	mu         sync.Mutex
	statements []string
	beginErr   error
	execErr    error
	affected   int64
	queryErr   error
	rows       [][]driver.Value
	cols       []string
}

func (f *fakePG) record(q string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.statements = append(f.statements, q)
}

func (f *fakePG) count() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.statements)
}

type fakeConnector struct{ f *fakePG }

func (c fakeConnector) Connect(context.Context) (driver.Conn, error) { return &fakeConn{f: c.f}, nil }
func (c fakeConnector) Driver() driver.Driver                        { return fakeDriverT{} }

type fakeDriverT struct{}

func (fakeDriverT) Open(string) (driver.Conn, error) { return nil, errors.New("use the connector") }

type fakeConn struct{ f *fakePG }

func (c *fakeConn) Prepare(q string) (driver.Stmt, error) { return &fakeStmt{f: c.f, q: q}, nil }
func (c *fakeConn) Close() error                          { return nil }
func (c *fakeConn) Begin() (driver.Tx, error) {
	return c.BeginTx(context.Background(), driver.TxOptions{})
}
func (c *fakeConn) BeginTx(context.Context, driver.TxOptions) (driver.Tx, error) {
	c.f.record("BEGIN")
	if c.f.beginErr != nil {
		return nil, c.f.beginErr
	}
	return fakeTx{}, nil
}

type fakeTx struct{}

func (fakeTx) Commit() error   { return nil }
func (fakeTx) Rollback() error { return nil }

type fakeStmt struct {
	f *fakePG
	q string
}

func (s *fakeStmt) Close() error  { return nil }
func (s *fakeStmt) NumInput() int { return -1 }
func (s *fakeStmt) Exec([]driver.Value) (driver.Result, error) {
	s.f.record(s.q)
	if strings.Contains(s.q, "set_config('app.tenant_id'") {
		return driver.RowsAffected(0), nil
	}
	if s.f.execErr != nil {
		return nil, s.f.execErr
	}
	return driver.RowsAffected(s.f.affected), nil
}
func (s *fakeStmt) Query([]driver.Value) (driver.Rows, error) {
	s.f.record(s.q)
	if strings.Contains(s.q, "set_config('app.tenant_id'") {
		return &fakeRows{cols: []string{"set_config"}, vals: [][]driver.Value{{""}}}, nil
	}
	if s.f.queryErr != nil {
		return nil, s.f.queryErr
	}
	return &fakeRows{cols: s.f.cols, vals: s.f.rows}, nil
}

type fakeRows struct {
	cols []string
	vals [][]driver.Value
	i    int
}

func (r *fakeRows) Columns() []string { return r.cols }
func (r *fakeRows) Close() error      { return nil }
func (r *fakeRows) Next(dest []driver.Value) error {
	if r.i >= len(r.vals) {
		return io.EOF
	}
	copy(dest, r.vals[r.i])
	r.i++
	return nil
}

func fakeStore(t *testing.T, f *fakePG) *PostgresStore {
	t.Helper()
	db := sql.OpenDB(fakeConnector{f: f})
	t.Cleanup(func() { _ = db.Close() })
	return NewPostgresStore(db)
}

const (
	pgTenant = "01900000-0000-7000-8000-00000000000a"
	pgID     = "01900000-0000-7000-8000-0000000000c1"
	pgMember = "01900000-0000-7000-8000-0000000000c2"
)

func pgUser() Principal {
	return Principal{ID: pgID, TenantID: pgTenant, ExternalID: "okta|00u1", Kind: "user", UserName: "alice@example.com", Active: true}
}

var principalCols = []string{"id", "tenant_id", "external_id", "kind", "user_name", "display_name", "active", "members", "audited"}

// TestPostgresStoreErrorMapping (F8): 23505 is ErrConflict; no rows or zero rows affected is
// ErrNotFound, except that an Update of zero rows is ErrUnavailable (the row changed since it was
// read); a non-UUIDv7 tenant or id is ErrNotFound without any statement; every other failure
// (other SQLSTATEs, connection errors, BEGIN failures) is ErrUnavailable.
func TestPostgresStoreErrorMapping(t *testing.T) {
	ctx := context.Background()
	group := Principal{ID: pgID, TenantID: pgTenant, ExternalID: "grp", Kind: "group", DisplayName: "g", Active: true, Members: []string{pgMember}}
	cases := []struct {
		name string
		f    *fakePG
		call func(*PostgresStore) error
		want error
	}{
		{"create unique violation", &fakePG{execErr: &pq.Error{Code: "23505"}}, func(s *PostgresStore) error { return s.Create(ctx, pgUser()) }, ErrConflict},
		{"update unique violation", &fakePG{execErr: &pq.Error{Code: "23505"}}, func(s *PostgresStore) error { return s.Update(ctx, pgUser(), pgUser()) }, ErrConflict},
		{"create check violation", &fakePG{execErr: &pq.Error{Code: "23514"}}, func(s *PostgresStore) error { return s.Create(ctx, group) }, ErrUnavailable},
		{"create rls violation", &fakePG{execErr: &pq.Error{Code: "42501"}}, func(s *PostgresStore) error { return s.Create(ctx, pgUser()) }, ErrUnavailable},
		{"create connection error", &fakePG{execErr: errors.New("connection reset")}, func(s *PostgresStore) error { return s.Create(ctx, pgUser()) }, ErrUnavailable},
		{"begin error", &fakePG{beginErr: errors.New("pool exhausted")}, func(s *PostgresStore) error { return s.Create(ctx, pgUser()) }, ErrUnavailable},
		{"update zero rows", &fakePG{affected: 0}, func(s *PostgresStore) error { return s.Update(ctx, pgUser(), pgUser()) }, ErrUnavailable},
		{"disable zero rows", &fakePG{affected: 0}, func(s *PostgresStore) error { return s.Disable(ctx, pgTenant, pgID) }, ErrNotFound},
		{"mark audited zero rows", &fakePG{affected: 0}, func(s *PostgresStore) error { return s.MarkAudited(ctx, pgTenant, pgID) }, ErrNotFound},
		{"disable error", &fakePG{execErr: errors.New("timeout")}, func(s *PostgresStore) error { return s.Disable(ctx, pgTenant, pgID) }, ErrUnavailable},
		{"get no rows", &fakePG{cols: principalCols}, func(s *PostgresStore) error { _, err := s.Get(ctx, pgTenant, pgID); return err }, ErrNotFound},
		{"get query error", &fakePG{queryErr: errors.New("timeout")}, func(s *PostgresStore) error { _, err := s.Get(ctx, pgTenant, pgID); return err }, ErrUnavailable},
		{"login state error", &fakePG{queryErr: errors.New("timeout")}, func(s *PostgresStore) error {
			_, err := s.LoginState(ctx, pgTenant, "okta|00u1", "alice@example.com")
			return err
		}, ErrUnavailable},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if err := tc.call(fakeStore(t, tc.f)); !errors.Is(err, tc.want) {
				t.Fatalf("error = %v, want %v", err, tc.want)
			}
		})
	}
	t.Run("success is nil", func(t *testing.T) {
		s := fakeStore(t, &fakePG{affected: 1})
		for name, err := range map[string]error{"create": s.Create(ctx, pgUser()), "update": s.Update(ctx, pgUser(), pgUser()),
			"disable": s.Disable(ctx, pgTenant, pgID), "audited": s.MarkAudited(ctx, pgTenant, pgID)} {
			if err != nil {
				t.Fatalf("%s: %v", name, err)
			}
		}
	})
	t.Run("get maps the row", func(t *testing.T) {
		s := fakeStore(t, &fakePG{cols: principalCols, rows: [][]driver.Value{{pgID, pgTenant, "grp", "group", "", "Engineers", true,
			[]byte("{" + pgMember + "," + pgID + "}"), true}}})
		got, err := s.Get(ctx, pgTenant, pgID)
		if err != nil {
			t.Fatal(err)
		}
		if got.ID != pgID || got.TenantID != pgTenant || got.Kind != "group" || got.DisplayName != "Engineers" || !got.Active || !got.Audited ||
			fmt.Sprint(got.Members) != fmt.Sprint([]string{pgMember, pgID}) {
			t.Fatalf("principal = %+v", got)
		}
	})
	t.Run("malformed tenant or id never reaches the database", func(t *testing.T) {
		f := &fakePG{affected: 1}
		s := fakeStore(t, f)
		for _, bad := range []string{"", "tenant", strings.ToUpper(pgTenant), "01900000-0000-4000-8000-00000000000a", pgTenant + " "} {
			u := pgUser()
			u.TenantID = bad
			calls := map[string]error{"create": s.Create(ctx, u), "update": s.Update(ctx, u, u), "disable": s.Disable(ctx, bad, pgID),
				"audited": s.MarkAudited(ctx, bad, pgID)}
			_, calls["get"] = s.Get(ctx, bad, pgID)
			_, calls["login"] = s.LoginState(ctx, bad, "okta|00u1", "")
			u = pgUser()
			u.ID = bad
			calls["create id"], calls["update id"], calls["disable id"], calls["audited id"] = s.Create(ctx, u), s.Update(ctx, u, u), s.Disable(ctx, pgTenant, bad), s.MarkAudited(ctx, pgTenant, bad)
			_, calls["get id"] = s.Get(ctx, pgTenant, bad)
			for name, err := range calls {
				if !errors.Is(err, ErrNotFound) {
					t.Fatalf("%s(%q) = %v, want ErrNotFound", name, bad, err)
				}
			}
		}
		if n := f.count(); n != 0 {
			t.Fatalf("%d statements reached the database: %v", n, f.statements)
		}
	})
	t.Run("nil store is unavailable", func(t *testing.T) {
		var s *PostgresStore
		if err := s.Create(ctx, pgUser()); !errors.Is(err, ErrUnavailable) {
			t.Fatalf("nil store = %v", err)
		}
	})
}

// TestPostgresStoreValidatesInput (F7): a group member that is not a lowercase UUID and a kind
// other than user/group are ErrMalformed before any statement, and the mounted handler answers
// them 400; oversized fields are refused the same way rather than reaching a CHECK (503).
func TestPostgresStoreValidatesInput(t *testing.T) {
	ctx := context.Background()
	f := &fakePG{affected: 1}
	s := fakeStore(t, f)
	group := func(members ...string) Principal {
		return Principal{ID: pgID, TenantID: pgTenant, ExternalID: "grp", Kind: "group", DisplayName: "g", Active: true, Members: members}
	}
	long := strings.Repeat("a", 257)
	for name, p := range map[string]Principal{
		"member not uuid":       group("alice"),
		"member upper case":     group(strings.ToUpper(pgMember)),
		"member braces":         group("{" + pgMember + "}"),
		"member with space":     group(pgMember + " "),
		"one bad among good":    group(pgMember, "x"),
		"kind service":          {ID: pgID, TenantID: pgTenant, ExternalID: "s", Kind: "service", UserName: "s", Active: true},
		"kind empty":            {ID: pgID, TenantID: pgTenant, ExternalID: "s", UserName: "s", Active: true},
		"kind upper":            {ID: pgID, TenantID: pgTenant, ExternalID: "s", Kind: "User", UserName: "s", Active: true},
		"external id empty":     {ID: pgID, TenantID: pgTenant, Kind: "user", UserName: "s", Active: true},
		"external id too long":  {ID: pgID, TenantID: pgTenant, ExternalID: long, Kind: "user", UserName: "s", Active: true},
		"user name too long":    {ID: pgID, TenantID: pgTenant, ExternalID: "e", Kind: "user", UserName: long, Active: true},
		"display name too long": {ID: pgID, TenantID: pgTenant, ExternalID: "e", Kind: "group", DisplayName: long, Active: true},
		"user without name":     {ID: pgID, TenantID: pgTenant, ExternalID: "e", Kind: "user", Active: true},
		"user with members":     {ID: pgID, TenantID: pgTenant, ExternalID: "e", Kind: "user", UserName: "u", Active: true, Members: []string{pgMember}},
	} {
		for op, call := range map[string]func(context.Context, Principal) error{"create": s.Create, "update": func(ctx context.Context, p Principal) error { return s.Update(ctx, p, p) }} {
			if err := call(ctx, p); !errors.Is(err, ErrMalformed) {
				t.Fatalf("%s %s = %v, want ErrMalformed", op, name, err)
			}
		}
	}
	if n := f.count(); n != 0 {
		t.Fatalf("%d statements reached the database: %v", n, f.statements)
	}
	if err := s.Create(ctx, group(pgMember, pgID)); err != nil {
		t.Fatalf("valid group refused: %v", err)
	}
	// Through the handler: a non-UUID member is a 400 (handler.go maps ErrMalformed).
	tokens := secrets.NewLocalStub(map[string][]byte{BearerSecretName("tok-a"): []byte(pgTenant)})
	h := NewHandler(Config{Enabled: true}, Deps{Secrets: tokens, Store: s, Sessions: noRevoker{}})
	r := httptest.NewRequest(http.MethodPost, "/scim/v2/Groups", strings.NewReader(
		`{"schemas":["urn:ietf:params:scim:schemas:core:2.0:Group"],"externalId":"g1","displayName":"Eng","members":[{"value":"not-a-uuid"}]}`))
	r.Header.Set("Authorization", "Bearer tok-a")
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	if w.Code != http.StatusBadRequest || !strings.Contains(w.Body.String(), "ERROR_CODE_V1_INVALID_ARGUMENT") {
		t.Fatalf("bad member = %d %s", w.Code, w.Body.String())
	}
}

type noRevoker struct{}

func (noRevoker) Find(context.Context, string, func(LiveSession) bool) ([]LiveSession, error) {
	return nil, nil
}
func (noRevoker) End(context.Context, string, []LiveSession) (int, error) { return 0, nil }
