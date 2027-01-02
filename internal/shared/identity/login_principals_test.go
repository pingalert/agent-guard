package identity

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/lib/pq"
)

// Two tenants, one provider and one person: the same (issuer, subject) signs in to either tenant.
const (
	loginTenantA = "01900000-0000-7000-8000-00000000a001"
	loginTenantB = "01900000-0000-7000-8000-00000000b001"
	loginHeld    = "01900000-0000-7000-8000-0000000000e1"
	loginOther   = "01900000-0000-7000-8000-0000000000e2"
	loginEntry   = "01900000-0000-7000-8000-0000000000d1"
	loginIssuer  = "https://idp.example"
	loginSubject = "placeholder-subject-one"
)

// loginTable is a database/sql driver over the login_principals rows of every tenant. It knows no row-level security:
// a statement without its tenant predicate reads and hits other tenants' rows, and a transaction that was not bound to
// a tenant fails. An insert waits for nothing: it is atomic under mu, as the primary key makes it.
type loginTable struct {
	mu   sync.Mutex
	rows []loginRow
	fail error
	// stall makes every statement on the table wait until its context ends, as a database that does not answer.
	stall bool
	// standby refuses every write transaction at its start, as the driver meets it on a Postgres that only replicates.
	standby bool
	// entry answers the directory lookup for (tenant, issuer, subject, user name): an entry's id, or "" for none.
	entry func(tenant, issuer, subject, userName string) string
	// cut breaks the read of an entry's sign-ins off after its first row.
	cut error
	// directoryWrites counts the updates of a row.
	directoryWrites int
}

type loginRow struct{ tenant, issuer, subject, protocol, principal, directory string }

type loginConn struct {
	t     *loginTable
	bound string
}

func (t *loginTable) Connect(context.Context) (driver.Conn, error) { return &loginConn{t: t}, nil }
func (t *loginTable) Driver() driver.Driver                        { return nil }
func (c *loginConn) Prepare(string) (driver.Stmt, error)           { return nil, errors.New("not prepared") }
func (c *loginConn) Close() error                                  { return nil }
func (c *loginConn) Begin() (driver.Tx, error)                     { return c, nil }
func (c *loginConn) Commit() error                                 { c.bound = ""; return nil }
func (c *loginConn) Rollback() error                               { c.bound = ""; return nil }

func (c *loginConn) BeginTx(_ context.Context, opts driver.TxOptions) (driver.Tx, error) {
	if c.t.standby && !opts.ReadOnly {
		return nil, &pq.Error{Code: "0A000", Message: "cannot set transaction read-write mode during recovery"}
	}
	return c, nil
}

func (c *loginConn) ExecContext(ctx context.Context, q string, args []driver.NamedValue) (driver.Result, error) {
	c.t.mu.Lock()
	defer c.t.mu.Unlock()
	if strings.Contains(q, "set_config('app.tenant_id'") {
		c.bound = args[0].Value.(string)
		return driver.RowsAffected(1), nil
	}
	if c.t.stall {
		<-ctx.Done()
		return nil, ctx.Err()
	}
	if c.t.fail != nil {
		return nil, c.t.fail
	}
	if tenant := args[0].Value.(string); c.bound == "" || c.bound != tenant {
		return nil, errors.New("row-level security")
	}
	last, _ := args[len(args)-1].Value.(string)
	if strings.Contains(q, "UPDATE login_principals SET directory_id") {
		for i, r := range c.t.rows {
			if (!strings.Contains(q, "tenant_id = $1") || r.tenant == args[0].Value) && r.issuer == args[1].Value && r.subject == args[2].Value {
				c.t.rows[i].directory = last
				c.t.directoryWrites++
			}
		}
		return driver.RowsAffected(1), nil
	}
	row := loginRow{args[0].Value.(string), args[1].Value.(string), args[2].Value.(string), args[3].Value.(string), args[4].Value.(string), last}
	for i, r := range c.t.rows {
		if r.tenant == row.tenant && r.issuer == row.issuer && r.subject == row.subject {
			if strings.Contains(q, "DO UPDATE") {
				c.t.rows[i] = row
			} else if !strings.Contains(q, "ON CONFLICT (tenant_id, issuer, subject) DO NOTHING") {
				return nil, errors.New("duplicate key")
			}
			return driver.RowsAffected(0), nil
		}
	}
	c.t.rows = append(c.t.rows, row)
	return driver.RowsAffected(1), nil
}

func (c *loginConn) QueryContext(ctx context.Context, q string, args []driver.NamedValue) (driver.Rows, error) {
	c.t.mu.Lock()
	defer c.t.mu.Unlock()
	if c.t.stall {
		<-ctx.Done()
		return nil, ctx.Err()
	}
	if c.t.fail != nil {
		return nil, c.t.fail
	}
	if c.bound == "" {
		return nil, errors.New("no tenant bound")
	}
	null := func(id string) driver.Value {
		if id == "" {
			return nil
		}
		return id
	}
	for _, a := range args {
		if text, ok := a.Value.(string); ok && strings.ContainsRune(text, 0) {
			return nil, errors.New("invalid byte sequence for encoding") // as Postgres does
		}
	}
	if strings.Contains(q, "AS theirs FROM login_principals") { // the sign-ins of an entry: one, a proven one
		return &loginRows{columns: []string{"principal_id", "theirs"}, rows: [][]driver.Value{{loginHeld, true}}, cut: c.t.cut}, nil
	}
	if strings.Contains(q, "FROM principals") {
		entry := ""
		if c.t.entry != nil {
			entry = c.t.entry(args[0].Value.(string), args[1].Value.(string), args[2].Value.(string), args[3].Value.(string))
		}
		return &loginRows{columns: []string{"directory_id"}, rows: [][]driver.Value{{null(entry)}}}, nil
	}
	found := &loginRows{columns: []string{"principal_id", "directory_id"}}
	for _, r := range c.t.rows {
		if (!strings.Contains(q, "tenant_id = $1") || r.tenant == args[0].Value) && r.issuer == args[1].Value && r.subject == args[2].Value {
			found.rows = append(found.rows, []driver.Value{r.principal, null(r.directory)})
		}
	}
	return found, nil
}

type loginRows struct {
	columns []string
	rows    [][]driver.Value
	cut     error // what the read ends with after its rows, when it breaks off
}

func (r *loginRows) Columns() []string { return r.columns }
func (r *loginRows) Close() error      { return nil }
func (r *loginRows) Next(dest []driver.Value) error {
	if len(r.rows) == 0 && r.cut != nil {
		return r.cut
	}
	if len(r.rows) == 0 {
		return io.EOF
	}
	copy(dest, r.rows[0])
	r.rows = r.rows[1:]
	return nil
}

// loginSessions is a session store in memory; meet, when set, holds every principal read until all of them read.
type loginSessions struct {
	SessionStore
	mu       sync.Mutex
	pending  map[string]Pending
	opaque   map[string]string
	ttl      time.Duration
	renewed  int
	sessions int
	meet     *sync.WaitGroup
	failPuts int // how many writes of a principal still fail
}

func newLoginSessions() *loginSessions {
	return &loginSessions{pending: map[string]Pending{}, opaque: map[string]string{}}
}

func (s *loginSessions) SavePending(_ context.Context, state string, p Pending, _ time.Duration) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.pending[state] = p
	return nil
}

func (s *loginSessions) ConsumePending(_ context.Context, state string) (Pending, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	p, ok := s.pending[state]
	delete(s.pending, state)
	if !ok {
		return Pending{}, errNotFound
	}
	return p, nil
}

func (s *loginSessions) PutSession(context.Context, Session, time.Duration) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.sessions++
	return nil
}

func (s *loginSessions) GetOpaque(_ context.Context, key string) (string, error) {
	s.mu.Lock()
	v, ok := s.opaque[key]
	s.mu.Unlock()
	if s.meet != nil && strings.HasPrefix(key, "principal:") {
		s.meet.Done()
		s.meet.Wait()
	}
	if !ok {
		return "", errNotFound
	}
	return v, nil
}

func (s *loginSessions) PutOpaque(_ context.Context, key, value string, ttl time.Duration) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if strings.HasPrefix(key, "principal:") && s.failPuts > 0 {
		s.failPuts--
		return errors.New("connection reset")
	}
	s.opaque[key] = value
	if strings.HasPrefix(key, "principal:") {
		s.ttl = ttl
		s.renewed++
	}
	return nil
}

// loseEverything is a lost session store, or keys that expired.
func (s *loginSessions) loseEverything() {
	s.mu.Lock()
	defer s.mu.Unlock()
	clear(s.opaque)
}

// loginIdP verifies every sign-in as one person; the tenant is the sign-in's code.
type loginIdP struct{ issuer, subject, userName string }

func (i loginIdP) Begin(string, string, string) (BeginResult, error) { return BeginResult{}, nil }
func (i loginIdP) Finish(_ context.Context, in FinishInput) (IdentityClaims, error) {
	return IdentityClaims{Issuer: i.issuer, Subject: i.subject, UserName: i.userName, TenantID: in.Code, Nonce: in.Nonce}, nil
}

type loginAudit struct{}

func (loginAudit) Record(context.Context, AuditRecord) error { return nil }

// loginService is the sign-in service over table, and its session store.
func loginService(t *testing.T, table *loginTable) (*service, *loginSessions) {
	t.Helper()
	db := sql.OpenDB(table)
	t.Cleanup(func() { _ = db.Close() })
	store, idp := newLoginSessions(), loginIdP{issuer: loginIssuer, subject: loginSubject, userName: "ruth@corp.example"}
	return &service{cfg: Config{PublicBase: func() string { return "https://console.example" }, IdleTTL: time.Minute, AbsoluteTTL: time.Hour, StateTTL: time.Minute},
		deps: Deps{OIDC: idp, SAML: idp, Store: store, Audit: loginAudit{}, Logins: NewPostgresLogins(db)}}, store
}

func signInTo(s *service, store *loginSessions, protocol, tenant, state string) (Session, error) {
	_ = store.SavePending(context.Background(), state, Pending{Nonce: "nonce-" + state, Protocol: protocol, ExpiresAt: time.Now().Add(time.Minute)}, time.Minute)
	session, _, err := s.complete(context.Background(), callbackInput{Code: tenant, State: state})
	return session, err
}

func mustSignIn(t *testing.T, s *service, store *loginSessions, tenant, state string) string {
	t.Helper()
	session, err := signInTo(s, store, "oidc", tenant, state)
	if err != nil || !uuidV7.MatchString(session.PrincipalID) {
		t.Fatalf("sign-in %s: principal %q, %v", state, session.PrincipalID, err)
	}
	return session.PrincipalID
}

// TestSignInKeepsItsPrincipalWhenTheStoreIsLost: a person who asked for a change, whose session store entry is then
// lost or expires, signs in again as the same principal, so "the maker may not approve" still sees the maker. Neither
// sign-in found another id for the person, so neither sends the operator to look for one.
func TestSignInKeepsItsPrincipalWhenTheStoreIsLost(t *testing.T) {
	logs := &strings.Builder{}
	captureLogs(t, logs)
	var results []string
	s, store := loginService(t, &loginTable{})
	s.deps.LoginRecorded = func(result string) { results = append(results, result) }
	before := mustSignIn(t, s, store, loginTenantA, "one")
	store.loseEverything()
	if after := mustSignIn(t, s, store, loginTenantA, "two"); after != before {
		t.Fatalf("the person signs in as %s after the session store was lost, was %s", after, before)
	}
	if !slices.Equal(results, []string{"ok", "ok"}) || strings.Contains(logs.String(), "identity.login_principal_differs") {
		t.Fatalf("a first sign-in and one after the store was lost count as %v and log %q, want ok twice and no second id", results, logs)
	}
}

// TestSignInsOfTwoTenantsAreRecordedApart: the record of one tenant never decides who signs in to another.
func TestSignInsOfTwoTenantsAreRecordedApart(t *testing.T) {
	table := &loginTable{rows: []loginRow{{loginTenantB, loginIssuer, loginSubject, "oidc", loginOther, ""}}}
	s, store := loginService(t, table)
	if got := mustSignIn(t, s, store, loginTenantA, "one"); got == loginOther {
		t.Fatal("the sign-in took the principal another tenant recorded")
	}
	store.loseEverything()
	if got := mustSignIn(t, s, store, loginTenantB, "two"); got != loginOther {
		t.Fatalf("tenant B's person signs in as %s, recorded %s", got, loginOther)
	}
}

// TestTwoFirstSignInsShareOnePrincipal: two first sign-ins that both find no principal end with one.
func TestTwoFirstSignInsShareOnePrincipal(t *testing.T) {
	s, store := loginService(t, &loginTable{})
	store.meet = &sync.WaitGroup{}
	store.meet.Add(2)
	ids := make(chan string, 2)
	for _, state := range []string{"one", "two"} {
		go func() {
			session, _ := signInTo(s, store, "oidc", loginTenantA, state)
			ids <- session.PrincipalID
		}()
	}
	if a, b := <-ids, <-ids; a == "" || a != b {
		t.Fatalf("two first sign-ins of one person act as %q and %q", a, b)
	}
}

// TestSignInKeepsThePrincipalOfTheSessionStore: the first sign-in after the upgrade records the principal the person
// already acts as; it stands on their requests and sessions.
func TestSignInKeepsThePrincipalOfTheSessionStore(t *testing.T) {
	table := &loginTable{}
	s, store := loginService(t, table)
	store.opaque[LoginPrincipalKey(loginIssuer, loginSubject)] = loginHeld
	if got := mustSignIn(t, s, store, loginTenantA, "one"); got != loginHeld {
		t.Fatalf("the person signs in as %s, acted as %s before the upgrade", got, loginHeld)
	}
	if want := (loginRow{loginTenantA, loginIssuer, loginSubject, "oidc", loginHeld, ""}); len(table.rows) != 1 || table.rows[0] != want {
		t.Fatalf("recorded %+v, want %+v", table.rows, want)
	}
}

// TestRecordedPrincipalWinsOverTheSessionStore: another value in the session store changes nobody's principal, and is
// put right for a release that reads only the store. Every sign-in renews the store's copy for a year.
func TestRecordedPrincipalWinsOverTheSessionStore(t *testing.T) {
	logs := &strings.Builder{}
	captureLogs(t, logs)
	var results []string
	s, store := loginService(t, &loginTable{rows: []loginRow{{loginTenantA, loginIssuer, loginSubject, "oidc", loginHeld, ""}}})
	s.deps.LoginRecorded = func(result string) { results = append(results, result) }
	key := LoginPrincipalKey(loginIssuer, loginSubject)
	store.opaque[key] = loginOther
	if got := mustSignIn(t, s, store, loginTenantA, "one"); got != loginHeld {
		t.Fatalf("the person signs in as %s, recorded %s", got, loginHeld)
	}
	if store.opaque[key] != loginHeld {
		t.Fatalf("the session store still holds %s", store.opaque[key])
	}
	mustSignIn(t, s, store, loginTenantA, "two")
	if store.renewed != 2 || store.ttl != 365*24*time.Hour {
		t.Fatalf("the store's copy was written %d times for %s, want at each of 2 sign-ins for a year", store.renewed, store.ttl)
	}
	if line := logs.String(); strings.Count(line, `"msg":"identity.login_principal_differs"`) != 1 || strings.Contains(line, loginHeld) || strings.Contains(line, loginOther) || strings.Contains(line, loginSubject) {
		t.Fatalf("logged %q, want identity.login_principal_differs once and no id", line)
	}
	if !slices.Equal(results, []string{"differs", "ok"}) {
		t.Fatalf("counted %v, want differs and ok", results)
	}
}

// TestGarbledStoreGetsTheRecordedPrincipal: a value in the session store that is no id is nobody's principal. The recorded
// one is used and written back, a person without a record gets a new one, and neither counts as a second id.
func TestGarbledStoreGetsTheRecordedPrincipal(t *testing.T) {
	logs := &strings.Builder{}
	captureLogs(t, logs)
	table := &loginTable{rows: []loginRow{{loginTenantA, loginIssuer, loginSubject, "oidc", loginHeld, ""}}}
	s, store := loginService(t, table)
	var results []string
	s.deps.LoginRecorded = func(result string) { results = append(results, result) }
	key := LoginPrincipalKey(loginIssuer, loginSubject)
	store.opaque[key] = "garbled"
	if session, err := signInTo(s, store, "oidc", loginTenantA, "one"); err != nil || session.PrincipalID != loginHeld || store.opaque[key] != loginHeld {
		t.Fatalf("with a garbled store the person signs in as %q (%v) and the store holds %q, want the recorded %s", session.PrincipalID, err, store.opaque[key], loginHeld)
	}
	table.rows, store.opaque[key] = nil, "garbled"
	if session, err := signInTo(s, store, "oidc", loginTenantA, "two"); err != nil || !uuidV7.MatchString(session.PrincipalID) || store.opaque[key] != session.PrincipalID {
		t.Fatalf("a first sign-in with a garbled store: principal %q (%v), the store holds %q, want a new id in both", session.PrincipalID, err, store.opaque[key])
	}
	if !slices.Equal(results, []string{"ok", "ok"}) || strings.Contains(logs.String(), "identity.login_principal_differs") {
		t.Fatalf("a garbled store counts as %v and logs %q, want ok twice and no second id", results, logs)
	}
}

// TestSignInIsRefusedWithoutARecord: a sign-in the database cannot record gets no session, and is never given an id
// of its own; an identity that does not fit the table is refused as unauthenticated.
func TestSignInIsRefusedWithoutARecord(t *testing.T) {
	logs := &strings.Builder{}
	captureLogs(t, logs)
	var results []string
	table := &loginTable{fail: errors.New("connection refused")}
	s, store := loginService(t, table)
	s.deps.LoginRecorded = func(result string) { results = append(results, result) }
	if session, err := signInTo(s, store, "oidc", loginTenantA, "one"); !errors.Is(err, ErrUnavailable) || store.sessions != 0 || store.renewed != 0 {
		t.Fatalf("a sign-in without a record: principal %q, %v, %d sessions", session.PrincipalID, err, store.sessions)
	}
	if !strings.Contains(logs.String(), `"msg":"identity.login_record_unavailable","op":"write","cause":"unavailable"`) || !slices.Equal(results, []string{"failed"}) {
		t.Fatalf("a sign-in without a record is logged as %q and counted as %v", logs, results)
	}
	table.fail = nil
	logs.Reset()
	for _, who := range []loginIdP{{issuer: loginIssuer, subject: strings.Repeat("s", maxLoginIdentity+1)}, {issuer: loginIssuer, subject: "nul\x00"},
		{issuer: loginIssuer, subject: "bad\xff"}, {issuer: loginIssuer + "/" + strings.Repeat("i", maxLoginIdentity), subject: loginSubject},
		{issuer: loginIssuer + "\x00", subject: loginSubject}} {
		s.deps.OIDC = who
		if _, err := signInTo(s, store, "oidc", loginTenantA, "long"); !errors.Is(err, ErrUnauthenticated) || len(table.rows) != 0 {
			t.Fatalf("an issuer of %d bytes and a subject of %d: %v, want it refused", len(who.issuer), len(who.subject), err)
		}
	}
	if line := logs.String(); strings.Count(line, `"msg":"identity.login_identity_refused"}`) != 5 || len(results) != 6 {
		t.Fatalf("5 refused identities are logged as %q and counted as %v", line, results)
	}
}

// TestSignInRecordsItsProtocol: only an OIDC subject may be read as a directory external id, so a SAML sign-in is
// recorded as one.
func TestSignInRecordsItsProtocol(t *testing.T) {
	for protocol, want := range map[string]string{"": "oidc", "oidc": "oidc", "saml": "saml"} {
		table := &loginTable{}
		s, store := loginService(t, table)
		if _, err := signInTo(s, store, protocol, loginTenantA, "one"); err != nil {
			t.Fatal(err)
		}
		if len(table.rows) != 1 || table.rows[0].protocol != want {
			t.Fatalf("a sign-in with protocol %q is recorded as %+v, want %s", protocol, table.rows, want)
		}
	}
}

// TestSignInKeepsItsDirectoryEntry: the record names the entry of the latest sign-in, found from the verified subject and
// user name of this sign-in in its own tenant. It follows a new entry, stays when nobody can tell, is not written again
// when nothing changed, and never changes the principal.
func TestSignInKeepsItsDirectoryEntry(t *testing.T) {
	entry := ""
	table := &loginTable{rows: []loginRow{{loginTenantB, loginIssuer, loginSubject, "oidc", loginOther, loginOther}},
		entry: func(tenant, issuer, subject, userName string) string {
			if tenant != loginTenantA || issuer != loginIssuer || subject != loginSubject || userName != "ruth@corp.example" {
				t.Errorf("the entry is looked up for %s %s %s %s", tenant, issuer, subject, userName)
			}
			return entry
		}}
	s, store := loginService(t, table)
	principal, kept := "", ""
	for i, c := range []struct {
		entry  string
		writes int
	}{{"", 0}, {loginEntry, 1}, {loginEntry, 1}, {loginOther, 2}, {"", 2}, {loginEntry, 3}} {
		entry = c.entry
		if entry != "" {
			kept = entry // a sign-in whose entry nobody can tell leaves the recorded one
		}
		got := mustSignIn(t, s, store, loginTenantA, "again")
		if principal == "" {
			principal = got
		}
		if len(table.rows) != 2 || table.rows[1].directory != kept || table.directoryWrites != c.writes || got != principal {
			t.Fatalf("sign-in %d with entry %q: recorded %+v after %d writes, want %d writes and principal %s", i, c.entry, table.rows, table.directoryWrites, c.writes, principal)
		}
		if table.rows[0].directory != loginOther {
			t.Fatalf("sign-in %d changed the record of another tenant: %+v", i, table.rows[0])
		}
	}
	table.entry = nil
	s.deps.OIDC = loginIdP{issuer: loginIssuer, subject: loginSubject, userName: "ruth\x00"}
	if session, err := signInTo(s, store, "oidc", loginTenantA, "nul"); err != nil || session.PrincipalID != principal {
		t.Fatalf("a user name no entry can hold: principal %q, %v, want %s", session.PrincipalID, err, principal)
	}
}

// TestRecordedReadsOneTenant: Recorded answers from its own tenant only, and a failing read is never "none".
func TestRecordedReadsOneTenant(t *testing.T) {
	table := &loginTable{rows: []loginRow{{loginTenantB, loginIssuer, loginSubject, "oidc", loginOther, ""}}}
	db := sql.OpenDB(table)
	defer db.Close()
	logins := NewPostgresLogins(db)
	ctx := context.Background()
	if id, found, err := logins.Recorded(ctx, loginTenantA, loginIssuer, loginSubject); id != "" || found || err != nil {
		t.Fatalf("tenant A reads %q %v %v, a sign-in of tenant B", id, found, err)
	}
	if id, found, err := logins.Recorded(ctx, loginTenantB, loginIssuer, loginSubject); id != loginOther || !found || err != nil {
		t.Fatalf("tenant B reads %q %v %v, want %s", id, found, err, loginOther)
	}
	table.fail = errors.New("connection refused")
	if _, found, err := logins.Recorded(ctx, loginTenantB, loginIssuer, loginSubject); found || !errors.Is(err, ErrUnavailable) {
		t.Fatalf("a failing read: found %v, %v", found, err)
	}
	if _, _, err := (*PostgresLogins)(nil).Recorded(ctx, loginTenantB, loginIssuer, loginSubject); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("no database: %v", err)
	}
}

// captureLogs sends the default logger to logs for the test.
func captureLogs(t *testing.T, logs io.Writer) {
	t.Helper()
	previous := slog.Default()
	slog.SetDefault(slog.New(slog.NewJSONHandler(logs, &slog.HandlerOptions{ReplaceAttr: func(_ []string, a slog.Attr) slog.Attr {
		if a.Key == slog.TimeKey || a.Key == slog.LevelKey {
			return slog.Attr{}
		}
		return a
	}})))
	t.Cleanup(func() { slog.SetDefault(previous) })
}

// TestLoginRecordFailureSaysWhy: a sign-in and a lookup that fail log what kind of failure it was, from the SQLSTATE and
// never from its text, so that a missing migration, a missing grant and a read-only database do not look like an outage.
func TestLoginRecordFailureSaysWhy(t *testing.T) {
	for code, cause := range map[pq.ErrorCode]string{"42P01": "schema", "42703": "schema", "42501": "privilege", "25006": "read_only",
		"57014": "timeout", "55P03": "timeout", "53300": "unavailable"} {
		fail := &pq.Error{Code: code, Message: "secret detail"}
		logs := &strings.Builder{}
		captureLogs(t, logs)
		s, store := loginService(t, &loginTable{fail: fail})
		if _, err := signInTo(s, store, "oidc", loginTenantA, "one"); !errors.Is(err, ErrUnavailable) || store.sessions != 0 {
			t.Fatalf("%s: %v, %d sessions, want unavailable and none", cause, err, store.sessions)
		}
		if _, _, err := s.deps.Logins.Recorded(context.Background(), loginTenantA, loginIssuer, loginSubject); !errors.Is(err, ErrUnavailable) {
			t.Fatalf("%s: the lookup answers %v", cause, err)
		}
		if got, err := s.deps.Logins.OfEntry(context.Background(), loginTenantA, loginEntry, loginIssuer, nil); !errors.Is(err, ErrUnavailable) || len(got.Theirs)+len(got.Unclear) != 0 {
			t.Fatalf("%s: the sign-ins of an entry are %+v (%v)", cause, got, err)
		}
		want := `{"msg":"identity.login_record_unavailable","op":"write","cause":"` + cause + `"}` + "\n" + `{"msg":"identity.login_record_unavailable","op":"read","cause":"` + cause + `"}` + "\n" + `{"msg":"identity.login_record_unavailable","op":"entry","cause":"` + cause + `"}` + "\n"
		if logs.String() != want {
			t.Fatalf("logged %q for SQLSTATE %s, want %q", logs, code, want)
		}
	}
}

// TestHalfReadSignInsOfAnEntryRefuse: a read of an entry's sign-ins that breaks off after its first row is unavailable and
// names none. The logins it did not reach would else keep everything while the deactivation answers success.
func TestHalfReadSignInsOfAnEntryRefuse(t *testing.T) {
	logs := &strings.Builder{}
	captureLogs(t, logs)
	table := &loginTable{}
	s, _ := loginService(t, table)
	ask := func() (EntryLogins, error) {
		return s.deps.Logins.OfEntry(context.Background(), loginTenantA, loginEntry, loginIssuer, []string{loginSubject})
	}
	if got, err := ask(); err != nil || !slices.Equal(got.Theirs, []string{loginHeld}) || len(got.Unclear) != 0 {
		t.Fatalf("a whole read: %+v (%v), want the login %s", got, err, loginHeld)
	}
	table.cut = errors.New("connection reset")
	got, err := ask()
	if !errors.Is(err, ErrUnavailable) || len(got.Theirs)+len(got.Unclear) != 0 {
		t.Fatalf("a read that breaks off: %+v (%v), want ErrUnavailable and no login", got, err)
	}
	if want := `{"msg":"identity.login_record_unavailable","op":"entry","cause":"unavailable"}` + "\n"; logs.String() != want {
		t.Fatalf("a read that breaks off is logged as %q, want %q", logs, want)
	}
}

// TestStandbyIsReadOnly: a standby refuses the start of a write transaction, with another SQLSTATE than a write in a
// read-only one. The sign-in is refused and the log says read_only, not an outage; the standby still answers a lookup.
func TestStandbyIsReadOnly(t *testing.T) {
	logs := &strings.Builder{}
	captureLogs(t, logs)
	s, store := loginService(t, &loginTable{standby: true, rows: []loginRow{{loginTenantA, loginIssuer, loginSubject, "oidc", loginHeld, ""}}})
	if _, err := signInTo(s, store, "oidc", loginTenantA, "one"); !errors.Is(err, ErrUnavailable) || store.sessions != 0 {
		t.Fatalf("a sign-in over a standby: %v, %d sessions, want unavailable and none", err, store.sessions)
	}
	if want := `{"msg":"identity.login_record_unavailable","op":"write","cause":"read_only"}` + "\n"; logs.String() != want {
		t.Fatalf("a standby is logged as %q, want %q", logs, want)
	}
	if id, found, err := s.deps.Logins.Recorded(context.Background(), loginTenantA, loginIssuer, loginSubject); id != loginHeld || !found || err != nil {
		t.Fatalf("a lookup on a standby: %q %v (%v), want %s", id, found, err, loginHeld)
	}
}

// TestStalledDatabaseRefusesTheSignIn: a database that does not answer ends a sign-in and a lookup within the bound, with
// 503 and no session, instead of holding the person and a connection.
func TestStalledDatabaseRefusesTheSignIn(t *testing.T) {
	if bound := NewPostgresLogins(nil).wait; bound != 2*time.Second {
		t.Fatalf("a record may take %s, want 2s", bound)
	}
	logs := &strings.Builder{}
	captureLogs(t, logs)
	s, store := loginService(t, &loginTable{stall: true})
	s.deps.Logins.(*PostgresLogins).wait = 50 * time.Millisecond
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	_ = store.SavePending(ctx, "one", Pending{Nonce: "nonce-one", Protocol: "oidc", ExpiresAt: time.Now().Add(time.Minute)}, time.Minute)
	answers := make(chan error, 3)
	go func() {
		_, _, err := s.complete(ctx, callbackInput{Code: loginTenantA, State: "one"})
		answers <- err
		_, _, err = s.deps.Logins.Recorded(ctx, loginTenantA, loginIssuer, loginSubject)
		answers <- err
		_, err = s.deps.Logins.OfEntry(ctx, loginTenantA, loginEntry, loginIssuer, nil)
		answers <- err
	}()
	for _, what := range []string{"sign-in", "lookup", "lookup of an entry's sign-ins"} {
		select {
		case err := <-answers:
			if !errors.Is(err, ErrUnavailable) || store.sessions != 0 {
				t.Fatalf("a stalled %s: %v, %d sessions", what, err, store.sessions)
			}
		case <-time.After(5 * time.Second):
			t.Fatalf("a stalled %s has no answer after 5s", what)
		}
	}
	if strings.Count(logs.String(), `"cause":"timeout"`) != 3 {
		t.Fatalf("logged %q, want the cause timeout three times", logs)
	}
}

// TestSignInAfterTheStoreFailed: the record stands although the session store then fails. The person gets no session, and
// their next sign-in has the recorded id.
func TestSignInAfterTheStoreFailed(t *testing.T) {
	table := &loginTable{rows: []loginRow{{loginTenantB, loginIssuer, loginSubject, "oidc", loginOther, ""}}}
	s, store := loginService(t, table)
	store.failPuts = 1
	if _, err := signInTo(s, store, "oidc", loginTenantA, "one"); !errors.Is(err, ErrUnavailable) || store.sessions != 0 || len(table.rows) != 2 {
		t.Fatalf("a failing session store: %v, %d sessions, %d records", err, store.sessions, len(table.rows))
	}
	if got := mustSignIn(t, s, store, loginTenantA, "two"); len(table.rows) != 2 || got != table.rows[1].principal || got == loginOther {
		t.Fatalf("the next sign-in acts as %s, recorded %+v", got, table.rows)
	}
}

// TestFailedSignInSaysStartAgain: the person reads that sign-in is unavailable and where to start again, not that the
// provider is down: the login state is used up, so a reload is refused.
func TestFailedSignInSaysStartAgain(t *testing.T) {
	s, store := loginService(t, &loginTable{fail: errors.New("connection refused")})
	_ = store.SavePending(context.Background(), "one", Pending{Nonce: "nonce-one", Protocol: "oidc", ExpiresAt: time.Now().Add(time.Minute)}, time.Minute)
	for _, want := range []struct {
		status int
		text   string
	}{{http.StatusServiceUnavailable, `"sign-in is unavailable: start again from the sign-in page"`}, {http.StatusUnauthorized, `"authentication required"`}} {
		w := httptest.NewRecorder()
		s.callback(w, httptest.NewRequest(http.MethodGet, "/auth/callback?state=one&code="+loginTenantA, nil))
		if w.Code != want.status || !strings.Contains(w.Body.String(), want.text) || len(w.Result().Cookies()) != 0 {
			t.Fatalf("the callback answers %d %s, want %d %s", w.Code, w.Body, want.status, want.text)
		}
	}
}
