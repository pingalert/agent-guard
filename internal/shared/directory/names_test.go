package directory

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"slices"
	"strings"
	"testing"

	"github.com/pingalert/agent-guard/internal/shared/tenancy"
)

// Two tenants whose directories hold the same provider subject for different people.
const (
	foreignTenant = "01890a5d-ac96-7b7c-8a3e-0123456789cd"
	entryRuth     = "018f6b2a-7c3e-7a11-9b4d-00000000e001"
	entryLogin    = "018f6b2a-7c3e-7a11-9b4d-00000000e002"
	entryForeign  = "018f6b2a-7c3e-7a11-9b4d-00000000e003"
	entryLeft     = "018f6b2a-7c3e-7a11-9b4d-00000000e004"
	entryGroup    = "018f6b2a-7c3e-7a11-9b4d-00000000e005"
	signInRuth    = "018f6b2a-7c3e-7a11-9b4d-00000000f001"
	signInSAML    = "018f6b2a-7c3e-7a11-9b4d-00000000f002"
	signInNoEntry = "018f6b2a-7c3e-7a11-9b4d-00000000f003"
	signInForeign = "018f6b2a-7c3e-7a11-9b4d-00000000f004"
	signInEditor  = "018f6b2a-7c3e-7a11-9b4d-00000000f005"
)

type entry struct {
	tenant, id, external, kind, user, display string
	active                                    bool
}

// signIn is a login_principals row; directory is the entry its latest sign-in belonged to, "" for none.
type signIn struct{ tenant, subject, protocol, principal, directory string }

// people is a database/sql driver over both tenants' rows. It knows no row-level security and applies a predicate
// only when the statement has it, so a read that drops one returns what it should not.
type people struct {
	entries []entry
	signIns []signIn
	fail    error
	cut     error // ends every read after its first row
}

func twoDirectories() *people {
	return &people{entries: []entry{
		{tenant, entryRuth, "subject-1", "user", "ruth@corp.example", "Ruth Placeholder", true},
		{tenant, entryLogin, "subject-2", "user", "sam@corp.example", "sam@corp.example", true},
		{foreignTenant, entryForeign, "subject-1", "user", "zoe@other.example", "Zoe Foreign", true},
		{tenant, entryLeft, "subject-4", "user", "lee@corp.example", "Lee Gone", false},
		{tenant, entryGroup, "subject-5", "group", "", "Payments Owners", true},
	}, signIns: []signIn{
		{tenant, "subject-1", "oidc", signInRuth, entryRuth},
		{tenant, "subject-4", "saml", signInSAML, entryLeft},
		{tenant, "subject-9", "oidc", signInNoEntry, entryRuth}, // found by user name: the name may have changed hands
		{foreignTenant, "subject-1", "oidc", signInForeign, entryForeign},
		{tenant, "ruth@corp.example", "oidc", signInEditor, ""}, // its subject equals Ruth's user name, not her external id
	}}
}

func (p *people) Connect(context.Context) (driver.Conn, error)                 { return p, nil }
func (p *people) Driver() driver.Driver                                        { return nil }
func (p *people) Prepare(string) (driver.Stmt, error)                          { return nil, errors.New("not prepared") }
func (p *people) Close() error                                                 { return nil }
func (p *people) Begin() (driver.Tx, error)                                    { return p, nil }
func (p *people) BeginTx(context.Context, driver.TxOptions) (driver.Tx, error) { return p, nil }
func (p *people) Commit() error                                                { return nil }
func (p *people) Rollback() error                                              { return nil }
func (p *people) ExecContext(context.Context, string, []driver.NamedValue) (driver.Result, error) {
	return driver.RowsAffected(1), nil
}

func (p *people) QueryContext(_ context.Context, q string, args []driver.NamedValue) (driver.Rows, error) {
	if p.fail != nil {
		return nil, p.fail
	}
	has := func(clause, text string) bool { return strings.Contains(text, clause) }
	found := &peopleRows{columns: []string{"id", "user_name", "display_name"}, cut: p.cut}
	if !has("ANY($2::uuid[])", q) { // the people list, or one person
		for _, e := range p.entries {
			if e.tenant == args[0].Value && e.kind == "user" && e.active && (has("LIMIT", q) || e.id == args[1].Value) {
				found.rows = append(found.rows, []driver.Value{e.id, e.user, e.display})
			}
		}
		return found, nil
	}
	found.columns = append(found.columns, "linked")
	ids := strings.Split(strings.Trim(strings.ReplaceAll(args[1].Value.(string), `"`, ""), "{}"), ",")
	for _, id := range ids {
		if len(id) != 36 {
			return nil, errors.New("invalid input syntax for type uuid") // as Postgres does
		}
	}
	direct, linked, _ := strings.Cut(q, "UNION ALL")
	for _, e := range p.entries {
		if slices.Contains(ids, e.id) && (e.tenant == args[0].Value || !has("p.tenant_id = $1::uuid", direct)) && (e.kind == "user" || !has("p.kind = 'user'", direct)) {
			found.rows = append(found.rows, []driver.Value{e.id, e.user, e.display, int64(0)})
		}
	}
	for _, l := range p.signIns {
		if linked == "" || !slices.Contains(ids, l.principal) || (l.tenant != args[0].Value && has("l.tenant_id = $1::uuid", linked)) ||
			(l.protocol != "oidc" && has("l.protocol = 'oidc'", linked)) {
			continue
		}
		for _, e := range p.entries {
			same := has("p.external_id = l.subject", linked) && e.external == l.subject || has("p.user_name = l.subject", linked) && e.user == l.subject ||
				has("p.id = l.directory_id", linked) && e.id == l.directory
			if same && (e.tenant == l.tenant || !has("p.tenant_id = l.tenant_id", linked)) && e.kind == "user" {
				found.rows = append(found.rows, []driver.Value{l.principal, e.user, e.display, int64(1)})
			}
		}
	}
	return found, nil
}

type peopleRows struct {
	columns []string
	rows    [][]driver.Value
	cut     error
	read    int
}

func (r *peopleRows) Columns() []string { return r.columns }
func (r *peopleRows) Close() error      { return nil }
func (r *peopleRows) Next(dest []driver.Value) error {
	if r.cut != nil && r.read == 1 {
		return r.cut
	}
	r.read++
	if len(r.rows) == 0 {
		return io.EOF
	}
	copy(dest, r.rows[0])
	r.rows = r.rows[1:]
	return nil
}

func namesOf(t *testing.T, p *people, ids ...string) (map[string]string, error) {
	t.Helper()
	db := sql.OpenDB(p)
	defer db.Close()
	ctx, err := tenancy.WithTenant(context.Background(), tenant)
	if err != nil {
		t.Fatal(err)
	}
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback() }()
	return Names(ctx, tx, tenant, ids)
}

// TestRealName: a login is never a name, and neither is a value that a reader cannot see or tell from an empty one. The
// joiners of Persian and Indic spelling are kept.
func TestRealName(t *testing.T) {
	for _, c := range []struct{ name, login, want string }{
		{" Ruth Placeholder ", "ruth@corp.example", "Ruth Placeholder"},
		{"Ruth", "ruth@corp.example", "Ruth"},
		{"Zoë Ångström", "zoe", "Zoë Ångström"},
		{"ruth@corp.example", "ruth@corp.example", ""},
		{"old.login@corp.example", "ruth@corp.example", ""},
		{" RUTH ", "ruth", ""},
		{"", "ruth", ""},
		{"  ", "ruth", ""},
		{"Ruth\nPlaceholder", "ruth", ""},
		{"Ruth \u202ePlaceholder", "ruth", ""},
		{"Ruth\xff", "ruth", ""},
		{strings.Repeat("n", 257), "ruth", ""},
		{"ruth\uFF20corp.example", "sam", ""},
		{"ruth\uFE6Bcorp.example", "sam", ""},
		{"\u3164", "ruth", ""},
		{"\uFFA0", "ruth", ""},
		{"\u115F", "ruth", ""},
		{"\u2800", "ruth", ""},
		{"\u034F", "ruth", ""},
		{"\uFE0F", "ruth", ""},
		{"Ruth\u3164Placeholder", "ruth", ""},
		{"Ruth\u2800Placeholder", "ruth", ""},
		{"Ruth\uFE0F", "sam", ""},
		{"Ruth\u2028Approved by Security", "ruth", ""},
		{"Ruth\u2029x", "ruth", ""},
		{"Ruth \uE000", "ruth", ""},
		{"12 - 34", "ruth", ""},
		{"Ruth\u200B Placeholder", "ruth", ""},
		{"Ruth\u200D", "sam", ""},
		{"\u200CRuth", "sam", ""},
		{"Ruth \u200DPlaceholder", "sam", ""},
		{"علی\u200Cرضا رضایی", "ali", "علی\u200Cرضا رضایی"},
		{"ශ\u0DCA\u200Dරී", "sri", "ශ\u0DCA\u200Dරී"},
		{"山田\u3000花子", "hanako", "山田\u3000花子"},
		{"Jean\u00A0O’Neil-Müller 3.", "jean", "Jean\u00A0O’Neil-Müller 3."},
	} {
		if got := RealName(c.name, c.login); got != c.want {
			t.Errorf("RealName(%q, %q) = %q, want %q", c.name, c.login, got, c.want)
		}
	}
}

// TestNamesFindsThePersonBehindASignIn: the id a person acts under and the id of their entry give one name.
func TestNamesFindsThePersonBehindASignIn(t *testing.T) {
	names, err := namesOf(t, twoDirectories(), signInRuth, entryRuth)
	if err != nil || names[signInRuth] != "Ruth Placeholder" || names[entryRuth] != "Ruth Placeholder" {
		t.Fatalf("names of the sign-in and the entry: %v %v, want Ruth Placeholder for both", names, err)
	}
	if names, err = namesOf(t, twoDirectories(), entryLeft); err != nil || names[entryLeft] != "Lee Gone" {
		t.Fatalf("the name of someone who left: %v %v, want Lee Gone", names, err)
	}
}

// TestNamesStayInTheTenant: another tenant's person with the same provider subject lends no name, in either direction.
func TestNamesStayInTheTenant(t *testing.T) {
	p := twoDirectories()
	if names, err := namesOf(t, p, entryForeign, signInForeign); err != nil || len(names) != 0 {
		t.Fatalf("another tenant's people are named: %v %v", names, err)
	}
	p.entries = p.entries[1:] // tenant A's entry of subject-1 is gone; tenant B's stays
	if names, err := namesOf(t, p, signInRuth); err != nil || len(names) != 0 {
		t.Fatalf("a sign-in is named after another tenant's person: %v %v", names, err)
	}
}

// TestNamesLinkOnlyBySubject: a SAML sign-in, one whose recorded entry was found by user name, and one whose subject equals
// somebody's user name have no name; neither has an entry that stores a login, nor a group.
func TestNamesLinkOnlyBySubject(t *testing.T) {
	names, err := namesOf(t, twoDirectories(), signInSAML, signInNoEntry, signInEditor, entryLogin, entryGroup, "not-an-id")
	if err != nil || len(names) != 0 {
		t.Fatalf("named without a safe link: %v %v", names, err)
	}
	p := twoDirectories()
	p.fail = errors.New("connection refused")
	if names, err = namesOf(t, p, entryRuth); !errors.Is(err, ErrUnavailable) || names != nil {
		t.Fatalf("a failing read: %v %v, want ErrUnavailable", names, err)
	}
	if names, err = namesOf(t, p); err != nil || names == nil {
		t.Fatalf("no ids: %v %v, want no read", names, err)
	}
}

// TestNamesLeavesOutWhatIsNoID: an id that is no UUID, which Postgres would refuse the whole read for, is left out and the
// others are named.
func TestNamesLeavesOutWhatIsNoID(t *testing.T) {
	names, err := namesOf(t, twoDirectories(), "not-an-id", signInRuth)
	if err != nil || len(names) != 1 || names[signInRuth] != "Ruth Placeholder" {
		t.Fatalf("with an id that is none: %v (%v), want Ruth Placeholder alone", names, err)
	}
}

// TestNamesRefusesAHalfRead: a read that breaks off after its first row is unavailable. The people it did not reach must
// not look like people without a name.
func TestNamesRefusesAHalfRead(t *testing.T) {
	p := twoDirectories()
	p.cut = errors.New("connection reset")
	if names, err := namesOf(t, p, entryRuth, entryLeft); !errors.Is(err, ErrUnavailable) || names != nil {
		t.Fatalf("a read that breaks off: %v (%v), want ErrUnavailable", names, err)
	}
}

// TestDirectoryNeverShowsALoginAsAName: the people list and the person page answer "" for a stored login, also to a
// role that may not see user names.
func TestDirectoryNeverShowsALoginAsAName(t *testing.T) {
	db := sql.OpenDB(twoDirectories())
	defer db.Close()
	svc := NewService(db)
	for _, role := range []string{"admin", "auditor"} {
		w := get(NewHandler(svc), ctxFor(t, role), http.MethodGet, "/v1/principals")
		var page Page
		if err := json.Unmarshal(w.Body.Bytes(), &page); err != nil || w.Code != http.StatusOK || len(page.Items) != 2 {
			t.Fatalf("%s: %d %s", role, w.Code, w.Body)
		}
		if page.Items[0].DisplayName != "Ruth Placeholder" || page.Items[1].DisplayName != "" {
			t.Errorf("%s reads the names %q and %q, want Ruth Placeholder and none", role, page.Items[0].DisplayName, page.Items[1].DisplayName)
		}
	}
	person, found, err := svc.Person(ctxFor(t, "admin"), tenancy.Scope{TenantID: tenant}, entryLogin)
	if err != nil || !found || person.DisplayName != "" || person.UserName != "sam@corp.example" {
		t.Fatalf("person %+v %v %v, want no display name", person, found, err)
	}
}
