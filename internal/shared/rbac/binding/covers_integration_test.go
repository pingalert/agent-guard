//go:build integration

package binding

// Covers against Postgres 18.6 as tenancy_app (F14 to F19, F29). Fixtures (SCIM users and
// groups in principals, role_bindings rows) are inserted as the admin role; every Covers call runs in a
// tenant-bound transaction of the application role.

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"net"
	"net/url"
	"os"
	"sync"
	"testing"
	"time"

	"github.com/pingalert/agent-guard/internal/shared/migrate"
	"github.com/pingalert/agent-guard/internal/shared/tenancy"
	"github.com/pingalert/agent-guard/internal/shared/types"
	"github.com/lib/pq"
	"github.com/testcontainers/testcontainers-go"
	"github.com/testcontainers/testcontainers-go/wait"
)

const postgresImage = "docker.io/library/postgres:18.6@sha256:4ef4dbc939d61acea57712655ddb4b4ab27419c913f94cca0cd57cb3ea3c2280"

const (
	itTenantA = "0199b144-0000-7000-8000-0000000a000a"
	itTenantB = "0199b144-0000-7000-8000-0000000b000b"
)

type pgFixture struct {
	admin     *sql.DB
	app       *sql.DB
	container testcontainers.Container
}

var (
	fixtureOnce sync.Once
	fixture     *pgFixture
	fixtureErr  error
)

func TestMain(m *testing.M) {
	code := m.Run()
	if fixture != nil {
		if fixture.app != nil {
			_ = fixture.app.Close()
		}
		if fixture.admin != nil {
			_ = fixture.admin.Close()
		}
		if fixture.container != nil {
			_ = fixture.container.Terminate(context.Background())
		}
	}
	os.Exit(code)
}

func mustFixture(t *testing.T) *pgFixture {
	t.Helper()
	fixtureOnce.Do(func() { fixture, fixtureErr = startFixture() })
	if fixtureErr != nil {
		t.Fatal(fixtureErr)
	}
	return fixture
}

func randomHex(n int) (string, error) {
	buf := make([]byte, n)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	return hex.EncodeToString(buf), nil
}

func postgresDSN(host, port, user, password, database string) string {
	u := &url.URL{Scheme: "postgres", User: url.UserPassword(user, password), Host: net.JoinHostPort(host, port), Path: "/" + database}
	q := u.Query()
	q.Set("sslmode", "disable")
	u.RawQuery = q.Encode()
	return u.String()
}

// startFixture migrates a fresh database with the embedded runner and connects as tenancy_app.
func startFixture() (*pgFixture, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	password, err := randomHex(18)
	if err != nil {
		return nil, err
	}
	appPassword, err := randomHex(18)
	if err != nil {
		return nil, err
	}
	container, err := testcontainers.GenericContainer(ctx, testcontainers.GenericContainerRequest{ContainerRequest: testcontainers.ContainerRequest{
		Image: postgresImage, ExposedPorts: []string{"5432/tcp"},
		Env:        map[string]string{"POSTGRES_USER": "postgres", "POSTGRES_PASSWORD": password, "POSTGRES_DB": "bindings"},
		WaitingFor: wait.ForLog("database system is ready to accept connections").WithOccurrence(2).WithStartupTimeout(90 * time.Second)}, Started: true})
	if err != nil {
		return nil, err
	}
	fx := &pgFixture{container: container}
	host, err := container.Host(ctx)
	if err != nil {
		return fx, err
	}
	if host == "localhost" {
		host = "127.0.0.1"
	}
	mapped, err := container.MappedPort(ctx, "5432/tcp")
	if err != nil {
		return fx, err
	}
	if fx.admin, err = sql.Open("postgres", postgresDSN(host, mapped.Port(), "postgres", password, "bindings")); err != nil {
		return fx, err
	}
	deadline := time.Now().Add(20 * time.Second)
	for {
		err = fx.admin.PingContext(ctx)
		if err == nil || time.Now().After(deadline) {
			break
		}
		time.Sleep(200 * time.Millisecond)
	}
	if err != nil {
		return fx, err
	}
	if err = (migrate.Runner{DB: fx.admin, LockTimeout: 30 * time.Second}).Up(ctx); err != nil {
		return fx, err
	}
	if _, err = fx.admin.Exec("ALTER ROLE tenancy_app WITH LOGIN PASSWORD " + pq.QuoteLiteral(appPassword)); err != nil {
		return fx, err
	}
	if _, err = fx.admin.Exec("GRANT CONNECT ON DATABASE bindings TO tenancy_app"); err != nil {
		return fx, err
	}
	if fx.app, err = sql.Open("postgres", postgresDSN(host, mapped.Port(), "tenancy_app", appPassword, "bindings")); err != nil {
		return fx, err
	}
	return fx, fx.app.PingContext(ctx)
}

func newID(t *testing.T) string {
	t.Helper()
	id, err := types.NewUUIDv7()
	if err != nil {
		t.Fatal(err)
	}
	return id
}

// scimUser inserts an active (or inactive) SCIM user with external id ext; it returns the principal id.
func (fx *pgFixture) scimUser(t *testing.T, tenant, ext string, active bool) string {
	t.Helper()
	id := newID(t)
	if _, err := fx.admin.Exec(`INSERT INTO principals (id, tenant_id, external_id, kind, user_name, display_name, active) VALUES ($1, $2, $3, 'user', $4, $5, $6)`,
		id, tenant, ext, "user-"+id[len(id)-12:], "Display "+id[len(id)-12:], active); err != nil {
		t.Fatal(err)
	}
	return id
}

// scimGroup inserts a SCIM group with members; it returns the principal id.
func (fx *pgFixture) scimGroup(t *testing.T, tenant string, active bool, members ...string) string {
	t.Helper()
	id := newID(t)
	if members == nil {
		members = []string{}
	}
	if _, err := fx.admin.Exec(`INSERT INTO principals (id, tenant_id, external_id, kind, display_name, active, members) VALUES ($1, $2, $3, 'group', $4, $5, $6::uuid[])`,
		id, tenant, "group-"+id, "Group "+id[len(id)-12:], active, pq.Array(members)); err != nil {
		t.Fatal(err)
	}
	return id
}

// bindRow inserts a role_bindings row as the admin role (any role, revoked or not); it returns the binding id.
func (fx *pgFixture) bindRow(t *testing.T, tenant, subjectKind, subject, role, group string, revoked bool) string {
	t.Helper()
	id := newID(t)
	if _, err := fx.admin.Exec(`INSERT INTO role_bindings (id, tenant_id, subject_kind, subject_id, role, scope_kind, scope_group_id, created_by)
		VALUES ($1, $2, $3, $4, $5, 'agent_set', $6, $7)`, id, tenant, subjectKind, subject, role, group, newID(t)); err != nil {
		t.Fatal(err)
	}
	if revoked {
		if _, err := fx.admin.Exec(`UPDATE role_bindings SET revoked_by = $2, revoked_at = now() WHERE id = $1`, id, newID(t)); err != nil {
			t.Fatal(err)
		}
	}
	return id
}

// caller is a context whose bridge Actor is principal acting in role with the session subject.
func caller(principal, role, subject string) context.Context {
	return WithActor(context.Background(), Actor{PrincipalID: principal, Role: role, Subject: subject})
}

// covers runs Covers in a tenant-bound tenancy_app transaction.
func (fx *pgFixture) covers(t *testing.T, ctx context.Context, tenant, principal, role string, owners ...string) bool {
	t.Helper()
	ok, err := fx.coversErr(t, ctx, tenant, principal, role, owners...)
	if err != nil {
		t.Fatalf("Covers: %v", err)
	}
	return ok
}

func (fx *pgFixture) coversErr(t *testing.T, ctx context.Context, tenant, principal, role string, owners ...string) (bool, error) {
	t.Helper()
	ctx, err := tenancy.WithTenant(ctx, tenant)
	if err != nil {
		t.Fatal(err)
	}
	tx, err := fx.app.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	if err := tenancy.BindTx(ctx, tx); err != nil {
		t.Fatal(err)
	}
	return Covers(ctx, tx, tenant, principal, role, owners)
}

// TestCoversSponsorSelf (F19): the caller's login principal is the sponsor: covered with no binding and no SCIM row.
func TestCoversSponsorSelf(t *testing.T) {
	fx := mustFixture(t)
	login := newID(t)
	if !fx.covers(t, context.Background(), itTenantA, login, "agent-owner", login) {
		t.Fatal("the sponsor does not cover its own agent")
	}
	if fx.covers(t, context.Background(), itTenantA, login, "agent-owner", newID(t)) {
		t.Fatal("a caller covers an agent it does not sponsor")
	}
}

// TestCoversSCIMSelf: the session's subject resolves to the active SCIM user that sponsors the agent.
func TestCoversSCIMSelf(t *testing.T) {
	fx := mustFixture(t)
	login, subject := newID(t), "sub-self-"+newID(t)
	user := fx.scimUser(t, itTenantA, subject, true)
	if !fx.covers(t, caller(login, "agent-owner", subject), itTenantA, login, "agent-owner", user) {
		t.Fatal("the caller's SCIM user does not cover the agent it sponsors")
	}
	if fx.covers(t, context.Background(), itTenantA, login, "agent-owner", user) {
		t.Fatal("covered without the session subject")
	}
}

// TestCoversPrincipalBinding: the subject is the caller's SCIM user and the owner's group is the scope.
func TestCoversPrincipalBinding(t *testing.T) {
	fx := mustFixture(t)
	login, subject, sponsor := newID(t), "sub-pb-"+newID(t), newID(t)
	user := fx.scimUser(t, itTenantA, subject, true)
	group := fx.scimGroup(t, itTenantA, true, sponsor)
	fx.bindRow(t, itTenantA, "principal", user, "agent-owner", group, false)
	if !fx.covers(t, caller(login, "agent-owner", subject), itTenantA, login, "agent-owner", sponsor) {
		t.Fatal("a principal binding does not cover its agent set")
	}
	if fx.covers(t, context.Background(), itTenantA, login, "agent-owner", sponsor) {
		t.Fatal("covered without the session subject")
	}
}

// TestCoversGroupSubject (F16): covered through a group the caller's SCIM user is a member of; not through a
// group it is not in; not through a group whose members hold the caller's login principal id.
func TestCoversGroupSubject(t *testing.T) {
	fx := mustFixture(t)
	login, subject := newID(t), "sub-gs-"+newID(t)
	user := fx.scimUser(t, itTenantA, subject, true)
	other := fx.scimUser(t, itTenantA, "sub-gs-other-"+newID(t), true)
	member, outsider, loginMember := newID(t), newID(t), newID(t)
	fx.bindRow(t, itTenantA, "group", fx.scimGroup(t, itTenantA, true, other, user), "agent-owner", fx.scimGroup(t, itTenantA, true, member), false)
	fx.bindRow(t, itTenantA, "group", fx.scimGroup(t, itTenantA, true, other), "agent-owner", fx.scimGroup(t, itTenantA, true, outsider), false)
	fx.bindRow(t, itTenantA, "group", fx.scimGroup(t, itTenantA, true, login), "agent-owner", fx.scimGroup(t, itTenantA, true, loginMember), false)
	ctx := caller(login, "agent-owner", subject)
	if !fx.covers(t, ctx, itTenantA, login, "agent-owner", member) {
		t.Fatal("a group subject holding the caller's SCIM user does not cover")
	}
	if fx.covers(t, ctx, itTenantA, login, "agent-owner", outsider) {
		t.Fatal("a group subject the caller is not in covers")
	}
	if fx.covers(t, ctx, itTenantA, login, "agent-owner", loginMember) {
		t.Fatal("a group whose members hold the caller's login id makes the login a subject")
	}
}

// TestCoversOtherSet (F17): an owner outside every bound set is not covered.
func TestCoversOtherSet(t *testing.T) {
	fx := mustFixture(t)
	login, subject, sponsor := newID(t), "sub-os-"+newID(t), newID(t)
	user := fx.scimUser(t, itTenantA, subject, true)
	fx.bindRow(t, itTenantA, "principal", user, "agent-owner", fx.scimGroup(t, itTenantA, true, sponsor), false)
	if fx.covers(t, caller(login, "agent-owner", subject), itTenantA, login, "agent-owner", newID(t)) {
		t.Fatal("an owner outside every bound set is covered")
	}
}

// TestCoversEveryOwner: two owners, one covered: not covered.
func TestCoversEveryOwner(t *testing.T) {
	fx := mustFixture(t)
	login, subject, sponsor := newID(t), "sub-eo-"+newID(t), newID(t)
	user := fx.scimUser(t, itTenantA, subject, true)
	fx.bindRow(t, itTenantA, "principal", user, "agent-owner", fx.scimGroup(t, itTenantA, true, sponsor), false)
	ctx := caller(login, "agent-owner", subject)
	if !fx.covers(t, ctx, itTenantA, login, "agent-owner", sponsor, login) {
		t.Fatal("two covered owners are not covered")
	}
	if fx.covers(t, ctx, itTenantA, login, "agent-owner", sponsor, newID(t)) {
		t.Fatal("one uncovered owner of two is covered")
	}
}

// TestCoversRevokedBinding (F15): a revoked binding covers nothing.
func TestCoversRevokedBinding(t *testing.T) {
	fx := mustFixture(t)
	login, subject, sponsor := newID(t), "sub-rb-"+newID(t), newID(t)
	user := fx.scimUser(t, itTenantA, subject, true)
	fx.bindRow(t, itTenantA, "principal", user, "agent-owner", fx.scimGroup(t, itTenantA, true, sponsor), true)
	if fx.covers(t, caller(login, "agent-owner", subject), itTenantA, login, "agent-owner", sponsor) {
		t.Fatal("a revoked binding covers")
	}
}

// TestCoversInactiveOwnerGroup (F15): an inactive owner group covers nothing; nor does a binding through an
// inactive subject group or an inactive subject user.
func TestCoversInactiveOwnerGroup(t *testing.T) {
	fx := mustFixture(t)
	login, subject := newID(t), "sub-ig-"+newID(t)
	user := fx.scimUser(t, itTenantA, subject, true)
	ctx := caller(login, "agent-owner", subject)
	inactiveOwner, inactiveSubjectGroup := newID(t), newID(t)
	fx.bindRow(t, itTenantA, "principal", user, "agent-owner", fx.scimGroup(t, itTenantA, false, inactiveOwner), false)
	fx.bindRow(t, itTenantA, "group", fx.scimGroup(t, itTenantA, false, user), "agent-owner", fx.scimGroup(t, itTenantA, true, inactiveSubjectGroup), false)
	if fx.covers(t, ctx, itTenantA, login, "agent-owner", inactiveOwner) {
		t.Fatal("an inactive owner group covers")
	}
	if fx.covers(t, ctx, itTenantA, login, "agent-owner", inactiveSubjectGroup) {
		t.Fatal("an inactive subject group covers")
	}
	// An inactive subject user: its login's subject resolves to no SCIM user.
	login2, subject2, sponsor2 := newID(t), "sub-ig2-"+newID(t), newID(t)
	inactiveUser := fx.scimUser(t, itTenantA, subject2, false)
	fx.bindRow(t, itTenantA, "principal", inactiveUser, "agent-owner", fx.scimGroup(t, itTenantA, true, sponsor2), false)
	if fx.covers(t, caller(login2, "agent-owner", subject2), itTenantA, login2, "agent-owner", sponsor2) {
		t.Fatal("an inactive subject user covers")
	}
}

// TestCoversRoleMustMatch (F15): a binding row with role operator does not cover an agent-owner caller.
func TestCoversRoleMustMatch(t *testing.T) {
	fx := mustFixture(t)
	login, subject, sponsor := newID(t), "sub-rm-"+newID(t), newID(t)
	user := fx.scimUser(t, itTenantA, subject, true)
	fx.bindRow(t, itTenantA, "principal", user, "operator", fx.scimGroup(t, itTenantA, true, sponsor), false)
	if fx.covers(t, caller(login, "agent-owner", subject), itTenantA, login, "agent-owner", sponsor) {
		t.Fatal("an operator binding covers an agent-owner")
	}
}

// TestCoversRefusesUnbindableRole (F14): an operator caller with an operator binding row is not covered.
func TestCoversRefusesUnbindableRole(t *testing.T) {
	fx := mustFixture(t)
	login, subject, sponsor := newID(t), "sub-ur-"+newID(t), newID(t)
	user := fx.scimUser(t, itTenantA, subject, true)
	fx.bindRow(t, itTenantA, "principal", user, "operator", fx.scimGroup(t, itTenantA, true, sponsor), false)
	if fx.covers(t, caller(login, "operator", subject), itTenantA, login, "operator", sponsor) {
		t.Fatal("Covers answers for a role no binding may name")
	}
}

// TestCoversSubjectMustMatchExternalID (F18): a SCIM user whose external_id is not the session's subject, with a
// unique user name, that sponsors the agent and is a binding subject, never covers the caller.
func TestCoversSubjectMustMatchExternalID(t *testing.T) {
	fx := mustFixture(t)
	login, subject, sponsor := newID(t), "sub-ext-"+newID(t), newID(t)
	stranger := fx.scimUser(t, itTenantA, "ext-other-"+newID(t), true)
	fx.bindRow(t, itTenantA, "principal", stranger, "agent-owner", fx.scimGroup(t, itTenantA, true, sponsor), false)
	ctx := caller(login, "agent-owner", subject)
	if fx.covers(t, ctx, itTenantA, login, "agent-owner", stranger) {
		t.Fatal("a SCIM user that is not the session's subject is the caller's self")
	}
	if fx.covers(t, ctx, itTenantA, login, "agent-owner", sponsor) {
		t.Fatal("a binding of another SCIM user covers the caller")
	}
}

// TestCoversDeactivatedSCIMUser (F18): an inactive SCIM user is not the caller.
func TestCoversDeactivatedSCIMUser(t *testing.T) {
	fx := mustFixture(t)
	login, subject := newID(t), "sub-de-"+newID(t)
	user := fx.scimUser(t, itTenantA, subject, false)
	if fx.covers(t, caller(login, "agent-owner", subject), itTenantA, login, "agent-owner", user) {
		t.Fatal("a deactivated SCIM user covers the agent it sponsors")
	}
}

// TestCoversActorMustMatch (F18): the context's Actor names another principal, so its subject is ignored.
func TestCoversActorMustMatch(t *testing.T) {
	fx := mustFixture(t)
	login, subject := newID(t), "sub-am-"+newID(t)
	user := fx.scimUser(t, itTenantA, subject, true)
	if fx.covers(t, caller(newID(t), "agent-owner", subject), itTenantA, login, "agent-owner", user) {
		t.Fatal("another principal's subject resolved the caller's SCIM self")
	}
	if !fx.covers(t, caller(login, "agent-owner", subject), itTenantA, login, "agent-owner", user) {
		t.Fatal("the caller's own subject does not resolve")
	}
}

// TestCoversTenantIsolation: a binding, users and groups of tenant B never cover in tenant A.
func TestCoversTenantIsolation(t *testing.T) {
	fx := mustFixture(t)
	login, subject, sponsor := newID(t), "sub-ti-"+newID(t), newID(t)
	userB := fx.scimUser(t, itTenantB, subject, true)
	fx.bindRow(t, itTenantB, "principal", userB, "agent-owner", fx.scimGroup(t, itTenantB, true, sponsor), false)
	ctx := caller(login, "agent-owner", subject)
	if !fx.covers(t, ctx, itTenantB, login, "agent-owner", sponsor) {
		t.Fatal("the tenant B binding does not cover in tenant B")
	}
	if fx.covers(t, ctx, itTenantA, login, "agent-owner", sponsor) || fx.covers(t, ctx, itTenantA, login, "agent-owner", userB) {
		t.Fatal("tenant B's binding or SCIM user covers in tenant A")
	}
}

// TestCoversQueryErrorReturned (F29): on a transaction already aborted by a failing statement, Covers returns a
// non-nil error and false.
func TestCoversQueryErrorReturned(t *testing.T) {
	fx := mustFixture(t)
	ctx, err := tenancy.WithTenant(context.Background(), itTenantA)
	if err != nil {
		t.Fatal(err)
	}
	tx, err := fx.app.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	if err := tenancy.BindTx(ctx, tx); err != nil {
		t.Fatal(err)
	}
	var one int
	if err := tx.QueryRowContext(ctx, `SELECT 1/0`).Scan(&one); err == nil {
		t.Fatal("SELECT 1/0 succeeded")
	}
	login := newID(t)
	covered, err := Covers(ctx, tx, itTenantA, login, "agent-owner", []string{login})
	if err == nil || covered {
		t.Fatalf("Covers on an aborted transaction = %v, %v; want false and an error", covered, err)
	}
}
