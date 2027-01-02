//go:build integration

package setup

// Console P0-5: PostgresStore against Postgres 18.6 as tenancy_app, on a database migrated by the embedded
// runner (shared 0033). Fixture pattern of internal/shared/rbac/rolemap/store_integration_test.go; every wait is
// bounded (container start 90 s, ping 20 s, each test's context 60 s).

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net"
	"net/url"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/pingalert/agent-guard/internal/shared/migrate"
	"github.com/pingalert/agent-guard/internal/shared/rbac/rolemap"
	"github.com/pingalert/agent-guard/internal/shared/tenancy"
	"github.com/pingalert/agent-guard/internal/shared/types"
	"github.com/lib/pq"
	"github.com/testcontainers/testcontainers-go"
	"github.com/testcontainers/testcontainers-go/wait"
)

const postgresImage = "docker.io/library/postgres:18.6@sha256:4ef4dbc939d61acea57712655ddb4b4ab27419c913f94cca0cd57cb3ea3c2280"

type pgFixture struct {
	admin     *sql.DB
	app       *sql.DB
	container testcontainers.Container
}

var (
	fixtureOnce sync.Once
	pgfx        *pgFixture
	fixtureErr  error
)

func TestMain(m *testing.M) {
	code := m.Run()
	if pgfx != nil {
		if pgfx.app != nil {
			_ = pgfx.app.Close()
		}
		if pgfx.admin != nil {
			_ = pgfx.admin.Close()
		}
		if pgfx.container != nil {
			_ = pgfx.container.Terminate(context.Background())
		}
	}
	os.Exit(code)
}

func mustPG(t *testing.T) *pgFixture {
	t.Helper()
	fixtureOnce.Do(func() { pgfx, fixtureErr = startFixture() })
	if fixtureErr != nil {
		t.Fatal(fixtureErr)
	}
	return pgfx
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
		Env:        map[string]string{"POSTGRES_USER": "postgres", "POSTGRES_PASSWORD": password, "POSTGRES_DB": "setup"},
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
	if fx.admin, err = sql.Open("postgres", postgresDSN(host, mapped.Port(), "postgres", password, "setup")); err != nil {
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
	if _, err = fx.admin.Exec("GRANT CONNECT ON DATABASE setup TO tenancy_app"); err != nil {
		return fx, err
	}
	if fx.app, err = sql.Open("postgres", postgresDSN(host, mapped.Port(), "tenancy_app", appPassword, "setup")); err != nil {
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

func pqCode(err error) string {
	var pe *pq.Error
	if errors.As(err, &pe) {
		return string(pe.Code)
	}
	return ""
}

func (fx *pgFixture) count(t *testing.T, query string, args ...any) int {
	t.Helper()
	var n int
	if err := fx.admin.QueryRow(query, args...).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

// pgService is the service over PostgresStore and a rolemap.Cache over rolemap.PostgresStore, as control-api composes
// it.
type pgService struct {
	svc   *Service
	roles *rolemap.Cache
	store *PostgresStore
}

func newPGService(t *testing.T, fx *pgFixture, licensed bool) pgService {
	t.Helper()
	// A frozen cache clock: an entry never expires, so only the save's invalidation refreshes it.
	frozen := time.Now()
	roles := rolemap.NewCache(rolemap.NewPostgresStore(fx.app, bootGroup), bootGroup, rolemap.CacheTTL, func() time.Time { return frozen })
	store := NewPostgresStore(fx.app, roles)
	return pgService{svc: NewService(Config{Store: store, BootstrapGroup: bootGroup, Licensed: func() bool { return licensed },
		SCIMEnabled: func() bool { return true }}),
		roles: roles, store: store}
}

func actorCtx(t *testing.T, tenant, principal string) context.Context {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	t.Cleanup(cancel)
	ctx, err := tenancy.WithTenant(ctx, tenant)
	if err != nil {
		t.Fatal(err)
	}
	a := bootAdmin
	a.PrincipalID = principal
	return WithActor(ctx, a)
}

func (fx *pgFixture) seedUser(t *testing.T, tenant string) {
	t.Helper()
	if _, err := fx.admin.Exec(`INSERT INTO principals (id, tenant_id, external_id, kind, user_name, display_name, active) VALUES ($1, $2, $3, 'user', $4, $5, true)`,
		newID(t), tenant, "ext-"+newID(t), "placeholder-user", "Placeholder User"); err != nil {
		t.Fatal(err)
	}
}

func setupDone(t *testing.T, ctx context.Context, svc *Service, base int64) {
	t.Helper()
	done := StatusDone
	for _, step := range []string{StepIdentity, StepSCIM, StepOptional} {
		if _, err := svc.MarkStep(ctx, step, StepInput{Status: &done}); err != nil {
			t.Fatalf("mark %s: %v", step, err)
		}
	}
	if _, err := svc.SaveRoleMapping(ctx, RoleMappingInput{Document: &rolemap.Document{Groups: goodGroups()}, BaseRevision: &base}); err != nil {
		t.Fatalf("save: %v", err)
	}
}

// TestPostgresSetupLifecycle: open by default; the scim step reads principals of the tenant only (two tenants); the
// save writes a source 'setup' revision and its audit row; finish freezes the row; tenant B stays open; every write
// is audited with the principal digest, never the principal id.
func TestPostgresSetupLifecycle(t *testing.T) {
	fx := mustPG(t)
	p := newPGService(t, fx, true)
	a, b, principal := newID(t), newID(t), newID(t)
	ctxA, ctxB := actorCtx(t, a, principal), actorCtx(t, b, principal)
	for _, tenant := range []string{a, b} {
		if ok, err := p.roles.SeedIfEmpty(ctxA, tenant, rolemap.Document{Groups: map[string]string{"ops": "operator"}}); !ok || err != nil {
			t.Fatalf("seed %s: %v %v", tenant, ok, err)
		}
	}
	if open, err := OpenFunc(p.store)(ctxA, a); !open || err != nil {
		t.Fatalf("fresh tenant open %v %v", open, err)
	}
	done := StatusDone
	fx.seedUser(t, a)
	if _, err := p.svc.MarkStep(ctxB, StepSCIM, StepInput{Status: &done}); !errors.Is(err, ErrNotReady) {
		t.Fatalf("tenant B scim with tenant A's user: %v, want not ready", err)
	}
	// Fill the role cache with the seed, so a save that did not invalidate it would keep resolving the seed.
	if _, ok, err := p.roles.Resolve(ctxA, a, []string{"change-approvers"}); ok || err != nil {
		t.Fatalf("resolve before save: %v %v", ok, err)
	}
	setupDone(t, ctxA, p.svc, 1)
	if n := fx.count(t, `SELECT count(*) FROM role_mappings WHERE tenant_id = $1 AND source = 'setup' AND revision = 2 AND created_by = $2`, a, principal); n != 1 {
		t.Fatalf("%d setup revisions, want 1", n)
	}
	if role, ok, err := p.roles.Resolve(ctxA, a, []string{"change-approvers"}); !ok || err != nil || role != "change-approver" {
		t.Fatalf("role cache not invalidated by the save: %q %v %v", role, ok, err)
	}
	v, err := p.svc.Finish(ctxA)
	if err != nil || v.Open || v.FinishedBy == nil || *v.FinishedBy != principal || v.Steps[StepLicence].Status != StatusDone {
		t.Fatalf("finish: %+v %v", v, err)
	}
	if open, err := OpenFunc(p.store)(ctxA, a); open || err != nil {
		t.Fatalf("finished tenant open %v %v", open, err)
	}
	if open, err := OpenFunc(p.store)(ctxB, b); !open || err != nil {
		t.Fatalf("tenant B open %v %v", open, err)
	}
	base := int64(2)
	if _, err := p.svc.SaveRoleMapping(ctxA, RoleMappingInput{Document: &rolemap.Document{Groups: goodGroups()}, BaseRevision: &base}); !errors.Is(err, ErrFinished) {
		t.Fatalf("save after finish: %v", err)
	}
	if _, err := p.svc.Finish(ctxA); !errors.Is(err, ErrFinished) {
		t.Fatalf("second finish: %v", err)
	}
	digest := auditActor(a, principal)
	for action, want := range map[string]int{"setup.step_marked": 3, "setup.role_mapping_saved": 1, "setup.finished": 1} {
		if n := fx.count(t, `SELECT count(*) FROM audit_events WHERE tenant_id = $1 AND action = $2 AND actor = $3 AND resource = 'setup'`, a, action, digest); n != want {
			t.Fatalf("%s audit rows %d, want %d", action, n, want)
		}
	}
	if n := fx.count(t, `SELECT count(*) FROM audit_events WHERE tenant_id = $1 AND (actor LIKE '%' || $2 || '%' OR payload_redacted::text LIKE '%' || $2 || '%')`, a, principal); n != 0 {
		t.Fatalf("%d audit rows carry the principal id", n)
	}
	if n := fx.count(t, `SELECT count(*) FROM setup_state WHERE tenant_id = $1`, b); n != 0 {
		t.Fatalf("tenant B has a setup row before writing: %d", n)
	}
}

// TestPostgresSetupGuards: as tenancy_app, a finished row never changes and no setup revision lands after finish
// (the database guard, past the service); tenant B's rows are invisible to tenant A.
func TestPostgresSetupGuards(t *testing.T) {
	fx := mustPG(t)
	p := newPGService(t, fx, true)
	a, b, principal := newID(t), newID(t), newID(t)
	ctxA := actorCtx(t, a, principal)
	if ok, err := p.roles.SeedIfEmpty(ctxA, a, rolemap.Document{Groups: map[string]string{"ops": "operator"}}); !ok || err != nil {
		t.Fatalf("seed: %v %v", ok, err)
	}
	fx.seedUser(t, a)
	setupDone(t, ctxA, p.svc, 1)
	if _, err := p.svc.Finish(ctxA); err != nil {
		t.Fatal(err)
	}
	appTx := func(tenant string, fn func(ctx context.Context, tx *sql.Tx) error) error {
		ctx := actorCtx(t, tenant, principal)
		tx, err := fx.app.BeginTx(ctx, nil)
		if err != nil {
			return err
		}
		defer func() { _ = tx.Rollback() }()
		if err = tenancy.BindTx(ctx, tx); err != nil {
			return err
		}
		if err = fn(ctx, tx); err != nil {
			return err
		}
		return tx.Commit()
	}
	if err := appTx(a, func(ctx context.Context, tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, `UPDATE setup_state SET steps = '{}'::jsonb, finished_at = NULL, finished_by = NULL WHERE tenant_id = $1`, a)
		return err
	}); pqCode(err) != "42501" {
		t.Fatalf("reopen a finished setup: %v, want 42501", err)
	}
	// Past the service: the rolemap store's own append with source 'setup' meets the guard (mapped to unavailable).
	if _, err := p.roles.Append(ctxA, a, rolemap.Document{Groups: goodGroups()}, rolemap.SourceSetup, nil, &principal, 2); err == nil {
		t.Fatal("a setup revision after finish was stored")
	}
	if _, err := fx.admin.Exec(`INSERT INTO role_mappings (tenant_id, revision, document, digest, source, created_by) VALUES ($1, 3, '{"groups":{}}', $2, 'setup', $3)`,
		a, strings.Repeat("a", 64), principal); pqCode(err) != "42501" {
		t.Fatalf("superuser setup revision after finish: %v, want 42501", err)
	}
	if n := fx.count(t, `SELECT count(*) FROM role_mappings WHERE tenant_id = $1`, a); n != 2 {
		t.Fatalf("%d role_mappings rows after the refused appends, want 2", n)
	}
	var seen int
	if err := appTx(b, func(ctx context.Context, tx *sql.Tx) error {
		return tx.QueryRowContext(ctx, `SELECT count(*) FROM setup_state`).Scan(&seen)
	}); err != nil || seen != 0 {
		t.Fatalf("tenant B sees %d setup rows (%v)", seen, err)
	}
	// A setup revision for an open tenant (no row yet, or an open row) passes the guard.
	if ok, err := p.roles.SeedIfEmpty(ctxA, b, rolemap.Document{Groups: map[string]string{"ops": "operator"}}); !ok || err != nil {
		t.Fatalf("seed B: %v %v", ok, err)
	}
	if _, err := p.roles.Append(actorCtx(t, b, principal), b, rolemap.Document{Groups: goodGroups()}, rolemap.SourceSetup, nil, &principal, 1); err != nil {
		t.Fatalf("setup revision for an open tenant: %v", err)
	}

	// A writer outside the service waits for a finish in flight (the guard reads the setup row FOR SHARE)
	// and is refused once it commits.
	c := newID(t)
	ctxC := actorCtx(t, c, principal)
	if ok, err := p.roles.SeedIfEmpty(ctxC, c, rolemap.Document{Groups: map[string]string{"ops": "operator"}}); !ok || err != nil {
		t.Fatalf("seed C: %v %v", ok, err)
	}
	done := StatusDone
	if _, err := p.svc.MarkStep(ctxC, StepIdentity, StepInput{Status: &done}); err != nil {
		t.Fatal(err)
	}
	holder, err := fx.admin.BeginTx(ctxC, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = holder.Rollback() }()
	if _, err := holder.ExecContext(ctxC, `UPDATE setup_state SET finished_at = now(), finished_by = $2 WHERE tenant_id = $1`, c, principal); err != nil {
		t.Fatal(err)
	}
	outside := make(chan error, 1)
	go func() {
		_, err := p.roles.Append(ctxC, c, rolemap.Document{Groups: goodGroups()}, rolemap.SourceSetup, nil, &principal, 1)
		outside <- err
	}()
	select {
	case err := <-outside:
		t.Fatalf("setup revision did not wait for the finish in flight: %v", err)
	case <-time.After(500 * time.Millisecond):
	}
	if err := holder.Commit(); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-outside:
		if err == nil {
			t.Fatal("setup revision stored after the finish committed")
		}
	case <-time.After(30 * time.Second):
		t.Fatal("setup revision still waiting 30 s after the finish committed")
	}
}

// TestPostgresWriteRollsBackOnAuditFailure: a save and a finish whose audit row fails after the role
// mapping was appended commit nothing (no revision, no setup change, no audit row); the retry succeeds.
func TestPostgresWriteRollsBackOnAuditFailure(t *testing.T) {
	fx := mustPG(t)
	p := newPGService(t, fx, true)
	a, principal := newID(t), newID(t)
	ctx := actorCtx(t, a, principal)
	if ok, err := p.roles.SeedIfEmpty(ctx, a, rolemap.Document{Groups: map[string]string{"ops": "operator"}}); !ok || err != nil {
		t.Fatalf("seed: %v %v", ok, err)
	}
	fx.seedUser(t, a)
	done, skipped := StatusDone, StatusSkipped
	for _, step := range []string{StepIdentity, StepSCIM} {
		if _, err := p.svc.MarkStep(ctx, step, StepInput{Status: &done}); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := p.svc.MarkStep(ctx, StepOptional, StepInput{Status: &skipped}); err != nil {
		t.Fatal(err)
	}
	audits := func() int {
		return fx.count(t, `SELECT count(*) FROM audit_events WHERE tenant_id = $1 AND resource = 'setup'`, a)
	}
	before := audits()
	p.store.failAudit = errors.New("placeholder audit down")
	base := int64(1)
	if _, err := p.svc.SaveRoleMapping(ctx, RoleMappingInput{Document: &rolemap.Document{Groups: goodGroups()}, BaseRevision: &base}); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("save with the audit down: %v", err)
	}
	if n := fx.count(t, `SELECT count(*) FROM role_mappings WHERE tenant_id = $1`, a); n != 1 {
		t.Fatalf("revision stored although the audit failed: %d rows", n)
	}
	if n := fx.count(t, `SELECT count(*) FROM setup_state WHERE tenant_id = $1 AND steps->'role_mapping'->>'status' = 'pending'`, a); n != 1 || audits() != before {
		t.Fatalf("setup changed or audited although the audit failed: pending rows %d, audit rows %d (was %d)", n, audits(), before)
	}
	p.store.failAudit = nil
	if _, err := p.svc.SaveRoleMapping(ctx, RoleMappingInput{Document: &rolemap.Document{Groups: goodGroups()}, BaseRevision: &base}); err != nil {
		t.Fatalf("save retry: %v", err)
	}
	p.store.failAudit = errors.New("placeholder audit down")
	if _, err := p.svc.Finish(ctx); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("finish with the audit down: %v", err)
	}
	if open, err := OpenFunc(p.store)(ctx, a); !open || err != nil {
		t.Fatalf("finish committed although the audit failed: open %v (%v)", open, err)
	}
	p.store.failAudit = nil
	if v, err := p.svc.Finish(ctx); err != nil || v.Open {
		t.Fatalf("finish retry: %+v %v", v, err)
	}
}

// TestPostgresSetupSuperseded: once a change_request revision exists, the setup save is 409
// setup_superseded, the rolemap store's own setup append is refused by the guard, role_mapping reads done and finish
// succeeds.
func TestPostgresSetupSuperseded(t *testing.T) {
	fx := mustPG(t)
	p := newPGService(t, fx, true)
	a, principal, change := newID(t), newID(t), newID(t)
	ctx := actorCtx(t, a, principal)
	if ok, err := p.roles.SeedIfEmpty(ctx, a, rolemap.Document{Groups: map[string]string{"ops": "operator"}}); !ok || err != nil {
		t.Fatalf("seed: %v %v", ok, err)
	}
	// The fixture revision skips 0031's and governance 0054's triggers (superuser, session_replication_role replica).
	fixture, err := fx.admin.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := fixture.ExecContext(ctx, `SET LOCAL session_replication_role = replica`); err != nil {
		t.Fatal(err)
	}
	if _, err := fixture.ExecContext(ctx, `INSERT INTO role_mappings (tenant_id, revision, document, digest, source, change_id, created_by)
		VALUES ($1, 2, '{"groups":{"approvers":"change-approver","ops":"operator"},"precedence":[]}', $2, 'change_request', $3, $4)`,
		a, strings.Repeat("a", 64), change, principal); err != nil {
		t.Fatal(err)
	}
	if err := fixture.Commit(); err != nil {
		t.Fatal(err)
	}
	v, err := p.svc.Get(ctx)
	if err != nil || v.Steps[StepRoleMapping].Status != StatusDone {
		t.Fatalf("role_mapping after a change request: %+v %v", v.Steps[StepRoleMapping], err)
	}
	base := int64(2)
	if _, err := p.svc.SaveRoleMapping(ctx, RoleMappingInput{Document: &rolemap.Document{Groups: goodGroups()}, BaseRevision: &base}); !errors.Is(err, ErrSuperseded) {
		t.Fatalf("save after a change request: %v, want ErrSuperseded", err)
	}
	if _, err := p.roles.Append(ctx, a, rolemap.Document{Groups: goodGroups()}, rolemap.SourceSetup, nil, &principal, 2); err == nil {
		t.Fatal("the guard let a setup revision follow a change request")
	}
	fx.seedUser(t, a)
	done, skipped := StatusDone, StatusSkipped
	for _, st := range []struct{ step, status string }{{StepIdentity, done}, {StepSCIM, done}, {StepOptional, skipped}} {
		status := st.status
		if _, err := p.svc.MarkStep(ctx, st.step, StepInput{Status: &status}); err != nil {
			t.Fatal(err)
		}
	}
	if v, err := p.svc.Finish(ctx); err != nil || v.Open || v.Steps[StepRoleMapping].At == nil {
		t.Fatalf("finish after a change request: %+v %v", v, err)
	}
	if n := fx.count(t, `SELECT count(*) FROM role_mappings WHERE tenant_id = $1`, a); n != 2 {
		t.Fatalf("%d role_mappings rows, want seed and change request", n)
	}
}

// TestPostgresFinishSerializesWithSave: a save and a finish racing on one tenant end in one of the two orders the
// row lock allows; a save that lost is refused as setup_finished and stores nothing.
func TestPostgresFinishSerializesWithSave(t *testing.T) {
	fx := mustPG(t)
	for round := 0; round < 8; round++ {
		p := newPGService(t, fx, true)
		a, principal := newID(t), newID(t)
		ctx := actorCtx(t, a, principal)
		if ok, err := p.roles.SeedIfEmpty(ctx, a, rolemap.Document{Groups: map[string]string{"ops": "operator"}}); !ok || err != nil {
			t.Fatalf("seed: %v %v", ok, err)
		}
		fx.seedUser(t, a)
		setupDone(t, ctx, p.svc, 1)
		var wg sync.WaitGroup
		var saveErr, finishErr error
		base := int64(2)
		wg.Add(2)
		go func() {
			defer wg.Done()
			_, saveErr = p.svc.SaveRoleMapping(ctx, RoleMappingInput{Document: &rolemap.Document{Groups: goodGroups()}, BaseRevision: &base})
		}()
		go func() { defer wg.Done(); _, finishErr = p.svc.Finish(ctx) }()
		wg.Wait()
		if finishErr != nil {
			t.Fatalf("round %d finish: %v", round, finishErr)
		}
		rows := fx.count(t, `SELECT count(*) FROM role_mappings WHERE tenant_id = $1`, a)
		switch {
		case saveErr == nil && rows == 3:
		case errors.Is(saveErr, ErrFinished) && rows == 2:
		default:
			t.Fatalf("round %d: save %v with %d rows", round, saveErr, rows)
		}
	}
}

// TestPostgresSaveWaitsForFinishLock (plan step 3): a save waits for the setup row lock a finish holds, then sees the
// finish and answers setup_finished, not an outage, and stores nothing.
func TestPostgresSaveWaitsForFinishLock(t *testing.T) {
	fx := mustPG(t)
	p := newPGService(t, fx, true)
	a, principal := newID(t), newID(t)
	ctx := actorCtx(t, a, principal)
	if ok, err := p.roles.SeedIfEmpty(ctx, a, rolemap.Document{Groups: map[string]string{"ops": "operator"}}); !ok || err != nil {
		t.Fatalf("seed: %v %v", ok, err)
	}
	done := StatusDone
	if _, err := p.svc.MarkStep(ctx, StepIdentity, StepInput{Status: &done}); err != nil {
		t.Fatal(err)
	}
	holder, err := fx.admin.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = holder.Rollback() }()
	if _, err := holder.ExecContext(ctx, `SELECT 1 FROM setup_state WHERE tenant_id = $1 FOR UPDATE`, a); err != nil {
		t.Fatal(err)
	}
	result := make(chan error, 1)
	go func() {
		base := int64(1)
		_, err := p.svc.SaveRoleMapping(ctx, RoleMappingInput{Document: &rolemap.Document{Groups: goodGroups()}, BaseRevision: &base})
		result <- err
	}()
	select {
	case err := <-result:
		t.Fatalf("save did not wait for the setup row lock: %v", err)
	case <-time.After(500 * time.Millisecond):
	}
	if _, err := holder.ExecContext(ctx, `UPDATE setup_state SET finished_at = now(), finished_by = $2 WHERE tenant_id = $1`, a, principal); err != nil {
		t.Fatal(err)
	}
	if err := holder.Commit(); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-result:
		if !errors.Is(err, ErrFinished) {
			t.Fatalf("save after a concurrent finish: %v, want ErrFinished", err)
		}
	case <-time.After(30 * time.Second):
		t.Fatal("save still waiting 30 s after the finish committed")
	}
	if n := fx.count(t, `SELECT count(*) FROM role_mappings WHERE tenant_id = $1`, a); n != 1 {
		t.Fatalf("%d role_mappings rows, want the seed only", n)
	}
}

// TestChangePayloadBytesMatchesPostgres (Review Focus 5): the Go size of the role_mapping change payload is
// octet_length(payload::text) of the jsonb Postgres stores, for quotes, backslashes, multi-byte names and empty
// precedence; and the exact-bound document is 16384 bytes in Postgres too.
func TestChangePayloadBytesMatchesPostgres(t *testing.T) {
	fx := mustPG(t)
	docs := []rolemap.Document{
		{Groups: map[string]string{"a": "admin", "c": "change-approver"}},
		{Groups: map[string]string{`q"uote`: "admin", `back\slash`: "change-approver", "naïve-grüppe": "auditor"}, Precedence: []string{"admin", "auditor"}},
		{Groups: sizedGroups(t, MaxChangePayloadBytes, 1)},
		{Groups: sizedGroups(t, MaxChangePayloadBytes+1, 1)},
	}
	for i, doc := range docs {
		if doc.Precedence == nil {
			doc.Precedence = []string{}
		}
		raw, err := json.Marshal(doc)
		if err != nil {
			t.Fatal(err)
		}
		for _, revision := range []int64{1, 9, 12345} {
			var n int
			if err := fx.admin.QueryRow(`SELECT octet_length(jsonb_build_object('document', $1::jsonb, 'base_revision', $2::bigint)::text)`, string(raw), revision).Scan(&n); err != nil {
				t.Fatal(err)
			}
			if got := ChangePayloadBytes(doc, revision); got != n {
				t.Fatalf("doc %d revision %d: Go %d, Postgres %d", i, revision, got, n)
			}
		}
	}
}
