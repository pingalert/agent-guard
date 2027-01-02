package migrate

import (
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"fmt"
	"io/fs"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"testing/fstest"
	"time"

	_ "github.com/lib/pq"
	"github.com/testcontainers/testcontainers-go"
	"github.com/testcontainers/testcontainers-go/wait"
)

func TestMigrationManifestRejectsDuplicateVersion(t *testing.T) {
	_, err := ParseManifest([]byte("module: shared\nmigrations:\n  - version: 1\n    name: first\n    phase: expand\n  - version: 1\n    name: second\n    phase: contract\n"))
	if err == nil || !strings.Contains(err.Error(), "duplicate") {
		t.Fatalf("duplicate version accepted: %v", err)
	}
}

func TestDisabledPackMigrationsStillRun(t *testing.T) {
	// The embedded set always carries every shared control migration first.
	all, err := Load()
	if err != nil {
		t.Fatal(err)
	}
	moduleEntries := 0
	for _, module := range []string{"governance"} {
		m, err := ParseManifestFile(filepath.Join("..", "..", "..", "migrations", "modules", module, "manifest.yaml"))
		if err != nil || m.Module != module {
			t.Fatalf("module manifest %s: %+v %v", module, m, err)
		}
		moduleEntries += len(m.Migrations)
	}
	if len(all) != 36+moduleEntries {
		t.Fatalf("migrations = %d, want 36 shared + %d module", len(all), moduleEntries)
	}
	for i, migration := range all[:36] {
		if migration.Module != "shared" || migration.Version != i+1 {
			t.Fatalf("unexpected migration %d: %+v", i, migration)
		}
	}
	// A real module entry runs with every pack off: the runner takes no entitlement input.
	db := emptyDB(t)
	ctx := context.Background()
	var applied []string
	r := Runner{DB: db, source: moduleFixture(t, nil), Log: func(module string, version int, _ string, _ time.Duration, result string) {
		applied = append(applied, fmt.Sprintf("%s/%d:%s", module, version, result))
	}}
	if err := r.Up(ctx); err != nil {
		t.Fatal(err)
	}
	var enabled int
	if err := db.QueryRowContext(ctx, "SELECT count(*) FROM entitlements WHERE state <> 'off'").Scan(&enabled); err != nil || enabled != 0 {
		t.Fatalf("packs not off: %d %v", enabled, err)
	}
	if !slices.Contains(applied, "governance/1:applied") {
		t.Fatalf("module migrations skipped with packs off: %v", applied)
	}
	var exists bool
	if err := db.QueryRowContext(ctx, "SELECT to_regclass('public.fixture_governance_items') IS NOT NULL").Scan(&exists); err != nil || !exists {
		t.Fatalf("governance module schema missing with pack off: %v", err)
	}
}

// moduleFixture copies the embedded shared manifest and SQL, replaces the governance module
// with fixture migrations (governance 1-3 including a contract step), then applies
// overrides; an empty override value deletes that path.
func moduleFixture(t *testing.T, overrides map[string]string) fstest.MapFS {
	t.Helper()
	fsys := fstest.MapFS{}
	if err := fs.WalkDir(migrationFiles, ".", func(path string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		data, err := migrationFiles.ReadFile(path)
		fsys[path] = &fstest.MapFile{Data: data}
		return err
	}); err != nil {
		t.Fatal(err)
	}
	files := map[string]string{
		"manifests/governance.yaml":                        "module: governance\nmigrations:\n  - {version: 1, name: items, phase: expand}\n  - {version: 2, name: labels, phase: expand}\n  - {version: 3, name: drop_legacy, phase: contract}\n",
		"sql/modules/governance/0001_items.up.sql":         "CREATE TABLE fixture_governance_items (id integer PRIMARY KEY, legacy text);",
		"sql/modules/governance/0001_items.down.sql":       "DROP TABLE fixture_governance_items;",
		"sql/modules/governance/0002_labels.up.sql":        "ALTER TABLE fixture_governance_items ADD COLUMN label text;",
		"sql/modules/governance/0002_labels.down.sql":      "ALTER TABLE fixture_governance_items DROP COLUMN label;",
		"sql/modules/governance/0003_drop_legacy.up.sql":   "ALTER TABLE fixture_governance_items DROP COLUMN legacy;",
		"sql/modules/governance/0003_drop_legacy.down.sql": "ALTER TABLE fixture_governance_items ADD COLUMN legacy text;",
	}
	for path, body := range overrides {
		files[path] = body
	}
	for path, body := range files {
		if body == "" {
			delete(fsys, path)
			continue
		}
		fsys[path] = &fstest.MapFile{Data: []byte(body)}
	}
	return fsys
}

func TestLoadExecutesModulesInFixedOrder(t *testing.T) {
	all, err := load(moduleFixture(t, nil))
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, m := range all {
		got = append(got, fmt.Sprintf("%s/%d", m.Module, m.Version))
		if len(m.Checksum) != 64 {
			t.Fatalf("missing checksum for %s/%d", m.Module, m.Version)
		}
	}
	want := []string{"shared/1", "shared/2", "shared/3", "shared/4", "shared/5", "shared/6", "shared/7", "shared/8", "shared/9", "shared/10", "shared/11", "shared/12", "shared/13", "shared/14", "shared/15", "shared/16", "shared/17", "shared/18", "shared/19", "shared/20", "shared/21", "shared/22", "shared/23", "shared/24", "shared/25", "shared/26", "shared/27", "shared/28", "shared/29", "shared/30", "shared/31", "shared/32", "shared/33", "shared/34", "shared/35", "shared/36", "governance/1", "governance/2", "governance/3"}
	if !slices.Equal(got, want) {
		t.Fatalf("order = %v, want %v", got, want)
	}
	if all[9].Checksum == all[36].Checksum || all[9].Checksum == all[0].Checksum {
		t.Fatal("module version 1 checksums collide with another namespace")
	}
}

func TestLoadRejectsDuplicateModuleVersion(t *testing.T) {
	_, err := load(moduleFixture(t, map[string]string{"manifests/governance.yaml": "module: governance\nmigrations:\n  - {version: 1, name: items, phase: expand}\n  - {version: 1, name: labels, phase: expand}\n"}))
	if err == nil || !strings.Contains(err.Error(), "duplicate migration version in governance") {
		t.Fatalf("duplicate module version accepted: %v", err)
	}
	// Expand/contract ordering applies per module.
	_, err = load(moduleFixture(t, map[string]string{"manifests/governance.yaml": "module: governance\nmigrations:\n  - {version: 1, name: items, phase: contract}\n  - {version: 2, name: labels, phase: expand}\n"}))
	if err == nil || !strings.Contains(err.Error(), "expand migration after contract") {
		t.Fatalf("module expand after contract accepted: %v", err)
	}
}

func TestLoadRejectsMissingModuleSQL(t *testing.T) {
	// A same-named file in the shared namespace must not satisfy a module entry.
	_, err := load(moduleFixture(t, map[string]string{
		"sql/modules/governance/0002_labels.up.sql": "",
		"sql/0002_labels.up.sql":                    "SELECT 1;",
	}))
	if err == nil || !strings.Contains(err.Error(), "migration SQL missing for governance/2") {
		t.Fatalf("missing module up SQL accepted: %v", err)
	}
	_, err = load(moduleFixture(t, map[string]string{"sql/modules/governance/0001_items.down.sql": ""}))
	if err == nil || !strings.Contains(err.Error(), "down SQL missing for governance/1") {
		t.Fatalf("missing module down SQL accepted: %v", err)
	}
}

func TestEmbeddedSQLParity(t *testing.T) {
	for path, module := range map[string]string{"manifests/shared.yaml": "shared", "manifests/governance.yaml": "modules/governance"} {
		canonical, err := os.ReadFile(filepath.Join("..", "..", "..", "migrations", module, "manifest.yaml"))
		if err != nil {
			t.Fatal(err)
		}
		embedded, err := migrationFiles.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(canonical, embedded) {
			t.Fatalf("embedded manifest %s differs from canonical", path)
		}
	}
	all, err := Load()
	if err != nil {
		t.Fatal(err)
	}
	canonicalDirs := map[string]string{"shared": "migrations", "governance": filepath.Join("migrations", "modules", "governance")}
	for module, dir := range map[string]string{"shared": "shared", "governance": filepath.Join("modules", "governance")} {
		canonicalManifest, err := ParseManifestFile(filepath.Join("..", "..", "..", "migrations", dir, "manifest.yaml"))
		if err != nil {
			t.Fatal(err)
		}
		var compiled []Migration
		for _, m := range all {
			if m.Module == module {
				compiled = append(compiled, m)
			}
		}
		if len(canonicalManifest.Migrations) != len(compiled) {
			t.Fatalf("compiled %s migration list differs from canonical manifest", module)
		}
		for _, m := range compiled {
			entry := canonicalManifest.Migrations[m.Version-1]
			if entry.Name != m.Name || entry.Version != m.Version || entry.Phase != m.Phase {
				t.Fatalf("manifest drift at %s/%d", module, m.Version)
			}
			for _, direction := range []string{"up", "down"} {
				name := fmt.Sprintf("%04d_%s.%s.sql", m.Version, m.Name, direction)
				canonical, err := os.ReadFile(filepath.Join("..", "..", "..", canonicalDirs[module], name))
				if err != nil {
					t.Fatal(err)
				}
				mirror, err := migrationFiles.ReadFile(m.sqlPath(direction))
				if err != nil {
					t.Fatal(err)
				}
				if !bytes.Equal(canonical, mirror) {
					t.Fatalf("mirror %s/%s differs: canonical %x embedded %x", module, name, sha256.Sum256(canonical), sha256.Sum256(mirror))
				}
			}
		}
	}
}

// TestAuditTimeIndexBoundsItsLockWait: shared 0035 builds an index on audit_events inside the
// runner's transaction, so it must bound its wait for the table lock before the build, or a long
// open writer queues every audit write behind the migration.
func TestAuditTimeIndexBoundsItsLockWait(t *testing.T) {
	const name = "0035_audit_events_time_index.up.sql"
	canonical, err := os.ReadFile(filepath.Join("..", "..", "..", "migrations", name))
	if err != nil {
		t.Fatal(err)
	}
	embedded, err := migrationFiles.ReadFile("sql/" + name)
	if err != nil {
		t.Fatal(err)
	}
	for copyName, body := range map[string]string{"canonical": string(canonical), "embedded": string(embedded)} {
		bound, build := strings.Index(body, "SET LOCAL lock_timeout = '10s';"), strings.Index(body, "CREATE INDEX")
		if bound < 0 || build < 0 || bound > build {
			t.Fatalf("%s %s: lock_timeout must be set before CREATE INDEX", copyName, name)
		}
	}
}

// TestLoginPrincipalsAreWrittenOnce: shared 0036 lets the application role insert and read a sign-in's principal and
// change nothing but its directory entry, forces row-level security, keys the row by tenant, and bounds its lock wait
// before the first statement.
func TestLoginPrincipalsAreWrittenOnce(t *testing.T) {
	const name = "0036_login_principals.up.sql"
	body, err := migrationFiles.ReadFile("sql/" + name)
	if err != nil {
		t.Fatal(err)
	}
	text := string(body)
	for _, want := range []string{"PRIMARY KEY (tenant_id, issuer, subject)", "FORCE ROW LEVEL SECURITY",
		"REVOKE ALL ON login_principals FROM PUBLIC;", "GRANT SELECT, INSERT, UPDATE (directory_id) ON login_principals TO tenancy_app;"} {
		if !strings.Contains(text, want) {
			t.Errorf("%s has no %q", name, want)
		}
	}
	if strings.Count(text, "GRANT ") != 1 {
		t.Errorf("%s has more than one GRANT", name)
	}
	if bound, create := strings.Index(text, "SET LOCAL lock_timeout = '10s';"), strings.Index(text, "CREATE TABLE"); bound < 0 || bound > create {
		t.Errorf("%s: lock_timeout must be set before CREATE TABLE", name)
	}
}

func TestMigrationUpDownEmptyDB(t *testing.T) {
	db := emptyDB(t)
	r := Runner{DB: db, LockTimeout: time.Second}
	ctx := context.Background()
	if err := r.Up(ctx); err != nil {
		t.Fatal(err)
	}
	v, err := r.Version(ctx)
	if err != nil || v != 36 {
		t.Fatalf("version = %d: %v", v, err)
	}
	if err := r.Up(ctx); err != nil {
		t.Fatalf("idempotent up: %v", err)
	}
	if err := r.Down(ctx, "local", true, true); err == nil {
		t.Fatal("data-bearing down accepted")
	}
	var superuser, bypass bool
	if err := db.QueryRowContext(ctx, "SELECT rolsuper, rolbypassrls FROM pg_roles WHERE rolname='tenancy_app'").Scan(&superuser, &bypass); err != nil || superuser || bypass {
		t.Fatalf("app role privilege violation: super=%v bypass=%v err=%v", superuser, bypass, err)
	}
	var ddl bool
	if err := db.QueryRowContext(ctx, "SELECT has_schema_privilege('tenancy_app', 'public', 'CREATE')").Scan(&ddl); err != nil || ddl {
		t.Fatalf("app role has DDL: %v, %v", ddl, err)
	}
	// A second empty database can remove only its initial, still empty schema.
	other := emptyDB(t)
	first := Runner{DB: other}
	if err := first.withLock(ctx, func(conn *sql.Conn, all []Migration, _ map[string]int) error {
		body, _ := EmbeddedSQL("0001_tenancy.up.sql")
		if _, err := conn.ExecContext(ctx, string(body)); err != nil {
			return err
		}
		_, err := conn.ExecContext(ctx, "INSERT INTO public.platform_migration_ledger (module,version,checksum) VALUES ('shared',1,$1)", all[0].Checksum)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := other.ExecContext(ctx, "INSERT INTO organizations (id, name, tenant_id) VALUES ('01999999-0000-7000-8000-000000000001','occupied','01999999-0000-7000-8000-000000000001')"); err != nil {
		t.Fatal("could not seed data loss check")
	}
	if err := first.Down(ctx, "ci", true, true); err == nil {
		t.Fatal("data-bearing schema was rolled back")
	}
	if _, err := other.ExecContext(ctx, "DELETE FROM organizations"); err != nil {
		t.Fatal(err)
	}
	if err := first.Down(ctx, "local", true, true); err != nil {
		t.Fatal(err)
	}
	v, err = first.Version(ctx)
	if err != nil || v != 0 {
		t.Fatalf("down version = %d: %v", v, err)
	}
	all, err := Load()
	if err != nil {
		t.Fatal(err)
	}
	if err := ValidateDown(all, 0, "local", true, false); err == nil {
		t.Fatal("down without data-loss evidence accepted")
	}
	if err := ValidateDown(all[:1], 0, "local", true, true); err != nil {
		t.Fatalf("approved empty-db down: %v", err)
	}
	fixture, err := load(moduleFixture(t, nil))
	if err != nil {
		t.Fatal(err)
	}
	if err := ValidateDown([]Migration{fixture[0], fixture[7]}, 0, "local", true, true); err == nil {
		t.Fatal("down accepted a module migration")
	}
}

// retiredRefusal is the one message every runner action returns on a database whose ledger
// holds dataeval migrations.
const retiredRefusal = "migration ledger holds dataeval migrations: the data plane left this build; migrate a fresh database"

// ledgerAndSchema is the ledger rows and the public relations, so a refusal can prove it changed nothing.
func ledgerAndSchema(t *testing.T, db *sql.DB) string {
	t.Helper()
	var ledger, schema sql.NullString
	if err := db.QueryRow(`SELECT
		(SELECT string_agg(module || '/' || version::text || '/' || checksum || '/' || dirty::text, ',' ORDER BY module, version) FROM public.platform_migration_ledger),
		(SELECT string_agg(c.relname::text || ':' || c.relkind::text, ',' ORDER BY c.relname) FROM pg_catalog.pg_class c
			JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace WHERE n.nspname = 'public')`).Scan(&ledger, &schema); err != nil {
		t.Fatal(err)
	}
	return ledger.String + "|" + schema.String
}

// assertRetiredRefused: Up, Versions, Version and Down each return exactly the refusal, and
// neither the ledger nor the schema changes.
func assertRetiredRefused(t *testing.T, db *sql.DB, r Runner) {
	t.Helper()
	ctx := context.Background()
	before := ledgerAndSchema(t, db)
	_, versionsErr := r.Versions(ctx)
	_, versionErr := r.Version(ctx)
	for action, err := range map[string]error{
		"up":       r.Up(ctx),
		"versions": versionsErr,
		"version":  versionErr,
		"down":     r.Down(ctx, "local", true, true),
	} {
		if err == nil || err.Error() != retiredRefusal {
			t.Fatalf("%s on a dataeval ledger = %v, want %q", action, err, retiredRefusal)
		}
	}
	if after := ledgerAndSchema(t, db); after != before {
		t.Fatalf("refusal changed the database:\nbefore %s\nafter  %s", before, after)
	}
}

// TestRetiredDataevalLedgerRefused: a database with any dataeval migration applied
// is refused by every runner action, before any DDL and with the fresh-database message; a fresh
// database migrates; another unknown module keeps the generic ledger error.
func TestRetiredDataevalLedgerRefused(t *testing.T) {
	db := emptyDB(t)
	ctx := context.Background()
	r := Runner{DB: db, LockTimeout: 30 * time.Second}
	// 1. Before anything is applied: a ledger that holds only a dataeval row.
	if _, err := db.ExecContext(ctx, `CREATE TABLE public.platform_migration_ledger (
		module text NOT NULL, version integer NOT NULL, checksum text NOT NULL, dirty boolean NOT NULL DEFAULT false,
		applied_at timestamptz NOT NULL DEFAULT now(), PRIMARY KEY (module, version))`); err != nil {
		t.Fatal(err)
	}
	if _, err := db.ExecContext(ctx, "INSERT INTO public.platform_migration_ledger (module, version, checksum) VALUES ('dataeval', 1, $1)", strings.Repeat("d", 64)); err != nil {
		t.Fatal(err)
	}
	assertRetiredRefused(t, db, r)
	var organizations bool
	if err := db.QueryRowContext(ctx, "SELECT to_regclass('public.organizations') IS NOT NULL").Scan(&organizations); err != nil || organizations {
		t.Fatalf("shared migrations ran on a dataeval ledger: %v %v", organizations, err)
	}
	// 2. A fresh database migrates: shared and governance only.
	if _, err := db.ExecContext(ctx, "DELETE FROM public.platform_migration_ledger"); err != nil {
		t.Fatal(err)
	}
	if err := r.Up(ctx); err != nil {
		t.Fatalf("fresh database: %v", err)
	}
	versions, err := r.Versions(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(versions) != 2 || versions[0].Module != "shared" || versions[0].Version != 36 || versions[1].Module != "governance" || versions[1].Version < 30 {
		t.Fatalf("fresh versions = %v", versions)
	}
	// 3. A migrated database that also carries a dataeval ledger row (a database of an older build).
	if _, err := db.ExecContext(ctx, "INSERT INTO public.platform_migration_ledger (module, version, checksum) VALUES ('dataeval', 1, $1), ('dataeval', 2, $1)", strings.Repeat("d", 64)); err != nil {
		t.Fatal(err)
	}
	assertRetiredRefused(t, db, r)
	// 4. Another unknown module keeps the generic error.
	if _, err := db.ExecContext(ctx, "DELETE FROM public.platform_migration_ledger WHERE module = 'dataeval'"); err != nil {
		t.Fatal(err)
	}
	if _, err := db.ExecContext(ctx, "INSERT INTO public.platform_migration_ledger (module, version, checksum) VALUES ('billing', 1, 'x')"); err != nil {
		t.Fatal(err)
	}
	if err := r.Up(ctx); err == nil || err.Error() != "migration ledger dirty, unknown version or checksum drift" {
		t.Fatalf("billing ledger row = %v", err)
	}
}

// TestParseManifestRefusesDataevalModule: a manifest naming dataeval does not load.
func TestParseManifestRefusesDataevalModule(t *testing.T) {
	_, err := ParseManifest([]byte("module: dataeval\nmigrations:\n  - {version: 1, name: items, phase: expand}\n"))
	if err == nil || err.Error() != "unknown migration module" {
		t.Fatalf("dataeval manifest = %v, want unknown migration module", err)
	}
	for _, module := range []string{"shared", "governance"} {
		if _, err := ParseManifest([]byte("module: " + module + "\nmigrations:\n  - {version: 1, name: items, phase: expand}\n")); err != nil {
			t.Fatalf("%s manifest refused: %v", module, err)
		}
	}
}

// TestEmbeddedTreeHoldsNoDataevalMigrations: the runner's module order, its embedded
// tree and the canonical migrations directory carry no dataeval migration.
func TestEmbeddedTreeHoldsNoDataevalMigrations(t *testing.T) {
	if !slices.Equal(moduleOrder, []string{"shared", "governance"}) {
		t.Fatalf("moduleOrder = %v, want [shared governance]", moduleOrder)
	}
	if err := fs.WalkDir(migrationFiles, ".", func(path string, _ fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if path == "manifests/dataeval.yaml" || path == "sql/modules/dataeval" || strings.HasPrefix(path, "sql/modules/dataeval/") {
			t.Errorf("embedded dataeval migration file %s", path)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	entries, err := os.ReadDir(filepath.Join("..", "..", "..", "migrations", "modules"))
	if err != nil {
		t.Fatal(err)
	}
	var modules []string
	for _, entry := range entries {
		modules = append(modules, entry.Name())
	}
	if !slices.Equal(modules, []string{"governance"}) {
		t.Fatalf("migrations/modules holds %v, want [governance]", modules)
	}
}

const postgresImage = "docker.io/library/postgres:18.6@sha256:4ef4dbc939d61acea57712655ddb4b4ab27419c913f94cca0cd57cb3ea3c2280"

func emptyDB(t *testing.T) *sql.DB {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	container, err := testcontainers.GenericContainer(ctx, testcontainers.GenericContainerRequest{
		ContainerRequest: testcontainers.ContainerRequest{Image: postgresImage, ExposedPorts: []string{"5432/tcp"},
			Env:        map[string]string{"POSTGRES_USER": "postgres", "POSTGRES_PASSWORD": "migration-test-only", "POSTGRES_DB": "migrations"},
			WaitingFor: wait.ForLog("database system is ready to accept connections").WithStartupTimeout(90 * time.Second)}, Started: true,
	})
	if err != nil {
		t.Fatalf("postgres fixture failed (detail withheld): %T", err)
	}
	t.Cleanup(func() { _ = container.Terminate(context.Background()) })
	host, err := container.Host(ctx)
	if err != nil {
		t.Fatal("fixture host unavailable")
	}
	if host == "localhost" {
		host = "127.0.0.1"
	}
	port, err := container.MappedPort(ctx, "5432/tcp")
	if err != nil {
		t.Fatal("fixture port unavailable")
	}
	u := &url.URL{Scheme: "postgres", User: url.UserPassword("postgres", "migration-test-only"), Host: net.JoinHostPort(host, port.Port()), Path: "/migrations"}
	u.RawQuery = "sslmode=disable"
	db, err := sql.Open("postgres", u.String())
	if err != nil {
		t.Fatal("fixture connection unavailable")
	}
	t.Cleanup(func() { _ = db.Close() })
	ready, stop := context.WithTimeout(ctx, 20*time.Second)
	defer stop()
	for {
		if err := db.PingContext(ready); err == nil {
			break
		}
		select {
		case <-ready.Done():
			t.Fatal("fixture not ready after 20s")
		case <-time.After(200 * time.Millisecond):
		}
	}
	return db
}
