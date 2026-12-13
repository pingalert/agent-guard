//go:build integration

package testkit

// the platform chart's logical backup CronJob (templates/ops-jobs.yaml) run for real. The
// rendered script runs inside the rendered (pinned) postgres image as its postgres user, against PostgreSQL 18.6
// with every shared migration applied and TLS on, with the login provisioned by the runbook's own lines; the restore
// commands of docs/runbooks/recovery.md rebuild the database in a fresh instance whose bootstrap superuser is not
// postgres. Renders use the pinned helm on PATH; a missing helm fails.

import (
	"bytes"
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"fmt"
	"io"
	"net"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/lib/pq"
	"github.com/testcontainers/testcontainers-go"
	tcexec "github.com/testcontainers/testcontainers-go/exec"
	"github.com/testcontainers/testcontainers-go/wait"
	"gopkg.in/yaml.v3"

	"github.com/pingalert/agent-guard/internal/shared/migrate"
)

const (
	pgBackupDir      = "/var/lib/platform-backup"
	pgBackupFullDir  = "/var/lib/platform-backup-full"
	pgBackupRootDir  = "/var/lib/platform-backup-root"
	pgBackupDSNDir   = "/var/run/secrets/postgres-backup"
	pgBackupRunDir   = "/restore/run"
	pgBackupCert     = "/var/lib/postgresql/ar069b-server.crt"
	pgBackupKey      = "/var/lib/postgresql/ar069b-server.key"
	pgBackupRelease  = "/tmp/ar069b-release"
	pgBackupLogin    = "platform_backup"
	pgBackupDB       = "platform"
	pgBackupAdmin    = "postgres"
	pgBackupDstAdmin = "platform_admin"
	pgBackupTenantA  = "01999999-0000-7000-8000-0000000174a1"
	pgBackupTenantB  = "01999999-0000-7000-8000-0000000174b1"
)

var (
	pgBackupStamp  = regexp.MustCompile(`^[0-9]{8}T[0-9]{6}Z$`)
	pgBackupOK     = regexp.MustCompile(`(?m)^postgres-backup: OK ([0-9]{8}T[0-9]{6}Z)$`)
	pgBackupFailed = regexp.MustCompile(`(?m)^postgres-backup: FAILED exit ([1-9][0-9]*)$`)
	pgBackupCheck  = regexp.MustCompile(`(?s)\ncheck="([^"]+)"\n`)
	// The login's provisioning in docs/runbooks/recovery.md (Scheduled Logical Backup); the test runs these lines.
	pgBackupProvision = []string{
		"CREATE ROLE platform_backup LOGIN BYPASSRLS NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION;",
		"GRANT pg_read_all_data TO platform_backup;",
	}
	// The runbook's suspend and resume lines around an upgrade that runs migrations.
	pgBackupUpgrade = []string{
		`kubectl patch cronjob platform-postgres-backup -p '{"spec":{"suspend":true}}'`,
		`kubectl patch cronjob platform-postgres-backup -p '{"spec":{"suspend":false}}'`,
	}
	// The restore of docs/runbooks/recovery.md (Restore From A Scheduled Backup), run in a copy of the run directory
	// as the target's administrative login; each line must appear verbatim in the runbook.
	pgBackupRestore = []string{
		"sha256sum -c SHA256SUMS",
		"pg_restore --list platform.dump > toc.check && cmp toc.list toc.check",
		`psql -d postgres -AtX -c "SELECT rolname FROM pg_roles" > target.roles`,
		`awk 'NR == FNR { have[$0] = 1; next } { name = "" } /^(CREATE|ALTER) ROLE / { name = $3 } /^COMMENT ON ROLE / { name = $4 } /^GRANT / { sub(/ GRANTED BY .*;$/, ";") } { sub(/;$/, "", name); gsub(/"/, "", name) } !(name in have)' target.roles globals.sql > globals.restore.sql`,
		`! grep -Ev '^(CREATE ROLE |ALTER ROLE |COMMENT ON ROLE |GRANT |SET |--|\\restrict |\\unrestrict |$)' globals.restore.sql`,
		"psql -v ON_ERROR_STOP=1 -d postgres -f globals.restore.sql",
		"createdb platform",
		"pg_restore -d platform --single-transaction --exit-on-error platform.dump",
	}
	pgBackupRunFiles = []string{"SHA256SUMS", "globals.sql", "platform.dump", "toc.list"}
	// Compared row for row between the source and the restored database (superuser reads, so RLS hides nothing).
	pgBackupTables = []string{"organizations", "tenants", "platform_migration_ledger", "role_definitions"}
	// Each login differs from the runbook's in one property; the job names the clause that refuses it.
	pgBackupVariants = []struct{ role, create, extra, clause string }{
		{"platform_backup_norls", "LOGIN", "", "bypass_rls"},
		{"platform_backup_createrole", "LOGIN BYPASSRLS CREATEROLE", "", "createrole"},
		{"platform_backup_createdb", "LOGIN BYPASSRLS CREATEDB", "", "createdb"},
		{"platform_backup_replication", "LOGIN BYPASSRLS REPLICATION", "", "replication"},
		{"platform_backup_extra", "LOGIN BYPASSRLS", "GRANT pg_write_all_data TO platform_backup_extra", "roles"},
		{"platform_backup_admin", "LOGIN BYPASSRLS", "GRANT pg_read_all_data TO platform_backup_admin WITH ADMIN OPTION", "roles"},
		{"platform_backup_writer", "LOGIN BYPASSRLS", "GRANT INSERT ON public.tenants TO platform_backup_writer", "write"},
		{"platform_backup_colwriter", "LOGIN BYPASSRLS", "GRANT UPDATE (slug) ON public.tenants TO platform_backup_colwriter", "write"},
		{"platform_backup_truncater", "LOGIN BYPASSRLS", "GRANT TRUNCATE ON public.tenants TO platform_backup_truncater", "write"},
		{"platform_backup_owner", "LOGIN BYPASSRLS", "CREATE SCHEMA ar069b_owned AUTHORIZATION platform_backup_owner", "owner"},
		{"platform_backup_fnowner", "LOGIN BYPASSRLS", "CREATE FUNCTION public.ar069b_owned_f() RETURNS int LANGUAGE sql AS 'SELECT 1'; ALTER FUNCTION public.ar069b_owned_f() OWNER TO platform_backup_fnowner", "owner"},
	}
)

type pgBackupJob struct {
	image  string
	script string
	env    []string
}

func pgBackupRoot(t *testing.T) string {
	t.Helper()
	root, err := filepath.Abs(filepath.Join("..", "..", ".."))
	if err != nil {
		t.Fatal(err)
	}
	return root
}

func pgBackupRunbook(t *testing.T) string {
	t.Helper()
	runbook, err := os.ReadFile(filepath.Join(pgBackupRoot(t), "docs", "runbooks", "recovery.md"))
	if err != nil {
		t.Fatal(err)
	}
	return string(runbook)
}

// renderPgBackupJob renders the backup CronJob for prod-saas and returns its image, its script and its env.
func renderPgBackupJob(t *testing.T, keep int) pgBackupJob {
	t.Helper()
	if _, err := exec.LookPath("helm"); err != nil {
		t.Fatal("helm is not on PATH: a skipped render proves nothing")
	}
	chart := filepath.Join(pgBackupRoot(t), "deploy", "helm", "platform")
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "helm", "template", "platform", chart, "--kube-version", "1.37.0",
		"-f", filepath.Join(chart, "values-prod-saas.yaml"), "--set", "opsJobs.backup.enabled=true",
		"--set", "opsJobs.backup.databaseSecretName=platform-backup-db", "--set", "opsJobs.backup.claimName=platform-backups",
		"--set", fmt.Sprintf("opsJobs.backup.keep=%d", keep))
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if err != nil {
		t.Fatalf("helm template: %v: %s", err, stderr.String())
	}
	dec := yaml.NewDecoder(bytes.NewReader(out))
	for {
		var doc struct {
			Kind     string `yaml:"kind"`
			Metadata struct {
				Name string `yaml:"name"`
			} `yaml:"metadata"`
			Spec struct {
				JobTemplate struct {
					Spec struct {
						Template struct {
							Spec struct {
								Containers []struct {
									Image   string   `yaml:"image"`
									Command []string `yaml:"command"`
									Args    []string `yaml:"args"`
									Env     []struct {
										Name  string `yaml:"name"`
										Value string `yaml:"value"`
									} `yaml:"env"`
								} `yaml:"containers"`
							} `yaml:"spec"`
						} `yaml:"template"`
					} `yaml:"spec"`
				} `yaml:"jobTemplate"`
			} `yaml:"spec"`
		}
		if err := dec.Decode(&doc); err == io.EOF {
			break
		} else if err != nil {
			t.Fatal(err)
		}
		if doc.Kind != "CronJob" || doc.Metadata.Name != "platform-postgres-backup" {
			continue
		}
		containers := doc.Spec.JobTemplate.Spec.Template.Spec.Containers
		if len(containers) != 1 || strings.Join(containers[0].Command, " ") != "/bin/sh -c" || len(containers[0].Args) != 1 {
			t.Fatalf("unexpected backup container: %+v", containers)
		}
		job := pgBackupJob{image: containers[0].Image, script: containers[0].Args[0]}
		for _, e := range containers[0].Env {
			job.env = append(job.env, e.Name+"="+e.Value)
		}
		return job
	}
	t.Fatal("no CronJob platform-postgres-backup rendered")
	return pgBackupJob{}
}

// withDir returns the job's env with PG_BACKUP_DIR replaced.
func (j pgBackupJob) withDir(dir string) []string {
	env := []string{}
	for _, e := range j.env {
		if strings.HasPrefix(e, "PG_BACKUP_DIR=") {
			e = "PG_BACKUP_DIR=" + dir
		}
		env = append(env, e)
	}
	return env
}

func pgBackupHex(t *testing.T, n int) string {
	t.Helper()
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		t.Fatal(err)
	}
	return hex.EncodeToString(b)
}

// startPgBackupPostgres starts PostgreSQL from the rendered image with bootstrap superuser admin and returns the
// container, a superuser connection to database and the superuser's password.
func startPgBackupPostgres(ctx context.Context, t *testing.T, image, name, admin, database string, tmpfs map[string]string) (testcontainers.Container, *sql.DB, string) {
	t.Helper()
	password := pgBackupHex(t, 18)
	c, err := testcontainers.GenericContainer(ctx, testcontainers.GenericContainerRequest{ContainerRequest: testcontainers.ContainerRequest{
		Name: name + "-" + pgBackupHex(t, 4), Image: image, ExposedPorts: []string{"5432/tcp"}, Tmpfs: tmpfs,
		Env:        map[string]string{"POSTGRES_USER": admin, "POSTGRES_PASSWORD": password, "POSTGRES_DB": database},
		WaitingFor: wait.ForLog("database system is ready to accept connections").WithOccurrence(2).WithStartupTimeout(90 * time.Second),
	}, Started: true})
	if c != nil {
		t.Cleanup(func() { _ = c.Terminate(context.Background()) })
	}
	if err != nil {
		t.Fatal(err)
	}
	host, err := c.Host(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if host == "localhost" {
		host = "127.0.0.1"
	}
	port, err := c.MappedPort(ctx, "5432/tcp")
	if err != nil {
		t.Fatal(err)
	}
	u := &url.URL{Scheme: "postgres", User: url.UserPassword(admin, password), Host: net.JoinHostPort(host, port.Port()),
		Path: "/" + database, RawQuery: "sslmode=disable"}
	db, err := sql.Open("postgres", u.String())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	deadline := time.Now().Add(20 * time.Second)
	for err = db.PingContext(ctx); err != nil && time.Now().Before(deadline); err = db.PingContext(ctx) {
		time.Sleep(200 * time.Millisecond)
	}
	if err != nil {
		t.Fatal(err)
	}
	return c, db, password
}

// pgBackupExec runs argv in c as user and returns the exit code and the combined output.
func pgBackupExec(ctx context.Context, t *testing.T, c testcontainers.Container, user string, env []string, argv ...string) (int, string) {
	t.Helper()
	opts := []tcexec.ProcessOption{tcexec.Multiplexed(), tcexec.WithUser(user)}
	if env != nil {
		opts = append(opts, tcexec.WithEnv(env))
	}
	code, reader, err := c.Exec(ctx, argv, opts...)
	if err != nil {
		t.Fatal(err)
	}
	out, err := io.ReadAll(reader)
	if err != nil {
		t.Fatal(err)
	}
	return code, string(out)
}

func pgBackupMust(ctx context.Context, t *testing.T, c testcontainers.Container, user string, argv ...string) string {
	t.Helper()
	code, out := pgBackupExec(ctx, t, c, user, nil, argv...)
	if code != 0 {
		t.Fatalf("%v exited %d: %s", argv, code, out)
	}
	return out
}

// pgBackupDSN is the Secret's database-url: no password and no sslmode; port 5432 unless given.
func pgBackupDSN(host, user, database, query string) string {
	u := &url.URL{Scheme: "postgresql", User: url.User(user), Host: net.JoinHostPort(host, "5432"), Path: "/" + database, RawQuery: query}
	return u.String()
}

// pgBackupSource is a migrated, seeded PostgreSQL 18.6 serving TLS, with the runbook's backup login, the one-property
// variants of it, and one complete run of the rendered job.
type pgBackupSource struct {
	job           pgBackupJob
	c             testcontainers.Container
	host          string
	password      string
	adminPassword string
	stamp         string
}

// run writes dsn and password as the mounted Secret's keys and runs the rendered script as the postgres user.
func (s *pgBackupSource) run(ctx context.Context, t *testing.T, env []string, dsn, password string) (int, string) {
	t.Helper()
	if err := s.c.CopyToContainer(ctx, []byte(dsn), pgBackupDSNDir+"/database-url", 0o444); err != nil {
		t.Fatal(err)
	}
	if err := s.c.CopyToContainer(ctx, []byte(password), pgBackupDSNDir+"/password", 0o444); err != nil {
		t.Fatal(err)
	}
	code, out := pgBackupExec(ctx, t, s.c, "postgres", env, "/bin/sh", "-c", s.job.script)
	for _, secret := range []string{s.password, s.adminPassword} {
		if strings.Contains(out, secret) {
			t.Fatal("the job printed a password")
		}
	}
	return code, out
}

// runs lists the complete runs (stamp directories) and every other entry of dir.
func (s *pgBackupSource) runs(ctx context.Context, t *testing.T, dir string) (runs, other []string) {
	t.Helper()
	for _, name := range strings.Fields(pgBackupMust(ctx, t, s.c, "postgres", "ls", "-1A", dir)) {
		if pgBackupStamp.MatchString(name) {
			runs = append(runs, name)
		} else {
			other = append(other, name)
		}
	}
	sort.Strings(runs)
	sort.Strings(other)
	return runs, other
}

// failed asserts a failed run: exit code, the FAILED line with want's code, the reason, no OK line and the complete
// runs unchanged.
func (s *pgBackupSource) failed(ctx context.Context, t *testing.T, code int, out string, exit int, reason string) {
	t.Helper()
	m := pgBackupFailed.FindStringSubmatch(out)
	if code != exit || m == nil || m[1] != fmt.Sprint(exit) || pgBackupOK.MatchString(out) || !strings.Contains(out, reason) {
		t.Fatalf("backup exited %d, want exit %d with %q and a FAILED line: %s", code, exit, reason, out)
	}
	if runs, _ := s.runs(ctx, t, pgBackupDir); strings.Join(runs, ",") != s.stamp {
		t.Fatalf("a failed run changed the complete runs: %v", runs)
	}
}

func newPgBackupSource(ctx context.Context, t *testing.T) *pgBackupSource {
	t.Helper()
	runbook := pgBackupRunbook(t)
	for _, line := range append(append([]string{}, pgBackupProvision...), pgBackupUpgrade...) {
		if !strings.Contains(runbook, "\n"+line+"\n") {
			t.Fatalf("docs/runbooks/recovery.md does not hold the line %q", line)
		}
	}
	s := &pgBackupSource{job: renderPgBackupJob(t, 2), password: pgBackupHex(t, 18)}
	var admin *sql.DB
	s.c, admin, s.adminPassword = startPgBackupPostgres(ctx, t, s.job.image, "ar069b-backup-src", pgBackupAdmin, pgBackupDB,
		map[string]string{pgBackupFullDir: "rw,size=64k"})
	if err := (migrate.Runner{DB: admin, LockTimeout: 30 * time.Second}).Up(ctx); err != nil {
		t.Fatal(err)
	}
	seed := []string{
		`INSERT INTO organizations (id, name, tenant_id) VALUES ('01999999-0000-7000-8000-0000000174a0', 'ar069b-org-a', '` + pgBackupTenantA + `'), ('01999999-0000-7000-8000-0000000174b0', 'ar069b-org-b', '` + pgBackupTenantB + `')`,
		`INSERT INTO tenants (id, organization_id, slug, state, tenant_id) VALUES ('` + pgBackupTenantA + `', '01999999-0000-7000-8000-0000000174a0', 'ar069b-a', 'active', '` + pgBackupTenantA + `'), ('` + pgBackupTenantB + `', '01999999-0000-7000-8000-0000000174b0', 'ar069b-b', 'active', '` + pgBackupTenantB + `')`,
		// Rows outside pgBackupTables: only the row counts of every public table see them.
		`INSERT INTO entitlements (tenant_id, pack_id, state) VALUES ('` + pgBackupTenantA + `', 'ar069b-pack', 'enabled'), ('` + pgBackupTenantB + `', 'ar069b-pack', 'licensed')`,
	}
	seed = append(seed, pgBackupProvision...)
	seed = append(seed, "ALTER ROLE "+pgBackupLogin+" PASSWORD "+pq.QuoteLiteral(s.password))
	for _, v := range pgBackupVariants {
		seed = append(seed, "CREATE ROLE "+v.role+" "+v.create+" PASSWORD "+pq.QuoteLiteral(s.password), "GRANT pg_read_all_data TO "+v.role)
		if v.extra != "" {
			seed = append(seed, v.extra)
		}
	}
	seed = append(seed, "CREATE ROLE platform_backup_via_role LOGIN PASSWORD "+pq.QuoteLiteral(s.password),
		"GRANT "+pgBackupLogin+" TO platform_backup_via_role")
	for _, stmt := range seed {
		if _, err := admin.ExecContext(ctx, stmt); err != nil {
			t.Fatalf("seed: %v", err)
		}
	}
	addr := strings.Fields(pgBackupMust(ctx, t, s.c, "postgres", "hostname", "-i"))
	if len(addr) == 0 {
		t.Fatal("the source container has no address")
	}
	s.host = addr[0]
	// TLS: a self-signed certificate for the container's address, made with the image's openssl; the job trusts it
	// as the Secret's ca.crt.
	pgBackupMust(ctx, t, s.c, "postgres", "openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1",
		"-nodes", "-days", "1", "-subj", "/CN=ar069b-backup-src", "-addext", "subjectAltName=IP:"+s.host,
		"-keyout", pgBackupKey, "-out", pgBackupCert)
	pgBackupMust(ctx, t, s.c, "postgres", "chmod", "0600", pgBackupKey)
	for _, stmt := range []string{"ALTER SYSTEM SET ssl_cert_file = " + pq.QuoteLiteral(pgBackupCert),
		"ALTER SYSTEM SET ssl_key_file = " + pq.QuoteLiteral(pgBackupKey), "ALTER SYSTEM SET ssl = on", "SELECT pg_reload_conf()"} {
		if _, err := admin.ExecContext(ctx, stmt); err != nil {
			t.Fatalf("tls: %v", err)
		}
	}
	for deadline := time.Now().Add(20 * time.Second); ; time.Sleep(200 * time.Millisecond) {
		var on string
		if err := admin.QueryRowContext(ctx, "SHOW ssl").Scan(&on); err != nil {
			t.Fatal(err)
		}
		if on == "on" {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("the source never turned TLS on")
		}
	}
	pgBackupMust(ctx, t, s.c, "root", "install", "-d", "-o", "postgres", "-g", "postgres", "-m", "0700", pgBackupDir)
	pgBackupMust(ctx, t, s.c, "root", "install", "-d", "-m", "0755", pgBackupDSNDir, pgBackupRootDir)
	pgBackupMust(ctx, t, s.c, "root", "install", "-m", "0444", pgBackupCert, pgBackupDSNDir+"/ca.crt")
	pgBackupMust(ctx, t, s.c, "root", "chown", "postgres:postgres", pgBackupFullDir)

	code, out := s.run(ctx, t, s.job.env, pgBackupDSN(s.host, pgBackupLogin, pgBackupDB, ""), s.password)
	match := pgBackupOK.FindStringSubmatch(out)
	if code != 0 || match == nil || pgBackupFailed.MatchString(out) {
		t.Fatalf("backup exited %d: %s", code, out)
	}
	s.stamp = match[1]
	runs, other := s.runs(ctx, t, pgBackupDir)
	if strings.Join(runs, ",") != s.stamp || strings.Join(other, ",") != ".lock" {
		t.Fatalf("backup directory after one run: runs %v, other %v", runs, other)
	}
	runDir := pgBackupDir + "/" + s.stamp
	files := strings.Fields(pgBackupMust(ctx, t, s.c, "postgres", "ls", "-1A", runDir))
	sort.Strings(files)
	if strings.Join(files, ",") != strings.Join(pgBackupRunFiles, ",") {
		t.Fatalf("run %s holds %v, want %v", s.stamp, files, pgBackupRunFiles)
	}
	if code, out := pgBackupExec(ctx, t, s.c, "postgres", nil, "sh", "-c", "cd "+runDir+" && sha256sum -c SHA256SUMS"); code != 0 {
		t.Fatalf("SHA256SUMS does not verify: %s", out)
	}
	if modes := strings.Fields(pgBackupMust(ctx, t, s.c, "postgres", "stat", "-c", "%a", runDir, runDir+"/platform.dump", runDir+"/globals.sql")); strings.Join(modes, ",") != "700,600,600" {
		t.Fatalf("run modes %v, want 700,600,600 (umask 077)", modes)
	}
	if globals := pgBackupMust(ctx, t, s.c, "postgres", "cat", runDir+"/globals.sql"); strings.Contains(globals, "SCRAM-SHA-256$") || !strings.Contains(globals, "CREATE ROLE "+pgBackupLogin+";") {
		t.Fatal("globals.sql holds a role password, or not the backup login")
	}
	return s
}

// pgBackupFingerprint describes database platform in c as admin: the rows of four tables, the row count of every
// public table, the row-level security flags, the policies and the schema: pg_dump --schema-only without its
// \restrict, \unrestrict and comment lines (an extension's functions name their installer as owner there) and
// without parentheses.
func pgBackupFingerprint(ctx context.Context, t *testing.T, c testcontainers.Container, admin string) map[string]string {
	t.Helper()
	psql := func(query string) string {
		return strings.TrimSpace(pgBackupMust(ctx, t, c, "postgres", "psql", "-U", admin, "-AtX", "-v", "ON_ERROR_STOP=1", "-d", pgBackupDB, "-c", query))
	}
	got := map[string]string{}
	for _, table := range pgBackupTables {
		got[table] = psql(fmt.Sprintf("SELECT count(*) || ':' || coalesce(md5(string_agg(t::text, '|' ORDER BY t::text)), '') FROM public.%s t", table))
	}
	got["row_counts"] = psql(`SELECT string_agg(c.relname || '=' || (xpath('/row/n/text()', query_to_xml(format('SELECT count(*) AS n FROM public.%I', c.relname), false, true, '')))[1]::text, ',' ORDER BY c.relname) FROM pg_class c WHERE c.relnamespace = 'public'::regnamespace AND c.relkind IN ('r', 'p')`)
	got["row_security"] = psql(`SELECT string_agg(relname || ':' || relrowsecurity || ':' || relforcerowsecurity, ',' ORDER BY relname) FROM pg_class WHERE relnamespace = 'public'::regnamespace AND relkind IN ('r', 'p')`)
	got["policies"] = psql(`SELECT md5(coalesce(string_agg(concat_ws('|', schemaname, tablename, policyname, permissive, roles::text, cmd, qual, with_check), E'\n' ORDER BY schemaname, tablename, policyname), '')) FROM pg_policies`)
	schema := pgBackupMust(ctx, t, c, "postgres", "pg_dump", "-U", admin, "--schema-only", "-d", pgBackupDB)
	var kept []string
	for _, line := range strings.Split(schema, "\n") {
		if !strings.HasPrefix(line, `\restrict `) && !strings.HasPrefix(line, `\unrestrict `) && !strings.HasPrefix(line, "--") {
			kept = append(kept, line)
		}
	}
	// PostgreSQL deparses a restored expression with other parentheses than the source's, so they are dropped.
	got["schema"] = strings.NewReplacer("(", "", ")", "").Replace(strings.Join(kept, "\n"))
	return got
}

// TestPostgresBackupJobRuns runs the rendered job against the source: one complete run, every refusal, and
// retention.
func TestPostgresBackupJobRuns(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 6*time.Minute)
	defer cancel()
	s := newPgBackupSource(ctx, t)
	dsn := func(user, database, query string) string { return pgBackupDSN(s.host, user, database, query) }

	failing := []struct {
		name, dsn, password string
		exit                int
		reason              string
	}{
		{"superuser_refused", dsn(pgBackupAdmin, pgBackupDB, ""), s.adminPassword, 1, "postgres-backup: login refused: superuser\n"},
		{"session_user_refused", dsn("platform_backup_via_role", pgBackupDB, ""), s.password, 1, "postgres-backup: login refused: session_user\n"},
		{"wrong_password", dsn(pgBackupLogin, pgBackupDB, ""), s.adminPassword, 2, "password authentication failed"},
		{"not_the_platform_database", dsn(pgBackupLogin, "postgres", ""), s.password, 1, "postgres-backup: the dump holds no platform_migration_ledger data"},
		{"dsn_with_password_refused", "postgresql://" + pgBackupLogin + ":" + s.password + "@" + net.JoinHostPort(s.host, "5432") + "/" + pgBackupDB, s.password, 1, "postgres-backup: database-url must not hold the password (Secret key password)"},
		{"sslmode_in_dsn_refused", dsn(pgBackupLogin, pgBackupDB, "sslmode=disable"), s.password, 1, "postgres-backup: database-url must not set sslmode or sslrootcert (the job sets verify-full)"},
		{"percent_encoded_dsn_refused", dsn(pgBackupLogin, pgBackupDB, "sslm%6fde=require"), s.password, 1, "postgres-backup: database-url must not percent-encode its parameters"},
		{"malformed_dsn", dsn(pgBackupLogin, pgBackupDB, "ar069b_unknown=1"), s.password, 2, `invalid URI query parameter: "ar069b_unknown"`},
		{"database_unreachable", "postgresql://" + pgBackupLogin + "@" + net.JoinHostPort(s.host, "5433") + "/" + pgBackupDB, s.password, 2, "Connection refused"},
		{"certificate_name_mismatch_refused", pgBackupDSN("127.0.0.1", pgBackupLogin, pgBackupDB, ""), s.password, 2, `does not match host name "127.0.0.1"`},
		{"sslrootcert_in_dsn_refused", dsn(pgBackupLogin, pgBackupDB, "sslrootcert=system"), s.password, 1, "postgres-backup: database-url must not set sslmode or sslrootcert (the job sets verify-full)"},
		{"spaced_sslmode_in_dsn_refused", pgBackupDSN("127.0.0.1", pgBackupLogin, pgBackupDB, "sslmode =require"), s.password, 1, "postgres-backup: database-url must not set sslmode or sslrootcert (the job sets verify-full)"},
		{"keyword_password_in_dsn_refused", "host=" + s.host + " dbname=" + pgBackupDB + " user=" + pgBackupLogin + " password = " + s.password, s.password, 1, "postgres-backup: database-url must not hold the password (Secret key password)"},
	}
	for _, v := range pgBackupVariants {
		failing = append(failing, struct {
			name, dsn, password string
			exit                int
			reason              string
		}{v.role + "_refused", dsn(v.role, pgBackupDB, ""), s.password, 1, "postgres-backup: login refused: " + v.clause + "\n"})
	}
	for _, tc := range failing {
		t.Run(tc.name, func(t *testing.T) {
			env := s.job.env
			if tc.name == "session_user_refused" {
				// a DSN cannot carry the role switch: the job refuses percent-encoding, and libpq rejects a second "="
				env = append(append([]string{}, env...), "PGOPTIONS=-c role=platform_backup")
			}
			code, out := s.run(ctx, t, env, tc.dsn, tc.password)
			s.failed(ctx, t, code, out, tc.exit, tc.reason)
		})
	}

	t.Run("login_check_requires_ssl", func(t *testing.T) {
		m := pgBackupCheck.FindStringSubmatch(s.job.script)
		if m == nil {
			t.Fatal("the rendered script has no check= query")
		}
		code, out := pgBackupExec(ctx, t, s.c, "postgres", []string{"PGPASSWORD=" + s.password}, "psql",
			"--dbname="+dsn(pgBackupLogin, pgBackupDB, "sslmode=disable"), "-XAtq", "-v", "ON_ERROR_STOP=1", "-c", m[1])
		if code != 0 || strings.TrimSpace(out) != "ssl" {
			t.Fatalf("the login check over a plain connection exited %d with %q, want ssl", code, out)
		}
	})

	t.Run("concurrent_run_refused", func(t *testing.T) {
		lock := pgBackupDir + "/.lock"
		pgBackupMust(ctx, t, s.c, "postgres", "sh", "-c", "flock "+lock+" sh -c 'until [ -e "+pgBackupRelease+" ]; do sleep 0.1; done' >/dev/null 2>&1 &")
		for deadline := time.Now().Add(20 * time.Second); ; time.Sleep(100 * time.Millisecond) {
			if code, _ := pgBackupExec(ctx, t, s.c, "postgres", nil, "flock", "-n", lock, "true"); code != 0 {
				break
			}
			if time.Now().After(deadline) {
				t.Fatal("the holder never took the lock")
			}
		}
		// A stale-looking .partial- directory of the running run: the refused run must leave it.
		pgBackupMust(ctx, t, s.c, "postgres", "mkdir", pgBackupDir+"/.partial-20990101T000000Z")
		code, out := s.run(ctx, t, s.job.env, dsn(pgBackupLogin, pgBackupDB, ""), s.password)
		pgBackupMust(ctx, t, s.c, "postgres", "touch", pgBackupRelease)
		if c, _ := pgBackupExec(ctx, t, s.c, "postgres", nil, "test", "-d", pgBackupDir+"/.partial-20990101T000000Z"); c != 0 {
			t.Fatal("a refused run deleted the running run's .partial- directory")
		}
		s.failed(ctx, t, code, out, 1, "postgres-backup: another run holds the lock")
		for deadline := time.Now().Add(20 * time.Second); ; time.Sleep(100 * time.Millisecond) {
			if code, _ := pgBackupExec(ctx, t, s.c, "postgres", nil, "flock", "-n", lock, "true"); code == 0 {
				break
			}
			if time.Now().After(deadline) {
				t.Fatal("the holder never released the lock")
			}
		}
	})

	t.Run("volume_full", func(t *testing.T) {
		for _, dir := range []string{"20000101T000001Z", "20000101T000002Z"} {
			pgBackupMust(ctx, t, s.c, "postgres", "mkdir", pgBackupFullDir+"/"+dir)
		}
		code, out := s.run(ctx, t, s.job.withDir(pgBackupFullDir), dsn(pgBackupLogin, pgBackupDB, ""), s.password)
		s.failed(ctx, t, code, out, 1, "pg_dump: error: could not write to output file: No space left on device")
		if strings.Contains(out, "pg_restore:") {
			t.Fatalf("the run went on after the failed dump: %s", out)
		}
		if runs, _ := s.runs(ctx, t, pgBackupFullDir); strings.Join(runs, ",") != "20000101T000001Z,20000101T000002Z" {
			t.Fatalf("a full volume changed the earlier runs: %v", runs)
		}
	})

	t.Run("claim_not_writable", func(t *testing.T) {
		code, out := s.run(ctx, t, s.job.withDir(pgBackupRootDir), dsn(pgBackupLogin, pgBackupDB, ""), s.password)
		s.failed(ctx, t, code, out, 2, "Permission denied")
	})

	t.Run("keeps_the_newest_runs", func(t *testing.T) {
		for _, dir := range []string{"20000101T000001Z", "20000101T000002Z", "20000101T000003Z", ".partial-20000101T000004Z", "lost+found"} {
			pgBackupMust(ctx, t, s.c, "postgres", "mkdir", "-p", pgBackupDir+"/"+dir)
		}
		time.Sleep(1100 * time.Millisecond) // a new stamp, never the first run's second
		code, out := s.run(ctx, t, s.job.env, dsn(pgBackupLogin, pgBackupDB, ""), s.password)
		match := pgBackupOK.FindStringSubmatch(out)
		if code != 0 || match == nil {
			t.Fatalf("backup exited %d: %s", code, out)
		}
		runs, other := s.runs(ctx, t, pgBackupDir)
		if want := []string{s.stamp, match[1]}; strings.Join(runs, ",") != strings.Join(want, ",") {
			t.Fatalf("complete runs %v, want the newest two %v", runs, want)
		}
		if strings.Join(other, ",") != ".lock,lost+found" {
			t.Fatalf("other entries %v, want only .lock and lost+found (a stale .partial- directory is removed)", other)
		}
	})
}

// TestPostgresBackupJobRestores restores one run of the rendered job with the runbook's commands into a fresh
// instance whose bootstrap superuser is platform_admin and which already holds the role postgres, and compares.
func TestPostgresBackupJobRestores(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 6*time.Minute)
	defer cancel()
	runbook := pgBackupRunbook(t)
	for _, line := range pgBackupRestore {
		if !strings.Contains(runbook, "\n"+line+"\n") {
			t.Fatalf("docs/runbooks/recovery.md does not hold the restore command %q", line)
		}
	}
	s := newPgBackupSource(ctx, t)
	dst, dstAdmin, _ := startPgBackupPostgres(ctx, t, s.job.image, "ar069b-backup-dst", pgBackupDstAdmin, "postgres", nil)
	if _, err := dstAdmin.ExecContext(ctx, "CREATE ROLE "+pgBackupAdmin+" LOGIN CREATEDB CREATEROLE"); err != nil {
		t.Fatal(err)
	}
	pgBackupMust(ctx, t, dst, "root", "install", "-d", "-o", "postgres", "-g", "postgres", "-m", "0700", pgBackupRunDir)
	runDir := pgBackupDir + "/" + s.stamp
	for _, name := range pgBackupRunFiles {
		reader, err := s.c.CopyFileFromContainer(ctx, runDir+"/"+name)
		if err != nil {
			t.Fatal(err)
		}
		data, err := io.ReadAll(reader)
		_ = reader.Close()
		if err != nil {
			t.Fatal(err)
		}
		if err := dst.CopyToContainer(ctx, data, pgBackupRunDir+"/"+name, 0o444); err != nil {
			t.Fatal(err)
		}
	}
	env := []string{"PGUSER=" + pgBackupDstAdmin}
	for _, line := range pgBackupRestore {
		if code, out := pgBackupExec(ctx, t, dst, "postgres", env, "sh", "-c", "cd "+pgBackupRunDir+" && "+line); code != 0 {
			t.Fatalf("restore command %q exited %d: %s", line, code, out)
		}
	}
	want, got := pgBackupFingerprint(ctx, t, s.c, pgBackupAdmin), pgBackupFingerprint(ctx, t, dst, pgBackupDstAdmin)
	if !strings.HasPrefix(want["tenants"], "2:") || !strings.Contains(want["row_counts"], "entitlements=2,") || !strings.Contains(want["row_security"], "tenants:true:true") {
		t.Fatalf("source fingerprint unexpected: tenants %q", want["tenants"])
	}
	for key, value := range want {
		if got[key] != value {
			w, g := strings.Split(value, "\n"), strings.Split(got[key], "\n")
			for i := 0; i < len(w) && i < len(g); i++ {
				if w[i] != g[i] {
					t.Fatalf("restored %s differs from the source at line %d: %q, source %q", key, i+1, g[i], w[i])
				}
			}
			t.Fatalf("restored %s differs from the source (%d lines, source %d)", key, len(g), len(w))
		}
	}

	t.Run("globals_check_refuses_other_sql", func(t *testing.T) {
		check := pgBackupRestore[4]
		dir := "/tmp/ar069b-tampered"
		pgBackupMust(ctx, t, dst, "postgres", "mkdir", "-p", dir)
		tampered := "CREATE ROLE ar069b_x;\nCREATE FUNCTION public.ar069b_f() RETURNS int LANGUAGE sql AS 'SELECT 1';\n"
		if err := dst.CopyToContainer(ctx, []byte(tampered), dir+"/globals.restore.sql", 0o444); err != nil {
			t.Fatal(err)
		}
		if code, out := pgBackupExec(ctx, t, dst, "postgres", nil, "sh", "-c", "cd "+dir+" && "+check); code == 0 || !strings.Contains(out, "CREATE FUNCTION") {
			t.Fatalf("the globals check exited %d on a file with other SQL: %s", code, out)
		}
	})
}
