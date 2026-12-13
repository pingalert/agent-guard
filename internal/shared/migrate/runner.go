package migrate

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"io/fs"
	"time"
)

const lockKey int64 = 0x656e742d6d696772 // install-wide, not tenant-scoped

var ErrLockTimeout = errors.New("migration advisory lock timeout")

// Runner operates on a dedicated DDL connection. Never pass an application DSN.
type Runner struct {
	DB          *sql.DB
	LockTimeout time.Duration
	Log         func(module string, version int, checksum string, duration time.Duration, result string)
	// source overrides the embedded manifests and SQL; nil means embedded (tests inject fixtures).
	source fs.FS
}

// ModuleVersion is the applied version of one module's migrations.
type ModuleVersion struct {
	Module  string
	Version int
}

func (r Runner) files() fs.FS {
	if r.source != nil {
		return r.source
	}
	return migrationFiles
}

func ValidateDown(migrations []Migration, target int, environment string, approved, emptyEvidence bool) error {
	if environment != "local" && environment != "ci" {
		return errors.New("down restricted to local/CI")
	}
	if !approved || !emptyEvidence {
		return errors.New("down requires explicit approval and empty-database evidence")
	}
	if target < 0 || target >= len(migrations) {
		return errors.New("invalid down target")
	}
	for _, m := range migrations[target:] {
		if m.Module != "shared" || m.Version != 1 {
			return errors.New("down refused: audit, outbox or entitlement data may be lost")
		}
	}
	return nil
}

func (r Runner) lock(ctx context.Context) (*sql.Conn, error) {
	if r.DB == nil {
		return nil, errors.New("migration database unavailable")
	}
	conn, err := r.DB.Conn(ctx)
	if err != nil {
		return nil, errors.New("migration connection failed")
	}
	var creator bool
	if err = conn.QueryRowContext(ctx, "SELECT has_schema_privilege(current_user, 'public', 'CREATE')").Scan(&creator); err != nil || !creator {
		conn.Close()
		return nil, errors.New("migration role lacks DDL privilege")
	}
	limit := r.LockTimeout
	if limit <= 0 {
		limit = 10 * time.Second
	}
	deadline := time.Now().Add(limit)
	for {
		var acquired bool
		if err = conn.QueryRowContext(ctx, "SELECT pg_try_advisory_lock($1)", lockKey).Scan(&acquired); err != nil {
			conn.Close()
			return nil, errors.New("migration lock failed")
		}
		if acquired {
			return conn, nil
		}
		if time.Now().After(deadline) {
			conn.Close()
			return nil, ErrLockTimeout
		}
		select {
		case <-ctx.Done():
			conn.Close()
			return nil, errors.New("migration lock canceled")
		case <-time.After(50 * time.Millisecond):
		}
	}
}

func unlock(conn *sql.Conn) {
	// A canceled migration context must not prevent releasing a session lock.
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	_, _ = conn.ExecContext(ctx, "SELECT pg_advisory_unlock($1)", lockKey)
	_ = conn.Close()
}

// retiredModules left this build with the data plane: a database whose ledger holds one
// of them was migrated by an older build, and every action refuses it before any DDL.
var retiredModules = []string{"dataeval"}

// refuseRetiredModules returns the fresh-database refusal when the ledger holds a row of a
// retired module. The message is a constant format whose only operand is the retired module.
func refuseRetiredModules(ctx context.Context, conn *sql.Conn) error {
	for _, module := range retiredModules {
		var retired bool
		if err := conn.QueryRowContext(ctx, "SELECT EXISTS (SELECT 1 FROM public.platform_migration_ledger WHERE module = $1)", module).Scan(&retired); err != nil {
			return errors.New("migration ledger read failed")
		}
		if retired {
			return fmt.Errorf("migration ledger holds %s migrations: the data plane left this build; migrate a fresh database", module)
		}
	}
	return nil
}

func (r Runner) withLock(ctx context.Context, action func(*sql.Conn, []Migration, map[string]int) error) error {
	migrations, err := load(r.files())
	if err != nil {
		return err
	}
	conn, err := r.lock(ctx)
	if err != nil {
		return err
	}
	defer unlock(conn)
	var ledgerExists, controlsExist bool
	if err = conn.QueryRowContext(ctx, `SELECT to_regclass('public.platform_migration_ledger') IS NOT NULL,
		EXISTS (SELECT 1 FROM pg_catalog.pg_class c JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
		WHERE n.nspname = 'public' AND c.relkind IN ('r', 'p') AND c.relname IN
		('organizations', 'tenants', 'role_definitions', 'entitlements', 'audit_events', 'outbox_events', 'consumer_events'))`).Scan(&ledgerExists, &controlsExist); err != nil {
		return errors.New("migration schema inspection failed")
	}
	if controlsExist {
		if !ledgerExists {
			return errors.New("migration ledger missing for existing control schema")
		}
		var hasEntries bool
		if err = conn.QueryRowContext(ctx, "SELECT EXISTS (SELECT 1 FROM public.platform_migration_ledger)").Scan(&hasEntries); err != nil {
			return errors.New("migration ledger inspection failed")
		}
		if !hasEntries {
			return errors.New("migration ledger empty for existing control schema")
		}
	}
	if _, err = conn.ExecContext(ctx, `CREATE TABLE IF NOT EXISTS public.platform_migration_ledger (
		module text NOT NULL, version integer NOT NULL, checksum text NOT NULL, dirty boolean NOT NULL DEFAULT false,
		applied_at timestamptz NOT NULL DEFAULT now(), PRIMARY KEY (module, version))`); err != nil {
		return errors.New("migration ledger initialization failed")
	}
	if err = refuseRetiredModules(ctx, conn); err != nil {
		return err
	}
	rows, err := conn.QueryContext(ctx, "SELECT module, version, checksum, dirty FROM public.platform_migration_ledger ORDER BY module, version")
	if err != nil {
		return errors.New("migration ledger read failed")
	}
	// Each module's ledger rows must be contiguous from 1, known, clean and checksum-identical.
	applied := map[string]int{}
	for rows.Next() {
		var module, checksum string
		var v int
		var dirty bool
		if err = rows.Scan(&module, &v, &checksum, &dirty); err != nil {
			break
		}
		expected := moduleMigrations(migrations, module)
		if v != applied[module]+1 || v > len(expected) || dirty || checksum != expected[v-1].Checksum {
			err = errors.New("migration ledger dirty, unknown version or checksum drift")
			break
		}
		applied[module] = v
	}
	if err == nil {
		err = rows.Err()
	}
	_ = rows.Close()
	if err != nil {
		return errors.New("migration ledger dirty, unknown version or checksum drift")
	}
	return action(conn, migrations, applied)
}

func moduleMigrations(all []Migration, module string) []Migration {
	var out []Migration
	for _, m := range all {
		if m.Module == module {
			out = append(out, m)
		}
	}
	return out
}

// Version reports the applied shared (control) migration version.
func (r Runner) Version(ctx context.Context) (int, error) {
	versions, err := r.Versions(ctx)
	if err != nil {
		return 0, err
	}
	return versions[0].Version, nil
}

// Versions reports the applied version of every module in execution order.
func (r Runner) Versions(ctx context.Context) ([]ModuleVersion, error) {
	var versions []ModuleVersion
	err := r.withLock(ctx, func(_ *sql.Conn, _ []Migration, applied map[string]int) error {
		for _, module := range moduleOrder {
			versions = append(versions, ModuleVersion{Module: module, Version: applied[module]})
		}
		return nil
	})
	return versions, err
}

func (r Runner) Up(ctx context.Context) error {
	return r.withLock(ctx, func(conn *sql.Conn, migrations []Migration, applied map[string]int) error {
		for _, m := range migrations {
			if m.Version <= applied[m.Module] {
				continue
			}
			started := time.Now()
			body, _ := fs.ReadFile(r.files(), m.sqlPath("up"))
			tx, err := conn.BeginTx(ctx, nil)
			if err != nil {
				return errors.New("migration transaction failed")
			}
			if _, err = tx.ExecContext(ctx, string(body)); err == nil {
				_, err = tx.ExecContext(ctx, "INSERT INTO public.platform_migration_ledger (module, version, checksum) VALUES ($1, $2, $3)", m.Module, m.Version, m.Checksum)
			}
			if err == nil {
				err = tx.Commit()
			} else {
				_ = tx.Rollback()
			}
			if r.Log != nil {
				result := "applied"
				if err != nil {
					result = "failed"
				}
				r.Log(m.Module, m.Version, m.Checksum, time.Since(started), result)
			}
			if err != nil {
				return fmt.Errorf("migration %s/%d failed (SQL detail withheld)", m.Module, m.Version)
			}
		}
		return nil
	})
}

// Down permits only the initial empty-schema teardown; subsequent versions
// carry retained audit, outbox or entitlement state and require forward repair.
func (r Runner) Down(ctx context.Context, environment string, approved, emptyEvidence bool) error {
	return r.withLock(ctx, func(conn *sql.Conn, migrations []Migration, applied map[string]int) error {
		current := applied["shared"]
		for module, version := range applied {
			if module != "shared" && version > 0 {
				return errors.New("down refused: module migrations applied; forward-repair instead")
			}
		}
		if current != 1 {
			return errors.New("down refused: only initial empty schema can be removed")
		}
		if err := ValidateDown(migrations[:current], 0, environment, approved, emptyEvidence); err != nil {
			return err
		}
		tx, err := conn.BeginTx(ctx, nil)
		if err != nil {
			return errors.New("down transaction failed")
		}
		defer tx.Rollback()
		// Serialize the empty-data check with application writes until DROP commits.
		if _, err := tx.ExecContext(ctx, "LOCK TABLE public.organizations, public.tenants IN ACCESS EXCLUSIVE MODE"); err != nil {
			return errors.New("down refused: cannot establish empty-data evidence")
		}
		for _, table := range []string{"organizations", "tenants"} {
			var hasRows bool
			if err := tx.QueryRowContext(ctx, "SELECT EXISTS (SELECT 1 FROM public."+table+")").Scan(&hasRows); err != nil || hasRows {
				return errors.New("down refused: data-loss evidence unavailable or rows present")
			}
		}
		body, _ := fs.ReadFile(r.files(), migrations[0].sqlPath("down"))
		if _, err = tx.ExecContext(ctx, string(body)); err == nil {
			_, err = tx.ExecContext(ctx, "DELETE FROM public.platform_migration_ledger WHERE module = 'shared' AND version = 1")
		}
		if err == nil {
			err = tx.Commit()
		} else {
			_ = tx.Rollback()
		}
		if err != nil {
			return errors.New("down failed (SQL detail withheld)")
		}
		return nil
	})
}
