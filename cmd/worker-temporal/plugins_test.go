package main

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"errors"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"io"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	exectemporal "github.com/pingalert/agent-guard/internal/exec/temporal"
	"github.com/pingalert/agent-guard/internal/exec/temporal/hybridretention"
	"github.com/pingalert/agent-guard/internal/shared/kernel"
	"github.com/pingalert/agent-guard/internal/shared/tenancy"

	"github.com/prometheus/client_golang/prometheus"
	"go.temporal.io/sdk/activity"
)

const (
	testTenant = "01999999-0000-7000-8000-000000000001"
	testQueue  = "01999999-0000-7000-8000-00000000c001"
	testRecord = "01999999-0000-7000-8000-00000000d001"
	testGold   = "01999999-0000-7000-8000-00000000f001"
)

type stubPruner struct{}

func (stubPruner) Prune(context.Context, string, string, time.Time) (int, int, error) {
	return 0, 0, nil
}

// allPluginDeps are stub dependencies for an all-plugins configuration (no I/O).
func allPluginDeps() (config, *pluginDeps) {
	c := config{plugins: pluginConfig{retention: true, hitl: true, sod: true}}
	return c, &pluginDeps{pruner: stubPruner{}, hitlActs: stubHITL{}, sodActs: stubSoD{}, close: func() {}}
}

// recorder is an ActivityRegistrar that records the activity names it was given.
type recorder struct{ names []string }

func (r *recorder) RegisterActivityWithOptions(_ interface{}, o activity.RegisterOptions) {
	r.names = append(r.names, o.Name)
}

func ents(packs ...kernel.PackID) kernel.Entitlements {
	e := kernel.Entitlements{}
	for _, p := range packs {
		e[p] = kernel.PackEnabled
	}
	return e
}

// --- per-tenant pack checks ---------------------------------------------------

// entitlementRowsDB is a database/sql driver answering exactly the statements
// entitlement.Store.State issues (read-only tx, set_config, SELECT state) from a fixed map
// of pack -> tenant row state; a pack absent from the map has no row. Like the RLS policy
// (tenant_id = nullif(current_setting('app.tenant_id', true), ”)::uuid), a SELECT in a
// transaction that did not first run set_config('app.tenant_id', <tenant>) sees no row.
type entitlementRowsDB struct {
	states map[string]string
	fail   bool // every SELECT errors (lookup failure)
	failAt int  // only the failAt-th SELECT on this database errors (1-based; 0 never)

	mu      sync.Mutex
	selects int
}

type entitlementRowsDriver struct {
	mu  sync.Mutex
	dbs map[string]*entitlementRowsDB
}

var entDriver = &entitlementRowsDriver{dbs: map[string]*entitlementRowsDB{}}

func init() { sql.Register("worker-entitlement-rows", entDriver) }

func (d *entitlementRowsDriver) Open(dsn string) (driver.Conn, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	db, ok := d.dbs[dsn]
	if !ok {
		return nil, errors.New("unknown fake dsn")
	}
	return &entitlementRowsConn{db: db}, nil
}

type entitlementRowsConn struct {
	db     *entitlementRowsDB
	tenant string // app.tenant_id bound in the current transaction
}

func (c *entitlementRowsConn) Prepare(string) (driver.Stmt, error) {
	return nil, errors.New("prepare not supported")
}
func (c *entitlementRowsConn) Close() error              { return nil }
func (c *entitlementRowsConn) Begin() (driver.Tx, error) { return c, nil }
func (c *entitlementRowsConn) BeginTx(context.Context, driver.TxOptions) (driver.Tx, error) {
	c.tenant = ""
	return c, nil
}
func (c *entitlementRowsConn) Commit() error   { c.tenant = ""; return nil }
func (c *entitlementRowsConn) Rollback() error { c.tenant = ""; return nil }

func (c *entitlementRowsConn) ExecContext(_ context.Context, query string, args []driver.NamedValue) (driver.Result, error) {
	if strings.HasPrefix(query, "SELECT set_config('app.tenant_id'") && len(args) == 1 {
		c.tenant = fmt.Sprint(args[0].Value)
		return driver.RowsAffected(1), nil
	}
	return nil, fmt.Errorf("unexpected exec %q", query)
}

func (c *entitlementRowsConn) QueryContext(_ context.Context, query string, args []driver.NamedValue) (driver.Rows, error) {
	if !strings.HasPrefix(query, "SELECT state FROM entitlements WHERE pack_id") {
		return nil, fmt.Errorf("unexpected query %q", query)
	}
	c.db.mu.Lock()
	c.db.selects++
	n := c.db.selects
	c.db.mu.Unlock()
	if c.db.fail || n == c.db.failAt {
		return nil, errors.New("database unavailable")
	}
	rows := &stateRows{}
	if c.tenant == "" {
		return rows, nil // unbound: RLS shows no row
	}
	if state, ok := c.db.states[fmt.Sprint(args[0].Value)]; ok {
		rows.vals = []string{state}
	}
	return rows, nil
}

type stateRows struct{ vals []string }

func (r *stateRows) Columns() []string { return []string{"state"} }
func (r *stateRows) Close() error      { return nil }
func (r *stateRows) Next(dest []driver.Value) error {
	if len(r.vals) == 0 {
		return io.EOF
	}
	dest[0], r.vals = r.vals[0], r.vals[1:]
	return nil
}

func entitlementDB(t *testing.T, state *entitlementRowsDB) *sql.DB {
	t.Helper()
	dsn := fmt.Sprintf("%s-%d", t.Name(), time.Now().UnixNano())
	entDriver.mu.Lock()
	entDriver.dbs[dsn] = state
	entDriver.mu.Unlock()
	db, err := sql.Open("worker-entitlement-rows", dsn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	return db
}

// TestTenantPackChecksFailClosed: a tenant's pack is on only when the install
// entitlements know it and the tenant's own row says enabled for every pack asked; a disabled,
// licensed or missing row is off, and any lookup failure (install source, database, nil db) is
// an error for tenantPacks and off for packOn.
func TestTenantPackChecksFailClosed(t *testing.T) {
	ctx, err := tenancy.WithTenant(context.Background(), testTenant)
	if err != nil {
		t.Fatal(err)
	}
	install := func(context.Context) (kernel.Entitlements, error) {
		return kernel.Entitlements{"agp.core": kernel.PackEnabled, "agp.identity": kernel.PackEnabled}, nil
	}
	broken := func(context.Context) (kernel.Entitlements, error) {
		return nil, errors.New("entitlement file unreadable")
	}
	for name, tc := range map[string]struct {
		rows    *entitlementRowsDB
		install entitlementSource
		packs   []kernel.PackID
		on      bool
		err     bool
	}{
		"every pack enabled":         {&entitlementRowsDB{states: map[string]string{"agp.core": "enabled", "agp.identity": "enabled"}}, install, []kernel.PackID{"agp.core", "agp.identity"}, true, false},
		"tenant row off":             {&entitlementRowsDB{states: map[string]string{"agp.core": "off"}}, install, []kernel.PackID{"agp.core"}, false, false},
		"tenant row licensed":        {&entitlementRowsDB{states: map[string]string{"agp.core": "licensed"}}, install, []kernel.PackID{"agp.core"}, false, false},
		"tenant row missing":         {&entitlementRowsDB{states: map[string]string{}}, install, []kernel.PackID{"agp.core"}, false, false},
		"one of two packs off":       {&entitlementRowsDB{states: map[string]string{"agp.core": "enabled", "agp.identity": "off"}}, install, []kernel.PackID{"agp.core", "agp.identity"}, false, false},
		"pack unknown to install":    {&entitlementRowsDB{states: map[string]string{"agp.unknown": "enabled"}}, install, []kernel.PackID{"agp.unknown"}, false, false},
		"install source fails":       {&entitlementRowsDB{states: map[string]string{"agp.core": "enabled"}}, broken, []kernel.PackID{"agp.core"}, false, true},
		"database lookup fails":      {&entitlementRowsDB{fail: true}, install, []kernel.PackID{"agp.core"}, false, true},
		"no packs asked is an error": {&entitlementRowsDB{}, install, nil, false, true},
	} {
		t.Run(name, func(t *testing.T) {
			db := entitlementDB(t, tc.rows)
			r := newTenantPackReader(config{}, db, tc.install)
			on, err := r.check(tc.packs...)(ctx)
			if on != tc.on || (err != nil) != tc.err {
				t.Fatalf("check = %v, %v; want %v, error=%v", on, err, tc.on, tc.err)
			}
			if got := r.on(tc.packs...)(ctx); got != tc.on {
				t.Fatalf("on = %v, want %v", got, tc.on)
			}
		})
	}
	t.Run("nil database", func(t *testing.T) {
		r := newTenantPackReader(config{}, nil, install)
		if on, err := r.check("agp.core")(ctx); on || err == nil {
			t.Fatalf("check(nil db) = %v, %v", on, err)
		}
		if r.on("agp.core")(ctx) {
			t.Fatal("on(nil db) is on")
		}
	})
	t.Run("no tenant on the context", func(t *testing.T) {
		db := entitlementDB(t, &entitlementRowsDB{states: map[string]string{"agp.core": "enabled"}})
		if newTenantPackReader(config{}, db, install).on("agp.core")(context.Background()) {
			t.Fatal("on without a tenant is on")
		}
	})
}

// TestWorkerPacksDefault (a, F26, F27): CONTROL_API_PACKS_DEFAULT=enabled reads
// a missing tenant entitlements row as on for an installed pack (an explicit off or licensed row
// stays off, an install-licensed pack reads licensed, lookups still fail closed); unset keeps a
// missing row off; any other value, or enabled in staging or prod-saas, is a start error; the
// worker_packs_default_enabled gauge follows the flag. The reader every composed service takes
// its checks from is built from the config (reader_from_config_*, deps_reader_*), so a
// hard-coded reading anywhere fails here; with the option on, a database error on any read fails
// closed (second_read_error_fails_closed) and an explicit off row stays off.
func TestWorkerPacksDefault(t *testing.T) {
	ctx, err := tenancy.WithTenant(context.Background(), testTenant)
	if err != nil {
		t.Fatal(err)
	}
	install := func(context.Context) (kernel.Entitlements, error) {
		return kernel.Entitlements{"agp.core": kernel.PackEnabled, "agp.identity": kernel.PackLicensed, "agp.hybrid": kernel.PackEnabled}, nil
	}
	for name, tc := range map[string]struct {
		rows    *entitlementRowsDB
		flag    bool
		packs   []kernel.PackID
		on, err bool
	}{
		"missing_row_enabled":          {&entitlementRowsDB{states: map[string]string{}}, true, []kernel.PackID{"agp.core"}, true, false},
		"explicit_off_stays_off":       {&entitlementRowsDB{states: map[string]string{"agp.core": "off"}}, true, []kernel.PackID{"agp.core"}, false, false},
		"explicit_licensed_stays_off":  {&entitlementRowsDB{states: map[string]string{"agp.core": "licensed"}}, true, []kernel.PackID{"agp.core"}, false, false},
		"explicit_enabled":             {&entitlementRowsDB{states: map[string]string{"agp.core": "enabled"}}, true, []kernel.PackID{"agp.core"}, true, false},
		"unset_missing_row_off":        {&entitlementRowsDB{states: map[string]string{}}, false, []kernel.PackID{"agp.core"}, false, false},
		"install_licensed_missing_row": {&entitlementRowsDB{states: map[string]string{}}, true, []kernel.PackID{"agp.identity"}, false, false},
		"unknown_pack_missing_row":     {&entitlementRowsDB{states: map[string]string{}}, true, []kernel.PackID{"agp.unknown"}, false, false},
		"lookup_failure_fails_closed":  {&entitlementRowsDB{fail: true}, true, []kernel.PackID{"agp.core"}, false, true},
		// Only the second SELECT (agp.hybrid's read) fails: off, error, whatever agp.core read.
		"second_read_error_fails_closed": {&entitlementRowsDB{states: map[string]string{"agp.hybrid": "enabled"}, failAt: 2}, true,
			[]kernel.PackID{"agp.core", "agp.hybrid"}, false, true},
	} {
		t.Run(name, func(t *testing.T) {
			// Each row reads twice (check, then on), so each gets its own fake database.
			db := entitlementDB(t, tc.rows)
			r := newTenantPackReader(config{packsDefault: tc.flag}, db, install)
			on, err := r.check(tc.packs...)(ctx)
			if on != tc.on || (err != nil) != tc.err {
				t.Fatalf("check = %v, %v; want %v, error=%v", on, err, tc.on, tc.err)
			}
			again := newTenantPackReader(config{packsDefault: tc.flag}, entitlementDB(t, &entitlementRowsDB{states: tc.rows.states, fail: tc.rows.fail, failAt: tc.rows.failAt}), install)
			if got := again.on(tc.packs...)(ctx); got != tc.on {
				t.Fatalf("on = %v, want %v", got, tc.on)
			}
		})
	}
	t.Run("no_tenant_fails_closed", func(t *testing.T) {
		db := entitlementDB(t, &entitlementRowsDB{states: map[string]string{}})
		if newTenantPackReader(config{packsDefault: true}, db, install).on("agp.core")(context.Background()) {
			t.Fatal("on without a tenant is on")
		}
	})
	// The reader is built from the configuration the worker loads: unset, a missing row is off
	// (fail open is caught); enabled, it is on; an explicit off row stays off either way.
	for name, tc := range map[string]struct {
		environment, value string
		missing, off       bool // reading of a missing row and of an explicit off row
	}{
		"reader_from_config_unset":   {"staging", "", false, false},
		"reader_from_config_enabled": {"local", "enabled", true, false},
	} {
		t.Run(name, func(t *testing.T) {
			baseEnv(t, tc.environment)
			t.Setenv("CONTROL_API_PACKS_DEFAULT", tc.value)
			c, err := loadConfig()
			if err != nil {
				t.Fatal(err)
			}
			missing := newTenantPackReader(c, entitlementDB(t, &entitlementRowsDB{states: map[string]string{}}), install)
			if got := missing.on("agp.core")(ctx); got != tc.missing {
				t.Fatalf("missing row on = %v, want %v", got, tc.missing)
			}
			off := newTenantPackReader(c, entitlementDB(t, &entitlementRowsDB{states: map[string]string{"agp.core": "off"}}), install)
			if got := off.on("agp.core")(ctx); got != tc.off {
				t.Fatalf("explicit off row on = %v, want %v", got, tc.off)
			}
		})
	}
	// buildPluginDeps builds the one reader every composed service (retention, HITL,
	// maker-checker) takes its checks from; read over a fake database, it follows the flag.
	for name, tc := range map[string]struct {
		environment, value string
		missing            bool
	}{
		"deps_reader_unset":   {"staging", "", false},
		"deps_reader_enabled": {"local", "enabled", true},
	} {
		t.Run(name, func(t *testing.T) {
			baseEnv(t, tc.environment)
			env := pluginEnv(t)
			for k, v := range env {
				t.Setenv(k, v)
			}
			t.Setenv("CONTROL_API_PACKS_DEFAULT", tc.value)
			_, deps, err := startWorker(t)
			if err != nil {
				t.Fatal(err)
			}
			if deps.packs.db != deps.db || deps.packs.install == nil {
				t.Fatalf("deps reader %+v is not over the worker database and install entitlements", deps.packs)
			}
			r := deps.packs
			r.db = entitlementDB(t, &entitlementRowsDB{states: map[string]string{}})
			if got := r.on(exectemporal.PackID)(ctx); got != tc.missing {
				t.Fatalf("deps reader: missing exec.temporal row on = %v, want %v", got, tc.missing)
			}
		})
	}
	for name, tc := range map[string]struct{ environment, value string }{
		"bad_value":         {"local", "on"},
		"bad_case":          {"local", "Enabled"},
		"staging_refused":   {"staging", "enabled"},
		"prod_saas_refused": {"prod-saas", "enabled"},
	} {
		t.Run(name, func(t *testing.T) {
			baseEnv(t, tc.environment)
			t.Setenv("CONTROL_API_PACKS_DEFAULT", tc.value)
			if _, _, err := startWorker(t); err == nil || !strings.Contains(err.Error(), "CONTROL_API_PACKS_DEFAULT") {
				t.Fatalf("start with CONTROL_API_PACKS_DEFAULT=%q in %s: %v", tc.value, tc.environment, err)
			}
		})
	}
	for name, tc := range map[string]struct {
		environment, value string
		gauge              float64
	}{
		"local_accepted":     {"local", "enabled", 1},
		"dedicated_accepted": {"dedicated", "enabled", 1},
		"unset_gauge_zero":   {"staging", "", 0},
	} {
		t.Run(name, func(t *testing.T) {
			baseEnv(t, tc.environment)
			t.Setenv("CONTROL_API_PACKS_DEFAULT", tc.value)
			c, err := loadConfig()
			if err != nil || c.packsDefault != (tc.gauge == 1) {
				t.Fatalf("packsDefault %v err %v", c.packsDefault, err)
			}
			if c.plugins, err = loadPluginConfig(c); err != nil {
				t.Fatal(err)
			}
			reg := prometheus.NewRegistry()
			deps, err := buildPluginDeps(c, reg)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(deps.close)
			if v, ok := gaugeValue(t, reg, "worker_packs_default_enabled", ""); !ok || v != tc.gauge {
				t.Fatalf("worker_packs_default_enabled = %v (present %v), want %v", v, ok, tc.gauge)
			}
		})
	}
}

// TestRetentionPluginRegistered: with the hybrid retention plugin requested,
// the registry contains agp.hybrid.HybridRetentionWorkflow, entitled exactly while agp.hybrid
// and exec.temporal are on; unrequested, it is not registered. The worker creates no schedules
//: each data plane's schedule is ensured on its own registration path.
func TestRetentionPluginRegistered(t *testing.T) {
	c, deps := allPluginDeps()
	reg, err := registry(c, deps)
	if err != nil {
		t.Fatal(err)
	}
	has := func(e kernel.Entitlements) bool {
		plan, err := reg.Entitled(e, []string{hybridretention.WorkflowName})
		if err != nil {
			t.Fatal(err)
		}
		return len(plan) == 1 && plan[0].Name == hybridretention.WorkflowName && plan[0].Pack == hybridretention.Pack
	}
	if !has(ents(exectemporal.PackID, hybridretention.Pack)) {
		t.Fatal("agp.hybrid on: retention workflow not entitled")
	}
	if has(ents(exectemporal.PackID)) || has(ents(hybridretention.Pack)) {
		t.Fatal("agp.hybrid or exec.temporal off: retention workflow entitled")
	}
	c.plugins.retention = false
	if reg, err = registry(c, deps); err != nil {
		t.Fatal(err)
	}
	for _, name := range reg.Names() {
		if name == hybridretention.WorkflowName {
			t.Fatal("retention not requested but registered")
		}
	}
}

// TestPackReaderBuiltOnce: the worker has exactly one
// per-tenant pack reader. Over the package's non-test sources, newTenantPackReader is called
// once (in buildPluginDeps), tenantPackReader is a composite literal only inside
// newTenantPackReader, and entitlement.NewPostgres is called only by tenantEntitlements, so no
// call site can carry its own CONTROL_API_PACKS_DEFAULT reading.
func TestPackReaderBuiltOnce(t *testing.T) {
	fset := token.NewFileSet()
	pkgs, err := parser.ParseDir(fset, ".", func(fi os.FileInfo) bool { return !strings.HasSuffix(fi.Name(), "_test.go") }, 0)
	if err != nil {
		t.Fatal(err)
	}
	callers := map[string][]string{}
	var enclosing func(n ast.Node, fn string)
	enclosing = func(n ast.Node, fn string) {
		ast.Inspect(n, func(n ast.Node) bool {
			switch x := n.(type) {
			case *ast.FuncDecl:
				if x.Body != nil {
					enclosing(x.Body, x.Name.Name)
				}
				return false
			case *ast.CompositeLit:
				if id, ok := x.Type.(*ast.Ident); ok && id.Name == "tenantPackReader" {
					callers["literal tenantPackReader"] = append(callers["literal tenantPackReader"], fn)
				}
			case *ast.CallExpr:
				switch f := x.Fun.(type) {
				case *ast.Ident:
					if f.Name == "newTenantPackReader" {
						callers[f.Name] = append(callers[f.Name], fn)
					}
				case *ast.SelectorExpr:
					if id, ok := f.X.(*ast.Ident); ok && id.Name == "entitlement" && f.Sel.Name == "NewPostgres" {
						callers["entitlement.NewPostgres"] = append(callers["entitlement.NewPostgres"], fn)
					}
				}
			}
			return true
		})
	}
	for _, pkg := range pkgs {
		for _, f := range pkg.Files {
			for _, d := range f.Decls {
				if fd, ok := d.(*ast.FuncDecl); ok {
					enclosing(fd, "")
				}
			}
		}
	}
	for what, want := range map[string]string{
		"newTenantPackReader":      "buildPluginDeps",
		"literal tenantPackReader": "newTenantPackReader",
		"entitlement.NewPostgres":  "tenantEntitlements",
	} {
		if got := callers[what]; len(got) != 1 || got[0] != want {
			t.Fatalf("%s is built in %v; want exactly once, in %s", what, got, want)
		}
	}
}

// TestRetentionRegistersHybridExpiredCounter: the expiry sweep runs in the worker, so
// hybrid_producer_expired_total must be on the worker registry when the retention plugin is on.
func TestRetentionRegistersHybridExpiredCounter(t *testing.T) {
	baseEnv(t, "local")
	t.Setenv("WORKER_DATABASE_URL_FILE", secretFile(t, "database-url", "postgres://tenancy_app:pw@127.0.0.1:5432/platform?sslmode=disable\n"))
	c, err := loadConfig()
	if err != nil {
		t.Fatal(err)
	}
	c.plugins = pluginConfig{retention: true}
	reg := prometheus.NewRegistry()
	deps, err := buildPluginDeps(c, reg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(deps.close)
	families, err := reg.Gather()
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range families {
		if f.GetName() == "hybrid_producer_expired_total" {
			return
		}
	}
	t.Fatal("hybrid_producer_expired_total not registered on the worker registry")
}
