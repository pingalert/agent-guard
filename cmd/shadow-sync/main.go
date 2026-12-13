// Command shadow-sync is the scheduled shadow-agent discovery job: one run pulls every enabled
// connector of the tenant connector registry (governance 0050) through shadow.CronRunner, which only calls
// shadow.Service.Sync (the on-demand route's own sync, so a scheduled and an on-demand run write the same rows). The
// chart's CronJob (templates/shadow-inventory-cron.yaml) runs it; docs/operator/shadow-inventory.md.
//
// The tenants are those governance 0051's shadow_connector_tenants() lists (ids only; the login must be in role
// shadow_sync_app); each tenant's enabled, live rows are read in a transaction bound to that tenant and built once
// for the run. Everything is read from the environment and projected files; nothing secret is accepted on the
// command line and nothing is read before the configuration has been validated:
//
//	SHADOW_SYNC_DATABASE_URL_FILE      DSN of a login in roles tenancy_app and shadow_sync_app, subject to row-level security
//	SHADOW_SYNC_AUTH_DIR               the mounted Secret: tenants/<tenant>/shadow-connectors/<name> is its key <tenant>.<name>
//	SHADOW_SYNC_EGRESS_ALLOWED_HOSTS   exact lowercase host:port list the connectors' endpoints must be on
//	SHADOW_SYNC_PRINCIPAL_ID           the service principal the sync acts as (role operator)
//	SHADOW_SYNC_ENVIRONMENT            the ActionEnvelopeV1 environment (the topology)
//	SHADOW_SYNC_SCHEDULE               the CronJob's five-field schedule (the runner's own check)
//	SHADOW_SYNC_VENDOR_FEEDS           live (default when unset) or recorded: the vendor registry kinds replay
//	                                   their embedded pages with no credential, signature or network; recorded needs
//	                                   SHADOW_SYNC_ENVIRONMENT=local
//	PLATFORM_ENTITLEMENTS_FILE         install entitlements: agp.core, agp.shadow, agp.shadow.saas_inventory enabled
//
// Flag: --run-budget D (1m to 2h, default 50m): the most the whole run may take; the connectors not reached are not
// synced and the run exits 1.
//
// Output is one JSON object on stdout: counts, and tenant and connector ids with an ErrorV1 code for each connector
// that failed (never an endpoint, a credential or feed content). Exit status: 0 every connector synced (a tenant whose
// agp.shadow is off is counted, not a failure; no enabled connector anywhere is a run with nothing to do); 4 at least
// one connector failed or could not be built, the others ran; 1 anything else (configuration, the database or its
// login, the registry unreadable, the pack off for the installation, the budget).
package main

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/pingalert/agent-guard/cmd/internal/inventorykinds"
	"github.com/pingalert/agent-guard/internal/modules/governance/agent"
	"github.com/pingalert/agent-guard/internal/modules/governance/shadow"
	"github.com/pingalert/agent-guard/internal/shared/edition"
	"github.com/pingalert/agent-guard/internal/shared/entitlement"
	"github.com/pingalert/agent-guard/internal/shared/kernel"
	"github.com/pingalert/agent-guard/internal/shared/netutil"
	"github.com/pingalert/agent-guard/internal/shared/types"
	_ "github.com/lib/pq"
)

const (
	exitFailed     = 1
	exitConnectors = 4

	maxFile          = 1 << 20
	defaultRunBudget = 50 * time.Minute
)

var (
	stderr io.Writer = os.Stderr
	stdout io.Writer = os.Stdout
)

func main() {
	os.Exit(run(os.Args[1:], os.Getenv))
}

func fail(format string, args ...any) int {
	fmt.Fprintf(stderr, "shadow-sync: "+format+"\n", args...)
	return exitFailed
}

// config is the validated environment.
type config struct {
	dsnFile, authDir, entitlementsFile string
	cronSchedule                       string
	egress                             []string
	actor                              shadow.Actor
	runBudget                          time.Duration
	vendorRecorded                     bool // SHADOW_SYNC_VENDOR_FEEDS=recorded (local only)
}

// loadConfig validates every setting before any file is read or connection opened. An error names the setting,
// never its value.
func loadConfig(args []string, getenv func(string) string) (config, error) {
	flags := flag.NewFlagSet("shadow-sync", flag.ContinueOnError)
	flags.SetOutput(stderr)
	budget := flags.Duration("run-budget", defaultRunBudget, "the most the whole run may take (1m to 2h)")
	if err := flags.Parse(args); err != nil || flags.NArg() != 0 {
		return config{}, errors.New("usage: shadow-sync [--run-budget D]")
	}
	if *budget < time.Minute || *budget > 2*time.Hour {
		return config{}, errors.New("--run-budget must be within 1m and 2h")
	}
	c := config{runBudget: *budget}
	for _, f := range []struct {
		env string
		to  *string
	}{
		{"SHADOW_SYNC_DATABASE_URL_FILE", &c.dsnFile}, {"SHADOW_SYNC_AUTH_DIR", &c.authDir}, {"PLATFORM_ENTITLEMENTS_FILE", &c.entitlementsFile},
	} {
		if *f.to = getenv(f.env); *f.to == "" {
			return config{}, fmt.Errorf("%s is not set", f.env)
		}
	}
	if !filepath.IsAbs(c.authDir) {
		return config{}, errors.New("SHADOW_SYNC_AUTH_DIR must be an absolute directory")
	}
	c.authDir = filepath.Clean(c.authDir)
	c.cronSchedule = getenv("SHADOW_SYNC_SCHEDULE")
	if shadow.DesiredWorkload(true, shadow.CronConfig{Enabled: true, Schedule: c.cronSchedule}) == 0 {
		return config{}, errors.New("SHADOW_SYNC_SCHEDULE is not a five-field cron schedule")
	}
	for _, host := range strings.Split(getenv("SHADOW_SYNC_EGRESS_ALLOWED_HOSTS"), ",") {
		if host = strings.TrimSpace(host); host != "" {
			c.egress = append(c.egress, host)
		}
	}
	if _, err := netutil.New(netutil.Config{AllowedHosts: c.egress}); err != nil || len(c.egress) == 0 {
		return config{}, errors.New("SHADOW_SYNC_EGRESS_ALLOWED_HOSTS must list exact lowercase host:port entries, at least one")
	}
	c.actor = shadow.Actor{PrincipalID: getenv("SHADOW_SYNC_PRINCIPAL_ID"), Role: "operator", Environment: getenv("SHADOW_SYNC_ENVIRONMENT"),
		RequestID: "01999999-0000-7000-8000-000000000001", TraceID: "0123456789abcdef0123456789abcdef", SpanID: "0123456789abcdef"}
	if !types.Valid(types.PrincipalID(c.actor.PrincipalID)) || !shadow.ValidActor(c.actor) {
		return config{}, errors.New("SHADOW_SYNC_PRINCIPAL_ID must be a UUIDv7 and SHADOW_SYNC_ENVIRONMENT a known environment")
	}
	switch getenv("SHADOW_SYNC_VENDOR_FEEDS") {
	case "", "live":
	case "recorded":
		if getenv("SHADOW_SYNC_ENVIRONMENT") != "local" {
			return config{}, errors.New("SHADOW_SYNC_VENDOR_FEEDS=recorded needs SHADOW_SYNC_ENVIRONMENT=local")
		}
		c.vendorRecorded = true
	default:
		return config{}, errors.New("SHADOW_SYNC_VENDOR_FEEDS must be live or recorded")
	}
	return c, nil
}

// readFile reads one operator-mounted file, bounded.
func readFile(path string) ([]byte, error) {
	b, err := fs.ReadFile(os.DirFS(filepath.Dir(path)), filepath.Base(path))
	if err != nil || len(b) > maxFile {
		return nil, errors.New("unreadable")
	}
	return b, nil
}

// installEntitlements reads the install entitlements and requires the three packs the job works under to be
// enabled: a job that could only fail every connector refuses to start.
func installEntitlements(path string) (kernel.Entitlements, error) {
	raw, err := readFile(path)
	if err != nil {
		return nil, errors.New("PLATFORM_ENTITLEMENTS_FILE unreadable")
	}
	var states map[string]string
	if err := json.Unmarshal(raw, &states); err != nil {
		return nil, errors.New("PLATFORM_ENTITLEMENTS_FILE is not a pack-to-state object")
	}
	ents := kernel.Entitlements{}
	for pack, state := range states {
		ents[kernel.PackID(pack)] = kernel.PackState(state)
	}
	for _, need := range []kernel.PackID{agent.Pack, shadow.Pack, shadow.SaaSInventoryPack} {
		if ents[need] != kernel.PackEnabled {
			return nil, fmt.Errorf("install entitlement %s is not enabled", need)
		}
	}
	return ents, nil
}

// tenantPacks reads each pack's state for the tenant in ctx (entitlement.Store.State, the tenant's own row under the
// install entitlements; a missing row is off) and is true only when every pack is enabled. A read that fails is
// counted in *unread and reads as off: the Service answers that job as not entitled, and summarize makes the run
// exit 1, never 0 (a database outage is not "off").
func tenantPacks(store *entitlement.Store, unread *int, ids ...kernel.PackID) func(context.Context) bool {
	return func(ctx context.Context) bool {
		for _, id := range ids {
			state, err := store.State(ctx, id)
			if err != nil {
				*unread++
				return false
			}
			if state != kernel.PackEnabled {
				return false
			}
		}
		return true
	}
}

func randomHex(n int) (string, error) {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	if strings.Trim(hex.EncodeToString(b), "0") == "" {
		b[0] = 1
	}
	return hex.EncodeToString(b), nil
}

// actorFor gives each job a fresh request, trace and span id under the service identity.
func actorFor(base shadow.Actor) func(string, string) shadow.Actor {
	return func(string, string) shadow.Actor {
		a := base
		if id, err := types.NewUUIDv7(); err == nil {
			a.RequestID = id
		}
		if t, err := randomHex(16); err == nil {
			a.TraceID = t
		}
		if s, err := randomHex(8); err == nil {
			a.SpanID = s
		}
		return a
	}
}

// defaultEdition is the edition without PLATFORM_LICENCE_FILE (I-11): the open-source edition. The package's
// edition_test.go init replaces it with a signed test licence.
var defaultEdition = edition.OSS()

// loadEdition reads PLATFORM_LICENCE_FILE and PLATFORM_LICENCE_DEV_PUBLIC_KEY_FILE; the development key counts only in
// a devlicence build whose raw SHADOW_SYNC_ENVIRONMENT is exactly local or ci (edition.DevKeyAllowed). A
// release build with the key set says so once on stderr. A fault runs as the open-source edition.
func loadEdition(getenv func(string) string) *edition.State {
	if !edition.DevLicenceBuild && getenv("PLATFORM_LICENCE_DEV_PUBLIC_KEY_FILE") != "" {
		fmt.Fprintf(stderr, "shadow-sync: warning: PLATFORM_LICENCE_DEV_PUBLIC_KEY_FILE is set: %s\n", edition.DevKeyRefused)
	}
	file := getenv("PLATFORM_LICENCE_FILE")
	if file == "" {
		return defaultEdition
	}
	return edition.Load(edition.LoadOptions{LicenceFile: file, DevKeyFile: getenv("PLATFORM_LICENCE_DEV_PUBLIC_KEY_FILE"),
		AllowDevKey: edition.DevKeyAllowed(getenv("SHADOW_SYNC_ENVIRONMENT"))})
}

// runtime is what the job builds registry rows with: the allow-list, the mounted Secret and the vendor kinds the
// edition seam admits, and no database, so the registry's own resolver (shadow.RegistryResolver, which
// reads and builds every connector of the tenant at each sync) resolves nothing here; the job's connectors are the
// set's, built once.
func runtime(cfg config, egress *netutil.AllowList, st *edition.State) shadow.RegistryRuntime {
	return shadow.RegistryRuntime{Egress: egress, Secrets: shadow.AuthDir(cfg.authDir),
		Kinds: inventorykinds.Builders(inventorykinds.Allowed(st), inventorykinds.Options{Recorded: cfg.vendorRecorded})}
}

// builder builds a registry row of its tenant with the registry's own Build: kind http_inventory (the SaaS inventory
// adapter, whose every dial passes the egress guard) or a vendor kind the runtime lists, enabled and live, the credential reference in the
// tenant's namespace, the endpoint still on the allow-list.
func builder(rt shadow.RegistryRuntime) shadow.ConnectorBuilder {
	return func(tenantID string, row shadow.ConnectorConfig) (shadow.Connector, error) {
		return row.Build(tenantID, rt)
	}
}

// newRunner is the pass: shadow.CronRunner over the set's jobs. A job's transient failure is not retried inside the
// pass (MaxAttempts 1): the next scheduled run is the retry, and the adapter's own bounded retry of the idempotent
// GET still applies.
func newRunner(svc *shadow.Service, set shadow.ScheduledSet, schedule string, installOn func(context.Context) bool) *shadow.CronRunner {
	return &shadow.CronRunner{Service: svc, Config: shadow.CronConfig{Enabled: true, Schedule: schedule}, Pack: installOn, Jobs: set.Jobs, MaxAttempts: 1}
}

// summary is what a run prints.
type summary struct {
	Jobs        int                  `json:"jobs"`
	Syncs       int                  `json:"syncs"`
	Created     int                  `json:"created"`
	NotEntitled int                  `json:"not_entitled"`
	Unread      int                  `json:"entitlements_unread"`
	Failures    map[string]int       `json:"failures"`
	Failed      []shadow.CronFailure `json:"failed"`
}

// summarize folds the connectors that could not be built into the pass's report and decides the exit status: 1 when
// an entitlement read failed (unread), else 4 when a connector failed or could not be built, else 0.
func summarize(report shadow.CronReport, rejected []shadow.CronFailure, unread int) (summary, int) {
	s := summary{Jobs: report.Syncs + report.NotEntitled + len(report.Failed) + len(rejected), Syncs: report.Syncs, Created: report.Created,
		NotEntitled: report.NotEntitled, Unread: unread, Failures: map[string]int{}, Failed: []shadow.CronFailure{}}
	for code, n := range report.Failures {
		s.Failures[code] += n
	}
	s.Failed = append(s.Failed, report.Failed...)
	for _, r := range rejected {
		s.Failures[r.Code]++
		s.Failed = append(s.Failed, r)
	}
	if s.Unread > 0 {
		return s, exitFailed
	}
	if len(s.Failed) > 0 {
		return s, exitConnectors
	}
	return s, 0
}

func run(args []string, getenv func(string) string) int {
	cfg, err := loadConfig(args, getenv)
	if err != nil {
		return fail("%v", err)
	}
	install, err := installEntitlements(cfg.entitlementsFile)
	if err != nil {
		return fail("%v", err)
	}
	egress, err := netutil.New(netutil.Config{AllowedHosts: cfg.egress})
	if err != nil {
		return fail("SHADOW_SYNC_EGRESS_ALLOWED_HOSTS is invalid")
	}
	dsn, err := readFile(cfg.dsnFile)
	if err != nil || strings.TrimSpace(string(dsn)) == "" {
		return fail("SHADOW_SYNC_DATABASE_URL_FILE unreadable")
	}
	db, err := sql.Open("postgres", strings.TrimSpace(string(dsn)))
	if err != nil {
		return fail("database unavailable")
	}
	defer db.Close()
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, os.Interrupt)
	defer stop()
	ctx, cancel := context.WithTimeout(ctx, cfg.runBudget)
	defer cancel()
	switch err := shadow.CheckScheduleLogin(ctx, db); {
	case errors.Is(err, shadow.ErrLoginBypassesRLS):
		return fail("database login refused: it is a superuser or has BYPASSRLS; the job needs a login subject to row-level security")
	case errors.Is(err, shadow.ErrLoginNotScheduler):
		return fail("database login refused: it must be in roles tenancy_app and shadow_sync_app (governance 0051)")
	case err != nil:
		return fail("database unavailable")
	}
	tenants, err := shadow.ConnectorTenants(ctx, db)
	if err != nil {
		return fail("the connector registry is unavailable")
	}
	rt := runtime(cfg, egress, loadEdition(getenv))
	set, err := shadow.LoadSchedule(ctx, tenants, shadow.RegistryRows(db), builder(rt), actorFor(cfg.actor))
	if err != nil {
		return fail("the connector registry is unavailable")
	}
	store := entitlement.NewPostgres(db, nil, nil, install)
	unread := 0
	packs := func(ids ...kernel.PackID) func(context.Context) bool { return tenantPacks(store, &unread, ids...) }
	agents := agent.NewService(db, agent.WithPack(packs(agent.Pack)))
	svc := shadow.NewService(db, agents, shadow.WithPack(packs(shadow.Pack)),
		shadow.WithConnectors(shadow.GateSaaSInventory(packs(shadow.SaaSInventoryPack), set.Resolver())))
	runner := newRunner(svc, set, cfg.cronSchedule, func(context.Context) bool { return store.InstallEnabled(shadow.Pack) })
	report, err := runner.RunOnce(ctx)
	switch {
	case err != nil:
		return fail("the job list is unavailable")
	case report.Skipped:
		return fail("the pass did nothing: agp.shadow is off for the installation")
	}
	out, code := summarize(report, set.Rejected, unread)
	enc := json.NewEncoder(stdout)
	enc.SetIndent("", "  ")
	_ = enc.Encode(out)
	if ctx.Err() != nil {
		return fail("the run budget ended the pass: connectors not reached are not synced")
	}
	if unread > 0 {
		return fail("%d entitlement reads failed: the jobs counted not_entitled may not be", unread)
	}
	return code
}
