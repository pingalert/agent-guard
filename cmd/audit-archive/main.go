// Command audit-archive is the audit archive job and independent verifier.
//
//	audit-archive export --tenant T --principal P                   archive new audit events (WORM segments)
//	audit-archive verify --tenant T --principal P --from F --to T   re-derive the hash chain from the archive
//	audit-archive sweep  --tenant T --principal P                   expire agent_trail links past 30 days unless held
//	audit-archive segment-sweep --tenant T --principal P           delete archive segments past their 365 days
//	audit-archive export|sweep|verify|segment-sweep --all-tenants [--tenant-budget D] [--run-budget D] [--lookback D]
//
// The per-tenant form acts as a service principal with the auditor role in exactly one tenant (its DSN is a
// tenancy_app login); it refuses the platform's fixed service principals. The --all-tenants form (
// the ops-jobs CronJobs) acts as the fixed archive service principal archive.ArchivePrincipalID in every
// tenant, one at a time (archive.FleetRunner). It refuses --tenant, --principal, --from and --to, and it refuses to
// start unless its login's only role is audit_archive_app (archive.CheckFleetBinding). The database DSN and
// object-store credentials are read from projected secret files; nothing secret is accepted on the command line.
// Output is JSON on stdout. Exit status of the per-tenant form: 0 ok, 2 verification failed (tampering or a missing
// segment), 1 any other error. Exit status of the --all-tenants form: 0 ok, 3 an archive failed verification or an
// export found a fork, 1 any other failure (2 is left to the Go runtime's crash status).
package main

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/pingalert/agent-guard/internal/shared/audit"
	"github.com/pingalert/agent-guard/internal/shared/audit/archive"
	"github.com/pingalert/agent-guard/internal/shared/storage/object"
	"github.com/pingalert/agent-guard/internal/shared/tenancy"
)

// stderr receives every refusal and flag error, stdout the fleet summary (the tests replace both).
var (
	stderr io.Writer = os.Stderr
	stdout io.Writer = os.Stdout
)

// fleetFlags are taken only with --all-tenants; perTenantFlags are refused with it.
var (
	fleetFlags     = []string{"tenant-budget", "run-budget", "lookback"}
	perTenantFlags = []string{"tenant", "principal", "from", "to"}
)

// fixedPrincipals are the platform's fixed service principals: hitl, sod workflow, sod executor, deprovision
// cascade, run reclaim, the archive principal, the kill containment, the taint watch and the SSF receiver. The
// per-tenant form refuses them, so its tenancy_app runs never write rows that read as another service's or as the
// archive jobs'.
var fixedPrincipals = map[string]bool{
	"00000000-0000-7000-8000-000000004171": true, "00000000-0000-7000-8000-000000004172": true,
	"00000000-0000-7000-8000-000000004173": true, "00000000-0000-7000-8000-000000004174": true,
	"00000000-0000-7000-8000-000000004175": true, archive.ArchivePrincipalID: true,
	"00000000-0000-7000-8000-000000004177": true, "00000000-0000-7000-8000-000000004178": true,
	"00000000-0000-7000-8000-000000004180": true,
}

func main() {
	os.Exit(run(os.Args[1:]))
}

func fail(format string, args ...any) int {
	fmt.Fprintf(stderr, "audit-archive: "+format+"\n", args...)
	return 1
}

func readSecretFile(env string) (string, error) {
	path := os.Getenv(env)
	if path == "" {
		return "", fmt.Errorf("%s is not set", env)
	}
	b, err := os.ReadFile(path) // #nosec G304 G703 -- path comes from an operator-set *_FILE env var in the job spec, not request input
	if err != nil {
		return "", fmt.Errorf("%s unreadable", env)
	}
	return strings.TrimSpace(string(b)), nil
}

func openStore() (object.ObjectStore, error) {
	access, err := readSecretFile("AUDIT_ARCHIVE_S3_ACCESS_KEY_FILE")
	if err != nil {
		return nil, err
	}
	secret, err := readSecretFile("AUDIT_ARCHIVE_S3_SECRET_KEY_FILE")
	if err != nil {
		return nil, err
	}
	var plain []string
	if host := os.Getenv("AUDIT_ARCHIVE_S3_PLAIN_HTTP_HOST"); host != "" {
		plain = []string{host}
	}
	return object.NewWithConfig(object.Config{Endpoint: os.Getenv("AUDIT_ARCHIVE_S3_ENDPOINT"), Bucket: os.Getenv("AUDIT_ARCHIVE_S3_BUCKET"),
		AccessKey: access, SecretKey: secret, Region: os.Getenv("AUDIT_ARCHIVE_S3_REGION"), PlainHTTPHosts: plain})
}

// objectLockRequired reads AUDIT_ARCHIVE_OBJECT_LOCK_REQUIRED: "true" or unset is required (fail closed), "false" is
// the local MinIO opt-out, anything else is an error.
func objectLockRequired() (bool, error) {
	switch os.Getenv("AUDIT_ARCHIVE_OBJECT_LOCK_REQUIRED") {
	case "", "true":
		return true, nil
	case "false":
		return false, nil
	}
	return false, errors.New("AUDIT_ARCHIVE_OBJECT_LOCK_REQUIRED must be true or false")
}

// lockGate is the Object Lock check export and segment-sweep run before touching the bucket.
func lockGate(store object.ObjectStore) error {
	required, err := objectLockRequired()
	if err != nil {
		return err
	}
	src, ok := store.(archive.LockSource)
	if !ok {
		return errors.New("the object store cannot report its Object Lock configuration")
	}
	if err := archive.EnforceObjectLock(src, archive.ClassAuditEvents, required, stderr); err != nil {
		var le *archive.LockError
		if errors.As(err, &le) {
			return fmt.Errorf("object lock check failed (%s): the bucket must be in COMPLIANCE mode with a default retention of at least 365 days", le.Reason)
		}
		return errors.New("object lock check failed (unavailable): the bucket's configuration could not be read")
	}
	return nil
}

func run(args []string) int {
	if len(args) == 0 {
		return fail("usage: audit-archive export|verify|sweep --tenant UUID --principal UUID [--from RFC3339 --to RFC3339], or export|verify|sweep --all-tenants")
	}
	fs := flag.NewFlagSet(args[0], flag.ContinueOnError)
	fs.SetOutput(stderr)
	tenant := fs.String("tenant", "", "tenant UUIDv7 (the only tenant this run touches)")
	principal := fs.String("principal", "", "service principal UUIDv7 (auditor role)")
	from := fs.String("from", "", "verify window start (RFC 3339)")
	to := fs.String("to", "", "verify window end (RFC 3339)")
	segmentSize := fs.Int("segment-size", archive.DefaultSegmentSize, "max events per segment")
	environment := fs.String("environment", "staging", "ActionEnvelopeV1 environment")
	allTenants := fs.Bool("all-tenants", false, "every tenant, one at a time, as the archive service principal")
	tenantBudget := fs.Duration("tenant-budget", archive.DefaultFleetTenantBudget, "--all-tenants: the most one tenant may take (1m to 2h)")
	runBudget := fs.Duration("run-budget", 0, "--all-tenants: the most the whole run may take (0 to 24h; 0 is no limit)")
	lookback := fs.Duration("lookback", archive.DefaultFleetVerifyLookback, "--all-tenants verify: how far back new segments are looked for (1h to 9600h)")
	if err := fs.Parse(args[1:]); err != nil {
		return 1
	}
	set := map[string]bool{}
	fs.Visit(func(f *flag.Flag) { set[f.Name] = true })
	if *allTenants {
		return runFleet(args[0], set, fleetOptions{segmentSize: *segmentSize, environment: *environment, tenantBudget: *tenantBudget,
			runBudget: *runBudget, lookback: *lookback})
	}
	for _, name := range fleetFlags {
		if set[name] {
			return fail("--%s needs --all-tenants", name)
		}
	}
	ctx, err := tenancy.WithTenant(context.Background(), *tenant)
	if err != nil {
		return fail("invalid --tenant")
	}
	ctx = audit.WithVerifiedIdentity(ctx, "auditor", *principal)
	if _, _, ok := audit.VerifiedIdentityFrom(ctx); !ok {
		return fail("invalid --principal")
	}
	if fixedPrincipals[strings.ToLower(*principal)] {
		return fail("--principal names a fixed service principal")
	}
	dsn, err := readSecretFile("AUDIT_ARCHIVE_DATABASE_URL_FILE")
	if err != nil {
		return fail("%v", err)
	}
	db, err := sql.Open("postgres", dsn)
	if err != nil {
		return fail("database unavailable")
	}
	defer db.Close()
	out := json.NewEncoder(os.Stdout)
	out.SetIndent("", "  ")
	switch args[0] {
	case "export":
		store, err := openStore()
		if err != nil {
			return fail("object store: %v", err)
		}
		if err := lockGate(store); err != nil { // export refuses a bucket without Object Lock
			return fail("%v", err)
		}
		summary, err := (&archive.Exporter{DB: db, Store: store, SegmentSize: *segmentSize, Environment: *environment}).Export(ctx)
		if err != nil {
			return fail("export: %v", err)
		}
		_ = out.Encode(summary)
	case "verify":
		store, err := openStore()
		if err != nil {
			return fail("object store: %v", err)
		}
		start, err1 := time.Parse(time.RFC3339Nano, *from)
		end, err2 := time.Parse(time.RFC3339Nano, *to)
		if err1 != nil || err2 != nil {
			return fail("--from and --to must be RFC 3339")
		}
		result, err := (archive.Verifier{Index: archive.PostgresSegmentIndex{DB: db}, Store: store, Swept: archive.SweptThrough(db)}).Verify(ctx, *tenant, start, end)
		if err != nil {
			return fail("verify: %v", err)
		}
		_ = out.Encode(result)
		if !result.OK {
			return 2
		}
	case "segment-sweep":
		store, err := openStore()
		if err != nil {
			return fail("object store: %v", err)
		}
		if err := lockGate(store); err != nil { // segment-sweep refuses a bucket without Object Lock
			return fail("%v", err)
		}
		deleter, ok := store.(archive.SegmentDeleter)
		if !ok {
			return fail("the object store cannot delete segment versions")
		}
		result, err := (&archive.SegmentSweeper{DB: db, Store: deleter}).Sweep(ctx)
		if err != nil {
			return fail("segment-sweep: %v", err)
		}
		_ = out.Encode(result)
	case "sweep":
		result, err := (&archive.RetentionSweeper{DB: db}).Sweep(ctx)
		if err != nil {
			return fail("sweep: %v", err)
		}
		_ = out.Encode(result)
	default:
		return fail("unknown command %q", args[0])
	}
	return 0
}

// fleetOptions are the --all-tenants settings.
type fleetOptions struct {
	segmentSize  int
	environment  string
	tenantBudget time.Duration
	runBudget    time.Duration
	lookback     time.Duration
}

// runFleet is the --all-tenants form. Every refusal comes before any secret file is read or connection opened.
func runFleet(command string, set map[string]bool, o fleetOptions) int {
	for _, name := range perTenantFlags {
		if set[name] {
			return fail("--%s is refused with --all-tenants: the run covers every tenant as the archive principal", name)
		}
	}
	mode := archive.FleetMode(command)
	switch mode {
	case archive.FleetExport, archive.FleetSweep, archive.FleetVerify, archive.FleetSegmentSweep:
	default:
		return fail("unknown command %q", command)
	}
	switch {
	case o.tenantBudget < time.Minute || o.tenantBudget > 2*time.Hour:
		return fail("--tenant-budget must be within 1m and 2h")
	case o.runBudget < 0 || o.runBudget > 24*time.Hour:
		return fail("--run-budget must be within 0 and 24h")
	case set["lookback"] && mode != archive.FleetVerify:
		return fail("--lookback is for verify only")
	case o.lookback < time.Hour || o.lookback > 400*24*time.Hour:
		return fail("--lookback must be within 1h and 9600h")
	case o.segmentSize < 1:
		return fail("--segment-size must be at least 1")
	}
	dsn, err := readSecretFile("AUDIT_ARCHIVE_DATABASE_URL_FILE")
	if err != nil {
		return fail("%v", err)
	}
	db, err := sql.Open("postgres", dsn)
	if err != nil {
		return fail("database unavailable")
	}
	defer db.Close()
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, os.Interrupt)
	defer stop()
	if o.runBudget > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, o.runBudget)
		defer cancel()
	}
	switch err := archive.CheckFleetBinding(ctx, db); {
	case errors.Is(err, archive.ErrFleetBinding):
		return fail("database binding refused: the login's only role must be %s (no superuser, BYPASSRLS, CREATEROLE, CREATEDB, REPLICATION, role switch or owned object)", archive.ArchiveDBRole)
	case err != nil:
		return fail("database unavailable")
	}
	runner := &archive.FleetRunner{DB: db, Tenants: archive.PostgresFleetTenants{DB: db}, SegmentSize: o.segmentSize,
		Environment: o.environment, TenantBudget: o.tenantBudget, VerifyLookback: o.lookback}
	if mode != archive.FleetSweep {
		store, err := fleetStore(mode)
		if err != nil {
			return fail("%v", err)
		}
		runner.Store = store
	}
	report, err := runner.Run(ctx, mode)
	if err != nil {
		return fail("%s: the tenant list is unavailable", command)
	}
	return emitFleet(stdout, report)
}

// fleetStore opens a fleet run's object store; export and segment-sweep then pass the Object Lock check (verify only
// reads).
func fleetStore(mode archive.FleetMode) (object.ObjectStore, error) {
	store, err := openStore()
	if err != nil {
		return nil, fmt.Errorf("object store: %v", err)
	}
	if mode != archive.FleetVerify {
		if err := lockGate(store); err != nil { // a fleet export or segment-sweep refuses a bucket without Object Lock
			return nil, err
		}
	}
	return store, nil
}

// emitFleet prints the run's summary (archive.FleetSummary: counts, and tenant ids only for tenants that need action)
// as JSON and returns the run's exit status.
func emitFleet(w io.Writer, r archive.FleetReport) int {
	out := json.NewEncoder(w)
	out.SetIndent("", "  ")
	_ = out.Encode(r.Summary())
	return r.ExitCode()
}
