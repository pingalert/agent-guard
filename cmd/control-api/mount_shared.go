package main

// Shared plane group (spec §2) and the composition helpers every group uses: per-tenant pack
// checks, the Temporal starter/registry and the policy sources.

import (
	"context"
	"database/sql"
	deprovisionwf "github.com/pingalert/agent-guard/internal/exec/temporal/deprovision"
	sodwf "github.com/pingalert/agent-guard/internal/exec/temporal/sod"
	"github.com/pingalert/agent-guard/internal/modules/governance/sod"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/pingalert/agent-guard/internal/exec/modelgw"
	exectemporal "github.com/pingalert/agent-guard/internal/exec/temporal"
	hitlwf "github.com/pingalert/agent-guard/internal/exec/temporal/hitl"
	"github.com/pingalert/agent-guard/internal/exec/temporal/hybridretention"
	"github.com/pingalert/agent-guard/internal/exec/toolgw"
	"github.com/pingalert/agent-guard/internal/modules/governance/compliance"
	"github.com/pingalert/agent-guard/internal/modules/governance/risk/preview"
	"github.com/pingalert/agent-guard/internal/shared/audit/decisionlog"
	"github.com/pingalert/agent-guard/internal/shared/directory"
	"github.com/pingalert/agent-guard/internal/shared/identity"
	"github.com/pingalert/agent-guard/internal/shared/identity/scim"
	"github.com/pingalert/agent-guard/internal/shared/kernel"
	"github.com/pingalert/agent-guard/internal/shared/kill"
	"github.com/pingalert/agent-guard/internal/shared/metering"
	"github.com/pingalert/agent-guard/internal/shared/rbac"
	"github.com/pingalert/agent-guard/internal/shared/rbac/binding"
	"github.com/pingalert/agent-guard/internal/shared/ssf"
	"github.com/pingalert/agent-guard/internal/shared/statuspage"
	"github.com/pingalert/agent-guard/internal/shared/telemetry"
	"github.com/pingalert/agent-guard/internal/shared/tenancy"

	"go.temporal.io/sdk/workflow"
)

type riskDecider = preview.Decider

// signalClient is satisfied by client.Client.
type signalClient interface {
	SignalWorkflow(ctx context.Context, workflowID, runID, signalName string, arg interface{}) error
}

// temporalDeps is the Temporal connection the control API starts, signals and schedules
// through.
// client.Client satisfies every field.
type temporalDeps struct {
	executor  exectemporal.WorkflowExecutor
	signals   signalClient
	schedules hybridretention.ScheduleClient
	// taskQueue is the main worker queue (hitl, maker-checker).
	taskQueue string
}

// policySources are the OPA policies loaded from CONTROL_API_POLICY_DIR at boot.
type policySources struct {
	riskMap *toolgw.RiskMap
	// makerChecker is governance/maker_checker.rego (compiled at mount with the cap config).
	makerChecker string
}

// loadPolicies compiles the policies under dir (the repository layout policies/<plane>/*.rego).
// An unset dir loads nothing (modules without a policy fail closed); a set dir with a missing
// or invalid policy stops the process.
func loadPolicies(dir string) (policySources, error) {
	var p policySources
	if dir == "" {
		return p, nil
	}
	read := func(rel string) (string, error) {
		raw, err := readBounded(filepath.Join(dir, rel))
		if err != nil {
			return "", fmt.Errorf("policy %s unreadable", rel)
		}
		return string(raw), nil
	}
	src, err := read("governance/risk_map.rego")
	if err != nil {
		return p, err
	}
	if p.riskMap, err = toolgw.NewRiskMap(src); err != nil {
		return p, errors.New("policy governance/risk_map.rego invalid")
	}
	if src, err = read("governance/maker_checker.rego"); err != nil {
		return p, err
	}
	if _, err = sod.NewPolicy(src, sod.DefaultCapConfig()); err != nil {
		return p, errors.New("policy governance/maker_checker.rego invalid")
	}
	p.makerChecker = src
	return p, nil
}

// packOn is the module-level per-tenant check: every pack must be enabled.
func (d *deps) packOn(ids ...kernel.PackID) func(context.Context) bool {
	return func(ctx context.Context) bool {
		if d.ents == nil || len(ids) == 0 {
			return false
		}
		for _, id := range ids {
			state, err := d.ents.State(ctx, id)
			if err != nil || state != kernel.PackEnabled {
				return false
			}
		}
		return true
	}
}

// workflowPacks are the packs a workflow start may depend on.
var workflowPacks = []kernel.PackID{packExecTemporal, "agp.identity"}

// tenantEntitlements is the Starter's per-tenant entitlement source.
func (d *deps) tenantEntitlements(ctx context.Context) (kernel.Entitlements, error) {
	if d.ents == nil {
		return nil, errors.New("entitlements unavailable")
	}
	out := kernel.Entitlements{}
	for _, id := range workflowPacks {
		state, err := d.ents.State(ctx, id)
		if err != nil {
			return nil, err
		}
		out[id] = state
	}
	return out, nil
}

// startDefinitionsOnly is the registered function of workflows the control API only starts by
// name (they execute in cmd/worker-temporal).
func startDefinitionsOnly(workflow.Context, hitlwf.Input) (hitlwf.Result, error) {
	return hitlwf.Result{}, errors.New("control-api never executes workflows")
}

func startSoDDefinitionsOnly(workflow.Context, sodwf.Input) (sodwf.Result, error) {
	return sodwf.Result{}, errors.New("control-api never executes workflows")
}

func startCascadeDefinitionsOnly(workflow.Context, deprovisionwf.CascadeInput) (deprovisionwf.CascadeResult, error) {
	return deprovisionwf.CascadeResult{}, errors.New("control-api never executes workflows")
}

func startSweepDefinitionsOnly(workflow.Context, deprovisionwf.SweepInput) (deprovisionwf.SweepResult, error) {
	return deprovisionwf.SweepResult{}, errors.New("control-api never executes workflows")
}

// workflowRegistry lists the workflows the control API may start.
func workflowRegistry() (*exectemporal.Registry, error) {
	r := exectemporal.NewRegistry()
	if err := r.Register(exectemporal.WorkflowDefinition{Name: hitlwf.WorkflowName, Pack: hitlwf.Pack, Func: startDefinitionsOnly}); err != nil {
		return nil, err
	}
	// the maker-checker wait (started here, executed by the worker).
	if err := r.Register(exectemporal.WorkflowDefinition{Name: sodwf.WorkflowName, Pack: sodwf.Pack, Func: startSoDDefinitionsOnly}); err != nil {
		return nil, err
	}
	// the deprovision cascade (started here after a SCIM deprovision) and the sweep its
	// tenant schedule starts; both execute in the worker.
	if err := r.Register(exectemporal.WorkflowDefinition{Name: deprovisionwf.CascadeWorkflowName, Pack: deprovisionwf.Pack, Func: startCascadeDefinitionsOnly}); err != nil {
		return nil, err
	}
	if err := r.Register(exectemporal.WorkflowDefinition{Name: deprovisionwf.SweeperWorkflowName, Pack: deprovisionwf.Pack, Func: startSweepDefinitionsOnly}); err != nil {
		return nil, err
	}
	return r, nil
}

// starter is the P1 Starter on a task queue (tenant from context, entitled at start).
func (d *deps) starter(taskQueue string) exectemporal.Starter {
	reg, err := workflowRegistry()
	if err != nil || d.temporal == nil {
		return exectemporal.Starter{}
	}
	return exectemporal.Starter{Executor: d.temporal.executor, TaskQueue: taskQueue, Registry: reg, Entitlements: d.tenantEntitlements}
}

// identityConfig is the /auth handler's configuration: the install's session lifetime (CONTROL_API_SESSION_IDLE_TTL,
// CONTROL_API_SESSION_ABSOLUTE_TTL; console P0-1) and the request path's own role resolution
// (authenticator.authenticate), so the role /auth/session reports is the role the session's requests are authorized as.
func (d *deps) identityConfig() identity.Config {
	return identity.Config{IssuerName: "agent-guard", PublicBase: func() string { return d.cfg.publicBase },
		IdleTTL: d.cfg.sessionIdleTTL, AbsoluteTTL: d.cfg.sessionAbsoluteTTL, StateTTL: 10 * time.Minute, RoleOf: d.sessionRole(),
		CapabilitiesOf: sessionCapabilities, Admit: d.installAdmit(d.sessionAdmit()), TenantName: d.tenantName, BootstrapAdmin: d.isBootstrapAdmin,
		Tenant: d.loginTenant()}
}

// identityDeps are the /auth adapters with the session store and, when a database is
// configured, the login/logout audit sink (X20) and the recorded sign-in principals; without one
// both stay nil.
func (d *deps) identityDeps() identity.Deps {
	login := d.login
	login.Store = d.sessions
	login.Health = d.identityHealthHooks()
	if d.db != nil {
		sink := identityAuditSink{db: d.db}
		if d.completionMetrics != nil {
			sink.result = d.completionMetrics.identityAudit
		}
		login.Audit = sink
		if login.Logins == nil {
			login.Logins = identity.NewPostgresLogins(d.db)
		}
		if d.completionMetrics != nil {
			login.LoginRecorded = func(result string) { d.completionMetrics.loginRecords.WithLabelValues(result).Inc() }
		}
	}
	return login
}

// newInnerMux is a mux whose unmatched paths are the indistinguishable 404.
func newInnerMux() *http.ServeMux {
	mux := http.NewServeMux()
	mux.HandleFunc("/", notFound)
	return mux
}

// killManageCapability is the session-only capability for the kill switch: the kill handler
// admits operator and admin (kill.RoleMayEngage), a rule outside the reviewed RBAC matrix.
const killManageCapability = "kill.manage"

// sessionCapabilities is what GET /auth/session advertises for role so the UI can gate its nav
// and actions: the role's RBAC matrix capabilities plus kill.manage where the kill handler
// admits the role. It never authorizes anything; every API handler still checks.
func sessionCapabilities(role string) []string {
	capabilities := rbac.Capabilities(role)
	if kill.RoleMayEngage(role) {
		capabilities = append(capabilities, killManageCapability)
	}
	return capabilities
}

// sessionRole is identity.Config.RoleOf: the request path's own resolution, in the session's tenant, so the role
// /auth/session reports is the role the session's requests are authorized as. A store failure (503) logs
// role_mapping.unavailable, without ids, as the request path does.
func (d *deps) sessionRole() func(ctx context.Context, tenantID string, groups []string) (string, bool, error) {
	resolver := d.roleResolver()
	return func(ctx context.Context, tenantID string, groups []string) (string, bool, error) {
		role, ok, err := resolver.Resolve(ctx, tenantID, groups)
		if err != nil {
			slog.Warn("role_mapping.unavailable", "path", "/auth/session")
		}
		return role, ok, err
	}
}

func mountShared(d *deps, h map[string]http.Handler) error {
	// Public: /status (install-level enable only), /readyz, /auth/*.
	if d.cfg.statusPage {
		src := d.status
		if src == nil {
			src = statuspage.SourceFunc(func(context.Context) map[statuspage.Signal]statuspage.Reading { return nil })
		}
		h["shared/statuspage.Handler"] = statuspage.Handler(src, time.Now, statuspage.DefaultStaleAfter)
	}
	if d.tele != nil {
		h["shared/telemetry.Readiness"] = d.tele.Readiness(d.readiness)
	} else {
		h["shared/telemetry.Readiness"] = telemetry.Readiness(d.readiness)
	}
	if d.sessions != nil {
		h["shared/identity.NewHandler"] = identity.NewHandler(d.identityConfig(), d.identityDeps())
	}

	// P0-7: the public setup status, always composed (without a session store its facts read unknown).
	h["shared/identity.NewSetupStatusHandler"] = identity.NewSetupStatusHandler(d.identityHealth())
	// The console's identity provider view (entitlement.manage), always composed: it reads install config, the
	// session store's health facts and the identity health (identity_reads.go).
	h["shared/identity.NewProviderHandler"] = identity.NewProviderHandler(d.identityProvider())

	// Audit trail: unchanged installCXAudit, mounted on an inner mux behind the chain.
	auditMux := newInnerMux()
	installCXAudit(auditMux, d.resolved, d.cfg.local)
	h["shared/audit.Register"] = auditMux
	// the SIEM export operations (siem_export.go); off, they answer as absent routes.
	h["shared/audit/archive.NewExportsHandler"] = d.siemExportHandler()

	// Model gateway direct route (exec.modelgw); without a gateway it is 503.
	if d.gateway != nil {
		gwMux := newInnerMux()
		if _, err := modelgw.Register(gwMux, d.resolved, modelgw.Config{Enabled: true, Gateway: d.gateway}); err != nil {
			return err
		}
		h["exec/modelgw.Register"] = gwMux
		// the OpenAI-compatible chat completions route over the same gateway (chat_completions.go).
		chat, err := d.chatCompletions()
		if err != nil {
			return err
		}
		h["exec/modelgw/openai.NewHandler"] = chat
	}
	// S3: tool-gw's injection classifier; without CONTROL_API_INJECTION_MODEL it is 503.
	classify, err := d.injectionClassify()
	if err != nil {
		return err
	}
	if classify != nil {
		h["exec/modelgw.NewInjectionHandler"] = classify
	}

	if d.db == nil {
		return nil
	}
	store, err := tenancy.NewPostgres(d.db, tenancy.TopologyPooled)
	if err != nil {
		return err
	}
	h["shared/tenancy.NewHandler"] = tenancy.NewHandler(store)
	h["shared/directory.NewHandler"] = directory.NewHandler(directory.NewService(d.db))
	// A person, their groups and mapped role for the console (entitlement.manage, identity_reads.go).
	h["shared/directory.NewPersonHandler"] = directory.NewPersonHandler(d.personReader(), d.mappedRole())
	// the tenant's role mapping and its history (role_mapping.go); writes go through the role_mapping
	// change request.
	h["shared/rbac/rolemap.NewHandler"] = d.roleMappingHandler()
	h["shared/rbac/binding.NewHandler"] = binding.NewHandler(binding.NewService(d.db))
	// Console P0-2: the admin session routes (principal_sessions.go); without a session store they answer 503.
	if d.sessions != nil {
		h["shared/identity.NewPrincipalSessionsHandler"] = identity.NewPrincipalSessionsHandler(d.identityConfig(), d.identityDeps(), d.principalLogin())
	}
	h["shared/tenancy.NewLifecycleHandler"] = tenancy.NewLifecycleHandler(tenancy.NewLifecycle(d.db, store, metering.Journal{},
		d.lifecycleOptions()...))
	// SCIM: mounted only with CONTROL_API_SCIM=enabled; unset, the entry stays
	// nil and every SCIM route answers 503. The handler authenticates its own bearer.
	if d.cfg.scimEnabled {
		sd, err := d.scimHandlerDeps()
		if err != nil {
			return fmt.Errorf("SCIM session revoker: %w", err)
		}
		h["shared/identity/scim.NewHandler"] = scim.NewHandler(scim.Config{Enabled: true, Environment: d.cfg.environment, IssuerName: d.cfg.scimIssuerName}, sd)
	}
	// SCIM tokens minted, listed and revoked through the API (scim_tokens.go); nil (503) unless SCIM is enabled.
	h["shared/identity/scim.NewTokenHandler"] = d.scimTokenHandler()
	// P0-5: first-run setup (503 without a database).
	h["shared/identity/setup.NewHandler"] = d.setupHandler()
	// the policy decision log (agp.policy), read from the rows tool-gw writes.
	h["shared/audit/decisionlog.NewHandler"] = decisionlog.NewHandler(decisionlog.NewService(d.db, decisionlog.WithPack(d.packOn(decisionlog.Pack))))
	// the compliance report export (pack agp.policy), reading the same decision log.
	h["modules/governance/compliance.NewHandler"] = compliance.NewHandler(compliance.NewService(d.db, compliance.WithPack(d.packOn(compliance.Pack)), compliance.WithSigner(d.cfg.verdictKey), compliance.WithKeyring(d.cfg.verdictKeyring)))
	// Kill API: with the publisher composed, the recovery routes are registered
	// first (kill.NewHandler copies the process-wide RegisterHTTP list when it builds its mux),
	// then the handler. Unconfigured, the entry stays nil and every kill route answers 503.
	if d.kill != nil {
		if err := processKillRecovery.bind(d.kill.svc); err != nil {
			return err
		}
		h["shared/kill.NewHandler"] = kill.NewHandler(d.kill.svc)
	}
	// the SSF/CAEP receiver; unconfigured, the public entry stays nil and its route is the 404.
	if d.ssf != nil {
		h["shared/ssf.NewHandler"] = ssf.NewHandler(d.ssf.receiver)
	}
	return nil
}

// killRecoveryGuard binds kill.RegisterRecoveryRoutes to one service per process: the
// registration is process-wide and refuses a second one, and the kill package is not changed
// (1). compose may run more than once on the same deps (same service: no-op).
type killRecoveryGuard struct {
	mu       sync.Mutex
	svc      *kill.Service
	register func(*kill.Service) error
}

var processKillRecovery = &killRecoveryGuard{register: kill.RegisterRecoveryRoutes}

func (g *killRecoveryGuard) bind(svc *kill.Service) error {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.svc != nil {
		if g.svc == svc {
			return nil
		}
		return errors.New("kill: recovery routes are bound to another service in this process")
	}
	if err := g.register(svc); err != nil {
		return err
	}
	g.svc = svc
	return nil
}

// tenantName is the tenant's display name for GET /auth/session: the name of its organization,
// read in a tenant-bound transaction. A failed or empty read is "" and the field is omitted, so
// the session answer never fails on it.
func (d *deps) tenantName(ctx context.Context, tenantID string) string {
	if d.db == nil || tenantID == "" {
		return ""
	}
	name, err := readTenantName(ctx, d.db, tenantID)
	if err != nil {
		return ""
	}
	return name
}

func readTenantName(ctx context.Context, db *sql.DB, tenantID string) (string, error) {
	tctx, err := tenancy.WithTenant(ctx, tenantID)
	if err != nil {
		return "", err
	}
	tx, err := db.BeginTx(tctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return "", err
	}
	defer tx.Rollback()
	if err = tenancy.BindTx(tctx, tx); err != nil {
		return "", err
	}
	var name string
	err = tx.QueryRowContext(tctx, `SELECT o.name FROM tenants t JOIN organizations o ON o.id = t.organization_id AND o.tenant_id = t.tenant_id
		WHERE t.id = $1 AND t.tenant_id = $1`, tenantID).Scan(&name)
	if errors.Is(err, sql.ErrNoRows) {
		return "", nil
	}
	return strings.TrimSpace(name), err
}
