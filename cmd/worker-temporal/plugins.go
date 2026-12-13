package main

// Plugin registration. The worker composes the governance workflow packages
// with their real dependencies; internal/exec never imports internal/modules, so this entrypoint
// is where the governance services meet the Temporal plugins:
//
//	HybridRetentionWorkflow      hybridretention.Plugin{Pruner: hybrid.Service}  (agp.hybrid)
//	HITLApprovalWorkflow         hitlwf.NewPlugin(hitl.WorkflowActivities)        (agp.identity)
//	MakerCheckerWorkflow         sodwf.NewPlugin(sod.WorkflowActivities)          (agp.identity)
//	                             with the in-process kill-recovery executor (governance.go)
//	DeprovisionCascadeWorkflow,  deprovisionwf.NewPlugin(deprovision.WorkflowActivities)  (agp.identity)
//	DeprovisionSweepWorkflow     with the dedicated evidence signer (deprovision.go)
//
// The data plane's workflows (publish, review, qualification expiry, eval, fixtures) left with
// it; config.go refuses their names. The worker creates no Temporal schedules and
// lists no tenants. Every per-tenant pack check reads the P0 entitlement store (tenant
// row) under the worker's mounted install entitlements, re-read on each call; with
// CONTROL_API_PACKS_DEFAULT=enabled a tenant without a row for an installed pack reads it as on
//.

import (
	"context"
	"database/sql"
	"errors"
	"os"

	exectemporal "github.com/pingalert/agent-guard/internal/exec/temporal"
	deprovisionwf "github.com/pingalert/agent-guard/internal/exec/temporal/deprovision"
	hitlwf "github.com/pingalert/agent-guard/internal/exec/temporal/hitl"
	"github.com/pingalert/agent-guard/internal/exec/temporal/hybridretention"
	sodwf "github.com/pingalert/agent-guard/internal/exec/temporal/sod"
	"github.com/pingalert/agent-guard/internal/modules/governance/hybrid"
	"github.com/pingalert/agent-guard/internal/shared/entitlement"
	"github.com/pingalert/agent-guard/internal/shared/kernel"
	"github.com/pingalert/agent-guard/internal/shared/storage/object"

	"github.com/lib/pq"
	"github.com/prometheus/client_golang/prometheus"
)

// pluginDeps are the production plugins' constructed dependencies (nil when not requested).
type pluginDeps struct {
	db       *sql.DB
	pruner   hybridretention.Pruner
	packs    tenantPackReader
	hitlActs hitlwf.Activities
	sodActs  sodwf.Activities
	// deprovisionActs are the cascade activities; deprovisionSigned reports an evidence signer.
	deprovisionActs   deprovisionwf.Activities
	deprovisionSigned bool
	close             func()
}

// entitlementSource returns the worker's trusted install entitlements (the mounted file).
type entitlementSource func(context.Context) (kernel.Entitlements, error)

// packStates is what a per-tenant pack check reads (entitlement.Store.State).
type packStates interface {
	State(context.Context, kernel.PackID) (kernel.PackState, error)
}

// tenantEntitlements is the P0 entitlement store over the install entitlements; with
// missingEnabled a missing tenant row for an installed pack reads as on
// (entitlement.MissingRowEnabled; refused at boot in staging and prod-saas).
func tenantEntitlements(db *sql.DB, ents kernel.Entitlements, missingEnabled bool) packStates {
	var opts []entitlement.Option
	if missingEnabled {
		opts = append(opts, entitlement.MissingRowEnabled())
	}
	return entitlement.NewPostgres(db, nil, nil, ents, opts...)
}

// tenantPackReader is the worker's one per-tenant pack reader. buildPluginDeps builds it once
// from the config (newTenantPackReader) and every composed service takes its pack check from it,
// so the CONTROL_API_PACKS_DEFAULT reading is decided in one place and no call site carries its
// own missing-row flag.
type tenantPackReader struct {
	db             *sql.DB
	install        entitlementSource
	missingEnabled bool
}

// newTenantPackReader is the only constructor: the missing-row reading follows c.packsDefault.
func newTenantPackReader(c config, db *sql.DB, install entitlementSource) tenantPackReader {
	return tenantPackReader{db: db, install: install, missingEnabled: c.packsDefault}
}

// check reports whether every pack is enabled for the tenant in ctx: the P0 entitlement store's
// tenant row under the install entitlements (re-read on every call, so an install-level disable
// applies at once), a missing row read as on when the reader's flag is set. Any lookup failure
// is an error.
func (r tenantPackReader) check(packs ...kernel.PackID) func(context.Context) (bool, error) {
	return func(ctx context.Context) (bool, error) {
		if r.db == nil || r.install == nil || len(packs) == 0 {
			return false, errors.New("entitlements unavailable")
		}
		ents, err := r.install(ctx)
		if err != nil {
			return false, err
		}
		store := tenantEntitlements(r.db, ents, r.missingEnabled)
		for _, p := range packs {
			state, err := store.State(ctx, p)
			if err != nil {
				return false, err
			}
			if state != kernel.PackEnabled {
				return false, nil
			}
		}
		return true, nil
	}
}

// on is check for callers that treat a failed lookup as off (fail closed).
func (r tenantPackReader) on(packs ...kernel.PackID) func(context.Context) bool {
	check := r.check(packs...)
	return func(ctx context.Context) bool {
		on, err := check(ctx)
		return err == nil && on
	}
}

// buildPluginDeps reads the requested plugins' secrets and constructs their dependencies.
// Connections are lazy (the pool dials on first use), so a reachable database is not a start
// condition, but every setting must be present and well formed.
func buildPluginDeps(c config, metrics prometheus.Registerer) (*pluginDeps, error) {
	d := &pluginDeps{close: func() {}}
	p := c.plugins
	packsDefault := prometheus.NewGauge(prometheus.GaugeOpts{Name: "worker_packs_default_enabled",
		Help: "1 when CONTROL_API_PACKS_DEFAULT=enabled reads a missing tenant entitlements row as on."})
	if c.packsDefault {
		packsDefault.Set(1)
	}
	if err := metrics.Register(packsDefault); err != nil {
		return nil, err
	}
	if !p.any() {
		return d, nil
	}
	install := entitlementSource(exectemporal.EntitlementFile(c.entitlementsFile))
	dsn, err := readSecretFile("WORKER_DATABASE_URL_FILE")
	if err != nil {
		return nil, err
	}
	if dsn == "" {
		return nil, errors.New("WORKER_DATABASE_URL_FILE: empty DSN")
	}
	if _, err := pq.NewConnector(dsn); err != nil {
		return nil, errors.New("WORKER_DATABASE_URL_FILE: invalid DSN")
	}
	db, err := sql.Open("postgres", dsn)
	if err != nil {
		return nil, errors.New("WORKER_DATABASE_URL_FILE: invalid DSN")
	}
	d.db, d.close = db, func() { _ = db.Close() }
	packs := newTenantPackReader(c, db, install)
	d.packs = packs
	fail := func(err error) (*pluginDeps, error) {
		d.close()
		return nil, err
	}
	var objects object.ObjectStore
	if p.hitl {
		access, err := readSecretFile("WORKER_S3_ACCESS_KEY_FILE")
		if err != nil {
			return fail(err)
		}
		secret, err := readSecretFile("WORKER_S3_SECRET_KEY_FILE")
		if err != nil {
			return fail(err)
		}
		var plain []string
		if p.objects.plainHTTPHost != "" {
			plain = []string{p.objects.plainHTTPHost}
		}
		store, err := object.NewWithConfig(object.Config{Endpoint: p.objects.endpoint, Bucket: p.objects.bucket, AccessKey: access,
			SecretKey: secret, Region: p.objects.region, PlainHTTPHosts: plain})
		if err != nil {
			return fail(errors.New("WORKER_S3_*: object store rejected"))
		}
		objects = store
	}
	if p.retention {
		cfg, err := hybrid.ConfigFromEnv(os.Getenv)
		if err != nil {
			return fail(err)
		}
		pack := packs.on(hybridretention.Pack)
		// the expiry sweep counts hybrid_producer_expired_total here, so it is registered
		// on the worker registry.
		pm := hybrid.NewProducerMetrics()
		for _, c := range pm.Collectors() {
			if err := metrics.Register(c); err != nil {
				return fail(err)
			}
		}
		// The hybrid.Service is the retention pruner itself (the result sweep left with the eval
		// kinds).
		d.pruner = hybrid.NewService(db, hybrid.WithPack(pack), hybrid.WithConfig(cfg), hybrid.WithProducerMetrics(pm))
	}
	// the governance waits (HITL, maker-checker) on the same pool and ObjectStore.
	g, err := buildGovernanceDeps(c, db, objects, packs, metrics)
	if err != nil {
		return fail(err)
	}
	d.hitlActs, d.sodActs = g.hitlActs, g.sodActs
	// the deprovision cascade on the same pool.
	if d.deprovisionActs, d.deprovisionSigned, err = buildDeprovisionDeps(c, db, metrics); err != nil {
		return fail(err)
	}
	return d, nil
}

// registry builds the worker's workflow registry: each requested governance plugin with its
// real dependencies.
func registry(c config, d *pluginDeps) (*exectemporal.Registry, error) {
	r := exectemporal.NewRegistry()
	var plugins []exectemporal.Plugin
	if c.plugins.retention {
		plugins = append(plugins, hybridretention.Plugin{Pruner: d.pruner})
	}
	if c.plugins.hitl {
		p, err := hitlwf.NewPlugin(d.hitlActs)
		if err != nil {
			return nil, err
		}
		plugins = append(plugins, p)
	}
	if c.plugins.sod {
		p, err := sodwf.NewPlugin(d.sodActs)
		if err != nil {
			return nil, err
		}
		plugins = append(plugins, p)
	}
	if c.plugins.deprovisionCascade && c.plugins.deprovisionSweep {
		p, err := deprovisionwf.NewPlugin(d.deprovisionActs)
		if err != nil {
			return nil, err
		}
		plugins = append(plugins, p)
	}
	for _, p := range plugins {
		if err := r.RegisterPlugin(p); err != nil {
			return nil, err
		}
	}
	return r, nil
}
