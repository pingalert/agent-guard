package shadow

// scheduled discovery reads the connector registry. The job (cmd/shadow-sync)
// lists the tenants that have an enabled connector (ConnectorTenants, governance 0051's shadow_connector_tenants(),
// ids only), reads each tenant's enabled, live rows in a transaction bound to that tenant (RegistryRows), builds each
// row once for the run (LoadSchedule) and syncs every built connector through CronRunner, which only calls
// Service.Sync: a scheduled and an on-demand run write the same rows. The resolver the job gives the Service returns
// the connectors already built; it never reads or builds again (RegistryResolver builds every
// connector of the tenant at each resolution).

import (
	"context"
	"database/sql"
	"errors"

	"github.com/pingalert/agent-guard/internal/shared/tenancy"
)

// ConnectorTenants returns the tenants that have at least one enabled, live connector, in id order. It needs a login
// in role shadow_sync_app (governance 0051); any other login, and any database error, is ErrUnavailable.
func ConnectorTenants(ctx context.Context, db *sql.DB) ([]string, error) {
	if db == nil {
		return nil, ErrUnavailable
	}
	rows, err := db.QueryContext(ctx, `SELECT t::text FROM public.shadow_connector_tenants() AS t`)
	if err != nil {
		return nil, ErrUnavailable
	}
	defer rows.Close()
	ids := []string{}
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return nil, ErrUnavailable
		}
		ids = append(ids, id)
	}
	if rows.Err() != nil {
		return nil, ErrUnavailable
	}
	return ids, nil
}

// ConnectorRows reads one tenant's enabled, live registry rows.
type ConnectorRows func(ctx context.Context, tenantID string) ([]ConnectorConfig, error)

// ConnectorBuilder builds one registry row of tenantID (the job's is ConnectorConfig.Build with its RegistryRuntime).
type ConnectorBuilder func(tenantID string, row ConnectorConfig) (Connector, error)

// RegistryRows reads with EnabledConnectors in a read-only transaction bound to the tenant (tenancy.WithTenant,
// tenancy.BindTx): row-level security and the predicate keep every other tenant's rows out.
func RegistryRows(db *sql.DB) ConnectorRows {
	return func(ctx context.Context, tenantID string) ([]ConnectorConfig, error) {
		tctx, err := tenancy.WithTenant(ctx, tenantID)
		if err != nil {
			return nil, ErrInvalid
		}
		if db == nil {
			return nil, ErrUnavailable
		}
		tx, err := db.BeginTx(tctx, &sql.TxOptions{ReadOnly: true})
		if err != nil {
			return nil, ErrUnavailable
		}
		defer func() { _ = tx.Rollback() }()
		if err = tenancy.BindTx(tctx, tx); err != nil {
			return nil, ErrUnavailable
		}
		rows, err := EnabledConnectors(tctx, tx)
		if err != nil {
			return nil, err
		}
		if err = tx.Commit(); err != nil {
			return nil, ErrUnavailable
		}
		return rows, nil
	}
}

// CronFailure names one (tenant, connector) that did not sync: ids and the ErrorV1 code only, never an endpoint, a
// credential name or any feed content.
type CronFailure struct {
	TenantID    string `json:"tenant_id"`
	ConnectorID string `json:"connector_id"`
	Code        string `json:"code"`
}

// ScheduledSet is what one run syncs: the jobs (the rows that were built, in the order read), the built connectors by
// tenant for the Service's resolver, and the rows that could not be built. A row that cannot be built never stops
// the others.
type ScheduledSet struct {
	jobs     []CronJob
	byTenant map[string][]Connector
	Rejected []CronFailure
}

// LoadSchedule reads each tenant's rows once and builds each row once, for the whole run; actorFor gives each job its
// identity (a service identity, never request input). A tenant listed twice is read once. A read error stops the
// load: the registry is unavailable.
func LoadSchedule(ctx context.Context, tenants []string, rows ConnectorRows, build ConnectorBuilder, actorFor func(tenantID, connectorID string) Actor) (ScheduledSet, error) {
	set := ScheduledSet{byTenant: map[string][]Connector{}, Rejected: []CronFailure{}}
	read := map[string]bool{}
	for _, tenant := range tenants {
		if read[tenant] {
			continue
		}
		read[tenant] = true
		configs, err := rows(ctx, tenant)
		if err != nil {
			return ScheduledSet{}, ErrUnavailable
		}
		for _, row := range configs {
			built, err := build(tenant, row)
			if err == nil && (built == nil || built.Descriptor().ID != row.ID) {
				err = ErrInvalid
			}
			if err != nil {
				_, code := StatusOf(err)
				set.Rejected = append(set.Rejected, CronFailure{TenantID: tenant, ConnectorID: row.ID, Code: code})
				continue
			}
			set.byTenant[tenant] = append(set.byTenant[tenant], built)
			set.jobs = append(set.jobs, CronJob{TenantID: tenant, ConnectorID: row.ID, Actor: actorFor(tenant, row.ID)})
		}
	}
	return set, nil
}

// Jobs is CronRunner.Jobs.
func (s ScheduledSet) Jobs(context.Context) ([]CronJob, error) {
	return append([]CronJob(nil), s.jobs...), nil
}

// Resolver is the Service's WithConnectors: the tenant's own connectors, built once by LoadSchedule.
func (s ScheduledSet) Resolver() ConnectorResolver {
	return func(_ context.Context, tenantID string) ([]Connector, error) {
		return append([]Connector(nil), s.byTenant[tenantID]...), nil
	}
}

var (
	// ErrLoginBypassesRLS is returned by CheckScheduleLogin for a superuser or BYPASSRLS login.
	ErrLoginBypassesRLS = errors.New("shadow-sync login can bypass row-level security")
	// ErrLoginNotScheduler is returned by CheckScheduleLogin for a login that is not in both tenancy_app and
	// shadow_sync_app.
	ErrLoginNotScheduler = errors.New("shadow-sync login is not in roles tenancy_app and shadow_sync_app")
)

// CheckScheduleLogin refuses a database login that is a superuser or has BYPASSRLS (as the session's login or its
// current role): the job works in every listed tenant under the tenant-bound transaction (tenancy.BindTx), so
// row-level security is the wall between them. It also refuses a login that does not hold both tenancy_app (the
// sync's grants) and shadow_sync_app (the tenant list), so a wrong login fails once, at start.
func CheckScheduleLogin(ctx context.Context, db *sql.DB) error {
	if db == nil {
		return ErrUnavailable
	}
	var bypass, member bool
	err := db.QueryRowContext(ctx, `SELECT bool_or(r.rolsuper OR r.rolbypassrls),
		pg_catalog.pg_has_role(session_user, 'tenancy_app', 'USAGE') AND pg_catalog.pg_has_role(session_user, 'shadow_sync_app', 'USAGE')
		FROM pg_catalog.pg_roles r WHERE r.rolname IN (session_user, current_user)`).Scan(&bypass, &member)
	if err != nil {
		return ErrUnavailable
	}
	if bypass {
		return ErrLoginBypassesRLS
	}
	if !member {
		return ErrLoginNotScheduler
	}
	return nil
}

// ValidActor reports whether a is an identity Service accepts (a role, canonical ids, a trace and span, a known
// environment): the job checks its service identity once at start, so a bad one is one refusal and not a failure of
// every connector.
func ValidActor(a Actor) bool {
	_, ok := actorFrom(WithActor(context.Background(), a))
	return ok
}
