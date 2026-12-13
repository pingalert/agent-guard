package spireentries

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"log/slog"
	"sort"

	"github.com/pingalert/agent-guard/internal/shared/tenancy"

	"github.com/prometheus/client_golang/prometheus"
)

// Registry reads one tenant's active agents (governance `agents`, deleted_at IS NULL and, since, state
// active: a suspended agent loses its registration entry at the next reconcile).
type Registry interface {
	ActiveAgents(ctx context.Context, tenantID string) ([]AgentRef, error)
}

// Store is the ClusterSPIFFEID API the reconciler writes through (KubeClient in production).
type Store interface {
	List(ctx context.Context) ([]ClusterSPIFFEID, error)
	Create(ctx context.Context, obj ClusterSPIFFEID) error
	Update(ctx context.Context, obj ClusterSPIFFEID) error
	Delete(ctx context.Context, obj ClusterSPIFFEID) error
}

// PostgresRegistry reads the agent registry in a read-only, tenant-bound transaction per tenant
// (RLS via app.tenant_id). The tenant set is the closed namespace map, never a database
// enumeration, so no cross-tenant listing or RLS exception exists.
type PostgresRegistry struct{ DB *sql.DB }

// ActiveAgents returns the tenant's agents that are not soft-deleted (retired).
func (p PostgresRegistry) ActiveAgents(ctx context.Context, tenantID string) ([]AgentRef, error) {
	ctx, err := tenancy.WithTenant(ctx, tenantID)
	if err != nil {
		return nil, err
	}
	tx, err := p.DB.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return nil, err
	}
	defer func() { _ = tx.Rollback() }()
	if err := tenancy.BindTx(ctx, tx); err != nil {
		return nil, err
	}
	rows, err := tx.QueryContext(ctx, `SELECT id::text, tenant_id::text FROM agents WHERE deleted_at IS NULL AND state = 'active' AND tenant_id = $1 ORDER BY id`, tenantID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []AgentRef
	for rows.Next() {
		var a AgentRef
		if err := rows.Scan(&a.AgentID, &a.TenantID); err != nil {
			return nil, err
		}
		out = append(out, a)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	return out, tx.Commit()
}

// Metrics are the reconciler's series. No tenant or agent labels.
type Metrics struct {
	reconciles *prometheus.CounterVec
	objects    *prometheus.GaugeVec
	gatherer   prometheus.Gatherer
}

// Reconcile results counted in agent_spire_entries_reconcile_total{result}.
const (
	ResultOK       = "ok"
	ResultPartial  = "partial"  // a tenant's registry read failed or a write errored
	ResultConflict = "conflict" // a write hit 409; converges next tick
	ResultSkipped  = "skipped"  // API server or token unavailable; nothing changed
)

// NewMetrics registers the series on reg.
func NewMetrics(reg prometheus.Registerer) *Metrics {
	m := &Metrics{
		reconciles: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "agent_spire_entries_reconcile_total",
			Help: "Agent ClusterSPIFFEID reconcile ticks by result (ok, partial, conflict, skipped).",
		}, []string{"result"}),
		objects: prometheus.NewGaugeVec(prometheus.GaugeOpts{
			Name: "agent_spire_entries_objects",
			Help: "Agent ClusterSPIFFEID objects after the last tick by state (desired, managed, failed_tenants).",
		}, []string{"state"}),
	}
	reg.MustRegister(m.reconciles, m.objects)
	m.gatherer, _ = reg.(prometheus.Gatherer)
	return m
}

func (m *Metrics) count(result string) {
	if m != nil {
		m.reconciles.WithLabelValues(result).Inc()
	}
}

func (m *Metrics) set(state string, v int) {
	if m != nil {
		m.objects.WithLabelValues(state).Set(float64(v))
	}
}

// Result is one tick's outcome.
type Result struct {
	Created, Updated, Deleted, Conflicts, Errors int
	FailedTenants                                []string
	Skipped                                      bool
}

// Reconciler converges the managed ClusterSPIFFEIDs to the registry (spec §4).
type Reconciler struct {
	Registry   Registry
	Store      Store
	Namespaces NamespaceMap
	Config     Config
	Metrics    *Metrics
	Logger     *slog.Logger
}

func (r *Reconciler) log() *slog.Logger {
	if r.Logger != nil {
		return r.Logger
	}
	return slog.New(slog.DiscardHandler)
}

// Tick lists the managed objects, derives the desired set per mapped tenant, creates the
// missing, updates the drifted (with resourceVersion) and deletes those whose agent is retired
// or whose tenant is no longer mapped. Fail closed:
//   - API server or token unavailable: nothing changes, the tick is counted as skipped;
//   - a tenant whose registry read fails (or returns rows it does not justify): nothing is
//     created, updated or deleted for that tenant;
//   - unmanaged objects (no managed-by label or no agent-guard-agent- prefix) are never touched;
//   - every object is checked with Validate before it is sent;
//   - a 409 is skipped and converges on the next tick (no leader election needed).
func (r *Reconciler) Tick(ctx context.Context) (Result, error) {
	var res Result
	listed, err := r.Store.List(ctx)
	if err != nil {
		res.Skipped = true
		r.Metrics.count(ResultSkipped)
		r.log().Warn("agent spire entries: tick skipped", "error", err.Error())
		return res, err
	}
	managed := map[string]ClusterSPIFFEID{}
	for _, obj := range listed {
		if managedName(obj.Metadata.Name) && Managed(obj.Metadata.Name, obj.Metadata.Labels) {
			managed[obj.Metadata.Name] = obj
		}
	}
	desired := map[string]ClusterSPIFFEID{}
	failed := map[string]bool{}
	for _, tenant := range r.Namespaces.Tenants() {
		objs, err := r.tenantDesired(ctx, tenant)
		if err != nil {
			failed[tenant] = true
			res.FailedTenants = append(res.FailedTenants, tenant)
			r.log().Warn("agent spire entries: tenant unchanged (registry read failed or refused)", "error", err.Error())
			continue
		}
		for _, obj := range objs {
			if _, dup := desired[obj.Metadata.Name]; dup {
				failed[tenant] = true
				res.FailedTenants = append(res.FailedTenants, tenant)
				break
			}
			desired[obj.Metadata.Name] = obj
		}
	}
	for _, name := range sortedKeys(desired) {
		want := desired[name]
		if failed[want.Metadata.Labels[TenantLabel]] {
			continue
		}
		cur, exists := managed[name]
		switch {
		case !exists:
			r.apply(ctx, &res, "create", want, &res.Created)
		case !SpecEqual(cur.Spec, want.Spec) || !equalLabels(cur.Metadata.Labels, want.Metadata.Labels):
			want.Metadata.ResourceVersion = cur.Metadata.ResourceVersion
			r.apply(ctx, &res, "update", want, &res.Updated)
		}
	}
	for _, name := range sortedKeys(managed) {
		cur := managed[name]
		if _, keep := desired[name]; keep {
			continue
		}
		// Deletion requires a successful read showing the agent retired; an object of an
		// unreadable tenant is kept. An object of a tenant no longer in the map is deleted.
		if failed[cur.Metadata.Labels[TenantLabel]] {
			continue
		}
		r.apply(ctx, &res, "delete", cur, &res.Deleted)
	}
	r.Metrics.set("desired", len(desired))
	r.Metrics.set("managed", len(managed)+res.Created-res.Deleted)
	r.Metrics.set("failed_tenants", len(res.FailedTenants))
	switch {
	case len(res.FailedTenants) > 0 || res.Errors > 0:
		r.Metrics.count(ResultPartial)
	case res.Conflicts > 0:
		r.Metrics.count(ResultConflict)
	default:
		r.Metrics.count(ResultOK)
	}
	return res, nil
}

// tenantDesired reads one tenant's active agents and derives its objects. Rows of another
// tenant or rows Desired refuses fail the tenant closed.
func (r *Reconciler) tenantDesired(ctx context.Context, tenant string) ([]ClusterSPIFFEID, error) {
	agents, err := r.Registry.ActiveAgents(ctx, tenant)
	if err != nil {
		return nil, err
	}
	for _, a := range agents {
		if a.TenantID != tenant {
			return nil, fmt.Errorf("%w: registry returned another tenant's agent", ErrRefused)
		}
	}
	return Desired(agents, r.Namespaces, r.Config)
}

func (r *Reconciler) apply(ctx context.Context, res *Result, op string, obj ClusterSPIFFEID, done *int) {
	err := r.write(ctx, op, obj)
	switch {
	case err == nil:
		*done++
	case errors.Is(err, ErrConflict):
		res.Conflicts++
	default:
		res.Errors++
		r.log().Warn("agent spire entries: write failed", "op", op, "error", err.Error())
	}
}

// write validates and sends one write. Creates and updates must be exactly the §2 object for
// the registry; deletes only need the object to be managed (Store refuses otherwise).
func (r *Reconciler) write(ctx context.Context, op string, obj ClusterSPIFFEID) error {
	switch op {
	case "create", "update":
		if err := Validate(obj, r.Namespaces, r.Config); err != nil {
			return err
		}
		if op == "create" {
			return r.Store.Create(ctx, obj)
		}
		return r.Store.Update(ctx, obj)
	case "delete":
		return r.Store.Delete(ctx, obj)
	}
	return fmt.Errorf("%w: unknown operation", ErrRefused)
}

func equalLabels(a, b map[string]string) bool {
	if len(a) != len(b) {
		return false
	}
	for k, v := range a {
		if b[k] != v {
			return false
		}
	}
	return true
}

func sortedKeys(m map[string]ClusterSPIFFEID) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}
