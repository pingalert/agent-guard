package main

// the kill switch's engage consumer, started with the kill composition (d.kill != nil). Every
// killContainInterval the control-api replica that takes a transaction-level advisory lock (class
// killHeartbeatLockClass, id killContainLockID) runs one containment pass; at most one pass runs at a
// time, and up to one per replica per interval. For every tenant (kill.tenant_ids(), walked from the
// first tenant after the one where this replica's previous pass stopped, each within
// killContainTenantTimeout) it reads the live kills (kill.LiveKills) and, when there are any:
//   - settles the open approval requests they cover (hitl SettleKilledPage: a pending request expires,
//     a waiting resume fails), page by page;
//   - ends cancelled every live run (running or taint_lost) they cover, judged as the run start judges
//     it (the agent, its version and the purpose; tool kills do not apply), through the run store's End:
//     the row-locked transition Runtime.Cancel commits, with its audit row and its
//     agp.agent.run.cancelled event. The replica that supervises the run stops its adapter run at its
//     next end-watch read (runtimeEndWatchInterval);
//   - appends one kill.contain audit row per kill that settled anything (kill.RecordContainment), on a
//     context of its own, so a pass cut by its deadline still records what it settled.
//
// Every write is a compare-and-set (the approval rows, the run store's End) under a fresh
// kill.ContainmentKey, so a pass cut short, or a second replica, repeats nothing. Kills are read from
// Postgres, so while control-api runs with kill configured a kill engaged anywhere (the kill API, the
// worker's sponsor kills) is contained within about two intervals of its commit, longer while one
// tenant's backlog exceeds its per-tenant budget, and a run or request that passed an enforcement
// point's check while the kill was being engaged is contained at a later pass. PeerCalls
// are contained by the engage itself. Logs name a kill by kill_id_sha256 only; no tenant,
// run, request or principal id is logged.

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"errors"
	"log/slog"
	"slices"
	"time"

	"github.com/pingalert/agent-guard/internal/exec/runtime"
	"github.com/pingalert/agent-guard/internal/modules/governance/hitl"
	"github.com/pingalert/agent-guard/internal/shared/kill"
	"github.com/pingalert/agent-guard/internal/shared/tenancy"
	"github.com/pingalert/agent-guard/internal/shared/types"

	"github.com/prometheus/client_golang/prometheus"
)

const (
	// killContainLockID is the pass lock's id in the kill lock class (the heartbeat lease is 1).
	killContainLockID = 2
	// killContainRunPage bounds one page of a tenant's live runs.
	killContainRunPage = 100
	// killContainRunTimeout bounds the end of one run.
	killContainRunTimeout = 5 * time.Second
	// killContainTenantTimeout bounds one tenant's containment within a pass (its kills, approval pages
	// and run pages), so one slow tenant, or one tenant with a large backlog, cannot spend the pass.
	killContainTenantTimeout = 3 * time.Second
	// killContainStopTimeout bounds how long close waits for the containment goroutine.
	killContainStopTimeout = 5 * time.Second
	// killContainFirstRun is the first page's run cursor: below every UUIDv7.
	killContainFirstRun = "00000000-0000-0000-0000-000000000000"
)

// killContainInterval is how often a pass runs, and the bound of one pass. A variable so tests shorten
// it.
var killContainInterval = 10 * time.Second

// The kind and result labels of control_api_kill_containment_total.
const (
	containPass     = "pass"
	containKills    = "kills"
	containApproval = "approval"
	containRun      = "run"
	containRecord   = "record"

	containDone    = "done"
	containStandby = "standby"
	containSettled = "settled"
	containFailed  = "failed"
)

// errKillContain stands for every failed read of the pass; no database detail is kept.
var errKillContain = errors.New("control-api: kill containment read failed")

// liveRun is one live run of a tenant: its id, its version, the agent of the version and its purpose.
type liveRun struct {
	id                      types.AgentRunID
	version, agent, purpose string
}

// subject is the kill subject of a live run, as the run start's guard builds it (killStartGuard): a run
// is not a tool call, so tool kills do not apply.
func (r liveRun) subject(tenant string) kill.Subject {
	return kill.Subject{TenantID: tenant, AgentID: r.agent, AgentVersionID: r.version, Purpose: r.purpose,
		NotApplicable: []kill.Scope{kill.ScopeTool}}
}

// killContainment is the engage consumer. Its steps are fields so tests drive the pass over fakes;
// newKillContainment gives the production ones.
type killContainment struct {
	// budget bounds one tenant's containment (killContainTenantTimeout); runPage bounds one page of
	// a tenant's live runs (killContainRunPage).
	budget  time.Duration
	runPage int
	// next is the tenant where this replica's previous pass stopped ("" after a full walk): the next
	// pass starts at the first tenant after it, wrapping. Only the pass goroutine reads or writes it.
	next string
	// lock takes the pass lock: held false means another replica runs this interval's pass.
	lock func(ctx context.Context) (release func(), held bool, err error)
	// tenants lists every tenant.
	tenants func(ctx context.Context) ([]string, error)
	// live reads the live kills of the tenant bound to ctx.
	live func(ctx context.Context, at time.Time) ([]kill.KillRecord, error)
	// approvals settles one page of the tenant's open requests (hitl SettleKilledPage).
	approvals func(ctx context.Context, tenant string, kills []kill.KillRecord, at time.Time, after string) (hitl.KillPage, error)
	// runs reads one page of the live runs of the tenant bound to ctx.
	runs func(ctx context.Context, after string, limit int) ([]liveRun, error)
	// cancel ends one run of the tenant bound to ctx cancelled; ended false: it had already ended.
	cancel func(ctx context.Context, run types.AgentRunID, key string) (ended bool, err error)
	// record appends the kill.contain row of one kill.
	record  func(ctx context.Context, k kill.KillRecord, c kill.Containment, at time.Time) error
	now     func() time.Time
	logger  *slog.Logger
	observe func(kind, result string)
}

func (c *killContainment) count(kind, result string) {
	if c.observe != nil {
		c.observe(kind, result)
	}
}

// run passes at once and then every interval until ctx ends. Each pass is bounded by interval.
func (c *killContainment) run(ctx context.Context, interval time.Duration) {
	for {
		pctx, cancel := context.WithTimeout(ctx, interval)
		c.pass(pctx)
		cancel()
		timer := time.NewTimer(interval)
		select {
		case <-ctx.Done():
			timer.Stop()
			return
		case <-timer.C:
		}
	}
}

// pass runs one containment pass if this replica takes the pass lock, else stands by. It walks the
// tenants from the first one after next (wrapping), each under budget; a pass its deadline cuts counts
// failed and keeps next where it stopped, a full walk counts done and resets next.
func (c *killContainment) pass(ctx context.Context) {
	release, held, err := c.lock(ctx)
	if err != nil {
		c.logger.WarnContext(ctx, "control-api.kill_contain_failed", "stage", "lock")
		c.count(containPass, containFailed)
		return
	}
	if !held {
		c.count(containPass, containStandby)
		return
	}
	defer release()
	tenants, err := c.tenants(ctx)
	if err != nil {
		c.logger.WarnContext(ctx, "control-api.kill_contain_failed", "stage", "tenants")
		c.count(containPass, containFailed)
		return
	}
	start := max(slices.IndexFunc(tenants, func(t string) bool { return t > c.next }), 0)
	for i := 0; i < len(tenants) && ctx.Err() == nil; i++ {
		tenant := tenants[(start+i)%len(tenants)]
		tctx, cancel := context.WithTimeout(ctx, c.budget)
		c.contain(tctx, tenant)
		cancel()
		c.next = tenant
	}
	if err = ctx.Err(); err != nil {
		c.logger.WarnContext(ctx, "control-api.kill_contain_failed", "stage", "deadline")
		c.count(containPass, containFailed)
		return
	}
	c.next = ""
	c.count(containPass, containDone)
}

// contain contains one tenant within ctx (the tenant's budget): it reads the live kills, settles the
// open requests and ends the live runs they cover, then records each kill that settled anything. A
// kill of another tenant is dropped and counted. A failed step stops that step for this tenant only;
// once ctx ends no further run is ended, and what was settled is still recorded. The next pass tries
// again.
func (c *killContainment) contain(ctx context.Context, tenant string) {
	tctx, err := tenancy.WithTenant(ctx, tenant)
	if err != nil {
		c.logger.WarnContext(ctx, "control-api.kill_contain_failed", "stage", "kills")
		c.count(containKills, containFailed)
		return
	}
	at := c.now().UTC()
	read, err := c.live(tctx, at)
	if err != nil {
		c.logger.WarnContext(ctx, "control-api.kill_contain_failed", "stage", "kills")
		c.count(containKills, containFailed)
		return
	}
	kills := make([]kill.KillRecord, 0, len(read))
	for _, k := range read {
		if k.TenantID != tenant {
			c.logger.WarnContext(ctx, "control-api.kill_contain_failed", "stage", "kills")
			c.count(containKills, containFailed)
			continue
		}
		kills = append(kills, k)
	}
	if len(kills) == 0 {
		return
	}
	done := map[string]*kill.Containment{}
	of := func(id string) *kill.Containment {
		if done[id] == nil {
			done[id] = &kill.Containment{}
		}
		return done[id]
	}
	for after := ""; ; {
		page, err := c.approvals(tctx, tenant, kills, at, after)
		if err != nil {
			c.logger.WarnContext(ctx, "control-api.kill_contain_failed", "stage", "approvals")
			c.count(containApproval, containFailed)
			break
		}
		failed := false
		for _, s := range page.Settled {
			switch {
			case s.Result == hitl.SettleKillFailed:
				failed = true
				c.count(containApproval, containFailed)
				continue
			case s.Result == hitl.SettleCancelled:
				of(s.KillID).ApprovalsExpired++
			default:
				of(s.KillID).ApprovalResumesFailed++
			}
			c.count(containApproval, containSettled)
		}
		if failed {
			c.logger.WarnContext(ctx, "control-api.kill_contain_failed", "stage", "approvals")
		}
		if page.Done || page.Last == "" || ctx.Err() != nil {
			break
		}
		after = page.Last
	}
	snapshot := kill.KillSnapshotV1{TenantID: tenant, Entries: kills}
	for after := ""; ; {
		runs, err := c.runs(tctx, after, c.runPage)
		if err != nil {
			c.logger.WarnContext(ctx, "control-api.kill_contain_failed", "stage", "runs")
			c.count(containRun, containFailed)
			break
		}
		for _, r := range runs {
			if ctx.Err() != nil {
				break
			}
			decision := kill.Evaluate(snapshot, r.subject(tenant), at)
			if !decision.Denied {
				continue
			}
			key, err := kill.ContainmentKey(decision.KillID, string(r.id))
			if err != nil {
				c.logger.WarnContext(ctx, "control-api.kill_contain_failed", "stage", "cancel")
				c.count(containRun, containFailed)
				continue
			}
			ended, err := c.cancel(tctx, r.id, key)
			switch {
			case err != nil:
				c.logger.WarnContext(ctx, "control-api.kill_contain_failed", "stage", "cancel")
				c.count(containRun, containFailed)
			case ended:
				of(decision.KillID).RunsCancelled++
				c.count(containRun, containSettled)
			}
		}
		if len(runs) < c.runPage || ctx.Err() != nil {
			break
		}
		after = string(runs[len(runs)-1].id)
	}
	for _, k := range kills {
		got := done[k.ID]
		if got == nil || got.Empty() {
			continue
		}
		rctx, cancel := context.WithTimeout(context.WithoutCancel(tctx), kill.DefaultReadTimeout)
		err := c.record(rctx, k, *got, at)
		cancel()
		if err != nil {
			c.logger.WarnContext(ctx, "control-api.kill_contain_failed", "stage", "record")
			c.count(containRecord, containFailed)
			continue
		}
		c.logger.InfoContext(ctx, "control-api.kill_contained", "scope", string(k.Scope), "kill_id_sha256", kill.IDDigest(k.ID),
			"approvals_expired", got.ApprovalsExpired, "approval_resumes_failed", got.ApprovalResumesFailed, "runs_cancelled", got.RunsCancelled)
	}
}

// killContainLock takes the pass lock (pg_try_advisory_xact_lock) on a transaction of its own, held
// until release rolls it back. held false: another replica holds it.
func killContainLock(db *sql.DB) func(ctx context.Context) (func(), bool, error) {
	return func(ctx context.Context) (func(), bool, error) {
		if db == nil {
			return nil, false, errKillContain
		}
		tx, err := db.BeginTx(ctx, nil)
		if err != nil {
			return nil, false, errKillContain
		}
		var held bool
		if err = tx.QueryRowContext(ctx, "SELECT pg_try_advisory_xact_lock($1::int4, $2::int4)", killHeartbeatLockClass, killContainLockID).Scan(&held); err != nil || !held {
			_ = tx.Rollback()
			if err != nil {
				return nil, false, errKillContain
			}
			return nil, false, nil
		}
		return func() { _ = tx.Rollback() }, true, nil
	}
}

// killContainRunsQuery reads one keyset page of the tenant's live runs after the cursor $2, at most $3,
// with the agent of each run's version. RLS confines it to the bound tenant; the query names the tenant
// too.
const killContainRunsQuery = `SELECT r.id::text, r.agent_version_id::text, v.agent_id::text, r.purpose
	FROM agent_runs r JOIN agent_versions v ON v.id = r.agent_version_id AND v.tenant_id = r.tenant_id
	WHERE r.tenant_id = $1::uuid AND r.state IN ('running', 'taint_lost') AND r.id > $2::uuid
	ORDER BY r.id LIMIT $3`

// killContainRuns reads one page of the live runs of the tenant bound to ctx, under tenant RLS in a
// read-only transaction of its own bounded by kill.DefaultReadTimeout.
func killContainRuns(db *sql.DB) func(ctx context.Context, after string, limit int) ([]liveRun, error) {
	return func(ctx context.Context, after string, limit int) ([]liveRun, error) {
		scope, ok := tenancy.FromContext(ctx)
		if db == nil || !ok {
			return nil, errKillContain
		}
		if after == "" {
			after = killContainFirstRun
		}
		ctx, cancel := context.WithTimeout(ctx, kill.DefaultReadTimeout)
		defer cancel()
		tx, err := db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
		if err != nil {
			return nil, errKillContain
		}
		defer func() { _ = tx.Rollback() }()
		if err = tenancy.BindTx(ctx, tx); err != nil {
			return nil, errKillContain
		}
		rows, err := tx.QueryContext(ctx, killContainRunsQuery, scope.TenantID, after, limit)
		if err != nil {
			return nil, errKillContain
		}
		defer rows.Close()
		runs := []liveRun{}
		for rows.Next() {
			var id string
			var r liveRun
			if err = rows.Scan(&id, &r.version, &r.agent, &r.purpose); err != nil {
				return nil, errKillContain
			}
			r.id = types.AgentRunID(id)
			runs = append(runs, r)
		}
		if rows.Err() != nil {
			return nil, errKillContain
		}
		return runs, nil
	}
}

// killContainCancel ends one live run cancelled through the run store as the containment principal:
// the row-locked transition Runtime.Cancel commits (the run row, its audit row and
// agp.agent.run.cancelled). The replica that supervises the run stops its adapter run at its next
// end-watch read. ended false: the run had already ended, and nothing was written.
func killContainCancel(store runtime.RunStore) func(ctx context.Context, run types.AgentRunID, key string) (bool, error) {
	return func(ctx context.Context, run types.AgentRunID, key string) (bool, error) {
		actx, err := killContainActor(ctx)
		if err != nil {
			return false, err
		}
		actx, cancel := context.WithTimeout(actx, killContainRunTimeout)
		defer cancel()
		_, ended, err := store.End(actx, run, runtime.RunCancelled, key, nil)
		return ended, err
	}
}

// killContainActor binds the containment principal as ctx's runtime actor, with a fresh request id and
// trace.
func killContainActor(ctx context.Context) (context.Context, error) {
	request, err := types.NewUUIDv7()
	if err != nil {
		return nil, err
	}
	var raw [24]byte
	if _, err = rand.Read(raw[:]); err != nil {
		return nil, err
	}
	return runtime.WithActor(ctx, runtime.Actor{PrincipalID: kill.ContainmentPrincipal, Role: "system", RequestID: request,
		TraceID: hex.EncodeToString(raw[:16]), SpanID: hex.EncodeToString(raw[16:])}), nil
}

// newKillContainment builds the engage consumer over d.db, its counter
// control_api_kill_containment_total{kind,result} on the control-api registry.
func (d *deps) newKillContainment() (*killContainment, error) {
	var observe func(kind, result string)
	if d.metrics != nil {
		counter := prometheus.NewCounterVec(prometheus.CounterOpts{Name: "control_api_kill_containment_total",
			Help: "Kill containment passes, and the approval requests and runs they settled, by kind and result."},
			[]string{"kind", "result"})
		if err := d.metrics.registry.Register(counter); err != nil {
			return nil, err
		}
		// The pass/done series exists at 0 from boot, so kill_containment_stalled fires on a replica that never
		// finishes a pass.
		counter.WithLabelValues(containPass, containDone).Add(0)
		observe = func(kind, result string) { counter.WithLabelValues(kind, result).Inc() }
	}
	db := d.db
	approvals := hitl.NewService(db)
	return &killContainment{
		budget:    killContainTenantTimeout,
		runPage:   killContainRunPage,
		lock:      killContainLock(db),
		tenants:   kill.PostgresRecords{DB: db}.TenantIDs,
		live:      func(ctx context.Context, at time.Time) ([]kill.KillRecord, error) { return kill.LiveKills(ctx, db, at) },
		approvals: approvals.SettleKilledPage,
		runs:      killContainRuns(db),
		cancel:    killContainCancel(runtime.NewPostgresRunStore(db)),
		record: func(ctx context.Context, k kill.KillRecord, got kill.Containment, at time.Time) error {
			return kill.RecordContainment(ctx, db, k, got, at)
		},
		now: time.Now, logger: slog.Default(), observe: observe,
	}, nil
}

// startKillContainment composes the engage consumer and runs it in a goroutine; the cleanup it appends
// cancels it and waits for it (bounded), so close stops it before the database closes.
func startKillContainment(b *boot, d *deps) error {
	c, err := d.newKillContainment()
	if err != nil {
		return err
	}
	d.killContain = c
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		c.run(ctx, killContainInterval)
		close(done)
	}()
	b.cleanup = append(b.cleanup, func() {
		cancel()
		select {
		case <-done:
		case <-time.After(killContainStopTimeout):
		}
	})
	return nil
}
