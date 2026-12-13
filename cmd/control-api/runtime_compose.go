package main

// Runtime composition. With CONTROL_API_RUNTIME=noop|script the runtime
// registry drives every run the agent registry creates: the run-start hook (the last option of
// agent.NewService) copies the run and the verified
// actor into a bounded consumer, which adopts the run once its creating transaction commits.
// The hook never blocks: a full queue fails the start closed (503, nothing commits). Unset,
// nothing is composed and runs stay running (unchanged).
// Supervision is durable: the replica that adopts a run claims its lease in agent_runs and
// renews it every runtimeEndWatchInterval; every replica's sweeper ends, every
// runtimeReclaimInterval, the runs whose lease (runtimeLeaseTTL) expired because their replica
// exited or lost the database. A run ended on another replica (Manager.Cancel there) is stopped
// here by the end watch within runtimeEndWatchInterval.
//
// with CONTROL_API_RUN_TAINT=enabled (the run taint is composed), the manager's run binder
// binds every run it drives to a renewable run-taint lease (taint.WithLease, started from the
// lease StartHook started the taint with) and renews it every third of CONTROL_API_RUN_LEASE
// until the run ends, so a run outliving its first lease keeps its taint key, and a run whose
// key is lost is marked taint_lost: every later step is denied until a person resumes
// or ends it.
//
// the manager re-checks the kill switch before it starts a handed-over run (a killed
// agent's run ends cancelled) and before a run takes input (kill_guard.go).

import (
	"context"
	"errors"
	"sync"
	"time"

	"github.com/pingalert/agent-guard/internal/adapters/runtime/noop"
	"github.com/pingalert/agent-guard/internal/adapters/runtime/script"
	"github.com/pingalert/agent-guard/internal/exec/runtime"
	"github.com/pingalert/agent-guard/internal/modules/governance/agent"
	"github.com/pingalert/agent-guard/internal/modules/governance/invoke"
	"github.com/pingalert/agent-guard/internal/shared/taint"
	"github.com/pingalert/agent-guard/internal/shared/types"
)

const (
	runtimeQueueCapacity = 256
	runtimeWorkers       = 4
)

// runtimeEndWatchInterval is how often each supervisor reads its run's stored state: a
// run ended on another replica stops here within about this long. A variable so tests shorten it.
var runtimeEndWatchInterval = 5 * time.Second

// runtimeLeaseTTL is the supervision lease of a run, renewed every end-watch tick;
// runtimeReclaimInterval is how often each replica sweeps for expired leases. Variables so tests
// shorten them.
var (
	runtimeLeaseTTL        = 30 * time.Second
	runtimeReclaimInterval = 10 * time.Second
)

// runtimeComposition is the composed runtime manager and its post-commit consumer.
type runtimeComposition struct {
	name     string
	manager  *runtime.Manager
	consumer *runtime.Consumer
}

// newRuntimeComposition builds the registry, the manager over the agent registry's run store
// and the consumer (not started).
func (d *deps) newRuntimeComposition(capacity, workers int) (*runtimeComposition, error) {
	cfg := d.cfg.completion
	if d.db == nil {
		return nil, errors.New("CONTROL_API_RUNTIME requires the database")
	}
	if err := d.registerCompletionMetrics(); err != nil {
		return nil, err
	}
	reg := runtime.NewRegistry()
	if err := reg.Register(noop.Name, noop.New); err != nil {
		return nil, err
	}
	if err := reg.Register(script.Name, script.Factory(cfg.runtimeScript)); err != nil {
		return nil, err
	}
	supervisor, err := types.NewUUIDv7() // this replica's supervisor id
	if err != nil {
		return nil, err
	}
	recorded := d.completionMetrics.runtimeEvents
	ended := d.completionMetrics.runtimeEndWatch
	leased := d.completionMetrics.runtimeLeases
	tainted := d.completionMetrics.runtimeTaint
	opts := []runtime.Option{runtime.WithPack(d.packOn(runtime.Pack)), runtime.WithEventStore(runtime.NewPostgresRunEventStore(d.db)),
		runtime.WithEventObserver(func(result string) { recorded.WithLabelValues(result).Inc() }),
		runtime.WithEndWatch(runtimeEndWatchInterval, func(result string) { ended.WithLabelValues(result).Inc() }),
		runtime.WithLease(runtime.NewPostgresLeaseStore(d.db), supervisor, runtimeLeaseTTL, func(result string) { leased.WithLabelValues(result).Inc() }),
		runtime.WithTaintObserver(func(result string) { tainted.WithLabelValues(result).Inc() })}
	if d.cfg.runTaint {
		opts = append(opts, runtime.WithRunBinder(d.runTaintBinder()))
	}
	runtimeKill, err := d.killGuard(killPointRuntime)
	if err != nil {
		return nil, err
	}
	opts = append(opts, runtime.WithKillGuard(runtimeKill, d.agentOfVersion()))
	m, err := reg.NewManager(cfg.runtime, runtime.NewPostgresRunStore(d.db), opts...)
	if err != nil {
		return nil, err
	}
	handoffs := d.completionMetrics.runtimeHandoffs
	c, err := runtime.NewConsumer(m, capacity, workers, runtime.WithObserver(func(result string) { handoffs.WithLabelValues(result).Inc() }))
	if err != nil {
		return nil, err
	}
	return &runtimeComposition{name: cfg.runtime, manager: m, consumer: c}, nil
}

// composeRuntime composes the runtime and starts its consumer; b.cleanup stops it and waits for
// its workers (Manager.Wait is not called: a noop run idles until the process exits).
func (d *deps) composeRuntime(b *boot) error {
	if d.cfg.completion.runtime == "" {
		return nil
	}
	rc, err := d.newRuntimeComposition(runtimeQueueCapacity, runtimeWorkers)
	if err != nil {
		return err
	}
	cctx, cancel := context.WithCancel(context.Background())
	reclaims := d.completionMetrics.runtimeReclaims
	var workers sync.WaitGroup
	workers.Add(2)
	go func() {
		defer workers.Done()
		rc.consumer.Run(cctx)
	}()
	go func() { // the sweeper that ends runs whose supervision lease expired
		defer workers.Done()
		rc.manager.RunReclaimer(cctx, runtimeReclaimInterval, func(result string) { reclaims.WithLabelValues(result).Inc() })
	}()
	b.cleanup = append(b.cleanup, func() {
		cancel()
		workers.Wait()
	})
	d.runtime = rc
	return nil
}

// runtimeHook is the run-start hook body (nil without a composed runtime).
func (d *deps) runtimeHook() agent.RunStartHook {
	if d.runtime == nil {
		return nil
	}
	consumer := d.runtime.consumer
	return func(ctx context.Context, run agent.AgentRun) error {
		// an attached run is executed by the caller's own process. It is never handed
		// to a runtime adapter, so it stays running until POST /v1/agents/{id}/runs/{run}/end.
		if run.Attached {
			return nil
		}
		actor, ok := agent.ActorFromContext(ctx)
		if !ok {
			return agent.ErrUnavailable
		}
		handed := runtime.AgentRun{ID: run.ID, TenantID: run.TenantID, AgentVersionID: run.AgentVersionID, Purpose: run.Purpose,
			Environment: run.Environment, State: run.State, StartedAt: run.StartedAt, EndedAt: run.EndedAt}
		hctx := runtime.WithActor(context.WithoutCancel(ctx), runtime.Actor{PrincipalID: actor.PrincipalID, Role: actor.Role,
			RequestID: actor.RequestID, TraceID: actor.TraceID, SpanID: actor.SpanID})
		if err := consumer.Enqueue(hctx, handed); err != nil {
			return agent.ErrUnavailable
		}
		return nil
	}
}

// runtimeStartHook is the agent.NewService option (nil without a composed runtime).
func (d *deps) runtimeStartHook() agent.Option {
	hook := d.runtimeHook()
	if hook == nil {
		return nil
	}
	return agent.WithRunStartHook(hook)
}

// leaseBinding is one run's renewable run-taint lease and its renewal loop. It is a runtime.TaintWatch
//: when the loop ends because the run's taint key was lost (or is another tenant's) while the run
// is still bound, it delivers the cause on lost; Revive arms the staged key after a resume, moving the lease
// end in the same Valkey step, and starts the loop again.
type leaseBinding struct {
	rt    *invoke.RunTaint
	lease *taint.Lease
	ctx   context.Context // the renewals' context; Release cancels it
	stop  context.CancelFunc
	lost  chan string
	mu    sync.Mutex
	alive bool // a renewal loop is running
}

func (b *leaseBinding) Bind(ctx context.Context) context.Context {
	return taint.WithLease(ctx, b.lease)
}
func (b *leaseBinding) Release()            { b.stop() }
func (b *leaseBinding) Lost() <-chan string { return b.lost }

// keepAlive starts the renewal loop unless one is running.
func (b *leaseBinding) keepAlive() {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.alive {
		return
	}
	b.alive = true
	go func() {
		err := b.rt.KeepAlive(b.ctx, b.lease)
		b.mu.Lock()
		b.alive = false
		b.mu.Unlock()
		if err == nil || b.ctx.Err() != nil {
			return // released: nothing is lost
		}
		cause := runtime.TaintCauseLost
		if errors.Is(err, taint.ErrRunTenantMismatch) {
			cause = runtime.TaintCauseTenantMismatch
		}
		select {
		case b.lost <- cause:
		default: // a loss is already waiting
		}
	}()
}

// Revive arms the staged key, moves the lease end and starts the renewals again (runtime.TaintWatch).
func (b *leaseBinding) Revive(ctx context.Context) error {
	if err := b.rt.Revive(ctx, b.lease); err != nil {
		return reviveErr(err)
	}
	b.keepAlive() // the renewals start again
	return nil
}

// reviveErr maps a failed revive for the runtime. A definite answer (the key is missing or not started,
// another tenant's, the taint or lease invalid, or no restorer composed) is runtime.ErrPrecondition: the run
// is marked taint_lost again. Any other error (a transient Valkey error or a timeout, the arm possibly
// applied) is runtime.ErrUnavailable: the run stays running and the revive is retried at the next end-watch
// tick, so state and key agree whether the arm applied or not.
func reviveErr(err error) error {
	switch {
	case errors.Is(err, taint.ErrRunTaintLost), errors.Is(err, taint.ErrRunTenantMismatch),
		errors.Is(err, taint.ErrInvalidTaint), errors.Is(err, invoke.ErrRunTaintUnavailable):
		return runtime.ErrPrecondition
	}
	return runtime.ErrUnavailable
}

// runTaintBinder binds each run the manager drives to its run-taint lease and renews it until
// the run is released. The run taint is read when a run is bound (mountGovernance composes it
// after the runtime); none then is a refused start, never an unbound run.
func (d *deps) runTaintBinder() runtime.RunBinder {
	return func(ctx context.Context, run runtime.AgentRun) (runtime.RunBinding, error) {
		rt := d.runTaint
		if rt == nil {
			return nil, ErrRunTaintNotComposed
		}
		lease, err := rt.Lease(agent.AgentRun{ID: run.ID, TenantID: run.TenantID, StartedAt: run.StartedAt})
		if err != nil {
			return nil, err
		}
		kctx, stop := context.WithCancel(context.WithoutCancel(ctx))
		b := &leaseBinding{rt: rt, lease: lease, ctx: kctx, stop: stop, lost: make(chan string, 1)}
		b.keepAlive()
		return b, nil
	}
}

// ErrRunTaintNotComposed: CONTROL_API_RUN_TAINT is enabled but the run taint was not composed.
var ErrRunTaintNotComposed = errors.New("run taint is not composed")
