package main

// Run-taint wiring. With CONTROL_API_RUN_TAINT=enabled,
// mountGovernance composes the run taint (invoke.RunTaint over the Valkey taint.RunStore with
// CONTROL_API_RUN_LEASE, counted on control_api_run_taint_starts_total): its StartHook starts
// each created run's taint exactly once, and runtime_compose.go binds every runtime-driven run
// to it. Any error aborts compose and therefore boot. Off (unset or empty), nothing here is
// built. The run-start attestation gate this file used to compose left with the data plane:
// invoke keeps the checker for an external issuer, uncomposed.

import (
	"context"
	"errors"
	"fmt"

	"github.com/pingalert/agent-guard/internal/modules/governance/invoke"
	"github.com/pingalert/agent-guard/internal/shared/taint"

	"github.com/prometheus/client_golang/prometheus"
)

var errRunTaintNoDatabase = errors.New("run taint (CONTROL_API_RUN_TAINT=enabled) requires the database (CONTROL_API_DATABASE_URL_FILE)")

// runTaintResults is the closed result label set of control_api_run_taint_starts_total.
var runTaintResults = []string{"ok", "error"}

// newRunTaintStarts is control_api_run_taint_starts_total with both results initialised.
func newRunTaintStarts() *prometheus.CounterVec {
	c := prometheus.NewCounterVec(prometheus.CounterOpts{Name: "control_api_run_taint_starts_total",
		Help: "Run-taint starts at run creation, by result (an error refuses the run start with 503)."}, []string{"result"})
	for _, result := range runTaintResults {
		c.WithLabelValues(result)
	}
	return c
}

// countingRunStore counts the results of taint.RunStore.Start; Merge and Renew pass through.
type countingRunStore struct {
	next   taint.RunStore
	starts *prometheus.CounterVec
}

func (c countingRunStore) Start(ctx context.Context, tenantID string, run taint.Run) error {
	err := c.next.Start(ctx, tenantID, run)
	result := "ok"
	if err != nil {
		result = "error"
	}
	c.starts.WithLabelValues(result).Inc()
	return err
}

func (c countingRunStore) Merge(ctx context.Context, tenantID string, run taint.Run, add taint.Taint) (taint.Taint, error) {
	return c.next.Merge(ctx, tenantID, run, add)
}

func (c countingRunStore) Renew(ctx context.Context, tenantID string, run taint.Run) error {
	return c.next.Renew(ctx, tenantID, run)
}

// Stage and Arm pass through to the wrapped store's taint.RunRestorer; a store without one fails
// closed.
func (c countingRunStore) Stage(ctx context.Context, tenantID string, run taint.Run, restored taint.Taint) error {
	restorer, ok := c.next.(taint.RunRestorer)
	if !ok {
		return taint.ErrRunStoreUnavailable // the wrapped store cannot stage
	}
	return restorer.Stage(ctx, tenantID, run, restored)
}

func (c countingRunStore) Arm(ctx context.Context, tenantID string, run taint.Run) error {
	restorer, ok := c.next.(taint.RunRestorer)
	if !ok {
		return taint.ErrRunStoreUnavailable // the wrapped store cannot arm
	}
	return restorer.Arm(ctx, tenantID, run)
}

// registerCounterVec registers c on reg, reusing an identical collector registered earlier.
func registerCounterVec(reg prometheus.Registerer, c *prometheus.CounterVec) (*prometheus.CounterVec, error) {
	err := reg.Register(c)
	var are prometheus.AlreadyRegisteredError
	if errors.As(err, &are) {
		if existing, ok := are.ExistingCollector.(*prometheus.CounterVec); ok {
			return existing, nil
		}
	}
	return c, err
}

// newRunTaint returns nil, nil with run taint off. With it on it requires the database,
// registers control_api_run_taint_starts_total, builds the run taint over d.runStore (tests)
// or the Valkey run store, and sets d.runTaint.
func (d *deps) newRunTaint() (*invoke.RunTaint, error) {
	if !d.cfg.runTaint {
		return nil, nil
	}
	if d.db == nil {
		return nil, errRunTaintNoDatabase
	}
	starts := newRunTaintStarts()
	if d.metrics != nil {
		var err error
		if starts, err = registerCounterVec(d.metrics.registry, starts); err != nil {
			return nil, err
		}
	}
	store := d.runStore
	if store == nil {
		client, err := d.cfg.valkeyClient()
		if err != nil {
			return nil, fmt.Errorf("run taint: run store: %w", err)
		}
		runs, err := taint.NewValkeyRunStoreWithClient(client)
		if err != nil {
			return nil, fmt.Errorf("run taint: run store: %w", err)
		}
		store = runs
	}
	runTaint, err := invoke.NewRunTaint(countingRunStore{next: store, starts: starts}, d.cfg.runLease)
	if err != nil {
		return nil, fmt.Errorf("run taint: %w", err)
	}
	d.runTaint = runTaint
	return runTaint, nil
}
