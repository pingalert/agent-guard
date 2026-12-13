package main

// the agent ClusterSPIFFEID writer. With SPIRE_ENTRIES_ENABLED=true
// (rendered only when the spire-controller-manager is enabled and agp.identity is on) the worker
// runs governance/spireentries' reconcile loop: a ticker in this process, not a Temporal
// workflow, so it runs independently of the Supervisor's polling and readiness. Every replica
// may run it: writes carry resourceVersion and a 409 converges on the next tick.

import (
	"context"
	"database/sql"
	"errors"
	"log/slog"
	"time"

	"github.com/pingalert/agent-guard/internal/modules/governance/spireentries"

	"github.com/lib/pq"
	"github.com/prometheus/client_golang/prometheus"
)

// startSpireEntries builds the writer and starts its loop; the returned stop function cancels
// the loop, waits for it and closes the database pool. With the writer disabled it does nothing.
func startSpireEntries(ctx context.Context, c spireEntriesConfig, logger *slog.Logger, metrics prometheus.Registerer) (func(), error) {
	if !c.enabled {
		return func() {}, nil
	}
	kube, err := spireentries.NewInClusterKubeClient(c.caFile, c.tokenFile)
	if err != nil {
		return nil, err
	}
	dsn, err := readSecretFile("WORKER_DATABASE_URL_FILE")
	if err != nil {
		return nil, err
	}
	if _, err := pq.NewConnector(dsn); err != nil {
		return nil, errors.New("WORKER_DATABASE_URL_FILE: invalid DSN")
	}
	db, err := sql.Open("postgres", dsn)
	if err != nil {
		return nil, errors.New("WORKER_DATABASE_URL_FILE: invalid DSN")
	}
	r := &spireentries.Reconciler{
		Registry:   spireentries.PostgresRegistry{DB: db},
		Store:      kube,
		Namespaces: c.namespaces,
		Config:     c.cfg,
		Metrics:    spireentries.NewMetrics(metrics),
		Logger:     logger,
	}
	loopCtx, cancel := context.WithCancel(ctx)
	done := make(chan struct{})
	go func() {
		defer close(done)
		runSpireEntriesLoop(loopCtx, r, c.interval, logger)
	}()
	logger.Info("agent spire entries writer running", "tenants", len(c.namespaces), "interval", c.interval.String())
	return func() {
		cancel()
		<-done
		_ = db.Close()
	}, nil
}

// runSpireEntriesLoop ticks once at start and then every interval until ctx ends. A failed
// tick changes nothing (Reconciler.Tick fails closed) and never stops the loop.
func runSpireEntriesLoop(ctx context.Context, r *spireentries.Reconciler, interval time.Duration, logger *slog.Logger) {
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		tickCtx, cancel := context.WithTimeout(ctx, interval)
		res, err := r.Tick(tickCtx)
		cancel()
		if err == nil {
			logger.Info("agent spire entries tick", "created", res.Created, "updated", res.Updated, "deleted", res.Deleted,
				"conflicts", res.Conflicts, "errors", res.Errors, "failed_tenants", len(res.FailedTenants))
		}
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}
