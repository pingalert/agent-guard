// Command worker-temporal is the extractable Temporal worker.
//
// It polls the environment's isolated namespace (platform-<environment>) and registers only
// workflows whose pack is enabled in the trusted, mounted entitlement file. It stays unready
// (and does not poll) while the server version, namespace, TenantID search attribute or
// entitlements cannot be verified. `worker-temporal bootstrap` idempotently registers the
// namespace and search attribute and exits.
//
// Workflow packages contribute through temporal.Plugin; this entrypoint only lists plugins.
//
// Production plugins: the governance workflows (hybrid retention, HITL,
// maker-checker) are registered with their real dependencies when requested by name in
// TEMPORAL_WORKFLOWS (config.go, plugins.go). The chart's workflow catalog mirrors this registry
// (catalog_test.go). The data plane's workflows (eval, publish, review, qualification expiry,
// fixtures) and the replay-trajectory subcommand left with it.
//
// with SPIRE_ENTRIES_ENABLED=true the process also runs the agent
// ClusterSPIFFEID writer loop (spire_entries.go), independent of Temporal polling.
package main

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	exectemporal "github.com/pingalert/agent-guard/internal/exec/temporal"
	"github.com/pingalert/agent-guard/internal/shared/valkey"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/promhttp"
	"go.temporal.io/sdk/client"
	sdklog "go.temporal.io/sdk/log"
	"go.temporal.io/sdk/worker"
)

func run(ctx context.Context, logger *slog.Logger, args []string) error {
	c, err := loadConfig()
	if err != nil {
		return err
	}
	opts := client.Options{HostPort: c.frontend, Namespace: c.namespace, Logger: sdklog.NewStructuredLogger(logger)}
	namespaces, err := client.NewNamespaceClient(opts)
	if err != nil {
		return fmt.Errorf("namespace client: %w", err)
	}
	defer namespaces.Close()
	if len(args) == 1 && args[0] == "bootstrap" {
		// Bootstrap needs a live frontend; it retries while the new namespace propagates.
		ctx, cancel := context.WithTimeout(ctx, 5*time.Minute)
		defer cancel()
		c2, err := client.DialContext(ctx, opts)
		if err != nil {
			return fmt.Errorf("dial: %w", err)
		}
		defer c2.Close()
		return exectemporal.Bootstrap(ctx, c2, namespaces, c.namespace, 72*time.Hour, 60, 2*time.Second)
	}
	if len(args) != 0 {
		return errors.New("usage: worker-temporal [bootstrap]")
	}
	if c.plugins, err = loadPluginConfig(c); err != nil {
		return err
	}
	metricsRegistry := prometheus.NewRegistry()
	// the shared Valkey client's connection and command counters.
	if err := valkey.RegisterMetrics(metricsRegistry); err != nil {
		return err
	}
	deps, err := buildPluginDeps(c, metricsRegistry)
	if err != nil {
		return err
	}
	defer deps.close()
	// the agent ClusterSPIFFEID writer (SPIRE_ENTRIES_ENABLED); off by default.
	if c.spireEntries, err = loadSpireEntriesConfig(); err != nil {
		return err
	}
	stopSpireEntries, err := startSpireEntries(ctx, c.spireEntries, logger, metricsRegistry)
	if err != nil {
		return err
	}
	defer stopSpireEntries()
	reg, err := registry(c, deps)
	if err != nil {
		return err
	}
	entitlements := exectemporal.EntitlementFile(c.entitlementsFile)
	// A lazy client lets the worker start (unready) while Temporal is unavailable.
	temporalClient, err := client.NewLazyClient(opts)
	if err != nil {
		return fmt.Errorf("client: %w", err)
	}
	defer temporalClient.Close()
	ticker := time.NewTicker(c.interval)
	defer ticker.Stop()
	ticks := make(chan struct{})
	go func() {
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				select {
				case ticks <- struct{}{}:
				case <-ctx.Done():
					return
				}
			}
		}
	}()
	sup := &exectemporal.Supervisor{
		Registry:     reg,
		Workflows:    c.workflows,
		Namespace:    c.namespace,
		Inspector:    exectemporal.NewInspector(temporalClient, namespaces),
		Entitlements: entitlements,
		NewPoller: func() (exectemporal.Poller, error) {
			return worker.New(temporalClient, c.taskQueue, worker.Options{}), nil
		},
		Ticks:  ticks,
		Logger: logger,
	}
	mux := http.NewServeMux()
	// The worker's own series (packs default, hybrid producer expiry, governance plugins).
	mux.Handle("GET /metrics", promhttp.HandlerFor(metricsRegistry, promhttp.HandlerOpts{}))
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusOK) })
	mux.HandleFunc("GET /readyz", func(w http.ResponseWriter, _ *http.Request) {
		if sup.Ready() {
			w.WriteHeader(http.StatusOK)
			return
		}
		w.WriteHeader(http.StatusServiceUnavailable)
	})
	server := &http.Server{Addr: c.healthAddr, Handler: mux, ReadHeaderTimeout: 5 * time.Second}
	go func() {
		if err := server.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			logger.Error("health server stopped", "error", err.Error())
		}
	}()
	defer func() {
		shutdown, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = server.Shutdown(shutdown)
	}()
	logger.Info("temporal worker supervising", "namespace", c.namespace, "task_queue", c.taskQueue)
	// Run stops polling before returning (SIGTERM on scale-down or pack disable).
	return sup.Run(ctx)
}

func main() {
	logger := slog.New(slog.NewJSONHandler(os.Stderr, nil))
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err := run(ctx, logger, os.Args[1:]); err != nil {
		logger.Error("worker-temporal failed", "error", err.Error())
		os.Exit(1)
	}
}
