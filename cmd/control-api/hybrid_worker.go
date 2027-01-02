package main

// --mode=hybrid-worker (NT6): the data-plane executor process. It serves no
// control API route (no human, ext_proc, service or data-plane listener): only /healthz,
// /readyz and /metrics on HYBRID_PROBE_ADDR. It pulls leased items over the T01 mTLS client,
// journals each one and reports its result to NT7's route. The kinds it graded (dep.eval.*,
// through the data-plane sandbox) left with the data plane: it has no sandbox
// client, SVID source or object store, executes nothing, and reports every item as failed
// invalid_item (control answers 404, so the journal marks it rejected). Every value below is
// required unless marked optional; any missing or invalid value is a start error, before any
// request is sent. The data plane's settings (hybridWorkerDataPlaneSettings) refuse start.
//
//	HYBRID_DATAPLANE_ID, HYBRID_TENANT_ID          the data plane and its single tenant
//	HYBRID_CONTROL_ENDPOINT                        https:// control origin (no path)
//	HYBRID_PAYLOAD_LOCAL                           must be "true"
//	HYBRID_MTLS_CA_FILE / _CERT_FILE / _KEY_FILE   control-channel client identity (PEM)
//	HYBRID_EXECUTOR_STATE_DIR                      absolute journal directory (an emptyDir)
//	HYBRID_EXECUTOR_CONCURRENCY                    optional, default 4, 1..32
//	HYBRID_PROBE_ADDR                              optional, default :8080
//	HYBRID_BUNDLE_DIGEST, HYBRID_KILL_SNAPSHOT_DIGEST
//	                                               optional pair; heartbeats are pushed only
//	                                               with both (never invented)

import (
	"context"
	"errors"
	"fmt"
	"log"
	"net/http"
	"net/url"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/pingalert/agent-guard/internal/exec/hybrid"
	"github.com/pingalert/agent-guard/internal/exec/hybrid/executor"
	"github.com/pingalert/agent-guard/internal/exec/temporal/hybridretention"
	"github.com/pingalert/agent-guard/internal/shared/types"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/promhttp"
)

const (
	modeHybridWorker       = "hybrid-worker"
	hybridHTTPTimeout      = 30 * time.Second
	hybridPollInterval     = 2 * time.Second
	hybridHeartbeatPeriod  = 30 * time.Second
	hybridPullRetries      = 3
	hybridRetryBackoff     = time.Second
	hybridDefaultProbeAddr = ":8080"
)

var hybridDigest = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)

// processMode returns the selected mode: "" for the API server, hybrid-worker for exactly
// --mode=hybrid-worker, or check-oidc-discovery for exactly --mode=check-oidc-discovery (the
// chart's discovery hook). Every other argument list keeps the unchanged API-server behaviour
// (the platform chart's --mode=context-fw included).
func processMode(args []string) string {
	if len(args) == 1 && args[0] == "--mode="+modeHybridWorker {
		return modeHybridWorker
	}
	if len(args) == 1 && args[0] == "--mode="+modeCheckOIDCDiscovery {
		return modeCheckOIDCDiscovery
	}
	return ""
}

type hybridWorkerConfig struct {
	dataplaneID, tenantID, controlEndpoint string
	cert                                   hybrid.ClientCertificate
	stateDir                               string
	concurrency                            int
	probeAddr                              string
	bundleDigest, killDigest               string
}

// hybridWorkerDataPlaneSettings are the data plane's hybrid-worker settings: each
// refuses start when set, naming itself. Nothing else reads them.
var hybridWorkerDataPlaneSettings = []string{
	"HYBRID_SANDBOX_URL",
	"HYBRID_SPIFFE_SOCKET",
	"HYBRID_SANDBOX_SPIFFE_ID",
	"HYBRID_OBJECT_STORE_ENDPOINT",
	"HYBRID_OBJECT_STORE_BUCKET",
	"HYBRID_OBJECT_STORE_ACCESS_KEY_FILE",
	"HYBRID_OBJECT_STORE_SECRET_KEY_FILE",
}

// httpsOrigin accepts https://host[:port] with nothing else.
func httpsOrigin(raw string) bool {
	u, err := url.Parse(raw)
	return err == nil && u.Scheme == "https" && u.Host != "" && u.User == nil && u.RawQuery == "" && u.Fragment == "" &&
		(u.Path == "" || u.Path == "/") && !strings.ContainsAny(raw, " \t\r\n")
}

func loadHybridWorkerConfig(getenv func(string) string) (hybridWorkerConfig, error) {
	var c hybridWorkerConfig
	bad := func(name string) (hybridWorkerConfig, error) {
		return hybridWorkerConfig{}, fmt.Errorf("hybrid-worker: %s missing or invalid", name)
	}
	if err := refuseSettings(getenv, hybridWorkerDataPlaneSettings); err != nil {
		return hybridWorkerConfig{}, fmt.Errorf("hybrid-worker: %w", err)
	}
	if c.dataplaneID = getenv("HYBRID_DATAPLANE_ID"); !hybridretention.ValidDataplaneID(c.dataplaneID) {
		return bad("HYBRID_DATAPLANE_ID")
	}
	if c.tenantID = getenv("HYBRID_TENANT_ID"); !types.Valid(c.tenantID) {
		return bad("HYBRID_TENANT_ID")
	}
	if c.controlEndpoint = strings.TrimSuffix(getenv("HYBRID_CONTROL_ENDPOINT"), "/"); !httpsOrigin(c.controlEndpoint) {
		return bad("HYBRID_CONTROL_ENDPOINT")
	}
	if getenv("HYBRID_PAYLOAD_LOCAL") != "true" {
		return bad("HYBRID_PAYLOAD_LOCAL")
	}
	for _, f := range []struct {
		env  string
		into *[]byte
	}{{"HYBRID_MTLS_CA_FILE", &c.cert.CACert}, {"HYBRID_MTLS_CERT_FILE", &c.cert.Cert}, {"HYBRID_MTLS_KEY_FILE", &c.cert.Key}} {
		path := getenv(f.env)
		if path == "" || !filepath.IsAbs(path) {
			return bad(f.env)
		}
		raw, err := readBounded(path)
		if err != nil || len(raw) == 0 {
			return bad(f.env)
		}
		*f.into = raw
	}
	if c.stateDir = getenv("HYBRID_EXECUTOR_STATE_DIR"); !filepath.IsAbs(c.stateDir) || filepath.Clean(c.stateDir) != c.stateDir {
		return bad("HYBRID_EXECUTOR_STATE_DIR")
	}
	c.concurrency = executor.DefaultConcurrency
	if v := getenv("HYBRID_EXECUTOR_CONCURRENCY"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 1 || n > executor.MaxConcurrency || strconv.Itoa(n) != v {
			return bad("HYBRID_EXECUTOR_CONCURRENCY")
		}
		c.concurrency = n
	}
	c.probeAddr = hybridDefaultProbeAddr
	if v := getenv("HYBRID_PROBE_ADDR"); v != "" {
		if validListenAddr(v) != nil {
			return bad("HYBRID_PROBE_ADDR")
		}
		c.probeAddr = v
	}
	c.bundleDigest, c.killDigest = getenv("HYBRID_BUNDLE_DIGEST"), getenv("HYBRID_KILL_SNAPSHOT_DIGEST")
	if (c.bundleDigest == "") != (c.killDigest == "") ||
		(c.bundleDigest != "" && (!hybridDigest.MatchString(c.bundleDigest) || !hybridDigest.MatchString(c.killDigest))) {
		return bad("HYBRID_BUNDLE_DIGEST/HYBRID_KILL_SNAPSHOT_DIGEST")
	}
	return c, nil
}

// hybridWorker is the composed process.
type hybridWorker struct {
	cfg       hybridWorkerConfig
	client    *http.Client
	worker    *executor.Worker
	heartbeat *hybrid.HTTPHeartbeatPusher
	journal   *executor.Journal
	registry  *prometheus.Registry
}

// newHybridWorker composes every part; it sends nothing. A missing or invalid mTLS identity
// fails here, so no request is ever made without it.
func newHybridWorker(cfg hybridWorkerConfig) (*hybridWorker, error) {
	client, err := hybrid.NewMTLSClient(cfg.cert, hybridHTTPTimeout)
	if err != nil {
		return nil, err
	}
	if err = hybrid.RequireMTLSClient(client, cfg.controlEndpoint+executor.ResultPath); err != nil {
		return nil, err
	}
	metrics := executor.NewMetrics()
	reg := prometheus.NewRegistry()
	for _, c := range metrics.Collectors() {
		if err = reg.Register(c); err != nil {
			return nil, err
		}
	}
	journal, err := executor.OpenJournal(cfg.stateDir)
	if err != nil {
		return nil, errors.New("hybrid-worker: HYBRID_EXECUTOR_STATE_DIR unusable")
	}
	reporter := &executor.HTTPReporter{Client: client, Endpoint: cfg.controlEndpoint, Backoff: hybridRetryBackoff,
		Retried: metrics.ReportRetries.Inc,
		Terminal: func(status int) {
			log.Printf("hybrid-worker: result rejected by control status=%d", status)
		}}
	x, err := executor.New(executor.Config{TenantID: cfg.tenantID, DataplaneID: cfg.dataplaneID, Reporter: reporter, Journal: journal})
	if err != nil {
		_ = journal.Close()
		return nil, err
	}
	puller := &hybrid.HTTPWorkPuller{Client: client, Endpoint: cfg.controlEndpoint + "/v1/hybrid/work-pull", TenantID: cfg.tenantID,
		DataplaneID: cfg.dataplaneID, MaxRetries: hybridPullRetries, RetryBackoff: hybridRetryBackoff}
	w := &hybridWorker{cfg: cfg, client: client, journal: journal, registry: reg,
		worker: &executor.Worker{Puller: puller, Executor: x, Concurrency: cfg.concurrency, PollInterval: hybridPollInterval, Metrics: metrics,
			Log: func(itemID, outcome string) { log.Printf("hybrid-worker: item=%s outcome=%s", itemID, outcome) }}}
	if cfg.bundleDigest != "" {
		w.heartbeat = &hybrid.HTTPHeartbeatPusher{Client: client, Endpoint: cfg.controlEndpoint + "/v1/hybrid/heartbeat",
			MaxRetries: hybridPullRetries, RetryBackoff: hybridRetryBackoff, MinInterval: hybridHeartbeatPeriod / 2}
	}
	return w, nil
}

// probeHandler serves only /healthz (process up), /readyz (composed, like /healthz: there is
// no SVID source to wait for) and /metrics.
func (w *hybridWorker) probeHandler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", func(rw http.ResponseWriter, _ *http.Request) { rw.WriteHeader(http.StatusOK) })
	mux.HandleFunc("GET /readyz", func(rw http.ResponseWriter, _ *http.Request) { rw.WriteHeader(http.StatusOK) })
	mux.Handle("GET /metrics", promhttp.HandlerFor(w.registry, promhttp.HandlerOpts{}))
	return mux
}

func (w *hybridWorker) pushHeartbeats(ctx context.Context) {
	if w.heartbeat == nil {
		log.Printf("hybrid-worker: HYBRID_BUNDLE_DIGEST/HYBRID_KILL_SNAPSHOT_DIGEST unset; heartbeats are not pushed")
		return
	}
	t := time.NewTicker(hybridHeartbeatPeriod)
	defer t.Stop()
	for {
		hb := hybrid.Heartbeat{DataplaneID: w.cfg.dataplaneID, SentAt: time.Now().UTC(), BundleDigest: w.cfg.bundleDigest, KillSnapshotDigest: w.cfg.killDigest}
		if err := w.heartbeat.Push(ctx, hb); err != nil && ctx.Err() == nil {
			log.Printf("hybrid-worker: heartbeat failed")
		}
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

// runHybridWorker is --mode=hybrid-worker.
func runHybridWorker(ctx context.Context, getenv func(string) string) error {
	cfg, err := loadHybridWorkerConfig(getenv)
	if err != nil {
		return err
	}
	w, err := newHybridWorker(cfg)
	if err != nil {
		return err
	}
	defer w.journal.Close()
	wctx, cancel := context.WithCancel(ctx)
	defer cancel()
	probe := newServer(cfg.probeAddr, w.probeHandler())
	probeErr := make(chan error, 1)
	workerDone := make(chan error, 1)
	go func() { probeErr <- probe.ListenAndServe() }()
	go w.pushHeartbeats(wctx)
	go func() { workerDone <- w.worker.Run(wctx) }()
	done := false
	select {
	case <-ctx.Done():
	case err = <-probeErr:
	case err = <-workerDone:
		done = true
	}
	cancel()
	if !done {
		<-workerDone // in-flight items finish their journal writes before it closes
	}
	sctx, scancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer scancel()
	_ = probe.Shutdown(sctx)
	if err != nil && !errors.Is(err, context.Canceled) && !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	return nil
}
