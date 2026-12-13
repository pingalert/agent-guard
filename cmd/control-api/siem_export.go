package main

// the SIEM export operations (internal/shared/audit/archive, exports*.go): the
// routes POST/GET /v1/audit/exports and GET /v1/audit/exports/{id}, and the worker that delivers
// them to Splunk HEC. Install-level configuration only:
//
//	CONTROL_API_SIEM_EXPORT               "enabled" turns the routes and the worker on; unset, the
//	                                      routes answer as absent routes. Requires
//	                                      CONTROL_API_AUDIT_TRAIL=enabled.
//	CONTROL_API_SIEM_EXPORT_ALLOWED_HOSTS comma-separated lowercase DNS names of the SIEM hosts an
//	                                      export may name (exact host, any port); required when on.
//	CONTROL_API_SIEM_EXPORT_SECRET_DIR    the mounted Secret directory: the reference
//	                                      tenants/<tenant>/siem-export/<name> is the file <tenant>.<name>.
//	CONTROL_API_SIEM_EXPORT_MAX_ATTEMPTS  delivery attempts per batch, 1 to 5 (default 3).
//
// control_api_siem_export_runs_total{result}: succeeded, failed, busy, retrying, lease_lost, error.

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/pingalert/agent-guard/internal/adapters/secrets"
	"github.com/pingalert/agent-guard/internal/shared/audit/archive"
	"github.com/pingalert/agent-guard/internal/shared/types"

	"github.com/prometheus/client_golang/prometheus"
)

const (
	envSIEMExport            = "CONTROL_API_SIEM_EXPORT"
	envSIEMExportHosts       = "CONTROL_API_SIEM_EXPORT_ALLOWED_HOSTS"
	envSIEMExportSecretDir   = "CONTROL_API_SIEM_EXPORT_SECRET_DIR" // #nosec G101 -- environment-variable name, not a credential
	envSIEMExportMaxAttempts = "CONTROL_API_SIEM_EXPORT_MAX_ATTEMPTS"
)

// siemExportInterval is the worker's claim tick; siemExportStopTimeout bounds the wait for it at
// shutdown (its context is cancelled first, which ends any query or delivery in flight).
var (
	siemExportInterval    = 5 * time.Second
	siemExportStopTimeout = 10 * time.Second
)

var (
	siemHostName  = regexp.MustCompile(`^[a-z0-9]([-a-z0-9]*[a-z0-9])?(\.[a-z0-9]([-a-z0-9]*[a-z0-9])?)*$`)
	siemSecretRef = regexp.MustCompile(`^tenants/([0-9a-f]{8}-[0-9a-f]{4}-7[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12})/siem-export/([a-z0-9][a-z0-9._-]{0,62})$`)
)

// siemExportConfig is the SIEM export's install configuration; the zero value is off.
type siemExportConfig struct {
	enabled      bool
	allowedHosts []string
	secretDir    string
	maxAttempts  int
}

func loadSIEMExportConfig(c *config, getenv func(string) string) error {
	switch getenv(envSIEMExport) {
	case "":
		return nil
	case "enabled":
	default:
		return fmt.Errorf("%s must be enabled or unset", envSIEMExport)
	}
	if getenv("CONTROL_API_AUDIT_TRAIL") != "enabled" {
		return fmt.Errorf("%s requires CONTROL_API_AUDIT_TRAIL=enabled", envSIEMExport)
	}
	cfg := siemExportConfig{enabled: true, maxAttempts: 3}
	seen := map[string]bool{}
	for _, h := range strings.Split(getenv(envSIEMExportHosts), ",") {
		if h = strings.TrimSpace(h); h == "" {
			continue
		}
		if len(h) > 253 || !siemHostName.MatchString(h) || seen[h] {
			return fmt.Errorf("%s: each entry must be a distinct lowercase DNS name", envSIEMExportHosts)
		}
		seen[h] = true
		cfg.allowedHosts = append(cfg.allowedHosts, h)
	}
	if len(cfg.allowedHosts) == 0 {
		return fmt.Errorf("%s is required with %s=enabled", envSIEMExportHosts, envSIEMExport)
	}
	dir := getenv(envSIEMExportSecretDir)
	if !filepath.IsAbs(dir) {
		return fmt.Errorf("%s must be an absolute directory", envSIEMExportSecretDir)
	}
	cfg.secretDir = filepath.Clean(dir)
	if raw := getenv(envSIEMExportMaxAttempts); raw != "" {
		n, err := strconv.Atoi(raw)
		if err != nil || n < 1 || n > 5 {
			return fmt.Errorf("%s must be 1 to 5", envSIEMExportMaxAttempts)
		}
		cfg.maxAttempts = n
	}
	c.siemExport = cfg
	return nil
}

// siemSecretDir is the mounted export Secret directory as a SecretProvider. Only a reference of
// the export namespace resolves, to the file <tenant>.<name>; no other name becomes a path.
type siemSecretDir string

var _ secrets.SecretProvider = siemSecretDir("")

func (d siemSecretDir) Get(_ context.Context, name string) ([]byte, error) {
	m := siemSecretRef.FindStringSubmatch(name)
	if d == "" || m == nil || strings.Contains(m[2], "..") {
		return nil, errors.New("siem export secret unknown")
	}
	v, err := readSecretFile(filepath.Join(string(d), m[1]+"."+m[2]))
	if err != nil || v == "" {
		return nil, errors.New("siem export secret unavailable")
	}
	return []byte(v), nil
}

// siemExportHandler is the routes' handler: an absent route while off, nil (503) without a
// database.
func (d *deps) siemExportHandler() http.Handler {
	if !d.cfg.siemExport.enabled {
		return http.HandlerFunc(notFound)
	}
	if d.db == nil {
		return nil
	}
	return archive.NewExportsHandler(&archive.ExportService{DB: d.db, AllowedHosts: d.cfg.siemExport.allowedHosts})
}

// siemExportWorker builds the worker over d's database and the export configuration: the ledger, the
// Secret directory, the allow-list and the attempts.
func (d *deps) siemExportWorker(id string, observe func(string)) *archive.ExportWorker {
	cfg := d.cfg.siemExport
	return &archive.ExportWorker{DB: d.db, WorkerID: id, Observe: observe,
		Exporter: &archive.SIEMExporter{Ledger: archive.PostgresExportLedger{DB: d.db}, Secrets: siemSecretDir(cfg.secretDir),
			AllowedHosts: cfg.allowedHosts, MaxAttempts: cfg.maxAttempts}}
}

// startSIEMExportWorker runs the export worker until the boot closes (its cleanup cancels the
// worker and waits for it, before the database closes).
func startSIEMExportWorker(b *boot, d *deps) error {
	cfg := d.cfg.siemExport
	if !cfg.enabled || d.db == nil {
		return nil
	}
	id, err := types.NewUUIDv7()
	if err != nil {
		return err
	}
	runs := prometheus.NewCounterVec(prometheus.CounterOpts{Name: "control_api_siem_export_runs_total",
		Help: "SIEM export operation runs by result: succeeded, failed, busy, retrying, lease_lost, error."}, []string{"result"})
	for _, result := range archive.RunResults {
		runs.WithLabelValues(result)
	}
	if err := d.metrics.registry.Register(runs); err != nil {
		return err
	}
	w := d.siemExportWorker(id, func(result string) { runs.WithLabelValues(result).Inc() })
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		w.Run(ctx, siemExportInterval)
	}()
	b.cleanup = append(b.cleanup, func() {
		cancel()
		select {
		case <-done:
		case <-time.After(siemExportStopTimeout):
		}
	})
	return nil
}
