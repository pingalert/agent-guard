//go:build integration

package main

// integration helpers: Postgres 18.6 with every migration applied, Temporal Server
// 1.32.0 and the tenant ObjectStore double that the governance integration test
// (governance_integration_test.go) runs the real worker binary against. The publish, review and
// qualification-expiry run left with the data plane. It also renders the chart
// catalog for every topology (helm only).

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/pingalert/agent-guard/internal/exec/temporal/hybridretention"
	"github.com/pingalert/agent-guard/internal/shared/migrate"

	"github.com/lib/pq"
	"github.com/testcontainers/testcontainers-go"
	"github.com/testcontainers/testcontainers-go/wait"
)

const (
	itPostgresImage = "docker.io/library/postgres:18.6@sha256:4ef4dbc939d61acea57712655ddb4b4ab27419c913f94cca0cd57cb3ea3c2280"
	itTemporalImage = "docker.io/temporalio/server:1.32.0@sha256:c3e752127759616bb1615e0f9ba0e21635aeb5fdeb922de4f371c350955f46ae"
	itTaskQueue     = "platform-workflows"

	itTenantA   = "01999999-0000-7000-8000-0000000c3a01"
	itTenantB   = "01999999-0000-7000-8000-0000000c3b02"
	itPrincipal = "01999999-0000-7000-8000-0000000c3001"
	itRequest   = "01999999-0000-7000-8000-0000000c3002"
	itTrace     = "0af7651916cd43dd8448eb211c80319c"
	itSpan      = "b7ad6b7169203331"
	itRubric    = "01999999-0000-7000-8000-0000000c3e01"
	itReviewer  = "01999999-0000-7000-8000-0000000c30a1"
	itPublisher = "01999999-0000-7000-8000-0000000c30b0"
	itGold      = "01999999-0000-7000-8000-0000000c3f01"
)

// temporalConfig is the chart's local/ci single-process server config (templates/temporal.yaml,
// SQLite in memory) with the broadcast address supplied by BIND_ON_IP.
const temporalConfig = `# enable-template
log:
  stdout: true
  level: warn
persistence:
  defaultStore: sqlite-default
  visibilityStore: sqlite-visibility
  numHistoryShards: 1
  datastores:
    sqlite-default:
      sql:
        pluginName: sqlite
        databaseName: temporal
        connectAddr: localhost
        connectProtocol: tcp
        connectAttributes:
          mode: memory
          cache: private
        maxConns: 1
        maxIdleConns: 1
        maxConnLifetime: 1h
    sqlite-visibility:
      sql:
        pluginName: sqlite
        databaseName: temporal
        connectAddr: localhost
        connectProtocol: tcp
        connectAttributes:
          mode: memory
          cache: private
        maxConns: 1
        maxIdleConns: 1
        maxConnLifetime: 1h
global:
  membership:
    maxJoinDuration: 30s
    broadcastAddress: {{ env "BIND_ON_IP" | quote }}
services:
  frontend:
    rpc: {grpcPort: 7233, membershipPort: 6933, bindOnIP: "0.0.0.0", httpPort: 7243}
  history:
    rpc: {grpcPort: 7234, membershipPort: 6934, bindOnIP: "0.0.0.0"}
  matching:
    rpc: {grpcPort: 7235, membershipPort: 6935, bindOnIP: "0.0.0.0"}
  worker:
    rpc: {grpcPort: 7239, membershipPort: 6939, bindOnIP: "0.0.0.0"}
clusterMetadata:
  enableGlobalNamespace: false
  failoverVersionIncrement: 10
  masterClusterName: active
  currentClusterName: active
  clusterInformation:
    active:
      enabled: true
      initialFailoverVersion: 1
      rpcName: frontend
      rpcAddress: 127.0.0.1:7233
      httpAddress: 127.0.0.1:7243
dcRedirectionPolicy:
  policy: noop
`

func randHex(t *testing.T, n int) string {
	t.Helper()
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		t.Fatal(err)
	}
	return hex.EncodeToString(b)
}

func itDSN(host, port, user, password, database string) string {
	u := &url.URL{Scheme: "postgres", User: url.UserPassword(user, password), Host: net.JoinHostPort(host, port), Path: "/" + database}
	q := u.Query()
	q.Set("sslmode", "disable")
	u.RawQuery = q.Encode()
	return u.String()
}

func mappedHost(ctx context.Context, t *testing.T, c testcontainers.Container, port string) (string, string) {
	t.Helper()
	host, err := c.Host(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if host == "localhost" {
		host = "127.0.0.1"
	}
	mapped, err := c.MappedPort(ctx, port)
	if err != nil {
		t.Fatal(err)
	}
	return host, mapped.Port()
}

// startPostgres runs the pinned Postgres, applies every embedded migration through the real
// runner and returns an admin pool, an app (tenancy_app, RLS) pool and the app DSN.
func startPostgres(ctx context.Context, t *testing.T) (*sql.DB, *sql.DB, string) {
	t.Helper()
	password, appPassword := randHex(t, 18), randHex(t, 18)
	c, err := testcontainers.GenericContainer(ctx, testcontainers.GenericContainerRequest{ContainerRequest: testcontainers.ContainerRequest{
		Name: "c3-worker-pg-" + randHex(t, 4), Image: itPostgresImage, ExposedPorts: []string{"5432/tcp"},
		Env:        map[string]string{"POSTGRES_USER": "postgres", "POSTGRES_PASSWORD": password, "POSTGRES_DB": "platform"},
		WaitingFor: wait.ForLog("database system is ready to accept connections").WithOccurrence(2).WithStartupTimeout(90 * time.Second),
	}, Started: true})
	if c != nil {
		t.Cleanup(func() { _ = c.Terminate(context.Background()) })
	}
	if err != nil {
		t.Fatal(err)
	}
	host, port := mappedHost(ctx, t, c, "5432/tcp")
	admin, err := sql.Open("postgres", itDSN(host, port, "postgres", password, "platform"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = admin.Close() })
	deadline := time.Now().Add(30 * time.Second)
	for admin.PingContext(ctx) != nil {
		if time.Now().After(deadline) {
			t.Fatal("postgres did not accept connections")
		}
		time.Sleep(200 * time.Millisecond)
	}
	if err := (migrate.Runner{DB: admin, LockTimeout: 30 * time.Second}).Up(ctx); err != nil {
		t.Fatalf("migrate up: %v", err)
	}
	for _, stmt := range []string{"ALTER ROLE tenancy_app WITH LOGIN PASSWORD " + pq.QuoteLiteral(appPassword), "GRANT CONNECT ON DATABASE platform TO tenancy_app"} {
		if _, err := admin.ExecContext(ctx, stmt); err != nil {
			t.Fatal(err)
		}
	}
	appDSN := itDSN(host, port, "tenancy_app", appPassword, "platform")
	app, err := sql.Open("postgres", appDSN)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = app.Close() })
	return admin, app, appDSN
}

// startTemporal runs the pinned Temporal Server 1.32.0 with the chart's local config.
func startTemporal(ctx context.Context, t *testing.T) string {
	t.Helper()
	cfg := filepath.Join(t.TempDir(), "config.yaml")
	if err := os.WriteFile(cfg, []byte(temporalConfig), 0o644); err != nil {
		t.Fatal(err)
	}
	c, err := testcontainers.GenericContainer(ctx, testcontainers.GenericContainerRequest{ContainerRequest: testcontainers.ContainerRequest{
		Name: "c3-worker-temporal-" + randHex(t, 4), Image: itTemporalImage, ExposedPorts: []string{"7233/tcp"},
		Env:        map[string]string{"TEMPORAL_SERVER_CONFIG_FILE_PATH": "/etc/temporal/config/config.yaml", "BIND_ON_IP": "127.0.0.1"},
		Files:      []testcontainers.ContainerFile{{HostFilePath: cfg, ContainerFilePath: "/etc/temporal/config/config.yaml", FileMode: 0o644}},
		WaitingFor: wait.ForListeningPort("7233/tcp").WithStartupTimeout(2 * time.Minute),
	}, Started: true})
	if c != nil {
		t.Cleanup(func() { _ = c.Terminate(context.Background()) })
	}
	if err != nil {
		t.Fatal(err)
	}
	host, port := mappedHost(ctx, t, c, "7233/tcp")
	return net.JoinHostPort(host, port)
}

// fakeS3 is a minimal path-style S3 endpoint (PUT/GET object) standing in for the MinIO fixture
// image. object.Store signs every request; the fake requires a SigV4 Authorization header.
type fakeS3 struct {
	mu      sync.Mutex
	objects map[string][]byte
}

func (f *fakeS3) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if !strings.HasPrefix(r.Header.Get("Authorization"), "AWS4-HMAC-SHA256 ") {
		w.WriteHeader(http.StatusForbidden)
		return
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	switch r.Method {
	case http.MethodPut:
		body, _ := io.ReadAll(r.Body)
		f.objects[r.URL.Path] = body
		w.WriteHeader(http.StatusOK)
	case http.MethodGet:
		body, ok := f.objects[r.URL.Path]
		if !ok {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		w.Header().Set("X-Amz-Server-Side-Encryption", "AES256")
		_, _ = w.Write(body)
	default:
		w.WriteHeader(http.StatusMethodNotAllowed)
	}
}

// fakeStudio is the control API's two review read routes as the worker's local-mock service
// identity sees them: GET gold-policy and the gold read. Any other caller or route is 404.
func freeAddr(t *testing.T) string {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	return l.Addr().String()
}

func writeFile(t *testing.T, dir, name, value string) string {
	t.Helper()
	path := filepath.Join(dir, name)
	if err := os.WriteFile(path, []byte(value), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func eventually(t *testing.T, what string, f func() error) {
	t.Helper()
	deadline := time.Now().Add(2 * time.Minute)
	for {
		err := f()
		if err == nil {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("%s: %v", what, err)
		}
		time.Sleep(250 * time.Millisecond)
	}
}

func count(t *testing.T, db *sql.DB, query string, args ...any) int {
	t.Helper()
	var n int
	if err := db.QueryRow(query, args...).Scan(&n); err != nil {
		t.Fatalf("%s: %v", query, err)
	}
	return n
}

// TestChartCatalogEveryTopology: with the retention workflow requested, each topology that runs
// Temporal renders the catalog and the database configuration it needs; airgap never renders a
// worker.
func TestChartCatalogEveryTopology(t *testing.T) {
	for _, topology := range temporalTopologies {
		t.Run(topology, func(t *testing.T) {
			base := []string{"--set", "temporal.enabled=true", "--set-string", "temporal.worker.image=" + testImage,
				"--set", "temporal.entitledPacks={agp.hybrid}"}
			if topology != "local" && topology != "ci" {
				base = append(base, "--set", "temporal.server.enabled=false", "--set", "temporal.external.host=temporal-frontend.temporal.svc.cluster.local")
			}
			docs, _, err := helmTemplate(t, topology, append(base, "--set", "temporal.worker.workflows={"+hybridretention.WorkflowName+"}")...)
			if err != nil {
				t.Fatal(err)
			}
			d := find(docs, "Deployment", "worker-temporal")
			env := containerEnv(d)
			if dig(d, "spec", "replicas") != 1 || env["WORKER_DATABASE_URL_FILE"] != "/var/run/secrets/worker-db/database-url" ||
				env["REVIEW_API_URL"] != nil || env["TEMPORAL_FIXTURES"] != nil {
				t.Fatalf("retention worker env %v", env)
			}
			if got, want := fmt.Sprint(dig(d, "metadata", "annotations", catalogAnnotation)), `{"agp.hybrid.HybridRetentionWorkflow":"agp.hybrid"}`; got != want {
				t.Fatalf("rendered catalog %s, want %s", got, want)
			}
		})
	}
	docs, _, err := helmTemplate(t, "airgap", "--set-string", "temporal.worker.image="+testImage)
	if err != nil {
		t.Fatal(err)
	}
	if find(docs, "Deployment", "worker-temporal") != nil || find(docs, "ServiceAccount", "worker-temporal") != nil {
		t.Fatal("airgap rendered a worker")
	}
}
