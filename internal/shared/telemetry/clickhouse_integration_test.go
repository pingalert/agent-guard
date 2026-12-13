//go:build integration

package telemetry

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/pingalert/agent-guard/internal/shared/testkit"

	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/sdk/resource"
	sdktrace "go.opentelemetry.io/otel/sdk/trace"
	"gopkg.in/yaml.v3"
)

// the optional Compose profile `clickhouse` of
// deploy/local/docker-compose.yml is started as a uniquely named project (Docker is shared), with
// its fixed host ports replaced by ephemeral ones. A second collector with the pack-off config
// (deploy/local/otel-collector.yaml) joins the same project through a test-only override so the
// pack-off path is exercised against a reachable ClickHouse. Cleanup removes exactly this project
// (`down -v`). Missing Docker fails the test; it never skips. Before the stack starts, the same
// profile is brought up without LOCAL_CLICKHOUSE_PASSWORD (unset, then empty) and must refuse:
// the clickhouse container exits 64 naming the variable and the collector is never started
//.

const (
	chComposePath        = "../../../deploy/local/docker-compose.yml"
	chPackOffConfigPath  = "../../../deploy/local/otel-collector.yaml"
	chOffService         = "otel-collector-off"
	chRowDeadline        = 120 * time.Second
	chBatchTimeout       = 5 * time.Second // deploy/local/otel-collector*.yaml batch.timeout
	chPackOffQuietWindow = 3 * chBatchTimeout
)

func chRandHex(t *testing.T, n int) string {
	t.Helper()
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		t.Fatal(err)
	}
	return hex.EncodeToString(b)
}

type chStack struct {
	onEndpoint, offEndpoint string
	query                   func(context.Context, string) (string, error)
}

func composeClickHouse(ctx context.Context, t *testing.T) chStack {
	t.Helper()
	if _, err := exec.LookPath("docker"); err != nil {
		t.Fatalf("docker is required: %v", err)
	}
	base, err := filepath.Abs(chComposePath)
	if err != nil {
		t.Fatal(err)
	}
	offConfig, err := filepath.Abs(chPackOffConfigPath)
	if err != nil {
		t.Fatal(err)
	}
	lock := chLockImages(t)
	collectorImage := lock[chCollectorLockName]
	if collectorImage == "" {
		t.Fatal("images.lock has no OTel Collector Contrib row")
	}
	project := "p5ch-" + chRandHex(t, 4)
	override := filepath.Join(t.TempDir(), "override.yml")
	overrideText := "services:\n" +
		"  otel-collector:\n    ports: !override\n      - \"127.0.0.1::4318\"\n" +
		"  " + chOffService + ":\n" +
		"    profiles: [clickhouse]\n" +
		"    image: " + collectorImage + "\n" +
		"    command: [\"--config=/etc/otel/otel-collector.yaml\"]\n" +
		"    environment:\n      OTEL_EGRESS_ENDPOINT: https://collector.example.invalid/v1/traces\n" +
		"    volumes:\n      - " + offConfig + ":/etc/otel/otel-collector.yaml:ro\n" +
		"    ports:\n      - \"127.0.0.1::4318\"\n" +
		"    networks: [local, edge]\n"
	if err := os.WriteFile(override, []byte(overrideText), 0o600); err != nil {
		t.Fatal(err)
	}
	// The compose file interpolates variables of services this test does not start; they get
	// throwaway random values (nothing uses them).
	// LOCAL_CLICKHOUSE_PASSWORD is the required otel-user password of the profile; the test sets a
	// random one, so the credentialed path (server, collector exporter, client) is the one proven.
	env := append(chComposeEnv(t), "LOCAL_CLICKHOUSE_PASSWORD="+chRandHex(t, 16))
	compose := func(ctx context.Context, args ...string) (string, error) {
		cmd := exec.CommandContext(ctx, "docker", append([]string{"compose", "-p", project, "-f", base, "-f", override, "--profile", "clickhouse"}, args...)...)
		cmd.Env = env
		out, err := cmd.CombinedOutput()
		return strings.TrimSpace(string(out)), err
	}
	t.Cleanup(func() {
		cleanup, done := context.WithTimeout(context.Background(), 2*time.Minute)
		defer done()
		if out, err := compose(cleanup, "down", "-v", "--timeout", "5"); err != nil {
			t.Errorf("compose down %s: %v: %s", project, err, out)
		}
	})
	if out, err := compose(ctx, "up", "-d", "--wait", "clickhouse", "otel-collector", chOffService); err != nil {
		t.Fatalf("compose up clickhouse profile: %v: %s", err, out)
	}
	port := func(service string) string {
		out, err := compose(ctx, "port", service, "4318")
		if err != nil || !strings.HasPrefix(out, "127.0.0.1:") {
			t.Fatalf("compose port %s: %v: %s", service, err, out)
		}
		return "http://" + out
	}
	stack := chStack{onEndpoint: port("otel-collector"), offEndpoint: port(chOffService)}
	// `up --wait` returns once the collectors run; their OTLP listener opens a moment later.
	for _, endpoint := range []string{stack.onEndpoint, stack.offEndpoint} {
		chWaitListening(t, strings.TrimPrefix(endpoint, "http://"))
	}
	stack.query = func(ctx context.Context, sql string) (string, error) {
		// The container's own CLICKHOUSE_USER/CLICKHOUSE_PASSWORD authenticate the client; the
		// statement travels as $0 so no shell quoting applies to it.
		return compose(ctx, "exec", "-T", "clickhouse", "sh", "-c",
			`exec clickhouse-client --user "$CLICKHOUSE_USER" --password "$CLICKHOUSE_PASSWORD" --query "$0"`, sql)
	}
	t.Logf("compose project %s: pack-on collector %s, pack-off collector %s", project, stack.onEndpoint, stack.offEndpoint)
	return stack
}

// chComposeEnv is the process environment without any inherited LOCAL_CLICKHOUSE_PASSWORD, plus
// throwaway values for the variables of services these tests never start.
func chComposeEnv(t *testing.T) []string {
	t.Helper()
	env := make([]string, 0, len(os.Environ())+4)
	for _, kv := range os.Environ() {
		if !strings.HasPrefix(kv, "LOCAL_CLICKHOUSE_PASSWORD=") {
			env = append(env, kv)
		}
	}
	return append(env,
		"LOCAL_POSTGRES_PASSWORD="+chRandHex(t, 16), "LOCAL_VALKEY_PASSWORD="+chRandHex(t, 16),
		"LOCAL_GO_SOURCE_SHA256="+strings.Repeat("0", 64), "LOCAL_UI_SOURCE_SHA256="+strings.Repeat("0", 64))
}

// chAssertRefusesWithoutPassword (F15): with LOCAL_CLICKHOUSE_PASSWORD unset, and again
// with it empty, `up` of the profile fails, the clickhouse container has exited 64 with a message
// naming the variable, and the collector was created but never started. Each case is its own
// project, removed with `down -v` before the next.
func chAssertRefusesWithoutPassword(ctx context.Context, t *testing.T) {
	t.Helper()
	base, err := filepath.Abs(chComposePath)
	if err != nil {
		t.Fatal(err)
	}
	override := filepath.Join(t.TempDir(), "refusal-override.yml")
	if err := os.WriteFile(override, []byte("services:\n  otel-collector:\n    ports: !override\n      - \"127.0.0.1::4318\"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		name string
		env  []string
	}{{"unset", nil}, {"empty", []string{"LOCAL_CLICKHOUSE_PASSWORD="}}} {
		project := "p5ch-" + chRandHex(t, 4)
		env := append(chComposeEnv(t), c.env...)
		compose := func(ctx context.Context, args ...string) (string, error) {
			cmd := exec.CommandContext(ctx, "docker", append([]string{"compose", "-p", project, "-f", base, "-f", override, "--profile", "clickhouse"}, args...)...)
			cmd.Env = env
			out, err := cmd.CombinedOutput()
			return strings.TrimSpace(string(out)), err
		}
		func() {
			defer func() {
				cleanup, done := context.WithTimeout(context.Background(), 2*time.Minute)
				defer done()
				if out, err := compose(cleanup, "down", "-v", "--timeout", "5"); err != nil {
					t.Errorf("compose down %s: %v: %s", project, err, out)
				}
			}()
			if out, err := compose(ctx, "up", "-d", "clickhouse", "otel-collector"); err == nil {
				t.Fatalf("%s password: compose up of the clickhouse profile succeeded; it must refuse: %s", c.name, out)
			}
			states, err := compose(ctx, "ps", "-a", "--format", "{{.Service}}|{{.State}}|{{.ExitCode}}")
			if err != nil {
				t.Fatalf("%s password: compose ps: %v: %s", c.name, err, states)
			}
			got := map[string]string{}
			for _, line := range strings.Split(states, "\n") {
				if service, rest, ok := strings.Cut(strings.TrimSpace(line), "|"); ok {
					got[service] = rest
				}
			}
			if got["clickhouse"] != "exited|64" {
				t.Fatalf("%s password: clickhouse state|exit = %q, want exited|64 (all: %v)", c.name, got["clickhouse"], got)
			}
			if got["otel-collector"] != "created|0" {
				t.Fatalf("%s password: otel-collector state|exit = %q, want created|0 (never started) (all: %v)", c.name, got["otel-collector"], got)
			}
			logs, err := compose(ctx, "logs", "--no-color", "clickhouse")
			if err != nil || !strings.Contains(logs, "LOCAL_CLICKHOUSE_PASSWORD is unset or empty") {
				t.Fatalf("%s password: clickhouse refusal does not name the variable (%v): %s", c.name, err, logs)
			}
		}()
	}
}

// chWaitListening polls (bounded) until hostport accepts a TCP connection.
func chWaitListening(t *testing.T, hostport string) {
	t.Helper()
	deadline := time.Now().Add(60 * time.Second)
	var last error
	for time.Now().Before(deadline) {
		conn, err := net.DialTimeout("tcp", hostport, time.Second)
		if err == nil {
			_ = conn.Close()
			return
		}
		last = err
		time.Sleep(500 * time.Millisecond)
	}
	t.Fatalf("%s never started listening: %v", hostport, last)
}

// chExportSpan sends one span named spanName with service.name=service through the platform's own
// OTLP exporter (NewOTLPExporter admits loopback plain-http) and flushes it.
func chExportSpan(ctx context.Context, t *testing.T, endpoint, service, spanName string) {
	t.Helper()
	exporter, err := NewOTLPExporter(ctx, endpoint, "127.0.0.1")
	if err != nil {
		t.Fatal(err)
	}
	provider := sdktrace.NewTracerProvider(
		sdktrace.WithBatcher(exporter),
		sdktrace.WithResource(resource.NewSchemaless(attribute.String("service.name", service))))
	_, span := provider.Tracer("p5-clickhouse-pack").Start(ctx, spanName)
	span.End()
	if err := provider.ForceFlush(ctx); err != nil {
		t.Fatal(err)
	}
	if err := provider.Shutdown(ctx); err != nil {
		t.Fatal(err)
	}
}

func chRowCount(ctx context.Context, t *testing.T, stack chStack, service string) (string, error) {
	t.Helper()
	return stack.query(ctx, "SELECT count() FROM otel.otel_traces WHERE ServiceName = '"+service+"'")
}

// chWaitRows polls (bounded by chRowDeadline) until the service has at least one trace row.
func chWaitRows(ctx context.Context, t *testing.T, stack chStack, service string) {
	t.Helper()
	deadline := time.Now().Add(chRowDeadline)
	last := ""
	for time.Now().Before(deadline) {
		out, err := chRowCount(ctx, t, stack, service)
		last = out
		if err == nil && out != "0" && out != "" {
			return
		}
		time.Sleep(2 * time.Second)
	}
	t.Fatalf("no otel.otel_traces rows for service %s after %s (last: %q)", service, chRowDeadline, last)
}

func TestClickHousePackOnTelemetryLandsInClickHouse(t *testing.T) {
	testkit.RequireLocalCompose(t)
	// F15 first: the profile refuses to start without a password. Then F9: spans exported to the
	// pack-on collector land as rows in ClickHouse.
	ctx, cancel := context.WithTimeout(context.Background(), 6*time.Minute)
	defer cancel()
	refusalStart := time.Now()
	chAssertRefusesWithoutPassword(ctx, t)
	t.Logf("refusal without LOCAL_CLICKHOUSE_PASSWORD (unset and empty) asserted in %s", time.Since(refusalStart).Round(time.Millisecond))
	stack := composeClickHouse(ctx, t)
	service := "p5ch-on-" + chRandHex(t, 6)
	chExportSpan(ctx, t, stack.onEndpoint, service, "clickhouse-pack-on")
	chWaitRows(ctx, t, stack, service)
	name, err := stack.query(ctx, "SELECT DISTINCT SpanName FROM otel.otel_traces WHERE ServiceName = '"+service+"'")
	if err != nil || name != "clickhouse-pack-on" {
		t.Fatalf("SpanName for %s = %q (%v), want clickhouse-pack-on", service, name, err)
	}
}

func TestClickHousePackOffCollectorWritesNothing(t *testing.T) {
	testkit.RequireLocalCompose(t)
	// F10: a collector running the pack-off config (reachable ClickHouse on the same network)
	// writes nothing; the pack-on collector's rows prove the window was long enough.
	ctx, cancel := context.WithTimeout(context.Background(), 6*time.Minute)
	defer cancel()
	stack := composeClickHouse(ctx, t)
	off := "p5ch-off-" + chRandHex(t, 6)
	on := "p5ch-on-" + chRandHex(t, 6)
	chExportSpan(ctx, t, stack.offEndpoint, off, "clickhouse-pack-off")
	chExportSpan(ctx, t, stack.onEndpoint, on, "clickhouse-pack-on")
	chWaitRows(ctx, t, stack, on)
	time.Sleep(chPackOffQuietWindow)
	count, err := chRowCount(ctx, t, stack, off)
	if err != nil || count != "0" {
		t.Fatalf("pack-off collector wrote %q rows for %s (%v); want 0", count, off, err)
	}
	total, err := stack.query(ctx, "SELECT count() FROM otel.otel_traces WHERE SpanName = 'clickhouse-pack-off'")
	if err != nil || total != "0" {
		t.Fatalf("pack-off span reached ClickHouse: %q (%v)", total, err)
	}
}

// small-fixes batch: the in-chart ClickHouse server's start command, as the chart
// renders it, refuses to start without a password. The test renders a copy of the platform chart
// with the pack and the in-chart server on (local topology), takes the clickhouse container's
// command, args and image from the render, and runs them in the pinned image with the pod's user,
// read-only root and writable directories: with CLICKHOUSE_PASSWORD unset and empty the container
// exits 64 naming obs.clickhouse.passwordSecretName before the image entrypoint runs; with a random
// password (crypto/rand) the same command execs the entrypoint and the user authenticates. Each
// container has a unique name and is removed by that exact name. Missing Helm or Docker fails.
func TestClickHouseChartServerRefusesEmptyPassword(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	image, command, script := chRenderedServer(ctx, t)
	run := func(name string, env []string, detach bool) (string, error) {
		args := []string{"run", "--name", name, "--user", "101:101", "--read-only"}
		for _, dir := range []string{"/var/lib/clickhouse", "/var/log/clickhouse-server", "/tmp", "/etc/clickhouse-server/users.d"} {
			args = append(args, "--tmpfs", dir)
		}
		args = append(args, "-e", "CLICKHOUSE_USER=otel")
		for _, kv := range env {
			args = append(args, "-e", kv)
		}
		if detach {
			args = append(args, "-d")
		}
		args = append(args, "--entrypoint", command[0], image, command[1], script)
		out, err := exec.CommandContext(ctx, "docker", args...).CombinedOutput()
		return string(out), err
	}
	remove := func(name string) {
		if out, err := exec.Command("docker", "rm", "-f", "-v", name).CombinedOutput(); err != nil && !strings.Contains(string(out), "No such container") {
			t.Errorf("docker rm %s: %v: %s", name, err, out)
		}
	}
	for _, c := range []struct {
		name string
		env  []string
	}{{"unset", nil}, {"empty", []string{"CLICKHOUSE_PASSWORD="}}} {
		name := "p5ch-guard-" + chRandHex(t, 4)
		t.Cleanup(func() { remove(name) })
		out, err := run(name, c.env, false)
		var exit *exec.ExitError
		if !errors.As(err, &exit) || exit.ExitCode() != 64 {
			t.Fatalf("%s password: the rendered start command did not exit 64 (%v): %s", c.name, err, out)
		}
		if !strings.Contains(out, "CLICKHOUSE_PASSWORD is empty; set key password of the Secret named by obs.clickhouse.passwordSecretName") {
			t.Fatalf("%s password: the refusal does not name obs.clickhouse.passwordSecretName: %s", c.name, out)
		}
	}
	name := "p5ch-guard-ok-" + chRandHex(t, 4)
	t.Cleanup(func() { remove(name) })
	if out, err := run(name, []string{"CLICKHOUSE_PASSWORD=" + chRandHex(t, 16)}, true); err != nil {
		t.Fatalf("start with a password: %v: %s", err, out)
	}
	deadline := time.Now().Add(90 * time.Second)
	last := ""
	for time.Now().Before(deadline) {
		out, err := exec.CommandContext(ctx, "docker", "exec", name, "sh", "-c",
			`exec clickhouse-client --user "$CLICKHOUSE_USER" --password "$CLICKHOUSE_PASSWORD" --query 'SELECT 1'`).CombinedOutput()
		last = strings.TrimSpace(string(out))
		if err == nil && last == "1" {
			return
		}
		time.Sleep(time.Second)
	}
	t.Fatalf("the server started with a password never authenticated its user (last: %q)", last)
}

// chRenderedServer renders a copy of the platform chart with the pack and the in-chart server on and
// returns the clickhouse container's image, command and single args script.
func chRenderedServer(ctx context.Context, t *testing.T) (string, []string, string) {
	t.Helper()
	chart := filepath.Join(t.TempDir(), "platform")
	if err := os.CopyFS(chart, os.DirFS(chRepoRoot+"/deploy/helm/platform")); err != nil {
		t.Fatal(err)
	}
	fragment := filepath.Join(chart, "values-fragments", "clickhouse.yaml")
	var doc map[string]any
	raw, err := os.ReadFile(fragment)
	if err == nil {
		err = yaml.Unmarshal(raw, &doc)
	}
	if err != nil {
		t.Fatal(err)
	}
	image, _ := doc["obs"].(map[string]any)["clickhouse"].(map[string]any)["server"].(map[string]any)["image"].(string)
	on := "obs:\n  clickhouse:\n    enabled: true\n    username: otel\n    passwordSecretName: ch-guard-r181b\n" +
		"    server:\n      enabled: true\n      image: \"" + image + "\"\n    external:\n      host: \"\"\n      port: 9000\n"
	if err := os.WriteFile(fragment, []byte(on), 0o600); err != nil {
		t.Fatal(err)
	}
	out, err := exec.CommandContext(ctx, "helm", "template", "platform", chart, "-f", filepath.Join(chart, "values-local.yaml"),
		"--namespace", "platform-local", "--set", "telemetry.enabled=true",
		"--set-string", "telemetry.egressEndpoint=https://collector.example.org/v1/traces",
		"--set", "telemetry.allowedEgressHosts={collector.example.org}").Output()
	if err != nil {
		t.Fatalf("helm template with the pack and the in-chart server on: %v", err)
	}
	decoder := yaml.NewDecoder(strings.NewReader(string(out)))
	for {
		var obj struct {
			Kind     string `yaml:"kind"`
			Metadata struct {
				Name string `yaml:"name"`
			} `yaml:"metadata"`
			Spec struct {
				Template struct {
					Spec struct {
						Containers []struct {
							Name    string   `yaml:"name"`
							Image   string   `yaml:"image"`
							Command []string `yaml:"command"`
							Args    []string `yaml:"args"`
						} `yaml:"containers"`
					} `yaml:"spec"`
				} `yaml:"template"`
			} `yaml:"spec"`
		}
		if err := decoder.Decode(&obj); err != nil {
			if errors.Is(err, io.EOF) {
				break
			}
			t.Fatal(err)
		}
		if obj.Kind != "Deployment" || obj.Metadata.Name != "clickhouse" {
			continue
		}
		containers := obj.Spec.Template.Spec.Containers
		if len(containers) != 1 || containers[0].Image != image || image == "" || len(containers[0].Command) != 2 || len(containers[0].Args) != 1 {
			t.Fatalf("rendered clickhouse container = %+v, want the pinned image, a two-element command and one args script", containers)
		}
		return containers[0].Image, containers[0].Command, containers[0].Args[0]
	}
	t.Fatal("the render has no clickhouse Deployment")
	return "", nil, ""
}
