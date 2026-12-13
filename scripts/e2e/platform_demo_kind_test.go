//go:build integration

package e2e

// kind integration test of the platform chart's demo wiring (spec §8, F12, F20, F26).
//
// TestPlatformDemoKind builds ./cmd/control-api and ./cmd/migrate as local images, installs the
// unmodified platform chart with values-local.yaml into a uniquely named kind cluster (deleted by
// exact name), enables the migrations on upgrade and asserts, through a port-forward to the
// control-api Service:
//
//   - tenancy_app can log in and is neither superuser nor BYPASSRLS; the control-api DSN Secret
//     names tenancy_app (the value itself is never printed);
//   - /readyz is 200 (the database is configured and reachable) and GET /status is 200;
//   - GET /v1/agents (a governance route) is 200 for the demo tenant with the local mock
//     identity under the packs-default flag, and 401 without identity;
//   - POST /api/v1/model-gateway/completions with an empty body is 400 (a configured mock gateway
//     rejects the body; unconfigured is 503), and the boot line names runtime=script and
//     model_gateway=mock (both).
//
// Every assertion is checked and reported (t.Errorf), so a run before merges shows
// exactly which assertions wait for it.
//
// The demo install passes --set controlApi.packsDefault=enabled explicitly and objectStore.endpoint is
// an https placeholder (no object is written), so the
// mock gateway renders. Migrations are enabled on upgrade (a pre-install hook would run before
// postgres and the Secrets exist). The migrate Job's allow NetworkPolicy is itself a pre-upgrade hook
// ordered before the Job, so one upgrade enables migrations and runs the hooks; the UI keeps
// its placeholder image, so the upgrade waits for hooks only (--wait=hookOnly), not for every workload.
//
// Gated by PLATFORM_DEMO_KIND=1. PLATFORM_DEMO_KIND_REPORT=<path> writes the run's report as JSON.

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"testing"
	"time"
)

const (
	demoKindNamespace = "platform-local"
	demoTenant        = "018f6b2a-7c3e-7a11-8b4d-9e0f1a2b3c4d"
	demoPrincipal     = "018f6b2a-7c3e-7a11-9b4d-9e0f1a2b3c4e"
	demoObjectStore   = "https://objects.kind-demo.invalid"
)

type demoKindReport struct {
	Cluster    string            `json:"cluster"`
	NodeImage  string            `json:"node_image"`
	Images     map[string]string `json:"images"`
	Assertions map[string]string `json:"assertions"`
}

// demoBuildImage builds pkg statically and packages it FROM scratch at binPath (the migrate Job
// runs /migrate; tgKind.buildImage always installs /app).
func demoBuildImage(k *tgKind, root, name, pkg, arch, user, binPath string) string {
	k.t.Helper()
	dir := filepath.Join(k.scratch, name)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		k.t.Fatal(err)
	}
	build := exec.CommandContext(k.ctx, "go", "build", "-trimpath", "-ldflags=-s -w", "-o", filepath.Join(dir, "bin"), pkg)
	build.Dir = root
	build.Env = append(os.Environ(), "CGO_ENABLED=0", "GOOS=linux", "GOARCH="+arch)
	if out, err := build.CombinedOutput(); err != nil {
		k.t.Fatalf("go build %s: %v\n%s", pkg, err, out)
	}
	dockerfile := fmt.Sprintf("FROM scratch\nCOPY bin %s\nUSER %s\nENTRYPOINT [%q]\n", binPath, user, binPath)
	if err := os.WriteFile(filepath.Join(dir, "Dockerfile"), []byte(dockerfile), 0o644); err != nil {
		k.t.Fatal(err)
	}
	tag := fmt.Sprintf("agent-guard.local/%s:%s", name, k.name)
	k.run(nil, "docker", "build", "-q", "-t", tag, dir)
	k.t.Cleanup(func() { _ = exec.Command("docker", "rmi", "-f", tag).Run() })
	return tag
}

// demoPortForward forwards a local port to target:port in the demo namespace.
func demoPortForward(k *tgKind, target string, port int) string {
	k.t.Helper()
	cmd := exec.Command("kubectl", "--context", k.kctx, "-n", demoKindNamespace, "port-forward", "--address", "127.0.0.1", target, fmt.Sprintf("0:%d", port))
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		k.t.Fatal(err)
	}
	cmd.Stderr = io.Discard
	if err := cmd.Start(); err != nil {
		k.t.Fatal(err)
	}
	k.t.Cleanup(func() { _ = cmd.Process.Kill(); _ = cmd.Wait() })
	re := regexp.MustCompile(`Forwarding from (127\.0\.0\.1:\d+)`)
	found := make(chan string, 1)
	go func() {
		buf := make([]byte, 4096)
		acc := ""
		for {
			n, err := stdout.Read(buf)
			acc += string(buf[:n])
			if m := re.FindStringSubmatch(acc); m != nil {
				found <- m[1]
				_, _ = io.Copy(io.Discard, stdout)
				return
			}
			if err != nil {
				close(found)
				return
			}
		}
	}()
	select {
	case addr, ok := <-found:
		if !ok {
			k.t.Fatalf("port-forward %s:%d exited", target, port)
		}
		return addr
	case <-time.After(30 * time.Second):
		k.t.Fatalf("port-forward %s:%d did not start", target, port)
	}
	return ""
}

// demoRequest sends one request, with the local mock identity when identity is true.
func demoRequest(method, rawURL string, identity bool, body io.Reader) (int, error) {
	req, err := http.NewRequest(method, rawURL, body)
	if err != nil {
		return 0, err
	}
	if identity {
		req.Header.Set("X-Ent-Local-Tenant", demoTenant)
		req.Header.Set("X-Ent-Local-Principal", demoPrincipal)
		req.Header.Set("X-Ent-Local-Role", "admin")
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := (&http.Client{Timeout: 10 * time.Second}).Do(req)
	if err != nil {
		return 0, err
	}
	_, _ = io.Copy(io.Discard, resp.Body)
	_ = resp.Body.Close()
	return resp.StatusCode, nil
}

func TestPlatformDemoKind(t *testing.T) {
	if os.Getenv("PLATFORM_DEMO_KIND") != "1" {
		t.Skip("set PLATFORM_DEMO_KIND=1 to run the platform demo kind test")
	}
	requireKindTools(t, "kind", "kubectl", "helm", "docker", "go")
	root := tgRoot(t)
	ctx, cancel := context.WithTimeout(context.Background(), 35*time.Minute)
	defer cancel()
	k := &tgKind{t: t, ctx: ctx, name: "p0-demo-" + tgRandom(t), scratch: t.TempDir()}
	k.kctx = "kind-" + k.name
	rep := &demoKindReport{Cluster: k.name, NodeImage: toolGwKindNodeImage, Images: map[string]string{}, Assertions: map[string]string{}}
	defer func() {
		if path := os.Getenv("PLATFORM_DEMO_KIND_REPORT"); path != "" {
			rep.Assertions["result"] = map[bool]string{true: "failed", false: "passed"}[t.Failed()]
			b, _ := json.MarshalIndent(rep, "", "  ")
			_ = os.WriteFile(path, append(b, '\n'), 0o644)
		}
	}()
	check := func(name string, ok bool, format string, args ...any) {
		t.Helper()
		if ok {
			rep.Assertions[name] = "ok"
			return
		}
		detail := fmt.Sprintf(format, args...)
		rep.Assertions[name] = "failed: " + detail
		t.Errorf("%s: %s", name, detail)
	}

	// 1. Images for the kind node's architecture.
	arch := strings.TrimSpace(k.run(nil, "docker", "version", "-f", "{{.Server.Arch}}"))
	if arch == "" {
		arch = runtime.GOARCH
	}
	apiTag := k.buildImage(root, "control-api", "./cmd/control-api", arch, "10001:10001")
	migrateTag := demoBuildImage(k, root, "migrate", "./cmd/migrate", arch, "65532:65532", "/migrate")

	// 2. The cluster, deleted by exact name.
	t.Cleanup(func() {
		cleanup, done := context.WithTimeout(context.Background(), 3*time.Minute)
		defer done()
		_ = exec.CommandContext(cleanup, "kind", "delete", "cluster", "--name", k.name).Run()
	})
	k.run(nil, "kind", "create", "cluster", "--name", k.name, "--image", toolGwKindNodeImage, "--wait", "180s")
	t.Cleanup(func() {
		if !t.Failed() {
			return
		}
		diag, done := context.WithTimeout(context.Background(), 2*time.Minute)
		defer done()
		for _, args := range [][]string{
			{"get", "pods,jobs", "-n", demoKindNamespace, "-o", "wide"},
			{"get", "events", "-n", demoKindNamespace, "--sort-by=.lastTimestamp"},
			{"-n", demoKindNamespace, "logs", "-l", "app=control-api", "--tail", "80"},
			{"-n", demoKindNamespace, "logs", "job/platform-migrate", "--tail", "40"},
			{"-n", demoKindNamespace, "logs", "job/platform-local-app-login", "--tail", "40"},
		} {
			out, _ := exec.CommandContext(diag, "kubectl", append([]string{"--context", k.kctx}, args...)...).CombinedOutput()
			t.Logf("kubectl %s:\n%s", strings.Join(args, " "), out)
		}
	})
	apiImage, migrateImage := k.loadImage(apiTag), k.loadImage(migrateTag)
	rep.Images["control-api"], rep.Images["migrate"] = apiImage, migrateImage

	// 3. The two public local prerequisites (as the A12 smoke creates them); test values only.
	k.kubectl(nil, "create", "namespace", demoKindNamespace)
	prereq := map[string]any{"apiVersion": "v1", "kind": "List", "items": []any{
		map[string]any{"apiVersion": "v1", "kind": "Secret", "metadata": map[string]string{"name": "control-api-role-map"}, "type": "Opaque",
			"stringData": map[string]string{"role-map.json": `{"groups":{"demo-kind":"operator"}}`}},
		map[string]any{"apiVersion": "v1", "kind": "Secret", "metadata": map[string]string{"name": "object-store-credentials"}, "type": "Opaque",
			"stringData": map[string]string{"bucket": "demo-kind", "access-key": "demo-kind-" + tgRandom(t), "secret-key": "demo-kind-" + tgRandom(t) + tgRandom(t)}},
	}}
	manifest, err := json.Marshal(prereq)
	if err != nil {
		t.Fatal(err)
	}
	k.kubectl(manifest, "apply", "-n", demoKindNamespace, "-f", "-")

	// 4. Install values-local with the runbook's flag and an https object store.
	chart := filepath.Join(root, "deploy/helm/platform")
	helmArgs := func(args ...string) []string {
		return append([]string{"helm", "--kube-context", k.kctx, "-n", demoKindNamespace}, args...)
	}
	k.run(nil, helmArgs("install", "platform", chart, "-f", filepath.Join(chart, "values-local.yaml"),
		"--set-string", "controlApi.image="+apiImage, "--set", "controlApi.packsDefault=enabled",
		"--set", "objectStore.endpoint="+demoObjectStore)...)
	k.kubectl(nil, "-n", demoKindNamespace, "rollout", "status", "statefulset/postgres", "--timeout", "300s")

	// 5. Migrations on upgrade, one step: the migrate policy and Job hooks, then the app login hook.
	k.run(nil, helmArgs("upgrade", "platform", chart, "--reuse-values", "--set", "migrations.enabled=true",
		"--set-string", "migrations.image="+migrateImage, "--wait=hookOnly", "--timeout", "300s")...)

	// 6a. tenancy_app: LOGIN, not superuser, not BYPASSRLS.
	roles := strings.TrimSpace(k.kubectl(nil, "-n", demoKindNamespace, "exec", "statefulset/postgres", "--", "psql", "-X", "-U", "postgres", "-d", "postgres", "-tA",
		"-c", "SELECT rolcanlogin::text || '|' || rolsuper::text || '|' || rolbypassrls::text FROM pg_roles WHERE rolname = 'tenancy_app'"))
	check("tenancy_app_role", roles == "true|false|false", "rolcanlogin|rolsuper|rolbypassrls = %q, want true|false|false", roles)

	// 6b. The control-api DSN user (never the value).
	encoded := k.kubectl(nil, "-n", demoKindNamespace, "get", "secret", "control-api-credentials", "-o", "jsonpath={.data.database-url}")
	user := ""
	if raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(encoded)); err == nil {
		if u, err := url.Parse(string(raw)); err == nil && u.User != nil {
			user = u.User.Username()
		}
	}
	check("dsn_user_tenancy_app", user == "tenancy_app", "the database-url user is %q, want tenancy_app", user)

	// 6c. HTTP through the control-api Service.
	k.kubectl(nil, "-n", demoKindNamespace, "rollout", "status", "deployment/control-api", "--timeout", "300s")
	base := "http://" + demoPortForward(k, "svc/control-api", 8080)
	ready := 0
	deadline := time.Now().Add(3 * time.Minute)
	for time.Now().Before(deadline) {
		if ready, _ = demoRequest(http.MethodGet, base+"/readyz", false, nil); ready == http.StatusOK {
			break
		}
		time.Sleep(3 * time.Second)
	}
	check("readyz_200", ready == http.StatusOK, "/readyz = %d", ready)
	status, err := demoRequest(http.MethodGet, base+"/status", false, nil)
	check("status_200", err == nil && status == http.StatusOK, "/status = %d (%v)", status, err)
	unauth, err := demoRequest(http.MethodGet, base+"/v1/agents", false, nil)
	check("agents_401_without_identity", err == nil && unauth == http.StatusUnauthorized, "GET /v1/agents without identity = %d (%v)", unauth, err)
	packed, err := demoRequest(http.MethodGet, base+"/v1/agents", true, nil)
	check("agents_200_packs_default", err == nil && packed == http.StatusOK,
		"GET /v1/agents for the demo tenant = %d (%v)", packed, err)
	gateway, err := demoRequest(http.MethodPost, base+"/api/v1/model-gateway/completions", true, strings.NewReader(""))
	check("model_gateway_empty_body_400", err == nil && gateway == http.StatusBadRequest,
		"POST /api/v1/model-gateway/completions with an empty body = %d (%v); 503 means no configured gateway", gateway, err)

	// 6d. The boot line names the runtime and the gateway.
	logs := k.kubectl(nil, "-n", demoKindNamespace, "logs", "deployment/control-api")
	check("boot_line_runtime_script", strings.Contains(logs, "runtime=script"), "the control-api log has no runtime=script")
	check("boot_line_model_gateway_mock", strings.Contains(logs, "model_gateway=mock"), "the control-api log has no model_gateway=mock")
}
