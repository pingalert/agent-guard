//go:build integration

package extproc

import (
	"crypto/rand"
	"encoding/hex"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"

	extprocv3 "github.com/envoyproxy/go-control-plane/envoy/service/ext_proc/v3"
	"google.golang.org/grpc"
)

// hostListenAddr is where the host-side ext_proc server and sentinel listen
// so the Envoy container can reach them through host.docker.internal: the
// Docker Desktop/Rancher VM forwards that name to the host loopback; on a
// Linux engine it is the bridge gateway (host-gateway), which needs a
// wildcard bind.
func hostListenAddr() string {
	if runtime.GOOS == "linux" {
		return "0.0.0.0:0"
	}
	return "127.0.0.1:0"
}

func randomSuffix(t testing.TB) string {
	t.Helper()
	b := make([]byte, 5)
	if _, err := rand.Read(b); err != nil {
		t.Fatal(err)
	}
	return hex.EncodeToString(b)
}

func run(t testing.TB, name string, args ...string) string {
	t.Helper()
	out, err := exec.Command(name, args...).CombinedOutput()
	if err != nil {
		t.Fatalf("%s %s: %v\n%s", name, strings.Join(args, " "), err, out)
	}
	return strings.TrimSpace(string(out))
}

func portOf(t testing.TB, l net.Listener) string {
	t.Helper()
	return strconv.Itoa(l.Addr().(*net.TCPAddr).Port)
}

// TestParityVsModelGatewayV0 starts the pinned Envoy 1.39.1 container with
// the chart-rendered, fail-closed bootstrap and routes requests through the
// real ext_proc gRPC connection to an in-process ext_proc server. It proves
// byte-identical allow parity against direct ModelGateway.Complete and the Go
// proxy (model-gw v0), deny-before-upstream, and fail-closed behaviour on
// ext_proc timeout and ext_proc outage. It never skips: a run that cannot
// start Envoy fails.
func TestParityVsModelGatewayV0(t *testing.T) {
	for _, tool := range []string{"docker", "helm"} {
		if _, err := exec.LookPath(tool); err != nil {
			t.Fatalf("%s is required: this test must start a running Envoy", tool)
		}
	}
	f := loadParity(t)
	pin := pinnedEnvoyImage(t)

	// Expected bytes: direct Complete and the Go proxy, each on a fresh env.
	want, err := newFixtureEnv(t, f).direct(t, f.ModelRequest)
	if err != nil {
		t.Fatal(err)
	}
	if sha256Hex(want) != f.ExpectedResponseSHA256 {
		t.Fatalf("direct Complete bytes drifted from the fixture: %q", want)
	}
	goProxy := httptest.NewServer(newFixtureEnv(t, f).goProxyMux())
	t.Cleanup(goProxy.Close)
	proxyResp := postCompletion(t, http.DefaultClient, goProxy.URL, completionPath, f.BearerTokens.Tenant, f.body(t))
	requireSameBytes(t, "Go proxy", proxyResp.body, want)

	// ext_proc server and sentinel upstream on the host.
	env := newFixtureEnv(t, f)
	server := newTestServer(t, env)
	grpcLis, err := net.Listen("tcp", hostListenAddr())
	if err != nil {
		t.Fatal(err)
	}
	gs := grpc.NewServer()
	extprocv3.RegisterExternalProcessorServer(gs, server)
	go func() { _ = gs.Serve(grpcLis) }()
	t.Cleanup(gs.Stop)
	sentinel := &sentinelUpstream{}
	upLis, err := net.Listen("tcp", hostListenAddr())
	if err != nil {
		t.Fatal(err)
	}
	upSrv := &http.Server{Handler: sentinel, ReadHeaderTimeout: 5 * time.Second}
	go func() { _ = upSrv.Serve(upLis) }()
	t.Cleanup(func() { _ = upSrv.Close() })

	bootstrap, _ := renderedBootstrap(t,
		"host: model-gw-extproc", "host: host.docker.internal",
		"port: 9002", "port: "+portOf(t, grpcLis),
		"messageTimeout: 30s", "messageTimeout: 2s",
		"host: control-api", "host: host.docker.internal",
		"port: 8080", "port: "+portOf(t, upLis),
	)
	cfgDir := t.TempDir()
	cfgPath := filepath.Join(cfgDir, "envoy.yaml")
	if err := os.WriteFile(cfgPath, []byte(bootstrap), 0o644); err != nil {
		t.Fatal(err)
	}

	// Start the pinned Envoy (exact image+digest). Unique name; removed by exact name.
	name := "p5-envoy-extproc-it-" + randomSuffix(t)
	args := []string{"create", "--name", name, "-p", "127.0.0.1::10000", "--entrypoint", "/usr/local/bin/envoy"}
	if runtime.GOOS == "linux" {
		args = append(args, "--add-host", "host.docker.internal:host-gateway")
	}
	args = append(args, pin, "-c", "/etc/envoy/envoy.yaml", "--log-level", "info")
	run(t, "docker", args...)
	t.Cleanup(func() { _ = exec.Command("docker", "rm", "-f", name).Run() })
	run(t, "docker", "cp", cfgPath, name+":/etc/envoy/envoy.yaml")
	run(t, "docker", "start", name)

	ev := envoyEvidence{Image: pin, DenyStatuses: map[string]int{}}
	version := run(t, "docker", "exec", name, "/usr/local/bin/envoy", "--version")
	if !strings.Contains(version, "/1.39.1/") {
		t.Fatalf("running Envoy is not 1.39.1: %s", version)
	}
	ev.EnvoyVersion = version
	repoDigests := run(t, "docker", "image", "inspect", "--format", "{{json .RepoDigests}}", pin)
	digest := pin[strings.Index(pin, "@")+1:]
	if !strings.Contains(repoDigests, digest) {
		t.Fatalf("container image digests %s do not include the pin %s", repoDigests, digest)
	}
	ev.ImageDigestObserved = digest

	hostPort := run(t, "docker", "port", name, "10000/tcp")
	base := "http://" + hostPort[strings.LastIndex(hostPort, "\n")+1:]
	client := &http.Client{Timeout: 20 * time.Second}
	waitForEnvoy(t, client, base, name)

	// Allow: byte-identical through the running Envoy + real ext_proc.
	streamsBefore := server.Streams()
	got := postCompletion(t, client, base, completionPath, f.BearerTokens.Tenant, f.body(t))
	if got.status != http.StatusOK {
		t.Fatalf("Envoy allow status %d: %s", got.status, got.body)
	}
	requireSameBytes(t, "Envoy+ext_proc", got.body, want)
	requireSameBytes(t, "Envoy+ext_proc vs Go proxy", got.body, proxyResp.body)
	if server.Streams() <= streamsBefore {
		t.Fatal("the allow response did not cross the ext_proc gRPC connection")
	}
	if env.provider.callCount() != 1 {
		t.Fatalf("provider called %d times for one request", env.provider.callCount())
	}
	ev.ParityDirect, ev.ParityGoProxy, ev.ResponseSHA256 = true, true, sha256Hex(got.body)

	// Deny before upstream: Complete's refusals, no provider call, no upstream hit.
	calls := env.provider.callCount()
	for _, c := range []struct {
		name, path, token string
		want              int
	}{
		{"budget_exceeded", completionPath, f.BearerTokens.LowBudgetTenant, http.StatusTooManyRequests},
		{"unauthenticated", completionPath, "", http.StatusUnauthorized},
		{"unknown_route", "/api/v1/model-gateway/other", f.BearerTokens.Tenant, http.StatusNotFound},
	} {
		r := postCompletion(t, client, base, c.path, c.token, f.body(t))
		if r.status != c.want {
			t.Fatalf("%s via Envoy: status %d, want %d (%s)", c.name, r.status, c.want, r.body)
		}
		decodeErrorV1(t, r.body)
		ev.DenyStatuses[c.name] = r.status
	}
	if env.provider.callCount() != calls {
		t.Fatalf("provider reached on a denied request (%d calls)", env.provider.callCount()-calls)
	}
	ev.ProviderCallsOnDeny = env.provider.callCount() - calls

	// ext_proc timeout (message_timeout 2s): Envoy denies, never forwards.
	block := make(chan struct{})
	env.provider.setBlock(block)
	r := postCompletion(t, client, base, completionPath, f.BearerTokens.Tenant, f.body(t))
	close(block)
	env.provider.setBlock(nil)
	if r.status < 500 {
		t.Fatalf("ext_proc timeout answered %d, want a 5xx deny", r.status)
	}
	ev.TimeoutStatus = r.status

	// ext_proc outage: failure_mode_allow=false => Envoy answers 5xx.
	gs.Stop()
	r = postCompletion(t, client, base, completionPath, f.BearerTokens.Tenant, f.body(t))
	if r.status < 500 {
		t.Fatalf("ext_proc outage answered %d, want a 5xx deny", r.status)
	}
	ev.ExtProcDownStatus = r.status

	if sentinel.count() != 0 {
		t.Fatalf("Envoy forwarded %d request(s) to the upstream cluster: policy bypass", sentinel.count())
	}
	ev.UpstreamHits = sentinel.count()
	ev.ExtProcStreams = server.Streams()

	// Rollback: flag off renders no Envoy; the Go proxy still answers the same bytes.
	out, err := helmRender(t, readRepo(t, "deploy/helm/platform/values-fragments/envoy-ai-gw.yaml"), "values-ci.yaml")
	if err != nil || strings.TrimSpace(out) != "" {
		t.Fatalf("flag off must render no Envoy objects: %v %s", err, out)
	}
	ev.RollbackRendersNone = true
	again := postCompletion(t, http.DefaultClient, goProxy.URL, completionPath, f.BearerTokens.Tenant, f.body(t))
	requireSameBytes(t, "Go proxy after rollback", again.body, want)
	ev.RollbackGoProxy = true
	writeEvidence(t, ev)
}

// waitForEnvoy polls until Envoy's listener answers (any HTTP response), with
// a bounded deadline; the container log is attached on failure.
func waitForEnvoy(t testing.TB, client *http.Client, base, container string) {
	t.Helper()
	deadline := time.Now().Add(60 * time.Second)
	for {
		resp, err := client.Get(base + "/ready-probe")
		if err == nil {
			resp.Body.Close()
			return
		}
		if time.Now().After(deadline) {
			logs, _ := exec.Command("docker", "logs", container).CombinedOutput()
			t.Fatalf("Envoy never accepted connections: %v\n%s", err, logs)
		}
		time.Sleep(250 * time.Millisecond)
	}
}
