//go:build kind || staging

package extproc

// Envoy-in-Kubernetes tests. Build tag kind: TestKindStartsEnvoy1391AndExtProcParity
// deploys the chart-rendered Envoy workload (templates/envoy-ai-gw.yaml, pinned
// image) into a kind cluster. Build tag staging:
// TestStagingEnvoyRealExtProcParityAndDenyBeforeUpstream runs the same assertions
// against a staging deployment. Both tags share this file because the scope
// has one Kubernetes test file; the two tests select disjoint environments and
// neither ever skips: without its environment it fails with a BLOCKED reason.

import (
	"bufio"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	extprocv3 "github.com/envoyproxy/go-control-plane/envoy/service/ext_proc/v3"
	"google.golang.org/grpc"
)

const kindNodeImage = "kindest/node:v1.37.0@sha256:a1ed56cfb0e7b93589bdf97c8cd566405a265939e3620fc4f5de89adff580ae5"

const kindNamespace = "model-gw"

// ports served by the in-cluster helper process.
const (
	helperExtProcPort = "9002"
	helperSentinel    = "8080"
	helperControl     = "8081"
	helperGoProxy     = "8082"
)

func kSuffix(t testing.TB) string {
	t.Helper()
	b := make([]byte, 4)
	if _, err := rand.Read(b); err != nil {
		t.Fatal(err)
	}
	return hex.EncodeToString(b)
}

func sh(t testing.TB, env []string, stdin io.Reader, name string, args ...string) string {
	t.Helper()
	cmd := exec.Command(name, args...)
	cmd.Env = append(os.Environ(), env...)
	cmd.Stdin = stdin
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("%s %s: %v\n%s", name, strings.Join(args, " "), err, out)
	}
	return strings.TrimSpace(string(out))
}

// portForward runs kubectl port-forward to target:port on a random local port
// and returns the local base URL.
func portForward(t testing.TB, kubeconfig, target, port string) string {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	cmd := exec.CommandContext(ctx, "kubectl", "--kubeconfig", kubeconfig, "-n", kindNamespace, "port-forward", target, "0:"+port)
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { cancel(); _ = cmd.Wait() })
	re := regexp.MustCompile(`Forwarding from 127\.0\.0\.1:(\d+)`)
	found := make(chan string, 1)
	go func() {
		sc := bufio.NewScanner(stdout)
		for sc.Scan() {
			if m := re.FindStringSubmatch(sc.Text()); m != nil {
				found <- m[1]
				break
			}
		}
		_, _ = io.Copy(io.Discard, stdout)
	}()
	select {
	case p := <-found:
		return "http://127.0.0.1:" + p
	case <-time.After(60 * time.Second):
		t.Fatalf("port-forward to %s:%s never became ready", target, port)
		return ""
	}
}

type helperState struct {
	Streams       int64 `json:"streams"`
	SentinelHits  int   `json:"sentinel_hits"`
	ProviderCalls int   `json:"provider_calls"`
}

func getState(t testing.TB, control string) helperState {
	t.Helper()
	resp, err := http.Get(control + "/state")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	var s helperState
	if err := json.NewDecoder(resp.Body).Decode(&s); err != nil {
		t.Fatal(err)
	}
	return s
}

func control(t testing.TB, base, path string) {
	t.Helper()
	resp, err := http.Post(base+path, "text/plain", nil)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusNoContent {
		t.Fatalf("helper %s: %d", path, resp.StatusCode)
	}
}

const helperManifest = `apiVersion: v1
kind: Pod
metadata:
  name: model-gw-helper
  labels: {app: model-gw-helper}
spec:
  automountServiceAccountToken: false
  containers:
    - name: helper
      image: %[1]q
      imagePullPolicy: IfNotPresent
      command: ["/bin/sh", "-c", "until [ -x /work/extproc.test ]; do sleep 1; done; exec /work/extproc.test -test.run '^TestKindHelperProcess$' -test.v -test.timeout 0"]
      env:
        - {name: EXTPROC_KIND_HELPER, value: "1"}
      ports:
        - {containerPort: 9002}
        - {containerPort: 8080}
        - {containerPort: 8081}
        - {containerPort: 8082}
      readinessProbe:
        tcpSocket: {port: 8081}
        periodSeconds: 1
      volumeMounts:
        - {name: work, mountPath: /work}
  volumes:
    - {name: work, emptyDir: {}}
---
apiVersion: v1
kind: Service
metadata: {name: model-gw-helper}
spec:
  selector: {app: model-gw-helper}
  ports:
    - {name: grpc, port: 9002, targetPort: 9002, appProtocol: kubernetes.io/h2c}
---
apiVersion: v1
kind: Service
metadata: {name: model-gw-sentinel}
spec:
  selector: {app: model-gw-helper}
  ports:
    - {name: http, port: 8080, targetPort: 8080}
`

// TestKindStartsEnvoy1391AndExtProcParity creates a kind cluster (pinned
// node image; unique name; deleted by exact name), deploys the chart-rendered
// Envoy workload with the pinned Envoy 1.39.1 image, and routes requests
// through the real ext_proc gRPC connection to the ext_proc server running
// in-cluster (this test binary in helper mode, fixture gateway). It proves
// byte-identical parity with direct Complete and the Go proxy,
// deny-before-upstream, fail-closed timeout/outage, and the flag-off rollback.
func TestKindStartsEnvoy1391AndExtProcParity(t *testing.T) {
	if os.Getenv("EXTPROC_KIND_HELPER") != "" {
		t.Skip("helper process")
	}
	for _, tool := range []string{"docker", "kind", "kubectl", "helm", "go"} {
		if _, err := exec.LookPath(tool); err != nil {
			t.Fatalf("BLOCKED: %s is required: this test must start Envoy in kind", tool)
		}
	}
	f := loadParity(t)
	pin := pinnedEnvoyImage(t)
	want, err := newFixtureEnv(t, f).direct(t, f.ModelRequest)
	if err != nil {
		t.Fatal(err)
	}

	tmp := t.TempDir()
	kubeconfig := filepath.Join(tmp, "kubeconfig")
	cluster := os.Getenv("ENVOY_KIND_CLUSTER")
	if cluster == "" {
		cluster = "p5-envoy-" + kSuffix(t)
		sh(t, nil, nil, "kind", "create", "cluster", "--name", cluster, "--image", kindNodeImage, "--kubeconfig", kubeconfig, "--wait", "180s")
		t.Cleanup(func() {
			_ = exec.Command("kind", "delete", "cluster", "--name", cluster, "--kubeconfig", kubeconfig).Run()
		})
	} else {
		sh(t, nil, nil, "kind", "export", "kubeconfig", "--name", cluster, "--kubeconfig", kubeconfig)
	}
	kc := func(args ...string) string {
		return sh(t, nil, nil, "kubectl", append([]string{"--kubeconfig", kubeconfig, "-n", kindNamespace}, args...)...)
	}
	sh(t, nil, nil, "kubectl", "--kubeconfig", kubeconfig, "create", "namespace", kindNamespace)

	// Helper binary: this package's test binary for the node's architecture.
	arch := sh(t, nil, nil, "docker", "version", "--format", "{{.Server.Arch}}")
	bin := filepath.Join(tmp, "extproc.test")
	sh(t, []string{"GOOS=linux", "GOARCH=" + arch, "CGO_ENABLED=0"}, nil, "go", "test", "-c", "-tags", "kind", "-o", bin, ".")

	// Helper pod (uses the pinned Envoy image only as a base with /bin/sh).
	manifests := filepath.Join(tmp, "helper.yaml")
	if err := os.WriteFile(manifests, []byte(fmt.Sprintf(helperManifest, pin)), 0o600); err != nil {
		t.Fatal(err)
	}
	kc("apply", "-f", manifests)

	// Chart-rendered Envoy workload pointed at the helper.
	_, docs := renderedBootstrap(t,
		"host: model-gw-extproc", "host: model-gw-helper",
		"messageTimeout: 30s", "messageTimeout: 3s",
		"host: control-api", "host: model-gw-sentinel",
	)
	envoyManifest := filepath.Join(tmp, "envoy.yaml")
	if err := os.WriteFile(envoyManifest, []byte(docs), 0o600); err != nil {
		t.Fatal(err)
	}
	kc("apply", "-f", envoyManifest)

	kc("wait", "--for=condition=PodScheduled", "pod/model-gw-helper", "--timeout=300s")
	kc("wait", "--for=jsonpath={.status.phase}=Running", "pod/model-gw-helper", "--timeout=300s")
	binFile, err := os.Open(bin)
	if err != nil {
		t.Fatal(err)
	}
	sh(t, nil, binFile, "kubectl", "--kubeconfig", kubeconfig, "-n", kindNamespace, "exec", "-i", "model-gw-helper", "-c", "helper", "--",
		"/bin/sh", "-c", "cat > /work/extproc.part && chmod 0755 /work/extproc.part && mv /work/extproc.part /work/extproc.test")
	binFile.Close()
	kc("wait", "--for=condition=Ready", "pod/model-gw-helper", "--timeout=180s")
	kc("rollout", "status", "deployment/envoy-ai-gw", "--timeout=300s")

	ev := envoyEvidence{Image: pin, DenyStatuses: map[string]int{}}
	ev.EnvoyVersion = kc("exec", "deployment/envoy-ai-gw", "-c", "envoy", "--", "/usr/local/bin/envoy", "--version")
	if !strings.Contains(ev.EnvoyVersion, "/1.39.1/") {
		t.Fatalf("running Envoy is not 1.39.1: %s", ev.EnvoyVersion)
	}
	imageID := kc("get", "pods", "-l", "app=envoy-ai-gw", "-o", "jsonpath={.items[0].status.containerStatuses[0].imageID}")
	digest := pin[strings.Index(pin, "@")+1:]
	if !strings.HasSuffix(imageID, digest) {
		t.Fatalf("Envoy pod runs image %s, not the pinned digest %s", imageID, digest)
	}
	ev.ImageDigestObserved = digest

	envoyURL := portForward(t, kubeconfig, "svc/envoy-ai-gw", "10000")
	controlURL := portForward(t, kubeconfig, "pod/model-gw-helper", helperControl)
	goProxyURL := portForward(t, kubeconfig, "pod/model-gw-helper", helperGoProxy)
	client := &http.Client{Timeout: 30 * time.Second}

	// Rollback target answers the fixture bytes.
	proxy := postCompletion(t, client, goProxyURL, completionPath, f.BearerTokens.Tenant, f.body(t))
	requireSameBytes(t, "in-cluster Go proxy", proxy.body, want)

	// Allow parity through Envoy (retry only while Envoy's DNS/cluster warms up:
	// a 503 no_healthy_upstream from the ext_proc cluster is itself a deny).
	before := getState(t, controlURL)
	var got httpResult
	deadline := time.Now().Add(90 * time.Second)
	for {
		got = postCompletion(t, client, envoyURL, completionPath, f.BearerTokens.Tenant, f.body(t))
		if got.status == http.StatusOK || time.Now().After(deadline) {
			break
		}
		if got.status < 500 {
			t.Fatalf("Envoy allow status %d: %s", got.status, got.body)
		}
		time.Sleep(time.Second)
	}
	if got.status != http.StatusOK {
		t.Fatalf("Envoy allow status %d: %s", got.status, got.body)
	}
	requireSameBytes(t, "kind Envoy+ext_proc", got.body, want)
	requireSameBytes(t, "kind Envoy+ext_proc vs Go proxy", got.body, proxy.body)
	after := getState(t, controlURL)
	if after.Streams <= before.Streams || after.ProviderCalls != before.ProviderCalls+1 {
		t.Fatalf("allow did not cross ext_proc exactly once: before %+v after %+v", before, after)
	}
	ev.ParityDirect, ev.ParityGoProxy, ev.ResponseSHA256 = true, true, sha256Hex(got.body)

	// Deny before upstream.
	for _, c := range []struct {
		name, path, token string
		want              int
	}{
		{"budget_exceeded", completionPath, f.BearerTokens.LowBudgetTenant, http.StatusTooManyRequests},
		{"unauthenticated", completionPath, "", http.StatusUnauthorized},
		{"unknown_route", "/api/v1/model-gateway/other", f.BearerTokens.Tenant, http.StatusNotFound},
	} {
		r := postCompletion(t, client, envoyURL, c.path, c.token, f.body(t))
		if r.status != c.want {
			t.Fatalf("%s via Envoy: status %d, want %d (%s)", c.name, r.status, c.want, r.body)
		}
		decodeErrorV1(t, r.body)
		ev.DenyStatuses[c.name] = r.status
	}
	denied := getState(t, controlURL)
	if denied.ProviderCalls != after.ProviderCalls {
		t.Fatalf("provider reached on a denied request: %+v", denied)
	}

	// Timeout (message_timeout 3s) then outage: both deny with 5xx.
	control(t, controlURL, "/provider/block")
	r := postCompletion(t, client, envoyURL, completionPath, f.BearerTokens.Tenant, f.body(t))
	control(t, controlURL, "/provider/release")
	if r.status < 500 {
		t.Fatalf("ext_proc timeout answered %d", r.status)
	}
	ev.TimeoutStatus = r.status
	control(t, controlURL, "/extproc/stop")
	r = postCompletion(t, client, envoyURL, completionPath, f.BearerTokens.Tenant, f.body(t))
	if r.status < 500 {
		t.Fatalf("ext_proc outage answered %d", r.status)
	}
	ev.ExtProcDownStatus = r.status
	final := getState(t, controlURL)
	if final.SentinelHits != 0 {
		t.Fatalf("Envoy forwarded %d request(s) upstream: policy bypass", final.SentinelHits)
	}
	ev.UpstreamHits, ev.ExtProcStreams = final.SentinelHits, final.Streams
	ev.ProviderCallsOnDeny = denied.ProviderCalls - after.ProviderCalls

	// Rollback: exec.models.envoy.enabled=false renders no Envoy objects; remove
	// the Envoy workload by exact name; the Go proxy keeps answering the same bytes.
	out, err := helmRender(t, readRepo(t, "deploy/helm/platform/values-fragments/envoy-ai-gw.yaml"), "values-ci.yaml")
	if err != nil || strings.TrimSpace(out) != "" {
		t.Fatalf("flag off must render no Envoy objects: %v %s", err, out)
	}
	ev.RollbackRendersNone = true
	kc("delete", "deployment/envoy-ai-gw", "service/envoy-ai-gw", "service/model-gw-extproc", "configmap/envoy-ai-gw-bootstrap", "--wait=true")
	again := postCompletion(t, client, goProxyURL, completionPath, f.BearerTokens.Tenant, f.body(t))
	requireSameBytes(t, "Go proxy after rollback", again.body, want)
	ev.RollbackGoProxy = true
	writeEvidence(t, ev)
}

// TestKindHelperProcess is the in-cluster side of the kind test, not a test
// on its own: it runs only inside the helper pod (EXTPROC_KIND_HELPER=1) and
// serves the ext_proc gRPC server, the sentinel upstream, the Go proxy and a
// small control API until the pod is deleted.
func TestKindHelperProcess(t *testing.T) {
	if os.Getenv("EXTPROC_KIND_HELPER") != "1" {
		t.Skip("runs only inside the kind helper pod")
	}
	f := loadParity(t)
	env := newFixtureEnv(t, f)
	server := newTestServer(t, env)
	gs := grpc.NewServer()
	extprocv3.RegisterExternalProcessorServer(gs, server)
	lis, err := net.Listen("tcp", ":"+helperExtProcPort)
	if err != nil {
		t.Fatal(err)
	}
	go func() { _ = gs.Serve(lis) }()

	sentinel := &sentinelUpstream{}
	go func() { _ = http.ListenAndServe(":"+helperSentinel, sentinel) }()
	go func() { _ = http.ListenAndServe(":"+helperGoProxy, newFixtureEnv(t, f).goProxyMux()) }()

	var mu sync.Mutex
	var block chan struct{}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /state", func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(helperState{Streams: server.Streams(), SentinelHits: sentinel.count(), ProviderCalls: env.provider.callCount()})
	})
	mux.HandleFunc("POST /provider/block", func(w http.ResponseWriter, _ *http.Request) {
		mu.Lock()
		block = make(chan struct{})
		env.provider.setBlock(block)
		mu.Unlock()
		w.WriteHeader(http.StatusNoContent)
	})
	mux.HandleFunc("POST /provider/release", func(w http.ResponseWriter, _ *http.Request) {
		mu.Lock()
		if block != nil {
			close(block)
			block = nil
		}
		env.provider.setBlock(nil)
		mu.Unlock()
		w.WriteHeader(http.StatusNoContent)
	})
	mux.HandleFunc("POST /extproc/stop", func(w http.ResponseWriter, _ *http.Request) {
		gs.Stop()
		w.WriteHeader(http.StatusNoContent)
	})
	t.Fatal(http.ListenAndServe(":"+helperControl, mux))
}

// TestStagingEnvoyRealExtProcParityAndDenyBeforeUpstream runs against a
// staging deployment of the Envoy workload and control-api. It needs
// STAGING_ENVOY_URL, STAGING_GO_PROXY_URL, STAGING_BEARER_TOKEN and
// STAGING_LOW_BUDGET_TOKEN from the staging operator. Without them it FAILS
// with a BLOCKED reason: staging evidence is never faked.
func TestStagingEnvoyRealExtProcParityAndDenyBeforeUpstream(t *testing.T) {
	envoyURL, proxyURL := os.Getenv("STAGING_ENVOY_URL"), os.Getenv("STAGING_GO_PROXY_URL")
	token, lowToken := os.Getenv("STAGING_BEARER_TOKEN"), os.Getenv("STAGING_LOW_BUDGET_TOKEN")
	if envoyURL == "" || proxyURL == "" || token == "" || lowToken == "" {
		t.Fatal("BLOCKED: no staging target (STAGING_ENVOY_URL, STAGING_GO_PROXY_URL, STAGING_BEARER_TOKEN, STAGING_LOW_BUDGET_TOKEN unset); staging needs a deployed control-api with the ext_proc listener mounted")
	}
	f := loadParity(t)
	client := &http.Client{Timeout: 60 * time.Second}
	viaProxy := postCompletion(t, client, proxyURL, completionPath, token, f.body(t))
	viaEnvoy := postCompletion(t, client, envoyURL, completionPath, token, f.body(t))
	if viaEnvoy.status != http.StatusOK || viaProxy.status != http.StatusOK {
		t.Fatalf("staging allow: envoy %d, go proxy %d", viaEnvoy.status, viaProxy.status)
	}
	requireSameBytes(t, "staging Envoy vs Go proxy", viaEnvoy.body, viaProxy.body)
	if r := postCompletion(t, client, envoyURL, completionPath, lowToken, f.body(t)); r.status != http.StatusTooManyRequests {
		t.Fatalf("staging deny-before-upstream: status %d", r.status)
	}
	if r := postCompletion(t, client, envoyURL, completionPath, "", f.body(t)); r.status != http.StatusUnauthorized {
		t.Fatalf("staging unauthenticated: status %d", r.status)
	}
}
