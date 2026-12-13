//go:build integration

package e2e

// (N2) kind integration test of the platform-chart tool-gw (spec §Integration,
//).
//
// TestPlatformToolGwKind installs a copy of the platform chart into a uniquely named kind
// cluster (deleted by exact name) with agp.tools on, staging-shaped (TOOLGW_ENVIRONMENT=staging,
// TOOLGW_TLS=spiffe, external Postgres and Valkey), and no FakeIssuer anywhere:
//
//   - Test authority. An in-memory X.509 CA for the trust domain read from the chart fragment
//     values-fragments/spire.yaml (never hard-coded).
//   - Fake Workload API. testdata/fakewapi (built here, FROM scratch, kind-loaded) runs as a
//     DaemonSet on the SPIRE agent socket path and serves the gateway's server SVID, the X.509
//     bundle and an empty JWT bundle for the trust domain.
//   - Chart copy. Only templates/spire-server.yaml (its object section; the shared helper
//     defines are kept byte-for-byte) and templates/spire-agent.yaml are replaced by that
//     DaemonSet; the fragments are switched on (agp.tools with the test image, agp.identity,
//     kill). tool-gw.yaml and every other template are unchanged. Every change is reported.
//   - tool-gw image. cmd/tool-gw built statically FROM scratch here (: no production image
//     recipe exists yet) and referenced by its digest, as the chart requires.
//
// Assertions:
//   - jwt_bundles_required: with the fake withholding FetchJWTBundles, /readyz on the health
//     listener stays 503 and the pod never becomes Ready (healthz stays 200);
//   - readiness_flip: once the fake serves the JWT bundle too, /readyz turns 200 and the pod
//     becomes Ready without a restart;
//   - through the Service (port-forward to svc/tool-gw:8443) with run-time-minted X.509-SVIDs
//     and no Authorization header: an agent SVID is accepted (identity route 200); an untrusted
//     CA and an expired agent certificate are refused at the handshake; a non-agent SPIFFE ID
//     in the trust domain is 401; a static key header with a valid certificate is 401;
//   - the Service exposes 8443 only.
//
// PLATFORM_TOOLGW_KIND_REPORT=<path> writes the run's report as JSON.

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/spiffe/go-spiffe/v2/bundle/x509bundle"
	"github.com/spiffe/go-spiffe/v2/spiffeid"
	"github.com/spiffe/go-spiffe/v2/spiffetls/tlsconfig"
	"github.com/spiffe/go-spiffe/v2/svid/x509svid"
	"gopkg.in/yaml.v3"
)

const (
	toolGwKindNodeImage = "kindest/node:v1.37.0@sha256:a1ed56cfb0e7b93589bdf97c8cd566405a265939e3620fc4f5de89adff580ae5"
	toolGwNamespace     = "platform-staging"
	toolGwDepsNamespace = "toolgw-deps"
	toolGwAgentNS       = "agents"
	toolGwTenant        = "01999999-0000-7000-8000-000000000e01"
	toolGwAgent         = "01999999-0000-7000-8000-000000000e02"
	toolGwIdentityPath  = "/v1/tool-gateway/identity"
	spireDefinesEnd     = `{{- define "platform.spire.clusterName" -}}platform-{{ .Values.topology }}{{- end }}`
)

// toolGwReport is the evidence report of one run.
type toolGwReport struct {
	Cluster        string            `json:"cluster"`
	NodeImage      string            `json:"node_image"`
	TrustDomain    string            `json:"trust_domain"`
	Images         map[string]string `json:"images"`
	CopyChanges    []string          `json:"chart_copy_changes"`
	ReplacedFiles  []string          `json:"replaced_files"`
	Assertions     map[string]string `json:"assertions"`
	ServicePorts   []int             `json:"service_ports"`
	FakeIssuerUsed bool              `json:"fake_issuer_used"`
}

// tgCA is the run-time test X.509 authority for the fragment's trust domain.
type tgCA struct {
	td   spiffeid.TrustDomain
	cert *x509.Certificate
	key  *ecdsa.PrivateKey
}

func newTGCA(t *testing.T, td spiffeid.TrustDomain) *tgCA {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	uri, _ := url.Parse("spiffe://" + td.Name())
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(time.Now().UnixNano()), Subject: pkix.Name{CommonName: "n2 test authority"},
		NotBefore: time.Now().Add(-time.Minute), NotAfter: time.Now().Add(3 * time.Hour), IsCA: true, BasicConstraintsValid: true,
		KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign, URIs: []*url.URL{uri}}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return &tgCA{td: td, cert: cert, key: key}
}

// svid mints an X.509-SVID for id valid in [notBefore, notAfter].
func (a *tgCA) svid(t *testing.T, id spiffeid.ID, notBefore, notAfter time.Time) *x509svid.SVID {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	serial, _ := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 62))
	tmpl := &x509.Certificate{SerialNumber: serial, NotBefore: notBefore, NotAfter: notAfter, URIs: []*url.URL{id.URL()},
		KeyUsage:    x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth}}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, a.cert, &key.PublicKey, a.key)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return &x509svid.SVID{ID: id, Certificates: []*x509.Certificate{cert}, PrivateKey: key}
}

func (a *tgCA) bundle() *x509bundle.Bundle {
	return x509bundle.FromX509Authorities(a.td, []*x509.Certificate{a.cert})
}

func tgPEMCert(cert *x509.Certificate) []byte {
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert.Raw})
}

func tgPEMKey(t *testing.T, key any) []byte {
	t.Helper()
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})
}

func tgRandom(t *testing.T) string {
	t.Helper()
	b := make([]byte, 4)
	if _, err := rand.Read(b); err != nil {
		t.Fatal(err)
	}
	return hex.EncodeToString(b)
}

// tgRoot is the repository root (this file lives in scripts/e2e).
func tgRoot(t *testing.T) string {
	t.Helper()
	root, err := filepath.Abs(filepath.Join("..", ".."))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(root, "go.mod")); err != nil {
		t.Fatalf("repository root not found from %s", root)
	}
	return root
}

// tgTrustDomain reads agp.identity.spire.trustDomain from the chart fragment.
func tgTrustDomain(t *testing.T, root string) spiffeid.TrustDomain {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(root, "deploy/helm/platform/values-fragments/spire.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	var doc struct {
		Agp struct {
			Identity struct {
				Spire struct {
					TrustDomain string `yaml:"trustDomain"`
				} `yaml:"spire"`
			} `yaml:"identity"`
		} `yaml:"agp"`
	}
	if err := yaml.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	td, err := spiffeid.TrustDomainFromString(doc.Agp.Identity.Spire.TrustDomain)
	if err != nil {
		t.Fatalf("fragment trust domain %q: %v", doc.Agp.Identity.Spire.TrustDomain, err)
	}
	return td
}

type tgKind struct {
	t       *testing.T
	ctx     context.Context
	name    string
	kctx    string
	scratch string
}

func (k *tgKind) run(stdin []byte, args ...string) string {
	k.t.Helper()
	out, err := k.try(stdin, args...)
	if err != nil {
		k.t.Fatalf("%s: %v\n%s", strings.Join(args, " "), err, out)
	}
	return out
}

func (k *tgKind) try(stdin []byte, args ...string) (string, error) {
	cmd := exec.CommandContext(k.ctx, args[0], args[1:]...)
	if stdin != nil {
		cmd.Stdin = bytes.NewReader(stdin)
	}
	out, err := cmd.CombinedOutput()
	return string(out), err
}

func (k *tgKind) kubectl(stdin []byte, args ...string) string {
	k.t.Helper()
	return k.run(stdin, append([]string{"kubectl", "--context", k.kctx}, args...)...)
}

// buildImage builds pkg (a package path or a single file) statically for the kind node's
// architecture, packages it FROM scratch with the given user, and returns the local tag.
func (k *tgKind) buildImage(root, name, pkg, arch, user string) string {
	k.t.Helper()
	dir := filepath.Join(k.scratch, name)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		k.t.Fatal(err)
	}
	build := exec.CommandContext(k.ctx, "go", "build", "-trimpath", "-ldflags=-s -w", "-o", filepath.Join(dir, "app"), pkg)
	build.Dir = root
	build.Env = append(os.Environ(), "CGO_ENABLED=0", "GOOS=linux", "GOARCH="+arch)
	if out, err := build.CombinedOutput(); err != nil {
		k.t.Fatalf("go build %s: %v\n%s", pkg, err, out)
	}
	dockerfile := fmt.Sprintf("FROM scratch\nCOPY app /app\nUSER %s\nENTRYPOINT [\"/app\"]\n", user)
	if err := os.WriteFile(filepath.Join(dir, "Dockerfile"), []byte(dockerfile), 0o644); err != nil {
		k.t.Fatal(err)
	}
	tag := fmt.Sprintf("agent-guard.local/%s:%s", name, k.name)
	k.run(nil, "docker", "build", "-q", "-t", tag, dir)
	k.t.Cleanup(func() { _ = exec.Command("docker", "rmi", "-f", tag).Run() })
	return tag
}

// loadImage kind-loads tag, names it in the node's containerd by its manifest digest
// (<repo>@sha256:<digest>; kind load registers only the tag) and returns that digest reference,
// after checking that the CRI resolves it, so the chart can pin the image by digest.
func (k *tgKind) loadImage(tag string) string {
	k.t.Helper()
	k.run(nil, "kind", "load", "docker-image", tag, "--name", k.name)
	node := k.name + "-control-plane"
	var digest string
	for _, line := range strings.Split(k.run(nil, "docker", "exec", node, "ctr", "-n", "k8s.io", "images", "ls"), "\n") {
		if fields := strings.Fields(line); len(fields) >= 3 && fields[0] == tag {
			digest = fields[2]
		}
	}
	if !regexp.MustCompile(`^sha256:[a-f0-9]{64}$`).MatchString(digest) {
		k.t.Fatalf("no containerd digest for %s after kind load", tag)
	}
	ref := tag[:strings.LastIndex(tag, ":")] + "@" + digest
	k.run(nil, "docker", "exec", node, "ctr", "-n", "k8s.io", "images", "tag", tag, ref)
	k.run(nil, "docker", "exec", node, "crictl", "inspecti", ref)
	return ref
}

// tgWaitFor polls cond until it returns true or the timeout elapses.
func tgWaitFor(t *testing.T, timeout time.Duration, what string, cond func() (bool, string)) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	last := ""
	for {
		ok, state := cond()
		if ok {
			return
		}
		last = state
		if time.Now().After(deadline) {
			t.Fatalf("timed out after %s waiting for %s; last state: %s", timeout, what, last)
		}
		time.Sleep(2 * time.Second)
	}
}

// portForward runs kubectl port-forward to target:port and returns the local address.
func (k *tgKind) portForward(target string, port int) string {
	k.t.Helper()
	cmd := exec.Command("kubectl", "--context", k.kctx, "-n", toolGwNamespace, "port-forward", "--address", "127.0.0.1", target, fmt.Sprintf("0:%d", port))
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
	lines := make(chan string, 1)
	go func() {
		buf := make([]byte, 4096)
		acc := ""
		for {
			n, err := stdout.Read(buf)
			acc += string(buf[:n])
			if m := re.FindStringSubmatch(acc); m != nil {
				lines <- m[1]
				_, _ = io.Copy(io.Discard, stdout)
				return
			}
			if err != nil {
				close(lines)
				return
			}
		}
	}()
	select {
	case addr, ok := <-lines:
		if !ok {
			k.t.Fatalf("port-forward %s:%d exited", target, port)
		}
		return addr
	case <-time.After(30 * time.Second):
		k.t.Fatalf("port-forward %s:%d did not start", target, port)
	}
	return ""
}

func tgGet(rawURL string) (int, error) {
	resp, err := (&http.Client{Timeout: 5 * time.Second}).Get(rawURL)
	if err != nil {
		return 0, err
	}
	_, _ = io.Copy(io.Discard, resp.Body)
	_ = resp.Body.Close()
	return resp.StatusCode, nil
}

// podReady reports whether the single tool-gw pod is Ready and how often it restarted.
func (k *tgKind) podReady() (ready bool, restarts int, state string) {
	out, err := k.try(nil, "kubectl", "--context", k.kctx, "-n", toolGwNamespace, "get", "pods", "-l", "app=tool-gw", "-o", "json")
	if err != nil {
		return false, 0, out
	}
	var list struct {
		Items []struct {
			Status struct {
				Phase      string `json:"phase"`
				Conditions []struct {
					Type   string `json:"type"`
					Status string `json:"status"`
				} `json:"conditions"`
				ContainerStatuses []struct {
					RestartCount int            `json:"restartCount"`
					State        map[string]any `json:"state"`
				} `json:"containerStatuses"`
			} `json:"status"`
		} `json:"items"`
	}
	if err := json.Unmarshal([]byte(out), &list); err != nil || len(list.Items) != 1 {
		return false, 0, fmt.Sprintf("pods: %d (%v)", len(list.Items), err)
	}
	pod := list.Items[0]
	for _, c := range pod.Status.Conditions {
		if c.Type == "Ready" && c.Status == "True" {
			ready = true
		}
	}
	for _, c := range pod.Status.ContainerStatuses {
		restarts += c.RestartCount
		b, _ := json.Marshal(c.State)
		state += string(b)
	}
	return ready, restarts, pod.Status.Phase + " " + state
}

// tgReleaseSharedCluster deletes the shared n4 kind cluster, by its exact name, when an earlier test of the
// same run created it, and resets the fixture so a later n4Cluster call builds a fresh one. Two kind clusters
// running at once crash-loop kube-proxy on the development host (plan-8 runs the n4 tests and
// this one in one process), so this test starts alone.
func tgReleaseSharedCluster(t *testing.T) {
	t.Helper()
	if n4Shared == nil {
		return
	}
	name := n4Shared.k.name
	cleanup, done := context.WithTimeout(context.Background(), 3*time.Minute)
	defer done()
	if out, err := exec.CommandContext(cleanup, "kind", "delete", "cluster", "--name", name).CombinedOutput(); err != nil {
		t.Fatalf("kind delete cluster %s: %v\n%s", name, err, out)
	}
	n4Shared, n4SetupOK, n4Once = nil, false, sync.Once{}
}

// requireKindTools skips the test, with the reason, when a tool the kind tests drive is not on
// PATH or the Docker daemon (which kind runs its nodes on) does not answer. These tests create
// their own uniquely named cluster, so "no kind cluster" means kind cannot create one here.
func requireKindTools(t *testing.T, tools ...string) {
	t.Helper()
	for _, tool := range tools {
		if _, err := exec.LookPath(tool); err != nil {
			t.Skipf("kind cluster unavailable: %s is not on PATH", tool)
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	if err := exec.CommandContext(ctx, "docker", "info", "--format", "{{.ServerVersion}}").Run(); err != nil {
		t.Skipf("kind cluster unavailable: the docker daemon is not reachable: %v", err)
	}
}

func TestPlatformToolGwKind(t *testing.T) {
	requireKindTools(t, "kind", "kubectl", "helm", "docker", "go")
	tgReleaseSharedCluster(t)
	root := tgRoot(t)
	ctx, cancel := context.WithTimeout(context.Background(), 25*time.Minute)
	defer cancel()
	k := &tgKind{t: t, ctx: ctx, name: "n2-toolgw-" + tgRandom(t), scratch: t.TempDir()}
	k.kctx = "kind-" + k.name
	rep := &toolGwReport{Cluster: k.name, NodeImage: toolGwKindNodeImage, Images: map[string]string{}, Assertions: map[string]string{}}
	defer func() {
		if path := os.Getenv("PLATFORM_TOOLGW_KIND_REPORT"); path != "" {
			if t.Failed() {
				rep.Assertions["result"] = "failed"
			} else {
				rep.Assertions["result"] = "passed"
			}
			b, _ := json.MarshalIndent(rep, "", "  ")
			_ = os.WriteFile(path, append(b, '\n'), 0o644)
		}
	}()

	td := tgTrustDomain(t, root)
	rep.TrustDomain = td.Name()
	ca := newTGCA(t, td)
	serverID := spiffeid.RequireFromPath(td, "/ns/"+toolGwNamespace+"/sa/tool-gw")
	serverSVID := ca.svid(t, serverID, time.Now().Add(-time.Minute), time.Now().Add(2*time.Hour))

	// Images: the node architecture is the Docker server's.
	arch := strings.TrimSpace(k.run(nil, "docker", "version", "-f", "{{.Server.Arch}}"))
	if arch == "" {
		arch = runtime.GOARCH
	}
	gwTag := k.buildImage(root, "tool-gw", "./cmd/tool-gw", arch, "65532:65532")
	fakeTag := k.buildImage(root, "fakewapi", "./scripts/e2e/testdata/fakewapi/main.go", arch, "0:0")

	t.Cleanup(func() {
		cleanup, done := context.WithTimeout(context.Background(), 3*time.Minute)
		defer done()
		_ = exec.CommandContext(cleanup, "kind", "delete", "cluster", "--name", k.name).Run()
	})
	k.run(nil, "kind", "create", "cluster", "--name", k.name, "--image", toolGwKindNodeImage, "--wait", "180s")
	// On failure, record the cluster state before the cluster is deleted (cleanups run LIFO).
	t.Cleanup(func() {
		if !t.Failed() {
			return
		}
		diag, done := context.WithTimeout(context.Background(), 2*time.Minute)
		defer done()
		for _, args := range [][]string{
			{"get", "pods", "-A", "-o", "wide"},
			{"get", "events", "-A", "--sort-by=.lastTimestamp"},
			{"-n", toolGwNamespace, "describe", "pods"},
			{"-n", toolGwNamespace, "logs", "-l", "app=fakewapi", "--tail", "50"},
			{"-n", toolGwNamespace, "logs", "-l", "app=tool-gw", "--tail", "80"},
		} {
			out, _ := exec.CommandContext(diag, "kubectl", append([]string{"--context", k.kctx}, args...)...).CombinedOutput()
			t.Logf("kubectl %s:\n%s", strings.Join(args, " "), out)
		}
	})
	gwImage, fakeImage := k.loadImage(gwTag), k.loadImage(fakeTag)
	rep.Images["tool-gw"], rep.Images["fakewapi"] = gwImage, fakeImage

	// External, staging-shaped stores in their own namespace (images: values.yaml pins).
	pgPassword, valkeyPassword := tgRandom(t)+tgRandom(t), tgRandom(t)+tgRandom(t)
	values := tgValuesImages(t, root)
	for _, ns := range []string{toolGwNamespace, toolGwDepsNamespace, toolGwAgentNS} {
		k.kubectl(nil, "create", "namespace", ns)
	}
	k.kubectl([]byte(tgDepsManifest(values["postgres"], values["valkey"], pgPassword, valkeyPassword)), "apply", "-n", toolGwDepsNamespace, "-f", "-")
	for _, d := range []string{"postgres", "valkey"} {
		k.kubectl(nil, "-n", toolGwDepsNamespace, "rollout", "status", "deployment/"+d, "--timeout", "300s")
	}

	// Operator-provided objects in the release namespace.
	killKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	killPub, err := x509.MarshalPKIXPublicKey(&killKey.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	files := map[string][]byte{
		"svid.pem": tgPEMCert(serverSVID.Certificates[0]), "svid-key.pem": tgPEMKey(t, serverSVID.PrivateKey), "bundle.pem": tgPEMCert(ca.cert),
		"public-key.pem": pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: killPub}),
	}
	for name, data := range files {
		if err := os.WriteFile(filepath.Join(k.scratch, name), data, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	f := func(name string) string { return filepath.Join(k.scratch, name) }
	dsn := fmt.Sprintf("postgres://postgres:%s@postgres.%s.svc.cluster.local:5432/postgres?sslmode=disable", pgPassword, toolGwDepsNamespace)
	k.kubectl(nil, "-n", toolGwNamespace, "create", "secret", "generic", "tool-gw-db", "--from-literal=database-url="+dsn)
	k.kubectl(nil, "-n", toolGwNamespace, "create", "secret", "generic", "valkey-credentials", "--from-literal=password="+valkeyPassword)
	k.kubectl(nil, "-n", toolGwNamespace, "create", "secret", "generic", "tool-gw-kill-public-key", "--from-file=public-key.pem="+f("public-key.pem"))
	// control-api and tool-gw sign and verify decision rows: a throwaway verdict key and keyring.
	for _, args := range verdictSecretArgs(t, k.scratch, toolGwNamespace) {
		k.kubectl(nil, args...)
	}
	k.kubectl(nil, "-n", toolGwNamespace, "create", "secret", "generic", "fakewapi-svid",
		"--from-file=svid.pem="+f("svid.pem"), "--from-file=svid-key.pem="+f("svid-key.pem"), "--from-file=bundle.pem="+f("bundle.pem"))
	k.kubectl(nil, "-n", toolGwNamespace, "create", "configmap", "tool-gw-risk-map",
		"--from-file=risk_map.rego="+filepath.Join(root, "policies/governance/risk_map.rego"))

	// Chart copy and install (jwt bundles withheld first).
	chart := tgChartCopy(t, root, k.scratch, gwImage, fakeImage, td.Name(), serverID.String(), rep)
	k.run(nil, "helm", "--kube-context", k.kctx, "install", "platform", chart, "-n", toolGwNamespace,
		"-f", filepath.Join(chart, "values-staging.yaml"), "--set", "modules.governance.enabled=true",
		"--set", "postgres.externalHost=postgres."+toolGwDepsNamespace+".svc.cluster.local",
		"--set", "valkey.externalHost=valkey."+toolGwDepsNamespace+".svc.cluster.local")
	k.kubectl(nil, "-n", toolGwNamespace, "rollout", "status", "daemonset/fakewapi", "--timeout", "180s")

	// Rendered configuration checks on the live objects: staging-shaped, no FakeIssuer.
	var dep struct {
		Spec struct {
			Template struct {
				Spec struct {
					Containers []struct {
						Env []struct {
							Name  string `json:"name"`
							Value string `json:"value"`
						} `json:"env"`
					} `json:"containers"`
				} `json:"spec"`
			} `json:"template"`
		} `json:"spec"`
	}
	if err := json.Unmarshal([]byte(k.kubectl(nil, "-n", toolGwNamespace, "get", "deployment", "tool-gw", "-o", "json")), &dep); err != nil {
		t.Fatal(err)
	}
	env := map[string]string{}
	for _, e := range dep.Spec.Template.Spec.Containers[0].Env {
		env[e.Name] = e.Value
	}
	if env["TOOLGW_ENVIRONMENT"] != "staging" || env["TOOLGW_TLS"] != "spiffe" || env["TOOLGW_SPIFFE_TRUST_DOMAIN"] != td.Name() {
		t.Fatalf("tool-gw is not staging-shaped: %v", env)
	}
	if _, ok := env["TOOLGW_SPIFFE_FAKE_ISSUER"]; ok {
		t.Fatal("TOOLGW_SPIFFE_FAKE_ISSUER is set: the configuration must be FakeIssuer-free")
	}
	rep.Assertions["staging_shaped_fakeissuer_free"] = "passed"

	var svc struct {
		Spec struct {
			Ports []struct {
				Port int `json:"port"`
			} `json:"ports"`
		} `json:"spec"`
	}
	if err := json.Unmarshal([]byte(k.kubectl(nil, "-n", toolGwNamespace, "get", "service", "tool-gw", "-o", "json")), &svc); err != nil {
		t.Fatal(err)
	}
	for _, p := range svc.Spec.Ports {
		rep.ServicePorts = append(rep.ServicePorts, p.Port)
	}
	if len(rep.ServicePorts) != 1 || rep.ServicePorts[0] != 8443 {
		t.Fatalf("Service tool-gw ports = %v, want [8443] only", rep.ServicePorts)
	}
	rep.Assertions["service_8443_only"] = "passed"

	t.Run("jwt_bundles_required", func(t *testing.T) {
		tgWaitFor(t, 4*time.Minute, "tool-gw container running", func() (bool, string) {
			_, _, state := k.podReady()
			return strings.Contains(state, `"running"`), state
		})
		health := "http://" + k.portForward("deployment/tool-gw", 8081)
		observed := 0
		for end := time.Now().Add(40 * time.Second); time.Now().Before(end); time.Sleep(2 * time.Second) {
			code, err := tgGet(health + "/readyz")
			if err == nil && code == http.StatusOK {
				t.Fatal("readyz is 200 while the Workload API withholds the JWT bundles")
			}
			if ready, _, state := k.podReady(); ready {
				t.Fatalf("tool-gw pod Ready while the JWT bundles are withheld: %s", state)
			}
			if code, err := tgGet(health + "/healthz"); err != nil || code != http.StatusOK {
				t.Fatalf("healthz = %d, %v while unready (liveness must stay up)", code, err)
			}
			observed++
		}
		if observed < 10 {
			t.Fatalf("only %d unready observations", observed)
		}
		rep.Assertions["jwt_bundles_required"] = fmt.Sprintf("passed: readyz != 200 and pod not Ready across %d observations over 40s", observed)
	})
	if t.Failed() {
		return
	}

	t.Run("readiness_flip", func(t *testing.T) {
		_, before, _ := k.podReady()
		patch := `[{"op":"replace","path":"/spec/template/spec/containers/0/args/4","value":"-jwt-bundles=true"}]`
		k.kubectl(nil, "-n", toolGwNamespace, "patch", "daemonset", "fakewapi", "--type", "json", "-p", patch)
		k.kubectl(nil, "-n", toolGwNamespace, "rollout", "status", "daemonset/fakewapi", "--timeout", "180s")
		tgWaitFor(t, 3*time.Minute, "tool-gw Ready after the JWT bundles are served", func() (bool, string) {
			ready, _, state := k.podReady()
			return ready, state
		})
		health := "http://" + k.portForward("deployment/tool-gw", 8081)
		if code, err := tgGet(health + "/readyz"); err != nil || code != http.StatusOK {
			t.Fatalf("readyz after the flip = %d, %v", code, err)
		}
		if _, after, _ := k.podReady(); after != before {
			t.Fatalf("tool-gw restarted (%d -> %d): readiness must flip in place", before, after)
		}
		rep.Assertions["readiness_flip"] = "passed: readyz 200 and pod Ready once both X.509 context and JWT bundles are served, no restart"
	})
	if t.Failed() {
		return
	}

	gateway := "https://" + k.portForward("service/tool-gw", 8443)
	bundle := ca.bundle()
	call := func(client *x509svid.SVID, trust *x509bundle.Bundle, headers map[string]string) (int, string, error) {
		cfg := tlsconfig.MTLSClientConfig(client, trust, tlsconfig.AuthorizeID(serverID))
		hc := &http.Client{Timeout: 15 * time.Second, Transport: &http.Transport{TLSClientConfig: cfg, DisableKeepAlives: true}}
		req, err := http.NewRequest(http.MethodGet, gateway+toolGwIdentityPath, nil)
		if err != nil {
			t.Fatal(err)
		}
		for name, value := range headers {
			req.Header.Set(name, value)
		}
		resp, err := hc.Do(req)
		if err != nil {
			return 0, "", err
		}
		defer resp.Body.Close()
		body, _ := io.ReadAll(resp.Body)
		return resp.StatusCode, string(body), nil
	}
	agentID := spiffeid.RequireFromPath(td, "/tenant/"+toolGwTenant+"/agent/"+toolGwAgent)
	mintAgent := func() *x509svid.SVID {
		return ca.svid(t, agentID, time.Now().Add(-30*time.Second), time.Now().Add(300*time.Second))
	}

	t.Run("agent_svid_accepted", func(t *testing.T) {
		code, body, err := call(mintAgent(), bundle, nil)
		if err != nil || code != http.StatusOK {
			t.Fatalf("minted agent SVID through the Service = %d %q, %v; want 200", code, body, err)
		}
		var id map[string]any
		if err := json.Unmarshal([]byte(body), &id); err != nil || id["tenant_id"] != toolGwTenant || id["agent_id"] != toolGwAgent || id["trust_domain"] != td.Name() {
			t.Fatalf("identity body = %s (%v)", body, err)
		}
		rep.Assertions["agent_svid_accepted"] = "passed: 200 with the minted tenant/agent identity, no Authorization header"
	})
	t.Run("untrusted_ca_refused", func(t *testing.T) {
		other := newTGCA(t, td)
		svid := other.svid(t, agentID, time.Now().Add(-30*time.Second), time.Now().Add(300*time.Second))
		if code, _, err := call(svid, bundle, nil); err == nil {
			t.Fatalf("untrusted CA reached the handler (%d)", code)
		}
		rep.Assertions["untrusted_ca_refused"] = "passed: handshake refused"
	})
	t.Run("expired_certificate_refused", func(t *testing.T) {
		svid := ca.svid(t, agentID, time.Now().Add(-2*time.Hour), time.Now().Add(-time.Hour))
		if code, _, err := call(svid, bundle, nil); err == nil {
			t.Fatalf("expired agent certificate reached the handler (%d)", code)
		}
		rep.Assertions["expired_certificate_refused"] = "passed: handshake refused"
	})
	t.Run("non_agent_id_401", func(t *testing.T) {
		other := spiffeid.RequireFromPath(td, "/ns/"+toolGwNamespace+"/sa/other")
		code, _, err := call(ca.svid(t, other, time.Now().Add(-30*time.Second), time.Now().Add(300*time.Second)), bundle, nil)
		if err != nil || code != http.StatusUnauthorized {
			t.Fatalf("non-agent SPIFFE ID = %d, %v; want 401", code, err)
		}
		rep.Assertions["non_agent_id_401"] = "passed"
	})
	t.Run("static_key_401", func(t *testing.T) {
		code, _, err := call(mintAgent(), bundle, map[string]string{"X-Agent-Key": "ak_static_test_key"})
		if err != nil || code != http.StatusUnauthorized {
			t.Fatalf("static key with a valid certificate = %d, %v; want 401", code, err)
		}
		rep.Assertions["static_key_401"] = "passed"
	})
	rep.FakeIssuerUsed = false
}

// tgIdentityOn makes agp.identity.enabled true in a chart copy. The shipped fragment is on since
// so the flip is idempotent: flip one false (recorded), or require exactly one true.
func tgIdentityOn(t *testing.T, chart string, edit func(rel, old, new string)) {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(chart, "values-fragments/agp-identity.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	switch {
	case strings.Count(string(raw), "\n    enabled: false") == 1:
		edit("values-fragments/agp-identity.yaml", "    enabled: false", "    enabled: true")
	case strings.Count(string(raw), "\n    enabled: true") == 1:
	default:
		t.Fatal("agp-identity.yaml: expected exactly one agp.identity.enabled value")
	}
}

// tgRealSpireReport is the report of TestPlatformToolGwRealSpireKind
// (PLATFORM_TOOLGW_REAL_SPIRE_REPORT).
type tgRealSpireReport struct {
	Cluster     string            `json:"cluster"`
	NodeImage   string            `json:"node_image"`
	TrustDomain string            `json:"trust_domain"`
	Images      map[string]string `json:"images"`
	CopyChanges []string          `json:"chart_copy_changes"`
	Applied     []string          `json:"applied_objects"`
	Assertions  map[string]string `json:"assertions"`
}

// TestPlatformToolGwRealSpireKind is the gated real-SPIRE variant: the
// shipped chart's tool-gw (no template replaced) against the SPIRE 1.15.3 server, agent and
// spire-controller-manager of the shared n4 cluster, with SPIRE-issued SVIDs on both sides. It runs
// only with PLATFORM_TOOLGW_REAL_SPIRE=1.
func TestPlatformToolGwRealSpireKind(t *testing.T) {
	if os.Getenv("PLATFORM_TOOLGW_REAL_SPIRE") != "1" {
		t.Skip("set PLATFORM_TOOLGW_REAL_SPIRE=1 to run against real SPIRE")
	}
	f := n4Cluster(t)
	k, root := f.k, f.root
	rep := &tgRealSpireReport{Cluster: k.name, NodeImage: toolGwKindNodeImage, TrustDomain: f.td.Name(), Images: map[string]string{}, Assertions: map[string]string{}}
	defer func() {
		if path := os.Getenv("PLATFORM_TOOLGW_REAL_SPIRE_REPORT"); path != "" {
			if t.Failed() {
				rep.Assertions["result"] = "failed"
			} else {
				rep.Assertions["result"] = "passed"
			}
			b, _ := json.MarshalIndent(rep, "", "  ")
			_ = os.WriteFile(path, append(b, '\n'), 0o644)
		}
	}()
	t.Cleanup(func() {
		if !t.Failed() {
			return
		}
		diag, done := context.WithTimeout(context.Background(), 2*time.Minute)
		defer done()
		for _, args := range [][]string{
			{"-n", toolGwNamespace, "describe", "pods", "-l", "app=tool-gw"},
			{"-n", toolGwNamespace, "logs", "-l", "app=tool-gw", "--tail", "80"},
		} {
			out, _ := exec.CommandContext(diag, "kubectl", append([]string{"--context", k.kctx}, args...)...).CombinedOutput()
			t.Logf("kubectl %s:\n%s", strings.Join(args, " "), out)
		}
	})

	// Image: cmd/tool-gw built statically for the node architecture and referenced by digest.
	arch := strings.TrimSpace(k.run(nil, "docker", "version", "-f", "{{.Server.Arch}}"))
	if arch == "" {
		arch = runtime.GOARCH
	}
	gwImage := k.loadImage(k.buildImage(root, "tool-gw", "./cmd/tool-gw", arch, "65532:65532"))
	rep.Images["tool-gw"] = gwImage

	// External stores and operator-provided objects, as in TestPlatformToolGwKind.
	pgPassword, valkeyPassword := tgRandom(t)+tgRandom(t), tgRandom(t)+tgRandom(t)
	values := tgValuesImages(t, root)
	k.kubectl(nil, "create", "namespace", toolGwDepsNamespace)
	k.kubectl([]byte(tgDepsManifest(values["postgres"], values["valkey"], pgPassword, valkeyPassword)), "apply", "-n", toolGwDepsNamespace, "-f", "-")
	for _, d := range []string{"postgres", "valkey"} {
		k.kubectl(nil, "-n", toolGwDepsNamespace, "rollout", "status", "deployment/"+d, "--timeout", "300s")
	}
	killKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	killPub, err := x509.MarshalPKIXPublicKey(&killKey.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	pubFile := filepath.Join(k.scratch, "kill-public-key.pem")
	if err := os.WriteFile(pubFile, pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: killPub}), 0o600); err != nil {
		t.Fatal(err)
	}
	dsn := fmt.Sprintf("postgres://postgres:%s@postgres.%s.svc.cluster.local:5432/postgres?sslmode=disable", pgPassword, toolGwDepsNamespace)
	k.kubectl(nil, "-n", toolGwNamespace, "create", "secret", "generic", "tool-gw-db", "--from-literal=database-url="+dsn)
	k.kubectl(nil, "-n", toolGwNamespace, "create", "secret", "generic", "valkey-credentials", "--from-literal=password="+valkeyPassword)
	k.kubectl(nil, "-n", toolGwNamespace, "create", "secret", "generic", "tool-gw-kill-public-key", "--from-file=public-key.pem="+pubFile)
	k.kubectl(nil, "-n", toolGwNamespace, "create", "configmap", "tool-gw-risk-map",
		"--from-file=risk_map.rego="+filepath.Join(root, "policies/governance/risk_map.rego"))

	// The shipped chart (identity as shipped, no template replaced), tool-gw objects only.
	chart, changes := tgRealSpireChartCopy(t, root, k.scratch, gwImage)
	rep.CopyChanges = changes
	args := []string{"helm", "template", "platform", chart, "-f", filepath.Join(chart, "values-staging.yaml"), "--namespace", toolGwNamespace,
		"--set", "modules.governance.enabled=true",
		"--set", "postgres.externalHost=postgres." + toolGwDepsNamespace + ".svc.cluster.local",
		"--set", "valkey.externalHost=valkey." + toolGwDepsNamespace + ".svc.cluster.local",
		"--api-versions", "spire.spiffe.io/v1alpha1/ClusterSPIFFEID"}
	for _, tpl := range []string{"tool-gw.yaml", "kill-fallback.yaml", "policy-configmap.yaml"} {
		args = append(args, "--show-only", "templates/"+tpl)
	}
	manifest := k.run(nil, args...)
	for _, line := range strings.Split(manifest, "\n") {
		if strings.HasPrefix(line, "kind: ") {
			rep.Applied = append(rep.Applied, strings.TrimPrefix(line, "kind: "))
		}
	}
	k.kubectl([]byte(manifest), "apply", "-n", toolGwNamespace, "-f", "-")

	serverID := spiffeid.RequireFromPath(f.td, "/ns/"+toolGwNamespace+"/sa/tool-gw")
	t.Run("real_spire_ready", func(t *testing.T) {
		tgWaitFor(t, 5*time.Minute, "tool-gw Ready with SPIRE-issued SVIDs", func() (bool, string) {
			ready, _, state := k.podReady()
			return ready, state
		})
		if _, restarts, state := k.podReady(); restarts != 0 {
			t.Fatalf("tool-gw restarted %d times before Ready: %s", restarts, state)
		}
		rep.Assertions["real_spire_ready"] = "passed: Ready within 5 minutes, no restart"
	})
	if t.Failed() {
		return
	}
	gateway := "https://" + k.portForward("service/tool-gw", 8443)
	bundle := tgSpireBundle(t, f)

	const agent = "01999999-0000-7000-8000-00000000a4e1"
	f.registry.set(n4TenantA, agent)
	f.converge(t)
	f.probe(t, n4NSA, "tg-agent-a4e1", "agent-"+agent, map[string]string{"agentguard.pingalert.io/agent-id": agent})
	var agentSVID *x509svid.SVID
	tgWaitFor(t, 3*time.Minute, "agent SVID", func() (bool, string) {
		var err error
		agentSVID, err = tgFetchSVIDWithKey(f, n4NSA, "tg-agent-a4e1")
		return err == nil, fmt.Sprint(err)
	})
	if agentSVID.ID.String() != f.agentID(n4TenantA, agent) {
		t.Fatalf("agent SVID id %s, want %s", agentSVID.ID, f.agentID(n4TenantA, agent))
	}

	t.Run("server_svid_from_spire", func(t *testing.T) {
		// The client authorizes the server SVID id and verifies its chain against the SPIRE
		// server's bundle only: the handshake succeeding proves the SVID is SPIRE-issued. A bundle
		// of any other authority must fail the same handshake.
		if code, body, err := tgIdentityCall(gateway, agentSVID, bundle, serverID); err != nil || code != http.StatusOK {
			t.Fatalf("handshake against the SPIRE bundle = %d %q, %v", code, body, err)
		}
		foreign := newTGCA(t, f.td).bundle()
		if code, _, err := tgIdentityCall(gateway, agentSVID, foreign, serverID); err == nil {
			t.Fatalf("server SVID verified against a foreign bundle (%d)", code)
		}
		rep.Assertions["server_svid_from_spire"] = "passed: " + serverID.String() + " chains to the spire-server bundle and to no other"
	})
	t.Run("agent_svid_accepted", func(t *testing.T) {
		code, body, err := tgIdentityCall(gateway, agentSVID, bundle, serverID)
		if err != nil || code != http.StatusOK {
			t.Fatalf("writer-issued agent SVID = %d %q, %v; want 200", code, body, err)
		}
		var id map[string]any
		if err := json.Unmarshal([]byte(body), &id); err != nil || id["tenant_id"] != n4TenantA || id["agent_id"] != agent || id["trust_domain"] != f.td.Name() {
			t.Fatalf("identity body = %s (%v)", body, err)
		}
		rep.Assertions["agent_svid_accepted"] = "passed: 200 with the writer-issued tenant/agent identity"
	})
	t.Run("non_agent_401", func(t *testing.T) {
		f.probe(t, toolGwNamespace, "tg-worker", "worker-temporal", map[string]string{"app": "worker-temporal"})
		var worker *x509svid.SVID
		tgWaitFor(t, 3*time.Minute, "worker-temporal SVID", func() (bool, string) {
			var err error
			worker, err = tgFetchSVIDWithKey(f, toolGwNamespace, "tg-worker")
			return err == nil, fmt.Sprint(err)
		})
		code, _, err := tgIdentityCall(gateway, worker, bundle, serverID)
		if err != nil || code != http.StatusUnauthorized {
			t.Fatalf("worker-temporal SVID = %d, %v; want 401", code, err)
		}
		rep.Assertions["non_agent_401"] = "passed"
	})
	t.Run("untrusted_ca_refused", func(t *testing.T) {
		other := newTGCA(t, f.td)
		svid := other.svid(t, agentSVID.ID, time.Now().Add(-30*time.Second), time.Now().Add(300*time.Second))
		if code, _, err := tgIdentityCall(gateway, svid, bundle, serverID); err == nil {
			t.Fatalf("untrusted CA reached the handler (%d)", code)
		}
		rep.Assertions["untrusted_ca_refused"] = "passed: handshake refused"
	})
}

// tgRealSpireChartCopy copies the platform chart and switches the pack on through its fragments
// (agp.tools with the image, one replica and the agent namespace; kill with a key id and Secret).
// agp.identity is the shipped value: it is required to be on already, and no template is replaced.
func tgRealSpireChartCopy(t *testing.T, root, scratch, gwImage string) (string, []string) {
	t.Helper()
	dst := filepath.Join(scratch, "real-spire-chart", "platform")
	if err := os.CopyFS(dst, os.DirFS(filepath.Join(root, "deploy/helm/platform"))); err != nil {
		t.Fatalf("copy chart: %v", err)
	}
	var changes []string
	edit := func(rel, old, new string) {
		t.Helper()
		p := filepath.Join(dst, rel)
		raw, err := os.ReadFile(p)
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(string(raw), old) {
			t.Fatalf("%s: %q not found", rel, old)
		}
		if err := os.WriteFile(p, []byte(strings.Replace(string(raw), old, new, 1)), 0o644); err != nil {
			t.Fatal(err)
		}
		changes = append(changes, fmt.Sprintf("%s: %q -> %q", rel, strings.TrimSpace(old), strings.TrimSpace(new)))
	}
	identity, err := os.ReadFile(filepath.Join(dst, "values-fragments/agp-identity.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Count(string(identity), "\n    enabled: true") != 1 {
		t.Fatal("agp-identity.yaml: the shipped value must be agp.identity.enabled: true")
	}
	edit("values-fragments/agp-tools.yaml", "    enabled: false", "    enabled: true")
	edit("values-fragments/agp-tools.yaml", "    gateway:\n", fmt.Sprintf("    gateway:\n      image: %q\n", gwImage))
	edit("values-fragments/agp-tools.yaml", "      replicas: 2", "      replicas: 1")
	edit("values-fragments/agp-tools.yaml", "      ingressNamespaces: []", fmt.Sprintf("      ingressNamespaces: [%s]", n4NSA))
	edit("values-fragments/kill.yaml", "kill:\n  enabled: false", "kill:\n  enabled: true")
	edit("values-fragments/kill.yaml", `keyId: ""`, `keyId: "n2-real-spire-kill"`)
	edit("values-fragments/kill.yaml", `publicKeySecretName: ""`, `publicKeySecretName: "tool-gw-kill-public-key"`)
	// with kill on, control-api (the publisher) needs its signing-key Secret name to render.
	edit("values-fragments/kill.yaml", `signingKeySecretName: ""`, `signingKeySecretName: "kill-signing-key"`)
	return dst, changes
}

// tgFetchSVIDWithKey fetches the pod's X.509-SVID and private key through `spire-agent api fetch
// x509 -output json` (x509_svid: the DER chain, x509_svid_key: the PKCS#8 DER key, both base64).
func tgFetchSVIDWithKey(f *n4Fixture, ns, pod string) (*x509svid.SVID, error) {
	out, err := f.k.try(nil, "kubectl", "--context", f.k.kctx, "-n", ns, "exec", pod, "--", "/opt/spire/bin/spire-agent", "api", "fetch", "x509",
		"-socketPath", n4Socket, "-timeout", "5s", "-output", "json")
	if err != nil {
		return nil, fmt.Errorf("%v: %s", err, strings.TrimSpace(out))
	}
	start := strings.Index(out, "{")
	if start < 0 {
		return nil, fmt.Errorf("no JSON: %s", out)
	}
	var doc struct {
		SVIDs []struct {
			X509SVID    string `json:"x509_svid"`
			X509SVIDKey string `json:"x509_svid_key"`
		} `json:"svids"`
	}
	if err := json.Unmarshal([]byte(out[start:]), &doc); err != nil {
		return nil, fmt.Errorf("fetch json: %v", err)
	}
	if len(doc.SVIDs) != 1 {
		return nil, fmt.Errorf("want exactly one SVID, got %d", len(doc.SVIDs))
	}
	if doc.SVIDs[0].X509SVIDKey == "" {
		return nil, fmt.Errorf("api fetch x509 -output json omitted x509_svid_key")
	}
	certs, err := base64.StdEncoding.DecodeString(doc.SVIDs[0].X509SVID)
	if err != nil {
		return nil, err
	}
	key, err := base64.StdEncoding.DecodeString(doc.SVIDs[0].X509SVIDKey)
	if err != nil {
		return nil, err
	}
	return x509svid.ParseRaw(certs, key)
}

// tgSpireBundle is the SPIRE server's current X.509 bundle for the trust domain.
func tgSpireBundle(t *testing.T, f *n4Fixture) *x509bundle.Bundle {
	t.Helper()
	out := f.k.kubectl(nil, "-n", n4Namespace, "exec", "spire-server-0", "-c", "spire-server", "--",
		"/opt/spire/bin/spire-server", "bundle", "show", "-socketPath", "/tmp/spire-server/private/api.sock", "-format", "pem")
	b, err := x509bundle.Parse(f.td, []byte(out))
	if err != nil {
		t.Fatalf("spire bundle: %v", err)
	}
	return b
}

// tgIdentityCall GETs the identity route over mTLS: the client presents its SVID, the server SVID must
// carry the server id and chain to trust. A handshake failure is the error.
func tgIdentityCall(gateway string, client *x509svid.SVID, trust *x509bundle.Bundle, server spiffeid.ID) (int, string, error) {
	cfg := tlsconfig.MTLSClientConfig(client, trust, tlsconfig.AuthorizeID(server))
	hc := &http.Client{Timeout: 15 * time.Second, Transport: &http.Transport{TLSClientConfig: cfg, DisableKeepAlives: true}}
	resp, err := hc.Get(gateway + toolGwIdentityPath)
	if err != nil {
		return 0, "", err
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, string(body), nil
}

// tgValuesImages returns the postgres and valkey image pins from the chart's values.yaml.
func tgValuesImages(t *testing.T, root string) map[string]string {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(root, "deploy/helm/platform/values.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	var doc map[string]any
	if err := yaml.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	out := map[string]string{}
	for _, store := range []string{"postgres", "valkey"} {
		m, _ := doc[store].(map[string]any)
		image, _ := m["image"].(string)
		if !strings.Contains(image, "@sha256:") {
			t.Fatalf("values.yaml %s.image is not digest-pinned: %q", store, image)
		}
		out[store] = image
	}
	return out
}

func tgDepsManifest(pgImage, valkeyImage, pgPassword, valkeyPassword string) string {
	return fmt.Sprintf(`apiVersion: apps/v1
kind: Deployment
metadata: {name: postgres}
spec:
  selector: {matchLabels: {app: postgres}}
  template:
    metadata: {labels: {app: postgres}}
    spec:
      containers:
        - name: postgres
          image: %q
          env:
            - {name: POSTGRES_PASSWORD, value: %q}
          ports: [{containerPort: 5432}]
          readinessProbe:
            exec: {command: ["pg_isready", "-U", "postgres"]}
            periodSeconds: 2
---
apiVersion: v1
kind: Service
metadata: {name: postgres}
spec:
  selector: {app: postgres}
  ports: [{port: 5432}]
---
apiVersion: apps/v1
kind: Deployment
metadata: {name: valkey}
spec:
  selector: {matchLabels: {app: valkey}}
  template:
    metadata: {labels: {app: valkey}}
    spec:
      containers:
        - name: valkey
          image: %q
          args: ["valkey-server", "--requirepass", %q]
          ports: [{containerPort: 6379}]
---
apiVersion: v1
kind: Service
metadata: {name: valkey}
spec:
  selector: {app: valkey}
  ports: [{port: 6379}]
`, pgImage, pgPassword, valkeyImage, valkeyPassword)
}

// tgChartCopy copies the platform chart, switches the pack's fragments on and replaces only the
// SPIRE server objects and agent with the fake Workload API DaemonSet (spec §Integration).
func tgChartCopy(t *testing.T, root, scratch, gwImage, fakeImage, td, serverID string, rep *toolGwReport) string {
	t.Helper()
	dst := filepath.Join(scratch, "chart", "platform")
	if err := os.CopyFS(dst, os.DirFS(filepath.Join(root, "deploy/helm/platform"))); err != nil {
		t.Fatalf("copy chart: %v", err)
	}
	edit := func(rel, old, new string) {
		t.Helper()
		p := filepath.Join(dst, rel)
		raw, err := os.ReadFile(p)
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(string(raw), old) {
			t.Fatalf("%s: %q not found", rel, old)
		}
		if err := os.WriteFile(p, []byte(strings.Replace(string(raw), old, new, 1)), 0o644); err != nil {
			t.Fatal(err)
		}
		rep.CopyChanges = append(rep.CopyChanges, fmt.Sprintf("%s: %q -> %q", rel, strings.TrimSpace(old), strings.TrimSpace(new)))
	}
	edit("values-fragments/agp-tools.yaml", "    enabled: false", "    enabled: true")
	edit("values-fragments/agp-tools.yaml", "    gateway:\n", fmt.Sprintf("    gateway:\n      image: %q\n", gwImage))
	edit("values-fragments/agp-tools.yaml", "      replicas: 2", "      replicas: 1")
	edit("values-fragments/agp-tools.yaml", "      ingressNamespaces: []", fmt.Sprintf("      ingressNamespaces: [%s]", toolGwAgentNS))
	tgIdentityOn(t, dst, edit)
	edit("values-fragments/kill.yaml", "kill:\n  enabled: false", "kill:\n  enabled: true")
	edit("values-fragments/kill.yaml", `keyId: ""`, `keyId: "n2-kind-kill"`)
	edit("values-fragments/kill.yaml", `publicKeySecretName: ""`, `publicKeySecretName: "tool-gw-kill-public-key"`)
	// with kill on, control-api (the publisher) needs its signing-key Secret name to render.
	edit("values-fragments/kill.yaml", `signingKeySecretName: ""`, `signingKeySecretName: "kill-signing-key"`)

	// spire-server.yaml: keep the shared helper defines byte-for-byte, replace the objects.
	serverPath := filepath.Join(dst, "templates", "spire-server.yaml")
	raw, err := os.ReadFile(serverPath)
	if err != nil {
		t.Fatal(err)
	}
	cut := strings.Index(string(raw), spireDefinesEnd)
	if cut < 0 {
		t.Fatal("spire-server.yaml: helper defines end marker not found")
	}
	fake := fmt.Sprintf(`
{{- /* TEST ONLY (TestPlatformToolGwKind): fake Workload API replacing the SPIRE server and agent. */ -}}
{{- if eq (include "platform.spire.enabled" .) "true" }}
apiVersion: apps/v1
kind: DaemonSet
metadata:
  name: fakewapi
spec:
  selector:
    matchLabels: {app: fakewapi}
  template:
    metadata:
      labels: {app: fakewapi}
    spec:
      automountServiceAccountToken: false
      containers:
        - name: fakewapi
          image: %q
          imagePullPolicy: IfNotPresent
          args: ["-trust-domain", %q, "-svid-id", %q, "-jwt-bundles=false"]
          securityContext:
            runAsUser: 0
            readOnlyRootFilesystem: true
            allowPrivilegeEscalation: false
            capabilities: {drop: [ALL]}
          volumeMounts:
            - {name: sockets, mountPath: /run/spire/agent-sockets}
            - {name: svid, mountPath: /etc/fakewapi, readOnly: true}
      volumes:
        - name: sockets
          hostPath: {path: /run/spire/agent-sockets, type: DirectoryOrCreate}
        - name: svid
          secret: {secretName: fakewapi-svid}
{{- end }}
`, fakeImage, td, serverID)
	// platform.spire.controllerManager is defined after the marker and used by other
	// templates. This test runs a fake Workload API and no spire-controller-manager, so the define is
	// kept as a stub that renders nothing: spire-controller-manager-rbac.yaml and its validating
	// webhook (which would refuse the ClusterSPIFFEID objects with no webhook server) stay off.
	kept := "\n{{- define \"platform.spire.controllerManager\" -}}{{- end }}"
	if err := os.WriteFile(serverPath, []byte(string(raw[:cut+len(spireDefinesEnd)])+kept+fake), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dst, "templates", "spire-agent.yaml"), []byte("{{- /* TEST ONLY: replaced by the fakewapi DaemonSet in spire-server.yaml */ -}}\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	rep.ReplacedFiles = []string{"templates/spire-server.yaml (objects replaced by the fakewapi DaemonSet; helper defines kept byte-for-byte)",
		"templates/spire-agent.yaml (emptied)"}
	return dst
}
