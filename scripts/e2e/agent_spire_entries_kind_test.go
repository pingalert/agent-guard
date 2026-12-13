//go:build integration

package e2e

// (N4) kind integration test: the agent ClusterSPIFFEID writer against a real
// SPIRE 1.15.3 server and agent plus the pinned spire-controller-manager 0.7.0 sidecar, all as the
// platform chart renders them.
//
// One uniquely named kind cluster (pinned node image, deleted by exact name) serves the plan's
// four tests and the admission-policy test, which run in source order:
//
//   - Chart. A copy of the platform chart with exactly one change, agp.identity.enabled true, is
//     rendered for staging (namespace platform-staging, temporal on with a render-only worker
//     image, the ClusterSPIFFEID API declared). Only the N4/SPIRE templates are applied:
//     spire-server.yaml (server + controller sidecar + webhook Service), spire-agent.yaml,
//     spire-controller-manager-rbac.yaml, agent-spire-entries-rbac.yaml (writer ClusterRole and
//     the ValidatingAdmissionPolicy), spire-entries.yaml (platform objects) and
//     the worker-temporal ServiceAccount; the CRD comes from deploy/helm/platform/crds. Images are
//     the pinned digests, pulled by the node.
//   - Writer. governance/spireentries' Reconciler runs in the test process with its real
//     KubeClient against the kind API server, authenticated as the worker-temporal ServiceAccount
//     (a TokenRequest token), so the ClusterRole and the admission policy are the ones exercised.
//     The agent registry is an in-memory fixture (the Postgres registry read is covered by the
//     governance tests); the reconcile itself is the production code.
//   - Workloads. Probe pods run the pinned spire-agent image's `api watch`/`api fetch` against the
//     node's Workload API socket. An X.509-SVID they obtain is verified with the Tool Gateway's
//     wim verifier (staging policy, trust domain and issuer from the chart fragment, the SPIRE
//     server's bundle).
//
// AGENT_SPIRE_ENTRIES_KIND_REPORT=<path> writes the run's report as JSON.

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/pingalert/agent-guard/internal/modules/governance/spireentries"
	"github.com/pingalert/agent-guard/internal/shared/wim"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/spiffe/go-spiffe/v2/bundle/spiffebundle"
	"github.com/spiffe/go-spiffe/v2/spiffeid"
	"gopkg.in/yaml.v3"
)

const (
	n4Namespace = "platform-staging"
	n4TenantA   = "01999999-0000-7000-8000-00000000a401"
	n4TenantB   = "01999999-0000-7000-8000-00000000b401"
	n4AgentA1   = "01999999-0000-7000-8000-00000000a411"
	n4AgentA2   = "01999999-0000-7000-8000-00000000a412"
	n4AgentB1   = "01999999-0000-7000-8000-00000000b411"
	n4NSA       = "n4-tenant-a"
	n4NSB       = "n4-tenant-b"
	n4Socket    = "/run/spire/agent-sockets/spire-agent.sock"
	n4CRDName   = "clusterspiffeids.spire.spiffe.io"
)

// n4Report is the evidence report of one run.
type n4Report struct {
	Cluster        string            `json:"cluster"`
	NodeImage      string            `json:"node_image"`
	TrustDomain    string            `json:"trust_domain"`
	APIServerCIDRs []string          `json:"api_server_cidrs"`
	Images         map[string]string `json:"images"`
	CopyChanges    []string          `json:"chart_copy_changes"`
	Applied        []string          `json:"applied_objects"`
	Assertions     map[string]string `json:"assertions"`
	WriterTicks    []string          `json:"writer_ticks"`
	SpireEntries   map[string]int    `json:"spire_entries_by_spiffe_id"`
	// WebhookIngressFromCIDROnly: the applied SPIRE server NetworkPolicy admits 9443 only from the
	// declared API server CIDR; the policy tests then pass through that webhook.
	WebhookIngressFromCIDROnly bool `json:"webhook_ingress_from_cidr_only"`
	mu                         sync.Mutex
}

func (r *n4Report) assert(name, result string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.Assertions[name] = result
}

// n4Fixture is the shared cluster.
type n4Fixture struct {
	k        *tgKind
	root     string
	td       spiffeid.TrustDomain
	issuer   string
	images   map[string]string
	registry *n4Registry
	writer   *spireentries.Reconciler
	server   string
	caPEM    []byte
	token    string
	rep      *n4Report
	failed   bool
}

var (
	n4Once    sync.Once
	n4Shared  *n4Fixture
	n4SetupOK bool
	n4Cleanup []func()
)

// n4Registry is the in-memory agent registry fixture (tenant -> active agents).
type n4Registry struct {
	mu     sync.Mutex
	agents map[string][]string
}

func (r *n4Registry) ActiveAgents(_ context.Context, tenant string) ([]spireentries.AgentRef, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	var out []spireentries.AgentRef
	for _, a := range r.agents[tenant] {
		out = append(out, spireentries.AgentRef{TenantID: tenant, AgentID: a})
	}
	return out, nil
}

func (r *n4Registry) set(tenant string, agents ...string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.agents[tenant] = agents
}

func TestMain(m *testing.M) {
	code := m.Run()
	for i := len(n4Cleanup) - 1; i >= 0; i-- {
		n4Cleanup[i]()
	}
	if n4Shared != nil {
		if path := os.Getenv("AGENT_SPIRE_ENTRIES_KIND_REPORT"); path != "" {
			if n4Shared.failed || code != 0 {
				n4Shared.rep.Assertions["result"] = "failed"
			} else {
				n4Shared.rep.Assertions["result"] = "passed"
			}
			b, _ := json.MarshalIndent(n4Shared.rep, "", "  ")
			_ = os.WriteFile(path, append(b, '\n'), 0o644)
		}
	}
	os.Exit(code)
}

// n4Cluster returns the shared cluster, creating it on first use. A test that finds setup failed
// fails too (never skips).
func n4Cluster(t *testing.T) *n4Fixture {
	t.Helper()
	// Checked by every test, before the shared setup: the first test to skip must not leave the rest to fail on a setup that never ran.
	requireKindTools(t, "kind", "kubectl", "helm", "docker")
	n4Once.Do(func() { n4Shared = n4Setup(t) })
	if !n4SetupOK {
		t.Fatal("agent SPIRE entries kind cluster setup failed (see the first test's log)")
	}
	n4Shared.k.t = t
	t.Cleanup(func() {
		if t.Failed() {
			n4Shared.failed = true
		}
	})
	return n4Shared
}

func n4Setup(t *testing.T) *n4Fixture {
	requireKindTools(t, "kind", "kubectl", "helm", "docker")
	root := tgRoot(t)
	ctx, cancel := context.WithTimeout(context.Background(), 40*time.Minute)
	n4Cleanup = append(n4Cleanup, cancel)
	scratch, err := os.MkdirTemp("", "n4-kind-")
	if err != nil {
		t.Fatal(err)
	}
	n4Cleanup = append(n4Cleanup, func() { _ = os.RemoveAll(scratch) })
	k := &tgKind{t: t, ctx: ctx, name: "n4-entries-" + tgRandom(t), scratch: scratch}
	k.kctx = "kind-" + k.name
	f := &n4Fixture{k: k, root: root, registry: &n4Registry{agents: map[string][]string{}},
		rep: &n4Report{Cluster: k.name, NodeImage: toolGwKindNodeImage, Images: map[string]string{}, Assertions: map[string]string{},
			SpireEntries: map[string]int{}}}
	f.td = tgTrustDomain(t, root)
	f.rep.TrustDomain = f.td.Name()
	f.issuer, f.images = n4Fragment(t, root)
	f.rep.Images = f.images

	n4Cleanup = append(n4Cleanup, func() {
		cleanup, done := context.WithTimeout(context.Background(), 3*time.Minute)
		defer done()
		_ = exec.CommandContext(cleanup, "kind", "delete", "cluster", "--name", k.name).Run()
	})
	k.run(nil, "kind", "create", "cluster", "--name", k.name, "--image", toolGwKindNodeImage, "--wait", "180s")
	n4Cleanup = append(n4Cleanup, func() { n4Diagnostics(f) })

	for _, ns := range []string{n4Namespace, n4NSA, n4NSB} {
		k.kubectl(nil, "create", "namespace", ns)
	}
	k.kubectl(nil, "create", "-f", filepath.Join(root, "deploy/helm/platform/crds/spire.spiffe.io_clusterspiffeids.yaml"))
	k.kubectl(nil, "wait", "--for", "condition=established", "crd/"+n4CRDName, "--timeout", "60s")

	// the API server CIDR is the control-plane node's address (the API server runs
	// on the node's host network and calls the webhook from it).
	nodeIP := strings.TrimSpace(k.kubectl(nil, "get", "nodes", "-o", `jsonpath={.items[0].status.addresses[?(@.type=="InternalIP")].address}`))
	if !regexp.MustCompile(`^[0-9]{1,3}(\.[0-9]{1,3}){3}$`).MatchString(nodeIP) {
		t.Fatalf("node InternalIP %q", nodeIP)
	}
	f.rep.APIServerCIDRs = []string{nodeIP + "/32"}
	docs, changes := n4Render(t, k, root, nodeIP+"/32")
	f.rep.CopyChanges = changes
	var entries []map[string]any
	var rest []map[string]any
	for _, d := range docs {
		meta, _ := d["metadata"].(map[string]any)
		f.rep.Applied = append(f.rep.Applied, fmt.Sprintf("%v/%v", d["kind"], meta["name"]))
		if d["kind"] == "ClusterSPIFFEID" {
			entries = append(entries, d)
		} else {
			rest = append(rest, d)
		}
	}
	sort.Strings(f.rep.Applied)
	for _, d := range rest {
		meta, _ := d["metadata"].(map[string]any)
		if d["kind"] == "NetworkPolicy" && meta["name"] == "spire-server" {
			raw, _ := json.Marshal(d["spec"])
			if !strings.Contains(string(raw), `{"from":[{"ipBlock":{"cidr":"`+nodeIP+`/32"}}],"ports":[{"port":9443,"protocol":"TCP"}]}`) {
				t.Fatalf("spire-server NetworkPolicy does not admit 9443 only from %s/32: %s", nodeIP, raw)
			}
			f.rep.WebhookIngressFromCIDROnly = true
		}
	}
	if !f.rep.WebhookIngressFromCIDROnly {
		t.Fatal("spire-server NetworkPolicy not rendered")
	}
	k.kubectl(n4YAML(t, rest), "apply", "--server-side", "-n", n4Namespace, "-f", "-")
	k.kubectl(nil, "-n", n4Namespace, "rollout", "status", "statefulset/spire-server", "--timeout", "420s")
	k.kubectl(nil, "-n", n4Namespace, "rollout", "status", "daemonset/spire-agent", "--timeout", "420s")
	// The webhook is live once the controller is Ready; platform objects go in
	// through it.
	tgWaitFor(t, 3*time.Minute, "platform ClusterSPIFFEIDs admitted", func() (bool, string) {
		out, err := k.try(n4YAML(t, entries), "kubectl", "--context", k.kctx, "apply", "--server-side", "-f", "-")
		return err == nil, out
	})

	// The writer's identity: the worker-temporal ServiceAccount (TokenRequest, 1h).
	f.token = strings.TrimSpace(k.kubectl(nil, "-n", n4Namespace, "create", "token", "worker-temporal", "--duration", "3600s"))
	tokenFile := filepath.Join(scratch, "token")
	if err := os.WriteFile(tokenFile, []byte(f.token), 0o600); err != nil {
		t.Fatal(err)
	}
	f.server = strings.TrimSpace(k.kubectl(nil, "config", "view", "--raw", "--minify", "-o", "jsonpath={.clusters[0].cluster.server}"))
	caB64 := strings.TrimSpace(k.kubectl(nil, "config", "view", "--raw", "--minify", "-o", "jsonpath={.clusters[0].cluster.certificate-authority-data}"))
	if f.caPEM, err = base64.StdEncoding.DecodeString(caB64); err != nil {
		t.Fatal(err)
	}
	client, err := spireentries.NewKubeClient(f.server, f.caPEM, tokenFile)
	if err != nil {
		t.Fatal(err)
	}
	cfg := spireentries.Config{ReleaseNamespace: n4Namespace}
	nsMap, err := spireentries.ParseNamespaceMap([]byte(`{"`+n4TenantA+`":"`+n4NSA+`","`+n4TenantB+`":"`+n4NSB+`"}`), cfg)
	if err != nil {
		t.Fatal(err)
	}
	f.writer = &spireentries.Reconciler{Registry: f.registry, Store: client, Namespaces: nsMap, Config: cfg,
		Metrics: spireentries.NewMetrics(prometheus.NewRegistry())}
	n4SetupOK = true
	return f
}

// n4Fragment reads the JWT issuer and the image pins from the chart fragment.
func n4Fragment(t *testing.T, root string) (string, map[string]string) {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(root, "deploy/helm/platform/values-fragments/spire.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	var doc struct {
		Agp struct {
			Identity struct {
				Spire struct {
					JWTIssuer   string `yaml:"jwtIssuer"`
					ServerImage string `yaml:"serverImage"`
					AgentImage  string `yaml:"agentImage"`
					CM          struct {
						Image string `yaml:"image"`
					} `yaml:"controllerManager"`
				} `yaml:"spire"`
			} `yaml:"identity"`
		} `yaml:"agp"`
	}
	if err := yaml.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	s := doc.Agp.Identity.Spire
	return s.JWTIssuer, map[string]string{"spire-server": s.ServerImage, "spire-agent": s.AgentImage, "spire-controller-manager": s.CM.Image}
}

// n4Render renders the identity-on chart copy and returns the documents to apply.
func n4Render(t *testing.T, k *tgKind, root, apiCIDR string) ([]map[string]any, []string) {
	t.Helper()
	chart := filepath.Join(k.scratch, "platform")
	k.run(nil, "cp", "-R", filepath.Join(root, "deploy/helm/platform"), chart)
	identity := filepath.Join(chart, "values-fragments/agp-identity.yaml")
	raw, err := os.ReadFile(identity)
	if err != nil {
		t.Fatal(err)
	}
	// the shipped fragment is identity-on, so the flip is idempotent: flip one false,
	// or require exactly one true.
	re := regexp.MustCompile(`(?m)^    enabled: false$`)
	var changes []string
	if re.Match(raw) {
		if err := os.WriteFile(identity, re.ReplaceAll(raw, []byte("    enabled: true")), 0o644); err != nil {
			t.Fatal(err)
		}
		changes = []string{"values-fragments/agp-identity.yaml agp.identity.enabled false -> true"}
	} else if len(regexp.MustCompile(`(?m)^    enabled: true$`).FindAll(raw, -1)) != 1 {
		t.Fatal("agp-identity.yaml: expected exactly one agp.identity.enabled value")
	}
	args := []string{"helm", "template", "platform", chart, "-f", filepath.Join(chart, "values-staging.yaml"), "--namespace", n4Namespace,
		"--set", "modules.governance.enabled=true", "--set", "temporal.enabled=true",
		"--set", "temporal.worker.image=example.org/agent-guard/worker@sha256:" + strings.Repeat("a", 64),
		"--set", "temporal.external.host=temporal.example.internal",
		"--set", "temporal.worker.spireEntries.apiServerCIDRs={" + apiCIDR + "}",
		"--api-versions", "spire.spiffe.io/v1alpha1/ClusterSPIFFEID"}
	for _, tpl := range []string{"spire-server.yaml", "spire-agent.yaml", "spire-controller-manager-rbac.yaml", "agent-spire-entries-rbac.yaml", "spire-entries.yaml", "worker-temporal.yaml"} {
		args = append(args, "--show-only", "templates/"+tpl)
	}
	out := k.run(nil, args...)
	var docs []map[string]any
	dec := yaml.NewDecoder(strings.NewReader(out))
	for {
		var d map[string]any
		if err := dec.Decode(&d); err == io.EOF {
			break
		} else if err != nil {
			t.Fatal(err)
		}
		if d == nil {
			continue
		}
		meta, _ := d["metadata"].(map[string]any)
		// From worker-temporal.yaml only the ServiceAccount is applied: the worker has no image
		// yet (follow-up), so the writer runs in the test process under its identity.
		switch meta["name"] {
		case "worker-temporal", "worker-temporal-entitlements", "temporal-bootstrap":
			if d["kind"] != "ServiceAccount" {
				continue
			}
		}
		docs = append(docs, d)
	}
	return docs, changes
}

func n4YAML(t *testing.T, docs []map[string]any) []byte {
	t.Helper()
	var b strings.Builder
	for _, d := range docs {
		out, err := yaml.Marshal(d)
		if err != nil {
			t.Fatal(err)
		}
		b.WriteString("---\n")
		b.Write(out)
	}
	return []byte(b.String())
}

func n4Diagnostics(f *n4Fixture) {
	if !f.failed {
		return
	}
	diag, done := context.WithTimeout(context.Background(), 2*time.Minute)
	defer done()
	for _, args := range [][]string{
		{"get", "pods", "-A", "-o", "wide"},
		{"get", "clusterspiffeids", "-o", "yaml"},
		{"get", "events", "-A", "--sort-by=.lastTimestamp"},
		{"-n", n4Namespace, "logs", "spire-server-0", "-c", "spire-controller-manager", "--tail", "100"},
		{"-n", n4Namespace, "logs", "spire-server-0", "-c", "spire-server", "--tail", "60"},
		{"-n", n4Namespace, "logs", "-l", "app.kubernetes.io/name=spire-agent", "--tail", "60"},
	} {
		out, _ := exec.CommandContext(diag, "kubectl", append([]string{"--context", f.k.kctx}, args...)...).CombinedOutput()
		fmt.Fprintf(os.Stderr, "kubectl %s:\n%s\n", strings.Join(args, " "), out)
	}
}

// tick runs one writer reconcile and records it.
func (f *n4Fixture) tick(t *testing.T) spireentries.Result {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	res, err := f.writer.Tick(ctx)
	if err != nil {
		t.Fatalf("writer tick: %v", err)
	}
	f.rep.mu.Lock()
	f.rep.WriterTicks = append(f.rep.WriterTicks, fmt.Sprintf("created=%d updated=%d deleted=%d conflicts=%d errors=%d failed_tenants=%d",
		res.Created, res.Updated, res.Deleted, res.Conflicts, res.Errors, len(res.FailedTenants)))
	f.rep.mu.Unlock()
	if res.Errors != 0 || len(res.FailedTenants) != 0 {
		t.Fatalf("writer tick errors: %+v", res)
	}
	return res
}

// converge ticks until the writer has nothing left to do (at most 5 ticks) and returns the
// summed result. The controller writes status, which bumps resourceVersion, so a write may hit
// a 409 that the next tick converges (spec §4); totals, not single ticks, are asserted.
func (f *n4Fixture) converge(t *testing.T) spireentries.Result {
	t.Helper()
	var sum spireentries.Result
	for i := 0; i < 5; i++ {
		res := f.tick(t)
		sum.Created += res.Created
		sum.Updated += res.Updated
		sum.Deleted += res.Deleted
		sum.Conflicts += res.Conflicts
		if res.Conflicts == 0 {
			return sum
		}
		time.Sleep(2 * time.Second)
	}
	t.Fatalf("writer did not converge in 5 ticks: %+v", sum)
	return sum
}

// spireEntries lists the SPIRE server's entries: entry ID -> SPIFFE ID.
func (f *n4Fixture) spireEntries(t *testing.T) map[string]string {
	t.Helper()
	out := f.k.kubectl(nil, "-n", n4Namespace, "exec", "spire-server-0", "-c", "spire-server", "--",
		"/opt/spire/bin/spire-server", "entry", "show", "-socketPath", "/tmp/spire-server/private/api.sock", "-output", "json")
	var doc struct {
		Entries []struct {
			ID       string `json:"id"`
			SPIFFEID struct {
				TrustDomain string `json:"trust_domain"`
				Path        string `json:"path"`
			} `json:"spiffe_id"`
		} `json:"entries"`
	}
	if err := json.Unmarshal([]byte(out), &doc); err != nil {
		t.Fatalf("entry show: %v\n%s", err, out)
	}
	m := map[string]string{}
	for _, e := range doc.Entries {
		m[e.ID] = "spiffe://" + e.SPIFFEID.TrustDomain + e.SPIFFEID.Path
	}
	return m
}

func (f *n4Fixture) countEntries(t *testing.T, spiffeID string) int {
	n := 0
	for _, id := range f.spireEntries(t) {
		if id == spiffeID {
			n++
		}
	}
	return n
}

func (f *n4Fixture) agentID(tenant, agent string) string {
	return "spiffe://" + f.td.Name() + "/tenant/" + tenant + "/agent/" + agent
}

// probe starts a pod running `spire-agent api watch` against the node socket.
func (f *n4Fixture) probe(t *testing.T, ns, name, serviceAccount string, labels map[string]string) {
	t.Helper()
	if serviceAccount != "default" {
		if _, err := f.k.try(nil, "kubectl", "--context", f.k.kctx, "-n", ns, "get", "serviceaccount", serviceAccount); err != nil {
			f.k.kubectl(nil, "-n", ns, "create", "serviceaccount", serviceAccount)
		}
	}
	var lbl strings.Builder
	for k, v := range labels {
		fmt.Fprintf(&lbl, "    %s: %q\n", k, v)
	}
	manifest := fmt.Sprintf(`apiVersion: v1
kind: Pod
metadata:
  name: %s
  namespace: %s
  labels:
    app.kubernetes.io/name: n4-probe
%sspec:
  serviceAccountName: %s
  restartPolicy: Never
  securityContext: {runAsNonRoot: true, runAsUser: 1000, seccompProfile: {type: RuntimeDefault}}
  containers:
    - name: probe
      image: %q
      command: ["/opt/spire/bin/spire-agent", "api", "watch", "-socketPath", %q]
      securityContext: {allowPrivilegeEscalation: false, readOnlyRootFilesystem: true, capabilities: {drop: ["ALL"]}}
      volumeMounts: [{name: sockets, mountPath: /run/spire/agent-sockets, readOnly: true}]
  volumes: [{name: sockets, hostPath: {path: /run/spire/agent-sockets, type: Directory}}]
`, name, ns, lbl.String(), serviceAccount, f.images["spire-agent"], n4Socket)
	f.k.kubectl([]byte(manifest), "apply", "-f", "-")
	f.k.kubectl(nil, "-n", ns, "wait", "--for=condition=Ready", "pod/"+name, "--timeout", "180s")
}

// fetch runs `api fetch x509` in a probe pod; it returns the certificate chain or an error.
func (f *n4Fixture) fetch(ns, pod string) ([]*x509.Certificate, error) {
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
			X509SVID string `json:"x509_svid"`
		} `json:"svids"`
	}
	if err := json.Unmarshal([]byte(out[start:]), &doc); err != nil {
		return nil, fmt.Errorf("fetch json: %v", err)
	}
	if len(doc.SVIDs) != 1 {
		return nil, fmt.Errorf("want exactly one SVID, got %d", len(doc.SVIDs))
	}
	der, err := base64.StdEncoding.DecodeString(doc.SVIDs[0].X509SVID)
	if err != nil {
		return nil, err
	}
	return x509.ParseCertificates(der)
}

// verifier is the Tool Gateway's wim verifier over the SPIRE server's current bundle.
func (f *n4Fixture) verifier(t *testing.T) *wim.Verifier {
	t.Helper()
	out := f.k.kubectl(nil, "-n", n4Namespace, "exec", "spire-server-0", "-c", "spire-server", "--",
		"/opt/spire/bin/spire-server", "bundle", "show", "-socketPath", "/tmp/spire-server/private/api.sock", "-format", "spiffe")
	b, err := spiffebundle.Parse(f.td, []byte(out))
	if err != nil {
		t.Fatalf("bundle: %v", err)
	}
	v, err := wim.NewVerifier(wim.Policy{Environment: "staging", TrustDomain: f.td, Audience: "tool-gw", Issuer: f.issuer,
		MaxLifetime: wim.MaxTokenLifetime, ClockSkew: wim.MaxClockSkew}, b)
	if err != nil {
		t.Fatal(err)
	}
	return v
}

// noSVID asserts the pod never obtains an SVID during the window.
func (f *n4Fixture) noSVID(t *testing.T, ns, pod string, window time.Duration) {
	t.Helper()
	deadline := time.Now().Add(window)
	for time.Now().Before(deadline) {
		if chain, err := f.fetch(ns, pod); err == nil {
			t.Fatalf("%s/%s obtained an SVID: %v", ns, pod, chain[0].URIs)
		}
		time.Sleep(3 * time.Second)
	}
}

func TestControllerKeepsPlatformEntries(t *testing.T) {
	f := n4Cluster(t)
	// Stand-in platform pods so the controller materialises entries.
	f.probe(t, n4Namespace, "n4-stand-in-tool-gw", "tool-gw", map[string]string{"app": "tool-gw"})
	f.probe(t, n4Namespace, "n4-stand-in-worker", "worker-temporal", map[string]string{"app": "worker-temporal"})
	toolGw := "spiffe://" + f.td.Name() + "/ns/" + n4Namespace + "/sa/tool-gw"
	worker := "spiffe://" + f.td.Name() + "/ns/" + n4Namespace + "/sa/worker-temporal"
	tgWaitFor(t, 3*time.Minute, "platform entries", func() (bool, string) {
		return f.countEntries(t, toolGw) == 1 && f.countEntries(t, worker) == 1, fmt.Sprint(f.spireEntries(t))
	})
	// A hand-made entry without the agent-guard. prefix.
	handmade := "spiffe://" + f.td.Name() + "/n4-handmade-" + tgRandom(t)
	out := f.k.kubectl(nil, "-n", n4Namespace, "exec", "spire-server-0", "-c", "spire-server", "--", "/opt/spire/bin/spire-server", "entry", "create",
		"-socketPath", "/tmp/spire-server/private/api.sock", "-spiffeID", handmade, "-parentID", "spiffe://"+f.td.Name()+"/spire/server",
		"-selector", "unix:uid:4242")
	if !strings.Contains(out, handmade) {
		t.Fatalf("hand-made entry not created: %s", out)
	}
	// Agent objects come and go through the writer; the controller reconciles at least twice.
	f.registry.set(n4TenantA, n4AgentA1, n4AgentA2)
	f.registry.set(n4TenantB, n4AgentB1)
	if res := f.converge(t); res.Created != 3 {
		t.Fatalf("writer created %d objects, want 3", res.Created)
	}
	time.Sleep(25 * time.Second)
	f.registry.set(n4TenantA, n4AgentA1)
	if res := f.converge(t); res.Deleted != 1 {
		t.Fatalf("writer deleted %d objects, want 1", res.Deleted)
	}
	time.Sleep(25 * time.Second)
	entries := f.spireEntries(t)
	var handmadeKept bool
	for id, sid := range entries {
		switch sid {
		case toolGw, worker:
			if !strings.HasPrefix(id, "agent-guard.") {
				t.Fatalf("platform entry %s has no agent-guard. prefix: %s", sid, id)
			}
		case handmade:
			handmadeKept = !strings.HasPrefix(id, "agent-guard.")
		}
	}
	if f.countEntries(t, toolGw) != 1 || f.countEntries(t, worker) != 1 || !handmadeKept {
		t.Fatalf("controller did not keep the platform entries and the unprefixed entry: %v", entries)
	}
	for _, sid := range entries {
		f.rep.SpireEntries[sid]++
	}
	f.rep.assert("controller_keeps_platform_entries", "pass")
	f.rep.assert("controller_keeps_unprefixed_entry", "pass")
}

func TestAgentObtainsAcceptedSVID(t *testing.T) {
	f := n4Cluster(t)
	f.registry.set(n4TenantA, n4AgentA1)
	f.registry.set(n4TenantB, n4AgentB1)
	f.converge(t)
	f.probe(t, n4NSA, "n4-agent-a1", "agent-"+n4AgentA1, map[string]string{"agentguard.pingalert.io/agent-id": n4AgentA1})
	f.probe(t, n4NSB, "n4-agent-b1", "agent-"+n4AgentB1, map[string]string{"agentguard.pingalert.io/agent-id": n4AgentB1})
	for _, c := range []struct{ ns, pod, tenant, agent string }{{n4NSA, "n4-agent-a1", n4TenantA, n4AgentA1}, {n4NSB, "n4-agent-b1", n4TenantB, n4AgentB1}} {
		var chain []*x509.Certificate
		tgWaitFor(t, 3*time.Minute, c.pod+" SVID", func() (bool, string) {
			var err error
			chain, err = f.fetch(c.ns, c.pod)
			return err == nil, fmt.Sprint(err)
		})
		if len(chain[0].URIs) != 1 || chain[0].URIs[0].String() != f.agentID(c.tenant, c.agent) {
			t.Fatalf("%s: SVID %v, want exactly %s", c.pod, chain[0].URIs, f.agentID(c.tenant, c.agent))
		}
		id, err := f.verifier(t).VerifyX509(chain)
		if err != nil {
			t.Fatalf("%s: the Tool Gateway verifier rejects the SVID: %v", c.pod, err)
		}
		if id.Workload.TenantID != c.tenant || id.Workload.AgentID != c.agent {
			t.Fatalf("%s: verified as %+v", c.pod, id.Workload)
		}
		if life := chain[0].NotAfter.Sub(chain[0].NotBefore); life > 610*time.Second {
			t.Fatalf("%s: X.509-SVID lifetime %s exceeds the 600s TTL", c.pod, life)
		}
	}
	f.rep.assert("agent_obtains_own_svid", "pass")
	f.rep.assert("tool_gw_verifier_accepts", "pass")
}

func TestOtherTenantNamespaceGetsNoSVID(t *testing.T) {
	f := n4Cluster(t)
	// Forged: tenant B's namespace, agent A1's label and a same-named ServiceAccount.
	f.probe(t, n4NSB, "n4-forged-a1", "agent-"+n4AgentA1, map[string]string{"agentguard.pingalert.io/agent-id": n4AgentA1})
	// Right namespace and label, wrong ServiceAccount.
	f.probe(t, n4NSA, "n4-wrong-sa", "default", map[string]string{"agentguard.pingalert.io/agent-id": n4AgentA1})
	// Right namespace and ServiceAccount, another tenant's agent label.
	f.probe(t, n4NSA, "n4-other-label", "agent-"+n4AgentA1, map[string]string{"agentguard.pingalert.io/agent-id": n4AgentB1})
	// Positive control: A1's real pod still has its SVID, so entries are synced.
	if _, err := f.fetch(n4NSA, "n4-agent-a1"); err != nil {
		t.Fatalf("positive control lost its SVID: %v", err)
	}
	for _, c := range [][2]string{{n4NSB, "n4-forged-a1"}, {n4NSA, "n4-wrong-sa"}, {n4NSA, "n4-other-label"}} {
		f.noSVID(t, c[0], c[1], 40*time.Second)
	}
	f.rep.assert("other_tenant_namespace_no_svid", "pass")
	f.rep.assert("wrong_service_account_no_svid", "pass")
	f.rep.assert("other_agent_label_no_svid", "pass")
}

func TestAgentSpireEntriesAdmissionPolicy(t *testing.T) {
	f := n4Cluster(t)
	// Drift as cluster-admin (not the writer): the writer repairs it through the policy.
	f.k.kubectl(nil, "patch", "clusterspiffeid", spireentries.NamePrefix+n4AgentA1, "--type", "merge", "-p", `{"spec":{"ttl":"3600s"}}`)
	if res := f.converge(t); res.Updated != 1 {
		t.Fatalf("drift not repaired: %+v", res)
	}
	f.rep.assert("writer_update_allowed", "pass")

	httpc := &http.Client{Timeout: 15 * time.Second, Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: n4Pool(t, f.caPEM), MinVersion: tls.VersionTLS12}}}
	call := func(method, path, body string) (int, string) {
		req, err := http.NewRequest(method, f.server+"/apis/spire.spiffe.io/v1alpha1/clusterspiffeids"+path, strings.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Authorization", "Bearer "+f.token)
		req.Header.Set("Content-Type", "application/json")
		resp, err := httpc.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(resp.Body)
		return resp.StatusCode, string(b)
	}
	agent := "01999999-0000-7000-8000-00000000a4ff"
	obj := func(name string, labels map[string]string, mutate func(map[string]any)) string {
		spec := map[string]any{
			"className":                 "agent-guard",
			"spiffeIDTemplate":          "spiffe://{{ .TrustDomain }}/tenant/" + n4TenantA + "/agent/" + agent,
			"namespaceSelector":         map[string]any{"matchLabels": map[string]string{"kubernetes.io/metadata.name": n4NSA}},
			"podSelector":               map[string]any{"matchLabels": map[string]string{"agentguard.pingalert.io/agent-id": agent}},
			"workloadSelectorTemplates": []string{"k8s:sa:agent-" + agent},
			"ttl":                       "600s", "jwtTtl": "300s",
		}
		if mutate != nil {
			mutate(spec)
		}
		b, _ := json.Marshal(map[string]any{"apiVersion": "spire.spiffe.io/v1alpha1", "kind": "ClusterSPIFFEID",
			"metadata": map[string]any{"name": name, "labels": labels}, "spec": spec})
		return string(b)
	}
	managed := map[string]string{spireentries.ManagedByLabel: spireentries.ManagedByValue, spireentries.TenantLabel: n4TenantA}
	policyDenied := func(name string, status int, body string) {
		t.Helper()
		if status != http.StatusForbidden || !strings.Contains(body, "ValidatingAdmissionPolicy") {
			t.Fatalf("%s: want a ValidatingAdmissionPolicy denial (403), got %d %s", name, status, body)
		}
		f.rep.assert("policy_denies_"+name, "pass")
	}
	// Allowed: a managed agent object of the §2 shape, created and deleted by the writer's identity.
	// The controller writes status (new resourceVersion), so the delete re-reads and retries on 409.
	createDelete := func(label string, mutate func(map[string]any)) {
		t.Helper()
		if status, body := call(http.MethodPost, "", obj(spireentries.NamePrefix+agent, managed, mutate)); status != http.StatusCreated {
			t.Fatalf("%s: policy denied a managed agent object: %d %s", label, status, body)
		}
		for i := 0; i < 5; i++ {
			var created struct {
				Metadata struct {
					ResourceVersion string `json:"resourceVersion"`
				} `json:"metadata"`
			}
			_, got := call(http.MethodGet, "/"+spireentries.NamePrefix+agent, "")
			_ = json.Unmarshal([]byte(got), &created)
			status, body := call(http.MethodDelete, "/"+spireentries.NamePrefix+agent, `{"preconditions":{"resourceVersion":"`+created.Metadata.ResourceVersion+`"}}`)
			switch status {
			case http.StatusOK:
				return
			case http.StatusConflict:
				time.Sleep(time.Second)
			default:
				t.Fatalf("%s: policy denied deleting a managed agent object: %d %s", label, status, body)
			}
		}
		t.Fatalf("%s: managed agent object not deleted after 5 attempts", label)
	}
	createDelete("section 2 shape", nil)
	// TTLs at the 900s cap are admitted.
	createDelete("ttl at the 900s cap", func(s map[string]any) { s["ttl"], s["jwtTtl"] = "900s", "15m" })
	f.rep.assert("policy_allows_ttl_at_cap", "pass")
	var body string
	f.rep.assert("writer_create_delete_allowed", "pass")

	// Denied: C2's platform objects stay unwritable by the writer.
	platform := "agent-guard-platform-tool-gw"
	status, raw := call(http.MethodGet, "/"+platform, "")
	if status != http.StatusOK {
		t.Fatalf("get platform object: %d %s", status, raw)
	}
	var pobj map[string]any
	if err := json.Unmarshal([]byte(raw), &pobj); err != nil {
		t.Fatal(err)
	}
	pobj["spec"].(map[string]any)["ttl"] = "900s"
	pb, _ := json.Marshal(pobj)
	status, body = call(http.MethodPut, "/"+platform, string(pb))
	policyDenied("update_platform_object", status, body)
	rv := pobj["metadata"].(map[string]any)["resourceVersion"].(string)
	status, body = call(http.MethodDelete, "/"+platform, `{"preconditions":{"resourceVersion":"`+rv+`"}}`)
	policyDenied("delete_platform_object", status, body)
	// Relabelling a platform object as managed is an update of an unmanaged object.
	pobj["metadata"].(map[string]any)["labels"] = map[string]any{spireentries.ManagedByLabel: spireentries.ManagedByValue}
	pb, _ = json.Marshal(pobj)
	status, body = call(http.MethodPut, "/"+platform, string(pb))
	policyDenied("relabel_platform_object", status, body)
	status, body = call(http.MethodPost, "", obj("agent-guard-platform-n4-evil", managed, nil))
	policyDenied("create_platform_name", status, body)
	status, body = call(http.MethodPost, "", obj(spireentries.NamePrefix+agent, map[string]string{spireentries.TenantLabel: n4TenantA}, nil))
	policyDenied("create_without_managed_label", status, body)
	status, body = call(http.MethodPost, "", obj(spireentries.NamePrefix+agent, managed, func(s map[string]any) {
		s["spiffeIDTemplate"] = "spiffe://{{ .TrustDomain }}/ns/" + n4Namespace + "/sa/tool-gw"
	}))
	policyDenied("create_platform_spiffe_id", status, body)
	status, body = call(http.MethodPost, "", obj(spireentries.NamePrefix+agent, managed, func(s map[string]any) {
		s["namespaceSelector"] = map[string]any{"matchLabels": map[string]string{"kubernetes.io/metadata.name": n4Namespace}}
	}))
	policyDenied("create_release_namespace", status, body)
	status, body = call(http.MethodPost, "", obj(spireentries.NamePrefix+agent, managed, func(s map[string]any) { s["admin"] = true }))
	policyDenied("create_admin", status, body)
	status, body = call(http.MethodPost, "", obj(spireentries.NamePrefix+agent, managed, func(s map[string]any) {
		s["workloadSelectorTemplates"] = []string{"k8s:sa:tool-gw"}
	}))
	policyDenied("create_other_service_account", status, body)
	// SVID lifetimes beyond the 900s cap, or zero, are denied, including on the
	// writer's own existing object.
	status, body = call(http.MethodPost, "", obj(spireentries.NamePrefix+agent, managed, func(s map[string]any) { s["ttl"] = "3600s" }))
	policyDenied("create_ttl_over_cap", status, body)
	status, body = call(http.MethodPost, "", obj(spireentries.NamePrefix+agent, managed, func(s map[string]any) { s["jwtTtl"] = "901s" }))
	policyDenied("create_jwt_ttl_over_cap", status, body)
	status, body = call(http.MethodPost, "", obj(spireentries.NamePrefix+agent, managed, func(s map[string]any) { s["ttl"] = "0s" }))
	policyDenied("create_ttl_zero", status, body)
	own := spireentries.NamePrefix + n4AgentA1
	for i := 0; i < 5; i++ {
		got, raw := call(http.MethodGet, "/"+own, "")
		if got != http.StatusOK {
			t.Fatalf("get own agent object: %d %s", got, raw)
		}
		var o map[string]any
		if err := json.Unmarshal([]byte(raw), &o); err != nil {
			t.Fatal(err)
		}
		o["spec"].(map[string]any)["ttl"] = "86400s"
		ob, _ := json.Marshal(o)
		if status, body = call(http.MethodPut, "/"+own, string(ob)); status != http.StatusConflict {
			break // a controller status write between GET and PUT is a 409, not the policy; retry
		}
		time.Sleep(time.Second)
	}
	policyDenied("update_own_ttl_over_cap", status, body)

	// The policy binds only the writer: cluster-admin may still edit the platform objects.
	f.k.kubectl(nil, "label", "clusterspiffeid", platform, "n4-admin-edit=ok")
	f.k.kubectl(nil, "label", "clusterspiffeid", platform, "n4-admin-edit-")
	f.rep.assert("admin_unaffected", "pass")
}

func TestRetiredAgentLosesSVID(t *testing.T) {
	f := n4Cluster(t)
	a1 := f.agentID(n4TenantA, n4AgentA1)
	if f.countEntries(t, a1) == 0 {
		t.Fatal("precondition: agent A1 has no SPIRE entry")
	}
	f.registry.set(n4TenantA) // A1 retired
	if res := f.converge(t); res.Deleted != 1 {
		t.Fatalf("writer deleted %d objects, want 1", res.Deleted)
	}
	if out, err := f.k.try(nil, "kubectl", "--context", f.k.kctx, "get", "clusterspiffeid", spireentries.NamePrefix+n4AgentA1); err == nil {
		t.Fatalf("retired agent's object still exists: %s", out)
	}
	tgWaitFor(t, 2*time.Minute, "A1 entries removed", func() (bool, string) {
		n := f.countEntries(t, a1)
		return n == 0, fmt.Sprintf("%d entries", n)
	})
	// A new pod with A1's ServiceAccount and label gets nothing.
	f.probe(t, n4NSA, "n4-agent-a1-after", "agent-"+n4AgentA1, map[string]string{"agentguard.pingalert.io/agent-id": n4AgentA1})
	f.noSVID(t, n4NSA, "n4-agent-a1-after", 40*time.Second)
	// B1 is unaffected.
	if _, err := f.fetch(n4NSB, "n4-agent-b1"); err != nil {
		t.Fatalf("B1 lost its SVID when A1 retired: %v", err)
	}
	f.rep.assert("retired_agent_entries_removed", "pass")
	f.rep.assert("retired_agent_new_pod_no_svid", "pass")
}

func n4Pool(t *testing.T, caPEM []byte) *x509.CertPool {
	t.Helper()
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(caPEM) {
		t.Fatal("kind CA unreadable")
	}
	return pool
}
