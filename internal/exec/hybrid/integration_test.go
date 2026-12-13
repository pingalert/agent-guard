//go:build integration

package hybrid

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

// twoNamespaceFixture mirrors testdata/two-namespace-kind.json.
type twoNamespaceFixture struct {
	Namespaces                 []string                   `json:"namespaces"`
	Workloads                  map[string][]string        `json:"workloads"`
	ChartRenderedSecrets       map[string][]string        `json:"chart_rendered_secrets"`
	OperatorProvisionedSecrets map[string][]secretFixture `json:"operator_provisioned_secrets"`
	OperatorProvisionedConfig  map[string][]secretFixture `json:"operator_provisioned_configmaps"`
	PlaceholderRegistry        string                     `json:"placeholder_registry"`
}

type secretFixture struct {
	Name string   `json:"name"`
	Keys []string `json:"keys"`
	// Material says how the test makes each key's value at run time: empty is the literal
	// "placeholder"; "p256-public-key" is a throwaway ECDSA P-256 public key PEM (the private
	// half is discarded); "random" is a random string. Nothing secret is committed.
	Material string `json:"material,omitempty"`
}

// secretCreateArgs returns the kubectl args that create the fixture Secret s in ns, writing
// generated material under dir.
func secretCreateArgs(t testing.TB, dir, ns string, s secretFixture) []string {
	t.Helper()
	args := []string{"create", "secret", "generic", s.Name, "-n", ns}
	for _, key := range s.Keys {
		switch s.Material {
		case "":
			args = append(args, "--from-literal="+key+"=placeholder")
		case "p256-public-key":
			k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
			if err != nil {
				t.Fatal(err)
			}
			der, err := x509.MarshalPKIXPublicKey(&k.PublicKey)
			if err != nil {
				t.Fatal(err)
			}
			path := filepath.Join(dir, s.Name+"-"+key)
			if err = os.WriteFile(path, pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}), 0o600); err != nil {
				t.Fatal(err)
			}
			args = append(args, "--from-file="+key+"="+path)
		case "random":
			buf := make([]byte, 24)
			if _, err := rand.Read(buf); err != nil {
				t.Fatal(err)
			}
			args = append(args, "--from-literal="+key+"="+hex.EncodeToString(buf))
		default:
			t.Fatalf("secret %s: unknown material %q", s.Name, s.Material)
		}
	}
	return args
}

func loadFixture(t testing.TB) twoNamespaceFixture {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("testdata", "two-namespace-kind.json"))
	if err != nil {
		t.Fatal(err)
	}
	var fx twoNamespaceFixture
	if err = json.Unmarshal(raw, &fx); err != nil {
		t.Fatal(err)
	}
	return fx
}

// TestKindTwoNamespaceControlAndDataplane (integration test required by plan command 8 /
// DoD "Kind two-namespace simulation control+dp"): the control chart and the data-plane
// chart install cleanly side by side in one kind cluster, in their own namespaces
// (hybrid-control, hybrid-dp), with every workload's pod spec, secret and ConfigMap
// reference resolving (the only reason a pod is not Ready is the structural placeholder
// image, exactly like the P0 chart smoke test's placeholder-workload contract); the
// data-plane chart's templates/mtls.yaml renders the mTLS bundle Secrets it owns.
func TestKindTwoNamespaceControlAndDataplane(t *testing.T) {
	if os.Getenv("CHART_KIND_SMOKE") != "1" {
		t.Skip("set CHART_KIND_SMOKE=1 to run the job-owned Docker Kind smoke")
	}
	for _, tool := range []string{"kind", "kubectl", "helm", "docker"} {
		if _, err := exec.LookPath(tool); err != nil {
			t.Skipf("kind cluster unavailable: %s is not on PATH", tool)
		}
	}
	probe, stop := context.WithTimeout(context.Background(), 20*time.Second)
	defer stop()
	if err := exec.CommandContext(probe, "docker", "info", "--format", "{{.ServerVersion}}").Run(); err != nil {
		t.Skipf("kind cluster unavailable: the docker daemon is not reachable: %v", err)
	}
	fx := loadFixture(t)
	root, err := filepath.Abs("../../..")
	if err != nil {
		t.Fatal(err)
	}
	controlChart := filepath.Join(root, "deploy/helm/control")
	dataplaneChart := filepath.Join(root, "deploy/helm/dataplane")
	valuesControl := filepath.Join(root, "deploy/helm/platform/values-hybrid-control.yaml")
	valuesDP := filepath.Join(root, "deploy/helm/platform/values-hybrid-dp.yaml")

	name := fmt.Sprintf("p5-hybrid-split-%d", os.Getpid())
	kctx := "kind-" + name
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Minute)
	defer cancel()

	output := func(args ...string) (string, error) {
		cmd := exec.CommandContext(ctx, args[0], args[1:]...)
		out, err := cmd.CombinedOutput()
		return strings.TrimSpace(string(out)), err
	}
	run := func(args ...string) string {
		t.Helper()
		out, err := output(args...)
		if err != nil {
			t.Fatalf("%s: %v: %s", strings.Join(args, " "), err, out)
		}
		return out
	}
	kubectl := func(args ...string) string {
		t.Helper()
		return run(append([]string{"kubectl", "--context", kctx}, args...)...)
	}

	// Delete only the uniquely named cluster this test created.
	defer func() {
		cleanup, done := context.WithTimeout(context.Background(), 2*time.Minute)
		defer done()
		_ = exec.CommandContext(cleanup, "kind", "delete", "cluster", "--name", name).Run()
	}()
	run("kind", "create", "cluster", "--name", name,
		"--image", "kindest/node:v1.37.0@sha256:a1ed56cfb0e7b93589bdf97c8cd566405a265939e3620fc4f5de89adff580ae5",
		"--wait", "120s")

	for _, ns := range fx.Namespaces {
		kubectl("create", "namespace", ns)
	}

	// Operator-provisioned Secrets/ConfigMaps templates/mtls.yaml does not render itself
	// (the control side's mTLS server cert and CA, and tool-gw's database credential and
	// policy bundle) are pre-created here exactly as docs/operator/hybrid.md "attach
	// cluster" steps 3 and 5 describe, with placeholder content: Kubernetes never validates
	// Secret/ConfigMap byte content at pod-start time, only that the referenced key exists.
	for ns, secrets := range fx.OperatorProvisionedSecrets {
		for _, s := range secrets {
			kubectl(secretCreateArgs(t, t.TempDir(), ns, s)...)
		}
	}
	for ns, maps := range fx.OperatorProvisionedConfig {
		for _, c := range maps {
			args := []string{"create", "configmap", c.Name, "-n", ns}
			for _, key := range c.Keys {
				args = append(args, "--from-literal="+key+"=placeholder")
			}
			kubectl(args...)
		}
	}

	// The data plane is installed with a real,
	// test-issued (not chart-self-signed) client certificate from a private CA this test
	// process holds, exactly the production --set-file path docs/operator/hybrid.md "attach
	// cluster" describes. This lets the test prove, against the cluster's own rendered
	// Secret, both that the CN binds tenant_id/dataplane_id (I1) and that the certificate is
	// a genuinely working mTLS credential via a real handshake (M-d), not just that the
	// Secret exists.
	const kindTenantID = "01999999-0000-7000-8000-000000000001"
	const kindDataplaneID = "kind-smoke-dp"
	spiffeID := fmt.Sprintf("spiffe://hybrid.agent-guard.invalid/tenant/%s/dataplane/%s", kindTenantID, kindDataplaneID)
	ca := newTestCA(t, "kind-smoke-ca")
	clientCertPEM, clientKeyPEM := ca.issueLeaf(t, leafOpts{cn: spiffeID})
	tmp := t.TempDir()
	writeFile := func(name string, data []byte) string {
		p := filepath.Join(tmp, name)
		if err := os.WriteFile(p, data, 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	caPath := writeFile("ca.pem", ca.certPEM)
	certPath := writeFile("client.pem", clientCertPEM)
	keyPath := writeFile("client-key.pem", clientKeyPEM)

	// Install both charts, into their own namespace, in the same cluster (the "two-namespace
	// simulation" of two real, separately operated clusters).
	run("helm", "install", "control", controlChart, "--kube-context", kctx,
		"-f", valuesControl, "--namespace", "hybrid-control", "--timeout", "60s")
	run("helm", "install", "dataplane", dataplaneChart, "--kube-context", kctx,
		"-f", valuesDP, "--namespace", "hybrid-dp",
		"--set", "hybrid.dataplaneID="+kindDataplaneID,
		"--set", "hybrid.tenantID="+kindTenantID,
		// The worker Deployment renders only with the executor on; the fixture keeps it.
		"--set", "executor.enabled=true",
		"--set-file", "mtls.cert="+certPath,
		"--set-file", "mtls.key="+keyPath,
		"--set-file", "mtls.caCert="+caPath,
		"--timeout", "60s")

	// The data-plane chart's own mTLS bundle rendered.
	for ns, secrets := range fx.ChartRenderedSecrets {
		for _, name := range secrets {
			kubectl("get", "secret", name, "-n", ns)
			t.Logf("chart-rendered secret present: %s/%s", ns, name)
		}
	}

	// The rendered Secret carries exactly the certificate this
	// test supplied (pure passthrough, no chart-side mutation) and its CN binds
	// tenant_id/dataplane_id.
	clusterCertB64 := kubectl("get", "secret", "hybrid-dp-client-cert", "-n", "hybrid-dp", "-o", `jsonpath={.data.tls\.crt}`)
	clusterKeyB64 := kubectl("get", "secret", "hybrid-dp-client-cert", "-n", "hybrid-dp", "-o", `jsonpath={.data.tls\.key}`)
	// Secret data is base64 of the exact bytes the chart was handed: --set-file reads the
	// PEM-armored text file verbatim, and templates/mtls.yaml's non-self-signed path does
	// `{{ .Values.mtls.cert | b64enc }}` with no re-encoding, so decoding this base64 yields
	// the original PEM text directly (not DER).
	clusterCertPEM, err := base64.StdEncoding.DecodeString(clusterCertB64)
	if err != nil {
		t.Fatalf("decode cluster client cert: %v", err)
	}
	if string(clusterCertPEM) != string(clientCertPEM) {
		t.Fatalf("cluster-rendered client cert != supplied cert: the chart mutated it instead of passing it through verbatim")
	}
	block, _ := pem.Decode(clusterCertPEM)
	if block == nil {
		t.Fatal("cluster client cert is not valid PEM")
	}
	parsed, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		t.Fatalf("parse cluster client cert: %v", err)
	}
	if parsed.Subject.CommonName != spiffeID {
		t.Fatalf("cluster client cert CN = %q, want %q (tenant/dataplane identity binding)", parsed.Subject.CommonName, spiffeID)
	}
	t.Logf("client cert CN correctly binds tenant/dataplane identity: %s", parsed.Subject.CommonName)

	// A real mTLS handshake, from this test process, using the
	// certificate exactly as extracted from the cluster Secret, against a server certificate
	// issued by the same CA -- proving the chart-issued (here: chart-passthrough) credential
	// is a genuinely working mTLS client identity, not merely present in a Secret.
	clusterKeyPEM, err := base64.StdEncoding.DecodeString(clusterKeyB64)
	if err != nil {
		t.Fatalf("decode cluster client key: %v", err)
	}
	serverCertPEM, serverKeyPEM := ca.issueLeaf(t, leafOpts{cn: "kind-smoke-control-api", ips: []net.IP{net.ParseIP("127.0.0.1")}, serverAuth: true})
	okHandler, hits := okPullHandler()
	srv := startMTLSServer(t, okHandler, serverCertPEM, serverKeyPEM, ca.pool(), 0, 0)
	handshakeClient, err := NewMTLSClient(ClientCertificate{
		Cert:   clusterCertPEM,
		Key:    clusterKeyPEM,
		CACert: ca.certPEM,
	}, 5*time.Second)
	if err != nil {
		t.Fatalf("build mTLS client from the cluster-extracted certificate: %v", err)
	}
	if err = pull(t, handshakeClient, srv.URL); err != nil {
		t.Fatalf("real mTLS handshake using the cluster-issued client certificate failed: %v", err)
	}
	if hits.Load() != 1 {
		t.Fatalf("handshake proof server hits = %d, want 1", hits.Load())
	}
	t.Log("real mTLS handshake using the cluster-extracted client certificate succeeded")

	// Every workload in both namespaces exists and, since every image is the structural
	// registry.example.invalid placeholder (no real image lands in this PR), is not Ready
	// for exactly ErrImagePull/ImagePullBackOff -- proving the rest of the pod spec (volume
	// mounts, Secret/ConfigMap references, resource requests) is well-formed.
	for ns, workloads := range fx.Workloads {
		for _, workload := range workloads {
			image := kubectl("get", "-n", ns, workload, "-o", "jsonpath={.spec.template.spec.containers[0].image}")
			if !strings.HasPrefix(image, fx.PlaceholderRegistry) {
				t.Fatalf("%s/%s uses an unexpected image %q (want the %s placeholder)", ns, workload, image, fx.PlaceholderRegistry)
			}
			app := strings.SplitN(workload, "/", 2)[1]
			replicas := kubectl("get", "-n", ns, workload, "-o", "jsonpath={.spec.replicas}")
			wantPods, err := strconv.Atoi(replicas)
			if err != nil {
				t.Fatalf("%s/%s replicas: %v", ns, workload, err)
			}
			// Every replica's container must settle into ErrImagePull/ImagePullBackOff, not
			// Ready and not any other waiting reason (CreateContainerConfigError in
			// particular means a Secret/ConfigMap reference did not resolve). Pods advance
			// through the image-pull backoff at slightly different rates, so a mixed
			// ErrImagePull/ImagePullBackOff reading across replicas is expected, not a bug.
			acceptable := map[string]bool{"ErrImagePull": true, "ImagePullBackOff": true}
			deadline := time.Now().Add(2 * time.Minute)
			for {
				reasons := strings.Fields(kubectl("get", "pods", "-n", ns, "-l", "app="+app, "-o", "jsonpath={.items[*].status.containerStatuses[*].state.waiting.reason}"))
				ready := strings.Fields(kubectl("get", "pods", "-n", ns, "-l", "app="+app, "-o", "jsonpath={.items[*].status.containerStatuses[*].ready}"))
				for _, r := range reasons {
					if strings.Contains(r, "CreateContainerConfigError") {
						t.Fatalf("%s/%s: CreateContainerConfigError (a Secret/ConfigMap reference does not resolve): %s", ns, workload, kubectl("describe", "pod", "-n", ns, "-l", "app="+app))
					}
				}
				if len(reasons) == wantPods && len(ready) == wantPods {
					allExpected := true
					for _, r := range reasons {
						if !acceptable[r] {
							allExpected = false
						}
					}
					for _, r := range ready {
						if r != "false" {
							allExpected = false
						}
					}
					if allExpected {
						t.Logf("expected not ready (structural placeholder image): %s/%s reasons=%v", ns, workload, reasons)
						break
					}
				}
				if time.Now().After(deadline) {
					t.Fatalf("%s/%s: reasons=%v ready=%v (want %d pods, every reason ErrImagePull/ImagePullBackOff, every ready=false)", ns, workload, reasons, ready, wantPods)
				}
				time.Sleep(3 * time.Second)
			}
		}
	}

	replicaCount := func(ns, workload string) int {
		out := kubectl("get", "-n", ns, workload, "-o", "jsonpath={.spec.replicas}")
		n, err := strconv.Atoi(out)
		if err != nil {
			t.Fatalf("%s/%s replicas: %v", ns, workload, err)
		}
		return n
	}
	if n := replicaCount("hybrid-control", "deployment/control-api"); n != 2 {
		t.Fatalf("control-api replicas = %d, want 2", n)
	}
	if n := replicaCount("hybrid-dp", "deployment/hybrid-workers"); n != 2 {
		t.Fatalf("hybrid-workers replicas = %d, want 2", n)
	}
}

// TestDataPlaneChartPackOffRendersNoWorkloads (the "Entitlement
// And Pack Behavior" requires zero desired workloads when a pack is off): with
// agp.hybrid.enabled=false, `helm template` on the data-plane chart renders no Kubernetes
// object at all -- no Deployment, DaemonSet, Secret or Service -- even with every optional
// workload (Temporal, SPIRE) individually enabled. This needs only the helm binary, not
// Docker/kind, so it runs under `-tags=integration` without CHART_KIND_SMOKE.
func TestDataPlaneChartPackOffRendersNoWorkloads(t *testing.T) {
	if _, err := exec.LookPath("helm"); err != nil {
		t.Skip("helm not on PATH")
	}
	root, err := filepath.Abs("../../..")
	if err != nil {
		t.Fatal(err)
	}
	dataplaneChart := filepath.Join(root, "deploy/helm/dataplane")
	valuesDP := filepath.Join(root, "deploy/helm/platform/values-hybrid-dp.yaml")
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "helm", "template", "hybrid-dp", dataplaneChart,
		"-f", valuesDP,
		"--set", "agp.hybrid.enabled=false",
		// Even with every optional workload individually enabled, the pack being off must
		// still render nothing: these must never leak past the top-level pack gate.
		"--set", "temporal.enabled=true",
		"--set", "spire.enabled=true",
		"--set", "spire.serverAddress=spire-server.hybrid-control.svc:8081",
	)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("helm template with agp.hybrid.enabled=false failed: %v: %s", err, out)
	}
	rendered := strings.TrimSpace(string(out))
	if rendered != "" {
		t.Fatalf("agp.hybrid.enabled=false rendered non-empty output (want zero desired workloads):\n%s", rendered)
	}
}

// TestDataPlaneChartRejectsPlaintextControlEndpoint (required
// fix (c)): the chart itself fails the render when hybrid.controlEndpoint is not an
// https:// URL, so a plaintext endpoint can never reach a real installation even before
// internal/exec/hybrid.requireMTLSClient would refuse it at runtime.
func TestDataPlaneChartRejectsPlaintextControlEndpoint(t *testing.T) {
	if _, err := exec.LookPath("helm"); err != nil {
		t.Skip("helm not on PATH")
	}
	root, err := filepath.Abs("../../..")
	if err != nil {
		t.Fatal(err)
	}
	dataplaneChart := filepath.Join(root, "deploy/helm/dataplane")
	valuesDP := filepath.Join(root, "deploy/helm/platform/values-hybrid-dp.yaml")
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "helm", "template", "hybrid-dp", dataplaneChart,
		"-f", valuesDP,
		"--set", "hybrid.tenantID=01999999-0000-7000-8000-000000000001",
		"--set", "hybrid.dataplaneID=dp-plaintext-test",
		"--set", "mtls.localInsecureSelfSigned=true",
		"--set", "hybrid.controlEndpoint=http://control-api.hybrid-control.svc:8080",
	)
	out, err := cmd.CombinedOutput()
	if err == nil {
		t.Fatalf("http:// controlEndpoint rendered successfully (want a render failure):\n%s", out)
	}
	if !strings.Contains(string(out), "https://") {
		t.Fatalf("render failure did not mention the https:// requirement: %s", out)
	}
}
