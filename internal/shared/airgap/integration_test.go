//go:build integration

package airgap

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/pingalert/agent-guard/internal/shared/bundle"
)

// The kind tests share one uniquely named cluster (p6-airgap-<pid>) with its own kubeconfig;
// TestMain deletes it by exact name. Node egress is cut before anything is loaded, so every
// image and chart must come from the bundle. Keys are generated at test time with cosign.
// With AIRGAP_REPORT=<file> a JSON report of what was observed is written after a passing run
// (scripts/e2e/airgap_gate.sh embeds it in the evidence).

const (
	releaseNS = "airgap-release"
	targetNS  = "airgap-target"
	controlNS = "airgap-control"
)

type env struct {
	root, work, name, kubeconfig string
	keys                         Keys
	bundles                      map[int]string // version -> dir
	licenses                     map[int][2]string
	valkey                       string
	report                       map[string]any
	mu                           sync.Mutex
}

var (
	shared    *env
	setupOnce sync.Once
	setupErr  error
)

func TestMain(m *testing.M) {
	code := m.Run()
	if shared != nil {
		if code == 0 && os.Getenv("AIRGAP_REPORT") != "" && shared.report["install"] != nil && shared.report["probes"] != nil {
			raw, _ := json.MarshalIndent(shared.report, "", "  ")
			if err := os.WriteFile(os.Getenv("AIRGAP_REPORT"), append(raw, '\n'), 0o644); err != nil {
				fmt.Fprintln(os.Stderr, "write report:", err)
				code = 1
			}
		}
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
		_ = exec.CommandContext(ctx, "bash", filepath.Join(shared.root, "scripts/airgap/kind_offline_install.sh"), "delete",
			"--name", shared.name, "--kubeconfig", shared.kubeconfig).Run()
		cancel()
		_ = os.RemoveAll(shared.work)
	}
	os.Exit(code)
}

func (e *env) record(key string, v any) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.report[key] = v
}

func run(ctx context.Context, dir string, extraEnv []string, args ...string) (string, error) {
	cmd := exec.CommandContext(ctx, args[0], args[1:]...)
	cmd.Dir = dir
	cmd.Env = append(os.Environ(), extraEnv...)
	out, err := cmd.CombinedOutput()
	return strings.TrimSpace(string(out)), err
}

func (e *env) must(t *testing.T, args ...string) string {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Minute)
	defer cancel()
	out, err := run(ctx, e.root, []string{"COSIGN_PASSWORD="}, args...)
	if err != nil {
		t.Fatalf("%s: %v\n%s", strings.Join(args, " "), err, out)
	}
	return out
}

func (e *env) script(t *testing.T, args ...string) string {
	t.Helper()
	return e.must(t, append([]string{"bash", "scripts/airgap/kind_offline_install.sh"}, args...)...)
}

func (e *env) kubectl(t *testing.T, args ...string) string {
	t.Helper()
	return e.must(t, append([]string{"kubectl", "--kubeconfig", e.kubeconfig, "--context", "kind-" + e.name}, args...)...)
}

func setup(t *testing.T) *env {
	t.Helper()
	setupOnce.Do(func() {
		// t.Fatalf inside setup exits via Goexit; leave an error behind for later tests.
		setupErr = errors.New("setup did not complete")
		setupErr = doSetup(t)
	})
	if setupErr != nil {
		t.Fatalf("air-gap kind setup: %v", setupErr)
	}
	return shared
}

func doSetup(t *testing.T) (err error) {
	for _, tool := range []string{"docker", "kind", "kubectl", "helm", "cosign", "syft", "python3", "tar"} {
		if _, err := exec.LookPath(tool); err != nil {
			return fmt.Errorf("%s is not installed: the disconnected install cannot run (not a pass, not a skip)", tool)
		}
	}
	root, _ := filepath.Abs("../../..")
	work, err := os.MkdirTemp("", "p6-airgap-")
	if err != nil {
		return err
	}
	e := &env{root: root, work: work, name: fmt.Sprintf("p6-airgap-%d", os.Getpid()), kubeconfig: filepath.Join(work, "kubeconfig"),
		bundles: map[int]string{}, licenses: map[int][2]string{}, report: map[string]any{}}
	shared = e
	defer func() {
		if r := recover(); r != nil {
			err = fmt.Errorf("%v", r)
		}
	}()
	versions := map[string]string{}
	for _, v := range [][]string{{"kind", "version"}, {"helm", "version", "--short"}, {"cosign", "version"}, {"syft", "version"}} {
		out := e.must(t, v...)
		for _, line := range strings.Split(out, "\n") {
			if strings.HasPrefix(line, "GitVersion:") || strings.HasPrefix(line, "Version:") || v[0] == "kind" || v[0] == "helm" {
				versions[v[0]] = strings.TrimSpace(line)
				break
			}
		}
	}
	e.record("tool_versions", versions)

	// Ephemeral keys: release (bundle manifests), licensing, P5 policy packs.
	for _, k := range []string{"release", "license", "pack"} {
		e.must(t, "cosign", "generate-key-pair", "--output-key-prefix", filepath.Join(work, k))
	}
	read := func(p string) []byte {
		raw, err := os.ReadFile(p)
		if err != nil {
			panic(err)
		}
		return raw
	}
	e.keys = Keys{Bundle: read(filepath.Join(work, "release.pub")), License: read(filepath.Join(work, "license.pub")), Packs: read(filepath.Join(work, "pack.pub"))}

	// One P5 PolicyBundleV1 pack, signed by real cosign sign-blob.
	packs := filepath.Join(work, "packs")
	if err := os.MkdirAll(packs, 0o755); err != nil {
		return err
	}
	archive := []byte("platform-authz policy archive (fixture)")
	now := time.Now().UTC().Truncate(time.Second)
	pb := bundle.PolicyBundleV1{TenantID: "01890a5d-ac96-774b-bcce-b302099a8057", BundleID: "01890a5d-ac96-774b-bcce-b302099a8058",
		Version: 1, Digest: sha256Digest(archive), NotBefore: now.Add(-time.Hour), ExpiresAt: now.Add(24 * time.Hour),
		Entitlements: []string{"agp.core"}, PolicyPaths: []string{"authz.rego"}}
	pm, err := pb.Canonical()
	if err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(packs, "platform-authz-1.json"), pm, 0o644); err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(packs, "platform-authz-1.tar.zst"), archive, 0o644); err != nil {
		return err
	}
	e.cosignSign(t, "pack", filepath.Join(packs, "platform-authz-1.json"))

	// Two bundle versions of the Valkey pin, built by the tarball script (connected side).
	lock, err := ParseImagesLock(read(filepath.Join(root, "deploy/images.lock")))
	if err != nil {
		return err
	}
	for _, p := range lock {
		if p.Name == "Valkey" {
			e.valkey = p.Ref
		}
	}
	bundles := map[string]any{}
	for _, v := range []int{1, 2} {
		dir := filepath.Join(work, fmt.Sprintf("bundle-v%d", v))
		out := e.must(t, "bash", "scripts/airgap/build_bundle.sh", "--out", dir, "--version", fmt.Sprint(v),
			"--signing-key", filepath.Join(work, "release.key"), "--image", "Valkey",
			"--pack-dir", packs, "--pack-key", filepath.Join(work, "pack.pub"))
		e.bundles[v] = dir
		raw := read(filepath.Join(dir, ManifestFile))
		l := LicenseFile{Issuer: "licensing.agent-guard.example", NotBefore: now.Add(-time.Hour), ExpiresAt: now.Add(30 * 24 * time.Hour), SKU: SKU, Digest: sha256Digest(raw)}
		lic, err := l.Canonical()
		if err != nil {
			return err
		}
		lp := filepath.Join(work, fmt.Sprintf("license-v%d.json", v))
		if err := os.WriteFile(lp, lic, 0o644); err != nil {
			return err
		}
		e.cosignSign(t, "license", lp)
		e.licenses[v] = [2]string{lp, lp + ".sig"}
		bundles[fmt.Sprintf("v%d", v)] = map[string]any{"manifest_sha256": sha256Digest(raw), "build_output": out}
	}
	e.record("bundles", bundles)

	if os.Getenv("KUBECONFIG") != "" {
		t.Logf("ignoring ambient KUBECONFIG; every call uses %s", e.kubeconfig)
	}
	// The node image is a site prerequisite carried like any other image; on this connected
	// test host it is pulled by its pinned digest before anything is disconnected.
	nodeImage := ""
	for _, p := range lock {
		if p.Name == "kind node image" {
			nodeImage = p.Ref
		}
	}
	if nodeImage == "" {
		return errors.New("deploy/images.lock has no kind node image pin")
	}
	pulled := false
	if _, err := run(context.Background(), root, nil, "docker", "image", "inspect", nodeImage); err != nil {
		e.must(t, "docker", "pull", nodeImage)
		pulled = true
	}
	e.record("kind_node_image", map[string]any{"ref": nodeImage, "pulled_on_connected_host_before_disconnect": pulled})
	e.script(t, "create", "--name", e.name, "--kubeconfig", e.kubeconfig)
	// Before the cut, record whether the node resolves an external name (it does whenever the
	// test host is online: Docker's embedded resolver forwards off-host). After the cut it must not.
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	pre, preErr := run(ctx, root, nil, "docker", "exec", e.name+"-control-plane", "getent", "hosts", "example.com")
	cancel()
	e.record("node_dns_before_cut", map[string]any{"name": "example.com", "resolved": preErr == nil, "answer": lastLine(pre)})
	rules := e.script(t, "cut-egress", "--name", e.name)
	e.record("node_egress_rules", strings.Split(rules, "\n"))
	e.verifyBoth(t, 1)
	e.script(t, append([]string{"load", "--name", e.name, "--bundle", e.bundles[1]}, e.verifyArgs(1)...)...)
	e.script(t, append([]string{"install", "--name", e.name, "--kubeconfig", e.kubeconfig, "--bundle", e.bundles[1], "--namespace", releaseNS}, e.verifyArgs(1)...)...)
	return nil
}

func (e *env) cosignSign(t *testing.T, key, blob string) {
	e.must(t, "cosign", "sign-blob", "--key", filepath.Join(e.work, key+".key"), "--tlog-upload=false", "--use-signing-config=false",
		"--new-bundle-format=false", "--yes", "--output-signature", blob+".sig", blob)
}

// verifyArgs are the installer's verification arguments for bundle version v.
func (e *env) verifyArgs(v int) []string {
	return []string{"--license", e.licenses[v][0], "--license-sig", e.licenses[v][1],
		"--bundle-key", filepath.Join(e.work, "release.pub"), "--license-key", filepath.Join(e.work, "license.pub"),
		"--pack-key", filepath.Join(e.work, "pack.pub")}
}

// verifyBoth verifies a bundle with the Go library and the installer script; both must pass.
func (e *env) verifyBoth(t *testing.T, v int) Verified {
	lic, _ := os.ReadFile(e.licenses[v][0])
	sig, _ := os.ReadFile(e.licenses[v][1])
	verified, err := VerifyBundleDir(e.bundles[v], lic, sig, e.keys, time.Now().UTC())
	if err != nil {
		t.Fatalf("VerifyBundleDir(v%d): %v", v, err)
	}
	e.script(t, "verify", "--bundle", e.bundles[v], "--license", e.licenses[v][0], "--license-sig", e.licenses[v][1],
		"--bundle-key", filepath.Join(e.work, "release.pub"), "--license-key", filepath.Join(e.work, "license.pub"),
		"--pack-key", filepath.Join(e.work, "pack.pub"))
	return verified
}

// waitPod waits for a terminal or running state and returns phase plus waiting reason.
func (e *env) waitPod(t *testing.T, ns, pod string, until func(phase, reason string) bool) (string, string) {
	t.Helper()
	deadline := time.Now().Add(3 * time.Minute)
	for {
		// Transient API errors on a loaded host are retried until the deadline, not fatal.
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		out, err := run(ctx, e.root, nil, "kubectl", "--kubeconfig", e.kubeconfig, "--context", "kind-"+e.name, "-n", ns, "get", "pod", pod,
			"-o", `jsonpath={.status.phase}{" "}{.status.containerStatuses[*].state.waiting.reason}`)
		cancel()
		phase, reason, _ := strings.Cut(out, " ")
		if err == nil && until(phase, strings.TrimSpace(reason)) {
			return phase, strings.TrimSpace(reason)
		}
		if time.Now().After(deadline) {
			t.Fatalf("pod %s/%s: phase %q reason %q", ns, pod, phase, reason)
		}
		time.Sleep(3 * time.Second)
	}
}

func TestKindInstallWithoutNetwork(t *testing.T) {
	e := setup(t)
	var exp struct {
		NodeEgress struct {
			RegistryPullImage string `json:"registry_pull_image"`
			ExternalName      string `json:"external_name"`
		} `json:"node_egress"`
		Unbundled struct {
			Image   string   `json:"image"`
			Reasons []string `json:"expect_waiting_reasons"`
		} `json:"unbundled_image_pod"`
	}
	if err := json.Unmarshal(readFixture(t, "egress-denied.json"), &exp); err != nil {
		t.Fatal(err)
	}
	node := e.name + "-control-plane"

	// 1. The node has no egress: a registry pull fails.
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	pull, err := run(ctx, e.root, nil, "docker", "exec", node, "crictl", "pull", exp.NodeEgress.RegistryPullImage)
	cancel()
	if err == nil {
		t.Fatalf("node pulled %s from a registry: egress is not cut, the install would not prove anything\n%s", exp.NodeEgress.RegistryPullImage, pull)
	}
	if !regexp.MustCompile(`connection refused|network is unreachable|no route to host|i/o timeout|server misbehaving|no such host|operation not permitted`).MatchString(pull) {
		t.Fatalf("registry pull failed for a reason other than missing egress: %s", pull)
	}
	e.record("node_registry_pull", map[string]any{"image": exp.NodeEgress.RegistryPullImage, "result": "denied", "error": lastLine(pull)})
	// ... and no DNS: Docker's embedded resolver (127.0.0.11) is cut, so external names do not resolve.
	ctx, cancel = context.WithTimeout(context.Background(), time.Minute)
	answer, dnsErr := run(ctx, e.root, nil, "docker", "exec", node, "getent", "hosts", exp.NodeEgress.ExternalName)
	cancel()
	if dnsErr == nil {
		t.Fatalf("node resolved %s after the cut: DNS still leaves the environment (%s)", exp.NodeEgress.ExternalName, answer)
	}
	e.record("node_dns", map[string]any{"name": exp.NodeEgress.ExternalName, "result": "denied", "exit": dnsErr.Error()})

	// 2. The release installed offline from the bundle chart, with the no-egress policy.
	if got := e.kubectl(t, "-n", releaseNS, "get", "networkpolicy", "airgap-default-deny-egress", "-o", "name"); got != "networkpolicy.networking.k8s.io/airgap-default-deny-egress" {
		t.Fatalf("no-egress NetworkPolicy missing: %q", got)
	}
	status := e.must(t, "helm", "status", "platform", "-n", releaseNS, "--kubeconfig", e.kubeconfig, "--kube-context", "kind-"+e.name, "-o", "json")
	var hs struct {
		Version int `json:"version"`
		Info    struct {
			Status string `json:"status"`
		} `json:"info"`
	}
	if err := json.Unmarshal([]byte(status), &hs); err != nil || hs.Info.Status != "deployed" || hs.Version != 1 {
		t.Fatalf("helm status = %+v, %v", hs, err)
	}
	// Every image the release renders is a bundle image (no registry needed).
	// (Live workload objects, not manifest text: disabled fragments carried in ConfigMaps name
	// images that never run.)
	live := e.kubectl(t, "-n", releaseNS, "get", "deployments,statefulsets,daemonsets,jobs,cronjobs,pods", "-o",
		`jsonpath={range .items[*]}{..containers[*].image}{" "}{..initContainers[*].image}{"\n"}{end}`)
	images := strings.Fields(live)
	for _, img := range images {
		if img != e.valkey {
			t.Fatalf("release renders image %s that is not in the bundle", img)
		}
	}

	// 3. A bundle image runs with no registry; an image outside the bundle cannot start.
	e.kubectl(t, "-n", releaseNS, "run", "bundled", "--restart=Never", "--image", e.valkey, "--image-pull-policy=IfNotPresent")
	phase, bundledReason := e.waitPod(t, releaseNS, "bundled", func(p, r string) bool {
		return p == "Running" || slices.Contains(exp.Unbundled.Reasons, r)
	})
	if phase != "Running" {
		t.Fatalf("bundled image did not run offline: phase %s reason %s", phase, bundledReason)
	}
	e.kubectl(t, "-n", releaseNS, "run", "unbundled", "--restart=Never", "--image", exp.Unbundled.Image)
	_, reason := e.waitPod(t, releaseNS, "unbundled", func(p, r string) bool { return slices.Contains(exp.Unbundled.Reasons, r) || p == "Running" })
	if !slices.Contains(exp.Unbundled.Reasons, reason) {
		t.Fatalf("image outside the bundle started (reason %q): egress exists", reason)
	}
	e.kubectl(t, "-n", releaseNS, "delete", "pod", "bundled", "unbundled", "--wait=false")
	e.record("install", map[string]any{"namespace": releaseNS, "helm_revision": hs.Version, "helm_status": hs.Info.Status,
		"network_policy": "airgap-default-deny-egress", "rendered_images": images, "bundled_pod": phase, "unbundled_pod_reason": reason})

	// 4. Disconnected upgrade v1 -> v2: verify offline, plan, load, upgrade.
	installedRaw, _ := os.ReadFile(filepath.Join(e.bundles[1], ManifestFile))
	installed, err := ParseBundleManifest(installedRaw)
	if err != nil {
		t.Fatal(err)
	}
	next := e.verifyBoth(t, 2)
	plan, err := PlanUpgrade(installed, next)
	if err != nil {
		t.Fatalf("PlanUpgrade(1 -> 2) = %v", err)
	}
	// A license for v1 does not open v2 (license binds the bundle manifest).
	lic1, _ := os.ReadFile(e.licenses[1][0])
	sig1, _ := os.ReadFile(e.licenses[1][1])
	if _, err := VerifyBundleDir(e.bundles[2], lic1, sig1, e.keys, time.Now().UTC()); !errors.Is(err, ErrLicenseBundleMismatch) {
		t.Fatalf("v1 license accepted for v2 bundle: %v", err)
	}
	ctx, cancel = context.WithTimeout(context.Background(), 2*time.Minute)
	crossOut, crossErr := run(ctx, e.root, nil, "bash", "scripts/airgap/kind_offline_install.sh", "verify", "--bundle", e.bundles[2],
		"--license", e.licenses[1][0], "--license-sig", e.licenses[1][1], "--bundle-key", filepath.Join(e.work, "release.pub"),
		"--license-key", filepath.Join(e.work, "license.pub"), "--pack-key", filepath.Join(e.work, "pack.pub"))
	cancel()
	if crossErr == nil || !strings.Contains(crossOut, "license does not cover this bundle") {
		t.Fatalf("installer verify accepted a v1 license for the v2 bundle: %v\n%s", crossErr, crossOut)
	}
	e.script(t, append([]string{"load", "--name", e.name, "--bundle", e.bundles[2]}, e.verifyArgs(2)...)...)
	e.script(t, append([]string{"upgrade", "--name", e.name, "--kubeconfig", e.kubeconfig, "--bundle", e.bundles[2], "--namespace", releaseNS}, e.verifyArgs(2)...)...)
	if v := e.kubectl(t, "-n", releaseNS, "get", "configmap", "airgap-installed-bundle", "-o", "jsonpath={.data.version}"); v != "2" {
		t.Fatalf("installed bundle version = %q, want 2", v)
	}
	// Re-applying the older bundle is refused (rollback is helm rollback).
	ctx, cancel = context.WithTimeout(context.Background(), 2*time.Minute)
	down, downErr := run(ctx, e.root, nil, append([]string{"bash", "scripts/airgap/kind_offline_install.sh", "upgrade", "--name", e.name,
		"--kubeconfig", e.kubeconfig, "--bundle", e.bundles[1], "--namespace", releaseNS}, e.verifyArgs(1)...)...)
	cancel()
	if downErr == nil || !strings.Contains(down, "is not newer than installed 2") {
		t.Fatalf("downgrade via upgrade was not refused: %v\n%s", downErr, down)
	}
	if _, err := PlanUpgrade(next.Manifest(), Verified{ok: true, manifest: installed}); !errors.Is(err, ErrDowngrade) {
		t.Fatalf("PlanUpgrade(2 -> 1) = %v, want ErrDowngrade", err)
	}
	history := e.must(t, "helm", "history", "platform", "-n", releaseNS, "--kubeconfig", e.kubeconfig, "--kube-context", "kind-"+e.name, "-o", "json")
	e.must(t, "helm", "rollback", "platform", "1", "-n", releaseNS, "--kubeconfig", e.kubeconfig, "--kube-context", "kind-"+e.name, "--wait")
	afterRollback := e.must(t, "helm", "status", "platform", "-n", releaseNS, "--kubeconfig", e.kubeconfig, "--kube-context", "kind-"+e.name, "-o", "json")
	var rb struct {
		Version int `json:"version"`
		Info    struct {
			Status string `json:"status"`
		} `json:"info"`
	}
	if err := json.Unmarshal([]byte(afterRollback), &rb); err != nil || rb.Info.Status != "deployed" || rb.Version != 3 {
		t.Fatalf("helm rollback offline = %+v, %v", rb, err)
	}
	e.record("upgrade", map[string]any{"from_version": plan.FromVersion, "to_version": plan.ToVersion, "unchanged_images": plan.Unchanged,
		"added_images": plan.Added, "retained_images": plan.Retained, "packs_verified": len(plan.Packs), "helm_history_before_rollback": json.RawMessage(history),
		"downgrade_refused": lastLine(down), "foreign_license_refused": lastLine(crossOut), "rollback_revision": rb.Version, "rollback_status": rb.Info.Status})
	e.record("license", map[string]any{"issuer": next.License().Issuer, "sku": next.License().SKU, "expires_at": next.License().ExpiresAt.Format(time.RFC3339),
		"digest_binds_manifest": next.License().Digest, "signature": "cosign 3.1.3 sign-blob / verify-blob (Go verifyBlob and installer agree)"})
	e.record("signed_packs", map[string]any{"count": len(next.Packs()), "bundle_id": next.Packs()[0].BundleID, "version": next.Packs()[0].Version,
		"verifier": "bundle.VerifyFresh (P5) and cosign verify-blob"})
}

func TestEgressDeniedByNetworkPolicy(t *testing.T) {
	e := setup(t)
	var exp struct {
		Policy string `json:"network_policy"`
		Probes []struct {
			ID, From, Target, Expect string
		} `json:"probes"`
	}
	if err := json.Unmarshal(readFixture(t, "egress-denied.json"), &exp); err != nil {
		t.Fatal(err)
	}
	e.kubectl(t, "get", "-n", releaseNS, "networkpolicy", exp.Policy)
	for _, ns := range []string{targetNS, controlNS} {
		if out, err := run(context.Background(), e.root, nil, "kubectl", "--kubeconfig", e.kubeconfig, "--context", "kind-"+e.name, "create", "namespace", ns); err != nil && !strings.Contains(out, "AlreadyExists") {
			t.Fatalf("create namespace %s: %v %s", ns, err, out)
		}
	}
	// Echo targets: valkey (from the bundle) in another namespace and in the release namespace.
	for _, ns := range []string{targetNS, releaseNS} {
		e.kubectl(t, "-n", ns, "run", "echo", "--image", e.valkey, "--image-pull-policy=IfNotPresent", "--labels", "app=airgap-echo", "--port", "6379")
		e.kubectl(t, "-n", ns, "expose", "pod", "echo", "--port", "6379")
		e.waitPod(t, ns, "echo", func(p, r string) bool { return p == "Running" })
	}
	targets := map[string]string{
		"other-namespace-service": "timeout 6 valkey-cli -h echo." + targetNS + ".svc.cluster.local -p 6379 ping",
		"same-namespace-service":  "timeout 6 valkey-cli -h echo." + releaseNS + ".svc.cluster.local -p 6379 ping",
		"external":                "timeout 6 valkey-cli -h 1.1.1.1 -p 443 ping",
		"cluster-dns":             "getent hosts kubernetes.default.svc.cluster.local",
		"external-name":           "getent hosts example.com",
	}
	namespaces := map[string]string{"release": releaseNS, "control": controlNS}
	var script strings.Builder
	script.WriteString("sleep 8; ") // kindnet admits a new pod's first packets before its policy set is updated
	for _, k := range []string{"other-namespace-service", "same-namespace-service", "external", "cluster-dns", "external-name"} {
		// Three attempts: "allowed" needs one success, "denied" needs all three to fail.
		fmt.Fprintf(&script, "rc=1; for i in 1 2 3; do %s >/dev/null 2>&1 && rc=0; done; echo %s=$rc; ", targets[k], k)
	}
	observed := map[string]map[string]string{}
	for from, ns := range namespaces {
		pod := "probe-" + from
		e.kubectl(t, "-n", ns, "run", pod, "--restart=Never", "--image", e.valkey, "--image-pull-policy=IfNotPresent", "--command", "--", "sh", "-c", script.String())
		e.waitPod(t, ns, pod, func(p, r string) bool { return p == "Succeeded" || p == "Failed" })
		observed[from] = map[string]string{}
		for _, line := range strings.Split(e.kubectl(t, "-n", ns, "logs", pod), "\n") {
			if k, v, ok := strings.Cut(strings.TrimSpace(line), "="); ok {
				observed[from][k] = v
			}
		}
	}
	var results []map[string]string
	for _, p := range exp.Probes {
		rc, ok := observed[p.From][p.Target]
		if !ok {
			t.Fatalf("probe %s produced no result: %v", p.ID, observed[p.From])
		}
		got := "denied"
		if rc == "0" {
			got = "allowed"
		}
		if got != p.Expect {
			t.Errorf("probe %s: %s -> %s = %s (rc %s), want %s", p.ID, p.From, p.Target, got, rc, p.Expect)
		}
		results = append(results, map[string]string{"id": p.ID, "expect": p.Expect, "observed": got, "exit_code": rc})
	}
	if !t.Failed() {
		e.record("probes", results)
	}
}

func lastLine(s string) string {
	lines := strings.Split(strings.TrimSpace(s), "\n")
	return lines[len(lines)-1]
}
