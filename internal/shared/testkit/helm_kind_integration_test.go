//go:build integration

package testkit

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"regexp"
	"sort"
	"strings"
	"testing"
	"time"
)

// placeholderWorkloads use structural registry.example.invalid digests until publishes
// real images. They are expected to be not ready, and only because their image cannot be pulled.
// When a real image lands the smoke fails until the workload is removed from this list.
var placeholderWorkloads = map[string]string{"deployment/control-api": "control-api", "deployment/ui": "ui"}

const placeholderRegistry = "registry.example.invalid/"

func TestKindValuesLocalSmoke(t *testing.T) {
	if os.Getenv("CHART_KIND_SMOKE") != "1" {
		t.Skip("set CHART_KIND_SMOKE=1 to run the job-owned Docker Kind smoke")
	}
	root, err := filepath.Abs("../../..")
	if err != nil {
		t.Fatal(err)
	}
	chart := filepath.Join(root, "deploy/helm/platform")
	name := fmt.Sprintf("p0-chart-smoke-%d", os.Getpid())
	kctx := "kind-" + name
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Minute)
	defer cancel()
	recorder, err := a12NewRecorder(root, name, kctx, os.Getenv)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := recorder.close(); err != nil {
			t.Errorf("native receipt close: %v", err)
		}
	}()
	runWithInput := a12CommandRunner(ctx, recorder)
	output := func(args ...string) (string, error) {
		return runWithInput("", args...)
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
	// Refuse a pre-existing name before registering any destructive cleanup.
	if a12HasField(run("kind", "get", "clusters"), name) {
		t.Fatal("test cluster name already exists")
	}
	owner := a12OwnedCluster{Name: name, Context: kctx, AbsentBefore: true}
	if err := recorder.record("A12_NATIVE_OWNERSHIP", map[string]any{"cluster": name, "context": kctx, "absent_before_create": true}); err != nil {
		t.Fatal(err)
	}
	// Delete only this test's proven new cluster; deletion and absence both matter.
	defer func() {
		cleanup, done := context.WithTimeout(context.Background(), 2*time.Minute)
		defer done()
		proof, err := a12CleanupOwned(owner, a12CommandRunner(cleanup, recorder))
		if writeErr := recorder.record("A12_NATIVE_CLEANUP", proof); writeErr != nil {
			t.Errorf("native cleanup receipt: %v", writeErr)
		}
		if eventErr := recorder.event("kind_delete", func() int {
			if proof != nil {
				return proof["delete_exit_code"].(int)
			}
			return a12Exit(err)
		}()); eventErr != nil {
			t.Errorf("native cleanup event: %v", eventErr)
		}
		if err != nil {
			t.Errorf("owned Kind cleanup: %v", err)
		}
	}()
	run("kind", "create", "cluster", "--name", name, "--image", "kindest/node:v1.37.0@sha256:a1ed56cfb0e7b93589bdf97c8cd566405a265939e3620fc4f5de89adff580ae5", "--wait", "120s")
	if err := recorder.event("kind_create", 0); err != nil {
		t.Fatal(err)
	}
	owner.Nodes = strings.Fields(run("kind", "get", "nodes", "--name", name))
	if len(owner.Nodes) == 0 {
		t.Fatal("created Kind cluster has no owned nodes")
	}
	// The chart generates store credentials; only its two external prerequisites are pre-created.
	prerequisites, err := a12InstallLocal(chart, kctx, runWithInput)
	if err != nil {
		t.Fatal(err)
	}
	if err := recorder.record("A12_NATIVE_PREREQUISITES", prerequisites); err != nil {
		t.Fatal(err)
	}
	if err := recorder.event("helm_install", 0); err != nil {
		t.Fatal(err)
	}

	for _, secret := range []string{"postgres-credentials", "valkey-credentials", "control-api-credentials"} {
		kubectl("get", "secret", secret)
	}

	// Every workload with a real image must become Ready within a bounded timeout.
	workloads := strings.Fields(strings.ReplaceAll(kubectl("get", "deployment,statefulset", "-o", "name"), ".apps/", "/"))
	sort.Strings(workloads)
	var real []string
	for _, w := range workloads {
		images := kubectl("get", w, "-o", "jsonpath={.spec.template.spec.containers[*].image}")
		_, placeholder := placeholderWorkloads[w]
		isPlaceholder := strings.HasPrefix(images, placeholderRegistry)
		switch {
		case placeholder && !isPlaceholder:
			t.Fatalf("%s now has a real image %q: remove it from placeholderWorkloads and require readiness", w, images)
		case !placeholder && isPlaceholder:
			t.Fatalf("%s uses an undeclared placeholder image %q", w, images)
		case !placeholder:
			real = append(real, w)
		}
	}
	if strings.Join(real, " ") != "deployment/valkey statefulset/postgres" {
		t.Fatalf("real-image workloads = %v, want deployment/valkey statefulset/postgres", real)
	}
	for _, w := range real {
		kubectl("rollout", "status", w, "--timeout=240s")
		t.Logf("ready: %s", w)
	}

	// Placeholder workloads are explicitly expected not ready, and only for an image pull failure.
	for w, app := range placeholderWorkloads {
		deadline := time.Now().Add(2 * time.Minute)
		for {
			reasons := kubectl("get", "pods", "-l", "app="+app, "-o", "jsonpath={.items[*].status.containerStatuses[*].state.waiting.reason}")
			if reasons == "ErrImagePull" || reasons == "ImagePullBackOff" {
				ready := kubectl("get", "pods", "-l", "app="+app, "-o", "jsonpath={.items[*].status.containerStatuses[*].ready}")
				if ready != "false" {
					t.Fatalf("%s ready=%q, want false", w, ready)
				}
				t.Logf("expected not ready (placeholder image): %s reason=%s", w, reasons)
				break
			}
			if time.Now().After(deadline) {
				t.Fatalf("%s: waiting reason %q, want only ErrImagePull/ImagePullBackOff for the placeholder image", w, reasons)
			}
			time.Sleep(3 * time.Second)
		}
	}

	// NetworkPolicy enforcement: a pod with control-api's labels reaches valkey; a pod outside
	// the allow list (another namespace, no policies of its own) is blocked by valkey's ingress policy.
	valkeyImage := kubectl("get", "deployment/valkey", "-o", "jsonpath={.spec.template.spec.containers[0].image}")
	valkeyIP := kubectl("get", "pods", "-l", "app=valkey", "-o", "jsonpath={.items[0].status.podIP}")
	probe := func(namespace, pod, labels, target string) string {
		t.Helper()
		args := []string{"run", pod, "-n", namespace, "--restart=Never", "--image", valkeyImage, "--image-pull-policy=IfNotPresent"}
		if labels != "" {
			args = append(args, "--labels", labels)
		}
		args = append(args, "--command", "--", "sh", "-c", "timeout 15 valkey-cli -h "+target+" -p 6379 ping; echo exit=$?")
		kubectl(args...)
		deadline := time.Now().Add(2 * time.Minute)
		for {
			phase := kubectl("get", "pod", pod, "-n", namespace, "-o", "jsonpath={.status.phase}")
			if phase == "Succeeded" || phase == "Failed" {
				break
			}
			if time.Now().After(deadline) {
				t.Fatalf("probe %s/%s did not finish: phase %q", namespace, pod, phase)
			}
			time.Sleep(2 * time.Second)
		}
		return kubectl("logs", pod, "-n", namespace)
	}
	allowed := probe("default", "netpol-allowed", "app=control-api", "valkey")
	if !strings.Contains(allowed, "NOAUTH") {
		t.Fatalf("control-api-labelled probe could not reach valkey: %s", allowed)
	}
	kubectl("create", "namespace", "netpol-probe")
	denied := probe("netpol-probe", "netpol-denied", "", valkeyIP)
	if strings.Contains(denied, "NOAUTH") || strings.Contains(denied, "PONG") {
		t.Fatalf("pod outside the allow list reached valkey: %s", denied)
	}
	t.Logf("networkpolicy: allowed probe %q; denied probe %q", allowed, denied)
	if err := recorder.completeAssertions(nil); err != nil {
		t.Fatal(err)
	}
}

const a12LiteralCommand = "go test -tags=integration ./internal/shared/testkit -run TestKindValuesLocalSmoke -count=1"

type a12InputCommand func(string, ...string) (string, error)
type a12OwnedCluster struct {
	Name, Context string
	AbsentBefore  bool
	Nodes         []string
}
type a12NativeRecorder struct {
	file  *os.File
	owner map[string]any
}

func a12Exit(err error) int {
	if err == nil {
		return 0
	}
	var exit *exec.ExitError
	if errors.As(err, &exit) {
		return exit.ExitCode()
	}
	return 1
}
func a12HasField(output, wanted string) bool {
	for _, value := range strings.Fields(output) {
		if value == wanted {
			return true
		}
	}
	return false
}
func a12NewRecorder(root, cluster, kctx string, getenv func(string) string) (*a12NativeRecorder, error) {
	r := &a12NativeRecorder{}
	id, head, path := getenv("A12_NATIVE_INVOCATION_ID"), getenv("A12_NATIVE_SOURCE_HEAD"), getenv("A12_NATIVE_SIDECAR")
	if id == "" && head == "" && path == "" {
		return r, nil
	}
	if strings.TrimSpace(id) == "" || !regexp.MustCompile(`^[0-9a-f]{40}$`).MatchString(head) || !filepath.IsAbs(path) {
		return nil, errors.New("incomplete native receipt configuration")
	}
	prefix := fmt.Sprintf("p0-chart-smoke-%d", os.Getpid())
	if cluster != prefix || kctx != "kind-"+cluster {
		return nil, errors.New("native test owner identity mismatch")
	}
	dir := filepath.Dir(path)
	info, err := os.Lstat(dir)
	if err != nil || !info.IsDir() || info.Mode().Perm() != 0700 {
		return nil, errors.New("native receipt needs private directory")
	}
	real, err := filepath.EvalSymlinks(dir)
	if err != nil || real != dir || filepath.Clean(path) != path || filepath.Dir(getenv("KUBECONFIG")) != dir {
		return nil, errors.New("unsafe native receipt/config path")
	}
	source, err := os.ReadFile(filepath.Join(root, "internal/shared/testkit/helm_kind_integration_test.go"))
	if err != nil {
		return nil, err
	}
	r.file, err = os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return nil, err
	}
	r.owner = map[string]any{"invocation_id": id, "head": head, "command": a12LiteralCommand, "cluster": cluster, "context": kctx, "kubeconfig_path": getenv("KUBECONFIG"), "test_source_sha256": fmt.Sprintf("%x", sha256.Sum256(source)), "pid": os.Getpid()}
	if err := r.record("A12_NATIVE_OWNER", r.owner); err != nil {
		_ = r.file.Close()
		return nil, err
	}
	return r, nil
}
func (r *a12NativeRecorder) record(prefix string, body any) error {
	if r.file == nil {
		return nil
	}
	raw, err := json.Marshal(body)
	if err != nil {
		return err
	}
	if _, err = fmt.Fprintf(r.file, "%s %s\n", prefix, raw); err != nil {
		return err
	}
	return r.file.Sync()
}
func (r *a12NativeRecorder) event(kind string, exit int) error {
	if r.file == nil {
		return nil
	}
	return r.record("A12_NATIVE_EVENT", map[string]any{"invocation_id": r.owner["invocation_id"], "head": r.owner["head"], "command": a12LiteralCommand, "cluster": r.owner["cluster"], "kind": kind, "exit_code": exit})
}
func (r *a12NativeRecorder) completeAssertions(assertionErr error) error {
	if assertionErr != nil {
		return assertionErr
	}
	return r.event("smoke_assertions", 0)
}
func (r *a12NativeRecorder) close() error {
	if r.file == nil {
		return nil
	}
	return errors.Join(r.file.Sync(), r.file.Close())
}
func a12CommandRunner(ctx context.Context, r *a12NativeRecorder) a12InputCommand {
	return func(input string, args ...string) (string, error) {
		if err := r.record("A12_NATIVE_COMMAND_START", map[string]any{"argv": args, "stdin_sha256": fmt.Sprintf("%x", sha256.Sum256([]byte(input)))}); err != nil {
			return "", err
		}
		cmd := exec.CommandContext(ctx, args[0], args[1:]...)
		if input != "" {
			cmd.Stdin = strings.NewReader(input)
		}
		out, err := cmd.CombinedOutput()
		traceErr := r.record("A12_NATIVE_COMMAND", map[string]any{"argv": args, "exit_code": a12Exit(err), "output_sha256": fmt.Sprintf("%x", sha256.Sum256(out)), "stdin_sha256": fmt.Sprintf("%x", sha256.Sum256([]byte(input)))})
		return strings.TrimSpace(string(out)), errors.Join(err, traceErr)
	}
}
func a12PrerequisiteManifest() ([]byte, error) {
	items := []any{
		map[string]any{"apiVersion": "v1", "kind": "Secret", "metadata": map[string]string{"name": "control-api-role-map", "namespace": "default"}, "type": "Opaque", "stringData": map[string]string{"role-map.json": `{"groups":{"a12-local-smoke":"operator"}}`}},
		map[string]any{"apiVersion": "v1", "kind": "Secret", "metadata": map[string]string{"name": "object-store-credentials", "namespace": "default"}, "type": "Opaque", "stringData": map[string]string{"bucket": "a12-local-smoke", "access-key": "a12-local-public-access", "secret-key": "a12-local-public-secret"}},
	}
	return json.Marshal(map[string]any{"apiVersion": "v1", "kind": "List", "items": items})
}
func a12ValidatePrerequisites(output string) (map[string]string, error) {
	var list struct {
		Items []struct {
			Metadata struct{ Name, Namespace, UID string }
			Data     map[string]string
		}
	}
	if err := json.Unmarshal([]byte(output), &list); err != nil {
		return nil, errors.New("prerequisite JSON malformed")
	}
	want := map[string]map[string]string{"control-api-role-map": {"role-map.json": `{"groups":{"a12-local-smoke":"operator"}}`}, "object-store-credentials": {"bucket": "a12-local-smoke", "access-key": "a12-local-public-access", "secret-key": "a12-local-public-secret"}}
	uids := map[string]string{}
	for _, item := range list.Items {
		expected, ok := want[item.Metadata.Name]
		if !ok || item.Metadata.Namespace != "default" || item.Metadata.UID == "" || len(item.Data) != len(expected) {
			return nil, errors.New("prerequisite names/namespace/keys invalid")
		}
		for key, value := range expected {
			raw, err := base64.StdEncoding.DecodeString(item.Data[key])
			if err != nil || string(raw) != value {
				return nil, fmt.Errorf("prerequisite key contract invalid: %s/%s", item.Metadata.Name, key)
			}
		}
		uids[item.Metadata.Name] = item.Metadata.UID
		delete(want, item.Metadata.Name)
	}
	if len(want) != 0 {
		return nil, errors.New("prerequisite Secret missing")
	}
	return uids, nil
}
func a12InstallLocal(chart, kctx string, run a12InputCommand) (map[string]any, error) {
	if !regexp.MustCompile(`^kind-p0-chart-smoke-[0-9]+$`).MatchString(kctx) {
		return nil, errors.New("bootstrap context is not test-owned")
	}
	raw, err := a12PrerequisiteManifest()
	if err != nil {
		return nil, err
	}
	if _, err = run(string(raw), "kubectl", "--context", kctx, "-n", "default", "create", "-f", "-"); err != nil {
		return nil, fmt.Errorf("external prerequisite creation: %w", err)
	}
	observed, err := run("", "kubectl", "--context", kctx, "-n", "default", "get", "secret", "control-api-role-map", "object-store-credentials", "-o", "json")
	if err != nil {
		return nil, err
	}
	uids, err := a12ValidatePrerequisites(observed)
	if err != nil {
		return nil, err
	}
	if _, err = run("", "helm", "install", "platform", chart, "--kube-context", kctx, "-f", filepath.Join(chart, "values-local.yaml"), "--timeout", "120s"); err != nil {
		return nil, err
	}
	return map[string]any{"context": kctx, "namespace": "default", "secret_uids": uids, "manifest_sha256": fmt.Sprintf("%x", sha256.Sum256(raw))}, nil
}
func a12CleanupOwned(owner a12OwnedCluster, run a12InputCommand) (map[string]any, error) {
	if !owner.AbsentBefore || !regexp.MustCompile(`^p0-chart-smoke-[0-9]+$`).MatchString(owner.Name) || owner.Context != "kind-"+owner.Name {
		return nil, errors.New("cleanup owner unproven")
	}
	for _, node := range owner.Nodes {
		if !strings.HasPrefix(node, owner.Name+"-") {
			return nil, errors.New("foreign Kind node in owner proof")
		}
	}
	before, inventoryErr := run("", "docker", "ps", "-aq", "--no-trunc", "--filter", "label=io.x-k8s.kind.cluster="+owner.Name)
	_, deleteErr := run("", "kind", "delete", "cluster", "--name", owner.Name)
	clusters, clusterErr := run("", "kind", "get", "clusters")
	nodes, nodeErr := run("", "docker", "ps", "-aq", "--no-trunc", "--filter", "label=io.x-k8s.kind.cluster="+owner.Name)
	contexts, contextErr := run("", "kubectl", "config", "get-contexts", "-o", "name")
	proof := map[string]any{"cluster": owner.Name, "context": owner.Context, "absent_before_create": owner.AbsentBefore, "nodes": owner.Nodes, "container_ids_before": strings.Fields(before), "delete_exit_code": a12Exit(deleteErr), "cluster_absent": !a12HasField(clusters, owner.Name), "containers_absent": len(strings.Fields(nodes)) == 0, "context_absent": !a12HasField(contexts, owner.Context)}
	err := errors.Join(inventoryErr, deleteErr, clusterErr, nodeErr, contextErr)
	if proof["cluster_absent"] != true || proof["containers_absent"] != true || proof["context_absent"] != true {
		err = errors.Join(err, errors.New("owned Kind resources remain"))
	}
	return proof, err
}

// These fixtures exercise the recorder/bootstrap contract without a daemon or cluster.
func TestA12NativeReceiptCommandStartBeforeFailure(t *testing.T) {
	root, path, env := a12RecorderFixture(t)
	name := fmt.Sprintf("p0-chart-smoke-%d", os.Getpid())
	r, err := a12NewRecorder(root, name, "kind-"+name, func(key string) string { return env[key] })
	if err != nil {
		t.Fatal(err)
	}
	if _, err := a12CommandRunner(context.Background(), r)("public fixture", filepath.Join(t.TempDir(), "absent-command")); err == nil {
		t.Fatal("absent command passed")
	}
	if err := r.close(); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSpace(string(raw)), "\n")
	if len(lines) != 3 || !strings.HasPrefix(lines[1], "A12_NATIVE_COMMAND_START ") || !strings.HasPrefix(lines[2], "A12_NATIVE_COMMAND ") {
		t.Fatalf("command start must precede actual failed exit: %s", raw)
	}
}

func TestA12LocalPrerequisiteSecrets(t *testing.T) {
	raw, err := a12PrerequisiteManifest()
	if err != nil {
		t.Fatal(err)
	}
	var got struct {
		Items []struct {
			Metadata   struct{ Name, Namespace string }
			StringData map[string]string
		}
	}
	if err := json.Unmarshal(raw, &got); err != nil {
		t.Fatal(err)
	}
	if len(got.Items) != 2 {
		t.Fatalf("external prerequisites = %d, want exactly 2", len(got.Items))
	}
	want := map[string]map[string]string{
		"control-api-role-map":     {"role-map.json": `{"groups":{"a12-local-smoke":"operator"}}`},
		"object-store-credentials": {"bucket": "a12-local-smoke", "access-key": "a12-local-public-access", "secret-key": "a12-local-public-secret"},
	}
	for _, item := range got.Items {
		if item.Metadata.Namespace != "default" || !reflect.DeepEqual(item.StringData, want[item.Metadata.Name]) {
			t.Fatalf("wrong prerequisite key contract for %s/%s", item.Metadata.Namespace, item.Metadata.Name)
		}
		delete(want, item.Metadata.Name)
	}
	if len(want) != 0 {
		t.Fatal("missing external prerequisite")
	}
}

func a12SecretFixtureJSON() string {
	return `{"items":[{"metadata":{"name":"control-api-role-map","namespace":"default","uid":"role-uid"},"data":{"role-map.json":"` + base64.StdEncoding.EncodeToString([]byte(`{"groups":{"a12-local-smoke":"operator"}}`)) + `"}},{"metadata":{"name":"object-store-credentials","namespace":"default","uid":"object-uid"},"data":{"bucket":"` + base64.StdEncoding.EncodeToString([]byte("a12-local-smoke")) + `","access-key":"` + base64.StdEncoding.EncodeToString([]byte("a12-local-public-access")) + `","secret-key":"` + base64.StdEncoding.EncodeToString([]byte("a12-local-public-secret")) + `"}}]}`
}

func TestA12LocalPrerequisiteOrder(t *testing.T) {
	var calls [][]string
	run := func(input string, args ...string) (string, error) {
		calls = append(calls, append([]string(nil), args...))
		if len(args) > 5 && args[5] == "create" && !strings.Contains(input, "role-map.json") {
			t.Fatal("create must receive manifest stdin")
		}
		if len(args) > 5 && args[5] == "get" {
			return a12SecretFixtureJSON(), nil
		}
		return "", nil
	}
	if _, err := a12InstallLocal("/chart", "kind-p0-chart-smoke-123", run); err != nil {
		t.Fatal(err)
	}
	want := [][]string{
		{"kubectl", "--context", "kind-p0-chart-smoke-123", "-n", "default", "create", "-f", "-"},
		{"kubectl", "--context", "kind-p0-chart-smoke-123", "-n", "default", "get", "secret", "control-api-role-map", "object-store-credentials", "-o", "json"},
		{"helm", "install", "platform", "/chart", "--kube-context", "kind-p0-chart-smoke-123", "-f", "/chart/values-local.yaml", "--timeout", "120s"},
	}
	if !reflect.DeepEqual(calls, want) {
		t.Fatalf("bootstrap/install order or context differs: %v", calls)
	}
}

func TestA12LocalPrerequisiteRefusal(t *testing.T) {
	for _, bad := range []string{strings.Replace(a12SecretFixtureJSON(), "access-key", "wrong-key", 1), strings.Replace(a12SecretFixtureJSON(), "secret-key", "wrong-key", 1), strings.Replace(a12SecretFixtureJSON(), "bucket", "wrong-key", 1), strings.Replace(a12SecretFixtureJSON(), "control-api-role-map", "foreign-role-map", 1), strings.Replace(a12SecretFixtureJSON(), "default", "foreign", 1)} {
		t.Run(fmt.Sprint(len(bad), bad[:20]), func(t *testing.T) {
			installed := false
			_, err := a12InstallLocal("/chart", "kind-p0-chart-smoke-123", func(_ string, args ...string) (string, error) {
				if args[0] == "helm" {
					installed = true
				}
				return bad, nil
			})
			if err == nil || installed {
				t.Fatal("malformed external prerequisites allowed installation")
			}
		})
	}
	installed := false
	_, err := a12InstallLocal("/chart", "kind-p0-chart-smoke-123", func(_ string, args ...string) (string, error) {
		if args[0] == "helm" {
			installed = true
		}
		return "", errors.New("create refused")
	})
	if err == nil || installed {
		t.Fatal("failed provisioning allowed install")
	}
}

func a12RecorderFixture(t *testing.T) (string, string, map[string]string) {
	t.Helper()
	// On macOS t.TempDir() sits under /var, a symlink to /private/var; the recorder rejects any
	// path whose directory is not already its own real path, so build the fixture on the real one.
	root, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(root, "internal/shared/testkit/helm_kind_integration_test.go")
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte("recorder fixture source\n"), 0600); err != nil {
		t.Fatal(err)
	}
	private := filepath.Join(root, "session")
	if err := os.Mkdir(private, 0700); err != nil {
		t.Fatal(err)
	}
	env := map[string]string{"A12_NATIVE_INVOCATION_ID": "fixture-invocation", "A12_NATIVE_SOURCE_HEAD": strings.Repeat("1", 40), "A12_NATIVE_SIDECAR": filepath.Join(private, "events.log"), "KUBECONFIG": filepath.Join(private, "kubeconfig")}
	return root, env["A12_NATIVE_SIDECAR"], env
}

func TestA12NativeReceiptOwnershipAndExclusiveFile(t *testing.T) {
	root, path, env := a12RecorderFixture(t)
	r, err := a12NewRecorder(root, fmt.Sprintf("p0-chart-smoke-%d", os.Getpid()), fmt.Sprintf("kind-p0-chart-smoke-%d", os.Getpid()), func(k string) string { return env[k] })
	if err != nil {
		t.Fatal(err)
	}
	if err := r.event("kind_create", 0); err != nil {
		t.Fatal(err)
	}
	if err := r.close(); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSpace(string(raw)), "\n")
	if len(lines) != 2 || !strings.HasPrefix(lines[0], "A12_NATIVE_OWNER ") || !strings.HasPrefix(lines[1], "A12_NATIVE_EVENT ") {
		t.Fatal("missing native owner/event records")
	}
	var owner map[string]any
	if err := json.Unmarshal([]byte(strings.TrimPrefix(lines[0], "A12_NATIVE_OWNER ")), &owner); err != nil {
		t.Fatal(err)
	}
	if owner["invocation_id"] != "fixture-invocation" || owner["head"] != strings.Repeat("1", 40) || owner["cluster"] != fmt.Sprintf("p0-chart-smoke-%d", os.Getpid()) || owner["command"] != "go test -tags=integration ./internal/shared/testkit -run TestKindValuesLocalSmoke -count=1" {
		t.Fatal("owner does not bind literal invocation")
	}
	if _, err := a12NewRecorder(root, fmt.Sprintf("p0-chart-smoke-%d", os.Getpid()), fmt.Sprintf("kind-p0-chart-smoke-%d", os.Getpid()), func(k string) string { return env[k] }); err == nil {
		t.Fatal("reused sidecar accepted")
	}
}

func TestA12NativeReceiptPartialEnvironmentAndPersistence(t *testing.T) {
	root, _, env := a12RecorderFixture(t)
	delete(env, "A12_NATIVE_SOURCE_HEAD")
	if _, err := a12NewRecorder(root, fmt.Sprintf("p0-chart-smoke-%d", os.Getpid()), fmt.Sprintf("kind-p0-chart-smoke-%d", os.Getpid()), func(k string) string { return env[k] }); err == nil {
		t.Fatal("partial native configuration accepted")
	}
	root, _, env = a12RecorderFixture(t)
	r, err := a12NewRecorder(root, fmt.Sprintf("p0-chart-smoke-%d", os.Getpid()), fmt.Sprintf("kind-p0-chart-smoke-%d", os.Getpid()), func(k string) string { return env[k] })
	if err != nil {
		t.Fatal(err)
	}
	if err := r.close(); err != nil {
		t.Fatal(err)
	}
	if err := r.event("kind_delete", 0); err == nil {
		t.Fatal("closed receipt falsely reports persistence")
	}
}

func TestA12NativeReceiptAssertionCompletion(t *testing.T) {
	root, path, env := a12RecorderFixture(t)
	r, err := a12NewRecorder(root, fmt.Sprintf("p0-chart-smoke-%d", os.Getpid()), fmt.Sprintf("kind-p0-chart-smoke-%d", os.Getpid()), func(k string) string { return env[k] })
	if err != nil {
		t.Fatal(err)
	}
	if err := r.completeAssertions(errors.New("actual assertion failed")); err == nil {
		t.Fatal("failed assertion accepted")
	}
	if err := r.close(); err != nil {
		t.Fatal(err)
	}
	raw, _ := os.ReadFile(path)
	if strings.Contains(string(raw), "smoke_assertions") {
		t.Fatal("failed assertion emitted success")
	}
}

func TestA12NativeReceiptCleanupStatusAndOwnership(t *testing.T) {
	owner := a12OwnedCluster{Name: "p0-chart-smoke-123", Context: "kind-p0-chart-smoke-123", AbsentBefore: true}
	for _, mode := range []string{"delete-failure", "cluster-remains", "node-remains", "context-remains"} {
		t.Run(mode, func(t *testing.T) {
			_, err := a12CleanupOwned(owner, func(_ string, args ...string) (string, error) {
				if args[0] == "kind" && args[1] == "delete" && mode == "delete-failure" {
					return "", errors.New("delete failed")
				}
				if args[0] == "kind" && args[1] == "get" && mode == "cluster-remains" {
					return "p0-chart-smoke-123", nil
				}
				if args[0] == "docker" && mode == "node-remains" {
					return "owned-node-id", nil
				}
				if args[0] == "kubectl" && mode == "context-remains" {
					return "kind-p0-chart-smoke-123", nil
				}
				return "", nil
			})
			if err == nil {
				t.Fatal("failed cleanup accepted")
			}
		})
	}
	owner.AbsentBefore = false
	called := false
	if _, err := a12CleanupOwned(owner, func(_ string, args ...string) (string, error) { called = true; return "", nil }); err == nil || called {
		t.Fatal("unproven owner allowed deletion")
	}
}
