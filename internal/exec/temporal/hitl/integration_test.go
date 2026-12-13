//go:build integration

package hitl

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	exectemporal "github.com/pingalert/agent-guard/internal/exec/temporal"
	"github.com/pingalert/agent-guard/internal/shared/kernel"
	"github.com/pingalert/agent-guard/internal/shared/tenancy"

	"github.com/testcontainers/testcontainers-go"
	"github.com/testcontainers/testcontainers-go/wait"
	enumspb "go.temporal.io/api/enums/v1"
	"go.temporal.io/sdk/client"
	sdklog "go.temporal.io/sdk/log"
	"go.temporal.io/sdk/worker"
)

// HITLApprovalWorkflow against the pinned Temporal Server 1.32.0 image running the
// chart's in-memory config (rendered with helm template), bootstrapped by
// exectemporal.Bootstrap and polled by a worker the P1 Supervisor registers from the
// plugin. The activities are the in-memory fakes of workflow_test.go (internal/exec may
// not import internal/modules; the real activities run in
// internal/modules/governance/hitl TestApproveResumesRun).

const temporalImage = "docker.io/temporalio/server:1.32.0@sha256:c3e752127759616bb1615e0f9ba0e21635aeb5fdeb922de4f371c350955f46ae"

func renderConfig(t *testing.T) string {
	t.Helper()
	_, file, _, _ := runtime.Caller(0)
	chart := filepath.Join(filepath.Dir(file), "..", "..", "..", "..", "deploy", "helm", "platform")
	out, err := exec.Command("helm", "template", "platform", chart, "-f", filepath.Join(chart, "values-ci.yaml"),
		"--set", "temporal.enabled=true", "--set-string", "temporal.worker.image=registry.example.invalid/worker-temporal@sha256:"+strings.Repeat("a", 64),
		"--show-only", "templates/temporal.yaml").Output()
	if err != nil {
		t.Fatalf("helm template: %v", err)
	}
	_, rest, ok := strings.Cut(string(out), "config.yaml: |\n")
	if !ok {
		t.Fatal("temporal config not rendered")
	}
	var lines []string
	for _, line := range strings.Split(rest, "\n") {
		if line != "" && !strings.HasPrefix(line, "    ") {
			break
		}
		lines = append(lines, strings.TrimPrefix(line, "    "))
	}
	path := filepath.Join(t.TempDir(), "config.yaml")
	if err = os.WriteFile(path, []byte(strings.Join(lines, "\n")+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	return path
}

// TestHITLWorkflowAgainstTemporalServer: a started wait is RUNNING and tagged with the
// authenticated tenant; the approval signal resumes it exactly once; a wait nobody decides
// expires at its deadline and never resumes; with agp.identity off the workflow is neither
// registered on the worker nor startable.
func TestHITLWorkflowAgainstTemporalServer(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()
	config := renderConfig(t)
	container, err := testcontainers.GenericContainer(ctx, testcontainers.GenericContainerRequest{ContainerRequest: testcontainers.ContainerRequest{
		Name: fmt.Sprintf("p4-hitl-wf-temporal-%d", time.Now().UnixNano()), Image: temporalImage, ExposedPorts: []string{"7233/tcp"},
		Env:        map[string]string{"BIND_ON_IP": "127.0.0.1", "TEMPORAL_SERVER_CONFIG_FILE_PATH": "/etc/temporal/config/config.yaml"},
		Files:      []testcontainers.ContainerFile{{HostFilePath: config, ContainerFilePath: "/etc/temporal/config/config.yaml", FileMode: 0o644}},
		WaitingFor: wait.ForListeningPort("7233/tcp").WithStartupTimeout(90 * time.Second),
	}, Started: true})
	if container != nil {
		t.Cleanup(func() { _ = container.Terminate(context.Background()) })
	}
	if err != nil {
		t.Fatal(err)
	}
	host, err := container.Host(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if host == "localhost" {
		host = "127.0.0.1"
	}
	port, err := container.MappedPort(ctx, "7233/tcp")
	if err != nil {
		t.Fatal(err)
	}
	addr := host + ":" + port.Port()
	namespace, _ := exectemporal.NamespaceFor("ci")
	quiet := sdklog.NewStructuredLogger(slog.New(slog.NewTextHandler(io.Discard, nil)))
	var c client.Client
	var namespaces client.NamespaceClient
	for deadline := time.Now().Add(90 * time.Second); ; time.Sleep(time.Second) {
		if namespaces, err = client.NewNamespaceClient(client.Options{HostPort: addr, Logger: quiet}); err == nil {
			if c, err = client.DialContext(ctx, client.Options{HostPort: addr, Namespace: namespace, Logger: quiet}); err == nil {
				break
			}
			namespaces.Close()
		}
		if time.Now().After(deadline) {
			t.Fatalf("dial temporal: %v", err)
		}
	}
	t.Cleanup(func() { c.Close(); namespaces.Close() })
	if err = exectemporal.Bootstrap(ctx, c, namespaces, namespace, 24*time.Hour, 60, 2*time.Second); err != nil {
		t.Fatal(err)
	}

	acts := &fakeActivities{state: StatePending}
	plugin, err := NewPlugin(acts)
	if err != nil {
		t.Fatal(err)
	}
	registry := exectemporal.NewRegistry()
	if err = registry.RegisterPlugin(plugin); err != nil {
		t.Fatal(err)
	}
	identity := kernel.PackEnabled
	entitlements := func(context.Context) (kernel.Entitlements, error) {
		return kernel.Entitlements{exectemporal.PackID: kernel.PackEnabled, Pack: identity}, nil
	}
	sup := &exectemporal.Supervisor{Registry: registry, Namespace: namespace, Inspector: exectemporal.NewInspector(c, namespaces), Entitlements: entitlements,
		NewPoller: func() (exectemporal.Poller, error) { return worker.New(c, taskQueueName, worker.Options{}), nil }}
	if err = sup.Reconcile(ctx); err != nil || !sup.Ready() {
		t.Fatalf("supervisor: %v", err)
	}
	defer sup.Stop()
	wf := Client{Starter: exectemporal.Starter{Executor: c, TaskQueue: taskQueueName, Registry: registry, Entitlements: entitlements}, Signaler: c}
	tctx, err := tenancy.WithTenant(ctx, tenantA)
	if err != nil {
		t.Fatal(err)
	}
	result := func(id string) Result {
		t.Helper()
		var r Result
		if err := c.GetWorkflow(ctx, tenantA+"/"+WorkflowID(id), "").Get(ctx, &r); err != nil {
			t.Fatalf("workflow %s: %v", id, err)
		}
		return r
	}

	// Approve path: RUNNING and tenant-tagged until the signal, then resumed exactly once.
	if err = wf.StartApproval(tctx, tenantA, approval, time.Hour); err != nil {
		t.Fatal(err)
	}
	desc, err := c.DescribeWorkflowExecution(ctx, tenantA+"/"+WorkflowID(approval), "")
	if err != nil || desc.GetWorkflowExecutionInfo().GetStatus() != enumspb.WORKFLOW_EXECUTION_STATUS_RUNNING {
		t.Fatalf("not waiting: %v", err)
	}
	if raw := desc.GetWorkflowExecutionInfo().GetSearchAttributes().GetIndexedFields()[exectemporal.SearchAttributeTenantID]; raw == nil ||
		!strings.Contains(string(raw.GetData()), tenantA) {
		t.Fatalf("TenantID search attribute %v", raw)
	}
	acts.set(StateApproved)
	if err = wf.SignalApproval(tctx, tenantA, approval, DecisionApprove); err != nil {
		t.Fatal(err)
	}
	if got := result(approval); got.Outcome != OutcomeResumed || acts.resumeCalls != 1 {
		t.Fatalf("approve: %+v resume=%d", got, acts.resumeCalls)
	}

	// Nobody decides: the deadline expires it and nothing resumes.
	acts.set(StatePending)
	if err = wf.StartApproval(tctx, tenantA, other, 2*time.Second); err != nil {
		t.Fatal(err)
	}
	if got := result(other); got.Outcome != OutcomeExpired || acts.resumeCalls != 1 || acts.expireCalls != 1 {
		t.Fatalf("expiry: %+v resume=%d expire=%d", got, acts.resumeCalls, acts.expireCalls)
	}

	// agp.identity off: the worker stops polling it and it cannot be started.
	identity = kernel.PackOff
	if err = sup.Reconcile(ctx); err != nil || sup.Ready() {
		t.Fatalf("pack off: ready=%t err=%v", sup.Ready(), err)
	}
	if err = wf.StartApproval(tctx, tenantA, "01999999-0000-7000-8000-00000000a003", time.Hour); !errors.Is(err, exectemporal.ErrWorkflowNotEntitled) {
		t.Fatalf("pack off start: %v", err)
	}
}

const taskQueueName = "platform-workflows"
