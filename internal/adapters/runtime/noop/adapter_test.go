package noop_test

import (
	"context"
	"errors"
	"go/parser"
	"go/token"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/pingalert/agent-guard/internal/adapters/runtime/noop"
	openaiagents "github.com/pingalert/agent-guard/internal/adapters/runtime/openai_agents"
	"github.com/pingalert/agent-guard/internal/adapters/runtime/script"
	"github.com/pingalert/agent-guard/internal/exec/runtime"
	"github.com/pingalert/agent-guard/internal/shared/types"
)

const (
	runA = "01999999-0000-7000-8000-0000000000e1"
	runB = "01999999-0000-7000-8000-0000000000e2"
)

func agentRun(id string) runtime.AgentRun {
	return runtime.AgentRun{ID: types.AgentRunID(id), TenantID: "01999999-0000-7000-8000-000000000001",
		AgentVersionID: "01999999-0000-7000-8000-0000000000c1", Purpose: "evaluate", Environment: "local", State: runtime.RunRunning,
		StartedAt: time.Date(2026, 9, 29, 0, 0, 0, 0, time.UTC)}
}

// collect drains a stream with a deadline so a stream that never closes fails the test.
func collect(t *testing.T, events <-chan runtime.RuntimeEvent) []runtime.EventType {
	t.Helper()
	var got []runtime.EventType
	deadline := time.After(5 * time.Second)
	for {
		select {
		case event, ok := <-events:
			if !ok {
				return got
			}
			got = append(got, event.Type)
		case <-deadline:
			t.Fatalf("stream did not close; got %v", got)
		}
	}
}

func next(t *testing.T, events <-chan runtime.RuntimeEvent) runtime.RuntimeEvent {
	t.Helper()
	select {
	case event, ok := <-events:
		if !ok {
			t.Fatal("stream closed")
		}
		return event
	case <-time.After(5 * time.Second):
		t.Fatal("no event")
	}
	return runtime.RuntimeEvent{}
}

func equal(a, b []runtime.EventType) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

func TestNoopAdapterLifecycle(t *testing.T) {
	adapter, err := noop.New()
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	run := agentRun(runA)
	if _, err = adapter.Events(ctx, run.ID); !errors.Is(err, runtime.ErrNotFound) {
		t.Fatalf("events before start = %v", err)
	}
	if err = adapter.Start(ctx, run); err != nil {
		t.Fatal(err)
	}
	// Start is idempotent: a retried start adds no second started event.
	if err = adapter.Start(ctx, run); err != nil {
		t.Fatal(err)
	}
	events, err := adapter.Events(ctx, run.ID)
	if err != nil {
		t.Fatal(err)
	}
	if e := next(t, events); e.Type != runtime.EventStarted || e.Seq != 1 || e.RunID != run.ID {
		t.Fatalf("first = %+v", e)
	}
	// The no-op run does no work and idles until resumed or cancelled.
	if err = adapter.Resume(ctx, run, map[string]string{"answer": "yes"}); err != nil {
		t.Fatal(err)
	}
	if e := next(t, events); e.Type != runtime.EventResumed || e.Data["answer"] != "" {
		t.Fatalf("resume = %+v (input must not be echoed)", e)
	}
	if err = adapter.Cancel(ctx, run); err != nil {
		t.Fatal(err)
	}
	if rest := collect(t, events); !equal(rest, []runtime.EventType{runtime.EventCancelled}) {
		t.Fatalf("after cancel = %v", rest)
	}
	// Cancel is idempotent and adds nothing to a terminal run; unknown runs are a no-op.
	if err = adapter.Cancel(ctx, run); err != nil {
		t.Fatal(err)
	}
	if err = adapter.Cancel(ctx, agentRun(runB)); err != nil {
		t.Fatal(err)
	}
	replay, err := adapter.Events(ctx, run.ID)
	if err != nil {
		t.Fatal(err)
	}
	if all := collect(t, replay); !equal(all, []runtime.EventType{runtime.EventStarted, runtime.EventResumed, runtime.EventCancelled}) {
		t.Fatalf("history = %v", all)
	}
	if err = adapter.Resume(ctx, run, nil); !errors.Is(err, runtime.ErrPrecondition) {
		t.Fatalf("resume terminal = %v", err)
	}
	if err = adapter.Start(ctx, runtime.AgentRun{ID: "not-a-uuid"}); !errors.Is(err, runtime.ErrInvalid) {
		t.Fatalf("invalid run = %v", err)
	}
}

// TestShippedAdaptersFollowDirectoryConvention enforces the playbook: every directory
// under internal/adapters/runtime is a shipped adapter whose Name equals the directory
// name and which registers and opens through runtime.Registry.
func TestShippedAdaptersFollowDirectoryConvention(t *testing.T) {
	shipped := map[string]runtime.Factory{
		noop.Name:         noop.New,
		script.Name:       script.Factory(script.Script{}),
		openaiagents.Name: openaiagents.Factory(openaiagents.Config{}),
	}
	entries, err := os.ReadDir("..")
	if err != nil {
		t.Fatal(err)
	}
	var dirs []string
	for _, entry := range entries {
		if entry.IsDir() {
			dirs = append(dirs, entry.Name())
		}
	}
	var names []string
	for name := range shipped {
		names = append(names, name)
	}
	sort.Strings(names)
	if strings.Join(dirs, ",") != strings.Join(names, ",") {
		t.Fatalf("adapter directories %v != shipped adapter names %v", dirs, names)
	}
	registry := runtime.NewRegistry()
	for _, name := range names {
		if err := registry.Register(name, shipped[name]); err != nil {
			t.Fatalf("register %s: %v", name, err)
		}
		adapter, err := registry.Open(name)
		if err != nil || adapter == nil {
			t.Fatalf("open %s: %v", name, err)
		}
	}
	if _, err = registry.Open("openai"); !errors.Is(err, runtime.ErrUnknownAdapter) {
		t.Fatalf("unknown adapter name = %v", err)
	}
}

func TestScriptAdapterPlaysAndResumes(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("..", "..", "..", "exec", "runtime", "testdata", "noop-start.json"))
	if err != nil {
		t.Fatal(err)
	}
	fixture, err := script.ParseFixture(raw)
	if err != nil {
		t.Fatal(err)
	}
	adapter, err := script.New(fixture)
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	run := agentRun(runA)
	if err = adapter.Start(ctx, run); err != nil {
		t.Fatal(err)
	}
	events, err := adapter.Events(ctx, run.ID)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []runtime.EventType{runtime.EventStarted, runtime.EventOutput, runtime.EventAwaitingInput} {
		if e := next(t, events); e.Type != want {
			t.Fatalf("got %s, want %s", e.Type, want)
		}
	}
	if err = adapter.Resume(ctx, run, map[string]string{"approval": "granted"}); err != nil {
		t.Fatal(err)
	}
	if rest := collect(t, events); !equal(rest, []runtime.EventType{runtime.EventResumed, runtime.EventOutput, runtime.EventSucceeded}) {
		t.Fatalf("after resume = %v", rest)
	}
	if err = adapter.Resume(ctx, run, nil); !errors.Is(err, runtime.ErrPrecondition) {
		t.Fatalf("resume finished = %v", err)
	}
	if err = adapter.Cancel(ctx, run); err != nil {
		t.Fatalf("cancel finished = %v", err)
	}
	// A run that is not awaiting input cannot be resumed; cancel ends it.
	other := agentRun(runB)
	running, err := script.New(script.Script{Steps: []script.Step{{Type: runtime.EventOutput}}})
	if err != nil {
		t.Fatal(err)
	}
	if err = running.Start(ctx, other); err != nil {
		t.Fatal(err)
	}
	if err = running.Resume(ctx, other, nil); !errors.Is(err, runtime.ErrPrecondition) {
		t.Fatalf("resume not awaiting = %v", err)
	}
	if err = running.Cancel(ctx, other); err != nil {
		t.Fatal(err)
	}
	stream, err := running.Events(ctx, other.ID)
	if err != nil {
		t.Fatal(err)
	}
	if all := collect(t, stream); !equal(all, []runtime.EventType{runtime.EventStarted, runtime.EventOutput, runtime.EventCancelled}) {
		t.Fatalf("cancelled script = %v", all)
	}
	for _, bad := range []script.Script{
		{Steps: []script.Step{{Type: runtime.EventStarted}}},
		{Steps: []script.Step{{Type: runtime.EventSucceeded}, {Type: runtime.EventOutput}}},
		{Steps: []script.Step{{Type: runtime.EventCancelled}}},
		{Steps: []script.Step{{Type: runtime.EventResumed}}},
		{Steps: []script.Step{{Type: "run.bogus"}}},
		{Steps: []script.Step{{Type: runtime.EventOutput, Data: map[string]string{"api_key": "x"}}}},
	} {
		if _, err := script.New(bad); !errors.Is(err, runtime.ErrInvalid) {
			t.Fatalf("script %+v accepted: %v", bad, err)
		}
	}
	if _, err = script.ParseFixture([]byte(`{"script":{"steps":[{"type":"run.output","extra":1}]}}`)); !errors.Is(err, runtime.ErrInvalid) {
		t.Fatalf("unknown fixture field accepted: %v", err)
	}
}

type deniedTransport struct{ used atomic.Int32 }

func (d *deniedTransport) RoundTrip(*http.Request) (*http.Response, error) {
	d.used.Add(1)
	return nil, errors.New("network denied in CI")
}

// moduleFromGoMod reads the module path from the repository's go.mod: the module's own packages are not
// vendor SDKs under any module name (the public export rewrites it).
func moduleFromGoMod(t *testing.T) string {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("..", "..", "..", "..", "go.mod"))
	if err != nil {
		t.Fatal(err)
	}
	for _, line := range strings.Split(string(raw), "\n") {
		fields := strings.Fields(strings.SplitN(line, "//", 2)[0])
		if len(fields) == 2 && fields[0] == "module" {
			return strings.Trim(fields[1], "\"`")
		}
	}
	t.Fatal("go.mod has no module line")
	return ""
}

// forbiddenStubImport reports whether the stub may not import path: network, TLS, process and vendor SDK
// packages. A package of the module itself (a github.com/... path in the public export) is allowed.
func forbiddenStubImport(path, module string) bool {
	if path == module || strings.HasPrefix(path, module+"/") {
		return false
	}
	return path == "net" || strings.HasPrefix(path, "net/") || path == "crypto/tls" || path == "os/exec" || path == "syscall" ||
		path == "unsafe" || strings.Contains(path, "openai") || strings.HasPrefix(path, "github.com/") || strings.HasPrefix(path, "golang.org/x/net")
}

func TestForbiddenStubImportAllowsOnlyTheModuleItself(t *testing.T) {
	const module = "github.com/pingalert/agent-guard"
	for path, want := range map[string]bool{
		module + "/internal/exec/runtime": false,
		module:                            false,
		module + "x/other":                true,
		"github.com/other/sdk":            true,
		"net/http":                        true,
		"os/exec":                         true,
		"context":                         false,
		"golang.org/x/net/http2":          true,
	} {
		if got := forbiddenStubImport(path, module); got != want {
			t.Errorf("forbiddenStubImport(%q) = %v, want %v", path, got, want)
		}
	}
}

// TestOpenAIAgentsStubOpensNoSocket fails CI if the reference stub can reach a paid
// API: its source may not import any network, TLS, process or vendor SDK package, and
// a full run completes with the default HTTP transport denied.
func TestOpenAIAgentsStubOpensNoSocket(t *testing.T) {
	module := moduleFromGoMod(t)
	source := filepath.Join("..", "openai_agents", "stub.go")
	raw, err := os.ReadFile(source)
	if err != nil {
		t.Fatal(err)
	}
	file, err := parser.ParseFile(token.NewFileSet(), source, raw, parser.ImportsOnly)
	if err != nil {
		t.Fatal(err)
	}
	for _, spec := range file.Imports {
		path, _ := strconv.Unquote(spec.Path.Value)
		if forbiddenStubImport(path, module) {
			t.Fatalf("openai_agents stub imports %q: a paid-API socket is forbidden", path)
		}
	}
	denied := &deniedTransport{}
	previous := http.DefaultTransport
	http.DefaultTransport = denied
	t.Cleanup(func() { http.DefaultTransport = previous })

	if _, err = openaiagents.New(openaiagents.Config{Mode: openaiagents.ModeLive}); !errors.Is(err, openaiagents.ErrLiveUnsupported) {
		t.Fatalf("live mode = %v", err)
	}
	if _, err = openaiagents.New(openaiagents.Config{Mode: "bogus"}); !errors.Is(err, runtime.ErrInvalid) {
		t.Fatalf("bogus mode = %v", err)
	}
	adapter, err := openaiagents.New(openaiagents.Config{})
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	run := agentRun(runA)
	if err = adapter.Start(ctx, run); err != nil {
		t.Fatal(err)
	}
	events, err := adapter.Events(ctx, run.ID)
	if err != nil {
		t.Fatal(err)
	}
	var got []runtime.RuntimeEvent
	for event := range events {
		got = append(got, event)
	}
	var kinds []runtime.EventType
	for _, event := range got {
		kinds = append(kinds, event.Type)
		for key, value := range event.Data {
			if strings.Contains(value, "Hello") || key == "delta" || key == "text" {
				t.Fatalf("model output leaked into event data: %+v", event)
			}
		}
	}
	if !equal(kinds, []runtime.EventType{runtime.EventStarted, runtime.EventOutput, runtime.EventOutput, runtime.EventOutput, runtime.EventSucceeded}) {
		t.Fatalf("recorded stream mapped to %v", kinds)
	}
	if got[1].Data["vendor_event"] != "agent_updated_stream_event" || got[len(got)-1].Data["mode"] != openaiagents.ModeRecorded {
		t.Fatalf("mapping lost vendor provenance: %+v", got)
	}
	if err = adapter.Cancel(ctx, run); err != nil {
		t.Fatal(err)
	}
	if denied.used.Load() != 0 {
		t.Fatalf("stub used the network %d times", denied.used.Load())
	}
}
