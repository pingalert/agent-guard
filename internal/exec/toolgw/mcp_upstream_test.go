package toolgw

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"sync"
	"sync/atomic"
	"testing"

	platformv1 "github.com/pingalert/agent-guard/gen/go/platform/v1"
	"github.com/pingalert/agent-guard/internal/shared/tenancy"
	"github.com/prometheus/client_golang/prometheus"
)

const (
	pinnedDigest   = "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	observedDigest = "sha256:fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210"
)

var upstreamRead = UpstreamTool{Server: "datasets.mcp", Name: "read_dataset", Digest: pinnedDigest}

// quarantineRecorder is the harness recorder that also quarantines (PostgresRecorder's Quarantiner role).
type quarantineRecorder struct {
	*fakeRecorder
	mu       sync.Mutex
	calls    []Call
	observed []string
	tenants  []string
	fail     bool
}

func (q *quarantineRecorder) Quarantine(ctx context.Context, call Call, observed string) error {
	q.mu.Lock()
	defer q.mu.Unlock()
	if q.fail {
		return ErrDependency
	}
	scope, _ := tenancy.FromContext(ctx)
	tenant := scope.TenantID
	q.calls, q.observed, q.tenants = append(q.calls, call), append(q.observed, observed), append(q.tenants, tenant)
	return nil
}

// upstreamExecutor stands in for the MCP executor: it records the call and returns err.
type upstreamExecutor struct {
	calls atomic.Int64
	seen  atomic.Value // Call
	err   error
}

func (e *upstreamExecutor) Execute(_ context.Context, call Call) (Result, error) {
	e.calls.Add(1)
	e.seen.Store(call)
	if e.err != nil {
		return Result{}, e.err
	}
	return Result{Output: json.RawMessage(`{"content":[{"type":"text","text":"ok"}],"isError":false}`)}, nil
}

// upstreamHarness is a gateway whose dataset.read version 1 in tenant A pins upstreamRead, whose executor is exec,
// and whose recorder quarantines unless plain.
func upstreamHarness(t *testing.T, exec Executor, quarantined, plain bool) (*harness, *quarantineRecorder) {
	t.Helper()
	trusted := trustedUser(tenantA, principalA, platformv1.RiskLevelV1_RISK_LEVEL_V1_LOW)
	h := newHarness(t, trusted, platformPolicy(t))
	h.caps.add(tenantA, Capability{Name: "dataset.read", ToolVersion: 1, JSONSchema: readSchema, BaseRisk: "low", Reversibility: "reversible",
		Environments: []string{"local", "ci", "staging"}, Upstream: upstreamRead, Quarantined: quarantined})
	if err := RegisterExecutor(exec); err != nil {
		t.Fatal(err)
	}
	q := &quarantineRecorder{fakeRecorder: h.recorder}
	var recorder Recorder = q
	if plain {
		recorder = h.recorder
	}
	h.registry = prometheus.NewRegistry() // newHarness's gateway registered on the first one
	gw, err := New(Options{Authenticator: fakeAuth{trusted: trusted}, Capabilities: h.caps, Policy: platformPolicy(t), Recorder: recorder,
		PackEnabled: func(context.Context) bool { return true }, Registerer: h.registry, Logger: quietLogger()})
	if err != nil {
		t.Fatal(err)
	}
	h.gw = gw
	return h, q
}

func assertDefinitionChanged(t *testing.T, body []byte) {
	t.Helper()
	var got map[string]any
	if err := json.Unmarshal(body, &got); err != nil || got["code"] != "ERROR_CODE_V1_FAILED_PRECONDITION" || got["message"] != "tool definition changed" {
		t.Fatalf("body = %s, want FAILED_PRECONDITION tool definition changed", body)
	}
	if _, ok := got["decision_id"]; ok {
		t.Fatalf("a 409 carries a decision_id: %s", body)
	}
}

// TestQuarantinedVersionRefused: a quarantined version is refused 409 tool_definition_changed at the
// capability stage, with a denied decision row, before the executor; an unquarantined pinned version reaches the
// executor with its pinned definition on the call.
func TestQuarantinedVersionRefused(t *testing.T) {
	exec := &upstreamExecutor{}
	h, _ := upstreamHarness(t, exec, true, false)
	rec := post(t, h.gw, invocation(envelopeDoc("dataset.read", "staging", "RISK_LEVEL_V1_LOW"), 1, readArgs, false))
	assertErrorV1(t, rec, http.StatusConflict, "ERROR_CODE_V1_FAILED_PRECONDITION")
	assertDefinitionChanged(t, rec.Body.Bytes())
	if exec.calls.Load() != 0 {
		t.Fatalf("a quarantined version reached the executor %d times", exec.calls.Load())
	}
	if got := lastRecord(t, h); got.Outcome != outcomeDenied || got.Reason != ReasonDefinitionChanged || got.Decision.Stage != StageCapability {
		t.Fatalf("record %s/%s at %s, want denied/%s at %s", got.Outcome, got.Reason, got.Decision.Stage, ReasonDefinitionChanged, StageCapability)
	}
	if got := counterValue(t, h.registry, "toolgw_invocations_total", map[string]string{"result": "definition_changed", "stage": "capability"}); got != 1 {
		t.Fatalf("toolgw_invocations_total{definition_changed, capability} = %v, want 1", got)
	}

	open, _ := upstreamHarness(t, exec, false, false)
	if rec := post(t, open.gw, invocation(envelopeDoc("dataset.read", "staging", "RISK_LEVEL_V1_LOW"), 1, readArgs, false)); rec.Code != http.StatusOK {
		t.Fatalf("an unquarantined pinned version = %d %s", rec.Code, rec.Body.String())
	}
	if seen, _ := exec.seen.Load().(Call); seen.Upstream != upstreamRead {
		t.Fatalf("the executor saw upstream %+v, want %+v", seen.Upstream, upstreamRead)
	}
}

// TestDefinitionChangedQuarantines: an executor that finds the definition changed makes the call 409
// tool_definition_changed after its allowed row, with a failed row and one quarantine of exactly that call in its
// own tenant; without a Quarantiner, or when the quarantine fails, the answer is the same; any other executor
// error stays the 503 executor_error; the status and reason mapping holds for the refusal values themselves.
func TestDefinitionChangedQuarantines(t *testing.T) {
	exec := &upstreamExecutor{err: &DefinitionChangedError{Observed: observedDigest}}
	h, q := upstreamHarness(t, exec, false, false)
	rec := post(t, h.gw, invocation(envelopeDoc("dataset.read", "staging", "RISK_LEVEL_V1_LOW"), 1, readArgs, false))
	assertErrorV1(t, rec, http.StatusConflict, "ERROR_CODE_V1_FAILED_PRECONDITION")
	assertDefinitionChanged(t, rec.Body.Bytes())
	rows := recordsOf(h)
	if len(rows) != 2 || rows[0].Outcome != outcomeAllowed || rows[1].Outcome != outcomeFailed || rows[1].Reason != ReasonDefinitionChanged ||
		rows[1].Decision.Stage != StageExecutor {
		t.Fatalf("records = %+v, want allowed then failed/%s at %s", rows, ReasonDefinitionChanged, StageExecutor)
	}
	if got := counterValue(t, h.registry, "toolgw_invocations_total", map[string]string{"result": "definition_changed", "stage": "execute"}); got != 1 {
		t.Fatalf("toolgw_invocations_total{definition_changed, execute} = %v, want 1", got)
	}
	q.mu.Lock()
	if len(q.calls) != 1 || q.observed[0] != observedDigest || q.tenants[0] != tenantA || q.calls[0].Capability != "dataset.read" ||
		q.calls[0].ToolVersion != 1 || q.calls[0].Upstream != upstreamRead || q.calls[0].RequestID == "" {
		q.mu.Unlock()
		t.Fatalf("quarantines = %+v observed %v tenants %v", q.calls, q.observed, q.tenants)
	}
	q.mu.Unlock()

	for name, plain := range map[string]bool{"no quarantiner": true, "quarantine fails": false} {
		h2, q2 := upstreamHarness(t, exec, false, plain)
		q2.fail = true
		if rec := post(t, h2.gw, invocation(envelopeDoc("dataset.read", "staging", "RISK_LEVEL_V1_LOW"), 1, readArgs, false)); rec.Code != http.StatusConflict {
			t.Fatalf("%s: status %d %s, want 409", name, rec.Code, rec.Body.String())
		}
	}
	other, _ := upstreamHarness(t, &upstreamExecutor{err: errors.New("upstream down")}, false, false)
	assertErrorV1(t, post(t, other.gw, invocation(envelopeDoc("dataset.read", "staging", "RISK_LEVEL_V1_LOW"), 1, readArgs, false)), http.StatusServiceUnavailable, "ERROR_CODE_V1_UNAVAILABLE")
	if got := lastRecord(t, other); got.Reason != "executor_error" {
		t.Fatalf("another executor error recorded %s", got.Reason)
	}
	if status, code, _ := statusFor(definitionChanged()); status != http.StatusConflict || code != "ERROR_CODE_V1_FAILED_PRECONDITION" {
		t.Fatalf("statusFor(definitionChanged) = %d %s", status, code)
	}
	if reason := auditedReason(definitionChanged()); reason != ReasonDefinitionChanged {
		t.Fatalf("auditedReason(definitionChanged) = %s", reason)
	}
	if status, _, _ := statusFor(deny("environment_not_allowed")); status != http.StatusForbidden {
		t.Fatalf("a deny is %d, want 403", status)
	}
}
