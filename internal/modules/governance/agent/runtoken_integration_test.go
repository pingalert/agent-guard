//go:build integration

package agent

import (
	"context"
	"net/http"
	"sync"
	"testing"
	"time"

	"github.com/pingalert/agent-guard/internal/shared/runtoken"
)

// flakyRunTokens fails its first Issue (an issue failure that is not a passed lease), then signs "tok".
type flakyRunTokens struct {
	mu    sync.Mutex
	calls int
}

func (f *flakyRunTokens) Issue(_ runtoken.Subject, expiresAt time.Time) (string, runtoken.Claims, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls++
	if f.calls == 1 {
		return "", runtoken.Claims{}, runtoken.ErrInvalid
	}
	return "tok", runtoken.Claims{ExpiresAt: expiresAt.Truncate(time.Second)}, nil
}

// TestStartRunIssueFailureLeavesNothing (F38): through the handler, an issue failure answers 503 before
// any run-start hook runs (the hooks act outside the transaction: the run taint's Valkey write, the
// runtime hand-off) and commits nothing; a retry with the same Idempotency-Key and a working issuer
// starts the run with its token.
func TestStartRunIssueFailureLeavesNothing(t *testing.T) {
	fx := mustFixture(t)
	tenant := mustID(t)
	// The name is part of seedAgent's Idempotency-Key, which may not contain "token" (keyLeak).
	a := seedAgent(t, runHandler(fx.app), tenant, "issue-fail-a")
	runs := "/v1/agents/" + a.agent + "/runs"
	recorder := &startRecorder{}
	issuer := &flakyRunTokens{}
	handler := NewHandler(NewService(fx.app, WithPack(func(context.Context) bool { return true }), WithRunStartHook(recorder.hook),
		WithRunTokens(issuer, time.Hour)))

	before := tenantWrites(t, fx, tenant)
	rec := agentCall(t, handler, http.MethodPost, runs, tenant, a.agent, "agent-guard-hook.rt.1", runBody(a.version, ""))
	assertError(t, rec, 503, "ERROR_CODE_V1_UNAVAILABLE", "unavailable")
	noRunFields(t, rec)
	if len(recorder.runs) != 0 {
		t.Fatalf("a run-start hook ran before the issue failure: %+v", recorder.runs)
	}
	if after := tenantWrites(t, fx, tenant); after != before {
		t.Fatalf("the failed start wrote %v -> %v", before, after)
	}
	if got := keyWrites(t, fx, "agent-guard-hook.rt.1"); got != [2]int{} {
		t.Fatalf("the failed start's key has %v rows and events, want none", got)
	}

	retry := decodeOK[AgentRun](t, agentCall(t, handler, http.MethodPost, runs, tenant, a.agent, "agent-guard-hook.rt.1", runBody(a.version, "")), http.StatusCreated)
	if retry.RunToken != "tok" || retry.RunTokenExpiresAt == nil || !retry.RunTokenExpiresAt.Equal(retry.StartedAt.Add(time.Hour).Truncate(time.Second)) {
		t.Fatalf("retry = %+v, want the run with its token", retry)
	}
	if len(recorder.runs) != 1 || recorder.runs[0].ID != retry.ID || recorder.runs[0].RunToken != "" {
		t.Fatalf("run-start hook records = %+v, want the retried run once, without its token", recorder.runs)
	}
	if got := keyWrites(t, fx, "agent-guard-hook.rt.1"); got != [2]int{1, 1} {
		t.Fatalf("the retry's key has %v rows and events, want one", got)
	}
	if issuer.calls != 2 {
		t.Fatalf("issue calls = %d, want 2", issuer.calls)
	}
}
