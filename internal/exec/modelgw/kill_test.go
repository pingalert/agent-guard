package modelgw

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/pingalert/agent-guard/internal/shared/kill"
	"github.com/pingalert/agent-guard/internal/shared/taint"
)

// snapshotChecker decides with kill.Evaluate over its records (all of the subject's tenant) and records
// every subject; err set answers no decision.
type snapshotChecker struct {
	mu      sync.Mutex
	records []kill.KillRecord
	err     error
	seen    []kill.Subject
}

func (c *snapshotChecker) Check(_ context.Context, s kill.Subject) (kill.Decision, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.seen = append(c.seen, s)
	if c.err != nil {
		return kill.Decision{}, c.err
	}
	return kill.Evaluate(kill.KillSnapshotV1{TenantID: s.TenantID, Entries: c.records}, s, time.Now()), nil
}

func (c *snapshotChecker) subjects() []kill.Subject {
	c.mu.Lock()
	defer c.mu.Unlock()
	return append([]kill.Subject(nil), c.seen...)
}

const (
	killOne      = "01999999-2000-7000-8000-0000000000f1"
	otherVersion = "01999999-2000-7000-8000-0000000000c9"
)

func liveKill(scope kill.Scope, scopeID, owner string) kill.KillRecord {
	return kill.KillRecord{ID: killOne, TenantID: tenantA, Scope: scope, ScopeID: scopeID, AgentID: owner,
		CreatedAt: time.Now().Add(-time.Minute).UTC()}
}

// killCase is a harness with a fake recorder, a clean run-taint reader, an in-memory budget and the
// kill stage over checker (install false leaves the stage out).
func newKillCase(t *testing.T, checker *snapshotChecker, install bool) rtCase {
	t.Helper()
	c := rtCase{recorder: &fakeRecorder{}, reader: &fakeRunReader{}, budget: &memBudget{}}
	opts := harnessOptions{recorder: c.recorder, budget: c.budget, visibility: visibilityOf(taint.VisibilityPrivate),
		runTaint: &RunTaint{Reader: c.reader}}
	if install {
		guard, err := kill.NewGuard(checker)
		if err != nil {
			t.Fatal(err)
		}
		opts.kill = guard
	}
	c.h = newHarness(t, opts)
	return c
}

// post sends the public prompt with the attribution fields (nil: unattributed) and purpose ("" keeps
// the fixture's).
func (c rtCase) post(t *testing.T, fields map[string]any, purpose string) apiResult {
	t.Helper()
	body := completion(c.h.fixture.Prompts["public"], fmt.Sprintf("idem-kill-%d", runTaintIdem.Add(1)))
	if purpose != "" {
		body["purpose"] = purpose
	}
	if fields != nil {
		body = attributed(body, fields)
	}
	return c.h.post(t, tenantA, body)
}

var (
	namingRun   = map[string]any{"agent_id": recAgent, "agent_run_id": recRun}
	namingAgent = map[string]any{"agent_id": recAgent}
)

func wantCompleted(t *testing.T, got apiResult) {
	t.Helper()
	if got.status != http.StatusOK {
		t.Fatalf("completion = %d %v, want 200", got.status, got.body)
	}
}

// TestKillStageRefusesBeforeAnythingIsSpent (F3-F5): the model gateway decides every completion
// through the kill guard once the attribution is resolved and before the run taint, the key, the prompt,
// the budget and the provider; a refusal is 403 with its reason on the audit row and a digest-only log
// line, a guard that cannot decide is 503, and the subject has no tool, and no version for an agent named
// without a run.
func TestKillStageRefusesBeforeAnythingIsSpent(t *testing.T) {
	t.Run("1 no kill", func(t *testing.T) {
		c := newKillCase(t, &snapshotChecker{}, true)
		wantCompleted(t, c.post(t, namingRun, ""))
	})
	t.Run("2 agent kill, completion naming the run", func(t *testing.T) {
		c := newKillCase(t, &snapshotChecker{records: []kill.KillRecord{liveKill(kill.ScopeAgent, recAgent, "")}}, true)
		got := c.post(t, namingRun, "")
		c.assertRefused(t, got, http.StatusForbidden, "ERROR_CODE_V1_PERMISSION_DENIED", kill.ReasonKillSwitch)
		c.assertNothingSpent(t)
		if reads := c.reader.readLog(); len(reads) != 0 {
			t.Fatalf("run taint read before the kill refused: %v", reads)
		}
		sum := sha256.Sum256([]byte(killOne))
		if line := c.logLine(t, "modelgw.kill_denied"); line["reason"] != kill.ReasonKillSwitch || line["kill_id_sha256"] != hex.EncodeToString(sum[:]) {
			t.Fatalf("kill_denied line = %v", line)
		}
		for _, id := range []string{tenantA, recRun, killOne} {
			if strings.Contains(c.h.logs.String(), id) {
				t.Fatalf("logs carry %s:\n%s", id, c.h.logs.String())
			}
		}
	})
	t.Run("3 agent kill, unattributed completion", func(t *testing.T) {
		c := newKillCase(t, &snapshotChecker{records: []kill.KillRecord{liveKill(kill.ScopeAgent, recAgent, "")}}, true)
		wantCompleted(t, c.post(t, nil, ""))
	})
	t.Run("4 tenant kill, unattributed completion", func(t *testing.T) {
		c := newKillCase(t, &snapshotChecker{records: []kill.KillRecord{liveKill(kill.ScopeTenant, tenantA, "")}}, true)
		c.assertRefused(t, c.post(t, nil, ""), http.StatusForbidden, "ERROR_CODE_V1_PERMISSION_DENIED", kill.ReasonKillSwitch)
		c.assertNothingSpent(t)
	})
	t.Run("5 purpose kill", func(t *testing.T) {
		c := newKillCase(t, &snapshotChecker{records: []kill.KillRecord{liveKill(kill.ScopePurpose, "eval.judge", "")}}, true)
		c.assertRefused(t, c.post(t, namingRun, ""), http.StatusForbidden, "ERROR_CODE_V1_PERMISSION_DENIED", kill.ReasonKillSwitch)
		c.assertNothingSpent(t)
		wantCompleted(t, c.post(t, namingRun, "eval.other"))
	})
	t.Run("6 tool kill", func(t *testing.T) {
		c := newKillCase(t, &snapshotChecker{records: []kill.KillRecord{liveKill(kill.ScopeTool, "github.pr.merge", "")}}, true)
		wantCompleted(t, c.post(t, namingRun, ""))
	})
	t.Run("7 owned version kill, agent named without a run", func(t *testing.T) {
		c := newKillCase(t, &snapshotChecker{records: []kill.KillRecord{liveKill(kill.ScopeAgentVersion, otherVersion, recAgent)}}, true)
		c.assertRefused(t, c.post(t, namingAgent, ""), http.StatusForbidden, "ERROR_CODE_V1_PERMISSION_DENIED", kill.ReasonVersionUnproven)
		c.assertNothingSpent(t)
	})
	t.Run("8 unowned version kill, agent named without a run", func(t *testing.T) {
		c := newKillCase(t, &snapshotChecker{records: []kill.KillRecord{liveKill(kill.ScopeAgentVersion, otherVersion, "")}}, true)
		wantCompleted(t, c.post(t, namingAgent, ""))
	})
	t.Run("9 unowned version kill, completion naming the run", func(t *testing.T) {
		checker := &snapshotChecker{records: []kill.KillRecord{liveKill(kill.ScopeAgentVersion, otherVersion, "")}}
		c := newKillCase(t, checker, true)
		wantCompleted(t, c.post(t, namingRun, ""))
		want := []kill.Subject{{TenantID: tenantA, AgentID: recAgent, AgentVersionID: recVersion, Purpose: "eval.judge",
			NotApplicable: []kill.Scope{kill.ScopeTool}}}
		if got := checker.subjects(); !reflect.DeepEqual(got, want) {
			t.Fatalf("subjects = %+v, want %+v", got, want)
		}
	})
	t.Run("10 checker error", func(t *testing.T) {
		c := newKillCase(t, &snapshotChecker{err: errors.New("kills unreadable")}, true)
		c.assertRefused(t, c.post(t, namingRun, ""), http.StatusServiceUnavailable, "ERROR_CODE_V1_UNAVAILABLE", "kill_unavailable")
		c.assertNothingSpent(t)
		c.logLine(t, "modelgw.kill_unavailable")
		if reads := c.reader.readLog(); len(reads) != 0 {
			t.Fatalf("run taint read although the kill could not be decided: %v", reads)
		}
	})
	t.Run("11 not installed", func(t *testing.T) {
		c := newKillCase(t, &snapshotChecker{records: []kill.KillRecord{liveKill(kill.ScopeAgent, recAgent, "")}}, false)
		wantCompleted(t, c.post(t, namingRun, ""))
	})
}
