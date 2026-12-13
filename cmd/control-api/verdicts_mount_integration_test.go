//go:build integration

// signed verdicts through the composed control API against PostgreSQL and Valkey
// (Testcontainers). The decision is written and signed by the Tool Gateway's own recorder with the
// verdict key control-api is configured with, and verified and replayed through the human chain.

package main

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	"github.com/pingalert/agent-guard/internal/exec/toolgw"
	"github.com/pingalert/agent-guard/internal/modules/governance/verdicts"
	"github.com/pingalert/agent-guard/internal/shared/audit/decisionlog"
	"github.com/pingalert/agent-guard/internal/shared/tenancy"
	"github.com/pingalert/agent-guard/internal/shared/types"
)

// TestVerdictsMounted: the three routes are served behind the chain under pack agp.policy (401
// anonymous, 403 without audit.read or agent.manage, 404 with the pack off); the public key is the
// configured verdict key's; a decision the gateway signed verifies; a decision without a stored
// input replays as input_unavailable; every verification and replay is audited.
func TestVerdictsMounted(t *testing.T) {
	key, err := decisionlog.ParseVerdictSeed([]byte(strings.Repeat("6f", 32)))
	if err != nil {
		t.Fatal(err)
	}
	fx := newCompFx(t, false, func(d *deps) { d.cfg.verdictKey = key })
	ctx, err := tenancy.WithTenant(context.Background(), tenantA)
	if err != nil {
		t.Fatal(err)
	}
	newID := func() string {
		id, err := types.NewUUIDv7()
		if err != nil {
			t.Fatal(err)
		}
		return id
	}
	if err = (toolgw.PostgresRecorder{DB: fx.app, Verdicts: key}).Record(ctx, toolgw.AuditRecord{RequestID: newID(), ActionID: newID(), PrincipalID: principalA,
		TraceID: "0123456789abcdef0123456789abcdef", SpanID: "0123456789abcdef", IdempotencyKey: "s6-mount-1", Capability: "crm.export", ToolVersion: 1,
		Environment: "local", Outcome: "denied", Reason: "no_capability", PolicyBundle: "demo-authz-v1@sha256:" + strings.Repeat("1", 64),
		EnvelopeSHA256: strings.Repeat("a", 64), Decision: toolgw.DecisionFacts{Stage: toolgw.StageCapability, PrincipalType: decisionlog.PrincipalUser}}); err != nil {
		t.Fatalf("gateway record: %v", err)
	}
	var id string
	if err = fx.admin.QueryRow(`SELECT id::text FROM policy_decisions WHERE tenant_id = $1 AND capability = 'crm.export'`, tenantA).Scan(&id); err != nil {
		t.Fatal(err)
	}
	verify, replay, publicKey := "/v1/governance/decisions/"+id+"/verify", "/v1/governance/decisions/"+id+"/replay", "/v1/governance/verdicts/public-key"

	for _, probe := range []struct{ method, path string }{{http.MethodGet, verify}, {http.MethodPost, replay}, {http.MethodGet, publicKey}} {
		if got := fx.call(t, probe.method, probe.path, "{}", "", "", ""); got.code != http.StatusUnauthorized {
			t.Errorf("anonymous %s = %d %s", probe.path, got.code, got.body)
		}
		if got := fx.call(t, probe.method, probe.path, "{}", sessB, csrfB, "s6-pack-off"); got.code != http.StatusNotFound {
			t.Errorf("pack-off %s = %d %s", probe.path, got.code, got.body)
		}
	}
	for _, probe := range []struct{ method, path string }{{http.MethodGet, verify}, {http.MethodPost, replay}} {
		if got := fx.call(t, probe.method, probe.path, "{}", sessReviewer, csrfR, "s6-reviewer"); got.code != http.StatusForbidden {
			t.Errorf("reviewer %s = %d %s", probe.path, got.code, got.body)
		}
	}

	got := fx.call(t, http.MethodGet, publicKey, "", sessionA, "", "")
	var pk verdicts.PublicKey
	if got.code != http.StatusOK || json.Unmarshal([]byte(got.body), &pk) != nil || pk.KeyID != key.KeyID() || pk.PublicKey != hex.EncodeToString(key.PublicKey()) {
		t.Fatalf("public key = %d %s", got.code, got.body)
	}
	got = fx.call(t, http.MethodGet, verify, "", sessionA, "", "")
	var result verdicts.VerifyResult
	if got.code != http.StatusOK || json.Unmarshal([]byte(got.body), &result) != nil || !result.Valid || result.Reason != verdicts.VerifyVerified ||
		result.KeyID == nil || *result.KeyID != key.KeyID() {
		t.Fatalf("verify = %d %s", got.code, got.body)
	}
	got = fx.call(t, http.MethodPost, replay, "{}", sessionA, csrfA, "s6-replay-1")
	var replayed verdicts.ReplayResult
	if got.code != http.StatusOK || json.Unmarshal([]byte(got.body), &replayed) != nil || replayed.Reason != verdicts.ReasonInputUnavailable || replayed.Same {
		t.Fatalf("replay = %d %s", got.code, got.body)
	}
	for action, want := range map[string]int{verdicts.ActionVerify: 1, verdicts.ActionReplay: 1} {
		if n := fx.countRows(t, `SELECT count(*) FROM audit_events WHERE tenant_id = $1 AND action = $2 AND resource = 'policy_decision'`, tenantA, action); n != want {
			t.Errorf("%s audit rows = %d, want %d", action, n, want)
		}
	}
}
