//go:build integration

package toolgw

import (
	"context"
	"database/sql"
	"encoding/json"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/pingalert/agent-guard/internal/shared/audit/decisionlog"
	"github.com/prometheus/client_golang/prometheus"
)

// TestPeerCallDenyRecordsChainDiagnostics: against real Postgres (every migration, tenant RLS, the
// real delegation checker, the real Postgres-backed PeerCall guard and the signed recorder), a peer-call deny writes
// the guard's list in policy_decisions.chain_diagnostics: an expired source and a tier deny name the failing link;
// tenant A's hop naming tenant B's active PeerCall ends peer_call/unknown with only the asserted id; A's PeerCall
// resting on B's delegation ends delegation/unknown. An allowed hop, and every other row, has NULL. Each peer_call
// row's verdict still verifies: the column is not signed.
func TestPeerCallDenyRecordsChainDiagnostics(t *testing.T) {
	resetHooks()
	resetP4Hooks()
	resetP6Hooks()
	t.Cleanup(func() { resetHooks(); resetP4Hooks(); resetP6Hooks() })
	if err := RegisterLimiter(&allowLimiter{}); err != nil {
		t.Fatal(err)
	}
	s := loadA2AScenario(t)
	fx := startPostgres(t)
	const (
		grantA, grantB, grantExpired, grantForeign = "01999999-0000-7000-8000-00000000da01", "01999999-0000-7000-8000-00000000da02",
			"01999999-0000-7000-8000-00000000da03", "01999999-0000-7000-8000-00000000da04"
		pExpired, pInternal, pProd, pForeign, pOnForeign = "01999999-0000-7000-8000-00000000ca01", "01999999-0000-7000-8000-00000000ca02",
			"01999999-0000-7000-8000-00000000ca03", "01999999-0000-7000-8000-00000000ca04", "01999999-0000-7000-8000-00000000ca05"
	)
	cap, prod := s.ProdWrite.Capability, s.ProdWrite.Environment
	for _, tenant := range []string{tenantA, tenantB} {
		seedTools(t, fx.app, tenant, a2aTools)
	}
	seedAgent(t, fx.app, tenantA, s.AgentA, s.Sponsor)
	seedAgent(t, fx.app, tenantA, s.AgentB, s.Sponsor)
	now := time.Now().UTC()
	seedGrant(t, fx.app, tenantA, grantA, s.Alice, s.AgentA, "", s.Sponsor, 1, s.Grant.Capabilities, s.Grant.Environments, now.Add(-time.Hour), now.Add(24*time.Hour))
	// The P4 sub-delegation Alice->A->B lets Agent-B pass the chain check, so the PeerCall guard decides.
	seedGrant(t, fx.app, tenantA, grantB, s.AgentA, s.AgentB, grantA, s.Sponsor, 2, []string{cap}, []string{prod}, now.Add(-time.Hour), now.Add(12*time.Hour))
	// A grant to Agent-A that expired an hour ago: the source of pExpired only (granted by the sponsor, so the P4
	// check of Alice's chain never considers it).
	seedGrant(t, fx.app, tenantA, grantExpired, s.Sponsor, s.AgentA, "", s.Sponsor, 1, s.Grant.Capabilities, s.Grant.Environments, now.Add(-2*time.Hour), now.Add(-time.Hour))
	seedGrant(t, fx.app, tenantB, grantForeign, s.Alice, s.AgentA, "", s.Sponsor, 1, s.Grant.Capabilities, s.Grant.Environments, now.Add(-time.Hour), now.Add(24*time.Hour))
	depth := s.Expect.PeerCallDepth
	seedPeerCall(t, fx.app, tenantA, pExpired, s.AgentA, s.AgentB, s.Alice, cap, prod, "prod-write", depth, "delegation", grantExpired)
	seedPeerCall(t, fx.app, tenantA, pInternal, s.AgentA, s.AgentB, s.Alice, cap, prod, "internal", depth, "delegation", grantA)
	seedPeerCall(t, fx.app, tenantA, pProd, s.AgentA, s.AgentB, s.Alice, cap, prod, "prod-write", depth, "delegation", grantA)
	seedPeerCall(t, fx.app, tenantB, pForeign, s.AgentA, s.AgentB, s.Alice, cap, prod, "prod-write", depth, "delegation", grantForeign)
	seedPeerCall(t, fx.app, tenantA, pOnForeign, s.AgentA, s.AgentB, s.Alice, cap, prod, "prod-write", depth, "delegation", grantForeign)
	if err := InstallDelegationChecker(fx.app); err != nil {
		t.Fatal(err)
	}
	if err := InstallPeerCallGuard(fx.app); err != nil {
		t.Fatal(err)
	}
	if err := RegisterA2APack(func(context.Context) bool { return true }); err != nil {
		t.Fatal(err)
	}
	listener := newSideEffectListener(t)
	if err := RegisterExecutor(&listenerExecutor{url: listener.server.URL}); err != nil {
		t.Fatal(err)
	}
	signer, err := decisionlog.ParseVerdictSeed([]byte(strings.Repeat("5c", 32)))
	if err != nil {
		t.Fatal(err)
	}
	gw, err := New(Options{
		Authenticator: fakeAuth{trusted: trustedAgent(tenantA, s.AgentB)}, Capabilities: PostgresCapabilities{DB: fx.app}, Policy: allowAllPolicy(),
		Recorder: PostgresRecorder{DB: fx.app, Verdicts: signer}, PackEnabled: func(context.Context) bool { return true },
		Registerer: prometheus.NewRegistry(), Logger: quietLogger(), IdentityPackEnabled: func(context.Context) bool { return true },
	})
	if err != nil {
		t.Fatal(err)
	}
	call := func(key, peerCall string) int {
		t.Helper()
		return post(t, gw, invocation(peerEnvelope(s.AgentB, cap, prod, key, peerCall, s.Alice, s.AgentA), 1, mergeArgs, false)).Code
	}
	lk := func(position int, kind, id, result string) decisionlog.ChainLink {
		return decisionlog.ChainLink{Position: position, Kind: kind, ID: id, Result: result}
	}
	head := []decisionlog.ChainLink{lk(0, "root", s.Alice, "ok"), lk(1, "agent", s.AgentA, "ok")}
	tier := lk(2, "peer_call", pInternal, "tier")
	tier.HaveTier, tier.NeedTier = "internal", "prod-write"
	steps := []struct {
		key, peerCall string
		status        int
		reason        string
		want          []decisionlog.ChainLink
	}{
		{"chain-expired-source", pExpired, 403, "a2a_source_inactive", append(append([]decisionlog.ChainLink(nil), head...), lk(2, "peer_call", pExpired, "ok"), lk(3, "delegation", grantExpired, "expired"))},
		{"chain-tier", pInternal, 403, "a2a_trust_tier", append(append([]decisionlog.ChainLink(nil), head...), tier)},
		{"chain-allowed", pProd, 200, "policy_allow", nil},
		{"chain-foreign-peer-call", pForeign, 403, "a2a_peer_unknown", append(append([]decisionlog.ChainLink(nil), head...), lk(2, "peer_call", pForeign, "unknown"))},
		{"chain-foreign-grant", pOnForeign, 403, "a2a_source_inactive", append(append([]decisionlog.ChainLink(nil), head...), lk(2, "peer_call", pOnForeign, "ok"), lk(3, "delegation", grantForeign, "unknown"))},
	}
	for _, step := range steps {
		if got := call(step.key, step.peerCall); got != step.status {
			t.Fatalf("%s = %d, want %d", step.key, got, step.status)
		}
	}

	rows, err := fx.admin.Query(`SELECT d.id::text, d.tenant_id::text, d.occurred_at, d.outcome, d.stage, d.reason, d.policy_bundle, d.input_json::text,
		d.policy_outcome, d.signature, d.key_id, d.alternative_tool, d.alternative_args, d.alternative_reason, d.chain_diagnostics::text
		FROM policy_decisions d WHERE d.tenant_id = $1 ORDER BY d.occurred_at, d.id`, tenantA)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	ring := decisionlog.OneKeyVerdictKeyring(signer.PublicKey())
	i := 0
	for rows.Next() {
		var id, tenant, outcome, stage, reason, bundle string
		var at time.Time
		var input, policyOutcome, signature, keyID, altTool, altArgs, altReason, chain sql.NullString
		if err = rows.Scan(&id, &tenant, &at, &outcome, &stage, &reason, &bundle, &input, &policyOutcome, &signature, &keyID, &altTool, &altArgs, &altReason, &chain); err != nil {
			t.Fatal(err)
		}
		if i >= len(steps) {
			t.Fatalf("an extra decision row: %s %s %s", stage, outcome, reason)
		}
		step := steps[i]
		i++
		if reason != step.reason {
			t.Fatalf("%s: row reason %s, want %s", step.key, reason, step.reason)
		}
		if step.want == nil {
			if chain.Valid {
				t.Fatalf("%s: a %s/%s row carries chain_diagnostics %s", step.key, stage, outcome, chain.String)
			}
			continue
		}
		if stage != StagePeerCall || outcome != "denied" || !chain.Valid {
			t.Fatalf("%s: row %s/%s chain %v", step.key, stage, outcome, chain)
		}
		var got []decisionlog.ChainLink
		if err = json.Unmarshal([]byte(chain.String), &got); err != nil || !reflect.DeepEqual(got, step.want) {
			t.Fatalf("%s: chain_diagnostics %s, want %+v (%v)", step.key, chain.String, step.want, err)
		}
		for _, leak := range []string{tenantB, `"field"`, "have_tier", "need_tier"} {
			if step.reason != "a2a_trust_tier" && strings.Contains(chain.String, leak) {
				t.Fatalf("%s: chain_diagnostics carry %q: %s", step.key, leak, chain.String)
			}
		}
		// The verdict covers the row as it did before: it still verifies, over its stage.
		var canonical []byte
		if input.Valid {
			var ok bool
			if canonical, ok = decisionlog.CanonicalInput([]byte(input.String)); !ok {
				t.Fatalf("%s: stored input is not canonical", step.key)
			}
		}
		verdict := decisionlog.NewVerdictWithAlternative(id, tenant, at.UTC(), canonical, bundle, outcome, policyOutcome.String,
			decisionlog.Alternative{Tool: altTool.String, Args: []byte(altArgs.String), Reason: altReason.String})
		if !signature.Valid {
			t.Fatalf("%s: the row is unsigned", step.key)
		}
		if result, version := ring.VerifyRow(verdict, stage, keyID.String, signature.String); result != decisionlog.VerdictVerified || version != 2 {
			t.Fatalf("%s: verdict %s (v%d)", step.key, result, version)
		}
	}
	if err = rows.Err(); err != nil {
		t.Fatal(err)
	}
	if i != len(steps) {
		t.Fatalf("decision rows = %d, want %d", i, len(steps))
	}
	if n := countOf(t, fx.admin, `SELECT count(*) FROM policy_decisions WHERE chain_diagnostics IS NOT NULL AND tenant_id <> $1`, tenantA); n != 0 {
		t.Fatalf("%d rows of another tenant carry chain_diagnostics", n)
	}
}
