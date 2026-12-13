package a2a

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"testing"
)

// scenario is the recorded fixture testdata/alice-agent-b-prod-write.json, shared with the
// Tool Gateway integration test (read as data there; exec never imports this package).
type scenario struct {
	Alice     string          `json:"alice_principal_id"`
	Sponsor   string          `json:"sponsor_principal_id"`
	AgentA    string          `json:"agent_a_id"`
	AgentB    string          `json:"agent_b_id"`
	AgentC    string          `json:"agent_c_id"`
	AgentA0   json.RawMessage `json:"agent_a"`
	AgentB0   json.RawMessage `json:"agent_b"`
	AgentC0   json.RawMessage `json:"agent_c"`
	Grant     map[string]any  `json:"alice_grants_agent_a"`
	ProdWrite struct {
		Capability  string `json:"capability"`
		Environment string `json:"environment"`
	} `json:"prod_write"`
	Expect map[string]any `json:"expect"`
}

func loadScenario(t *testing.T) scenario {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("testdata", "alice-agent-b-prod-write.json"))
	if err != nil {
		t.Fatal(err)
	}
	var s scenario
	if err = json.Unmarshal(raw, &s); err != nil {
		t.Fatal(err)
	}
	return s
}

// TestTrustTierProdWriteNotInherited (unit): Alice grants Agent-A prod-write (a delegation
// covering the prod write in prod-saas) and grants Agent-B nothing. Agent-B holds no
// authority of its own, so it cannot originate any peer call; a peer call from A may hand B
// a tier no higher than A's own ceiling (downgrade allowed, upgrade denied); B holding
// internal does not satisfy a prod write, and B can never re-grant more than it holds.
// Unknown tiers fail closed.
func TestTrustTierProdWriteNotInherited(t *testing.T) {
	s := loadScenario(t)
	env := s.ProdWrite.Environment
	if !ProdEnvironment(env) || RequiredTier(env, false) != TierProdWrite {
		t.Fatalf("fixture prod write %s is not a prod-write action", env)
	}
	// Alice -> Agent-A delegation in prod-saas confers prod-write at depth 1.
	a := []Source{{Kind: SourceDelegation, Tier: GrantTier(env), Depth: 1, Root: s.Alice}}
	if a[0].Tier != TierProdWrite {
		t.Fatalf("Alice's prod grant confers %s", a[0].Tier)
	}
	// Agent-B was not granted: it has no source, so it holds nothing and cannot originate.
	if _, err := Resolve(nil, TierUntrusted); !errors.Is(err, ErrNoAuthority) {
		t.Fatalf("B with no grant resolves: %v", err)
	}
	if status, _ := StatusOf(ErrNoAuthority); status != 403 {
		t.Fatalf("no authority is %d, want 403", status)
	}
	// A may hand B a lower tier (downgrade allowed).
	src, err := Resolve(a, TierInternal)
	if err != nil || src.Depth != 1 {
		t.Fatalf("A grants B internal: %+v %v", src, err)
	}
	b := []Source{{Kind: SourcePeerCall, Tier: TierInternal, Depth: 2, Root: s.Alice}}
	// B's internal tier does not cover Alice's prod write: nothing is inherited from A.
	if Effective(b).Covers(RequiredTier(env, false)) {
		t.Fatal("Agent-B inherited Alice's prod write through A's authority")
	}
	if Effective(nil) != TierUntrusted || Effective(nil).Covers(TierInternal) {
		t.Fatal("an ungranted agent is not untrusted")
	}
	// B can never re-grant more than it holds (upgrade denied).
	if _, err = Resolve(b, TierProdWrite); !errors.Is(err, ErrTrustWidening) {
		t.Fatalf("B upgrades to prod-write: %v", err)
	}
	if status, code := StatusOf(ErrTrustWidening); status != 403 || code != "ERROR_CODE_V1_PERMISSION_DENIED" {
		t.Fatalf("widening maps to %d %s", status, code)
	}
	// A staging-only grant confers internal: A cannot hand anyone prod-write.
	staging := []Source{{Kind: SourceDelegation, Tier: GrantTier("staging"), Depth: 1, Root: s.Alice}}
	if staging[0].Tier != TierInternal {
		t.Fatalf("staging grant confers %s", staging[0].Tier)
	}
	if _, err = Resolve(staging, TierProdWrite); !errors.Is(err, ErrTrustWidening) {
		t.Fatalf("staging grant widened to prod-write: %v", err)
	}
	// Only an explicit prod-write grant from A gives B prod-write.
	if src, err = Resolve(a, TierProdWrite); err != nil || src.Tier != TierProdWrite {
		t.Fatalf("A grants B prod-write: %+v %v", src, err)
	}
	if !Effective([]Source{{Kind: SourcePeerCall, Tier: TierProdWrite, Depth: 2, Root: s.Alice}}).Covers(TierProdWrite) {
		t.Fatal("explicit prod-write grant not effective")
	}
	// The shallowest source that covers the request wins (depth is not inflated).
	mixed := []Source{{Kind: SourcePeerCall, Tier: TierProdWrite, Depth: 2, Root: s.Alice}, {Kind: SourceDelegation, Tier: TierProdWrite, Depth: 1, Root: s.Alice}}
	if src, err = Resolve(mixed, TierInternal); err != nil || src.Depth != 1 {
		t.Fatalf("shallowest source: %+v %v", src, err)
	}
	// A source with an unknown tier is ignored (fail closed), never promoted.
	if _, err = Resolve([]Source{{Kind: SourcePeerCall, Tier: Tier("root"), Depth: 1}}, TierUntrusted); !errors.Is(err, ErrNoAuthority) {
		t.Fatalf("unknown source tier accepted: %v", err)
	}

	for _, bad := range []string{"", "prod", "PROD-WRITE", "admin", "prod-write ", "internal\x00"} {
		if _, err = ParseTier(bad); !errors.Is(err, ErrInvalid) {
			t.Fatalf("ParseTier(%q) = %v", bad, err)
		}
	}
	for _, good := range []Tier{TierUntrusted, TierInternal, TierProdWrite} {
		if got, err := ParseTier(string(good)); err != nil || got != good {
			t.Fatalf("ParseTier(%s) = %s %v", good, got, err)
		}
	}
	if Tier("bogus").Covers(TierUntrusted) || TierUntrusted.Covers(Tier("bogus")) {
		t.Fatal("unknown tier covers or is covered")
	}
	// Required tier: prod writes need prod-write; a prod dry run or a non-prod write needs
	// internal; only a non-prod dry run is open to an untrusted peer.
	for _, tc := range []struct {
		env    string
		dryRun bool
		want   Tier
	}{
		{"prod-saas", false, TierProdWrite}, {"dedicated", false, TierProdWrite}, {"hybrid-control", false, TierProdWrite},
		{"hybrid-dp", false, TierProdWrite}, {"airgap", false, TierProdWrite}, {"prod-saas", true, TierInternal},
		{"staging", false, TierInternal}, {"staging", true, TierUntrusted}, {"local", true, TierUntrusted},
		{"unknown-env", true, TierProdWrite}, {"", false, TierProdWrite},
	} {
		if got := RequiredTier(tc.env, tc.dryRun); got != tc.want {
			t.Fatalf("RequiredTier(%q, %t) = %s, want %s", tc.env, tc.dryRun, got, tc.want)
		}
	}
	// Callee admission: a discovered (unmediated) agent is never a peer, and an observe-mode
	// callee cannot receive prod-write.
	if err = AdmitCallee(TierInternal, "discovered", "observe"); !errors.Is(err, ErrPrecondition) {
		t.Fatalf("discovered callee admitted: %v", err)
	}
	if err = AdmitCallee(TierProdWrite, "attached", "observe"); !errors.Is(err, ErrPrecondition) {
		t.Fatalf("observe callee admitted at prod-write: %v", err)
	}
	if err = AdmitCallee(TierInternal, "attached", "observe"); err != nil {
		t.Fatalf("observe callee at internal: %v", err)
	}
	if err = AdmitCallee(TierProdWrite, "hosted", "enforce"); err != nil {
		t.Fatalf("enforce callee at prod-write: %v", err)
	}
	if err = AdmitCallee(TierInternal, "hosted", "bogus"); !errors.Is(err, ErrPrecondition) {
		t.Fatalf("unknown control mode admitted: %v", err)
	}
}

// TestCoveragePercentMatchesP3Table: the A2A coverage view restates the
// coverage table (internal/exec/toolgw/observe.CoveragePercent, copied verbatim because a
// module may not import exec) and fails closed to unknown for anything outside it.
func TestCoveragePercentMatchesP3Table(t *testing.T) {
	for _, tc := range []struct {
		attachment, control, traces string
		want                        int
		ok                          bool
	}{
		{"hosted", "enforce", "required", 100, true},
		{"attached", "enforce", "required", 80, true},
		{"attached", "observe", "optional", 40, true},
		{"attached", "enforce", "off", 40, true},
		{"protocol", "observe", "off", 40, true},
		{"external", "observe", "off", 20, true},
		{"discovered", "observe", "off", 0, true},
		{"hosted", "observe", "required", 0, false},
		{"shadow", "observe", "off", 0, false},
		{"", "", "", 0, false},
		{"attached", "enforce", "bogus", 0, false},
		{"hosted", "bogus", "required", 0, false},
	} {
		got, ok := CoveragePercent(tc.attachment, tc.control, tc.traces)
		if ok != tc.ok || got != tc.want {
			t.Fatalf("CoveragePercent(%s,%s,%s) = %d %t", tc.attachment, tc.control, tc.traces, got, ok)
		}
	}
}
