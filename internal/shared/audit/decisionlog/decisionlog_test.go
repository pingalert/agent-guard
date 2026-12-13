package decisionlog

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/pingalert/agent-guard/internal/shared/policy"
	"github.com/pingalert/agent-guard/internal/shared/tenancy"
)

const (
	unitTenant    = "01999999-0000-7000-8000-00000000d001"
	unitPrincipal = "01999999-0000-7000-8000-00000000d002"
	unitRequest   = "01999999-0000-7000-8000-00000000d003"
	unitAudit     = "01999999-0000-7000-8000-00000000d004"
	unitAgent     = "01999999-0000-7000-8000-00000000d005"
	unitRun       = "01999999-0000-7000-8000-00000000d006"
)

func validEntry() Entry {
	return Entry{AuditEventID: unitAudit, OccurredAt: time.Date(2026, 10, 11, 9, 0, 0, 0, time.UTC), Outcome: OutcomeDenied, Stage: "policy",
		Reason: "policy_unmatched", Capability: "kb.search", ToolVersion: 1, Environment: "local", PrincipalType: PrincipalUser,
		PolicyBundle: "demo-authz-v1@sha256:" + strings.Repeat("a", 64), RequestID: unitRequest}
}

// TestNormalizeRefusesWhatTheTableWould: every fact the table constrains is refused before the
// insert with ErrInvalid, and the two documented defaults and cuts are applied.
func TestNormalizeRefusesWhatTheTableWould(t *testing.T) {
	got, err := normalize(validEntry())
	if err != nil || !reflect.DeepEqual(got.Reasons, []string{"policy_unmatched"}) {
		t.Fatalf("valid entry: %+v %v", got, err)
	}
	score, high, negative := 88, 101, -1
	agent := func(e *Entry) { e.PrincipalType, e.AgentID = PrincipalAgent, unitAgent }
	for name, mutate := range map[string]func(*Entry){
		"audit event":            func(e *Entry) { e.AuditEventID = "not-a-uuid" },
		"no timestamp":           func(e *Entry) { e.OccurredAt = time.Time{} },
		"outcome":                func(e *Entry) { e.Outcome = "success" },
		"stage":                  func(e *Entry) { e.Stage = "" },
		"stage grammar":          func(e *Entry) { e.Stage = "Policy" },
		"reason":                 func(e *Entry) { e.Reason = "policy unmatched" },
		"a reason of the gate":   func(e *Entry) { e.Reasons = []string{"unmatched", "Risk High"} },
		"no capability":          func(e *Entry) { e.Capability = "" },
		"no environment":         func(e *Entry) { e.Environment = "\x00" },
		"principal type":         func(e *Entry) { e.PrincipalType = "" },
		"unknown principal type": func(e *Entry) { e.PrincipalType = "robot" },
		"agent id":               func(e *Entry) { agent(e); e.AgentID = "agent-1" },
		"run without an agent":   func(e *Entry) { e.AgentRunID = unitRun },
		"agent id of a user":     func(e *Entry) { e.AgentID = unitAgent },
		"delegation id":          func(e *Entry) { e.DelegationID = "grant-1" },
		"approval id":            func(e *Entry) { e.ApprovalID = "approval-1" },
		"kill id":                func(e *Entry) { e.KillID = "kill-1" },
		"score out of range":     func(e *Entry) { e.RiskScore, e.RiskDecision = &high, "deny" },
		"score without a band":   func(e *Entry) { e.RiskScore = &score },
		"unknown band":           func(e *Entry) { e.RiskDecision = "maybe" },
		"no request id":          func(e *Entry) { e.RequestID = "" },
		"policy bundle too long": func(e *Entry) { e.PolicyBundle = strings.Repeat("b", 257) },
		// a steered row names its alternative tool, and only a steered row has one.
		"steered without an alternative": func(e *Entry) { e.Outcome = OutcomeSteered },
		"an alternative on a denied row": func(e *Entry) { e.AlternativeTool = "kb.search" },
		"an alternative that is no tool": func(e *Entry) { e.Outcome, e.AlternativeTool = OutcomeSteered, "KB Search" },
		"an alternative name too long":   func(e *Entry) { e.Outcome, e.AlternativeTool = OutcomeSteered, "a."+strings.Repeat("b", 127) },
		// the classifier is <id>@<version> in guardrail.ParseIdentity's grammar, its score
		// 0..100 and only with a classifier.
		"a classifier without @":     func(e *Entry) { e.Classifier = "modelgw:mock-echo" },
		"an uppercase classifier":    func(e *Entry) { e.Classifier = "Modelgw:mock-echo@injection-classify.v1" },
		"a 97-character id":          func(e *Entry) { e.Classifier = "a" + strings.Repeat("b", 96) + "@v1" },
		"a classifier score -1":      func(e *Entry) { e.Classifier, e.ClassifierScore = "modelgw:m@v1", &negative },
		"a classifier score 101":     func(e *Entry) { e.Classifier, e.ClassifierScore = "modelgw:m@v1", &high },
		"a score without classifier": func(e *Entry) { e.ClassifierScore = &score },
	} {
		e := validEntry()
		mutate(&e)
		if _, err := normalize(e); !errors.Is(err, ErrInvalid) {
			t.Errorf("%s: err = %v, want ErrInvalid", name, err)
		}
	}

	steered := validEntry()
	steered.Outcome, steered.Reason, steered.Reasons, steered.AlternativeTool = OutcomeSteered, "policy_steer", []string{"steer"}, "kb.search"
	if got, err := normalize(steered); err != nil || got.AlternativeTool != "kb.search" {
		t.Fatalf("steered entry: %+v %v", got, err)
	}

	full := validEntry()
	agent(&full)
	full.AgentRunID, full.RiskScore, full.RiskDecision, full.Reasons = unitRun, &score, "approve", []string{"risk_high", "unmatched"}
	full.Capability, full.Environment = strings.Repeat("c", 300)+"\x00", strings.Repeat("é", 70)
	got, err = normalize(full)
	if err != nil {
		t.Fatal(err)
	}
	if len(got.Capability) != 256 || len([]rune(got.Environment)) != 64 || !reflect.DeepEqual(got.Reasons, []string{"risk_high", "unmatched"}) {
		t.Fatalf("cuts: capability %d, environment %d, reasons %v", len(got.Capability), len([]rune(got.Environment)), got.Reasons)
	}
	many := validEntry()
	for i := 0; i < 40; i++ {
		many.Reasons = append(many.Reasons, "unmatched")
	}
	if got, err = normalize(many); err != nil || len(got.Reasons) != maxReasons {
		t.Fatalf("reasons cap: %d %v", len(got.Reasons), err)
	}
	zero, hundred := 0, 100
	for name, mutate := range map[string]func(*Entry){
		"a classifier with no score": func(e *Entry) { e.Classifier = "modelgw:mock-echo@injection-classify.v1" },
		"a classifier score 0":       func(e *Entry) { e.Classifier, e.ClassifierScore = "modelgw:m@v1", &zero },
		"a classifier score 100":     func(e *Entry) { e.Classifier, e.ClassifierScore = "modelgw:m@v1", &hundred },
		"the longest classifier":     func(e *Entry) { e.Classifier = "a" + strings.Repeat("b", 95) + "@" + strings.Repeat("v", 64) },
	} {
		e := validEntry()
		mutate(&e)
		got, err := normalize(e)
		if err != nil || got.Classifier != e.Classifier || (e.ClassifierScore == nil) != (got.ClassifierScore == nil) ||
			e.ClassifierScore != nil && *got.ClassifierScore != *e.ClassifierScore {
			t.Errorf("%s: %+v %v", name, got, err)
		}
	}
	if _, err = InsertTx(context.Background(), nil, validEntry()); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("nil transaction: %v", err)
	}
	normalizeChainDiagnostics(t)
}

const (
	chainRoot  = "01999999-0000-7000-8000-00000000d0a0"
	chainAgent = "01999999-0000-7000-8000-00000000d0f1"
	chainPeer  = "01999999-0000-7000-8000-00000000d0c1"
	chainGrant = "01999999-0000-7000-8000-00000000d0d1"
)

// chainOf numbers links 0, 1, 2, ... as the guard does.
func chainOf(links ...ChainLink) []ChainLink {
	for i := range links {
		links[i].Position = i
	}
	return links
}

// peerChain is a guard list: the root, one agent and the named PeerCall all ok, then the given entries.
func peerChain(rest ...ChainLink) []ChainLink {
	return chainOf(append([]ChainLink{{Kind: "root", ID: chainRoot, Result: "ok"}, {Kind: "agent", ID: chainAgent, Result: "ok"},
		{Kind: "peer_call", ID: chainPeer, Result: "ok"}}, rest...)...)
}

// normalizeChainDiagnostics: chain_diagnostics are kept only on a peer_call deny, only in the shape
// ValidChainDiagnostics accepts (at most 16 entries, positions in order, root then agents then the named PeerCall
// then its sources, every entry ok but the last, each value in its closed set and allowed for its kind).
func normalizeChainDiagnostics(t *testing.T) {
	t.Helper()
	peerDeny := func(links []ChainLink) Entry {
		e := validEntry()
		e.Stage, e.Reason, e.ChainDiagnostics = "peer_call", "a2a_source_inactive", links
		return e
	}
	sixteen := peerChain()
	for len(sixteen) < 15 {
		sixteen = append(sixteen, ChainLink{Kind: "peer_call", ID: chainPeer, Result: "ok"})
	}
	sixteen = chainOf(append(sixteen, ChainLink{Kind: "delegation", ID: chainGrant, Result: "expired"})...)
	accepted := map[string][]ChainLink{
		"16 entries":         sixteen,
		"root is an agent":   chainOf(ChainLink{Kind: "root", ID: chainRoot, Result: "is_agent"}),
		"agent not live":     chainOf(ChainLink{Kind: "root", ID: chainRoot, Result: "ok"}, ChainLink{Kind: "agent", ID: chainAgent, Result: "not_live"}),
		"named missing":      chainOf(ChainLink{Kind: "root", ID: chainRoot, Result: "ok"}, ChainLink{Kind: "agent", ID: chainAgent, Result: "ok"}, ChainLink{Kind: "peer_call", Result: "missing"}),
		"named mismatch":     chainOf(ChainLink{Kind: "root", ID: chainRoot, Result: "ok"}, ChainLink{Kind: "agent", ID: chainAgent, Result: "ok"}, ChainLink{Kind: "peer_call", ID: chainPeer, Result: "mismatch", Field: "chain_depth"}),
		"named tier":         chainOf(ChainLink{Kind: "root", ID: chainRoot, Result: "ok"}, ChainLink{Kind: "agent", ID: chainAgent, Result: "ok"}, ChainLink{Kind: "peer_call", ID: chainPeer, Result: "tier", HaveTier: "internal", NeedTier: "prod-write"}),
		"named tier unknown": chainOf(ChainLink{Kind: "root", ID: chainRoot, Result: "ok"}, ChainLink{Kind: "agent", ID: chainAgent, Result: "ok"}, ChainLink{Kind: "peer_call", ID: chainPeer, Result: "tier", NeedTier: "internal"}),
		"source invalid":     peerChain(ChainLink{Kind: "source", Result: "invalid"}),
		"delegation not yet": peerChain(ChainLink{Kind: "delegation", ID: chainGrant, Result: "not_yet_valid"}),
		"upstream suspended": peerChain(ChainLink{Kind: "peer_call", ID: chainPeer, Result: "suspended"}),
		"delegation invalid": peerChain(ChainLink{Kind: "delegation", Result: "invalid"}),
	}
	for name, links := range accepted {
		if !ValidChainDiagnostics(links) {
			t.Errorf("%s: ValidChainDiagnostics refused %+v", name, links)
		}
		got, err := normalize(peerDeny(links))
		if err != nil || !reflect.DeepEqual(got.ChainDiagnostics, links) {
			t.Errorf("%s: normalize = %+v, %v", name, got.ChainDiagnostics, err)
		}
	}
	seventeen := append(append(peerChain(), ChainLink{Kind: "peer_call", ID: chainPeer, Result: "ok"}), sixteen[3:]...)
	if len(seventeen) != 17 || len(sixteen) != 16 {
		t.Fatalf("setup: %d and %d entries", len(sixteen), len(seventeen))
	}
	refused := map[string][]ChainLink{
		"17 entries": chainOf(seventeen...),
		"position out of order": func() []ChainLink {
			l := peerChain(ChainLink{Kind: "delegation", ID: chainGrant, Result: "expired"})
			l[1].Position = 2
			return l
		}(),
		"position from 1": func() []ChainLink {
			l := chainOf(ChainLink{Kind: "root", ID: chainRoot, Result: "is_agent"})
			l[0].Position = 1
			return l
		}(),
		"an ok last entry":                peerChain(),
		"a non-ok middle":                 chainOf(ChainLink{Kind: "root", ID: chainRoot, Result: "is_agent"}, ChainLink{Kind: "agent", ID: chainAgent, Result: "not_live"}),
		"unknown kind":                    peerChain(ChainLink{Kind: "grant", ID: chainGrant, Result: "invalid"}),
		"unknown result":                  peerChain(ChainLink{Kind: "delegation", ID: chainGrant, Result: "stale"}),
		"unknown result alone":            chainOf(ChainLink{Kind: "root", ID: chainRoot, Result: "bogus"}),
		"unknown field":                   chainOf(ChainLink{Kind: "root", ID: chainRoot, Result: "ok"}, ChainLink{Kind: "agent", ID: chainAgent, Result: "ok"}, ChainLink{Kind: "peer_call", ID: chainPeer, Result: "mismatch", Field: "trust_tier"}),
		"mismatch without field":          chainOf(ChainLink{Kind: "root", ID: chainRoot, Result: "ok"}, ChainLink{Kind: "agent", ID: chainAgent, Result: "ok"}, ChainLink{Kind: "peer_call", ID: chainPeer, Result: "mismatch"}),
		"field without mismatch":          peerChain(ChainLink{Kind: "delegation", ID: chainGrant, Result: "expired", Field: "capability"}),
		"unknown need tier":               chainOf(ChainLink{Kind: "root", ID: chainRoot, Result: "ok"}, ChainLink{Kind: "agent", ID: chainAgent, Result: "ok"}, ChainLink{Kind: "peer_call", ID: chainPeer, Result: "tier", NeedTier: "root"}),
		"unknown have tier":               chainOf(ChainLink{Kind: "root", ID: chainRoot, Result: "ok"}, ChainLink{Kind: "agent", ID: chainAgent, Result: "ok"}, ChainLink{Kind: "peer_call", ID: chainPeer, Result: "tier", HaveTier: "PROD-WRITE", NeedTier: "prod-write"}),
		"tier without need":               chainOf(ChainLink{Kind: "root", ID: chainRoot, Result: "ok"}, ChainLink{Kind: "agent", ID: chainAgent, Result: "ok"}, ChainLink{Kind: "peer_call", ID: chainPeer, Result: "tier", HaveTier: "internal"}),
		"tiers on a non-tier":             peerChain(ChainLink{Kind: "delegation", ID: chainGrant, Result: "expired", NeedTier: "internal"}),
		"non-uuid id":                     peerChain(ChainLink{Kind: "delegation", ID: "grant-1", Result: "expired"}),
		"is_agent on a delegation":        peerChain(ChainLink{Kind: "delegation", ID: chainGrant, Result: "is_agent"}),
		"tier on the root":                chainOf(ChainLink{Kind: "root", ID: chainRoot, Result: "tier", NeedTier: "internal"}),
		"mismatch on a source":            peerChain(ChainLink{Kind: "peer_call", ID: chainPeer, Result: "mismatch", Field: "capability"}),
		"missing on a source":             peerChain(ChainLink{Kind: "peer_call", Result: "missing"}),
		"not_live on a delegation":        peerChain(ChainLink{Kind: "delegation", ID: chainGrant, Result: "not_live"}),
		"ok on a bare source":             chainOf(append(peerChain()[:3], ChainLink{Kind: "source", Result: "ok"}, ChainLink{Kind: "delegation", ID: chainGrant, Result: "expired"})...),
		"root not first":                  chainOf(ChainLink{Kind: "agent", ID: chainAgent, Result: "not_live"}),
		"two roots":                       chainOf(ChainLink{Kind: "root", ID: chainRoot, Result: "ok"}, ChainLink{Kind: "root", ID: chainRoot, Result: "is_agent"}),
		"agent after the peer call":       peerChain(ChainLink{Kind: "agent", ID: chainAgent, Result: "not_live"}),
		"delegation before the peer call": chainOf(ChainLink{Kind: "root", ID: chainRoot, Result: "ok"}, ChainLink{Kind: "delegation", ID: chainGrant, Result: "expired"}),
	}
	for name, links := range refused {
		if ValidChainDiagnostics(links) {
			t.Errorf("%s: ValidChainDiagnostics accepted %+v", name, links)
		}
		if _, err := normalize(peerDeny(links)); !errors.Is(err, ErrInvalid) {
			t.Errorf("%s: normalize err = %v, want ErrInvalid", name, err)
		}
	}
	if ValidChainDiagnostics(nil) || ValidChainDiagnostics([]ChainLink{}) {
		t.Error("an empty list is valid")
	}
	// Only a peer_call deny carries them.
	good := peerChain(ChainLink{Kind: "delegation", ID: chainGrant, Result: "expired"})
	for name, mutate := range map[string]func(*Entry){
		"stage policy":    func(e *Entry) { e.Stage = "policy" },
		"stage kill":      func(e *Entry) { e.Stage = "kill" },
		"outcome allowed": func(e *Entry) { e.Outcome, e.Reason = OutcomeAllowed, "policy_allow" },
		"outcome failed":  func(e *Entry) { e.Outcome = OutcomeFailed },
	} {
		e := peerDeny(good)
		mutate(&e)
		if _, err := normalize(e); !errors.Is(err, ErrInvalid) {
			t.Errorf("%s with diagnostics: err = %v, want ErrInvalid", name, err)
		}
	}
	// None is no list, on every stage; normalize keeps its own copy.
	if got, err := normalize(peerDeny(nil)); err != nil || got.ChainDiagnostics != nil {
		t.Fatalf("no diagnostics: %+v %v", got.ChainDiagnostics, err)
	}
	kept := peerChain(ChainLink{Kind: "delegation", ID: chainGrant, Result: "expired"})
	got, err := normalize(peerDeny(kept))
	if err != nil {
		t.Fatal(err)
	}
	kept[3].Result = "revoked"
	if got.ChainDiagnostics[3].Result != "expired" {
		t.Fatal("normalize shares the caller's list")
	}
}

func TestCursorRoundTripAndRefusals(t *testing.T) {
	at := time.Date(2026, 10, 11, 9, 30, 15, 123456000, time.UTC)
	cursor := encodeCursor(at, unitAudit)
	gotAt, gotID, err := decodeCursor(cursor)
	if err != nil || !gotAt.Equal(at) || gotID != unitAudit {
		t.Fatalf("round trip = %v %s %v", gotAt, gotID, err)
	}
	for _, bad := range []string{"", "not base64!", "djEuMTIz", strings.Repeat("A", 200), encodeCursor(time.UnixMicro(0), unitAudit),
		"djIuMTc2MDE3NTAxNTEyMzQ1Ni4wMTk5OTk5OS0wMDAwLTcwMDAtODAwMC0wMDAwMDAwMGQwMDQ"} {
		if _, _, err := decodeCursor(bad); !errors.Is(err, ErrInvalid) {
			t.Errorf("cursor %q: %v, want ErrInvalid", bad, err)
		}
	}
}

func TestWindowDefaultsAndBounds(t *testing.T) {
	now := time.Date(2026, 10, 11, 12, 0, 0, 0, time.UTC)
	day := 24 * time.Hour
	for name, tc := range map[string]struct {
		from, to         time.Time
		wantFrom, wantTo time.Time
		err              error
	}{
		"neither: the last 24 hours":  {wantFrom: now.Add(-day), wantTo: now},
		"only from: up to now":        {from: now.Add(-3 * day), wantFrom: now.Add(-3 * day), wantTo: now},
		"only to: the 24 hours to it": {to: now.Add(-10 * day), wantFrom: now.Add(-11 * day), wantTo: now.Add(-10 * day)},
		"both":                        {from: now.Add(-31 * day), to: now, wantFrom: now.Add(-31 * day), wantTo: now},
		"exactly 31 days is allowed":  {from: now.Add(-40 * day), to: now.Add(-9 * day), wantFrom: now.Add(-40 * day), wantTo: now.Add(-9 * day)},
		"over 31 days":                {from: now.Add(-31*day - time.Second), to: now, err: ErrRangeTooLarge},
		"only from, older than 31":    {from: now.Add(-32 * day), err: ErrRangeTooLarge},
		"to before from":              {from: now, to: now.Add(-time.Hour), err: ErrInvalid},
		"only from, in the future":    {from: now.Add(time.Hour), err: ErrInvalid},
	} {
		from, to, err := window(Filter{From: tc.from, To: tc.to}, now)
		if !errors.Is(err, tc.err) || (tc.err == nil && (!from.Equal(tc.wantFrom) || !to.Equal(tc.wantTo))) {
			t.Errorf("%s: %v .. %v (%v), want %v .. %v (%v)", name, from, to, err, tc.wantFrom, tc.wantTo, tc.err)
		}
	}
}

func unitContext(t *testing.T, role string) context.Context {
	t.Helper()
	ctx, err := tenancy.WithTenant(context.Background(), unitTenant)
	if err != nil {
		t.Fatal(err)
	}
	return WithActor(ctx, Actor{PrincipalID: unitPrincipal, Role: role, RequestID: unitRequest})
}

func unitGet(handler http.Handler, ctx context.Context, target string) *httptest.ResponseRecorder {
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, target, nil).WithContext(ctx))
	return rec
}

func assertError(t *testing.T, rec *httptest.ResponseRecorder, status int, code, message string) {
	t.Helper()
	var body struct {
		Code      string   `json:"code"`
		Message   string   `json:"message"`
		RequestID string   `json:"request_id"`
		Details   []string `json:"details"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatalf("not ErrorV1: %s", rec.Body.String())
	}
	if rec.Code != status || body.Code != code || body.Message != message || body.RequestID == "" || body.Details == nil ||
		rec.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("response = %d %s, want %d %s %q", rec.Code, rec.Body.String(), status, code, message)
	}
}

// TestHandlerAuthorizesBeforeItValidates: pack off is the same 404 for everyone and every
// path; then authentication; then one of the two capabilities; only then are the parameters
// looked at. With no database a valid request is 503, never an empty 200.
func TestHandlerAuthorizesBeforeItValidates(t *testing.T) {
	on := func(context.Context) bool { return true }
	off := NewHandler(NewService(nil, WithPack(func(context.Context) bool { return false })))
	ungated := NewHandler(NewService(nil))
	handler := NewHandler(NewService(nil, WithPack(on)))
	for _, path := range []string{"/v1/policy-decisions", "/v1/policy-decisions/summary?group_by=reason", "/v1/policy-decisions?bogus=1"} {
		assertError(t, unitGet(off, unitContext(t, "auditor"), path), http.StatusNotFound, "ERROR_CODE_V1_NOT_FOUND", "not found")
		assertError(t, unitGet(ungated, unitContext(t, "auditor"), path), http.StatusNotFound, "ERROR_CODE_V1_NOT_FOUND", "not found")
		assertError(t, unitGet(off, context.Background(), path), http.StatusNotFound, "ERROR_CODE_V1_NOT_FOUND", "not found")
	}
	tenantOnly, err := tenancy.WithTenant(context.Background(), unitTenant)
	if err != nil {
		t.Fatal(err)
	}
	for _, ctx := range []context.Context{context.Background(), tenantOnly, WithActor(tenantOnly, Actor{PrincipalID: "p", Role: "auditor", RequestID: unitRequest})} {
		assertError(t, unitGet(handler, ctx, "/v1/policy-decisions?bogus=1"), http.StatusUnauthorized, "ERROR_CODE_V1_UNAUTHENTICATED", "authentication required")
	}
	// audit.read (admin, auditor) or agent.manage (admin, operator, agent-owner); nobody else.
	for _, role := range []string{"reviewer", "adjudicator", "security-lead", "nobody"} {
		for _, path := range []string{"/v1/policy-decisions?bogus=1", "/v1/policy-decisions/summary"} {
			assertError(t, unitGet(handler, unitContext(t, role), path), http.StatusForbidden, "ERROR_CODE_V1_PERMISSION_DENIED", "permission denied")
		}
	}
	for _, role := range []string{"admin", "auditor", "operator", "agent-owner"} {
		assertError(t, unitGet(handler, unitContext(t, role), "/v1/policy-decisions"), http.StatusServiceUnavailable, "ERROR_CODE_V1_UNAVAILABLE", "unavailable")
		assertError(t, unitGet(handler, unitContext(t, role), "/v1/policy-decisions/summary?group_by=capability,outcome"), http.StatusServiceUnavailable, "ERROR_CODE_V1_UNAVAILABLE", "unavailable")
	}
	// Blank form fields are absent, not invalid: the request reaches the (missing) database.
	assertError(t, unitGet(handler, unitContext(t, "auditor"), "/v1/policy-decisions?from=&to=&outcome=&reason=&capability=&agent_id=&run_id=&stage=&policy_bundle=&limit=&cursor="),
		http.StatusServiceUnavailable, "ERROR_CODE_V1_UNAVAILABLE", "unavailable")
	// The detail route reaches the (missing) database for a UUID; a malformed id is the 404.
	assertError(t, unitGet(handler, unitContext(t, "auditor"), "/v1/policy-decisions/"+unitAudit), http.StatusServiceUnavailable, "ERROR_CODE_V1_UNAVAILABLE", "unavailable")
	assertError(t, unitGet(handler, unitContext(t, "auditor"), "/v1/policy-decisions/"+unitAudit+"?x=1"), http.StatusBadRequest, "ERROR_CODE_V1_INVALID_ARGUMENT", "invalid request")
	assertError(t, unitGet(handler, unitContext(t, "reviewer"), "/v1/policy-decisions/"+unitAudit), http.StatusForbidden, "ERROR_CODE_V1_PERMISSION_DENIED", "permission denied")
	// Anything that is not one of the routes is the pack-off 404.
	for _, path := range []string{"/v1/policy-decisions/", "/v1/policy-decisions/not-a-uuid", "/v1/policy-decision"} {
		assertError(t, unitGet(handler, unitContext(t, "auditor"), path), http.StatusNotFound, "ERROR_CODE_V1_NOT_FOUND", "not found")
	}
	post := httptest.NewRecorder()
	handler.ServeHTTP(post, httptest.NewRequest(http.MethodPost, "/v1/policy-decisions", nil).WithContext(unitContext(t, "auditor")))
	assertError(t, post, http.StatusNotFound, "ERROR_CODE_V1_NOT_FOUND", "not found")
}

// TestHandlerRefusesInvalidInput: every malformed parameter is a 400 with a fixed message that
// echoes nothing, before any database work (the service has none here).
func TestHandlerRefusesInvalidInput(t *testing.T) {
	handler := NewHandler(NewService(nil, WithPack(func(context.Context) bool { return true }),
		WithClock(func() time.Time { return time.Date(2026, 10, 11, 12, 0, 0, 0, time.UTC) })))
	ctx := unitContext(t, "auditor")
	invalid := []string{
		"/v1/policy-decisions?unknown=1",
		"/v1/policy-decisions?outcome=%zz",
		"/v1/policy-decisions?outcome=denied;stage=policy",
		"/v1/policy-decisions?outcome=denied&outcome=allowed",
		"/v1/policy-decisions?outcome=success",
		"/v1/policy-decisions?reason=Policy%20Deny",
		"/v1/policy-decisions?stage=POLICY",
		"/v1/policy-decisions?capability=kb%00search",
		"/v1/policy-decisions?capability=" + strings.Repeat("c", 257),
		"/v1/policy-decisions?policy_bundle=" + strings.Repeat("b", 257),
		"/v1/policy-decisions?agent_id=agent-1",
		"/v1/policy-decisions?agent_id=6ba7b810-9dad-11d1-80b4-00c04fd430c8", // not a UUIDv7
		"/v1/policy-decisions?run_id=run-1",
		"/v1/policy-decisions?from=yesterday",
		"/v1/policy-decisions?to=2026-10-11",
		"/v1/policy-decisions?from=2026-10-11T12:00:00Z&to=2026-10-11T11:00:00Z",
		"/v1/policy-decisions?limit=0",
		"/v1/policy-decisions?limit=201",
		"/v1/policy-decisions?limit=ten",
		"/v1/policy-decisions?limit=%2B5",
		"/v1/policy-decisions?cursor=not-a-cursor",
		"/v1/policy-decisions?group_by=reason",
		"/v1/policy-decisions/summary",
		"/v1/policy-decisions/summary?group_by=",
		"/v1/policy-decisions/summary?group_by=tool_version",
		"/v1/policy-decisions/summary?group_by=reason,reason",
		"/v1/policy-decisions/summary?group_by=reason,outcome,stage",
		"/v1/policy-decisions/summary?group_by=reason,",
		"/v1/policy-decisions/summary?group_by=reason&limit=10",
		"/v1/policy-decisions/summary?group_by=reason&cursor=abc",
		"/v1/policy-decisions/summary?group_by=reason&outcome=nope",
	}
	for _, target := range invalid {
		rec := unitGet(handler, ctx, target)
		assertError(t, rec, http.StatusBadRequest, "ERROR_CODE_V1_INVALID_ARGUMENT", "invalid request")
		if strings.Contains(rec.Body.String(), "agent-1") || strings.Contains(rec.Body.String(), "yesterday") {
			t.Fatalf("%s: the error echoes the request: %s", target, rec.Body.String())
		}
	}
	for _, target := range []string{
		"/v1/policy-decisions?from=2026-09-01T00:00:00Z&to=2026-10-11T00:00:00Z",
		"/v1/policy-decisions?from=2026-09-01T00:00:00Z",
		"/v1/policy-decisions/summary?group_by=reason&from=2026-09-09T11:59:59Z&to=2026-10-10T12:00:00Z",
	} {
		assertError(t, unitGet(handler, ctx, target), http.StatusBadRequest, "ERROR_CODE_V1_INVALID_ARGUMENT", "time range exceeds 31 days")
	}
}

// TestContractJSONShape pins the wire names of the contract: an absent value is null, an array
// is never null, times are RFC 3339 UTC. A field may be added; none of these may go.
func TestContractJSONShape(t *testing.T) {
	at := time.Date(2026, 10, 11, 9, 30, 15, 123456000, time.FixedZone("x", 3600)).UTC()
	raw, err := json.Marshal(Page{Items: []Decision{{ID: unitAudit, At: at, Outcome: OutcomeDenied, Stage: "policy", Reason: "policy_unmatched",
		Reasons: []string{"unmatched"}, Capability: "kb.search", Environment: "local", PrincipalType: PrincipalUser, PolicyBundle: "b@sha256:c",
		RequestID: unitRequest, AuditEventID: unitAudit}}})
	if err != nil {
		t.Fatal(err)
	}
	want := `{"items":[{"id":"` + unitAudit + `","at":"2026-10-11T08:30:15.123456Z","outcome":"denied","stage":"policy","reason":"policy_unmatched",` +
		`"reasons":["unmatched"],"capability":"kb.search","tool_version":null,"environment":"local","dry_run":false,"principal_type":"user",` +
		`"agent_id":null,"agent_name":null,"agent_version_id":null,"agent_run_id":null,"action_id":null,"risk_score":null,"risk_decision":null,` +
		`"policy_bundle":"b@sha256:c","delegation_id":null,"approval_id":null,"kill_id":null,"request_id":"` + unitRequest + `","trace_id":null,` +
		`"audit_event_id":"` + unitAudit + `","alternative_tool":null,"injection":null}],"next_cursor":null}`
	if string(raw) != want {
		t.Fatalf("list JSON\n got %s\nwant %s", raw, want)
	}
	alternative := "kb.search"
	raw, err = json.Marshal(Decision{Outcome: OutcomeSteered, AlternativeTool: &alternative, Reasons: []string{"steer"}})
	if err != nil || !strings.Contains(string(raw), `"outcome":"steered"`) || !strings.Contains(string(raw), `"alternative_tool":"kb.search"`) {
		t.Fatalf("steered JSON %s %v", raw, err)
	}
	name := "support-copilot"
	raw, err = json.Marshal(Summary{From: at, To: at, GroupBy: []string{GroupAgentID, GroupReason}, Groups: []Group{{
		Keys: map[string]*string{GroupAgentID: nil, GroupReason: &name}, Count: 3, Allowed: 1, Denied: 2, FirstAt: at, LastAt: at, AgentName: nil}}, Total: 3})
	if err != nil {
		t.Fatal(err)
	}
	want = `{"from":"2026-10-11T08:30:15.123456Z","to":"2026-10-11T08:30:15.123456Z","group_by":["agent_id","reason"],"groups":[{"keys":{"agent_id":null,` +
		`"reason":"support-copilot"},"count":3,"allowed":1,"denied":2,"first_at":"2026-10-11T08:30:15.123456Z","last_at":"2026-10-11T08:30:15.123456Z",` +
		`"agent_name":null}],"total":3,"truncated":false}`
	if string(raw) != want {
		t.Fatalf("summary JSON\n got %s\nwant %s", raw, want)
	}
}

// The summary resolves agent names by a join that names the tenant itself, as the list's join
// does: the name must not rest on row-level security alone.
func TestSummaryAgentJoinNamesTheTenant(t *testing.T) {
	for _, groupBy := range [][]string{{GroupAgentID}, {GroupCapability, GroupAgentID}, {GroupAgentID, GroupReason}} {
		q := summaryQuery("00000000-0000-7000-8000-000000000001", Filter{}, groupBy)
		text := q.text.String()
		if !strings.Contains(text, "LEFT JOIN agents a ON a.id = g.k") || !strings.Contains(text, "AND a.tenant_id = $1::uuid") {
			t.Fatalf("group_by %v: the agents join does not name the tenant: %s", groupBy, text)
		}
		if len(q.args) == 0 || q.args[0] != "00000000-0000-7000-8000-000000000001" {
			t.Fatalf("group_by %v: $1 is not the tenant: %v", groupBy, q.args)
		}
	}
	if text := summaryQuery("00000000-0000-7000-8000-000000000001", Filter{}, []string{GroupCapability}).text.String(); strings.Contains(text, "JOIN agents") {
		t.Fatalf("a summary without agent_id joins agents: %s", text)
	}
}

// TestInjectionOfKeepsOnlyTheInputShape (S3): the list names the strongest untrusted segment
// whose score is in threshold..100, with its top signal when that is in the grammar; nothing else.
func TestInjectionOfKeepsOnlyTheInputShape(t *testing.T) {
	if InjectionThreshold != policy.DefaultInjectionThreshold {
		t.Fatalf("list threshold %d, platform default %d", InjectionThreshold, policy.DefaultInjectionThreshold)
	}
	seg := func(origin, authority, score, signals string) string {
		return `{"origin":"` + origin + `","authority":"` + authority + `","injection_score":` + score + `,"signals":` + signals + `}`
	}
	of := func(segments ...string) *Injection {
		return injectionOf(sql.NullString{String: "[" + strings.Join(segments, ",") + "]", Valid: true}, []string{"capability_allowed"})
	}
	got := of(seg("user", "trusted", "99", `["role_override"]`), seg("tool_output", "untrusted", "72", `["role_override"]`),
		seg("web", "untrusted", "85", `["ignore_instructions","homoglyph_mix"]`), seg("file", "untrusted", "85", `["base64_payload"]`))
	if got == nil || got.Score != 85 || got.Origin != "web" || got.Signal == nil || *got.Signal != "ignore_instructions" {
		t.Fatalf("injection %+v", got)
	}
	if got = of(seg("file", "untrusted", "70", `[]`)); got == nil || got.Signal != nil {
		t.Fatalf("no signal %+v", got)
	}
	if got = of(seg("web", "untrusted", "90", `["Not A Signal"]`)); got == nil || got.Signal != nil {
		t.Fatalf("bad signal %+v", got)
	}
	for name, segments := range map[string]string{
		"below":          seg("web", "untrusted", "69", `[]`),
		"above 100":      seg("web", "untrusted", "101", `[]`),
		"fraction":       seg("web", "untrusted", "80.5", `[]`),
		"trusted origin": seg("user", "trusted", "90", `[]`),
		"forged trust":   seg("user", "untrusted", "90", `[]`),
		"not untrusted":  seg("web", "trusted", "90", `[]`),
		"no score":       `{"origin":"web","authority":"untrusted"}`,
	} {
		if got := of(segments); got != nil {
			t.Errorf("%s: %+v", name, got)
		}
	}
	if injectionOf(sql.NullString{}, nil) != nil || injectionOf(sql.NullString{String: `{"x":1}`, Valid: true}, []string{"prompt_injection"}) != nil {
		t.Fatal("absent or malformed segments named an injection")
	}
	// The row's own threshold: a row its policy decided prompt_injection is named at any score
	// (the tenant's threshold was met); the shape rules still hold.
	decided := func(segments ...string) *Injection {
		return injectionOf(sql.NullString{String: "[" + strings.Join(segments, ",") + "]", Valid: true}, []string{"prompt_injection"})
	}
	if got = decided(seg("web", "untrusted", "41", `["data_exfiltration"]`), seg("user", "trusted", "99", `[]`)); got == nil || got.Score != 41 || got.Origin != "web" {
		t.Fatalf("a tenant threshold below the platform's %+v", got)
	}
	if got = decided(seg("user", "trusted", "90", `[]`), seg("web", "untrusted", "101", `[]`)); got != nil {
		t.Fatalf("a trusted or out-of-range segment is never named %+v", got)
	}
}
