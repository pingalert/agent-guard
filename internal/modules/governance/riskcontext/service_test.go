package riskcontext

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"maps"
	"net/http"
	"net/http/httptest"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	platformv1 "github.com/pingalert/agent-guard/gen/go/platform/v1"
	"github.com/pingalert/agent-guard/internal/shared/audit"
	"github.com/pingalert/agent-guard/internal/shared/tenancy"
)

// Unit tests (plan command 1): context resolution precedence, worst-case
// fallback on missing, stale or failing data, input validation and maker-checker rules.
// The service runs against an in-memory store that rolls back on error exactly like the
// Postgres store; riskcontext_integration_test.go repeats the contracts against Postgres.

const (
	tenantA  = "01999999-0000-7000-8000-0000000000a0"
	tenantB  = "01999999-0000-7000-8000-0000000000b0"
	alice    = "01999999-0000-7000-8000-0000000000a1"
	bob      = "01999999-0000-7000-8000-0000000000b1"
	carol    = "01999999-0000-7000-8000-0000000000c1"
	agent1   = "01999999-0000-7000-8000-0000000000e1"
	agent2   = "01999999-0000-7000-8000-0000000000e2"
	missing  = "01999999-0000-7000-8000-0000000000ff"
	request1 = "01999999-0000-7000-8000-0000000000d1"
	tool1    = "payments.refund.execute"
)

var t0 = time.Date(2026, 10, 3, 12, 0, 0, 0, time.UTC)

// --- in-memory store ---------------------------------------------------------------------

type fakeState struct {
	agents    map[string]bool
	tools     map[string]bool
	trust     map[string]AgentTrust
	blast     map[string]ToolBlast
	proposals map[string]proposalRow
	events    map[string]committedEvent
	audits    []audit.Event
	outbox    []*platformv1.PlatformCloudEventV1
	// covered is the set of trust-subject agents binding.Covers admits for the caller; coversErr,
	// when set, is what covers returns; coversCalls counts the calls (shared across snapshots).
	covered     map[string]bool
	coversErr   error
	coversCalls *int
}

func (s *fakeState) clone() *fakeState {
	return &fakeState{agents: maps.Clone(s.agents), tools: maps.Clone(s.tools), trust: maps.Clone(s.trust), blast: maps.Clone(s.blast),
		proposals: maps.Clone(s.proposals), events: maps.Clone(s.events), audits: append([]audit.Event(nil), s.audits...),
		outbox: append([]*platformv1.PlatformCloudEventV1(nil), s.outbox...), covered: maps.Clone(s.covered), coversErr: s.coversErr,
		coversCalls: s.coversCalls}
}

type fakeStore struct {
	mu sync.Mutex
	st *fakeState
}

func newFakeStore() *fakeStore {
	return &fakeStore{st: &fakeState{agents: map[string]bool{agent1: true, agent2: true}, tools: map[string]bool{tool1 + "@1": true, tool1 + "@2": true},
		trust: map[string]AgentTrust{}, blast: map[string]ToolBlast{}, proposals: map[string]proposalRow{}, events: map[string]committedEvent{},
		covered: map[string]bool{}, coversCalls: new(int)}}
}

func (f *fakeStore) inTx(ctx context.Context, write bool, fn func(txStore) error) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if _, ok := tenancy.FromContext(ctx); !ok {
		return ErrUnavailable
	}
	snapshot := f.st.clone()
	err := fn(fakeTx{st: f.st})
	var keep *keepError
	if errors.As(err, &keep) {
		return keep.err
	}
	if err != nil {
		f.st = snapshot
		return storeErr(err)
	}
	return nil
}

type fakeTx struct{ st *fakeState }

func (fakeTx) lock(context.Context, string) error { return nil }

func (t fakeTx) eventForKey(_ context.Context, key string) (committedEvent, bool, error) {
	ev, ok := t.st.events[key]
	return ev, ok, nil
}

func (t fakeTx) subjectExists(_ context.Context, kind string, s Subject) (bool, error) {
	if kind == KindTrust {
		return t.st.agents[s.AgentID], nil
	}
	return t.st.tools[s.key(KindBlast)], nil
}

func (t fakeTx) insertProposal(_ context.Context, _ string, p proposalRow) error {
	p.State = StatePending
	t.st.proposals[p.ID] = p
	return nil
}

func (t fakeTx) proposalByID(_ context.Context, id string, _ bool) (proposalRow, error) {
	p, ok := t.st.proposals[id]
	if !ok {
		return proposalRow{}, ErrNotFound
	}
	return p, nil
}

// listProposals mirrors the Postgres query: one tenant (the fake holds one), newest first by
// created_at then id, after the position, capped.
func (t fakeTx) listProposals(_ context.Context, _ string, state string, after *proposalPosition, limit int) ([]proposalRow, error) {
	var rows []proposalRow
	for _, p := range t.st.proposals {
		if state != "" && p.State != state {
			continue
		}
		if after != nil && (p.CreatedAt.After(after.at) || (p.CreatedAt.Equal(after.at) && p.ID >= after.id)) {
			continue
		}
		rows = append(rows, p)
	}
	sort.Slice(rows, func(i, j int) bool {
		if !rows[i].CreatedAt.Equal(rows[j].CreatedAt) {
			return rows[i].CreatedAt.After(rows[j].CreatedAt)
		}
		return rows[i].ID > rows[j].ID
	})
	if len(rows) > limit {
		rows = rows[:limit]
	}
	return rows, nil
}

func (t fakeTx) currentRevision(_ context.Context, kind string, s Subject) (int, error) {
	if kind == KindTrust {
		return t.st.trust[s.AgentID].Revision, nil
	}
	return t.st.blast[s.key(KindBlast)].Revision, nil
}

func (t fakeTx) writeValue(_ context.Context, _ string, kind string, s Subject, value, revision int, proposedBy, approvedBy string, at time.Time) error {
	if kind == KindTrust {
		if t.st.trust[s.AgentID].Revision != revision-1 {
			return reasonErr(ErrConflict, ReasonRevisionConflict)
		}
		t.st.trust[s.AgentID] = AgentTrust{AgentID: s.AgentID, TrustScore: value, Revision: revision, UpdatedAt: at, ProposedBy: proposedBy, ApprovedBy: approvedBy}
		return nil
	}
	key := s.key(KindBlast)
	if t.st.blast[key].Revision != revision-1 {
		return reasonErr(ErrConflict, ReasonRevisionConflict)
	}
	t.st.blast[key] = ToolBlast{ToolName: s.Tool.ToolName, ToolVersion: s.Tool.ToolVersion, BlastRadius: value, Revision: revision, UpdatedAt: at,
		ProposedBy: proposedBy, ApprovedBy: approvedBy}
	return nil
}

func (t fakeTx) decide(_ context.Context, id, state, decidedBy string, at time.Time) error {
	p, ok := t.st.proposals[id]
	if !ok || p.State != StatePending {
		return reasonErr(ErrPrecondition, ReasonNotPending)
	}
	p.State, p.DecidedBy, p.DecidedAt = state, decidedBy, &at
	t.st.proposals[id] = p
	return nil
}

func (t fakeTx) agentTrust(_ context.Context, agentID string) (AgentTrust, error) {
	v, ok := t.st.trust[agentID]
	if !ok {
		return AgentTrust{}, ErrNotFound
	}
	return v, nil
}

func (t fakeTx) toolBlast(_ context.Context, name string, version int) (ToolBlast, error) {
	v, ok := t.st.blast[Subject{Tool: ToolSubject{ToolName: name, ToolVersion: version}}.key(KindBlast)]
	if !ok {
		return ToolBlast{}, ErrNotFound
	}
	return v, nil
}

// covers mirrors pgTx.covers: a blast-radius subject is never covered; a trust subject is covered when its
// agent is in the covered set.
func (t fakeTx) covers(_ context.Context, _, _, _ string, kind string, s Subject) (bool, error) {
	*t.st.coversCalls++
	if t.st.coversErr != nil {
		return false, t.st.coversErr
	}
	if kind != KindTrust {
		return false, nil
	}
	return t.st.covered[s.AgentID], nil
}

func (t fakeTx) emit(_ context.Context, row audit.Event, event *platformv1.PlatformCloudEventV1) error {
	if _, dup := t.st.events[event.GetIdempotencykey()]; dup {
		return ErrConflict
	}
	t.st.audits = append(t.st.audits, row)
	t.st.outbox = append(t.st.outbox, event)
	t.st.events[event.GetIdempotencykey()] = committedEvent{Type: event.GetType(), Subject: event.GetSubject(),
		Hash: event.GetData().GetFields()["request_sha256"].GetStringValue()}
	return nil
}

// --- harness -----------------------------------------------------------------------------

type harness struct {
	t       *testing.T
	store   *fakeStore
	svc     *Service
	handler http.Handler
	now     time.Time
	ids     int
}

func newHarness(t *testing.T, packOn bool) *harness {
	t.Helper()
	h := &harness{t: t, store: newFakeStore(), now: t0}
	h.svc = NewService(nil, withStore(h.store), WithPack(func(context.Context) bool { return packOn }),
		WithClock(func() time.Time { return h.now }), WithIDs(func() (string, error) {
			h.ids++
			return "01999999-0000-7000-8000-" + strings.Repeat("0", 10) + string(rune('a'+h.ids/10)) + string(rune('0'+h.ids%10)), nil
		}))
	h.handler = NewHandler(h.svc)
	return h
}

type caller struct {
	principal, role, key string
	kind                 platformv1.PrincipalTypeV1
	tenant               string
}

func human(principal, key string) caller {
	return caller{principal: principal, role: "operator", key: key, kind: platformv1.PrincipalTypeV1_PRINCIPAL_TYPE_V1_USER, tenant: tenantA}
}

func (c caller) ctx(t *testing.T) context.Context {
	t.Helper()
	ctx, err := tenancy.WithTenant(context.Background(), c.tenant)
	if err != nil {
		t.Fatal(err)
	}
	return WithActor(ctx, Actor{PrincipalID: c.principal, Role: c.role, RequestID: request1, TraceID: "0123456789abcdef0123456789abcdef",
		SpanID: "0123456789abcdef", IdempotencyKey: c.key, Environment: "staging", PrincipalType: c.kind})
}

func (h *harness) do(c caller, method, path, body string) *httptest.ResponseRecorder {
	h.t.Helper()
	req := httptest.NewRequest(method, path, strings.NewReader(body)).WithContext(c.ctx(h.t))
	rec := httptest.NewRecorder()
	h.handler.ServeHTTP(rec, req)
	return rec
}

func (h *harness) propose(c caller, body string) (Proposal, *httptest.ResponseRecorder) {
	h.t.Helper()
	rec := h.do(c, http.MethodPost, "/v1/risk/context/proposals", body)
	var p Proposal
	if rec.Code == http.StatusCreated {
		if err := json.Unmarshal(rec.Body.Bytes(), &p); err != nil {
			h.t.Fatalf("proposal body: %v %s", err, rec.Body)
		}
	}
	return p, rec
}

func mustStatus(t *testing.T, rec *httptest.ResponseRecorder, status int, detail string) {
	t.Helper()
	if rec.Code != status {
		t.Fatalf("status = %d, want %d: %s", rec.Code, status, rec.Body)
	}
	if status >= 400 {
		var e struct {
			Code    string   `json:"code"`
			Details []string `json:"details"`
		}
		if err := json.Unmarshal(rec.Body.Bytes(), &e); err != nil || e.Code == "" {
			t.Fatalf("not an ErrorV1: %s", rec.Body)
		}
		if detail != "" && (len(e.Details) != 1 || e.Details[0] != detail) {
			t.Fatalf("details = %v, want [%s]", e.Details, detail)
		}
	}
}

func trustBody(agent string, value, base int) string {
	raw, _ := json.Marshal(map[string]any{"kind": "trust", "subject": agent, "value": value, "base_revision": base})
	return string(raw)
}

func blastBody(tool string, version, value, base int) string {
	raw, _ := json.Marshal(map[string]any{"kind": "blast", "subject": map[string]any{"tool_name": tool, "tool_version": version}, "value": value, "base_revision": base})
	return string(raw)
}

func approvePath(id string) string { return "/v1/risk/context/proposals/" + id + "/approve" }
func rejectPath(id string) string  { return "/v1/risk/context/proposals/" + id + "/reject" }

// --- Source ------------------------------------------------------------------------------

// fakeRead is a lookup with fixed results; calls records the agent/capability it was asked for.
type fakeRead struct {
	mu               sync.Mutex
	trust, blast     int
	trustOK, blastOK bool
	block            bool
	panics           bool
	calls            []string
	boundTenant      string
}

func (f *fakeRead) lookup() lookup {
	return func(ctx context.Context, agentID, capability string, version int) (int, bool, int, bool) {
		f.mu.Lock()
		f.calls = append(f.calls, agentID+"|"+capability)
		if scope, ok := tenancy.FromContext(ctx); ok {
			f.boundTenant = scope.TenantID
		}
		f.mu.Unlock()
		if f.panics {
			panic("read failed")
		}
		if f.block {
			<-ctx.Done() // a stuck database: only the timeout ends the read
		}
		return f.trust, f.trustOK, f.blast, f.blastOK
	}
}

func source(f *fakeRead) *Source { return &Source{read: f.lookup(), timeout: ResolveTimeout} }

func TestResolveTrustFallback(t *testing.T) {
	ctx := context.Background()
	cases := map[string]struct {
		read  *fakeRead
		agent string
		want  int
	}{
		"no_trust_row":        {read: &fakeRead{blast: 2, blastOK: true}, agent: agent1, want: WorstTrust},
		"read_error":          {read: &fakeRead{trust: 90, trustOK: false, blast: 2, blastOK: true}, agent: agent1, want: WorstTrust},
		"non_agent_principal": {read: &fakeRead{trust: 90, trustOK: true, blast: 2, blastOK: true}, agent: "", want: WorstTrust},
		"malformed_agent_id":  {read: &fakeRead{trust: 90, trustOK: true, blast: 2, blastOK: true}, agent: "agent-1", want: WorstTrust},
		"stored_above_range":  {read: &fakeRead{trust: 101, trustOK: true, blast: 2, blastOK: true}, agent: agent1, want: WorstTrust},
		"stored_below_range":  {read: &fakeRead{trust: -1, trustOK: true, blast: 2, blastOK: true}, agent: agent1, want: WorstTrust},
		"approved_value":      {read: &fakeRead{trust: 90, trustOK: true, blast: 2, blastOK: true}, agent: agent1, want: 90},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			blast, trust := source(tc.read).Resolve(ctx, tenantA, tc.agent, tool1, 1)
			if trust != tc.want {
				t.Fatalf("trust = %d, want %d", trust, tc.want)
			}
			if blast != 2 { // the blast factor falls back independently
				t.Fatalf("blast = %d, want the approved 2 (independent of trust)", blast)
			}
			if tc.agent == "" || tc.agent == "agent-1" {
				for _, call := range tc.read.calls {
					if !strings.HasPrefix(call, "|") {
						t.Fatalf("a non-agent principal was looked up as %q", call)
					}
				}
			}
		})
	}
}

func TestResolveBlastFallback(t *testing.T) {
	ctx := context.Background()
	cases := map[string]struct {
		read       *fakeRead
		capability string
		version    int
		want       int
	}{
		"no_blast_row":        {read: &fakeRead{trust: 70, trustOK: true}, capability: tool1, version: 1, want: WorstBlast},
		"read_error":          {read: &fakeRead{trust: 70, trustOK: true, blast: 1, blastOK: false}, capability: tool1, version: 1, want: WorstBlast},
		"malformed_tool_name": {read: &fakeRead{trust: 70, trustOK: true, blast: 1, blastOK: true}, capability: "Payments", version: 1, want: WorstBlast},
		"zero_version":        {read: &fakeRead{trust: 70, trustOK: true, blast: 1, blastOK: true}, capability: tool1, version: 0, want: WorstBlast},
		"stored_zero":         {read: &fakeRead{trust: 70, trustOK: true, blast: 0, blastOK: true}, capability: tool1, version: 1, want: WorstBlast},
		"stored_six":          {read: &fakeRead{trust: 70, trustOK: true, blast: 6, blastOK: true}, capability: tool1, version: 1, want: WorstBlast},
		"approved_value":      {read: &fakeRead{trust: 70, trustOK: true, blast: 1, blastOK: true}, capability: tool1, version: 1, want: 1},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			blast, trust := source(tc.read).Resolve(ctx, tenantA, agent1, tc.capability, tc.version)
			if blast != tc.want {
				t.Fatalf("blast = %d, want %d", blast, tc.want)
			}
			if trust != 70 {
				t.Fatalf("trust = %d, want the approved 70 (independent of blast)", trust)
			}
		})
	}
}

func TestResolveTimeoutWorstCase(t *testing.T) {
	read := &fakeRead{trust: 100, trustOK: true, blast: 1, blastOK: true, block: true}
	start := time.Now()
	blast, trust := source(read).Resolve(context.Background(), tenantA, agent1, tool1, 1)
	if blast != WorstBlast || trust != WorstTrust {
		t.Fatalf("timed-out read = (%d,%d), want worst case (5,0)", blast, trust)
	}
	if elapsed := time.Since(start); elapsed > 20*ResolveTimeout {
		t.Fatalf("resolve took %s, want about %s", elapsed, ResolveTimeout)
	}
	// A caller deadline already spent is also worst case, never a partial read.
	done, cancel := context.WithCancel(context.Background())
	cancel()
	if blast, trust = source(&fakeRead{trust: 100, trustOK: true, blast: 1, blastOK: true}).Resolve(done, tenantA, agent1, tool1, 1); blast != WorstBlast || trust != WorstTrust {
		t.Fatalf("cancelled context = (%d,%d), want worst case", blast, trust)
	}
}

// TestResolvePrecedence: only the approved, tenant-bound stored values are used; there is no
// caller input that could raise trust or lower blast radius, and every doubt is worst case.
func TestResolvePrecedence(t *testing.T) {
	good := func() *fakeRead { return &fakeRead{trust: 80, trustOK: true, blast: 2, blastOK: true} }
	read := good()
	if blast, trust := source(read).Resolve(context.Background(), tenantA, agent1, tool1, 1); blast != 2 || trust != 80 {
		t.Fatalf("stored values = (%d,%d), want (2,80)", blast, trust)
	}
	if read.boundTenant != tenantA {
		t.Fatalf("read bound to tenant %q, want %q", read.boundTenant, tenantA)
	}
	bound, err := tenancy.WithTenant(context.Background(), tenantB)
	if err != nil {
		t.Fatal(err)
	}
	read = good()
	if blast, trust := source(read).Resolve(bound, tenantA, agent1, tool1, 1); blast != WorstBlast || trust != WorstTrust || len(read.calls) != 0 {
		t.Fatalf("call tenant != request tenant = (%d,%d) calls=%v, want worst case and no read", blast, trust, read.calls)
	}
	for name, s := range map[string]*Source{"nil_source": nil, "panicking_read": source(&fakeRead{panics: true}), "nil_db": NewSource(nil)} {
		if blast, trust := s.Resolve(context.Background(), tenantA, agent1, tool1, 1); blast != WorstBlast || trust != WorstTrust {
			t.Fatalf("%s = (%d,%d), want worst case", name, blast, trust)
		}
	}
	if blast, trust := source(good()).Resolve(context.Background(), "not-a-tenant", agent1, tool1, 1); blast != WorstBlast || trust != WorstTrust {
		t.Fatalf("malformed tenant = (%d,%d), want worst case", blast, trust)
	}
}

// --- API ---------------------------------------------------------------------------------

func TestProposalValidation(t *testing.T) {
	h := newHarness(t, true)
	a := human(alice, "val-1")
	bad := map[string]string{
		"unknown_kind":        `{"kind":"other","subject":"` + agent1 + `","value":1,"base_revision":0}`,
		"trust_below_range":   trustBody(agent1, -1, 0),
		"trust_above_range":   trustBody(agent1, 101, 0),
		"blast_zero":          blastBody(tool1, 1, 0, 0),
		"blast_six":           blastBody(tool1, 1, 6, 0),
		"tool_version_zero":   blastBody(tool1, 0, 3, 0),
		"bad_tool_name":       blastBody("Payments", 1, 3, 0),
		"bad_agent_id":        trustBody("agent-1", 50, 0),
		"negative_base":       trustBody(agent1, 50, -1),
		"missing_field":       `{"kind":"trust","subject":"` + agent1 + `","value":50}`,
		"null_field":          `{"kind":"trust","subject":"` + agent1 + `","value":null,"base_revision":0}`,
		"unknown_field":       `{"kind":"trust","subject":"` + agent1 + `","value":50,"base_revision":0,"approved_by":"` + bob + `"}`,
		"duplicate_key":       `{"kind":"trust","subject":"` + agent1 + `","value":10,"value":90,"base_revision":0}`,
		"wrong_case_key":      `{"kind":"trust","subject":"` + agent1 + `","Value":90,"base_revision":0}`,
		"trailing_data":       trustBody(agent1, 50, 0) + `{}`,
		"float_value":         `{"kind":"trust","subject":"` + agent1 + `","value":50.5,"base_revision":0}`,
		"string_value":        `{"kind":"trust","subject":"` + agent1 + `","value":"50","base_revision":0}`,
		"trust_object_subj":   `{"kind":"trust","subject":{"tool_name":"` + tool1 + `","tool_version":1},"value":50,"base_revision":0}`,
		"blast_string_subj":   `{"kind":"blast","subject":"` + agent1 + `","value":3,"base_revision":0}`,
		"blast_subject_extra": `{"kind":"blast","subject":{"tool_name":"` + tool1 + `","tool_version":1,"x":1},"value":3,"base_revision":0}`,
		"blast_subject_dup":   `{"kind":"blast","subject":{"tool_name":"` + tool1 + `","tool_version":1,"tool_version":2},"value":3,"base_revision":0}`,
		"blast_subject_case":  `{"kind":"blast","subject":{"Tool_Name":"` + tool1 + `","tool_version":1},"value":3,"base_revision":0}`,
		"not_an_object":       `[]`,
		"empty_body":          ``,
	}
	for name, body := range bad {
		t.Run(name, func(t *testing.T) {
			_, rec := h.propose(a, body)
			mustStatus(t, rec, http.StatusBadRequest, "")
		})
	}
	t.Run("missing_idempotency_key", func(t *testing.T) {
		_, rec := h.propose(human(alice, ""), trustBody(agent1, 50, 0))
		mustStatus(t, rec, http.StatusBadRequest, "")
	})
	t.Run("unknown_agent", func(t *testing.T) {
		_, rec := h.propose(human(alice, "val-404a"), trustBody(missing, 50, 0))
		mustStatus(t, rec, http.StatusNotFound, "")
	})
	t.Run("unknown_tool_version", func(t *testing.T) {
		_, rec := h.propose(human(alice, "val-404t"), blastBody(tool1, 9, 3, 0))
		mustStatus(t, rec, http.StatusNotFound, "")
	})
	t.Run("non_human_principal", func(t *testing.T) {
		c := human(alice, "val-svc")
		c.kind = platformv1.PrincipalTypeV1_PRINCIPAL_TYPE_V1_SERVICE
		_, rec := h.propose(c, trustBody(agent1, 50, 0))
		mustStatus(t, rec, http.StatusForbidden, ReasonHumanOnly)
		c.kind = platformv1.PrincipalTypeV1_PRINCIPAL_TYPE_V1_AGENT
		_, rec = h.propose(c, trustBody(agent1, 50, 0))
		mustStatus(t, rec, http.StatusForbidden, ReasonHumanOnly)
	})
	t.Run("role_without_agent_manage", func(t *testing.T) {
		c := human(alice, "val-role")
		c.role = "reviewer"
		_, rec := h.propose(c, trustBody(agent1, 50, 0))
		mustStatus(t, rec, http.StatusForbidden, "")
	})
	t.Run("unauthenticated", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodPost, "/v1/risk/context/proposals", strings.NewReader(trustBody(agent1, 50, 0)))
		rec := httptest.NewRecorder()
		h.handler.ServeHTTP(rec, req)
		mustStatus(t, rec, http.StatusUnauthorized, "")
	})
	if n := len(h.store.st.proposals); n != 0 || len(h.store.st.outbox) != 0 || len(h.store.st.audits) != 0 {
		t.Fatalf("refused requests wrote proposals=%d outbox=%d audit=%d", n, len(h.store.st.outbox), len(h.store.st.audits))
	}
	t.Run("valid_both_kinds", func(t *testing.T) {
		p, rec := h.propose(human(alice, "val-ok-t"), trustBody(agent1, 50, 0))
		mustStatus(t, rec, http.StatusCreated, "")
		if p.State != StatePending || p.Subject != agent1 || p.ProposedBy != alice || p.DecidedBy != nil || !p.ExpiresAt.Equal(t0.Add(ProposalTTL)) {
			t.Fatalf("trust proposal = %+v", p)
		}
		p, rec = h.propose(human(alice, "val-ok-b"), blastBody(tool1, 2, 3, 0))
		mustStatus(t, rec, http.StatusCreated, "")
		subject, _ := json.Marshal(p.Subject)
		if string(subject) != `{"tool_name":"`+tool1+`","tool_version":2}` {
			t.Fatalf("blast subject = %s", subject)
		}
	})
}

func TestSelfApprovalRefused(t *testing.T) {
	h := newHarness(t, true)
	p, rec := h.propose(human(alice, "self-1"), trustBody(agent1, 90, 0))
	mustStatus(t, rec, http.StatusCreated, "")
	mustStatus(t, h.do(human(alice, ""), http.MethodPost, approvePath(p.ID), ""), http.StatusForbidden, ReasonSelfApproval)
	if _, ok := h.store.st.trust[agent1]; ok || h.store.st.proposals[p.ID].State != StatePending {
		t.Fatalf("self-approval changed state: trust=%v proposal=%+v", h.store.st.trust, h.store.st.proposals[p.ID])
	}
	rec = h.do(human(bob, ""), http.MethodPost, approvePath(p.ID), "")
	mustStatus(t, rec, http.StatusOK, "")
	var got Proposal
	_ = json.Unmarshal(rec.Body.Bytes(), &got)
	if got.State != StateApproved || got.DecidedBy == nil || *got.DecidedBy != bob {
		t.Fatalf("approved proposal = %+v", got)
	}
	v := h.store.st.trust[agent1]
	if v.TrustScore != 90 || v.Revision != 1 || v.ProposedBy != alice || v.ApprovedBy != bob {
		t.Fatalf("trust row = %+v", v)
	}
	// The approval wrote exactly one value change, audit row and agp.risk.context.changed event.
	var changed int
	for _, ev := range h.store.st.outbox {
		if ev.GetType() == EventChanged {
			changed++
		}
	}
	if changed != 1 {
		t.Fatalf("changed events = %d, want 1", changed)
	}
	rec = h.do(human(carol, ""), http.MethodGet, "/v1/risk/context/agents/"+agent1, "")
	mustStatus(t, rec, http.StatusOK, "")
	// A second approval of a decided proposal is 412, never a second write.
	mustStatus(t, h.do(human(carol, ""), http.MethodPost, approvePath(p.ID), ""), http.StatusPreconditionFailed, ReasonNotPending)
}

func TestApproveRevisionConflict(t *testing.T) {
	h := newHarness(t, true)
	first, _ := h.propose(human(alice, "rev-1"), blastBody(tool1, 1, 2, 0))
	second, _ := h.propose(human(alice, "rev-2"), blastBody(tool1, 1, 4, 0))
	ahead, _ := h.propose(human(alice, "rev-3"), blastBody(tool1, 1, 3, 5))
	mustStatus(t, h.do(human(bob, ""), http.MethodPost, approvePath(first.ID), ""), http.StatusOK, "")
	mustStatus(t, h.do(human(bob, ""), http.MethodPost, approvePath(second.ID), ""), http.StatusConflict, ReasonRevisionConflict)
	mustStatus(t, h.do(human(bob, ""), http.MethodPost, approvePath(ahead.ID), ""), http.StatusConflict, ReasonRevisionConflict)
	v := h.store.st.blast[tool1+"@1"]
	if v.BlastRadius != 2 || v.Revision != 1 {
		t.Fatalf("blast row = %+v, want the first approval only", v)
	}
	if h.store.st.proposals[second.ID].State != StatePending {
		t.Fatalf("conflicting proposal state = %s, want pending", h.store.st.proposals[second.ID].State)
	}
	// A proposal based on the current revision succeeds and advances it by one.
	next, _ := h.propose(human(alice, "rev-4"), blastBody(tool1, 1, 4, 1))
	mustStatus(t, h.do(human(carol, ""), http.MethodPost, approvePath(next.ID), ""), http.StatusOK, "")
	if v = h.store.st.blast[tool1+"@1"]; v.BlastRadius != 4 || v.Revision != 2 || v.ApprovedBy != carol {
		t.Fatalf("blast row after rebase = %+v", v)
	}
}

func TestProposalExpiry(t *testing.T) {
	h := newHarness(t, true)
	early, _ := h.propose(human(alice, "exp-1"), trustBody(agent1, 60, 0))
	late, _ := h.propose(human(alice, "exp-2"), trustBody(agent2, 60, 0))
	rejected, _ := h.propose(human(alice, "exp-3"), trustBody(agent2, 10, 0))

	h.now = t0.Add(ProposalTTL - time.Second)
	mustStatus(t, h.do(human(bob, ""), http.MethodPost, approvePath(early.ID), ""), http.StatusOK, "")

	h.now = t0.Add(ProposalTTL)
	mustStatus(t, h.do(human(bob, ""), http.MethodPost, approvePath(late.ID), ""), http.StatusPreconditionFailed, ReasonExpired)
	mustStatus(t, h.do(human(bob, ""), http.MethodPost, rejectPath(rejected.ID), ""), http.StatusPreconditionFailed, ReasonExpired)
	if _, ok := h.store.st.trust[agent2]; ok {
		t.Fatal("an expired proposal wrote a value")
	}
	for _, id := range []string{late.ID, rejected.ID} {
		if p := h.store.st.proposals[id]; p.State != StateExpired || p.DecidedBy != "" || p.DecidedAt == nil {
			t.Fatalf("expired proposal recorded as %+v", p)
		}
	}
	var expired int
	for _, ev := range h.store.st.outbox {
		if ev.GetType() == EventExpired {
			expired++
		}
	}
	if expired != 2 {
		t.Fatalf("expired events = %d, want 2", expired)
	}
	mustStatus(t, h.do(human(carol, ""), http.MethodPost, approvePath(late.ID), ""), http.StatusPreconditionFailed, ReasonNotPending)
}

func TestProposalReplay(t *testing.T) {
	h := newHarness(t, true)
	body := trustBody(agent1, 75, 0)
	first, rec := h.propose(human(alice, "replay-1"), body)
	mustStatus(t, rec, http.StatusCreated, "")
	again, rec := h.propose(human(alice, "replay-1"), body)
	mustStatus(t, rec, http.StatusCreated, "")
	if again.ID != first.ID || again.State != StatePending || len(h.store.st.proposals) != 1 || len(h.store.st.outbox) != 1 {
		t.Fatalf("replay = %+v proposals=%d events=%d, want the original and no new write", again, len(h.store.st.proposals), len(h.store.st.outbox))
	}
	_, rec = h.propose(human(alice, "replay-1"), trustBody(agent1, 76, 0))
	mustStatus(t, rec, http.StatusConflict, ReasonKeyReuse)
	// F30/R110(c): the key is bound to the principal; another principal reusing it is 409.
	_, rec = h.propose(human(bob, "replay-1"), body)
	mustStatus(t, rec, http.StatusConflict, ReasonKeyReuse)
	// After the proposal is decided, a replay still returns the original response.
	mustStatus(t, h.do(human(bob, ""), http.MethodPost, approvePath(first.ID), ""), http.StatusOK, "")
	again, rec = h.propose(human(alice, "replay-1"), body)
	mustStatus(t, rec, http.StatusCreated, "")
	if again.ID != first.ID || again.State != StatePending || again.DecidedBy != nil {
		t.Fatalf("replay after approval = %+v, want the original response", again)
	}
	if len(h.store.st.proposals) != 1 {
		t.Fatalf("proposals = %d", len(h.store.st.proposals))
	}
}

func TestRejectAndReads(t *testing.T) {
	h := newHarness(t, true)
	p, _ := h.propose(human(alice, "rej-1"), blastBody(tool1, 2, 1, 0))
	rec := h.do(human(alice, ""), http.MethodPost, rejectPath(p.ID), "{}")
	mustStatus(t, rec, http.StatusOK, "")
	if got := h.store.st.proposals[p.ID]; got.State != StateRejected || got.DecidedBy != alice {
		t.Fatalf("rejected = %+v", got)
	}
	mustStatus(t, h.do(human(bob, ""), http.MethodPost, approvePath(p.ID), ""), http.StatusPreconditionFailed, ReasonNotPending)
	mustStatus(t, h.do(human(bob, ""), http.MethodPost, rejectPath(p.ID), `{"x":1}`), http.StatusBadRequest, "")
	mustStatus(t, h.do(human(bob, ""), http.MethodGet, "/v1/risk/context/tools/"+tool1+"/versions/2", ""), http.StatusNotFound, "")
	mustStatus(t, h.do(human(bob, ""), http.MethodGet, "/v1/risk/context/agents/"+agent1, ""), http.StatusNotFound, "")
	mustStatus(t, h.do(human(bob, ""), http.MethodGet, "/v1/risk/context/tools/"+tool1+"/versions/x", ""), http.StatusNotFound, "")
	mustStatus(t, h.do(human(bob, ""), http.MethodPost, approvePath("not-a-uuid"), ""), http.StatusNotFound, "")
	mustStatus(t, h.do(human(bob, ""), http.MethodPost, approvePath(missing), ""), http.StatusNotFound, "")

	q, _ := h.propose(human(alice, "rej-2"), blastBody(tool1, 2, 1, 0))
	mustStatus(t, h.do(human(bob, ""), http.MethodPost, approvePath(q.ID), ""), http.StatusOK, "")
	rec = h.do(human(carol, ""), http.MethodGet, "/v1/risk/context/tools/"+tool1+"/versions/2", "")
	mustStatus(t, rec, http.StatusOK, "")
	var v ToolBlast
	_ = json.Unmarshal(rec.Body.Bytes(), &v)
	if v.BlastRadius != 1 || v.Revision != 1 || v.ToolName != tool1 || v.ToolVersion != 2 || v.ApprovedBy != bob {
		t.Fatalf("blast read = %+v", v)
	}
}

func TestPackOff404(t *testing.T) {
	h := newHarness(t, false)
	c := human(alice, "pack-1")
	routes := [][2]string{
		{http.MethodPost, "/v1/risk/context/proposals"}, {http.MethodGet, "/v1/risk/context/proposals"}, {http.MethodPost, approvePath(missing)}, {http.MethodPost, rejectPath(missing)},
		{http.MethodGet, "/v1/risk/context/agents/" + agent1}, {http.MethodGet, "/v1/risk/context/tools/" + tool1 + "/versions/1"},
		{http.MethodGet, "/v1/risk/context/unknown"},
	}
	var first []byte
	for _, r := range routes {
		rec := h.do(c, r[0], r[1], trustBody(agent1, 50, 0))
		mustStatus(t, rec, http.StatusNotFound, "")
		if first == nil {
			first = rec.Body.Bytes()
		} else if !bytes.Equal(first, rec.Body.Bytes()) {
			t.Fatalf("pack-off 404 bodies differ: %s vs %s", first, rec.Body)
		}
	}
	if len(h.store.st.proposals) != 0 || len(h.store.st.outbox) != 0 {
		t.Fatal("pack-off request wrote state")
	}
	// Pack on: an unknown risk-context path is the same 404 shape.
	mustStatus(t, newHarness(t, true).do(c, http.MethodGet, "/v1/risk/context/unknown", ""), http.StatusNotFound, "")
}

// --- scoped reject -----------------------------------------------------------------

// owner is an agent-owner caller: it holds riskcontext.reject only scoped (rbac.AllowedScoped).
func owner(principal string) caller {
	c := human(principal, "")
	c.role = "agent-owner"
	return c
}

// TestRiskContextScopedReject: an agent-owner rejects a trust proposal of an agent it covers (one
// audit row and event); an uncovered trust proposal, or any blast-radius proposal, is 403 with nothing written; an
// operator's reject never asks covers.
func TestRiskContextScopedReject(t *testing.T) {
	h := newHarness(t, true)
	covered, _ := h.propose(human(alice, "sr-1"), trustBody(agent1, 40, 0))
	uncovered, _ := h.propose(human(alice, "sr-2"), trustBody(agent2, 40, 0))
	blast, _ := h.propose(human(alice, "sr-3"), blastBody(tool1, 1, 3, 0))
	if covered.ID == "" || uncovered.ID == "" || blast.ID == "" {
		t.Fatal("fixture proposals were not filed")
	}
	h.store.st.covered[agent1] = true
	audits, events := len(h.store.st.audits), len(h.store.st.outbox)

	for _, p := range []Proposal{uncovered, blast} {
		mustStatus(t, h.do(owner(carol), http.MethodPost, rejectPath(p.ID), ""), http.StatusForbidden, "")
		if got := h.store.st.proposals[p.ID].State; got != StatePending {
			t.Fatalf("%s after a refused reject: %s", p.ID, got)
		}
	}
	if len(h.store.st.audits) != audits || len(h.store.st.outbox) != events {
		t.Fatal("a refused reject wrote an audit row or event")
	}
	rec := h.do(owner(carol), http.MethodPost, rejectPath(covered.ID), "")
	mustStatus(t, rec, http.StatusOK, "")
	if got := h.store.st.proposals[covered.ID]; got.State != StateRejected || got.DecidedBy != carol {
		t.Fatalf("covered proposal = %+v", got)
	}
	if len(h.store.st.audits) != audits+1 || len(h.store.st.outbox) != events+1 {
		t.Fatalf("covered reject wrote %d audit rows and %d events, want 1 and 1", len(h.store.st.audits)-audits, len(h.store.st.outbox)-events)
	}
	// The agent-owner's approve stays refused before the row is read.
	mustStatus(t, h.do(owner(carol), http.MethodPost, approvePath(uncovered.ID), ""), http.StatusForbidden, "")
	// An operator rejects both remaining proposals without a coverage check.
	calls := *h.store.st.coversCalls
	for _, p := range []Proposal{uncovered, blast} {
		mustStatus(t, h.do(human(bob, ""), http.MethodPost, rejectPath(p.ID), ""), http.StatusOK, "")
	}
	if *h.store.st.coversCalls != calls {
		t.Fatalf("an operator's reject called covers %d times", *h.store.st.coversCalls-calls)
	}
}

// TestRiskContextScopedRejectCoversError: when covers fails, an agent-owner's reject of a trust
// proposal is ErrUnavailable, with no decision, no audit row and no event.
func TestRiskContextScopedRejectCoversError(t *testing.T) {
	h := newHarness(t, true)
	p, _ := h.propose(human(alice, "se-1"), trustBody(agent1, 40, 0))
	if p.ID == "" {
		t.Fatal("fixture proposal was not filed")
	}
	h.store.st.covered[agent1] = true
	h.store.st.coversErr = ErrUnavailable
	audits, events := len(h.store.st.audits), len(h.store.st.outbox)
	if _, err := h.svc.Reject(owner(carol).ctx(t), p.ID); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("Reject with a failing covers: %v, want ErrUnavailable", err)
	}
	if got := h.store.st.proposals[p.ID]; got.State != StatePending || got.DecidedBy != "" {
		t.Fatalf("proposal after a failed covers = %+v", got)
	}
	if len(h.store.st.audits) != audits || len(h.store.st.outbox) != events {
		t.Fatal("a failed covers wrote an audit row or event")
	}
	if *h.store.st.coversCalls == 0 {
		t.Fatal("covers was never called")
	}
}
