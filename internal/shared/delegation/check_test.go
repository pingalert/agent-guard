package delegation

import (
	"context"
	"errors"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/pingalert/agent-guard/internal/shared/types"
)

const (
	tenant   = "01999999-0000-7000-8000-000000000001"
	alice    = "01999999-0000-7000-8000-0000000000aa"
	bob      = "01999999-0000-7000-8000-0000000000ab"
	agent1   = "01999999-0000-7000-8000-0000000000e1"
	agent2   = "01999999-0000-7000-8000-0000000000e2"
	agent3   = "01999999-0000-7000-8000-0000000000e3"
	sponsor  = "01999999-0000-7000-8000-0000000000ac"
	other    = "01999999-0000-7000-8000-0000000000ad"
	merge    = "github.pr.merge"
	readTool = "dataset.read"
)

var now = time.Date(2026, 9, 30, 12, 0, 0, 0, time.UTC)

// memResolver is a tenant-free in-memory resolver: the gateway adapter binds the tenant.
type memResolver struct {
	byPair   map[string][]Delegation
	sponsors map[string]string
	calls    int
	fail     error
}

func (m *memResolver) Delegations(_ context.Context, grantor, grantee string) ([]Delegation, error) {
	m.calls++
	if m.fail != nil {
		return nil, m.fail
	}
	return m.byPair[grantor+">"+grantee], nil
}

func (m *memResolver) AgentSponsor(_ context.Context, agentID string) (string, bool, error) {
	m.calls++
	if m.fail != nil {
		return "", false, m.fail
	}
	s, ok := m.sponsors[agentID]
	return s, ok, nil
}

func (m *memResolver) add(d Delegation) {
	if m.byPair == nil {
		m.byPair = map[string][]Delegation{}
	}
	key := string(d.GrantorPrincipalID) + ">" + string(d.GranteePrincipalID)
	m.byPair[key] = append(m.byPair[key], d)
}

var seq int

func grant(grantor, grantee string, depth int, parent string) Delegation {
	seq++
	return Delegation{
		ID: "01999999-0000-7000-8000-" + strings.Repeat("0", 12-len(strconv.Itoa(seq))) + strconv.Itoa(seq), TenantID: tenant,
		GrantorPrincipalID: types.PrincipalID(grantor), GranteePrincipalID: types.PrincipalID(grantee), ParentID: parent,
		Capabilities: []string{merge, readTool}, Environments: []string{"staging", "prod-saas"},
		NotBefore: now.Add(-time.Hour), ExpiresAt: now.Add(time.Hour), ChainDepth: depth,
		SponsorPrincipalID: sponsor, State: StateActive, CreatedAt: now.Add(-time.Hour),
	}
}

func checker(r Resolver) Checker { return Checker{Resolver: r, Now: func() time.Time { return now }} }

func aliceAgentTool(capability, environment string, privileged bool) Subject {
	return Subject{
		Principal:  Principal{ID: agent1, Kind: KindAgent},
		Chain:      []Principal{{ID: alice, Kind: KindUser}},
		Capability: capability, Environment: environment, Privileged: privileged,
	}
}

func assertReason(t *testing.T, err error, want *Error) {
	t.Helper()
	if !errors.Is(err, want) {
		t.Fatalf("err = %v, want %s", err, want.Reason)
	}
	var got *Error
	if !errors.As(err, &got) || got.Reason != want.Reason {
		t.Fatalf("reason = %v, want %s", err, want.Reason)
	}
}

// TestExpiredDelegationDenied: now >= expires_at denies, as does a not-yet-valid grant;
// the same grant inside its window allows (Alice→agent→tool is depth 2).
func TestExpiredDelegationDenied(t *testing.T) {
	for _, tc := range []struct {
		name      string
		notBefore time.Time
		expires   time.Time
		want      *Error
	}{
		{"expired exactly at now", now.Add(-time.Hour), now, ErrExpired},
		{"expired in the past", now.Add(-2 * time.Hour), now.Add(-time.Nanosecond), ErrExpired},
		{"not yet valid", now.Add(time.Nanosecond), now.Add(time.Hour), ErrNotYetValid},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := &memResolver{sponsors: map[string]string{agent1: sponsor}}
			d := grant(alice, agent1, 1, "")
			d.NotBefore, d.ExpiresAt = tc.notBefore, tc.expires
			r.add(d)
			_, err := checker(r).Check(context.Background(), aliceAgentTool(merge, "prod-saas", true))
			assertReason(t, err, tc.want)
		})
	}
	r := &memResolver{sponsors: map[string]string{agent1: sponsor}}
	d := grant(alice, agent1, 1, "")
	d.ExpiresAt = now.Add(time.Nanosecond)
	r.add(d)
	decision, err := checker(r).Check(context.Background(), aliceAgentTool(merge, "prod-saas", true))
	if err != nil || decision.Depth != 2 || decision.OrphanSponsor || len(decision.Delegations) != 1 || decision.Delegations[0] != d.ID {
		t.Fatalf("valid window: decision=%+v err=%v", decision, err)
	}
	// A nil clock or resolver fails closed.
	if _, err = (Checker{Resolver: r}).Check(context.Background(), aliceAgentTool(merge, "prod-saas", true)); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("nil clock = %v", err)
	}
	if _, err = (Checker{Now: func() time.Time { return now }}).Check(context.Background(), aliceAgentTool(merge, "prod-saas", true)); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("nil resolver = %v", err)
	}
}

// TestDepthCapExceeded: an invocation 4 hops from the human (Alice→a1→a2→a3→tool) is
// FAILED_PRECONDITION before any lookup; 3 hops with a linked chain is allowed.
func TestDepthCapExceeded(t *testing.T) {
	r := &memResolver{sponsors: map[string]string{agent1: sponsor, agent2: sponsor, agent3: sponsor}}
	d1 := grant(alice, agent1, 1, "")
	d2 := grant(agent1, agent2, 2, d1.ID)
	d3 := grant(agent2, agent3, 3, d2.ID)
	for _, d := range []Delegation{d1, d2, d3} {
		r.add(d)
	}
	deep := Subject{
		Principal:  Principal{ID: agent3, Kind: KindAgent},
		Chain:      []Principal{{ID: alice, Kind: KindUser}, {ID: agent1, Kind: KindAgent}, {ID: agent2, Kind: KindAgent}},
		Capability: merge, Environment: "staging", Privileged: true,
	}
	_, err := checker(r).Check(context.Background(), deep)
	assertReason(t, err, ErrDepthExceeded)
	if !ErrDepthExceeded.Precondition || r.calls != 0 {
		t.Fatalf("depth cap must be a precondition decided before lookups (calls=%d)", r.calls)
	}
	three := Subject{
		Principal:  Principal{ID: agent2, Kind: KindAgent},
		Chain:      []Principal{{ID: alice, Kind: KindUser}, {ID: agent1, Kind: KindAgent}},
		Capability: merge, Environment: "staging", Privileged: true,
	}
	decision, err := checker(r).Check(context.Background(), three)
	if err != nil || decision.Depth != MaxChainDepth || len(decision.Delegations) != 2 {
		t.Fatalf("depth 3: decision=%+v err=%v", decision, err)
	}
	// A hop whose recorded chain_depth or parent does not match its position breaks the chain.
	r2 := &memResolver{sponsors: map[string]string{agent1: sponsor, agent2: sponsor}}
	r2.add(d1)
	orphanHop := grant(agent1, agent2, 2, "")
	orphanHop.ParentID = grant(bob, agent1, 1, "").ID
	r2.add(orphanHop)
	_, err = checker(r2).Check(context.Background(), three)
	assertReason(t, err, ErrChainInvalid)
	r3 := &memResolver{sponsors: map[string]string{agent1: sponsor}}
	wrongDepth := grant(alice, agent1, 2, "")
	r3.add(wrongDepth)
	_, err = checker(r3).Check(context.Background(), aliceAgentTool(merge, "staging", true))
	assertReason(t, err, ErrChainInvalid)
}

func TestMissingRevokedEnvironmentCapabilityDenied(t *testing.T) {
	r := &memResolver{sponsors: map[string]string{agent1: sponsor}}
	_, err := checker(r).Check(context.Background(), aliceAgentTool(merge, "staging", true))
	assertReason(t, err, ErrMissing)

	revoked := grant(alice, agent1, 1, "")
	revoked.State = StateRevoked
	r.add(revoked)
	_, err = checker(r).Check(context.Background(), aliceAgentTool(merge, "staging", true))
	assertReason(t, err, ErrRevoked)

	r = &memResolver{sponsors: map[string]string{agent1: sponsor}}
	r.add(grant(alice, agent1, 1, ""))
	_, err = checker(r).Check(context.Background(), aliceAgentTool(merge, "ci", true))
	assertReason(t, err, ErrEnvironment)
	_, err = checker(r).Check(context.Background(), aliceAgentTool("dataset.write", "staging", true))
	assertReason(t, err, ErrCapability)

	// An agent with no chain at all has no delegation: denied. A human acting for
	// themselves (depth 1) needs none.
	_, err = checker(r).Check(context.Background(), Subject{Principal: Principal{ID: agent1, Kind: KindAgent}, Capability: merge, Environment: "staging"})
	assertReason(t, err, ErrMissing)
	decision, err := checker(r).Check(context.Background(), Subject{Principal: Principal{ID: alice, Kind: KindUser}, Capability: merge, Environment: "staging"})
	if err != nil || decision.Depth != 1 || len(decision.Delegations) != 0 {
		t.Fatalf("self call: %+v %v", decision, err)
	}
}

func TestChainMalformedFailsClosed(t *testing.T) {
	r := &memResolver{sponsors: map[string]string{agent1: sponsor}}
	r.add(grant(alice, agent1, 1, ""))
	for name, s := range map[string]Subject{
		"root not human":     {Principal: Principal{ID: agent2, Kind: KindAgent}, Chain: []Principal{{ID: agent1, Kind: KindAgent}}, Capability: merge, Environment: "staging"},
		"bad principal id":   {Principal: Principal{ID: "not-a-uuid", Kind: KindAgent}, Chain: []Principal{{ID: alice, Kind: KindUser}}, Capability: merge, Environment: "staging"},
		"bad chain id":       {Principal: Principal{ID: agent1, Kind: KindAgent}, Chain: []Principal{{ID: "", Kind: KindUser}}, Capability: merge, Environment: "staging"},
		"unknown kind":       {Principal: Principal{ID: agent1, Kind: "robot"}, Chain: []Principal{{ID: alice, Kind: KindUser}}, Capability: merge, Environment: "staging"},
		"cycle":              {Principal: Principal{ID: alice, Kind: KindUser}, Chain: []Principal{{ID: alice, Kind: KindUser}}, Capability: merge, Environment: "staging"},
		"unknown env":        {Principal: Principal{ID: agent1, Kind: KindAgent}, Chain: []Principal{{ID: alice, Kind: KindUser}}, Capability: merge, Environment: "prod"},
		"bad capability":     {Principal: Principal{ID: agent1, Kind: KindAgent}, Chain: []Principal{{ID: alice, Kind: KindUser}}, Capability: "Merge!", Environment: "staging"},
		"airgap not in enum": {Principal: Principal{ID: agent1, Kind: KindAgent}, Chain: []Principal{{ID: alice, Kind: KindUser}}, Capability: merge, Environment: "airgap"},
	} {
		if _, err := checker(r).Check(context.Background(), s); !errors.Is(err, ErrChainInvalid) {
			t.Fatalf("%s: err = %v", name, err)
		}
	}
	r.fail = errors.New("db down")
	if _, err := checker(r).Check(context.Background(), aliceAgentTool(merge, "staging", true)); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("resolver error must fail closed as unavailable: %v", err)
	}
}

// TestOrphanSponsor: a grantee agent whose registry sponsor is missing, deleted or not the
// delegation's sponsor is orphan-sponsor: a privileged tool is denied, any other call is
// flagged (the gateway audits it) and allowed.
func TestOrphanSponsor(t *testing.T) {
	for name, sponsors := range map[string]map[string]string{
		"agent missing":    {},
		"sponsor mismatch": {agent1: other},
	} {
		r := &memResolver{sponsors: sponsors}
		r.add(grant(alice, agent1, 1, ""))
		_, err := checker(r).Check(context.Background(), aliceAgentTool(merge, "staging", true))
		assertReason(t, err, ErrOrphanSponsor)
		decision, err := checker(r).Check(context.Background(), aliceAgentTool(readTool, "staging", false))
		if err != nil || !decision.OrphanSponsor {
			t.Fatalf("%s: non-privileged orphan must be flagged: %+v %v", name, decision, err)
		}
	}
	// A matching sponsor on another candidate wins over an orphan one.
	r := &memResolver{sponsors: map[string]string{agent1: sponsor}}
	stale := grant(alice, agent1, 1, "")
	stale.SponsorPrincipalID = other
	r.add(stale)
	good := grant(alice, agent1, 1, "")
	r.add(good)
	decision, err := checker(r).Check(context.Background(), aliceAgentTool(merge, "staging", true))
	if err != nil || decision.OrphanSponsor || decision.Delegations[0] != good.ID {
		t.Fatalf("sponsored candidate: %+v %v", decision, err)
	}
	// Service grantees have no registry sponsor to compare.
	r = &memResolver{}
	r.add(grant(alice, agent1, 1, ""))
	svc := aliceAgentTool(merge, "staging", true)
	svc.Principal.Kind = KindService
	if decision, err = checker(r).Check(context.Background(), svc); err != nil || decision.OrphanSponsor {
		t.Fatalf("service grantee: %+v %v", decision, err)
	}
}

func TestAttenuates(t *testing.T) {
	parent := grant(alice, agent1, 1, "")
	child := grant(agent1, agent2, 2, parent.ID)
	child.Capabilities, child.Environments = []string{merge}, []string{"staging"}
	if err := Attenuates(parent, child, now); err != nil {
		t.Fatal(err)
	}
	for name, mutate := range map[string]func(*Delegation){
		"wider capability":  func(d *Delegation) { d.Capabilities = []string{merge, "dataset.write"} },
		"wider environment": func(d *Delegation) { d.Environments = []string{"ci"} },
		"outlives parent":   func(d *Delegation) { d.ExpiresAt = parent.ExpiresAt.Add(time.Second) },
		"starts early":      func(d *Delegation) { d.NotBefore = parent.NotBefore.Add(-time.Second) },
		"wrong grantor":     func(d *Delegation) { d.GrantorPrincipalID = bob },
		"wrong depth":       func(d *Delegation) { d.ChainDepth = 3 },
	} {
		c := child
		mutate(&c)
		if err := Attenuates(parent, c, now); err == nil {
			t.Fatalf("%s accepted", name)
		}
	}
	over := grant(agent2, agent3, 3, child.ID)
	deeper := grant(agent3, alice, 4, over.ID)
	if err := Attenuates(over, deeper, now); !errors.Is(err, ErrDepthExceeded) {
		t.Fatalf("depth 4 delegation = %v", err)
	}
	expired := parent
	expired.ExpiresAt = now
	if err := Attenuates(expired, child, now); !errors.Is(err, ErrExpired) {
		t.Fatalf("expired parent = %v", err)
	}
}

// TestSharedDelegationImportBoundary: internal/shared/delegation must not import
// internal/exec or internal/modules (tools/importcheck enforces it repo-wide too).
func TestSharedDelegationImportBoundary(t *testing.T) {
	files, err := filepath.Glob("*.go")
	if err != nil || len(files) == 0 {
		t.Fatalf("glob: %v", err)
	}
	for _, file := range files {
		src, err := os.ReadFile(file)
		if err != nil {
			t.Fatal(err)
		}
		parsed, err := parser.ParseFile(token.NewFileSet(), file, src, parser.ImportsOnly)
		if err != nil {
			t.Fatal(err)
		}
		for _, imp := range parsed.Imports {
			path := strings.Trim(imp.Path.Value, `"`)
			if strings.HasPrefix(path, "github.com/pingalert/agent-guard/internal/exec") || strings.HasPrefix(path, "github.com/pingalert/agent-guard/internal/modules") {
				t.Fatalf("%s imports %s", file, path)
			}
		}
	}
}

// rankedResolver is a RankedResolver: it records the instant of each DelegationsAt read, and its unranked read fails.
type rankedResolver struct {
	*memResolver
	at []time.Time
}

func (r *rankedResolver) Delegations(context.Context, string, string) ([]Delegation, error) {
	return nil, errors.New("unranked read")
}

func (r *rankedResolver) DelegationsAt(ctx context.Context, grantor, grantee string, at time.Time) ([]Delegation, error) {
	r.at = append(r.at, at)
	return r.memResolver.Delegations(ctx, grantor, grantee)
}

// TestCheckerRanksAtItsOwnInstant: a RankedResolver is read with DelegationsAt at the checker's own instant,
// in UTC, for every hop, so one clock decides both which grants a bounded read keeps and whether each is expired.
func TestCheckerRanksAtItsOwnInstant(t *testing.T) {
	r := &rankedResolver{memResolver: &memResolver{sponsors: map[string]string{agent1: sponsor, agent2: sponsor}}}
	root := grant(alice, agent1, 1, "")
	r.add(root)
	r.add(grant(agent1, agent2, 2, root.ID))
	local := now.In(time.FixedZone("UTC+5", 5*3600))
	c := Checker{Resolver: r, Now: func() time.Time { return local }}
	decision, err := c.Check(context.Background(), Subject{
		Principal: Principal{ID: agent2, Kind: KindAgent}, Chain: []Principal{{ID: alice, Kind: KindUser}, {ID: agent1, Kind: KindAgent}},
		Capability: merge, Environment: "staging", Privileged: true,
	})
	if err != nil || decision.Depth != 3 || len(decision.Delegations) != 2 {
		t.Fatalf("ranked chain: decision=%+v err=%v", decision, err)
	}
	if len(r.at) != 2 || !r.at[0].Equal(now) || !r.at[1].Equal(now) || r.at[0].Location() != time.UTC {
		t.Fatalf("DelegationsAt instants = %v, want two of the checker's %s in UTC", r.at, now)
	}
}
