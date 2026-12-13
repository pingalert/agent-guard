package agent

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/json"
	"errors"
	"testing"
	"time"

	"github.com/pingalert/agent-guard/internal/shared/runtoken"
	"github.com/pingalert/agent-guard/internal/shared/types"

	"github.com/spiffe/go-spiffe/v2/spiffeid"
)

// fakeRunTokens records what it was asked to sign and answers a fixed token, expiry or error.
type fakeRunTokens struct {
	err   error
	sub   runtoken.Subject
	exp   time.Time
	calls int
}

func (f *fakeRunTokens) Issue(sub runtoken.Subject, expiresAt time.Time) (string, runtoken.Claims, error) {
	f.calls++
	f.sub, f.exp = sub, expiresAt
	if f.err != nil {
		return "", runtoken.Claims{}, f.err
	}
	return "tok", runtoken.Claims{ExpiresAt: expiresAt.Truncate(time.Second)}, nil
}

// TestWithRunToken (F25, F26, F39): the agent's own running run gets a token for its tenant, agent,
// version and id that expires lease after started_at, capped at MaxLifetime from now; a person's or a
// service's start, an ended run, tokens off and a passed lease get none; any other issue failure is
// ErrUnavailable.
func TestWithRunToken(t *testing.T) {
	started := time.Date(2026, 11, 29, 12, 0, 0, 500_000_000, time.UTC)
	agentID := types.AgentID("01999999-0000-7000-8000-0000000000a1")
	run := AgentRun{ID: "01999999-0000-7000-8000-0000000000e1", TenantID: "01999999-0000-7000-8000-000000000001",
		AgentVersionID: "01999999-0000-7000-8000-0000000000c1", State: RunRunning, StartedAt: started}

	issuer := &fakeRunTokens{}
	s := NewService(nil, WithRunTokens(issuer, time.Hour))
	got, err := s.withRunToken(run, agentID, true)
	if err != nil || got.RunToken != "tok" || got.RunTokenExpiresAt == nil || !got.RunTokenExpiresAt.Equal(started.Add(time.Hour).Truncate(time.Second)) {
		t.Fatalf("running: %+v %v", got, err)
	}
	want := runtoken.Subject{TenantID: string(run.TenantID), AgentID: string(agentID), AgentVersionID: string(run.AgentVersionID), RunID: string(run.ID)}
	if issuer.sub != want || !issuer.exp.Equal(started.Add(time.Hour)) {
		t.Fatalf("asked to sign %+v until %v", issuer.sub, issuer.exp)
	}

	if got, err := s.withRunToken(run, agentID, false); err != nil || got.RunToken != "" || got.RunTokenExpiresAt != nil || issuer.calls != 1 {
		t.Fatalf("a person's or a service's start: %+v %v (calls %d)", got, err, issuer.calls)
	}
	ended := run
	ended.State = RunSucceeded
	if got, err := s.withRunToken(ended, agentID, true); err != nil || got.RunToken != "" || got.RunTokenExpiresAt != nil || issuer.calls != 1 {
		t.Fatalf("ended run: %+v %v (calls %d)", got, err, issuer.calls)
	}
	for name, svc := range map[string]*Service{
		"tokens off": NewService(nil),
		"no lease":   NewService(nil, WithRunTokens(issuer, 0)),
	} {
		if got, err := svc.withRunToken(run, agentID, true); err != nil || got.RunToken != "" {
			t.Fatalf("%s: %+v %v", name, got, err)
		}
	}
	lapsed := NewService(nil, WithRunTokens(&fakeRunTokens{err: runtoken.ErrExpired}, time.Hour))
	if got, err := lapsed.withRunToken(run, agentID, true); err != nil || got.RunToken != "" || got.ID != run.ID {
		t.Fatalf("lease passed: %+v %v", got, err)
	}
	failing := NewService(nil, WithRunTokens(&fakeRunTokens{err: runtoken.ErrInvalid}, time.Hour))
	if _, err := failing.withRunToken(run, agentID, true); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("issue failure: %v, want ErrUnavailable", err)
	}

	// A 24 h lease and a started_at one second ahead of this replica's clock: the expiry is capped at
	// MaxLifetime from now, so the real issuer signs it (uncapped, it would refuse: the start would fail).
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	id, pub, err := runtoken.EncodePublicKey(&key.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := json.Marshal(map[string]any{"keys": []map[string]string{{"key_id": id, "public_key": pub, "status": runtoken.KeyActive}}})
	ring, err := runtoken.ParseKeyring(raw)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := runtoken.NewIssuer(key, ring, spiffeid.RequireTrustDomainFromString("example.org"), nil)
	if err != nil {
		t.Fatal(err)
	}
	ahead := run
	ahead.StartedAt = time.Now().Add(time.Second)
	got, err = NewService(nil, WithRunTokens(signer, runtoken.MaxLifetime)).withRunToken(ahead, agentID, true)
	if err != nil || got.RunToken == "" || got.RunTokenExpiresAt == nil || got.RunTokenExpiresAt.After(time.Now().Add(runtoken.MaxLifetime)) {
		t.Fatalf("started_at ahead of the clock, 24 h lease: %v (expires %v)", err, got.RunTokenExpiresAt)
	}
}
