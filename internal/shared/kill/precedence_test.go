package kill

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/pingalert/agent-guard/internal/shared/tenancy"
)

const (
	tenantA       = "01999999-0000-7000-8000-000000000001"
	tenantB       = "01999999-0000-7000-8000-000000000002"
	agentA        = "01999999-0000-7000-8000-0000000000a1"
	agentB        = "01999999-0000-7000-8000-0000000000a2"
	agentVersionA = "01999999-0000-7000-8000-0000000000b1"
	agentVersionB = "01999999-0000-7000-8000-0000000000b2"
	operatorID    = "01999999-0000-7000-8000-0000000000c1"
	requestID     = "01999999-0000-7000-8000-0000000000d1"
)

var t0 = time.Date(2026, 9, 29, 12, 0, 0, 0, time.UTC)

// testSkew keeps freshness windows tight in unit tests (production default: DefaultSkew).
const testSkew = 100 * time.Millisecond

// testKey generates a P-256 signing key at test time; no key material is committed.
func testKey(t testing.TB, keyID string) (*Signer, *Verifier) {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := NewSigner(keyID, priv)
	if err != nil {
		t.Fatal(err)
	}
	verifier, err := NewVerifier(map[string]*ecdsa.PublicKey{keyID: &priv.PublicKey})
	if err != nil {
		t.Fatal(err)
	}
	return signer, verifier
}

type fakeClock struct {
	mu  sync.Mutex
	now time.Time
}

func (c *fakeClock) Now() time.Time          { c.mu.Lock(); defer c.mu.Unlock(); return c.now }
func (c *fakeClock) Advance(d time.Duration) { c.mu.Lock(); c.now = c.now.Add(d); c.mu.Unlock() }
func newClock(start time.Time) *fakeClock    { return &fakeClock{now: start} }
func rec(scope Scope, scopeID string) KillRecord {
	return KillRecord{ID: newTestID(), TenantID: tenantA, Scope: scope, ScopeID: scopeID, Reason: "drill", ActorPrincipalID: operatorID, CreatedAt: t0}
}

var idCounter struct {
	sync.Mutex
	n int
}

func newTestID() string {
	idCounter.Lock()
	defer idCounter.Unlock()
	idCounter.n++
	return "01999999-0000-7000-8000-" + strings.Repeat("0", 12-len(itoa(idCounter.n))) + itoa(idCounter.n)
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	var b []byte
	for n > 0 {
		b = append([]byte{byte('0' + n%10)}, b...)
		n /= 10
	}
	return string(b)
}

func signed(t testing.TB, signer *Signer, tenant string, version int64, issued time.Time, ttl int, entries ...KillRecord) []byte {
	t.Helper()
	if entries == nil {
		entries = []KillRecord{}
	}
	snap, err := signer.Sign(KillSnapshotV1{Schema: SnapshotSchema, TenantID: tenant, Version: version, IssuedAt: issued, TTLSeconds: ttl, Entries: entries})
	if err != nil {
		t.Fatal(err)
	}
	raw, err := Encode(snap)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

// rawSigned signs a body without Sign's validation, proving Verify re-checks content even
// when the signature is genuine.
func rawSigned(t testing.TB, signer *Signer, snap KillSnapshotV1) []byte {
	t.Helper()
	body, err := snap.body()
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(body)
	sig, err := ecdsa.SignASN1(rand.Reader, signer.key, sum[:])
	if err != nil {
		t.Fatal(err)
	}
	snap.Digest, snap.KeyID, snap.Signature = "sha256:"+hex.EncodeToString(sum[:]), signer.keyID, base64.StdEncoding.EncodeToString(sig)
	raw, err := json.Marshal(snap)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

// memSource is an in-memory snapshot source whose availability the test controls.
type memSource struct {
	mu    sync.Mutex
	items map[string][]byte
	down  bool
	reads int
}

func newMem() *memSource { return &memSource{items: map[string][]byte{}} }

func (m *memSource) put(tenant string, raw []byte) { m.mu.Lock(); m.items[tenant] = raw; m.mu.Unlock() }
func (m *memSource) setDown(down bool)             { m.mu.Lock(); m.down = down; m.mu.Unlock() }

func (m *memSource) Fetch(_ context.Context, tenant string) ([]byte, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.reads++
	if m.down {
		return nil, ErrStoreUnavailable
	}
	raw, ok := m.items[tenant]
	if !ok {
		return nil, ErrNotPublished
	}
	return raw, nil
}

func (m *memSource) Store(_ context.Context, tenant string, raw []byte) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.down {
		return ErrStoreUnavailable
	}
	m.items[tenant] = append([]byte(nil), raw...)
	return nil
}

func newTestPoller(t testing.TB, primary, fallback Source, verifier *Verifier, ttl time.Duration, clock *fakeClock) *Poller {
	t.Helper()
	p, err := NewPoller(PollerConfig{Primary: primary, Fallback: fallback, Verifier: verifier, TTL: ttl, Skew: testSkew, Now: clock.Now})
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func fullSubject() Subject {
	return Subject{TenantID: tenantA, AgentVersionID: agentVersionA, AgentID: agentA, Tool: "dataset.write", Purpose: "support.triage"}
}

func matching(scope Scope) KillRecord {
	s := fullSubject()
	switch scope {
	case ScopeAgentVersion:
		return rec(scope, s.AgentVersionID)
	case ScopeAgent:
		return rec(scope, s.AgentID)
	case ScopeTool:
		return rec(scope, s.Tool)
	case ScopePurpose:
		return rec(scope, s.Purpose)
	default:
		return rec(ScopeTenant, tenantA)
	}
}

// decoys are active kills at every scope except tenant that never match fullSubject.
func decoys() []KillRecord {
	return []KillRecord{rec(ScopeAgentVersion, agentVersionB), rec(ScopeAgent, agentB), rec(ScopeTool, "github.pr.merge"), rec(ScopePurpose, "billing.review")}
}

// TestScopePrecedence (unit requirement "Scope precedence"): every one of the 2^5
// combinations of matching kills across agent_version / agent / tool / purpose / tenant.
// Any matching kill denies; the reported scope is the most specific one (spec:
// agent_version > agent > tool > purpose > tenant); a less-specific non-kill ("allow")
// never overrides a more-specific kill; non-matching kills never deny.
func TestScopePrecedence(t *testing.T) {
	order := Precedence()
	want := []Scope{ScopeAgentVersion, ScopeAgent, ScopeTool, ScopePurpose, ScopeTenant}
	if len(order) != len(want) {
		t.Fatalf("precedence = %v", order)
	}
	for i := range want {
		if order[i] != want[i] {
			t.Fatalf("precedence = %v, want %v", order, want)
		}
	}
	order[0] = ScopeTenant // callers get a copy
	if Precedence()[0] != ScopeAgentVersion {
		t.Fatal("Precedence() exposes shared state")
	}

	for mask := 0; mask < 1<<len(want); mask++ {
		entries := decoys()
		var expected Scope
		for i, scope := range want {
			if mask&(1<<i) != 0 {
				entries = append(entries, matching(scope))
				if expected == "" {
					expected = scope
				}
			}
		}
		snap := KillSnapshotV1{Schema: SnapshotSchema, TenantID: tenantA, Version: 1, IssuedAt: t0, TTLSeconds: 2, Entries: entries}
		d := Evaluate(snap, fullSubject(), t0)
		if d.Denied != (mask != 0) || d.Scope != expected || d.Unidentified {
			t.Fatalf("mask %05b: decision = %+v, want denied=%v scope=%q", mask, d, mask != 0, expected)
		}
		if d.Denied && d.KillID == "" {
			t.Fatalf("mask %05b: deny without kill id", mask)
		}
	}

	t.Run("less_specific_allow_never_overrides_more_specific_deny", func(t *testing.T) {
		snap := KillSnapshotV1{Schema: SnapshotSchema, TenantID: tenantA, Version: 1, IssuedAt: t0, TTLSeconds: 2,
			Entries: []KillRecord{matching(ScopeAgentVersion)}}
		// Tenant, purpose, tool and agent are all "allowed" (no kill); the agent version kill still denies.
		if d := Evaluate(snap, fullSubject(), t0); !d.Denied || d.Scope != ScopeAgentVersion {
			t.Fatalf("decision = %+v", d)
		}
		other := fullSubject()
		other.AgentVersionID = agentVersionB
		if d := Evaluate(snap, other, t0); d.Denied {
			t.Fatalf("other version denied: %+v", d)
		}
	})

	t.Run("expiry", func(t *testing.T) {
		past, future := t0.Add(-time.Second), t0.Add(time.Minute)
		expired, live := matching(ScopeTool), matching(ScopeTool)
		expired.ExpiresAt, live.ExpiresAt = &past, &future
		snap := KillSnapshotV1{Schema: SnapshotSchema, TenantID: tenantA, Version: 1, IssuedAt: t0, TTLSeconds: 2, Entries: []KillRecord{expired}}
		if d := Evaluate(snap, fullSubject(), t0); d.Denied {
			t.Fatalf("expired kill denied: %+v", d)
		}
		snap.Entries = []KillRecord{live}
		if d := Evaluate(snap, fullSubject(), t0); !d.Denied {
			t.Fatalf("unexpired kill allowed: %+v", d)
		}
		if d := Evaluate(snap, fullSubject(), future); d.Denied {
			t.Fatalf("kill at its expiry instant denied: %+v", d)
		}
	})

	// a subject field the envelope did not carry fails closed at that scope when
	// any active kill exists there for the tenant, and is harmless otherwise.
	t.Run("unidentified_fails_closed", func(t *testing.T) {
		blank := map[Scope]func(*Subject){
			ScopeAgentVersion: func(s *Subject) { s.AgentVersionID = "" }, // agent without its version label
			ScopeTool:         func(s *Subject) { s.Tool = "" },
			ScopePurpose:      func(s *Subject) { s.Purpose = "" },
		}
		for scope, clear := range blank {
			subj := fullSubject()
			clear(&subj)
			var atScope []KillRecord
			for _, e := range decoys() {
				if e.Scope == scope {
					atScope = append(atScope, e)
				}
			}
			snap := KillSnapshotV1{Schema: SnapshotSchema, TenantID: tenantA, Version: 1, IssuedAt: t0, TTLSeconds: 2, Entries: atScope}
			d := Evaluate(snap, subj, t0)
			if !d.Denied || d.Scope != scope || !d.Unidentified {
				t.Fatalf("%s: blank field with a kill at that scope: %+v", scope, d)
			}
			snap.Entries = nil
			if d = Evaluate(snap, subj, t0); d.Denied {
				t.Fatalf("%s: blank field without kills denied: %+v", scope, d)
			}
		}
	})

	// Agent and agent_version kills name one agent or version.
	// A non-agent caller (no agent id) is not an agent call, so neither kill applies to
	// it; another agent carrying its own version is never touched.
	t.Run("agent_kills_do_not_stop_the_tenant", func(t *testing.T) {
		snap := KillSnapshotV1{Schema: SnapshotSchema, TenantID: tenantA, Version: 1, IssuedAt: t0, TTLSeconds: 2,
			Entries: []KillRecord{matching(ScopeAgent), matching(ScopeAgentVersion)}}
		user := fullSubject()
		user.AgentID, user.AgentVersionID = "", ""
		if d := Evaluate(snap, user, t0); d.Denied {
			t.Fatalf("user call denied by agent-scoped kills: %+v", d)
		}
		other := fullSubject()
		other.AgentID, other.AgentVersionID = agentB, agentVersionB
		if d := Evaluate(snap, other, t0); d.Denied {
			t.Fatalf("other agent denied: %+v", d)
		}
		unlabeled := other
		unlabeled.AgentVersionID = ""
		if d := Evaluate(snap, unlabeled, t0); !d.Denied || d.Scope != ScopeAgentVersion || !d.Unidentified {
			t.Fatalf("agent without version label not failed closed: %+v", d)
		}
	})

	t.Run("foreign_tenant_subject_denies", func(t *testing.T) {
		snap := KillSnapshotV1{Schema: SnapshotSchema, TenantID: tenantA, Version: 1, IssuedAt: t0, TTLSeconds: 2}
		subj := fullSubject()
		subj.TenantID = tenantB
		if d := Evaluate(snap, subj, t0); !d.Denied || d.Scope != ScopeTenant {
			t.Fatalf("snapshot of another tenant allowed: %+v", d)
		}
	})
}

// TestFileFallbackWhenValkeyDown: with the Valkey primary unreachable the gateway poller
// reads the signed file fallback, which obeys the same signature, freshness and
// anti-rollback rules; Valkey down without a usable fallback denies (fail closed).
func TestFileFallbackWhenValkeyDown(t *testing.T) {
	signer, verifier := testKey(t, "kill-test-1")
	clock := newClock(t0)
	dir := t.TempDir()
	files, err := NewFileStore(dir)
	if err != nil {
		t.Fatal(err)
	}
	// A real Valkey client pointed at a port nothing listens on.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	downAddr := ln.Addr().String()
	_ = ln.Close()
	valkey, err := NewValkeyStore(downAddr, "unused-password")
	if err != nil {
		t.Fatal(err)
	}

	ctx := context.Background()
	if err = files.Store(ctx, tenantA, signed(t, signer, tenantA, 3, t0, 2, matching(ScopeAgent))); err != nil {
		t.Fatal(err)
	}
	if _, err = os.Stat(filepath.Join(dir, tenantA+".json")); err != nil {
		t.Fatalf("fallback path is not {dir}/{tenant_id}.json: %v", err)
	}
	p := newTestPoller(t, valkey, files, verifier, 2*time.Second, clock)
	d, err := p.Check(ctx, fullSubject())
	if err != nil || !d.Denied || d.Scope != ScopeAgent {
		t.Fatalf("fallback kill not enforced: %+v %v", d, err)
	}
	other := fullSubject()
	other.AgentID, other.AgentVersionID = agentB, agentVersionB
	if d, err = p.Check(ctx, other); err != nil || d.Denied {
		t.Fatalf("fallback denied an unkilled agent: %+v %v", d, err)
	}

	t.Run("no_fallback_file_denies", func(t *testing.T) {
		subj := fullSubject()
		subj.TenantID = tenantB
		if _, err := newTestPoller(t, valkey, files, verifier, 2*time.Second, clock).Check(ctx, subj); !errors.Is(err, ErrSnapshotUnavailable) {
			t.Fatalf("valkey down and no fallback: err = %v", err)
		}
	})
	t.Run("tampered_fallback_denies", func(t *testing.T) {
		raw := signed(t, signer, tenantB, 1, t0, 2)
		raw = bytes.Replace(raw, []byte(`"version":1`), []byte(`"version":9`), 1)
		if err := os.WriteFile(filepath.Join(dir, tenantB+".json"), raw, 0o600); err != nil {
			t.Fatal(err)
		}
		subj := fullSubject()
		subj.TenantID = tenantB
		if _, err := newTestPoller(t, valkey, files, verifier, 2*time.Second, clock).Check(ctx, subj); !errors.Is(err, ErrSnapshotUnavailable) {
			t.Fatalf("tampered fallback: err = %v", err)
		}
	})
	// a stale fallback file while Valkey is down denies — for a running gateway once
	// its cache ages out, and for a restarted gateway immediately.
	t.Run("stale_fallback_denies_running_and_restarted", func(t *testing.T) {
		clock := newClock(t0)
		primary := newMem()
		primary.put(tenantA, signed(t, signer, tenantA, 5, t0, 2)) // v5: nothing killed
		fb := newMem()
		fb.put(tenantA, signed(t, signer, tenantA, 4, t0.Add(-time.Minute), 2)) // stale, older fallback
		p := newTestPoller(t, primary, fb, verifier, 2*time.Second, clock)
		if d, err := p.Check(ctx, fullSubject()); err != nil || d.Denied {
			t.Fatalf("fresh primary: %+v %v", d, err)
		}
		primary.setDown(true)
		clock.Advance(1500 * time.Millisecond) // re-poll due, cached v5 still inside TTL+skew
		if d, err := p.Check(ctx, fullSubject()); err != nil || d.Denied {
			t.Fatalf("within TTL: %+v %v", d, err)
		}
		clock.Advance(time.Second) // cached v5 now older than TTL+skew; fallback v4 is stale
		if _, err := p.Check(ctx, fullSubject()); !errors.Is(err, ErrSnapshotUnavailable) {
			t.Fatalf("stale fallback allowed: %v", err)
		}
		restarted := newTestPoller(t, primary, fb, verifier, 2*time.Second, clock)
		if _, err := restarted.Check(ctx, fullSubject()); !errors.Is(err, ErrSnapshotUnavailable) {
			t.Fatalf("restarted gateway accepted a stale fallback: %v", err)
		}
		// A fresh fallback (the publisher heartbeat keeps writing it) is accepted.
		fb.put(tenantA, signed(t, signer, tenantA, 6, clock.Now(), 2, matching(ScopeTool)))
		if d, err := p.Check(ctx, fullSubject()); err != nil || !d.Denied || d.Scope != ScopeTool {
			t.Fatalf("fresh fallback not accepted: %+v %v", d, err)
		}
	})
}

// TestSnapshotStaleCacheDenies: once the accepted snapshot is older than
// TTL + skew and nothing fresh verifies, every call is denied; recovery restores decisions.
func TestSnapshotStaleCacheDenies(t *testing.T) {
	signer, verifier := testKey(t, "kill-test-1")
	clock := newClock(t0)
	primary, fb := newMem(), newMem()
	primary.put(tenantA, signed(t, signer, tenantA, 1, t0, 30))
	p := newTestPoller(t, primary, fb, verifier, 2*time.Second, clock)
	ctx := context.Background()
	if d, err := p.Check(ctx, fullSubject()); err != nil || d.Denied {
		t.Fatalf("initial: %+v %v", d, err)
	}
	reads := primary.reads
	if _, err := p.Check(ctx, fullSubject()); err != nil || primary.reads != reads {
		t.Fatalf("cache not used inside half-TTL: reads %d -> %d, %v", reads, primary.reads, err)
	}
	primary.setDown(true)
	clock.Advance(2*time.Second + testSkew + time.Millisecond)
	if _, err := p.Check(ctx, fullSubject()); !errors.Is(err, ErrSnapshotUnavailable) {
		t.Fatalf("stale cache: err = %v", err)
	}
	primary.setDown(false)
	// The same, now stale, snapshot is still all Valkey holds: denied until re-signed.
	if _, err := p.Check(ctx, fullSubject()); !errors.Is(err, ErrSnapshotUnavailable) {
		t.Fatalf("stale snapshot accepted after recovery: %v", err)
	}
	primary.put(tenantA, signed(t, signer, tenantA, 2, clock.Now(), 2))
	if d, err := p.Check(ctx, fullSubject()); err != nil || d.Denied {
		t.Fatalf("re-signed: %+v %v", d, err)
	}
	// The snapshot's own ttl_seconds can only shorten the gateway TTL.
	short := newTestPoller(t, primary, fb, verifier, 30*time.Second, clock)
	if _, err := short.Check(ctx, fullSubject()); err != nil {
		t.Fatal(err)
	}
	primary.setDown(true)
	clock.Advance(2*time.Second + testSkew + time.Millisecond)
	if _, err := short.Check(ctx, fullSubject()); !errors.Is(err, ErrSnapshotUnavailable) {
		t.Fatalf("snapshot ttl_seconds ignored: %v", err)
	}
}

// TestSnapshotRollbackRejected: within a process a snapshot with an older version or
// issued_at, or the same version with different content, is never accepted over the last.
func TestSnapshotRollbackRejected(t *testing.T) {
	signer, verifier := testKey(t, "kill-test-1")
	clock := newClock(t0)
	primary, fb := newMem(), newMem()
	primary.put(tenantA, signed(t, signer, tenantA, 5, t0, 2, matching(ScopeTenant)))
	p := newTestPoller(t, primary, fb, verifier, 2*time.Second, clock)
	ctx := context.Background()
	if d, err := p.Check(ctx, fullSubject()); err != nil || !d.Denied {
		t.Fatalf("v5 kill: %+v %v", d, err)
	}
	for name, raw := range map[string][]byte{
		"older_version":       signed(t, signer, tenantA, 4, t0.Add(time.Second), 2),
		"older_issued_at":     signed(t, signer, tenantA, 6, t0.Add(-time.Second), 2),
		"same_version_forked": signed(t, signer, tenantA, 5, t0, 2),
	} {
		primary.put(tenantA, raw)
		clock.Advance(1100 * time.Millisecond)
		d, err := p.Check(ctx, fullSubject())
		if err == nil && !d.Denied {
			t.Fatalf("%s: rollback accepted (kill lifted)", name)
		}
		clock.Advance(2 * time.Second)
		if _, err = p.Check(ctx, fullSubject()); !errors.Is(err, ErrSnapshotUnavailable) {
			t.Fatalf("%s: only rollback candidates past TTL: err = %v", name, err)
		}
		// Reset: a new clock origin and a fresh accepted kill snapshot.
		clock = newClock(t0)
		primary.put(tenantA, signed(t, signer, tenantA, 5, t0, 2, matching(ScopeTenant)))
		p = newTestPoller(t, primary, fb, verifier, 2*time.Second, clock)
		if _, err = p.Check(ctx, fullSubject()); err != nil {
			t.Fatal(err)
		}
	}
	primary.put(tenantA, signed(t, signer, tenantA, 6, clock.Now().Add(time.Second), 2))
	clock.Advance(1100 * time.Millisecond)
	if d, err := p.Check(ctx, fullSubject()); err != nil || d.Denied {
		t.Fatalf("newer v6 not accepted: %+v %v", d, err)
	}
}

// TestRestartedGatewayRejectsReplayedSnapshot: a gateway that restarts —
// losing its in-memory rollback mark — still refuses a replayed pre-kill snapshot,
// because issued_at is checked against the wall clock.
func TestRestartedGatewayRejectsReplayedSnapshot(t *testing.T) {
	signer, verifier := testKey(t, "kill-test-1")
	ctx := context.Background()
	clock := newClock(t0)
	preKill := signed(t, signer, tenantA, 1, t0, 2) // no kills
	withKill := signed(t, signer, tenantA, 2, t0.Add(2*time.Minute), 2, matching(ScopeAgent))
	primary := newMem()
	primary.put(tenantA, withKill)
	clock.Advance(2 * time.Minute)
	p := newTestPoller(t, primary, newMem(), verifier, 2*time.Second, clock)
	if d, err := p.Check(ctx, fullSubject()); err != nil || !d.Denied {
		t.Fatalf("kill not enforced: %+v %v", d, err)
	}
	// Attacker (or a Valkey restore) replays v1; the gateway restarts.
	primary.put(tenantA, preKill)
	restarted := newTestPoller(t, primary, newMem(), verifier, 2*time.Second, clock)
	if d, err := restarted.Check(ctx, fullSubject()); !errors.Is(err, ErrSnapshotUnavailable) {
		t.Fatalf("restarted gateway accepted a replayed pre-kill snapshot: %+v %v", d, err)
	}
	// Replaying the kill snapshot itself once it has aged out is equally refused.
	primary.put(tenantA, withKill)
	clock.Advance(10 * time.Second)
	if _, err := newTestPoller(t, primary, newMem(), verifier, 2*time.Second, clock).Check(ctx, fullSubject()); !errors.Is(err, ErrSnapshotUnavailable) {
		t.Fatalf("aged snapshot accepted: %v", err)
	}
}

// TestFutureDatedSnapshotRejected: a snapshot issued beyond now + skew is
// rejected, never advances the rollback mark, and genuine newer snapshots still apply.
func TestFutureDatedSnapshotRejected(t *testing.T) {
	signer, verifier := testKey(t, "kill-test-1")
	ctx := context.Background()
	clock := newClock(t0)
	primary := newMem()
	primary.put(tenantA, signed(t, signer, tenantA, 10, t0.Add(365*24*time.Hour), 2))
	if _, err := newTestPoller(t, primary, newMem(), verifier, 2*time.Second, clock).Check(ctx, fullSubject()); !errors.Is(err, ErrSnapshotUnavailable) {
		t.Fatalf("future-dated snapshot accepted: %v", err)
	}
	// Within the skew it is accepted.
	primary.put(tenantA, signed(t, signer, tenantA, 11, t0.Add(testSkew/2), 2))
	p := newTestPoller(t, primary, newMem(), verifier, 2*time.Second, clock)
	if _, err := p.Check(ctx, fullSubject()); err != nil {
		t.Fatalf("snapshot within skew rejected: %v", err)
	}
	// A running gateway offered a future snapshot keeps its mark and then accepts the
	// next genuine snapshot (version 12 > 11, issued now).
	primary.put(tenantA, signed(t, signer, tenantA, 99, t0.Add(time.Hour), 2))
	clock.Advance(1100 * time.Millisecond)
	if _, err := p.Check(ctx, fullSubject()); err != nil {
		t.Fatalf("cached snapshot dropped: %v", err)
	}
	primary.put(tenantA, signed(t, signer, tenantA, 12, clock.Now(), 2, matching(ScopeTool)))
	clock.Advance(1100 * time.Millisecond)
	if d, err := p.Check(ctx, fullSubject()); err != nil || !d.Denied || d.Scope != ScopeTool {
		t.Fatalf("genuine newer snapshot blocked by a future one: %+v %v", d, err)
	}
}

// TestSnapshotBadSignatureDenies: anything that does not verify fails closed.
func TestSnapshotBadSignatureDenies(t *testing.T) {
	signer, verifier := testKey(t, "kill-test-1")
	otherSigner, _ := testKey(t, "kill-test-1")
	unknownSigner, _ := testKey(t, "kill-test-unknown")
	good := signed(t, signer, tenantA, 1, t0, 2)
	cases := map[string][]byte{
		"wrong_key":        signed(t, otherSigner, tenantA, 1, t0, 2),
		"unknown_key_id":   signed(t, unknownSigner, tenantA, 1, t0, 2),
		"other_tenant":     signed(t, signer, tenantB, 1, t0, 2),
		"ttl_over_30s":     rawSigned(t, signer, KillSnapshotV1{Schema: SnapshotSchema, TenantID: tenantA, Version: 1, IssuedAt: t0, TTLSeconds: 31, Entries: []KillRecord{}}),
		"null_entries":     rawSigned(t, signer, KillSnapshotV1{Schema: SnapshotSchema, TenantID: tenantA, Version: 1, IssuedAt: t0, TTLSeconds: 2}),
		"tampered_entries": bytes.Replace(signed(t, signer, tenantA, 1, t0, 2, matching(ScopeTool)), []byte(`"scope_id":"dataset.write"`), []byte(`"scope_id":"dataset.read!"`), 1),
		"digest_mismatch":  bytes.Replace(good, []byte(`"digest":"sha256:`), []byte(`"digest":"sha256:00`), 1),
		"unknown_field":    bytes.Replace(good, []byte(`{`), []byte(`{"allow_all":true,`), 1),
		"malformed":        []byte(`{"schema":`),
		"empty":            {},
		"null":             []byte(`null`),
	}
	ctx := context.Background()
	for name, raw := range cases {
		primary := newMem()
		primary.put(tenantA, raw)
		p := newTestPoller(t, primary, newMem(), verifier, 2*time.Second, newClock(t0))
		if _, err := p.Check(ctx, fullSubject()); !errors.Is(err, ErrSnapshotUnavailable) {
			t.Fatalf("%s: err = %v", name, err)
		}
		if _, err := verifier.Verify(raw, tenantA); err == nil {
			t.Fatalf("%s: Verify accepted", name)
		}
	}
	if _, err := verifier.Verify(good, tenantA); err != nil {
		t.Fatalf("good snapshot rejected: %v", err)
	}
	p := newTestPoller(t, newMem(), newMem(), verifier, 2*time.Second, newClock(t0))
	if _, err := p.Check(ctx, fullSubject()); !errors.Is(err, ErrSnapshotUnavailable) {
		t.Fatalf("missing snapshot: err = %v", err)
	}
}

// TestPollerConfigBounds: TTL ≤ 30s, skew ≤ 30s (default 5s) and a fallback is mandatory.
func TestPollerConfigBounds(t *testing.T) {
	_, verifier := testKey(t, "k")
	for name, cfg := range map[string]PollerConfig{
		"ttl_over_30s":  {Primary: newMem(), Fallback: newMem(), Verifier: verifier, TTL: 31 * time.Second},
		"ttl_zero":      {Primary: newMem(), Fallback: newMem(), Verifier: verifier},
		"skew_negative": {Primary: newMem(), Fallback: newMem(), Verifier: verifier, TTL: time.Second, Skew: -time.Second},
		"skew_over_30s": {Primary: newMem(), Fallback: newMem(), Verifier: verifier, TTL: time.Second, Skew: 31 * time.Second},
		"no_fallback":   {Primary: newMem(), Verifier: verifier, TTL: time.Second},
		"no_primary":    {Fallback: newMem(), Verifier: verifier, TTL: time.Second},
		"no_verifier":   {Primary: newMem(), Fallback: newMem(), TTL: time.Second},
	} {
		if _, err := NewPoller(cfg); err == nil {
			t.Fatalf("%s accepted", name)
		}
	}
	p, err := NewPoller(PollerConfig{Primary: newMem(), Fallback: newMem(), Verifier: verifier, TTL: time.Second})
	if err != nil || p.skew != DefaultSkew {
		t.Fatalf("default skew = %v (%v)", p.skew, err)
	}
	if _, err := NewVerifier(nil); err == nil {
		t.Fatal("empty verifier accepted")
	}
	p384, _ := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if _, err := NewSigner("k", p384); err == nil {
		t.Fatal("non P-256 key accepted")
	}
	priv, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	der, _ := x509.MarshalPKIXPublicKey(&priv.PublicKey)
	if _, err := ParsePublicKeyPEM(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der})); err != nil {
		t.Fatal(err)
	}
	if _, err := ParsePublicKeyPEM([]byte("not pem")); err == nil {
		t.Fatal("garbage PEM accepted")
	}
	if _, err := NewFileStore("relative/dir"); err == nil {
		t.Fatal("relative fallback dir accepted")
	}
	files, _ := NewFileStore(t.TempDir())
	if _, err := files.Fetch(context.Background(), "../etc/passwd"); err == nil {
		t.Fatal("traversal tenant accepted")
	}
}

func newTestPublisher(t testing.TB, records RecordStore, primary, fallback Store, signer *Signer, verifier *Verifier, clock *fakeClock) *Publisher {
	t.Helper()
	pub, err := NewPublisher(PublisherConfig{Records: records, Primary: primary, Fallback: fallback, Signer: signer, Verifier: verifier,
		TTL: 2 * time.Second, Now: clock.Now, Logger: slog.New(slog.NewTextHandler(io.Discard, nil))})
	if err != nil {
		t.Fatal(err)
	}
	return pub
}

// TestPublisherVersionsMonotonic: snapshots are rebuilt from the record store with
// its monotonic version — across publisher restarts too — and written to Valkey and the
// fallback; a record-store outage publishes nothing.
func TestPublisherVersionsMonotonic(t *testing.T) {
	signer, verifier := testKey(t, "kill-test-1")
	clock := newClock(t0)
	records := NewMemoryRecords(tenantA)
	primary := newMem()
	files, _ := NewFileStore(t.TempDir())
	pub := newTestPublisher(t, records, primary, files, signer, verifier, clock)
	ctx := context.Background()
	if _, err := pub.Current(ctx, tenantA); !errors.Is(err, ErrNotPublished) {
		t.Fatalf("current before bootstrap: %v", err)
	}
	first, err := pub.Bootstrap(ctx, tenantA)
	if err != nil || first.Version != 1 || len(first.Entries) != 0 || first.TTLSeconds != 2 {
		t.Fatalf("bootstrap = %+v %v", first, err)
	}
	records.Add(matching(ScopeTool))
	restarted := newTestPublisher(t, records, primary, files, signer, verifier, clock)
	next, err := restarted.Publish(ctx, tenantA)
	if err != nil || next.Version != 2 || len(next.Entries) != 1 {
		t.Fatalf("publish after restart = %+v %v", next, err)
	}
	for name, src := range map[string]Source{"valkey": primary, "file": files} {
		raw, err := src.Fetch(ctx, tenantA)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		got, err := verifier.Verify(raw, tenantA)
		if err != nil || got.Version != 2 || got.Digest != next.Digest {
			t.Fatalf("%s: %+v %v", name, got, err)
		}
	}
	// Valkey down: the fallback still gets the snapshot and the publish succeeds.
	primary.setDown(true)
	if snap, err := pub.Publish(ctx, tenantA); err != nil || snap.Version != 3 {
		t.Fatalf("publish with valkey down = %+v %v", snap, err)
	}
	primary.setDown(false)
	records.SetDown(true)
	if _, err := pub.Publish(ctx, tenantA); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("publish without the record store: %v", err)
	}
	records.SetDown(false)
	records.Add(KillRecord{ID: newTestID(), TenantID: tenantB, Scope: ScopeTool, ScopeID: "x.y", Reason: "r", ActorPrincipalID: operatorID, CreatedAt: t0})
	if _, err := pub.Publish(ctx, tenantA); err != nil {
		t.Fatal(err)
	}
	for name, cfg := range map[string]PublisherConfig{
		"ttl_over_30s": {Records: records, Primary: primary, Fallback: files, Signer: signer, Verifier: verifier, TTL: 31 * time.Second},
		"no_records":   {Primary: primary, Fallback: files, Signer: signer, Verifier: verifier, TTL: 2 * time.Second},
	} {
		if _, err := NewPublisher(cfg); err == nil {
			t.Fatalf("%s accepted", name)
		}
	}
	if pub.HeartbeatInterval() != 2*time.Second/3 {
		t.Fatalf("heartbeat interval = %v", pub.HeartbeatInterval())
	}
}

// TestHeartbeatRepublishesEveryTenant: one heartbeat re-signs every tenant
// from the record store, so gateways keep fresh snapshots; with the heartbeat stopped the
// gateway denies after TTL + skew (fail closed), and Valkey data loss is healed by the
// next heartbeat from the durable records.
func TestHeartbeatRepublishesEveryTenant(t *testing.T) {
	signer, verifier := testKey(t, "kill-test-1")
	clock := newClock(t0)
	records := NewMemoryRecords(tenantA, tenantB)
	records.Add(matching(ScopeAgent))
	primary, fb := newMem(), newMem()
	pub := newTestPublisher(t, records, primary, fb, signer, verifier, clock)
	ctx := context.Background()
	if n, err := pub.HeartbeatOnce(ctx); err != nil || n != 2 {
		t.Fatalf("heartbeat = %d %v", n, err)
	}
	gw := newTestPoller(t, primary, fb, verifier, 2*time.Second, clock)
	subjB := fullSubject()
	subjB.TenantID = tenantB
	for i := 0; i < 5; i++ { // heartbeat every TTL/3 keeps both tenants fresh
		clock.Advance(pub.HeartbeatInterval())
		if _, err := pub.HeartbeatOnce(ctx); err != nil {
			t.Fatal(err)
		}
		if d, err := gw.Check(ctx, fullSubject()); err != nil || !d.Denied {
			t.Fatalf("tick %d: agent kill: %+v %v", i, d, err)
		}
		if d, err := gw.Check(ctx, subjB); err != nil || d.Denied {
			t.Fatalf("tick %d: tenant B: %+v %v", i, d, err)
		}
	}
	// Valkey loses everything; the next heartbeat rebuilds from the records and a
	// restarted gateway still denies the earlier kill.
	primary.mu.Lock()
	primary.items = map[string][]byte{}
	primary.mu.Unlock()
	if _, err := pub.HeartbeatOnce(ctx); err != nil {
		t.Fatal(err)
	}
	fresh := newTestPoller(t, primary, newMem(), verifier, 2*time.Second, clock)
	if d, err := fresh.Check(ctx, fullSubject()); err != nil || !d.Denied || d.Scope != ScopeAgent {
		t.Fatalf("kill lost after valkey flush: %+v %v", d, err)
	}
	// Publisher down (heartbeat stopped) longer than TTL + skew: every call denied.
	clock.Advance(2*time.Second + testSkew + time.Millisecond)
	if _, err := gw.Check(ctx, subjB); !errors.Is(err, ErrSnapshotUnavailable) {
		t.Fatalf("publisher down: bystander tenant not denied: %v", err)
	}
	records.SetDown(true)
	if _, err := pub.HeartbeatOnce(ctx); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("heartbeat without records: %v", err)
	}
	// RunHeartbeat publishes immediately and stops with its context.
	records.SetDown(false)
	primary.mu.Lock()
	primary.items = map[string][]byte{}
	primary.mu.Unlock()
	runCtx, cancel := context.WithCancel(ctx)
	done := make(chan error, 1)
	go func() { done <- pub.RunHeartbeat(runCtx) }()
	deadline := time.Now().Add(5 * time.Second)
	for {
		if _, err := primary.Fetch(ctx, tenantB); err == nil {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("RunHeartbeat did not publish")
		}
		time.Sleep(10 * time.Millisecond)
	}
	cancel()
	if err := <-done; !errors.Is(err, context.Canceled) {
		t.Fatalf("RunHeartbeat returned %v", err)
	}
}

// --- :kill API (POST /v1/kill) failure modes that resolve before any storage ---

func engageRequestFor(t testing.TB, ctx context.Context, body string) *http.Request {
	t.Helper()
	r := httptest.NewRequest(http.MethodPost, "/v1/kill", strings.NewReader(body))
	return r.WithContext(ctx)
}

func actorCtx(t testing.TB, tenant, role string) context.Context {
	t.Helper()
	ctx, err := tenancy.WithTenant(context.Background(), tenant)
	if err != nil {
		t.Fatal(err)
	}
	return WithActor(ctx, Actor{PrincipalID: operatorID, Role: role, RequestID: requestID,
		TraceID: "0123456789abcdef0123456789abcdef", SpanID: "0123456789abcdef", IdempotencyKey: "kill-test-1"})
}

type errorV1 struct {
	Code      string   `json:"code"`
	Message   string   `json:"message"`
	RequestID string   `json:"request_id"`
	Details   []string `json:"details"`
}

func serve(h http.Handler, r *http.Request) *httptest.ResponseRecorder {
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	return w
}

func assertError(t testing.TB, w *httptest.ResponseRecorder, status int, code string) {
	t.Helper()
	if w.Code != status {
		t.Fatalf("status = %d, want %d: %s", w.Code, status, w.Body.String())
	}
	var body errorV1
	dec := json.NewDecoder(bytes.NewReader(w.Body.Bytes()))
	if err := dec.Decode(&body); err != nil || body.Code != code || body.Message == "" || body.RequestID == "" {
		t.Fatalf("ErrorV1 = %+v (%v), want code %s: %s", body, err, code, w.Body.String())
	}
	if w.Header().Get("Cache-Control") != "no-store" {
		t.Fatal("missing Cache-Control: no-store")
	}
}

// TestEngageAPIFailureModes: authn 401, RBAC 403, presence-checked 400, cross-tenant 404
// byte-identical to an unknown resource, and 503 without storage — all before any write.
func TestEngageAPIFailureModes(t *testing.T) {
	resetHTTP()
	t.Cleanup(resetHTTP)
	signer, verifier := testKey(t, "kill-test-1")
	primary := newMem()
	files, _ := NewFileStore(t.TempDir())
	pub := newTestPublisher(t, NewMemoryRecords(), primary, files, signer, verifier, newClock(t0))
	h := NewHandler(NewService(nil, pub))
	valid := `{"scope":"tool","scope_id":"dataset.write","reason":"runaway writes"}`
	operator := actorCtx(t, tenantA, "operator")

	noTenant := WithActor(context.Background(), Actor{PrincipalID: operatorID, Role: "operator", RequestID: requestID, TraceID: "0123456789abcdef0123456789abcdef", SpanID: "0123456789abcdef", IdempotencyKey: "k-1"})
	tenantOnly, _ := tenancy.WithTenant(context.Background(), tenantA)
	assertError(t, serve(h, engageRequestFor(t, noTenant, valid)), 401, "ERROR_CODE_V1_UNAUTHENTICATED")
	assertError(t, serve(h, engageRequestFor(t, tenantOnly, valid)), 401, "ERROR_CODE_V1_UNAUTHENTICATED")
	for _, role := range []string{"reviewer", "auditor", "adjudicator", "agent-owner", "unknown", "OPERATOR"} {
		assertError(t, serve(h, engageRequestFor(t, actorCtx(t, tenantA, role), valid)), 403, "ERROR_CODE_V1_PERMISSION_DENIED")
	}
	for name, body := range map[string]string{
		"empty":             ``,
		"null":              `null`,
		"missing_scope":     `{"scope_id":"dataset.write","reason":"r"}`,
		"missing_scope_id":  `{"scope":"tool","reason":"r"}`,
		"missing_reason":    `{"scope":"tool","scope_id":"dataset.write"}`,
		"null_scope":        `{"scope":null,"scope_id":"dataset.write","reason":"r"}`,
		"blank_reason":      `{"scope":"tool","scope_id":"dataset.write","reason":"  "}`,
		"unknown_scope":     `{"scope":"workspace","scope_id":"x","reason":"r"}`,
		"numeric_scope_id":  `{"scope":"tool","scope_id":7,"reason":"r"}`,
		"agent_not_uuidv7":  `{"scope":"agent","scope_id":"agent-a","reason":"r"}`,
		"version_not_uuid":  `{"scope":"agent_version","scope_id":"v1","reason":"r"}`,
		"tool_bad_chars":    `{"scope":"tool","scope_id":"Dataset Write;","reason":"r"}`,
		"purpose_bad_chars": `{"scope":"purpose","scope_id":"../x","reason":"r"}`,
		"expires_malformed": `{"scope":"tool","scope_id":"dataset.write","reason":"r","expires_at":"tomorrow"}`,
		"expires_past":      `{"scope":"tool","scope_id":"dataset.write","reason":"r","expires_at":"2020-01-01T00:00:00Z"}`,
		"expires_not_utc":   `{"scope":"tool","scope_id":"dataset.write","reason":"r","expires_at":"2099-01-01T00:00:00+02:00"}`,
		"unknown_field":     `{"scope":"tool","scope_id":"dataset.write","reason":"r","effect":"allow"}`,
		"trailing":          valid + `{}`,
		"reason_too_long":   `{"scope":"tool","scope_id":"dataset.write","reason":"` + strings.Repeat("x", 513) + `"}`,
	} {
		t.Run(name, func(t *testing.T) {
			assertError(t, serve(h, engageRequestFor(t, operator, body)), 400, "ERROR_CODE_V1_INVALID_ARGUMENT")
		})
	}
	badKey := WithActor(operator, Actor{PrincipalID: operatorID, Role: "operator", RequestID: requestID, TraceID: "0123456789abcdef0123456789abcdef", SpanID: "0123456789abcdef", IdempotencyKey: "bearer token=abc"})
	assertError(t, serve(h, engageRequestFor(t, badKey, valid)), 400, "ERROR_CODE_V1_INVALID_ARGUMENT")

	// Cross-tenant: naming another tenant is an indistinguishable 404.
	unknown := serve(h, httptest.NewRequest(http.MethodGet, "/v1/kill/nope", nil).WithContext(operator))
	assertError(t, unknown, 404, "ERROR_CODE_V1_NOT_FOUND")
	for name, body := range map[string]string{
		"body_tenant":  `{"tenant_id":"` + tenantB + `","scope":"tool","scope_id":"dataset.write","reason":"r"}`,
		"tenant_scope": `{"scope":"tenant","scope_id":"` + tenantB + `","reason":"r"}`,
	} {
		w := serve(h, engageRequestFor(t, operator, body))
		assertError(t, w, 404, "ERROR_CODE_V1_NOT_FOUND")
		if !bytes.Equal(w.Body.Bytes(), unknown.Body.Bytes()) {
			t.Fatalf("%s: cross-tenant 404 differs from unknown resource:\n%s\n%s", name, w.Body.String(), unknown.Body.String())
		}
	}
	if len(primary.items) != 0 {
		t.Fatal("a rejected request published a snapshot")
	}
	// Valid, authorized, but no audit/outbox storage: 503, nothing published.
	assertError(t, serve(h, engageRequestFor(t, operator, valid)), 503, "ERROR_CODE_V1_UNAVAILABLE")
	if len(primary.items) != 0 {
		t.Fatal("kill published without its audit transaction")
	}
}

// TestRegisterHTTPExtendsKillMux: later tasks (recovery) attach routes to
// the kill mux through RegisterHTTP without editing http.go; the engage route is reserved.
func TestRegisterHTTPExtendsKillMux(t *testing.T) {
	resetHTTP()
	t.Cleanup(resetHTTP)
	ok := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusAccepted) })
	if err := RegisterHTTP("POST", "/v1/kill/{id}/reenable", ok); err != nil {
		t.Fatal(err)
	}
	for name, args := range map[string]struct {
		method, path string
		h            http.Handler
	}{
		"duplicate":      {"POST", "/v1/kill/{id}/reenable", ok},
		"reserved":       {"POST", "/v1/kill", ok},
		"nil_handler":    {"GET", "/v1/kill/x", nil},
		"bad_method":     {"TRACE", "/v1/kill/x", ok},
		"outside_prefix": {"GET", "/v1/tools", ok},
		"relative":       {"GET", "v1/kill/x", ok},
	} {
		if err := RegisterHTTP(args.method, args.path, args.h); err == nil {
			t.Fatalf("%s accepted", name)
		}
	}
	h := NewHandler(NewService(nil, nil))
	w := serve(h, httptest.NewRequest(http.MethodPost, "/v1/kill/"+agentA+"/reenable", nil).WithContext(actorCtx(t, tenantA, "operator")))
	if w.Code != http.StatusAccepted {
		t.Fatalf("registered route status = %d", w.Code)
	}
}

// Chain link ids of the cases: their own ids, never agentB, which decoys kills.
const (
	rootUser  = "01999999-0000-7000-8000-0000000000e0"
	upstreamU = "01999999-0000-7000-8000-0000000000e1"
	upstreamV = "01999999-0000-7000-8000-0000000000e2"
	versionU  = "01999999-0000-7000-8000-0000000000e3"
)

func chainSnap(entries ...KillRecord) KillSnapshotV1 {
	return KillSnapshotV1{Schema: SnapshotSchema, TenantID: tenantA, Version: 1, IssuedAt: t0, TTLSeconds: 2, Entries: entries}
}

func chainSubject(chain ...string) Subject {
	s := fullSubject()
	s.Chain = chain
	return s
}

// TestEvaluateDeniesKilledUpstream: when the caller itself is not denied, an active
// agent kill on any link of the call's delegation chain denies with Upstream set, scope agent
// and the matched kill's id. The caller's own scopes decide first; only agent kills apply to a
// link; the root counts; the first killed link, root first, decides with the first matching
// snapshot entry; expired and re-enabled kills do not deny.
func TestEvaluateDeniesKilledUpstream(t *testing.T) {
	upstream := func(d Decision, kill KillRecord) bool {
		return d.Denied && d.Upstream && d.Scope == ScopeAgent && d.KillID == kill.ID && !d.Unidentified
	}

	t.Run("case: killed link denies", func(t *testing.T) {
		kU := rec(ScopeAgent, upstreamU)
		snap := chainSnap(append(decoys(), kU)...)
		if d := Evaluate(snap, chainSubject(rootUser, upstreamU), t0); !upstream(d, kU) {
			t.Fatalf("decision = %+v, want upstream deny by %s", d, kU.ID)
		}
		other := chainSnap(append(decoys(), rec(ScopeAgent, upstreamV))...)
		if d := Evaluate(other, chainSubject(rootUser, upstreamU), t0); d.Denied {
			t.Fatalf("kill on another agent denied: %+v", d)
		}
	})

	t.Run("case: expired or re-enabled upstream kill allows", func(t *testing.T) {
		past := t0.Add(-time.Second)
		expired := rec(ScopeAgent, upstreamU)
		expired.CreatedAt, expired.ExpiresAt = t0.Add(-time.Minute), &past
		reenabled := rec(ScopeAgent, upstreamU)
		reenabled.ReenabledAt = &past
		for name, entry := range map[string]KillRecord{"expired": expired, "re-enabled": reenabled} {
			if d := Evaluate(chainSnap(entry), chainSubject(rootUser, upstreamU), t0); d.Denied {
				t.Fatalf("%s upstream kill denied: %+v", name, d)
			}
		}
	})

	t.Run("case: own kill wins", func(t *testing.T) {
		own, kU := matching(ScopeAgent), rec(ScopeAgent, upstreamU)
		d := Evaluate(chainSnap(kU, own), chainSubject(rootUser, upstreamU), t0)
		if !d.Denied || d.Upstream || d.Scope != ScopeAgent || d.KillID != own.ID {
			t.Fatalf("caller and link killed: decision = %+v, want the caller's own kill %s", d, own.ID)
		}
		tool := matching(ScopeTool)
		d = Evaluate(chainSnap(kU, tool), chainSubject(rootUser, upstreamU), t0)
		if !d.Denied || d.Upstream || d.Scope != ScopeTool || d.KillID != tool.ID {
			t.Fatalf("tool and link killed: decision = %+v, want the tool kill %s", d, tool.ID)
		}
	})

	t.Run("case: non-agent caller through a killed link", func(t *testing.T) {
		kU := rec(ScopeAgent, upstreamU)
		subject := chainSubject(rootUser, upstreamU)
		subject.AgentID, subject.AgentVersionID = "", ""
		if d := Evaluate(chainSnap(kU), subject, t0); !upstream(d, kU) {
			t.Fatalf("non-agent caller through a killed link: decision = %+v", d)
		}
	})

	t.Run("case: killed root link", func(t *testing.T) {
		kU := rec(ScopeAgent, upstreamU)
		for _, chain := range [][]string{{upstreamU}, {upstreamU, rootUser}} {
			if d := Evaluate(chainSnap(kU), chainSubject(chain...), t0); !upstream(d, kU) {
				t.Fatalf("chain %v: decision = %+v", chain, d)
			}
		}
	})

	t.Run("case: kill on the root user id", func(t *testing.T) {
		kUser := rec(ScopeAgent, rootUser)
		if d := Evaluate(chainSnap(kUser), chainSubject(rootUser, upstreamU), t0); !upstream(d, kUser) {
			t.Fatalf("agent kill on the root user id: decision = %+v", d)
		}
	})

	t.Run("case: root first", func(t *testing.T) {
		kV, kU := rec(ScopeAgent, upstreamV), rec(ScopeAgent, upstreamU)
		if d := Evaluate(chainSnap(kV, kU), chainSubject(rootUser, upstreamU, upstreamV), t0); !upstream(d, kU) {
			t.Fatalf("decision = %+v, want the kill of the first killed link %s", d, kU.ID)
		}
	})

	t.Run("case: two kills on one link", func(t *testing.T) {
		k1, k2 := rec(ScopeAgent, upstreamU), rec(ScopeAgent, upstreamU)
		if d := Evaluate(chainSnap(k1, k2), chainSubject(rootUser, upstreamU), t0); !upstream(d, k1) {
			t.Fatalf("decision = %+v, want the first snapshot entry %s", d, k1.ID)
		}
	})

	t.Run("case: upstream version kill does not apply", func(t *testing.T) {
		if d := Evaluate(chainSnap(rec(ScopeAgentVersion, versionU)), chainSubject(rootUser, upstreamU), t0); d.Denied {
			t.Fatalf("upstream agent_version kill denied: %+v", d)
		}
	})

	t.Run("case: empty chain unchanged", func(t *testing.T) {
		kU := rec(ScopeAgent, upstreamU)
		for _, chain := range [][]string{nil, {}} {
			subject := fullSubject()
			subject.Chain = chain
			if d := Evaluate(chainSnap(kU), subject, t0); d.Denied {
				t.Fatalf("chain %#v: decision = %+v", chain, d)
			}
		}
	})
}
