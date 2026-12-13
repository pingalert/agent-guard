package kill

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"
)

// ids of this file: a second version of agentA, and a version of upstreamV.
const (
	versionA2 = "01999999-0000-7000-8000-0000000000b3"
	versionV  = "01999999-0000-7000-8000-0000000000b4"
)

// owned is an agent_version kill of version that records its owning agent.
func owned(version, agent string) KillRecord {
	r := rec(ScopeAgentVersion, version)
	r.AgentID = agent
	return r
}

func expiredAt(r KillRecord) KillRecord {
	past := t0.Add(-time.Second)
	r.CreatedAt, r.ExpiresAt = t0.Add(-time.Minute), &past
	return r
}

func reenabledAt(r KillRecord) KillRecord {
	past := t0.Add(-time.Second)
	r.ReenabledAt = &past
	return r
}

// TestEvaluateDeniesUnprovenVersion (F1-F5): while an active agent_version kill names a
// version of the calling agent, a call whose version is not proven is denied with Unproven,
// whatever version it claims. The exact killed version, missing label and the caller's own
// kills are reported first; a proven version, another agent, a non-agent caller, an unowned entry
// and an inactive kill are not matched.
func TestEvaluateDeniesUnprovenVersion(t *testing.T) {
	t.Run("case: other version of a version-killed agent denies", func(t *testing.T) {
		k := owned(versionA2, agentA)
		d := Evaluate(chainSnap(append(decoys(), k)...), fullSubject(), t0)
		if want := (Decision{Denied: true, Scope: ScopeAgentVersion, KillID: k.ID, Unproven: true}); d != want {
			t.Fatalf("decision = %+v, want %+v", d, want)
		}
	})

	t.Run("case: exact killed version stays kill_switch", func(t *testing.T) {
		other, exact := owned(versionA2, agentA), owned(agentVersionA, agentA)
		if other.ID >= exact.ID {
			t.Fatalf("fixture: %s does not sort before %s", other.ID, exact.ID)
		}
		d := Evaluate(chainSnap(other, exact), fullSubject(), t0)
		if want := (Decision{Denied: true, Scope: ScopeAgentVersion, KillID: exact.ID}); d != want {
			t.Fatalf("decision = %+v, want the exact version kill %+v", d, want)
		}
	})

	t.Run("case: own kills first", func(t *testing.T) {
		for _, scope := range []Scope{ScopeAgent, ScopeTool} {
			v, own := owned(versionA2, agentA), matching(scope)
			d := Evaluate(chainSnap(v, own), fullSubject(), t0)
			if want := (Decision{Denied: true, Scope: scope, KillID: own.ID}); d != want {
				t.Fatalf("%s: decision = %+v, want %+v", scope, d, want)
			}
		}
	})

	t.Run("case: proven version", func(t *testing.T) {
		k := owned(versionA2, agentA)
		subject := fullSubject()
		subject.VersionProven = true
		if d := Evaluate(chainSnap(k), subject, t0); d.Denied {
			t.Fatalf("proven other version denied: %+v", d)
		}
		subject.AgentVersionID = versionA2
		d := Evaluate(chainSnap(k), subject, t0)
		if want := (Decision{Denied: true, Scope: ScopeAgentVersion, KillID: k.ID}); d != want {
			t.Fatalf("proven killed version: decision = %+v, want %+v", d, want)
		}
	})

	t.Run("case: other agents untouched", func(t *testing.T) {
		if d := Evaluate(chainSnap(owned(agentVersionB, agentB)), fullSubject(), t0); d.Denied {
			t.Fatalf("agentB's version kill denied agentA: %+v", d)
		}
	})

	t.Run("case: expired or re-enabled allows", func(t *testing.T) {
		for name, entry := range map[string]KillRecord{
			"expired":    expiredAt(owned(versionA2, agentA)),
			"re-enabled": reenabledAt(owned(versionA2, agentA)),
		} {
			if d := Evaluate(chainSnap(entry), fullSubject(), t0); d.Denied {
				t.Fatalf("%s version kill denied: %+v", name, d)
			}
		}
	})

	t.Run("case: unowned entry as today", func(t *testing.T) {
		unowned := rec(ScopeAgentVersion, versionA2)
		if d := Evaluate(chainSnap(unowned), fullSubject(), t0); d.Denied {
			t.Fatalf("unowned version kill denied another version: %+v", d)
		}
		nonAgent := Subject{TenantID: tenantA, Tool: "dataset.write", Purpose: "support.triage"}
		if d := Evaluate(chainSnap(unowned), nonAgent, t0); d.Denied {
			t.Fatalf("unowned version kill denied a non-agent caller: %+v", d)
		}
	})

	t.Run("case: missing label still denies", func(t *testing.T) {
		k := owned(versionA2, agentA)
		subject := fullSubject()
		subject.AgentVersionID = ""
		d := Evaluate(chainSnap(k), subject, t0)
		if want := (Decision{Denied: true, Scope: ScopeAgentVersion, KillID: k.ID, Unidentified: true}); d != want {
			t.Fatalf("decision = %+v, want %+v", d, want)
		}
	})

	t.Run("case: non-agent caller", func(t *testing.T) {
		subject := Subject{TenantID: tenantA, Tool: "dataset.write", Purpose: "support.triage"}
		if d := Evaluate(chainSnap(owned(versionA2, agentA)), subject, t0); d.Denied {
			t.Fatalf("non-agent caller denied by a version kill: %+v", d)
		}
	})
}

// TestEvaluateUpstreamVersionKill: an active owned agent_version kill marks its
// agent killed on the delegation chain, as an agent kill does, reported with the entry's own
// scope; an inactive or unowned version kill does not; root first decides; the caller's own
// Unproven deny wins over a killed link.
func TestEvaluateUpstreamVersionKill(t *testing.T) {
	subject := chainSubject(rootUser, upstreamU)

	k := owned(versionU, upstreamU)
	d := Evaluate(chainSnap(k), subject, t0)
	if want := (Decision{Denied: true, Scope: ScopeAgentVersion, KillID: k.ID, Upstream: true}); d != want {
		t.Fatalf("owned upstream version kill: decision = %+v, want %+v", d, want)
	}
	if d := Evaluate(chainSnap(expiredAt(owned(versionU, upstreamU))), subject, t0); d.Denied {
		t.Fatalf("expired upstream version kill denied: %+v", d)
	}
	if d := Evaluate(chainSnap(rec(ScopeAgentVersion, versionU)), subject, t0); d.Denied {
		t.Fatalf("unowned upstream version kill denied: %+v", d)
	}

	kU, kV := rec(ScopeAgent, upstreamU), owned(versionV, upstreamV)
	d = Evaluate(chainSnap(kU, kV), chainSubject(rootUser, upstreamV, upstreamU), t0)
	if want := (Decision{Denied: true, Scope: ScopeAgentVersion, KillID: kV.ID, Upstream: true}); d != want {
		t.Fatalf("root first: decision = %+v, want %+v", d, want)
	}

	self := owned(versionA2, agentA)
	d = Evaluate(chainSnap(rec(ScopeAgent, upstreamU), self), subject, t0)
	if want := (Decision{Denied: true, Scope: ScopeAgentVersion, KillID: self.ID, Unproven: true}); d != want {
		t.Fatalf("caller version-killed and link killed: decision = %+v, want %+v", d, want)
	}
}

// TestKillRecordAgentIDValidation: only an agent_version record may name an agent,
// and only by a UUIDv7; a genuinely signed snapshot holding any other shape is refused.
func TestKillRecordAgentIDValidation(t *testing.T) {
	for name, r := range map[string]KillRecord{
		"owned version":   owned(versionA2, agentA),
		"unowned version": rec(ScopeAgentVersion, versionA2),
	} {
		if err := r.Validate(tenantA); err != nil {
			t.Fatalf("%s refused: %v", name, err)
		}
	}
	refused := map[string]KillRecord{}
	for _, scope := range []Scope{ScopeAgent, ScopeTool, ScopePurpose, ScopeTenant} {
		r := matching(scope)
		r.AgentID = agentA
		refused[string(scope)+" with agent"] = r
	}
	notV7 := owned(versionA2, "01999999-0000-4000-8000-0000000000a1")
	refused["version with a UUIDv4 agent"] = notV7
	for name, r := range refused {
		if err := r.Validate(tenantA); !errors.Is(err, ErrInvalid) {
			t.Fatalf("%s: Validate = %v, want ErrInvalid", name, err)
		}
	}

	signer, verifier := testKey(t, "k1")
	good := rawSigned(t, signer, chainSnap(owned(versionA2, agentA)))
	if _, err := verifier.Verify(good, tenantA); err != nil {
		t.Fatalf("owned version entry refused: %v", err)
	}
	tool := matching(ScopeTool)
	tool.AgentID = agentA
	if _, err := verifier.Verify(rawSigned(t, signer, chainSnap(tool)), tenantA); !errors.Is(err, ErrBadSnapshot) {
		t.Fatalf("tool entry with agent_id: Verify = %v, want ErrBadSnapshot", err)
	}
}

// TestSignCarriesAgentIDOnlyWhileActive (F9, Decided): Sign keeps agent_id only on
// entries active at issued_at; the signed snapshot verifies and decodes to the same entries.
func TestSignCarriesAgentIDOnlyWhileActive(t *testing.T) {
	signer, verifier := testKey(t, "k1")
	later := t0.Add(time.Hour)
	live, ahead := owned(versionA2, agentA), owned(agentVersionA, agentA)
	ahead.ExpiresAt = &later
	expired, reenabled := expiredAt(owned(versionU, upstreamU)), reenabledAt(owned(versionV, upstreamV))
	snap, err := signer.Sign(chainSnap(live, ahead, expired, reenabled))
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]string{live.ID: agentA, ahead.ID: agentA, expired.ID: "", reenabled.ID: ""}
	if len(snap.Entries) != len(want) {
		t.Fatalf("entries = %d", len(snap.Entries))
	}
	for _, e := range snap.Entries {
		if got, ok := want[e.ID]; !ok || e.AgentID != got {
			t.Fatalf("entry %s: agent_id = %q, want %q", e.ID, e.AgentID, got)
		}
	}
	raw, err := Encode(snap)
	if err != nil {
		t.Fatal(err)
	}
	back, err := verifier.Verify(raw, tenantA)
	if err != nil {
		t.Fatalf("Verify: %v", err)
	}
	for i := range snap.Entries {
		a, b := snap.Entries[i], back.Entries[i]
		if a.ID != b.ID || a.AgentID != b.AgentID || a.Scope != b.Scope || a.ScopeID != b.ScopeID {
			t.Fatalf("decoded entry %d = %+v, want %+v", i, b, a)
		}
	}
}

// legacyRecord and legacySnapshot are KillRecord and KillSnapshotV1 as main had them before
// what a gateway built before this change decodes into.
type legacyRecord struct {
	ID               string     `json:"id"`
	TenantID         string     `json:"tenant_id"`
	Scope            Scope      `json:"scope"`
	ScopeID          string     `json:"scope_id"`
	Reason           string     `json:"reason"`
	ExpiresAt        *time.Time `json:"expires_at"`
	ActorPrincipalID string     `json:"actor_principal_id"`
	CreatedAt        time.Time  `json:"created_at"`

	AckAt                *time.Time `json:"ack_at,omitempty"`
	AckPrincipalID       *string    `json:"ack_principal_id,omitempty"`
	ReenabledAt          *time.Time `json:"reenabled_at,omitempty"`
	ReenablePrincipalID  *string    `json:"reenable_principal_id,omitempty"`
	ReenableDigest       string     `json:"-"`
	RecoveryAuditEventID *string    `json:"recovery_audit_event_id,omitempty"`
}

type legacySnapshot struct {
	Schema     string         `json:"schema"`
	TenantID   string         `json:"tenant_id"`
	Version    int64          `json:"version"`
	IssuedAt   time.Time      `json:"issued_at"`
	TTLSeconds int            `json:"ttl_seconds"`
	Entries    []legacyRecord `json:"entries"`
	Digest     string         `json:"digest"`
	KeyID      string         `json:"key_id"`
	Signature  string         `json:"signature"`
}

type legacyBody struct {
	Schema     string         `json:"schema"`
	TenantID   string         `json:"tenant_id"`
	Version    int64          `json:"version"`
	IssuedAt   time.Time      `json:"issued_at"`
	TTLSeconds int            `json:"ttl_seconds"`
	Entries    []legacyRecord `json:"entries"`
}

func legacyDecode(raw []byte) (legacySnapshot, error) {
	var s legacySnapshot
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	err := dec.Decode(&s)
	return s, err
}

func legacyDigest(t *testing.T, s legacySnapshot) string {
	t.Helper()
	body, err := json.Marshal(legacyBody{Schema: s.Schema, TenantID: s.TenantID, Version: s.Version, IssuedAt: s.IssuedAt, TTLSeconds: s.TTLSeconds, Entries: s.Entries})
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(body)
	return "sha256:" + hex.EncodeToString(sum[:])
}

// TestSnapshotAgentIDWireCompatibility (F10, Decided): (a) a snapshot with no
// active owned version kill encodes without agent_id and an older gateway's strict decode and
// digest accept it; (b) a snapshot signed by an older publisher verifies here and evaluates as
// before; (c) a live owned kill makes the older strict decode fail (the documented fail-closed).
func TestSnapshotAgentIDWireCompatibility(t *testing.T) {
	signer, verifier := testKey(t, "k1")

	// (a)
	entries := []KillRecord{matching(ScopeAgentVersion), matching(ScopeAgent), matching(ScopeTool), matching(ScopePurpose),
		matching(ScopeTenant), rec(ScopeAgentVersion, versionA2), expiredAt(owned(versionU, upstreamU))}
	snap, err := signer.Sign(chainSnap(entries...))
	if err != nil {
		t.Fatal(err)
	}
	raw, err := Encode(snap)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(raw, []byte(`"agent_id"`)) {
		t.Fatalf("snapshot without a live owned kill carries agent_id: %s", raw)
	}
	old, err := legacyDecode(raw)
	if err != nil {
		t.Fatalf("older gateway's strict decode: %v", err)
	}
	if got := legacyDigest(t, old); got != snap.Digest {
		t.Fatalf("older gateway's digest = %s, want %s", got, snap.Digest)
	}

	// (b)
	unowned := rec(ScopeAgentVersion, versionA2)
	prev := legacySnapshot{Schema: SnapshotSchema, TenantID: tenantA, Version: 1, IssuedAt: t0, TTLSeconds: 2,
		Entries: []legacyRecord{{ID: unowned.ID, TenantID: tenantA, Scope: unowned.Scope, ScopeID: unowned.ScopeID,
			Reason: unowned.Reason, ActorPrincipalID: unowned.ActorPrincipalID, CreatedAt: unowned.CreatedAt}}}
	prev.Digest = legacyDigest(t, prev)
	sum, _ := hex.DecodeString(strings.TrimPrefix(prev.Digest, "sha256:"))
	sig, err := ecdsa.SignASN1(rand.Reader, signer.key, sum)
	if err != nil {
		t.Fatal(err)
	}
	prev.KeyID, prev.Signature = signer.keyID, base64.StdEncoding.EncodeToString(sig)
	prevRaw, err := json.Marshal(prev)
	if err != nil {
		t.Fatal(err)
	}
	got, err := verifier.Verify(prevRaw, tenantA)
	if err != nil {
		t.Fatalf("older publisher's snapshot refused: %v", err)
	}
	if d := Evaluate(got, fullSubject(), t0); d.Denied {
		t.Fatalf("unowned kill denied another version: %+v", d)
	}
	missing := fullSubject()
	missing.AgentVersionID = ""
	if d := Evaluate(got, missing, t0); !d.Denied || !d.Unidentified || d.KillID != unowned.ID {
		t.Fatalf("missing label under an unowned kill: %+v", d)
	}

	// (c)
	liveSnap, err := signer.Sign(chainSnap(owned(versionA2, agentA)))
	if err != nil {
		t.Fatal(err)
	}
	liveRaw, err := Encode(liveSnap)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := legacyDecode(liveRaw); err == nil || !strings.Contains(err.Error(), `unknown field "agent_id"`) {
		t.Fatalf("older gateway's strict decode of a live owned kill = %v, want unknown field agent_id", err)
	}
}
